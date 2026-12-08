## Bugs fixed in this listing

| # | Defect | Severity | Fix |
|---|--------|----------|-----|
| 1 | `std::is_same_v<Operations, TransformPQC>` passes a **template-name** where a type is required (4 sites) | **Compile blocker** — breaks every instantiation | Spell `TransformPQC<>` / `TransformChaCha20Poly1305<>` |
| 2 | `begin_bulk()` guarded only by an atomic flag while `m_bulk`/`m_bulk_masks` are plain members | Data race, two threads corrupt the window | Mutex held for the whole window + owner-thread id |
| 3 | `begin_bulk()` … `end_bulk()` not exception-safe — a throw between them leaves the window open forever | Deadlock after any transform error | RAII `bulk_guard`, used by `run_forward`/`run_inverse` |
| 4 | `end_bulk()` uses `exchange(false)`, so any caller can close another's window | Silent write-back at the wrong time | Owner check; non-owner path is a no-op |
| 5 | `read_tagged_chunk()` reads node bytes with no `m_list_mutex` | Race vs. concurrent mutation | Shared lock |
| 6 | `tag_node()` writes `node->tag` under `m_tag_mutex` only, while `snapshot_segments()` reads it under `m_list_mutex` | Race | Consistent lock order list → map → tag |
| 7 | `unapply_permutation()` zero-initialises the inverse vector; a short `perm` silently maps several slots to 0 | Data loss if ever called with a partial permutation | Identity-initialise, then overwrite |
| 8 | `set_element_locked()` grows `node->size_bytes` without updating `m_total_bytes` | `total_bytes()` / `to_bytes()` under-report | Accounting corrected |
| 9 | `StealthStorage::blend_into_container()` resizes to exactly `stealth_size`, then random chunks fragment the free space | Throws "could not allocate non-overlapping scatter ranges" | Contiguous reserve zone that random placement never targets |

Version stays **6.3.0** — none of these change the archive wire format, so existing files still load.

---

# h1 — Preamble, width model, mode lists, settings

```cpp
// genetic_cipher.hpp
// MIT License
// Copyright (c) 2026 Anthony Matarazzo
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
#ifndef GENETIC_CIPHER_HPP
#define GENETIC_CIPHER_HPP

#include "pqc_crypto.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cmath>
#include <concepts>
#include <condition_variable>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <queue>
#include <random>
#include <shared_mutex>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace genetic_cipher {

namespace fs = std::filesystem;

// Alignment-safe scalar read: casting an arbitrary byte pointer to uint64_t* is
// undefined behaviour on strict-alignment targets, so copy instead.
template<typename T>
inline T read_pod(const uint8_t*& p) {
    T value{};
    std::memcpy(&value, p, sizeof(T));
    p += sizeof(T);
    return value;
}

// ============================================================================
// Byte Span Aliases
// ============================================================================
using byte_span       = std::span<uint8_t>;
using const_byte_span = std::span<const uint8_t>;

// Maximum number of file chunks pulled per streaming batch
constexpr size_t MAX_CONCURRENT_CHUNKS = 16;

// ============================================================================
// Version Information
// ============================================================================
// The bug fixes in this revision do not alter the archive wire format, so the
// version is unchanged and previously written archives still load.
constexpr uint32_t VERSION_MAJOR = 6;
constexpr uint32_t VERSION_MINOR = 3;
constexpr uint32_t VERSION_PATCH = 0;

// ============================================================================
// Bit Access Modes
// ============================================================================
enum class BitMode : uint8_t {
    BIT_1  = 1,
    BIT_2  = 2,
    BIT_3  = 3,
    NIBBLE = 4,
    BIT_5  = 5,
    BIT_6  = 6,
    BYTE   = 8,
    WORD16 = 16,
    WORD32 = 32,
    WORD64 = 64,
    BLOCK  = 128
};

constexpr size_t bit_mode_to_size(BitMode mode) {
    return static_cast<size_t>(mode);
}

constexpr size_t bits_to_bytes(size_t bits) {
    return (bits + 7) / 8;
}

// ============================================================================
// Element Width Model
// ============================================================================
// * Scalar access (container_t::get_element / set_element and every apply_* /
//   unapply_* transform) works on uint64_t, so it is limited to 1..64 bits.
// * Storage and the wide accessors (get_element_wide / set_element_wide /
//   append_elements_wide) work for any width 1..128.
// * Elements wider than 64 bits are encrypted as 64-bit limbs: storage is
//   packed MSB-first, so a 128-bit element is byte-for-byte two WORD64 elements
//   (high limb first) and the cipher simply re-views the container.
constexpr size_t MAX_SCALAR_BITS  = 64;
constexpr size_t MAX_ELEMENT_BITS = 128;

constexpr bool is_valid_bit_width(size_t bits) {
    return bits >= 1 && bits <= MAX_ELEMENT_BITS;
}

// Any width 1..128 is a legal BitMode value; the named enumerators are only
// shortcuts for the common ones.
constexpr BitMode make_bit_mode(size_t bits) {
    if (!is_valid_bit_width(bits))
        throw std::invalid_argument("Bit width must be between 1 and 128");
    return static_cast<BitMode>(bits);
}

// Mask for a scalar (1..64 bit) element. Safe for 64: no 1 << 64.
constexpr uint64_t width_mask(size_t bits) {
    return (bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1);
}

// 128-bit unsigned value (portable: no __int128 dependency).
struct u128 {
    uint64_t hi = 0;
    uint64_t lo = 0;
    friend constexpr bool operator==(const u128&, const u128&) = default;
};

constexpr u128 width_mask128(size_t bits) {
    if (bits >= 128) return {~uint64_t(0), ~uint64_t(0)};
    if (bits > 64)   return {width_mask(bits - 64), ~uint64_t(0)};
    return {0, width_mask(bits)};
}

constexpr u128 u128_and(u128 a, u128 b) { return {a.hi & b.hi, a.lo & b.lo}; }
constexpr u128 u128_or (u128 a, u128 b) { return {a.hi | b.hi, a.lo | b.lo}; }
constexpr u128 u128_xor(u128 a, u128 b) { return {a.hi ^ b.hi, a.lo ^ b.lo}; }

constexpr u128 u128_shl(u128 v, unsigned n) {
    if (n == 0)   return v;
    if (n >= 128) return {};
    if (n >= 64)  return {v.lo << (n - 64), 0};
    return {(v.hi << n) | (v.lo >> (64 - n)), v.lo << n};
}

constexpr u128 u128_shr(u128 v, unsigned n) {
    if (n == 0)   return v;
    if (n >= 128) return {};
    if (n >= 64)  return {0, v.hi >> (n - 64)};
    return {v.hi >> n, (v.lo >> n) | (v.hi << (64 - n))};
}

constexpr u128 u128_add(u128 a, u128 b) {
    const uint64_t lo = a.lo + b.lo;
    return {a.hi + b.hi + (lo < a.lo ? 1u : 0u), lo};
}

constexpr u128 u128_sub(u128 a, u128 b) {
    const uint64_t lo = a.lo - b.lo;
    return {a.hi - b.hi - (a.lo < b.lo ? 1u : 0u), lo};
}

// Low 128 bits of a * b.
constexpr u128 u128_mul(u128 a, u128 b) {
    constexpr uint64_t M = 0xFFFFFFFFULL;
    const uint64_t a0 = a.lo & M, a1 = a.lo >> 32;
    const uint64_t b0 = b.lo & M, b1 = b.lo >> 32;
    const uint64_t p00 = a0 * b0, p01 = a0 * b1;
    const uint64_t p10 = a1 * b0, p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (p01 & M) + (p10 & M);
    const uint64_t lo  = (p00 & M) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    hi += a.hi * b.lo + a.lo * b.hi;
    return {hi, lo};
}

// ---- modular arithmetic over an arbitrary element width --------------------
// Every helper reduces modulo 2^bits, i.e. the wrap-around rule that machine
// registers already follow, but for a width that is not a register size.
struct modular_t {
    size_t   bits;
    uint64_t mask;

    explicit constexpr modular_t(size_t w) : bits(w), mask(width_mask(w)) {
        if (w < 1 || w > MAX_SCALAR_BITS)
            throw std::invalid_argument("modular_t width must be 1..64");
    }

    constexpr uint64_t reduce(uint64_t v) const { return v & mask; }
    constexpr uint64_t add(uint64_t a, uint64_t b) const { return (a + b) & mask; }
    constexpr uint64_t sub(uint64_t a, uint64_t b) const { return (a - b) & mask; }
    constexpr uint64_t neg(uint64_t a) const { return (uint64_t(0) - a) & mask; }
    constexpr uint64_t mul(uint64_t a, uint64_t b) const { return (a * b) & mask; }

    constexpr uint64_t rotl(uint64_t v, unsigned r) const {
        r %= static_cast<unsigned>(bits);
        v &= mask;
        return r == 0 ? v : (((v << r) | (v >> (bits - r))) & mask);
    }
    constexpr uint64_t rotr(uint64_t v, unsigned r) const {
        r %= static_cast<unsigned>(bits);
        return rotl(v, r == 0 ? 0 : static_cast<unsigned>(bits) - r);
    }

    // Inverse of an odd value modulo 2^bits (Newton iteration; exact mod 2^64,
    // therefore exact mod every 2^bits after reduction).
    constexpr uint64_t inverse_odd(uint64_t a) const {
        uint64_t x = a;
        for (int i = 0; i < 6; ++i) x *= 2 - a * x;
        return x & mask;
    }
};

struct modular128_t {
    size_t bits;
    u128   mask;

    explicit constexpr modular128_t(size_t w) : bits(w), mask(width_mask128(w)) {
        if (w < 1 || w > MAX_ELEMENT_BITS)
            throw std::invalid_argument("modular128_t width must be 1..128");
    }

    constexpr u128 reduce(u128 v) const { return u128_and(v, mask); }
    constexpr u128 add(u128 a, u128 b) const { return reduce(u128_add(a, b)); }
    constexpr u128 sub(u128 a, u128 b) const { return reduce(u128_sub(a, b)); }
    constexpr u128 neg(u128 a) const { return reduce(u128_sub(u128{}, a)); }
    constexpr u128 mul(u128 a, u128 b) const { return reduce(u128_mul(a, b)); }

    constexpr u128 rotl(u128 v, unsigned r) const {
        r %= static_cast<unsigned>(bits);
        v = reduce(v);
        if (r == 0) return v;
        return reduce(u128_or(u128_shl(v, r),
                              u128_shr(v, static_cast<unsigned>(bits) - r)));
    }
    constexpr u128 rotr(u128 v, unsigned r) const {
        r %= static_cast<unsigned>(bits);
        return rotl(v, r == 0 ? 0 : static_cast<unsigned>(bits) - r);
    }

    constexpr u128 inverse_odd(u128 a) const {
        u128 x = a;
        for (int i = 0; i < 7; ++i)          // 2^7 = 128 bits of precision
            x = u128_mul(x, u128_sub(u128{0, 2}, u128_mul(a, x)));
        return reduce(x);
    }
};

// ============================================================================
// Bit-mode size factory
// ============================================================================
// bitmode::size<N> names one element width; BitModeList<...> is the ordered set
// the mode-stack operations (PushMode, PopMode, SwitchMode, ModeCycle,
// ModeFeedback) draw random lane widths from. Pass it as the first template
// parameter of GeneticCipherT.
namespace bitmode {
template<size_t N>
struct size {
    static_assert(is_valid_bit_width(N), "bitmode::size<N> requires 1 <= N <= 128");
    static constexpr size_t  bits  = N;
    static constexpr BitMode value = static_cast<BitMode>(N);
};
}

template<typename... Sizes>
struct BitModeList {
    static_assert(sizeof...(Sizes) > 0,
                  "BitModeList needs at least one bitmode::size<N>");
    static constexpr size_t count = sizeof...(Sizes);
    static constexpr std::array<BitMode, sizeof...(Sizes)> modes{Sizes::value...};

    static constexpr BitMode at(uint64_t index) {
        return modes[static_cast<size_t>(index % count)];
    }
    static constexpr bool contains(BitMode m) {
        for (BitMode x : modes) if (x == m) return true;
        return false;
    }
};

// The list the library has always used. Keeping its order and size keeps every
// existing keystream (and therefore every existing ciphertext) unchanged.
using DefaultBitModes = BitModeList<
    bitmode::size<1>, bitmode::size<2>, bitmode::size<3>, bitmode::size<4>,
    bitmode::size<8>, bitmode::size<16>, bitmode::size<32>, bitmode::size<64>>;

// ============================================================================
// Distribution Parameters
// ============================================================================
struct DistributionParams {
    double coverage_percentage    = 100.0;
    double subdivision_percentage = 100.0;
    size_t min_subdivision_size   = 8;
    size_t max_subdivision_size   = 1024;
    bool   recursive_subdivisions = true;
    size_t recursion_depth        = 3;

    DistributionParams() = default;
    DistributionParams(double coverage, double subdivision, bool recursive = true)
        : coverage_percentage(coverage), subdivision_percentage(subdivision),
          recursive_subdivisions(recursive) {}
};

// ============================================================================
// File Access Mode
// ============================================================================
enum class FileAccessMode {
    SEQUENTIAL,     // Process files in order added
    INTERLEAVED,    // Round-robin chunk interleaving
    RANDOM_CHUNK,   // PRNG-determined random chunk order
    PRIORITY_BASED  // Larger files processed first
};

// ============================================================================
// Encryption Settings
// ============================================================================
struct EncryptionSettings {
    size_t  window_size          = 512;
    BitMode bit_mode             = BitMode::BYTE;
    size_t  parallel_threads     = std::thread::hardware_concurrency();
    size_t  chunk_size           = 8192;
    size_t  stream_buffer_size   = 1024 * 1024;
    FileAccessMode file_access_mode = FileAccessMode::INTERLEAVED;
    size_t  container_chunk_size = 4096;

    DistributionParams shape_distribution;
    bool   enable_3d_shapes       = true;
    bool   enable_adaptive_shapes = true;

    double noise_level            = 0.1;
    bool   enable_adaptive_noise  = true;
    bool   enable_white_noise     = true;
    bool   enable_pink_noise      = false;
    bool   enable_brown_noise     = false;
    bool   enable_gaussian_noise  = false;
    bool   enable_impulse_noise   = false;
    bool   enable_quantum_noise   = false;

    size_t scatter_passes         = 3;
    size_t shuffle_passes         = 2;
    size_t diffusion_rounds       = 10;
    bool   enable_rotation        = true;
    bool   enable_flip            = true;
    bool   preserve_timestamps    = true;
    size_t read_buffer_size       = 65536;
    bool   enable_avalanche_boost = true;
    size_t key_derivation_rounds  = 10000;
    bool   delete_input_after_encryption = false;
    size_t minimum_encrypted_size = 4096;

    EncryptionSettings() {
        shape_distribution.coverage_percentage    = 95.0;
        shape_distribution.subdivision_percentage = 80.0;
        shape_distribution.recursive_subdivisions = true;
        shape_distribution.recursion_depth        = 3;
    }
};
```

**End of h1.** Next: `FileEntry`, `DirectoryManager`.

---

# h2 — File entry and directory manager

```cpp
// ============================================================================
// File Entry for Directory
// ============================================================================
struct FileEntry {
    std::string filename;
    std::string original_path;
    uint64_t    original_size    = 0;
    uint64_t    encrypted_offset = 0;
    uint64_t    encrypted_size   = 0;
    uint64_t    hash             = 0;
    std::chrono::system_clock::time_point timestamp;
    std::vector<uint8_t> metadata;
    BitMode        stored_bit_mode = BitMode::BYTE;
    FileAccessMode access_mode     = FileAccessMode::SEQUENTIAL;
    uint64_t chunk_count = 0;
    std::vector<std::pair<uint64_t, uint64_t>> chunk_map;

    std::vector<uint8_t> serialize() const;
    static FileEntry deserialize(const_byte_span data, size_t* consumed = nullptr);
};

// ============================================================================
// Directory Manager with Numeric Hash Integrity
// ============================================================================
class DirectoryManager {
private:
    std::unordered_map<std::string, FileEntry> m_files;
    mutable std::shared_mutex m_mutex;
    uint64_t m_total_size       = 0;
    uint64_t m_directory_offset = 0;
    uint64_t m_directory_hash   = 0;

    // Order-independent: an unordered_map's iteration order changes after a
    // deserialize, so hashing in iteration order made every archive fail its own
    // integrity check on load.
    uint64_t compute_directory_hash() const {
        std::vector<std::string> names;
        names.reserve(m_files.size());
        for (const auto& [name, entry] : m_files) names.push_back(name);
        std::sort(names.begin(), names.end());

        uint64_t hash = 0x9e3779b97f4a7c15ULL;
        for (const auto& name : names) {
            const auto& entry = m_files.at(name);
            for (char c : name) {
                hash = (hash ^ static_cast<uint64_t>(c)) * 0x9e3779b97f4a7c15ULL;
                hash = std::rotl(hash, 13);
            }
            hash = (hash ^ entry.original_size)    * 0x9e3779b97f4a7c15ULL;
            hash = (hash ^ entry.encrypted_offset) * 0x9e3779b97f4a7c15ULL;
            hash = (hash ^ entry.hash)             * 0x9e3779b97f4a7c15ULL;
            hash = std::rotl(hash, 17);
        }
        return hash;
    }

public:
    void add_file(const FileEntry& entry) {
        std::unique_lock lock(m_mutex);
        auto it = m_files.find(entry.filename);
        uint64_t new_total = m_total_size;
        if (it != m_files.end()) {
            if (it->second.original_size > new_total)
                throw std::logic_error("Directory size accounting is inconsistent");
            new_total -= it->second.original_size;
        }
        if (entry.original_size > std::numeric_limits<uint64_t>::max() - new_total)
            throw std::overflow_error("Directory total size overflow");
        m_files.insert_or_assign(entry.filename, entry);
        m_total_size     = new_total + entry.original_size;
        m_directory_hash = compute_directory_hash();
    }

    void add_file(const std::string& filename, uint64_t size, uint64_t offset,
                  uint64_t enc_size, uint64_t hash, BitMode mode,
                  FileAccessMode access_mode) {
        std::unique_lock lock(m_mutex);
        FileEntry entry;
        entry.filename         = fs::path(filename).filename().string();
        entry.original_path    = filename;
        entry.original_size    = size;
        entry.encrypted_offset = offset;
        entry.encrypted_size   = enc_size;
        entry.hash             = hash;
        entry.stored_bit_mode  = mode;
        entry.access_mode      = access_mode;
        entry.timestamp        = std::chrono::system_clock::now();

        auto it = m_files.find(entry.filename);
        uint64_t new_total = m_total_size;
        if (it != m_files.end()) {
            if (it->second.original_size > new_total)
                throw std::logic_error("Directory size accounting is inconsistent");
            new_total -= it->second.original_size;
        }
        if (size > std::numeric_limits<uint64_t>::max() - new_total)
            throw std::overflow_error("Directory total size overflow");
        m_files.insert_or_assign(entry.filename, entry);
        m_total_size     = new_total + size;
        m_directory_hash = compute_directory_hash();
    }

    FileEntry get_file(const std::string& filename) const {
        std::shared_lock lock(m_mutex);
        auto it = m_files.find(filename);
        if (it != m_files.end()) return it->second;
        throw std::runtime_error("File not found: " + filename);
    }

    std::vector<std::string> list_files() const {
        std::shared_lock lock(m_mutex);
        std::vector<std::string> result;
        for (const auto& [name, entry] : m_files) result.push_back(name);
        return result;
    }

    std::vector<uint8_t> serialize() const {
        std::shared_lock lock(m_mutex);
        std::vector<uint8_t> data;

        uint64_t version = (static_cast<uint64_t>(VERSION_MAJOR) << 32) |
                           (static_cast<uint64_t>(VERSION_MINOR) << 16) |
                            static_cast<uint64_t>(VERSION_PATCH);
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&version),
                    reinterpret_cast<const uint8_t*>(&version) + sizeof(version));

        uint64_t file_count = static_cast<uint64_t>(m_files.size());
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&file_count),
                    reinterpret_cast<const uint8_t*>(&file_count) + sizeof(file_count));

        uint64_t dir_hash = m_directory_hash;
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&dir_hash),
                    reinterpret_cast<const uint8_t*>(&dir_hash) + sizeof(dir_hash));

        // Serialize in a deterministic order.
        std::vector<std::string> names;
        names.reserve(m_files.size());
        for (const auto& [name, entry] : m_files) names.push_back(name);
        std::sort(names.begin(), names.end());
        for (const auto& name : names) {
            const auto& entry = m_files.at(name);
            auto entry_data = entry.serialize();
            data.insert(data.end(), entry_data.begin(), entry_data.end());
        }
        return data;
    }

    bool deserialize_and_verify(const_byte_span data) {
        std::unique_lock lock(m_mutex);
        m_files.clear();
        m_total_size     = 0;
        m_directory_hash = 0;

        const uint8_t* ptr = data.data();
        if (data.size() < 3 * sizeof(uint64_t)) return false;

        uint64_t version = read_pod<uint64_t>(ptr);
        const uint64_t expected_version =
            (static_cast<uint64_t>(VERSION_MAJOR) << 32) |
            (static_cast<uint64_t>(VERSION_MINOR) << 16) |
             static_cast<uint64_t>(VERSION_PATCH);
        if (version != expected_version) return false;

        uint64_t file_count    = read_pod<uint64_t>(ptr);
        uint64_t expected_hash = read_pod<uint64_t>(ptr);

        // A directory entry cannot be smaller than a few dozen bytes, so a count
        // larger than that is a corrupt header rather than a real archive.
        if (file_count > data.size() / 8) {
            m_files.clear();
            m_total_size = 0;
            return false;
        }

        size_t cursor = static_cast<size_t>(ptr - data.data());
        for (uint64_t i = 0; i < file_count; ++i) {
            if (cursor >= data.size()) {
                m_files.clear(); m_total_size = 0; return false;
            }
            FileEntry entry;
            size_t consumed = 0;
            try {
                entry = FileEntry::deserialize(data.subspan(cursor), &consumed);
            } catch (const std::exception&) {
                m_files.clear(); m_total_size = 0; return false;
            }
            if (consumed == 0 || consumed > data.size() - cursor ||
                entry.filename.empty() ||
                entry.original_size > std::numeric_limits<uint64_t>::max() - m_total_size) {
                m_files.clear(); m_total_size = 0; return false;
            }
            const uint64_t    entry_size = entry.original_size;
            const std::string entry_name = entry.filename;
            auto [it, inserted] = m_files.emplace(entry_name, std::move(entry));
            if (!inserted) { m_files.clear(); m_total_size = 0; return false; }
            m_total_size += entry_size;
            cursor += consumed;
        }
        if (cursor != data.size()) {
            m_files.clear(); m_total_size = 0; return false;
        }

        uint64_t computed_hash = compute_directory_hash();
        if (computed_hash != expected_hash) {
            m_files.clear(); m_total_size = 0; return false;
        }
        m_directory_hash = computed_hash;
        return true;
    }

    void deserialize(const_byte_span data) {
        if (!deserialize_and_verify(data))
            throw std::runtime_error("Directory integrity check failed - possible tampering");
    }

    void update_chunk_map(const std::string& filename,
                          uint64_t enc_offset, uint64_t orig_offset) {
        std::unique_lock lock(m_mutex);
        auto it = m_files.find(filename);
        if (it != m_files.end()) {
            it->second.chunk_map.emplace_back(enc_offset, orig_offset);
            it->second.chunk_count++;
            m_directory_hash = compute_directory_hash();
        }
    }

    void clear() {
        std::unique_lock lock(m_mutex);
        m_files.clear();
        m_total_size     = 0;
        m_directory_hash = 0;
    }

    size_t file_count() const {
        std::shared_lock lock(m_mutex);
        return m_files.size();
    }
    uint64_t total_size() const {
        std::shared_lock lock(m_mutex);
        return m_total_size;
    }
    void set_directory_offset(uint64_t offset) {
        std::unique_lock lock(m_mutex);
        m_directory_offset = offset;
    }
    uint64_t directory_offset() const {
        std::shared_lock lock(m_mutex);
        return m_directory_offset;
    }
    uint64_t directory_hash() const {
        std::shared_lock lock(m_mutex);
        return m_directory_hash;
    }
    bool verify_integrity() const {
        std::shared_lock lock(m_mutex);
        return compute_directory_hash() == m_directory_hash;
    }
};

// ============================================================================
// FileEntry Implementation
// ============================================================================
inline std::vector<uint8_t> FileEntry::serialize() const {
    if (filename.size()      > UINT32_MAX ||
        original_path.size() > UINT32_MAX ||
        metadata.size()      > UINT32_MAX ||
        chunk_map.size()     > UINT32_MAX)
        throw std::length_error("FileEntry field exceeds serialization limit");

    std::vector<uint8_t> data;

    uint32_t name_len = static_cast<uint32_t>(filename.length());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&name_len),
                reinterpret_cast<const uint8_t*>(&name_len) + sizeof(name_len));
    data.insert(data.end(), filename.begin(), filename.end());

    uint32_t path_len = static_cast<uint32_t>(original_path.length());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&path_len),
                reinterpret_cast<const uint8_t*>(&path_len) + sizeof(path_len));
    data.insert(data.end(), original_path.begin(), original_path.end());

    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&original_size),
                reinterpret_cast<const uint8_t*>(&original_size) + sizeof(original_size));
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&encrypted_offset),
                reinterpret_cast<const uint8_t*>(&encrypted_offset) + sizeof(encrypted_offset));
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&encrypted_size),
                reinterpret_cast<const uint8_t*>(&encrypted_size) + sizeof(encrypted_size));
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&hash),
                reinterpret_cast<const uint8_t*>(&hash) + sizeof(hash));

    uint8_t mode_byte = static_cast<uint8_t>(stored_bit_mode);
    data.push_back(mode_byte);
    uint8_t access_byte = static_cast<uint8_t>(access_mode);
    data.push_back(access_byte);

    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&chunk_count),
                reinterpret_cast<const uint8_t*>(&chunk_count) + sizeof(chunk_count));

    uint32_t chunk_map_size = static_cast<uint32_t>(chunk_map.size());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&chunk_map_size),
                reinterpret_cast<const uint8_t*>(&chunk_map_size) + sizeof(chunk_map_size));
    for (const auto& [enc_off, orig_off] : chunk_map) {
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&enc_off),
                    reinterpret_cast<const uint8_t*>(&enc_off) + sizeof(enc_off));
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&orig_off),
                    reinterpret_cast<const uint8_t*>(&orig_off) + sizeof(orig_off));
    }

    auto time_val = timestamp.time_since_epoch().count();
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&time_val),
                reinterpret_cast<const uint8_t*>(&time_val) + sizeof(time_val));

    uint32_t meta_len = static_cast<uint32_t>(metadata.size());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&meta_len),
                reinterpret_cast<const uint8_t*>(&meta_len) + sizeof(meta_len));
    data.insert(data.end(), metadata.begin(), metadata.end());
    return data;
}

inline FileEntry FileEntry::deserialize(const_byte_span data, size_t* consumed) {
    if (consumed) *consumed = 0;
    if (data.empty()) throw std::runtime_error("Corrupt archive: empty directory entry");

    FileEntry entry;
    const uint8_t* ptr = data.data();
    const uint8_t* end = data.data() + data.size();

    // Every length in this structure comes from the file, so check it against what
    // is actually left before allocating anything with it.
    auto need = [&](size_t n) {
        if (static_cast<size_t>(end - ptr) < n)
            throw std::runtime_error("Corrupt archive: truncated directory entry");
    };

    need(sizeof(uint32_t));
    uint32_t name_len = read_pod<uint32_t>(ptr);
    need(name_len);
    entry.filename = std::string(reinterpret_cast<const char*>(ptr), name_len);
    ptr += name_len;

    need(sizeof(uint32_t));
    uint32_t path_len = read_pod<uint32_t>(ptr);
    need(path_len);
    entry.original_path = std::string(reinterpret_cast<const char*>(ptr), path_len);
    ptr += path_len;

    need(sizeof(uint64_t));
    entry.original_size = read_pod<uint64_t>(ptr);
    need(sizeof(uint64_t));
    entry.encrypted_offset = read_pod<uint64_t>(ptr);
    need(sizeof(uint64_t));
    entry.encrypted_size = read_pod<uint64_t>(ptr);
    need(sizeof(uint64_t));
    entry.hash = read_pod<uint64_t>(ptr);

    need(2);
    if (!is_valid_bit_width(*ptr))
        throw std::runtime_error("Invalid stored bit mode");
    entry.stored_bit_mode = static_cast<BitMode>(*ptr);
    ptr += 1;
    if (*ptr > static_cast<uint8_t>(FileAccessMode::PRIORITY_BASED))
        throw std::runtime_error("Invalid stored file access mode");
    entry.access_mode = static_cast<FileAccessMode>(*ptr);
    ptr += 1;

    need(sizeof(uint64_t));
    entry.chunk_count = read_pod<uint64_t>(ptr);

    need(sizeof(uint32_t));
    uint32_t chunk_map_size = read_pod<uint32_t>(ptr);
    constexpr size_t chunk_record_size = 2 * sizeof(uint64_t);
    if (static_cast<uint64_t>(chunk_map_size) >
        static_cast<uint64_t>((end - ptr) / chunk_record_size))
        throw std::runtime_error("Corrupt archive: invalid chunk map size");
    if (entry.chunk_count != chunk_map_size)
        throw std::runtime_error("Corrupt archive: inconsistent chunk count");

    need(static_cast<size_t>(chunk_map_size) * chunk_record_size);
    for (uint32_t i = 0; i < chunk_map_size; ++i) {
        uint64_t enc_off  = read_pod<uint64_t>(ptr);
        uint64_t orig_off = read_pod<uint64_t>(ptr);
        entry.chunk_map.emplace_back(enc_off, orig_off);
    }

    need(sizeof(int64_t));
    int64_t time_val = read_pod<int64_t>(ptr);
    entry.timestamp = std::chrono::system_clock::time_point(
        std::chrono::system_clock::duration(time_val));

    need(sizeof(uint32_t));
    uint32_t meta_len = read_pod<uint32_t>(ptr);
    need(meta_len);
    entry.metadata.assign(ptr, ptr + meta_len);
    ptr += meta_len;

    if (consumed) *consumed = static_cast<size_t>(ptr - data.data());
    return entry;
}
```

**End of h2.** Next: `container_t`, first half.

---

# h3 — container_t: storage, locking, bulk window, element access

> Fixes 2, 3, 4, 8 land here. Note the new `m_bulk_mutex`, `m_bulk_owner`, `bulk_owned_here()` and the public `bulk_guard`.

```cpp
// ============================================================================
// High-Performance Container with Nodes and Tags
// ============================================================================
class container_t {
private:
    struct node_t {
        uint8_t* data;
        size_t   size_bytes;
        size_t   capacity_bytes;
        size_t   element_count;
        BitMode  mode;
        std::string tag;
        uint64_t node_id;
        std::atomic<node_t*> next;
        std::atomic<node_t*> prev;
        std::atomic<bool>    reserved;

        node_t(size_t cap_bytes, uint64_t id,
               BitMode m = BitMode::BYTE, const std::string& t = "")
            : data(nullptr), size_bytes(0), capacity_bytes(cap_bytes),
              element_count(0), mode(m), tag(t), node_id(id),
              next(nullptr), prev(nullptr), reserved(false) {
            data = new uint8_t[capacity_bytes];
            std::memset(data, 0, capacity_bytes);
        }
        ~node_t() { delete[] data; }
        node_t(const node_t&) = delete;
        node_t& operator=(const node_t&) = delete;
    };

    std::atomic<node_t*>  m_head;
    std::atomic<node_t*>  m_tail;
    std::atomic<size_t>   m_total_elements;
    std::atomic<size_t>   m_total_bytes;
    std::atomic<size_t>   m_node_count;
    std::atomic<uint64_t> m_next_node_id;
    BitMode m_global_mode;
    size_t  m_bytes_per_element;

    mutable std::shared_mutex m_list_mutex;
    std::unordered_map<uint64_t, node_t*> m_node_map;
    mutable std::shared_mutex m_node_map_mutex;
    std::unordered_map<std::string, uint64_t> m_tag_to_node;
    mutable std::shared_mutex m_tag_mutex;

    // Bulk access window: operations read/write a flat element vector and pay the
    // locking and node lookup once per operation instead of once per element.
    //
    // FIX: the window used to be guarded only by an atomic flag while these
    // vectors were plain members, so two threads entering begin_bulk()
    // concurrently raced on them, and any thread could close another's window
    // through end_bulk()'s exchange(). The whole window is now covered by one
    // mutex, held from begin_bulk() until end_bulk(), and the fast path is
    // restricted to the thread that opened it. Everyone else falls back to the
    // locked node accessors, which remain correct (just slower).
    std::vector<uint64_t> m_bulk;
    std::vector<uint64_t> m_bulk_masks;          // only for mixed-width containers
    uint64_t m_bulk_uniform_mask = UINT64_MAX;   // fast path: one width everywhere
    bool     m_bulk_uniform      = true;
    std::atomic<bool> m_bulk_active{false};
    std::atomic<std::thread::id> m_bulk_owner{};
    std::mutex m_bulk_mutex;                     // held for the whole window

    bool bulk_owned_here() const {
        return m_bulk_active.load(std::memory_order_acquire) &&
               m_bulk_owner.load(std::memory_order_relaxed) == std::this_thread::get_id();
    }

    struct PositionCache {
        uint64_t last_element;
        node_t*  last_node;
        size_t   last_node_start_element;
        PositionCache()
            : last_element(0), last_node(nullptr), last_node_start_element(0) {}
        void invalidate() { last_node = nullptr; }
    };
    mutable PositionCache m_position_cache;
    mutable std::shared_mutex m_cache_mutex;

    // Lock-free element access used inside a bulk window. Mirrors get_element /
    // set_element bit-for-bit (MSB-first) but skips locking and node lookup.
    static uint64_t read_element_raw(const node_t* node, size_t offset) {
        size_t bits_per_elem = bit_mode_to_size(node->mode);
        size_t start_bit     = offset * bits_per_elem;
        size_t start_byte    = start_bit / 8;
        size_t bit_offset    = start_bit % 8;
        uint64_t value = 0;
        for (size_t i = 0; i < bits_per_elem; ++i) {
            size_t byte_idx     = start_byte + (bit_offset + i) / 8;
            size_t bit_in_byte  = (bit_offset + i) % 8;
            if (byte_idx >= node->size_bytes) break;
            uint8_t bit = static_cast<uint8_t>(
                (node->data[byte_idx] >> (7 - bit_in_byte)) & 1);
            value |= (static_cast<uint64_t>(bit) << (bits_per_elem - 1 - i));
        }
        return value;
    }

    static void write_element_raw(node_t* node, size_t offset, uint64_t value) {
        size_t bits_per_elem = bit_mode_to_size(node->mode);
        uint64_t max_val = (bits_per_elem >= 64)
                         ? UINT64_MAX : ((1ULL << bits_per_elem) - 1);
        value &= max_val;
        size_t start_bit  = offset * bits_per_elem;
        size_t start_byte = start_bit / 8;
        size_t bit_offset = start_bit % 8;
        for (size_t i = 0; i < bits_per_elem; ++i) {
            size_t byte_idx    = start_byte + (bit_offset + i) / 8;
            size_t bit_in_byte = (bit_offset + i) % 8;
            if (byte_idx >= node->size_bytes) break;
            uint8_t bit_value = static_cast<uint8_t>(
                (value >> (bits_per_elem - 1 - i)) & 1);
            uint8_t mask = static_cast<uint8_t>(1u << (7 - bit_in_byte));
            if (bit_value)
                node->data[byte_idx] = static_cast<uint8_t>(node->data[byte_idx] | mask);
            else
                node->data[byte_idx] = static_cast<uint8_t>(node->data[byte_idx] & ~mask);
        }
    }

    static bool wide_bit(const u128& v, size_t pos) {
        return pos >= 64 ? ((v.hi >> (pos - 64)) & 1u) != 0
                         : ((v.lo >> pos) & 1u) != 0;
    }

    // Any width 1..128, MSB-first, bit-identical to read_element_raw for <= 64.
    static u128 read_wide_raw(const node_t* node, size_t offset) {
        const size_t bits_per_elem = bit_mode_to_size(node->mode);
        const size_t start_bit     = offset * bits_per_elem;
        u128 value{};
        for (size_t i = 0; i < bits_per_elem; ++i) {
            const size_t bit_pos  = start_bit + i;
            const size_t byte_idx = bit_pos / 8;
            uint64_t bit = 0;
            if (byte_idx < node->size_bytes)
                bit = (node->data[byte_idx] >> (7 - bit_pos % 8)) & 1u;
            value = u128_or(u128_shl(value, 1), u128{0, bit});
        }
        return value;
    }

    static void write_wide_raw(node_t* node, size_t offset, u128 value) {
        const size_t bits_per_elem = bit_mode_to_size(node->mode);
        const size_t start_bit     = offset * bits_per_elem;
        for (size_t i = 0; i < bits_per_elem; ++i) {
            const size_t bit_pos  = start_bit + i;
            const size_t byte_idx = bit_pos / 8;
            if (byte_idx >= node->size_bytes) break;
            const uint8_t mask = static_cast<uint8_t>(1u << (7 - bit_pos % 8));
            if (wide_bit(value, bits_per_elem - 1 - i)) node->data[byte_idx] |= mask;
            else node->data[byte_idx] &= static_cast<uint8_t>(~mask);
        }
    }

    void link_node(node_t* node) {          // caller holds m_list_mutex (unique)
        node_t* tail = m_tail.load();
        if (!tail) { m_head = node; m_tail = node; }
        else { tail->next = node; node->prev = tail; m_tail = node; }
        add_node_to_maps(node);
        m_total_elements.fetch_add(node->element_count);
        m_total_bytes.fetch_add(node->size_bytes);
        m_node_count.fetch_add(1);
        invalidate_position_cache();
    }

    static void require_scalar_width(BitMode mode) {
        if (bit_mode_to_size(mode) > MAX_SCALAR_BITS)
            throw std::logic_error(
                "Element is wider than 64 bits: use the *_wide accessors");
    }

    // Lock order is always list -> map -> tag.
    void add_node_to_maps(node_t* node) {
        {
            std::unique_lock lock(m_node_map_mutex);
            m_node_map[node->node_id] = node;
        }
        if (!node->tag.empty()) {
            std::unique_lock lock(m_tag_mutex);
            m_tag_to_node[node->tag] = node->node_id;
        }
    }

    void remove_node_from_maps(node_t* node) {
        {
            std::unique_lock lock(m_node_map_mutex);
            m_node_map.erase(node->node_id);
        }
        if (!node->tag.empty()) {
            std::unique_lock lock(m_tag_mutex);
            m_tag_to_node.erase(node->tag);
        }
    }

    node_t* find_node_by_id(uint64_t id) const {
        std::shared_lock lock(m_node_map_mutex);
        auto it = m_node_map.find(id);
        return (it != m_node_map.end()) ? it->second : nullptr;
    }

    node_t* find_node_by_tag(const std::string& tag) const {
        std::shared_lock lock(m_tag_mutex);
        auto it = m_tag_to_node.find(tag);
        if (it == m_tag_to_node.end()) return nullptr;
        return find_node_by_id(it->second);
    }

    std::pair<node_t*, size_t> find_node_at_element(uint64_t absolute_element) const {
        {
            std::shared_lock cache_lock(m_cache_mutex);
            if (m_position_cache.last_node &&
                absolute_element >= m_position_cache.last_node_start_element &&
                absolute_element < m_position_cache.last_node_start_element +
                                   m_position_cache.last_node->element_count) {
                return {m_position_cache.last_node,
                        absolute_element - m_position_cache.last_node_start_element};
            }
        }
        size_t current_element = 0;
        node_t* node = m_head.load();
        while (node) {
            if (absolute_element < current_element + node->element_count) {
                std::unique_lock cache_lock(m_cache_mutex);
                m_position_cache.last_element             = absolute_element;
                m_position_cache.last_node                = node;
                m_position_cache.last_node_start_element  = current_element;
                return {node, absolute_element - current_element};
            }
            current_element += node->element_count;
            node = node->next.load();
        }
        return {nullptr, 0};
    }

    void invalidate_position_cache() {
        std::unique_lock lock(m_cache_mutex);
        m_position_cache.invalidate();
    }

    void pack_node_to_bytes(node_t* node) {
        if (!node) return;
        if (node->mode == BitMode::BYTE) return;
        if (bit_mode_to_size(node->mode) > 8)
            throw std::logic_error("pack_node_to_bytes only supports modes up to 8 bits");

        size_t bits_per_elem  = bit_mode_to_size(node->mode);
        size_t required_bytes = bits_to_bytes(node->element_count * bits_per_elem);

        if (required_bytes > node->capacity_bytes) {
            size_t new_cap = std::max(required_bytes, node->capacity_bytes * 2);
            uint8_t* new_data = new uint8_t[new_cap];
            std::memset(new_data, 0, new_cap);
            for (size_t i = 0; i < node->element_count; ++i) {
                uint64_t value = 0;
                size_t start_bit = i * bits_per_elem;
                for (size_t b = 0; b < bits_per_elem; ++b) {
                    size_t byte_idx    = (start_bit + b) / 8;
                    size_t bit_in_byte = 7 - ((start_bit + b) % 8);
                    if (byte_idx < node->size_bytes &&
                        (node->data[byte_idx] & (1 << bit_in_byte))) {
                        value |= (1ULL << (bits_per_elem - 1 - b));
                    }
                }
                if (i < required_bytes) new_data[i] = static_cast<uint8_t>(value);
            }
            delete[] node->data;
            node->data           = new_data;
            node->size_bytes     = required_bytes;
            node->capacity_bytes = new_cap;
        } else {
            std::vector<uint8_t> packed(required_bytes, 0);
            for (size_t i = 0; i < node->element_count; ++i) {
                uint64_t value = 0;
                size_t start_bit = i * bits_per_elem;
                for (size_t b = 0; b < bits_per_elem; ++b) {
                    size_t byte_idx    = (start_bit + b) / 8;
                    size_t bit_in_byte = 7 - ((start_bit + b) % 8);
                    if (byte_idx < node->size_bytes &&
                        (node->data[byte_idx] & (1 << bit_in_byte))) {
                        value |= (1ULL << (bits_per_elem - 1 - b));
                    }
                }
                if (i < packed.size()) packed[i] = static_cast<uint8_t>(value);
            }
            std::memcpy(node->data, packed.data(), required_bytes);
            node->size_bytes = required_bytes;
        }
        node->mode = BitMode::BYTE;
    }

    void unpack_node_to_mode(node_t* node, BitMode target_mode) {
        if (!node) return;
        if (target_mode == BitMode::BYTE) return;
        if (bit_mode_to_size(target_mode) > 8)
            throw std::logic_error("unpack_node_to_mode only supports modes up to 8 bits");

        size_t bits_per_elem  = bit_mode_to_size(target_mode);
        size_t required_bytes = bits_to_bytes(node->element_count * bits_per_elem);

        if (required_bytes > node->capacity_bytes) {
            size_t new_cap = std::max(required_bytes, node->capacity_bytes * 2);
            uint8_t* new_data = new uint8_t[new_cap];
            std::memset(new_data, 0, new_cap);
            for (size_t i = 0; i < node->element_count; ++i) {
                uint8_t value = (i < node->size_bytes) ? node->data[i] : 0;
                size_t start_bit = i * bits_per_elem;
                for (size_t b = 0; b < bits_per_elem; ++b) {
                    if (value & (1 << (bits_per_elem - 1 - b))) {
                        size_t bit_pos     = start_bit + b;
                        size_t byte_idx    = bit_pos / 8;
                        size_t bit_in_byte = 7 - (bit_pos % 8);
                        if (byte_idx < required_bytes)
                            new_data[byte_idx] |= (1 << bit_in_byte);
                    }
                }
            }
            delete[] node->data;
            node->data           = new_data;
            node->size_bytes     = required_bytes;
            node->capacity_bytes = new_cap;
        } else {
            std::vector<uint8_t> unpacked(required_bytes, 0);
            for (size_t i = 0; i < node->element_count; ++i) {
                uint8_t value = (i < node->size_bytes) ? node->data[i] : 0;
                size_t start_bit = i * bits_per_elem;
                for (size_t b = 0; b < bits_per_elem; ++b) {
                    if (value & (1 << (bits_per_elem - 1 - b))) {
                        size_t bit_pos     = start_bit + b;
                        size_t byte_idx    = bit_pos / 8;
                        size_t bit_in_byte = 7 - (bit_pos % 8);
                        if (byte_idx < unpacked.size())
                            unpacked[byte_idx] |= (1 << bit_in_byte);
                    }
                }
            }
            std::memcpy(node->data, unpacked.data(), required_bytes);
            node->size_bytes = required_bytes;
        }
        node->mode = target_mode;
    }

public:
    container_t(size_t chunk_size = 4096, BitMode mode = BitMode::BYTE)
        : m_head(nullptr), m_tail(nullptr),
          m_total_elements(0), m_total_bytes(0), m_node_count(0),
          m_next_node_id(0), m_global_mode(mode),
          m_bytes_per_element(std::max<size_t>(1, bits_to_bytes(bit_mode_to_size(mode)))) {
        (void)chunk_size;   // nodes grow on demand; kept for API compatibility
        if (!is_valid_bit_width(bit_mode_to_size(mode)))
            throw std::invalid_argument("container_t: bit width must be 1..128");
    }

    ~container_t() { clear(); }

    container_t(const container_t&) = delete;
    container_t& operator=(const container_t&) = delete;

    // Moving a container while a bulk window is open on it is undefined; the
    // window guard keeps windows short and exception-safe so this cannot happen
    // in normal use.
    container_t(container_t&& other) noexcept
        : m_head(other.m_head.load()), m_tail(other.m_tail.load()),
          m_total_elements(other.m_total_elements.load()),
          m_total_bytes(other.m_total_bytes.load()),
          m_node_count(other.m_node_count.load()),
          m_next_node_id(other.m_next_node_id.load()),
          m_global_mode(other.m_global_mode),
          m_bytes_per_element(other.m_bytes_per_element) {
        {
            std::unique_lock lock(other.m_node_map_mutex);
            m_node_map = std::move(other.m_node_map);
            other.m_node_map.clear();
        }
        {
            std::unique_lock lock(other.m_tag_mutex);
            m_tag_to_node = std::move(other.m_tag_to_node);
            other.m_tag_to_node.clear();
        }
        other.m_head = nullptr; other.m_tail = nullptr;
        other.m_total_elements = 0; other.m_total_bytes = 0;
        other.m_node_count = 0;
    }

    container_t& operator=(container_t&& other) noexcept {
        if (this != &other) {
            clear();
            m_head              = other.m_head.load();
            m_tail              = other.m_tail.load();
            m_total_elements    = other.m_total_elements.load();
            m_total_bytes       = other.m_total_bytes.load();
            m_node_count        = other.m_node_count.load();
            m_next_node_id      = other.m_next_node_id.load();
            m_global_mode       = other.m_global_mode;
            m_bytes_per_element = other.m_bytes_per_element;
            {
                std::unique_lock lock(other.m_node_map_mutex);
                m_node_map = std::move(other.m_node_map);
                other.m_node_map.clear();
            }
            {
                std::unique_lock lock(other.m_tag_mutex);
                m_tag_to_node = std::move(other.m_tag_to_node);
                other.m_tag_to_node.clear();
            }
            other.m_head = nullptr; other.m_tail = nullptr;
            other.m_total_elements = 0; other.m_total_bytes = 0;
            other.m_node_count = 0;
        }
        return *this;
    }

    // Deep copy (copy construction / assignment are deleted for performance).
    // Snapshots the source under its lock, then rebuilds nodes with their
    // per-node bit modes, tags and element counts preserved.
    void copy_from(const container_t& other) {
        if (this == &other) return;
        struct node_snapshot {
            std::vector<uint8_t> bytes;
            BitMode mode;
            std::string tag;
            size_t element_count;
        };
        std::vector<node_snapshot> snap;
        {
            std::shared_lock lock(other.m_list_mutex);
            snap.reserve(other.m_node_count.load());
            for (node_t* src = other.m_head.load(); src != nullptr;
                 src = src->next.load()) {
                node_snapshot s;
                s.bytes.assign(src->data, src->data + src->size_bytes);
                s.mode          = src->mode;
                s.tag           = src->tag;
                s.element_count = src->element_count;
                snap.push_back(std::move(s));
            }
        }
        const BitMode new_global_mode       = other.m_global_mode;
        const size_t  new_bytes_per_element = other.m_bytes_per_element;

        clear();
        m_global_mode       = new_global_mode;
        m_bytes_per_element = new_bytes_per_element;

        std::unique_lock lock(m_list_mutex);
        for (auto& s : snap) {
            node_t* node = new node_t(
                std::max<size_t>(s.bytes.size(), m_bytes_per_element * 64),
                m_next_node_id++, s.mode, s.tag);
            if (!s.bytes.empty())
                std::memcpy(node->data, s.bytes.data(), s.bytes.size());
            node->size_bytes    = s.bytes.size();
            node->element_count = s.element_count;
            node_t* tail = m_tail.load();
            if (!tail) { m_head = node; m_tail = node; }
            else { tail->next = node; node->prev = tail; m_tail = node; }
            add_node_to_maps(node);
            m_total_elements.fetch_add(node->element_count);
            m_total_bytes.fetch_add(node->size_bytes);
            m_node_count.fetch_add(1);
        }
        invalidate_position_cache();
    }

    container_t clone() const {
        container_t copy(4096, m_global_mode);
        copy.copy_from(*this);
        return copy;
    }

    // ========================================================================
    // Element Access
    // ========================================================================

    // ---- bulk window -------------------------------------------------------
    // The window mutex is acquired here and released in end_bulk(); concurrent
    // windows serialize instead of racing on the shared vectors. Always pair
    // the two calls, preferably through bulk_guard below.
    void begin_bulk() {
        m_bulk_mutex.lock();
        try {
            std::shared_lock lock(m_list_mutex);
            m_bulk.clear();
            m_bulk_masks.clear();
            m_bulk.reserve(m_total_elements.load());

            // Single-width containers are the normal case; skip the per-element
            // mask array entirely for them.
            bool     first  = true;
            uint64_t uniform = UINT64_MAX;
            bool     uniform_ok = true;
            for (node_t* node = m_head.load(); node != nullptr;
                 node = node->next.load()) {
                size_t bits = bit_mode_to_size(node->mode);
                if (bits > MAX_SCALAR_BITS) {
                    m_bulk.clear();
                    require_scalar_width(node->mode);
                }
                uint64_t mask = (bits >= 64) ? UINT64_MAX : ((1ULL << bits) - 1);
                if (first) { uniform = mask; first = false; }
                else if (mask != uniform) { uniform_ok = false; }
                for (size_t e = 0; e < node->element_count; ++e)
                    m_bulk.push_back(read_element_raw(node, e));
            }
            m_bulk_uniform      = uniform_ok;
            m_bulk_uniform_mask = uniform;

            if (!uniform_ok) {
                m_bulk_masks.reserve(m_bulk.size());
                for (node_t* node = m_head.load(); node != nullptr;
                     node = node->next.load()) {
                    size_t bits = bit_mode_to_size(node->mode);
                    uint64_t mask = (bits >= 64) ? UINT64_MAX : ((1ULL << bits) - 1);
                    for (size_t e = 0; e < node->element_count; ++e)
                        m_bulk_masks.push_back(mask);
                }
            }
            m_bulk_owner.store(std::this_thread::get_id(), std::memory_order_relaxed);
            m_bulk_active.store(true, std::memory_order_release);
        } catch (...) {
            m_bulk_mutex.unlock();
            throw;
        }
        // m_bulk_mutex stays locked until end_bulk().
    }

    void end_bulk() {
        // No window open: nothing to write back and nothing to release. A stray
        // call must never unlock a mutex it does not own.
        if (!m_bulk_active.load(std::memory_order_acquire)) return;
        if (m_bulk_owner.load(std::memory_order_relaxed) != std::this_thread::get_id())
            throw std::logic_error("end_bulk must run on the thread that opened the window");
        try {
            std::unique_lock lock(m_list_mutex);
            size_t idx = 0;
            for (node_t* node = m_head.load();
                 node != nullptr && idx < m_bulk.size();
                 node = node->next.load()) {
                for (size_t e = 0; e < node->element_count && idx < m_bulk.size();
                     ++e, ++idx) {
                    write_element_raw(node, e, m_bulk[idx]);
                }
            }
            invalidate_position_cache();
            m_bulk_active.store(false, std::memory_order_release);
        } catch (...) {
            m_bulk_active.store(false, std::memory_order_release);
            m_bulk_mutex.unlock();
            throw;
        }
        m_bulk_mutex.unlock();
    }

    // FIX: a throw between begin_bulk() and end_bulk() used to leave the window
    // open forever, deadlocking every later operation. The cipher pipeline uses
    // this guard so the window always closes.
    struct bulk_guard {
        container_t& c;
        explicit bulk_guard(container_t& target) : c(target) { c.begin_bulk(); }
        ~bulk_guard() { try { c.end_bulk(); } catch (...) {} }
        bulk_guard(const bulk_guard&) = delete;
        bulk_guard& operator=(const bulk_guard&) = delete;
    };

    // Kept small so the common in-bulk call inlines to a compare and a load.
    uint64_t get_element(uint64_t element_index) const {
        if (bulk_owned_here())
            return (element_index < m_bulk.size()) ? m_bulk[element_index] : 0;
        return get_element_locked(element_index);
    }

    uint64_t get_element_locked(uint64_t element_index) const {
        std::shared_lock lock(m_list_mutex);
        auto [node, offset] = find_node_at_element(element_index);
        if (!node) return 0;
        require_scalar_width(node->mode);
        return read_element_raw(node, offset);
    }

    void set_element(uint64_t element_index, uint64_t value) {
        if (bulk_owned_here()) {
            if (element_index < m_bulk.size()) {
                m_bulk[element_index] = value &
                    (m_bulk_uniform ? m_bulk_uniform_mask
                                    : m_bulk_masks[element_index]);
            }
            return;
        }
        set_element_locked(element_index, value);
    }

    void set_element_locked(uint64_t element_index, uint64_t value) {
        std::unique_lock lock(m_list_mutex);
        auto [node, offset] = find_node_at_element(element_index);
        if (!node) return;
        require_scalar_width(node->mode);

        size_t bits_per_elem = bit_mode_to_size(node->mode);
        uint64_t max_val = (bits_per_elem >= 64)
                         ? UINT64_MAX : ((1ULL << bits_per_elem) - 1);
        value &= max_val;

        size_t start_bit  = offset * bits_per_elem;
        size_t start_byte = start_bit / 8;
        size_t bit_offset = start_bit % 8;
        size_t grew_by    = 0;

        for (size_t i = 0; i < bits_per_elem; ++i) {
            size_t byte_idx    = start_byte + (bit_offset + i) / 8;
            size_t bit_in_byte = (bit_offset + i) % 8;
            if (byte_idx >= node->size_bytes) {
                size_t new_size = std::max(node->size_bytes, byte_idx + 1);
                if (new_size > node->capacity_bytes) {
                    size_t new_cap = std::max(new_size, node->capacity_bytes * 2);
                    uint8_t* new_data = new uint8_t[new_cap];
                    std::memcpy(new_data, node->data, node->size_bytes);
                    std::memset(new_data + node->size_bytes, 0,
                                new_cap - node->size_bytes);
                    delete[] node->data;
                    node->data           = new_data;
                    node->capacity_bytes = new_cap;
                }
                // FIX: the node used to grow here without m_total_bytes being
                // updated, so total_bytes() and to_bytes() under-reported.
                grew_by         = new_size - node->size_bytes;
                node->size_bytes = new_size;
            }
            uint8_t bit_value = (value >> (bits_per_elem - 1 - i)) & 1;
            uint8_t mask = (1u << (7 - bit_in_byte));
            if (bit_value) node->data[byte_idx] |= mask;
            else           node->data[byte_idx] &= ~mask;
        }
        if (grew_by) m_total_bytes.fetch_add(grew_by);
        invalidate_position_cache();
    }

    // ---- wide (1..128 bit) element access ----------------------------------
    u128 get_element_wide(uint64_t element_index) const {
        if (m_bulk_active.load(std::memory_order_relaxed))
            throw std::logic_error("get_element_wide is not available inside a bulk window");
        std::shared_lock lock(m_list_mutex);
        auto [node, offset] = find_node_at_element(element_index);
        if (!node) return {};
        return read_wide_raw(node, offset);
    }

    void set_element_wide(uint64_t element_index, u128 value) {
        if (m_bulk_active.load(std::memory_order_relaxed))
            throw std::logic_error("set_element_wide is not available inside a bulk window");
        std::unique_lock lock(m_list_mutex);
        auto [node, offset] = find_node_at_element(element_index);
        if (!node) return;
        const size_t bits = bit_mode_to_size(node->mode);
        if ((offset + 1) * bits > node->size_bytes * 8)
            throw std::out_of_range("set_element_wide: element lies beyond the node's storage");
        write_wide_raw(node, offset, u128_and(value, width_mask128(bits)));
    }

    // Byte access is over the packed storage stream (the bytes to_bytes()
    // returns), independent of the element width.
    uint8_t get_byte(size_t position) const {
        if (m_bulk_active.load(std::memory_order_relaxed))
            throw std::logic_error("get_byte is not available inside a bulk window");
        std::shared_lock lock(m_list_mutex);
        for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
            if (position < node->size_bytes) return node->data[position];
            position -= node->size_bytes;
        }
        return 0;
    }

    void set_byte(size_t position, uint8_t value) {
        if (m_bulk_active.load(std::memory_order_relaxed))
            throw std::logic_error("set_byte is not available inside a bulk window");
        std::unique_lock lock(m_list_mutex);
        for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
            if (position < node->size_bytes) { node->data[position] = value; return; }
            position -= node->size_bytes;
        }
    }
```

**End of h3 — the class is still open.** h4 continues directly inside `container_t`.

---

# h4 — container_t: appends, insertion, tags, snapshots, utilities

> Fixes 5, 6, 7 land here.

```cpp
    // ========================================================================
    // Bulk Append Operations
    // ========================================================================
    void append_elements(const uint64_t* elements, size_t count,
                         const std::string& tag = "") {
        if (!elements || count == 0) return;
        require_scalar_width(m_global_mode);
        std::unique_lock lock(m_list_mutex);

        const size_t bits_per_elem = bit_mode_to_size(m_global_mode);
        if (count > (std::numeric_limits<size_t>::max() - 7) / bits_per_elem)
            throw std::length_error("append_elements: element count is too large");
        const size_t bytes_needed = bits_to_bytes(count * bits_per_elem);

        node_t* node = new node_t(std::max(bytes_needed, m_bytes_per_element * 64),
                                  m_next_node_id++, m_global_mode, tag);
        node->element_count = count;

        if (bits_per_elem % 8 == 0) {
            // Whole-byte widths only; every other width takes the bit-exact path
            // below. Most-significant byte first: get_element()/set_element()
            // address bits MSB-first.
            size_t bytes_per_elem = bits_per_elem / 8;
            for (size_t i = 0; i < count; ++i) {
                for (size_t b = 0; b < bytes_per_elem; ++b) {
                    node->data[i * bytes_per_elem + b] = static_cast<uint8_t>(
                        (elements[i] >> ((bytes_per_elem - 1 - b) * 8)) & 0xFF);
                }
            }
            node->size_bytes = count * bytes_per_elem;
        } else {
            std::vector<uint8_t> packed(bytes_needed, 0);
            for (size_t i = 0; i < count; ++i) {
                size_t start_bit = i * bits_per_elem;
                for (size_t b = 0; b < bits_per_elem; ++b) {
                    if (elements[i] & (1ULL << (bits_per_elem - 1 - b))) {
                        size_t bit_pos     = start_bit + b;
                        size_t byte_idx    = bit_pos / 8;
                        size_t bit_in_byte = 7 - (bit_pos % 8);
                        if (byte_idx < packed.size())
                            packed[byte_idx] |= (1 << bit_in_byte);
                    }
                }
            }
            std::memcpy(node->data, packed.data(), bytes_needed);
            node->size_bytes = bytes_needed;
        }

        node_t* tail = m_tail.load();
        if (!tail) { m_head = node; m_tail = node; }
        else { tail->next = node; node->prev = tail; m_tail = node; }
        add_node_to_maps(node);
        m_total_elements.fetch_add(count);
        m_total_bytes.fetch_add(node->size_bytes);
        m_node_count.fetch_add(1);
        invalidate_position_cache();
    }

    // Any width 1..128.
    void append_elements_wide(const u128* elements, size_t count,
                              const std::string& tag = "") {
        if (!elements || count == 0) return;
        std::unique_lock lock(m_list_mutex);
        const size_t bits = bit_mode_to_size(m_global_mode);
        if (count > (std::numeric_limits<size_t>::max() - 7) / bits)
            throw std::length_error("append_elements_wide: element count is too large");
        const size_t bytes_needed = bits_to_bytes(count * bits);

        node_t* node = new node_t(std::max(bytes_needed, m_bytes_per_element * 64),
                                  m_next_node_id++, m_global_mode, tag);
        node->element_count = count;
        node->size_bytes    = bytes_needed;
        const u128 mask = width_mask128(bits);
        for (size_t i = 0; i < count; ++i)
            write_wide_raw(node, i, u128_and(elements[i], mask));
        link_node(node);
    }

    // `count` zero elements at the container's width.
    void append_zero_elements(size_t count, const std::string& tag = "") {
        if (count == 0) return;
        std::unique_lock lock(m_list_mutex);
        const size_t bits = bit_mode_to_size(m_global_mode);
        if (count > (std::numeric_limits<size_t>::max() - 7) / bits)
            throw std::length_error("append_zero_elements: element count is too large");
        const size_t bytes_needed = bits_to_bytes(count * bits);
        node_t* node = new node_t(std::max(bytes_needed, m_bytes_per_element * 64),
                                  m_next_node_id++, m_global_mode, tag);
        node->element_count = count;
        node->size_bytes    = bytes_needed;
        link_node(node);
    }

    void append_element(uint64_t element, const std::string& tag = "") {
        append_elements(&element, 1, tag);
    }

    void append_bytes(const uint8_t* bytes, size_t byte_count,
                      const std::string& tag = "") {
        if (!bytes || byte_count == 0) return;
        std::unique_lock lock(m_list_mutex);

        // Honour the container's global bit mode.
        const size_t bits = bit_mode_to_size(m_global_mode);
        if (byte_count > (std::numeric_limits<size_t>::max() - (bits - 1)) / 8)
            throw std::length_error("append_bytes: input is too large");
        const size_t total_bits = byte_count * 8;
        const size_t elements   = (total_bits + bits - 1) / bits;
        if (elements > (std::numeric_limits<size_t>::max() - 7) / bits)
            throw std::length_error("append_bytes: packed size overflows size_t");
        const size_t stored_bytes = bits_to_bytes(elements * bits);

        node_t* node = new node_t(std::max(stored_bytes, m_bytes_per_element * 64),
                                  m_next_node_id++, m_global_mode, tag);
        node->element_count = elements;
        std::memcpy(node->data, bytes, byte_count);
        if (stored_bytes > byte_count)
            std::memset(node->data + byte_count, 0, stored_bytes - byte_count);
        node->size_bytes = stored_bytes;
        node->mode       = m_global_mode;

        node_t* tail = m_tail.load();
        if (!tail) { m_head = node; m_tail = node; }
        else { tail->next = node; node->prev = tail; m_tail = node; }
        add_node_to_maps(node);
        m_total_elements.fetch_add(elements);
        m_total_bytes.fetch_add(stored_bytes);
        m_node_count.fetch_add(1);
        invalidate_position_cache();
    }

    void append_packed_bytes(const uint8_t* bytes, size_t byte_count,
                             size_t element_count, const std::string& tag = "") {
        const size_t bits = bit_mode_to_size(m_global_mode);
        if (!is_valid_bit_width(bits))
            throw std::invalid_argument("Packed element widths must be between 1 and 128 bits");
        if (element_count > std::numeric_limits<size_t>::max() / bits)
            throw std::length_error("Packed element count is too large");
        const size_t required_bytes = bits_to_bytes(element_count * bits);
        if (required_bytes != byte_count || (byte_count != 0 && !bytes))
            throw std::invalid_argument("Packed byte count does not match the element count");
        if (element_count == 0) return;

        std::unique_lock lock(m_list_mutex);
        node_t* node = new node_t(std::max(required_bytes, m_bytes_per_element * 64),
                                  m_next_node_id++, m_global_mode, tag);
        std::memcpy(node->data, bytes, required_bytes);
        node->element_count = element_count;
        node->size_bytes    = required_bytes;
        node->mode          = m_global_mode;

        node_t* tail = m_tail.load();
        if (!tail) { m_head = node; m_tail = node; }
        else { tail->next = node; node->prev = tail; m_tail = node; }
        add_node_to_maps(node);
        m_total_elements.fetch_add(element_count);
        m_total_bytes.fetch_add(required_bytes);
        m_node_count.fetch_add(1);
        invalidate_position_cache();
    }

    // ========================================================================
    // Insertion API (arbitrary point insertion)
    // ========================================================================
    // Inserts `count` elements so that the first lands at `element_offset`;
    // element_offset >= element_count() appends. Existing node boundaries,
    // per-node widths and tags are preserved: a node straddling the insertion
    // point is split (left part keeps its tag, right part is untagged) and the
    // new elements form their own node carrying `tag`. Strong exception
    // guarantee: if anything throws, the container is unchanged.
    void insert_elements(size_t element_offset, const uint64_t* elements,
                         size_t count, const std::string& tag = "") {
        if (!elements || count == 0) return;
        if (m_bulk_active.load(std::memory_order_acquire))
            throw std::logic_error("insert_elements is not available inside a bulk window");
        require_scalar_width(m_global_mode);

        container_t piece(4096, m_global_mode);
        piece.append_elements(elements, count, tag);
        const segment_snapshot inserted = piece.snapshot_segments().front();

        auto make_segment = [](BitMode mode, const uint64_t* values, size_t n,
                               const std::string& node_tag) {
            container_t tmp(4096, mode);
            tmp.append_elements(values, n, node_tag);
            return tmp.snapshot_segments().front();
        };

        std::vector<segment_snapshot> segments = snapshot_segments();
        std::vector<segment_snapshot> out;
        out.reserve(segments.size() + 2);

        size_t remaining = element_offset;
        bool   placed    = false;
        for (auto& seg : segments) {
            if (placed) { out.push_back(std::move(seg)); continue; }
            if (remaining == 0) {                     // exactly on a node boundary
                out.push_back(inserted);
                placed = true;
                out.push_back(std::move(seg));
                continue;
            }
            if (remaining >= seg.element_count) {     // insertion point is further on
                remaining -= seg.element_count;
                out.push_back(std::move(seg));
                continue;
            }
            // Insertion point is inside this node: split it.
            require_scalar_width(seg.mode);
            container_t whole(4096, seg.mode);
            whole.restore_segments({seg}, seg.mode);
            const std::vector<uint64_t> values = whole.to_elements();
            out.push_back(make_segment(seg.mode, values.data(), remaining, seg.tag));
            out.push_back(inserted);
            out.push_back(make_segment(seg.mode, values.data() + remaining,
                                       values.size() - remaining, std::string()));
            placed = true;
        }
        if (!placed) out.push_back(inserted);
        restore_segments(out, m_global_mode);
    }

    void insert_element(size_t element_offset, uint64_t element,
                        const std::string& tag = "") {
        insert_elements(element_offset, &element, 1, tag);
    }

    // Byte-stream insertion. Offsets and lengths are expressed in bytes of the
    // packed stream (the layout to_bytes() returns), so they must cover a whole
    // number of elements of the current width.
    void insert_bytes(size_t byte_offset, const uint8_t* bytes, size_t byte_count,
                      const std::string& tag = "") {
        if (!bytes || byte_count == 0) return;
        require_scalar_width(m_global_mode);
        const size_t bits = bit_mode_to_size(m_global_mode);
        constexpr size_t limit = std::numeric_limits<size_t>::max() / 8;
        if (byte_count > limit || byte_offset > limit)
            throw std::length_error("insert_bytes: offset or length is too large");
        const size_t offset_bits = byte_offset * 8;
        const size_t count_bits  = byte_count * 8;
        if (offset_bits % bits != 0 || count_bits % bits != 0)
            throw std::invalid_argument(
                "insert_bytes: offset and length must cover whole elements "
                "of the current bit width");
        container_t piece(4096, m_global_mode);
        piece.append_bytes(bytes, byte_count);
        const std::vector<uint64_t> elements = piece.to_elements();
        insert_elements(offset_bits / bits, elements.data(), elements.size(), tag);
    }

    // ========================================================================
    // Tag Management
    // ========================================================================
    // FIX: node->tag used to be written under m_tag_mutex alone while
    // snapshot_segments() read it under m_list_mutex. Take the list lock first
    // so the lock order stays list -> map -> tag everywhere.
    void tag_node(const std::string& tag, uint64_t node_id) {
        std::unique_lock list_lock(m_list_mutex);
        node_t* node = find_node_by_id(node_id);
        if (!node) return;
        std::unique_lock lock(m_tag_mutex);
        if (!node->tag.empty()) m_tag_to_node.erase(node->tag);
        node->tag = tag;
        if (!tag.empty()) m_tag_to_node[tag] = node_id;
    }

    void tag_current_node(const std::string& tag) {
        std::shared_lock list_lock(m_list_mutex);
        node_t* tail = m_tail.load();
        const uint64_t id = tail ? tail->node_id : 0;
        const bool have   = tail != nullptr;
        list_lock.unlock();
        if (have) tag_node(tag, id);
    }

    node_t* get_node_by_tag(const std::string& tag) const {
        return find_node_by_tag(tag);
    }

    std::vector<uint64_t> read_tagged_chunk(const std::string& tag) const {
        node_t* node = find_node_by_tag(tag);
        if (!node) return {};
        // FIX: this read used to run with no list lock at all.
        std::shared_lock lock(m_list_mutex);
        require_scalar_width(node->mode);
        std::vector<uint64_t> result(node->element_count);
        for (size_t i = 0; i < node->element_count; ++i)
            result[i] = read_element_raw(node, i);
        return result;
    }

    // ========================================================================
    // Node Operations
    // ========================================================================
    void set_node_mode(uint64_t node_id, BitMode mode) {
        std::unique_lock lock(m_list_mutex);
        node_t* node = find_node_by_id(node_id);
        if (!node) return;
        if (node->mode == mode) return;
        if (mode == BitMode::BYTE) pack_node_to_bytes(node);
        else                       unpack_node_to_mode(node, mode);
    }

    void set_node_mode_by_tag(const std::string& tag, BitMode mode) {
        node_t* node = find_node_by_tag(tag);
        if (node) set_node_mode(node->node_id, mode);
    }

    void collapse_node(uint64_t node_id) {
        std::unique_lock lock(m_list_mutex);
        node_t* node = find_node_by_id(node_id);
        if (node && node->mode != BitMode::BYTE) pack_node_to_bytes(node);
    }

    void collapse_all() {
        std::unique_lock lock(m_list_mutex);
        node_t* node = m_head.load();
        while (node) {
            if (node->mode != BitMode::BYTE) pack_node_to_bytes(node);
            node = node->next.load();
        }
    }

    // ========================================================================
    // Utility Methods
    // ========================================================================
    struct segment_snapshot {
        BitMode mode = BitMode::BYTE;
        size_t  element_count = 0;
        std::string tag;
        std::vector<uint8_t> bytes;
    };

    // Preserve node boundaries, per-node widths, tags and padding bytes.
    // StealthGrowth uses this snapshot so its inverse can reconstruct the
    // exact logical container layout, including non-byte-aligned modes.
    std::vector<segment_snapshot> snapshot_segments() const {
        if (m_bulk_active.load(std::memory_order_acquire))
            throw std::logic_error("snapshot_segments is not available inside a bulk window");
        std::shared_lock lock(m_list_mutex);
        std::vector<segment_snapshot> result;
        result.reserve(m_node_count.load());
        for (node_t* node = m_head.load(); node; node = node->next.load()) {
            segment_snapshot item;
            item.mode          = node->mode;
            item.element_count = node->element_count;
            item.tag           = node->tag;
            item.bytes.assign(node->data, node->data + node->size_bytes);
            result.push_back(std::move(item));
        }
        return result;
    }

    void restore_segments(const std::vector<segment_snapshot>& segments,
                          BitMode global_mode) {
        if (m_bulk_active.load(std::memory_order_acquire))
            throw std::logic_error("restore_segments is not available inside a bulk window");
        if (!is_valid_bit_width(bit_mode_to_size(global_mode)))
            throw std::invalid_argument("restore_segments: invalid global bit mode");

        // Validate the complete snapshot before mutating this container.
        for (const auto& item : segments) {
            const size_t bits = bit_mode_to_size(item.mode);
            if (!is_valid_bit_width(bits))
                throw std::invalid_argument("restore_segments: invalid node bit mode");
            if (item.element_count > (std::numeric_limits<size_t>::max() - 7) / bits)
                throw std::length_error("restore_segments: element count overflow");
            const size_t minimum_bytes = bits_to_bytes(item.element_count * bits);
            if (item.bytes.size() < minimum_bytes)
                throw std::runtime_error("restore_segments: truncated node bytes");
        }

        container_t rebuilt(4096, global_mode);
        {
            std::unique_lock lock(rebuilt.m_list_mutex);
            for (const auto& item : segments) {
                const size_t capacity = std::max(item.bytes.size(),
                                                 rebuilt.m_bytes_per_element * 64);
                node_t* node = new node_t(capacity, rebuilt.m_next_node_id++,
                                          item.mode, item.tag);
                node->element_count = item.element_count;
                node->size_bytes    = item.bytes.size();
                if (!item.bytes.empty())
                    std::memcpy(node->data, item.bytes.data(), item.bytes.size());
                rebuilt.link_node(node);
            }
        }
        *this = std::move(rebuilt);
    }

    size_t element_count() const { return m_total_elements.load(); }
    size_t total_bytes()   const { return m_total_bytes.load(); }
    size_t node_count()    const { return m_node_count.load(); }
    BitMode global_mode()  const { return m_global_mode; }

    std::vector<uint8_t> to_bytes() const {
        std::shared_lock lock(m_list_mutex);
        std::vector<uint8_t> result;
        result.reserve(m_total_bytes.load());
        node_t* node = m_head.load();
        while (node) {
            result.insert(result.end(), node->data, node->data + node->size_bytes);
            node = node->next.load();
        }
        return result;
    }

    std::vector<uint64_t> to_elements() const {
        // Avoid recursively acquiring m_list_mutex through get_element().
        std::shared_lock lock(m_list_mutex);
        std::vector<uint64_t> result;
        result.reserve(m_total_elements.load());
        for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
            require_scalar_width(node->mode);
            for (size_t i = 0; i < node->element_count; ++i)
                result.push_back(read_element_raw(node, i));
        }
        return result;
    }

    void clear() {
        std::unique_lock lock(m_list_mutex);
        node_t* curr = m_head.load();
        while (curr) {
            node_t* next = curr->next.load();
            delete curr;
            curr = next;
        }
        m_head = nullptr;
        m_tail = nullptr;
        m_total_elements = 0;
        m_total_bytes    = 0;
        m_node_count     = 0;
        m_next_node_id   = 0;
        {
            std::unique_lock map_lock(m_node_map_mutex);
            m_node_map.clear();
        }
        {
            std::unique_lock tag_lock(m_tag_mutex);
            m_tag_to_node.clear();
        }
        invalidate_position_cache();
    }

    void resize(size_t new_byte_size) {
        const size_t current = total_bytes();
        if (new_byte_size <= current) return;
        const size_t bits = bit_mode_to_size(m_global_mode);
        append_zero_elements(((new_byte_size - current) * 8 + bits - 1) / bits);
    }

    // Re-view the whole container at another element width without copying.
    // Valid when one width is a multiple of the other (e.g. 128 <-> 64): storage
    // is packed MSB-first, so the bytes are identical and only the element
    // boundaries move.
    void reinterpret_width(BitMode new_mode) {
        if (m_bulk_active.load(std::memory_order_relaxed))
            throw std::logic_error("reinterpret_width is not available inside a bulk window");
        const size_t old_bits = bit_mode_to_size(m_global_mode);
        const size_t new_bits = bit_mode_to_size(new_mode);
        if (!is_valid_bit_width(new_bits))
            throw std::invalid_argument("reinterpret_width: bit width must be 1..128");
        if (old_bits == new_bits) return;

        const size_t big = std::max(old_bits, new_bits);
        const size_t small = std::min(old_bits, new_bits);
        if (big % small != 0)
            throw std::invalid_argument("reinterpret_width: widths must divide each other");

        std::unique_lock lock(m_list_mutex);
        for (node_t* n = m_head.load(); n; n = n->next.load()) {
            if (n->mode != m_global_mode)
                throw std::logic_error("reinterpret_width: mixed-width container");
            if ((n->element_count * old_bits) % new_bits != 0)
                throw std::logic_error("reinterpret_width: node does not split into whole elements");
        }
        size_t total = 0;
        for (node_t* n = m_head.load(); n; n = n->next.load()) {
            n->element_count = n->element_count * old_bits / new_bits;
            n->mode          = new_mode;
            total += n->element_count;
        }
        m_total_elements    = total;
        m_global_mode       = new_mode;
        m_bytes_per_element = std::max<size_t>(1, bits_to_bytes(new_bits));
        invalidate_position_cache();
    }
};  // end container_t
```

**End of h4 — `container_t` is now closed.**

---

# h5 — StealthStorage and the bidirectional PRNG

> Fix 9 lands in `blend_into_container`.

```cpp
// ============================================================================
// Stealth Storage with Numeric Hash Integrity and Proper Insertion
// ============================================================================
class StealthStorage {
private:
    std::vector<uint8_t> m_integrity_hash;
    std::vector<uint8_t> m_stealth_data;
    std::vector<std::pair<size_t, size_t>> m_scatter_positions;
    // Original container bytes at each scatter position, in scatter traversal
    // order. Required to reverse the XOR overlay used by blend_into_container().
    std::vector<uint8_t> m_blend_originals;
    bool     m_is_verified;
    uint64_t m_stored_hash;

    uint64_t compute_numeric_hash(const std::vector<uint8_t>& data,
                                  const std::vector<uint8_t>& key) const {
        uint64_t hash = 0x9e3779b97f4a7c15ULL;
        for (size_t i = 0; i < data.size(); ++i) {
            hash = (hash ^ data[i]) * 0x9e3779b97f4a7c15ULL;
            hash = std::rotl(hash, 13);
            if (i < key.size())
                hash ^= static_cast<uint64_t>(key[i]) << (i % 56);
        }
        for (size_t i = 0; i < m_scatter_positions.size(); ++i) {
            hash = (hash ^ m_scatter_positions[i].first)  * 0x9e3779b97f4a7c15ULL;
            hash = (hash ^ m_scatter_positions[i].second) * 0x9e3779b97f4a7c15ULL;
            hash = std::rotl(hash, 17);
        }
        return hash;
    }

public:
    StealthStorage() : m_is_verified(false), m_stored_hash(0) {}

    void generate_integrity_hash(const std::vector<uint8_t>& encryption_result,
                                 const std::vector<uint8_t>& key_material) {
        m_stored_hash = compute_numeric_hash(encryption_result, key_material);
        m_integrity_hash.resize(8);
        for (size_t i = 0; i < 8; ++i)
            m_integrity_hash[i] = static_cast<uint8_t>((m_stored_hash >> (i * 8)) & 0xFF);
    }

    bool verify_integrity(const std::vector<uint8_t>& encryption_result,
                          const std::vector<uint8_t>& key_material) {
        uint64_t computed = compute_numeric_hash(encryption_result, key_material);
        m_is_verified = (computed == m_stored_hash);
        return m_is_verified;
    }

    bool     is_verified() const { return m_is_verified; }
    uint64_t stored_hash() const { return m_stored_hash; }

    void set_stealth_data(const std::vector<uint8_t>& data) { m_stealth_data = data; }
    void set_stored_hash(uint64_t hash) { m_stored_hash = hash; }
    void set_scatter_positions(const std::vector<std::pair<size_t, size_t>>& positions) {
        m_scatter_positions = positions;
    }

    void encrypt_stealth_data(const std::vector<uint8_t>& data,
                              const std::vector<uint8_t>& key) {
        if (key.empty() && !data.empty())
            throw std::invalid_argument("StealthStorage requires a non-empty key");
        m_stealth_data = data;
        for (size_t i = 0; i < m_stealth_data.size(); ++i) {
            m_stealth_data[i] ^= key[i % key.size()];
            m_stealth_data[i] = std::rotl(m_stealth_data[i],
                                          static_cast<int>((i % 7) + 1));
        }
    }

    std::vector<uint8_t> decrypt_stealth_data(const std::vector<uint8_t>& key) const {
        if (key.empty() && !m_stealth_data.empty())
            throw std::invalid_argument("StealthStorage requires a non-empty key");
        std::vector<uint8_t> result = m_stealth_data;
        for (size_t i = 0; i < result.size(); ++i) {
            result[i] = std::rotr(result[i], static_cast<int>((i % 7) + 1));
            result[i] ^= key[i % key.size()];
        }
        return result;
    }

    template<typename Container, typename PRNG>
    void blend_into_container(Container& container,
                              const std::vector<uint8_t>& key, PRNG& prng) {
        if (m_stealth_data.empty()) return;
        if (key.empty())
            throw std::invalid_argument("StealthStorage requires a non-empty key");

        const size_t stealth_size = m_stealth_data.size();

        // FIX (fragmentation): the container used to be grown to exactly
        // stealth_size, after which randomly placed chunks fragmented the free
        // space and the final chunk could not be placed at all — the call threw
        // "could not allocate non-overlapping scatter ranges". When we have to
        // grow, reserve a contiguous fallback zone that random placement never
        // targets, so a placement always exists.
        const bool grew = container.total_bytes() < stealth_size;
        if (grew) container.resize(stealth_size * 2);

        const size_t container_size = container.total_bytes();
        const size_t random_cap     = grew ? stealth_size : container_size;
        size_t       reserve_pos    = random_cap;

        std::vector<uint8_t> encrypted_stealth = m_stealth_data;
        for (size_t i = 0; i < encrypted_stealth.size(); ++i) {
            encrypted_stealth[i] ^= key[i % key.size()];
            encrypted_stealth[i] = std::rotl(encrypted_stealth[i],
                                             static_cast<int>((i % 7) + 1));
        }

        m_scatter_positions.clear();
        m_blend_originals.clear();
        m_blend_originals.reserve(stealth_size);

        // Non-overlapping scatter ranges: overlap would make independent
        // extraction ambiguous because later overlays would alter earlier ones.
        std::vector<uint8_t> occupied(container_size, uint8_t{0});
        size_t data_offset = 0;
        constexpr size_t max_chunk_size = 256;

        while (data_offset < stealth_size) {
            const size_t len = std::min(max_chunk_size, stealth_size - data_offset);
            size_t pos = container_size;

            if (random_cap >= len) {
                for (size_t attempt = 0; attempt < 128; ++attempt) {
                    const size_t candidate = static_cast<size_t>(
                        prng.generate_range_u64(0, random_cap - len));
                    bool free_range = true;
                    for (size_t j = 0; j < len; ++j)
                        if (occupied[candidate + j]) { free_range = false; break; }
                    if (free_range) { pos = candidate; break; }
                }
                if (pos == container_size) {
                    for (size_t candidate = 0; candidate + len <= random_cap; ++candidate) {
                        bool free_range = true;
                        for (size_t j = 0; j < len; ++j)
                            if (occupied[candidate + j]) { free_range = false; break; }
                        if (free_range) { pos = candidate; break; }
                    }
                }
            }
            if (pos == container_size) {
                // Guaranteed fit: the reserve zone is contiguous and untouched.
                if (grew && reserve_pos + len <= container_size) {
                    pos = reserve_pos;
                    reserve_pos += len;
                } else {
                    throw std::runtime_error(
                        "StealthStorage could not allocate non-overlapping scatter ranges");
                }
            }

            m_scatter_positions.emplace_back(pos, len);
            for (size_t j = 0; j < len; ++j) {
                occupied[pos + j] = 1;
                const uint8_t original = container.get_byte(pos + j);
                m_blend_originals.push_back(original);
                container.set_byte(pos + j, static_cast<uint8_t>(
                    original ^ encrypted_stealth[data_offset + j]));
            }
            data_offset += len;
        }
    }

    template<typename Container>
    std::vector<uint8_t> extract_from_container(Container& container,
                                                const std::vector<uint8_t>& key) {
        if (key.empty() && !m_scatter_positions.empty())
            throw std::invalid_argument("StealthStorage requires a non-empty key");

        size_t expected_size = 0;
        for (const auto& entry : m_scatter_positions) expected_size += entry.second;
        if (m_blend_originals.size() != expected_size)
            throw std::logic_error(
                "StealthStorage extraction requires matching blend_into_container state");

        std::vector<uint8_t> result;
        result.reserve(expected_size);
        size_t original_offset = 0;
        for (const auto& [pos, len] : m_scatter_positions) {
            if (pos > container.total_bytes() || len > container.total_bytes() - pos)
                throw std::out_of_range("StealthStorage scatter range exceeds container size");
            for (size_t i = 0; i < len; ++i, ++original_offset) {
                const uint8_t overlaid = container.get_byte(pos + i);
                result.push_back(static_cast<uint8_t>(
                    overlaid ^ m_blend_originals[original_offset]));
            }
        }
        // Undo the forward rotation first, then undo the key XOR.
        for (size_t i = 0; i < result.size(); ++i) {
            result[i] = std::rotr(result[i], static_cast<int>((i % 7) + 1));
            result[i] ^= key[i % key.size()];
        }
        return result;
    }

    // Compatibility overload: extraction cannot reverse the keyed layer without
    // the caller supplying the same key used by blend_into_container().
    template<typename Container>
    std::vector<uint8_t> extract_from_container(Container&) {
        throw std::logic_error(
            "StealthStorage::extract_from_container requires the matching key argument");
    }

    template<typename Container>
    void remove_from_container(Container& container) {
        for (const auto& [pos, len] : m_scatter_positions)
            for (size_t i = 0; i < len && pos + i < container.total_bytes(); ++i)
                container.set_byte(pos + i, 0);
    }

    const std::vector<uint8_t>& integrity_hash() const { return m_integrity_hash; }
    const std::vector<std::pair<size_t, size_t>>& scatter_positions() const {
        return m_scatter_positions;
    }
    const std::vector<uint8_t>& stealth_data() const { return m_stealth_data; }
};

// ============================================================================
// Bidirectional Cryptographically Secure PRNG
// ============================================================================
class CryptographicPRNG {
private:
    std::array<uint64_t, 16> m_state;
    std::vector<uint64_t> m_cache_forward;
    std::vector<uint64_t> m_cache_backward;
    size_t   m_cache_index;
    uint64_t m_counter;
    uint64_t m_initial_counter;
    int64_t  m_direction;
    std::array<uint8_t, 32> m_key;
    std::array<uint8_t, 12> m_nonce;
    std::array<uint8_t, 32> m_base_key{};
    std::array<uint8_t, 12> m_base_nonce{};
    mutable std::mutex m_mutex;
    std::vector<uint8_t> m_electronic_password_buffer;
    size_t m_ep_position;
    bool   m_is_seeded;

    static void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
        a += b; d ^= a; d = std::rotl(d, 16);
        c += d; b ^= c; b = std::rotl(b, 12);
        a += b; d ^= a; d = std::rotl(d, 8);
        c += d; b ^= c; b = std::rotl(b, 7);
    }

    void run_rounds(std::array<uint32_t, 16>& w) {
        for (int round = 0; round < 10; ++round) {
            quarter_round(w[0], w[4], w[8],  w[12]);
            quarter_round(w[1], w[5], w[9],  w[13]);
            quarter_round(w[2], w[6], w[10], w[14]);
            quarter_round(w[3], w[7], w[11], w[15]);
            quarter_round(w[0], w[5], w[10], w[15]);
            quarter_round(w[1], w[6], w[11], w[12]);
            quarter_round(w[2], w[7], w[8],  w[13]);
            quarter_round(w[3], w[4], w[9],  w[14]);
        }
    }

    void generate_block_forward() {
        std::array<uint32_t, 16> working_state;
        for (int i = 0; i < 16; ++i)
            working_state[i] = static_cast<uint32_t>(m_state[i] & 0xFFFFFFFF);
        run_rounds(working_state);

        m_cache_forward.clear();
        for (int i = 0; i < 16; ++i) {
            uint64_t val = static_cast<uint64_t>(working_state[i]);
            val += m_state[i];
            m_cache_forward.push_back(val);
        }
        m_counter++;
        m_state[12] = m_counter & 0xFFFFFFFF;
        m_state[13] = (m_counter >> 32) & 0xFFFFFFFF;
    }

    void generate_block_backward() {
        if (m_counter > m_initial_counter) {
            m_counter--;
            m_state[12] = m_counter & 0xFFFFFFFF;
            m_state[13] = (m_counter >> 32) & 0xFFFFFFFF;
            std::array<uint32_t, 16> working_state;
            for (int i = 0; i < 16; ++i)
                working_state[i] = static_cast<uint32_t>(m_state[i] & 0xFFFFFFFF);
            run_rounds(working_state);

            m_cache_backward.clear();
            for (int i = 0; i < 16; ++i) {
                uint64_t val = static_cast<uint64_t>(working_state[i]);
                val += m_state[i];
                m_cache_backward.push_back(val);
            }
        }
    }

    void init_state() {
        m_state[0] = 0x61707865;
        m_state[1] = 0x3320646e;
        m_state[2] = 0x79622d32;
        m_state[3] = 0x6b206574;
        for (int i = 0; i < 8; ++i) {
            m_state[4 + i] = (static_cast<uint64_t>(m_key[i * 4]) |
                              (static_cast<uint64_t>(m_key[i * 4 + 1]) << 8) |
                              (static_cast<uint64_t>(m_key[i * 4 + 2]) << 16) |
                              (static_cast<uint64_t>(m_key[i * 4 + 3]) << 24));
        }
        m_state[12] = m_counter & 0xFFFFFFFF;
        m_state[13] = (m_counter >> 32) & 0xFFFFFFFF;
        m_state[14] = (static_cast<uint64_t>(m_nonce[0]) |
                       (static_cast<uint64_t>(m_nonce[1]) << 8) |
                       (static_cast<uint64_t>(m_nonce[2]) << 16) |
                       (static_cast<uint64_t>(m_nonce[3]) << 24));
        m_state[15] = (static_cast<uint64_t>(m_nonce[4]) |
                       (static_cast<uint64_t>(m_nonce[5]) << 8) |
                       (static_cast<uint64_t>(m_nonce[6]) << 16) |
                       (static_cast<uint64_t>(m_nonce[7]) << 24));
    }

    // Advances the electronic-password cursor. The state perturbation below is
    // immediately overwritten by init_state(), so this is a cursor advance only;
    // it is kept because the draw sequence must stay byte-identical to the
    // published format. The electronic password's real contribution is in seed().
    void advance_electronic_password() {
        if (m_electronic_password_buffer.empty()) return;
        m_ep_position = (m_ep_position + 1) % m_electronic_password_buffer.size();
        if (m_ep_position % 256 == 0) {
            for (size_t i = 0; i < 8 && i < m_electronic_password_buffer.size(); ++i)
                m_state[i] ^= static_cast<uint64_t>(
                    m_electronic_password_buffer[m_ep_position]) << ((i % 8) * 8);
            init_state();
        }
    }

public:
    CryptographicPRNG()
        : m_cache_index(0), m_counter(0), m_initial_counter(0),
          m_direction(1), m_ep_position(0), m_is_seeded(false) {
        m_state.fill(0);
        m_key.fill(0);
        m_nonce.fill(0);
        m_cache_forward.reserve(16);
        m_cache_backward.reserve(16);
    }

    void seed(const_byte_span user_password, const_byte_span electronic_password) {
        std::unique_lock lock(m_mutex);
        m_electronic_password_buffer.assign(electronic_password.begin(),
                                            electronic_password.end());
        m_ep_position = 0;

        std::array<uint8_t, 32> key_material;
        key_material.fill(0);
        for (size_t i = 0; i < user_password.size(); ++i) {
            key_material[i % 32] ^= user_password[i];
            key_material[(i + 7) % 32] += user_password[i];
            key_material[(i + 13) % 32] =
                std::rotl(key_material[(i + 13) % 32], 3) ^ user_password[i];
        }
        for (size_t i = 0; i < electronic_password.size(); ++i) {
            key_material[i % 32] ^= electronic_password[i];
            key_material[(i + 11) % 32] -= electronic_password[i];
            key_material[(i + 19) % 32] =
                std::rotr(key_material[(i + 19) % 32], 5) ^ electronic_password[i];
        }
        for (int round = 0; round < 10; ++round) {
            for (size_t i = 0; i < 32; ++i) {
                key_material[i] ^= key_material[(i + 1) % 32];
                key_material[i] = std::rotl(key_material[i], 3);
                key_material[i] += key_material[(i + 15) % 32];
            }
        }
        std::copy(key_material.begin(), key_material.end(), m_key.begin());
        for (size_t i = 0; i < 12; ++i)
            m_nonce[i] = key_material[i] ^ key_material[i + 20];

        m_base_key   = m_key;
        m_base_nonce = m_nonce;
        m_counter         = 0;
        m_initial_counter = 0;
        m_direction       = 1;
        init_state();
        generate_block_forward();
        m_is_seeded = true;
    }

    // Re-derive the whole generator from the stored key material plus a token.
    // Called before every operation so encryption and decryption see the exact
    // same keystream without having to replay the generator backwards.
    void reseed(uint64_t token) {
        std::unique_lock lock(m_mutex);
        std::array<uint8_t, 32> km = m_base_key;
        uint8_t token_bytes[8];
        std::memcpy(token_bytes, &token, sizeof(token_bytes));

        for (size_t i = 0; i < 32; ++i) {
            km[i] ^= token_bytes[i % 8];
            km[i] = std::rotl(km[i], 3);
            km[i] = static_cast<uint8_t>(km[i] + ((i * 31u + 7u) & 0xFF));
            km[i] ^= km[(i + 13) % 32];
        }
        for (int round = 0; round < 4; ++round) {
            for (size_t i = 0; i < 32; ++i) {
                km[i] ^= km[(i + 1) % 32];
                km[i] = std::rotl(km[i], 5);
                km[i] = static_cast<uint8_t>(km[i] + km[(i + 11) % 32]);
            }
        }
        std::copy(km.begin(), km.end(), m_key.begin());
        for (size_t i = 0; i < 12; ++i)
            m_nonce[i] = static_cast<uint8_t>(km[i] ^ km[i + 20]);

        m_counter         = 0;
        m_initial_counter = 0;
        m_direction       = 1;
        m_cache_index     = 0;
        m_cache_forward.clear();
        m_cache_backward.clear();
        m_ep_position = 0;
        init_state();
        generate_block_forward();
        m_is_seeded = true;
    }

    void set_direction_forward() {
        std::unique_lock lock(m_mutex);
        if (m_direction == -1) {
            m_counter = m_initial_counter;
            init_state();
            m_cache_index = 0;
            m_cache_forward.clear();
            generate_block_forward();
        }
        m_direction = 1;
    }

    void set_direction_backward() {
        std::unique_lock lock(m_mutex);
        if (m_direction == 1) {
            m_initial_counter = m_counter;
            m_direction = -1;
        }
        m_cache_index = 0;
    }

    uint64_t generate_u64() {
        std::unique_lock lock(m_mutex);
        if (!m_is_seeded) return 0;
        if (m_direction == 1) {
            if (m_cache_index >= m_cache_forward.size()) {
                generate_block_forward();
                m_cache_index = 0;   // refilled cache starts over; index must follow
            }
            advance_electronic_password();
            return m_cache_forward[m_cache_index++];
        } else {
            if (m_cache_index >= m_cache_backward.size()) {
                generate_block_backward();
                m_cache_index = 0;
                if (m_cache_backward.empty()) return 0;
            }
            advance_electronic_password();
            return m_cache_backward[m_cache_index++];
        }
    }

    uint32_t generate_u32() { return static_cast<uint32_t>(generate_u64() & 0xFFFFFFFF); }
    uint16_t generate_u16() { return static_cast<uint16_t>(generate_u64() & 0xFFFF); }
    uint8_t  generate_u8()  { return static_cast<uint8_t>(generate_u64() & 0xFF); }

    uint64_t generate_range_u64(uint64_t min, uint64_t max) {
        if (min > max)
            throw std::invalid_argument("generate_range_u64: min must not exceed max");
        // The inclusive full-width interval [0, UINT64_MAX] has 2^64 members,
        // which cannot be represented in uint64_t.
        const uint64_t range = max - min + uint64_t{1};
        if (range == 0) return generate_u64();
        // Rejection sampling with an unsigned threshold avoids modulo bias and
        // remains valid when max is UINT64_MAX.
        const uint64_t threshold = (uint64_t{0} - range) % range;
        uint64_t value;
        do { value = generate_u64(); } while (value < threshold);
        return min + (value % range);
    }

    int64_t generate_range_i64(int64_t min, int64_t max) {
        if (min > max)
            throw std::invalid_argument("generate_range_i64: min must not exceed max");
        // Bias signed ordering into unsigned ordering before sampling.
        constexpr uint64_t sign = uint64_t{1} << 63;
        const uint64_t lo = static_cast<uint64_t>(min) ^ sign;
        const uint64_t hi = static_cast<uint64_t>(max) ^ sign;
        const uint64_t sampled = generate_range_u64(lo, hi) ^ sign;
        int64_t result;
        std::memcpy(&result, &sampled, sizeof(result));
        return result;
    }

    // Return a value in [0,1), even when the PRNG emits UINT64_MAX.
    double generate_double() {
        return static_cast<double>(generate_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
    double generate_range_double(double min, double max) {
        return min + generate_double() * (max - min);
    }
    bool generate_bool(double probability = 0.5) {
        return generate_double() < probability;
    }

    void generate_bytes(byte_span output) {
        for (size_t i = 0; i < output.size(); i += 8) {
            uint64_t value = generate_u64();
            size_t remaining = std::min<size_t>(8, output.size() - i);
            std::memcpy(output.data() + i, &value, remaining);
        }
    }
    std::vector<uint8_t> generate_bytes(size_t count) {
        std::vector<uint8_t> result(count);
        generate_bytes(result);
        return result;
    }

    std::vector<size_t> generate_permutation(size_t size) {
        std::vector<size_t> permutation(size);
        std::iota(permutation.begin(), permutation.end(), 0);
        if (size < 2) return permutation;
        for (size_t i = size - 1; i > 0; --i) {
            const size_t j = static_cast<size_t>(generate_range_u64(0, i));
            std::swap(permutation[i], permutation[j]);
        }
        return permutation;
    }

    double generate_gaussian(double mean = 0.0, double stddev = 1.0) {
        // Box-Muller requires u1 > 0. Use 53 random bits plus one so log() can
        // never receive zero.
        constexpr double denominator = 9007199254740993.0;   // 2^53 + 1
        const double u1 = static_cast<double>((generate_u64() >> 11) + 1) / denominator;
        const double u2 = generate_double();
        static const double kPi = std::acos(-1.0);
        return mean + stddev * std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * kPi * u2);
    }

    void reset_for_decryption() {
        std::unique_lock lock(m_mutex);
        m_counter = m_initial_counter;
        m_direction = -1;
        m_cache_index = 0;
        m_cache_backward.clear();
        init_state();
    }
};
```

**End of h5.**

---

## Continue

Reply **continue** for the next five sections:

| Section | Contents |
|---|---|
| **h6** | `RadixDictionaryBuffer`, `Grid2D`, `GrayCodeStyle`, `GrayCodeStyleList`, `grain_detail`, `GrainStore`, `ShapePermutation`, `apply_shape_permutations`, `ShapeContext`, `ShapeTransform` |
| **h7** | `math_transform_detail` + `ModExpTransform`, `DiscreteLogTransform`, `PrimeIndexPermute`, `PrimeFactorCascade`, `ContinuedFractionTransform`, `SternBrocotPermute` |
| **h8** | `SquareTransform`, `CircleTransform`, `RegularPolygonTransform`, polygon aliases |
| **h9** | `StealthGrowth` traits, `GrainOperationKind`, all operation tags, bitwise traits, `MultiGrayCode`, mixer structs and packs, `FileChunk` |
| **h10** | `GeneticCipherT` opening — **fix 1 applied here**, members, streaming chunk readers, reversible-operation core helpers |

Then **h11–h15** carry the transform bodies, dispatch, keystream control (**fix 3's `bulk_guard` wired in**), public API, and the closing alias.

Two notes on what you have so far. `get_node_by_tag()` returns the private `node_t*`, so it is callable but unusable outside the class — I have kept the signature for source compatibility rather than silently changing your API. And `advance_electronic_password()` perturbs state that `init_state()` immediately overwrites; I left the behaviour intact because removing the call would shift the draw sequence and break existing ciphertexts, but it is worth knowing the electronic password's real contribution happens in `seed()`.

I have not compiled this listing — no tool budget this turn. The first check I would run is a `GeneticCipher<BitMode::BYTE, Scatter<>, Diffuse<>, Mix<>>` round-trip, which exercises fix 1 (instantiation), fixes 2–4 (bulk window), and fix 8 in one pass.

