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
#include "genetic_cipher_prng_interface.hpp"
#include "genetic_seed.hpp"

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

// Used by dispatchers to reject an unregistered extension at compile time.
template<typename> inline constexpr bool dependent_false_v = false;

constexpr size_t MAX_CONCURRENT_CHUNKS = 16;

// Logical lanes used by ParallelDiffuse. Part of the wire format: changing it
// changes the ciphertext of every pipeline that contains ParallelDiffuse.
constexpr size_t kParallelDiffuseLanes = 8;

// ============================================================================
// Version Information
// ============================================================================
// The directory serialises this value and compares it for exact equality on
// load, so changing it invalidates every existing archive. The corrections in
// this revision do not alter the wire format, so the version is unchanged.
constexpr uint32_t VERSION_MAJOR = 2;
constexpr uint32_t VERSION_MINOR = 0;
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
// * Scalar access (get_element / set_element and every apply_* / unapply_*
//   transform) works on uint64_t, so it is limited to 1..64 bits.
// * Storage and the wide accessors work for any width 1..128.
// * Elements wider than 64 bits are encrypted as 64-bit limbs: storage is packed
//   MSB-first, so a 128-bit element is byte-for-byte two WORD64 elements (high
//   limb first) and the cipher simply re-views the container.
constexpr size_t MAX_SCALAR_BITS  = 64;
constexpr size_t MAX_ELEMENT_BITS = 128;

constexpr bool is_valid_bit_width(size_t bits) {
    return bits >= 1 && bits <= MAX_ELEMENT_BITS;
}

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
        for (int i = 0; i < 7; ++i)              // 2^7 = 128 bits of precision
            x = u128_mul(x, u128_sub(u128{0, 2}, u128_mul(a, x)));
        return reduce(x);
    }
};

// ============================================================================
// Bit-mode size factory
// ============================================================================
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
// Extension points
// ============================================================================
// Forward declaration so trait specialisations (nested-cipher detection, pool
// grouping) can pattern-match the cipher before its definition appears.
template<typename ModeList, BitMode InitialMode, typename... Operations>
class GeneticCipherT;

// Customization point for plugins. A structural transform changes the element
// count, so it must run OUTSIDE a bulk window and outside the mode-XOR wrapper.
// Specialise this to std::true_type for your tag; run_forward / run_inverse then
// give it the same treatment StealthGrowth receives. Compression plugins use it.
template<typename T>
struct structural_transform_traits { static constexpr bool is = false; };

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
    RANDOM_CHUNK,   // PRNG-determined chunk order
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
    // Password-stretch iterations. Only consulted on the dynamic-seed path
    // (set_seed() used, or seed_bytes != 0); the legacy path ignores it.
    size_t key_derivation_rounds  = 10000;
    // Dynamic seed width in bytes: 0 = automatic (sized from the PRNG), else a
    // power of two in [16, 1 MiB]. Non-zero opts into the dynamic-seed path
    // (SHAKE256, electronic password as root).
    size_t seed_bytes             = 0;
    bool   delete_input_after_encryption = false;
    size_t minimum_encrypted_size = 4096;

    // Opt-in services. All default to off, so the default byte layout is
    // unchanged and existing archives remain readable.
    bool        enable_stealth_overlay = false;
    std::string container_backing_path;
    size_t      async_workers          = 1;

    EncryptionSettings() {
        shape_distribution.coverage_percentage    = 95.0;
        shape_distribution.subdivision_percentage = 80.0;
        shape_distribution.recursive_subdivisions = true;
        shape_distribution.recursion_depth        = 3;
    }
};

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

        // Hash every serialized byte of every entry, not a hand-picked subset.
        // The previous field-by-field hash skipped original_path, encrypted_size,
        // stored mode, access mode, timestamp, chunk_count, chunk_map and
        // metadata, so tampering with those fields left the directory "valid".
        uint64_t hash = 0x9e3779b97f4a7c15ULL;
        for (const auto& name : names) {
            const std::vector<uint8_t> entry_bytes = m_files.at(name).serialize();
            for (uint8_t byte : entry_bytes) {
                hash = (hash ^ static_cast<uint64_t>(byte)) * 0x9e3779b97f4a7c15ULL;
                hash = std::rotl(hash, 13);
            }
            hash = std::rotl(hash, 17);
        }
        return hash;
    }

    // Shared accounting for both add_file overloads.
    void install(FileEntry entry) {
        if (entry.filename.empty())
            throw std::invalid_argument("Directory entry needs a filename");
        auto it = m_files.find(entry.filename);
        // Enforce path uniqueness in the shared insertion point so callers of
        // either add_file overload cannot silently replace a different source
        // file that happens to have the same basename.
        if (it != m_files.end() &&
            it->second.original_path != entry.original_path) {
            throw std::invalid_argument(
                "Directory basename collision: " + entry.filename +
                " already maps to " + it->second.original_path);
        }
        uint64_t new_total = m_total_size;
        if (it != m_files.end()) {
            if (it->second.original_size > new_total)
                throw std::logic_error("Directory size accounting is inconsistent");
            new_total -= it->second.original_size;
        }
        if (entry.original_size > std::numeric_limits<uint64_t>::max() - new_total)
            throw std::overflow_error("Directory total size overflow");
        const uint64_t incoming = entry.original_size;
        m_files.insert_or_assign(entry.filename, std::move(entry));
        m_total_size     = new_total + incoming;
        m_directory_hash = compute_directory_hash();
    }

public:
    void add_file(const FileEntry& entry) {
        std::unique_lock lock(m_mutex);
        install(entry);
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

        install(std::move(entry));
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

        // Deterministic order.
        std::vector<std::string> names;
        names.reserve(m_files.size());
        for (const auto& [name, entry] : m_files) names.push_back(name);
        std::sort(names.begin(), names.end());
        for (const auto& name : names) {
            auto entry_data = m_files.at(name).serialize();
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

        // An entry cannot be smaller than a few dozen bytes, so a larger count is
        // a corrupt header rather than a real archive.
        if (file_count > data.size() / 8) {
            m_files.clear(); m_total_size = 0; return false;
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
        std::shared_lock lock(m_mutex); return m_files.size();
    }
    uint64_t total_size() const {
        std::shared_lock lock(m_mutex); return m_total_size;
    }
    void set_directory_offset(uint64_t offset) {
        std::unique_lock lock(m_mutex); m_directory_offset = offset;
    }
    uint64_t directory_offset() const {
        std::shared_lock lock(m_mutex); return m_directory_offset;
    }
    uint64_t directory_hash() const {
        std::shared_lock lock(m_mutex); return m_directory_hash;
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

    data.push_back(static_cast<uint8_t>(stored_bit_mode));
    data.push_back(static_cast<uint8_t>(access_mode));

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

    // Every length comes from the file: check it against what is actually left
    // before allocating anything with it.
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

    // ---- bulk access window ------------------------------------------------
    // FIX: the window used to be guarded only by an atomic flag while these
    // vectors were plain members, so two threads entering begin_bulk()
    // concurrently raced on them, and any thread could close another's window
    // through end_bulk()'s exchange(). One mutex now covers the whole window and
    // the fast path is restricted to the thread that opened it. Everyone else
    // falls back to the locked node accessors, which remain correct.
    // Lock order is always bulk -> list -> map -> tag.
    std::vector<uint64_t> m_bulk;
    std::vector<uint64_t> m_bulk_masks;          // mixed-width containers only
    uint64_t m_bulk_uniform_mask = UINT64_MAX;
    bool     m_bulk_uniform      = true;
    std::atomic<bool> m_bulk_active{false};
    std::atomic<std::thread::id> m_bulk_owner{};
    mutable std::mutex m_bulk_mutex;             // held for the whole window

    // ---- optional file form and stealth payload ---------------------------
    std::string m_backing_path;                  // empty => memory only
    mutable std::mutex m_backing_mutex;
    // A container cannot hold a container by value (incomplete type, infinite
    // size). Lazy unique_ptr; the destructor is defined out of line.
    std::unique_ptr<container_t> m_stealth;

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

    // Lock-free element access inside a bulk window. Mirrors get_element /
    // set_element bit-for-bit (MSB-first) but skips locking and node lookup.
    static uint64_t read_element_raw(const node_t* node, size_t offset) {
        size_t bits_per_elem = bit_mode_to_size(node->mode);
        size_t start_bit     = offset * bits_per_elem;
        size_t start_byte    = start_bit / 8;
        size_t bit_offset    = start_bit % 8;
        uint64_t value = 0;
        for (size_t i = 0; i < bits_per_elem; ++i) {
            size_t byte_idx    = start_byte + (bit_offset + i) / 8;
            size_t bit_in_byte = (bit_offset + i) % 8;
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

    void add_node_to_maps(node_t* node) {
        { std::unique_lock lock(m_node_map_mutex); m_node_map[node->node_id] = node; }
        if (!node->tag.empty()) {
            std::unique_lock lock(m_tag_mutex);
            m_tag_to_node[node->tag] = node->node_id;
        }
    }

    void remove_node_from_maps(node_t* node) {
        { std::unique_lock lock(m_node_map_mutex); m_node_map.erase(node->node_id); }
        if (!node->tag.empty()) {
            std::unique_lock lock(m_tag_mutex); m_tag_to_node.erase(node->tag);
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
                m_position_cache.last_element            = absolute_element;
                m_position_cache.last_node               = node;
                m_position_cache.last_node_start_element = current_element;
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
        std::vector<uint8_t> packed(required_bytes, 0);
        for (size_t i = 0; i < node->element_count; ++i) {
            uint64_t value = read_element_raw(node, i);
            if (i < packed.size()) packed[i] = static_cast<uint8_t>(value);
        }
        if (required_bytes > node->capacity_bytes) {
            size_t new_cap = std::max(required_bytes, node->capacity_bytes * 2);
            uint8_t* new_data = new uint8_t[new_cap];
            std::memset(new_data, 0, new_cap);
            std::memcpy(new_data, packed.data(), required_bytes);
            delete[] node->data;
            node->data           = new_data;
            node->capacity_bytes = new_cap;
        } else {
            std::memcpy(node->data, packed.data(), required_bytes);
        }
        node->size_bytes = required_bytes;
        node->mode       = BitMode::BYTE;
    }

    void unpack_node_to_mode(node_t* node, BitMode target_mode) {
        if (!node) return;
        if (target_mode == BitMode::BYTE) return;
        if (bit_mode_to_size(target_mode) > 8)
            throw std::logic_error("unpack_node_to_mode only supports modes up to 8 bits");

        size_t bits_per_elem  = bit_mode_to_size(target_mode);
        size_t required_bytes = bits_to_bytes(node->element_count * bits_per_elem);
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
        if (required_bytes > node->capacity_bytes) {
            size_t new_cap = std::max(required_bytes, node->capacity_bytes * 2);
            uint8_t* new_data = new uint8_t[new_cap];
            std::memset(new_data, 0, new_cap);
            std::memcpy(new_data, unpacked.data(), required_bytes);
            delete[] node->data;
            node->data           = new_data;
            node->capacity_bytes = new_cap;
        } else {
            std::memcpy(node->data, unpacked.data(), required_bytes);
        }
        node->size_bytes = required_bytes;
        node->mode       = target_mode;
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

    // File form: same object, backed by a path. Loads it if it already exists.
    container_t(size_t chunk_size, BitMode mode, const std::string& backing_path)
        : container_t(chunk_size, mode) {
        m_backing_path = backing_path;
        if (fs::exists(backing_path)) reload();
    }

    // Out of line: m_stealth is unique_ptr<container_t>, so the deleter must be
    // instantiated where container_t is complete.
    ~container_t();

    container_t(const container_t&) = delete;
    container_t& operator=(const container_t&) = delete;

    // Moving a container with an open bulk window is undefined. bulk_guard keeps
    // windows short and exception-safe so this cannot happen in normal use.
    container_t(container_t&& other) noexcept
        : m_head(other.m_head.load()), m_tail(other.m_tail.load()),
          m_total_elements(other.m_total_elements.load()),
          m_total_bytes(other.m_total_bytes.load()),
          m_node_count(other.m_node_count.load()),
          m_next_node_id(other.m_next_node_id.load()),
          m_global_mode(other.m_global_mode),
          m_bytes_per_element(other.m_bytes_per_element),
          m_backing_path(std::move(other.m_backing_path)),
          m_stealth(std::move(other.m_stealth)) {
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
        other.m_backing_path.clear();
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
            m_backing_path      = std::move(other.m_backing_path);
            m_stealth           = std::move(other.m_stealth);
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
            other.m_backing_path.clear();
        }
        return *this;
    }

    // Deep copy: snapshots the source under its lock, then rebuilds nodes with
    // their per-node bit modes, tags and element counts preserved.
    void copy_from(const container_t& other) {
        if (this == &other) return;
        struct node_snapshot {
            std::vector<uint8_t> bytes;
            BitMode mode;
            std::string tag;
            size_t element_count;
        };
        std::vector<node_snapshot> snap;
        std::unique_ptr<container_t> stealth_copy;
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
            if (other.m_stealth) {
                stealth_copy = std::make_unique<container_t>(4096,
                                    other.m_stealth->global_mode());
                stealth_copy->copy_from(*other.m_stealth);
            }
        }
        const BitMode new_global_mode       = other.m_global_mode;
        const size_t  new_bytes_per_element = other.m_bytes_per_element;

        clear();
        m_global_mode       = new_global_mode;
        m_bytes_per_element = new_bytes_per_element;
        m_stealth           = std::move(stealth_copy);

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

    // ---- file form ---------------------------------------------------------
    void set_backing_path(const std::string& path) {
        std::lock_guard lock(m_backing_mutex); m_backing_path = path;
    }
    std::string backing_path() const {
        std::lock_guard lock(m_backing_mutex); return m_backing_path;
    }
    bool is_file_backed() const {
        std::lock_guard lock(m_backing_mutex); return !m_backing_path.empty();
    }
    void flush();       // defined after the class (needs segment_snapshot)
    void reload();

    // ---- stealth payload ---------------------------------------------------
    // Held as a child container so a round can carry hidden data alongside the
    // primary payload. Created on demand; cleared by clear().
    container_t& stealth_data() {
        if (!m_stealth)
            m_stealth = std::make_unique<container_t>(4096, m_global_mode);
        return *m_stealth;
    }
    bool has_stealth() const noexcept { return m_stealth != nullptr; }
    const container_t* stealth_ptr() const noexcept { return m_stealth.get(); }
    void clear_stealth() noexcept { m_stealth.reset(); }

    // ========================================================================
    // Element Access
    // ========================================================================
    void begin_bulk() {
        m_bulk_mutex.lock();
        try {
            std::shared_lock lock(m_list_mutex);
            m_bulk.clear();
            m_bulk_masks.clear();
            m_bulk.reserve(m_total_elements.load());

            bool     first      = true;
            uint64_t uniform    = UINT64_MAX;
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
                    uint64_t mask = width_mask(bit_mode_to_size(node->mode));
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

    uint64_t get_element(uint64_t element_index) const {
        if (bulk_owned_here())
            return (element_index < m_bulk.size()) ? m_bulk[element_index] : 0;
        return get_element_locked(element_index);
    }

    uint64_t get_element_locked(uint64_t element_index) const {
        // Serialize non-owner access with the complete bulk window. Without this
        // gate, a writer could mutate node storage after begin_bulk() snapshots
        // it but before end_bulk() writes the owner's buffer back.
        std::unique_lock bulk_gate(m_bulk_mutex);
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
        // Lock order: bulk -> list. The bulk owner uses the in-memory fast path
        // and never enters this function while holding m_bulk_mutex.
        std::unique_lock bulk_gate(m_bulk_mutex);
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
                // FIX: the node grew here without m_total_bytes being updated,
                // so total_bytes() and to_bytes() under-reported the storage.
                grew_by          = new_size - node->size_bytes;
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

    // Byte access is over the packed storage stream (what to_bytes() returns),
    // independent of the element width.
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
            // Whole-byte widths, most-significant byte first: get_element() and
            // set_element() address bits MSB-first.
            size_t bytes_per_elem = bits_per_elem / 8;
            for (size_t i = 0; i < count; ++i)
                for (size_t b = 0; b < bytes_per_elem; ++b)
                    node->data[i * bytes_per_elem + b] = static_cast<uint8_t>(
                        (elements[i] >> ((bytes_per_elem - 1 - b) * 8)) & 0xFF);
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
    // Container union operations
    // ========================================================================
    // append      : concatenate the sources' elements, in argument order
    // interleave  : round-robin one element from each source until all are spent
    // overlay_xor : combine into this container's existing elements (min count)
    // overlay_add : same, modular addition
    // All sources must be scalar and match this container's width. This is an
    // assembly tool, not a cipher transform: it is not reversible on its own.
    enum class union_mode : uint8_t { append, interleave, overlay_xor, overlay_add };

    template<typename... Sources>
    void append_containers(union_mode how, const Sources&... srcs) {
        if (m_bulk_active.load(std::memory_order_acquire))
            throw std::logic_error("append_containers is not available inside a bulk window");
        require_scalar_width(m_global_mode);
        const size_t bits = bit_mode_to_size(m_global_mode);
        const uint64_t mask = width_mask(bits);

        std::array<const container_t*, sizeof...(Sources)> ptrs{ &srcs... };
        std::vector<std::vector<uint64_t>> gathered;
        gathered.reserve(ptrs.size());
        for (const container_t* p : ptrs) {
            if (bit_mode_to_size(p->global_mode()) != bits)
                throw std::invalid_argument("append_containers: source width mismatch");
            gathered.push_back(p->to_elements());
        }
        if (gathered.empty()) return;

        if (how == union_mode::append) {
            for (const auto& v : gathered)
                if (!v.empty()) append_elements(v.data(), v.size());
            return;
        }
        if (how == union_mode::interleave) {
            size_t longest = 0;
            for (const auto& v : gathered) longest = std::max(longest, v.size());
            std::vector<uint64_t> out;
            out.reserve(gathered.size() * longest);
            for (size_t i = 0; i < longest; ++i)
                for (const auto& v : gathered)
                    if (i < v.size()) out.push_back(v[i]);
            if (!out.empty()) append_elements(out.data(), out.size());
            return;
        }

        // Overlay: combine into the elements already present here.
        size_t span = element_count();
        for (const auto& v : gathered) span = std::min(span, v.size());
        if (span == 0) return;
        bulk_guard guard(*this);
        for (size_t i = 0; i < span; ++i) {
            uint64_t acc = get_element(i);
            for (const auto& v : gathered) {
                acc = (how == union_mode::overlay_xor)
                    ? (acc ^ v[i])
                    : ((acc + v[i]) & mask);
            }
            set_element(i, acc & mask);
        }
    }

    // ========================================================================
    // Insertion API (arbitrary point insertion)
    // ========================================================================
    // Strong exception guarantee: if anything throws, the container is unchanged.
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
            if (remaining >= seg.element_count) {     // further on
                remaining -= seg.element_count;
                out.push_back(std::move(seg));
                continue;
            }
            // Inside this node: split it. Left keeps the tag, right is untagged.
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

    // Byte-stream insertion. Offsets and lengths are bytes of the packed stream,
    // so they must cover a whole number of elements of the current width.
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
    // snapshot_segments() read it under m_list_mutex. Take the list lock first so
    // the order stays list -> map -> tag everywhere.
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
        uint64_t id = 0;
        bool have = false;
        {
            std::shared_lock list_lock(m_list_mutex);
            node_t* tail = m_tail.load();
            have = tail != nullptr;
            if (have) id = tail->node_id;
        }
        if (have) tag_node(tag, id);
    }

    std::vector<uint64_t> read_tagged_chunk(const std::string& tag) const {
        // Pin node lifetime before resolving the tag. Do not call
        // find_node_by_tag() here: it takes tag -> map locks, while writers use
        // list -> map/tag. Resolve the id under tag lock, release it, then map.
        std::shared_lock list_lock(m_list_mutex);
        uint64_t node_id = 0;
        {
            std::shared_lock tag_lock(m_tag_mutex);
            auto it = m_tag_to_node.find(tag);
            if (it == m_tag_to_node.end()) return {};
            node_id = it->second;
        }
        node_t* node = find_node_by_id(node_id);
        if (!node) return {};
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

    // Preserves node boundaries, per-node widths, tags and padding bytes.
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
            if (item.bytes.size() < bits_to_bytes(item.element_count * bits))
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
        // Carry the file form and stealth payload across a structural rebuild.
        rebuilt.m_backing_path = m_backing_path;
        rebuilt.m_stealth      = std::move(m_stealth);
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
        { std::unique_lock map_lock(m_node_map_mutex); m_node_map.clear(); }
        { std::unique_lock tag_lock(m_tag_mutex);      m_tag_to_node.clear(); }
        m_stealth.reset();
        invalidate_position_cache();
    }

    void resize(size_t new_byte_size) {
        const size_t current = total_bytes();
        if (new_byte_size <= current) return;
        const size_t bits = bit_mode_to_size(m_global_mode);
        append_zero_elements(((new_byte_size - current) * 8 + bits - 1) / bits);
    }

    // Re-view the whole container at another element width without copying.
    // Valid when one width is a multiple of the other (e.g. 128 <-> 64).
    void reinterpret_width(BitMode new_mode) {
        if (m_bulk_active.load(std::memory_order_relaxed))
            throw std::logic_error("reinterpret_width is not available inside a bulk window");
        const size_t old_bits = bit_mode_to_size(m_global_mode);
        const size_t new_bits = bit_mode_to_size(new_mode);
        if (!is_valid_bit_width(new_bits))
            throw std::invalid_argument("reinterpret_width: bit width must be 1..128");
        if (old_bits == new_bits) return;

        const size_t big   = std::max(old_bits, new_bits);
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

// ---- out-of-line members (container_t is complete here) --------------------
inline container_t::~container_t() { clear(); }

inline void container_t::flush() {
    std::string path;
    { std::lock_guard lock(m_backing_mutex); path = m_backing_path; }
    if (path.empty()) return;                       // memory-only entity

    const auto segments = snapshot_segments();
    std::vector<uint8_t> out{'G','C','C','T'};
    auto put32 = [&out](uint32_t v) {
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (i * 8)));
    };
    auto put64 = [&out](uint64_t v) {
        for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(v >> (i * 8)));
    };
    put32(1);
    out.push_back(static_cast<uint8_t>(m_global_mode));
    put32(static_cast<uint32_t>(segments.size()));
    for (const auto& s : segments) {
        out.push_back(static_cast<uint8_t>(s.mode));
        put64(static_cast<uint64_t>(s.element_count));
        put64(static_cast<uint64_t>(s.bytes.size()));
        put32(static_cast<uint32_t>(s.tag.size()));
        out.insert(out.end(), s.tag.begin(), s.tag.end());
        out.insert(out.end(), s.bytes.begin(), s.bytes.end());
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("container_t::flush cannot open backing path: " + path);
    f.write(reinterpret_cast<const char*>(out.data()),
            static_cast<std::streamsize>(out.size()));
    if (!f) throw std::runtime_error("container_t::flush failed writing: " + path);
}

inline void container_t::reload() {
    std::string path;
    { std::lock_guard lock(m_backing_mutex); path = m_backing_path; }
    if (path.empty()) throw std::logic_error("container_t::reload requires a backing path");

    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("container_t::reload cannot open: " + path);
    std::vector<uint8_t> in((std::istreambuf_iterator<char>(f)),
                             std::istreambuf_iterator<char>());
    if (in.size() < 9 || std::memcmp(in.data(), "GCCT", 4) != 0)
        throw std::runtime_error("container_t::reload invalid backing file");

    size_t pos = 4;
    auto take32 = [&]() -> uint32_t {
        if (pos + 4 > in.size()) throw std::runtime_error("truncated backing file");
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= uint32_t(in[pos++]) << (i * 8);
        return v;
    };
    auto take64 = [&]() -> uint64_t {
        if (pos + 8 > in.size()) throw std::runtime_error("truncated backing file");
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= uint64_t(in[pos++]) << (i * 8);
        return v;
    };
    if (take32() != 1) throw std::runtime_error("unsupported backing file version");
    const BitMode gm = static_cast<BitMode>(in[pos++]);
    const uint32_t count = take32();

    std::vector<segment_snapshot> segments;
    segments.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (pos >= in.size()) throw std::runtime_error("truncated backing file");
        segment_snapshot s;
        s.mode          = static_cast<BitMode>(in[pos++]);
        s.element_count = static_cast<size_t>(take64());
        const uint64_t nb = take64();
        const uint32_t tl = take32();
        if (nb > in.size() - pos || tl > in.size() - pos - nb)
            throw std::runtime_error("truncated backing segment");
        s.tag.assign(reinterpret_cast<const char*>(in.data() + pos), tl);
        pos += tl;
        s.bytes.assign(in.begin() + static_cast<std::ptrdiff_t>(pos),
                       in.begin() + static_cast<std::ptrdiff_t>(pos + nb));
        pos += static_cast<size_t>(nb);
        segments.push_back(std::move(s));
    }
    restore_segments(segments, gm);
}

// ============================================================================
// Stealth Storage with Numeric Hash Integrity and Proper Insertion
// ============================================================================
class StealthStorage {
private:
    std::vector<uint8_t> m_integrity_hash;
    std::vector<uint8_t> m_stealth_data;
    std::vector<std::pair<size_t, size_t>> m_scatter_positions;
    // Original container bytes at each scatter position, in traversal order.
    // Required to reverse the XOR overlay used by blend_into_container().
    std::vector<uint8_t> m_blend_originals;
    bool     m_is_verified;
    uint64_t m_stored_hash;

    uint64_t compute_numeric_hash(const std::vector<uint8_t>& data,
                                  const std::vector<uint8_t>& key) const {
        uint64_t hash = 0x9e3779b97f4a7c15ULL;
        for (size_t i = 0; i < data.size(); ++i) {
            hash = (hash ^ data[i]) * 0x9e3779b97f4a7c15ULL;
            hash = std::rotl(hash, 13);
            if (i < key.size()) hash ^= static_cast<uint64_t>(key[i]) << (i % 56);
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
        m_is_verified = (compute_numeric_hash(encryption_result, key_material)
                         == m_stored_hash);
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

        // Non-overlapping ranges: overlap would make independent extraction
        // ambiguous because later overlays would alter earlier ones.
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
        // Undo the forward rotation first, then the key XOR.
        for (size_t i = 0; i < result.size(); ++i) {
            result[i] = std::rotr(result[i], static_cast<int>((i % 7) + 1));
            result[i] ^= key[i % key.size()];
        }
        return result;
    }

    // Compatibility overload: extraction cannot reverse the keyed layer without
    // the caller supplying the key used by blend_into_container().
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
class CryptographicPRNG : public PrngInterface {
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
    // Dynamic-seed mode: key/nonce come from SHAKE256 material, not the
    // legacy byte-mixing KDF.
    bool   m_wide = false;
    genetic_seed::SeedMaterial m_master;

    void install_key_nonce(const uint8_t* key32, const uint8_t* nonce12) {
        std::copy(key32, key32 + 32, m_key.begin());
        std::copy(nonce12, nonce12 + 12, m_nonce.begin());
    }

    static void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
        a += b; d ^= a; d = std::rotl(d, 16);
        c += d; b ^= c; b = std::rotl(b, 12);
        a += b; d ^= a; d = std::rotl(d, 8);
        c += d; b ^= c; b = std::rotl(b, 7);
    }

    // Factored out of the two block generators; identical round schedule.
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

    // NOTE: the state perturbation below is immediately overwritten by
    // init_state(), so this advances the cursor only. It is kept because the draw
    // sequence must stay byte-identical to the published format — removing the
    // call would shift every keystream. The electronic password's real
    // contribution happens in seed().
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
        m_wide = false;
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

        m_base_key        = m_key;
        m_base_nonce      = m_nonce;
        m_counter         = 0;
        m_initial_counter = 0;
        m_direction       = 1;
        init_state();
        generate_block_forward();
        m_is_seeded = true;
    }

    // ChaCha20 consumes a 256-bit key and 96-bit nonce: 44 bytes -> 64.
    size_t seed_bytes_required() const override { return 64; }
    size_t seed_width() const noexcept { return m_master.size(); }

    // Dynamic-width seeding. Wider material than 256 bits is compressed by
    // SHAKE256 into the ChaCha20 key; it cannot add key strength beyond 256 bits.
    void seed_wide(const_byte_span user_password, const_byte_span electronic_password,
                   const_byte_span api_seed, const genetic_seed::SeedParams& params) override {
        const size_t n = genetic_seed::resolve_seed_bytes(params.seed_bytes, 64);
        auto master = genetic_seed::SeedMaterial::derive(
            electronic_password, api_seed, user_password, n, params.kdf_rounds);
        auto kn = genetic_seed::expand(master.bytes(), "chacha/key-nonce", 0, 64);

        std::unique_lock lock(m_mutex);
        m_master = std::move(master);
        m_wide = true;
        m_electronic_password_buffer.clear();   // legacy cursor is inert here
        m_ep_position = 0;
        install_key_nonce(kn.data(), kn.data() + 32);
        genetic_seed::secure_zero(kn.data(), kn.size());
        m_base_key = m_key; m_base_nonce = m_nonce;
        m_counter = 0; m_initial_counter = 0; m_direction = 1;
        m_cache_index = 0; m_cache_forward.clear(); m_cache_backward.clear();
        init_state();
        generate_block_forward();
        m_is_seeded = true;
    }

    // Re-derive the whole generator from the stored base key plus a token.
    // Independent of stream position, so forward and inverse see identical output
    // without replaying the generator backwards.
    void reseed(uint64_t token) {
        std::unique_lock lock(m_mutex);
        if (m_wide) {
            auto kn = m_master.derive_token(token, 64);
            install_key_nonce(kn.data(), kn.data() + 32);
            genetic_seed::secure_zero(kn.data(), kn.size());
            m_counter = 0; m_initial_counter = 0; m_direction = 1;
            m_cache_index = 0; m_cache_forward.clear(); m_cache_backward.clear();
            m_ep_position = 0;
            init_state();
            generate_block_forward();
            m_is_seeded = true;
            return;
        }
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

    uint64_t next_word_locked() {
        if (!m_is_seeded) return 0;
        if (m_direction == 1) {
            if (m_cache_index >= m_cache_forward.size()) {
                generate_block_forward();
                m_cache_index = 0;   // refilled cache starts over
            }
            advance_electronic_password();
            return m_cache_forward[m_cache_index++] & 0xFFFFFFFFULL;
        } else {
            if (m_cache_index >= m_cache_backward.size()) {
                generate_block_backward();
                m_cache_index = 0;
                if (m_cache_backward.empty()) return 0;
            }
            advance_electronic_password();
            return m_cache_backward[m_cache_index++] & 0xFFFFFFFFULL;
        }
    }

    // Each ChaCha word is 32 bits. Compose a full 64-bit output from two words;
    // returning a single (33-bit, carry-contaminated) word left 31 high bits zero.
    uint64_t generate_u64() {
        std::unique_lock lock(m_mutex);
        if (!m_is_seeded) return 0;
        const uint64_t hi = next_word_locked();
        const uint64_t lo = next_word_locked();
        return (hi << 32) | lo;
    }

    uint32_t generate_u32() { return static_cast<uint32_t>(generate_u64() & 0xFFFFFFFF); }
    uint16_t generate_u16() { return static_cast<uint16_t>(generate_u64() & 0xFFFF); }
    uint8_t  generate_u8()  { return static_cast<uint8_t>(generate_u64() & 0xFF); }

    uint64_t generate_range_u64(uint64_t min, uint64_t max) {
        if (min > max)
            throw std::invalid_argument("generate_range_u64: min must not exceed max");
        // [0, UINT64_MAX] has 2^64 members, unrepresentable in uint64_t.
        const uint64_t range = max - min + uint64_t{1};
        if (range == 0) return generate_u64();
        // Rejection sampling with an unsigned threshold: no modulo bias, and
        // valid when max is UINT64_MAX.
        const uint64_t threshold = (uint64_t{0} - range) % range;
        uint64_t value;
        do { value = generate_u64(); } while (value < threshold);
        return min + (value % range);
    }

    int64_t generate_range_i64(int64_t min, int64_t max) {
        if (min > max)
            throw std::invalid_argument("generate_range_i64: min must not exceed max");
        constexpr uint64_t sign = uint64_t{1} << 63;
        const uint64_t lo = static_cast<uint64_t>(min) ^ sign;
        const uint64_t hi = static_cast<uint64_t>(max) ^ sign;
        const uint64_t sampled = generate_range_u64(lo, hi) ^ sign;
        int64_t result;
        std::memcpy(&result, &sampled, sizeof(result));
        return result;
    }

    // [0,1), even when the generator emits UINT64_MAX.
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
        // Box-Muller needs u1 > 0: 53 random bits plus one, so log() never sees 0.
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

// Compile-time PRNG selection. The default remains the original CSPRNG.
// Generated components may define GENETIC_CIPHER_PRNG_TYPE before including
// this header to opt into an alternate adapter.
#ifndef GENETIC_CIPHER_PRNG_TYPE
# define GENETIC_CIPHER_PRNG_TYPE CryptographicPRNG
#endif
using configured_prng_t = GENETIC_CIPHER_PRNG_TYPE;

// Stages container elements as unsigned 64-bit words while retaining the
// container's active scalar width for reversible radix-digit substitutions.
class RadixDictionaryBuffer {
    size_t m_element_bits;
    std::vector<uint64_t> m_words;
    size_t m_radix = 0;

    static size_t checked_element_bits(const container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits == 0 || bits > 64)
            throw std::invalid_argument(
                "RadixDictionaryTransform requires a 1..64-bit scalar mode");
        return bits;
    }

public:
    explicit RadixDictionaryBuffer(const container_t& data)
        : m_element_bits(checked_element_bits(data)) {
        m_words.reserve(data.element_count());
        for (size_t i = 0; i < data.element_count(); ++i)
            m_words.push_back(data.get_element(i));
    }

    size_t   size()  const { return m_words.size(); }
    size_t   radix() const { return m_radix; }
    uint64_t get(size_t index) const { return m_words.at(index); }
    void     set(size_t index, uint64_t value) { m_words.at(index) = value; }

    void transform(PrngInterface& prng, bool inverse) {
        constexpr std::array<size_t, 4> digit_widths{1, 2, 4, 8};
        std::array<size_t, digit_widths.size()> candidates{};
        size_t candidate_count = 0;
        for (size_t digit_bits : digit_widths)
            if (m_element_bits % digit_bits == 0)
                candidates[candidate_count++] = digit_bits;

        // digit_widths contains 1 and every width is divisible by 1, so
        // candidate_count is never zero here.
        const size_t digit_bits =
            candidates[prng.generate_range_u64(0, candidate_count - 1)];
        m_radix = size_t{1} << digit_bits;
        const size_t digit_mask  = m_radix - 1;
        const size_t digit_count = m_element_bits / digit_bits;

        std::vector<std::vector<uint16_t>> dictionaries(
            digit_count, std::vector<uint16_t>(m_radix));
        for (auto& dictionary : dictionaries) {
            for (size_t digit = 0; digit < m_radix; ++digit)
                dictionary[digit] = static_cast<uint16_t>(digit);
            for (size_t i = m_radix; i > 1; --i) {
                const size_t j = static_cast<size_t>(prng.generate_range_u64(0, i - 1));
                std::swap(dictionary[i - 1], dictionary[j]);
            }
            if (inverse) {
                std::vector<uint16_t> inverse_dictionary(m_radix);
                for (size_t digit = 0; digit < m_radix; ++digit)
                    inverse_dictionary[dictionary[digit]] = static_cast<uint16_t>(digit);
                dictionary.swap(inverse_dictionary);
            }
        }
        for (uint64_t& word : m_words) {
            uint64_t transformed = 0;
            for (size_t position = 0; position < digit_count; ++position) {
                const size_t shift = position * digit_bits;
                const size_t digit = static_cast<size_t>((word >> shift) & digit_mask);
                transformed |= static_cast<uint64_t>(dictionaries[position][digit]) << shift;
            }
            word = transformed;
        }
    }

    void write_back(container_t& data) const {
        if (data.element_count() != m_words.size() ||
            bit_mode_to_size(data.global_mode()) != m_element_bits)
            throw std::invalid_argument(
                "RadixDictionaryBuffer target does not match its source");
        for (size_t i = 0; i < m_words.size(); ++i)
            data.set_element(i, m_words[i]);
    }
};

// ============================================================================
// Grid2D Class for Shape Operations
// ============================================================================
class Grid2D {
private:
    size_t m_width, m_height, m_total_elements;

public:
    Grid2D(size_t total_elements) {
        m_width  = static_cast<size_t>(std::sqrt(total_elements));
        m_height = m_width;
        while (m_width * m_height > total_elements) m_height--;
        m_total_elements = m_width * m_height;
    }

    size_t width()  const { return m_width; }
    size_t height() const { return m_height; }
    size_t total()  const { return m_total_elements; }

    size_t index(size_t x, size_t y) const {
        return (x < m_width && y < m_height) ? y * m_width + x : SIZE_MAX;
    }
    bool is_valid(size_t x, size_t y) const { return x < m_width && y < m_height; }

    void swap_elements(container_t& data, size_t i1, size_t i2) const {
        uint64_t v1 = data.get_element(i1);
        uint64_t v2 = data.get_element(i2);
        data.set_element(i1, v2);
        data.set_element(i2, v1);
    }

    void swap_rows(size_t row1, size_t row2, container_t& data) const {
        if (row1 >= m_height || row2 >= m_height) return;
        for (size_t x = 0; x < m_width; ++x)
            swap_elements(data, index(x, row1), index(x, row2));
    }

    void swap_columns(size_t col1, size_t col2, container_t& data) const {
        if (col1 >= m_width || col2 >= m_width) return;
        for (size_t y = 0; y < m_height; ++y)
            swap_elements(data, index(col1, y), index(col2, y));
    }

    std::vector<size_t> get_row(size_t row) const {
        std::vector<size_t> result;
        if (row < m_height)
            for (size_t x = 0; x < m_width; ++x)
                result.push_back(index(x, row));
        return result;
    }

    std::vector<size_t> get_column(size_t col) const {
        std::vector<size_t> result;
        if (col < m_width)
            for (size_t y = 0; y < m_height; ++y)
                result.push_back(index(col, y));
        return result;
    }

    std::vector<size_t> plot_line(int x0, int y0, int x1, int y1) const {
        std::vector<size_t> points;
        const int dx = std::abs(x1 - x0);
        const int sx = x0 < x1 ? 1 : -1;
        const int dy = -std::abs(y1 - y0);
        const int sy = y0 < y1 ? 1 : -1;
        int error = dx + dy;
        while (true) {
            if (x0 >= 0 && y0 >= 0 &&
                is_valid(static_cast<size_t>(x0), static_cast<size_t>(y0))) {
                points.push_back(index(static_cast<size_t>(x0), static_cast<size_t>(y0)));
            }
            if (x0 == x1 && y0 == y1) break;
            const int twice_error = 2 * error;
            if (twice_error >= dy) { error += dy; x0 += sx; }
            if (twice_error <= dx) { error += dx; y0 += sy; }
        }
        return points;
    }
};

// ============================================================================
// Gray-code styles and GrainStore
// ============================================================================
enum class GrayCodeStyle : uint8_t {
    Standard = 0,   // x ^ (x >> 1)
    Shifted  = 1,   // x ^ (x >> k)
    Left     = 2,   // x ^ (x << k)
    Split    = 3,   // independent standard Gray code on each half
    Rotated  = 4    // rotate, standard Gray code, rotate back
};

template<GrayCodeStyle... Styles>
struct GrayCodeStyleList {
    static_assert(sizeof...(Styles) > 0, "GrayCodeStyleList needs at least one style");
    static constexpr size_t count = sizeof...(Styles);
    inline static constexpr std::array<GrayCodeStyle, sizeof...(Styles)> styles{Styles...};
    static constexpr GrayCodeStyle at(uint64_t index) noexcept {
        return styles[static_cast<size_t>(index % count)];
    }
};

namespace grain_detail {

constexpr uint64_t mask_bits(size_t bits) noexcept {
    return bits >= 64 ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1);
}

// Rotations stay inside the element width (never shift by >= 64).
constexpr uint64_t rotl(uint64_t v, unsigned r, size_t bits) noexcept {
    const uint64_t m = mask_bits(bits);
    v &= m;
    r = bits ? static_cast<unsigned>(r % bits) : 0U;
    return r == 0 ? v : (((v << r) | (v >> (bits - r))) & m);
}
constexpr uint64_t rotr(uint64_t v, unsigned r, size_t bits) noexcept {
    const uint64_t m = mask_bits(bits);
    v &= m;
    r = bits ? static_cast<unsigned>(r % bits) : 0U;
    return r == 0 ? v : (((v >> r) | (v << (bits - r))) & m);
}

// Per-element style parameter: a pure function of (index, style, width), so the
// inverse needs no stored state and consumes no PRNG output.
constexpr unsigned parameter(size_t bits, uint64_t index, GrayCodeStyle style) noexcept {
    return bits > 1
        ? 1U + static_cast<unsigned>((index + static_cast<uint64_t>(style)) % (bits - 1))
        : 1U;
}

} // namespace grain_detail

// GrainStore is a list of Gray-code styles applied to ONE element at the moment
// it is stored (inside the transform's set_element call), not as a separate pass.
// An empty list means no additional operation.
//
// Random API (bitwise transforms and MultiGrayCode):
//   apply(value, bits, prng) / inverse(value, bits, prng)
//     Style chosen with prng.generate_u64() through the same at() lookup
//     MultiGrayCode uses; Shifted/Left/Rotated draw their parameter with
//     prng.generate_range_u64(1, bits - 1). Forward and inverse draw in the same
//     order from an identically seeded PRNG, so no state is stored.
//     A single-style list draws nothing for the style.
// Positional API (permutations and shapes, where no PRNG is at hand):
//   apply_at(value, bits, index) / inverse_at(value, bits, index)
//     Style and parameter are pure functions of the index.
template<GrayCodeStyle... Styles>
struct GrainStore {
    static constexpr size_t count = sizeof...(Styles);
    inline static constexpr std::array<GrayCodeStyle, count> styles{Styles...};

    static constexpr GrayCodeStyle at(uint64_t index) noexcept {
        static_assert(count > 0, "GrainStore::at requires at least one GrayCodeStyle");
        return styles[static_cast<size_t>(index % count)];
    }

    // Same as at(), but total: an empty store reports Standard.
    static constexpr GrayCodeStyle get_style(uint64_t index) noexcept {
        if constexpr (count == 0) { (void)index; return GrayCodeStyle::Standard; }
        else return styles[static_cast<size_t>(index % count)];
    }

    // ---- single-value kernels: style + parameter already chosen
    static constexpr uint64_t encode(GrayCodeStyle style, unsigned k,
                                     uint64_t value, size_t bits) noexcept {
        using namespace grain_detail;
        const uint64_t mask = mask_bits(bits);
        value &= mask;
        switch (style) {
        case GrayCodeStyle::Standard: return (value ^ (value >> 1)) & mask;
        case GrayCodeStyle::Shifted:  return (value ^ (value >> k)) & mask;
        case GrayCodeStyle::Left:     return (value ^ (value << k)) & mask;
        case GrayCodeStyle::Split: {
            const size_t lo = bits / 2;
            const uint64_t lv = value & mask_bits(lo);
            const uint64_t hv = value >> lo;
            return (((hv ^ (hv >> 1)) << lo) | (lv ^ (lv >> 1))) & mask;
        }
        case GrayCodeStyle::Rotated: {
            const uint64_t q = rotl(value, k, bits);
            return rotr(q ^ (q >> 1), k, bits);
        }
        }
        return value;
    }

    static constexpr uint64_t decode(GrayCodeStyle style, unsigned k,
                                     uint64_t value, size_t bits) noexcept {
        using namespace grain_detail;
        const uint64_t mask = mask_bits(bits);
        value &= mask;
        switch (style) {
        case GrayCodeStyle::Standard:
            for (size_t sh = 1; sh < bits; sh <<= 1) value ^= (value >> sh);
            return value & mask;
        case GrayCodeStyle::Shifted:
            for (size_t sh = k; sh < bits; sh <<= 1) value ^= (value >> sh);
            return value & mask;
        case GrayCodeStyle::Left:
            for (size_t sh = k; sh < bits; sh <<= 1)
                value = (value ^ (value << sh)) & mask;
            return value;
        case GrayCodeStyle::Split: {
            const size_t lo = bits / 2, hi = bits - lo;
            uint64_t a = value & mask_bits(lo), b = (value >> lo) & mask_bits(hi);
            for (size_t sh = 1; sh < lo; sh <<= 1) a ^= (a >> sh);
            for (size_t sh = 1; sh < hi; sh <<= 1) b ^= (b >> sh);
            return ((b << lo) | a) & mask;
        }
        case GrayCodeStyle::Rotated: {
            uint64_t q = rotl(value, k, bits);
            for (size_t sh = 1; sh < bits; sh <<= 1) q ^= (q >> sh);
            return rotr(q, k, bits);
        }
        }
        return value;
    }

    static constexpr bool needs_parameter(GrayCodeStyle style) noexcept {
        return style == GrayCodeStyle::Shifted || style == GrayCodeStyle::Left ||
               style == GrayCodeStyle::Rotated;
    }

    // ---- random API
    template<typename PRNG>
    static uint64_t apply(uint64_t value, size_t bits, PRNG& prng) {
        if constexpr (count == 0) { (void)bits; (void)prng; return value; }
        else {
            const GrayCodeStyle style = (count == 1) ? styles[0] : at(prng.generate_u64());
            unsigned k = 1;
            if (needs_parameter(style) && bits > 1)
                k = static_cast<unsigned>(prng.generate_range_u64(1, bits - 1));
            return encode(style, k, value, bits);
        }
    }

    template<typename PRNG>
    static uint64_t inverse(uint64_t value, size_t bits, PRNG& prng) {
        if constexpr (count == 0) { (void)bits; (void)prng; return value; }
        else {
            const GrayCodeStyle style = (count == 1) ? styles[0] : at(prng.generate_u64());
            unsigned k = 1;
            if (needs_parameter(style) && bits > 1)
                k = static_cast<unsigned>(prng.generate_range_u64(1, bits - 1));
            return decode(style, k, value, bits);
        }
    }

    // ---- positional API: deterministic, no PRNG
    static constexpr uint64_t apply_at(uint64_t value, size_t bits,
                                       uint64_t index) noexcept {
        if constexpr (count == 0) { (void)bits; (void)index; return value; }
        else {
            const GrayCodeStyle style = get_style(index);
            return encode(style, grain_detail::parameter(bits, index, style), value, bits);
        }
    }

    static constexpr uint64_t inverse_at(uint64_t value, size_t bits,
                                         uint64_t index) noexcept {
        if constexpr (count == 0) { (void)bits; (void)index; return value; }
        else {
            const GrayCodeStyle style = get_style(index);
            return decode(style, grain_detail::parameter(bits, index, style), value, bits);
        }
    }
};

struct ShapePermutation {
    std::vector<size_t> indices;
    size_t shift = 0;
    bool   pairwise_swap = false;
};

inline void add_shape_rotation(std::vector<ShapePermutation>& operations,
                               std::vector<size_t> indices,
                               PrngInterface& prng) {
    if (indices.size() < 2) return;
    const auto shift = static_cast<size_t>(
        prng.generate_range_u64(1, indices.size() - 1));
    operations.push_back({std::move(indices), shift});
}

// Applies (or undoes) a list of shape permutations. With a non-empty GrainPolicy
// each moved value is also Gray-coded for the position it occupies: encoded at its
// DESTINATION when moving forward, decoded at its SOURCE (the position it was
// encoded for) when moving back. The default empty policy is a pure permutation.
template<typename GrainPolicy = GrainStore<>>
inline void apply_shape_permutations(container_t& data,
                                     const std::vector<ShapePermutation>& operations,
                                     bool inverse) {
    size_t bits = 0;
    if constexpr (GrainPolicy::count != 0) {
        bits = bit_mode_to_size(data.global_mode());
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("GrainStore requires 1..64-bit elements");
    }
    auto encode = [&](uint64_t v, size_t position) -> uint64_t {
        if constexpr (GrainPolicy::count != 0)
            return GrainPolicy::apply_at(v, bits, position);
        else { (void)position; return v; }
    };
    auto decode = [&](uint64_t v, size_t position) -> uint64_t {
        if constexpr (GrainPolicy::count != 0)
            return GrainPolicy::inverse_at(v, bits, position);
        else { (void)position; return v; }
    };

    auto apply = [&](const ShapePermutation& operation) {
        const size_t count = operation.indices.size();
        if (operation.pairwise_swap) {
            for (size_t i = 0; i + 1 < count; i += 2) {
                const size_t pa = operation.indices[i];
                const size_t pb = operation.indices[i + 1];
                const uint64_t first  = data.get_element(pa);
                const uint64_t second = data.get_element(pb);
                if (!inverse) {
                    data.set_element(pa, encode(second, pa));
                    data.set_element(pb, encode(first, pb));
                } else {
                    data.set_element(pa, decode(second, pb));
                    data.set_element(pb, decode(first, pa));
                }
            }
            return;
        }
        const size_t shift = inverse ? count - operation.shift : operation.shift;
        std::vector<uint64_t> values;
        values.reserve(count);
        for (size_t index : operation.indices)
            values.push_back(data.get_element(index));
        for (size_t i = 0; i < count; ++i) {
            const size_t destination = operation.indices[(i + shift) % count];
            data.set_element(destination,
                inverse ? decode(values[i], operation.indices[i])
                        : encode(values[i], destination));
        }
    };

    if (inverse) {
        for (size_t i = operations.size(); i-- > 0;)
            apply(operations[i]);
    } else {
        for (const auto& operation : operations)
            apply(operation);
    }
}

// ============================================================================
// Shape Transform Base Class
// ============================================================================
struct ShapeContext {
    PrngInterface& prng;
    const DistributionParams& params;
    size_t  total_elements;
    BitMode bit_mode;
    size_t  current_round;

    ShapeContext(PrngInterface& p, const DistributionParams& par,
                 size_t total, BitMode mode)
        : prng(p), params(par), total_elements(total), bit_mode(mode),
          current_round(0) {}
};

class ShapeTransform {
protected:
    DistributionParams m_params;
public:
    explicit ShapeTransform(const DistributionParams& params = DistributionParams())
        : m_params(params) {}
    virtual ~ShapeTransform() = default;
    virtual void transform(container_t& data, ShapeContext& ctx) = 0;
    virtual void inverse_transform(container_t& data, ShapeContext& ctx) = 0;
    virtual std::string name() const = 0;
};

// ============================================================================
// Reversible mathematical transform plugins
// ============================================================================
namespace math_transform_detail {

inline constexpr std::array<std::uint8_t, 12> k8BitPrimes{{
    5, 13, 29, 37, 53, 61, 101, 109, 149, 157, 173, 181
}};

inline constexpr std::array<std::uint16_t, 12> k16BitPrimes{{
    0xff9d, 0xff85, 0xff65, 0xff4d, 0xff1d, 0xff0d,
    0xfef5, 0xfebd, 0xfe95, 0xfe75, 0xfe4d, 0xfe1d
}};

inline constexpr std::array<std::uint32_t, 12> k32BitPrimes{{
    0xffffff9dU, 0xffffff95U, 0xfffffef5U, 0xfffffed5U,
    0xfffffec5U, 0xfffffe7dU, 0xfffffe5dU, 0xfffffe2dU,
    0xfffffe1dU, 0xfffffd85U, 0xfffffccdU, 0xfffffc65U
}};

inline constexpr std::array<std::uint64_t, 12> k64BitPrimes{{
    UINT64_C(0xffffffffffffffc5), UINT64_C(0xffffffffffffffad),
    UINT64_C(0xffffffffffffff4d), UINT64_C(0xfffffffffffffebd),
    UINT64_C(0xfffffffffffffe95), UINT64_C(0xfffffffffffffcb5),
    UINT64_C(0xfffffffffffffc7d), UINT64_C(0xfffffffffffffb2d),
    UINT64_C(0xfffffffffffffb05), UINT64_C(0xfffffffffffffad5),
    UINT64_C(0xfffffffffffffa9d), UINT64_C(0xfffffffffffffa3d)
}};

inline constexpr std::uint64_t mask_for_width(std::size_t width) noexcept {
    return width >= 64 ? UINT64_MAX
                       : (width == 0 ? 0 : ((UINT64_C(1) << width) - 1));
}

inline std::uint64_t prime_for_width(std::size_t width, std::size_t index) noexcept {
    if (width <= 8)  return k8BitPrimes[index % k8BitPrimes.size()];
    if (width <= 16) return k16BitPrimes[index % k16BitPrimes.size()];
    if (width <= 32) return k32BitPrimes[index % k32BitPrimes.size()];
    return k64BitPrimes[index % k64BitPrimes.size()];
}

// Unsigned overflow is defined modulo 2^64; masking therefore gives exact
// multiplication modulo 2^width for every supported width <= 64.
inline std::uint64_t mul2w(std::uint64_t a, std::uint64_t b,
                           std::size_t width) noexcept {
    return (a * b) & mask_for_width(width);
}
inline std::uint64_t add2w(std::uint64_t a, std::uint64_t b,
                           std::size_t width) noexcept {
    return (a + b) & mask_for_width(width);
}
inline std::uint64_t sub2w(std::uint64_t a, std::uint64_t b,
                           std::size_t width) noexcept {
    return (a - b) & mask_for_width(width);
}

inline std::uint64_t pow2w(std::uint64_t base, std::uint64_t exponent,
                           std::size_t width) noexcept {
    const auto mask = mask_for_width(width);
    std::uint64_t result = UINT64_C(1) & mask;
    base &= mask;
    while (exponent) {
        if (exponent & 1U) result = mul2w(result, base, width);
        exponent >>= 1U;
        if (exponent) base = mul2w(base, base, width);
    }
    return result;
}

// Newton iteration; value must be odd. Six rounds reach 64 bits from a one-bit
// inverse; narrower results are obtained by masking.
inline std::uint64_t inverse_odd2w(std::uint64_t value, std::size_t width) {
    if ((value & 1U) == 0 || width == 0 || width > 64)
        throw std::logic_error("inverse_odd2w requires an odd value and width 1..64");
    std::uint64_t x = value;
    for (unsigned i = 0; i < 6; ++i)
        x = mul2w(x, sub2w(2, mul2w(value, x, width), width), width);
    return x & mask_for_width(width);
}

// Discrete logarithm in the cyclic subgroup {z : z == 1 (mod 4)}.
// The supplied base must be 5 (mod 8), hence has order 2^(width-2).
inline std::uint64_t log_generator2w(std::uint64_t base,
                                     std::uint64_t target,
                                     std::size_t width) {
    if (width < 4 || width > 64 || (base & 7U) != 5U || (target & 3U) != 1U)
        throw std::logic_error("invalid 2-adic discrete-log domain");
    std::uint64_t exponent = 0;
    std::uint64_t current  = 1;
    for (std::size_t bit = 0; bit < width - 2; ++bit) {
        const std::uint64_t ratio = mul2w(target, inverse_odd2w(current, width), width);
        if ((ratio >> (bit + 2)) & 1U) {
            exponent |= (UINT64_C(1) << bit);
            current = mul2w(current, pow2w(base, UINT64_C(1) << bit, width), width);
        }
    }
    return exponent & mask_for_width(width - 2);
}

inline std::uint64_t choose_generator(std::uint64_t random,
                                      std::size_t width) noexcept {
    // Every table member is prime and 5 mod 8. Masking to width >= 4 preserves
    // the 5 mod 8 residue and full order 2^(width-2).
    return prime_for_width(width, static_cast<std::size_t>(random % 12U)) &
           mask_for_width(width);
}

inline std::vector<std::size_t> affine_permutation(std::size_t count,
                                                   std::uint64_t seed,
                                                   bool stern_brocot) {
    std::vector<std::size_t> p(count);
    if (count == 0) return p;

    // Derive a candidate multiplier from prime material or a Stern-Brocot
    // left/right mediant walk, then advance to a unit modulo count.
    std::uint64_t candidate = seed | 1U;
    if (stern_brocot) {
        std::uint64_t left = 0, right = 1;
        std::uint64_t numerator = 1, denominator = 1;
        for (unsigned bit = 0; bit < 64; ++bit) {
            if ((seed >> bit) & 1U) {
                left = numerator;
                numerator = left + right;
            } else {
                right = denominator;
                denominator = left + right;
            }
            // Keep the path arithmetic bounded and deterministic.
            numerator   = (numerator | 1U);
            denominator = (denominator | 1U);
        }
        candidate ^= numerator + (denominator << 1U);
    } else {
        candidate = prime_for_width(64, static_cast<std::size_t>(seed % 12U));
        candidate ^= (seed << 1U);
    }

    std::size_t a = static_cast<std::size_t>(candidate % count);
    if (a == 0) a = 1;
    while (std::gcd(a, count) != 1) {
        ++a;
        if (a == count) a = 1;
    }
    const std::size_t b = static_cast<std::size_t>((seed >> 17U) % count);

    for (std::size_t i = 0; i < count; ++i) {
        // Overflow-safe modular multiplication by repeated doubling.
        std::size_t x = a, y = i, product = 0;
        while (y) {
            if (y & 1U)
                product = (product >= count - x) ? product - (count - x) : product + x;
            y >>= 1U;
            if (y) x = (x >= count - x) ? x - (count - x) : x + x;
        }
        p[i] = (product >= count - b) ? product - (count - b) : product + b;
    }
    return p;
}

inline void permute_forward(container_t& data,
                            const std::vector<std::size_t>& permutation) {
    const std::size_t n = permutation.size();
    std::vector<std::uint64_t> old(n);
    for (std::size_t i = 0; i < n; ++i) old[i] = data.get_element(i);
    for (std::size_t i = 0; i < n; ++i) data.set_element(permutation[i], old[i]);
}

inline void permute_inverse(container_t& data,
                            const std::vector<std::size_t>& permutation) {
    const std::size_t n = permutation.size();
    std::vector<std::uint64_t> old(n);
    for (std::size_t i = 0; i < n; ++i) old[i] = data.get_element(i);
    for (std::size_t i = 0; i < n; ++i) data.set_element(i, old[permutation[i]]);
}

} // namespace math_transform_detail

// Exponentiation on the subgroup 1 (mod 4), while preserving the low two bits.
// This is a permutation of every w-bit value for w >= 4.
class ModExpTransform final : public ShapeTransform {
public:
    explicit ModExpTransform(const DistributionParams& p = DistributionParams())
        : ShapeTransform(p) {}
    std::string name() const override { return "ModExpTransform"; }

    void transform(container_t& data, ShapeContext& ctx) override {
        const auto width  = bit_mode_to_size(data.global_mode());
        const auto random = ctx.prng.generate_u64();   // also consumed for no-op widths
        if (width < 4 || width > 64) return;
        const auto base     = math_transform_detail::choose_generator(random, width);
        const auto low_mask = UINT64_C(3);
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            const auto x = data.get_element(i);
            const auto e = x >> 2U;
            const auto y = math_transform_detail::pow2w(base, e, width);
            data.set_element(i, (y & ~low_mask) | (x & low_mask));
        }
    }

    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        const auto width  = bit_mode_to_size(data.global_mode());
        const auto random = ctx.prng.generate_u64();
        if (width < 4 || width > 64) return;
        const auto base = math_transform_detail::choose_generator(random, width);
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            const auto y      = data.get_element(i);
            const auto target = (y & ~UINT64_C(3)) | UINT64_C(1);
            const auto e = math_transform_detail::log_generator2w(base, target, width);
            data.set_element(i, (e << 2U) | (y & UINT64_C(3)));
        }
    }
};

// The forward is the inverse mapping of ModExpTransform; inverse_transform
// performs exponentiation. Useful as an independently selectable stage.
class DiscreteLogTransform final : public ShapeTransform {
public:
    explicit DiscreteLogTransform(const DistributionParams& p = DistributionParams())
        : ShapeTransform(p) {}
    std::string name() const override { return "DiscreteLogTransform"; }

    void transform(container_t& data, ShapeContext& ctx) override {
        const auto width  = bit_mode_to_size(data.global_mode());
        const auto random = ctx.prng.generate_u64();
        if (width < 4 || width > 64) return;
        const auto base = math_transform_detail::choose_generator(random, width);
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            const auto x      = data.get_element(i);
            const auto target = (x & ~UINT64_C(3)) | UINT64_C(1);
            const auto e = math_transform_detail::log_generator2w(base, target, width);
            data.set_element(i, (e << 2U) | (x & UINT64_C(3)));
        }
    }

    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        const auto width  = bit_mode_to_size(data.global_mode());
        const auto random = ctx.prng.generate_u64();
        if (width < 4 || width > 64) return;
        const auto base = math_transform_detail::choose_generator(random, width);
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            const auto x = data.get_element(i);
            const auto e = x >> 2U;
            const auto y = math_transform_detail::pow2w(base, e, width);
            data.set_element(i, (y & ~UINT64_C(3)) | (x & UINT64_C(3)));
        }
    }
};

// Bijective affine permutation i -> a*i+b (mod n), with gcd(a,n)=1.
class PrimeIndexPermute final : public ShapeTransform {
public:
    explicit PrimeIndexPermute(const DistributionParams& p = DistributionParams())
        : ShapeTransform(p) {}
    std::string name() const override { return "PrimeIndexPermute"; }

    void transform(container_t& data, ShapeContext& ctx) override {
        const auto seed = ctx.prng.generate_u64();
        const auto p = math_transform_detail::affine_permutation(
            data.element_count(), seed, false);
        math_transform_detail::permute_forward(data, p);
    }
    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        const auto seed = ctx.prng.generate_u64();
        const auto p = math_transform_detail::affine_permutation(
            data.element_count(), seed, false);
        math_transform_detail::permute_inverse(data, p);
    }
};

// Per-position multiplication by an odd embedded prime, followed by a
// seed-derived translation. Both are invertible modulo 2^width.
class PrimeFactorCascade final : public ShapeTransform {
public:
    explicit PrimeFactorCascade(const DistributionParams& p = DistributionParams())
        : ShapeTransform(p) {}
    std::string name() const override { return "PrimeFactorCascade"; }

    void transform(container_t& data, ShapeContext& ctx) override {
        const auto width = bit_mode_to_size(data.global_mode());
        const auto seed  = ctx.prng.generate_u64();
        if (width == 0 || width > 64) return;
        const auto mask   = math_transform_detail::mask_for_width(width);
        const auto addend = seed & mask;
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            const auto prime = math_transform_detail::prime_for_width(width, i) & mask;
            const auto x = data.get_element(i);
            data.set_element(i, math_transform_detail::add2w(
                math_transform_detail::mul2w(x, prime, width), addend, width));
        }
    }

    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        const auto width = bit_mode_to_size(data.global_mode());
        const auto seed  = ctx.prng.generate_u64();
        if (width == 0 || width > 64) return;
        const auto mask   = math_transform_detail::mask_for_width(width);
        const auto addend = seed & mask;
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            const auto prime = math_transform_detail::prime_for_width(width, i) & mask;
            const auto inv   = math_transform_detail::inverse_odd2w(prime, width);
            const auto y = data.get_element(i);
            data.set_element(i, math_transform_detail::mul2w(
                math_transform_detail::sub2w(y, addend, width), inv, width));
        }
    }
};

// Reversible continued-fraction-inspired adjacent-pair matrix steps:
// (x,y) -> (a*x+y,x), determinant -1 modulo 2^width.
class ContinuedFractionTransform final : public ShapeTransform {
public:
    explicit ContinuedFractionTransform(const DistributionParams& p = DistributionParams())
        : ShapeTransform(p) {}
    std::string name() const override { return "ContinuedFractionTransform"; }

    void transform(container_t& data, ShapeContext& ctx) override {
        const auto width = bit_mode_to_size(data.global_mode());
        const auto n     = data.element_count();
        std::vector<std::uint64_t> coefficients(n > 0 ? n - 1 : 0);
        for (auto& a : coefficients)
            a = ctx.prng.generate_u64() & math_transform_detail::mask_for_width(width);
        if (width == 0 || width > 64) return;
        for (std::size_t i = 0; i + 1 < n; ++i) {
            const auto x = data.get_element(i);
            const auto y = data.get_element(i + 1);
            const auto u = math_transform_detail::add2w(
                math_transform_detail::mul2w(coefficients[i], x, width), y, width);
            data.set_element(i, u);
            data.set_element(i + 1, x);
        }
    }

    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        const auto width = bit_mode_to_size(data.global_mode());
        const auto n     = data.element_count();
        std::vector<std::uint64_t> coefficients(n > 0 ? n - 1 : 0);
        for (auto& a : coefficients)
            a = ctx.prng.generate_u64() & math_transform_detail::mask_for_width(width);
        if (width == 0 || width > 64) return;
        for (std::size_t j = n; j > 1; --j) {
            const std::size_t i = j - 2;
            const auto u = data.get_element(i);
            const auto x = data.get_element(i + 1);
            const auto y = math_transform_detail::sub2w(
                u, math_transform_detail::mul2w(coefficients[i], x, width), width);
            data.set_element(i, x);
            data.set_element(i + 1, y);
        }
    }
};

// A Stern-Brocot-path-derived affine permutation. The path determines the
// multiplier candidate; coprimality adjustment guarantees bijection.
class SternBrocotPermute final : public ShapeTransform {
public:
    explicit SternBrocotPermute(const DistributionParams& p = DistributionParams())
        : ShapeTransform(p) {}
    std::string name() const override { return "SternBrocotPermute"; }

    void transform(container_t& data, ShapeContext& ctx) override {
        const auto seed = ctx.prng.generate_u64();
        const auto p = math_transform_detail::affine_permutation(
            data.element_count(), seed, true);
        math_transform_detail::permute_forward(data, p);
    }
    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        const auto seed = ctx.prng.generate_u64();
        const auto p = math_transform_detail::affine_permutation(
            data.element_count(), seed, true);
        math_transform_detail::permute_inverse(data, p);
    }
};

// ============================================================================
// Built-in Shape Transforms
// ============================================================================
class SquareTransform : public ShapeTransform {
    struct Region { size_t x, y, width, height, depth; };

    static void validate(const DistributionParams& params) {
        if (!std::isfinite(params.coverage_percentage) ||
            params.coverage_percentage < 0 || params.coverage_percentage > 100 ||
            !std::isfinite(params.subdivision_percentage) ||
            params.subdivision_percentage < 0 || params.subdivision_percentage > 100 ||
            params.min_subdivision_size < 2 ||
            params.max_subdivision_size < params.min_subdivision_size)
            throw std::invalid_argument("Invalid square distribution parameters");
    }

    void collect_ops(ShapeContext& ctx, std::vector<ShapePermutation>& operations) {
        validate(ctx.params);
        Grid2D grid(ctx.total_elements);
        const size_t side = grid.width();
        if (side < 2 || ctx.params.coverage_percentage == 0) return;

        auto include = [&] {
            return ctx.prng.generate_double() * 100.0 < ctx.params.coverage_percentage;
        };

        for (size_t row = 0; row < side; ++row)
            if (include()) add_shape_rotation(operations, grid.get_row(row), ctx.prng);
        for (size_t column = 0; column < side; ++column)
            if (include()) add_shape_rotation(operations, grid.get_column(column), ctx.prng);

        std::vector<Region> pending{{0, 0, side, side, 0}};
        while (!pending.empty()) {
            const Region region = pending.back();
            pending.pop_back();
            const size_t area = region.width * region.height;

            if (ctx.params.recursive_subdivisions &&
                region.depth < ctx.params.recursion_depth &&
                area > ctx.params.min_subdivision_size &&
                region.width > 1 && region.height > 1) {
                const size_t left = region.width / 2;
                const size_t top  = region.height / 2;
                std::array<Region, 4> children{{
                    {region.x, region.y, left, top, region.depth + 1},
                    {region.x + left, region.y, region.width - left, top, region.depth + 1},
                    {region.x, region.y + top, left, region.height - top, region.depth + 1},
                    {region.x + left, region.y + top, region.width - left,
                     region.height - top, region.depth + 1}}};
                std::array<size_t, 4> order{0, 1, 2, 3};
                for (size_t i = order.size(); i > 1; --i) {
                    const size_t j = ctx.prng.generate_range_u64(0, i - 1);
                    std::swap(order[i - 1], order[j]);
                }
                size_t selected = static_cast<size_t>(
                    std::ceil(4.0 * ctx.params.subdivision_percentage / 100.0));
                if (ctx.params.subdivision_percentage > 0)
                    selected = std::max<size_t>(1, selected);
                for (size_t i = 0; i < selected; ++i)
                    pending.push_back(children[order[i]]);
                continue;
            }

            std::vector<size_t> points;
            points.reserve(area);
            for (size_t y = region.y; y < region.y + region.height; ++y)
                for (size_t x = region.x; x < region.x + region.width; ++x)
                    points.push_back(grid.index(x, y));

            for (size_t start = 0; start < points.size();) {
                const size_t remaining = points.size() - start;
                const size_t upper = std::min(ctx.params.max_subdivision_size, remaining);
                const size_t lower = std::min(ctx.params.min_subdivision_size, upper);
                const size_t count = lower == upper
                    ? upper
                    : static_cast<size_t>(ctx.prng.generate_range_u64(lower, upper));
                std::vector<size_t> piece(points.begin() + start,
                                          points.begin() + start + count);
                if (include()) add_shape_rotation(operations, std::move(piece), ctx.prng);
                start += count;
            }
        }

        const size_t line_count = std::max<size_t>(
            1, static_cast<size_t>(side * ctx.params.subdivision_percentage / 100.0));
        for (size_t i = 0; i < line_count; ++i) {
            const int x0 = static_cast<int>(ctx.prng.generate_range_u64(0, side - 1));
            const int y0 = static_cast<int>(ctx.prng.generate_range_u64(0, side - 1));
            const int x1 = static_cast<int>(ctx.prng.generate_range_u64(0, side - 1));
            const int y1 = static_cast<int>(ctx.prng.generate_range_u64(0, side - 1));
            auto line = grid.plot_line(x0, y0, x1, y1);
            if (line.size() > 1 && include())
                add_shape_rotation(operations, std::move(line), ctx.prng);
        }
    }

    void apply(container_t& data, ShapeContext& ctx, bool inverse) {
        std::vector<ShapePermutation> operations;
        collect_ops(ctx, operations);
        apply_shape_permutations(data, operations, inverse);
    }

public:
    explicit SquareTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}
    void transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, false); }
    void inverse_transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, true); }
    std::string name() const override { return "SquareTransform"; }
};

class CircleTransform : public ShapeTransform {
    void collect_ops(ShapeContext& ctx, std::vector<ShapePermutation>& operations) {
        if (!std::isfinite(ctx.params.coverage_percentage) ||
            ctx.params.coverage_percentage < 0 || ctx.params.coverage_percentage > 100 ||
            !std::isfinite(ctx.params.subdivision_percentage) ||
            ctx.params.subdivision_percentage < 0 || ctx.params.subdivision_percentage > 100 ||
            ctx.params.min_subdivision_size < 2 ||
            ctx.params.max_subdivision_size < ctx.params.min_subdivision_size)
            throw std::invalid_argument("Invalid circle distribution parameters");

        Grid2D grid(ctx.total_elements);
        const size_t side = grid.width();
        if (side < 4 || ctx.params.coverage_percentage == 0) return;

        const double center   = (static_cast<double>(side) - 1.0) / 2.0;
        const double radius_x = (static_cast<double>(side) / 2.0) *
                                std::sqrt(ctx.params.coverage_percentage / 100.0);
        const double radius_y = radius_x * 0.72;
        const size_t ring_count = std::max<size_t>(
            2, static_cast<size_t>(side * ctx.params.subdivision_percentage / 100.0));

        std::vector<std::vector<size_t>> rings(ring_count);
        for (size_t y = 0; y < side; ++y) {
            for (size_t x = 0; x < side; ++x) {
                const double dx = (static_cast<double>(x) - center) / radius_x;
                const double dy = (static_cast<double>(y) - center) / radius_y;
                const double radial = std::sqrt(dx * dx + dy * dy);
                if (radial > 1.0) continue;
                const size_t ring = std::min(
                    ring_count - 1, static_cast<size_t>(radial * ring_count));
                rings[ring].push_back(grid.index(x, y));
            }
        }

        auto angle_of = [side, center](size_t index) {
            const double x = static_cast<double>(index % side) - center;
            const double y = static_cast<double>(index / side) - center;
            return std::atan2(y, x);
        };

        for (auto& ring : rings) {
            std::sort(ring.begin(), ring.end(), [&](size_t a, size_t b) {
                const double aa = angle_of(a), ab = angle_of(b);
                return aa == ab ? a < b : aa < ab;
            });
            if (ring.size() > 1)
                add_shape_rotation(operations, ring, ctx.prng);
        }

        for (size_t ring = 0; ring + 1 < rings.size(); ring += 2) {
            const auto& inner = rings[ring];
            const auto& outer = rings[ring + 1];
            const size_t count = std::min(inner.size(), outer.size());
            ShapePermutation exchange;
            exchange.pairwise_swap = true;
            exchange.indices.reserve(count * 2);
            for (size_t i = 0; i < count; ++i) {
                exchange.indices.push_back(inner[i]);
                exchange.indices.push_back(outer[i]);
            }
            if (!exchange.indices.empty()) operations.push_back(std::move(exchange));
        }

        const size_t sweep_count = std::max<size_t>(
            4, static_cast<size_t>(side * ctx.params.subdivision_percentage / 100.0));
        for (size_t sweep = 0; sweep < sweep_count; ++sweep) {
            const double angle = 2.0 * std::acos(-1.0) * sweep / sweep_count;
            const int x1 = static_cast<int>(std::lround(center + (radius_x - 1) * std::cos(angle)));
            const int y1 = static_cast<int>(std::lround(center + (radius_y - 1) * std::sin(angle)));
            auto ray = grid.plot_line(static_cast<int>(std::lround(center)),
                                      static_cast<int>(std::lround(center)), x1, y1);
            add_shape_rotation(operations, std::move(ray), ctx.prng);
        }
    }

    void apply(container_t& data, ShapeContext& ctx, bool inverse) {
        std::vector<ShapePermutation> operations;
        collect_ops(ctx, operations);
        apply_shape_permutations(data, operations, inverse);
    }

public:
    explicit CircleTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}
    void transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, false); }
    void inverse_transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, true); }
    std::string name() const override { return "CircleTransform"; }
};

// ============================================================================
// Operation Tag Structs - All Fully Reversible
// ============================================================================
// Regular polygons rasterized onto the existing square grid. Subdivision clips
// the polygon into four spatial quadrants, producing smaller polygon regions.
// Only positions move; values and the incomplete-grid tail are preserved.
template<size_t Sides>
class RegularPolygonTransform : public ShapeTransform {
    static_assert(Sides >= 3 && Sides <= 64, "Polygon needs 3..64 sides");

    struct Region {
        std::vector<size_t> indices;
        size_t x, y, width, height, depth;
    };

    static void validate(const DistributionParams& p) {
        if (!std::isfinite(p.coverage_percentage) ||
            p.coverage_percentage < 0 || p.coverage_percentage > 100 ||
            !std::isfinite(p.subdivision_percentage) ||
            p.subdivision_percentage < 0 || p.subdivision_percentage > 100 ||
            p.min_subdivision_size < 2 || p.max_subdivision_size < p.min_subdivision_size)
            throw std::invalid_argument("Invalid polygon distribution parameters");
    }

    std::vector<ShapePermutation> make_operations(ShapeContext& ctx) {
        validate(ctx.params);
        Grid2D grid(ctx.total_elements);
        const size_t side = grid.width();
        std::vector<ShapePermutation> operations;
        if (side < 2 || ctx.params.coverage_percentage == 0) return operations;

        const double pi     = std::acos(-1.0);
        const double center = double(side - 1) / 2;
        const double radius = double(side) / 2 *
                              std::sqrt(ctx.params.coverage_percentage / 100.0);

        std::array<std::pair<double, double>, Sides> vertices;
        for (size_t i = 0; i < Sides; ++i) {
            const double angle = -pi / 2 + 2 * pi * double(i) / Sides;
            vertices[i] = {center + radius * std::cos(angle),
                           center + radius * std::sin(angle)};
        }

        std::vector<size_t> polygon_points;
        std::vector<bool> included(grid.total(), false);
        for (size_t y = 0; y < side; ++y) {
            for (size_t x = 0; x < side; ++x) {
                bool inside = false;
                for (size_t i = 0, j = Sides - 1; i < Sides; j = i++) {
                    const auto [xi, yi] = vertices[i];
                    const auto [xj, yj] = vertices[j];
                    const bool crosses = ((yi > double(y)) != (yj > double(y))) &&
                        (double(x) < (xj - xi) * (double(y) - yi) / (yj - yi) + xi);
                    if (crosses) inside = !inside;
                }
                if (inside) {
                    const size_t point = grid.index(x, y);
                    polygon_points.push_back(point);
                    included[point] = true;
                }
            }
        }

        for (size_t i = 0; i < Sides; ++i) {
            const auto [x0, y0] = vertices[i];
            const auto [x1, y1] = vertices[(i + 1) % Sides];
            auto edge = grid.plot_line(static_cast<int>(std::lround(x0)),
                                       static_cast<int>(std::lround(y0)),
                                       static_cast<int>(std::lround(x1)),
                                       static_cast<int>(std::lround(y1)));
            for (size_t point : edge) {
                if (!included[point]) {
                    polygon_points.push_back(point);
                    included[point] = true;
                }
            }
        }
        if (polygon_points.size() < 2) return operations;

        auto add_pieces = [&](std::vector<size_t> points) {
            std::sort(points.begin(), points.end(), [&](size_t a, size_t b) {
                const double ax = double(a % side) - center;
                const double ay = double(a / side) - center;
                const double bx = double(b % side) - center;
                const double by = double(b / side) - center;
                const double angle_a = std::atan2(ay, ax);
                const double angle_b = std::atan2(by, bx);
                if (angle_a != angle_b) return angle_a < angle_b;
                const double radius_a = ax * ax + ay * ay;
                const double radius_b = bx * bx + by * by;
                return radius_a == radius_b ? a < b : radius_a < radius_b;
            });
            for (size_t start = 0; start < points.size();) {
                const size_t remaining = points.size() - start;
                const size_t upper = std::min(ctx.params.max_subdivision_size, remaining);
                const size_t lower = std::min(ctx.params.min_subdivision_size, upper);
                const size_t count = lower == upper
                    ? upper
                    : static_cast<size_t>(ctx.prng.generate_range_u64(lower, upper));
                std::vector<size_t> piece(points.begin() + start,
                                          points.begin() + start + count);
                add_shape_rotation(operations, std::move(piece), ctx.prng);
                start += count;
            }
        };

        if constexpr (Sides == 3) {
            std::array<std::vector<size_t>, 3> sides;
            for (size_t point : polygon_points) {
                const double x = double(point % side), y = double(point / side);
                size_t closest = 0;
                double nearest = std::numeric_limits<double>::max();
                for (size_t vertex = 0; vertex < vertices.size(); ++vertex) {
                    const double dx = x - vertices[vertex].first;
                    const double dy = y - vertices[vertex].second;
                    const double distance = dx * dx + dy * dy;
                    if (distance < nearest) { nearest = distance; closest = vertex; }
                }
                sides[closest].push_back(point);
            }
            for (const auto& side_points : sides) add_pieces(side_points);

            std::sort(sides[1].begin(), sides[1].end());
            std::sort(sides[2].begin(), sides[2].end());
            const size_t paired = std::min(sides[1].size(), sides[2].size());
            ShapePermutation exchange;
            exchange.pairwise_swap = true;
            exchange.indices.reserve(paired * 2);
            for (size_t i = 0; i < paired; ++i) {
                exchange.indices.push_back(sides[1][i]);
                exchange.indices.push_back(sides[2][i]);
            }
            if (!exchange.indices.empty()) operations.push_back(std::move(exchange));

            const int cx = static_cast<int>(std::lround(center));
            const int cy = static_cast<int>(std::lround(center));
            for (const auto& [vx, vy] : vertices) {
                auto median = grid.plot_line(cx, cy, static_cast<int>(std::lround(vx)),
                                             static_cast<int>(std::lround(vy)));
                add_shape_rotation(operations, std::move(median), ctx.prng);
            }
        } else {
            std::vector<Region> pending;
            pending.push_back({polygon_points, 0, 0, side, side, 0});
            while (!pending.empty()) {
                Region region = std::move(pending.back());
                pending.pop_back();
                if (region.indices.size() < 2) continue;

                const size_t left = region.width / 2;
                const size_t top  = region.height / 2;
                if (ctx.params.recursive_subdivisions &&
                    region.depth < ctx.params.recursion_depth &&
                    region.indices.size() > ctx.params.min_subdivision_size &&
                    region.width > 1 && region.height > 1) {
                    std::array<Region, 4> children{{
                        {{}, region.x, region.y, left, top, region.depth + 1},
                        {{}, region.x + left, region.y, region.width - left,
                         top, region.depth + 1},
                        {{}, region.x, region.y + top, left, region.height - top,
                         region.depth + 1},
                        {{}, region.x + left, region.y + top, region.width - left,
                         region.height - top, region.depth + 1}}};
                    for (size_t point : region.indices) {
                        const size_t quadrant =
                            (point % side >= region.x + left ? 1 : 0) +
                            (point / side >= region.y + top  ? 2 : 0);
                        children[quadrant].indices.push_back(point);
                    }
                    std::array<size_t, 4> order{0, 1, 2, 3};
                    for (size_t i = order.size(); i > 1; --i) {
                        const size_t j = ctx.prng.generate_range_u64(0, i - 1);
                        std::swap(order[i - 1], order[j]);
                    }
                    size_t selected = static_cast<size_t>(
                        std::ceil(4.0 * ctx.params.subdivision_percentage / 100.0));
                    if (ctx.params.subdivision_percentage > 0)
                        selected = std::max<size_t>(1, selected);
                    for (size_t i = 0; i < selected; ++i)
                        if (!children[order[i]].indices.empty())
                            pending.push_back(std::move(children[order[i]]));
                }
                add_pieces(std::move(region.indices));
            }
        }
        return operations;
    }

    void apply(container_t& data, ShapeContext& ctx, bool inverse) {
        auto operations = make_operations(ctx);
        apply_shape_permutations(data, operations, inverse);
    }

public:
    explicit RegularPolygonTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}
    void transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, false); }
    void inverse_transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, true); }
    std::string name() const override {
        return "Polygon" + std::to_string(Sides) + "Transform";
    }
};

using TriangleTransform = RegularPolygonTransform<3>;
using PentagonTransform = RegularPolygonTransform<5>;
using HexagonTransform  = RegularPolygonTransform<6>;
using OctagonTransform  = RegularPolygonTransform<8>;
using PolygonTransform  = HexagonTransform;

template<size_t GrowthPercentage>
struct StealthGrowth {
    static_assert(GrowthPercentage <= 100000,
                  "StealthGrowth percentage is unreasonably large");
    static constexpr size_t percentage = GrowthPercentage;
};

template<typename T>
struct stealth_growth_traits {
    static constexpr bool   is  = false;
    static constexpr size_t pct = 0;
};
template<size_t P>
struct stealth_growth_traits<StealthGrowth<P>> {
    static constexpr bool   is  = true;
    static constexpr size_t pct = P;
};

enum class GrainOperationKind : uint8_t {
    Scatter, Shuffle, Diffuse, Mix, MixRotateXor, HashChainMixer, Permute,
    Rotate, Flip, Swap, BufferBitwiseTransform, BufferBitwiseTransform128,
    RadixDictionaryTransform, ArithmeticNegate, ArithmeticAdd, ArithmeticSub,
    ArithmeticMul, ArithmeticDiv, ByteSwap, ByteReverse, ByteRotate, WordSwap,
    WordMix, TransformXorShift, TransformChaCha, TransformSbox, TransformPQC,
    TransformChaCha20Poly1305, ChunkPermute, ChunkCascade, Cascade, Spiral,
    Interleave, Entangle, FractalPermute
};

template<typename G, GrainOperationKind K>
struct GrainOperationTag {
    using grain_store = G;
    static constexpr GrainOperationKind grain_kind = K;
};

template<typename T, typename = void>
struct grain_operation_traits {
    static constexpr bool is = false;
    static constexpr GrainOperationKind kind = GrainOperationKind::Scatter;
    using grain_store = GrainStore<>;
};
template<typename T>
struct grain_operation_traits<T, std::void_t<decltype(T::grain_kind),
                                             typename T::grain_store>> {
    static constexpr bool is = true;
    static constexpr GrainOperationKind kind = T::grain_kind;
    using grain_store = typename T::grain_store;
};

#define GC_IS_OPERATION(T,K) \
    (grain_operation_traits<T>::is && grain_operation_traits<T>::kind == GrainOperationKind::K)

template<typename G, typename C>
void apply_grain_stage(C& d) {
    if constexpr (G::count) {
        size_t b = bit_mode_to_size(d.global_mode());
        if (b == 0 || b > 64)
            throw std::invalid_argument("GrainStore requires scalar elements of 1..64 bits");
        for (size_t i = 0; i < d.element_count(); ++i)
            d.set_element(i, G::apply_at(d.get_element(i), b, i));
    }
}
template<typename G, typename C>
void inverse_grain_stage(C& d) {
    if constexpr (G::count) {
        size_t b = bit_mode_to_size(d.global_mode());
        if (b == 0 || b > 64)
            throw std::invalid_argument("GrainStore requires scalar elements of 1..64 bits");
        for (size_t i = 0; i < d.element_count(); ++i)
            d.set_element(i, G::inverse_at(d.get_element(i), b, i));
    }
}

template<typename G = GrainStore<>> struct Scatter : GrainOperationTag<G, GrainOperationKind::Scatter> {};
template<typename G = GrainStore<>> struct Shuffle : GrainOperationTag<G, GrainOperationKind::Shuffle> {};
template<typename G = GrainStore<>> struct Diffuse : GrainOperationTag<G, GrainOperationKind::Diffuse> {};
template<typename G = GrainStore<>> struct Mix     : GrainOperationTag<G, GrainOperationKind::Mix> {};
template<typename G = GrainStore<>> struct MixRotateXor : GrainOperationTag<G, GrainOperationKind::MixRotateXor> {};

// Sequential reversible value mixer. Its state is reproduced from the
// operation-index-reseeded PRNG, so no process-local transform object is needed.
template<typename G = GrainStore<>> struct HashChainMixer : GrainOperationTag<G, GrainOperationKind::HashChainMixer> {};

template<typename G = GrainStore<>> struct Permute : GrainOperationTag<G, GrainOperationKind::Permute> {};
template<typename G = GrainStore<>> struct Rotate  : GrainOperationTag<G, GrainOperationKind::Rotate> {};
template<typename G = GrainStore<>> struct Flip    : GrainOperationTag<G, GrainOperationKind::Flip> {};
template<typename G = GrainStore<>> struct Swap    : GrainOperationTag<G, GrainOperationKind::Swap> {};

// Bitwise tags. GrayCodeStyle / GrayCodeStyleList / GrainStore are declared
// earlier (h6) so shape permutations can use them.
template<typename GrainPolicy = GrainStore<>> struct BitwiseNot         { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseRotL        { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseRotR        { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseReverse     { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseSwapNibbles { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseGrayCode    { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseXor         { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseAnd         { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseOr          { using grain_store = GrainPolicy; };

template<typename T> struct is_bitwise_not : std::false_type {};
template<typename G> struct is_bitwise_not<BitwiseNot<G>> : std::true_type {};
template<typename T> struct is_bitwise_rotl : std::false_type {};
template<typename G> struct is_bitwise_rotl<BitwiseRotL<G>> : std::true_type {};
template<typename T> struct is_bitwise_rotr : std::false_type {};
template<typename G> struct is_bitwise_rotr<BitwiseRotR<G>> : std::true_type {};
template<typename T> struct is_bitwise_reverse : std::false_type {};
template<typename G> struct is_bitwise_reverse<BitwiseReverse<G>> : std::true_type {};
template<typename T> struct is_bitwise_swap_nibbles : std::false_type {};
template<typename G> struct is_bitwise_swap_nibbles<BitwiseSwapNibbles<G>> : std::true_type {};
template<typename T> struct is_bitwise_gray : std::false_type {};
template<typename G> struct is_bitwise_gray<BitwiseGrayCode<G>> : std::true_type {};
template<typename T> struct is_bitwise_xor : std::false_type {};
template<typename G> struct is_bitwise_xor<BitwiseXor<G>> : std::true_type {};
template<typename T> struct is_bitwise_and : std::false_type {};
template<typename G> struct is_bitwise_and<BitwiseAnd<G>> : std::true_type {};
template<typename T> struct is_bitwise_or : std::false_type {};
template<typename G> struct is_bitwise_or<BitwiseOr<G>> : std::true_type {};

// MultiGrayCode applies a selected Gray-code family; its optional GrainStore
// policy is a separate, deterministic per-element Gray-code stage.
template<typename StyleList, bool UsePRNG = false, typename GrainPolicy = GrainStore<>>
struct MultiGrayCode {
    using style_list  = StyleList;
    using grain_store = GrainPolicy;
    static constexpr bool use_prng = UsePRNG;
};
template<typename T> struct is_multi_gray_code : std::false_type {};
template<typename SL, bool UP, typename G>
struct is_multi_gray_code<MultiGrayCode<SL, UP, G>> : std::true_type {};

template<typename G = GrainStore<>> struct BufferBitwiseTransform    : GrainOperationTag<G, GrainOperationKind::BufferBitwiseTransform> {};
template<typename G = GrainStore<>> struct BufferBitwiseTransform128 : GrainOperationTag<G, GrainOperationKind::BufferBitwiseTransform128> {};
template<typename G = GrainStore<>> struct RadixDictionaryTransform  : GrainOperationTag<G, GrainOperationKind::RadixDictionaryTransform> {};

template<typename G = GrainStore<>> struct ArithmeticNegate : GrainOperationTag<G, GrainOperationKind::ArithmeticNegate> {};
template<typename G = GrainStore<>> struct ArithmeticAdd    : GrainOperationTag<G, GrainOperationKind::ArithmeticAdd> {};
template<typename G = GrainStore<>> struct ArithmeticSub    : GrainOperationTag<G, GrainOperationKind::ArithmeticSub> {};
template<typename G = GrainStore<>> struct ArithmeticMul    : GrainOperationTag<G, GrainOperationKind::ArithmeticMul> {};
template<typename G = GrainStore<>> struct ArithmeticDiv    : GrainOperationTag<G, GrainOperationKind::ArithmeticDiv> {};

template<typename G = GrainStore<>> struct ByteSwap    : GrainOperationTag<G, GrainOperationKind::ByteSwap> {};
template<typename G = GrainStore<>> struct ByteReverse : GrainOperationTag<G, GrainOperationKind::ByteReverse> {};
template<typename G = GrainStore<>> struct ByteRotate  : GrainOperationTag<G, GrainOperationKind::ByteRotate> {};
template<typename G = GrainStore<>> struct WordSwap    : GrainOperationTag<G, GrainOperationKind::WordSwap> {};
template<typename G = GrainStore<>> struct WordMix     : GrainOperationTag<G, GrainOperationKind::WordMix> {};

template<typename G = GrainStore<>> struct TransformXorShift : GrainOperationTag<G, GrainOperationKind::TransformXorShift> {};
// Legacy reversible quarter-round-like mixer; not RFC 8439 AEAD.
template<typename G = GrainStore<>> struct TransformChaCha   : GrainOperationTag<G, GrainOperationKind::TransformChaCha> {};
template<typename G = GrainStore<>> struct TransformSbox     : GrainOperationTag<G, GrainOperationKind::TransformSbox> {};
using TransformAES = TransformSbox<>;   // source-compatibility alias; this is not AES

template<typename G = GrainStore<>> struct TransformPQC : GrainOperationTag<G, GrainOperationKind::TransformPQC> {};
// OpenSSL EVP authenticated-encryption terminal stage.
template<typename G = GrainStore<>> struct TransformChaCha20Poly1305 : GrainOperationTag<G, GrainOperationKind::TransformChaCha20Poly1305> {};

// FIX (compile blocker): v6.3 wrote std::is_same_v<Operations, TransformPQC>.
// TransformPQC is a class template, so a bare template-name is not a valid type
// argument and the expression is ill-formed on every instantiation. These traits
// match any grain policy, which is exactly what GC_IS_OPERATION does in dispatch.
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};
template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};

struct PushMode {};
struct PopMode {};
struct SwitchMode {};
struct ModeCycle {};
struct ModeFeedback {};

template<typename G = GrainStore<>> struct ChunkPermute   : GrainOperationTag<G, GrainOperationKind::ChunkPermute> {};
template<typename G = GrainStore<>> struct ChunkCascade   : GrainOperationTag<G, GrainOperationKind::ChunkCascade> {};
template<typename G = GrainStore<>> struct Cascade        : GrainOperationTag<G, GrainOperationKind::Cascade> {};
template<typename G = GrainStore<>> struct Spiral         : GrainOperationTag<G, GrainOperationKind::Spiral> {};
template<typename G = GrainStore<>> struct Interleave     : GrainOperationTag<G, GrainOperationKind::Interleave> {};
template<typename G = GrainStore<>> struct Entangle       : GrainOperationTag<G, GrainOperationKind::Entangle> {};
template<typename G = GrainStore<>> struct FractalPermute : GrainOperationTag<G, GrainOperationKind::FractalPermute> {};

template<typename... MixerTypes> struct Avalanche {};
template<typename... MixerTypes> struct ChaosInject {};

// Mixer contract: static apply(value, bits, key) and inverse(value, bits, key),
// each a bijection modulo 2^bits. The pipeline selects mixer types and repeat
// counts from its operation PRNG and regenerates the same schedule on inversion.
struct MixerXor {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
        return (v ^ key) & width_mask(bits);
    }
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
        return apply(v, bits, key);
    }
};

struct MixerAdd {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
        return (v + key) & width_mask(bits);
    }
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
        return (v - key) & width_mask(bits);
    }
};

struct MixerRotate {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
        if (bits <= 1) return v & width_mask(bits);
        const unsigned r = static_cast<unsigned>(key % bits);
        return r ? ((v << r) | (v >> (bits - r))) & width_mask(bits)
                 : v & width_mask(bits);
    }
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
        if (bits <= 1) return v & width_mask(bits);
        const unsigned r = static_cast<unsigned>(key % bits);
        return r ? ((v >> r) | (v << (bits - r))) & width_mask(bits)
                 : v & width_mask(bits);
    }
};

struct MixerMultiply {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t mask = width_mask(bits);
        return (v * ((key | 1ULL) & mask)) & mask;
    }
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t mask = width_mask(bits);
        uint64_t odd = (key | 1ULL) & mask;
        if (bits == 1) odd = 1;
        uint64_t x = odd;
        for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
        return (v * x) & mask;
    }
};

template<typename... MixerTypes> struct BufferMixer {};
template<typename... MixerTypes> struct DualBlockWeave {};
template<typename... MixerTypes> struct InstructionCascade {};
template<typename... MixerTypes> struct StateMachineMix {};
template<typename... MixerTypes> struct LoopFusion {};
template<typename... MixerTypes> struct BlockResonance {};

template<typename T> struct mixer_transform_traits {
    static constexpr int kind = 0;
    using tuple = std::tuple<>;
};

using DefaultMixerTuple = std::tuple<MixerXor, MixerRotate, MixerAdd, MixerMultiply>;

template<typename... M> struct mixer_transform_traits<BufferMixer<M...>> {
    static constexpr int kind = 1;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};
template<typename... M> struct mixer_transform_traits<DualBlockWeave<M...>> {
    static constexpr int kind = 2;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};
template<typename... M> struct mixer_transform_traits<StateMachineMix<M...>> {
    static constexpr int kind = 3;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};
template<typename... M> struct mixer_transform_traits<LoopFusion<M...>> {
    static constexpr int kind = 4;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};
template<typename... M> struct mixer_transform_traits<BlockResonance<M...>> {
    static constexpr int kind = 5;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};
template<typename... M> struct mixer_transform_traits<Avalanche<M...>> {
    static constexpr int kind = 6;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};
template<typename... M> struct mixer_transform_traits<ChaosInject<M...>> {
    static constexpr int kind = 7;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};
template<typename... M> struct mixer_transform_traits<InstructionCascade<M...>> {
    static constexpr int kind = 8;
    using tuple = std::conditional_t<sizeof...(M) == 0, DefaultMixerTuple, std::tuple<M...>>;
};

// Explicit names for default mixer packs.
using DefaultDualBlockWeave     = DualBlockWeave<>;
using DefaultBufferMixer        = BufferMixer<>;
using DefaultStateMachineMix    = StateMachineMix<>;
using DefaultLoopFusion         = LoopFusion<>;
using DefaultBlockResonance     = BlockResonance<>;
using DefaultAvalanche          = Avalanche<>;
using DefaultChaosInject        = ChaosInject<>;
using DefaultInstructionCascade = InstructionCascade<>;

// Plain (non-template) tags.
struct ParallelScatter {};
struct ParallelShuffle {};
struct ParallelDiffuse {};

struct NoiseWhite {};
struct NoisePink {};
struct NoiseBrown {};
struct NoiseGaussian {};
struct NoiseImpulse {};
struct NoiseQuantum {};
struct NoiseAdaptive {};
struct NoiseStructured {};
struct NoiseChaotic {};

// Advanced geometric transforms from the v6.2 pipeline.
struct SpiralTransform {};
struct VoronoiTransform {};
struct FractalTransform {};
struct MobiusTransform {};
struct HyperbolicTransform {};
struct NestedSubdivide {};
struct StripBandWeave {};

// ============================================================================
// Nested ciphers and Pool grouping
// ============================================================================
template<typename T> struct is_genetic_cipher : std::false_type {};
template<typename M, BitMode B, typename... O>
struct is_genetic_cipher<GeneticCipherT<M, B, O...>> : std::true_type {};

template<typename... Ciphers> struct Pool;                    // forward
template<typename Policy, typename... Ciphers> struct PoolWith;

enum class PoolSelection : uint8_t {
    RandomOne, RoundRobin, ShuffleCycle, WeightedRandom, Sequence
};
enum class PoolTraversal : uint8_t {
    SelectOneLeaf, VisitAllLeaves, DepthFirst, BreadthFirst
};
enum class PoolRotation : uint8_t {
    Forward, Reverse, PingPong, RandomPermutation
};
enum class PoolPhase : uint8_t {
    OnDescent, AtLeaf, OnReturn, DescentAndReturn
};
enum class PoolScheduleScope : uint8_t {
    PerMessage, PerChunk, PerRound, Continuous
};

template<PoolSelection Selection = PoolSelection::RandomOne,
         PoolTraversal Traversal = PoolTraversal::SelectOneLeaf,
         PoolRotation Rotation = PoolRotation::Forward,
         PoolPhase Phase = PoolPhase::AtLeaf>
struct PoolExecutionPolicy {
    static constexpr PoolSelection selection = Selection;
    static constexpr PoolTraversal traversal = Traversal;
    static constexpr PoolRotation rotation = Rotation;
    static constexpr PoolPhase phase = Phase;
    static constexpr size_t sequence_size = 0;
    static constexpr size_t weight_count = 0;
    inline static constexpr std::array<size_t, 0> sequence{};
    inline static constexpr std::array<uint32_t, 0> weights{};
};

struct default_pool_execution_policy : PoolExecutionPolicy<> {};

template<typename T> struct is_pool : std::false_type {};
template<typename... C> struct is_pool<Pool<C...>> : std::true_type {};
template<typename Policy, typename... C> struct is_pool<PoolWith<Policy, C...>> : std::true_type {};

template<typename T> struct is_pool_member
    : std::bool_constant<is_genetic_cipher<T>::value || is_pool<T>::value> {};

// Explicit grouping. Also produced automatically for contiguous cipher runs.
template<typename... Ciphers>
struct Pool {
    static_assert(sizeof...(Ciphers) > 0, "Pool needs at least one member");
    static_assert((is_pool_member<Ciphers>::value && ...),
                  "Pool members must be GeneticCipher instantiations or nested Pools");
    static constexpr size_t count = sizeof...(Ciphers);
    using members = std::tuple<Ciphers...>;
    using policy = default_pool_execution_policy;
};

// Policy-controlled counterpart; Pool<> remains source-compatible.
template<typename Policy, typename... Ciphers>
struct PoolWith {
    static_assert(sizeof...(Ciphers) > 0, "PoolWith needs at least one member");
    static_assert((is_pool_member<Ciphers>::value && ...),
                  "PoolWith members must be GeneticCipher instantiations or nested Pools");
    static constexpr size_t count = sizeof...(Ciphers);
    using members = std::tuple<Ciphers...>;
    using policy = Policy;
};

// ---- partition the Operations pack into stages -----------------------------
// Two rules make the edge cases fall out: a run of ONE collapses to the bare
// cipher (no PRNG draw, keystream unchanged), and an explicit Pool<> is a
// BARRIER that never merges with its neighbours. For a pack with no nested
// ciphers the partition is the identity, so existing keystreams are untouched.
template<typename Tuple, typename T> struct tuple_push;
template<typename... A, typename T> struct tuple_push<std::tuple<A...>, T> {
    using type = std::tuple<A..., T>;
};

template<typename Run> struct flush_run;
template<> struct flush_run<std::tuple<>> { using type = void; };
template<typename A> struct flush_run<std::tuple<A>> { using type = A; };
template<typename A, typename B, typename... R>
struct flush_run<std::tuple<A, B, R...>> { using type = Pool<A, B, R...>; };

template<typename Done, typename Run, typename... Rest> struct partition_impl;

template<bool Extend, typename Done, typename Run, typename H, typename... T>
struct partition_step;

template<typename Done, typename Run, typename H, typename... T>
struct partition_step<true, Done, Run, H, T...> {              // extend the run
    using type = typename partition_impl<
        Done, typename tuple_push<Run, H>::type, T...>::type;
};

template<typename Done, typename Run, typename H, typename... T>
struct partition_step<false, Done, Run, H, T...> {             // flush, then emit
    using flushed = typename flush_run<Run>::type;
    using done2 = std::conditional_t<std::is_void_v<flushed>, Done,
                                     typename tuple_push<Done, flushed>::type>;
    using type = typename partition_impl<
        typename tuple_push<done2, H>::type, std::tuple<>, T...>::type;
};

template<typename Done, typename Run>
struct partition_impl<Done, Run> {
    using flushed = typename flush_run<Run>::type;
    using type = std::conditional_t<std::is_void_v<flushed>, Done,
                                    typename tuple_push<Done, flushed>::type>;
};

template<typename Done, typename Run, typename H, typename... T>
struct partition_impl<Done, Run, H, T...> {
    using type = typename partition_step<
        is_genetic_cipher<H>::value, Done, Run, H, T...>::type;
};

template<typename... Ops>
using partition_stages_t =
    typename partition_impl<std::tuple<>, std::tuple<>, Ops...>::type;

// Recursive terminal-stage scan: the top-level asserts cannot see inside a
// nested cipher or a Pool member.
template<typename T> struct has_terminal_stage
    : std::bool_constant<is_pqc_terminal<T>::value || is_chacha_terminal<T>::value> {};
template<typename M, BitMode B, typename... O>
struct has_terminal_stage<GeneticCipherT<M, B, O...>>
    : std::bool_constant<(has_terminal_stage<O>::value || ...)> {};
template<typename... C> struct has_terminal_stage<Pool<C...>>
    : std::bool_constant<(has_terminal_stage<C>::value || ...)> {};

template<typename... O> struct nested_terminal_ok {
    static constexpr bool value =
        !(((is_genetic_cipher<O>::value || is_pool<O>::value) &&
           has_terminal_stage<O>::value) || ...);
};

// ============================================================================
// File Chunk for Streaming
// ============================================================================
struct FileChunk {
    std::string filename;
    uint64_t file_offset;
    uint64_t chunk_size;
    uint64_t original_offset;
    uint64_t chunk_id;
    std::vector<uint8_t> data;
    bool     is_complete;
    uint64_t priority;

    FileChunk()
        : file_offset(0), chunk_size(0), original_offset(0),
          chunk_id(0), is_complete(false), priority(0) {}
};

// ============================================================================
// Main Genetic Cipher Class with Full Streaming Support
// ============================================================================
// ModeList (see BitModeList) is the set of lane widths the mode-stack operations
// choose from; GeneticCipher<...> below keeps the original signature and uses the
// default list.
template<typename ModeList, BitMode InitialMode, typename... Operations>
class GeneticCipherT {
private:
    static_assert(ModeList::count > 0, "ModeList must not be empty");

    // FIX: trait-based detection. The v6.3 spelling passed a template-name where
    // a type is required, which is ill-formed on any instantiation.
    static constexpr size_t pqc_transform_count =
        (size_t{0} + ... + (is_pqc_terminal<Operations>::value ? 1 : 0));

    static constexpr bool pqc_transform_is_last = [] {
        if constexpr (sizeof...(Operations) == 0) return false;
        else return is_pqc_terminal<std::tuple_element_t<
            sizeof...(Operations) - 1, std::tuple<Operations...>>>::value;
    }();

    static_assert(pqc_transform_count == 0 || pqc_transform_count == 1,
                  "TransformPQC may appear only once");
    static_assert(pqc_transform_count == 0 || pqc_transform_is_last,
                  "TransformPQC must be the final operation");

    static constexpr size_t chacha_aead_count =
        (size_t{0} + ... + (is_chacha_terminal<Operations>::value ? 1 : 0));

    static constexpr bool chacha_aead_is_last = [] {
        if constexpr (sizeof...(Operations) == 0) return false;
        else return is_chacha_terminal<std::tuple_element_t<
            sizeof...(Operations) - 1, std::tuple<Operations...>>>::value;
    }();

    static_assert(chacha_aead_count == 0 || chacha_aead_count == 1,
                  "TransformChaCha20Poly1305 may appear only once");
    static_assert(chacha_aead_count == 0 || chacha_aead_is_last,
                  "TransformChaCha20Poly1305 must be the final operation");
    static_assert(pqc_transform_count == 0 || chacha_aead_count == 0,
                  "Select only one terminal authenticated-encryption stage");
    static_assert(nested_terminal_ok<Operations...>::value,
                  "Terminal AEAD/PQC stages are not allowed inside nested ciphers or Pools");
    // StealthGrowth replaces the container with BYTE-mode storage. That
    // loses the original 128-bit logical view when run_on_limbs() has
    // temporarily reinterpreted BLOCK elements as WORD64 lanes.
    static constexpr bool has_stealth_growth =
         (false || ... || (stealth_growth_traits<Operations>::is &&
                           stealth_growth_traits<Operations>::pct != 0));

    // ---- stages, salt, nesting ---------------------------------------------
    using stage_groups = partition_stages_t<Operations...>;
    static constexpr size_t stage_count   = std::tuple_size_v<stage_groups>;
    static constexpr size_t kMaxNestDepth = 4;
    uint64_t m_pipeline_salt = 0;
    size_t   m_nest_depth    = 0;

public:
    // Salt distinguishes a nested cipher's keystream from its parent's. Zero
    // reproduces the original op_token exactly, so top-level output is unchanged.
    void set_pipeline_salt(uint64_t s) { m_pipeline_salt = s; }
    void set_nest_depth(size_t d)      { m_nest_depth = d; }
    using mode_list = ModeList;
    static constexpr BitMode initial_mode      = InitialMode;
    static constexpr size_t  stage_group_count = stage_count;

private:
    configured_prng_t  m_prng;
    EncryptionSettings m_settings;
    container_t        m_data;
    std::vector<uint8_t> m_user_password;
    std::vector<uint8_t> m_electronic_password;
    // Dynamic seed: the caller-supplied "API seed" (any length) and the
    // configuration the PRNG was last seeded with.
    std::vector<uint8_t> m_api_seed;
    bool   m_has_api_seed   = false;
    bool   m_seed_dirty     = false;
    struct SeedSig { bool wide = false; size_t bytes = 0; size_t rounds = 0;
                     bool operator==(const SeedSig&) const = default; };
    SeedSig m_seed_sig{};

    bool seed_is_wide() const { return m_has_api_seed || m_settings.seed_bytes != 0; }
    SeedSig current_seed_sig() const {
        return seed_is_wide() ? SeedSig{true, m_settings.seed_bytes, m_settings.key_derivation_rounds}
                              : SeedSig{};
    }
    void seed_prng() {
        m_seed_sig = current_seed_sig();
        m_seed_dirty = false;
        if (!m_seed_sig.wide) { m_prng.seed(m_user_password, m_electronic_password); return; }
        genetic_seed::SeedParams params;
        params.seed_bytes = m_settings.seed_bytes;
        params.kdf_rounds = m_settings.key_derivation_rounds;
        m_prng.seed_wide(m_user_password, m_electronic_password, m_api_seed, params);
    }
    // Legacy mode reseeds eagerly (unchanged). Dynamic mode defers: three
    // setters would otherwise pay the password stretch three times.
    void on_key_material_changed() {
        if (seed_is_wide()) m_seed_dirty = true; else seed_prng();
    }
    void refresh_seed_if_needed() {
        if (m_seed_dirty || current_seed_sig() != m_seed_sig) seed_prng();
    }

    pqc::PKey m_pqc_public_key;
    pqc::PKey m_pqc_private_key;

    std::array<uint8_t, 32> m_chacha20_poly1305_key{};
    std::vector<uint8_t>    m_chacha20_poly1305_aad;
    size_t m_chacha_original_element_count = 0;
    bool   m_has_chacha20_poly1305_key     = false;

    std::vector<std::unique_ptr<ShapeTransform>> m_custom_transforms;
    std::vector<BitMode> m_mode_stack;
    // Sized by stages, not by raw operation count: a grouped run is one stage.
    std::array<std::vector<BitMode>, stage_count + 1> m_mode_history;

    StealthStorage   m_stealth;
    DirectoryManager m_directory;

    struct PendingFileInfo {
        std::string filename;
        std::string original_path;
        uint64_t file_size;
        uint64_t bytes_processed;
        uint64_t total_chunks;
        uint64_t file_hash;
        FileAccessMode access_mode;
        std::vector<uint64_t> chunk_offsets;   // RANDOM_CHUNK mode
        size_t next_chunk_index;

        PendingFileInfo()
            : file_size(0), bytes_processed(0), total_chunks(0), file_hash(0),
              access_mode(FileAccessMode::SEQUENTIAL), next_chunk_index(0) {}
    };

    std::unordered_map<std::string, PendingFileInfo> m_pending_files;
    uint64_t      m_current_encrypted_offset;
    std::ofstream m_output_stream;
    std::string   m_current_output_file;
    mutable std::mutex m_encrypt_mutex;

    BitMode current_mode() const {
        return m_mode_stack.empty() ? m_settings.bit_mode : m_mode_stack.back();
    }

    // Moved up from the keystream-control section so the core helpers and the
    // nested runner can use it. Non-static now: it folds in the pipeline salt.
    uint64_t op_token(size_t index) const {
        return 0x9E3779B97F4A7C15ULL * (static_cast<uint64_t>(index) + 1)
               ^ m_pipeline_salt;
    }

    // ========================================================================
    // Streaming File Chunk Retrieval Methods
    // ========================================================================
    static void read_chunk_or_throw(FileChunk& chunk, const std::string& path) {
        if (chunk.file_offset >
            static_cast<uint64_t>(std::numeric_limits<std::streamoff>::max()))
            throw std::length_error("Chunk offset exceeds stream limits");
        if (chunk.chunk_size >
            static_cast<size_t>(std::numeric_limits<std::streamsize>::max()))
            throw std::length_error("Chunk size exceeds stream limits");

        std::ifstream file(path, std::ios::binary);
        if (!file.is_open()) throw std::runtime_error("Cannot open input file: " + path);
        file.seekg(static_cast<std::streamoff>(chunk.file_offset), std::ios::beg);
        if (!file) throw std::runtime_error("Cannot seek input file: " + path);
        chunk.data.resize(chunk.chunk_size);
        auto requested = static_cast<std::streamsize>(chunk.chunk_size);
        file.read(reinterpret_cast<char*>(chunk.data.data()), requested);
        if (file.gcount() != requested)
            throw std::runtime_error("Incomplete chunk read: " + path);
    }

    std::vector<FileChunk> get_next_chunks_sequential() {
        std::vector<FileChunk> chunks;
        static uint64_t global_chunk_id = 0;
        for (auto& [filename, info] : m_pending_files) {
            if (info.bytes_processed < info.file_size &&
                chunks.size() < MAX_CONCURRENT_CHUNKS) {
                FileChunk chunk;
                chunk.filename        = info.filename;
                chunk.file_offset     = info.bytes_processed;
                chunk.chunk_size      = std::min(m_settings.chunk_size,
                                                 info.file_size - info.bytes_processed);
                chunk.original_offset = info.bytes_processed;
                chunk.chunk_id        = global_chunk_id++;
                chunk.is_complete     = (info.bytes_processed + chunk.chunk_size >= info.file_size);
                chunk.priority        = 1;
                read_chunk_or_throw(chunk, info.original_path);
                info.bytes_processed += chunk.data.size();
                chunks.push_back(std::move(chunk));
            }
        }
        return chunks;
    }

    std::vector<FileChunk> get_next_chunks_interleaved() {
        std::vector<FileChunk> chunks;
        static uint64_t global_chunk_id = 0;
        static size_t   current_file_index = 0;

        std::vector<std::string> active_files;
        for (const auto& [filename, info] : m_pending_files)
            if (info.bytes_processed < info.file_size)
                active_files.push_back(filename);
        if (active_files.empty()) return chunks;

        for (size_t i = 0; i < std::min(MAX_CONCURRENT_CHUNKS, active_files.size()); ++i) {
            const auto& filename =
                active_files[(current_file_index + i) % active_files.size()];
            auto& info = m_pending_files[filename];
            if (info.bytes_processed < info.file_size) {
                FileChunk chunk;
                chunk.filename        = info.filename;
                chunk.file_offset     = info.bytes_processed;
                chunk.chunk_size      = std::min(m_settings.chunk_size,
                                                 info.file_size - info.bytes_processed);
                chunk.original_offset = info.bytes_processed;
                chunk.chunk_id        = global_chunk_id++;
                chunk.is_complete     = (info.bytes_processed + chunk.chunk_size >= info.file_size);
                chunk.priority        = 1;
                read_chunk_or_throw(chunk, info.original_path);
                info.bytes_processed += chunk.data.size();
                chunks.push_back(std::move(chunk));
            }
        }
        current_file_index = (current_file_index + 1) % active_files.size();
        return chunks;
    }

    std::vector<FileChunk> get_next_chunks_random() {
        std::vector<FileChunk> chunks;
        static uint64_t global_chunk_id = 0;
        for (auto& [filename, info] : m_pending_files) {
            if (info.next_chunk_index < info.total_chunks &&
                chunks.size() < MAX_CONCURRENT_CHUNKS) {
                if (info.chunk_offsets.empty()) {
                    info.total_chunks = info.file_size / m_settings.chunk_size +
                        (info.file_size % m_settings.chunk_size != 0 ? 1 : 0);
                    info.chunk_offsets.resize(info.total_chunks);
                    for (uint64_t i = 0; i < info.total_chunks; ++i)
                        info.chunk_offsets[i] = i * m_settings.chunk_size;
                    for (uint64_t i = info.total_chunks - 1; i > 0; --i) {
                        uint64_t j = m_prng.generate_range_u64(0, i);
                        std::swap(info.chunk_offsets[i], info.chunk_offsets[j]);
                    }
                }
                FileChunk chunk;
                chunk.filename        = info.filename;
                chunk.file_offset     = info.chunk_offsets[info.next_chunk_index];
                chunk.chunk_size      = std::min(m_settings.chunk_size,
                                                 info.file_size - chunk.file_offset);
                chunk.original_offset = chunk.file_offset;
                chunk.chunk_id        = global_chunk_id++;
                chunk.is_complete     = (info.next_chunk_index + 1 >= info.total_chunks);
                chunk.priority        = m_prng.generate_range_u64(1, 100);
                read_chunk_or_throw(chunk, info.original_path);
                info.next_chunk_index++;
                chunks.push_back(std::move(chunk));
            }
        }
        return chunks;
    }

    std::vector<FileChunk> get_next_chunks_priority() {
        std::vector<FileChunk> chunks;
        static uint64_t global_chunk_id = 0;

        using PriorityPair = std::pair<uint64_t, std::string>;
        std::priority_queue<PriorityPair> priority_queue;
        for (const auto& [filename, info] : m_pending_files) {
            if (info.bytes_processed < info.file_size) {
                uint64_t remaining = info.file_size - info.bytes_processed;
                priority_queue.emplace(remaining, filename);
            }
        }
        while (!priority_queue.empty() && chunks.size() < MAX_CONCURRENT_CHUNKS) {
            auto [priority, filename] = priority_queue.top();
            priority_queue.pop();
            auto& info = m_pending_files[filename];
            if (info.bytes_processed < info.file_size) {
                FileChunk chunk;
                chunk.filename        = info.filename;
                chunk.file_offset     = info.bytes_processed;
                chunk.chunk_size      = std::min(m_settings.chunk_size,
                                                 info.file_size - info.bytes_processed);
                chunk.original_offset = info.bytes_processed;
                chunk.chunk_id        = global_chunk_id++;
                chunk.is_complete     = (info.bytes_processed + chunk.chunk_size >= info.file_size);
                chunk.priority        = priority;
                read_chunk_or_throw(chunk, info.original_path);
                info.bytes_processed += chunk.data.size();
                chunks.push_back(std::move(chunk));
            }
        }
        return chunks;
    }

    // ========================================================================
    // Reversible Operation Core
    // ========================================================================
    //
    // Design rule: every operation must be a bijection on the element vector for
    // a given keystream. Before each operation - during encryption and during
    // decryption alike - the PRNG is reseeded with a token derived from that
    // stage's position (see run_forward / run_inverse). Forward and inverse
    // therefore see identical randomness, so an inverse only has to undo the
    // maths and never has to rewind the stream.
    // ========================================================================
    static uint64_t element_mask(size_t bits) {
        return (bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1);
    }

    static uint64_t random_element_value(PrngInterface& prng, size_t bits,
                                         bool nonzero = false) {
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("Random element width must be 1..64 bits");
        const uint64_t mask = element_mask(bits);
        uint64_t value;
        if (bits == 64) {
            // Avoid overflow in generate_range_u64(0, UINT64_MAX).
            value = prng.generate_u64();
        } else {
            value = prng.generate_range_u64(0, mask);
        }
        if (nonzero && value == 0) value = 1;
        return value;
    }

    static uint64_t random_odd_element_value(PrngInterface& prng, size_t bits) {
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("Odd multiplier width must be 1..64 bits");
        const uint64_t mask = element_mask(bits);
        return (random_element_value(prng, bits) | 1ULL) & mask;
    }

    // Multiplicative inverse modulo 2^64 for odd a (Newton iteration).
    static uint64_t mod_inverse_odd(uint64_t a) {
        uint64_t x = a;
        for (int i = 0; i < 6; ++i) x *= 2 - a * x;
        return x;
    }

    // Rotations must stay inside the element width: a 64-bit std::rotl followed
    // by masking silently discards bits for narrow modes.
    static uint64_t rotl_within(uint64_t v, unsigned r, size_t bits) {
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("rotl_within requires a 1..64-bit width");
        r %= static_cast<unsigned>(bits);
        if (r == 0) return v;
        uint64_t mask = element_mask(bits);
        v &= mask;
        return ((v << r) | (v >> (bits - r))) & mask;
    }

    static uint64_t rotr_within(uint64_t v, unsigned r, size_t bits) {
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("rotr_within requires a 1..64-bit width");
        r %= static_cast<unsigned>(bits);
        if (r == 0) return v;
        uint64_t mask = element_mask(bits);
        v &= mask;
        return ((v >> r) | (v << (bits - r))) & mask;
    }

    static uint64_t reverse_bits_width(uint64_t value, size_t bits) {
        uint64_t out = 0;
        for (size_t i = 0; i < bits; ++i)
            out |= ((value >> i) & 1ULL) << (bits - 1 - i);
        return out & element_mask(bits);
    }

    static uint64_t gray_decode_width(uint64_t value, size_t bits) {
        uint64_t out = value & element_mask(bits);
        for (unsigned shift = 1; shift < bits; shift <<= 1) out ^= out >> shift;
        return out & element_mask(bits);
    }

    static uint64_t undo_xorshift_right_width(uint64_t value, unsigned shift,
                                              size_t bits) {
        value &= element_mask(bits);
        uint64_t out = value;
        for (unsigned s = shift; s < bits; s += shift) out ^= value >> s;
        return out & element_mask(bits);
    }

    template<typename Tuple, size_t I = 0>
    static uint64_t dispatch_mixer(size_t selected, uint64_t value, size_t bits,
                                   uint64_t key, bool inverse) {
        if constexpr (I < std::tuple_size_v<Tuple>) {
            if (selected == I) {
                using Mixer = std::tuple_element_t<I, Tuple>;
                static_assert(requires(uint64_t v, size_t w, uint64_t k) {
                    { Mixer::apply(v, w, k) }   -> std::convertible_to<uint64_t>;
                    { Mixer::inverse(v, w, k) } -> std::convertible_to<uint64_t>;
                }, "Mixer types must provide static apply(value,bits,key) and inverse(value,bits,key)");
                return inverse ? Mixer::inverse(value, bits, key)
                               : Mixer::apply(value, bits, key);
            }
            return dispatch_mixer<Tuple, I + 1>(selected, value, bits, key, inverse);
        } else {
            throw std::logic_error("Mixer selection is outside the configured mixer pack");
        }
    }

    template<typename Tuple>
    void apply_mixer_chain(uint64_t& value, size_t bits, bool inverse) {
        static_assert(std::tuple_size_v<Tuple> > 0, "Mixer pack must not be empty");
        struct Step { size_t type; uint64_t key; };
        const size_t rounds = static_cast<size_t>(m_prng.generate_range_u64(1, 3));
        std::array<Step, 3> schedule{};
        for (size_t r = 0; r < rounds; ++r) {
            schedule[r].type = static_cast<size_t>(
                m_prng.generate_range_u64(0, std::tuple_size_v<Tuple> - 1));
            schedule[r].key = m_prng.generate_u64();
        }
        if (!inverse) {
            for (size_t r = 0; r < rounds; ++r)
                value = dispatch_mixer<Tuple>(schedule[r].type, value, bits,
                                              schedule[r].key, false);
        } else {
            for (size_t r = rounds; r-- > 0;)
                value = dispatch_mixer<Tuple>(schedule[r].type, value, bits,
                                              schedule[r].key, true);
        }
        value &= element_mask(bits);
    }

    static u128 reverse_bits_128(u128 value) {
        u128 out{};
        for (unsigned i = 0; i < 128; ++i) {
            const uint64_t bit = i < 64 ? ((value.lo >> i) & 1ULL)
                                        : ((value.hi >> (i - 64)) & 1ULL);
            if (bit) {
                const unsigned dst = 127 - i;
                if (dst < 64) out.lo |= uint64_t{1} << dst;
                else          out.hi |= uint64_t{1} << (dst - 64);
            }
        }
        return out;
    }

    static uint64_t mix64(uint64_t z) {
        z += 0x9E3779B97F4A7C15ULL;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    // Inverse of y = x ^ (x << k), rebuilt from the low bits upward.
    static uint64_t undo_xorshift_left(uint64_t y, unsigned k) {
        uint64_t x = 0;
        for (unsigned i = 0; i < 64; ++i) {
            uint64_t prev = (i >= k) ? ((x >> (i - k)) & 1ULL) : 0ULL;
            if (((y >> i) & 1ULL) ^ prev) x |= (1ULL << i);
        }
        return x;
    }

    // Width-bounded inverse of y = x ^ ((x << k) & mask).
    static uint64_t undo_xorshift_left_width(uint64_t y, unsigned k, size_t bits) {
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("xorshift width must be 1..64 bits");
        if (k == 0) return y & element_mask(bits);
        const uint64_t mask = element_mask(bits);
        y &= mask;
        uint64_t x = 0;
        for (size_t i = 0; i < bits; ++i) {
            const uint64_t previous = (i >= k) ? ((x >> (i - k)) & 1ULL) : 0ULL;
            if (((y >> i) & 1ULL) ^ previous) x |= (uint64_t{1} << i);
        }
        return x & mask;
    }

    // Inverse of y = x ^ (x >> k), rebuilt from the high bits downward.
    static uint64_t undo_xorshift_right(uint64_t y, unsigned k) {
        uint64_t x = 0;
        for (int i = 63; i >= 0; --i) {
            uint64_t next = (i + static_cast<int>(k) < 64)
                          ? ((x >> (i + k)) & 1ULL) : 0ULL;
            if (((y >> i) & 1ULL) ^ next) x |= (1ULL << i);
        }
        return x;
    }

    // Inverse of y = x + (x >> k): strictly increasing, solved by contraction.
    static uint64_t undo_add_shift_right(uint64_t y, unsigned k) {
        uint64_t x = y;
        for (int i = 0; i < 80; ++i) x = y - (x >> k);
        return x;
    }

    // ------------------------------------------------------------------------
    // Permutation helpers
    // ------------------------------------------------------------------------
    // out[perm[i]] = in[i]. With a non-empty GrainPolicy each value is also
    // Gray-coded for the position it lands in; the default empty policy is a pure
    // permutation, so existing call sites are unchanged.
    template<typename GrainPolicy = GrainStore<>>
    void perm_apply(container_t& d, const std::vector<uint64_t>& perm) {
        const size_t n = perm.size();
        size_t bits = 0;
        if constexpr (GrainPolicy::count != 0) {
            bits = bit_mode_to_size(d.global_mode());
            if (bits == 0 || bits > 64)
                throw std::invalid_argument("GrainStore requires 1..64-bit elements");
        }
        std::vector<uint64_t> vals(n);
        for (size_t i = 0; i < n; ++i) {
            uint64_t v = d.get_element(i);
            if constexpr (GrainPolicy::count != 0)
                v = GrainPolicy::apply_at(v, bits, perm[i]);
            vals[perm[i]] = v;
        }
        for (size_t i = 0; i < n; ++i) d.set_element(i, vals[i]);
    }

    // in[i] = out[perm[i]]; exact inverse of perm_apply with the same policy.
    template<typename GrainPolicy = GrainStore<>>
    void perm_unapply(container_t& d, const std::vector<uint64_t>& perm) {
        const size_t n = perm.size();
        size_t bits = 0;
        if constexpr (GrainPolicy::count != 0) {
            bits = bit_mode_to_size(d.global_mode());
            if (bits == 0 || bits > 64)
                throw std::invalid_argument("GrainStore requires 1..64-bit elements");
        }
        std::vector<uint64_t> vals(n);
        for (size_t i = 0; i < n; ++i) {
            uint64_t v = d.get_element(perm[i]);
            if constexpr (GrainPolicy::count != 0)
                v = GrainPolicy::inverse_at(v, bits, perm[i]);
            vals[i] = v;
        }
        for (size_t i = 0; i < n; ++i) d.set_element(i, vals[i]);
    }

    std::vector<uint64_t> fisher_yates(size_t n) {
        std::vector<uint64_t> perm(n);
        for (size_t i = 0; i < n; ++i) perm[i] = static_cast<uint64_t>(i);
        for (size_t i = n; i-- > 1;) {
            size_t j = m_prng.generate_range_u64(0, i);
            std::swap(perm[i], perm[j]);
        }
        return perm;
    }

    // ------------------------------------------------------------------------
    // Nested execution
    // ------------------------------------------------------------------------
    // The child runs against the CALLER's container at that container's width,
    // with its own interior mode stack (encrypt_container assigns it from
    // target.global_mode()). Its declared InitialMode is advisory when nested.
    template<typename Nested>
    void run_nested_cipher(container_t& data, bool inverse, uint64_t salt) {
        if (m_nest_depth + 1 > kMaxNestDepth)
            throw std::logic_error("genetic_cipher: nesting depth limit exceeded");
        Nested child;
        child.settings() = m_settings;
        child.settings().bit_mode = data.global_mode();
        child.set_password(const_byte_span(m_user_password.data(), m_user_password.size()));
        child.set_electronic_password(const_byte_span(m_electronic_password.data(),
                                                      m_electronic_password.size()));
        if (m_has_api_seed)
            child.set_seed(const_byte_span(m_api_seed.data(), m_api_seed.size()));
        child.set_pipeline_salt(salt);
        child.set_nest_depth(m_nest_depth + 1);
        if (inverse) child.decrypt_container(data);
        else         child.encrypt_container(data);
    }

    template<typename P, size_t I = 0>
    void dispatch_pool(container_t& data, size_t selected, bool inverse, uint64_t salt) {
        if constexpr (I < std::tuple_size_v<typename P::members>) {
            if (I == selected) {
                using M = std::tuple_element_t<I, typename P::members>;
                const uint64_t ms = salt ^ (0xD6E8FEB86659FD93ULL * (I + 1));
                if constexpr (is_pool<M>::value) {
                    const uint64_t s2 = m_prng.generate_u64();
                    const size_t k2 = static_cast<size_t>(
                        m_prng.generate_range_u64(0, M::count - 1));
                    dispatch_pool<M>(data, k2, inverse, ms ^ s2);
                } else {
                    run_nested_cipher<M>(data, inverse, ms);
                }
                return;
            }
            dispatch_pool<P, I + 1>(data, selected, inverse, salt);
        } else {
            throw std::logic_error("Pool: member index out of range");
        }
    }



    template<typename P, size_t I = 0>
    void dispatch_pool_member(container_t& data, size_t selected,
                              bool inverse, uint64_t salt, bool force_all = false) {
        if constexpr (I < std::tuple_size_v<typename P::members>) {
            if (I == selected) {
                using M = std::tuple_element_t<I, typename P::members>;
                const uint64_t member_salt =
                    salt ^ (0xD6E8FEB86659FD93ULL * (I + 1));
                if constexpr (is_pool<M>::value) {
                    if (force_all)
                        dispatch_pool_all<M>(data, inverse, member_salt);
                    else
                        dispatch_pool_policy<M>(data, inverse, member_salt);
                } else {
                    run_nested_cipher<M>(data, inverse, member_salt);
                }
                return;
            }
            dispatch_pool_member<P, I + 1>(data, selected, inverse, salt);
        } else {
            throw std::logic_error("Pool: member index out of range");
        }
    }

    template<typename P, size_t I>
    static constexpr bool pool_member_is_nested =
        is_pool<std::tuple_element_t<I, typename P::members>>::value;



    template<typename P>
    void dispatch_pool_all(container_t& data, bool inverse, uint64_t salt) {
        constexpr size_t count = P::count;
        using Policy = typename P::policy;
        std::vector<size_t> order(count);
        std::iota(order.begin(), order.end(), size_t(0));
        std::mt19937_64 rng(salt ^ 0xA0761D6478BD642FULL);
        if constexpr (Policy::rotation == PoolRotation::Reverse) {
            std::reverse(order.begin(), order.end());
        } else if constexpr (Policy::rotation == PoolRotation::PingPong) {
            if (count > 2)
                for (size_t i = count - 1; i-- > 1;) order.push_back(i);
        } else if constexpr (Policy::rotation == PoolRotation::RandomPermutation) {
            for (size_t i = count; i > 1; --i) {
                const size_t j = static_cast<size_t>(rng() % i);
                std::swap(order[i - 1], order[j]);
            }
        }
        std::vector<size_t> nested, leaves, events;
        for (size_t idx : order) {
            bool is_nested = false;
            [&]<size_t... Is>(std::index_sequence<Is...>) {
                ((idx == Is ? is_nested = pool_member_is_nested<P, Is> : false), ...);
            }(std::make_index_sequence<count>{});
            (is_nested ? nested : leaves).push_back(idx);
        }
        if constexpr (Policy::phase == PoolPhase::OnDescent) {
            events = nested; events.insert(events.end(), leaves.begin(), leaves.end());
        } else if constexpr (Policy::phase == PoolPhase::OnReturn) {
            events = leaves; events.insert(events.end(), nested.begin(), nested.end());
        } else if constexpr (Policy::phase == PoolPhase::DescentAndReturn) {
            events = nested; events.insert(events.end(), leaves.begin(), leaves.end());
            events.insert(events.end(), nested.begin(), nested.end());
        } else {
            events = order;
        }
        if (inverse) std::reverse(events.begin(), events.end());
        for (size_t idx : events)
            dispatch_pool_member<P>(data, idx, inverse, salt, true);
    }

    struct breadth_node {
        std::function<void(std::vector<breadth_node>&,
                           std::vector<std::function<void()>>&)> expand;
    };

    template<typename P>
    void collect_breadth_level(container_t& data, bool inverse, uint64_t salt,
                               std::vector<breadth_node>& next,
                               std::vector<std::function<void()>>& leaves) {
        constexpr size_t count = P::count;
        using Policy = typename P::policy;
        std::vector<size_t> order(count);
        std::iota(order.begin(), order.end(), size_t(0));
        if constexpr (Policy::rotation == PoolRotation::Reverse) {
            std::reverse(order.begin(), order.end());
        } else if constexpr (Policy::rotation == PoolRotation::PingPong) {
            if (count > 2)
                for (size_t i = count - 1; i-- > 1;) order.push_back(i);
        } else if constexpr (Policy::rotation == PoolRotation::RandomPermutation) {
            std::mt19937_64 rng(salt ^ 0xE7037ED1A0B428DBULL);
            for (size_t i = count; i > 1; --i) {
                const size_t j = static_cast<size_t>(rng() % i);
                std::swap(order[i - 1], order[j]);
            }
        }

        auto add_member = [&]<size_t I>() {
            using M = std::tuple_element_t<I, typename P::members>;
            const uint64_t member_salt =
                salt ^ (0xD6E8FEB86659FD93ULL * (I + 1));
            if constexpr (is_pool<M>::value) {
                next.push_back(breadth_node{
                    [this, &data, inverse, member_salt](
                        std::vector<breadth_node>& next_level,
                        std::vector<std::function<void()>>& leaf_level) {
                        collect_breadth_level<M>(data, inverse, member_salt,
                                                 next_level, leaf_level);
                    }});
            } else {
                leaves.emplace_back([this, &data, inverse, member_salt] {
                    run_nested_cipher<M>(data, inverse, member_salt);
                });
            }
        };
        for (size_t idx : order) {
            [&]<size_t... Is>(std::index_sequence<Is...>) {
                ((idx == Is ? (add_member.template operator()<Is>(), 0) : 0), ...);
            }(std::make_index_sequence<count>{});
        }
    }

    template<typename P>
    void dispatch_breadth_first(container_t& data, bool inverse, uint64_t salt) {
        using Policy = typename P::policy;
        std::vector<std::function<void()>> schedule;
        breadth_node root{
            [this, &data, inverse, salt](
                std::vector<breadth_node>& next,
                std::vector<std::function<void()>>& leaves) {
                collect_breadth_level<P>(data, inverse, salt, next, leaves);
            }};
        std::function<void(std::vector<breadth_node>)> build =
            [&](std::vector<breadth_node> frontier) {
                if (frontier.empty()) return;
                std::vector<breadth_node> next;
                std::vector<std::function<void()>> leaves;
                for (auto& node : frontier) node.expand(next, leaves);
                auto descend = [&] { build(next); };
                auto emit_leaves = [&] {
                    schedule.insert(schedule.end(), leaves.begin(), leaves.end());
                };
                if constexpr (Policy::phase == PoolPhase::OnDescent) {
                    descend(); emit_leaves();
                } else if constexpr (Policy::phase == PoolPhase::DescentAndReturn) {
                    descend(); emit_leaves(); descend();
                } else {
                    emit_leaves(); descend();
                }
            };
        std::vector<breadth_node> frontier;
        frontier.push_back(std::move(root));
        build(std::move(frontier));
        if (inverse) std::reverse(schedule.begin(), schedule.end());
        for (auto& event : schedule) event();
    }

    template<typename P>
    void dispatch_pool_policy(container_t& data, bool inverse, uint64_t salt) {
        using Policy = typename P::policy;
        constexpr size_t count = P::count;
        // Policy schedules are derived from the operation salt, not the shared
        // pipeline PRNG. This makes repeated nested traversals replayable in
        // exact reverse order without consuming random values at execution time.
        std::mt19937_64 schedule_rng(salt ^ 0xA0761D6478BD642FULL);
        if constexpr (Policy::traversal == PoolTraversal::BreadthFirst) {
            dispatch_breadth_first<P>(data, inverse, salt);
        } else if constexpr (Policy::traversal == PoolTraversal::SelectOneLeaf) {
            static_assert(Policy::selection != PoolSelection::RoundRobin,
                "RoundRobin is stateful; use genetic_pool_t::selection(RoundRobin)");
            static_assert(Policy::selection != PoolSelection::ShuffleCycle,
                "ShuffleCycle requires VisitAllLeaves/DepthFirst traversal");
            size_t selected = 0;
            if constexpr (Policy::selection == PoolSelection::RandomOne ||
                          Policy::selection == PoolSelection::RoundRobin) {
                selected = static_cast<size_t>(static_cast<uint64_t>(schedule_rng() % count));
            } else if constexpr (Policy::selection == PoolSelection::Sequence) {
                static_assert(Policy::sequence_size > 0,
                    "Sequence pool policy requires sequence_size and sequence");
                const size_t n = static_cast<size_t>(schedule_rng() %
                                                     Policy::sequence_size);
                selected = Policy::sequence[n] % count;
            } else if constexpr (Policy::selection == PoolSelection::WeightedRandom) {
                static_assert(Policy::weight_count == count,
                    "WeightedRandom pool policy requires one weight per member");
                uint64_t total = 0;
                for (size_t i = 0; i < count; ++i) total += Policy::weights[i];
                if (!total) throw std::logic_error("Pool: all member weights are zero");
                uint64_t draw = schedule_rng() % total;
                for (size_t i = 0; i < count; ++i) {
                    if (draw < Policy::weights[i]) { selected = i; break; }
                    draw -= Policy::weights[i];
                }
            } else { // ShuffleCycle chooses a deterministic member for this invocation.
                selected = static_cast<size_t>(static_cast<uint64_t>(schedule_rng() % count));
            }
            dispatch_pool_member<P>(data, selected, inverse, salt);
        } else {
            std::vector<size_t> order(count);
            std::iota(order.begin(), order.end(), size_t(0));
            if constexpr (Policy::rotation == PoolRotation::Reverse) {
                std::reverse(order.begin(), order.end());
            } else if constexpr (Policy::rotation == PoolRotation::PingPong) {
                if (count > 2) {
                    for (size_t i = count - 1; i-- > 1;) order.push_back(i);
                }
            } else if constexpr (Policy::rotation == PoolRotation::RandomPermutation) {
                for (size_t i = count; i > 1; --i) {
                    const size_t j = static_cast<size_t>(static_cast<uint64_t>(schedule_rng() % i));
                    std::swap(order[i - 1], order[j]);
                }
            }
            // Build an explicit event order. Nested pools are the descent
            // events; direct cipher members are leaf events. Decryption reverses
            // the complete event list, including the optional return pass.
            std::vector<size_t> nested_events, leaf_events, events;
            for (size_t idx : order) {
                bool nested = false;
                [&]<size_t... Is>(std::index_sequence<Is...>) {
                    ((idx == Is ? nested = pool_member_is_nested<P, Is> : false), ...);
                }(std::make_index_sequence<count>{});
                (nested ? nested_events : leaf_events).push_back(idx);
            }
            if constexpr (Policy::phase == PoolPhase::OnDescent) {
                events = nested_events;
                events.insert(events.end(), leaf_events.begin(), leaf_events.end());
            } else if constexpr (Policy::phase == PoolPhase::OnReturn) {
                events = leaf_events;
                events.insert(events.end(), nested_events.begin(), nested_events.end());
            } else if constexpr (Policy::phase == PoolPhase::DescentAndReturn) {
                events = nested_events;
                events.insert(events.end(), leaf_events.begin(), leaf_events.end());
                events.insert(events.end(), nested_events.begin(), nested_events.end());
            } else {
                events = order;
            }
            if (inverse) std::reverse(events.begin(), events.end());
            for (size_t idx : events)
                dispatch_pool_member<P>(data, idx, inverse,
                    salt ^ (0xD6E8FEB86659FD93ULL * (idx + 1)), true);
        }
    }

    std::vector<size_t> make_spiral_permutation(size_t n) {
        std::vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        if (n < 16) return perm;
        const size_t side = static_cast<size_t>(std::sqrt(static_cast<double>(n)));
        const size_t stride = std::max(size_t(2), side / 4);
        for (size_t i = 0; i < n; ++i) {
            const size_t ring = i / stride;
            const size_t offset = (ring * 5 + i) % n;
            std::swap(perm[i], perm[offset]);
        }
        return perm;
    }

    std::vector<size_t> make_voronoi_permutation(size_t n) {
        std::vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        if (n < 32) return perm;
        const size_t seed_count = std::max(size_t(4), n / 32);
        std::vector<size_t> seeds(seed_count);
        for (size_t& seed : seeds) seed = m_prng.generate_range_u64(0, n - 1);

        std::vector<std::vector<size_t>> clusters(seed_count);
        for (size_t i = 0; i < n; ++i) {
            size_t closest = 0;
            size_t closest_distance = n;
            for (size_t s = 0; s < seed_count; ++s) {
                const size_t distance = i >= seeds[s] ? i - seeds[s] : seeds[s] - i;
                if (distance < closest_distance) { closest_distance = distance; closest = s; }
            }
            clusters[closest].push_back(i);
        }
        for (auto& cluster : clusters) {
            for (size_t i = cluster.size(); i > 1; --i) {
                const size_t j = m_prng.generate_range_u64(0, i - 1);
                std::swap(cluster[i - 1], cluster[j]);
            }
        }
        size_t dest = 0;
        for (auto& cluster : clusters)
            for (size_t source : cluster) perm[dest++] = source;
        return perm;
    }

    std::vector<size_t> make_fractal_permutation(size_t n) {
        std::vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        for (size_t i = n; i > 1; --i) {
            size_t j = m_prng.generate_range_u64(0, i - 1);
            std::swap(perm[i - 1], perm[j]);
        }
        return perm;
    }

    std::vector<size_t> make_mobius_permutation(size_t n) {
        std::vector<size_t> perm(n);
        for (size_t i = 0; i < n; ++i)
            perm[i] = (i % 2 == 0) ? i / 2 : n - 1 - i / 2;
        return perm;
    }

    std::vector<size_t> make_hyperbolic_permutation(size_t n) {
        std::vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        if (n < 8) return perm;
        const double center = static_cast<double>(n) / 2.0;
        for (size_t i = 0; i < n; ++i) {
            const double distance = std::abs(static_cast<double>(i) - center) / center;
            const size_t reach = static_cast<size_t>(std::tanh(distance * 3.0) *
                                 m_prng.generate_range_u64(1, n));
            const size_t j = (i + reach) % n;
            std::swap(perm[i], perm[j]);
        }
        return perm;
    }

    std::vector<size_t> make_strip_permutation(size_t n) {
        std::vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        if (n < 16) return perm;
        const size_t width  = static_cast<size_t>(std::sqrt(static_cast<double>(n))) + 1;
        const size_t height = n / width;
        if (height == 0) return perm;

        const size_t strip_width = m_prng.generate_range_u64(2, 8);
        for (size_t y = 0; y < height; ++y) {
            for (size_t x = 0; x < width && y * width + x < n; x += strip_width) {
                const size_t dest_x = (x + y * strip_width) % width;
                for (size_t sx = x; sx < std::min(width, x + strip_width); ++sx) {
                    const size_t src = y * width + sx;
                    if (src >= n) break;
                    const size_t dest = y * width + ((dest_x + sx - x) % width);
                    if (dest < n) std::swap(perm[src], perm[dest]);
                }
            }
        }
        const size_t band_height = m_prng.generate_range_u64(2, 8);
        for (size_t x = 0; x < width; ++x) {
            for (size_t y = 0; y < height; y += band_height) {
                const size_t src = y * width + x;
                if (src >= n) break;
                const size_t dest = ((y + x % band_height) % height) * width + x;
                if (dest < n) std::swap(perm[src], perm[dest]);
            }
        }
        return perm;
    }

    void apply_permutation(container_t& data, const std::vector<size_t>& perm) {
        const size_t n = data.element_count();
        const size_t covered = std::min(perm.size(), n);
        std::vector<uint8_t> seen(covered, uint8_t{0});
        for (size_t i = 0; i < covered; ++i) {
            if (perm[i] >= covered || seen[perm[i]])
                throw std::invalid_argument(
                    "apply_permutation: prefix must be a permutation of [0, perm.size())");
            seen[perm[i]] = 1;
        }
        std::vector<uint64_t> temp(n);
        for (size_t i = 0; i < n; ++i)
            temp[i] = data.get_element(i < covered ? perm[i] : i);
        for (size_t i = 0; i < n; ++i) data.set_element(i, temp[i]);
    }

    // FIX 7: the inverse vector used to be zero-initialised. apply_permutation()
    // treats positions beyond perm.size() as identity, so a short perm left those
    // slots pointing at element 0 — several sources collapsed onto one slot and
    // data was lost. Identity-initialising matches apply_permutation's contract:
    // a short perm permutes only the prefix [0, perm.size()), tail left alone.
    // Every make_*_permutation returns a full-length permutation, so this is
    // defensive hardening rather than a change to existing behaviour.
    void unapply_permutation(container_t& data, const std::vector<size_t>& perm) {
        const size_t n = data.element_count();
        std::vector<size_t> inverse(n);
        std::iota(inverse.begin(), inverse.end(), size_t{0});
        const size_t covered = std::min(perm.size(), n);
        std::vector<uint8_t> seen(covered, uint8_t{0});
        for (size_t i = 0; i < covered; ++i) {
            if (perm[i] >= covered || seen[perm[i]])
                throw std::invalid_argument(
                    "unapply_permutation: prefix must be a permutation of [0, perm.size())");
            seen[perm[i]] = 1;
            inverse[perm[i]] = i;
        }
        apply_permutation(data, inverse);
    }

    void apply_spiral_transform(container_t& data) {
        apply_permutation(data, make_spiral_permutation(data.element_count()));
    }
    void unapply_spiral_transform(container_t& data) {
        unapply_permutation(data, make_spiral_permutation(data.element_count()));
    }

    void apply_voronoi_transform(container_t& data) {
        apply_permutation(data, make_voronoi_permutation(data.element_count()));
    }
    void unapply_voronoi_transform(container_t& data) {
        unapply_permutation(data, make_voronoi_permutation(data.element_count()));
    }

    void apply_fractal_transform(container_t& data) {
        apply_permutation(data, make_fractal_permutation(data.element_count()));
    }
    void unapply_fractal_transform(container_t& data) {
        unapply_permutation(data, make_fractal_permutation(data.element_count()));
    }

    void apply_mobius_transform(container_t& data) {
        const size_t n = data.element_count();
        const auto perm = make_mobius_permutation(n);
        std::vector<uint64_t> temp(n);
        for (size_t i = 0; i < n; ++i) {
            const unsigned rotation = static_cast<unsigned>(m_prng.generate_range_u64(1, 63));
            temp[i] = rotl_within(data.get_element(perm[i]), rotation,
                                  bit_mode_to_size(data.global_mode()));
        }
        for (size_t i = 0; i < n; ++i) data.set_element(i, temp[i]);
    }

    void unapply_mobius_transform(container_t& data) {
        const size_t n = data.element_count();
        const auto perm = make_mobius_permutation(n);
        std::vector<unsigned> rotations(n);
        for (size_t i = 0; i < n; ++i)
            rotations[i] = static_cast<unsigned>(m_prng.generate_range_u64(1, 63));
        std::vector<uint64_t> temp(n);
        for (size_t i = 0; i < n; ++i)
            temp[perm[i]] = rotr_within(data.get_element(i), rotations[i],
                                        bit_mode_to_size(data.global_mode()));
        for (size_t i = 0; i < n; ++i) data.set_element(i, temp[i]);
    }

    void apply_hyperbolic_transform(container_t& data) {
        apply_permutation(data, make_hyperbolic_permutation(data.element_count()));
    }
    void unapply_hyperbolic_transform(container_t& data) {
        unapply_permutation(data, make_hyperbolic_permutation(data.element_count()));
    }

    void apply_nested_subdivide(container_t& data) {
        const size_t n = data.element_count();
        if (n == 0) return;
        const size_t min_size =
            std::max(size_t(1), m_settings.shape_distribution.min_subdivision_size);
        const size_t max_depth = m_settings.shape_distribution.recursion_depth;
        std::function<void(size_t, size_t, size_t)> recurse =
            [&](size_t start, size_t end, size_t depth) {
            const size_t len = end - start;
            if (len <= min_size || depth >= max_depth) {
                for (size_t i = start; i < end; ++i)
                    data.set_element(i, data.get_element(i) ^
                        m_prng.generate_range_u64(1, UINT64_MAX));
                return;
            }
            const size_t mid = start + len / 2;
            recurse(start, mid, depth + 1);
            recurse(mid, end, depth + 1);
        };
        recurse(0, n, 0);
    }

    void unapply_nested_subdivide(container_t& data) {
        const size_t n = data.element_count();
        if (n == 0) return;
        const size_t min_size =
            std::max(size_t(1), m_settings.shape_distribution.min_subdivision_size);
        const size_t max_depth = m_settings.shape_distribution.recursion_depth;
        std::function<void(size_t, size_t, size_t)> unmask_and_uncross =
            [&](size_t start, size_t end, size_t depth) {
            const size_t len = end - start;
            if (len <= min_size || depth >= max_depth) {
                for (size_t i = start; i < end; ++i)
                    data.set_element(i, data.get_element(i) ^
                        m_prng.generate_range_u64(1, UINT64_MAX));
                return;
            }
            const size_t mid = start + len / 2;
            unmask_and_uncross(start, mid, depth + 1);
            unmask_and_uncross(mid, end, depth + 1);
        };
        unmask_and_uncross(0, n, 0);
    }

    void apply_strip_band_weave(container_t& data) {
        const size_t n = data.element_count();
        const auto perm = make_strip_permutation(n);
        std::vector<uint64_t> temp(n);
        std::vector<uint64_t> masks(n);
        for (size_t i = 0; i < n; ++i) masks[i] = m_prng.generate_range_u64(1, 255);
        for (size_t i = 0; i < temp.size(); ++i) temp[i] = data.get_element(perm[i]);
        for (size_t i = 0; i < temp.size(); ++i) data.set_element(i, temp[i] ^ masks[i]);
    }

    void unapply_strip_band_weave(container_t& data) {
        const size_t n = data.element_count();
        const auto perm = make_strip_permutation(n);
        std::vector<size_t> inverse(n);
        for (size_t i = 0; i < n; ++i) inverse[perm[i]] = i;
        std::vector<uint64_t> masks(n);
        for (size_t i = 0; i < n; ++i) masks[i] = m_prng.generate_range_u64(1, 255);
        std::vector<uint64_t> temp(n);
        for (size_t source = 0; source < n; ++source) {
            const size_t dest = inverse[source];
            temp[source] = data.get_element(dest) ^ masks[dest];
        }
        for (size_t i = 0; i < n; ++i) data.set_element(i, temp[i]);
    }

    static uint8_t gf_mul(uint8_t a, uint8_t b) {
        uint8_t p = 0;
        for (int i = 0; i < 8; ++i) {
            if (b & 1) p ^= a;
            uint8_t hi = static_cast<uint8_t>(a & 0x80);
            a = static_cast<uint8_t>(a << 1);
            if (hi) a ^= 0x1B;
            b = static_cast<uint8_t>(b >> 1);
        }
        return p;
    }

    static uint8_t gf_pow(uint8_t a, uint8_t e) {
        uint8_t r = 1;
        while (e) {
            if (e & 1) r = gf_mul(r, a);
            a = gf_mul(a, a);
            e = static_cast<uint8_t>(e >> 1);
        }
        return r;
    }

    static const std::array<uint8_t, 256>& aes_sbox() {
        static const std::array<uint8_t, 256> box = []() {
            std::array<uint8_t, 256> s{};
            for (int i = 0; i < 256; ++i) {
                uint8_t inv = (i == 0) ? uint8_t(0) : gf_pow(static_cast<uint8_t>(i), 254);
                uint8_t y = 0x63;
                for (int b = 0; b < 5; ++b) {
                    uint8_t rot = static_cast<uint8_t>(((inv << b) | (inv >> (8 - b))) & 0xFF);
                    y ^= rot;
                }
                s[i] = y;
            }
            return s;
        }();
        return box;
    }

    static const std::array<uint8_t, 256>& aes_inv_sbox() {
        static const std::array<uint8_t, 256> inv = []() {
            std::array<uint8_t, 256> r{};
            const auto& s = aes_sbox();
            for (int i = 0; i < 256; ++i) r[s[i]] = static_cast<uint8_t>(i);
            return r;
        }();
        return inv;
    }

    void apply_scatter(container_t& data) {
        for (size_t pass = 0; pass < m_settings.scatter_passes; ++pass) {
            size_t n = data.element_count();
            if (n < 2) return;
            perm_apply(data, m_prng.generate_permutation(n));
        }
    }

    void unapply_scatter(container_t& data) {
        std::vector<std::vector<uint64_t>> perms;
        for (size_t pass = 0; pass < m_settings.scatter_passes; ++pass) {
            size_t n = data.element_count();
            if (n < 2) return;
            perms.push_back(m_prng.generate_permutation(n));
        }
        for (size_t k = perms.size(); k-- > 0;) perm_unapply(data, perms[k]);
    }

    void apply_shuffle(container_t& data) {
        for (size_t pass = 0; pass < m_settings.shuffle_passes; ++pass) {
            size_t n = data.element_count();
            if (n < 2) return;
            perm_apply(data, fisher_yates(n));
        }
    }

    void unapply_shuffle(container_t& data) {
        std::vector<std::vector<uint64_t>> perms;
        for (size_t pass = 0; pass < m_settings.shuffle_passes; ++pass) {
            size_t n = data.element_count();
            if (n < 2) return;
            perms.push_back(fisher_yates(n));
        }
        for (size_t k = perms.size(); k-- > 0;) perm_unapply(data, perms[k]);
    }

    // Reversible neighbour mixing uses modular carries to spread changes between
    // bit positions as well as across elements.
    template<typename GP>
    static uint64_t grain_apply_value(uint64_t v, size_t bits, size_t i) {
        if constexpr (GP::count) return GP::apply_at(v, bits, i);
        return v & element_mask(bits);
    }
    template<typename GP>
    static uint64_t grain_inverse_value(uint64_t v, size_t bits, size_t i) {
        if constexpr (GP::count) return GP::inverse_at(v, bits, i);
        return v & element_mask(bits);
    }

    template<typename GP = GrainStore<>>
    void apply_diffuse(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t round = 0; round < m_settings.diffusion_rounds; ++round) {
            for (size_t i = 1; i < n; ++i) {
                const uint64_t feedback = rotl_within(data.get_element(i - 1), 1, bits);
                data.set_element(i, grain_apply_value<GP>(
                    (data.get_element(i) + feedback) & mask, bits, i));
            }
            for (size_t i = n - 1; i-- > 0;) {
                const uint64_t feedback = rotl_within(data.get_element(i + 1), 1, bits);
                data.set_element(i, grain_apply_value<GP>(
                    (data.get_element(i) + feedback) & mask, bits, i));
            }
        }
    }

    template<typename GP = GrainStore<>>
    void unapply_diffuse(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t round = m_settings.diffusion_rounds; round-- > 0;) {
            for (size_t i = 0; i + 1 < n; ++i) {
                const uint64_t feedback = rotl_within(data.get_element(i + 1), 1, bits);
                const uint64_t value = grain_inverse_value<GP>(data.get_element(i), bits, i);
                data.set_element(i, (value - feedback) & mask);
            }
            for (size_t i = n; i-- > 1;) {
                const uint64_t feedback = rotl_within(data.get_element(i - 1), 1, bits);
                const uint64_t value = grain_inverse_value<GP>(data.get_element(i), bits, i);
                data.set_element(i, (value - feedback) & mask);
            }
        }
    }

    template<typename GP = GrainStore<>>
    void apply_mix(container_t& data) {
        for (size_t i = 0; i < data.element_count(); ++i) {
            data.set_element(i, grain_apply_value<GP>(
                data.get_element(i) ^ m_prng.generate_u64(),
                bit_mode_to_size(data.global_mode()), i));
        }
    }

    template<typename GP = GrainStore<>>
    void unapply_mix(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t value = grain_inverse_value<GP>(data.get_element(i), bits, i);
            data.set_element(i, (value ^ m_prng.generate_u64()) & element_mask(bits));
        }
    }

    // Draw order is fixed per element: rotation amount, then width-limited XOR mask.
    void apply_mix_rotate_xor(container_t& data, bool forward) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits == 0 || bits > 64)
            throw std::logic_error("MixRotateXor supports element widths of 1..64 bits");
        if (bits < 2) return;
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const unsigned amount = static_cast<unsigned>(
                m_prng.generate_range_u64(1, bits - 1));
            const uint64_t xor_mask = m_prng.generate_u64() & mask;
            const uint64_t value = data.get_element(i) & mask;
            if (forward) {
                data.set_element(i, (rotl_within(value, amount, bits) ^ xor_mask) & mask);
            } else {
                data.set_element(i, rotr_within((value ^ xor_mask) & mask, amount, bits));
            }
        }
    }

    // HashChainMixer: a reversible sequential mixer. Each output element is a
    // width-bounded permutation of the input element and the previous output.
    // All per-operation state is drawn in a fixed order from m_prng, which is
    // reseeded by run_forward/run_inverse using the stage's index.
    static uint64_t hash_chain_next(uint64_t& state) noexcept {
        state += 0x9E3779B97F4A7C15ULL;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    static void build_hash_chain_sbox(std::array<uint8_t, 256>& sbox,
                                      std::array<uint8_t, 256>& inverse,
                                      size_t bits, uint64_t seed, uint64_t key) {
        const size_t count = bits < 8 ? (size_t{1} << bits) : size_t{256};
        for (size_t i = 0; i < count; ++i) sbox[i] = static_cast<uint8_t>(i);
        uint64_t state = seed ^ std::rotl(key, 23) ^ 0xD1B54A32D192ED03ULL;
        for (size_t i = count; i > 1; --i) {
            const size_t j = static_cast<size_t>(hash_chain_next(state) % i);
            std::swap(sbox[i - 1], sbox[j]);
        }
        for (size_t i = 0; i < count; ++i) inverse[sbox[i]] = static_cast<uint8_t>(i);
    }

    void apply_hash_chain_mixer(container_t& data, bool forward) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits == 0 || bits > 64)
            throw std::logic_error("HashChainMixer supports element widths of 1..64 bits");
        const uint64_t mask = element_mask(bits);

        // Keep this draw order identical in both directions.
        const uint64_t scatter_seed = m_prng.generate_u64();
        const uint64_t key          = m_prng.generate_u64();
        uint64_t chain              = m_prng.generate_u64() & mask;

        std::array<uint8_t, 256> sbox{};
        std::array<uint8_t, 256> inverse_sbox{};
        build_hash_chain_sbox(sbox, inverse_sbox, bits, scatter_seed, key);

        const size_t count = data.element_count();
        for (size_t i = 0; i < count; ++i) {
            const unsigned raw = static_cast<unsigned>((key >> ((i % 8) * 8)) & 0xFFu);
            unsigned rotation = bits > 1 ? raw % static_cast<unsigned>(bits) : 0u;
            if (bits > 1 && rotation == 0) rotation = 1;
            const uint64_t odd = (key ^
                (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL)) | 1ULL;
            const uint64_t odd_width  = odd & mask;
            const uint64_t multiplier = odd_width | uint64_t{1};
            const uint64_t chain_feedback = rotl_within(chain, rotation, bits);

            if (forward) {
                const uint64_t input    = data.get_element(i) & mask;
                const uint64_t injected = (input ^ chain_feedback) & mask;
                const uint64_t product  = (injected * multiplier) & mask;
                uint64_t mixed = rotl_within(product, rotation, bits);
                if (bits < 8) {
                    mixed = sbox[static_cast<size_t>(mixed)];
                } else {
                    mixed = (mixed & ~uint64_t{0xFF}) |
                            static_cast<uint64_t>(sbox[mixed & 0xFF]);
                }
                chain = mixed & mask;
                data.set_element(i, chain);
            } else {
                const uint64_t output = data.get_element(i) & mask;
                uint64_t unsboxed = output;
                if (bits < 8) {
                    unsboxed = inverse_sbox[static_cast<size_t>(output)];
                } else {
                    unsboxed = (output & ~uint64_t{0xFF}) |
                               static_cast<uint64_t>(inverse_sbox[output & 0xFF]);
                }
                const uint64_t unrotated = rotr_within(unsboxed, rotation, bits);
                const uint64_t inverse_multiplier = mod_inverse_odd(multiplier) & mask;
                const uint64_t unmultiplied = (unrotated * inverse_multiplier) & mask;
                const uint64_t original = (unmultiplied ^ chain_feedback) & mask;
                data.set_element(i, original);
                // The next element was chained from this ciphertext element.
                chain = output;
            }
        }
    }

    void apply_permute(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        size_t block = std::max<size_t>(2, n / 16);
        for (size_t b = 0; b < n; b += block) {
            size_t len = std::min(block, n - b);
            if (len < 2) continue;
            auto perm = fisher_yates(len);
            std::vector<uint64_t> vals(len);
            for (size_t i = 0; i < len; ++i) vals[perm[i]] = data.get_element(b + i);
            for (size_t i = 0; i < len; ++i) data.set_element(b + i, vals[i]);
        }
    }

    void unapply_permute(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        size_t block = std::max<size_t>(2, n / 16);
        for (size_t b = 0; b < n; b += block) {
            size_t len = std::min(block, n - b);
            if (len < 2) continue;
            auto perm = fisher_yates(len);
            std::vector<uint64_t> vals(len);
            for (size_t i = 0; i < len; ++i) vals[i] = data.get_element(b + perm[i]);
            for (size_t i = 0; i < len; ++i) data.set_element(b + i, vals[i]);
        }
    }

    void apply_rotate(container_t& data) {
        if (!m_settings.enable_rotation) return;
        size_t n = data.element_count();
        if (n < 2) return;
        size_t shift = m_prng.generate_range_u64(1, n - 1);
        std::vector<uint64_t> values(n);
        for (size_t i = 0; i < n; ++i) values[(i + shift) % n] = data.get_element(i);
        for (size_t i = 0; i < n; ++i) data.set_element(i, values[i]);
    }

    void unapply_rotate(container_t& data) {
        if (!m_settings.enable_rotation) return;
        size_t n = data.element_count();
        if (n < 2) return;
        size_t shift = m_prng.generate_range_u64(1, n - 1);
        size_t inv_shift = (n - shift) % n;
        std::vector<uint64_t> values(n);
        for (size_t i = 0; i < n; ++i) values[(i + inv_shift) % n] = data.get_element(i);
        for (size_t i = 0; i < n; ++i) data.set_element(i, values[i]);
    }

    void apply_flip(container_t& data) {
        if (!m_settings.enable_flip) return;
        size_t n = data.element_count();
        for (size_t i = 0; i < n / 2; ++i) {
            size_t j = n - 1 - i;
            uint64_t vi = data.get_element(i);
            uint64_t vj = data.get_element(j);
            data.set_element(i, vj);
            data.set_element(j, vi);
        }
    }

    void apply_swap(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        size_t block_size = std::max<size_t>(1, n / 8);
        for (size_t i = 0; i + block_size * 2 <= n; i += block_size * 2) {
            for (size_t j = 0; j < block_size; ++j) {
                size_t a = i + j, b = i + block_size + j;
                uint64_t va = data.get_element(a);
                uint64_t vb = data.get_element(b);
                data.set_element(a, vb);
                data.set_element(b, va);
            }
        }
    }

    // ========================================================================
    // Bitwise operations
    // ========================================================================
    // Every transform takes a GrainStore list. The grain is applied to each
    // element inside the same set_element call that stores the transformed value.
    // An inverse draws the transform's own randomness first, then the grain's, in
    // the same order as the forward pass, then undoes the grain and finally the
    // transform.
    template<typename GrainPolicy>
    static void require_grain_width(size_t bits) {
        if constexpr (GrainPolicy::count != 0) {
            if (bits == 0 || bits > 64)
                throw std::invalid_argument("GrainStore requires 1..64-bit elements");
        } else { (void)bits; }
    }

    static uint64_t reverse_bits_within(uint64_t val, size_t bits) {
        uint64_t rev = 0;
        for (size_t b = 0; b < bits; ++b)
            if (val & (1ULL << b)) rev |= (1ULL << (bits - 1 - b));
        return rev;
    }

    static uint64_t swap_nibbles_forward(uint64_t val, size_t bits) {
        if (bits >= 8) {
            const uint64_t whole = element_mask((bits / 8) * 8);
            const uint64_t body  = val & whole;
            return ((((body & 0x0F0F0F0F0F0F0F0FULL) << 4) |
                      ((body & 0xF0F0F0F0F0F0F0F0ULL) >> 4)) & whole)
                   | (val & ~whole);
        }
        // Rotating by half the width is only an involution for even widths, so
        // narrow modes have an explicit inverse.
        return rotl_within(val, static_cast<unsigned>(bits / 2), bits);
    }

    static uint64_t swap_nibbles_inverse(uint64_t val, size_t bits) {
        if (bits >= 8) return swap_nibbles_forward(val, bits);
        return rotr_within(val, static_cast<unsigned>(bits / 2), bits);
    }

    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_not(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i)
            data.set_element(i, GrainPolicy::apply(~data.get_element(i) & mask, bits, m_prng));
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_not(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i)
            data.set_element(i, ~GrainPolicy::inverse(data.get_element(i), bits, m_prng) & mask);
    }

    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_rotl(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const unsigned rot = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
            data.set_element(i, GrainPolicy::apply(
                rotl_within(data.get_element(i), rot, bits), bits, m_prng));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_rotl(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const unsigned rot = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
            data.set_element(i, rotr_within(
                GrainPolicy::inverse(data.get_element(i), bits, m_prng), rot, bits));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_rotr(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const unsigned rot = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
            data.set_element(i, GrainPolicy::apply(
                rotr_within(data.get_element(i), rot, bits), bits, m_prng));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_rotr(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const unsigned rot = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
            data.set_element(i, rotl_within(
                GrainPolicy::inverse(data.get_element(i), bits, m_prng), rot, bits));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_reverse(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i)
            data.set_element(i, GrainPolicy::apply(
                reverse_bits_within(data.get_element(i), bits), bits, m_prng));
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_reverse(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i)
            data.set_element(i, reverse_bits_within(
                GrainPolicy::inverse(data.get_element(i), bits, m_prng), bits));
    }

    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_swap_nibbles(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i)
            data.set_element(i, GrainPolicy::apply(
                swap_nibbles_forward(data.get_element(i), bits), bits, m_prng));
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_swap_nibbles(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i)
            data.set_element(i, swap_nibbles_inverse(
                GrainPolicy::inverse(data.get_element(i), bits, m_prng), bits));
    }

    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_gray_code(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t val = data.get_element(i);
            data.set_element(i, GrainPolicy::apply(val ^ (val >> 1), bits, m_prng));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_gray_code(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t x = GrainPolicy::inverse(data.get_element(i), bits, m_prng);
            for (size_t s = 1; s < bits; s <<= 1) x ^= (x >> s);
            data.set_element(i, x);
        }
    }

    // ========================================================================
    // Multi-style Gray-code transform
    // ========================================================================
    template<typename StyleList, bool UsePRNG, typename GrainPolicy>
    void apply_multi_gray_code(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t val = data.get_element(i) & mask;
            // Style and style parameters are consumed in a fixed order. The inverse
            // regenerates the same parameters from the operation PRNG.
            const GrayCodeStyle style = UsePRNG
                ? StyleList::at(m_prng.generate_u64())
                : StyleList::at(static_cast<uint64_t>(i));
            uint64_t result = val;
            switch (style) {
            case GrayCodeStyle::Standard:
                result = val ^ (val >> 1);
                break;
            case GrayCodeStyle::Shifted: {
                const unsigned k = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
                result = val ^ (val >> k);
                break;
            }
            case GrayCodeStyle::Left: {
                const unsigned k = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
                result = (val ^ (val << k)) & mask;
                break;
            }
            case GrayCodeStyle::Split: {
                const size_t low_bits = bits / 2;
                const uint64_t low_mask = element_mask(low_bits);
                const uint64_t low = (val & low_mask) ^ ((val & low_mask) >> 1);
                const uint64_t high_value = val >> low_bits;
                const uint64_t high = high_value ^ (high_value >> 1);
                result = ((high << low_bits) | low) & mask;
                break;
            }
            case GrayCodeStyle::Rotated: {
                const unsigned r = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
                const uint64_t rotated = rotl_within(val, r, bits);
                result = rotr_within(rotated ^ (rotated >> 1), r, bits);
                break;
            }
            default:
                throw std::logic_error("MultiGrayCode: invalid GrayCodeStyle");
            }
            data.set_element(i, GrainPolicy::apply(result & mask, bits, m_prng));
        }
    }

    template<typename StyleList, bool UsePRNG, typename GrainPolicy>
    void unapply_multi_gray_code(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 2) return;
        require_grain_width<GrainPolicy>(bits);
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i) & mask;
            const GrayCodeStyle style = UsePRNG
                ? StyleList::at(m_prng.generate_u64())
                : StyleList::at(static_cast<uint64_t>(i));
            // Consume style parameters in the same order as the forward pass;
            // retain them for the inverse formula.
            unsigned style_parameter = 0;
            if (style == GrayCodeStyle::Shifted || style == GrayCodeStyle::Left ||
                style == GrayCodeStyle::Rotated) {
                style_parameter = static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
            }
            // The grain was applied after the Gray code, so it is undone first.
            val = GrainPolicy::inverse(val, bits, m_prng);
            uint64_t result = val;
            switch (style) {
            case GrayCodeStyle::Standard:
                for (size_t shift = 1; shift < bits; shift <<= 1) val ^= (val >> shift);
                result = val;
                break;
            case GrayCodeStyle::Shifted: {
                const unsigned k = style_parameter;
                for (size_t shift = k; shift < bits; shift <<= 1) val ^= (val >> shift);
                result = val;
                break;
            }
            case GrayCodeStyle::Left: {
                const unsigned k = style_parameter;
                for (size_t shift = k; shift < bits; shift <<= 1)
                    val = (val ^ (val << shift)) & mask;
                result = val;
                break;
            }
            case GrayCodeStyle::Split: {
                const size_t low_bits  = bits / 2;
                const size_t high_bits = bits - low_bits;
                uint64_t low  = val & element_mask(low_bits);
                uint64_t high = (val >> low_bits) & element_mask(high_bits);
                for (size_t shift = 1; shift < low_bits; shift <<= 1) low ^= (low >> shift);
                for (size_t shift = 1; shift < high_bits; shift <<= 1) high ^= (high >> shift);
                result = ((high << low_bits) | low) & mask;
                break;
            }
            case GrayCodeStyle::Rotated: {
                const unsigned r = style_parameter;
                uint64_t rotated = rotl_within(val, r, bits);
                for (size_t shift = 1; shift < bits; shift <<= 1) rotated ^= (rotated >> shift);
                result = rotr_within(rotated, r, bits);
                break;
            }
            default:
                throw std::logic_error("MultiGrayCode: invalid GrayCodeStyle");
            }
            data.set_element(i, result & mask);
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_xor(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t key = m_prng.generate_u64();
            data.set_element(i, GrainPolicy::apply(data.get_element(i) ^ key, bits, m_prng));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_xor(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t key = m_prng.generate_u64();
            data.set_element(i, GrainPolicy::inverse(data.get_element(i), bits, m_prng) ^ key);
        }
    }

    // Invertible bit-mixing stand-in for AND (multiplication by an odd constant is
    // a bijection modulo 2^bits).
    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_and(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t k = (m_prng.generate_u64() | 1ULL) & mask;
            if (k == 0) k = 1;
            data.set_element(i, GrainPolicy::apply((data.get_element(i) * k) & mask, bits, m_prng));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_and(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        require_grain_width<GrainPolicy>(bits);
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t k = (m_prng.generate_u64() | 1ULL) & mask;
            if (k == 0) k = 1;
            data.set_element(i, (GrainPolicy::inverse(data.get_element(i), bits, m_prng)
                                 * mod_inverse_odd(k)) & mask);
        }
    }

    // Invertible bit-mixing stand-in for OR (position-rotated keystream XOR).
    template<typename GrainPolicy = GrainStore<>>
    void apply_bitwise_or(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 1) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const unsigned rot = static_cast<unsigned>(i % bits);
            const uint64_t k = rotl_within(m_prng.generate_u64(), rot, bits);
            data.set_element(i, GrainPolicy::apply(data.get_element(i) ^ k, bits, m_prng));
        }
    }

    template<typename GrainPolicy = GrainStore<>>
    void unapply_bitwise_or(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 1) return;
        require_grain_width<GrainPolicy>(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const unsigned rot = static_cast<unsigned>(i % bits);
            const uint64_t k = rotl_within(m_prng.generate_u64(), rot, bits);
            data.set_element(i, GrainPolicy::inverse(data.get_element(i), bits, m_prng) ^ k);
        }
    }

    void apply_buffer_bitwise_transform(container_t& data, bool inverse) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("BufferBitwiseTransform requires a 1..64-bit scalar mode");
        const uint64_t mask = element_mask(bits);
        auto shift_for = [this](size_t width) -> unsigned {
            return width <= 1 ? 1U
                              : static_cast<unsigned>(m_prng.generate_range_u64(1, width - 1));
        };
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t value = data.get_element(i) & mask;
            const uint64_t operation = m_prng.generate_range_u64(1, 12);
            const uint64_t key = m_prng.generate_u64() & mask;
            const unsigned shift = shift_for(bits);
            const size_t low_bits  = bits / 2;
            const size_t high_bits = bits - low_bits;
            const unsigned low_rot  = shift_for(low_bits);
            const unsigned high_rot = shift_for(high_bits);

            switch (operation) {
            case 1: value = ~value & mask; break;
            case 2: value = inverse ? rotr_within(value, shift, bits)
                                    : rotl_within(value, shift, bits); break;
            case 3: value = inverse ? rotl_within(value, shift, bits)
                                    : rotr_within(value, shift, bits); break;
            case 4: value ^= key; break;
            case 5: value = (inverse ? value - key : value + key) & mask; break;
            case 6: {
                uint64_t odd = (key | 1ULL) & mask;
                if (bits == 1) odd = 1;
                if (inverse) odd = mod_inverse_odd(odd) & mask;
                value = (value * odd) & mask;
                break;
            }
            case 7: value = reverse_bits_width(value, bits); break;
            case 8: value = inverse ? gray_decode_width(value, bits)
                                    : ((value ^ (value >> 1)) & mask); break;
            case 9: value = inverse ? undo_xorshift_left_width(value, shift, bits)
                                    : ((value ^ ((value << shift) & mask)) & mask); break;
            case 10: value = inverse ? undo_xorshift_right_width(value, shift, bits)
                                     : ((value ^ (value >> shift)) & mask); break;
            case 11: {
                uint64_t swapped = 0;
                for (size_t b = 0; b + 1 < bits; b += 2) {
                    swapped |= ((value >> b) & 1ULL) << (b + 1);
                    swapped |= ((value >> (b + 1)) & 1ULL) << b;
                }
                if (bits & 1U) swapped |= value & (uint64_t{1} << (bits - 1));
                value = swapped & mask;
                break;
            }
            case 12: {
                const uint64_t low_mask = element_mask(low_bits);
                const uint64_t low  = value & low_mask;
                const uint64_t high = value >> low_bits;
                const uint64_t l = low_bits <= 1 ? low :
                    (inverse ? rotr_within(low, low_rot, low_bits)
                             : rotl_within(low, low_rot, low_bits));
                const uint64_t h = high_bits <= 1 ? high :
                    (inverse ? rotr_within(high, high_rot, high_bits)
                             : rotl_within(high, high_rot, high_bits));
                value = ((h << low_bits) | l) & mask;
                break;
            }
            }
            data.set_element(i, value);
        }
    }

    // A 128-bit transform works on adjacent high/low WORD64 lanes. BLOCK mode is
    // temporarily viewed as WORD64 by run_on_limbs(), so this preserves the true
    // 128-bit element grouping without relying on compiler-specific __int128.
    void apply_buffer_bitwise_transform128(container_t& data, bool inverse) {
        if (bit_mode_to_size(data.global_mode()) != 64 || (data.element_count() & 1U))
            throw std::invalid_argument(
                "BufferBitwiseTransform128 requires complete pairs of 64-bit lanes");
        const modular128_t mod(128);
        auto random128 = [this]() -> u128 {
            return {m_prng.generate_u64(), m_prng.generate_u64()};
        };
        for (size_t i = 0; i < data.element_count(); i += 2) {
            u128 value{data.get_element(i), data.get_element(i + 1)};
            const uint64_t op = m_prng.generate_range_u64(1, 10);
            const u128 key = random128();
            const unsigned shift = static_cast<unsigned>(m_prng.generate_range_u64(1, 127));
            switch (op) {
            case 1: value = u128_xor(value, mod.mask); break;
            case 2: value = inverse ? mod.rotr(value, shift) : mod.rotl(value, shift); break;
            case 3: value = inverse ? mod.rotl(value, shift) : mod.rotr(value, shift); break;
            case 4: value = u128_xor(value, key); break;
            case 5: value = inverse ? mod.sub(value, key) : mod.add(value, key); break;
            case 6: {
                u128 odd = u128_or(key, u128{0, 1});
                value = mod.mul(value, inverse ? mod.inverse_odd(odd) : odd);
                break;
            }
            case 7: value = reverse_bits_128(value); break;
            case 8: {
                if (!inverse) value = u128_xor(value, u128_shr(value, 1));
                else {
                    u128 decoded = value;
                    for (unsigned sh = 1; sh < 128; sh <<= 1)
                        decoded = u128_xor(decoded, u128_shr(decoded, sh));
                    value = decoded;
                }
                break;
            }
            case 9: {
                if (!inverse) value = u128_xor(value, u128_shl(value, shift));
                else {
                    u128 decoded = value;
                    for (unsigned sh = shift; sh < 128; sh <<= 1)
                        decoded = u128_xor(decoded, u128_shl(decoded, sh));
                    value = decoded;
                }
                break;
            }
            case 10: {
                if (!inverse) value = u128_xor(value, u128_shr(value, shift));
                else {
                    u128 decoded = value;
                    for (unsigned sh = shift; sh < 128; sh <<= 1)
                        decoded = u128_xor(decoded, u128_shr(decoded, sh));
                    value = decoded;
                }
                break;
            }
            }
            data.set_element(i, value.hi);
            data.set_element(i + 1, value.lo);
        }
    }

    void apply_radix_dictionary_transform(container_t& data, bool inverse) {
        RadixDictionaryBuffer buffer(data);
        buffer.transform(m_prng, inverse);
        buffer.write_back(data);
    }

    // ========================================================================
    // Arithmetic Operations (modulo 2^bits; odd multipliers keep them invertible)
    // ========================================================================
    template<typename GP = GrainStore<>>
    void unapply_arithmetic_negate(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t value = grain_inverse_value<GP>(data.get_element(i), bits, i);
            data.set_element(i, (uint64_t(0) - value) & mask);
        }
    }

    template<typename GP = GrainStore<>>
    void unapply_arithmetic_add(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_element_value(m_prng, bits, true);
            const uint64_t value = grain_inverse_value<GP>(data.get_element(i), bits, i);
            data.set_element(i, (value - k) & mask);
        }
    }

    template<typename GP = GrainStore<>>
    void unapply_arithmetic_sub(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_element_value(m_prng, bits, true);
            const uint64_t value = grain_inverse_value<GP>(data.get_element(i), bits, i);
            data.set_element(i, (value + k) & mask);
        }
    }

    template<typename GP = GrainStore<>>
    void apply_arithmetic_negate(container_t& data) {
        for (size_t i = 0; i < data.element_count(); ++i) {
            data.set_element(i, grain_apply_value<GP>(
                static_cast<uint64_t>(0) - data.get_element(i),
                bit_mode_to_size(data.global_mode()), i));
        }
    }

    template<typename GP = GrainStore<>>
    void apply_arithmetic_add(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_element_value(m_prng, bits, true);
            data.set_element(i, grain_apply_value<GP>(
                (data.get_element(i) + k) & mask, bits, i));
        }
    }

    template<typename GP = GrainStore<>>
    void apply_arithmetic_sub(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_element_value(m_prng, bits, true);
            data.set_element(i, grain_apply_value<GP>(
                (data.get_element(i) - k) & mask, bits, i));
        }
    }

    template<typename GP = GrainStore<>>
    void apply_arithmetic_mul(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_odd_element_value(m_prng, bits);
            data.set_element(i, grain_apply_value<GP>(
                (data.get_element(i) * k) & mask, bits, i));
        }
    }

    template<typename GP = GrainStore<>>
    void unapply_arithmetic_mul(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_odd_element_value(m_prng, bits);
            data.set_element(i, (grain_inverse_value<GP>(data.get_element(i), bits, i)
                                 * mod_inverse_odd(k)) & mask);
        }
    }

    template<typename GP = GrainStore<>>
    void apply_arithmetic_div(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_odd_element_value(m_prng, bits);
            data.set_element(i, grain_apply_value<GP>(
                (data.get_element(i) * mod_inverse_odd(k)) & mask, bits, i));
        }
    }

    template<typename GP = GrainStore<>>
    void unapply_arithmetic_div(container_t& data) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t k = random_odd_element_value(m_prng, bits);
            data.set_element(i, (grain_inverse_value<GP>(data.get_element(i), bits, i) * k) & mask);
        }
    }

    // ========================================================================
    // Byte / Word Operations
    // ========================================================================
    // Byte-oriented operations act on the whole bytes of the element and leave any
    // bits above them untouched, so they stay bijections for widths such as 9, 12
    // or 20. For multiples of 8 the behaviour is unchanged.
    static uint64_t whole_byte_mask(size_t bits) { return element_mask((bits / 8) * 8); }

    void apply_byte_swap(container_t& data) {
        const size_t bits  = bit_mode_to_size(data.global_mode());
        const size_t bytes = bits / 8;
        if (bytes < 2) return;
        const uint64_t whole = whole_byte_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t swapped = 0;
            for (size_t b = 0; b < bytes; ++b) {
                uint8_t byte_val = static_cast<uint8_t>((val >> (b * 8)) & 0xFF);
                swapped |= static_cast<uint64_t>(byte_val) << ((bytes - 1 - b) * 8);
            }
            data.set_element(i, swapped | (val & ~whole));
        }
    }

    void apply_byte_reverse(container_t& data) {
        const size_t bits  = bit_mode_to_size(data.global_mode());
        const size_t bytes = bits / 8;
        if (bytes < 1) return;
        const uint64_t whole = whole_byte_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t rev = 0;
            for (size_t b = 0; b < bytes; ++b) {
                uint8_t byte_val = static_cast<uint8_t>((val >> (b * 8)) & 0xFF);
                uint8_t rev_byte = 0;
                for (int bit = 0; bit < 8; ++bit) {
                    if (byte_val & (1 << bit))
                        rev_byte = static_cast<uint8_t>(rev_byte | (1 << (7 - bit)));
                }
                rev |= static_cast<uint64_t>(rev_byte) << (b * 8);
            }
            data.set_element(i, rev | (val & ~whole));
        }
    }

    void apply_byte_rotate(container_t& data) {
        const size_t bits  = bit_mode_to_size(data.global_mode());
        const size_t bytes = bits / 8;
        if (bytes < 2) return;
        const uint64_t whole = whole_byte_mask(bits);
        unsigned rot = static_cast<unsigned>(m_prng.generate_range_u64(1, bytes - 1));
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t rotated = 0;
            for (size_t b = 0; b < bytes; ++b) {
                size_t src = (b + bytes - rot) % bytes;
                uint8_t byte_val = static_cast<uint8_t>((val >> (src * 8)) & 0xFF);
                rotated |= static_cast<uint64_t>(byte_val) << (b * 8);
            }
            data.set_element(i, rotated | (val & ~whole));
        }
    }

    void unapply_byte_rotate(container_t& data) {
        const size_t bits  = bit_mode_to_size(data.global_mode());
        const size_t bytes = bits / 8;
        if (bytes < 2) return;
        const uint64_t whole = whole_byte_mask(bits);
        unsigned rot = static_cast<unsigned>(m_prng.generate_range_u64(1, bytes - 1));
        unsigned inv_rot = static_cast<unsigned>((bytes - rot) % bytes);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t rotated = 0;
            for (size_t b = 0; b < bytes; ++b) {
                size_t src = (b + bytes - inv_rot) % bytes;
                uint8_t byte_val = static_cast<uint8_t>((val >> (src * 8)) & 0xFF);
                rotated |= static_cast<uint64_t>(byte_val) << (b * 8);
            }
            data.set_element(i, rotated | (val & ~whole));
        }
    }

    void apply_word_swap(container_t& data) {
        size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 32 || (bits & 1)) return;
        size_t half = bits / 2;
        uint64_t hmask = element_mask(half);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t low  = val & hmask;
            uint64_t high = (val >> half) & hmask;
            data.set_element(i, (low << half) | high);
        }
    }

    void apply_word_mix(container_t& data) {
        size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 32 || (bits & 1)) return;
        size_t half = bits / 2;
        uint64_t hmask = element_mask(half);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t low  = val & hmask;
            uint64_t high = (val >> half) & hmask;
            uint64_t mixed_low  = (low ^ high) & hmask;
            uint64_t mixed_high = (high ^ ((mixed_low << 1) & hmask)) & hmask;
            data.set_element(i, (mixed_high << half) | mixed_low);
        }
    }

    void unapply_word_mix(container_t& data) {
        size_t bits = bit_mode_to_size(data.global_mode());
        if (bits < 32 || (bits & 1)) return;
        size_t half = bits / 2;
        uint64_t hmask = element_mask(half);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t mixed_low  = val & hmask;
            uint64_t mixed_high = (val >> half) & hmask;
            uint64_t high = (mixed_high ^ ((mixed_low << 1) & hmask)) & hmask;
            uint64_t low  = (mixed_low ^ high) & hmask;
            data.set_element(i, (high << half) | low);
        }
    }

    // ========================================================================
    // Transform Operations
    // ========================================================================
    // Intermediate values are masked to the element width: a 64-bit mix truncated
    // on write would destroy bits that the inverse needs to recover.
    void apply_transform_xorshift(container_t& data) {
        size_t bits = bit_mode_to_size(data.global_mode());
        uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i) & mask;
            val = (val ^ (val << 13)) & mask;
            val = (val ^ (val >> 7)) & mask;
            val = (val ^ (val << 17)) & mask;
            data.set_element(i, val);
        }
    }

    void unapply_transform_xorshift(container_t& data) {
        size_t bits = bit_mode_to_size(data.global_mode());
        uint64_t mask = element_mask(bits);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i) & mask;
            val = undo_xorshift_left_width(val, 17, bits);
            val = undo_xorshift_right_width(val, 7, bits);
            val = undo_xorshift_left_width(val, 13, bits);
            data.set_element(i, val);
        }
    }

    void apply_transform_chacha(container_t& data) {
        size_t bits = bit_mode_to_size(data.global_mode());
        for (size_t i = 0; i + 3 < data.element_count(); i += 4) {
            uint64_t a = data.get_element(i);
            uint64_t b = data.get_element(i + 1);
            uint64_t c = data.get_element(i + 2);
            uint64_t d = data.get_element(i + 3);
            uint64_t m = element_mask(bits);
            a = (a + b) & m; d = (d ^ a) & m; d = rotl_within(d, 32, bits);
            c = (c + d) & m; b = (b ^ c) & m; b = rotl_within(b, 24, bits);
            a = (a + b) & m; d = (d ^ a) & m; d = rotl_within(d, 16, bits);
            c = (c + d) & m; b = (b ^ c) & m; b = rotl_within(b, 12, bits);
            data.set_element(i, a);
            data.set_element(i + 1, b);
            data.set_element(i + 2, c);
            data.set_element(i + 3, d);
        }
    }

    void unapply_transform_chacha(container_t& data) {
        size_t bits = bit_mode_to_size(data.global_mode());
        for (size_t i = 0; i + 3 < data.element_count(); i += 4) {
            uint64_t a = data.get_element(i);
            uint64_t b = data.get_element(i + 1);
            uint64_t c = data.get_element(i + 2);
            uint64_t d = data.get_element(i + 3);
            uint64_t m = element_mask(bits);
            // Unwind the quarter round in exact reverse, keeping every value the
            // next step still needs in its own temporary.
            uint64_t b3 = rotr_within(b, 12, bits);
            uint64_t b2 = (b3 ^ c) & m;
            uint64_t c1 = (c - d) & m;
            uint64_t d3 = rotr_within(d, 16, bits);
            uint64_t d2 = (d3 ^ a) & m;
            uint64_t a1 = (a - b2) & m;
            uint64_t b1 = rotr_within(b2, 24, bits);
            uint64_t b0 = (b1 ^ c1) & m;
            uint64_t c0 = (c1 - d2) & m;
            uint64_t d1 = rotr_within(d2, 32, bits);
            uint64_t d0 = (d1 ^ a1) & m;
            uint64_t a0 = (a1 - b0) & m;   // forward added b0, not b1
            data.set_element(i, a0);
            data.set_element(i + 1, b0);
            data.set_element(i + 2, c0);
            data.set_element(i + 3, d0);
        }
    }

    void apply_transform_sbox(container_t& data) {
        const size_t bits  = bit_mode_to_size(data.global_mode());
        const size_t bytes = bits / 8;
        if (bytes == 0) return;
        const uint64_t whole = whole_byte_mask(bits);
        const auto& sbox = aes_sbox();
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t out = 0;
            for (size_t b = 0; b < bytes; ++b) {
                uint8_t byte_val = static_cast<uint8_t>((val >> (b * 8)) & 0xFF);
                out |= static_cast<uint64_t>(sbox[byte_val]) << (b * 8);
            }
            data.set_element(i, out | (val & ~whole));
        }
    }

    void unapply_transform_sbox(container_t& data) {
        const size_t bits  = bit_mode_to_size(data.global_mode());
        const size_t bytes = bits / 8;
        if (bytes == 0) return;
        const uint64_t whole = whole_byte_mask(bits);
        const auto& inv = aes_inv_sbox();
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = data.get_element(i);
            uint64_t out = 0;
            for (size_t b = 0; b < bytes; ++b) {
                uint8_t byte_val = static_cast<uint8_t>((val >> (b * 8)) & 0xFF);
                out |= static_cast<uint64_t>(inv[byte_val]) << (b * 8);
            }
            data.set_element(i, out | (val & ~whole));
        }
    }

    // ========================================================================
    // Mode Stack Operations
    // ========================================================================
    // Draws from ModeList (default: 1,2,3,4,8,16,32,64 — the historical list).
    static BitMode random_mode(uint64_t index) { return ModeList::at(index); }

    void apply_mode_xor(container_t& data, BitMode mode) {
        const size_t bits = std::min<size_t>(64, bit_mode_to_size(data.global_mode()));
        const size_t lane_bits = std::min(bits, bit_mode_to_size(mode));
        if (lane_bits == 0) return;
        for (size_t element = 0; element < data.element_count(); ++element) {
            uint64_t value = data.get_element(element);
            for (size_t offset = 0; offset < bits; offset += lane_bits) {
                const size_t width = std::min(lane_bits, bits - offset);
                value ^= (m_prng.generate_u64() & element_mask(width)) << offset;
            }
            data.set_element(element, value);
        }
    }

    void apply_push_mode(container_t& data) {
        const BitMode mode = random_mode(m_prng.generate_range_u64(0, ModeList::count - 1));
        m_mode_stack.push_back(mode);
        apply_mode_xor(data, mode);
    }

    void unapply_push_mode(container_t& data) {
        const BitMode mode = random_mode(m_prng.generate_range_u64(0, ModeList::count - 1));
        apply_mode_xor(data, mode);
        if (m_mode_stack.size() > 1) m_mode_stack.pop_back();
    }

    void apply_pop_mode(container_t& data) {
        const BitMode mode = random_mode(m_prng.generate_u64());
        apply_mode_xor(data, mode);
        if (m_mode_stack.size() > 1) m_mode_stack.pop_back();
    }

    void unapply_pop_mode(container_t& data) {
        const BitMode mode = random_mode(m_prng.generate_u64());
        apply_mode_xor(data, mode);
        m_mode_stack.push_back(mode);
    }

    void apply_switch_mode(container_t& data) {
        if (m_mode_stack.size() >= 2) {
            size_t i = m_prng.generate_range_u64(0, m_mode_stack.size() - 1);
            std::swap(m_mode_stack.back(), m_mode_stack[i]);
        }
        apply_mode_xor(data, random_mode(m_prng.generate_u64()));
    }

    void apply_mode_cycle(container_t& data) {
        size_t s = 0;
        if (!m_mode_stack.empty()) {
            s = m_prng.generate_range_u64(0, m_mode_stack.size() - 1);
            std::rotate(m_mode_stack.begin(), m_mode_stack.begin() + s, m_mode_stack.end());
        }
        apply_mode_xor(data, random_mode(s));
    }

    void unapply_mode_cycle(container_t& data) {
        size_t s = 0;
        if (!m_mode_stack.empty()) {
            s = m_prng.generate_range_u64(0, m_mode_stack.size() - 1);
            size_t back = (m_mode_stack.size() - s) % m_mode_stack.size();
            std::rotate(m_mode_stack.begin(), m_mode_stack.begin() + back, m_mode_stack.end());
        }
        apply_mode_xor(data, random_mode(s));
    }

    // Derived from the keystream rather than from the data, so it stays reproducible.
    void apply_mode_feedback(container_t& data) {
        const BitMode mode = random_mode(m_prng.generate_u64());
        if (!m_mode_stack.empty()) m_mode_stack.back() = mode;
        apply_mode_xor(data, mode);
    }

    // ========================================================================
    // Chunk Operations
    // ========================================================================
    // Only whole chunks participate. A short trailing chunk used to be copied in
    // full and silently truncated, which lost data whenever it was permuted away
    // from its own slot.
    void apply_chunk_permute(container_t& data) {
        size_t n = data.element_count();
        const size_t chunk_size = 64;
        size_t full_chunks = n / chunk_size;
        if (full_chunks < 2) return;
        auto perm = m_prng.generate_permutation(full_chunks);
        std::vector<uint64_t> values(n);
        for (size_t i = 0; i < n; ++i) values[i] = data.get_element(i);
        for (size_t i = 0; i < full_chunks; ++i) {
            size_t src_start = perm[i] * chunk_size;
            size_t dst_start = i * chunk_size;
            for (size_t j = 0; j < chunk_size; ++j)
                data.set_element(dst_start + j, values[src_start + j]);
        }
    }

    void unapply_chunk_permute(container_t& data) {
        size_t n = data.element_count();
        const size_t chunk_size = 64;
        size_t full_chunks = n / chunk_size;
        if (full_chunks < 2) return;
        auto perm = m_prng.generate_permutation(full_chunks);
        std::vector<uint64_t> values(n);
        for (size_t i = 0; i < n; ++i) values[i] = data.get_element(i);
        for (size_t i = 0; i < full_chunks; ++i) {
            size_t src_start = perm[i] * chunk_size;
            size_t dst_start = i * chunk_size;
            for (size_t j = 0; j < chunk_size; ++j)
                data.set_element(src_start + j, values[dst_start + j]);
        }
    }

    void apply_chunk_cascade(container_t& data) {
        size_t n = data.element_count();
        const size_t chunk_size = 32;
        for (size_t i = 0; i + chunk_size < n; i += chunk_size) {
            for (size_t j = 0; j < chunk_size && i + chunk_size + j < n; ++j) {
                data.set_element(i + j,
                    data.get_element(i + j) ^ data.get_element(i + chunk_size + j));
            }
        }
    }

    void unapply_chunk_cascade(container_t& data) {
        size_t n = data.element_count();
        const size_t chunk_size = 32;
        size_t last = 0;
        while (last + chunk_size < n) last += chunk_size;
        if (last == 0) return;
        for (size_t i = last; i > 0; i -= chunk_size) {
            for (size_t j = 0; j < chunk_size && i + chunk_size + j < n; ++j) {
                data.set_element(i + j,
                    data.get_element(i + j) ^ data.get_element(i + chunk_size + j));
            }
        }
        for (size_t j = 0; j < chunk_size && 0 + chunk_size + j < n; ++j) {
            data.set_element(j, data.get_element(j) ^ data.get_element(chunk_size + j));
        }
    }

    // ========================================================================
    // Advanced Operations
    // ========================================================================
    void apply_cascade(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        for (size_t i = 0; i + 1 < n; ++i)
            data.set_element(i + 1, data.get_element(i + 1) ^ data.get_element(i));
    }

    void unapply_cascade(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        for (size_t i = n; i-- > 1;)
            data.set_element(i, data.get_element(i) ^ data.get_element(i - 1));
    }

    void apply_spiral(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        for (size_t i = 0; i < n; ++i) {
            const size_t bits = bit_mode_to_size(data.global_mode());
            const size_t stride = std::min<size_t>(7, n - 1);
            size_t src = (i + n - stride) % n;
            if (src == i) continue;
            data.set_element(i, data.get_element(i) ^
                rotl_within(data.get_element(src), 3, bits));
        }
    }

    void unapply_spiral(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        for (size_t i = n; i-- > 0;) {
            const size_t bits = bit_mode_to_size(data.global_mode());
            const size_t stride = std::min<size_t>(7, n - 1);
            size_t src = (i + n - stride) % n;
            if (src == i) continue;
            data.set_element(i, data.get_element(i) ^
                rotl_within(data.get_element(src), 3, bits));
        }
    }

    void apply_interleave(container_t& data) {
        size_t n = data.element_count();
        if (n < 3) return;
        std::vector<uint64_t> values(n);
        size_t half = n / 2;
        for (size_t i = 0; i < n; ++i) values[i] = data.get_element(i);
        for (size_t i = 0; i < half; ++i) {
            data.set_element(i * 2, values[i]);
            data.set_element(i * 2 + 1, values[half + i]);
        }
        if (n & 1U) data.set_element(n - 1, values[n - 1]);
    }

    void unapply_interleave(container_t& data) {
        size_t n = data.element_count();
        if (n < 3) return;
        std::vector<uint64_t> values(n);
        size_t half = n / 2;
        for (size_t i = 0; i < n; ++i) values[i] = data.get_element(i);
        for (size_t i = 0; i < half; ++i) {
            data.set_element(i, values[i * 2]);
            data.set_element(half + i, values[i * 2 + 1]);
        }
        if (n & 1U) data.set_element(n - 1, values[n - 1]);
    }

    // Pairs are always applied to the higher index, so the lower value a step reads
    // is untouched until its own step runs; undoing in reverse order restores it.
    void entangle_pairs(size_t n, std::vector<std::pair<uint64_t, uint64_t>>& pairs) {
        pairs.resize(n);
        for (size_t k = 0; k < n; ++k) {
            uint64_t a = m_prng.generate_range_u64(0, n - 1);
            uint64_t b = m_prng.generate_range_u64(0, n - 1);
            if (a > b) std::swap(a, b);
            pairs[k] = {a, b};
        }
    }

    void apply_entangle(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        std::vector<std::pair<uint64_t, uint64_t>> pairs;
        entangle_pairs(n, pairs);
        for (auto& [a, b] : pairs)
            if (a != b) data.set_element(b, data.get_element(b) ^ data.get_element(a));
    }

    void unapply_entangle(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        std::vector<std::pair<uint64_t, uint64_t>> pairs;
        entangle_pairs(n, pairs);
        for (size_t k = n; k-- > 0;) {
            auto [a, b] = pairs[k];
            if (a != b) data.set_element(b, data.get_element(b) ^ data.get_element(a));
        }
    }

    // Sequential state feedback; the same keystream is rebuilt on both sides.
    template<typename MixerTuple>
    void apply_avalanche(container_t& data, bool inverse) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        uint64_t s0 = m_prng.generate_u64();
        uint64_t s1 = m_prng.generate_u64();
        uint64_t s2 = m_prng.generate_u64();
        uint64_t s3 = m_prng.generate_u64();
        for (size_t i = 0; i < data.element_count(); ++i) {
            const uint64_t index = static_cast<uint64_t>(i);
            s0 = mix64(s0 + index + 0x9E3779B97F4A7C15ULL);
            s1 = mix64(s1 ^ s0 ^ (index * 0xD6E8FEB86659FD93ULL));
            s2 = mix64(s2 + s1 + (index << 1));
            s3 = mix64(s3 ^ s2 ^ (index * 0xA0761D6478BD642FULL));
            uint64_t stream = s0
                ^ rotl_within(s1, static_cast<unsigned>(i % bits), bits)
                ^ rotl_within(s2, static_cast<unsigned>((i * 7 + 3) % bits), bits)
                ^ rotl_within(s3, static_cast<unsigned>((i * 13 + 1) % bits), bits);
            stream ^= mix64(s0 + s2 + s3);
            uint64_t value = data.get_element(i) & mask;
            // Forward: avalanche XOR then mixer. Reverse: inverse mixer then XOR.
            if (inverse) apply_mixer_chain<MixerTuple>(value, bits, true);
            value = (value ^ stream) & mask;
            if (!inverse) apply_mixer_chain<MixerTuple>(value, bits, false);
            data.set_element(i, value & mask);
        }
    }

    void collect_fractal_swaps(std::vector<std::pair<uint64_t, uint64_t>>& out,
                               size_t start, size_t len) {
        if (len < 8) return;
        size_t mid = len / 2;
        if (mid < 1) return;
        auto perm = m_prng.generate_permutation(mid);
        for (size_t i = 0; i < mid; ++i) {
            size_t a = start + i;
            size_t b = start + mid + perm[i];
            if (b < start + len) out.emplace_back(a, b);
        }
        collect_fractal_swaps(out, start, mid);
        collect_fractal_swaps(out, start + mid, len - mid);
    }

    void apply_fractal_permute(container_t& data) {
        size_t n = data.element_count();
        if (n < 8) return;
        std::vector<std::pair<uint64_t, uint64_t>> swaps;
        collect_fractal_swaps(swaps, 0, n);
        for (auto& [a, b] : swaps) {
            if (a == b) continue;
            uint64_t va = data.get_element(a);
            uint64_t vb = data.get_element(b);
            data.set_element(a, vb);
            data.set_element(b, va);
        }
    }

    void unapply_fractal_permute(container_t& data) {
        size_t n = data.element_count();
        if (n < 8) return;
        std::vector<std::pair<uint64_t, uint64_t>> swaps;
        collect_fractal_swaps(swaps, 0, n);
        for (size_t k = swaps.size(); k-- > 0;) {
            auto [a, b] = swaps[k];
            if (a == b) continue;
            uint64_t va = data.get_element(a);
            uint64_t vb = data.get_element(b);
            data.set_element(a, vb);
            data.set_element(b, va);
        }
    }

    template<typename MixerTuple>
    void apply_chaos_inject(container_t& data, bool inverse) {
        const size_t n = data.element_count();
        if (n == 0) return;
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("ChaosInject requires scalar widths");
        const uint64_t mask = element_mask(bits);
        struct ChaosStep { uint8_t kind; uint64_t key; unsigned shift; unsigned rotate; };
        for (size_t i = 0; i < n; ++i) {
            std::array<ChaosStep, 3> steps{};
            for (auto& step : steps) {
                step.kind = static_cast<uint8_t>(m_prng.generate_range_u64(0, 5));
                step.key  = m_prng.generate_u64() & mask;
                step.shift = bits <= 1 ? 1U
                    : static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
                step.rotate = bits <= 1 ? 0U
                    : static_cast<unsigned>(m_prng.generate_range_u64(0, bits - 1));
            }
            uint64_t value = data.get_element(i) & mask;
            if (inverse) apply_mixer_chain<MixerTuple>(value, bits, true);
            auto apply_step = [&](const ChaosStep& step, bool undo) {
                switch (step.kind) {
                case 0: value ^= step.key; break;   // sparse/random XOR injection
                case 1: value = (undo ? value - step.key : value + step.key) & mask; break;
                case 2: value = undo ? rotr_within(value, step.rotate, bits)
                                     : rotl_within(value, step.rotate, bits); break;
                case 3: {
                    uint64_t odd = (step.key | 1ULL) & mask;
                    if (bits == 1) odd = 1;
                    if (undo) odd = mod_inverse_odd(odd) & mask;
                    value = (value * odd) & mask;
                    break;
                }
                case 4: value = undo ? undo_xorshift_left_width(value, step.shift, bits)
                                     : (value ^ ((value << step.shift) & mask)) & mask; break;
                case 5: {
                    if (bits <= 1) { value ^= step.key; break; }
                    const size_t low_bits  = bits / 2;
                    const size_t high_bits = bits - low_bits;
                    const uint64_t low_mask = element_mask(low_bits);
                    uint64_t low  = value & low_mask;
                    uint64_t high = value >> low_bits;
                    low = (uint64_t{0} - low) & low_mask;   // partial modular negation
                    high ^= (step.key >> low_bits) & element_mask(high_bits);
                    value = ((high << low_bits) | low) & mask;
                    break;
                }
                }
            };
            if (!inverse) {
                for (const auto& step : steps) apply_step(step, false);
                apply_mixer_chain<MixerTuple>(value, bits, false);
            } else {
                for (size_t k = steps.size(); k-- > 0;) apply_step(steps[k], true);
            }
            data.set_element(i, value & mask);
        }
    }

    template<typename MixerTuple>
    void apply_buffer_mixer(container_t& data, bool inverse) {
        const size_t n = data.element_count();
        const size_t block = 256;
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t off = 0; off + block < n; off += block * 2) {
            for (size_t i = off; i < std::min(off + block, n); ++i) {
                const size_t j = off + block + (i - off);
                if (j >= n) continue;
                const uint64_t k = m_prng.generate_u64();
                uint64_t a = data.get_element(i) & mask;
                const uint64_t b = data.get_element(j) & mask;
                if (inverse) apply_mixer_chain<MixerTuple>(a, bits, true);
                const uint64_t feedback =
                    rotl_within(b, static_cast<unsigned>((i - off) % bits), bits);
                a = inverse ? ((a - k) ^ feedback) & mask
                            : ((a ^ feedback) + k) & mask;
                if (!inverse) apply_mixer_chain<MixerTuple>(a, bits, false);
                data.set_element(i, a);
            }
        }
    }

    // Feistel pair plus a PRNG-selected mixer schedule.
    template<typename MixerTuple>
    void apply_dual_block_weave(container_t& data, bool inverse) {
        const size_t n = data.element_count();
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        const size_t block = 128;
        for (size_t off = 0; off + block * 2 <= n; off += block * 2) {
            for (size_t i = 0; i < block; ++i) {
                const uint64_t k = m_prng.generate_u64();
                uint64_t a = data.get_element(off + i) & mask;
                uint64_t b = data.get_element(off + block + i) & mask;
                if (!inverse) {
                    uint64_t a2 = a ^ ((b + k) & mask);
                    uint64_t b2 = b ^ ((a2 + k) & mask);
                    apply_mixer_chain<MixerTuple>(a2, bits, false);
                    apply_mixer_chain<MixerTuple>(b2, bits, false);
                    data.set_element(off + i, a2);
                    data.set_element(off + block + i, b2);
                } else {
                    apply_mixer_chain<MixerTuple>(a, bits, true);
                    apply_mixer_chain<MixerTuple>(b, bits, true);
                    const uint64_t b0 = b ^ ((a + k) & mask);
                    const uint64_t a0 = a ^ ((b0 + k) & mask);
                    data.set_element(off + i, a0);
                    data.set_element(off + block + i, b0);
                }
            }
        }
    }

    template<typename MixerTuple>
    void apply_instruction_cascade(container_t& data, bool inverse) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits == 0 || bits > 64)
            throw std::invalid_argument("InstructionCascade requires scalar widths");
        const uint64_t mask = element_mask(bits);
        struct Step { uint8_t op; uint64_t key; unsigned shift; unsigned rotate; };
        for (size_t i = 0; i < data.element_count(); ++i) {
            std::array<Step, 3> program{};
            for (auto& step : program) {
                step.op  = static_cast<uint8_t>(m_prng.generate_range_u64(0, 11));
                step.key = m_prng.generate_u64() & mask;
                step.shift = bits <= 1 ? 1U
                    : static_cast<unsigned>(m_prng.generate_range_u64(1, bits - 1));
                step.rotate = bits <= 1 ? 0U
                    : static_cast<unsigned>(m_prng.generate_range_u64(0, bits - 1));
            }
            uint64_t value = data.get_element(i) & mask;
            if (inverse) apply_mixer_chain<MixerTuple>(value, bits, true);
            auto execute = [&](const Step& step, bool undo) {
                switch (step.op) {
                case 0: value ^= step.key; break;
                case 1: value = (undo ? value - step.key : value + step.key) & mask; break;
                case 2: value = undo ? rotr_within(value, step.rotate, bits)
                                     : rotl_within(value, step.rotate, bits); break;
                case 3: value = (uint64_t{0} - value) & mask; break;
                case 4: {   // negate low field, inject noise into high field
                    if (bits == 1) { value ^= step.key; break; }
                    const size_t lo_bits = bits / 2, hi_bits = bits - lo_bits;
                    const uint64_t lo_mask = element_mask(lo_bits);
                    uint64_t lo = (uint64_t{0} - (value & lo_mask)) & lo_mask;
                    uint64_t hi = (value >> lo_bits) ^
                                  ((step.key >> lo_bits) & element_mask(hi_bits));
                    value = ((hi << lo_bits) | lo) & mask;
                    break;
                }
                case 5: value = undo ? undo_xorshift_left_width(value, step.shift, bits)
                                     : (value ^ ((value << step.shift) & mask)) & mask; break;
                case 6: value = undo ? undo_xorshift_right_width(value, step.shift, bits)
                                     : (value ^ (value >> step.shift)) & mask; break;
                case 7: {
                    uint64_t odd = (step.key | 1ULL) & mask;
                    if (bits == 1) odd = 1;
                    if (undo) odd = mod_inverse_odd(odd) & mask;
                    value = (value * odd) & mask;
                    break;
                }
                case 8: {   // three-op compound: negate low, rotate high, XOR mask
                    if (bits == 1) { value ^= step.key; break; }
                    if (undo) value ^= step.key;
                    const size_t lo_bits = bits / 2, hi_bits = bits - lo_bits;
                    const uint64_t lo_mask = element_mask(lo_bits);
                    uint64_t lo = (uint64_t{0} - (value & lo_mask)) & lo_mask;
                    uint64_t hi = value >> lo_bits;
                    hi = undo ? rotr_within(hi, step.rotate, hi_bits)
                              : rotl_within(hi, step.rotate, hi_bits);
                    value = ((hi << lo_bits) | lo) & mask;
                    if (!undo) value ^= step.key;
                    break;
                }
                case 9: {   // partial negate + high-field noise + whole-word rotation
                    if (bits == 1) { value ^= step.key; break; }
                    if (undo) value = rotr_within(value, step.rotate, bits);
                    const size_t lo_bits = bits / 2, hi_bits = bits - lo_bits;
                    const uint64_t lo_mask = element_mask(lo_bits);
                    uint64_t lo = (uint64_t{0} - (value & lo_mask)) & lo_mask;
                    uint64_t hi = (value >> lo_bits) ^
                                  ((step.key >> lo_bits) & element_mask(hi_bits));
                    value = ((hi << lo_bits) | lo) & mask;
                    if (!undo) value = rotl_within(value, step.rotate, bits);
                    break;
                }
                case 10: {  // reverse low field + high-field xorshift + whole-word XOR
                    if (bits == 1) { value ^= step.key; break; }
                    const size_t lo_bits = bits / 2, hi_bits = bits - lo_bits;
                    const uint64_t lo_mask = element_mask(lo_bits);
                    if (undo) value ^= step.key;
                    uint64_t lo = value & lo_mask;
                    uint64_t hi = value >> lo_bits;
                    if (hi_bits > 1) {
                        unsigned sh = step.shift % static_cast<unsigned>(hi_bits);
                        if (sh == 0) sh = 1;
                        hi = undo ? undo_xorshift_right_width(hi, sh, hi_bits)
                                  : (hi ^ (hi >> sh)) & element_mask(hi_bits);
                    }
                    lo = reverse_bits_width(lo, lo_bits);
                    value = ((hi << lo_bits) | lo) & mask;
                    if (!undo) value ^= step.key;
                    break;
                }
                case 11: {  // full-word rotate + xorshift + XOR
                    if (!undo) {
                        value = rotl_within(value, step.rotate, bits);
                        value = (value ^ ((value << step.shift) & mask)) & mask;
                        value ^= step.key;
                    } else {
                        value ^= step.key;
                        value = undo_xorshift_left_width(value, step.shift, bits);
                        value = rotr_within(value, step.rotate, bits);
                    }
                    break;
                }
                }
            };
            if (!inverse) {
                for (const auto& step : program) execute(step, false);
                apply_mixer_chain<MixerTuple>(value, bits, false);
            } else {
                for (size_t k = program.size(); k-- > 0;) execute(program[k], true);
            }
            data.set_element(i, value & mask);
        }
    }

    template<typename MixerTuple>
    void apply_state_machine_mix(container_t& data, bool inverse) {
        const size_t n = data.element_count();
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        uint64_t state = m_prng.generate_u64();
        for (size_t i = 0; i < n; ++i) {
            state = state * 6364136223846793005ULL + 1;
            uint64_t value = data.get_element(i) & mask;
            if (inverse) apply_mixer_chain<MixerTuple>(value, bits, true);
            switch (state & 3) {
            case 0: value ^= state & mask; break;
            case 1: value = (inverse ? value - ((state << (i % 17)) & mask)
                                     : value + ((state << (i % 17)) & mask)) & mask; break;
            case 2: value = inverse
                ? undo_xorshift_right_width(value, static_cast<unsigned>((i % 11) + 1), bits)
                : (value ^ (value >> ((i % 11) + 1))) & mask; break;
            default: value = inverse ? rotr_within(value, 9, bits)
                                     : rotl_within(value, 9, bits); break;
            }
            if (!inverse) apply_mixer_chain<MixerTuple>(value, bits, false);
            data.set_element(i, value & mask);
        }
    }

    template<typename MixerTuple>
    void apply_loop_fusion(container_t& data, bool inverse) {
        const size_t n = data.element_count();
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        for (size_t i = 0; i + 1 < n; i += 2) {
            const uint64_t k = m_prng.generate_u64();
            uint64_t a = data.get_element(i) & mask;
            uint64_t b = data.get_element(i + 1) & mask;
            if (!inverse) {
                uint64_t a2 = a ^ ((b + k) & mask);
                uint64_t b2 = b ^ ((a2 + k) & mask);
                apply_mixer_chain<MixerTuple>(a2, bits, false);
                apply_mixer_chain<MixerTuple>(b2, bits, false);
                data.set_element(i, a2);
                data.set_element(i + 1, b2);
            } else {
                apply_mixer_chain<MixerTuple>(a, bits, true);
                apply_mixer_chain<MixerTuple>(b, bits, true);
                uint64_t b0 = b ^ ((a + k) & mask);
                uint64_t a0 = a ^ ((b0 + k) & mask);
                data.set_element(i, a0);
                data.set_element(i + 1, b0);
            }
        }
    }

    template<typename MixerTuple>
    void apply_block_resonance(container_t& data, bool inverse) {
        const size_t n = data.element_count();
        const size_t bits = bit_mode_to_size(data.global_mode());
        const uint64_t mask = element_mask(bits);
        const size_t block = 64;
        for (size_t off = 0; off < n; off += block) {
            const uint64_t resonance = m_prng.generate_u64() & mask;
            const size_t end = std::min(off + block, n);
            for (size_t i = off; i < end; ++i) {
                uint64_t value = data.get_element(i) & mask;
                if (inverse) apply_mixer_chain<MixerTuple>(value, bits, true);
                const unsigned rotation = static_cast<unsigned>((i - off) % bits);
                value ^= rotl_within(resonance, rotation, bits);
                if (!inverse) apply_mixer_chain<MixerTuple>(value, bits, false);
                data.set_element(i, value & mask);
            }
        }
    }

    // ========================================================================
    // Parallel Operations (deterministic, block-partitioned)
    // ========================================================================
    void apply_parallel_scatter(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        const size_t block = 512;
        for (size_t b = 0; b < n; b += block) {
            size_t len = std::min(block, n - b);
            if (len < 2) continue;
            auto perm = m_prng.generate_permutation(len);
            std::vector<uint64_t> vals(len);
            for (size_t i = 0; i < len; ++i) vals[perm[i]] = data.get_element(b + i);
            for (size_t i = 0; i < len; ++i) data.set_element(b + i, vals[i]);
        }
    }

    void unapply_parallel_scatter(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        const size_t block = 512;
        for (size_t b = 0; b < n; b += block) {
            size_t len = std::min(block, n - b);
            if (len < 2) continue;
            auto perm = m_prng.generate_permutation(len);
            std::vector<uint64_t> vals(len);
            for (size_t i = 0; i < len; ++i) vals[i] = data.get_element(b + perm[i]);
            for (size_t i = 0; i < len; ++i) data.set_element(b + i, vals[i]);
        }
    }

    void apply_parallel_shuffle(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        perm_apply(data, fisher_yates(n));
    }

    void unapply_parallel_shuffle(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        perm_unapply(data, fisher_yates(n));
    }

    void apply_parallel_diffuse(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        const size_t bits = bit_mode_to_size(data.global_mode());
        // Fixed logical lane count: the block layout is part of the cipher format,
        // so it must NOT depend on this machine's core count (parallel_threads
        // defaults to hardware_concurrency()).
        constexpr size_t threads = kParallelDiffuseLanes;
        size_t block = (n + threads - 1) / threads;
        for (size_t b = 0; b < n; b += block) {
            size_t end = std::min(b + block, n);
            for (size_t i = end; i-- > b + 1;) {
                unsigned k = static_cast<unsigned>((i % 17) + 1);
                data.set_element(i, data.get_element(i) ^
                    rotl_within(data.get_element(i - 1), k, bits));
            }
        }
    }

    void unapply_parallel_diffuse(container_t& data) {
        size_t n = data.element_count();
        if (n < 2) return;
        const size_t bits = bit_mode_to_size(data.global_mode());
        // Fixed logical lane count: the block layout is part of the cipher format,
        // so it must NOT depend on this machine's core count (parallel_threads
        // defaults to hardware_concurrency()).
        constexpr size_t threads = kParallelDiffuseLanes;
        size_t block = (n + threads - 1) / threads;
        for (size_t b = 0; b < n; b += block) {
            size_t end = std::min(b + block, n);
            for (size_t i = b + 1; i < end; ++i) {
                unsigned k = static_cast<unsigned>((i % 17) + 1);
                data.set_element(i, data.get_element(i) ^
                    rotl_within(data.get_element(i - 1), k, bits));
            }
        }
    }

    // ========================================================================
    // Noise Operations (bit flips driven purely by the keystream -> self-inverse)
    // ========================================================================
    void flip_bit(container_t& data, size_t elem, size_t bit) {
        data.set_element(elem, data.get_element(elem) ^ (1ULL << bit));
    }

    void apply_noise_white(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        size_t total_bits = n * bits_per_elem;
        size_t noise_bits =
            static_cast<size_t>(static_cast<double>(total_bits) * m_settings.noise_level);
        for (size_t i = 0; i < noise_bits; ++i) {
            size_t elem = m_prng.generate_range_u64(0, n - 1);
            size_t bit  = m_prng.generate_range_u64(0, bits_per_elem - 1);
            flip_bit(data, elem, bit);
        }
    }

    void apply_noise_pink(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        std::vector<double> state(6, 0.0);
        for (size_t i = 0; i < n * bits_per_elem; ++i) {
            double white = m_prng.generate_double() * 2.0 - 1.0;
            state[0] = 0.99886 * state[0] + white * 0.0555179;
            state[1] = 0.99332 * state[1] + white * 0.0750759;
            state[2] = 0.96900 * state[2] + white * 0.1538520;
            state[3] = 0.86650 * state[3] + white * 0.3104856;
            state[4] = 0.55000 * state[4] + white * 0.5329522;
            state[5] = -0.7616 * state[5] - white * 0.0168980;
            double pink = (state[0] + state[1] + state[2] + state[3] + state[4] +
                           state[5] + white * 0.5362) * 0.11;
            if (pink > 0.0) {
                size_t elem = i / bits_per_elem;
                if (elem < n) flip_bit(data, elem, i % bits_per_elem);
            }
        }
    }

    void apply_noise_brown(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        double brown = 0.0;
        for (size_t i = 0; i < n * bits_per_elem; ++i) {
            double white = m_prng.generate_double() * 2.0 - 1.0;
            brown = (brown + white) * 0.5;
            if (brown > 0.0) {
                size_t elem = i / bits_per_elem;
                if (elem < n) flip_bit(data, elem, i % bits_per_elem);
            }
        }
    }

    void apply_noise_gaussian(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        size_t noise_bits = static_cast<size_t>(
            static_cast<double>(n * bits_per_elem) * m_settings.noise_level);
        for (size_t i = 0; i < noise_bits; ++i) {
            double g = m_prng.generate_gaussian(0.0, 1.0);
            if (std::abs(g) > 1.0) {
                size_t elem = m_prng.generate_range_u64(0, n - 1);
                size_t bit  = m_prng.generate_range_u64(0, bits_per_elem - 1);
                flip_bit(data, elem, bit);
            }
        }
    }

    void apply_noise_impulse(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        for (size_t i = 0; i < n * bits_per_elem; ++i) {
            if (m_prng.generate_double() < 0.01) {
                size_t elem = i / bits_per_elem;
                if (elem < n) flip_bit(data, elem, i % bits_per_elem);
            }
        }
    }

    void apply_noise_quantum(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        for (size_t i = 0; i < n * bits_per_elem; ++i) {
            if (m_prng.generate_double() < 0.25) {
                size_t elem = i / bits_per_elem;
                if (elem < n) flip_bit(data, elem, i % bits_per_elem);
            }
        }
    }

    // Level comes from the keystream, not from data entropy, so it reproduces.
    void apply_noise_adaptive(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        double level = m_settings.noise_level * (0.5 + 0.5 * m_prng.generate_double());
        size_t noise_bits =
            static_cast<size_t>(static_cast<double>(n * bits_per_elem) * level);
        for (size_t i = 0; i < noise_bits; ++i) {
            size_t elem = m_prng.generate_range_u64(0, n - 1);
            size_t bit  = m_prng.generate_range_u64(0, bits_per_elem - 1);
            flip_bit(data, elem, bit);
        }
    }

    void apply_noise_structured(container_t& data) {
        static const double weights[] = {0.3, 0.2, 0.15, 0.1, 0.08, 0.06, 0.05, 0.04, 0.02};
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        size_t total_bits = n * bits_per_elem;
        for (size_t f = 0; f < 9; ++f) {
            if (m_prng.generate_double() < weights[f]) {
                size_t period = size_t(1) << f;
                for (size_t pos = f; pos < total_bits; pos += period) {
                    if (m_prng.generate_double() < 0.3) {
                        size_t elem = pos / bits_per_elem;
                        if (elem < n) flip_bit(data, elem, pos % bits_per_elem);
                    }
                }
            }
        }
    }

    void apply_noise_chaotic(container_t& data) {
        size_t n = data.element_count();
        if (n == 0) return;
        size_t bits_per_elem = bit_mode_to_size(data.global_mode());
        double x = m_prng.generate_double();
        for (size_t i = 0; i < n * bits_per_elem; ++i) {
            x = 3.9 * x * (1.0 - x);
            if (x > 0.5) {
                size_t elem = i / bits_per_elem;
                if (elem < n) flip_bit(data, elem, i % bits_per_elem);
            }
        }
    }

    // ========================================================================
    // Shape Transform Application
    // ========================================================================
    void apply_transform(ShapeTransform* transform, container_t& data, bool inverse) {
        ShapeContext ctx(m_prng, m_settings.shape_distribution,
                         data.element_count(), data.global_mode());
        if (inverse) transform->inverse_transform(data, ctx);
        else         transform->transform(data, ctx);
    }

    void seal_pqc_container(container_t& data) {
        if (!m_pqc_public_key)
            throw std::runtime_error("TransformPQC requires an ML-KEM-1024 public key");
        const auto mode = data.global_mode();
        const size_t bits = bit_mode_to_size(mode);
        const size_t elements = data.element_count();
        constexpr size_t frame_header_size = 4 + 1 + 1 + 8 + 8;
        if (bits == 0 || bits > 64 ||
            elements > (std::numeric_limits<size_t>::max() - 7) / bits ||
            elements > std::numeric_limits<uint64_t>::max())
            throw std::length_error("Container cannot be represented in a PQC envelope");

        const auto elements_data = data.to_elements();
        if (elements_data.size() != elements)
            throw std::runtime_error("Container changed while preparing a PQC envelope");
        const size_t payload_size = bits_to_bytes(elements * bits);
        if (payload_size > std::numeric_limits<size_t>::max() - frame_header_size ||
            payload_size > std::numeric_limits<uint64_t>::max())
            throw std::length_error("Container cannot be represented in a PQC envelope");

        std::vector<std::uint8_t> payload(payload_size, 0);
        for (size_t i = 0; i < elements; ++i) {
            for (size_t bit = 0; bit < bits; ++bit) {
                if ((elements_data[i] >> (bits - 1 - bit)) & 1U) {
                    const size_t bit_pos = i * bits + bit;
                    payload[bit_pos / 8] |=
                        static_cast<std::uint8_t>(1U << (7 - bit_pos % 8));
                }
            }
        }
        pqc::Bytes framed{'G','C','P','D',1,static_cast<std::uint8_t>(mode)};
        pqc::put_u64(framed, static_cast<std::uint64_t>(elements));
        pqc::put_u64(framed, static_cast<std::uint64_t>(payload_size));
        pqc::append(framed, payload);
        const auto envelope = pqc::seal(m_pqc_public_key.get(), framed);
        container_t wrapped(m_settings.container_chunk_size, BitMode::BYTE);
        wrapped.append_bytes(envelope.data(), envelope.size());
        data = std::move(wrapped);
    }

    void open_pqc_container(container_t& data) {
        if (!m_pqc_private_key)
            throw std::runtime_error("TransformPQC requires an ML-KEM-1024 private key");
        const auto envelope = data.to_bytes();
        const auto framed = pqc::open(m_pqc_private_key.get(), envelope);
        constexpr size_t frame_size = 4 + 1 + 1 + 8 + 8;
        if (framed.size() < frame_size ||
            std::memcmp(framed.data(), "GCPD", 4) != 0 || framed[4] != 1)
            throw std::runtime_error("Invalid PQC container frame");

        size_t pos = 5;
        const auto mode = static_cast<BitMode>(framed[pos++]);
        const bool valid_mode = bit_mode_to_size(mode) >= 1 &&
                                bit_mode_to_size(mode) <= MAX_SCALAR_BITS;
        const size_t bits = bit_mode_to_size(mode);
        const auto element_count = pqc::get_u64(framed, pos);
        const auto payload_size  = pqc::get_u64(framed, pos);
        if (!valid_mode || element_count > std::numeric_limits<size_t>::max() ||
            element_count > (std::numeric_limits<size_t>::max() - 7) / bits)
            throw std::runtime_error("Invalid PQC container mode or element count");

        const size_t elements = static_cast<size_t>(element_count);
        const size_t expected_payload_size = bits_to_bytes(elements * bits);
        if (payload_size != expected_payload_size || pos > framed.size() ||
            payload_size != framed.size() - pos)
            throw std::runtime_error("Invalid PQC container payload length");

        std::vector<std::uint64_t> restored_elements(elements, 0);
        for (size_t i = 0; i < elements; ++i) {
            for (size_t bit = 0; bit < bits; ++bit) {
                const size_t bit_pos = i * bits + bit;
                if ((framed[pos + bit_pos / 8] >> (7 - bit_pos % 8)) & 1U)
                    restored_elements[i] |= std::uint64_t{1} << (bits - 1 - bit);
            }
        }
        container_t restored(m_settings.container_chunk_size, mode);
        if (!restored_elements.empty())
            restored.append_elements(restored_elements.data(), restored_elements.size());
        data = std::move(restored);
    }

    void seal_chacha_container(container_t& data) {
        if (!m_has_chacha20_poly1305_key)
            throw std::runtime_error("TransformChaCha20Poly1305 requires a 32-byte key");
        const auto mode = data.global_mode();
        const size_t bits = bit_mode_to_size(mode);
        const size_t elements = data.element_count();
        constexpr size_t frame_header_size = 4 + 1 + 1 + 8 + 8 + 8;
        if (bits == 0 || bits > MAX_SCALAR_BITS ||
            m_chacha_original_element_count == 0 ||
            m_chacha_original_element_count > elements ||
            elements > (std::numeric_limits<size_t>::max() - 7) / bits ||
            elements > std::numeric_limits<uint64_t>::max())
            throw std::length_error(
                "Container cannot be represented in a ChaCha20-Poly1305 frame");

        const auto values = data.to_elements();
        if (values.size() != elements)
            throw std::runtime_error(
                "Container changed while preparing ChaCha20-Poly1305 frame");
        const size_t payload_size = bits_to_bytes(elements * bits);
        if (payload_size > std::numeric_limits<size_t>::max() - frame_header_size ||
            payload_size > std::numeric_limits<uint64_t>::max())
            throw std::length_error("Container payload too large for ChaCha20-Poly1305");

        std::vector<uint8_t> payload(payload_size, 0);
        for (size_t i = 0; i < elements; ++i) {
            for (size_t bit = 0; bit < bits; ++bit) {
                if ((values[i] >> (bits - 1 - bit)) & 1U) {
                    const size_t bit_pos = i * bits + bit;
                    payload[bit_pos / 8] |= static_cast<uint8_t>(1U << (7 - bit_pos % 8));
                }
            }
        }
        pqc::Bytes framed{'G','C','D','2',1,static_cast<uint8_t>(mode)};
        pqc::put_u64(framed, static_cast<uint64_t>(m_chacha_original_element_count));
        pqc::put_u64(framed, static_cast<uint64_t>(elements));
        pqc::put_u64(framed, static_cast<uint64_t>(payload_size));
        pqc::append(framed, payload);
        const auto envelope = pqc::chacha20poly1305_seal(
            m_chacha20_poly1305_key, framed, m_chacha20_poly1305_aad);
        container_t wrapped(m_settings.container_chunk_size, BitMode::BYTE);
        wrapped.append_bytes(envelope.data(), envelope.size());
        data = std::move(wrapped);
    }

    void open_chacha_container(container_t& data) {
        if (!m_has_chacha20_poly1305_key)
            throw std::runtime_error(
                "TransformChaCha20Poly1305 requires the matching 32-byte key");
        const auto envelope = data.to_bytes();
        const auto framed = pqc::chacha20poly1305_open(
            m_chacha20_poly1305_key, envelope, m_chacha20_poly1305_aad);
        constexpr size_t frame_size = 4 + 1 + 1 + 8 + 8 + 8;
        if (framed.size() < frame_size ||
            std::memcmp(framed.data(), "GCD2", 4) != 0 || framed[4] != 1)
            throw std::runtime_error("Invalid ChaCha20-Poly1305 container frame");

        size_t pos = 5;
        const auto mode = static_cast<BitMode>(framed[pos++]);
        const size_t bits = bit_mode_to_size(mode);
        const uint64_t original64 = pqc::get_u64(framed, pos);
        const uint64_t count64    = pqc::get_u64(framed, pos);
        const uint64_t payload64  = pqc::get_u64(framed, pos);
        if (bits < 1 || bits > MAX_SCALAR_BITS || original64 == 0 || original64 > count64 ||
            count64 > std::numeric_limits<size_t>::max() ||
            count64 > (std::numeric_limits<size_t>::max() - 7) / bits)
            throw std::runtime_error("Invalid ChaCha20-Poly1305 container dimensions");

        const size_t count = static_cast<size_t>(count64);
        m_chacha_original_element_count = static_cast<size_t>(original64);
        const size_t expected = bits_to_bytes(count * bits);
        if (payload64 != expected || pos > framed.size() || expected != framed.size() - pos)
            throw std::runtime_error("Invalid ChaCha20-Poly1305 payload length");

        std::vector<uint64_t> restored(count, 0);
        for (size_t i = 0; i < count; ++i) {
            for (size_t bit = 0; bit < bits; ++bit) {
                const size_t bit_pos = i * bits + bit;
                if ((framed[pos + bit_pos / 8] >> (7 - bit_pos % 8)) & 1U)
                    restored[i] |= uint64_t{1} << (bits - 1 - bit);
            }
        }
        container_t output(m_settings.container_chunk_size, mode);
        if (!restored.empty()) output.append_elements(restored.data(), restored.size());
        data = std::move(output);
    }

    // ========================================================================
    // StealthGrowth: headerless noise expansion with keyed scatter placement
    // ========================================================================
    static constexpr size_t stealth_key_size   = 32;
    static constexpr size_t stealth_check_size = sizeof(uint64_t);

    static uint64_t stealth_hash64(const std::vector<uint8_t>& bytes,
                                   const std::vector<uint8_t>& key) {
        // A keyed corruption check, not a cryptographic MAC. The cipher's
        // encryption layer remains responsible for cryptographic security.
        uint64_t hash = 14695981039346656037ULL;
        for (uint8_t byte : key)   { hash ^= byte; hash *= 1099511628211ULL; }
        for (uint8_t byte : bytes) { hash ^= byte; hash *= 1099511628211ULL; }
        return hash;
    }

    static void stealth_append_u32(std::vector<uint8_t>& out, uint32_t value) {
        for (size_t i = 0; i < 4; ++i)
            out.push_back(static_cast<uint8_t>(value >> (i * 8)));
    }

    static void stealth_append_u64(std::vector<uint8_t>& out, uint64_t value) {
        for (size_t i = 0; i < 8; ++i)
            out.push_back(static_cast<uint8_t>(value >> (i * 8)));
    }

    static uint64_t stealth_read_u64(const std::vector<uint8_t>& in, size_t offset) {
        if (offset > in.size() || in.size() - offset < sizeof(uint64_t))
            throw std::runtime_error("StealthGrowth: truncated check value");
        uint64_t value = 0;
        for (size_t i = 0; i < 8; ++i)
            value |= static_cast<uint64_t>(in[offset + i]) << (i * 8);
        return value;
    }

    // Computes P + ceil(P * percentage / 100) without overflowing size_t.
    static bool stealth_total_size(size_t payload_size, size_t percentage,
                                   size_t& total_size) {
        if (percentage == 0) return false;
        constexpr size_t max_size = std::numeric_limits<size_t>::max();
        const size_t quotient  = payload_size / 100;
        const size_t remainder = payload_size % 100;
        if (quotient > max_size / percentage) return false;
        const size_t whole_growth = quotient * percentage;
        if (remainder > (max_size - 99) / percentage) return false;
        const size_t fractional_growth = (remainder * percentage + 99) / 100;
        if (whole_growth > max_size - fractional_growth) return false;
        const size_t growth = whole_growth + fractional_growth;
        if (payload_size > max_size - growth) return false;
        total_size = payload_size + growth;
        return true;
    }

    // The output size is P + ceil(P * GrowthPercentage / 100), so P is uniquely
    // recoverable from the output length. No length field or marker is stored.
    template<size_t GrowthPercentage>
    static size_t stealth_recover_payload_size(size_t output_size) {
        size_t low = 1;
        size_t high = output_size;
        while (low <= high) {
            const size_t middle = low + (high - low) / 2;
            size_t candidate_total = 0;
            const bool valid = stealth_total_size(
                middle, GrowthPercentage, candidate_total);
            if (!valid || candidate_total > output_size) {
                if (middle == 0) break;
                high = middle - 1;
            } else if (candidate_total < output_size) {
                low = middle + 1;
            } else {
                return middle;
            }
        }
        throw std::runtime_error(
            "StealthGrowth: output length is inconsistent with growth percentage");
    }

    template<size_t GrowthPercentage>
    void apply_stealth_growth(container_t& data) {
        if constexpr (GrowthPercentage == 0) {
            return;
        } else {
            const auto segments = data.snapshot_segments();
            // The serialized stream deliberately has no signature or fixed header.
            // Its size is inferred from the expanded container size. Layout fields
            // are only visible after keyed unscattering.
            std::vector<uint8_t> payload;
            payload.push_back(static_cast<uint8_t>(data.global_mode()));
            if (segments.size() > std::numeric_limits<uint32_t>::max())
                throw std::length_error("StealthGrowth: too many container nodes");
            stealth_append_u32(payload, static_cast<uint32_t>(segments.size()));
            for (const auto& segment : segments) {
                if (segment.tag.size() > std::numeric_limits<uint32_t>::max())
                    throw std::length_error("StealthGrowth: node tag is too large");
                payload.push_back(static_cast<uint8_t>(segment.mode));
                stealth_append_u64(payload, static_cast<uint64_t>(segment.element_count));
                stealth_append_u64(payload, static_cast<uint64_t>(segment.bytes.size()));
                stealth_append_u32(payload, static_cast<uint32_t>(segment.tag.size()));
                payload.insert(payload.end(), segment.tag.begin(), segment.tag.end());
                payload.insert(payload.end(), segment.bytes.begin(), segment.bytes.end());
            }
            if (payload.size() > std::numeric_limits<size_t>::max() - stealth_check_size)
                throw std::length_error("StealthGrowth: payload is too large");
            const size_t payload_size = payload.size() + stealth_check_size;
            size_t output_size = 0;
            if (!stealth_total_size(payload_size, GrowthPercentage, output_size))
                throw std::length_error("StealthGrowth: expanded size overflows");
            const size_t slots = output_size;
            if (payload_size >= slots)
                throw std::logic_error("StealthGrowth: insufficient scatter capacity");

            // Forward and inverse consume PRNG values in exactly this order:
            // key, noise bytes, scatter start, scatter stride.
            std::vector<uint8_t> key(stealth_key_size);
            for (auto& byte : key) byte = m_prng.generate_u8();
            const uint64_t check = stealth_hash64(payload, key);
            stealth_append_u64(payload, check);

            std::vector<uint8_t> output(output_size);
            for (auto& byte : output) byte = m_prng.generate_u8();
            const size_t start = static_cast<size_t>(
                m_prng.generate_range_u64(0, slots - 1));
            size_t stride = static_cast<size_t>(
                m_prng.generate_range_u64(1, slots - 1));
            while (std::gcd(stride, slots) != 1) {
                ++stride;
                if (stride >= slots) stride = 1;
            }
            // Blend every destination slot. The source payload is repeated
            // cyclically, while the coprime stride visits every output position
            // exactly once. The inverse uses the same slot index and mapping.
            size_t position = start;
            for (size_t i = 0; i < slots; ++i) {
                const size_t source_index = i % payload.size();
                const unsigned shift = static_cast<unsigned>((i % 7) + 1);
                const uint8_t keyed = static_cast<uint8_t>(
                    payload[source_index] ^ key[source_index % key.size()]);
                const uint8_t encoded = static_cast<uint8_t>(
                    std::rotl(keyed, static_cast<int>(shift)));
                output[position] ^= encoded;
                position = (position >= slots - stride)
                    ? position - (slots - stride)
                    : position + stride;
            }
            container_t grown(m_settings.container_chunk_size, BitMode::BYTE);
            grown.append_bytes(output.data(), output.size());
            data = std::move(grown);
        }
    }

    template<size_t GrowthPercentage>
    void unapply_stealth_growth(container_t& data) {
        if constexpr (GrowthPercentage == 0) {
            return;
        } else {
            if (data.global_mode() != BitMode::BYTE)
                throw std::runtime_error(
                    "StealthGrowth inverse expected its byte-mode container");
            const size_t output_size = data.total_bytes();
            const size_t payload_size =
                stealth_recover_payload_size<GrowthPercentage>(output_size);
            if (payload_size <= stealth_check_size || payload_size >= output_size)
                throw std::runtime_error("StealthGrowth: invalid inferred payload size");
            const size_t slots = output_size;

            // Match forward PRNG consumption exactly.
            std::vector<uint8_t> key(stealth_key_size);
            for (auto& byte : key) byte = m_prng.generate_u8();
            std::vector<uint8_t> noise(output_size);
            for (auto& byte : noise) byte = m_prng.generate_u8();
            const size_t start = static_cast<size_t>(
                m_prng.generate_range_u64(0, slots - 1));
            size_t stride = static_cast<size_t>(
                m_prng.generate_range_u64(1, slots - 1));
            while (std::gcd(stride, slots) != 1) {
                ++stride;
                if (stride >= slots) stride = 1;
            }

            std::vector<uint8_t> payload(payload_size, 0);
            std::vector<uint8_t> recovered(payload_size, 0);
            size_t position = start;
            for (size_t i = 0; i < slots; ++i) {
                const size_t source_index = i % payload_size;
                const uint8_t blended = data.get_byte(position);
                const uint8_t encoded = static_cast<uint8_t>(
                    blended ^ noise[position]);
                const unsigned shift = static_cast<unsigned>((i % 7) + 1);
                const uint8_t candidate = static_cast<uint8_t>(
                    std::rotr(encoded, static_cast<int>(shift)) ^
                    key[source_index % key.size()]);

                if (!recovered[source_index]) {
                    payload[source_index] = candidate;
                    recovered[source_index] = 1;
                } else if (payload[source_index] != candidate) {
                    throw std::runtime_error(
                        "StealthGrowth: inconsistent repeated payload blend");
                }

                position = (position >= slots - stride)
                    ? position - (slots - stride)
                    : position + stride;
            }
            const uint64_t expected_check =
                stealth_read_u64(payload, payload.size() - stealth_check_size);
            payload.resize(payload.size() - stealth_check_size);
            if (stealth_hash64(payload, key) != expected_check)
                throw std::runtime_error("StealthGrowth: keyed integrity check failed");

            size_t cursor = 0;
            const auto require = [&payload, &cursor](size_t count) {
                if (cursor > payload.size() || count > payload.size() - cursor)
                    throw std::runtime_error("StealthGrowth: malformed serialized payload");
            };
            const auto take_u8 = [&]() -> uint8_t {
                require(1);
                return payload[cursor++];
            };
            const auto take_u32 = [&]() -> uint32_t {
                require(4);
                uint32_t value = 0;
                for (size_t i = 0; i < 4; ++i)
                    value |= static_cast<uint32_t>(payload[cursor++]) << (i * 8);
                return value;
            };
            const auto take_u64 = [&]() -> uint64_t {
                require(8);
                uint64_t value = 0;
                for (size_t i = 0; i < 8; ++i)
                    value |= static_cast<uint64_t>(payload[cursor++]) << (i * 8);
                return value;
            };
            const auto take_string = [&](size_t count) -> std::string {
                require(count);
                std::string value(
                    reinterpret_cast<const char*>(payload.data() + cursor), count);
                cursor += count;
                return value;
            };
            const auto take_bytes = [&](size_t count) -> std::vector<uint8_t> {
                require(count);
                std::vector<uint8_t> value(
                    payload.begin() + static_cast<std::ptrdiff_t>(cursor),
                    payload.begin() + static_cast<std::ptrdiff_t>(cursor + count));
                cursor += count;
                return value;
            };

            const BitMode original_mode = static_cast<BitMode>(take_u8());
            if (!is_valid_bit_width(bit_mode_to_size(original_mode)))
                throw std::runtime_error("StealthGrowth: invalid original bit mode");
            const uint32_t segment_count = take_u32();
            if (segment_count > payload.size() / 21)
                throw std::runtime_error("StealthGrowth: invalid segment count");

            std::vector<container_t::segment_snapshot> segments;
            segments.reserve(segment_count);
            for (uint32_t i = 0; i < segment_count; ++i) {
                container_t::segment_snapshot segment;
                segment.mode = static_cast<BitMode>(take_u8());
                const uint64_t elements   = take_u64();
                const uint64_t byte_count = take_u64();
                const uint32_t tag_size   = take_u32();
                if (!is_valid_bit_width(bit_mode_to_size(segment.mode)) ||
                    elements > std::numeric_limits<size_t>::max() ||
                    byte_count > std::numeric_limits<size_t>::max())
                    throw std::runtime_error("StealthGrowth: invalid segment metadata");
                segment.element_count = static_cast<size_t>(elements);
                segment.tag   = take_string(tag_size);
                segment.bytes = take_bytes(static_cast<size_t>(byte_count));
                segments.push_back(std::move(segment));
            }
            if (cursor != payload.size())
                throw std::runtime_error("StealthGrowth: trailing payload data");
            data.restore_segments(segments, original_mode);
        }
    }

    // ========================================================================
    // Dispatch: forward operations and their inverses
    // ========================================================================
    // Tagged operations carry a GrainStore. Diffuse, Mix and the arithmetic
    // family embed the grain per element inside their own set_element calls, so
    // they are excluded from the separate positional stage here. Untagged types
    // (mode ops, plain noise/geometric tags, mixer packs, Pool, nested ciphers,
    // ShapeTransform subclasses) get no grain stage.
    template<typename T>
    void apply_operation(container_t& d) {
        if constexpr (grain_operation_traits<T>::is) {
            using G = typename grain_operation_traits<T>::grain_store;

            // Terminal AEAD must authenticate the GrainStore-transformed
            // plaintext. Applying GrainStore after sealing corrupts the
            // envelope before decrypt_container() can authenticate/open it.
            if constexpr (is_pqc_terminal<T>::value || is_chacha_terminal<T>::value) {
                apply_grain_stage<G>(d);
                apply_operation_impl<T>(d);
            } else {
                apply_operation_impl<T>(d);
                if constexpr (!(grain_operation_traits<T>::kind == GrainOperationKind::Diffuse ||
                                grain_operation_traits<T>::kind == GrainOperationKind::Mix ||
                                (grain_operation_traits<T>::kind >= GrainOperationKind::ArithmeticNegate &&
                                 grain_operation_traits<T>::kind <= GrainOperationKind::ArithmeticDiv)))
                    apply_grain_stage<G>(d);
            }

            } else {
            apply_operation_impl<T>(d);
        }
    }

    template<typename T>
    void apply_reverse_operation(container_t& d) {
        if constexpr (grain_operation_traits<T>::is) {
            if constexpr (!(grain_operation_traits<T>::kind == GrainOperationKind::Diffuse ||
                            grain_operation_traits<T>::kind == GrainOperationKind::Mix ||
                            (grain_operation_traits<T>::kind >= GrainOperationKind::ArithmeticNegate &&
                             grain_operation_traits<T>::kind <= GrainOperationKind::ArithmeticDiv)))
                inverse_grain_stage<typename grain_operation_traits<T>::grain_store>(d);
            apply_reverse_operation_impl<T>(d);
        } else {
            apply_reverse_operation_impl<T>(d);
        }
    }

    template<typename T>
    void apply_operation_impl(container_t& data) {
        if constexpr (stealth_growth_traits<T>::is) apply_stealth_growth<stealth_growth_traits<T>::pct>(data);
        else if constexpr (GC_IS_OPERATION(T, Scatter)) apply_scatter(data);
        else if constexpr (GC_IS_OPERATION(T, Shuffle)) apply_shuffle(data);
        else if constexpr (GC_IS_OPERATION(T, Diffuse)) apply_diffuse<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, Mix)) apply_mix<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, MixRotateXor)) apply_mix_rotate_xor(data, true);
        else if constexpr (GC_IS_OPERATION(T, HashChainMixer)) apply_hash_chain_mixer(data, true);
        else if constexpr (GC_IS_OPERATION(T, Permute)) apply_permute(data);
        else if constexpr (GC_IS_OPERATION(T, Rotate)) apply_rotate(data);
        else if constexpr (GC_IS_OPERATION(T, Flip)) apply_flip(data);
        else if constexpr (GC_IS_OPERATION(T, Swap)) apply_swap(data);
        else if constexpr (is_bitwise_not<T>::value) { apply_bitwise_not<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_rotl<T>::value) { apply_bitwise_rotl<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_rotr<T>::value) { apply_bitwise_rotr<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_reverse<T>::value) { apply_bitwise_reverse<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_swap_nibbles<T>::value) { apply_bitwise_swap_nibbles<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_gray<T>::value) { apply_bitwise_gray_code<typename T::grain_store>(data); }
        else if constexpr (is_multi_gray_code<T>::value) { apply_multi_gray_code<typename T::style_list, T::use_prng, typename T::grain_store>(data); }
        else if constexpr (is_bitwise_xor<T>::value) { apply_bitwise_xor<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_and<T>::value) { apply_bitwise_and<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_or<T>::value) { apply_bitwise_or<typename T::grain_store>(data); }
        else if constexpr (GC_IS_OPERATION(T, BufferBitwiseTransform)) apply_buffer_bitwise_transform(data, false);
        else if constexpr (GC_IS_OPERATION(T, BufferBitwiseTransform128)) apply_buffer_bitwise_transform128(data, false);
        else if constexpr (GC_IS_OPERATION(T, RadixDictionaryTransform)) apply_radix_dictionary_transform(data, false);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticNegate)) apply_arithmetic_negate<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticAdd)) apply_arithmetic_add<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticSub)) apply_arithmetic_sub<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticMul)) apply_arithmetic_mul<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticDiv)) apply_arithmetic_div<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ByteSwap)) apply_byte_swap(data);
        else if constexpr (GC_IS_OPERATION(T, ByteReverse)) apply_byte_reverse(data);
        else if constexpr (GC_IS_OPERATION(T, ByteRotate)) apply_byte_rotate(data);
        else if constexpr (GC_IS_OPERATION(T, WordSwap)) apply_word_swap(data);
        else if constexpr (GC_IS_OPERATION(T, WordMix)) apply_word_mix(data);
        else if constexpr (GC_IS_OPERATION(T, TransformXorShift)) apply_transform_xorshift(data);
        else if constexpr (GC_IS_OPERATION(T, TransformChaCha)) apply_transform_chacha(data);
        else if constexpr (GC_IS_OPERATION(T, TransformSbox)) apply_transform_sbox(data);
        else if constexpr (GC_IS_OPERATION(T, TransformChaCha20Poly1305)) seal_chacha_container(data);
        else if constexpr (GC_IS_OPERATION(T, TransformPQC)) seal_pqc_container(data);
        else if constexpr (std::is_same_v<T, PushMode>) apply_push_mode(data);
        else if constexpr (std::is_same_v<T, PopMode>) apply_pop_mode(data);
        else if constexpr (std::is_same_v<T, SwitchMode>) apply_switch_mode(data);
        else if constexpr (std::is_same_v<T, ModeCycle>) apply_mode_cycle(data);
        else if constexpr (std::is_same_v<T, ModeFeedback>) apply_mode_feedback(data);
        else if constexpr (GC_IS_OPERATION(T, ChunkPermute)) apply_chunk_permute(data);
        else if constexpr (GC_IS_OPERATION(T, ChunkCascade)) apply_chunk_cascade(data);
        else if constexpr (GC_IS_OPERATION(T, Cascade)) apply_cascade(data);
        else if constexpr (GC_IS_OPERATION(T, Spiral)) apply_spiral(data);
        else if constexpr (GC_IS_OPERATION(T, Interleave)) apply_interleave(data);
        else if constexpr (GC_IS_OPERATION(T, Entangle)) apply_entangle(data);
        else if constexpr (GC_IS_OPERATION(T, FractalPermute)) apply_fractal_permute(data);
        else if constexpr (mixer_transform_traits<T>::kind == 1) apply_buffer_mixer<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (mixer_transform_traits<T>::kind == 2) apply_dual_block_weave<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (mixer_transform_traits<T>::kind == 3) apply_state_machine_mix<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (mixer_transform_traits<T>::kind == 4) apply_loop_fusion<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (mixer_transform_traits<T>::kind == 5) apply_block_resonance<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (mixer_transform_traits<T>::kind == 6) apply_avalanche<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (mixer_transform_traits<T>::kind == 7) apply_chaos_inject<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (mixer_transform_traits<T>::kind == 8) apply_instruction_cascade<typename mixer_transform_traits<T>::tuple>(data, false);
        else if constexpr (std::is_same_v<T, ParallelScatter>) apply_parallel_scatter(data);
        else if constexpr (std::is_same_v<T, ParallelShuffle>) apply_parallel_shuffle(data);
        else if constexpr (std::is_same_v<T, ParallelDiffuse>) apply_parallel_diffuse(data);
        else if constexpr (std::is_same_v<T, NoiseWhite>) apply_noise_white(data);
        else if constexpr (std::is_same_v<T, NoisePink>) apply_noise_pink(data);
        else if constexpr (std::is_same_v<T, NoiseBrown>) apply_noise_brown(data);
        else if constexpr (std::is_same_v<T, NoiseGaussian>) apply_noise_gaussian(data);
        else if constexpr (std::is_same_v<T, NoiseImpulse>) apply_noise_impulse(data);
        else if constexpr (std::is_same_v<T, NoiseQuantum>) apply_noise_quantum(data);
        else if constexpr (std::is_same_v<T, NoiseAdaptive>) apply_noise_adaptive(data);
        else if constexpr (std::is_same_v<T, NoiseStructured>) apply_noise_structured(data);
        else if constexpr (std::is_same_v<T, NoiseChaotic>) apply_noise_chaotic(data);
        else if constexpr (std::is_same_v<T, SpiralTransform>) apply_spiral_transform(data);
        else if constexpr (std::is_same_v<T, VoronoiTransform>) apply_voronoi_transform(data);
        else if constexpr (std::is_same_v<T, FractalTransform>) apply_fractal_transform(data);
        else if constexpr (std::is_same_v<T, MobiusTransform>) apply_mobius_transform(data);
        else if constexpr (std::is_same_v<T, HyperbolicTransform>) apply_hyperbolic_transform(data);
        else if constexpr (std::is_same_v<T, NestedSubdivide>) apply_nested_subdivide(data);
        else if constexpr (std::is_same_v<T, StripBandWeave>) apply_strip_band_weave(data);
        // NEW: Pool and nested ciphers. These must precede the ShapeTransform
        // branch. Without them a nested cipher matched nothing in this chain and
        // fell through silently, so the pipeline skipped it in BOTH directions
        // and round-trip tests still passed.
        else if constexpr (is_pool<T>::value) {
            const uint64_t salt = m_prng.generate_u64();
            if constexpr (std::is_same_v<typename T::policy,
                                         default_pool_execution_policy>) {
                const size_t k = static_cast<size_t>(
                    m_prng.generate_range_u64(0, T::count - 1));
                dispatch_pool<T>(data, k, /*inverse=*/false, salt);
            } else {
                dispatch_pool_policy<T>(data, /*inverse=*/false, salt);
            }
        }
        else if constexpr (is_genetic_cipher<T>::value) {
            const uint64_t salt = m_prng.generate_u64();
            run_nested_cipher<T>(data, /*inverse=*/false, salt);
        }
        else if constexpr (std::is_base_of_v<ShapeTransform, T>) {
            T transform(m_settings.shape_distribution);
            apply_transform(&transform, data, false);
        }
        else {
            static_assert(dependent_false_v<T>,
                "Unregistered GeneticCipher operation: add forward dispatch and its inverse");
        }
    }

    template<typename T>
    void apply_reverse_operation_impl(container_t& data) {
        if constexpr (stealth_growth_traits<T>::is) unapply_stealth_growth<stealth_growth_traits<T>::pct>(data);
        else if constexpr (GC_IS_OPERATION(T, Scatter)) unapply_scatter(data);
        else if constexpr (GC_IS_OPERATION(T, Shuffle)) unapply_shuffle(data);
        else if constexpr (GC_IS_OPERATION(T, Diffuse)) unapply_diffuse<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, Mix)) unapply_mix<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, MixRotateXor)) apply_mix_rotate_xor(data, false);
        else if constexpr (GC_IS_OPERATION(T, HashChainMixer)) apply_hash_chain_mixer(data, false);
        else if constexpr (GC_IS_OPERATION(T, Permute)) unapply_permute(data);
        else if constexpr (GC_IS_OPERATION(T, Rotate)) unapply_rotate(data);
        else if constexpr (GC_IS_OPERATION(T, Flip)) apply_flip(data);
        else if constexpr (GC_IS_OPERATION(T, Swap)) apply_swap(data);
        else if constexpr (is_bitwise_not<T>::value) { unapply_bitwise_not<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_rotl<T>::value) { unapply_bitwise_rotl<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_rotr<T>::value) { unapply_bitwise_rotr<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_reverse<T>::value) { unapply_bitwise_reverse<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_swap_nibbles<T>::value) { unapply_bitwise_swap_nibbles<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_gray<T>::value) { unapply_bitwise_gray_code<typename T::grain_store>(data); }
        else if constexpr (is_multi_gray_code<T>::value) { unapply_multi_gray_code<typename T::style_list, T::use_prng, typename T::grain_store>(data); }
        else if constexpr (is_bitwise_xor<T>::value) { unapply_bitwise_xor<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_and<T>::value) { unapply_bitwise_and<typename T::grain_store>(data); }
        else if constexpr (is_bitwise_or<T>::value) { unapply_bitwise_or<typename T::grain_store>(data); }
        else if constexpr (GC_IS_OPERATION(T, BufferBitwiseTransform)) apply_buffer_bitwise_transform(data, true);
        else if constexpr (GC_IS_OPERATION(T, BufferBitwiseTransform128)) apply_buffer_bitwise_transform128(data, true);
        else if constexpr (GC_IS_OPERATION(T, RadixDictionaryTransform)) apply_radix_dictionary_transform(data, true);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticNegate)) unapply_arithmetic_negate<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticAdd)) unapply_arithmetic_add<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticSub)) unapply_arithmetic_sub<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticMul)) unapply_arithmetic_mul<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ArithmeticDiv)) unapply_arithmetic_div<typename grain_operation_traits<T>::grain_store>(data);
        else if constexpr (GC_IS_OPERATION(T, ByteSwap)) apply_byte_swap(data);
        else if constexpr (GC_IS_OPERATION(T, ByteReverse)) apply_byte_reverse(data);
        else if constexpr (GC_IS_OPERATION(T, ByteRotate)) unapply_byte_rotate(data);
        else if constexpr (GC_IS_OPERATION(T, WordSwap)) apply_word_swap(data);
        else if constexpr (GC_IS_OPERATION(T, WordMix)) unapply_word_mix(data);
        else if constexpr (GC_IS_OPERATION(T, TransformXorShift)) unapply_transform_xorshift(data);
        else if constexpr (GC_IS_OPERATION(T, TransformChaCha)) unapply_transform_chacha(data);
        else if constexpr (GC_IS_OPERATION(T, TransformSbox)) unapply_transform_sbox(data);
        // Terminal envelopes are opened by decrypt_container BEFORE the inverse
        // pipeline runs, so there is nothing left to undo at this position.
        else if constexpr (GC_IS_OPERATION(T, TransformChaCha20Poly1305)) { }
        else if constexpr (GC_IS_OPERATION(T, TransformPQC)) { }
        else if constexpr (std::is_same_v<T, PushMode>) unapply_push_mode(data);
        else if constexpr (std::is_same_v<T, PopMode>) unapply_pop_mode(data);
        else if constexpr (std::is_same_v<T, SwitchMode>) apply_switch_mode(data);
        else if constexpr (std::is_same_v<T, ModeCycle>) unapply_mode_cycle(data);
        else if constexpr (std::is_same_v<T, ModeFeedback>) apply_mode_feedback(data);
        else if constexpr (GC_IS_OPERATION(T, ChunkPermute)) unapply_chunk_permute(data);
        else if constexpr (GC_IS_OPERATION(T, ChunkCascade)) unapply_chunk_cascade(data);
        else if constexpr (GC_IS_OPERATION(T, Cascade)) unapply_cascade(data);
        else if constexpr (GC_IS_OPERATION(T, Spiral)) unapply_spiral(data);
        else if constexpr (GC_IS_OPERATION(T, Interleave)) unapply_interleave(data);
        else if constexpr (GC_IS_OPERATION(T, Entangle)) unapply_entangle(data);
        else if constexpr (GC_IS_OPERATION(T, FractalPermute)) unapply_fractal_permute(data);
        else if constexpr (mixer_transform_traits<T>::kind == 1) apply_buffer_mixer<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (mixer_transform_traits<T>::kind == 2) apply_dual_block_weave<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (mixer_transform_traits<T>::kind == 3) apply_state_machine_mix<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (mixer_transform_traits<T>::kind == 4) apply_loop_fusion<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (mixer_transform_traits<T>::kind == 5) apply_block_resonance<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (mixer_transform_traits<T>::kind == 6) apply_avalanche<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (mixer_transform_traits<T>::kind == 7) apply_chaos_inject<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (mixer_transform_traits<T>::kind == 8) apply_instruction_cascade<typename mixer_transform_traits<T>::tuple>(data, true);
        else if constexpr (std::is_same_v<T, ParallelScatter>) unapply_parallel_scatter(data);
        else if constexpr (std::is_same_v<T, ParallelShuffle>) unapply_parallel_shuffle(data);
        else if constexpr (std::is_same_v<T, ParallelDiffuse>) unapply_parallel_diffuse(data);
        else if constexpr (std::is_same_v<T, NoiseWhite>) apply_noise_white(data);
        else if constexpr (std::is_same_v<T, NoisePink>) apply_noise_pink(data);
        else if constexpr (std::is_same_v<T, NoiseBrown>) apply_noise_brown(data);
        else if constexpr (std::is_same_v<T, NoiseGaussian>) apply_noise_gaussian(data);
        else if constexpr (std::is_same_v<T, NoiseImpulse>) apply_noise_impulse(data);
        else if constexpr (std::is_same_v<T, NoiseQuantum>) apply_noise_quantum(data);
        else if constexpr (std::is_same_v<T, NoiseAdaptive>) apply_noise_adaptive(data);
        else if constexpr (std::is_same_v<T, NoiseStructured>) apply_noise_structured(data);
        else if constexpr (std::is_same_v<T, NoiseChaotic>) apply_noise_chaotic(data);
        else if constexpr (std::is_same_v<T, SpiralTransform>) unapply_spiral_transform(data);
        else if constexpr (std::is_same_v<T, VoronoiTransform>) unapply_voronoi_transform(data);
        else if constexpr (std::is_same_v<T, FractalTransform>) unapply_fractal_transform(data);
        else if constexpr (std::is_same_v<T, MobiusTransform>) unapply_mobius_transform(data);
        else if constexpr (std::is_same_v<T, HyperbolicTransform>) unapply_hyperbolic_transform(data);
        else if constexpr (std::is_same_v<T, NestedSubdivide>) unapply_nested_subdivide(data);
        else if constexpr (std::is_same_v<T, StripBandWeave>) unapply_strip_band_weave(data);
        // NEW: same two branches, inverse direction. Draw order (salt then index)
        // is identical to the forward pass, so the same Pool member is selected
        // without any recorded schedule.
        else if constexpr (is_pool<T>::value) {
            const uint64_t salt = m_prng.generate_u64();
            if constexpr (std::is_same_v<typename T::policy,
                                         default_pool_execution_policy>) {
                const size_t k = static_cast<size_t>(
                    m_prng.generate_range_u64(0, T::count - 1));
                dispatch_pool<T>(data, k, /*inverse=*/true, salt);
            } else {
                dispatch_pool_policy<T>(data, /*inverse=*/true, salt);
            }
        }
        else if constexpr (is_genetic_cipher<T>::value) {
            const uint64_t salt = m_prng.generate_u64();
            run_nested_cipher<T>(data, /*inverse=*/true, salt);
        }
        else if constexpr (std::is_base_of_v<ShapeTransform, T>) {
            T transform(m_settings.shape_distribution);
            apply_transform(&transform, data, true);
        }
        else {
            static_assert(dependent_false_v<T>,
                "Unregistered GeneticCipher operation: add inverse dispatch");
        }
    }

    // ========================================================================
    // Per-operation keystream control
    // ========================================================================
    // op_token() is declared in h10 as a const member folding in m_pipeline_salt.
    // It is deliberately NOT redeclared here.

    static constexpr uint64_t mode_mask_before = 0xA0761D6478BD642FULL;
    static constexpr uint64_t mode_mask_after  = 0xE7037ED1A0B428DBULL;

    template<typename T>
    static constexpr bool is_mode_operation =
        std::is_same_v<T, PushMode> || std::is_same_v<T, PopMode> ||
        std::is_same_v<T, SwitchMode> || std::is_same_v<T, ModeCycle> ||
        std::is_same_v<T, ModeFeedback>;

    // Replays only the mode-stack side effects, so decryption knows the stack
    // shape at every stage without running the data transforms.
    template<typename T, size_t Index>
    void simulate_mode_operation() {
        m_prng.reseed(op_token(Index));
        if constexpr (std::is_same_v<T, PushMode>) {
            m_mode_stack.push_back(random_mode(m_prng.generate_range_u64(0, ModeList::count - 1)));
        } else if constexpr (std::is_same_v<T, PopMode>) {
            (void)m_prng.generate_u64();
            if (m_mode_stack.size() > 1) m_mode_stack.pop_back();
        } else if constexpr (std::is_same_v<T, SwitchMode>) {
            if (m_mode_stack.size() >= 2) {
                const size_t i = m_prng.generate_range_u64(0, m_mode_stack.size() - 1);
                std::swap(m_mode_stack.back(), m_mode_stack[i]);
            }
            (void)m_prng.generate_u64();
        } else if constexpr (std::is_same_v<T, ModeCycle>) {
            if (!m_mode_stack.empty()) {
                const size_t shift = m_prng.generate_range_u64(0, m_mode_stack.size() - 1);
                std::rotate(m_mode_stack.begin(), m_mode_stack.begin() + shift, m_mode_stack.end());
            }
        } else if constexpr (std::is_same_v<T, ModeFeedback>) {
            const BitMode mode = random_mode(m_prng.generate_u64());
            if (!m_mode_stack.empty()) m_mode_stack.back() = mode;
        }
        m_mode_history[Index + 1] = m_mode_stack;
    }

    template<size_t... Is>
    void prepare_mode_history(std::index_sequence<Is...>) {
        (simulate_mode_operation<std::tuple_element_t<Is, stage_groups>, Is>(), ...);
    }

    template<typename T, size_t Index>
    void run_forward(container_t& data) {
        if constexpr (stealth_growth_traits<T>::is &&
                      stealth_growth_traits<T>::pct != 0) {
            // Structural: replaces the container, so it must never execute inside
            // a bulk window or a mode-XOR wrapper.
            m_prng.reseed(op_token(Index));
            apply_operation<T>(data);
        } else if constexpr (structural_transform_traits<T>::is) {
            // Plugin structural category (compression and similar). Same rule.
            m_prng.reseed(op_token(Index));
            apply_operation<T>(data);
        } else if constexpr (is_genetic_cipher<T>::value || is_pool<T>::value) {
            // The child opens its own bulk windows. snapshot_segments,
            // restore_segments, reinterpret_width, get_byte and set_byte all
            // throw while a window is open, so the parent must not hold one.
            m_prng.reseed(op_token(Index));
            apply_operation<T>(data);
        } else if constexpr (GC_IS_OPERATION(T, TransformPQC) ||
                             GC_IS_OPERATION(T, TransformChaCha20Poly1305)) {
            m_prng.reseed(op_token(Index));
            apply_operation<T>(data);
        } else {
            // FIX: a throw between begin_bulk() and end_bulk() used to leave the
            // window open forever, deadlocking every later operation. The guard
            // always closes it. Note this prevents deadlock, not partial
            // mutation: on exception the container holds a partially transformed
            // stage and the caller should discard it.
            container_t::bulk_guard guard(data);
            if constexpr (is_mode_operation<T>) {
                m_prng.reseed(op_token(Index));
                apply_operation<T>(data);
            } else if (m_mode_stack.size() > 1) {
                const BitMode mode = current_mode();
                m_prng.reseed(op_token(Index) ^ mode_mask_before);
                apply_mode_xor(data, mode);
                m_prng.reseed(op_token(Index));
                apply_operation<T>(data);
                m_prng.reseed(op_token(Index) ^ mode_mask_after);
                apply_mode_xor(data, mode);
            } else {
                m_prng.reseed(op_token(Index));
                apply_operation<T>(data);
            }
        }
        m_mode_history[Index + 1] = m_mode_stack;
    }

    template<typename T, size_t Index>
    void run_inverse(container_t& data) {
        m_mode_stack = m_mode_history[Index + 1];
        if constexpr (stealth_growth_traits<T>::is &&
                      stealth_growth_traits<T>::pct != 0) {
            m_prng.reseed(op_token(Index));
            apply_reverse_operation<T>(data);
        } else if constexpr (structural_transform_traits<T>::is) {
            m_prng.reseed(op_token(Index));
            apply_reverse_operation<T>(data);
        } else if constexpr (is_genetic_cipher<T>::value || is_pool<T>::value) {
            m_prng.reseed(op_token(Index));
            apply_reverse_operation<T>(data);
        } else if constexpr (GC_IS_OPERATION(T, TransformPQC) ||
                             GC_IS_OPERATION(T, TransformChaCha20Poly1305)) {
            m_prng.reseed(op_token(Index));
            apply_reverse_operation<T>(data);
        } else {
            container_t::bulk_guard guard(data);
            if constexpr (is_mode_operation<T>) {
                m_prng.reseed(op_token(Index));
                apply_reverse_operation<T>(data);
            } else if (m_mode_stack.size() > 1) {
                const BitMode mode = current_mode();
                m_prng.reseed(op_token(Index) ^ mode_mask_after);
                apply_mode_xor(data, mode);
                m_prng.reseed(op_token(Index));
                apply_reverse_operation<T>(data);
                m_prng.reseed(op_token(Index) ^ mode_mask_before);
                apply_mode_xor(data, mode);
            } else {
                m_prng.reseed(op_token(Index));
                apply_reverse_operation<T>(data);
            }
        }
        m_mode_stack = m_mode_history[Index];
    }

    // Driven by stage_groups, not by the raw Operations pack: a grouped run of
    // nested ciphers is ONE stage. For a pack with no nested ciphers the
    // partition is the identity, so indices and keystreams are unchanged.
    template<size_t... Is>
    void encrypt_ops(container_t& target, std::index_sequence<Is...>) {
        (run_forward<std::tuple_element_t<Is, stage_groups>, Is>(target), ...);
    }

    template<size_t... Is>
    void decrypt_ops(container_t& target, std::index_sequence<Is...>) {
        // Inverses run last-to-first, and each reseed uses the token of the stage
        // it is undoing - not the position it occupies in this pass.
        ( run_inverse<std::tuple_element_t<stage_count - 1 - Is, stage_groups>,
                      stage_count - 1 - Is>(target), ... );
    }

public:
    // Handy for diagnostics and for sizing a progress bar.
    static constexpr size_t operation_count = sizeof...(Operations);
    using operation_list = std::tuple<Operations...>;

    GeneticCipherT()
        : m_data(m_settings.container_chunk_size, InitialMode),
          m_current_encrypted_offset(0) {
        m_settings.bit_mode = InitialMode;
        m_mode_stack.push_back(InitialMode);
    }

    explicit GeneticCipherT(const EncryptionSettings& settings)
        : m_settings(settings),
          m_data(settings.container_chunk_size, settings.bit_mode),
          m_current_encrypted_offset(0) {
        m_mode_stack.push_back(m_settings.bit_mode);
    }

    ~GeneticCipherT() {
        clear_chacha20_poly1305_key();
        clear_chacha20_poly1305_aad();
        if (m_output_stream.is_open()) m_output_stream.close();
    }

    // ========================================================================
    // Configuration Methods
    // ========================================================================
    void set_settings(const EncryptionSettings& settings) { m_settings = settings; }
    EncryptionSettings& settings() { return m_settings; }
    const EncryptionSettings& settings() const { return m_settings; }

    void set_password(const_byte_span password) {
        m_user_password.assign(password.begin(), password.end());
        on_key_material_changed();
    }
    void set_password(const std::string& password) {
        set_password({reinterpret_cast<const uint8_t*>(password.data()), password.size()});
    }

    void set_electronic_password(const_byte_span electronic_password) {
        m_electronic_password.assign(electronic_password.begin(), electronic_password.end());
        on_key_material_changed();
    }
    void set_electronic_password(const std::string& electronic_password) {
        set_electronic_password({reinterpret_cast<const uint8_t*>(electronic_password.data()),
                                 electronic_password.size()});
    }

    // API seed: secret, any length, combined with the electronic password (the
    // seed root) and the user password. Enables the dynamic-seed path, whose
    // width is settings().seed_bytes (power of two; 0 = sized from the PRNG).
    // Decryption must be given the same seed; it is not stored in the output.
    void set_seed(const_byte_span seed) {
        m_api_seed.assign(seed.begin(), seed.end());
        m_has_api_seed = true;
        m_seed_dirty = true;
    }
    void set_seed(const std::string& seed) {
        set_seed(const_byte_span(reinterpret_cast<const uint8_t*>(seed.data()), seed.size()));
    }
    // 64-bit convenience form: encodes little-endian. Carries only 64 bits of
    // entropy no matter how wide the derived material is.
    void set_seed(uint64_t seed) {
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>(seed >> (8 * i));
        set_seed(const_byte_span(b, 8));
    }
    void clear_seed() {
        if (!m_api_seed.empty()) genetic_seed::secure_zero(m_api_seed.data(), m_api_seed.size());
        m_api_seed.clear();
        m_has_api_seed = false;
        m_seed_dirty = true;
    }
    bool has_seed() const { return m_has_api_seed; }

    void set_chacha20_poly1305_key(const_byte_span key) {
        if (key.size() != m_chacha20_poly1305_key.size())
            throw std::invalid_argument("ChaCha20-Poly1305 requires an exact 32-byte key");
        OPENSSL_cleanse(m_chacha20_poly1305_key.data(), m_chacha20_poly1305_key.size());
        std::copy(key.begin(), key.end(), m_chacha20_poly1305_key.begin());
        m_has_chacha20_poly1305_key = true;
    }
    void set_chacha20_poly1305_key(const std::array<uint8_t, 32>& key) {
        set_chacha20_poly1305_key(const_byte_span(key.data(), key.size()));
    }
    void clear_chacha20_poly1305_key() noexcept {
        OPENSSL_cleanse(m_chacha20_poly1305_key.data(), m_chacha20_poly1305_key.size());
        m_has_chacha20_poly1305_key = false;
    }

    // Optional external metadata authenticated as AEAD associated data. The exact
    // same byte sequence must be configured on decryption.
    void set_chacha20_poly1305_aad(const_byte_span aad) {
        m_chacha20_poly1305_aad.assign(aad.begin(), aad.end());
    }
    void clear_chacha20_poly1305_aad() noexcept { m_chacha20_poly1305_aad.clear(); }

    void set_pqc_public_key(pqc::PKey public_key) {
        if (!public_key || EVP_PKEY_is_a(public_key.get(), "ML-KEM-1024") != 1)
            throw std::invalid_argument("Expected an ML-KEM-1024 public key");
        m_pqc_public_key = pqc::public_only_copy(public_key.get());
    }

    void set_pqc_private_key(pqc::PKey private_key) {
        if (!private_key || EVP_PKEY_is_a(private_key.get(), "ML-KEM-1024") != 1)
            throw std::invalid_argument("Expected an ML-KEM-1024 private key");
        pqc::PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, private_key.get(), nullptr));
        pqc::require(bool(ctx), "ML-KEM private-key validation context creation failed");
        const int result = EVP_PKEY_private_check(ctx.get());
        if (result == 0) {
            ERR_clear_error();
            throw std::invalid_argument("Expected an ML-KEM-1024 private key");
        }
        pqc::require(result == 1, "ML-KEM private-key validation failed");
        m_pqc_private_key = std::move(private_key);
    }

    void set_pqc_keypair(pqc::KeyPair keypair) {
        set_pqc_public_key(std::move(keypair.public_key));
        set_pqc_private_key(std::move(keypair.private_key));
    }

    // Custom transforms run AFTER the pipeline on encrypt and BEFORE the inverse
    // pipeline on decrypt. That ordering is wrong for compression, which must
    // precede encryption; use the structural_transform_traits category instead.
    void add_transform(std::unique_ptr<ShapeTransform> transform) {
        m_custom_transforms.push_back(std::move(transform));
    }
    void clear_transforms() { m_custom_transforms.clear(); }

    // ========================================================================
    // File Input Methods for Streaming
    // ========================================================================
    void add_input_file(const std::string& filename) {
        if (!fs::exists(filename))
            throw std::runtime_error("File does not exist: " + filename);
        if (m_settings.chunk_size == 0)
            throw std::invalid_argument("Input chunk size cannot be zero");

        PendingFileInfo info;
        info.filename        = fs::path(filename).filename().string();
        info.original_path   = filename;
        info.file_size       = fs::file_size(filename);
        info.bytes_processed = 0;
        info.total_chunks    = (info.file_size + m_settings.chunk_size - 1) / m_settings.chunk_size;
        info.file_hash       = 0;
        info.access_mode     = m_settings.file_access_mode;
        info.next_chunk_index = 0;

        std::ifstream file(filename, std::ios::binary);
        if (file.is_open()) {
            uint64_t hash = 0x9e3779b97f4a7c15ULL;
            char buffer[4096];
            // read() stops at the last full block, so a trailing partial block
            // must be folded in too or the hash misses the file tail.
            while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {
                std::streamsize got = file.gcount();
                for (std::streamsize i = 0; i < got; ++i) {
                    hash = (hash ^ static_cast<uint8_t>(buffer[i])) * 0x9e3779b97f4a7c15ULL;
                    hash = std::rotl(hash, 13);
                }
                if (got < static_cast<std::streamsize>(sizeof(buffer))) break;
            }
            info.file_hash = hash;
            file.close();
        }
        m_pending_files[filename] = info;
    }

    void add_input_files(const std::vector<std::string>& filenames) {
        for (const auto& filename : filenames) add_input_file(filename);
    }
    void remove_input_file(const std::string& filename) {
        auto it = m_pending_files.find(filename);
        if (it != m_pending_files.end()) m_pending_files.erase(it);
    }
    void clear_input_files() { m_pending_files.clear(); }

    // ========================================================================
    // Streaming Encryption / Decryption
    // ========================================================================
    // Both write and read the same directory-first archive layout as
    // save_encrypted() / load_encrypted().
    void encrypt_streaming(const std::string& output_filename,
                           std::function<void(float)> progress_callback = nullptr) {
        if (m_pending_files.empty() && m_data.element_count() == 0)
            throw std::runtime_error("No input files to encrypt");
        if (progress_callback) progress_callback(0.0f);
        save_encrypted(output_filename);
        if (progress_callback) progress_callback(1.0f);
    }

    void decrypt_streaming(const std::string& input_filename,
                           const std::string& output_directory,
                           std::function<void(float)> progress_callback = nullptr) {
        if (progress_callback) progress_callback(0.0f);
        load_encrypted(input_filename);
        extract_all_files(output_directory);
        if (progress_callback) progress_callback(1.0f);
    }

    // ========================================================================
    // Traditional In-Memory Encryption / Decryption
    // ========================================================================
    container_t encrypt() {
        encrypt_in_place();
        return m_data.clone();
    }

    // Wide elements (a multiple of 64 bits, i.e. 128) are processed as 64-bit
    // limbs: the container is re-viewed as WORD64 (high limb first, no copy), the
    // normal pipeline runs, and the original width is restored afterwards.
    template<typename Fn>
    void run_on_limbs(container_t& target, bool pad, Fn&& fn) {
        const BitMode wide = target.global_mode();
        if (bit_mode_to_size(wide) % MAX_SCALAR_BITS != 0)
            throw std::invalid_argument(
                "Elements wider than 64 bits must be a multiple of 64 bits (use 128)");
        if (pqc_transform_count != 0 || chacha_aead_count != 0)
            throw std::logic_error(
                "Authenticated-encryption terminal stages support scalar (<= 64-bit) modes only");
        if constexpr (has_stealth_growth) {
            throw std::logic_error(
                "StealthGrowth is not supported with wide (128-bit) element modes");
        }
        if (target.element_count() == 0)
            throw std::runtime_error(pad ? "No data to encrypt" : "No data to decrypt");
        (void)pad;
        target.reinterpret_width(BitMode::WORD64);
        struct Restore {
            container_t& t; BitMode mode;
            ~Restore() { try { t.reinterpret_width(mode); } catch (...) {} }
        } restore{target, wide};
        fn(target);
    }

    void encrypt_container(container_t& target) {
        refresh_seed_if_needed();
        if (bit_mode_to_size(target.global_mode()) > MAX_SCALAR_BITS) {
            run_on_limbs(target, true, [this](container_t& t) { encrypt_container(t); });
            return;
        }
        if (target.element_count() == 0)
            throw std::runtime_error("No data to encrypt");
        if constexpr (pqc_transform_count != 0 || chacha_aead_count != 0) {
            if (!m_custom_transforms.empty())
                throw std::logic_error(
                    "Terminal AEAD stages cannot be combined with custom shape transforms");
        }

        m_mode_stack.assign(1, target.global_mode());
        m_mode_history[0] = m_mode_stack;

        // Preserve the caller's logical length for the authenticated envelope.
        // Trimming is delayed until every inverse operation has completed.
        if constexpr (chacha_aead_count != 0)
            m_chacha_original_element_count = target.element_count();

        // Pad BEFORE the operations run. Padding afterwards would change the
        // element count between encryption and decryption, and every
        // length-aware operation would invert against the wrong geometry.
        pad_to_minimum_size(target);

        encrypt_ops(target, std::make_index_sequence<stage_count>{});

        for (size_t k = 0; k < m_custom_transforms.size(); ++k) {
            m_prng.reseed(op_token(0x10000 + k));
            apply_transform(m_custom_transforms[k].get(), target, false);
        }
    }

    void encrypt_in_place() { encrypt_container(m_data); }

    void pad_to_minimum_size(container_t& target) {
        size_t current_size = target.total_bytes();
        if (current_size >= m_settings.minimum_encrypted_size) return;
        size_t needed_bytes = m_settings.minimum_encrypted_size - current_size;
        size_t bits_per_element = bit_mode_to_size(target.global_mode());
        if (bits_per_element == 0 ||
            needed_bytes > (std::numeric_limits<size_t>::max() - (bits_per_element - 1)) / 8)
            throw std::length_error("Padding element count overflows size_t");
        if (bits_per_element == 0 || needed_bytes > std::numeric_limits<size_t>::max() / 8)
            throw std::length_error("Padding size overflow");
        const size_t needed_bits = needed_bytes * 8;
        size_t needed_elements = needed_bits / bits_per_element +
                                 (needed_bits % bits_per_element != 0 ? 1 : 0);
        if (needed_elements == 0) return;
        target.append_zero_elements(needed_elements);
    }

    container_t encrypt(const container_t& data) {
        m_data.copy_from(data);
        return encrypt();
    }

    container_t decrypt() {
        decrypt_in_place();
        return m_data.clone();
    }

    void decrypt_container(container_t& target) {
        refresh_seed_if_needed();
        if (bit_mode_to_size(target.global_mode()) > MAX_SCALAR_BITS) {
            run_on_limbs(target, false, [this](container_t& t) { decrypt_container(t); });
            return;
        }
        if (target.element_count() == 0)
            throw std::runtime_error("No data to decrypt");

        if constexpr (pqc_transform_count != 0 || chacha_aead_count != 0) {
            if (!m_custom_transforms.empty())
                throw std::logic_error(
                    "Terminal AEAD stages cannot be combined with custom shape transforms");
            if constexpr (pqc_transform_count != 0) open_pqc_container(target);
            else open_chacha_container(target);
        }

        m_mode_stack.assign(1, target.global_mode());
        m_mode_history[0] = m_mode_stack;
        prepare_mode_history(std::make_index_sequence<stage_count>{});

        for (size_t k = m_custom_transforms.size(); k-- > 0;) {
            m_prng.reseed(op_token(0x10000 + k));
            apply_transform(m_custom_transforms[k].get(), target, true);
        }

        decrypt_ops(target, std::make_index_sequence<stage_count>{});

        if constexpr (chacha_aead_count != 0) {
            if (m_chacha_original_element_count == 0 ||
                m_chacha_original_element_count > target.element_count())
                throw std::runtime_error("Invalid authenticated original element count");
            auto values = target.to_elements();
            values.resize(m_chacha_original_element_count);
            container_t trimmed(m_settings.container_chunk_size, target.global_mode());
            if (!values.empty()) trimmed.append_elements(values.data(), values.size());
            target = std::move(trimmed);
        }
    }

    void decrypt_in_place() { decrypt_container(m_data); }

    container_t decrypt(const container_t& data) {
        m_data.copy_from(data);
        return decrypt();
    }

    // ========================================================================
    // File I/O with Directory Support
    // ========================================================================
    // Concatenate the queued input files into m_data in a deterministic order and
    // record each file's byte range, so extraction can slice the payload apart.
    void build_payload_from_pending_files() {
        if (m_pending_files.empty()) return;
        std::vector<std::string> order;
        order.reserve(m_pending_files.size());
        for (const auto& [key, info] : m_pending_files) order.push_back(key);
        std::sort(order.begin(), order.end(),
                  [this](const std::string& a, const std::string& b) {
            const auto& ia = m_pending_files.at(a);
            const auto& ib = m_pending_files.at(b);
            if (m_settings.file_access_mode == FileAccessMode::PRIORITY_BASED &&
                ia.file_size != ib.file_size)
                return ia.file_size > ib.file_size;
            return ia.filename < ib.filename;
        });

        uint64_t offset = 0;
        for (const auto& key : order) {
            auto& info = m_pending_files.at(key);
            std::ifstream in(info.original_path, std::ios::binary);
            if (!in.is_open())
                throw std::runtime_error("Cannot open input file: " + info.original_path);
            std::vector<uint8_t> bytes(static_cast<size_t>(info.file_size));
            if (!bytes.empty()) {
                in.read(reinterpret_cast<char*>(bytes.data()),
                        static_cast<std::streamsize>(bytes.size()));
                bytes.resize(static_cast<size_t>(in.gcount()));
            }
            in.close();
            m_data.append_bytes(bytes.data(), bytes.size());
            m_directory.add_file(info.filename, bytes.size(), offset, bytes.size(),
                                 info.file_hash, m_settings.bit_mode, info.access_mode);
            offset += bytes.size();
        }
        m_pending_files.clear();
    }

    void save_encrypted(const std::string& filename) {
        build_payload_from_pending_files();
        if (m_data.element_count() == 0)
            throw std::runtime_error("No data to encrypt");
        encrypt_in_place();

        auto bytes    = m_data.to_bytes();
        auto dir_data = m_directory.serialize();
        std::ofstream file(filename, std::ios::binary);
        if (!file.is_open())
            throw std::runtime_error("Cannot create output file: " + filename);
        uint64_t dir_size = dir_data.size();
        file.write(reinterpret_cast<const char*>(&dir_size), sizeof(dir_size));
        file.write(reinterpret_cast<const char*>(dir_data.data()),
                   static_cast<std::streamsize>(dir_data.size()));
        file.write(reinterpret_cast<const char*>(bytes.data()),
                   static_cast<std::streamsize>(bytes.size()));
        if (!file) throw std::runtime_error("Failed writing encrypted archive");
        file.close();
        if (!file) throw std::runtime_error("Failed closing encrypted archive");
    }

    void load_encrypted(const std::string& filename) {
        std::ifstream file(filename, std::ios::binary);
        if (!file.is_open()) throw std::runtime_error("Cannot open file: " + filename);
        file.seekg(0, std::ios::end);
        std::streamoff file_size = file.tellg();
        file.seekg(0, std::ios::beg);
        if (file_size < static_cast<std::streamoff>(sizeof(uint64_t)))
            throw std::runtime_error("Not a genetic_cipher archive: " + filename);

        uint64_t dir_size;
        file.read(reinterpret_cast<char*>(&dir_size), sizeof(dir_size));
        // dir_size comes from the file: refuse anything that does not fit inside
        // it instead of trying to allocate it.
        if (dir_size > static_cast<uint64_t>(file_size) - sizeof(uint64_t))
            throw std::runtime_error("Not a genetic_cipher archive: " + filename);

        std::vector<uint8_t> dir_data(static_cast<size_t>(dir_size));
        file.read(reinterpret_cast<char*>(dir_data.data()),
                  static_cast<std::streamsize>(dir_size));
        if (!file) throw std::runtime_error("Not a genetic_cipher archive: " + filename);
        m_directory.deserialize(dir_data);

        size_t total_size = static_cast<size_t>(file_size);
        size_t data_size  = total_size - sizeof(dir_size) - dir_size;
        file.seekg(sizeof(dir_size) + dir_size, std::ios::beg);
        std::vector<uint8_t> buffer(data_size);
        file.read(reinterpret_cast<char*>(buffer.data()), data_size);
        file.close();

        m_data.clear();
        m_data.append_bytes(buffer.data(), buffer.size());
    }

    void extract_all_files(const std::string& output_dir) {
        fs::create_directories(output_dir);
        container_t plain;
        plain.copy_from(m_data);
        decrypt_container(plain);        // never mutates m_data, so repeats are safe

        for (const auto& filename : m_directory.list_files()) {
            auto entry = m_directory.get_file(filename);
            const fs::path rel(filename);
            if (filename.empty() || rel.is_absolute() || rel.has_parent_path() ||
                filename.find('\\') != std::string::npos)
                throw std::runtime_error("Unsafe archive filename");
            const uint64_t payload_size = plain.total_bytes();
            if (entry.encrypted_offset > payload_size ||
                entry.original_size > payload_size - entry.encrypted_offset)
                throw std::runtime_error("Archive file range exceeds payload");
            std::vector<uint8_t> file_data;
            file_data.reserve(static_cast<size_t>(entry.original_size));
            for (uint64_t i = 0; i < entry.original_size; ++i)
                file_data.push_back(plain.get_byte(
                    static_cast<size_t>(entry.encrypted_offset + i)));
            std::string out_path = (fs::path(output_dir) / filename).string();
            std::ofstream out_file(out_path, std::ios::binary);
            out_file.write(reinterpret_cast<const char*>(file_data.data()),
                           static_cast<std::streamsize>(file_data.size()));
            out_file.close();
        }
    }

    void extract_file(const std::string& filename, const std::string& output_path) {
        auto entry = m_directory.get_file(filename);
        if (output_path.empty()) {
            const fs::path rel(filename);
            if (filename.empty() || rel.is_absolute() || rel.has_parent_path() ||
                filename.find('\\') != std::string::npos)
                throw std::runtime_error("Unsafe archive filename");
        }
        container_t plain;
        plain.copy_from(m_data);
        decrypt_container(plain);
        std::vector<uint8_t> file_data;
        file_data.reserve(static_cast<size_t>(entry.original_size));
        for (uint64_t i = 0; i < entry.original_size; ++i)
            file_data.push_back(plain.get_byte(
                static_cast<size_t>(entry.encrypted_offset + i)));
        std::string out_path = output_path.empty() ? filename : output_path;
        std::ofstream out_file(out_path, std::ios::binary);
        out_file.write(reinterpret_cast<const char*>(file_data.data()),
                       static_cast<std::streamsize>(file_data.size()));
        out_file.close();
    }

    // ========================================================================
    // Utility Methods
    // ========================================================================
    container_t& data() { return m_data; }
    const container_t& data() const { return m_data; }
    DirectoryManager& directory() { return m_directory; }
    const DirectoryManager& directory() const { return m_directory; }

    void clear() {
        clear_chacha20_poly1305_key();
        clear_chacha20_poly1305_aad();
        m_chacha_original_element_count = 0;
        m_data.clear();
        m_custom_transforms.clear();
        m_mode_stack.clear();
        m_mode_stack.push_back(m_settings.bit_mode);
        m_directory.clear();
        m_pending_files.clear();
        m_current_encrypted_offset = 0;
        m_pipeline_salt = 0;
        m_nest_depth    = 0;
    }
};  // end GeneticCipherT

// Original spelling, default mode list:
//   GeneticCipher<BitMode::BYTE, Scatter<>, Diffuse<>, Mix<>>
template<BitMode InitialMode = BitMode::BYTE, typename... Operations>
using GeneticCipher = GeneticCipherT<DefaultBitModes, InitialMode, Operations...>;

// ============================================================================
// Standalone genetic pool
// ============================================================================
// Each member runs against the pool's shared container. Width re-views that
// container for the duration of the member call; reinterpret_width requires one
// width to divide the other, so BYTE<->NIBBLE is legal and BYTE<->13-bit throws.
template<typename Cipher, BitMode Width = BitMode::BYTE>
struct pool_member_t {
    using cipher = Cipher;
    static constexpr BitMode width = Width;
};

struct pool_width_view {
    container_t& c;
    BitMode orig;
    pool_width_view(container_t& cc, BitMode want) : c(cc), orig(cc.global_mode()) {
        if (orig != want) c.reinterpret_width(want);
    }
    ~pool_width_view() { if (c.global_mode() != orig) c.reinterpret_width(orig); }
    pool_width_view(const pool_width_view&) = delete;
    pool_width_view& operator=(const pool_width_view&) = delete;
};

template<typename... Members>
class genetic_pool_t {
    static_assert(sizeof...(Members) > 0, "genetic_pool_t needs members");
    static constexpr size_t N = sizeof...(Members);

    std::tuple<typename Members::cipher...> m_members;
    container_t        m_data;
    EncryptionSettings m_settings;
    std::mt19937_64    m_rng;
    uint64_t           m_seed;
    size_t m_min_run = 1, m_max_run = 4;
    size_t m_active = 0, m_remaining = 0;
    PoolSelection m_selection = PoolSelection::RandomOne;
    PoolRotation m_rotation = PoolRotation::Forward;
    PoolScheduleScope m_scope = PoolScheduleScope::PerMessage;
    std::vector<size_t> m_sequence;
    std::vector<uint32_t> m_weights;
    std::vector<size_t> m_cycle;
    size_t m_cycle_pos = 0;
    size_t m_round_robin = 0;

    // The selection schedule depends on the pool's own PRNG across rounds, so it
    // must be recorded and replayed in reverse. (The in-pipeline Pool<> tag needs
    // no record: its selection comes from the stage-reseeded cipher PRNG.)
    struct run_record { size_t member, rounds; };
    std::vector<run_record> m_history;

    template<size_t I>
    static void run_member(genetic_pool_t& self, size_t rounds, bool fwd) {
        using M = std::tuple_element_t<I, std::tuple<Members...>>;
        auto& m = std::get<I>(self.m_members);
        m.settings() = self.m_settings;
        pool_width_view view(self.m_data, M::width);
        for (size_t r = 0; r < rounds; ++r) {
            if (fwd) m.encrypt_container(self.m_data);
            else     m.decrypt_container(self.m_data);
        }
    }

    template<size_t... Is>
    void dispatch(std::index_sequence<Is...>, size_t idx, size_t rounds, bool fwd) {
        using Fn = void (*)(genetic_pool_t&, size_t, bool);
        static constexpr Fn table[] = { &run_member<Is>... };
        if (idx >= N) throw std::logic_error("genetic_pool_t: member index out of range");
        table[idx](*this, rounds, fwd);
    }

    void select_next() {
        switch (m_selection) {
        case PoolSelection::RandomOne:
            m_active = static_cast<size_t>(m_rng() % N);
            break;
        case PoolSelection::RoundRobin:
            m_active = m_round_robin++ % N;
            break;
        case PoolSelection::ShuffleCycle:
            if (m_cycle_pos >= m_cycle.size()) {
                m_cycle.resize(N);
                std::iota(m_cycle.begin(), m_cycle.end(), size_t(0));
                if (m_rotation == PoolRotation::Reverse) {
                    std::reverse(m_cycle.begin(), m_cycle.end());
                } else {
                    std::shuffle(m_cycle.begin(), m_cycle.end(), m_rng);
                    if (m_rotation == PoolRotation::PingPong && m_cycle.size() > 2) {
                        for (size_t i = m_cycle.size() - 1; i-- > 1;)
                            m_cycle.push_back(m_cycle[i]);
                    }
                }
                m_cycle_pos = 0;
            }
            m_active = m_cycle[m_cycle_pos++];
            break;
        case PoolSelection::WeightedRandom: {
            if (m_weights.size() != N)
                throw std::logic_error("genetic_pool_t: WeightedRandom requires N weights");
            uint64_t total = 0;
            for (uint32_t w : m_weights) total += w;
            if (!total) throw std::logic_error("genetic_pool_t: all weights are zero");
            uint64_t draw = m_rng() % total;
            m_active = 0;
            for (size_t i = 0; i < N; ++i) {
                if (draw < m_weights[i]) { m_active = i; break; }
                draw -= m_weights[i];
            }
            break;
        }
        case PoolSelection::Sequence:
            if (m_sequence.empty())
                throw std::logic_error("genetic_pool_t: Sequence requires a non-empty sequence");
            m_active = m_sequence[m_cycle_pos++ % m_sequence.size()] % N;
            break;
        }
        if (m_scope == PoolScheduleScope::PerRound)
            m_remaining = 1;
        else
            m_remaining = m_min_run +
                static_cast<size_t>(m_rng() % (m_max_run - m_min_run + 1));
    }

    template<size_t I>
    void seed_one(const std::string& pw, const std::string& ep) {
        auto& m = std::get<I>(m_members);
        m.settings() = m_settings;
        m.set_password(pw);
        m.set_electronic_password(ep);
    }
    template<size_t... Is>
    void seed_all(const std::string& pw, const std::string& ep, std::index_sequence<Is...>) {
        (seed_one<Is>(pw, ep), ...);
    }

public:
    explicit genetic_pool_t(uint64_t seed = 0x9E3779B97F4A7C15ULL)
        : m_data(4096, BitMode::BYTE), m_rng(seed), m_seed(seed) {}

    EncryptionSettings& settings() { return m_settings; }
    const EncryptionSettings& settings() const { return m_settings; }
    container_t& data() { return m_data; }
    const container_t& data() const { return m_data; }
    static constexpr size_t size() { return N; }
    size_t selected() const { return m_active; }

    genetic_pool_t& container_width(BitMode m) {
        m_data.reinterpret_width(m);
        m_settings.bit_mode = m;
        return *this;
    }
    genetic_pool_t& run_range(size_t lo, size_t hi) {
        m_min_run = lo ? lo : 1;
        m_max_run = hi < m_min_run ? m_min_run : hi;
        return *this;
    }
    genetic_pool_t& selection(PoolSelection mode) {
        m_selection = mode;
        m_cycle.clear(); m_cycle_pos = 0; m_round_robin = 0;
        return *this;
    }
    genetic_pool_t& rotation(PoolRotation mode) {
        m_rotation = mode;
        m_cycle.clear(); m_cycle_pos = 0;
        return *this;
    }
    genetic_pool_t& schedule_scope(PoolScheduleScope scope) {
        m_scope = scope;
        return *this;
    }
    genetic_pool_t& sequence(std::vector<size_t> members) {
        for (size_t i : members)
            if (i >= N) throw std::out_of_range("genetic_pool_t: sequence member out of range");
        m_sequence = std::move(members);
        m_selection = PoolSelection::Sequence;
        m_cycle_pos = 0;
        return *this;
    }
    genetic_pool_t& weights(std::vector<uint32_t> values) {
        if (values.size() != N)
            throw std::invalid_argument("genetic_pool_t: weights must match pool size");
        m_weights = std::move(values);
        m_selection = PoolSelection::WeightedRandom;
        return *this;
    }
    genetic_pool_t& passwords(const std::string& pw, const std::string& ep) {
        seed_all(pw, ep, std::make_index_sequence<N>{});
        return *this;
    }

    // Reseeds selection but PRESERVES the recorded schedule, so
    // extract() -> load() -> decrypt() can replay it. encrypt() clears it.
    void load(const container_t& src) {
        m_data.copy_from(src);
        m_rng.seed(m_seed);
        m_active = 0; m_remaining = 0;
        m_cycle.clear(); m_cycle_pos = 0; m_round_robin = 0;
    }
    container_t extract() const { return m_data.clone(); }

    void encrypt(size_t rounds) {
        if (m_scope == PoolScheduleScope::PerMessage) {
            m_history.clear();
            m_rng.seed(m_seed);
            m_active = 0; m_remaining = 0;
            m_cycle.clear(); m_cycle_pos = 0; m_round_robin = 0;
        } else if (m_scope == PoolScheduleScope::PerChunk) {
            // Preserve the accumulated history and selection stream, but start
            // this chunk with a fresh run selection.
            m_remaining = 0;
        }
        size_t done = 0;
        while (done < rounds) {
            if (!m_remaining) select_next();
            const size_t chunk = std::min(rounds - done, m_remaining);
            m_history.push_back({m_active, chunk});
            dispatch(std::make_index_sequence<N>{}, m_active, chunk, true);
            done += chunk; m_remaining -= chunk;
        }
    }

    void decrypt(size_t rounds) {
        if (m_history.empty())
            throw std::logic_error("genetic_pool_t: no schedule to replay");
        size_t done = 0;
        for (size_t k = m_history.size(); k-- > 0 && done < rounds;) {
            const auto& r = m_history[k];
            const size_t chunk = std::min(rounds - done, r.rounds);
            m_active = r.member;
            dispatch(std::make_index_sequence<N>{}, r.member, chunk, false);
            done += chunk;
        }
    }
};

} // namespace genetic_cipher

#endif // GENETIC_CIPHER_HPP
