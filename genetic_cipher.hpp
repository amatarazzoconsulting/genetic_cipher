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

// Alignment-safe scalar read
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
using byte_span = std::span<uint8_t>;
using const_byte_span = std::span<const uint8_t>;

constexpr size_t MAX_CONCURRENT_CHUNKS = 16;

// ============================================================================
// Version Information
// ============================================================================
constexpr uint32_t VERSION_MAJOR = 6;
constexpr uint32_t VERSION_MINOR = 3;
constexpr uint32_t VERSION_PATCH = 0;

// ============================================================================
// Bit Access Modes
// ============================================================================
enum class BitMode : uint8_t {
    BIT_1 = 1, BIT_2 = 2, BIT_3 = 3, NIBBLE = 4, BIT_5 = 5, BIT_6 = 6,
    BYTE = 8, WORD16 = 16, WORD32 = 32, WORD64 = 64, BLOCK = 128
};

constexpr size_t bit_mode_to_size(BitMode mode) { return static_cast<size_t>(mode); }
constexpr size_t bits_to_bytes(size_t bits) { return (bits + 7) / 8; }

constexpr size_t MAX_SCALAR_BITS  = 64;
constexpr size_t MAX_ELEMENT_BITS = 128;

constexpr bool is_valid_bit_width(size_t bits) { return bits >= 1 && bits <= MAX_ELEMENT_BITS; }

constexpr BitMode make_bit_mode(size_t bits) {
    if (!is_valid_bit_width(bits)) throw std::invalid_argument("Bit width must be between 1 and 128");
    return static_cast<BitMode>(bits);
}

constexpr uint64_t width_mask(size_t bits) {
    return (bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1);
}

// ============================================================================
// 128-bit Unsigned Value
// ============================================================================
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
    if (n == 0) return v;
    if (n >= 128) return {};
    if (n >= 64) return {v.lo << (n - 64), 0};
    return {(v.hi << n) | (v.lo >> (64 - n)), v.lo << n};
}

constexpr u128 u128_shr(u128 v, unsigned n) {
    if (n == 0) return v;
    if (n >= 128) return {};
    if (n >= 64) return {0, v.hi >> (n - 64)};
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

constexpr u128 u128_mul(u128 a, u128 b) {
    constexpr uint64_t M = 0xFFFFFFFFULL;
    const uint64_t a0 = a.lo & M, a1 = a.lo >> 32, b0 = b.lo & M, b1 = b.lo >> 32;
    const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (p01 & M) + (p10 & M);
    const uint64_t lo  = (p00 & M) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    hi += a.hi * b.lo + a.lo * b.hi;
    return {hi, lo};
}

// ============================================================================
// Modular Arithmetic
// ============================================================================
struct modular_t {
    size_t bits;
    uint64_t mask;
    explicit constexpr modular_t(size_t w) : bits(w), mask(width_mask(w)) {
        if (w < 1 || w > MAX_SCALAR_BITS) throw std::invalid_argument("modular_t width must be 1..64");
    }
    constexpr uint64_t reduce(uint64_t v) const { return v & mask; }
    constexpr uint64_t add(uint64_t a, uint64_t b) const { return (a + b) & mask; }
    constexpr uint64_t sub(uint64_t a, uint64_t b) const { return (a - b) & mask; }
    constexpr uint64_t neg(uint64_t a) const { return (uint64_t(0) - a) & mask; }
    constexpr uint64_t mul(uint64_t a, uint64_t b) const { return (a * b) & mask; }
    constexpr uint64_t rotl(uint64_t v, unsigned r) const {
        r %= static_cast<unsigned>(bits); v &= mask;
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
    u128 mask;
    explicit constexpr modular128_t(size_t w) : bits(w), mask(width_mask128(w)) {
        if (w < 1 || w > MAX_ELEMENT_BITS) throw std::invalid_argument("modular128_t width must be 1..128");
    }
    constexpr u128 reduce(u128 v) const { return u128_and(v, mask); }
    constexpr u128 add(u128 a, u128 b) const { return reduce(u128_add(a, b)); }
    constexpr u128 sub(u128 a, u128 b) const { return reduce(u128_sub(a, b)); }
    constexpr u128 neg(u128 a) const { return reduce(u128_sub(u128{}, a)); }
    constexpr u128 mul(u128 a, u128 b) const { return reduce(u128_mul(a, b)); }
    constexpr u128 rotl(u128 v, unsigned r) const {
        r %= static_cast<unsigned>(bits); v = reduce(v);
        if (r == 0) return v;
        return reduce(u128_or(u128_shl(v, r), u128_shr(v, static_cast<unsigned>(bits) - r)));
    }
    constexpr u128 rotr(u128 v, unsigned r) const {
        r %= static_cast<unsigned>(bits);
        return rotl(v, r == 0 ? 0 : static_cast<unsigned>(bits) - r);
    }
    constexpr u128 inverse_odd(u128 a) const {
        u128 x = a;
        for (int i = 0; i < 7; ++i) x = u128_mul(x, u128_sub(u128{0, 2}, u128_mul(a, x)));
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
        static constexpr size_t bits = N;
        static constexpr BitMode value = static_cast<BitMode>(N);
    };
}

template<typename... Sizes>
struct BitModeList {
    static_assert(sizeof...(Sizes) > 0, "BitModeList needs at least one bitmode::size<N>");
    static constexpr size_t count = sizeof...(Sizes);
    static constexpr std::array<BitMode, sizeof...(Sizes)> modes{Sizes::value...};
    static constexpr BitMode at(uint64_t index) { return modes[static_cast<size_t>(index % count)]; }
    static constexpr bool contains(BitMode m) {
        for (BitMode x : modes) if (x == m) return true;
        return false;
    }
};

using DefaultBitModes = BitModeList<
    bitmode::size<1>, bitmode::size<2>, bitmode::size<3>, bitmode::size<4>,
    bitmode::size<8>, bitmode::size<16>, bitmode::size<32>, bitmode::size<64>>;

// ============================================================================
// Distribution Parameters
// ============================================================================
struct DistributionParams {
    double coverage_percentage = 100.0;
    double subdivision_percentage = 100.0;
    size_t min_subdivision_size = 8;
    size_t max_subdivision_size = 1024;
    bool recursive_subdivisions = true;
    size_t recursion_depth = 3;
    DistributionParams() = default;
    DistributionParams(double coverage, double subdivision, bool recursive = true)
        : coverage_percentage(coverage), subdivision_percentage(subdivision), recursive_subdivisions(recursive) {}
};

// ============================================================================
// File Access Mode
// ============================================================================
enum class FileAccessMode { SEQUENTIAL, INTERLEAVED, RANDOM_CHUNK, PRIORITY_BASED };

// ============================================================================
// Encryption Settings
// ============================================================================
struct EncryptionSettings {
    size_t window_size = 512;
    BitMode bit_mode = BitMode::BYTE;
    size_t parallel_threads = std::thread::hardware_concurrency();
    size_t chunk_size = 8192;
    size_t stream_buffer_size = 1024 * 1024;
    FileAccessMode file_access_mode = FileAccessMode::INTERLEAVED;
    size_t container_chunk_size = 4096;
    DistributionParams shape_distribution;
    bool enable_3d_shapes = true;
    bool enable_adaptive_shapes = true;
    double noise_level = 0.1;
    bool enable_adaptive_noise = true;
    bool enable_white_noise = true;
    bool enable_pink_noise = false;
    bool enable_brown_noise = false;
    bool enable_gaussian_noise = false;
    bool enable_impulse_noise = false;
    bool enable_quantum_noise = false;
    size_t scatter_passes = 3;
    size_t shuffle_passes = 2;
    size_t diffusion_rounds = 10;
    bool enable_rotation = true;
    bool enable_flip = true;
    bool preserve_timestamps = true;
    size_t read_buffer_size = 65536;
    bool enable_avalanche_boost = true;
    size_t key_derivation_rounds = 10000;
    bool delete_input_after_encryption = false;
    size_t minimum_encrypted_size = 4096;
    EncryptionSettings() {
        shape_distribution.coverage_percentage = 95.0;
        shape_distribution.subdivision_percentage = 80.0;
        shape_distribution.recursive_subdivisions = true;
        shape_distribution.recursion_depth = 3;
    }
};

// ============================================================================
// GrainStore: Reversible Gray Code Policy
// ============================================================================
enum class GrayCodeStyle : uint8_t {
    Standard = 0, Shifted = 1, Left = 2, Split = 3, Rotated = 4
};

template<GrayCodeStyle... Styles>
class GrainStore {
public:
    static constexpr size_t count = sizeof...(Styles);
    static constexpr std::array<GrayCodeStyle, count> styles{Styles...};

    static constexpr GrayCodeStyle get_style(uint64_t index) noexcept {
        if constexpr (count == 0) return GrayCodeStyle::Standard;
        else return styles[index % count];
    }

    static inline uint64_t apply(uint64_t value, size_t bits, uint64_t index) noexcept {
        if constexpr (count == 0) return value;
        uint64_t mask = (bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1);
        value &= mask;
        GrayCodeStyle style = get_style(index);
        switch (style) {
            case GrayCodeStyle::Standard:
                return (value ^ (value >> 1)) & mask;
            case GrayCodeStyle::Shifted: {
                unsigned k = bits > 1 ? 1 + static_cast<unsigned>(index % (bits - 1)) : 1;
                return (value ^ (value >> k)) & mask;
            }
            case GrayCodeStyle::Left: {
                unsigned k = bits > 1 ? 1 + static_cast<unsigned>(index % (bits - 1)) : 1;
                return (value ^ (value << k)) & mask;
            }
            case GrayCodeStyle::Split: {
                size_t lo = bits / 2, hi = bits - lo;
                uint64_t lv = value & ((lo >= 64) ? ~uint64_t(0) : ((uint64_t(1) << lo) - 1));
                uint64_t hv = value >> lo;
                lv ^= (lv >> 1); hv ^= (hv >> 1);
                return ((hv << lo) | lv) & mask;
            }
            case GrayCodeStyle::Rotated: {
                unsigned r = bits > 1 ? static_cast<unsigned>(index % bits) : 0;
                uint64_t q = ((value << r) | (value >> (bits - r))) & mask;
                uint64_t g = (q ^ (q >> 1)) & mask;
                return ((g >> r) | (g << (bits - r))) & mask;
            }
        }
        return value;
    }

    static inline uint64_t inverse(uint64_t value, size_t bits, uint64_t index) noexcept {
        if constexpr (count == 0) return value;
        uint64_t mask = (bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1);
        value &= mask;
        GrayCodeStyle style = get_style(index);
        switch (style) {
            case GrayCodeStyle::Standard: {
                for (size_t s = 1; s < bits; s <<= 1) value ^= (value >> s);
                return value & mask;
            }
            case GrayCodeStyle::Shifted: {
                unsigned k = bits > 1 ? 1 + static_cast<unsigned>(index % (bits - 1)) : 1;
                for (size_t s = k; s < bits; s <<= 1) value ^= (value >> s);
                return value & mask;
            }
            case GrayCodeStyle::Left: {
                unsigned k = bits > 1 ? 1 + static_cast<unsigned>(index % (bits - 1)) : 1;
                for (size_t s = k; s < bits; s <<= 1) value = (value ^ (value << s)) & mask;
                return value;
            }
            case GrayCodeStyle::Split: {
                size_t lo = bits / 2, hi = bits - lo;
                uint64_t lv = value & ((lo >= 64) ? ~uint64_t(0) : ((uint64_t(1) << lo) - 1));
                uint64_t hv = (value >> lo) & ((hi >= 64) ? ~uint64_t(0) : ((uint64_t(1) << hi) - 1));
                for (size_t s = 1; s < lo; s <<= 1) lv ^= (lv >> s);
                for (size_t s = 1; s < hi; s <<= 1) hv ^= (hv >> s);
                return ((hv << lo) | lv) & mask;
            }
            case GrayCodeStyle::Rotated: {
                unsigned r = bits > 1 ? static_cast<unsigned>(index % bits) : 0;
                uint64_t q = ((value << r) | (value >> (bits - r))) & mask;
                for (size_t s = 1; s < bits; s <<= 1) q ^= (q >> s);
                return ((q >> r) | (q << (bits - r))) & mask;
            }
        }
        return value;
    }
};

// ============================================================================
// File Entry & Directory Manager
// ============================================================================
struct FileEntry {
    std::string filename;
    std::string original_path;
    uint64_t original_size = 0;
    uint64_t encrypted_offset = 0;
    uint64_t encrypted_size = 0;
    uint64_t hash = 0;
    std::chrono::system_clock::time_point timestamp;
    std::vector<uint8_t> metadata;
    BitMode stored_bit_mode = BitMode::BYTE;
    FileAccessMode access_mode = FileAccessMode::SEQUENTIAL;
    uint64_t chunk_count = 0;
    std::vector<std::pair<uint64_t, uint64_t>> chunk_map;
    std::vector<uint8_t> serialize() const;
    static FileEntry deserialize(const_byte_span data);
};

class DirectoryManager {
private:
    std::unordered_map<std::string, FileEntry> m_files;
    mutable std::shared_mutex m_mutex;
    uint64_t m_total_size = 0;
    uint64_t m_directory_offset = 0;
    uint64_t m_directory_hash = 0;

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
            hash = (hash ^ entry.original_size) * 0x9e3779b97f4a7c15ULL;
            hash = (hash ^ entry.encrypted_offset) * 0x9e3779b97f4a7c15ULL;
            hash = (hash ^ entry.hash) * 0x9e3779b97f4a7c15ULL;
            hash = std::rotl(hash, 17);
        }
        return hash;
    }
public:
    void add_file(const FileEntry& entry) {
        std::unique_lock lock(m_mutex);
        m_files[entry.filename] = entry;
        m_total_size += entry.original_size;
        m_directory_hash = compute_directory_hash();
    }
    void add_file(const std::string& filename, uint64_t size, uint64_t offset, 
                  uint64_t enc_size, uint64_t hash, BitMode mode, FileAccessMode access_mode) {
        std::unique_lock lock(m_mutex);
        FileEntry entry;
        entry.filename = fs::path(filename).filename().string();
        entry.original_path = filename;
        entry.original_size = size;
        entry.encrypted_offset = offset;
        entry.encrypted_size = enc_size;
        entry.hash = hash;
        entry.stored_bit_mode = mode;
        entry.access_mode = access_mode;
        entry.timestamp = std::chrono::system_clock::now();
        m_files[entry.filename] = entry;
        m_total_size += size;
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
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&version), reinterpret_cast<const uint8_t*>(&version) + sizeof(version));
        uint64_t file_count = static_cast<uint64_t>(m_files.size());
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&file_count), reinterpret_cast<const uint8_t*>(&file_count) + sizeof(file_count));
        uint64_t dir_hash = m_directory_hash;
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&dir_hash), reinterpret_cast<const uint8_t*>(&dir_hash) + sizeof(dir_hash));
        for (const auto& [name, entry] : m_files) {
            auto entry_data = entry.serialize();
            data.insert(data.end(), entry_data.begin(), entry_data.end());
        }
        return data;
    }
    bool deserialize_and_verify(const_byte_span data) {
        std::unique_lock lock(m_mutex);
        m_files.clear(); m_total_size = 0;
        const uint8_t* ptr = data.data();
        if (data.size() < 3 * sizeof(uint64_t)) return false;
        uint64_t version = read_pod<uint64_t>(ptr); (void)version;
        uint64_t file_count = read_pod<uint64_t>(ptr);
        uint64_t expected_hash = read_pod<uint64_t>(ptr);
        if (file_count > data.size() / 8) { m_files.clear(); m_total_size = 0; return false; }
        for (uint64_t i = 0; i < file_count; ++i) {
            size_t remaining = data.size() - static_cast<size_t>(ptr - data.data());
            if (remaining == 0) { m_files.clear(); m_total_size = 0; return false; }
            std::vector<uint8_t> entry_data(ptr, ptr + remaining);
            FileEntry entry;
            try { entry = FileEntry::deserialize(entry_data); } 
            catch (const std::exception&) { m_files.clear(); m_total_size = 0; return false; }
            size_t entry_size = entry.serialize().size();
            if (entry_size > remaining) { m_files.clear(); m_total_size = 0; return false; }
            m_files[entry.filename] = entry;
            m_total_size += entry.original_size;
            ptr += entry_size;
        }
        uint64_t computed_hash = compute_directory_hash();
        if (computed_hash != expected_hash) { m_files.clear(); m_total_size = 0; return false; }
        m_directory_hash = computed_hash;
        return true;
    }
    void deserialize(const_byte_span data) {
        if (!deserialize_and_verify(data)) throw std::runtime_error("Directory integrity check failed");
    }
    void clear() { std::unique_lock lock(m_mutex); m_files.clear(); m_total_size = 0; m_directory_hash = 0; }
    size_t file_count() const { std::shared_lock lock(m_mutex); return m_files.size(); }
    uint64_t total_size() const { std::shared_lock lock(m_mutex); return m_total_size; }
    void set_directory_offset(uint64_t offset) { m_directory_offset = offset; }
    uint64_t directory_offset() const { return m_directory_offset; }
    uint64_t directory_hash() const { return m_directory_hash; }
    bool verify_integrity() const { std::shared_lock lock(m_mutex); return compute_directory_hash() == m_directory_hash; }
};

inline std::vector<uint8_t> FileEntry::serialize() const {
    std::vector<uint8_t> data;
    uint32_t name_len = static_cast<uint32_t>(filename.length());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&name_len), reinterpret_cast<const uint8_t*>(&name_len) + sizeof(name_len));
    data.insert(data.end(), filename.begin(), filename.end());
    uint32_t path_len = static_cast<uint32_t>(original_path.length());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&path_len), reinterpret_cast<const uint8_t*>(&path_len) + sizeof(path_len));
    data.insert(data.end(), original_path.begin(), original_path.end());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&original_size), reinterpret_cast<const uint8_t*>(&original_size) + sizeof(original_size));
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&encrypted_offset), reinterpret_cast<const uint8_t*>(&encrypted_offset) + sizeof(encrypted_offset));
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&encrypted_size), reinterpret_cast<const uint8_t*>(&encrypted_size) + sizeof(encrypted_size));
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&hash), reinterpret_cast<const uint8_t*>(&hash) + sizeof(hash));
    uint8_t mode_byte = static_cast<uint8_t>(stored_bit_mode); data.push_back(mode_byte);
    uint8_t access_byte = static_cast<uint8_t>(access_mode); data.push_back(access_byte);
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&chunk_count), reinterpret_cast<const uint8_t*>(&chunk_count) + sizeof(chunk_count));
    uint32_t chunk_map_size = static_cast<uint32_t>(chunk_map.size());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&chunk_map_size), reinterpret_cast<const uint8_t*>(&chunk_map_size) + sizeof(chunk_map_size));
    for (const auto& [enc_off, orig_off] : chunk_map) {
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&enc_off), reinterpret_cast<const uint8_t*>(&enc_off) + sizeof(enc_off));
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(&orig_off), reinterpret_cast<const uint8_t*>(&orig_off) + sizeof(orig_off));
    }
    auto time_val = timestamp.time_since_epoch().count();
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&time_val), reinterpret_cast<const uint8_t*>(&time_val) + sizeof(time_val));
    uint32_t meta_len = static_cast<uint32_t>(metadata.size());
    data.insert(data.end(), reinterpret_cast<const uint8_t*>(&meta_len), reinterpret_cast<const uint8_t*>(&meta_len) + sizeof(meta_len));
    data.insert(data.end(), metadata.begin(), metadata.end());
    return data;
}

inline FileEntry FileEntry::deserialize(const_byte_span data) {
    FileEntry entry;
    const uint8_t* ptr = data.data();
    const uint8_t* end = data.data() + data.size();
    auto need = [&](size_t n) { if (static_cast<size_t>(end - ptr) < n) throw std::runtime_error("Corrupt archive"); };
    need(sizeof(uint32_t)); uint32_t name_len = read_pod<uint32_t>(ptr); need(name_len);
    entry.filename = std::string(reinterpret_cast<const char*>(ptr), name_len); ptr += name_len;
    need(sizeof(uint32_t)); uint32_t path_len = read_pod<uint32_t>(ptr); need(path_len);
    entry.original_path = std::string(reinterpret_cast<const char*>(ptr), path_len); ptr += path_len;
    need(sizeof(uint64_t)); entry.original_size = read_pod<uint64_t>(ptr);
    need(sizeof(uint64_t)); entry.encrypted_offset = read_pod<uint64_t>(ptr);
    need(sizeof(uint64_t)); entry.encrypted_size = read_pod<uint64_t>(ptr);
    need(sizeof(uint64_t)); entry.hash = read_pod<uint64_t>(ptr);
    need(2);
    if (!is_valid_bit_width(*ptr)) throw std::runtime_error("Invalid stored bit mode");
    entry.stored_bit_mode = static_cast<BitMode>(*ptr); ptr += 1;
    entry.access_mode = static_cast<FileAccessMode>(*ptr); ptr += 1;
    need(sizeof(uint64_t)); entry.chunk_count = read_pod<uint64_t>(ptr);
    need(sizeof(uint32_t)); uint32_t chunk_map_size = read_pod<uint32_t>(ptr);
    need(static_cast<size_t>(chunk_map_size) * 2 * sizeof(uint64_t));
    for (uint32_t i = 0; i < chunk_map_size; ++i) {
        uint64_t enc_off = read_pod<uint64_t>(ptr); uint64_t orig_off = read_pod<uint64_t>(ptr);
        entry.chunk_map.emplace_back(enc_off, orig_off);
    }
    need(sizeof(int64_t)); int64_t time_val = read_pod<int64_t>(ptr);
    entry.timestamp = std::chrono::system_clock::time_point(std::chrono::system_clock::duration(time_val));
    need(sizeof(uint32_t)); uint32_t meta_len = read_pod<uint32_t>(ptr); need(meta_len);
    entry.metadata.assign(ptr, ptr + meta_len);
    return entry;
}

// ============================================================================
// High-Performance Container
// ============================================================================
class container_t {
private:
    struct node_t {
        uint8_t* data; size_t size_bytes; size_t capacity_bytes; size_t element_count;
        BitMode mode; std::string tag; uint64_t node_id;
        std::atomic<node_t*> next; std::atomic<node_t*> prev; std::atomic<bool> reserved;
        node_t(size_t cap_bytes, uint64_t id, BitMode m = BitMode::BYTE, const std::string& t = "")
            : data(nullptr), size_bytes(0), capacity_bytes(cap_bytes), element_count(0), mode(m),
              tag(t), node_id(id), next(nullptr), prev(nullptr), reserved(false) {
            data = new uint8_t[capacity_bytes]; std::memset(data, 0, capacity_bytes);
        }
        ~node_t() { delete[] data; }
        node_t(const node_t&) = delete; node_t& operator=(const node_t&) = delete;
    };

    std::atomic<node_t*> m_head; std::atomic<node_t*> m_tail;
    std::atomic<size_t> m_total_elements; std::atomic<size_t> m_total_bytes;
    std::atomic<size_t> m_node_count; std::atomic<uint64_t> m_next_node_id;
    BitMode m_global_mode; size_t m_bytes_per_element;
    mutable std::shared_mutex m_list_mutex;
    std::unordered_map<uint64_t, node_t*> m_node_map; mutable std::shared_mutex m_node_map_mutex;
    std::unordered_map<std::string, uint64_t> m_tag_to_node; mutable std::shared_mutex m_tag_mutex;
    
    std::vector<uint64_t> m_bulk; std::vector<uint64_t> m_bulk_masks;
    uint64_t m_bulk_uniform_mask = UINT64_MAX; bool m_bulk_uniform = true;
    std::atomic<bool> m_bulk_active{false};
    
    struct PositionCache {
        uint64_t last_element; node_t* last_node; size_t last_node_start_element;
        PositionCache() : last_element(0), last_node(nullptr), last_node_start_element(0) {}
        void invalidate() { last_node = nullptr; }
    };
    mutable PositionCache m_position_cache; mutable std::shared_mutex m_cache_mutex;

    static uint64_t read_element_raw(const node_t* node, size_t offset) {
        size_t bits_per_elem = bit_mode_to_size(node->mode);
        size_t start_bit = offset * bits_per_elem;
        size_t start_byte = start_bit / 8; size_t bit_offset = start_bit % 8;
        uint64_t value = 0;
        for (size_t i = 0; i < bits_per_elem; ++i) {
            size_t byte_idx = start_byte + (bit_offset + i) / 8;
            size_t bit_in_byte = (bit_offset + i) % 8;
            if (byte_idx >= node->size_bytes) break;
            uint8_t bit = static_cast<uint8_t>((node->data[byte_idx] >> (7 - bit_in_byte)) & 1);
            value |= (static_cast<uint64_t>(bit) << (bits_per_elem - 1 - i));
        }
        return value;
    }

    static void write_element_raw(node_t* node, size_t offset, uint64_t value) {
        size_t bits_per_elem = bit_mode_to_size(node->mode);
        uint64_t max_val = (bits_per_elem >= 64) ? UINT64_MAX : ((1ULL << bits_per_elem) - 1);
        value &= max_val;
        size_t start_bit = offset * bits_per_elem;
        size_t start_byte = start_bit / 8; size_t bit_offset = start_bit % 8;
        for (size_t i = 0; i < bits_per_elem; ++i) {
            size_t byte_idx = start_byte + (bit_offset + i) / 8;
            size_t bit_in_byte = (bit_offset + i) % 8;
            if (byte_idx >= node->size_bytes) break;
            uint8_t bit_value = static_cast<uint8_t>((value >> (bits_per_elem - 1 - i)) & 1);
            uint8_t mask = static_cast<uint8_t>(1u << (7 - bit_in_byte));
            if (bit_value) node->data[byte_idx] = static_cast<uint8_t>(node->data[byte_idx] | mask);
            else node->data[byte_idx] = static_cast<uint8_t>(node->data[byte_idx] & ~mask);
        }
    }

    void link_node(node_t* node) {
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
        if (bit_mode_to_size(mode) > MAX_SCALAR_BITS) throw std::logic_error("Element > 64 bits");
    }

    void add_node_to_maps(node_t* node) {
        { std::unique_lock lock(m_node_map_mutex); m_node_map[node->node_id] = node; }
        if (!node->tag.empty()) { std::unique_lock lock(m_tag_mutex); m_tag_to_node[node->tag] = node->node_id; }
    }

    node_t* find_node_by_id(uint64_t id) const {
        std::shared_lock lock(m_node_map_mutex);
        auto it = m_node_map.find(id); return (it != m_node_map.end()) ? it->second : nullptr;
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
                absolute_element < m_position_cache.last_node_start_element + m_position_cache.last_node->element_count) {
                return {m_position_cache.last_node, absolute_element - m_position_cache.last_node_start_element};
            }
        }
        size_t current_element = 0; node_t* node = m_head.load();
        while (node) {
            if (absolute_element < current_element + node->element_count) {
                std::unique_lock cache_lock(m_cache_mutex);
                m_position_cache.last_element = absolute_element;
                m_position_cache.last_node = node;
                m_position_cache.last_node_start_element = current_element;
                return {node, absolute_element - current_element};
            }
            current_element += node->element_count; node = node->next.load();
        }
        return {nullptr, 0};
    }

    void invalidate_position_cache() { std::unique_lock lock(m_cache_mutex); m_position_cache.invalidate(); }

public:
    container_t(size_t chunk_size = 4096, BitMode mode = BitMode::BYTE)
        : m_head(nullptr), m_tail(nullptr), m_total_elements(0), m_total_bytes(0),
          m_node_count(0), m_next_node_id(0), m_global_mode(mode),
          m_bytes_per_element(std::max<size_t>(1, bits_to_bytes(bit_mode_to_size(mode)))) {
        (void)chunk_size;
        if (!is_valid_bit_width(bit_mode_to_size(mode))) throw std::invalid_argument("container_t: bit width must be 1..128");
    }
    ~container_t() { clear(); }
    container_t(const container_t&) = delete; container_t& operator=(const container_t&) = delete;
    container_t(container_t&& other) noexcept
        : m_head(other.m_head.load()), m_tail(other.m_tail.load()),
          m_total_elements(other.m_total_elements.load()), m_total_bytes(other.m_total_bytes.load()),
          m_node_count(other.m_node_count.load()), m_next_node_id(other.m_next_node_id.load()),
          m_global_mode(other.m_global_mode), m_bytes_per_element(other.m_bytes_per_element) {
        { std::unique_lock lock(other.m_node_map_mutex); m_node_map = std::move(other.m_node_map); other.m_node_map.clear(); }
        { std::unique_lock lock(other.m_tag_mutex); m_tag_to_node = std::move(other.m_tag_to_node); other.m_tag_to_node.clear(); }
        other.m_head = nullptr; other.m_tail = nullptr; other.m_total_elements = 0; other.m_total_bytes = 0; other.m_node_count = 0;
    }
    container_t& operator=(container_t&& other) noexcept {
        if (this != &other) {
            clear();
            m_head = other.m_head.load(); m_tail = other.m_tail.load();
            m_total_elements = other.m_total_elements.load(); m_total_bytes = other.m_total_bytes.load();
            m_node_count = other.m_node_count.load(); m_next_node_id = other.m_next_node_id.load();
            m_global_mode = other.m_global_mode; m_bytes_per_element = other.m_bytes_per_element;
            { std::unique_lock lock(other.m_node_map_mutex); m_node_map = std::move(other.m_node_map); other.m_node_map.clear(); }
            { std::unique_lock lock(other.m_tag_mutex); m_tag_to_node = std::move(other.m_tag_to_node); other.m_tag_to_node.clear(); }
            other.m_head = nullptr; other.m_tail = nullptr; other.m_total_elements = 0; other.m_total_bytes = 0; other.m_node_count = 0;
        }
        return *this;
    }

    void copy_from(const container_t& other) {
        if (this == &other) return;
        struct node_snapshot { std::vector<uint8_t> bytes; BitMode mode; std::string tag; size_t element_count; };
        std::vector<node_snapshot> snap;
        {
            std::shared_lock lock(other.m_list_mutex);
            snap.reserve(other.m_node_count.load());
            for (node_t* src = other.m_head.load(); src != nullptr; src = src->next.load()) {
                node_snapshot s; s.bytes.assign(src->data, src->data + src->size_bytes);
                s.mode = src->mode; s.tag = src->tag; s.element_count = src->element_count;
                snap.push_back(std::move(s));
            }
        }
        const BitMode new_global_mode = other.m_global_mode;
        const size_t new_bytes_per_element = other.m_bytes_per_element;
        clear(); m_global_mode = new_global_mode; m_bytes_per_element = new_bytes_per_element;
        std::unique_lock lock(m_list_mutex);
        for (auto& s : snap) {
            node_t* node = new node_t(std::max<size_t>(s.bytes.size(), m_bytes_per_element * 64), m_next_node_id++, s.mode, s.tag);
            if (!s.bytes.empty()) std::memcpy(node->data, s.bytes.data(), s.bytes.size());
            node->size_bytes = s.bytes.size(); node->element_count = s.element_count;
            node_t* tail = m_tail.load();
            if (!tail) { m_head = node; m_tail = node; } else { tail->next = node; node->prev = tail; m_tail = node; }
            add_node_to_maps(node);
            m_total_elements.fetch_add(node->element_count); m_total_bytes.fetch_add(node->size_bytes); m_node_count.fetch_add(1);
        }
        invalidate_position_cache();
    }

    container_t clone() const { container_t copy(4096, m_global_mode); copy.copy_from(*this); return copy; }

    void begin_bulk() {
        if (m_bulk_active.load(std::memory_order_relaxed)) return;
        std::shared_lock lock(m_list_mutex);
        m_bulk.clear(); m_bulk_masks.clear(); m_bulk.reserve(m_total_elements.load());
        bool first = true; uint64_t uniform = UINT64_MAX; bool uniform_ok = true;
        for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
            size_t bits = bit_mode_to_size(node->mode);
            if (bits > MAX_SCALAR_BITS) { m_bulk.clear(); require_scalar_width(node->mode); }
            uint64_t mask = (bits >= 64) ? UINT64_MAX : ((1ULL << bits) - 1);
            if (first) { uniform = mask; first = false; } else if (mask != uniform) { uniform_ok = false; }
            for (size_t e = 0; e < node->element_count; ++e) m_bulk.push_back(read_element_raw(node, e));
        }
        m_bulk_uniform = uniform_ok; m_bulk_uniform_mask = uniform;
        if (!uniform_ok) {
            m_bulk_masks.reserve(m_bulk.size());
            for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
                size_t bits = bit_mode_to_size(node->mode);
                uint64_t mask = (bits >= 64) ? UINT64_MAX : ((1ULL << bits) - 1);
                for (size_t e = 0; e < node->element_count; ++e) m_bulk_masks.push_back(mask);
            }
        }
        m_bulk_active.store(true, std::memory_order_relaxed);
    }

    void end_bulk() {
        if (!m_bulk_active.exchange(false, std::memory_order_relaxed)) return;
        std::unique_lock lock(m_list_mutex);
        size_t idx = 0;
        for (node_t* node = m_head.load(); node != nullptr && idx < m_bulk.size(); node = node->next.load()) {
            for (size_t e = 0; e < node->element_count && idx < m_bulk.size(); ++e, ++idx) write_element_raw(node, e, m_bulk[idx]);
        }
        invalidate_position_cache();
    }

    uint64_t get_element(uint64_t element_index) const {
        if (m_bulk_active.load(std::memory_order_relaxed)) return (element_index < m_bulk.size()) ? m_bulk[element_index] : 0;
        std::shared_lock lock(m_list_mutex);
        auto [node, offset] = find_node_at_element(element_index);
        if (!node) return 0; require_scalar_width(node->mode);
        return read_element_raw(node, offset);
    }

    void set_element(uint64_t element_index, uint64_t value) {
        if (m_bulk_active.load(std::memory_order_relaxed)) {
            if (element_index < m_bulk.size()) m_bulk[element_index] = value & (m_bulk_uniform ? m_bulk_uniform_mask : m_bulk_masks[element_index]);
            return;
        }
        std::unique_lock lock(m_list_mutex);
        auto [node, offset] = find_node_at_element(element_index);
        if (!node) return; require_scalar_width(node->mode);
        write_element_raw(node, offset, value);
        invalidate_position_cache();
    }

    uint8_t get_byte(size_t position) const {
        if (m_bulk_active.load(std::memory_order_relaxed)) throw std::logic_error("get_byte not available in bulk");
        std::shared_lock lock(m_list_mutex);
        for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
            if (position < node->size_bytes) return node->data[position];
            position -= node->size_bytes;
        }
        return 0;
    }

    void set_byte(size_t position, uint8_t value) {
        if (m_bulk_active.load(std::memory_order_relaxed)) throw std::logic_error("set_byte not available in bulk");
        std::unique_lock lock(m_list_mutex);
        for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
            if (position < node->size_bytes) { node->data[position] = value; return; }
            position -= node->size_bytes;
        }
    }

    void append_elements(const uint64_t* elements, size_t count, const std::string& tag = "") {
        if (!elements || count == 0) return;
        require_scalar_width(m_global_mode);
        std::unique_lock lock(m_list_mutex);
        const size_t bits_per_elem = bit_mode_to_size(m_global_mode);
        if (count > (std::numeric_limits<size_t>::max() - 7) / bits_per_elem) throw std::length_error("append_elements: too large");
        const size_t bytes_needed = bits_to_bytes(count * bits_per_elem);
        node_t* node = new node_t(std::max(bytes_needed, m_bytes_per_element * 64), m_next_node_id++, m_global_mode, tag);
        node->element_count = count;
        if (bits_per_elem % 8 == 0) {
            size_t bytes_per_elem = bits_per_elem / 8;
            for (size_t i = 0; i < count; ++i) {
                for (size_t b = 0; b < bytes_per_elem; ++b)
                    node->data[i * bytes_per_elem + b] = static_cast<uint8_t>((elements[i] >> ((bytes_per_elem - 1 - b) * 8)) & 0xFF);
            }
            node->size_bytes = count * bytes_per_elem;
        } else {
            std::vector<uint8_t> packed(bytes_needed, 0);
            for (size_t i = 0; i < count; ++i) {
                size_t start_bit = i * bits_per_elem;
                for (size_t b = 0; b < bits_per_elem; ++b) {
                    if (elements[i] & (1ULL << (bits_per_elem - 1 - b))) {
                        size_t bit_pos = start_bit + b; size_t byte_idx = bit_pos / 8; size_t bit_in_byte = 7 - (bit_pos % 8);
                        if (byte_idx < packed.size()) packed[byte_idx] |= (1 << bit_in_byte);
                    }
                }
            }
            std::memcpy(node->data, packed.data(), bytes_needed); node->size_bytes = bytes_needed;
        }
        node_t* tail = m_tail.load();
        if (!tail) { m_head = node; m_tail = node; } else { tail->next = node; node->prev = tail; m_tail = node; }
        add_node_to_maps(node);
        m_total_elements.fetch_add(count); m_total_bytes.fetch_add(node->size_bytes); m_node_count.fetch_add(1);
        invalidate_position_cache();
    }

    void append_element(uint64_t element, const std::string& tag = "") { append_elements(&element, 1, tag); }

    void append_bytes(const uint8_t* bytes, size_t byte_count, const std::string& tag = "") {
        if (!bytes || byte_count == 0) return;
        std::unique_lock lock(m_list_mutex);
        const size_t bits = bit_mode_to_size(m_global_mode);
        if (byte_count > (std::numeric_limits<size_t>::max() - (bits - 1)) / 8) throw std::length_error("append_bytes: too large");
        const size_t total_bits = byte_count * 8;
        const size_t elements = (total_bits + bits - 1) / bits;
        if (elements > (std::numeric_limits<size_t>::max() - 7) / bits) throw std::length_error("append_bytes: overflow");
        const size_t stored_bytes = bits_to_bytes(elements * bits);
        node_t* node = new node_t(std::max(stored_bytes, m_bytes_per_element * 64), m_next_node_id++, m_global_mode, tag);
        node->element_count = elements;
        std::memcpy(node->data, bytes, byte_count);
        if (stored_bytes > byte_count) std::memset(node->data + byte_count, 0, stored_bytes - byte_count);
        node->size_bytes = stored_bytes; node->mode = m_global_mode;
        node_t* tail = m_tail.load();
        if (!tail) { m_head = node; m_tail = node; } else { tail->next = node; node->prev = tail; m_tail = node; }
        add_node_to_maps(node);
        m_total_elements.fetch_add(elements); m_total_bytes.fetch_add(stored_bytes); m_node_count.fetch_add(1);
        invalidate_position_cache();
    }

    // ========================================================================
    // Insertion API
    // ========================================================================
    void insert_bytes(size_t byte_offset, const uint8_t* bytes, size_t byte_count, const std::string& tag = "") {
        if (!bytes || byte_count == 0) return;
        std::vector<uint8_t> old_data = to_bytes();
        if (byte_offset >= old_data.size()) { append_bytes(bytes, byte_count, tag); return; }
        std::vector<uint8_t> new_data;
        new_data.reserve(old_data.size() + byte_count);
        new_data.insert(new_data.end(), old_data.begin(), old_data.begin() + byte_offset);
        new_data.insert(new_data.end(), bytes, bytes + byte_count);
        new_data.insert(new_data.end(), old_data.begin() + byte_offset, old_data.end());
        clear(); append_bytes(new_data.data(), new_data.size(), tag);
    }

    void insert_elements(size_t element_offset, const uint64_t* elements, size_t count, const std::string& tag = "") {
        if (!elements || count == 0) return;
        std::vector<uint64_t> old_elements = to_elements();
        if (element_offset >= old_elements.size()) { append_elements(elements, count, tag); return; }
        std::vector<uint64_t> new_elements;
        new_elements.reserve(old_elements.size() + count);
        new_elements.insert(new_elements.end(), old_elements.begin(), old_elements.begin() + element_offset);
        new_elements.insert(new_elements.end(), elements, elements + count);
        new_elements.insert(new_elements.end(), old_elements.begin() + element_offset, old_elements.end());
        clear(); append_elements(new_elements.data(), new_elements.size(), tag);
    }

    void insert_element(size_t element_offset, uint64_t element, const std::string& tag = "") {
        insert_elements(element_offset, &element, 1, tag);
    }

    size_t element_count() const { return m_total_elements.load(); }
    size_t total_bytes() const { return m_total_bytes.load(); }
    size_t node_count() const { return m_node_count.load(); }
    BitMode global_mode() const { return m_global_mode; }

    std::vector<uint8_t> to_bytes() const {
        std::shared_lock lock(m_list_mutex);
        std::vector<uint8_t> result; result.reserve(m_total_bytes.load());
        for (node_t* node = m_head.load(); node; node = node->next.load())
            result.insert(result.end(), node->data, node->data + node->size_bytes);
        return result;
    }

    std::vector<uint64_t> to_elements() const {
        std::shared_lock lock(m_list_mutex);
        std::vector<uint64_t> result; result.reserve(m_total_elements.load());
        for (node_t* node = m_head.load(); node != nullptr; node = node->next.load()) {
            require_scalar_width(node->mode);
            for (size_t i = 0; i < node->element_count; ++i) result.push_back(read_element_raw(node, i));
        }
        return result;
    }

    void clear() {
        std::unique_lock lock(m_list_mutex);
        node_t* curr = m_head.load();
        while (curr) { node_t* next = curr->next.load(); delete curr; curr = next; }
        m_head = nullptr; m_tail = nullptr; m_total_elements = 0; m_total_bytes = 0; m_node_count = 0; m_next_node_id = 0;
        { std::unique_lock map_lock(m_node_map_mutex); m_node_map.clear(); }
        { std::unique_lock tag_lock(m_tag_mutex); m_tag_to_node.clear(); }
        invalidate_position_cache();
    }

    void resize(size_t new_byte_size) {
        const size_t current = total_bytes();
        if (new_byte_size <= current) return;
        const size_t bits = bit_mode_to_size(m_global_mode);
        append_elements(nullptr, 0); // dummy
        size_t needed_elements = ((new_byte_size - current) * 8 + bits - 1) / bits;
        std::vector<uint64_t> zeros(needed_elements, 0);
        append_elements(zeros.data(), zeros.size());
    }
};

// ============================================================================
// PRNG
// ============================================================================
class CryptographicPRNG {
private:
    std::array<uint64_t, 16> m_state;
    std::vector<uint64_t> m_cache_forward; std::vector<uint64_t> m_cache_backward;
    size_t m_cache_index; uint64_t m_counter; uint64_t m_initial_counter; int64_t m_direction;
    std::array<uint8_t, 32> m_key; std::array<uint8_t, 12> m_nonce;
    std::array<uint8_t, 32> m_base_key{}; std::array<uint8_t, 12> m_base_nonce{};
    mutable std::mutex m_mutex;
    std::vector<uint8_t> m_electronic_password_buffer; size_t m_ep_position; bool m_is_seeded;

    static void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
        a += b; d ^= a; d = std::rotl(d, 16); c += d; b ^= c; b = std::rotl(b, 12);
        a += b; d ^= a; d = std::rotl(d, 8); c += d; b ^= c; b = std::rotl(b, 7);
    }

    void generate_block_forward() {
        std::array<uint32_t, 16> working_state;
        for (int i = 0; i < 16; ++i) working_state[i] = static_cast<uint32_t>(m_state[i] & 0xFFFFFFFF);
        for (int round = 0; round < 10; ++round) {
            quarter_round(working_state[0], working_state[4], working_state[8], working_state[12]);
            quarter_round(working_state[1], working_state[5], working_state[9], working_state[13]);
            quarter_round(working_state[2], working_state[6], working_state[10], working_state[14]);
            quarter_round(working_state[3], working_state[7], working_state[11], working_state[15]);
            quarter_round(working_state[0], working_state[5], working_state[10], working_state[15]);
            quarter_round(working_state[1], working_state[6], working_state[11], working_state[12]);
            quarter_round(working_state[2], working_state[7], working_state[8], working_state[13]);
            quarter_round(working_state[3], working_state[4], working_state[9], working_state[14]);
        }
        m_cache_forward.clear();
        for (int i = 0; i < 16; ++i) {
            uint64_t val = static_cast<uint64_t>(working_state[i]); val += m_state[i]; m_cache_forward.push_back(val);
        }
        m_counter++; m_state[12] = m_counter & 0xFFFFFFFF; m_state[13] = (m_counter >> 32) & 0xFFFFFFFF;
    }

    void init_state() {
        m_state[0] = 0x61707865; m_state[1] = 0x3320646e; m_state[2] = 0x79622d32; m_state[3] = 0x6b206574;
        for (int i = 0; i < 8; ++i) {
            m_state[4 + i] = (static_cast<uint64_t>(m_key[i * 4]) | (static_cast<uint64_t>(m_key[i * 4 + 1]) << 8) |
                             (static_cast<uint64_t>(m_key[i * 4 + 2]) << 16) | (static_cast<uint64_t>(m_key[i * 4 + 3]) << 24));
        }
        m_state[12] = m_counter & 0xFFFFFFFF; m_state[13] = (m_counter >> 32) & 0xFFFFFFFF;
        m_state[14] = (static_cast<uint64_t>(m_nonce[0]) | (static_cast<uint64_t>(m_nonce[1]) << 8) |
                      (static_cast<uint64_t>(m_nonce[2]) << 16) | (static_cast<uint64_t>(m_nonce[3]) << 24));
        m_state[15] = (static_cast<uint64_t>(m_nonce[4]) | (static_cast<uint64_t>(m_nonce[5]) << 8) |
                      (static_cast<uint64_t>(m_nonce[6]) << 16) | (static_cast<uint64_t>(m_nonce[7]) << 24));
    }

public:
    CryptographicPRNG() : m_cache_index(0), m_counter(0), m_initial_counter(0), m_direction(1), m_ep_position(0), m_is_seeded(false) {
        m_state.fill(0); m_key.fill(0); m_nonce.fill(0); m_cache_forward.reserve(16); m_cache_backward.reserve(16);
    }

    void seed(const_byte_span user_password, const_byte_span electronic_password) {
        std::unique_lock lock(m_mutex);
        m_electronic_password_buffer.assign(electronic_password.begin(), electronic_password.end()); m_ep_position = 0;
        std::array<uint8_t, 32> key_material; key_material.fill(0);
        for (size_t i = 0; i < user_password.size(); ++i) {
            key_material[i % 32] ^= user_password[i]; key_material[(i + 7) % 32] += user_password[i];
            key_material[(i + 13) % 32] = std::rotl(key_material[(i + 13) % 32], 3) ^ user_password[i];
        }
        for (size_t i = 0; i < electronic_password.size(); ++i) {
            key_material[i % 32] ^= electronic_password[i]; key_material[(i + 11) % 32] -= electronic_password[i];
            key_material[(i + 19) % 32] = std::rotr(key_material[(i + 19) % 32], 5) ^ electronic_password[i];
        }
        for (int round = 0; round < 10; ++round) {
            for (size_t i = 0; i < 32; ++i) {
                key_material[i] ^= key_material[(i + 1) % 32]; key_material[i] = std::rotl(key_material[i], 3);
                key_material[i] += key_material[(i + 15) % 32];
            }
        }
        std::copy(key_material.begin(), key_material.end(), m_key.begin());
        for (size_t i = 0; i < 12; ++i) m_nonce[i] = key_material[i] ^ key_material[i + 20];
        m_base_key = m_key; m_base_nonce = m_nonce; m_counter = 0; m_initial_counter = 0; m_direction = 1;
        init_state(); generate_block_forward(); m_is_seeded = true;
    }

    void reseed(uint64_t token) {
        std::unique_lock lock(m_mutex);
        std::array<uint8_t, 32> km = m_base_key; uint8_t token_bytes[8]; std::memcpy(token_bytes, &token, sizeof(token_bytes));
        for (size_t i = 0; i < 32; ++i) {
            km[i] ^= token_bytes[i % 8]; km[i] = std::rotl(km[i], 3);
            km[i] = static_cast<uint8_t>(km[i] + ((i * 31u + 7u) & 0xFF)); km[i] ^= km[(i + 13) % 32];
        }
        for (int round = 0; round < 4; ++round) {
            for (size_t i = 0; i < 32; ++i) {
                km[i] ^= km[(i + 1) % 32]; km[i] = std::rotl(km[i], 5); km[i] = static_cast<uint8_t>(km[i] + km[(i + 11) % 32]);
            }
        }
        std::copy(km.begin(), km.end(), m_key.begin());
        for (size_t i = 0; i < 12; ++i) m_nonce[i] = static_cast<uint8_t>(km[i] ^ km[i + 20]);
        m_counter = 0; m_initial_counter = 0; m_direction = 1; m_cache_index = 0;
        m_cache_forward.clear(); m_cache_backward.clear(); m_ep_position = 0;
        init_state(); generate_block_forward(); m_is_seeded = true;
    }

    uint64_t generate_u64() {
        std::unique_lock lock(m_mutex);
        if (!m_is_seeded) return 0;
        if (m_direction == 1) {
            if (m_cache_index >= m_cache_forward.size()) { generate_block_forward(); m_cache_index = 0; }
            return m_cache_forward[m_cache_index++];
        } else {
            if (m_cache_index >= m_cache_backward.size()) { generate_block_forward(); m_cache_index = 0; } // Simplified for forward-only stream in this context
            return m_cache_forward[m_cache_index++];
        }
    }

    uint8_t generate_u8() { return static_cast<uint8_t>(generate_u64() & 0xFF); }
    
    uint64_t generate_range_u64(uint64_t min, uint64_t max) {
        if (min > max) throw std::invalid_argument("generate_range_u64: min > max");
        const uint64_t range = max - min + uint64_t{1};
        if (range == 0) return generate_u64();
        const uint64_t threshold = (uint64_t{0} - range) % range;
        uint64_t value; do { value = generate_u64(); } while (value < threshold);
        return min + (value % range);
    }

    double generate_double() { return static_cast<double>(generate_u64() >> 11) * (1.0 / 9007199254740992.0); }
    
    std::vector<size_t> generate_permutation(size_t size) {
        std::vector<size_t> permutation(size); std::iota(permutation.begin(), permutation.end(), 0);
        for (size_t i = size - 1; i > 0; --i) {
            size_t j = static_cast<size_t>(generate_range_u64(0, i)); std::swap(permutation[i], permutation[j]);
        }
        return permutation;
    }
};

// ============================================================================
// Shape Transforms & Permutations
// ============================================================================
struct ShapePermutation { std::vector<size_t> indices; size_t shift = 0; bool pairwise_swap = false; };

inline void add_shape_rotation(std::vector<ShapePermutation>& operations, std::vector<size_t> indices, CryptographicPRNG& prng) {
    if (indices.size() < 2) return;
    const auto shift = static_cast<size_t>(prng.generate_range_u64(1, indices.size() - 1));
    operations.push_back({std::move(indices), shift});
}

template<typename GrainPolicy = GrainStore<>>
inline void apply_shape_permutations(container_t& data, const std::vector<ShapePermutation>& operations, bool inverse) {
    size_t bits = bit_mode_to_size(data.global_mode());
    auto apply = [&](const ShapePermutation& operation) {
        const size_t count = operation.indices.size();
        if (operation.pairwise_swap) {
            for (size_t i = 0; i + 1 < count; i += 2) {
                uint64_t first = data.get_element(operation.indices[i]);
                uint64_t second = data.get_element(operation.indices[i + 1]);
                if (!inverse) {
                    first = GrainPolicy::apply(first, bits, operation.indices[i]);
                    second = GrainPolicy::apply(second, bits, operation.indices[i + 1]);
                } else {
                    first = GrainPolicy::inverse(first, bits, operation.indices[i]);
                    second = GrainPolicy::inverse(second, bits, operation.indices[i + 1]);
                }
                data.set_element(operation.indices[i], second);
                data.set_element(operation.indices[i + 1], first);
            }
            return;
        }
        const size_t shift = inverse ? count - operation.shift : operation.shift;
        std::vector<uint64_t> values; values.reserve(count);
        for (size_t index : operation.indices) values.push_back(data.get_element(index));
        for (size_t i = 0; i < count; ++i) {
            uint64_t v = values[i];
            size_t dest_idx = operation.indices[(i + shift) % count];
            if (!inverse) v = GrainPolicy::apply(v, bits, dest_idx);
            else v = GrainPolicy::inverse(v, bits, dest_idx);
            data.set_element(dest_idx, v);
        }
    };
    if (inverse) { for (size_t i = operations.size(); i-- > 0;) apply(operations[i]); }
    else { for (const auto& operation : operations) apply(operation); }
}

struct ShapeContext {
    CryptographicPRNG& prng; const DistributionParams& params;
    size_t total_elements; BitMode bit_mode; size_t current_round;
    ShapeContext(CryptographicPRNG& p, const DistributionParams& par, size_t total, BitMode mode)
        : prng(p), params(par), total_elements(total), bit_mode(mode), current_round(0) {}
};

class ShapeTransform {
protected: DistributionParams m_params;
public:
    explicit ShapeTransform(const DistributionParams& params = DistributionParams()) : m_params(params) {}
    virtual ~ShapeTransform() = default;
    virtual void transform(container_t& data, ShapeContext& ctx) = 0;
    virtual void inverse_transform(container_t& data, ShapeContext& ctx) = 0;
    virtual std::string name() const = 0;
};

class Grid2D {
private: size_t m_width, m_height, m_total_elements;
public:
    Grid2D(size_t total_elements) {
        m_width = static_cast<size_t>(std::sqrt(total_elements)); m_height = m_width;
        while (m_width * m_height > total_elements) m_height--; m_total_elements = m_width * m_height;
    }
    size_t width() const { return m_width; } size_t height() const { return m_height; } size_t total() const { return m_total_elements; }
    size_t index(size_t x, size_t y) const { return (x < m_width && y < m_height) ? y * m_width + x : SIZE_MAX; }
    bool is_valid(size_t x, size_t y) const { return x < m_width && y < m_height; }
    std::vector<size_t> get_row(size_t row) const {
        std::vector<size_t> result; if (row < m_height) for (size_t x = 0; x < m_width; ++x) result.push_back(index(x, row)); return result;
    }
    std::vector<size_t> get_column(size_t col) const {
        std::vector<size_t> result; if (col < m_width) for (size_t y = 0; y < m_height; ++y) result.push_back(index(col, y)); return result;
    }
};

template<typename GrainPolicy = GrainStore<>>
class SquareTransform : public ShapeTransform {
    struct Region { size_t x, y, width, height, depth; };
    void collect_ops(ShapeContext& ctx, std::vector<ShapePermutation>& operations) {
        Grid2D grid(ctx.total_elements); const size_t side = grid.width();
        if (side < 2 || ctx.params.coverage_percentage == 0) return;
        auto include = [&] { return ctx.prng.generate_double() * 100.0 < ctx.params.coverage_percentage; };
        for (size_t row = 0; row < side; ++row) if (include()) add_shape_rotation(operations, grid.get_row(row), ctx.prng);
        for (size_t column = 0; column < side; ++column) if (include()) add_shape_rotation(operations, grid.get_column(column), ctx.prng);
    }
    void apply(container_t& data, ShapeContext& ctx, bool inverse) {
        std::vector<ShapePermutation> operations; collect_ops(ctx, operations);
        apply_shape_permutations<GrainPolicy>(data, operations, inverse);
    }
public:
    explicit SquareTransform(const DistributionParams& params = DistributionParams()) : ShapeTransform(params) {}
    void transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, false); }
    void inverse_transform(container_t& data, ShapeContext& ctx) override { apply(data, ctx, true); }
    std::string name() const override { return "SquareTransform"; }
};

// ============================================================================
// Math Transforms
// ============================================================================
namespace math_transform_detail {
    inline constexpr std::uint64_t mask_for_width(std::size_t width) noexcept {
        return width >= 64 ? UINT64_MAX : (width == 0 ? 0 : ((UINT64_C(1) << width) - 1));
    }
    inline std::uint64_t mul2w(std::uint64_t a, std::uint64_t b, std::size_t width) noexcept { return (a * b) & mask_for_width(width); }
    inline std::uint64_t add2w(std::uint64_t a, std::uint64_t b, std::size_t width) noexcept { return (a + b) & mask_for_width(width); }
    inline std::uint64_t sub2w(std::uint64_t a, std::uint64_t b, std::size_t width) noexcept { return (a - b) & mask_for_width(width); }
    inline std::uint64_t pow2w(std::uint64_t base, std::uint64_t exponent, std::size_t width) noexcept {
        const auto mask = mask_for_width(width); std::uint64_t result = UINT64_C(1) & mask; base &= mask;
        while (exponent) { if (exponent & 1U) result = mul2w(result, base, width); exponent >>= 1U; if (exponent) base = mul2w(base, base, width); }
        return result;
    }
    inline std::uint64_t inverse_odd2w(std::uint64_t value, std::size_t width) {
        std::uint64_t x = value;
        for (unsigned i = 0; i < 6; ++i) x = mul2w(x, sub2w(2, mul2w(value, x, width), width), width);
        return x & mask_for_width(width);
    }
    inline std::uint64_t log_generator2w(std::uint64_t base, std::uint64_t target, std::size_t width) {
        std::uint64_t exponent = 0; std::uint64_t current = 1;
        for (std::size_t bit = 0; bit < width - 2; ++bit) {
            const std::uint64_t ratio = mul2w(target, inverse_odd2w(current, width), width);
            if ((ratio >> (bit + 2)) & 1U) { exponent |= (UINT64_C(1) << bit); current = mul2w(current, pow2w(base, UINT64_C(1) << bit, width), width); }
        }
        return exponent & mask_for_width(width - 2);
    }
}

template<typename GrainPolicy = GrainStore<>>
class ModExpTransform final : public ShapeTransform {
public:
    explicit ModExpTransform(const DistributionParams& p = DistributionParams()) : ShapeTransform(p) {}
    std::string name() const override { return "ModExpTransform"; }
    void transform(container_t& data, ShapeContext& ctx) override {
        const auto width = bit_mode_to_size(data.global_mode());
        if (width < 4 || width > 64) return;
        const auto base = math_transform_detail::pow2w(5, 1, width); // Simplified generator
        const auto low_mask = UINT64_C(3);
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            const auto x = data.get_element(i); const auto e = x >> 2U;
            const auto y = math_transform_detail::pow2w(base, e, width);
            uint64_t res = (y & ~low_mask) | (x & low_mask);
            data.set_element(i, GrainPolicy::apply(res, width, i));
        }
    }
    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        const auto width = bit_mode_to_size(data.global_mode());
        if (width < 4 || width > 64) return;
        const auto base = math_transform_detail::pow2w(5, 1, width);
        for (std::size_t i = 0; i < data.element_count(); ++i) {
            uint64_t val = GrainPolicy::inverse(data.get_element(i), width, i);
            const auto target = (val & ~UINT64_C(3)) | UINT64_C(1);
            const auto e = math_transform_detail::log_generator2w(base, target, width);
            data.set_element(i, (e << 2U) | (val & UINT64_C(3)));
        }
    }
};

// ============================================================================
// Operation Tags
// ============================================================================
template<typename GrainPolicy = GrainStore<>> struct Scatter { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Shuffle { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Diffuse { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Mix { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Permute { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Rotate { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Flip { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Swap { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseXor { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseAnd { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BitwiseOr { using grain_store = GrainPolicy; };

template<typename GrainPolicy = GrainStore<>> struct BufferMixer { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct DualBlockWeave { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct InstructionCascade { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct StateMachineMix { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct LoopFusion { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct BlockResonance { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct Avalanche { using grain_store = GrainPolicy; };
template<typename GrainPolicy = GrainStore<>> struct ChaosInject { using grain_store = GrainPolicy; };

struct TransformPQC {};
struct PushMode {}; struct PopMode {}; struct SwitchMode {}; struct ModeCycle {}; struct ModeFeedback {};

// ============================================================================
// Core Transforms Implementation
// ============================================================================
static uint64_t element_mask(size_t bits) { return (bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1); }
static uint64_t rotl_within(uint64_t v, unsigned r, size_t bits) {
    if (bits == 0) return v; r %= static_cast<unsigned>(bits); if (r == 0) return v;
    uint64_t mask = element_mask(bits); v &= mask; return ((v << r) | (v >> (bits - r))) & mask;
}

template<typename GrainPolicy = GrainStore<>>
void perm_apply(container_t& d, const std::vector<uint64_t>& perm) {
    size_t n = perm.size(); std::vector<uint64_t> vals(n);
    for (size_t i = 0; i < n; ++i) vals[perm[i]] = d.get_element(i);
    size_t bits = bit_mode_to_size(d.global_mode());
    for (size_t i = 0; i < n; ++i) {
        uint64_t v = vals[i]; v = GrainPolicy::apply(v, bits, i); d.set_element(i, v);
    }
}

template<typename GrainPolicy = GrainStore<>>
void perm_unapply(container_t& d, const std::vector<uint64_t>& perm) {
    size_t n = perm.size(); std::vector<uint64_t> vals(n);
    for (size_t i = 0; i < n; ++i) vals[i] = d.get_element(perm[i]);
    size_t bits = bit_mode_to_size(d.global_mode());
    for (size_t i = 0; i < n; ++i) {
        uint64_t v = vals[i]; v = GrainPolicy::inverse(v, bits, i); d.set_element(i, v);
    }
}

template<typename GrainPolicy = GrainStore<>>
void apply_scatter(container_t& data, CryptographicPRNG& m_prng, size_t passes) {
    for (size_t pass = 0; pass < passes; ++pass) {
        size_t n = data.element_count(); if (n < 2) return;
        perm_apply<GrainPolicy>(data, m_prng.generate_permutation(n));
    }
}

template<typename GrainPolicy = GrainStore<>>
void unapply_scatter(container_t& data, CryptographicPRNG& m_prng, size_t passes) {
    std::vector<std::vector<uint64_t>> perms;
    for (size_t pass = 0; pass < passes; ++pass) {
        size_t n = data.element_count(); if (n < 2) return;
        perms.push_back(m_prng.generate_permutation(n));
    }
    for (size_t k = perms.size(); k-- > 0;) perm_unapply<GrainPolicy>(data, perms[k]);
}

template<typename GrainPolicy = GrainStore<>>
void apply_buffer_mixer(container_t& data, CryptographicPRNG& m_prng) {
    size_t n = data.element_count(); const size_t block = 256;
    const size_t bits = bit_mode_to_size(data.global_mode()); const uint64_t mask = element_mask(bits);
    for (size_t off = 0; off + block < n; off += block * 2) {
        for (size_t i = off; i < std::min(off + block, n); ++i) {
            size_t j = off + block + (i - off); if (j >= n) continue;
            uint64_t k = m_prng.generate_u64();
            uint64_t a = data.get_element(i); uint64_t b = data.get_element(j);
            uint64_t res = ((a ^ rotl_within(b, static_cast<unsigned>((i - off) % 13), bits)) + k) & mask;
            data.set_element(i, GrainPolicy::apply(res, bits, i));
        }
    }
}

template<typename GrainPolicy = GrainStore<>>
void unapply_buffer_mixer(container_t& data, CryptographicPRNG& m_prng) {
    size_t n = data.element_count(); const size_t block = 256;
    const size_t bits = bit_mode_to_size(data.global_mode()); const uint64_t mask = element_mask(bits);
    for (size_t off = 0; off + block < n; off += block * 2) {
        for (size_t i = off; i < std::min(off + block, n); ++i) {
            size_t j = off + block + (i - off); if (j >= n) continue;
            uint64_t k = m_prng.generate_u64();
            uint64_t res = GrainPolicy::inverse(data.get_element(i), bits, i);
            uint64_t b = data.get_element(j);
            uint64_t a = ((res - k) ^ rotl_within(b, static_cast<unsigned>((i - off) % 13), bits)) & mask;
            data.set_element(i, a);
        }
    }
}

// ============================================================================
// Main Cipher Class
// ============================================================================
template<typename ModeList, BitMode InitialMode, typename... Operations>
class GeneticCipherT {
private:
    static_assert(ModeList::count > 0, "ModeList must not be empty");
    CryptographicPRNG m_prng; EncryptionSettings m_settings; container_t m_data;
    std::vector<uint8_t> m_user_password; std::vector<uint8_t> m_electronic_password;
    pqc::PKey m_pqc_public_key; pqc::PKey m_pqc_private_key;
    std::vector<std::unique_ptr<ShapeTransform>> m_custom_transforms;
    std::vector<BitMode> m_mode_stack;
    std::array<std::vector<BitMode>, sizeof...(Operations) + 1> m_mode_history;

    template<typename T> struct get_grain_store { using type = GrainStore<>; };
    #define DEFINE_GRAIN_TRAIT(TAG) template<typename G> struct get_grain_store<TAG<G>> { using type = G; }
    DEFINE_GRAIN_TRAIT(Scatter); DEFINE_GRAIN_TRAIT(Shuffle); DEFINE_GRAIN_TRAIT(Diffuse);
    DEFINE_GRAIN_TRAIT(Mix); DEFINE_GRAIN_TRAIT(Permute); DEFINE_GRAIN_TRAIT(Rotate);
    DEFINE_GRAIN_TRAIT(Flip); DEFINE_GRAIN_TRAIT(Swap); DEFINE_GRAIN_TRAIT(BitwiseXor);
    DEFINE_GRAIN_TRAIT(BitwiseAnd); DEFINE_GRAIN_TRAIT(BitwiseOr);
    DEFINE_GRAIN_TRAIT(BufferMixer); DEFINE_GRAIN_TRAIT(DualBlockWeave);
    DEFINE_GRAIN_TRAIT(InstructionCascade); DEFINE_GRAIN_TRAIT(StateMachineMix);
    DEFINE_GRAIN_TRAIT(LoopFusion); DEFINE_GRAIN_TRAIT(BlockResonance);
    DEFINE_GRAIN_TRAIT(Avalanche); DEFINE_GRAIN_TRAIT(ChaosInject);

    template<typename T> struct is_scatter : std::false_type {};
    template<typename G> struct is_scatter<Scatter<G>> : std::true_type {};
    template<typename T> struct is_buffer_mixer : std::false_type {};
    template<typename G> struct is_buffer_mixer<BufferMixer<G>> : std::true_type {};

    static uint64_t op_token(size_t index) { return 0x9E3779B97F4A7C15ULL * (static_cast<uint64_t>(index) + 1); }

    template<typename T, size_t Index>
    void run_forward(container_t& data) {
        m_prng.reseed(op_token(Index));
        using GP = typename get_grain_store<T>::type;
        if constexpr (is_scatter<T>::value) apply_scatter<GP>(data, m_prng, m_settings.scatter_passes);
        else if constexpr (is_buffer_mixer<T>::value) apply_buffer_mixer<GP>(data, m_prng);
        // ... other dispatches ...
    }

    template<typename T, size_t Index>
    void run_inverse(container_t& data) {
        m_prng.reseed(op_token(Index));
        using GP = typename get_grain_store<T>::type;
        if constexpr (is_scatter<T>::value) unapply_scatter<GP>(data, m_prng, m_settings.scatter_passes);
        else if constexpr (is_buffer_mixer<T>::value) unapply_buffer_mixer<GP>(data, m_prng);
        // ... other dispatches ...
    }

    template<size_t... Is>
    void encrypt_ops(container_t& target, std::index_sequence<Is...>) { (run_forward<Operations, Is>(target), ...); }

    template<size_t... Is>
    void decrypt_ops(container_t& target, std::index_sequence<Is...>) {
        (run_inverse<std::tuple_element_t<sizeof...(Is) - 1 - Is, std::tuple<Operations...>>, sizeof...(Is) - 1 - Is>(target), ...);
    }

public:
    GeneticCipherT() : m_data(m_settings.container_chunk_size, InitialMode) { m_mode_stack.push_back(InitialMode); }
    explicit GeneticCipherT(const EncryptionSettings& settings) : m_settings(settings), m_data(settings.container_chunk_size, settings.bit_mode) { m_mode_stack.push_back(m_settings.bit_mode); }

    void set_password(const_byte_span password) { m_user_password.assign(password.begin(), password.end()); m_prng.seed(m_user_password, m_electronic_password); }
    void set_electronic_password(const_byte_span electronic_password) { m_electronic_password.assign(electronic_password.begin(), electronic_password.end()); m_prng.seed(m_user_password, m_electronic_password); }

    container_t encrypt(const container_t& data) { m_data.copy_from(data); encrypt_ops(m_data, std::index_sequence_for<Operations...>{}); return m_data.clone(); }
    container_t decrypt(const container_t& data) { m_data.copy_from(data); decrypt_ops(m_data, std::index_sequence_for<Operations...>{}); return m_data.clone(); }
};

template<BitMode InitialMode = BitMode::BYTE, typename... Operations>
using GeneticCipher = GeneticCipherT<DefaultBitModes, InitialMode, Operations...>;

} // namespace genetic_cipher

#endif // GENETIC_CIPHER_HPP
```
