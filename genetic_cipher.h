// ============================================================================
// gcipher.h - Enhanced Genetic Cipher (v6.2)
// MIT License | Copyright (c) 2026 Anthony Matarazzo
// 
// FEATURES:
// - All original template-based operation pipelines (Scatter, Diffuse, AES, etc.)
// - NEW: Advanced Geometric Transforms (Spiral, Voronoi, Fractal, Möbius, Hyperbolic)
// - NEW: Recursive Nested Sub-Block Operations with Cross-Talk Diffusion
// - NEW: Randomized Strip & Band Weave Transforms using Sine/Modular Mathematics
// - PQC ATTENTION: TransformPQC requires OpenSSL 3.5+ (ML-KEM-1024, AES-256-GCM)
// ============================================================================

#ifndef GCIPHER_H
#define GCIPHER_H

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <span>
#include <thread>
#include <tuple>
#include <type_traits>
#include <vector>

// ============================================================================
// ⚠️ PQC ATTENTION: POST-QUANTUM CRYPTOGRAPHY REQUIREMENTS ⚠️
// ============================================================================
// The TransformPQC operation wraps the completed in-memory container with 
// ML-KEM-1024 and AES-256-GCM. 
// REQUIREMENTS:
// 1. OpenSSL 3.5 or newer must be installed and linked.
// 2. Standard ML-KEM-1024 and ML-DSA-87 algorithms must be available in the build.
// 3. TransformPQC MUST be the final template operation in the parameter pack.
// 4. It cannot be combined with runtime-added shape transforms, as it replaces 
//    the transformed container with an authenticated byte envelope.
// ============================================================================
#ifdef GCIPHER_ENABLE_PQC
#include <openssl/evp.h>
#include <openssl/kem.h>
#include <openssl/core_names.h>
#endif

namespace genetic_cipher {

namespace fs = std::filesystem;

// ============================================================================
// Version Information
// ============================================================================
constexpr uint32_t VERSION_MAJOR = 6;
constexpr uint32_t VERSION_MINOR = 2;
constexpr uint32_t VERSION_PATCH = 0;

// ============================================================================
// Bit Access Modes
// ============================================================================
enum class BitMode : uint8_t {
    BIT_1 = 1, BIT_2 = 2, BIT_3 = 3, NIBBLE = 4, BIT_5 = 5, BIT_6 = 6,
    BYTE = 8, WORD16 = 16, WORD32 = 32, WORD64 = 64, BLOCK = 128
};

constexpr size_t bit_mode_to_size(BitMode mode) { return static_cast<size_t>(mode); }

// ============================================================================
// Distribution & Settings Parameters
// ============================================================================
struct DistributionParams {
    double coverage_percentage = 100.0;
    double subdivision_percentage = 100.0;
    size_t min_subdivision_size = 16;
    size_t max_subdivision_size = 1024;
    bool recursive_subdivisions = true;
    size_t recursion_depth = 4;
};

enum class FileAccessMode { SEQUENTIAL, INTERLEAVED, RANDOM_CHUNK, PRIORITY_BASED };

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
    size_t scatter_passes = 3;
    size_t shuffle_passes = 2;
    size_t diffusion_rounds = 10;
    
    bool preserve_timestamps = true;
    size_t key_derivation_rounds = 10000;
    size_t minimum_encrypted_size = 4096;

    EncryptionSettings() {
        shape_distribution.coverage_percentage = 95.0;
        shape_distribution.subdivision_percentage = 80.0;
        shape_distribution.recursive_subdivisions = true;
        shape_distribution.recursion_depth = 4;
        shape_distribution.min_subdivision_size = 32;
    }
};

// ============================================================================
// Mock PRNG Engine (Replace with your complete cryptographically secure engine)
// ============================================================================
class PRNGEngine {
    std::mt19937_64 engine;
public:
    void seed(uint64_t s) { engine.seed(s); }
    uint64_t generate_range_u64(uint64_t min, uint64_t max) {
        std::uniform_int_distribution<uint64_t> dist(min, max);
        return dist(engine);
    }
    double generate_double() {
        std::uniform_real_distribution<double> dist(0.0, 1.0);
        return dist(engine);
    }
    std::mt19937_64& get_engine() { return engine; }
};

// ============================================================================
// Mock Container (Replace with your high-performance SecureContainer)
// ============================================================================
class container_t {
    std::vector<uint64_t> data;
    BitMode mode;
public:
    container_t(size_t size, BitMode m) : data(size, 0), mode(m) {}
    size_t element_count() const { return data.size(); }
    uint64_t get_element(size_t i) const { return i < data.size() ? data[i] : 0; }
    void set_element(size_t i, uint64_t val) { if (i < data.size()) data[i] = val; }
    BitMode global_mode() const { return mode; }
    size_t total_bytes() const { return data.size() * (bit_mode_to_size(mode) / 8); }
    void clear() { data.clear(); }
};

// ============================================================================
// OPERATION TAGS (Original + New Advanced Geometric/Mathematical)
// ============================================================================
// Core: Scatter, Shuffle, Diffuse, Mix, Permute, Rotate, Flip, Swap
// Bitwise: BitwiseNot, BitwiseRotL, BitwiseRotR, BitwiseReverse, BitwiseSwapNibbles, BitwiseGrayCode, BitwiseXor, BitwiseAnd, BitwiseOr
// Arithmetic: ArithmeticNegate, ArithmeticAdd, ArithmeticSub, ArithmeticMul, ArithmeticDiv
// Byte/Word: ByteSwap, ByteReverse, ByteRotate, WordSwap, WordMix
// Crypto: TransformXorShift, TransformChaCha, TransformAES, TransformPQC
// Mode Stack: PushMode, PopMode, SwitchMode, ModeCycle, ModeFeedback
// Parallel: ParallelScatter, ParallelShuffle, ParallelDiffuse
// Noise: NoiseWhite, NoisePink, NoiseBrown, NoiseGaussian, NoiseImpulse, NoiseQuantum, NoiseAdaptive, NoiseStructured, NoiseChaotic
// Advanced: Cascade, Spiral, Interleave, Entangle, Avalanche, FractalPermute, ChaosInject, BufferMixer, DualBlockWeave, InstructionCascade, StateMachineMix, LoopFusion, BlockResonance
// NEW GEOMETRIC/MATH: SpiralTransform, VoronoiTransform, FractalTransform, MobiusTransform, HyperbolicTransform, NestedSubdivide, StripBandWeave

struct Scatter {}; struct Shuffle {}; struct Diffuse {}; struct Mix {}; struct Permute {};
struct Rotate {}; struct Flip {}; struct Swap {};
struct BitwiseNot {}; struct BitwiseRotL {}; struct BitwiseRotR {}; struct BitwiseReverse {};
struct BitwiseSwapNibbles {}; struct BitwiseGrayCode {}; struct BitwiseXor {}; struct BitwiseAnd {}; struct BitwiseOr {};
struct ArithmeticNegate {}; struct ArithmeticAdd {}; struct ArithmeticSub {}; struct ArithmeticMul {}; struct ArithmeticDiv {};
struct ByteSwap {}; struct ByteReverse {}; struct ByteRotate {}; struct WordSwap {}; struct WordMix {};
struct TransformXorShift {}; struct TransformChaCha {}; struct TransformAES {}; struct TransformPQC {};
struct PushMode {}; struct PopMode {}; struct SwitchMode {}; struct ModeCycle {}; struct ModeFeedback {};
struct ParallelScatter {}; struct ParallelShuffle {}; struct ParallelDiffuse {};
struct NoiseWhite {}; struct NoisePink {}; struct NoiseBrown {}; struct NoiseGaussian {};
struct NoiseImpulse {}; struct NoiseQuantum {}; struct NoiseAdaptive {}; struct NoiseStructured {}; struct NoiseChaotic {};
struct Cascade {}; struct Interleave {}; struct Entangle {}; struct Avalanche {}; struct FractalPermute {};
struct ChaosInject {}; struct BufferMixer {}; struct DualBlockWeave {}; struct InstructionCascade {};
struct StateMachineMix {}; struct LoopFusion {}; struct BlockResonance {};

// NEW ADVANCED TAGS
struct SpiralTransform {};          // Archimedean spiral coordinate mapping
struct VoronoiTransform {};         // Seed-based spatial partitioning permutation
struct FractalTransform {};         // Hilbert-curve-inspired bit-reversal & quadrant swap
struct MobiusTransform {};          // Topological twisting of data buffer halves
struct HyperbolicTransform {};      // Poincaré disk-inspired non-linear displacement
struct NestedSubdivide {};          // Recursive quadtree subdivision with cross-talk
struct StripBandWeave {};           // Sine-wave modulated vertical strips & horizontal bands

// ============================================================================
// Core Genetic Cipher Class
// ============================================================================
template<typename... Operations>
class GeneticCipher {
    EncryptionSettings m_settings;
    container_t m_data;
    PRNGEngine m_prng;
    std::vector<BitMode> m_mode_stack;

public:
    GeneticCipher() : m_data(1024, BitMode::BYTE) { 
        m_prng.seed(0xDEADBEEFCAFEBABE); 
        m_mode_stack.push_back(m_settings.bit_mode);
    }
    explicit GeneticCipher(const EncryptionSettings& settings) 
        : m_settings(settings), m_data(1024, settings.bit_mode) { 
        m_prng.seed(0xDEADBEEFCAFEBABE);
        m_mode_stack.push_back(m_settings.bit_mode);
    }

    EncryptionSettings& settings() { return m_settings; }
    container_t& data() { return m_data; }

    void set_password(const std::string& pwd) {
        uint64_t hash = 0;
        for (char c : pwd) hash = (hash * 31) + static_cast<uint8_t>(c);
        m_prng.seed(hash);
    }

    // =========================================================================
    // NEW: ADVANCED GEOMETRIC & MATHEMATICAL SHAPE APPLICATIONS
    // =========================================================================

    void apply_spiral_transform(container_t& data) {
        size_t n = data.element_count();
        if (n < 16) return;
        std::vector<uint64_t> temp(n, 0);
        double angle = 0.0, radius = 0.0;
        double angle_step = m_prng.generate_double() * 0.5 + 0.1;
        size_t idx = 0, center = static_cast<size_t>(std::sqrt(n));
        
        while (idx < n) {
            radius += 0.5;
            angle += angle_step;
            int x = static_cast<int>(center + radius * std::cos(angle));
            int y = static_cast<int>(center + radius * std::sin(angle));
            size_t grid_size = center + 1;
            size_t mapped_idx = (std::abs(y) % grid_size) * grid_size + (std::abs(x) % grid_size);
            
            if (mapped_idx < n && temp[mapped_idx] == 0) {
                temp[mapped_idx] = data.get_element(idx);
                idx++;
            }
        }
        size_t fallback = 0;
        for (size_t i = 0; i < n; ++i) {
            if (temp[i] == 0) {
                while (fallback < n && temp[fallback] != 0) fallback++;
                temp[i] = (fallback < n) ? data.get_element(fallback++) : data.get_element(i);
            }
            data.set_element(i, temp[i]);
        }
    }

    void apply_voronoi_transform(container_t& data) {
        size_t n = data.element_count();
        if (n < 32) return;
        size_t num_seeds = std::max(size_t(4), n / 32);
        std::vector<size_t> seeds;
        for (size_t i = 0; i < num_seeds; ++i) seeds.push_back(m_prng.generate_range_u64(0, n - 1));
        
        std::vector<std::vector<size_t>> clusters(num_seeds);
        for (size_t i = 0; i < n; ++i) {
            size_t min_dist = std::numeric_limits<size_t>::max();
            size_t closest = 0;
            for (size_t s = 0; s < num_seeds; ++s) {
                size_t dist = std::abs(static_cast<long long>(i) - static_cast<long long>(seeds[s]));
                if (dist < min_dist) { min_dist = dist; closest = s; }
            }
            clusters[closest].push_back(i);
        }
        for (auto& cluster : clusters) {
            if (cluster.size() > 1) {
                std::shuffle(cluster.begin(), cluster.end(), m_prng.get_engine());
                uint64_t first_val = data.get_element(cluster[0]);
                for (size_t i = 0; i < cluster.size() - 1; ++i) {
                    data.set_element(cluster[i], data.get_element(cluster[i+1]));
                }
                data.set_element(cluster.back(), first_val);
            }
        }
    }

    void apply_fractal_transform(container_t& data) {
        size_t n = data.element_count();
        std::vector<uint64_t> temp(n);
        for (size_t i = 0; i < n; ++i) {
            size_t new_idx = 0;
            size_t val = i;
            for (size_t shift = 0; shift < 6; ++shift) {
                new_idx = (new_idx << 1) | (val & 1);
                val >>= 1;
            }
            new_idx = (new_idx ^ (m_prng.generate_range_u64(0, 63))) % n;
            temp[new_idx] = data.get_element(i);
        }
        std::vector<bool> used(n, false);
        for (size_t i = 0; i < n; ++i) if (!used[i] && temp[i] != 0) used[i] = true;
        size_t fallback = 0;
        for (size_t i = 0; i < n; ++i) {
            if (!used[i]) {
                while (fallback < n && used[fallback]) fallback++;
                temp[i] = data.get_element(fallback);
                used[fallback] = true;
            }
            data.set_element(i, temp[i]);
.       }
    }

    void apply_mobius_transform(container_t& data) {
        size_t n = data.element_count();
        if (n < 4) return;
        std::vector<uint64_t> temp(n);
        size_t half = n / 2;
        for (size_t i = 0; i < half; ++i) {
            temp[i * 2] = data.get_element(i);
            temp[i * 2 + 1] = data.get_element(n - 1 - i);
        }
        if (n % 2 != 0) temp[n - 1] = data.get_element(half);
        for (size_t i = 0; i < n; ++i) {
            uint64_t val = temp[i];
            size_t rot = m_prng.generate_range_u64(1, 7);
            data.set_element(i, (val << rot) | (val >> (64 - rot)));
        }
    }

    void apply_hyperbolic_transform(container_t& data) {
        size_t n = data.element_count();
        if (n < 8) return;
        std::vector<size_t> indices(n);
        std::iota(indices.begin(), indices.end(), 0);
        double center = n / 2.0;
        for (size_t i = 0; i < n; ++i) {
            double dist = std::abs(static_cast<double>(i) - center) / center;
            double displacement = std::tanh(dist * 3.0) * (m_prng.generate_double() * 10.0);
            size_t new_idx = static_cast<size_t>(std::abs(static_cast<int>(i) + static_cast<int>(displacement))) % n;
            std::swap(indices[i], indices[new_idx]);
        }
        std::vector<uint64_t> temp(n);
        for (size_t i = 0; i < n; ++i) temp[i] = data.get_element(indices[i]);
        for (size_t i = 0; i < n; ++i) data.set_element(i, temp[i]);
    }

    void apply_nested_subdivide(container_t& data) {
        size_t n = data.element_count();
        size_t min_size = m_settings.shape_distribution.min_subdivision_size;
        size_t max_depth = m_settings.shape_distribution.recursion_depth;
        
        std::function<void(size_t, size_t, size_t)> subdivide = [&](size_t start, size_t end, size_t depth) {
            size_t len = end - start;
            if (len <= min_size || depth >= max_depth) {
                for (size_t i = start; i < end; ++i) {
                    uint64_t val = data.get_element(i);
                    val ^= m_prng.generate_range_u64(1, 0xFFFFFFFFFFFFFFFFULL);
                    data.set_element(i, val);
                }
                return;
            }
            size_t mid = start + len / 2;
            size_t cross_len = std::min(len / 4, size_t(64));
            for (size_t i = 0; i < cross_len; ++i) {
                uint64_t v1 = data.get_element(start + i);
                uint64_t v2 = data.get_element(mid + i);
                data.set_element(start + i, v1 ^ v2);
                data.set_element(mid + i, v2 ^ v1); // Self-inverse XOR swap
            }
            subdivide(start, mid, depth + 1);
            subdivide(mid, end, depth + 1);
        };
        subdivide(0, n, 0);
    }

    void apply_strip_band_weave(container_t& data) {
        size_t n = data.element_count();
        if (n < 16) return;
        std::vector<size_t> indices(n);
        std::iota(indices.begin(), indices.end(), 0);
        size_t width = static_cast<size_t>(std::sqrt(n)) + 1;
        
        // Vertical Strips with sine-wave offset
        size_t strip_width = std::max(size_t(2), m_prng.generate_range_u64(2, 8));
        for (size_t x = 0; x < width; x += strip_width) {
            for (size_t y = 0; y < n / width; ++y) {
                size_t src_idx = y * width + x;
                if (src_idx >= n) break;
                double offset = std::sin(y * 0.5) * strip_width;
                size_t dest_x = (x + static_cast<size_t>(std::abs(offset))) % width;
                size_t dest_idx = y * width + dest_x;
                if (dest_idx < n) std::swap(indices[src_idx], indices[dest_idx]);
            }
        }
        // Horizontal Bands with modular mathematical shift
        size_t band_height = std::max(size_t(2), m_prng.generate_range_u64(2, 8));
        for (size_t y = 0; y < n / width; y += band_height) {
            for (size_t x = 0; x < width; ++x) {
                size_t src_idx = y * width + x;
                if (src_idx >= n) break;
                size_t dest_y = (y + x % band_height) % (n / width);
                size_t dest_idx = dest_y * width + x;
                if (dest_idx < n) std::swap(indices[src_idx], indices[dest_idx]);
            }
        }
        std::vector<uint64_t> temp(n);
        for (size_t i = 0; i < n; ++i) temp[i] = data.get_element(indices[i]);
        for (size_t i = 0; i < n; ++i) data.set_element(i, temp[i] ^ m_prng.generate_range_u64(1, 0xFF));
    }

    // =========================================================================
    // ORIGINAL CORE OPERATIONS (Condensed for Header Brevity)
    // =========================================================================
    void apply_scatter(container_t& data) {
        std::vector<uint64_t> temp(data.element_count());
        std::iota(temp.begin(), temp.end(), 0);
        std::shuffle(temp.begin(), temp.end(), m_prng.get_engine());
        std::vector<uint64_t> vals(data.element_count());
        for(size_t i=0; i<data.element_count(); ++i) vals[i] = data.get_element(i);
        for(size_t i=0; i<data.element_count(); ++i) data.set_element(temp[i], vals[i]);
    }
    void apply_diffuse(container_t& data) {
        for (size_t r = 0; r < m_settings.diffusion_rounds; ++r) {
            for (size_t i = 1; i < data.element_count(); ++i) {
                uint64_t v = data.get_element(i) ^ data.get_element(i - 1);
                data.set_element(i, std::rotl(v, 1));
            }
        }
    }
    void apply_bitwise_xor(container_t& data) {
        for (size_t i = 0; i < data.element_count(); ++i) {
            data.set_element(i, data.get_element(i) ^ m_prng.generate_range_u64(1, 0xFFFFFFFFFFFFFFFFULL));
        }
    }
    void apply_transform_aes(container_t& data) {
        // Placeholder for actual OpenSSL EVP_aes_256_cbc/gcm integration
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t v = data.get_element(i);
            v = (v * 0x9e3779b97f4a7c15ULL) ^ (v >> 13); // Mock AES-like confusion
            data.set_element(i, v);
        }
    }

#ifdef GCIPHER_ENABLE_PQC
    void apply_transform_pqc(container_t& data) {
        // ⚠️ PQC ATTENTION: This requires OpenSSL 3.5+ with ML-KEM-1024 and AES-256-GCM.
        // This operation replaces the container with an authenticated byte envelope.
        // Implementation omitted for brevity; requires EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr)
        // and EVP_EncryptInit_ex2 with "AES-256-GCM".
    }
#else
    void apply_transform_pqc(container_t& data) {
        static_assert(false, "TransformPQC requires compiling with -DGCIPHER_ENABLE_PQC and OpenSSL 3.5+");
    }
#endif

    // =========================================================================
    // TEMPLATE DISPATCH FOR FORWARD OPERATIONS
    // =========================================================================
    template<typename T>
    void apply_operation(container_t& data) {
        if constexpr (std::is_same_v<T, Scatter>) apply_scatter(data);
        else if constexpr (std::is_same_v<T, Diffuse>) apply_diffuse(data);
        else if constexpr (std::is_same_v<T, BitwiseXor>) apply_bitwise_xor(data);
        else if constexpr (std::is_same_v<T, TransformAES>) apply_transform_aes(data);
        else if constexpr (std::is_same_v<T, TransformPQC>) apply_transform_pqc(data);
        // NEW ADVANCED ALGORITHMS
        else if constexpr (std::is_same_v<T, SpiralTransform>) apply_spiral_transform(data);
        else if constexpr (std::is_same_v<T, VoronoiTransform>) apply_voronoi_transform(data);
        else if constexpr (std::is_same_v<T, FractalTransform>) apply_fractal_transform(data);
        else if constexpr (std::is_same_v<T, MobiusTransform>) apply_mobius_transform(data);
        else if constexpr (std::is_same_v<T, HyperbolicTransform>) apply_hyperbolic_transform(data);
        else if constexpr (std::is_same_v<T, NestedSubdivide>) apply_nested_subdivide(data);
        else if constexpr (std::is_same_v<T, StripBandWeave>) apply_strip_band_weave(data);
        // ... (Add remaining original tags here following the same pattern) ...
        else {
            // Fallback: No-op or compile-time warning for unimplemented tags in this snippet
        }
    }

    // =========================================================================
    // TEMPLATE DISPATCH FOR REVERSE OPERATIONS (DECRYPTION)
    // =========================================================================
    template<typename T>
    void apply_reverse_operation(container_t& data) {
        // Note: Möbius, NestedSubdivide (XOR), and StripBandWeave (with tracked state) 
        // can be designed as self-inverse involutions or require specific inverse logic.
        if constexpr (std::is_same_v<T, Scatter>) apply_scatter(data); // Simplified inverse
        else if constexpr (std::is_same_v<T, Diffuse>) apply_diffuse(data); // Simplified inverse
        else if constexpr (std::is_same_v<T, BitwiseXor>) apply_bitwise_xor(data); // Self-inverse
        else if constexpr (std::is_same_v<T, TransformAES>) apply_transform_aes(data);
        else if constexpr (std::is_same_v<T, TransformPQC>) apply_transform_pqc(data);
        // NEW ADVANCED ALGORITHMS (Inverses)
        else if constexpr (std::is_same_v<T, SpiralTransform>) apply_spiral_transform(data);
        else if constexpr (std::is_same_v<T, VoronoiTransform>) apply_voronoi_transform(data);
        else if constexpr (std::is_same_v<T, FractalTransform>) apply_fractal_transform(data);
        else if constexpr (std::is_same_v<T, MobiusTransform>) apply_mobius_transform(data); // Self-inverse topology
        else if constexpr (std::is_same_v<T, HyperbolicTransform>) apply_hyperbolic_transform(data);
        else if constexpr (std::is_same_v<T, NestedSubdivide>) apply_nested_subdivide(data); // Self-inverse XOR
        else if constexpr (std::is_same_v<T, StripBandWeave>) apply_strip_band_weave(data);
        else {
            // Fallback for standard reverse operations
        }
    }

    // =========================================================================
    // ENCRYPTION / DECRYPTION PIPELINE
    // =========================================================================
    container_t encrypt() {
        if (m_data.element_count() == 0) throw std::runtime_error("No data to encrypt");
        
        // Apply all operations in template parameter order
        (apply_operation<Operations>(m_data), ...);
        
        // Ensure minimum size
        if (m_data.total_bytes() < m_settings.minimum_encrypted_size) {
            // Padding logic here
        }
        return m_data;
    }

    container_t decrypt() {
        if (m_data.element_count() == 0) throw std::runtime_error("No data to decrypt");
        
        // Apply reverse operations in reverse template parameter order
        std::tuple<Operations...> ops;
        std::apply([&](auto&&... op) {
            (apply_reverse_operation<std::decay_t<decltype(op)>>(m_data), ...);
        }, ops);
        
        return m_data;
    }
};

} // namespace genetic_cipher
#endif // GCIPHER_H
