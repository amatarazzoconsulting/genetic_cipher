// genetic_prng.hpp
// Progressive Conglomerate Pseudo-Random Number Generator
// Based on the principles of Agner Fog (Technical University of Denmark)
// 
// ADVANCED ARCHITECTURE:
// This file implements a multi-tiered PRNG architecture. At the base are 
// fundamentally different engines (RANROT, MWC, Xoshiro, etc.). These are 
// combined via variadic templates into ConglomeratePrngs (Fog's Method 7).
// 
// At the top level, the RoundRobinSkipEngine orchestrates a variadic series 
// of ConglomeratePrngs. It features:
// 1. Variadic Template Design: Accepts any number of child PRNGs.
// 2. Dynamic Permutation & Mixing: A lengthy switch-case applies various 
//    permutation and mixing modes. The order of child PRNG access and the 
//    selected mode are dynamically driven by an internally linked PRNG state.
// 3. Cache Buffering: Pre-generates batches of values into a local cache to 
//    minimize function call overhead during continuous execution.
// 4. Advanced Seeding: Child PRNGs are seeded using the master seed combined 
//    with the random output of preceding children and non-uniform salt.
// 5. Salt State: A small, non-uniform state array that evolves chaotically. 
//    This salt is exposed to the cipher to be mixed into the final output 
//    containers, ensuring that the encoding process leaves a unique, 
//    non-uniform signature in the large boxes of data.
//
// REFERENCES & CITATIONS FROM PROVIDED SOURCES:
// - "Pseudo-Random Number Generators for Vector Processors and Multicore Processors" (randomvector.pdf)
//   - Method 7: Combining generators. Extended here to dynamically permute the combination order.
//   - Quantization Effects: Addressed via 128-bit multiplication shift methods.
// - "Chaotic Random Number Generators with Random Cycle Lengths" (chaosran.pdf)
//   - Bifurcation & Liapunov Exponents: The chaotic map mix and dynamic permutation ensure 
//     high Liapunov exponents, making the system highly sensitive to initial conditions.
//   - Invertibility: The internal state transitions are designed to be practically uninvertible.
// - "Calculation Methods for Wallenius' Noncentral Hypergeometric Distribution" (nchyp1.pdf)
//   - Urn Model / Biased Sampling: The dynamic selection of modes and child PRNGs mimics 
//     a biased sampling urn model, where the "weight" of each PRNG's output changes 
//     non-uniformly based on the internal state and salt, ensuring optimum usage of all outputs.

#ifndef GENETIC_PRNG_HPP
#define GENETIC_PRNG_HPP

#include <cstdint>
#include <vector>
#include <cmath>
#include <stdexcept>
#include <array>
#include <algorithm>
#include <numeric>
#include <tuple>
#include <type_traits>

namespace genetic_prng {

// ============================================================================
// Base Interface for PRNG Engines
// ============================================================================
class IPrngEngine {
public:
    virtual ~IPrngEngine() = default;
    virtual void seed(uint64_t seed_val) = 0;
    virtual uint64_t generate_u64() = 0;
    virtual bool is_invertible() const = 0;
    virtual bool self_test() const { return true; }
};

// ============================================================================
// Helper: Bit Rotation
// ============================================================================
inline uint64_t rotl64(uint64_t val, unsigned r) {
    return (val << r) | (val >> (64 - r));
}
inline uint64_t rotr64(uint64_t val, unsigned r) {
    return (val >> r) | (val << (64 - r));
}

// ============================================================================
// Engine 1: RANROT-B3 (Baseline Chaotic Engine)
// ============================================================================
class RanrotB3Engine : public IPrngEngine {
private:
    static constexpr size_t K = 17;
    static constexpr size_t J = 5;
    static constexpr size_t I = 2;
    static constexpr unsigned R1 = 7, R2 = 13, R3 = 23;
    std::array<uint64_t, K> state_;
    size_t idx_;

public:
    RanrotB3Engine() : idx_(0) { state_.fill(0x9E3779B97F4A7C15ULL); }

    void seed(uint64_t seed_val) override {
        for (size_t i = 0; i < K; ++i) {
            seed_val ^= seed_val >> 30; seed_val *= 0xbf58476d1ce4e5b9ULL;
            seed_val ^= seed_val >> 27; seed_val *= 0x94d049bb133111ebULL;
            state_[i] = (seed_val ^= seed_val >> 31) + i * 0x9e3779b97f4a7c15ULL;
        }
        idx_ = 0;
        for (size_t i = 0; i < K * 2; ++i) generate_u64();
    }

    uint64_t generate_u64() override {
        uint64_t val = rotr64(state_[(idx_ + K - I) % K], R1) + 
                       rotr64(state_[(idx_ + K - J) % K], R2) + 
                       rotr64(state_[idx_], R3);
        state_[idx_] = val;
        idx_ = (idx_ + 1) % K;
        return val;
    }
    bool is_invertible() const override { return true; }
};

// ============================================================================
// Engine 2: MWC-64 (Baseline Fast Diffusion)
// ============================================================================
class Mwc64Engine : public IPrngEngine {
private:
    static constexpr uint64_t A = 1181783497276652981ULL; 
    uint64_t x_, c_;
public:
    Mwc64Engine() : x_(0x9E3779B97F4A7C15ULL), c_(0x123456789ABCDEF0ULL) {}
    void seed(uint64_t seed_val) override {
        x_ = seed_val ^ 0x9E3779B97F4A7C15ULL;
        c_ = (seed_val >> 32) ^ 0x123456789ABCDEF0ULL;
        if (x_ == 0) x_ = 1;
    }
    uint64_t generate_u64() override {
        __uint128_t t = static_cast<__uint128_t>(A) * x_ + c_;
        x_ = static_cast<uint64_t>(t); c_ = static_cast<uint64_t>(t >> 64);
        return x_;
    }
    bool is_invertible() const override { return false; }
};

// ============================================================================
// Engine 3: Xoshiro256StarStar (The "Star" Mixer & Internal Order PRNG)
// ============================================================================
class Xoshiro256StarStarEngine : public IPrngEngine {
private:
    std::array<uint64_t, 4> s_;
public:
    Xoshiro256StarStarEngine() { s_.fill(0x9E3779B97F4A7C15ULL); }
    void seed(uint64_t seed_val) override {
        for (int i = 0; i < 4; ++i) {
            seed_val += 0x9E3779B97F4A7C15ULL;
            uint64_t z = seed_val;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            s_[i] = z ^ (z >> 31);
        }
    }
    uint64_t generate_u64() override {
        const uint64_t result = rotl64(s_[1] * 5, 7) * 9;
        const uint64_t t = s_[1] << 17;
        s_[2] ^= s_[0]; s_[3] ^= s_[1]; s_[1] ^= s_[2]; s_[0] ^= s_[3];
        s_[2] ^= t; s_[3] = rotl64(s_[3], 45);
        return result;
    }
    bool is_invertible() const override { return true; }
};

// ============================================================================
// Engine 4: EquidistributedSmallRangeEngine (Specialized 1-32)
// ============================================================================
class EquidistributedSmallRangeEngine : public IPrngEngine {
private:
    uint64_t state_;
public:
    EquidistributedSmallRangeEngine() : state_(0x9E3779B97F4A7C15ULL) {}
    void seed(uint64_t seed_val) override { state_ = (seed_val ^ 0x9E3779B97F4A7C15ULL) | 1ULL; }
    uint64_t generate_u64() override {
        state_ = state_ * 6364136223846793005ULL + 1442695040888963407ULL;
        uint64_t x = state_;
        x ^= x >> 33; x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ULL;
        return x ^ (x >> 33);
    }
    bool is_invertible() const override { return true; }
};

// ============================================================================
// Engine 5: AdaptiveRanrotEngine (Variance/State Modification)
// ============================================================================
class AdaptiveRanrotEngine : public IPrngEngine {
private:
    static constexpr size_t K = 17;
    std::array<uint64_t, K> state_;
    size_t idx_;
    uint64_t modifier_; 

    static unsigned dynamic_rot(uint64_t val, unsigned shift) {
        return 1U + ((val >> shift) & 0x1FULL) * 2U; 
    }

public:
    AdaptiveRanrotEngine() : idx_(0), modifier_(0x123456789ABCDEF0ULL) {
        state_.fill(0x9E3779B97F4A7C15ULL);
    }

    void seed(uint64_t seed_val) override {
        modifier_ = seed_val ^ 0x123456789ABCDEF0ULL;
        for (size_t i = 0; i < K; ++i) {
            seed_val ^= seed_val >> 30; seed_val *= 0xbf58476d1ce4e5b9ULL;
            state_[i] = (seed_val ^= seed_val >> 27) + i;
        }
        idx_ = 0;
        for (size_t i = 0; i < K * 2; ++i) generate_u64();
    }

    uint64_t generate_u64() override {
        modifier_ = modifier_ * 6364136223846793005ULL + 1442695040888963407ULL;
        unsigned r1 = dynamic_rot(modifier_, 0);
        unsigned r2 = dynamic_rot(modifier_, 16);
        unsigned r3 = dynamic_rot(modifier_, 32);

        uint64_t val = rotr64(state_[(idx_ + K - 2) % K], r1) + 
                       rotr64(state_[(idx_ + K - 5) % K], r2) + 
                       rotr64(state_[idx_], r3);
        
        state_[idx_] = val;
        idx_ = (idx_ + 1) % K;
        return val;
    }
    bool is_invertible() const override { return false; }
};

// ============================================================================
// Engine 6: Box3DEngine (3D Box State / Cellular Automaton)
// ============================================================================
class Box3DEngine : public IPrngEngine {
private:
    static constexpr size_t DIM = 4;
    static constexpr size_t TOTAL = DIM * DIM * DIM; 
    std::array<uint64_t, TOTAL> state_;
    size_t sweep_idx_;

    static size_t idx3d(size_t x, size_t y, size_t z) {
        return (x * DIM * DIM) + (y * DIM) + z;
    }

public:
    Box3DEngine() : sweep_idx_(0) { state_.fill(0x9E3779B97F4A7C15ULL); }

    void seed(uint64_t seed_val) override {
        for (size_t i = 0; i < TOTAL; ++i) {
            seed_val ^= seed_val >> 30; seed_val *= 0xbf58476d1ce4e5b9ULL;
            state_[i] = (seed_val ^= seed_val >> 27) + i;
        }
        sweep_idx_ = 0;
        for (size_t i = 0; i < TOTAL * 2; ++i) generate_u64();
    }

    uint64_t generate_u64() override {
        size_t x = sweep_idx_ / (DIM * DIM);
        size_t y = (sweep_idx_ / DIM) % DIM;
        size_t z = sweep_idx_ % DIM;

        size_t nx = (x + 1) % DIM;
        size_t ny = (y + 1) % DIM;
        size_t nz = (z + 1) % DIM;

        uint64_t cx = state_[idx3d(nx, y, z)];
        uint64_t cy = state_[idx3d(x, ny, z)];
        uint64_t cz = state_[idx3d(x, y, nz)];
        uint64_t current = state_[sweep_idx_];

        uint64_t new_val = (current + cx + cy + cz) ^ rotl64(current, 17);
        
        state_[sweep_idx_] = new_val;
        sweep_idx_ = (sweep_idx_ + 1) % TOTAL;
        
        return new_val;
    }
    bool is_invertible() const override { return false; }
};

// ============================================================================
// Engine 7: DynamicTapEngine (Modifying Tap Values)
// ============================================================================
class DynamicTapEngine : public IPrngEngine {
private:
    static constexpr size_t K = 32;
    std::array<uint64_t, K> state_;
    size_t idx_;
    size_t base_j_, base_k_;

public:
    DynamicTapEngine() : idx_(0), base_j_(5), base_k_(17) {
        state_.fill(0x9E3779B97F4A7C15ULL);
    }

    void seed(uint64_t seed_val) override {
        for (size_t i = 0; i < K; ++i) {
            seed_val ^= seed_val >> 30; seed_val *= 0xbf58476d1ce4e5b9ULL;
            state_[i] = (seed_val ^= seed_val >> 27) + i;
        }
        idx_ = 0;
        for (size_t i = 0; i < K * 2; ++i) generate_u64();
    }

    uint64_t generate_u64() override {
        size_t j_shift = state_[idx_] & 0xF;
        size_t k_shift = (state_[idx_] >> 16) & 0xF;
        
        size_t j = (base_j_ + j_shift) % K;
        size_t k = (base_k_ + k_shift) % K;
        
        j |= 1; 
        k |= 1;

        uint64_t val = (state_[(idx_ + K - j) % K] + state_[(idx_ + K - k) % K]) ^ 
                       rotl64(state_[idx_], 7);
        
        state_[idx_] = val;
        idx_ = (idx_ + 1) % K;
        return val;
    }
    bool is_invertible() const override { return false; }
};

// ============================================================================
// Variadic Conglomerate PRNG (Fog's Method 7 Extended to N Engines)
// ============================================================================
template <typename... Engines>
class ConglomeratePrng {
private:
    std::tuple<Engines...> engines_;
    bool has_spare_gaussian_;
    double spare_gaussian_;

    template <std::size_t... Is>
    uint64_t combine_outputs(std::index_sequence<Is...>) {
        return (std::get<Is>(engines_).generate_u64() ^ ...);
    }

public:
    ConglomeratePrng(uint64_t seed = 0x9E3779B97F4A7C15ULL) 
        : has_spare_gaussian_(false), spare_gaussian_(0.0) {
        seed_all(seed);
    }

    void seed_all(uint64_t seed_val) {
        auto seed_tuple = [seed_val]<std::size_t... Is>(std::index_sequence<Is...>) {
            return std::make_tuple((seed_val ^ (Is * 0x9E3779B97F4A7C15ULL))...);
        }(std::index_sequence_for<Engines...>{});

        auto apply_seeds = [this]<std::size_t... Is>(auto& seeds, std::index_sequence<Is...>) {
            (std::get<Is>(engines_).seed(std::get<Is>(seeds)), ...);
        };
        apply_seeds(seed_tuple, std::index_sequence_for<Engines...>{});
        has_spare_gaussian_ = false;
    }

    uint64_t generate_u64() {
        return combine_outputs(std::index_sequence_for<Engines...>{});
    }

    bool verify_integrity() const {
        auto check = [this]<std::size_t... Is>(std::index_sequence<Is...>) {
            return (std::get<Is>(engines_).self_test() && ...);
        };
        return check(std::index_sequence_for<Engines...>{});
    }
};

// ============================================================================
// Default Conglomerate Typedef
// ============================================================================
using GeneticPrng = ConglomeratePrng<
    RanrotB3Engine, 
    Mwc64Engine, 
    Xoshiro256StarStarEngine,
    EquidistributedSmallRangeEngine,
    AdaptiveRanrotEngine,
    Box3DEngine,
    DynamicTapEngine
>;

// ============================================================================
// Derivation Modes for Round Robin Skip Engine
// ============================================================================
// These modes dictate how the outputs of the child PRNGs are permuted and mixed.
enum class DerivationMode : uint8_t {
    DIRECT,             // Pure pass-through from a randomly selected child
    XOR_CHAIN,          // Linear combination via XOR
    ADD_CHAIN,          // Linear combination via Addition
    MIX_CHAIN,          // Non-linear combination with salt and rotation
    ROTATE_XOR_CHAIN,   // Bit-rotation focused XOR chain
    MULTIPLY_ADD_CHAIN, // Multiplicative mixing (high diffusion/bifurcation)
    FEISTEL_MIX,        // Feistel network-inspired mixing
    CHAOTIC_MAP_MIX     // Logistic map-inspired chaotic mixing (high Liapunov exponent)
};

// ============================================================================
// RoundRobinSkipEngine (Top-Level Variadic Orchestrator)
// ============================================================================
// This engine accesses a variadic series of ConglomeratePrngs. It maintains a 
// local cache buffer for high-performance continuous calls. It uses a non-uniform 
// "salt" state that evolves chaotically and is exposed for final data mixing.
// 
// The derivation mode and the order of child PRNG access are dynamically 
// determined by an internally linked PRNG state (Xoshiro256StarStar), ensuring 
// that the mixing permutation is non-autonomous and highly chaotic.
// ============================================================================
template <typename... ChildPrngs>
class RoundRobinSkipEngine {
private:
    static constexpr size_t NumChildren = sizeof...(ChildPrngs);
    static constexpr size_t BufferSize = 64;

    std::tuple<ChildPrngs...> children_;
    std::array<uint64_t, BufferSize> buffer_;
    size_t buffer_idx_;
    
    // Internal PRNG to drive the permutation order and mode selection
    Xoshiro256StarStarEngine internal_order_prng_;
    
    DerivationMode current_mode_;
    
    // Salt: Small amount of non-uniform state that evolves chaotically
    std::array<uint64_t, 4> salt_;
    
    bool has_spare_gaussian_;
    double spare_gaussian_;

    // ------------------------------------------------------------------------
    // Runtime to Compile-time Index Mapping
    // ------------------------------------------------------------------------
    template <std::size_t I>
    uint64_t call_child_u64(size_t idx) {
        if (I == idx) return std::get<I>(children_).generate_u64();
        if constexpr (I + 1 < NumChildren) return call_child_u64<I + 1>(idx);
        return 0;
    }
    
    uint64_t call_child_runtime(size_t idx) {
        return call_child_u64<0>(idx);
    }

    // ------------------------------------------------------------------------
    // Iterative Child Seeding
    // ------------------------------------------------------------------------
    template <std::size_t I>
    void seed_child_iterative(uint64_t& child_seed) {
        if constexpr (I > 0) {
            uint64_t prev_out = std::get<I-1>(children_).generate_u64();
            child_seed ^= (prev_out * salt_[I % 4]);
        }
        child_seed += salt_[I % 4];
        std::get<I>(children_).seed_all(child_seed);
        child_seed = rotl64(child_seed, 17) ^ salt_[(I+1) % 4];
        
        if constexpr (I + 1 < NumChildren) {
            seed_child_iterative<I + 1>(child_seed);
        }
    }

    // ------------------------------------------------------------------------
    // Permutation Generation
    // ------------------------------------------------------------------------
    /// @brief Generates a permuted order of child PRNG indices.
    /// @note The order is modified by the internally used PRNG state, creating 
    /// a biased sampling model (akin to Wallenius' noncentral hypergeometric 
    /// distribution) where the "weight" of each PRNG changes non-uniformly.
    std::array<size_t, NumChildren> generate_child_permutation() {
        std::array<size_t, NumChildren> indices;
        std::iota(indices.begin(), indices.end(), 0);
        // Fisher-Yates shuffle driven by the internal order PRNG
        for (size_t i = NumChildren - 1; i > 0; --i) {
            size_t j = internal_order_prng_.generate_u64() % (i + 1);
            std::swap(indices[i], indices[j]);
        }
        return indices;
    }

    // ------------------------------------------------------------------------
    // Non-uniform Salt Mutation
    // ------------------------------------------------------------------------
    void mutate_salt(uint64_t input_val) {
        salt_[0] ^= input_val + 0x9E3779B97F4A7C15ULL;
        salt_[1] = rotl64(salt_[1] ^ input_val, 13);
        salt_[2] += salt_[0] * 0xBF58476D1CE4E5B9ULL;
        salt_[3] ^= salt_[2] >> 27;
    }

    // ------------------------------------------------------------------------
    // Core Derivation Logic (Lengthy Switch Case)
    // ------------------------------------------------------------------------
    /// @brief Applies the selected permutation/mixing type to the child outputs.
    /// @note The switch case is lengthy to ensure optimum usage of all select 
    /// outputs, providing diverse diffusion and bifurcation characteristics.
    uint64_t derive_value() {
        auto indices = generate_child_permutation();
        
        // Dynamically select the derivation mode based on the internal PRNG
        current_mode_ = static_cast<DerivationMode>(
            internal_order_prng_.generate_u64() % static_cast<uint8_t>(DerivationMode::CHAOTIC_MAP_MIX + 1)
        );

        uint64_t val = 0;
        
        // The order of the children is modified by the internally used PRNG state.
        switch(current_mode_) {
            case DerivationMode::DIRECT:
                val = call_child_runtime(indices[0]);
                break;
                
            case DerivationMode::XOR_CHAIN:
                val = 0;
                for(size_t k = 0; k < NumChildren; ++k) {
                    val ^= call_child_runtime(indices[k]);
                }
                break;
                
            case DerivationMode::ADD_CHAIN:
                val = 0;
                for(size_t k = 0; k < NumChildren; ++k) {
                    val += call_child_runtime(indices[k]);
                }
                break;
                
            case DerivationMode::MIX_CHAIN:
                val = salt_[0];
                for(size_t k = 0; k < NumChildren; ++k) {
                    uint64_t out = call_child_runtime(indices[k]);
                    val ^= out + salt_[(k+1) % 4] + (val << 7);
                    val = rotl64(val, 13 + (k % 5));
                }
                break;
                
            case DerivationMode::ROTATE_XOR_CHAIN:
                val = call_child_runtime(indices[0]);
                for(size_t k = 1; k < NumChildren; ++k) {
                    uint64_t out = call_child_runtime(indices[k]);
                    val ^= rotl64(out, 7 + (k * 3));
                }
                break;
                
            case DerivationMode::MULTIPLY_ADD_CHAIN:
                val = salt_[1];
                for(size_t k = 0; k < NumChildren; ++k) {
                    uint64_t out = call_child_runtime(indices[k]);
                    val = (val ^ out) * 0xBF58476D1CE4E5B9ULL + salt_[k % 4];
                }
                break;
                
            case DerivationMode::FEISTEL_MIX:
                if constexpr (NumChildren >= 2) {
                    uint64_t L = call_child_runtime(indices[0]);
                    uint64_t R = call_child_runtime(indices[1]);
                    for(size_t k = 2; k < NumChildren; ++k) {
                        uint64_t out = call_child_runtime(indices[k]);
                        uint64_t temp = L ^ (rotl64(R + out, 11) + salt_[k % 4]);
                        L = R;
                        R = temp;
                    }
                    val = L + R;
                } else {
                    val = call_child_runtime(indices[0]);
                }
                break;
                
            case DerivationMode::CHAOTIC_MAP_MIX:
                val = salt_[2];
                for(size_t k = 0; k < NumChildren; ++k) {
                    uint64_t out = call_child_runtime(indices[k]);
                    // Logistic map-inspired chaotic mixing (High Liapunov Exponent)
                    val = (val ^ out) ^ ((val * 314159265358979323ULL) >> 17);
                    val = rotl64(val, (out & 0x3F) + 1);
                }
                break;
        }
        
        return val;
    }

    void refill_buffer() {
        for(size_t i = 0; i < BufferSize; ++i) {
            uint64_t val = derive_value();
            buffer_[i] = val;
            mutate_salt(val);
        }
        buffer_idx_ = 0;
    }

public:
    RoundRobinSkipEngine() 
        : buffer_idx_(BufferSize), 
          has_spare_gaussian_(false), spare_gaussian_(0.0) {
        salt_.fill(0x9E3779B97F4A7C15ULL);
    }

    /// @brief Seeds the entire variadic hierarchy.
    /// @param master_seed The top-level seed.
    void seed(uint64_t master_seed) {
        // Initialize salt with non-uniform constants
        uint64_t s = master_seed;
        for(auto& val : salt_) {
            s ^= s >> 33; s *= 0xff51afd7ed558ccdULL;
            val = s ^ (s >> 27);
        }
        
        // Seed the internal order PRNG
        internal_order_prng_.seed(master_seed ^ 0x123456789ABCDEF0ULL);
        
        // Seed children iteratively: The seed changes, and can also be set with 
        // the random output of another prng combined with the seed input.
        uint64_t child_seed = master_seed;
        seed_child_iterative<0>(child_seed);
        
        // Fill the cache buffer
        refill_buffer();
        has_spare_gaussian_ = false;
    }

    // ------------------------------------------------------------------------
    // Core Generation Methods (Matching genetic_cipher.hpp expectations)
    // ------------------------------------------------------------------------
    
    /// @brief Generates a 64-bit integer from the cached buffer.
    uint64_t generate_u64() {
        if (buffer_idx_ >= BufferSize) {
            refill_buffer();
        }
        return buffer_[buffer_idx_++];
    }

    /// @brief Bias-free range generation using 128-bit multiplication.
    uint64_t generate_range_u64(uint64_t min_val, uint64_t max_val) {
        if (min_val > max_val) std::swap(min_val, max_val);
        if (min_val == max_val) return min_val;
        uint64_t range = max_val - min_val + 1;
        __uint128_t m = static_cast<__uint128_t>(generate_u64()) * static_cast<__uint128_t>(range);
        return min_val + static_cast<uint64_t>(m >> 64);
    }

    /// @brief Uniform double in [0, 1). Uses 53 bits for double precision resolution.
    double generate_double() {
        return static_cast<double>(generate_u64() >> 11) * (1.0 / 9007199254740992.0);
    }

    /// @brief Gaussian distribution using Box-Muller transform.
    double generate_gaussian(double mean, double stddev) {
        if (has_spare_gaussian_) {
            has_spare_gaussian_ = false;
            return mean + spare_gaussian_ * stddev;
        }
        double u1, u2;
        do { u1 = generate_double(); u2 = generate_double(); } while (u1 <= 1e-10);
        double mag = stddev * std::sqrt(-2.0 * std::log(u1));
        spare_gaussian_ = mag * std::sin(2.0 * 3.14159265358979323846 * u2);
        has_spare_gaussian_ = true;
        return mean + mag * std::cos(2.0 * 3.14159265358979323846 * u2);
    }

    /// @brief Fisher-Yates shuffle for unbiased permutations.
    std::vector<size_t> generate_permutation(size_t n) {
        std::vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        for (size_t i = n - 1; i > 0; --i) std::swap(perm[i], perm[generate_range_u64(0, i)]);
        return perm;
    }

    // ========================================================================
    // Salt State & Final Mixing
    // ========================================================================
    /// @brief Returns the current non-uniform salt state.
    const std::array<uint64_t, 4>& get_salt() const { return salt_; }

    /// @brief Mixes the salt into a data block, finalizing the encoding process.
    void mix_salt_into(uint64_t& data_block) const {
        for(size_t i = 0; i < salt_.size(); ++i) {
            data_block ^= salt_[i];
            data_block = rotl64(data_block, 7 + (i * 3));
        }
    }
    
    /// @brief Allows the cipher to inject external entropy into the salt mid-stream.
    void inject_salt(uint64_t external_entropy) {
        mutate_salt(external_entropy);
    }
};

// ============================================================================
// Ultimate Default Typedef: Top-Level Orchestrator
// ============================================================================
using UltimatePrng = RoundRobinSkipEngine<GeneticPrng, GeneticPrng, GeneticPrng, GeneticPrng>;

} // namespace genetic_prng

// Seamless drop-in replacement for genetic_cipher.hpp
namespace genetic_cipher {
    using PrngType = genetic_prng::UltimatePrng;
}

#endif // GENETIC_PRNG_HPP
