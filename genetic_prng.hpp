// genetic_prng.hpp
// Progressive Conglomerate Pseudo-Random Number Generator
// Based on the principles of Agner Fog (Technical University of Denmark)
// 
// ADVANCED ENGINES ADDED:
// 1. AdaptiveRanrotEngine: Uses the variance of a secondary engine to dynamically 
//    modify the rotation constants of a RANROT generator (a non-autonomous
//    variant; its statistical quality has not been independently established).
// 2. Box3DEngine: Utilizes a 3-dimensional cellular automaton state buffer. 
//    This gives a 64-word state with multi-dimensional feedback paths. Being
//    hard to analyze is not evidence of being secure; no cryptanalysis exists.
// 3. DynamicTapEngine: Modifies the tap values (lag indices) on the fly based on 
//    the current state. This destroys fixed lattice structures, defeating spectral 
//    tests (an untested design goal, not an established property).
//
// REFERENCES & CITATIONS FROM PROVIDED SOURCES:
// - "Pseudo-Random Number Generators for Vector Processors and Multicore Processors" (randomvector.pdf)
// - "Chaotic Random Number Generators with Random Cycle Lengths" (chaosran.pdf)
// - "Calculation Methods for Wallenius' Noncentral Hypergeometric Distribution" (nchyp1.pdf)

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
#include <cstddef>
#include <limits>
#include <utility>
#include <span>
#include "genetic_seed.hpp"

namespace genetic_prng {

// ============================================================================
// Base Interface for PRNG Engines
// ============================================================================
class IPrngEngine {
public:
    virtual ~IPrngEngine() = default;
    virtual void seed(uint64_t seed_val) = 0;
    // Full-width seeding. Engines override this to fill their ENTIRE state from
    // the material. The default folds to 64 bits (the legacy ceiling), so an
    // engine without an override is still correct but not wider.
    virtual void seed_wide(std::span<const uint8_t> material) {
        seed(genetic_seed::fold64(material));
    }
    virtual uint64_t generate_u64() = 0;
    virtual bool is_invertible() const = 0;
    virtual bool self_test() const { return true; }
};

// ============================================================================
// Helper: Bit Rotation
// ============================================================================
inline uint64_t rotl64(uint64_t val, unsigned r) {
    r &= 63U;
    return (val << r) | (val >> ((64U - r) & 63U));
}
inline uint64_t rotr64(uint64_t val, unsigned r) {
    r &= 63U;
    return (val >> r) | (val << ((64U - r) & 63U));
}
inline uint32_t rotl32(uint32_t val, unsigned r) {
    r &= 31U;
    return (val << r) | (val >> ((32U - r) & 31U));
}

// SplitMix64 is used only for deterministic state expansion/seeding here.
inline uint64_t splitmix64_next(uint64_t& state) {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

// ============================================================================
// Additional well-known generators. These are deterministic PRNGs, not a
// replacement for an OS CSPRNG when generating encryption keys or nonces.
// ============================================================================
class SplitMix64Engine : public IPrngEngine {
    uint64_t state_ = 0x9E3779B97F4A7C15ULL;
public:
    static constexpr size_t state_bytes = 8;
    void seed(uint64_t value) override { state_ = value; }
    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m); state_ = r.u64();
    }
    uint64_t generate_u64() override { return splitmix64_next(state_); }
    bool is_invertible() const override { return true; }
};

class Pcg32Engine : public IPrngEngine {
    uint64_t state_ = 0;
    uint64_t increment_ = 0xDA3E39CB94B95BDBULL;
    uint32_t next32() {
        const uint64_t old = state_;
        state_ = old * 6364136223846793005ULL + increment_;
        const uint32_t xorshifted = static_cast<uint32_t>(((old >> 18U) ^ old) >> 27U);
        const uint32_t rot = static_cast<uint32_t>(old >> 59U);
        return rotl32(xorshifted, rot) ;
    }
public:
    static constexpr size_t state_bytes = 16;
    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        state_ = 0;
        increment_ = (r.u64() << 1U) | 1U;
        (void)next32();
        state_ += r.u64();
        (void)next32();
    }
    void seed(uint64_t value) override {
        uint64_t sm = value;
        state_ = 0;
        increment_ = (splitmix64_next(sm) << 1U) | 1U;
        (void)next32();
        state_ += splitmix64_next(sm);
        (void)next32();
    }
    uint64_t generate_u64() override {
        const uint64_t hi = next32();
        const uint64_t lo = next32();
        return (hi << 32U) | lo;
    }
    bool is_invertible() const override { return true; }
};

class Xoshiro256PlusPlusEngine : public IPrngEngine {
    std::array<uint64_t, 4> s_{};
public:
    static constexpr size_t state_bytes = 32;
    Xoshiro256PlusPlusEngine() { seed(0x9E3779B97F4A7C15ULL); }
    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        for (auto& word : s_) word = r.u64();
        if ((s_[0] | s_[1] | s_[2] | s_[3]) == 0) s_[0] = 1;
    }
    void seed(uint64_t value) override {
        for (auto& word : s_) word = splitmix64_next(value);
        if ((s_[0] | s_[1] | s_[2] | s_[3]) == 0) s_[0] = 1;
    }
    uint64_t generate_u64() override {
        const uint64_t result = rotl64(s_[0] + s_[3], 23) + s_[0];
        const uint64_t t = s_[1] << 17U;
        s_[2] ^= s_[0]; s_[3] ^= s_[1]; s_[1] ^= s_[2]; s_[0] ^= s_[3];
        s_[2] ^= t; s_[3] = rotl64(s_[3], 45);
        return result;
    }
    bool is_invertible() const override { return true; }
};

// Original ChaCha layout: 64-bit block counter and 64-bit nonce. The 64-bit
// seed overload expands a seed; it does NOT provide 256 bits of entropy.
class ChaCha20Engine : public IPrngEngine {
    std::array<uint32_t, 16> state_{};
    std::array<uint32_t, 16> block_{};
    size_t word_index_ = 16;
    bool exhausted_ = false;
    static uint32_t load32(const uint8_t* p) {
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8U) |
               (uint32_t(p[2]) << 16U) | (uint32_t(p[3]) << 24U);
    }
    static void quarter(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
        a += b; d ^= a; d = rotl32(d,16); c += d; b ^= c; b = rotl32(b,12);
        a += b; d ^= a; d = rotl32(d, 8); c += d; b ^= c; b = rotl32(b, 7);
    }
    void refill() {
        if (exhausted_) throw std::overflow_error("ChaCha20 counter exhausted");
        auto x = state_;
        for (unsigned i=0; i<10; ++i) {
            quarter(x[0],x[4],x[8],x[12]); quarter(x[1],x[5],x[9],x[13]);
            quarter(x[2],x[6],x[10],x[14]); quarter(x[3],x[7],x[11],x[15]);
            quarter(x[0],x[5],x[10],x[15]); quarter(x[1],x[6],x[11],x[12]);
            quarter(x[2],x[7],x[8],x[13]); quarter(x[3],x[4],x[9],x[14]);
        }
        for (size_t i=0; i<16; ++i) block_[i] = x[i] + state_[i];
        if (++state_[12] == 0 && ++state_[13] == 0) exhausted_ = true;
        word_index_ = 0;
    }
public:
    // 256-bit key + 64-bit nonce = 40 bytes of state. This is the only engine
    // here whose width is capped by a standard cipher (256-bit key).
    static constexpr size_t state_bytes = 40;
    ChaCha20Engine() { seed(0x9E3779B97F4A7C15ULL); }
    void seed_wide(std::span<const uint8_t> m) override {
        static constexpr uint32_t sigma[4] = {0x61707865U,0x3320646eU,0x79622d32U,0x6b206574U};
        genetic_seed::SeedReader r(m);
        for (size_t i=0;i<4;++i) state_[i]=sigma[i];
        for (size_t i=0;i<4;++i) {
            const uint64_t w=r.u64();
            state_[4+2*i]=static_cast<uint32_t>(w);
            state_[5+2*i]=static_cast<uint32_t>(w>>32U);
        }
        state_[12]=state_[13]=0;
        const uint64_t nonce=r.u64();
        state_[14]=static_cast<uint32_t>(nonce);
        state_[15]=static_cast<uint32_t>(nonce>>32U);
        word_index_=16; exhausted_=false;
    }
    void seed(uint64_t value) override {
        static constexpr uint32_t sigma[4] = {0x61707865U,0x3320646eU,0x79622d32U,0x6b206574U};
        for (size_t i=0;i<4;++i) state_[i]=sigma[i];
        for (size_t i=0;i<4;++i) {
            const uint64_t w=splitmix64_next(value);
            state_[4+2*i]=static_cast<uint32_t>(w);
            state_[5+2*i]=static_cast<uint32_t>(w>>32U);
        }
        state_[12]=state_[13]=state_[14]=state_[15]=0;
        word_index_=16; exhausted_=false;
    }
    uint64_t generate_u64() override {
        if (word_index_ > 14) refill();
        const uint64_t lo=block_[word_index_++];
        const uint64_t hi=block_[word_index_++];
        return lo | (hi << 32U);
    }
    bool is_invertible() const override { return false; }
};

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
    static constexpr size_t state_bytes = K * 8;
    RanrotB3Engine() : idx_(0) { state_.fill(0x9E3779B97F4A7C15ULL); }

    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        uint64_t any = 0;
        for (size_t i = 0; i < K; ++i) { state_[i] = r.u64(); any |= state_[i]; }
        if (!any) state_[0] = 0x9E3779B97F4A7C15ULL;
        idx_ = 0;
        for (size_t i = 0; i < K * 2; ++i) generate_u64();
    }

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
    static constexpr size_t state_bytes = 16;
    Mwc64Engine() : x_(0x9E3779B97F4A7C15ULL), c_(0x123456789ABCDEF0ULL) {}
    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        x_ = r.u64();
        c_ = r.u64() % A;               // carry must stay below the multiplier
        if (x_ == 0 && c_ == 0) x_ = 1; // the all-zero state is a fixed point
    }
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
// Engine 3: Xoshiro256StarStar (The "Star" Mixer)
// ============================================================================
class Xoshiro256StarStarEngine : public IPrngEngine {
private:
    std::array<uint64_t, 4> s_;
public:
    static constexpr size_t state_bytes = 32;
    Xoshiro256StarStarEngine() { s_.fill(0x9E3779B97F4A7C15ULL); }
    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        for (auto& w : s_) w = r.u64();
        if ((s_[0] | s_[1] | s_[2] | s_[3]) == 0) s_[0] = 1;
    }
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
    static constexpr size_t state_bytes = 8;
    EquidistributedSmallRangeEngine() : state_(0x9E3779B97F4A7C15ULL) {}
    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        state_ = (r.u64() ^ 0x9E3779B97F4A7C15ULL) | 1ULL;
    }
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
// Source: chaosran.pdf - "Very high Liapunov exponents can be obtained for 
// generators that involve multiplication... and complex bit-mixing."
// Design: Uses a secondary LCG to dynamically mutate the rotation constants 
// of a RANROT generator on every step. This creates a non-autonomous system 
// where the state transition function f changes over time (cycle length is not proven).
// ============================================================================
class AdaptiveRanrotEngine : public IPrngEngine {
private:
    static constexpr size_t K = 17;
    std::array<uint64_t, K> state_;
    size_t idx_;
    uint64_t modifier_; // Drives the variance

    // Ensures rotation is odd and between 1 and 63 (coprime to 64 for full mixing)
    static unsigned dynamic_rot(uint64_t val, unsigned shift) {
        return 1U + ((val >> shift) & 0x1FULL) * 2U; 
    }

public:
    static constexpr size_t state_bytes = K * 8 + 8;
    AdaptiveRanrotEngine() : idx_(0), modifier_(0x123456789ABCDEF0ULL) {
        state_.fill(0x9E3779B97F4A7C15ULL);
    }

    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        modifier_ = r.u64();
        uint64_t any = 0;
        for (size_t i = 0; i < K; ++i) { state_[i] = r.u64(); any |= state_[i]; }
        if (!any) state_[0] = 0x9E3779B97F4A7C15ULL;
        idx_ = 0;
        for (size_t i = 0; i < K * 2; ++i) generate_u64();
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
        // 1. Mutate the modifier state (LCG step)
        modifier_ = modifier_ * 6364136223846793005ULL + 1442695040888963407ULL;
        
        // 2. Derive dynamic rotation constants from the modifier's variance
        unsigned r1 = dynamic_rot(modifier_, 0);
        unsigned r2 = dynamic_rot(modifier_, 16);
        unsigned r3 = dynamic_rot(modifier_, 32);

        // 3. Apply RANROT-B3 with the mutated constants
        uint64_t val = rotr64(state_[(idx_ + K - 2) % K], r1) + 
                       rotr64(state_[(idx_ + K - 5) % K], r2) + 
                       rotr64(state_[idx_], r3);
        
        state_[idx_] = val;
        idx_ = (idx_ + 1) % K;
        return val;
    }
    bool is_invertible() const override { return false; } // no inversion is implemented; this is not a hardness claim
};

// ============================================================================
// Engine 6: Box3DEngine (3D Box State / Cellular Automaton)
// Source: randomvector.pdf - "The best random number generators are likely to 
// be the ones that are most difficult to analyze theoretically."
// Design: State is a 3D lattice (4x4x4 = 64 elements). Updates involve 
// multi-dimensional neighbor feedback. This creates a massive state space 
// with non-linear feedback paths (linear-complexity resistance has not been measured).
// ============================================================================
class Box3DEngine : public IPrngEngine {
private:
    static constexpr size_t DIM = 4;
    static constexpr size_t TOTAL = DIM * DIM * DIM; // 64
    std::array<uint64_t, TOTAL> state_;
    size_t sweep_idx_;

    static size_t idx3d(size_t x, size_t y, size_t z) {
        return (x * DIM * DIM) + (y * DIM) + z;
    }

public:
    static constexpr size_t state_bytes = TOTAL * 8;
    Box3DEngine() : sweep_idx_(0) { state_.fill(0x9E3779B97F4A7C15ULL); }

    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        uint64_t any = 0;
        for (size_t i = 0; i < TOTAL; ++i) { state_[i] = r.u64(); any |= state_[i]; }
        if (!any) state_[0] = 0x9E3779B97F4A7C15ULL;
        sweep_idx_ = 0;
        for (size_t i = 0; i < TOTAL * 2; ++i) generate_u64();
    }

    void seed(uint64_t seed_val) override {
        for (size_t i = 0; i < TOTAL; ++i) {
            seed_val ^= seed_val >> 30; seed_val *= 0xbf58476d1ce4e5b9ULL;
            state_[i] = (seed_val ^= seed_val >> 27) + i;
        }
        sweep_idx_ = 0;
        for (size_t i = 0; i < TOTAL * 2; ++i) generate_u64();
    }

    uint64_t generate_u64() override {
        // Calculate 3D coordinates of the current sweep cell
        size_t x = sweep_idx_ / (DIM * DIM);
        size_t y = (sweep_idx_ / DIM) % DIM;
        size_t z = sweep_idx_ % DIM;

        // Fetch 3D neighbors (wrapping around the 3D torus)
        size_t nx = (x + 1) % DIM;
        size_t ny = (y + 1) % DIM;
        size_t nz = (z + 1) % DIM;

        uint64_t cx = state_[idx3d(nx, y, z)];
        uint64_t cy = state_[idx3d(x, ny, z)];
        uint64_t cz = state_[idx3d(x, y, nz)];
        uint64_t current = state_[sweep_idx_];

        // 3D Cellular Automaton / Lagged Blend Rule
        // Combines addition (diffusion) and XOR (non-linearity) across 3 dimensions
        uint64_t new_val = (current + cx + cy + cz) ^ rotl64(current, 17);
        
        state_[sweep_idx_] = new_val;
        sweep_idx_ = (sweep_idx_ + 1) % TOTAL;
        
        return new_val;
    }
    bool is_invertible() const override { return false; }
};

// ============================================================================
// Engine 7: DynamicTapEngine (Modifying Tap Values)
// Source: chaosran.pdf - Table 3 shows worst-case lattice structures for fixed taps.
// Design (experimental, untested against test batteries): tap indices (j, k) are not fixed. They are derived from the current 
// state itself. By forcing the taps to be odd, we maintain the invariant that they 
// are relatively prime to the buffer size (K=32). Varying taps changes the
// lattice structure but does not by itself make spectral analysis impossible.
// ============================================================================
class DynamicTapEngine : public IPrngEngine {
private:
    static constexpr size_t K = 32;
    std::array<uint64_t, K> state_;
    size_t idx_;
    size_t base_j_, base_k_;

public:
    static constexpr size_t state_bytes = K * 8;
    DynamicTapEngine() : idx_(0), base_j_(5), base_k_(17) {
        state_.fill(0x9E3779B97F4A7C15ULL);
    }

    void seed_wide(std::span<const uint8_t> m) override {
        genetic_seed::SeedReader r(m);
        uint64_t any = 0;
        for (size_t i = 0; i < K; ++i) { state_[i] = r.u64(); any |= state_[i]; }
        if (!any) state_[0] = 0x9E3779B97F4A7C15ULL;
        idx_ = 0;
        for (size_t i = 0; i < K * 2; ++i) generate_u64();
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
        // 1. Dynamically modify tap values based on the state's variance
        // We use the lowest bits of the state to shift the base taps.
        size_t j_shift = state_[idx_] & 0xF;
        size_t k_shift = (state_[idx_] >> 16) & 0xF;
        
        size_t j = (base_j_ + j_shift) % K;
        size_t k = (base_k_ + k_shift) % K;
        
        // 2. Enforce design rule: taps must be relatively prime to K (which is 2^5).
        // Forcing them to be odd guarantees they share no factors with 32.
        j |= 1; 
        k |= 1;

        // 3. Apply Lagged Fibonacci / RANROT step with dynamic taps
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

    // Smallest power-of-two root that covers every engine's own power-of-two
    // sub-seed. Used for automatic seed sizing.
    static constexpr size_t seed_bytes_required() {
        return genetic_seed::next_pow2(
            (size_t{0} + ... + genetic_seed::next_pow2(Engines::state_bytes)));
    }

    // Full-width seeding: each engine receives its own domain-separated,
    // power-of-two sized sub-seed expanded from the whole material, so the
    // 64-bit-per-engine ceiling of seed_all() does not apply.
    void seed_wide(std::span<const uint8_t> material) {
        [&]<std::size_t... Is>(std::index_sequence<Is...>) {
            (std::get<Is>(engines_).seed_wide(genetic_seed::expand(
                 material, "conglomerate/engine", Is,
                 genetic_seed::next_pow2(Engines::state_bytes))), ...);
        }(std::index_sequence_for<Engines...>{});
        has_spare_gaussian_ = false;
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

    uint64_t generate_range_u64(uint64_t min_val, uint64_t max_val) {
        if (min_val > max_val) std::swap(min_val, max_val);
        if (min_val == max_val) return min_val;
        const uint64_t range = max_val - min_val + 1;
        if (range == 0) return generate_u64(); // Full uint64_t domain.
        const uint64_t threshold = static_cast<uint64_t>(-range) % range;
        for (;;) {
            const __uint128_t product = static_cast<__uint128_t>(generate_u64()) * range;
            const uint64_t low = static_cast<uint64_t>(product);
            if (low >= threshold) return min_val + static_cast<uint64_t>(product >> 64U);
        }
    }

    double generate_double() {
        return static_cast<double>(generate_u64() >> 11) * (1.0 / 9007199254740992.0);
    }

    double generate_gaussian(double mean, double stddev) {
        if (!std::isfinite(mean) || !std::isfinite(stddev) || stddev < 0.0)
            throw std::invalid_argument("Gaussian mean/stddev must be finite and stddev nonnegative");
        if (stddev == 0.0) return mean;
        if (has_spare_gaussian_) {
            has_spare_gaussian_ = false;
            return mean + spare_gaussian_ * stddev;
        }
        double u1, u2;
        do { u1 = generate_double(); u2 = generate_double(); } while (u1 <= 0.0);
        const double mag = std::sqrt(-2.0 * std::log(u1));
        const double angle = 2.0 * 3.14159265358979323846 * u2;
        spare_gaussian_ = mag * std::sin(angle); // Cache standard normal, not scaled.
        has_spare_gaussian_ = true;
        return mean + (mag * std::cos(angle)) * stddev;
    }

    std::vector<size_t> generate_permutation(size_t n) {
        std::vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        if (n < 2) return perm;
        for (size_t i = n - 1; i > 0; --i) std::swap(perm[i], perm[static_cast<size_t>(generate_range_u64(0, i))]);
        return perm;
    }

    bool verify_integrity() const {
        auto check = [this]<std::size_t... Is>(std::index_sequence<Is...>) {
            return (std::get<Is>(engines_).self_test() && ...);
        };
        return check(std::index_sequence_for<Engines...>{});
    }
};

// ============================================================================
// Round-robin orchestration layer. Each child must expose:
//   seed_all(uint64_t), generate_u64(), verify_integrity() const
// This layer is a deterministic mixer/orchestrator, not a cryptographic
// construction. Salt is state-mixing metadata, not an authentication tag.
// ============================================================================
enum class DerivationMode : uint8_t {
    DIRECT = 0,
    XOR_SALT,
    ADD_SALT,
    ROTATE_MIX,
    MULTIPLY_MIX,
    CHAOTIC_MAP_MIX
};

template <typename... ChildPrngs>
class RoundRobinSkipEngine {
    static_assert(sizeof...(ChildPrngs) > 0,
                  "RoundRobinSkipEngine requires at least one child PRNG");
    static constexpr size_t NumChildren = sizeof...(ChildPrngs);
    std::tuple<ChildPrngs...> children_{};
    std::array<size_t, NumChildren> order_{};
    size_t order_index_ = NumChildren;
    size_t next_child_ = 0;
    size_t skip_count_ = 0;
    std::array<uint64_t, 4> salt_{};
    std::array<uint64_t, 4> active_salt_{};
    SplitMix64Engine order_prng_{};
    DerivationMode current_mode_ = DerivationMode::DIRECT;
    bool has_spare_gaussian_ = false;
    double spare_gaussian_ = 0.0;

    uint64_t order_below(uint64_t bound) {
        if (bound == 0) throw std::invalid_argument("order_below bound is zero");
        const uint64_t threshold = static_cast<uint64_t>(-bound) % bound;
        for (;;) {
            const uint64_t x = order_prng_.generate_u64();
            const __uint128_t product = static_cast<__uint128_t>(x) * bound;
            if (static_cast<uint64_t>(product) >= threshold)
                return static_cast<uint64_t>(product >> 64U);
        }
    }

    template <size_t I = 0>
    void seed_children(uint64_t& master) {
        if constexpr (I < NumChildren) {
            const uint64_t child_seed = splitmix64_next(master) ^ salt_[I % 4];
            std::get<I>(children_).seed_all(child_seed);
            seed_children<I + 1>(master);
        }
    }

    template <size_t I = 0>
    void seed_children_wide(std::span<const uint8_t> material) {
        if constexpr (I < NumChildren) {
            using Child = std::tuple_element_t<I, std::tuple<ChildPrngs...>>;
            std::get<I>(children_).seed_wide(genetic_seed::expand(
                material, "roundrobin/child", I, Child::seed_bytes_required()));
            seed_children_wide<I + 1>(material);
        }
    }

    template <size_t I = 0>
    uint64_t child_output(size_t index) {
        if constexpr (I < NumChildren) {
            if (index == I) return std::get<I>(children_).generate_u64();
            return child_output<I + 1>(index);
        } else {
            throw std::logic_error("invalid child PRNG index");
        }
    }

    void reshuffle_order() {
        for (size_t i = 0; i < NumChildren; ++i) order_[i] = i;
        for (size_t i = NumChildren; i > 1; --i)
            std::swap(order_[i - 1], order_[static_cast<size_t>(order_below(i))]);
        order_index_ = 0;
    }

    uint64_t apply_mode(uint64_t value, size_t child) const {
        const uint64_t k = active_salt_[child % 4];
        switch (current_mode_) {
            case DerivationMode::DIRECT: return value;
            case DerivationMode::XOR_SALT: return value ^ k;
            case DerivationMode::ADD_SALT: return value + k;
            case DerivationMode::ROTATE_MIX:
                return rotl64(value ^ k, static_cast<unsigned>((k >> 58U) + 1U));
            case DerivationMode::MULTIPLY_MIX:
                return (value ^ k) * (k | 1ULL);
            case DerivationMode::CHAOTIC_MAP_MIX: {
                uint64_t x = value + k + 0x9E3779B97F4A7C15ULL;
                x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
                x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
                return x ^ (x >> 31U);
            }
        }
        return value;
    }

public:
    explicit RoundRobinSkipEngine(uint64_t seed_value = 0x9E3779B97F4A7C15ULL) {
        seed(seed_value);
    }

    void seed(uint64_t seed_value) {
        uint64_t sm = seed_value;
        for (auto& word : salt_) word = splitmix64_next(sm);
        active_salt_ = salt_;
        order_prng_.seed(splitmix64_next(sm));
        seed_children(sm);
        next_child_ = 0;
        skip_count_ = 0;
        current_mode_ = DerivationMode::DIRECT;
        has_spare_gaussian_ = false;
        reshuffle_order();
    }

    static constexpr size_t seed_bytes_required() {
        return genetic_seed::next_pow2(
            32 + 16 + (size_t{0} + ... + ChildPrngs::seed_bytes_required()));
    }

    // Full-width seeding of salts, scheduler and every child.
    void seed_wide(std::span<const uint8_t> material) {
        const auto salt_bytes = genetic_seed::expand(material, "roundrobin/salt", 0, 32);
        genetic_seed::SeedReader salts{std::span<const uint8_t>(salt_bytes)};
        for (auto& word : salt_) word = salts.u64();
        active_salt_ = salt_;
        order_prng_.seed_wide(genetic_seed::expand(material, "roundrobin/order", 0, 16));
        seed_children_wide(material);
        next_child_ = 0;
        skip_count_ = 0;
        current_mode_ = DerivationMode::DIRECT;
        has_spare_gaussian_ = false;
        reshuffle_order();
    }

    uint64_t generate_u64() {
        if (order_index_ >= NumChildren) reshuffle_order();
        const size_t child = order_[order_index_++];
        // A small, bounded skip schedule prevents one child from being queried
        // on every pass; skipped values are deliberately discarded.
        const uint64_t skip = order_below(3);
        for (uint64_t i = 0; i < skip; ++i) (void)child_output(child);
        uint64_t value = apply_mode(child_output(child), child);
        current_mode_ = static_cast<DerivationMode>(
            order_below(static_cast<uint64_t>(DerivationMode::CHAOTIC_MAP_MIX) + 1U));
        for (size_t i = 0; i < 4; ++i) {
            salt_[i] ^= rotl64(value + (0x9E3779B97F4A7C15ULL * (i + 1)),
                               static_cast<unsigned>((value >> (i * 8U)) & 63U));
            salt_[i] += 0xD1B54A32D192ED03ULL ^ (value >> ((i + 1) * 7U));
        }
        active_salt_ = salt_;
        ++next_child_;
        return value;
    }

    uint64_t generate_range_u64(uint64_t min_val, uint64_t max_val) {
        if (min_val > max_val) std::swap(min_val, max_val);
        if (min_val == max_val) return min_val;
        const uint64_t range = max_val - min_val + 1U;
        if (range == 0) return generate_u64();
        const uint64_t threshold = static_cast<uint64_t>(-range) % range;
        for (;;) {
            const __uint128_t product = static_cast<__uint128_t>(generate_u64()) * range;
            if (static_cast<uint64_t>(product) >= threshold)
                return min_val + static_cast<uint64_t>(product >> 64U);
        }
    }

    double generate_double() {
        return static_cast<double>(generate_u64() >> 11U) *
               (1.0 / 9007199254740992.0);
    }

    double generate_gaussian(double mean, double stddev) {
        if (!std::isfinite(mean) || !std::isfinite(stddev) || stddev < 0.0)
            throw std::invalid_argument("Gaussian mean/stddev must be finite and stddev nonnegative");
        if (stddev == 0.0) return mean;
        if (has_spare_gaussian_) {
            has_spare_gaussian_ = false;
            return mean + spare_gaussian_ * stddev;
        }
        double u1, u2;
        do { u1 = generate_double(); u2 = generate_double(); } while (u1 <= 0.0);
        const double mag = std::sqrt(-2.0 * std::log(u1));
        const double angle = 6.28318530717958647692 * u2;
        spare_gaussian_ = mag * std::sin(angle);
        has_spare_gaussian_ = true;
        return mean + mag * std::cos(angle) * stddev;
    }

    std::vector<size_t> generate_permutation(size_t n) {
        std::vector<size_t> result(n);
        std::iota(result.begin(), result.end(), size_t{0});
        for (size_t i = n; i > 1; --i)
            std::swap(result[i - 1], result[static_cast<size_t>(generate_range_u64(0, i - 1))]);
        return result;
    }

    std::array<uint64_t, 4> get_salt() const { return active_salt_; }

    void mix_salt_into(uint64_t& value) const {
        for (size_t i = 0; i < active_salt_.size(); ++i)
            value ^= rotl64(active_salt_[i], static_cast<unsigned>((i * 13U + 7U) & 63U));
    }

    void inject_salt(const std::array<uint64_t, 4>& external) {
        for (size_t i = 0; i < salt_.size(); ++i)
            salt_[i] ^= external[i];
        active_salt_ = salt_;
        has_spare_gaussian_ = false;
    }

    bool verify_integrity() const {
        return std::apply([](const auto&... child) {
            return (child.verify_integrity() && ...);
        }, children_);
    }
};

// ============================================================================
// Ultimate Default Typedef: 7-Engine Conglomerate
// Combines Baseline, Star, Small-Range, Adaptive (Variance), 3D Box, and Dynamic Tap.
// ============================================================================
using LegacyGeneticPrng = ConglomeratePrng<
    RanrotB3Engine,
    Mwc64Engine,
    Xoshiro256StarStarEngine,
    EquidistributedSmallRangeEngine,
    AdaptiveRanrotEngine,
    Box3DEngine,
    DynamicTapEngine
>;

// Keep the historical alias unchanged for source compatibility.
using GeneticPrng = LegacyGeneticPrng;

// Better-established general-purpose engines. This is not a cryptographic
// security claim. seed(uint64_t) is limited to 64 bits; use seed_wide() with
// genetic_seed::SeedMaterial (power-of-two width) to fill the full engine state.
using EnhancedPrng = ConglomeratePrng<
    SplitMix64Engine, Pcg32Engine, Xoshiro256PlusPlusEngine
>;
using ChaChaPrng = ConglomeratePrng<ChaCha20Engine>;
using UltimatePrng = RoundRobinSkipEngine<
    EnhancedPrng, EnhancedPrng, EnhancedPrng, EnhancedPrng
>;

} // namespace genetic_prng

namespace genetic_cipher {
    using PrngType = genetic_prng::GeneticPrng;
}

#endif // GENETIC_PRNG_HPP
