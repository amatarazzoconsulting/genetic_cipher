// genetic_cipher_prng_adapter.hpp
// Adapter for deterministic genetic_prng engines used by GeneticCipherT.
// These engines are experimental non-CSPRNGs; do not use for production
// cryptographic keystream generation unless the security properties are
// independently established.
#ifndef GENETIC_CIPHER_PRNG_ADAPTER_HPP
#define GENETIC_CIPHER_PRNG_ADAPTER_HPP

#include "genetic_prng.hpp"
#include "genetic_cipher_prng_interface.hpp"
#include "genetic_seed.hpp"
#include <cstdint>
#include <span>
#include <vector>
#include <numeric>
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <limits>

namespace genetic_cipher {

template<class Engine>
class SelectablePrng : public PrngInterface {
    Engine engine_{};
    uint64_t master_seed_ = 0x9E3779B97F4A7C15ULL;
    bool has_spare_ = false;
    double spare_ = 0.0;
    // Dynamic-seed mode. m_master is the SHAKE256 root material; every engine
    // sub-seed (and every per-stage reseed token) is a domain-separated
    // expansion of it, so no 64-bit bottleneck exists between password and state.
    bool wide_ = false;
    genetic_seed::SeedMaterial master_;

    static constexpr size_t engine_seed_bytes() {
        if constexpr (requires { Engine::seed_bytes_required(); })
            return Engine::seed_bytes_required();
        else
            return 64;
    }
    void seed_engine_wide(std::span<const uint8_t> material) {
        if constexpr (requires(Engine& e) { e.seed_wide(material); }) engine_.seed_wide(material);
        else seed_engine(genetic_seed::fold64(material));  // no wide path: 64-bit ceiling
        has_spare_ = false;
    }

    static uint64_t avalanche(uint64_t x) noexcept {
        x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27; x *= 0x94D049BB133111EBULL;
        return x ^ (x >> 31);
    }
    void seed_engine(uint64_t s) {
        if constexpr (requires(Engine& e) { e.seed_all(s); }) engine_.seed_all(s);
        else if constexpr (requires(Engine& e) { e.seed(s); }) engine_.seed(s);
        else static_assert(sizeof(Engine) == 0, "PRNG engine must provide seed() or seed_all()");
        has_spare_ = false;
    }
public:
    SelectablePrng() { seed_engine(master_seed_); }

    size_t seed_bytes_required() const override { return engine_seed_bytes(); }

    void seed_wide(std::span<const uint8_t> user_password,
                   std::span<const uint8_t> electronic_password,
                   std::span<const uint8_t> api_seed,
                   const genetic_seed::SeedParams& params) override {
        const size_t n = genetic_seed::resolve_seed_bytes(params.seed_bytes, engine_seed_bytes());
        master_ = genetic_seed::SeedMaterial::derive(
            electronic_password, api_seed, user_password, n, params.kdf_rounds);
        wide_ = true;
        seed_engine_wide(master_.bytes());
    }

    void seed(std::span<const uint8_t> password, std::span<const uint8_t> electronic_password) override {
        wide_ = false;
        uint64_t h = 0xCBF29CE484222325ULL;
        auto absorb = [&h](std::span<const uint8_t> bytes) {
            for (uint8_t b : bytes) { h ^= b; h *= 0x100000001B3ULL; }
            h ^= 0xFF; h *= 0x100000001B3ULL;
        };
        absorb(password);
        absorb(electronic_password);
        master_seed_ = avalanche(h ^ (static_cast<uint64_t>(password.size()) << 32) ^
                                 static_cast<uint64_t>(electronic_password.size()));
        seed_engine(master_seed_);
    }
    void reseed(uint64_t token) override {
        if (wide_) {
            auto t = master_.token_material(token);
            seed_engine_wide(t.bytes());
            return;
        }
        seed_engine(avalanche(master_seed_ ^ avalanche(token)));
    }
    uint64_t generate_u64() override { return engine_.generate_u64(); }
    uint8_t generate_u8() override { return static_cast<uint8_t>(generate_u64()); }
    uint64_t generate_range_u64(uint64_t lo, uint64_t hi) override {
        if (lo > hi) throw std::invalid_argument("generate_range_u64: min must not exceed max");
        if (lo == hi) return lo;
        const uint64_t range = hi - lo + 1;
        if (range == 0) return generate_u64();
        const uint64_t threshold = static_cast<uint64_t>(-range) % range;
        for (;;) {
            const __uint128_t product = static_cast<__uint128_t>(generate_u64()) * range;
            if (static_cast<uint64_t>(product) >= threshold)
                return lo + static_cast<uint64_t>(product >> 64);
        }
    }
    double generate_double() override {
        return static_cast<double>(generate_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
    double generate_gaussian(double mean = 0.0, double stddev = 1.0) override {
        if (!std::isfinite(mean) || !std::isfinite(stddev) || stddev < 0.0)
            throw std::invalid_argument("Gaussian mean/stddev must be finite and stddev nonnegative");
        if (stddev == 0.0) return mean;
        if (has_spare_) { has_spare_ = false; return mean + spare_ * stddev; }
        double u1; do { u1 = generate_double(); } while (u1 <= 0.0);
        const double u2 = generate_double();
        const double mag = std::sqrt(-2.0 * std::log(u1));
        const double angle = 6.28318530717958647692 * u2;
        spare_ = mag * std::sin(angle); has_spare_ = true;
        return mean + mag * std::cos(angle) * stddev;
    }
    std::vector<size_t> generate_permutation(size_t n) override {
        std::vector<size_t> out(n); std::iota(out.begin(), out.end(), size_t{0});
        for (size_t i = n; i > 1; --i)
            std::swap(out[i - 1], out[static_cast<size_t>(generate_range_u64(0, i - 1))]);
        return out;
    }
};

} // namespace genetic_cipher
#endif
