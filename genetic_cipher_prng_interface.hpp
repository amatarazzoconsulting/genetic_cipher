// Shared PRNG interface for GeneticCipherT and selectable PRNG adapters.
//
// Two seeding paths:
//   seed()       legacy path. Everything is folded into a 64-bit master seed.
//   seed_wide()  dynamic path. SHAKE256 derives a power-of-two sized master
//                (genetic_seed::SeedMaterial) from electronic password, API
//                seed and user password; engines fill their ENTIRE state from
//                domain-separated sub-seeds of that master.
#ifndef GENETIC_CIPHER_PRNG_INTERFACE_HPP
#define GENETIC_CIPHER_PRNG_INTERFACE_HPP
#include "genetic_seed.hpp"
#include <cstdint>
#include <cstddef>
#include <span>
#include <vector>
namespace genetic_cipher {
class PrngInterface {
public:
    virtual ~PrngInterface() = default;
    virtual void seed(std::span<const uint8_t> password,
                      std::span<const uint8_t> electronic_password) = 0;
    // Bytes of master material this PRNG can consume (used for auto sizing).
    virtual size_t seed_bytes_required() const { return 64; }
    virtual void seed_wide(std::span<const uint8_t> user_password,
                           std::span<const uint8_t> electronic_password,
                           std::span<const uint8_t> api_seed,
                           const genetic_seed::SeedParams& params) = 0;
    virtual void reseed(uint64_t token) = 0;
    virtual uint64_t generate_u64() = 0;
    virtual uint8_t generate_u8() = 0;
    virtual uint64_t generate_range_u64(uint64_t min, uint64_t max) = 0;
    virtual double generate_double() = 0;
    virtual double generate_gaussian(double mean = 0.0, double stddev = 1.0) = 0;
    virtual std::vector<size_t> generate_permutation(size_t size) = 0;
};
}
#endif
