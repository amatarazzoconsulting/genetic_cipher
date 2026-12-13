// Shared PRNG interface for GeneticCipherT and selectable PRNG adapters.
#ifndef GENETIC_CIPHER_PRNG_INTERFACE_HPP
#define GENETIC_CIPHER_PRNG_INTERFACE_HPP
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
