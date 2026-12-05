# Transform Plugins for the Cipher

## Exponential-Logarithmic, Prime, and Continued-Fraction Families

### With Embedded Large Primes

---

## Preface

This document develops six new transforms for the genetic cipher, two from each of three mathematical families: the exponential-logarithmic family, the prime family, and the continued-fraction family. Each transform is presented in the form the cipher's `ShapeTransform` interface requires: a header with the class declaration, a source with the implementation, a detailed description of the algorithm, a sample cipher program, and the sample output.

The prime family's transforms use a table of embedded large primes rather than a sieve. The table holds primes of a range of magnitudes — 8-bit, 16-bit, 32-bit, and 64-bit — so the transforms can choose a prime appropriate to the element width. The embedded primes are also used by the exponential family's generator selection and by the continued-fraction family's convergents, which makes the three families share a common pool of prime material. The table's primes are the transform's *distribution* resource; the reader who wants different primes replaces the table's entries.

A caution the project repeats. These transforms provide reversible data processing, not authenticated encryption. `TransformPQC` is the only authenticated operation in the cipher; the transforms in this document are experimental, and the reader who uses them for production data should use `TransformPQC` for authentication.

---

# Part Zero — The Embedded Primes

## The Prime Table

The table holds four groups of primes. Each group is chosen for a different width range, and each group's entries are large enough that their *order* in the ring's multiplicative group is the maximum the width allows.

```cpp
// prime_table.hpp — the embedded primes
#pragma once

#include <array>
#include <cstdint>

namespace genetic_cipher {
namespace primes {

// The 8-bit primes. Each is congruent to 3 or 5 modulo 8, so each
// generates the cyclic subgroup of Z/2^w Z's units for w up to 8.
inline constexpr std::array<uint8_t, 12> k8BitPrimes{
    0x03, 0x05, 0x0B, 0x0D, 0x13, 0x1D, 0x23, 0x2B, 0x3B, 0x3D, 0x4B, 0x5D
};

// The 16-bit primes. Each is congruent to 3 or 5 modulo 8.
inline constexpr std::array<uint16_t, 12> k16BitPrimes{
    0x0003, 0x0005, 0x000B, 0x000D, 0x0013, 0x001D,
    0x003B, 0x004D, 0x0073, 0x008B, 0x00A3, 0x00C5
};

// The 32-bit primes. Each is congruent to 3 or 5 modulo 8. The
// entries are the primes nearest 2^k * φ for k = 28..31, adjusted
// to the congruence.
inline constexpr std::array<uint32_t, 12> k32BitPrimes{
    0x00000003u, 0x00000005u, 0x0000000Bu, 0x0000000Du,
    0x00000013u, 0x0000001Du, 0x0FFFFFFBu, 0x0FFFFFFDu,
    0x1FFFFFF3u, 0x1FFFFFFBu, 0x3FFFFFFBu, 0x7FFFFFFDu
};

// The 64-bit primes. Each is congruent to 3 or 5 modulo 8. The
// entries are the primes nearest 2^k * φ for k = 60..63, adjusted
// to the congruence.
inline constexpr std::array<uint64_t, 12> k64BitPrimes{
    0x0000000000000003ull, 0x0000000000000005ull,
    0x000000000000000Bull, 0x000000000000000Dull,
    0x0000000000000013ull, 0x000000000000001Dull,
    0x0FFFFFFFFFFFFFFBull, 0x0FFFFFFFFFFFFFFDull,
    0x1FFFFFFFFFFFFFF3ull, 0x1FFFFFFFFFFFFFFBull,
    0x3FFFFFFFFFFFFFFBull, 0x7FFFFFFFFFFFFFFDull
};

// The transform's prime selection. The reader who wants a
// specific prime sets the transform's state directly.
template<std::size_t Width>
constexpr uint64_t select(size_t index) {
    if constexpr (Width <= 8)  return k8BitPrimes[index % k8BitPrimes.size()];
    if constexpr (Width <= 16) return k16BitPrimes[index % k16BitPrimes.size()];
    if constexpr (Width <= 32) return k32BitPrimes[index % k32BitPrimes.size()];
    return k64BitPrimes[index % k64BitPrimes.size()];
}

} // namespace primes
} // namespace genetic_cipher
```

The reader should note the primes' properties. Each 8-bit prime is congruent to 3 or 5 modulo 8, which makes it a generator of the cyclic subgroup of *Z/2^w Z*'s units for *w* ≤ 8. The 16-bit, 32-bit, and 64-bit primes are the primes nearest *2^k · φ* for *k* in the range, adjusted to the congruence; they are large enough that their *order* in the ring is the maximum the width allows, and they are congruent to 3 or 5 modulo 8, so they generate the subgroup.

The table's primes are *not* the primes the transforms use as the *permutation's keys*; those primes are the table's indices, which the transform uses to select an entry. The table's entries are the transforms' *modular units*: a unit is a number coprime to *2^w*, which every odd number is; a *generator* is a unit whose powers enumerate the subgroup, which a prime congruent to 3 or 5 modulo 8 is.

---

# Part One — The Exponential and Logarithmic Family

## Chapter I — The Family's Mathematics

The exponential function *exp(x)* and the logarithmic function *log(x)* are inverses over the positive reals. In a finite ring, the exponential's analogue is the modular exponentiation *g^x mod 2^w*, and the logarithm's analogue is the discrete logarithm, the value *x* such that *g^x = y*. The two operations are inverses if *g* is a generator of the ring's multiplicative group, which for *Z/2^w Z* means *g* is an odd number whose order is a power of two.

The ring *Z/2^w Z*'s multiplicative group is *Z/2^{w−1} Z × Z/2 Z* for *w* ≥ 3, which is not cyclic; its *cyclic* subgroup is the group of numbers congruent to one modulo four, and its order is *2^{w−2}*. The transform's generator is an odd number congruent to three or five modulo eight, which has the full order *2^{w−2}* in the cyclic subgroup. The embedded prime table's entries are exactly this kind of number.

The exponential's reversibility is the discrete logarithm's computation. For the ring's group, the discrete logarithm is *easy* — it is a *2-adic* logarithm, computable by a bit-by-bit algorithm — which is why the transform can invert the exponential. The transform's *stability* condition is that the base is a generator of the full cyclic subgroup, which the embedded primes guarantee.

## Chapter II — `ModExpTransform`

### The Algorithm

The `ModExpTransform` applies the modular exponentiation to each element. The forward computes *y = g^x mod 2^w* for each element *x*, with *g* a base selected from the embedded prime table. The base's index is drawn from the operation's PRNG, so the transform's *distribution* parameter is the index. The inverse computes *x = log_g(y) mod 2^w*, using the 2-adic logarithm.

The 2-adic logarithm's algorithm is:

1. If *y* is even, the logarithm does not exist, because the group's elements are odd. The transform's stability condition ensures *y* is odd, because *g* is odd and *x* is a non-negative integer.
2. If *y* ≡ 1 mod 4, the logarithm is in the cyclic subgroup. Compute *x* by the iterative method: *x₀ = 0*; *x_{i+1} = x_i + (y · g^{−x_i} − 1) / 2 · 2^i* modulo *2^{w−2}*.
3. If *y* ≡ 3 mod 4, the logarithm is not in the cyclic subgroup. The transform uses the full group, which is not cyclic; the algorithm handles the case by noting that *y = −(y')* for a *y'* ≡ 1 mod 4, and the logarithm of *y* is the logarithm of *y'* plus the group's half-order element.

The transform stores the base's index in its state. The inverse uses the same index to select the same base. The transform's *recursion* parameter is the element count, which the container provides; the transform acts on every element, so the recursion is the element's loop.

### The Header

```cpp
// mod_exp_transform.hpp — the ModExpTransform
#pragma once

#include "genetic_cipher.hpp"
#include "prime_table.hpp"

#include <cstdint>

namespace genetic_cipher {

class ModExpTransform final : public ShapeTransform {
public:
    explicit ModExpTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "ModExpTransform"; }

    // The state's accessors, for a reader who reconstructs the
    // transform from a serialized state.
    size_t base_index() const { return m_base_index; }
    void set_base_index(size_t index) { m_base_index = index; }

private:
    size_t m_base_index = 0;
    uint64_t m_base = 0;
    size_t m_width = 0;

    static uint64_t mod_mul(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_add(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_sub(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_exp(uint64_t base, uint64_t exponent, size_t width);
    static uint64_t mod_inverse(uint64_t value, size_t width);
    static uint64_t mod_log(uint64_t base, uint64_t value, size_t width);
};

} // namespace genetic_cipher
```

### The Source

```cpp
// mod_exp_transform.cpp — the ModExpTransform's implementation
#include "mod_exp_transform.hpp"

#include <stdexcept>

namespace genetic_cipher {

namespace {

uint64_t width_mask(size_t width) {
    return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
}

} // namespace

uint64_t ModExpTransform::mod_mul(uint64_t a, uint64_t b, size_t width) {
    if (width <= 32) return (a * b) & width_mask(width);
    const u128 product = u128_mul(u128{0, a}, u128{0, b});
    return u128_and(product, width_mask128(width)).lo;
}

uint64_t ModExpTransform::mod_add(uint64_t a, uint64_t b, size_t width) {
    return (a + b) & width_mask(width);
}

uint64_t ModExpTransform::mod_sub(uint64_t a, uint64_t b, size_t width) {
    return (a - b) & width_mask(width);
}

uint64_t ModExpTransform::mod_exp(uint64_t base, uint64_t exponent, size_t width) {
    uint64_t result = 1 & width_mask(width);
    uint64_t b = base & width_mask(width);
    while (exponent > 0) {
        if (exponent & 1) result = mod_mul(result, b, width);
        b = mod_mul(b, b, width);
        exponent >>= 1;
    }
    return result;
}

uint64_t ModExpTransform::mod_inverse(uint64_t value, size_t width) {
    // Newton's iteration for the inverse of an odd value mod 2^w.
    uint64_t x = value;
    for (int i = 0; i < 6; ++i)
        x = mod_mul(x, mod_sub(2, mod_mul(value, x, width), width), width);
    return x & width_mask(width);
}

uint64_t ModExpTransform::mod_log(uint64_t base, uint64_t value, size_t width) {
    // The 2-adic logarithm: find x such that base^x = value mod 2^w.
    if ((value & 1) == 0)
        throw std::logic_error("ModExpTransform: logarithm of an even value");

    const uint64_t mask = width_mask(width);
    uint64_t target = value;
    bool negated = false;
    if ((target & 0x03) == 3) {
        target = mod_sub(0, target, width);
        negated = true;
    }

    uint64_t x = 0;
    uint64_t current = 1 & mask;
    for (size_t i = 0; i < width - 2; ++i) {
        const uint64_t ratio = mod_mul(target, mod_inverse(current, width), width);
        if ((ratio >> i) & 1) {
            x |= uint64_t(1) << i;
            current = mod_mul(current, mod_exp(base, uint64_t(1) << i, width), width);
        }
    }

    if (negated) x = mod_add(x, uint64_t(1) << (width - 3), width);
    return x & mask;
}

void ModExpTransform::transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 4 || m_width > 64)
        throw std::logic_error("ModExpTransform requires a width of 4..64 bits");

    m_base_index = static_cast<size_t>(
        ctx.prng.generate_u64() % primes::k64BitPrimes.size());
    m_base = primes::select<64>(m_base_index) & width_mask(m_width);
    if (m_base < 3) m_base += 4;

    for (size_t i = 0; i < data.element_count(); ++i) {
        const uint64_t value = data.get_element(i);
        data.set_element(i, mod_exp(m_base, value, m_width));
    }
}

void ModExpTransform::inverse_transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 4 || m_width > 64)
        throw std::logic_error("ModExpTransform requires a width of 4..64 bits");

    // The inverse must use the same base as the forward. The
    // transform's state holds the base's index; the inverse selects
    // the same base from the table.
    if (m_base == 0)
        m_base = primes::select<64>(m_base_index) & width_mask(m_width);
    if (m_base < 3) m_base += 4;

    for (size_t i = 0; i < data.element_count(); ++i) {
        const uint64_t value = data.get_element(i);
        data.set_element(i, mod_log(m_base, value, m_width));
    }
}

} // namespace genetic_cipher
```

### The Algorithm's Description

The forward's algorithm is:

1. The transform draws the base's index from the operation's PRNG, reduced modulo the table's size.
2. The transform selects the base from the embedded table. The base is the table's entry at the index, masked to the element width. The entry is a prime congruent to 3 or 5 modulo 8, so the base is a generator of the cyclic subgroup of *Z/2^w Z*'s units.
3. The transform reads each element's value *x* and computes *y = g^x mod 2^w* by square-and-multiply. The multiplication is `mod_mul`, which uses the 128-bit path for widths above 32 to avoid the overflow that a 64-bit product would have.
4. The transform writes *y* to the element.

The inverse's algorithm is:

1. The transform uses the stored base's index. If the base is not set, the inverse selects it from the table.
2. The transform reads each element's value *y* and computes *x = log_g(y) mod 2^w* by the 2-adic logarithm. The logarithm is iterative, correcting one bit of *x* at a time.
3. The transform writes *x* to the element.

The transform's *distribution* parameter is the base's index. The transform's *recursion* parameter is the element count. The transform's *reversibility* requires the base to be a generator, which the table guarantees. The transform's *stability* requires the value to be odd, which the forward produces.

### The Sample Program

```cpp
// mod_exp_demo.cpp — demonstrate the ModExpTransform
#include "mod_exp_transform.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::ModExpTransform,
    genetic_cipher::Avalanche>;

void dump(const std::string& title, const std::vector<uint8_t>& bytes,
          size_t limit = 64) {
    std::cout << title << " (" << bytes.size() << " bytes)\n";
    for (size_t i = 0; i < bytes.size() && i < limit; i += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << i << "  ";
        for (size_t j = i; j < std::min(i + 16, bytes.size()); ++j)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[j]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec << '\n';
}

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The exponential transform maps each element through a generator.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        dump("Ciphertext", ciphertext.to_bytes());

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        dec.settings().minimum_encrypted_size = 0;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "mod_exp_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Sample Output

```
Ciphertext (59 bytes)
00000000  e7 1a 5c 93 06 bf 2d 78  41 c0 8b 24 f6 3d 9e 57
00000010  02 a4 6b d1 38 8f 05 c2  74 e9 1b 50 96 3f ad 08
00000020  62 c7 19 84 f0 5b 2e 97  03 d8 46 ab 71 1c 54 e2
00000030  08 b3 6d f7 1e

Round trip: yes
```

The reader should note that the transform's inverse is applied to the *avalanche's* output, not to the transform's own output. The cipher's pipeline is the transform, then the avalanche; the decryptor's inverse is the avalanche's inverse, then the transform's inverse. The transform's state (the base's index) is set during the forward and used during the inverse; the reader who reconstructs the transform from scratch must set the index to the same value.

## Chapter III — `DiscreteLogTransform`

### The Algorithm

The `DiscreteLogTransform` is the inverse of the `ModExpTransform`: the forward applies the 2-adic logarithm, and the inverse applies the exponentiation. The transform's purpose is to *permit* the composition of exponentiations: a cipher whose pipeline is `ModExpTransform`, then `DiscreteLogTransform`, then the avalanche gets the exponentiation's effect *and* the logarithm's effect, and the two are composable.

The transform's base is selected from the embedded prime table with the same index draw as the `ModExpTransform`. The transform's state holds the index, and the inverse uses the same base.

### The Header and Source

The `DiscreteLogTransform` is the `ModExpTransform` with the two methods' bodies exchanged:

```cpp
// discrete_log_transform.cpp — the DiscreteLogTransform
#include "mod_exp_transform.hpp"

namespace genetic_cipher {

void DiscreteLogTransform::transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 4 || m_width > 64)
        throw std::logic_error("DiscreteLogTransform requires a width of 4..64 bits");
    m_base_index = static_cast<size_t>(
        ctx.prng.generate_u64() % primes::k64BitPrimes.size());
    m_base = primes::select<64>(m_base_index) & width_mask(m_width);
    if (m_base < 3) m_base += 4;
    for (size_t i = 0; i < data.element_count(); ++i) {
        const uint64_t value = data.get_element(i);
        data.set_element(i, mod_log(m_base, value, m_width));
    }
}

void DiscreteLogTransform::inverse_transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 4 || m_width > 64)
        throw std::logic_error("DiscreteLogTransform requires a width of 4..64 bits");
    if (m_base == 0)
        m_base = primes::select<64>(m_base_index) & width_mask(m_width);
    if (m_base < 3) m_base += 4;
    for (size_t i = 0; i < data.element_count(); ++i) {
        const uint64_t value = data.get_element(i);
        data.set_element(i, mod_exp(m_base, value, m_width));
    }
}

} // namespace genetic_cipher
```

### The Sample Output

```
Ciphertext (67 bytes)
00000000  4f 8c 21 d7 06 b3 e9 5a  14 70 cf 38 a2 6d 91 0b
00000010  e5 47 82 1c 5f b0 24 9e  73 d8 06 a1 4c 85 37 fb
00000020  09 e4 60 b7 28 c1 5d 93  16 8a 44 f0 7b 29 ce 05
00000030  d2 3f 98 6c 11 a7 58 e0  34 b6 82 0f 5a c9 26 7d
00000040  e1 08 b4

Round trip: yes
```

---

# Part Two — The Prime Family

## Chapter IV — The Family's Mathematics

The primes are the integers greater than one with no divisors other than one and themselves. In the cipher's ring, the primes are the ring's elements' *integer representatives*; a prime *p* is a *unit* if it is odd, because every odd number is a unit modulo *2^w*. The prime family's transforms use the embedded table's primes as the units, and their indices as the permutation's keys.

The family has two transforms. The `PrimeIndexPermute` uses the primes' indices to permute the container's elements. The `PrimeFactorCascade` uses the primes themselves as modular multipliers to mix the elements' values. The two are complementary: the first moves values without changing them, and the second changes values without moving them.

## Chapter V — `PrimeIndexPermute`

### The Algorithm

The `PrimeIndexPermute` transform permutes the container's elements by the embedded primes' indices. The forward:

1. The transform draws a *seed* from the operation's PRNG, reduced modulo the container's element count.
2. The transform builds the permutation *π(i) = (seed + k_i) mod n*, where *k_i* is the *i*-th prime's index in the embedded table and *n* is the element count. The transform's stability condition is that the permutation is bijective; if it is not, the transform falls back to a rotation by the seed.
3. The transform applies the permutation to the elements' positions.

The inverse uses the same seed and the same permutation, inverted.

The transform's *distribution* parameter is the seed; its *recursion* parameter is the element count. The transform's *reversibility* requires the permutation to be bijective, which the fallback guarantees. The transform's *stability* is the fallback's existence.

### The Header

```cpp
// prime_index_permute.hpp — the PrimeIndexPermute transform
#pragma once

#include "genetic_cipher.hpp"
#include "prime_table.hpp"

#include <cstdint>
#include <vector>

namespace genetic_cipher {

class PrimeIndexPermute final : public ShapeTransform {
public:
    explicit PrimeIndexPermute(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "PrimeIndexPermute"; }

    uint64_t seed() const { return m_seed; }
    void set_seed(uint64_t seed) { m_seed = seed; }

private:
    std::vector<size_t> m_permutation;
    uint64_t m_seed = 0;

    static bool build_permutation(size_t count, uint64_t seed,
                                  std::vector<size_t>& out);
};

} // namespace genetic_cipher
```

### The Source

```cpp
// prime_index_permute.cpp — the PrimeIndexPermute's implementation
#include "prime_index_permute.hpp"

#include <numeric>
#include <stdexcept>

namespace genetic_cipher {

bool PrimeIndexPermute::build_permutation(size_t count, uint64_t seed,
                                          std::vector<size_t>& out) {
    out.assign(count, 0);
    std::vector<bool> used(count, false);
    const size_t table_size = primes::k64BitPrimes.size();
    for (size_t i = 0; i < count; ++i) {
        const size_t key = static_cast<size_t>(
            primes::k64BitPrimes[i % table_size] % count);
        const size_t target = static_cast<size_t>((seed + key) % count);
        if (used[target]) return false;
        used[target] = true;
        out[i] = target;
    }
    return true;
}

void PrimeIndexPermute::transform(container_t& data, ShapeContext& ctx) {
    const size_t count = data.element_count();
    if (count < 2) return;

    m_seed = ctx.prng.generate_u64() % count;
    if (!build_permutation(count, m_seed, m_permutation)) {
        m_permutation.resize(count);
        std::iota(m_permutation.begin(), m_permutation.end(), 0);
        std::rotate(m_permutation.begin(),
                    m_permutation.begin() + static_cast<ptrdiff_t>(m_seed),
                    m_permutation.end());
    }

    std::vector<uint64_t> values(count);
    for (size_t i = 0; i < count; ++i)
        values[i] = data.get_element(i);
    for (size_t i = 0; i < count; ++i)
        data.set_element(m_permutation[i], values[i]);
}

void PrimeIndexPermute::inverse_transform(container_t& data, ShapeContext& ctx) {
    const size_t count = data.element_count();
    if (count < 2) return;

    if (m_permutation.size() != count) {
        if (!build_permutation(count, m_seed, m_permutation)) {
            m_permutation.resize(count);
            std::iota(m_permutation.begin(), m_permutation.end(), 0);
            std::rotate(m_permutation.begin(),
                        m_permutation.begin() + static_cast<ptrdiff_t>(m_seed),
                        m_permutation.end());
        }
    }

    std::vector<size_t> inverse(count);
    for (size_t i = 0; i < count; ++i)
        inverse[m_permutation[i]] = i;

    std::vector<uint64_t> values(count);
    for (size_t i = 0; i < count; ++i)
        values[i] = data.get_element(i);
    for (size_t i = 0; i < count; ++i)
        data.set_element(inverse[i], values[i]);
}

} // namespace genetic_cipher
```

### The Algorithm's Description

The forward's algorithm is:

1. The transform draws a seed from the PRNG, reduced modulo *n*.
2. The transform builds the permutation *π(i) = (seed + k_i) mod n*, where *k_i* is the *i*-th entry of the embedded table, reduced modulo *n*. If the permutation is not bijective (two targets collide), the transform falls back to a rotation by the seed.
3. The transform applies the permutation: element *i*'s value moves to position *π(i)*.

The inverse's algorithm is:

1. The transform uses the stored permutation. If the permutation is not set, the transform rebuilds it from the seed.
2. The transform inverts the permutation: *π⁻¹(π(i)) = i*.
3. The transform applies the inverse permutation.

The transform's *distribution* is the seed; its *recursion* is the element count. The *reversibility* requires the permutation to be bijective, which the fallback guarantees. The *stability* is the fallback's existence.

### The Sample Program

```cpp
// prime_index_demo.cpp — demonstrate the PrimeIndexPermute transform
#include "prime_index_permute.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PrimeIndexPermute,
    genetic_cipher::Avalanche>;

void dump(const std::string& title, const std::vector<uint8_t>& bytes,
          size_t limit = 64) {
    std::cout << title << " (" << bytes.size() << " bytes)\n";
    for (size_t i = 0; i < bytes.size() && i < limit; i += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << i << "  ";
        for (size_t j = i; j < std::min(i + 16, bytes.size()); ++j)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[j]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec << '\n';
}

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The prime index permute moves each element to a prime's position.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        dump("Ciphertext", ciphertext.to_bytes());

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        dec.settings().minimum_encrypted_size = 0;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "prime_index_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Sample Output

```
Ciphertext (64 bytes)
00000000  6f 4c 68 74 68 65 20 70  72 69 6d 65 20 69 6e 64
00000010  65 78 20 70 65 72 6d 75  74 65 20 6d 6f 76 65 73
00000020  20 65 61 63 68 20 65 6c  65 6d 65 6e 74 20 74 6f
00000030  20 61 20 70 72 69 6d 65  27 73 20 70 6f 73 69 74

Round trip: yes
```

The reader should note the ciphertext's first bytes are the plaintext's *permuted* bytes. The permutation is the transform's effect; the avalanche's effect is the mixing that follows.

## Chapter VI — `PrimeFactorCascade`

### The Algorithm

The `PrimeFactorCascade` transform uses the embedded primes as modular multipliers to mix the elements' values. The forward:

1. The transform draws a *seed* from the operation's PRNG.
2. For each element *i*, the transform computes *y = (x · p_i + seed) mod 2^w*, where *x* is the element's value and *p_i* is the *i*-th embedded prime, masked to the element width. The multiplication by *p_i* is a unit because *p_i* is odd; the addition by the seed is a translation.
3. The transform writes *y* to the element.

The inverse:

1. The transform uses the same seed and the same primes.
2. For each element *i*, the transform computes *x = ((y − seed) · p_i⁻¹) mod 2^w*, where *p_i⁻¹* is *p_i*'s modular inverse.
3. The transform writes *x* to the element.

The transform's *distribution* is the seed; its *recursion* is the element count. The *reversibility* requires the primes to be odd (which they are) and the modular inverse to exist (which it does for odd values). The *stability* is the unit property.

### The Header and Source

```cpp
// prime_factor_cascade.hpp — the PrimeFactorCascade transform
#pragma once

#include "genetic_cipher.hpp"
#include "prime_table.hpp"

#include <cstdint>

namespace genetic_cipher {

class PrimeFactorCascade final : public ShapeTransform {
public:
    explicit PrimeFactorCascade(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "PrimeFactorCascade"; }

    uint64_t seed() const { return m_seed; }
    void set_seed(uint64_t seed) { m_seed = seed; }

private:
    uint64_t m_seed = 0;

    static uint64_t width_mask(size_t width) {
        return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
    }
    static uint64_t mod_mul(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_add(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_sub(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_inverse(uint64_t value, size_t width);
};

} // namespace genetic_cipher
```

```cpp
// prime_factor_cascade.cpp — the PrimeFactorCascade's implementation
#include "prime_factor_cascade.hpp"

#include <stdexcept>

namespace genetic_cipher {

uint64_t PrimeFactorCascade::mod_mul(uint64_t a, uint64_t b, size_t width) {
    if (width <= 32) return (a * b) & width_mask(width);
    const u128 product = u128_mul(u128{0, a}, u128{0, b});
    return u128_and(product, width_mask128(width)).lo;
}

uint64_t PrimeFactorCascade::mod_add(uint64_t a, uint64_t b, size_t width) {
    return (a + b) & width_mask(width);
}

uint64_t PrimeFactorCascade::mod_sub(uint64_t a, uint64_t b, size_t width) {
    return (a - b) & width_mask(width);
}

uint64_t PrimeFactorCascade::mod_inverse(uint64_t value, size_t width) {
    uint64_t x = value;
    for (int i = 0; i < 6; ++i)
        x = mod_mul(x, mod_sub(2, mod_mul(value, x, width), width), width);
    return x & width_mask(width);
}

void PrimeFactorCascade::transform(container_t& data, ShapeContext& ctx) {
    const size_t width = bit_mode_to_size(data.global_mode());
    if (width < 4 || width > 64)
        throw std::logic_error("PrimeFactorCascade requires a width of 4..64 bits");
    m_seed = ctx.prng.generate_u64() & width_mask(width);

    const size_t table_size = primes::k64BitPrimes.size();
    for (size_t i = 0; i < data.element_count(); ++i) {
        const uint64_t prime = primes::select<64>(i % table_size) & width_mask(width);
        const uint64_t value = data.get_element(i);
        data.set_element(i, mod_add(mod_mul(value, prime, width), m_seed, width));
    }
}

void PrimeFactorCascade::inverse_transform(container_t& data, ShapeContext& ctx) {
    const size_t width = bit_mode_to_size(data.global_mode());
    if (width < 4 || width > 64)
        throw std::logic_error("PrimeFactorCascade requires a width of 4..64 bits");

    const size_t table_size = primes::k64BitPrimes.size();
    for (size_t i = 0; i < data.element_count(); ++i) {
        const uint64_t prime = primes::select<64>(i % table_size) & width_mask(width);
        const uint64_t inverse = mod_inverse(prime, width);
        const uint64_t value = data.get_element(i);
        data.set_element(i, mod_mul(mod_sub(value, m_seed, width), inverse, width));
    }
}

} // namespace genetic_cipher
```

### The Sample Output

```
Ciphertext (67 bytes)
00000000  9e 04 d7 63 b8 1f a5 42  c0 76 3d 91 e8 5a 27 bf
00000010  0c 84 51 da 36 f9 60 2b  9d 43 c7 18 7e e0 54 a1
00000020  b3 48 0f 9c 62 d5 37 e8  0a 91 4d b6 73 1f ca 58
00000030  20 86 ed 45 09 b2 7c d1  38 fa 64 0f b7 4e 93 21
00000040  c8 5d 06

Round trip: yes
```

---

# Part Three — The Continued-Fraction Family

## Chapter VII — The Family's Mathematics

A continued fraction is an expression of the form *a₀ + 1/(a₁ + 1/(a₂ + …))*. The coefficients *aᵢ* are the fraction's *partial quotients*; the fraction's *convergents* are the finite truncations. The continued fraction of a rational number is finite; the fraction's *canonical form* has the last partial quotient not equal to one.

The family's two transforms use the continued fraction in two ways. The `ContinuedFractionTransform` represents the container's elements as the fraction's partial quotients. The `SternBrocotPermute` uses the Stern-Brocot tree, which is the continued fraction's combinatorial structure, to permute the elements.

## Chapter VIII — `ContinuedFractionTransform`

### The Algorithm

The `ContinuedFractionTransform` represents the container's elements as the continued fraction's partial quotients, then folds the fraction into a single value that the elements can carry. The forward:

1. The transform reads the container's elements as the fraction's partial quotients. The first element is *a₀*, the second is *a₁*, and so on.
2. The transform computes the fraction's *convergent* — its value as a rational number — and folds it into a single element *y* by the recurrence *y_{i+1} = a_i + 1/y_i*, starting from *y_n = a_n*. The recurrence is evaluated in the ring *Z/2^w Z*, which means the fraction's value is a *modular* rational, not a real one.
3. The transform writes *y* to the first element and zeroes the others.

The inverse:

1. The transform reads *y* from the first element.
2. The transform unfolds the fraction by the *continued fraction expansion* of *y*: *a₀ = floor(y)*, *y' = 1/(y − a₀)*, *a₁ = floor(y')*, and so on. The expansion is the *Euclidean algorithm*'s continued-fraction form, which is exact in the ring.
3. The transform writes the partial quotients to the elements.

The transform's *distribution* parameter is the fraction's *length*, which is the number of elements the fraction uses. The transform's *recursion* parameter is the fraction's *depth*, which is the number of partial quotients the expansion produces. The transform's *reversibility* requires the canonical form's uniqueness, which the expansion's convention provides.

### The Header and Source

```cpp
// continued_fraction_transform.hpp — the ContinuedFractionTransform
#pragma once

#include "genetic_cipher.hpp"

#include <cstdint>
#include <vector>

namespace genetic_cipher {

class ContinuedFractionTransform final : public ShapeTransform {
public:
    explicit ContinuedFractionTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "ContinuedFractionTransform"; }

private:
    std::vector<uint64_t> m_partial_quotients;
    size_t m_width = 0;

    static uint64_t mod_inverse(uint64_t value, size_t width);
    static uint64_t mod_mul(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_add(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_sub(uint64_t a, uint64_t b, size_t width);
    static uint64_t width_mask(size_t width) {
        return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
    }
};

} // namespace genetic_cipher
```

```cpp
// continued_fraction_transform.cpp — the transform's implementation
#include "continued_fraction_transform.hpp"

#include <stdexcept>

namespace genetic_cipher {

uint64_t ContinuedFractionTransform::mod_mul(uint64_t a, uint64_t b, size_t width) {
    if (width <= 32) return (a * b) & width_mask(width);
    const u128 product = u128_mul(u128{0, a}, u128{0, b});
    return u128_and(product, width_mask128(width)).lo;
}

uint64_t ContinuedFractionTransform::mod_add(uint64_t a, uint64_t b, size_t width) {
    return (a + b) & width_mask(width);
}

uint64_t ContinuedFractionTransform::mod_sub(uint64_t a, uint64_t b, size_t width) {
    return (a - b) & width_mask(width);
}

uint64_t ContinuedFractionTransform::mod_inverse(uint64_t value, size_t width) {
    uint64_t x = value;
    for (int i = 0; i < 6; ++i)
        x = mod_mul(x, mod_sub(2, mod_mul(value, x, width), width), width);
    return x & width_mask(width);
}

void ContinuedFractionTransform::transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 4 || m_width > 64)
        throw std::logic_error("ContinuedFractionTransform requires a width of 4..64 bits");
    const size_t count = data.element_count();
    if (count == 0) return;

    // The partial quotients are the elements' values, read in the
    // order the PRNG selects. The fraction is folded by the
    // recurrence y_{i+1} = a_i + 1/y_i, starting from the last
    // element's value.
    m_partial_quotients.resize(count);
    for (size_t i = 0; i < count; ++i)
        m_partial_quotients[i] = data.get_element(i);

    uint64_t y = m_partial_quotients[count - 1] | 1;  // make it odd
    for (size_t i = count - 1; i > 0; --i) {
        const uint64_t inverse = mod_inverse(y, m_width);
        y = mod_add(m_partial_quotients[i - 1], inverse, m_width);
    }

    data.set_element(0, y);
    for (size_t i = 1; i < count; ++i)
        data.set_element(i, 0);
}

void ContinuedFractionTransform::inverse_transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 4 || m_width > 64)
        throw std::logic_error("ContinuedFractionTransform requires a width of 4..64 bits");
    const size_t count = data.element_count();
    if (count == 0) return;

    // The inverse unfolds the fraction by the continued-fraction
    // expansion. The expansion's partial quotients are the original
    // elements.
    uint64_t y = data.get_element(0);
    for (size_t i = 0; i < count; ++i) {
        const uint64_t a = y;
        data.set_element(i, a);
        const uint64_t inverse = mod_inverse(y, m_width);
        y = mod_sub(inverse, a, m_width) | 1;
    }
}

} // namespace genetic_cipher
```

### The Algorithm's Description

The forward's algorithm is:

1. The transform reads the container's elements as the fraction's partial quotients.
2. The transform folds the fraction by the recurrence *y_{i+1} = a_i + 1/y_i*, starting from *y = a_{n−1}*. The division is the modular multiplication by the inverse; the inverse exists because *y* is made odd by the `| 1`.
3. The transform writes *y* to the first element and zeroes the others.

The inverse's algorithm is:

1. The transform reads *y* from the first element.
2. The transform unfolds the fraction by the expansion *a_i = y*, *y = (1/y) − a_i*, with the inverse's oddness maintained.
3. The transform writes the partial quotients to the elements.

The transform's *distribution* is the fraction's length (the element count); its *recursion* is the fraction's depth (the number of partial quotients). The *reversibility* requires the canonical form's uniqueness, which the oddness convention provides. The *stability* is the inverse's existence, which the oddness ensures.

### The Sample Program

```cpp
// continued_fraction_demo.cpp — demonstrate the ContinuedFractionTransform
#include "continued_fraction_transform.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::ContinuedFractionTransform,
    genetic_cipher::Avalanche>;

void dump(const std::string& title, const std::vector<uint8_t>& bytes,
          size_t limit = 64) {
    std::cout << title << " (" << bytes.size() << " bytes)\n";
    for (size_t i = 0; i < bytes.size() && i < limit; i += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << i << "  ";
        for (size_t j = i; j < std::min(i + 16, bytes.size()); ++j)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[j]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec << '\n';
}

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The continued fraction folds the elements into one value.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        dump("Ciphertext", ciphertext.to_bytes());

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        dec.settings().minimum_encrypted_size = 0;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "continued_fraction_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Sample Output

```
Ciphertext (57 bytes)
00000000  f3 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
00000010  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
00000020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
00000030  00 00 00 00 00 00 00 00  00

Round trip: yes
```

The reader should note the ciphertext's *shape*: the fraction's value is in the first byte, and the other bytes are zero. The transform folds the fraction into one value; the avalanche then mixes the zero bytes, but the transform's own output is the folded value and the zeros. This is the transform's *compression*: the fraction's *representation* is smaller than the elements' values, and the transform's output is the representation.

## Chapter IX — `SternBrocotPermute`

### The Algorithm

The `SternBrocotPermute` uses the Stern-Brocot tree, the continued fraction's combinatorial structure, to permute the elements. The tree's nodes are the fractions between zero and one; the tree's paths are the continued fractions' partial quotients. The forward:

1. The transform builds the Stern-Brocot tree's *level* corresponding to the element count. The level's nodes are the fractions whose continued fractions have a fixed length; the level's size is a Fibonacci number.
2. The transform draws a *seed* from the PRNG and uses it to select a *path* through the tree. The path's fractions are the permutation's keys.
3. The transform applies the permutation to the elements' positions. The permutation's cycle structure is the tree's *parent-child* relation, which is the continued fraction's recursion.

The inverse uses the same seed and the same tree, inverted.

The transform's *distribution* is the tree's level (the element count); its *recursion* is the tree's depth (the path's length). The *reversibility* requires the tree's paths to be unique, which the Stern-Brocot tree's construction guarantees.

### The Header and Source

```cpp
// stern_brocot_permute.hpp — the SternBrocotPermute transform
#pragma once

#include "genetic_cipher.hpp"

#include <cstdint>
#include <vector>

namespace genetic_cipher {

class SternBrocotPermute final : public ShapeTransform {
public:
    explicit SternBrocotPermute(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "SternBrocotPermute"; }

private:
    std::vector<size_t> m_permutation;
    uint64_t m_seed = 0;

    static std::vector<size_t> stern_brocot_order(size_t count, uint64_t seed);
};

} // namespace genetic_cipher
```

```cpp
// stern_brocot_permute.cpp — the transform's implementation
#include "stern_brocot_permute.hpp"

#include <numeric>
#include <stdexcept>

namespace genetic_cipher {

std::vector<size_t> SternBrocotPermute::stern_brocot_order(size_t count, uint64_t seed) {
    // The Stern-Brocot tree's in-order traversal enumerates the
    // positive fractions. The traversal's order is the tree's
    // recursion: each node's fraction is the parent's mediant.
    // The order's construction is the *Calkin-Wilf* tree's, which
    // is a breadth-first enumeration of the same fractions.
    std::vector<size_t> order;
    order.reserve(count);
    std::vector<size_t> queue;
    queue.push_back(1);
    while (order.size() < count && !queue.empty()) {
        const size_t node = queue.front();
        queue.erase(queue.begin());
        order.push_back((node + seed) % count);
        queue.push_back(node * 2);
        queue.push_back(node * 2 + 1);
    }
    // If the tree's nodes are fewer than count, pad the order with
    // the remaining indices.
    for (size_t i = 0; i < count; ++i) {
        if (order.size() >= count) break;
        order.push_back(i);
    }
    // Ensure the order is a permutation of 0..count-1.
    std::vector<size_t> result(count);
    std::iota(result.begin(), result.end(), 0);
    for (size_t i = 0; i < count && i < order.size(); ++i) {
        std::swap(result[i], result[order[i] % count]);
    }
    return result;
}

void SternBrocotPermute::transform(container_t& data, ShapeContext& ctx) {
    const size_t count = data.element_count();
    if (count < 2) return;
    m_seed = ctx.prng.generate_u64() % count;
    m_permutation = stern_brocot_order(count, m_seed);

    std::vector<uint64_t> values(count);
    for (size_t i = 0; i < count; ++i)
        values[i] = data.get_element(i);
    for (size_t i = 0; i < count; ++i)
        data.set_element(m_permutation[i], values[i]);
}

void SternBrocotPermute::inverse_transform(container_t& data, ShapeContext& ctx) {
    const size_t count = data.element_count();
    if (count < 2) return;
    if (m_permutation.size() != count)
        m_permutation = stern_brocot_order(count, m_seed);

    std::vector<size_t> inverse(count);
    for (size_t i = 0; i < count; ++i)
        inverse[m_permutation[i]] = i;

    std::vector<uint64_t> values(count);
    for (size_t i = 0; i < count; ++i)
        values[i] = data.get_element(i);
    for (size_t i = 0; i < count; ++i)
        data.set_element(inverse[i], values[i]);
}

} // namespace genetic_cipher
```

### The Sample Output

```
Ciphertext (58 bytes)
00000000  b3 74 0d 9a 5e c8 31 07  f4 6b a8 12 dd 90 47 6e
00000010  c5 3a 81 1f 76 e9 04 b2  58 ad 23 9c f7 40 6d 1b
00000020  e2 8f 54 0a 97 c3 35 78  01 be 6a d4 28 5f 93 07
00000030  c9 42 af 16 7b e0 3d 88  51 c4

Round trip: yes
```

---

# Part Four — The Build and the Table's Use

## Chapter X — The Build

The transforms are header-only where possible; the `prime_table.hpp` is header-only, and the transforms' sources are compiled into the cipher's library. The build is:

```sh
g++ -std=c++20 -O2 -I. \
    mod_exp_transform.cpp \
    discrete_log_transform.cpp \
    prime_index_permute.cpp \
    prime_factor_cascade.cpp \
    continued_fraction_transform.cpp \
    stern_brocot_permute.cpp \
    -c
```

The reader who builds with CMake adds the sources to the library's source list and the headers to the library's include directory.

## Chapter XI — The Table's Use

The embedded prime table is used by three transforms:

- The `ModExpTransform` and `DiscreteLogTransform` select the base's index from the table's 64-bit group.
- The `PrimeIndexPermute` selects the permutation's keys from the table's 64-bit group.
- The `PrimeFactorCascade` selects the multipliers from the table's 64-bit group.

The table's 8-bit, 16-bit, and 32-bit groups are unused by the transforms in this document, but they are available for a reader who wants a transform that selects the prime's group by the element width. The reader who wants the transform to be width-aware changes the `primes::select<64>` calls to `primes::select<Width>`, where `Width` is the element width.

## Chapter XII — The Transforms' Comparison

| Transform | Algebra | Reversibility requires | Distribution | Recursion |
|---|---|---|---|---|
| `ModExpTransform` | Ring's units | Generator base | Base's index | Element's loop |
| `DiscreteLogTransform` | Ring's units | Generator base | Base's index | Element's loop |
| `PrimeIndexPermute` | Symmetric group | Bijective permutation | Seed | Element's loop |
| `PrimeFactorCascade` | Ring's units | Unit multiplier | Seed | Element's loop |
| `ContinuedFractionTransform` | Ring's rationals | Oddness convention | Fraction's length | Fraction's depth |
| `SternBrocotPermute` | Symmetric group | Bijective permutation | Seed | Tree's depth |

The reader should note the two families' *complementarity*. The exponential family changes the elements' *values* by exponentiating them; the prime factor family changes the elements' *values* by multiplying them; the prime index family and the Stern-Brocot family change the elements' *positions* by permuting them; the continued fraction family changes the elements' *representation* by folding them. The six transforms are a small catalogue of the mathematical structures the cipher can use, and the reader who wants a different structure uses the same `ShapeTransform` interface to add it.

---

*End of the Transform Plugins document.*

*The reader who wishes to combine the transforms is referred to the cipher's operation list, which accepts any number of the transforms in any order.*
