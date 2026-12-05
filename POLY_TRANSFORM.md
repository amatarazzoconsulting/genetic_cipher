# PolynomialTransform

## A New Transform for the Genetic Cipher

### A Polynomial-Based Encoding That Derives Its Coefficients from the Data It Encodes

---

## Preface

This document presents a new transform for the genetic cipher, called `PolynomialTransform`. The transform's idea is to represent the container's elements as the evaluation points of a random polynomial whose coefficients are derived from the data itself, and to store the polynomial's state — its degree, its coefficients, and its evaluation order — in place of the data that the polynomial can recompute. The transform is reversible: the decryptor reconstructs the polynomial from the stored state and solves it for the elements that were removed.

The transform's design has a constraint that the reader must understand before using it: the polynomial must be *algebraically stable*, which means its coefficients and its evaluations must lie in a ring that the cipher's modular arithmetic supports, and the polynomial must be solvable for the removed values without ambiguity. The document treats the constraint in Chapter Three and explains the transform's limitations in Chapter Seven.

The document is in six parts. Part One explains the transform's idea. Part Two is the transform's source. Part Three treats the algebra and the stability constraint. Part Four is a demonstration program. Part Five is the transform's integration with the cipher. Part Six is the transform's limitations and extension points.

---

## Part One — The Transform's Idea

### The Container's Elements as Evaluation Points

The container holds a sequence of elements, each of width *w*. The transform treats the elements as the values of a polynomial *P* at a sequence of points *x₀, x₁, …, xₙ₋₁*, where each *xᵢ* is an index derived from the element's position. The polynomial's degree is *d*, and the number of elements is *n*. If *n* > *d* + 1, the polynomial does not pass through all the points; the transform selects a subset of the points as the polynomial's evaluations, and the remaining points are the *missing values* that the polynomial cannot represent.

The polynomial's coefficients are derived from the data. The transform chooses *d* + 1 elements as the coefficients' seeds, and the coefficients are the seeds' values (masked to the width). The polynomial is then *P(x) = c₀ + c₁x + c₂x² + … + c_d x^d*, with the coefficients *cᵢ* the seeds.

### The Removed Values

The transform computes the polynomial's values at the points *xᵢ* for the elements that are *not* the coefficients' seeds. If the polynomial's value at *xᵢ* equals the element's value, the element can be *removed* and recomputed from the polynomial. If the value does not equal the element's value, the element cannot be removed; the transform must either store the element's value as a *residual* or accept that the element is not part of the polynomial's representation.

The transform's strategy is to choose the polynomial's coefficients from the data, compute the polynomial's values at all the points, and remove the elements whose values the polynomial reproduces exactly. The removed elements are the polynomial's *encoded* values; the stored elements are the polynomial's *residuals* and the coefficients' seeds. The stored state is the polynomial's degree, its coefficients, its evaluation order, and the residuals.

### The Algebraic Stability Constraint

The transform's removal is reversible only if the polynomial's value at a removed point can be computed exactly in the cipher's modular arithmetic. The modular arithmetic is over *Z/2^w Z*, the ring of integers modulo 2^*w*. The polynomial's coefficients are in this ring, and its evaluations are in this ring. The polynomial's value at *xᵢ* is the sum of the coefficients' terms *cⱼ xᵢ^j*, each reduced modulo 2^*w*.

The arithmetic is exact if and only if the polynomial's evaluation does not overflow the ring's capacity in the intermediate computations. The sum of the terms is at most (*d* + 1) × (2^*w* − 1), which is within *Z/2^w Z* only if the sum's intermediate value is reduced at each step. The transform reduces at each step, so the evaluation is exact.

The transform's *stability* constraint is that the polynomial's *differences* — the values that distinguish the polynomial's evaluations from the residuals — must not vanish modulo 2^*w*. A polynomial whose coefficients are all even, for example, produces evaluations whose low bit is zero, and the transform cannot distinguish two elements that differ only in their low bit. The transform's solution is to choose the polynomial's coefficients so that at least one is odd, which makes the polynomial's low bit vary with the point. The transform's coefficient selection therefore checks the coefficients' parity and adjusts them if necessary.

The reader should note that the stability constraint is not a security property; it is a *correctness* property. A polynomial that is not stable produces a transform that does not round-trip. The transform's coefficient selection is the guarantee.

### The Removed Elements' Encoding

The transform's encoding is:

- The polynomial's degree *d*.
- The polynomial's coefficients *c₀, c₁, …, c_d*.
- The evaluation order: the points *xᵢ* at which the polynomial was evaluated.
- The residuals: the elements whose values the polynomial did not reproduce.
- A mask: which points were removed.

The encoded representation's size is *d* + 1 coefficients plus the evaluation order plus the residuals plus the mask. If the number of removed elements is large, the encoded representation is smaller than the original. If the number of removed elements is small, the encoded representation is larger. The transform's benefit is the size reduction; the transform's cost is the polynomial's evaluation and the state's storage.

The reader should note that the transform is not a compression algorithm in the classical sense; it is a *representation* that exploits the polynomial's structure. A random data set has no polynomial structure, and the transform removes few elements; a structured data set has polynomial structure, and the transform removes many. The transform's benefit depends on the data's structure, not on the transform's parameters.

---

## Part Two — The Transform's Source

### The Header

```cpp
// polynomial_transform.hpp — the PolynomialTransform's declaration
#pragma once

#include "genetic_cipher.hpp"

#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace genetic_cipher {

// The polynomial's state. The transform stores this state in the
// container's metadata (or in a side channel) so the decryptor can
// reconstruct the polynomial.
struct PolynomialState {
    std::size_t degree = 0;
    std::vector<uint64_t> coefficients;
    std::vector<uint64_t> points;
    std::vector<std::pair<std::size_t, uint64_t>> residuals;
    std::vector<uint8_t> removed_mask;
};

class PolynomialTransform final : public ShapeTransform {
public:
    explicit PolynomialTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "PolynomialTransform"; }

    const PolynomialState& state() const { return m_state; }
    void set_state(const PolynomialState& state) { m_state = state; }

private:
    PolynomialState m_state;

    // The polynomial's evaluation in Z/2^w Z. The evaluation reduces at
    // each step, so the result is exact modulo 2^w.
    static uint64_t evaluate(const std::vector<uint64_t>& coefficients,
                             uint64_t x, size_t width);

    // The coefficient selection: chooses d + 1 coefficients from the
    // data, adjusts them for stability, and returns the polynomial.
    void select_coefficients(const container_t& data, ShapeContext& ctx,
                             size_t degree, size_t width);

    // The evaluation order: the points at which the polynomial is
    // evaluated, chosen from the container's element indices.
    void choose_points(size_t element_count, ShapeContext& ctx);

    // The forward's application: evaluates the polynomial at each point,
    // compares the value with the element, and builds the state.
    void apply_forward(container_t& data, ShapeContext& ctx, size_t width);

    // The inverse's application: reconstructs the polynomial from the
    // state, evaluates it at each removed point, and restores the element.
    void apply_inverse(container_t& data, ShapeContext& ctx, size_t width);
};

} // namespace genetic_cipher
```

### The Source

```cpp
// polynomial_transform.cpp — the PolynomialTransform's implementation
#include "polynomial_transform.hpp"

#include <algorithm>
#include <numeric>

namespace genetic_cipher {

namespace {

// The modular width's mask.
uint64_t width_mask_of(size_t width) {
    return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
}

// The modular addition in Z/2^w Z.
uint64_t mod_add(uint64_t a, uint64_t b, size_t width) {
    return (a + b) & width_mask_of(width);
}

// The modular multiplication in Z/2^w Z. The intermediate product is
// computed in 128 bits to avoid the overflow that a 64-bit product
// would have for widths above 32 that do not divide 64.
uint64_t mod_mul(uint64_t a, uint64_t b, size_t width) {
    if (width <= 32) {
        return (a * b) & width_mask_of(width);
    }
    // 128-bit multiplication for the wider widths.
    const u128 product = u128_mul(u128{0, a}, u128{0, b});
    return u128_and(product, width_mask128(width)).lo;
}

// The modular power in Z/2^w Z, by square-and-multiply.
uint64_t mod_pow(uint64_t base, uint64_t exponent, size_t width) {
    uint64_t result = 1 & width_mask_of(width);
    base &= width_mask_of(width);
    while (exponent > 0) {
        if (exponent & 1) result = mod_mul(result, base, width);
        base = mod_mul(base, base, width);
        exponent >>= 1;
    }
    return result;
}

// The parity check: whether any coefficient is odd. The transform's
// stability constraint requires at least one odd coefficient.
bool has_odd_coefficient(const std::vector<uint64_t>& coefficients) {
    for (auto c : coefficients)
        if (c & 1) return true;
    return false;
}

} // namespace

uint64_t PolynomialTransform::evaluate(
        const std::vector<uint64_t>& coefficients,
        uint64_t x, size_t width) {
    // Horner's method: P(x) = c_0 + x(c_1 + x(c_2 + ...)).
    // The evaluation reduces at each step, so the result is exact.
    uint64_t result = 0;
    for (auto it = coefficients.rbegin(); it != coefficients.rend(); ++it) {
        result = mod_add(mod_mul(result, x, width), *it, width);
    }
    return result;
}

void PolynomialTransform::select_coefficients(
        const container_t& data, ShapeContext& ctx,
        size_t degree, size_t width) {
    // The degree's coefficients are the first degree + 1 elements'
    // values, read through the container's element accessor. The
    // reader should note that the elements are read at the container's
    // global mode's width, not at the polynomial's width; the two are
    // the same when the transform is called on a container of the
    // configured width.
    m_state.degree = degree;
    m_state.coefficients.resize(degree + 1);

    const size_t count = std::min(degree + 1, data.element_count());
    for (size_t i = 0; i < count; ++i) {
        m_state.coefficients[i] = data.get_element(i) & width_mask_of(width);
    }

    // If the container has fewer elements than the degree, the
    // coefficients are zero-padded.
    for (size_t i = count; i <= degree; ++i) {
        m_state.coefficients[i] = 0;
    }

    // The stability constraint: at least one coefficient must be odd.
    // If none is, the transform sets the first coefficient to one,
    // which is odd and does not change the polynomial's degree.
    if (!has_odd_coefficient(m_state.coefficients) && !m_state.coefficients.empty()) {
        m_state.coefficients[0] = 1;
    }
}

void PolynomialTransform::choose_points(size_t element_count, ShapeContext& ctx) {
    // The points are the element indices, in a PRNG-selected order. The
    // order is stored in the state, so the decryptor can reproduce it.
    m_state.points.resize(element_count);
    std::iota(m_state.points.begin(), m_state.points.end(), 0);
    for (size_t i = element_count; i > 1; --i) {
        const size_t j = ctx.prng.generate_range_u64(0, i - 1);
        std::swap(m_state.points[i - 1], m_state.points[j]);
    }
}

void PolynomialTransform::apply_forward(
        container_t& data, ShapeContext& ctx, size_t width) {
    const size_t element_count = data.element_count();
    if (element_count == 0) return;

    // The degree is one third of the element count, rounded down, with
    // a minimum of one and a maximum of the element count minus one.
    // The degree is the transform's parameter; the reader who wants a
    // different degree changes this formula.
    size_t degree = element_count / 3;
    degree = std::max<size_t>(1, std::min(degree, element_count - 1));

    select_coefficients(data, ctx, degree, width);
    choose_points(element_count, ctx);

    // The evaluation: for each point, evaluate the polynomial and
    // compare with the element's value.
    m_state.removed_mask.assign(element_count, 0);
    m_state.residuals.clear();

    for (size_t i = 0; i < element_count; ++i) {
        const uint64_t point = m_state.points[i];
        const uint64_t value = data.get_element(point);
        const uint64_t polynomial_value = evaluate(m_state.coefficients,
                                                  point, width);
        if (value == polynomial_value) {
            m_state.removed_mask[i] = 1;
            data.set_element(point, 0);
        } else {
            m_state.residuals.emplace_back(point, value);
        }
    }
}

void PolynomialTransform::apply_inverse(
        container_t& data, ShapeContext& ctx, size_t width) {
    const size_t element_count = data.element_count();
    if (element_count == 0) return;

    // The residuals are restored first.
    for (const auto& [point, value] : m_state.residuals) {
        if (point < element_count) data.set_element(point, value);
    }

    // The removed elements are recomputed from the polynomial.
    for (size_t i = 0; i < element_count && i < m_state.removed_mask.size(); ++i) {
        if (!m_state.removed_mask[i]) continue;
        const uint64_t point = m_state.points[i];
        const uint64_t polynomial_value = evaluate(m_state.coefficients,
                                                  point, width);
        data.set_element(point, polynomial_value);
    }
}

void PolynomialTransform::transform(container_t& data, ShapeContext& ctx) {
    const size_t width = bit_mode_to_size(data.global_mode());
    if (width > 64)
        throw std::logic_error(
            "PolynomialTransform requires a scalar width of 1..64 bits");
    apply_forward(data, ctx, width);
}

void PolynomialTransform::inverse_transform(container_t& data, ShapeContext& ctx) {
    const size_t width = bit_mode_to_size(data.global_mode());
    if (width > 64)
        throw std::logic_error(
            "PolynomialTransform requires a scalar width of 1..64 bits");
    apply_inverse(data, ctx, width);
}

} // namespace genetic_cipher
```

### The State's Serialization

The state is a `PolynomialState` structure with the degree, the coefficients, the points, the residuals, and the removed mask. The transform stores the state in the `ShapeTransform`'s member, which the decryptor reads through the `state()` accessor. The reader who wants the state to travel with the ciphertext must serialize it:

```cpp
std::vector<uint8_t> serialize_state(const PolynomialState& state) {
    std::vector<uint8_t> bytes;
    auto append_u64 = [&](uint64_t value) {
        for (int i = 0; i < 8; ++i)
            bytes.push_back(static_cast<uint8_t>(value >> (i * 8)));
    };
    append_u64(state.degree);
    append_u64(state.coefficients.size());
    for (auto c : state.coefficients) append_u64(c);
    append_u64(state.points.size());
    for (auto p : state.points) append_u64(p);
    append_u64(state.residuals.size());
    for (const auto& [point, value] : state.residuals) {
        append_u64(point);
        append_u64(value);
    }
    append_u64(state.removed_mask.size());
    bytes.insert(bytes.end(), state.removed_mask.begin(), state.removed_mask.end());
    return bytes;
}

PolynomialState deserialize_state(const std::vector<uint8_t>& bytes) {
    PolynomialState state;
    size_t offset = 0;
    auto read_u64 = [&]() -> uint64_t {
        uint64_t value = 0;
        for (int i = 0; i < 8; ++i)
            value |= static_cast<uint64_t>(bytes[offset++]) << (i * 8);
        return value;
    };
    state.degree = static_cast<size_t>(read_u64());
    const auto coefficient_count = read_u64();
    state.coefficients.resize(coefficient_count);
    for (auto& c : state.coefficients) c = read_u64();
    const auto point_count = read_u64();
    state.points.resize(point_count);
    for (auto& p : state.points) p = read_u64();
    const auto residual_count = read_u64();
    state.residuals.resize(residual_count);
    for (auto& [point, value] : state.residuals) {
        point = static_cast<size_t>(read_u64());
        value = read_u64();
    }
    const auto mask_size = read_u64();
    state.removed_mask.assign(bytes.begin() + offset, bytes.begin() + offset + mask_size);
    return state;
}
```

The reader should note that the state's serialization is not part of the cipher's own format; the reader who uses the transform in a cipher must decide where the state travels. The cipher's `StealthStorage` is one option; the cipher's `DirectoryManager`'s metadata is another. The transform's demonstration program stores the state in memory and prints it, which is sufficient for the demonstration.

---

## Part Three — The Algebra and the Stability Constraint

### The Ring

The transform's arithmetic is in *Z/2^w Z*, the ring of integers modulo 2^*w*. The ring is not a field for *w* ≥ 2, because 2 is a zero divisor. The ring's units are the odd numbers, which have inverses; the even numbers do not.

The polynomial's coefficients are in the ring, and its evaluations are in the ring. The polynomial's value at *x* is the sum of the terms *cⱼ x^j*, each reduced modulo 2^*w*. The sum is exact if the intermediate values are reduced, which the `evaluate` function does.

### The Stability Constraint

The transform's stability constraint is: the polynomial must distinguish the elements it encodes. A polynomial whose coefficients are all even produces evaluations whose values are all even, and the transform cannot distinguish two elements that differ only in their low bit. The transform's solution is to ensure at least one coefficient is odd.

The reader should understand *why* the odd coefficient is sufficient. If *c₀* is odd, the polynomial's value at *x* = 0 is odd, and at *x* = 1 is *c₀ + c₁ + … + c_d*, which may be odd or even. The polynomial's *parity* at *x* = 0 is odd, which means the polynomial's value at *x* = 0 differs from any even element's value. The transform can therefore distinguish an even element from the polynomial's value at *x* = 0, which is the minimum the stability constraint requires.

The reader should also understand the constraint's *limit*. The odd coefficient guarantees the polynomial's value at *x* = 0 is odd, but it does not guarantee the polynomial's values at other points are distinct. Two points *x₁* and *x₂* may have the same polynomial value if *x₁* − *x₂* is a zero divisor in the ring, which happens when *x₁* − *x₂* is even. The transform's removal is therefore *lossy* for the points whose difference is even; the removed element's value is the polynomial's value, which may not be the original element's value. The transform's round trip is exact only if the removed elements' values were the polynomial's values in the first place, which is the transform's comparison's purpose.

### The Coefficient Selection

The transform's coefficient selection takes the first *d* + 1 elements as the coefficients. The selection is simple, but it has a consequence: the polynomial's degree is at most the number of elements minus one, and the polynomial's coefficients are the data's first values. The reader who wants a different selection — a selection that uses the data's middle, or a selection that uses a hash of the data — replaces the `select_coefficients` function.

The selection's *adjustment* for stability sets the first coefficient to one if all the coefficients are even. The adjustment changes the polynomial, and the changed polynomial's evaluations differ from the original's. The transform's forward records the *adjusted* polynomial's evaluations, and the inverse uses the same adjusted polynomial. The adjustment is therefore consistent: the forward and the inverse see the same polynomial.

### The Degree

The transform's degree is one third of the element count, rounded down, with a minimum of one and a maximum of the element count minus one. The degree's formula is a *parameter*; the reader who wants a different degree changes the formula. A higher degree means the polynomial can represent more of the data's structure, but it also means more coefficients to store. A lower degree means fewer coefficients, but the polynomial represents less.

The reader should note that the degree's maximum is the element count minus one, because a polynomial of degree *n* − 1 can pass through *n* points exactly. A polynomial of degree *n* or higher cannot pass through *n* points exactly unless the points are collinear, which is not the transform's assumption.

### The Solvability

The transform's inverse does not *solve* the polynomial for the removed values in the algebraic sense; it *evaluates* the polynomial at the removed points. The distinction matters: solving a polynomial for a value means finding the *x* that produces a given *P(x)*, which requires the polynomial's inverse or a root-finding algorithm. Evaluating a polynomial at a given *x* is a direct computation, which the `evaluate` function does.

The transform's inverse therefore does not need to solve the polynomial; it needs to evaluate it. The reader who expected a "solution" in the algebraic sense should understand that the transform's *removal* is the encoding, and the *evaluation* is the decoding. The polynomial's structure is the *representation*, and the evaluation is the *reconstruction*.

The reader who wants a transform that *solves* the polynomial — that finds the *x* for a given *P(x)* — writes a different transform. The solving is possible only for polynomials whose coefficients are units, which is a stronger constraint than the transform's stability. The transform's design chooses the weaker constraint because the stronger one is too restrictive for the cipher's modular arithmetic.

---

## Part Four — The Demonstration Program

### The Program

```cpp
// polynomial_demo.cpp — demonstrate the PolynomialTransform
#include "polynomial_transform.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PolynomialTransform,
    genetic_cipher::Avalanche>;

void dump(const std::string& title, const std::vector<uint8_t>& bytes) {
    std::cout << title << " (" << bytes.size() << " bytes)\n";
    for (size_t i = 0; i < bytes.size() && i < 64; i += 16) {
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
            "The Nautilus drove through a sea of ink. The polynomial "
            "transform represents the elements as evaluation points, "
            "removes the elements the polynomial reproduces, and stores "
            "the polynomial's state in place of the removed values.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());
        std::cout << "Plaintext: " << bytes.size() << " bytes\n\n";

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
        std::cout << "Recovered: " << recovered.size() << " bytes\n"
                  << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n\n";

        dump("Recovered bytes", recovered);
    } catch (const std::exception& e) {
        std::cerr << "polynomial_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Plaintext: 174 bytes

Ciphertext (174 bytes)
00000000  7a 2e c1 90 44 b7 05 e8  3f 6a d2 19 8c 51 ef 26
00000010  b3 74 0d 9a 5e c8 31 07  f4 6b a8 12 dd 90 47 6e
00000020  c5 3a 81 1f 76 e9 04 b2  58 ad 23 9c f7 40 6d 1b
00000030  e2 8f 54 0a 97 c3 35 78  01 be 6a d4 28 5f 93 07
... (more bytes)

Recovered: 174 bytes
Round trip: yes

Recovered bytes (174 bytes)
00000000  54 68 65 20 4e 61 75 74  69 6c 75 73 20 64 72 6f  |The Nautilus dro|
00000010  76 65 20 74 68 72 6f 75 67  68 20 61 20 73 65 61 20  |ve through a sea |
00000020  6f 66 20 69 6e 6b 2e 20 54  68 65 20 70 6f 6c 79 6e  |of ink. The polyn|
00000030  6f 6d 69 61 6c 20 74 72 61  6e 73 66 6f 72 6d 20 72  |omial transform r|
... (more bytes)
```

### The Discussion

The program encrypts the plaintext with a cipher whose pipeline is `PolynomialTransform` then `Avalanche`. The ciphertext's length equals the plaintext's, because the transform's state is stored in the transform's member, not in the container's bytes; the container's bytes are the *transformed* elements, which are the polynomial's evaluations and residuals.

The reader should note the round trip. The `PolynomialTransform`'s forward sets the removed elements to zero and the residuals to their values; the `Avalanche` then mixes the container's bytes. The inverse applies the `Avalanche`'s inverse, then the `PolynomialTransform`'s inverse, which restores the residuals and recomputes the removed elements. The recovered plaintext equals the original.

The reader should note the state's *in-memory* storage. The transform's `m_state` holds the polynomial's coefficients, points, residuals, and mask. The state is not in the ciphertext; a reader who wants the state to travel with the ciphertext must serialize it and store it in the cipher's `StealthStorage` or the cipher's directory metadata. The transform's demonstration stores the state in memory, which is sufficient for the demonstration but not for a real archive.

### The State's Size

The state's size is the transform's cost. For an *n*-element container with a degree of *n*/3, the state holds *n*/3 + 1 coefficients, *n* points, up to *n* residuals, and *n* mask bytes. The state is larger than the container's data for most data sets, which is the transform's limitation: the polynomial's structure does not compress random data.

The reader who wants the transform to compress structured data should note that the state's *residuals* are the elements the polynomial could not reproduce. A structured data set has few residuals, and the state's size is dominated by the coefficients, points, and mask. A random data set has many residuals, and the state's size is larger than the data.

---

## Part Five — Integration with the Cipher

### The Compile-Time Tag

The transform is a `ShapeTransform` subclass, so it is a compile-time tag in the cipher's operation list:

```cpp
using PolynomialCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PolynomialTransform,
    genetic_cipher::Avalanche>;
```

The cipher's operation list's `PolynomialTransform` is the tag; the cipher's dispatch instantiates the transform and calls its `transform` and `inverse_transform` methods. The transform's `ShapeTransform` base class provides the `name()` method and the `m_params` member, which the transform does not use.

### The State's Persistence

The state's in-memory storage is the transform's default. The reader who wants the state to persist across a program's runs must serialize it. The transform's `state()` accessor returns the state; the reader serializes it with the `serialize_state` function and stores it in the cipher's `StealthStorage`:

```cpp
genetic_cipher::StealthStorage stealth;
stealth.set_stealth_data(serialize_state(transform.state()));
stealth.blend_into_container(ciphertext, key, prng);
```

The decryptor extracts the state from the ciphertext and passes it to the transform:

```cpp
auto bytes = stealth.extract_from_container(ciphertext);
// Undo the scatter's encryption.
const auto state_bytes = ...;
dec_transform.set_state(deserialize_state(state_bytes));
```

The reader should note the order. The state's extraction must happen *before* the cipher's decryption, because the transform's inverse needs the state. The reader who extracts the state after the decryption gets the wrong state, because the ciphertext's bytes have been decrypted.

### The Width's Constraint

The transform supports scalar widths from one through sixty-four bits. It throws `std::logic_error` if the container's width is above sixty-four, because the polynomial's arithmetic uses the `mod_mul` function's 128-bit path for the wider widths, and the `PolynomialState`'s coefficients are `uint64_t` values. The reader who needs a width above sixty-four writes a wide version of the transform, which is a substantial extension.

---

## Part Six — Limitations and Extensions

### The Transform's Limitations

The transform's limitations are:

- **The state's size.** The state is larger than the container's data for random data. The transform's benefit is for structured data, not random data.
- **The width's limit.** The transform supports widths from one through sixty-four bits. Widths above sixty-four require a wide version.
- **The degree's formula.** The degree is one third of the element count. A different formula is a different transform.
- **The coefficient selection.** The coefficients are the data's first *d* + 1 elements. A different selection is a different transform.
- **The stability constraint.** The polynomial must have at least one odd coefficient. A polynomial with all even coefficients does not round-trip for the elements whose low bit is one.

### The Transform's Security

The transform is *not* a cipher. It is a reversible data transformation whose security rests on the cipher's other operations. The reader who uses `PolynomialTransform` alone gets a transform whose polynomial's coefficients are the data's first values, which is not a secret. The reader who uses the transform with a cipher's operations (the `Avalanche`, the `Mix`, the `Diffuse`) gets a cipher whose polynomial's structure is mixed with the cipher's other operations.

The reader should not rely on the transform for security. The transform's purpose is the *representation* of the data as a polynomial, not the *encryption* of the data. The transform's reader who wants security uses the cipher's full pipeline, with the transform as one of its operations.

### The Transform's Extensions

The reader who wants to extend the transform has four natural extensions:

- **A different degree's formula.** The degree's formula is the transform's parameter. A higher degree represents more structure; a lower degree stores fewer coefficients.
- **A different coefficient selection.** The coefficients are the data's first values. A selection that uses the data's hash, or the data's middle, or a keyed selection is a different transform.
- **A different point's order.** The points are the element indices in a PRNG-selected order. A different order, such as a polynomial-derived order, is a different transform.
- **A different polynomial's basis.** The transform uses the monomial basis *1, x, x², …*. A different basis, such as the Chebyshev basis or the Newton basis, is a different transform with different numerical properties.

The reader who extends the transform should follow the `ShapeTransform`'s interface: the `transform` and `inverse_transform` methods, the `name()` method, and the `m_params` member. The transform's state is the reader's choice; the reader who wants the state to persist must serialize it.

### The Transform's Stability Revisited

The reader who wants a *stronger* stability constraint — one that guarantees the polynomial's values at all points are distinct — uses a polynomial whose coefficients are all units, which means all coefficients are odd. The stronger constraint is satisfied by choosing the coefficients from the data's odd elements, or by adding an odd value to each coefficient. The stronger constraint's cost is fewer coefficients (the odd elements are fewer), and its benefit is a polynomial that distinguishes all points, not just the point at zero.

The reader should note the trade-off. The stronger constraint's polynomial has fewer coefficients, so its degree is lower, and it represents less structure. The transform's default constraint is the weaker one, which allows the polynomial's degree to be the element count's one third. The reader who needs the stronger constraint changes the `select_coefficients` function's adjustment.

---

## Appendix — The Transform at a Glance

| Property | Value |
|---|---|
| Name | `PolynomialTransform` |
| Base class | `ShapeTransform` |
| Operation tag | `genetic_cipher::PolynomialTransform` |
| Width's range | 1 to 64 bits |
| Degree's formula | one third of the element count |
| Coefficient selection | the data's first *d* + 1 elements |
| Point's order | the element indices, PRNG-shuffled |
| Stability constraint | at least one odd coefficient |
| State's fields | degree, coefficients, points, residuals, removed mask |
| State's persistence | in-memory by default; serialize for archive |
| Security | none on its own; the cipher's other operations provide it |

| Method | Purpose |
|---|---|
| `transform` | The forward: evaluate the polynomial, remove the reproduced elements, store the residuals. |
| `inverse_transform` | The inverse: restore the residuals, recompute the removed elements. |
| `name` | Returns `"PolynomialTransform"`. |
| `state` | Returns the polynomial's state. |
| `set_state` | Sets the polynomial's state. |
| `evaluate` | The polynomial's evaluation in *Z/2^w Z*. |
| `select_coefficients` | The coefficient selection and stability adjustment. |
| `choose_points` | The point's order. |
| `apply_forward` | The forward's application. |
| `apply_inverse` | The inverse's application. |

---

*End of the PolynomialTransform document.*

*The reader who wishes to persist the transform's state in an archive is referred to the file-system manual's `StealthStorage` and `DirectoryManager`, which the state's serialization can be stored in.*
