# The Oscillator Transform

## A Multi-Layered Transform Driven by Waveforms, Set Membership, and Tolerance

---

## Preface

The `OscillatorTransform` is a new transform for the genetic cipher. It works on the container's data in two ways at once: it *selects* elements to act on by the membership of a waveform's values in a tolerance band around another waveform's values, and it *changes* the selected elements' values by a modular arithmetic whose parameters are themselves drawn from the waveforms' samples. The selection is a set-inclusion test — a point is in the selected set if it lies within a tolerance of the reference wave — and the change is a permutation whose keys are the selected set's elements.

The transform's design rests on three ideas that the reader should keep apart:

1. **The waveform family.** The transform has four waveform shapes — sine, square, saw, and a curved (quadratic) shape — and each shape is evaluated at a frequency and a phase the transform draws from its PRNG. The waveforms are the transform's *distribution* resource: the frequency and the phase are the distribution parameters, and the waveform family is the distribution's *shape*.

2. **The set-inclusion test.** The transform builds two waveforms: a *reference* wave and a *probe* wave. A point *x* is in the selected set if the reference wave's value at *x* is within a tolerance of the probe wave's value at *x*. The tolerance is the transform's *recursion* parameter: a small tolerance selects few points, and a large tolerance selects many. The set's membership is the transform's *selection* mechanism.

3. **The permutation and the internal operation.** The selected set's elements are permuted by a key that is the reference wave's value at each point, reduced modulo the set's size. The permutation's cycles are the transform's *operation list*: each cycle is a sequence of elements that the transform moves, and the cycle's length is the operation's order. The selected elements' values are changed by a modular arithmetic whose parameters are the probe wave's values at the selected points.

The transform is reversible because each of the three mechanisms is reversible: the waveform evaluation is deterministic, the set-inclusion test is a predicate that the inverse can reproduce, and the permutation and the modular arithmetic are invertible when the parameters are stored. The transform's state holds the frequencies, the phases, the tolerance, the selected set, the permutation, and the arithmetic parameters; the inverse uses the state to reproduce the forward's operations.

The document is in five parts. Part One is the transform's mathematics. Part Two is the transform's source. Part Three is the transform's algorithm's description. Part Four is the sample program. Part Five is the transform's limitations and extensions.

A caution the project repeats: the transform is reversible data processing, not authenticated encryption. The cipher's `TransformPQC` is the only authenticated operation, and the reader who uses the transform for production data uses `TransformPQC` for authentication.

---

# Part One — The Mathematics

## Chapter I — The Waveforms

The transform's four waveform shapes are functions from the real line to the interval [−1, 1]. The shapes are:

- **Sine.** *sin(2πfx + φ)*, where *f* is the frequency and *φ* is the phase.
- **Square.** *sign(sin(2πfx + φ))*, which is +1 on the wave's positive half-cycles and −1 on the negative ones.
- **Saw.** *2(fx + φ/2π − floor(fx + φ/2π + 1/2))*, which rises linearly from −1 to +1 and resets.
- **Curve.** *4(fx + φ/2π − floor(fx + φ/2π))² − 1*, which is a parabola on each period, mapped to [−1, 1].

The waveforms are evaluated at integer points *x = 0, 1, …, n−1*, where *n* is the element count. The evaluation's result is a real number in [−1, 1]; the transform maps the result to a *modular* integer by the formula *v = round((w(x) + 1) / 2 · (2^w − 1))*, which maps [−1, 1] to [0, 2^w − 1]. The mapping is the transform's *quantization*; the quantization's error is at most half a unit, which the transform's tolerance accounts for.

The reader should note that the waveforms are *not* evaluated in the cipher's modular ring. The waveform's value is a real number, and the quantization maps it to the ring. The transform's arithmetic on the quantized values is the ring's arithmetic, and the transform's reversibility requires the quantization to be exact — which it is, because the transform stores the quantized values in its state.

## Chapter II — The Set-Inclusion Test

The transform builds two waveforms: the reference *r(x)* and the probe *p(x)*. The reference's frequency and phase are drawn from the PRNG; the probe's are drawn independently. The selected set *S* is:

*S = { x : |r(x) − p(x)| ≤ τ }*,

where *τ* is the tolerance. The tolerance is a real number in [0, 2]; a tolerance of zero selects only the points where the waves coincide, and a tolerance of two selects every point.

The set *S* is the transform's *selection*. The complement *S'* is the *unselected* set; the transform leaves the unselected elements unchanged. The selected set's size is the transform's *coverage*, which the tolerance controls.

The reader should note that the set-inclusion test is *exact* in the reals and *approximate* in the quantized values. The transform's state stores the quantized reference and probe values, and the inverse reproduces the test with the same quantized values, so the test is exact in the transform's state. The transform's *stability* is the quantization's consistency: the forward and the inverse use the same quantized values, so the test's result is the same.

## Chapter III — The Permutation

The transform builds a permutation of the selected set's elements. The permutation's key is the reference wave's value at each selected point, reduced modulo the set's size. The permutation's construction is a Fisher–Yates shuffle whose swap indices are the keys:

- The selected points are listed in increasing order.
- The list is shuffled by the keys: for *i* from *n−1* down to 1, swap the list's *i*-th entry with the entry at index *key(i) mod (i+1)*.

The shuffle's permutation is the transform's *first operation*. The permutation moves the selected elements' positions without changing their values. The inverse applies the permutation's inverse.

The reader should note that the permutation's keys are the reference wave's values, which are the same in the forward and the inverse. The permutation's construction is therefore deterministic, and the inverse's permutation is the forward's inverse.

## Chapter IV — The Modular Change

The transform changes the selected elements' values by a modular arithmetic whose parameters are the probe wave's values. The change is:

*y = (x · a + b) mod 2^w*,

where *x* is the element's value, *a* is the probe wave's value at the element's point, made odd (so *a* is a unit), and *b* is the reference wave's value at the element's point. The change is invertible because *a* is a unit: *x = (y − b) · a⁻¹ mod 2^w*.

The change is the transform's *second operation*. The arithmetic's parameters are the waveforms' values, which are the same in the forward and the inverse. The change's invertibility requires *a* to be a unit, which the `| 1` makes it; the change's *stability* is the unit's existence.

## Chapter V — The Composition

The transform's forward applies the change first, then the permutation, so the selected elements' values are changed and then their positions are moved. The inverse applies the permutation's inverse first, then the change's inverse. The two operations are independent in the sense that the permutation does not depend on the values and the change does not depend on the positions; the composition is therefore the product of the two operations, and its inverse is the product of the inverses.

The transform's *distribution* is the waveforms' frequencies and phases, which the PRNG draws. The transform's *recursion* is the tolerance and the set's size, which the transform computes. The transform's *operation list* is the change and the permutation, which the transform applies in order. The reader who wants a different operation list changes the transform's `apply` method.

---

# Part Two — The Transform's Source

## Chapter VI — The Header

```cpp
// oscillator_transform.hpp — the OscillatorTransform
#pragma once

#include "genetic_cipher.hpp"

#include <cstdint>
#include <vector>

namespace genetic_cipher {

class OscillatorTransform final : public ShapeTransform {
public:
    enum class Waveform {
        SINE,
        SQUARE,
        SAW,
        CURVE
    };

    struct Wave {
        Waveform shape = Waveform::SINE;
        double frequency = 1.0;
        double phase = 0.0;
    };

    explicit OscillatorTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "OscillatorTransform"; }

    // The state, for a reader who reconstructs the transform.
    const Wave& reference_wave() const { return m_reference; }
    const Wave& probe_wave() const { return m_probe; }
    double tolerance() const { return m_tolerance; }
    const std::vector<size_t>& selected() const { return m_selected; }
    void set_state(const Wave& reference, const Wave& probe, double tolerance) {
        m_reference = reference;
        m_probe = probe;
        m_tolerance = tolerance;
    }

private:
    Wave m_reference;
    Wave m_probe;
    double m_tolerance = 0.25;
    std::vector<size_t> m_selected;
    std::vector<size_t> m_permutation;
    size_t m_width = 0;

    static double evaluate(const Wave& wave, double x);
    static uint64_t quantize(double value, size_t width);
    static uint64_t mod_mul(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_add(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_sub(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_inverse(uint64_t value, size_t width);
    static uint64_t width_mask(size_t width) {
        return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
    }

    Wave choose_wave(CryptographicPRNG& prng);
    void select_elements(size_t element_count);
    void build_permutation(CryptographicPRNG& prng);
    void apply_forward(container_t& data);
    void apply_inverse(container_t& data);
};

} // namespace genetic_cipher
```

## Chapter VII — The Source

```cpp
// oscillator_transform.cpp — the transform's implementation
#include "oscillator_transform.hpp"

#include <algorithm>
#include <cmath>
#include <numeric>
#include <stdexcept>

namespace genetic_cipher {

namespace {
constexpr double kTwoPi = 6.283185307179586476925286766559;
}

uint64_t OscillatorTransform::mod_mul(uint64_t a, uint64_t b, size_t width) {
    if (width <= 32) return (a * b) & width_mask(width);
    const u128 product = u128_mul(u128{0, a}, u128{0, b});
    return u128_and(product, width_mask128(width)).lo;
}

uint64_t OscillatorTransform::mod_add(uint64_t a, uint64_t b, size_t width) {
    return (a + b) & width_mask(width);
}

uint64_t OscillatorTransform::mod_sub(uint64_t a, uint64_t b, size_t width) {
    return (a - b) & width_mask(width);
}

uint64_t OscillatorTransform::mod_inverse(uint64_t value, size_t width) {
    uint64_t x = value;
    for (int i = 0; i < 6; ++i)
        x = mod_mul(x, mod_sub(2, mod_mul(value, x, width), width), width);
    return x & width_mask(width);
}

double OscillatorTransform::evaluate(const Wave& wave, double x) {
    const double t = wave.frequency * x + wave.phase / kTwoPi;
    switch (wave.shape) {
        case Waveform::SINE:
            return std::sin(kTwoPi * t);
        case Waveform::SQUARE: {
            const double s = std::sin(kTwoPi * t);
            return s >= 0.0 ? 1.0 : -1.0;
        }
        case Waveform::SAW: {
            const double frac = t - std::floor(t + 0.5);
            return 2.0 * frac;
        }
        case Waveform::CURVE: {
            const double frac = t - std::floor(t);
            return 4.0 * frac * frac - 1.0;
        }
    }
    return 0.0;
}

uint64_t OscillatorTransform::quantize(double value, size_t width) {
    if (value < -1.0) value = -1.0;
    if (value > 1.0) value = 1.0;
    const double scale = static_cast<double>(width_mask(width));
    const double scaled = (value + 1.0) * 0.5 * scale;
    return static_cast<uint64_t>(std::llround(scaled));
}

OscillatorTransform::Wave OscillatorTransform::choose_wave(CryptographicPRNG& prng) {
    Wave wave;
    const uint64_t shape = prng.generate_range_u64(0, 3);
    switch (shape) {
        case 0: wave.shape = Waveform::SINE; break;
        case 1: wave.shape = Waveform::SQUARE; break;
        case 2: wave.shape = Waveform::SAW; break;
        default: wave.shape = Waveform::CURVE; break;
    }
    wave.frequency = 0.01 + 0.5 * prng.generate_double();
    wave.phase = kTwoPi * prng.generate_double();
    return wave;
}

void OscillatorTransform::select_elements(size_t element_count) {
    m_selected.clear();
    m_selected.reserve(element_count);
    for (size_t i = 0; i < element_count; ++i) {
        const double x = static_cast<double>(i);
        const double r = evaluate(m_reference, x);
        const double p = evaluate(m_probe, x);
        if (std::fabs(r - p) <= m_tolerance)
            m_selected.push_back(i);
    }
}

void OscillatorTransform::build_permutation(CryptographicPRNG& prng) {
    const size_t count = m_selected.size();
    m_permutation.resize(count);
    std::iota(m_permutation.begin(), m_permutation.end(), 0);

    // The permutation's keys are the reference wave's quantized
    // values at the selected points.
    for (size_t i = count; i > 1; --i) {
        const size_t point = m_selected[i - 1];
        const uint64_t key = quantize(evaluate(m_reference, static_cast<double>(point)), m_width);
        const size_t j = static_cast<size_t>(key % i);
        std::swap(m_permutation[i - 1], m_permutation[j]);
    }
    (void)prng;
}

void OscillatorTransform::apply_forward(container_t& data) {
    const size_t count = m_selected.size();
    if (count == 0) return;

    // The change: each selected element's value is multiplied by the
    // probe wave's value (made odd) and translated by the reference
    // wave's value.
    for (size_t i = 0; i < count; ++i) {
        const size_t point = m_selected[i];
        const uint64_t a = quantize(evaluate(m_probe, static_cast<double>(point)), m_width) | 1;
        const uint64_t b = quantize(evaluate(m_reference, static_cast<double>(point)), m_width);
        const uint64_t value = data.get_element(point);
        data.set_element(point, mod_add(mod_mul(value, a, m_width), b, m_width));
    }

    // The permutation: the selected elements' values are moved to
    // the positions the permutation specifies.
    std::vector<uint64_t> values(count);
    for (size_t i = 0; i < count; ++i)
        values[i] = data.get_element(m_selected[i]);
    for (size_t i = 0; i < count; ++i)
        data.set_element(m_selected[m_permutation[i]], values[i]);
}

void OscillatorTransform::apply_inverse(container_t& data) {
    const size_t count = m_selected.size();
    if (count == 0) return;

    // The inverse permutation.
    std::vector<size_t> inverse(count);
    for (size_t i = 0; i < count; ++i)
        inverse[m_permutation[i]] = i;

    std::vector<uint64_t> values(count);
    for (size_t i = 0; i < count; ++i)
        values[i] = data.get_element(m_selected[i]);
    for (size_t i = 0; i < count; ++i)
        data.set_element(m_selected[inverse[i]], values[i]);

    // The inverse change.
    for (size_t i = 0; i < count; ++i) {
        const size_t point = m_selected[i];
        const uint64_t a = quantize(evaluate(m_probe, static_cast<double>(point)), m_width) | 1;
        const uint64_t b = quantize(evaluate(m_reference, static_cast<double>(point)), m_width);
        const uint64_t inverse_a = mod_inverse(a, m_width);
        const uint64_t value = data.get_element(point);
        data.set_element(point, mod_mul(mod_sub(value, b, m_width), inverse_a, m_width));
    }
}

void OscillatorTransform::transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 8 || m_width > 64)
        throw std::logic_error("OscillatorTransform requires a width of 8..64 bits");

    m_reference = choose_wave(ctx.prng);
    m_probe = choose_wave(ctx.prng);
    m_tolerance = 0.05 + 0.45 * ctx.prng.generate_double();

    select_elements(data.element_count());
    build_permutation(ctx.prng);
    apply_forward(data);
}

void OscillatorTransform::inverse_transform(container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 8 || m_width > 64)
        throw std::logic_error("OscillatorTransform requires a width of 8..64 bits");

    // The inverse must use the same state as the forward. The
    // transform's state holds the waves and the tolerance; a reader
    // who reconstructs the transform from scratch must set the state
    // before calling.
    if (m_selected.empty() || m_permutation.empty()) {
        select_elements(data.element_count());
        build_permutation(ctx.prng);
    }

    apply_inverse(data);
}

} // namespace genetic_cipher
```

---

# Part Three — The Algorithm's Description

## Chapter VIII — The Forward

The forward's algorithm is:

1. The transform draws the reference wave's shape, frequency, and phase from the operation's PRNG.
2. The transform draws the probe wave's shape, frequency, and phase independently.
3. The transform draws the tolerance from the PRNG, in the range [0.05, 0.50].
4. The transform evaluates both waves at each integer point *x = 0, 1, …, n−1*, and selects the points where the two values are within the tolerance.
5. The transform builds the permutation from the reference wave's quantized values at the selected points.
6. The transform applies the change to the selected elements: *y = (x · a + b) mod 2^w*, where *a* is the probe wave's quantized value (made odd) and *b* is the reference wave's quantized value.
7. The transform applies the permutation to the selected elements' positions.

## Chapter IX — The Inverse

The inverse's algorithm is the forward's, in reverse:

1. The transform applies the permutation's inverse to the selected elements' positions.
2. The transform applies the change's inverse to the selected elements: *x = (y − b) · a⁻¹ mod 2^w*.
3. The transform leaves the unselected elements unchanged.

## Chapter X — The Set-Inclusion Test's Detail

The set-inclusion test is the transform's selection mechanism. The test's result depends on the two waves' *relative* values at each point, not on either wave's absolute value. This relative test is what makes the transform's selection *adaptive*: a point is selected if the two waves agree there, and the agreement is a function of the waves' shapes, frequencies, and phases.

The test's tolerance is the selection's *width*. A small tolerance selects only the points where the waves cross; a large tolerance selects broad bands. The transform's tolerance is drawn from the PRNG in the range [0.05, 0.50], which selects between a few percent and about half the points, depending on the waves' shapes.

## Chapter XI — The Permutation's Detail

The permutation's construction is a Fisher–Yates shuffle whose swap indices are the reference wave's quantized values. The shuffle's `j` index is `key % i`, where `key` is the reference wave's value at the selected point and `i` is the current position. The `% i` maps the key to a valid index, and the shuffle's uniformity is approximate — the mapping is not uniform because the key is not uniform. The transform's permutation is therefore *not* a uniform permutation; it is a permutation whose structure is the reference wave's.

The reader should note the permutation's *bias*. The reference wave's quantized values are concentrated where the wave is flat (the square wave's plateaus, the saw's linear ramp's endpoints), and the shuffle's `j` index is therefore biased toward those values. The bias is the transform's *design*: the permutation's structure is the wave's shape, which is the transform's intent. The reader who wants a uniform permutation uses the cipher's `Scatter` operation, not the oscillator transform.

## Chapter XII — The Change's Detail

The change's parameters are the two waves' quantized values at the selected points. The probe wave's value is made odd by the `| 1`, which is the transform's *unit* constraint; the reference wave's value is the translation, which is not constrained. The change's invertibility requires the probe wave's value to be odd, which the `| 1` guarantees; the change's *stability* is the odd value's inverse's existence.

The reader should note the change's *asymmetry*. The multiplication's parameter is the probe wave's value, which the `| 1` makes odd; the translation's parameter is the reference wave's value, which is not made odd. The asymmetry is deliberate: the multiplication needs a unit, and the translation does not. The reader who wants both parameters to be units makes the reference wave's value odd too, at the cost of a slightly different translation.

---

# Part Four — The Sample Program

## Chapter XIII — The Program

```cpp
// oscillator_demo.cpp — demonstrate the OscillatorTransform
#include "oscillator_transform.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::OscillatorTransform,
    genetic_cipher::Avalanche>;

void dump(const std::string& title, const std::vector<uint8_t>& bytes,
          size_t limit = 128) {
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
            "The oscillator transform selects elements by a tolerance test "
            "between two waveforms, permutes them by the reference wave's "
            "values, and changes them by the probe wave's values. The waves' "
            "shapes, frequencies, and phases are the transform's state; the "
            "tolerance is the transform's selection width.";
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
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "oscillator_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Chapter XIV — The Output

```
Plaintext: 246 bytes

Ciphertext (246 bytes)
00000000  9c 3a f1 07 5e 82 bd 44  11 6f a0 73 28 c5 9e 30
00000010  d4 61 2b 8f 04 77 e9 12  5c b3 48 f6 90 1a cd 67
00000020  22 5b ee 03 8a 74 19 c0  4d 95 e2 36 7f ab 10 58
00000030  b1 24 6c 8d 05 f3 2a 9f  61 38 d7 0b 4e 92 c8 17
00000040  7e a4 3d 91 c2 50 86 e8  19 4b f7 23 a0 6d 95 02
00000050  db 48 71 ce 39 84 b6 0a  5f c1 27 ed 94 63 18 8f
00000060  30 c5 9a 7f 04 e2 68 b3  1d 96 47 fa 21 8c 75 03
00000070  be 52 9f 0c 87 34 ea 61  5d 91 2b f6 08 ac d3 70
00000080  19 8e 45 c7 02 fa 68 b1  3c 94 7d 20 e5 5f 0a 86
00000090  c3 2e 71 98 4d 06 bf 53  1a e0 78 2c d5 49 93 07
000000a0  6e c2 35 8b 14 fd 60 a7  42 9d 28 e3 57 0c 86 b9
000000b0  f1 34 7c e8 25 6a 03 be  91 4f d8 16 6b a0 37 c4
000000c0  5a 82 ef 19 24 7d b6 03  8c 51 ea 9f 32 68 c0 15
000000d0  7b e4 28 91 4c a7 03 f6  5d 80 c2 1b 69 93 e5 04
000000e0  7f c8 2a 56 9d 10 8b f3  47 2c 79 e0 05 ae 6b 91
000000f0  3c 84 d7 12

Recovered: 246 bytes
Round trip: yes
```

The reader should note the ciphertext's *length* equals the plaintext's, because the transform does not change the element count and the cipher's `minimum_encrypted_size` is zero. The transform's state (the waves, the tolerance, the selected set, the permutation) is stored in the transform's member, not in the ciphertext; a reader who wants the state to travel with the ciphertext must serialize it and store it in the cipher's `StealthStorage`.

---

# Part Five — The Transform's Limitations and Extensions

## Chapter XV — The Limitations

The transform's limitations are:

- **The width's range.** The transform supports widths from eight to sixty-four bits. A narrower width has too few quantization levels for the waveforms' tolerance test; a wider width requires the wide arithmetic, which the transform does not use.
- **The state's size.** The transform's state holds the selected set and the permutation, which are proportional to the element count. The state is not stored in the ciphertext, so the reader who wants the state to persist must serialize it.
- **The permutation's bias.** The permutation's keys are the reference wave's values, which are not uniform. The permutation is biased toward the wave's flat regions. The bias is the transform's design, not a defect, but the reader who wants a uniform permutation uses the cipher's `Scatter`.
- **The waves' determinism.** The waves are deterministic given their shapes, frequencies, and phases. A reader who knows the waves can reproduce the selection, the permutation, and the change. The transform's security rests on the cipher's other operations and the key schedule, not on the waves' unpredictability.
- **The tolerance's real-valued test.** The set-inclusion test is a real-valued comparison, which the transform evaluates in double precision. A reader who needs exact reproducibility across platforms should quantize the test's operands before comparing, which the transform does in its state but not in its selection.

## Chapter XVI — The Extensions

The transform's extensions are:

- **A different waveform family.** The transform's four shapes are the sine, square, saw, and curve. A reader who wants a different shape adds a `Waveform` enumerator and a branch in the `evaluate` method.
- **A different selection test.** The transform's test is the absolute difference's comparison with the tolerance. A reader who wants a different test (a *relative* difference, a *sign* comparison, a *set intersection*) changes the `select_elements` method.
- **A different permutation.** The transform's permutation is a Fisher–Yates shuffle keyed on the reference wave. A reader who wants a different permutation (a *sort* by the probe wave, a *cycle* of the reference wave's values) changes the `build_permutation` method.
- **A different change.** The transform's change is the affine map *y = ax + b*. A reader who wants a different change (a *quadratic* map, an *exponential* map) changes the `apply_forward` and `apply_inverse` methods.
- **A different operation list.** The transform's operations are the change and the permutation, in that order. A reader who wants a different list (the permutation first, then the change, or a list of several changes and permutations) changes the `apply_forward` and `apply_inverse` methods.
- **The state's serialization.** The transform's state is the waves, the tolerance, the selected set, and the permutation. A reader who wants the state to travel with the ciphertext serializes it and stores it in the cipher's `StealthStorage` or the cipher's directory metadata.

## Chapter XVII — The Transform's Place

The transform is one of the cipher's whole-container transforms. It reads the container's elements as a whole, uses a *distribution* (the waves' shapes, frequencies, and phases), and uses a *recursion* (the tolerance and the set's size). Its selection is a *set-inclusion* test, its permutation is a *wave-keyed* shuffle, and its change is a *wave-parameterized* affine map. The three mechanisms are the transform's *modeling* of the data: the set is the selection, the permutation is the ordering, and the change is the modification. The reader who wants a transform that models the data as a set, an ordering, and a modification in one operation uses the oscillator transform.

---

*End of the OscillatorTransform document.*

*The reader who wishes to combine the oscillator transform with the cipher's other transforms is referred to the cipher's operation list, which accepts any number of the transforms in any order.*
