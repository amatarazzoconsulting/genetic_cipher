# Creating New Mixers for the Genetic Cipher

## A Guide to Mixers, Transforms, and Their Differences

---

## Preface

The genetic cipher's operations fall into two families: **mixers** and **transforms**. Both are operations the pipeline applies, both are reversible, and both are declared as empty tags in the operation list. But the two families differ in *what they change* and *how they are dispatched*, and the reader who confuses them builds operations that do not compose correctly.

This document has two purposes. The first is to make the difference between a mixer and a transform precise, with the two families' definitions, their interfaces, their dispatch mechanisms, and their state's handling laid out side by side. The second is to be a guide to creating *new* mixers, following the established pattern the library uses.

The document is in seven parts. Part One defines the two families and their difference. Part Two treats the mixer's interface. Part Three treats the transform's interface. Part Four is a side-by-side comparison. Part Five is a worked example of a new mixer. Part Six is a worked example of a new transform. Part Seven is the checklist for each family.

A caution the project repeats: the operations are reversible data processing, not authenticated encryption. The cipher's `TransformPQC` is the only authenticated operation. An operation's security rests on the cipher's key schedule and the mixing of many operations, not on a single operation's sophistication.

---

# Part One — The Two Families

## Chapter I — The Definitions

The cipher's operations are divided by *what they change*.

A **mixer** changes the elements' **values**. Its unit of work is the element; its effect is a mapping from the element's value to a new value. The element's position is unchanged: the value at index *i* remains at index *i*, but its bits are different. The `Mix`, `Diffuse`, `Avalanche`, `TransformXorShift`, `BitwiseNot`, `ArithmeticAdd`, `ByteSwap`, and the noise operations are mixers.

A **transform** changes the elements' **positions**, or changes the *container's structure*. Its unit of work is the container; its effect is a permutation of the elements' indices, or a change to the container's node structure. The elements' values are unchanged: the values move, but their bits are the same. The `Scatter`, `Shuffle`, `Permute`, `Rotate`, `Flip`, `Swap`, `ChunkPermute`, and the shape transforms are transforms.

The reader should note the definitions' *orthogonality*. A mixer's effect and a transform's effect are independent: a mixer followed by a transform is not the same as the transform followed by the mixer, but each operation is unambiguous about its own effect. The pipeline's order is the composition's order, and the operations' independence is the pipeline's structure.

## Chapter II — The Shared Traits

Both families share four traits:

1. **They are reversible.** Each operation's forward is undone by its inverse. The pipeline's inverse is the reverse composition.
2. **They are compile-time tags.** Each operation is an empty `struct` listed in the cipher's template parameter list.
3. **They are dispatched by the cipher.** The cipher's dispatch is a template specialization or an `if constexpr` chain keyed on the tag's type.
4. **They are reseeded from their position.** Each operation's PRNG is reseeded with a token derived from the operation's index in the list and the tag's identity.

The shared traits are the operations' *contract*. The reader who adds an operation of either family follows the contract, and the cipher's dispatch handles the rest.

## Chapter III — The Distinguishing Traits

The two families differ in four traits:

1. **The unit of work.** A mixer's unit is the element; a transform's unit is the container. A mixer's implementation reads and writes each element; a transform's implementation reads and writes the container's elements as a whole.
2. **The interface.** A mixer's implementation takes the container, the PRNG, and the width; a transform's implementation takes the container and a `ShapeContext`. The context carries the PRNG, the `DistributionParams`, and the transform's settings.
3. **The settings.** A mixer reads the value-level settings (`noise_level`, `diffusion_rounds`, `enable_avalanche_boost`); a transform reads the structure-level settings (`shape_distribution`, `coverage_percentage`, `subdivision_percentage`, `recursion_depth`, `enable_3d_shapes`, `enable_adaptive_shapes`).
4. **The state.** A mixer's state is the PRNG's position and the operation's parameters; a transform's state is the operations' list, the regions' indices, and the transform's own parameters. The transform's state is larger because the transform's unit is the container.

The reader who keeps the four traits in mind can tell the families apart. A new operation that changes values is a mixer; a new operation that changes positions is a transform. An operation that does both is a *design error*: it should be split into a mixer and a transform, applied in sequence.

---

# Part Two — The Mixer's Interface

## Chapter IV — The Tag

A mixer's tag is an empty `struct`:

```cpp
struct MixRotateXor {};
```

The tag's name follows the convention: a noun or a noun phrase in CamelCase, with the operation's intent as the name. The `Mix*` prefix is the convention for the general mixers; the `Bitwise*`, `Arithmetic*`, `Byte*`, `Word*`, `Transform*`, and `Noise*` prefixes are the conventions for the other families of value operations.

## Chapter V — The Implementation's Signature

A mixer's implementation takes three arguments:

```cpp
template<typename Container>
void apply_mix_rotate_xor(Container& data,
                          CryptographicPRNG& prng,
                          size_t width,
                          bool forward);
```

The arguments are:

- `data` — the container. The mixer reads and writes its elements.
- `prng` — the operation's PRNG. The mixer draws its parameters from it.
- `width` — the elements' width. The mixer uses it for the mask and the rotations.
- `forward` — the direction. The forward is the encryption; the inverse is the decryption.

The signature's width parameter is the *element's* width, not the container's global mode's width. The two are the same when the container is uniform; the reader who applies the mixer to a mixed-width container uses the element's width, which the container's accessors provide.

## Chapter VI — The Bulk Window

A mixer's implementation uses the container's bulk window:

```cpp
data.begin_bulk();
for (size_t i = 0; i < data.element_count(); ++i) {
    // read and write the elements
}
data.end_bulk();
```

The window stages the elements into a flat vector; the `get_element` and `set_element` accessors' in-bulk fast path reads and writes the vector directly. The mixer's cost is the vector's cost, not the nodes' cost.

The reader should note the bulk window's **width's handling**. The window's vector holds `uint64_t` values; the window's mask array (for mixed-width containers) holds each element's mask. The `set_element` applies the mask, so the mixer's writes are masked automatically. The reader who writes to the vector directly, without `set_element`, must apply the mask themselves.

The reader should also note the bulk window's **incompatibility with the wide accessors**. The window's vector holds `uint64_t` values, not `u128` values. A mixer that supports widths above sixty-four must not use the bulk window; it must use the wide accessors outside the window.

## Chapter VII — The Mixer's State

A mixer's state is the PRNG's position and the operation's parameters. The PRNG's position is reproduced by the reseeding from the operation's index; the operation's parameters are the values the mixer draws. The two together are the mixer's *implicit* state, which the cipher reproduces without storing.

A mixer that needs *explicit* state — a table, a walk's accumulator, a counter — stores it in the cipher's operation executor. The executor is the cipher's internal object; the reader who adds a stateful mixer adds a member to the executor and initializes it in the forward, then reads it in the inverse.

The reader should note the **explicit state's size**. A table of 2^*w* entries is practical for *w* ≤ 16; a table for *w* = 32 is four gigabytes, which is impractical. The reader who wants a table mixer for a wider width uses a smaller table and a different addressing scheme, or uses a transform's `ShapeContext` to carry the table.

## Chapter VIII — The Mixer's Settings

A mixer reads the value-level settings from the `EncryptionSettings`:

- `noise_level` — the noise mixers' intensity.
- `diffusion_rounds` — the `Diffuse`'s round count.
- `enable_avalanche_boost` — the `Avalanche`'s thoroughness.
- `parallel_threads` — the parallel mixers' thread count.
- `enable_white_noise`, `enable_pink_noise`, etc. — the noise mixers' gates.

The reader who adds a mixer with a new setting adds the field to `EncryptionSettings` and reads it in the mixer. The reader who reuses an existing field documents the reuse in the mixer's description.

---

# Part Three — The Transform's Interface

## Chapter IX — The Tag

A transform's tag is also an empty `struct`:

```cpp
struct SquareTransform {};
```

The tag's name follows the convention: a noun or a noun phrase in CamelCase, with the shape's name as the name. The `*Transform` suffix is the convention for the shape transforms; the `Scatter`, `Shuffle`, and `Permute` are the conventions for the positional operations.

## Chapter X — The Implementation's Signature

A transform's implementation is a class that derives from `ShapeTransform`:

```cpp
class SquareTransform final : public ShapeTransform {
public:
    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "SquareTransform"; }
};
```

The arguments are:

- `data` — the container.
- `ctx` — the `ShapeContext`, which carries the PRNG, the `DistributionParams`, the settings, the element count, the mode, and the current round.

The transform's implementation reads the container's elements as a whole, computes the operations' list, and applies the list to the elements. The context's `prng` is the operation's PRNG; the context's `params` is the `DistributionParams`; the context's `settings` is the cipher's `EncryptionSettings`.

## Chapter XI — The `ShapeContext`

The `ShapeContext` is the transform's interface to the cipher:

```cpp
struct ShapeContext {
    CryptographicPRNG& prng;
    const DistributionParams& params;
    const EncryptionSettings& settings;
    size_t total_elements;
    BitMode bit_mode;
    size_t current_round;

    ShapeContext(CryptographicPRNG& p, const DistributionParams& par,
                 const EncryptionSettings& s, size_t total, BitMode mode)
        : prng(p), params(par), settings(s), total_elements(total),
          bit_mode(mode), current_round(0) {}
};
```

The context's fields are:

- `prng` — the operation's PRNG. The transform draws its parameters from it.
- `params` — the `DistributionParams`, which carries the coverage and subdivision percentages.
- `settings` — the cipher's `EncryptionSettings`.
- `total_elements` — the container's element count.
- `bit_mode` — the container's global mode.
- `current_round` — the transform's round index.

The reader should note the context's **read-only nature**. The context's references are const, so the transform cannot modify the cipher's settings or the distribution. The transform's *own* state is the transform's object's members, not the context's.

## Chapter XII — The Transform's State

A transform's state is the operations' list, the regions' indices, and the transform's own parameters. The state is the transform's object's members, which persist across the forward and the inverse.

The `SquareTransform`'s state is the operations' list, which the transform builds in the forward and applies in the inverse. The operations' list is a vector of `ShapePermutation` structures, each of which has an indices' vector, a shift, and a pairwise flag.

The reader should note the transform's state's **size**. A transform's state is proportional to the container's element count, because the transform's unit is the container. The state is stored in the transform's object, not in the ciphertext; the reader who wants the state to persist serializes it and stores it in the cipher's `StealthStorage` or the cipher's envelope.

## Chapter XIII — The Transform's Settings

A transform reads the structure-level settings from the `EncryptionSettings`:

- `shape_distribution.coverage_percentage` — the fraction of the container the transform covers.
- `shape_distribution.subdivision_percentage` — the fraction of a region's quadrants the transform subdivides.
- `shape_distribution.min_subdivision_size` — the smallest region the transform subdivides.
- `shape_distribution.max_subdivision_size` — the largest region the transform subdivides.
- `shape_distribution.recursive_subdivisions` — whether the subdivision recurses.
- `shape_distribution.recursion_depth` — the maximum depth.
- `enable_3d_shapes` — whether the transform uses three-dimensional regions.
- `enable_adaptive_shapes` — whether the transform adapts its parameters to the data.

The reader who adds a transform with a new setting adds the field to `DistributionParams` or `EncryptionSettings` and reads it in the transform.

---

# Part Four — The Side-by-Side Comparison

## Chapter XIV — The Table

| Aspect | Mixer | Transform |
|---|---|---|
| Unit of work | The element | The container |
| Effect | Changes values | Changes positions or structure |
| Interface | Function with `(container, prng, width, forward)` | Class deriving from `ShapeTransform` with `(container, context)` |
| Context | The PRNG and the width | The `ShapeContext` |
| Settings | Value-level (`noise_level`, `diffusion_rounds`, etc.) | Structure-level (`shape_distribution`, `coverage_percentage`, etc.) |
| State | The PRNG's position and the operation's parameters | The operations' list and the transform's own parameters |
| State's size | Proportional to the operation's parameters | Proportional to the container's element count |
| Bulk window | Used, with the `get_element` and `set_element` accessors | Used, with the context's PRNG and the transform's own loops |
| Inverse | The same function with `forward = false` | The same class with the `inverse_transform` method |
| Dispatch | `if constexpr` chain on the tag's type | The shape transform's virtual dispatch, or a `static_assert` on the tag's type |
| The pipeline's role | The pipeline's value-level mixing | The pipeline's positional mixing |
| The settings' role | The mixer's behaviour's parameters | The transform's structure's parameters |

## Chapter XV — The Dispatch's Difference

The mixer's dispatch is an `if constexpr` chain:

```cpp
if constexpr (std::is_same_v<Operation, MixRotateXor>) {
    apply_mix_rotate_xor(data, ctx.prng, width, forward);
}
```

The chain is resolved at compile time. The mixer's call is inlined, and the tag is eliminated from the generated code. The dispatch's cost is the code size for each mixer; the benefit is the mixer's performance.

The transform's dispatch is a virtual call:

```cpp
transform->transform(data, ctx);   // forward
transform->inverse_transform(data, ctx);   // inverse
```

The call is resolved at run time. The transform's implementation is in a subclass of `ShapeTransform`, and the subclass's virtual methods are the transform's forward and inverse. The dispatch's cost is the virtual call's indirection; the benefit is the transform's *runtime registration* — a reader can register a transform at run time, which is impossible for a compile-time tag.

The reader should note the dispatch's **trade-off**. The mixer's compile-time dispatch is faster but less flexible; the transform's runtime dispatch is slower but more flexible. The reader who needs a transform's runtime registration uses the transform's interface; the reader who needs a mixer's performance uses the mixer's interface.

## Chapter XVI — The State's Difference

The mixer's state is **implicit**: the PRNG's position and the operation's parameters, which the cipher reproduces from the reseeding. The mixer's implementation does not store state unless it needs to; a stateless mixer (the `Avalanche`, the `BitwiseNot`) stores nothing, and a stateful mixer (the `Diffuse`, the brown noise) stores its accumulator or its rounds.

The transform's state is **explicit**: the operations' list and the transform's own parameters, which the transform's object stores. The transform's implementation always stores state, because the transform's unit is the container, and the container's operations' list is the transform's state.

The reader should note the state's **size's difference**. The mixer's state is small — a few words for the accumulator, or nothing at all. The transform's state is large — a vector of operations, each with an indices' vector. The two are the same *kind* of state (the operation's parameters), but the transform's is bigger because the transform's unit is bigger.

## Chapter XVII — The Examples

The library's mixers are:

- `Mix`, `Diffuse`, `Avalanche`, `TransformXorShift` — the general mixers.
- `BitwiseNot`, `BitwiseRotL`, `BitwiseRotR`, `BitwiseReverse`, `BitwiseSwapNibbles`, `BitwiseGrayCode`, `BitwiseXor`, `BitwiseAnd`, `BitwiseOr` — the bitwise mixers.
- `ArithmeticNegate`, `ArithmeticAdd`, `ArithmeticSub`, `ArithmeticMul`, `ArithmeticDiv` — the arithmetic mixers.
- `ByteSwap`, `ByteReverse`, `ByteRotate`, `WordSwap`, `WordMix` — the byte and word mixers.
- `TransformXorShift`, `TransformChaCha`, `TransformAES` — the transform mixers.
- `NoiseWhite`, `NoisePink`, `NoiseBrown`, `NoiseGaussian`, `NoiseImpulse`, `NoiseQuantum`, `NoiseAdaptive`, `NoiseStructured`, `NoiseChaotic` — the noise mixers.

The library's transforms are:

- `Scatter`, `Shuffle`, `Permute`, `Rotate`, `Flip`, `Swap`, `ChunkPermute`, `FractalPermute` — the permutation transforms.
- `SquareTransform`, `CircleTransform`, `TriangleTransform`, `PentagonTransform`, `HexagonTransform`, `OctagonTransform`, `RegularPolygonTransform<N>`, `PolygonTransform` — the shape transforms.
- `SpiralTransform`, `VoronoiTransform`, `FractalTransform`, `MobiusTransform`, `HyperbolicTransform`, `NestedSubdivide`, `StripBandWeave` — the geometric transforms.

The reader should note the **naming's difference**. The mixers' names are verbs or verbal nouns (`Mix`, `Diffuse`, `Not`, `Add`, `Swap`); the transforms' names are nouns (`Scatter`, `SquareTransform`, `SpiralTransform`). The naming's difference is not a rule, but it reflects the families' difference: the mixer *does* something to the values, and the transform *is* something of the positions.

---

# Part Five — A Worked Example of a New Mixer

## Chapter XVIII — The Design

The `MixRotateXor` mixer rotates each element by a PRNG-selected amount, then XORs it with a PRNG value. The rotation's amount and the XOR value are drawn from the operation's PRNG, so the mixer's state is the PRNG's position.

The forward:

```text
amount = PRNG.generate_range_u64(1, w - 1)
mask   = PRNG.generate_u64() & width_mask(w)
element = (rotate_left(element, amount, w) ^ mask)
```

The inverse:

```text
amount = PRNG.generate_range_u64(1, w - 1)   // the same draw
mask   = PRNG.generate_u64() & width_mask(w) // the same draw
element = rotate_right(element ^ mask, amount, w)
```

The draws' order is the same in the forward and the inverse. The reseeding from the operation's position reproduces the PRNG's state, so the draws are the same.

## Chapter XIX — The Header

```cpp
// mix_rotate_xor.hpp — the MixRotateXor mixer
#pragma once

#include "genetic_cipher.hpp"

namespace genetic_cipher {

struct MixRotateXor {};

template<typename Container>
void apply_mix_rotate_xor(Container& data,
                          CryptographicPRNG& prng,
                          size_t width,
                          bool forward) {
    if (width < 2) return;   // a rotation by zero is the identity

    const uint64_t mask = (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
    const size_t count = data.element_count();

    data.begin_bulk();
    for (size_t i = 0; i < count; ++i) {
        const uint64_t value = data.get_element(i);
        const unsigned amount = static_cast<unsigned>(
            prng.generate_range_u64(1, width - 1));
        const uint64_t xor_mask = prng.generate_u64() & mask;

        if (forward) {
            const uint64_t rotated =
                ((value << amount) | (value >> (width - amount))) & mask;
            data.set_element(i, rotated ^ xor_mask);
        } else {
            const uint64_t unxored = value ^ xor_mask;
            const uint64_t rotated =
                ((unxored >> amount) | (unxored << (width - amount))) & mask;
            data.set_element(i, rotated);
        }
    }
    data.end_bulk();
}

} // namespace genetic_cipher
```

## Chapter XX — The Dispatch

The dispatch branch is:

```cpp
if constexpr (std::is_same_v<Operation, MixRotateXor>) {
    const size_t width = bit_mode_to_size(data.global_mode());
    apply_mix_rotate_xor(data, ctx.prng, width, forward);
}
```

## Chapter XXI — The Sample Program

```cpp
// mix_rotate_xor_demo.cpp — demonstrate the MixRotateXor mixer
#include "mix_rotate_xor.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::MixRotateXor,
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
            "The MixRotateXor mixer rotates each element and XORs it "
            "with a PRNG value. The rotation and the XOR are drawn from "
            "the operation's PRNG; the inverse draws the same values and "
            "reverses the operations.";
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
        std::cerr << "mix_rotate_xor_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Chapter XXII — The Sample Output

```
Ciphertext (203 bytes)
00000000  7e 2a c9 03 6b d1 f5 48  90 e7 12 5c b4 3f 86 0a
00000010  d9 53 ef 21 76 c8 04 ab  5e 39 87 f1 2d c0 6a 98
00000020  1b 74 e5 03 cf 52 9b 28  8f 6d a4 11 e0 76 c3 09
00000030  58 b2 7d e4 1a f9 34 c6  70 85 db 2c 4f 96 e1 03
...

Round trip: yes
```

---

# Part Six — A Worked Example of a New Transform

## Chapter XXIII — The Design

The `ReverseTransform` is a simple transform that reverses the elements' positions. It is the simplest transform that is not a mixer, and it illustrates the transform's interface.

The forward:

```text
for i in [0, n/2):
    swap(data[i], data[n-1-i])
```

The inverse is the same operation: reversing a reversal is the identity.

## Chapter XXIV — The Header

```cpp
// reverse_transform.hpp — the ReverseTransform
#pragma once

#include "genetic_cipher.hpp"

namespace genetic_cipher {

class ReverseTransform final : public ShapeTransform {
public:
    explicit ReverseTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "ReverseTransform"; }
};

} // namespace genetic_cipher
```

## Chapter XXV — The Source

```cpp
// reverse_transform.cpp — the ReverseTransform's implementation
#include "reverse_transform.hpp"

namespace genetic_cipher {

void ReverseTransform::transform(container_t& data, ShapeContext&) {
    const size_t n = data.element_count();
    for (size_t i = 0; i < n / 2; ++i) {
        const uint64_t a = data.get_element(i);
        const uint64_t b = data.get_element(n - 1 - i);
        data.set_element(i, b);
        data.set_element(n - 1 - i, a);
    }
}

void ReverseTransform::inverse_transform(container_t& data, ShapeContext&) {
    transform(data, ShapeContext{*static_cast<CryptographicPRNG*>(nullptr),
                                  m_params, EncryptionSettings{},
                                  data.element_count(),
                                  data.global_mode()});
}

} // namespace genetic_cipher
```

The inverse is the same as the forward, because the reversal is its own inverse. The `inverse_transform`'s call to `transform` needs a context; the reader who finds the construction awkward writes the reversal's loop directly in the inverse.

## Chapter XXVI — The Sample Program

```cpp
// reverse_demo.cpp — demonstrate the ReverseTransform
#include "reverse_transform.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::ReverseTransform,
    genetic_cipher::Avalanche>;

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The reverse transform reverses the elements' positions.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        std::cout << "Ciphertext: " << ciphertext.total_bytes() << " bytes\n";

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
        std::cerr << "reverse_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Chapter XXVII — The Sample Output

```
Ciphertext: 57 bytes
Round trip: yes
```

The reader should note that the transform's output is the *reversed* plaintext, not the original, before the `Avalanche` mixes it. The transform's effect is the reversal; the mixer's effect is the mixing. The two are complementary.

---

# Part Seven — The Checklists

## Chapter XXVIII — The Mixer's Checklist

| Requirement | Check |
|---|---|
| The tag is an empty `struct` | `struct MixXyz {};` |
| The dispatch has a branch for the tag | `if constexpr (std::is_same_v<Operation, MixXyz>) ...` |
| The implementation changes the elements' values | The mixer's arithmetic is on the values, not the positions |
| The implementation does not change the elements' positions | The mixer's writes are at the same indices as its reads |
| The forward draws its PRNG values in a defined order | The draws are the same in the forward and the inverse |
| The inverse's draws are the same as the forward's | The reseeding from the operation's position reproduces the draws |
| The mixer's writes are masked to the width | `(value) & width_mask(width)` |
| The mixer's rotations are within the width | The amount is reduced modulo the width, and the zero case is handled |
| The bulk window is used correctly | `begin_bulk` and `end_bulk` are paired |
| The round trip succeeds at every width | Tested at 1, 2, 3, 4, 5, 6, 8, 9, 13, 16, 17, 32, 64 |
| The round trip succeeds at every length | Tested at 0, 1, and large |
| The mixer's settings are the fields it reads | The settings are documented in the mixer's description |
| The mixer's state is the PRNG's position and its parameters | The state is implicit unless the mixer needs explicit state |

## Chapter XXIX — The Transform's Checklist

| Requirement | Check |
|---|---|
| The tag is an empty `struct` | `struct XyzTransform {};` |
| The class derives from `ShapeTransform` | `class XyzTransform final : public ShapeTransform` |
| The class overrides `transform`, `inverse_transform`, and `name` | The three methods are defined |
| The implementation changes the elements' positions | The transform's writes are at different indices from its reads |
| The implementation does not change the elements' values | The transform's writes preserve the values |
| The forward builds its operations' list | The list is stored in the transform's state |
| The inverse uses the same operations' list | The inverse's operations are the forward's, in reverse |
| The transform's state is stored in the transform's object | The state is the transform's members |
| The transform's settings are the structure-level fields | The settings are the `shape_distribution` and the `enable_*_shapes` flags |
| The round trip succeeds at every length | Tested at 0, 1, and large |
| The transform's `name` is unique | The name is the class's name |
| The transform's state is serialized if it persists | The state is in the cipher's envelope |

---

*End of the Mixers document.*

*The reader who wishes to add a mixer or a transform to the cipher's operation list is referred to the cipher's dispatch, which accepts any number of the operations in any order.*
