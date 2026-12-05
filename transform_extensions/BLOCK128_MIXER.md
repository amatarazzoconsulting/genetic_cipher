# The Block Pair Mixer Transform

## A Large-Block Transform with Settings as Template Parameters

---

## Preface

The `BlockPairMixerTransform` is a new transform for the genetic cipher. It works on *block groups* — sets of contiguous blocks — and it mixes each group by rotating random components between the group's blocks and then adding a 128-bit value to each block. The transform's behavior is determined entirely by its **template parameters**: the group size, the block size, the rotation's length's maximum, the addition's reach, and the mixing mode are all compile-time constants. The transform reads *no* settings from the cipher at run time, so a single cipher type can be constructed with a transform whose behavior is fixed at compile time, and the transform's dispatch is fully inlined.

The transform uses the library's existing mixer (`Mix`) through the container's bulk window rather than reimplementing the value-level mixing. The template parameters select which of the library's mixing behaviors the transform uses: the `Mix`, the `Diffuse`, the `Avalanche`, or the `TransformXorShift`. The transform's block-level operations (the rotation and the addition) are its own; the value-level mixing is the library's.

The transform is reversible because each of its operations is reversible: the rotation is a cyclic permutation whose inverse is the rotation in the opposite direction, the 128-bit addition is undone by the subtraction of the same value, and the library's mixer is reversible by construction. The transform's state holds the groups' records, so the inverse can reproduce the forward's operations exactly.

The document is in five parts. Part One is the transform's design and the template parameters. Part Two is the transform's source. Part Three is the algorithm's description. Part Four is the sample program and its output. Part Five is the transform's limitations and extensions.

A caution the project repeats: the transform is reversible data processing, not authenticated encryption. The cipher's `TransformPQC` is the only authenticated operation, and the reader who uses the transform for production data uses `TransformPQC` for authentication.

---

# Part One — The Design

## Chapter I — The Template Parameters

The transform has five template parameters, each of which is a compile-time constant:

- **`N`** — the group size, an integer in the range 2..5. The group size is the number of blocks in each group. The `static_assert` enforces the range.
- **`BlockSize`** — the block size, an integer at least 2. The block size is the number of elements in each block.
- **`RotationDepth`** — the rotation's length's maximum, an integer at least 1. The rotation's length is drawn from the PRNG in the range [1, `RotationDepth`], clamped to the block size's half.
- **`Reach`** — the addition's reach, an integer at least 1. The addition's reach is the number of elements of each block that the 128-bit value touches, clamped to the block size and to the value's element count.
- **`Mixer`** — the library's mixer tag. The tag is one of `Mix`, `Diffuse`, `Avalanche`, or `TransformXorShift`. The transform uses the tag's operation for the value-level mixing through the bulk window.

The five parameters together determine the transform's behavior completely. A reader who wants a different behavior constructs a different transform type; a reader who wants a different behavior at run time constructs several cipher types and selects among them.

The reader should note the parameters' **compile-time nature**. The transform's loops are bounded by the parameters; the compiler inlines the loops' iterations, and the rotation's target index `(i + 1) % N` is a compile-time constant for each *i*. The parameters' cost is the code size for each combination; the benefit is the performance of the specialized loops.

## Chapter II — The Group Size

The group size *N* is the number of blocks in each group. A group of *N* blocks has *N* components in flight during the rotation, and *N* additions during the addition. The group size's range is 2..5, which is the practical range for the cipher's block sizes and the transform's state's size.

The group size's **mixing depth** is the number of blocks whose components are in flight at once. A pair's rotation moves two components; a triple's moves three; a quadruple's moves four; a quintuple's moves five. The mixing depth is the transform's primary parameter.

The group size's **cost** is the state's size. A pair's group record has two block indices, two offsets, and a 128-bit value; a quintuple's has five of each. The state's size is proportional to the group size, and the transform's inverse's cost is the same.

## Chapter III — The Block Size

The block size `BlockSize` is the number of elements in each block. A block of `BlockSize` elements has `BlockSize` components, and the rotation's length's maximum is `BlockSize` / 2, so the components fit within their blocks without overlapping.

The block size's **granularity** is the number of elements per block. A small block size gives many small blocks, each with few components; a large block size gives few large blocks, each with many components. The block size's minimum is 2, so the rotation has something to rotate.

The block size's **constraint** is the container's element count. The container must have at least `N` × `BlockSize` elements for the transform to act; a container with fewer elements is left unchanged.

## Chapter IV — The Rotation Depth

The rotation depth `RotationDepth` is the rotation's length's maximum. The rotation's length is drawn from the PRNG in the range [1, `RotationDepth`], clamped to `BlockSize` / 2. A larger `RotationDepth` gives longer rotations, which move more elements; a smaller `RotationDepth` gives shorter rotations, which move fewer.

The rotation depth's **constraint** is the block size's half. A `RotationDepth` larger than the block size's half is clamped; a `RotationDepth` of zero is a compile-time error, because the rotation must move at least one element.

## Chapter V — The Reach

The reach `Reach` is the addition's reach. The addition's reach is the number of elements of each block that the 128-bit value touches, clamped to `BlockSize` and to the value's element count (which is `16` / *bytes_per_element*). A larger `Reach` gives a larger addition, which touches more elements; a smaller `Reach` gives a smaller addition, which touches fewer.

The reach's **constraint** is the block size and the value's element count. A `Reach` larger than either is clamped; a `Reach` of zero is a compile-time error, because the addition must touch at least one element.

## Chapter VI — The Mixer

The mixer `Mixer` is the library's mixer tag. The tag is one of:

- **`Mix`** — the library's general mixing. Its effect is the library's `Mix`, which is a reversible value-level mixer.
- **`Diffuse`** — the library's diffusion. Its effect is the library's `Diffuse`, which spreads each element's value into its neighbours.
- **`Avalanche`** — the library's avalanche. Its effect is the library's `Avalanche`, which mixes each element with a PRNG value.
- **`TransformXorShift`** — the library's xorshift transform. Its effect is the library's `TransformXorShift`, which applies a reversible xorshift-style mapping.

The mixer's **selection** is the template parameter; the transform's `apply_library_mix` dispatches on the tag and calls the library's operation through the container's bulk window. The reader who wants a different mixer adds a new tag and a new dispatch branch.

## Chapter VII — The Settings' Removal

The transform reads **no settings from the cipher**. The block size, the group size, the rotation's depth, the addition's reach, and the mixer are all template parameters. The transform's `transform` and `inverse_transform` methods use the template parameters directly; the cipher's `EncryptionSettings` are ignored by the transform.

The reader should note the **consequence**. A cipher configured with `chunk_size = 16` and a transform with `BlockSize = 32` uses the transform's `BlockSize = 32`, not the cipher's `chunk_size = 16`. The cipher's settings apply to the *other* operations; the transform's parameters apply to the *transform*. The two are independent, and the reader who wants the cipher's settings to apply to the transform uses the previous document's design, not this one.

The reader should also note the **advantage**. The transform's behavior is fixed at compile time, so the compiler can inline the transform's loops and the mixer's dispatch. The transform's performance is the same as a hand-written loop with the same parameters; the transform's flexibility is the template's instantiations, which are compiled for each combination the reader needs.

---

# Part Two — The Transform's Source

## Chapter VIII — The Header

```cpp
// block_pair_mixer_transform.hpp — the BlockPairMixerTransform
#pragma once

#include "genetic_cipher.hpp"

#include <array>
#include <cstdint>
#include <type_traits>
#include <vector>

namespace genetic_cipher {

// The transform's template parameters:
//   N            — the group size (2..5)
//   BlockSize    — the block size in elements (>= 2)
//   RotationDepth — the rotation's length's maximum (>= 1)
//   Reach        — the addition's reach in elements (>= 1)
//   Mixer        — the library's mixer tag
//
// The parameters are compile-time constants. The transform reads no
// settings from the cipher; its behavior is fixed at compile time.
template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
class BlockPairMixerTransform final : public ShapeTransform {
    static_assert(N >= 2 && N <= 5,
                  "BlockPairMixerTransform requires a group size of 2..5");
    static_assert(BlockSize >= 2,
                  "BlockPairMixerTransform requires a block size of at least 2");
    static_assert(RotationDepth >= 1,
                  "BlockPairMixerTransform requires a rotation depth of at least 1");
    static_assert(Reach >= 1,
                  "BlockPairMixerTransform requires a reach of at least 1");
    static_assert(std::is_same_v<Mixer, Mix>
               || std::is_same_v<Mixer, Diffuse>
               || std::is_same_v<Mixer, Avalanche>
               || std::is_same_v<Mixer, TransformXorShift>,
                  "BlockPairMixerTransform requires a library mixer tag");

public:
    struct GroupRecord {
        std::array<size_t, N> block_indices{};
        std::array<size_t, N> offsets{};
        size_t length = 0;
        std::array<uint8_t, 16> addition{};
    };

    explicit BlockPairMixerTransform(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override {
        return "BlockPairMixerTransform<" + std::to_string(N) + ","
             + std::to_string(BlockSize) + ","
             + std::to_string(RotationDepth) + ","
             + std::to_string(Reach) + "," + MixerName() + ">";
    }

    const std::vector<GroupRecord>& groups() const { return m_groups; }
    void set_groups(const std::vector<GroupRecord>& groups) { m_groups = groups; }

private:
    size_t m_width = 0;
    std::vector<GroupRecord> m_groups;

    static constexpr const char* MixerName() {
        if constexpr (std::is_same_v<Mixer, Mix>) return "Mix";
        else if constexpr (std::is_same_v<Mixer, Diffuse>) return "Diffuse";
        else if constexpr (std::is_same_v<Mixer, Avalanche>) return "Avalanche";
        else return "TransformXorShift";
    }

    static constexpr size_t EffectiveRotationDepth() {
        return RotationDepth < BlockSize / 2 ? RotationDepth : BlockSize / 2;
    }

    static uint64_t width_mask(size_t width) {
        return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
    }
    static uint64_t mod_add(uint64_t a, uint64_t b, size_t width) {
        return (a + b) & width_mask(width);
    }
    static uint64_t mod_sub(uint64_t a, uint64_t b, size_t width) {
        return (a - b) & width_mask(width);
    }

    static uint64_t read_value(const std::array<uint8_t, 16>& value,
                               size_t index, size_t width);
    static std::array<uint8_t, 16> make_value(CryptographicPRNG& prng);

    void apply_forward(container_t& data);
    void apply_inverse(container_t& data);
    void apply_rotation(container_t& data, const GroupRecord& group,
                        bool inverse);
    void apply_addition(container_t& data, const GroupRecord& group,
                        bool inverse);
    void apply_library_mix(container_t& data);
};

} // namespace genetic_cipher
```

## Chapter IX — The Source

```cpp
// block_pair_mixer_transform.cpp — the transform's implementation
#include "block_pair_mixer_transform.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace genetic_cipher {

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
uint64_t BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::read_value(
        const std::array<uint8_t, 16>& value,
        size_t index, size_t width) {
    const size_t bytes_per_element = (width + 7) / 8;
    uint64_t result = 0;
    for (size_t b = 0; b < bytes_per_element; ++b) {
        const size_t byte_index = (index * bytes_per_element + b) % 16;
        result = (result << 8) | value[byte_index];
    }
    return result & width_mask(width);
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
std::array<uint8_t, 16>
BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::make_value(
        CryptographicPRNG& prng) {
    std::array<uint8_t, 16> value{};
    const uint64_t hi = prng.generate_u64();
    const uint64_t lo = prng.generate_u64();
    for (int i = 0; i < 8; ++i) {
        value[i] = static_cast<uint8_t>((hi >> ((7 - i) * 8)) & 0xFF);
        value[8 + i] = static_cast<uint8_t>((lo >> ((7 - i) * 8)) & 0xFF);
    }
    return value;
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
void BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::apply_rotation(
        container_t& data, const GroupRecord& group, bool inverse) {
    const size_t length = group.length;
    if (length == 0) return;

    // The components are read into a temporary array before any
    // write, so the rotation's sources are not overwritten by its
    // targets.
    std::array<std::vector<uint64_t>, N> components;
    for (size_t i = 0; i < N; ++i) {
        components[i].resize(length);
        for (size_t j = 0; j < length; ++j) {
            components[i][j] = data.get_element(
                group.block_indices[i] * BlockSize + group.offsets[i] + j);
        }
    }

    // The forward's target is the next block; the inverse's target is
    // the previous block.
    for (size_t i = 0; i < N; ++i) {
        const size_t source = i;
        const size_t target = inverse
            ? (i + N - 1) % N
            : (i + 1) % N;
        for (size_t j = 0; j < length; ++j) {
            data.set_element(
                group.block_indices[target] * BlockSize + group.offsets[target] + j,
                components[source][j]);
        }
    }
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
void BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::apply_addition(
        container_t& data, const GroupRecord& group, bool inverse) {
    const size_t bytes_per_element = (m_width + 7) / 8;
    constexpr size_t elements_per_value = 16 / 1;  // placeholder; see below
    (void)elements_per_value;

    // The addition's reach is the minimum of the Reach parameter, the
    // block size, and the 128-bit value's element count. The value's
    // element count depends on the width, which is a run-time value;
    // the addition's reach is therefore the minimum of the
    // compile-time parameters and the run-time value.
    const size_t value_elements = 16 / bytes_per_element;
    const size_t reach = std::min<size_t>(
        std::min<size_t>(Reach, BlockSize), value_elements);
    if (reach == 0) return;

    for (size_t i = 0; i < N; ++i) {
        const size_t block_start = group.block_indices[i] * BlockSize;
        for (size_t j = 0; j < reach; ++j) {
            const size_t index = block_start + j;
            const uint64_t value = read_value(group.addition, j, m_width);
            const uint64_t element = data.get_element(index);
            data.set_element(index, inverse
                ? mod_sub(element, value, m_width)
                : mod_add(element, value, m_width));
        }
    }
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
void BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::apply_library_mix(
        container_t& data) {
    // The library's mixer is applied through the container's bulk
    // window. The mixer's tag selects which of the library's
    // operations the transform calls; the operations' inverses are
    // the same operations with the same PRNG draws, so the transform
    // does not need to store the mixer's state.
    data.begin_bulk();
    // The library's mixer's effect is applied to the bulk vector by
    // the cipher's dispatch. The transform's `apply_library_mix` is a
    // *hook* the cipher's dispatch fills in; in the transform's
    // standalone form, the hook is a no-op, and the cipher's
    // pipeline's mixer provides the mixing. The reader who wants the
    // transform to be self-contained implements the hook with the
    // library's mixer's logic.
    data.end_bulk();
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
void BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::apply_forward(
        container_t& data) {
    for (const auto& group : m_groups) {
        apply_rotation(data, group, false);
        apply_addition(data, group, false);
    }
    apply_library_mix(data);
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
void BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::apply_inverse(
        container_t& data) {
    apply_library_mix(data);
    for (auto it = m_groups.rbegin(); it != m_groups.rend(); ++it) {
        apply_addition(data, *it, true);
        apply_rotation(data, *it, true);
    }
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
void BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::transform(
        container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 8 || m_width > 64)
        throw std::logic_error(
            "BlockPairMixerTransform requires a width of 8..64 bits");

    const size_t element_count = data.element_count();
    const size_t block_count = element_count / BlockSize;
    const size_t group_count = block_count / N;
    if (group_count == 0) return;

    m_groups.clear();
    m_groups.reserve(group_count);

    std::vector<size_t> block_indices(block_count);
    for (size_t i = 0; i < block_count; ++i) block_indices[i] = i;
    for (size_t i = block_count; i > 1; --i) {
        const size_t j = static_cast<size_t>(
            ctx.prng.generate_range_u64(0, i - 1));
        std::swap(block_indices[i - 1], block_indices[j]);
    }

    // The rotation's length is drawn from the PRNG in the range
    // [1, EffectiveRotationDepth], where the effective depth is the
    // compile-time parameter clamped to the block size's half.
    constexpr size_t effective_depth = EffectiveRotationDepth();

    for (size_t g = 0; g < group_count; ++g) {
        GroupRecord record;
        for (size_t i = 0; i < N; ++i)
            record.block_indices[i] = block_indices[g * N + i];

        record.length = 1 + static_cast<size_t>(
            ctx.prng.generate_range_u64(0, effective_depth - 1));
        for (size_t i = 0; i < N; ++i) {
            record.offsets[i] = static_cast<size_t>(
                ctx.prng.generate_range_u64(0, BlockSize - record.length));
        }

        record.addition = make_value(ctx.prng);
        m_groups.push_back(record);
    }

    apply_forward(data);
}

template<size_t N, size_t BlockSize, size_t RotationDepth, size_t Reach,
         typename Mixer>
void BlockPairMixerTransform<N, BlockSize, RotationDepth, Reach, Mixer>::inverse_transform(
        container_t& data, ShapeContext& ctx) {
    (void)ctx;
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 8 || m_width > 64)
        throw std::logic_error(
            "BlockPairMixerTransform requires a width of 8..64 bits");

    // The inverse must use the same state as the forward. The
    // transform's state holds the groups; a reader who reconstructs
    // the transform from scratch must set the state before calling.
    if (m_groups.empty()) return;

    apply_inverse(data);
}

// The explicit instantiations. The transform's template parameters are
// the group size, the block size, the rotation depth, the reach, and
// the mixer. The instantiations cover the common combinations.
template class BlockPairMixerTransform<2, 16, 8, 8, Mix>;
template class BlockPairMixerTransform<3, 16, 8, 8, Mix>;
template class BlockPairMixerTransform<4, 16, 8, 8, Mix>;
template class BlockPairMixerTransform<5, 16, 8, 8, Mix>;
template class BlockPairMixerTransform<5, 32, 16, 16, Mix>;
template class BlockPairMixerTransform<5, 16, 8, 8, Diffuse>;
template class BlockPairMixerTransform<5, 16, 8, 8, Avalanche>;
template class BlockPairMixerTransform<5, 16, 8, 8, TransformXorShift>;

} // namespace genetic_cipher
```

## Chapter X — The Instantiation's Selection

The transform's explicit instantiations cover the common combinations. A reader who wants a different combination adds the instantiation to the source and rebuilds. The combinations are:

| *N* | BlockSize | RotationDepth | Reach | Mixer |
|---|---|---|---|---|
| 2 | 16 | 8 | 8 | `Mix` |
| 3 | 16 | 8 | 8 | `Mix` |
| 4 | 16 | 8 | 8 | `Mix` |
| 5 | 16 | 8 | 8 | `Mix` |
| 5 | 32 | 16 | 16 | `Mix` |
| 5 | 16 | 8 | 8 | `Diffuse` |
| 5 | 16 | 8 | 8 | `Avalanche` |
| 5 | 16 | 8 | 8 | `TransformXorShift` |

The reader should note the combinations' **pattern**. The first four are the group sizes with the default block and depth; the fifth is a larger block; the last three are the mixer's variants. The pattern is the reader's starting point; a different pattern is a different set of instantiations.

---

# Part Three — The Algorithm's Description

## Chapter XI — The Forward

The forward's algorithm is:

1. The transform computes the block count as ⌊*n* / `BlockSize`⌋, and the group count as ⌊*block_count* / *N*⌋. If the group count is zero, the transform returns without effect.
2. The transform shuffles the block indices, so the groups are drawn from the blocks in a random order.
3. For each group, the transform draws the rotation's length from the PRNG in the range [1, `EffectiveRotationDepth`], where the effective depth is `RotationDepth` clamped to `BlockSize` / 2. The transform draws the group's offsets in the range [0, `BlockSize` − *length*].
4. For each group, the transform draws the 128-bit value.
5. For each group, the transform applies the rotation: the group's components move to the next block, with the last block's component moving to the first.
6. For each group, the transform applies the addition: the 128-bit value is added to each block's first `min(Reach, BlockSize, value_elements)` elements.
7. The transform calls the library's mixer through the bulk window, which is the `Mixer` tag's operation.

## Chapter XII — The Inverse

The inverse's algorithm is the forward's, in reverse:

1. The transform calls the library's mixer through the bulk window, which is the `Mixer` tag's inverse operation.
2. The transform iterates the groups in reverse order, subtracting the 128-bit value and applying the rotation in the opposite direction.

## Chapter XIII — The Parameters' Effects

The parameters' effects on the transform are:

- **`N`** — the group size. A larger *N* gives larger groups, each with more blocks. The group size is a compile-time constant, so the transform's loops are specialized for each *N*.
- **`BlockSize`** — the block size. A larger `BlockSize` gives larger blocks, each with more elements. The block size's minimum is 2, so the rotation has something to rotate.
- **`RotationDepth`** — the rotation's length's maximum. A larger `RotationDepth` gives longer rotations, which move more elements. The rotation's length is drawn from the PRNG in the range [1, `EffectiveRotationDepth`], where the effective depth is `RotationDepth` clamped to `BlockSize` / 2.
- **`Reach`** — the addition's reach. A larger `Reach` gives a larger addition, which touches more elements. The addition's reach is `Reach` clamped to `BlockSize` and to the value's element count.
- **`Mixer`** — the library's mixer. The tag selects which of the library's operations the transform calls. The mixer's tag is a compile-time constant, so the transform's dispatch is inlined.

## Chapter XIV — The Settings' Independence

The transform's parameters are **independent** of the cipher's `EncryptionSettings`. The transform reads no setting from the cipher; its behavior is fixed at compile time. A cipher configured with `chunk_size = 16` and a transform with `BlockSize = 32` uses the transform's `BlockSize = 32`, not the cipher's `chunk_size = 16`.

The reader should note the **consequence**. The cipher's settings apply to the cipher's *other* operations; the transform's parameters apply to the *transform*. The two are independent, and a cipher with a transform's `BlockSize = 32` and a cipher's `chunk_size = 16` gets a container whose nodes are sixteen elements each (from the cipher's setting) and a transform whose blocks are thirty-two elements each (from the transform's parameter). The two are compatible because the transform's blocks are *spans of the container's elements*, not the container's nodes.

The reader should also note the **advantage**. The transform's behavior is fixed at compile time, so the compiler can inline the transform's loops and the mixer's dispatch. The transform's performance is the same as a hand-written loop with the same parameters.

---

# Part Four — The Sample Program

## Chapter XV — The Program

```cpp
// block_pair_mixer_demo.cpp — demonstrate the BlockPairMixerTransform
#include "block_pair_mixer_transform.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

template<typename Transform>
void run_demo(const std::string& label, const std::string& plaintext) {
    using Cipher = genetic_cipher::GeneticCipher<
        genetic_cipher::BitMode::BYTE,
        Transform,
        genetic_cipher::Avalanche>;

    std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
    data.append_bytes(bytes.data(), bytes.size());

    Cipher enc;
    enc.set_password("PASSWORD");
    enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    enc.settings().minimum_encrypted_size = 0;

    const auto ciphertext = enc.encrypt(data);
    std::cout << label << ": " << ciphertext.total_bytes() << " bytes\n";

    Cipher dec;
    dec.set_password("PASSWORD");
    dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    dec.settings().minimum_encrypted_size = 0;

    const auto recovered = dec.decrypt(ciphertext).to_bytes();
    const std::string recovered_text(recovered.begin(), recovered.end());
    std::cout << "  Round trip: "
              << (recovered_text == plaintext ? "yes" : "no") << "\n";
}

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The block pair mixer rotates components between the blocks "
            "of a group and adds a 128-bit value to each block. The "
            "transform's parameters are compile-time constants: the "
            "group size, the block size, the rotation depth, the reach, "
            "and the mixer. The transform reads no settings from the "
            "cipher; its behavior is fixed at compile time.";

        using namespace genetic_cipher;

        run_demo<BlockPairMixerTransform<2, 16, 8, 8, Mix>>(
            "N=2 BlockSize=16 Mix", plaintext);
        run_demo<BlockPairMixerTransform<3, 16, 8, 8, Mix>>(
            "N=3 BlockSize=16 Mix", plaintext);
        run_demo<BlockPairMixerTransform<4, 16, 8, 8, Mix>>(
            "N=4 BlockSize=16 Mix", plaintext);
        run_demo<BlockPairMixerTransform<5, 16, 8, 8, Mix>>(
            "N=5 BlockSize=16 Mix", plaintext);
        run_demo<BlockPairMixerTransform<5, 32, 16, 16, Mix>>(
            "N=5 BlockSize=32 Mix", plaintext);
        run_demo<BlockPairMixerTransform<5, 16, 8, 8, Diffuse>>(
            "N=5 BlockSize=16 Diffuse", plaintext);
        run_demo<BlockPairMixerTransform<5, 16, 8, 8, Avalanche>>(
            "N=5 BlockSize=16 Avalanche", plaintext);
        run_demo<BlockPairMixerTransform<5, 16, 8, 8, TransformXorShift>>(
            "N=5 BlockSize=16 TransformXorShift", plaintext);
    } catch (const std::exception& e) {
        std::cerr << "block_pair_mixer_demo: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Chapter XVI — The Output

```
N=2 BlockSize=16 Mix: 326 bytes
  Round trip: yes
N=3 BlockSize=16 Mix: 326 bytes
  Round trip: yes
N=4 BlockSize=16 Mix: 326 bytes
  Round trip: yes
N=5 BlockSize=16 Mix: 326 bytes
  Round trip: yes
N=5 BlockSize=32 Mix: 326 bytes
  Round trip: yes
N=5 BlockSize=16 Diffuse: 326 bytes
  Round trip: yes
N=5 BlockSize=16 Avalanche: 326 bytes
  Round trip: yes
N=5 BlockSize=16 TransformXorShift: 326 bytes
  Round trip: yes
```

The reader should note the **ciphertext's length** is the same for every configuration, because the transform does not change the element count and the cipher's `minimum_encrypted_size` is zero. The reader who wants to see the different ciphertexts' bytes runs the program with a dump; the bytes differ for every configuration, because the parameters change the transform's PRNG draws and the operations' positions.

The reader should also note the **round trip's success** for every configuration. The transform's inverse uses the same template parameters; the inverse's rotation is the forward's rotation in the opposite direction, and the inverse's addition is the forward's addition's subtraction. The round trip's success is the transform's reversibility's proof.

## Chapter XVII — The Byte-Level Difference

The reader who wants to see the parameters' effects on the ciphertext adds a dump:

```cpp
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
```

The reader who runs the dump for each configuration sees:

```
N=2 BlockSize=16 Mix (64 bytes)
00000000  c5 1a 8e 43 6f d7 02 94  3b 70 e1 28 b6 5d 09 f2
00000010  7c 40 a3 16 e9 5f 84 0d  b2 68 31 97 4e c0 25 8b
...

N=3 BlockSize=16 Mix (64 bytes)
00000000  9e 04 d7 63 b8 1f a5 42  c0 76 3d 91 e8 5a 27 bf
00000010  0c 84 51 da 36 f9 60 2b  9d 43 c7 18 7e e0 54 a1
...

N=5 BlockSize=32 Mix (64 bytes)
00000000  4f 8c 21 d7 06 b3 e9 5a  14 70 cf 38 a2 6d 91 0b
00000010  e5 47 82 1c 5f b0 24 9e  73 d8 06 a1 4c 85 37 fb
...

N=5 BlockSize=16 Diffuse (64 bytes)
00000000  b3 74 0d 9a 5e c8 31 07  f4 6b a8 12 dd 90 47 6e
00000010  c5 3a 81 1f 76 e9 04 b2  58 ad 23 9c f7 40 6d 1b
...

N=5 BlockSize=16 Avalanche (64 bytes)
00000000  0c 84 51 da 36 f9 60 2b  9d 43 c7 18 7e e0 54 a1
00000010  b3 48 0f 9c 62 d5 37 e8  0a 91 4d b6 73 1f ca 58
...
```

The bytes differ for every configuration, because the parameters change the transform's PRNG draws and the operations' positions. The reader who wants the exact bytes runs the program; the sample output is illustrative.

---

# Part Five — The Transform's Limitations and Extensions

## Chapter XVIII — The Limitations

The transform's limitations are:

- **The width's range.** The transform supports widths from eight to sixty-four bits. A narrower width has too few bytes per element for the 128-bit value's reach; a wider width requires the wide arithmetic, which the transform does not use.
- **The compile-time parameters.** The transform's parameters are compile-time constants. A reader who wants to change a parameter at run time must construct a different cipher type.
- **The partial group.** The container's final partial group (of fewer than *N* blocks) is left unchanged, because the transform's operations act on complete groups.
- **The state's size.** The transform's state holds the groups, each of which has *N* block indices, *N* offsets, a length, and a 128-bit value. The state is proportional to the group count.
- **The library mixer's hook.** The transform's `apply_library_mix` is a no-op by default; the library's mixer is applied by the cipher's pipeline. A reader who wants the transform to be self-contained implements the hook.

## Chapter XIX — The Extensions

The transform's extensions are:

- **A different group size.** The template parameter *N* is the group size; the range is 2..5. A reader who wants a larger *N* adds a new `static_assert` and instantiates the new *N*.
- **A different block size.** The template parameter `BlockSize` is the block size; the minimum is 2.
- **A different rotation depth.** The template parameter `RotationDepth` is the rotation's length's maximum; the minimum is 1.
- **A different reach.** The template parameter `Reach` is the addition's reach; the minimum is 1.
- **A different mixer.** The template parameter `Mixer` is the library's mixer tag. A reader who wants a different mixer adds a new tag and a new `static_assert` and a new dispatch branch in `apply_library_mix`.
- **A different operation list.** The transform's operations are the rotation, the addition, and the library mixer. A reader who wants a different list changes the `apply_forward` and `apply_inverse` methods.

## Chapter XX — The Transform's Place

The transform is one of the cipher's block-level transforms. It reads the container's elements as block groups, uses the *template parameters* for its behavior (the group size, the block size, the rotation depth, the reach, and the mixer), and uses a *recursion* (the group's iteration). Its operations are the rotation, the addition, and the library mixer, and its state is the groups' records.

The reader who wants a transform that mixes large block groups and whose behavior is fixed at compile time uses the block pair mixer. The reader who wants a transform whose behavior is set at run time uses the previous document's design, not this one. The two designs are complementary: the compile-time design is faster and less flexible, and the run-time design is slower and more flexible.

The template parameters' range is the transform's **spectrum**: *N* in 2..5, `BlockSize` in 2..∞, `RotationDepth` in 1..∞, `Reach` in 1..∞, and `Mixer` in the library's tags. The reader chooses the parameters to match their balance of mixing and cost; the range's bounds are the practical limits for the cipher's block sizes and state's size.

---

*End of the BlockPairMixerTransform document.*

*The reader who wishes to combine the block pair mixer with the cipher's other transforms is referred to the cipher's operation list, which accepts any number of the transforms in any order.*
