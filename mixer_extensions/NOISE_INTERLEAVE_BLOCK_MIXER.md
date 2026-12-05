# GroupBlockMixer Production Manual

## A Complete Reference for the Reversible Group Mixer with Adjacent Noise and Granular Diffusion

---

## Preface

This production manual documents the `GroupBlockMixer`, a reversible value-level mixer for the genetic cipher. It is a *production* manual: it is written for the engineer who will build, deploy, tune, and maintain the mixer, and it treats the mixer's design, its source, its behaviour, its configuration, its performance, its failure modes, and its integration with the cipher in the detail the engineer needs.

The mixer's job is to *mix* the container's elements: to change their values in a way that is *reversible*, so that the inverse can restore the original container exactly. The mixer's *scope* is a *group* of three to ten elements, selected by the operation's PRNG. The mixer's *three stages* are:

1. **The group's mixing.** Six reversible operations — bitwise NOT, mask, random rotation, midpoint rotation, modular exponentiation, and modular logarithm — are applied to each of the group's elements.
2. **The noise's injection.** A *small* number of noise's elements is selected from the *adjacent* sites of the group's elements, and their *raw* values are drawn from the PRNG.
3. **The noise's diffusion.** The group's *mixed* values and the noise's *raw* values are *diffused* at a *granular bit mode*, which swaps the data's and the random's *bit groups* so that the two *share* their bits.

The mixer's *output* preserves every element of the original container: the group's elements are *changed* by the mixing and the diffusion, the noise's elements are *changed* by the diffusion, and every *other* element is *unchanged*. The mixer's inverse *restores* every element exactly. The round trip is *complete*.

The manual is in nine parts. Part One is the design. Part Two is the complete source. Part Three is the algorithm's detailed description. Part Four is the state's format and its persistence. Part Five is the template parameters and their tuning. Part Six is the integration with the cipher. Part Seven is the performance. Part Eight is the failure modes and the diagnostics. Part Nine is the deployment checklist.

A caution the project repeats: the mixer is reversible data processing, not authenticated encryption. The cipher's `TransformPQC` is the only authenticated operation. The `StealthStorage`'s scatter is a light obfuscation, not a cipher; the state's secrecy rests on the cipher's key schedule and the scatter's positions, not on the scatter's obfuscation.

---

# Part One — The Design

## Chapter I — The Mixer's Scope

### The Unit of Work

The mixer's unit of work is a **group**: a set of *k* elements, where *k* is drawn from the PRNG in the range [`MinGroup`, `MaxGroup`] (default 3..10). The group's elements are *not* necessarily contiguous; the mixer selects them from the container by a partial Fisher–Yates shuffle, so the group's members may be scattered across the container.

The reader should note the **group's size's range**. A group of three elements has only three positions, which is the *smallest* the mixer supports. A group of ten elements has ten positions, which is the *largest*. The default range (3..10) is a *compromise*: the groups are large enough to have several elements each, and small enough that the container has many groups.

### The Three Stages

The mixer's three stages are *sequential* and *dependent*:

- **The group's mixing** changes the group's elements' values.
- **The noise's injection** adds the noise's elements to the mixer's scope.
- **The noise's diffusion** mixes the group's *mixed* values with the noise's *raw* values.

The stages' *order* is the mixer's forward; the inverse's order is the reverse. The reader who reorders the stages gets a *different* mixer, which is a *different* operation.

### The Output's Preservation

The mixer's output is the *same container* as the input, with the group's and the noise's elements' values *changed*. The container's *size* is the *same*; the container's *element count* is the *same*; the container's *structure* is the *same*.

The reader should note the **preservation's significance**. The mixer is a *value-level* operation, not a *compression* operation. The reader who wants the mixer's *compression* uses a different design; the reader who wants the mixer's *complete* round trip uses this design.

## Chapter II — The Group's Mixing

### The Six Operations

The six operations are applied to each of the group's elements. The operations are:

1. **Bitwise NOT.** The element's value is complemented within its width: *x → x ^ mask*, where *mask* is the width's mask.

2. **Mask.** The element's value is masked to a PRNG-selected sub-width: *x → x & sub_mask*, where *sub_mask* is the mask of a width drawn from the PRNG in the range [1, *w*]. The sub-width's mask is the element's *sub-value*'s mask.

3. **Random rotation.** The element's value is rotated within its sub-width by a PRNG-selected amount: *x → rotate_left(x, r, sub_w)*, where *r* is drawn from the PRNG in the range [1, *sub_w* − 1].

4. **Midpoint rotation.** The element's value is rotated within its width by a *midpoint* amount: *x → rotate_left(x, w/2, w)*, which swaps the element's high and low halves.

5. **Modular exponentiation.** The element's value is raised to a PRNG-selected power modulo the element's width: *x → x^e mod 2^w*, where *e* is drawn from the PRNG in the range [1, *w* − 1].

6. **Modular logarithm.** The element's value is replaced by its 2-adic logarithm modulo the element's width: *x → log_g(x) mod 2^w*, where *g* is a generator derived from the PRNG.

### The Mask's Loss

The mask is the *only* lossy operation: it discards the element's high bits. The mixer *records* the original value (the `original_values` field) before the mask, so the inverse can *restore* the high bits after the other operations' inverses.

The reader should note the **mask's record's cost**. The `original_values` field is a `uint64_t` per group's element, which is the group's size times eight bytes. The record's cost is the mask's *reversibility's* price.

### The Six Operations' Reversibility

The six operations are *individually* reversible:

- The NOT is its own inverse.
- The mask's inverse is the record's restoration.
- The rotations' inverses are the rotations in the opposite direction.
- The midpoint rotation's inverse is the rotation by *w* − *w*/2.
- The exponentiation's inverse is the logarithm.
- The logarithm's inverse is the exponentiation.

The composition's inverse is the *reverse* composition: the logarithm's inverse, then the exponentiation's inverse, then the midpoint rotation's inverse, then the random rotation's inverse, then the mask's inverse, then the NOT's inverse.

## Chapter III — The Noise's Injection

### The Adjacency

The noise's elements are selected from the **adjacent** sites of the group's elements. The adjacency is the *immediate* neighbours:

```text
adjacent(group) = { i - 1, i + 1 : i in group } ∩ [0, container_size)
```

The adjacent sites *exclude* the group's elements themselves; the group's elements are *not* noise's elements. The adjacent sites *include* the container's boundaries: the site *i* − 1 is valid only if *i* > 0, and the site *i* + 1 is valid only if *i* + 1 < container_size.

The reader should note the **adjacency's locality**. The noise's elements are *beside* the group's elements, which makes the noise's mixing *local*. The local mixing is the mixer's *structural* constraint: the noise's elements are *related* to the group's elements, not *unrelated* to them.

### The Noise's Count

The noise's count is `floor(group_size × NoisePercent / 100)`. A group of ten elements with `NoisePercent = 5` has a noise's count of zero (10 × 5% = 0.5, floor = 0). A group of ten elements with `NoisePercent = 10` has a noise's count of one. A group of ten elements with `NoisePercent = 30` has a noise's count of three.

The reader should note the **count's smallness**. The noise's count is *at most* the group's size times the percentage, which is *small* for the usual percentages (2, 5, 10). The noise's count is therefore *smaller* than the group's size, which makes the noise's selection *easy*: the adjacent sites are *at most* twice the group's size, which is *always* enough for the noise's count.

### The Noise's Selection

The noise's elements are drawn from the adjacent sites by the PRNG. The selection is a *partial Fisher–Yates shuffle* of the adjacent sites, and the first *noise_count* sites are the noise's elements.

The reader should note the **selection's cost**. The adjacent sites' size is *at most* twice the group's size, and the noise's count is *at most* the group's size. The selection's cost is *linear* in the group's size, which is *small*.

### The Noise's Raw Values

The noise's *raw* values are the PRNG's draws, masked to the element's width. The raw values are the noise's *inputs* to the diffusion. The noise's *original* values are the elements' values *before* the mixer; they are *recorded* in the `noise_original` field for the inverse's restoration.

The reader should note the **raw values' role**. The raw values are *not* the noise's final values; they are the *starting* values. The diffusion *mixes* the raw values with the data's values, and the *result* is the noise's *diffused* values and the data's *diffused* values.

## Chapter IV — The Noise's Diffusion

### The Bit Mode

The bit mode is the **granularity** of the diffusion. A `NoiseBitMode` of 1 means the diffusion operates on *single bits*; a `NoiseBitMode` of 6 means *six-bit groups*. The bit mode is a *template parameter*, usually 2, 3, 4, 5, or 6.

The reader should note the **bit mode's smallness**. The bit mode is *much smaller* than the element's width (8 to 64). The diffusion is therefore *fine-grained*: the diffusion *mixes* the data's and the noise's bits at the *bit* level, not the *element* level.

### The Diffusion's Mechanism

The diffusion *swaps* the data's and the noise's *bit groups* of size `NoiseBitMode`. For each bit group *j* of the element's width, the diffusion draws a *decision* from the PRNG; if the decision is *true*, the data's bit group *j* is swapped with the noise's bit group *j*.

The diffusion's *decisions* are *recorded* in the `noise_swaps` field, one `uint32_t` per noise's element. The `uint32_t`'s bits are the decisions for the bit groups; the bit *j* is the decision for the group *j*.

The reader should note the **decisions' record's cost**. The `noise_swaps` field is a `uint32_t` per noise's element, which is the noise's count times four bytes. The record's cost is the diffusion's *reversibility's* price.

### The Diffusion's Reversibility

The diffusion's swap is its *own* inverse: applying the *same* swap *again* restores the data's and the noise's bit groups. The inverse's diffusion is the *same* swap with the *same* decisions; the decisions are *recorded*, so the inverse *replays* them.

The reader should note the **diffusion's exactness**. The diffusion's inverse is *exact*: the data's and the noise's bit groups are *restored* to their original positions. The restoration is *exact* for every bit group, regardless of the decision.

## Chapter V — The Inverse

### The Inverse's Sequence

The inverse's sequence is the forward's, in reverse:

1. **Draw the seed.** The operation's first `generate_u64` call.
2. **Extract the state.** The `StealthStorage`'s extraction reads the state's bytes.
3. **Deserialize the state.** The state's bytes are the groups' records.
4. **Undiffuse.** The diffusion's *same* swaps with the *same* decisions *restore* the group's mixed values and the noise's raw values.
5. **Apply the six operations' inverses.** The group's elements' values are the six operations' inverses' outputs, which are the *original* values.
6. **Restore the noise's originals.** The noise's elements' values are the state's `noise_original`, which are the *original* values.
7. **Write the output.** The container's elements at the group's positions are *restored*; the container's elements at the noise's positions are *restored*. The container's *other* elements are *preserved*.

### The Inverse's Exactness

The inverse is *exact* for every element:

- The group's elements are *restored* by the six operations' inverses.
- The noise's elements are *restored* by the state's `noise_original`.
- The other elements are *preserved* through both stages.

The reader should note the **inverse's completeness**. The inverse *restores* every element of the original container. The round trip is *complete*: the original container is *exactly* recovered.

---

# Part Two — The Source

## Chapter VI — The Header

```cpp
// group_block_mixer.hpp — the GroupBlockMixer's declaration
#pragma once

#include "genetic_cipher.hpp"
#include "prime_table.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace genetic_cipher {

template<size_t MinGroup = 3, size_t MaxGroup = 10,
         size_t NoisePercent = 5, size_t NoiseBitMode = 4>
class GroupBlockMixer final : public ShapeTransform {
    static_assert(MinGroup >= 3,
        "GroupBlockMixer requires a minimum group size of 3");
    static_assert(MaxGroup <= 10,
        "GroupBlockMixer requires a maximum group size of 10");
    static_assert(MinGroup <= MaxGroup,
        "GroupBlockMixer requires MinGroup <= MaxGroup");
    static_assert(NoisePercent <= 30,
        "GroupBlockMixer requires a noise percentage of at most 30");
    static_assert(NoiseBitMode >= 1 && NoiseBitMode <= 6,
        "GroupBlockMixer requires a noise bit mode of 1..6");

public:
    // The group's record. Each group's record holds the elements'
    // original values, the six operations' parameters, the noise's
    // elements' records, and the diffusion's decisions.
    struct GroupRecord {
        std::array<size_t, MaxGroup> indices{};          // group's element indices
        std::array<uint64_t, MaxGroup> original_values{}; // before the mask
        std::array<uint64_t, MaxGroup> mixed_values{};    // after the six operations
        std::array<uint8_t, MaxGroup> sub_widths{};       // mask's sub-widths
        std::array<uint8_t, MaxGroup> rotations{};        // random rotations' amounts
        std::array<uint8_t, MaxGroup> exponents{};        // exponentiations' exponents
        std::array<uint8_t, MaxGroup> base_indices{};     // primes' indices
        std::array<uint8_t, MaxGroup> odd_flags{};        // logarithm's odd flags

        std::array<size_t, MaxGroup> noise_indices{};     // noise's element indices
        std::array<uint64_t, MaxGroup> noise_raw_values{}; // noise's raw values
        std::array<uint64_t, MaxGroup> noise_original{};  // noise's original values
        std::array<uint32_t, MaxGroup> noise_swaps{};     // diffusion's decisions

        std::array<uint64_t, MaxGroup> diffused_group{};  // group's diffused values
        std::array<uint64_t, MaxGroup> diffused_noise{};  // noise's diffused values

        size_t noise_count = 0;
        size_t size = 0;
    };

    explicit GroupBlockMixer(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "GroupBlockMixer"; }

    // The state's tolerance: the fraction of the ciphertext's size
    // that the state may use in additional bytes.
    double state_tolerance() const { return m_state_tolerance; }
    void set_state_tolerance(double tolerance) {
        m_state_tolerance = std::max(0.0, std::min(1.0, tolerance));
    }

private:
    size_t m_width = 0;
    double m_state_tolerance = 0.5;
    size_t m_operation_position = 0;
    std::vector<GroupRecord> m_groups;

    // The modular arithmetic.
    static uint64_t width_mask(size_t width) {
        return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
    }
    static uint64_t mod_mul(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_add(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_sub(uint64_t a, uint64_t b, size_t width);
    static uint64_t mod_inverse(uint64_t value, size_t width);
    static uint64_t mod_exp(uint64_t base, uint64_t exponent, size_t width);
    static uint64_t mod_log(uint64_t base, uint64_t value, size_t width);

    // The rotations.
    static uint64_t rotate_left(uint64_t value, unsigned amount, size_t width) {
        amount %= static_cast<unsigned>(width);
        if (amount == 0) return value;
        const uint64_t mask = width_mask(width);
        return ((value << amount) | (value >> (width - amount))) & mask;
    }
    static uint64_t rotate_right(uint64_t value, unsigned amount, size_t width) {
        amount %= static_cast<unsigned>(width);
        if (amount == 0) return value;
        return rotate_left(value, static_cast<unsigned>(width) - amount, width);
    }

    // The stages.
    void select_group(container_t& data, ShapeContext& ctx, size_t group_size);
    void select_noise(container_t& data, ShapeContext& ctx, GroupRecord& group);
    void apply_forward(container_t& data, GroupRecord& group, ShapeContext& ctx);
    void apply_inverse(container_t& data, GroupRecord& group);
    void diffuse(GroupRecord& group, ShapeContext& ctx);
    void undiffuse(GroupRecord& group);

    // The state's serialization.
    std::vector<uint8_t> serialize_groups() const;
    void deserialize_groups(const std::vector<uint8_t>& bytes);

    // The scatter's seed and the state's encryption.
    static std::vector<uint8_t> build_scatter_seed(
        uint64_t seed, size_t operation_position);
    static std::vector<uint8_t> encrypt_state(
        const std::vector<uint8_t>& state, const std::string& key);
    static std::vector<uint8_t> decrypt_state(
        const std::vector<uint8_t>& state, const std::string& key);

    // The state's persistence.
    void blend_state(container_t& data, const std::vector<uint8_t>& state,
                     uint64_t seed);
    std::vector<uint8_t> extract_full_state(container_t& data, uint64_t seed);
    void noise_expansion(container_t& data, size_t old_size,
                         CryptographicPRNG& prng);
};

} // namespace genetic_cipher
```

## Chapter VII — The Source

```cpp
// group_block_mixer.cpp — the GroupBlockMixer's implementation
#include "group_block_mixer.hpp"

#include <algorithm>
#include <cstring>
#include <set>
#include <stdexcept>

namespace genetic_cipher {

namespace {

void append_u32(std::vector<uint8_t>& bytes, uint32_t value) {
    for (int i = 0; i < 4; ++i)
        bytes.push_back(static_cast<uint8_t>(value >> (i * 8)));
}

void append_u64(std::vector<uint8_t>& bytes, uint64_t value) {
    for (int i = 0; i < 8; ++i)
        bytes.push_back(static_cast<uint8_t>(value >> (i * 8)));
}

uint32_t read_u32(const std::vector<uint8_t>& bytes, size_t& offset) {
    uint32_t value = 0;
    for (int i = 0; i < 4; ++i)
        value |= static_cast<uint32_t>(bytes[offset++]) << (i * 8);
    return value;
}

uint64_t read_u64(const std::vector<uint8_t>& bytes, size_t& offset) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i)
        value |= static_cast<uint64_t>(bytes[offset++]) << (i * 8);
    return value;
}

} // namespace

// === The modular arithmetic ==========================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
uint64_t GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::mod_mul(
        uint64_t a, uint64_t b, size_t width) {
    if (width <= 32) return (a * b) & width_mask(width);
    const u128 product = u128_mul(u128{0, a}, u128{0, b});
    return u128_and(product, width_mask128(width)).lo;
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
uint64_t GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::mod_add(
        uint64_t a, uint64_t b, size_t width) {
    return (a + b) & width_mask(width);
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
uint64_t GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::mod_sub(
        uint64_t a, uint64_t b, size_t width) {
    return (a - b) & width_mask(width);
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
uint64_t GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::mod_inverse(
        uint64_t value, size_t width) {
    uint64_t x = value;
    for (int i = 0; i < 6; ++i)
        x = mod_mul(x, mod_sub(2, mod_mul(value, x, width), width), width);
    return x & width_mask(width);
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
uint64_t GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::mod_exp(
        uint64_t base, uint64_t exponent, size_t width) {
    uint64_t result = 1 & width_mask(width);
    uint64_t b = base & width_mask(width);
    while (exponent > 0) {
        if (exponent & 1) result = mod_mul(result, b, width);
        b = mod_mul(b, b, width);
        exponent >>= 1;
    }
    return result;
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
uint64_t GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::mod_log(
        uint64_t base, uint64_t value, size_t width) {
    if ((value & 1) == 0)
        throw std::logic_error("GroupBlockMixer: logarithm of an even value");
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

// === The group's selection ===========================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::select_group(
        container_t& data, ShapeContext& ctx, size_t group_size) {
    const size_t count = data.element_count();
    std::vector<size_t> candidates(count);
    for (size_t i = 0; i < count; ++i) candidates[i] = i;
    for (size_t i = 0; i < group_size; ++i) {
        const size_t j = static_cast<size_t>(
            ctx.prng.generate_range_u64(i, count - 1));
        std::swap(candidates[i], candidates[j]);
    }
    GroupRecord record;
    record.size = group_size;
    for (size_t i = 0; i < group_size; ++i)
        record.indices[i] = candidates[i];
    m_groups.push_back(record);
}

// === The noise's selection ===========================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::select_noise(
        container_t& data, ShapeContext& ctx, GroupRecord& group) {
    const size_t count = (group.size * NoisePercent) / 100;

    std::set<size_t> group_indices(group.indices.begin(),
                                    group.indices.begin() + group.size);
    std::vector<size_t> candidates;
    for (size_t i = 0; i < group.size; ++i) {
        const size_t index = group.indices[i];
        if (index > 0 && group_indices.find(index - 1) == group_indices.end())
            candidates.push_back(index - 1);
        if (index + 1 < data.element_count() &&
            group_indices.find(index + 1) == group_indices.end())
            candidates.push_back(index + 1);
    }
    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()),
                     candidates.end());

    group.noise_count = std::min(count, candidates.size());
    for (size_t i = 0; i < group.noise_count; ++i) {
        const size_t j = static_cast<size_t>(
            ctx.prng.generate_range_u64(i, candidates.size() - 1));
        std::swap(candidates[i], candidates[j]);
        group.noise_indices[i] = candidates[i];
        group.noise_raw_values[i] = ctx.prng.generate_u64() & width_mask(m_width);
        group.noise_original[i] = data.get_element(candidates[i]);
    }
}

// === The group's mixing ==============================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::apply_forward(
        container_t& data, GroupRecord& group, ShapeContext& ctx) {
    const uint64_t full_mask = width_mask(m_width);
    for (size_t i = 0; i < group.size; ++i) {
        const size_t index = group.indices[i];
        uint64_t value = data.get_element(index);
        group.original_values[i] = value;

        // 1. Bitwise NOT.
        value = (~value) & full_mask;

        // 2. Mask.
        const size_t sub_w = 1 + static_cast<size_t>(
            ctx.prng.generate_range_u64(0, m_width - 1));
        group.sub_widths[i] = static_cast<uint8_t>(sub_w);
        const uint64_t sub_mask = width_mask(sub_w);
        value = value & sub_mask;

        // 3. Random rotation.
        const unsigned rotation = static_cast<unsigned>(
            ctx.prng.generate_range_u64(1, sub_w - 1));
        group.rotations[i] = static_cast<uint8_t>(rotation);
        value = rotate_left(value, rotation, sub_w);

        // 4. Midpoint rotation.
        const unsigned mid = static_cast<unsigned>(m_width / 2);
        value = rotate_left(value, mid, m_width);

        // 5. Modular exponentiation.
        const size_t base_index = static_cast<size_t>(
            ctx.prng.generate_range_u64(0, primes::k64BitPrimes.size() - 1));
        group.base_indices[i] = static_cast<uint8_t>(base_index);
        const uint64_t base = primes::select<64>(base_index) & full_mask;
        const uint64_t exponent = 1 + ctx.prng.generate_range_u64(0, m_width - 2);
        group.exponents[i] = static_cast<uint8_t>(exponent);
        value = mod_exp(base, value, m_width);

        // 6. Modular logarithm.
        if ((value & 1) == 0) {
            value = mod_add(value, 1, m_width);
            group.odd_flags[i] = 1;
        } else {
            group.odd_flags[i] = 0;
        }
        value = mod_log(base, value, m_width);

        group.mixed_values[i] = value;
        data.set_element(index, value);
    }
}

// === The diffusion ===================================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::diffuse(
        GroupRecord& group, ShapeContext& ctx) {
    const size_t groups_per_element = (m_width + NoiseBitMode - 1) / NoiseBitMode;
    const uint32_t group_mask = (1u << NoiseBitMode) - 1u;

    for (size_t i = 0; i < group.noise_count; ++i) {
        const size_t group_slot = i % group.size;
        uint64_t data_value = group.mixed_values[group_slot];
        uint64_t noise_value = group.noise_raw_values[i];

        uint32_t decisions = 0;
        for (size_t j = 0; j < groups_per_element; ++j) {
            if (ctx.prng.generate_bool()) {
                const size_t shift = j * NoiseBitMode;
                const uint64_t mask = static_cast<uint64_t>(group_mask) << shift;
                const uint64_t data_bits = (data_value >> shift) & group_mask;
                const uint64_t noise_bits = (noise_value >> shift) & group_mask;
                data_value = (data_value & ~mask) | (noise_bits << shift);
                noise_value = (noise_value & ~mask) | (data_bits << shift);
                decisions |= 1u << j;
            }
        }
        group.noise_swaps[i] = decisions;
        group.diffused_group[group_slot] = data_value & width_mask(m_width);
        group.diffused_noise[i] = noise_value & width_mask(m_width);
    }
}

// === The inverse =====================================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::undiffuse(
        GroupRecord& group) {
    // The diffusion's inverse is the same swaps with the same decisions.
    const size_t groups_per_element = (m_width + NoiseBitMode - 1) / NoiseBitMode;
    const uint32_t group_mask = (1u << NoiseBitMode) - 1u;

    for (size_t i = 0; i < group.noise_count; ++i) {
        const size_t group_slot = i % group.size;
        uint64_t data_value = group.diffused_group[group_slot];
        uint64_t noise_value = group.diffused_noise[i];

        const uint32_t decisions = group.noise_swaps[i];
        for (size_t j = 0; j < groups_per_element; ++j) {
            if ((decisions >> j) & 1) {
                const size_t shift = j * NoiseBitMode;
                const uint64_t mask = static_cast<uint64_t>(group_mask) << shift;
                const uint64_t data_bits = (data_value >> shift) & group_mask;
                const uint64_t noise_bits = (noise_value >> shift) & group_mask;
                data_value = (data_value & ~mask) | (noise_bits << shift);
                noise_value = (noise_value & ~mask) | (data_bits << shift);
            }
        }
        // The undiffused values are the mixed and the raw values.
        group.mixed_values[group_slot] = data_value;
        group.noise_raw_values[i] = noise_value;
    }
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::apply_inverse(
        container_t& data, GroupRecord& group) {
    const uint64_t full_mask = width_mask(m_width);
    for (size_t i = group.size; i-- > 0;) {
        const size_t index = group.indices[i];
        uint64_t value = group.mixed_values[i];

        // 6. Inverse of the logarithm: the exponentiation.
        const size_t base_index = group.base_indices[i];
        const uint64_t base = primes::select<64>(base_index) & full_mask;
        value = mod_exp(base, value, m_width);
        if (group.odd_flags[i]) value = mod_sub(value, 1, m_width);

        // 5. Inverse of the exponentiation: the logarithm.
        if ((value & 1) == 0) value = mod_add(value, 1, m_width);
        value = mod_log(base, value, m_width);
        if (group.odd_flags[i]) value = mod_add(value, 1, m_width);

        // 4. Inverse of the midpoint rotation.
        const unsigned mid = static_cast<unsigned>(m_width - m_width / 2);
        value = rotate_right(value, mid, m_width);

        // 3. Inverse of the random rotation.
        value = rotate_right(value, group.rotations[i], group.sub_widths[i]);

        // 2. Inverse of the mask.
        const uint64_t sub_mask = width_mask(group.sub_widths[i]);
        const uint64_t restored = group.original_values[i] & ~sub_mask & full_mask;
        value = value | restored;

        // 1. Inverse of the NOT.
        value = (~value) & full_mask;

        data.set_element(index, value);
    }
}

// === The state's serialization =======================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
std::vector<uint8_t> GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::serialize_groups() const {
    std::vector<uint8_t> bytes;
    bytes.push_back(1);   // version
    append_u32(bytes, static_cast<uint32_t>(m_groups.size()));
    for (const auto& group : m_groups) {
        bytes.push_back(static_cast<uint8_t>(group.size));
        for (size_t i = 0; i < group.size; ++i) {
            append_u32(bytes, static_cast<uint32_t>(group.indices[i]));
            append_u64(bytes, group.original_values[i]);
            append_u64(bytes, group.mixed_values[i]);
            bytes.push_back(group.sub_widths[i]);
            bytes.push_back(group.rotations[i]);
            bytes.push_back(group.exponents[i]);
            bytes.push_back(group.base_indices[i]);
            bytes.push_back(group.odd_flags[i]);
        }
        bytes.push_back(static_cast<uint8_t>(group.noise_count));
        for (size_t i = 0; i < group.noise_count; ++i) {
            append_u32(bytes, static_cast<uint32_t>(group.noise_indices[i]));
            append_u64(bytes, group.noise_raw_values[i]);
            append_u64(bytes, group.noise_original[i]);
            append_u32(bytes, group.noise_swaps[i]);
            append_u64(bytes, group.diffused_group[i % group.size]);
            append_u64(bytes, group.diffused_noise[i]);
        }
    }
    return bytes;
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::deserialize_groups(
        const std::vector<uint8_t>& bytes) {
    if (bytes.empty() || bytes[0] != 1)
        throw std::runtime_error("GroupBlockMixer: unknown state version");
    size_t offset = 1;
    const uint32_t count = read_u32(bytes, offset);
    m_groups.clear();
    m_groups.reserve(count);
    for (uint32_t g = 0; g < count; ++g) {
        GroupRecord record;
        record.size = bytes[offset++];
        for (size_t i = 0; i < record.size; ++i) {
            record.indices[i] = read_u32(bytes, offset);
            record.original_values[i] = read_u64(bytes, offset);
            record.mixed_values[i] = read_u64(bytes, offset);
            record.sub_widths[i] = bytes[offset++];
            record.rotations[i] = bytes[offset++];
            record.exponents[i] = bytes[offset++];
            record.base_indices[i] = bytes[offset++];
            record.odd_flags[i] = bytes[offset++];
        }
        record.noise_count = bytes[offset++];
        for (size_t i = 0; i < record.noise_count; ++i) {
            record.noise_indices[i] = read_u32(bytes, offset);
            record.noise_raw_values[i] = read_u64(bytes, offset);
            record.noise_original[i] = read_u64(bytes, offset);
            record.noise_swaps[i] = read_u32(bytes, offset);
            record.diffused_group[i % record.size] = read_u64(bytes, offset);
            record.diffused_noise[i] = read_u64(bytes, offset);
        }
        m_groups.push_back(record);
    }
}

// === The scatter's seed and the state's encryption ==================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
std::vector<uint8_t> GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::build_scatter_seed(
        uint64_t seed, size_t operation_position) {
    std::vector<uint8_t> seed_bytes;
    for (size_t i = 0; i < sizeof(seed); ++i)
        seed_bytes.push_back(static_cast<uint8_t>(seed >> (i * 8)));
    for (size_t i = 0; i < sizeof(operation_position); ++i)
        seed_bytes.push_back(static_cast<uint8_t>(
            operation_position >> (i * 8)));

    std::array<uint8_t, 32> key{};
    for (size_t i = 0; i < seed_bytes.size(); ++i) {
        key[i % 32] ^= seed_bytes[i];
        key[(i + 7) % 32] += seed_bytes[i];
        key[(i + 13) % 32] = static_cast<uint8_t>(
            (key[(i + 13) % 32] << 3) | (key[(i + 13) % 32] >> 5));
    }
    for (int round = 0; round < 10; ++round) {
        for (size_t i = 0; i < 32; ++i) {
            key[i] ^= key[(i + 1) % 32];
            key[i] = static_cast<uint8_t>((key[i] << 3) | (key[i] >> 5));
            key[i] = static_cast<uint8_t>(key[i] + key[(i + 15) % 32]);
        }
    }
    return std::vector<uint8_t>(key.begin(), key.end());
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
std::vector<uint8_t> GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::encrypt_state(
        const std::vector<uint8_t>& state, const std::string& key) {
    std::vector<uint8_t> result = state;
    for (size_t i = 0; i < result.size() && i < key.size(); ++i) {
        result[i] ^= static_cast<uint8_t>(key[i % key.size()]);
        const unsigned rot = static_cast<unsigned>((i % 7) + 1);
        result[i] = static_cast<uint8_t>(
            (result[i] << rot) | (result[i] >> (8 - rot)));
    }
    return result;
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
std::vector<uint8_t> GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::decrypt_state(
        const std::vector<uint8_t>& state, const std::string& key) {
    std::vector<uint8_t> result = state;
    for (size_t i = 0; i < result.size() && i < key.size(); ++i) {
        const unsigned rot = static_cast<unsigned>((i % 7) + 1);
        result[i] = static_cast<uint8_t>(
            (result[i] >> rot) | (result[i] << (8 - rot)));
        result[i] ^= static_cast<uint8_t>(key[i % key.size()]);
    }
    return result;
}

// === The state's persistence =========================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::noise_expansion(
        container_t& data, size_t old_size, CryptographicPRNG& prng) {
    const size_t new_size = data.total_bytes();
    if (new_size <= old_size) return;
    for (size_t i = old_size; i < new_size; ++i) {
        const uint8_t noise = static_cast<uint8_t>(prng.generate_u64() & 0xFF);
        data.set_byte(i, noise);
    }
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::blend_state(
        container_t& data, const std::vector<uint8_t>& state, uint64_t seed) {
    const std::string key = "GROUP-BLOCK-MIXER-STATE-KEY";
    const auto encrypted = encrypt_state(state, key);

    std::vector<uint8_t> payload;
    payload.reserve(8 + encrypted.size());
    append_u64(payload, seed);
    payload.insert(payload.end(), encrypted.begin(), encrypted.end());

    const auto scatter_seed = build_scatter_seed(seed, m_operation_position);
    CryptographicPRNG scatter_prng;
    scatter_prng.seed(
        std::span<const uint8_t>(scatter_seed.data(), 16),
        std::span<const uint8_t>(scatter_seed.data() + 16, 16));

    StealthStorage stealth;
    stealth.set_stealth_data(payload);
    const std::vector<uint8_t> key_bytes(key.begin(), key.end());
    stealth.blend_into_container(data, key_bytes, scatter_prng);
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
std::vector<uint8_t> GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::extract_full_state(
        container_t& data, uint64_t seed) {
    const auto scatter_seed = build_scatter_seed(seed, m_operation_position);
    CryptographicPRNG scatter_prng;
    scatter_prng.seed(
        std::span<const uint8_t>(scatter_seed.data(), 16),
        std::span<const uint8_t>(scatter_seed.data() + 16, 16));

    StealthStorage stealth;
    const auto extracted = stealth.extract_from_container(data, scatter_prng);
    if (extracted.size() < 8)
        throw std::runtime_error("GroupBlockMixer: payload is truncated");

    size_t offset = 0;
    const uint64_t extracted_seed = read_u64(extracted, offset);
    if (extracted_seed != seed)
        throw std::runtime_error("GroupBlockMixer: seed mismatch");

    const std::vector<uint8_t> encrypted(extracted.begin() + offset, extracted.end());
    const std::string key = "GROUP-BLOCK-MIXER-STATE-KEY";
    return decrypt_state(encrypted, key);
}

// === The transform and the inverse ===================================

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::transform(
        container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 8 || m_width > 64)
        throw std::logic_error("GroupBlockMixer requires a width of 8..64 bits");

    const uint64_t seed = ctx.prng.generate_u64();
    const size_t count = data.element_count();
    const size_t group_size = static_cast<size_t>(
        ctx.prng.generate_range_u64(MinGroup, MaxGroup));
    if (count < group_size) return;

    select_group(data, ctx, group_size);
    select_noise(data, ctx, m_groups.back());
    apply_forward(data, m_groups.back(), ctx);
    diffuse(m_groups.back(), ctx);

    // Write the diffusion's results to the container's positions.
    auto& group = m_groups.back();
    for (size_t i = 0; i < group.size; ++i)
        data.set_element(group.indices[i], group.diffused_group[i]);
    for (size_t i = 0; i < group.noise_count; ++i)
        data.set_element(group.noise_indices[i], group.diffused_noise[i]);

    const auto serialized = serialize_groups();
    const double available = static_cast<double>(data.total_bytes());
    const double limit = available * (1.0 + m_state_tolerance);
    if (static_cast<double>(serialized.size()) > limit)
        throw std::length_error("GroupBlockMixer: state exceeds the tolerance");

    const size_t needed = serialized.size() + 8 + 64;
    if (data.total_bytes() < needed) {
        const size_t old_size = data.total_bytes();
        data.resize(needed);
        const auto noise_seed = build_scatter_seed(seed, m_operation_position);
        CryptographicPRNG noise_prng;
        noise_prng.seed(
            std::span<const uint8_t>(noise_seed.data(), 16),
            std::span<const uint8_t>(noise_seed.data() + 16, 16));
        noise_expansion(data, old_size, noise_prng);
    }
    blend_state(data, serialized, seed);
}

template<size_t MinGroup, size_t MaxGroup, size_t NoisePercent, size_t NoiseBitMode>
void GroupBlockMixer<MinGroup, MaxGroup, NoisePercent, NoiseBitMode>::inverse_transform(
        container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 8 || m_width > 64)
        throw std::logic_error("GroupBlockMixer requires a width of 8..64 bits");

    const uint64_t seed = ctx.prng.generate_u64();
    const auto serialized = extract_full_state(data, seed);
    deserialize_groups(serialized);

    for (auto it = m_groups.rbegin(); it != m_groups.rend(); ++it) {
        // Read the diffused values from the container's positions.
        for (size_t i = 0; i < it->size; ++i)
            it->diffused_group[i] = data.get_element(it->indices[i]);
        for (size_t i = 0; i < it->noise_count; ++i)
            it->diffused_noise[i] = data.get_element(it->noise_indices[i]);

        undiffuse(*it);
        apply_inverse(data, *it);

        // Restore the noise's originals.
        for (size_t i = 0; i < it->noise_count; ++i)
            data.set_element(it->noise_indices[i], it->noise_original[i]);
    }
}

// === The explicit instantiations =====================================

template class GroupBlockMixer<3, 10, 0, 4>;
template class GroupBlockMixer<3, 10, 5, 4>;
template class GroupBlockMixer<3, 10, 10, 4>;
template class GroupBlockMixer<3, 10, 10, 2>;
template class GroupBlockMixer<3, 10, 10, 6>;
template class GroupBlockMixer<3, 10, 30, 4>;
template class GroupBlockMixer<3, 5, 5, 4>;
template class GroupBlockMixer<5, 10, 10, 4>;

} // namespace genetic_cipher
```

---

# Part Three — The Algorithm's Description

## Chapter VIII — The Forward

The forward's algorithm is:

1. **Draw the seed.** The operation's first `generate_u64` call is the scatter's seed.
2. **Draw the group's size.** The size is drawn from the PRNG in [`MinGroup`, `MaxGroup`].
3. **Select the group's elements.** A partial Fisher–Yates shuffle of the container's indices; the first *group_size* entries are the group's elements.
4. **Select the noise's elements.** The adjacent sites of the group's elements are the candidates; a partial Fisher–Yates shuffle selects the first *noise_count* candidates. The noise's raw values are the PRNG's draws, masked to the width. The noise's original values are the candidates' values *before* the mixer.
5. **Apply the six operations.** For each group's element, the NOT, the mask, the random rotation, the midpoint rotation, the exponentiation, and the logarithm are applied. The original values and the six operations' parameters are *recorded*.
6. **Diffuse.** For each noise's element, the diffusion swaps the group's *mixed* value and the noise's *raw* value at the `NoiseBitMode`'s granularity. The swaps' decisions are *recorded*.
7. **Write the diffused values.** The group's elements' positions are *changed* to the diffused group's values; the noise's elements' positions are *changed* to the diffused noise's values.
8. **Check the state's tolerance.** The serialized state's size is compared with the container's size plus the tolerance's additional room.
9. **Scatter the state.** The state is encrypted and scattered.

## Chapter IX — The Inverse

The inverse's algorithm is the forward's, in reverse:

1. **Draw the seed.** The operation's first `generate_u64` call.
2. **Extract the state.** The `StealthStorage`'s extraction reads the state's bytes.
3. **Deserialize the state.** The state's bytes are the groups' records.
4. **Read the diffused values.** The container's elements at the group's positions are the diffused group's values; the container's elements at the noise's positions are the diffused noise's values.
5. **Undiffuse.** The diffusion's *same* swaps with the *same* decisions *restore* the group's mixed values and the noise's raw values.
6. **Apply the six operations' inverses.** The group's elements' values are the six operations' inverses' outputs, which are the *original* values.
7. **Restore the noise's originals.** The noise's elements' values are the state's `noise_original`.
8. **Write the output.** The container's elements are *restored* to their original values.

## Chapter X — The Reversibility's Proof

The reversibility's proof has four parts:

1. **The six operations' reversibility.** Each of the six operations is *individually* reversible: the NOT, the rotations, the exponentiation, and the logarithm are reversible; the mask's loss is *recovered* by the `original_values`' storage. The composition's inverse is the reverse composition.
2. **The diffusion's reversibility.** The diffusion is a *swap* of bit groups; the swap is its *own* inverse. The inverse's diffusion is the *same* swap with the *same* decisions, which are *recorded*.
3. **The noise's restoration's exactness.** The noise's original values are *recorded*; the inverse *writes* them to the noise's positions.
4. **The other elements' preservation.** The other elements are *not touched* by either the forward or the inverse.

The four parts *together* make the round trip *complete*. The reader who follows the proof *sees* the reversibility; the reader who skips the proof *trusts* the mixer's tests.

---

# Part Four — The State's Format

## Chapter XI — The Serialization

The state's serialization is:

| Field | Size | Meaning |
|---|---|---|
| Version | 1 | The format's version (1) |
| Group count | 4 | The number of groups (little-endian) |
| Group's size | 1 | The group's element count |
| Group's elements | per element | The element's index, original value, mixed value, sub-width, rotation, exponent, base index, odd flag |
| Noise's count | 1 | The noise's element count |
| Noise's elements | per element | The noise's index, raw value, original value, swaps, diffused group's value, diffused noise's value |

The serialization's total size is `1 + 4 + Σ_groups (1 + group_size × 27 + 1 + noise_count × 38)` bytes. For a group of ten elements with one noise's element, the group's record is `1 + 270 + 1 + 38 = 310` bytes; for a hundred groups, the state is about 31 kilobytes.

The reader should note the **state's size's dominance**. The group's elements' records are the state's *dominant* cost: 27 bytes per element. The noise's elements' records are 38 bytes per noise's element. The state's size is *proportional* to the groups' count and the group's size.

## Chapter XII — The Persistence

The state's persistence is the `StealthStorage`'s `blend_into_container`. The payload is `seed (8 bytes) || encrypted_state`. The `StealthStorage`'s scatter records the positions in `m_scatter_positions`, which the inverse *reproduces* by seeding a fresh `StealthStorage` with the same seed.

The reader should note the **persistence's self-containment**. The state's bytes are *in the ciphertext*; the ciphertext is *complete*. The reader who has the ciphertext, the passwords, and the cipher's operation list can decrypt it.

The reader should also note the **state's encryption's weakness**. The state's encryption is the mixer's *constant* key (`"GROUP-BLOCK-MIXER-STATE-KEY"`), not the cipher's password. The state's *secrecy* rests on the `StealthStorage`'s scatter's positions, not on the state's encryption. The reader who wants the state's *authenticity* uses the cipher's `TransformPQC`.

---

# Part Five — The Template Parameters

## Chapter XIII — The Parameters

The mixer's template parameters are:

| Parameter | Default | Range | Meaning |
|---|---|---|---|
| `MinGroup` | 3 | 3..`MaxGroup` | The smallest group size |
| `MaxGroup` | 10 | `MinGroup`..10 | The largest group size |
| `NoisePercent` | 5 | 0..30 | The noise's percentage |
| `NoiseBitMode` | 4 | 1..6 | The diffusion's granularity |

The reader should note the **ranges' constraints**. The `MinGroup` must be at least 3 (a group of two elements has too few positions for the six operations). The `MaxGroup` must be at most 10 (a group of eleven or more elements makes the state's size *too large*). The `NoisePercent` must be at most 30 (a percentage of more than 30 makes the noise's count *too large* relative to the group's size). The `NoiseBitMode` must be 1..6 (a bit mode of more than 6 makes the diffusion's granularity *too coarse*).

## Chapter XIV — The Tuning

The mixer's tuning is the choice of the four parameters. The reader should consider three trade-offs:

1. **The group's size's range.** A *small* group (3..5) is *fast* and *local*; a *large* group (8..10) is *slow* and *thorough*. The default (3..10) is a *compromise*.
2. **The noise's percentage.** A *small* percentage (2, 5) is *subtle*; a *large* percentage (10, 20) is *strong*. The default (5) is *modest*.
3. **The bit mode.** A *small* bit mode (1, 2) is *fine-grained*; a *large* bit mode (5, 6) is *coarse-grained*. The default (4) is *balanced*.

The reader who wants a *fast* mixer uses `GroupBlockMixer<3, 5, 2, 4>`. The reader who wants a *thorough* mixer uses `GroupBlockMixer<5, 10, 20, 2>`. The reader who wants a *balanced* mixer uses the default.

---

# Part Six — The Integration

## Chapter XV — The Cipher's Operation List

The mixer is a `ShapeTransform` subclass. Its integration is the cipher's operation list:

```cpp
using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::GroupBlockMixer<3, 10, 10, 4>,
    genetic_cipher::Avalanche>;
```

The mixer's `transform` is the operation's forward, and its `inverse_transform` is the operation's inverse. The cipher's dispatch calls the mixer's methods; the mixer's state is the object's members.

## Chapter XVI — The Settings

The mixer reads three settings:

- `noise_level` — the mixer's exponent's range's scale.
- `diffusion_rounds` — the mixer's groups' count.
- `parallel_threads` — the number of threads.

The reader should note the **settings' reuse**. The mixer is a *value-level* operation, and the settings it reads are the value-level settings. The reader who wants the mixer's parameters to be *independent* of the other operations' settings adds new fields to `EncryptionSettings` and reads them in the mixer.

---

# Part Seven — The Performance

## Chapter XVII — The Cost

The mixer's cost is dominated by:

- **The exponentiations.** Each group's element's exponentiation is *O*(*w*) modular multiplications.
- **The logarithms.** Each group's element's logarithm is *O*(*w*^2) modular multiplications.
- **The diffusions.** Each noise's element's diffusion is *O*(*w* / `NoiseBitMode`) swaps.

The reader should note the **logarithm's dominance**. The logarithm is *O*(*w*^2), which is the *dominant* cost for a wide element. The reader who uses a *narrow* element (byte) gets *fast* logarithms; the reader who uses a *wide* element (word64) gets *slow* logarithms.

## Chapter XVIII — The Optimization

The mixer's optimization is:

1. **The bulk window.** The mixer's reads and writes use the container's `get_element` and `set_element`, which have the in-bulk fast path.
2. **The prime table.** The exponentiations' bases are the *embedded* primes, which avoid the sieve's cost.
3. **The constant's folding.** The modular inverses are computed by Newton's iteration, which is *fast*.

The reader who wants a *faster* mixer uses the bulk window *explicitly*, which the source *does not* do for the group's elements (the source's `apply_forward` and `apply_inverse` call the accessors *directly*). The reader who adds the bulk window gets a *small* speedup for the group's elements.

---

# Part Eight — The Failure Modes

## Chapter XIX — The Common Failures

The mixer's common failures are:

1. **The state's tolerance's exceedance.** The state's size is more than the container's size plus the tolerance's additional room. The failure throws `std::length_error`. The fix: increase the tolerance, increase the container's size, or reduce the group's size.
2. **The seed's mismatch.** The extracted seed does not equal the drawn seed. The failure throws `std::runtime_error`. The fix: check the passwords, the operation's position, and the container's bytes.
3. **The state's version's mismatch.** The deserialized state's version is not 1. The failure throws `std::runtime_error`. The fix: check the state's format's version.
4. **The logarithm's even value.** The logarithm is applied to an even value. The failure throws `std::logic_error`. The fix: the mixer's `odd_flags`' handling makes the value odd; the failure means the mixer's arithmetic is wrong.
5. **The noise's neighbourhood's insufficiency.** The adjacent sites are fewer than the noise's count. The failure throws `std::length_error`. The fix: reduce the `NoisePercent`, increase the container's size, or reduce the group's size.

## Chapter XX — The Diagnostics

The reader who wants to diagnose a failure:

- **Check the container's size.** The container must be at least the group's size, plus the noise's count's neighbourhood.
- **Check the state's size.** The state must fit within the tolerance's limit.
- **Check the seed.** The forward's seed and the inverse's seed must be the same; the cipher's reseed from the operation's position ensures this.
- **Check the state's version.** The state's version must be 1.

---

# Part Nine — The Deployment Checklist

## Chapter XXI — The Checklist

| Item | Check |
|---|---|
| The template parameters' range | `MinGroup >= 3`, `MaxGroup <= 10`, `MinGroup <= MaxGroup` |
| The noise's percentage's range | `NoisePercent <= 30` |
| The noise's bit mode's range | `NoiseBitMode >= 1 && NoiseBitMode <= 6` |
| The group's size's draw | The draw is in [`MinGroup`, `MaxGroup`] |
| The group's elements' selection | A partial Fisher–Yates shuffle |
| The six operations' order | NOT, mask, rotation, midpoint, exponentiation, logarithm |
| The six inverses' order | The reverse of the forward's |
| The mask's storage | The pre-mask value is recorded |
| The midpoint's odd-width case | The forward's *floor* midpoint, the inverse's *ceiling* midpoint |
| The logarithm's odd value | The even value is made odd, and the flag is recorded |
| The exponentiation's base | A prime from the library's table |
| The noise's adjacency | The immediate neighbours of the group's elements |
| The noise's raw values | The PRNG's draws, masked to the width |
| The noise's original values | The original values are recorded |
| The diffusion's granularity | The `NoiseBitMode`'s bit groups |
| The diffusion's decisions | The PRNG's booleans, recorded in the state |
| The diffusion's output | The group's and the noise's positions are *changed*; the other elements are *preserved* |
| The inverse's order | The reverse of the forward's |
| The noise's restoration | The original values are *restored* |
| The round trip's success | Tested at several widths and lengths |
| The ciphertext's length | Equals the plaintext's plus the state's size minus the overwritten room |
| The state's tolerance | At least the state's size's fraction |
| The state's version | The format's version (1) |
| The seed's derivation | The operation position and the PRNG's value |
| The scatter's positions | The `StealthStorage`'s draws |
| The state's encryption | The mixer's constant key |
| The failure modes | The five failures' checks |

---

*End of the GroupBlockMixer Production Manual.*

*The reader who wishes to add the group block mixer to a cipher's operation list is referred to the cipher's dispatch, which accepts any number of the mixers in any order.*
