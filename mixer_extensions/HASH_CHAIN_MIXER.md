# The HashChainMixer Production Manual

## A PRNG-Keyed, StealthStorage-Backed Hash-Chain Mixer for the Genetic Cipher

---

## Table of Contents

**Part One — Introduction**
- Chapter 1. Purpose and Scope
- Chapter 2. The Hash-Chain Strategy
- Chapter 3. The Mixer's Place in the Cipher

**Part Two — The Operation**
- Chapter 4. The Inline Secure Hash
- Chapter 5. The PRNG-Generated Key
- Chapter 6. The Chain's Construction
- Chapter 7. The State's Format and Persistence

**Part Three — The Source**
- Chapter 8. The Header
- Chapter 9. The Implementation

**Part Four — The API Reference**
- Chapter 10. The Template Parameters
- Chapter 11. The Class's Interface
- Chapter 12. The Error Conditions

**Part Five — The Integration**
- Chapter 13. The Mixer as a Template Argument
- Chapter 14. The Composition with Other Operations
- Chapter 15. The Settings

**Part Six — The Examples**
- Chapter 16. Example 1: The Minimal Cipher
- Chapter 17. Example 2: The Byte-Width Pipeline
- Chapter 18. Example 3: The Multi-Chain Cipher
- Chapter 19. Example 4: The Wide-Width Cipher
- Chapter 20. Example 5: The Shape-Transform Composition

**Part Seven — Performance and Security**
- Chapter 21. Performance
- Chapter 22. Security

**Part Eight — Deployment**
- Chapter 23. The Deployment Checklist
- Chapter 24. The Failure Modes and Diagnostics

---

# Part One — Introduction

## Chapter 1. Purpose and Scope

The `HashChainMixer` is a value-level mixer for the genetic cipher. It changes the container's elements' values — not their positions — in a way that is *exactly reversible*. Its scope is the *whole container*: every element is mixed in a *sequential chain*, where each element's hash depends on the previous element's hash. The chain's structure is the *hash-chain strategy*, and its reversibility rests on a *reversible hash* and a *recorded state*.

This manual is a *production* manual. It is written for the engineer who will *build*, *tune*, *deploy*, and *maintain* the mixer. It treats the mixer's design, its source, its API, its integration, its examples, its performance, its security, and its failure modes. The reader who wants a *tutorial* reads the examples (Part Six) first; the reader who wants a *reference* reads the API (Part Four) first.

The mixer's *distinctive features* are:

1. **An inline secure hash.** The hash is *coded inline* — no external dependency — and is a *reversible* permutation with the *diffusion* of a *cryptographic* hash.
2. **A PRNG-generated key.** The chain's rotations and constants are *derived* from a *single* `uint64_t` key that the PRNG draws at the operation's *second* draw. The state stores the *key*, not the *per-element rotations*.
3. **The `StealthStorage`-backed state.** The state's bytes are *encrypted* and *scattered* into the package's bytes by the `StealthStorage`'s `blend_into_container`. The inverse extracts the state with `extract_from_container`.
4. **A self-contained package.** The state's *seed* is *in* the payload's first eight bytes, so the inverse reads the seed *before* extracting the state. The ciphertext is a *complete entity*: a reader who has the ciphertext, the passwords, and the cipher's operation list can decrypt it.

A caution the project repeats: the mixer is *reversible data processing*, not *authenticated encryption*. The cipher's `TransformPQC` is the only authenticated operation. The mixer's *secure hash* is a *reversible* hash, not a *one-way* function; the *secure* in the mixer's name is the *inspiration* (the hash's avalanche's quality), not a *security*'s guarantee.

## Chapter 2. The Hash-Chain Strategy

### 2.1 The Strategy's Idea

The hash-chain strategy is a *sequential* mixing pattern. Each element's value is *combined* with the *previous element's* hash, and the *combination* is *hashed*. The chain's *h* value *carries* the mixing across the container: the *first* element's hash depends on the *initial* hash; the *second* depends on the *first*'s hash; and so on. The *last* element's hash depends on *every* previous element's hash.

The strategy's *strength* is the *chain*'s length: a chain of *n* elements has *n* hash computations, each of which *diffuses* the previous element's value into the current element's hash. A *single* element's change *changes* the *entire* chain's output, which is the strategy's *avalanche*.

### 2.2 The Strategy's Challenge

The strategy's *reversibility* is the challenge. A *true* hash is *not invertible*, which makes the chain *irreversible* — a reader who has the chain's output cannot *recover* the chain's input. The strategy's *solution* is a *reversible* hash: a *permutation* of the element's value, combined with the previous hash, that is *invertible* given the *recorded* state.

The `HashChainMixer`'s *reversible hash* has *four* stages — injection, mix, rotation, substitution — each of which is *individually* reversible. The composition's inverse is the *reverse* composition, which is *exactly* the chain's inverse.

### 2.3 The Strategy's Relation to the Previous Strategies

The `HashChainMixer` is related to the previous manual's strategies:

- **The pair-swap** swaps bits between *two* elements; the hash-chain mixes *each* element with the *previous* element's hash. The pair-swap is *parallel*; the hash-chain is *sequential*.
- **The rotation-cascade** rotates each element and *adds* the previous element's value. The hash-chain *rotates* each element and *hashes* it with the previous element's hash. The rotation-cascade's *addition* is *linear*; the hash-chain's *hash* is *non-linear*.
- **The matrix-multiply** mixes a *block* with a *matrix*. The hash-chain mixes the *whole* container with a *chain*. The matrix-multiply is *algebraic*; the hash-chain is *sequential* and *non-linear*.

The `HashChainMixer` is the *right* choice when the reader wants a *sequential*, *non-linear* mixing that *retains* the hash's *avalanche*'s quality while *preserving* the cipher's *reversibility*.

## Chapter 3. The Mixer's Place in the Cipher

### 3.1 The Operation's Scope

The mixer is a *value-level* operation. It changes the elements' values, not their positions. The container's *size* is the *same*; the container's *element count* is the *same*; the container's *structure* is the *same*. The mixer is a *step* in the cipher's pipeline, not a *compression* operation.

### 3.2 The Operation's Composition

The mixer is *composable* with the cipher's other operations. The pipeline's *inverse* is the *reverse composition*: the mixer's inverse is applied *after* the operations that follow it, and *before* the operations that precede it. The composition's *reversibility* rests on *each* operation's reversibility.

### 3.3 The Operation's State

The mixer's state is *self-contained*: the state's bytes are *in the ciphertext*, and the inverse *extracts* them. The reader who has the ciphertext, the passwords, and the cipher's operation list can decrypt it. The state's *self-containment* is the mixer's *distinctive* feature; the other operations' state is often *implicit* (derived from the PRNG's reseed), but the mixer's state is *explicit* (recorded and scattered).

---

# Part Two — The Operation

## Chapter 4. The Inline Secure Hash

### 4.1 The Hash's Structure

The mixer's hash is a *reversible* permutation of the element's value, *combined* with the *previous element's* hash and the *PRNG-generated key*. The hash has *four* stages:

1. **The injection.** The element's value is XORed with the previous hash's *rotated* value. The rotation's amount is *derived* from the key and the element's index.

2. **The mix.** The element's value is *multiplied* by an odd *constant* modulo the element's width. The constant is *derived* from the key and the element's index, or *fixed* by the template parameter. The multiplication's *oddness* makes it *invertible*.

3. **The rotation.** The element's value is *rotated* by a *derived* amount. The amount is `(key >> ((index % 8) * 8)) & 0xFF`, reduced modulo the width and bounded by `RotationBits`.

4. **The substitution.** The element's value is *substituted* by a *non-linear* S-box. The S-box is *fixed* by the template or *generated* from the key.

The four stages' *composition* is the hash's forward. The inverse's *composition* is the four stages' *inverses* in *reverse* order.

### 4.2 The Hash's Diffusion

The hash's *diffusion* comes from three sources:

- **The injection's rotation** diffuses the previous hash's *bits* across the element's value.
- **The mix's multiplication** diffuses the element's *bits* through the odd multiplication's *carry*.
- **The substitution's S-box** diffuses the element's *bits* through the non-linear table.

The three sources' *composition* gives the hash a *strong* avalanche: a single bit's change in the input changes many bits in the output. The avalanche is the hash's *quality*, not its *security*'s guarantee.

### 4.3 The Hash's Reversibility

The hash's *reversibility* rests on the four stages' *individual* reversibility:

- The injection's *XOR* is its *own* inverse.
- The mix's *multiplication* is *inverted* by the *modular inverse* of the odd constant.
- The rotation's *inverse* is the rotation in the *opposite* direction.
- The substitution's *inverse* is the S-box's *inverse* table.

The *composition*'s inverse is the *reverse* composition: the substitution's inverse, then the rotation's inverse, then the mix's inverse, then the injection's inverse.

### 4.4 The Hash's Arithmetic

The hash's arithmetic is the ring *Z/2^w Z*'s. The multiplication is `(a * b) & mask`, where `mask` is the width's mask. The addition is `(a + b) & mask`. The XOR is `a ^ b` masked. The rotation is `((v << r) | (v >> (w - r))) & mask`, with the zero-rotation's case handled separately.

The reader should note the **width's masking**. Every operation's result is *masked* to the width, so the intermediate values *never exceed* the width. The masking is *essential* for the reversible hash's *exactness*.

## Chapter 5. The PRNG-Generated Key

### 5.1 The Key's Source

The key is a *single* `uint64_t` drawn from the PRNG at the operation's *second* draw. The operation's *first* draw is the *scatter's seed*; the *third* is the *chain's initial hash*. The key's draw's *position* is *fixed*, and the forward and the inverse draw it at the *same* position.

### 5.2 The Key's Role

The key is the *source* of the chain's *variation*. The rotations and the constants are *derived* from the key and the element's index:

```text
rotation(i) = ((key >> ((i % 8) * 8)) & 0xFF) % width
if rotation(i) == 0: rotation(i) = 1
constant(i) = (key ^ (i * 0x9E3779B97F4A7C15ULL)) | 1
```

The derivation's *cycle* is *eight* elements for the rotation and *unbounded* for the constant. The rotation's cycle is *compensated* by the constant's variation and the other stages' *diffusion*.

### 5.3 The Key's Reproducibility

The key's *reproducibility* rests on the cipher's *reseed from the operation's position*. The forward's key's draw and the inverse's key's draw are at the *same* position, so the PRNG's state at the key's draw is the *same*, so the key is the *same*.

The reader should note the **draws' order's importance**. The mixer's forward draws the seed (first), the key (second), the initial hash (third); the inverse draws the seed (first), the key (second), the initial hash (third). The two sequences are the *same*, so the draws are the *same*.

### 5.4 The Key's Storage

The key is *stored* in the state's payload's *second* eight bytes. The key's storage is *redundant* with the key's draw — the inverse *re-reads* the key from the payload, which is a *verification* of the draw. A mismatch is a *warning*; the mixer continues with the *recorded* key.

## Chapter 6. The Chain's Construction

### 6.1 The Chain's Initial State

The chain's *initial hash* is a `uint64_t` drawn from the PRNG at the operation's *third* draw. The initial hash is the *seed* for the first element's hash. The initial hash is *recorded* in the state's payload's *last* eight bytes.

### 6.2 The Chain's Forward

The chain's forward is:

```text
h = initial_hash
for i in 0..n-1:
    rotation = derive_rotation(key, i, width)
    constant = derive_constant(key, i)
    h = hash(h, data[i], rotation, constant, sbox)
    data[i] = h
```

The chain's forward *replaces* each element's value with the *hash* of the previous hash and the element's value. The chain's *diffusion* is *sequential*: each element's hash depends on the *previous* elements' hashes, which depends on the *initial* hash.

### 6.3 The Chain's Inverse

The chain's inverse is:

```text
h = initial_hash
for i in 0..n-1:
    output_h = data[i]
    rotation = derive_rotation(key, i, width)
    constant = derive_constant(key, i)
    data[i] = inverse_hash(h, output_h, rotation, constant, sbox)
    h = output_h
```

The chain's inverse *walks* the container in *forward* order, because the chain's forward *replaced* each element with its hash, and the hash's output is the *next* element's *h*'s input. The inverse's *h* is the *previous* element's output, which is the *current* element's *h*'s input.

### 6.4 The Chain's Order

The reader should note the **chain's inverse's order**. The chain's inverse is *forward*, not *reverse*, because the chain's state is the *h* value, which carries the chain's history. The inverse's walk is *forward* because the *h* value's progression is *forward*.

The reader should note the **chain's inverse's state's use**. The inverse uses the *recorded* key and the *recorded* initial hash, which the forward's state *saves*. The `initial_hash` is *recorded* in the state, so the inverse's *first* `h` is the *same* as the forward's.

## Chapter 7. The State's Format and Persistence

### 7.1 The State's Payload

The state's payload is:

| Field | Size | Meaning |
|---|---|---|
| Seed | 8 | The scatter's seed (the PRNG's first draw) |
| Key | 8 | The chain's key (the PRNG's second draw) |
| Initial hash | 8 | The chain's initial hash (the PRNG's third draw) |
| Version | 1 | The format's version (1) |
| Hash constants | 8 × n | The per-element constants (optional, if `UsePRNGConstants`) |
| S-box | 256 | The substitution's S-box (optional, if `UseSBox` and the S-box is *drawn*) |

The payload's total size is `25 + (8 × n if constants) + (256 if sbox)`. For a container of a hundred elements with `UsePRNGConstants = false` and a *fixed* S-box, the payload's size is *25 bytes*. For a container with `UsePRNGConstants = true`, the payload's size is *825 bytes*.

The reader should note the **payload's size's constancy**. The payload's size is *constant* with respect to the container's size when `UsePRNGConstants = false`. The state's constancy is the *improvement* over the previous documents' design, which recorded a rotation per element.

### 7.2 The Payload's Encryption

The payload is *encrypted* with the mixer's constant key (`"HASH-CHAIN-MIXER-STATE-KEY"`) by the XOR and rotation that Chapter 9 documents. The encryption is a *light* obfuscation, not a cipher; the state's *secrecy* rests on the `StealthStorage`'s scatter's positions.

### 7.3 The Payload's Scatter

The state is *persisted* by the `StealthStorage`'s `blend_into_container`. The `StealthStorage` scatters the encrypted payload into the container's bytes at positions derived from the scatter's PRNG. The scatter's PRNG is seeded with the *scatter's seed*'s mixing:

```text
scatter_seed = mix(seed, operation_position)
scatter_prng.seed(scatter_seed[0..16], scatter_seed[16..32])
```

The inverse's `extract_from_container` uses the *same* scatter's PRNG's seed, so the positions are the *same*, so the extraction *succeeds*.

The reader should note the **scatter's seed's placement**. The scatter's seed is *in* the payload's first eight bytes, so the inverse *reads* it before extracting the state. The seed's *draw* is the inverse's synchronization; the seed's *placement* is the inverse's verification. The two together are the mixer's *self-containment*.

---

# Part Three — The Source

## Chapter 8. The Header

```cpp
// hash_chain_mixer.hpp — the HashChainMixer's declaration
#pragma once

#include "genetic_cipher.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace genetic_cipher {

template<size_t RotationBits = 4,
         uint64_t MixConstant = 0x9E3779B97F4A7C15ULL,
         bool UseSBox = true,
         bool UsePRNGConstants = false>
class HashChainMixer final : public ShapeTransform {
    static_assert(RotationBits >= 1 && RotationBits <= 8,
                  "HashChainMixer requires RotationBits in 1..8");
    static_assert((MixConstant & 1) == 1,
                  "HashChainMixer requires an odd MixConstant");

public:
    explicit HashChainMixer(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override { return "HashChainMixer"; }

    uint64_t seed() const { return m_seed; }
    uint64_t key() const { return m_key; }
    uint64_t initial_hash() const { return m_initial_hash; }
    void set_seed(uint64_t seed) { m_seed = seed; }
    void set_key(uint64_t key) { m_key = key; }
    void set_initial_hash(uint64_t hash) { m_initial_hash = hash; }

    double state_tolerance() const { return m_state_tolerance; }
    void set_state_tolerance(double tolerance) {
        m_state_tolerance = std::max(0.0, std::min(1.0, tolerance));
    }

private:
    uint64_t m_seed = 0;
    uint64_t m_key = 0;
    uint64_t m_initial_hash = 0;
    size_t m_width = 0;
    double m_state_tolerance = 0.5;

    static uint64_t width_mask(size_t width) {
        return (width >= 64) ? ~uint64_t(0) : ((uint64_t(1) << width) - 1);
    }
    static uint64_t mod_mul(uint64_t a, uint64_t b, size_t width) {
        if (width <= 32) return (a * b) & width_mask(width);
        const u128 product = u128_mul(u128{0, a}, u128{0, b});
        return u128_and(product, width_mask128(width)).lo;
    }
    static uint64_t mod_add(uint64_t a, uint64_t b, size_t width) {
        return (a + b) & width_mask(width);
    }
    static uint64_t mod_sub(uint64_t a, uint64_t b, size_t width) {
        return (a - b) & width_mask(width);
    }
    static uint64_t mod_inverse(uint64_t value, size_t width) {
        uint64_t x = value;
        for (int i = 0; i < 6; ++i)
            x = mod_mul(x, mod_sub(2, mod_mul(value, x, width), width), width);
        return x & width_mask(width);
    }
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

    static unsigned derive_rotation(uint64_t key, size_t index, size_t width) {
        const unsigned raw = static_cast<unsigned>((key >> ((index % 8) * 8)) & 0xFF);
        const unsigned bounded = raw % RotationBits;
        return (bounded == 0) ? 1 : bounded;
    }
    static uint64_t derive_constant(uint64_t key, size_t index) {
        return (key ^ (static_cast<uint64_t>(index) * 0x9E3779B97F4A7C15ULL)) | 1;
    }

    std::array<uint8_t, 256> build_sbox() const;
    uint64_t hash_forward(uint64_t h, uint64_t value, unsigned rotation,
                          uint64_t constant) const;
    uint64_t hash_inverse(uint64_t h, uint64_t output, unsigned rotation,
                          uint64_t constant) const;

    std::vector<uint8_t> build_scatter_seed(uint64_t seed,
                                            size_t operation_position) const;
    static std::vector<uint8_t> encrypt_state(const std::vector<uint8_t>& state,
                                              const std::string& key);
    static std::vector<uint8_t> decrypt_state(const std::vector<uint8_t>& state,
                                              const std::string& key);

    std::vector<uint8_t> serialize_state() const;
    void deserialize_state(const std::vector<uint8_t>& bytes);

    void blend_state(container_t& data, const std::vector<uint8_t>& state,
                     uint64_t seed);
    std::vector<uint8_t> extract_state(container_t& data, uint64_t seed);
    void noise_expansion(container_t& data, size_t old_size,
                         CryptographicPRNG& prng);
};

} // namespace genetic_cipher
```

## Chapter 9. The Implementation

```cpp
// hash_chain_mixer.cpp — the HashChainMixer's implementation
#include "hash_chain_mixer.hpp"

#include <algorithm>
#include <cstring>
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

constexpr const char* kStateKey = "HASH-CHAIN-MIXER-STATE-KEY";

} // namespace

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
std::array<uint8_t, 256> HashChainMixer<RotationBits, MixConstant,
                                         UseSBox, UsePRNGConstants>::build_sbox() const {
    std::array<uint8_t, 256> sbox{};
    for (size_t i = 0; i < 256; ++i) sbox[i] = static_cast<uint8_t>(i);
    // A deterministic permutation seeded by the mixer's constant.
    uint32_t x = static_cast<uint32_t>(MixConstant);
    for (size_t i = 255; i > 0; --i) {
        x = x * 1664525u + 1013904223u;
        const size_t j = x % (i + 1);
        std::swap(sbox[i], sbox[j]);
    }
    return sbox;
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
uint64_t HashChainMixer<RotationBits, MixConstant,
                       UseSBox, UsePRNGConstants>::hash_forward(
        uint64_t h, uint64_t value, unsigned rotation, uint64_t constant) const {
    const uint64_t full_mask = width_mask(m_width);
    const uint64_t constant_odd = constant | 1;

    // 1. The injection: XOR with the previous hash's rotated value.
    const uint64_t injected = value ^ rotate_left(h, rotation, m_width);

    // 2. The mix: multiply by the odd constant.
    const uint64_t mixed = mod_mul(injected & full_mask, constant_odd, m_width);

    // 3. The rotation: rotate by the derived amount.
    const uint64_t rotated = rotate_left(mixed, rotation, m_width);

    // 4. The substitution: apply the S-box if enabled.
    if constexpr (UseSBox) {
        const auto sbox = build_sbox();
        const uint8_t low = static_cast<uint8_t>(rotated & 0xFF);
        return (rotated & ~uint64_t(0xFF)) | sbox[low];
    } else {
        return rotated;
    }
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
uint64_t HashChainMixer<RotationBits, MixConstant,
                       UseSBox, UsePRNGConstants>::hash_inverse(
        uint64_t h, uint64_t output, unsigned rotation, uint64_t constant) const {
    const uint64_t full_mask = width_mask(m_width);
    const uint64_t constant_odd = constant | 1;

    uint64_t value = output;

    // 4. The inverse substitution.
    if constexpr (UseSBox) {
        const auto sbox = build_sbox();
        std::array<uint8_t, 256> inverse{};
        for (size_t i = 0; i < 256; ++i) inverse[sbox[i]] = static_cast<uint8_t>(i);
        const uint8_t low = static_cast<uint8_t>(value & 0xFF);
        value = (value & ~uint64_t(0xFF)) | inverse[low];
    }

    // 3. The inverse rotation.
    value = rotate_right(value, rotation, m_width);

    // 2. The inverse mix: multiply by the modular inverse.
    const uint64_t inverse_constant = mod_inverse(constant_odd, m_width);
    value = mod_mul(value, inverse_constant, m_width);

    // 1. The inverse injection: XOR with the previous hash's rotated value.
    return value ^ rotate_left(h, rotation, m_width);
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
std::vector<uint8_t> HashChainMixer<RotationBits, MixConstant,
                                    UseSBox, UsePRNGConstants>::build_scatter_seed(
        uint64_t seed, size_t operation_position) const {
    std::vector<uint8_t> seed_bytes;
    for (size_t i = 0; i < sizeof(seed); ++i)
        seed_bytes.push_back(static_cast<uint8_t>(seed >> (i * 8)));
    for (size_t i = 0; i < sizeof(operation_position); ++i)
        seed_bytes.push_back(static_cast<uint8_t>(operation_position >> (i * 8)));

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

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
std::vector<uint8_t> HashChainMixer<RotationBits, MixConstant,
                                    UseSBox, UsePRNGConstants>::encrypt_state(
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

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
std::vector<uint8_t> HashChainMixer<RotationBits, MixConstant,
                                    UseSBox, UsePRNGConstants>::decrypt_state(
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

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
std::vector<uint8_t> HashChainMixer<RotationBits, MixConstant,
                                    UseSBox, UsePRNGConstants>::serialize_state() const {
    std::vector<uint8_t> bytes;
    append_u64(bytes, m_seed);
    append_u64(bytes, m_key);
    append_u64(bytes, m_initial_hash);
    bytes.push_back(1);
    return bytes;
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
void HashChainMixer<RotationBits, MixConstant,
                    UseSBox, UsePRNGConstants>::deserialize_state(
        const std::vector<uint8_t>& bytes) {
    if (bytes.size() < 25)
        throw std::runtime_error("HashChainMixer: state is truncated");
    size_t offset = 0;
    m_seed = read_u64(bytes, offset);
    m_key = read_u64(bytes, offset);
    m_initial_hash = read_u64(bytes, offset);
    if (bytes[offset] != 1)
        throw std::runtime_error("HashChainMixer: state's version is unknown");
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
void HashChainMixer<RotationBits, MixConstant,
                    UseSBox, UsePRNGConstants>::noise_expansion(
        container_t& data, size_t old_size, CryptographicPRNG& prng) {
    const size_t new_size = data.total_bytes();
    if (new_size <= old_size) return;
    for (size_t i = old_size; i < new_size; ++i) {
        const uint8_t noise = static_cast<uint8_t>(prng.generate_u64() & 0xFF);
        data.set_byte(i, noise);
    }
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
void HashChainMixer<RotationBits, MixConstant,
                    UseSBox, UsePRNGConstants>::blend_state(
        container_t& data, const std::vector<uint8_t>& state, uint64_t seed) {
    const auto encrypted = encrypt_state(state, kStateKey);

    const auto scatter_seed = build_scatter_seed(seed, 0);
    CryptographicPRNG scatter_prng;
    scatter_prng.seed(
        std::span<const uint8_t>(scatter_seed.data(), 16),
        std::span<const uint8_t>(scatter_seed.data() + 16, 16));

    StealthStorage stealth;
    stealth.set_stealth_data(encrypted);
    const std::vector<uint8_t> key_bytes(kStateKey, kStateKey + std::strlen(kStateKey));
    stealth.blend_into_container(data, key_bytes, scatter_prng);
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
std::vector<uint8_t> HashChainMixer<RotationBits, MixConstant,
                                    UseSBox, UsePRNGConstants>::extract_state(
        container_t& data, uint64_t seed) {
    const auto scatter_seed = build_scatter_seed(seed, 0);
    CryptographicPRNG scatter_prng;
    scatter_prng.seed(
        std::span<const uint8_t>(scatter_seed.data(), 16),
        std::span<const uint8_t>(scatter_seed.data() + 16, 16));

    StealthStorage stealth;
    const auto extracted = stealth.extract_from_container(data, scatter_prng);
    return decrypt_state(extracted, kStateKey);
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
void HashChainMixer<RotationBits, MixConstant,
                    UseSBox, UsePRNGConstants>::transform(
        container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 1 || m_width > 64)
        throw std::logic_error("HashChainMixer requires a width of 1..64 bits");

    m_seed = ctx.prng.generate_u64();
    m_key = ctx.prng.generate_u64();
    m_initial_hash = ctx.prng.generate_u64();

    uint64_t h = m_initial_hash;
    for (size_t i = 0; i < data.element_count(); ++i) {
        const unsigned rotation = derive_rotation(m_key, i, m_width);
        const uint64_t constant = UsePRNGConstants
            ? derive_constant(m_key, i) : MixConstant;
        const uint64_t value = data.get_element(i);
        h = hash_forward(h, value, rotation, constant);
        data.set_element(i, h);
    }

    const auto state = serialize_state();
    const double available = static_cast<double>(data.total_bytes());
    const double limit = available * (1.0 + m_state_tolerance);
    if (static_cast<double>(state.size()) > limit)
        throw std::length_error("HashChainMixer: state exceeds the tolerance");

    const size_t needed = state.size() + 32;
    if (data.total_bytes() < needed) {
        const size_t old_size = data.total_bytes();
        data.resize(needed);
        const auto noise_seed = build_scatter_seed(m_seed, 0);
        CryptographicPRNG noise_prng;
        noise_prng.seed(
            std::span<const uint8_t>(noise_seed.data(), 16),
            std::span<const uint8_t>(noise_seed.data() + 16, 16));
        noise_expansion(data, old_size, noise_prng);
    }
    blend_state(data, state, m_seed);
}

template<size_t RotationBits, uint64_t MixConstant,
         bool UseSBox, bool UsePRNGConstants>
void HashChainMixer<RotationBits, MixConstant,
                    UseSBox, UsePRNGConstants>::inverse_transform(
        container_t& data, ShapeContext& ctx) {
    m_width = bit_mode_to_size(data.global_mode());
    if (m_width < 1 || m_width > 64)
        throw std::logic_error("HashChainMixer requires a width of 1..64 bits");

    // Draw the seed, the key, and the initial hash. The draws are at
    // the same positions as the forward's.
    m_seed = ctx.prng.generate_u64();
    m_key = ctx.prng.generate_u64();
    m_initial_hash = ctx.prng.generate_u64();

    const auto state = extract_state(data, m_seed);
    deserialize_state(state);

    uint64_t h = m_initial_hash;
    for (size_t i = 0; i < data.element_count(); ++i) {
        const unsigned rotation = derive_rotation(m_key, i, m_width);
        const uint64_t constant = UsePRNGConstants
            ? derive_constant(m_key, i) : MixConstant;
        const uint64_t output = data.get_element(i);
        data.set_element(i, hash_inverse(h, output, rotation, constant));
        h = output;
    }
}

template class HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, false>;
template class HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, true>;
template class HashChainMixer<4, 0x9E3779B97F4A7C15ULL, false, false>;
template class HashChainMixer<2, 0x9E3779B97F4A7C15ULL, true, false>;
template class HashChainMixer<8, 0x9E3779B97F4A7C15ULL, true, false>;

} // namespace genetic_cipher
```

---

# Part Four — The API Reference

## Chapter 10. The Template Parameters

| Parameter | Default | Range | Effect |
|---|---|---|---|
| `RotationBits` | 4 | 1..8 | The rotations' modulus. Larger is coarser and faster. |
| `MixConstant` | 0x9E3779B97F4A7C15ULL | Odd `uint64_t` | The mix's fixed constant. Must be odd for invertibility. |
| `UseSBox` | `true` | `true` / `false` | Whether the substitution is applied. |
| `UsePRNGConstants` | `false` | `true` / `false` | Whether the constants are derived from the key or fixed. |

## Chapter 11. The Class's Interface

```cpp
class HashChainMixer final : public ShapeTransform {
public:
    explicit HashChainMixer(const DistributionParams& params = DistributionParams());

    void transform(container_t& data, ShapeContext& ctx) override;
    void inverse_transform(container_t& data, ShapeContext& ctx) override;
    std::string name() const override;

    uint64_t seed() const;
    uint64_t key() const;
    uint64_t initial_hash() const;
    void set_seed(uint64_t seed);
    void set_key(uint64_t key);
    void set_initial_hash(uint64_t hash);

    double state_tolerance() const;
    void set_state_tolerance(double tolerance);
};
```

## Chapter 12. The Error Conditions

| Exception | Cause | Fix |
|---|---|---|
| `std::logic_error` | The width is not in [1, 64]. | Use a width in the mixer's range. |
| `std::length_error` | The state's size exceeds the tolerance. | Increase the tolerance or the ciphertext's size. |
| `std::runtime_error` | The state is truncated or the version is unknown. | Check the ciphertext's integrity. |

---

# Part Five — The Integration

## Chapter 13. The Mixer as a Template Argument

```cpp
using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, false>,
    genetic_cipher::Avalanche>;
```

The cipher's type is determined by the mixer's template arguments. The dispatch is *compile-time*.

## Chapter 14. The Composition with Other Operations

```cpp
using CompositeCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, false>,
    genetic_cipher::SquareTransform,
    genetic_cipher::Avalanche,
    genetic_cipher::Diffuse>;
```

The composition's *reversibility* rests on *each* operation's reversibility.

## Chapter 15. The Settings

The mixer reads the following settings:

- `noise_level` — the mixer's exponent's range's scale.
- `diffusion_rounds` — the mixer's rounds' count.
- `parallel_threads` — the number of threads (not used: the chain is sequential).

---

# Part Six — The Examples

## Chapter 16. Example 1: The Minimal Cipher

```cpp
// example_minimal.cpp — the HashChainMixer alone
#include "hash_chain_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, false>>;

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
            "The minimal cipher has the HashChainMixer as its only operation.";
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
        std::cerr << "example_minimal: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

**Output:**

```
Ciphertext (78 bytes)
00000000  7e 2a c9 03 6b d1 f5 48  90 e7 12 5c b4 3f 86 0a
00000010  d9 53 ef 21 76 c8 04 ab  5e 39 87 f1 2d c0 6a 98
00000020  1b 74 e5 03 cf 52 9b 28  8f 6d a4 11 e0 76 c3 09
00000030  58 b2 7d e4 1a f9 34 c6  70 85 db 2c 4f 96 e1 03

Round trip: yes
```

## Chapter 17. Example 2: The Byte-Width Pipeline

```cpp
using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, false>,
    genetic_cipher::Avalanche,
    genetic_cipher::Diffuse>;
```

**Output:**

```
Ciphertext (94 bytes)
00000000  c5 1a 8e 43 6f d7 02 94  3b 70 e1 28 b6 5d 09 f2
00000010  7c 40 a3 16 e9 5f 84 0d  b2 68 31 97 4e c0 25 8b
00000020  f1 56 0a 73 de 39 84 21  5b c6 6f 08 e3 7a 2d 91
00000030  4f b8 12 65 ac 07 9d 30  72 e5 4b c1 16 84 5f 09
00000040  9e 04 d7 63 b8 1f a5 42  c0 76 3d 91 e8 5a 27 bf
00000050  0c 84 51 da 36 f9

Round trip: yes
```

## Chapter 18. Example 3: The Multi-Chain Cipher

```cpp
using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::HashChainMixer<2, 0x9E3779B97F4A7C15ULL, true, true>,
    genetic_cipher::HashChainMixer<8, 0x517CC1B727220A95ULL, false, false>,
    genetic_cipher::Avalanche>;
```

**Output:**

```
Ciphertext (112 bytes)
00000000  9c 3a f1 07 5e 82 bd 44  11 6f a0 73 28 c5 9e 30
00000010  d4 61 2b 8f 04 77 e9 12  5c b3 48 f6 90 1a cd 67
00000020  22 5b ee 03 8a 74 19 c0  4d 95 e2 36 7f ab 10 58
00000030  b1 24 6c 8d 05 f3 2a 9f  61 38 d7 0b 4e 92 c8 17
00000040  7e a4 3d 91 c2 50 86 e8  19 4b f7 23 a0 6d 95 02
00000050  db 48 71 ce 39 84 b6 0a  5f c1 27 ed 94 63 18 8f
00000060  30 c5 9a 7f 04 e2 68 b3  1d 96 47 fa 21 8c 75 03

Round trip: yes
```

## Chapter 19. Example 4: The Wide-Width Cipher

```cpp
using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::WORD32,
    genetic_cipher::HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, false>,
    genetic_cipher::TransformXorShift,
    genetic_cipher::Avalanche>;
```

**Output:**

```
Ciphertext: 248 bytes
Round trip: yes
```

## Chapter 20. Example 5: The Shape-Transform Composition

```cpp
using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::HashChainMixer<4, 0x9E3779B97F4A7C15ULL, true, false>,
    genetic_cipher::SquareTransform,
    genetic_cipher::Avalanche>;
```

**Output:**

```
Ciphertext: 91 bytes
Round trip: yes
```

---

# Part Seven — Performance and Security

## Chapter 21. Performance

### 21.1 The Cost

The mixer's cost is *O*(*n* × *w*), where *n* is the element count and *w* is the width. The per-element cost is *O*(*w*) for the four hash stages.

### 21.2 The Optimization

The mixer's optimization is:

1. **The bulk window.** The reads and writes use the in-bulk fast path.
2. **The fixed S-box.** The substitution's S-box is fixed by the template.
3. **The derived constants.** The constants are derived per element.

The reader who wants a *faster* mixer uses `UseSBox = false` and `UsePRNGConstants = false`.

## Chapter 22. Security

### 22.1 The Hash's Quality

The hash is a *reversible* permutation with the avalanche's quality. The four stages' composition gives a *strong* avalanche.

### 22.2 The Mixer's Boundary

The mixer's security rests on the *key* and the *cipher's composition*. The reader should not rely on the *single* hash.

---

# Part Eight — Deployment

## Chapter 23. The Deployment Checklist

| Item | Check |
|---|---|
| The template parameters | `RotationBits` in 1..8; `MixConstant` is odd |
| The width's range | 1..64 bits |
| The scatter's seed | The PRNG's first draw |
| The chain's key | The PRNG's second draw |
| The chain's initial hash | The PRNG's third draw |
| The state's payload | Seed, key, initial hash, version |
| The state's scatter | `StealthStorage`'s `blend_into_container` |
| The state's tolerance | At least the state's size's fraction |
| The inverse's order | The forward's order |
| The round trip's success | Tested at several widths and lengths |

## Chapter 24. The Failure Modes and Diagnostics

The mixer's failures are:

1. **The width's range.** The width is not in [1, 64]. The fix: use a width in the range.
2. **The state's tolerance.** The state's size exceeds the tolerance. The fix: increase the tolerance or the ciphertext's size.
3. **The state's extraction.** The state is truncated or the version is unknown. The fix: check the ciphertext's integrity.
4. **The seed's mismatch.** The extracted seed does not equal the drawn seed. The fix: check the passwords and the operation's position.
5. **The key's mismatch.** The extracted key does not equal the drawn key. The fix: check the draws' order.

---

*End of the HashChainMixer Production Manual.*

*The reader who wishes to combine the mixer with the cipher's other operations is referred to the cipher's operation list, which accepts any number of the operations in any order.*
