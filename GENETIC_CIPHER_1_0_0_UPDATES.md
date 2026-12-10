# Genetic Cipher 1.0.0 — implementation update

> **Experimental software.** These changes improve reversibility, feature coverage, and integration testing. They do not constitute an independent cryptographic audit or make the general Genetic Cipher mixer pipeline a production-secure cipher. For confidentiality and integrity, use the new ChaCha20-Poly1305 terminal stage or another vetted AEAD design, with correct key management.

## 1. ChaCha20-Poly1305 authenticated-encryption stage

Added `TransformChaCha20Poly1305`, implemented through OpenSSL EVP's standardized ChaCha20-Poly1305 cipher. This is distinct from the existing `TransformChaCha` project-specific reversible mixer.

The new stage:

- Requires a caller-supplied 32-byte key.
- Generates a fresh 96-bit nonce with `RAND_bytes` for each encryption.
- Uses a 16-byte Poly1305 authentication tag.
- Authenticates the envelope header and optional caller-supplied associated data (AAD).
- Rejects a wrong key, modified ciphertext, modified tag, or different AAD.
- Stores the original element count inside the authenticated container frame and trims padding only after all inverse pipeline operations have completed.
- Must appear exactly once and as the final operation.
- Cannot be combined with `TransformPQC` in the same pipeline and currently supports scalar widths up to 64 bits, not `BLOCK`/128-bit mode.
- Cannot be combined with runtime custom shape transforms in the current implementation.

Example:

```cpp
#include "genetic_cipher.hpp"
#include <array>

using namespace genetic_cipher;
using Cipher = GeneticCipher<
    BitMode::BYTE,
    BufferBitwiseTransform,
    DualBlockWeave<MixerXor, MixerRotate, MixerAdd>,
    TransformChaCha20Poly1305
>;

std::array<std::uint8_t, 32> key = /* obtain from a key manager */;
std::array<std::uint8_t, 12> aad = /* canonical metadata bytes */;

Cipher encryptor;
encryptor.set_chacha20_poly1305_key(key);
encryptor.set_chacha20_poly1305_aad(aad);
auto ciphertext = encryptor.encrypt(plaintext_container);

Cipher decryptor;
decryptor.set_chacha20_poly1305_key(key);
decryptor.set_chacha20_poly1305_aad(aad); // must match byte-for-byte
auto plaintext = decryptor.decrypt(ciphertext);
```

The key setter accepts `std::array<std::uint8_t, 32>` or `const_byte_span`. `clear_chacha20_poly1305_key()` explicitly clears the in-object key buffer. `clear_chacha20_poly1305_aad()` clears configured AAD. The class clears the key buffer on destruction and `clear()`.

The key is not derived by this API and is not exchanged. Applications must obtain and protect it using a reviewed key-management system. AAD is not stored in the envelope; the caller must supply the same AAD at decryption. Use it to bind external metadata such as a record identifier, schema version, or original application-level length. The container frame internally authenticates its own mode, original element count, padded element count, and payload length.

The envelope uses the `GCCH` magic and versioned framing. The nonce is included in the envelope and authenticated as part of the header. Nonces must never repeat under the same key. This implementation uses OpenSSL's CSPRNG to generate random 96-bit nonces; applications should rotate keys and enforce a conservative per-key message limit rather than treating random generation as a mathematical guarantee of uniqueness.

## 2. BufferBitwiseTransform expansion

`BufferBitwiseTransform` now chooses among twelve invertible operations per element:

1. Width-masked bitwise NOT.
2. Width-limited left rotation.
3. Width-limited right rotation.
4. XOR with a PRNG-derived mask.
5. Modular addition/subtraction.
6. Multiplication by an odd constant and its modular inverse.
7. Bit reversal.
8. Gray-code encoding/decoding.
9. Left xorshift and its width-aware inverse.
10. Right xorshift and its width-aware inverse.
11. Adjacent-bit pair swapping.
12. Independent rotations of the low and high subfields.

Forward and inverse passes draw the same operation and parameters from the operation PRNG. All rotations are width-limited; no scalar path relies on a 64-bit rotation followed by truncation.

## 3. BufferBitwiseTransform128

Added `BufferBitwiseTransform128` for 128-bit blocks. It operates on each adjacent pair of 64-bit lanes as one 128-bit value, using the library's portable `u128` and `modular128_t` helpers rather than compiler-specific `__int128` arithmetic.

The operation family includes 128-bit NOT, rotations, XOR, modular addition/subtraction, odd multiplication/inversion, bit reversal, Gray-code conversion, and left/right xorshift/inversion. The input must contain complete pairs of 64-bit lanes. When used with `BitMode::BLOCK`, the existing wide-mode pipeline reinterprets each 128-bit element as high-limb-first `WORD64` lanes, applies the 128-bit operation to each pair, and restores the original mode.

## 4. Avalanche and ChaosInject

`Avalanche` now combines four independently seeded evolving 64-bit state words, index-dependent mixing, width-limited rotations, and multiple `mix64` derivations to build a wider per-element XOR mask. It remains a reversible PRNG-derived XOR transform. Greater diffusion is not evidence of cryptographic strength.

`ChaosInject` now applies three PRNG-selected reversible injection instructions per element. Available instruction families include:

- Random XOR injection.
- Modular addition/subtraction.
- Width-limited rotation.
- Odd multiplication/modular inverse.
- Width-aware left xorshift/inverse.
- Partial modular negation of one subfield combined with noise XOR in the other subfield.

The inverse regenerates the same instruction schedule and applies the inverses in reverse order. No information is intentionally discarded.

## 5. InstructionCascade

`InstructionCascade` now generates a three-step instruction program per element. The program includes single operations and compound combinations such as:

- XOR and modular add/subtract.
- Width-limited rotate-left/rotate-right.
- Full-element modular negation.
- Partial negation of the low field with PRNG noise XOR in the high field.
- Left and right xorshift with exact inverses.
- Odd multiplication with modular inverse.
- A three-part instruction combining low-field negation, high-field rotation, and a full-element XOR mask.
- Partial low-field negation plus high-field noise injection followed by a whole-element rotation.
- Low-field bit reversal plus high-field xorshift followed by a full-element XOR mask.
- Whole-element rotation, left xorshift, and XOR mask, inverted in exact reverse order.

The inverse regenerates the program and executes it in reverse order. Width-safe `rotl_within` / `rotr_within` helpers are used for scalar rotations.

## 6. Mixer-policy template parameters

The following internally mixing operations accept compile-time mixer-policy types:

- `DualBlockWeave<Mixers...>`
- `BufferMixer<Mixers...>`
- `StateMachineMix<Mixers...>`
- `LoopFusion<Mixers...>`
- `BlockResonance<Mixers...>`
- `Avalanche<Mixers...>`
- `ChaosInject<Mixers...>`
- `InstructionCascade<Mixers...>`

`Avalanche`, `ChaosInject`, and `InstructionCascade` now use the same configurable mixer chain after their own reversible core operation. Their inverse paths first regenerate the same operation schedule, undo the configured mixer chain, and then reverse the core operation. This preserves the exact PRNG consumption order in both directions.

Built-in mixer policies are `MixerXor`, `MixerAdd`, `MixerRotate`, and `MixerMultiply`. A custom mixer policy must provide two static functions:

```cpp
struct CustomMixer {
    static std::uint64_t apply(std::uint64_t value,
                               std::size_t bits,
                               std::uint64_t key);
    static std::uint64_t inverse(std::uint64_t value,
                                 std::size_t bits,
                                 std::uint64_t key);
};
```

Each function must be a bijection over the selected `bits`-wide value domain. The pipeline PRNG selects the mixer type, a repeat count (currently 1–3 rounds), and per-round key material. Decryption regenerates that schedule and applies the mixer inverses in reverse order.

**Source migration:** these names are class templates, so use `<>` for the default mixer pack, e.g. `Avalanche<>`, `ChaosInject<>`, `InstructionCascade<>`, `DualBlockWeave<>`, `BufferMixer<>`, `StateMachineMix<>`, `LoopFusion<>`, and `BlockResonance<>`. Explicit aliases are also provided: `DefaultAvalanche`, `DefaultChaosInject`, `DefaultInstructionCascade`, `DefaultDualBlockWeave`, `DefaultBufferMixer`, `DefaultStateMachineMix`, `DefaultLoopFusion`, and `DefaultBlockResonance`.

A custom policy's inverse must exactly undo its `apply` function for every supported width and key. Do not use a non-bijective mixer, data-dependent variable-length schedule, hidden state, or a mixer that consumes its own independent PRNG stream.

## 7. TransformAES renamed to TransformSbox

The project-specific substitution-table operation is now named `TransformSbox`, and its implementation methods are named accordingly. `TransformAES` remains as a source-compatibility alias to `TransformSbox`; it does not implement AES. Use `TransformSbox` in new code. The standardized AES-256-GCM operation remains part of the separate PQC envelope helper and is not affected by this rename.

## 8. MultiGrayCode

`MultiGrayCode<StyleList, UsePRNG>` adds a selectable Gray-code transform family. `GrayCodeStyleList<...>` must contain at least one of these styles:

- `GrayCodeStyle::Standard`: `x ^ (x >> 1)`.
- `GrayCodeStyle::Shifted`: `x ^ (x >> k)` for a PRNG-selected `k` in `[1, bits - 1]`.
- `GrayCodeStyle::Left`: `x ^ (x << k)`, masked to the element width.
- `GrayCodeStyle::Split`: standard Gray code applied independently to the low and high halves (the high half receives the extra bit for odd widths).
- `GrayCodeStyle::Rotated`: rotate by a PRNG-selected amount, apply standard Gray code, then rotate back.

When `UsePRNG` is `false`, the style itself cycles by element index through the supplied list. When `true`, the style is selected from the list using the operation PRNG. `Shifted`, `Left`, and `Rotated` still use PRNG-selected parameters (`k` or `r`) in either mode. The forward and inverse dispatchers consume the same PRNG values in the same order; the inverse reconstructs the parameters and reverses each style exactly. Widths below two bits are a no-op.

Example:

```cpp
using GrayStyles = genetic_cipher::GrayCodeStyleList<
    genetic_cipher::GrayCodeStyle::Standard,
    genetic_cipher::GrayCodeStyle::Split,
    genetic_cipher::GrayCodeStyle::Rotated>;
using MyCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::MultiGrayCode<GrayStyles, false>,
    genetic_cipher::Avalanche<>>;
```

This is a reversible encoding transform, not a cryptographic primitive.

## 9. Test results

Tested in the local development environment:

- GCC 14.2.0, C++20, OpenSSL 3.5.5.
- `-Wall -Wextra -Wpedantic -Werror` builds.
- Mixer-policy transforms (including `Avalanche`, `ChaosInject`, and `InstructionCascade`) round trips with default and custom mixer packs; scalar-width edge cases include 1-, 3-, 8-, 16-, 32-, and 64-bit modes.
- `BufferBitwiseTransform128` round trip over 300 128-bit elements.
- ChaCha20-Poly1305 container round trip with original-length restoration.
- Rejection of modified ciphertext, wrong key, and modified AAD.
- RFC 8439 ChaCha20-Poly1305 known-answer test vector.
- `TransformSbox` and the `TransformAES` compatibility alias compile and round-trip.
- `MultiGrayCode` deterministic and PRNG-selected style schedules round-trip across 3-, 4-, 8-, 16-, 32-, and 64-bit modes; AddressSanitizer and UndefinedBehaviorSanitizer runs passed.
- Existing mathematical-transform and StealthGrowth integration regression: 137-byte exact round trip.
- Existing mathematical pipeline regression: 66-byte exact round trip.
- Existing MixRotateXor + HashChainMixer regression across ten scalar widths.
- AddressSanitizer and UndefinedBehaviorSanitizer run of the expanded operation matrix.

These are correctness and memory-safety regression results for the tested cases only. They do not replace independent cryptographic review, fuzzing, concurrency analysis, platform/provider coverage, or production qualification.

## 10. Security note

The new `TransformChaCha20Poly1305` stage uses a standardized AEAD construction through OpenSSL and provides ciphertext authentication when keys and nonces are handled correctly. The other Genetic Cipher operations remain experimental reversible transformations. Adding more mixers, chaos schedules, or avalanche rounds does not strengthen the AEAD primitive and does not make the general transform-only pipeline secure. Keep the AEAD stage terminal, use a unique nonce per key, authenticate application metadata with AAD, and manage keys outside this experimental library.

## 10. Mixer-policy regression added in this update

`mixer_policy_all_transforms_test.cpp` compiles and round-trips all eight mixer-policy operations using built-in and user-selected mixer packs. It specifically exercises `Avalanche<>`, `ChaosInject<>`, and `InstructionCascade<>` with both default and custom policy lists, in addition to the five pre-existing policy-driven transforms.
