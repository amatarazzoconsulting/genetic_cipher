# Genetic Cipher

**A header-only C++20 bit-level cipher toolkit with per-transform Gray-code pipelines.**

Genetic Cipher operates on packed elements of configurable width (1–128 bits) and composes a pipeline of transforms — bitwise, arithmetic, noise, scatter, mode-stack. Every transform accepts a list of **Gray-code operations** that are applied to each element before the transform's own operation, giving you fine-grained control over the per-element permutation at every stage. The library remains fully usable at the sub-nibble layer for teaching and research, while the samples below choose widths where each operation is actually effective.

> **⚠️ Experimental.** Genetic Cipher composes obfuscation/diffusion primitives. It is not a vetted AEAD construction and must not be used in place of AES-GCM, ChaCha20-Poly1305, or another analyzed standard. The statistics printed by the samples are descriptive only.

---

## Table of Contents

1. [Why width matters](#why-width-matters)
2. [The model](#the-model)
3. [Installation](#installation)
4. [Shared sample support](#shared-sample-support)
5. [Sample programs](#sample-programs)
   - [1. BitwiseReverse at 8 bits](#1-bitwisereverse-at-8-bits)
   - [2. Gray-code pipeline at 16 bits](#2-gray-code-pipeline-at-16-bits)
   - [3. ArithmeticAdd with a Gray list at 32 bits](#3-arithmeticadd-with-a-gray-list-at-32-bits)
   - [4. Mode stack at 8 → 32 bits](#4-mode-stack-at-8--32-bits)
   - [5. GrainStore-driven scatter at 16 bits](#5-grainstore-driven-scatter-at-16-bits)
   - [6. Rotate + Diffuse with Gray lists at 64 bits](#6-rotate--diffuse-with-gray-lists-at-64-bits)
   - [7. Noise at 32 bits with a mixed pipeline](#7-noise-at-32-bits-with-a-mixed-pipeline)
   - [8. Full pipeline at 64 bits](#8-full-pipeline-at-64-bits)
6. [Transform reference](#transform-reference)
7. [Gray-code operation reference](#gray-code-operation-reference)
8. [Width guidance](#width-guidance)
9. [API quick reference](#api-quick-reference)
10. [License](#license)

---

## Why width matters

Each transform and each Gray operation acts on an element of the cipher's current width. The *effect* of that action depends on the width:

| Width | Effective for | Not effective for |
|---|---|---|
| 1–3 bits | Sub-nibble teaching, mode-stack demos | Gray code (only two states), rotation (trivial), avalanche |
| 4 bits (nibble) | Avalanche, nibble-wise scatter | Gray code (4-bit alphabet saturates quickly), arithmetic mixing |
| 8 bits (byte) | Gray code, bitwise reverse, xorshift, xor | Wide rotation amounts |
| 16–32 bits | All bitwise ops, arithmetic mixing, rotation | — |
| 64 bits | Everything; best diffusion per operation | — |
| 128 bits | Wide-lane diffusion, limb re-view | Requires `*_wide` accessors |

The samples choose widths where each operation does useful work — a 1-bit Gray code collapses to a single bit flip, so Gray-code pipelines in these samples start at 8 bits. The library still lets you go to 1-bit for mode-stack demonstrations (Sample 4) and teaching.

---

## The model

A cipher is a compile-time specialization:

```cpp
GeneticCipher<BitMode, Operator…>
```

Each `Operator` is a transform. Every transform accepts an optional list of Gray-code operations:

| Form | Meaning |
|---|---|
| `Operator` | Plain transform; no Gray list. |
| `Operator<GrayOp…>` | The transform applies each `GrayOp` to the element in order, then its own operation, then writes with `set_element`. |

A **mode operator** manipulates the mode stack: `PushMode` / `PopMode` change the element width mid-pipeline.

A **`GrainStore`** is passed to `encrypt(plaintext, store)` / `decrypt(ciphertext, store)` and supplies window size, pass count, noise level, rotation flag, and per-round grain. Store-driven transforms (`Scatter`, `Rotate`, `InjectNoise`, `Diffuse`) read their parameters from it.

Namespace resolution keeps aliases readable:

```cpp
namespace gc = genetic_cipher;
```

---

## Installation

`genetic_cipher.hpp` is header-only. Add its directory to your include path and `#include "genetic_cipher.hpp"`. C++20 required. The header depends on `pqc_crypto.hpp` (not included here) for key derivation.

---

## Shared sample support

`sample_support.hpp` provides passages, statistics, hexdump, and two run helpers (`run` without a store, `run_grain` with one). Both round-trip and throw on mismatch.

```cpp
#pragma once

#include "genetic_cipher.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace low_bits_examples {

struct Passage { const char* title; const char* source; const char* text; };

inline constexpr Passage war_of_the_worlds{
    "The War of the Worlds", "H. G. Wells, Project Gutenberg ebook 36",
    "No one would have believed in the last years of the nineteenth century that this "
    "world was being watched keenly and closely by intelligences greater than man's "
    "and yet as mortal as his own; that as men busied themselves about their various "
    "concerns they were scrutinised and studied, perhaps almost as narrowly as a man "
    "with a microscope might scrutinise the transient creatures that swarm and multiply "
    "in a drop of water."};

inline constexpr Passage the_time_machine{
    "The Time Machine", "H. G. Wells, Project Gutenberg ebook 35",
    "The Time Traveller (for so it will be convenient to speak of him) was expounding "
    "a recondite matter to us. His pale grey eyes shone and twinkled, and his usually "
    "pale face was flushed and animated. The fire burned brightly, and the soft "
    "radiance of the incandescent lights in the lilies of silver caught the bubbles "
    "that flashed and passed in our glasses."};

inline constexpr Passage twenty_thousand_leagues{
    "Twenty Thousand Leagues Under the Seas", "Jules Verne, Project Gutenberg ebook 164",
    "The year 1866 was signalised by a remarkable incident, a mysterious and "
    "inexplicable phenomenon, which doubtless no one has yet forgotten. Not to mention "
    "rumours which agitated the maritime population, and excited the public mind, even "
    "in the interior of continents, seafaring men were particularly excited."};

template <typename Cipher>
void configure(Cipher& cipher, genetic_cipher::BitMode mode) {
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = mode;
    cipher.settings().minimum_encrypted_size = 0;
}

inline void print_statistics(size_t plaintext_size, const std::vector<std::uint8_t>& bytes) {
    std::array<size_t, 256> frequencies{};
    for (const auto byte : bytes) ++frequencies[byte];

    size_t unique_values = 0;
    double entropy = 0.0;
    for (const auto frequency : frequencies) {
        if (frequency == 0) continue;
        ++unique_values;
        const double probability = static_cast<double>(frequency) / bytes.size();
        entropy -= probability * std::log2(probability);
    }

    std::cout << "Plaintext bytes: " << plaintext_size << '\n'
              << "Ciphertext bytes: " << bytes.size() << '\n'
              << "Ciphertext/plaintext size ratio: " << std::fixed << std::setprecision(3)
              << static_cast<double>(bytes.size()) / plaintext_size << "x\n"
              << "Distinct ciphertext byte values: " << unique_values << " / 256\n"
              << "Ciphertext byte Shannon entropy: " << std::setprecision(3) << entropy
              << " bits/byte (descriptive only)\n" << std::defaultfloat;
}

inline void print_hexdump(const std::vector<std::uint8_t>& bytes) {
    for (size_t offset = 0; offset < bytes.size(); offset += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << offset << "  ";
        for (size_t i = offset; i < std::min(offset + 16, bytes.size()); ++i)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[i]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec;
}

template <typename Cipher>
void run(const char* cipher_name, const Passage& passage, genetic_cipher::BitMode mode) {
    const std::string text = passage.text;
    genetic_cipher::container_t plaintext(4096, mode);
    plaintext.append_bytes(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());

    Cipher encryptor;
    configure(encryptor, mode);
    const auto ciphertext = encryptor.encrypt(plaintext);
    const auto ciphertext_bytes = ciphertext.to_bytes();

    Cipher decryptor;
    configure(decryptor, mode);
    if (decryptor.decrypt(ciphertext).to_bytes() != plaintext.to_bytes())
        throw std::runtime_error(std::string("Round trip failed for ") + cipher_name);

    std::cout << "## " << cipher_name << "\n"
              << "Source: " << passage.source << '\n'
              << "Starting mode: " << genetic_cipher::bit_mode_to_size(mode) << " bits\n"
              << "Password: PASSWORD\nElectronic password: ELECTRONIC-PASSWORD-DEMO\n"
              << "Plaintext:\n" << text << "\n\n";
    print_statistics(text.size(), ciphertext_bytes);
    std::cout << "\nCiphertext hexdump:\n";
    print_hexdump(ciphertext_bytes);
    std::cout << "Round trip: passed\n";
}

template <typename Cipher>
void run_grain(const char* cipher_name, const Passage& passage,
               genetic_cipher::BitMode mode, genetic_cipher::GrainStore& gs) {
    const std::string text = passage.text;
    genetic_cipher::container_t plaintext(4096, mode);
    plaintext.append_bytes(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());

    Cipher encryptor;
    configure(encryptor, mode);
    encryptor.encrypt(plaintext, gs);
    const auto ciphertext = encryptor.extract();
    const auto ciphertext_bytes = ciphertext.to_bytes();

    genetic_cipher::GrainStore gs2 = gs;
    Cipher decryptor;
    configure(decryptor, mode);
    decryptor.decrypt(ciphertext, gs2);
    if (decryptor.extract().to_bytes() != plaintext.to_bytes())
        throw std::runtime_error(std::string("Round trip failed for ") + cipher_name);

    std::cout << "## " << cipher_name << "  (GrainStore-driven)\n"
              << "Source: " << passage.source << '\n'
              << "Starting mode: " << genetic_cipher::bit_mode_to_size(mode) << " bits\n"
              << "GrainStore: window=" << gs.window() << " passes=" << gs.passes()
              << " noise=" << gs.noise_level() << " rotation=" << gs.rotate_enabled()
              << '\n'
              << "Password: PASSWORD\nElectronic password: ELECTRONIC-PASSWORD-DEMO\n"
              << "Plaintext:\n" << text << "\n\n";
    print_statistics(text.size(), ciphertext_bytes);
    std::cout << "\nCiphertext hexdump:\n";
    print_hexdump(ciphertext_bytes);
    std::cout << "Round trip: passed\n";
}

} // namespace low_bits_examples
```

---

## Sample programs

Each sample is a standalone program. The width is chosen so the operations in the pipeline do useful work.

### 1. BitwiseReverse at 8 bits

The smallest effective bitwise cipher. At 8 bits the reverse is a true byte-bit permutation.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using BitReverse8 = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::BitwiseReverse>;
}

int main() {
    try {
        low_bits_examples::run<BitReverse8>("BitReverse8",
            low_bits_examples::war_of_the_worlds, gc::BitMode::BYTE);
    } catch (const std::exception& error) {
        std::cerr << "bit_reverse_8: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseReverse`. Width 8.

---

### 2. Gray-code pipeline at 16 bits

Gray code and xorshift need a real alphabet to diffuse. At 16 bits both operate over 65 536 states.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using GrayShift16 = gc::GeneticCipher<gc::BitMode::WORD16,
    gc::BitwiseGrayCode,
    gc::TransformXorShift>;
}

int main() {
    try {
        low_bits_examples::run<GrayShift16>("GrayShift16",
            low_bits_examples::the_time_machine, gc::BitMode::WORD16);
    } catch (const std::exception& error) {
        std::cerr << "gray_shift_16: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseGrayCode` → `TransformXorShift`. Width 16.

---

### 3. ArithmeticAdd with a Gray list at 32 bits

`ArithmeticAdd` accepts a Gray list as its template parameters. Each element is Gray-coded, bit-reversed, then added, then written with `set_element`. 32 bits gives the arithmetic room to mix.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using ArithAddGray32 = gc::GeneticCipher<gc::BitMode::WORD32,
    gc::ArithmeticAdd<
        gc::GrayCode::Gray,
        gc::GrayCode::Reverse>,
    gc::Avalanche>;
}

int main() {
    try {
        low_bits_examples::run<ArithAddGray32>("ArithAddGray32",
            low_bits_examples::war_of_the_worlds, gc::BitMode::WORD32);
    } catch (const std::exception& error) {
        std::cerr << "arith_add_gray_32: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `ArithmeticAdd<Gray, Reverse>` → `Avalanche`. Width 32.

---

### 4. Mode stack at 8 → 32 bits

The mode stack is where the library's sub-byte flexibility is genuinely useful. Work starts at 8 bits, pushes to 32 bits for a wide arithmetic step, then pops back. Gray code on the pushed stage operates on the wider element.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using ModeStack8to32 = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::BitwiseReverse,
    gc::PushMode,
    gc::ArithmeticAdd<
        gc::GrayCode::Gray>,
    gc::TransformXorShift,
    gc::PopMode,
    gc::Avalanche>;
}

int main() {
    try {
        low_bits_examples::run<ModeStack8to32>("ModeStack8to32",
            low_bits_examples::twenty_thousand_leagues, gc::BitMode::BYTE);
    } catch (const std::exception& error) {
        std::cerr << "mode_stack_8_32: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseReverse` → `PushMode` → `ArithmeticAdd<Gray>` → `TransformXorShift` → `PopMode` → `Avalanche`. Width 8 → 32 → 8.

---

### 5. GrainStore-driven scatter at 16 bits

`Scatter` reads window size and pass count from the `GrainStore` and permutes elements within each window. At 16 bits each element carries enough state that a position swap matters.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using GrainScatter16 = gc::GeneticCipher<gc::BitMode::WORD16,
    gc::Scatter,
    gc::BitwiseReverse>;
}

int main() {
    try {
        gc::GrainStore gs(0xA5A5A5A5ULL);
        gs.set_window(64);
        gs.set_passes(3);
        low_bits_examples::run_grain<GrainScatter16>(
            "GrainScatter16", low_bits_examples::the_time_machine,
            gc::BitMode::WORD16, gs);
    } catch (const std::exception& error) {
        std::cerr << "grain_scatter_16: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `Scatter` → `BitwiseReverse`. Width 16. Store-driven.

---

### 6. Rotate + Diffuse with Gray lists at 64 bits

Rotation and diffusion benefit most from a wide element: a 64-bit rotation crosses the whole word, and a Gray-coded 64-bit element has 2⁶⁴ states.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using RotateDiffuse64 = gc::GeneticCipher<gc::BitMode::WORD64,
    gc::Rotate<
        gc::GrayCode::Gray,
        gc::GrayCode::Reverse>,
    gc::BitwiseXor,
    gc::Diffuse<
        gc::GrayCode::XorShift>>;
}

int main() {
    try {
        gc::GrainStore gs(0x1234ABCDULL);
        gs.set_rotate_enabled(true);
        gs.set_grain_rounds(6);
        low_bits_examples::run_grain<RotateDiffuse64>(
            "RotateDiffuse64", low_bits_examples::war_of_the_worlds,
            gc::BitMode::WORD64, gs);
    } catch (const std::exception& error) {
        std::cerr << "rotate_diffuse_64: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `Rotate<Gray, Reverse>` → `BitwiseXor` → `Diffuse<XorShift>`. Width 64. Store-driven rotation and diffusion.

---

### 7. Noise at 32 bits with a mixed pipeline

`InjectNoise` flips bits at the store's configured probability. At 32 bits a noise flip changes a meaningful fraction of the element; at 1 bit it merely toggles a coin.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using NoiseMix32 = gc::GeneticCipher<gc::BitMode::WORD32,
    gc::BitwiseGrayCode,
    gc::InjectNoise<
        gc::GrayCode::XorShift>,
    gc::PushMode,
    gc::ArithmeticAdd,
    gc::TransformXorShift,
    gc::PopMode,
    gc::NoiseImpulse,
    gc::Avalanche>;
}

int main() {
    try {
        gc::GrainStore gs(0xDEADBEEFULL);
        gs.set_noise_level(0.05);
        gs.set_window(32);
        low_bits_examples::run_grain<NoiseMix32>(
            "NoiseMix32", low_bits_examples::twenty_thousand_leagues,
            gc::BitMode::WORD32, gs);
    } catch (const std::exception& error) {
        std::cerr << "noise_mix_32: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseGrayCode` → `InjectNoise<XorShift>` → `PushMode` → `ArithmeticAdd` → `TransformXorShift` → `PopMode` → `NoiseImpulse` → `Avalanche`. Width 32. Store-driven noise.

---

### 8. Full pipeline at 64 bits

The complete surface at the width where every operation is at its most effective: mode stack, three store-driven transforms with Gray lists, arithmetic mixing, and both noise operators.

```cpp
#include "sample_support.hpp"
namespace gc = genetic_cipher;

namespace {
using Full64 = gc::GeneticCipher<gc::BitMode::WORD64,
    gc::BitwiseReverse,
    gc::PushMode,
    gc::Scatter<
        gc::GrayCode::Gray,
        gc::GrayCode::Reverse>,
    gc::BitwiseGrayCode,
    gc::InjectNoise<
        gc::GrayCode::XorShift>,
    gc::PushMode,
    gc::Rotate<
        gc::GrayCode::Rotate,
        gc::GrayCode::Gray>,
    gc::ArithmeticAdd<
        gc::GrayCode::Reverse,
        gc::GrayCode::XorShift>,
    gc::TransformXorShift,
    gc::PopMode,
    gc::BitwiseXor<
        gc::GrayCode::Gray>,
    gc::PopMode,
    gc::Avalanche<
        gc::GrayCode::Reverse>,
    gc::NoiseImpulse>;
}

int main() {
    try {
        gc::GrainStore gs(0x0F1E2D3C4B5A6978ULL);
        gs.set_window(64);
        gs.set_passes(3);
        gs.set_noise_level(0.05);
        gs.set_rotate_enabled(true);
        gs.set_flip_enabled(true);
        gs.set_grain_rounds(8);
        low_bits_examples::run_grain<Full64>(
            "Full64", low_bits_examples::war_of_the_worlds,
            gc::BitMode::WORD64, gs);
    } catch (const std::exception& error) {
        std::cerr << "full_64: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseReverse` → `PushMode` → `Scatter<Gray, Reverse>` → `BitwiseGrayCode` → `InjectNoise<XorShift>` → `PushMode` → `Rotate<Rotate, Gray>` → `ArithmeticAdd<Reverse, XorShift>` → `TransformXorShift` → `PopMode` → `BitwiseXor<Gray>` → `PopMode` → `Avalanche<Reverse>` → `NoiseImpulse`. Width 64. Eight transforms carry a Gray list; three are store-driven.

---

## Transform reference

Every transform accepts an optional Gray list as its template arguments.

### Fixed transforms

| Transform | Operation | Effective width |
|---|---|---|
| `BitwiseReverse` | Reverse bit order within the element | 8+ |
| `BitwiseGrayCode` | Gray-code the element | 8+ |
| `BitwiseXor<Gray…>` | XOR with a key-derived value | any |
| `TransformXorShift<Gray…>` | Xorshift the element | 16+ |
| `ArithmeticAdd<Gray…>` | Add a key-derived value modulo 2^width | 16+ |
| `Avalanche<Gray…>` | Bit-avalanche mixing | 16+ |
| `NoiseChaotic` | Chaotic-map noise | 16+ |
| `NoiseImpulse` | Sparse impulse noise | any |

### Store-driven transforms

These read parameters from the `GrainStore` passed to `encrypt`/`decrypt`.

| Transform | Reads | Effective width |
|---|---|---|
| `Scatter<Gray…>` | `window()`, `passes()`, `grain(round)` | 8+ |
| `Rotate<Gray…>` | `grain(round)`, `rotate_enabled()` | 8+ |
| `InjectNoise<Gray…>` | `noise_level()`, `grain(round)` | 8+ |
| `Diffuse<Gray…>` | `grain(round)`, `grain_mask()` | 8+ |

### Mode operators

| Operator | Effect |
|---|---|
| `PushMode` | Push a width from the specialization's `BitModeList` |
| `PopMode` | Return to the previous width |

### Widths (`BitMode`)

`BIT_1`, `BIT_2`, `BIT_3`, `NIBBLE`, `BIT_5`, `BIT_6`, `BYTE`, `WORD16`, `WORD32`, `WORD64`, `BLOCK`. Any width 1–128 is legal via `make_bit_mode(n)`; the named enumerators are shortcuts.

---

## Gray-code operation reference

A Gray list is the template argument list of a transform: `Operator<GrayOp…>`. Each op runs on the element in order, then the transform's own operation runs, then the result is written with `set_element`.

| Gray op | Effect | Minimum useful width |
|---|---|---|
| `GrayCode::Gray` | Gray-code the element | 8 (needs a real alphabet) |
| `GrayCode::Reverse` | Reverse bit order of the element | 8 |
| `GrayCode::Rotate` | Rotate the element by a grain-derived amount | 16 |
| `GrayCode::XorShift` | Xorshift the element | 16 |

An operator with no Gray list is written plainly: `gc::BitwiseReverse`, `gc::PushMode`, `gc::NoiseImpulse`.

---

## Width guidance

- **1–3 bits:** mode-stack demos and teaching only. Gray code and rotation are not meaningful here.
- **4 bits (nibble):** avalanche and nibble-wise scatter. Gray code saturates quickly.
- **8 bits:** the minimum where Gray code, bitwise reverse, and xorshift are genuinely effective.
- **16 bits:** everything works; good default for sample programs.
- **32 bits:** arithmetic mixing and noise are at their most effective.
- **64 bits:** best diffusion per operation; recommended for real pipelines.
- **128 bits:** wide-lane diffusion; requires the `*_wide` accessors (`get_element_wide`, `set_element_wide`), which throw inside a bulk window.

The library permits any of these; the samples above pick a width where each operation earns its place.

---

## API quick reference

```cpp
// Cipher
gc::GeneticCipher<gc::BitMode::WORD64, Transform…, Transform<GrayOp…>…> c;
c.set_password("PASSWORD");
c.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
c.settings().bit_mode = gc::BitMode::WORD64;
c.settings().minimum_encrypted_size = 0;
c.load(container);
container_t ct = c.encrypt(plaintext);            // no store
c.encrypt(plaintext, gs);                         // store-driven
container_t ct2 = c.extract();
c.decrypt(ct, gs);

// Gray lists on a transform
gc::ArithmeticAdd<gc::GrayCode::Gray, gc::GrayCode::Reverse>
gc::Rotate<gc::GrayCode::Rotate>
gc::Avalanche<gc::GrayCode::Reverse, gc::GrayCode::XorShift>

// GrainStore
gc::GrainStore gs(seed);
gs.set_window(64); gs.set_passes(3); gs.set_noise_level(0.05);
gs.set_rotate_enabled(true); gs.set_flip_enabled(true); gs.set_grain_rounds(8);
gs.window(); gs.passes(); gs.noise_level();
gs.rotate_enabled(); gs.flip_enabled(); gs.grain(round);

// Bit mode
gc::make_bit_mode(n);            // 1..128
gc::width_mask(bits);            // 1..64
gc::width_mask128(bits);         // 1..128
gc::bit_mode_to_size(mode);
gc::bits_to_bytes(bits);
```

---

## License

MIT — see the header block in `genetic_cipher.hpp`. Copyright © 2026 Anthony Matarazzo.
