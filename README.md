# Genetic Cipher — README

> **⚠️ Experimental software.** The `GeneticCipher` template composes obfuscation/diffusion primitives; it is not a vetted AEAD construction. The statistics printed by the samples are descriptive only and must not be read as evidence of security.

This README teaches the `GeneticCipher` template by example, starting from a one-operator cipher and growing to a full pipeline. Every sample is a standalone program. Samples are short because they share `sample_support.hpp` (shown first), and they use namespace resolution to keep the alias definitions readable.

The central idea: **a transform in the pipeline takes a list of Gray-code operations as its template parameters.** *Every* transform accepts this list — `ArithmeticAdd<…>`, `BitwiseXor<…>`, `TransformXorShift<…>`, `Avalanche<…>`, and so on — not just `ArithmeticAdd`. The transform applies each listed Gray operation to an element *before* it writes the result with `set_element`. The `GrainStore` is passed to `encrypt()`/`decrypt()` and supplies the per-round parameters those Gray operations consume.

---

## Table of Contents

1. [The model](#the-model)
2. [Shared support header](#shared-support-header)
3. [Sample 1 — one operator, no Gray list](#sample-1--one-operator-no-gray-list)
4. [Sample 2 — two operators](#sample-2--two-operators)
5. [Sample 3 — mode stack](#sample-3--mode-stack)
6. [Sample 4 — a transform with a Gray list](#sample-4--a-transform-with-a-gray-list)
7. [Sample 5 — two transforms, each with its own Gray list](#sample-5--two-transforms-each-with-its-own-gray-list)
8. [Sample 6 — GrainStore-driven operators](#sample-6--grainstore-driven-operators)
9. [Sample 7 — GrainStore plus Gray lists](#sample-7--grainstore-plus-gray-lists)
10. [Sample 8 — nested modes with Gray lists throughout](#sample-8--nested-modes-with-gray-lists-throughout)
11. [Sample 9 — full pipeline](#sample-9--full-pipeline)
12. [Syntax reference](#syntax-reference)
13. [License](#license)

---

## The model

A cipher is a compile-time specialization:

```cpp
GeneticCipher<BitMode, Operator…>
```

Each `Operator` is one of:

| Form | Meaning |
|---|---|
| `Operator` | A plain operator, no Gray list. |
| `Operator<GrayOp…>` | The operator applies each `GrayOp` to an element before writing it with `set_element`. |

A **Gray operation** is a small per-element permutation, listed inside the operator's template argument list. Examples: `GrayCode::Gray`, `GrayCode::Reverse`, `GrayCode::Rotate`, `GrayCode::XorShift`. Every operator accepts a Gray list — this is the universal mechanism, not an `ArithmeticAdd` special case.

A **mode operator** manipulates the mode stack:

| Operator | Effect |
|---|---|
| `PushMode` | Push a new width from the `BitModeList`. |
| `PopMode` | Return to the previous width. |

A **`GrainStore`** is passed to `encrypt(plaintext, store)` / `decrypt(ciphertext, store)`. It supplies window size, pass count, noise level, rotation flag, and per-round grain. Operators that read it (`Scatter`, `Rotate`, `InjectNoise`, `Diffuse`) are *GrainStore-driven*. The store is copied on the decrypt side so the same grain sequence replays.

Namespace resolution keeps the aliases readable:

```cpp
namespace gc = genetic_cipher;
using namespace genetic_cipher;   // inside the alias block, for brevity
```

---

## Shared support header

`sample_support.hpp` provides the passages, the statistics printer, the hexdump, and two run helpers: `run` (no store) and `run_grain` (passes a `GrainStore` to `encrypt`/`decrypt` and round-trips).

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

## Sample 1 — one operator, no Gray list

The smallest cipher: one operator, no Gray list, no mode stack, no store.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using MicroBitCrusher = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::BitwiseReverse>;
}

int main() {
    try {
        low_bits_examples::run<MicroBitCrusher>("MicroBitCrusher",
            low_bits_examples::war_of_the_worlds, gc::BitMode::BIT_1);
    } catch (const std::exception& error) {
        std::cerr << "micro_bit_crusher_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseReverse`. Every bit flipped. `gc::` alias keeps the alias block short.

---

## Sample 2 — two operators

Add a second operator. Order matters: the pipeline runs left to right.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using GrayShift = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::BitwiseGrayCode,
    gc::TransformXorShift>;
}

int main() {
    try {
        low_bits_examples::run<GrayShift>("GrayShift",
            low_bits_examples::the_time_machine, gc::BitMode::BIT_1);
    } catch (const std::exception& error) {
        std::cerr << "gray_shift_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseGrayCode` → `TransformXorShift`.

---

## Sample 3 — mode stack

`PushMode` and `PopMode` change the element width mid-pipeline. Work between a push and its matching pop runs at the pushed width.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using ModePusher = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::PushMode,
    gc::BitwiseReverse,
    gc::PushMode,
    gc::BitwiseXor,
    gc::PopMode,
    gc::TransformXorShift,
    gc::PopMode,
    gc::Avalanche>;
}

int main() {
    try {
        low_bits_examples::run<ModePusher>("ModePusher",
            low_bits_examples::twenty_thousand_leagues, gc::BitMode::BIT_1);
    } catch (const std::exception& error) {
        std::cerr << "mode_pusher_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `PushMode` → `BitwiseReverse` → `PushMode` → `BitwiseXor` → `PopMode` → `TransformXorShift` → `PopMode` → `Avalanche`.

---

## Sample 4 — a transform with a Gray list

Now the key idea. `ArithmeticAdd` is given a list of Gray operations. For each element it runs the listed Gray operations in order, then its add, then writes the result with `set_element`.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using ArithAddGray = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::ArithmeticAdd<
        gc::GrayCode::Reverse,
        gc::GrayCode::XorShift>,
    gc::Avalanche>;
}

int main() {
    try {
        low_bits_examples::run<ArithAddGray>("ArithAddGray",
            low_bits_examples::war_of_the_worlds, gc::BitMode::BIT_1);
    } catch (const std::exception& error) {
        std::cerr << "arith_add_gray_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `ArithmeticAdd<GrayCode::Reverse, GrayCode::XorShift>` → `Avalanche`. The Gray list is the transform's template argument list.

---

## Sample 5 — two transforms, each with its own Gray list

Every transform accepts a Gray list, and each transform's list is independent. Here `BitwiseXor` and `TransformXorShift` each get their own.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using TwoGrayLists = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::BitwiseXor<
        gc::GrayCode::Gray,
        gc::GrayCode::Reverse>,
    gc::TransformXorShift<
        gc::GrayCode::Rotate,
        gc::GrayCode::XorShift>,
    gc::Avalanche>;
}

int main() {
    try {
        low_bits_examples::run<TwoGrayLists>("TwoGrayLists",
            low_bits_examples::the_time_machine, gc::BitMode::BIT_1);
    } catch (const std::exception& error) {
        std::cerr << "two_gray_lists_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseXor<Gray, Reverse>` → `TransformXorShift<Rotate, XorShift>` → `Avalanche`. Each transform applies its own Gray list before writing through `set_element`.

---

## Sample 6 — GrainStore-driven operators

GrainStore-driven operators (`Scatter`, `Rotate`, `InjectNoise`, `Diffuse`) take their parameters from the `GrainStore` passed to `encrypt`/`decrypt`. This sample uses `Scatter` and `BitwiseReverse` without a Gray list.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using GrainScatter = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::Scatter,
    gc::BitwiseReverse>;
}

int main() {
    try {
        gc::GrainStore gs(0xA5A5A5A5ULL);
        gs.set_window(64);
        gs.set_passes(3);
        low_bits_examples::run_grain<GrainScatter>(
            "GrainScatter", low_bits_examples::the_time_machine,
            gc::BitMode::BIT_1, gs);
    } catch (const std::exception& error) {
        std::cerr << "grain_scatter_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `Scatter` → `BitwiseReverse`. `run_grain` copies the store on the decrypt side so the scatter sequence replays.

---

## Sample 7 — GrainStore plus Gray lists

GrainStore-driven operators accept Gray lists too. Here `Scatter` and `Rotate` each carry one.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using GrainGrayMix = gc::GeneticCipher<gc::BitMode::BIT_2,
    gc::Scatter<
        gc::GrayCode::Gray,
        gc::GrayCode::Reverse>,
    gc::BitwiseGrayCode,
    gc::Rotate<
        gc::GrayCode::Rotate,
        gc::GrayCode::XorShift>,
    gc::Diffuse<
        gc::GrayCode::Reverse>>;
}

int main() {
    try {
        gc::GrainStore gs(0x1234ABCDULL);
        gs.set_window(32);
        gs.set_passes(4);
        gs.set_rotate_enabled(true);
        gs.set_grain_rounds(6);
        low_bits_examples::run_grain<GrainGrayMix>(
            "GrainGrayMix", low_bits_examples::war_of_the_worlds,
            gc::BitMode::BIT_2, gs);
    } catch (const std::exception& error) {
        std::cerr << "grain_gray_mix_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `Scatter<Gray, Reverse>` → `BitwiseGrayCode` → `Rotate<Rotate, XorShift>` → `Diffuse<Reverse>`. Each store-driven transform reads parameters from `gs` *and* applies its Gray list before writing through `set_element`.

---

## Sample 8 — nested modes with Gray lists throughout

Combines the mode stack with Gray lists on several transforms, including one inside a push and one after the pop.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using NestedModesGray = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::PushMode,
    gc::ArithmeticAdd<
        gc::GrayCode::Gray,
        gc::GrayCode::Rotate>,
    gc::PushMode,
    gc::BitwiseXor<
        gc::GrayCode::Reverse,
        gc::GrayCode::XorShift,
        gc::GrayCode::Gray>,
    gc::TransformXorShift<
        gc::GrayCode::Rotate>,
    gc::PopMode,
    gc::ArithmeticAdd<
        gc::GrayCode::Reverse,
        gc::GrayCode::Gray>,
    gc::PopMode,
    gc::Avalanche<
        gc::GrayCode::XorShift>,
    gc::NoiseImpulse>;
}

int main() {
    try {
        gc::GrainStore gs(0xDEADBEEFCAFEBABEULL);
        gs.set_window(32);
        gs.set_noise_level(0.05);
        gs.set_grain_rounds(12);
        low_bits_examples::run_grain<NestedModesGray>(
            "NestedModesGray", low_bits_examples::twenty_thousand_leagues,
            gc::BitMode::BIT_1, gs);
    } catch (const std::exception& error) {
        std::cerr << "nested_modes_gray_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `PushMode` → `ArithmeticAdd<Gray, Rotate>` → `PushMode` → `BitwiseXor<Reverse, XorShift, Gray>` → `TransformXorShift<Rotate>` → `PopMode` → `ArithmeticAdd<Reverse, Gray>` → `PopMode` → `Avalanche<XorShift>` → `NoiseImpulse`. Gray lists appear on five transforms at two nesting depths.

---

## Sample 9 — full pipeline

The complete surface: mode stack, GrainStore-driven operators, Gray lists on both fixed and store-driven transforms, and both noise operators.

```cpp
#include "sample_support.hpp"

namespace gc = genetic_cipher;

namespace {
using FullPipeline = gc::GeneticCipher<gc::BitMode::BIT_1,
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
        gc::GrayCode::Reverse,
        gc::GrayCode::XorShift>,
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
        low_bits_examples::run_grain<FullPipeline>(
            "FullPipeline", low_bits_examples::war_of_the_worlds,
            gc::BitMode::BIT_1, gs);
    } catch (const std::exception& error) {
        std::cerr << "full_pipeline_example: " << error.what() << '\n';
        return 1;
    }
}
```

**Pipeline:** `BitwiseReverse` → `PushMode` → `Scatter<Gray, Reverse>` → `BitwiseGrayCode` → `InjectNoise<XorShift>` → `PushMode` → `Rotate<Rotate, Gray>` → `ArithmeticAdd<Reverse, XorShift>` → `TransformXorShift` → `PopMode` → `BitwiseXor<Gray>` → `PopMode` → `Avalanche<Reverse, XorShift>` → `NoiseImpulse`. Nine transforms carry a Gray list; three are GrainStore-driven; two are inside a pushed mode.

---

## Syntax reference

### Cipher specialization

```cpp
gc::GeneticCipher<gc::BitMode::BIT_1,
    Operator…,
    Operator<GrayOp…>…,
    gc::PushMode,
    Operator…,
    gc::PopMode,
    …>
```

### Operators that accept a Gray list

Every transform. The list is the template argument list:

```cpp
gc::ArithmeticAdd<gc::GrayCode::Reverse, gc::GrayCode::XorShift>
gc::BitwiseXor<gc::GrayCode::Gray>
gc::TransformXorShift<gc::GrayCode::Rotate, gc::GrayCode::Gray>
gc::Avalanche<gc::GrayCode::Reverse>
gc::Scatter<gc::GrayCode::Gray, gc::GrayCode::Reverse>        // store-driven
gc::Rotate<gc::GrayCode::Rotate>                              // store-driven
gc::InjectNoise<gc::GrayCode::XorShift>                       // store-driven
gc::Diffuse<gc::GrayCode::Reverse>                            // store-driven
```

An operator with no Gray list is written plainly: `gc::BitwiseReverse`, `gc::BitwiseGrayCode`, `gc::NoiseChaotic`, `gc::NoiseImpulse`, `gc::PushMode`, `gc::PopMode`.

### Gray operations

| Gray op | Effect |
|---|---|
| `gc::GrayCode::Gray` | Gray-code an element |
| `gc::GrayCode::Reverse` | Reverse bit order of an element |
| `gc::GrayCode::Rotate` | Rotate an element (amount from `gs.grain(round)`) |
| `gc::GrayCode::XorShift` | Xorshift an element |

The transform applies each listed op to the element in order, then its own operation, then calls `set_element` on the container the cipher owns. The `GrainStore` supplies `grain(round)`, `window()`, `passes()`, `noise_level()`, and `rotate_enabled()` / `flip_enabled()` to the ops and operators that read them.

### Calling

```cpp
Cipher c;
c.set_password("PASSWORD");
c.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
c.settings().bit_mode = gc::BitMode::BIT_1;
c.settings().minimum_encrypted_size = 0;

c.encrypt(plaintext);                 // no store
container_t ct = c.encrypt(plaintext); // returns the container

gc::GrainStore gs(seed);
gs.set_window(64); gs.set_passes(3); gs.set_noise_level(0.05);
gs.set_rotate_enabled(true); gs.set_grain_rounds(8);
c.encrypt(plaintext, gs);             // store-driven
container_t ct2 = c.extract();
```

### GrainStore accessors

```cpp
gs.window(); gs.passes(); gs.noise_level();
gs.rotate_enabled(); gs.flip_enabled();
gs.grain(round);   // advances the per-round grain; used by Rotate, Diffuse, …
gs.set_window(n); gs.set_passes(n); gs.set_noise_level(p);
gs.set_rotate_enabled(b); gs.set_flip_enabled(b); gs.set_grain_rounds(n);
```

---

## License

MIT — see the header block in `genetic_cipher.hpp`. Copyright © 2026 Anthony Matarazzo.
