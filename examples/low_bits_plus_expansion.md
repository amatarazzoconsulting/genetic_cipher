> **Status:** These are exploratory snippets, not build-validated usage examples. They do not establish confidentiality, entropy, resistance to cryptanalysis, or other security properties. Use the [runnable examples](README.md) and [captured output](output.md) for tested source usage, and consult the [security assessment](../SECURITY_ASSESSMENT.md).

Here are **three newly designed, highly complex cipher pipelines** using the `genetic_cipher.hpp` library. These examples are specifically engineered to exploit the **lower bit modes** (`BIT_1`, `BIT_2`, `BIT_3`, `NIBBLE`, `BIT_5`, `BIT_6`), chain multiple **transforms**, inject **noise**, apply **bitwise/arithmetic operations**, and finalize with **avalanche-type locking** and **large noise** to create a highly resistant, multi-granularity encryption state.

---

### Cipher 1: `MicroBitCrusher` (Focus: Ultra-Low Bit Modes)
This cipher operates at the absolute lowest levels of data granularity (`BIT_1` to `BIT_3`). It uses stack-based mode mutation to apply different bitwise and arithmetic operations at each granularity level, finishing with a heavy avalanche and impulse noise lock.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_micro_bit_crusher() {
    std::cout << "--- Cipher 1: MicroBitCrusher (BIT_1, BIT_2, BIT_3) ---\n";

    // Pipeline designed for maximum sub-byte granularity manipulation
    using MicroBitCrusher = genetic_cipher::GeneticCipher<
        genetic_cipher::BitMode::BIT_1,          // Start at 1-bit granularity
        genetic_cipher::BitwiseReverse,          // Reverse bit order (trivial at 1-bit, but sets stage)
        
        genetic_cipher::PushMode,                // [STACK: BIT_1 -> Keystream-derived BIT_2]
        genetic_cipher::BitwiseGrayCode,         // Apply Gray coding at 2-bit level
        genetic_cipher::NoiseChaotic,            // Inject chaotic, keystream-driven bit flips
        
        genetic_cipher::PushMode,                // [STACK: BIT_2 -> Keystream-derived BIT_3]
        genetic_cipher::ArithmeticAdd,           // Add keystream values (carries propagate across 3-bit boundaries)
        genetic_cipher::TransformXorShift,       // Fast, non-linear bitwise diffusion
        
        genetic_cipher::PopMode,                 // [STACK: BIT_3 -> BIT_2]
        genetic_cipher::BitwiseXor,              // Final XOR pass at 2-bit level
        
        genetic_cipher::PopMode,                 // [STACK: BIT_2 -> BIT_1]
        genetic_cipher::Avalanche,               // FINAL LOCKING: Ensure a single bit change flips ~50% of output
        genetic_cipher::NoiseImpulse             // LARGE NOISE LOCK: Sparse but high-impact random bit flips
    >;

    MicroBitCrusher cipher;
    cipher.set_password("MicroBitCrusherSecretKey!");

    // Initialize container in BIT_1 mode
    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BIT_1);
    std::string payload = "Ultra-low bit mode encryption test payload";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    cipher.encrypt_container(data);
    std::cout << "Encrypted with BIT_1/2/3 stack mutations, chaotic noise, and avalanche locking.\n";

    cipher.decrypt_container(data);
    std::cout << "Decrypted successfully: " << (data.to_string().find(payload) != std::string::npos ? "YES" : "NO") << "\n\n";
}
```

---

### Cipher 2: `SubByteLabyrinth` (Focus: NIBBLE, BIT_5, BIT_6)
This cipher targets the "awkward" non-byte-aligned modes (`NIBBLE`, `BIT_5`, `BIT_6`). It combines geometric shape transforms with arithmetic multiplication and finalizes with quantum-level noise locking.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_subbyte_labyrinth() {
    std::cout << "--- Cipher 2: SubByteLabyrinth (NIBBLE, BIT_5, BIT_6) ---\n";

    // Pipeline designed for mid-range, non-byte-aligned complexity
    using SubByteLabyrinth = genetic_cipher::GeneticCipher<
        genetic_cipher::BitMode::NIBBLE,         // Start at 4-bit granularity
        genetic_cipher::BitwiseSwapNibbles,      // Swap upper/lower nibbles (preparation)
        genetic_cipher::BitwiseRotL,             // Rotate bits left within 4-bit boundaries
        
        genetic_cipher::PushMode,                // [STACK: NIBBLE -> Keystream-derived BIT_5]
        genetic_cipher::FractalTransform,        // Recursive, self-similar spatial shuffling
        genetic_cipher::NoiseGaussian,           // Inject bell-curve distributed bit flips
        
        genetic_cipher::PushMode,                // [STACK: BIT_5 -> Keystream-derived BIT_6]
        genetic_cipher::ArithmeticMul,           // Modular multiplication (excellent diffusion at 6-bit)
        genetic_cipher::BitwiseAnd,              // Masking operation to increase non-linearity
        
        genetic_cipher::PopMode,                 // [STACK: BIT_6 -> BIT_5]
        genetic_cipher::Diffuse,                 // Standard avalanche diffusion at 5-bit level
        
        genetic_cipher::PopMode,                 // [STACK: BIT_5 -> NIBBLE]
        genetic_cipher::ChaosInject,             // FINAL LOCKING: Inject deterministic chaos into the state
        genetic_cipher::NoiseQuantum             // LARGE NOISE LOCK: 25% probability bit flips, self-inverse
    >;

    SubByteLabyrinth cipher;
    cipher.set_password("SubByteLabyrinthKey2026!");

    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::NIBBLE);
    std::string payload = "Sub-byte labyrinth encryption test payload";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    cipher.encrypt_container(data);
    std::cout << "Encrypted with NIBBLE/5/6 stack mutations, fractal transforms, and quantum noise locking.\n";

    cipher.decrypt_container(data);
    std::cout << "Decrypted successfully: " << (data.to_string().find(payload) != std::string::npos ? "YES" : "NO") << "\n\n";
}
```

---

### Cipher 3: `OmniModeEntropyForge` (Focus: All Lower Modes + Massive Final Lock)
This is the "kitchen sink" cipher. It systematically pushes through **every single lower bit mode** (`BIT_1` → `BIT_2` → `BIT_3` → `NIBBLE` → `BIT_5` → `BIT_6`), applies targeted operations at each level, and then cleanly unwinds the stack before applying a massive, structured noise avalanche lock.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_omni_mode_entropy_forge() {
    std::cout << "--- Cipher 3: OmniModeEntropyForge (All Lower Modes) ---\n";

    // A comprehensive pipeline touching every lower bit mode sequentially
    using OmniModeForge = genetic_cipher::GeneticCipher<
        genetic_cipher::BitMode::BIT_1,
        genetic_cipher::BitwiseNot,              // 1-bit: Simple inversion
        
        genetic_cipher::PushMode,                // -> BIT_2
        genetic_cipher::BitwiseRotR,             // 2-bit: Right rotation
        
        genetic_cipher::PushMode,                // -> BIT_3
        genetic_cipher::ArithmeticSub,           // 3-bit: Subtraction with borrow propagation
        
        genetic_cipher::PushMode,                // -> NIBBLE
        genetic_cipher::SpiralTransform,         // NIBBLE: Geometric spiral permutation
        
        genetic_cipher::PushMode,                // -> BIT_5
        genetic_cipher::NoisePink,               // 5-bit: Pink noise (1/f) injection
        
        genetic_cipher::PushMode,                // -> BIT_6
        genetic_cipher::BitwiseOr,               // 6-bit: Bitwise OR masking
        genetic_cipher::TransformXorShift,       // 6-bit: XorShift diffusion

        // --- Unwind the stack cleanly ---
        genetic_cipher::PopMode,                 // -> BIT_5
        genetic_cipher::PopMode,                 // -> NIBBLE
        genetic_cipher::PopMode,                 // -> BIT_3
        genetic_cipher::PopMode,                 // -> BIT_2
        genetic_cipher::PopMode,                 // -> BIT_1
        
        // --- Final Locking Phase ---
        genetic_cipher::Avalanche,               // Ensure maximum bit dependency
        genetic_cipher::NoiseStructured          // LARGE NOISE LOCK: Patterned, multi-frequency bit flips
    >;

    OmniModeForge cipher;
    cipher.set_password("OmniModeForgeMasterKey!");

    // Start in BIT_1; the cipher handles all internal mode transitions
    genetic_cipher::container_t data(8192, genetic_cipher::BitMode::BIT_1);
    std::string payload = "Omni-mode entropy forge test payload covering all lower bit modes";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    cipher.encrypt_container(data);
    std::cout << "Encrypted through 6 stacked mode shifts, unwound, and locked with structured noise.\n";

    cipher.decrypt_container(data);
    std::cout << "Decrypted successfully: " << (data.to_string().find(payload) != std::string::npos ? "YES" : "NO") << "\n\n";
}
```

---

### Key Design Principles Used in These Ciphers:

1. **Granularity-Specific Operations**: 
   - Arithmetic operations (`ArithmeticAdd`, `ArithmeticSub`, `ArithmeticMul`) are incredibly powerful at lower bit modes (like `BIT_3` or `BIT_6`) because carry/borrow bits propagate across non-standard boundaries, creating complex, non-linear diffusion that is hard to cryptanalyze.
   - Bitwise operations (`BitwiseGrayCode`, `BitwiseSwapNibbles`) are applied exactly where they make geometric or logical sense (e.g., Gray code at `BIT_2`, Nibble swap at `NIBBLE`).

2. **Stack-Based Mode Mutation (`PushMode` / `PopMode`)**: 
   - Instead of hardcoding a single mode, the cipher *evolves* its operating granularity during the pipeline. `PushMode` derives a new mode from the keystream, ensuring that the sequence of modes is deterministic for decryption but unpredictable to an attacker without the password.

3. **Noise as a Cryptographic Primitive**: 
   - Noise operations in this library are **keystream-driven and self-inverse**. This means injecting `NoiseChaotic` or `NoiseQuantum` mid-pipeline adds massive entropy and resists statistical analysis, while still perfectly reversing during decryption.

4. **Avalanche & Large Noise Locking**: 
   - Placing `Avalanche` followed by a heavy noise operation (`NoiseImpulse`, `NoiseQuantum`, or `NoiseStructured`) at the **very end** of the encryption pipeline acts as a "locking" mechanism. It ensures the final ciphertext has maximum entropy, no discernible patterns, and that any single-bit tampering will catastrophically fail decryption (due to the avalanche effect propagating backward through the noise during the decryption phase).

*Compilation Note: Compile with `g++ -std=c++17 -O3` (or `c++20`) to allow the compiler to fully unroll and optimize the `if constexpr` template metaprogramming and bit-packing logic inherent in these lower-bit-mode operations.*

## Runnable Companion and Captured Output

The build-validated companion is [low_bits_plus_expansion.cpp](low_bits_plus_expansion.cpp). It applies a `BIT_1` starting mode to the passages below using the same fixed demonstration values shown in the source. `PushMode` selects from the supported modes using the cipher's pseudorandom generator; it does not guarantee a fixed progression through specific bit widths.

These excerpts are from public-domain science-fiction novels: [The War of the Worlds](https://www.gutenberg.org/ebooks/36) and [The Time Machine](https://www.gutenberg.org/ebooks/35) by H. G. Wells, and [Twenty Thousand Leagues Under the Seas](https://www.gutenberg.org/ebooks/164) by Jules Verne. The ciphertext is deterministic for the same input and settings in this implementation. The byte statistics below describe these samples only and are not security measurements.

### The War of the Worlds

Plaintext:

```text
No one would have believed in the last years of the nineteenth century that this world was being watched keenly and closely by intelligences greater than man's and yet as mortal as his own; that as men busied themselves about their various concerns they were scrutinised and studied, perhaps almost as narrowly as a man with a microscope might scrutinise the transient creatures that swarm and multiply in a drop of water.
```

Statistics: 422 plaintext bytes, 422 ciphertext bytes, 1.000x size ratio, 213 distinct ciphertext byte values, 7.516 bits/byte Shannon entropy. Round trip: passed.

```text
00000000  3f c9 bf 70 a3 56 af 17 a4 33 fd 80 b0 9d 31 b7
00000010  8c 50 0f b9 96 21 b2 37 ae b1 52 25 7d 8e ba c0
00000020  ba f9 2d 21 ed 36 02 de 56 a5 8e e6 f7 13 d1 af
00000030  ed c8 06 99 22 89 8e 11 ff e8 b1 9a f6 a3 90 90
00000040  33 42 44 f8 40 1c 9c dd 04 6d bb 4d b9 e0 48 73
00000050  c6 aa 27 65 a4 61 ef 45 dd d7 34 8e 9e 51 e5 74
00000060  ad 90 ee 8f 47 cb 55 07 93 5e b6 da 93 a2 2e c6
00000070  3c 95 c0 0d 26 ff 95 af 08 8c e2 75 ab 70 fd d3
00000080  a5 49 9e 34 d8 54 23 b6 0e 90 c7 5c 51 a9 4f 0a
00000090  dd 47 9b 7d df f8 48 40 36 ea 84 49 e0 b4 56 98
000000a0  3d 0e 3d a8 cb f7 10 e9 62 7e ea ec 0f 48 bc 9a
000000b0  9d 24 93 b1 c4 e8 9e 7f b6 83 73 99 08 66 51 df
000000c0  6e 80 8e d1 05 40 b7 8e ca d0 ce 7f 98 67 e7 f6
000000d0  51 51 0c a6 ea 1b ab 7b d6 f5 a2 05 fb 1c 90 98
000000e0  da 82 f8 34 80 f9 83 39 4e 0c c7 63 06 a1 dd 46
000000f0  a6 37 da 4a f5 4d 7a b6 f9 53 14 bf 5e 83 05 34
00000100  c2 cf b9 17 d1 c1 01 76 d9 dc 2b df 27 0f 9c 4e
00000110  72 88 3c 3b 9a cf 8b 6e 45 bb c5 db 4b e1 32 60
00000120  b6 71 ee 5c b9 4f 54 59 a4 9c af 69 28 23 87 89
00000130  d2 3f aa 5f 9d 4c f0 c7 c3 15 8d 7e b0 d8 d0 6b
00000140  da 0c 99 35 c0 2e cc 98 04 9e 89 56 0d c8 64 74
00000150  f5 35 83 e8 4f 03 23 40 b5 24 6d 5d fe ac 19 c9
00000160  42 95 a5 07 df 33 f1 88 22 b9 1e 24 fd 68 76 c8
00000170  54 94 0c 54 77 1f f4 12 70 5a 2d 1c 04 10 8c fd
00000180  22 2a 02 28 2d 8d 6c 0a f0 53 a4 c5 ed f0 23 f9
00000190  1e 8c b9 9f 1a 86 22 d8 3c 05 cf 0d 4d 22 b1 cd
000001a0  ba b0 ff 71 7c f3
```

### The Time Machine

Plaintext:

```text
The Time Traveller (for so it will be convenient to speak of him) was expounding a recondite matter to us. His pale grey eyes shone and twinkled, and his usually pale face was flushed and animated. The fire burned brightly, and the soft radiance of the incandescent lights in the lilies of silver caught the bubbles that flashed and passed in our glasses.
```

Statistics: 355 plaintext bytes, 355 ciphertext bytes, 1.000x size ratio, 193 distinct ciphertext byte values, 7.408 bits/byte Shannon entropy. Round trip: passed.

```text
00000000  25 ce fa 3f 99 5a e2 05 eb 12 e3 85 e6 90 3c ad
00000010  8c 02 4d f4 9c 27 a5 61 b8 ba 52 25 67 8e b9 c1
00000020  b3 b5 61 22 fb 62 41 c8 5d b2 99 fb be 19 d9 fb
00000030  b9 d4 0c 99 3f 90 85 15 e0 ad bb 92 a2 a3 d9 9e
00000040  7f 0c 47 ec 41 45 d9 d1 1c 63 ba 03 a9 e1 4f 67
00000050  c6 bc 68 65 ad 66 a0 5c d8 cd 60 89 db 55 ea 67
00000060  f9 82 fd db 50 cc 10 16 c0 1b f3 f7 94 bd 77 96
00000070  3c 97 c1 0d 22 e1 9f a5 4d 85 e2 30 ba 29 ae d2
00000080  a4 53 9e 78 d5 53 20 f3 14 84 cb 41 1a a2 58 0b
00000090  90 13 9f 61 9b ac 48 48 2b ea 9c 5b fb f2 49 d4
000000a0  25 40 29 e9 de f7 44 af 62 6e af a1 17 5b bb db
000000b0  97 68 87 b1 8c e5 93 2c f7 82 60 d7 52 28 4c da
000000c0  6e 80 cb d4 58 40 8e 83 c1 d0 ca 63 99 6b a2 f0
000000d0  04 57 0a a6 e3 48 ac 65 c9 f7 b9 51 f6 07 d3 cd
000000e0  cf cc e8 7c 91 f8 94 39 4b 02 d3 7e 49 a6 cf 02
000000f0  ac 39 da 4a f5 1f 7b a3 f9 53 14 bf 07 ca 1c 32
00000100  d1 c4 fd 01 c1 d0 11 6c c4 92 2e c5 25 03 c8 5c
00000110  3c 85 72 68 9a d2 8a 27 4c b6 85 92 5e f7 60 67
00000120  b1 21 ee 15 b4 55 5c 44 f7 8b ee 7d 3c 6b 9d c8
00000130  d4 25 a0 08 93 40 b2 c4 dc 50 9f 7e a9 d1 df 3f
00000140  8d 03 81 3c 93 27 89 91 4d 9c 95 5d 5e db 6a 77
00000150  e3 70 8a a1 41 05 77 0f b3 35 3f 4f e6 a4 04 d3
00000160  54 83 ab
```

### Twenty Thousand Leagues Under the Seas

Plaintext:

```text
The year 1866 was signalised by a remarkable incident, a mysterious and inexplicable phenomenon, which doubtless no one has yet forgotten. Not to mention rumours which agitated the maritime population, and excited the public mind, even in the interior of continents, seafaring men were particularly excited.
```

Statistics: 307 plaintext bytes, 307 ciphertext bytes, 1.000x size ratio, 187 distinct ciphertext byte values, 7.356 bits/byte Shannon entropy. Round trip: passed.

```text
00000000  25 ce fa 3f b4 56 ee 12 eb 77 a9 d2 a6 d5 27 a0
00000010  9a 50 1e b5 9d 26 b6 2d a2 a6 17 28 33 cc b7 88
00000020  be f9 33 25 f3 23 50 cc 52 a6 90 f0 f7 15 d9 ec
00000030  f0 c4 06 d7 38 cc c0 15 ab e0 ad 87 f6 ae c2 9a
00000040  39 59 43 ad 53 0b d8 89 05 62 aa 15 bd e4 48 63
00000050  87 bf 24 72 e8 75 a7 57 d2 cb 79 89 95 57 e5 3f
00000060  ad 90 e7 92 47 cb 10 07 dc 40 b1 cb 91 ab 24 95
00000070  7d 95 cb 0d 2a fd 9f fc 05 81 e8 75 b0 6c a9 9a
00000080  ad 52 89 3f db 49 30 b6 0e dd 82 61 1e ba 1d 1b
00000090  d3 13 93 6a 91 f8 49 4e 36 ea 9b 5d e3 fc 50 ca
000000a0  2f 40 2e e0 db f1 0c e9 62 6a a3 f5 01 4e ad 9f
000000b0  d1 70 9a a7 c4 ed 96 7e ff 98 6d 9a 56 66 55 d8
000000c0  7f 81 c2 d1 02 09 b5 85 88 d0 cd 64 8f 2e e7 ea
000000d0  12 4c 10 a6 e3 48 ba 7f c5 b0 a1 50 f8 12 96 8e
000000e0  8e cf e5 32 81 bc d1 7c 4e 08 db 2a 00 ba 8e 12
000000f0  ad 3d 94 40 fe 4b 71 b7 b0 48 0e fa 48 c5 52 32
00000100  df c4 ed 0d dc d6 1a 76 c3 9e 62 df 27 0a da 4e
00000110  6e 85 72 2f ce d7 8a 69 00 a8 8c 89 5e a4 30 69
00000120  a5 75 f4 1f ad 4f 58 44 bb 91 af 6d 23 60 80 9c
00000130  c5 29 eb
```
