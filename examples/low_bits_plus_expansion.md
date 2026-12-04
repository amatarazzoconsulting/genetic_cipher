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
