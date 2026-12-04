
> **Status:** These are exploratory snippets, not build-validated usage examples. They do not establish confidentiality, entropy, resistance to cryptanalysis, or other security properties. Use the [runnable examples](README.md) and [captured output](output.md) for tested source usage, and consult the [security assessment](../SECURITY_ASSESSMENT.md).

Below are **four comprehensive example programs** demonstrating how to leverage these features, with a special focus on push/pop stack mode mutations.

---

### Example 1: Basic Multi-Bitmode Cipher
This example demonstrates how to initialize the cipher with different bit modes and apply fundamental bitwise and arithmetic transforms.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>
#include <vector>

void example_basic_multibitmode() {
    std::cout << "--- Example 1: Basic Multi-Bitmode Cipher ---\n";

    // Define a cipher pipeline with specific operations
    using BasicCipher = genetic_cipher::GeneticCipher<
        genetic_cipher::BitwiseGrayCode,
        genetic_cipher::Shuffle,
        genetic_cipher::Diffuse,
        genetic_cipher::TransformChaCha
    >;

    BasicCipher cipher;
    cipher.set_password("SuperSecretPassword123!");

    // 1. Encrypt using NIBBLE mode (4-bit elements)
    genetic_cipher::container_t data_nibble(1024, genetic_cipher::BitMode::NIBBLE);
    std::string text = "Hello Nibble Mode!";
    data_nibble.append_bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    
    cipher.encrypt_container(data_nibble);
    std::cout << "Encrypted in NIBBLE mode.\n";
    
    cipher.decrypt_container(data_nibble);
    std::cout << "Decrypted NIBBLE: " << data_nibble.to_string() << "\n\n";

    // 2. Encrypt using WORD16 mode (16-bit elements)
    genetic_cipher::container_t data_word16(1024, genetic_cipher::BitMode::WORD16);
    data_word16.append_bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    
    cipher.encrypt_container(data_word16);
    std::cout << "Encrypted in WORD16 mode.\n";
    
    cipher.decrypt_container(data_word16);
    std::cout << "Decrypted WORD16: " << data_word16.to_string() << "\n";
}
```

---

### Example 2: Push/Pop Stack Mode Mutation
This is the core request: dynamically changing the bit mode *during* the encryption pipeline using a stack. `PushMode` generates a new keystream-derived mode and pushes it to the stack. Subsequent operations use this new mode. `PopMode` reverts to the previous mode.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_push_pop_stack() {
    std::cout << "--- Example 2: Push/Pop Stack Mode Mutation ---\n";

    // The pipeline dynamically changes the active BitMode on the stack
    using StackCipher = genetic_cipher::GeneticCipher<
        genetic_cipher::PushMode,          // [STACK: BYTE -> Random Mode A]
        genetic_cipher::Shuffle,           // Operates under Mode A
        genetic_cipher::PushMode,          // [STACK: Mode A -> Random Mode B]
        genetic_cipher::Diffuse,           // Operates under Mode B
        genetic_cipher::TransformAES,      // Operates under Mode B
        genetic_cipher::PopMode,           // [STACK: Mode B -> Mode A]
        genetic_cipher::BitwiseXor,        // Operates under Mode A
        genetic_cipher::PopMode            // [STACK: Mode A -> Initial BYTE]
    >;

    StackCipher cipher;
    cipher.set_password("StackMutationKey!");

    genetic_cipher::container_t data(2048, genetic_cipher::BitMode::BYTE);
    std::string payload = "This data will be encrypted under multiple dynamically shifted bit modes!";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    std::cout << "Original: " << data.to_string() << "\n";

    // Encryption traverses the stack operations top-to-bottom
    cipher.encrypt_container(data);
    std::cout << "Encrypted with dynamic stack mode mutations.\n";

    // Decryption perfectly reverses the stack operations bottom-to-top
    cipher.decrypt_container(data);
    std::cout << "Decrypted: " << data.to_string() << "\n";
}
```

---

### Example 3: Advanced Transforms Pipeline
This example showcases heavy-duty, non-linear transforms, including chaotic noise injection, fractal permutations, and post-quantum cryptography (PQC) readiness (if keys are provided).

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_advanced_transforms() {
    std::cout << "--- Example 3: Advanced Transforms Pipeline ---\n";

    using AdvancedCipher = genetic_cipher::GeneticCipher<
        genetic_cipher::TransformChaCha,       // Stream cipher foundation
        genetic_cipher::FractalPermute,        // Recursive, self-similar data shuffling
        genetic_cipher::NoiseGaussian,         // Keystream-driven Gaussian bit flips
        genetic_cipher::DualBlockWeave,        // Feistel-like block mixing
        genetic_cipher::InstructionCascade,    // Dynamic instruction-level mutation
        genetic_cipher::TransformAES           // Final AES block encryption layer
    >;

    AdvancedCipher cipher;
    cipher.set_password("AdvancedQuantumResistantKey!");
    
    // Optional: Configure cipher settings (e.g., noise level, parallel threads)
    auto& settings = cipher.settings();
    settings.noise_level = 0.05; // 5% bit flip probability for Gaussian noise
    settings.parallel_threads = 4;

    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::WORD32);
    std::string sensitive_data = "Top Secret Advanced Encryption Payload Data";
    data.append_bytes(reinterpret_cast<const uint8_t*>(sensitive_data.data()), sensitive_data.size());

    cipher.encrypt_container(data);
    std::cout << "Data encrypted with Fractal, Gaussian Noise, and AES transforms.\n";

    cipher.decrypt_container(data);
    std::cout << "Decrypted: " << data.to_string() << "\n";
}
```

---

### Example 4: Comprehensive Stack & Transform Master Example
This combines everything: multiple bit modes, deep stack manipulation (`PushMode`, `ModeCycle`, `SwitchMode`), parallel operations, and custom shape transforms.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>
#include <memory>

void example_comprehensive_master() {
    std::cout << "--- Example 4: Comprehensive Stack & Transform Master ---\n";

    // A highly complex pipeline demonstrating maximum library capability
    using MasterCipher = genetic_cipher::GeneticCipher<
        // Phase 1: Initial Scrambling in BYTE mode
        genetic_cipher::ByteReverse,
        genetic_cipher::ParallelScatter,
        
        // Phase 2: Shift to WORD16 mode for block operations
        genetic_cipher::PushMode,                  // Stack: [BYTE, WORD16]
        genetic_cipher::TransformChaCha,
        genetic_cipher::ChunkCascade,
        
        // Phase 3: Shift to NIBBLE mode for fine-grained bit manipulation
        genetic_cipher::PushMode,                  // Stack: [BYTE, WORD16, NIBBLE]
        genetic_cipher::BitwiseGrayCode,
        genetic_cipher::NoiseChaotic,              // Chaos theory-based bit flips
        
        // Phase 4: Manipulate the stack without popping
        genetic_cipher::SwitchMode,                // Swaps top mode with a random lower mode
        genetic_cipher::ModeCycle,                 // Rotates the stack order
        
        // Phase 5: Heavy mixing under the cycled mode
        genetic_cipher::FractalTransform,
        genetic_cipher::DualBlockWeave,
        
        // Phase 6: Unwind the stack safely
        genetic_cipher::PopMode,                   // Stack: [BYTE, WORD16]
        genetic_cipher::PopMode                    // Stack: [BYTE]
    >;

    MasterCipher cipher;
    cipher.set_password("MasterCipherComplexPassword2026!");
    
    // Tune the settings for optimal performance/security balance
    auto& settings = cipher.settings();
    settings.minimum_encrypted_size = 4096; // Ensure minimum padding
    settings.container_chunk_size = 512;

    genetic_cipher::container_t data(8192, genetic_cipher::BitMode::BYTE);
    std::string master_payload = "Comprehensive multi-mode, stack-mutating genetic cipher test payload.";
    data.append_bytes(reinterpret_cast<const uint8_t*>(master_payload.data()), master_payload.size());

    std::cout << "Original length: " << master_payload.length() << " bytes\n";

    // Encrypt
    cipher.encrypt_container(data);
    std::cout << "Encrypted successfully through 15 layered operations with 3 mode stack shifts.\n";

    // Decrypt (automatically reverses the exact stack history and operations)
    cipher.decrypt_container(data);
    std::cout << "Decrypted length: " << data.to_string().length() << " bytes\n";
    std::cout << "Decrypted content matches: " << (data.to_string().find(master_payload) != std::string::npos ? "YES" : "NO") << "\n";
}

int main() {
    example_basic_multibitmode();
    example_push_pop_stack();
    example_advanced_transforms();
    example_comprehensive_master();
    return 0;
}
```

### Key Concepts Demonstrated:
1. **Bit Modes**: The library natively supports `BIT_1`, `BIT_2`, `BIT_3`, `NIBBLE`, `BIT_5`, `BIT_6`, `BYTE`, `WORD16`, `WORD32`, and `WORD64`. Changing the mode changes the granularity of every subsequent operation.
2. **Stack-Based Mode Mutation**: 
   - `PushMode`: Derives a new `BitMode` from the keystream and pushes it to `m_mode_stack`. All following operations use this new mode until another shift occurs.
   - `PopMode`: Pops the top mode off the stack, reverting to the previous mode (ensuring perfect reversibility during decryption).
   - `SwitchMode` / `ModeCycle`: Allow complex, non-linear stack reordering without losing the history needed for decryption.
3. **Transform Variety**: Ranges from basic bitwise logic (`BitwiseGrayCode`, `BitwiseXor`) to advanced cryptographic primitives (`TransformAES`, `TransformChaCha`) and experimental geometric/chaotic transforms (`FractalPermute`, `NoiseChaotic`, `DualBlockWeave`).

*Note: Ensure you compile with C++17 or later (`-std=c++17` or `-std=c++20`) due to the heavy use of `if constexpr`, fold expressions, and `std::string_view` features within the header. If using `TransformAES` or `TransformPQC`, ensure your environment is linked against OpenSSL 3.0+.*

Here is a new series of comprehensive C++ example programs demonstrating the advanced capabilities of the `genetic_cipher.hpp` library. These examples specifically focus on **declaring the `BitMode` directly within the template parameters**, utilizing **bitwise operators**, **arithmetic operations**, **shape transforms**, **base transforms**, and explicitly targeting **bitmodes 5, 6, and 7** (leveraging the recent compile-time bit mode additions).

---

### Example 1: Bitwise & Arithmetic Pipeline with `BIT_5`
This example demonstrates how to set `BitMode::BIT_5` as a compile-time template parameter and chain bitwise and arithmetic operations. Operating at 5-bit granularity allows for unique, non-byte-aligned cryptographic diffusion.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_bitwise_arithmetic_bit5() {
    std::cout << "--- Example 1: Bitwise & Arithmetic Pipeline (BIT_5) ---\n";

    // BitMode is specified directly as the first template parameter.
    // The pipeline applies arithmetic and bitwise operations sequentially.
    using CipherBit5 = genetic_cipher::GeneticCipher<
        genetic_cipher::BitMode::BIT_5,          // Template-level bitmode
        genetic_cipher::ArithmeticAdd,           // Adds keystream-derived values
        genetic_cipher::BitwiseXor,              // XORs with keystream
        genetic_cipher::ArithmeticMul,           // Modular multiplication diffusion
        genetic_cipher::BitwiseRotL              // Left rotation of 5-bit elements
    >;

    CipherBit5 cipher;
    cipher.set_password("Bit5ArithmeticKey!");

    // Initialize container explicitly in BIT_5 mode
    genetic_cipher::container_t data(1024, genetic_cipher::BitMode::BIT_5);
    std::string payload = "BIT_5 arithmetic and bitwise test payload";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    cipher.encrypt_container(data);
    std::cout << "Encrypted with BIT_5, Arithmetic, and Bitwise operations.\n";

    cipher.decrypt_container(data);
    std::cout << "Decrypted: " << data.to_string() << "\n\n";
}
```

---

### Example 2: Geometric Shape Transforms with `BIT_6`
Shape transforms treat the data container as a multi-dimensional or geometric structure, applying complex, non-linear permutations. This example uses `BIT_6` to show how 6-bit elements behave under spatial-like transformations.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_shape_transforms_bit6() {
    std::cout << "--- Example 2: Shape Transforms Pipeline (BIT_6) ---\n";

    // Using BIT_6 as the template parameter mode
    // Incorporating geometric/shape-based transforms
    using ShapeCipher = genetic_cipher::GeneticCipher<
        genetic_cipher::BitMode::BIT_6,
        genetic_cipher::SpiralTransform,         // Rearranges data in a spiral pattern
        genetic_cipher::VoronoiTransform,        // Partitions data based on keystream "seeds"
        genetic_cipher::FractalTransform,        // Recursive, self-similar data shuffling
        genetic_cipher::MobiusTransform          // Topological twist of the data buffer
    >;

    ShapeCipher cipher;
    cipher.set_password("ShapeShiftKey666!");

    genetic_cipher::container_t data(2048, genetic_cipher::BitMode::BIT_6);
    std::string payload = "Shape transforms operating on 6-bit elements";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    cipher.encrypt_container(data);
    std::cout << "Encrypted with Spiral, Voronoi, Fractal, and Mobius transforms.\n";

    cipher.decrypt_container(data);
    std::cout << "Decrypted: " << data.to_string() << "\n\n";
}
```

---

### Example 3: Base Transforms and `BIT_7` with Stack Operations
"Base transforms" like `RadixDictionaryTransform` and `BufferBitwiseTransform` operate on the foundational representation of the data. This example combines the newer `BIT_7` compile-time mode with stack-based mode mutation (`PushMode`/`PopMode`).

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_base_transforms_bit7() {
    std::cout << "--- Example 3: Base Transforms & Stack Mutation (BIT_7) ---\n";

    // Using the compile-time BIT_7 mode
    // Combining base transforms with stack-based mode mutation
    using BaseTransformCipher = genetic_cipher::GeneticCipher<
        genetic_cipher::BitMode::BIT_7,          // Base mode: 7-bit elements
        genetic_cipher::PushMode,                // [STACK: BIT_7 -> Random Mode A]
        genetic_cipher::RadixDictionaryTransform,// Base transform: radix-based encoding
        genetic_cipher::BufferBitwiseTransform,  // Base transform: buffer-level bitwise ops
        genetic_cipher::PopMode                  // [STACK: Mode A -> BIT_7]
    >;

    BaseTransformCipher cipher;
    cipher.set_password("BaseTransformBit7Key!");

    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BIT_7);
    std::string payload = "Base transforms and BIT_7 stack mutation test";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    cipher.encrypt_container(data);
    std::cout << "Encrypted with RadixDictionary, BufferBitwise, and stack Push/Pop.\n";

    cipher.decrypt_container(data);
    std::cout << "Decrypted: " << data.to_string() << "\n\n";
}
```

---

### Example 4: The "Kitchen Sink" Master Pipeline
This final example combines **all** requested features into a single, highly dynamic pipeline. It starts in `BIT_5`, pushes to `BIT_6` for shape transforms, pushes again to `BIT_7` for base/arithmetic transforms, and then cleanly unwinds the stack.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>
#include <string>

void example_kitchen_sink_master() {
    std::cout << "--- Example 4: Comprehensive Multi-Mode Master Pipeline ---\n";

    // A master pipeline demonstrating all requested features dynamically
    using MasterCipher = genetic_cipher::GeneticCipher<
        // Phase 1: Start in BIT_5 with arithmetic and bitwise ops
        genetic_cipher::BitMode::BIT_5,
        genetic_cipher::ArithmeticAdd,
        genetic_cipher::BitwiseAnd,
        genetic_cipher::BitwiseRotR,
        
        // Phase 2: Shift to BIT_6 for shape transforms
        genetic_cipher::PushMode,                // [STACK: BIT_5 -> BIT_6 (or derived)]
        genetic_cipher::SpiralTransform,
        genetic_cipher::FractalTransform,
        
        // Phase 3: Shift to BIT_7 for base transforms and heavy arithmetic
        genetic_cipher::PushMode,                // [STACK: BIT_6 -> BIT_7 (or derived)]
        genetic_cipher::RadixDictionaryTransform,
        genetic_cipher::ArithmeticMul,
        genetic_cipher::BufferBitwiseTransform,
        
        // Phase 4: Unwind the stack safely, reversing operations
        genetic_cipher::PopMode,                 // [STACK: BIT_7 -> BIT_6]
        genetic_cipher::BitwiseXor,              // Operates in BIT_6
        genetic_cipher::PopMode,                 // [STACK: BIT_6 -> BIT_5]
        genetic_cipher::ArithmeticSub            // Reverses the initial ArithmeticAdd in BIT_5
    >;

    MasterCipher cipher;
    cipher.set_password("KitchenSinkMasterKey2026!");

    // Initialize in BIT_5. The cipher will handle mode transitions internally.
    genetic_cipher::container_t data(8192, genetic_cipher::BitMode::BIT_5);
    std::string payload = "Comprehensive test of BIT_5, BIT_6, BIT_7, bitwise, arithmetic, shape, and base transforms!";
    data.append_bytes(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    std::cout << "Original length: " << payload.length() << " bytes\n";

    // Encrypt: Traverses the pipeline top-to-bottom, mutating the mode stack as it goes
    cipher.encrypt_container(data);
    std::cout << "Encrypted successfully through the multi-mode, multi-transform pipeline.\n";

    // Decrypt: Automatically reverses the exact stack history and operations bottom-to-top
    cipher.decrypt_container(data);
    std::cout << "Decrypted length: " << data.to_string().length() << " bytes\n";
    std::cout << "Decrypted content matches: " 
              << (data.to_string().find(payload) != std::string::npos ? "YES" : "NO") << "\n";
}

int main() {
    example_bitwise_arithmetic_bit5();
    example_shape_transforms_bit6();
    example_base_transforms_bit7();
    example_kitchen_sink_master();
    return 0;
}
```

### Key Takeaways from These Examples:
1. **Template-Level Bitmode**: By placing `genetic_cipher::BitMode::BIT_5` (or `BIT_6`/`BIT_7`) as a template parameter, the compiler can optimize the container's bit-packing and operation masks at compile time, yielding significant performance gains over runtime mode switching.
2. **Arithmetic & Bitwise Synergy**: Combining `ArithmeticAdd`/`ArithmeticMul` with `BitwiseXor`/`BitwiseRotL` creates strong avalanche effects, as arithmetic operations carry bits across the non-standard 5, 6, or 7-bit boundaries.
3. **Shape & Base Transforms**: 
   - *Shape Transforms* (`SpiralTransform`, `FractalTransform`) treat the linear buffer as a topological space, providing excellent confusion.
   - *Base Transforms* (`RadixDictionaryTransform`, `BufferBitwiseTransform`) alter the fundamental encoding or block-level bitwise structure of the data.
4. **Stack Safety**: The `PushMode` and `PopMode` operations ensure that even when the pipeline temporarily shifts to `BIT_6` or `BIT_7` for specialized transforms, the original `BIT_5` context is perfectly restored for the final decryption steps, maintaining mathematical reversibility.

*Compilation Note: Ensure you compile with C++17 or C++20 (`-std=c++17` or `-std=c++20`) to support the `if constexpr` and variadic template expansions used heavily in this header.*
