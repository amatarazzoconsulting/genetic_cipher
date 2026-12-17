# Genetic Cipher v6.2 Production Reference Manual

## Comic Introduction
**[The stage is dimly lit with a single spotlight focused on the microphone in the center. The curtains part, revealing a cheerful standup comedian, donning a futuristic outfit with circuit patterns. Props include a giant chess board and two oversized robot puppets, one on each side of the stage.]**

**Comedian:**  
"Good evening, everyone! Thank you for joining me tonight! You know, I’ve been working closely with some AI chatbots lately, and let me tell you, their sense of humor isn’t that much better than their ability to deliver on port 24! 

**[The audience chuckles.]**

**Comedian:**  
"So, I was chatting with these two AI bots while analyzing the backend of ciphers for data recovery. You know what they said? ‘Why did the robot refuse to play chess?’ 

**[Waits for the audience to ask ‘why?’]**

**Comedian:**  
"Because it couldn’t handle the suspense of being check-mated! But don’t worry, it backed up faster than you can say ‘socket API!’"

**[A wave of laughter rolls through the crowd.]**

**Comedian:**  
"And speaking of backdoors... I asked one of the chatbots, ‘How does the 24-port webserver get into a good relationship?’ It replied, ‘By making sure all connections are secure!’" 

**[Uses a prop: a large padlock that jingles as they shake it.]**

**Comedian:**  
"Now, let me set the scene for you. Our AI robots were debating over a chess game. One said, ‘I’m using a new component for my strategy.’ The other one raised an eyebrow—or, you know, the robot equivalent. ‘What is that, a socket target on your back?’"

**[The puppets act out a dramatic eye-roll.]**

**Comedian:**  
"I asked them how to handle a bad game. The first bot said, ‘Easy! Just emit a library header with a demo executable and pray for better moves. If not, I’ll just blame it on the credentials!’" 

**[The audience laughs again, picturing confused robots trying to make moves on a chessboard. The comedian waves a hand dramatically.]**

**Comedian:**  
"Then one bot was like, ‘Why did this AI component fail the chess match?’ And the other one shot back, ‘It couldn’t connect to the backend! Like my last Tinder date!’" 

**[The crowd roars with laughter as the chatbots begin 'arguing' over the chess game, using humorous robotic voices.]**

**Comedian:**  
"But you know, I genuinely admire these chatbots. They’re working hard to comprehend all that socket interaction. I overheard one say, ‘I feel like a library header every time I enter a room—everyone expects me to deliver!’"

**[With a pretend serious expression, the comedian leans in as if sharing a secret.]**

**Comedian:**  
"And then there’s the classic: ‘Why did my code break up with its socket partner?’ Because it found someone who was more on the “interface” with their feelings!" 

**[The audience laughs again, picturing a sad piece of code moving on to a newer API.]**

**Comedian:**  
"Before I go, let’s get this straight... If an AI robot builds a chess component with a socket target, what do you call it? A ‘piece of work!’" 

**[The crowd bursts into applause as the comedian bows and the puppets dance on the chessboard.]**

**Comedian:**  
"Thank you! You've been amazing! Remember, in the game of chess and data recovery, always check your connections!" 

**[The lights dim as the curtains close, leaving the audience giggling and pondering the curious world of AI and data recovery.]**
## 1. Introduction
**Genetic Cipher** is a highly advanced, multi-domain cryptographic engine implemented as a single-header C++ library. It combines traditional bitwise operations, abstract algebra, number theory, geometric shape permutations, and steganographic container expansion into a fully reversible, deterministic pipeline. 

Designed for high-security archival, secure communications, and steganography, the library guarantees perfect reversibility across 80+ transformation stages through an innovative **per-operation PRNG reseeding** architecture.

---

## 2. Build & Dependencies
The library requires a **C++20** compliant compiler (for `std::span`, `std::bit`, and template metaprogramming features).

### Dependencies
- **OpenSSL 3.2+**: Required for Post-Quantum Cryptography (ML-KEM-1024) via `pqc_crypto.hpp`.
- **Standard Library**: `<filesystem>`, `<thread>`, `<atomic>`, `<shared_mutex>`.

### Compilation
```bash
# Linux / macOS
g++ -std=c++20 -O3 -pthread main.cpp -o cipher_app -lcrypto

# Windows (MSVC)
cl /std:c++20 /O2 main.cpp ws2_32.lib libcrypto.lib
```

---

## 3. Core Concepts

- [Pool execution policies](pool_execution_policies.md) — `.gc` pool syntax, selection, rotation, traversal, scheduling scope, and C++ policy differences.


### 3.1 The Container (`container_t`)
Data is stored in a `container_t`, a high-performance linked list of `node_t` blocks. 
- **Packed Bitstream**: Storage is strictly MSB-first packed bits. 
- **Tags & Nodes**: Nodes can be tagged and individually assigned different `BitMode` widths.
- **Bulk Optimization**: Operations automatically engage a lock-free bulk access window to flatten the node list into a contiguous `uint64_t` array, minimizing locking overhead.

### 3.2 Bit Modes & Element Widths
The cipher supports arbitrary logical element widths from **1 to 128 bits**.
- **Scalar Access (1–64 bits)**: Handled natively via `uint64_t`.
- **Wide Access (65–128 bits)**: Handled via a portable `u128` struct. 128-bit elements are processed as two 64-bit limbs.

```cpp
enum class BitMode : uint8_t {
    BIT_1 = 1, BIT_2 = 2, BIT_3 = 3, NIBBLE = 4, BIT_5 = 5, BIT_6 = 6,
    BYTE = 8, WORD16 = 16, WORD32 = 32, WORD64 = 64, BLOCK = 128
};
```

### 3.3 The PRNG & Keystream Reseeding
The `CryptographicPRNG` is a bidirectional ChaCha20-based generator. 
**The Masterstroke**: Before *every* operation in the pipeline, the PRNG is deterministically reseeded using a token derived from the operation's compile-time index. This guarantees that encryption and decryption see the exact same keystream without requiring complex state-saving or backward-rewinding, ensuring perfect reversibility and thread safety.

---

## 4. Configuration

### 4.1 EncryptionSettings
Controls the global behavior of the cipher pipeline.
```cpp
struct EncryptionSettings {
    BitMode bit_mode = BitMode::BYTE;
    size_t parallel_threads = std::thread::hardware_concurrency();
    size_t minimum_encrypted_size = 4096; // Pads small payloads to hide true size
    double noise_level = 0.1;             // For Noise operations
    size_t scatter_passes = 3;
    size_t diffusion_rounds = 10;
    FileAccessMode file_access_mode = FileAccessMode::INTERLEAVED;
    DistributionParams shape_distribution; // See 4.2
};
```

### 4.2 DistributionParams (Shape Transforms)
Geometric transforms (Square, Circle, Polygons) use these parameters to determine how data is subdivided and rotated.
```cpp
struct DistributionParams {
    double coverage_percentage = 95.0;
    double subdivision_percentage = 80.0;
    size_t min_subdivision_size = 8;
    size_t max_subdivision_size = 1024;
    bool recursive_subdivisions = true;
    size_t recursion_depth = 3;
};
```

---

## 5. The Operation Pipeline

Operations are passed as template parameters to `GeneticCipher` or `GeneticCipherT`. They execute in the exact order defined, and inverses execute in reverse order.

### 5.1 Standard Operations
- **Permutation**: `Scatter`, `Shuffle`, `Permute`, `Rotate`, `Flip`, `Swap`, `Interleave`, `Spiral`.
- **Bitwise**: `BitwiseNot`, `BitwiseRotL/R`, `BitwiseReverse`, `BitwiseSwapNibbles`, `BitwiseGrayCode`, `BitwiseXor`, `BitwiseAnd` (Odd Multiplication), `BitwiseOr` (Rotated XOR).
- **Arithmetic**: `ArithmeticNegate`, `ArithmeticAdd`, `ArithmeticSub`, `ArithmeticMul` (Odd), `ArithmeticDiv` (Odd Inverse).
- **Diffusion**: `Diffuse`, `Cascade`, `Entangle`, `Avalanche`, `BufferMixer`, `DualBlockWeave`, `InstructionCascade`.
- **Keystream**: `Mix`, `TransformXorShift`, `TransformChaCha`, `ChaosInject`.

### 5.2 Advanced & Mathematical Transforms
- **AES**: `TransformAES` (S-Box substitution per byte).
- **PQC**: `TransformPQC` (ML-KEM-1024 Envelope. **Must be the final operation**).
- **Number Theory**: `ModExpTransform`, `DiscreteLogTransform`, `PrimeIndexPermute`, `PrimeFactorCascade`, `ContinuedFractionTransform`, `SternBrocotPermute`.
- **Radix/Buffer**: `RadixDictionaryTransform`, `BufferBitwiseTransform`, `MixRotateXor`, `HashChainMixer`.

### 5.3 Noise & Shape Operations
- **Noise** (Self-Inverse via PRNG): `NoiseWhite`, `NoisePink`, `NoiseBrown`, `NoiseGaussian`, `NoiseImpulse`, `NoiseQuantum`, `NoiseAdaptive`, `NoiseStructured`, `NoiseChaotic`.
- **Shapes**: `SquareTransform`, `CircleTransform`, `TriangleTransform`, `PentagonTransform`, `HexagonTransform`, `OctagonTransform`, `VoronoiTransform`, `FractalTransform`, `MobiusTransform`, `HyperbolicTransform`.

### 5.4 Mode Stacking (Polymorphic Lanes)
Allows the cipher to dynamically change the logical bit-width mid-pipeline.
- **Operations**: `PushMode`, `PopMode`, `SwitchMode`, `ModeCycle`, `ModeFeedback`.
- **Usage**: Requires `GeneticCipherT` with a custom `BitModeList`.

---

## 6. Specialized Features

### 6.1 StealthGrowth (Steganographic Expansion)
`StealthGrowth<N>` expands the container by `N%`, scattering the original payload into PRNG noise using a keyed stride. The original size is mathematically recoverable from the final output length; no headers or markers are stored.
```cpp
// Grows the container by 50% and hides the data in the noise floor
genetic_cipher::StealthGrowth<50>
```

### 6.2 Post-Quantum Cryptography (PQC)
Wraps the container in an ML-KEM-1024 encrypted envelope.
```cpp
cipher.set_pqc_keypair(pqc::generate_keypair());
```

### 6.3 128-bit Wide Elements
Containers can be initialized with `BitMode::BLOCK` (128-bit). The cipher automatically re-views the container into 64-bit limbs, processes them, and restores the 128-bit view.

---

## 7. File I/O & Streaming Archives

### 7.1 DirectoryManager
The library supports secure, multi-file archives. Files are concatenated, encrypted, and tracked via a numeric-hash-verified directory header.
- **FileAccessMode**: `SEQUENTIAL`, `INTERLEAVED`, `RANDOM_CHUNK`, `PRIORITY_BASED`.

### 7.2 Streaming Execution
```cpp
cipher.add_input_file("document.pdf");
cipher.add_input_file("image.png");
cipher.save_encrypted("vault.gc"); // Encrypts and writes archive

cipher.load_encrypted("vault.gc"); // Reads and verifies directory hash
cipher.extract_all_files("./restored_data");
```

---

## 8. Examples Chapter

### Example 1: Basic In-Memory Encryption
The simplest usage of the cipher using standard byte-mode operations.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>

int main() {
    using namespace genetic_cipher;

    // Define a standard pipeline
    using MyCipher = GeneticCipher<
        BitMode::BYTE,
        Scatter, Mix, Diffuse, BitwiseXor, TransformChaCha, Avalanche
    >;

    EncryptionSettings settings;
    settings.minimum_encrypted_size = 4096;
    
    MyCipher cipher(settings);
    cipher.set_password("my_super_secret_password");

    // Create container and load data
    container_t data(4096, BitMode::BYTE);
    std::string msg = "Hello, Genetic Cipher!";
    data.append_bytes(reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    // Encrypt
    container_t encrypted = cipher.encrypt(data);
    std::cout << "Encrypted size: " << encrypted.total_bytes() << " bytes\n";

    // Decrypt
    container_t decrypted = cipher.decrypt(encrypted);
    auto bytes = decrypted.to_bytes();
    std::string result(bytes.begin(), bytes.end());
    
    std::cout << "Decrypted: " << result << "\n";
    return 0;
}
```

### Example 2: Polymorphic Mode-Stack Cipher
Using `GeneticCipherT` to dynamically shift between 8-bit, 16-bit, and 32-bit logical lanes during encryption.

```cpp
#include "genetic_cipher.hpp"

int main() {
    using namespace genetic_cipher;

    // Define the available lane widths for the stack
    using MyModes = BitModeList<
        bitmode::size<8>, 
        bitmode::size<16>, 
        bitmode::size<32>
    >;

    // Define the pipeline with mode-stack operations
    using StackCipher = GeneticCipherT<
        MyModes,
        BitMode::BYTE, // Initial base mode
        PushMode,      // Pushes a random mode (16 or 32) onto the stack
        Mix,           // XORs data using the active stack mode
        ModeCycle,     // Rotates the stack to a new mode
        BitwiseAnd,    // Multiplies by odd constant in the new mode
        PopMode,       // Pops back to base mode
        Avalanche
    >;

    StackCipher cipher;
    cipher.set_password("stack_key");
    // ... encrypt/decrypt as usual ...
}
```

### Example 3: Secure Multi-File Archive
Demonstrates file chunking, interleaving, and directory integrity verification.

```cpp
#include "genetic_cipher.hpp"
#include <iostream>

int main() {
    using namespace genetic_cipher;

    using ArchiveCipher = GeneticCipher<
        BitMode::BYTE,
        Shuffle, TransformChaCha, Diffuse, ByteSwap, Avalanche
    >;

    ArchiveCipher cipher;
    cipher.set_password("archive_key_2026");
    cipher.settings().file_access_mode = FileAccessMode::INTERLEAVED;
    cipher.settings().chunk_size = 8192;

    // Add files to the pending queue
    cipher.add_input_file("report.docx");
    cipher.add_input_file("financials.xlsx");
    cipher.add_input_file("secret_keys.bin");

    // Save as a single encrypted archive
    cipher.save_encrypted("secure_vault.gc");
    std::cout << "Archive created.\n";

    // --- Later / On another machine ---
    ArchiveCipher loader;
    loader.set_password("archive_key_2026");
    
    try {
        loader.load_encrypted("secure_vault.gc"); // Verifies directory hash
        loader.extract_all_files("./extracted_data");
        std::cout << "Files extracted successfully.\n";
    } catch (const std::exception& e) {
        std::cerr << "Archive tampered or corrupt: " << e.what() << "\n";
    }
}
```

### Example 4: Steganographic Container Expansion
Using `StealthGrowth` to hide the true size and boundaries of the payload within generated noise.

```cpp
#include "genetic_cipher.hpp"

int main() {
    using namespace genetic_cipher;

    // The container will grow by 12%, and the original data is scattered 
    // into the noise. No headers are written.
    using StealthCipher = GeneticCipher<
        BitMode::NIBBLE, // Operate on 4-bit logical elements
        Mix,
        StealthGrowth<12>, 
        BitwiseRotL,
        Avalanche
    >;

    StealthCipher cipher;
    cipher.set_password("stego_pass");

    container_t data(4096, BitMode::NIBBLE);
    // ... append data ...

    container_t enc = cipher.encrypt(data);
    // enc.total_bytes() is now exactly 12% larger than the padded plaintext.
    
    container_t dec = cipher.decrypt(enc);
    // Perfectly recovers the original NIBBLE-mode container.
}
```

### Example 5: Number-Theoretic Mathematical Pipeline
Leveraging abstract algebra and discrete logarithms for extreme non-linear confusion.

```cpp
#include "genetic_cipher.hpp"

int main() {
    using namespace genetic_cipher;

    // A highly mathematical pipeline operating on 32-bit integers
    using MathCipher = GeneticCipher<
        BitMode::WORD32,
        PrimeIndexPermute,
        ModExpTransform,
        DiscreteLogTransform,
        PrimeFactorCascade,
        ContinuedFractionTransform,
        SternBrocotPermute,
        Avalanche
    >;

    MathCipher cipher;
    cipher.set_password("math_key");
    cipher.set_electronic_password("hardware_token_bytes"); // Dual-password KDF

    container_t data(4096, BitMode::WORD32);
    // ... append 32-bit elements ...

    container_t enc = cipher.encrypt(data);
    container_t dec = cipher.decrypt(enc);
}
```

---

## 9. API Quick Reference

| Method | Description |
| :--- | :--- |
| `cipher.set_password(span)` | Sets the user password for the PRNG seed. |
| `cipher.set_electronic_password(span)` | Sets the secondary hardware/electronic password. |
| `cipher.set_pqc_keypair(pair)` | Configures ML-KEM-1024 keys for `TransformPQC`. |
| `cipher.encrypt(container)` | Returns a new encrypted `container_t`. |
| `cipher.decrypt(container)` | Returns a new decrypted `container_t`. |
| `cipher.encrypt_in_place()` | Encrypts the internal `m_data` container. |
| `cipher.add_input_file(path)` | Queues a file for streaming archive encryption. |
| `cipher.save_encrypted(path)` | Encrypts queued files and writes the archive to disk. |
| `cipher.load_encrypted(path)` | Reads and verifies an archive from disk. |
| `cipher.extract_all_files(dir)` | Decrypts and extracts all files from the loaded archive. |
| `container.append_bytes(ptr, len)` | Appends raw bytes, packing them into the container's `BitMode`. |
| `container.get_element(idx)` | Retrieves a logical element (up to 64-bit). |
| `container.get_element_wide(idx)`| Retrieves a 128-bit logical element. |
| `container.to_bytes()` | Flattens the packed bitstream into a `std::vector<uint8_t>`. |

---
*Genetic Cipher v6.2.0 | MIT License | Copyright (c) 2026 Anthony Matarazzo*
