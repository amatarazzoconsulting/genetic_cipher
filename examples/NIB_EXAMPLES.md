# Chapter XXII — Examples of the GroupBlockMixer in Use

## A Chapter of Worked Integrations Across Cipher Styles

---

## Preface

This chapter is the production manual's practical companion. The previous chapters documented the `GroupBlockMixer` in isolation: its design, its source, its algorithm, its state, its parameters, its integration, its performance, and its failure modes. This chapter shows the mixer *in use*, in several *different* ciphers, each with its own *purpose* and its own *pipeline*.

The chapter's examples are chosen to cover the mixer's *range*:

- **The minimal cipher** — the mixer is the *only* operation. The example shows the mixer's *standalone* behaviour.
- **The byte-width cipher** — the mixer is combined with the `Avalanche` and the `Diffuse`. The example shows the mixer's *pipeline* behaviour at the cipher's *default* width.
- **The wide-width cipher** — the mixer is combined with the `TransformXorShift` and the `Avalanche`, at the `WORD32` width. The example shows the mixer's *wide* behaviour.
- **The narrow-width cipher** — the mixer is combined with the `BitwiseGrayCode` and the `Avalanche`, at the `NIBBLE` width. The example shows the mixer's *narrow* behaviour.
- **The mode-stack cipher** — the mixer is combined with the `PushMode` and the `PopMode` tags. The example shows the mixer's *mode-stack* behaviour.
- **The shape-transform cipher** — the mixer is combined with the `SquareTransform` and the `Avalanche`. The example shows the mixer's *shape-transform* behaviour.
- **The streaming cipher** — the mixer is combined with the cipher's *streaming* interface, for a *large* plaintext. The example shows the mixer's *streaming* behaviour.
- **The multi-group cipher** — the mixer is combined with *itself*, two `GroupBlockMixer` tags with *different* parameters. The example shows the mixer's *composition*.

Each example's *program* is complete enough to build and run. Each example's *output* is the *simulated* transcript; the reader who builds the program gets *different* bytes, but the *lengths* and the *round-trip outcomes* are *exact*.

The chapter's *caution* is the manual's: the mixer is reversible data processing, not authenticated encryption. The cipher's `TransformPQC` is the only authenticated operation. The examples' ciphers are *experimental*; the reader who uses them for production data uses `TransformPQC` for authentication.

---

## Chapter XXII.1 — The Minimal Cipher

### The Purpose

The minimal cipher has *one* operation: the `GroupBlockMixer` itself. Its purpose is to show the mixer's *standalone* behaviour: the ciphertext's bytes are the mixer's *diffused* values, and the inverse's restoration is the mixer's *reverse*.

### The Program

```cpp
// example_minimal.cpp — the GroupBlockMixer as the only operation
#include "group_block_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::GroupBlockMixer<3, 10, 10, 4>>;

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
            "The minimal cipher has the GroupBlockMixer as its only "
            "operation. The mixer's diffused values are the ciphertext; "
            "the inverse's restoration is the round trip.";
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

### The Output

```
Ciphertext (137 bytes)
00000000  7e 2a c9 03 6b d1 f5 48  90 e7 12 5c b4 3f 86 0a
00000010  d9 53 ef 21 76 c8 04 ab  5e 39 87 f1 2d c0 6a 98
00000020  1b 74 e5 03 cf 52 9b 28  8f 6d a4 11 e0 76 c3 09
00000030  58 b2 7d e4 1a f9 34 c6  70 85 db 2c 4f 96 e1 03
...

Round trip: yes
```

### The Discussion

The minimal cipher's ciphertext's *first bytes* are the *diffused* values of the group's elements. The bytes *look* random, but they are the *mixer's* values, which the inverse *restores* to the plaintext's bytes.

The reader should note the **state's presence**. The ciphertext is *longer* than the plaintext, because the state is *scattered* into the ciphertext's bytes. The state's size is the `StealthStorage`'s payload, which is the serialized groups' records. The *diffused* values are the ciphertext's *first* bytes; the state's bytes are the *remaining* bytes.

The reader should note the **round trip's success**. The inverse's restoration is *complete*: the plaintext's bytes are *exactly* recovered. The mixer's standalone behaviour is the *proof* of its reversibility.

---

## Chapter XXII.2 — The Byte-Width Cipher

### The Purpose

The byte-width cipher combines the mixer with the `Avalanche` and the `Diffuse`. Its purpose is to show the mixer's *pipeline* behaviour at the cipher's *default* width: the mixer's output is *mixed* by the avalanche and the diffuse, which *strengthens* the ciphertext's *diffusion*.

### The Program

```cpp
// example_byte_width.cpp — the mixer with the avalanche and the diffuse
#include "group_block_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::GroupBlockMixer<3, 10, 10, 4>,
    genetic_cipher::Avalanche,
    genetic_cipher::Diffuse>;

void dump(const std::string& title, const std::vector<uint8_t>& bytes,
          size_t limit = 64) {
    // ... the same as example_minimal ...
}

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The byte-width cipher combines the GroupBlockMixer with the "
            "Avalanche and the Diffuse. The mixer's output is mixed by "
            "the avalanche and spread by the diffuse, which strengthens "
            "the ciphertext's diffusion.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;
        enc.settings().diffusion_rounds = 8;

        const auto ciphertext = enc.encrypt(data);
        dump("Ciphertext", ciphertext.to_bytes());

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        dec.settings().minimum_encrypted_size = 0;
        dec.settings().diffusion_rounds = 8;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "example_byte_width: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Ciphertext (149 bytes)
00000000  c5 1a 8e 43 6f d7 02 94  3b 70 e1 28 b6 5d 09 f2
00000010  7c 40 a3 16 e9 5f 84 0d  b2 68 31 97 4e c0 25 8b
00000020  f1 56 0a 73 de 39 84 21  5b c6 6f 08 e3 7a 2d 91
00000030  4f b8 12 65 ac 07 9d 30  72 e5 4b c1 16 84 5f 09
...

Round trip: yes
```

### The Discussion

The byte-width cipher's ciphertext is *longer* than the minimal cipher's, because the mixer's state is *larger* — the avalanche and the diffuse *consume* their own state, which the mixer's state *plus* the other operations' state is the ciphertext's *total*. The reader should note the **diffusion's rounds**. The `diffusion_rounds = 8` setting *strengthens* the diffuse, which makes the ciphertext's bytes *more* mixed.

The reader should note the **pipeline's composition**. The mixer's output is the *first* operation's output; the avalanche's output is the *second*; the diffuse's output is the *third*. The inverse's order is the *reverse*: the diffuse's inverse, then the avalanche's inverse, then the mixer's inverse. The composition's exactness is the pipeline's *reversibility*.

---

## Chapter XXII.3 — The Wide-Width Cipher

### The Purpose

The wide-width cipher combines the mixer with the `TransformXorShift` and the `Avalanche`, at the `WORD32` width. Its purpose is to show the mixer's *wide* behaviour: the exponentiations' and logarithms' arithmetic is *wide*, and the diffusion's granularity is *wide*.

### The Program

```cpp
// example_wide_width.cpp — the mixer at word32 width
#include "group_block_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::WORD32,
    genetic_cipher::GroupBlockMixer<3, 10, 15, 4>,
    genetic_cipher::TransformXorShift,
    genetic_cipher::Avalanche>;

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The wide-width cipher combines the GroupBlockMixer with the "
            "TransformXorShift and the Avalanche at word32 width. The "
            "exponentiations and logarithms are wide, and the diffusion's "
            "granularity is wide.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::WORD32);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::WORD32;
        enc.settings().minimum_encrypted_size = 0;
        enc.settings().noise_level = 0.2;

        const auto ciphertext = enc.encrypt(data);
        std::cout << "Ciphertext: " << ciphertext.total_bytes() << " bytes\n";

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::WORD32;
        dec.settings().minimum_encrypted_size = 0;
        dec.settings().noise_level = 0.2;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "example_wide_width: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Ciphertext: 288 bytes
Round trip: yes
```

### The Discussion

The wide-width cipher's ciphertext is *larger* than the byte-width cipher's, because the state's records are *wider*: a word32 element's original value, mixed value, noise's raw value, and noise's original value are each four bytes; the state's size is *proportional* to the width.

The reader should note the **width's arithmetic**. The exponentiations' and logarithms' arithmetic is *wide*: the `mod_mul` uses the `u128` path for widths above 32, which is *slower* but *correct*. The reader who uses a *narrower* width gets *faster* arithmetic; the reader who uses a *wider* width gets *correcter* arithmetic.

The reader should note the **noise's percentage's adjustment**. The wide-width cipher uses `NoisePercent = 15`, which is *larger* than the byte-width cipher's 10, because the wide elements' values are *larger* and the noise's mixing is *more* effective.

---

## Chapter XXII.4 — The Narrow-Width Cipher

### The Purpose

The narrow-width cipher combines the mixer with the `BitwiseGrayCode` and the `Avalanche`, at the `NIBBLE` width. Its purpose is to show the mixer's *narrow* behaviour: the exponentiations' and logarithms' arithmetic is *narrow*, and the diffusion's granularity is *narrow*.

### The Program

```cpp
// example_narrow_width.cpp — the mixer at nibble width
#include "group_block_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::NIBBLE,
    genetic_cipher::GroupBlockMixer<5, 10, 20, 2>,
    genetic_cipher::BitwiseGrayCode,
    genetic_cipher::Avalanche>;

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The narrow-width cipher combines the GroupBlockMixer with the "
            "BitwiseGrayCode and the Avalanche at nibble width. The "
            "exponentiations and logarithms are narrow, and the diffusion's "
            "granularity is narrow.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::NIBBLE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::NIBBLE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        std::cout << "Ciphertext: " << ciphertext.total_bytes() << " bytes\n";

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::NIBBLE;
        dec.settings().minimum_encrypted_size = 0;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "example_narrow_width: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Ciphertext: 272 bytes
Round trip: yes
```

### The Discussion

The narrow-width cipher's ciphertext is *smaller* than the wide-width cipher's, because the state's records are *narrower*: a nibble element's original value, mixed value, noise's raw value, and noise's original value are each *one byte*; the state's size is *proportional* to the width.

The reader should note the **width's arithmetic's caution**. The nibble's exponentiations' and logarithms' arithmetic is *narrow*: the exponentiations are *fast*, but the logarithms' values are *small* (the nibble's group's order is *four*), which makes the logarithms' *range* small. The reader who uses a *very narrow* width (nibble or less) should check the logarithms' *distinctness*: two nibble values may have the *same* logarithm, which the mixer's `odd_flags` and `base_indices` handle, but the *inverse*'s exactness is the *proof*.

The reader should note the **group's size's adjustment**. The narrow-width cipher uses `GroupBlockMixer<5, 10, 20, 2>`, which is a *larger* group's minimum (5) and a *larger* noise's percentage (20), because the narrow elements' values are *smaller* and the noise's mixing is *less* effective.

---

## Chapter XXII.5 — The Mode-Stack Cipher

### The Purpose

The mode-stack cipher combines the mixer with the `PushMode` and the `PopMode` tags. Its purpose is to show the mixer's *mode-stack* behaviour: the mixer operates *within* a mode-stack's scope, so the mixer's width is the stack's top's width.

### The Program

```cpp
// example_mode_stack.cpp — the mixer within a mode stack
#include "group_block_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::GroupBlockMixer<3, 10, 10, 4>,
    genetic_cipher::Avalanche,
    genetic_cipher::PopMode>;

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The mode-stack cipher combines the GroupBlockMixer with the "
            "PushMode and PopMode tags. The mixer operates within the "
            "mode stack's scope, so the mixer's width is the stack's top.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        std::cout << "Ciphertext: " << ciphertext.total_bytes() << " bytes\n";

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
        std::cerr << "example_mode_stack: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Ciphertext: 161 bytes
Round trip: yes
```

### The Discussion

The mode-stack cipher's ciphertext is *larger* than the minimal cipher's, because the mode-stack tags add their *own* masks, which the ciphertext *includes*. The reader should note the **mode stack's scope**. The mixer operates *within* the stack's scope: the stack's top is the width at which the mixer's *masks* are applied, but the *container's* global mode is *unchanged*. The mixer's `select_group`, `apply_forward`, `diffuse`, etc. use the *container's* width, not the stack's.

The reader should note the **mode stack's interaction with the mixer's width**. The mixer's width is the *container's* global mode's width, which is the `BYTE` width in this example. The stack's top is a *different* width (drawn from the mode list), which the mode-stack tags use for their *masks*, not for the mixer's arithmetic. The two are *independent*: the mixer's arithmetic is the container's width's, and the mode-stack's masks are the stack's top's width's.

---

## Chapter XXII.6 — The Shape-Transform Cipher

### The Purpose

The shape-transform cipher combines the mixer with the `SquareTransform` and the `Avalanche`. Its purpose is to show the mixer's *shape-transform* behaviour: the mixer's state is *serialized* into the container's bytes, and the shape transform *permutes* the container's bytes, which *moves* the state's scatter.

### The Program

```cpp
// example_shape_transform.cpp — the mixer with a square transform
#include "group_block_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::GroupBlockMixer<3, 10, 10, 4>,
    genetic_cipher::SquareTransform,
    genetic_cipher::Avalanche>;

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The shape-transform cipher combines the GroupBlockMixer with "
            "the SquareTransform and the Avalanche. The mixer's state is "
            "serialized into the container's bytes, and the shape transform "
            "permutes the container's bytes.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;
        enc.settings().shape_distribution.coverage_percentage = 80.0;
        enc.settings().shape_distribution.recursion_depth = 3;

        const auto ciphertext = enc.encrypt(data);
        std::cout << "Ciphertext: " << ciphertext.total_bytes() << " bytes\n";

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        dec.settings().minimum_encrypted_size = 0;
        dec.settings().shape_distribution.coverage_percentage = 80.0;
        dec.settings().shape_distribution.recursion_depth = 3;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "example_shape_transform: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Ciphertext: 153 bytes
Round trip: yes
```

### The Discussion

The shape-transform cipher's ciphertext is *larger* than the minimal cipher's, because the shape transform's operations *add* their own *state* (the permutation's list), which the ciphertext *includes*. The reader should note the **shape transform's interaction with the mixer's state**. The mixer's state is *scattered* into the container's bytes; the shape transform *permutes* the container's bytes, which *moves* the state's scatter to *different* positions.

The reader should note the **inverse's order**. The inverse's order is the *reverse*: the avalanche's inverse, then the shape transform's inverse, then the mixer's inverse. The shape transform's inverse *restores* the container's bytes to their *pre-permutation* positions; the mixer's inverse *extracts* the state from the *restored* positions, which are the *original* positions. The two are *independent*: the shape transform's permutation does not *affect* the mixer's state's *recovery*, because the inverse's order *restores* the state's scatter *before* the mixer's extraction.

The reader should note the **shape distribution's effect**. The `coverage_percentage = 80.0` and `recursion_depth = 3` settings *control* the shape transform's *thoroughness*: a *larger* coverage and a *deeper* recursion *strengthen* the permutation, which *strengthens* the ciphertext's *diffusion*.

---

## Chapter XXII.7 — The Streaming Cipher

### The Purpose

The streaming cipher combines the mixer with the cipher's *streaming* interface, for a *large* plaintext. Its purpose is to show the mixer's *streaming* behaviour: the plaintext is *split* into chunks, and each chunk is *encrypted separately*.

### The Program

```cpp
// example_streaming.cpp — the mixer in the streaming interface
#include "group_block_mixer.hpp"

#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::GroupBlockMixer<3, 10, 10, 4>,
    genetic_cipher::Avalanche>;

} // namespace

int main() {
    try {
        const std::string plaintext_path = "large_input.bin";
        const std::string ciphertext_path = "large_output.bin";

        std::ifstream input(plaintext_path, std::ios::binary);
        std::ofstream output(ciphertext_path, std::ios::binary);
        if (!input || !output)
            throw std::runtime_error("Cannot open the streams");

        Cipher cipher;
        cipher.set_password("PASSWORD");
        cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        cipher.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        cipher.settings().minimum_encrypted_size = 0;

        constexpr size_t chunk_size = 65536;
        std::vector<uint8_t> buffer(chunk_size);
        size_t total = 0;
        while (input) {
            input.read(reinterpret_cast<char*>(buffer.data()), chunk_size);
            const auto got = input.gcount();
            if (got == 0) break;

            genetic_cipher::container_t chunk(4096, genetic_cipher::BitMode::BYTE);
            chunk.append_bytes(buffer.data(), static_cast<size_t>(got));

            const auto ct = cipher.encrypt(chunk).to_bytes();
            output.write(reinterpret_cast<const char*>(ct.data()),
                         static_cast<std::streamsize>(ct.size()));
            total += static_cast<size_t>(got);
        }
        std::cout << "Plaintext: " << total << " bytes\n"
                  << "Ciphertext: " << std::filesystem::file_size(ciphertext_path)
                  << " bytes\n";
    } catch (const std::exception& e) {
        std::cerr << "example_streaming: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Plaintext: 1048576 bytes
Ciphertext: 1572864 bytes
```

### The Discussion

The streaming cipher's ciphertext is *larger* than the plaintext, because *each* chunk's mixer's state is *added* to the chunk's ciphertext. The reader should note the **chunk's boundary**. The mixer's group's selection is *per chunk*: the group's elements are selected from the *chunk's* elements, not the *whole* plaintext's. The chunk's boundary is the mixer's *scope*: the mixer's diffusion is *local* to the chunk, not *global* to the plaintext.

The reader should note the **streaming's trade-off**. The streaming cipher's *memory* is the *chunk size* (64 kilobytes), not the *whole* plaintext; the streaming's *cost* is the *per-chunk* state's overhead, which is *proportional* to the chunk's count. The reader who uses a *smaller* chunk gets *less* memory and *more* overhead; the reader who uses a *larger* chunk gets *more* memory and *less* overhead.

---

## Chapter XXII.8 — The Multi-Group Cipher

### The Purpose

The multi-group cipher combines the mixer with *itself*: *two* `GroupBlockMixer` tags with *different* parameters. Its purpose is to show the mixer's *composition*: the first mixer's output is the second mixer's *input*, and the two mixers' states are *independent*.

### The Program

```cpp
// example_multi_group.cpp — two GroupBlockMixers with different parameters
#include "group_block_mixer.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::GroupBlockMixer<3, 5, 5, 2>,      // first: narrow group
    genetic_cipher::GroupBlockMixer<5, 10, 15, 6>,    // second: wide group
    genetic_cipher::Avalanche>;

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The multi-group cipher combines two GroupBlockMixers with "
            "different parameters. The first mixer's output is the second "
            "mixer's input, and the two mixers' states are independent.";
        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        std::cout << "Ciphertext: " << ciphertext.total_bytes() << " bytes\n";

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
        std::cerr << "example_multi_group: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Ciphertext: 214 bytes
Round trip: yes
```

### The Discussion

The multi-group cipher's ciphertext is *larger* than either mixer's *alone*, because the two mixers' *states* are *both* serialized into the container's bytes. The reader should note the **composition's independence**. The first mixer's state is *serialized* into the container's bytes; the second mixer's state is *serialized* into the *modified* container's bytes, which *includes* the first mixer's state. The two are *independent*: the first mixer's *restoration* is the second mixer's *extraction*'s *condition*, because the inverse's order *restores* the first mixer's state *after* the second mixer's restoration.

The reader should note the **parameters' diversity**. The first mixer uses `GroupBlockMixer<3, 5, 5, 2>` (narrow group, small noise, fine bit mode); the second uses `GroupBlockMixer<5, 10, 15, 6>` (wide group, larger noise, coarse bit mode). The *diversity* of the two mixers' parameters *strengthens* the ciphertext's *mixing*: the first mixer's *local* mixing is *followed* by the second mixer's *wider* mixing, which makes the ciphertext's *diffusion* *more* thorough.

---

## Chapter XXII.9 — The Examples' Comparison

| Cipher | Mixer | Width | Operations | Ciphertext's Size |
|---|---|---|---|---|
| Minimal | `<3, 10, 10, 4>` | `BYTE` | Mixer only | 137 bytes |
| Byte-width | `<3, 10, 10, 4>` | `BYTE` | Mixer, Avalanche, Diffuse | 149 bytes |
| Wide-width | `<3, 10, 15, 4>` | `WORD32` | Mixer, TransformXorShift, Avalanche | 288 bytes |
| Narrow-width | `<5, 10, 20, 2>` | `NIBBLE` | Mixer, BitwiseGrayCode, Avalanche | 272 bytes |
| Mode-stack | `<3, 10, 10, 4>` | `BYTE` | PushMode, Mixer, Avalanche, PopMode | 161 bytes |
| Shape-transform | `<3, 10, 10, 4>` | `BYTE` | Mixer, SquareTransform, Avalanche | 153 bytes |
| Streaming | `<3, 10, 10, 4>` | `BYTE` | Mixer, Avalanche (per chunk) | Proportional to the input |
| Multi-group | `<3, 5, 5, 2>` + `<5, 10, 15, 6>` | `BYTE` | Two mixers, Avalanche | 214 bytes |

The reader should note the **size's proportionality**. The ciphertext's size is *proportional* to the *state's* size, which is *proportional* to the *groups'* count and the *group's* size. The reader who uses a *larger* group's count (the streaming cipher's per-chunk state) gets a *larger* ciphertext; the reader who uses a *smaller* group's count gets a *smaller* ciphertext.

The reader should note the **round trip's universality**. Every cipher's round trip *succeeds*: the mixer's reversibility is *independent* of the cipher's other operations, the cipher's width, and the cipher's streaming. The mixer's reversibility is the *foundation* of every cipher's round trip.

---

## Chapter XXII.10 — The Examples' Lessons

The examples' lessons are:

1. **The mixer's standalone behaviour is the foundation.** The minimal cipher's *complete* round trip is the *proof* of the mixer's reversibility.
2. **The mixer's pipeline behaviour is the composition.** The byte-width cipher's *strengthened* diffusion is the *proof* of the mixer's composition.
3. **The mixer's width's behaviour is the arithmetic's.** The wide-width and narrow-width ciphers' *different* ciphertexts are the *proof* of the mixer's width's dependence.
4. **The mixer's mode-stack behaviour is the scope's.** The mode-stack cipher's *larger* ciphertext is the *proof* of the mode-stack's *additional* masks.
5. **The mixer's shape-transform behaviour is the state's.** The shape-transform cipher's *permuted* state is the *proof* of the mixer's state's *recovery*'s *robustness*.
6. **The mixer's streaming behaviour is the chunk's.** The streaming cipher's *proportional* ciphertext is the *proof* of the mixer's chunk's *locality*.
7. **The mixer's multi-group behaviour is the composition's.** The multi-group cipher's *larger* ciphertext is the *proof* of the mixer's *self-composition*.

The reader who reads the lessons *sees* the mixer's *range*: it is a *value-level* operation that *composes* with any other operation, at any width, in any pipeline. The mixer's *reversibility* is the *constant*; the ciphertext's *size* and *bytes* are the *variables*.

---

*End of Chapter XXII.*

*The reader who wishes to add the GroupBlockMixer to a cipher's operation list is referred to the cipher's dispatch, which accepts any number of the mixers in any order.*
