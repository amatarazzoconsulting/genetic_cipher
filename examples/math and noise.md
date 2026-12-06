#Math and Noise 


Here is an introduction and technical breakdown for the example program. This text is ideal for a `README.md` file, a technical whitepaper, or the header comments of the source file itself.

***

# Advanced Genetic Cipher: Polymorphic Pipelines & Number-Theoretic Transforms

## Overview
This example program serves as a comprehensive stress-test and demonstration of the `genetic_cipher` library's most advanced capabilities. It moves beyond standard bitwise and permutation operations to showcase **number-theoretic mathematical transforms**, **steganographic container expansion**, **statistical noise injection**, and **dynamic dimensional shifting** via the mode stack.

By encrypting a known, recognizable payload and verifying the exact round-trip decryption, this program proves that even the most complex, non-linear mathematical operations can be chained together reversibly when governed by the library's deterministic keystream architecture.

## The Test Payload
To provide a clear visual and logical verification of the cipher's integrity, the program uses the iconic opening paragraph of **H.G. Wells' *The War of the Worlds*** (1898). 

> *"No one would have believed in the last years of the nineteenth century that this world was being watched keenly and closely by intelligences greater than man's..."*

Using public domain text allows developers to visually confirm that the high-entropy hexadecimal output successfully collapses back into perfectly readable, uncorrupted English prose upon decryption.

## Key Architectural Features Demonstrated

### 1. Number-Theoretic Transforms
The example introduces a suite of advanced mathematical operations that operate on the elements as numbers within specific algebraic structures:
*   **`ModExpTransform`**: Modular exponentiation.
*   **`DiscreteLogTransform`**: Discrete logarithm mapping.
*   **`PrimeIndexPermute` & `PrimeFactorCascade`**: Permutations driven by the prime factorization of element indices and values.
*   **`ContinuedFractionTransform` & `SternBrocotPermute`**: Transforms leveraging rational number approximations and the Stern-Brocot tree.

### 2. Steganographic Expansion (`StealthGrowth<N>`)
Rather than simply padding a container to a fixed block size, `StealthGrowth` dynamically expands the logical size of the container by a specified percentage (e.g., `StealthGrowth<12>` grows the container by 12%). It then scatters the original plaintext into the newly generated PRNG noise floor, effectively hiding the data's original boundaries and length within a larger, seemingly random dataset.

### 3. Dynamic Dimensional Shifting (Mode Stacking)
The library's `BitModeList` and mode stack operations (`PushMode`, `ModeCycle`, `PopMode`) allow the cipher to change its logical element width *mid-pipeline*. An operation might process data as 3-bit elements, then shift to 32-bit elements, and finally to 64-bit elements, twisting the data through multiple topological spaces before returning to the base mode.

---

## Breakdown of the Four Scenarios

The `main()` function defines four distinct `GeneticCipher` configurations, each testing a different combination of the library's features:

### Example 1: The Baseline Mathematical Set
*   **Configuration**: `BitMode::BYTE` (8-bit elements).
*   **Pipeline**: Chains six heavy mathematical transforms (`ModExp`, `DiscreteLog`, `PrimeIndex`, `PrimeFactor`, `ContinuedFraction`, `SternBrocot`).
*   **Purpose**: Proves that complex, non-linear number-theoretic operations can be perfectly inverted without data loss when operating on standard byte-aligned elements.

### Example 2: Sub-Byte Modes & Steganographic Growth
*   **Configuration**: `BitMode::NIBBLE` (4-bit elements).
*   **Pipeline**: Combines the mathematical transforms with `StealthGrowth<12>`.
*   **Purpose**: Demonstrates that the mathematical transforms respect the `element_mask` of sub-byte widths (4 bits). It also proves that the container can seamlessly expand by 12% and hide the original data in noise, while still allowing the exact original payload to be extracted and mathematically reversed.

### Example 3: Wide Modes, Statistical Noise, & Interleaving
*   **Configuration**: `BitMode::WORD16` (16-bit elements).
*   **Pipeline**: Injects `NoiseGaussian` (statistical bit-flipping based on a normal distribution) and `Interleave` (spatial rearrangement) between the mathematical transforms, alongside `StealthGrowth<8>`.
*   **Purpose**: Shows how the cipher handles 16-bit logical lanes. It proves that probabilistic noise injection and spatial interleaving do not break the reversibility of the underlying mathematical transforms, provided the keystream remains deterministic.

### Example 4: The Ultimate Polymorphic Pipeline
*   **Configuration**: Custom `BitModeList` (3, 4, 5, 8, 16, 32, 64 bits).
*   **Pipeline**: Uses `PushMode` and `ModeCycle` to dynamically shift the element width during execution, applies the mathematical transforms across these shifting dimensions, and finishes with `PopMode` and `StealthGrowth<6>`.
*   **Purpose**: The ultimate stress test. It demonstrates "polymorphic encryption," where the data is continuously re-interpreted through different bit-width lenses. The mathematical transforms are applied to 3-bit elements, then 64-bit elements, etc., creating an incredibly dense avalanche effect that is still perfectly reversible.

---

## Verification Methodology

The `run_example<Cipher>` template function automates the verification process for each scenario:
1.  **Ingestion**: The plaintext is loaded into a `container_t` using the specified `BitMode`.
2.  **Encryption & Dump**: The data is encrypted, converted to a raw byte array, and passed to the `dump()` function. This outputs a standard `hexdump -C` style table, allowing the user to visually verify that the ciphertext exhibits maximum entropy (no recognizable ASCII patterns, even in the padded/stealth-grown regions).
3.  **Decryption & Assertion**: The ciphertext is decrypted. The program extracts the exact length of the original plaintext and performs a strict string comparison (`result != plaintext`). 
4.  **Result**: If the cipher fails to perfectly invert *any* of the mathematical, noise, or mode-stack operations, the program throws a `std::runtime_error`. A successful run prints `round_trip=PASS`.
5.  
```cpp
#include "genetic_cipher.hpp"
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>
#include <stdexcept>

using namespace genetic_cipher;

static const std::string plaintext =
"No one would have believed in the last years of the nineteenth century that this world was being watched keenly and closely by intelligences greater than man's and yet as mortal as his own; that as men busied themselves about their various concerns they were scrutinised and studied, perhaps almost as narrowly as a man with a microscope might scrutinise the transient creatures that swarm and multiply in a drop of water. With infinite complacency men went to and fro over this globe about their little affairs, serene in their assurance of their empire over matter. It is possible that the infusoria under the microscope do the same.";

static std::vector<uint8_t> bytes_of(const container_t& c) {
    std::vector<uint8_t> out(c.total_bytes());
    for (size_t i = 0; i < out.size(); ++i) out[i] = c.get_byte(i);
    return out;
}

static void dump(const std::string& label, const std::vector<uint8_t>& data) {
    std::cout << "=== " << label << " ===\n";
    std::cout << "bytes=" << data.size() << "\n";
    for (size_t i = 0; i < data.size(); i += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << i << "  ";
        for (size_t j = 0; j < 16; ++j) {
            if (i + j < data.size()) std::cout << std::setw(2) << unsigned(data[i+j]) << ' ';
            else std::cout << "   ";
        }
        std::cout << " |";
        for (size_t j = 0; j < 16 && i + j < data.size(); ++j) {
            unsigned char ch = data[i+j];
            std::cout << (ch >= 32 && ch <= 126 ? char(ch) : '.');
        }
        std::cout << "|\n";
    }
    std::cout << std::dec;
}

template<class Cipher>
static void run_example(const std::string& label, BitMode mode, double noise_level = 0.12) {
    EncryptionSettings settings;
    settings.bit_mode = mode;
    settings.minimum_encrypted_size = 0;
    settings.noise_level = noise_level;
    settings.container_chunk_size = 4096;

    Cipher cipher(settings);
    cipher.set_password("book-demo-password-2026");

    container_t input(settings.container_chunk_size, mode);
    input.append_bytes(reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size());

    container_t encrypted = cipher.encrypt(input);
    auto ciphertext = bytes_of(encrypted);
    dump(label, ciphertext);

    container_t recovered = cipher.decrypt(encrypted);
    auto decoded = bytes_of(recovered);
    std::string result(decoded.begin(), decoded.begin() + static_cast<std::ptrdiff_t>(plaintext.size()));
    if (result != plaintext) throw std::runtime_error(label + ": round-trip mismatch");
    std::cout << "round_trip=PASS\n\n";
}

int main() {
    try {
        using MathSet = GeneticCipher<BitMode::BYTE,
            ModExpTransform, DiscreteLogTransform, PrimeIndexPermute,
            PrimeFactorCascade, ContinuedFractionTransform, SternBrocotPermute>;
        using MathStealth = GeneticCipher<BitMode::NIBBLE,
            ModExpTransform, PrimeIndexPermute, PrimeFactorCascade,
            ContinuedFractionTransform, SternBrocotPermute, StealthGrowth<12>>;
        using NoiseInterleave = GeneticCipher<BitMode::WORD16,
            ModExpTransform, DiscreteLogTransform, NoiseGaussian, Interleave,
            PrimeIndexPermute, PrimeFactorCascade, StealthGrowth<8>>;
        using MixedModes = GeneticCipherT<
            BitModeList<bitmode::size<3>, bitmode::size<4>, bitmode::size<5>,
                        bitmode::size<8>, bitmode::size<16>, bitmode::size<32>, bitmode::size<64>>,
            BitMode::BYTE, PushMode, ModeCycle,
            ModExpTransform, DiscreteLogTransform, PrimeIndexPermute,
            PrimeFactorCascade, ContinuedFractionTransform, SternBrocotPermute,
            PopMode, StealthGrowth<6>>;

        std::cout << "PLAINTEXT_BYTES=" << plaintext.size() << "\n";
        run_example<MathSet>("EXAMPLE 1 - SIX-TRANSFORM MATHEMATICAL SET / BYTE", BitMode::BYTE);
        run_example<MathStealth>("EXAMPLE 2 - MATHEMATICAL SET + STEALTHGROWTH / NIBBLE", BitMode::NIBBLE);
        run_example<NoiseInterleave>("EXAMPLE 3 - NOISEGAUSSIAN + INTERLEAVE + MATH / WORD16", BitMode::WORD16);
        run_example<MixedModes>("EXAMPLE 4 - CUSTOM BITMODE LIST + MODE STACK + MATH + STEALTHGROWTH", BitMode::BYTE);
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << '\n';
        return 1;
    }
}

```



Output

```
PLAINTEXT_BYTES=635
=== EXAMPLE 1 - SIX-TRANSFORM MATHEMATICAL SET / BYTE ===
bytes=635
00000000  20 6c 7f e5 71 d3 5c 67 21 fa 16 c6 34 94 e0 7a  | l..q.\g!...4..z|
00000010  61 61 7f 51 15 2f 47 bc 78 e0 ba ef cd b5 68 24  |aa.Q./G.x.....h$|
00000020  6f 16 b7 2e a5 8a 2f b1 0b 7b 6e ef cf 63 68 be  |o...../..{n..ch.|
00000030  d5 bd 77 66 c1 9f cb d4 09 66 e7 27 eb 35 16 9a  |..wf.....f.'.5..|
00000040  3f 11 41 30 bf df 61 ff 78 0e ff 00 e2 f2 20 ee  |?.A0..a.x..... .|
00000050  06 77 28 bc 7c c9 be 5f 16 ec a1 8c 3f 8b d2 93  |.w(.|.._....?...|
00000060  3e 0c e8 12 cc 6b a2 04 04 fd b0 6c d5 c0 28 69  |>....k.....l..(i|
00000070  c7 ac 4d 1b c1 c2 99 f5 43 a5 3a e2 b6 68 9e 93  |..M.....C.:..h..|
00000080  c2 0e e9 ef 69 74 40 81 0e 46 22 9d 5d 53 96 60  |....it@..F".]S.`|
00000090  9f c4 91 04 45 ef 81 8c 40 dc 29 d3 83 12 01 8f  |....E...@.).....|
000000a0  13 00 be 75 77 5f 72 04 d6 55 8b 8e b3 47 e6 aa  |...uw_r..U...G..|
000000b0  7a 72 e7 83 ce da f3 93 14 4f 08 2e 2d 0b 6c 35  |zr.......O..-.l5|
000000c0  d8 f6 fd 7b b0 d7 87 90 c8 38 7b 2f 78 43 3f 91  |...{.....8{/xC?.|
000000d0  b6 47 1c 75 10 6f bd 11 16 fa 65 26 4f 79 3e d5  |.G.u.o....e&Oy>.|
000000e0  6a 3a e4 ac e2 58 60 f9 d4 25 c1 dc a1 c5 fc 34  |j:...X`..%.....4|
000000f0  ce 64 dc 2f f1 45 23 8f a6 05 cb 09 79 25 fd a0  |.d./.E#.....y%..|
00000100  e7 73 d0 c8 fd e2 46 27 3e f1 7a ec e9 8b fc 73  |.s....F'>.z....s|
00000110  59 38 3d a1 71 ec 78 64 e5 08 0a cd 70 63 db b1  |Y8=.q.xd....pc..|
00000120  ae b3 44 56 5e 25 94 28 92 9e 3e be 79 59 aa 88  |..DV^%.(..>.yY..|
00000130  ac 2a 54 09 e9 e1 27 5c cc 19 20 39 60 af 22 04  |.*T...'\.. 9`.".|
00000140  b9 42 54 f7 8f 28 e4 c0 bf df c2 4d 11 a8 6f e7  |.BT..(.....M..o.|
00000150  82 c5 31 bc 03 cd d3 a7 f3 83 57 48 35 9d a3 d3  |..1.......WH5...|
00000160  21 93 95 e1 97 29 08 d8 1e bb 13 de 96 a7 59 90  |!....)........Y.|
00000170  66 4f 7d 9d 38 ae 3c 75 9c a8 f5 41 e7 fe 52 60  |fO}.8.<u...A..R`|
00000180  e2 d2 66 c9 2f 88 a9 43 27 f7 c4 00 76 91 77 a8  |..f./..C'...v.w.|
00000190  ff b7 02 03 f8 26 47 77 bf 6b 36 10 78 20 8f fc  |.....&Gw.k6.x ..|
000001a0  27 bf eb 8b df 11 14 09 48 63 0d 0c 6b ad 44 81  |'.......Hc..k.D.|
000001b0  ed 56 05 0d a5 f5 1c 92 87 06 c7 36 94 a4 63 6d  |.V.........6..cm|
000001c0  f6 6c 23 b6 ed 27 e6 85 51 f1 5e ef 6e 20 e6 b7  |.l#..'..Q.^.n ..|
000001d0  98 0f 78 c3 6d f7 e8 79 9b be 4b 8c a6 ca 73 f0  |..x.m..y..K...s.|
000001e0  e4 df c8 1d fe 20 c2 f3 10 31 ce 2d 2d 62 f4 41  |..... ...1.--b.A|
000001f0  17 59 ca fe c3 d2 ef 7c 02 55 28 b8 82 5a 6a 66  |.Y.....|.U(..Zjf|
00000200  0d 89 6a 9f dc 00 f4 7a 78 9e f3 91 82 b8 d0 55  |..j....zx......U|
00000210  a1 d4 6c f9 c3 5a 78 3d 94 b3 24 6a c1 8e dd 80  |..l..Zx=..$j....|
00000220  ab 99 9f 3e a4 50 12 e2 2f ca e6 b1 84 95 99 f3  |...>.P../.......|
00000230  55 a5 e6 68 70 7f 97 68 87 ad 5a 2a dd 65 fe 42  |U..hp..h..Z*.e.B|
00000240  5f ea 97 71 48 b5 d2 b8 c1 9a 70 6e 95 35 6c f4  |_..qH.....pn.5l.|
00000250  60 71 26 93 65 6f 76 03 3b 15 4f ff 89 7d 3d 16  |`q&.eov.;.O..}=.|
00000260  97 a8 4d f4 b8 a6 c9 6b 27 d7 6c a6 0d 42 9d e3  |..M....k'.l..B..|
00000270  2b 70 4a b2 b7 c2 7f d0 78 9a 0e                 |+pJ.....x..|
round_trip=PASS

=== EXAMPLE 2 - MATHEMATICAL SET + STEALTHGROWTH / NIBBLE ===
bytes=750
00000000  19 ee c5 2a ed db ac 82 d9 08 f2 37 de 68 a8 e9  |...*.......7.h..|
00000010  32 10 0e 4e 5b 9e 37 98 91 15 9d 4f 95 11 51 36  |2..N[.7....O..Q6|
00000020  0e 89 30 de ed a0 95 76 4f 4f 82 81 cc 8c 3e d5  |..0....vOO....>.|
00000030  43 e1 8d a4 60 9b 58 03 4d b0 ae 2b f2 98 58 bf  |C...`.X.M..+..X.|
00000040  2a 35 a2 23 9e 62 70 d1 7a 69 c3 ee 01 c4 27 df  |*5.#.bp.zi....'.|
00000050  b9 7b 1f 94 bc c8 e6 9b 9d 30 77 eb 27 e5 09 8f  |.{.......0w.'...|
00000060  6d b9 24 f5 33 98 b1 a0 2c fb 96 f8 d9 69 dc f3  |m.$.3...,....i..|
00000070  59 29 31 40 a4 71 66 33 dc 9d a6 b1 4c 52 ac a3  |Y)1@.qf3....LR..|
00000080  76 72 bb 5f fd 53 07 19 a0 34 6b f4 16 3d c3 e7  |vr._.S...4k..=..|
00000090  b9 cd 6b da df ea e0 dc ad 7f 1e 98 93 05 7a ee  |..k...........z.|
000000a0  57 b2 92 50 17 29 69 f8 61 be 50 2a 01 27 52 93  |W..P.)i.a.P*.'R.|
000000b0  f8 f2 ed 0d 64 68 80 b9 2f 81 f6 62 b9 d7 3f 32  |....dh../..b..?2|
000000c0  5a e9 d6 22 e1 6e 65 1f ae 08 3c 8e 1b 4b 5d 00  |Z..".ne...<..K].|
000000d0  85 28 ca 35 65 8c 15 f5 2a c7 09 87 59 20 de a1  |.(.5e...*...Y ..|
000000e0  53 ef 79 5a 08 b4 a5 a4 67 27 ea b5 10 32 65 ff  |S.yZ....g'...2e.|
000000f0  ce 03 54 e4 5d b5 8e af 59 62 74 af 2b 19 68 82  |..T.]...Ybt.+.h.|
00000100  1e 82 81 5c 93 a7 2f ad 95 07 b1 a9 c4 ff 65 78  |...\../.......ex|
00000110  ea 1b d8 68 fb 21 ef 8f 6c 86 26 45 b2 d0 09 70  |...h.!..l.&E...p|
00000120  9f 28 79 56 60 a8 51 13 28 1b 9d 3b cf 3b 53 88  |.(yV`.Q.(..;.;S.|
00000130  8a 29 ad 67 20 71 d0 b7 92 7c b9 7d 07 67 08 9b  |.).g q...|.}.g..|
00000140  0c 05 43 d5 f0 25 fc 6e 34 51 7c 4c 6f db 0b 68  |..C..%.n4Q|Lo..h|
00000150  2d 9e 30 49 5b d3 17 3d ec 2f 08 85 ba d6 16 76  |-.0I[..=./.....v|
00000160  91 49 84 b6 20 db f1 20 6a a7 e2 f4 ae 98 06 e4  |.I.. .. j.......|
00000170  d5 50 82 7a e3 40 56 c6 d8 a0 39 31 ab 14 2a 38  |.P.z.@V...91..*8|
00000180  e5 c4 67 46 ac 4e f3 67 da 86 a5 b0 5f 8f ab f5  |..gF.N.g...._...|
00000190  91 56 b5 db fd 8b 81 3f e2 9e 76 cd 90 8d f8 df  |.V.....?..v.....|
000001a0  75 bf fa e0 9e 59 72 83 41 6b c5 f1 7e ec fb bb  |u....Yr.Ak..~...|
000001b0  8f 23 eb 00 1a a7 ec fc 4b 4f 06 da 3f d1 f5 5f  |.#......KO..?.._|
000001c0  20 c1 9f 12 df c3 1f d7 e3 5e 07 ba 7f 90 f2 3f  | ........^.....?|
000001d0  3b 42 63 ce bc f6 2b 03 8d a4 46 38 2c a8 e6 f7  |;Bc...+...F8,...|
000001e0  12 e4 f4 d6 00 69 03 c6 54 ac 7e 4b 18 02 76 fe  |.....i..T.~K..v.|
000001f0  a5 64 ed e0 83 cf f0 c7 fb 77 35 ad a6 f6 03 40  |.d.......w5....@|
00000200  a6 5e 4f 66 48 1a b8 6d a9 13 6b c2 81 a3 b3 c5  |.^OfH..m..k.....|
00000210  ef e5 e5 b6 ea d4 00 07 62 1a 7c 1a 29 1c 98 7d  |........b.|.)..}|
00000220  bf 54 89 00 a1 30 76 ff eb e8 ba e1 aa 70 82 78  |.T...0v......p.x|
00000230  f9 2a 48 85 27 66 9a 5c e3 16 66 55 67 5c 5d 6f  |.*H.'f.\..fUg\]o|
00000240  c1 c1 51 b8 0f 8a 9b 73 6f 30 05 38 7a be d1 1e  |..Q....so0.8z...|
00000250  80 e8 b7 44 92 20 ef c6 d2 6b 8e a6 22 ec 52 8e  |...D. ...k..".R.|
00000260  6e 11 ed c9 29 b2 1f 61 a3 47 52 3a be 65 84 aa  |n...)..a.GR:.e..|
00000270  bc df 83 73 d9 93 12 04 fa 8b 35 c7 21 75 5a 03  |...s......5.!uZ.|
00000280  e6 e3 ad ed 6a 70 1a e3 0a fb cb 38 05 37 1e e3  |....jp.....8.7..|
00000290  dc a4 b9 4e a9 3e 54 5c 08 ad 10 c0 d6 7e 31 41  |...N.>T\.....~1A|
000002a0  58 3d 31 54 ed 5d 70 fc bb d1 d5 06 cb a8 c6 73  |X=1T.]p........s|
000002b0  8d 7f dd 60 b9 c2 b8 bb a1 0c 4b 0b 35 a2 26 99  |...`......K.5.&.|
000002c0  96 89 80 54 5e 34 83 ed 61 9f c2 81 90 6e 49 31  |...T^4..a....nI1|
000002d0  3d 5a 1b 87 a7 fb e0 81 61 5a a2 06 87 2a a1 b4  |=Z......aZ...*..|
000002e0  20 a0 04 73 e3 ae c2 2d f4 8e df a9 3d 65        | ..s...-....=e|
round_trip=PASS

=== EXAMPLE 3 - NOISEGAUSSIAN + INTERLEAVE + MATH / WORD16 ===
bytes=724
00000000  fc b2 54 35 90 fb 6a bd 0f a2 9e 39 f9 fa 3c 83  |..T5..j....9..<.|
00000010  5a c5 33 0b 4d 59 29 b6 4e af f9 1a 66 ba b5 00  |Z.3.MY).N...f...|
00000020  45 fb 39 b5 1d 76 5f a1 4b 9d 1a b8 a4 86 a7 fc  |E.9..v_.K.......|
00000030  63 75 56 46 88 80 36 f2 f6 8d 91 86 4c 9f 35 a2  |cuVF..6.....L.5.|
00000040  ce 1e 79 3e 25 b0 39 28 7c 01 b6 e4 cd fa 02 0e  |..y>%.9(|.......|
00000050  7e a7 77 3f 6d 2b 8d 06 ce 10 22 29 6d c7 e7 60  |~.w?m+....")m..`|
00000060  9c 0d 2a 95 9d 7f 5c e7 88 e9 ac 92 c1 01 da e8  |..*...\.........|
00000070  2d 5e 18 8c f6 22 d4 9f 1c f2 0f ec 6a fc 98 14  |-^..."......j...|
00000080  8c ad 4c 07 2c b3 f5 6f 51 45 b7 48 f6 d4 2c 84  |..L.,..oQE.H..,.|
00000090  21 24 67 80 ae 04 af 3c e8 f5 5b 5e f7 a6 9e 01  |!$g....<..[^....|
000000a0  70 dd 1e 24 5f 4b 1f 5b 72 68 9f 97 5a 77 e3 d4  |p..$_K.[rh..Zw..|
000000b0  c7 f6 d4 ae 3d 8f d9 81 bf bf fe 38 4d bd 28 7d  |....=......8M.(}|
000000c0  24 6d 59 66 ee 2d 72 73 26 c6 bd a8 9b c8 61 02  |$mYf.-rs&.....a.|
000000d0  bc 36 3b 23 bf 8a dc 41 a5 77 6a 35 53 fa 92 f5  |.6;#...A.wj5S...|
000000e0  93 9e 28 dd fe 5a 80 6e ed 8f 8f 35 b9 59 fe 65  |..(..Z.n...5.Y.e|
000000f0  4b 6d 86 24 d1 0e 1a b4 c6 4e 51 cb d1 e7 c5 d2  |Km.$.....NQ.....|
00000100  c4 99 a4 88 d9 43 2c a0 27 08 70 07 e3 ea b9 21  |.....C,.'.p....!|
00000110  eb ea 2e cb d7 53 cc fe cb 59 5d 4b e5 8a dd 44  |.....S...Y]K...D|
00000120  2b d3 d1 07 45 58 29 c4 d1 69 75 e5 75 29 a2 be  |+...EX)..iu.u)..|
00000130  cd 4a 23 a3 de 15 cb f8 83 ae 6a 6b db fe 4a 9a  |.J#.......jk..J.|
00000140  56 e6 2c e2 aa 76 f3 8a 07 6c 71 ee b4 d7 f9 54  |V.,..v...lq....T|
00000150  21 8c 6c 36 68 5f b7 9f bc b7 87 fe 78 04 05 3e  |!.l6h_......x..>|
00000160  c5 17 eb 48 97 82 37 d2 c0 51 15 61 40 dc 62 70  |...H..7..Q.a@.bp|
00000170  18 60 ce a8 1d 83 45 fd 15 93 3c 97 34 04 ad 0a  |.`....E...<.4...|
00000180  be fc 24 b9 cd ba b2 21 9e 0e 86 83 dc 01 22 a9  |..$....!......".|
00000190  01 9a ee 6b ca 1a 45 3a d0 9d 0c 71 e0 e5 6a 70  |...k..E:...q..jp|
000001a0  64 c9 dd 73 cf 6f 04 63 74 d5 39 07 fa 63 f0 55  |d..s.o.ct.9..c.U|
000001b0  73 68 7a 94 29 3a 91 bd 58 df 17 97 f7 35 c8 d4  |shz.):..X....5..|
000001c0  d0 b5 b4 74 7b ae 37 7f d0 25 82 a8 0a 09 a7 02  |...t{.7..%......|
000001d0  12 e4 fa db 2e c6 d8 20 3f 60 60 db 57 ed 24 d8  |....... ?``.W.$.|
000001e0  c2 dc 53 00 eb d7 df 64 8e a5 87 e1 07 6f 20 41  |..S....d.....o A|
000001f0  e3 ea 87 7c 80 80 28 4b 7c 68 38 34 ed 50 02 77  |...|..(K|h84.P.w|
00000200  a7 8f 01 0d c6 0f cc 07 05 05 ee dd 13 b1 51 4a  |..............QJ|
00000210  df cc 8a 65 f3 fd d4 6c 46 9a 08 18 21 c5 8a 27  |...e...lF...!..'|
00000220  d5 b1 03 e3 42 ed 91 93 b7 ff b4 7d e5 be 69 53  |....B......}..iS|
00000230  64 b5 5b 48 2a 2f 2c d8 49 ca e3 15 a1 7a e9 f0  |d.[H*/,.I....z..|
00000240  00 e1 6c e7 45 a8 90 ae 6c d1 6a 7a e8 d3 49 27  |..l.E...l.jz..I'|
00000250  86 9a 50 e9 ba 24 8e e7 89 89 5c 1b 28 df e3 fc  |..P..$....\.(...|
00000260  1e b9 e3 7a 8a 8b 4e fb 2b 83 7d 56 67 cb 1a 9a  |...z..N.+.}Vg...|
00000270  1b 5b 01 0a 47 23 88 3f 04 f7 32 3a fb 35 66 46  |.[..G#.?..2:.5fF|
00000280  0e 14 26 11 11 62 c7 fb ad 0d 16 47 51 a3 60 97  |..&..b.....GQ.`.|
00000290  35 e1 e0 dc 70 5b b4 ee 66 cd 2e 34 64 ef 9e 1d  |5...p[..f..4d...|
000002a0  83 94 52 6e ef 8c 73 1d 10 fb 0e 98 53 5b 4c 93  |..Rn..s.....S[L.|
000002b0  7b 21 72 c8 7f 96 d1 15 70 68 60 5b 73 fe 03 28  |{!r.....ph`[s..(|
000002c0  45 74 7e be 53 3e 9c 83 66 49 7f 31 03 48 bc a8  |Et~.S>..fI.1.H..|
000002d0  3a e2 c3 07                                      |:...|
round_trip=PASS

=== EXAMPLE 4 - CUSTOM BITMODE LIST + MODE STACK + MATH + STEALTHGROWTH ===
bytes=710
00000000  e4 3e 3a 1b eb 6d f2 c5 f9 3a 4e cf 8d 97 1a 0c  |.>:..m...:N.....|
00000010  b2 74 67 04 70 66 a4 36 fd c2 d8 8b 43 8e bb 52  |.tg.pf.6....C..R|
00000020  04 23 65 4c 36 1c 30 75 ab e9 32 4d f3 d5 ed a2  |.#eL6.0u..2M....|
00000030  ab bf 18 9f 6f a7 18 ea 36 44 b4 d6 cd 5d c5 cc  |....o...6D...]..|
00000040  cf fd 80 4a dc 77 04 c0 52 43 76 d9 c2 2c 3b 0c  |...J.w..RCv..,;.|
00000050  4e bd d7 15 bc c0 ad d7 85 45 6f df d0 e9 54 7e  |N........Eo...T~|
00000060  07 d7 cd 2a ac 13 6a 6a e2 13 da f9 3b 7a e0 91  |...*..jj....;z..|
00000070  fc 3b 65 60 bb 3a 90 3b a0 b0 ee fc 4c f8 d8 80  |.;e`.:.;....L...|
00000080  ba a4 9f d5 24 69 90 fb 3f 72 6e 8b 8f ff 1e c0  |....$i..?rn.....|
00000090  09 a3 20 c6 6a a2 29 c8 90 3a 80 3b a2 1c ed 5b  |.. .j.)..:.;...[|
000000a0  f7 97 98 8a 86 65 6e 08 26 d0 3c 43 25 8b bb eb  |.....en.&.<C%...|
000000b0  93 03 13 19 7d aa 3d 6f 14 dd 39 83 90 b9 d6 83  |....}.=o..9.....|
000000c0  0e 32 5b a5 50 24 87 5f c3 70 e7 56 56 0a b0 f3  |.2[.P$._.p.VV...|
000000d0  62 0b bf 35 36 41 34 ee 0b 48 e2 2f af c8 95 55  |b..56A4..H./...U|
000000e0  5b 96 90 ef 26 12 d6 6a 55 7b 42 99 f4 e7 26 36  |[...&..jU{B...&6|
000000f0  ec 91 1e 49 3f 25 4d 2b e3 2e 7e 82 ab d2 7a 06  |...I?%M+..~...z.|
00000100  33 67 b3 16 81 93 dd e0 22 76 c1 68 95 56 ad ed  |3g......"v.h.V..|
00000110  7e 25 37 1c 70 66 2a b6 1c c0 f2 b4 5c de 40 f7  |~%7.pf*.....\.@.|
00000120  66 e3 23 e1 b6 26 f7 33 eb b4 07 3e 54 bc 62 ad  |f.#..&.3...>T.b.|
00000130  91 a8 ae 2b f4 ea 80 d9 1d c0 13 70 18 80 c2 f6  |...+.......p....|
00000140  38 dc 6f 63 d0 4c 1e 01 39 3e d7 59 94 a1 8e b0  |8.oc.L..9>.Y....|
00000150  a5 1a a6 28 ac e8 e7 1c cb 89 dd 13 86 20 c4 ce  |...(......... ..|
00000160  17 01 c9 75 5a 12 a8 08 c7 36 30 6b 3f f1 ed 0b  |...uZ....60k?...|
00000170  ea 55 6b bd 11 aa be d8 6a 67 0b 65 f2 7a dc 36  |.Uk.....jg.e.z.6|
00000180  73 60 0f 3a 45 9d d1 9a 40 f1 05 71 a4 06 eb 70  |s`.:E...@..q...p|
00000190  bb e9 c7 8d 96 9e 71 e5 e9 5c 1d 15 94 cf 5e 6a  |......q..\....^j|
000001a0  5f 13 49 01 98 b1 1e 69 e0 df dd 07 c5 9f c5 ee  |_.I....i........|
000001b0  b6 26 7b ff ee 86 f3 53 51 34 42 5b 6b 93 b5 b1  |.&{....SQ4B[k...|
000001c0  19 0a 5c 95 2e f0 69 ac 7f 56 81 24 a6 6b 53 37  |..\...i..V.$.kS7|
000001d0  07 10 1e e6 94 0f cc 45 e2 ad 46 4c 80 47 4d b1  |.......E..FL.GM.|
000001e0  11 3d 43 21 f9 00 70 7c 9d 26 bd 08 17 08 f9 90  |.=C!..p|.&......|
000001f0  26 5d b1 7e 2e 8c 14 82 a3 2a a9 d3 d9 52 3b 0d  |&].~.....*...R;.|
00000200  f3 41 34 dc 28 b3 0d c3 b5 95 15 7d 92 7e 48 39  |.A4.(......}.~H9|
00000210  82 e7 dd 34 2c b5 37 2d be 8b 43 8f b3 87 ec bd  |...4,.7-..C.....|
00000220  39 66 ca 21 85 67 87 18 98 55 79 f8 1d 77 66 c7  |9f.!.g...Uy..wf.|
00000230  79 ab 99 8a 8b 66 92 3d f0 b8 37 9e 00 ff 08 c3  |y....f.=..7.....|
00000240  99 48 df 6c 12 b4 a3 5e 8d 7f e6 29 9f f2 25 cb  |.H.l...^...)..%.|
00000250  5e ec d6 45 f4 c8 06 b9 c7 4d a1 ed 65 cd d9 84  |^..E.....M..e...|
00000260  d1 a3 5e 98 fd 60 b3 75 b5 60 29 58 f4 ab 48 94  |..^..`.u.`)X..H.|
00000270  41 1e 99 6f eb 8e 5c 7e 12 47 5d 00 c7 94 ae 70  |A..o..\~.G]....p|
00000280  f4 a3 15 db 04 c8 37 66 70 e3 0b fa 19 67 ab fa  |......7fp....g..|
00000290  7b 26 40 bf c4 fa 94 53 7d 9b 17 85 e5 4a 98 2f  |{&@....S}....J./|
000002a0  c6 99 6e 1d 3c ef cd e6 9b 58 dd 4a c2 56 b0 5f  |..n.<....X.J.V._|
000002b0  a6 3d 32 22 28 fb 8d 8e cf b9 0f e5 27 4b db 83  |.=2"(.......'K..|
000002c0  9c de 38 00 fe 34                                |..8..4|
round_trip=PASS


```
