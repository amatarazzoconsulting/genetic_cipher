# OmniModeEntropyForge Report

Runnable source: [omni_mode_entropy_forge.cpp](omni_mode_entropy_forge.cpp). Shared configuration and output helpers: [low_bits_cipher_support.hpp](low_bits_cipher_support.hpp).

This example applies the documented `OmniModeEntropyForge` stack to Jules Verne's public-domain [Twenty Thousand Leagues Under the Seas](https://www.gutenberg.org/ebooks/164). It uses the public demonstration credentials `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`; do not use them for real data.

## Template Parameters

| Order | Template parameter | Role |
| --- | --- | --- |
| Initial | `BitMode::BIT_1` | Stores each container element as a 1-bit value. |
| 1 | `BitwiseNot` | Complements each element within its stored width. |
| 2 | `PushMode` | Pushes a pseudorandomly selected mode and applies a reversible XOR mask. |
| 3 | `BitwiseRotR` | Rotates each element right by a generated amount within its width. |
| 4 | `PushMode` | Pushes another pseudorandom mode and applies its reversible mask. |
| 5 | `ArithmeticSub` | Subtracts a generated value from each element, constrained by its width. |
| 6 | `PushMode` | Pushes another pseudorandom mode and applies its reversible mask. |
| 7 | `SpiralTransform` | Reorders element positions using a generated spiral permutation. |
| 8 | `PushMode` | Pushes another pseudorandom mode and applies its reversible mask. |
| 9 | `NoisePink` | Flips existing bits according to a generated multi-state pink-noise sequence. |
| 10 | `PushMode` | Pushes another pseudorandom mode and applies its reversible mask. |
| 11 | `BitwiseOr` | Despite its name, XORs each element with a rotated PRNG value. |
| 12 | `TransformXorShift` | Applies reversible xorshift mixing to each element. |
| 13-17 | `PopMode` (five stages) | Applies reversible masks while unwinding the active mode stack. |
| 18 | `Avalanche` | XORs each element with sequentially updated PRNG-derived state. |
| 19 | `NoiseStructured` | Flips existing bits at periodic positions selected by weighted PRNG choices. |

## Buffer Flow

The passage is appended to a `BIT_1` container. Each `PushMode` records a pseudorandomly selected mode; later operations while nested are bracketed by reversible XOR masks at the active mode, bounded by the one-bit container elements. The pushed modes are not a guaranteed progression through `BIT_2`, `BIT_3`, `NIBBLE`, `BIT_5`, and `BIT_6`, and the stack operations do not resize the buffer.

`SpiralTransform` explicitly reorders element positions using a generated spiral permutation; decryption applies its inverse. Bitwise operations, arithmetic, avalanche, and noise update values in place. `NoisePink` and `NoiseStructured` flip existing bits; neither inserts bytes. With minimum-size padding disabled, packing the transformed one-bit elements yields the same number of output bytes. The executable decrypts the output and checks exact equality with the packed input.

## Input and Output

Input: 307 bytes. Output: 307 bytes (`1.000x`). The ciphertext contains 185 distinct byte values and has a sample Shannon entropy of 7.351 bits per byte. These describe this short output; they are not security measurements.

Plaintext:

```text
The year 1866 was signalised by a remarkable incident, a mysterious and inexplicable phenomenon, which doubtless no one has yet forgotten. Not to mention rumours which agitated the maritime population, and excited the public mind, even in the interior of continents, seafaring men were particularly excited.
```

Ciphertext hexdump:

```text
00000000  bb de b8 cf 11 1b c4 37 54 f3 ae 23 31 0b 0e 0c
00000010  89 ab 84 ea ce ec 53 dd d5 d6 45 68 21 df 01 b2
00000020  f7 69 e7 30 7d 36 77 5a 25 b7 9d 42 7a b0 f9 ec
00000030  87 25 cc 45 b2 4a 88 07 be 39 f5 46 2a 0d 76 53
00000040  22 80 a3 3a e8 35 27 10 62 df 0f c9 d1 3c 58 b8
00000050  dc 0d d2 7d 14 b5 79 7d 8c 24 41 3b 1c 37 32 e6
00000060  d4 92 b9 7b bb 22 69 75 78 58 a1 70 27 d1 21 b1
00000070  8a b2 07 54 35 71 52 60 0f c1 7d 8b 2e 76 5a 58
00000080  cf 00 b5 2d ed 22 af a2 95 86 0a bf 3a 86 1f 34
00000090  c6 1d be e4 eb 8a 7a 47 b4 c7 7a 75 c7 29 33 71
000000a0  4d d1 a4 d6 00 23 db c0 e1 f3 8d 59 28 74 ac 07
000000b0  70 2b 52 15 8e 77 44 19 e9 3e 47 10 5e 54 c0 ee
000000c0  2d 9f 82 1c 69 5c 22 1c 44 c7 8c 65 9a 53 e7 31
000000d0  94 de c3 c6 10 17 d0 72 62 66 54 b4 36 67 ac 5c
000000e0  94 29 7b 5e 2c 53 45 cd 99 69 fe 0d 1a 1a 6c 7c
000000f0  f0 da 1e b8 0b cb c6 c8 5c a9 12 a4 e1 b4 3b 98
00000100  ae 56 58 cc 21 a1 0d 0e fc b5 f4 b9 18 5c 0b a1
00000110  36 ad 36 43 2b 92 0f 50 5b 43 ff ec 9f 4e 9e 96
00000120  4b 1b a2 73 ac c0 d6 d7 eb e3 f9 43 72 11 b2 ed
00000130  90 83 f3
```

Round trip: passed.