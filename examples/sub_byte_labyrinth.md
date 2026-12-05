# SubByteLabyrinth Report

Runnable source: [sub_byte_labyrinth.cpp](sub_byte_labyrinth.cpp). Shared configuration and output helpers: [low_bits_cipher_support.hpp](low_bits_cipher_support.hpp).

This example applies the documented `SubByteLabyrinth` stack to H. G. Wells's public-domain [The Time Machine](https://www.gutenberg.org/ebooks/35). It uses the public demonstration credentials `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`; do not use them for real data.

## Template Parameters

| Order | Template parameter | Role |
| --- | --- | --- |
| Initial | `BitMode::NIBBLE` | Stores each container element as a 4-bit value. |
| 1 | `BitwiseSwapNibbles` | At this width, rotates each value by half its width (two bits). |
| 2 | `BitwiseRotL` | Rotates each element left by a generated amount within its width. |
| 3 | `PushMode` | Pushes a pseudorandomly selected mode and applies a reversible XOR mask. |
| 4 | `FractalTransform` | Reorders element positions using a generated fractal permutation. |
| 5 | `NoiseGaussian` | Selects existing bits to flip using Gaussian samples and `noise_level`. |
| 6 | `PushMode` | Pushes another pseudorandom mode and applies its reversible mask. |
| 7 | `ArithmeticMul` | Multiplies each element by an odd generated factor modulo its width. |
| 8 | `BitwiseAnd` | Despite its name, multiplies by an odd factor modulo the element width; the inverse uses a modular inverse. |
| 9 | `PopMode` | Applies a reversible mask and pops the active mode when possible. |
| 10 | `Diffuse` | Applies repeated forward and reverse neighboring-element additions with width-bounded rotations, allowing carries to mix bit positions. |
| 11 | `PopMode` | Applies a reversible mask and pops the active mode when possible. |
| 12 | `ChaosInject` | XORs generated values into pseudorandomly selected existing elements. |
| 13 | `NoiseQuantum` | Selects each existing bit for flipping with a 25% probability. |

## Buffer Flow

The passage is appended to a `NIBBLE` container. The two mode pushes select pseudorandom modes; the selected values are tracked in mode history, and non-mode stages while nested receive reversible XOR masks at the active width, bounded by the container's four-bit elements. The mode stack does not resize the container or promise a fixed `NIBBLE -> BIT_5 -> BIT_6` progression.

`FractalTransform` explicitly reorganizes the buffer by permuting element positions; decryption applies the inverse permutation. The remaining arithmetic, bitwise, diffusion, chaos, and noise stages alter existing element values. `Diffuse` mixes neighboring elements in place. None of these stages append elements. With minimum-size padding disabled, serialization retains the same byte count; decryption reverses the operations and the program verifies exact equality with the packed input.

## Input and Output

Input: 355 bytes. Output: 355 bytes (`1.000x`). The ciphertext contains 194 distinct byte values and has a sample Shannon entropy of 7.394 bits per byte. These describe this short output; they are not security measurements.

Plaintext:

```text
The Time Traveller (for so it will be convenient to speak of him) was expounding a recondite matter to us. His pale grey eyes shone and twinkled, and his usually pale face was flushed and animated. The fire burned brightly, and the soft radiance of the incandescent lights in the lilies of silver caught the bubbles that flashed and passed in our glasses.
```

Ciphertext hexdump:

```text
00000000  ce ae 49 e5 e8 35 85 9f 5e 3b bf a0 f8 64 22 75
00000010  12 42 bf 49 44 0f e5 14 6d b6 73 b3 ca ec ac 3a
00000020  46 4b 8b f9 c5 43 73 95 0d 02 04 a4 d5 49 c2 ad
00000030  6c fd 60 b5 18 b3 76 7e 35 06 f7 e1 aa 33 f9 c4
00000040  7b 71 19 ab 89 42 70 d8 14 7d c6 50 ed 96 ac 5b
00000050  be 5e 8f 7e a4 1a 66 c8 44 bd d2 cd 2b a1 c7 88
00000060  7e 16 9c 51 e2 7c 40 e9 3b 3b 79 d0 20 a6 6e 07
00000070  af 22 2b 90 d3 c0 41 e4 eb 14 1f 60 2d 4c 9c a2
00000080  12 a4 97 c0 47 da 32 b4 1a 61 50 06 75 4d 20 60
00000090  3d bb 3d 89 fa c6 e8 2b 5d 72 13 96 d0 69 5d 49
000000a0  38 08 c5 d9 92 4a 29 36 23 a4 2d 65 78 77 ab 8f
000000b0  2d d0 f3 06 34 16 50 c4 ca 23 4f 7f 65 f3 23 62
000000c0  35 75 d6 75 bb 4e fc a0 31 b3 f2 6b aa e0 11 cc
000000d0  50 11 16 a5 64 e7 d3 1b d4 50 b5 a9 df 8e 09 40
000000e0  c9 a3 3d ee b2 3c 05 12 94 26 72 b4 b0 10 ca 29
000000f0  67 1a da e6 d5 0e 7a b8 14 45 08 fb a2 c8 e9 f8
00000100  be 3b 4f c4 28 76 75 b6 ab 05 d0 98 32 47 3c 9c
00000110  53 e7 56 7f ca 91 11 65 1b fe 6b a1 98 fd 98 7f
00000120  26 49 20 77 0b 72 b1 c6 03 1a 92 43 7f 7b f7 55
00000130  a0 bb 76 34 ac d9 48 9d f2 63 43 bf 9c 3e 51 06
00000140  7f 58 14 5a fa d7 cd ea d9 ce 6b 02 8a 99 20 24
00000150  3c 2a c7 b7 82 c9 cc 47 2e 12 72 b3 69 19 d8 4f
00000160  40 19 88
```

Round trip: passed.