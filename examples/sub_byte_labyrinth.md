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
| 10 | `Diffuse` | Applies repeated forward and reverse neighboring-element XOR sweeps. |
| 11 | `PopMode` | Applies a reversible mask and pops the active mode when possible. |
| 12 | `ChaosInject` | XORs generated values into pseudorandomly selected existing elements. |
| 13 | `NoiseQuantum` | Selects each existing bit for flipping with a 25% probability. |

## Buffer Flow

The passage is appended to a `NIBBLE` container. The two mode pushes select pseudorandom modes; the selected values are tracked in mode history, and non-mode stages while nested receive reversible XOR masks at the active width, bounded by the container's four-bit elements. The mode stack does not resize the container or promise a fixed `NIBBLE -> BIT_5 -> BIT_6` progression.

`FractalTransform` explicitly reorganizes the buffer by permuting element positions; decryption applies the inverse permutation. The remaining arithmetic, bitwise, diffusion, chaos, and noise stages alter existing element values. `Diffuse` mixes neighboring elements in place. None of these stages append elements. With minimum-size padding disabled, serialization retains the same byte count; decryption reverses the operations and the program verifies exact equality with the packed input.

## Input and Output

Input: 355 bytes. Output: 355 bytes (`1.000x`). The ciphertext contains 179 distinct byte values and has a sample Shannon entropy of 7.304 bits per byte. These describe this short output; they are not security measurements.

Plaintext:

```text
The Time Traveller (for so it will be convenient to speak of him) was expounding a recondite matter to us. His pale grey eyes shone and twinkled, and his usually pale face was flushed and animated. The fire burned brightly, and the soft radiance of the incandescent lights in the lilies of silver caught the bubbles that flashed and passed in our glasses.
```

Ciphertext hexdump:

```text
00000000  90 79 84 35 04 44 83 09 3a 4d 74 eb db a5 45 20
00000010  21 a5 50 0e 9b ce 6d e7 1f 7d ff a0 81 a0 ce e4
00000020  6f 1e 27 84 c0 2c be fe a3 f5 57 9d 60 3b a3 15
00000030  3b 4b 73 21 c1 a9 d7 05 20 c0 60 74 c9 bb 92 76
00000040  c8 f7 af 58 1b 25 b5 68 ab 04 9f 52 df 8c 07 04
00000050  d1 59 6f 9b 45 37 bc 55 9a a0 e5 75 82 a6 52 a1
00000060  52 d5 e7 45 36 8c d4 f5 d5 c8 6f da d5 e1 65 fc
00000070  5a 11 3e d9 d0 9e 25 a1 f4 84 4b 34 47 48 33 02
00000080  d4 8d 47 b2 fe 0a c0 df ca 6c 59 7d 59 6e 83 0c
00000090  74 19 fe 91 e4 55 ca e0 a2 ab 19 81 cd 0e 16 3c
000000a0  50 ac f0 f4 3d f9 94 81 45 52 a3 5b 28 c7 4a 58
000000b0  e4 d3 e2 69 ff 87 93 8f 70 14 62 6a d0 3a 7c 36
000000c0  cc 9f 50 e2 14 c2 b0 f6 b5 01 73 03 8b e8 06 7d
000000d0  eb 62 c9 04 1f c2 1e d1 fa f6 1c 24 8b c2 7a eb
000000e0  ad 7d 7d 75 51 39 69 94 af 33 cc d7 56 7a 2b b5
000000f0  92 a5 05 49 02 24 1e b5 40 80 e2 37 87 9e 7a 99
00000100  66 d4 23 8d 10 e4 c0 6a 28 76 ac 07 e7 84 65 d4
00000110  8c a8 cc 38 15 7e ff cd ba 12 42 56 46 f0 07 7c
00000120  28 42 11 d7 de 35 1e 6c d0 4d 1f 67 df 1b d7 4d
00000130  b5 98 b3 11 36 a5 b7 4a 14 5b fe 98 7d e5 9e 7b
00000140  ec 9c db ea 51 a5 52 02 ea 55 49 cf 80 75 53 aa
00000150  97 44 b7 3c ae 8c c0 b3 03 fa 8a e5 ec 55 a6 c9
00000160  60 43 99
```

Round trip: passed.