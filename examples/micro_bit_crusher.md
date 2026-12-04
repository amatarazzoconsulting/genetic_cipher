# MicroBitCrusher Report

Runnable source: [micro_bit_crusher.cpp](micro_bit_crusher.cpp). Shared configuration and output helpers: [low_bits_cipher_support.hpp](low_bits_cipher_support.hpp).

This example applies the documented `MicroBitCrusher` stack to H. G. Wells's public-domain [The War of the Worlds](https://www.gutenberg.org/ebooks/36). It uses the public demonstration credentials `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`; do not use them for real data.

## Template Parameters

| Order | Template parameter | Role |
| --- | --- | --- |
| Initial | `BitMode::BIT_1` | Stores each container element as a 1-bit value. |
| 1 | `BitwiseReverse` | Reverses bits within each element; at 1-bit width this is an identity operation. |
| 2 | `PushMode` | Pushes a pseudorandom mode and applies a reversible XOR mask; it does not promise a particular next width. |
| 3 | `BitwiseGrayCode` | Maps each value to Gray-code form using `x ^ (x >> 1)`. |
| 4 | `NoiseChaotic` | Flips existing bits according to a deterministic logistic-map sequence. |
| 5 | `PushMode` | Pushes another pseudorandom mode and applies its reversible mask. |
| 6 | `ArithmeticAdd` | Adds a generated value to each element, constrained by its width on write. |
| 7 | `TransformXorShift` | Applies reversible xorshift mixing to each element. |
| 8 | `PopMode` | Applies a reversible mask and pops the active mode when possible. |
| 9 | `BitwiseXor` | XORs each element with a generated value. |
| 10 | `PopMode` | Applies a reversible mask and pops the active mode when possible. |
| 11 | `Avalanche` | XORs each element with sequentially updated PRNG-derived state. |
| 12 | `NoiseImpulse` | Selects existing bits for flipping with a 1% per-bit probability. |

## Buffer Flow

The passage is appended to a `BIT_1` container. Operations execute in template order over the existing elements. Mode-stack stages update internal mode history; while nested, ordinary operations are bracketed by reversible PRNG-derived masks at the active mode, bounded by the container's element width. The selected widths are pseudorandom, not the fixed `BIT_1 -> BIT_2 -> BIT_3` progression suggested by the original comments.

Value transforms, noise, and avalanche change element contents without appending elements. `BitwiseReverse` is an identity at the initial one-bit width. This pipeline has no spatial permutation stage, so it does not explicitly reorder element positions. With minimum-size padding disabled, serialization packs the same number of one-bit elements into the same byte count. Decryption reverses the operation order and the executable checks exact byte equality.

## Input and Output

Input: 422 bytes. Output: 422 bytes (`1.000x`). The ciphertext contains 206 distinct byte values and has a sample Shannon entropy of 7.460 bits per byte. These describe this short output; they are not security measurements.

Plaintext:

```text
No one would have believed in the last years of the nineteenth century that this world was being watched keenly and closely by intelligences greater than man's and yet as mortal as his own; that as men busied themselves about their various concerns they were scrutinised and studied, perhaps almost as narrowly as a man with a microscope might scrutinise the transient creatures that swarm and multiply in a drop of water.
```

Ciphertext hexdump:

```text
00000000  e3 a4 a2 38 4c c6 d0 a6 b1 5e 75 91 b5 17 13 bf
00000010  9b 23 3f 63 08 23 53 25 9b a2 11 db 5c 59 78 b3
00000020  f4 ba 24 94 2f 53 ba b1 69 b6 3c fe 23 5d dd 45
00000030  e7 0d 6f 9b 8c 3b 89 b0 f6 ca 9f 77 c6 6d 22 29
00000040  2b 7f 06 8a 75 20 68 45 f1 df ca 52 0b 83 22 6e
00000050  9a 49 d2 88 61 e6 be 32 70 7e 27 c5 fd 2e 9a 95
00000060  d1 c0 41 1c 2e 41 ec aa d8 86 d1 33 01 4a 4d bb
00000070  07 af 7c b6 23 d9 50 f0 64 b7 20 95 54 b4 1d 9b
00000080  54 c0 05 84 f9 7c 7d 09 46 93 a5 34 2e c7 aa 3d
00000090  cf 33 01 08 ff b1 bb dd 67 df 03 b2 e1 db 45 b6
000000a0  d6 52 89 92 c6 ad 54 20 8b 7f 29 67 af 22 e6 a6
000000b0  85 9a 3b 61 10 18 8e bf 30 0f 23 d6 44 49 5d 4e
000000c0  c4 16 d1 11 4f 8c 64 9a 66 79 99 6d 10 71 f9 33
000000d0  b5 f0 fd 61 e2 6f d3 23 6c ca fa c5 92 33 25 f6
000000e0  c1 b8 fa af 6c d2 b6 9f d7 df c6 76 98 00 08 36
000000f0  49 d0 64 a3 bb 22 96 68 fc 2b 41 98 6a fe 4c 13
00000100  74 dd 9e b4 f4 91 af 54 ea 31 63 cd 81 ea 7f db
00000110  6c f5 f8 31 0d ac 44 e9 75 e9 21 58 20 05 25 ec
00000120  15 69 ab fb 38 6b 27 06 1e 79 80 aa 32 1a c7 95
00000130  f9 5c a9 0a a7 ac 96 6d ed 7f 85 5a 0e 64 c3 de
00000140  1f b5 9c 88 03 75 10 d3 a0 6b ea f9 67 f9 01 fd
00000150  32 26 e1 b7 29 47 34 01 89 fb 36 7f 5f 7b 11 e5
00000160  a2 8b e0 7c e6 6c 96 4c 68 9b 7d 1c c9 cb 82 fa
00000170  ca 25 74 c0 75 ee dd 1e f8 64 fa d6 ef 01 2f f6
00000180  a6 ca 60 33 f0 7c 8e 7a 95 67 8f f3 34 63 51 95
00000190  2e ad e6 f5 8c b3 e1 ae 7e e8 99 51 49 41 b1 24
000001a0  50 bd bb ef 2e 5c
```

Round trip: passed.