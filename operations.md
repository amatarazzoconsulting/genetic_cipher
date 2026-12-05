# Operation and transform reference

> **Experimental transformations, not secure encryption.** These operations
> provide reversible data processing, not authenticated encryption. Several
> names describe inspirations or implementation styles rather than standardized
> algorithms. In particular, `TransformAES` is an S-box substitution stage and
> `TransformChaCha` is a custom quarter-round-like transform, not AES or
> ChaCha20-Poly1305. See [SECURITY_ASSESSMENT.md](SECURITY_ASSESSMENT.md).

## How operation tags work

The empty structs below are compile-time tags. List them as template parameters
to `GeneticCipher`; encryption runs them from left to right and decryption
applies their inverses from right to left. Use the same ordered list, password,
electronic password, input mode, and compatible input length for both sides.
Each operation is re-seeded from its position in that list, so matching
encryption and decryption reproduce the same PRNG choices.

```cpp
using Pipeline = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::BufferBitwiseTransform,
    genetic_cipher::RadixDictionaryTransform>;
```

Operation tags are not configurable objects. Settings such as `scatter_passes`,
`diffusion_rounds`, `noise_level`, and `shape_distribution` affect only the
operations that read those settings.

## Buffer transforms

### `BufferBitwiseTransform`

For each element, this transform chooses one reversible instruction using the
operation PRNG:

1. Width-limited bitwise NOT.
2. Rotate left within the element's configured bit width.
3. Rotate right within that width.
4. Split the element into low and high bit segments and rotate each segment
   independently.
5. Add a PRNG value modulo the element width.

The inverse repeats each instruction choice and shift, then reverses it (NOT is
its own inverse; rotations reverse direction; addition becomes subtraction).
It supports scalar modes from 1 through 64 bits and rejects `BLOCK` (128-bit)
mode rather than truncate values.

### `RadixDictionaryTransform` and `RadixDictionaryBuffer`

This transform stages container elements as `uint64_t` words in
`RadixDictionaryBuffer`, converts each word to digits in a randomly selected
power-of-two base, then substitutes every digit using a PRNG-shuffled
position-specific dictionary. The base is selected from 2, 4, 16, and 256 when
that base exactly divides the active element width. Digits are reassembled into
the same-width unsigned word and written back to the original container. The
inverse regenerates the same base and dictionaries and applies their inverse
permutations.

`RadixDictionaryBuffer` exposes `size()`, `radix()`, `get(index)`, and
`set(index, uint64_t)` for its staged words, plus `transform(prng, inverse)`
and `write_back(container)`. The active width remains the container's scalar
mode, while staging and dictionary substitutions use unsigned 64-bit access.
The transform supports scalar widths 1 through 64; it does not change element
count or the container's public bit mode.

## Core permutation and mixing tags

These are operation tags for the corresponding reversible implementation;
their names do not imply a cryptographic security property.

| Tag | Behavior |
| --- | --- |
| `Scatter` | PRNG-driven element permutation; inverse restores the original order. |
| `Shuffle` | PRNG-driven shuffle of element positions; inverse unshuffles. |
| `Diffuse` | Reversible, width-bounded modular additions with rotated neighbors in both directions. |
| `Mix` | Reversible element-value mixing. |
| `Permute` | PRNG-driven permutation of element positions. |
| `Rotate` | PRNG-driven rotation of element positions. |
| `Flip` | Reversible positional flip. |
| `Swap` | PRNG-driven element swaps. |
| `ChunkPermute` | Permutes full 64-element chunks; a trailing partial chunk is left in place. |
| `ChunkCascade` | Reversible cascade mixing between chunks. |
| `Cascade` | Reversible PRNG-driven value cascade. |
| `Spiral` | Reversible chained XOR mixing with a rotated value from a position seven elements behind. |
| `Interleave` | Reversible interleaving of element sequences. |
| `Entangle` | Reversible paired-element mixing. |
| `Avalanche` | Reversible PRNG-driven XOR mixing; it is not an avalanche-security guarantee. |
| `FractalPermute` | PRNG-driven element permutation. |
| `ChaosInject` | Reversible PRNG-driven value injection. |
| `BufferMixer` | Reversible buffer-wide mixing pass. |
| `DualBlockWeave` | Reversible weave of two buffer blocks. |
| `InstructionCascade` | PRNG-selected reversible instruction sequence over elements. |
| `StateMachineMix` | Reversible state-driven mixing pass. |
| `LoopFusion` | Reversible multi-stage mixing over element loops. |
| `BlockResonance` | Reversible block-local resonance-style mixing. |

`ParallelScatter`, `ParallelShuffle`, and `ParallelDiffuse` are parallel-tag
variants of their namesakes. The configured thread count does not guarantee
that every operation uses multiple threads.

## Bitwise, arithmetic, byte, and word tags

All element-level operations are limited by the container's scalar element
width. Narrow modes are masked to that width.

| Tag | Behavior and inverse |
| --- | --- |
| `BitwiseNot` | Complements within the element width; self-inverse. |
| `BitwiseRotL`, `BitwiseRotR` | PRNG-selected within-element rotations; the inverse reverses direction. |
| `BitwiseReverse` | Reverses bit order within each element; self-inverse. |
| `BitwiseSwapNibbles` | Swaps the two nibbles in every byte of byte-or-wider elements; narrower elements use a reversible half-width rotation. |
| `BitwiseGrayCode` | Gray-code conversion; inverse reconstructs the original value. |
| `BitwiseXor` | XORs each element with a PRNG value; self-inverse. |
| `BitwiseAnd` | Uses odd multiplication modulo the element width as an invertible bit-mixing operation; inverse uses a modular inverse. It is not a literal lossy AND. |
| `BitwiseOr` | Uses a position-rotated PRNG XOR mask so the operation remains invertible; it is not a literal lossy OR. |
| `ArithmeticNegate` | Negates modulo the element width; self-inverse. |
| `ArithmeticAdd`, `ArithmeticSub` | Adds or subtracts a PRNG-derived value modulo the element width; inverse swaps the operation. |
| `ArithmeticMul`, `ArithmeticDiv` | Uses an odd multiplier and its inverse modulo the element width. |
| `ByteSwap` | Reverses byte order within supported elements; self-inverse. |
| `ByteReverse` | Reverses the bit order inside each byte of byte-or-wider elements; self-inverse. |
| `ByteRotate` | PRNG-selected byte rotation; inverse rotates in the opposite direction. |
| `WordSwap` | Swaps word-sized portions of supported elements; self-inverse. |
| `WordMix` | Reversible mixing of word-sized portions. |

`TransformXorShift` applies a reversible xorshift-style mapping to each scalar
value. `TransformChaCha` applies a custom reversible quarter-round-like mapping
to groups of four values. `TransformAES` applies reversible substitution tables
to bytes; it is not a complete AES cipher. `TransformPQC` is a distinct
authenticated ML-KEM/AES-GCM envelope stage, must be the final operation, and
has additional key requirements described in [PQC.md](PQC.md).

## Mode-stack tags

The mode stack holds selected `BitMode` values; it does not change how the
container stores its elements. In particular, `PushMode` does **not** repack or
reinterpret the container. A mode tag XORs a PRNG-derived mask whose lane size
is based on the selected mode. While the stack has a nested mode, each ordinary
operation is bracketed by reversible mode-derived masks before and after the
operation.

| Tag | State transition and data effect |
| --- | --- |
| `PushMode` | Chooses and pushes a mode, then XOR-masks the data using that mode. |
| `PopMode` | XOR-masks the data, then removes the top mode if more than one mode is present. |
| `SwitchMode` | If the stack has at least two entries, swaps its top with a PRNG-selected entry; then applies a PRNG-selected mode mask. |
| `ModeCycle` | Rotates the mode-stack entries by a PRNG-selected offset and XOR-masks the data using `random_mode(offset)`; the inverse rotates by the opposite offset and repeats the mask. |
| `ModeFeedback` | Selects a mode from the operation PRNG and replaces the top entry (if present), then applies that mode's mask. The mode selection is PRNG-derived, not feedback from the payload. |

`PopMode` at the base level leaves the base entry in place. Push/pop pairs are
recommended for clear nesting, but mode transforms can also be mixed with
`SwitchMode`, `ModeCycle`, and `ModeFeedback`. The inverse pipeline restores
stack snapshots as it walks the operation list backward.

### Nested-width program

The following complete program is built as `operations_example`; it runs the
same nested operation sequence against byte-, 16-bit-, and 64-bit containers.
Its hexdumps are demonstrations only.

```sh
cmake -S . -B build
cmake --build build --target operations_example
./build/operations_example
```

The sequence in [examples/operations.cpp](examples/operations.cpp) uses an
outer `PushMode`, starts a second nested scope, applies the base dictionary and
the mode-stack cycle/switch/feedback operations, then unwinds with two
`PopMode` tags. It verifies the round trip in each container width and prints
the ciphertext hexdump. When the tags select different widths, those widths
control the inserted mode masks; the original container's actual access width
remains BYTE, WORD16, or WORD64 for all element reads and writes.

Sample output from the fixed demonstration inputs (first three lines per
container width):

```text
8-bit:
0000  29 00 7a 3c bd 33 dd ab 56 fe 76 7c 88 10 49 fd
0010  66 ac cf f0 93 60 d9 c9 2a 2c 27 92 07 b0 9d 16
0020  51 43 f1 c2 57 8b e1 af f6 5c 82 92 f5 8f b1 a5

16-bit:
0000  ce 33 10 c2 7c 0d b1 dd fe f6 74 71 5d 5a 96 70
0010  62 d5 b7 e1 3a 5c e8 5e 5d 31 00 08 de 73 71 67
0020  42 52 6f 57 46 9d 4c 97 11 90 c4 9c 61 b4 1f af

64-bit:
0000  26 0c 02 58 a1 8c e2 33 7e 42 a6 b7 da 0e fc 0d
0010  de 93 cb bf fa 6b 07 23 56 d9 e4 ab 16 d2 40 2e
0020  c0 b3 16 26 c5 7a db 0e 38 81 bd e4 af ec 71 fd
```

## Noise tags

`NoiseWhite`, `NoisePink`, `NoiseBrown`, `NoiseGaussian`, `NoiseImpulse`,
`NoiseQuantum`, `NoiseAdaptive`, `NoiseStructured`, and `NoiseChaotic` are
deterministic, key/operation-seeded perturbation passes with matching inverse
passes. They do not add entropy or integrity. `noise_level` and related
`EncryptionSettings` flags affect only the noise operations that consult them.

## Geometric transforms

The shape classes derive from `ShapeTransform` and can be used as compile-time
operations or registered as custom transforms. Shape transforms use a
floor-square grid; an incomplete-grid tail is preserved by the grid-based
operations.

| Transform | Behavior |
| --- | --- |
| `SquareTransform` | PRNG-driven row, column, region, subdivision, and line permutations. |
| `CircleTransform` | Radial-band rotations, paired ring exchanges, and radial sweep rotations. |
| `TriangleTransform` | Three-sided rasterized polygon transform. |
| `PentagonTransform`, `HexagonTransform`, `OctagonTransform` | Rasterized regular-polygon region transforms with recursive subdivision. |
| `RegularPolygonTransform<N>` | Compile-time polygon transform for `3 <= N <= 64`. |
| `PolygonTransform` | Alias for `HexagonTransform`. |
| `SpiralTransform` | Applies a deterministic spiral-index permutation. |
| `VoronoiTransform` | PRNG-seeded cluster permutation. |
| `FractalTransform` | PRNG-driven permutation transform. |
| `MobiusTransform` | Applies a Mobius-style index permutation and PRNG-selected 64-bit rotations; use WORD64 mode to avoid truncating rotated values. |
| `HyperbolicTransform` | Reversible hyperbolic-style positional transform. |
| `NestedSubdivide` | Recursively subdivides element ranges and applies reversible leaf masks. |
| `StripBandWeave` | Reversible strip- and band-oriented permutation. |

Shape behavior is controlled by `shape_distribution` where applicable. Coverage,
subdivision, minimum/maximum subdivision sizes, recursive subdivision, and
recursion depth are behavior controls, not security settings.

## Other complete example

[`examples/usage.cpp`](examples/usage.cpp) is the text and file-buffer program.
Run it without arguments to encrypt a paragraph, print its ciphertext hexdump,
and verify decryption. It also accepts `encrypt` and `decrypt` file commands.
The example's literal password and electronic-password bytes are public demo
values. Do not use them to protect data.
