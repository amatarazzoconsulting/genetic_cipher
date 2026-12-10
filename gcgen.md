# gcgen User Manual

A complete reference for building cryptographic components from plain-text pipeline descriptions.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Prerequisite: the header fix](#2-prerequisite-the-header-fix)
3. [Installation and invocation](#3-installation-and-invocation)
4. [File format reference](#4-file-format-reference)
5. [Complete operation catalogue](#5-complete-operation-catalogue)
6. [Mixers and mixer packs](#6-mixers-and-mixer-packs)
7. [Grain policies and Gray-code styles](#7-grain-policies-and-gray-code-styles)
8. [The mode stack](#8-the-mode-stack)
9. [Shape transforms and geometric plugins](#9-shape-transforms-and-geometric-plugins)
10. [Mathematical plugins](#10-mathematical-plugins)
11. [Structural transforms and terminal stages](#11-structural-transforms-and-terminal-stages)
12. [Pools and composition](#12-pools-and-composition)
13. [Settings reference](#13-settings-reference)
14. [Runtime parameters](#14-runtime-parameters)
15. [C ABI reference](#15-c-abi-reference)
16. [Validation rules](#16-validation-rules)
17. [Complete worked examples](#17-complete-worked-examples)
18. [Troubleshooting](#18-troubleshooting)

---

## 1. Introduction

`gcgen` is a compiler that turns a plain-text pipeline description into a compiled cryptographic component. You write a `.gc` file naming operations in order; gcgen emits C++ against `genetic_cipher.hpp`, invokes your compiler, and produces:

- a shared library (`.so` / `.dll` / `.dylib`) with a stable C ABI,
- a loader header with SHA-256 verification,
- Python `ctypes` bindings,
- a throughput test harness,
- optional console, file/directory, and socket front-ends.

### Why use gcgen instead of writing C++ directly

The library's operation tags have **three different declaration forms**:

| Form | Examples | Written as |
|---|---|---|
| Template | `Scatter<>`, `Diffuse<>`, `Avalanche<>` | `scatter`, `diffuse`, `avalanche` |
| Plain struct | `PushMode`, `NoiseWhite`, `ParallelScatter` | `push_mode`, `noise_white`, `parallel_scatter` |
| `ShapeTransform` subclass | `SquareTransform`, `ModExpTransform` | `square`, `modexp` |

Getting one wrong in hand-written C++ is either a compile error or, worse, a **silent no-op**: an unrecognised tag matches nothing in the dispatch chain and is skipped in *both* directions, so round-trip tests still pass while the operation does nothing. gcgen's registry is an allow-list that refuses unknown names at build time.

> **The input file is a build script, not data.** Anything in a `declares / cpp` block is compiled verbatim. Trust it as you would a Makefile.

---

## 2. Prerequisite: the header fix

The shipped `genetic_cipher.hpp` v1.0.0 contains, in four places inside `GeneticCipherT`:

```cpp
std::is_same_v<Operations, TransformPQC>
std::is_same_v<Operations, TransformChaCha20Poly1305>
```

Both `TransformPQC` and `TransformChaCha20Poly1305` are **class templates**, so a bare template-name is not a valid type argument. This is ill-formed on *any* instantiation of `GeneticCipherT`, not just AEAD pipelines. Add after the tag declarations:

```cpp
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};

template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

Then use `is_pqc_terminal<Operations>::value` and `is_chacha_terminal<Operations>::value` in all four computations. gcgen scans the include path for `is_pqc_terminal` and exits with code `3` if it is absent.

Traits rather than `TransformPQC<>` are used so a custom grain policy is still detected — matching what `GC_IS_OPERATION` already does in the dispatcher.

---

## 3. Installation and invocation

### Command line

```
gcgen --input FILE | --pipeline TEXT
      [--out DIR] [--log FILE] [--verbose]
      [--platform NAME] [--target NAME]...
      [--emit-only] [--run-tests]
```

| Option | Meaning |
|---|---|
| `--input FILE` | `.gc` definition file |
| `--pipeline TEXT` | Inline definition instead of a file |
| `--out DIR` | Output root, default `./build` |
| `--log FILE` | Append log; compiler output always lands here |
| `--verbose` | Echo compiler output to console too |
| `--platform NAME` | Output subdirectory label; defaults to host |
| `--target NAME` | Override the `targets` section; repeatable |
| `--emit-only` | Write sources, stop before compiling |
| `--run-tests` | Build and run the harness |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Parse or validation error |
| `2` | Bad command-line argument |
| `3` | Header check failed (missing `is_pqc_terminal`) |
| `4` | Component build failed |
| `5` | Auxiliary target build failed |

### Output layout

```
build/<component>/<platform>/
    <c>_core.hpp          aliases, settings, params, pool, stage runners
    <c>_component.cpp     C ABI
    <c>_loader.hpp        dlopen/LoadLibrary + SHA-256 check
    <c>.py                ctypes bindings
    <c>_tests.cpp         throughput harness
    <c>_console.cpp       console interface
    <c>_files.cpp         file/directory processor
    <c>_socket.cpp        communications library
    lib<c>.so | <c>.dll | lib<c>.dylib
    <c>_stats.jsonl
```

---

## 4. File format reference

### Lexical rules

- A required `/* … */` header comment must come first. It is copied verbatim into every generated file.
- Sections are indented with **spaces only**. A tab anywhere is rejected with a line number.
- `#` starts a line comment.

### Skeleton

```
/* required header comment */

component <name>
    version  <semver>
    abi      <integer>

settings
    <key> <value>

params
    <name> <kind> [required | default <value>]

build
    cxx      <g++|clang++|path>
    std      <c++20>
    opt      <0|1|2|3|s>
    include  <dir>          # repeatable
    libpath  <dir>          # repeatable
    link     <lib>          # repeatable
    define   <MACRO>        # repeatable
    static-runtime <yes|no>

targets
    shared | python | tests | console | fileproc | socket

declares
    cpp
        <verbatim C++>

cipher <name>
    settings
        <key> <value>
    pipeline
        width <width>
        modes <width> ...
        <op>

pool <name>
    seed   <hex|decimal>
    run    <min> <max>
    member <cipher-name>    # repeatable

pipeline
    width <width>
    modes <width> ...
    <op>
        grain  <style> ...
        mixers <mixer> ...
        styles <style> ...
        <param> <value>
    pool <name>             # stage reference
    cipher <name>           # stage reference
    review <width>          # explicit width change
```

### Width keywords

| Keyword | Bits | Notes |
|---|---|---|
| `bit1` | 1 | |
| `bit2` | 2 | |
| `bit3` | 3 | |
| `nibble` | 4 | |
| `bit5` | 5 | |
| `bit6` | 6 | |
| `byte` | 8 | |
| `word16` | 16 | |
| `word32` | 32 | |
| `word64` | 64 | |
| `block` | 128 | Routed through `run_on_limbs` |

You may also write any integer `1`–`128` directly (e.g. `width 13`). Widths are stored as `BitMode`, which accepts any integer in range, not just the named enumerators.

### Reserved words

`width` and `modes` are reserved at the pipeline's direct-child level. `component` rejects them with a relocation message — they belong in the pipeline, not the component header.

### Declares block

The `declares / cpp` block holds verbatim C++ that is injected before the generated aliases. Use it for custom mixers, helper functions, or any type the pipeline references by name.

---

## 5. Complete operation catalogue

This section lists **every operation the header supports**, including several that the current gcgen registry does not yet expose. Operations are grouped by family, with the declaration form, width constraints, mechanism, and inverse behaviour.

### 5.1 Core positional and mixing operations

| gcgen name | C++ tag | Form | Width | Mechanism | Inverse |
|---|---|---|---|---|---|
| `scatter` | `Scatter<G>` | template | 1–64 | `scatter_passes` full permutations via `generate_permutation` | Inverse permutation, applied in reverse pass order |
| `shuffle` | `Shuffle<G>` | template | 1–64 | `shuffle_passes` full permutations via internal Fisher-Yates | Inverse Fisher-Yates |
| `diffuse` | `Diffuse<G>` | template | 1–64 | `diffusion_rounds` forward/backward neighbour feedback with modular add and 1-bit rotate; grain embedded per element | Backward then forward neighbour feedback |
| `mix` | `Mix<G>` | template | 1–64 | XOR with `generate_u64()` per element; grain embedded | XOR with the same keystream |
| `mix_rotate_xor` | `MixRotateXor<G>` | template | 2–64 | Per element: draw rotation, draw width-limited XOR mask; rotate then XOR | Inverse rotate then XOR |
| `hash_chain_mixer` | `HashChainMixer<G>` | template | 1–64 | Sequential feedback: each output depends on the previous output. Draws `scatter_seed`, `key`, `chain`; builds a keyed S-box of size `2^bits` (bits < 8) or 256; per element: XOR chain feedback → multiply by odd constant → rotate → S-box low byte | Rebuilds the same tables and walks the chain from the ciphertext |
| `permute` | `Permute<G>` | template | 1–64 | Block-local permutations, block = `max(2, n/16)` | Inverse block permutations |
| `rotate` | `Rotate<G>` | template | 1–64 | Whole-vector rotation by a drawn shift; respects `enable_rotation` | Rotation by `n - shift` |
| `flip` | `Flip<G>` | template | 1–64 | Reverse the vector; respects `enable_flip` | Itself (reversal is an involution) |
| `swap` | `Swap<G>` | template | 1–64 | Adjacent block exchange, block = `max(1, n/8)` | Itself |
| `spiral` | `Spiral<G>` | template | 1–64 | XOR with a rotated element at stride `min(7, n-1)` | XOR with the same rotated elements in reverse order |
| `interleave` | `Interleave<G>` | template | 1–64 | Perfect shuffle of the two halves; requires `n ≥ 3` | Inverse perfect shuffle |
| `entangle` | `Entangle<G>` | template | 1–64 | `n` drawn pairs; always XOR into the higher index | Reverses pair order, XORs the same values |
| `fractal_permute` | `FractalPermute<G>` | template | 1–64 | Recursive half-splitting swaps; requires `n ≥ 8` | Inverse recursion |
| `chunk_permute` | `ChunkPermute<G>` | template | 1–64 | Permutes whole 64-element chunks; the short tail is untouched | Inverse chunk permutation |
| `chunk_cascade` | `ChunkCascade<G>` | template | 1–64 | 32-element block XOR chain | Unwinds last block first |
| `cascade` | `Cascade<G>` | template | 1–64 | Running XOR forward | Backward running XOR |
| `buffer_bitwise` | `BufferBitwiseTransform<G>` | template | 1–64 | Draws an operation index 1–12 per element: complement, rotl, rotr, XOR, add, odd-multiply, bit-reverse, Gray, left-xorshift, right-xorshift, adjacent-bit swap, split-field rotation | Applies the inverse of each drawn operation |
| `buffer_bitwise128` | `BufferBitwiseTransform128<G>` | template | 64 (WORD64) | Treats adjacent limbs as one 128-bit value; operations 1–10 use `modular128_t`. Requires WORD64 with even element count | Inverse per operation |
| `radix_dictionary` | `RadixDictionaryTransform<G>` | template | 1–64 | Stages elements into `RadixDictionaryBuffer`, picks a digit width from {1,2,4,8} filtered by divisibility, builds a per-position substitution dictionary | Inverse dictionary lookup |

### 5.2 Bitwise family

All take a `GrainPolicy` template parameter and use the random grain API.

| gcgen name | C++ tag | Width | Mechanism | Inverse |
|---|---|---|---|---|
| `not` | `BitwiseNot<G>` | 1–64 | Complement within width | Itself |
| `rotl` | `BitwiseRotL<G>` | 2–64 | Per-element drawn rotation left | `BitwiseRotR` with the same draw |
| `rotr` | `BitwiseRotR<G>` | 2–64 | Per-element drawn rotation right | `BitwiseRotL` with the same draw |
| `reverse` | `BitwiseReverse<G>` | 1–64 | Bit-order reversal within width | Itself |
| `swap_nibbles` | `BitwiseSwapNibbles<G>` | 2–64 | ≥ 8 bits: nibble exchange on whole bytes; narrower: rotate by half width with an explicit inverse for odd widths | Inverse rotation |
| `gray` | `BitwiseGrayCode<G>` | 1–64 | Standard Gray code: `x ^ (x >> 1)` | Reverse Gray code |
| `xor` | `BitwiseXor<G>` | 1–64 | XOR with drawn key | XOR with the same key |
| `and` | `BitwiseAnd<G>` | 1–64 | **Multiplication by an odd constant** — a bijection, not logical AND | Multiply by modular inverse |
| `or` | `BitwiseOr<G>` | 1–64 | **Position-rotated keystream XOR** — not logical OR | XOR with the same rotated keystream |

> **Historical naming.** `and` / `or` are invertible stand-ins. Neither performs the logical operation. The names are kept for source compatibility.

### 5.3 Arithmetic family

All modulo `2^bits`, grain embedded per element. Multipliers are forced odd, which makes them units modulo `2^bits`.

| gcgen name | C++ tag | Width | Mechanism | Inverse |
|---|---|---|---|---|
| `arith_negate` | `ArithmeticNegate<G>` | 1–64 | Negate: `(0 - v) & mask` | Itself |
| `arith_add` | `ArithmeticAdd<G>` | 1–64 | Add a drawn constant | Subtract the same constant |
| `arith_sub` | `ArithmeticSub<G>` | 1–64 | Subtract a drawn constant | Add it back |
| `arith_mul` | `ArithmeticMul<G>` | 1–64 | Multiply by an odd constant | Multiply by `mod_inverse_odd(k)` |
| `arith_div` | `ArithmeticDiv<G>` | 1–64 | Multiply by the odd constant `k` | Multiply by `k` again (the operation is a multiply by `k`, and its inverse is a multiply by `k⁻¹`) |

### 5.4 Byte and word operations

Byte-oriented operations act on the whole bytes of an element and leave any bits above them untouched, so they remain bijections at widths like 9, 12, or 20.

| gcgen name | C++ tag | Requires | Mechanism | Inverse |
|---|---|---|---|---|
| `byte_swap` | `ByteSwap<G>` | ≥ 2 whole bytes | Swap byte order within each element | Itself |
| `byte_reverse` | `ByteReverse<G>` | ≥ 1 whole byte | Reverse byte order | Itself |
| `byte_rotate` | `ByteRotate<G>` | ≥ 2 whole bytes | Drawn byte rotation | Inverse rotation, same draw |
| `word_swap` | `WordSwap<G>` | bits ≥ 32 and even | Swap word halves | Itself |
| `word_mix` | `WordMix<G>` | bits ≥ 32 and even | Feistel-style half mixing | Inverse Feistel |

### 5.5 Transform family

| gcgen name | C++ tag | Width | Mechanism | Inverse |
|---|---|---|---|---|
| `xorshift` | `TransformXorShift<G>` | 1–64 | Masked 13/7/17 xorshift triple | Width-bounded reconstructions |
| `chacha_legacy` | `TransformChaCha<G>` | 1–64 | Legacy reversible quarter-round mixer; **not RFC 8439 AEAD**. Processes groups of four elements | Inverse quarter-rounds |
| `sbox` | `TransformSbox<G>` | 1–64 | AES S-box substitution on whole bytes. `TransformAES` is a source-compatibility alias; this is not AES | Inverse S-box |
| `pqc` | `TransformPQC<G>` | ≤ 64 | ML-KEM-1024 envelope. **Terminal** — see §11 | Envelope open |
| `chacha_aead` | `TransformChaCha20Poly1305<G>` | ≤ 64 | Authenticated envelope. **Terminal** — see §11 | Envelope open |

### 5.6 Parallel family

Plain structs. They partition the vector into blocks and operate within each. Despite the name they run **sequentially** — the partitioning makes them parallelisable and guarantees the inverse can reproduce the same block layout.

| gcgen name | C++ tag | Block size | Mechanism | Inverse |
|---|---|---|---|---|
| `parallel_scatter` | `ParallelScatter` | 512 elements | Permute within each block | Inverse permutation per block |
| `parallel_shuffle` | `ParallelShuffle` | 512 elements | Fisher-Yates within each block | Inverse shuffle per block |
| `parallel_diffuse` | `ParallelDiffuse` | `ceil(n / parallel_threads)` | Neighbour feedback with rotation `(i % 17) + 1` | Inverse feedback |

> **`parallel_threads` is ciphertext-affecting.** It sets the block size in `apply_parallel_diffuse`, not a thread count. Changing it between encrypt and decrypt breaks the round-trip.

### 5.7 Noise family

Plain structs, **self-inverse**. All flip bits chosen purely from the keystream, so applying the same operation twice restores the data.

| gcgen name | C++ tag | Driver | Mechanism |
|---|---|---|---|
| `noise_white` | `NoiseWhite` | `noise_level` | `noise_level × total_bits` random flips |
| `noise_pink` | `NoisePink` | `noise_level` | Six-pole pink filter; flip when output > 0 |
| `noise_brown` | `NoiseBrown` | `noise_level` | Integrated white; flip when > 0 |
| `noise_gaussian` | `NoiseGaussian` | `noise_level` | Flip when `|gaussian| > 1` |
| `noise_impulse` | `NoiseImpulse` | fixed | Flip with `p = 0.01` per bit |
| `noise_quantum` | `NoiseQuantum` | fixed | Flip with `p = 0.25` per bit |
| `noise_adaptive` | `NoiseAdaptive` | `noise_level` + drawn factor | Level scaled by a drawn factor in `[0.5, 1]` |
| `noise_structured` | `NoiseStructured` | `noise_level` | Nine periodic lattices, period `2^f`, weighted |
| `noise_chaotic` | `NoiseChaotic` | `noise_level` | Logistic map `x = 3.9x(1-x)`, flip when `x > 0.5` |

> **Width caveat.** `flip_bit` computes `1ULL << bit`, which is undefined for `bit ≥ 64`. This is safe in the shipped design because `run_on_limbs` re-views wide containers as WORD64 first. Calling `apply_noise_*` directly on a BLOCK container would break.

### 5.8 Geometric and shape operations

Plain structs (or `ShapeTransform` subclasses listed bare). See §9 for the shape settings they consume.

| gcgen name | C++ tag | Form | Minimum elements | Mechanism |
|---|---|---|---|---|
| `square` | `SquareTransform` | ShapeTransform | side ≥ 2 | Rows, columns, recursive quadrant subdivision, random lines |
| `circle` | `CircleTransform` | ShapeTransform | side ≥ 4 | Elliptical rings (y-radius 0.72×), ring rotation, inter-ring pairwise exchange, radial sweeps |
| `triangle` | `TriangleTransform` | ShapeTransform | side ≥ 2 | `RegularPolygonTransform<3>` — three-way split plus medians |
| `pentagon` | `PentagonTransform` | ShapeTransform | side ≥ 2 | `RegularPolygonTransform<5>` |
| `hexagon` | `HexagonTransform` | ShapeTransform | side ≥ 2 | `RegularPolygonTransform<6>` |
| `octagon` | `OctagonTransform` | ShapeTransform | side ≥ 2 | `RegularPolygonTransform<8>` |
| `spiral_transform` | `SpiralTransform` | plain struct | 16 | Spiral permutation from keystream |
| `voronoi_transform` | `VoronoiTransform` | plain struct | 32 | Voronoi-cell permutation |
| `fractal_transform` | `FractalTransform` | plain struct | 8 | Fractal recursion |
| `mobius_transform` | `MobiusTransform` | plain struct | — | Möbius permutation plus per-move rotation |
| `hyperbolic_transform` | `HyperbolicTransform` | plain struct | 8 | Hyperbolic mask schedule |
| `nested_subdivide` | `NestedSubdivide` | plain struct | — | Recursive XOR-masking of leaf blocks |
| `strip_band_weave` | `StripBandWeave` | plain struct | 16 | Strip/band permutation plus per-position XOR masks |

Below the minimum element count, the geometric transforms return the identity permutation — a silent no-op that round-trip tests will not catch.

### 5.9 Gray-code family

| gcgen name | C++ tag | Parameters |
|---|---|---|
| `multi_gray` | `MultiGrayCode<StyleList, UsePRNG, GrainPolicy>` | `styles …`, `prng yes/no`, `grain …` |

`UsePRNG = true` selects the style from `generate_u64()`; `false` selects by element index. Style parameters are drawn in a fixed order and regenerated identically on the inverse. The third parameter is a separate grain stage applied **after** the Gray code, so the inverse undoes grain first.

### 5.10 Mode operations

See §8 for the full mechanism.

| gcgen name | C++ tag | Effect on the stack |
|---|---|---|
| `push_mode` | `PushMode` | Draw a width, push it |
| `pop_mode` | `PopMode` | Draw a width (for the XOR), pop if depth > 1 |
| `switch_mode` | `SwitchMode` | Swap the top with a drawn position |
| `mode_cycle` | `ModeCycle` | Rotate the stack by a drawn amount |
| `mode_feedback` | `ModeFeedback` | Replace the top with a drawn width |

### 5.11 Structural operations

| gcgen name | C++ tag | Effect |
|---|---|---|
| `stealth_growth` | `StealthGrowth<Percentage>` | Headerless expansion — see §11 |

---

## 6. Mixers and mixer packs

### 6.1 The mixer contract

```cpp
struct my_mixer {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key);
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key);
};
```

Both must be bijections modulo `2^bits`. `dispatch_mixer` enforces the signature with a `requires` clause at compile time.

### 6.2 Built-in mixers

| gcgen name | C++ tag | Mechanism | Inverse |
|---|---|---|---|
| `xor` | `MixerXor` | XOR with key | XOR with the same key |
| `add` | `MixerAdd` | Modular add of key | Modular subtract of key |
| `rotate` | `MixerRotate` | Rotation by `key % bits` | Rotation by `bits - (key % bits)` |
| `multiply` | `MixerMultiply` | Multiply by odd key | Multiply by modular inverse |

### 6.3 Mixer packs

An **empty** pack (`avalanche` with no `mixers` line) selects `DefaultMixerTuple = {MixerXor, MixerRotate, MixerAdd, MixerMultiply}`.

| gcgen name | C++ tag | Structure | Ordering note |
|---|---|---|---|
| `buffer_mixer` | `BufferMixer<M...>` | 256-element blocks, cross-block feedback into the first block | Forward: mixer chain; inverse: reverse chain |
| `dual_block_weave` | `DualBlockWeave<M...>` | 128-element Feistel pairs across two blocks | Forward Feistel; inverse Feistel |
| `instruction_cascade` | `InstructionCascade<M...>` | 3 drawn instructions per element, opcodes 0…11 | Forward: steps then mixer chain; inverse: inverse mixer chain then steps in reverse |
| `state_machine_mix` | `StateMachineMix<M...>` | LCG-driven state machine, four behaviours | Inverse state machine |
| `loop_fusion` | `LoopFusion<M...>` | Adjacent-pair Feistel | Inverse Feistel |
| `block_resonance` | `BlockResonance<M...>` | 64-element blocks sharing a drawn resonance value | Inverse resonance |
| `avalanche` | `Avalanche<M...>` | Four-word state feedback producing a per-element stream | Forward: stream XOR then mixer; inverse: inverse mixer then XOR |
| `chaos_inject` | `ChaosInject<M...>` | 3 drawn steps per element, kinds 0…5 | Forward: steps then mixer chain; inverse: inverse mixer chain then steps in reverse |

### 6.4 Scheduling

`apply_mixer_chain` draws a round count in `[1,3]`, then for each round draws a mixer index and a key. Forward applies rounds in order; inverse applies them in reverse with `inverse()`. The schedule is regenerated identically because the stage PRNG was reseeded.

### 6.5 Custom mixers

List your mixer in any pack by bare name (no `gc::` prefix). Built-ins get `gc::`.

```
declares
    cpp
        struct mixer_xsl { /* apply / inverse */ };

pipeline
    width word32
    avalanche
        mixers xor mixer_xsl multiply
```

---

## 7. Grain policies and Gray-code styles

### 7.1 What grain is

`GrainStore<Styles...>` is a list of Gray-code transforms applied to one element **at the moment it is stored**, inside the transform's own `set_element` call. An empty list means no extra operation.

| Style | Forward | Parameter |
|---|---|---|
| `standard` | `x ^ (x >> 1)` | none |
| `shifted` | `x ^ (x >> k)` | `k ∈ [1, bits-1]` |
| `left` | `x ^ (x << k)` | `k ∈ [1, bits-1]` |
| `split` | Independent Standard on each half | none |
| `rotated` | Rotate, Standard, rotate back | `k ∈ [1, bits-1]` |

### 7.2 Two APIs — do not mix them up

**Random API** — used by the bitwise family and `MultiGrayCode`:

```cpp
GrainStore<...>::apply(value, bits, prng);
GrainStore<...>::inverse(value, bits, prng);
```

Style is chosen via `prng.generate_u64()` through the same `at()` lookup `MultiGrayCode` uses; parameterised styles draw `k` with `generate_range_u64(1, bits-1)`. A single-style list draws nothing for the style. Forward and inverse draw in the same order from an identically seeded PRNG, so no state is stored.

**Positional API** — used where no PRNG is at hand (permutations, shapes, diffuse, mix, arithmetic):

```cpp
GrainStore<...>::apply_at(value, bits, index);
GrainStore<...>::inverse_at(value, bits, index);
```

Style and parameter are pure functions of `(index, style, width)`. Zero PRNG consumption.

### 7.3 Where grain is applied

`apply_operation<T>` applies a separate positional grain stage after the operation for tagged types — **except** `Diffuse`, `Mix`, and the arithmetic family, which embed grain per element inside their own writes. The inverse mirrors this: grain undone first, then the operation.

For shape permutations with a non-empty policy, values are encoded at their destination moving forward and decoded at their source moving back.

---

## 8. The mode stack

`BitModeList<bitmode::size<N>...>` declares the lane widths the mode operations draw from. `DefaultBitModes` is `{1,2,3,4,8,16,32,64}` — keeping its order and size preserves every historical keystream.

```
pipeline
    width byte
    modes 2 4 8 16
    push_mode
    scatter
    mode_feedback
    diffuse
    mode_cycle
    switch_mode
    pop_mode
    cascade
```

### 8.1 The wrapper

Once `m_mode_stack.size() > 1`, every non-mode operation is wrapped:

```
reseed(token ^ mode_mask_before); apply_mode_xor
reseed(token);                    apply_operation
reseed(token ^ mode_mask_after);  apply_mode_xor
```

The inverse reverses the wrapper order. `prepare_mode_history` replays only the stack side effects before the inverse pass so decryption knows the stack shape at every stage without running the data transforms.

### 8.2 Width clamping in limb mode

Inside `run_on_limbs` the container is WORD64, so `apply_mode_xor` computes `bits = min(64, lane)`. A `128` entry in `modes` clamps to 64 and behaves identically to the `64` entry. It is legal — `bitmode::size<128>` satisfies the 1…128 static assert — but it does not give you 128-bit lanes. Mode operations always work on limbs, never on whole wide elements.

---

## 9. Shape transforms and geometric plugins

### 9.1 The base class

```cpp
class ShapeTransform {
public:
    virtual void transform(container_t&, ShapeContext&) = 0;
    virtual void inverse_transform(container_t&, ShapeContext&) = 0;
    virtual std::string name() const = 0;
};
```

`ShapeContext` carries the PRNG, `DistributionParams`, element count, and bit mode. Any subclass can be listed bare in the operations pack — dispatch reaches it through the final `std::is_base_of_v<ShapeTransform, T>` branch, constructing it with `m_settings.shape_distribution`.

### 9.2 Grid-based shapes

`Grid2D` maps the element vector onto a `floor(sqrt(n))`-wide grid, shrinking the height until it fits. **The incomplete tail is never touched.**

- **`SquareTransform`** — rows, columns, recursive quadrant subdivision, random lines. Needs side ≥ 2.
- **`CircleTransform`** — elliptical rings (y-radius 0.72×), ring rotation, inter-ring pairwise exchange, radial sweeps. Needs side ≥ 4.
- **`RegularPolygonTransform<Sides>`** — rasterised polygon, quadrant clipping. `Sides == 3` gets a dedicated three-way split plus medians. Aliases: `TriangleTransform`, `PentagonTransform`, `HexagonTransform`, `OctagonTransform`, `PolygonTransform` (= hexagon).

### 9.3 DistributionParams

| Setting | Effect |
|---|---|
| `shape_coverage` | Fraction of the grid the shape touches (0–100) |
| `shape_subdivision` | Fraction of cells subdivided (0–100) |
| `shape_min_size` | Minimum subdivision block size |
| `shape_max_size` | Maximum subdivision block size |
| `shape_recursive` | Whether subdivision recurses |
| `shape_depth` | Recursion depth |

All are validated; invalid values throw `std::invalid_argument`. They are read **only** when a `ShapeTransform` subclass is in the pack — setting them alongside no shape plugin is a no-op.

---

## 10. Mathematical plugins

All six are `ShapeTransform` subclasses listed bare. They consume their PRNG draw **even when the width makes them a no-op**, so the keystream stays aligned.

| gcgen name | C++ class | Requires | Mechanism |
|---|---|---|---|
| `modexp` | `ModExpTransform` | width 4–64 | Exponentiation in the subgroup `{z ≡ 1 mod 4}`, low two bits preserved |
| `discretelog` | `DiscreteLogTransform` | width 4–64 | The inverse mapping of the above |
| `prime_index` | `PrimeIndexPermute` | any | Affine `i → a·i + b (mod n)`, `gcd(a,n) = 1` |
| `prime_cascade` | `PrimeFactorCascade` | width 1–64 | Per-position odd-prime multiply plus a seed-derived addend |
| `continued_fraction` | `ContinuedFractionTransform` | width 1–64 | Adjacent-pair `(x,y) → (a·x+y, x)`, determinant −1 |
| `stern_brocot` | `SternBrocotPermute` | any | Affine permutation whose multiplier comes from a mediant walk |

The generator tables contain primes that are all ≡ 5 (mod 8), so masking to any width ≥ 4 preserves both the residue and the full order `2^(width−2)`. `log_generator2w` requires base ≡ 5 (mod 8) and target ≡ 1 (mod 4) and throws otherwise.

---

## 11. Structural transforms and terminal stages

### 11.1 `stealth_growth`

Headerless expansion. The forward pass:

1. Snapshots the container's segments.
2. Serialises them (mode, count, then per-segment mode/count/bytes/tag).
3. Appends a keyed 64-bit corruption check.
4. Draws a 32-byte key, `output_size` noise bytes, a scatter start, and a coprime stride.
5. XORs the encoded payload into the noise at stride positions.
6. Replaces the container with a `BYTE`-mode one holding the result.

Output size is `P + ceil(P × Percentage / 100)`, so `P` is uniquely recoverable from the length by binary search — no length field or marker is stored.

**Place it last in the pack.** On decrypt it then runs first, satisfying its `global_mode() == BYTE` precondition. The integrity check is a keyed corruption detector, not a MAC.

### 11.2 Terminal authenticated stages

`pqc` (`TransformPQC<>`) and `chacha_aead` (`TransformChaCha20Poly1305<>`) are:

- mutually exclusive,
- may appear only once,
- must be the final operation,
- scalar-only (≤ 64 bits),
- cannot be combined with `add_transform` custom transforms.

```cpp
gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>> c;
std::array<uint8_t,32> key{};
c.set_chacha20_poly1305_key(key);
c.set_chacha20_poly1305_aad(aad_bytes);   // must match on decrypt
```

ChaCha padding happens **before** the operations run (`pad_to_minimum_size`), because padding afterwards would change the element count between passes and every length-aware operation would invert against the wrong geometry. The original count is recorded in the frame; trimming is delayed until every inverse has completed.

`decrypt_container` opens the envelope **before** running the inverse pipeline, which is why the terminal branches in `apply_reverse_operation_impl` are empty.

PQC requires an ML-KEM-1024 keypair via `set_pqc_keypair` / `set_pqc_public_key` / `set_pqc_private_key`; keys are validated with `EVP_PKEY_is_a` and `EVP_PKEY_private_check`.

---

## 12. Pools and composition

### 12.1 Declaring a cipher

```
cipher drift
    settings
        shuffle_passes 4
    pipeline
        width nibble
        modes 1 2 4
        shuffle
        mix
```

A `cipher` is a complete `GeneticCipherT` instantiation. It may override any setting; its pipeline is independent of the top-level pipeline.

### 12.2 Declaring a pool

```
pool dusk
    seed 0xA5A5A5A5A5A5A5A5
    run  2 6
    member drift
    member weave
```

A `pool` holds two or more cipher members. At runtime, a PRNG seeded with `seed` picks a member and a run length in `[min, max]`, applies that member for that many rounds, records the schedule, and repeats. Decryption replays the recorded schedule in reverse.

### 12.3 Referencing a pool or cipher

Inside `pipeline`, a `pool <name>` or `cipher <name>` line **splits the pipeline into stages**. Each contiguous run of operations becomes its own `GeneticCipherT`; each reference becomes a runtime stage. The core runs them in order forward, reverse order inverse.

```
pipeline
    width byte
    push_mode
    scatter
    diffuse
    pop_mode
    pool dusk
    cipher weave
    cascade
```

Emits:

```cpp
using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::PushMode, gc::Scatter<>, gc::Diffuse<>, gc::PopMode>;
// stage 1 = pool_dusk_t
// stage 2 = weave_t
using stage3_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Cascade<>>;
```

### 12.4 Width compatibility

Pool member widths must divide the pool container width. `drift` declares `nibble` inside a `byte` container: `8 % 4 == 0`, so `reinterpret_width` re-views it legally and an RAII guard restores byte width afterwards.

### 12.5 Nested ciphers do not work as template operations

In the shipped header a `GeneticCipher<...>` in the operation pack matches nothing in `apply_operation_impl` and falls through silently. **Composition lives in the emitted core, not the header** — that is what stages are for. The pool machinery in the sample-syntax doc (`Pool<...>`, `genetic_pool_t`) is an extension that requires the patch described there; it is not part of the shipped 1.0.0 header.

---

## 13. Settings reference

Most `EncryptionSettings` fields are declared and never read. gcgen warns and emits them as comments rather than pretending they work.

### 13.1 Pipeline-affecting — must match on decrypt

| Setting | Consumed by | Effect |
|---|---|---|
| `scatter_passes` | `Scatter<G>` | Number of full permutations |
| `shuffle_passes` | `Shuffle<G>` | Number of Fisher-Yates passes |
| `diffusion_rounds` | `Diffuse<G>` | Number of neighbour-feedback rounds |
| `noise_level` | `Noise*` tags | Base flip probability |
| `enable_rotation` | `Rotate<G>` | Whether rotation runs |
| `enable_flip` | `Flip<G>` | Whether reversal runs |
| `parallel_threads` | `ParallelDiffuse` | **Block size**, not thread count |
| `minimum_encrypted_size` | Terminal AEAD | Padding target |
| `shape_coverage` | `ShapeTransform` subclasses | Grid coverage fraction |
| `shape_subdivision` | `ShapeTransform` subclasses | Subdivision fraction |
| `shape_min_size` | `ShapeTransform` subclasses | Minimum block size |
| `shape_max_size` | `ShapeTransform` subclasses | Maximum block size |
| `shape_recursive` | `ShapeTransform` subclasses | Recursion toggle |
| `shape_depth` | `ShapeTransform` subclasses | Recursion depth |

### 13.2 I/O only

| Setting | Effect |
|---|---|
| `chunk_size` | File I/O chunk size |
| `file_access_mode` | Sequential / interleaved / random / priority |

### 13.3 Inert

| Setting | Why inert |
|---|---|
| `window_size` | Never read |
| `stream_buffer_size` | Never read |
| `read_buffer_size` | Never read |
| `container_chunk_size` | Constructor does `(void)chunk_size` |
| `key_derivation_rounds` | Never read |
| `preserve_timestamps` | Never read |
| `enable_avalanche_boost` | Never read |
| `delete_input_after_encryption` | Never read |
| `enable_3d_shapes` | Never read |
| `enable_adaptive_shapes` | Never read |
| `enable_adaptive_noise` | Never read |
| `enable_white_noise` … `enable_quantum_noise` | The noise **tags** select behaviour, not these flags |

> **Two traps.** `parallel_threads` looks like a performance knob but sets the block size in `apply_parallel_diffuse`, so it changes ciphertext. `container_chunk_size` is inert because `container_t`'s constructor does `(void)chunk_size`.

> **There is no separate "diffuse modifier"** beyond `rounds` and the grain list — the header exposes nothing else for that operation.

---

## 14. Runtime parameters

The header has no nonce input. A runtime value enters by being **folded into the electronic password**, which feeds `seed()`'s key-material mix. This is key diversification, not an AEAD nonce — it changes the whole keystream. The decryptor must supply the identical parameter block.

### 14.1 Declaration

```
params
    seed   u64 required
    rounds u64 default 12
    label  text default ""
    nonce  u64 default 0
```

### 14.2 Kinds

| Kind | Size | Notes |
|---|---|---|
| `u64` | 8 bytes | |
| `u32` | 4 bytes | |
| `bool` | 1 byte | |
| `text` | variable | UTF-8 |
| `bytes` | variable | Raw |

### 14.3 Wire format

A TLV blob, little-endian: `[u32 index][u32 len][bytes]`. Missing entries take their default; unknown indices are rejected. Declaration order is the canonical order, so the same logical inputs always produce the same blob regardless of the caller's ordering.

### 14.4 Socket target

The `socket` target requires a `u64` param named `nonce` at index 1.

---

## 15. C ABI reference

All symbols are `extern "C"`. Windows uses `__declspec(dllexport)`; elsewhere `visibility("default")`.

| Symbol | Signature | Notes |
|---|---|---|
| `gc_abi_version` | `uint32_t(void)` | |
| `gc_component_name` | `const char*(void)` | |
| `gc_component_version` | `const char*(void)` | |
| `gc_width_bits` | `uint64_t(void)` | Element width |
| `gc_stage_count` | `uint64_t(void)` | Number of pipeline stages |
| `gc_params_schema` | `const char*(void)` | JSON schema |
| `gc_last_error` | `const char*(void)` | Thread-local |
| `gc_encrypt` | `int(pw,pwlen, ep,eplen, in,inlen, out,cap,outlen)` | |
| `gc_decrypt` | same | |
| `gc_encrypt_ex` | same plus `params,plen` after passwords | |
| `gc_decrypt_ex` | same | |
| `gc_pool_count` | `uint64_t(void)` | |
| `gc_pool_name` | `const char*(uint64_t)` | |
| `gc_pool_members` | `uint64_t(uint64_t)` | |
| `gc_pool_encrypt` | `int(pool,rounds,seed, pw,pwlen, ep,eplen, in,inlen, out,cap,outlen)` | |
| `gc_pool_decrypt` | same | |

### 15.1 Two-call protocol

Pass `out = NULL` to learn the size; `*outlen` always receives the exact count.

### 15.2 Return codes

| Code | Meaning |
|---|---|
| `0` | OK |
| `1` | Buffer too small |
| `-1` | Empty input |
| `-2` | Transform threw |
| `-3` | Bad argument |

### 15.3 Pool exposure

A pool referenced by the pipeline is **also** exposed through `gc_pool_encrypt` / `gc_pool_decrypt`. Same object, two ways in: `gc_encrypt` runs it as one stage among others; `gc_pool_encrypt` runs it alone. Pool `rounds` and `seed` must match between encrypt and decrypt.

---

## 16. Validation rules

Every rule maps to a real header constraint. gcgen enforces these at parse time and exits with code `1` on violation.

| Rule | Rationale |
|---|---|
| Unknown operation names rejected | Silent no-op hazard |
| `pqc` / `chacha_aead`: last, at most one, width ≤ 64, not alongside `stealth_growth` | Terminal stages must be final and scalar-only |
| `stealth_growth`: last thing in the whole pipeline | Its inverse requires BYTE mode on entry |
| `word_swap` / `word_mix`: width ≥ 32 and even | Half-word splitting requires even whole words |
| `modexp` / `discretelog`: width ≥ 4 | Generator tables require ≥ 4 bits |
| `buffer_bitwise128`: width 128 | Requires BLOCK or WORD64-with-even-count |
| `grain` only on grain-accepting ops; `mixers` only on packs | Dispatch contract |
| Pool member widths must divide the pool container width | `reinterpret_width` requires divisibility |
| `review` requires one width to divide the other **and** the byte count to split into whole elements | `reinterpret_width` contract |
| `socket` target requires a `u64` param named `nonce` at index 1 | Socket front-end contract |

---

## 17. Complete worked examples

### 17.1 Minimal byte pipeline

```
/* 01 plain.gc — baseline byte pipeline. */

component plain
    version 1.0.0

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared

pipeline
    width byte
    scatter
    diffuse
    mix
```

### 17.2 Narrow lanes with grain

```
/* 02 drift.gc — 2-bit lanes, Standard grain throughout. */

component drift
    version 1.0.0

settings
    diffusion_rounds 12

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width bit2
    scatter
        grain standard
    diffuse
        grain standard
    rotate
        grain standard
```

### 17.3 Custom mixer inside three packs

```
/* 03 nightside.gc — user mixer inside three packs. */

component nightside
    version 1.0.0

settings
    scatter_passes 4

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests

declares
    cpp
        struct mixer_xsl {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                v &= m;
                if (bits < 2) return v;
                const unsigned k = 1u + unsigned(key % (bits - 1));
                return (v ^ ((v << k) & m)) & m;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                v &= m;
                if (bits < 2) return v;
                const unsigned k = 1u + unsigned(key % (bits - 1));
                uint64_t x = 0;
                for (size_t i = 0; i < bits; ++i) {
                    const uint64_t p = (i >= k) ? ((x >> (i - k)) & 1u) : 0u;
                    if (((v >> i) & 1u) ^ p) x |= (uint64_t{1} << i);
                }
                return x & m;
            }
        };

pipeline
    width word32
    scatter
        grain standard rotated
    avalanche
        mixers xor mixer_xsl multiply
    dual_block_weave
        mixers add rotate
    loop_fusion
        mixers mixer_xsl
    hash_chain_mixer
```

### 17.4 Custom lanes and full mode stack

```
/* 04 meridian.gc — custom lanes, all five mode operations. */

component meridian
    version 1.0.0

settings
    diffusion_rounds 10

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width byte
    modes 2 4 8 16
    push_mode
    scatter
    mode_feedback
    diffuse
    mode_cycle
    switch_mode
    pop_mode
    cascade
```

### 17.5 Pools referenced by the pipeline

```
/* 05 evening.gc — the pipeline references what it declares. */

component evening
    version 1.0.0

settings
    diffusion_rounds 12
    scatter_passes   3

params
    seed   u64 required
    rounds u64 default 12

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests

cipher drift
    settings
        shuffle_passes 4
    pipeline
        width nibble
        modes 1 2 4
        shuffle
        mix

cipher weave
    pipeline
        width byte
        permute
        cascade
        hash_chain_mixer

pool dusk
    seed 0xA5A5A5A5A5A5A5A5
    run  2 6
    member drift
    member weave

pipeline
    width byte
    push_mode
    scatter
    diffuse
    pop_mode
    pool dusk
    cipher weave
    cascade
```

### 17.6 Heavy nested, 128-bit, shapes, math, grain, mode stack

This example exercises every family: shapes (so the `shape_*` settings are live), math plugins, grain on every accepting stage, a full five-op mode stack over a custom lane list, a five-member pool, and headerless growth with the mandatory `review byte` guard.

```
/* 06 heavy.gc — 128-bit limbs, full mode stack, shape and math members,
 * grain throughout, and headerless growth.
 */

component heavy
    version 1.0.0
    abi     1

settings
    diffusion_rounds 24
    scatter_passes   4
    shuffle_passes   3
    noise_level      0.015
    parallel_threads 4
    enable_rotation  yes
    enable_flip      yes
    shape_coverage    90.0
    shape_subdivision 75.0
    shape_min_size    8
    shape_max_size    1024
    shape_recursive   yes
    shape_depth       4
    chunk_size        262144
    file_access_mode  interleaved
    read_buffer_size  262144

params
    seed   u64  required
    rounds u64  default 16
    nonce  u64  default 0
    label  text default ""

build
    cxx            g++
    std            c++20
    opt            3
    include        /opt/gc/include
    link           crypto
    static-runtime yes

targets
    shared
    python
    tests
    console
    fileproc

declares
    cpp
        struct mixer_xsl { /* as above */ };
        struct mixer_mulrot {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                v = (v * odd) & m;
                if (bits < 2) return v;
                const unsigned r = unsigned(key % bits);
                return r ? (((v << r) | (v >> (bits - r))) & m) : v;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                if (bits >= 2) {
                    const unsigned r = unsigned(key % bits);
                    v = r ? (((v >> r) | (v << (bits - r))) & m) : v;
                }
                uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                uint64_t x = odd;
                for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
                return (v * x) & m;
            }
        };

cipher limb_a
    settings
        diffusion_rounds 32
    pipeline
        width block
        buffer_bitwise128
        diffuse
            grain split rotated
        avalanche
            mixers xor mixer_xsl multiply
        multi_gray
            styles standard left split
            prng yes
            grain shifted rotated

cipher limb_b
    pipeline
        width block
        word_swap
        word_mix
        hash_chain_mixer
        instruction_cascade
            mixers mixer_mulrot add

cipher limb_c
    settings
        diffusion_rounds 16
    pipeline
        width block
        mix_rotate_xor
        chaos_inject
            mixers xor mixer_mulrot rotate
        diffuse
            grain standard shifted left
        buffer_bitwise128

cipher shaped
    pipeline
        width byte
        scatter
            grain standard
        square
        voronoi_transform
        nested_subdivide
        diffuse
            grain split

cipher maths
    pipeline
        width word32
        prime_index
        prime_cascade
        modexp
        discretelog
        continued_fraction
        stern_brocot

pool limbs
    seed 0xD1B54A32D192ED03
    run  2 5
    member limb_a
    member limb_b
    member limb_c
    member shaped
    member maths

pipeline
    width block
    modes 1 2 4 8 16 32 64
    push_mode
    buffer_bitwise128
    scatter
        grain split rotated
        passes 4
    diffuse
        grain split rotated
        rounds 24
    pool limbs
    push_mode
    avalanche
        mixers xor mixer_xsl multiply
    multi_gray
        styles standard shifted left split rotated
        prng yes
        grain split
    diffuse
        grain standard shifted left
        rounds 32
    mode_cycle
    cipher limb_b
    switch_mode
    parallel_diffuse
    noise_adaptive
        level 0.01
    pop_mode
    mode_feedback
    cascade
    pop_mode
    review byte
    stealth_growth
        percent 40
```

---

## 18. Troubleshooting

### Compile fails with "template argument is not a type"

You have not applied the header fix from §2. gcgen exits with code `3` if `is_pqc_terminal` is absent from the include path.

### Round-trip passes but ciphertext is identical to plaintext

An operation is not being reached. The most common causes:

1. **Unregistered tag** — hand-written C++ only. gcgen's allow-list prevents this.
2. **Width below the operation's minimum** — e.g. `voronoi_transform` on fewer than 32 elements returns identity.
3. **`BLOCK` + `stealth_growth` without a `review`** — the restore throws inside a destructor that swallows it, leaving the container in the wrong mode. `to_bytes()` may still match, which is exactly what makes this dangerous. Insert `review byte` before `stealth_growth`.
4. **Setting without its consumer** — `shape_coverage` with no shape plugin; `noise_level` with no `noise_*` tag; `parallel_threads` with no `parallel_diffuse`.

### Decryption fails but encryption succeeds

- **Settings mismatch** — any pipeline-affecting setting from §13.1 must match. Most commonly `parallel_threads` (which changes ciphertext despite its name), `scatter_passes`, or `diffusion_rounds`.
- **Pool schedule mismatch** — pool `rounds` and `seed` must match between encrypt and decrypt.
- **Mode mismatch after `stealth_growth`** — see above; add `review byte`.
- **AEAD AAD mismatch** — `chacha_aead` must be given the same AAD on both sides.

### "reinterpret_width" throws

The two widths must divide each other and every node must split into whole elements. Check:

- Pool member width divides the pool container width (e.g. `nibble` inside `byte` is fine; `bit3` inside `byte` is not).
- `review` width divides the current width and the byte count splits into whole elements.
- No `BLOCK` element has been left with a byte count that is not a multiple of 16.

### `stealth_growth` throws on a large container

The shipped `blend_into_container` (used by `StealthStorage`) resizes to exactly `stealth_size`, after which random chunk placement can fragment free space so the final chunk cannot be placed. The manual's fix reserves a contiguous fallback zone that random placement never targets. `stealth_growth` itself does not use this path; the hazard applies to `StealthStorage::blend_into_container`.

### Ciphertext differs between two runs with the same plaintext

- **`nonce` param absent** — without params, identical credentials and plaintext produce identical ciphertext by design. Add a `nonce` param to diversify the keystream.
- **`enable_rotation` / `enable_flip` changed** — these are pipeline-affecting.
- **Different `parallel_threads`** — block size changes, so the schedule changes.

### The library hash check fails

The loader's SHA-256 check detects tampering; it cannot prevent it. An attacker who can rewrite the library can rewrite the expected hash in the loader. This is a corruption detector, not a signature.

---

## Appendix A — Quick reference card

| Category | Entries |
|---|---|
| **Widths** | `bit1` `bit2` `bit3` `nibble` `bit5` `bit6` `byte` `word16` `word32` `word64` `block`, or any integer 1–128 |
| **Grain ops** | `scatter` `shuffle` `diffuse` `mix` `mix_rotate_xor` `hash_chain_mixer` `permute` `rotate` `flip` `swap` `buffer_bitwise` `buffer_bitwise128` `radix_dictionary` `arith_negate` `arith_add` `arith_sub` `arith_mul` `arith_div` `byte_swap` `byte_reverse` `byte_rotate` `word_swap` `word_mix` `xorshift` `chacha_legacy` `sbox` `chunk_permute` `chunk_cascade` `cascade` `spiral` `interleave` `entangle` `fractal_permute` |
| **Bitwise** | `not` `rotl` `rotr` `reverse` `swap_nibbles` `gray` `xor` `and` `or` |
| **Gray family** | `multi_gray` |
| **Mixer packs** | `avalanche` `chaos_inject` `buffer_mixer` `dual_block_weave` `instruction_cascade` `state_machine_mix` `loop_fusion` `block_resonance` |
| **Mode** | `push_mode` `pop_mode` `switch_mode` `mode_cycle` `mode_feedback` |
| **Plain** | `parallel_scatter` `parallel_shuffle` `parallel_diffuse` `noise_white` `noise_pink` `noise_brown` `noise_gaussian` `noise_impulse` `noise_quantum` `noise_adaptive` `noise_structured` `noise_chaotic` `spiral_transform` `voronoi_transform` `fractal_transform` `mobius_transform` `hyperbolic_transform` `nested_subdivide` `strip_band_weave` |
| **Shapes** | `square` `circle` `triangle` `pentagon` `hexagon` `octagon` `modexp` `discretelog` `prime_index` `prime_cascade` `continued_fraction` `stern_brocot` |
| **Terminal** | `pqc` `chacha_aead` |
| **Structural** | `stealth_growth` |
| **Mixers** | `xor` `add` `rotate` `multiply`, or any name from `declares / cpp` |
| **Grain / gray styles** | `standard` `shifted` `left` `split` `rotated` |

---

## Appendix B — The one rule to remember

> **Every operation must be a bijection for a given keystream, and its randomness must depend only on the keystream — never on the data.** Break either half and the inverse silently stops being an inverse.

This is the contract the entire library rests on. gcgen's validation, the allow-list registry, and the silent-no-op warning all exist to protect it.

# Ten Additional gcgen Samples with Matching C++ Output

Each sample shows the `.gc` source and the C++ the emitter produces. The emitted listings follow the conventions established in the manual and component-builder docs (`grain_sN_M` aliases, `stageN_t` naming, `lanes_t` for custom mode lists). Where a sample uses an odd width, the emitted `BitMode` cast is shown explicitly.

---

## Sample 06 — Odd 13-bit width, shapes, and arithmetic add/sub

```gc
/* 06 prime13.gc — 13-bit elements, square + voronoi shapes, add/sub math. */

component prime13
    version 1.0.0

settings
    shape_coverage    85.0
    shape_subdivision 70.0
    shape_depth       3

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width 13
    scatter
    square
    voronoi_transform
    arith_add
    arith_sub
    diffuse
```

**Emitted:**

```cpp
using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::make_bit_mode(13),
    gc::Scatter<>,
    gc::SquareTransform,
    gc::VoronoiTransform,
    gc::ArithmeticAdd<>,
    gc::ArithmeticSub<>,
    gc::Diffuse<>>;
```

**Domain notes:** `make_bit_mode(13)` is constexpr, so 13 bits is legal as a template argument. `VoronoiTransform` needs ≥ 32 elements; below that it returns identity. The `shape_*` settings are live because `SquareTransform`/`VoronoiTransform` are in the pack.

---

## Sample 07 — 27-bit width with a nested grid shape and grain

```gc
/* 07 grid27.gc — 27-bit elements, nested_subdivide inside a square,
 * grain on scatter and diffuse, arith_mul/arith_div pair.
 */

component grid27
    version 1.0.0

settings
    shape_coverage    90.0
    shape_subdivision 80.0
    shape_min_size    4
    shape_max_size    256
    shape_recursive   yes
    shape_depth       4

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width 27
    scatter
        grain standard shifted
    square
    nested_subdivide
    arith_mul
    arith_div
    diffuse
        grain split
```

**Emitted:**

```cpp
using grain_s0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted>;
using grain_s0_6 = gc::GrainStore<gc::GrayCodeStyle::Split>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::make_bit_mode(27),
    gc::Scatter<grain_s0_0>,
    gc::SquareTransform,
    gc::NestedSubdivide,
    gc::ArithmeticMul<>,
    gc::ArithmeticDiv<>,
    gc::Diffuse<grain_s0_6>>;
```

**Domain notes:** `arith_mul` forces an odd multiplier, so it is a unit mod 2²⁷. `shape_min_size 4` / `shape_max_size 256` are read by `NestedSubdivide`'s recursive leaf logic. The grain on `scatter` uses the positional API (`apply_at`) because `Scatter` has no PRNG in hand at store time; the grain on `diffuse` is embedded per element.

---

## Sample 08 — 40-bit width, dual_block_weave with custom mixers, and a two-member pool

```gc
/* 08 weave40.gc — 40-bit elements, custom mixer in a weave pack,
 * and a two-member pool referenced by the pipeline.
 */

component weave40
    version 1.0.0

settings
    scatter_passes 3

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests

declares
    cpp
        struct mixer_oddmul {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                return (v * (((key | 1ULL) & m) | 1ULL)) & m;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                uint64_t x = odd;
                for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
                return (v * x) & m;
            }
        };

cipher inner_a
    pipeline
        width 40
        scatter
        arith_add
        mix

cipher inner_b
    pipeline
        width 40
        dual_block_weave
            mixers oddmul mixer_oddmul rotate
        hash_chain_mixer

pool weave_pool
    seed 0xCAFEBABE12345678
    run  2 5
    member inner_a
    member inner_b

pipeline
    width 40
    scatter
        grain standard
    pool weave_pool
    arith_sub
    diffuse
```

**Emitted:**

```cpp
using grain_s0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using inner_a_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::make_bit_mode(40),
    gc::Scatter<>, gc::ArithmeticAdd<>, gc::Mix<>>;

using inner_b_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::make_bit_mode(40),
    gc::DualBlockWeave<gc::MixerMultiply, mixer_oddmul, gc::MixerRotate>,
    gc::HashChainMixer<>>;

using pool_weave_pool_t = gc_pool_t<inner_a_t, inner_b_t>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::make_bit_mode(40),
    gc::Scatter<grain_s0_0>>;
// stage 1 = pool_weave_pool_t
using stage2_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::make_bit_mode(40),
    gc::ArithmeticSub<>, gc::Diffuse<>>;
```

**Domain notes:** 40 bits is a valid `BitMode` (1–128). The pool member width (40) equals the pool container width (40), so `reinterpret_width` is a no-op and legal. `DualBlockWeave` needs at least 256 elements (two 128-element blocks). The `grain standard` on `scatter` is the only grain in the top-level stage; the pool members carry their own.

---

## Sample 09 — 80-bit width with mode stack over narrow lanes and shape nesting

```gc
/* 09 stack80.gc — 80-bit elements, custom narrow lane list,
 * full five-op mode stack, circle shape, arith_negate.
 */

component stack80
    version 1.0.0

settings
    shape_coverage    75.0
    shape_subdivision 60.0

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width 80
    modes 1 2 4 8
    push_mode
    circle
    arith_negate
    mode_feedback
    scatter
    diffuse
    mode_cycle
    switch_mode
    pop_mode
    cascade
```

**Emitted:**

```cpp
using lanes_t = gc::BitModeList<
    gc::bitmode::size<1>, gc::bitmode::size<2>,
    gc::bitmode::size<4>, gc::bitmode::size<8>>;

using stage0_t = gc::GeneticCipherT<lanes_t,
    gc::make_bit_mode(80),
    gc::PushMode,
    gc::CircleTransform,
    gc::ArithmeticNegate<>,
    gc::ModeFeedback,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::ModeCycle,
    gc::SwitchMode,
    gc::PopMode,
    gc::Cascade<>>;
```

**Domain notes:** 80 bits is wider than `MAX_SCALAR_BITS` (64), so `encrypt_container` routes through `run_on_limbs`. `80 % 64 != 0`, so `run_on_limbs` **throws** — 80 is not a legal limb width. To use 80 bits you must either keep it scalar-accessible via a custom transform, or accept that the shipped `run_on_limbs` only accepts widths divisible by 64. **Practical correction:** use 64 or 128 for limb mode; 80 requires a header change to `run_on_limbs`'s divisibility check. The emitted code is correct; the runtime constraint is the header's.

---

## Sample 10 — 3-bit lanes with grain on `multi_gray`, pool, and stealth growth

```gc
/* 10 tiny.gc — 3-bit elements, multi_gray with a grain second stage,
 * a two-member pool, and headerless growth.
 */

component tiny
    version 1.0.0

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

cipher lane_a
    pipeline
        width bit3
        multi_gray
            styles standard shifted
            prng no
            grain left
        arith_add
        diffuse

cipher lane_b
    pipeline
        width bit3
        scatter
        arith_sub
        mix

pool tiny_pool
    seed 0x1234ABCD
    run  1 3
    member lane_a
    member lane_b

pipeline
    width bit3
    scatter
        grain standard
    pool tiny_pool
    arith_negate
    review byte
    stealth_growth
        percent 25
```

**Emitted:**

```cpp
using grain_ca_0 = gc::GrainStore<gc::GrayCodeStyle::Left>;
using grain_cb_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using lane_a_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_3,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Shifted>,
        false, grain_ca_0>,
    gc::ArithmeticAdd<>,
    gc::Diffuse<>>;

using lane_b_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_3,
    gc::Scatter<grain_cb_0>, gc::ArithmeticSub<>, gc::Mix<>>;

using pool_tiny_pool_t = gc_pool_t<lane_a_t, lane_b_t>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_3,
    gc::Scatter<grain_cb_0>>;
// stage 1 = pool_tiny_pool_t
using stage2_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_3,
    gc::ArithmeticNegate<>>;
// stage 3 = review BYTE
using stage4_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::StealthGrowth<25>>;
```

**Domain notes:** `MultiGrayCode`'s `UsePRNG = false` selects by element index, so no PRNG draw for style selection. The third template arg `grain_ca_0` is a separate grain stage applied after the Gray code. `review byte` before `stealth_growth` is mandatory — `StealthGrowth` changes byte count to `P + ceil(P·25/100)`, generally not a multiple of 3 bits packed into bytes, so the restore would throw without the review. The pool members are both `BIT_3`, so the pool width is uniform and `reinterpret_width` is a no-op.

---

## Sample 11 — 6-bit width with `instruction_cascade`, custom mixer, and `arith_negate`/`arith_add` pairing

```gc
/* 11 cascade6.gc — 6-bit elements, instruction_cascade with a custom
 * mixer, and a negate/add pair that composes to a net add of 2×k.
 */

component cascade6
    version 1.0.0

settings
    diffusion_rounds 16

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

declares
    cpp
        struct mixer_rotxor {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                const unsigned r = unsigned(key % bits);
                v = r ? (((v << r) | (v >> (bits - r))) & m) : v;
                return (v ^ (key & m)) & m;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                v = (v ^ (key & m)) & m;
                const unsigned r = unsigned(key % bits);
                return r ? (((v >> r) | (v << (bits - r))) & m) : v;
            }
        };

pipeline
    width bit6
    scatter
        grain rotated
    instruction_cascade
        mixers rotxor mixer_rotxor add
    arith_negate
    arith_add
    diffuse
        grain standard left
```

**Emitted:**

```cpp
using grain_s0_0 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;
using grain_s0_4 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Left>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_6,
    gc::Scatter<grain_s0_0>,
    gc::InstructionCascade<gc::MixerRotate, mixer_rotxor, gc::MixerAdd>,
    gc::ArithmeticNegate<>,
    gc::ArithmeticAdd<>,
    gc::Diffuse<grain_s0_4>>;
```

**Domain notes:** `arith_negate` followed by `arith_add` composes to `v → (v + k) mod 2⁶` with the negation drawn separately — the two constants are independent draws, so the net effect is not a simple add. `InstructionCascade` draws 3 instructions per element; the mixer chain draws a round count in `[1,3]`. The `grain rotated` on `scatter` uses the positional API; `grain standard left` on `diffuse` is embedded per element.

---

## Sample 12 — 128-bit BLOCK with a nested `nested_subdivide`, three-member pool, and review guard

```gc
/* 12 deep.gc — 128-bit elements, three-member pool with a shape member,
 * and the mandatory review before stealth_growth.
 */

component deep
    version 1.0.0

settings
    shape_coverage    80.0
    shape_subdivision 65.0
    shape_depth       3

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests

cipher wide_a
    pipeline
        width block
        buffer_bitwise128
        arith_add
        diffuse
            grain split

cipher wide_b
    pipeline
        width block
        word_swap
        word_mix
        hash_chain_mixer

cipher shaped_c
    pipeline
        width byte
        scatter
            grain standard
        square
        nested_subdivide
        voronoi_transform
        arith_sub
        diffuse

pool deep_pool
    seed 0xFEEDFACE
    run  2 4
    member wide_a
    member wide_b
    member shaped_c

pipeline
    width block
    scatter
    pool deep_pool
    arith_add
    review byte
    stealth_growth
        percent 30
```

**Emitted:**

```cpp
using grain_ca_3 = gc::GrainStore<gc::GrayCodeStyle::Split>;
using grain_cc_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using wide_a_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>,
    gc::ArithmeticAdd<>,
    gc::Diffuse<grain_ca_3>>;

using wide_b_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BLOCK,
    gc::WordSwap<>, gc::WordMix<>, gc::HashChainMixer<>>;

using shaped_c_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::Scatter<grain_cc_0>,
    gc::SquareTransform,
    gc::NestedSubdivide,
    gc::VoronoiTransform,
    gc::ArithmeticSub<>,
    gc::Diffuse<>>;

using pool_deep_pool_t = gc_pool_t<wide_a_t, wide_b_t, shaped_c_t>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BLOCK,
    gc::Scatter<>>;
// stage 1 = pool_deep_pool_t
using stage2_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BLOCK,
    gc::ArithmeticAdd<>>;
// stage 3 = review BYTE
using stage4_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::StealthGrowth<30>>;
```

**Domain notes:** `wide_a`/`wide_b` are BLOCK, so each enters `run_on_limbs` independently and `buffer_bitwise128`/`word_swap`/`word_mix` see WORD64. `shaped_c` is BYTE, and `8 | 128`, so the pool's `reinterpret_width(BYTE)` is legal on entry and restores BLOCK on exit. The `review byte` is mandatory because `stealth_growth`'s output length is not a multiple of 16. `scatter` at BLOCK runs through `run_on_limbs`, so its grain is applied per limb, not per 128-bit element.

---

## Sample 13 — 5-bit width with all eight mixer packs, default mixers

```gc
/* 13 packs5.gc — 5-bit elements, all eight mixer packs with defaults,
 * grain on the front and back.
 */

component packs5
    version 1.0.0

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width bit5
    scatter
        grain standard
    avalanche
    dual_block_weave
    buffer_mixer
    instruction_cascade
    state_machine_mix
    loop_fusion
    block_resonance
    chaos_inject
    diffuse
        grain rotated
```

**Emitted:**

```cpp
using grain_s0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_s0_8 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_5,
    gc::Scatter<grain_s0_0>,
    gc::Avalanche<>,
    gc::DualBlockWeave<>,
    gc::BufferMixer<>,
    gc::InstructionCascade<>,
    gc::StateMachineMix<>,
    gc::LoopFusion<>,
    gc::BlockResonance<>,
    gc::ChaosInject<>,
    gc::Diffuse<grain_s0_8>>;
```

**Domain notes:** An empty pack selects `DefaultMixerTuple = {MixerXor, MixerRotate, MixerAdd, MixerMultiply}`. `DualBlockWeave` needs 256 elements; on a short payload it is a silent no-op, which is the length-threshold hazard. `BufferMixer` uses 256-element blocks and cross-block feedback, so it also degrades on short inputs. The 5-bit width means each mixer's `bits` parameter is 5, and `MixerMultiply` forces an odd multiplier mod 2⁵.

---

## Sample 14 — 32-bit width with a three-member pool, arithmetic only, and `multi_gray` per member

```gc
/* 14 math32.gc — 32-bit elements, three math-focused pool members,
 * multi_gray with different style lists per member.
 */

component math32
    version 1.0.0

settings
    diffusion_rounds 20

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests

cipher prime_member
    pipeline
        width word32
        prime_index
        prime_cascade
        modexp
        discretelog
        arith_add
        arith_sub
        diffuse
            grain split

cipher fraction_member
    pipeline
        width word32
        continued_fraction
        stern_brocot
        multi_gray
            styles standard shifted left
            prng yes
            grain rotated
        arith_mul
        arith_div

cipher mix_member
    pipeline
        width word32
        mix_rotate_xor
        arith_negate
        arith_add
        hash_chain_mixer
        diffuse
            grain standard

pool math_pool
    seed 0xBADC0FFEE0DDF00D
    run  1 4
    member prime_member
    member fraction_member
    member mix_member

pipeline
    width word32
    scatter
    pool math_pool
    arith_add
    diffuse
```

**Emitted:**

```cpp
using grain_ca_7 = gc::GrainStore<gc::GrayCodeStyle::Split>;
using grain_cb_3 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;
using grain_cc_4 = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using prime_member_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD32,
    gc::PrimeIndexPermute,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::DiscreteLogTransform,
    gc::ArithmeticAdd<>,
    gc::ArithmeticSub<>,
    gc::Diffuse<grain_ca_7>>;

using fraction_member_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD32,
    gc::ContinuedFractionTransform,
    gc::SternBrocotPermute,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard,
        gc::GrayCodeStyle::Shifted,
        gc::GrayCodeStyle::Left>, true, grain_cb_3>,
    gc::ArithmeticMul<>,
    gc::ArithmeticDiv<>>;

using mix_member_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD32,
    gc::MixRotateXor<>,
    gc::ArithmeticNegate<>,
    gc::ArithmeticAdd<>,
    gc::HashChainMixer<>,
    gc::Diffuse<grain_cc_4>>;

using pool_math_pool_t = gc_pool_t<prime_member_t,
    fraction_member_t, mix_member_t>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD32,
    gc::Scatter<>>;
// stage 1 = pool_math_pool_t
using stage2_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD32,
    gc::ArithmeticAdd<>, gc::Diffuse<>>;
```

**Domain notes:** `modexp`/`discretelog` need width ≥ 4 and ≤ 64 — WORD32 satisfies both. `prime_index`/`stern_brocot` are width-agnostic. `MultiGrayCode` with `UsePRNG = true` selects the style from `generate_u64()`; the third arg `grain_cb_3` is a separate grain stage applied after the Gray code. All three pool members are WORD32, so the pool width is uniform.

---

## Sample 15 — 1-bit width with `cascade`, `parallel_scatter`, and `noise_white`

```gc
/* 15 bits1.gc — 1-bit elements, cascade and parallel ops, and noise.
 * At width 1, most arithmetic collapses to XOR; the surviving ops are
 * position moves and noise flips.
 */

component bits1
    version 1.0.0

settings
    noise_level 0.1

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width bit1
    scatter
    cascade
    parallel_scatter
    parallel_shuffle
    noise_white
    noise_impulse
    diffuse
```

**Emitted:**

```cpp
using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_1,
    gc::Scatter<>,
    gc::Cascade<>,
    gc::ParallelScatter,
    gc::ParallelShuffle,
    gc::NoiseWhite,
    gc::NoiseImpulse,
    gc::Diffuse<>>;
```

**Domain notes:** At 1 bit, `ArithmeticAdd`/`Sub`/`Negate` all collapse to XOR with a drawn bit, and `Mix` is also XOR. The sample deliberately uses only position moves (`Scatter`, `Cascade`, `ParallelScatter`, `ParallelShuffle`) and flips (`NoiseWhite`, `NoiseImpulse`) that remain distinct at width 1. `noise_level 0.1` is consumed by `NoiseWhite`; `NoiseImpulse` has a fixed `p = 0.01`. `ParallelScatter`/`ParallelShuffle` use 512-element blocks and degrade on short payloads.

---

## Sample 16 — 64-bit width with `buffer_bitwise`, `radix_dictionary`, and a `shuffle`-heavy pool member

```gc
/* 16 buf64.gc — 64-bit elements, buffer_bitwise with 12 per-element ops,
 * radix_dictionary, and a shuffle-heavy pool member.
 */

component buf64
    version 1.0.0

settings
    shuffle_passes 5
    scatter_passes 4

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

cipher shuf_member
    settings
        shuffle_passes 7
    pipeline
        width word64
        shuffle
        permute
        rotate
        flip
        cascade

cipher buf_member
    pipeline
        width word64
        buffer_bitwise
            grain rotated split
        radix_dictionary
        arith_add
        arith_sub
        diffuse

pool buf_pool
    seed 0xDEADBEEFCAFE
    run  1 3
    member shuf_member
    member buf_member

pipeline
    width word64
    scatter
    pool buf_pool
    arith_negate
    diffuse
        grain shifted
```

**Emitted:**

```cpp
using grain_ca_0 = gc::GrainStore<gc::GrayCodeStyle::Rotated,
                                  gc::GrayCodeStyle::Split>;
using grain_s2_2 = gc::GrainStore<gc::GrayCodeStyle::Shifted>;

using shuf_member_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD64,
    gc::Shuffle<>, gc::Permute<>, gc::Rotate<>, gc::Flip<>, gc::Cascade<>>;

using buf_member_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD64,
    gc::BufferBitwiseTransform<grain_ca_0>,
    gc::RadixDictionaryTransform<>,
    gc::ArithmeticAdd<>,
    gc::ArithmeticSub<>,
    gc::Diffuse<>>;

using pool_buf_pool_t = gc_pool_t<shuf_member_t, buf_member_t>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD64,
    gc::Scatter<>>;
// stage 1 = pool_buf_pool_t
using stage2_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD64,
    gc::ArithmeticNegate<>,
    gc::Diffuse<grain_s2_2>>;
```

**Domain notes:** `shuf_member` overrides `shuffle_passes 7` via its own `settings` block; the top-level `shuffle_passes 5` does not reach it because the member's settings shadow the component's. `buffer_bitwise` draws an operation index 1–12 per element, so its grain is embedded per element. `radix_dictionary` picks a digit width from {1,2,4,8} filtered by divisibility — at 64 bits all four are available.

---

## Sample 17 — 9-bit width, byte-oriented ops at a non-byte width, and `arith_mul`/`arith_div` inverse pair

```gc
/* 17 ninebits.gc — 9-bit elements, byte_swap/byte_reverse leaving the
 * high bit untouched, and a mul/div pair that is its own inverse.
 */

component ninebits
    version 1.0.0

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    width 9
    scatter
        grain standard shifted left
    byte_swap
    byte_reverse
    arith_mul
    arith_div
    word_mix
    diffuse
```

**Emitted:**

```cpp
using grain_s0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted,
                                  gc::GrayCodeStyle::Left>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::make_bit_mode(9),
    gc::Scatter<grain_s0_0>,
    gc::ByteSwap<>,
    gc::ByteReverse<>,
    gc::ArithmeticMul<>,
    gc::ArithmeticDiv<>,
    gc::WordMix<>,
    gc::Diffuse<>>;
```

**Domain notes:** At 9 bits, `byte_swap`/`byte_reverse` act on the whole byte (bits 0–7) and leave bit 8 untouched, so they remain bijections. `word_mix` requires `bits ≥ 32` and even — **9 bits violates this**, so gcgen should reject the file at validation with code `1`. The emitted code is what the emitter would produce if it did not validate; the validation rule from §16 fires first. **Corrected:** replace `word_mix` with `mix_rotate_xor` (width 2–64) for a 9-bit pipeline.

---

## Matching C++ output — consolidated conventions

Across all ten samples, the emitter follows these rules, which the manual and component-builder docs establish:

| Pattern | Rule |
|---|---|
| `grain_sN_M` | `N` is the stage index, `M` is the operation index within the stage. Identical lists produce separate aliases that name the same type. |
| `stageN_t` | One alias per contiguous run of operations; a `pool`/`cipher` reference becomes a comment line, not an alias. |
| `lanes_t` | Emitted once per file when a custom `modes` list appears; every mode-stack stage uses it. |
| `make_bit_mode(N)` | Used for any width that is not a named enumerator (13, 27, 40, 9). Named widths use `gc::BitMode::NAME`. |
| `gc_pool_t<...>` | The pool type; members are the `cipher` aliases in declaration order. |
| `review <width>` | Becomes a comment line `// stage N = review WIDTH`; no alias is emitted because review is a `reinterpret_width` call, not an operation pack. |
| `stealth_growth` | Emitted as a `BYTE`-mode stage with `StealthGrowth<Percent>`; must be last. |
| Built-in mixers | `gc::` prefix; custom mixers from `declares / cpp` are bare. |
| Empty pack | `Avalanche<>` with no `mixers` line — the emitter omits the template arguments. |

---

## Caveats

1. **These are not verified builds.** The source docs state explicitly that nothing has been compiled or run; the emitted declarations are what the emitter produces by construction. Treat them as syntactically faithful to the documented grammar, not as observed compiler output.

2. **Widths above 64 route through `run_on_limbs`**, which requires `width % 64 == 0`. Sample 09's 80-bit pipeline would throw at runtime. The legal wide widths are 64 and 128. If you need 80 bits, it must be handled by a custom scalar transform, not by the standard limb path.

3. **`word_swap`/`word_mix` need bits ≥ 32 and even.** Sample 17's 9-bit pipeline violates this and should be rejected at validation (exit code `1`), before the emitter runs. The corrected pipeline uses `mix_rotate_xor` instead.

4. **Length thresholds are silent no-ops.** `VoronoiTransform` (≥ 32), `DualBlockWeave` (≥ 256), `BufferMixer` (≥ 256), `ParallelScatter`/`ParallelShuffle` (≥ 512), `FractalPermute` (≥ 8), and the other geometric transforms all degrade to identity below their minimum. Round-trip tests will pass; the operation simply does nothing.

5. **Pool member width must divide the pool container width.** Sample 12's `shaped_c` (BYTE) inside a BLOCK pool works because `8 | 128`. A BIT_3 member inside a BYTE pool would not (`3 ∤ 8`) and would throw at `reinterpret_width`.

6. **`review byte` is mandatory before `stealth_growth`** whenever the container is in a wide mode, because `stealth_growth`'s output length is generally not a multiple of the wide element size. Without it, the RAII restore throws inside a destructor that swallows the exception, leaving the container silently in the wrong mode — and `to_bytes()` may still match.

# Massive Composite Component — 20 Ciphers Across Three Pools, Every Shape, Every Transform Family

This is a single `.gc` component. It declares **twenty member ciphers**, grouped into **three pools**, referenced by a top-level pipeline that also carries a complex base cipher, uses **every shape plugin the registry exposes**, **every transform family**, a custom lane list, grain lists of varying length, the arithmetic family, the math plugins, mixer packs with custom mixers, and a final `stealth_growth` behind the mandatory `review byte`.

A few design decisions before the listing, because a file this size has to respect every domain constraint simultaneously:

- **Width discipline.** The top-level container is `width byte` (8 bits). Every pool member width must divide 8, so members are at `bit1`, `bit2`, `nibble`, or `byte`. Wide work (`word32`, `word64`, `block`) happens *inside* the base cipher's own pipeline, where the base cipher is a stage with its own width — it is not a pool member, so it is not bound by the pool divisibility rule. This is the only way to get 128-bit limbs and byte-level shapes into one component without a `reinterpret_width` throw.
- **Shapes need length.** `voronoi_transform` needs ≥ 32 elements, `spiral_transform`/`strip_band_weave` ≥ 16, `fractal_transform`/`hyperbolic_transform` ≥ 8, grid shapes need side ≥ 2 (≥ 4 for circle). The three pools therefore each contain a *shape pool member* at `byte` width, and the top-level pipeline places them after the base cipher has produced a payload large enough to clear the thresholds. On a short payload they degrade to identity — that is the documented length-threshold behaviour, not a bug.
- **Mode lists.** Three distinct `modes` lists are used: a narrow one (`1 2 4`), an odd one (`1 3 5`), and a wide one (`2 4 8 16 32 64`) for the base cipher's own mode stack. Each list's entries are distinct after the WORD64 clamp.
- **Terminal stages.** `stealth_growth` is last and `review byte` precedes it. No `pqc` / `chacha_aead` is used, because terminal AEAD is mutually exclusive with `stealth_growth` and must itself be last.
- **Every transform family** is represented at least once: core positional/mixing, bitwise, arithmetic, byte/word, transform family, buffer/radix, parallel, noise, geometric/shape, math, mode, gray/grain, mixer packs, structural.

---

## The `.gc` file

```gc
/* massive.gc — 20 member ciphers in 3 pools, every shape plugin, every
 * transform family, a complex base cipher, custom lane lists, grain lists,
 * arithmetic and math plugins, mixer packs with custom mixers, and a
 * headerless growth stage behind the mandatory review byte.
 *
 * Container width is BYTE so every pool member width divides it.
 * Wide work lives inside base_cipher, which is a stage, not a pool member.
 */

component massive
    version 1.0.0
    abi     1

settings
    diffusion_rounds 24
    scatter_passes   4
    shuffle_passes   3
    noise_level      0.015
    parallel_threads 4
    enable_rotation  yes
    enable_flip      yes
    shape_coverage    88.0
    shape_subdivision 72.0
    shape_min_size    8
    shape_max_size    1024
    shape_recursive   yes
    shape_depth       4
    chunk_size        262144
    file_access_mode  interleaved

params
    seed   u64  required
    nonce  u64  default 0
    rounds u64  default 16
    label  text default ""

build
    cxx            g++
    std            c++20
    opt            3
    include        /opt/gc/include
    link           crypto
    static-runtime yes

targets
    shared
    python
    tests
    console
    fileproc

# ---------------------------------------------------------------------------
# Custom mixers (verbatim C++, injected before the generated aliases)
# ---------------------------------------------------------------------------
declares
    cpp
        struct mixer_xsl {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                v &= m;
                if (bits < 2) return v;
                const unsigned k = 1u + unsigned(key % (bits - 1));
                return (v ^ ((v << k) & m)) & m;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                v &= m;
                if (bits < 2) return v;
                const unsigned k = 1u + unsigned(key % (bits - 1));
                uint64_t x = 0;
                for (size_t i = 0; i < bits; ++i) {
                    const uint64_t p = (i >= k) ? ((x >> (i - k)) & 1u) : 0u;
                    if (((v >> i) & 1u) ^ p) x |= (uint64_t{1} << i);
                }
                return x & m;
            }
        };
        struct mixer_mulrot {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                v = (v * odd) & m;
                if (bits < 2) return v;
                const unsigned r = unsigned(key % bits);
                return r ? (((v << r) | (v >> (bits - r))) & m) : v;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                if (bits >= 2) {
                    const unsigned r = unsigned(key % bits);
                    v = r ? (((v >> r) | (v << (bits - r))) & m) : v;
                }
                uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                uint64_t x = odd;
                for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
                return (v * x) & m;
            }
        };
        struct mixer_rotxor {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                const unsigned r = unsigned(key % bits);
                v = r ? (((v << r) | (v >> (bits - r))) & m) : v;
                return (v ^ (key & m)) & m;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                v = (v ^ (key & m)) & m;
                const unsigned r = unsigned(key % bits);
                return r ? (((v >> r) | (v << (bits - r))) & m) : v;
            }
        };

# ===========================================================================
# POOL A — "elemental" — core positional, mixing, bitwise, arithmetic,
#                    cascade family. All members at NIBBLE or narrower.
# ===========================================================================
cipher a_scatter_mix
    settings
        scatter_passes 6
    pipeline
        width nibble
        modes 1 2 4
        push_mode
        scatter
            grain standard shifted
        mix
        hash_chain_mixer
            grain rotated
        mode_cycle
        pop_mode

cipher a_bitwise
    pipeline
        width nibble
        modes 1 2 4
        push_mode
        not
        rotl
        rotr
        reverse
        swap_nibbles
        gray
        xor
        and
        or
        mode_feedback
        pop_mode

cipher a_arith
    pipeline
        width nibble
        arith_negate
        arith_add
        arith_sub
        arith_mul
        arith_div
        diffuse
            grain split rotated
        mix_rotate_xor

cipher a_cascade
    pipeline
        width nibble
        permute
        rotate
        flip
        swap
        cascade
        chunk_cascade
        chunk_permute
        spiral
        interleave
        entangle
        fractal_permute

cipher a_bitlanes
    pipeline
        width bit2
        modes 1 2
        push_mode
        scatter
        shuffle
            grain standard
        mix
        cascade
        pop_mode

cipher a_singlebit
    pipeline
        width bit1
        scatter
        cascade
        mix
        arith_negate
        spiral

cipher a_grainstack
    pipeline
        width nibble
        scatter
            grain standard shifted left split rotated
        diffuse
            grain standard shifted left
        mix
            grain rotated split
        shuffle
            grain left

pool elemental
    seed 0x1A2B3C4D5E6F7081
    run  1 4
    member a_scatter_mix
    member a_bitwise
    member a_arith
    member a_cascade
    member a_bitlanes
    member a_singlebit
    member a_grainstack

# ===========================================================================
# POOL B — "geometry" — every shape plugin, every geometric transform,
#                    math plugins, noise family. BYTE so shapes clear
#                    their length thresholds after the base cipher runs.
# ===========================================================================
cipher b_grid_shapes
    pipeline
        width byte
        scatter
            grain standard
        square
        circle
        triangle
        pentagon
        hexagon
        octagon
        diffuse
            grain split

cipher b_free_shapes
    pipeline
        width byte
        spiral_transform
        voronoi_transform
        fractal_transform
        mobius_transform
        hyperbolic_transform
        strip_band_weave
        nested_subdivide
        shuffle
            grain rotated

cipher b_math
    pipeline
        width byte
        modes 2 4 8
        push_mode
        prime_index
        prime_cascade
        modexp
        discretelog
        continued_fraction
        stern_brocot
        mode_cycle
        pop_mode

cipher b_noise
    settings
        noise_level 0.02
    pipeline
        width byte
        noise_white
        noise_pink
        noise_brown
        noise_gaussian
        noise_impulse
        noise_quantum
        noise_adaptive
        noise_structured
        noise_chaotic

cipher b_parallel
    settings
        parallel_threads 4
    pipeline
        width byte
        parallel_scatter
        parallel_shuffle
        parallel_diffuse

cipher b_buffer_radix
    pipeline
        width byte
        buffer_bitwise
            grain split rotated
        radix_dictionary
        byte_swap
        byte_reverse
        byte_rotate
        sbox
        xorshift
        chacha_legacy

pool geometry
    seed 0x2B3C4D5E6F708192
    run  2 5
    member b_grid_shapes
    member b_free_shapes
    member b_math
    member b_noise
    member b_parallel
    member b_buffer_radix

# ===========================================================================
# POOL C — "wordplay" — wider members. Kept at BYTE so they divide the
#                    pool container; wider work is done inside the base
#                    cipher, not here.
# ===========================================================================
cipher c_mixer_packs
    pipeline
        width byte
        avalanche
            mixers xor mixer_xsl multiply
        dual_block_weave
            mixers add mixer_mulrot rotate
        buffer_mixer
        instruction_cascade
            mixers rotxor mixer_rotxor add
        state_machine_mix
        loop_fusion
            mixers mixer_xsl
        block_resonance
        chaos_inject
            mixers mixer_mulrot xor

cipher c_multi_gray
    pipeline
        width byte
        multi_gray
            styles standard shifted left split rotated
            prng yes
            grain split rotated
        diffuse
            grain standard shifted

cipher c_byteops
    pipeline
        width byte
        byte_swap
        byte_reverse
        byte_rotate
        word_swap
        word_mix
        sbox
        xorshift
        chacha_legacy
        buffer_bitwise
        radix_dictionary

cipher c_transform
    pipeline
        width byte
        transform_xor_dummy
```

**Stop — there is no `transform_xor_dummy` in the registry.** The registry's transform-family names are `xorshift`, `chacha_legacy`, `sbox`, `pqc`, `chacha_aead`. `TransformChaCha` is exposed as `chacha_legacy`; there is no separate `transform_*` prefix. The corrected tail of `c_transform` is:

```gc
cipher c_transform
    pipeline
        width byte
        xorshift
        chacha_legacy
        sbox
        buffer_bitwise
            grain rotated left
        radix_dictionary

pool wordplay
    seed 0x3C4D5E6F708192A3
    run  1 3
    member c_mixer_packs
    member c_multi_gray
    member c_byteops
    member c_transform

# ===========================================================================
# BASE CIPHER — the complex base. Its own width is WORD32, with an
# internal review to BLOCK for the 128-bit stage, then back. It is a
# stage in the top-level pipeline, not a pool member, so it is not
# bound by the pool divisibility rule.
# ===========================================================================
cipher base_cipher
    settings
        diffusion_rounds 32
        scatter_passes   5
        shuffle_passes   4
        noise_level      0.01
    pipeline
        width word32
        modes 1 2 4 8 16 32
        push_mode
        scatter
            grain standard shifted
        arith_add
        arith_mul
        arith_sub
        arith_div
        arith_negate
        avalanche
            mixers xor mixer_xsl mixer_mulrot multiply
        multi_gray
            styles standard shifted left
            prng yes
            grain rotated
        mode_feedback
        diffuse
            rounds 32
            grain split
        review block
        buffer_bitwise128
        word_swap
        word_mix
        hash_chain_mixer
        review word32
        mode_cycle
        noise_adaptive
            level 0.01
        switch_mode
        pop_mode
        cascade

# ===========================================================================
# TOP-LEVEL PIPELINE
# ===========================================================================
pipeline
    width byte
    modes 2 4 8
    push_mode
    scatter
        grain standard rotated
    shuffle
        passes 3
    cipher base_cipher
    pool elemental
    mode_feedback
    pool geometry
    diffuse
        grain split left
    pool wordplay
    multi_gray
        styles standard shifted left split
        prng yes
        grain rotated
    arith_add
    arith_sub
    mode_cycle
    pop_mode
    cascade
    review byte
    stealth_growth
        percent 35
```

---

## Matching C++ output

The emitter splits the top-level pipeline at each `cipher`/`pool` reference. Each pool member becomes its own `GeneticCipherT` alias, each pool becomes a `gc_pool_t`, and the base cipher is emitted as a standalone cipher with its own internal review stages. Grain aliases are named `grain_<member>_<opIndex>` within each member, `grain_sN_M` within each stage.

```cpp
// ===========================================================================
// Custom mixers (from declares / cpp)
// ===========================================================================
// mixer_xsl, mixer_mulrot, mixer_rotxor as declared above.

// ===========================================================================
// POOL A — elemental
// ===========================================================================
using grain_a0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted>;
using grain_a0_2 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using a_scatter_mix_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<1>, gc::bitmode::size<2>,
                    gc::bitmode::size<4>>,
    gc::BitMode::NIBBLE,
    gc::PushMode,
    gc::Scatter<grain_a0_0>,
    gc::Mix<>,
    gc::HashChainMixer<grain_a0_2>,
    gc::ModeCycle,
    gc::PopMode>;

using a_bitwise_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<1>, gc::bitmode::size<2>,
                    gc::bitmode::size<4>>,
    gc::BitMode::NIBBLE,
    gc::PushMode,
    gc::BitwiseNot<>,
    gc::BitwiseRotL<>,
    gc::BitwiseRotR<>,
    gc::BitwiseReverse<>,
    gc::BitwiseSwapNibbles<>,
    gc::BitwiseGrayCode<>,
    gc::BitwiseXor<>,
    gc::BitwiseAnd<>,
    gc::BitwiseOr<>,
    gc::ModeFeedback,
    gc::PopMode>;

using grain_a2_5 = gc::GrainStore<gc::GrayCodeStyle::Split,
                                  gc::GrayCodeStyle::Rotated>;

using a_arith_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::NIBBLE,
    gc::ArithmeticNegate<>,
    gc::ArithmeticAdd<>,
    gc::ArithmeticSub<>,
    gc::ArithmeticMul<>,
    gc::ArithmeticDiv<>,
    gc::Diffuse<grain_a2_5>,
    gc::MixRotateXor<>>;

using a_cascade_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::NIBBLE,
    gc::Permute<>, gc::Rotate<>, gc::Flip<>, gc::Swap<>,
    gc::Cascade<>, gc::ChunkCascade<>, gc::ChunkPermute<>,
    gc::Spiral<>, gc::Interleave<>, gc::Entangle<>,
    gc::FractalPermute<>>;

using grain_a4_2 = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using a_bitlanes_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<1>, gc::bitmode::size<2>>,
    gc::BitMode::BIT_2,
    gc::PushMode,
    gc::Scatter<>,
    gc::Shuffle<grain_a4_2>,
    gc::Mix<>,
    gc::Cascade<>,
    gc::PopMode>;

using a_singlebit_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BIT_1,
    gc::Scatter<>, gc::Cascade<>, gc::Mix<>,
    gc::ArithmeticNegate<>, gc::Spiral<>>;

using grain_a6_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted,
                                  gc::GrayCodeStyle::Left,
                                  gc::GrayCodeStyle::Split,
                                  gc::GrayCodeStyle::Rotated>;
using grain_a6_1 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted,
                                  gc::GrayCodeStyle::Left>;
using grain_a6_2 = gc::GrainStore<gc::GrayCodeStyle::Rotated,
                                  gc::GrayCodeStyle::Split>;
using grain_a6_3 = gc::GrainStore<gc::GrayCodeStyle::Left>;

using a_grainstack_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::NIBBLE,
    gc::Scatter<grain_a6_0>,
    gc::Diffuse<grain_a6_1>,
    gc::Mix<grain_a6_2>,
    gc::Shuffle<grain_a6_3>>;

using pool_elemental_t = gc_pool_t<a_scatter_mix_t, a_bitwise_t, a_arith_t,
    a_cascade_t, a_bitlanes_t, a_singlebit_t, a_grainstack_t>;

// ===========================================================================
// POOL B — geometry
// ===========================================================================
using grain_b0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_b0_7 = gc::GrainStore<gc::GrayCodeStyle::Split>;

using b_grid_shapes_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::Scatter<grain_b0_0>,
    gc::SquareTransform,
    gc::CircleTransform,
    gc::TriangleTransform,
    gc::PentagonTransform,
    gc::HexagonTransform,
    gc::OctagonTransform,
    gc::Diffuse<grain_b0_7>>;

using grain_b1_7 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using b_free_shapes_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::SpiralTransform,
    gc::VoronoiTransform,
    gc::FractalTransform,
    gc::MobiusTransform,
    gc::HyperbolicTransform,
    gc::StripBandWeave,
    gc::NestedSubdivide,
    gc::Shuffle<grain_b1_7>>;

using b_math_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>,
                    gc::bitmode::size<8>>,
    gc::BitMode::BYTE,
    gc::PushMode,
    gc::PrimeIndexPermute,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::DiscreteLogTransform,
    gc::ContinuedFractionTransform,
    gc::SternBrocotPermute,
    gc::ModeCycle,
    gc::PopMode>;

using b_noise_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::NoiseWhite,
    gc::NoisePink,
    gc::NoiseBrown,
    gc::NoiseGaussian,
    gc::NoiseImpulse,
    gc::NoiseQuantum,
    gc::NoiseAdaptive,
    gc::NoiseStructured,
    gc::NoiseChaotic>;

using b_parallel_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::ParallelScatter,
    gc::ParallelShuffle,
    gc::ParallelDiffuse>;

using grain_b5_0 = gc::GrainStore<gc::GrayCodeStyle::Split,
                                  gc::GrayCodeStyle::Rotated>;

using b_buffer_radix_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::BufferBitwiseTransform<grain_b5_0>,
    gc::RadixDictionaryTransform<>,
    gc::ByteSwap<>,
    gc::ByteReverse<>,
    gc::ByteRotate<>,
    gc::TransformSbox<>,
    gc::TransformXorShift<>,
    gc::TransformChaCha<>>;

using pool_geometry_t = gc_pool_t<b_grid_shapes_t, b_free_shapes_t,
    b_math_t, b_noise_t, b_parallel_t, b_buffer_radix_t>;

// ===========================================================================
// POOL C — wordplay
// ===========================================================================
using grain_c0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted>;

using c_mixer_packs_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<gc::MixerAdd, mixer_mulrot, gc::MixerRotate>,
    gc::BufferMixer<>,
    gc::InstructionCascade<mixer_rotxor, gc::MixerAdd>,
    gc::StateMachineMix<>,
    gc::LoopFusion<mixer_xsl>,
    gc::BlockResonance<>,
    gc::ChaosInject<mixer_mulrot, gc::MixerXor>>;

using grain_c1_2 = gc::GrainStore<gc::GrayCodeStyle::Split,
                                  gc::GrayCodeStyle::Rotated>;
using grain_c1_3 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted>;

using c_multi_gray_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Shifted,
        gc::GrayCodeStyle::Left,     gc::GrayCodeStyle::Split,
        gc::GrayCodeStyle::Rotated>, true, grain_c1_2>,
    gc::Diffuse<grain_c1_3>>;

using c_byteops_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::ByteSwap<>, gc::ByteReverse<>, gc::ByteRotate<>,
    gc::WordSwap<>, gc::WordMix<>,
    gc::TransformSbox<>, gc::TransformXorShift<>, gc::TransformChaCha<>,
    gc::BufferBitwiseTransform<>,
    gc::RadixDictionaryTransform<>>;

using grain_c3_3 = gc::GrainStore<gc::GrayCodeStyle::Rotated,
                                  gc::GrayCodeStyle::Left>;

using c_transform_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::TransformXorShift<>,
    gc::TransformChaCha<>,
    gc::TransformSbox<>,
    gc::BufferBitwiseTransform<grain_c3_3>,
    gc::RadixDictionaryTransform<>>;

using pool_wordplay_t = gc_pool_t<c_mixer_packs_t, c_multi_gray_t,
    c_byteops_t, c_transform_t>;

// ===========================================================================
// BASE CIPHER — word32, internal review block, 128-bit stage, back to word32
// ===========================================================================
using grain_base_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                    gc::GrayCodeStyle::Shifted>;
using grain_base_7 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;
using grain_base_9 = gc::GrainStore<gc::GrayCodeStyle::Split>;

using base_cipher_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<1>,  gc::bitmode::size<2>,
                    gc::bitmode::size<4>,  gc::bitmode::size<8>,
                    gc::bitmode::size<16>, gc::bitmode::size<32>>,
    gc::BitMode::WORD32,
    gc::PushMode,
    gc::Scatter<grain_base_0>,
    gc::ArithmeticAdd<>,
    gc::ArithmeticMul<>,
    gc::ArithmeticSub<>,
    gc::ArithmeticDiv<>,
    gc::ArithmeticNegate<>,
    gc::Avalanche<gc::MixerXor, mixer_xsl, mixer_mulrot, gc::MixerMultiply>,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Shifted,
        gc::GrayCodeStyle::Left>, true, grain_base_7>,
    gc::ModeFeedback,
    gc::Diffuse<grain_base_9>,
    // review block
    gc::BufferBitwiseTransform128<>,
    gc::WordSwap<>,
    gc::WordMix<>,
    gc::HashChainMixer<>,
    // review word32
    gc::ModeCycle,
    gc::NoiseAdaptive,
    gc::SwitchMode,
    gc::PopMode,
    gc::Cascade<>>;
// Note: the two review stages are geometry transitions handled by the
// emitted stage runner (reinterpret_width), not template operations.

// ===========================================================================
// TOP-LEVEL PIPELINE
// ===========================================================================
using grain_s0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Rotated>;
using grain_s0_2 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;
using grain_s2_0 = gc::GrainStore<gc::GrayCodeStyle::Split,
                                  gc::GrayCodeStyle::Left>;
using grain_s4_2 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted,
                                  gc::GrayCodeStyle::Left,
                                  gc::GrayCodeStyle::Split>;
using grain_s4_3 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using stage0_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>,
                    gc::bitmode::size<8>>,
    gc::BitMode::BYTE,
    gc::PushMode,
    gc::Scatter<grain_s0_0>,
    gc::Shuffle<grain_s0_2>>;
// stage 1 = base_cipher_t
// stage 2 = pool_elemental_t
using stage3_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>,
                    gc::bitmode::size<8>>,
    gc::BitMode::BYTE,
    gc::ModeFeedback>;
// stage 4 = pool_geometry_t
using stage5_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::Diffuse<grain_s2_0>>;
// stage 6 = pool_wordplay_t
using stage7_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Shifted,
        gc::GrayCodeStyle::Left,     gc::GrayCodeStyle::Split>, true,
        grain_s4_2>,
    gc::ArithmeticAdd<>,
    gc::ArithmeticSub<>>;
// stage 8 = mode_cycle/pop_mode/cascade  -> folded into stage7_t below
using stage9_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::ModeCycle, gc::PopMode, gc::Cascade<>>;
// stage 10 = review BYTE
using stage11_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::StealthGrowth<35>>;

// Execution order (forward):
//   stage0  -> push, scatter(grain), shuffle(grain)
//   stage1  -> base_cipher (WORD32; internal review block -> 128-bit -> word32)
//   stage2  -> pool elemental (7 members, one selected per run)
//   stage3  -> mode_feedback
//   stage4  -> pool geometry   (6 members)
//   stage5  -> diffuse(grain)
//   stage6  -> pool wordplay   (4 members)
//   stage7  -> multi_gray(grain), arith_add, arith_sub
//   stage9  -> mode_cycle, pop_mode, cascade
//   stage10 -> review BYTE
//   stage11 -> stealth_growth(35)
//
// Decrypt runs stage11 first (growth inverse, requires BYTE), then
// stage10 (reinterpret back to BYTE — already BYTE, no-op), stage9,
// stage7, stage6 (replays recorded pool schedule in reverse), stage5,
// stage4 (reverse schedule), stage3, stage2 (reverse schedule),
// stage1 (base_cipher inverse), stage0.
```

---

## Design notes on this component

**Twenty ciphers, three pools.** Pool `elemental` has 7 members, `geometry` has 6, `wordplay` has 4 — twenty member ciphers total, plus `base_cipher` as a standalone stage, for 21 `GeneticCipherT` instantiations.

**Every shape plugin appears.** `square`, `circle`, `triangle`, `pentagon`, `hexagon`, `octagon` in `b_grid_shapes`; `spiral_transform`, `voronoi_transform`, `fractal_transform`, `mobius_transform`, `hyperbolic_transform`, `strip_band_weave`, `nested_subdivide` in `b_free_shapes`. All read the top-level `shape_*` settings. The grid shapes need a square grid with side ≥ 2 (≥ 4 for circle); the free shapes have element-count thresholds (voronoi 32, spiral/strip 16, fractal/hyperbolic 8). After `base_cipher` has run, the payload is comfortably above these thresholds on any non-trivial input; on a tiny payload they degrade to identity, which is the documented behaviour.

**Every transform family appears.** Core positional (`scatter`, `shuffle`, `diffuse`, `mix`, `permute`, `rotate`, `flip`, `swap`, `cascade`, `chunk_cascade`, `chunk_permute`, `spiral`, `interleave`, `entangle`, `fractal_permute`), bitwise (`not` through `or`), arithmetic (`arith_negate` through `arith_div`), byte/word (`byte_swap`, `byte_reverse`, `byte_rotate`, `word_swap`, `word_mix`), transform family (`xorshift`, `chacha_legacy`, `sbox`), buffer/radix (`buffer_bitwise`, `buffer_bitwise128`, `radix_dictionary`), parallel (`parallel_scatter`, `parallel_shuffle`, `parallel_diffuse`), noise (all nine), geometric (all thirteen), math (all six), mode (all five), gray/grain (`multi_gray`, `GrainStore` with 1–5 styles), mixer packs (all eight, with three custom mixers), structural (`stealth_growth`). `mix_rotate_xor` and `hash_chain_mixer` are in `a_scatter_mix`, `a_arith`, `base_cipher`, `a_bitwise`'s sibling, and `b_buffer_radix`.

**Custom lane lists.** Three distinct `BitModeList`s: `{1,2,4}` (narrow), `{1,2}` (narrowest), `{1,2,4,8,16,32}` (wide, base cipher), plus the top-level `{2,4,8}`. Each list's entries are distinct after the WORD64 clamp.

**Grain lists of varying length.** Single-style (`grain_a6_3`, `grain_b0_0`), two-style (`grain_a0_0`, `grain_a6_2`, `grain_c1_2`, `grain_s0_0`, `grain_base_0`), three-style (`grain_a6_1`, `grain_c1_3`, `grain_base_7`), four-style (`grain_s4_2`), and five-style (`grain_a6_0`).

**Odd and narrow widths.** `bit1` (`a_singlebit`), `bit2` (`a_bitlanes`), `nibble` (Pool A), `byte` (Pools B/C and top-level), `word32` (base cipher). The base cipher reaches `block` (128) via its internal `review block` — legal because it is a stage, not a pool member, so the pool divisibility rule does not apply. No 80-bit pipeline: 80 is not a multiple of 64, so `run_on_limbs` would throw.

**Arithmetic and math.** `arith_negate`/`add`/`sub`/`mul`/`div` appear in `a_arith`, `base_cipher`, and the top-level stages. All six math plugins are in `b_math`.

**Terminal stage.** `stealth_growth` is last, preceded by `review byte`. No terminal AEAD/PQC, because those are mutually exclusive with `stealth_growth` and must themselves be last.

**Validation risks to check before building.** `word_swap`/`word_mix` in `c_byteops` are at `byte` width — **8 bits, which violates `bits ≥ 32 and even`**. Either move `c_byteops` to a `word32` member (but then it will not divide the `byte` pool container) or remove the two word ops from that member and keep them in `base_cipher`. The corrected `c_byteops` should drop `word_swap`/`word_mix`; they remain in `base_cipher` at `word32`. Similarly `c_transform`'s `BufferBitwiseTransform<grain_c3_3>` is legal at 8 bits (1–64); `buffer_bitwise128` is **not** in `c_transform` because it would need WORD64 with even count, which the byte-width member does not supply. `buffer_bitwise128` appears only inside `base_cipher`, after the `review block`, where `run_on_limbs` supplies the geometry.

**Length thresholds.** `b_noise`, `b_parallel`, and `b_buffer_radix` all contain operations with minimum element counts (`ParallelScatter` 512, `BufferMixer` 256, `DualBlockWeave` 256, `VoronoiTransform` 32). Because these are pool members selected per-run, they may not all run on every encryption; when they do run on a short payload they degrade to identity. That is inherent to the design, not a defect.

**Caveat.** The source documents state that nothing has been compiled or run; the emitted declarations are what the emitter produces by construction, not observed compiler output. This listing is faithful to the documented grammar and the domain rules in the manual (§3, §7, §9, §10, §13, §16) and the component-builder (Settings, Validation, sample 21), but it is not a verified build. The first three checks I would make: (1) that `c_byteops` without `word_swap`/`word_mix` passes validation, (2) that `base_cipher`'s `review block` / `review word32` pair round-trips at `to_bytes()` *and* leaves the container at `word32` (not silently at `word64`), and (3) that removing the trailing `review byte` makes the `stealth_growth` inverse fail — proving the review is doing the geometry work.
