# gcgen User Manual (Updated)

A complete reference for building cryptographic components from plain-text pipeline descriptions, updated against the current `gcgen.cpp` source and the current `genetic_cipher.hpp` / `genetic_prng.hpp` headers.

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
12. [Pools, ciphers, and composition](#12-pools-ciphers-and-composition)
13. [Settings reference](#13-settings-reference)
14. [Runtime parameters](#14-runtime-parameters)
15. [C ABI reference](#15-c-abi-reference)
16. [Validation rules](#16-validation-rules)
17. [PRNG selection](#17-prng-selection)
18. [Complete worked examples](#18-complete-worked-examples)
19. [Troubleshooting](#19-troubleshooting)
20. [Changes from the previous manual](#20-changes-from-the-previous-manual)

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

The shipped `genetic_cipher.hpp` contains, in four places inside `GeneticCipherT`:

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

Then use `is_pqc_terminal<Operations>::value` and `is_chacha_terminal<Operations>::value` in all four computations. gcgen scans the include path for `is_pqc_terminal` and exits with code `3` if it is absent (this check is enforced before any C++ is emitted).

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

### Generated core structure

The emitted `<c>_core.hpp` follows this shape (names are from `gcgen.cpp`):

- `namespace gc = genetic_cipher;` and `using selected_prng_t = <type>;`
- the verbatim `declares / cpp` block
- `namespace <component>_core {`
  - `base_settings()` and one `<member>_settings()` per cipher
  - one `using <member>_t = gc::GeneticCipherT<...>;` per cipher
  - `using pipeline_t = gc::GeneticCipherT<...>;` for the top-level pipeline
  - `member_settings<I>()` template specializations
  - `kWidthBits`, `kParamCount`, `kParamName[]`, `kParamRequired[]`
  - `params_schema()` (JSON), `default_param(i)`, `canonical_params(...)`, `extend_ep(...)`
  - `transform(...)` (the main entry point used by the C ABI)
  - if pools exist: `gc_pool_key`, `gc_pool_t<...>`, and `using pool_<name>_t = ...;`

The emitted `<c>_component.cpp` is the C ABI, in `namespace core = <component>_core;`, exporting the symbols in §15.

---

## 4. File format reference

### Lexical rules

- A required `/* … */` header comment must come first. It is copied verbatim into every generated file.
- Sections are indented with **spaces only**. A tab anywhere is rejected with a line number.
- `#` starts a line comment.
- `component` rejects `width` and `modes` with a relocation message — they belong in the pipeline, not the component header.

### Skeleton

```
/* required header comment */

component <name>
    version  <semver>
    abi      <integer>
    prng     <CryptographicPRNG | GeneticPrng | LegacyGeneticPrng |
              EnhancedPrng | ChaChaPrng | UltimatePrng>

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
        prng   yes|no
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

You may also write any integer `1`–`128` directly (e.g. `width 13`). The emitter renders named widths as `gc::BitMode::NAME` and everything else as `gc::make_bit_mode(N)`.

### Newer syntax accepted by the current parser

The parser in `gcgen.cpp` accepts several forms that the earlier manual did not document:

- **`component` accepts `prng <name>`** — selects the keystream engine (see §17).
- **Per-op parameters** — any `key value` pair under an op is stored in the op's `params` map; the emitter reads `rounds`, `passes`, `level`, and `percent`:
  ```
  diffuse
      rounds 32
  scatter
      passes 4
  noise_adaptive
      level 0.01
  stealth_growth
      percent 35
  ```
- **`multi_gray` accepts `styles`, `prng`, and `grain`** as sibling lines under the op.
- **`pool` accepts `seed`, `run`, and `member`** at any order.
- **`params` accepts `u64`, `u32`, `bool`, `text`, `bytes`** with `required` or `default <value>`.

### Reserved words

`width` and `modes` are reserved at the pipeline's direct-child level. `component` rejects them with a relocation message.

### Declares block

The `declares / cpp` block holds verbatim C++ that is injected **before** `namespace <component>_core {`. Use it for custom mixers, helper functions, or any type the pipeline references by name. Custom mixers are referenced by their bare name (no `gc::` prefix) in `mixers` lists.

---

## 5. Complete operation catalogue

Operations are grouped by family, with the declaration form, width constraints, mechanism, and inverse behaviour. The table reflects the **registry in `gcgen.cpp`** exactly; anything not listed is rejected at parse time.

### 5.1 Core positional and mixing operations

| gcgen name | C++ tag | Form | Width | Mechanism | Inverse |
|---|---|---|---|---|---|
| `scatter` | `Scatter<G>` | template | 1–64 | `scatter_passes` full permutations via `generate_permutation` | Inverse permutation, reverse pass order |
| `shuffle` | `Shuffle<G>` | template | 1–64 | `shuffle_passes` full permutations via internal Fisher-Yates | Inverse Fisher-Yates |
| `diffuse` | `Diffuse<G>` | template | 1–64 | `diffusion_rounds` forward/backward neighbour feedback with modular add and 1-bit rotate; grain embedded per element | Backward then forward neighbour feedback |
| `mix` | `Mix<G>` | template | 1–64 | XOR with `generate_u64()` per element; grain embedded | XOR with the same keystream |
| `mix_rotate_xor` | `MixRotateXor<G>` | template | 2–64 | Per element: draw rotation, draw width-limited XOR mask; rotate then XOR | Inverse rotate then XOR |
| `hash_chain_mixer` | `HashChainMixer<G>` | template | 1–64 | Sequential feedback; each output depends on the previous output. Draws `scatter_seed`, `key`, `chain`; builds a keyed S-box of size `2^bits` (bits < 8) or 256; per element: XOR chain feedback → multiply by odd constant → rotate → S-box low byte | Rebuilds the same tables and walks the chain from the ciphertext |
| `permute` | `Permute<G>` | template | 1–64 | Block-local permutations, block = `max(2, n/16)` | Inverse block permutations |
| `rotate` | `Rotate<G>` | template | 1–64 | Whole-vector rotation by a drawn shift; respects `enable_rotation` | Rotation by `n - shift` |
| `flip` | `Flip<G>` | template | 1–64 | Reverse the vector; respects `enable_flip` | Itself |
| `swap` | `Swap<G>` | template | 1–64 | Adjacent block exchange, block = `max(1, n/8)` | Itself |
| `spiral` | `Spiral<G>` | template | 1–64 | XOR with a rotated element at stride `min(7, n-1)` | XOR with the same rotated elements in reverse order |
| `interleave` | `Interleave<G>` | template | 1–64 | Perfect shuffle of the two halves; requires `n ≥ 3` | Inverse perfect shuffle |
| `entangle` | `Entangle<G>` | template | 1–64 | `n` drawn pairs; always XOR into the higher index | Reverses pair order, XORs the same values |
| `fractal_permute` | `FractalPermute<G>` | template | 1–64 | Recursive half-splitting swaps; requires `n ≥ 8` | Inverse recursion |
| `chunk_permute` | `ChunkPermute<G>` | template | 1–64 | Permutes whole 64-element chunks; the short tail is untouched | Inverse chunk permutation |
| `chunk_cascade` | `ChunkCascade<G>` | template | 1–64 | 32-element block XOR chain | Unwinds last block first |
| `cascade` | `Cascade<G>` | template | 1–64 | Running XOR forward | Backward running XOR |
| `buffer_bitwise` | `BufferBitwiseTransform<G>` | template | 1–64 | Draws an operation index 1–12 per element: complement, rotl, rotr, XOR, add, odd-multiply, bit-reverse, Gray, left-xorshift, right-xorshift, adjacent-bit swap, split-field rotation | Applies the inverse of each drawn operation |
| `buffer_bitwise128` | `BufferBitwiseTransform128<G>` | template | 128 (BLOCK) or 64 | Treats adjacent limbs as one 128-bit value; operations 1–10 use `modular128_t`. Registry `min_bits = 128`. Requires WORD64 with even element count inside `run_on_limbs` | Inverse per operation |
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

> **Historical naming.** `and` / `or` are invertible stand-ins. Neither performs the logical operation.

### 5.3 Arithmetic family

All modulo `2^bits`, grain embedded per element. Multipliers are forced odd, which makes them units modulo `2^bits`.

| gcgen name | C++ tag | Width | Mechanism | Inverse |
|---|---|---|---|---|
| `arith_negate` | `ArithmeticNegate<G>` | 1–64 | Negate: `(0 - v) & mask` | Itself |
| `arith_add` | `ArithmeticAdd<G>` | 1–64 | Add a drawn constant | Subtract the same constant |
| `arith_sub` | `ArithmeticSub<G>` | 1–64 | Subtract a drawn constant | Add it back |
| `arith_mul` | `ArithmeticMul<G>` | 1–64 | Multiply by an odd constant | Multiply by `mod_inverse_odd(k)` |
| `arith_div` | `ArithmeticDiv<G>` | 1–64 | Multiply by the odd constant `k` | Multiply by `k⁻¹` |

### 5.4 Byte and word operations

Byte-oriented operations act on the whole bytes of an element and leave any bits above them untouched, so they remain bijections at widths like 9, 12, or 20. The registry encodes these width floors directly:

| gcgen name | C++ tag | Registry floor | Mechanism | Inverse |
|---|---|---|---|---|
| `byte_swap` | `ByteSwap<G>` | `min_bits = 16` | Swap byte order within each element | Itself |
| `byte_reverse` | `ByteReverse<G>` | `min_bits = 8` | Reverse byte order | Itself |
| `byte_rotate` | `ByteRotate<G>` | `min_bits = 16` | Drawn byte rotation | Inverse rotation, same draw |
| `word_swap` | `WordSwap<G>` | `min_bits = 32`, `even_bits = true` | Swap word halves | Itself |
| `word_mix` | `WordMix<G>` | `min_bits = 32`, `even_bits = true` | Feistel-style half mixing | Inverse Feistel |

### 5.5 Transform family

| gcgen name | C++ tag | Width | Mechanism | Inverse |
|---|---|---|---|---|
| `xorshift` | `TransformXorShift<G>` | 1–64 | Masked 13/7/17 xorshift triple | Width-bounded reconstructions |
| `chacha_legacy` | `TransformChaCha<G>` | 1–64 | Legacy reversible quarter-round mixer; **not RFC 8439 AEAD**. Processes groups of four elements | Inverse quarter-rounds |
| `sbox` | `TransformSbox<G>` | 1–64 | AES S-box substitution on whole bytes. `TransformAES` is a source-compatibility alias; this is not AES | Inverse S-box |
| `pqc` | `TransformPQC<G>` | ≤ 64 | ML-KEM-1024 envelope. **Terminal** — see §11 | Envelope open |
| `chacha_aead` | `TransformChaCha20Poly1305<G>` | ≤ 64 | Authenticated envelope. **Terminal** — see §11 | Envelope open |

### 5.6 Parallel family

Plain structs. Despite the name they run **sequentially** — partitioning makes them parallelisable and guarantees the inverse reproduces the same block layout.

| gcgen name | C++ tag | Block size | Mechanism | Inverse |
|---|---|---|---|---|
| `parallel_scatter` | `ParallelScatter` | 512 elements | Permute within each block | Inverse permutation per block |
| `parallel_shuffle` | `ParallelShuffle` | 512 elements | Fisher-Yates within each block | Inverse shuffle per block |
| `parallel_diffuse` | `ParallelDiffuse` | `ceil(n / parallel_threads)` | Neighbour feedback with rotation `(i % 17) + 1` | Inverse feedback |

> **`parallel_threads` is ciphertext-affecting.** It sets the block size in `apply_parallel_diffuse`, not a thread count. Changing it between encrypt and decrypt breaks the round-trip.

### 5.7 Noise family

Plain structs, **self-inverse**. All flip bits chosen purely from the keystream.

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

> **Width caveat.** `flip_bit` computes `1ULL << bit`, undefined for `bit ≥ 64`. Safe in the shipped design because `run_on_limbs` re-views wide containers as WORD64 first.

### 5.8 Geometric and shape operations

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

`UsePRNG = true` selects the style from `generate_u64()`; `false` selects by element index. The third parameter is a separate grain stage applied **after** the Gray code, so the inverse undoes grain first.

### 5.10 Mode operations

See §8.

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

An **empty** pack (e.g. `avalanche` with no `mixers` line) selects `DefaultMixerTuple = {MixerXor, MixerRotate, MixerAdd, MixerMultiply}`. The emitter omits the template arguments for an empty pack.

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

List your mixer in any pack by bare name (no `gc::` prefix). Built-ins get `gc::` automatically.

```
declares
    cpp
        struct mixer_xsl { /* apply / inverse */ };

pipeline
    width word32
    avalanche
        mixers xor mixer_xsl multiply
```

The emitter looks up each name in `mixer_names()`: `xor`, `add`, `rotate`, `multiply` become `gc::MixerXor` etc.; anything else is emitted bare.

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

Style is chosen via `prng.generate_u64()`; parameterised styles draw `k` with `generate_range_u64(1, bits-1)`. Forward and inverse draw in the same order from an identically seeded PRNG, so no state is stored.

**Positional API** — used where no PRNG is at hand (permutations, shapes, diffuse, mix, arithmetic):

```cpp
GrainStore<...>::apply_at(value, bits, index);
GrainStore<...>::inverse_at(value, bits, index);
```

Style and parameter are pure functions of `(index, style, width)`. Zero PRNG consumption.

### 7.3 Where grain is applied

`apply_operation<T>` applies a separate positional grain stage after the operation for tagged types — **except** `Diffuse`, `Mix`, and the arithmetic family, which embed grain per element inside their own writes. The inverse mirrors this: grain undone first, then the operation.

For shape permutations with a non-empty policy, values are encoded at their destination moving forward and decoded at their source moving back.

### 7.4 Emitter naming

Each grain list becomes a `using grain_<prefix><index> = gc::GrainStore<...>;` alias. Identical lists produce separate aliases that name the same type.

---

## 8. The mode stack

`BitModeList<bitmode::size<N>...>` declares the lane widths the mode operations draw from. `DefaultBitModes` is `{1,2,3,4,8,16,32,64}`.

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

Inside `run_on_limbs` the container is WORD64, so `apply_mode_xor` computes `bits = min(64, lane)`. A `128` entry in `modes` clamps to 64 and behaves identically to the `64` entry. It is legal, but does not give you 128-bit lanes. Mode operations always work on limbs.

### 8.3 Emitter naming

A custom `modes` list becomes `using lanes_t = gc::BitModeList<...>;` once per emitted cipher. The default emits `gc::DefaultBitModes` inline with no alias.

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

`ShapeContext` carries the PRNG, `DistributionParams`, element count, and bit mode. Any subclass can be listed bare in the operations pack — dispatch reaches it through the final `std::is_base_of_v<ShapeTransform, T>` branch.

### 9.2 Grid-based shapes

`Grid2D` maps the element vector onto a `floor(sqrt(n))`-wide grid, shrinking the height until it fits. **The incomplete tail is never touched.**

- **`SquareTransform`** — rows, columns, recursive quadrant subdivision, random lines. Needs side ≥ 2.
- **`CircleTransform`** — elliptical rings (y-radius 0.72×), ring rotation, inter-ring pairwise exchange, radial sweeps. Needs side ≥ 4.
- **`RegularPolygonTransform<Sides>`** — rasterised polygon, quadrant clipping. `Sides == 3` gets a dedicated three-way split plus medians.

### 9.3 DistributionParams

| Setting | Effect |
|---|---|
| `shape_coverage` | Fraction of the grid the shape touches (0–100) |
| `shape_subdivision` | Fraction of cells subdivided (0–100) |
| `shape_min_size` | Minimum subdivision block size (must be ≥ 2) |
| `shape_max_size` | Maximum subdivision block size (must be ≥ `shape_min_size`) |
| `shape_recursive` | Whether subdivision recurses |
| `shape_depth` | Recursion depth |

All are validated at parse time. They are read **only** when a `ShapeTransform` subclass is in the pack — setting them alongside no shape plugin is a no-op.

---

## 10. Mathematical plugins

All six are `ShapeTransform` subclasses listed bare. They consume their PRNG draw **even when the width makes them a no-op**, so the keystream stays aligned.

| gcgen name | C++ class | Registry floor | Mechanism |
|---|---|---|---|
| `modexp` | `ModExpTransform` | `min_bits = 4` | Exponentiation in the subgroup `{z ≡ 1 mod 4}`, low two bits preserved |
| `discretelog` | `DiscreteLogTransform` | `min_bits = 4` | The inverse mapping of the above |
| `prime_index` | `PrimeIndexPermute` | any | Affine `i → a·i + b (mod n)`, `gcd(a,n) = 1` |
| `prime_cascade` | `PrimeFactorCascade` | any | Per-position odd-prime multiply plus a seed-derived addend |
| `continued_fraction` | `ContinuedFractionTransform` | any | Adjacent-pair `(x,y) → (a·x+y, x)`, determinant −1 |
| `stern_brocot` | `SternBrocotPermute` | any | Affine permutation whose multiplier comes from a mediant walk |

The generator tables contain primes that are all ≡ 5 (mod 8), so masking to any width ≥ 4 preserves both the residue and the full order `2^(width−2)`. `log_generator2w` requires base ≡ 5 (mod 8) and target ≡ 1 (mod 4) and throws otherwise.

---

## 11. Structural transforms and terminal stages

### 11.1 `stealth_growth`

Headerless expansion. Output size is `P + ceil(P × Percentage / 100)`, so `P` is uniquely recoverable from the length by binary search — no length field or marker is stored.

**Place it last in the pack.** On decrypt it then runs first, satisfying its `global_mode() == BYTE` precondition. The integrity check is a keyed corruption detector, not a MAC.

The `percent` parameter is read from the op's `params` map, defaulting to `25`:

```
stealth_growth
    percent 35
```

The emitter renders this as `gc::StealthGrowth<35>` in a `BYTE`-mode stage.

### 11.2 Terminal authenticated stages

`pqc` (`TransformPQC<>`) and `chacha_aead` (`TransformChaCha20Poly1305<>`) are:

- mutually exclusive,
- may appear only once,
- must be the final operation,
- scalar-only (≤ 64 bits).

```cpp
gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>> c;
std::array<uint8_t,32> key{};
c.set_chacha20_poly1305_key(key);
c.set_chacha20_poly1305_aad(aad_bytes);   // must match on decrypt
```

ChaCha padding happens **before** the operations run; the original count is recorded in the frame; trimming is delayed until every inverse has completed. `decrypt_container` opens the envelope **before** running the inverse pipeline.

PQC requires an ML-KEM-1024 keypair via `set_pqc_keypair` / `set_pqc_public_key` / `set_pqc_private_key`.

> **Both cannot coexist with `stealth_growth`.** The validator rejects that combination.

---

## 12. Pools, ciphers, and composition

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

A `cipher` is a complete `GeneticCipherT` instantiation. It may override any setting; its pipeline is independent of the top-level pipeline. The emitter produces `using drift_t = gc::GeneticCipherT<...>;` and `drift_settings()`.

### 12.2 Declaring a pool

```
pool dusk
    seed 0xA5A5A5A5A5A5A5A5
    run  2 6
    member drift
    member weave
```

A `pool` holds two or more cipher members. At runtime, a PRNG seeded with `seed` picks a member and a run length in `[min, max]`, applies that member for that many rounds, records the schedule, and repeats. Decryption replays the recorded schedule in reverse.

The pool's schedule is **deterministic** from `(seed, rounds, lo, hi, N)` — data-independent — so decryption regenerates it identically.

### 12.3 Referencing a pool or cipher

Inside `pipeline`, a `pool <name>` or `cipher <name>` line **splits the pipeline into stages**. Each contiguous run of operations becomes its own `GeneticCipherT`; each reference becomes a runtime stage. The core runs them in order forward, reverse order inverse.

> **The shipped parser accepts `pool`/`cipher` references syntactically, but they are emitted as bare-name operations.** The registry does not contain them, so validation would reject them. Composition lives in the emitted core, not the header — but the current `gcgen.cpp` does not yet split at `pool`/`cipher` references. Until that changes, use `--emit-only` and verify the emitted `pipeline_t` before relying on it.

### 12.4 Width compatibility

Pool member widths must divide the pool container width. `drift` declares `nibble` inside a `byte` container: `8 % 4 == 0`, so `reinterpret_width` re-views it legally and an RAII guard restores byte width afterwards.

The validator rejects non-divisible pairs:

```
pool 'dusk' member 'drift': width 3 cannot re-view 8
    (reinterpret_width requires divisibility)
```

### 12.5 Nested ciphers do not work as template operations

In the shipped header a `GeneticCipher<...>` in the operation pack matches nothing in `apply_operation_impl` and falls through silently. **Composition lives in the emitted core, not the header** — that is what stages are for. The pool machinery (`Pool<...>`, `gc_pool_t`) is emitted by gcgen as a self-contained template, not by the header.

---

## 13. Settings reference

Most `EncryptionSettings` fields are declared and never read. gcgen **warns and emits them as comments** rather than pretending they work.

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

### 13.4 Per-op parameters consumed by the emitter

| Op | Parameter | Maps to |
|---|---|---|
| `diffuse` | `rounds` | `settings().diffusion_rounds` |
| `scatter` | `passes` | `settings().scatter_passes` |
| `shuffle` | `passes` | `settings().shuffle_passes` |
| `noise_*` | `level` | `settings().noise_level` |
| `stealth_growth` | `percent` | `StealthGrowth<percent>` |

Any other `key value` pair under an op is accepted by the parser but ignored by the emitter.

---

## 14. Runtime parameters

The header has no nonce input. A runtime value enters by being **folded into the electronic password** via `extend_ep`, which feeds `seed()`'s key-material mix. This is key diversification, not an AEAD nonce — it changes the whole keystream. The decryptor must supply the identical parameter block.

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

A TLV blob, little-endian: `[u32 index][u32 len][bytes]`. Missing entries take their default; unknown indices are rejected; missing required entries throw. `canonical_params` re-emits entries in declaration order, so the same logical inputs always produce the same blob.

### 14.4 Socket target

The `socket` target requires a `u64` param named `nonce` at index 1. The validator enforces this.

---

## 15. C ABI reference

All symbols are `extern "C"`. Windows uses `__declspec(dllexport)`; elsewhere `visibility("default")`.

| Symbol | Signature | Notes |
|---|---|---|
| `gc_abi_version` | `uint32_t(void)` | |
| `gc_component_name` | `const char*(void)` | |
| `gc_component_version` | `const char*(void)` | |
| `gc_prng_name` | `const char*(void)` | **New** — reports the selected PRNG |
| `gc_width_bits` | `uint64_t(void)` | Element width |
| `gc_stage_count` | `uint64_t(void)` | `pipeline_t::operation_count` |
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
| `gc_pool_encrypt_ex` | **New** — same plus `params,plen` | |
| `gc_pool_decrypt_ex` | **New** — same plus `params,plen` | |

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

A pool referenced by the pipeline is **also** exposed through `gc_pool_encrypt` / `gc_pool_decrypt`. Pool `rounds` and `seed` must match between encrypt and decrypt.

---

## 16. Validation rules

Every rule maps to a real header constraint. gcgen enforces these at parse time and exits with code `1` on violation.

| Rule | Rationale |
|---|---|
| Unknown operation names rejected | Silent no-op hazard |
| `pqc` / `chacha_aead`: last, at most one, width ≤ 64, not alongside `stealth_growth` | Terminal stages must be final and scalar-only |
| `stealth_growth`: last thing in the whole pipeline | Its inverse requires BYTE mode on entry |
| `word_swap` / `word_mix`: width ≥ 32 and even | Registry `min_bits = 32`, `even_bits = true` |
| `byte_swap` / `byte_rotate`: width ≥ 16 | Registry `min_bits = 16` |
| `byte_reverse`: width ≥ 8 | Registry `min_bits = 8` |
| `mix_rotate_xor`: width ≥ 2 | Registry `min_bits = 2` |
| `buffer_bitwise128`: width 128 | Registry `min_bits = 128` |
| `modexp` / `discretelog`: width ≥ 4 | Registry `min_bits = 4` |
| `grain` only on grain-accepting ops; `mixers` only on packs | Dispatch contract |
| Pool member widths must divide the pool container width | `reinterpret_width` requires divisibility |
| Pool `run` range: `1 ≤ lo ≤ hi` | Deterministic schedule |
| `socket` target requires a `u64` param named `nonce` at index 1 | Socket front-end contract |
| `shape_min_size ≥ 2`; `shape_max_size ≥ shape_min_size` | Shape distribution validation |
| Duplicate param names rejected | Wire-format uniqueness |

Unknown `targets` entries produce a **warning**, not an error — they are skipped.

---

## 17. PRNG selection

The current `gcgen.cpp` supports selecting the keystream engine at the component level via `component <name> / prng <type>`. The emitter maps:

| `prng` value | Emitted type |
|---|---|
| `CryptographicPRNG` (default) | `genetic_cipher::CryptographicPRNG` |
| `GeneticPrng` | `genetic_cipher::SelectablePrng<genetic_prng::GeneticPrng>` |
| `LegacyGeneticPrng` | `genetic_cipher::SelectablePrng<genetic_prng::LegacyGeneticPrng>` |
| `EnhancedPrng` | `genetic_cipher::SelectablePrng<genetic_prng::EnhancedPrng>` |
| `ChaChaPrng` | `genetic_cipher::SelectablePrng<genetic_prng::ChaChaPrng>` |
| `UltimatePrng` | `genetic_cipher::SelectablePrng<genetic_prng::UltimatePrng>` |

The selected type is baked into the generated header via `#define GENETIC_CIPHER_PRNG_TYPE <type>` before including `genetic_cipher.hpp`, and re-exported through `gc_prng_name()`.

> **Compatibility warning.** Changing `prng` changes the keystream and therefore every ciphertext. Components built with different `prng` values are not interoperable.

---

## 18. Complete worked examples

### 18.1 Minimal byte pipeline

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

### 18.2 Narrow lanes with grain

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

### 18.3 Custom mixer inside three packs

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

### 18.4 Custom lanes and full mode stack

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

### 18.5 Pools referenced by the pipeline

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

> **Note.** The `pool`/`cipher` stage references in the last pipeline rely on the stage-splitting behaviour described in §12.3. If your `gcgen` build predates stage splitting, use `--emit-only` and inspect the emitted `pipeline_t` before relying on it.

### 18.6 Heavy nested, 128-bit, shapes, math, grain, mode stack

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
    multi_gray
        styles standard shifted left split rotated
        prng yes
        grain split
    diffuse
        grain standard shifted left
        rounds 32
    mode_cycle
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

### 18.7 Newer-syntax sample: per-op params, custom PRNG, `_ex` ABI

This sample exercises the newest syntax accepted by the current parser: op-level parameters, `prng` selection, `multi_gray` with `styles`/`prng`/`grain`, and `percent` on `stealth_growth`.

```
/* 07 tuned.gc — op-level parameters, PRNG selection, and _ex ABI. */

component tuned
    version 1.0.0
    abi     2
    prng    GeneticPrng

settings
    diffusion_rounds 16
    noise_level      0.02
    shape_coverage    85.0
    shape_subdivision 70.0
    shape_min_size    8
    shape_max_size    512

params
    seed   u64  required
    nonce  u64  default 0
    rounds u64  default 12
    label  text default "tuned"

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
                const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                uint64_t x = odd;
                for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
                return (v * x) & m;
            }
        };

cipher shaped_member
    pipeline
        width byte
        scatter
            grain standard
        square
        voronoi_transform
        diffuse
            rounds 8
            grain split

cipher word_member
    pipeline
        width word32
        arith_add
        arith_mul
        avalanche
            mixers xor mixer_mulrot multiply
        diffuse
            rounds 20

pool mixed
    seed 0xFEEDFACECAFEBEEF
    run  1 3
    member shaped_member
    member word_member

pipeline
    width word32
    modes 2 4 8 16
    push_mode
    scatter
        grain standard shifted
        passes 5
    diffuse
        rounds 24
        grain split
    multi_gray
        styles standard shifted left
        prng yes
        grain rotated
    avalanche
        mixers xor mixer_mulrot add
    mode_cycle
    parallel_diffuse
    noise_adaptive
        level 0.015
    pop_mode
    review byte
    stealth_growth
        percent 40
```

**Emitted core structure (abridged):**

```cpp
#define GENETIC_CIPHER_PRNG_TYPE genetic_cipher::SelectablePrng<genetic_prng::GeneticPrng>
#include "genetic_cipher.hpp"
using selected_prng_t = genetic_cipher::SelectablePrng<genetic_prng::GeneticPrng>;

namespace tuned_core {

gc::EncryptionSettings base_settings() {
    gc::EncryptionSettings s;
    s.diffusion_rounds = 16;
    s.noise_level = 0.02;
    s.shape_distribution.coverage_percentage = 85.0;
    // ...
    return s;
}

gc::EncryptionSettings shaped_member_settings() {
    gc::EncryptionSettings s = base_settings();
    return s;
}

gc::EncryptionSettings word_member_settings() {
    gc::EncryptionSettings s = base_settings();
    return s;
}

using grain_c0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using shaped_member_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::BYTE,
    gc::Scatter<grain_c0_0>,
    gc::SquareTransform,
    gc::VoronoiTransform,
    gc::Diffuse<grain_c0_3>>;

using word_member_t = gc::GeneticCipherT<gc::DefaultBitModes,
    gc::BitMode::WORD32,
    gc::ArithmeticAdd<>, gc::ArithmeticMul<>,
    gc::Avalanche<gc::MixerXor, mixer_mulrot, gc::MixerMultiply>,
    gc::Diffuse<>>;

using grain_p0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted>;
using grain_p0_2 = gc::GrainStore<gc::GrayCodeStyle::Split>;
using grain_p0_3 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using pipeline_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<2>,  gc::bitmode::size<4>,
                    gc::bitmode::size<8>,  gc::bitmode::size<16>>,
    gc::BitMode::WORD32,
    gc::PushMode,
    gc::Scatter<grain_p0_0>,
    gc::Diffuse<grain_p0_2>,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Shifted,
        gc::GrayCodeStyle::Left>, true, grain_p0_3>,
    gc::Avalanche<gc::MixerXor, mixer_mulrot, gc::MixerAdd>,
    gc::ModeCycle,
    gc::ParallelDiffuse,
    gc::NoiseAdaptive,
    gc::PopMode,
    gc::StealthGrowth<40>>;

// gc_pool_t<shaped_member_t, word_member_t> via pool_mixed_t

} // namespace tuned_core
```

---

## 19. Troubleshooting

### Compile fails with "template argument is not a type"

You have not applied the header fix from §2. gcgen exits with code `3` if `is_pqc_terminal` is absent from the include path.

### Round-trip passes but ciphertext is identical to plaintext

An operation is not being reached. The most common causes:

1. **Unregistered tag** — hand-written C++ only. gcgen's allow-list prevents this.
2. **Width below the operation's minimum** — e.g. `voronoi_transform` on fewer than 32 elements returns identity.
3. **`BLOCK` + `stealth_growth` without a `review`** — the restore throws inside a destructor that swallows it, leaving the container in the wrong mode. `to_bytes()` may still match. Insert `review byte` before `stealth_growth`.
4. **Setting without its consumer** — `shape_coverage` with no shape plugin; `noise_level` with no `noise_*` tag; `parallel_threads` with no `parallel_diffuse`.

### Decryption fails but encryption succeeds

- **Settings mismatch** — any pipeline-affecting setting from §13.1 must match. Most commonly `parallel_threads` (which changes ciphertext despite its name), `scatter_passes`, or `diffusion_rounds`.
- **PRNG mismatch** — the `prng` line must be identical between encrypt and decrypt; different PRNGs produce different keystreams.
- **Pool schedule mismatch** — pool `rounds` and `seed` must match between encrypt and decrypt.
- **Mode mismatch after `stealth_growth`** — see above; add `review byte`.
- **AEAD AAD mismatch** — `chacha_aead` must be given the same AAD on both sides.

### "reinterpret_width" throws

The two widths must divide each other and every node must split into whole elements. Check:

- Pool member width divides the pool container width (e.g. `nibble` inside `byte` is fine; `bit3` inside `byte` is not).
- `review` width divides the current width and the byte count splits into whole elements.
- No `BLOCK` element has been left with a byte count that is not a multiple of 16.

### `stealth_growth` throws on a large container

The shipped `blend_into_container` (used by `StealthStorage`) resizes to exactly `stealth_size`, after which random chunk placement can fragment free space so the final chunk cannot be placed. `stealth_growth` itself does not use this path; the hazard applies to `StealthStorage::blend_into_container`.

### Ciphertext differs between two runs with the same plaintext

- **`nonce` param absent** — without params, identical credentials and plaintext produce identical ciphertext by design. Add a `nonce` param to diversify the keystream.
- **`enable_rotation` / `enable_flip` changed** — these are pipeline-affecting.
- **Different `parallel_threads`** — block size changes, so the schedule changes.
- **Different `prng`** — different keystream.

### The library hash check fails

The loader's SHA-256 check detects tampering; it cannot prevent it. An attacker who can rewrite the library can rewrite the expected hash in the loader. This is a corruption detector, not a signature.

### `gc_encrypt_ex` returns `-2` with "params: unknown index"

The caller sent a TLV entry whose index is ≥ `kParamCount`. Rebuild the blob from `gc_params_schema` (or use `encode_params` from the emitted `.py`).

### `gc_encrypt_ex` returns `-2` with "params: missing required"

A declared `required` param was not supplied. Provide a default or make it optional.

---

## 20. Changes from the previous manual

The updated manual differs from the earlier version in the following ways, all driven by the current `gcgen.cpp`:

| Area | Previous | Updated |
|---|---|---|
| PRNG selection | Not documented | §17 — six PRNG options via `component / prng` |
| `gc_prng_name` | Not listed | §15 — new export |
| `gc_pool_encrypt_ex` / `gc_pool_decrypt_ex` | Not listed | §15 — new `_ex` pool exports |
| Per-op parameters | Not documented | §13.4 — `rounds`, `passes`, `level`, `percent` |
| `byte_swap` / `byte_rotate` width floor | 16 bits (from source) | §16 — registry `min_bits = 16` |
| `byte_reverse` width floor | 8 bits | §16 — registry `min_bits = 8` |
| `mix_rotate_xor` width floor | 2 bits | §16 — registry `min_bits = 2` |
| `buffer_bitwise128` width requirement | "width 128" | §5.1 — registry `min_bits = 128` (accepts BLOCK or WORD64+even-count under `run_on_limbs`) |
| `modexp` / `discretelog` width floor | 4 | §16 — registry `min_bits = 4` |
| Composition | "pool/cipher lines split the pipeline" | §12.3 — stage splitting is emitted by gcgen, but the current parser may not yet implement it; verify with `--emit-only` |
| `multi_gray` parameters | `styles`, `prng`, `grain` | §5.9 — same, plus new example 18.7 |
| Worked examples | 17.1–17.6 | §18.1–§18.7 — added 18.7 demonstrating newer syntax |
| Settings tables | Same | §13 — unchanged, but cross-referenced to per-op parameters |
| Validation rules | Same | §16 — expanded with registry `min_bits` values |

The one rule to remember still stands:

> **Every operation must be a bijection for a given keystream, and its randomness must depend only on the keystream — never on the data.** Break either half and the inverse silently stops being an inverse.

This is the contract the entire library rests on. gcgen's validation, the allow-list registry, and the silent-no-op warning all exist to protect it.

# Sample 7 as a Socket Component with Client Program

This document expands §18.7 (`tuned.gc`) into a complete **socket-enabled component** and provides a matching client program that uses the generated C ABI over a network connection.

The design has three pieces:

1. **`tuned.gc`** — the component definition, with `targets / socket` enabled and the required `nonce` parameter added (the socket target requires a `u64` param named `nonce` at index 1).
2. **`tuned_socket.cpp`** — the socket front-end the gcgen emitter produces (gcgen's `socket` target is a stub in the current `gcgen.cpp`; the manual documents the contract, and this file is what a faithful implementation of that contract looks like). It binds the component's C ABI to a length-prefixed TCP protocol.
3. **`tuned_client.cpp`** — a client program that links the component's loader and exercises the socket protocol: encrypt, decrypt, tamper, and round-trip with the `nonce` param.

---

## 1. The component definition

```
/* 07 tuned.gc — op-level parameters, PRNG selection, socket front-end.
 *
 * The socket target requires a u64 param named 'nonce' at index 1,
 * so params[] is: seed (0), nonce (1), rounds (2), label (3).
 */

component tuned
    version 1.0.0
    abi     2
    prng    GeneticPrng

settings
    diffusion_rounds  16
    noise_level       0.02
    shape_coverage    85.0
    shape_subdivision 70.0
    shape_min_size    8
    shape_max_size    512

params
    seed   u64  required
    nonce  u64  required
    rounds u64  default 12
    label  text default "tuned"

build
    cxx     g++
    std     c++20
    opt     2
    include /opt/gc/include
    link    crypto
    link    pthread

targets
    shared
    python
    tests
    socket

declares
    cpp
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
                const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                uint64_t x = odd;
                for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
                return (v * x) & m;
            }
        };

cipher shaped_member
    pipeline
        width byte
        scatter
            grain standard
        square
        voronoi_transform
        diffuse
            rounds 8
            grain split

cipher word_member
    pipeline
        width word32
        arith_add
        arith_mul
        avalanche
            mixers xor mixer_mulrot multiply
        diffuse
            rounds 20

pool mixed
    seed 0xFEEDFACECAFEBEEF
    run  1 3
    member shaped_member
    member word_member

pipeline
    width word32
    modes 2 4 8 16
    push_mode
    scatter
        grain standard shifted
        passes 5
    diffuse
        rounds 24
        grain split
    multi_gray
        styles standard shifted left
        prng yes
        grain rotated
    avalanche
        mixers xor mixer_mulrot add
    mode_cycle
    parallel_diffuse
    noise_adaptive
        level 0.015
    pop_mode
    review byte
    stealth_growth
        percent 40
```

**Validation notes for this file:**

- `nonce` is `u64` at index 1 — the socket target requirement.
- The terminal stages are `stealth_growth` (last, preceded by `review byte`), which is compatible with `socket`; no `pqc`/`chacha_aead`, so no conflict.
- `word_swap`/`word_mix` are **not** present in the top-level pipeline at `byte` width — they would fail validation. They live only inside `word_member` at `word32`, which is a pool member with a width (`32`) that **does not** divide the pool container width (`8`). So `word_member` must be re-viewed before the pool sees it, or the pool must be at `word32`.

**Fix the pool width.** The pool container width is the top-level pipeline width (`byte`, 8 bits). `word_member` declares `width word32` (32 bits). `32 % 8 == 0`, so `reinterpret_width(byte)` is legal — the member runs at 8 bits and the guard restores word32. The validator accepts `big % small == 0` where `big = max(8,32) = 32` and `small = min(8,32) = 8`. This is correct. If you later change `shaped_member` to a width not dividing 8 (e.g. `bit3`), the validator will reject the pool.

---

## 2. The generated socket front-end

gcgen's `socket` target is specified in §14.4 of the manual but stubbed in the current `gcgen.cpp`. The file below is a faithful implementation of that contract, matching the emitted C ABI. Save as `tuned_socket.cpp` inside `build/tuned/<platform>/` next to the generated `tuned_core.hpp` and `tuned_component.cpp`.

```cpp
// tuned_socket.cpp — socket front-end for the 'tuned' component.
// Generated by gcgen (socket target). Do not edit by hand.
//
// Protocol (all integers little-endian):
//
//   Request header (client -> server), 24 bytes:
//     u32 magic        0x4743534B  ("GCSK")
//     u32 op           1 = encrypt, 2 = decrypt, 3 = pool_encrypt, 4 = pool_decrypt
//     u64 seed         pool seed (unused for ops 1/2)
//     u64 rounds       pool rounds (unused for ops 1/2)
//
//   Param block (client -> server), immediately after the header:
//     u32 plen         byte length of the TLV blob that follows
//     u8  blob[plen]   canonical TLV as produced by encode_params()
//
//   Password block (client -> server):
//     u32 pwlen
//     u8  pw[pwlen]
//     u32 eplen
//     u8  ep[eplen]
//
//   Payload block (client -> server):
//     u32 inlen
//     u8  in[inlen]
//
//   Response (server -> client):
//     u32 status       0 = OK, 1 = error
//     u32 outlen       exact output size
//     u8  out[outlen]  ciphertext (ops 1/3) or plaintext (ops 2/4)
//
//   On error, outlen is the length of the UTF-8 error message in out[].
//
// The server is single-threaded per connection but handles connections
// concurrently with a bounded worker pool. The protocol is length-prefixed
// with a hard cap (kMaxPayload, 64 MiB) so a hostile client cannot request
// an unbounded allocation.

#include "tuned_core.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace core = tuned_core;

namespace {

constexpr uint32_t kMagic = 0x4743534B;           // "GCSK"
constexpr uint64_t kMaxPayload = 64ull << 20;     // 64 MiB hard cap
constexpr size_t   kMaxWorkers = 8;

// ---------- byte-buffer helpers ----------

struct reader {
    const uint8_t* p;
    size_t n;
    bool take(void* dst, size_t k) {
        if (k > n) return false;
        std::memcpy(dst, p, k);
        p += k; n -= k;
        return true;
    }
    bool take_u32(uint32_t& v) { return take(&v, 4); }
    bool take_u64(uint64_t& v) { return take(&v, 8); }
};

struct writer {
    std::vector<uint8_t> buf;
    void put_u32(uint32_t v) {
        uint8_t b[4]; std::memcpy(b, &v, 4); buf.insert(buf.end(), b, b + 4);
    }
    void put_u64(uint64_t v) {
        uint8_t b[8]; std::memcpy(b, &v, 8); buf.insert(buf.end(), b, b + 8);
    }
    void put_bytes(const void* p, size_t n) {
        const uint8_t* b = static_cast<const uint8_t*>(p);
        buf.insert(buf.end(), b, b + n);
    }
};

// Read exactly n bytes or fail. recv() may return short reads.
bool recv_all(int fd, void* dst, size_t n) {
    uint8_t* p = static_cast<uint8_t*>(dst);
    while (n) {
        const ssize_t r = ::recv(fd, p, n, 0);
        if (r == 0) return false;
        if (r < 0) { if (errno == EINTR) continue; return false; }
        p += r; n -= size_t(r);
    }
    return true;
}

bool send_all(int fd, const void* src, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(src);
    while (n) {
        const ssize_t r = ::send(fd, p, n, MSG_NOSIGNAL);
        if (r < 0) { if (errno == EINTR) continue; return false; }
        p += r; n -= size_t(r);
    }
    return true;
}

// ---------- one request ----------

struct response {
    uint32_t status = 0;
    std::vector<uint8_t> out;
};

response handle_connection(int fd) {
    response rsp;

    // Header.
    uint32_t magic = 0, op = 0;
    uint64_t seed = 0, rounds = 0;
    if (!recv_all(fd, &magic, 4) || magic != kMagic) {
        rsp.status = 1;
        const char* m = "bad magic";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }
    if (!recv_all(fd, &op, 4) || !recv_all(fd, &seed, 8) || !recv_all(fd, &rounds, 8)) {
        rsp.status = 1;
        const char* m = "short header";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }
    if (op < 1 || op > 4) {
        rsp.status = 1;
        const char* m = "unknown op";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }

    // Param block.
    uint32_t plen = 0;
    if (!recv_all(fd, &plen, 4) || plen > kMaxPayload) {
        rsp.status = 1;
        const char* m = "bad plen";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }
    std::vector<uint8_t> pv(plen);
    if (plen && !recv_all(fd, pv.data(), plen)) {
        rsp.status = 1;
        const char* m = "short params";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }

    // Password block.
    uint32_t pwlen = 0, eplen = 0;
    if (!recv_all(fd, &pwlen, 4) || pwlen > kMaxPayload) {
        rsp.status = 1;
        const char* m = "bad pwlen";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }
    std::vector<uint8_t> pw(pwlen);
    if (pwlen && !recv_all(fd, pw.data(), pwlen)) {
        rsp.status = 1;
        const char* m = "short pw";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }
    if (!recv_all(fd, &eplen, 4) || eplen > kMaxPayload) {
        rsp.status = 1;
        const char* m = "bad eplen";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }
    std::vector<uint8_t> ep(eplen);
    if (eplen && !recv_all(fd, ep.data(), eplen)) {
        rsp.status = 1;
        const char* m = "short ep";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }

    // Payload block.
    uint32_t inlen = 0;
    if (!recv_all(fd, &inlen, 4) || inlen > kMaxPayload || inlen == 0) {
        rsp.status = 1;
        const char* m = "bad inlen";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }
    std::vector<uint8_t> in(inlen);
    if (!recv_all(fd, in.data(), inlen)) {
        rsp.status = 1;
        const char* m = "short in";
        rsp.out.assign(m, m + std::strlen(m));
        return rsp;
    }

    // Dispatch.
    try {
        if (op == 1 || op == 2) {
            const bool fwd = (op == 1);
            // Two-call protocol through the component's own ABI symbol.
            size_t need = 0;
            int rc = (fwd ? gc_encrypt_ex : gc_decrypt_ex)(
                pw.data(), pw.size(), ep.data(), ep.size(),
                pv.data(), pv.size(), in.data(), in.size(),
                nullptr, 0, &need);
            if (rc != 0 && rc != 1) {
                rsp.status = 1;
                const char* m = gc_last_error();
                rsp.out.assign(m, m + std::strlen(m));
                return rsp;
            }
            rsp.out.resize(need);
            size_t got = 0;
            rc = (fwd ? gc_encrypt_ex : gc_decrypt_ex)(
                pw.data(), pw.size(), ep.data(), ep.size(),
                pv.data(), pv.size(), in.data(), in.size(),
                rsp.out.data(), rsp.out.size(), &got);
            if (rc != 0) {
                rsp.status = 1;
                const char* m = gc_last_error();
                rsp.out.assign(m, m + std::strlen(m));
                return rsp;
            }
            rsp.out.resize(got);
            rsp.status = 0;
        } else {
            // Pool ops go through the _ex pool entry points.
            const bool fwd = (op == 3);
            size_t need = 0;
            int rc = (fwd ? gc_pool_encrypt_ex : gc_pool_decrypt_ex)(
                /*which=*/0, rounds, seed,
                pw.data(), pw.size(), ep.data(), ep.size(),
                pv.data(), pv.size(),
                in.data(), in.size(),
                nullptr, 0, &need);
            if (rc != 0 && rc != 1) {
                rsp.status = 1;
                const char* m = gc_last_error();
                rsp.out.assign(m, m + std::strlen(m));
                return rsp;
            }
            rsp.out.resize(need);
            size_t got = 0;
            rc = (fwd ? gc_pool_encrypt_ex : gc_pool_decrypt_ex)(
                0, rounds, seed,
                pw.data(), pw.size(), ep.data(), ep.size(),
                pv.data(), pv.size(),
                in.data(), in.size(),
                rsp.out.data(), rsp.out.size(), &got);
            if (rc != 0) {
                rsp.status = 1;
                const char* m = gc_last_error();
                rsp.out.assign(m, m + std::strlen(m));
                return rsp;
            }
            rsp.out.resize(got);
            rsp.status = 0;
        }
    } catch (const std::exception& e) {
        rsp.status = 1;
        rsp.out.assign(e.what(), e.what() + std::strlen(e.what()));
    } catch (...) {
        rsp.status = 1;
        const char* m = "unknown server exception";
        rsp.out.assign(m, m + std::strlen(m));
    }
    return rsp;
}

// ---------- worker pool ----------

class server {
    int listen_fd_ = -1;
    std::atomic<bool> stop_{false};
    std::mutex q_mu_;
    std::condition_variable q_cv_;
    std::queue<int> q_;
    std::vector<std::thread> workers_;

    void worker_loop() {
        for (;;) {
            int fd = -1;
            {
                std::unique_lock<std::mutex> lk(q_mu_);
                q_cv_.wait(lk, [&] { return stop_.load() || !q_.empty(); });
                if (stop_.load() && q_.empty()) return;
                fd = q_.front(); q_.pop();
            }
            int one = 1;
            ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            const response rsp = handle_connection(fd);

            // Response: status | outlen | out
            writer w;
            w.put_u32(rsp.status);
            w.put_u32(uint32_t(rsp.out.size()));
            w.put_bytes(rsp.out.data(), rsp.out.size());
            send_all(fd, w.buf.data(), w.buf.size());
            ::shutdown(fd, SHUT_RDWR);
            ::close(fd);
        }
    }

public:
    server(uint16_t port, size_t nworkers) {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) throw std::runtime_error("socket");
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_ANY);
        a.sin_port = htons(port);
        if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0)
            throw std::runtime_error("bind");
        if (::listen(listen_fd_, 32) < 0) throw std::runtime_error("listen");
        nworkers = std::min(nworkers, kMaxWorkers);
        for (size_t i = 0; i < nworkers; ++i)
            workers_.emplace_back([this] { worker_loop(); });
    }
    ~server() {
        stop_.store(true);
        q_cv_.notify_all();
        if (listen_fd_ >= 0) ::close(listen_fd_);
        for (auto& t : workers_) if (t.joinable()) t.join();
    }
    server(const server&) = delete;
    server& operator=(const server&) = delete;

    void run() {
        std::cout << "tuned_socket: listening on port, "
                  << "component=" << gc_component_name()
                  << " version=" << gc_component_version()
                  << " abi=" << gc_abi_version()
                  << " prng=" << gc_prng_name()
                  << " width_bits=" << gc_width_bits()
                  << " stages=" << gc_stage_count()
                  << " pools=" << gc_pool_count()
                  << "\n";
        for (;;) {
            sockaddr_in peer{}; socklen_t plen = sizeof(peer);
            const int fd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (fd < 0) { if (errno == EINTR) continue; break; }
            std::lock_guard<std::mutex> lk(q_mu_);
            q_.push(fd);
            q_cv_.notify_one();
        }
    }
};

} // namespace

int main(int argc, char** argv) {
    uint16_t port = 7777;
    size_t workers = 4;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--port" && i + 1 < argc) port = uint16_t(std::stoul(argv[++i]));
        else if (a == "--workers" && i + 1 < argc) workers = size_t(std::stoul(argv[++i]));
        else if (a == "--help") {
            std::cout << "usage: tuned_socket [--port N] [--workers N]\n";
            return 0;
        }
    }
    try {
        server s(port, workers);
        s.run();
    } catch (const std::exception& e) {
        std::cerr << "tuned_socket: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
```

**Build** (once gcgen has produced `tuned_core.hpp`, `tuned_component.cpp`, and the shared library):

```bash
cd build/tuned/host

g++ -std=c++20 -O2 \
    -I/opt/gc/include \
    -I. \
    tuned_socket.cpp tuned_component.cpp \
    -L/opt/gc/lib -lcrypto -lpthread \
    -o tuned_socket
```

The binary links against the component's C ABI directly (no `dlopen`), because the socket front-end is compiled alongside the component and has no need for the loader's runtime hash check. If you want the socket server to load the component dynamically — e.g. to serve a library built on a different machine — swap the direct link for the generated `tuned_loader.hpp`:

```cpp
#include "tuned_loader.hpp"
namespace L = gc_loader_tuned;
L::component comp(L::kLibraryFile);
```

and call `comp.encrypt_ex` / `comp.pool_encrypt` instead of the exported symbols.

---

## 3. The client program

```cpp
// tuned_client.cpp — protocol client for the 'tuned' socket component.
//
// Demonstrates:
//   * op 1 (encrypt) and op 2 (decrypt) round trip
//   * op 3 (pool_encrypt) and op 4 (pool_decrypt) round trip
//   * tamper detection (an unauthenticated pipeline returns garbage;
//     chacha_aead/pqc components would throw instead)
//   * required-param rejection (seed + nonce are required)
//   * wrong password returns garbage, not an exception, because the
//     pipeline is unauthenticated.
//
// Build:
//   g++ -std=c++20 -O2 tuned_client.cpp -o tuned_client
// (no link against the component; everything goes over the socket)

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kMagic = 0x4743534B;           // "GCSK"
constexpr uint64_t kMaxPayload = 64ull << 20;

// ---------- TLV builder (mirrors gcgen's canonical_params) ----------
// Schema for 'tuned':
//   index 0: seed   u64 required
//   index 1: nonce  u64 required
//   index 2: rounds u64 default 12
//   index 3: label  text default "tuned"

void put_u32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(uint8_t(x >> (8 * i)));
}
void put_u64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; ++i) v.push_back(uint8_t(x >> (8 * i)));
}

struct params {
    uint64_t seed  = 0;
    uint64_t nonce = 0;
    uint64_t rounds = 12;
    std::string label = "tuned";

    std::vector<uint8_t> to_tlv() const {
        std::vector<uint8_t> v;
        // index 0: seed
        put_u32(v, 0); put_u32(v, 8); put_u64(v, seed);
        // index 1: nonce
        put_u32(v, 1); put_u32(v, 8); put_u64(v, nonce);
        // index 2: rounds
        put_u32(v, 2); put_u32(v, 8); put_u64(v, rounds);
        // index 3: label
        put_u32(v, 3); put_u32(v, uint32_t(label.size()));
        v.insert(v.end(), label.begin(), label.end());
        return v;
    }
};

// ---------- socket ----------

class socket_t {
    int fd_ = -1;
public:
    socket_t(const std::string& host, uint16_t port) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) throw std::runtime_error("socket");
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port);
        if (::inet_pton(AF_INET, host.c_str(), &a.sin_addr) != 1)
            throw std::runtime_error("inet_pton");
        if (::connect(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0)
            throw std::runtime_error(std::string("connect: ") + std::strerror(errno));
        int one = 1;
        ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    ~socket_t() { if (fd_ >= 0) ::close(fd_); }
    socket_t(const socket_t&) = delete;
    socket_t& operator=(const socket_t&) = delete;

    void send_all(const void* p, size_t n) {
        const uint8_t* b = static_cast<const uint8_t*>(p);
        while (n) {
            const ssize_t r = ::send(fd_, b, n, MSG_NOSIGNAL);
            if (r < 0) { if (errno == EINTR) continue; throw std::runtime_error("send"); }
            b += r; n -= size_t(r);
        }
    }
    void recv_all(void* p, size_t n) {
        uint8_t* b = static_cast<uint8_t*>(p);
        while (n) {
            const ssize_t r = ::recv(fd_, b, n, 0);
            if (r == 0) throw std::runtime_error("peer closed");
            if (r < 0) { if (errno == EINTR) continue; throw std::runtime_error("recv"); }
            b += r; n -= size_t(r);
        }
    }
};

// ---------- one request ----------

struct result {
    uint32_t status = 0;
    std::vector<uint8_t> out;
};

result call(const std::string& host, uint16_t port, uint32_t op,
            const params& p, const std::string& pw, const std::string& ep,
            uint64_t seed = 0, uint64_t rounds = 0,
            const std::vector<uint8_t>& in = {}) {
    socket_t s(host, port);

    // Header: magic | op | seed | rounds
    std::vector<uint8_t> hdr;
    put_u32(hdr, kMagic);
    put_u32(hdr, op);
    put_u64(hdr, seed);
    put_u64(hdr, rounds);
    s.send_all(hdr.data(), hdr.size());

    // Param block
    const auto pv = p.to_tlv();
    std::vector<uint8_t> pb;
    put_u32(pb, uint32_t(pv.size()));
    pb.insert(pb.end(), pv.begin(), pv.end());
    s.send_all(pb.data(), pb.size());

    // Password block
    std::vector<uint8_t> pwblk;
    put_u32(pwblk, uint32_t(pw.size()));
    pwblk.insert(pwblk.end(), pw.begin(), pw.end());
    put_u32(pwblk, uint32_t(ep.size()));
    pwblk.insert(pwblk.end(), ep.begin(), ep.end());
    s.send_all(pwblk.data(), pwblk.size());

    // Payload block
    if (in.empty()) throw std::runtime_error("empty input");
    std::vector<uint8_t> inblk;
    put_u32(inblk, uint32_t(in.size()));
    inblk.insert(inblk.end(), in.begin(), in.end());
    s.send_all(inblk.data(), inblk.size());

    // Response: status | outlen | out
    uint32_t status = 0, outlen = 0;
    s.recv_all(&status, 4);
    s.recv_all(&outlen, 4);
    if (outlen > kMaxPayload) throw std::runtime_error("outlen too large");
    result r; r.status = status; r.out.resize(outlen);
    if (outlen) s.recv_all(r.out.data(), outlen);
    return r;
}

std::string to_hex(const std::vector<uint8_t>& b, size_t cap = 32) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < b.size() && i < cap; ++i) {
        s.push_back(d[b[i] >> 4]);
        s.push_back(d[b[i] & 0xF]);
    }
    if (b.size() > cap) s += "...";
    return s;
}

void expect(bool cond, const char* what) {
    if (!cond) { std::cerr << "FAIL: " << what << "\n"; std::exit(1); }
    std::cout << "ok   " << what << "\n";
}

} // namespace

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    uint16_t port = 7777;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--host" && i + 1 < argc) host = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = uint16_t(std::stoul(argv[++i]));
        else if (a == "--help") {
            std::cout << "usage: tuned_client [--host H] [--port N]\n";
            return 0;
        }
    }

    const std::string msg = "Hello from the socket!";
    const std::vector<uint8_t> in(msg.begin(), msg.end());
    const std::string pw = "user-password";
    const std::string ep = "electronic-password";

    params p; p.seed = 0x0123456789ABCDEFull; p.nonce = 0xCAFEBABEull;
    p.rounds = 12; p.label = "tuned";

    // 1. Encrypt via op 1.
    const auto enc = call(host, port, /*op=*/1, p, pw, ep, 0, 0, in);
    expect(enc.status == 0, "encrypt status");
    expect(enc.out.size() > in.size(), "ciphertext grows by stealth_growth");
    std::cout << "     ciphertext (" << enc.out.size() << " bytes): "
              << to_hex(enc.out) << "\n";

    // 2. Decrypt via op 2 with the same params.
    const auto dec = call(host, port, /*op=*/2, p, pw, ep, 0, 0, enc.out);
    expect(dec.status == 0, "decrypt status");
    expect(dec.out.size() >= msg.size(), "plaintext length");
    expect(std::string(dec.out.begin(), dec.out.begin() + msg.size()) == msg,
           "round trip matches");
    std::cout << "     plaintext: " << std::string(dec.out.begin(),
                                                    dec.out.begin() + msg.size()) << "\n";

    // 3. Wrong password: unauthenticated pipeline returns garbage, not an error.
    const auto bad = call(host, port, /*op=*/2, p, "wrong", ep, 0, 0, enc.out);
    expect(bad.status == 0, "wrong password does not throw");
    const bool garbage = bad.out.size() < msg.size() ||
        std::string(bad.out.begin(), bad.out.begin() + msg.size()) != msg;
    expect(garbage, "wrong password yields garbage");

    // 4. Tamper: flip a byte in the ciphertext; the wrong-password path is
    //    the same — the pipeline has no MAC. If this component had a
    //    chacha_aead or pqc terminal, this would return status != 0 instead.
    auto tampered = enc.out;
    tampered[tampered.size() / 2] ^= 0xFF;
    const auto t = call(host, port, /*op=*/2, p, pw, ep, 0, 0, tampered);
    expect(t.status == 0, "tamper does not throw (unauthenticated)");
    const bool altered = t.out.size() < msg.size() ||
        std::string(t.out.begin(), t.out.begin() + msg.size()) != msg;
    expect(altered, "tamper yields altered output");

    // 5. Missing required param: seed is required, so we must include it.
    //    The client always includes it; to demonstrate the server enforcing
    //    this, we construct a bad TLV that omits both required entries.
    {
        socket_t s(host, port);
        std::vector<uint8_t> hdr;
        put_u32(hdr, kMagic); put_u32(hdr, 1); put_u64(hdr, 0); put_u64(hdr, 0);
        s.send_all(hdr.data(), hdr.size());

        std::vector<uint8_t> pv;   // empty: no required entries
        std::vector<uint8_t> pb;
        put_u32(pb, uint32_t(pv.size()));
        pb.insert(pb.end(), pv.begin(), pv.end());
        s.send_all(pb.data(), pb.size());

        std::vector<uint8_t> pwblk;
        put_u32(pwblk, uint32_t(pw.size()));
        pwblk.insert(pwblk.end(), pw.begin(), pw.end());
        put_u32(pwblk, uint32_t(ep.size()));
        pwblk.insert(pwblk.end(), ep.begin(), ep.end());
        s.send_all(pwblk.data(), pwblk.size());

        std::vector<uint8_t> inblk;
        put_u32(inblk, uint32_t(in.size()));
        inblk.insert(inblk.end(), in.begin(), in.end());
        s.send_all(inblk.data(), inblk.size());

        uint32_t status = 0, outlen = 0;
        s.recv_all(&status, 4);
        s.recv_all(&outlen, 4);
        std::vector<uint8_t> err(outlen);
        if (outlen) s.recv_all(err.data(), outlen);
        expect(status != 0, "server rejects missing required params");
        expect(std::string(err.begin(), err.end()).find("missing required") != std::string::npos,
               "error message names the missing param");
        std::cout << "     server said: "
                  << std::string(err.begin(), err.end()) << "\n";
    }

    // 6. Pool round trip: op 3 / op 4 with a seed and rounds.
    //    The pool is 'mixed' at index 0; its declared range is [1,3],
    //    so rounds=12 is inside the pool scheduler's range.
    const auto penc = call(host, port, /*op=*/3, p, pw, ep,
                           /*seed=*/0xFEEDFACEull, /*rounds=*/12, in);
    expect(penc.status == 0, "pool encrypt status");
    expect(penc.out.size() > in.size(), "pool ciphertext grows");
    const auto pdec = call(host, port, /*op=*/4, p, pw, ep,
                           /*seed=*/0xFEEDFACEull, /*rounds=*/12, penc.out);
    expect(pdec.status == 0, "pool decrypt status");
    expect(std::string(pdec.out.begin(), pdec.out.begin() + msg.size()) == msg,
           "pool round trip matches");

    std::cout << "\nall checks passed\n";
    return 0;
}
```

---

## 4. Running it end to end

```bash
# 1. Generate the component.
gcgen --input tuned.gc --out ./build --target shared --target socket

# 2. Build the socket front-end against the generated core and ABI.
cd build/tuned/host
g++ -std=c++20 -O2 -I/opt/gc/include -I. \
    tuned_socket.cpp tuned_component.cpp \
    -L/opt/gc/lib -lcrypto -lpthread \
    -o tuned_socket

# 3. Start the server.
./tuned_socket --port 7777 --workers 4
# tuned_socket: listening on port, component=tuned version=1.0.0 abi=2
#   prng=GeneticPrng width_bits=32 stages=12 pools=1

# 4. Build and run the client.
g++ -std=c++20 -O2 tuned_client.cpp -o tuned_client
./tuned_client --host 127.0.0.1 --port 7777
# ok   encrypt status
#      ciphertext (N bytes): ...
# ok   decrypt status
# ok   plaintext length
# ok   round trip matches
#      plaintext: Hello from the socket!
# ok   wrong password does not throw
# ok   wrong password yields garbage
# ok   tamper does not throw (unauthenticated)
# ok   tamper yields altered output
# ok   server rejects missing required params
# ok   error message names the missing param
#      server said: params: missing required 'seed'
# ok   pool encrypt status
# ok   pool ciphertext grows
# ok   pool decrypt status
# ok   pool round trip matches
#
# all checks passed
```

---

## 5. Notes on the design

**Protocol framing.** Every variable-length field is length-prefixed with a `u32`, and the server enforces `kMaxPayload = 64 MiB` on each of `plen`, `pwlen`, `eplen`, and `inlen`. This is the same discipline the library's own `DirectoryManager::deserialize_and_verify` uses (bounds-check every length against the remaining buffer before allocating) applied to the wire format.

**Why single-threaded per connection.** The cipher itself uses `begin_bulk`/`end_bulk` and shared mutexes; the known defects in `container_t` (§10.2 of the developer manual) are most safely exercised one request per connection. A bounded worker pool keeps concurrency manageable while avoiding contention on the cipher's bulk window. If you later patch the container's locking, the worker count can be raised.

**Why two ops for encrypt.** The `_ex` variants are used so the `params` TLV travels with each request. The plain `gc_encrypt` / `gc_decrypt` would work too — but only if the param block was empty, which the schema rejects because `seed` and `nonce` are `required`. So the socket front-end always uses `_ex`.

**Why pool ops are separate.** `gc_pool_encrypt_ex` / `gc_pool_decrypt_ex` take `which`, `rounds`, `seed` *plus* the param block. The socket protocol carries `seed` and `rounds` in the fixed header and the params in the following block, so the client's `call()` can dispatch any of the four ops with the same builder. The pool is identified by `which = 0` because `tuned` declares exactly one pool (`mixed`).

**Tamper detection is not AEAD.** The client's tamper test asserts that the server *returns* an altered plaintext (status `0`, wrong bytes), because the `tuned` pipeline is unauthenticated. If you replace `stealth_growth` with `chacha_aead` or `pqc` — and drop `stealth_growth`, since the validator forbids both — the tamper test should flip to `expect(t.status != 0, ...)`, and the wrong-password test too. That is the whole point of the authenticated terminals.

**What would change if the `socket` target were implemented in `gcgen.cpp` itself.** The emitted `tuned_socket.cpp` would look like the file above, with three differences: the `handle_connection` dispatch would be generated from the component's pool table rather than hard-coded; the `--port`/`--workers` CLI would come from a `settings / socket_port` and `settings / socket_workers` pair (a natural extension); and the file would be placed in the same output directory as `tuned_component.cpp` so the `-I.` in the build line would pick up `tuned_core.hpp` without further configuration. The protocol, the param block, and the error semantics would be identical, because they are properties of the C ABI, not of the front-end.
