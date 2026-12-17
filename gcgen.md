# gcgen User Manual

A complete reference for building cryptographic components from plain-text pipeline descriptions, verified against `gcgen.cpp`, `gcgen_templates.hpp`, and the current `genetic_cipher.hpp` / `genetic_prng.hpp` / `genetic_seed.hpp` headers. This edition preserves all material from the previous manual — including every worked example, the operation catalogue, and the design rationale — and corrects or extends it where the current source differs.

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
15. [C ABI reference (v2)](#15-c-abi-reference-v2)
16. [Validation rules](#16-validation-rules)
17. [PRNG selection](#17-prng-selection)
18. [Keying, framing, and the wide-seed path](#18-keying-framing-and-the-wide-seed-path)
19. [Library sealing and the loader](#19-library-sealing-and-the-loader)
20. [Generated artifacts and build driver](#20-generated-artifacts-and-build-driver)
21. [Complete worked examples](#21-complete-worked-examples)
22. [Troubleshooting](#22-troubleshooting)
23. [Changes from the previous manual](#23-changes-from-the-previous-manual)

---

## 1. Introduction

`gcgen` is a compiler that turns a plain-text pipeline description into a compiled cryptographic component. You write a `.gc` file naming operations in order; gcgen emits C++ against `genetic_cipher.hpp`, invokes your compiler, and produces:

- a shared library (`.so` / `.dll` / `.dylib`) with a stable C ABI (v2),
- optionally, a **sealed** library (`.so.gcs`) plus a loader that unseals it in memory,
- a loader header with pinned hashes and in-memory loading,
- Python `ctypes` bindings that mirror the C ABI and the seal format,
- a throughput/negative-test harness,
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

Then use `is_pqc_terminal<Operations>::value` and `is_chacha_terminal<Operations>::value` in all four computations. Traits rather than `TransformPQC<>` are used so a custom grain policy is still detected — matching what `GC_IS_OPERATION` already does in the dispatcher.

gcgen enforces this: it scans the include path for `is_pqc_terminal` and `seed_wide` and exits with code `3` if either is absent, before any C++ is emitted. It also checks that `genetic_prng.hpp`, `genetic_cipher_prng_adapter.hpp`, `genetic_cipher_prng_interface.hpp`, and `genetic_seed.hpp` are present, and that `genetic_cipher_prng_interface.hpp` contains `seed_wide`.

---

## 3. Installation and invocation

### Build gcgen

```
g++ -std=c++20 -O2 -I<dir with genetic_seed.hpp, gc_libseal.hpp> gcgen.cpp -o gcgen
```

### Command line

```
gcgen --input FILE | --pipeline TEXT
      [--out DIR] [--include DIR]... [--log FILE] [--verbose]
      [--platform NAME] [--target NAME]...
      [--prng NAME]
      [--encrypt-library] [--lib-key-env VAR] [--keep-plain]
      [--emit-only] [--run-tests]
```

| Option | Meaning |
|---|---|
| `--input FILE` | `.gc` definition file |
| `--pipeline TEXT` | Inline definition instead of a file |
| `--out DIR` | Output root, default `./build` |
| `--include DIR` | Add an include path (headers + `gc_libseal.hpp`); repeatable |
| `--log FILE` | Append log; compiler output lands here |
| `--verbose` | Echo compiler output (and tool messages) to console |
| `--platform NAME` | Output subdirectory label; defaults to `linux` or `macos` |
| `--target NAME` | Override the `.gc` `targets` section; repeatable |
| `--prng NAME` | Override the `.gc` `prng` setting; see §17 |
| `--encrypt-library` | Seal the built library; key from `$GC_LIBRARY_KEY` |
| `--lib-key-env VAR` | Environment variable holding the library key (default `GC_LIBRARY_KEY`) |
| `--keep-plain` | Keep the unsealed library next to the sealed one |
| `--emit-only` | Write sources, stop before compiling |
| `--run-tests` | Build and run the harness |

A `build / encrypt-library yes` line in the `.gc` file is equivalent to `--encrypt-library`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Parse or validation error |
| `2` | Bad command-line argument |
| `3` | Header/seal check failed (missing `is_pqc_terminal`, `seed_wide`, `gc_libseal.hpp`, or seal key) |
| `4` | Component build failed |
| `5` | Auxiliary target build failed |
| `6` | Harness reported failures |

### Output layout

```
build/<component>/<platform>/
    <c>_core.hpp          aliases, settings, params, pool, stage runners, framing, transform()
    <c>_component.cpp     C ABI v2
    <c>_loader.hpp        in-memory load + pinned hash check + seal open
    <c>.py                ctypes bindings (mirrors the C ABI and the seal format)
    <c>_tests.cpp         throughput + negative harness
    <c>_console.cpp       console interface
    <c>_files.cpp         file/directory processor
    <c>_socket.hpp        socket library header
    <c>_socket_demo.cpp   socket demo
    lib<c>.so | <c>.dll | lib<c>.dylib    (or .so.gcs when sealed)
    <c>_stats.jsonl       harness stats
```

### Generated core structure

The emitted `<c>_core.hpp` follows this shape (names from `gcgen.cpp` and `gcgen_templates.hpp`):

- `namespace gc = genetic_cipher;` and `using selected_prng_t = <type>;`
- the verbatim `declares / cpp` block
- `namespace <component>_core {`
  - `base_settings()` and one `<member>_settings()` per cipher
  - one `using <member>_t = gc::GeneticCipherT<...>;` per cipher
  - `using pipeline_t = gc::GeneticCipherT<...>;` for the top-level pipeline
  - `member<I>` template specializations (type, mode, settings)
  - `kWidthBits`, `kUnitBytes`, `kContainerChunk`, `kHandshakeRounds`, `kHasAead`, `kAadIndex`, `kParamCount`
  - `kParamName[]`, `kParamKind[]`, `kParamRequired[]`
  - `params_schema()` (JSON), `default_param(i)`
  - the core helpers from `kTplCoreHelpers`: `creds`, `set_param`, `canonical_params`, `api_seed`, `apply_keys`, `frame`/`unframe`, `transform`, `gc_pool_t`, `pool_run`
  - if pools exist: `using pool_<name>_t = gc_pool_t<...>;`

The emitted `<c>_component.cpp` is the C ABI in `namespace core = <component>_core;`, exporting the symbols in §15.

---

## 4. File format reference

### Lexical rules

- A required `/* … */` header comment must come first (line 1). It is copied verbatim into every generated file.
- Sections are indented with **spaces only**. A tab anywhere is rejected with a line number.
- `#` starts a line comment.
- `component` rejects `width` and `modes` with a relocation message — they belong in the pipeline.
- `abi` under `component` is warned and ignored (the ABI is fixed at 2 by the generator).

### Skeleton

```
/* required header comment */

component <name>
    version  <semver>
    prng     <CryptographicPRNG | GeneticPrng | LegacyGeneticPrng |
              EnhancedPrng | ChaChaPrng | UltimatePrng>
    seed_bytes        <integer>    # optional, power of two or 0
    kdf_rounds        <integer>    # optional, >= 1
    # or: key_derivation_rounds <integer>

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
    link     <lib>          # repeatable (crypto auto-added)
    define   <MACRO>        # repeatable
    static-runtime <yes|no>
    encrypt-library <yes|no>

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
    selection <random|round_robin|shuffle_cycle|weighted_random|sequence>
    rotation <forward|reverse|ping_pong|random_permutation>
    traversal <select_one_leaf|all_leaves|depth_first|breadth_first>
    phase <at_leaf>
    scope <per_message|per_round>
    run    <min> <max>
    sequence <zero-based-index> ...
    weights <positive-weight> ...
    member <cipher-name> [weight <positive-integer>]  # repeatable

pipeline
    width <width>
    modes <width> ...
    <op>
        grain  <style> ...
        mixers <mixer> ...
        <param> <value>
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

You may also write any integer `1`–`64` or `128` directly (e.g. `width 13`). Widths `65`–`127` are rejected. The emitter renders named widths as `gc::BitMode::NAME` and everything else as `gc::make_bit_mode(N)`.

### Newer syntax accepted by the current parser

- **`component` accepts `prng <name>`** — selects the keystream engine (see §17).
- **`component` accepts `seed_bytes` and `kdf_rounds`** (or `key_derivation_rounds`) — see §18.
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
- **`stealth_growth` accepts `percent`** as a sibling line.
- **`pool` accepts execution-policy directives** in addition to the legacy `run` and `member` lines. See §12.2 for the complete syntax, values, examples, and limitations. A `seed` line is warned and ignored — the seed is now a runtime argument of `gc_pool_encrypt` / `gc_pool_decrypt`.
- **`params` accepts `u64`, `u32`, `bool`, `text`, `bytes`** with `required` or `default <value>`.

### Reserved words

`width` and `modes` are reserved at the pipeline's direct-child level. `component` rejects them with a relocation message.

### Declares block

The `declares / cpp` block holds verbatim C++ that is injected **before** `namespace <component>_core {`. Use it for custom mixers, helper functions, or any type the pipeline references by name. Custom mixers are referenced by their bare name (no `gc::` prefix) in `mixers` lists.

---

## 5. Complete operation catalogue

Operations are grouped by family, with the declaration form, width constraints, mechanism, and inverse behaviour. The table reflects the **registry in `gcgen.cpp`** exactly; anything not listed is rejected at parse time. Registry floors (`min_bits`, `even_bits`, `grain`, `mixers`) are enforced by the validator.

### 5.1 Core positional and mixing operations

| gcgen name | C++ tag | Form | Width | Mechanism | Inverse |
|---|---|---|---|---|---|
| `scatter` | `Scatter<G>` | template | 1–64 | `scatter_passes` full permutations via `generate_permutation` | Inverse permutation, reverse pass order |
| `shuffle` | `Shuffle<G>` | template | 1–64 | `shuffle_passes` full permutations via internal Fisher-Yates | Inverse Fisher-Yates |
| `diffuse` | `Diffuse<G>` | template | 1–64 | `diffusion_rounds` forward/backward neighbour feedback with modular add and 1-bit rotate; grain embedded per element | Backward then forward neighbour feedback |
| `mix` | `Mix<G>` | template | 1–64 | XOR with `generate_u64()` per element; grain embedded | XOR with the same keystream |
| `mix_rotate_xor` | `MixRotateXor<G>` | template | **2–64** (`min_bits = 2`) | Per element: draw rotation, draw width-limited XOR mask; rotate then XOR | Inverse rotate then XOR |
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
| `buffer_bitwise128` | `BufferBitwiseTransform128<G>` | template | **128** (`min_bits = 128`) | Treats adjacent limbs as one 128-bit value; operations 1–10 use `modular128_t`. Requires WORD64 with even element count inside `run_on_limbs` | Inverse per operation |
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
| `byte_swap` | `ByteSwap<G>` | **`min_bits = 16`** | Swap byte order within each element | Itself |
| `byte_reverse` | `ByteReverse<G>` | **`min_bits = 8`** | Reverse byte order | Itself |
| `byte_rotate` | `ByteRotate<G>` | **`min_bits = 16`** | Drawn byte rotation | Inverse rotation, same draw |
| `word_swap` | `WordSwap<G>` | **`min_bits = 32`, `even_bits = true`** | Swap word halves | Itself |
| `word_mix` | `WordMix<G>` | **`min_bits = 32`, `even_bits = true`** | Feistel-style half mixing | Inverse Feistel |

### 5.5 Transform family

| gcgen name | C++ tag | Width | Mechanism | Inverse |
|---|---|---|---|---|
| `xorshift` | `TransformXorShift<G>` | 1–64 | Masked 13/7/17 xorshift triple | Width-bounded reconstructions |
| `chacha_legacy` | `TransformChaCha<G>` | 1–64 | Legacy reversible quarter-round mixer; **not RFC 8439 AEAD**. Processes groups of four elements | Inverse quarter-rounds |
| `sbox` | `TransformSbox<G>` | 1–64 | AES S-box substitution on whole bytes. `TransformAES` is a source-compatibility alias; this is not AES | Inverse S-box |
| `pqc` | `TransformPQC<G>` | ≤ 64 | ML-KEM-1024 envelope. **Terminal — rejected in components** | Envelope open |
| `chacha_aead` | `TransformChaCha20Poly1305<G>` | ≤ 64, byte-multiple | Authenticated envelope. **Terminal** | Envelope open |

### 5.6 Parallel family

Plain structs. Despite the name they run **sequentially** — partitioning makes them parallelisable and guarantees the inverse reproduces the same block layout.

| gcgen name | C++ tag | Block size | Mechanism | Inverse |
|---|---|---|---|---|
| `parallel_scatter` | `ParallelScatter` | 512 elements | Permute within each block | Inverse permutation per block |
| `parallel_shuffle` | `ParallelShuffle` | 512 elements | Fisher-Yates within each block | Inverse shuffle per block |
| `parallel_diffuse` | `ParallelDiffuse` | `ceil(n / parallel_threads)` | Neighbour feedback with rotation `(i % 17) + 1` | Inverse feedback |

> **`parallel_threads` is ciphertext-affecting in the header.** It sets the block size in `apply_parallel_diffuse`, not a thread count. However, in the current `gcgen.cpp` settings table `parallel_threads` is classified `ignored` on the component path and is warned and commented — see §13.3.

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
| `modexp` | `ModExpTransform` | **`min_bits = 4`** | Exponentiation in the subgroup `{z ≡ 1 mod 4}`, low two bits preserved |
| `discretelog` | `DiscreteLogTransform` | **`min_bits = 4`** | The inverse mapping of the above |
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

The emitter renders this as `gc::StealthGrowth<35>` in a `BYTE`-mode stage. `stealth_growth` is rejected in pool member ciphers, requires a byte-multiple width, and must be last.

### 11.2 Terminal authenticated stages

`pqc` (`TransformPQC<>`) and `chacha_aead` (`TransformChaCha20Poly1305<>`) are:

- mutually exclusive,
- may appear only once,
- must be the final operation,
- scalar-only (≤ 64 bits),
- byte-multiple width,
- **not allowed in pool member ciphers**.

`pqc` is rejected outright in components: it needs ML-KEM key objects that a component cannot carry. Use `chacha_aead`.

```cpp
gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>> c;
std::array<uint8_t,32> key{};
c.set_chacha20_poly1305_key(key);
c.set_chacha20_poly1305_aad(aad_bytes);   // must match on decrypt
```

ChaCha padding happens **before** the operations run; the original count is recorded in the frame; trimming is delayed until every inverse has completed. `decrypt_container` opens the envelope **before** running the inverse pipeline.

PQC requires an ML-KEM-1024 keypair via `set_pqc_keypair` / `set_pqc_public_key` / `set_pqc_private_key`.

> **Neither terminal stage can coexist with `stealth_growth`.** The validator rejects that combination.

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

### 12.2 Declaring a pool and choosing its execution policy

A pool is a list of named cipher leaves. The original form remains supported and retains its legacy behavior:

```gc
pool dusk
    run 2 6
    member drift
    member weave
```

The caller supplies `rounds` and `seed` to `gc_pool_encrypt` / `gc_pool_decrypt`. The generated scheduler derives a deterministic schedule from the pool seed, round count, run bounds, policy values, sequence, and weights. The schedule does not depend on plaintext or ciphertext. Encryption executes the schedule forward; decryption regenerates the same schedule and executes its steps in reverse. Each scheduled application receives a distinct round/member key context.

#### Pool directives

| Directive | Accepted values / form | Behavior |
|---|---|---|
| `selection` | `random`, `round_robin`, `shuffle_cycle`, `weighted_random`, `sequence` | Selects a member for each scheduled run. Default: `random`. |
| `rotation` | `forward`, `reverse`, `ping_pong`, `random_permutation` | Controls the member order used by round-robin, cycle, and all-leaf scheduling. Default: `forward`. |
| `traversal` | `select_one_leaf`, `all_leaves`, `depth_first`, `breadth_first` | `select_one_leaf` uses the selection policy. The other values visit the flat member list in its scheduled order. Default: `select_one_leaf`. |
| `phase` | `at_leaf` | The only phase supported by the current flat pool generator. Default: `at_leaf`. |
| `scope` | `per_message`, `per_round` | `per_message` uses the configured run range; `per_round` schedules one member application per round. Default: `per_message`. |
| `run` | `run <min> <max>` | Inclusive range for consecutive applications of the selected member. Both values must be positive and `max >= min`. |
| `sequence` | `sequence <index> [index ...]` | Explicit zero-based member indexes; required with `selection sequence`. |
| `weights` | `weights <positive-int> [positive-int ...]` | One positive weight per member; required with `selection weighted_random`. |
| `member` | `member <cipher> [weight <positive-int>]` | Adds a cipher leaf. Optional inline weights must be supplied consistently for every member if using this form. |

Member indexes are zero-based and follow declaration order. The number of weights must equal the number of members. Sequence indexes must be within the member list. The compiler validates these conditions before code generation.

#### Selection examples

Random selection is the default. A round-robin pool visits each member in order, wrapping when it reaches the end:

```gc
pool rotating
    selection round_robin
    rotation forward
    traversal select_one_leaf
    scope per_message
    run 1 2
    member drift
    member weave
    member fold
```

A weighted pool chooses members proportionally to their positive integer weights:

```gc
pool weighted
    selection weighted_random
    traversal select_one_leaf
    scope per_message
    run 1 3
    member cipher_a weight 1
    member cipher_b weight 5
    member cipher_c weight 10
```

The equivalent separate weight-list form is:

```gc
pool weighted
    selection weighted_random
    weights 1 5 10
    member cipher_a
    member cipher_b
    member cipher_c
```

An explicit sequence repeatedly follows the listed member indexes:

```gc
pool ordered
    selection sequence
    sequence 2 0 1 1
    run 1 1
    member cipher_a
    member cipher_b
    member cipher_c
```

To visit all configured members rather than select one, use an all-leaf traversal. `rotation` determines the visit order:

```gc
pool reverse_all
    traversal all_leaves
    rotation reverse
    run 1 1
    member cipher_a
    member cipher_b
    member cipher_c
```

`ping_pong` builds a forward-then-reverse order (without repeating the endpoints); `random_permutation` shuffles the member order deterministically from the supplied seed. `shuffle_cycle` selects from a shuffled cycle. The generated schedule is reproducible when the same pool, seed, rounds, and configuration are used.

#### Compatibility and current limitations

- Existing pool blocks containing only `run` and `member` remain valid. The defaults are `selection random`, `rotation forward`, `traversal select_one_leaf`, `phase at_leaf`, and `scope per_message`.
- The `.gc` pool representation currently accepts **cipher leaves only**. `member <pool-name>` is not supported; nested pool graphs are not generated.
- `depth_first` and `breadth_first` are accepted traversal names, but with a flat list of cipher leaves they currently behave as ordered all-leaf traversal. They do not imply recursive tree traversal.
- `phase on_descent`, `on_return`, and `descent_and_return` are recognized as names but rejected during validation because the generated `.gc` pool has no nested pool nodes. Use `phase at_leaf`.
- `scope per_chunk` and `continuous` are recognized as names but rejected during validation because the generated C ABI does not persist schedule state across calls. Use `per_message` or `per_round`.
- All-leaf traversal uses `rotation` to order members. The compiler rejects combining an all-leaf traversal with a non-default `selection` policy.
- `selection sequence` requires a `sequence` directive. `weights` are valid only with `selection weighted_random`; the weight count must match the member count and every weight must be positive.

These checks are deliberate: unsupported nested traversal and persistent scheduling are rejected rather than silently approximated.

A `seed` line inside a pool block is warned and ignored. The seed is a runtime argument to `gc_pool_encrypt` / `gc_pool_decrypt`, not a compile-time pool property.

### 12.3 Referencing a pool or cipher

Inside `pipeline`, a `pool <name>` or `cipher <name>` line would split the pipeline into stages. **However, the current `gcgen.cpp` does not implement stage splitting**: the parser accepts the line as an operation node, but `pool` and `cipher` are not in the registry, so validation rejects them. Until stage splitting lands, compose via pools and the `gc_pool_*` ABI (§15), not via in-pipeline references.

> **Practical rule.** Declare `cipher` and `pool` blocks, and drive pools through `gc_pool_encrypt` / `gc_pool_decrypt`. Do not put `pool <name>` or `cipher <name>` lines inside a `pipeline` block with the current generator.

### 12.4 Width compatibility

Pool member widths must divide the pool container width. `drift` declares `nibble` inside a `byte` container: `8 % 4 == 0`, so `reinterpret_width` re-views it legally and an RAII guard restores byte width afterwards.

The validator rejects non-divisible pairs:

```
pool 'dusk' member 'drift': width 3 cannot re-view 8
    (reinterpret_width requires divisibility)
```

### 12.5 Nested ciphers do not work as template operations

In the shipped header a `GeneticCipher<...>` in the operation pack matches nothing in `apply_operation_impl` and falls through silently. **Composition lives in the emitted core** — that is what `gc_pool_t` is for. The pool machinery (`gc_pool_t`) is emitted by gcgen as a self-contained template, not by the header.

---

## 13. Settings reference

Most `EncryptionSettings` fields are declared and never read. gcgen **warns and emits them as comments** rather than pretending they work. The settings table in `gcgen.cpp` classifies each key as `live`, `container`, or `ignored`.

### 13.1 Live — read by the header on the component path

| Setting | Consumed by | Effect |
|---|---|---|
| `scatter_passes` | `Scatter<G>` | Number of full permutations |
| `shuffle_passes` | `Shuffle<G>` | Number of Fisher-Yates passes |
| `diffusion_rounds` | `Diffuse<G>` | Number of neighbour-feedback rounds |
| `noise_level` | `Noise*` tags | Base flip probability |
| `enable_rotation` | `Rotate<G>` | Whether rotation runs |
| `enable_flip` | `Flip<G>` | Whether reversal runs |
| `minimum_encrypted_size` | Terminal AEAD | Padding target |
| `shape_coverage` | `ShapeTransform` subclasses | Grid coverage fraction (`shape_distribution.coverage_percentage`) |
| `shape_subdivision` | `ShapeTransform` subclasses | Subdivision fraction (`shape_distribution.subdivision_percentage`) |
| `shape_min_size` | `ShapeTransform` subclasses | Minimum block size (`shape_distribution.min_subdivision_size`) |
| `shape_max_size` | `ShapeTransform` subclasses | Maximum block size (`shape_distribution.max_subdivision_size`) |
| `shape_recursive` | `ShapeTransform` subclasses | Recursion toggle (`shape_distribution.recursive_subdivisions`) |
| `shape_depth` | `ShapeTransform` subclasses | Recursion depth (`shape_distribution.recursion_depth`) |
| `key_derivation_rounds` | wide-seed keying | KDF iterations (≥ 1) |
| `seed_bytes` | wide-seed keying | Seed width; 0 = auto, else power of two 16–1048576 |

### 13.2 Container — used by the generated code to build the container

| Setting | Effect |
|---|---|
| `container_chunk_size` | Container chunk size; becomes `kContainerChunk`; defaults to 4096 |

### 13.3 Ignored — accepted but not read; warned and commented

| Setting | Why inert |
|---|---|
| `chunk_size` | Archive/file-path only |
| `file_access_mode` | Archive/file-path only |
| `parallel_threads` | Not read by the header on the component path |
| `window_size` | Never read |
| `stream_buffer_size` | Never read |
| `read_buffer_size` | Never read |
| `preserve_timestamps` | Never read |
| `enable_avalanche_boost` | Never read |
| `delete_input_after_encryption` | Never read |
| `enable_3d_shapes` | Never read |
| `enable_adaptive_shapes` | Never read |
| `enable_adaptive_noise` | Never read |
| `enable_white_noise` … `enable_quantum_noise` | The noise **tags** select behaviour, not these flags |

> **Two traps.** `parallel_threads` looks like a performance knob but sets the block size in `apply_parallel_diffuse` in the header — yet the current `gcgen.cpp` table classifies it `ignored` on the component path. Either way, do not rely on it. `container_chunk_size` is `container`, not inert: it becomes `kContainerChunk`.

> **There is no separate "diffuse modifier"** beyond `rounds` and the grain list — the header exposes nothing else for that operation.

### 13.4 Per-op parameters consumed by the emitter

| Op | Parameter | Maps to |
|---|---|---|
| `diffuse` | `rounds` | `settings().diffusion_rounds` |
| `scatter` | `passes` | `settings().scatter_passes` |
| `shuffle` | `passes` | `settings().shuffle_passes` |
| `noise_*` | `level` | `settings().noise_level` |
| `stealth_growth` | `percent` | `StealthGrowth<percent>` |

If two stages set the same global setting to different values, gcgen warns and the last wins. Any other `key value` pair under an op is accepted by the parser but ignored by the emitter.

---

## 14. Runtime parameters

The header has no nonce input. A runtime value enters by being folded into the API seed via `api_seed()` — see §18. This is key diversification, not an AEAD nonce — it changes the whole keystream. The decryptor must supply the identical parameter block.

### 14.1 Declaration

```
params
    seed   u64 required
    rounds u64 default 12
    label  text default ""
    nonce  u64 default 0
    aad    bytes default ""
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

### 14.4 AAD parameter

If the pipeline contains `chacha_aead`, a parameter named `aad` of kind `bytes` or `text` is special: its value is passed to `set_chacha20_poly1305_aad` inside `apply_keys`. The emitter records `kAadIndex` for this. Declare it at any index; the generator finds it by name.

### 14.5 Socket target note

The `socket` target is emitted as a library header plus a demo executable. Credentials and parameters are supplied through the generated socket API; see §20.3.

---

## 15. C ABI reference (v2)

All symbols are `extern "C"`. Windows uses `__declspec(dllexport)`; elsewhere `visibility("default")`.

### 15.1 Object model

Unlike the previous manual's flat `gc_encrypt(pw, ep, in, …)` signatures, the current ABI is **object-based**:

| Symbol | Signature | Notes |
|---|---|---|
| `gc_abi_version` | `uint32_t(void)` | Always 2 |
| `gc_component_name` | `const char*(void)` | |
| `gc_component_version` | `const char*(void)` | |
| `gc_prng_name` | `const char*(void)` | Reports the selected PRNG |
| `gc_width_bits` | `uint64_t(void)` | Element width |
| `gc_stage_count` | `uint64_t(void)` | `pipeline_t::operation_count` |
| `gc_params_schema` | `const char*(void)` | JSON schema |
| `gc_last_error` | `const char*(void)` | Thread-local |
| `gc_cipher_create` | `void*(void)` | Allocate a cipher object |
| `gc_cipher_destroy` | `void(void*)` | Zero credentials, free |
| `gc_set_password` | `int(void*, const uint8_t*, size_t)` | |
| `gc_set_electronic_password` | `int(void*, const uint8_t*, size_t)` | |
| `gc_set_seed` | `int(void*, const uint8_t*, size_t)` | |
| `gc_set_param` | `int(void*, const char*, const uint8_t*, size_t)` | By name |
| `gc_encrypt` | `int(void*, in, inlen, out, cap, *outlen)` | |
| `gc_decrypt` | `int(void*, in, inlen, out, cap, *outlen)` | |
| `gc_pool_count` | `uint64_t(void)` | |
| `gc_pool_name` | `const char*(uint64_t)` | |
| `gc_pool_members` | `uint64_t(uint64_t)` | |
| `gc_pool_encrypt` | `int(void*, pool, rounds, seed, in, inlen, out, cap, *outlen)` | |
| `gc_pool_decrypt` | same | |

> **Correction to the previous manual.** The flat `gc_encrypt(pw, pwlen, ep, eplen, in, …)` form and the `_ex` variants (`gc_encrypt_ex`, `gc_decrypt_ex`, `gc_pool_encrypt_ex`, `gc_pool_decrypt_ex`) do **not** exist in the current `gcgen.cpp`. Parameters are set through `gc_set_param`, and credentials through the three setters.

### 15.2 Two-call protocol

Pass `out = NULL` to learn the size; `*outlen` always receives the exact count. `gc_encrypt`/`gc_decrypt` return `GC_TOO_SMALL` (1) on the sizing call.

### 15.3 Return codes

| Code | Meaning |
|---|---|
| `0` (`GC_OK`) | OK |
| `1` (`GC_TOO_SMALL`) | Buffer too small |
| `-1` (`GC_EMPTY`) | Empty input |
| `-2` (`GC_FAIL`) | Transform threw |
| `-3` (`GC_ARG`) | Bad argument |

### 15.4 Pool exposure

Pools are exposed through `gc_pool_encrypt` / `gc_pool_decrypt`. The caller supplies `rounds` and `seed`; both must match between encrypt and decrypt. `gc_pool_members(i)` reports how many member ciphers the pool has.

---

## 16. Validation rules

Every rule maps to a real header constraint. gcgen enforces these at parse time and exits with code `1` on violation.

| Rule | Rationale |
|---|---|
| Unknown operation names rejected | Silent no-op hazard |
| Width must be 1–64 or 128; 65–127 rejected | Library rejects 65–127 |
| `pqc` rejected in components | Needs ML-KEM key objects |
| `chacha_aead`: last, at most one, width ≤ 64, byte-multiple, not in pool members | Terminal stage contract |
| `stealth_growth`: last, byte-multiple, not in pool members, not with a terminal stage | Its inverse requires BYTE mode on entry |
| `word_swap` / `word_mix`: width ≥ 32 and even | Registry `min_bits = 32`, `even_bits = true` |
| `byte_swap` / `byte_rotate`: width ≥ 16 | Registry `min_bits = 16` |
| `byte_reverse`: width ≥ 8 | Registry `min_bits = 8` |
| `mix_rotate_xor`: width ≥ 2 | Registry `min_bits = 2` |
| `buffer_bitwise128`: width 128 | Registry `min_bits = 128` |
| `modexp` / `discretelog`: width ≥ 4 | Registry `min_bits = 4` |
| `grain` only on grain-accepting ops; `mixers` only on packs | Dispatch contract |
| Pool member widths must divide the pool container width | `reinterpret_width` requires divisibility |
| Pool `run` range: `1 ≤ lo ≤ hi` | Deterministic schedule |
| `shape_min_size ≥ 2`; `shape_max_size ≥ shape_min_size` | Shape distribution validation |
| `key_derivation_rounds ≥ 1`; `container_chunk_size ≥ 1` | Settings validation |
| `seed_bytes` is 0 or a power of two in 16–1048576 | Wide-seed path |
| Duplicate param names rejected | Wire-format uniqueness |
| `component` rejects `width` / `modes` | Relocation message |

Unknown `targets` entries produce a **warning**, not an error — they are skipped. Unknown `abi` under `component` is warned and ignored.

---

## 17. PRNG selection

The current `gcgen.cpp` supports selecting the keystream engine via `component <name> / prng <type>` or `--prng`. The emitter maps:

| `prng` value | Emitted type |
|---|---|
| `CryptographicPRNG` (default) | `genetic_cipher::CryptographicPRNG` |
| `GeneticPrng` | `genetic_cipher::SelectablePrng<genetic_prng::GeneticPrng>` |
| `LegacyGeneticPrng` | `genetic_cipher::SelectablePrng<genetic_prng::LegacyGeneticPrng>` |
| `EnhancedPrng` | `genetic_cipher::SelectablePrng<genetic_prng::EnhancedPrng>` |
| `ChaChaPrng` | `genetic_cipher::SelectablePrng<genetic_prng::ChaChaPrng>` |
| `UltimatePrng` | `genetic_cipher::SelectablePrng<genetic_prng::UltimatePrng>` |

The selected type is baked into the generated header via `#define GENETIC_CIPHER_PRNG_TYPE <type>` before including `genetic_cipher.hpp`, and re-exported through `gc_prng_name()`. The component summary printed at build time marks non-default PRNGs as "experimental; not a CSPRNG".

> **Compatibility warning.** Changing `prng` changes the keystream and therefore every ciphertext. Components built with different `prng` values are not interoperable.

---

## 18. Keying, framing, and the wide-seed path

This section is **new** relative to the previous manual. It describes the v2 keying and framing that the current `gcgen_templates.hpp` emits.

### 18.1 Credentials

The generated core stores three byte strings:

```cpp
struct creds { bytes pw, ep, seed; std::map<std::string, bytes> params; };
```

They are set through the C ABI (`gc_set_password`, `gc_set_electronic_password`, `gc_set_seed`, `gc_set_param`).

### 18.2 API seed construction

`api_seed(k, extra)` builds the wide seed handed to `set_seed`:

```
"GCS2"                       (4-byte magic)
u32 len(canonical_params) || canonical_params
u32 len(k.seed)           || k.seed
u32 len(extra)            || extra
```

`canonical_params` is a TLV of all declared parameters in declaration order, with defaults filled in and required entries enforced. `extra` is a per-call context: for pool rounds it carries `("POOL", seed, round, member index)`.

Each field is length-prefixed, so field boundaries are unambiguous.

### 18.3 Applying keys

`apply_keys<Aead>(cipher, creds, extra)`:

1. `set_password(k.pw)`
2. `set_electronic_password(k.ep)`
3. `set_seed(api_seed(k, extra))`
4. If `Aead`: derive a 32-byte ChaCha20-Poly1305 key with SHAKE256 over a framed transcript of `("gcgen/aead-key/v1", pw, ep, seed)`, install it, and zero the temporary. If an `aad` parameter was declared, install its value as AAD.

### 18.4 Length framing

Every component call frames its input:

```
u64 LE length || payload || zero pad to kUnitBytes
```

`kUnitBytes` is the LCM (starting at 16) of `w / gcd(w, 8)` over every width in play (pipeline and pool members). This makes the bit count a whole number of elements for every width, so the byte form of the ciphertext round-trips exactly.

`unframe` rejects inputs shorter than 8 bytes, zero-length payloads, lengths that exceed the buffer, and buffers whose size is not `round_up(8 + len)`.

### 18.5 `transform()`

The generated `transform(creds, in, fwd, kdf_override)`:

1. Rejects empty input.
2. Creates a `container_t(kContainerChunk, <mode>)`.
3. On encrypt, frames the input; on decrypt, appends the raw input.
4. Instantiates `pipeline_t`, applies `pipeline_settings()`, optionally overrides `key_derivation_rounds`.
5. Calls `apply_keys<kHasAead>`.
6. Calls `encrypt_container` or `decrypt_container`.
7. Returns the container bytes (encrypt) or `unframe(container bytes)` (decrypt).

---

## 19. Library sealing and the loader

This section is **new** relative to the previous manual.

### 19.1 Sealing

`--encrypt-library` (or `build / encrypt-library yes`) seals the built library:

1. Build `lib<name>.so` as usual.
2. Read the plain bytes; compute `plain_hash = SHAKE256-256(plain)`.
3. `gc_libseal::seal(plain, key)` produces a `.gcs` blob; `file_hash = SHAKE256-256(blob)`.
4. Write `lib<name>.so.gcs`; remove the plain library unless `--keep-plain`.
5. Emit the loader and Python bindings with both pinned hashes.

The key comes from `$GC_LIBRARY_KEY` (or the variable named by `--lib-key-env`). If it is missing, gcgen exits with code `3`.

### 19.2 Loader pinning and in-memory load

The generated `<name>_loader.hpp` pins two hashes:

- `kPinnedFileHash` — the file on disk (sealed or plain),
- `kPinnedPlainHash` — the library after unsealing.

Both are checked **on the bytes that are then loaded from memory**, so there is no check-then-load race.

On Linux the loader uses `memfd_create` to load from an anonymous in-memory file; elsewhere it falls back to a private `0600` temp file that is removed as soon as it is mapped or on close.

The loader verifies `gc_abi_version() == 2` and resolves every symbol it needs, throwing `gc_loader: missing exports` if any is absent.

### 19.3 Python unseal mirror

`<name>.py` reimplements the seal format in pure Python with `hashlib.shake_256`: it derives the seal key with the same framing as `gc_libseal.hpp` (20000 derivation rounds), verifies the MAC, and XORs the ciphertext with the SHAKE256 keystream. It then pins both hashes and loads the image from `memfd_create` where available, else a temp file.

> **Security note.** Pinning is tamper **detection**, not a signature. An attacker who can rewrite the library can rewrite a hash stored beside it; the seal MAC authenticates against anyone without the library key.

---

## 20. Generated artifacts and build driver

### 20.1 Targets

`targets` selects which artifacts are emitted. `shared` is always built; the others are optional.

| Target | Artifact | Notes |
|---|---|---|
| `shared` | `lib<name>.so` (or `.dylib`/`.dll`) | Always built |
| `python` | `<name>.py` | ctypes bindings |
| `tests` | `<name>_tests.cpp` → `<name>_tests` | Throughput + negative harness; `--run-tests` runs it |
| `console` | `<name>_console.cpp` → `<name>_console` | Console interface; credentials from env |
| `fileproc` | `<name>_files.cpp` → `<name>_files` | File/directory processor; pipeline compiled in |
| `socket` | `<name>_socket.hpp`, `<name>_socket_demo.cpp` → `<name>_socket_demo` | Socket library + demo |

### 20.2 Build driver behaviour

- Reads `build / cxx`, `std`, `opt`, `include`, `libpath`, `link`, `define`, `static-runtime`, `encrypt-library` from the `.gc` file.
- Adds any `--include` directories to the include path.
- **Auto-links `-lcrypto`** if not already in `link` (required by `genetic_cipher.hpp`).
- Copies `genetic_seed.hpp` and `gc_libseal.hpp` from the include path into the output directory.
- Verifies the header set: `genetic_cipher.hpp` must contain `is_pqc_terminal` and `seed_wide`; `genetic_prng.hpp`, `genetic_cipher_prng_adapter.hpp`, `genetic_cipher_prng_interface.hpp`, and `genetic_seed.hpp` must exist; `genetic_cipher_prng_interface.hpp` must contain `seed_wide`. Exits `3` if not.
- Compiles the component, seals if requested, writes the final loader and Python bindings with real hashes, then builds each requested auxiliary target.
- Compiler output goes to the log (and to console with `--verbose`).

### 20.3 Console, file-processor, socket, and test conventions

- **Console:** credentials come from `GC_PASSWORD`, `GC_ELECTRONIC`, `GC_SEED` (and `GC_LIBRARY_KEY` for a sealed component), never argv. Commands: `info`, `encrypt <in> <out>`, `decrypt <in> <out>`, `pool list`, `pool encrypt|decrypt <name> <rounds> <seed> <in> <out>`. Options `--lib PATH` and `--param name=value` (repeatable). A value that is all digits is passed as a `u64`; anything else as text/bytes.
- **File processor:** commands `encrypt`, `decrypt`, `list`, `bundle`, `unbundle`; options `--out`, `--suffix`, `--recursive`, `--param name=value`. Globs support `*`, `?`, and `**`. Credentials from the same environment variables. `bundle` produces one encrypted archive; `unbundle` restores it.
- **Socket:** emits `<name>_socket.hpp` (the communications library in namespace `<name>_socket`) and `<name>_socket_demo.cpp` (a demo executable). The socket front-end is built with the same libs and `-pthread`.
- **Tests:** sizes 1, 15, 16, 17, 1000, 4096, 4097, 16384, 65536, 1048576; round-trips each; checks wrong password, wrong seed, empty input, unknown param; round-trips each pool with a fixed seed and checks that a different seed gives different ciphertext. Required params are filled by a generated `set_required` helper.

---

## 21. Complete worked examples

All examples from the previous manual are preserved below, with corrections applied where the current generator differs. Where an example used syntax the current parser rejects, the correction is called out and a working variant is given.

### 21.1 Minimal byte pipeline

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

### 21.2 Narrow lanes with grain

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

### 21.3 Custom mixer inside three packs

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

### 21.4 Custom lanes and full mode stack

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

### 21.5 Pools declared and driven through the pool ABI

The previous manual's 18.5 put `pool dusk` and `cipher weave` inside the `pipeline` block. The current parser treats those as operation nodes and the registry rejects them. The corrected form declares the ciphers and pool, uses a plain pipeline, and drives the pool through `gc_pool_encrypt` / `gc_pool_decrypt`.

```
/* 05 evening.gc — ciphers and a pool, driven through the pool ABI. */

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
    run  2 6
    member drift
    member weave

pipeline
    width byte
    push_mode
    scatter
    diffuse
    pop_mode
    cascade
```

Drive the pool at runtime:

```c
void* h = gc_cipher_create();
gc_set_password(h, pw, pwlen);
gc_set_electronic_password(h, ep, eplen);
/* gc_set_param(h, "seed", ...); gc_set_param(h, "rounds", ...); */
gc_pool_encrypt(h, 0 /* dusk */, 16 /* rounds */, 0xA5A5A5A5A5A5A5A5ULL,
                in, inlen, out, cap, &outlen);
```

> **Note.** With the current `gcgen.cpp`, `pool` and `cipher` are not valid operations in a `pipeline` block. Do not put `pool dusk` or `cipher weave` lines inside `pipeline`; validation will reject them.

### 21.6 Heavy nested, 128-bit, shapes, math, grain, mode stack

The previous manual's 18.6 used `review byte` and `pool limbs` inside the pipeline. `review` is not in the registry, and `pool`/`cipher` references are rejected. The corrected form keeps the ciphers and pool as declarations, drops `review` (use `stealth_growth` only on a byte-mode pipeline, or place it at the end of a byte-width pipeline), and keeps `parallel_threads` out of the live settings or accepts the warning.

```
/* 06 heavy.gc — 128-bit limbs, full mode stack, shape and math members,
 * grain throughout, and headerless growth.
 */

component heavy
    version 1.0.0

settings
    diffusion_rounds 24
    scatter_passes   4
    shuffle_passes   3
    noise_level      0.015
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
```

> **Corrections.** `review byte` is not an operation in the registry. `stealth_growth` requires a byte-mode stage; placing it after a `block` pipeline needs a mode change that the current generator does not provide as a `review` operation. Keep `stealth_growth` in a byte-width pipeline (see 21.7 for a byte-width example with growth). `parallel_threads` is `ignored` on the component path and will be warned; it is omitted here. `pool limbs` is a declaration only and is not referenced inside `pipeline`.

### 21.7 Newer-syntax sample: per-op params, custom PRNG, byte-width growth

```
/* 07 tuned.gc — op-level parameters, PRNG selection, byte-width growth. */

component tuned
    version 1.0.0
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
    run  1 3
    member shaped_member
    member word_member

pipeline
    width byte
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

gc::EncryptionSettings shaped_member_settings() { return base_settings(); }
gc::EncryptionSettings word_member_settings()   { return base_settings(); }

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
    gc::BitMode::BYTE,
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

using pool_mixed_t = gc_pool_t<0, 1>;   // indices into the cipher list

} // namespace tuned_core
```

> **Corrections.** `abi 2` is warned as fixed. `pool mixed` is declared but not referenced inside `pipeline`; drive it through `gc_pool_encrypt` / `gc_pool_decrypt`. `gc_pool_t` takes **indices** into the cipher list, not types.

### 21.8 Sealed library with wide seed and a pool

```
/* 08 sealed.gc — wide-seed keying, sealed library, one pool. */

component sealed
    version 1.0.0
    seed_bytes 1024
    kdf_rounds 20000

settings
    diffusion_rounds 16
    container_chunk_size 8192

params
    seed   u64  required
    nonce  u64  default 0
    label  text default "sealed"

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
        shuffle
        mix

cipher weave
    pipeline
        width byte
        permute
        cascade

pool dusk
    run  2 6
    member drift
    member weave

pipeline
    width byte
    scatter
        grain standard
    diffuse
        rounds 16
        grain split
    cascade
```

Build with:

```
GC_LIBRARY_KEY=... gcgen --input sealed.gc --encrypt-library --run-tests
```

### 21.9 AEAD with AAD parameter

```
/* 09 aead.gc — ChaCha20-Poly1305 terminal with a declared AAD. */

component aead
    version 1.0.0

params
    seed u64  required
    nonce u64 default 0
    aad  bytes default ""

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests

pipeline
    width byte
    scatter
    diffuse
    chacha_aead
```

`apply_keys` installs the `aad` parameter value as the AEAD AAD. The same `aad` must be supplied on decrypt.

---

## 22. Troubleshooting

### Compile fails with "template argument is not a type"

You have not applied the header fix from §2. gcgen exits with code `3` if `is_pqc_terminal` or `seed_wide` is absent.

### "no usable genetic_cipher header set on the include path"

The include directories lack `genetic_cipher.hpp` with `is_pqc_terminal` and `seed_wide`, or one of the companion headers is missing. Check the `include` lines in `build` and any `--include` arguments.

### "gc_libseal.hpp not found"

Put `gc_libseal.hpp` on an include path, beside `gcgen`, or in the working directory.

### "--encrypt-library needs the key in $GC_LIBRARY_KEY"

Set the environment variable, or pass `--lib-key-env VAR` naming a different variable.

### Round-trip passes but ciphertext is identical to plaintext

An operation is not being reached. The most common causes:

1. **Unregistered tag** — hand-written C++ only. gcgen's allow-list prevents this.
2. **Width below the operation's minimum** — e.g. `voronoi_transform` on fewer than 32 elements returns identity.
3. **`BLOCK` + `stealth_growth` without a mode change** — `stealth_growth` requires a byte-mode stage on entry. In the current generator there is no `review` operation; keep `stealth_growth` in a byte-width pipeline.
4. **Setting without its consumer** — `shape_coverage` with no shape plugin; `noise_level` with no `noise_*` tag.
5. **Ignored setting** — gcgen warned that the setting is not read on the component path. Check the build log.

### Decryption fails but encryption succeeds

- **Settings mismatch** — any live setting from §13.1 must match.
- **PRNG mismatch** — the `prng` line must be identical between encrypt and decrypt.
- **Pool schedule mismatch** — pool `rounds` and `seed` must match.
- **AEAD AAD mismatch** — the `aad` parameter must match.
- **Parameter mismatch** — any declared parameter that is folded into `api_seed` must match.
- **Seed mismatch** — `seed_bytes` / `kdf_rounds` are part of keying; changing them changes the keystream.

### "reinterpret_width" throws

The two widths must divide each other and every node must split into whole elements. Check:

- Pool member width divides the pool container width (e.g. `nibble` inside `byte` is fine; `bit3` inside `byte` is not).
- No `BLOCK` element has been left with a byte count that is not a multiple of 16.

### `stealth_growth` throws on a large container

The shipped `blend_into_container` (used by `StealthStorage`) resizes to exactly `stealth_size`, after which random chunk placement can fragment free space so the final chunk cannot be placed. `stealth_growth` itself does not use this path; the hazard applies to `StealthStorage::blend_into_container`.

### Ciphertext differs between two runs with the same plaintext

- **`nonce` param absent** — without params, identical credentials and plaintext produce identical ciphertext by design. Add a `nonce` param to diversify the keystream.
- **`enable_rotation` / `enable_flip` changed** — these are live.
- **Different `prng`** — different keystream.
- **Different `seed_bytes` / `kdf_rounds`** — different keying.

### The library hash check fails

The loader's pinned hash check detects tampering; it cannot prevent it. An attacker who can rewrite the library can rewrite the expected hash in the loader. This is a corruption detector, not a signature.

### `unframe` throws "invalid frame"

The input is too short, has a zero length, has a length exceeding the buffer, or its size is not `round_up(8 + len)`. This usually means wrong key, wrong parameters, or corrupted data.

### `gc_set_param` returns `-2` with "params: unknown parameter"

The name is not in the declared `params` list. Check `gc_params_schema()`.

### `gc_set_param` returns `-2` with "params: 'name' has the wrong size"

`u64` needs 8 bytes, `u32` 4, `bool` 1. `text` and `bytes` are variable.

### `gc_encrypt` returns `-2` with "params: missing required '…'"

A declared `required` param was not supplied.

### A `pool` or `cipher` line in `pipeline` is rejected

The current `gcgen.cpp` does not implement stage splitting. Declare pools and ciphers as separate blocks and drive pools through `gc_pool_encrypt` / `gc_pool_decrypt`.

---

## 23. Changes from the previous manual

All driven by the current `gcgen.cpp` and `gcgen_templates.hpp`:

| Area | Previous manual | Current source | Action in this manual |
|---|---|---|---|
| CLI `--include` | Not documented | Implemented | §3 |
| CLI `--encrypt-library`, `--lib-key-env`, `--keep-plain` | Not documented | Implemented | §3, §19 |
| Exit code 3 | "missing `is_pqc_terminal`" | Also missing `seed_wide`, companion headers, `gc_libseal.hpp`, or seal key | §3 |
| `component / abi` | Listed as a key | Warned and ignored (ABI fixed at 2) | §4 |
| `component / seed_bytes`, `kdf_rounds` | Not documented | Implemented | §4, §18 |
| `pool / seed` | Listed as a key | Warned and ignored (runtime argument) | §4, §12.2 |
| `pool` / `cipher` stage references in `pipeline` | Documented as stage splitting | **Not implemented**; rejected by validation | §12.3, §21.5, §21.6 |
| `review <width>` | Documented as an operation | **Not in the registry** | §21.6 |
| C ABI | Flat `gc_encrypt(pw, ep, …)` plus `_ex` variants | **Object-based**: `gc_cipher_create` + setters + `gc_encrypt`/`gc_decrypt`; no `_ex` | §15 |
| `gc_prng_name` | Listed | Implemented | §15 |
| `gc_pool_encrypt_ex` / `_decrypt_ex` | Listed | **Not present** | §15 |
| `gc_encrypt_ex` / `_decrypt_ex` | Listed | **Not present** | §15 |
| `parallel_threads` | "Pipeline-affecting" | `ignored` on the component path | §13.3 |
| `key_derivation_rounds` | "Never read" | `live` (wide-seed path) and read as `kHandshakeRounds` | §13.1, §13.3 |
| `container_chunk_size` | "Inert" | `container` — becomes `kContainerChunk` | §13.2 |
| `chunk_size`, `file_access_mode` | "I/O only" | `ignored` | §13.3 |
| `minimum_encrypted_size` | Live | Live | §13.1 |
| Framing | Not documented | 8-byte LE length + zero pad to `kUnitBytes` | §18.4 |
| Wide seed | Not documented | `api_seed` TLV with `"GCS2"` magic | §18.2 |
| AEAD key derivation | Not documented | SHAKE256 over framed transcript; `aad` param | §14.4, §18.3 |
| Sealing | Not documented | `.gcs` blob, MAC + keystream, loader pins two hashes | §19 |
| Loader in-memory load | "dlopen/LoadLibrary + SHA-256" | `memfd_create` on Linux, temp-file fallback; SHAKE256 hashes | §19.2 |
| Python unseal | Not documented | Pure-Python mirror with 20000 derivation rounds | §19.3 |
| Build driver | Not documented | Auto `-lcrypto`, header checks, copies `genetic_seed.hpp`/`gc_libseal.hpp` | §20.2 |
| Console credentials | "from env" | Documented env vars | §20.3 |
| File processor | Mentioned | Commands and glob rules documented | §20.3 |
| Harness | Mentioned | Sizes, negative tests, pool round-trip documented | §20.3 |
| `pqc` | "Terminal" | **Rejected in components** | §11.2 |
| `stealth_growth` | "Not with terminal" | Also not in pool members; byte-multiple | §11.1 |
| Validation `width 65–127` | Not explicit | Rejected | §16 |
| `aad` special param | Not documented | Installed as AEAD AAD | §14.4 |
| Worked examples | 18.1–18.7 | Some used `review`, `pool`/`cipher` in pipeline, `abi` | §21 preserves all, corrects and extends to 21.9 |

The one rule to remember still stands:

> **Every operation must be a bijection for a given keystream, and its randomness must depend only on the keystream — never on the data.** Break either half and the inverse silently stops being an inverse.

This is the contract the entire library rests on. gcgen's validation, the allow-list registry, and the silent-no-op warning all exist to protect it.

---

### Notes on what I could not verify

`gcgen_templates.hpp` was truncated at the `kTplFiles` template, so the file-processor and socket-demo internals are described from `gcgen.cpp`'s usage and the visible template prefixes, not from a full read. If you paste the remainder of that file, I can tighten §20.3 and add a socket-protocol section. Everything else in this manual is based on the complete `gcgen.cpp` and the visible templates.
