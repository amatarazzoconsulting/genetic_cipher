# gcgen User Manual

## Introduction

`gcgen` turns a plain-text pipeline description into a compiled cryptographic component. You write a `.gc` file naming operations in order; the tool emits C++ against `genetic_cipher.hpp`, invokes the compiler, and produces a shared library with a stable C ABI, a loader header, Python bindings, a test harness, and optional console/file/socket front-ends.

The reason to use it rather than writing the C++ directly is that the library's operation tags have three different declaration forms — some are templates needing `<>`, some are plain structs, some are `ShapeTransform` subclasses listed bare. Getting one wrong is either a compile error or, worse, a **silent no-op**: an unrecognised tag matches nothing in the dispatch chain and is skipped in *both* directions, so round-trip tests still pass. gcgen's registry is an allow-list that refuses unknown names.

**The input file is a build script, not data.** Anything in a `declares / cpp` block is compiled verbatim. Trust it as you would a Makefile.

### Prerequisite

The shipped header contains, in four places inside `GeneticCipherT`:

```cpp
std::is_same_v<Operations, TransformPQC>
std::is_same_v<Operations, TransformChaCha20Poly1305>
```

Both are class templates, so a bare template-name is not a valid type argument — ill-formed on *any* instantiation. Add after the tag declarations:

```cpp
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};
template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

and use `is_pqc_terminal<Operations>::value` / `is_chacha_terminal<Operations>::value` in all four computations. gcgen scans the include path for `is_pqc_terminal` and exits with code 3 if absent.

---

## Five samples

### 01 — Minimal

The smallest valid file. Required comment block, one build section, one target, three operations.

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

Emitted:

```cpp
using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::Mix<>>;
```

### 02 — Narrow lanes with a grain policy

Two-bit elements. The grain list is a `GrainStore`, applied at the moment each value is stored.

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

Emitted:

```cpp
using grain_s0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_s0_1 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_s0_2 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_2,
    gc::Scatter<grain_s0_0>, gc::Diffuse<grain_s0_1>, gc::Rotate<grain_s0_2>>;
```

Identical lists produce separate aliases. Harmless — they name the same type.

### 03 — Your own mixer

The contract is `static apply(v, bits, key)` and `static inverse(v, bits, key)`, each a bijection modulo 2^bits.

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

Emitted:

```cpp
using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::Scatter<grain_s0_0>,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<gc::MixerAdd, gc::MixerRotate>,
    gc::LoopFusion<mixer_xsl>,
    gc::HashChainMixer<>>;
```

Built-in mixers get `gc::`; yours is bare. An empty `mixers` list selects `{MixerXor, MixerRotate, MixerAdd, MixerMultiply}`.

### 04 — Custom lane widths and the mode stack

`modes` declares the widths the five mode operations draw from. Once stack depth exceeds one, every non-mode stage is wrapped in mode-XOR before and after.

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

Emitted:

```cpp
using stage0_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>,
                    gc::bitmode::size<8>, gc::bitmode::size<16>>,
    gc::BitMode::BYTE,
    gc::PushMode, gc::Scatter<>, gc::ModeFeedback, gc::Diffuse<>,
    gc::ModeCycle, gc::SwitchMode, gc::PopMode, gc::Cascade<>>;
```

Omitting `modes` uses `DefaultBitModes` = `{1,2,3,4,8,16,32,64}`. Keeping that list's order and size preserves every historical keystream.

### 05 — Ciphers and a pool the pipeline actually uses

A `pool` or `cipher` name inside `pipeline` splits it into stages. Each contiguous run of operations becomes its own `GeneticCipherT`; each reference becomes a runtime stage. The core runs them in order forward, reverse order inverse.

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

Emitted:

```cpp
using drift_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<1>, gc::bitmode::size<2>, gc::bitmode::size<4>>,
    gc::BitMode::NIBBLE, gc::Shuffle<>, gc::Mix<>>;
using weave_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Permute<>, gc::Cascade<>, gc::HashChainMixer<>>;
using pool_dusk_t = gc_pool_t<drift_t, weave_t>;

using stage0_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::PushMode, gc::Scatter<>, gc::Diffuse<>, gc::PopMode>;
// stage 1 = pool_dusk_t
// stage 2 = weave_t
using stage3_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Cascade<>>;
```

`drift` declares nibble inside a byte container: 8 % 4 == 0, so `reinterpret_width` re-views it legally and an RAII guard restores byte width afterwards.

**Nested ciphers do not work as template operations.** In the shipped header a `GeneticCipher<...>` in the operation pack matches nothing in `apply_operation_impl` and falls through silently. Composition lives in the emitted core, not the header — that is what stages are for.

---

## Command line

```
gcgen --input FILE | --pipeline TEXT
      [--out DIR] [--log FILE] [--verbose]
      [--platform NAME] [--target NAME]...
      [--emit-only] [--run-tests]
```

| Option | Meaning |
|---|---|
| `--input` | `.gc` definition file |
| `--pipeline` | inline definition instead of a file |
| `--out` | output root, default `./build` |
| `--log` | append log; compiler output always lands here |
| `--verbose` | echo compiler output to console too |
| `--platform` | output subdirectory label; defaults to host |
| `--target` | override the `targets` section, repeatable |
| `--emit-only` | write sources, stop before compiling |
| `--run-tests` | build and run the harness |

Exit codes: `0` ok · `1` parse/validate · `2` bad CLI · `3` header check · `4` component build · `5` auxiliary build.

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

## Input format

Required `/* … */` block first, copied verbatim into every generated file. Then indented sections. **Spaces only** — a tab anywhere is rejected with a line number. `#` starts a line comment.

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

`width` and `modes` are reserved at the pipeline's direct-child level. `component` rejects them with a relocation message. Widths accept `bit1 bit2 bit3 nibble bit5 bit6 byte word16 word32 word64 block` or any integer 1–128.

### Operation names

| Group | Names |
|---|---|
| grain ops | `scatter shuffle diffuse mix mix_rotate_xor hash_chain_mixer permute rotate flip swap buffer_bitwise buffer_bitwise128 radix_dictionary arith_negate arith_add arith_sub arith_mul arith_div byte_swap byte_reverse byte_rotate word_swap word_mix xorshift chacha_legacy sbox chunk_permute chunk_cascade cascade spiral interleave entangle fractal_permute` |
| bitwise | `not rotl rotr reverse swap_nibbles gray xor and or` |
| gray family | `multi_gray` |
| mixer packs | `avalanche chaos_inject buffer_mixer dual_block_weave instruction_cascade state_machine_mix loop_fusion block_resonance` |
| mode | `push_mode pop_mode switch_mode mode_cycle mode_feedback` |
| plain | `parallel_scatter parallel_shuffle parallel_diffuse noise_white noise_pink noise_brown noise_gaussian noise_impulse noise_quantum noise_adaptive noise_structured noise_chaotic spiral_transform voronoi_transform fractal_transform mobius_transform hyperbolic_transform nested_subdivide strip_band_weave` |
| shapes | `square circle triangle pentagon hexagon octagon modexp discretelog prime_index prime_cascade continued_fraction stern_brocot` |
| terminal | `pqc chacha_aead` |
| structural | `stealth_growth` |

Mixers: `xor add rotate multiply`, or any name from `declares / cpp`. Grain and gray styles: `standard shifted left split rotated`.

### Parameters

| Op | Param | Effect |
|---|---|---|
| `diffuse` | `rounds N` | `diffusion_rounds` |
| `scatter` | `passes N` | `scatter_passes` |
| `shuffle` | `passes N` | `shuffle_passes` |
| `noise_*` | `level F` | `noise_level` |
| `stealth_growth` | `percent N` | template argument |
| `multi_gray` | `styles …`, `prng yes/no`, `grain …` | style list, selection source, second grain stage |

`multi_gray` maps to `MultiGrayCode<GrayCodeStyleList<…>, UsePRNG, GrainStore<…>>`. It is a registry addition; earlier tool drafts did not include it.

---

## Settings

Most `EncryptionSettings` fields are declared and never read. gcgen warns and emits them as comments rather than pretending they work.

**Pipeline-affecting — must match on decrypt:**

`scatter_passes` `shuffle_passes` `diffusion_rounds` `noise_level` `enable_rotation` `enable_flip` `parallel_threads` `minimum_encrypted_size` `shape_coverage` `shape_subdivision` `shape_min_size` `shape_max_size` `shape_recursive` `shape_depth`

**I/O only:** `chunk_size` `file_access_mode`

**Inert:** `window_size` `stream_buffer_size` `read_buffer_size` `container_chunk_size` `key_derivation_rounds` `preserve_timestamps` `enable_avalanche_boost` `delete_input_after_encryption` `enable_3d_shapes` `enable_adaptive_shapes` `enable_adaptive_noise` `enable_white_noise` `enable_pink_noise` `enable_brown_noise` `enable_gaussian_noise` `enable_impulse_noise` `enable_quantum_noise`

Two traps. `parallel_threads` looks like a performance knob but sets the block size in `apply_parallel_diffuse`, so it changes ciphertext. `container_chunk_size` is inert because `container_t`'s constructor does `(void)chunk_size`.

There is no separate "diffuse modifier" beyond `rounds` and the grain list — the header exposes nothing else for that operation.

---

## Runtime params

The header has no nonce input. A runtime value enters by being **folded into the electronic password**, which feeds `seed()`'s key-material mix. This is key diversification, not an AEAD nonce — it changes the whole keystream. The decryptor must supply the identical parameter block.

Kinds: `u64` `u32` `bool` `text` `bytes`. Wire format is a TLV blob, little-endian: `[u32 index][u32 len][bytes]`. Missing entries take their default; unknown indices are rejected. Declaration order is the canonical order, so the same logical inputs always produce the same blob regardless of the caller's ordering.

---

## Entry points

All `extern "C"`. Windows `__declspec(dllexport)`, elsewhere `visibility("default")`.

| Symbol | Signature |
|---|---|
| `gc_abi_version` | `uint32_t(void)` |
| `gc_component_name` / `gc_component_version` | `const char*(void)` |
| `gc_width_bits` / `gc_stage_count` | `uint64_t(void)` |
| `gc_params_schema` | `const char*(void)` — JSON |
| `gc_last_error` | `const char*(void)` — thread-local |
| `gc_encrypt` / `gc_decrypt` | `int(pw,pwlen, ep,eplen, in,inlen, out,cap,outlen)` |
| `gc_encrypt_ex` / `gc_decrypt_ex` | same plus `params,plen` after the passwords |
| `gc_pool_count` | `uint64_t(void)` |
| `gc_pool_name` / `gc_pool_members` | `const char*(uint64_t)` / `uint64_t(uint64_t)` |
| `gc_pool_encrypt` / `gc_pool_decrypt` | `int(pool,rounds,seed, pw,pwlen, ep,eplen, in,inlen, out,cap,outlen)` |

Two-call protocol: pass `out = NULL` to learn the size; `*outlen` always receives the exact count. Returns `0` ok, `1` buffer too small, `-1` empty input, `-2` transform threw, `-3` bad argument.

A pool referenced by the pipeline is **also** exposed here. Same object, two ways in: `gc_encrypt` runs it as one stage among others; `gc_pool_encrypt` runs it alone. Pool `rounds` and `seed` must match between encrypt and decrypt.

---

## Validation

Every rule maps to a real header constraint.

- Unknown operation names rejected — silent no-op hazard.
- `pqc` / `chacha_aead`: last, at most one, width ≤ 64, not alongside `stealth_growth`.
- `stealth_growth`: last thing in the whole pipeline.
- `word_swap` / `word_mix`: width ≥ 32 and even.
- `modexp` / `discretelog`: width ≥ 4.
- `buffer_bitwise128`: width 128.
- `grain` only on grain-accepting ops; `mixers` only on packs.
- Pool member widths must divide the pool container width.
- `review` requires one width to divide the other **and** the byte count to split into whole elements.
- `socket` target requires a `u64` param named `nonce` at index 1.

---

## Sample 21 — heavy nested, 128-bit, modes, stealth growth

### The hazard this sample has to work around

`BLOCK` and `stealth_growth` cannot share a pipeline directly. Trace it:

1. `encrypt_container` sees width 128 → `run_on_limbs` re-views to `WORD64`, runs the pipeline, restores `BLOCK`.
2. `stealth_growth` runs last and **replaces the container with a `BYTE`-mode one** whose byte count is `P + ceil(P × pct / 100)` — generally not a multiple of 16.
3. The `Restore` destructor calls `reinterpret_width(BLOCK)`, which throws because the node no longer splits into whole 128-bit elements — and the destructor **swallows the exception**. The container silently stays `BYTE`.
4. On decrypt, width is 8, so `run_on_limbs` is never entered. The inverse pipeline runs at the wrong width and the container ends at `WORD64`, not `BLOCK`.

`to_bytes()` may still match, which is exactly what makes this dangerous: a byte-comparison test can pass while the container's mode and element count are wrong.

The fix is an explicit `review byte` stage between the wide work and the growth stage. At that point the byte count *is* a multiple of 16 (it came from `append_bytes` at 128-bit width), so the re-view is legal and symmetric.

```
/* 21 heavy.gc — 128-bit limbs, deep mode stack, three-member pool,
 * multi-gray, and headerless growth. The review stage is required:
 * BLOCK and stealth_growth cannot share a pipeline directly.
 */
/* F heavy.gc — 128-bit limbs, full five-op mode stack over a custom lane
 * list, three-member pool, multi-gray, shape plugins (so the shape_*
 * settings are live), math plugins, grain on every grain-accepting stage,
 * and headerless growth.
 *
 * The review stage is still required: BLOCK and stealth_growth cannot
 * share a pipeline directly. At the review point the byte count is a
 * multiple of 16 (it came from append_bytes at 128-bit width), so the
 * re-view is legal and symmetric.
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

/* Shape member: everything in here is a ShapeTransform subclass, so the
 * shape_distribution settings are actually read. Kept at BYTE because the
 * grid-based shapes map the element vector onto a square grid and the
 * length thresholds (side >= 2 / 4, n >= 16 / 32) are domain constraints.
 */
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

/* Math member: scalar-only plugins, width 4..64 for modexp/discretelog.
 * All six consume their PRNG draw even when a width makes them a no-op,
 * so the keystream stays aligned.
 */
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
        percent 40```

### What it produces

```cpp
# Rewritten Emitted C++ for the Updated Sample F

Below is the emitted-code listing for the rewritten Sample F (shapes, math, grain, and a live mode list). It matches the pipeline as it now stands: five pool members (`limb_a`, `limb_b`, `limb_c`, `shaped`, `maths`), a seven-entry lane list with no dead `128` lane, grain carried into the top-level `scatter`/`multi_gray`/`diffuse` stages, and the mandatory `review byte` before `stealth_growth`.

Two things I've added that the original listing left implicit, because the rewritten pipeline needs them:

- A `lanes_t` alias for the custom `BitModeList` — the original `stage2_t`/`stage4_t` referred to `lanes_t` but never declared it in the excerpt.
- The grain aliases (`grain_*`) are named per stage in the same `grain_sN_M` convention the component-builder emitter uses, so the listing is self-consistent.

```cpp
// ---------------------------------------------------------------------------
// Pool members
// ---------------------------------------------------------------------------

// limb_a — BLOCK, enters run_on_limbs independently.
using limb_a_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>,
    gc::Diffuse<grain_ca_1>,                          // grain: split rotated
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Left,
        gc::GrayCodeStyle::Split>, true, grain_ca_3>>; // grain: shifted rotated

// limb_b — BLOCK, no grain list (none of its tags carry one).
using limb_b_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BLOCK,
    gc::WordSwap<>, gc::WordMix<>, gc::HashChainMixer<>,
    gc::InstructionCascade<mixer_mulrot, gc::MixerAdd>>;

// limb_c — BLOCK.
using limb_c_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BLOCK,
    gc::MixRotateXor<>,
    gc::ChaosInject<gc::MixerXor, mixer_mulrot, gc::MixerRotate>,
    gc::Diffuse<grain_cc_2>,                           // grain: standard shifted left
    gc::BufferBitwiseTransform128<>>;

// shaped — NEW. BYTE, so shape_distribution.* is actually read by the
// grid-based ShapeTransform subclasses. Kept off BLOCK deliberately: the
// grid shapes map elements onto floor(sqrt(n)) and have length thresholds
// (voronoi 32, nested_subdivide recursive), so a limb view would feed them
// the wrong element count.
using shaped_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<grain_cs_0>,                           // grain: standard
    gc::SquareTransform,
    gc::VoronoiTransform,
    gc::NestedSubdivide,
    gc::Diffuse<grain_cs_1>>;                          // grain: split

// maths — NEW. WORD32, so modexp/discretelog (>=4) and the 1..64 math
// plugins are all in range. None of these accept a grain list.
using maths_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::PrimeIndexPermute,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::DiscreteLogTransform,
    gc::ContinuedFractionTransform,
    gc::SternBrocotPermute>;

using pool_limbs_t = gc_pool_t<limb_a_t, limb_b_t, limb_c_t, shaped_t, maths_t>;

// ---------------------------------------------------------------------------
// Pipeline stages
// ---------------------------------------------------------------------------

// The custom lane list used by every mode-stack stage below. Seven distinct
// entries after the WORD64 clamp inside run_on_limbs — the 128 lane was
// removed because min(64,128)==64 made it a duplicate of the 64 lane.
using lanes_t = gc::BitModeList<
    gc::bitmode::size<1>,  gc::bitmode::size<2>,
    gc::bitmode::size<4>,  gc::bitmode::size<8>,
    gc::bitmode::size<16>, gc::bitmode::size<32>,
    gc::bitmode::size<64>>;

// stage 0 — BLOCK: push, buffer128, scatter (grain + passes), diffuse.
// Grain now attached to the top-level scatter, which also consumes the
// scatter_passes 4 setting.
using stage0_t = gc::GeneticCipherT<lanes_t, gc::BitMode::BLOCK,
    gc::PushMode,
    gc::BufferBitwiseTransform128<>,
    gc::Scatter<grain_s0_2>,                           // grain: split rotated
    gc::Diffuse<grain_s0_4>>;                          // grain: split rotated
// stage 1 = pool_limbs_t

// stage 2 — BLOCK: push, avalanche, multi_gray (with second grain stage),
// diffuse, mode_cycle.
using stage2_t = gc::GeneticCipherT<lanes_t, gc::BitMode::BLOCK,
    gc::PushMode,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::MultiGrayCode<gc::GrayCodeStyleList<
        gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Shifted,
        gc::GrayCodeStyle::Left,     gc::GrayCodeStyle::Split,
        gc::GrayCodeStyle::Rotated>, true, grain_s2_2>, // grain: split
    gc::Diffuse<grain_s2_3>,                           // grain: standard shifted left
    gc::ModeCycle>;
// stage 3 = limb_b_t

// stage 4 — BLOCK: switch, parallel, noise, pop, feedback, cascade, pop.
using stage4_t = gc::GeneticCipherT<lanes_t, gc::BitMode::BLOCK,
    gc::SwitchMode, gc::ParallelDiffuse, gc::NoiseAdaptive,
    gc::PopMode, gc::ModeFeedback, gc::Cascade<>, gc::PopMode>;

// stage 5 = review BYTE (reinterpret_width, no operation pack)
// stage 6 = stealth_growth
using stage6_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::StealthGrowth<40>>;
```

## Execution order (unchanged in shape, updated for the five-member pool)

```cpp
if (fwd) {
    run_stage0(c, x, true);    // BLOCK: push, buffer128, scatter(grain), diffuse(grain)
    run_stage1(c, x, true);    // pool limbs -> one of
                               //   limb_a / limb_b / limb_c / shaped / maths
    run_stage2(c, x, true);    // BLOCK: push, avalanche, multi_gray(grain), diffuse, cycle
    run_stage3(c, x, true);    // limb_b
    run_stage4(c, x, true);    // BLOCK: switch, parallel, noise, pop, feedback, cascade, pop
    run_stage5(c, x, true);    // reinterpret_width(BYTE)
    run_stage6(c, x, true);    // stealth_growth at BYTE
} else {
    run_stage6(c, x, false);   // growth inverse: requires BYTE  ✓
    run_stage5(c, x, false);   // reinterpret_width(BLOCK)
    run_stage4(c, x, false);
    run_stage3(c, x, false);
    run_stage2(c, x, false);
    run_stage1(c, x, false);   // replays the recorded member + run length
    run_stage0(c, x, false);
}
```

## Notes on this configuration

**Mode widths clamp.** Inside `run_on_limbs` the container is `WORD64`, so `apply_mode_xor` computes `bits = min(64, lane)`. With the `128` lane removed, every entry in `lanes_t` is a distinct usable width — seven real choices instead of seven-plus-a-duplicate. `bitmode::size<128>` would still pass the 1…128 static assert, but it bought no extra lane diversity, so it was dropped from the list rather than left as a dead entry.

**Stack depth.** Two `push_mode` calls take depth to 3, so stages 2 and 4 run their non-mode operations wrapped in mode-XOR before and after. The two `pop_mode` calls in stage 4 bring it back to 1. `prepare_mode_history` replays only the stack side effects before the inverse pass, so decryption knows the shape at every stage without running the data transforms. The custom `lanes_t` (not `DefaultBitModes`) is what those five mode ops draw from — that is the change that makes the mode-list family *live*.

**`buffer_bitwise128` appears three times** (stage 0, `limb_a`, `limb_c`). Each occurrence requires `WORD64` with an even element count, which `run_on_limbs` supplies by re-viewing 128-bit elements as two limbs. Arithmetic elsewhere in those pipelines is modulo 2⁶⁴ **per limb**, not modulo 2¹²⁸.

**`shaped` runs at BYTE, not BLOCK.** This is deliberate. The grid shapes (`SquareTransform`, `VoronoiTransform`, `NestedSubdivide`) rasterise onto a `floor(sqrt(n))` grid and have minimum element counts (voronoi 32, nested_subdivide recursive); feeding them the limb view would hand them the wrong element count and put them below threshold. Because the pool's container width is `BLOCK` and `8 | 128`, the pool's `reinterpret_width(BYTE)` guard is legal on entry and restores `BLOCK` on exit — same mechanism the component-builder doc describes for `drift` (nibble inside byte).

**`maths` runs at WORD32.** `modexp`/`discretelog` require width ≥ 4 and ≤ 64; `prime_index`/`stern_brocot` are width-agnostic; `prime_cascade`/`continued_fraction` are 1…64. `WORD32` satisfies all six, and `32 | 128` so the pool re-view is legal. All six consume their PRNG draw even when a width makes them a no-op, so the keystream stays aligned across the pool boundary.

**`diffuse` modifiers are only `rounds` and the grain list.** Stage 0 uses the default rounds with a two-style grain (`grain_s0_4`); stage 2 uses 32 with a three-style grain (`grain_s2_3`); `limb_a` overrides to 32 via its own `settings`; `shaped` uses a single-style grain (`grain_cs_1`). There is no other knob for that operation in the header — the component-builder doc is explicit that "there is no separate diffuse modifier beyond `rounds` and the grain list."

**Grain is now carried on `scatter` and `multi_gray` at the top level, not just `diffuse`.** `Scatter` and `Diffuse` accept a grain list; `MultiGrayCode`'s third template parameter is a *separate* grain stage applied after the Gray code, so its inverse undoes grain first. The `shaped` member also carries grain on its own `scatter`/`diffuse`, which is how the grain family stays live regardless of which pool member is selected.

**`parallel_threads 4` is ciphertext-affecting.** It sets the block size in `apply_parallel_diffuse` (`ceil(n / parallel_threads)`), not a thread count. `ParallelDiffuse` is in stage 4, so the setting is consumed.

**Shape settings are live only when the pool selects `shaped`.** `genetic_pool_t` records the member and run length and replays them in reverse, so on a given run `shape_coverage`/`shape_subdivision`/`shape_depth` may be read zero times if `shaped` is never selected. If you need them guaranteed live, put the shape plugins in a top-level stage — but then you owe a `review byte` before the shape run and a `review block` after, a second geometry transition the single trailing review does not cover.

**`read_buffer_size` is inert.** It produces a warning and a commented line. `chunk_size 262144` is live but affects file I/O only. `file_access_mode interleaved` is I/O-only as well.

**Growth is 40 %.** Output size is `P + ceil(P × 40 / 100)`, so `P` is recoverable from the length by binary search. No length field or marker is stored. The integrity check is a keyed corruption detector, not a MAC.

**Caveat.** The source documents state that nothing here has been compiled or run — the emitted declarations are what the emitter produces by construction, not observed compiler output. This listing is faithful to the documented grammar and to the domain rules in the manual (§3, §7, §9, §10) and the component-builder (Settings, Validation, sample 21), but it is not a verified build. The first check remains the one the component-builder names: remove `review byte`, confirm the round-trip's `to_bytes()` still matches while the container's mode is wrong — that proves the review is doing the geometry work the settings claim it is.---

## Limits

**Determinism.** Without params, identical credentials and plaintext produce identical ciphertext. The `nonce` param mitigates this, but it is key diversification rather than an AEAD nonce. If you use `chacha_aead`, check how `pqc::chacha20poly1305_seal` derives its nonce — deterministic derivation from key and AAD would make reuse catastrophic rather than merely weak. I do not have that file.

**The loader's hash detects tampering; it cannot prevent it.** An attacker who can rewrite the library can rewrite the expected hash in the loader.

**Stages are sequential, never nested.** That is what keeps them safe against the header's bulk-window behaviour. Do not put a cipher in the operation pack.

**Unverified.** Nothing here has been compiled or run. The emitted declarations are what the emitter's templates produce by construction, not observed compiler output. For sample 21 the first two checks I would make: that removing `review byte` causes a *mode* mismatch after round-trip even when `to_bytes()` matches, and that decryption with `rounds` deliberately changed **fails** — if it succeeds, the pool schedule is not being consulted.

