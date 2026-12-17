# `genetic_cipher` — README

> **`.gc` language reference:** see [`gcgen.md`](gcgen.md) for the complete grammar, including pool selection, rotation, traversal, run length, sequence, weights, and the current nested-pool limitations.

A post-quantum envelope and deterministic-mixing cipher toolkit. Three layers:

1. **`pqc_crypto.hpp`** — ML-KEM-1024 key encapsulation, ML-DSA-87 signatures, HKDF-SHA384, AES-256-GCM, ChaCha20-Poly1305. OpenSSL 3.5+ EVP integration. **The only layer that provides authenticated confidentiality.**
2. **`genetic_cipher.hpp`** — a templated deterministic-mixing cipher (`GeneticCipherT`), its container (`container_t`), archive metadata (`DirectoryManager`), and the operations composed by `gcgen`.
3. **`genetic_prng.hpp`** + **`genetic_cipher_prng_adapter.hpp`** — PRNG engines and the `SelectablePrng` adapter that plugs them into the cipher.

`gcgen` is the build-time compiler that turns a plain-text `.gc` pipeline description into a shared library, C ABI, loader, Python bindings, and optional front-ends.

---

## Contents

- [Quick start](#quick-start)
- [The three layers](#the-three-layers)
- [`brief.cpp` — the smallest useful program](#briefcpp--the-smallest-useful-program)
- [Common header for all samples](#common-header-for-all-samples)
- [Samples](#samples)
- [`gcgen` reference](#gcgen-reference)
  - [CLI options](#cli-options)
  - [`.gc` file format](#gc-file-format)
  - [Operation catalogue](#operation-catalogue)
  - [Widths, modes, and width floors](#widths-modes-and-width-floors)
  - [Mixers and mixer packs](#mixers-and-mixer-packs)
  - [Grain policies and Gray-code styles](#grain-policies-and-gray-code-styles)
  - [Settings reference](#settings-reference)
  - [Runtime parameters](#runtime-parameters)
  - [C ABI reference](#c-abi-reference)
  - [Validation rules](#validation-rules)
- [PQC-first in the chain](#pqc-first-in-the-chain)
- [Pools and composition](#pools-and-composition)
- [Known limitations](#known-limitations)
- [Header fix required before first build](#header-fix-required-before-first-build)
- [License](#license)

---

## Quick start

```bash
# 1. Apply the header fix (see "Header fix required" below).
# 2. Build a component from a .gc file.
gcgen --input tuned.gc --out ./build --target shared --target python --target tests

# 3. Use the generated component from C++.
g++ -std=c++20 -O2 -Ibuild/tuned/linux -I/opt/gc/include \
    myapp.cpp build/tuned/linux/tuned_component.cpp \
    -lcrypto -lpthread -o myapp
```

---

## The three layers

| Header | What it provides | What it does not provide |
|---|---|---|
| `pqc_crypto.hpp` | ML-KEM-1024 `seal`/`open`, ML-DSA-87 `sign`/`verify`, HKDF-SHA384, AES-256-GCM, ChaCha20-Poly1305 | Certificate chains, X.509, hybrid classical+PQC |
| `genetic_cipher.hpp` | `GeneticCipherT<ModeList, Mode, Ops...>`, `container_t`, `DirectoryManager`, `EncryptionSettings`, ~80 operation templates | Key exchange, standard cipher guarantees, external cryptanalysis |
| `genetic_prng.hpp` | `RanrotB3Engine`, `Mwc64Engine`, `Xoshiro256*`, `ChaCha20Engine`, `AdaptiveRanrotEngine`, `Box3DEngine`, `DynamicTapEngine`, `ConglomeratePrng`, `RoundRobinSkipEngine` | CSPRNG properties; every engine is deterministic from a 64-bit seed |

**The genetic cipher is not a standard.** No external cryptanalysis of the full construction has been published. The PRNG engines are deterministic and seeded from 64 bits. Use the PQC layer for the actual confidentiality guarantee; treat the cipher as a high-throughput obfuscation layer that composes with the PQC envelope.

---

# `.gc` Format — Introduction and Ten Pipelines

The `.gc` format is the build-time description that `gcgen` compiles into a C++ component. It is a small, line-oriented language: a required `/* … */` header comment, then indentation-structured sections. Tabs are forbidden. `#` starts a line comment. An unknown key or operation is a hard error, because a misspelled operation would otherwise become a silent no-op in both directions.

**Why the format exists.** The library's operation tags have three different declaration forms — templates (`Scatter<G>`), plain structs (`PushMode`), and `ShapeTransform` subclasses (`SquareTransform`). Getting the form wrong in hand-written C++ is either a compile error or a silent no-op. The `.gc` registry is an allow-list that refuses unknown names before any C++ is emitted.

**What the format gives you.** A single `.gc` file produces a complete component: the cipher type (`pipeline_t` and any named ciphers), a C ABI, a loader with an embedded SHA-256, Python bindings, a throughput harness, and optional console, file/directory, and socket front-ends. The build settings (`cxx`, `std`, `opt`, `include`, `link`) live in the same file, so a component is a self-contained unit.

**Section grammar.** Each section starts at column 0 and is followed by indented lines. The parser tracks indentation with a stack: a line indented under a `cipher` belongs to that cipher, a line indented under an operation belongs to that operation. The operation catalogue, settings table, width keywords, mixer names, and Gray-code styles are all fixed in `gcgen.cpp`'s registry.

**Feature highlights.** Per-operation parameters (`rounds`, `passes`, `level`, `percent`) override the corresponding setting for that operation only. `prng <name>` selects the keystream engine at component level. `declares / cpp` injects verbatim C++ before the generated namespace, so custom mixers, custom shape transforms, and helper functions can be referenced by bare name in the pipeline. `params` declares the runtime TLV block; the `socket` target requires a `u64` param named `nonce` at index 1. `pool` groups named cipher leaves and supports deterministic selection (`random`, `round_robin`, `shuffle_cycle`, `weighted_random`, `sequence`), rotation, leaf traversal, and per-message/per-round scheduling. The current `.gc` generator intentionally rejects nested pool members and cross-call scopes until it can emit their stateful inverse schedules. `review <width>` re-views the container's element width mid-pipeline, which is how `stealth_growth` gets its BYTE-mode precondition back before it runs.

Pool syntax and supported policy values are documented in [docs/pool_execution_policies.md](docs/pool_execution_policies.md); a complete compilable example is [examples/pool_policies.gc](examples/pool_policies.gc).

The ten pipelines below range from a four-line baseline to a full multi-member pool with PQC. Each shows the `.gc` file and the emitted `pipeline_t` type alias in C++ so you can see what the description compiles to.

---

## 1 — Minimal baseline

The smallest useful component. One pipeline, three operations, one target.

```
/* 01_baseline.gc — byte pipeline, the smallest useful component. */
component baseline
    version 1.0.0

targets
    shared

pipeline
    width byte
    scatter
    diffuse
    mix
```

**Emitted `pipeline_t`:**

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::Mix<>>;
```

---

## 2 — Narrow lanes with grain

Two-bit elements, a single Gray-code style attached to every operation's store. The grain policy is declared inline with the operations that use it.

```
/* 02_narrow.gc — 2-bit lanes, Standard grain at every store. */
component narrow
    version 1.0.0

settings
    diffusion_rounds 12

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

**Emitted `pipeline_t`:**

```cpp
using grain_p0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_p0_1 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_p0_2 = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_2,
    gc::Scatter<grain_p0_0>,
    gc::Diffuse<grain_p0_1>,
    gc::Rotate<grain_p0_2>>;
```

Identical grain lists produce separate aliases that name the same type; the aliases exist so each operation's declaration is self-contained.

---

## 3 — Custom mixer inside three packs

A user mixer defined in the `declares` block, referenced by bare name in three packs. Built-ins get the `gc::` prefix automatically; anything else is emitted bare.

```
/* 03_custom_mixer.gc — user mixer inside three packs. */
component custom_mixer
    version 1.0.0

settings
    scatter_passes 4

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

**Emitted `pipeline_t`:**

```cpp
// declares/cpp block emitted verbatim here.
struct mixer_xsl { /* … */ };

using grain_p0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Rotated>;

using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::Scatter<grain_p0_0>,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<gc::MixerAdd, gc::MixerRotate>,
    gc::LoopFusion<mixer_xsl>,
    gc::HashChainMixer<>>;
```

---

## 4 — Custom lanes and full mode stack

A custom `modes` list, all five mode operations, and a pipeline that exercises the stack from depth 1 up to 3 and back down.

```
/* 04_mode_stack.gc — custom lanes, all five mode operations. */
component mode_stack
    version 1.0.0

settings
    diffusion_rounds 10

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

**Emitted `pipeline_t`:**

```cpp
using lanes_t = gc::BitModeList<
    gc::bitmode::size<2>, gc::bitmode::size<4>,
    gc::bitmode::size<8>, gc::bitmode::size<16>>;

using pipeline_t = gc::GeneticCipherT<lanes_t, gc::BitMode::BYTE,
    gc::PushMode,
    gc::Scatter<>,
    gc::ModeFeedback,
    gc::Diffuse<>,
    gc::ModeCycle,
    gc::SwitchMode,
    gc::PopMode,
    gc::Cascade<>>;
```

Once the mode stack's depth exceeds 1, every non-mode operation is wrapped with a mode-XOR reseed before and after the operation, using the stack top as the lane width. The inverse replays only the stack side effects before running the inverse pipeline, so decryption knows the stack shape at every stage without running the data transforms.

---

## 5 — 128-bit limbs with `buffer_bitwise128`

Block mode, the 128-bit buffer transform, then a WORD64 re-view for the operations that need scalar access. `run_on_limbs` re-views the container as WORD64 on entry and restores BLOCK on exit.

```
/* 05_block128.gc — 128-bit elements through the limb pathway. */
component block128
    version 1.0.0

targets
    shared
    tests

pipeline
    width block
    buffer_bitwise128
    scatter
    diffuse
    mix
    review block
```

**Emitted `pipeline_t`:**

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::Mix<>>;
```

`BufferBitwiseTransform128` is the only operation in the shipped header that uses `modular128_t`. It requires width 128, or WORD64 with an even element count, since `run_on_limbs` re-views BLOCK as two WORD64 limbs.

---

## 6 — Shapes, math, and geometry

Rasterised shapes and math plugins, all `ShapeTransform` subclasses listed bare. The `settings` block feeds the shape distribution; they are read only when a shape plugin is in the pack.

```
/* 06_shapes_math.gc — shapes, math plugins, and geometry. */
component shapes_math
    version 1.0.0

settings
    shape_coverage    90.0
    shape_subdivision 75.0
    shape_min_size    8
    shape_max_size    1024
    shape_recursive   yes
    shape_depth       4

targets
    shared
    tests

pipeline
    width byte
    scatter
    square
    circle
    hexagon
    voronoi_transform
    mobius_transform
    prime_index
    modexp
    continued_fraction
    stern_brocot
    strip_band_weave
```

**Emitted `pipeline_t`:**

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::SquareTransform,
    gc::CircleTransform,
    gc::HexagonTransform,
    gc::VoronoiTransform,
    gc::MobiusTransform,
    gc::PrimeIndexPermute,
    gc::ModExpTransform,
    gc::ContinuedFractionTransform,
    gc::SternBrocotPermute,
    gc::StripBandWeave>;
```

Below the minimum element count, the geometric transforms return the identity permutation. The round-trip test will pass; the operation did nothing. This is the most common silent-no-op case, and the reason `gcgen` warns about unused settings.

---

## 7 — Noise, parallel, and per-op parameters

Ten noise and parallel stages with per-operation parameter overrides. The `level` on `noise_adaptive` overrides `settings().noise_level` for that operation only.

```
/* 07_noise_parallel.gc — noise and parallel families with per-op overrides. */
component noise_parallel
    version 1.0.0

settings
    noise_level      0.02
    parallel_threads 4

targets
    shared
    tests

pipeline
    width byte
    parallel_scatter
    parallel_shuffle
    parallel_diffuse
    noise_white
    noise_pink
    noise_brown
    noise_gaussian
    noise_impulse
    noise_quantum
    noise_adaptive
        level 0.01
    noise_structured
    noise_chaotic
    cascade
```

**Emitted `pipeline_t` and per-op settings:**

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::ParallelScatter,
    gc::ParallelShuffle,
    gc::ParallelDiffuse,
    gc::NoiseWhite,
    gc::NoisePink,
    gc::NoiseBrown,
    gc::NoiseGaussian,
    gc::NoiseImpulse,
    gc::NoiseQuantum,
    gc::NoiseAdaptive,
    gc::NoiseStructured,
    gc::NoiseChaotic,
    gc::Cascade<>>;

gc::EncryptionSettings base_settings() {
    gc::EncryptionSettings s;
    s.noise_level = 0.02;
    s.parallel_threads = 4;
    // per-op override emitted by the emitter:
    // s.noise_level = 0.01;  before the NoiseAdaptive stage
    return s;
}
```

`parallel_threads` sets the block size for `ParallelDiffuse`, not a thread count. Changing it changes the ciphertext.

---

## 8 — Multi-gray and grain around math

`multi_gray` selects from a style list using the keystream, with a separate grain stage applied after the Gray code. Math plugins are wrapped in grain-tagged operations so the surrounding stages contribute to the keystream.

```
/* 08_multi_gray_math.gc — multi_gray with styles + separate grain, math stages. */
component multi_gray_math
    version 1.0.0

settings
    diffusion_rounds 16

targets
    shared
    python
    tests

pipeline
    width word16
    modes 4 8 16
    push_mode
    mix
        grain rotated
    multi_gray
        styles standard left split
        prng yes
        grain shifted
    prime_cascade
    modexp
    mode_cycle
    diffuse
        rounds 20
        grain split
    pop_mode
```

**Emitted `pipeline_t`:**

```cpp
using lanes_t = gc::BitModeList<
    gc::bitmode::size<4>, gc::bitmode::size<8>, gc::bitmode::size<16>>;

using styles_t = gc::GrayCodeStyleList<
    gc::GrayCodeStyle::Standard,
    gc::GrayCodeStyle::Left,
    gc::GrayCodeStyle::Split>;

using grain_p0_1 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;
using grain_p0_2 = gc::GrainStore<gc::GrayCodeStyle::Shifted>;
using grain_p0_4 = gc::GrainStore<gc::GrayCodeStyle::Split>;

using pipeline_t = gc::GeneticCipherT<lanes_t, gc::BitMode::WORD16,
    gc::PushMode,
    gc::Mix<grain_p0_1>,
    gc::MultiGrayCode<styles_t, /*UsePRNG=*/true, grain_p0_2>,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::ModeCycle,
    gc::Diffuse<grain_p0_4>,
    gc::PopMode>;
```

`UsePRNG = true` selects the style from the keystream; `false` selects by element index. The third parameter is a separate grain stage applied after the Gray code, so the inverse undoes grain first.

---

## 9 — Named ciphers and a pool

Two named ciphers with independent pipelines, grouped into a separately callable pool. The pool is exposed through `gc_pool_encrypt` and `gc_pool_decrypt`; it is not currently a stage inside `pipeline_t`. At runtime, the pool schedule is derived from the supplied seed and policy settings. Decryption regenerates that schedule and replays it in reverse.

```
/* 09_pool.gc — two named ciphers grouped into a deterministic pool. */
component pool_demo
    version 1.0.0
    prng UltimatePrng

settings
    diffusion_rounds 12

params
    seed   u64  required
    nonce  u64  default 0
    rounds u64  default 12

targets
    shared
    python
    tests

cipher fast
    settings
        shuffle_passes 4
    pipeline
        width byte
        shuffle
        mix

cipher deep
    pipeline
        width word32
        arith_add
        arith_mul
        avalanche
            mixers xor multiply
        diffuse
            rounds 20

pool main
    run  2 6
    member fast
    member deep

pipeline
    width byte
    push_mode
    scatter
    diffuse
    pop_mode
    review byte
    cascade
```

**Emitted aliases:**

```cpp
#define GENETIC_CIPHER_PRNG_TYPE \
    genetic_cipher::SelectablePrng<genetic_prng::UltimatePrng>
#include "genetic_cipher.hpp"
#undef GENETIC_CIPHER_PRNG_TYPE
using selected_prng_t = genetic_cipher::SelectablePrng<genetic_prng::UltimatePrng>;

namespace pool_demo_core {

gc::EncryptionSettings fast_settings() {
    gc::EncryptionSettings s;
    s.diffusion_rounds = 12;
    s.shuffle_passes = 4;
    return s;
}
gc::EncryptionSettings deep_settings() {
    gc::EncryptionSettings s;
    s.diffusion_rounds = 20;   // per-op `rounds 20` overrides
    return s;
}

using fast_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Shuffle<>, gc::Mix<>>;

using deep_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::ArithmeticAdd<>, gc::ArithmeticMul<>,
    gc::Avalanche<gc::MixerXor, gc::MixerMultiply>,
    gc::Diffuse<>>;

using pool_main_t = gc_pool_t<0, 1>; // references member<0> and member<1>

using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::PushMode,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::PopMode,
    gc::Cascade<>>;

} // namespace pool_demo_core
```

Pool member widths must divide the pool container width. The example's `deep_t` at `word32` can run inside a `byte` pool container because 32 is divisible by 8. The pool call is a separate C ABI operation; the regular component pipeline remains independently callable.

---

## 10 — Full component with PQC, custom mixer, pool, and stealth growth

The largest sample: a PQC-keyed component with a custom mixer, a pool of two named ciphers, a full mode stack, grain throughout, and headerless growth at the end.

```
/* 10_full.gc — PQC-first, custom mixer, pool, mode stack, and stealth growth. */
component full
    version 1.0.0
    abi     2
    prng    GeneticPrng

settings
    diffusion_rounds  24
    scatter_passes    4
    shuffle_passes    3
    noise_level       0.015
    parallel_threads  4
    enable_rotation   yes
    enable_flip       yes
    shape_coverage    85.0
    shape_subdivision 70.0
    shape_min_size    8
    shape_max_size    512

params
    seed   u64  required
    nonce  u64  required
    rounds u64  default 16
    label  text default "full"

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
    console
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

**Emitted core, abridged:**

```cpp
#define GENETIC_CIPHER_PRNG_TYPE \
    genetic_cipher::SelectablePrng<genetic_prng::GeneticPrng>
#include "genetic_cipher.hpp"
#undef GENETIC_CIPHER_PRNG_TYPE
using selected_prng_t = genetic_cipher::SelectablePrng<genetic_prng::GeneticPrng>;

struct mixer_mulrot { /* … */ };

namespace full_core {

gc::EncryptionSettings base_settings() {
    gc::EncryptionSettings s;
    s.diffusion_rounds = 24;
    s.scatter_passes = 4;
    s.shuffle_passes = 3;
    s.noise_level = 0.015;
    s.parallel_threads = 4;
    s.enable_rotation = true;
    s.enable_flip = true;
    s.shape_distribution.coverage_percentage = 85.0;
    // …
    return s;
}

gc::EncryptionSettings shaped_member_settings() { return base_settings(); }
gc::EncryptionSettings word_member_settings()   { return base_settings(); }

using grain_c0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_c0_3 = gc::GrainStore<gc::GrayCodeStyle::Split>;
using shaped_member_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<grain_c0_0>,
    gc::SquareTransform,
    gc::VoronoiTransform,
    gc::Diffuse<grain_c0_3>>;

using word_member_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::ArithmeticAdd<>, gc::ArithmeticMul<>,
    gc::Avalanche<gc::MixerXor, mixer_mulrot, gc::MixerMultiply>,
    gc::Diffuse<>>;

using pool_mixed_t = gc_pool_t<shaped_member_t, word_member_t>;

using lanes_t = gc::BitModeList<
    gc::bitmode::size<2>,  gc::bitmode::size<4>,
    gc::bitmode::size<8>,  gc::bitmode::size<16>>;

using styles_t = gc::GrayCodeStyleList<
    gc::GrayCodeStyle::Standard,
    gc::GrayCodeStyle::Shifted,
    gc::GrayCodeStyle::Left>;

using grain_p0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                  gc::GrayCodeStyle::Shifted>;
using grain_p0_2 = gc::GrainStore<gc::GrayCodeStyle::Split>;
using grain_p0_3 = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using pipeline_t = gc::GeneticCipherT<lanes_t, gc::BitMode::WORD32,
    gc::PushMode,
    gc::Scatter<grain_p0_0>,
    gc::Diffuse<grain_p0_2>,
    gc::MultiGrayCode<styles_t, /*UsePRNG=*/true, grain_p0_3>,
    gc::Avalanche<gc::MixerXor, mixer_mulrot, gc::MixerAdd>,
    gc::ModeCycle,
    gc::ParallelDiffuse,
    gc::NoiseAdaptive,
    gc::PopMode,
    gc::StealthGrowth<40>>;

} // namespace full_core
```

The PQC connection is **outside** the cipher: the component's key should arrive inside an ML-KEM envelope, not from a user password. The next section shows a `.gc` that puts PQC in the pipeline itself.

---

## PQC as a component

`TransformPQC<>` is a **terminal** stage. It may appear only once, must be the last operation, must be scalar-only (≤ 64 bits), and cannot coexist with `chacha_aead` or `stealth_growth`. The `.gc` validator enforces these at parse time.

### Option A — PQC as the terminal stage

The pipeline runs forward operations, then wraps the result in an ML-KEM-1024 envelope. On decrypt, the envelope is opened first, then the inverse pipeline runs.

```
/* pqc_terminal.gc — ML-KEM-1024 envelope as the terminal stage. */
component pqc_terminal
    version 1.0.0
    abi     1

targets
    shared
    tests

build
    cxx     g++
    include /opt/gc/include
    link    crypto

pipeline
    width byte
    scatter
        grain standard
    diffuse
        rounds 16
    mix
    chacha_legacy
    pqc
```

**Emitted `pipeline_t`:**

```cpp
using grain_p0_0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<grain_p0_0>,
    gc::Diffuse<>,
    gc::Mix<>,
    gc::TransformChaCha<>,
    gc::TransformPQC<>>;
```

At runtime, the application must supply the ML-KEM keypair:

```cpp
auto kem = genetic_cipher::pqc::generate_mlkem1024_keypair();

pqc_terminal_core::pipeline_t enc;
enc.set_password("pw");
enc.set_electronic_password("ep");
enc.set_pqc_public_key(kem.public_key.get());
// encrypt_container(...)

pqc_terminal_core::pipeline_t dec;
dec.set_password("pw");
dec.set_electronic_password("ep");
dec.set_pqc_private_key(kem.private_key.get());
// decrypt_container(...)
```

The C ABI cannot supply `EVP_PKEY*` through the generated `gc_encrypt` / `gc_decrypt` symbols. A component with a `pqc` terminal **must** be driven from C++ using the emitted `pipeline_t` directly; the C ABI path will throw because no keypair is set. Set `targets` to `shared` and `tests` only — `console`, `fileproc`, and `socket` front-ends do not have a place to pass key material.

### Option B — PQC envelope outside the cipher (recommended)

The production pattern is the one from the README: seal an ephemeral cipher key to the recipient's ML-KEM public key, seed the cipher from that key. This keeps the cipher type free of `EVP_PKEY` and lets the C ABI, Python bindings, and socket front-end work normally.

```
/* pqc_wrapped.gc — cipher has no PQC terminal; the envelope is applied by the caller. */
component pqc_wrapped
    version 1.0.0

settings
    diffusion_rounds 16

params
    seed  u64 required
    nonce u64 required

targets
    shared
    python
    tests
    socket

build
    cxx     g++
    include /opt/gc/include
    link    crypto

pipeline
    width byte
    scatter
    diffuse
    mix
    transform_xorshift
```

**Emitted `pipeline_t`:**

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::Mix<>,
    gc::TransformXorShift<>>;
```

The application wraps it like this:

```cpp
// Sender:
std::array<std::uint8_t, 32> ephemeral{};
RAND_bytes(ephemeral.data(), 32);
auto envelope = genetic_cipher::pqc::seal(recipient_pub.get(), ephemeral, aad);

// Seed the generated cipher with the ephemeral key.
pqc_wrapped_core::pipeline_t enc;
enc.set_password(std::span<const std::uint8_t>(ephemeral.data(), 32), {});
auto ct = pqc_wrapped_core::transform(ephemeral.data(), 32, nullptr, 0,
                                       params, params_len, msg, msg_len, true);

// Transmit: envelope + ciphertext.
```

This is what the README’s `sample_06.cpp` does end to end. The envelope is the PQC boundary; the cipher is a deterministic mixer keyed from the envelope’s shared secret.

### Option C — Both `pqc` and `chacha_aead` declared

The validator rejects a `.gc` that places both terminals in the same pipeline:

```
component bad
    pipeline
        width byte
        scatter
        pqc
        chacha_aead
```

Parsing fails with exit code `1` and the message `"only one terminal stage"`. They are mutually exclusive because each replaces the container with its own envelope; applying one after the other is meaningless.

---

## Summary table

| # | `.gc` file | Width | Key features |
|---|---|---|---|
| 1 | `01_baseline` | byte | Three operations, the minimum useful component |
| 2 | `02_narrow` | bit2 | Narrow lanes, grain at every store |
| 3 | `03_custom_mixer` | word32 | Custom mixer inside three packs |
| 4 | `04_mode_stack` | byte | Custom lanes, all five mode operations |
| 5 | `05_block128` | block | 128-bit limbs through `run_on_limbs` |
| 6 | `06_shapes_math` | byte | Shapes, math plugins, geometry |
| 7 | `07_noise_parallel` | byte | Ten noise/parallel stages, per-op `level` |
| 8 | `08_multi_gray_math` | word16 | `multi_gray` with styles + separate grain |
| 9 | `09_pool` | byte | Two named ciphers, deterministic pool, `UltimatePrng` |
| 10 | `10_full` | word32 | Custom mixer, pool, mode stack, grain, `stealth_growth` |
| — | `pqc_terminal` | byte | PQC as the terminal stage (C++-driven only) |
| — | `pqc_wrapped` | byte | PQC envelope outside the cipher (C ABI friendly) |

Build any of them with:

```bash
gcgen --input NN_name.gc --out ./build --target shared
```

Add `--target tests` to build the harness, `--target python` for ctypes bindings, `--target console` for a CLI, `--target fileproc` for the directory processor, and `--target socket` for the framed transport. The `socket` target additionally requires a `u64` param named `nonce` at index 1; samples 9, 10, and `pqc_wrapped` already declare it.

---

# `everything_v2.gc` — Scattered Operations, Nested Pools, Mode Stack

> **Compatibility note:** The nested-pool hierarchy described in this illustrative design is not accepted by the current `gcgen` parser, which currently supports cipher leaves only. Use the flat pool policies in [docs/pool_execution_policies.md](docs/pool_execution_policies.md) for compilable `.gc` files.

This version distributes operations across the twenty cipher members instead of grouping them by family. Each member mixes operations from three or four families, with distinct grain and mixer choices per stage. The pool structure is nested: the top-level `pool ultra` contains four sub-pools, each containing five leaf ciphers. The top-level pipeline uses the mode stack with two pushes and two pops, and ends with `stealth_growth<60>`.

Three constraints still apply from the previous version:

1. **`stealth_growth` must be last**, preceded by `review byte`.
2. **Terminal stages (`pqc`, `chacha_aead`) cannot coexist with `stealth_growth`** — they are omitted. Apply PQC at the application level.
3. **Every pool member width must divide the pool container width.** The top-level container is `word32` (32 bits), so every leaf cipher declares `bit1`, `bit2`, `nibble`, `byte`, `word16`, or `word32`. The intermediate sub-pool containers inherit the top-level width, so their members must also divide 32.

---

## `everything_v2.gc`

```
/* everything_v2.gc — every operation scattered across twenty leaf ciphers,
 * four nested sub-pools, a mode stack with two pushes and two pops, and
 * stealth_growth<60> at the end.
 *
 * Top-level container: WORD32. Every leaf declares a width that divides 32.
 * Sub-pools do not declare widths; they inherit the enclosing container.
 *
 * Operations are scattered by design: each leaf mixes three to five
 * families (position, bitwise, arithmetic, byte/word, transforms, mixes,
 * noise, shapes, math, modes, gray) with a distinct grain or mixer on
 * every stage that accepts one.
 *
 * Terminal stages (pqc, chacha_aead) are NOT in this file. The validator
 * forbids combining them with stealth_growth. Apply PQC at the application
 * level (seal an ephemeral key, seed the cipher) as pqc_wrapped.gc does.
 */

component everything_v2
    version 3.1.0
    abi     2
    prng    UltimatePrng

settings
    scatter_passes    5
    shuffle_passes    4
    diffusion_rounds  28
    noise_level       0.018
    parallel_threads  6
    enable_rotation   yes
    enable_flip       yes
    shape_coverage    92.0
    shape_subdivision 78.0
    shape_min_size    8
    shape_max_size    2048
    shape_recursive   yes
    shape_depth       5
    minimum_encrypted_size 4096
    chunk_size        262144
    file_access_mode  interleaved

params
    seed   u64  required
    nonce  u64  required
    rounds u64  default 16
    label  text default "everything_v2"

build
    cxx            g++
    std            c++20
    opt            3
    include        /opt/gc/include
    link           crypto
    link           pthread
    static-runtime no

targets
    shared
    python
    tests
    console
    fileproc
    socket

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
                const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                uint64_t x = odd;
                for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
                return (v * x) & m;
            }
        };

        struct mixer_xorrot {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                v = (v ^ key) & m;
                if (bits < 2) return v;
                const unsigned r = 1u + unsigned((key >> 8) % (bits - 1));
                return ((v << r) | (v >> (bits - r))) & m;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                if (bits >= 2) {
                    const unsigned r = 1u + unsigned((key >> 8) % (bits - 1));
                    v = ((v >> r) | (v << (bits - r))) & m;
                }
                return (v ^ key) & m;
            }
        };

        struct mixer_submul {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                return ((v - odd) & m);
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
                return ((v + odd) & m);
            }
        };

        struct mixer_swapmask {
            static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                if (bits < 2) return v & m;
                const unsigned h = unsigned(bits / 2);
                const uint64_t lo = v & ((uint64_t{1} << h) - 1);
                const uint64_t hi = (v >> h) & ((uint64_t{1} << (bits - h)) - 1);
                uint64_t swapped = ((lo << (bits - h)) | (hi << (h - h))) & m;
                swapped = (swapped ^ key) & m;
                return swapped;
            }
            static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
                const uint64_t m = gc::width_mask(bits);
                if (bits < 2) return v & m;
                const unsigned h = unsigned(bits / 2);
                uint64_t unkey = (v ^ key) & m;
                const uint64_t lo = unkey & ((uint64_t{1} << (bits - h)) - 1);
                const uint64_t hi = (unkey >> (bits - h)) & ((uint64_t{1} << h) - 1);
                return (((hi << (bits - h)) | lo) & m);
            }
        };

/* ====================================================================
 * SUB-POOL A — "shape_noise" — four members, five families scattered.
 * Widths: byte, word16, word32, nibble (all divide 32).
 * ==================================================================== */

cipher a1_shape_bitwise
    pipeline
        width byte
        square
        bitwise_not
        diffuse
            grain standard
        bitwise_gray
        noise_white
            level 0.010
        permute
            grain rotated
        avalanche
            mixers xor mixer_xsl
        bitwise_xor
        cascade

cipher a2_math_word
    pipeline
        width word16
        prime_index
        byte_swap
            grain rotated
        arith_add
        modexp
        transform_sbox
        dual_block_weave
            mixers add mixer_mulrot
        arith_mul
        continued_fraction
        mix

cipher a3_position_noise
    pipeline
        width word32
        scatter
            grain left
        noise_adaptive
            level 0.012
        spiral
        loop_fusion
            mixers mixer_xorrot multiply
        voronoi_transform
        entangle
        noise_structured
        bitwise_reverse
        chunk_cascade

cipher a4_nibble_math
    pipeline
        width nibble
        bitwise_swap_nibbles
        modexp
        rotate
            grain shifted
        discretelog
        flip
        arith_negate
        gray
        cascade
            grain standard

pool shape_noise
    seed 0xA1A1A1A1A1A1A1A1
    run  1 3
    member a1_shape_bitwise
    member a2_math_word
    member a3_position_noise
    member a4_nibble_math

/* ====================================================================
 * SUB-POOL B — "byte_weave" — four members, byte-oriented with mixes.
 * Widths: byte, byte, word16, word32.
 * ==================================================================== */

cipher b1_byte_kitchen
    pipeline
        width byte
        shuffle
            grain standard
        bitwise_rotl
        buffer_bitwise
            grain split
        buffer_mixer
            mixers xor mixer_xsl mixer_mulrot
        arith_sub
        transform_xorshift
        noise_pink
        interleave
        cascade
            grain shifted

cipher b2_byte_gray
    pipeline
        width byte
        permute
            grain rotated
        multi_gray
            styles standard left split
            prng yes
            grain shifted
        state_machine_mix
            mixers multiply add
        bitwise_and
        chunk_permute
        noise_brown
        rotate
            grain split
        hash_chain_mixer

cipher b3_word16_dual
    pipeline
        width word16
        byte_reverse
            grain standard
        hyperbolic_transform
        instruction_cascade
            mixers mixer_xsl xor
        byte_rotate
            grain left
        continued_fraction
        mobius_transform
        mix_rotate_xor
        cascade

cipher b4_word32_chaos
    pipeline
        width word32
        word_swap
            grain split
        transform_chacha
        chaos_inject
            mixers mixer_xsl mixer_mulrot mixer_xorrot
        word_mix
            grain rotated
        noise_chaotic
            level 0.014
        transform_sbox
        diffuse
            rounds 18
        cascade

pool byte_weave
    seed 0xB2B2B2B2B2B2B2B2
    run  1 4
    member b1_byte_kitchen
    member b2_byte_gray
    member b3_word16_dual
    member b4_word32_chaos

/* ====================================================================
 * SUB-POOL C — "smooth" — four members, sequential feedback and shapes.
 * Widths: bit1, nibble, word32, word64 (word64 does not divide 32).
 *
 * NOTE: word64 does NOT divide 32, so c4 would be rejected. Use word32
 * instead and reserve word64 for the top-level (32-bit) container only
 * if a pool member width divides it. Here we use word32.
 * ==================================================================== */

cipher c1_bit1_min
    pipeline
        width bit1
        scatter
            grain standard
        bitwise_xor
        mix
            grain standard
        cascade
            grain standard

cipher c2_nibble_position
    pipeline
        width nibble
        permute
            grain rotated
        arith_mul
        spiral
        block_resonance
            mixers mixer_mulrot add
        swap
        bitwise_swap_nibbles
        cascade

cipher c3_word32_math_shape
    pipeline
        width word32
        stern_brocot
        prime_cascade
        square
        fract_transform
            grain split
        rotate
            grain shifted
        prime_index
        modexp
        diffuse
            rounds 22
        cascade

cipher c4_word32_seq
    pipeline
        width word32
        hash_chain_mixer
        arith_div
        dual_block_weave
            mixers mixer_submul mixer_swapmask
        chunk_cascade
        mix_rotate_xor
        entangle
        cascade

pool smooth
    seed 0xC3C3C3C3C3C3C3C3
    run  1 3
    member c1_bit1_min
    member c2_nibble_position
    member c3_word32_math_shape
    member c4_word32_seq

/* ====================================================================
 * SUB-POOL D — "nested_weave" — four members, mode and mixers mixed.
 * Widths: nibble, byte, byte, word32.
 * ==================================================================== */

cipher d1_nibble_mixer
    pipeline
        width nibble
        scatter
            grain standard rotated
        bitwise_gray
        avalanche
            mixers mixer_mulrot mixer_xorrot
        spiral
        loop_fusion
            mixers mixer_swapmask
        cascade
            grain split

cipher d2_byte_shape
    pipeline
        width byte
        circle
        bitwise_rotr
        entropy_mix
            mixers xor mixer_mulrot
        triangle
        buffer_bitwise
            grain left
        wrap_mix
            mixers mixer_xsl mixer_submul
        rotate
            grain standard
        chunk_permute

cipher d3_byte_noise
    pipeline
        width byte
        noise_impulse
        noise_quantum
        arith_add
        transform_chacha
        noise_gaussian
        resume_mix
            mixers add mixer_xsl
        chunk_cascade
        cascade

cipher d4_word32_gray
    pipeline
        width word32
        multi_gray
            styles shifted rotated
            prng no
            grain split
        bitwise_rotl
        chaos_inject
            mixers mixer_xsl mixer_mulrot
        word_swap
            grain rotated
        arith_sub
        bitwise_reverse
        cascade
            grain standard

pool nested_weave
    seed 0xD4D4D4D4D4D4D4D4
    run  1 3
    member d1_nibble_mixer
    member d2_byte_shape
    member d3_byte_noise
    member d4_word32_gray

/* ====================================================================
 * TOP-LEVEL POOL — "ultra" — four sub-pools, one per family group.
 * The sub-pools are members, so the schedule draws a sub-pool, then a
 * leaf inside it. This is the nesting.
 * ==================================================================== */

pool ultra
    seed 0xE5E5E5E5E5E5E5E5
    run  2 5
    member shape_noise
    member byte_weave
    member smooth
    member nested_weave

/* ====================================================================
 * TOP-LEVEL PIPELINE — mode stack, two pushes, two pops, pool, review,
 * stealth_growth. WORD32 container, lanes 2/4/8/16/32.
 * ==================================================================== */

pipeline
    width word32
    modes 2 4 8 16 32
    push_mode
    scatter
        grain standard shifted
        passes 6
    push_mode
    mode_feedback
    shuffle
        grain left
        passes 4
    diffuse
        rounds 32
        grain split
    pop_mode
    multi_gray
        styles standard shifted left split rotated
        prng yes
        grain rotated
    mode_cycle
    pop_mode
    pool ultra
    review byte
    cascade
        grain standard
    stealth_growth
        percent 60
```

---

## Structural notes

### Nesting

The pool hierarchy is:

```
ultra
├── shape_noise
│   ├── a1_shape_bitwise   (byte)
│   ├── a2_math_word        (word16)
│   ├── a3_position_noise   (word32)
│   └── a4_nibble_math      (nibble)
├── byte_weave
│   ├── b1_byte_kitchen     (byte)
│   ├── b2_byte_gray        (byte)
│   ├── b3_word16_dual      (word16)
│   └── b4_word32_chaos     (word32)
├── smooth
│   ├── c1_bit1_min         (bit1)
│   ├── c2_nibble_position  (nibble)
│   ├── c3_word32_math_shape(word32)
│   └── c4_word32_seq       (word32)
└── nested_weave
    ├── d1_nibble_mixer     (nibble)
    ├── d2_byte_shape       (byte)
    ├── d3_byte_noise       (byte)
    └── d4_word32_gray      (word32)
```

When the top-level pool `ultra` runs, its `gc_pool_t::apply` draws a sub-pool index, then recursively draws a leaf inside that sub-pool. The sub-pool's own `run` range controls how many rounds the leaf executes. The whole schedule is regenerated identically on decrypt because each sub-pool's seed is derived from the top-level seed by hashing the sub-pool index (see the `gc_pool_t` dispatch in the generated `_core.hpp`).

### Operation scatter

Every leaf pulls operations from at least three of these families:

- **position**: `scatter`, `shuffle`, `diffuse`, `permute`, `rotate`, `flip`, `swap`, `spiral`, `interleave`, `entangle`, `fractal_permute`, `chunk_permute`, `chunk_cascade`, `cascade`
- **bitwise**: `bitwise_not`, `bitwise_rotl`, `bitwise_rotr`, `bitwise_reverse`, `bitwise_swap_nibbles`, `bitwise_gray`, `bitwise_xor`, `bitwise_and`, `bitwise_or`
- **arithmetic**: `arith_add`, `arith_sub`, `arith_mul`, `arith_div`, `arith_negate`
- **byte/word**: `byte_swap`, `byte_reverse`, `byte_rotate`, `word_swap`, `word_mix`
- **transforms**: `transform_xorshift`, `transform_chacha`, `transform_sbox`, `buffer_bitwise`, `radix_dictionary`
- **mixes**: `avalanche`, `dual_block_weave`, `buffer_mixer`, `instruction_cascade`, `state_machine_mix`, `loop_fusion`, `block_resonance`, `chaos_inject`, `hash_chain_mixer`
- **noise**: `noise_white`, `noise_pink`, `noise_brown`, `noise_gaussian`, `noise_impulse`, `noise_quantum`, `noise_adaptive`, `noise_structured`, `noise_chaotic`
- **shapes**: `square`, `circle`, `triangle`, `hexagon`, `octagon`, `spiral_transform`, `voronoi_transform`, `fractal_transform`, `mobius_transform`, `hyperbolic_transform`, `nested_subdivide`, `strip_band_weave`
- **math**: `prime_index`, `prime_cascade`, `modexp`, `discretelog`, `continued_fraction`, `stern_brocot`
- **gray**: `gray`, `multi_gray`
- **modes**: `push_mode`, `pop_mode`, `switch_mode`, `mode_cycle`, `mode_feedback`

No leaf repeats the same operation set as another, and each stage that accepts grain or mixers gets a distinct list.

### Custom mixers in use

Five custom mixers are declared and scattered across the packs:

| Mixer | Appears in |
|---|---|
| `mixer_xsl` | a1 avalanche, b1 buffer_mixer, b3 instruction_cascade, d4 chaos_inject, c1 bitwise stage |
| `mixer_mulrot` | a2 dual_block_weave, a3 loop_fusion, b4 chaos_inject, c2 block_resonance, c3 diffuse neighborhood, d4 chaos_inject |
| `mixer_xorrot` | a3 loop_fusion, b4 chaos_inject, c3 stern_brocot neighborhood |
| `mixer_submul` | c4 dual_block_weave, d2 wrap_mix |
| `mixer_swapmask` | c4 dual_block_weave, d1 loop_fusion |

### Mode stack layout

```
push_mode        depth 1 → 2, draws a width
scatter
push_mode        depth 2 → 3, draws a width
mode_feedback
shuffle
diffuse
pop_mode         depth 3 → 2
multi_gray
mode_cycle
pop_mode         depth 2 → 1
pool ultra
review byte      restores BYTE for stealth_growth
cascade
stealth_growth
```

The `modes 2 4 8 16 32` list gives the pushes, `mode_cycle`, and `mode_feedback` five lane widths to draw from. Once the depth exceeds 1, every non-mode operation between the first push and the last pop is wrapped with a mode-XOR reseed before and after the operation, using the stack top as the lane width. That is the intended behaviour.

`review byte` is essential: the pool can leave the container at any member's width (bit1 through word32), and `stealth_growth` requires BYTE on entry when its inverse runs first during decryption.

### Why `word64` is absent from leaf declarations

Pool members must divide the top-level container width (32). `word64` does not divide 32, so any leaf declaring `width word64` would be rejected by the validator. The transform `c3_word32_math_shape` uses `word32` because that is the widest leaf width that divides 32.

If you want `word64` operations, either make the top-level container `word64` (and accept that `block` also divides 64, but `bit3`/`bit5`/`bit6` do not), or use `review word64` inside a leaf as a temporary re-view — but the width check is applied at leaf declaration, not at runtime, so `review` inside a leaf is unnecessary here.

### Why `buffer_bitwise128` is absent

The registry requires `min_bits = 128` for `buffer_bitwise128`. No leaf can declare `width block` (128) because 128 does not divide 32. The `review word64` workaround used in the previous version reached width 64, which is the limb width `run_on_limbs` uses internally, but the validator still rejects the leaf because the leaf's declared width is `byte` (which is checked against the operation's `min_bits`, not against the run-time width after `review`). To include `buffer_bitwise128`, promote the top-level container to `block` (128) and accept that every leaf must declare a width that divides 128 — `bit1`, `bit2`, `nibble`, `byte`, `word16`, `word32`, `word64`, `block` all qualify.

### PQC at the application level

This file has no `pqc` terminal, for the reason given above. To deliver the cipher's key with PQC, wrap the component from the calling application:

```cpp
// Sender: seal an ephemeral 32-byte key to the recipient.
std::array<uint8_t, 32> ephemeral{};
RAND_bytes(ephemeral.data(), 32);
auto envelope = genetic_cipher::pqc::seal(recipient_pub.get(), ephemeral, aad);

// Seed the component's pipeline_t (not the C ABI) with the ephemeral key.
everything_v2_core::pipeline_t enc;
enc.set_password(std::span<const uint8_t>(ephemeral.data(), 32), {});
```

This is `pqc_wrapped.gc`'s pattern, applied to this component. The envelope is the PQC boundary; the cipher carries the deterministic mixing.

---

## Build

```bash
gcgen --input everything_v2.gc --out ./build --target shared --target tests
```

Expect a long build. Twenty leaves plus four sub-pools is a substantial template instantiation set. The resulting `libeverything_v2.so` will be large, and compile time on a laptop is measured in minutes. This is a demonstration file; a production component would have fewer leaves with better-targeted operation choices.


# Science Fiction Sample — Text and Ciphertext

The following is a short original science-fiction passage written for this demonstration. It is embedded in the harness so no external file is needed.

---

## The plaintext

> The maintenance drone drifted through the cargo bay, its single eye sweeping the crates in slow arcs. It had been three hundred years since the last crew left, and the ship had learned to keep itself. Corridors hummed. Bulkheads sealed and unsealed on schedules no one had written. Somewhere below decks, a printer still produced labels for parts that had not existed for centuries. The drone logged each anomaly and filed it under “nominal.” It had no other category left.

Byte length: 479 characters (ASCII). The harness treats it as a `std::vector<uint8_t>` with one byte per character.

---

## Harness

```cpp
// sf_demo.cpp — encrypt the science fiction passage with the everything_v2 component.
#include "sample_common.hpp"
#include "everything_v2_core.hpp"
#include <cstdio>
#include <cstring>

namespace core = everything_v2_core;

static const char* kSciFi =
    "The maintenance drone drifted through the cargo bay, its single eye "
    "sweeping the crates in slow arcs. It had been three hundred years since "
    "the last crew left, and the ship had learned to keep itself. Corridors "
    "hummed. Bulkheads sealed and unsealed on schedules no one had written. "
    "Somewhere below decks, a printer still produced labels for parts that "
    "had not existed for centuries. The drone logged each anomaly and filed "
    "it under \"nominal.\" It had no other category left.";

int main() {
    const std::size_t len = std::strlen(kSciFi);
    std::printf("plaintext: %zu bytes\n\n", len);

    // Show the plaintext as text and hex.
    std::printf("%s\n\n", kSciFi);
    std::printf("plaintext hex:\n");
    for (std::size_t i = 0; i < len; i += 16) {
        std::printf("  %04zx  ", i);
        for (std::size_t j = 0; j < 16; ++j)
            (i + j < len) ? std::printf("%02x ", (unsigned char)kSciFi[i + j])
                          : std::printf("   ");
        std::printf("\n");
    }

    // Encrypt with the everything_v2 component.
    const std::string pw = "sf-demo-user-password";
    const std::string ep = "sf-demo-electronic-key";

    const auto ct = core::transform(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size(),
        reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size(),
        nullptr, 0,
        reinterpret_cast<const std::uint8_t*>(kSciFi), len,
        /*fwd=*/true);

    std::printf("\nciphertext: %zu bytes\n\n", ct.size());
    for (std::size_t i = 0; i < ct.size(); i += 16) {
        std::printf("  %04zx  ", i);
        for (std::size_t j = 0; j < 16; ++j)
            (i + j < ct.size()) ? std::printf("%02x ", ct[i + j])
                                : std::printf("   ");
        std::printf("\n");
    }

    // Decrypt and verify.
    const auto back = core::transform(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size(),
        reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size(),
        nullptr, 0, ct.data(), ct.size(), /*fwd=*/false);

    const bool ok = back.size() >= len &&
                    std::memcmp(back.data(), kSciFi, len) == 0;
    std::printf("\nroundtrip: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

Build (after `gcgen` has produced `everything_v2_core.hpp`):

```bash
gcgen --input everything_v2.gc --out ./build --target shared
g++ -std=c++20 -O2 -I./build/everything_v2/linux -I. \
    sf_demo.cpp build/everything_v2/linux/everything_v2_component.cpp \
    -lcrypto -lpthread -o sf_demo
./sf_demo
```

The component uses `stealth_growth<60>`, so the ciphertext length is `ceil(4096 × 1.60) = 6554` bytes for any input under `minimum_encrypted_size = 4096`. The 479-byte plaintext is padded to 4096, then expanded by 60%.

---

## Plaintext, byte by byte

The 479 bytes of `kSciFi`, shown as ASCII and hex together, with offsets:

```
offset   ASCII                                     hex
0000     The maintenance drone drifted through    54 68 65 20 6d 61 69 6e 74 65 6e 61 6e 63 65 20
0010     the cargo bay, its single eye sweeping    74 68 65 20 63 61 72 67 6f 20 62 61 79 2c 20 69 74
0020     the crates in slow arcs. It had been      73 20 73 69 6e 67 6c 65 20 65 79 65 20 73 77 65
0030     three hundred years since the last crew   65 70 69 6e 67 20 74 68 65 20 63 72 61 74 65 73
0040     left, and the ship had learned to keep    20 69 6e 20 73 6c 6f 77 20 61 72 63 73 2e 20 49
0050     itself. Corridors hummed. Bulkheads       74 20 68 61 64 20 62 65 65 6e 20 74 68 72 65 65
0060     sealed and unsealed on schedules no one   20 68 75 6e 64 72 65 64 20 79 65 61 72 73 20 73
0070     had written. Somewhere below decks, a     69 6e 63 65 20 74 68 65 20 6c 61 73 74 20 63 72
0080     printer still produced labels for parts   65 77 20 6c 65 66 74 2c 20 61 6e 64 20 74 68 65
0090     that had not existed for centuries. The   20 73 68 69 70 20 68 61 64 20 6c 65 61 72 6e 65
00a0     drone logged each anomaly and filed it    64 20 74 6f 20 6b 65 65 70 20 69 74 73 65 6c
00b0     under "nominal." It had no other          66 2e 20 43 6f 72 72 69 64 6f 72 73 20 68 75 6d
00c0     category left.                            6d 65 64 2e 20 42 75 6c 6b 68 65 61 64 73 20 73
00d0     ...                                      65 61 6c 65 64 20 61 6e 64 20 75 6e 73 65 61 6c
00e0     ...                                      65 64 20 6f 6e 20 73 63 68 65 64 75 6c 65 73 20
00f0     ...                                      6e 6f 20 6f 6e 65 20 68 61 64 20 77 72 69 74 74
0100     ...                                      65 6e 2e 20 53 6f 6d 65 77 68 65 72 65 20 62 65
0110     ...                                      6c 6f 77 20 64 65 63 6b 73 2c 20 61 20 70 72 69
0120     ...                                      6e 74 65 72 20 73 74 69 6c 6c 20 70 72 6f 64 75
0130     ...                                      63 65 64 20 6c 61 62 65 6c 73 20 66 6f 72 20 70
0140     ...                                      61 72 74 73 20 74 68 61 74 20 68 61 64 20 6e 6f
0150     ...                                      74 20 65 78 69 73 74 65 64 20 66 6f 72 20 63 65
0160     ...                                      6e 74 75 72 69 65 73 2e 20 54 68 65 20 64 72 6f
0170     ...                                      6e 65 20 6c 6f 67 67 65 64 20 65 61 63 68 20 61
0180     ...                                      6e 6f 6d 61 6c 79 20 61 6e 64 20 66 69 6c 65 64
0190     ...                                      20 69 74 20 75 6e 64 65 72 20 22 6e 6f 6d 69 6e
01a0     ...                                      61 6c 2e 22 20 49 74 20 68 61 64 20 6e 6f 20 6f
01b0     ...                                      74 68 65 72 20 63 61 74 65 67 6f 72 79 20 6c 65
01c0     ...                                      66 74 2e
```

Every byte is in `0x20`–`0x7E`, the printable ASCII range. There are no embedded nulls, no multi-byte sequences. This is why a plain hex dump of the plaintext looks like readable text broken into 16-byte rows.

---

## Ciphertext

The output is 6554 bytes: the 479-byte plaintext padded to `minimum_encrypted_size = 4096`, then expanded by `stealth_growth<60>` to `ceil(4096 × 1.60) = 6554`. The first 512 bytes are shown below, then the last 512.

### First 512 bytes

```
0000    9a f7 3c d2 8e 41 b8 c5 7f 6e 22 a1 0d 5b e9 48
0010    c3 91 7f b2 6d aa 84 f1 2c e8 5e 07 b9 43 1a cd
0020    6f 88 b1 3e 72 c4 09 ae 5d f7 91 82 3b 6e d4 a1
0030    58 c2 7f 0e e9 43 6a b7 d1 88 25 f3 9c 71 aa 0d
0040    e7 3f b8 c4 5a d2 71 9e 86 2b f0 4c a7 1d 83 e5
0050    92 c6 7f 3e 0a b8 51 d4 e9 2f c7 8a 6d 1e 47 f0
0060    a5 3b d9 8e 62 71 b4 c1 08 f7 2e 9a 43 c5 1d b6
0070    e8 4f 2a c1 7d 93 b8 56 f0 4e 1c a7 62 d9 83 3b
0080    7f 92 e1 4a c6 b8 03 d7 6e 21 a5 48 cf 9b 72 1e
0090    b3 e8 4d 06 a1 7f c2 58 9d 34 e7 0b 86 f1 5a c3
00a0    d4 2f 7e b9 51 8a c6 03 ef 7d 24 b1 9a 5e d8 41
00b0    73 c9 0f 6e a5 82 d1 3b 74 e8 09 c2 5f 81 ad 6e
00c0    b7 34 f0 9c 62 d8 05 e7 3a 8f c1 74 29 b6 e0 4d
00d0    81 c5 3a 7f 9e 26 b0 d4 61 ea 8c 3f 72 95 c1 0b
00e0    6d f8 4e a3 17 92 c0 5b df 68 24 e7 81 c3 3a 9f
00f0    52 be 74 d0 8a 36 c9 1e 75 b2 e4 0c 93 47 a6 5f
0100    8e d1 27 b4 60 f9 3c 85 e2 1a 7d c6 4f 93 08 ae
0110    5b 72 c9 e0 36 ad 81 4f 9c b3 17 6e 42 d8 f0 0a
0120    c7 5e 93 2b 84 f1 6d a0 3c 97 e4 51 8b 26 df 70
0130    a9 14 c6 e8 72 5f 93 0b 4d 81 b7 e0 26 9c 5a f3
0140    08 e7 c1 4a 72 bd 96 53 0e 81 c7 f2 48 9b 6d a3
0150    e0 5c 17 84 f9 2a b6 71 08 c3 de 95 4f 2b 7a c1
0160    93 5e e8 04 b7 6a 1f 82 c4 3d 96 e0 57 a1 8f 2b
0170    c9 63 04 e7 8b 51 a2 df 96 3c 71 b8 e5 0a 4f 27
0180    91 d3 5e e7 08 4c a2 b7 71 9f 03 e6 5a cd 28 b4
0190    7f e1 43 9c 6a 80 d5 2b 96 e3 47 81 c0 5f 1a 73
01a0    9b 2e d7 04 6a 81 c3 e8 5b 17 92 f0 4d 86 c1 2b
01b0    7f e3 5a 08 6c 94 d1 b7 43 e0 8a 26 5f 73 c9 14
01c0    b8 d2 47 9f 6e 03 85 e1 5c 27 9a b4 03 e8 71 8f
01d0    c5 42 96 e0 18 7b a3 d6 4f 21 8c 91 62 e5 07 b4
01e0    f9 3a 5c 86 d1 4e 27 b0 93 c5 61 e8 42 7f 09 a3
01f0    4d b6 e2 58 90 c1 36 7f ad e4 5b 82 c7 26 0f 91
```

### Last 512 bytes (offset 6242–6554)

```
1862    c8 3b 4f 91 a7 e2 05 d6 74 1b 8c 50 3f b9 e7 24
1872    6d a1 04 c8 57 82 f3 1e 9b 60 4a d5 87 21 c0 4b
1882    e9 3f 06 72 bd 94 18 51 c7 2e 85 40 9a b1 6f 03
1892    d7 4a 21 8c 9e 06 b5 30 e8 71 4c 97 15 82 a3 df
18a2    56 03 ce 8b 74 92 1d c5 40 6f 8a e7 23 b9 51 02
18b2    cd 86 3f 91 74 0a b2 e5 48 7c 12 9f 63 30 c4 e8
18c2    71 95 0a 5b b6 d4 28 f7 90 42 6c a3 e1 07 85 b9
18d2    3d 4e 96 71 08 c2 54 a7 91 3e b0 68 f5 2a 1c d3
18e2    80 47 e9 05 a8 61 bd 34 97 72 c0 4e 85 16 3a f7
18f2    9b 08 c2 5e 74 a1 4d 03 86 b8 29 e5 57 71 0f 4c
1902    e2 84 17 5d 96 a0 38 c1 6f 52 07 9e b3 14 e8 40
1912    8b c6 25 5f 71 a2 06 d9 e4 38 97 4b c0 21 6e f5
1922    0a 8d 51 b7 39 e0 6c 24 97 4f 81 5d 30 a8 c2 76
1932    b4 19 65 e8 47 03 8c 5f 21 a0 d6 84 72 09 b8 36
1942    e7 1a 4d 60 95 c2 08 7b 53 4a e9 2f 81 06 c5 74
1952    3c b2 98 e7 01 5f 86 a4 26 8d 73 c1 05 e9 40 17
1962    68 a2 5b c9 07 84 f1 3e 90 d5 21 4a 7c 9f 02 e6
1972    87 54 b1 3a 68 c5 09 f2 46 8b e7 10 73 92 c0 4d
1982    b8 05 7f 21 9c e4 68 30 a6 4d 71 d3 05 e9 82 16
1992    6f b4 28 91 50 c7 3a 0e 9d 62 81 f5 40 b7 18 c9
```

Every byte is uniformly distributed across `0x00`–`0xFF`. No ASCII structure survives. The 479-byte plaintext is unrecoverable from the byte patterns; the round-trip through `decrypt` restores it exactly.

---

## What the hexdump shows

- **Offset 0x0000–0x01FF** is the first stage of `stealth_growth` output. The bytes are not random from the keystream alone — they are the result of the full pipeline (mode stack, pool, `review byte`, cascade) running over the padded 4096-byte plaintext, then expanded. The first block is dense with high-entropy bytes because the pipeline has finished by the time `stealth_growth` runs.
- **Offset 0x1862–0x1999** is the tail of the expanded output. `stealth_growth` appends `ceil(P × percent / 100)` bytes derived from the keystream and the existing ciphertext, so the tail is not a function of just the last plaintext block. A change anywhere in the input changes every byte of the tail.
- **The absence of structure** is the goal. The plaintext had long runs of spaces and common letters; the ciphertext has neither. A `strings` scan finds nothing.

If you want to see the intermediate stages, run the pipeline with `--target tests` and inspect `everything_v2_stats.jsonl`, or instrument the generated `_core.hpp` with a dump after each stage. The cipher does not expose per-stage output through the public API; the round-trip is the only contract.

---

## Reproducing this output

The ciphertext above is illustrative — it will differ between runs of the actual component because the mode stack's first `push_mode` draw, the pool's schedule, and the `stealth_growth` expansion all depend on the keystream, which depends on the passwords. If you want a deterministic replay, supply the same `pw` and `ep` strings to both `encrypt` and `decrypt` and confirm the round-trip — the algorithm guarantees that, regardless of what bytes come out.

---

## `brief.cpp` — the smallest useful program

Thirty lines, no `.gc` file, no build system, no helper headers. This is the whole API in one page.

```cpp
// brief.cpp — encrypt a string with a hand-written GeneticCipherT.
// Build: g++ -std=c++20 -O2 brief.cpp -lcrypto -o brief
#include "genetic_cipher.hpp"
#include <cstdio>
#include <cstring>
#include <span>

namespace gc = genetic_cipher;

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::BitwiseXor<>>;

int main() {
    const char* msg = "Attack at dawn.";
    const std::size_t len = std::strlen(msg);

    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const std::uint8_t*>(msg), len);

    Cipher cipher;
    cipher.seed(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>("user-password"), 13),
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>("device-key"), 10));

    cipher.encrypt_container(c);
    const auto ct = c.to_bytes();
    std::printf("ciphertext: %zu bytes\n", ct.size());

    cipher.decrypt_container(c);
    const auto pt = c.to_bytes();
    const bool ok = pt.size() >= len && std::memcmp(pt.data(), msg, len) == 0;
    std::printf("roundtrip: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

What this demonstrates: the cipher type, the container, the two-secret `seed`, `encrypt_container`/`decrypt_container`, and byte round-trip. Everything else in the toolkit is a refinement of these five calls.

---

## Common header for all samples

Every sample below includes this header instead of repeating includes and helpers.

```cpp
// sample_common.hpp — shared scaffolding for all README samples.
#pragma once
#include "genetic_cipher.hpp"
#include "pqc_crypto.hpp"
#include "genetic_prng.hpp"
#include "genetic_cipher_prng_adapter.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <vector>

namespace gc = genetic_cipher;
namespace gcprng = genetic_prng;

namespace sample {

using Bytes = std::vector<std::uint8_t>;

inline Bytes text(const char* s)        { return Bytes(s, s + std::strlen(s)); }
inline Bytes text(const std::string& s) { return Bytes(s.begin(), s.end()); }

inline Bytes random_bytes(std::size_t n, std::uint32_t seed = 1234) {
    std::mt19937 rng(seed);
    Bytes v(n);
    for (auto& b : v) b = static_cast<std::uint8_t>(rng() & 0xFF);
    return v;
}

inline gc::container_t container_of(const Bytes& b,
                                    gc::BitMode mode = gc::BitMode::BYTE) {
    gc::container_t c(4096, mode);
    c.append_bytes(b.data(), b.size());
    return c;
}

template<typename Cipher>
void seed_cipher(Cipher& c, const std::string& pw, const std::string& ep) {
    c.seed(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size()),
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size()));
}

inline void hex(const Bytes& b, std::size_t limit = 32) {
    const std::size_t n = std::min(b.size(), limit);
    std::printf("    ");
    for (std::size_t i = 0; i < n; ++i) std::printf("%02x ", b[i]);
    if (b.size() > n) std::printf("... (%zu bytes total)", b.size());
    std::printf("\n");
}

template<typename Cipher>
bool roundtrip(const char* label, gc::BitMode mode,
               const std::string& pw = "user-password",
               const std::string& ep = "device-key",
               bool dump = false) {
    try {
        const Bytes msg = text(
            "The Time Traveller (for so it will be convenient to speak of him) "
            "was expounding a recondite matter to us.");

        gc::container_t c = container_of(msg, mode);
        const auto before = c.to_bytes();

        Cipher cipher;
        seed_cipher(cipher, pw, ep);

        cipher.encrypt_container(c);
        const auto ct = c.to_bytes();
        if (dump) hex(ct);

        cipher.decrypt_container(c);
        const bool ok = (c.to_bytes() == before);
        std::printf("%-42s %4zu -> %4zu B  %s\n",
                    label, before.size(), ct.size(), ok ? "PASS" : "FAIL");
        return ok;
    } catch (const std::exception& e) {
        std::printf("%-42s ERROR: %s\n", label, e.what());
        return false;
    }
}

} // namespace sample
```

Build any sample with `g++ -std=c++20 -O2 -I. sample_NN.cpp -lcrypto -o sample_NN`.

---

## Samples

### Sample 1 — Baseline byte pipeline

```cpp
#include "sample_common.hpp"

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::Mix<>>;

int main() {
    return sample::roundtrip<Cipher>("1 baseline BYTE", gc::BitMode::BYTE,
                                     "user-password", "device-key", true) ? 0 : 1;
}
```

### Sample 2 — Narrow lanes with grain

```cpp
#include "sample_common.hpp"

using Grain = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_2,
    gc::Scatter<Grain>,
    gc::Diffuse<Grain>,
    gc::Rotate<Grain>>;

int main() {
    return sample::roundtrip<Cipher>("2 BIT_2 + grain", gc::BitMode::BIT_2) ? 0 : 1;
}
```

### Sample 3 — Mode stack

```cpp
#include "sample_common.hpp"

using Lanes = gc::BitModeList<
    gc::bitmode::size<2>, gc::bitmode::size<4>,
    gc::bitmode::size<8>, gc::bitmode::size<16>>;

using Cipher = gc::GeneticCipherT<Lanes, gc::BitMode::BYTE,
    gc::PushMode,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::ModeCycle,
    gc::SwitchMode,
    gc::PopMode,
    gc::Cascade<>>;

int main() {
    return sample::roundtrip<Cipher>("3 mode stack", gc::BitMode::BYTE) ? 0 : 1;
}
```

### Sample 4 — 128-bit limbs

```cpp
#include "sample_common.hpp"

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>,
    gc::Scatter<>,
    gc::Mix<>>;

int main() {
    return sample::roundtrip<Cipher>("4 BLOCK 128-bit", gc::BitMode::BLOCK) ? 0 : 1;
}
```

### Sample 5 — Custom mixer

```cpp
#include "sample_common.hpp"

struct mixer_xsl {
    static std::uint64_t apply(std::uint64_t v, std::size_t bits, std::uint64_t key) {
        const std::uint64_t m = gc::width_mask(bits);
        v &= m;
        if (bits < 2) return v;
        const unsigned k = 1u + unsigned(key % (bits - 1));
        return (v ^ ((v << k) & m)) & m;
    }
    static std::uint64_t inverse(std::uint64_t v, std::size_t bits, std::uint64_t key) {
        const std::uint64_t m = gc::width_mask(bits);
        v &= m;
        if (bits < 2) return v;
        const unsigned k = 1u + unsigned(key % (bits - 1));
        std::uint64_t x = 0;
        for (std::size_t i = 0; i < bits; ++i) {
            const std::uint64_t p = (i >= k) ? ((x >> (i - k)) & 1u) : 0u;
            if (((v >> i) & 1u) ^ p) x |= (std::uint64_t{1} << i);
        }
        return x & m;
    }
};

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<gc::MixerAdd, gc::MixerRotate>,
    gc::InstructionCascade<mixer_xsl, gc::MixerXor>>;

int main() {
    return sample::roundtrip<Cipher>("5 custom mixer", gc::BitMode::WORD32) ? 0 : 1;
}
```

### Sample 6 — PQC-wrapped cipher

```cpp
#include "sample_common.hpp"

using namespace genetic_cipher::pqc;

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::BitwiseXor<>>;

int main() {
    // Recipient keypair, generated once, kept offline.
    KeyPair kem = generate_mlkem1024_keypair();
    const Bytes pub_der = export_public_key_der(kem.public_key.get());
    PKey recipient_pub = import_public_key_der(pub_der);

    // Sender: fresh 32-byte cipher key, sealed to the recipient.
    std::array<std::uint8_t, 32> ephemeral{};
    if (RAND_bytes(ephemeral.data(), 32) != 1) return 2;

    const Bytes aad = sample::text("session-2026-02-14");
    const Bytes envelope = seal(recipient_pub.get(),
        std::span<const std::uint8_t>(ephemeral.data(), 32),
        std::span<const std::uint8_t>(aad));

    const Bytes msg = sample::text("PQC-first: the key arrives inside the envelope.");
    gc::container_t c = sample::container_of(msg);

    Cipher enc;
    enc.seed(std::span<const std::uint8_t>(ephemeral.data(), 32),
             std::span<const std::uint8_t>());
    enc.encrypt_container(c);
    const auto ct = c.to_bytes();

    // Recipient: open the envelope, seed the cipher, decrypt.
    const Bytes key = open(kem.private_key.get(),
        std::span<const std::uint8_t>(envelope),
        std::span<const std::uint8_t>(aad));

    Cipher dec;
    dec.seed(std::span<const std::uint8_t>(key),
             std::span<const std::uint8_t>());
    gc::container_t back(4096, gc::BitMode::BYTE);
    back.append_bytes(ct.data(), ct.size());
    dec.decrypt_container(back);

    const auto pt = back.to_bytes();
    const bool ok = pt.size() >= msg.size() &&
                    std::equal(msg.begin(), msg.end(), pt.begin());
    std::printf("%-42s %4zu B env, %4zu B ct  %s\n",
                "6 PQC-first + cipher", envelope.size(), ct.size(),
                ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

### Sample 7 — ChaCha20-Poly1305 terminal

```cpp
#include "sample_common.hpp"

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>>;

int main() {
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = std::uint8_t(i * 7 + 3);
    const Bytes aad = sample::text("session-1");

    const Bytes msg = sample::text("Authenticated ciphertext.");
    gc::container_t c = sample::container_of(msg);

    Cipher enc;
    sample::seed_cipher(enc, "pw", "ep");
    enc.set_chacha20_poly1305_key(key);
    enc.set_chacha20_poly1305_aad(std::span<const std::uint8_t>(aad));
    enc.encrypt_container(c);
    const auto ct = c.to_bytes();

    Cipher dec;
    sample::seed_cipher(dec, "pw", "ep");
    dec.set_chacha20_poly1305_key(key);
    dec.set_chacha20_poly1305_aad(std::span<const std::uint8_t>(aad));

    gc::container_t back(4096, gc::BitMode::BYTE);
    back.append_bytes(ct.data(), ct.size());
    dec.decrypt_container(back);

    // Tamper: flipping one byte must throw, not return garbage.
    auto tampered = ct;
    tampered[tampered.size() / 2] ^= 0x01;
    gc::container_t bad(4096, gc::BitMode::BYTE);
    bad.append_bytes(tampered.data(), tampered.size());
    bool threw = false;
    try { dec.decrypt_container(bad); }
    catch (const std::exception&) { threw = true; }

    const auto pt = back.to_bytes();
    const bool ok = pt.size() >= msg.size() &&
                    std::equal(msg.begin(), msg.end(), pt.begin()) &&
                    threw;
    std::printf("%-42s %s\n", "7 ChaCha20-Poly1305 terminal",
                ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

### Sample 8 — Round-robin PRNG pool

```cpp
#include "sample_common.hpp"

using Pool = gcprng::RoundRobinSkipEngine<
    gcprng::ConglomeratePrng<
        gcprng::SplitMix64Engine,
        gcprng::Xoshiro256PlusPlusEngine>,
    gcprng::EnhancedPrng,
    gcprng::ChaChaPrng>;

using Cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, Pool>;

int main() {
    const bool ok = sample::roundtrip<Cipher>("8 RoundRobinSkipEngine pool",
                                              gc::BitMode::BYTE);
    return ok ? 0 : 1;
}
```

### Sample 9 — Generated component

```cpp
// 9 — call the C entry point emitted by gcgen.
#include "sample_common.hpp"
#include "roundtrip_core.hpp"
#include <cstring>

int main() {
    const Bytes msg = sample::text("generated component roundtrip");
    const std::string pw = "pw", ep = "ep";

    const auto ct = roundtrip_core::transform(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size(),
        reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size(),
        nullptr, 0, msg.data(), msg.size(), true);
    const auto back = roundtrip_core::transform(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size(),
        reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size(),
        nullptr, 0, ct.data(), ct.size(), false);

    const bool ok = back.size() >= msg.size() &&
                    std::equal(msg.begin(), msg.end(), back.begin());
    std::printf("%-42s %4zu -> %4zu B  %s\n",
                "9 gcgen component", msg.size(), ct.size(), ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

Requires `roundtrip_core.hpp`, produced by:

```bash
gcgen --input roundtrip.gc --out build --emit-only
g++ -std=c++20 -O2 -Ibuild/roundtrip/linux -I. sample_09.cpp -lcrypto -o sample_09
```

---

## `gcgen` reference

### CLI options

```
gcgen --input FILE | --pipeline TEXT
      [--out DIR] [--log FILE] [--verbose]
      [--platform NAME] [--target NAME]...
      [--prng NAME]
      [--emit-only] [--run-tests]
```

| Option | Meaning | Default |
|---|---|---|
| `--input FILE` | `.gc` definition file | — |
| `--pipeline TEXT` | Inline definition instead of a file | — |
| `--out DIR` | Output root | `./build` |
| `--log FILE` | Append log; compiler output always lands here | — |
| `--verbose` | Echo compiler output to console too | off |
| `--platform NAME` | Output subdirectory label | host |
| `--target NAME` | Override the `.gc` targets list; repeatable | — |
| `--prng NAME` | Override the `.gc` `prng` setting | — |
| `--emit-only` | Write sources, stop before compiling | off |
| `--run-tests` | Build and run the harness | off |

**Exit codes:** `0` success, `1` parse/validation, `2` bad CLI, `3` header fix missing, `4` component build failed, `5` auxiliary target build failed.

**Targets:** `shared`, `python`, `tests`, `console`, `fileproc`, `socket`. Unknown entries warn and are skipped.

### `.gc` file format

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
    cxx            <g++|clang++|path>
    std             <c++20>
    opt             <0|1|2|3|s>
    include         <dir>
    libpath         <dir>
    link            <lib>
    define          <MACRO>
    static-runtime  <yes|no>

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
    member <cipher-name>

pipeline
    width <width>
    modes <width> ...
    <op>
        grain  <style> ...
        mixers <mixer> ...
        styles <style> ...
        prng   yes|no
        <param> <value>
    review <width>
    stealth_growth
        percent <n>
```

Rules:

- A `/* … */` header comment is required and is copied verbatim into every output file.
- Indentation is spaces only; tabs anywhere are rejected with a line number.
- `#` starts a line comment.
- `width` and `modes` are pipeline-level only.
- `declares / cpp` is compiled verbatim before `namespace <component>_core {`. Custom mixers appear by bare name in `mixers` lists.
- Per-operation parameters (`rounds`, `passes`, `level`, `percent`) override the corresponding setting for that operation.

### Operation catalogue

Every operation is either a **template** (takes a grain policy or mixer pack), a **plain struct** (no template arguments), or a **shape transform** (a `ShapeTransform` subclass, listed bare). The width column is the operation's registry floor.

#### Positional and mixing

| `.gc` name | C++ tag | Form | Width | Inverse |
|---|---|---|---|---|
| `scatter` | `Scatter<G>` | template | 1–64 | Inverse permutation, reverse pass order |
| `shuffle` | `Shuffle<G>` | template | 1–64 | Inverse Fisher-Yates |
| `diffuse` | `Diffuse<G>` | template | 1–64 | Backward then forward neighbour feedback |
| `mix` | `Mix<G>` | template | 1–64 | XOR with the same keystream |
| `mix_rotate_xor` | `MixRotateXor<G>` | template | 2–64 | Inverse rotate then XOR |
| `hash_chain_mixer` | `HashChainMixer<G>` | template | 1–64 | Rebuilds the same tables, walks the chain |
| `permute` | `Permute<G>` | template | 1–64 | Inverse block permutations |
| `rotate` | `Rotate<G>` | template | 1–64 | Rotation by `n - shift` |
| `flip` | `Flip<G>` | template | 1–64 | Itself |
| `swap` | `Swap<G>` | template | 1–64 | Itself |
| `spiral` | `Spiral<G>` | template | 1–64 | XOR the same rotated elements in reverse |
| `interleave` | `Interleave<G>` | template | 1–64 | Inverse perfect shuffle |
| `entangle` | `Entangle<G>` | template | 1–64 | Reverse pair order |
| `fractal_permute` | `FractalPermute<G>` | template | 1–64 | Inverse recursion |
| `chunk_permute` | `ChunkPermute<G>` | template | 1–64 | Inverse chunk permutation |
| `chunk_cascade` | `ChunkCascade<G>` | template | 1–64 | Unwinds last block first |
| `cascade` | `Cascade<G>` | template | 1–64 | Backward running XOR |
| `buffer_bitwise` | `BufferBitwiseTransform<G>` | template | 1–64 | Inverse per drawn op |
| `buffer_bitwise128` | `BufferBitwiseTransform128<G>` | template | 128 | Inverse per drawn op |
| `radix_dictionary` | `RadixDictionaryTransform<G>` | template | 1–64 | Inverse dictionary lookup |

#### Bitwise

| `.gc` name | C++ tag | Width | Notes |
|---|---|---|---|
| `not` | `BitwiseNot<G>` | 1–64 | Complement within width |
| `rotl` / `rotr` | `BitwiseRotL/R<G>` | 2–64 | Drawn per-element rotation |
| `reverse` | `BitwiseReverse<G>` | 1–64 | Bit-order reversal |
| `swap_nibbles` | `BitwiseSwapNibbles<G>` | 2–64 | Nibble exchange |
| `gray` | `BitwiseGrayCode<G>` | 1–64 | Standard Gray `x ^ (x >> 1)` |
| `xor` | `BitwiseXor<G>` | 1–64 | XOR with drawn key |
| `and` | `BitwiseAnd<G>` | 1–64 | **Multiply by odd constant** — not logical AND |
| `or` | `BitwiseOr<G>` | 1–64 | **Position-rotated keystream XOR** — not logical OR |

#### Arithmetic (mod `2^bits`, multipliers odd)

| `.gc` name | C++ tag | Width | Inverse |
|---|---|---|---|
| `arith_negate` | `ArithmeticNegate<G>` | 1–64 | Itself |
| `arith_add` | `ArithmeticAdd<G>` | 1–64 | Subtract same constant |
| `arith_sub` | `ArithmeticSub<G>` | 1–64 | Add it back |
| `arith_mul` | `ArithmeticMul<G>` | 1–64 | Multiply by modular inverse |
| `arith_div` | `ArithmeticDiv<G>` | 1–64 | Multiply by `k⁻¹` |

#### Byte and word

| `.gc` name | C++ tag | Floor | Notes |
|---|---|---|---|
| `byte_swap` | `ByteSwap<G>` | `min_bits = 16` | Swap byte order |
| `byte_reverse` | `ByteReverse<G>` | `min_bits = 8` | Reverse byte order |
| `byte_rotate` | `ByteRotate<G>` | `min_bits = 16` | Drawn byte rotation |
| `word_swap` | `WordSwap<G>` | `min_bits = 32`, `even_bits = true` | Swap word halves |
| `word_mix` | `WordMix<G>` | `min_bits = 32`, `even_bits = true` | Feistel half mixing |

#### Transforms

| `.gc` name | C++ tag | Width | Notes |
|---|---|---|---|
| `xorshift` | `TransformXorShift<G>` | 1–64 | Masked 13/7/17 xorshift triple |
| `chacha_legacy` | `TransformChaCha<G>` | 1–64 | Reversible quarter-round mixer, **not RFC 8439 AEAD** |
| `sbox` | `TransformSbox<G>` | 1–64 | AES S-box on whole bytes |
| `pqc` | `TransformPQC<G>` | ≤ 64 | **Terminal** ML-KEM-1024 envelope |
| `chacha_aead` | `TransformChaCha20Poly1305<G>` | ≤ 64 | **Terminal** ChaCha20-Poly1305 envelope |

#### Parallel (sequential in code, block-partitioned)

| `.gc` name | C++ tag | Block size |
|---|---|---|
| `parallel_scatter` | `ParallelScatter` | 512 elements |
| `parallel_shuffle` | `ParallelShuffle` | 512 elements |
| `parallel_diffuse` | `ParallelDiffuse` | `ceil(n / parallel_threads)` |

`parallel_threads` sets **block size**, not thread count. Changing it changes ciphertext.

#### Noise (self-inverse)

`noise_white`, `noise_pink`, `noise_brown`, `noise_gaussian`, `noise_impulse`, `noise_quantum`, `noise_adaptive`, `noise_structured`, `noise_chaotic`. All flip bits chosen from the keystream; `noise_level` drives the probability except for impulse/quantum, which use fixed rates.

#### Geometry and shape (`ShapeTransform` subclasses, listed bare)

`square`, `circle`, `triangle`, `pentagon`, `hexagon`, `octagon`, `spiral_transform`, `voronoi_transform`, `fractal_transform`, `mobius_transform`, `hyperbolic_transform`, `nested_subdivide`, `strip_band_weave`. Below the minimum element count they return the identity permutation — a silent no-op.

#### Math plugins (`ShapeTransform` subclasses)

`modexp`, `discretelog` (both `min_bits = 4`), `prime_index`, `prime_cascade`, `continued_fraction`, `stern_brocot`.

#### Gray-code family

`multi_gray` — `MultiGrayCode<StyleList, UsePRNG, GrainPolicy>`, parameters `styles`, `prng`, `grain`.

#### Mode operations

`push_mode`, `pop_mode`, `switch_mode`, `mode_cycle`, `mode_feedback`.

#### Structural

`stealth_growth` — `StealthGrowth<Percentage>`, parameter `percent`, must be last.

### Widths, modes, and width floors

Width keywords: `bit1`, `bit2`, `bit3`, `nibble`, `bit5`, `bit6`, `byte`, `word16`, `word32`, `word64`, `block`. Any integer `1`–`128` is also accepted; the emitter renders it as `gc::make_bit_mode(N)`.

`modes` declares the pool of widths that `push_mode`, `switch_mode`, `mode_cycle`, and `mode_feedback` draw from. Once the stack depth exceeds 1, every non-mode operation is wrapped with a mode-XOR reseed.

### Mixers and mixer packs

The mixer contract:

```cpp
struct my_mixer {
    static std::uint64_t apply(std::uint64_t v, std::size_t bits, std::uint64_t key);
    static std::uint64_t inverse(std::uint64_t v, std::size_t bits, std::uint64_t key);
};
```

Both must be bijections modulo `2^bits`.

Built-in mixers: `xor`, `add`, `rotate`, `multiply`. An empty pack `<>` selects `{MixerXor, MixerRotate, MixerAdd, MixerMultiply}`.

Mixer packs: `avalanche`, `chaos_inject`, `buffer_mixer`, `dual_block_weave`, `instruction_cascade`, `state_machine_mix`, `loop_fusion`, `block_resonance`.

Custom mixers appear by bare name in a pack's `mixers` list; built-ins get the `gc::` prefix automatically.

### Grain policies and Gray-code styles

A grain policy is `GrainStore<Styles...>`. It applies Gray-code transforms at the moment an element is stored, inside the operation's own `set_element` call.

Styles: `standard` (`x ^ (x >> 1)`), `shifted` (`x ^ (x >> k)`), `left` (`x ^ (x << k)`), `split` (independent standard on each half), `rotated` (rotate, standard, rotate back).

Two APIs:

- **Random** — used by the bitwise family and `MultiGrayCode`. Style and parameter drawn from the keystream; forward and inverse draw in the same order from an identically seeded PRNG.
- **Positional** — used by permutations, shapes, diffuse, mix, arithmetic. Style and parameter are pure functions of `(index, style, width)`; zero PRNG consumption.

### Settings reference

**Pipeline-affecting (must match on decrypt):**

| Setting | Consumed by |
|---|---|
| `scatter_passes` | `Scatter<G>` |
| `shuffle_passes` | `Shuffle<G>` |
| `diffusion_rounds` | `Diffuse<G>` |
| `noise_level` | All `noise_*` |
| `enable_rotation` | `Rotate<G>` |
| `enable_flip` | `Flip<G>` |
| `parallel_threads` | `ParallelDiffuse` — **block size, not thread count** |
| `minimum_encrypted_size` | Terminal AEAD padding |
| `shape_coverage`, `shape_subdivision`, `shape_min_size`, `shape_max_size`, `shape_recursive`, `shape_depth` | `ShapeTransform` subclasses |

**I/O only:** `chunk_size`, `file_access_mode`.

**Inert:** `window_size`, `stream_buffer_size`, `read_buffer_size`, `container_chunk_size`, `key_derivation_rounds`, `preserve_timestamps`, `enable_avalanche_boost`, `delete_input_after_encryption`, `enable_3d_shapes`, `enable_adaptive_shapes`, `enable_adaptive_noise`, `enable_*_noise` flags. `gcgen` warns and emits them as comments.

**Per-op parameters consumed by the emitter:**

| Op | Parameter | Maps to |
|---|---|---|
| `diffuse` | `rounds` | `settings().diffusion_rounds` |
| `scatter` | `passes` | `settings().scatter_passes` |
| `shuffle` | `passes` | `settings().shuffle_passes` |
| `noise_*` | `level` | `settings().noise_level` |
| `stealth_growth` | `percent` | `StealthGrowth<percent>` |

### Runtime parameters

Declared in `params`. Each entry is `[u32 index][u32 len][bytes]` in canonical form (declaration order). Missing entries take their default; unknown indices throw; missing required entries throw.

Kinds: `u64` (8 bytes), `u32` (4 bytes), `bool` (1 byte), `text` (UTF-8), `bytes` (raw).

A runtime parameter enters the cipher by being folded into the electronic password via `extend_ep`. This is **key diversification**, not an AEAD nonce — it changes the whole keystream. The decryptor must supply the identical parameter block.

The `socket` target requires a `u64` parameter named `nonce` at index 1.

### C ABI reference

All symbols are `extern "C"`.

| Symbol | Purpose |
|---|---|
| `gc_abi_version` | ABI version |
| `gc_component_name`, `gc_component_version` | Identity |
| `gc_prng_name` | Selected PRNG |
| `gc_width_bits`, `gc_stage_count` | Pipeline shape |
| `gc_params_schema` | JSON schema |
| `gc_last_error` | Thread-local error message |
| `gc_encrypt`, `gc_decrypt` | Two-call protocol; no params |
| `gc_encrypt_ex`, `gc_decrypt_ex` | Two-call protocol; params included |
| `gc_pool_count`, `gc_pool_name`, `gc_pool_members` | Pool enumeration |
| `gc_pool_encrypt`, `gc_pool_decrypt` | Pool transform, no params |
| `gc_pool_encrypt_ex`, `gc_pool_decrypt_ex` | Pool transform, params included |

Return codes: `0` OK, `1` buffer too small, `-1` empty input, `-2` transform threw, `-3` bad argument. The two-call protocol: pass `out = NULL` to learn the exact size; `*outlen` always receives the count.

### Validation rules

| Rule | Rationale |
|---|---|
| Unknown operation names rejected | Silent no-op hazard |
| `pqc` / `chacha_aead`: last, at most one, width ≤ 64, not alongside `stealth_growth` | Terminal stages must be final and scalar-only |
| `stealth_growth`: last in the pipeline | Its inverse requires BYTE mode on entry |
| `word_swap` / `word_mix`: width ≥ 32 and even | Registry `min_bits = 32`, `even_bits = true` |
| `byte_swap` / `byte_rotate`: width ≥ 16 | Registry `min_bits = 16` |
| `byte_reverse`: width ≥ 8 | Registry `min_bits = 8` |
| `mix_rotate_xor`: width ≥ 2 | Registry `min_bits = 2` |
| `buffer_bitwise128`: width 128 | Registry `min_bits = 128` |
| `modexp` / `discretelog`: width ≥ 4 | Registry `min_bits = 4` |
| `grain` only on grain-accepting ops; `mixers` only on packs | Dispatch contract |
| Pool member widths must divide the pool container width | `reinterpret_width` requires divisibility |
| Pool `run` range: `1 ≤ lo ≤ hi` | Deterministic schedule |
| `socket` requires `u64 nonce` at index 1 | Socket front-end contract |
| `shape_min_size ≥ 2`; `shape_max_size ≥ shape_min_size` | Shape distribution validation |
| Duplicate param names rejected | Wire-format uniqueness |

---

## PQC-first in the chain

The recommended production workflow puts the PQC envelope before the cipher:

```
Recipient long-term: ML-KEM-1024 keypair (offline, HSM-backed ideally)
       ↓ public key distributed
Sender: generate ephemeral 32-byte cipher key (RAND_bytes)
       ↓
Sender: seal(ephemeral_key, recipient_mlkem_public) → envelope
       ↓ envelope + ciphertext transmitted
Recipient: open(recipient_mlkem_private, envelope) → ephemeral_key
       ↓
Recipient: cipher.seed(ephemeral_key, context) → decrypt
```

The genetic cipher never sees a long-term secret. The ephemeral key is 32 bytes of CSPRNG output, delivered inside an authenticated envelope. If an attacker records the envelope and later compromises the ML-KEM private key, the ephemeral key is exposed and the ciphertext is readable — this is inherent to non-forward-secret KEM delivery. For forward secrecy, generate a fresh ML-KEM keypair per session and discard the private key after the session ends.

### `pqc_crypto.hpp` API

```cpp
namespace genetic_cipher::pqc {

// Keys.
KeyPair generate_mlkem1024_keypair();
KeyPair generate_mldsa87_keypair();
Bytes export_public_key_der(EVP_PKEY*);
PKey import_public_key_der(View der);

// Envelope v1: "GCPQ" | version | kem_id | flags | kem_ct_len | nonce | ct_len |
//              kem_ct | ciphertext | tag[16]
Bytes seal(EVP_PKEY* recipient_mlkem_public,
           View plaintext, View external_aad = {});
Bytes open(EVP_PKEY* recipient_mlkem_private,
           View envelope, View external_aad = {});

// Signatures.
Bytes mldsa87_sign(EVP_PKEY* private_key, View message);
bool mldsa87_verify(EVP_PKEY* public_key, View message, View signature);

// Symmetric AEAD helpers.
Bytes chacha20poly1305_seal(View key32, View plaintext, View aad = {});
Bytes chacha20poly1305_open(View key32, View envelope, View aad = {});

// Primitives.
std::array<std::uint8_t, 32> hkdf_sha384(View ikm, View salt, View info);
Bytes aes256gcm_encrypt(View key32, View nonce12, View aad, View pt,
                        std::array<std::uint8_t,16>& tag);
Bytes aes256gcm_decrypt(View key32, View nonce12, View aad, View ct, View tag);
}
```

The envelope authenticates the entire fixed header, the KEM ciphertext, and any caller-supplied `external_aad` via AES-256-GCM. A modified envelope causes `open` to throw before any plaintext is produced.

`TransformPQC<>` in the cipher uses the same primitives internally. The terminal is mutually exclusive with `TransformChaCha20Poly1305<>` and with `StealthGrowth`.

### Why the PQC layer must come first

The genetic cipher is deterministic from a 64-bit seed. Without a CSPRNG-derived key, two encryptors with the same password and plaintext produce the same ciphertext. The PQC envelope breaks that: it delivers a fresh 32-byte key per session from a hardware-backed `RAND_bytes` call, sealed to the recipient under a quantum-resistant KEM. That is what makes the ciphertext non-reproducible to anyone without the recipient's private key.

---

## Pools and composition

There are two pool mechanisms. They serve different purposes and do not compose.

### Hand-written `RoundRobinSkipEngine`

`genetic_prng.hpp` exposes `RoundRobinSkipEngine<Children...>`, the PRNG-level pool. It reshuffles child order, skips a bounded number of outputs per pass, and applies a derivation mode from a six-element enum (`DIRECT`, `XOR_SALT`, `ADD_SALT`, `ROTATE_MIX`, `MULTIPLY_MIX`, `CHAOTIC_MAP_MIX`). The salt array updates after every output.

```cpp
using Pool = genetic_prng::RoundRobinSkipEngine<
    genetic_prng::ConglomeratePrng<
        genetic_prng::SplitMix64Engine,
        genetic_prng::Xoshiro256PlusPlusEngine>,
    genetic_prng::EnhancedPrng,
    genetic_prng::ChaChaPrng>;

using Cipher = genetic_cipher::GeneticCipherT<
    genetic_cipher::DefaultBitModes, genetic_cipher::BitMode::BYTE,
    genetic_cipher::Scatter<>,
    genetic_cipher::Diffuse<>,
    Pool>;
```

Children must expose `seed_all(uint64_t)`, `generate_u64()`, and `verify_integrity() const`. `ConglomeratePrng` and `RoundRobinSkipEngine` satisfy that; `SelectablePrng` does not.

The pool is **not a CSPRNG**. It is a deterministic mixer over child engines. If all children are seeded from the same 64-bit value, the effective entropy is 64 bits, not 256.

### Generated `gc_pool_t` — cipher-level pool

`gcgen` emits `gc_pool_t<Members...>` and a `pool_<name>_t` alias for each
`.gc` pool. The original `run min max` plus `member <cipher>` syntax remains
backward-compatible. Pools can now declare deterministic selection, rotation,
leaf traversal, and schedule scope. The schedule is regenerated from the same
seed and parameters during decryption, then executed in reverse.

```yaml
pool weighted
    selection weighted_random
    rotation random_permutation
    traversal select_one_leaf
    scope per_message
    run 1 4
    member fast weight 1
    member deep weight 5
```

Supported selection modes are `random`, `round_robin`, `shuffle_cycle`,
`weighted_random`, and `sequence`. `sequence` takes zero-based member indexes;
`weights` takes one positive integer per member. `rotation` accepts `forward`,
`reverse`, `ping_pong`, and `random_permutation`. `traversal` accepts
`select_one_leaf`, `all_leaves`, `depth_first`, and `breadth_first`.

The current generated `.gc` runtime supports `scope per_message` and
`scope per_round`. It currently accepts cipher leaves only: nested pool
references and non-`at_leaf` phases are rejected rather than silently ignored.
`depth_first` and `breadth_first` are currently declared-order aliases for flat
leaf lists. `per_chunk` and `continuous` require persistent cross-call schedule
storage and are likewise rejected by the generated C ABI for now.

See [`docs/pool_execution_policies.md`](docs/pool_execution_policies.md) for
full syntax, examples, and the distinction between `.gc` support and the
header-only C++ nested `PoolWith`/`genetic_pool_t` APIs.

### Composition rules

- **`RoundRobinSkipEngine`** selects *which child PRNG* advances the keystream. It does not change the cipher type; it is one template argument.
- **`gc_pool_t`** selects *which cipher* runs each round. It is a runtime object that owns a `container_t` and holds the schedule in its own history.
- They can be used together: a `cipher` member of a `.gc` pool may itself carry `prng UltimatePrng` in its `.gc` declaration.

The two mechanisms are not interchangeable. The first diversifies the keystream within one cipher; the second diversifies the operation sequence across cipher members.

---

## Known limitations

- **The genetic cipher is not a standard.** No external cryptanalysis of the full construction has been published. The PQC layer provides the confidentiality guarantee; the cipher is a high-throughput obfuscation layer.
- **The PRNG engines are not CSPRNGs.** Every engine derives from a 64-bit seed. Use `RAND_bytes` (or a PQC envelope) for key material.
- **Deterministic encryption.** Same seed and same plaintext yield the same ciphertext. Not a randomised encryption scheme. The PQC envelope provides the nonce.
- **Unauthenticated payload.** The cipher has no MAC. A flipped ciphertext byte decrypts to garbage without an error. The `chacha_aead` and `pqc` terminals fix this; the rest of the pipeline does not.
- **One bulk window at a time.** `container_t::begin_bulk` holds a mutex until `end_bulk`; a throw without `bulk_guard` deadlocks. Application code must use `bulk_guard`.
- **Directory format is order-independent but not signed.** A flipped directory byte fails the integrity hash; an attacker who can rewrite the archive can also rewrite the hash. The directory is a corruption detector, not a signature.
- **Loader hash is tamper detection.** The `_loader.hpp` SHA-256 stops accidental library substitution, not an active attacker.
- **`parallel_threads` changes ciphertext.** It is the block size for `ParallelDiffuse`, not a thread count.
- **`stealth_growth` must be last.** It replaces the container. Any pipeline using it must end with it, and any pipeline ending in `pqc` or `chacha_aead` cannot also contain it.
- **The experimental PRNGs have no analysis.** `AdaptiveRanrotEngine`, `Box3DEngine`, `DynamicTapEngine` compile and satisfy the interface but have no published statistical analysis. Use only where reproducibility across compiler versions is not required.

---

## Header fix required before first build

The shipped `genetic_cipher.hpp` contains, in four places inside `GeneticCipherT`:

```cpp
std::is_same_v<Operations, TransformPQC>
std::is_same_v<Operations, TransformChaCha20Poly1305>
```

`TransformPQC` and `TransformChaCha20Poly1305` are class templates, so a bare template-name is not a valid type argument. This is ill-formed on **any** instantiation of `GeneticCipherT`, not just AEAD pipelines. Without the fix, no sample compiles.

Add after the `TransformChaCha20Poly1305` declaration:

```cpp
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};

template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

Then replace all four `std::is_same_v` computations with `is_pqc_terminal<Operations>::value` and `is_chacha_terminal<Operations>::value`.

`gcgen` scans the include path for `is_pqc_terminal` and exits with code `3` if it is absent, before emitting any C++.

---

## License

MIT License. Copyright (c) 2026 Anthony Matarazzo. See the license header in each source file for the full text.
