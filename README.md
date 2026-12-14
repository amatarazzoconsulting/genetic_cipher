# `genetic_cipher` — README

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

**Feature highlights.** Per-operation parameters (`rounds`, `passes`, `level`, `percent`) override the corresponding setting for that operation only. `prng <name>` selects the keystream engine at component level. `declares / cpp` injects verbatim C++ before the generated namespace, so custom mixers, custom shape transforms, and helper functions can be referenced by bare name in the pipeline. `params` declares the runtime TLV block; the `socket` target requires a `u64` param named `nonce` at index 1. `pool` groups named ciphers into a deterministic round-robin schedule. `review <width>` re-views the container's element width mid-pipeline, which is how `stealth_growth` gets its BYTE-mode precondition back before it runs.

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

Two named ciphers with independent pipelines, grouped into a pool. At runtime, a PRNG seeded from the pool's `seed` picks a member and a run length, applies that member for that many rounds, and repeats. Decryption replays the recorded schedule in reverse.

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
    seed 0xA5A5A5A5A5A5A5A5
    run  2 6
    member fast
    member deep

pipeline
    width byte
    push_mode
    scatter
    diffuse
    pop_mode
    pool main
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

using pool_main_t = gc_pool_t<fast_t, deep_t>;

using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::PushMode,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::PopMode,
    pool_main_t,          // stage reference: pool_main_t runs one pool round
    gc::Cascade<>>;

} // namespace pool_demo_core
```

Pool member widths must divide the pool container width (`32 % 8 == 0`, so `deep_t` at `word32` can run inside a `byte` container via `reinterpret_width`). The `review byte` after the pool restores BYTE mode before the trailing `cascade`.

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

`gcgen` emits `gc_pool_t<Members...>` and a `pool_<name>_t` alias when a `.gc` file declares a `pool` with named `cipher` members. At runtime, a PRNG seeded from the pool's `seed` picks a member and a run length in `[min, max]`, applies that member for that many rounds, records the schedule, and repeats. Decryption replays the recorded schedule in reverse.

The schedule depends only on `(seed, rounds, lo, hi, N)` — data-independent — so decryption regenerates it identically.

```cpp
namespace core = tuned_core;

// Encrypt.
genetic_cipher::container_t c(4096, genetic_cipher::BitMode::BYTE);
c.append_bytes(msg.data(), msg.size());

const auto canon = core::canonical_params(nullptr, 0);
core::gc_pool_key key{pw.data(), pw.size(), ep.data(), ep.size()};

core::pool_mixed_t pool;
pool.apply(c, /*seed=*/0xFEEDFACECAFEBEEFULL, /*rounds=*/24,
           /*lo=*/1, /*hi=*/3, /*fwd=*/true, key, canon);
const auto ct = c.to_bytes();

// Decrypt with a fresh pool.
genetic_cipher::container_t d(4096, genetic_cipher::BitMode::BYTE);
d.append_bytes(ct.data(), ct.size());
core::pool_mixed_t pool2;
pool2.apply(d, 0xFEEDFACECAFEBEEFULL, 24, 1, 3, /*fwd=*/false, key, canon);
```

Pool member widths must divide the pool container width. A `nibble` member in a `byte` pool is legal; a `bit3` member in a `byte` pool is rejected (`8 % 3 != 0`).

The C ABI exposes `gc_pool_encrypt`/`gc_pool_decrypt` for pools declared in the same `.gc` file. Pool `rounds` and `seed` must match between encrypt and decrypt.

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
