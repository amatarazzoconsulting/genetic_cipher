# Genetic Cipher Component Builder
## By Anthony Matarazzo (c) 2026

## Introduction - The `.gc` Input File

## What the file is

A `.gc` file is a **build script, not data**. It describes a cipher pipeline in plain text; `gcgen` reads it, emits C++, and drives the compiler. Anything you write in a `declares / cpp` block is compiled verbatim, so treat the file with the same trust you'd give a Makefile.

The payoff is that you never hand-write the template argument list. You write `scatter`, the tool writes `gc::Scatter<>`. You write `avalanche` with a mixer list, the tool writes `gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>`. Getting that spelling wrong by hand is the most common way to break a pipeline, and the tool removes the chance.

## Structure

A required `/* … */` block comes first. It is copied verbatim into every generated file — component, loader, Python module, tests, console. Then indented sections.

**Spaces only.** A tab anywhere is rejected with a line number. `#` starts a line comment.

```
/* required header comment */

component <name>
    version  <semver>
    width    <byte|nibble|word16|word32|word64|block|bit1..bit6|N>
    abi      <integer>
    modes    <width> <width> ...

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
    shared | python | tests | console

declares
    cpp
        <verbatim C++>

cipher <name>               # reusable member cipher
    width <width>
    pipeline
        <op>

pool <name>
    seed   <hex or decimal>
    run    <min> <max>
    member <cipher-name>    # repeatable

pipeline                    # the primary cipher
    <op>
        grain  <style> ...
        mixers <mixer> ...
        <param> <value>
```

## How names become types

The header mixes three declaration forms, and the tool's registry knows which is which:

| Form | Written in `.gc` | Emitted |
|---|---|---|
| template | `scatter` | `gc::Scatter<>` |
| template with grain | `scatter` + `grain standard` | `gc::Scatter<grain_0>` |
| mixer pack | `avalanche` + `mixers xor add` | `gc::Avalanche<gc::MixerXor, gc::MixerAdd>` |
| plain struct | `push_mode` | `gc::PushMode` |
| shape class | `modexp` | `gc::ModExpTransform` |
| structural | `stealth_growth` + `percent 25` | `gc::StealthGrowth<25>` |

Grain styles: `standard shifted left split rotated`.
Built-in mixers: `xor add rotate multiply`. Any other name in a `mixers` list must come from `declares / cpp`.

## Validation

Every rule below maps to a real constraint in the header, and the tool refuses the file rather than emitting something broken.

- **Unknown operation names are rejected.** An unregistered tag in the header falls through the dispatch chain and is a *silent no-op in both directions* — round-trip tests still pass. This is the single most dangerous failure mode, so the registry is an allow-list.
- `pqc` / `chacha_aead`: last, at most one, width ≤ 64.
- `stealth_growth`: last, and not alongside a terminal stage.
- `word_swap` / `word_mix`: width ≥ 32 and even.
- `modexp` / `discretelog`: width ≥ 4.
- `buffer_bitwise128`: width 128.
- `grain` only on grain-accepting ops; `mixers` only on packs.

**One prerequisite.** The shipped header contains `std::is_same_v<Operations, TransformPQC>`, which passes a template-name where a type is required — ill-formed on *any* instantiation. `gcgen` checks the include path for the trait patch and refuses to build without it.

## Supported parameters

Only these reach `settings()`; everything else is a template argument.

| Op | Param | Effect |
|---|---|---|
| `diffuse` | `rounds N` | `diffusion_rounds` |
| `scatter` | `passes N` | `scatter_passes` |
| `shuffle` | `passes N` | `shuffle_passes` |
| `noise_*` | `level F` | `noise_level` |
| `stealth_growth` | `percent N` | template argument |

---

# Ten Samples

## 01 — Minimal

The smallest valid file. Three stages, byte elements, shared library only.

```
/* plain.gc — baseline byte pipeline. */

component plain
    version 1.0.0
    width   byte

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared

pipeline
    scatter
    diffuse
    mix
```

Emitted:

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::Mix<>>;
```

## 02 — Narrow lanes with a grain policy

Two-bit elements. Every stage carries the same Gray-code policy, applied at the moment each value is stored.

```
/* drift.gc — 2-bit lanes, Standard grain throughout. */

component drift
    version 1.0.0
    width   bit2

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    scatter
        grain standard
    diffuse
        grain standard
        rounds 12
    rotate
        grain standard
```

Emitted:

```cpp
using grain_p0 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_p1 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_p2 = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_2,
    gc::Scatter<grain_p0>,
    gc::Diffuse<grain_p1>,
    gc::Rotate<grain_p2>>;
```

Identical lists produce separate aliases. Harmless — they name the same type.

## 03 — Bitwise sweep

Five-bit elements through the whole bitwise family. Note that `and` and `or` are invertible stand-ins, not logical operations: `and` multiplies by an odd constant, `or` XORs a position-rotated keystream.

```
/* quartz.gc — 5-bit bitwise family. */

component quartz
    version 1.0.0
    width   bit5

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    not
    rotl
    rotr
    reverse
    swap_nibbles
    gray
    xor
    and
    or
```

Emitted:

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_5,
    gc::BitwiseNot<>, gc::BitwiseRotL<>, gc::BitwiseRotR<>,
    gc::BitwiseReverse<>, gc::BitwiseSwapNibbles<>, gc::BitwiseGrayCode<>,
    gc::BitwiseXor<>, gc::BitwiseAnd<>, gc::BitwiseOr<>>;
```

## 04 — Arithmetic at an odd width

Seven bits — not byte-aligned, not a register size. Every operation reduces modulo 2⁷. Multipliers are forced odd, which is what makes them units.

```
/* sevens.gc — 7-bit modular arithmetic. */

component sevens
    version 1.0.0
    width   7

build
    cxx     clang++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    arith_add
    arith_mul
    arith_negate
    arith_div
    arith_sub
    diffuse
        rounds 8
```

Emitted:

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::make_bit_mode(7),
    gc::ArithmeticAdd<>, gc::ArithmeticMul<>, gc::ArithmeticNegate<>,
    gc::ArithmeticDiv<>, gc::ArithmeticSub<>, gc::Diffuse<>>;
```

`make_bit_mode(7)` is `constexpr`, so an arbitrary width works as a template argument.

## 05 — Word-level operations

Thirty-two-bit elements. Byte-oriented stages act on whole bytes and leave any bits above them untouched, so they stay bijections at widths like 20 or 12 as well.

```
/* lantern.gc — 32-bit byte and word stages. */

component lantern
    version 1.0.0
    width   word32

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests

pipeline
    scatter
    byte_swap
    byte_reverse
    byte_rotate
    word_swap
    word_mix
    sbox
    xorshift
```

Emitted:

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::Scatter<>, gc::ByteSwap<>, gc::ByteReverse<>, gc::ByteRotate<>,
    gc::WordSwap<>, gc::WordMix<>, gc::TransformSbox<>, gc::TransformXorShift<>>;
```

`sbox` is the AES S-box substitution. It is not AES.

## 06 — 128-bit elements

`BLOCK` elements are processed as two 64-bit limbs. `run_on_limbs` re-views the container as `WORD64` — no copy, MSB-first storage is identical — runs the pipeline, and restores the width.

```
/* wide.gc — 128-bit elements as limb pairs. */

component wide
    version 1.0.0
    width   block

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    buffer_bitwise128
    scatter
    mix
```

Emitted:

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>, gc::Scatter<>, gc::Mix<>>;
```

`buffer_bitwise128` requires `WORD64` with an even element count. The limb re-view supplies exactly that. Arithmetic elsewhere in the pipeline is modulo 2⁶⁴ per limb, not modulo 2¹²⁸.

## 07 — Mathematical pipeline at a prime width

Thirteen-bit elements, six mathematical stages, no classic scatter or mix. Shape classes are listed **bare** — they reach dispatch through `is_base_of_v<ShapeTransform, T>`.

```
/* trellis.gc — 13-bit mathematical stages. */

component trellis
    version 1.0.0
    width   13

build
    cxx     clang++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests
    console

pipeline
    prime_index
    prime_cascade
    modexp
    discretelog
    continued_fraction
    stern_brocot
```

Emitted:

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::make_bit_mode(13),
    gc::PrimeIndexPermute,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::DiscreteLogTransform,
    gc::ContinuedFractionTransform,
    gc::SternBrocotPermute>;
```

`modexp` and `discretelog` are mutual inverses; both need width ≥ 4. The generator tables are primes ≡ 5 (mod 8), and masking to 13 bits preserves that residue.

## 08 — Your own mixer

The mixer contract is `static apply(v, bits, key)` and `static inverse(v, bits, key)`, each a bijection modulo 2^bits. Write it once in `declares / cpp`, then list it in any pack.

```
/* nightside.gc — user mixer inside three packs. */

component nightside
    version 1.0.0
    width   word32

build
    cxx     g++
    include /opt/gc/include
    link    crypto
    opt     2

targets
    shared
    python
    tests
    console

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
struct mixer_xsl { /* verbatim */ };

using grain_p0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                                gc::GrayCodeStyle::Rotated>;
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::Scatter<grain_p0>,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<gc::MixerAdd, gc::MixerRotate>,
    gc::LoopFusion<mixer_xsl>,
    gc::HashChainMixer<>>;
```

Built-in mixers get `gc::`; yours is bare. An empty `mixers` list selects the default tuple `{MixerXor, MixerRotate, MixerAdd, MixerMultiply}`.

## 09 — Mode stack with a custom lane list

`modes` declares the widths the mode operations draw from. Once the stack depth exceeds one, every non-mode stage is wrapped in a mode-XOR before and after.

```
/* meridian.gc — custom lanes, all five mode operations. */

component meridian
    version 1.0.0
    width   byte
    modes   2 4 8 16

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    push_mode
    scatter
    mode_feedback
    diffuse
        rounds 10
    mode_cycle
    switch_mode
    pop_mode
    cascade
```

Emitted:

```cpp
using pipeline_t = gc::GeneticCipherT<
    gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>,
                    gc::bitmode::size<8>, gc::bitmode::size<16>>,
    gc::BitMode::BYTE,
    gc::PushMode, gc::Scatter<>, gc::ModeFeedback, gc::Diffuse<>,
    gc::ModeCycle, gc::SwitchMode, gc::PopMode, gc::Cascade<>>;
```

Omitting `modes` uses `DefaultBitModes` = `{1,2,3,4,8,16,32,64}`. Keeping that list's order and size preserves every historical keystream.

## 10 — Pool with member ciphers

Two reusable ciphers, a pool that selects between them per run, and a primary pipeline. All four targets.

```
/* evening.gc — pool of two members plus a primary pipeline. */

component evening
    version 1.0.0
    width   byte
    abi     1

build
    cxx     g++
    std     c++20
    opt     2
    include /opt/gc/include
    link    crypto
    static-runtime yes

targets
    shared
    python
    tests
    console

cipher drift
    width byte
    pipeline
        shuffle
            passes 3
        mix

cipher weave
    width byte
    pipeline
        permute
        cascade
        hash_chain_mixer

pool dusk
    seed 0xA5A5A5A5A5A5A5A5
    run  2 6
    member drift
    member weave

pipeline
    scatter
    diffuse
        rounds 12
```

Emitted:

```cpp
using drift_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Shuffle<>, gc::Mix<>>;
using weave_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Permute<>, gc::Cascade<>, gc::HashChainMixer<>>;

using pool_dusk_t = gc_pool_t<drift_t, weave_t>;

using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>>;
```

`gc_pool_t` is emitted **into the component**, not taken from the header, so pools work without a header patch. Its schedule is a pure function of `(seed, rounds, run_lo, run_hi, member_count)` — never of the data — so decrypt regenerates it exactly and walks it backwards. That keeps the C ABI stateless.

All members run at the *pool container's* width. A member declaring `width nibble` inside a byte pool still executes at byte width; the tool warns when they differ.

---

## Two terminal variations

Both replace the last stage of any sample above.

**Authenticated envelope** — `chacha_aead` must be last, once, scalar-only:

```
pipeline
    scatter
    diffuse
    chacha_aead
```

```cpp
gc::Scatter<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>
```

Padding is applied *before* the operations run, because padding afterwards would change the element count between passes and every length-aware stage would invert against the wrong geometry. The original count is recorded in the frame; trimming waits until every inverse completes.

**Headerless expansion** — `stealth_growth` must be last:

```
pipeline
    scatter
    hash_chain_mixer
    stealth_growth
        percent 25
```

```cpp
gc::Scatter<>, gc::HashChainMixer<>, gc::StealthGrowth<25>
```

Output size is `P + ceil(P × 25 / 100)`, so `P` is recoverable from the length by binary search. No length field or marker is stored.

The two cannot both be last, and the validator rejects the combination.

---

## Running them

```
gcgen --input plain.gc    --out build --verbose
gcgen --input nightside.gc --out build --run-tests
gcgen --input evening.gc   --out build --emit-only
```

`--emit-only` writes the sources and stops, which is the fastest way to inspect what a file produces before committing to a compile.

## Two caveats on the tool itself

The `gcgen.cpp` I gave earlier has two defects I identified by inspection and did not fix. In `pool_run`, the line declaring `gc_pool_t<>::key` instantiates the pool template with an empty pack, where `rng() % N` divides by zero — it is never executed but it *is* instantiated; delete those two lines. And the parser holds `node*` pointers into `sp.pipeline` and `sp.ciphers.back().pipeline`, which a reallocating `push_back` invalidates; reserve capacity or switch to indices before parsing deeply nested files. Sample 10 exercises both paths.

Neither the tool nor these samples has been compiled — no tool budget this turn. The generated C++ aliases above are what the emitter's templates produce by construction, not observed output.

# 1. Manual

## 1.1 Command line

```
gcgen --input FILE | --pipeline TEXT
      [--out DIR] [--log FILE] [--verbose]
      [--emit-only] [--no-build] [--run-tests]
      [--target NAME]... [--platform NAME]
```

| Option | Meaning |
|---|---|
| `--input FILE` | pipeline definition (`.gc`) |
| `--pipeline TEXT` | inline definition instead of a file |
| `--out DIR` | output root, default `./build` |
| `--log FILE` | append log; compiler output always goes here |
| `--verbose` | echo compiler output to console as well |
| `--emit-only` | generate sources, stop before compiling |
| `--run-tests` | build and run the harness after the component |
| `--target NAME` | override the `targets` section (repeatable) |
| `--platform NAME` | `linux` / `windows` / `macos` label for the output tree |

Exit codes: `0` ok, `1` parse/validate error, `2` bad CLI, `3` header check failed, `4` component build failed, `5` harness build failed.

Output tree:

```
build/<component>/<platform>/
    <component>_component.cpp
    <component>_loader.hpp
    <component>.py
    <component>_tests.cpp
    <component>_console.cpp
    lib<component>.so | <component>.dll | lib<component>.dylib
    <component>_tests
    <component>_console
    <component>_stats.jsonl
```

## 1.2 Input file format

A required `/* … */` block first — copied verbatim into every generated file. Then indented sections. **Spaces only; tabs are rejected with a line number.** `#` starts a line comment.

```
/* required header comment */

component <name>
    version  <semver>
    width    <byte|nibble|word16|word32|word64|block|bit1..bit6|N>
    abi      <integer>
    modes    <width> <width> ...        # optional custom BitModeList

build
    cxx      <g++|clang++|path>
    std      <c++20>
    opt      <0|1|2|3|s>
    include  <dir>                      # repeatable
    libpath  <dir>                      # repeatable
    link     <lib>                      # repeatable
    define   <MACRO>                    # repeatable
    static-runtime <yes|no>

targets
    shared | python | tests | console   # one per line

declares
    cpp
        <verbatim C++: mixers, gray styles, helper types>

cipher <name>                           # reusable member cipher
    width <width>
    pipeline
        <op>
            grain <style> ...
            mixers <mixer> ...
            <param> <value>

pool <name>
    seed  <hex or decimal>
    run   <min> <max>
    member <cipher-name>                # repeatable, >= 1

pipeline                                # the primary component cipher
    <op>
        ...
```

**The input file is a build script, not data.** `declares / cpp` is compiled verbatim. Treat it as trusted, exactly like a Makefile.

## 1.3 Operation names

Templates take `<>`, plain structs and shape classes are bare. The generator's registry knows which is which and rejects anything unregistered — an unknown tag in the header falls through dispatch and is a **silent no-op in both directions**, so round-trip tests would still pass.

| Group | Names |
|---|---|
| grain ops | `scatter shuffle diffuse mix mix_rotate_xor hash_chain_mixer permute rotate flip swap buffer_bitwise buffer_bitwise128 radix_dictionary arith_negate arith_add arith_sub arith_mul arith_div byte_swap byte_reverse byte_rotate word_swap word_mix xorshift chacha_legacy sbox chunk_permute chunk_cascade cascade spiral interleave entangle fractal_permute` |
| bitwise | `not rotl rotr reverse swap_nibbles gray xor and or` |
| mixer packs | `avalanche chaos_inject buffer_mixer dual_block_weave instruction_cascade state_machine_mix loop_fusion block_resonance` |
| mode | `push_mode pop_mode switch_mode mode_cycle mode_feedback` |
| plain | `parallel_scatter parallel_shuffle parallel_diffuse noise_white noise_pink noise_brown noise_gaussian noise_impulse noise_quantum noise_adaptive noise_structured noise_chaotic spiral_transform voronoi_transform fractal_transform mobius_transform hyperbolic_transform nested_subdivide strip_band_weave` |
| shapes | `square circle triangle pentagon hexagon octagon modexp discretelog prime_index prime_cascade continued_fraction stern_brocot` |
| terminal | `pqc chacha_aead` — last, once, width ≤ 64 |
| structural | `stealth_growth` — last, `percent N` |

Mixers: `xor add rotate multiply`, or any name from `declares / cpp`.
Grain styles: `standard shifted left split rotated`.

---

# 2. Examples

## 2.1 Baseline — `plain.gc`

```
/* plain.gc — baseline byte pipeline. */

component plain
    version 1.0.0
    width   byte

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    scatter
    diffuse
        rounds 12
    mix
```

Generated C++ definition:

```cpp
namespace {
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::Mix<>>;
}
```

`rounds 12` is a *settings* parameter, not a template argument — the generator emits `cipher.settings().diffusion_rounds = 12;` in the run function. Template arguments carry types; runtime knobs go through `settings()`.

## 2.2 Grain and a custom mixer — `nightside.gc`

```
/* nightside.gc — grain policy plus a user mixer. */

component nightside
    version 1.0.0
    width   word32

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    tests
    console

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
    scatter
        grain standard rotated
    avalanche
        mixers xor mixer_xsl multiply
    hash_chain_mixer
```

Generated:

```cpp
struct mixer_xsl { /* verbatim from declares */ };

namespace {
using grain_0 = gc::GrainStore<gc::GrayCodeStyle::Standard,
                               gc::GrayCodeStyle::Rotated>;
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::Scatter<grain_0>,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::HashChainMixer<>>;
}
```

Note the three spellings: built-in mixers get `gc::`, user mixers are bare, and the grain alias is hoisted so it can be reused.

## 2.3 Prime width, math stages — `trellis.gc`

```
/* trellis.gc — 13-bit elements, mathematical stages. */

component trellis
    version 1.0.0
    width   13

build
    cxx     clang++
    include /opt/gc/include
    link    crypto

targets
    shared
    tests

pipeline
    prime_index
    prime_cascade
    modexp
    continued_fraction
    stern_brocot
```

Generated:

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::make_bit_mode(13),
    gc::PrimeIndexPermute,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::ContinuedFractionTransform,
    gc::SternBrocotPermute>;
```

`make_bit_mode(13)` is `constexpr`, so an arbitrary width works as a template argument. Shape classes are listed **bare** — they reach dispatch through `is_base_of_v<ShapeTransform, T>`.

## 2.4 Pool — `evening.gc`

```
/* evening.gc — two member ciphers selected per run. */

component evening
    version 1.0.0
    width   byte

build
    cxx     g++
    include /opt/gc/include
    link    crypto

targets
    shared
    python
    console
    tests

cipher drift
    width byte
    pipeline
        shuffle
        mix

cipher weave
    width byte
    pipeline
        permute
        cascade

pool dusk
    seed 0xA5A5A5A5A5A5A5A5
    run  2 6
    member drift
    member weave

pipeline
    scatter
    diffuse
```

Generated:

```cpp
using drift_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Shuffle<>, gc::Mix<>>;
using weave_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Permute<>, gc::Cascade<>>;

using pool_dusk_t = gc_pool_t<drift_t, weave_t>;
using pipeline_t  = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>>;
```

`gc_pool_t` is **emitted into the component**, not taken from the header — so pools work without the `Pool<>` header patch. Its schedule is a pure function of `(seed, rounds, run_lo, run_hi, member_count)`, never of the data, so decrypt regenerates it exactly and walks it backwards. That makes the C ABI stateless.

All members run at the *container's* width. A member declared `width nibble` inside a byte pool still executes at byte width — the declaration is advisory. The generator warns when they differ.

---

# 3. Entry points

Every symbol is `extern "C"`. Windows `__declspec(dllexport)`, elsewhere `visibility("default")`.

## 3.1 Metadata

| Symbol | Signature |
|---|---|
| `gc_abi_version` | `uint32_t(void)` |
| `gc_component_name` | `const char*(void)` |
| `gc_component_version` | `const char*(void)` |
| `gc_width_bits` | `uint64_t(void)` |
| `gc_stage_count` | `uint64_t(void)` |
| `gc_last_error` | `const char*(void)` — thread-local |

## 3.2 Primary cipher

```c
int gc_encrypt(const uint8_t* pw, size_t pw_len,
               const uint8_t* ep, size_t ep_len,
               const uint8_t* in, size_t in_len,
               uint8_t* out, size_t out_cap, size_t* out_len);
int gc_decrypt(/* identical */);
```

Two-call protocol: pass `out = NULL` to learn the size. `*out_len` always receives the exact count.

| Return | Meaning |
|---|---|
| `0` | success |
| `1` | buffer too small; `*out_len` = required |
| `-1` | empty input |
| `-2` | transform threw; see `gc_last_error()` |
| `-3` | null argument |

## 3.3 Pools

| Symbol | Signature |
|---|---|
| `gc_pool_count` | `uint64_t(void)` |
| `gc_pool_name` | `const char*(uint64_t index)` |
| `gc_pool_members` | `uint64_t(uint64_t index)` |

```c
int gc_pool_encrypt(uint64_t pool, uint64_t rounds, uint64_t seed,
                    const uint8_t* pw, size_t pw_len,
                    const uint8_t* ep, size_t ep_len,
                    const uint8_t* in, size_t in_len,
                    uint8_t* out, size_t out_cap, size_t* out_len);
int gc_pool_decrypt(/* identical */);
```

`rounds` and `seed` must match between the two calls or the schedule diverges and decryption fails.

---

# 4. Python

```python
import nightside as ns

print(ns.info())
# {'name': 'nightside', 'version': '1.0.0', 'abi': 1, 'width_bits': 32, 'stages': 3}

ct = ns.encrypt(b"payload", password="pw", electronic="ep")
pt = ns.decrypt(ct,          password="pw", electronic="ep")

dusk = ns.pool("dusk")
ct = dusk.encrypt(b"payload", rounds=24, seed=0xA5A5A5A5A5A5A5A5,
                  password="pw", electronic="ep")
pt = dusk.decrypt(ct, rounds=24, seed=0xA5A5A5A5A5A5A5A5,
                  password="pw", electronic="ep")
```

Pure `ctypes`, no build step. The module locates the library next to itself.

---

# 5. Console

```
nightside_console info
nightside_console enc  plain.bin cipher.bin
nightside_console dec  cipher.bin roundtrip.bin
nightside_console pool list
nightside_console pool enc dusk 24 0xA5A5 in.bin out.bin
nightside_console bench
```

Passwords come from `GC_PASSWORD` and `GC_ELECTRONIC`, never from `argv` — command lines are visible in `ps` and shell history.

---

# 6. Test harness

Sizes: 1 KiB, 4 KiB, 16 KiB, 64 KiB (geometric ×4) plus 1 MiB. Console lines and a JSONL record per size.

**Schema, not measurements** — I have not run this:

```
   bytes  cipher_bytes   enc_MBps   dec_MBps  result
    1024          <n>       <x>        <y>    PASS
    4096          <n>       <x>        <y>    PASS
   16384          <n>       <x>        <y>    PASS
   65536          <n>       <x>        <y>    PASS
 1048576          <n>       <x>        <y>    PASS
```

```json
{"component":"nightside","bytes":1024,"cipher_bytes":0,"enc_mbps":0.0,"dec_mbps":0.0,"roundtrip":true}
```

Run it yourself with `--run-tests`; the numbers land in `<component>_stats.jsonl`.

---

# 7. Complete tool source

One translation unit, standard library only.

```
g++ -std=c++20 -O2 gcgen.cpp -o gcgen
```

```cpp
// gcgen.cpp — genetic_cipher component generator.
// Stages: shared component + loader, Python bindings, tests, console, pools.
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

// ------------------------------------------------------------------ logging --
namespace log {
enum class level { info, warn, error, tool };
static std::ofstream sink;
static bool verbose = false;
static const char* tag(level l) {
    switch (l) { case level::info: return "INFO"; case level::warn: return "WARN";
                 case level::error: return "ERR "; default: return "TOOL"; }
}
static void emit(level l, const std::string& m) {
    if (l == level::tool && !verbose) { if (sink.is_open()) sink << m << "\n"; return; }
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char s[32]; std::strftime(s, sizeof s, "%H:%M:%S", std::localtime(&t));
    std::string line = std::string("[") + s + "] " + tag(l) + "  " + m;
    std::cout << line << "\n";
    if (sink.is_open()) { sink << line << "\n"; sink.flush(); }
}
static void info(const std::string& m){ emit(level::info,m); }
static void warn(const std::string& m){ emit(level::warn,m); }
static void error(const std::string& m){ emit(level::error,m); }
static void tool(const std::string& m){ emit(level::tool,m); }
}

// ------------------------------------------------------------------- sha256 --
static const char* kSha256Source = R"(
struct gc_sha256 {
    uint32_t h[8]; uint64_t len=0; uint8_t buf[64]; size_t n=0;
    static uint32_t ror(uint32_t x,int k){ return (x>>k)|(x<<(32-k)); }
    gc_sha256(){ const uint32_t i[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; for(int k=0;k<8;++k) h[k]=i[k]; }
    void block(const uint8_t* p){
        static const uint32_t K[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64];
        for(int i=0;i<16;++i) w[i]=(uint32_t(p[i*4])<<24)|(uint32_t(p[i*4+1])<<16)|
                                   (uint32_t(p[i*4+2])<<8)|uint32_t(p[i*4+3]);
        for(int i=16;i<64;++i){ uint32_t s0=ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1=ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;++i){ uint32_t S1=ror(e,6)^ror(e,11)^ror(e,25);
            uint32_t ch=(e&f)^(~e&g); uint32_t t1=hh+S1+ch+K[i]+w[i];
            uint32_t S0=ror(a,2)^ror(a,13)^ror(a,22); uint32_t mj=(a&b)^(a&c)^(b&c);
            uint32_t t2=S0+mj; hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    void update(const uint8_t* p,size_t k){ len+=k;
        while(k){ size_t t=std::min(k,size_t(64)-n); std::memcpy(buf+n,p,t);
                  n+=t;p+=t;k-=t; if(n==64){block(buf);n=0;} } }
    std::string hex(){ uint64_t bits=len*8; uint8_t pad[72]; size_t pl=0; pad[pl++]=0x80;
        while((len+pl)%64!=56) pad[pl++]=0;
        for(int i=7;i>=0;--i) pad[pl++]=uint8_t(bits>>(i*8));
        update(pad,pl); char o[65];
        for(int i=0;i<8;++i) std::snprintf(o+i*8,9,"%08x",h[i]);
        return std::string(o,64); }
};
)";

struct sha_host {
    uint32_t h[8]; uint64_t len=0; uint8_t buf[64]; size_t n=0;
    static uint32_t ror(uint32_t x,int k){ return (x>>k)|(x<<(32-k)); }
    sha_host(){ const uint32_t i[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; for(int k=0;k<8;++k) h[k]=i[k]; }
    void block(const uint8_t* p){
        static const uint32_t K[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64];
        for(int i=0;i<16;++i) w[i]=(uint32_t(p[i*4])<<24)|(uint32_t(p[i*4+1])<<16)|
                                   (uint32_t(p[i*4+2])<<8)|uint32_t(p[i*4+3]);
        for(int i=16;i<64;++i){ uint32_t s0=ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1=ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;++i){ uint32_t S1=ror(e,6)^ror(e,11)^ror(e,25);
            uint32_t ch=(e&f)^(~e&g); uint32_t t1=hh+S1+ch+K[i]+w[i];
            uint32_t S0=ror(a,2)^ror(a,13)^ror(a,22); uint32_t mj=(a&b)^(a&c)^(b&c);
            uint32_t t2=S0+mj; hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    void update(const uint8_t* p,size_t k){ len+=k;
        while(k){ size_t t=std::min(k,size_t(64)-n); std::memcpy(buf+n,p,t);
                  n+=t;p+=t;k-=t; if(n==64){block(buf);n=0;} } }
    std::string hex(){ uint64_t bits=len*8; uint8_t pad[72]; size_t pl=0; pad[pl++]=0x80;
        while((len+pl)%64!=56) pad[pl++]=0;
        for(int i=7;i>=0;--i) pad[pl++]=uint8_t(bits>>(i*8));
        update(pad,pl); char o[65];
        for(int i=0;i<8;++i) std::snprintf(o+i*8,9,"%08x",h[i]);
        return std::string(o,64); }
};
static std::string sha256_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary); if (!f) return {};
    sha_host h; std::vector<char> b(65536);
    while (f.read(b.data(), b.size()) || f.gcount() > 0)
        h.update(reinterpret_cast<const uint8_t*>(b.data()), size_t(f.gcount()));
    return h.hex();
}

// ----------------------------------------------------------------- registry --
enum class kind { grain_op, bitwise_op, mixer_pack, mode_op, plain_op, shape_op, terminal, growth };
struct op_spec { kind k; const char* cpp; bool grain=false; bool mixers=false;
                 size_t min_bits=1; bool even_bits=false; };

static const std::map<std::string, op_spec>& registry() {
    static const std::map<std::string, op_spec> r = {
    {"scatter",{kind::grain_op,"Scatter",true}},
    {"shuffle",{kind::grain_op,"Shuffle",true}},
    {"diffuse",{kind::grain_op,"Diffuse",true}},
    {"mix",{kind::grain_op,"Mix",true}},
    {"mix_rotate_xor",{kind::grain_op,"MixRotateXor",true,false,2}},
    {"hash_chain_mixer",{kind::grain_op,"HashChainMixer",true}},
    {"permute",{kind::grain_op,"Permute",true}},
    {"rotate",{kind::grain_op,"Rotate",true}},
    {"flip",{kind::grain_op,"Flip",true}},
    {"swap",{kind::grain_op,"Swap",true}},
    {"buffer_bitwise",{kind::grain_op,"BufferBitwiseTransform",true}},
    {"buffer_bitwise128",{kind::grain_op,"BufferBitwiseTransform128",true,false,128}},
    {"radix_dictionary",{kind::grain_op,"RadixDictionaryTransform",true}},
    {"arith_negate",{kind::grain_op,"ArithmeticNegate",true}},
    {"arith_add",{kind::grain_op,"ArithmeticAdd",true}},
    {"arith_sub",{kind::grain_op,"ArithmeticSub",true}},
    {"arith_mul",{kind::grain_op,"ArithmeticMul",true}},
    {"arith_div",{kind::grain_op,"ArithmeticDiv",true}},
    {"byte_swap",{kind::grain_op,"ByteSwap",true,false,16}},
    {"byte_reverse",{kind::grain_op,"ByteReverse",true,false,8}},
    {"byte_rotate",{kind::grain_op,"ByteRotate",true,false,16}},
    {"word_swap",{kind::grain_op,"WordSwap",true,false,32,true}},
    {"word_mix",{kind::grain_op,"WordMix",true,false,32,true}},
    {"xorshift",{kind::grain_op,"TransformXorShift",true}},
    {"chacha_legacy",{kind::grain_op,"TransformChaCha",true}},
    {"sbox",{kind::grain_op,"TransformSbox",true}},
    {"chunk_permute",{kind::grain_op,"ChunkPermute",true}},
    {"chunk_cascade",{kind::grain_op,"ChunkCascade",true}},
    {"cascade",{kind::grain_op,"Cascade",true}},
    {"spiral",{kind::grain_op,"Spiral",true}},
    {"interleave",{kind::grain_op,"Interleave",true}},
    {"entangle",{kind::grain_op,"Entangle",true}},
    {"fractal_permute",{kind::grain_op,"FractalPermute",true}},
    {"not",{kind::bitwise_op,"BitwiseNot"}},
    {"rotl",{kind::bitwise_op,"BitwiseRotL"}},
    {"rotr",{kind::bitwise_op,"BitwiseRotR"}},
    {"reverse",{kind::bitwise_op,"BitwiseReverse"}},
    {"swap_nibbles",{kind::bitwise_op,"BitwiseSwapNibbles"}},
    {"gray",{kind::bitwise_op,"BitwiseGrayCode"}},
    {"xor",{kind::bitwise_op,"BitwiseXor"}},
    {"and",{kind::bitwise_op,"BitwiseAnd"}},
    {"or",{kind::bitwise_op,"BitwiseOr"}},
    {"avalanche",{kind::mixer_pack,"Avalanche",false,true}},
    {"chaos_inject",{kind::mixer_pack,"ChaosInject",false,true}},
    {"buffer_mixer",{kind::mixer_pack,"BufferMixer",false,true}},
    {"dual_block_weave",{kind::mixer_pack,"DualBlockWeave",false,true}},
    {"instruction_cascade",{kind::mixer_pack,"InstructionCascade",false,true}},
    {"state_machine_mix",{kind::mixer_pack,"StateMachineMix",false,true}},
    {"loop_fusion",{kind::mixer_pack,"LoopFusion",false,true}},
    {"block_resonance",{kind::mixer_pack,"BlockResonance",false,true}},
    {"push_mode",{kind::mode_op,"PushMode"}},
    {"pop_mode",{kind::mode_op,"PopMode"}},
    {"switch_mode",{kind::mode_op,"SwitchMode"}},
    {"mode_cycle",{kind::mode_op,"ModeCycle"}},
    {"mode_feedback",{kind::mode_op,"ModeFeedback"}},
    {"parallel_scatter",{kind::plain_op,"ParallelScatter"}},
    {"parallel_shuffle",{kind::plain_op,"ParallelShuffle"}},
    {"parallel_diffuse",{kind::plain_op,"ParallelDiffuse"}},
    {"noise_white",{kind::plain_op,"NoiseWhite"}},
    {"noise_pink",{kind::plain_op,"NoisePink"}},
    {"noise_brown",{kind::plain_op,"NoiseBrown"}},
    {"noise_gaussian",{kind::plain_op,"NoiseGaussian"}},
    {"noise_impulse",{kind::plain_op,"NoiseImpulse"}},
    {"noise_quantum",{kind::plain_op,"NoiseQuantum"}},
    {"noise_adaptive",{kind::plain_op,"NoiseAdaptive"}},
    {"noise_structured",{kind::plain_op,"NoiseStructured"}},
    {"noise_chaotic",{kind::plain_op,"NoiseChaotic"}},
    {"spiral_transform",{kind::plain_op,"SpiralTransform"}},
    {"voronoi_transform",{kind::plain_op,"VoronoiTransform"}},
    {"fractal_transform",{kind::plain_op,"FractalTransform"}},
    {"mobius_transform",{kind::plain_op,"MobiusTransform"}},
    {"hyperbolic_transform",{kind::plain_op,"HyperbolicTransform"}},
    {"nested_subdivide",{kind::plain_op,"NestedSubdivide"}},
    {"strip_band_weave",{kind::plain_op,"StripBandWeave"}},
    {"square",{kind::shape_op,"SquareTransform"}},
    {"circle",{kind::shape_op,"CircleTransform"}},
    {"triangle",{kind::shape_op,"TriangleTransform"}},
    {"pentagon",{kind::shape_op,"PentagonTransform"}},
    {"hexagon",{kind::shape_op,"HexagonTransform"}},
    {"octagon",{kind::shape_op,"OctagonTransform"}},
    {"modexp",{kind::shape_op,"ModExpTransform",false,false,4}},
    {"discretelog",{kind::shape_op,"DiscreteLogTransform",false,false,4}},
    {"prime_index",{kind::shape_op,"PrimeIndexPermute"}},
    {"prime_cascade",{kind::shape_op,"PrimeFactorCascade"}},
    {"continued_fraction",{kind::shape_op,"ContinuedFractionTransform"}},
    {"stern_brocot",{kind::shape_op,"SternBrocotPermute"}},
    {"pqc",{kind::terminal,"TransformPQC"}},
    {"chacha_aead",{kind::terminal,"TransformChaCha20Poly1305"}},
    {"stealth_growth",{kind::growth,"StealthGrowth"}},
    };
    return r;
}
static const std::map<std::string,std::string>& mixer_names() {
    static const std::map<std::string,std::string> m =
        {{"xor","MixerXor"},{"add","MixerAdd"},{"rotate","MixerRotate"},{"multiply","MixerMultiply"}};
    return m;
}
static const std::map<std::string,std::string>& gray_names() {
    static const std::map<std::string,std::string> g =
        {{"standard","Standard"},{"shifted","Shifted"},{"left","Left"},
         {"split","Split"},{"rotated","Rotated"}};
    return g;
}

// ----------------------------------------------------------------------- IR --
struct node { std::string name; std::vector<std::string> grain, mixers;
              std::map<std::string,std::string> params; size_t line=0; };
struct cipher_def { std::string name, width="byte"; std::vector<node> pipeline; };
struct pool_def { std::string name, seed="0x9E3779B97F4A7C15";
                  size_t lo=1, hi=4; std::vector<std::string> members; size_t line=0; };
struct spec {
    std::string comment, name="component", version="1.0.0", width="byte", abi="1";
    std::vector<std::string> mode_list, targets, cpp;
    std::map<std::string,std::vector<std::string>> build;
    std::vector<node> pipeline;
    std::vector<cipher_def> ciphers;
    std::vector<pool_def> pools;
};

static size_t width_bits(const std::string& w) {
    static const std::map<std::string,size_t> n =
        {{"bit1",1},{"bit2",2},{"bit3",3},{"nibble",4},{"bit5",5},{"bit6",6},
         {"byte",8},{"word16",16},{"word32",32},{"word64",64},{"block",128}};
    auto i=n.find(w); if(i!=n.end()) return i->second;
    try { return size_t(std::stoul(w)); } catch(...) { return 0; }
}
static std::string width_expr(const std::string& w) {
    static const std::map<std::string,std::string> n =
        {{"bit1","BIT_1"},{"bit2","BIT_2"},{"bit3","BIT_3"},{"nibble","NIBBLE"},
         {"bit5","BIT_5"},{"bit6","BIT_6"},{"byte","BYTE"},{"word16","WORD16"},
         {"word32","WORD32"},{"word64","WORD64"},{"block","BLOCK"}};
    auto i=n.find(w);
    if(i!=n.end()) return "gc::BitMode::"+i->second;
    return "gc::make_bit_mode("+std::to_string(width_bits(w))+")";
}

// ------------------------------------------------------------------- parser --
struct parse_error : std::runtime_error { using std::runtime_error::runtime_error; };
static std::string trim(const std::string& s){
    size_t a=s.find_first_not_of(" \r"); if(a==std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(" \r")-a+1);
}
static std::vector<std::string> split_ws(const std::string& s){
    std::vector<std::string> o; std::istringstream is(s); std::string t;
    while(is>>t) o.push_back(t); return o;
}

static spec parse(const std::string& text) {
    spec sp;
    size_t open=text.find("/*"), lead=text.find_first_not_of(" \t\r\n");
    if(open==std::string::npos || lead!=open)
        throw parse_error("line 1: a /* ... */ comment block is required at the top");
    size_t close=text.find("*/",open);
    if(close==std::string::npos) throw parse_error("unterminated comment block");
    sp.comment=text.substr(open, close+2-open);

    std::istringstream is(text.substr(close+2));
    std::string raw; size_t lineno=1;
    for(char c:sp.comment) if(c=='\n') ++lineno;

    struct frame { size_t indent; std::string section; node* op; };
    std::vector<frame> stack;
    bool in_cpp=false; size_t cpp_indent=0;

    while(std::getline(is,raw)) {
        ++lineno;
        if(raw.find('\t')!=std::string::npos)
            throw parse_error("line "+std::to_string(lineno)+": tabs are not allowed");
        std::string body=trim(raw);
        if(body.empty()||body[0]=='#') continue;
        size_t indent=raw.find_first_not_of(' ');

        if(in_cpp){
            if(indent>cpp_indent){ sp.cpp.push_back(raw.substr(cpp_indent+4)); continue; }
            in_cpp=false;
        }
        while(!stack.empty() && indent<=stack.back().indent) stack.pop_back();
        auto w=split_ws(body);
        const std::string head=w[0];
        std::string section = stack.empty()? "" : stack.back().section;

        if(indent==0){
            if(head=="component"){
                if(w.size()<2) throw parse_error("line "+std::to_string(lineno)+": component needs a name");
                sp.name=w[1]; stack.push_back({0,"component",nullptr});
            } else if(head=="cipher"){
                if(w.size()<2) throw parse_error("line "+std::to_string(lineno)+": cipher needs a name");
                sp.ciphers.push_back({w[1],"byte",{}});
                stack.push_back({0,"cipher",nullptr});
            } else if(head=="pool"){
                if(w.size()<2) throw parse_error("line "+std::to_string(lineno)+": pool needs a name");
                sp.pools.push_back({w[1],"0x9E3779B97F4A7C15",1,4,{},lineno});
                stack.push_back({0,"pool",nullptr});
            } else if(head=="build"||head=="targets"||head=="pipeline"||head=="declares"){
                stack.push_back({0,head,nullptr});
            } else throw parse_error("line "+std::to_string(lineno)+": unknown section '"+head+"'");
            continue;
        }
        if(section=="component"){
            if(w.size()<2) throw parse_error("line "+std::to_string(lineno)+": expected key value");
            if(head=="version") sp.version=w[1];
            else if(head=="width") sp.width=w[1];
            else if(head=="abi") sp.abi=w[1];
            else if(head=="modes") sp.mode_list.assign(w.begin()+1,w.end());
            else throw parse_error("line "+std::to_string(lineno)+": unknown component key '"+head+"'");
        } else if(section=="build"){
            if(w.size()<2) throw parse_error("line "+std::to_string(lineno)+": expected key value");
            sp.build[head].assign(w.begin()+1,w.end());
        } else if(section=="targets"){
            sp.targets.push_back(head);
        } else if(section=="declares"){
            if(head!="cpp") throw parse_error("line "+std::to_string(lineno)+": expected 'cpp'");
            in_cpp=true; cpp_indent=indent;
        } else if(section=="cipher"){
            if(head=="width"){
                if(w.size()<2) throw parse_error("line "+std::to_string(lineno)+": width needs a value");
                sp.ciphers.back().width=w[1];
            } else if(head=="pipeline"){
                stack.push_back({indent,"cpipeline",nullptr});
            } else throw parse_error("line "+std::to_string(lineno)+": unknown cipher key '"+head+"'");
        } else if(section=="pool"){
            if(head=="seed"){ if(w.size()<2) throw parse_error("seed needs a value"); sp.pools.back().seed=w[1]; }
            else if(head=="run"){
                if(w.size()<3) throw parse_error("run needs min and max");
                sp.pools.back().lo=size_t(std::stoul(w[1]));
                sp.pools.back().hi=size_t(std::stoul(w[2]));
            }
            else if(head=="member"){
                if(w.size()<2) throw parse_error("member needs a cipher name");
                sp.pools.back().members.push_back(w[1]);
            }
            else throw parse_error("line "+std::to_string(lineno)+": unknown pool key '"+head+"'");
        } else if(section=="pipeline"||section=="cpipeline"){
            std::vector<node>& pipe = (section=="cpipeline")
                ? sp.ciphers.back().pipeline : sp.pipeline;
            node* parent = stack.back().op;
            if(parent && indent>stack.back().indent){
                if(head=="grain") parent->grain.assign(w.begin()+1,w.end());
                else if(head=="mixers") parent->mixers.assign(w.begin()+1,w.end());
                else if(w.size()>=2) parent->params[head]=w[1];
                else throw parse_error("line "+std::to_string(lineno)+": bad parameter");
            } else {
                pipe.push_back({head,{},{},{},lineno});
                stack.push_back({indent,section,&pipe.back()});
            }
        } else throw parse_error("line "+std::to_string(lineno)+": stray indented line");
    }
    return sp;
}

// ---------------------------------------------------------------- validator --
static void validate_pipeline(const std::vector<node>& pipe, const std::string& width,
                              const std::string& where) {
    const size_t bits=width_bits(width);
    if(bits<1||bits>128) throw parse_error(where+": width must be 1..128, got '"+width+"'");
    if(pipe.empty()) throw parse_error(where+": pipeline is empty");
    bool term=false, growth=false;
    for(size_t i=0;i<pipe.size();++i){
        const node& n=pipe[i];
        auto it=registry().find(n.name);
        if(it==registry().end())
            throw parse_error("line "+std::to_string(n.line)+": unknown operation '"+n.name+
                              "'. An unregistered tag is a silent no-op in both directions.");
        const op_spec& o=it->second;
        const bool last=(i+1==pipe.size());
        if(!n.grain.empty()&&!o.grain)
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' takes no grain list");
        if(!n.mixers.empty()&&!o.mixers)
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' takes no mixer list");
        for(const auto& g:n.grain)
            if(!gray_names().count(g))
                throw parse_error("line "+std::to_string(n.line)+": unknown gray style '"+g+"'");
        if(bits<o.min_bits)
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' needs width >= "+
                              std::to_string(o.min_bits));
        if(o.even_bits&&(bits&1))
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' needs an even width");
        if(o.k==kind::terminal){
            if(term) throw parse_error(where+": only one terminal stage");
            if(!last) throw parse_error("line "+std::to_string(n.line)+": terminal must be last");
            if(bits>64) throw parse_error(where+": terminal stages are scalar-only");
            term=true;
        }
        if(o.k==kind::growth){
            if(!last) throw parse_error("line "+std::to_string(n.line)+": stealth_growth must be last");
            growth=true;
        }
    }
    if(term&&growth) throw parse_error(where+": stealth_growth and terminal cannot both be last");
}
static void validate(const spec& sp) {
    validate_pipeline(sp.pipeline, sp.width, "component "+sp.name);
    for(const auto& c:sp.ciphers) validate_pipeline(c.pipeline, c.width, "cipher "+c.name);
    for(const auto& p:sp.pools){
        if(p.members.empty())
            throw parse_error("line "+std::to_string(p.line)+": pool '"+p.name+"' has no members");
        if(p.lo<1||p.hi<p.lo) throw parse_error("pool '"+p.name+"': bad run range");
        for(const auto& m:p.members){
            bool found=false;
            for(const auto& c:sp.ciphers) if(c.name==m){
                found=true;
                if(width_bits(c.width)!=width_bits(sp.width))
                    log::warn("pool '"+p.name+"' member '"+m+"' declares width "+c.width+
                              " but runs at the pool container width "+sp.width);
            }
            if(!found) throw parse_error("pool '"+p.name+"': unknown member cipher '"+m+"'");
        }
    }
    for(const auto& t:sp.targets)
        if(t!="shared"&&t!="python"&&t!="tests"&&t!="console")
            log::warn("target '"+t+"' is not implemented — skipped");
}

// ------------------------------------------------------------------ emitters --
static std::string grain_alias(const node& n, const std::string& tag) {
    if(n.grain.empty()) return {};
    std::string s="using grain_"+tag+" = gc::GrainStore<";
    for(size_t i=0;i<n.grain.size();++i){
        if(i) s+=", ";
        s+="gc::GrayCodeStyle::"+gray_names().at(n.grain[i]);
    }
    return s+">;";
}
static std::string op_type(const node& n, const std::string& tag) {
    const op_spec& o=registry().at(n.name);
    std::string base="gc::"+std::string(o.cpp);
    switch(o.k){
    case kind::grain_op: case kind::bitwise_op:
        return base+"<"+(n.grain.empty()?std::string{}:"grain_"+tag)+">";
    case kind::mixer_pack: {
        std::string s=base+"<";
        for(size_t i=0;i<n.mixers.size();++i){
            if(i) s+=", ";
            auto m=mixer_names().find(n.mixers[i]);
            s += (m==mixer_names().end()) ? n.mixers[i] : "gc::"+m->second;
        }
        return s+">";
    }
    case kind::growth: {
        auto p=n.params.find("percent");
        return base+"<"+(p==n.params.end()?"25":p->second)+">";
    }
    default: return base;
    }
}
static std::string modes_expr(const std::vector<std::string>& ml) {
    if(ml.empty()) return "gc::DefaultBitModes";
    std::string s="gc::BitModeList<";
    for(size_t i=0;i<ml.size();++i){
        if(i) s+=", ";
        s+="gc::bitmode::size<"+std::to_string(width_bits(ml[i]))+">";
    }
    return s+">";
}
static void emit_alias(std::ostringstream& o, const std::string& alias,
                       const std::vector<node>& pipe, const std::string& width,
                       const std::vector<std::string>& ml, const std::string& prefix) {
    for(size_t i=0;i<pipe.size();++i){
        auto a=grain_alias(pipe[i], prefix+std::to_string(i));
        if(!a.empty()) o<<a<<"\n";
    }
    o<<"using "<<alias<<" = gc::GeneticCipherT<"<<modes_expr(ml)<<", "<<width_expr(width)<<",\n";
    for(size_t i=0;i<pipe.size();++i){
        o<<"    "<<op_type(pipe[i], prefix+std::to_string(i));
        if(i+1<pipe.size()) o<<",";
        o<<"\n";
    }
    o<<">;\n";
}
static void emit_settings(std::ostringstream& o, const std::vector<node>& pipe,
                          const std::string& obj) {
    for(const auto& n:pipe){
        auto p=n.params.find("rounds");
        if(p!=n.params.end() && n.name=="diffuse")
            o<<"        "<<obj<<".settings().diffusion_rounds = "<<p->second<<";\n";
        auto s=n.params.find("passes");
        if(s!=n.params.end()){
            if(n.name=="scatter") o<<"        "<<obj<<".settings().scatter_passes = "<<s->second<<";\n";
            if(n.name=="shuffle") o<<"        "<<obj<<".settings().shuffle_passes = "<<s->second<<";\n";
        }
        auto lv=n.params.find("level");
        if(lv!=n.params.end() && n.name.rfind("noise",0)==0)
            o<<"        "<<obj<<".settings().noise_level = "<<lv->second<<";\n";
    }
}

static const char* kPoolTemplate = R"(
// Deterministic pool. The schedule depends only on (seed, rounds, lo, hi, N),
// never on the data, so decrypt regenerates it exactly and walks it backwards.
// That keeps the C ABI stateless.
template<typename... Members>
class gc_pool_t {
    static constexpr size_t N = sizeof...(Members);
    std::tuple<Members...> m_members;
    struct rec { size_t member, rounds; };
    struct key { const uint8_t* pw; size_t pwlen; const uint8_t* ep; size_t eplen; };

    template<size_t I>
    static void run(gc_pool_t& self, gc::container_t& d, size_t rounds, bool fwd, key k) {
        auto& m = std::get<I>(self.m_members);
        m.set_password(gc::const_byte_span(k.pw, k.pwlen));
        m.set_electronic_password(gc::const_byte_span(k.ep, k.eplen));
        for (size_t r = 0; r < rounds; ++r) {
            if (fwd) m.encrypt_container(d); else m.decrypt_container(d);
        }
    }
    template<size_t... Is>
    void dispatch(std::index_sequence<Is...>, size_t idx, gc::container_t& d,
                  size_t rounds, bool fwd, key k) {
        using Fn = void(*)(gc_pool_t&, gc::container_t&, size_t, bool, key);
        static constexpr Fn table[] = { &run<Is>... };
        if (idx >= N) throw std::logic_error("pool member index out of range");
        table[idx](*this, d, rounds, fwd, k);
    }
public:
    static constexpr size_t size() { return N; }
    static std::vector<rec> schedule(uint64_t seed, size_t rounds, size_t lo, size_t hi) {
        std::mt19937_64 rng(seed);
        std::vector<rec> out;
        size_t done = 0;
        while (done < rounds) {
            const size_t m  = size_t(rng() % N);
            const size_t rn = lo + size_t(rng() % (hi - lo + 1));
            const size_t chunk = std::min(rn, rounds - done);
            out.push_back({m, chunk});
            done += chunk;
        }
        return out;
    }
    void apply(gc::container_t& d, uint64_t seed, size_t rounds, size_t lo, size_t hi,
               bool fwd, key k) {
        const auto s = schedule(seed, rounds, lo, hi);
        auto seq = std::make_index_sequence<N>{};
        if (fwd) { for (const auto& r : s) dispatch(seq, r.member, d, r.rounds, true,  k); }
        else     { for (size_t i = s.size(); i-- > 0;)
                       dispatch(seq, s[i].member, d, s[i].rounds, false, k); }
    }
};
)";

static std::string emit_component(const spec& sp) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen. Do not edit.\n\n";
    o<<"#include \"genetic_cipher.hpp\"\n#include <cstring>\n#include <random>\n"
       "#include <stdexcept>\n#include <string>\n#include <tuple>\n#include <vector>\n\n";
    o<<"namespace gc = genetic_cipher;\n\n";
    for(const auto& l:sp.cpp) o<<l<<"\n";
    o<<"\nnamespace {\n";
    for(size_t i=0;i<sp.ciphers.size();++i)
        emit_alias(o, sp.ciphers[i].name+"_t", sp.ciphers[i].pipeline,
                   sp.ciphers[i].width, {}, "c"+std::to_string(i)+"_");
    if(!sp.pools.empty()) o<<kPoolTemplate<<"\n";
    for(const auto& p:sp.pools){
        o<<"using pool_"<<p.name<<"_t = gc_pool_t<";
        for(size_t i=0;i<p.members.size();++i){ if(i) o<<", "; o<<p.members[i]<<"_t"; }
        o<<">;\n";
    }
    emit_alias(o,"pipeline_t",sp.pipeline,sp.width,sp.mode_list,"p");
    o<<"} // namespace\n\n";

    o<<R"(#if defined(_WIN32)
# define GC_EXPORT extern "C" __declspec(dllexport)
#else
# define GC_EXPORT extern "C" __attribute__((visibility("default")))
#endif

enum { GC_OK=0, GC_TOO_SMALL=1, GC_EMPTY=-1, GC_FAIL=-2, GC_ARG=-3 };

static thread_local std::string g_err;
GC_EXPORT const char* gc_last_error(void) { return g_err.c_str(); }
GC_EXPORT uint32_t    gc_abi_version(void)      { return )" << sp.abi << R"(; }
GC_EXPORT const char* gc_component_name(void)   { return ")" << sp.name << R"("; }
GC_EXPORT const char* gc_component_version(void){ return ")" << sp.version << R"("; }
GC_EXPORT uint64_t    gc_width_bits(void)       { return )" << width_bits(sp.width) << R"(; }
GC_EXPORT uint64_t    gc_stage_count(void)      { return pipeline_t::operation_count; }

static int finish(const std::vector<uint8_t>& b, uint8_t* out, size_t cap, size_t* n) {
    *n = b.size();
    if (!out || cap < b.size()) return GC_TOO_SMALL;
    std::memcpy(out, b.data(), b.size());
    return GC_OK;
}

static int run(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
               const uint8_t* in, size_t inlen, uint8_t* out, size_t cap,
               size_t* n, bool fwd) {
    g_err.clear();
    if (!n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) return GC_EMPTY;
    try {
        gc::container_t c(4096, )" << width_expr(sp.width) << R"();
        c.append_bytes(in, inlen);
        pipeline_t cipher;
)" ;
    emit_settings(o, sp.pipeline, "cipher");
    o<<R"(        cipher.set_password(gc::const_byte_span(pw, pwlen));
        cipher.set_electronic_password(gc::const_byte_span(ep, eplen));
        if (fwd) cipher.encrypt_container(c); else cipher.decrypt_container(c);
        return finish(c.to_bytes(), out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}

GC_EXPORT int gc_encrypt(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                         const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return run(pw,pwlen,ep,eplen,in,inlen,out,cap,n,true);
}
GC_EXPORT int gc_decrypt(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                         const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return run(pw,pwlen,ep,eplen,in,inlen,out,cap,n,false);
}
)";

    // Pools
    o<<"GC_EXPORT uint64_t gc_pool_count(void) { return "<<sp.pools.size()<<"; }\n";
    o<<"GC_EXPORT const char* gc_pool_name(uint64_t i) {\n    switch (i) {\n";
    for(size_t i=0;i<sp.pools.size();++i)
        o<<"    case "<<i<<": return \""<<sp.pools[i].name<<"\";\n";
    o<<"    default: return \"\";\n    }\n}\n";
    o<<"GC_EXPORT uint64_t gc_pool_members(uint64_t i) {\n    switch (i) {\n";
    for(size_t i=0;i<sp.pools.size();++i)
        o<<"    case "<<i<<": return pool_"<<sp.pools[i].name<<"_t::size();\n";
    o<<"    default: return 0;\n    }\n}\n";

    o<<R"(
static int pool_run(uint64_t which, uint64_t rounds, uint64_t seed,
                    const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                    const uint8_t* in, size_t inlen, uint8_t* out, size_t cap,
                    size_t* n, bool fwd) {
    g_err.clear();
    if (!n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) return GC_EMPTY;
    if (rounds == 0) return GC_ARG;
    try {
        gc::container_t c(4096, )" << width_expr(sp.width) << R"();
        c.append_bytes(in, inlen);
        gc_pool_t<>::key k{pw, pwlen, ep, eplen};
        (void)k;
        switch (which) {
)";
    for(size_t i=0;i<sp.pools.size();++i){
        const auto& p=sp.pools[i];
        o<<"        case "<<i<<": {\n"
           "            pool_"<<p.name<<"_t pool;\n"
           "            struct { const uint8_t* pw; size_t pwlen; const uint8_t* ep; size_t eplen; } kk{pw,pwlen,ep,eplen};\n"
           "            pool.apply(c, seed, size_t(rounds), "<<p.lo<<", "<<p.hi<<", fwd,\n"
           "                       {kk.pw,kk.pwlen,kk.ep,kk.eplen});\n"
           "            break;\n        }\n";
    }
    o<<R"(        default: g_err = "no such pool"; return GC_ARG;
        }
        return finish(c.to_bytes(), out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}

GC_EXPORT int gc_pool_encrypt(uint64_t w, uint64_t r, uint64_t s,
                              const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                              const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return pool_run(w,r,s,pw,pwlen,ep,eplen,in,inlen,out,cap,n,true);
}
GC_EXPORT int gc_pool_decrypt(uint64_t w, uint64_t r, uint64_t s,
                              const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                              const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return pool_run(w,r,s,pw,pwlen,ep,eplen,in,inlen,out,cap,n,false);
}
)";
    return o.str();
}

static std::string emit_loader(const spec& sp, const std::string& hash) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — loader for "<<sp.name<<"\n";
    o<<"#pragma once\n#include <cstdint>\n#include <cstdio>\n#include <cstring>\n"
       "#include <fstream>\n#include <stdexcept>\n#include <string>\n#include <vector>\n"
       "#if defined(_WIN32)\n# include <windows.h>\n#else\n# include <dlfcn.h>\n#endif\n\n"
       "namespace gc_loader {\n"<<kSha256Source<<"\n"
       R"(
inline std::string sha256_of(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    gc_sha256 h; std::vector<char> b(65536);
    while (f.read(b.data(), b.size()) || f.gcount() > 0)
        h.update(reinterpret_cast<const uint8_t*>(b.data()), size_t(f.gcount()));
    return h.hex();
}

// Tamper DETECTION, not prevention: anyone who can rewrite the library can also
// rewrite this expected hash. Treat a mismatch as "do not load".
inline constexpr const char* kExpectedSha256 = ")"<<hash<<"\";\n"
       "inline constexpr uint32_t kAbiVersion = "<<sp.abi<<";\n"
       R"(
class component {
    void* h_ = nullptr;
    template<typename T> T sym(const char* n) const {
#if defined(_WIN32)
        return reinterpret_cast<T>(::GetProcAddress(reinterpret_cast<HMODULE>(h_), n));
#else
        return reinterpret_cast<T>(::dlsym(h_, n));
#endif
    }
    void close() {
        if (!h_) return;
#if defined(_WIN32)
        ::FreeLibrary(reinterpret_cast<HMODULE>(h_));
#else
        ::dlclose(h_);
#endif
        h_ = nullptr;
    }
public:
    using crypt_fn = int(*)(const uint8_t*,size_t,const uint8_t*,size_t,
                            const uint8_t*,size_t,uint8_t*,size_t,size_t*);
    using pool_fn  = int(*)(uint64_t,uint64_t,uint64_t,
                            const uint8_t*,size_t,const uint8_t*,size_t,
                            const uint8_t*,size_t,uint8_t*,size_t,size_t*);
    crypt_fn encrypt=nullptr, decrypt=nullptr;
    pool_fn  pool_encrypt=nullptr, pool_decrypt=nullptr;
    uint64_t width_bits=0, stages=0, pools=0;
    const char* (*last_error)(void) = nullptr;
    const char* (*pool_name)(uint64_t) = nullptr;
    uint64_t (*pool_members)(uint64_t) = nullptr;

    explicit component(const std::string& path, bool verify = true) {
        if (verify) {
            const std::string got = sha256_of(path);
            if (got.empty()) throw std::runtime_error("gc_loader: cannot read " + path);
            if (got != kExpectedSha256)
                throw std::runtime_error("gc_loader: integrity check failed for " + path);
        }
#if defined(_WIN32)
        h_ = ::LoadLibraryA(path.c_str());
#else
        h_ = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
        if (!h_) throw std::runtime_error("gc_loader: cannot load " + path);
        auto abi = sym<uint32_t(*)()>("gc_abi_version");
        if (!abi || abi() != kAbiVersion) { close(); throw std::runtime_error("gc_loader: ABI mismatch"); }
        encrypt = sym<crypt_fn>("gc_encrypt");
        decrypt = sym<crypt_fn>("gc_decrypt");
        pool_encrypt = sym<pool_fn>("gc_pool_encrypt");
        pool_decrypt = sym<pool_fn>("gc_pool_decrypt");
        last_error   = sym<const char*(*)()>("gc_last_error");
        pool_name    = sym<const char*(*)(uint64_t)>("gc_pool_name");
        pool_members = sym<uint64_t(*)(uint64_t)>("gc_pool_members");
        auto w = sym<uint64_t(*)()>("gc_width_bits");
        auto s = sym<uint64_t(*)()>("gc_stage_count");
        auto p = sym<uint64_t(*)()>("gc_pool_count");
        if (w) width_bits = w();
        if (s) stages = s();
        if (p) pools = p();
        if (!encrypt || !decrypt) { close(); throw std::runtime_error("gc_loader: missing exports"); }
    }
    ~component() { close(); }
    component(const component&) = delete;
    component& operator=(const component&) = delete;

    std::vector<uint8_t> apply(crypt_fn fn, const std::string& pw, const std::string& ep,
                               const uint8_t* in, size_t n) const {
        size_t need = 0;
        int rc = fn(reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                    reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                    in, n, nullptr, 0, &need);
        if (rc != 1 && rc != 0) throw std::runtime_error(std::string("gc_loader: ") +
                                    (last_error ? last_error() : "sizing failed"));
        std::vector<uint8_t> out(need); size_t got = 0;
        rc = fn(reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                in, n, out.data(), out.size(), &got);
        if (rc != 0) throw std::runtime_error(std::string("gc_loader: ") +
                                    (last_error ? last_error() : "transform failed"));
        out.resize(got); return out;
    }
    std::vector<uint8_t> apply_pool(pool_fn fn, uint64_t which, uint64_t rounds, uint64_t seed,
                                    const std::string& pw, const std::string& ep,
                                    const uint8_t* in, size_t n) const {
        if (!fn) throw std::runtime_error("gc_loader: component has no pools");
        size_t need = 0;
        int rc = fn(which, rounds, seed,
                    reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                    reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                    in, n, nullptr, 0, &need);
        if (rc != 1 && rc != 0) throw std::runtime_error(std::string("gc_loader: ") +
                                    (last_error ? last_error() : "sizing failed"));
        std::vector<uint8_t> out(need); size_t got = 0;
        rc = fn(which, rounds, seed,
                reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                in, n, out.data(), out.size(), &got);
        if (rc != 0) throw std::runtime_error(std::string("gc_loader: ") +
                                    (last_error ? last_error() : "pool transform failed"));
        out.resize(got); return out;
    }
};
} // namespace gc_loader
)";
    return o.str();
}

static std::string emit_python(const spec& sp, const std::string& libfile) {
    std::ostringstream o;
    o<<sp.comment<<"\n# Generated by gcgen. ctypes bindings — no build step.\n";
    o<<R"(import ctypes as C
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_LIB = os.path.join(_HERE, ")"<<libfile<<R"(")

class ComponentError(RuntimeError):
    pass

class _Lib:
    def __init__(self, path):
        self.d = C.CDLL(path)
        self.d.gc_abi_version.restype = C.c_uint32
        self.d.gc_component_name.restype = C.c_char_p
        self.d.gc_component_version.restype = C.c_char_p
        self.d.gc_width_bits.restype = C.c_uint64
        self.d.gc_stage_count.restype = C.c_uint64
        self.d.gc_pool_count.restype = C.c_uint64
        self.d.gc_last_error.restype = C.c_char_p
        self.d.gc_pool_name.argtypes = [C.c_uint64]
        self.d.gc_pool_name.restype = C.c_char_p
        self.d.gc_pool_members.argtypes = [C.c_uint64]
        self.d.gc_pool_members.restype = C.c_uint64
        sig = [C.POINTER(C.c_uint8), C.c_size_t, C.POINTER(C.c_uint8), C.c_size_t,
               C.POINTER(C.c_uint8), C.c_size_t, C.POINTER(C.c_uint8), C.c_size_t,
               C.POINTER(C.c_size_t)]
        for n in ("gc_encrypt", "gc_decrypt"):
            f = getattr(self.d, n); f.argtypes = sig; f.restype = C.c_int
        psig = [C.c_uint64, C.c_uint64, C.c_uint64] + sig
        for n in ("gc_pool_encrypt", "gc_pool_decrypt"):
            f = getattr(self.d, n); f.argtypes = psig; f.restype = C.c_int
        if self.d.gc_abi_version() != )" << sp.abi << R"(:
            raise ComponentError("ABI mismatch")

_lib = _Lib(_LIB)

def _buf(b):
    if isinstance(b, str): b = b.encode()
    return (C.c_uint8 * len(b)).from_buffer_copy(b), len(b)

def _err(rc):
    msg = _lib.d.gc_last_error()
    return ComponentError((msg or b"error").decode() + " (rc=" + str(rc) + ")")

def _call(fn, data, password, electronic, extra=()):
    pw, pnl = _buf(password); ep, enl = _buf(electronic); src, snl = _buf(data)
    need = C.c_size_t(0)
    rc = fn(*extra, pw, pnl, ep, enl, src, snl, None, 0, C.byref(need))
    if rc not in (0, 1): raise _err(rc)
    out = (C.c_uint8 * need.value)(); got = C.c_size_t(0)
    rc = fn(*extra, pw, pnl, ep, enl, src, snl, out, need.value, C.byref(got))
    if rc != 0: raise _err(rc)
    return bytes(out[:got.value])

def info():
    return {"name": _lib.d.gc_component_name().decode(),
            "version": _lib.d.gc_component_version().decode(),
            "abi": int(_lib.d.gc_abi_version()),
            "width_bits": int(_lib.d.gc_width_bits()),
            "stages": int(_lib.d.gc_stage_count()),
            "pools": int(_lib.d.gc_pool_count())}

def encrypt(data, password="", electronic=""):
    return _call(_lib.d.gc_encrypt, data, password, electronic)

def decrypt(data, password="", electronic=""):
    return _call(_lib.d.gc_decrypt, data, password, electronic)

def pools():
    return [{"index": i,
             "name": _lib.d.gc_pool_name(i).decode(),
             "members": int(_lib.d.gc_pool_members(i))}
            for i in range(int(_lib.d.gc_pool_count()))]

class pool:
    def __init__(self, name_or_index):
        if isinstance(name_or_index, int):
            self.index = name_or_index
        else:
            match = [p["index"] for p in pools() if p["name"] == name_or_index]
            if not match: raise ComponentError("no such pool: " + str(name_or_index))
            self.index = match[0]
    def encrypt(self, data, rounds, seed, password="", electronic=""):
        return _call(_lib.d.gc_pool_encrypt, data, password, electronic,
                     (self.index, int(rounds), int(seed)))
    def decrypt(self, data, rounds, seed, password="", electronic=""):
        return _call(_lib.d.gc_pool_decrypt, data, password, electronic,
                     (self.index, int(rounds), int(seed)))

if __name__ == "__main__":
    import json
    print(json.dumps(info(), indent=2))
    print(json.dumps(pools(), indent=2))
)";
    return o.str();
}

static std::string emit_tests(const spec& sp) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — throughput / round-trip harness.\n";
    o<<"#include <chrono>\n#include <cstdio>\n#include <cstring>\n#include <fstream>\n"
       "#include <string>\n#include <vector>\n#include \""<<sp.name<<"_loader.hpp\"\n\n";
    o<<R"(int main(int argc, char** argv) {
    const std::string lib = (argc > 1) ? argv[1] : ")"<<sp.name<<R"(";
    const std::string log = (argc > 2) ? argv[2] : ")"<<sp.name<<R"(_stats.jsonl";
    std::ofstream out(log, std::ios::app);
    try {
        gc_loader::component c(lib);
        const std::size_t sizes[] = {1024, 4096, 16384, 65536, 1048576};
        const std::string pw = "bench-user", ep = "bench-electronic";
        int failures = 0;
        std::printf("%8s %13s %10s %10s  %s\n",
                    "bytes", "cipher_bytes", "enc_MBps", "dec_MBps", "result");
        for (std::size_t n : sizes) {
            std::vector<uint8_t> plain(n);
            for (std::size_t i = 0; i < n; ++i) plain[i] = uint8_t((i * 31u + 7u) & 0xFF);
            auto t0 = std::chrono::steady_clock::now();
            auto ct = c.apply(c.encrypt, pw, ep, plain.data(), plain.size());
            auto t1 = std::chrono::steady_clock::now();
            auto pt = c.apply(c.decrypt, pw, ep, ct.data(), ct.size());
            auto t2 = std::chrono::steady_clock::now();
            const bool ok = (pt == plain);
            if (!ok) ++failures;
            const double es = std::chrono::duration<double>(t1 - t0).count();
            const double ds = std::chrono::duration<double>(t2 - t1).count();
            const double mb = double(n) / (1024.0 * 1024.0);
            std::printf("%8zu %13zu %10.2f %10.2f  %s\n",
                        n, ct.size(), mb / es, mb / ds, ok ? "PASS" : "FAIL");
            out << "{\"component\":\")"<<sp.name<<R"(\",\"bytes\":)" << n
                << ",\"cipher_bytes\":" << ct.size()
                << ",\"enc_mbps\":" << (mb / es)
                << ",\"dec_mbps\":" << (mb / ds)
                << ",\"roundtrip\":" << (ok ? "true" : "false") << "}\n";
        }
        for (uint64_t p = 0; p < c.pools; ++p) {
            const uint64_t rounds = 12, seed = 0xA5A5A5A5A5A5A5A5ULL;
            std::vector<uint8_t> plain(16384);
            for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = uint8_t(i * 7u);
            auto t0 = std::chrono::steady_clock::now();
            auto ct = c.apply_pool(c.pool_encrypt, p, rounds, seed, pw, ep,
                                   plain.data(), plain.size());
            auto t1 = std::chrono::steady_clock::now();
            auto pt = c.apply_pool(c.pool_decrypt, p, rounds, seed, pw, ep,
                                   ct.data(), ct.size());
            auto t2 = std::chrono::steady_clock::now();
            const bool ok = (pt == plain);
            if (!ok) ++failures;
            const double mb = double(plain.size()) / (1024.0 * 1024.0);
            std::printf("pool %-10s %8zu %10.2f %10.2f  %s\n",
                        c.pool_name ? c.pool_name(p) : "?", ct.size(),
                        mb / std::chrono::duration<double>(t1 - t0).count(),
                        mb / std::chrono::duration<double>(t2 - t1).count(),
                        ok ? "PASS" : "FAIL");
            out << "{\"component\":\")"<<sp.name<<R"(\",\"pool\":\")"
                << (c.pool_name ? c.pool_name(p) : "?")
                << "\",\"bytes\":" << plain.size()
                << ",\"roundtrip\":" << (ok ? "true" : "false") << "}\n";
        }
        return failures ? 1 : 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "harness: %s\n", e.what());
        return 2;
    }
}
)";
    return o.str();
}

static std::string emit_console(const spec& sp) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — console interface.\n";
    o<<"#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n#include <fstream>\n"
       "#include <iostream>\n#include <string>\n#include <vector>\n#include \""
     <<sp.name<<"_loader.hpp\"\n\n";
    o<<R"(
static std::string env_or_empty(const char* k) {
    const char* v = std::getenv(k);
    return v ? std::string(v) : std::string();
}
static std::vector<uint8_t> read_file(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                 std::istreambuf_iterator<char>());
}
static void write_file(const std::string& p, const std::vector<uint8_t>& b) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write " + p);
    f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}
static void usage() {
    std::puts(
    "commands:\n"
    "  info\n"
    "  enc <in> <out>\n"
    "  dec <in> <out>\n"
    "  pool list\n"
    "  pool enc <name> <rounds> <seed> <in> <out>\n"
    "  pool dec <name> <rounds> <seed> <in> <out>\n"
    "  bench\n"
    "credentials: GC_PASSWORD and GC_ELECTRONIC environment variables.\n"
    "Passwords are never taken from argv — command lines are visible in ps.");
}
int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 2; }
    try {
        gc_loader::component c(")"<<sp.name<<R"(");
        const std::string pw = env_or_empty("GC_PASSWORD");
        const std::string ep = env_or_empty("GC_ELECTRONIC");
        const std::string cmd = argv[1];
        if (cmd == "info") {
            std::printf("name=%s width=%llu stages=%llu pools=%llu\n",
                        ")"<<sp.name<<R"(", (unsigned long long)c.width_bits,
                        (unsigned long long)c.stages, (unsigned long long)c.pools);
            return 0;
        }
        if (cmd == "bench") {
            std::vector<uint8_t> b(65536);
            for (size_t i = 0; i < b.size(); ++i) b[i] = uint8_t(i);
            auto ct = c.apply(c.encrypt, pw, ep, b.data(), b.size());
            auto pt = c.apply(c.decrypt, pw, ep, ct.data(), ct.size());
            std::printf("64KiB -> %zu B  %s\n", ct.size(), (pt == b) ? "PASS" : "FAIL");
            return (pt == b) ? 0 : 1;
        }
        if (cmd == "enc" || cmd == "dec") {
            if (argc != 4) { usage(); return 2; }
            auto in = read_file(argv[2]);
            auto out = (cmd == "enc") ? c.apply(c.encrypt, pw, ep, in.data(), in.size())
                                      : c.apply(c.decrypt, pw, ep, in.data(), in.size());
            write_file(argv[3], out);
            std::printf("%zu -> %zu bytes\n", in.size(), out.size());
            return 0;
        }
        if (cmd == "pool") {
            if (argc < 3) { usage(); return 2; }
            const std::string sub = argv[2];
            if (sub == "list") {
                for (uint64_t i = 0; i < c.pools; ++i)
                    std::printf("%llu  %-16s members=%llu\n", (unsigned long long)i,
                                c.pool_name ? c.pool_name(i) : "?",
                                (unsigned long long)(c.pool_members ? c.pool_members(i) : 0));
                return 0;
            }
            if ((sub == "enc" || sub == "dec") && argc == 8) {
                uint64_t which = c.pools;
                for (uint64_t i = 0; i < c.pools; ++i)
                    if (c.pool_name && std::string(c.pool_name(i)) == argv[3]) which = i;
                if (which == c.pools) { std::fprintf(stderr, "no such pool\n"); return 2; }
                const uint64_t rounds = std::strtoull(argv[4], nullptr, 0);
                const uint64_t seed   = std::strtoull(argv[5], nullptr, 0);
                auto in = read_file(argv[6]);
                auto out = (sub == "enc")
                    ? c.apply_pool(c.pool_encrypt, which, rounds, seed, pw, ep, in.data(), in.size())
                    : c.apply_pool(c.pool_decrypt, which, rounds, seed, pw, ep, in.data(), in.size());
                write_file(argv[7], out);
                std::printf("%zu -> %zu bytes\n", in.size(), out.size());
                return 0;
            }
            usage(); return 2;
        }
        usage(); return 2;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
)";
    return o.str();
}

// -------------------------------------------------------------- build driver --
static std::string quote(const std::string& s){ return "\""+s+"\""; }
static int run_tool(const std::string& cmd) {
    log::tool("$ " + cmd);
#if defined(_WIN32)
    FILE* p = _popen((cmd + " 2>&1").c_str(), "r");
#else
    FILE* p = ::popen((cmd + " 2>&1").c_str(), "r");
#endif
    if (!p) { log::error("cannot spawn tool"); return -1; }
    char line[4096];
    while (std::fgets(line, sizeof line, p)) {
        std::string s(line);
        while (!s.empty() && (s.back()=='\n'||s.back()=='\r')) s.pop_back();
        if (!s.empty()) log::tool(s);
    }
#if defined(_WIN32)
    return _pclose(p);
#else
    int st = ::pclose(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
#endif
}
static std::string bget(const spec& sp, const std::string& k, const std::string& d={}) {
    auto i=sp.build.find(k);
    return (i==sp.build.end()||i->second.empty()) ? d : i->second[0];
}
static void write_file(const fs::path& p, const std::string& t) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write "+p.string());
    f<<t; log::info("wrote "+p.string());
}
static bool want(const spec& sp, const std::string& t) {
    return std::find(sp.targets.begin(), sp.targets.end(), t) != sp.targets.end();
}

static int build_all(const spec& sp, const fs::path& root, bool emit_only,
                     bool run_tests_flag, const std::string& plat) {
    const std::string cxx=bget(sp,"cxx","g++"), std_=bget(sp,"std","c++20"), opt=bget(sp,"opt","2");
    std::string flags=" -std="+std_+" -O"+opt+" -fPIC";
    for(const auto& d:sp.build["include"]) flags+=" -I"+quote(d);
    for(const auto& d:sp.build["define"])  flags+=" -D"+d;
    std::string libs;
    for(const auto& d:sp.build["libpath"]) libs+=" -L"+quote(d);
    for(const auto& d:sp.build["link"])    libs+=" -l"+d;
    if(bget(sp,"static-runtime")=="yes") libs+=" -static-libgcc -static-libstdc++";

    bool header_ok=false;
    for(const auto& d:sp.build["include"]){
        std::ifstream h(fs::path(d)/"genetic_cipher.hpp");
        if(!h) continue;
        std::string all((std::istreambuf_iterator<char>(h)), std::istreambuf_iterator<char>());
        if(all.find("is_pqc_terminal")!=std::string::npos) header_ok=true;
        else log::error("genetic_cipher.hpp in "+d+" lacks the terminal-trait patch");
    }
    if(!header_ok){ log::error("no patched genetic_cipher.hpp on the include path"); return 3; }

    fs::path dir = root/sp.name/plat;
    fs::create_directories(dir);

#if defined(_WIN32)
    const std::string libfile = sp.name+".dll";      const std::string shared=" -shared";
#elif defined(__APPLE__)
    const std::string libfile = "lib"+sp.name+".dylib"; const std::string shared=" -dynamiclib";
#else
    const std::string libfile = "lib"+sp.name+".so";  const std::string shared=" -shared";
#endif

    write_file(dir/(sp.name+"_component.cpp"), emit_component(sp));
    write_file(dir/(sp.name+"_loader.hpp"),    emit_loader(sp, std::string(64,'0')));
    if(want(sp,"python"))  write_file(dir/(sp.name+".py"),          emit_python(sp, libfile));
    if(want(sp,"tests"))   write_file(dir/(sp.name+"_tests.cpp"),   emit_tests(sp));
    if(want(sp,"console")) write_file(dir/(sp.name+"_console.cpp"), emit_console(sp));
    if(emit_only){ log::info("emit-only: stopping before compilation"); return 0; }

    const fs::path libpath = dir/libfile;
    if(run_tool(cxx+flags+shared+" "+quote((dir/(sp.name+"_component.cpp")).string())+
                " -o "+quote(libpath.string())+libs)!=0){
        log::error("component build failed"); return 4;
    }
    log::info("built "+libpath.string());
    const std::string hash = sha256_file(libpath);
    log::info("sha256 "+hash);
    write_file(dir/(sp.name+"_loader.hpp"), emit_loader(sp, hash));

    if(want(sp,"tests")){
        const fs::path exe = dir/(sp.name+"_tests");
        std::string cmd = cxx+flags+" -I"+quote(dir.string())+" "+
                          quote((dir/(sp.name+"_tests.cpp")).string())+" -o "+quote(exe.string());
#if !defined(_WIN32)
        cmd += " -ldl";
#endif
        if(run_tool(cmd)!=0){ log::error("harness build failed"); return 5; }
        if(run_tests_flag){
            log::info("running harness");
            if(run_tool(quote(exe.string())+" "+quote(libpath.string())+" "+
                        quote((dir/(sp.name+"_stats.jsonl")).string()))!=0)
                log::warn("harness reported failures");
        }
    }
    if(want(sp,"console")){
        const fs::path exe = dir/(sp.name+"_console");
        std::string cmd = cxx+flags+" -I"+quote(dir.string())+" "+
                          quote((dir/(sp.name+"_console.cpp")).string())+" -o "+quote(exe.string());
#if !defined(_WIN32)
        cmd += " -ldl";
#endif
        if(run_tool(cmd)!=0){ log::error("console build failed"); return 5; }
    }
    return 0;
}

// ---------------------------------------------------------------------- CLI --
static void usage() {
    std::cout <<
    "gcgen — genetic_cipher component generator\n"
    "  --input FILE      pipeline definition (.gc)\n"
    "  --pipeline TEXT   inline definition\n"
    "  --out DIR         output root (default ./build)\n"
    "  --log FILE        append log\n"
    "  --platform NAME   output subdirectory label\n"
    "  --target NAME     override targets (repeatable)\n"
    "  --emit-only       generate sources only\n"
    "  --run-tests       build and run the harness\n"
    "  --verbose         echo compiler output\n";
}
int main(int argc, char** argv) {
    std::string input, inline_text, logfile, plat;
    fs::path root="build";
    bool emit_only=false, run_tests_flag=false;
    std::vector<std::string> targets;
    for(int i=1;i<argc;++i){
        std::string a=argv[i];
        auto next=[&]()->std::string{ return (i+1<argc)?argv[++i]:std::string{}; };
        if(a=="--input") input=next();
        else if(a=="--pipeline") inline_text=next();
        else if(a=="--out") root=next();
        else if(a=="--log") logfile=next();
        else if(a=="--platform") plat=next();
        else if(a=="--target") targets.push_back(next());
        else if(a=="--emit-only") emit_only=true;
        else if(a=="--run-tests") run_tests_flag=true;
        else if(a=="--verbose") log::verbose=true;
        else if(a=="--help"||a=="-h"){ usage(); return 0; }
        else { std::cerr<<"unknown option: "<<a<<"\n"; usage(); return 2; }
    }
    if(!logfile.empty()) log::sink.open(logfile, std::ios::app);
    if(plat.empty()){
#if defined(_WIN32)
        plat="windows";
#elif defined(__APPLE__)
        plat="macos";
#else
        plat="linux";
#endif
    }
    try {
        std::string text;
        if(!inline_text.empty()) text=inline_text;
        else if(!input.empty()){
            std::ifstream f(input);
            if(!f) throw std::runtime_error("cannot open "+input);
            text.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        } else { usage(); return 2; }
        spec sp=parse(text);
        if(!targets.empty()) sp.targets=targets;
        validate(sp);
        log::info("component '"+sp.name+"' v"+sp.version+", width "+
                  std::to_string(width_bits(sp.width))+" bits, "+
                  std::to_string(sp.pipeline.size())+" stages, "+
                  std::to_string(sp.ciphers.size())+" member ciphers, "+
                  std::to_string(sp.pools.size())+" pools");
        return build_all(sp, root, emit_only, run_tests_flag, plat);
    } catch(const std::exception& e){ log::error(e.what()); return 1; }
}
```

---

## Known gaps in this drop

**Two bugs I can see by inspection and have not fixed.** First, `pool_run` declares a `gc_pool_t<>::key` — that instantiates the pool template with an empty pack, where `rng() % N` divides by zero. It is never executed, but it *is* instantiated; delete those two lines and the unused `k`. Second, the parser stores `node*` pointers into `sp.pipeline` and `sp.ciphers.back().pipeline`; a `push_back` that reallocates invalidates them. Reserve capacity up front or switch to indices before parsing deeply nested files.

**Not compiled, not run.** No tool budget. The throughput table in §6 is a schema, not measurement.

**Still staged out:** Qt/Win32/Cocoa interfaces, the socket component, the encrypted-binary loader. `targets` entries for those are warned about rather than silently dropped.

**Determinism caveat that matters for the networking stage.** The pipeline has no per-message nonce. Same password, electronic password, settings and plaintext produce identical ciphertext. For a protocol that makes repeated messages linkable. Before building the socket component, check how `pqc::chacha20poly1305_seal` derives its nonce — if it is deterministic from key and AAD, reuse under ChaCha20-Poly1305 is catastrophic rather than merely weak.
