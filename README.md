# gcgen — the genetic_cipher component factory

> *"I am afraid I cannot bring back the Time Machine itself. But I have brought
> back the build log."*

---

## A brief, entirely serious introduction involving Mr. H. G. Wells

In 1895, Herbert George Wells published *The Time Machine*, in which a gentleman
known to history only as **the Time Traveller** constructs a device of ivory,
brass, and two quartz rods, invites a houseful of skeptics to dinner, and — while
the Medical Man, the Psychologist, and the Provincial Mayor are busy arguing about
the metaphysics of the fourth dimension — quietly slips off into the year
802,701 AD.

Consider, for a moment, the engineering discipline of that machine. It had exactly
one lever. It had **no build system**. It compiled on the first attempt, for a
single architecture (Victorian), on a single platform (Richmond, Surrey), and it
could not be cross-compiled to the Cretaceous without manual patching. When the
Traveller returned, disheveled and limping, his guests demanded *proof*. He
produced two withered white flowers and a story. The Medical Man asked for a
specimen. The Psychologist asked for a witness. The Provincial Mayor, who had
understood none of it, asked for dinner.

**gcgen is the machine the Time Traveller would have built if he had owned a YAML
file and a linker.**

You describe the device *once* — a cipher pipeline, a few C++ extensions, a
process chain, a choice of toolchain — and the factory manufactures it for every
platform and architecture you name. The fourth dimension, in our case, is the
build matrix. Linux, macOS, Windows, and WebAssembly are simply different
*whens*, and `gcgen` travels to all of them without leaving the dinner table.

The world of 802,701 AD, you will recall, is divided into two species. The
**Eloi** are gentle, decorative creatures who live above ground and believe
everything works. The **Morlocks** live underground, maintain the machinery, and
come out at night to feed. In our story the Eloi are header-only idealists who
assume the `.so` will simply *appear*, and the Morlocks are **unresolved external
symbols**, who live beneath the link phase and emerge at the worst possible moment
to devour your release build. `gcgen` keeps the Morlocks fed and underground by
arranging every header, every object, and every archive *before* nightfall.

The great white sphinx beneath which the Traveller's machine was hidden? That is
this README. The one dependency that never betrays you, your Weena? OpenSSL. And
the missing rivet that made the original machine refuse to start — the
`std::is_same_v<Operations, TransformPQC>` bug — is fixed with a single command
below, after which the lever may be pulled.

There is no such thing as a bug, only an undocumented feature travelling backwards
in time. Please keep your hands inside the build directory. The machine is real.

---

## 1. What this machine does

`gcgen` is a **Python orchestrator** that turns a YAML component definition
(`cipher.yaml`) into compiled, linkable, loadable cipher components built on the
[`genetic_cipher`](https://github.com/amatarazzoconsulting/genetic_cipher) C++20
library. It does not re-implement the cryptography; it *manufactures* components
from the library's own headers and emission templates, so the generated code and
the library never drift apart.

Three layers sit underneath it:

| Layer | Header | Role |
|---|---|---|
| PQC / AEAD | `pqc_crypto.hpp` | ML-KEM-1024, ML-DSA-87, HKDF-SHA384, AES-256-GCM, ChaCha20-Poly1305. **The only authenticated confidentiality.** |
| Mixing cipher | `genetic_cipher.hpp` | `GeneticCipherT`, `container_t`, `DirectoryManager` (the *fileapi*), and the operation catalogue. |
| PRNG | `genetic_prng.hpp` + adapter | Engines and the `SelectablePrng` adapter. |

`gcgen` reads a definition, validates it against a fixed allow-list, arranges the
C++ headers, emits the component sources, writes a machine-readable build
description, and (optionally) drives the compiler.

### Requirements

- **Python 3.9+**. PyYAML is used when present; a built-in YAML-subset loader is
  the fallback, so the tool runs with the standard library alone.
- A **C++20** toolchain: g++ ≥ 10, clang++ ≥ 12, or MSVC 19.29+ (or `em++` for
  WebAssembly).
- **OpenSSL 3.5+** (`libcrypto`), because `genetic_cipher.hpp` includes
  `pqc_crypto.hpp`. `-lcrypto` is linked automatically.

### Quick start

```bash
# 0. One-time header hotfix (see §5.6). Without it every build exits 3.
python tools/gcgen.py --fix-header genetic_cipher.hpp

# 1. Print an annotated starting definition.
python tools/gcgen.py --print-schema > cipher.yaml

# 2. Emit sources + build description (no compilation).
python tools/gcgen.py --input cipher.yaml --include .

# 3. Syntax-check everything with the toolchain, produce no binaries.
python tools/gcgen.py --input cipher.yaml --include . --lint --log lint.log

# 4. Compile and run the harness.
python tools/gcgen.py --input cipher.yaml --include . --build --run-tests
```

A minimal definition:

```yaml
component:
  name: hello
  version: 1.0.0
  prng: CryptographicPRNG

pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]

outputs:
  types: [shared, c_header, python]
```

```bash
python tools/gcgen.py --input hello.yaml --include . --build
```

produces:

```
build/hello/linux-x86_64/
├── include/                  # the arranged library headers
├── hello_core.hpp            # pipeline_t, settings, pools, params
├── hello_ext.hpp/.cpp        # abstract extension interface + your C++
├── hello_component.cpp       # the C ABI + hooks + chains + routines
├── hello_loader.hpp          # hash-pinned loader
├── hello.h                   # public C header
├── hello.py                  # ctypes bindings
├── libhello.so               # the compiled component
├── component.json            # machine-readable build description
└── CMakeLists.txt            # equivalent CMake build
```

---

## 2. The components it manufactures

Every output lands in `build/<component>/<platform>-<arch>/`. macOS with several
architectures collapses to a single `macos-universal/` directory holding one fat
binary. Platform labels are `linux`, `macos`, `windows`, and `wasm` (Emscripten).

### 2.1 Output types (`outputs.types`)

| Type | Artifact(s) | What it is for |
|---|---|---|
| `shared` | `lib<name>.so` / `lib<name>.dylib` / `<name>.dll` / `<name>.wasm` | The dynamic component. The primary product. |
| `static` | `lib<name>.a` / `<name>.lib` | A static archive, compiled **`-fPIC`** so it can be fused into a shared library later (see §4). |
| `c_header` | `<name>.h` | The public C ABI contract for *callers* of the component. |
| `python` | `<name>.py` | `ctypes` bindings, no build step, hash-pinned to the library. |
| `tests` | `<name>_tests.cpp` → harness | Round-trip / throughput harness; run with `--run-tests`. |
| `console` | `<name>_console.cpp` | A command-line front-end. |
| `fileproc` | `<name>_files.cpp` | File / directory / bundle processor built on the fileapi. |
| `socket` | `<name>_socket.hpp`, `<name>_socket_demo.cpp` | The encrypted-socket component and a two-program demo. Required by `socket` chain stages. |
| `app` | `<name>_app.cpp` → executable | A real application from your `application:` `main()`, with `core::` and `ext::` in scope. |
| `cmake` | `CMakeLists.txt` | Always written; listing it is explicit intent. |
| `pkgconfig` | `<name>.pc` | `pkg-config` metadata. |
| `sealed` | `<lib>.gcs` + tailored loader | The library sealed and hash-pinned for a specific loader (see §5.4). Requires `shared`. |

`component.json`, `CMakeLists.txt`, the arranged `include/`, and the
`core/ext/component/loader` sources are **always** emitted regardless of `types`.

### 2.2 The C ABI surface

Every exported symbol carries `abi.prefix` (default `gc`). Return codes:
`GC_OK=0`, `GC_TOO_SMALL=1`, `GC_EMPTY=-1`, `GC_FAIL=-2`, `GC_ARG=-3`.

| Function | Purpose |
|---|---|
| `<p>_abi_version`, `<p>_component_name`, `<p>_component_version`, `<p>_prng_name`, `<p>_width_bits`, `<p>_stage_count` | Introspection. |
| `<p>_cipher_create` / `<p>_cipher_destroy` | Handle lifetime. Extensions attach at create. |
| `<p>_set_password`, `<p>_set_electronic_password`, `<p>_set_seed`, `<p>_set_param` | Keying and named parameters. |
| `<p>_encrypt` / `<p>_decrypt` | The pipeline. |
| `<p>_pool_count`, `<p>_pool_name`, `<p>_pool_members`, `<p>_pool_encrypt`, `<p>_pool_decrypt` | The generated pool API. |
| `<p>_ext_count`, `<p>_ext_name` | Extension introspection. |
| `<p>_set_sink` | Register a callback sink for chains. |
| `<p>_on_key` | Feed a keyboard event to extensions and keyboard chains. |
| `<p>_chain_count`, `<p>_chain_name`, `<p>_chain_run` | The process chains. |
| `<p>_<routine>` | Each declared routine, bound to a chain. |

Buffer functions use the **two-call size query**: call with `out=NULL, cap=0` to
learn `*n`, allocate, call again.

```python
import ctypes as C
lib = C.CDLL("./build/hello/linux-x86_64/libhello.so")
h = lib.gc_cipher_create()
lib.gc_set_password(h, b"PASSWORD", 8)
lib.gc_set_electronic_password(h, b"ELECTRONIC", 10)
n = C.c_size_t()
lib.gc_encrypt(h, b"hello", 5, None, 0, C.byref(n))
buf = C.create_string_buffer(n.value)
lib.gc_encrypt(h, b"hello", 5, buf, n.value, C.byref(n))
```

---

## 3. The YAML definition, in full

This is the complete reference. Every section and every option is described.
The parser accepts PyYAML or the built-in subset loader (nested maps/lists, flow
`[..]`/`{..}`, block scalars `|`/`>`, quotes, comments). **Tabs are rejected.**

### 3.1 `component:` — identity

```yaml
component:
  name: vault
  version: 2.1.0
  prng: CryptographicPRNG
  description: |
    Copied verbatim into every emitted file as the header comment.
```

| Option | Type | Default | Meaning |
|---|---|---|---|
| `name` | identifier | `component` | Component name. Namespaces (`<name>_core`, `<name>_ext`), file names, and library names derive from it. Must be a valid C identifier. |
| `version` | semver string | `1.0.0` | Reported by `<p>_component_version`. |
| `prng` | enum | `CryptographicPRNG` | `CryptographicPRNG` (the CSPRNG), or `GeneticPrng`, `LegacyGeneticPrng`, `EnhancedPrng`, `ChaChaPrng`, `UltimatePrng` (experimental, **not** CSPRNGs). |
| `description` | block string | — | Wrapped as a `/* … */` comment and copied into every output. Replaces the old mandatory `.gc` header comment. |

### 3.2 `abi:` — the export surface

```yaml
abi:
  prefix: vault
  visibility: hidden
  version: 2
  public_header: true
```

| Option | Type | Default | Meaning |
|---|---|---|---|
| `prefix` | identifier | `gc` | Prefix for **every** exported symbol. **Give each component a distinct prefix when combining libraries** (§4) so the ABI surfaces do not collide. The loader and Python bindings are retargeted to match. |
| `visibility` | `default`/`hidden` | `default` | `hidden` adds `-fvisibility=hidden` (gcc/clang); only `GC_EXPORT` symbols remain visible. |
| `version` | integer | `2` | Checked against the generator's pinned ABI; a mismatch warns. |
| `public_header` | bool | — | Informational. The header is actually emitted by the `c_header` **output type**. |

### 3.3 `settings:` — cipher settings

A flat map. Each key is validated against the live `EncryptionSettings` table.
Booleans accept `yes/no/true/false/1/0`; integers accept `0x…`; reals must be
non-negative.

| Key | Type | Default | Effect |
|---|---|---|---|
| `scatter_passes` | int | 3 | live |
| `shuffle_passes` | int | 2 | live |
| `diffusion_rounds` | int | 10 | live |
| `noise_level` | real | 0.1 | live |
| `enable_rotation` | bool | true | live |
| `enable_flip` | bool | true | live |
| `minimum_encrypted_size` | int | 4096 | live |
| `shape_coverage` | real | 95.0 | live (`shape_distribution.coverage_percentage`) |
| `shape_subdivision` | real | 80.0 | live |
| `shape_min_size` | int | 8 | live (≥ 2) |
| `shape_max_size` | int | 1024 | live (≥ min) |
| `shape_recursive` | bool | true | live |
| `shape_depth` | int | 3 | live |
| `key_derivation_rounds` | int | 10000 | live (≥ 1); password stretch on the wide-seed path |
| `seed_bytes` | int | 0 | live; 0 = auto, else a power of two in [16, 1 MiB]; opts into the SHAKE256 wide-seed path |
| `container_chunk_size` | int | 4096 | container (used to build the `container_t`) |
| `chunk_size`, `file_access_mode`, `parallel_threads`, `window_size`, `stream_buffer_size`, `read_buffer_size`, `preserve_timestamps`, `enable_avalanche_boost`, `delete_input_after_encryption`, `enable_3d_shapes`, `enable_adaptive_shapes`, `enable_adaptive_noise`, `enable_white_noise`, `enable_pink_noise`, `enable_brown_noise`, `enable_gaussian_noise`, `enable_impulse_noise`, `enable_quantum_noise` | various | — | **ignored** on the component path: accepted, warned, and commented out in the emitted settings function. |

*Effect* meanings: **live** = written into `EncryptionSettings` and read by the
header; **container** = used by generated code to construct the container;
**ignored** = present in the struct but never read on this path.

### 3.4 `params:` — named runtime parameters

```yaml
params:
  - {name: aad, kind: bytes, default: vault-v2}
  - {name: rounds, kind: u64, required: true}
  - {name: label, kind: text, default: "session"}
```

| Field | Meaning |
|---|---|
| `name` | Identifier. |
| `kind` | `u64`, `u32`, `bool`, `text`, `bytes`. |
| `required` | If true, the caller must supply it. |
| `default` | Default value (quoted strings are unquoted for `text`/`bytes`). |

Parameters are serialized into a canonical TLV in declaration order and folded
into the API seed, so the same logical inputs always produce the same keystream.
A parameter named **`aad`** of kind `bytes`/`text` is special: when the pipeline
ends in `chacha_aead`, it becomes the AEAD associated data.

### 3.5 `toolchain:` — compilers, paths, architectures

**This is where compiler options, paths, and toolchain selection live — not on the
command line.**

```yaml
toolchain:
  select: clang
  std: c++20
  opt: 2
  arch: [x86_64, arm64]
  compilers:
    gcc:        {cxx: g++,     ar: ar}
    clang:      {cxx: clang++, ar: llvm-ar}
    msvc:       {cxx: cl,      ar: lib}
    emscripten: {cxx: em++,    ar: emar}
    custom:     {cxx: /opt/toolchain/bin/c++, ar: /opt/toolchain/bin/ar}
  include: [., third_party/include]
  libpath: [/opt/local/lib]
  link: [ssl, z]
  define: [GC_HARDENED=1, NDEBUG]
  static_runtime: false
  compile_flags: [-Wall, -Wextra]
  link_flags: [-Wl,--as-needed]
  per_platform:
    windows: {link: [ws2_32]}
    macos:   {arch: [x86_64, arm64]}
```

| Option | Type | Default | Meaning |
|---|---|---|---|
| `select` | enum | `gcc` | `gcc`, `clang`, `msvc`, `emscripten`, `custom`. Selects the command family. |
| `compilers.<family>.cxx` / `.ar` | path | family default | The compiler and archiver. Override for cross-compilation (e.g. `aarch64-linux-gnu-g++`). |
| `std` | string | `c++20` | Language standard. |
| `opt` | `0/1/2/3/s` | `2` | Optimization. MSVC maps `2/3`→`/O2`, else `/Od`. |
| `arch` | list | `[x86_64]` | Target architectures: `x86_64`, `x86`, `aarch64`, `arm64`, `wasm32`, `native`. See semantics below. |
| `include` | list | `[]` | Extra include directories (`-I` / `/I`). |
| `libpath` | list | `[]` | Library search directories (`-L` / `/LIBPATH`). |
| `link` | list | `[]` | Libraries to link (`-l` / `.lib`). `crypto` is added automatically. |
| `define` | list | `[]` | Preprocessor macros (`-D` / `/D`). |
| `static_runtime` | bool | false | gcc/clang: `-static-libgcc -static-libstdc++`. |
| `compile_flags` | list | `[]` | Raw flags appended to compilation. |
| `link_flags` | list | `[]` | Raw flags appended to the link line. **This is also how you inject extra `.obj`/`.o` files and whole-archive directives (§4).** |
| `per_platform` | map | `{}` | Per-platform overrides. **Recorded in `component.json` but not yet merged into the effective flags** — see the honesty note below. |

**Architecture semantics.**
- *gcc/clang on Linux:* `x86_64`→`-m64`, `x86`→`-m32`, `native`→`-march=native`.
  `aarch64`/`arm64` add no flag — point `compilers.<family>.cxx` at a cross
  compiler. Each arch gets its own output directory.
- *macOS:* every arch becomes `-arch <a>`; several archs in one list produce **one
  universal binary** in `macos-universal/`.
- *MSVC:* the host toolchain determines the arch; the label is recorded.
- *Emscripten:* `wasm32` only; platform becomes `wasm`; output is a `.wasm` side
  module (`-sSIDE_MODULE=1`).

> **Honesty note.** `per_platform` is parsed and echoed into `component.json`,
> but the current build does not yet merge it into the effective command. Until
> it does, use a separate YAML per platform or the `--platform` / `--arch`
> overrides. Likewise `abi.public_header` is informational (the `c_header` output
> type is what emits the header), and `--emit-only` is the default behavior.

### 3.6 `outputs:` — what to manufacture

```yaml
outputs:
  dir: build
  platform: auto
  types: [shared, static, c_header, python, tests, console, fileproc, socket, app, cmake, pkgconfig, sealed]
  sealed:
    key_env: GC_LIBRARY_KEY
    keep_plain: false
```

| Option | Type | Default | Meaning |
|---|---|---|---|
| `dir` | path | `build` | Output root (overridable with `--out`). |
| `platform` | `auto`/`linux`/`macos`/`windows` | `auto` | `auto` = host. Emscripten forces `wasm`. |
| `types` | list | `[shared]` | Any of the output types in §2.1. |
| `sealed.key_env` | string | `GC_LIBRARY_KEY` | Environment variable holding the library key. |
| `sealed.keep_plain` | bool | false | Keep the unsealed library beside the sealed one. |

### 3.7 `pipeline:` — the main cipher

```yaml
pipeline:
  width: byte
  modes: [byte, word16]
  ops:
    - shuffle: {grain: [standard, shifted], passes: 4}
    - diffuse: {rounds: 20}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead
```

| Option | Meaning |
|---|---|
| `width` | Element width. Keywords: `bit1 bit2 bit3 nibble bit5 bit6 byte word16 word32 word64 block`, or an integer **1..64 or 128** (65..127 are rejected). |
| `modes` | The `BitModeList` for mode-XOR operations. Omitted = `DefaultBitModes`. |
| `ops` | Ordered operation list. Three accepted forms: a bare name (`shuffle`), a single-key map (`shuffle: {passes: 4}`), or an explicit `op:` map (`{op: shuffle, passes: 4}`). |

**Per-operation parameters.** `grain` (Gray-code styles: `standard shifted left
split rotated`), `mixers` (`xor add rotate multiply`), and the scalar overrides
`rounds` (→`diffusion_rounds`, on `diffuse`), `passes` (→`scatter_passes` /
`shuffle_passes`), `level` (→`noise_level`, on `noise_*`), `percent` (on
`stealth_growth`). Settings are global: if two stages set the same field, the last
wins and a warning is emitted.

**Operation catalogue** (name → C++ tag). Minimum widths are noted where > 1.

*Grain ops* (accept a `grain` list): `scatter`(Scatter), `shuffle`(Shuffle),
`diffuse`(Diffuse), `mix`(Mix), `mix_rotate_xor`(MixRotateXor, ≥2),
`hash_chain_mixer`(HashChainMixer), `permute`(Permute), `rotate`(Rotate),
`flip`(Flip), `swap`(Swap), `buffer_bitwise`(BufferBitwiseTransform),
`buffer_bitwise128`(BufferBitwiseTransform128, ≥128),
`radix_dictionary`(RadixDictionaryTransform), `arith_negate`(ArithmeticNegate),
`arith_add`(ArithmeticAdd), `arith_sub`(ArithmeticSub), `arith_mul`(ArithmeticMul),
`arith_div`(ArithmeticDiv), `byte_swap`(ByteSwap, ≥16), `byte_reverse`(ByteReverse, ≥8),
`byte_rotate`(ByteRotate, ≥16), `word_swap`(WordSwap, ≥32 even),
`word_mix`(WordMix, ≥32 even), `xorshift`(TransformXorShift),
`chacha_legacy`(TransformChaCha), `sbox`(TransformSbox),
`chunk_permute`(ChunkPermute), `chunk_cascade`(ChunkCascade), `cascade`(Cascade),
`spiral`(Spiral), `interleave`(Interleave), `entangle`(Entangle),
`fractal_permute`(FractalPermute).

*Bitwise ops*: `not`(BitwiseNot), `rotl`(BitwiseRotL), `rotr`(BitwiseRotR),
`reverse`(BitwiseReverse), `swap_nibbles`(BitwiseSwapNibbles),
`gray`(BitwiseGrayCode), `xor`(BitwiseXor), `and`(BitwiseAnd), `or`(BitwiseOr).

*Mixer packs* (accept a `mixers` list): `avalanche`(Avalanche),
`chaos_inject`(ChaosInject), `buffer_mixer`(BufferMixer),
`dual_block_weave`(DualBlockWeave), `instruction_cascade`(InstructionCascade),
`state_machine_mix`(StateMachineMix), `loop_fusion`(LoopFusion),
`block_resonance`(BlockResonance).

*Mode ops*: `push_mode`(PushMode), `pop_mode`(PopMode), `switch_mode`(SwitchMode),
`mode_cycle`(ModeCycle), `mode_feedback`(ModeFeedback).

*Plain ops*: `parallel_scatter`, `parallel_shuffle`, `parallel_diffuse`,
`noise_white/pink/brown/gaussian/impulse/quantum/adaptive/structured/chaotic`,
`spiral_transform`, `voronoi_transform`, `fractal_transform`, `mobius_transform`,
`hyperbolic_transform`, `nested_subdivide`, `strip_band_weave`.

*Shape ops*: `square`(SquareTransform), `circle`, `triangle`, `pentagon`,
`hexagon`, `octagon`, `modexp`(ModExpTransform, ≥4), `discretelog`(DiscreteLogTransform, ≥4),
`prime_index`(PrimeIndexPermute), `prime_cascade`(PrimeFactorCascade),
`continued_fraction`(ContinuedFractionTransform), `stern_brocot`(SternBrocotPermute).

*Terminal*: `chacha_aead`(TransformChaCha20Poly1305). Must be **last**, only one,
width ≤ 64 and a byte multiple, and **not** inside a pool member. `pqc` is
rejected in components (it needs ML-KEM key objects a component cannot carry).

*Growth*: `stealth_growth`(StealthGrowth). Must be last, byte-multiple width, not
in a pool member, and cannot coexist with a terminal.

An unknown operation is a **hard error** — an unregistered tag would otherwise be
a silent no-op in both directions.

### 3.8 `ciphers:` — named member ciphers

```yaml
ciphers:
  fast:
    settings: {shuffle_passes: 1}
    pipeline: {width: byte, ops: [shuffle, mix]}
  deep:
    pipeline: {width: word16, ops: [arith_add, arith_mul]}
```

Each named cipher gets its own `<name>_t` alias and settings function (inheriting
the component settings). Ciphers referenced by a pool become its members.

### 3.9 `pools:` — deterministic composition

```yaml
pools:
  primary:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    scope: per_message
    run: [1, 4]
    members:
      - {cipher: fast, weight: 1}
      - {cipher: deep, weight: 5}
```

| Option | Values / meaning |
|---|---|
| `selection` | `random`, `round_robin`, `shuffle_cycle`, `weighted_random`, `sequence`. |
| `rotation` | `forward`, `reverse`, `ping_pong`, `random_permutation`. |
| `traversal` | `select_one_leaf`, `all_leaves`, `depth_first`, `breadth_first`. Anything other than `select_one_leaf` requires `selection: random`. |
| `phase` | `at_leaf` only (nested-pool phases are not yet supported). |
| `scope` | `per_message` or `per_round`. |
| `run` | `[min, max]` run-length range, min ≥ 1. |
| `members` | Cipher names, optionally `{cipher: …, weight: …}`. |
| `weights` | Alternative to per-member weights; one positive `uint32` per member. |
| `sequence` | Zero-based member indexes for `selection: sequence`. |

The pool is a **separate generated API** (`<p>_pool_encrypt/decrypt`), not a stage
embedded in `pipeline_t`. The seed and round count are runtime arguments. A member
whose width differs from the pipeline width re-views the container, which requires
divisibility (`max % min == 0`). Terminal and growth stages are forbidden in
members.

### 3.10 `adapters:` — Python base-adapter extensions

```yaml
adapters:
  - {use: hardened, options: {level: max}}
```

Adapters subclass `BaseAdapter` (in a `.py` under an `--ext-path` directory, or
`extensions/` beside the input, the cwd, or the tool). They are applied **only**
when named here; an unknown name is a hard error. Hooks: `configure(options)`,
`defaults()` (settings/build/targets/prng), `operations()`, `settings()`,
`define(spec)` (may supply the whole pipeline), `validate(spec)`, `headers()`,
`emit(spec, out_dir)`.

### 3.11 `extensions:` — C++ wired through an abstract interface

```yaml
extensions:
  - name: keytap
    headers: [keytap_extra.hpp]     # arranged into include/
    init: keytap_create             # factory; default <name>_create
    cpp: |
      struct KeyTap : IExtension {
          const char* ext_name() const override { return "keytap"; }
          void on_key(uint32_t key, uint32_t mods) override { /* … */ }
      };
      IExtension* keytap_create() { return new KeyTap; }
```

Your `cpp` is placed verbatim inside `namespace <name>_ext` and compiled into the
component. It implements the abstract **`IExtension`** interface and is registered
by a factory returning `IExtension*`.

| Hook | Fires when |
|---|---|
| `on_attach(ComponentAPI&)` | Handle creation. |
| `on_plain(bytes&, bool forward)` | Plaintext side: before encrypt / after decrypt. **Must be reversible or read-only** for round-trips to survive. |
| `on_cipher(const bytes&, bool forward)` | Ciphertext observation (const). |
| `on_container(container_t&, bool)` | Container-level hook (chain `ext` stage, `hook: container`). |
| `on_key(uint32_t, uint32_t)` | `<p>_on_key`. |
| `on_frame(bytes&, bool outbound)` | Socket chain stage. |
| `on_file(const string&, bytes&, bool)` | File chain stage. |
| `on_event(const char*, const uint8_t*, size_t)` | Generic event tap. |

The **`ComponentAPI`** facade handed to `on_attach` exposes the library:
`credentials()`, `directory()` (the `DirectoryManager` fileapi), `settings()`,
`make_container(chunk, mode)`, `encrypt/decrypt(bytes)`, and static
`read_file/write_file/log`.

### 3.12 `process:` — the process chain

```yaml
process:
  chains:
    - name: kb_socket
      stages:
        - {type: keyboard}
        - {type: buffer, chunk: 4096, width: byte, flush: 64}
        - {type: pipeline, direction: encrypt}
        - {type: socket, host: 127.0.0.1, port: 9000}
```

Each chain compiles to a `chain_run_<i>` function reachable via `<p>_chain_run`.
Chains whose first stage is `keyboard` are also driven by `<p>_on_key`.

| Stage | Options | Semantics |
|---|---|---|
| `keyboard` | — | Source. Must be first. Fed by `on_key` as 8 bytes (key, mods, LE). |
| `stdin` | — | Source. Must be first. Reads all of stdin. |
| `buffer` | `chunk`, `width`, `flush` | Accumulates into a `container_t`; emits and resets when `total_bytes ≥ flush` (0 = every call), otherwise produces nothing this call. |
| `pipeline` | `direction: encrypt/decrypt` | Runs `core::transform`. |
| `pool` | `pool`, `rounds`, `seed`, `direction` | Runs a named pool (`rounds` defaults to the pool's min, `seed` to 0). |
| `ext` | `name`, `hook: plain/cipher/container` | Invokes one extension's hook. |
| `socket` | `host`, `port` | Lazily connects using the handle's credentials and sends. Requires the `socket` output type. |
| `file` | `path`, `direction: read/write` | Reads or writes a file. |
| `stdout` | — | Writes to stdout. |
| `callback` | — | Invokes the sink registered with `<p>_set_sink`. |

### 3.13 `routines:` — exported entry points

```yaml
routines:
  - {name: stream, chain: kb_socket, returns: bytes, args: [{name: input, kind: bytes}]}
```

Each routine exports `<prefix>_<name>` with the same shape as `encrypt`, bound to
a chain. Currently `returns` must be `bytes` and `args` exactly one `bytes` input;
scalar inputs travel via `params`.

### 3.14 `application:` — a real program

```yaml
application:
  name: vault_app
  cpp: |
    int main() { /* core:: and ext:: are in scope */ return 0; }
```

Required by the `app` output type. Compiled with the core and extension headers in
scope and your extension `cpp` blocks included.

### 3.15 `declares:` — legacy verbatim C++

A list of lines injected at global scope into the core header, before the core
namespace. Kept for compatibility with converted `.gc` files.

---

## 4. Worked examples — including combining `.lib` / `.obj` into one library

### 4.1 A sealed, multi-arch component

```yaml
component: {name: vault, version: 2.1.0, prng: CryptographicPRNG}
abi: {prefix: vault, visibility: hidden}
settings: {seed_bytes: 64, key_derivation_rounds: 200000}
params: [{name: aad, kind: bytes, default: vault-v2}]
toolchain:
  select: clang
  arch: [x86_64, arm64]
outputs:
  platform: macos
  types: [shared, c_header, python, sealed]
  sealed: {key_env: GC_LIBRARY_KEY}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
```

```bash
export GC_LIBRARY_KEY="a-long-random-secret"
python tools/gcgen.py --input vault.yaml --include . --build
# → build/vault/macos-universal/libvault.dylib.gcs  (+ tailored loader)
```

### 4.2 Combining two components into one shared library

The pattern: build **alpha** as a PIC static archive, then build **beta** linking
alpha into its shared library. The result is a single `.so`/`.dll`/`.dylib`
containing *both* components, compiled together.

**Step 1 — `alpha.yaml`** (note the distinct `prefix`):

```yaml
component: {name: alpha, version: 1.0.0}
abi: {prefix: alpha}
toolchain: {select: gcc, arch: [x86_64]}
outputs: {types: [static, c_header]}
pipeline: {width: byte, ops: [shuffle, diffuse, avalanche]}
```

```bash
python tools/gcgen.py --input alpha.yaml --include . --build
# → build/alpha/linux-x86_64/libalpha.a  and  alpha.h
```

**Step 2 — `beta.yaml`** links alpha and wires a reversible bridge through the
abstract interface:

```yaml
component: {name: beta, version: 1.0.0}
abi: {prefix: beta}
toolchain:
  select: gcc
  arch: [x86_64]
  include: [build/alpha/linux-x86_64]   # alpha's public header lives here
  libpath: [build/alpha/linux-x86_64]
  link: [alpha]                          # -la pulls libalpha.a into libbeta.so
outputs: {types: [shared, c_header, python]}
pipeline: {width: byte, ops: [mix, chacha_aead]}
extensions:
  - name: bridge
    cpp: |
      // alpha's entry points, declared with C linkage. (We declare prototypes
      // rather than #include "alpha.h" here, because the public header's
      // convenience enum would collide with this component's own ABI enum.)
      extern "C" {
          void* alpha_cipher_create(void);
          void  alpha_cipher_destroy(void*);
          int   alpha_set_password(void*, const uint8_t*, size_t);
          int   alpha_set_electronic_password(void*, const uint8_t*, size_t);
          int   alpha_encrypt(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);
          int   alpha_decrypt(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);
          const char* alpha_last_error(void);
      }
      struct Bridge : IExtension {
          ComponentAPI* api_ = nullptr;
          const char* ext_name() const override { return "bridge"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          static bytes alpha_transform(ComponentAPI& api, const bytes& in, bool fwd) {
              void* h = alpha_cipher_create();
              if (!h) throw std::runtime_error("bridge: alpha create failed");
              auto& k = api.credentials();
              alpha_set_password(h, k.pw.data(), k.pw.size());
              alpha_set_electronic_password(h, k.ep.data(), k.ep.size());
              size_t need = 0;
              int rc = fwd ? alpha_encrypt(h, in.data(), in.size(), nullptr, 0, &need)
                           : alpha_decrypt(h, in.data(), in.size(), nullptr, 0, &need);
              if (rc != 0 && rc != 1) { alpha_cipher_destroy(h); throw std::runtime_error(alpha_last_error()); }
              bytes out(need); size_t got = 0;
              rc = fwd ? alpha_encrypt(h, in.data(), in.size(), out.data(), out.size(), &got)
                       : alpha_decrypt(h, in.data(), in.size(), out.data(), out.size(), &got);
              alpha_cipher_destroy(h);
              if (rc != 0) throw std::runtime_error(alpha_last_error());
              out.resize(got); return out;
          }
          // forward=true on encrypt, false on decrypt → a reversible composition.
          void on_plain(bytes& data, bool forward) override {
              if (api_ && !data.empty()) data = alpha_transform(*api_, data, forward);
          }
      };
      IExtension* bridge_create() { return new Bridge; }
```

```bash
python tools/gcgen.py --input beta.yaml --include . --build
# → build/beta/linux-x86_64/libbeta.so  contains BOTH alpha_* and beta_* exports.
```

Because `on_plain` runs before encrypt and after decrypt, the composition is
`beta.encrypt = alpha.encrypt → beta pipeline` and the exact inverse on decrypt.
The static archive is compiled `-fPIC`, so it fuses cleanly into the shared object.

**Verify the combined exports:**

```bash
nm -D --defined-only build/beta/linux-x86_64/libbeta.so | grep -E 'alpha_|beta_'
```

> **Symbol-collision rule.** Two components linked together must have **distinct
> `component.name` and distinct `abi.prefix`**; otherwise both export `gc_encrypt`
> and the link fails. Distinct prefixes give you two clean ABI surfaces in one
> library.

### 4.3 Forcing whole-archive fusion

A gcgen static archive is a single object, so linking it normally already pulls in
the whole component. For multi-object vendor archives, or to be explicit, use
`link_flags` (and drop the library from `link` so the ordering is yours):

```yaml
# Linux
toolchain:
  link_flags: ["-Wl,--whole-archive", "-Lbuild/alpha/linux-x86_64", "-la", "-Wl,--no-whole-archive"]
# macOS
toolchain:
  link_flags: ["-Wl,-force_load,build/alpha/macos-universal/libalpha.a"]
# MSVC (keep link: [alpha] and libpath set)
toolchain:
  link_flags: ["/WHOLEARCHIVE:alpha.lib"]
```

### 4.4 Injecting a raw `.obj` / `.o`

Object files compiled elsewhere ride in on `link_flags` (they are valid linker
inputs on every family):

```yaml
toolchain:
  link: [alpha]
  link_flags: ["vendor/dsp_kernel.o"]        # or vendor/dsp_kernel.obj on MSVC
```

The result is one combined library: your component + alpha + the vendor object,
compiled and linked together.

### 4.5 A CMake superbuild

Each generated directory is a self-contained CMake project. To build several
components as one tree:

```cmake
cmake_minimum_required(VERSION 3.16)
project(combined LANGUAGES CXX)
add_subdirectory(build/alpha/linux-x86_64)   # defines alpha_static
add_subdirectory(build/beta/linux-x86_64)    # defines beta
target_link_libraries(beta PRIVATE alpha_static)
```

> Merging two *static* archives into a single `.a` is an `ar`/`lib.exe` job outside
> gcgen; the supported fusion vehicle is the **shared** library, which genuinely
> compiles everything together.

---

## 5. The command line, lint, sealing, migration, security

### 5.1 CLI

| Flag | Meaning |
|---|---|
| `--input FILE` | The `cipher.yaml` definition. |
| `--yaml TEXT` | Inline YAML. |
| `--out DIR` | Override `outputs.dir`. |
| `--include DIR` | Header search dir (repeatable). Point at the repo root. |
| `--ext-path DIR` | Python adapter directory (repeatable). |
| `--platform NAME` | Override `outputs.platform`. |
| `--arch NAME` | Override `toolchain.arch` (repeatable). |
| `--build` | Compile after emitting. |
| `--run-tests` | Build and run the harness (implies `--build`). |
| `--lint` | Syntax-check with the toolchain; **no binaries**; transcript to the log. |
| `--emit-only` | Sources + descriptions only (the default). |
| `--log FILE` | Append log / lint transcript. |
| `--verbose` | Echo compiler output. |
| `--list-extensions` | List discoverable adapters. |
| `--fix-header HPP` | Apply the `is_pqc_terminal` hotfix. |
| `--convert GC` | Convert a legacy `.gc` to YAML. |
| `--print-schema` | Print an annotated example definition. |
| `--version` | Version. |

### 5.2 Exit codes

`0` ok · `1` definition error · `2` usage · `3` header set unusable ·
`4` component build failed · `5` auxiliary build failed · `6` tests failed ·
`7` lint found errors.

### 5.3 Lint

`--lint` emits every source, then invokes the selected toolchain's syntax-only
mode (`-fsyntax-only` for gcc/clang/emscripten, `/Zs` for MSVC) on each translation
unit, parses the generated Python bindings, and writes the full transcript to
`--log`. It produces no binaries and exits `7` if anything fails.

### 5.4 Sealing and distribution

`sealed` compiles a tiny sealer **from the repo's own `gc_libseal.hpp`**, seals the
built library, and rewrites the loader and bindings with the real SHAKE256 hash
pins. The blob (`<lib>.gcs`) only opens with the key from `sealed.key_env`. The
tailored loader memory-loads the image (memfd on Linux, a private temp DLL on
Windows, a temp dylib on macOS). Distribution is the sealed blob plus the loader
header; a downloaded component is tailored for its loader to decrypt.

### 5.5 Migrating from `.gc`

```bash
python tools/gcgen.py --convert examples/pool_policies.gc > cipher.yaml
```

Every legacy option is preserved; compiler/path/toolchain knobs land in
`toolchain:`.

### 5.6 The header hotfix

The shipped `genetic_cipher.hpp` uses `std::is_same_v<Operations, TransformPQC>`
(and the ChaCha equivalent) in four places. Those are class templates, so a bare
template-name is not a valid type argument and **every** instantiation is
ill-formed. `--fix-header` inserts the `is_pqc_terminal` / `is_chacha_terminal`
traits and rewrites the four sites, idempotently, with a `.bak` backup. Until it
is applied, builds exit `3`.

### 5.7 Security posture

The mixing operations are reversible data processing, **not authenticated
encryption**. The `chacha_aead` terminal is the only authenticated operation in a
component pipeline; the PQC layer lives in `pqc_crypto.hpp`. `CryptographicPRNG`
is the default; the other engines are experimental and not CSPRNGs. `seed_bytes`
and `key_derivation_rounds` opt into the SHAKE256 wide-seed path. Sealing is
key-gated tamper detection, not a substitute for AEAD.

### 5.8 Known limitations (honest list)

- `toolchain.per_platform` is recorded but not yet merged into effective flags.
- `routines` support `bytes`-in / `bytes`-out only; scalars travel via `params`.
- Pool `phase` is `at_leaf` only; `scope` is `per_message`/`per_round`.
- Merging static archives into one `.a` is a manual `ar`/`lib.exe` step.

---

## License

MIT, as the library. The Time Traveller's flowers were returned by the year
802,701 AD; your `.so`, `.dll`, `.dylib`, and lint log are returned considerably
sooner.
