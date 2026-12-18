# gcgen — the genetic_cipher component factory

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org)
[![C++](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://isocpp.org)
[![C ABI](https://img.shields.io/badge/C%20ABI-v2-orange.svg)](#the-c-abi-and-the-build-chain)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20WASM-lightgrey.svg)](#component-types)
[![Toolchains](https://img.shields.io/badge/toolchains-gcc%20%7C%20clang%20%7C%20MSVC%20%7C%20em++-green.svg)](#the-c-abi-and-the-build-chain)
[![OpenSSL](https://img.shields.io/badge/OpenSSL-3.5%2B-red.svg)](https://www.openssl.org)
[![Lint](https://img.shields.io/badge/check-gcgen%20--lint-brightgreen.svg)](#lint)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

---

## 1. Introduction

**gcgen** is a Python component factory for the
[`genetic_cipher`](https://github.com/amatarazzoconsulting/genetic_cipher) C++20
library. It reads a single YAML definition (`cipher.yaml`) and manufactures
compiled, linkable, loadable cipher components from the library's own headers and
emission templates. It does not re-implement the cryptography; it *orchestrates*
the library, so the generated code and the library never drift apart.

A definition describes a cipher pipeline, optional named ciphers and pools, C++
extensions, a process chain, and a choice of toolchain. gcgen validates the
definition against a fixed allow-list, arranges the C++ headers, emits the
component sources, writes a machine-readable build description, and optionally
drives the compiler. The same definition builds for Linux, macOS, Windows, and
WebAssembly, across one or more CPU architectures.

### The C ABI and the build chain

The mixing core is C++20, but every component's **boundary is C**. Each compiled
component exports a stable `extern "C"` ABI (version 2), a public C header for
callers, and `ctypes` Python bindings. This is deliberate: a C boundary is the
lowest common denominator for FFI, so the same `.so` / `.dll` / `.dylib` / `.wasm`
is consumable from C, C++, Python, Rust, Go, or any runtime that can call a C
function, without a C++ ABI dependency.

gcgen is a build orchestrator, not a compiler. It selects and drives:

| Tool family | Compiler | Archiver | Notes |
|---|---|---|---|
| `gcc` | `g++` | `ar` | `-shared`, `-fPIC`, `-m64/-m32/-march=native` |
| `clang` | `clang++` | `llvm-ar` | `-arch` per CPU; multi-arch macOS → one universal binary |
| `msvc` | `cl` | `lib` | `/LD`, `/Fe`, `/link`, `/LIBPATH`, `.lib` inputs |
| `emscripten` | `em++` | `emar` | `-sSIDE_MODULE=1` → `.wasm`, `wasm32` only |
| `custom` | your path | your path | cross-compilers, vendor toolchains |

It links `libcrypto` automatically (the library includes `pqc_crypto.hpp`), emits
an equivalent **CMake** project and **pkg-config** metadata for every component,
and provides `--lint`, which invokes the toolchain's syntax-only mode
(`-fsyntax-only`, or `/Zs` on MSVC) on every translation unit without producing
binaries. Compiler options, include/library paths, macros, and toolchain selection
all live in the YAML `toolchain:` section — not on the command line.

**Requirements:** Python 3.9+ (PyYAML optional; a built-in subset loader is the
fallback), a C++20 compiler (g++ ≥ 10, clang++ ≥ 12, MSVC 19.29+, or `em++`), and
OpenSSL 3.5+.

---

## 2. Sample section

A minimal, complete component:

```yaml
# hello.yaml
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
# One-time header hotfix (see §9.4); without it builds exit 3.
python tools/gcgen.py --fix-header genetic_cipher.hpp

# Emit sources + build description (no compilation).
python tools/gcgen.py --input hello.yaml --include .

# Syntax-check with the toolchain; no binaries; transcript to the log.
python tools/gcgen.py --input hello.yaml --include . --lint --log lint.log

# Compile and run the harness.
python tools/gcgen.py --input hello.yaml --include . --build --run-tests
```

Output:

```
build/hello/linux-x86_64/
├── include/                 # arranged library headers
├── hello_core.hpp           # pipeline_t, settings, pools, params
├── hello_ext.hpp/.cpp       # abstract extension interface + your C++
├── hello_component.cpp      # C ABI + extends stages + routines
├── hello_loader.hpp         # hash-pinned loader
├── hello.h                  # public C header
├── hello.py                 # ctypes bindings
├── libhello.so              # the compiled component
├── component.json           # machine-readable build description
└── CMakeLists.txt           # equivalent CMake build
```

Call it from Python:

```python
import ctypes as C
lib = C.CDLL("./build/hello/linux-x86_64/libhello.so")
h = lib.gc_cipher_create()
lib.gc_set_password(h, b"PASSWORD", 8)
lib.gc_set_electronic_password(h, b"ELECTRONIC", 10)
n = C.c_size_t()
lib.gc_encrypt(h, b"hello", 5, None, 0, C.byref(n))     # size query
buf = C.create_string_buffer(n.value)
lib.gc_encrypt(h, b"hello", 5, buf, n.value, C.byref(n))
```

---

## 3. Component types

Every output lands in `build/<component>/<platform>-<arch>/`. macOS with several
architectures collapses to one `macos-universal/` directory. Platform labels are
`linux`, `macos`, `windows`, and `wasm`. The `core/ext/component/loader` sources,
`include/`, `component.json`, and `CMakeLists.txt` are always emitted; the types
below add artifacts.

### 3.1 `shared`
The dynamic component: `lib<name>.so`, `lib<name>.dylib`, `<name>.dll`, or
`<name>.wasm`. This is the primary product — a self-contained cipher library with
the C ABI, your extensions, and the process chains compiled in. Enable it for any
component you intend to load at runtime.

```yaml
outputs: {types: [shared]}
```

### 3.2 `static`
A static archive, `lib<name>.a` or `<name>.lib`, compiled **`-fPIC`** so it can be
fused into a shared library later (see §8). Use it when another component or
application will link this one statically into a combined binary.

```yaml
outputs: {types: [static, c_header]}
```

### 3.3 `c_header`
The public C header `<name>.h`: the ABI contract for *callers*. It declares every
exported function with C linkage and the return-code enum. Ship it beside the
library so consumers can compile against a stable surface without the C++ headers.

```yaml
outputs: {types: [shared, c_header]}
```

### 3.4 `python`
`ctypes` bindings `<name>.py`, requiring no build step. They are hash-pinned to the
library (and retargeted to `abi.prefix`), so a mismatched or tampered library is
rejected at load. The fastest way to exercise a component from a script.

```yaml
outputs: {types: [shared, python]}
```

### 3.5 `tests`
A round-trip / throughput harness `<name>_tests.cpp`. Built and run with
`--run-tests`; it writes `<name>_stats.jsonl`. Use it in CI to prove the pipeline
encrypts and decrypts symmetrically at the declared widths.

```yaml
outputs: {types: [shared, tests]}
```

### 3.6 `console`
A command-line front-end `<name>_console.cpp` for encrypting/decrypting from a
shell, driven by the same credentials and parameters as the ABI. Handy for manual
verification and scripting.

```yaml
outputs: {types: [shared, console]}
```

### 3.7 `fileproc`
A file/directory/bundle processor `<name>_files.cpp` built on the library's
fileapi (`DirectoryManager`). It encrypts or decrypts files, directories, and
single-file bundles, preserving the archive metadata the library maintains.

```yaml
outputs: {types: [shared, fileproc]}
```

### 3.8 `socket`
The encrypted-socket component `<name>_socket.hpp` plus a two-program demo
`<name>_socket_demo.cpp`. It provides a handshake, per-direction keys, and
encrypt-then-MAC framing. **Required by `socket` process-chain stages.** See the
capstone in §7.

```yaml
outputs: {types: [shared, socket]}
```

### 3.9 `app`
A real application `<name>_app.cpp` from your `application:` `main()`, compiled
with `core::` and `ext::` in scope and your extension blocks included. Use it to
ship a multi-platform program built on the component, not just a library.

```yaml
outputs: {types: [app]}
application:
  name: hello_app
  cpp: |
    int main() { return 0; }
```

### 3.10 `cmake`
The CMake build description. Always written; listing it is explicit intent. Each
generated directory is a self-contained CMake project, so several components can
be combined with `add_subdirectory` (§8).

### 3.11 `pkgconfig`
`<name>.pc` metadata for `pkg-config`, so autotools/meson consumers can discover
the include path and link flags.

```yaml
outputs: {types: [shared, c_header, pkgconfig]}
```

### 3.12 `sealed`
The library sealed and hash-pinned for a specific loader: `<lib>.gcs` plus a
tailored loader. gcgen compiles a tiny sealer from the repo's own `gc_libseal.hpp`,
seals the built library, and rewrites the loader/bindings with the real SHAKE256
pins. The blob only opens with the key from `sealed.key_env`. Requires `shared`.
See §9.3.

```yaml
outputs:
  types: [shared, sealed]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}
```

---

## 4. The YAML format: sections and options

The parser accepts PyYAML or the built-in subset loader (nested maps/lists, flow
`[..]`/`{..}`, block scalars `|`/`>`, quotes, comments). **Tabs are rejected.**

### 4.1 `component:`
| Option | Type | Default | Meaning |
|---|---|---|---|
| `name` | identifier | `component` | Namespaces, file names, library names derive from it. |
| `version` | semver | `1.0.0` | Reported by `<p>_component_version`. |
| `prng` | enum | `CryptographicPRNG` | See §5.3. |
| `description` | block string | — | Copied verbatim into every output as the header comment. |

### 4.2 `abi:`
| Option | Type | Default | Meaning |
|---|---|---|---|
| `prefix` | identifier | `gc` | Prefix for every exported symbol. **Distinct per component when combining libraries.** |
| `visibility` | `default`/`hidden` | `default` | `hidden` adds `-fvisibility=hidden`; only `GC_EXPORT` symbols stay visible. |
| `version` | int | `2` | Checked against the pinned ABI; mismatch warns. |
| `public_header` | bool | — | Informational; the `c_header` output type emits the header. |

### 4.3 `settings:`
A flat map validated against the live `EncryptionSettings` table. Booleans accept
`yes/no/true/false/1/0`; integers accept `0x…`; reals must be non-negative.

| Key | Type | Default | Effect |
|---|---|---|---|
| `scatter_passes` | int | 3 | live |
| `shuffle_passes` | int | 2 | live |
| `diffusion_rounds` | int | 10 | live |
| `noise_level` | real | 0.1 | live |
| `enable_rotation` / `enable_flip` | bool | true | live |
| `minimum_encrypted_size` | int | 4096 | live |
| `shape_coverage` | real | 95.0 | live |
| `shape_subdivision` | real | 80.0 | live |
| `shape_min_size` | int | 8 | live (≥2) |
| `shape_max_size` | int | 1024 | live (≥min) |
| `shape_recursive` | bool | true | live |
| `shape_depth` | int | 3 | live |
| `key_derivation_rounds` | int | 10000 | live (≥1) |
| `seed_bytes` | int | 0 | live; 0=auto, else power of two in [16, 1 MiB] |
| `container_chunk_size` | int | 4096 | container |
| `chunk_size`, `file_access_mode`, `parallel_threads`, `window_size`, `stream_buffer_size`, `read_buffer_size`, `preserve_timestamps`, `enable_avalanche_boost`, `delete_input_after_encryption`, `enable_3d_shapes`, `enable_adaptive_shapes`, `enable_adaptive_noise`, `enable_white_noise`, `enable_pink_noise`, `enable_brown_noise`, `enable_gaussian_noise`, `enable_impulse_noise`, `enable_quantum_noise` | various | — | **ignored** on the component path (accepted, warned, commented out). |

*Effect:* **live** = written and read by the header; **container** = used to build
the `container_t`; **ignored** = present but never read on this path.

### 4.4 `params:`
```yaml
params:
  - {name: aad, kind: bytes, default: vault-v2}
  - {name: rounds, kind: u64, required: true}
```
`kind` ∈ `u64, u32, bool, text, bytes`. `required` or `default`. Parameters
serialize to a canonical TLV in declaration order and fold into the API seed. A
param named **`aad`** (`bytes`/`text`) becomes the AEAD associated data when the
pipeline ends in `chacha_aead`.

### 4.5 `toolchain:`
```yaml
toolchain:
  select: clang
  std: c++20
  opt: 2
  arch: [x86_64, arm64]
  compilers:
    gcc: {cxx: g++, ar: ar}
    clang: {cxx: clang++, ar: llvm-ar}
    msvc: {cxx: cl, ar: lib}
  include: [.]
  libpath: [/opt/local/lib]
  link: [ssl, z]
  define: [GC_HARDENED=1]
  static_runtime: false
  compile_flags: [-Wall]
  link_flags: [-Wl,--as-needed]
```
| Option | Meaning |
|---|---|
| `select` | `gcc`/`clang`/`msvc`/`emscripten`/`custom`. |
| `compilers.<family>.cxx/.ar` | Compiler/archiver overrides (cross-compilers). |
| `std` / `opt` | Standard; optimization `0/1/2/3/s`. |
| `arch` | `x86_64 x86 aarch64 arm64 wasm32 native`. Linux: `-m64/-m32/-march=native`; macOS: `-arch` per CPU (multi → universal); MSVC: host-determined; Emscripten: `wasm32` only. |
| `include` / `libpath` / `link` / `define` | `-I`/`-L`/`-l`/`-D` (or MSVC equivalents). `crypto` auto-linked. |
| `static_runtime` | `-static-libgcc -static-libstdc++`. |
| `compile_flags` / `link_flags` | Raw flags; `link_flags` also injects extra `.obj`/`.o` and whole-archive directives (§8). |

> `per_platform` is parsed and recorded in `component.json` but not yet merged
> into effective flags; use a YAML per platform or `--platform`/`--arch` meanwhile.

### 4.6 `outputs:`
`dir` (default `build`), `platform` (`auto`/`linux`/`macos`/`windows`), `types`
(§3), and `sealed: {key_env, keep_plain}`.

### 4.7 `pipeline:`
`width` (keywords `bit1 bit2 bit3 nibble bit5 bit6 byte word16 word32 word64 block`,
or an integer **1..64 or 128**; 65..127 rejected), `modes` (the `BitModeList`), and
`ops` (ordered). Op forms: bare name, single-key map (`shuffle: {passes: 4}`), or
`{op: shuffle, passes: 4}`. Per-op overrides: `grain`, `mixers`, `rounds`,
`passes`, `level`, `percent`. Settings are global — last writer wins, with a warning.

### 4.8 `ciphers:`
Named member ciphers, each with its own `settings` (inheriting the component's)
and `pipeline`. Referenced by pools.

### 4.9 `pools:`
See §5.2 for the full scheduling reference.

### 4.10 `adapters:`
Python `BaseAdapter` extensions, applied only when named: `{use: <name>, options:
{…}}`. Discovery: `--ext-path`, or `extensions/` beside the input/cwd/tool. Unknown
name is a hard error. Hooks: `configure`, `defaults`, `operations`, `settings`,
`define`, `validate`, `headers`, `emit`.

### 4.11 `extensions:` (C++, the abstract interface)
Your `cpp` is placed verbatim in `namespace <name>_ext` and compiled into the
component. It implements the abstract **`IExtension`** interface and is registered
by a factory (`init:`, default `<name>_create`) returning `IExtension*`.

| Method | Fires when |
|---|---|
| `on_attach(ComponentAPI&)` | Handle creation. |
| `on_plain(bytes&, bool)` | Plaintext side (before encrypt / after decrypt). **Must be reversible or read-only.** |
| `on_cipher(const bytes&, bool)` | Ciphertext observation (const). |
| `on_container(container_t&, bool)` | Container surface (`extends` stage, `apply: container`). |
| `on_input(bytes&)` | Generalized data input (`extends` source). |
| `on_output(bytes&)` | Generalized data output (`extends` sink). |
| `on_frame(bytes&, bool)` | Socket stage. |
| `on_file(const string&, bytes&, bool)` | File stage. |
| `on_event(const char*, const uint8_t*, size_t)` | Generic event tap. |

`ComponentAPI` exposes the library: `credentials()`, `directory()` (the
`DirectoryManager` fileapi), `settings()`, `make_container(chunk, mode)`,
`encrypt/decrypt(bytes)`, and static `read_file/write_file/log`.

### 4.12 `process:` (chains) and the `extends` stage
Chains compile to `chain_run_<i>`, reachable via `<p>_chain_run`. The generalized
extension stage is **`extends`** (there is no keyboard-specific source):

```yaml
process:
  chains:
    - name: ingress
      stages:
        - {type: extends, name: tap, apply: input}     # source: extension supplies bytes
        - {type: buffer, chunk: 4096, width: byte, flush: 64}
        - {type: pipeline, direction: encrypt}
        - {type: extends, name: tap, apply: output}    # sink: extension consumes bytes
```

| Stage | Options | Semantics |
|---|---|---|
| `extends` | `name`, `apply: input/plain/cipher/container/output` | Source (first, `input`), filter (middle), or sink (last, `output`). |
| `stdin` | — | Source; reads all stdin. |
| `buffer` | `chunk`, `width`, `flush` | Accumulates into a `container_t`; emits/resets at `total_bytes ≥ flush` (0 = every call). |
| `pipeline` | `direction` | `core::transform`. |
| `pool` | `pool`, `rounds`, `seed`, `direction` | Runs a named pool. |
| `socket` | `host`, `port` | Lazy connect with handle credentials; send. Needs `socket` output. |
| `file` | `path`, `direction` | Read/write a file. |
| `stdout` | — | Write to stdout. |
| `callback` | — | Invoke the sink set by `<p>_set_sink`. |

A generalized input entry point `<p>_feed(handle, in, n)` drives input-bound
chains.

### 4.13 `routines:`
Exported `<prefix>_<name>` bound to a chain; `returns: bytes`, `args` exactly one
`bytes` input (scalars via `params`).

### 4.14 `application:` / `declares:`
`application: {name, cpp}` supplies `main()` for the `app` type. `declares:` is a
list of verbatim C++ lines injected at global scope into the core header (legacy
compatibility).

---

## 5. Pipelines, pools, scheduling, and PRNG in use

### 5.1 Pipeline samples

```yaml
# A byte-wide mixing pipeline with an authenticated terminal.
pipeline:
  width: byte
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 3}
    - diffuse: {rounds: 12}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead
```

```yaml
# A 128-bit block pipeline using the wide buffer transform.
pipeline:
  width: block
  ops: [buffer_bitwise128, chunk_permute, cascade]
```

```yaml
# Mixed-width mode cycling.
pipeline:
  width: word32
  modes: [byte, word16, word32]
  ops: [push_mode, word_mix, mode_cycle, pop_mode]
```

### 5.2 Pools and pool scheduling

A pool is a **separate generated API** (`<p>_pool_encrypt/decrypt`), not a stage in
`pipeline_t`. The seed and round count are runtime arguments. Members are named
ciphers; a member whose width differs re-views the container (requires
`max % min == 0`). Terminal/growth stages are forbidden in members.

```yaml
ciphers:
  fast:  {pipeline: {width: byte,   ops: [shuffle, mix]}}
  deep:  {pipeline: {width: word16, ops: [arith_add, arith_mul]}}
  wide:  {pipeline: {width: word32, ops: [word_mix, cascade]}}

pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    scope: per_message
    run: [1, 4]
    members: [{cipher: fast, weight: 1}, {cipher: deep, weight: 5}]
  core:
    selection: shuffle_cycle
    rotation: ping_pong
    scope: per_round
    run: [2, 2]
    members: [fast, wide]
  egress:
    selection: sequence
    sequence: [0, 1, 0]
    run: [1, 1]
    members: [deep, wide]
```

| Option | Values | Meaning |
|---|---|---|
| `selection` | `random`, `round_robin`, `shuffle_cycle`, `weighted_random`, `sequence` | How a member is chosen each step. |
| `rotation` | `forward`, `reverse`, `ping_pong`, `random_permutation` | The order members are visited. |
| `traversal` | `select_one_leaf`, `all_leaves`, `depth_first`, `breadth_first` | Non-`select_one_leaf` requires `selection: random`. |
| `phase` | `at_leaf` | Only `at_leaf` is supported (cipher leaves). |
| `scope` | `per_message`, `per_round` | Whether the run length is drawn once per message or per round. |
| `run` | `[min, max]` | Run-length range (min ≥ 1). |
| `members` / `weights` / `sequence` | — | Members; one positive `uint32` weight each; zero-based indexes for `sequence`. |

**Scheduling semantics.** `weighted_random` draws proportional to weights;
`round_robin` visits in rotated order; `shuffle_cycle` shuffles then cycles;
`sequence` walks the explicit index list; `random` draws uniformly. `rotation`
reorders the visit sequence (`ping_pong` goes forward then back). `scope:
per_round` forces a run of 1 each round; `per_message` draws a run in `[min,max]`.
The schedule depends only on `(seed, rounds, lo, hi, N)` — never on the data or
key — so decrypt regenerates it and walks it backwards. Each round has its own key
context, so repeating a member never repeats a keystream.

### 5.3 PRNG selection and use in components

```yaml
component:
  prng: CryptographicPRNG     # the CSPRNG; default
settings:
  seed_bytes: 64              # opt into the SHAKE256 wide-seed path
  key_derivation_rounds: 200000
```

`CryptographicPRNG` is the production choice. `GeneticPrng`, `LegacyGeneticPrng`,
`EnhancedPrng`, `ChaChaPrng`, and `UltimatePrng` are experimental and **not**
CSPRNGs; they are wrapped by `SelectablePrng`. Every operation's PRNG is reseeded
from a token derived from its index and tag identity, so forward and inverse draw
the same values. `seed_bytes` (0 = auto) and `key_derivation_rounds` control the
SHAKE256 wide-seed derivation from the electronic password, API seed, and user
password.

---

## 6. Grain: the Gray-code layer

Grain is a per-position value bijection layered onto **grain-family** operations
via `GrainStore<GrayCodeStyle::…>`. A `grain:` list selects one or more styles;
`grain_apply_value` / `grain_inverse_value` apply and undo them per element
position. Only grain ops accept a grain list. The five styles:

**Standard.** The classic reflected Gray code, `x ^ (x >> 1)`. It is a bijection on
the element width, so adjacent values differ in one bit, and the inverse is the
prefix-XOR fold. As a grain style it is the baseline encoding: cheap, invertible,
and the reference against which the other styles are parameterized. Use it when
you want the Gray-code diffusion without additional structure.

**Shifted.** A Gray-code-family variant that applies the reflected encoding after a
position-dependent shift of the element, then masks back to the width. The shift
decorrelates the encoding from the raw value so identical plaintext values at
different positions do not produce identical grain output. It remains a bijection
and is undone by the inverse shift after the Gray fold.

**Left.** A left-oriented variant of the Gray fold: the mixing XOR propagates from
the low bits toward the high bits rather than the reflected right fold. It changes
the direction of bit diffusion while preserving invertibility, which matters when
composing several grain styles whose diffusion directions should not all align.

**Split.** Splits the element into two fields and applies a Gray-style fold to each
field independently before recombining. The field boundary is width-aware, so the
style stays a bijection at non-byte widths. Splitting localizes diffusion within
fields, which is useful when the element carries two logical sub-values that should
mix internally before the surrounding operation mixes across the whole element.

**Rotated.** Applies a width-bounded rotation around the Gray fold, with the
rotation amount derived per position. The rotation moves the diffusion boundary so
the encoding is not anchored to a fixed bit offset. Like the others it is exactly
invertible; the inverse un-rotates after the Gray fold. Combining `rotated` with
`standard` in one `grain:` list gives two decorrelated encodings per position.

```yaml
pipeline:
  width: word16
  ops:
    - arith_add: {grain: [standard, rotated]}
    - arith_mul: {grain: [split]}
```

---

## 7. The operation catalogue

Each operation is reversible; the pipeline inverse is the reverse composition.
Descriptions state family, effect, width floor, and composition rules; the
authoritative implementation is `genetic_cipher.hpp`. **Mixers change values;
transforms change positions.** An operation that does both is a design error and
is split into the two families.

### 7.1 Grain-family operations (accept a `grain:` list)

**scatter** (`Scatter`). A positional transform that redistributes element
positions under PRNG control, spreading localized structure across the container.
It accepts a grain list and is undone by regenerating the same placement from the
reseeded PRNG. Use it early in a pipeline to break positional correlation before
value mixing.

**shuffle** (`Shuffle`). A positional transform that permutes elements according to
a PRNG-generated permutation, repeated `shuffle_passes` times (or a per-op
`passes`). It is the workhorse positional mixer: cheap, fully reversible, and
controlled by the same seed on both directions. Pair it with a value mixer so both
position and value are disturbed.

**diffuse** (`Diffuse`). A value mixer that spreads each element's influence across
neighbors over `diffusion_rounds` (or per-op `rounds`). It is the primary
value-diffusion stage; more rounds increase avalanche at proportional cost. Place
it after positional transforms so the spread acts on already-decorrelated positions.

**mix** (`Mix`). The general value mixer: a PRNG-keyed combination of elementary
value operations on each element. It accepts a grain list and is the default
"value disturbance" stage when you do not need a specific arithmetic or bitwise
operation. Use it as a lightweight companion to `shuffle`.

**mix_rotate_xor** (`MixRotateXor`, width ≥ 2). Rotates each element by a
PRNG-selected amount in `[1, w-1]`, then XORs a PRNG mask; the inverse un-XORs then
un-rotates with the same draws. Rotation by zero is the identity and is excluded.
It is a compact, fast value mixer with good bit dispersion for its cost.

**hash_chain_mixer** (`HashChainMixer`). A value mixer that chains a hash-derived
keystream through the elements, feeding each element's mix from the running chain
state. It accepts a grain list and provides sequential dependence so a change
early in the container propagates forward. Useful when you want hash-style
diffusion without an AEAD terminal.

**permute** (`Permute`). A positional transform applying a PRNG permutation to the
whole container. Unlike `shuffle` it is a single full permutation rather than
reduced passes, and it accepts grain. Use it when you want one decisive positional
rearrangement rather than several lighter ones.

**rotate** (`Rotate`). A positional transform that rotates the element sequence by
a PRNG-selected offset. It is the positional analogue of a bit rotation: cheap and
exactly invertible, but only moves positions cyclically. Combine with a non-cyclic
permutation to avoid a purely cyclic positional structure.

**flip** (`Flip`). A positional transform that reverses or mirrors element order
under PRNG control. It is an involution-style rearrangement; the inverse restores
the original order from the same draw. Use it as a low-cost positional disturbance
between heavier stages.

**swap** (`Swap`). A positional transform that exchanges PRNG-selected element
pairs. It is sparse and local compared to a full permutation, and accepts grain.
Useful for targeted positional disruption without the cost of permuting everything.

**buffer_bitwise** (`BufferBitwiseTransform`). A grain-family transform that applies
bitwise mixing across the buffered element window. It accepts grain and operates on
the staged bulk values for throughput. Use it for wide bitwise diffusion when the
container is processed in bulk.

**buffer_bitwise128** (`BufferBitwiseTransform128`, width ≥ 128). The 128-bit variant
of the buffered bitwise transform, operating on wide elements through the wide
accessors rather than the scalar bulk window. Required for `block`-width bitwise
diffusion; it cannot use the 64-bit bulk window.

**radix_dictionary** (`RadixDictionaryTransform`). A grain-family transform that
remaps elements through a PRNG-derived radix dictionary, substituting values via a
reversible table keyed by the seed. It accepts grain. The dictionary is regenerated
identically on decrypt, so the substitution is exactly undone.

**arith_negate** (`ArithmeticNegate`). A value mixer computing the modular negation
of each element at the element width. It is an involution up to the width mask and
accepts grain. Use it for arithmetic disturbance that is its own inverse structure.

**arith_add** (`ArithmeticAdd`). Adds a PRNG-derived per-element value modulo the
element width; the inverse subtracts the same draw. It accepts grain and is the
basic arithmetic mixer. Cheap and fully reversible, it pairs well with `arith_mul`.

**arith_sub** (`ArithmeticSub`). Subtracts a PRNG-derived per-element value modulo
the width; the inverse adds it back. It accepts grain and is the directional
complement of `arith_add`. Use both when you want add/sub symmetry in the schedule.

**arith_mul** (`ArithmeticMul`). Multiplies each element by a PRNG-derived **odd**
factor modulo the width; oddness guarantees a multiplicative inverse exists, so the
inverse multiplies by the modular inverse. It accepts grain. This is the strongest
basic arithmetic mixer because multiplication diffuses across bits.

**arith_div** (`ArithmeticDiv`). The inverse-structured companion of `arith_mul`:
it multiplies by the modular inverse of a PRNG odd factor, so the forward/inverse
pair is exact. It accepts grain. Use it to balance a multiplication-heavy schedule.

**byte_swap** (`ByteSwap`, width ≥ 16). Reverses the order of the whole bytes within
each element, leaving any bits above the whole bytes untouched so it stays a
bijection at widths like 20. It accepts grain. Use it for byte-endian disturbance.

**byte_reverse** (`ByteReverse`, width ≥ 8). Reverses the bits within each whole
byte of the element, preserving high partial bits. It accepts grain and is a
per-byte bit mirror. Cheap and useful for breaking byte-local bit patterns.

**byte_rotate** (`ByteRotate`, width ≥ 16). Rotates the whole bytes of each element
by a PRNG amount in `[1, bytes-1]`; the inverse rotates by the complement. It
accepts grain. Use it for byte-position diffusion within wide elements.

**word_swap** (`WordSwap`, width ≥ 32, even). Swaps the low and high halves of each
element. It accepts grain and requires an even width so the halves are equal. A
fast half-exchange that moves high-bit structure into the low half.

**word_mix** (`WordMix`, width ≥ 32, even). Mixes the halves: `low ^= high`, then
`high ^= (low << 1)` masked to the half width. It accepts grain and is exactly
invertible by reversing the two steps. A compact cross-half diffusion stage.

**xorshift** (`TransformXorShift`). The masked xorshift triple: `x ^= x<<13`,
`x ^= x>>7`, `x ^= x<<17`, each masked to the width; the inverse undoes each
shift-XOR in reverse. It accepts grain. A classic, fast, well-understood bit mixer.

**chacha_legacy** (`TransformChaCha`). A ChaCha-style quarter-round applied to
groups of four elements (add/XOR/rotate with the 32/24/16/12 rotation constants),
masked to the width; the inverse unwinds the quarter-round in exact reverse. It
accepts grain. This is a *mixing* transform, **not** the AEAD terminal.

**sbox** (`TransformSbox`). Substitutes each whole byte through the AES S-box (and
the inverse S-box on decrypt), preserving partial high bits. It accepts grain. Use
it for non-linear byte substitution in the mixing layer.

**chunk_permute** (`ChunkPermute`). Permutes full 64-element chunks under a PRNG
permutation; only whole chunks participate so a short trailing chunk is never
truncated. It accepts grain. Use it for coarse positional mixing at chunk scale.

**chunk_cascade** (`ChunkCascade`). XORs each 32-element chunk with the next chunk;
the inverse walks the chunks in reverse. It accepts grain. A coarse sequential
diffusion across chunk boundaries.

**cascade** (`Cascade`). The sequential feed-forward `data[i+1] ^= data[i]`; the
inverse walks backward. It accepts grain. The simplest sequential diffusion stage,
useful for chaining influence across the whole container.

**spiral** (`Spiral`). XORs each element with a rotated earlier element at a bounded
stride (`min(7, n-1)`), a spiral-style feedback; the inverse walks in reverse. It
accepts grain. A short-range positional/value feedback hybrid kept reversible by
order.

**interleave** (`Interleave`). Splits the container into halves and interleaves them
(and de-interleaves on inverse), handling odd lengths. It accepts grain. A
deterministic positional spread that separates adjacent elements.

**entangle** (`Entangle`). Draws PRNG index pairs and XORs the higher index from the
lower; the inverse applies the same pairs in reverse. It accepts grain. A sparse,
random long-range coupling between elements.

**fractal_permute** (`FractalPermute`). Recursively collects and applies swaps in a
divide-and-conquer (fractal) pattern over the container; the inverse replays the
swaps in reverse. It accepts grain. Use it for multi-scale positional mixing.

### 7.2 Bitwise operations

**not** (`BitwiseNot`). Bitwise complement of each element at the width. An
involution and the simplest value disturbance; use it to flip all bits between
heavier stages.

**rotl** (`BitwiseRotL`). Left bit-rotation within the element width. Reversible by
the matching right rotation; use it to move bit positions without losing bits.

**rotr** (`BitwiseRotR`). Right bit-rotation within the width, the inverse
direction of `rotl`. Together they give lossless bit-position movement.

**reverse** (`BitwiseReverse`). Reverses the bit order of each element. An
involution that mirrors the bit pattern; useful for breaking bit-order structure.

**swap_nibbles** (`BitwiseSwapNibbles`). Exchanges the nibbles within each byte.
An involution at byte granularity; a cheap intra-byte disturbance.

**gray** (`BitwiseGrayCode`). Applies the Gray-code encoding to each element (the
value-level counterpart of the grain layer). Reversible by the Gray fold; use it
when you want Gray diffusion as a standalone stage rather than per-position grain.

**xor** (`BitwiseXor`). XORs a PRNG-derived per-element mask. An involution with the
same draw; the basic keyed value disturbance.

**and** (`BitwiseAnd`). Bitwise AND with a PRNG-derived mask. As a standalone mixer
it is constrained; it is provided for schedules that combine it with complementary
operations to remain reversible.

**or** (`BitwiseOr`). Bitwise OR with a PRNG-derived mask, the complement of `and`.
Like `and`, it is used in combination within a reversible schedule.

### 7.3 Mixer packs (accept a `mixers:` list: `xor add rotate multiply`)

**avalanche** (`Avalanche`). A four-state `mix64` feedback generator produces a
per-element keystream that is XORed into the value, with the selected mixer chain
applied before/after depending on direction. It is the thorough value-diffusion
pack; use it late in a pipeline to maximize avalanche.

**chaos_inject** (`ChaosInject`). Draws three random steps per element from six
kinds (XOR, add/sub, rotate, odd-multiply, shift-XOR, field negate/XOR) and applies
them forward or in reverse. A stochastic, key-scheduled disturbance pack.

**buffer_mixer** (`BufferMixer`). Pairs elements across a 256-element block offset,
mixing one with a rotated feedback of the other plus a PRNG key, with the mixer
chain around it. A block-scale value coupler.

**dual_block_weave** (`DualBlockWeave`). A Feistel pair across a 128-element block
plus a PRNG-selected mixer schedule on both halves. A structured two-block weave
with strong cross-half diffusion.

**instruction_cascade** (`InstructionCascade`). Builds a three-instruction random
program per element from twelve op kinds (XOR, add, rotate, negate, field ops,
shift-XORs, odd-multiply, compounds) and executes it forward or backward. A
programmatic disturbance pack.

**state_machine_mix** (`StateMachineMix`). Drives element mixing from a small
PRNG-seeded state machine whose transitions select the per-element operation. The
state sequence is regenerated on decrypt, keeping it reversible.

**loop_fusion** (`LoopFusion`). Fuses several mixing loops into one pass over the
bulk window, applying the selected mixer chain in a combined schedule. A
throughput-oriented pack that reduces passes over the container.

**block_resonance** (`BlockResonance`). Couples elements within a block through a
resonant feedback schedule keyed by the PRNG, spreading influence across the block.
A block-local diffusion pack.

### 7.4 Mode operations

**push_mode** (`PushMode`). Pushes a PRNG-selected mode from the `ModeList` onto the
mode stack and XORs the data in lanes of that mode's width. The inverse pops and
un-XORs. Use it to introduce mixed-width lane mixing.

**pop_mode** (`PopMode`). Pops the mode stack and XORs in the popped mode's lanes;
the inverse re-pushes. The complement of `push_mode`.

**switch_mode** (`SwitchMode`). Swaps two modes on the stack under PRNG control and
XORs in a drawn mode's lanes. Reorders the active mode schedule.

**mode_cycle** (`ModeCycle`). Rotates the mode stack by a PRNG offset and XORs in the
resulting mode's lanes; the inverse rotates back. Cycles which mode is active.

**mode_feedback** (`ModeFeedback`). Replaces the top mode with a keystream-derived
mode and XORs in its lanes. A data-independent feedback that stays reproducible.

### 7.5 Parallel and noise operations

**parallel_scatter** (`ParallelScatter`). The parallel-lane variant of scatter,
distributing positions across worker lanes. Use it for throughput on large
containers; the lane structure is part of the schedule.

**parallel_shuffle** (`ParallelShuffle`). The parallel-lane shuffle, permuting within
the lane structure for throughput. The lane count is fixed and reproducible.

**parallel_diffuse** (`ParallelDiffuse`). The parallel-lane diffusion stage; its
logical lane count is part of the wire format, so changing it changes ciphertext.
Use it for large-container diffusion at speed.

**noise_white** (`NoiseWhite`). Injects white (uniform) noise at `noise_level` (or
per-op `level`), gated by the noise settings. A flat-spectrum value disturbance.

**noise_pink** (`NoisePink`). Injects pink (1/f) noise, weighting low frequencies
more heavily. A correlated disturbance distinct from white noise.

**noise_brown** (`NoiseBrown`). Injects brown (1/f²) noise, a random-walk-style
correlated disturbance with strong low-frequency content.

**noise_gaussian** (`NoiseGaussian`). Injects Gaussian-distributed noise using the
PRNG's Gaussian generator. A statistically shaped disturbance.

**noise_impulse** (`NoiseImpulse`). Injects sparse impulse noise — occasional large
perturbations rather than continuous small ones. A spiky disturbance profile.

**noise_quantum** (`NoiseQuantum`). A quantum-style noise schedule drawing from the
PRNG's quantized distribution. A discrete-valued disturbance profile.

**noise_adaptive** (`NoiseAdaptive`). Adapts the noise intensity to the data under
the adaptive-noise settings. A data-responsive disturbance.

**noise_structured** (`NoiseStructured`). Injects noise with structural pattern
rather than pure randomness, shaped by the schedule. A patterned disturbance.

**noise_chaotic** (`NoiseChaotic`). Injects noise from a chaotic-map-style schedule
keyed by the PRNG. A deterministic-chaos disturbance profile.

**spiral_transform** (`SpiralTransform`). A geometric positional transform that
traverses the container in a spiral ordering. A shape-family positional mixer.

**voronoi_transform** (`VoronoiTransform`). A geometric transform partitioning the
container into Voronoi-style regions and permuting within/across them. A
region-based positional mixer.

**fractal_transform** (`FractalTransform`). A geometric transform applying a
fractal subdivision ordering to positions. Multi-scale positional mixing.

**mobius_transform** (`MobiusTransform`). A geometric transform applying a
Möbius-style mapping to the positional layout. A non-orientable positional mixer.

**hyperbolic_transform** (`HyperbolicTransform`). A geometric transform using a
hyperbolic-space-style layout mapping. A non-Euclidean positional mixer.

**nested_subdivide** (`NestedSubdivide`). Recursively subdivides regions and permutes
within the subdivision tree, controlled by the shape-distribution settings. A
hierarchical positional mixer.

**strip_band_weave** (`StripBandWeave`). Weaves strip/band regions of the container
together positionally. A band-interleaving positional mixer.

### 7.6 Shape operations

**square** (`SquareTransform`). A shape transform mapping the container onto square
regions and permuting within them, driven by `shape_coverage`, `shape_subdivision`,
and the recursion settings. The baseline geometric mixer.

**circle** (`CircleTransform`). The circular-region counterpart of `square`,
partitioning into circular regions. A radial positional mixer.

**triangle** (`TriangleTransform`). Triangular-region subdivision and permutation.
A three-sided geometric mixer.

**pentagon** (`PentagonTransform`). Pentagonal-region subdivision and permutation.
A five-sided geometric mixer.

**hexagon** (`HexagonTransform`). Hexagonal-region subdivision and permutation, a
tiling-friendly geometry. A six-sided geometric mixer.

**octagon** (`OctagonTransform`). Octagonal-region subdivision and permutation. An
eight-sided geometric mixer.

**modexp** (`ModExpTransform`, width ≥ 4). A number-theoretic transform using modular
exponentiation to drive the positional/value mapping. Reversible via the inverse
exponent structure at the width.

**discretelog** (`DiscreteLogTransform`, width ≥ 4). The discrete-logarithm
counterpart of `modexp`, using the log mapping. A number-theoretic mixer.

**prime_index** (`PrimeIndexPermute`). Permutes positions indexed by primes,
selecting prime-indexed elements for rearrangement. A number-theoretic positional
mixer.

**prime_cascade** (`PrimeFactorCascade`). Cascades influence according to prime
factorization of indices. A number-theoretic sequential mixer.

**continued_fraction** (`ContinuedFractionTransform`). Uses continued-fraction
expansions to drive the mapping. A number-theoretic mixer with irrational-rotation
structure.

**stern_brocot** (`SternBrocotPermute`). Permutes via the Stern–Brocot tree ordering
of rationals. A number-theoretic positional mixer.

### 7.7 Terminal and growth

**chacha_aead** (`TransformChaCha20Poly1305`). The **only authenticated operation**
in a component pipeline. Must be last, only one, width ≤ 64 and a byte multiple,
and not inside a pool member. It provides ChaCha20-Poly1305 AEAD; a param named
`aad` becomes the associated data. Without it, the mixing layer is reversible data
processing, **not** authenticated encryption. (`pqc` is rejected in components
because it needs ML-KEM key objects a component cannot carry.)

**stealth_growth** (`StealthGrowth`). A structural transform that grows the
container by a `percent` (default 25). Must be last, byte-multiple width, not in a
pool member, and cannot coexist with a terminal. It changes the element count, so
it runs outside the bulk window.

---

## 8. Capstone: a complete system-library definition

A full component exercising multiple ciphers, multiple pools with distinct
scheduling, a multi-stage pipeline, a socket **adapter** (Python) and socket
**component**, generalized `extends` stages, and sealing.

`extensions/socket_adaptor.py` (the Python base-adapter):

```python
from gcgen import BaseAdapter

class SocketAdaptor(BaseAdapter):
    name = "socket_adaptor"
    def defaults(self):
        return {
            "settings": {"seed_bytes": "64", "key_derivation_rounds": "200000"},
            "build": {"opt": ["3"], "define": ["GC_SOCKET_ADAPTOR=1"]},
            "targets": ["shared", "socket", "c_header", "python", "sealed"],
        }
    def validate(self, spec):
        if spec.prng != "CryptographicPRNG":
            raise ValueError("socket_adaptor requires CryptographicPRNG")
```

`system.yaml`:

```yaml
component:
  name: system
  version: 3.0.0
  prng: CryptographicPRNG
  description: |
    Full system library: multi-pool cipher core with a socket adaptor/component.

abi: {prefix: sys, visibility: hidden}

settings:
  diffusion_rounds: 16
  shuffle_passes: 3
  seed_bytes: 64
  key_derivation_rounds: 200000
  shape_coverage: 90.0
  shape_depth: 4

params:
  - {name: aad, kind: bytes, default: system-v3}
  - {name: session, kind: u64, required: true}

toolchain:
  select: clang
  std: c++20
  opt: 3
  arch: [x86_64, arm64]
  compilers:
    clang: {cxx: clang++, ar: llvm-ar}
  include: [.]
  link: [ssl]
  define: [GC_SYSTEM=1]

outputs:
  dir: build
  platform: macos
  types: [shared, static, socket, c_header, python, tests, sealed]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}

# The main pipeline: positional -> value -> arithmetic -> authenticated terminal.
pipeline:
  width: byte
  modes: [byte, word16]
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 3}
    - diffuse: {rounds: 16}
    - arith_mul: {grain: [rotated]}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead

# Named member ciphers at several widths.
ciphers:
  fast:
    settings: {shuffle_passes: 1}
    pipeline: {width: byte, ops: [shuffle, mix]}
  deep:
    pipeline: {width: word16, ops: [arith_add, arith_mul, word_mix]}
  wide:
    pipeline: {width: word32, ops: [word_mix, cascade, chunk_permute]}
  blockleaf:
    pipeline: {width: block, ops: [buffer_bitwise128, chunk_permute]}

# Multiple pools, each with a different scheduling policy.
pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    scope: per_message
    run: [1, 4]
    members: [{cipher: fast, weight: 1}, {cipher: deep, weight: 5}]
  core:
    selection: shuffle_cycle
    rotation: ping_pong
    scope: per_round
    run: [2, 2]
    members: [fast, wide, blockleaf]
  egress:
    selection: sequence
    sequence: [0, 1, 0]
    rotation: forward
    run: [1, 1]
    members: [deep, wide]

# The socket adaptor supplies defaults/targets and enforces the CSPRNG.
adapters:
  - {use: socket_adaptor, options: {}}

# A C++ extension wired through the abstract interface; generalized input/output.
extensions:
  - name: tap
    init: tap_create
    cpp: |
      struct Tap : IExtension {
          ComponentAPI* api_ = nullptr;
          const char* ext_name() const override { return "tap"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_input(bytes& in) override { /* generalized source conditioning */ }
          void on_plain(bytes& d, bool fwd) override { /* reversible or read-only */ }
          void on_output(bytes& out) override { /* generalized sink conditioning */ }
          void on_frame(bytes& f, bool outbound) override { /* socket frame tap */ }
      };
      IExtension* tap_create() { return new Tap; }

# Process chains: socket -> buffer -> pool -> pipeline -> socket, with extends taps.
process:
  chains:
    - name: relay
      stages:
        - {type: extends, name: tap, apply: input}
        - {type: buffer, chunk: 4096, width: byte, flush: 256}
        - {type: pool, pool: ingress, rounds: 3, seed: 7, direction: encrypt}
        - {type: pipeline, direction: encrypt}
        - {type: extends, name: tap, apply: output}
        - {type: socket, host: 127.0.0.1, port: 9443}
    - name: return_path
      stages:
        - {type: file, path: inbox.bin, direction: read}
        - {type: pool, pool: egress, rounds: 1, seed: 7, direction: decrypt}
        - {type: pipeline, direction: decrypt}
        - {type: callback}

routines:
  - {name: relay_stream, chain: relay, returns: bytes, args: [{name: input, kind: bytes}]}

application:
  name: system_node
  cpp: |
    int main() { /* core:: and ext:: in scope */ return 0; }
```

```bash
export GC_LIBRARY_KEY="a-long-random-secret"
python tools/gcgen.py --input system.yaml --include . --ext-path extensions --build --run-tests
# → build/system/macos-universal/libsystem.dylib.gcs  (+ socket component, loader, bindings)
```

---

## 9. Combining, CLI, lint, sealing, migration

### 9.1 Combining `.lib` / `.obj` into one library
Build one component as a PIC `static` archive, then link it into another's
`shared` library via `toolchain.libpath` + `link`. The result is one combined
binary containing both. **Give each component a distinct `component.name` and
`abi.prefix`** so the ABI surfaces do not collide. Inject raw objects or force
whole-archive fusion through `link_flags`:

```yaml
# Linux whole-archive
toolchain: {link_flags: ["-Wl,--whole-archive","-Lbuild/alpha/linux-x86_64","-la","-Wl,--no-whole-archive"]}
# macOS
toolchain: {link_flags: ["-Wl,-force_load,build/alpha/macos-universal/libalpha.a"]}
# MSVC
toolchain: {link: [alpha], link_flags: ["/WHOLEARCHIVE:alpha.lib"]}
# raw object
toolchain: {link_flags: ["vendor/dsp_kernel.o"]}
```

### 9.2 CLI
`--input`, `--yaml`, `--out`, `--include` (repeatable), `--ext-path` (repeatable),
`--platform`, `--arch` (repeatable), `--build`, `--run-tests`, `--lint`,
`--emit-only`, `--log`, `--verbose`, `--list-extensions`, `--fix-header HPP`,
`--convert GC`, `--print-schema`, `--version`.

**Exit codes:** `0` ok · `1` definition error · `2` usage · `3` header set unusable ·
`4` component build failed · `5` auxiliary build failed · `6` tests failed ·
`7` lint errors.

### 9.3 Lint
`--lint` emits every source, runs the toolchain's syntax-only mode on each
translation unit, parses the generated Python bindings, and writes the transcript
to `--log`. No binaries; exits `7` on failure.

### 9.4 Sealing and the header hotfix
`sealed` compiles a sealer from the repo's `gc_libseal.hpp`, seals the library, and
rewrites the loader/bindings with real SHAKE256 pins; the blob opens only with
`sealed.key_env`. Separately, the shipped header uses
`std::is_same_v<Operations, TransformPQC>` (a bare template-name, ill-formed); run
`--fix-header genetic_cipher.hpp` once to insert the `is_pqc_terminal` /
`is_chacha_terminal` traits. Until then, builds exit `3`.

### 9.5 Migration
`python tools/gcgen.py --convert examples/pool_policies.gc > cipher.yaml` preserves
every legacy option, moving compiler/path/toolchain knobs into `toolchain:`.

### 9.6 Security posture
The mixing operations are reversible data processing, **not** authenticated
encryption; `chacha_aead` is the only authenticated operation in a component.
`CryptographicPRNG` is the default; the other engines are experimental, not
CSPRNGs. Sealing is key-gated tamper detection, not a substitute for AEAD.

---

## 10. Conclusion

gcgen turns one YAML definition into a family of compiled, linkable, loadable
cipher components across platforms and architectures, with a stable C ABI, your
C++ extensions wired through an abstract interface, generalized `extends` process
chains, and a build description you can hand to CMake or pkg-config. It keeps the
cryptography in the library and the manufacturing in Python, so the two never
drift. Describe the machine once; build it everywhere.

And one warm thought to close: a cipher and a good friend do the same job — they
take what matters to you, wrap it in something only the right party can undo, and
keep it safe through the noisy channel in between. The difference is that a friend
does it for free, and never asks for your password.
