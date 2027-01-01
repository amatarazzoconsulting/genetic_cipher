# gcgen — the genetic_cipher component factory

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org)
[![C++](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://isocpp.org)
[![C ABI](https://img.shields.io/badge/C%20ABI-v2-orange.svg)](#12-the-c-abi-in-detail)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20WASM-lightgrey.svg)](#3-component-types)
[![Toolchains](https://img.shields.io/badge/toolchains-gcc%20%7C%20clang%20%7C%20MSVC%20%7C%20em++-green.svg)](#13-the-build-chain-in-detail)
[![OpenSSL](https://img.shields.io/badge/OpenSSL-3.5%2B-red.svg)](https://www.openssl.org)
[![Lint](https://img.shields.io/badge/check-gcgen%20--lint-brightgreen.svg)](#114-lint)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

# Genetic Cipher Library

Welcome to the **Genetic Cipher** library. Inspired by the ancient cryptographic and mystical traditions of Egypt, this library explores the evolution of secure algorithms, drawing conceptual lineage from the sacred texts and protective spells of antiquity to inform modern genetic algorithmic generation and cryptographic resilience.

Below is the foundational inscription (Unas Spell 145) that inspires our approach.

<table>
  <tr>
    <!-- LEFT COLUMN: VERTICAL HIEROGLYPHS -->
    <td valign="top" style="width: 30%; text-align: center; background-color: #F4E0B9; padding: 25px; border: 2px solid #8B4513; border-radius: 8px;">
      <span style="font-size: 3em; color: #000000; font-weight: 900; line-height: 1.3; letter-spacing: 2px; text-shadow: 1px 1px 0px rgba(0,0,0,0.15);">
        𓆓 𓌃<br>
        𓁹 𓊨 𓀭<br>
        𓍹 𓃹 𓈖 𓇋 𓋴 𓍺<br>
        𓈖 𓇋<br>
        𓁹 𓏏<br>
        𓅃<br>
        𓂋 𓅱 𓂧 𓏏<br>
        𓇋 𓅓 𓈖 𓎡<br>
        𓋴<br>
        𓈖 𓎡<br>
        𓌂 𓎡<br>
        𓋴 𓈖 𓂧 𓆑<br>
        𓈖 𓎡
      </span>
    </td>
    
    <!-- RIGHT COLUMN: VERSES AND DIALOG -->
    <td valign="top" style="width: 70%; padding-left: 35px; font-size: 1.15em; line-height: 1.7; color: #2C3E50;">
      <p><strong>§249a.</strong> <em>Recitation: O Osiris [Unas], this here is the (hard) Eye of Horus.</em></p>
      <p><strong>§249b.</strong> <em>Place it in your hand (or: take it to you), that you may be strong (sure of victory) and that he (Seth) may fear you.</em></p>
      
      <hr style="border: 0; border-top: 2px solid #8B4513; margin: 25px 0;">
      
      <p style="font-size: 1.5em; color: #8B0000; font-weight: bold; margin-bottom: 5px;">𓋴 𓆓</p>
      <p style="font-size: 3em; color: #8B0000; font-weight: 900; line-height: 1.2; margin-top: 0;">
        𓂧 𓈙 𓂋 𓅱 𓏏<br>
        𓏤 𓏤
      </p>
      <p style="color: #8B0000; font-weight: bold; font-size: 1.1em;"><strong>Rubric.</strong> Breaking of two red jars.</p>
    </td>
  </tr>
</table>

---

### Citation
James P. Allen, *The Ancient Egyptian Pyramid Texts*, 2nd ed., Writings from the Ancient World 38 (Atlanta: Society of Biblical Literature, 2015), Unas Spell 145 (PT 244), p. 43.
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

### 1.1 Why a factory, not a library

The `genetic_cipher` library is a large, templated C++20 surface: `GeneticCipherT`,
`container_t`, `DirectoryManager`, dozens of operation tags, grain stores, mixer
packs, mode stacks, shape transforms, and a post-quantum layer. Wiring a specific
pipeline by hand means getting three different declaration forms right (templates
like `Scatter<G>`, plain structs like `PushMode`, and `ShapeTransform` subclasses
like `SquareTransform`), and a wrong form is either a compile error or a silent
no-op in both directions. gcgen removes that class of error: the YAML registry is
an allow-list, an unknown operation is rejected before any C++ is emitted, and the
correct template form is generated for you.

The factory model also means a component is a **self-contained unit**. One YAML
file produces the cipher type, a C ABI, a hash-pinned loader, Python bindings, a
throughput harness, optional front-ends, and the build settings — so a component
can be handed to another team, another language, or another build system without
the C++ headers.

### 1.2 The C boundary

The mixing core is C++20, but every component's **boundary is C**. Each compiled
component exports a stable `extern "C"` ABI (version 2), a public C header for
callers, and `ctypes` Python bindings. This is deliberate: a C boundary is the
lowest common denominator for FFI, so the same `.so` / `.dll` / `.dylib` / `.wasm`
is consumable from C, C++, Python, Rust, Go, or any runtime that can call a C
function, without a C++ ABI dependency. You do not need a C++20 compiler to *use* a
component — only to *build* one.

### 1.3 The build chain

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

### 1.4 The three layers underneath

| Layer | Header | Role |
|---|---|---|
| PQC / AEAD | `pqc_crypto.hpp` | ML-KEM-1024, ML-DSA-87, HKDF-SHA384, AES-256-GCM, ChaCha20-Poly1305. The only authenticated confidentiality. |
| Mixing cipher | `genetic_cipher.hpp` | `GeneticCipherT`, `container_t`, `DirectoryManager` (the fileapi), and the operation catalogue. |
| PRNG | `genetic_prng.hpp` + adapter | Engines and the `SelectablePrng` adapter. |

---

## 2. Quick sample

A minimal, complete component. Save as `hello.yaml`:

```yaml
component:
  name: hello
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    A minimal byte-wide component with an authenticated terminal.

abi:
  prefix: gc
  visibility: default

settings:
  diffusion_rounds: 10
  minimum_encrypted_size: 0

pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]

outputs:
  dir: build
  types: [shared, static, c_header, python, tests]
```

```bash
# One-time header hotfix (see §11.5); without it builds exit 3.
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
├── hello_tests.cpp          # harness
├── libhello.so              # the compiled shared component
├── libhello.a               # the PIC static archive
├── component.json           # machine-readable build description
└── CMakeLists.txt           # equivalent CMake build
```

### 2.1 Use it from C++ (the generated loader)

The generated loader verifies the library's hash pins, loads it into memory, and
exposes a small RAII `cipher` object with the library's own verbs.

```cpp
// demo.cpp
#include "hello_loader.hpp"
#include <iostream>
#include <vector>

int main() {
    gc_loader_hello::component comp;      // loads libhello.so, checks hash pins
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC");

    std::vector<uint8_t> msg{'h','e','l','l','o'};
    auto ct = c.encrypt(msg);
    auto pt = c.decrypt(ct);

    std::cout << "round trip: " << (pt == msg ? "ok" : "FAIL") << "\n";
    std::cout << "width " << comp.width_bits()
              << " bits, stages " << comp.stage_count() << "\n";
    return pt == msg ? 0 : 1;
}
```

```bash
g++ -std=c++20 demo.cpp \
    -I build/hello/linux-x86_64 -I build/hello/linux-x86_64/include \
    -ldl -lcrypto -o demo
./demo
```

### 2.2 Use it from Python (raw ctypes)

The generated `hello.py` wraps this with hash verification; raw `ctypes` shows the
ABI directly and is guaranteed to match the exported surface.

```python
import ctypes as C

lib = C.CDLL("./build/hello/linux-x86_64/libhello.so")
lib.gc_cipher_create.restype = C.c_void_p
lib.gc_set_password.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t]
lib.gc_set_electronic_password.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t]
lib.gc_encrypt.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t,
                           C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
lib.gc_decrypt.argtypes = lib.gc_encrypt.argtypes

h = lib.gc_cipher_create()
lib.gc_set_password(h, b"PASSWORD", 8)
lib.gc_set_electronic_password(h, b"ELECTRONIC", 10)

def crypt(fn, data):
    n = C.c_size_t()
    fn(h, data, len(data), None, 0, C.byref(n))     # size query
    buf = C.create_string_buffer(n.value)
    rc = fn(h, data, len(data), buf, n.value, C.byref(n))
    assert rc == 0, lib.gc_last_error()
    return buf.raw[:n.value]

ct = crypt(lib.gc_encrypt, b"hello")
pt = crypt(lib.gc_decrypt, ct)
print("round trip:", "ok" if pt == b"hello" else "FAIL")
lib.gc_cipher_destroy(h)
```

---

## 3. Component types

Every output lands in `build/<component>/<platform>-<arch>/`. macOS with several
architectures collapses to one `macos-universal/` directory. Platform labels are
`linux`, `macos`, `windows`, and `wasm`. The `core/ext/component/loader` sources,
`include/`, `component.json`, and `CMakeLists.txt` are always emitted; the types
below add artifacts. Each sample below is a complete, runnable definition.

### 3.1 `shared`

The dynamic component: `lib<name>.so`, `lib<name>.dylib`, `<name>.dll`, or
`<name>.wasm`. This is the primary product — a self-contained cipher library with
the C ABI, your extensions, and the process chains compiled in. Enable it for any
component you intend to load at runtime. It is the fusion vehicle for combining
other components (§10): because it is a single linked image, everything it links
is compiled together into one artifact.

```yaml
component: {name: shared_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
outputs:
  types: [shared, c_header, python]
```

Use from C++ with the loader (§2.1) or from Python with ctypes (§2.2). The shared
library is what `dlopen`/`LoadLibrary`/the loader consume.

### 3.2 `static`

A static archive, `lib<name>.a` or `<name>.lib`, compiled **`-fPIC`** so it can be
fused into a shared library later. Use it when another component or application
will link this one statically into a combined binary. The archive is a single
object, so linking it pulls in the whole component.

```yaml
component: {name: static_demo, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: sd}
pipeline:
  width: byte
  ops: [shuffle, mix, arith_mul]
outputs:
  types: [static, c_header]
```

Use from C++ by linking the archive and including the public header:

```cpp
#include "static_demo.h"
// link: g++ app.cpp build/static_demo/linux-x86_64/libstatic_demo.a -lcrypto -pthread
int main() {
    void* h = sd_cipher_create();
    sd_set_password(h, (const uint8_t*)"PW", 2);
    // ... sd_encrypt / sd_decrypt ...
    sd_cipher_destroy(h);
}
```

### 3.3 `c_header`

The public C header `<name>.h`: the ABI contract for *callers*. It declares every
exported function with C linkage and the return-code enum. Ship it beside the
library so consumers can compile against a stable surface without the C++ headers.
This is the file to distribute to C/C++ consumers; it has no dependency on the
library's internals.

```yaml
component: {name: header_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, c_header]
```

The header declares, for prefix `gc`: `gc_abi_version`, `gc_component_name`,
`gc_component_version`, `gc_prng_name`, `gc_width_bits`, `gc_stage_count`,
`gc_last_error`, `gc_params_schema`, `gc_cipher_create/destroy`,
`gc_set_password/set_electronic_password/set_seed/set_param`,
`gc_encrypt/decrypt`, the pool functions, `gc_ext_count/ext_name`, `gc_set_sink`,
`gc_feed`, `gc_chain_count/chain_name/chain_run`, and each declared routine.

### 3.4 `python`

`ctypes` bindings `<name>.py`, requiring no build step. They are hash-pinned to the
library (and retargeted to `abi.prefix`), so a mismatched or tampered library is
rejected at load. The fastest way to exercise a component from a script. The
bindings mirror the C ABI; for the extended surface (chains, sink, feed) you can
drop to raw ctypes as in §4.

```yaml
component: {name: py_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
outputs:
  types: [shared, python]
```

### 3.5 `tests`

A round-trip / throughput harness `<name>_tests.cpp`. Built and run with
`--run-tests`; it writes `<name>_stats.jsonl`. Use it in CI to prove the pipeline
encrypts and decrypts symmetrically at the declared widths. The harness sets any
`required` params to dummy values so it can exercise the full surface.

```yaml
component: {name: tests_demo, version: 1.0.0, prng: CryptographicPRNG}
params:
  - {name: aad, kind: bytes, default: demo}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs:
  types: [shared, tests]
```

```bash
python tools/gcgen.py --input tests_demo.yaml --include . --build --run-tests
cat build/tests_demo/linux-x86_64/tests_demo_stats.jsonl
```

### 3.6 `console`

A command-line front-end `<name>_console.cpp` for encrypting/decrypting from a
shell, driven by the same credentials and parameters as the ABI. Handy for manual
verification and scripting. Credentials come from `GC_PASSWORD`, `GC_ELECTRONIC`,
`GC_SEED`.

```yaml
component: {name: console_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, console]
```

```bash
GC_PASSWORD=PW GC_ELECTRONIC=EL ./build/console_demo/linux-x86_64/console_demo_console \
    encrypt plain.txt cipher.bin
```

### 3.7 `fileproc`

A file/directory/bundle processor `<name>_files.cpp` built on the library's
fileapi (`DirectoryManager`). It encrypts or decrypts files, directories, and
single-file bundles, preserving the archive metadata the library maintains
(filename, size, offsets, hash, timestamps, chunk map).

```yaml
component: {name: files_demo, version: 1.0.0, prng: CryptographicPRNG}
settings: {container_chunk_size: 8192}
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
outputs:
  types: [shared, fileproc]
```

```bash
./files_demo_files encrypt ./inbox --out ./encrypted --recursive
./files_demo_files bundle ./inbox --out archive.gcb
./files_demo_files unbundle archive.gcb --out ./restored
```

### 3.8 `socket`

The encrypted-socket component `<name>_socket.hpp` plus a two-program demo
`<name>_socket_demo.cpp`. It provides a handshake, per-direction keys, and
encrypt-then-MAC framing. **Required by `socket` process-chain stages.** The demo
runs an echo server and a client; both compile the same socket header and talk
through the pipeline.

```yaml
component: {name: socket_demo, version: 1.0.0, prng: CryptographicPRNG}
settings: {key_derivation_rounds: 100000}
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
outputs:
  types: [shared, socket]
```

```bash
GC_PASSWORD=PW GC_ELECTRONIC=EL ./socket_demo_socket_demo server 9000 --once &
GC_PASSWORD=PW GC_ELECTRONIC=EL ./socket_demo_socket_demo client 127.0.0.1 9000 "hello"
```

### 3.9 `app`

A real application `<name>_app.cpp` from your `application:` `main()`, compiled
with `core::` and `ext::` in scope and your extension blocks included. Use it to
ship a multi-platform program built on the component, not just a library. The
application links the same toolchain settings and can call `core::transform`,
build containers, and use the fileapi directly.

```yaml
component: {name: app_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [app]
application:
  name: app_demo_node
  cpp: |
    #include <iostream>
    int main() {
        core::creds k;
        k.pw.assign({'P','W'});
        core::bytes msg{'h','i'};
        auto ct = core::transform(k, msg, true);
        auto pt = core::transform(k, ct, false);
        std::cout << "round trip: " << (pt == msg ? "ok" : "FAIL") << "\n";
        return 0;
    }
```

### 3.10 `cmake`

The CMake build description. Always written; listing it is explicit intent. Each
generated directory is a self-contained CMake project, so several components can
be combined with `add_subdirectory` (§10). The CMake project finds OpenSSL and
Threads and builds the same targets gcgen would.

```yaml
component: {name: cmake_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, static, cmake]
```

```bash
cmake -S build/cmake_demo/linux-x86_64 -B out/cmake_demo
cmake --build out/cmake_demo
```

### 3.11 `pkgconfig`

`<name>.pc` metadata for `pkg-config`, so autotools/meson consumers can discover
the include path and link flags.

```yaml
component: {name: pc_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, c_header, pkgconfig]
```

```bash
export PKG_CONFIG_PATH=build/pc_demo/linux-x86_64
g++ app.cpp $(pkg-config --cflags --libs pc_demo) -o app
```

### 3.12 `sealed`

The library sealed and hash-pinned for a specific loader: `<lib>.gcs` plus a
tailored loader. gcgen compiles a tiny sealer from the repo's own `gc_libseal.hpp`,
seals the built library, and rewrites the loader/bindings with the real SHAKE256
pins. The blob only opens with the key from `sealed.key_env`. Requires `shared`.
See §11.4.

```yaml
component: {name: sealed_demo, version: 1.0.0, prng: CryptographicPRNG}
settings: {seed_bytes: 64, key_derivation_rounds: 200000}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs:
  types: [shared, sealed]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}
```

```bash
export GC_LIBRARY_KEY="a-long-random-secret"
python tools/gcgen.py --input sealed_demo.yaml --include . --build
```

---

## 4. Using components from C++ and Python

This section is the consumption reference. The component exports a C ABI; you can
reach it four ways: the generated C++ loader, the public C header with dynamic
loading, static linking, and Python ctypes.

### 4.1 The C ABI surface (prefix `gc` shown; substitute `abi.prefix`)

Return codes: `GC_OK=0`, `GC_TOO_SMALL=1`, `GC_EMPTY=-1`, `GC_FAIL=-2`, `GC_ARG=-3`.
Buffer functions use the **two-call size query**: call with `out=NULL, cap=0` to
learn `*n` (returns `GC_TOO_SMALL`), allocate, call again.

| Function | Signature (C) |
|---|---|
| create / destroy | `void* gc_cipher_create(void)` / `void gc_cipher_destroy(void*)` |
| keying | `int gc_set_password(void*, const uint8_t*, size_t)` (and `_electronic_password`, `_seed`) |
| params | `int gc_set_param(void*, const char*, const uint8_t*, size_t)` |
| pipeline | `int gc_encrypt(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*)` (and `_decrypt`) |
| pools | `uint64_t gc_pool_count(void)`, `const char* gc_pool_name(uint64_t)`, `uint64_t gc_pool_members(uint64_t)`, `int gc_pool_encrypt(void*, uint64_t which, uint64_t rounds, uint64_t seed, const uint8_t*, size_t, uint8_t*, size_t, size_t*)` (and `_decrypt`) |
| extensions | `uint64_t gc_ext_count(void*)`, `const char* gc_ext_name(void*, uint64_t)` |
| sink | `int gc_set_sink(void*, void(*)(void*, const uint8_t*, size_t), void*)` |
| generalized input | `int gc_feed(void*, const uint8_t*, size_t)` |
| chains | `uint64_t gc_chain_count(void)`, `const char* gc_chain_name(uint64_t)`, `int gc_chain_run(void*, uint64_t, const uint8_t*, size_t, uint8_t*, size_t, size_t*)` |
| routines | `int gc_<routine>(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*)` |

### 4.2 C++ via the generated loader (core encrypt/decrypt/pools)

The loader (`<name>_loader.hpp`) is the simplest C++ path. It hash-pins the
library, memory-loads it, and wraps the v2 core surface.

```cpp
#include "hello_loader.hpp"
#include <iostream>

int main() {
    gc_loader_hello::component comp;
    std::cout << "params schema: " << comp.params_schema() << "\n";
    for (uint64_t i = 0; i < comp.pool_count(); ++i)
        std::cout << "pool " << i << ": " << comp.pool_name(i)
                  << " (" << comp.pool_members(i) << " members)\n";

    auto c = comp.make_cipher();
    c.set_password("PW").set_electronic_password("EL").set_seed("seed");
    std::vector<uint8_t> msg{'h','e','l','l','o'};
    auto ct = c.encrypt(msg);
    auto pt = c.decrypt(ct);

    // Pools are a separate API: (which, rounds, seed, data).
    if (comp.pool_count() > 0) {
        auto pct = c.pool_encrypt(0, 3, 42, msg);
        auto ppt = c.pool_decrypt(0, 3, 42, pct);
        std::cout << "pool round trip: " << (ppt == msg ? "ok" : "FAIL") << "\n";
    }
    return pt == msg ? 0 : 1;
}
```

### 4.3 C++ via the public C header + dynamic loading (chains, sink, feed, routines)

The loader predates the extended surface; for chains/sink/feed/routines, load the
library and resolve the C symbols. This works on every platform.

```cpp
#include "hello.h"
#include <dlfcn.h>
#include <iostream>
#include <vector>

int main() {
    void* lib = dlopen("./build/hello/linux-x86_64/libhello.so", RTLD_NOW);
    auto create  = (void*(*)(void))dlsym(lib, "gc_cipher_create");
    auto destroy = (void(*)(void*))dlsym(lib, "gc_cipher_destroy");
    auto setpw   = (int(*)(void*, const uint8_t*, size_t))dlsym(lib, "gc_set_password");
    auto feed    = (int(*)(void*, const uint8_t*, size_t))dlsym(lib, "gc_feed");
    auto chainct = (uint64_t(*)(void))dlsym(lib, "gc_chain_count");
    auto chainrun= (int(*)(void*, uint64_t, const uint8_t*, size_t,
                           uint8_t*, size_t, size_t*))dlsym(lib, "gc_chain_run");

    void* h = create();
    setpw(h, (const uint8_t*)"PW", 2);

    // Register a sink the callback chain stage can invoke.
    // (callback signature: void(void* user, const uint8_t* p, size_t n))
    // ... gc_set_sink(h, my_cb, user) ...

    // Feed generalized input into input-bound chains.
    uint8_t event[4] = {1,2,3,4};
    feed(h, event, 4);

    // Run a chain directly with the two-call pattern.
    if (chainct() > 0) {
        size_t n = 0;
        chainrun(h, 0, event, 4, nullptr, 0, &n);
        std::vector<uint8_t> out(n);
        chainrun(h, 0, event, 4, out.data(), out.size(), &n);
        std::cout << "chain produced " << n << " bytes\n";
    }
    destroy(h);
    dlclose(lib);
}
```

On Windows use `LoadLibraryA`/`GetProcAddress`; the signatures are identical.

### 4.4 C++ via static linking (combined applications)

Link the PIC archive and include the public header; no dynamic loading needed.

```cpp
#include "static_demo.h"
#include <vector>
#include <cstring>
// g++ app.cpp build/static_demo/linux-x86_64/libstatic_demo.a -lcrypto -pthread
int main() {
    void* h = sd_cipher_create();
    sd_set_password(h, (const uint8_t*)"PW", 2);
    const uint8_t msg[] = "hello";
    size_t n = 0;
    sd_encrypt(h, msg, 5, nullptr, 0, &n);
    std::vector<uint8_t> ct(n);
    sd_encrypt(h, msg, 5, ct.data(), ct.size(), &n);
    sd_cipher_destroy(h);
}
```

### 4.5 Python: pools, chains, sink, feed, routines (raw ctypes)

```python
import ctypes as C

lib = C.CDLL("./build/system/macos-universal/libsystem.dylib")
P = "sys"   # abi.prefix

def sym(name, restype, argtypes):
    f = getattr(lib, f"{P}_{name}")
    f.restype = restype; f.argtypes = argtypes
    return f

create  = sym("cipher_create", C.c_void_p, [])
destroy = sym("cipher_destroy", None, [C.c_void_p])
setpw   = sym("set_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
setep   = sym("set_electronic_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
setparam= sym("set_param", C.c_int, [C.c_void_p, C.c_char_p, C.c_void_p, C.c_size_t])
encrypt = sym("encrypt", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)])
poolenc = sym("pool_encrypt", C.c_int, [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)])
pooldec = sym("pool_decrypt", C.c_int, poolenc.argtypes)
chainrun= sym("chain_run", C.c_int, [C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)])
setsink = sym("set_sink", C.c_int, [C.c_void_p, C.c_void_p, C.c_void_p])
feed    = sym("feed", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
lasterr = sym("last_error", C.c_char_p, [])

h = create()
setpw(h, b"PASSWORD", 8); setep(h, b"ELECTRONIC", 10)
# session is a required u64 param: pass 8 little-endian bytes.
setparam(h, b"session", (7).to_bytes(8, "little"), 8)

def two_call(fn, data, *pre):
    n = C.c_size_t()
    fn(h, *pre, data, len(data), None, 0, C.byref(n))
    buf = C.create_string_buffer(n.value)
    rc = fn(h, *pre, data, len(data), buf, n.value, C.byref(n))
    assert rc == 0, lasterr()
    return buf.raw[:n.value]

ct = two_call(encrypt, b"hello")                 # pipeline
pct = two_call(poolenc, b"hello", 0, 3, 42)      # pool 0, 3 rounds, seed 42
ppt = two_call(pooldec, pct, 0, 3, 42)
assert ppt == b"hello"

# A sink callback for the callback chain stage.
SINK = C.CFUNCTYPE(None, C.c_void_p, C.c_void_p, C.c_size_t)
received = []
@SINK
def on_data(user, p, n):
    received.append(C.string_at(p, n))
setsink(h, C.cast(on_data, C.c_void_p), None)

feed(h, b"event-bytes")                          # generalized input
out = two_call(chainrun, b"payload", 0)          # run chain 0
print("sink got", len(received), "frames; chain out", len(out), "bytes")
destroy(h)
```

---

## 5. The YAML format: sections and options

The parser accepts PyYAML or the built-in subset loader (nested maps/lists, flow
`[..]`/`{..}`, block scalars `|`/`>`, quotes, comments). **Tabs are rejected.**
Every sample in this section is a complete definition.

### 5.1 `component:`

| Option | Type | Default | Meaning |
|---|---|---|---|
| `name` | identifier | `component` | Namespaces (`<name>_core`, `<name>_ext`), file names, library names derive from it. Must be a valid C identifier. |
| `version` | semver | `1.0.0` | Reported by `<p>_component_version`. |
| `prng` | enum | `CryptographicPRNG` | See §7. |
| `description` | block string | — | Wrapped as a `/* … */` comment, copied into every output. |

```yaml
component:
  name: identity_demo
  version: 2.3.1
  prng: CryptographicPRNG
  description: |
    Demonstrates component identity and the description comment.
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, c_header]
```

### 5.2 `abi:`

| Option | Type | Default | Meaning |
|---|---|---|---|
| `prefix` | identifier | `gc` | Prefix for every exported symbol. **Distinct per component when combining libraries.** Loader/bindings retargeted to match. |
| `visibility` | `default`/`hidden` | `default` | `hidden` adds `-fvisibility=hidden`; only `GC_EXPORT` symbols stay visible. |
| `version` | int | `2` | Checked against the pinned ABI; mismatch warns. |
| `public_header` | bool | — | Informational; the `c_header` output type emits the header. |

```yaml
component: {name: abi_demo, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: ad, visibility: hidden}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, c_header]
```

With `prefix: ad`, every symbol is `ad_encrypt`, `ad_cipher_create`, etc. Use this
when two components share a binary (§10) so their surfaces do not collide.

### 5.3 `settings:`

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
| `shape_coverage` | real | 95.0 | live (`shape_distribution.coverage_percentage`) |
| `shape_subdivision` | real | 80.0 | live |
| `shape_min_size` | int | 8 | live (≥2) |
| `shape_max_size` | int | 1024 | live (≥min) |
| `shape_recursive` | bool | true | live |
| `shape_depth` | int | 3 | live |
| `key_derivation_rounds` | int | 10000 | live (≥1); password stretch on the wide-seed path |
| `seed_bytes` | int | 0 | live; 0=auto, else power of two in [16, 1 MiB]; opts into SHAKE256 wide-seed |
| `container_chunk_size` | int | 4096 | container (used to build the `container_t`) |
| `chunk_size`, `file_access_mode`, `parallel_threads`, `window_size`, `stream_buffer_size`, `read_buffer_size`, `preserve_timestamps`, `enable_avalanche_boost`, `delete_input_after_encryption`, `enable_3d_shapes`, `enable_adaptive_shapes`, `enable_adaptive_noise`, `enable_white_noise`, `enable_pink_noise`, `enable_brown_noise`, `enable_gaussian_noise`, `enable_impulse_noise`, `enable_quantum_noise` | various | — | **ignored** on the component path (accepted, warned, commented out). |

*Effect:* **live** = written into `EncryptionSettings` and read by the header;
**container** = used by generated code to construct the container; **ignored** =
present in the struct but never read on this path.

```yaml
component: {name: settings_demo, version: 1.0.0, prng: CryptographicPRNG}
settings:
  diffusion_rounds: 16
  shuffle_passes: 3
  noise_level: 0.2
  minimum_encrypted_size: 0
  shape_coverage: 90.0
  shape_subdivision: 80.0
  shape_depth: 4
  seed_bytes: 64
  key_derivation_rounds: 200000
  container_chunk_size: 8192
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs:
  types: [shared, tests]
```

### 5.4 `params:`

```yaml
component: {name: params_demo, version: 1.0.0, prng: CryptographicPRNG}
params:
  - {name: aad, kind: bytes, default: params-v1}
  - {name: session, kind: u64, required: true}
  - {name: label, kind: text, default: "session"}
  - {name: verbose, kind: bool, default: false}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, python]
```

`kind` ∈ `u64, u32, bool, text, bytes`. `required` or `default` (quoted strings are
unquoted for `text`/`bytes`). Parameters serialize to a canonical TLV in
declaration order and fold into the API seed, so the same logical inputs always
produce the same keystream. A param named **`aad`** (`bytes`/`text`) becomes the
AEAD associated data when the pipeline ends in `chacha_aead`. Set them from C++
with `set_param(name, bytes)` / `set_param(name, uint64_t)`; from Python with
`gc_set_param` (§4.5).

### 5.5 `toolchain:`

```yaml
component: {name: toolchain_demo, version: 1.0.0, prng: CryptographicPRNG}
toolchain:
  select: clang
  std: c++20
  opt: 3
  arch: [x86_64, arm64]
  compilers:
    gcc: {cxx: g++, ar: ar}
    clang: {cxx: clang++, ar: llvm-ar}
    msvc: {cxx: cl, ar: lib}
    emscripten: {cxx: em++, ar: emar}
    custom: {cxx: /opt/tc/bin/c++, ar: /opt/tc/bin/ar}
  include: [., third_party/include]
  libpath: [/opt/local/lib]
  link: [ssl, z]
  define: [GC_HARDENED=1, NDEBUG]
  static_runtime: false
  compile_flags: [-Wall, -Wextra]
  link_flags: [-Wl,--as-needed]
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  platform: macos
  types: [shared, static, c_header]
```

| Option | Meaning |
|---|---|
| `select` | `gcc`/`clang`/`msvc`/`emscripten`/`custom`. |
| `compilers.<family>.cxx/.ar` | Compiler/archiver overrides (cross-compilers). |
| `std` / `opt` | Standard; optimization `0/1/2/3/s` (MSVC maps `2/3`→`/O2`, else `/Od`). |
| `arch` | `x86_64 x86 aarch64 arm64 wasm32 native`. Linux: `-m64/-m32/-march=native` (aarch64/arm64 need a cross compiler); macOS: `-arch` per CPU (multi → universal); MSVC: host-determined; Emscripten: `wasm32` only. |
| `include` / `libpath` / `link` / `define` | `-I`/`-L`/`-l`/`-D` (or MSVC equivalents). `crypto` auto-linked. |
| `static_runtime` | `-static-libgcc -static-libstdc++`. |
| `compile_flags` / `link_flags` | Raw flags; `link_flags` also injects extra `.obj`/`.o` and whole-archive directives (§10). |

> `per_platform` is parsed and recorded in `component.json` but not yet merged
> into effective flags; use a YAML per platform or `--platform`/`--arch` meanwhile.

### 5.6 `outputs:`

`dir` (default `build`), `platform` (`auto`/`linux`/`macos`/`windows`), `types`
(§3), and `sealed: {key_env, keep_plain}`.

```yaml
component: {name: outputs_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  dir: dist
  platform: auto
  types: [shared, static, c_header, python, tests, console, fileproc, socket, app, cmake, pkgconfig]
application:
  name: outputs_demo_app
  cpp: |
    int main() { return 0; }
```

### 5.7 `pipeline:`

`width` (keywords `bit1 bit2 bit3 nibble bit5 bit6 byte word16 word32 word64 block`,
or an integer **1..64 or 128**; 65..127 rejected), `modes` (the `BitModeList`), and
`ops` (ordered). Op forms: bare name, single-key map (`shuffle: {passes: 4}`), or
`{op: shuffle, passes: 4}`. Per-op overrides: `grain`, `mixers`, `rounds`,
`passes`, `level`, `percent`. Settings are global — last writer wins, with a warning.

```yaml
component: {name: pipeline_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: word16
  modes: [byte, word16]
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 4}
    - diffuse: {rounds: 12}
    - arith_mul: {grain: [rotated]}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead
outputs:
  types: [shared, tests]
```

### 5.8 `ciphers:`

Named member ciphers, each with its own `settings` (inheriting the component's)
and `pipeline`. Referenced by pools. Terminal/growth stages are forbidden in
members.

```yaml
component: {name: ciphers_demo, version: 1.0.0, prng: CryptographicPRNG}
ciphers:
  fast:
    settings: {shuffle_passes: 1}
    pipeline: {width: byte, ops: [shuffle, mix]}
  deep:
    pipeline: {width: word16, ops: [arith_add, arith_mul]}
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared]
```

### 5.9 `pools:`

See §6 for the full scheduling reference and complete samples.

### 5.10 `adapters:`

Python `BaseAdapter` extensions, applied only when named: `{use: <name>, options:
{…}}`. Discovery: `--ext-path`, or `extensions/` beside the input/cwd/tool. Unknown
name is a hard error. Hooks: `configure(options)`, `defaults()` (settings/build/
targets/prng), `operations()`, `settings()`, `define(spec)` (may supply the whole
pipeline), `validate(spec)`, `headers()`, `emit(spec, out_dir)`.

```yaml
component: {name: adapter_demo, version: 1.0.0, prng: CryptographicPRNG}
adapters:
  - {use: hardened, options: {level: max}}
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
outputs:
  types: [shared, sealed]
  sealed: {key_env: GC_LIBRARY_KEY}
```

`extensions/hardened.py`:

```python
from gcgen import BaseAdapter, GcError
class Hardened(BaseAdapter):
    name = "hardened"
    def configure(self, options): self.level = options.get("level", "high")
    def defaults(self):
        rounds = "200000" if self.level == "max" else "100000"
        return {"settings": {"seed_bytes": "64", "key_derivation_rounds": rounds},
                "build": {"opt": ["3"]}, "targets": ["sealed"]}
    def validate(self, spec):
        if spec.prng != "CryptographicPRNG":
            raise GcError("hardened requires CryptographicPRNG")
```

### 5.11 `extensions:` (C++, the abstract interface)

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

```yaml
component: {name: ext_demo, version: 1.0.0, prng: CryptographicPRNG}
extensions:
  - name: counter
    init: counter_create
    cpp: |
      struct Counter : IExtension {
          ComponentAPI* api_ = nullptr;
          uint64_t seen_ = 0;
          const char* ext_name() const override { return "counter"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_plain(bytes& d, bool fwd) override { seen_ += d.size(); }  // read-only
          void on_cipher(const bytes& d, bool fwd) override { /* observe */ }
      };
      IExtension* counter_create() { return new Counter; }
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [shared, c_header]
```

Inspect extensions at runtime with `gc_ext_count(h)` / `gc_ext_name(h, i)`.

### 5.12 `process:` (chains) and the `extends` stage

Chains compile to `chain_run_<i>`, reachable via `<p>_chain_run`. The generalized
extension stage is **`extends`** (there is no keyboard-specific source). A
generalized input entry point `<p>_feed(handle, in, n)` drives input-bound chains.

| Stage | Options | Semantics |
|---|---|---|
| `extends` | `name`, `apply: input/plain/cipher/container/output` | Source (first, `input`), filter (middle), or sink (last, `output`). |
| `stdin` | — | Source; reads all stdin. |
| `buffer` | `chunk`, `width`, `flush` | Accumulates into a `container_t`; emits/resets at `total_bytes ≥ flush` (0 = every call). |
| `pipeline` | `direction` | `core::transform`. |
| `pool` | `pool`, `rounds`, `seed`, `direction` | Runs a named pool (`rounds` defaults to the pool's min, `seed` to 0). |
| `socket` | `host`, `port` | Lazy connect with handle credentials; send. Needs `socket` output. |
| `file` | `path`, `direction` | Read/write a file. |
| `stdout` | — | Write to stdout. |
| `callback` | — | Invoke the sink set by `<p>_set_sink`. |

```yaml
component: {name: chain_demo, version: 1.0.0, prng: CryptographicPRNG}
extensions:
  - name: tap
    cpp: |
      struct Tap : IExtension {
          const char* ext_name() const override { return "tap"; }
          void on_input(bytes& in) override {}
          void on_plain(bytes& d, bool fwd) override {}
          void on_output(bytes& out) override {}
      };
      IExtension* tap_create() { return new Tap; }
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
process:
  chains:
    - name: relay
      stages:
        - {type: extends, name: tap, apply: input}
        - {type: buffer, chunk: 4096, width: byte, flush: 64}
        - {type: pipeline, direction: encrypt}
        - {type: extends, name: tap, apply: output}
        - {type: callback}
routines:
  - {name: relay_stream, chain: relay, returns: bytes, args: [{name: input, kind: bytes}]}
outputs:
  types: [shared, c_header]
```

### 5.13 `routines:`

Exported `<prefix>_<name>` bound to a chain; `returns: bytes`, `args` exactly one
`bytes` input (scalars via `params`). The routine has the same shape as `encrypt`,
so the two-call pattern applies. See the `relay_stream` routine above and its
Python call in §4.5.

### 5.14 `application:` / `declares:`

`application: {name, cpp}` supplies `main()` for the `app` type. `declares:` is a
list of verbatim C++ lines injected at global scope into the core header (legacy
compatibility).

```yaml
component: {name: app_demo2, version: 1.0.0, prng: CryptographicPRNG}
declares:
  - '#include <cstdio>'
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
outputs:
  types: [app]
application:
  name: app_demo2_node
  cpp: |
    int main() { std::printf("app built\n"); return 0; }
```

---

## 6. Pipelines and pools in use

### 6.1 Pipeline samples (complete definitions)

```yaml
# byte_width.yaml — byte-wide mixing with an authenticated terminal.
component: {name: byte_width, version: 1.0.0, prng: CryptographicPRNG}
settings: {diffusion_rounds: 12, minimum_encrypted_size: 0}
pipeline:
  width: byte
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 3}
    - diffuse: {rounds: 12}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead
outputs: {types: [shared, python, tests]}
```

```yaml
# block_width.yaml — 128-bit block pipeline using the wide buffer transform.
component: {name: block_width, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: block
  ops: [buffer_bitwise128, chunk_permute, cascade]
outputs: {types: [shared, tests]}
```

```yaml
# mode_cycle.yaml — mixed-width mode cycling.
component: {name: mode_cycle, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: word32
  modes: [byte, word16, word32]
  ops: [push_mode, word_mix, mode_cycle, pop_mode]
outputs: {types: [shared, tests]}
```

### 6.2 Pools and pool scheduling

A pool is a **separate generated API** (`<p>_pool_encrypt/decrypt`), not a stage in
`pipeline_t`. The seed and round count are runtime arguments. Members are named
ciphers; a member whose width differs re-views the container (requires
`max % min == 0`). Terminal/growth stages are forbidden in members.

```yaml
# pools.yaml — three pools with distinct scheduling policies.
component: {name: pools_demo, version: 1.0.0, prng: CryptographicPRNG}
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
    rotation: forward
    run: [1, 1]
    members: [deep, wide]
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
outputs: {types: [shared, c_header, python]}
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

**Use a pool from C++** (loader): `c.pool_encrypt(which, rounds, seed, data)` /
`c.pool_decrypt(...)`. **From Python**: `gc_pool_encrypt(h, which, rounds, seed,
in, n, out, cap, &n)` (§4.5). Discover pools with `gc_pool_count()` /
`gc_pool_name(i)` / `gc_pool_members(i)`.

---

## 7. PRNG selection and use in components

```yaml
# prng.yaml — the CSPRNG with the wide-seed path.
component:
  name: prng_demo
  version: 1.0.0
  prng: CryptographicPRNG
settings:
  seed_bytes: 64
  key_derivation_rounds: 200000
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs: {types: [shared, tests]}
```

`CryptographicPRNG` is the production choice. `GeneticPrng`, `LegacyGeneticPrng`,
`EnhancedPrng`, `ChaChaPrng`, and `UltimatePrng` are experimental and **not**
CSPRNGs; they are wrapped by `SelectablePrng`. Every operation's PRNG is reseeded
from a token derived from its index and tag identity, so forward and inverse draw
the same values. `seed_bytes` (0 = auto) and `key_derivation_rounds` control the
SHAKE256 wide-seed derivation from the electronic password, API seed, and user
password. The legacy `seed()` path folds everything into a 64-bit master seed; the
wide path (`seed_bytes != 0` or `set_seed()` used) derives a power-of-two sized
master so no 64-bit bottleneck exists between password and state.

---

## 8. Grain: the Gray-code layer

Grain is a per-position value bijection layered onto **grain-family** operations
via `GrainStore<GrayCodeStyle::…>`. A `grain:` list selects one or more styles;
`grain_apply_value` / `grain_inverse_value` apply and undo them per element
position. Only grain ops accept a grain list.

```yaml
# grain.yaml — several grain styles across arithmetic stages.
component: {name: grain_demo, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: word16
  ops:
    - arith_add: {grain: [standard, rotated]}
    - arith_mul: {grain: [split]}
    - arith_sub: {grain: [shifted, left]}
    - chacha_aead
outputs: {types: [shared, tests]}
```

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

---

## 9. The operation catalogue

Each operation is reversible; the pipeline inverse is the reverse composition.
Descriptions state family, effect, width floor, and composition rules; the
authoritative implementation is `genetic_cipher.hpp`. **Mixers change values;
transforms change positions.** An operation that does both is a design error and
is split into the two families. Each family below opens with a complete sample
definition using several of its operations.

### 9.1 Grain-family operations (accept a `grain:` list)

```yaml
# grain_family.yaml
component: {name: grain_family, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: word16
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 3, grain: [rotated]}
    - diffuse: {rounds: 12}
    - arith_mul: {grain: [split]}
    - word_mix: {grain: [shifted]}
    - xorshift
    - chacha_aead
outputs: {types: [shared, tests]}
```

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

### 9.2 Bitwise operations

```yaml
# bitwise_family.yaml
component: {name: bitwise_family, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [not, rotl, gray, xor, swap_nibbles, reverse, chacha_aead]
outputs: {types: [shared, tests]}
```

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

### 9.3 Mixer packs (accept a `mixers:` list: `xor add rotate multiply`)

```yaml
# mixer_packs.yaml
component: {name: mixer_packs, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops:
    - avalanche: {mixers: [xor, add, rotate]}
    - dual_block_weave: {mixers: [xor, multiply]}
    - instruction_cascade: {mixers: [add, rotate]}
    - chacha_aead
outputs: {types: [shared, tests]}
```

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

### 9.4 Mode operations

```yaml
# mode_family.yaml
component: {name: mode_family, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: word32
  modes: [byte, word16, word32, word64]
  ops: [push_mode, word_mix, switch_mode, mode_cycle, mode_feedback, pop_mode]
outputs: {types: [shared, tests]}
```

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

### 9.5 Parallel and noise operations

```yaml
# parallel_noise.yaml
component: {name: parallel_noise, version: 1.0.0, prng: CryptographicPRNG}
settings: {noise_level: 0.15}
pipeline:
  width: byte
  ops:
    - parallel_shuffle
    - parallel_diffuse
    - noise_white: {level: 0.1}
    - noise_pink: {level: 0.05}
    - chacha_aead
outputs: {types: [shared, tests]}
```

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

### 9.6 Shape operations

```yaml
# shape_family.yaml
component: {name: shape_family, version: 1.0.0, prng: CryptographicPRNG}
settings: {shape_coverage: 90.0, shape_subdivision: 80.0, shape_depth: 4}
pipeline:
  width: byte
  ops: [square, hexagon, spiral_transform, nested_subdivide, chacha_aead]
outputs: {types: [shared, tests]}
```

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

### 9.7 Terminal and growth

```yaml
# terminal_growth.yaml — a growth pipeline (no terminal) and an AEAD pipeline.
component: {name: terminal_growth, version: 1.0.0, prng: CryptographicPRNG}
params: [{name: aad, kind: bytes, default: tg-v1}]
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs: {types: [shared, tests]}
```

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

## 10. Capstone: a complete system-library definition

A full component exercising multiple ciphers, multiple pools with distinct
scheduling, a multi-stage pipeline, a socket **adapter** (Python) and socket
**component**, generalized `extends` stages, and sealing.

`extensions/socket_adaptor.py` (the Python base-adapter):

```python
from gcgen import BaseAdapter, GcError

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
            raise GcError("socket_adaptor requires CryptographicPRNG")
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

adapters:
  - {use: socket_adaptor, options: {}}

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

### 10.1 Use the capstone from C++

```cpp
#include "system_loader.hpp"
#include <iostream>

int main() {
    // For a sealed build, the key comes from $GC_LIBRARY_KEY.
    gc_loader_system::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC");
    c.set_param("session", uint64_t(7));            // required u64 param

    std::vector<uint8_t> msg{'h','e','l','l','o'};
    auto ct = c.encrypt(msg);
    auto pt = c.decrypt(ct);
    std::cout << "pipeline round trip: " << (pt == msg ? "ok" : "FAIL") << "\n";

    // Pool 0 (ingress), 3 rounds, seed 7.
    auto pct = c.pool_encrypt(0, 3, 7, msg);
    auto ppt = c.pool_decrypt(0, 3, 7, pct);
    std::cout << "pool round trip: " << (ppt == msg ? "ok" : "FAIL") << "\n";

    // The relay routine (extended surface) via the C header + dlopen, as in §4.3.
    return 0;
}
```

### 10.2 Use the capstone from Python

The raw-ctypes pattern of §4.5 applies directly with `P = "sys"`: set the required
`session` param, call `sys_encrypt`/`sys_decrypt`, `sys_pool_encrypt(0, 3, 7, …)`,
register a sink with `sys_set_sink`, feed generalized input with `sys_feed`, and
run the relay chain with `sys_chain_run(h, 0, …)` or the exported
`sys_relay_stream(h, …)` routine.

---

## 11. Combining, CLI, lint, sealing, migration

### 11.1 Combining `.lib` / `.obj` into one library

Build one component as a PIC `static` archive, then link it into another's
`shared` library via `toolchain.libpath` + `link`. The result is one combined
binary containing both. **Give each component a distinct `component.name` and
`abi.prefix`** so the ABI surfaces do not collide.

`alpha.yaml` (complete):

```yaml
component: {name: alpha, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: alpha}
toolchain: {select: gcc, arch: [x86_64]}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche]
outputs: {types: [static, c_header]}
```

`beta.yaml` (complete; links alpha and wires a reversible bridge):

```yaml
component: {name: beta, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: beta}
toolchain:
  select: gcc
  arch: [x86_64]
  include: [build/alpha/linux-x86_64]
  libpath: [build/alpha/linux-x86_64]
  link: [alpha]
pipeline:
  width: byte
  ops: [mix, chacha_aead]
extensions:
  - name: bridge
    cpp: |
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
          void on_plain(bytes& data, bool forward) override {
              if (api_ && !data.empty()) data = alpha_transform(*api_, data, forward);
          }
      };
      IExtension* bridge_create() { return new Bridge; }
outputs: {types: [shared, c_header, python]}
```

```bash
python tools/gcgen.py --input alpha.yaml --include . --build
python tools/gcgen.py --input beta.yaml --include . --build
nm -D --defined-only build/beta/linux-x86_64/libbeta.so | grep -E 'alpha_|beta_'
```

Inject raw objects or force whole-archive fusion through `link_flags`:

```yaml
# Linux whole-archive (complete)
component: {name: fuse_linux, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: fl}
toolchain:
  select: gcc
  link_flags: ["-Wl,--whole-archive","-Lbuild/alpha/linux-x86_64","-la","-Wl,--no-whole-archive"]
pipeline: {width: byte, ops: [mix, chacha_aead]}
outputs: {types: [shared]}
```

```yaml
# macOS force_load (complete)
component: {name: fuse_mac, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: fm}
toolchain:
  select: clang
  link_flags: ["-Wl,-force_load,build/alpha/macos-universal/libalpha.a"]
pipeline: {width: byte, ops: [mix, chacha_aead]}
outputs: {platform: macos, types: [shared]}
```

```yaml
# MSVC whole-archive (complete)
component: {name: fuse_msvc, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: fw}
toolchain:
  select: msvc
  libpath: [build/alpha/windows-x86_64]
  link: [alpha]
  link_flags: ["/WHOLEARCHIVE:alpha.lib"]
pipeline: {width: byte, ops: [mix, chacha_aead]}
outputs: {platform: windows, types: [shared]}
```

```yaml
# raw object injection (complete)
component: {name: fuse_obj, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: fo}
toolchain:
  select: gcc
  link: [alpha]
  libpath: [build/alpha/linux-x86_64]
  link_flags: ["vendor/dsp_kernel.o"]
pipeline: {width: byte, ops: [mix, chacha_aead]}
outputs: {types: [shared]}
```

**Use the combined library** exactly as in §4: the loader/ctypes reach `beta_*`,
and the `alpha_*` surface is also present in the same `.so`. From C++ you can call
both surfaces; from Python, resolve both prefixes.

### 11.2 CLI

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
| `--lint` | Syntax-check with the toolchain; no binaries; transcript to log. |
| `--emit-only` | Sources + descriptions only (the default). |
| `--log FILE` | Append log / lint transcript. |
| `--verbose` | Echo compiler output. |
| `--list-extensions` | List discoverable adapters. |
| `--fix-header HPP` | Apply the `is_pqc_terminal` hotfix. |
| `--convert GC` | Convert a legacy `.gc` to YAML. |
| `--print-schema` | Print an annotated example definition. |
| `--version` | Version. |

**Exit codes:** `0` ok · `1` definition error · `2` usage · `3` header set unusable ·
`4` component build failed · `5` auxiliary build failed · `6` tests failed ·
`7` lint errors.

### 11.3 Lint

`--lint` emits every source, runs the toolchain's syntax-only mode on each
translation unit, parses the generated Python bindings, and writes the transcript
to `--log`. No binaries; exits `7` on failure. Use it in pre-commit and CI to catch
definition and extension errors before a full build.

```bash
python tools/gcgen.py --input system.yaml --include . --lint --log lint.log --verbose
```

### 11.4 Sealing and distribution

`sealed` compiles a sealer from the repo's `gc_libseal.hpp`, seals the library, and
rewrites the loader/bindings with real SHAKE256 pins; the blob opens only with
`sealed.key_env`. The tailored loader memory-loads the image (memfd on Linux, a
private temp DLL on Windows, a temp dylib on macOS). Distribution is the sealed
blob plus the loader header; a downloaded component is tailored for its loader to
decrypt. `keep_plain: true` retains the unsealed library beside the sealed one for
debugging.

### 11.5 The header hotfix

The shipped header uses `std::is_same_v<Operations, TransformPQC>` (a bare
template-name, ill-formed) in four places. Run `--fix-header genetic_cipher.hpp`
once to insert the `is_pqc_terminal` / `is_chacha_terminal` traits and rewrite the
four sites, idempotently, with a `.bak` backup. Until then, builds exit `3`.

### 11.6 Migration

`python tools/gcgen.py --convert examples/pool_policies.gc > cipher.yaml` preserves
every legacy option, moving compiler/path/toolchain knobs into `toolchain:`.

### 11.7 Security posture

The mixing operations are reversible data processing, **not** authenticated
encryption; `chacha_aead` is the only authenticated operation in a component.
`CryptographicPRNG` is the default; the other engines are experimental, not
CSPRNGs. Sealing is key-gated tamper detection, not a substitute for AEAD.

---

## 12. The C ABI in detail

The ABI is the contract between the compiled component and any caller. It is
versioned (`gc_abi_version()` returns 2), prefixed (`abi.prefix`), and uses only C
types so no C++ ABI is required to consume it. Handles are opaque `void*`; the
component owns all memory. Buffer-returning functions use the two-call size query
so the caller never guesses a size. Errors are reported through a thread-local
`gc_last_error()` string and negative return codes. Parameters are validated
against the declared schema (`gc_params_schema()` returns JSON). The pool, chain,
and routine surfaces are additive on top of the core encrypt/decrypt surface, so a
v2 consumer keeps working while newer callers reach the extended features.

## 13. The build chain in detail

gcgen constructs the compiler command from the `toolchain:` section. For gcc/clang
it emits `-std`, `-O`, `-fPIC`, `-shared`/`-dynamiclib`, the include/define/arch
flags, the source, `-o`, then the library path/link flags and `-pthread`; for MSVC
it emits `/std`, `/O2`, `/EHsc`, `/LD`, `/I`, `/D`, `/Fe`, `/link`, `/LIBPATH` and
`.lib` inputs; for Emscripten it emits `-sSIDE_MODULE=1`. Static builds compile a
`-fPIC` object then archive it with `ar rcs` (or `lib /OUT`). Executables (tests,
console, fileproc, socket demo, app) compile against the arranged headers and link
the same libraries. `--lint` swaps the compile for `-fsyntax-only` / `/Zs`. Every
command is logged (and echoed with `--verbose`), and the exact compile command is
recorded in `component.json` so a build is reproducible outside gcgen.

---

## 14. Conclusion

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
