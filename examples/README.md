# examples.md — the `examples/` directory as gcgen components

Every program and document in `examples/`, reorganized as gcgen YAML components:
concepts, definitions, emitted interfaces, usage, and captured output.

> **Status.** The directory contains two kinds of material. **Build-validated
> programs** (`usage.cpp`, `operations.cpp`, `low_bits_plus_expansion.cpp`,
> `micro_bit_crusher.cpp`, `sub_byte_labyrinth.cpp`,
> `omni_mode_entropy_forge.cpp`, `pool_policies.gc`) have captured, verified
> output. **Exploratory documents** (`bitmodes.md`, `NIB_EXAMPLES.md`,
> `Arbitrary Bit Modes.md`, `math and noise.md`, `noise_and_stealth.md`) are
> conceptual sketches; their transcripts are simulated — *lengths and round-trip
> outcomes are exact, bytes are illustrative*. Neither kind establishes
> confidentiality, entropy, or resistance to cryptanalysis. All statistics below
> are descriptive statistics for short samples, **not security measurements**.
> Credentials `PASSWORD` / `ELECTRONIC-PASSWORD-DEMO` are public demo values.

---

## Directory inventory

| File | Kind | Becomes |
|---|---|---|
| `README.md` | index | this file, Part 0 |
| `usage.cpp` | validated | `usage_demo` (§3.1) |
| `operations.cpp` | validated | `operations_demo` (§3.2) |
| `low_bits_plus_expansion.cpp` | validated | `low_bits_demo` (§3.3) |
| `micro_bit_crusher.cpp` + `.md` | validated | `micro_bit_crusher` (§3.4) |
| `sub_byte_labyrinth.cpp` + `.md` | validated | `sub_byte_labyrinth` (§3.5) |
| `omni_mode_entropy_forge.cpp` + `.md` | validated | `omni_mode_entropy_forge` (§3.6) |
| `pool_policies.gc` | validated | `pool_policy_demo` (§3.7) |
| `low_bits_cipher_support.hpp` | helper | `tests` harness + `gc_demo.py` (Part 5) |
| `output.md` | captured output | Part 6 statistics |
| `low_bits_plus_expansion.md` | sketches + output | §3.3, §4.1, Part 6 |
| `bitmodes.md` | exploratory | §4.2 – §4.5 |
| `NIB_EXAMPLES.md` | exploratory | §4.1 |
| `Arbitrary Bit Modes.md` | exploratory | §4.6 |
| `math and noise.md` | exploratory | §4.7 |
| `noise_and_stealth.md` | exploratory | §4.8 – §4.10 |

---

# Part 0 — What changes when an example becomes a component

The originals hand-write a `GeneticCipher<BitMode, Ops…>` alias, call
`set_password` / `settings()`, build a `container_t`, and call
`encrypt` / `decrypt`. gcgen replaces the hand-written alias with a validated
YAML definition and emits a **component**: a shared/static library with a C ABI,
a public C header, a hash-pinned C++ loader, ctypes bindings, a round-trip
harness, and a build description.

```
hand-written .cpp                     gcgen
─────────────────                     ─────
using Cipher = GeneticCipher<…>   →   pipeline: {width, ops}
cipher.settings().x = v           →   settings: {x: v}
cipher.set_password("…")          →   runtime <p>_set_password(…)
container_t data(4096, mode)      →   settings.container_chunk_size + width
cipher.encrypt(data)              →   <p>_encrypt(h, in, n, out, cap, &n)
round-trip assert in main()       →   outputs.types: [tests] + --run-tests
print_hexdump / print_statistics  →   console front-end / gc_demo.stats()
process_files(argc, argv)         →   outputs.types: [fileproc]
```

Build any definition:

```bash
python tools/gcgen.py --fix-header genetic_cipher.hpp        # once
python tools/gcgen.py --input examples_gc/<name>.yaml --include . --build --run-tests
```

---

# Part I — Concepts in the YAML definition

Each concept below is the YAML expression of something the originals did in C++.
The right-hand column names the example that demonstrates it.

## 1.1 Width and bit modes

An element's **width** is its bit count. Scalar access works on `uint64_t`
(1..64 bits); storage and wide accessors reach 128. Elements above 64 bits are
processed as 64-bit limbs packed MSB-first. **65..127 are rejected.**

`width:` accepts the keywords `bit1 bit2 bit3 nibble bit5 bit6 byte word16
word32 word64 block`, or any integer `1..64` or `128`.

```yaml
pipeline:
  width: nibble          # BitMode::NIBBLE — 4-bit elements
  ops: [swap_nibbles, rotl]
```

The originals set width two ways: as a template argument (`GeneticCipher<BitMode::BIT_1, …>`)
and at runtime (`settings().bit_mode = mode`). In gcgen width is **always** the
compile-time `width:` token; there is no `bit_mode` settings key. A program that
switched width at runtime becomes several named ciphers (§3.2).

*Demonstrated by:* every example; `operations.cpp` (§3.2) for the runtime-switch
case; `Arbitrary Bit Modes.md` (§4.6) for non-power-of-two widths.

## 1.2 The mode stack

`push_mode` draws a width from the `ModeList` and pushes it; subsequent
operations are bracketed by reversible XOR masks in **lanes** of that width.
`pop_mode` unwinds. `switch_mode` swaps two entries, `mode_cycle` rotates,
`mode_feedback` replaces the top from the keystream.

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32, word64]   # the ModeList; omitted = DefaultBitModes
  ops: [push_mode, word_mix, mode_cycle, pop_mode]
```

Two facts the reports stress and the YAML preserves:

- The pushed widths are **pseudorandom draws**, not a fixed
  `BIT_1 → BIT_2 → BIT_3` progression. The sketches' arrow comments are
  illustrative only.
- Mode operations **do not resize the buffer**. They change the active mask
  width, not the element count.

`modes:` order and size are part of the keystream — changing them changes
ciphertext.

*Demonstrated by:* `micro_bit_crusher` (2 pushes), `sub_byte_labyrinth` (2),
`omni_mode_entropy_forge` (5), `operations_demo` (switch/cycle/feedback),
`bitmodes.md` (§4.3), `noise_and_stealth.md` (§4.9).

## 1.3 Operation families, grain, and mixers

Operations are reversible tags. **Mixers change values; transforms change
positions.** The YAML `ops:` list is the template argument list, in order.

Three accepted forms:

```yaml
pipeline:
  width: byte
  ops:
    - shuffle                      # bare name
    - diffuse: {rounds: 12}        # single-key map
    - {op: scatter, passes: 3}     # explicit op: map
```

**Grain** is a per-position Gray-code bijection layered on grain-family
operations: `grain: [standard, shifted, left, split, rotated]`. **Mixers** are the
elementary chain inside a pack: `mixers: [xor, add, rotate, multiply]`.

```yaml
pipeline:
  width: word16
  ops:
    - arith_mul: {grain: [standard, rotated]}
    - avalanche: {mixers: [xor, add, rotate]}
```

Per-operation overrides `rounds`, `passes`, `level`, `percent` write the
corresponding global setting; **settings are global, last writer wins**, and gcgen
warns on conflict.

*Demonstrated by:* `usage_demo` (shape + noise + buffer + mode families),
`micro_bit_crusher` (`avalanche` bare → `Avalanche<>`), `math and noise.md` (§4.7).

## 1.4 Settings and their effects

`settings:` is validated against the live `EncryptionSettings` table. Each key is
**live** (written and read), **container** (used to build the `container_t`), or
**ignored** (accepted, warned, commented out in the emitted code).

```yaml
settings:
  diffusion_rounds: 8          # live
  noise_level: 0.02            # live
  shape_coverage: 90.0         # live → shape_distribution.coverage_percentage
  shape_min_size: 16           # live → shape_distribution.min_subdivision_size
  minimum_encrypted_size: 0    # live — the originals all disable padding
  container_chunk_size: 4096   # container — container_t(4096, mode)
  parallel_threads: 4          # IGNORED on the component path (warned)
```

`parallel_threads` appears in `bitmodes.md`'s advanced example; it is present in
the struct but never read on this path, so gcgen accepts and warns.

*Demonstrated by:* `usage_demo` (six settings), `bitmodes.md` (§4.4).

## 1.5 Parameters and credentials

Credentials are **runtime**, never in the definition: `<p>_set_password`,
`<p>_set_electronic_password`, `<p>_set_seed`. Named `params:` are folded into the
API seed as a canonical TLV in declaration order.

```yaml
params:
  - {name: aad, kind: bytes, default: demo-v1}   # becomes AEAD associated data
  - {name: session, kind: u64, required: true}
```

None of the originals declare params — they only set the two passwords. Params
appear here for the hardened variants (Part 7).

## 1.6 Pools and scheduling

A pool is a **separate generated API**, not a pipeline stage. Members are named
ciphers; seed and round count are runtime arguments.

```yaml
ciphers:
  fast: {pipeline: {width: byte,   ops: [shuffle, mix]}}
  deep: {pipeline: {width: word16, ops: [arith_add, arith_mul]}}
pools:
  primary:
    selection: weighted_random     # random | round_robin | shuffle_cycle | weighted_random | sequence
    rotation: random_permutation   # forward | reverse | ping_pong | random_permutation
    traversal: select_one_leaf     # others require selection: random
    phase: at_leaf                 # only at_leaf is supported
    scope: per_message             # or per_round
    run: [1, 4]
    members: [{cipher: fast, weight: 1}, {cipher: deep, weight: 5}]
```

The schedule depends only on `(seed, rounds, lo, hi, N)` — never on the data or
key — so decrypt regenerates it and walks it backwards. A member whose width
differs **re-views** the container, which requires `max % min == 0`. Terminal and
growth stages are forbidden in members.

*Demonstrated by:* `pool_policies.gc` (§3.7), `operations_demo` (§3.2).

## 1.7 Toolchain and outputs

Compiler options, paths, and toolchain selection live in the YAML, not the CLI.

```yaml
toolchain:
  select: clang                  # gcc | clang | msvc | emscripten | custom
  std: c++20
  opt: 2
  arch: [x86_64, arm64]          # macOS multi-arch → one universal binary
  compilers: {clang: {cxx: clang++, ar: llvm-ar}}
  include: [.]
  link: [ssl]
outputs:
  types: [shared, static, c_header, python, tests, console, fileproc, socket, app, cmake, pkgconfig, sealed]
```

The originals' `cmake --build build --target usage_example …` becomes
`outputs.types` plus `--build`.

## 1.8 Extensions and the `extends` stage

C++ that is not a registered operation goes in `extensions:` and implements the
abstract `IExtension` interface. A `process:` chain reaches it through the
generalized **`extends`** stage.

```yaml
extensions:
  - name: tap
    cpp: |
      struct Tap : IExtension {
        const char* ext_name() const override { return "tap"; }
        void on_plain(bytes& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* tap_create() { return new Tap; }
process:
  chains:
    - name: relay
      stages:
        - {type: extends, name: tap, apply: input}
        - {type: buffer, chunk: 4096, width: byte, flush: 256}
        - {type: pipeline, direction: encrypt}
        - {type: extends, name: tap, apply: output}
```

`ComponentAPI` exposes the library to extensions: `credentials()`, `directory()`
(the `DirectoryManager` fileapi), `settings()`, `make_container()`,
`encrypt/decrypt`, `read_file/write_file/log`. This is how the insertion and
plugin material (§4.8–§4.10) is expressed.

## 1.9 Framing — why component sizes differ

The originals append raw bytes to a container and serialize it. The component
ABI's `core::transform` prepends an **8-byte little-endian length frame** and
zero-pads to `kUnitBytes` (16 for every width used in this directory):

```
component_bytes = ceil((8 + plaintext_bytes) / 16) * 16
```

Round-trip semantics are identical; byte-for-byte hexdumps and the `1.000x`
ratios are not. Part 6 tabulates both.

---

# Part II — The component interface

## 2.1 The ABI (identical shape for every example)

Prefix is `abi.prefix`. Return codes `GC_OK=0`, `GC_TOO_SMALL=1`, `GC_EMPTY=-1`,
`GC_FAIL=-2`, `GC_ARG=-3`. Buffer calls use the two-call size query.

| Group | Symbols |
|---|---|
| Introspection | `<p>_abi_version`, `<p>_component_name`, `<p>_component_version`, `<p>_prng_name`, `<p>_width_bits`, `<p>_stage_count`, `<p>_params_schema`, `<p>_last_error` |
| Lifetime | `<p>_cipher_create`, `<p>_cipher_destroy` |
| Keying | `<p>_set_password`, `<p>_set_electronic_password`, `<p>_set_seed`, `<p>_set_param` |
| Pipeline | `<p>_encrypt`, `<p>_decrypt` |
| Pools | `<p>_pool_count`, `<p>_pool_name`, `<p>_pool_members`, `<p>_pool_encrypt`, `<p>_pool_decrypt` |
| Extensions | `<p>_ext_count`, `<p>_ext_name` |
| Chains / input | `<p>_chain_count`, `<p>_chain_name`, `<p>_chain_run`, `<p>_feed`, `<p>_set_sink` |

## 2.2 C++ consumption (the generated loader)

```cpp
#include "<name>_loader.hpp"
gc_loader_<name>::component comp;        // loads + verifies hash pins
auto c = comp.make_cipher();
c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
auto ct = c.encrypt(bytes);
auto pt = c.decrypt(ct);
c.pool_encrypt(which, rounds, seed, bytes);
comp.width_bits(); comp.stage_count(); comp.pool_count(); comp.pool_name(i);
```

```bash
g++ -std=c++20 demo.cpp -I build/<name>/linux-x86_64 \
    -I build/<name>/linux-x86_64/include -ldl -lcrypto -o demo
```

## 2.3 Python consumption — shared driver

Replaces `low_bits_cipher_support.hpp`. Save as `gc_demo.py`.

```python
# gc_demo.py
import ctypes as C
_OK, _TOO_SMALL = 0, 1

class Component:
    def __init__(self, path, prefix="gc"):
        self._l = C.CDLL(path)
        def bind(n, rt, at):
            f = getattr(self._l, f"{prefix}_{n}"); f.restype, f.argtypes = rt, at; return f
        self._create  = bind("cipher_create", C.c_void_p, [])
        self._destroy = bind("cipher_destroy", None, [C.c_void_p])
        self._pw   = bind("set_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
        self._ep   = bind("set_electronic_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
        self._seed = bind("set_seed", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
        self._param = bind("set_param", C.c_int, [C.c_void_p, C.c_char_p, C.c_void_p, C.c_size_t])
        crypt = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
        self._enc, self._dec = bind("encrypt", C.c_int, crypt), bind("decrypt", C.c_int, crypt)
        pool = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, C.c_void_p, C.c_size_t,
                C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
        self._penc, self._pdec = bind("pool_encrypt", C.c_int, pool), bind("pool_decrypt", C.c_int, pool)
        self._err    = bind("last_error", C.c_char_p, [])
        self._name   = bind("component_name", C.c_char_p, [])
        self._ver    = bind("component_version", C.c_char_p, [])
        self._width  = bind("width_bits", C.c_uint64, [])
        self._stages = bind("stage_count", C.c_uint64, [])
        self._pools  = bind("pool_count", C.c_uint64, [])
        self._pname  = bind("pool_name", C.c_char_p, [C.c_uint64])
        self._pmem   = bind("pool_members", C.c_uint64, [C.c_uint64])
        self.h = self._create()
        if not self.h: raise RuntimeError("cipher_create failed")
    def close(self):
        if self.h: self._destroy(self.h); self.h = None
    def __enter__(self): return self
    def __exit__(self, *a): self.close()
    def password(self, pw, ep=b"", seed=b""):
        self._pw(self.h, pw, len(pw)); self._ep(self.h, ep, len(ep))
        if seed: self._seed(self.h, seed, len(seed))
        return self
    def param(self, name, v):
        if isinstance(v, int): v = v.to_bytes(8, "little")
        elif isinstance(v, str): v = v.encode()
        if self._param(self.h, name.encode(), v, len(v)) != _OK:
            raise RuntimeError(self._err().decode())
        return self
    def _two(self, fn, pre, data):
        n = C.c_size_t()
        rc = fn(self.h, *pre, data, len(data), None, 0, C.byref(n))
        if rc not in (_OK, _TOO_SMALL): raise RuntimeError(self._err().decode())
        buf = C.create_string_buffer(n.value)
        if fn(self.h, *pre, data, len(data), buf, n.value, C.byref(n)) != _OK:
            raise RuntimeError(self._err().decode())
        return buf.raw[:n.value]
    def encrypt(self, d): return self._two(self._enc, (), d)
    def decrypt(self, d): return self._two(self._dec, (), d)
    def pool_encrypt(self, w, r, s, d): return self._two(self._penc, (w, r, s), d)
    def pool_decrypt(self, w, r, s, d): return self._two(self._pdec, (w, r, s), d)
    def info(self):
        return {"name": self._name().decode(), "version": self._ver().decode(),
                "width_bits": self._width(), "stages": self._stages(),
                "pools": [(self._pname(i).decode(), self._pmem(i)) for i in range(self._pools())]}

DEMO_PW, DEMO_EP = b"PASSWORD", b"ELECTRONIC-PASSWORD-DEMO"

def stats(pt_len, ct):
    import math, collections
    f = collections.Counter(ct)
    ent = -sum((n/len(ct)) * math.log2(n/len(ct)) for n in f.values())
    return {"plaintext_bytes": pt_len, "ciphertext_bytes": len(ct),
            "ratio": round(len(ct)/pt_len, 3), "distinct": len(f),
            "entropy_bits_per_byte": round(ent, 3)}

def hexdump(b, limit=None):
    b = b if limit is None else b[:limit]
    for off in range(0, len(b), 16):
        print(f"{off:08x}  " + " ".join(f"{x:02x}" for x in b[off:off+16]))

# The three passages from low_bits_cipher_support.hpp
WAR = b"No one would have believed in the last years of the nineteenth century that this world was being watched keenly and closely by intelligences greater than man's and yet as mortal as his own; that as men busied themselves about their various concerns they were scrutinised and studied, perhaps almost as narrowly as a man with a microscope might scrutinise the transient creatures that swarm and multiply in a drop of water."
TIME = b"The Time Traveller (for so it will be convenient to speak of him) was expounding a recondite matter to us. His pale grey eyes shone and twinkled, and his usually pale face was flushed and animated. The fire burned brightly, and the soft radiance of the incandescent lights in the lilies of silver caught the bubbles that flashed and passed in our glasses."
LEAGUES = b"The year 1866 was signalised by a remarkable incident, a mysterious and inexplicable phenomenon, which doubtless no one has yet forgotten. Not to mention rumours which agitated the maritime population, and excited the public mind, even in the interior of continents, seafaring men were particularly excited."
ALICE = b"Alice was beginning to get very tired of sitting by her sister on the bank, and of having nothing to do: once or twice she had peeped into the book her sister was reading, but it had no pictures or conversations in it."
PRIDE = b"It is a truth universally acknowledged, that a single man in possession of a good fortune, must be in want of a wife."
```

---

# Part III — Build-validated ports

## 3.1 `usage.cpp` → `usage_demo`

**Original.** A 15-operation BYTE stack. With no arguments it encrypts three
passages (Alice, Pride and Prejudice, Moby-Dick), prints statistics and full
hexdumps, and verifies each round trip. With `encrypt OUTDIR FILES…` /
`decrypt OUTDIR FILES…` it processes files, appending `.gcipher` / `.decrypted`.

**Template parameters**

| # | Tag | token | # | Tag | token |
|---|---|---|---|---|---|
| — | `BitMode::BYTE` | `width: byte` | 9 | `Diffuse` | `diffuse` |
| 1 | `PushMode` | `push_mode` | 10 | `ModeCycle` | `mode_cycle` |
| 2 | `SquareTransform` | `square` | 11 | `ModeFeedback` | `mode_feedback` |
| 3 | `NoiseWhite` | `noise_white` | 12 | `PopMode` | `pop_mode` |
| 4 | `BufferBitwiseTransform` | `buffer_bitwise` | 13 | `BufferBitwiseTransform` | `buffer_bitwise` |
| 5 | `Scatter` | `scatter` | 14 | `SpiralTransform` | `spiral_transform` |
| 6 | `PushMode` | `push_mode` | 15 | `PopMode` | `pop_mode` |
| 7 | `RadixDictionaryTransform` | `radix_dictionary` | | | |
| 8 | `NestedSubdivide` | `nested_subdivide` | | | |

**Concepts in use.** Two nested mode regions (§1.2); shape transforms driven by
`shape_coverage` / `shape_subdivision` / `shape_min_size` / `shape_depth` (§1.4);
a noise stage at `noise_level: 0.02`; buffered bitwise diffusion; the fileapi role
now carried by the `fileproc` output.

```yaml
# examples_gc/usage_demo.yaml
component:
  name: usage_demo
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Port of examples/usage.cpp. Full demo operation stack at BYTE width.
    Mixing only — no authenticated terminal, matching the original.

abi: {prefix: ud}

settings:
  minimum_encrypted_size: 0
  scatter_passes: 3
  diffusion_rounds: 8
  noise_level: 0.02
  shape_coverage: 90.0
  shape_subdivision: 75.0
  shape_min_size: 16
  shape_depth: 3
  container_chunk_size: 4096

pipeline:
  width: byte
  ops:
    - push_mode
    - square
    - noise_white
    - buffer_bitwise
    - scatter
    - push_mode
    - radix_dictionary
    - nested_subdivide
    - diffuse
    - mode_cycle
    - mode_feedback
    - pop_mode
    - buffer_bitwise
    - spiral_transform
    - pop_mode

outputs:
  types: [shared, c_header, python, console, fileproc, tests]
```

**Emitted core type**

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::PushMode, gc::SquareTransform, gc::NoiseWhite,
    gc::BufferBitwiseTransform<>, gc::Scatter<>, gc::PushMode,
    gc::RadixDictionaryTransform<>, gc::NestedSubdivide, gc::Diffuse<>,
    gc::ModeCycle, gc::ModeFeedback, gc::PopMode,
    gc::BufferBitwiseTransform<>, gc::SpiralTransform, gc::PopMode>;
```

**Interface.** Prefix `ud`. `ud_width_bits()` → 8, `ud_stage_count()` → 15,
`ud_pool_count()` → 0.

```cpp
#include "usage_demo_loader.hpp"
#include <iostream>
int main() {
    gc_loader_usage_demo::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    std::string s = "Alice was beginning to get very tired of sitting by her sister on the bank, "
                    "and of having nothing to do: once or twice she had peeped into the book her "
                    "sister was reading, but it had no pictures or conversations in it.";
    std::vector<uint8_t> msg(s.begin(), s.end());
    auto ct = c.encrypt(msg);
    std::cout << comp.stage_count() << " stages, " << ct.size() << " bytes, round trip "
              << (c.decrypt(ct) == msg ? "passed" : "FAILED") << "\n";
}
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, ALICE, stats, hexdump
with Component("build/usage_demo/linux-x86_64/libusage_demo.so", "ud") as c:
    c.password(DEMO_PW, DEMO_EP)
    ct = c.encrypt(ALICE)
    assert c.decrypt(ct) == ALICE
    print(c.info(), stats(len(ALICE), ct)); hexdump(ct, 128)
```

The file half of `usage.cpp` is the generated `fileproc` binary:

```bash
D=build/usage_demo/linux-x86_64
GC_PASSWORD=PASSWORD GC_ELECTRONIC=ELECTRONIC-PASSWORD-DEMO \
  $D/usage_demo_files encrypt ./inbox --out ./encrypted --recursive
GC_PASSWORD=PASSWORD GC_ELECTRONIC=ELECTRONIC-PASSWORD-DEMO \
  $D/usage_demo_files decrypt ./encrypted --out ./restored
$D/usage_demo_files bundle ./inbox --out archive.gcb
```

**Output.** Original Alice: 218 → 218 bytes (1.000x), 145 distinct, 7.018 bits/byte.
Component: 240 bytes. Pride and Prejudice / Moby-Dick figures are in `output.md`.

## 3.2 `operations.cpp` → `operations_demo`

**Original.** One 11-operation template run at BYTE, WORD16 and WORD64 by
mutating `settings().bit_mode`, over a 117-byte Pride and Prejudice excerpt.

**Template parameters (identical stack at all three widths)**

`PushMode`→`push_mode`, `BufferBitwiseTransform`→`buffer_bitwise`,
`PushMode`→`push_mode`, `RadixDictionaryTransform`→`radix_dictionary`,
`SwitchMode`→`switch_mode`, `ModeCycle`→`mode_cycle`,
`ModeFeedback`→`mode_feedback`, `BufferBitwiseTransform`→`buffer_bitwise`,
`PopMode`→`pop_mode`, `RadixDictionaryTransform`→`radix_dictionary`,
`PopMode`→`pop_mode`.

**Concepts in use.** Width is compile-time in gcgen (§1.1), so the runtime width
switch becomes three named ciphers plus a pool that visits them (§1.6). Member
widths 8/16/64 all divide the 8-bit main container, so re-viewing is legal. All
four mode-stack verbs appear in one pipeline.

```yaml
# examples_gc/operations_demo.yaml
component:
  name: operations_demo
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Port of examples/operations.cpp. One buffer/mode stack exercised at
    BYTE, WORD16 and WORD64 container widths.

abi: {prefix: od}
settings: {minimum_encrypted_size: 0, container_chunk_size: 4096}

ciphers:
  at_byte:
    pipeline:
      width: byte
      ops: [push_mode, buffer_bitwise, push_mode, radix_dictionary,
            switch_mode, mode_cycle, mode_feedback, buffer_bitwise,
            pop_mode, radix_dictionary, pop_mode]
  at_word16:
    pipeline:
      width: word16
      ops: [push_mode, buffer_bitwise, push_mode, radix_dictionary,
            switch_mode, mode_cycle, mode_feedback, buffer_bitwise,
            pop_mode, radix_dictionary, pop_mode]
  at_word64:
    pipeline:
      width: word64
      ops: [push_mode, buffer_bitwise, push_mode, radix_dictionary,
            switch_mode, mode_cycle, mode_feedback, buffer_bitwise,
            pop_mode, radix_dictionary, pop_mode]

pools:
  widths:
    selection: round_robin
    rotation: forward
    traversal: select_one_leaf
    phase: at_leaf
    scope: per_round
    run: [1, 1]
    members: [at_byte, at_word16, at_word64]

pipeline:
  width: byte
  ops: [push_mode, buffer_bitwise, push_mode, radix_dictionary,
        switch_mode, mode_cycle, mode_feedback, buffer_bitwise,
        pop_mode, radix_dictionary, pop_mode]

outputs:
  types: [shared, c_header, python, tests]
```

**Interface.** Prefix `od`; `od_pool_count()` → 1, `od_pool_name(0)` → `"widths"`,
`od_pool_members(0)` → 3.

```cpp
#include "operations_demo_loader.hpp"
#include <iostream>
int main() {
    gc_loader_operations_demo::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    std::string s = "It is a truth universally acknowledged, that a single man in "
                    "possession of a good fortune, must be in want of a wife.";
    std::vector<uint8_t> msg(s.begin(), s.end());
    auto ct = c.pool_encrypt(0, 3, 42, msg);   // 3 rounds → byte, word16, word64
    std::cout << "pool '" << comp.pool_name(0) << "' members=" << comp.pool_members(0)
              << " round trip " << (c.pool_decrypt(0, 3, 42, ct) == msg ? "passed" : "FAILED")
              << "\n";
}
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, PRIDE, stats
with Component("build/operations_demo/linux-x86_64/liboperations_demo.so", "od") as c:
    c.password(DEMO_PW, DEMO_EP)
    print(c.info())                                # pools: [('widths', 3)]
    for rounds in (1, 2, 3):
        ct = c.pool_encrypt(0, rounds, 42, PRIDE)
        assert c.pool_decrypt(0, rounds, 42, ct) == PRIDE
        print(rounds, "member(s):", stats(len(PRIDE), ct))
```

**Output.** Original: 117 → 117 (8-bit, 86 distinct, 6.315), 118 (16-bit, 1.009x,
93, 6.440), 120 (64-bit, 1.026x, 86, 6.315). The larger counts are packed
container padding. Component: **128 bytes at every round count** — the pool
restores the main width before serialization, so framing normalizes the size.

## 3.3 `low_bits_plus_expansion.cpp` → `low_bits_demo`

**Original.** The same 11-operation stack at `BIT_1`, over three public-domain
passages. Its document also carries the conceptual sketches of the three named
pipelines and the directory's most important naming note.

**Concepts in use.** One-bit elements; the full mode-stack verb set; the
documented historical names (§7.2). The document's design principles apply
verbatim to the YAML: arithmetic and bitwise operations mutate values within the
element width and their names imply no security property; `PushMode` selects a
supported mode pseudorandomly and records it for decryption; noise operations
flip existing bits and are replayed on decrypt — they add neither entropy nor
length; avalanche and structured noise modify values in place and do not
authenticate.

```yaml
# examples_gc/low_bits_demo.yaml
component:
  name: low_bits_demo
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Port of examples/low_bits_plus_expansion.cpp. The buffer/mode stack at BIT_1.

abi: {prefix: lb}
settings: {minimum_encrypted_size: 0, container_chunk_size: 4096}

pipeline:
  width: bit1
  ops:
    - push_mode
    - buffer_bitwise
    - push_mode
    - radix_dictionary
    - switch_mode
    - mode_cycle
    - mode_feedback
    - buffer_bitwise
    - pop_mode
    - radix_dictionary
    - pop_mode

outputs:
  types: [shared, c_header, python, tests]
```

**Interface.** Prefix `lb`; `lb_width_bits()` → 1, `lb_stage_count()` → 11.

```cpp
#include "low_bits_demo_loader.hpp"
int main() {
    gc_loader_low_bits_demo::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    std::string s = "No one would have believed in the last years of the nineteenth century…";
    std::vector<uint8_t> msg(s.begin(), s.end());
    return c.decrypt(c.encrypt(msg)) == msg ? 0 : 1;
}
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, WAR, TIME, LEAGUES, stats
with Component("build/low_bits_demo/linux-x86_64/liblow_bits_demo.so", "lb") as c:
    c.password(DEMO_PW, DEMO_EP)
    for title, pt in (("War of the Worlds", WAR), ("The Time Machine", TIME),
                      ("Twenty Thousand Leagues", LEAGUES)):
        ct = c.encrypt(pt)
        assert c.decrypt(ct) == pt, title
        print(title, stats(len(pt), ct))
```

**Output** (from `low_bits_plus_expansion.md`):

| Passage | Plain | Cipher | Ratio | Distinct | Entropy | Component |
|---|---|---|---|---|---|---|
| The War of the Worlds | 422 | 422 | 1.000x | 213 | 7.516 | 432 |
| The Time Machine | 355 | 355 | 1.000x | 193 | 7.408 | 368 |
| Twenty Thousand Leagues | 307 | 307 | 1.000x | 187 | 7.356 | 320 |

All round trips passed.

## 3.4 `micro_bit_crusher.cpp` → `micro_bit_crusher`

**Original.** Ultra-low-granularity stack at `BIT_1` over The War of the Worlds,
finishing with avalanche and impulse noise.

**Template parameters**

| # | Tag | token | Role (per report) |
|---|---|---|---|
| — | `BitMode::BIT_1` | `width: bit1` | 1-bit elements |
| 1 | `BitwiseReverse` | `reverse` | **identity at 1-bit width** |
| 2 | `PushMode` | `push_mode` | push pseudorandom mode + reversible mask |
| 3 | `BitwiseGrayCode` | `gray` | `x ^ (x >> 1)` |
| 4 | `NoiseChaotic` | `noise_chaotic` | logistic-map bit flips |
| 5 | `PushMode` | `push_mode` | second nested region |
| 6 | `ArithmeticAdd` | `arith_add` | add generated value, width-bounded |
| 7 | `TransformXorShift` | `xorshift` | reversible xorshift |
| 8 | `PopMode` | `pop_mode` | unwind |
| 9 | `BitwiseXor` | `xor` | XOR generated value |
| 10 | `PopMode` | `pop_mode` | unwind |
| 11 | `Avalanche` | `avalanche` | sequentially updated PRNG state XOR |
| 12 | `NoiseImpulse` | `noise_impulse` | 1% per-bit flip probability |

**Concepts in use.** The report is explicit that this pipeline has **no spatial
permutation stage** — it never reorders element positions. `reverse` is kept for
fidelity even though it is an identity at one bit. `avalanche` with no `mixers:`
emits `gc::Avalanche<>`, matching the bare tag.

```yaml
# examples_gc/micro_bit_crusher.yaml
component:
  name: micro_bit_crusher
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Port of examples/micro_bit_crusher.cpp. BIT_1 stack; BitwiseReverse is an
    identity at one-bit width, as the report documents. No positional stage.

abi: {prefix: mbc}
settings: {minimum_encrypted_size: 0, container_chunk_size: 4096}

pipeline:
  width: bit1
  ops:
    - reverse
    - push_mode
    - gray
    - noise_chaotic
    - push_mode
    - arith_add
    - xorshift
    - pop_mode
    - xor
    - pop_mode
    - avalanche
    - noise_impulse

outputs:
  types: [shared, c_header, python, tests]
```

**Interface.** Prefix `mbc`; `mbc_width_bits()` → 1, `mbc_stage_count()` → 12.

```cpp
#include "micro_bit_crusher_loader.hpp"
#include <iostream>
int main() {
    gc_loader_micro_bit_crusher::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    std::string s = "No one would have believed in the last years of the nineteenth century…";
    std::vector<uint8_t> msg(s.begin(), s.end());
    auto ct = c.encrypt(msg);
    std::cout << "MicroBitCrusher: " << comp.width_bits() << "-bit, "
              << comp.stage_count() << " stages, " << ct.size() << " bytes, round trip "
              << (c.decrypt(ct) == msg ? "passed" : "FAILED") << "\n";
}
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, WAR, stats, hexdump
with Component("build/micro_bit_crusher/linux-x86_64/libmicro_bit_crusher.so", "mbc") as c:
    c.password(DEMO_PW, DEMO_EP)
    ct = c.encrypt(WAR)
    assert c.decrypt(ct) == WAR
    print(c.info(), stats(len(WAR), ct)); hexdump(ct, 64)
```

**Output.** 422 → 422 bytes (1.000x), 206 distinct, 7.460 bits/byte, round trip
passed. Component: 432 bytes.

## 3.5 `sub_byte_labyrinth.cpp` → `sub_byte_labyrinth`

**Original.** Non-byte-aligned `NIBBLE` stack over The Time Machine, with a
fractal positional permutation and two nested mode regions.

**Template parameters**

| # | Tag | token | Role (per report) |
|---|---|---|---|
| — | `BitMode::NIBBLE` | `width: nibble` | 4-bit elements |
| 1 | `BitwiseSwapNibbles` | `swap_nibbles` | at this width, rotates by half the width (two bits) |
| 2 | `BitwiseRotL` | `rotl` | left rotation within width |
| 3 | `PushMode` | `push_mode` | nested region 1 |
| 4 | `FractalTransform` | `fractal_transform` | **explicitly permutes element positions** |
| 5 | `NoiseGaussian` | `noise_gaussian` | Gaussian-selected bit flips at `noise_level` |
| 6 | `PushMode` | `push_mode` | nested region 2 |
| 7 | `ArithmeticMul` | `arith_mul` | odd-factor modular multiply |
| 8 | `BitwiseAnd` | `and` | **odd-factor multiply despite the name** |
| 9 | `PopMode` | `pop_mode` | unwind |
| 10 | `Diffuse` | `diffuse` | forward/reverse neighbour additions with width-bounded rotations |
| 11 | `PopMode` | `pop_mode` | unwind |
| 12 | `ChaosInject` | `chaos_inject` | XOR into pseudorandomly selected elements |
| 13 | `NoiseQuantum` | `noise_quantum` | 25% per-bit flip probability |

**Concepts in use.** The only build-validated example with an explicit spatial
permutation. The report notes the mode stack does **not** promise a
`NIBBLE → BIT_5 → BIT_6` progression and does not resize the container; no stage
appends elements.

```yaml
# examples_gc/sub_byte_labyrinth.yaml
component:
  name: sub_byte_labyrinth
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Port of examples/sub_byte_labyrinth.cpp. NIBBLE stack with a fractal
    positional permutation and two nested mode regions.

abi: {prefix: sbl}
settings: {minimum_encrypted_size: 0, container_chunk_size: 4096}

pipeline:
  width: nibble
  ops:
    - swap_nibbles
    - rotl
    - push_mode
    - fractal_transform
    - noise_gaussian
    - push_mode
    - arith_mul
    - and
    - pop_mode
    - diffuse
    - pop_mode
    - chaos_inject
    - noise_quantum

outputs:
  types: [shared, c_header, python, tests]
```

**Interface.** Prefix `sbl`; `sbl_width_bits()` → 4, `sbl_stage_count()` → 13.

```cpp
#include "sub_byte_labyrinth_loader.hpp"
int main() {
    gc_loader_sub_byte_labyrinth::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    std::string s = "The Time Traveller (for so it will be convenient to speak of him)…";
    std::vector<uint8_t> msg(s.begin(), s.end());
    return c.decrypt(c.encrypt(msg)) == msg ? 0 : 1;
}
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, TIME, stats
with Component("build/sub_byte_labyrinth/linux-x86_64/libsub_byte_labyrinth.so", "sbl") as c:
    c.password(DEMO_PW, DEMO_EP)
    ct = c.encrypt(TIME)
    assert c.decrypt(ct) == TIME
    print(c.info(), stats(len(TIME), ct))
```

**Output.** 355 → 355 bytes (1.000x), 194 distinct, 7.394 bits/byte, round trip
passed. Component: 368 bytes.

## 3.6 `omni_mode_entropy_forge.cpp` → `omni_mode_entropy_forge`

**Original.** Nineteen operations at `BIT_1` over Twenty Thousand Leagues, with
five nested mode pushes and five matching pops.

**Template parameters**

| # | Tag | token | Role (per report) |
|---|---|---|---|
| — | `BitMode::BIT_1` | `width: bit1` | 1-bit elements |
| 1 | `BitwiseNot` | `not` | complement within stored width |
| 2 | `PushMode` | `push_mode` | region 1 |
| 3 | `BitwiseRotR` | `rotr` | right rotation within width |
| 4 | `PushMode` | `push_mode` | region 2 |
| 5 | `ArithmeticSub` | `arith_sub` | width-bounded subtraction |
| 6 | `PushMode` | `push_mode` | region 3 |
| 7 | `SpiralTransform` | `spiral_transform` | **spiral permutation of positions** |
| 8 | `PushMode` | `push_mode` | region 4 |
| 9 | `NoisePink` | `noise_pink` | multi-state pink-noise bit flips |
| 10 | `PushMode` | `push_mode` | region 5 |
| 11 | `BitwiseOr` | `or` | **XOR with a rotated PRNG value despite the name** |
| 12 | `TransformXorShift` | `xorshift` | reversible xorshift |
| 13–17 | `PopMode` ×5 | `pop_mode` ×5 | unwind all five regions |
| 18 | `Avalanche` | `avalanche` | sequential PRNG state XOR |
| 19 | `NoiseStructured` | `noise_structured` | periodic positions, weighted PRNG choices |

**Concepts in use.** The deepest mode nesting in the directory, balanced five
pushes / five pops. The report is explicit that the pushed modes are **not** a
guaranteed progression through `BIT_2, BIT_3, NIBBLE, BIT_5, BIT_6`, and that
neither noise stage inserts bytes.

```yaml
# examples_gc/omni_mode_entropy_forge.yaml
component:
  name: omni_mode_entropy_forge
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Port of examples/omni_mode_entropy_forge.cpp. BIT_1 stack with five nested
    mode regions, balanced by five pops.

abi: {prefix: omf}
settings: {minimum_encrypted_size: 0, container_chunk_size: 4096}

pipeline:
  width: bit1
  ops:
    - not
    - push_mode
    - rotr
    - push_mode
    - arith_sub
    - push_mode
    - spiral_transform
    - push_mode
    - noise_pink
    - push_mode
    - or
    - xorshift
    - pop_mode
    - pop_mode
    - pop_mode
    - pop_mode
    - pop_mode
    - avalanche
    - noise_structured

outputs:
  types: [shared, c_header, python, tests]
```

**Interface.** Prefix `omf`; `omf_width_bits()` → 1, `omf_stage_count()` → 19.

```cpp
#include "omni_mode_entropy_forge_loader.hpp"
#include <iostream>
int main() {
    gc_loader_omni_mode_entropy_forge::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    std::string s = "The year 1866 was signalised by a remarkable incident…";
    std::vector<uint8_t> msg(s.begin(), s.end());
    auto ct = c.encrypt(msg);
    std::cout << "OmniModeEntropyForge: " << comp.stage_count() << " stages, "
              << ct.size() << " bytes, round trip "
              << (c.decrypt(ct) == msg ? "passed" : "FAILED") << "\n";
}
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, LEAGUES, stats
with Component("build/omni_mode_entropy_forge/linux-x86_64/libomni_mode_entropy_forge.so", "omf") as c:
    c.password(DEMO_PW, DEMO_EP)
    ct = c.encrypt(LEAGUES)
    assert c.decrypt(ct) == LEAGUES
    print(c.info(), stats(len(LEAGUES), ct))
```

**Output.** 307 → 307 bytes (1.000x), 185 distinct, 7.351 bits/byte, round trip
passed. Component: 320 bytes.

## 3.7 `pool_policies.gc` → `pool_policy_demo`

**Original.** The one example already in definition form. `--convert` produces
the YAML mechanically.

```bash
python tools/gcgen.py --convert examples/pool_policies.gc > examples_gc/pool_policy_demo.yaml
```

**Concepts in use.** Weighted member selection, permuted rotation, per-message
run-length draws, and width re-viewing (§1.6). The `.gc` `pool seed` key is
ignored with a warning — seed is a runtime argument.

```yaml
# examples_gc/pool_policy_demo.yaml
component:
  name: pool_policy_demo
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Port of examples/pool_policies.gc. Deterministic pool selection and
    traversal. The pool is a separate generated API, not a pipeline stage.

abi: {prefix: pp}
settings: {minimum_encrypted_size: 0}

ciphers:
  fast:      {pipeline: {width: byte,   ops: [shuffle, mix]}}
  deep:      {pipeline: {width: word16, ops: [arith_add, arith_mul]}}
  alternate: {pipeline: {width: byte,   ops: [scatter, diffuse]}}

pools:
  primary:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    phase: at_leaf
    scope: per_message
    run: [1, 4]
    members:
      - {cipher: fast,      weight: 1}
      - {cipher: deep,      weight: 5}
      - {cipher: alternate, weight: 2}

pipeline:
  width: byte
  ops: [shuffle, diffuse]

outputs:
  types: [shared, c_header, python, tests]
```

gcgen reports the re-view: `pool 'primary' member 'deep' re-views the 8-bit
container as 16-bit`.

**Interface.** Prefix `pp`; `pp_pool_count()` → 1, `pp_pool_name(0)` →
`"primary"`, `pp_pool_members(0)` → 3.

```cpp
#include "pool_policy_demo_loader.hpp"
#include <iostream>
int main() {
    gc_loader_pool_policy_demo::component comp;
    auto c = comp.make_cipher();
    c.set_password("PASSWORD").set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    std::vector<uint8_t> msg{'p','o','o','l','s'};
    for (uint64_t rounds : {1u, 4u, 12u}) {
        auto ct = c.pool_encrypt(0, rounds, 42, msg);
        std::cout << "rounds=" << rounds << " bytes=" << ct.size() << " round trip "
                  << (c.pool_decrypt(0, rounds, 42, ct) == msg ? "passed" : "FAILED") << "\n";
    }
}
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP
with Component("build/pool_policy_demo/linux-x86_64/libpool_policy_demo.so", "pp") as c:
    c.password(DEMO_PW, DEMO_EP)
    print(c.info())            # pools: [('primary', 3)]
    for rounds in (1, 4, 12):
        ct = c.pool_encrypt(0, rounds, 42, b"pools")
        assert c.pool_decrypt(0, rounds, 42, ct) == b"pools"
        print(rounds, len(ct))
```

---

# Part IV — Exploratory documents as components

These ports make the sketches buildable. They inherit the documents' disclaimer:
no security property is established.

## 4.1 `NIB_EXAMPLES.md` and the nibble sketches

**Concept.** Four-bit elements are the smallest width at which nibble swapping is
meaningful; `swap_nibbles` at `nibble` rotates by half the width. Non-byte widths
exercise the width-mask correctness of every arithmetic and bitwise stage.

```yaml
# examples_gc/nibble_studies.yaml
component:
  name: nibble_studies
  version: 1.0.0
  prng: CryptographicPRNG
  description: Nibble-width studies from NIB_EXAMPLES.md and the low-bit sketches.
abi: {prefix: nib}
settings: {minimum_encrypted_size: 0}
ciphers:
  nib_gray:   {pipeline: {width: nibble, ops: [gray, shuffle, diffuse, chacha_legacy]}}
  nib_swap:   {pipeline: {width: nibble, ops: [swap_nibbles, rotl, arith_mul, avalanche]}}
  nib_arith:  {pipeline: {width: nibble, ops: [arith_add, xor, arith_mul, rotl]}}
pipeline:
  width: nibble
  ops: [swap_nibbles, rotl, gray, arith_mul, diffuse, avalanche]
outputs: {types: [shared, c_header, python, tests]}
```

**Interface.** Prefix `nib`; `nib_width_bits()` → 4. Use `nib_encrypt` /
`nib_decrypt` exactly as §3.5.

## 4.2 `bitmodes.md` — template-level bit modes 5 and 6

**Concept.** Placing the width in the template lets the compiler specialize
bit-packing and operation masks. Arithmetic carries propagate across the
non-standard 5- and 6-bit boundaries, which is the avalanche mechanism the
document describes.

```yaml
# examples_gc/bit5_arithmetic.yaml
component:
  name: bit5_arithmetic
  version: 1.0.0
  prng: CryptographicPRNG
  description: bitmodes.md Example 1 — bitwise and arithmetic pipeline at BIT_5.
abi: {prefix: b5}
settings: {minimum_encrypted_size: 0}
pipeline:
  width: bit5
  ops: [arith_add, xor, arith_mul, rotl]
outputs: {types: [shared, c_header, python, tests]}
```

```yaml
# examples_gc/bit6_shapes.yaml
component:
  name: bit6_shapes
  version: 1.0.0
  prng: CryptographicPRNG
  description: bitmodes.md Example 2 — geometric shape transforms at BIT_6.
abi: {prefix: b6}
settings: {minimum_encrypted_size: 0}
pipeline:
  width: bit6
  ops: [spiral_transform, voronoi_transform, fractal_transform, mobius_transform]
outputs: {types: [shared, c_header, python, tests]}
```

**Interface.** Prefixes `b5` / `b6`; `b5_width_bits()` → 5, `b6_width_bits()` → 6.

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, stats
for name, pfx in (("bit5_arithmetic", "b5"), ("bit6_shapes", "b6")):
    with Component(f"build/{name}/linux-x86_64/lib{name}.so", pfx) as c:
        c.password(DEMO_PW, DEMO_EP)
        pt = b"Shape transforms operating on 6-bit elements"
        assert c.decrypt(c.encrypt(pt)) == pt
        print(c.info(), stats(len(pt), c.encrypt(pt)))
```

## 4.3 `bitmodes.md` — `BIT_7` and the kitchen sink

**Concept and correction.** The sketch uses `BitMode::BIT_7`. **There is no
`BIT_7` enumerator** in the library's `BitMode` enum (`BIT_1, BIT_2, BIT_3,
NIBBLE=4, BIT_5, BIT_6, BYTE=8, WORD16, WORD32, WORD64, BLOCK=128`). gcgen
expresses seven-bit elements with the **integer width token** `width: 7`, which
`make_bit_mode(7)` accepts. This is the faithful port, not a workaround.

```yaml
# examples_gc/bit7_base.yaml
component:
  name: bit7_base
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    bitmodes.md Example 3 — base transforms with stack mutation at seven-bit
    elements. The enum has no BIT_7; the integer width token is used.
abi: {prefix: b7}
settings: {minimum_encrypted_size: 0}
pipeline:
  width: 7
  ops: [push_mode, radix_dictionary, buffer_bitwise, pop_mode]
outputs: {types: [shared, c_header, python, tests]}
```

```yaml
# examples_gc/kitchen_sink.yaml
component:
  name: kitchen_sink
  version: 1.0.0
  prng: CryptographicPRNG
  description: bitmodes.md Example 4 — multi-mode master pipeline starting at BIT_5.
abi: {prefix: ks}
settings: {minimum_encrypted_size: 0}
pipeline:
  width: bit5
  ops:
    - arith_add
    - and
    - rotr
    - push_mode
    - spiral_transform
    - fractal_transform
    - push_mode
    - radix_dictionary
    - arith_mul
    - buffer_bitwise
    - pop_mode
    - xor
    - pop_mode
    - arith_sub
outputs: {types: [shared, c_header, python, tests]}
```

**Interface.** `b7_width_bits()` → 7; `ks_width_bits()` → 5,
`ks_stage_count()` → 14.

## 4.4 `bitmodes.md` — stack mutation and the advanced pipeline

**Concept.** Push/pop bracketing, and heavy non-linear composition. Two tokens in
the sketches are **not registered** in gcgen: `TransformAES` and (in §4.10)
`GroupBlockMixer`. For `TransformAES` the port substitutes `sbox` (AES S-box
substitution) and says so; for real AES-256-GCM use `pqc_crypto.hpp` directly.
`parallel_threads` is an **ignored** setting on the component path.

```yaml
# examples_gc/stack_mutation.yaml
component:
  name: stack_mutation
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    bitmodes.md Push/Pop example. TransformAES is not a registered gcgen token;
    sbox (AES S-box substitution) is substituted and noted.
abi: {prefix: sm}
settings: {minimum_encrypted_size: 0}
pipeline:
  width: byte
  ops: [push_mode, shuffle, push_mode, diffuse, sbox, pop_mode, xor, pop_mode]
outputs: {types: [shared, c_header, python, tests]}
```

```yaml
# examples_gc/advanced_transforms.yaml
component:
  name: advanced_transforms
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    bitmodes.md Advanced Transforms at WORD32. TransformAES replaced by sbox.
    parallel_threads is accepted but ignored on the component path.
abi: {prefix: adv}
settings:
  minimum_encrypted_size: 0
  noise_level: 0.05
  parallel_threads: 4          # ignored — gcgen warns
pipeline:
  width: word32
  ops: [chacha_legacy, fractal_permute, noise_gaussian, dual_block_weave,
        instruction_cascade, sbox]
outputs: {types: [shared, c_header, python, tests]}
```

```yaml
# examples_gc/comprehensive_master.yaml
component:
  name: comprehensive_master
  version: 1.0.0
  prng: CryptographicPRNG
  description: bitmodes.md Comprehensive Master — 14 ops, three mode-stack shifts.
abi: {prefix: cm}
settings:
  minimum_encrypted_size: 4096
  container_chunk_size: 512
pipeline:
  width: byte
  ops:
    - byte_reverse
    - parallel_scatter
    - push_mode
    - chacha_legacy
    - chunk_cascade
    - push_mode
    - gray
    - noise_chaotic
    - switch_mode
    - mode_cycle
    - fractal_transform
    - dual_block_weave
    - pop_mode
    - pop_mode
outputs: {types: [shared, c_header, python, tests]}
```

**Interface.** `sm_*`, `adv_*`, `cm_*`; `adv_width_bits()` → 32,
`cm_stage_count()` → 14. `byte_reverse` requires width ≥ 8, satisfied at `byte`.

## 4.5 `bitmodes.md` — basic multi-bitmode

The sketch's `GeneticCipher<BitwiseGrayCode, Shuffle, Diffuse, TransformChaCha>`
uses the older signature with no width parameter and switches width at runtime.
The port makes the two widths explicit ciphers.

```yaml
# examples_gc/basic_multibitmode.yaml
component:
  name: basic_multibitmode
  version: 1.0.0
  prng: CryptographicPRNG
  description: bitmodes.md Example 1 — one stack at NIBBLE and WORD16.
abi: {prefix: bm}
settings: {minimum_encrypted_size: 0}
ciphers:
  at_nibble: {pipeline: {width: nibble, ops: [gray, shuffle, diffuse, chacha_legacy]}}
  at_word16: {pipeline: {width: word16, ops: [gray, shuffle, diffuse, chacha_legacy]}}
pools:
  widths:
    selection: round_robin
    rotation: forward
    scope: per_round
    run: [1, 1]
    members: [at_nibble, at_word16]
pipeline:
  width: nibble
  ops: [gray, shuffle, diffuse, chacha_legacy]
outputs: {types: [shared, c_header, python, tests]}
```

> Nibble (4) does not divide into the pool's re-view arithmetic with word16 (16)
> unless the main width divides both — here 4 | 16, so re-viewing is legal.

## 4.6 `Arbitrary Bit Modes.md` — non-power-of-two widths

**Concept.** Elements sized 9, 13, 38 bits are not partitioned on power-of-two
boundaries. The library's math and access functions handle them through nesting
primitives so modular arithmetic stays correct at dynamic widths. In YAML these
are the **integer width tokens**; no keyword exists.

```yaml
# examples_gc/arbitrary_widths.yaml
component:
  name: arbitrary_widths
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Arbitrary Bit Modes.md — 9, 13, 27, 38 and 40-bit elements. Widths are not
    multiples of 8, so no terminal stage may be appended at these widths.
abi: {prefix: aw}
settings: {minimum_encrypted_size: 0}
ciphers:
  nine:        {pipeline: {width: 9,  ops: [shuffle, arith_mul, diffuse, cascade]}}
  thirteen:    {pipeline: {width: 13, ops: [shuffle, arith_mul, diffuse, cascade]}}
  twentyseven: {pipeline: {width: 27, ops: [shuffle, arith_mul, diffuse, cascade]}}
  thirtyeight: {pipeline: {width: 38, ops: [shuffle, arith_mul, diffuse, cascade]}}
  forty:       {pipeline: {width: 40, ops: [shuffle, arith_mul, diffuse, cascade]}}
pipeline:
  width: byte
  ops: [shuffle, arith_mul, diffuse, cascade]
outputs: {types: [shared, c_header, python]}
```

To make each width callable, build it as its own component:

```bash
python tools/gcgen.py --include . --build --yaml '
component: {name: nine_bit, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: n9}
settings: {minimum_encrypted_size: 0}
pipeline: {width: 9, ops: [shuffle, arith_mul, diffuse, cascade]}
outputs: {types: [shared, c_header, python, tests]}'
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP
with Component("build/nine_bit/linux-x86_64/libnine_bit.so", "n9") as c:
    c.password(DEMO_PW, DEMO_EP)
    print(c.info())            # width_bits: 9
    assert c.decrypt(c.encrypt(b"nine-bit elements")) == b"nine-bit elements"
```

**Two restrictions to know.** Widths 9/13/27/38/40 are valid (1..64) but are not
multiples of 8, so **no terminal** may terminate them. And they do not divide 8,
so they cannot be pool members of a byte-width main pipeline — keep them as
separate components or choose a compatible main width.

## 4.7 `math and noise.md` — arithmetic and noise composition

**Concept.** Arithmetic operations carry across element boundaries; noise stages
flip existing bits and are replayed on decrypt. Neither adds length or key
entropy. The combination is the directory's core diffusion idiom.

```yaml
# examples_gc/math_and_noise.yaml
component:
  name: math_and_noise
  version: 1.0.0
  prng: CryptographicPRNG
  description: math and noise.md — arithmetic carries plus noise bit flips.
abi: {prefix: mn}
settings:
  minimum_encrypted_size: 0
  noise_level: 0.05
  diffusion_rounds: 8
pipeline:
  width: word16
  ops:
    - arith_add: {grain: [standard]}
    - noise_white: {level: 0.05}
    - arith_mul: {grain: [rotated]}
    - noise_gaussian: {level: 0.03}
    - diffuse: {rounds: 8}
    - arith_sub
    - noise_pink: {level: 0.02}
    - avalanche: {mixers: [xor, add, rotate]}
    - noise_impulse: {level: 0.01}
outputs: {types: [shared, c_header, python, tests]}
```

**Interface.** Prefix `mn`; `mn_width_bits()` → 16, `mn_stage_count()` → 9.

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, TIME, stats
with Component("build/math_and_noise/linux-x86_64/libmath_and_noise.so", "mn") as c:
    c.password(DEMO_PW, DEMO_EP)
    ct = c.encrypt(TIME)
    assert c.decrypt(ct) == TIME
    print(c.info(), stats(len(TIME), ct))
```

## 4.8 `noise_and_stealth.md` — insertion versus value transforms

**Concept (Volume III's distinction).** A **value transform** changes the
plaintext's elements and is inverted by arithmetic. An **insertion** adds data
that was not in the plaintext and is inverted by *bookkeeping* — the positions
must be recorded. The document identifies three insertion mechanisms:

| Mechanism | Library class | gcgen expression |
|---|---|---|
| Scatter a payload across the container's bytes | `StealthStorage` | C++ extension using `ComponentAPI` |
| Per-file metadata travelling with an archive | `DirectoryManager` / `FileEntry` | `fileproc` output + `api.directory()` |
| Structural variation of element width | mode stack | `push_mode` / `switch_mode` / `pop_mode` |
| Container growth | `StealthGrowth` | the `stealth_growth` op |

Only the last is a registered pipeline token. The first two are **library
classes**, reachable from extension C++ through `ComponentAPI`.

```yaml
# examples_gc/insertion_metadata.yaml
component:
  name: insertion_metadata
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    noise_and_stealth.md Program IV — per-file metadata as an insertion.
    The DirectoryManager records metadata and includes it in the integrity hash.
abi: {prefix: im}
settings: {minimum_encrypted_size: 0}
extensions:
  - name: archive_meta
    cpp: |
      struct ArchiveMeta : IExtension {
          ComponentAPI* api_ = nullptr;
          const char* ext_name() const override { return "archive_meta"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_file(const std::string& path, bytes& data, bool fwd) override {
              if (!api_ || !fwd) return;
              gc::FileEntry e;
              e.filename = path;
              e.original_path = path;
              e.original_size = data.size();
              e.encrypted_offset = 0;
              e.encrypted_size = data.size();
              e.stored_bit_mode = gc::BitMode::BYTE;
              e.access_mode = gc::FileAccessMode::SEQUENTIAL;
              const std::string meta = "author=verne;chapter=1";
              e.metadata.assign(meta.begin(), meta.end());
              api_->directory().add_file(e);
          }
      };
      IExtension* archive_meta_create() { return new ArchiveMeta; }
pipeline:
  width: byte
  ops: [mix, diffuse, avalanche]
process:
  chains:
    - name: archive
      stages:
        - {type: file, path: chapter01.txt, direction: read}
        - {type: pipeline, direction: encrypt}
        - {type: file, path: chapter01.gcipher, direction: write}
outputs: {types: [shared, c_header, python, fileproc, tests]}
```

**Interface.** Prefix `im`; `im_ext_count(h)` → 1, `im_ext_name(h, 0)` →
`"archive_meta"`, plus `im_chain_count()` → 1 and `im_chain_run(h, 0, …)`.

The document's tamper test — flip one byte of the serialized directory and watch
`deserialize_and_verify` reject it — is available from extension C++ via
`api_->directory()`, and from the `fileproc` binary's `unbundle` path.

## 4.9 `noise_and_stealth.md` — mode-stack structural variation

**Concept.** The mode list can contain arbitrary widths, so the stack's structural
variation is not confined to the enumerated keywords. The document uses
`BitModeList<9, 13, 17, 27, 40>` starting from `BIT_1`.

```yaml
# examples_gc/insert_mode_stack.yaml
component:
  name: insert_mode_stack
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    noise_and_stealth.md Program V — structural variation via the mode stack
    over an arbitrary-width mode list.
abi: {prefix: ims}
settings: {minimum_encrypted_size: 0}
pipeline:
  width: bit1
  modes: [9, 13, 17, 27, 40]
  ops:
    - push_mode
    - mix
    - switch_mode
    - rotl
    - push_mode
    - diffuse
    - pop_mode
    - avalanche
    - pop_mode
outputs: {types: [shared, c_header, python, tests]}
```

```yaml
# examples_gc/insert_combined.yaml
component:
  name: insert_combined
  version: 1.0.0
  prng: CryptographicPRNG
  description: noise_and_stealth.md Program VI — the combined archive file cipher.
abi: {prefix: ic}
settings: {minimum_encrypted_size: 0}
pipeline:
  width: bit1
  modes: [13, 27, 40]
  ops: [push_mode, mix, noise_white, switch_mode, rotl, pop_mode, avalanche]
outputs: {types: [shared, c_header, python, fileproc, tests]}
```

**Output.** Program V's transcript: 119 → 119 bytes, round trip passed.
Component: 128 bytes.

> **A validation divergence worth knowing.** Program III's `Modes<N>` uses
> `BitModeList<size<N>, size<N*2>>`. For `N = 40` that is `size<80>`. The library
> accepts any width 1..128, but **gcgen rejects 65..127**, so `modes: [40, 80]`
> fails validation. Use `modes: [40]` or `modes: [40, 128]`. The other three
> widths (9→18, 13→26, 27→54) are all ≤ 64 and pass.

```yaml
# the four scatter widths, gcgen-valid
component: {name: scatter_widths, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: sw}
settings: {minimum_encrypted_size: 0}
ciphers:
  w9:  {pipeline: {width: bit1, modes: [9, 18],  ops: [push_mode, mix, pop_mode, avalanche]}}
  w13: {pipeline: {width: bit1, modes: [13, 26], ops: [push_mode, mix, pop_mode, avalanche]}}
  w27: {pipeline: {width: bit1, modes: [27, 54], ops: [push_mode, mix, pop_mode, avalanche]}}
  w40: {pipeline: {width: bit1, modes: [40],     ops: [push_mode, mix, pop_mode, avalanche]}}
pipeline:
  width: bit1
  modes: [9, 18]
  ops: [push_mode, mix, pop_mode, avalanche]
outputs: {types: [shared, c_header, python, tests]}
```

**Output.** Program III's transcript: 88 container bytes and scatter offset 34 at
**every** width — the scatter operates on bytes, not elements, so position and
size are width-independent while content differs. Component: 96 bytes.

## 4.10 The `GroupBlockMixer` chapter — a parameterized plugin

**Concept.** `GroupBlockMixer<Groups, MinGroup, NoisePercent, BitMode>` lives in
`group_block_mixer.hpp`, not in the core registry, and takes numeric template
arguments. gcgen's built-in operation kinds emit either a bare tag or a
grain/mixer list, so a numeric-parameterized plugin is expressed with a
**`declares:` alias** plus an **adapter-registered token**.

`extensions/group_block_mixer.py`:

```python
from gcgen import BaseAdapter

class GroupBlockMixerAdapter(BaseAdapter):
    name = "group_block_mixer"
    def operations(self):
        # each token maps to the alias declared in `declares:`
        return {
            "gbm_3_10_10_4": ("plain", "Gbm3104", 0, 0, 1, 0),
            "gbm_3_10_15_4": ("plain", "Gbm310154", 0, 0, 1, 0),
            "gbm_5_10_20_2": ("plain", "Gbm510202", 0, 0, 1, 0),
            "gbm_3_5_5_2":   ("plain", "Gbm3552", 0, 0, 1, 0),
            "gbm_5_10_15_6": ("plain", "Gbm510156", 0, 0, 1, 0),
        }
```

```yaml
# examples_gc/mixer_minimal.yaml
component:
  name: mixer_minimal
  version: 1.0.0
  prng: CryptographicPRNG
  description: GroupBlockMixer chapter XXII.1 — the mixer as the only operation.
abi: {prefix: gbm}
settings: {minimum_encrypted_size: 0}
adapters:
  - {use: group_block_mixer}
extensions:
  - name: mixer_headers
    headers: [group_block_mixer.hpp]
    cpp: |
      struct MixerProbe : IExtension {
        const char* ext_name() const override { return "mixer_probe"; }
      };
      IExtension* mixer_probe_create() { return new MixerProbe; }
    init: mixer_probe_create
declares:
  - '#include "group_block_mixer.hpp"'
  - 'using Gbm3104   = genetic_cipher::GroupBlockMixer<3, 10, 10, 4>;'
  - 'using Gbm310154 = genetic_cipher::GroupBlockMixer<3, 10, 15, 4>;'
  - 'using Gbm510202 = genetic_cipher::GroupBlockMixer<5, 10, 20, 2>;'
  - 'using Gbm3552   = genetic_cipher::GroupBlockMixer<3, 5, 5, 2>;'
  - 'using Gbm510156 = genetic_cipher::GroupBlockMixer<5, 10, 15, 6>;'
pipeline:
  width: byte
  ops: [gbm_3_10_10_4]
outputs: {types: [shared, c_header, python, tests]}
```

The remaining seven chapter examples reuse the same `declares:` block and adapter;
only `pipeline:` and `settings:` change:

```yaml
# XXII.2 byte-width      → ops: [gbm_3_10_10_4, avalanche, diffuse]   diffusion_rounds: 8
# XXII.3 wide-width      → width: word32, ops: [gbm_3_10_15_4, xorshift, avalanche]   noise_level: 0.2
# XXII.4 narrow-width    → width: nibble, ops: [gbm_5_10_20_2, gray, avalanche]
# XXII.5 mode-stack      → ops: [push_mode, gbm_3_10_10_4, avalanche, pop_mode]
# XXII.6 shape-transform → ops: [gbm_3_10_10_4, square, avalanche]   shape_coverage: 80.0, shape_depth: 3
# XXII.7 streaming       → ops: [gbm_3_10_10_4, avalanche] + outputs.types: [fileproc]
# XXII.8 multi-group     → ops: [gbm_3_5_5_2, gbm_5_10_15_6, avalanche]
```

**Chapter output table** (simulated transcripts; lengths exact, bytes illustrative):

| Cipher | Width | Operations | Original bytes | Component bytes |
|---|---|---|---|---|
| Minimal | byte | mixer only | 137 | 160 |
| Byte-width | byte | mixer, avalanche, diffuse | 149 | 160 |
| Wide-width | word32 | mixer, xorshift, avalanche | 288 | 304 |
| Narrow-width | nibble | mixer, gray, avalanche | 272 | 288 |
| Mode-stack | byte | push, mixer, avalanche, pop | 161 | 176 |
| Shape-transform | byte | mixer, square, avalanche | 153 | 176 |
| Streaming | byte | mixer, avalanche per 64 KiB chunk | 1048576 → 1572864 | per-chunk framing |
| Multi-group | byte | two mixers, avalanche | 214 | 224 |

The chapter's lesson survives the port: the mixer's **reversibility is the
constant**; ciphertext size and bytes are the variables. Its caution survives too
— the mixer is reversible data processing, not authenticated encryption.

---

# Part V — The shared helper, replaced

`low_bits_cipher_support.hpp` did four things. Each maps to a generated artifact:

| Original helper | gcgen replacement |
|---|---|
| `configure()` — credentials, `minimum_encrypted_size = 0` | runtime `set_password` / `set_electronic_password`; `settings.minimum_encrypted_size: 0` |
| `run<Cipher>()` round-trip assertion | the `tests` harness (`--run-tests`) |
| `print_statistics()` / `print_hexdump()` | `gc_demo.stats()` / `gc_demo.hexdump()`, or the `console` front-end |
| the three `Passage` constants | input data — `gc_demo.WAR/TIME/LEAGUES`, or files for `fileproc` |

Replay every ported example:

```python
# replay_all.py
from gc_demo import Component, DEMO_PW, DEMO_EP, TIME, stats

CASES = [
    ("usage_demo",              "ud",  15),
    ("operations_demo",         "od",  11),
    ("low_bits_demo",           "lb",  11),
    ("micro_bit_crusher",       "mbc", 12),
    ("sub_byte_labyrinth",      "sbl", 13),
    ("omni_mode_entropy_forge", "omf", 19),
    ("pool_policy_demo",        "pp",   2),
    ("nibble_studies",          "nib",  6),
    ("bit5_arithmetic",         "b5",   4),
    ("bit6_shapes",             "b6",   4),
    ("bit7_base",               "b7",   4),
    ("kitchen_sink",            "ks",  14),
    ("stack_mutation",          "sm",   8),
    ("advanced_transforms",     "adv",  6),
    ("comprehensive_master",    "cm",  14),
    ("basic_multibitmode",      "bm",   4),
    ("math_and_noise",          "mn",   9),
    ("insert_mode_stack",       "ims",  9),
    ("insert_combined",         "ic",   7),
]

for name, prefix, stages in CASES:
    with Component(f"build/{name}/linux-x86_64/lib{name}.so", prefix) as c:
        c.password(DEMO_PW, DEMO_EP)
        info = c.info()
        assert info["stages"] == stages, (name, info)
        ct = c.encrypt(TIME)
        assert c.decrypt(ct) == TIME, name
        print(f"{name:24s} width={info['width_bits']:3d} stages={info['stages']:2d} "
              f"{stats(len(TIME), ct)}")
```

Or let the factory check every round trip:

```bash
for y in examples_gc/*.yaml; do
  python tools/gcgen.py --input "$y" --include . --ext-path extensions \
         --build --run-tests || exit 1
done
```

---

# Part VI — Output information

## 6.1 Captured statistics (originals) and component sizes

Framing formula: `component_bytes = ceil((8 + plaintext_bytes) / 16) * 16`.

| Example / sample | Plain | Original cipher | Ratio | Distinct | Entropy | Round trip | Component |
|---|---|---|---|---|---|---|---|
| `usage` — Alice | 218 | 218 | 1.000x | 145 | 7.018 | passed | 240 |
| `usage` — Pride / Moby-Dick | — | see `output.md` | — | — | — | passed | — |
| `operations` — Pride, 8-bit | 117 | 117 | 1.000x | 86 | 6.315 | passed | 128 |
| `operations` — Pride, 16-bit | 117 | 118 | 1.009x | 93 | 6.440 | passed | 128 |
| `operations` — Pride, 64-bit | 117 | 120 | 1.026x | 86 | 6.315 | passed | 128 |
| `low_bits` — War of the Worlds | 422 | 422 | 1.000x | 213 | 7.516 | passed | 432 |
| `low_bits` — The Time Machine | 355 | 355 | 1.000x | 193 | 7.408 | passed | 368 |
| `low_bits` — Twenty Thousand Leagues | 307 | 307 | 1.000x | 187 | 7.356 | passed | 320 |
| `micro_bit_crusher` | 422 | 422 | 1.000x | 206 | 7.460 | passed | 432 |
| `sub_byte_labyrinth` | 355 | 355 | 1.000x | 194 | 7.394 | passed | 368 |
| `omni_mode_entropy_forge` | 307 | 307 | 1.000x | 185 | 7.351 | passed | 320 |
| insertion Program I (cover) | 96 | 96 | 1.000x | — | — | payload + cover match | 112 |
| insertion Program III (each width) | 88 | 88 | 1.000x | — | — | payload match | 96 |
| insertion Program V | 119 | 119 | 1.000x | — | — | passed | 128 |

Every entropy and distinct-byte figure describes one short sample. **None is a
security metric.**

## 6.2 Why the sizes differ

The originals append raw bytes to a container and serialize it, so a 422-byte
passage yields 422 bytes. The component ABI prepends an 8-byte length frame and
pads to `kUnitBytes` (16 here), so the same passage yields 432. Two consequences:

- **Hexdumps will not match `output.md` byte-for-byte.** Round-trip equality is
  preserved; the byte layout is not.
- **Pool output normalizes.** `operations.cpp` produced 118 and 120 bytes at
  16/64-bit widths because of element packing. The pool restores the main width
  before serialization, so the component emits 128 bytes at every round count.

## 6.3 Where each artifact lands

```
build/<component>/<platform>-<arch>/
├── include/                    # arranged library headers
├── <component>_core.hpp        # pipeline_t, settings functions, pool typedefs
├── <component>_ext.hpp/.cpp    # IExtension interface + your C++ + registration
├── <component>_component.cpp   # the C ABI, hooks, chains, routines
├── <component>_loader.hpp      # hash-pinned C++ loader
├── <component>.h               # public C header
├── <component>.py              # ctypes bindings
├── <component>_tests.cpp       # round-trip / throughput harness
├── <component>_console.cpp     # shell front-end
├── <component>_files.cpp       # file / directory / bundle processor
├── <component>_socket.hpp      # encrypted socket component (if enabled)
├── lib<component>.so           # shared
├── lib<component>.a            # PIC static
├── component.json              # machine-readable build description
└── CMakeLists.txt              # equivalent CMake build
```

---

# Part VII — Fidelity, unregistered tokens, and security

## 7.1 What is preserved exactly

Operation order, width, mode-stack nesting depth, settings values, credentials,
and round-trip semantics. The `tests` harness asserts the same equality the
originals' `main()` asserted.

## 7.2 Historical names, preserved

The directory documents two misleading names. The ports keep the tokens and the
behavior; the header remains authoritative.

| Token | Tag | Documented actual behavior |
|---|---|---|
| `and` | `BitwiseAnd` | an **odd-factor modular multiply**, not a bitwise AND |
| `or` | `BitwiseOr` | a **keystream XOR with a rotated PRNG value**, not a bitwise OR |
| `reverse` at `bit1` | `BitwiseReverse` | an **identity** at one-bit width |

## 7.3 Tokens in the documents that gcgen does not register

| Document token | Status | Port |
|---|---|---|
| `BitMode::BIT_7` | no such enumerator | `width: 7` (integer token) |
| `TransformAES` | not in the registry | `sbox` for AES S-box substitution; `pqc_crypto.hpp` for AES-256-GCM |
| `GroupBlockMixer<…>` | plugin header, numeric args | `declares:` alias + adapter-registered token (§4.10) |
| `StealthStorage` | library class, not an op | extension C++ via `ComponentAPI` (§4.8) |
| `modes: [40, 80]` | gcgen rejects 65..127 | `modes: [40]` or `[40, 128]` (§4.9) |
| `parallel_threads` | ignored on this path | accepted, warned, commented out |
| `settings().bit_mode` | not a settings token | `pipeline.width` |

## 7.4 Security posture

These are **mixing-only** components, exactly like the originals: no authenticated
terminal, therefore reversible obfuscation rather than confidentiality with
integrity. Noise stages add neither key entropy nor length. Mode-stack variation
is reversible bookkeeping, not a security guarantee. To harden, append the
terminal and supply associated data:

```yaml
# examples_gc/micro_bit_crusher_aead.yaml
component:
  name: micro_bit_crusher_aead
  version: 2.0.0
  prng: CryptographicPRNG
  description: Hardened variant — authenticated terminal appended.
abi: {prefix: mbca}
settings:
  minimum_encrypted_size: 0
  seed_bytes: 64
  key_derivation_rounds: 200000
params:
  - {name: aad, kind: bytes, default: micro-bit-crusher-v2}
pipeline:
  width: byte                 # terminal requires width <= 64 and a multiple of 8
  ops:
    - reverse
    - push_mode
    - gray
    - noise_chaotic
    - push_mode
    - arith_add
    - xorshift
    - pop_mode
    - xor
    - pop_mode
    - avalanche
    - noise_impulse
    - chacha_aead             # last, single, authenticated
outputs:
  types: [shared, c_header, python, tests]
```

```python
from gc_demo import Component, DEMO_PW, DEMO_EP, WAR, stats
with Component("build/micro_bit_crusher_aead/linux-x86_64/libmicro_bit_crusher_aead.so", "mbca") as c:
    c.password(DEMO_PW, DEMO_EP)
    c.param("aad", b"micro-bit-crusher-v2")
    ct = c.encrypt(WAR)
    assert c.decrypt(ct) == WAR
    print(c.info(), stats(len(WAR), ct))
```

**Note the width change.** `chacha_aead` cannot terminate a `bit1` or `nibble`
pipeline. Hardening a low-bit example means moving to a byte-multiple width,
which changes the wire format — treat it as a **new component**, not a drop-in
replacement. For ML-KEM / ML-DSA, use `pqc_crypto.hpp` directly; `pqc` is
deliberately rejected inside components because it needs key objects a component
cannot carry.

---

# Appendix — master token map

| C++ tag | token | | C++ tag | token |
|---|---|---|---|---|
| `PushMode` | `push_mode` | | `ArithmeticAdd` | `arith_add` |
| `PopMode` | `pop_mode` | | `ArithmeticSub` | `arith_sub` |
| `SwitchMode` | `switch_mode` | | `ArithmeticMul` | `arith_mul` |
| `ModeCycle` | `mode_cycle` | | `ArithmeticDiv` | `arith_div` |
| `ModeFeedback` | `mode_feedback` | | `ArithmeticNegate` | `arith_negate` |
| `SquareTransform` | `square` | | `BitwiseNot` | `not` |
| `SpiralTransform` | `spiral_transform` | | `BitwiseXor` | `xor` |
| `VoronoiTransform` | `voronoi_transform` | | `BitwiseAnd` | `and` |
| `FractalTransform` | `fractal_transform` | | `BitwiseOr` | `or` |
| `MobiusTransform` | `mobius_transform` | | `BitwiseRotL` | `rotl` |
| `NestedSubdivide` | `nested_subdivide` | | `BitwiseRotR` | `rotr` |
| `FractalPermute` | `fractal_permute` | | `BitwiseReverse` | `reverse` |
| `Scatter` | `scatter` | | `BitwiseGrayCode` | `gray` |
| `Shuffle` | `shuffle` | | `BitwiseSwapNibbles` | `swap_nibbles` |
| `Diffuse` | `diffuse` | | `ByteReverse` | `byte_reverse` |
| `Mix` | `mix` | | `ByteSwap` | `byte_swap` |
| `Avalanche` | `avalanche` | | `WordMix` | `word_mix` |
| `ChaosInject` | `chaos_inject` | | `WordSwap` | `word_swap` |
| `DualBlockWeave` | `dual_block_weave` | | `TransformXorShift` | `xorshift` |
| `InstructionCascade` | `instruction_cascade` | | `TransformChaCha` | `chacha_legacy` |
| `BufferBitwiseTransform` | `buffer_bitwise` | | `TransformSbox` | `sbox` |
| `BufferBitwiseTransform128` | `buffer_bitwise128` | | `ChunkCascade` | `chunk_cascade` |
| `RadixDictionaryTransform` | `radix_dictionary` | | `ChunkPermute` | `chunk_permute` |
| `ParallelScatter` | `parallel_scatter` | | `Cascade` | `cascade` |
| `ParallelShuffle` | `parallel_shuffle` | | `Interleave` | `interleave` |
| `ParallelDiffuse` | `parallel_diffuse` | | `Entangle` | `entangle` |
| `NoiseWhite` | `noise_white` | | `Spiral` | `spiral` |
| `NoisePink` | `noise_pink` | | `Permute` | `permute` |
| `NoiseBrown` | `noise_brown` | | `Rotate` | `rotate` |
| `NoiseGaussian` | `noise_gaussian` | | `Flip` | `flip` |
| `NoiseImpulse` | `noise_impulse` | | `Swap` | `swap` |
| `NoiseQuantum` | `noise_quantum` | | `MixRotateXor` | `mix_rotate_xor` |
| `NoiseChaotic` | `noise_chaotic` | | `HashChainMixer` | `hash_chain_mixer` |
| `NoiseStructured` | `noise_structured` | | `StealthGrowth` | `stealth_growth` |
| `NoiseAdaptive` | `noise_adaptive` | | `TransformChaCha20Poly1305` | `chacha_aead` |
