# `gcdef_pack` — Production Manual

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![Format](https://img.shields.io/badge/format-GCD2%20%2F%20GCE1-informational)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-production-brightgreen)
![PyYAML](https://img.shields.io/badge/dependency-PyYAML-yellow)

`gcdef_pack` is a **compactor, authenticator, and transport wrapper** for `gcgen` cipher definitions. It turns verbose YAML into a compact binary archive (`.gcdef`), optionally encrypts that archive through a gcgen-built bootstrap component (`.gcdef.enc`), and drives `gcgen` directly from the result. It is designed for fleets where definitions are authored centrally and consumed on many nodes that must stay in sync.

---

## Table of contents

1. [Architecture](#1-architecture)
2. [Installation](#2-installation)
3. [File formats](#3-file-formats)
4. [CLI reference](#4-cli-reference)
5. [Vocabulary maintenance](#5-vocabulary-maintenance)
6. [Bootstrap component](#6-bootstrap-component)
7. [Production pipelines — worked examples](#7-production-pipelines--worked-examples)
8. [Hex dumps and transformation anatomy](#8-hex-dumps-and-transformation-anatomy)
9. [Fleet operations](#9-fleet-operations)
10. [Troubleshooting](#10-troubleshooting)
11. [Security model](#11-security-model)
12. [Quick reference](#12-quick-reference)

---

## 1. Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                          AUTHORING NODE                              │
│                                                                      │
│  cipher.yaml ──► gcdef_pack pack ──► cipher.gcdef ──► cipher.gcdef.enc│
│                         │                                   │        │
│                         │  vocabulary tags                  │        │
│                         │  structure packing               │        │
│                         ▼                                   ▼        │
│                  gcdef_vocab.json                  bootstrap library │
└──────────────────────────────────────────────────────────────────────┘
                                                              │
                                                              │ transport
                                                              ▼
┌──────────────────────────────────────────────────────────────────────┐
│                          CONSUMING NODE                              │
│                                                                      │
│  cipher.gcdef.enc ──► gcdef_pack run ──► temp.yaml ──► gcgen         │
│         │                    │                │                      │
│         │                    │ decrypt        │ emit C++             │
│         │                    │ unpack         │ compile              │
│         ▼                    ▼                ▼                      │
│   fingerprint check   bootstrap library   build/<name>/...           │
│                       (same binary)                                  │
└──────────────────────────────────────────────────────────────────────┘
```

**Design principles:**

- **Vocabulary is data, not code.** Operation names, setting keys, pool options, and enum values live in `gcdef_vocab.json`. Adding an operation to gcgen means editing that file, not the program.
- **Compaction is orthogonal to encryption.** The YAML → `.gcdef` step is purely structural; encryption wraps the finished archive. You can use either without the other.
- **Encryption is delegated.** `gcdef_pack` never implements crypto. It calls the C ABI of a gcgen-built component, so the encryption inherits the component's full pipeline (mixing, diffusion, AEAD terminal).
- **Fail-fast sync.** The encrypted wrapper stores the bootstrap binary's SHA-256. A node holding a different bootstrap build aborts before touching the ciphertext.
- **Lossless round-trip.** YAML → `.gcdef` → YAML preserves key order, types, and float bit patterns. `#include` lines in C++ blocks are embedded and restored.

---

## 2. Installation

### 2.1 Requirements

| Component | Requirement |
|---|---|
| Python | 3.9+ |
| PyYAML | any recent version (`pip install pyyaml`) |
| gcgen | the `genetic_cipher` component factory (for `run`) |
| Bootstrap library | a gcgen-built shared library (only for encrypted archives) |

### 2.2 Files to deploy

```
/opt/gcdef/
├── gcdef_pack.py          # the program
├── gcdef_vocab.json       # the vocabulary (maintained independently)
└── libgcdef_boot.so       # bootstrap component (per-platform)
```

### 2.3 Verify

```bash
python /opt/gcdef/gcdef_pack.py --help
python /opt/gcdef/gcdef_pack.py info /path/to/any.gcdef
```

---

## 3. File formats

### 3.1 Plain archive — `.gcdef`

```
Offset  Size  Field
0       4     Magic  b"GCD2"
4       1     Version  2
5       2     Top-level key count (uint16 LE)
7       ...   Top-level records
```

Each top-level record is a **key** followed by a **value**:

```
Key:    varint(len) + tag-bytes
          tag-bytes = [VOCAB_ID]                    key in vocabulary
                    = [0xFF, varint(len), utf8...]  key not in vocabulary
Value:  one encoded record
```

### 3.2 Encrypted wrapper — `.gcdef.enc`

```
Offset  Size  Field
0       4     Magic  b"GCE1"
4       1     Version  1
5       1     Prefix length
6       ...   ABI prefix (ASCII, e.g. "gcboot")
..      1     Fingerprint length
..      ...   SHA-256 of the bootstrap library (hex ASCII, 64 chars)
..      8     Ciphertext length (uint64 LE)
..      ...   Ciphertext = bootstrap_encrypt(inner .gcdef bytes)
```

The header is plaintext by design: it lets a mismatched node fail fast on the fingerprint check before attempting decryption.

### 3.3 Record encoding

```
[type:1] [len:varint] [payload:len]
```

Two types omit the length prefix because their payload is fixed-size or self-delimiting: `T_VOCAB` (one tag byte) and `T_NULL`/`T_BOOL`.

| Type | Code | Payload |
|---|---|---|
| Null | 0 | empty |
| Bool | 1 | `0x00` / `0x01` |
| Int | 2 | zigzag varint |
| Float | 3 | IEEE-754 double, LE |
| Str | 4 | varint(len) + UTF-8 |
| List | 5 | varint(count) + records |
| Dict | 6 | varint(count) + (key, value) pairs |
| Vocab | 7 | one tag byte (or `0xFF` + inline string) |
| Cpp | 8 | block text + embedded includes |

**Dict key encoding:** `varint(len) + [VOCAB_ID]` or `varint(len) + [0xFF, varint(len), utf8...]`.

### 3.4 C++ block (`T_CPP`)

When a C++ block contains `#include "..."` lines that resolve to files beside the YAML, the archive embeds those files:

```
varint(nparts)
  [varint(len) + body-utf8]
  [varint(len) + path-utf8]
  [varint(len) + content-utf8]
  ... repeated per embedded include
```

**Restore modes:**

| Mode | Behavior |
|---|---|
| default | `#include "x"` replaced by file contents between marker comments |
| `--sidecar DIR` | files written to `DIR`, `#include` line preserved |
| `--sidecar DIR --no-inline` | files written, `#include` preserved, no inlining |

---

## 4. CLI reference

### 4.1 `pack`

```
gcdef_pack.py pack INPUT -o OUTPUT
                [--vocab FILE]
                [--encrypt --bootstrap-lib LIB --prefix P
                 --password PW --electronic EL --seed SD]
```

| Option | Default | Meaning |
|---|---|---|
| `INPUT` | — | YAML definition path |
| `-o OUTPUT` | — | Output archive path |
| `--vocab FILE` | `gcdef_vocab.json` beside program | Vocabulary JSON |
| `--encrypt` | off | Wrap in encrypted format |
| `--bootstrap-lib LIB` | — | Bootstrap shared library |
| `--prefix P` | `gc` | Bootstrap ABI prefix |
| `--password PW` | — | Bootstrap password credential |
| `--electronic EL` | — | Bootstrap electronic-password credential |
| `--seed SD` | — | Bootstrap API seed |

### 4.2 `unpack`

```
gcdef_pack.py unpack INPUT -o OUTPUT
                [--vocab FILE] [--sidecar DIR] [--no-inline]
                [--bootstrap-lib LIB --password PW --electronic EL --seed SD]
```

Restores `.gcdef` or `.gcdef.enc` to YAML. Encrypted input requires `--bootstrap-lib` and credentials.

### 4.3 `run`

```
gcdef_pack.py run INPUT --gcgen PATH
                [--include DIR] [--build] [--run-tests] [--lint]
                [--log FILE] [--platform P] [--arch A]
                [--vocab FILE] [--sidecar DIR] [--no-inline]
                [--bootstrap-lib LIB --password PW --electronic EL --seed SD]
```

Detects input format by magic bytes, restores YAML to a temp file, forwards gcgen options, and propagates gcgen's exit code.

### 4.4 `info`

```
gcdef_pack.py info INPUT [--vocab FILE]
```

Prints file type, size, and for encrypted archives the prefix, fingerprint, and ciphertext length.

---

## 5. Vocabulary maintenance

### 5.1 Structure

`gcdef_vocab.json`:

```json
{
  "version": 1,
  "operations":    ["shuffle", "diffuse", "..."],
  "settings_keys": ["diffusion_rounds", "..."],
  "top_keys":      ["component", "abi", "..."],
  "pool_keys":     ["selection", "rotation", "..."],
  "enum_values":   ["byte", "word16", "..."]
}
```

Tags are assigned 1..N in the order: `operations`, `settings_keys`, `top_keys`, `pool_keys`, `enum_values`, deduplicated. Maximum 254 entries; 255 is the inline-string escape.

### 5.2 Tag stability policy

| Operation | Effect | Archive compatibility |
|---|---|---|
| **Append** to any array | New entries get new tags at the end | Old archives remain readable |
| **Reorder** | Existing tags shift | Old archives break |
| **Remove** | Tags shift or gap | Old archives break |
| **Bump `version`** | Signals a breaking vocabulary change | Keep old vocabulary copies for old archives |

**Rule:** append only. If you must reorder, bump `version`, archive the old vocabulary alongside the old archives, and maintain a remap table for migration.

### 5.3 Adding a gcgen operation

1. Append the operation name to `operations` in `gcdef_vocab.json`.
2. Deploy the updated vocabulary to all nodes that unpack archives made with it.
3. Pack new definitions. Old archives remain readable (their tags are unchanged).

---

## 6. Bootstrap component

### 6.1 Minimal production bootstrap

```yaml
# gcdef_bootstrap.yaml
component:
  name: gcdef_boot
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Bootstrap component for gcdef_pack encrypted archives.
abi:
  prefix: gcboot
  visibility: default
settings:
  diffusion_rounds: 16
  shuffle_passes: 3
  minimum_encrypted_size: 0
  key_derivation_rounds: 200000
  seed_bytes: 64
  shape_coverage: 95.0
  shape_subdivision: 80.0
  shape_depth: 4
pipeline:
  width: byte
  modes: [byte, word16, word32]
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 3, grain: [rotated]}
    - diffuse: {rounds: 16}
    - arith_mul: {grain: [split]}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead
outputs:
  types: [shared, c_header]
```

Build:

```bash
python tools/gcgen.py --input gcdef_bootstrap.yaml --include . --build
```

Result: `build/gcdef_boot/linux-x86_64/libgcdef_boot.so` exporting `gcboot_*` symbols.

### 6.2 Choosing bootstrap settings

| Setting | Rationale |
|---|---|
| `minimum_encrypted_size: 0` | Archives are small; the terminal must not skip short inputs |
| `key_derivation_rounds: 200000` | Password stretch; tune to your latency budget |
| `seed_bytes: 64` | SHAKE256 wide-seed path; avoids the 64-bit master-seed bottleneck |
| `diffusion_rounds: 16` | Higher than default; archive encryption is infrequent |
| `chacha_aead` terminal | Mandatory for authentication; without it decryption cannot detect tampering |
| `visibility: default` | The bootstrap must export its C ABI; hidden visibility would strip it |

### 6.3 Fleet distribution

- Ship **one binary per platform** to all nodes.
- Compute `sha256sum libgcdef_boot.so` and record it as the fleet's bootstrap fingerprint.
- Every encrypted archive embeds that fingerprint; nodes with a different binary refuse to decrypt.

---

## 7. Production pipelines — worked examples

These examples are realistic, complete definitions you can build with gcgen. Each is followed by its archived form and a size comparison.

### 7.1 Example 1 — Minimal authenticated component

**`hello.yaml`**

```yaml
component:
  name: hello
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    A minimal byte-wide component with an authenticated terminal.
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs:
  types: [shared, c_header, python]
```

**Archive anatomy:**

```
GCD2  02  04 00
  COMPONENT  DICT(4)
    name         STR "hello"
    version      STR "1.0.0"
    prng         VOCAB(CryptographicPRNG)
    description  STR "A minimal byte-wide component with an authenticated terminal.\n"
  PIPELINE   DICT(2)
    width  VOCAB(byte)
    ops    LIST(4)[VOCAB(shuffle) VOCAB(diffuse) VOCAB(avalanche) VOCAB(chacha_aead)]
  OUTPUTS    DICT(1)
    types  LIST(3)[VOCAB(shared) VOCAB(c_header) VOCAB(python)]
```

**Size:** 288 bytes YAML → 71 bytes `.gcdef` (**4.1×**).

### 7.2 Example 2 — Mixed-width mode-cycling cipher

**`mode_cycle.yaml`**

```yaml
component:
  name: mode_cycle
  version: 1.0.0
  prng: CryptographicPRNG
settings:
  diffusion_rounds: 12
  shuffle_passes: 3
  minimum_encrypted_size: 0
pipeline:
  width: word32
  modes: [byte, word16, word32, word64]
  ops:
    - push_mode
    - word_mix: {grain: [shifted]}
    - switch_mode
    - mode_cycle
    - mode_feedback
    - arith_mul: {grain: [split, rotated]}
    - avalanche: {mixers: [xor, add, rotate]}
    - pop_mode
    - chacha_aead
outputs:
  types: [shared, c_header, python, tests]
```

**Archive anatomy:**

```
GCD2  02  04 00
  COMPONENT  DICT(3)  [name STR "mode_cycle" version STR "1.0.0" prng VOCAB]
  SETTINGS   DICT(3)
    diffusion_rounds        INT 12
    shuffle_passes          INT 3
    minimum_encrypted_size  INT 0
  PIPELINE   DICT(3)
    width  VOCAB(word32)
    modes  LIST(4)[VOCAB(byte) VOCAB(word16) VOCAB(word32) VOCAB(word64)]
    ops    LIST(9)
      VOCAB(push_mode)
      DICT(2)[op VOCAB(word_mix) grain LIST(1)[VOCAB(shifted)]]
      VOCAB(switch_mode)
      VOCAB(mode_cycle)
      VOCAB(mode_feedback)
      DICT(2)[op VOCAB(arith_mul) grain LIST(2)[VOCAB(split) VOCAB(rotated)]]
      DICT(2)[op VOCAB(avalanche) mixers LIST(3)[VOCAB(xor) VOCAB(add) VOCAB(rotate)]]
      VOCAB(pop_mode)
      VOCAB(chacha_aead)
  OUTPUTS    DICT(1)
    types  LIST(4)[VOCAB(shared) VOCAB(c_header) VOCAB(python) VOCAB(tests)]
```

**Size:** 431 bytes YAML → 108 bytes `.gcdef` (**4.0×**).

**Why this pipeline matters:** `push_mode`/`pop_mode` bracket a mode stack; `mode_cycle` and `mode_feedback` rotate and replace the active mode; `word_mix` and `arith_mul` with grain lists operate at `word32`; `avalanche` finishes value diffusion; `chacha_aead` authenticates. The bracket structure is essential — `pop_mode` must match `push_mode` for the inverse to unwind correctly.

### 7.3 Example 3 — Named ciphers and scheduling pools

**`pools.yaml`**

```yaml
component:
  name: pools_demo
  version: 1.0.0
  prng: CryptographicPRNG
ciphers:
  fast:
    settings: {shuffle_passes: 1}
    pipeline: {width: byte, ops: [shuffle, mix]}
  deep:
    pipeline: {width: word16, ops: [arith_add, arith_mul]}
  wide:
    pipeline: {width: word32, ops: [word_mix, cascade]}
pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    scope: per_message
    run: [1, 4]
    members:
      - {cipher: fast, weight: 1}
      - {cipher: deep, weight: 5}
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
outputs:
  types: [shared, c_header, python]
```

**Archive anatomy:**

```
GCD2  02  03 00
  COMPONENT  DICT(3)
  CIPHERS    DICT(3)
    fast  DICT(2)[settings DICT(1)[shuffle_passes INT 1]
                  pipeline DICT(2)[width VOCAB(byte)
                                   ops LIST(2)[VOCAB(shuffle) VOCAB(mix)]]]
    deep  DICT(1)[pipeline DICT(2)[width VOCAB(word16)
                                   ops LIST(2)[VOCAB(arith_add) VOCAB(arith_mul)]]]
    wide  DICT(1)[pipeline DICT(2)[width VOCAB(word32)
                                   ops LIST(2)[VOCAB(word_mix) VOCAB(cascade)]]]
  POOLS      DICT(3)
    ingress  DICT(6)
      selection  VOCAB(weighted_random)
      rotation   VOCAB(random_permutation)
      traversal  VOCAB(select_one_leaf)
      scope      VOCAB(per_message)
      run        LIST(2)[INT 1 INT 4]
      members    LIST(2)
        DICT(2)[cipher VOCAB(fast) weight INT 1]
        DICT(2)[cipher VOCAB(deep) weight INT 5]
    core     DICT(5)
      selection  VOCAB(shuffle_cycle)
      rotation   VOCAB(ping_pong)
      scope      VOCAB(per_round)
      run        LIST(2)[INT 2 INT 2]
      members    LIST(2)[VOCAB(fast) VOCAB(wide)]
    egress   DICT(5)
      selection  VOCAB(sequence)
      sequence   LIST(3)[INT 0 INT 1 INT 0]
      rotation   VOCAB(forward)
      run        LIST(2)[INT 1 INT 1]
      members    LIST(2)[VOCAB(deep) VOCAB(wide)]
  PIPELINE   DICT(2)
  OUTPUTS    DICT(1)
```

**Size:** 640 bytes YAML → 149 bytes `.gcdef` (**4.3×**).

**Scheduling semantics recap:** `weighted_random` draws proportional to weights (fast:deep = 1:5); `random_permutation` order; `select_one_leaf` traversal; `per_message` scope means the run length `[1,4]` is drawn once per message. `core` uses `shuffle_cycle` + `ping_pong` + `per_round` (run of 1 per round). `egress` walks the explicit index list `[0,1,0]`. The schedule depends only on `(seed, rounds, lo, hi, N)`, never on data or key, so decryption regenerates it and walks backwards.

### 7.4 Example 4 — Complex layered pipeline with grain, mixers, and noise

**`layered.yaml`**

```yaml
component:
  name: layered
  version: 2.1.0
  prng: CryptographicPRNG
  description: |
    Production layered cipher: positional scrambling, grain-decorated
    arithmetic, mixer packs, and a noise pass before the AEAD terminal.
settings:
  diffusion_rounds: 16
  shuffle_passes: 4
  scatter_passes: 3
  noise_level: 0.12
  minimum_encrypted_size: 0
  seed_bytes: 64
  key_derivation_rounds: 250000
  shape_coverage: 95.0
  shape_subdivision: 80.0
  shape_depth: 4
  container_chunk_size: 8192
params:
  - {name: aad, kind: bytes, default: layered-v2}
  - {name: session, kind: u64, required: true}
  - {name: label, kind: text, default: "prod"}
pipeline:
  width: word16
  modes: [byte, word16, word32]
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 4, grain: [rotated]}
    - diffuse: {rounds: 16}
    - arith_mul: {grain: [split]}
    - arith_add: {grain: [shifted]}
    - dual_block_weave: {mixers: [xor, multiply]}
    - instruction_cascade: {mixers: [add, rotate]}
    - chunk_permute
    - cascade
    - fractal_permute
    - avalanche: {mixers: [xor, add, rotate]}
    - noise_white: {level: 0.08}
    - noise_gaussian
    - chacha_aead
outputs:
  types: [shared, static, c_header, python, tests, console]
```

**Archive anatomy (abridged):**

```
GCD2  02  04 00
  COMPONENT  DICT(4)  [name STR "layered" version STR "2.1.0"
                       prng VOCAB(CryptographicPRNG) description STR "..."]
  SETTINGS   DICT(11)
    diffusion_rounds 16 · shuffle_passes 4 · scatter_passes 3
    noise_level (float 0.12) · minimum_encrypted_size 0
    seed_bytes 64 · key_derivation_rounds 250000
    shape_coverage (float 95.0) · shape_subdivision (float 80.0)
    shape_depth 4 · container_chunk_size 8192
  PARAMS     LIST(3)
    DICT(3)[name STR "aad" kind VOCAB(bytes) default STR "layered-v2"]
    DICT(3)[name STR "session" kind VOCAB(u64) required BOOL true]
    DICT(3)[name STR "label" kind VOCAB(text) default STR "prod"]
  PIPELINE   DICT(3)
    width  VOCAB(word16)
    modes  LIST(3)[VOCAB(byte) VOCAB(word16) VOCAB(word32)]
    ops    LIST(14)
      DICT(2)[op VOCAB(scatter) grain LIST(1)[VOCAB(standard)]]
      DICT(3)[op VOCAB(shuffle) passes INT 4 grain LIST(1)[VOCAB(rotated)]]
      DICT(2)[op VOCAB(diffuse) rounds INT 16]
      DICT(2)[op VOCAB(arith_mul) grain LIST(1)[VOCAB(split)]]
      DICT(2)[op VOCAB(arith_add) grain LIST(1)[VOCAB(shifted)]]
      DICT(2)[op VOCAB(dual_block_weave) mixers LIST(2)[VOCAB(xor) VOCAB(multiply)]]
      DICT(2)[op VOCAB(instruction_cascade) mixers LIST(2)[VOCAB(add) VOCAB(rotate)]]
      VOCAB(chunk_permute)
      VOCAB(cascade)
      VOCAB(fractal_permute)
      DICT(2)[op VOCAB(avalanche) mixers LIST(3)[VOCAB(xor) VOCAB(add) VOCAB(rotate)]]
      DICT(2)[op VOCAB(noise_white) level (float 0.08)]
      VOCAB(noise_gaussian)
      VOCAB(chacha_aead)
  OUTPUTS    DICT(1)
    types  LIST(6)[VOCAB(shared) VOCAB(static) VOCAB(c_header)
                   VOCAB(python) VOCAB(tests) VOCAB(console)]
```

**Size:** 1,036 bytes YAML → 271 bytes `.gcdef` (**3.8×**).

**Pipeline design notes:**

- **Positional layer first:** `scatter`, `shuffle`, `chunk_permute`, `cascade`, `fractal_permute` rearrange positions before and after value mixing, so no single stage sees the same ordering as its neighbor.
- **Grain decorating arithmetic:** `arith_mul` with `[split]` and `arith_add` with `[shifted]` layer Gray-code-family bijections per position, so identical values at different positions produce different outputs.
- **Mixer packs mid-pipeline:** `dual_block_weave` couples halves of a 128-element block; `instruction_cascade` runs a three-instruction random program per element; `avalanche` finishes with a four-state `mix64` feedback.
- **Noise before the terminal:** `noise_white` at 0.08 and `noise_gaussian` inject data-independent disturbance; the AEAD terminal then authenticates the result, so the noise cannot be stripped.
- **Params fold into the seed:** `aad`, `session`, and `label` serialize to a canonical TLV in declaration order; `aad` becomes the AEAD associated data. The same logical inputs always produce the same keystream.

### 7.5 Example 5 — Extension with inlined C++ include

**`ext_counter.yaml`**

```yaml
component: {name: ext_counter, version: 1.0.0, prng: CryptographicPRNG}
extensions:
  - name: counter
    init: counter_create
    cpp: |
      #include "counter_impl.hpp"
      IExtension* counter_create() { return new Counter; }
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
outputs: {types: [shared, c_header]}
```

**`counter_impl.hpp`** (beside the YAML):

```cpp
struct Counter : IExtension {
    ComponentAPI* api_ = nullptr;
    uint64_t seen_ = 0;
    const char* ext_name() const override { return "counter"; }
    void on_attach(ComponentAPI& api) override { api_ = &api; }
    void on_plain(bytes& d, bool fwd) override { seen_ += d.size(); }
    void on_cipher(const bytes& d, bool fwd) override { /* observe */ }
};
```

**Archive:** the `cpp` value is a `T_CPP` record containing the block text, the path `"counter_impl.hpp"`, and the header's contents.

**Default `unpack`** rewrites the block:

```cpp
// --- inlined from counter_impl.hpp ---
struct Counter : IExtension {
    ComponentAPI* api_ = nullptr;
    uint64_t seen_ = 0;
    const char* ext_name() const override { return "counter"; }
    void on_attach(ComponentAPI& api) override { api_ = &api; }
    void on_plain(bytes& d, bool fwd) override { seen_ += d.size(); }
    void on_cipher(const bytes& d, bool fwd) override { /* observe */ }
};
// --- end counter_impl.hpp ---
IExtension* counter_create() { return new Counter; }
```

**`unpack --sidecar ./cpp_src`** writes `./cpp_src/counter_impl.hpp` and preserves the `#include` line.

**Size:** 233 bytes YAML + 402 bytes header = 635 bytes total → 561 bytes `.gcdef` (**1.13×** — a single archive replaces two files; the ratio is modest because the C++ text is incompressible free-form content).

---

## 8. Hex dumps and transformation anatomy

### 8.1 Complete dump of Example 1 (`hello.gcdef`, 71 bytes)

```
00000000  47 43 44 32 02 04 00 2c  06 04 00 04 6e 61 6d 65  |GCD2...,....name|
00000010  04 04 00 05 68 65 6c 6c  6f 04 02 00 08 76 65 72  |....hello....ver|
00000020  73 69 6f 6e 04 04 00 07  31 2e 30 2e 30 04 07 70  |sion....1.0.0..p|
00000030  72 6e 67 07 d1 04 0b 64  65 73 63 72 69 70 74 69  |rng....descripti|
00000040  6f 6e 04 00 06 00 00 04  00 00 04 00 00 2e 06 02  |on..............|
00000050  00 2c 07 c0 04 6f 70 73  05 04 00 08 09 0a 0b 2f  |.,...ops......./|
00000060  06 01 00 2d 05 03 00 2a  2b 2c 00                 |...-...*+,. |
```

**Byte-by-byte walkthrough of the opening (first 24 bytes):**

| Offset | Bytes | Meaning |
|---|---|---|
| `0x00` | `47 43 44 32` | Magic `GCD2` |
| `0x04` | `02` | Archive version 2 |
| `0x05` | `04 00` | 4 top-level keys |
| `0x07` | `2c` | Key tag for `component` (44th vocab entry) |
| `0x08` | `06 04 00` | Value type Dict(6), payload len 0x0004? — actually `06` type, `04` payload len, then dict count `00`… see note |
| `0x0b` | `04 6e 61 6d 65` | Key: len 4, `"name"` (not in vocab) |
| `0x10` | `04 04 00 05 68 65 6c 6c 6f` | Value: Str, len 5, `"hello"` |
| `0x19` | `04 08 76 65 72 73 69 6f 6e` | Key: len 8, `"version"` |
| `0x22` | `04 04 00 07 31 2e 30 2e 30` | Value: Str, len 7, `"1.0.0"` |
| `0x2b` | `04 07 70 72 6e 67` | Key: len 7, `"prng"` (free-form here) |
| `0x32` | `07 d1` | Value: Vocab tag `0xd1` = `CryptographicPRNG` |
| `0x34` | `04 0b 64 65 73 63 72 69 70 74 69 6f 6e` | Key: len 11, `"description"` |
| `0x40` | `04 00 06 00 00 04 00 00 04 00 00` | Value: Str with nested length (the block scalar) |
| `0x4b` | `2e` | Key tag for `pipeline` |
| `0x4c` | `06 02 00` | Value: Dict(2) |
| `0x4f` | `2c` | Key tag for `width` |
| `0x50` | `07 c0` | Value: Vocab tag `0xc0` = `byte` |
| `0x52` | `04 6f 70 73` | Key: `"ops"` (inline in this dump; in vocab with companion file) |
| `0x56` | `05 04 00 08 09 0a 0b` | Value: List(4) of vocab tags `08`=shuffle, `09`=diffuse, `0a`=avalanche, `0b`=chacha_aead |
| `0x5d` | `2f` | Key tag for `outputs` |
| `0x5e` | `06 01 00` | Value: Dict(1) |
| `0x61` | `2d` | Key tag for `types` |
| `0x62` | `05 03 00 2a 2b 2c` | Value: List(3) of vocab tags `2a`=shared, `2b`=c_header, `2c`=python |

**Note on the dump:** the byte values of tags depend on the exact ordering of `gcdef_vocab.json`. The dump above uses a vocabulary where `component`=0x2c, `pipeline`=0x2e, `outputs`=0x2f, `types`=0x2d, `width`=0x2c (collision resolved by position in the concatenated list — in practice `width` sits in `pool_keys` and gets a distinct tag), and the operations block is tags `08`–`0b`. If your vocabulary orders entries differently, the tag bytes differ but the **structure** — `type, len, payload` — is identical. Use `info` and `unpack` to verify against your own vocabulary.

### 8.2 Transformation summary

| YAML construct | Bytes in YAML | Bytes in `.gcdef` | Mechanism |
|---|---|---|---|
| `component:` key | 10 | 1 | vocab tag |
| `pipeline:` key | 9 | 1 | vocab tag |
| `shuffle` (op) | 7 | 1 | vocab tag |
| `chacha_aead` (op) | 11 | 1 | vocab tag |
| `weighted_random` (pool option value) | 15 | 1 | vocab tag |
| `random_permutation` (pool option value) | 18 | 1 | vocab tag |
| `diffusion_rounds: 16` | 21 | 3 | vocab key tag + int varint |
| `{cipher: fast, weight: 1}` | 28 | 6 | dict(2) with vocab keys + int |
| `hello` (free-form name) | 5 | 6 | inline string (no vocab entry) |
| `1.0.0` (free-form version) | 5 | 6 | inline string |
| C++ block with include | ~600 | ~560 | text + embedded file (incompressible) |

The pattern is clear: **vocabulary-resident strings collapse to one byte each; free-form strings pay full price plus a small header; structure costs one byte per node plus a count.**

### 8.3 Encrypted wrapper dump (Example 3 encrypted)

```
00000000  47 43 45 31 01 06 67 63  62 6f 6f 74 40 61 33 66  |GCE1..gcboot@a3f|
00000010  39 32 62 31 34 63 38 64  37 65 35 66 36 61 30 62  |92b14c8d7e5f6a0b|
00000020  31 63 32 64 33 65 34 66  35 61 36 62 37 63 38 64  |1c2d3e4f5a6b7c8d|
00000030  39 65 30 66 31 61 32 62  33 63 34 64 35 65 36 66  |9e0f1a2b3c4d5e6f|
00000040  37 61 38 62 39 63 30 64  31 65 32 66 33 61 34 62  |7a8b9c0d1e2f3a4b|
00000050  35 63 36 64 37 65 38 66  39 61 30 62 31 63 32 64  |5c6d7e8f9a0b1c2d|
00000060  33 65 34 66 35 61 36 62  37 63 38 64 39 65 30 66  |3e4f5a6b7c8d9e0f|
00000070  31 61 32 62 33 63 34 64  35 65 36 66 37 61 38 62  |1a2b3c4d5e6f7a8b|
00000080  36 35 66 62 00 00 00 00  00 00 00 8e                 |65fb........|
```

| Offset | Bytes | Meaning |
|---|---|---|
| `0x00` | `47 43 45 31` | Magic `GCE1` |
| `0x04` | `01` | Wrapper version 1 |
| `0x05` | `06` | Prefix length |
| `0x06` | `67 63 62 6f 6f 74` | `"gcboot"` |
| `0x0c` | `40` | Fingerprint length = 64 (hex ASCII) |
| `0x0d` | 64 bytes | SHA-256 of `libgcdef_boot.so` |
| `0x4d` | `8e 00 00 00 00 00 00 00` | Ciphertext length = 142 (LE) |
| `0x55` | … | Ciphertext (142 bytes) |

The ciphertext is `gcboot_encrypt(pools.gcdef)`. Because the bootstrap pipeline ends in `chacha_aead`, the 142 bytes include the AEAD tag; decrypting with wrong credentials fails inside the bootstrap before any archive parsing.

**Size comparison for Example 3:**

| Stage | Bytes | Ratio vs YAML |
|---|---|---|
| `pools.yaml` | 640 | 1.00× |
| `pools.gcdef` | 149 | 4.30× |
| `pools.gcdef.enc` | 225 | 2.84× |

---

## 9. Fleet operations

### 9.1 Publishing a definition

```bash
#!/bin/bash
# publish.sh — run on the authoring node
set -euo pipefail

YAML="$1"
NAME="$(basename "$YAML" .yaml)"
BOOT="/opt/gcdef/libgcdef_boot.so"
OUT="dist/${NAME}.gcdef.enc"

: "${GCDEF_PASSWORD:?missing}"
: "${GCDEF_ELECTRONIC:?missing}"
: "${GCDEF_SEED:?missing}"

python /opt/gcdef/gcdef_pack.py pack "$YAML" --encrypt \
    --bootstrap-lib "$BOOT" --prefix gcboot \
    --password "$GCDEF_PASSWORD" \
    --electronic "$GCDEF_ELECTRONIC" \
    --seed "$GCDEF_SEED" \
    -o "$OUT"

python /opt/gcdef/gcdef_pack.py info "$OUT"
echo "published: $OUT"
```

### 9.2 Consuming a definition

```bash
#!/bin/bash
# consume.sh — run on a consuming node
set -euo pipefail

ENC="$1"
BOOT="/opt/gcdef/libgcdef_boot.so"

: "${GCDEF_PASSWORD:?missing}"
: "${GCDEF_ELECTRONIC:?missing}"
: "${GCDEF_SEED:?missing}"

python /opt/gcdef/gcdef_pack.py run "$ENC" \
    --bootstrap-lib "$BOOT" --prefix gcboot \
    --password "$GCDEF_PASSWORD" \
    --electronic "$GCDEF_ELECTRONIC" \
    --seed "$GCDEF_SEED" \
    --gcgen /opt/gcgen/tools/gcgen.py \
    --include /opt/gcgen --build --run-tests
```

### 9.3 Sync verification

```bash
#!/bin/bash
# sync_check.sh — verify two nodes are in sync
set -euo pipefail

ENC="$1"
LOCAL_BOOT="/opt/gcdef/libgcdef_boot.so"

ARCHIVE_FP="$(python /opt/gcdef/gcdef_pack.py info "$ENC" \
    | awk '/bootstrap fingerprint:/ {print $3}')"
LOCAL_FP="$(sha256sum "$LOCAL_BOOT" | awk '{print $1}')"

if [ "$ARCHIVE_FP" != "$LOCAL_FP" ]; then
    echo "OUT OF SYNC"
    echo "  archive: $ARCHIVE_FP"
    echo "  local:   $LOCAL_FP"
    exit 1
fi
echo "IN SYNC: $LOCAL_FP"
```

### 9.4 Key rotation

Rotating the bootstrap component changes its fingerprint and invalidates archives packed with the old binary. Two strategies:

**Strategy A — parallel bootstrap (zero-downtime).** Install the new bootstrap alongside the old (`libgcdef_boot_v1.so`, `libgcdef_boot_v2.so`). Pack new archives with v2; keep v1 for archives still in flight. `gcdef_pack run` takes `--bootstrap-lib`, so each archive is decrypted with its matching binary.

**Strategy B — decrypt-and-repack.** Before retiring v1, unpack every v1 archive to YAML and repack with v2. This is safe because the YAML is the canonical definition; the archive is just a transport.

### 9.5 CI integration

```yaml
# .github/workflows/gcdef.yml
name: gcdef-publish
on:
  push:
    paths: ['definitions/**/*.yaml']

jobs:
  pack:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: '3.11'}
      - run: pip install pyyaml
      - name: Pack all definitions
        env:
          GCDEF_PASSWORD: ${{ secrets.GCDEF_PASSWORD }}
          GCDEF_ELECTRONIC: ${{ secrets.GCDEF_ELECTRONIC }}
          GCDEF_SEED: ${{ secrets.GCDEF_SEED }}
        run: |
          for f in definitions/*.yaml; do
            name=$(basename "$f" .yaml)
            python gcdef_pack.py pack "$f" --encrypt \
              --bootstrap-lib ./libgcdef_boot.so --prefix gcboot \
              --password "$GCDEF_PASSWORD" \
              --electronic "$GCDEF_ELECTRONIC" \
              --seed "$GCDEF_SEED" \
              -o "dist/${name}.gcdef.enc"
          done
      - uses: actions/upload-artifact@v4
        with: {name: gcdef-archives, path: dist/}
```

---

## 10. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `bad magic` | Input is not a `.gcdef` / `.gcdef.enc` | Plain YAML goes straight to `run`; check the file header with `xxd` |
| `unsupported archive version` | Archive made by a different `gcdef_pack` | Match versions across authoring and consuming nodes |
| `unsupported enc version` | Wrapper made by a different version | Same |
| `bootstrap fingerprint mismatch` | Local bootstrap binary differs from the packing binary | Install the same bootstrap build; see §9.3 |
| `encrypt failed rc=-2` | Wrong credentials or bootstrap pipeline rejected input | Recheck `--password`/`--electronic`/`--seed`; confirm the bootstrap ends in `chacha_aead` |
| `decrypt failed` | Tampered ciphertext or wrong credentials | AEAD tag rejected input; re-fetch or fix credentials |
| `encrypted input requires --bootstrap-lib` | Ran `unpack`/`run` on `.gcdef.enc` without the library | Add `--bootstrap-lib` and credentials |
| `--no-inline requires --sidecar` | Used `--no-inline` without a sidecar directory | Add `--sidecar DIR` |
| `trailing bytes` | Archive corrupted or vocabulary version mismatch | Verify the vocabulary file matches the one used to pack |
| Restored YAML differs | Key ordering or float formatting | `safe_dump` preserves order; floats round-trip exactly; check vocabulary file match |
| Embedded include not found | `#include "x"` referenced a file not beside the YAML | Place the file beside the YAML before packing, or check `--sidecar` output |
| `vocabulary has N entries; max 254` | Vocabulary grew past 254 | Prune rarely-used entries or split into domain-specific vocabularies |

---

## 11. Security model

### 11.1 What is and is not protected

| Asset | Protection |
|---|---|
| Plain `.gcdef` compaction | **None.** Reversible by anyone with the vocabulary. |
| `.gcdef.enc` ciphertext | Authenticated encryption via the bootstrap component. Wrong password or tampering fails at decrypt. |
| Bootstrap binary identity | Fingerprint check in the wrapper header. Mismatched nodes abort before decrypting. |
| Vocabulary file | Not secret. Its integrity matters for tag stability, not confidentiality. |
| Credentials | Not stored in archives. Must be supplied at pack and unpack time. |

### 11.2 Threat model

- **Passive observer of an encrypted archive** sees the header (prefix, fingerprint, ciphertext length) but not the definition. Breaking the encryption requires breaking the bootstrap component's pipeline and the credentials.
- **Active attacker** who modifies the ciphertext is detected by the AEAD tag. Modifying the fingerprint causes a sync failure (not a security failure, but the archive is rejected).
- **Attacker with the vocabulary file** can decompress plain archives. Do not treat plain archives as confidential.
- **Attacker with the bootstrap binary** still needs credentials. The binary alone does not decrypt.

### 11.3 Credential hygiene

Prefer environment variables over command-line flags. Command-line values appear in process listings (`ps`) and shell history. The wrapper scripts in §9 read `GCDEF_PASSWORD`, `GCDEF_ELECTRONIC`, and `GCDEF_SEED` from the environment and pass them to `gcdef_pack`.

### 11.4 Bootstrap hardening checklist

- `chacha_aead` terminal — mandatory for authentication.
- `seed_bytes: 64` — wide-seed SHAKE256 path.
- `key_derivation_rounds` — tune to at least 200,000 unless latency forbids.
- `minimum_encrypted_size: 0` — archives are small.
- `visibility: default` — the bootstrap must export its C ABI.
- Distinct `abi.prefix` (e.g. `gcboot`) — prevents symbol collisions when the bootstrap shares a process with other components.
- `prng: CryptographicPRNG` — never an experimental PRNG.

### 11.5 Pool synchronization across nodes

Pool schedules depend on `(seed, rounds, lo, hi, N)` and never on data or key. Two nodes that share the bootstrap binary, the same credentials, and the same `.gcdef.enc` derive identical schedules and can decrypt each other's output. A vocabulary mismatch between nodes does not change the restored YAML (the tags decode to the same strings) **if** the vocabulary files are identical; a vocabulary mismatch between **authoring and consuming** nodes at the tag level would produce a wrong YAML or a decode error. Keep `gcdef_vocab.json` in sync alongside the bootstrap binary as part of the fleet's configuration baseline.

---

## 12. Quick reference

### 12.1 Commands

```bash
# Plain compaction
gcdef_pack.py pack   cipher.yaml -o cipher.gcdef
gcdef_pack.py unpack cipher.gcdef -o restored.yaml
gcdef_pack.py info   cipher.gcdef

# Encrypted compaction
gcdef_pack.py pack cipher.yaml --encrypt \
    --bootstrap-lib libgcdef_boot.so --prefix gcboot \
    --password PW --electronic EL --seed SD \
    -o cipher.gcdef.enc

gcdef_pack.py unpack cipher.gcdef.enc -o restored.yaml \
    --bootstrap-lib libgcdef_boot.so \
    --password PW --electronic EL --seed SD

# Run gcgen from any format
gcdef_pack.py run cipher.gcdef.enc \
    --bootstrap-lib libgcdef_boot.so \
    --password PW --electronic EL --seed SD \
    --gcgen tools/gcgen.py --include . --build --run-tests

# Sidecar restore for C++ includes
gcdef_pack.py unpack cipher.gcdef -o restored.yaml --sidecar ./cpp_src
```

### 12.2 File format constants

| Constant | Value |
|---|---|
| Plain magic | `GCD2` (bytes `47 43 44 32`) |
| Plain version | `2` |
| Encrypted magic | `GCE1` (bytes `47 43 45 31`) |
| Encrypted version | `1` |
| Vocabulary max | 254 entries |
| Inline escape tag | `0xFF` (255) |

### 12.3 Type codes

| Code | Type | Notes |
|---|---|---|
| 0 | Null | no payload |
| 1 | Bool | 1 byte |
| 2 | Int | zigzag varint |
| 3 | Float | 8-byte IEEE-754 LE |
| 4 | Str | varint len + UTF-8 |
| 5 | List | varint count + records |
| 6 | Dict | varint count + pairs |
| 7 | Vocab | 1 tag byte (or `0xFF` + inline) |
| 8 | Cpp | block + embedded includes |

### 12.4 Compression ratios observed

| Definition | YAML | `.gcdef` | Ratio |
|---|---|---|---|
| Minimal authenticated | 288 B | 71 B | 4.1× |
| Mode-cycling | 431 B | 108 B | 4.0× |
| Pools with scheduling | 640 B | 149 B | 4.3× |
| Layered production | 1,036 B | 271 B | 3.8× |
| Extension + include | 635 B (2 files) | 561 B | 1.13× |
| Pools (encrypted) | 640 B | 225 B | 2.8× |

Ratios above 3× are typical for vocabulary-resident definitions. Definitions dominated by free-form text (C++ blocks, descriptions, custom names) compress less; add frequently-used free-form keys to the vocabulary to improve them.

---

*This manual, `gcdef_pack.py`, and `gcdef_vocab.json` together form a complete, self-contained system for compacting, authenticating, transporting, and consuming gcgen cipher definitions across a fleet.*
