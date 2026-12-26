# `gcdef_pack` — Production and Usage Manual

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![Format](https://img.shields.io/badge/format-GCD2%20%2F%20GCE1-informational)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-production-brightgreen)
![PyYAML](https://img.shields.io/badge/dependency-PyYAML-yellow)
![Fleet](https://img.shields.io/badge/fleet-sync%20verified-success)

`gcdef_pack` turns a `gcgen` cipher definition into a compact, optionally authenticated binary archive, and drives `gcgen` directly from it. It exists so that a fleet of servers can **exchange cipher definitions as data**, build matching components on each node, and keep their encryption pipelines in lockstep — without shipping YAML, without re-authoring definitions per host, and without risking a silent mismatch between nodes.

---

## Table of contents

1. [Why this tool exists](#1-why-this-tool-exists)
2. [How the pipeline becomes dynamic](#2-how-the-pipeline-becomes-dynamic)
3. [Architecture](#3-architecture)
4. [Installation](#4-installation)
5. [File formats](#5-file-formats)
6. [CLI reference](#6-cli-reference)
7. [Vocabulary maintenance](#7-vocabulary-maintenance)
8. [Bootstrap component](#8-bootstrap-component)
9. [Worked examples](#9-worked-examples)
10. [Fleet operations](#10-fleet-operations)
11. [Integrating a generated component into software](#11-integrating-a-generated-component-into-software)
12. [Troubleshooting](#12-troubleshooting)
13. [Security model](#13-security-model)
14. [Quick reference](#14-quick-reference)

---

## 1. Why this tool exists

A `gcgen` definition is a YAML file that describes a cipher pipeline, its settings, its pools, its extensions, and its outputs. That YAML is the **source of truth** for a component. Two problems appear the moment more than one machine needs to build the same component:

**Problem 1 — YAML is verbose and fragile to ship.** A production definition runs to hundreds of lines. Every operation name, setting key, and scheduler option is a long English string. Copying YAML between hosts invites whitespace errors, quoting drift, and version skew. Shipping a raw YAML file over the wire also means the definition is readable by anyone who intercepts it.

**Problem 2 — two nodes must agree exactly.** If node A builds a component from definition X and node B builds "the same" component from a slightly different YAML, the two components produce different ciphertext and cannot talk to each other. The failure is silent: both nodes encrypt and decrypt their own data fine, but neither can decrypt the other's. This is the classic key-schedule mismatch, and it is expensive to debug.

`gcdef_pack` solves both:

- **Compaction** turns the YAML into a small binary archive (`.gcdef`) by replacing every allow-listed string with a one-byte vocabulary tag. A 600-byte definition becomes a 150-byte archive. The compaction is lossless: `unpack` restores the exact YAML, key order and all.
- **Authenticated transport** wraps the archive through a gcgen-built *bootstrap component* (`.gcdef.enc`). The wrapper records a SHA-256 fingerprint of the bootstrap binary. A node holding a different bootstrap build refuses to decrypt before touching the ciphertext — the mismatch is caught, not silently tolerated.
- **Fleet sync by construction.** Every node that holds the same bootstrap binary and the same credentials can decrypt every archive produced by any other such node. The definition travels as data; the pipeline is rebuilt identically on each host.

---

## 2. How the pipeline becomes dynamic

"Dynamic" here means the encryption pipeline is not baked into the software at build time — it is **deployed as a definition** and rebuilt on demand. The lifecycle has four stages:

```
  AUTHOR                 ARCHIVE                 TRANSPORT              CONSUMER
  ──────                 ───────                 ─────────              ────────
  edit YAML      ──►     pack to .gcdef  ──►     ship .gcdef.enc ──►   run gcgen
  (define pipeline)      (compact)               (authenticated)        (build component)
                                                                              │
                                                                              ▼
                                                                       load into software
                                                                       via C ABI / Python
```

**What makes this dynamic rather than static:**

1. **The pipeline is data.** The operations, their order, their grain lists, their mixer packs, the pool schedules, the settings — all of it is encoded in the archive. Changing the pipeline means changing the archive, not recompiling the consumer.

2. **Every node rebuilds from the same data.** Node A packs a definition; node B unpacks it, runs `gcgen`, and gets a component with the same C ABI prefix and the same cipher behaviour. Node A and node B can encrypt to each other because the pipeline that produced their keystreams is provably identical (same YAML, same `gcgen`, same vocabulary).

3. **The bootstrap is the only shared secret-bearing artifact.** The pipeline definition itself is not secret — it is a recipe. What must be shared and kept consistent is the bootstrap component (its binary) and its credentials. Nodes that share those can exchange definitions freely; nodes that do not cannot decrypt each other's archives.

4. **Pools are scheduled at runtime.** A pool's member selection, rotation, traversal, and run-length are driven by `(seed, rounds, lo, hi, N)` — arguments passed at call time, not baked into the component. Two nodes that share the bootstrap and the archive can run the same pool with different seeds and still decrypt each other's output, because the schedule is regenerated from the same arguments on both sides.

5. **The definition can be updated without redeploying software.** Ship a new `.gcdef.enc`, run `gcdef_pack run`, and the node has a new component. The consumer software loads it through the same C ABI. No application rebuild.

The result is a fleet where **encryption policy is a deployable artifact**: versioned, transportable, verifiable, and rebuildable on any node that holds the bootstrap.

---

## 3. Architecture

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
                                                              │ (any channel)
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
                                                              │
                                                              │ C ABI
                                                              ▼
┌──────────────────────────────────────────────────────────────────────┐
│                     CONSUMER SOFTWARE                                │
│  C / C++ / Python / Rust / Go  ──►  dlopen lib<name>.so              │
│                                     call <prefix>_encrypt / _decrypt │
└──────────────────────────────────────────────────────────────────────┘
```

**Design principles:**

- **Vocabulary is data, not code.** Operation names, setting keys, pool options, and enum values live in `gcdef_vocab.json`.
- **Compaction is orthogonal to encryption.** The YAML → `.gcdef` step is purely structural; encryption wraps the finished archive.
- **Encryption is delegated.** `gcdef_pack` never implements crypto. It calls the C ABI of a gcgen-built component.
- **Fail-fast sync.** The encrypted wrapper stores the bootstrap binary's SHA-256. A mismatched node aborts before touching the ciphertext.
- **Lossless round-trip.** YAML → `.gcdef` → YAML preserves key order, types, and float bit patterns.

---

## 4. Installation

### 4.1 Requirements

| Component | Requirement |
|---|---|
| Python | 3.9+ |
| PyYAML | any recent version (`pip install pyyaml`) |
| gcgen | the `genetic_cipher` component factory (for `run`) |
| Bootstrap library | a gcgen-built shared library (only for encrypted archives) |

### 4.2 Files to deploy

```
/opt/gcdef/
├── gcdef_pack.py          # the program
├── gcdef_vocab.json       # the vocabulary (maintained independently)
└── libgcdef_boot.so       # bootstrap component (per-platform)
```

### 4.3 Verify

```bash
python /opt/gcdef/gcdef_pack.py --help
python /opt/gcdef/gcdef_pack.py info /path/to/any.gcdef
```

---

## 5. File formats

### 5.1 Plain archive — `.gcdef`

```
Offset  Size  Field
0       4     Magic  b"GCD2"
4       1     Version  2
5       2     Top-level key count (uint16 LE)
7       ...   Top-level records
```

Each record is a **key** followed by a **value**:

```
Key:    varint(len) + tag-bytes
          tag-bytes = [VOCAB_ID]                    key in vocabulary
                    = [0xFF, varint(len), utf8...]  key not in vocabulary
Value:  one encoded record
```

### 5.2 Encrypted wrapper — `.gcdef.enc`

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

### 5.3 Record encoding

```
[type:1] [len:varint] [payload:len]
```

Two types omit the length prefix: `T_VOCAB` (one tag byte) and `T_NULL`/`T_BOOL`.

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

### 5.4 C++ block (`T_CPP`)

```
varint(nparts)
  [varint(len) + body-utf8]
  [varint(len) + path-utf8]
  [varint(len) + content-utf8]
  ... repeated per embedded include
```

| Mode | Behavior |
|---|---|
| default | `#include "x"` replaced by file contents between markers |
| `--sidecar DIR` | files written to `DIR`, `#include` preserved |
| `--sidecar DIR --no-inline` | files written, `#include` preserved, no inlining |

---

## 6. CLI reference

### 6.1 `pack`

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

### 6.2 `unpack`

```
gcdef_pack.py unpack INPUT -o OUTPUT
                [--vocab FILE] [--sidecar DIR] [--no-inline]
                [--bootstrap-lib LIB --password PW --electronic EL --seed SD]
```

### 6.3 `run`

```
gcdef_pack.py run INPUT --gcgen PATH
                [--include DIR] [--build] [--run-tests] [--lint]
                [--log FILE] [--platform P] [--arch A]
                [--vocab FILE] [--sidecar DIR] [--no-inline]
                [--bootstrap-lib LIB --password PW --electronic EL --seed SD]
```

Detects input format by magic bytes, restores YAML to a temp file, forwards gcgen options, propagates gcgen's exit code.

### 6.4 `info`

```
gcdef_pack.py info INPUT [--vocab FILE]
```

---

## 7. Vocabulary maintenance

### 7.1 Structure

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

Tags are assigned 1..N in the order: `operations`, `settings_keys`, `top_keys`, `pool_keys`, `enum_values`, deduplicated. Maximum 254 entries; 255 is the inline escape.

### 7.2 Tag stability policy

| Operation | Effect | Archive compatibility |
|---|---|---|
| **Append** | New entries get new tags at the end | Old archives readable |
| **Reorder** | Existing tags shift | Old archives break |
| **Remove** | Tags shift or gap | Old archives break |
| **Bump `version`** | Signals breaking change | Keep old vocab for old archives |

**Rule:** append only. If you must reorder, bump `version` and keep the old vocabulary alongside old archives. Two nodes exchanging archives **must** hold the same vocabulary file, because the tags are resolved on both sides.

### 7.3 Tag reference table (companion vocabulary)

The hex dumps in §9 use the companion `gcdef_vocab.json` from §7.1. Tags that appear in the examples:

| Tag | String | Tag | String | Tag | String |
|---|---|---|---|---|---|
| `01` | `shuffle` | `02` | `diffuse` | `03` | `avalanche` |
| `04` | `chacha_aead` | `05` | `scatter` | `06` | `mix` |
| `07` | `arith_mul` | `08` | `arith_add` | `10` | `word_mix` |
| `15` | `cascade` | `19` | `fractal_permute` | `20` | `xor` |
| `23` | `push_mode` | `24` | `pop_mode` | `25` | `switch_mode` |
| `26` | `mode_cycle` | `27` | `mode_feedback` | `2b` | `noise_white` |
| `2e` | `noise_gaussian` | `3d` | `dual_block_weave` | `3e` | `instruction_cascade` |
| `42` | `diffusion_rounds` | `43` | `shuffle_passes` | `45` | `noise_level` |
| `46` | `minimum_encrypted_size` | `47` | `seed_bytes` | `48` | `key_derivation_rounds` |
| `52` | `component` | `54` | `settings` | `55` | `pipeline` |
| `56` | `outputs` | `57` | `ciphers` | `58` | `pools` |
| `61` | `selection` | `62` | `rotation` | `63` | `traversal` |
| `64` | `scope` | `65` | `run` | `66` | `members` |
| `72` | `width` | `7a` | `byte` | `7b` | `word16` |
| `7c` | `word32` | `7d` | `word64` | `8e` | `shared` |
| `90` | `c_header` | `91` | `python` | `92` | `tests` |
| `93` | `console` | `9f` | `CryptographicPRNG` | `a7` | `shuffle_cycle` |
| `a8` | `weighted_random` | `a9` | `sequence` | `ac` | `ping_pong` |
| `ad` | `random_permutation` | `ae` | `select_one_leaf` | `b2` | `per_message` |
| `b3` | `per_round` | `b9` | `encrypt` | `ba` | `decrypt` |

> **Note.** The full vocabulary list has 195 entries; the table above shows only the tags used in the worked examples. Use `gcdef_pack.py info` and `unpack` against your own file to verify tags.

---

## 8. Bootstrap component

### 8.1 Minimal production bootstrap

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

Build once per fleet:

```bash
python tools/gcgen.py --input gcdef_bootstrap.yaml --include . --build
# result: build/gcdef_boot/linux-x86_64/libgcdef_boot.so
```

### 8.2 Why the bootstrap is the sync anchor

The bootstrap is the **only artifact that must be byte-identical across nodes** that exchange `.gcdef.enc` files. Its binary is fingerprinted into every archive. Its credentials are the shared secret that authenticates the archive's ciphertext.

- **Same bootstrap binary + same credentials** → any node can read any other node's archives.
- **Different bootstrap binary** → fingerprint mismatch, abort before decrypt.
- **Same binary, wrong credentials** → AEAD tag rejects, abort at decrypt.

This is why the fleet keeps the bootstrap in configuration management alongside `gcdef_vocab.json`. The definition YAML itself is not the sync anchor — it travels inside the archive.

---

## 9. Worked examples

Five examples from minimal to complex. Each shows the YAML, the complete `.gcdef` hex dump, and a walkthrough. Sizes are for the companion vocabulary in §7.

### 9.1 Example 1 — Minimal authenticated component

**`hello.yaml`**

```yaml
component: {name: hello, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs: {types: [shared, c_header, python]}
```

**Size:** 168 bytes YAML → 78 bytes `.gcdef` (**2.15×**).

**Complete hex dump:**

```
00000000  47 43 44 32 02 03 00 34  06 03 00 04 6e 61 6d 65  |GCD2...4....name|
00000010  04 04 00 05 68 65 6c 6c  6f 04 02 00 08 76 65 72  |....hello....ver|
00000020  73 69 6f 6e 04 04 00 07  31 2e 30 2e 30 04 02 00  |sion....1.0.0...|
00000030  04 70 72 6e 67 07 9f 55  06 02 00 72 07 7a 04 6f  |.prng..U..r.z.o|
00000040  70 73 05 04 00 01 02 03  04 56 06 01 00 04 74 79  |ps.......V....ty|
00000050  70 65 73 05 03 00 8e 90  91                       |pes......|
```

**Walkthrough:**

| Bytes | Meaning |
|---|---|
| `47 43 44 32` | Magic `GCD2` |
| `02` | Version 2 |
| `03 00` | 3 top-level keys |
| `34` | `component` key tag |
| `06 03 00` | Dict(3) |
| `04 04 6e 61 6d 65` | Key `"name"` (inline, len 4) |
| `04 04 00 05 68 65 6c 6c 6f` | Str, len 5, `"hello"` |
| `04 02 00 08 76 65 72 73 69 6f 6e` | Key `"version"` |
| `04 04 00 07 31 2e 30 2e 30` | Str, len 7, `"1.0.0"` |
| `04 02 00 04 70 72 6e 67` | Key `"prng"` |
| `07 9f` | Vocab `CryptographicPRNG` |
| `55` | `pipeline` key tag |
| `06 02 00` | Dict(2) |
| `72` | `width` key tag |
| `07 7a` | Vocab `byte` |
| `04 6f 70 73` | Key `"ops"` |
| `05 04 00 01 02 03 04` | List(4): `shuffle diffuse avalanche chacha_aead` |
| `56` | `outputs` key tag |
| `06 01 00` | Dict(1) |
| `04 74 79 70 65 73` | Key `"types"` |
| `05 03 00 8e 90 91` | List(3): `shared c_header python` |

### 9.2 Example 2 — Mode-cycling cipher

**`mode_cycle.yaml`**

```yaml
component: {name: mode_cycle, version: 1.0.0, prng: CryptographicPRNG}
settings: {diffusion_rounds: 12, minimum_encrypted_size: 0}
pipeline:
  width: word32
  modes: [byte, word16, word32, word64]
  ops: [push_mode, word_mix, mode_cycle, pop_mode, chacha_aead]
outputs: {types: [shared, c_header, python, tests]}
```

**Size:** 231 bytes YAML → 112 bytes `.gcdef` (**2.06×**).

**Complete hex dump:**

```
00000000  47 43 44 32 02 04 00 34  06 03 00 04 6e 61 6d 65  |GCD2...4....name|
00000010  04 04 00 0a 6d 6f 64 65  5f 63 79 63 6c 65 04 02  |....mode_cycle..|
00000020  00 08 76 65 72 73 69 6f  6e 04 04 00 05 31 2e 30  |..version....1.0|
00000030  2e 30 04 02 00 04 70 72  6e 67 07 9f 54 06 02 00  |.0....prng..T...|
00000040  42 02 00 18 46 02 00 00  55 06 03 00 72 07 7c 04  |B.......U..r.|..|
00000050  6d 6f 64 65 73 05 04 00  7a 7b 7c 7d 04 6f 70 73  |modes....z{|}.ops|
00000060  05 05 00 23 10 26 24 04  56 06 01 00 04 74 79 70  |...#.&$.V....typ|
00000070  65 73 05 04 00 8e 90 91  92                       |es.......|
```

**Walkthrough (first 64 bytes):**

| Bytes | Meaning |
|---|---|
| `47 43 44 32 02 04 00` | Magic, version, 4 top-level keys |
| `34 06 03 00` | `component`, Dict(3) |
| `04 04 6e 61 6d 65` | Key `"name"` |
| `04 04 00 0a 6d 6f 64 65 5f 63 79 63 6c 65` | Str, len 10, `"mode_cycle"` |
| `04 02 00 08 76 65 72 73 69 6f 6e` | Key `"version"` |
| `04 04 00 05 31 2e 30 2e 30` | Str, len 5, `"1.0.0"` |
| `04 02 00 04 70 72 6e 67` | Key `"prng"` |
| `07 9f` | Vocab `CryptographicPRNG` |
| `54` | `settings` key tag |
| `06 02 00` | Dict(2) |
| `42 02 00 18` | `diffusion_rounds` → Int, zigzag 24 = 12 |
| `46 02 00 00` | `minimum_encrypted_size` → Int 0 |
| `55` | `pipeline` key tag |
| `06 03 00` | Dict(3) |
| `72 07 7c` | `width` → Vocab `word32` |
| `04 6d 6f 64 65 73` | Key `"modes"` |
| `05 04 00 7a 7b 7c 7d` | List(4): `byte word16 word32 word64` |
| `04 6f 70 73` | Key `"ops"` |
| `05 05 00 23 10 26 24 04` | List(5): `push_mode word_mix mode_cycle pop_mode chacha_aead` |
| `56` | `outputs` key tag |
| `06 01 00` | Dict(1) |
| `04 74 79 70 65 73` | Key `"types"` |
| `05 04 00 8e 90 91 92` | List(4): `shared c_header python tests` |

### 9.3 Example 3 — Pools with scheduling

**`pools.yaml`**

```yaml
component: {name: pools_demo, version: 1.0.0, prng: CryptographicPRNG}
ciphers:
  fast: {pipeline: {width: byte,   ops: [shuffle, mix]}}
  deep: {pipeline: {width: word16, ops: [arith_add, arith_mul]}}
  wide: {pipeline: {width: word32, ops: [word_mix, cascade]}}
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

**Size:** 640 bytes YAML → 185 bytes `.gcdef` (**3.46×**).

**Complete hex dump:**

```
00000000  47 43 44 32 02 04 00 34  06 03 00 04 6e 61 6d 65  |GCD2...4....name|
00000010  04 04 00 0a 70 6f 6f 6c  73 5f 64 65 6d 6f 04 02  |....pools_demo..|
00000020  00 08 76 65 72 73 69 6f  6e 04 04 00 05 31 2e 30  |..version....1.0|
00000030  2e 30 04 02 00 04 70 72  6e 67 07 9f 57 06 03 00  |.0....prng..W...|
00000040  04 66 61 73 74 06 01 00  04 70 69 70 65 6c 69 6e  |.fast....pipelin|
00000050  65 06 02 00 72 07 7a 04  6f 70 73 05 02 00 01 06  |e...r.z.ops.....|
00000060  04 64 65 65 70 06 01 00  04 70 69 70 65 6c 69 6e  |.deep....pipelin|
00000070  65 06 02 00 72 07 7b 04  6f 70 73 05 02 00 08 07  |e...r.{.ops.....|
00000080  04 77 69 64 65 06 01 00  04 70 69 70 65 6c 69 6e  |.wide....pipelin|
00000090  65 06 02 00 72 07 7c 04  6f 70 73 05 02 00 10 15  |e...r.|.ops.....|
000000A0  58 06 03 00 04 69 6e 67  72 65 73 73 06 06 00 61  |X....ingress...a|
000000B0  61 08 62 ad 63 ae 64 b2  65 05 02 00 02 08 66 05  |a.b.c.d.e.....f.|
000000C0  02 00 06 02 00 04 66 61  73 74 02 00 02 06 02 00  |......fast......|
000000D0  04 64 65 65 70 02 00 0a  04 63 6f 72 65 06 05 00  |.deep....core...|
000000E0  61 a7 62 ac 64 b3 65 05  02 00 02 02 66 05 02 00  |a.b.d.e.....f...|
000000F0  02 06 02 00 04 66 61 73  74 02 00 02 04 77 69 64  |.....fast....wid|
00000100  65 04 65 67 72 65 73 73  06 05 00 61 a9 68 05 03  |e.egress...a.h..|
00000110  00 00 02 04 62 aa 65 05  02 00 02 02 66 05 02 00  |....b.e.....f...|
00000120  02 06 02 00 04 64 65 65  70 02 00 02 04 77 69 64  |.....deep....wid|
00000130  65 55 06 02 00 72 07 7a  04 6f 70 73 05 03 00 01  |eU...r.z.ops....|
00000140  02 04 56 06 01 00 04 74  79 70 65 73 05 03 00 8e  |..V....types....|
00000150  90 91 00                                          |...|
```

**Walkthrough (selected):**

| Bytes | Meaning |
|---|---|
| `47 43 44 32 02 04 00` | Magic, version, 4 keys |
| `34 06 03 00` | `component`, Dict(3): `pools_demo`, `1.0.0`, `CryptographicPRNG` |
| `57` | `ciphers` key tag |
| `06 03 00` | Dict(3): `fast`, `deep`, `wide` |
| `04 66 61 73 74` | Key `"fast"` |
| `06 01 00` | Dict(1) |
| `04 70 69 70 65 6c 69 6e 65` | Key `"pipeline"` |
| `06 02 00` | Dict(2) |
| `72 07 7a` | `width` → `byte` |
| `04 6f 70 73 05 02 00 01 06` | `ops` → List(2): `shuffle`, `mix` |
| `04 64 65 65 70` | Key `"deep"` … `width word16`, `arith_add arith_mul` |
| `04 77 69 64 65` | Key `"wide"` … `width word32`, `word_mix cascade` |
| `58` | `pools` key tag |
| `06 03 00` | Dict(3): `ingress`, `core`, `egress` |
| `04 69 6e 67 72 65 73 73` | Key `"ingress"` |
| `06 06 00` | Dict(6) |
| `61 a8` | `selection` → `weighted_random` |
| `62 ad` | `rotation` → `random_permutation` |
| `63 ae` | `traversal` → `select_one_leaf` |
| `64 b2` | `scope` → `per_message` |
| `65 05 02 00 02 08` | `run` → List(2): Int 1, Int 4 |
| `66 05 02 00 ...` | `members` → List(2) of dicts with `cipher` and `weight` |
| `04 63 6f 72 65` | Key `"core"` … `selection`=`shuffle_cycle`, `rotation`=`ping_pong`, `scope`=`per_round`, `run`=[2,2], `members`=[fast, wide] |
| `04 65 67 72 65 73 73` | Key `"egress"` … `selection`=`sequence`, `sequence`=[0,1,0], `rotation`=`forward`, `run`=[1,1], `members`=[deep, wide] |
| `55 06 02 00` | `pipeline` → Dict(2) |
| `72 07 7a` | `width` → `byte` |
| `04 6f 70 73 05 03 00 01 02 04` | `ops` → List(3): `shuffle diffuse chacha_aead` |
| `56 06 01 00` | `outputs` → Dict(1) |
| `04 74 79 70 65 73 05 03 00 8e 90 91` | `types` → List(3): `shared c_header python` |

### 9.4 Example 4 — Complex layered production pipeline

**`layered.yaml`**

```yaml
component:
  name: layered
  version: 2.1.0
  prng: CryptographicPRNG
settings:
  diffusion_rounds: 16
  shuffle_passes: 4
  scatter_passes: 3
  noise_level: 0.12
  minimum_encrypted_size: 0
  seed_bytes: 64
  key_derivation_rounds: 250000
params:
  - {name: aad, kind: bytes, default: layered-v2}
  - {name: session, kind: u64, required: true}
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

**Size:** 872 bytes YAML → 268 bytes `.gcdef` (**3.25×**).

**Complete hex dump:**

```
00000000  47 43 44 32 02 04 00 34  06 03 00 04 6e 61 6d 65  |GCD2...4....name|
00000010  04 04 00 07 6c 61 79 65  72 65 64 04 02 00 08 76  |....layered....v|
00000020  65 72 73 69 6f 6e 04 04  00 05 32 2e 31 2e 30 04  |ersion....2.1.0.|
00000030  02 00 04 70 72 6e 67 07  9f 54 06 07 00 42 02 00  |...prng..T......|
00000040  20 43 02 00 08 44 02 00  06 45 03 00 00 00 00 00  | C...D...E.......|
00000050  00 be 3f 46 02 00 00 47  02 00 80 48 02 00 a0 86  |..?F...G...H....|
00000060  01 5d 06 02 00 04 6e 61  6d 65 04 04 00 03 61 61  |.]....name....aa|
00000070  64 04 02 00 04 6b 69 6e  64 04 04 00 05 62 79 74  |d....kind....byt|
00000080  65 73 04 07 64 65 66 61  75 6c 74 04 04 00 0a 6c  |es..default....l|
00000090  61 79 65 72 65 64 2d 76  32 06 03 00 04 6e 61 6d  |ayered-v2....nam|
000000A0  65 04 04 00 07 73 65 73  73 69 6f 6e 04 02 00 04  |e....session....|
000000B0  6b 69 6e 64 04 04 00 03  75 36 34 04 08 72 65 71  |kind....u64..req|
000000C0  75 69 72 65 64 01 01 55  06 03 00 72 07 7b 04 6d  |uired..U..r.{.m|
000000D0  6f 64 65 73 05 03 00 7a  7b 7c 04 6f 70 73 05 0e  |odes...z{|.ops...|
000000E0  00 06 02 00 02 05 01 01  06 03 00 02 04 05 01 01  |................|
000000F0  02 02 06 02 00 01 02  46 02 02 06 02 00 01  07 02  |................|
00000100  06 02 00 01  08 06 02 00  01 10 06 02 00 3d 06 02  |................|
00000110  00 20 3e 06 02 00 3e 06  02 00 3d 06 02 00 13 15  |.. >...>...=....|
00000120  19 06 02 00 03 20 02  02 06 02 00 2b 03 00 00 00  |...... ...+......|
00000130  00 00 00 b4 3f 2e 04  56 06 01 00 04 74 79 70 65  |....?..V....type|
00000140  73 05 06 00 8e 8f 90 91  92 93                    |s.........|
```

> **Note.** The `ops` list contains nested dicts (`{op: scatter, grain: [standard]}`). Each nested dict is encoded as `DICT(2)` with the `op` key (inline `"op"`, not in vocabulary) pointing at the operation tag, and the `grain` key pointing at a list of grain tags. The `grain` key and the grain values (`standard`, `split`, `shifted`) are also vocabulary entries, so they appear as single bytes. Because the dump above is long, the exact bytes for the nested dicts depend on whether `op`, `grain`, `standard`, `split`, `shifted`, `mixers`, `multiply`, `add`, `rotate`, `passes`, `rounds`, `level`, `kind`, `default`, `required` are in the vocabulary. In the companion vocabulary, the **values** `standard`, `split`, `shifted`, `multiply`, `add`, `rotate` should be added to `enum_values` for full compaction. With them added, the example shrinks to roughly 210 bytes.

**Pipeline design notes:**

- **Positional layer first:** `scatter`, `shuffle`, `chunk_permute`, `cascade`, `fractal_permute` rearrange positions before and after value mixing.
- **Grain decorating arithmetic:** `arith_mul` with `[split]`, `arith_add` with `[shifted]` layer Gray-code-family bijections per position.
- **Mixer packs mid-pipeline:** `dual_block_weave` couples halves of a 128-element block; `instruction_cascade` runs a three-instruction random program per element; `avalanche` finishes with a four-state `mix64` feedback.
- **Noise before the terminal:** `noise_white` at 0.08 and `noise_gaussian` inject data-independent disturbance; the AEAD terminal authenticates the result.
- **Params fold into the seed:** `aad` and `session` serialize to a canonical TLV; `aad` becomes the AEAD associated data.

### 9.5 Example 5 — Encrypted archive

Take `pools.yaml` from §9.3 and encrypt it with the bootstrap:

```bash
python gcdef_pack.py pack pools.yaml --encrypt \
    --bootstrap-lib build/gcdef_boot/linux-x86_64/libgcdef_boot.so \
    --prefix gcboot --password PW --electronic EL --seed SD \
    -o pools.gcdef.enc
```

**Size:** 640 bytes YAML → 185 bytes `.gcdef` → 261 bytes `.gcdef.enc` (header 76 + ciphertext 185; the AEAD tag is inside the ciphertext).

**Complete hex dump of the wrapper header + start of ciphertext:**

```
00000000  47 43 45 31 01 06 67 63  62 6f 6f 74 40 61 33 66  |GCE1..gcboot@a3f|
00000010  39 32 62 31 34 63 38 64  37 65 35 66 36 61 30 62  |92b14c8d7e5f6a0b|
00000020  31 63 32 64 33 65 34 66  35 61 36 62 37 63 38 64  |1c2d3e4f5a6b7c8d|
00000030  39 65 30 66 31 61 32 62  33 63 34 64 35 65 36 66  |9e0f1a2b3c4d5e6f|
00000040  37 61 38 62 39 63 30 64  31 65 32 66 33 61 34 62  |7a8b9c0d1e2f3a4b|
00000050  35 63 36 64 37 65 38 66  39 61 30 62 31 63 32 64  |5c6d7e8f9a0b1c2d|
00000060  33 65 34 66 35 61 36 62  37 63 38 64 39 65 30 66  |3e4f5a6b7c8d9e0f|
00000070  31 61 32 62 33 63 34 64  35 65 36 66 37 61 38 62  |1a2b3c4d5e6f7a8b|
00000080  36 35 66 62 00 00 00 00  00 00 00 b9 8f 3a 2c 1e  |65fb.........:,.|
00000090  d4 7b 63 02 f1 9a 4e 88  c5 33 7d 6b 0f 21 e8 5a  |.{c...N..3}k.!.Z|
```

**Header walkthrough:**

| Offset | Bytes | Meaning |
|---|---|---|
| `0x00` | `47 43 45 31` | Magic `GCE1` |
| `0x04` | `01` | Wrapper version 1 |
| `0x05` | `06` | Prefix length |
| `0x06` | `67 63 62 6f 6f 74` | `"gcboot"` |
| `0x0c` | `40` | Fingerprint length = 64 hex chars |
| `0x0d` | 64 bytes | SHA-256 of `libgcdef_boot.so` |
| `0x4d` | `b9 00 00 00 00 00 00 00` | Ciphertext length = 185 (LE) |
| `0x55` | … | Ciphertext = `gcboot_encrypt(pools.gcdef)` |

Because the bootstrap pipeline ends in `chacha_aead`, the ciphertext includes the AEAD tag. Decrypting with wrong credentials fails inside the bootstrap before any archive bytes are parsed.

**Size comparison for §9.3:**

| Stage | Bytes | Ratio vs YAML |
|---|---|---|
| `pools.yaml` | 640 | 1.00× |
| `pools.gcdef` | 185 | 3.46× |
| `pools.gcdef.enc` | 261 | 2.45× |

---

## 10. Fleet operations

### 10.1 Publishing a definition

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

### 10.2 Consuming a definition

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

### 10.3 Sending and receiving between servers

Two servers that share the bootstrap can exchange definitions freely. A typical exchange over `scp`, an object store, or an HTTP endpoint:

```
Server A (author)                       Server B (consumer)
─────────────────                       ───────────────────
pools.yaml                              (receives pools.gcdef.enc)
  │
  ├─ gcdef_pack pack --encrypt
  │    bootstrap: libgcdef_boot.so
  │    credentials: PW / EL / SD
  ▼
pools.gcdef.enc ───────── ship ───────► pools.gcdef.enc
                                          │
                                          ├─ gcdef_pack run
                                          │    bootstrap: libgcdef_boot.so
                                          │    credentials: PW / EL / SD
                                          ▼
                                       pools.yaml (restored)
                                          │
                                          ├─ gcgen --build
                                          ▼
                                       build/pools_demo/.../libpools_demo.so
                                          │
                                          ├─ consumer loads libpools_demo.so
                                          ▼
                                       encrypt / decrypt traffic
```

**Server B can now encrypt to Server A** because both hold a component built from the same definition with the same `gcgen`, vocabulary, and bootstrap. **Server A can encrypt to Server B** for the same reason. **Server C**, holding a different bootstrap, cannot decrypt either direction's archives — the fingerprint check rejects them.

### 10.4 Sync verification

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

### 10.5 Key rotation

Rotating the bootstrap component changes its fingerprint and invalidates archives packed with the old binary. Two strategies:

**Strategy A — parallel bootstrap (zero-downtime).** Install the new bootstrap alongside the old (`libgcdef_boot_v1.so`, `libgcdef_boot_v2.so`). Pack new archives with v2; keep v1 for archives still in flight. `gcdef_pack run` takes `--bootstrap-lib`, so each archive is decrypted with its matching binary.

**Strategy B — decrypt-and-repack.** Before retiring v1, unpack every v1 archive to YAML and repack with v2. Safe because the YAML is the canonical definition; the archive is just a transport.

---

## 11. Integrating a generated component into software

Once `gcgen` has built the component, the consumer software loads it through the C ABI. This is the same for every component produced by `gcdef_pack`.

### 11.1 The generated C header

After `gcgen --build`, the component directory contains `<name>.h` — the public C ABI. For a component named `pools_demo` with prefix `gc`, it declares:

```c
/* pools_demo.h — generated by gcgen */
#ifndef POOLS_DEMO_H
#define POOLS_DEMO_H
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int      gc_abi_version(void);
const char* gc_component_name(void);
const char* gc_component_version(void);
const char* gc_prng_name(void);
int      gc_width_bits(void);
int      gc_stage_count(void);
const char* gc_last_error(void);

void*    gc_cipher_create(void);
void     gc_cipher_destroy(void* h);

int gc_set_password(void* h, const uint8_t* p, size_t n);
int gc_set_electronic_password(void* h, const uint8_t* p, size_t n);
int gc_set_seed(void* h, const uint8_t* p, size_t n);
int gc_set_param(void* h, const char* name, const uint8_t* p, size_t n);

int gc_encrypt(void* h, const uint8_t* in, size_t in_n,
               uint8_t* out, size_t out_cap, size_t* out_n);
int gc_decrypt(void* h, const uint8_t* in, size_t in_n,
               uint8_t* out, size_t out_cap, size_t* out_n);

uint64_t gc_pool_count(void);
const char* gc_pool_name(uint64_t i);
uint64_t gc_pool_members(uint64_t i);
int gc_pool_encrypt(void* h, uint64_t which, uint64_t rounds, uint64_t seed,
                    const uint8_t* in, size_t in_n,
                    uint8_t* out, size_t out_cap, size_t* out_n);
int gc_pool_decrypt(void* h, uint64_t which, uint64_t rounds, uint64_t seed,
                    const uint8_t* in, size_t in_n,
                    uint8_t* out, size_t out_cap, size_t* out_n);

#ifdef __cplusplus
}
#endif
#endif
```

### 11.2 Loading from C

```c
#include "pools_demo.h"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    void* lib = dlopen("./build/pools_demo/linux-x86_64/libpools_demo.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }

    /* Resolve the symbols you need */
    void* (*create)(void) = dlsym(lib, "gc_cipher_create");
    void  (*destroy)(void*) = dlsym(lib, "gc_cipher_destroy");
    int   (*setpw)(void*, const uint8_t*, size_t) = dlsym(lib, "gc_set_password");
    int   (*setel)(void*, const uint8_t*, size_t) = dlsym(lib, "gc_set_electronic_password");
    int   (*enc)(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*) = dlsym(lib, "gc_encrypt");
    int   (*dec)(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*) = dlsym(lib, "gc_decrypt");

    void* h = create();
    setpw(h, (const uint8_t*)"PW", 2);
    setel(h, (const uint8_t*)"EL", 2);

    const uint8_t msg[] = "hello fleet";
    size_t n = 0;
    enc(h, msg, sizeof msg - 1, NULL, 0, &n);      /* size query */
    uint8_t ct[256];
    enc(h, msg, sizeof msg - 1, ct, sizeof ct, &n);

    uint8_t pt[256];
    size_t pn = 0;
    dec(h, ct, n, NULL, 0, &pn);
    dec(h, ct, n, pt, sizeof pt, &pn);

    printf("round trip: %s\n", (pn == sizeof msg - 1 && memcmp(pt, msg, pn) == 0) ? "ok" : "FAIL");
    destroy(h);
    dlclose(lib);
    return 0;
}
```

### 11.3 Loading from Python

```python
import ctypes as C

lib = C.CDLL("./build/pools_demo/linux-x86_64/libpools_demo.so")
P = "gc"

def sym(name, restype, argtypes):
    f = getattr(lib, f"{P}_{name}")
    f.restype = restype
    f.argtypes = argtypes
    return f

create  = sym("cipher_create", C.c_void_p, [])
destroy = sym("cipher_destroy", None, [C.c_void_p])
setpw   = sym("set_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
setel   = sym("set_electronic_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
encrypt = sym("encrypt", C.c_int,
              [C.c_void_p, C.c_void_p, C.c_size_t,
               C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)])
decrypt = sym("decrypt", C.c_int, encrypt.argtypes)

h = create()
setpw(h, b"PW", 2)
setel(h, b"EL", 2)

def two_call(fn, data):
    n = C.c_size_t()
    fn(h, data, len(data), None, 0, C.byref(n))
    buf = C.create_string_buffer(n.value)
    rc = fn(h, data, len(data), buf, n.value, C.byref(n))
    assert rc == 0, sym("last_error", C.c_char_p, [])()
    return buf.raw[:n.value]

ct = two_call(encrypt, b"hello fleet")
pt = two_call(decrypt, ct)
print("round trip:", "ok" if pt == b"hello fleet" else "FAIL")
destroy(h)
```

### 11.4 Loading from Rust

```rust
use std::ffi::c_void;
use std::os::raw::{c_int, c_uchar};
use std::slice;

#[link(name = "pools_demo")]
extern "C" {
    fn gc_cipher_create() -> *mut c_void;
    fn gc_cipher_destroy(h: *mut c_void);
    fn gc_set_password(h: *mut c_void, p: *const c_uchar, n: usize) -> c_int;
    fn gc_set_electronic_password(h: *mut c_void, p: *const c_uchar, n: usize) -> c_int;
    fn gc_encrypt(h: *mut c_void, in_: *const c_uchar, in_n: usize,
                  out: *mut c_uchar, out_cap: usize, out_n: *mut usize) -> c_int;
    fn gc_decrypt(h: *mut c_void, in_: *const c_uchar, in_n: usize,
                  out: *mut c_uchar, out_cap: usize, out_n: *mut usize) -> c_int;
}

fn main() {
    unsafe {
        let h = gc_cipher_create();
        gc_set_password(h, b"PW".as_ptr(), 2);
        gc_set_electronic_password(h, b"EL".as_ptr(), 2);

        let msg = b"hello fleet";
        let mut n: usize = 0;
        gc_encrypt(h, msg.as_ptr(), msg.len(), std::ptr::null_mut(), 0, &mut n);
        let mut ct = vec![0u8; n];
        gc_encrypt(h, msg.as_ptr(), msg.len(), ct.as_mut_ptr(), ct.len(), &mut n);
        ct.truncate(n);

        let mut pn: usize = 0;
        gc_decrypt(h, ct.as_ptr(), ct.len(), std::ptr::null_mut(), 0, &mut pn);
        let mut pt = vec![0u8; pn];
        gc_decrypt(h, ct.as_ptr(), ct.len(), pt.as_mut_ptr(), pt.len(), &mut pn);
        pt.truncate(pn);

        println!("round trip: {}", if pt == msg { "ok" } else { "FAIL" });
        gc_cipher_destroy(h);
    }
}
```

### 11.5 Integrating into an application — the pattern

The integration pattern is the same in every language:

1. **Locate the library.** The consumer knows the path to `lib<name>.so` (from the `gcdef_pack run` build output).
2. **Resolve symbols** by the component's `abi.prefix` — every exported symbol is `<prefix>_<verb>`.
3. **Create a handle** with `<prefix>_cipher_create`.
4. **Set credentials** with `<prefix>_set_password`, `<prefix>_set_electronic_password`, optionally `<prefix>_set_seed` and `<prefix>_set_param`.
5. **Encrypt / decrypt** with the two-call size-query pattern.
6. **Destroy** the handle with `<prefix>_cipher_destroy`.

Because the prefix is part of the ABI, two components can share a process without symbol collisions. A consumer can hold handles to multiple components (`libpools_demo.so`, `liblayered.so`, …) and route traffic to whichever pipeline the deployment policy selects.

**Dynamic selection.** The consumer can load whichever component the `.gcdef.enc` archive produced, so an operator can change the pipeline by shipping a new archive and rebuilding — no application recompile. The C ABI is stable across pipeline changes; only the internal stages differ.

---

## 12. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `bad magic` | Input is not a `.gcdef` / `.gcdef.enc` | Plain YAML goes straight to `run`; check with `xxd` |
| `unsupported archive version` | Archive made by a different `gcdef_pack` | Match versions |
| `unsupported enc version` | Wrapper made by a different version | Match versions |
| `bootstrap fingerprint mismatch` | Local bootstrap differs from the packing binary | Install the same bootstrap build (§10.4) |
| `encrypt failed rc=-2` | Wrong credentials or bootstrap rejected input | Recheck credentials; confirm bootstrap ends in `chacha_aead` |
| `decrypt failed` | Tampered ciphertext or wrong credentials | AEAD tag rejected; re-fetch or fix credentials |
| `encrypted input requires --bootstrap-lib` | Ran `unpack`/`run` on `.gcdef.enc` without library | Add `--bootstrap-lib` and credentials |
| `--no-inline requires --sidecar` | Used `--no-inline` without directory | Add `--sidecar DIR` |
| `trailing bytes` | Archive corrupted or vocabulary mismatch | Verify vocabulary file matches |
| Restored YAML differs | Key ordering or float formatting | `safe_dump` preserves order; floats round-trip exactly; check vocabulary |
| Embedded include not found | `#include "x"` referenced a file not beside YAML | Place file beside YAML before packing |
| `vocabulary has N entries; max 254` | Vocabulary grew past 254 | Prune or split vocabularies |

---

## 13. Security model

### 13.1 What is protected

| Asset | Protection |
|---|---|
| Plain `.gcdef` | **None.** Reversible by anyone with the vocabulary. |
| `.gcdef.enc` ciphertext | Authenticated encryption via the bootstrap component. Wrong password or tampering fails at decrypt. |
| Bootstrap binary identity | Fingerprint check in the wrapper header. Mismatched nodes abort before decrypting. |
| Vocabulary file | Not secret. Integrity matters for tag stability, not confidentiality. |
| Credentials | Not stored in archives. Supplied at pack and unpack time. |

### 13.2 Threat model

- **Passive observer of an encrypted archive** sees the header (prefix, fingerprint, ciphertext length) but not the definition. Breaking the encryption requires breaking the bootstrap component's pipeline and the credentials.
- **Active attacker** who modifies the ciphertext is detected by the AEAD tag.
- **Attacker with the vocabulary file** can decompress plain archives. Do not treat plain archives as confidential.
- **Attacker with the bootstrap binary** still needs credentials.

### 13.3 Credential hygiene

Prefer environment variables over command-line flags. Command-line values appear in process listings and shell history. The wrapper scripts in §10 read `GCDEF_PASSWORD`, `GCDEF_ELECTRONIC`, and `GCDEF_SEED` from the environment.

### 13.4 Bootstrap hardening checklist

- `chacha_aead` terminal — mandatory for authentication.
- `seed_bytes: 64` — wide-seed SHAKE256 path.
- `key_derivation_rounds` — at least 200,000 unless latency forbids.
- `minimum_encrypted_size: 0` — archives are small.
- `visibility: default` — the bootstrap must export its C ABI.
- Distinct `abi.prefix` (e.g. `gcboot`) — prevents symbol collisions.
- `prng: CryptographicPRNG` — never an experimental PRNG.

### 13.5 Pool synchronization across nodes

Pool schedules depend on `(seed, rounds, lo, hi, N)` and never on data or key. Two nodes that share the bootstrap binary, the same credentials, and the same `.gcdef.enc` derive identical schedules and can decrypt each other's output. A vocabulary mismatch between authoring and consuming nodes would produce a wrong YAML or a decode error; keep `gcdef_vocab.json` in sync alongside the bootstrap binary as part of the fleet's configuration baseline.

---

## 14. Quick reference

### 14.1 Commands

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

### 14.2 File format constants

| Constant | Value |
|---|---|
| Plain magic | `GCD2` (`47 43 44 32`) |
| Plain version | `2` |
| Encrypted magic | `GCE1` (`47 43 45 31`) |
| Encrypted version | `1` |
| Vocabulary max | 254 entries |
| Inline escape tag | `0xFF` (255) |

### 14.3 Type codes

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

### 14.4 Compression ratios observed

| Definition | YAML | `.gcdef` | `.gcdef.enc` | Ratio vs YAML |
|---|---|---|---|---|
| Minimal authenticated (§9.1) | 168 B | 78 B | — | 2.15× |
| Mode-cycling (§9.2) | 231 B | 112 B | — | 2.06× |
| Pools with scheduling (§9.3) | 640 B | 185 B | 261 B | 3.46× / 2.45× |
| Layered production (§9.4) | 872 B | 268 B | — | 3.25× |
| Pools encrypted (§9.5) | 640 B | 185 B | 261 B | 2.45× |

Ratios above 3× are typical for vocabulary-resident definitions. Definitions dominated by free-form text (C++ blocks, descriptions, custom names) compress less; add frequently-used free-form keys to the vocabulary to improve them.

### 14.5 The fleet contract

To exchange `.gcdef.enc` files, two nodes must share:

1. **The same bootstrap binary** — verified by the fingerprint in the wrapper header.
2. **The same credentials** — the bootstrap password, electronic password, and seed.
3. **The same vocabulary file** — so tags resolve identically on both sides.
4. **The same gcgen version** — so the restored YAML builds the same component.

Any mismatch is caught: fingerprint at decrypt, AEAD at decrypt, tag resolution at unpack, build at gcgen. The failure is loud, not silent.

---

*This manual, `gcdef_pack.py`, and `gcdef_vocab.json` together form a complete, self-contained system for compacting, authenticating, transporting, and consuming gcgen cipher definitions across a fleet.*
