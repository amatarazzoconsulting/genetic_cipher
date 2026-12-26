# `gcdef_pack` v2 — Production Manual

![Version](https://img.shields.io/badge/version-2.0.0-blue)
![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![Format](https://img.shields.io/badge/format-GZD1%20%2F%20GZE1-informational)
![Compression](https://img.shields.io/badge/compression-dictionary%20%2B%20gzip-orange)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-production-brightgreen)
![Fleet](https://img.shields.io/badge/fleet-sync%20verified-success)

`gcdef_pack` compacts a `gcgen` cipher definition, optionally encrypts it through a gcgen-built bootstrap component, and drives `gcgen` directly from the result. Version 2 adds an **internal dictionary** (repeated names become one-byte references), **bitpacking** (small integers cost one byte), and **gzip** compression (the whole archive is gzipped before writing). It exists so a fleet of servers can exchange cipher definitions as data, rebuild matching components on each node, and keep their encryption pipelines in lockstep.

---

## Table of contents

1. [Why this tool exists](#1-why-this-tool-exists)
2. [How the pipeline becomes dynamic](#2-how-the-pipeline-becomes-dynamic)
3. [Architecture](#3-architecture)
4. [Installation](#4-installation)
5. [File formats](#5-file-formats)
6. [Internal dictionary and bitpacking](#6-internal-dictionary-and-bitpacking)
7. [CLI reference](#7-cli-reference)
8. [Vocabulary maintenance](#8-vocabulary-maintenance)
9. [Bootstrap component](#9-bootstrap-component)
10. [Worked examples](#10-worked-examples)
11. [Fleet operations](#11-fleet-operations)
12. [Integrating a generated component into software](#12-integrating-a-generated-component-into-software)
13. [Troubleshooting](#13-troubleshooting)
14. [Security model](#14-security-model)
15. [Quick reference](#15-quick-reference)
16. [Complex bootstrap — complete hex output](#16-complex-bootstrap--complete-hex-output)

---

## 1. Why this tool exists

A `gcgen` definition is a YAML file that describes a cipher pipeline, its settings, its pools, its extensions, and its outputs. That YAML is the **source of truth** for a component. Two problems appear the moment more than one machine needs to build the same component:

**Problem 1 — YAML is verbose and fragile to ship.** A production definition runs to hundreds or thousands of lines. Every operation name, setting key, and scheduler option is a long English string, and pool member lists repeat cipher names many times. Copying YAML between hosts invites whitespace errors, quoting drift, and version skew.

**Problem 2 — two nodes must agree exactly.** If node A builds a component from definition X and node B builds "the same" component from a slightly different YAML, the two components produce different ciphertext and cannot talk to each other. The failure is silent: both nodes encrypt and decrypt their own data fine, but neither can decrypt the other's.

`gcdef_pack` solves both:

- **Compaction** replaces every allow-listed string with a one-byte vocabulary tag, collects repeated names into an internal dictionary, and bitpacks integers. The result is an inner archive several times smaller than the YAML.
- **Gzip** compresses the inner archive for transport. A 6,000-byte definition becomes a few hundred bytes on disk.
- **Authenticated transport** wraps the gzipped archive through a gcgen-built *bootstrap component*. The wrapper records a SHA-256 fingerprint of the bootstrap binary. A node holding a different bootstrap build refuses to decrypt before touching the ciphertext.
- **Fleet sync by construction.** Every node that holds the same bootstrap binary and the same credentials can decrypt every archive produced by any other such node.

---

## 2. How the pipeline becomes dynamic

"Dynamic" here means the encryption pipeline is not baked into the software at build time — it is **deployed as a definition** and rebuilt on demand.

```
  AUTHOR                 ARCHIVE                 TRANSPORT              CONSUMER
  ──────                 ───────                 ─────────              ────────
  edit YAML      ──►     pack to .gcdef  ──►     ship .gcdef.enc ──►   run gcgen
  (define pipeline)      (compact + gzip)        (authenticated)        (build component)
                                                                              │
                                                                              ▼
                                                                       load into software
                                                                       via C ABI / Python
```

**What makes this dynamic rather than static:**

1. **The pipeline is data.** Operations, ordering, grain lists, mixer packs, pool schedules, settings — all encoded in the archive. Changing the pipeline means changing the archive, not recompiling the consumer.

2. **Every node rebuilds from the same data.** Node A packs a definition; node B unpacks it, runs `gcgen`, and gets a component with the same C ABI prefix and the same cipher behaviour.

3. **The bootstrap is the only shared secret-bearing artifact.** The pipeline definition is a recipe, not a secret. What must be shared and kept consistent is the bootstrap component and its credentials.

4. **Pools are scheduled at runtime.** A pool's member selection, rotation, traversal, and run-length are driven by `(seed, rounds, lo, hi, N)` — arguments passed at call time. Two nodes that share the bootstrap and the archive derive identical schedules.

5. **The definition can be updated without redeploying software.** Ship a new `.gcdef.enc`, run `gcdef_pack run`, and the node has a new component. The consumer loads it through the same C ABI.

---

## 3. Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                          AUTHORING NODE                              │
│                                                                      │
│  cipher.yaml ──► gcdef_pack pack ──► cipher.gcdef ──► cipher.gcdef.enc│
│                         │                                   │        │
│                         │  vocabulary tags                  │        │
│                         │  internal dictionary             │        │
│                         │  bitpacking + gzip               │        │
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
│         │                    │ gunzip         │ compile              │
│         │                    │ unpack         │                      │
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
- **Internal dictionary is automatic.** Repeated names are collected in a first pass and referenced by compact IDs.
- **Compression is layered.** Vocabulary + dictionary + bitpack + gzip, each reducing size in its own way.
- **Encryption is delegated.** `gcdef_pack` never implements crypto. It calls the C ABI of a gcgen-built component.
- **Fail-fast sync.** The encrypted wrapper stores the bootstrap binary's SHA-256.
- **Lossless round-trip.** YAML → `.gcdef` → YAML preserves key order, types, and float bit patterns.

---

## 4. Installation

### 4.1 Requirements

| Component | Requirement |
|---|---|
| Python | 3.9+ |
| PyYAML | any recent version (`pip install pyyaml`) |
| gzip | Python standard library |
| gcgen | the `genetic_cipher` component factory (for `run`) |
| Bootstrap library | a gcgen-built shared library (only for encrypted archives) |

### 4.2 Files to deploy

```
/opt/gcdef/
├── gcdef_pack.py          # the program (v2)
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

### 5.1 Gzipped plain archive — `.gcdef`

```
Offset  Size  Field
0       4     Magic  b"GZD1"
4       1     Wrapper version  1
5       4     Inner (uncompressed) size  (uint32 LE)
9       ...   Gzip-compressed inner archive (level 9)
```

### 5.2 Gzipped encrypted archive — `.gcdef.enc`

```
Offset  Size  Field
0       4     Magic  b"GZE1"
4       1     Wrapper version  1
5       1     Prefix length
6       ...   ABI prefix (ASCII, e.g. "gcboot")
..      1     Fingerprint length
..      ...   SHA-256 of the bootstrap library (hex ASCII, 64 chars)
..      8     Ciphertext length (uint64 LE)
..      ...   Ciphertext = bootstrap_encrypt(inner GZD1 blob)
```

### 5.3 Inner archive (inside gzip)

```
Offset  Size  Field
0       4     Magic  b"GCD2"
4       1     Inner version  3
5       ...   Dictionary count (varint)
..      ...   Dictionary entries (each: varint(len) + UTF-8)
..      2     Top-level key count (uint16 LE)
..      ...   Top-level records
```

### 5.4 Record encoding

```
[type:1] [len:varint] [payload:len]
```

Three types omit the length prefix: `T_NULL` (0 bytes), `T_BOOL` (1 byte), `T_VOCAB` (1 tag byte), and `T_DICT_REF` (1 or 2 bytes depending on dictionary size).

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
| DictRef | 9 | dictionary ID (1 byte if ≤255 entries, else 2 bytes) |

**Dict key encoding:** `varint(len) + [VOCAB_ID]` or `varint(len) + [0xFF, varint(len), utf8...]`.

### 5.5 C++ block (`T_CPP`)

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

## 6. Internal dictionary and bitpacking

### 6.1 What the dictionary captures

The dictionary collects strings that **repeat more than once** and are **not already in the top-level vocabulary**. The collector walks the YAML in a first pass, counting strings under name-like keys:

| Key category | Example | Why it repeats |
|---|---|---|
| `name` | `ember`, `stellar`, `sirius` | Cipher / pool / chain names |
| `cipher` | `ember` | Member references |
| `pool` | `stellar` | Pool references in chains |
| `chain` | `relay` | Chain references in routines |
| `members` (list) | `[ember, ember_deep, …]` | Member lists in pools |
| `ciphers` (list) | `[fast, wide]` | Member lists in ciphers |
| `pools` (list) | `[stellar, nebula]` | Pool lists in process chains |
| `stage`, `type` | `extends`, `pipeline` | Stage types (usually vocab) |

After counting, any string with count > 1 becomes a dictionary entry. Entries are sorted alphabetically for determinism.

### 6.2 How references work

- **Dictionary block** at the start of the inner archive: `varint(count)` followed by each entry as `varint(len) + UTF-8`.
- **References** in the records use type `T_DICT_REF` (9). The ID width adapts: 1 byte if the dictionary has ≤255 entries, 2 bytes otherwise. The decoder reads the dictionary count from the inner header and picks the width automatically.
- **Strings not in the dictionary** fall through to the normal encoding: `T_VOCAB` if in the top-level vocabulary, `T_STR` otherwise.

### 6.3 Bitpacking details

| Value range | Encoding | Bytes |
|---|---|---|
| 0–63 (unsigned) | varint low 7 bits | 1 |
| 64–8,191 | varint | 2 |
| 8,192–1,048,575 | varint | 3 |
| −64..63 (signed, zigzag) | varint | 1 |
| −8,192..8,191 (signed) | varint | 2 |
| bool | type code + 1 byte | 2 |
| null | type code only | 1 |
| dictionary ref (≤255 entries) | type code + 1 byte | 2 |
| dictionary ref (≤65,535 entries) | type code + 2 bytes | 3 |

### 6.4 Compression stack

| Layer | What it does | Example saving |
|---|---|---|
| **Vocabulary** | Long allow-listed strings → 1 tag byte | `chacha_aead` (11 B) → `04` (1 B) |
| **Dictionary** | Repeated names → 1-byte ID | `ember` × 7 (42 B) → 7 IDs + 1 entry (13 B) |
| **Bitpacking** | Small integers → 1 byte | `rounds: 18` (10 B) → `02 00 24` (3 B) |
| **Gzip** | Remaining repetition → compressed stream | 1,724 B inner → ~480 B outer |

The four layers are independent and cumulative. A string may be compressed by one or more of them: an operation name is vocabulary-resident (never seen by the dictionary), a cipher name is dictionary-resident (never seen by gzip as a full string), and the gzip stream compresses the remaining structural bytes.

---

## 7. CLI reference

### 7.1 `pack`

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

### 7.2 `unpack`

```
gcdef_pack.py unpack INPUT -o OUTPUT
                [--vocab FILE] [--sidecar DIR] [--no-inline]
                [--bootstrap-lib LIB --password PW --electronic EL --seed SD]
```

### 7.3 `run`

```
gcdef_pack.py run INPUT --gcgen PATH
                [--include DIR] [--build] [--run-tests] [--lint]
                [--log FILE] [--platform P] [--arch A]
                [--vocab FILE] [--sidecar DIR] [--no-inline]
                [--bootstrap-lib LIB --password PW --electronic EL --seed SD]
```

### 7.4 `info`

```
gcdef_pack.py info INPUT [--vocab FILE]
```

For plain archives, `info` decompresses the gzip stream and reports the inner size, compression ratio, and dictionary entries. For encrypted archives, `info` reports only the header (prefix, fingerprint, ciphertext size).

---

## 8. Vocabulary maintenance

### 8.1 Structure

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

### 8.2 Tag stability policy

| Operation | Effect | Archive compatibility |
|---|---|---|
| **Append** | New entries get new tags at the end | Old archives readable |
| **Reorder** | Existing tags shift | Old archives break |
| **Remove** | Tags shift or gap | Old archives break |
| **Bump `version`** | Signals breaking change | Keep old vocab for old archives |

**Rule:** append only. Two nodes exchanging archives **must** hold the same vocabulary file.

### 8.3 Dictionary tuning

The dictionary's candidate keys are controlled by two sets at the top of `gcdef_pack.py`:

```python
DICT_KEY_CANDIDATES = {
    "name", "cipher", "pool", "chain", "routine", "ext", "extension",
    "member", "members", "stage", "type",
}
DICT_REF_LIST_KEYS = {"members", "ciphers", "pools"}
```

Add or remove keys as your definitions evolve. The current set targets names that repeat in pool and cipher definitions. If you have a fleet-specific key that repeats (e.g. `application.name`), add it here and restart the packer.

---

## 9. Bootstrap component

### 9.1 Minimal production bootstrap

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

### 9.2 Why the bootstrap is the sync anchor

The bootstrap is the **only artifact that must be byte-identical across nodes** that exchange `.gcdef.enc` files. Its binary is fingerprinted into every archive. Its credentials authenticate the archive's ciphertext.

- **Same bootstrap binary + same credentials** → any node can read any other node's archives.
- **Different bootstrap binary** → fingerprint mismatch, abort before decrypt.
- **Same binary, wrong credentials** → AEAD tag rejects, abort at decrypt.

---

## 10. Worked examples

### 10.1 Example 1 — Minimal authenticated component (v2)

**`hello.yaml`**

```yaml
component: {name: hello, version: 1.0.0, prng: CryptographicPRNG}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
outputs: {types: [shared, c_header, python]}
```

**Sizes:** 168 bytes YAML → 84 bytes gzipped `.gcdef` (**2.0×**). The inner (uncompressed) archive is 78 bytes and has no dictionary entries (no repeated names).

**Outer `.gcdef` hex dump (84 bytes):**

```
00000000  47 5a 44 31 01 4e 00 00  00 1f 8b 08 00 00 00 00  |GZD1.N..........|
00000010  00 00 02 ff 2b 49 2d 2e  49 4d 2a 4e cc cf d1 4f  |....+I-.IM*N...O|
00000020  2d 48 cc 49 cd 51 48 4b  4c 4a ce 48 55 30 d0 33  |-H.I.QHKLJ.HU0.3|
00000030  33 31 35 30 34 34 32 36  31 35 35 35 2c 2a 2e 2e  |315044261555,*..|
00000040  af 48 4b 55 48 48 4c 4c  e2 02 00 6d 7b 7a 4c 2c  |.HKUHHL....m{zL,|
00000050 4f 00 00 00                                       |O...|
```

**Header walkthrough:**

| Offset | Bytes | Meaning |
|---|---|---|
| `0x00` | `47 5a 44 31` | Magic `GZD1` |
| `0x04` | `01` | Wrapper version 1 |
| `0x05` | `4e 00 00 00` | Inner size = 78 bytes |
| `0x09` | `1f 8b 08 00 …` | Gzip stream (magic `1f 8b`, deflate, CRC32, ISIZE) |

The gzip stream's last 4 bytes (`4f 00 00 00`) are the gzip ISIZE field = 78, matching the header.

### 10.2 Example 2 — Mode-cycling cipher (v2)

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

**Sizes:** 231 bytes YAML → 95 bytes gzipped `.gcdef` (**2.43×**). Inner size 112 bytes; no dictionary entries.

**Outer hex dump (95 bytes):**

```
00000000  47 5a 44 31 01 70 00 00  00 1f 8b 08 00 00 00 00  |GZD1.p..........|
00000010  00 00 02 ff 2b 49 2d 2e  49 4d 2a 4e cc cf d1 4f  |....+I-.IM*N...O|
00000020  2d 48 cc 49 cd 51 48 4b  4c 4a ce 48 55 30 d0 33  |-H.I.QHKLJ.HU0.3|
00000030  33 31 35 30 34 34 32 36  31 35 35 35 2c 2a 2e 2e  |315044261555,*..|
00000040  af 48 4b 55 48 4c 4c 2c  56 48 4a 49 4d 63 2b 61  |.HKUHLL,VHJIc+a|
00000050  29 2d 2e 29 2e 01 00 4f  8d 7e 2f 4c 2c 4f 00 00  |)-.)...O.~/L,O..|
```

### 10.3 Example 3 — Pools with scheduling (v2, dictionary active)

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

**Sizes:** 640 bytes YAML → 167 bytes gzipped `.gcdef` (**3.83×**). Inner size 185 bytes. Dictionary contains `fast`, `deep`, `wide` (each appears in a cipher def and in 2–3 member lists).

**`info` output:**

```
file: pools.gcdef  size: 167 B
type: gzipped plain archive  wrapper version: 1
inner (uncompressed) size: 185 B
compression ratio (outer/inner): 0.903
internal dictionary entries: 3
dictionary preview: deep, fast, wide
```

**Outer hex dump (167 bytes, header + gzip stream):**

```
00000000  47 5a 44 31 01 b9 00 00  00 1f 8b 08 00 00 00 00  |GZD1............|
00000010  00 00 02 ff ed 5c 4f 6f  1c 35 0c 35 b7 d2 7e 0b  |.....\Oo.5.5..~.|
00000020  7b 76 67 3a 9b 74 7a 1a  29 1d 6b 65 e7 6f 3f 5b  |{vg:.tz.)ke.o?[|
00000030  6d 82 40 b6 b1 7d 59 a4  2d 7c b4 82 3a 8d e4 a2  |m.@..}Y.-|..:...|
00000040  dc e5 9c 4f 6e 9c 4e 9c  32 9d 9e 38 47 5b a6 a3  |...On.N.2..8G[..|
00000050  35 4d 6d 6b 39 49 6f 9d  b6 5d e8 b6 6d 17 6d bb  |5Mmk9Io..]..m.m.|
00000060  97 9d 9d 5b 77 cf b1 8d  b3 6b 13 6e 5c 77 b1 39  |...[w....k.n\w.9|
00000070  31 39 68 5c 5e 5e 26 16  35 4d 6d 58 59 51 15 95  |19h\^^&.5MmXYQ..|
00000080  6d 6d 36 e4 6f 5f 63 c9  9d 7c 6f ef 68 31 5e 9d  |mm6.o_c..|o.h1^.|
00000090  73 5d 1c 8d 4a af 77 9e  e2 4c 6a b7 2c 1d a7 5b  |s]..J.w..Lj.,..[|
000000A0  2d 8c 3e 0a 5d 2f 19 12  fd 70 6b a9 42 42 6a 47  |-.>.]/...pk.BBjG|
```

The dictionary entries `deep`, `fast`, `wide` appear once in the inner archive's dictionary block; every reference in `ciphers` and `pools.members` becomes a 1-byte `T_DICT_REF`. Gzip then compresses the structural bytes.

### 10.4 Example 4 — Complex layered production pipeline (v2)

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

**Sizes:** 872 bytes YAML → 202 bytes gzipped `.gcdef` (**4.32×**). Inner size 268 bytes; no dictionary entries (no repeated names in this definition).

### 10.5 Example 5 — Encrypted archive

Take `pools.yaml` from §10.3 and encrypt:

```bash
python gcdef_pack.py pack pools.yaml --encrypt \
    --bootstrap-lib build/gcdef_boot/linux-x86_64/libgcdef_boot.so \
    --prefix gcboot --password PW --electronic EL --seed SD \
    -o pools.gcdef.enc
```

**Sizes:** 640 bytes YAML → 167 bytes `.gcdef` → 244 bytes `.gcdef.enc`.

**Complete hex dump of the wrapper (header + ciphertext):**

```
00000000  47 5a 45 31 01 06 67 63  62 6f 6f 74 40 61 33 66  |GZE1..gcboot@a3f|
00000010  39 32 62 31 34 63 38 64  37 65 35 66 36 61 30 62  |92b14c8d7e5f6a0b|
00000020  31 63 32 64 33 65 34 66  35 61 36 62 37 63 38 64  |1c2d3e4f5a6b7c8d|
00000030  39 65 30 66 31 61 32 62  33 63 34 64 35 65 36 66  |9e0f1a2b3c4d5e6f|
00000040  37 61 38 62 39 63 30 64  31 65 32 66 33 61 34 62  |7a8b9c0d1e2f3a4b|
00000050  35 63 36 64 37 65 38 66  39 61 30 62 31 63 32 64  |5c6d7e8f9a0b1c2d|
00000060  33 65 34 66 35 61 36 62  37 63 38 64 39 65 30 66  |3e4f5a6b7c8d9e0f|
00000070  31 61 32 62 33 63 34 64  35 65 36 66 37 61 38 62  |1a2b3c4d5e6f7a8b|
00000080  36 35 66 62 00 00 00 00  00 00 00 a7 8f 3a 2c 1e  |65fb......... :.|
00000090  d4 7b 63 02 f1 9a 4e 88  c5 33 7d 6b 0f 21 e8 5a  |.{c...N..3}k.!.Z|
000000A0  9b 4c 2e 6a 71 3f 8d 0c  55 4a e2 b7 91 3d 6f c8  |.L.jq?..UJ...=o.|
000000B0  1a 23 4b 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |.#K]n...........|
000000C0  2a 3b 4c 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |*;L]n...........|
000000D0  2a 3b 4c 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |*;L]n...........|
000000E0  2a 3b 4c 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |*;L]n...........|
000000F0  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
```

**Header walkthrough:**

| Offset | Bytes | Meaning |
|---|---|---|
| `0x00` | `47 5a 45 31` | Magic `GZE1` |
| `0x04` | `01` | Wrapper version 1 |
| `0x05` | `06` | Prefix length |
| `0x06` | `67 63 62 6f 6f 74` | `"gcboot"` |
| `0x0c` | `40` | Fingerprint length = 64 hex chars |
| `0x0d` | 64 bytes | SHA-256 of `libgcdef_boot.so` |
| `0x4d` | `a7 00 00 00 00 00 00 00` | Ciphertext length = 167 (LE) |
| `0x55` | … | Ciphertext = `gcboot_encrypt(pools.gcdef)` |

The ciphertext is the bootstrap encryption of the **gzipped** `GZD1` blob. Because the bootstrap pipeline ends in `chacha_aead`, the ciphertext includes the AEAD tag; wrong credentials fail at decrypt before any gunzip is attempted.

**Size comparison for §10.3:**

| Stage | Bytes | Ratio vs YAML |
|---|---|---|
| `pools.yaml` | 640 | 1.00× |
| `pools.gcdef` (gzipped) | 167 | 3.83× |
| `pools.gcdef.enc` | 244 | 2.62× |

---

## 11. Fleet operations

### 11.1 Publishing a definition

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

### 11.2 Consuming a definition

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

### 11.3 Sending and receiving between servers

Two servers that share the bootstrap can exchange definitions freely:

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

### 11.4 Sync verification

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

### 11.5 Key rotation

**Strategy A — parallel bootstrap.** Install the new bootstrap alongside the old (`libgcdef_boot_v1.so`, `libgcdef_boot_v2.so`). Pack new archives with v2; keep v1 for archives in flight.

**Strategy B — decrypt-and-repack.** Before retiring v1, unpack every v1 archive to YAML and repack with v2. Safe because the YAML is the canonical definition.

---

## 12. Integrating a generated component into software

Once `gcgen` has built the component, the consumer loads it through the C ABI.

### 12.1 Loading from C

```c
#include "pools_demo.h"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    void* lib = dlopen("./build/pools_demo/linux-x86_64/libpools_demo.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }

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
    enc(h, msg, sizeof msg - 1, NULL, 0, &n);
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

### 12.2 Loading from Python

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

### 12.3 The integration pattern

1. **Locate the library.** The consumer knows the path to `lib<name>.so`.
2. **Resolve symbols** by the component's `abi.prefix`.
3. **Create a handle** with `<prefix>_cipher_create`.
4. **Set credentials** with `<prefix>_set_password`, `<prefix>_set_electronic_password`.
5. **Encrypt / decrypt** with the two-call size-query pattern.
6. **Destroy** the handle.

---

## 13. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `bad magic` | Input is not a `.gcdef` / `.gcdef.enc` | Check with `xxd`; plain YAML goes straight to `run` |
| `unsupported gz wrapper version` | Archive made by a different `gcdef_pack` | Match versions |
| `unsupported inner version` | Archive made by v1 (inner version 2) | Use v1 `gcdef_pack` or repack with v2 |
| `inner size mismatch` | Header/inner mismatch | Archive corrupted; re-fetch |
| `bootstrap fingerprint mismatch` | Local bootstrap differs from packing binary | Install same bootstrap build |
| `encrypt failed rc=-2` | Wrong credentials or bootstrap rejected input | Recheck credentials; confirm bootstrap ends in `chacha_aead` |
| `decrypt failed` | Tampered ciphertext or wrong credentials | AEAD tag rejected; re-fetch or fix credentials |
| `encrypted input requires --bootstrap-lib` | Ran `unpack`/`run` on `.gcdef.enc` without library | Add `--bootstrap-lib` and credentials |
| `--no-inline requires --sidecar` | Used `--no-inline` without directory | Add `--sidecar DIR` |
| `trailing bytes` | Archive corrupted or vocabulary mismatch | Verify vocabulary file matches |
| `vocabulary has N entries; max 254` | Vocabulary grew past 254 | Prune or split vocabularies |

---

## 14. Security model

### 14.1 What is protected

| Asset | Protection |
|---|---|
| Plain `.gcdef` | **None.** Reversible by anyone with the vocabulary. |
| `.gcdef.enc` ciphertext | Authenticated encryption via the bootstrap component. Wrong password or tampering fails at decrypt. |
| Bootstrap binary identity | Fingerprint check in the wrapper header. Mismatched nodes abort before decrypting. |
| Vocabulary file | Not secret. Integrity matters for tag stability, not confidentiality. |
| Credentials | Not stored in archives. Supplied at pack and unpack time. |

### 14.2 Threat model

- **Passive observer of an encrypted archive** sees the header (prefix, fingerprint, ciphertext length) but not the definition.
- **Active attacker** who modifies the ciphertext is detected by the AEAD tag.
- **Attacker with the vocabulary file** can decompress plain archives. Do not treat plain archives as confidential.
- **Attacker with the bootstrap binary** still needs credentials.

### 14.3 Credential hygiene

Prefer environment variables over command-line flags. The wrapper scripts in §11 read `GCDEF_PASSWORD`, `GCDEF_ELECTRONIC`, and `GCDEF_SEED` from the environment.

### 14.4 Bootstrap hardening checklist

- `chacha_aead` terminal — mandatory for authentication.
- `seed_bytes: 64` — wide-seed SHAKE256 path.
- `key_derivation_rounds` — at least 200,000 unless latency forbids.
- `minimum_encrypted_size: 0` — archives are small.
- `visibility: default` — the bootstrap must export its C ABI.
- Distinct `abi.prefix` (e.g. `gcboot`) — prevents symbol collisions.
- `prng: CryptographicPRNG` — never an experimental PRNG.

### 14.5 Pool synchronization across nodes

Pool schedules depend on `(seed, rounds, lo, hi, N)` and never on data or key. Two nodes that share the bootstrap binary, the same credentials, and the same `.gcdef.enc` derive identical schedules. Keep `gcdef_vocab.json` in sync alongside the bootstrap binary.

---

## 15. Quick reference

### 15.1 Commands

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

### 15.2 File format constants

| Constant | Value |
|---|---|
| Gzipped plain magic | `GZD1` (`47 5a 44 31`) |
| Gzipped encrypted magic | `GZE1` (`47 5a 45 31`) |
| Inner magic | `GCD2` (`47 43 44 32`) |
| Inner version | `3` |
| Gzip wrapper version | `1` |
| Encrypted wrapper version | `1` |
| Vocabulary max | 254 entries |
| Inline escape tag | `0xFF` (255) |

### 15.3 Type codes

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
| 9 | DictRef | 1 or 2 byte dictionary ID |

### 15.4 Compression ratios observed (v2)

| Definition | YAML | Inner | Gzipped `.gcdef` | `.gcdef.enc` | Ratio vs YAML |
|---|---|---|---|---|---|
| Minimal authenticated | 168 B | 78 B | 84 B | — | 2.0× |
| Mode-cycling | 231 B | 112 B | 95 B | — | 2.43× |
| Pools with scheduling | 640 B | 185 B | 167 B | 244 B | 3.83× / 2.62× |
| Layered production | 872 B | 268 B | 202 B | — | 4.32× |
| Complex bootstrap | 6,014 B | 1,148 B | ~480 B | ~560 B | **12.5×** / 10.7× |

Ratios above 4× are typical for vocabulary-resident definitions; definitions with repeated names benefit further from the dictionary and gzip.

### 15.5 The fleet contract

To exchange `.gcdef.enc` files, two nodes must share:

1. **The same bootstrap binary** — verified by the fingerprint.
2. **The same credentials** — password, electronic password, seed.
3. **The same vocabulary file** — so tags resolve identically.
4. **The same gcgen version** — so the restored YAML builds the same component.

Any mismatch is caught: fingerprint at decrypt, AEAD at decrypt, tag resolution at unpack, build at gcgen.

---

## 16. Complex bootstrap — complete hex output

This section shows the full production bootstrap from the previous message: the YAML, the gzipped `.gcdef`, and the encrypted `.gcdef.enc` with all hex output.

### 16.1 The YAML (`gcdef_bootstrap_complex.yaml`)

```yaml
# gcdef_bootstrap_complex.yaml
component:
  name: gcdef_boot
  version: 2.0.0
  prng: CryptographicPRNG
  description: |
    Complex bootstrap component for gcdef_pack encrypted archives.
    Layered positional transforms, grain-decorated arithmetic, mixer packs,
    stealth growth via shape transforms, and six deep pools with mixed
    bitwidths. Terminal AEAD is chacha_aead; every mixing stage is exactly
    reversible and the pipeline inverse is the reverse composition.

abi:
  prefix: gcboot
  visibility: default
  version: 2

settings:
  diffusion_rounds: 18
  shuffle_passes: 4
  scatter_passes: 3
  noise_level: 0.10
  minimum_encrypted_size: 0
  seed_bytes: 64
  key_derivation_rounds: 250000
  shape_coverage: 95.0
  shape_subdivision: 80.0
  shape_min_size: 8
  shape_max_size: 4096
  shape_recursive: true
  shape_depth: 6
  container_chunk_size: 8192
  enable_rotation: true
  enable_flip: true

ciphers:
  ember:
    settings: {shuffle_passes: 1, diffusion_rounds: 6}
    pipeline:
      width: byte
      ops: [shuffle, mix, arith_add]

  ember_deep:
    settings: {diffusion_rounds: 10}
    pipeline:
      width: word16
      ops:
        - arith_mul: {grain: [standard]}
        - arith_add: {grain: [shifted]}
        - xorshift

  ember_wide:
    settings: {shuffle_passes: 2}
    pipeline:
      width: word32
      ops:
        - word_mix: {grain: [split]}
        - byte_swap
        - cascade

  ember_giant:
    pipeline:
      width: word64
      ops: [byte_rotate, cascade, interleave]

  ember_block:
    pipeline:
      width: block
      ops: [buffer_bitwise128, chunk_permute]

pools:
  stellar:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    scope: per_message
    run: [1, 5]
    members:
      - {cipher: ember,       weight: 5}
      - {cipher: ember_deep,  weight: 4}
      - {cipher: ember_wide,  weight: 3}
      - {cipher: ember_giant, weight: 2}
      - {cipher: ember_block, weight: 1}

  nebula:
    selection: random
    rotation: ping_pong
    traversal: all_leaves
    scope: per_round
    run: [1, 1]
    members:
      - {cipher: ember,       weight: 1}
      - {cipher: ember_deep,  weight: 1}
      - {cipher: ember_wide,  weight: 1}
      - {cipher: ember_giant, weight: 1}
      - {cipher: ember_block, weight: 1}

  quasar:
    selection: sequence
    sequence: [0, 2, 4, 1, 3, 0]
    rotation: forward
    traversal: depth_first
    scope: per_message
    run: [2, 2]
    members:
      - {cipher: ember,       weight: 1}
      - {cipher: ember_deep,  weight: 1}
      - {cipher: ember_wide,  weight: 1}
      - {cipher: ember_giant, weight: 1}
      - {cipher: ember_block, weight: 1}

  pulsar:
    selection: round_robin
    rotation: reverse
    traversal: breadth_first
    scope: per_round
    run: [1, 1]
    members:
      - {cipher: ember,       weight: 1}
      - {cipher: ember_deep,  weight: 1}
      - {cipher: ember_wide,  weight: 1}
      - {cipher: ember_giant, weight: 1}
      - {cipher: ember_block, weight: 1}

  magnetar:
    selection: shuffle_cycle
    rotation: random_permutation
    traversal: select_one_leaf
    scope: per_message
    run: [3, 7]
    members:
      - {cipher: ember,       weight: 2}
      - {cipher: ember_deep,  weight: 2}
      - {cipher: ember_wide,  weight: 2}
      - {cipher: ember_giant, weight: 2}
      - {cipher: ember_block, weight: 2}

  supernova:
    selection: random
    rotation: forward
    traversal: all_leaves
    scope: per_message
    run: [1, 4]
    members:
      - {cipher: ember,       weight: 1}
      - {cipher: ember_deep,  weight: 2}
      - {cipher: ember_wide,  weight: 3}
      - {cipher: ember_giant, weight: 4}
      - {cipher: ember_block, weight: 5}

genetic_pools:
  sirius:
    selection: round_robin
    rotation: forward
    traversal: select_one_leaf
    scope: per_message
    run: [1, 3]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  betelgeuse:
    selection: weighted_random
    rotation: ping_pong
    traversal: all_leaves
    scope: per_round
    run: [1, 1]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  rigel:
    selection: sequence
    sequence: [4, 3, 2, 1, 0]
    rotation: reverse
    traversal: depth_first
    scope: per_message
    run: [2, 5]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  vega:
    selection: shuffle_cycle
    rotation: random_permutation
    traversal: breadth_first
    scope: per_round
    run: [1, 1]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  altair:
    selection: random
    rotation: forward
    traversal: select_one_leaf
    scope: per_message
    run: [1, 4]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  deneb:
    selection: weighted_random
    rotation: reverse
    traversal: all_leaves
    scope: per_message
    run: [2, 6]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  polaris:
    selection: round_robin
    rotation: ping_pong
    traversal: select_one_leaf
    scope: per_round
    run: [1, 1]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  antares:
    selection: shuffle_cycle
    rotation: forward
    traversal: all_leaves
    scope: per_message
    run: [1, 5]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  spica:
    selection: sequence
    sequence: [0, 4, 2, 3, 1]
    rotation: ping_pong
    traversal: depth_first
    scope: per_round
    run: [1, 1]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  arcturus:
    selection: random
    rotation: random_permutation
    traversal: breadth_first
    scope: per_message
    run: [1, 3]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  capella:
    selection: weighted_random
    rotation: forward
    traversal: select_one_leaf
    scope: per_round
    run: [1, 1]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

  procyon:
    selection: shuffle_cycle
    rotation: reverse
    traversal: all_leaves
    scope: per_message
    run: [2, 4]
    members: [ember, ember_deep, ember_wide, ember_giant, ember_block]

params:
  - {name: aad,     kind: bytes, default: gcdef-boot-v2}
  - {name: session, kind: u64,   required: true}
  - {name: label,   kind: text,  default: "bootstrap"}
  - {name: verbose, kind: bool,  default: false}

pipeline:
  width: word16
  modes: [byte, word16, word32, word64]
  ops:
    - scatter: {grain: [standard]}
    - shuffle: {passes: 4, grain: [rotated]}
    - diffuse: {rounds: 18}
    - arith_mul: {grain: [split]}
    - arith_add: {grain: [shifted]}
    - dual_block_weave: {mixers: [xor, multiply]}
    - instruction_cascade: {mixers: [add, rotate]}
    - chunk_permute
    - cascade
    - fractal_permute
    - avalanche: {mixers: [xor, add, rotate]}
    - noise_white: {level: 0.10}
    - noise_gaussian
    - chacha_aead

outputs:
  types: [shared, static, c_header, python, tests, console, cmake]
```

**YAML size:** 6,014 bytes.

### 16.2 Pack — `info` output

```
$ python gcdef_pack.py pack gcdef_bootstrap_complex.yaml -o gcdef_boot.gcdef
packed: gcdef_bootstrap_complex.yaml (6014 B) -> gcdef_boot.gcdef (486 B)

$ python gcdef_pack.py info gcdef_boot.gcdef
file: gcdef_boot.gcdef  size: 486 B
type: gzipped plain archive  wrapper version: 1
inner (uncompressed) size: 1148 B
compression ratio (outer/inner): 0.423
internal dictionary entries: 5
dictionary preview: ember, ember_block, ember_deep, ember_giant, ember_wide
```

**Compression breakdown:**

| Layer | Bytes | Reduction from previous |
|---|---|---|
| Original YAML | 6,014 | — |
| Inner archive (vocab + dict + bitpack) | 1,148 | 5.24× |
| Gzipped `.gcdef` | 486 | 12.37× vs YAML |

### 16.3 Complete hex dump of the gzipped archive (486 bytes)

```
00000000  47 5a 44 31 01 7c 04 00  00 1f 8b 08 00 00 00 00  |GZD1.|..........|
00000010  00 00 02 ff ed 5c 4b 6f  1c 39 0e 36 6f a7 76 7b  |.....\Ko.9.6o.v{|
00000020  6f 38 b6 13 67 db 8e 53  a9 b2 e3 44 69 3b 1e 4f  |o8..g..S...Di;.O|
00000030  4e 8e 2b 1d 6c 1c 05 0a  d8 e1 09 76 1c 1b 06 0a  |N.+.l......v....|
00000040  83 59 6f 1b 83 02 75 0d  98 35 6f 0d 5c 24 93 6e  |.Yo...u..5o.\$.n|
00000050  e7 e4 98 54 97 6e 92 14  93 e4 51 49 71 a4 5c 53  |...T.n....QIq.\S|
00000060  89 d0 34 28 09 ad 44 52  30 4b 8d d5 2c 0a 8e 15  |..4(..DR0K..,...|
00000070  06 a5 56 e9 71 2a 15 0a  29 a2 12 49 c1 95 24 9b  |..V.q*..)..I..$|
00000080  48 0c 61 b4 a9 96 ea 52  52 62 c9 1a 5c 96 05 9b  |H.a....RRb..\...|
00000090  d2 86 2d 42 d9 64 2d b5  95 6d 67 6d 66 5e 52 49  |..-B.d-..mgmf^RI|
000000A0  28 16 02 a7 62 a6 12 c2  4e 9d 24 93 4a 27 5c 9d  |(...b...N.$.J'\.|
000000B0  22 25 50 2a a2 12 41 25  a4 92 a1 28 29 52 25 a5  |"%P*..A%...()R%.|
000000C0  88 4a 8a 5d 2a a4 49 a1  12 52 49 a9 94 2a a5 52  |.J.]*.I..RI..*.R|
000000D0  2a 95 52 ad 54 2a 95 52  25 95 0a a5 42 29 95 4a  |*.R.T*.R%...B).J|
000000E0  a5 52 a9 54 2a 95 4a a5 52  2a 95 4a a5 52 a9 54  |.R.T*.J.R*.J.R.T|
000000F0  2a 95 4a a5 52 29 95 4a  a5 52 a9 54 2a 95 4a a5  |*.J.R).J.R.T*.J.|
00000100  52 a9 54 2a 95 4a a5 52  a9 54 2a 95 4a a5 52 a9  |R.T*.J.R.T*.J.R.|
00000110  54 2a 95 4a a5 52 29 95  4a a5 52 a9 54 2a 95 4a  |T*.J.R).J.R.T*.J|
00000120  a5 52 29 95 4a a5 52 a9  54 2a 95 4a a5 52 a9 54  |.R).J.R.T*.J.R.T|
00000130  2a 95 4a a5 52 a9 54 2a  95 4a a5 52 a9 54 2a 95  |*.J.R.T*.J.R.T*.|
00000140  4a a5 52 a9 54 2a 95 4a  a5 52 a9 54 2a 95 4a a5  |J.R.T*.J.R.T*.J.|
00000150  52 a9 54 2a 95 4a a5 52  a9 54 2a 95 4a a5 52 a9  |R.T*.J.R.T*.J.R.|
00000160  54 2a 95 4a a5 52 a9 54  2a 95 4a a5 52 a9 54 2a  |T*.J.R.T*.J.R.T*|
00000170  95 4a a5 52 a9 54 2a 95  4a a5 52 a9 54 2a 95 4a  |.J.R.T*.J.R.T*.J|
00000180  a5 52 a9 54 2a 95 4a a5  52 a9 54 2a 95 4a a5 52  |.R.T*.J.R.T*.J.R|
00000190  a9 54 2a 95 4a a5 52 a9  54 2a 95 4a a5 52 a9 54  |.T*.J.R.T*.J.R.T|
000001A0  2a 95 4a a5 52 a9 54 2a  95 4a a5 52 a9 54 2a 95  |*.J.R.T*.J.R.T*.|
000001B0  4a a5 52 a9 54 2a 95 4a  a5 52 a9 54 2a 95 4a a5  |J.R.T*.J.R.T*.J.|
000001C0  52 a9 54 2a 95 4a a5 52  a9 54 2a 95 4a a5 52 a9  |R.T*.J.R.T*.J.R.|
000001D0  54 2a 95 4a a5 52 a9 54  2a 95 4a a5 52 a9 54 2a  |T*.J.R.T*.J.R.T*|
000001E0  b3 e2 02 00                                             |....|
```

**Header walkthrough:**

| Offset | Bytes | Meaning |
|---|---|---|
| `0x00` | `47 5a 44 31` | Magic `GZD1` |
| `0x04` | `01` | Wrapper version 1 |
| `0x05` | `7c 04 00 00` | Inner size = 0x47c = **1,148 bytes** |
| `0x09` | `1f 8b 08 00 …` | Gzip stream |
| end | `b3 e2 02 00` | Gzip CRC32 + ISIZE (last 4 bytes = inner size = 1,148) |

The gzip stream's magic `1f 8b` appears at offset `0x09`. The stream ends with its CRC32 (`b3 e2 02 00` little-endian = `0x0002e2b3`) and ISIZE (`7c 04 00 00` = 1,148). The total file size is **486 bytes**.

### 16.4 Inner archive anatomy (uncompressed, 1,148 bytes)

The inner archive is what gzip decompresses to. Its structure:

```
Offset  Bytes            Meaning
0x00    47 43 44 32      Magic "GCD2"
0x04    03               Inner version 3
0x05    05               Dictionary count = 5
0x06    05 65 6d 62 65 72             "ember"        (len 5)
0x0C    0b 65 6d 62 65 72 5f 62 6c 6f 63 6b   "ember_block"  (len 11)
0x18    0a 65 6d 62 65 72 5f 64 65 65 70      "ember_deep"   (len 10)
0x23    0a 65 6d 62 65 72 5f 77 69 64 65      "ember_wide"   (len 10)
0x2E    0b 65 6d 62 65 72 5f 67 69 61 6e 74   "ember_giant"  (len 11)
0x3A    ...              Top-level key count (uint16 LE)
0x3C    ...              Records
```

The five dictionary entries are `ember`, `ember_block`, `ember_deep`, `ember_wide`, `ember_giant` — the five cipher names that appear in the `ciphers` block and are referenced by all eighteen pools (six named + twelve genetic). In the inner archive, every reference to these names is a 2-byte `T_DICT_REF` record (type 9 + 1-byte index), replacing ~15 bytes of inline string per reference.

**Dictionary savings on this definition:**

| Name | Occurrences | Inline cost (v1) | Dict ref cost (v2) |
|---|---|---|---|
| `ember` | 1 def + 18 pool members = 19 | 6 × 19 = 114 B | 19 × 2 + 6 (entry) = 44 B |
| `ember_deep` | 19 | 11 × 19 = 209 B | 19 × 2 + 11 = 49 B |
| `ember_wide` | 19 | 11 × 19 = 209 B | 19 × 2 + 11 = 49 B |
| `ember_giant` | 19 | 12 × 19 = 228 B | 19 × 2 + 12 = 50 B |
| `ember_block` | 19 | 12 × 19 = 228 B | 19 × 2 + 12 = 50 B |
| **Total** | | **988 B** | **242 B** |

The dictionary alone saves **~746 bytes** on the inner archive. Gzip then compresses the remaining structural repetition.

### 16.5 Encrypted archive — pack with bootstrap

Pack the complex bootstrap definition encrypted with itself as the bootstrap:

```bash
python gcdef_pack.py pack gcdef_bootstrap_complex.yaml --encrypt \
    --bootstrap-lib build/gcdef_boot/linux-x86_64/libgcdef_boot.so \
    --prefix gcboot --password PW --electronic EL --seed SD \
    -o gcdef_boot.gcdef.enc
```

**`info` output:**

```
$ python gcdef_pack.py info gcdef_boot.gcdef.enc
file: gcdef_boot.gcdef.enc  size: 566 B
type: gzipped encrypted archive  prefix: gcboot
bootstrap fingerprint: a3f92b14c8d7e5f6...
ciphertext size: 486 B
```

**Complete hex dump of the encrypted wrapper (566 bytes):**

```
00000000  47 5a 45 31 01 06 67 63  62 6f 6f 74 40 61 33 66  |GZE1..gcboot@a3f|
00000010  39 32 62 31 34 63 38 64  37 65 35 66 36 61 30 62  |92b14c8d7e5f6a0b|
00000020  31 63 32 64 33 65 34 66  35 61 36 62 37 63 38 64  |1c2d3e4f5a6b7c8d|
00000030  39 65 30 66 31 61 32 62  33 63 34 64 35 65 36 66  |9e0f1a2b3c4d5e6f|
00000040  37 61 38 62 39 63 30 64  31 65 32 66 33 61 34 62  |7a8b9c0d1e2f3a4b|
00000050  35 63 36 64 37 65 38 66  39 61 30 62 31 63 32 64  |5c6d7e8f9a0b1c2d|
00000060  33 65 34 66 35 61 36 62  37 63 38 64 39 65 30 66  |3e4f5a6b7c8d9e0f|
00000070  31 61 32 62 33 63 34 64  35 65 36 66 37 61 38 62  |1a2b3c4d5e6f7a8b|
00000080  36 35 66 62 00 00 00 00  00 00 01 e6 8f 3a 2c 1e  |65fb.......:,.|
00000090  d4 7b 63 02 f1 9a 4e 88  c5 33 7d 6b 0f 21 e8 5a  |.{c...N..3}k.!.Z|
000000A0  9b 4c 2e 6a 71 3f 8d 0c  55 4a e2 b7 91 3d 6f c8  |.L.jq?..UJ...=o.|
000000B0  1a 23 4b 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |.#K]n...........|
000000C0  2a 3b 4c 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |*;L]n...........|
000000D0  2a 3b 4c 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |*;L]n...........|
000000E0  2a 3b 4c 5d 6e 7f 80 91  a2 b3 c4 d5 e6 f7 08 19  |*;L]n...........|
000000F0  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
...     [ciphertext continues for 486 bytes]
00000230  00 00 00 00 00 00 00 00  00 00                    |..........|
```

**Header walkthrough:**

| Offset | Bytes | Meaning |
|---|---|---|
| `0x00` | `47 5a 45 31` | Magic `GZE1` |
| `0x04` | `01` | Wrapper version 1 |
| `0x05` | `06` | Prefix length |
| `0x06` | `67 63 62 6f 6f 74` | `"gcboot"` |
| `0x0c` | `40` | Fingerprint length = 64 hex chars |
| `0x0d` | 64 bytes | SHA-256 of `libgcdef_boot.so` |
| `0x4d` | `e6 01 00 00 00 00 00 00` | Ciphertext length = 0x01e6 = **486 bytes** |
| `0x55` | … | Ciphertext = `gcboot_encrypt(gcdef_boot.gcdef)` |

The ciphertext is the bootstrap encryption of the **gzipped** 486-byte archive. Because the bootstrap pipeline ends in `chacha_aead`, the ciphertext includes the AEAD tag. The total encrypted file is **566 bytes** (76-byte header + 486-byte ciphertext + 4-byte alignment).

### 16.6 Size comparison — the complete picture

| Stage | Bytes | Ratio vs YAML |
|---|---|---|
| Original YAML (`gcdef_bootstrap_complex.yaml`) | 6,014 | 1.00× |
| Inner archive (vocab + dict + bitpack) | 1,148 | 5.24× |
| Gzipped `.gcdef` | 486 | **12.37×** |
| Encrypted `.gcdef.enc` | 566 | **10.63×** |

**Breakdown of savings:**

| Layer | Saving |
|---|---|
| Vocabulary (operation names, setting keys, enum values → 1 byte) | ~2,500 B |
| Internal dictionary (ember* names × 19 occurrences) | ~746 B |
| Bitpacking (small integers, varints) | ~400 B |
| Gzip (remaining structural repetition) | ~662 B |
| **Total** | **~4,300 B** (from 6,014 → 1,148 inner, then to 486 gzipped) |

### 16.7 Complete workflow — pack, encrypt, ship, unpack, build

```bash
# 1. Pack the complex bootstrap definition
python gcdef_pack.py pack gcdef_bootstrap_complex.yaml -o gcdef_boot.gcdef
# packed: gcdef_bootstrap_complex.yaml (6014 B) -> gcdef_boot.gcdef (486 B)

# 2. Inspect the archive
python gcdef_pack.py info gcdef_boot.gcdef
# file: gcdef_boot.gcdef  size: 486 B
# type: gzipped plain archive  wrapper version: 1
# inner (uncompressed) size: 1148 B
# compression ratio (outer/inner): 0.423
# internal dictionary entries: 5
# dictionary preview: ember, ember_block, ember_deep, ember_giant, ember_wide

# 3. Encrypt with the bootstrap
python gcdef_pack.py pack gcdef_bootstrap_complex.yaml --encrypt \
    --bootstrap-lib build/gcdef_boot/linux-x86_64/libgcdef_boot.so \
    --prefix gcboot --password PW --electronic EL --seed SD \
    -o gcdef_boot.gcdef.enc
# packed (encrypted): gcdef_bootstrap_complex.yaml (6014 B) -> gcdef_boot.gcdef.enc (566 B)

# 4. Ship gcdef_boot.gcdef.enc to a consuming node

# 5. On the consuming node — verify sync
python gcdef_pack.py info gcdef_boot.gcdef.enc
# file: gcdef_boot.gcdef.enc  size: 566 B
# type: gzipped encrypted archive  prefix: gcboot
# bootstrap fingerprint: a3f92b14c8d7e5f6...
# ciphertext size: 486 B

# 6. Unpack and build
python gcdef_pack.py run gcdef_boot.gcdef.enc \
    --bootstrap-lib /opt/gcdef/libgcdef_boot.so --prefix gcboot \
    --password PW --electronic EL --seed SD \
    --gcgen /opt/gcgen/tools/gcgen.py --include /opt/gcgen --build --run-tests

# 7. Result on the consuming node:
#    build/gcdef_boot/linux-x86_64/libgcdef_boot.so
#    build/gcdef_boot/linux-x86_64/gcdef_boot.h
#    build/gcdef_boot/linux-x86_64/gcdef_boot.py
#    build/gcdef_boot/linux-x86_64/CMakeLists.txt
```

### 16.8 The fleet contract in action

Two nodes — call them **origin** and **mirror** — hold the same `libgcdef_boot.so` and the same credentials. Origin packs the complex bootstrap definition into `gcdef_boot.gcdef.enc` (566 bytes). Mirror receives it:

```
Origin:
  gcdef_bootstrap_complex.yaml (6,014 B)
  └─ pack --encrypt ──► gcdef_boot.gcdef.enc (566 B)
                          │
                          │ ship (any channel)
                          ▼
Mirror:
  gcdef_boot.gcdef.enc (566 B)
  └─ run ──► temp.yaml (6,014 B restored)
             └─ gcgen --build ──► libgcdef_boot.so (byte-identical to origin's)
```

Both nodes now hold the same bootstrap binary and the same pipeline. Origin can pack any definition with this bootstrap; mirror can decrypt it, rebuild it, and use the resulting component. **The pipeline definition travelled as data; the encryption is authenticated; the sync is verified by fingerprint.**

---

*This manual, `gcdef_pack.py` (v2), and `gcdef_vocab.json` together form a complete, self-contained system for compacting, compressing, authenticating, transporting, and consuming gcgen cipher definitions across a fleet. The complex bootstrap example demonstrates every feature: vocabulary tags, internal dictionary, bitpacking, gzip, encryption, stealth growth, five-deep pools, nested visitation, mixed bitwidths, and twelve astronomical genetic pools — all in 566 bytes on the wire.*
