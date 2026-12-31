Here is the rewritten `usage.md` tailored specifically for **`gcgen`**, the YAML-driven component factory for `genetic_cipher`. This guide shifts the focus from manual C++ template wiring to declarative YAML generation, including examples, syntax, and an explanation of the `gc_pack` (packaged/sealed component) workflow and its security benefits.

---

# `gcgen` Usage Guide: YAML-Driven Cipher Component Factory

> **Security Notice:** The mixing operations in `genetic_cipher` provide reversible data processing, **not** authenticated encryption. For production use, always terminate your pipeline with `chacha_aead` (ChaCha20-Poly1305) or route through the `pqc_crypto.hpp` post-quantum layer. `gcgen` ensures your components are built with CNSA 1.0/2.0 compliant primitives when configured correctly.

## 1. Introduction to `gcgen`
Manually wiring `GeneticCipherT` templates, mode stacks, and grain families in C++20 is error-prone. **`gcgen`** solves this by reading a single `cipher.yaml` definition and manufacturing compiled, linkable, and loadable cipher components. It generates:
- The C++ pipeline type definitions.
- A stable, versioned `extern "C"` ABI.
- Hash-pinned C++ loaders and Python `ctypes` bindings.
- Build scripts (CMake, pkg-config) and throughput test harnesses.

You define *what* the cipher should do; `gcgen` orchestrates *how* it is built across Linux, macOS, Windows, and WebAssembly.

---

## 2. `gcgen` Syntax & CLI

### Core YAML Structure
A valid `gcgen` definition requires these top-level sections:
```yaml
component:
  name: my_cipher          # Valid C identifier, namespaces all outputs
  version: 1.0.0
  prng: CryptographicPRNG  # Required for CSPRNG security

abi:
  prefix: mc               # Prefix for all C ABI symbols (e.g., mc_encrypt)
  visibility: hidden       # Hides internal symbols, exposing only the C boundary

settings:                  # Maps directly to EncryptionSettings
  diffusion_rounds: 12
  shuffle_passes: 3
  seed_bytes: 64           # Opts into SHAKE256 wide-seed derivation

pipeline:
  width: byte              # byte, word16, word32, word64, block
  ops: [shuffle, diffuse, avalanche, chacha_aead]

outputs:
  dir: build
  types: [shared, static, c_header, python, sealed] # Artifacts to generate
```

### CLI Commands
```bash
# 1. One-time fix for C++20 template traits in the upstream header
python tools/gcgen.py --fix-header genetic_cipher.hpp

# 2. Emit sources and build description (no compilation)
python tools/gcgen.py --input cipher.yaml --include .

# 3. Syntax-check all generated translation units (fast CI pre-check)
python tools/gcgen.py --input cipher.yaml --include . --lint --log lint.log

# 4. Compile the component and run the round-trip throughput harness
python tools/gcgen.py --input cipher.yaml --include . --build --run-tests
```

---

## 3. Cipher Examples: Operations, Pools, and Uses

### Example A: Fast Byte-Wide AEAD (General Purpose)
A lightweight, authenticated cipher for network payloads or small files.
```yaml
component: {name: fast_aead, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: fa, visibility: hidden}
settings: {minimum_encrypted_size: 0, diffusion_rounds: 8}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
params:
  - {name: aad, kind: bytes, default: "fast-v1"} # Injected as AEAD Associated Data
outputs: {types: [shared, python, tests]}
```

### Example B: Deep Word16 Mixer Pack (High Entropy / Data Obfuscation)
Uses advanced "mixer packs" to apply structured, multi-stage value diffusion. Ideal for local data sanitization or high-entropy requirements before archival.
```yaml
component: {name: deep_mixer, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: dm, visibility: hidden}
settings: {shape_coverage: 90.0, shape_depth: 3}
pipeline:
  width: word16
  ops:
    - scatter: {grain: [standard]}
    - arith_mul: {grain: [rotated]}      # Modular multiplication diffusion
    - avalanche: {mixers: [xor, add, rotate]} # Thorough 4-state feedback pack
    - dual_block_weave: {mixers: [xor, multiply]} # Feistel-style cross-half diffusion
    - chacha_aead
outputs: {types: [shared, static, c_header]}
```

### Example C: Multi-Pool System Cipher (Dynamic Routing)
Defines multiple distinct cipher pipelines and routes data through them dynamically using "pools". Useful for systems that need different security/throughput trade-offs per message type.
```yaml
component: {name: system_cipher, version: 2.0.0, prng: CryptographicPRNG}
abi: {prefix: sys, visibility: hidden}

# Define reusable cipher profiles
ciphers:
  fast:
    pipeline: {width: byte, ops: [shuffle, mix, chacha_aead]}
  deep:
    pipeline: {width: word16, ops: [arith_add, arith_mul, word_mix, chacha_aead]}
  wide:
    pipeline: {width: word32, ops: [word_mix, cascade, chunk_permute, chacha_aead]}

# Define how ciphers are selected and executed
pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    scope: per_message
    run: [1, 4] # 1 to 4 rounds per message
    members: [{cipher: fast, weight: 1}, {cipher: deep, weight: 5}]
  egress:
    selection: sequence
    sequence: [0, 1, 0] # Deterministic order: fast, deep, fast
    rotation: forward
    run: [1, 1]
    members: [deep, wide]

pipeline: # Fallback default pipeline
  width: byte
  ops: [shuffle, chacha_aead]

outputs: {types: [shared, python, tests]}
```
*Usage Note:* In code, you invoke pools via `sys_pool_encrypt(h, 0, 3, 42, data)` (Pool 0 = ingress, 3 rounds, seed 42).

---

## 4. How `gc_pack` Works with the `gcgen` Format

In the `gcgen` ecosystem, **`gc_pack`** refers to the **packaged, sealed, and fused component artifact** (e.g., the `.gcs` sealed blob or a fused static archive) generated directly from your YAML definition. 

Instead of distributing raw C++ headers and unoptimized shared objects, `gc_pack` is triggered by declaring specific output types:
```yaml
outputs:
  types: [shared, static, sealed]
  sealed: 
    key_env: GC_LIBRARY_KEY  # Environment variable holding the seal key
    keep_plain: false        # Delete the unsealed .so/.dll after packing
```

**The `gc_pack` Workflow:**
1. **Compilation**: `gcgen` compiles the cipher pipeline into a Position-Independent Code (PIC) static archive (`.a` / `.lib`).
2. **Sealing**: A tiny sealer (from `gc_libseal.hpp`) encrypts the archive using a key derived from `GC_LIBRARY_KEY`, producing a `.gcs` (Genetic Cipher Sealed) blob.
3. **Rewriting**: `gcgen` rewrites the generated C++ loader and Python bindings with the exact SHAKE256 hash pins of the sealed blob.
4. **Execution**: At runtime, the tailored loader decrypts the `.gcs` blob **entirely in memory** (e.g., via `memfd_create` on Linux, or a private temp file on Windows/macOS) and resolves the C ABI symbols. The raw library never touches the disk in its unpacked state.

---

## 5. Size and Obfuscation Benefits of `gc_pack`

Using the `gcgen` pack/seal mechanism provides tangible advantages over traditional C++ library distribution:

### 📦 Size Reduction
- **No Header Dependency**: Consumers do not need the massive `genetic_cipher.hpp` template tree. They only receive a small `<name>.h` C header and the packed binary.
- **Dead Code Elimination**: Because the YAML definition explicitly declares the operation sequence (e.g., `[shuffle, avalanche, chacha_aead]`), the compiler only instantiates those specific templates. Unused transforms (like `pqc` or `nested_subdivide`) are completely omitted from the final binary.
- **Archive Fusion**: By linking static archives (`-Wl,--whole-archive` or `/WHOLEARCHIVE`), multiple cipher components can be fused into a single, optimized `.so`/`.dll`, reducing I/O overhead and file count.

### 🛡️ Obfuscation & Anti-Tampering
1. **Symbol Hiding**: Setting `abi: {visibility: hidden}` ensures that tools like `nm` or `objdump` only reveal the clean C ABI boundary (e.g., `mc_encrypt`, `mc_decrypt`). Internal functions like `Avalanche::mix64` or `Scatter::permute` are inlined or stripped.
2. **Pipeline Opacity**: Without the original YAML file, a reverse engineer sees only a dense sequence of arithmetic, bitwise, and memory operations. The high-level "genetic" structure (e.g., "this is a dual-block weave followed by ChaCha AEAD") is lost in the compiled control flow.
3. **Memory-Only Execution**: The `.gcs` sealed package prevents static analysis of the unpacked library. The decryption key is never stored in the binary; it must be supplied at runtime via the environment, and the payload is wiped from memory upon unloading.
4. **Hash Pinning**: The generated loader verifies the SHAKE256 hash of the component before execution. Any attempt to patch the binary (e.g., to bypass a check or alter the operation sequence) will cause the loader to immediately abort with a tamper-detection error.

---

## 6. Next Steps
1. Copy one of the YAML examples above into a file named `cipher.yaml`.
2. Run `python tools/gcgen.py --input cipher.yaml --include . --build --run-tests`.
3. Inspect the `build/<name>/` directory to see the generated C header, Python bindings, and compiled artifacts.
4. For advanced use cases (custom C++ extensions, socket adapters, or process chains), refer to the `extensions/` and `process:` sections of the full `gcgen` specification.
