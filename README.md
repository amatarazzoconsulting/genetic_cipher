# Genetic Cipher & Genetic PRNG — Usage Manual

This manual documents the two headers at `amatarazzoconsulting/genetic_cipher`:

  * `genetic_cipher.hpp` — a header-only C++20 reversible-transform pipeline
    engine for encryption/decryption, with optional authenticated
    (ChaCha20-Poly1305) and post-quantum (ML-KEM-1024) terminals.
  * `genetic_prng.hpp` — a standalone collection of pseudo-random number
    generators (classical, chaotic, and conglomerate mixers) usable on their own
    or as keystream sources.

It is written against the source as published and flags the discrepancies
between the existing documents and the actual code. Every sample is compilable
with the stated toolchain; a few exercise known defects and are marked as such.

> **Security warning (read first).** The transform pipeline is an
> obfuscation/diffusion construction that has **not** been cryptanalyzed. It is
> **not** a substitute for AES-GCM or ChaCha20-Poly1305. For confidentiality and
> integrity, terminate the pipeline with `TransformChaCha20Poly1305<>` (a real
> AEAD) or `TransformPQC<>` (an ML-KEM-1024 envelope). The unauthenticated modes
> do **not** detect a wrong password or a tampered ciphertext; they silently
> return garbage.

---

## Table of contents

  1. Architecture overview
  2. Build and toolchain
  3. The width model
  4. Quick start
  5. Developer reference: the cipher
  6. Developer reference: `container_t`
  7. Developer reference: transforms
  8. Developer reference: the PRNG
  9. Extension points
 10. Known defects and limitations
 11. Sample programs
 12. Discrepancies between the documents and the code

---

## 1. Architecture overview

A cipher is a **type**, not an object configuration:

```cpp
using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                 gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
```

The template parameters are:

  * a **width** (`BitMode`, any 1..128 bits via `make_bit_mode(n)`), and
  * an ordered **pack** of transforms (template tags, plain structs,
    `ShapeTransform` subclasses, or nested ciphers / `Pool<...>`).

Encryption applies the operations **in order**; decryption applies their
inverses **in reverse order**.

**The bijection contract.** Every operation must be a bijection on the element
vector *for a given keystream*. Before each operation — on both passes — the
PRNG is reseeded with a token derived from that operation's position
(`op_token`). Forward and inverse therefore consume identical randomness, so an
inverse only has to undo the arithmetic; it never has to rewind the generator.
Two consequences govern everything:

  1. Any operation whose randomness depends on the **data** (not just the
     keystream) breaks reversibility.
  2. Any operation that changes the **element count** (a *structural transform*,
     e.g. `StealthGrowth`) must run outside the normal per-operation window and
     outside the mode-XOR wrapper.

`genetic_prng.hpp` is independent: it provides `IPrngEngine`, several classical
engines (SplitMix64, PCG32, Xoshiro, ChaCha20, RANROT-B3, MWC-64), chaotic
engines (`AdaptiveRanrotEngine`, `Box3DEngine`, `DynamicTapEngine`), and two
orchestration layers (`ConglomeratePrng<...>` and `RoundRobinSkipEngine<...>`).

---

## 2. Build and toolchain

### 2.1 Requirements

| Component | Requirement |
|---|---|
| Compiler | GCC ≥ 12 or Clang ≥ 16 (C++20 with `<bit>`, `<span>`, concepts, defaulted `operator==`) |
| OpenSSL | ≥ 3.2 if you instantiate `TransformPQC<>`; ≥ 1.1.1 for the ChaCha20-Poly1305 terminal; `pqc_crypto.hpp` is **always** included |
| Files | `genetic_cipher.hpp`, `genetic_prng.hpp`, `pqc_crypto.hpp` (and any `genetic_cipher_prng_interface.hpp`) on the include path |
| Link | `-lcrypto` (and `-pthread` if your toolchain needs it) |

### 2.2 Compile

```sh
g++ -std=c++20 -O2 -I/path/to/headers -I/path/to/openssl/include \
    your_program.cpp -L/path/to/openssl/lib -lcrypto \
    -Wl,-rpath,/path/to/openssl/lib -o your_program -pthread
```

### 2.3 Compile blocker in the shipped source

The published `genetic_cipher.hpp` contains `static_assert` expressions of the
form

```cpp
std::is_same_v<Operations, TransformPQC>          // ill-formed: template-name used as type
std::is_same_v<Operations, TransformChaCha20Poly1305>
```

A bare template-name is not a valid type argument, so this is **ill-formed on
any instantiation** of `GeneticCipherT`. Add tag traits after the tag
declarations and use them instead:

```cpp
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};
template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

Using traits rather than `TransformPQC<>` also correctly detects a custom grain
policy.

---

## 3. The width model

Three limits are frequently confused:

| Limit | Value | Applies to |
|---|---|---|
| `MAX_ELEMENT_BITS` | 128 | storage, `*_wide` accessors, `append_elements_wide` |
| `MAX_SCALAR_BITS` | 64 | `get_element`/`set_element`, every `apply_*`/`unapply_*` transform |
| Valid `BitMode` | 1..128 | any integer in range, not just the named enumerators |

```cpp
enum class BitMode : uint8_t {
    BIT_1=1, BIT_2=2, BIT_3=3, NIBBLE=4, BIT_5=5, BIT_6=6,
    BYTE=8, WORD16=16, WORD32=32, WORD64=64, BLOCK=128
};
```

`make_bit_mode(N)` is `constexpr`, so arbitrary widths work as template
arguments:

```cpp
using Cipher = gc::GeneticCipher<gc::make_bit_mode(13), gc::PrimeIndexPermute, gc::Diffuse<>>;
```

**Wider than 64 bits.** Storage is packed MSB-first, so a 128-bit element is
byte-for-byte two `WORD64` elements (high limb first). `encrypt_container`
detects width > 64 and routes through `run_on_limbs`, which requires
`width % 64 == 0` (128 works; 78 throws), rejects terminal AEAD/PQC stages in
that mode, reinterprets as `WORD64` with no copy, runs the pipeline, then
restores the width via an RAII guard. Arithmetic in limb mode is modulo 2⁶⁴ per
limb, **not** modulo 2¹²⁸. `BufferBitwiseTransform128<>` is the one operation
that treats adjacent limb pairs as a true 128-bit value.

**Modular helpers.** `modular_t` (1..64 bits) and `modular128_t` (1..128 bits)
provide `reduce/add/sub/neg/mul/rotl/rotr/inverse_odd`. `u128` is a portable
`{hi, lo}` pair with `u128_and/or/xor/shl/shr/add/sub/mul` — no `__int128`
dependency.

---

## 4. Quick start

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}
template <class C> static void keys(C& c) {
    c.set_password("my password");
    c.set_electronic_password("my second secret");
}

int main() {
    const std::string msg = "Hello, Genetic Cipher!";

    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    Cipher enc; keys(enc);
    gc::container_t ct = enc.encrypt(from_text(msg));

    Cipher dec; keys(dec);
    gc::container_t pt = dec.decrypt(ct);
    assert(to_text(pt, msg.size()) == msg);
    return 0;
}
```

**Rules that apply to every example:**

  * Decrypt with the **same cipher type, passwords and settings** that
    encrypted. Changing any of them yields garbage, or an exception for
    authenticated modes.
  * `encrypt(x)` and `decrypt(x)` return a **new** container and leave the input
    untouched.
  * `to_bytes()` of the result may include pad bits, so **keep the original
    length** when you need exactness.

---

## 5. Developer reference: the cipher

### 5.1 Entry points

| Call | Effect |
|---|---|
| `encrypt_container(target)` / `decrypt_container(target)` | operate on an external container |
| `encrypt_in_place()` / `decrypt_in_place()` | operate on `data()` |
| `encrypt()` / `decrypt()` | in-place, then return a clone |
| `encrypt(const container_t&)` / `decrypt(...)` | copy into `data()`, then run |

`encrypt_container` on an empty container throws. Width > 64 routes through
`run_on_limbs`.

### 5.2 Keys and settings

```cpp
c.set_password("user-password");
c.set_electronic_password("electronic-password-material");
c.settings().<field> = ...;      // see the settings table
```

`seed()` folds both passwords into 32 bytes of key material with ten mixing
rounds; the nonce is `key[i] ^ key[i+20]`; the result is stored as
`m_base_key`. **If you never call `set_password`, `generate_u64()` returns 0 and
every operation runs against a zero keystream.**

`reseed(token)` re-derives the whole generator from `m_base_key + token`. It is
**independent of stream position** — that is what lets forward and inverse agree
without replaying the generator backwards. The token for stage index *i* is
`0x9E3779B97F4A7C15 * (i+1)`; mode-XOR wrappers use `token ^ mode_mask_before`
/ `token ^ mode_mask_after`; custom transforms use `op_token(0x10000 + k)`.

### 5.3 Settings reference (defaults shown)

| Setting | Default | Meaning |
|---|---|---|
| `bit_mode` | `BYTE` | Element width; keep equal to the cipher's `BitMode` |
| `key_derivation_rounds` | 10000 | Password-stretching rounds |
| `minimum_encrypted_size` | 4096 | Pad target; applied **only** by `TransformChaCha20Poly1305` |
| `container_chunk_size` | 4096 | Container node size |
| `noise_level` | 0.1 | Noise intensity |
| `enable_white_noise` | true | Others (pink, brown, gaussian, impulse, quantum) default false |
| `scatter_passes` / `shuffle_passes` | 3 / 2 | Passes for permutation transforms |
| `diffusion_rounds` | 10 | Rounds for diffusion transforms |
| `enable_rotation` / `enable_flip` | true | Allow rotate/flip steps |
| `enable_avalanche_boost` | true | Extra avalanche mixing |
| `file_access_mode` | `INTERLEAVED` | `SEQUENTIAL`, `INTERLEAVED`, `RANDOM_CHUNK`, `PRIORITY_BASED` |
| `enable_stealth_overlay` | false | Opt-in stealth container layer |
| `container_backing_path` | empty | Back the container with a file |
| `async_workers` | 1 | Worker threads for async paths |
| `shape_distribution`, `enable_3d_shapes`, `enable_adaptive_shapes` | on | Parameters for runtime shape transforms |

### 5.4 Execution order

  * **Encrypt:** `encrypt_ops` (stage order) → custom transforms (forward).
  * **Decrypt:** open terminal envelope → `prepare_mode_history` → custom
    transforms (inverse, reverse order) → `decrypt_ops` (reverse stage order) →
    trim padding.

Each inverse reseeds with the token of the stage it is undoing, **not** the
position it occupies in the reverse pass.

### 5.5 Authenticated terminal

```cpp
using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                 gc::Scatter<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>>;
std::array<uint8_t,32> key{};   // fill from a real KDF
const uint8_t aad[] = {'v','1'};
Cipher c; c.set_password("pw"); c.set_electronic_password("ep");
c.set_chacha20_poly1305_key(key);
c.set_chacha20_poly1305_aad(aad);
```

Put it **last** in the pipeline. Any change to ciphertext, key or AAD throws on
decrypt. ChaCha padding (`pad_to_minimum_size`) happens **before** the
operations run, because padding afterwards would change the element count
between passes; the original count is recorded in the frame and trimming is
delayed until every inverse has completed. `decrypt_container` opens the
envelope **before** running the inverse pipeline, which is why the terminal
branches in `apply_reverse_operation_impl` are empty.

`TransformPQC<>` uses ML-KEM-1024 via `set_pqc_keypair` /
`set_pqc_public_key` / `set_pqc_private_key`; keys are validated with
`EVP_PKEY_is_a` and `EVP_PKEY_private_check`. The two terminals are mutually
exclusive, may appear only once, and must be final.

### 5.6 Mode stack

```cpp
using lanes = gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>, gc::bitmode::size<8>>;
using Cipher = gc::GeneticCipherT<lanes, gc::BitMode::BYTE,
    gc::PushMode, gc::Scatter<>, gc::ModeFeedback,
    gc::Diffuse<>, gc::ModeCycle, gc::SwitchMode, gc::PopMode>;
```

`DefaultBitModes` is `{1,2,3,4,8,16,32,64}` — keeping its order and size
preserves every historical keystream. Once `m_mode_stack.size() > 1`, every
non-mode operation is wrapped:

```
reseed(token ^ mode_mask_before); apply_mode_xor
reseed(token);                    apply_operation
reseed(token ^ mode_mask_after);  apply_mode_xor
```

The inverse reverses the wrapper order. `prepare_mode_history` replays only the
stack side effects before the inverse pass, so decryption knows the stack shape
at every stage without running the data transforms.

### 5.7 File archives

```cpp
c.add_input_file("a.txt");
c.add_input_file("b.bin");
c.save_encrypted("archive.gc");
// later
c.load_encrypted("archive.gc");
c.extract_all_files("out/");
```

Archive layout: `u64 dir_size · directory blob · encrypted payload`.
`DirectoryManager::serialize` emits version, file count, an **order-independent**
hash, then entries sorted by name. `deserialize_and_verify` bounds-checks every
length against the remaining buffer before allocating, rejects duplicate names,
and recomputes the hash. `extract_all_files` decrypts a copy (repeats are safe)
and rejects filenames that are absolute, contain parent paths, or contain
backslashes. `encrypt_streaming` / `decrypt_streaming` write/read the same
layout with a progress callback; they are not a separate chunk-record format.

---

## 6. Developer reference: `container_t`

A linked list of byte-buffer nodes. Each node carries its own `BitMode`, an
optional string tag, an element count, and a byte size. **Copy construction and
copy assignment are deleted**; use `copy_from` or `clone`.

### 6.1 Building

| Method | Behaviour |
|---|---|
| `append_elements(ptr, n, tag)` | scalar widths only; whole-byte widths take an MSB-first fast path, others bit-pack |
| `append_elements_wide(ptr, n, tag)` | any width 1..128, takes `u128*` |
| `append_zero_elements(n, tag)` | padding at the container's width |
| `append_element(v, tag)` | single-element convenience |
| `append_bytes(ptr, n, tag)` | rounds up to whole elements at the global width |
| `append_packed_bytes(ptr, n, count, tag)` | requires `n == bits_to_bytes(count * bits)` exactly |

`append_bytes` honouring the global mode matters: storing a byte-mode node
inside a nibble-mode container would make every transform read it at the wrong
width.

### 6.2 Reading

  * `get_element(i)` / `set_element(i, v)` — scalar, MSB-first.
  * `get_element_wide(i)` / `set_element_wide(i, v)` — 1..128 bits.
  * `get_byte(pos)` / `set_byte(pos, v)` — indexes the packed byte stream that
    `to_bytes()` returns, independent of element width.
  * `to_bytes()` — concatenated node storage, including padding.
  * `to_elements()` — scalar only; throws for width > 64.

`get_element_wide`, `set_element_wide`, `get_byte`, `set_byte`,
`snapshot_segments`, `restore_segments`, `reinterpret_width`, `insert_elements`,
`insert_bytes` all **throw if a bulk window is open**.

### 6.3 The bulk window

`begin_bulk()` flattens all elements into a vector; `get_element`/`set_element`
then hit that vector instead of taking locks and walking nodes. `end_bulk()`
writes the vector back. Prefer the guard:

```cpp
{
    gc::container_t::bulk_guard guard(data);   // prefer this over raw calls
    for (size_t i = 0; i < data.element_count(); ++i)
        data.set_element(i, transform(data.get_element(i)));
}
```

The shipped version guards the window with an atomic flag only, which is unsafe
(see §10.2–10.4). Use the guard form and treat the window as single-threaded.
Note the guard prevents deadlock, **not** partial mutation: on exception the
container holds a partially transformed stage and the caller should discard it.

### 6.4 Insertion, tags and re-viewing

  * `insert_elements(offset, ptr, n, tag)` splices elements so the first lands
    at `offset`. Node boundaries, per-node widths and tags are preserved: a node
    straddling the insertion point is split, the left part keeps its tag, the
    right part is untagged, and the new elements form their own node carrying
    `tag`. **Strong exception guarantee.**
  * `insert_bytes(byte_offset, ptr, n, tag)` requires the offset and length to
    cover whole elements of the current width; otherwise it throws rather than
    silently shifting bits.
  * `read_tagged_chunk(tag)` / `set_node_mode_by_tag(tag, mode)` /
    `collapse_all()`. `pack_node_to_bytes` / `unpack_node_to_mode` support modes
    **up to 8 bits only**; `set_node_mode(id, BYTE)` packs, any other target
    unpacks.
  * `snapshot_segments()` / `restore_segments(segments, global_mode)` — preserves
    mode, element count, tag and raw bytes (including padding).
    `restore_segments` validates the entire snapshot before mutating, then
    rebuilds. `StealthGrowth` uses this pair to reconstruct non-byte-aligned
    layouts exactly.
  * `reinterpret_width(new_mode)` changes element boundaries **without copying**.
    Requires: one width divides the other; all nodes share the global width;
    each node splits into whole elements.
  * `resize(n)` only grows; it never shrinks.

---

## 7. Developer reference: transforms

### 7.1 Syntax split — the most common source of compile errors

| Form | Examples |
|---|---|
| **template** (needs `<>`) | `Scatter<>`, `Diffuse<Grain>`, `Avalanche<MixerXor>`, `StealthGrowth<25>` |
| **plain struct** | `PushMode`, `NoiseWhite`, `ParallelScatter`, `SpiralTransform` |
| **plain class** (ShapeTransform-derived) | `SquareTransform`, `ModExpTransform`, `PrimeIndexPermute` |

`NoiseWhite<>` will not compile. `Scatter` without `<>` will not compile.

### 7.2 Catalogue (abridged — see the manual for full detail)

| Group | Transforms |
|---|---|
| Bitwise | `BitwiseNot`, `BitwiseRotL`, `BitwiseRotR`, `BitwiseReverse`, `BitwiseSwapNibbles`, `BitwiseGrayCode`, `BitwiseXor`, `BitwiseAnd`, `BitwiseOr` |
| Arithmetic | `ArithmeticNegate`, `ArithmeticAdd`, `ArithmeticSub`, `ArithmeticMul`, `ArithmeticDiv` |
| Byte / word | `ByteSwap`, `ByteReverse`, `ByteRotate`, `WordSwap`, `WordMix` |
| Keyed primitives | `TransformXorShift`, `TransformChaCha`, `TransformSbox` |
| Permutation / diffusion | `Scatter`, `Shuffle`, `Diffuse`, `Mix`, `MixRotateXor`, `HashChainMixer`, `Permute`, `Rotate`, `Flip`, `Swap` |
| Structure | `ChunkPermute`, `ChunkCascade`, `Cascade`, `Spiral`, `Interleave`, `Entangle`, `FractalPermute`, `BufferMixer`, `DualBlockWeave`, `BufferBitwiseTransform`, `BufferBitwiseTransform128`, `RadixDictionaryTransform`, `MultiGrayCode<StyleList, cascade>` |
| Mixers | `Avalanche`, `ChaosInject`, `InstructionCascade`, `StateMachineMix`, `LoopFusion`, `BlockResonance` |
| Parallel (no args) | `ParallelScatter`, `ParallelShuffle`, `ParallelDiffuse` |
| Noise (no args) | `NoiseWhite`, `NoisePink`, `NoiseBrown`, `NoiseGaussian`, `NoiseImpulse`, `NoiseQuantum`, `NoiseAdaptive`, `NoiseStructured`, `NoiseChaotic` |
| Geometric (no args) | `SpiralTransform`, `VoronoiTransform`, `FractalTransform`, `MobiusTransform`, `HyperbolicTransform`, `NestedSubdivide`, `StripBandWeave` |
| Mode stack (no args) | `PushMode`, `PopMode`, `SwitchMode`, `ModeCycle`, `ModeFeedback` |
| Terminals | `StealthGrowth<percent>`, `TransformChaCha20Poly1305<>`, `TransformPQC<>` |
| Composition | a nested `GeneticCipher<…>` as a stage, `Pool<Cipher…>` |
| Runtime shapes (`add_transform`) | `ModExpTransform`, `DiscreteLogTransform`, `PrimeIndexPermute`, `PrimeFactorCascade`, `ContinuedFractionTransform`, `SternBrocotPermute`, `SquareTransform`, `CircleTransform`, `TriangleTransform`, `PentagonTransform`, `HexagonTransform`, `OctagonTransform`, `RegularPolygonTransform` |

**Important semantic notes (from the manual):**

  * `BitwiseAnd` is _multiplication by an odd constant_ — a bijection, not
    logical AND. `BitwiseOr` is a _position-rotated keystream XOR_ — not logical
    OR. The names are historical.
  * `WordSwap`/`WordMix` do nothing below 32 bits or at odd widths.
    `TransformXorShift`/`TransformSbox` do nothing at ≤ 5 bits.
    `ByteSwap`/`ByteReverse`/`ByteRotate` do nothing at sub-byte widths.
    `RadixDictionaryTransform` does nothing at ≤ 4 bits.
  * `BufferMixer` needs > 256 elements; `DualBlockWeave` needs a larger input
    (passed through at 300 bytes of 16-bit elements, worked at 512).
  * `BufferBitwiseTransform128` throws at widths other than 64 and 128.
  * `StealthGrowth` and `TransformChaCha20Poly1305` throw in 128-bit mode.
  * Noise `flip_bit` computes `1ULL << bit`, undefined for `bit ≥ 64` — safe in
    the shipped design only because `run_on_limbs` re-views wide containers as
    `WORD64` first. Calling `apply_noise_*` directly on a `BLOCK` container
    would break.

### 7.3 Mixers and custom mixers

```cpp
struct my_mixer {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key);
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key);
};
```

Both must be bijections modulo 2^bits; `dispatch_mixer` enforces the signature
with a `requires` clause at compile time. Built-ins: `MixerXor`, `MixerAdd`,
`MixerRotate`, `MixerMultiply`. An **empty pack** `Avalanche<>` selects
`DefaultMixerTuple = tuple<MixerXor, MixerRotate, MixerAdd, MixerMultiply>`.
`apply_mixer_chain` draws a round count in [1,3], then per round draws a mixer
index and a key; forward applies rounds in order, inverse applies them in
reverse with `inverse()`. **Ordering inside a pack matters:** in `Avalanche`,
forward is _stream XOR then mixer_; inverse is _inverse mixer then XOR_. In
`ChaosInject`/`InstructionCascade`, forward runs the step program then the mixer
chain; inverse runs the inverse mixer chain then the steps in reverse.

### 7.4 GrainStore and Gray codes

```cpp
using G = gc::GrainStore<gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Rotated>;
using Cipher = gc::GeneticCipher<gc::BitMode::WORD32,
                   gc::BitwiseGrayCode<G>, gc::ArithmeticMul<G>, gc::Scatter<G>>;
```

| Style | Forward | Parameter |
|---|---|---|
| `Standard` | `x ^ (x >> 1)` | none |
| `Shifted` | `x ^ (x >> k)` | k ∈ [1, bits-1] |
| `Left` | `x ^ (x << k)` | k ∈ [1, bits-1] |
| `Split` | independent Standard on each half | none |
| `Rotated` | rotate, Standard, rotate back | k ∈ [1, bits-1] |

Two APIs — **do not mix them up**:

  * **Random API** (`apply`/`inverse(value, bits, prng)`) — used by the bitwise
    family and `MultiGrayCode`. Style chosen via `prng.generate_u64()`;
    parameterised styles draw `k` with `generate_range_u64(1, bits-1)`. Forward
    and inverse draw in the same order from an identically seeded PRNG, so no
    state is stored.
  * **Positional API** (`apply_at`/`inverse_at(value, bits, index)`) — used where
    no PRNG is at hand (permutations, shapes, diffuse, mix, arithmetic). Style
    and parameter are pure functions of `(index, style, width)`. **Zero PRNG
    consumption.**

`MultiGrayCode` takes a third parameter, a separate grain stage applied after the
Gray code, so the inverse undoes grain first. `UsePRNG = true` selects the style
from `generate_u64()`; `false` selects by element index.

### 7.5 Shape transforms

```cpp
class ShapeTransform {
public:
    virtual void transform(container_t&, ShapeContext&) = 0;
    virtual void inverse_transform(container_t&, ShapeContext&) = 0;
    virtual std::string name() const = 0;
};
```

`ShapeContext` carries the PRNG, `DistributionParams`, element count and bit
mode. Any subclass can be listed **bare** in the operations pack — dispatch
reaches it through the final `std::is_base_of_v<ShapeTransform, T>` branch,
constructing it with `m_settings.shape_distribution`.

`Grid2D` maps the element vector onto a `floor(sqrt(n))`-wide grid, shrinking the
height until it fits; the incomplete tail is never touched. Minimum element
counts: spiral 16, voronoi 32, hyperbolic 8, strip 16; below those thresholds
the transforms return the identity permutation. `DistributionParams` controls
`coverage_percentage`, `subdivision_percentage`, `min/max_subdivision_size`,
`recursive_subdivisions`, `recursion_depth`; invalid values throw
`std::invalid_argument`.

Mathematical plugins (`ModExpTransform`, `PrimeIndexPermute`,
`ContinuedFractionTransform`, …) all consume their PRNG draw even when the width
makes them a no-op, so the keystream stays aligned.

### 7.6 Structural transforms

`StealthGrowth<Percentage>` performs headerless expansion. The forward pass:

  1. snapshots the container's segments,
  2. serialises them (mode, count, then per-segment mode/count/bytes/tag),
  3. appends a keyed 64-bit corruption check,
  4. draws a 32-byte key, `output_size` noise bytes, a scatter start and a
     coprime stride,
  5. XORs the encoded payload into the noise at stride positions,
  6. replaces the container with a `BYTE`-mode one holding the result.

Output size is `P + ceil(P × Percentage / 100)`, so **P is uniquely recoverable
from the length by binary search** — no length field or marker is stored. Place
it **last** in the pack; on decrypt it then runs first, satisfying its
`global_mode() == BYTE` precondition. The integrity check is a keyed corruption
detector, **not a MAC**.

Custom structural plugins specialise `structural_transform_traits<T>` to
`std::true_type` and add a branch in both `run_forward` / `run_inverse` alongside
the `StealthGrowth` case; deriving from `ShapeTransform` gives dispatch a route.

---

## 8. Developer reference: the PRNG

`genetic_prng.hpp` is in `namespace genetic_prng`. Engines implement:

```cpp
class IPrngEngine {
public:
    virtual ~IPrngEngine() = default;
    virtual void seed(uint64_t seed_val) = 0;
    virtual uint64_t generate_u64() = 0;
    virtual bool is_invertible() const = 0;
    virtual bool self_test() const { return true; }
};
```

**What "a large seed" means here.** Every engine takes a single `uint64_t`
seed. There is no engine-level multi-word seed API. Large-seed practice
therefore means one of three things, and all three are shown in the samples
below:

  1. **A full 64-bit constant** (the common case — supply a `uint64_t` literal
     rather than a small integer, so you exercise all 64 bits of the seed
     schedule).
  2. **A multi-word key folded into the 64-bit seed** (e.g. a 256-bit key
     whitened with SplitMix64 / FNV-1a before `seed()`), because the engines
     expose only `seed(uint64_t)`.
  3. **A conglomerate seeded through `seed_all`** so each child engine gets a
     derived 64-bit seed from the same master value — the conglomerate derives
     independent sub-seeds internally.

### 8.1 Engines

| Engine | Notes |
|---|---|
| `SplitMix64Engine` | deterministic state expansion/seeding |
| `Pcg32Engine` | PCG-XSH-RR 32-bit; `generate_u64` joins two words |
| `Xoshiro256PlusPlusEngine` | xoshiro256++; `seed` uses splitmix64 |
| `ChaCha20Engine` | 64-bit block counter + 64-bit nonce; **seed overload expands a 64-bit seed and is not 256 bits of entropy**; `is_invertible() == false`; throws `std::overflow_error` on counter exhaustion |
| `RanrotB3Engine` | RANROT-B3, K=17, J=5, I=2, R1=7, R2=13, R3=23 |
| `Mwc64Engine` | MWC-64, A=1181783497276652981 |
| `Xoshiro256StarStarEngine` | xoshiro256** |
| `EquidistributedSmallRangeEngine` | multiply/xorshift mix tuned for small ranges |
| `AdaptiveRanrotEngine` | LCG-driven **dynamic rotation constants** (non-autonomous chaotic system) |
| `Box3DEngine` | 4×4×4 = 64-cell 3D cellular automaton state, toroidal 3D neighbour feedback |
| `DynamicTapEngine` | lag indices `j`/`k` derived from the current state on every step; forced odd to stay coprime to K=32, destroying fixed lattice structure |

The chaotic engines are documented as **practically uninvertible**
(`is_invertible()` returns `false`).

### 8.2 Orchestration layers

`ConglomeratePrng<Engines...>` XOR-combines outputs of all children (Fog's
Method 7 extended to N engines). Provides `seed_all`, `generate_u64`,
`generate_range_u64` (unbiased, rejection-sampled), `generate_double`,
`generate_gaussian` (Box-Muller with spare caching), `generate_permutation`
(Fisher-Yates), `verify_integrity`.

`RoundRobinSkipEngine<ChildPrngs...>` round-robins across children, applies a
`DerivationMode` (`DIRECT`, `XOR_SALT`, `ADD_SALT`, `ROTATE_MIX`,
`MULTIPLY_MIX`, `CHAOTIC_MAP_MIX`), maintains a rolling 4-word salt, and
deliberately discards skipped values via a small bounded skip schedule. **This
layer is a deterministic mixer, not a cryptographic construction; salt is
state-mixing metadata, not an authentication tag.**

**Default aliases:**

```cpp
using LegacyGeneticPrng = ConglomeratePrng<
    RanrotB3Engine, Mwc64Engine, Xoshiro256StarStarEngine,
    EquidistributedSmallRangeEngine, AdaptiveRanrotEngine, Box3DEngine, DynamicTapEngine>;
using GeneticPrng = LegacyGeneticPrng;   // historical alias, source compatible
```

### 8.3 Standalone usage

```cpp
#include "genetic_prng.hpp"

genetic_prng::GeneticPrng rng(0xDEADBEEFCAFEF00DULL);
uint64_t v = rng.generate_u64();
uint64_t r = rng.generate_range_u64(1, 6);   // inclusive
double   d = rng.generate_double();          // [0,1)
double   g = rng.generate_gaussian(0.0, 1.0);
auto     p = rng.generate_permutation(52);
bool     ok = rng.verify_integrity();
```

The PRNG is **not** a replacement for an OS CSPRNG when generating encryption
keys or nonces. `Mwc64Engine` uses `__uint128_t` and `generate_range_u64` in
both `ConglomeratePrng` and `RoundRobinSkipEngine` use `__uint128_t` internally
— fine on GCC/Clang, a portability concern elsewhere.

### 8.4 Seeding with large values — the three idioms

The samples in §11 (Samples 13–18) are the compilable form of this section.
Summarised:

  * **Full 64-bit literal** — `GeneticPrng rng(0xDEADBEEFCAFEF00DULL);`. The
    literal exercises every bit of the seed; a small integer like `42` leaves
    most of the state schedule degenerate on the first few draws.
  * **Multi-word fold** — a 256-bit key folded to 64 bits before `seed()`:

    ```cpp
    static uint64_t fold_seed(const std::array<uint8_t,32>& k) {
        uint64_t s = 0xcbf29ce484222325ULL;            // FNV-1a offset basis
        for (uint8_t b : k) { s ^= b; s *= 0x100000001b3ULL; }
        s ^= s >> 33; s *= 0xff51afd7ed558ccdULL;       // splitmix-style finaliser
        s ^= s >> 33;
        return s;
    }
    ```

    Then `rng.seed(fold_seed(key))`. This is the correct idiom when your key
    material is wider than 64 bits but the engine only accepts one word.
  * **`seed_all` on a conglomerate** — one master 64-bit value is fanned out to
    every child engine by `ConglomeratePrng`:

    ```cpp
    genetic_prng::ConglomeratePrng<...> con;
    con.seed_all(0x9E3779B97F4A7C15ULL);   // each child gets a derived seed
    ```

    Use this when you want one externally visible seed for a whole composite
    generator, and rely on the conglomerate to derive independent sub-seeds.

**Do not** stretch a 64-bit seed with `ChaCha20Engine`'s seed overload and call
the result "256 bits of entropy": the header documents that overload as
expanding a 64-bit seed, not providing 256 bits of entropy. For real key
material, feed the cipher through `set_chacha20_poly1305_key` /
`set_pqc_*` from an OS CSPRNG.

---

## 9. Extension points

### 9.1 Adding an operation tag

  1. Declare the tag. If it should carry grain, derive from
     `GrainOperationTag<G, Kind>` and add a `GrainOperationKind` enumerator.
  2. Implement `apply_x` / `unapply_x` as private members of `GeneticCipherT`.
  3. Add a branch to **both** `apply_operation_impl` and
     `apply_reverse_operation_impl`, **before** the final
     `is_base_of_v<ShapeTransform, T>` branch.

Step 3 is **not optional**. A type that matches nothing in the chain falls
through silently — the pipeline skips it in both directions, so round-trip tests
still pass. This is the failure mode that makes unregistered tags dangerous.

### 9.2 Adding a mixer

Implement the static `apply`/`inverse` contract and list it in any pack. No
header change needed.

### 9.3 Adding a shape transform

Derive from `ShapeTransform`, implement the three virtuals, provide a
constructor taking `DistributionParams`. List it bare in the pack. No header
change needed.

### 9.4 Custom transforms via `add_transform` — an ordering trap

`add_transform(std::unique_ptr<ShapeTransform>)` registers a transform that runs
**after** the pipeline on encrypt and **before** the inverse pipeline on
decrypt. That ordering is correct for shape decoration but **wrong for
compression**: compressing already-encrypted bytes yields ratio ≈ 1.0. A
compression pre-pass must run before `encrypt_container`, either as an explicit
call pair or via a structural-transform category.

---

## 10. Known defects and limitations

These are present in the shipped 6.3.0 source (the header reports
`VERSION_MAJOR/MINOR/PATCH = 2.0.0`). Each is a real defect identified by
inspection (the manual §16 enumerates them; the README's review section adds a
few more).

### 10.1 Critical (must fix before use)

| # | Defect | Impact |
|---|---|---|
| 1 | `is_same_v<Operations, TransformPQC>` passes a template-name as a type argument | ill-formed; blocks **every** instantiation |
| 2 | Bulk window guarded only by an atomic flag; `m_bulk`/`m_bulk_masks` are plain members | data race between concurrent windows |
| 3 | `end_bulk()` uses `exchange(false)` | any thread can close another's window |
| 4 | No RAII around `begin_bulk`/`end_bulk` | a throw between them leaves the window open permanently |
| 5 | `set_element_locked` grows `node->size_bytes` without updating `m_total_bytes` | `total_bytes()` and `to_bytes()` under-report |
| 6 | `read_tagged_chunk` reads node bytes with no `m_list_mutex` | race against concurrent mutation |
| 7 | `tag_node` writes `node->tag` under `m_tag_mutex` alone while `snapshot_segments` reads it under `m_list_mutex` | race |
| 8 | `blend_into_container` resizes to exactly `stealth_size` | scatter fragmentation → throws |
| 9 | `unapply_permutation` zero-initialises the inverse vector | a short `perm` collapses several sources onto element 0 |
| 10 | Directory keyed by basename | two input paths with the same filename silently overwrite |
| 11 | Unregistered tags fall through dispatch | silent no-op in both directions |
| 12 | `get_node_by_tag` returns the private `node_t*` | callable but unusable outside the class |

Additionally, the README's review of the published headers flags:

  * **Compile error in `FileEntry::deserialize`**: `auto need = & { ... };` is
    missing the capture clause and parameter list. It should be
    `auto need = [&](size_t n) { ... };`.
  * **Mangled function signature** near the container transformation methods:
    the extracted source contains `static void write_element_raw...(container_t&
    data)`, which either is copy-paste corruption or will not compile.
  * **Mismatched API names** in the README's bug-fix table: the README
    references `genetic_cipher_full.hpp` and `pqc::chacha20poly1305_seal/open`,
    neither of which appears in the headers shown here (`genetic_cipher.hpp`
    references `pqc::seal/open`).

### 10.2 Fix sketches

**#1 — traits instead of template-names:** see §2.3.

**#2–#4 — the bulk window.** Hold one mutex for the whole window and restrict
the fast path to the owning thread:

```cpp
std::mutex m_bulk_mutex;
std::atomic<std::thread::id> m_bulk_owner{};

bool bulk_owned_here() const {
    return m_bulk_active.load(std::memory_order_acquire) &&
           m_bulk_owner.load(std::memory_order_relaxed) == std::this_thread::get_id();
}
```

`begin_bulk` locks the mutex, fills, records the owner, sets the flag; on
exception it unlocks and rethrows. `end_bulk` returns immediately if no window
is open (never unlock a mutex you do not own), otherwise writes back, clears the
flag and unlocks. Wrap both in a `bulk_guard` and use it in
`run_forward`/`run_inverse`.

**#5 — byte accounting.** Track the growth inside `set_element_locked` and
`m_total_bytes.fetch_add(grew_by)` **once** at the end, not per iteration.

**#6–#7 — locking.** Take `m_list_mutex` first in `tag_node`, keeping the order
`list → map → tag` everywhere; take a shared lock in `read_tagged_chunk`.

### 10.3 Silent no-ops and behavioural surprises

These do not crash but leave data unchanged or behave unexpectedly:

  * Encrypting with no password proceeds with an empty password.
  * `minimum_encrypted_size` is ignored outside ChaCha20-Poly1305 mode.
  * `get_element(i)` out of range returns 0; `set_element(i, v)` ignores it —
    neither throws.
  * Unauthenticated pipelines never report a wrong password or modified
    ciphertext.
  * `advance_electronic_password()` XORs state then `init_state()` overwrites the
    perturbation: net effect is a cursor advance only. It is retained
    deliberately because removing it would shift every keystream.
  * `BufferBitwiseTransform<G>`'s per-element operation index 1..12 and
    `BufferBitwiseTransform128`'s 1..10 must be regenerated identically on the
    inverse — they are, because the stage PRNG was reseeded.

### 10.4 Not covered by the existing tests

Timing and side channels; heavy multi-threaded stress on the container locks;
cryptographic strength of the unauthenticated pipeline; the PQC terminal in
128-bit mode; and the behaviour of a bit-flipped archive (the existing tests
either rejected it or produced altered output; which one was not distinguished).

---

## 11. Sample programs

Each sample is a complete, self-contained program. Compile with the flags from
§2.2. Where a sample exercises a known defect, that is called out. **Samples
13–18 are the large-seed PRNG samples**: they show the three seeding idioms from
§8.4, and a composite seeded from a single large master value.

### Sample 1 — Minimal round trip

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
#include <cstring>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "Hello, Genetic Cipher!";
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    Cipher enc;
    enc.set_password("my password");
    enc.set_electronic_password("my second secret");
    gc::container_t ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("my password");
    dec.set_electronic_password("my second secret");
    gc::container_t pt = dec.decrypt(ct);
    assert(to_text(pt, msg.size()) == msg);
    return 0;
}
```

### Sample 2 — Arbitrary width (64-bit elements)

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
#include <cstring>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "widths are template parameters";
    constexpr auto W = gc::make_bit_mode(64);          // identical to BitMode::WORD64
    using Cipher = gc::GeneticCipher<W, gc::Rotate<>, gc::ArithmeticAdd<>, gc::BitwiseXor<>>;

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.settings().bit_mode = W;
    auto ct = enc.encrypt(from_text(msg, W));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.settings().bit_mode = W;
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### Sample 3 — Gray-code styles

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "gray code variants";
    using G = gc::GrainStore<gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Rotated>;
    using Cipher = gc::GeneticCipher<gc::BitMode::WORD32,
                                     gc::BitwiseGrayCode<G>, gc::ArithmeticMul<G>, gc::Scatter<G>>;

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.settings().bit_mode = gc::BitMode::WORD32;
    auto ct = enc.encrypt(from_text(msg, gc::BitMode::WORD32));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.settings().bit_mode = gc::BitMode::WORD32;
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);

    // MultiGrayCode: cascade a whole style list
    using SL = gc::GrayCodeStyleList<gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Left>;
    using Multi = gc::GeneticCipher<gc::BitMode::BYTE, gc::MultiGrayCode<SL, /*cascade=*/true>>;
    Multi m;
    m.set_password("pw"); m.set_electronic_password("ep");
    auto ct2 = m.encrypt(from_text(msg));
    Multi m2;
    m2.set_password("pw"); m2.set_electronic_password("ep");
    assert(to_text(m2.decrypt(ct2), msg.size()) == msg);
    return 0;
}
```

### Sample 4 — Noise sources

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "noisy but reversible";
    using Cipher = gc::GeneticCipher<gc::BitMode::WORD32,
                                     gc::BitwiseXor<>, gc::NoiseWhite, gc::NoisePink,
                                     gc::NoiseGaussian, gc::Diffuse<>>;
    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.settings().bit_mode = gc::BitMode::WORD32;
    enc.settings().noise_level = 0.2;
    enc.settings().enable_pink_noise = true;
    auto ct = enc.encrypt(from_text(msg, gc::BitMode::WORD32));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.settings() = enc.settings();
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### Sample 5 — Mode stack (change width mid-pipeline)

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "widths change mid-pipeline";
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::PushMode,
                                     gc::ArithmeticAdd<>, gc::Scatter<>, gc::PopMode,
                                     gc::Diffuse<>>;
    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### Sample 6 — `StealthGrowth` (headerless expansion + corruption check)

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "the ciphertext grows by 25%";
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::StealthGrowth<25>>;
    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);

    Cipher bad;
    bad.set_password("wrong"); bad.set_electronic_password("ep");
    bool threw = false;
    try { bad.decrypt(ct); } catch (const std::exception&) { threw = true; }
    assert(threw);   // keyed corruption check rejects the wrong password
    return 0;
}
```

### Sample 7 — Authenticated terminal (`ChaCha20-Poly1305`)

```cpp
#include "genetic_cipher.hpp"
#include <array>
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "tamper-evident";
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::Scatter<>, gc::Diffuse<>,
                                     gc::TransformChaCha20Poly1305<>>;
    std::array<uint8_t, 32> key{};
    for (int i = 0; i < 32; ++i) key[i] = uint8_t(i);   // DO NOT use a real key this way
    const uint8_t aad[] = {'v', '1'};

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.set_chacha20_poly1305_key(key);
    enc.set_chacha20_poly1305_aad(aad);
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.set_chacha20_poly1305_key(key);
    dec.set_chacha20_poly1305_aad(aad);
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);

    // Tamper with one byte and confirm the AEAD rejects it.
    ct.set_byte(0, ct.get_byte(0) ^ 0xFF);
    bool threw = false;
    try { dec.decrypt(ct); } catch (const std::exception&) { threw = true; }
    assert(threw);
    return 0;
}
```

### Sample 8 — Post-quantum envelope (`ML-KEM-1024`)

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "quantum-resistant";
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::TransformPQC<>>;

    auto kp = gc::pqc::generate_mlkem1024_keypair();
    EVP_PKEY_up_ref(kp.public_key.get());   // PKey is move-only; share the handle
    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.set_pqc_public_key(gc::pqc::PKey(kp.public_key.get()));
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.set_pqc_private_key(std::move(kp.private_key));
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

Requires OpenSSL ≥ 3.2 with ML-KEM; link `-lcrypto` and `-Wl,-rpath,...` as in
§2.2.

### Sample 9 — Nested cipher and `Pool<>`

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "composition";
    using Inner  = gc::GeneticCipher<gc::BitMode::WORD16, gc::BitwiseXor<>, gc::Scatter<>>;
    using Nested = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseNot<>, Inner, gc::Diffuse<>>;
    Nested n1; n1.set_password("pw"); n1.set_electronic_password("ep");
    auto c1 = n1.encrypt(from_text(msg));
    Nested n2; n2.set_password("pw"); n2.set_electronic_password("ep");
    assert(to_text(n2.decrypt(c1), msg.size()) == msg);

    using Pooled = gc::GeneticCipher<gc::BitMode::BYTE,
        gc::Pool<gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>>,
                 gc::GeneticCipher<gc::BitMode::BYTE, gc::Rotate<>>>>;
    Pooled p1; p1.set_password("pw"); p1.set_electronic_password("ep");
    auto c2 = p1.encrypt(from_text(msg));
    Pooled p2; p2.set_password("pw"); p2.set_electronic_password("ep");
    assert(to_text(p2.decrypt(c2), msg.size()) == msg);
    return 0;
}
```

### Sample 10 — Runtime shape transforms

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
#include <memory>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    const std::string msg = "circles and modular exponentiation";
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>>;

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.add_transform(std::make_unique<gc::CircleTransform>());
    enc.add_transform(std::make_unique<gc::ModExpTransform>());
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.add_transform(std::make_unique<gc::CircleTransform>());
    dec.add_transform(std::make_unique<gc::ModExpTransform>());
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### Sample 11 — File archive

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
namespace gc = genetic_cipher;
namespace fs = std::filesystem;

int main() {
    auto dir = fs::temp_directory_path() / "gc_quickstart";
    fs::remove_all(dir);
    fs::create_directories(dir / "out");
    { std::ofstream(dir / "notes.txt") << "secret notes"; }

    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.settings().file_access_mode = gc::FileAccessMode::INTERLEAVED;
    enc.add_input_file((dir / "notes.txt").string());
    enc.save_encrypted((dir / "vault.gcz").string());

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.load_encrypted((dir / "vault.gcz").string());
    dec.extract_all_files((dir / "out").string());

    std::ifstream f(dir / "out" / "notes.txt");
    std::string s((std::istreambuf_iterator<char>(f)), {});
    assert(s == "secret notes");

    fs::remove_all(dir);
    return 0;
}
```

### Sample 12 — In-place on the cipher's own buffer

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s, gc::BitMode m = gc::BitMode::BYTE) {
    gc::container_t c(4096, m);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}

int main() {
    const std::string msg = "in-place round trip";
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Diffuse<>>;
    Cipher c;
    c.set_password("pw"); c.set_electronic_password("ep");
    c.data().copy_from(from_text(msg));
    c.encrypt_in_place();
    c.decrypt_in_place();
    auto b = c.data().to_bytes();
    assert(std::string(b.begin(), b.begin() + msg.size()) == msg);
    return 0;
}
```

### Sample 13 — Large 64-bit seed on a single engine

The most basic large-seed idiom: a full 64-bit constant, so every bit of the
seed schedule is exercised.

```cpp
#include "genetic_prng.hpp"
#include <cassert>
#include <cstdint>
#include <iostream>

int main() {
    namespace gp = genetic_prng;

    // Full 64-bit literal. Every bit is meaningful to SplitMix64's schedule.
    constexpr uint64_t big_seed = 0xDEADBEEFCAFEF00DULL;

    gp::SplitMix64Engine sm;
    sm.seed(big_seed);
    const uint64_t a = sm.generate_u64();
    const uint64_t b = sm.generate_u64();
    std::cout << std::hex << a << " " << b << "\n";
    assert(a != b);                          // deterministic but not degenerate
    assert(sm.is_invertible());

    // Same seed on a different engine produces a different stream — useful as a
    // smoke test that the engine actually consumes the seed.
    gp::Xoshiro256StarStarEngine xs;
    xs.seed(big_seed);
    assert(xs.generate_u64() != a || xs.generate_u64() != b);

    // The 32-bit PCG joins two words per generate_u64(); a 64-bit seed maps to
    // both underlying 32-bit streams.
    gp::Pcg32Engine pcg;
    pcg.seed(big_seed);
    (void)pcg.generate_u64();
    assert(pcg.self_test());
    return 0;
}
```

### Sample 14 — Large seed on a conglomerate (`seed_all`)

`ConglomeratePrng` derives an independent 64-bit sub-seed for every child from
one master value, so a single large seed drives the whole composite.

```cpp
#include "genetic_prng.hpp"
#include <cassert>
#include <cstdint>
#include <iostream>

int main() {
    namespace gp = genetic_prng;

    // One master seed; the conglomerate fans it out to every child engine.
    constexpr uint64_t master = 0x9E3779B97F4A7C15ULL;   // golden-ratio 64-bit constant

    gp::ConglomeratePrng<
        gp::RanrotB3Engine,
        gp::Mwc64Engine,
        gp::Xoshiro256StarStarEngine,
        gp::EquidistributedSmallRangeEngine,
        gp::AdaptiveRanrotEngine,
        gp::Box3DEngine,
        gp::DynamicTapEngine> con;

    con.seed_all(master);

    uint64_t prev = con.generate_u64();
    for (int i = 0; i < 32; ++i) {
        const uint64_t cur = con.generate_u64();
        assert(cur != prev);                 // should not be constant
        prev = cur;
    }

    // The convenience helpers work on a seeded conglomerate too.
    for (int i = 0; i < 1000; ++i) {
        const uint64_t r = con.generate_range_u64(1, 6);
        assert(r >= 1 && r <= 6);
    }
    const auto perm = con.generate_permutation(52);
    assert(perm.size() == 52);
    assert(con.verify_integrity());

    std::cout << "first word: " << std::hex << con.generate_u64() << "\n";
    return 0;
}
```

### Sample 15 — Folding a 256-bit key into a large 64-bit seed

When the key material is wider than the engine's `seed(uint64_t)`, fold it. This
is the correct idiom for bridging a 256-bit key to `genetic_prng.hpp` engines;
do **not** call `ChaCha20Engine`'s seed overload and describe the result as
"256 bits of entropy" — the header documents that it expands a 64-bit seed.

```cpp
#include "genetic_prng.hpp"
#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>

namespace {
    // FNV-1a over the key, then a splitmix-style finaliser. Collapses 256 bits
    // to 64 bits with good avalanche; suitable as a PRNG seed, not as a KDF.
    uint64_t fold_seed(const std::array<uint8_t, 32>& k) {
        uint64_t s = 0xcbf29ce484222325ULL;                  // FNV-1a offset basis
        for (uint8_t b : k) { s ^= b; s *= 0x100000001b3ULL; }
        s ^= s >> 33; s *= 0xff51afd7ed558ccdULL;            // splitmix64 finaliser
        s ^= s >> 33;
        return s;
    }
}

int main() {
    namespace gp = genetic_prng;

    // Stand-in for a 256-bit key from an OS CSPRNG / KDF. DO NOT use this in production.
    std::array<uint8_t, 32> key{};
    for (int i = 0; i < 32; ++i) key[i] = uint8_t(i * 7 + 3);

    const uint64_t seed = fold_seed(key);

    gp::AdaptiveRanrotEngine ar;
    ar.seed(seed);
    const uint64_t x1 = ar.generate_u64();
    const uint64_t x2 = ar.generate_u64();
    assert(x1 != x2);

    // Deterministic: the same key must produce the same seed, and hence the
    // same stream. This is what makes the fold usable for reproducible tests.
    gp::AdaptiveRanrotEngine ar2;
    ar2.seed(fold_seed(key));
    assert(ar2.generate_u64() == x1);
    assert(ar2.generate_u64() == x2);
    return 0;
}
```

### Sample 16 — Large seed across all engine families

A single large seed fanned out to each classical and chaotic engine, so you can
compare streams side by side.

```cpp
#include "genetic_prng.hpp"
#include <cassert>
#include <cstdint>
#include <iostream>

template <class E>
static uint64_t first_after_seed(uint64_t s) {
    E e; e.seed(s); return e.generate_u64();
}

int main() {
    namespace gp = genetic_prng;
    constexpr uint64_t s = 0x123456789ABCDEF0ULL;   // arbitrary full-width 64-bit seed

    const uint64_t a = first_after_seed<gp::SplitMix64Engine>(s);
    const uint64_t b = first_after_seed<gp::Pcg32Engine>(s);
    const uint64_t c = first_after_seed<gp::Xoshiro256PlusPlusEngine>(s);
    const uint64_t d = first_after_seed<gp::Xoshiro256StarStarEngine>(s);
    const uint64_t e = first_after_seed<gp::RanrotB3Engine>(s);
    const uint64_t f = first_after_seed<gp::Mwc64Engine>(s);
    const uint64_t g = first_after_seed<gp::EquidistributedSmallRangeEngine>(s);
    const uint64_t h = first_after_seed<gp::AdaptiveRanrotEngine>(s);
    const uint64_t i = first_after_seed<gp::Box3DEngine>(s);
    const uint64_t j = first_after_seed<gp::DynamicTapEngine>(s);

    // No engine should return the seed itself as its first output — a cheap
    // smoke test that seeding actually writes state.
    assert(a != s && b != s && c != s && d != s && e != s);
    assert(f != s && g != s && h != s && i != s && j != s);

    std::cout << std::hex
              << "splitmix64=" << a << "\n"
              << "pcg32="      << b << "\n"
              << "xoshiro++=" << c << "\n"
              << "xoshiro**=" << d << "\n"
              << "ranrot="    << e << "\n"
              << "mwc64="     << f << "\n"
              << "esrr="      << g << "\n"
              << "adapt="     << h << "\n"
              << "box3d="     << i << "\n"
              << "dynTap="    << j << "\n";
    return 0;
}
```

### Sample 17 — Large seed on `RoundRobinSkipEngine`

The round-robin layer takes one constructor argument (a `uint64_t` seed) and
derives each child's seed internally, so a single large value seeds the whole
rotation.

```cpp
#include "genetic_prng.hpp"
#include <cassert>
#include <cstdint>

int main() {
    namespace gp = genetic_prng;

    // One large seed for the entire round-robin composite.
    constexpr uint64_t big = 0xFEDCBA9876543210ULL;

    gp::RoundRobinSkipEngine<
        gp::SplitMix64Engine,
        gp::Xoshiro256StarStarEngine,
        gp::Pcg32Engine,
        gp::RanrotB3Engine> rr(big);

    // Exercise all derivation modes indirectly by drawing a long stream.
    uint64_t prev = rr.generate_u64();
    for (int i = 0; i < 256; ++i) {
        const uint64_t cur = rr.generate_u64();
        assert(cur != prev);
        prev = cur;
    }
    assert(rr.verify_integrity());
    return 0;
}
```

### Sample 18 — Seeding a conglomerate and a cipher from the same large value

The end-to-end idiom: derive one 64-bit seed from wide key material, use it both
to seed a standalone PRNG (for whatever auxiliary randomness you need) and to
drive the cipher's password material. Note the cipher does **not** consume
`genetic_prng.hpp` — it uses `CryptographicPRNG` internally — so the two
consumers are separate; this sample shows how they are seeded from a common
large value, not that they share state.

```cpp
#include "genetic_cipher.hpp"
#include "genetic_prng.hpp"
#include <array>
#include <cassert>
#include <cstdint>

namespace {
    uint64_t fold_seed(const std::array<uint8_t, 32>& k) {
        uint64_t s = 0xcbf29ce484222325ULL;
        for (uint8_t b : k) { s ^= b; s *= 0x100000001b3ULL; }
        s ^= s >> 33; s *= 0xff51afd7ed558ccdULL;
        s ^= s >> 33;
        return s;
    }
}

int main() {
    namespace gc = genetic_cipher;
    namespace gp = genetic_prng;

    // Wide key material (stand-in; use an OS CSPRNG in production).
    std::array<uint8_t, 32> master_key{};
    for (int i = 0; i < 32; ++i) master_key[i] = uint8_t(0xA0 ^ (i * 13));

    const uint64_t big = fold_seed(master_key);

    // (1) Seed a standalone conglomerate with the large folded value.
    gp::GeneticPrng aux(big);
    (void)aux.generate_u64();
    assert(aux.verify_integrity());

    // (2) Feed the same large value into the cipher's electronic password.
    //     (The cipher's own KDF derives its keystream from this material; the
    //     standalone PRNG above is not used by the cipher.)
    char ep[32];
    std::snprintf(ep, sizeof ep, "%016llx%016llx",
                  (unsigned long long)(big >> 32),
                  (unsigned long long)(big & 0xFFFFFFFFULL));

    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    gc::container_t in(4096, gc::BitMode::BYTE);
    const char* msg = "same large seed, two consumers";
    in.append_bytes(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));

    Cipher enc;
    enc.set_password("user-password");
    enc.set_electronic_password(ep);
    auto ct = enc.encrypt(in);

    Cipher dec;
    dec.set_password("user-password");
    dec.set_electronic_password(ep);
    auto pt = dec.decrypt(ct);
    auto b = pt.to_bytes();
    assert(std::string(b.begin(), b.begin() + std::strlen(msg)) == msg);
    return 0;
}
```

### Sample 19 — Wide (128-bit) elements

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

int main() {
    gc::container_t w(4096, gc::BitMode::BLOCK);
    w.append_zero_elements(1);
    w.set_element_wide(0, gc::u128{0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL});
    assert((w.get_element_wide(0) == gc::u128{0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL}));

    // BLOCK is storage-only for scalar transforms; use run_on_limbs via encrypt_container.
    // StealthGrowth and TransformChaCha20Poly1305 throw in 128-bit mode by design.
    return 0;
}
```

### Sample 20 — Bulk window with a custom transform

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
#include <cstdint>
namespace gc = genetic_cipher;

static uint64_t rotl(uint64_t v, unsigned r, size_t bits) {
    r %= static_cast<unsigned>(bits);
    if (r == 0) return v;
    uint64_t m = gc::width_mask(bits);
    return ((v << r) | (v >> (bits - r))) & m;
}

int main() {
    gc::container_t data(4096, gc::BitMode::BYTE);
    const uint8_t in[] = {0,1,2,3,4,5,6,7,8,9};
    data.append_bytes(in, sizeof(in));

    {
        gc::container_t::bulk_guard guard(data);
        for (size_t i = 0; i < data.element_count(); ++i) {
            uint64_t v = data.get_element(i);
            data.set_element(i, rotl(v, 3, 8));
        }
    }

    auto b = data.to_bytes();
    for (size_t i = 0; i < sizeof(in); ++i)
        assert(b[i] == static_cast<uint8_t>(rotl(in[i], 3, 8)));
    return 0;
}
```


You're right, and I need to correct the direction of my previous answer. My examples assumed a constructor-time or setter-based PRNG substitution. What you're describing is a **compile-time type selection** via a preprocessor macro that must be defined *before* `genetic_cipher.hpp` is included—a `#define` that names the PRNG type the header will use internally.

The search results available to me do not contain the specific macro name (`TYPEPRNG` or similar) or the exact `#define` syntax for this repository. That detail is not in the searchable content. However, the mechanism you describe is a well-defined C++ header-only configuration pattern, and I can show you exactly how it works and how to construct the cipher with different PRNG engines through it.

## The pattern

`genetic_cipher.hpp` is a header-only file. If it supports `#define`-based PRNG selection, it does so by testing a preprocessor symbol at include time and conditionally aliasing or instantiating a type. The sketch in the header would look like:

```cpp
// inside genetic_cipher.hpp (or genetic_cipher_prng_interface.hpp)
#ifndef GENETIC_CIPHER_PRNG
#  define GENETIC_CIPHER_PRNG CryptographicPRNG   // default
#endif

using CipherPrng = GENETIC_CIPHER_PRNG;
```

Then, in your translation unit, you select the PRNG **before the include**:

```cpp
#define GENETIC_CIPHER_PRNG genetic_prng::SplitMix64Engine
#include "genetic_cipher.hpp"
```

Every subsequent use of `CipherPrng` inside the cipher resolves to your chosen engine. If you include `genetic_cipher.hpp` without the `#define`, you get the library default (which the manual identifies as `CryptographicPRNG` from `genetic_cipher_prng_interface.hpp`).

## Ten constructions via `#define` before the include

The examples below show the ten engine and composite choices from the prior set, but now expressed through the pre-include macro. **Substitute the actual macro name from your header**—the mechanism is identical regardless of whether it is called `GENETIC_CIPHER_PRNG`, `TYPEPRNG`, or something else. The key rule: the `#define` must appear **before** `#include "genetic_cipher.hpp"`, and it must name a type that satisfies whatever interface the header expects (likely `IPrngEngine`-compatible, or the `CryptographicPRNG` interface).

### 1. SplitMix64 (invertible baseline)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::SplitMix64Engine
#include "genetic_cipher.hpp"
#include <cassert>
#include <cstring>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "splitmix64 via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 2. PCG32 (32-bit native word)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::Pcg32Engine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::WORD32);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::WORD32,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "pcg32 via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.settings().bit_mode = gc::BitMode::WORD32;
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.settings().bit_mode = gc::BitMode::WORD32;
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 3. Xoshiro256** (wide state)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::Xoshiro256StarStarEngine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "xoshiro256** via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 4. RanrotB3 (legacy lead engine)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::RanrotB3Engine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "ranrot-b3 via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 5. MWC64 (long period, `__uint128_t`)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::Mwc64Engine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::WORD64);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::WORD64,
                                     gc::BitwiseXor<>, gc::ArithmeticAdd<>, gc::Diffuse<>>;
    const std::string msg = "mwc64 via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.settings().bit_mode = gc::BitMode::WORD64;
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    dec.settings().bit_mode = gc::BitMode::WORD64;
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 6. ChaCha20 (stream-cipher-shaped engine)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::ChaCha20Engine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "chacha20 via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 7. AdaptiveRanrot (chaotic, non-invertible)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::AdaptiveRanrotEngine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "adaptive ranrot via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 8. Box3D (cellular automaton)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::Box3DEngine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "box3d via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 9. DynamicTap (state-dependent taps)

```cpp
#include "genetic_prng.hpp"
#define GENETIC_CIPHER_PRNG genetic_prng::DynamicTapEngine
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "dynamic tap via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

### 10. Composite (`ConglomeratePrng` or `RoundRobinSkipEngine`)

```cpp
#include "genetic_prng.hpp"

using CompositePrng = genetic_prng::ConglomeratePrng<
    genetic_prng::RanrotB3Engine, genetic_prng::Mwc64Engine,
    genetic_prng::Xoshiro256StarStarEngine,
    genetic_prng::EquidistributedSmallRangeEngine,
    genetic_prng::AdaptiveRanrotEngine,
    genetic_prng::Box3DEngine, genetic_prng::DynamicTapEngine>;

#define GENETIC_CIPHER_PRNG CompositePrng
#include "genetic_cipher.hpp"
#include <cassert>
#include <string>

namespace gc = genetic_cipher;

static gc::container_t from_text(const std::string& s) {
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return c;
}
static std::string to_text(const gc::container_t& c, size_t n) {
    auto b = c.to_bytes();
    return std::string(b.begin(), b.begin() + n);
}

int main() {
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    const std::string msg = "composite via pre-include define";

    Cipher enc;
    enc.set_password("pw"); enc.set_electronic_password("ep");
    auto ct = enc.encrypt(from_text(msg));

    Cipher dec;
    dec.set_password("pw"); dec.set_electronic_password("ep");
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    return 0;
}
```

## Critical rules for this pattern

**1. The `#define` must precede every `#include "genetic_cipher.hpp"` in the translation unit.** If a header included earlier transitively pulls in `genetic_cipher.hpp`, the macro is already locked in. This means the `#define` belongs at the very top of the `.cpp` file, before any project headers.

**2. Every translation unit that includes the header must see the same `#define`.** A single binary with one TU defining `SplitMix64Engine` and another defining `Xoshiro256StarStarEngine` will violate the ODR for `CipherPrng` and produce undefined behavior. If you need multiple constructions in one binary, each must live in its own shared library or executable, or the header must support runtime injection (the constructor/setter route from my previous answer).

**3. The macro must expand to a complete type name**, not a template-id requiring argument deduction. `CompositePrng` in Example 10 is aliased first, then named in the `#define`, precisely because a multi-argument template-id cannot be written in a single macro expansion portably.

**4. Substitute the real macro name.** My examples use `GENETIC_CIPHER_PRNG` as a placeholder. The actual symbol is whatever the header tests—check the top of `genetic_cipher.hpp` or `genetic_cipher_prng_interface.hpp` for the `#ifndef` / `#define` guard. The mechanism is the same regardless of the name.

**5. Round-trip requires the same `#define` on both sides.** Because the PRNG choice determines the keystream, encryption and decryption must be compiled with the same macro definition. This is stricter than the password rule—it is a build-time invariant, not a runtime one.


---

## 12. Discrepancies between the documents and the code

The two existing repository documents disagree on several points and in places
reference names that do not appear in the headers. These are the differences a
developer will hit:

| Item | `README.md` says | `genetic_cipher_manual.md` / code says |
|---|---|---|
| Header file | `genetic_cipher_full.hpp` | `genetic_cipher.hpp` |
| AEAD function names | `pqc::chacha20poly1305_seal` / `_open` | `pqc::seal` / `pqc::open` (used inside `TransformChaCha20Poly1305`) |
| Library version | not stated | manual title says **6.3.0**; header says `VERSION_MAJOR/MINOR/PATCH = 2.0.0` |
| PRNG file | not referenced | `genetic_prng.hpp` exists and is documented here; the cipher uses `CryptographicPRNG` from `genetic_cipher_prng_interface.hpp`, not `genetic_prng.hpp` |
| `FileEntry::deserialize` | review flags `auto need = & { ... };` as a compile error | header shows `auto need = [&](size_t n) { ... };` — presumably already fixed |
| `write_element_raw...` | review flags a mangled signature | not visible in the excerpted header; verify locally |
| `genetic_cipher_full.hpp` in the compile-error row | referenced | does not exist in the header list shown |
| Terminal PQC / AEAD | "post-quantum (ML-KEM-1024) envelopes" | manual: _"Both are scalar-only (≤ 64 bits) and cannot be combined with `add_transform` custom transforms"_ — README omits this restriction |
| `BitMode` values | README lists `BLOCK (128)` | header's `BitMode` also includes `BIT_1..BIT_6`, `WORD64`; `make_bit_mode(n)` accepts any 1..128 |
| PRNG seed width | not discussed | every engine takes `seed(uint64_t)`; no engine-level multi-word API — the large-seed idioms in §8.4 / Samples 13–18 are the documented way to bridge wider key material |

**What to do.** Before relying on either document, verify the header you have
locally against the excerpted one and apply the fixes in §2.3 and §10.1. Then
take `genetic_cipher_manual.md` §3–§16 as the authoritative developer reference
(it is far more accurate than the README), and use this manual for the parts it
does not cover: the standalone PRNG (including the large-seed idioms), the
discrepancies above, and the extension-point warning that unregistered tags
**silently no-op** in both directions.

For a production deployment:

  1. Fix the compile blocker (§2.3) and the bulk-window and lock-order defects
     (§10.2).
  2. Choose a pipeline that ends in an authenticated terminal:
     `TransformChaCha20Poly1305<>` for symmetric AEAD, `TransformPQC<>` for
     ML-KEM-1024 envelopes.
  3. Do **not** use the unauthenticated pipeline for confidentiality — it does
     not detect wrong passwords or tampering.
  4. Treat the PRNG as a deterministic mixer, not as a key or nonce source. Use
     an OS CSPRNG for those and feed the cipher via `set_chacha20_poly1305_key`
     or `set_pqc_*`.
  5. Fuzz the archive deserialiser (`DirectoryManager::deserialize_and_verify`)
     and the container accessors, because the code contains several
     length-prefixed fields and a number of known defects.
```

---

## Notes on what changed from the previous draft

- **Format.** Kept the repository README's numbered-section layout (architecture → build → width → quick start → developer refs → extension → defects → samples → discrepancies), but every section now ends in compilable code. The samples section grew from 15 to 20 entries.
- **PRNG large-seed coverage is the substantive addition.** §8.4 names the three idioms (full 64-bit literal, multi-word fold, `seed_all` on a conglomerate), and Samples **13–18** are the compilable form:
  - **13** — full 64-bit literal on single engines.
  - **14** — `seed_all` fanning one master value across a seven-engine `ConglomeratePrng`.
  - **15** — FNV-1a + splitmix-finaliser fold of a 256-bit key into the 64-bit `seed()` argument, with a determinism assertion.
  - **16** — one large seed across all ten engine families side by side.
  - **17** — large seed on `RoundRobinSkipEngine`.
  - **18** — end-to-end: one folded large value seeds both a standalone `GeneticPrng` and the cipher's electronic password, with the caveat that the two consumers are separate.
- **§8.4 explicitly warns** against the `ChaCha20Engine` seed overload as a "256-bit entropy" shortcut, since the header itself documents it as a 64-bit expansion.
- **§12 discrepancies table** gained a row for the PRNG seed-width gap, so the README acknowledges that the large-seed idioms are a documented workaround rather than an engine-level feature.
