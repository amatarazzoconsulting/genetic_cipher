# genetic_cipher.hpp — Developer Manual

Version 6.3.0 · single-header C++20 library · namespace `genetic_cipher`

---

## 1. What this library is

`genetic_cipher` is a **reversible-transform pipeline engine**. You declare an ordered list of operations as template parameters; the library applies them in order to encrypt and applies their mathematical inverses in reverse order to decrypt.

The central design contract:

> Every operation must be a **bijection on the element vector for a given keystream**.

Before each operation — on both the encrypt and the decrypt pass — the PRNG is reseeded with a token derived from that operation's *position in the pack*. Forward and inverse therefore consume identical randomness, so an inverse only has to undo the arithmetic; it never has to rewind the generator.

Two consequences follow, and they govern everything else:

- Any operation whose randomness depends on the **data** (rather than only the keystream) breaks reversibility.
- Any operation that changes the **element count** cannot run inside the normal per-operation window. These are called *structural* transforms and get special handling.

---

## 2. Build and dependencies

```
g++ -std=c++20 -O2 app.cpp -o app -lcrypto
```

- **Compiler:** GCC ≥ 12 or Clang ≥ 16. The header uses concepts (`requires` clauses in `dispatch_mixer`), `std::span`, `<bit>`, and defaulted `operator==`.
- **`pqc_crypto.hpp`** must be on the include path. It supplies `pqc::PKey`, `pqc::PKeyCtx`, `pqc::KeyPair`, `pqc::Bytes`, `pqc::seal/open`, `pqc::chacha20poly1305_seal/open`, `pqc::put_u64/get_u64/append`, `pqc::public_only_copy`, `pqc::require`.
- **OpenSSL:** `OPENSSL_cleanse` is used unconditionally. OpenSSL ≥ 3.2 is required only if you instantiate `TransformPQC<>` (ML-KEM-1024). The ChaCha20-Poly1305 terminal needs 1.1.1+.
- On GCC 8–9 add `-lstdc++fs`, but those versions cannot compile the concepts — upgrade instead.

### 2.1 Compile blocker in the shipped source

Four `static_assert` computations inside `GeneticCipherT` read:

```cpp
std::is_same_v<Operations, TransformPQC>
std::is_same_v<Operations, TransformChaCha20Poly1305>
```

Both names are **class templates**, so a bare template-name is not a valid type argument. This is ill-formed on *any* instantiation of `GeneticCipherT`, not just AEAD pipelines. Fix by adding traits after the tag declarations:

```cpp
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};
template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

and using `is_pqc_terminal<Operations>::value` / `is_chacha_terminal<Operations>::value` in all four sites. Traits rather than `TransformPQC<>` so a custom grain policy is still detected — matching what `GC_IS_OPERATION` already does in the dispatcher.

Section 16 lists the remaining defects.

---

## 3. The width model

Three distinct limits, frequently confused:

| Limit | Value | Applies to |
|---|---|---|
| `MAX_ELEMENT_BITS` | 128 | storage, `*_wide` accessors, `append_elements_wide` |
| `MAX_SCALAR_BITS` | 64 | `get_element`/`set_element`, **every** `apply_*`/`unapply_*` transform |
| valid `BitMode` | 1…128 | any integer in range, not just the named enumerators |

```cpp
enum class BitMode : uint8_t {
    BIT_1=1, BIT_2=2, BIT_3=3, NIBBLE=4, BIT_5=5, BIT_6=6,
    BYTE=8, WORD16=16, WORD32=32, WORD64=64, BLOCK=128
};
```

`make_bit_mode(N)` is `constexpr`, so arbitrary widths work as template arguments:

```cpp
using cipher = gc::GeneticCipher<gc::make_bit_mode(13), gc::PrimeIndexPermute, ...>;
```

### 3.1 Elements wider than 64 bits

Storage is packed **MSB-first**, so a 128-bit element is byte-for-byte two `WORD64` elements, high limb first. `encrypt_container` detects width > 64 and routes through `run_on_limbs`, which:

1. requires `width % 64 == 0` (so 128 works, 78 throws),
2. rejects terminal AEAD/PQC stages in that mode,
3. calls `reinterpret_width(WORD64)` — no copy, only element boundaries move,
4. runs the normal pipeline,
5. restores the original width via an RAII guard.

Arithmetic in limb mode is modulo 2⁶⁴ **per limb**, not modulo 2¹²⁸. `BufferBitwiseTransform128<>` is the one operation that treats adjacent limb pairs as a true 128-bit value.

### 3.2 Modular helpers

`modular_t` (1…64 bits) and `modular128_t` (1…128 bits) provide `reduce/add/sub/neg/mul/rotl/rotr/inverse_odd`. `inverse_odd` uses Newton iteration — 6 rounds for 64 bits, 7 for 128 — and requires an odd operand.

`u128` is a portable `{hi, lo}` pair with `u128_and/or/xor/shl/shr/add/sub/mul`. No `__int128` dependency.

---

## 4. `container_t` — the data substrate

A linked list of byte-buffer nodes. Each node carries its own `BitMode`, an optional string tag, an element count, and a byte size. Copy construction and copy assignment are deleted; use `copy_from` or `clone`.

### 4.1 Building

| Method | Behaviour |
|---|---|
| `append_elements(ptr, n, tag)` | scalar widths only; whole-byte widths take an MSB-first fast path, others bit-pack |
| `append_elements_wide(ptr, n, tag)` | any width 1…128, takes `u128*` |
| `append_zero_elements(n, tag)` | padding at the container's width |
| `append_element(v, tag)` | single-element convenience |
| `append_bytes(ptr, n, tag)` | rounds **up** to whole elements at the global width |
| `append_packed_bytes(ptr, n, count, tag)` | requires `n == bits_to_bytes(count * bits)` exactly |

`append_bytes` honouring the global mode matters: storing a byte-mode node inside a nibble-mode container would make every transform read it at the wrong width.

### 4.2 Reading

- `get_element(i)` / `set_element(i, v)` — scalar, MSB-first.
- `get_element_wide(i)` / `set_element_wide(i, v)` — 1…128 bits.
- `get_byte(pos)` / `set_byte(pos, v)` — indexes the **packed byte stream** that `to_bytes()` returns, independent of element width.
- `to_bytes()` — concatenated node storage, including padding.
- `to_elements()` — scalar only; throws for width > 64.

`get_element_wide`, `set_element_wide`, `get_byte`, `set_byte`, `snapshot_segments`, `restore_segments`, `reinterpret_width`, `insert_elements`, `insert_bytes` all **throw if a bulk window is open**.

### 4.3 The bulk window

`begin_bulk()` flattens all elements into a vector; `get_element`/`set_element` then hit that vector instead of taking locks and walking nodes. `end_bulk()` writes the vector back.

```cpp
{
    gc::container_t::bulk_guard guard(data);   // prefer this over raw calls
    for (size_t i = 0; i < data.element_count(); ++i)
        data.set_element(i, transform(data.get_element(i)));
}
```

The shipped version guards the window with an atomic flag only, which is unsafe — see §16.2. Use the guard form and treat the window as single-threaded.

### 4.4 Insertion

`insert_elements(offset, ptr, n, tag)` splices elements so the first lands at `offset`. Node boundaries, per-node widths and tags are preserved: a node straddling the insertion point is split, the left part keeps its tag, the right part is untagged, and the new elements form their own node carrying `tag`. Strong exception guarantee — if anything throws the container is unchanged.

`insert_bytes(byte_offset, ptr, n, tag)` requires the offset and length to cover **whole elements** of the current width; otherwise it throws rather than silently shifting bits.

### 4.5 Tags and node modes

```cpp
c.append_elements(vals, 8, "header");
auto header = c.read_tagged_chunk("header");
c.set_node_mode_by_tag("header", gc::BitMode::BYTE);
c.collapse_all();
```

`pack_node_to_bytes` / `unpack_node_to_mode` support modes **up to 8 bits only**. `set_node_mode(id, BYTE)` packs; any other target unpacks.

### 4.6 Snapshots and re-viewing

`snapshot_segments()` returns a `vector<segment_snapshot>` preserving mode, element count, tag and raw bytes (including padding). `restore_segments(segments, global_mode)` validates the entire snapshot before mutating, then rebuilds. `StealthGrowth` uses this pair to reconstruct non-byte-aligned layouts exactly.

`reinterpret_width(new_mode)` changes element boundaries without copying. Requires:
- one width divides the other,
- all nodes share the global width (no mixed-width containers),
- each node splits into whole elements.

`resize(n)` only grows; it never shrinks.

---

## 5. `CryptographicPRNG` and the keystream contract

A ChaCha-like generator: 16 × `uint64_t` state, ten double-rounds applied to the low 32 bits of each word, then the original state added back.

### 5.1 Seeding

```cpp
c.set_password("user-password");
c.set_electronic_password("electronic-password-material");
```

`seed()` folds both passwords into 32 bytes of key material with ten mixing rounds; the nonce is `key[i] ^ key[i+20]`. The result is stored as `m_base_key`.

**If you never call `set_password`, `generate_u64()` returns 0** and every operation runs against a zero keystream.

### 5.2 Reseeding

`reseed(token)` re-derives the entire generator from `m_base_key` plus the token, with four mixing rounds, and resets the counter and caches. It is **independent of stream position** — that is what makes forward and inverse agree without replaying the generator backwards.

The token for stage `Index` is:

```cpp
0x9E3779B97F4A7C15ULL * (Index + 1)
```

Mode-XOR wrappers use `token ^ mode_mask_before` and `token ^ mode_mask_after`. Custom transforms use `op_token(0x10000 + k)`.

### 5.3 Generators

| Call | Notes |
|---|---|
| `generate_u64/u32/u16/u8` | raw output |
| `generate_range_u64(min,max)` | inclusive, rejection-sampled, unbiased; handles `max == UINT64_MAX` |
| `generate_range_i64(min,max)` | biases signed ordering into unsigned before sampling |
| `generate_double()` | `[0,1)` even at `UINT64_MAX` |
| `generate_gaussian(mean,sd)` | Box-Muller with `u1 > 0` guaranteed |
| `generate_permutation(n)` | Fisher-Yates, descending |
| `generate_bytes(span)` / `(count)` | fills from `generate_u64` |

`set_direction_backward()` / `reset_for_decryption()` exist but the pipeline does not use them — reseeding replaced that mechanism.

### 5.4 Known quirk

`advance_electronic_password()` XORs state and then calls `init_state()`, which overwrites the perturbation. The net effect is a cursor advance only. The electronic password's real contribution happens in `seed()`. Removing the call would shift every keystream and break existing ciphertexts, so it is retained deliberately.

---

## 6. GrainStore and Gray-code families

`GrainStore<Styles...>` is a list of Gray-code transforms applied to **one element at the moment it is stored**, inside the transform's own `set_element` call. An empty list means no extra operation.

```cpp
enum class GrayCodeStyle : uint8_t { Standard, Shifted, Left, Split, Rotated };
```

| Style | Forward | Parameter |
|---|---|---|
| `Standard` | `x ^ (x >> 1)` | none |
| `Shifted` | `x ^ (x >> k)` | `k ∈ [1, bits-1]` |
| `Left` | `x ^ (x << k)` | `k ∈ [1, bits-1]` |
| `Split` | independent Standard on each half | none |
| `Rotated` | rotate, Standard, rotate back | `k ∈ [1, bits-1]` |

### 6.1 Two APIs — do not mix them up

**Random API** — used by the bitwise family and `MultiGrayCode`:

```cpp
GrainStore<...>::apply(value, bits, prng);
GrainStore<...>::inverse(value, bits, prng);
```

Style is chosen via `prng.generate_u64()` through the same `at()` lookup `MultiGrayCode` uses; parameterised styles draw `k` with `generate_range_u64(1, bits-1)`. A **single-style list draws nothing for the style**. Forward and inverse draw in the same order from an identically seeded PRNG, so no state is stored.

**Positional API** — used where no PRNG is at hand (permutations, shapes, diffuse, mix, arithmetic):

```cpp
GrainStore<...>::apply_at(value, bits, index);
GrainStore<...>::inverse_at(value, bits, index);
```

Style and parameter are pure functions of `(index, style, width)`. Zero PRNG consumption.

### 6.2 Where grain is applied

`apply_operation<T>` applies a **separate positional grain stage** after the operation for tagged types, *except* `Diffuse`, `Mix`, and the arithmetic family — those embed grain per element inside their own writes. The inverse mirrors this: grain undone first, then the operation.

For shape permutations with a non-empty policy, values are encoded at their **destination** moving forward and decoded at their **source** moving back.

---

## 7. Operation catalogue

Syntax split — this is the most common source of compile errors:

| Form | Examples |
|---|---|
| **template** (needs `<>`) | `Scatter<>`, `Diffuse<Grain>`, `Avalanche<MixerXor>`, `StealthGrowth<25>` |
| **plain struct** | `PushMode`, `NoiseWhite`, `ParallelScatter`, `SpiralTransform` |
| **plain class** (`ShapeTransform`-derived) | `SquareTransform`, `ModExpTransform`, `PrimeIndexPermute` |

Writing `NoiseWhite<>` will not compile. Writing `Scatter` without `<>` will not compile.

### 7.1 Core positional and mixing

| Tag | Width | Behaviour |
|---|---|---|
| `Scatter<G>` | any scalar | `scatter_passes` full permutations via `generate_permutation` |
| `Shuffle<G>` | any scalar | `shuffle_passes` full permutations via internal Fisher-Yates |
| `Diffuse<G>` | any scalar | `diffusion_rounds` forward/backward neighbour feedback with modular add and 1-bit rotate; grain embedded |
| `Mix<G>` | any scalar | XOR with `generate_u64()` per element; grain embedded |
| `MixRotateXor<G>` | 2…64 | per element: draw rotation, draw width-limited XOR mask; rotate then XOR |
| `HashChainMixer<G>` | 1…64 | sequential feedback; each output depends on the previous output |
| `Permute<G>` | any scalar | block-local permutations, block = `max(2, n/16)` |
| `Rotate<G>` | any scalar | whole-vector rotation by a drawn shift; respects `enable_rotation` |
| `Flip<G>` | any scalar | reverse the vector; respects `enable_flip` |
| `Swap<G>` | any scalar | adjacent block exchange, block = `max(1, n/8)` |

`HashChainMixer` draws `scatter_seed`, `key`, `chain` in that fixed order, builds a keyed S-box of size `2^bits` (bits < 8) or 256, then per element: XOR chain feedback → multiply by an odd derived constant → rotate → S-box the low byte. The inverse rebuilds the same tables and walks the chain from the ciphertext.

### 7.2 Bitwise family

All take a `GrainPolicy` template parameter and use the **random** grain API.

| Tag | Width | Note |
|---|---|---|
| `BitwiseNot<G>` | 1…64 | complement within width |
| `BitwiseRotL<G>` / `BitwiseRotR<G>` | 2…64 | per-element drawn rotation |
| `BitwiseReverse<G>` | 1…64 | bit-order reversal within width |
| `BitwiseSwapNibbles<G>` | 2…64 | ≥8 bits: nibble exchange on whole bytes; narrower: rotate by half width, with an explicit inverse for odd widths |
| `BitwiseGrayCode<G>` | 1…64 | Standard Gray code |
| `BitwiseXor<G>` | 1…64 | XOR with drawn key |
| `BitwiseAnd<G>` | 1…64 | **multiplication by an odd constant** — a bijection, not logical AND |
| `BitwiseOr<G>` | 1…64 | **position-rotated keystream XOR** — not logical OR |

The AND/OR names are historical. Both are invertible stand-ins; neither performs the logical operation.

### 7.3 MultiGrayCode

```cpp
using styles = gc::GrayCodeStyleList<gc::GrayCodeStyle::Standard,
                                     gc::GrayCodeStyle::Left,
                                     gc::GrayCodeStyle::Split>;
gc::MultiGrayCode<styles, /*UsePRNG=*/true, grain>
```

`UsePRNG = true` selects the style from `generate_u64()`; `false` selects by element index. Style parameters are drawn in a fixed order and regenerated identically on the inverse. The third parameter is a **separate** grain stage applied after the Gray code, so the inverse undoes grain first.

### 7.4 Buffer and radix

- `BufferBitwiseTransform<G>` — 1…64 bits. Draws an operation index 1…12 per element: complement, rotl, rotr, XOR, add, odd-multiply, bit-reverse, Gray, left-xorshift, right-xorshift, adjacent-bit swap, split-field rotation.
- `BufferBitwiseTransform128<G>` — requires **`WORD64` with an even element count**. Treats adjacent limbs as one 128-bit value; operations 1…10 use `modular128_t`. In a `BLOCK` pipeline `run_on_limbs` supplies the required geometry.
- `RadixDictionaryTransform<G>` — stages elements into `RadixDictionaryBuffer`, picks a digit width from {1,2,4,8} filtered by divisibility, builds a per-position substitution dictionary, applies it (or its inverse).

### 7.5 Arithmetic family

All modulo 2^bits, grain embedded per element.

| Tag | Inverse |
|---|---|
| `ArithmeticNegate<G>` | itself |
| `ArithmeticAdd<G>` | subtract the same drawn constant |
| `ArithmeticSub<G>` | add it back |
| `ArithmeticMul<G>` | multiply by `mod_inverse_odd(k)` |
| `ArithmeticDiv<G>` | multiply by `k` |

Multipliers are forced odd, which is what makes them units modulo 2^bits.

### 7.6 Byte and word

Byte-oriented operations act on the **whole bytes** of an element and leave any bits above them untouched, so they remain bijections at widths like 9, 12 or 20.

| Tag | Requires |
|---|---|
| `ByteSwap<G>` | ≥ 2 whole bytes |
| `ByteReverse<G>` | ≥ 1 whole byte |
| `ByteRotate<G>` | ≥ 2 whole bytes; drawn rotation, same on inverse |
| `WordSwap<G>` | bits ≥ 32 and even |
| `WordMix<G>` | bits ≥ 32 and even; Feistel-style half mixing |

### 7.7 Transform family

- `TransformXorShift<G>` — masked 13/7/17 xorshift triple; inverse uses width-bounded reconstructions.
- `TransformChaCha<G>` — **legacy reversible quarter-round mixer, not RFC 8439 AEAD.** Processes groups of four elements.
- `TransformSbox<G>` — AES S-box substitution on whole bytes. `TransformAES` is a source-compatibility alias; **this is not AES**.
- `TransformPQC<G>` — ML-KEM-1024 envelope. Terminal, see §11.
- `TransformChaCha20Poly1305<G>` — authenticated envelope. Terminal, see §11.

### 7.8 Chunk and advanced

| Tag | Behaviour |
|---|---|
| `ChunkPermute<G>` | permutes **whole** 64-element chunks; the short tail is untouched |
| `ChunkCascade<G>` | 32-element block XOR chain; inverse unwinds last block first |
| `Cascade<G>` | running XOR forward; inverse backward |
| `Spiral<G>` | XOR with a rotated element at stride `min(7, n-1)` |
| `Interleave<G>` | perfect shuffle of the two halves; requires n ≥ 3 |
| `Entangle<G>` | n drawn pairs, always XOR into the higher index; inverse reverses pair order |
| `FractalPermute<G>` | recursive half-splitting swaps; requires n ≥ 8 |

### 7.9 Parallel family (deterministic, block-partitioned)

`ParallelScatter`, `ParallelShuffle`, `ParallelDiffuse` are **plain structs**. They partition the vector into blocks and operate within each. `ParallelScatter` uses 512-element blocks; `ParallelDiffuse` uses `ceil(n / parallel_threads)` blocks with rotation `(i % 17) + 1`.

Despite the name they run sequentially — the partitioning makes them *parallelisable*, and guarantees the inverse can reproduce the same block layout.

### 7.10 Noise family (plain structs, self-inverse)

All flip bits chosen purely from the keystream, so applying the same operation twice restores the data.

| Tag | Driver |
|---|---|
| `NoiseWhite` | `noise_level × total_bits` random flips |
| `NoisePink` | six-pole pink filter, flip when output > 0 |
| `NoiseBrown` | integrated white, flip when > 0 |
| `NoiseGaussian` | flip when \|gaussian\| > 1 |
| `NoiseImpulse` | flip with p = 0.01 per bit |
| `NoiseQuantum` | flip with p = 0.25 per bit |
| `NoiseAdaptive` | level scaled by a drawn factor in [0.5, 1] |
| `NoiseStructured` | nine periodic lattices, period `2^f`, weighted |
| `NoiseChaotic` | logistic map `x = 3.9x(1-x)`, flip when x > 0.5 |

**Width caveat:** `flip_bit` computes `1ULL << bit`, which is undefined for `bit ≥ 64`. This is safe in the shipped design because `run_on_limbs` re-views wide containers as `WORD64` first. Calling `apply_noise_*` directly on a `BLOCK` container would break.

### 7.11 Geometric transforms (plain structs)

`SpiralTransform`, `VoronoiTransform`, `FractalTransform`, `MobiusTransform`, `HyperbolicTransform`, `NestedSubdivide`, `StripBandWeave`.

Each builds a permutation (or a mask schedule) from the keystream and applies it. Minimum element counts: spiral 16, voronoi 32, hyperbolic 8, strip 16. Below those thresholds they return the identity permutation. `MobiusTransform` additionally rotates each moved value by a drawn amount; `NestedSubdivide` recursively XOR-masks leaf blocks; `StripBandWeave` combines a strip/band permutation with per-position XOR masks.

---

## 8. Mixer packs and custom mixers

### 8.1 The mixer contract

```cpp
struct my_mixer {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key);
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key);
};
```

Both must be bijections modulo 2^bits. `dispatch_mixer` enforces the signature with a `requires` clause at compile time.

Built-ins: `MixerXor`, `MixerAdd`, `MixerRotate`, `MixerMultiply`.

### 8.2 Packs

| Pack | Structure |
|---|---|
| `BufferMixer<M...>` | 256-element blocks, cross-block feedback into the first block |
| `DualBlockWeave<M...>` | 128-element Feistel pairs across two blocks |
| `InstructionCascade<M...>` | 3 drawn instructions per element, opcodes 0…11 |
| `StateMachineMix<M...>` | LCG-driven state machine, four behaviours |
| `LoopFusion<M...>` | adjacent-pair Feistel |
| `BlockResonance<M...>` | 64-element blocks sharing a drawn resonance value |
| `Avalanche<M...>` | four-word state feedback producing a per-element stream |
| `ChaosInject<M...>` | 3 drawn steps per element, kinds 0…5 |

An **empty pack** `Avalanche<>` selects `DefaultMixerTuple = tuple<MixerXor, MixerRotate, MixerAdd, MixerMultiply>`. `Default*` aliases exist for each pack.

### 8.3 Scheduling

`apply_mixer_chain` draws a round count in [1,3], then for each round draws a mixer index and a key. Forward applies rounds in order; inverse applies them in reverse with `inverse()`. The schedule is regenerated identically because the stage PRNG was reseeded.

Ordering inside a pack matters. In `Avalanche`, forward is *stream XOR then mixer*; inverse is *inverse mixer then XOR*. In `ChaosInject` and `InstructionCascade`, forward runs the step program then the mixer chain; inverse runs the inverse mixer chain then the steps in reverse.

---

## 9. The mode stack

`BitModeList<bitmode::size<N>...>` declares the lane widths the mode operations draw from. `DefaultBitModes` is `{1,2,3,4,8,16,32,64}` — keeping its order and size preserves every historical keystream.

```cpp
using lanes = gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>,
                              gc::bitmode::size<8>>;
using cipher = gc::GeneticCipherT<lanes, gc::BitMode::BYTE,
    gc::PushMode, gc::Scatter<>, gc::ModeFeedback,
    gc::Diffuse<>, gc::ModeCycle, gc::SwitchMode, gc::PopMode>;
```

| Tag | Effect on the stack |
|---|---|
| `PushMode` | draw a width, push it |
| `PopMode` | draw a width (for the XOR), pop if depth > 1 |
| `SwitchMode` | swap the top with a drawn position |
| `ModeCycle` | rotate the stack by a drawn amount |
| `ModeFeedback` | replace the top with a drawn width |

All five also apply `apply_mode_xor` at the chosen lane width. `ModeFeedback` derives its width from the keystream, not from data entropy, so it reproduces.

### 9.1 The wrapper

Once `m_mode_stack.size() > 1`, every **non-mode** operation is wrapped:

```
reseed(token ^ mode_mask_before); apply_mode_xor
reseed(token);                    apply_operation
reseed(token ^ mode_mask_after);  apply_mode_xor
```

The inverse reverses the wrapper order. `prepare_mode_history` replays only the stack side effects before the inverse pass so decryption knows the stack shape at every stage without running the data transforms.

---

## 10. Shape transforms and mathematical plugins

### 10.1 The base class

```cpp
class ShapeTransform {
public:
    virtual void transform(container_t&, ShapeContext&) = 0;
    virtual void inverse_transform(container_t&, ShapeContext&) = 0;
    virtual std::string name() const = 0;
};
```

`ShapeContext` carries the PRNG, `DistributionParams`, element count and bit mode. Any subclass can be listed **bare** in the operations pack — dispatch reaches it through the final `std::is_base_of_v<ShapeTransform, T>` branch, constructing it with `m_settings.shape_distribution`.

### 10.2 Grid-based shapes

`Grid2D` maps the element vector onto a `floor(sqrt(n))`-wide grid, shrinking the height until it fits. The incomplete tail is never touched.

- `SquareTransform` — rows, columns, recursive quadrant subdivision, random lines. Needs side ≥ 2.
- `CircleTransform` — elliptical rings (y-radius 0.72×), ring rotation, inter-ring pairwise exchange, radial sweeps. Needs side ≥ 4.
- `RegularPolygonTransform<Sides>` — rasterised polygon, quadrant clipping. `Sides == 3` gets a dedicated three-way split plus medians. Aliases: `TriangleTransform`, `PentagonTransform`, `HexagonTransform`, `OctagonTransform`, `PolygonTransform` (= hexagon).

`DistributionParams` controls `coverage_percentage`, `subdivision_percentage`, `min/max_subdivision_size`, `recursive_subdivisions`, `recursion_depth`. All are validated; invalid values throw `std::invalid_argument`.

### 10.3 Mathematical plugins

| Class | Requires | Mechanism |
|---|---|---|
| `ModExpTransform` | width 4…64 | exponentiation in the subgroup {z ≡ 1 mod 4}, low two bits preserved |
| `DiscreteLogTransform` | width 4…64 | the inverse mapping of the above |
| `PrimeIndexPermute` | any | affine `i → a·i + b (mod n)`, `gcd(a,n) = 1` |
| `PrimeFactorCascade` | width 1…64 | per-position odd-prime multiply plus a seed-derived addend |
| `ContinuedFractionTransform` | width 1…64 | adjacent-pair `(x,y) → (a·x+y, x)`, determinant −1 |
| `SternBrocotPermute` | any | affine permutation whose multiplier comes from a mediant walk |

The generator tables contain primes that are all ≡ 5 (mod 8), so masking to any width ≥ 4 preserves both the residue and the full order 2^(width−2). `log_generator2w` requires base ≡ 5 (mod 8) and target ≡ 1 (mod 4) and throws otherwise.

All six consume their PRNG draw **even when the width makes them a no-op**, so the keystream stays aligned.

---

## 11. Structural transforms

These change the element count and must run **outside** the bulk window and outside the mode-XOR wrapper. `run_forward`/`run_inverse` give them a dedicated branch.

### 11.1 `StealthGrowth<Percentage>`

Headerless expansion. The forward pass:

1. snapshots the container's segments,
2. serialises them (mode, count, then per-segment mode/count/bytes/tag),
3. appends a keyed 64-bit corruption check,
4. draws a 32-byte key, `output_size` noise bytes, a scatter start and a coprime stride,
5. XORs the encoded payload into the noise at stride positions,
6. replaces the container with a `BYTE`-mode one holding the result.

Output size is `P + ceil(P × Percentage / 100)`, so `P` is uniquely recoverable from the length by binary search — **no length field or marker is stored**.

Place it **last** in the pack. On decrypt it then runs first, satisfying its `global_mode() == BYTE` precondition. The integrity check is a keyed corruption detector, not a MAC.

### 11.2 Terminal authenticated stages

`TransformPQC<>` and `TransformChaCha20Poly1305<>` are mutually exclusive, may appear only once, and must be the **final** operation. Both are scalar-only (≤ 64 bits) and cannot be combined with `add_transform` custom transforms.

```cpp
gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>> c;
std::array<uint8_t,32> key{};   // fill from a real KDF
c.set_chacha20_poly1305_key(key);
c.set_chacha20_poly1305_aad(aad_bytes);   // must match on decrypt
```

ChaCha padding happens **before** the operations run (`pad_to_minimum_size`), because padding afterwards would change the element count between passes and every length-aware operation would invert against the wrong geometry. The original count is recorded in the frame; trimming is delayed until every inverse has completed.

`decrypt_container` opens the envelope **before** running the inverse pipeline, which is why the terminal branches in `apply_reverse_operation_impl` are empty.

PQC requires an ML-KEM-1024 keypair via `set_pqc_keypair` / `set_pqc_public_key` / `set_pqc_private_key`; keys are validated with `EVP_PKEY_is_a` and `EVP_PKEY_private_check`.

---

## 12. Assembling and running a cipher

```cpp
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>, gc::Diffuse<>, gc::Mix<>>;

gc::container_t data(4096, gc::BitMode::BYTE);
data.append_bytes(bytes, length);

cipher c;
c.set_password("user");
c.set_electronic_password("electronic");
c.settings().diffusion_rounds = 12;

c.encrypt_container(data);      // operates on your container
c.decrypt_container(data);
```

### 12.1 Entry points

| Call | Effect |
|---|---|
| `encrypt_container(target)` / `decrypt_container(target)` | operate on an external container |
| `encrypt_in_place()` / `decrypt_in_place()` | operate on `data()` |
| `encrypt()` / `decrypt()` | in-place, then return a clone |
| `encrypt(const container_t&)` / `decrypt(...)` | copy into `data()`, then run |

`encrypt_container` on an empty container throws. Width > 64 routes through `run_on_limbs`.

### 12.2 Execution order

Encrypt: `encrypt_ops` (stage order) → custom transforms (forward).
Decrypt: open terminal envelope → `prepare_mode_history` → custom transforms (inverse, reverse order) → `decrypt_ops` (reverse stage order) → trim padding.

Each inverse reseeds with the token of the stage **it is undoing**, not the position it occupies in the reverse pass.

### 12.3 Custom transforms — an ordering trap

`add_transform(std::unique_ptr<ShapeTransform>)` registers a transform that runs **after** the pipeline on encrypt and **before** the inverse pipeline on decrypt.

That ordering is correct for shape decoration but **wrong for compression**: compressing already-encrypted bytes yields ratio ≈ 1.0. A compression pre-pass must run before `encrypt_container`, either as an explicit call pair or via a structural-transform category.

---

## 13. File I/O and the directory

```cpp
c.add_input_file("a.txt");
c.add_input_file("b.bin");
c.save_encrypted("archive.gc");

c.load_encrypted("archive.gc");
c.extract_all_files("out/");
```

`build_payload_from_pending_files` concatenates queued files in a deterministic order (by filename, or by descending size for `PRIORITY_BASED`) and records each file's byte range in `DirectoryManager`.

Archive layout: `u64 dir_size` · directory blob · encrypted payload.

`DirectoryManager::serialize` emits version, file count, an order-independent hash, then entries sorted by name. `deserialize_and_verify` bounds-checks every length against the remaining buffer before allocating, rejects duplicate names, and recomputes the hash. The hash is order-independent because `unordered_map` iteration order changes across a round-trip.

`extract_all_files` decrypts a **copy**, so repeats are safe, and rejects filenames that are absolute, contain parent paths, or contain backslashes.

`encrypt_streaming` / `decrypt_streaming` write and read the same archive layout; they are convenience wrappers with a progress callback, not a separate chunk-record format.

---

## 14. `StealthStorage`

A keyed overlay that hides a payload inside an existing container's byte stream.

```cpp
gc::StealthStorage s;
s.set_stealth_data(payload);
s.blend_into_container(container, key, prng);
auto recovered = s.extract_from_container(container, key);
```

`blend_into_container` places the encoded payload in **non-overlapping** scatter ranges (overlap would make extraction ambiguous), records the original bytes at each position, and XORs the overlay in. Extraction requires that recorded state — the single-argument overload throws by design.

`generate_integrity_hash` / `verify_integrity` provide a keyed corruption check over the result plus the scatter map.

**Fragmentation defect:** when the container must grow, the shipped code resizes to exactly `stealth_size`, after which random chunk placement can fragment the free space so the final chunk cannot be placed and the call throws. See §16.7.

---

## 15. Extension points

### 15.1 Adding an operation tag

1. Declare the tag. If it should carry grain, derive from `GrainOperationTag<G, Kind>` and add a `GrainOperationKind` enumerator.
2. Implement `apply_x` / `unapply_x` as private members of `GeneticCipherT`.
3. Add a branch to **both** `apply_operation_impl` and `apply_reverse_operation_impl`, **before** the final `is_base_of_v<ShapeTransform, T>` branch.

Step 3 is not optional. A type that matches nothing in the chain falls through silently — the pipeline skips it in *both* directions, so round-trip tests still pass. This is the failure mode that makes unregistered tags dangerous.

### 15.2 Adding a mixer

Implement the static `apply`/`inverse` contract and list it in any pack. No header change needed.

### 15.3 Adding a shape transform

Derive from `ShapeTransform`, implement the three virtuals, provide a constructor taking `DistributionParams`. List it bare in the pack. No header change needed.

### 15.4 Structural plugins

A structural transform needs a category trait so `run_forward`/`run_inverse` skip the bulk window:

```cpp
template<typename T> struct structural_transform_traits { static constexpr bool is = false; };
```

Specialise it for your tag and add a branch in both run functions alongside the `StealthGrowth` case. Dispatch still needs a route — deriving from `ShapeTransform` gives you the existing final branch.

---

## 16. Known defects

These are present in the shipped 6.3.0 source. Each is a real defect, identified by inspection.

| # | Defect | Impact |
|---|---|---|
| 1 | `is_same_v<Operations, TransformPQC>` passes a template-name as a type argument | **ill-formed; blocks every instantiation** |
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

### 16.1 Fix for #1

See §2.1.

### 16.2–16.4 Fix for the bulk window

Hold one mutex for the whole window and restrict the fast path to the owning thread:

```cpp
std::mutex m_bulk_mutex;
std::atomic<std::thread::id> m_bulk_owner{};

bool bulk_owned_here() const {
    return m_bulk_active.load(std::memory_order_acquire) &&
           m_bulk_owner.load(std::memory_order_relaxed) == std::this_thread::get_id();
}
```

`begin_bulk` locks the mutex, fills, records the owner, sets the flag; on exception it unlocks and rethrows. `end_bulk` returns immediately if no window is open (never unlock a mutex you do not own), otherwise writes back, clears the flag and unlocks. Wrap both in a `bulk_guard` and use it in `run_forward`/`run_inverse`.

Note the guard prevents **deadlock**, not partial mutation: on exception the container holds a partially transformed stage and the caller should discard it.

### 16.5 Fix for byte accounting

Track the growth inside `set_element_locked` and `m_total_bytes.fetch_add(grew_by)` once at the end.

### 16.6–16.7 Fix for locking

Take `m_list_mutex` first in `tag_node`, keeping the order **list → map → tag** everywhere. Take a shared lock in `read_tagged_chunk`.

### 16.8 Fix for scatter fragmentation

When growing, reserve a contiguous fallback zone that random placement never targets:

```cpp
const bool grew = container.total_bytes() < stealth_size;
if (grew) container.resize(stealth_size * 2);
const size_t random_cap  = grew ? stealth_size : container.total_bytes();
size_t       reserve_pos = random_cap;
```

Limit random candidates and the deterministic scan to `random_cap`; on failure place sequentially in the reserve. The reserve is contiguous and at least payload-sized, so a placement always exists.

### 16.9 Fix for the inverse permutation

```cpp
std::vector<size_t> inverse(n);
std::iota(inverse.begin(), inverse.end(), size_t{0});
const size_t covered = std::min(perm.size(), n);
for (size_t i = 0; i < covered; ++i) inverse[perm[i]] = i;
```

This matches `apply_permutation`'s contract: a short perm permutes the prefix and leaves the tail alone. Every `make_*_permutation` returns a full-length permutation, so this is defensive hardening rather than a behaviour change.

### 16.10 Fix for basename collision

Reject a second source path mapping to an existing basename, while still allowing an update of the *same* path.

---

## 17. Testing checklist

Run these in order. Each isolates one class of failure.

1. **Baseline round-trip.** `GeneticCipher<BYTE, Scatter<>, Diffuse<>, Mix<>>`. Exercises the terminal-assert fix, the bulk window and byte accounting together.
2. **Width sweep.** Same pipeline at `BIT_1, BIT_2, BIT_3, NIBBLE, BIT_5, BIT_6, BYTE, WORD16, WORD32, WORD64`. Compare `to_bytes()`, not `to_elements()`.
3. **Wide path.** `BLOCK` with `BufferBitwiseTransform128<>`. Confirms `run_on_limbs` re-viewing and restoration.
4. **Prime width.** `make_bit_mode(13)` with the six math plugins. Confirms the masked prime tables still yield generators ≡ 5 (mod 8).
5. **Grain policies.** Same pipeline with `GrainStore<>`, one style, three styles. Ciphertexts must differ; all must round-trip.
6. **Mode stack.** All five mode tags with a custom `BitModeList`. Confirms `prepare_mode_history` reproduces the stack shape.
7. **Mixer packs.** All eight, default and custom. Confirms schedule regeneration.
8. **Structural.** `StealthGrowth<25>` last. Confirms length inference and segment restoration.
9. **Terminal AEAD.** ChaCha with matching key and AAD; then with mismatched AAD (must throw).
10. **Archive.** Two files with distinct basenames, save/load/extract, byte-compare.
11. **Negative dispatch test.** Register a tag with no dispatch branch and confirm the ciphertext is **unchanged** — that proves the silent-no-op hazard is real, and gives you a regression test for it.

For any new operation, the property to assert is:

```
unapply(apply(x, keystream), keystream) == x
```

over random inputs at every supported width, including the boundaries 1, 2, 7, 8, 9, 15, 16, 31, 32, 63, 64.

---

## 18. Quick reference

### Template forms

```cpp
gc::GeneticCipher<InitialMode, Operations...>              // default mode list
gc::GeneticCipherT<ModeList, InitialMode, Operations...>   // custom mode list
gc::BitModeList<gc::bitmode::size<N>...>
gc::GrainStore<gc::GrayCodeStyle::X...>
gc::GrayCodeStyleList<gc::GrayCodeStyle::X...>
gc::MultiGrayCode<StyleList, UsePRNG, GrainPolicy>
gc::Avalanche<MixerTypes...>                               // and the seven other packs
gc::StealthGrowth<Percentage>
gc::RegularPolygonTransform<Sides>
```

### Settings that change output

`scatter_passes`, `shuffle_passes`, `diffusion_rounds`, `noise_level`, `enable_rotation`, `enable_flip`, `parallel_threads`, `shape_distribution.*`, `minimum_encrypted_size` (AEAD only).

Changing any of these between encrypt and decrypt breaks the round-trip — the geometry or the draw counts diverge.

### Settings that do not change output

`window_size`, `chunk_size`, `stream_buffer_size`, `read_buffer_size`, `container_chunk_size`, `file_access_mode`, `preserve_timestamps`, `key_derivation_rounds`, `enable_avalanche_boost`, the `enable_*_noise` flags (the noise *tags* select behaviour, not these flags).

### Hard constraints

- Terminal AEAD/PQC: last, once, scalar-only, no custom transforms.
- `StealthGrowth`: last.
- `BufferBitwiseTransform128`: `WORD64`, even element count.
- `ModExpTransform` / `DiscreteLogTransform`: width ≥ 4.
- Word operations: bits ≥ 32 and even.
- `reinterpret_width`: widths must divide, nodes uniform.
- Structural operations: never inside a bulk window.

### The one rule to remember

Every operation must be a bijection for a given keystream, and its randomness must depend only on the keystream — never on the data. Break either half and the inverse silently stops being an inverse.
