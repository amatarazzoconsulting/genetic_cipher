````markdown
# gcgen — Production Manual

**Component factory for the `genetic_cipher` C++20 library**
Document version 4.0 · ABI 2 · Applies to `tools/gcgen.py`

---

## 0. About this manual

### 0.1 Scope

This manual is the complete production reference for `gcgen`. It documents, in
order: **bit modes** (element widths), **modes** (the mode stack and its
operations), **operations** (the full reversible catalogue), and **every option
and token of the YAML input**. Every token is described and shown in a `.yaml`
snippet.

### 0.2 Snippet convention

Snippets are **fragments shown in section context**. They merge into the base
definition below. A complete, buildable definition always needs `component:`,
`pipeline:`, and `outputs:`; snippets omit the parts they do not illustrate.

**Base definition** — every snippet in this manual merges into this:

```yaml
component:
  name: demo
  version: 1.0.0
  prng: CryptographicPRNG

pipeline:
  width: byte
  ops: [shuffle, chacha_aead]

outputs:
  types: [shared]
```

### 0.3 Validation model

The parser is an **allow-list**. Unknown sections, keys, operations, grain styles,
mixers, pool policies, stage types, and output types are hard errors, not silent
no-ops. Tabs are rejected anywhere. Booleans accept `yes/no/true/false/1/0`;
integers accept decimal or `0x` hex; reals must be non-negative.

### 0.4 Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Definition error (parse or validation) |
| 2 | Usage error |
| 3 | Header set unusable (missing, incomplete, or unfixed) |
| 4 | Component build failed |
| 5 | Auxiliary target build failed |
| 6 | Test harness reported failures |
| 7 | Lint found errors |

### 0.5 Authority

Operation descriptions state family, effect, width floor, and composition rules.
The authoritative implementation of every operation is `genetic_cipher.hpp`.

---

## 1. Bit modes

### 1.1 The width model

An element's **width** is its bit count. Scalar access (`get_element` /
`set_element` and every scalar transform) works on `uint64_t` and is limited to
1..64 bits. Storage and the wide accessors work for any width 1..128. Elements
wider than 64 bits are processed as 64-bit limbs, packed MSB-first, so a 128-bit
element is byte-for-byte two `WORD64` elements. Widths **65..127 are rejected**.

### 1.2 Width tokens

**`bit1`** — One-bit elements. The narrowest mode; rotation-style operations that
need a non-zero rotation amount are constrained here. Useful for bit-plane
processing.

```yaml
pipeline:
  width: bit1
  ops: [shuffle, cascade]
```

**`bit2`** — Two-bit elements. The minimum width for `mix_rotate_xor`, which
requires a rotation amount in `[1, w-1]`.

```yaml
pipeline:
  width: bit2
  ops: [mix_rotate_xor, shuffle]
```

**`bit3`** — Three-bit elements. An odd, non-byte width used to exercise
width-mask correctness in arithmetic and bitwise stages.

```yaml
pipeline:
  width: bit3
  ops: [arith_add, xorshift]
```

**`nibble`** — Four-bit elements. The minimum width for `modexp` and
`discretelog`. A convenient small width for table-driven and number-theoretic
stages.

```yaml
pipeline:
  width: nibble
  ops: [modexp, shuffle]
```

**`bit5`** — Five-bit elements. A non-byte width that verifies partial-byte
handling in the byte-oriented operations.

```yaml
pipeline:
  width: bit5
  ops: [shuffle, diffuse]
```

**`bit6`** — Six-bit elements. Another non-byte width for mask-correctness
coverage.

```yaml
pipeline:
  width: bit6
  ops: [arith_mul, cascade]
```

**`byte`** — Eight-bit elements. The default and most common width. Required
minimum for `byte_reverse`; the natural width for file and socket data.

```yaml
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
```

**`word16`** — Sixteen-bit elements. Minimum width for `byte_swap` and
`byte_rotate`. A common member-cipher width for pools that re-view a byte
container.

```yaml
pipeline:
  width: word16
  ops: [byte_swap, arith_mul]
```

**`word32`** — Thirty-two-bit elements. Minimum width for `word_swap` and
`word_mix`, both of which also require an even width.

```yaml
pipeline:
  width: word32
  ops: [word_swap, word_mix]
```

**`word64`** — Sixty-four-bit elements. The widest scalar width. The maximum
width permitted for a terminal stage.

```yaml
pipeline:
  width: word64
  ops: [word_mix, xorshift, chacha_aead]
```

**`block`** — One-hundred-twenty-eight-bit elements. Storage-and-wide-accessor
only; required for `buffer_bitwise128`. Terminal stages are not permitted at this
width.

```yaml
pipeline:
  width: block
  ops: [buffer_bitwise128, chunk_permute]
```

**Integer width** — Any literal integer `1..64` or `128` may be used instead of a
keyword. Values `65..127` are rejected by the library and by validation.

```yaml
pipeline:
  width: 13
  ops: [arith_add, shuffle]
```

### 1.3 The `modes` token

**`modes`** — A pipeline-level list of widths forming the `BitModeList` used by the
mode operations. Omitted, it defaults to `DefaultBitModes`
(1, 2, 3, 4, 8, 16, 32, 64). Each entry must be a valid width. The list order and
size are part of the keystream, so changing them changes ciphertext.

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32, word64]
  ops: [push_mode, word_mix, pop_mode]
```

### 1.4 Width rules

| Rule | Requirement |
|---|---|
| General | Width must be 1..64 or 128 |
| `mix_rotate_xor` | Width ≥ 2 |
| `byte_reverse` | Width ≥ 8 |
| `byte_swap`, `byte_rotate` | Width ≥ 16 |
| `word_swap`, `word_mix` | Width ≥ 32 **and even** |
| `modexp`, `discretelog` | Width ≥ 4 |
| `buffer_bitwise128` | Width ≥ 128 |
| Terminal (`chacha_aead`) | Width ≤ 64 **and** a multiple of 8 |
| `stealth_growth` | Width a multiple of 8 |
| Pool member re-view | `max(main, member) % min(main, member) == 0` |

```yaml
# A byte container re-viewed as word16 by a pool member (16 % 8 == 0).
ciphers:
  wide_member:
    pipeline: {width: word16, ops: [arith_add, arith_mul]}
pools:
  review:
    members: [wide_member]
    run: [1, 2]
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
```

---

## 2. Modes

### 2.1 The mode stack model

The cipher maintains a **mode stack**. Mode operations push, pop, reorder, or
replace entries and then XOR the data in **lanes** of the selected mode's width.
Lane XOR draws a masked PRNG value per lane, so a narrow mode applied to a wide
element produces several independent lane masks. The mode is drawn from the
`ModeList` (`modes:`, §1.3). All mode operations are reversible: the inverse
reproduces the same draws and restores the stack.

### 2.2 Mode operation tokens

**`push_mode`** (`PushMode`) — Draws a mode from the `ModeList`, pushes it onto the
stack, and XORs the data in lanes of that width. The inverse re-draws the same
mode, un-XORs, and pops. Use it to open a mixed-width region.

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32]
  ops: [push_mode, word_mix, pop_mode]
```

**`pop_mode`** (`PopMode`) — Draws a mode, XORs in its lanes, and pops the stack
(guarded so the base mode is never removed). The inverse un-XORs and re-pushes.
The complement of `push_mode`.

```yaml
pipeline:
  width: word32
  modes: [byte, word16]
  ops: [push_mode, cascade, pop_mode]
```

**`switch_mode`** (`SwitchMode`) — Swaps two entries on the stack under PRNG
control, then XORs in a freshly drawn mode's lanes. Reorders the active schedule
without changing stack depth.

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32]
  ops: [push_mode, push_mode, switch_mode, pop_mode, pop_mode]
```

**`mode_cycle`** (`ModeCycle`) — Rotates the stack by a PRNG-selected offset and
XORs in the resulting mode's lanes. The inverse rotates back by the complementary
offset. Cycles which mode is active.

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32, word64]
  ops: [push_mode, mode_cycle, mode_cycle, pop_mode]
```

**`mode_feedback`** (`ModeFeedback`) — Replaces the top of the stack with a
keystream-derived mode and XORs in its lanes. Derived from the keystream rather
than the data, so it stays reproducible on decrypt.

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32]
  ops: [push_mode, mode_feedback, pop_mode]
```

### 2.3 Mode composition guidance

Mode operations are most useful in pairs or balanced groups so the stack returns
to its base depth by the end of the pipeline. A `push_mode` without a matching
`pop_mode` is legal but leaves the stack deeper, which affects subsequent mode
draws. Combine mode operations with a value mixer (`word_mix`, `diffuse`) so lane
XOR is followed by cross-lane diffusion.

```yaml
pipeline:
  width: word64
  modes: [byte, word16, word32, word64]
  ops:
    - push_mode
    - word_mix
    - mode_cycle
    - diffuse
    - mode_feedback
    - pop_mode
    - chacha_aead
```

---

## 3. Operations

### 3.1 Operation entry format

Each entry gives the YAML token, the C++ tag, the family, the width floor, and
whether it accepts `grain:` or `mixers:`. **Mixers change values; transforms change
positions.** Every operation is reversible; the pipeline inverse is the reverse
composition.

### 3.2 Operation forms (three tokens)

**Bare name** — An operation with no parameters.

```yaml
pipeline:
  width: byte
  ops: [shuffle, diffuse, chacha_aead]
```

**Single-key map** — The operation name is the key; its value is a parameter map.

```yaml
pipeline:
  width: byte
  ops:
    - shuffle: {passes: 4}
    - chacha_aead
```

**Explicit `op:` map** — The `op` token names the operation; remaining keys are
parameters. Useful when a parameter is itself named `op`.

```yaml
pipeline:
  width: byte
  ops:
    - {op: shuffle, passes: 4}
    - {op: diffuse, rounds: 12}
    - chacha_aead
```

### 3.3 Grain-family operations (accept `grain:`)

**`scatter`** (`Scatter`, transform, ≥1) — Redistributes element positions under
PRNG control, spreading localized structure across the container. Undone by
regenerating the same placement from the reseeded PRNG. Use early to break
positional correlation before value mixing.

```yaml
pipeline:
  width: byte
  ops:
    - scatter: {grain: [standard]}
    - chacha_aead
```

**`shuffle`** (`Shuffle`, transform, ≥1) — Permutes elements by a PRNG-generated
permutation, repeated `shuffle_passes` times or a per-op `passes`. The workhorse
positional mixer: cheap, fully reversible, identical seed both directions.

```yaml
pipeline:
  width: byte
  ops:
    - shuffle: {passes: 3}
    - chacha_aead
```

**`diffuse`** (`Diffuse`, mixer, ≥1) — Spreads each element's influence across
neighbors over `diffusion_rounds` or a per-op `rounds`. The primary value-diffusion
stage; more rounds increase avalanche at proportional cost.

```yaml
pipeline:
  width: byte
  ops:
    - diffuse: {rounds: 16}
    - chacha_aead
```

**`mix`** (`Mix`, mixer, ≥1) — A PRNG-keyed combination of elementary value
operations per element. The default value-disturbance stage when no specific
arithmetic or bitwise operation is required.

```yaml
pipeline:
  width: byte
  ops: [shuffle, mix, chacha_aead]
```

**`mix_rotate_xor`** (`MixRotateXor`, mixer, **≥2**) — Rotates each element by a
PRNG amount in `[1, w-1]`, then XORs a PRNG mask. The inverse un-XORs then
un-rotates with the same draws. Rotation by zero is excluded as the identity.

```yaml
pipeline:
  width: byte
  ops: [mix_rotate_xor, shuffle, chacha_aead]
```

**`hash_chain_mixer`** (`HashChainMixer`, mixer, ≥1) — Chains a hash-derived
keystream through the elements, feeding each mix from the running chain state.
Provides sequential dependence so an early change propagates forward.

```yaml
pipeline:
  width: byte
  ops: [hash_chain_mixer, cascade, chacha_aead]
```

**`permute`** (`Permute`, transform, ≥1) — Applies a single full PRNG permutation
to the container. Unlike `shuffle` it is one decisive rearrangement rather than
several lighter passes.

```yaml
pipeline:
  width: byte
  ops: [permute, diffuse, chacha_aead]
```

**`rotate`** (`Rotate`, transform, ≥1) — Rotates the element sequence by a
PRNG-selected offset. The positional analogue of a bit rotation: cheap and exactly
invertible, but purely cyclic.

```yaml
pipeline:
  width: byte
  ops: [rotate, permute, chacha_aead]
```

**`flip`** (`Flip`, transform, ≥1) — Reverses or mirrors element order under PRNG
control. An involution-style rearrangement; the inverse restores order from the
same draw.

```yaml
pipeline:
  width: byte
  ops: [flip, shuffle, chacha_aead]
```

**`swap`** (`Swap`, transform, ≥1) — Exchanges PRNG-selected element pairs. Sparse
and local compared to a full permutation; useful for targeted disruption.

```yaml
pipeline:
  width: byte
  ops: [swap, diffuse, chacha_aead]
```

**`buffer_bitwise`** (`BufferBitwiseTransform`, ≥1) — Applies bitwise mixing across
the buffered element window, operating on staged bulk values for throughput. Use
for wide bitwise diffusion in bulk processing.

```yaml
pipeline:
  width: word32
  ops: [buffer_bitwise, word_mix, chacha_aead]
```

**`buffer_bitwise128`** (`BufferBitwiseTransform128`, **≥128**) — The 128-bit variant,
operating through the wide accessors rather than the 64-bit bulk window. Required
for `block`-width bitwise diffusion.

```yaml
pipeline:
  width: block
  ops: [buffer_bitwise128, chunk_permute]
```

**`radix_dictionary`** (`RadixDictionaryTransform`, ≥1) — Remaps elements through a
PRNG-derived radix dictionary, substituting values via a reversible table keyed by
the seed. The table is regenerated identically on decrypt.

```yaml
pipeline:
  width: byte
  ops: [radix_dictionary, shuffle, chacha_aead]
```

**`arith_negate`** (`ArithmeticNegate`, mixer, ≥1) — Modular negation of each
element at the element width. An involution up to the width mask.

```yaml
pipeline:
  width: byte
  ops: [arith_negate, shuffle, chacha_aead]
```

**`arith_add`** (`ArithmeticAdd`, mixer, ≥1) — Adds a PRNG-derived per-element value
modulo the width; the inverse subtracts the same draw. The basic arithmetic mixer.

```yaml
pipeline:
  width: word16
  ops:
    - arith_add: {grain: [standard]}
    - chacha_aead
```

**`arith_sub`** (`ArithmeticSub`, mixer, ≥1) — Subtracts a PRNG-derived per-element
value modulo the width; the inverse adds it back. The directional complement of
`arith_add`.

```yaml
pipeline:
  width: word16
  ops: [arith_sub, arith_add, chacha_aead]
```

**`arith_mul`** (`ArithmeticMul`, mixer, ≥1) — Multiplies each element by a
PRNG-derived **odd** factor modulo the width. Oddness guarantees a multiplicative
inverse, so the inverse multiplies by that inverse. The strongest basic arithmetic
mixer.

```yaml
pipeline:
  width: word16
  ops:
    - arith_mul: {grain: [rotated]}
    - chacha_aead
```

**`arith_div`** (`ArithmeticDiv`, mixer, ≥1) — Multiplies by the modular inverse of
a PRNG odd factor, the inverse-structured companion of `arith_mul`. Use to balance
a multiplication-heavy schedule.

```yaml
pipeline:
  width: word16
  ops: [arith_mul, arith_div, chacha_aead]
```

**`byte_swap`** (`ByteSwap`, **≥16**) — Reverses the order of whole bytes within each
element, leaving bits above the whole bytes untouched so it stays a bijection at
widths like 20.

```yaml
pipeline:
  width: word32
  ops: [byte_swap, word_mix, chacha_aead]
```

**`byte_reverse`** (`ByteReverse`, **≥8**) — Reverses the bits within each whole byte
of the element, preserving partial high bits. A per-byte bit mirror.

```yaml
pipeline:
  width: word16
  ops: [byte_reverse, byte_swap, chacha_aead]
```

**`byte_rotate`** (`ByteRotate`, **≥16**) — Rotates the whole bytes of each element
by a PRNG amount in `[1, bytes-1]`; the inverse rotates by the complement.

```yaml
pipeline:
  width: word32
  ops: [byte_rotate, byte_swap, chacha_aead]
```

**`word_swap`** (`WordSwap`, **≥32, even**) — Swaps the low and high halves of each
element. Requires an even width so the halves are equal.

```yaml
pipeline:
  width: word32
  ops: [word_swap, cascade, chacha_aead]
```

**`word_mix`** (`WordMix`, **≥32, even**) — Mixes halves: `low ^= high`, then
`high ^= (low << 1)` masked to the half width. Exactly invertible by reversing the
two steps.

```yaml
pipeline:
  width: word64
  ops: [word_mix, word_swap, chacha_aead]
```

**`xorshift`** (`TransformXorShift`, mixer, ≥1) — The masked xorshift triple
`x ^= x<<13`, `x ^= x>>7`, `x ^= x<<17`, each masked to the width. The inverse undoes
each shift-XOR in reverse order.

```yaml
pipeline:
  width: word32
  ops: [xorshift, word_mix, chacha_aead]
```

**`chacha_legacy`** (`TransformChaCha`, mixer, ≥1) — A ChaCha-style quarter-round over
groups of four elements with the 32/24/16/12 rotation constants, masked to the
width. A **mixing** transform, not the AEAD terminal.

```yaml
pipeline:
  width: word32
  ops: [chacha_legacy, shuffle, chacha_aead]
```

**`sbox`** (`TransformSbox`, mixer, ≥1) — Substitutes each whole byte through the AES
S-box (inverse S-box on decrypt), preserving partial high bits. Non-linear byte
substitution.

```yaml
pipeline:
  width: word16
  ops: [sbox, byte_swap, chacha_aead]
```

**`chunk_permute`** (`ChunkPermute`, transform, ≥1) — Permutes full 64-element chunks
under a PRNG permutation. Only whole chunks participate, so a short trailing chunk
is never truncated.

```yaml
pipeline:
  width: byte
  ops: [chunk_permute, diffuse, chacha_aead]
```

**`chunk_cascade`** (`ChunkCascade`, ≥1) — XORs each 32-element chunk with the next;
the inverse walks chunks in reverse. Coarse sequential diffusion across chunk
boundaries.

```yaml
pipeline:
  width: byte
  ops: [chunk_cascade, chunk_permute, chacha_aead]
```

**`cascade`** (`Cascade`, ≥1) — The sequential feed-forward `data[i+1] ^= data[i]`;
the inverse walks backward. The simplest sequential diffusion stage.

```yaml
pipeline:
  width: byte
  ops: [shuffle, cascade, chacha_aead]
```

**`spiral`** (`Spiral`, ≥1) — XORs each element with a rotated earlier element at a
bounded stride (`min(7, n-1)`). A short-range feedback kept reversible by order.

```yaml
pipeline:
  width: byte
  ops: [spiral, cascade, chacha_aead]
```

**`interleave`** (`Interleave`, transform, ≥1) — Splits the container into halves and
interleaves them, handling odd lengths; de-interleaves on inverse. Separates
adjacent elements deterministically.

```yaml
pipeline:
  width: byte
  ops: [interleave, shuffle, chacha_aead]
```

**`entangle`** (`Entangle`, ≥1) — Draws PRNG index pairs and XORs the higher index
from the lower; the inverse applies the same pairs in reverse. Sparse long-range
coupling.

```yaml
pipeline:
  width: byte
  ops: [entangle, diffuse, chacha_aead]
```

**`fractal_permute`** (`FractalPermute`, transform, ≥1) — Recursively collects and
applies swaps in a divide-and-conquer pattern; the inverse replays them in reverse.
Multi-scale positional mixing.

```yaml
pipeline:
  width: byte
  ops: [fractal_permute, shuffle, chacha_aead]
```

### 3.4 Bitwise operations

**`not`** (`BitwiseNot`) — Bitwise complement at the element width. An involution
and the simplest value disturbance.

```yaml
pipeline:
  width: byte
  ops: [not, shuffle, chacha_aead]
```

**`rotl`** (`BitwiseRotL`) — Left bit-rotation within the element width. Reversible
by the matching right rotation; moves bit positions without losing bits.

```yaml
pipeline:
  width: byte
  ops: [rotl, shuffle, chacha_aead]
```

**`rotr`** (`BitwiseRotR`) — Right bit-rotation within the width, the inverse
direction of `rotl`.

```yaml
pipeline:
  width: byte
  ops: [rotr, rotl, chacha_aead]
```

**`reverse`** (`BitwiseReverse`) — Reverses the bit order of each element. An
involution that mirrors the bit pattern.

```yaml
pipeline:
  width: byte
  ops: [reverse, shuffle, chacha_aead]
```

**`swap_nibbles`** (`BitwiseSwapNibbles`) — Exchanges nibbles within each byte. An
involution at byte granularity.

```yaml
pipeline:
  width: byte
  ops: [swap_nibbles, reverse, chacha_aead]
```

**`gray`** (`BitwiseGrayCode`) — Applies Gray-code encoding to each element, the
value-level counterpart of the grain layer. Reversible by the Gray fold.

```yaml
pipeline:
  width: byte
  ops: [gray, shuffle, chacha_aead]
```

**`xor`** (`BitwiseXor`) — XORs a PRNG-derived per-element mask. An involution with
the same draw; the basic keyed value disturbance.

```yaml
pipeline:
  width: byte
  ops: [xor, shuffle, chacha_aead]
```

**`and`** (`BitwiseAnd`) — Bitwise AND with a PRNG-derived mask. Constrained as a
standalone mixer; provided for schedules that combine it with complementary
operations to remain reversible.

```yaml
pipeline:
  width: byte
  ops: [and, xor, shuffle, chacha_aead]
```

**`or`** (`BitwiseOr`) — Bitwise OR with a PRNG-derived mask, the complement of
`and`. Used in combination within a reversible schedule.

```yaml
pipeline:
  width: byte
  ops: [or, xor, shuffle, chacha_aead]
```

### 3.5 Mixer packs (accept `mixers:`)

**`avalanche`** (`Avalanche`) — A four-state `mix64` feedback generator produces a
per-element keystream XORed into the value, with the selected mixer chain applied
before or after depending on direction. The thorough diffusion pack; use late.

```yaml
pipeline:
  width: byte
  ops:
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead
```

**`chaos_inject`** (`ChaosInject`) — Draws three random steps per element from six
kinds (XOR, add/sub, rotate, odd-multiply, shift-XOR, field negate/XOR) and applies
them forward or in reverse. A stochastic, key-scheduled pack.

```yaml
pipeline:
  width: byte
  ops:
    - chaos_inject: {mixers: [xor, multiply]}
    - chacha_aead
```

**`buffer_mixer`** (`BufferMixer`) — Pairs elements across a 256-element block
offset, mixing one with a rotated feedback of the other plus a PRNG key, with the
mixer chain around it. A block-scale value coupler.

```yaml
pipeline:
  width: byte
  ops:
    - buffer_mixer: {mixers: [add, rotate]}
    - chacha_aead
```

**`dual_block_weave`** (`DualBlockWeave`) — A Feistel pair across a 128-element block
plus a PRNG-selected mixer schedule on both halves. Strong cross-half diffusion.

```yaml
pipeline:
  width: byte
  ops:
    - dual_block_weave: {mixers: [xor, multiply]}
    - chacha_aead
```

**`instruction_cascade`** (`InstructionCascade`) — Builds a three-instruction random
program per element from twelve op kinds and executes it forward or backward. A
programmatic disturbance pack.

```yaml
pipeline:
  width: byte
  ops:
    - instruction_cascade: {mixers: [add, rotate, xor]}
    - chacha_aead
```

**`state_machine_mix`** (`StateMachineMix`) — Drives element mixing from a small
PRNG-seeded state machine whose transitions select the per-element operation. The
state sequence is regenerated on decrypt.

```yaml
pipeline:
  width: byte
  ops:
    - state_machine_mix: {mixers: [xor, add]}
    - chacha_aead
```

**`loop_fusion`** (`LoopFusion`) — Fuses several mixing loops into one pass over the
bulk window, applying the mixer chain in a combined schedule. Throughput-oriented.

```yaml
pipeline:
  width: byte
  ops:
    - loop_fusion: {mixers: [xor, rotate]}
    - chacha_aead
```

**`block_resonance`** (`BlockResonance`) — Couples elements within a block through a
resonant feedback schedule keyed by the PRNG. A block-local diffusion pack.

```yaml
pipeline:
  width: byte
  ops:
    - block_resonance: {mixers: [add, multiply]}
    - chacha_aead
```

### 3.6 Mode operations

See §2.2 for `push_mode`, `pop_mode`, `switch_mode`, `mode_cycle`, `mode_feedback`.

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32]
  ops: [push_mode, word_mix, mode_cycle, pop_mode, chacha_aead]
```

### 3.7 Parallel, noise, and geometric plain operations

**`parallel_scatter`** (`ParallelScatter`) — The parallel-lane variant of scatter,
distributing positions across worker lanes. The lane structure is part of the
schedule.

```yaml
pipeline:
  width: byte
  ops: [parallel_scatter, diffuse, chacha_aead]
```

**`parallel_shuffle`** (`ParallelShuffle`) — The parallel-lane shuffle, permuting
within the lane structure for throughput. The lane count is fixed and reproducible.

```yaml
pipeline:
  width: byte
  ops: [parallel_shuffle, parallel_diffuse, chacha_aead]
```

**`parallel_diffuse`** (`ParallelDiffuse`) — The parallel-lane diffusion stage. Its
logical lane count is part of the wire format, so changing it changes ciphertext.

```yaml
pipeline:
  width: byte
  ops: [parallel_shuffle, parallel_diffuse, chacha_aead]
```

**`noise_white`** (`NoiseWhite`) — Injects white (uniform) noise at `noise_level` or
a per-op `level`. A flat-spectrum value disturbance.

```yaml
pipeline:
  width: byte
  ops:
    - noise_white: {level: 0.1}
    - chacha_aead
```

**`noise_pink`** (`NoisePink`) — Injects pink (1/f) noise, weighting low frequencies
more heavily. A correlated disturbance distinct from white noise.

```yaml
pipeline:
  width: byte
  ops:
    - noise_pink: {level: 0.05}
    - chacha_aead
```

**`noise_brown`** (`NoiseBrown`) — Injects brown (1/f²) noise, a random-walk-style
correlated disturbance with strong low-frequency content.

```yaml
pipeline:
  width: byte
  ops:
    - noise_brown: {level: 0.05}
    - chacha_aead
```

**`noise_gaussian`** (`NoiseGaussian`) — Injects Gaussian-distributed noise using the
PRNG's Gaussian generator. A statistically shaped disturbance.

```yaml
pipeline:
  width: byte
  ops:
    - noise_gaussian: {level: 0.08}
    - chacha_aead
```

**`noise_impulse`** (`NoiseImpulse`) — Injects sparse impulse noise: occasional large
perturbations rather than continuous small ones.

```yaml
pipeline:
  width: byte
  ops:
    - noise_impulse: {level: 0.02}
    - chacha_aead
```

**`noise_quantum`** (`NoiseQuantum`) — A quantum-style noise schedule drawing from
the PRNG's quantized distribution. A discrete-valued disturbance.

```yaml
pipeline:
  width: byte
  ops:
    - noise_quantum: {level: 0.05}
    - chacha_aead
```

**`noise_adaptive`** (`NoiseAdaptive`) — Adapts noise intensity to the data under the
adaptive-noise settings. A data-responsive disturbance.

```yaml
pipeline:
  width: byte
  ops:
    - noise_adaptive: {level: 0.1}
    - chacha_aead
```

**`noise_structured`** (`NoiseStructured`) — Injects noise with structural pattern
rather than pure randomness, shaped by the schedule.

```yaml
pipeline:
  width: byte
  ops:
    - noise_structured: {level: 0.05}
    - chacha_aead
```

**`noise_chaotic`** (`NoiseChaotic`) — Injects noise from a chaotic-map-style schedule
keyed by the PRNG. A deterministic-chaos disturbance.

```yaml
pipeline:
  width: byte
  ops:
    - noise_chaotic: {level: 0.05}
    - chacha_aead
```

**`spiral_transform`** (`SpiralTransform`) — A geometric positional transform
traversing the container in a spiral ordering.

```yaml
pipeline:
  width: byte
  ops: [spiral_transform, shuffle, chacha_aead]
```

**`voronoi_transform`** (`VoronoiTransform`) — Partitions the container into
Voronoi-style regions and permutes within and across them.

```yaml
pipeline:
  width: byte
  ops: [voronoi_transform, diffuse, chacha_aead]
```

**`fractal_transform`** (`FractalTransform`) — Applies a fractal subdivision ordering
to positions. Multi-scale positional mixing.

```yaml
pipeline:
  width: byte
  ops: [fractal_transform, shuffle, chacha_aead]
```

**`mobius_transform`** (`MobiusTransform`) — Applies a Möbius-style mapping to the
positional layout. A non-orientable positional mixer.

```yaml
pipeline:
  width: byte
  ops: [mobius_transform, cascade, chacha_aead]
```

**`hyperbolic_transform`** (`HyperbolicTransform`) — Uses a hyperbolic-space-style
layout mapping. A non-Euclidean positional mixer.

```yaml
pipeline:
  width: byte
  ops: [hyperbolic_transform, shuffle, chacha_aead]
```

**`nested_subdivide`** (`NestedSubdivide`) — Recursively subdivides regions and
permutes within the subdivision tree, controlled by the shape-distribution
settings.

```yaml
pipeline:
  width: byte
  ops: [nested_subdivide, diffuse, chacha_aead]
```

**`strip_band_weave`** (`StripBandWeave`) — Weaves strip and band regions of the
container together positionally.

```yaml
pipeline:
  width: byte
  ops: [strip_band_weave, shuffle, chacha_aead]
```

### 3.8 Shape operations

**`square`** (`SquareTransform`) — Maps the container onto square regions and permutes
within them, driven by `shape_coverage`, `shape_subdivision`, and the recursion
settings. The baseline geometric mixer.

```yaml
pipeline:
  width: byte
  ops: [square, shuffle, chacha_aead]
```

**`circle`** (`CircleTransform`) — The circular-region counterpart of `square`,
partitioning into circular regions. A radial positional mixer.

```yaml
pipeline:
  width: byte
  ops: [circle, diffuse, chacha_aead]
```

**`triangle`** (`TriangleTransform`) — Triangular-region subdivision and permutation.

```yaml
pipeline:
  width: byte
  ops: [triangle, shuffle, chacha_aead]
```

**`pentagon`** (`PentagonTransform`) — Pentagonal-region subdivision and permutation.

```yaml
pipeline:
  width: byte
  ops: [pentagon, cascade, chacha_aead]
```

**`hexagon`** (`HexagonTransform`) — Hexagonal-region subdivision and permutation, a
tiling-friendly geometry.

```yaml
pipeline:
  width: byte
  ops: [hexagon, shuffle, chacha_aead]
```

**`octagon`** (`OctagonTransform`) — Octagonal-region subdivision and permutation.

```yaml
pipeline:
  width: byte
  ops: [octagon, diffuse, chacha_aead]
```

**`modexp`** (`ModExpTransform`, **≥4**) — Uses modular exponentiation to drive the
mapping, reversible via the inverse exponent structure at the width.

```yaml
pipeline:
  width: nibble
  ops: [modexp, shuffle]
```

**`discretelog`** (`DiscreteLogTransform`, **≥4**) — The discrete-logarithm counterpart
of `modexp`.

```yaml
pipeline:
  width: nibble
  ops: [discretelog, shuffle]
```

**`prime_index`** (`PrimeIndexPermute`) — Permutes positions indexed by primes,
selecting prime-indexed elements for rearrangement.

```yaml
pipeline:
  width: byte
  ops: [prime_index, shuffle, chacha_aead]
```

**`prime_cascade`** (`PrimeFactorCascade`) — Cascades influence according to prime
factorization of indices.

```yaml
pipeline:
  width: byte
  ops: [prime_cascade, cascade, chacha_aead]
```

**`continued_fraction`** (`ContinuedFractionTransform`) — Uses continued-fraction
expansions to drive the mapping, with irrational-rotation structure.

```yaml
pipeline:
  width: byte
  ops: [continued_fraction, shuffle, chacha_aead]
```

**`stern_brocot`** (`SternBrocotPermute`) — Permutes via the Stern–Brocot tree ordering
of rationals.

```yaml
pipeline:
  width: byte
  ops: [stern_brocot, diffuse, chacha_aead]
```

### 3.9 Terminal and growth

**`chacha_aead`** (`TransformChaCha20Poly1305`, terminal) — The **only authenticated
operation** in a component pipeline. Must be **last**, only one, width ≤ 64 and a
multiple of 8, and not inside a pool member. A param named `aad` becomes the
associated data.

```yaml
params:
  - {name: aad, kind: bytes, default: demo-v1}
pipeline:
  width: byte
  ops: [shuffle, diffuse, avalanche, chacha_aead]
```

**`stealth_growth`** (`StealthGrowth`, growth) — Grows the container by `percent`
(default 25). Must be last, byte-multiple width, not in a pool member, and cannot
coexist with a terminal. Changes the element count, so it runs outside the bulk
window.

```yaml
pipeline:
  width: byte
  ops:
    - shuffle
    - diffuse
    - stealth_growth: {percent: 25}
```

**`pqc`** (rejected token) — Recognized but **rejected** in components: it needs
ML-KEM public/private key objects a component cannot carry. Use `chacha_aead` for
authentication; use `pqc_crypto.hpp` directly for ML-KEM/ML-DSA.

```yaml
# INVALID — rejected at validation with exit 1.
pipeline:
  width: byte
  ops: [shuffle, pqc]
```

### 3.10 Per-operation parameter tokens

**`grain`** — A list of Gray-code styles applied per element position. Accepted only
on grain-family operations.

```yaml
pipeline:
  width: word16
  ops:
    - arith_add: {grain: [standard, rotated]}
    - chacha_aead
```

**`mixers`** — A list of elementary mixers for a mixer pack. Accepted only on pack
operations.

```yaml
pipeline:
  width: byte
  ops:
    - avalanche: {mixers: [xor, add, rotate, multiply]}
    - chacha_aead
```

**`rounds`** — Overrides `diffusion_rounds` for a `diffuse` stage. Settings are
global; the last writer wins and a warning is emitted on conflict.

```yaml
pipeline:
  width: byte
  ops:
    - diffuse: {rounds: 20}
    - chacha_aead
```

**`passes`** — Overrides `scatter_passes` on `scatter` or `shuffle_passes` on
`shuffle`.

```yaml
pipeline:
  width: byte
  ops:
    - scatter: {passes: 5}
    - shuffle: {passes: 4}
    - chacha_aead
```

**`level`** — Overrides `noise_level` for a `noise_*` stage.

```yaml
pipeline:
  width: byte
  ops:
    - noise_white: {level: 0.2}
    - chacha_aead
```

**`percent`** — Growth percentage for `stealth_growth`; default 25.

```yaml
pipeline:
  width: byte
  ops:
    - shuffle
    - stealth_growth: {percent: 40}
```

### 3.11 Grain style tokens

**`standard`** (`GrayCodeStyle::Standard`) — The classic reflected Gray code,
`x ^ (x >> 1)`. A bijection on the element width whose inverse is the prefix-XOR
fold. The baseline grain encoding.

```yaml
pipeline:
  width: byte
  ops:
    - arith_add: {grain: [standard]}
    - chacha_aead
```

**`shifted`** (`GrayCodeStyle::Shifted`) — Applies the reflected encoding after a
position-dependent shift, then masks back to the width. Decorrelates the encoding
from the raw value so identical values at different positions differ.

```yaml
pipeline:
  width: byte
  ops:
    - arith_mul: {grain: [shifted]}
    - chacha_aead
```

**`left`** (`GrayCodeStyle::Left`) — A left-oriented Gray fold: mixing XOR propagates
from low bits toward high bits. Changes diffusion direction while preserving
invertibility.

```yaml
pipeline:
  width: byte
  ops:
    - arith_sub: {grain: [left]}
    - chacha_aead
```

**`split`** (`GrayCodeStyle::Split`) — Splits the element into two width-aware fields
and applies a Gray-style fold to each independently before recombining. Localizes
diffusion within fields.

```yaml
pipeline:
  width: word16
  ops:
    - arith_mul: {grain: [split]}
    - chacha_aead
```

**`rotated`** (`GrayCodeStyle::Rotated`) — Applies a width-bounded, per-position
rotation around the Gray fold, moving the diffusion boundary. The inverse
un-rotates after the fold.

```yaml
pipeline:
  width: word16
  ops:
    - arith_add: {grain: [standard, rotated]}
    - chacha_aead
```

### 3.12 Mixer tokens

**`xor`** (`MixerXor`) — Elementary XOR mixing within a pack's mixer chain.

```yaml
pipeline:
  width: byte
  ops:
    - avalanche: {mixers: [xor]}
    - chacha_aead
```

**`add`** (`MixerAdd`) — Elementary modular addition within a pack's mixer chain.

```yaml
pipeline:
  width: byte
  ops:
    - avalanche: {mixers: [add]}
    - chacha_aead
```

**`rotate`** (`MixerRotate`) — Elementary width-bounded rotation within a pack's
mixer chain.

```yaml
pipeline:
  width: byte
  ops:
    - avalanche: {mixers: [rotate]}
    - chacha_aead
```

**`multiply`** (`MixerMultiply`) — Elementary odd-factor modular multiplication
within a pack's mixer chain.

```yaml
pipeline:
  width: byte
  ops:
    - avalanche: {mixers: [multiply]}
    - chacha_aead
```

---

## 4. YAML input tokens

### 4.1 `component:`

**`component`** — The identity section. Required in a complete definition.

```yaml
component:
  name: demo
  version: 1.0.0
  prng: CryptographicPRNG
```

**`name`** — A valid C identifier. Namespaces (`<name>_core`, `<name>_ext`), file
names, and library names derive from it. Must be unique across components linked
into one binary.

```yaml
component:
  name: vault_core
```

**`version`** — A semver string reported by `<prefix>_component_version()`.

```yaml
component:
  name: demo
  version: 2.3.1
```

**`prng`** — Selects the PRNG engine. Default `CryptographicPRNG`.

```yaml
component:
  name: demo
  prng: CryptographicPRNG
```

**`description`** — A block string wrapped as a `/* … */` comment and copied
verbatim into every emitted file.

```yaml
component:
  name: demo
  description: |
    Production component for the ingest service.
    Owner: platform-security.
```

#### 4.1.1 `prng` values

**`CryptographicPRNG`** — The production CSPRNG and the default. The only engine
recommended for production keystreams.

```yaml
component: {name: demo, prng: CryptographicPRNG}
```

**`GeneticPrng`** — An experimental engine wrapped by `SelectablePrng`. **Not** a
CSPRNG; for research and comparison only.

```yaml
component: {name: demo, prng: GeneticPrng}
```

**`LegacyGeneticPrng`** — The historical engine, retained for reproducing older
output. Not a CSPRNG.

```yaml
component: {name: demo, prng: LegacyGeneticPrng}
```

**`EnhancedPrng`** — An enhanced experimental engine. Not a CSPRNG.

```yaml
component: {name: demo, prng: EnhancedPrng}
```

**`ChaChaPrng`** — A ChaCha-based experimental engine. Not certified as a CSPRNG in
this library.

```yaml
component: {name: demo, prng: ChaChaPrng}
```

**`UltimatePrng`** — The maximal experimental engine. Not a CSPRNG.

```yaml
component: {name: demo, prng: UltimatePrng}
```

### 4.2 `abi:`

**`abi`** — The export-surface section.

```yaml
abi:
  prefix: gc
  visibility: default
```

**`prefix`** — An identifier prefixed to every exported symbol. Loader and Python
bindings are retargeted to match. **Give each component a distinct prefix when
combining libraries.**

```yaml
abi:
  prefix: vault
```

**`visibility`** — `default` or `hidden`. `hidden` adds `-fvisibility=hidden` on
gcc/clang so only explicitly exported symbols remain visible.

```yaml
abi:
  visibility: hidden
```

**`version`** — The requested ABI version. Checked against the generator's pinned
ABI (2); a mismatch warns.

```yaml
abi:
  version: 2
```

**`public_header`** — Informational. The header is emitted by the `c_header`
**output type**, not by this flag.

```yaml
abi:
  public_header: true
outputs:
  types: [shared, c_header]
```

### 4.3 `settings:`

**`settings`** — A flat map of cipher settings validated against the live
`EncryptionSettings` table. Each key has an effect: **live**, **container**, or
**ignored**.

```yaml
settings:
  diffusion_rounds: 16
  container_chunk_size: 8192
```

#### 4.3.1 Live settings

**`scatter_passes`** (int, default 3) — Pass count for `scatter`. Overridable per
stage with `passes`.

```yaml
settings:
  scatter_passes: 5
```

**`shuffle_passes`** (int, default 2) — Pass count for `shuffle`. Overridable per
stage with `passes`.

```yaml
settings:
  shuffle_passes: 4
```

**`diffusion_rounds`** (int, default 10) — Round count for `diffuse`. Overridable per
stage with `rounds`.

```yaml
settings:
  diffusion_rounds: 20
```

**`noise_level`** (real, default 0.1) — Noise intensity for `noise_*` stages.
Overridable per stage with `level`.

```yaml
settings:
  noise_level: 0.15
```

**`enable_rotation`** (bool, default true) — Enables rotation behavior in the mixing
operations that consult it.

```yaml
settings:
  enable_rotation: true
```

**`enable_flip`** (bool, default true) — Enables flip behavior in the operations that
consult it.

```yaml
settings:
  enable_flip: false
```

**`minimum_encrypted_size`** (int, default 4096) — Minimum container size. Set to 0
for small-message round-trip tests.

```yaml
settings:
  minimum_encrypted_size: 0
```

**`shape_coverage`** (real, default 95.0) — Maps to
`shape_distribution.coverage_percentage`: the fraction of the container shape
transforms cover.

```yaml
settings:
  shape_coverage: 90.0
```

**`shape_subdivision`** (real, default 80.0) — Maps to
`shape_distribution.subdivision_percentage`: the fraction of a region's quadrants
subdivided.

```yaml
settings:
  shape_subdivision: 75.0
```

**`shape_min_size`** (int, default 8, **≥2**) — Smallest region a shape transform
subdivides.

```yaml
settings:
  shape_min_size: 4
```

**`shape_max_size`** (int, default 1024, **≥ shape_min_size**) — Largest region a
shape transform subdivides.

```yaml
settings:
  shape_min_size: 4
  shape_max_size: 512
```

**`shape_recursive`** (bool, default true) — Whether subdivision recurses.

```yaml
settings:
  shape_recursive: true
```

**`shape_depth`** (int, default 3) — Maximum subdivision recursion depth.

```yaml
settings:
  shape_depth: 5
```

**`key_derivation_rounds`** (int, default 10000, **≥1**) — Password-stretch iterations
on the wide-seed path. Also accepted at component level as `kdf_rounds` in legacy
definitions.

```yaml
settings:
  key_derivation_rounds: 200000
```

**`seed_bytes`** (int, default 0) — Dynamic seed width. 0 = auto-sized from the PRNG;
otherwise a power of two in [16, 1048576]. Non-zero opts into the SHAKE256 wide-seed
path.

```yaml
settings:
  seed_bytes: 64
```

#### 4.3.2 Container settings

**`container_chunk_size`** (int, default 4096, **≥1**) — Used by generated code to
construct the `container_t`. Not read from `EncryptionSettings` on this path.

```yaml
settings:
  container_chunk_size: 16384
```

#### 4.3.3 Ignored settings (accepted, warned, commented out)

**`chunk_size`** (int) — Archive/file-path chunking; not used by in-memory component
calls.

```yaml
settings:
  chunk_size: 8192
```

**`file_access_mode`** (word: `SEQUENTIAL`, `INTERLEAVED`, `RANDOM_CHUNK`,
`PRIORITY_BASED`) — Archive access ordering; not used on the component path.

```yaml
settings:
  file_access_mode: INTERLEAVED
```

**`parallel_threads`** (int) — Present in the struct but never read on this path.

```yaml
settings:
  parallel_threads: 8
```

**`window_size`** (int) — Present but unread on this path.

```yaml
settings:
  window_size: 512
```

**`stream_buffer_size`** (int) — Streaming buffer size; unread on this path.

```yaml
settings:
  stream_buffer_size: 1048576
```

**`read_buffer_size`** (int) — File read buffer; unread on this path.

```yaml
settings:
  read_buffer_size: 65536
```

**`preserve_timestamps`** (bool) — Archive timestamp preservation; unread here.

```yaml
settings:
  preserve_timestamps: true
```

**`enable_avalanche_boost`** (bool) — Present but unread on this path.

```yaml
settings:
  enable_avalanche_boost: true
```

**`delete_input_after_encryption`** (bool) — File-path behavior; unread here.

```yaml
settings:
  delete_input_after_encryption: false
```

**`enable_3d_shapes`** (bool) — Shape flag not read on the component path.

```yaml
settings:
  enable_3d_shapes: false
```

**`enable_adaptive_shapes`** (bool) — Shape flag not read on the component path.

```yaml
settings:
  enable_adaptive_shapes: false
```

**`enable_adaptive_noise`** (bool) — Noise gate not read on the component path.

```yaml
settings:
  enable_adaptive_noise: false
```

**`enable_white_noise`** (bool) — Noise gate not read on the component path.

```yaml
settings:
  enable_white_noise: true
```

**`enable_pink_noise`** (bool) — Noise gate not read on the component path.

```yaml
settings:
  enable_pink_noise: false
```

**`enable_brown_noise`** (bool) — Noise gate not read on the component path.

```yaml
settings:
  enable_brown_noise: false
```

**`enable_gaussian_noise`** (bool) — Noise gate not read on the component path.

```yaml
settings:
  enable_gaussian_noise: false
```

**`enable_impulse_noise`** (bool) — Noise gate not read on the component path.

```yaml
settings:
  enable_impulse_noise: false
```

**`enable_quantum_noise`** (bool) — Noise gate not read on the component path.

```yaml
settings:
  enable_quantum_noise: false
```

### 4.4 `params:`

**`params`** — A list of named runtime parameters. Serialized to a canonical TLV in
declaration order and folded into the API seed.

```yaml
params:
  - {name: session, kind: u64, required: true}
```

**`name`** — A valid C identifier. Must be unique within the list. A param named
`aad` of kind `bytes`/`text` becomes the AEAD associated data when the pipeline ends
in `chacha_aead`.

```yaml
params:
  - {name: aad, kind: bytes, default: demo-v1}
```

**`kind`** — One of `u64`, `u32`, `bool`, `text`, `bytes`. Determines the wire size
and validation.

```yaml
params:
  - {name: label, kind: text, default: ingest}
```

**`required`** — If true, the caller must supply the parameter; the canonical TLV
raises if it is missing.

```yaml
params:
  - {name: session, kind: u64, required: true}
```

**`default`** — The default value when not required. Quoted strings are unquoted for
`text`/`bytes`.

```yaml
params:
  - {name: label, kind: text, default: "ingest"}
```

#### 4.4.1 `kind` values

**`u64`** — Eight little-endian bytes on the wire.

```yaml
params:
  - {name: session, kind: u64, default: 0}
```

**`u32`** — Four little-endian bytes on the wire.

```yaml
params:
  - {name: shard, kind: u32, default: 1}
```

**`bool`** — One byte, 0 or 1.

```yaml
params:
  - {name: verbose, kind: bool, default: false}
```

**`text`** — UTF-8 bytes; default may be quoted.

```yaml
params:
  - {name: label, kind: text, default: "ingest"}
```

**`bytes`** — Arbitrary bytes; default may be quoted.

```yaml
params:
  - {name: aad, kind: bytes, default: "demo-v1"}
```

### 4.5 `toolchain:`

**`toolchain`** — Compiler options, paths, and toolchain selection. These live here,
not on the command line.

```yaml
toolchain:
  select: gcc
  std: c++20
  opt: 2
```

**`select`** — The toolchain family: `gcc`, `clang`, `msvc`, `emscripten`, `custom`.

```yaml
toolchain:
  select: clang
```

**`compilers`** — A map of family → `{cxx, ar}` overrides. Used for cross-compilers
and vendor toolchains.

```yaml
toolchain:
  select: gcc
  compilers:
    gcc: {cxx: aarch64-linux-gnu-g++, ar: aarch64-linux-gnu-ar}
```

**`cxx`** — The compiler executable or path for a family.

```yaml
toolchain:
  compilers:
    clang: {cxx: /opt/llvm/bin/clang++}
```

**`ar`** — The archiver for a family (`ar`, `llvm-ar`, `lib`, `emar`).

```yaml
toolchain:
  compilers:
    clang: {cxx: clang++, ar: llvm-ar}
```

**`std`** — The language standard, default `c++20`.

```yaml
toolchain:
  std: c++20
```

**`opt`** — Optimization level: `0`, `1`, `2`, `3`, `s`. MSVC maps `2`/`3` to `/O2`,
otherwise `/Od`.

```yaml
toolchain:
  opt: 3
```

**`arch`** — A list of target architectures. Each produces its own output directory
except on macOS, where several produce one universal binary.

```yaml
toolchain:
  arch: [x86_64, arm64]
```

**`include`** — Extra include directories (`-I` / `/I`).

```yaml
toolchain:
  include: [., third_party/include]
```

**`libpath`** — Library search directories (`-L` / `/LIBPATH`).

```yaml
toolchain:
  libpath: [/opt/local/lib]
```

**`link`** — Libraries to link (`-l` / `.lib`). `crypto` is added automatically.

```yaml
toolchain:
  link: [ssl, z]
```

**`define`** — Preprocessor macros (`-D` / `/D`).

```yaml
toolchain:
  define: [GC_HARDENED=1, NDEBUG]
```

**`static_runtime`** — Boolean; adds `-static-libgcc -static-libstdc++` on gcc/clang.

```yaml
toolchain:
  static_runtime: true
```

**`compile_flags`** — Raw flags appended to compilation.

```yaml
toolchain:
  compile_flags: [-Wall, -Wextra, -Wpedantic]
```

**`link_flags`** — Raw flags appended to the link line. Also the mechanism for
injecting extra `.obj`/`.o` files and whole-archive directives.

```yaml
toolchain:
  link_flags: ["-Wl,--as-needed", "vendor/dsp_kernel.o"]
```

**`per_platform`** — A map of platform → overrides. **Recorded in `component.json`
but not yet merged into effective flags.** Use a YAML per platform or
`--platform`/`--arch` meanwhile.

```yaml
toolchain:
  per_platform:
    windows: {link: [ws2_32]}
    macos: {arch: [x86_64, arm64]}
```

#### 4.5.1 `select` values

**`gcc`** — GNU toolchain. `-shared`, `-fPIC`, `-m64/-m32/-march=native`.

```yaml
toolchain:
  select: gcc
  compilers: {gcc: {cxx: g++, ar: ar}}
```

**`clang`** — LLVM toolchain. `-arch` per CPU; multi-arch macOS yields a universal
binary.

```yaml
toolchain:
  select: clang
  compilers: {clang: {cxx: clang++, ar: llvm-ar}}
```

**`msvc`** — Microsoft toolchain. `/LD`, `/Fe`, `/link`, `/LIBPATH`, `.lib` inputs.

```yaml
toolchain:
  select: msvc
  compilers: {msvc: {cxx: cl, ar: lib}}
```

**`emscripten`** — WebAssembly toolchain. `-sSIDE_MODULE=1`, `wasm32` only, platform
label `wasm`.

```yaml
toolchain:
  select: emscripten
  arch: [wasm32]
  compilers: {emscripten: {cxx: em++, ar: emar}}
```

**`custom`** — Your own compiler/archiver paths.

```yaml
toolchain:
  select: custom
  compilers: {custom: {cxx: /opt/tc/bin/c++, ar: /opt/tc/bin/ar}}
```

#### 4.5.2 `arch` values

**`x86_64`** — 64-bit x86. `-m64` on gcc/clang Linux; `-arch x86_64` on macOS.

```yaml
toolchain:
  arch: [x86_64]
```

**`x86`** — 32-bit x86. `-m32` on gcc/clang Linux.

```yaml
toolchain:
  arch: [x86]
```

**`aarch64`** — 64-bit ARM (Linux naming). No flag added; point `cxx` at a cross
compiler.

```yaml
toolchain:
  select: gcc
  arch: [aarch64]
  compilers: {gcc: {cxx: aarch64-linux-gnu-g++, ar: aarch64-linux-gnu-ar}}
```

**`arm64`** — 64-bit ARM (Apple naming). `-arch arm64` on macOS.

```yaml
toolchain:
  select: clang
  arch: [arm64]
outputs:
  platform: macos
```

**`wasm32`** — WebAssembly 32-bit. Required and only valid with `emscripten`.

```yaml
toolchain:
  select: emscripten
  arch: [wasm32]
```

**`native`** — Host-native tuning via `-march=native` on gcc/clang Linux. Not
portable across machines.

```yaml
toolchain:
  arch: [native]
```

### 4.6 `outputs:`

**`outputs`** — What to manufacture and where.

```yaml
outputs:
  dir: build
  platform: auto
  types: [shared]
```

**`dir`** — Output root, default `build`. Overridable with `--out`.

```yaml
outputs:
  dir: dist
```

**`platform`** — `auto`, `linux`, `macos`, `windows`. `auto` uses the host;
Emscripten forces `wasm`.

```yaml
outputs:
  platform: macos
```

**`types`** — The list of output types (§4.6.2). Default `[shared]`.

```yaml
outputs:
  types: [shared, static, c_header, python]
```

**`sealed`** — Sealing options; requires the `sealed` output type.

```yaml
outputs:
  types: [shared, sealed]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}
```

**`key_env`** — Environment variable holding the library key. Default
`GC_LIBRARY_KEY`.

```yaml
outputs:
  sealed: {key_env: MY_LIB_KEY}
```

**`keep_plain`** — Keep the unsealed library beside the sealed one. Default false.

```yaml
outputs:
  sealed: {keep_plain: true}
```

#### 4.6.1 `platform` values

**`auto`** — Detect the host platform.

```yaml
outputs: {platform: auto}
```

**`linux`** — Linux; produces `lib<name>.so`.

```yaml
outputs: {platform: linux}
```

**`macos`** — macOS; produces `lib<name>.dylib`, or one universal binary for several
architectures.

```yaml
outputs: {platform: macos}
```

**`windows`** — Windows; produces `<name>.dll` and `<name>.lib`.

```yaml
outputs: {platform: windows}
```

#### 4.6.2 `types` values

**`shared`** — The dynamic component. The primary product and the fusion vehicle for
combining components.

```yaml
outputs: {types: [shared]}
```

**`static`** — A PIC static archive (`lib<name>.a` / `<name>.lib`) for linking into
other binaries.

```yaml
outputs: {types: [static, c_header]}
```

**`c_header`** — The public C header `<name>.h` for callers.

```yaml
outputs: {types: [shared, c_header]}
```

**`python`** — Hash-pinned `ctypes` bindings `<name>.py`.

```yaml
outputs: {types: [shared, python]}
```

**`tests`** — The round-trip/throughput harness; run with `--run-tests`.

```yaml
outputs: {types: [shared, tests]}
```

**`console`** — A command-line encrypt/decrypt front-end.

```yaml
outputs: {types: [shared, console]}
```

**`fileproc`** — A file/directory/bundle processor built on the fileapi.

```yaml
outputs: {types: [shared, fileproc]}
```

**`socket`** — The encrypted-socket component and demo. Required by `socket` chain
stages.

```yaml
outputs: {types: [shared, socket]}
```

**`app`** — An application from `application:` `main()`.

```yaml
outputs: {types: [app]}
application:
  name: demo_app
  cpp: |
    int main() { return 0; }
```

**`cmake`** — The CMake build description (always written; listing is explicit
intent).

```yaml
outputs: {types: [shared, cmake]}
```

**`pkgconfig`** — `<name>.pc` metadata for `pkg-config`.

```yaml
outputs: {types: [shared, c_header, pkgconfig]}
```

**`sealed`** — Seal and hash-pin the library for a specific loader. Requires
`shared`.

```yaml
outputs:
  types: [shared, sealed]
  sealed: {key_env: GC_LIBRARY_KEY}
```

### 4.7 `pipeline:`

**`pipeline`** — The main cipher. Required in a complete definition.

```yaml
pipeline:
  width: byte
  ops: [shuffle, chacha_aead]
```

**`width`** — The element width (§1.2). Default `byte`.

```yaml
pipeline:
  width: word32
  ops: [word_mix, chacha_aead]
```

**`modes`** — The `BitModeList` for mode operations (§1.3).

```yaml
pipeline:
  width: word32
  modes: [byte, word16, word32]
  ops: [push_mode, word_mix, pop_mode, chacha_aead]
```

**`ops`** — The ordered operation list. Forms in §3.2; per-op parameters in §3.10.

```yaml
pipeline:
  width: byte
  ops:
    - shuffle: {passes: 3}
    - diffuse: {rounds: 12}
    - chacha_aead
```

**`op`** — The explicit operation-name token inside an op map (§3.2).

```yaml
pipeline:
  width: byte
  ops:
    - {op: shuffle, passes: 4}
    - chacha_aead
```

### 4.8 `ciphers:`

**`ciphers`** — A map of named member ciphers. Each becomes a `<name>_t` alias and a
settings function inheriting the component settings.

```yaml
ciphers:
  fast:
    pipeline: {width: byte, ops: [shuffle, mix]}
```

**`settings`** (inside a cipher) — Per-cipher setting overrides.

```yaml
ciphers:
  fast:
    settings: {shuffle_passes: 1}
    pipeline: {width: byte, ops: [shuffle, mix]}
```

**`pipeline`** (inside a cipher) — The member's pipeline. Terminal and growth stages
are forbidden in pool members.

```yaml
ciphers:
  deep:
    pipeline: {width: word16, ops: [arith_add, arith_mul]}
```

### 4.9 `pools:`

**`pools`** — A map of named pools. A pool is a separate generated API
(`<p>_pool_encrypt/decrypt`), not a pipeline stage.

```yaml
ciphers:
  fast: {pipeline: {width: byte, ops: [shuffle, mix]}}
pools:
  primary:
    members: [fast]
    run: [1, 2]
```

**`selection`** — The member-selection policy (§4.9.1).

```yaml
pools:
  primary:
    selection: weighted_random
    members: [fast]
```

**`rotation`** — The visit-order policy (§4.9.2).

```yaml
pools:
  primary:
    rotation: ping_pong
    members: [fast]
```

**`traversal`** — The traversal policy (§4.9.3). Anything other than
`select_one_leaf` requires `selection: random`.

```yaml
pools:
  primary:
    selection: random
    traversal: depth_first
    members: [fast]
```

**`phase`** — Only `at_leaf` is supported (cipher leaves).

```yaml
pools:
  primary:
    phase: at_leaf
    members: [fast]
```

**`scope`** — `per_message` or `per_round` (§4.9.4).

```yaml
pools:
  primary:
    scope: per_round
    run: [1, 1]
    members: [fast]
```

**`run`** — `[min, max]` run-length range, min ≥ 1, max ≥ min.

```yaml
pools:
  primary:
    run: [1, 4]
    members: [fast]
```

**`members`** — Cipher names, or `{cipher, weight}` maps. Must reference declared
ciphers.

```yaml
pools:
  primary:
    members: [{cipher: fast, weight: 1}]
```

**`cipher`** — The member cipher name inside a member map.

```yaml
pools:
  primary:
    members: [{cipher: fast}]
```

**`weight`** — A positive `uint32` weight inside a member map.

```yaml
pools:
  primary:
    selection: weighted_random
    members: [{cipher: fast, weight: 5}]
```

**`weights`** — An alternative to per-member weights: one positive `uint32` per
member, in order.

```yaml
pools:
  primary:
    selection: weighted_random
    members: [fast]
    weights: [5]
```

**`sequence`** — Zero-based member indexes for `selection: sequence`.

```yaml
pools:
  primary:
    selection: sequence
    sequence: [0, 0]
    members: [fast]
```

#### 4.9.1 `selection` values

**`random`** — Uniform random member each step.

```yaml
pools:
  primary: {selection: random, members: [fast]}
```

**`round_robin`** — Visit members in rotated order, cycling.

```yaml
pools:
  primary: {selection: round_robin, members: [fast]}
```

**`shuffle_cycle`** — Shuffle the order once, then cycle through it.

```yaml
pools:
  primary: {selection: shuffle_cycle, members: [fast]}
```

**`weighted_random`** — Draw proportional to weights; requires one weight per member.

```yaml
pools:
  primary:
    selection: weighted_random
    members: [{cipher: fast, weight: 1}]
```

**`sequence`** — Walk the explicit `sequence` index list.

```yaml
pools:
  primary: {selection: sequence, sequence: [0], members: [fast]}
```

#### 4.9.2 `rotation` values

**`forward`** — Visit in declaration order.

```yaml
pools:
  primary: {rotation: forward, members: [fast]}
```

**`reverse`** — Visit in reverse declaration order.

```yaml
pools:
  primary: {rotation: reverse, members: [fast]}
```

**`ping_pong`** — Forward then back.

```yaml
pools:
  primary: {rotation: ping_pong, members: [fast]}
```

**`random_permutation`** — Shuffle the visit order.

```yaml
pools:
  primary: {rotation: random_permutation, members: [fast]}
```

#### 4.9.3 `traversal` values

**`select_one_leaf`** — Select a single member per step. The default and the only
value compatible with non-`random` selection.

```yaml
pools:
  primary: {traversal: select_one_leaf, members: [fast]}
```

**`all_leaves`** — Visit all leaves; requires `selection: random`.

```yaml
pools:
  primary: {selection: random, traversal: all_leaves, members: [fast]}
```

**`depth_first`** — Depth-first traversal; requires `selection: random`.

```yaml
pools:
  primary: {selection: random, traversal: depth_first, members: [fast]}
```

**`breadth_first`** — Breadth-first traversal; requires `selection: random`.

```yaml
pools:
  primary: {selection: random, traversal: breadth_first, members: [fast]}
```

#### 4.9.4 `scope` values

**`per_message`** — Draw a run length in `[min,max]` per message.

```yaml
pools:
  primary: {scope: per_message, run: [1, 4], members: [fast]}
```

**`per_round`** — Force a run of 1 each round.

```yaml
pools:
  primary: {scope: per_round, run: [1, 1], members: [fast]}
```

### 4.10 `adapters:`

**`adapters`** — Python `BaseAdapter` extensions, applied only when named here.
Unknown names are hard errors.

```yaml
adapters:
  - {use: hardened, options: {level: max}}
```

**`use`** — The adapter name. Discovered from `--ext-path`, or `extensions/` beside
the input, the cwd, or the tool.

```yaml
adapters:
  - {use: hardened}
```

**`options`** — A string map passed to the adapter's `configure(options)`.

```yaml
adapters:
  - {use: hardened, options: {level: max, region: eu}}
```

### 4.11 `extensions:`

**`extensions`** — C++ extensions compiled into the component, implementing the
abstract `IExtension` interface inside `namespace <name>_ext`.

```yaml
extensions:
  - name: tap
    cpp: |
      struct Tap : IExtension {
        const char* ext_name() const override { return "tap"; }
      };
      IExtension* tap_create() { return new Tap; }
```

**`name`** — A valid C identifier; must be unique. Referenced by `extends` chain
stages.

```yaml
extensions:
  - name: counter
    cpp: |
      struct Counter : IExtension {
        const char* ext_name() const override { return "counter"; }
      };
      IExtension* counter_create() { return new Counter; }
```

**`cpp`** — The verbatim C++ block. Must define a class implementing `IExtension` and
a factory returning `IExtension*`.

```yaml
extensions:
  - name: obs
    cpp: |
      struct Obs : IExtension {
        const char* ext_name() const override { return "obs"; }
        void on_cipher(const bytes& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* obs_create() { return new Obs; }
```

**`headers`** — Extra header filenames arranged into the output `include/`.

```yaml
extensions:
  - name: tap
    headers: [tap_extra.hpp]
    cpp: |
      struct Tap : IExtension {
        const char* ext_name() const override { return "tap"; }
      };
      IExtension* tap_create() { return new Tap; }
```

**`init`** — The factory function name; defaults to `<name>_create`.

```yaml
extensions:
  - name: tap
    init: make_tap
    cpp: |
      struct Tap : IExtension {
        const char* ext_name() const override { return "tap"; }
      };
      IExtension* make_tap() { return new Tap; }
```

#### 4.11.1 `IExtension` methods

**`ext_name()`** — Pure virtual; returns the extension's name. Used by
`<p>_ext_name` and by `extends` stage lookup.

```yaml
extensions:
  - name: named
    cpp: |
      struct Named : IExtension {
        const char* ext_name() const override { return "named"; }
      };
      IExtension* named_create() { return new Named; }
```

**`on_attach(ComponentAPI&)`** — Called at handle creation. Store the API pointer for
later hooks.

```yaml
extensions:
  - name: attached
    cpp: |
      struct Attached : IExtension {
        ComponentAPI* api_ = nullptr;
        const char* ext_name() const override { return "attached"; }
        void on_attach(ComponentAPI& api) override { api_ = &api; }
      };
      IExtension* attached_create() { return new Attached; }
```

**`on_plain(bytes&, bool)`** — Plaintext side: before encrypt, after decrypt. **Must be
reversible or read-only** for round-trips to survive.

```yaml
extensions:
  - name: plainobs
    cpp: |
      struct PlainObs : IExtension {
        const char* ext_name() const override { return "plainobs"; }
        void on_plain(bytes& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* plainobs_create() { return new PlainObs; }
```

**`on_cipher(const bytes&, bool)`** — Ciphertext observation; const, so it cannot
alter the ciphertext.

```yaml
extensions:
  - name: ctobs
    cpp: |
      struct CtObs : IExtension {
        const char* ext_name() const override { return "ctobs"; }
        void on_cipher(const bytes& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* ctobs_create() { return new CtObs; }
```

**`on_container(container_t&, bool)`** — Container surface, invoked by an `extends`
stage with `apply: container`.

```yaml
extensions:
  - name: cont
    cpp: |
      struct Cont : IExtension {
        const char* ext_name() const override { return "cont"; }
        void on_container(gc::container_t& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* cont_create() { return new Cont; }
```

**`on_input(bytes&)`** — Generalized data input, invoked by an `extends` source stage
with `apply: input`.

```yaml
extensions:
  - name: src
    cpp: |
      struct Src : IExtension {
        const char* ext_name() const override { return "src"; }
        void on_input(bytes& in) override { (void)in; }
      };
      IExtension* src_create() { return new Src; }
```

**`on_output(bytes&)`** — Generalized data output, invoked by an `extends` sink stage
with `apply: output`.

```yaml
extensions:
  - name: sink
    cpp: |
      struct Sink : IExtension {
        const char* ext_name() const override { return "sink"; }
        void on_output(bytes& out) override { (void)out; }
      };
      IExtension* sink_create() { return new Sink; }
```

**`on_frame(bytes&, bool)`** — Socket frame tap, invoked by a `socket` chain stage.

```yaml
extensions:
  - name: frametap
    cpp: |
      struct FrameTap : IExtension {
        const char* ext_name() const override { return "frametap"; }
        void on_frame(bytes& f, bool outbound) override { (void)f; (void)outbound; }
      };
      IExtension* frametap_create() { return new FrameTap; }
```

**`on_file(const std::string&, bytes&, bool)`** — File tap, invoked by a `file` chain
stage.

```yaml
extensions:
  - name: filetap
    cpp: |
      struct FileTap : IExtension {
        const char* ext_name() const override { return "filetap"; }
        void on_file(const std::string& p, bytes& d, bool fwd) override {
          (void)p; (void)d; (void)fwd;
        }
      };
      IExtension* filetap_create() { return new FileTap; }
```

**`on_event(const char*, const uint8_t*, size_t)`** — Generic event tap.

```yaml
extensions:
  - name: evt
    cpp: |
      struct Evt : IExtension {
        const char* ext_name() const override { return "evt"; }
        void on_event(const char* n, const uint8_t* p, size_t len) override {
          (void)n; (void)p; (void)len;
        }
      };
      IExtension* evt_create() { return new Evt; }
```

### 4.12 `process:`

**`process`** — The process-chain section.

```yaml
process:
  chains: []
```

**`chains`** — A list of chains. Each compiles to `chain_run_<i>`, reachable via
`<p>_chain_run`.

```yaml
process:
  chains:
    - name: passthrough
      stages:
        - {type: pipeline, direction: encrypt}
```

**`name`** (chain) — A valid C identifier; must be unique. Reported by
`<p>_chain_name`.

```yaml
process:
  chains:
    - name: ingest
      stages: [{type: stdout}]
```

**`stages`** — The ordered stage list. Must be non-empty.

```yaml
process:
  chains:
    - name: c
      stages:
        - {type: buffer, flush: 64}
        - {type: pipeline, direction: encrypt}
```

**`type`** — The stage kind (§4.12.1).

```yaml
process:
  chains:
    - name: c
      stages: [{type: stdout}]
```

#### 4.12.1 `type` values

**`extends`** — The generalized extension stage: source, filter, or sink depending on
`apply` and position.

```yaml
extensions:
  - name: tap
    cpp: |
      struct Tap : IExtension {
        const char* ext_name() const override { return "tap"; }
        void on_input(bytes& in) override { (void)in; }
      };
      IExtension* tap_create() { return new Tap; }
process:
  chains:
    - name: c
      stages:
        - {type: extends, name: tap, apply: input}
        - {type: pipeline, direction: encrypt}
```

**`stdin`** — A source that reads all of standard input. Must be the first stage.

```yaml
process:
  chains:
    - name: c
      stages:
        - {type: stdin}
        - {type: pipeline, direction: encrypt}
        - {type: stdout}
```

**`buffer`** — Accumulates into a `container_t`; emits and resets when
`total_bytes ≥ flush`, otherwise produces nothing this call.

```yaml
process:
  chains:
    - name: c
      stages:
        - {type: buffer, chunk: 4096, width: byte, flush: 256}
        - {type: pipeline, direction: encrypt}
```

**`pipeline`** — Runs `core::transform` in the given direction.

```yaml
process:
  chains:
    - name: c
      stages: [{type: pipeline, direction: decrypt}]
```

**`pool`** — Runs a named pool.

```yaml
ciphers:
  fast: {pipeline: {width: byte, ops: [shuffle, mix]}}
pools:
  primary: {members: [fast], run: [1, 2]}
process:
  chains:
    - name: c
      stages: [{type: pool, pool: primary, rounds: 2, seed: 7, direction: encrypt}]
```

**`socket`** — Lazily connects using the handle's credentials and sends. Requires the
`socket` output type.

```yaml
outputs: {types: [shared, socket]}
process:
  chains:
    - name: c
      stages:
        - {type: pipeline, direction: encrypt}
        - {type: socket, host: 127.0.0.1, port: 9443}
```

**`file`** — Reads or writes a file.

```yaml
process:
  chains:
    - name: c
      stages:
        - {type: file, path: inbox.bin, direction: read}
        - {type: pipeline, direction: decrypt}
```

**`stdout`** — Writes to standard output and clears the working buffer.

```yaml
process:
  chains:
    - name: c
      stages: [{type: stdout}]
```

**`callback`** — Invokes the sink registered with `<p>_set_sink`.

```yaml
process:
  chains:
    - name: c
      stages:
        - {type: pipeline, direction: encrypt}
        - {type: callback}
```

#### 4.12.2 Stage option tokens

**`name`** (extends stage) — The extension to invoke; must reference a declared
extension.

```yaml
process:
  chains:
    - name: c
      stages: [{type: extends, name: tap, apply: plain}]
```

**`apply`** — Which extension surface to invoke: `input`, `plain`, `cipher`,
`container`, `output`.

```yaml
process:
  chains:
    - name: c
      stages: [{type: extends, name: tap, apply: container}]
```

**`chunk`** (buffer) — Container chunk size; defaults to `core::kContainerChunk`.

```yaml
process:
  chains:
    - name: c
      stages: [{type: buffer, chunk: 8192}]
```

**`width`** (buffer) — Container element width; defaults to the pipeline width.

```yaml
process:
  chains:
    - name: c
      stages: [{type: buffer, width: word16}]
```

**`flush`** (buffer) — Byte threshold for emission; 0 flushes every call.

```yaml
process:
  chains:
    - name: c
      stages: [{type: buffer, flush: 0}]
```

**`direction`** (pipeline/pool) — `encrypt` or `decrypt`.

```yaml
process:
  chains:
    - name: c
      stages: [{type: pipeline, direction: encrypt}]
```

**`pool`** (pool stage) — The pool name; must reference a declared pool.

```yaml
process:
  chains:
    - name: c
      stages: [{type: pool, pool: primary}]
```

**`rounds`** (pool stage) — Round count; defaults to the pool's `run` minimum.

```yaml
process:
  chains:
    - name: c
      stages: [{type: pool, pool: primary, rounds: 3}]
```

**`seed`** (pool stage) — Schedule seed; defaults to 0.

```yaml
process:
  chains:
    - name: c
      stages: [{type: pool, pool: primary, seed: 42}]
```

**`host`** (socket) — The peer host.

```yaml
process:
  chains:
    - name: c
      stages: [{type: socket, host: 10.0.0.5, port: 9443}]
```

**`port`** (socket) — The peer port.

```yaml
process:
  chains:
    - name: c
      stages: [{type: socket, host: 127.0.0.1, port: 9443}]
```

**`path`** (file) — The file path.

```yaml
process:
  chains:
    - name: c
      stages: [{type: file, path: out.bin, direction: write}]
```

**`direction`** (file) — `read` or `write`.

```yaml
process:
  chains:
    - name: c
      stages: [{type: file, path: in.bin, direction: read}]
```

#### 4.12.3 `apply` values

**`input`** — Invoke `on_input`; as the first stage this makes the chain a source.

```yaml
process:
  chains:
    - name: c
      stages: [{type: extends, name: tap, apply: input}]
```

**`plain`** — Invoke `on_plain` on the working buffer.

```yaml
process:
  chains:
    - name: c
      stages: [{type: extends, name: tap, apply: plain}]
```

**`cipher`** — Invoke `on_cipher` (observation only).

```yaml
process:
  chains:
    - name: c
      stages: [{type: extends, name: tap, apply: cipher}]
```

**`container`** — Build a container, invoke `on_container`, read the bytes back.

```yaml
process:
  chains:
    - name: c
      stages: [{type: extends, name: tap, apply: container}]
```

**`output`** — Invoke `on_output`; as the last stage this makes the chain a sink.

```yaml
process:
  chains:
    - name: c
      stages: [{type: extends, name: tap, apply: output}]
```

### 4.13 `routines:`

**`routines`** — Exported entry points bound to chains. Each exports
`<prefix>_<name>` with the same shape as `encrypt`.

```yaml
process:
  chains:
    - name: c
      stages: [{type: pipeline, direction: encrypt}]
routines:
  - {name: stream, chain: c, returns: bytes, args: [{name: input, kind: bytes}]}
```

**`name`** (routine) — A valid C identifier; becomes the exported symbol suffix.

```yaml
routines:
  - {name: ingest_stream, chain: c, returns: bytes, args: [{name: input, kind: bytes}]}
```

**`chain`** — The chain to bind; must reference a declared chain.

```yaml
routines:
  - {name: stream, chain: c, returns: bytes, args: [{name: input, kind: bytes}]}
```

**`returns`** — Must be `bytes`. Scalar returns are not supported; use `params`.

```yaml
routines:
  - {name: stream, chain: c, returns: bytes, args: [{name: input, kind: bytes}]}
```

**`args`** — Exactly one `bytes` input. Additional scalar inputs travel via
`params`.

```yaml
routines:
  - {name: stream, chain: c, returns: bytes, args: [{name: input, kind: bytes}]}
```

### 4.14 `application:`

**`application`** — Supplies `main()` for the `app` output type.

```yaml
outputs: {types: [app]}
application:
  name: demo_app
  cpp: |
    int main() { return 0; }
```

**`name`** (application) — The executable name; defaults to `<component>_app`.

```yaml
application:
  name: ingest_node
  cpp: |
    int main() { return 0; }
```

**`cpp`** (application) — The `main()` source. `core::` and `ext::` are in scope and
extension blocks are included.

```yaml
application:
  name: demo_app
  cpp: |
    #include <cstdio>
    int main() {
      core::creds k;
      core::bytes msg{'h','i'};
      auto ct = core::transform(k, msg, true);
      auto pt = core::transform(k, ct, false);
      std::printf("round trip: %s\n", pt == msg ? "ok" : "FAIL");
      return 0;
    }
```

### 4.15 `declares:`

**`declares`** — A list of verbatim C++ lines injected at global scope into the core
header, before the core namespace. Legacy compatibility; use for includes that must
precede the namespace.

```yaml
declares:
  - '#include <cstdio>'
  - '#include <cstdint>'
```

---

## 5. Production workflows

### 5.1 Emit, lint, build

```bash
python tools/gcgen.py --fix-header genetic_cipher.hpp        # once
python tools/gcgen.py --input cipher.yaml --include .        # emit + describe
python tools/gcgen.py --input cipher.yaml --include . --lint --log lint.log
python tools/gcgen.py --input cipher.yaml --include . --build --run-tests
```

### 5.2 Multi-architecture

```bash
python tools/gcgen.py --input cipher.yaml --include . --platform macos \
       --arch x86_64 --arch arm64 --build
# → build/<name>/macos-universal/  (one universal binary)
```

### 5.3 Sealing

```bash
export GC_LIBRARY_KEY="a-long-random-secret"
python tools/gcgen.py --input cipher.yaml --include . --build
# → <lib>.gcs + tailored, hash-pinned loader
```

### 5.4 Combining components

Build one component as `static` + `c_header`, then link it into another's `shared`
library. Give each a distinct `component.name` and `abi.prefix`.

```yaml
component: {name: beta, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: beta}
toolchain:
  select: gcc
  include: [build/alpha/linux-x86_64]
  libpath: [build/alpha/linux-x86_64]
  link: [alpha]
pipeline:
  width: byte
  ops: [mix, chacha_aead]
outputs: {types: [shared, c_header, python]}
```

Whole-archive and raw-object injection use `link_flags`:

```yaml
toolchain:
  link_flags: ["-Wl,--whole-archive", "-Lbuild/alpha/linux-x86_64", "-la", "-Wl,--no-whole-archive"]
```

### 5.5 Consuming a component

**C++ (loader):**

```cpp
#include "demo_loader.hpp"
int main() {
    gc_loader_demo::component comp;
    auto c = comp.make_cipher();
    c.set_password("PW").set_electronic_password("EL");
    std::vector<uint8_t> msg{'h','i'};
    return c.decrypt(c.encrypt(msg)) == msg ? 0 : 1;
}
```

**Python (ctypes):**

```python
import ctypes as C
lib = C.CDLL("./build/demo/linux-x86_64/libdemo.so")
lib.gc_cipher_create.restype = C.c_void_p
lib.gc_encrypt.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t,
                           C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
h = lib.gc_cipher_create()
n = C.c_size_t()
lib.gc_encrypt(h, b"hi", 2, None, 0, C.byref(n))
buf = C.create_string_buffer(n.value)
lib.gc_encrypt(h, b"hi", 2, buf, n.value, C.byref(n))
```

---

## 6. Validation reference

| Error | Cause |
|---|---|
| `unknown section` | A top-level key outside the allow-list |
| `unknown operation` | An op not in the registry (would be a silent no-op) |
| `width must be 1..64 or 128` | Width 65..127 or out of range |
| `'X' needs width >= N` | Operation width floor violated |
| `'X' needs an even width` | `word_swap` / `word_mix` at odd width |
| `terminal must be last` | `chacha_aead` not final |
| `only one terminal stage` | Two terminals |
| `terminal stages are scalar-only` | Terminal above 64 bits |
| `terminal stages need a byte-multiple width` | Terminal at non-byte width |
| `stealth_growth and terminal cannot both be last` | Both present |
| `terminal stages are not allowed in pool member ciphers` | Terminal in a member |
| `'pqc' needs ML-KEM key objects` | `pqc` used in a component |
| `unknown gray style` | Grain style outside the five |
| `unknown mixer` | Mixer outside the four |
| `pool …: unknown selection/rotation/traversal/phase/scope` | Policy outside the allow-list |
| `pool …: traversal … requires selection 'random'` | Traversal/selection conflict |
| `pool …: weights needs one positive weight per member` | Weight count mismatch |
| `pool …: sequence index … outside member list` | Bad sequence index |
| `cannot re-view the N-bit container` | Width divisibility violated |
| `chain …: unknown stage type` | Stage outside the allow-list |
| `chain …: socket stages need the 'socket' output type` | Missing socket output |
| `routine …: args must be exactly one bytes input` | Routine arity/kind |
| `output type 'app' needs an application:` | Missing application section |
| `adapter … is not available` | Named adapter not discovered |
| `genetic_cipher.hpp lacks is_pqc_terminal` | Header hotfix not applied (exit 3) |

---

## 7. Complete production definition

```yaml
component:
  name: prod_ingest
  version: 3.2.0
  prng: CryptographicPRNG
  description: |
    Production ingest component. Multi-pool core, socket transport, sealed
    distribution. Owner: platform-security.

abi:
  prefix: pi
  visibility: hidden

settings:
  diffusion_rounds: 16
  shuffle_passes: 3
  scatter_passes: 4
  noise_level: 0.1
  minimum_encrypted_size: 0
  shape_coverage: 90.0
  shape_subdivision: 80.0
  shape_min_size: 4
  shape_max_size: 512
  shape_recursive: true
  shape_depth: 4
  seed_bytes: 64
  key_derivation_rounds: 200000
  container_chunk_size: 16384

params:
  - {name: aad, kind: bytes, default: prod-ingest-v3}
  - {name: session, kind: u64, required: true}
  - {name: shard, kind: u32, default: 0}
  - {name: label, kind: text, default: "ingest"}
  - {name: verbose, kind: bool, default: false}

toolchain:
  select: clang
  std: c++20
  opt: 3
  arch: [x86_64, arm64]
  compilers:
    clang: {cxx: clang++, ar: llvm-ar}
  include: [.]
  libpath: []
  link: [ssl]
  define: [GC_PROD=1, NDEBUG]
  static_runtime: false
  compile_flags: [-Wall, -Wextra]
  link_flags: ["-Wl,--as-needed"]

outputs:
  dir: build
  platform: macos
  types: [shared, static, socket, c_header, python, tests, pkgconfig, sealed]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}

pipeline:
  width: byte
  modes: [byte, word16]
  ops:
    - scatter: {grain: [standard], passes: 4}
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
    pipeline: {width: word16, ops: [arith_add, arith_mul]}
  wide:
    pipeline: {width: word32, ops: [word_mix, cascade]}
  blockleaf:
    pipeline: {width: block, ops: [buffer_bitwise128, chunk_permute]}

pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    phase: at_leaf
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
    scope: per_message
    run: [1, 1]
    members: [deep, wide]

adapters:
  - {use: socket_adaptor, options: {region: eu}}

extensions:
  - name: tap
    init: tap_create
    headers: []
    cpp: |
      struct Tap : IExtension {
          ComponentAPI* api_ = nullptr;
          const char* ext_name() const override { return "tap"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_input(bytes& in) override { (void)in; }
          void on_plain(bytes& d, bool fwd) override { (void)d; (void)fwd; }
          void on_cipher(const bytes& d, bool fwd) override { (void)d; (void)fwd; }
          void on_output(bytes& out) override { (void)out; }
          void on_frame(bytes& f, bool outbound) override { (void)f; (void)outbound; }
      };
      IExtension* tap_create() { return new Tap; }

process:
  chains:
    - name: relay
      stages:
        - {type: extends, name: tap, apply: input}
        - {type: buffer, chunk: 16384, width: byte, flush: 256}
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
  name: prod_ingest_node
  cpp: |
    int main() { return 0; }
```

```bash
export GC_LIBRARY_KEY="a-long-random-secret"
python tools/gcgen.py --input prod_ingest.yaml --include . --ext-path extensions \
       --build --run-tests
```

---

## 8. Security posture

The mixing operations are reversible data processing, **not authenticated
encryption**. `chacha_aead` is the only authenticated operation in a component
pipeline; without it, a component provides obfuscation, not confidentiality with
integrity. `CryptographicPRNG` is the default and the only engine recommended for
production; the other engines are experimental and not CSPRNGs. Sealing is
key-gated tamper detection for distribution, not a substitute for AEAD. For
ML-KEM/ML-DSA, use `pqc_crypto.hpp` directly — `pqc` is deliberately rejected inside
components.
````
