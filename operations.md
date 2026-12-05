# Cipher Operations

## A Complete Reference to the Genetic Cipher's Operation Tags, Transforms, and Extension Points

---

## Preface

This book is a reference to the cipher's operations — the compile-time tags that the caller lists as template parameters to `GeneticCipher` or `GeneticCipherT`. It is organised so that the reader may look up a single operation, understand what it does, what its inverse is, and what it requires of the container, or read a chapter to understand a family of operations and how its members relate.

A caution before we begin, and it is the same caution the project's own `SECURITY_ASSESSMENT.md` gives. These operations provide **reversible data processing, not authenticated encryption**. Several names describe inspirations or implementation styles rather than standardised algorithms. `TransformAES` is an S-box substitution stage, not AES. `TransformChaCha` is a custom quarter-round-like transform, not ChaCha20-Poly1305. The names are labels; the code is the specification. The reader who needs authenticated encryption should use `TransformPQC`, which is a distinct authenticated envelope stage and is the only operation in this book that provides integrity.

The book is in four parts. Part One explains how the operation tags work — the tag type itself, the compile-time list, the order of application, the inverse order, the reseeding from position, and the small API by which the cipher exposes and consumes the tags. Part Two is the catalogue, organised by family, with every member of every family treated in turn. Part Three is the complete chapter on adding a new operation or transform, with a worked example. Part Four is a set of tables for quick reference.

---

# Part One — How Operation Tags Work

## Chapter I — The Operation Tag Type

An operation tag is an empty `struct`. It has no data members, no methods, and no constructor; it is a *type*, not an object. The cipher never instantiates a tag; it uses the tag as a template argument and consults its identity at compile time.

```cpp
struct Scatter {};
struct Diffuse {};
struct TransformPQC {};
```

The emptiness is deliberate, and it has three consequences the reader should understand.

First, a tag carries no state. An operation's PRNG state, its pass count, its tables — all of these live in the cipher's operation executor, not in the tag. The tag is a name, and the executor is the implementation. The reader who wishes to configure an operation does so through `EncryptionSettings`, not through the tag.

Second, a tag is a compile-time *identity*. The cipher's dispatch is a template specialization or an `if constexpr` chain keyed on the tag's type. The compiler can therefore resolve the dispatch at compile time, inline the operation, and eliminate the tag entirely from the generated code. The reader who lists a hundred operations gets a hundred inlined calls, not a hundred virtual dispatches.

Third, a tag is *composable*. Because it carries no state, two ciphers with the same operation list are the same type, and their executors are the same code. The reader who writes a function template over the cipher type can accept any operation list, and the compiler will instantiate the function for each list. This is what makes the cipher's compile-time design practical: the operations are types, and the type system is the configuration mechanism.

### The Tag Convention

The project's tags follow a naming convention that the reader should follow when adding a new tag. The convention is not enforced by the compiler, but it is enforced by the project's review, and the reader who deviates will find their tag is hard to read alongside the others.

The convention is:

- A tag's name is a noun or a noun phrase in CamelCase: `Scatter`, `Diffuse`, `BufferBitwiseTransform`.
- A tag's name describes the operation's *intent*, not its implementation. `BitwiseAnd` is the intent of a bit-mixing operation, not a literal AND; the implementation is documented in the operation's chapter.
- A family's tags share a prefix or a suffix. The bitwise family uses `Bitwise*`; the arithmetic family uses `Arithmetic*`; the byte-and-word family uses `Byte*` or `Word*`; the mode-stack family uses `*Mode` or `Mode*`; the noise family uses `Noise*`; the shape family uses `*Transform` or the shape's name.
- A tag that is an alias for another tag is declared with `using`, not with a new `struct`. `PolygonTransform` is `using PolygonTransform = HexagonTransform;`, not a new type. The reader who needs a distinct type for a new operation should declare a new `struct`, even if its behaviour is identical to an existing one, because the dispatch is keyed on the type's identity.

## Chapter II — The Compile-Time List

The cipher's template parameter list is an ordered list of tags. The first parameter is the initial `BitMode`; the remaining parameters are the operations, in the order they are applied.

```cpp
using Pipeline = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::BufferBitwiseTransform,
    genetic_cipher::RadixDictionaryTransform>;
```

The cipher's `encrypt` method runs the operations from left to right, and its `decrypt` method applies their inverses from right to left. The reader who lists the operations in one order and decrypts with the same list gets the inverse order automatically; the reader who writes their own decryption must apply the inverse order explicitly.

The list is fixed at compile time. A reader who needs to choose operations at run time must either use the run-time dispatch that the project provides (the `ShapeTransform` base class and the custom-transform registration, which Chapter XVII treats) or build several cipher types and select among them. The compile-time list is the cipher's design; the run-time dispatch is an extension.

### The List's Constraints

The cipher imposes two compile-time constraints on the list, and the reader should understand them before writing a list.

The first constraint is that `TransformPQC` may appear at most once, and if it appears, it must be the last operation. The cipher's `GeneticCipherT` template enforces this with a `static_assert`:

```cpp
static_assert(pqc_transform_count == 0 || pqc_transform_count == 1,
              "TransformPQC may appear only once");
static_assert(pqc_transform_count == 0 || pqc_transform_is_last,
              "TransformPQC must be the final operation");
```

The constraint exists because `TransformPQC` finalises the stream and cannot be followed by an operation that expects to see the unpacked elements. The reader who places it in the middle of the list gets a compile error, not a run-time failure.

The second constraint is that a `PushMode` must be matched by a `PopMode` if the reader wants the stack to return to its base. The cipher does not enforce this at compile time, because a stack that does not return to its base is a legitimate configuration; the reader who pushes without popping gets a stack that ends at a different mode than it started, and the decryptor's inverse walk restores the stack's snapshots, so the round trip still passes. The constraint is a convention, not a rule.

## Chapter III — The Order of Application

The operations are applied in the order they appear in the template parameter list. If the list is `[A, B, C]`, encryption applies `A`, then `B`, then `C`; decryption applies `C⁻¹`, then `B⁻¹`, then `A⁻¹`. The order matters because the operations are not commutative: `A` followed by `B` is not the same as `B` followed by `A`, and the ciphertext's bytes differ.

The reader should think of the list as a composition: the ciphertext is `C(B(A(plaintext)))`, and the decryption is `A⁻¹(B⁻¹(C⁻¹(ciphertext)))`. The composition's inverse is the reverse composition, and the cipher's `decrypt` method implements it.

The order's effect is visible in the ciphertext. A reader who encrypts the same plaintext with `[Scatter, Diffuse]` and with `[Diffuse, Scatter]` gets different ciphertexts, and the difference is not a simple reordering of the bytes. The operations' PRNG choices are drawn in the order the operations are applied, so the first operation's choices differ between the two lists, and the second operation's choices differ as well. The reader who needs reproducibility across lists must use the same list; the reader who needs a different ciphertext must change the list, the passwords, or the initial mode.

## Chapter IV — Reseeding from Position

Each operation is re-seeded from its position in the list. The cipher's key schedule derives a base key from the two passwords, and each operation reseeds the generator with a token derived from the operation's position. The reseeding ensures that the same operation at the same position produces the same PRNG choices, regardless of the operations that precede it.

The reseeding is what makes the operation list a part of the key. A reader who encrypts with one list and decrypts with another will find the round trip fails, because the operations' PRNG choices differ. The cipher's `decrypt` method uses the same list as the `encrypt` method, so the choices match; the reader who writes their own decryption must use the same list.

The token's derivation is in the cipher's source. It combines the operation's index, the operation's tag's identity (as a type hash), and the base key. The reader who adds a new tag (Chapter XVI) must ensure the tag's type hash is stable across builds; the C++ standard does not guarantee `typeid` or `std::type_info::hash_code` stability across compilations, so the project uses a compile-time hash of the tag's name. The reader who adds a tag with a name that collides with an existing tag's compile-time hash will find the two tags' PRNG choices are the same, which is a subtle bug; the project's review checks for this.

## Chapter V — The API

The API is small. The cipher exposes three things to the reader who uses operations: the template parameter list, the `encrypt` and `decrypt` methods, and the `settings()` accessor. The reader who adds operations needs two more: the dispatch mechanism and the custom-transform registration. This chapter treats the first three; the last two are in Part Three.

### The Template Parameter List

The list is the API's centre. The reader constructs a cipher type by writing the list:

```cpp
using MyCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Scatter,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;
```

The first parameter is the initial mode; the rest are the operations. The cipher's type is determined by the list; two lists that differ in any tag, in the order, or in the initial mode are different types.

### The `encrypt` and `decrypt` Methods

The methods take a `container_t` and return a `container_t`:

```cpp
container_t encrypt(const container_t& plaintext);
container_t decrypt(const container_t& ciphertext);
```

The reader should note three things about the methods.

First, the methods take and return `container_t` by value (with move semantics for the return). The container is the cipher's unit of work; a reader who has a `std::vector<uint8_t>` must build a container from it, and a reader who needs a vector must call the container's `to_bytes()`.

Second, the methods do not take the passwords as arguments. The passwords are set on the cipher object before the call, by the `set_password` and `set_electronic_password` methods. The reader who calls `encrypt` without setting the passwords gets a cipher seeded with empty passwords, which is deterministic but weak; the reader should always set the passwords.

Third, the methods do not take the settings as arguments. The settings are on the cipher object, accessible through `settings()`. The reader who changes a setting after setting the passwords and before calling `encrypt` gets the new setting; the reader who changes a setting after calling `encrypt` gets the old setting for the current call and the new setting for the next.

### The `settings()` Accessor

The accessor returns a reference to the cipher's `EncryptionSettings`:

```cpp
const EncryptionSettings& settings() const;
EncryptionSettings& settings();
```

The const overload returns a const reference, for reading; the non-const overload returns a non-const reference, for writing. The reader who has a const cipher can read the settings but not modify them; the reader who has a non-const cipher can do both.

The reader should note that the settings' effect is at the *operation* level, not the *cipher* level. A setting that no operation in the list consults has no effect, regardless of its value. The reader who sets `scatter_passes = 10` and does not include `Scatter` in the list will find the setting is ignored; the reader who sets `noise_level = 0.5` and does not include a noise operation will find the setting is ignored.

### The Passwords

The passwords are set by:

```cpp
void set_password(std::string_view password);
void set_electronic_password(std::string_view electronic_password);
```

The methods copy the passwords into the cipher's state. The reader who sets the passwords, encrypts, changes a password, and encrypts again gets two different ciphertexts, because the key schedule derives a different base key from the different passwords. The reader who decrypts must use the same passwords as the encryptor; the cipher does not detect a mismatch, and the decryption succeeds with a wrong plaintext.

### The Smallness of the API

The API is small by design. The cipher's configuration is in the type (the operation list) and in the settings (the `EncryptionSettings` structure); the API's three pieces — the list, the methods, the accessor — are the reader's interface to those two. The reader who adds operations extends the type's vocabulary; the reader who changes settings changes the cipher's behaviour. The reader who wants a different *kind* of interface — a streaming interface, a file interface, a directory interface — uses the project's additional headers, which the previous volumes describe.

The smallness is the point. A cipher whose API is large is a cipher whose configuration is unclear; a cipher whose API is small is a cipher whose configuration is in the type and the settings, where the compiler and the documentation can see it. The reader who finds the API too small for their needs should ask whether their needs are for a different *type* (a different operation list) or a different *behaviour* (a different setting), rather than a larger API.

---

# Part Two — The Catalogue

The catalogue is organised by family. Each family's chapter begins with a paragraph on the family's shared properties, then treats each member in turn. The treatments are in the same form: the operation's name, its behaviour, its inverse, its requirements, and its interactions with the settings.

## Chapter VI — Buffer Transforms

The buffer transforms operate on the container's elements as a staged vector. They read every element into the vector, apply their transformation, and write the vector back. The staging is what makes them buffer-wide: their effect depends on the vector's contents as a whole, not on a single element's value.

### `BufferBitwiseTransform`

For each element, this transform chooses one of five reversible instructions using the operation's PRNG:

1. Width-limited bitwise NOT.
2. Rotate left within the element's configured bit width.
3. Rotate right within that width.
4. Split the element into low and high bit segments and rotate each segment independently.
5. Add a PRNG value modulo the element width.

The instruction's choice is drawn from the PRNG for each element, and the inverse repeats the choice and shift, then reverses it. NOT is its own inverse; rotations reverse direction; addition becomes subtraction. The split-and-rotate instruction's inverse splits the same way and rotates in the opposite direction.

The transform supports scalar modes from one through sixty-four bits. It rejects `BLOCK` (one hundred and twenty-eight bits) rather than truncate the value, because the truncation would not be reversible. The reader who needs a 128-bit buffer transform should use a different operation or write a new one (Chapter XVI).

The reader should note that the five instructions are not equally likely. The implementation's PRNG draw is uniform over the five choices, so each instruction is chosen with probability one fifth. A reader who needs a different weighting must write a new operation.

### `RadixDictionaryTransform` and `RadixDictionaryBuffer`

This transform stages the container's elements as `uint64_t` words in a `RadixDictionaryBuffer`. It converts each word to digits in a randomly selected power-of-two base, then substitutes every digit using a PRNG-shuffled position-specific dictionary. The base is selected from 2, 4, 16, and 256 when that base exactly divides the active element width. Digits are reassembled into the same-width unsigned word and written back to the original container. The inverse regenerates the same base and dictionaries and applies their inverse permutations.

The `RadixDictionaryBuffer` exposes `size()`, `radix()`, `get(index)`, and `set(index, uint64_t)` for its staged words, plus `transform(prng, inverse)` and `write_back(container)`. The active width remains the container's scalar mode, while staging and dictionary substitutions use unsigned 64-bit access. The transform supports scalar widths one through sixty-four; it does not change the element count or the container's public bit mode.

The reader should understand why the base is restricted to divisors of the width. If the base does not divide the width, a digit would cross the element's boundary, and the reassembly would not be exact. The transform chooses the base from the divisors, so the reassembly is exact and the operation is reversible.

The dictionaries are position-specific: each digit position has its own shuffled dictionary, and the shuffle is drawn from the PRNG. The reader who examines the transform's output will find that two elements with the same value at the same position produce the same output (because the dictionary is the same), but two elements with the same value at different positions produce different outputs (because the dictionaries differ). This is what makes the transform position-dependent, and it is why the transform's inverse must regenerate the dictionaries in the same order.

## Chapter VII — Core Permutation and Mixing Tags

The permutation tags permute the elements' positions; the mixing tags mix the elements' values. The two families are complementary: a permutation moves values without changing them, and a mixing changes values without moving them. The reader who combines the two gets both.

### `Scatter`

`Scatter` permutes the elements' positions using a PRNG-driven permutation. The permutation is drawn from the operation's PRNG and applied in place; the inverse applies the permutation's inverse. The `scatter_passes` setting controls how many times the permutation is applied; a pass count of zero makes the operation a no-op, and a pass count of three (the default) applies the permutation three times with different PRNG draws.

The permutation's distribution is uniform over the symmetric group, because the implementation uses the Fisher–Yates shuffle with a uniform PRNG. The reader who needs a different distribution must write a new operation.

### `Shuffle`

`Shuffle` is the same as `Scatter` in its mechanism; the difference is the implementation's PRNG consumption and the setting's name (`shuffle_passes`). The reader who uses both in one list gets two independent permutations, which is more mixing than either alone.

### `Diffuse`

`Diffuse` spreads each element's value into its neighbours by modular addition. The additions are width-bounded, so a narrow element's addition wraps at the element's width. The operation performs the additions in both directions (forward and backward), which makes the spreading symmetric; the inverse subtracts in the reverse order. The `diffusion_rounds` setting controls how many rounds are performed; a round count of ten (the default) is enough to spread a single element's change across a container of a few thousand elements.

### `Mix`

`Mix` is a general element-value mixer. Its exact behaviour is the implementation's; the reader should consult the code for the details. Its inverse is the implementation's inverse, and the round trip is the proof. The reader who needs a specific mixing behaviour should write a new operation rather than rely on `Mix`'s undocumented internals.

### `Permute`

`Permute` is a PRNG-driven permutation of the element positions. It is similar to `Scatter` and `Shuffle`; the difference is the implementation's PRNG consumption and the absence of a pass-count setting. The reader who uses `Permute` gets a single permutation, applied once.

### `Rotate`

`Rotate` rotates the positions by a PRNG-selected offset, which is a cyclic shift. The offset is drawn from the operation's PRNG; the inverse rotates by the complementary offset. The `enable_rotation` setting gates the operation, but the operation must also be present in the list; the reader who sets the flag without including the operation gets no rotation.

### `Flip`

`Flip` reverses the positions. It is its own inverse, because a flip of a flip is the identity. The `enable_flip` setting gates the operation, but the operation must also be present in the list.

### `Swap`

`Swap` swaps pairs of positions. The pairs are drawn from the operation's PRNG; the inverse applies the same swaps in reverse order. The reader should note that the swaps are not necessarily disjoint; a position may participate in two swaps, and the composition's inverse is the reverse order.

### `ChunkPermute`

`ChunkPermute` permutes whole chunks of sixty-four elements. The trailing partial chunk, if any, is left in place. The inverse restores the chunks' order. The reader who needs a different chunk size must write a new operation; the sixty-four is the implementation's choice.

### `ChunkCascade`

`ChunkCascade` mixes between chunks. The cascade is reversible: the inverse walks the chunks in reverse and subtracts the same contributions. The reader who combines `ChunkPermute` and `ChunkCascade` gets both a permutation and a mixing at the chunk level, which is more thorough than either alone.

### `Cascade`

`Cascade` is a PRNG-driven value cascade. Each element's value is mixed with the previous element's value in a chain; the inverse walks the chain in reverse. The reader who uses `Cascade` on a long container will find the chain's influence is local, not global; the reader who needs global mixing should use `Diffuse` with many rounds or `Avalanche`.

### `Spiral`

`Spiral` mixes each element with a value from seven positions behind, rotated. The "seven" is the implementation's choice; the reader who needs a different stride must write a new operation. The inverse walks the elements in reverse and subtracts the same rotated value. The reader should note that the seven-position stride is relatively prime to many container sizes, which makes the chain's influence spread across the container; the reader who uses `Spiral` on a container whose size is a multiple of seven will find the chain's influence is confined to each seven-element group.

### `Interleave`

`Interleave` interleaves the elements of two sequences. The forward reads the sequences in an interleaved order; the inverse reads them in a de-interleaved order. The reader who uses `Interleave` on a container whose element count is odd will find the last element is left unpaired; the implementation handles the odd case by treating the last element as its own pair.

### `Entangle`

`Entangle` mixes paired elements: element 2*i* and element 2*i*+1 are mixed together, and the inverse unmixes them. The pairing is by index, so an odd element count leaves the last element unpaired; the implementation handles the odd case as `Interleave` does.

### `Avalanche`

`Avalanche` mixes each element with a PRNG-driven XOR. The name is a label; the operation does not guarantee an avalanche effect in the cryptographic sense, and the reader who needs a measured avalanche should test it rather than assume it. The inverse is the same XOR, because XOR is its own inverse. The `enable_avalanche_boost` setting controls the operation's thoroughness; a boosted avalanche is more thorough at the cost of more computation.

### `FractalPermute`

`FractalPermute` is a PRNG-driven element permutation. Its "fractal" aspect is the implementation's subdivision of the container into self-similar regions; the reader should consult the code for the details. The inverse applies the permutation's inverse, which is the reverse of the subdivision's order.

### `ChaosInject`

`ChaosInject` injects a PRNG-driven value into each element. The injection is reversible: the inverse subtracts the same value. The name's "chaos" is the implementation's style; the reader should consult the code for the details.

### `BufferMixer`

`BufferMixer` is a buffer-wide mixing pass. Its exact behaviour is the implementation's; the reader should consult the code. The inverse is the implementation's inverse, and the round trip is the proof.

### `DualBlockWeave`

`DualBlockWeave` weaves two blocks of the container. The blocks are the first half and the second half; the weave interleaves their elements. The inverse de-interleaves. The reader who uses `DualBlockWeave` on a container whose element count is odd will find the middle element is left unweaved; the implementation handles the odd case by treating the middle element as its own weave.

### `InstructionCascade`

`InstructionCascade` chooses a reversible instruction for each element and applies it. The instructions are the same family as `BufferBitwiseTransform`'s. The inverse repeats the choices and reverses them. The reader who needs a different instruction set must write a new operation.

### `StateMachineMix`

`StateMachineMix` mixes the elements according to a state machine's transitions. The machine's state is derived from the PRNG and the element's position; the inverse runs the machine in reverse. The reader who needs a different machine must write a new operation.

### `LoopFusion`

`LoopFusion` fuses several mixing loops into one pass over the elements. The fusion is an optimisation, not a mathematical operation; the fused pass's effect is the same as the unfused passes', and the inverse is the unfused passes' inverses in reverse order. The reader who needs a specific fusion must write a new operation.

### `BlockResonance`

`BlockResonance` mixes the elements within each block (a block is a fixed-size group). The name describes the implementation's style; the operation is a reversible block-local mixing. The inverse reverses the mixing within each block.

### `ParallelScatter`, `ParallelShuffle`, `ParallelDiffuse`

The parallel tags are parallel-tag variants of their namesakes. The configured thread count (`parallel_threads`) does not guarantee that every operation uses multiple threads; the implementation may fall back to serial execution for small containers. The reader who needs a guarantee should measure rather than assume. The parallel tags' inverses are the same as their namesakes' inverses.

## Chapter VIII — Bitwise Tags

The bitwise tags act on each element's value at the bit level. They are limited by the container's scalar element width; narrow modes are masked to that width.

### `BitwiseNot`

Complements the element within its width. The inverse is the same operation, because NOT is its own inverse. The reader who applies `BitwiseNot` to a nine-bit element gets the nine-bit complement; the bit above the ninth is not affected, because the mask clears it.

### `BitwiseRotL`

Rotates the element left within its width by a PRNG-selected amount. The inverse rotates right by the same amount. The rotation's amount is drawn from the PRNG and is reduced modulo the element's width; a rotation by zero is the identity, which the implementation handles by skipping the operation.

### `BitwiseRotR`

Rotates the element right within its width by a PRNG-selected amount. The inverse rotates left. The rotation's amount is drawn from the PRNG and is reduced modulo the element's width, as `BitwiseRotL`'s is.

### `BitwiseReverse`

Reverses the element's bit order within its width. The inverse is the same operation. The reader who applies `BitwiseReverse` to a nine-bit element `101101001` gets `100101101`; the ninth bit is the original first bit.

### `BitwiseSwapNibbles`

Swaps the two nibbles in every byte of byte-or-wider elements. Narrower elements use a reversible half-width rotation instead. The inverse is the same operation for byte-or-wider elements (a swap of a swap is the identity) and the complementary rotation for narrower elements. The reader who needs a specific narrow-element behaviour should write a new operation.

### `BitwiseGrayCode`

Applies the Gray-code conversion to the element. The forward is `value ^ (value >> 1)`, and the inverse reconstructs the original value by the standard Gray-to-binary conversion. The reader should note that the Gray code is defined for the element's full width; a nine-bit element's Gray code is the nine-bit value's conversion, not the eight-bit's.

### `BitwiseXor`

XORs each element with a PRNG value. The inverse is the same operation, because XOR is its own inverse. The PRNG value is drawn per element, and the inverse must draw the same values in the same order; the reseeding from position ensures this.

### `BitwiseAnd`

Uses odd multiplication modulo the element width as an invertible bit-mixing operation. The inverse multiplies by the modular inverse of the odd multiplier. The name's "And" is the operation's intent, not a literal description; a literal AND would be lossy and the cipher does not use it. The reader who needs a literal AND must write a new operation and must accept that it will not round-trip.

### `BitwiseOr`

Uses a position-rotated PRNG XOR mask so the operation remains invertible. The inverse applies the same mask's inverse. The name's "Or" is the operation's intent, not a literal description; a literal OR would be lossy and the cipher does not use it. The reader who needs a literal OR must write a new operation and must accept that it will not round-trip.

## Chapter IX — Arithmetic Tags

The arithmetic tags act on each element's value modulo the element's width. They are limited by the container's scalar element width, and the modular reduction is the subject of Volume I's Chapter VII.

### `ArithmeticNegate`

Negates the element modulo its width. The inverse is the same operation, because the negation of a negation is the identity. The reader who applies `ArithmeticNegate` to a nine-bit element gets `(2^9 - value) mod 2^9`, which is the nine-bit negation.

### `ArithmeticAdd`

Adds a PRNG-derived value to the element modulo its width. The inverse subtracts the same value. The value is drawn per element, and the reseeding from position ensures the inverse draws the same values.

### `ArithmeticSub`

Subtracts a PRNG-derived value from the element modulo its width. The inverse adds the same value. The value is drawn per element, as in `ArithmeticAdd`.

### `ArithmeticMul`

Multiplies the element by an odd value modulo its width. The inverse multiplies by the modular inverse of the odd value. The odd value is drawn per element; the modular inverse is computed by the `inverse_odd` routine (Volume I, Chapter VII).

### `ArithmeticDiv`

Divides the element by an odd value modulo its width. The inverse multiplies by the odd value. The odd value is drawn per element; the division is the multiplication by the modular inverse.

## Chapter X — Byte and Word Tags

The byte and word tags act on the element's bytes and words. They are limited by the container's scalar element width; a byte tag on a narrower element is a no-op or a defined reduction, and a word tag on a narrower element is a no-op.

### `ByteSwap`

Reverses the byte order within supported elements. The inverse is the same operation. The reader who applies `ByteSwap` to a sixteen-bit element `[AB][CD]` gets `[CD][AB]`; the two bytes are swapped.

### `ByteReverse`

Reverses the bit order inside each byte of byte-or-wider elements. The inverse is the same operation. The reader who applies `ByteReverse` to a sixteen-bit element `[10110100][01101001]` gets `[00101101][10010110]`; each byte's bits are reversed, but the bytes' order is unchanged.

### `ByteRotate`

Rotates the bytes by a PRNG-selected amount. The inverse rotates in the opposite direction. The rotation's amount is drawn from the PRNG and reduced modulo the element's byte count.

### `WordSwap`

Swaps word-sized portions of supported elements. The inverse is the same operation. The word's size is the implementation's choice, typically thirty-two or sixty-four bits; the reader should consult the code for the exact size.

### `WordMix`

Mixes word-sized portions of supported elements reversibly. The inverse is the implementation's inverse. The word's size is the implementation's choice, as in `WordSwap`.

## Chapter XI — Transform Tags

The transform tags are the cipher's most elaborate element-level operations. Their names describe inspirations or implementation styles, not standardised algorithms.

### `TransformXorShift`

Applies a reversible xorshift-style mapping to each scalar value. The forward is `x ^= x << a; x ^= x >> b; x ^= x << c`, and the inverse is the same operations in reverse order with the shifts' inverses. The parameters (a, b, c) are the implementation's choice; the reader who needs a different mapping must write a new operation.

### `TransformChaCha`

Applies a custom reversible quarter-round-like mapping to groups of four values. The mapping is inspired by ChaCha's quarter-round but is not the same. The transform's inverse applies the inverse quarter-round in reverse order. The reader who needs ChaCha20-Poly1305 should use a library that implements it, not this transform.

### `TransformAES`

Applies reversible substitution tables to bytes. The tables are S-box-like but are not AES's S-box. The transform's inverse applies the inverse tables. The reader who needs AES should use a library that implements it; this transform is not a substitute.

### `TransformPQC`

A distinct authenticated ML-KEM/AES-GCM envelope stage. It must be the final operation in the list; the cipher's `GeneticCipherT` template enforces this with a compile-time assertion. It has additional key requirements (the public and private keys), which the reader should consult `PQC.md` for. It is the only operation in this book that is intended for security, not just for reversible data processing.

## Chapter XII — Mode-Stack Tags

The mode-stack tags are the cipher's mechanism for varying the element width at recorded points. They are the most subtle family in this book, and the reader should read this chapter twice.

### What the Mode Stack Is

The mode stack is a vector of `BitMode` values that the cipher maintains. The stack's top is the current mode. The tags push, pop, switch, cycle, and feed back the stack's entries, and each tag also applies a PRNG-derived XOR mask whose lane size is based on the selected mode.

The reader should understand what the mode stack does *not* do. It does **not** repack or reinterpret the container. The container's storage remains at its original width for all element reads and writes. The mode stack's effect is the mask, not the packing. A reader who expects `PushMode` to change the container's element width will be disappointed; the width changes only when the container's `reinterpret_width` is called, and the mode-stack tags do not call it.

### `PushMode`

Chooses and pushes a mode, then XOR-masks the data using that mode. The mode is drawn from the operation's PRNG, using the cipher's `BitModeList` template parameter as the source of possible modes. The inverse is a `PopMode` (the cipher's inverse walk pairs them automatically). The reader who pushes without popping gets a stack that ends at a different mode than it started; the round trip still passes, because the inverse walk restores the stack's snapshots, but the stack's final state differs from its initial state.

### `PopMode`

XOR-masks the data, then removes the top mode if more than one mode is present. The inverse is a `PushMode`. `PopMode` at the base level leaves the base entry in place; the stack does not become empty. The reader who pops without a push finds the stack unchanged.

### `SwitchMode`

If the stack has at least two entries, swaps its top with a PRNG-selected entry; then applies a PRNG-selected mode mask. The inverse is a `SwitchMode` with the same PRNG draws (because the reseeding from position reproduces them). The reader who uses `SwitchMode` on a stack with one entry finds the stack's top is unchanged, and only the mask is applied.

### `ModeCycle`

Rotates the mode-stack entries by a PRNG-selected offset and XOR-masks the data using the mode at that offset. The inverse rotates by the opposite offset and repeats the mask. The reader should note that `ModeCycle` does not change the stack's *set* of modes, only their order; the stack's top after a cycle is the mode that was at the offset before.

### `ModeFeedback`

Selects a mode from the operation's PRNG and replaces the top entry (if present), then applies that mode's mask. The mode selection is PRNG-derived, not derived from the payload's content. The name is misleading; the reader who needs a feedback that depends on the container's state should write a new operation.

### The Nested Program

The project's `examples/operations.cpp` demonstrates the mode stack's use. Its sequence uses an outer `PushMode`, starts a second nested scope, applies the base dictionary and the mode-stack cycle, switch, and feedback operations, then unwinds with two `PopMode` tags. It verifies the round trip in byte, sixteen-bit, and sixty-four-bit containers, and it prints the ciphertext hexdump.

The reader who runs the program will find the ciphertext differs at the three widths, because the mode masks' lane sizes differ. The container's actual access width remains byte, sixteen, or sixty-four for all element reads and writes; the mode stack's masks are what change.

The sample output's first three lines per width are:

```text
8-bit:
0000  29 00 7a 3c bd 33 dd ab 56 fe 76 7c 88 10 49 fd
0010  66 ac cf f0 93 60 d9 c9 2a 2c 27 92 07 b0 9d 16
0020  51 43 f1 c2 57 8b e1 af f6 5c 82 92 f5 8f b1 a5

16-bit:
0000  ce 33 10 c2 7c 0d b1 dd fe f6 74 71 5d 5a 96 70
0010  62 d5 b7 e1 3a 5c e8 5e 5d 31 00 08 de 73 71 67
0020  42 52 6f 57 46 9d 4c 97 11 90 c4 9c 61 b4 1f af

64-bit:
0000  26 0c 02 58 a1 8c e2 33 7e 42 a6 b7 da 0e fc 0d
0010  de 93 cb bf fa 6b 07 23 56 d9 e4 ab 16 d2 40 2e
0020  c0 b3 16 26 c5 7a db 0e 38 81 bd e4 af ec 71 fd
```

## Chapter XIII — Noise Tags

The noise tags are deterministic, key-seeded perturbation passes. They do not add entropy; the generator's state is deterministic given the passwords, so the "noise" is reproducible. They do not add integrity; a tampered ciphertext's noise is still inverted correctly, and the tamper shows up in the plaintext, not in the noise. The reader who needs entropy or integrity should use a different mechanism.

### `NoiseWhite`

Adds uniform samples to the elements. The sample's range is the element's width; a nine-bit element receives a nine-bit sample, and a forty-bit element receives a forty-bit sample. The inverse subtracts the same samples. The `noise_level` setting scales the samples; a level of zero makes the operation a no-op that still consumes the generator's stream.

### `NoisePink`

Adds 1/f-spectrum samples to the elements. The samples are generated by a filtered PRNG stream; the filter's coefficients are the implementation's choice. The inverse subtracts the same samples. The `enable_pink_noise` setting gates the operation.

### `NoiseBrown`

Adds random-walk samples to the elements. The samples are generated by a running sum of the PRNG's output; the walk's state persists across elements, and its width is the element's width. The inverse subtracts the same samples. The `enable_brown_noise` setting gates the operation.

### `NoiseGaussian`

Adds normally distributed samples to the elements. The samples are generated by the Box–Muller transform on two uniforms; the transform consumes two `generate_u64` calls per sample. The inverse subtracts the same samples. The `enable_gaussian_noise` setting gates the operation.

### `NoiseImpulse`

Adds mostly-zero samples with occasional large values. The samples are generated by a PRNG draw with a low probability of a large value; the probability and the large value's magnitude are the implementation's choices. The inverse subtracts the same samples. The `enable_impulse_noise` setting gates the operation.

### `NoiseQuantum`

Adds samples from the generator's quantum reseeding path. The path is more aggressive than the ordinary reseeding; the samples are drawn from the reseeded state. The inverse subtracts the same samples. The `enable_quantum_noise` setting gates the operation.

### `NoiseAdaptive`

Adds samples scaled by the container's entropy. A well-mixed container receives less noise; a poorly mixed one receives more. The scaling is the implementation's choice. The inverse subtracts the same samples. The `enable_adaptive_noise` setting gates the operation.

### `NoiseStructured`

Adds samples on a periodic or geometric schedule. The schedule is the implementation's choice. The inverse subtracts the same samples. The reader who needs a specific schedule must write a new operation.

### `NoiseChaotic`

Adds samples from a chaotic map. The map is the implementation's choice; the samples are deterministic but sensitive to the initial condition. The inverse subtracts the same samples.

## Chapter XIV — Geometric Transforms

The shape transforms derive from the `ShapeTransform` base class. They can be used as compile-time operations or registered as custom transforms at run time. The shape transforms use a floor-square grid; an incomplete-grid tail is preserved by the grid-based operations.

### `SquareTransform`

PRNG-driven row, column, region, subdivision, and line permutations. The reader who uses `SquareTransform` gets a rich set of positional operations, controlled by `shape_distribution`'s coverage and subdivision percentages.

### `CircleTransform`

Radial-band rotations, paired ring exchanges, and radial sweep rotations. The reader who uses `CircleTransform` on a square grid gets an elliptical shape, because the grid's width and height are not equal; the shape's parameters are adjusted to the grid's aspect ratio.

### `TriangleTransform`

A three-sided rasterised polygon transform. The reader who uses `TriangleTransform` gets a triangle whose vertices are at the grid's corners; the polygon is rasterised by a line-drawing algorithm, and the interior is filled by a point-in-polygon test.

### `PentagonTransform`, `HexagonTransform`, `OctagonTransform`

Rasterised regular-polygon region transforms with recursive subdivision. The reader who uses one of these gets a polygon with the corresponding number of sides; the polygon's vertices are placed at equal angles around the grid's centre, and the polygon's region is subdivided like `SquareTransform`'s.

### `RegularPolygonTransform<N>`

A compile-time polygon transform for 3 ≤ N ≤ 64. The reader who uses `RegularPolygonTransform<7>` gets a heptagon; the template parameter is the number of sides, and the constraint is enforced by a `static_assert`.

### `PolygonTransform`

An alias for `HexagonTransform`. The reader who uses `PolygonTransform` gets a hexagon; the alias exists for readability, not for a different behaviour.

### `SpiralTransform`

Applies a deterministic spiral-index permutation. The reader who uses `SpiralTransform` gets a permutation whose indices follow a spiral path from the grid's centre to its edge; the permutation is deterministic, not PRNG-driven.

### `VoronoiTransform`

A PRNG-seeded cluster permutation. The reader who uses `VoronoiTransform` gets a set of clusters whose centres are drawn from the PRNG and whose cells are the points nearest each centre; the permutation moves the elements between cells. The cell boundaries are the implementation's choice; the reader should consult the code for the exact geometry.

### `FractalTransform`

A PRNG-driven permutation transform. The reader who uses `FractalTransform` gets a permutation whose regions are self-similar; the subdivision's depth is controlled by `shape_distribution`.

### `MobiusTransform`

Applies a Möbius-style index permutation and PRNG-selected sixty-four-bit rotations. The rotations are sixty-four bits wide, so a container narrower than sixty-four bits would truncate them. The reader who uses `MobiusTransform` should use `WORD64` mode to avoid the truncation; the alternative is a non-reversible operation, which the cipher does not permit.

### `HyperbolicTransform`

A reversible hyperbolic-style positional transform. The reader who uses `HyperbolicTransform` gets a permutation whose indices follow a hyperbolic geometry; the exact formula is the implementation's choice.

### `NestedSubdivide`

Recursively subdivides element ranges and applies reversible leaf masks. The reader who uses `NestedSubdivide` gets a permutation whose regions are recursively subdivided to the depth controlled by `shape_distribution`; the leaf masks are reversible.

### `StripBandWeave`

A reversible strip- and band-oriented permutation. The reader who uses `StripBandWeave` gets a permutation that interleaves strips (rows) and bands (columns) of the grid; the exact geometry is the implementation's choice.

## Chapter XV — The Other Complete Example

The project's `examples/usage.cpp` is the text and file-buffer program. It runs without arguments to encrypt a paragraph, print its ciphertext hexdump, and verify decryption. It also accepts `encrypt` and `decrypt` file commands. The example's literal password and electronic-password bytes are public demo values; the reader must not use them to protect data.

---

# Part Three — Adding a New Operation or Transform

## Chapter XVI — The Extension Points

The cipher provides two extension points: a new compile-time operation tag, and a new run-time `ShapeTransform` subclass. The two are different mechanisms, and the reader should choose the one that matches their needs.

A **compile-time operation tag** is an empty struct listed in the template parameter list. Its behaviour is implemented in the cipher's dispatch, which is a template specialisation or an `if constexpr` chain. The reader who adds a tag must also add the dispatch, which means modifying the cipher's source. The advantage is that the tag is part of the cipher's type, and the compiler can optimise it; the disadvantage is that the reader cannot add a tag without rebuilding the cipher.

A **run-time `ShapeTransform` subclass** is a class that derives from `ShapeTransform` and overrides its `transform` and `inverse_transform` methods. The reader registers an instance with the cipher's `register_custom_transform` method (or the equivalent the project provides), and the cipher calls it during encryption and decryption. The advantage is that the reader can add a transform without rebuilding the cipher; the disadvantage is that the transform is not part of the cipher's type, and the compiler cannot optimise it as thoroughly.

The reader who needs a value-level operation (an operation that acts on each element's value) should use the compile-time tag. The reader who needs a positional operation (an operation that permutes the elements' positions) may use either; the `ShapeTransform` is the more convenient for complex geometries.

## Chapter XVII — A Worked Example: The `NibbleRotateTransform`

The author has a transform in hand that the reader may use as a model. It is called `NibbleRotateTransform`, and it rotates the nibbles of each element's bytes by a PRNG-selected amount. It is a value-level operation, so it is a compile-time tag, but the author has also provided a `ShapeTransform` subclass so the reader may see both forms.

### The Tag

```cpp
// nibble_rotate_transform.hpp
#pragma once

#include "genetic_cipher.hpp"

namespace genetic_cipher {

// NibbleRotateTransform rotates the two nibbles of each byte within an
// element by a PRNG-selected amount. The rotation is reversible: the
// inverse rotates by the complementary amount.
struct NibbleRotateTransform {};

} // namespace genetic_cipher
```

The tag is an empty struct, as the convention requires. The behaviour is in the dispatch, which the reader must add to the cipher's source. The author's dispatch is a template specialisation of the cipher's `apply_operation` function, but the reader's cipher may use a different dispatch mechanism; the reader should consult the cipher's source for the exact form.

### The Behaviour

The operation's forward is:

```text
for each element:
    rotation = PRNG.generate_range_u64(1, 3)   // 1, 2, or 3 nibbles
    for each byte in the element:
        high = byte >> 4
        low = byte & 0x0F
        rotated_high = rotate_nibble(high, rotation)
        rotated_low  = rotate_nibble(low, rotation)
        byte = (rotated_high << 4) | rotated_low
```

The `rotate_nibble` function rotates a four-bit value by the given amount:

```text
rotate_nibble(v, r) = ((v << r) | (v >> (4 - r))) & 0x0F
```

The inverse is the same operation with the complementary rotation:

```text
inverse_rotation = (4 - rotation) % 4
```

The reader will observe that the rotation is per element, not per byte. The same rotation is applied to every byte of the element; this is what makes the operation reversible. A per-byte rotation would need to record each byte's rotation, which would be extra state; the per-element rotation uses the element's PRNG draw for all its bytes.

### The ShapeTransform Subclass

The author has also provided a `ShapeTransform` subclass, which the reader may register at run time:

```cpp
// nibble_rotate_shape.hpp
#pragma once

#include "genetic_cipher.hpp"

namespace genetic_cipher {

class NibbleRotateShape final : public ShapeTransform {
    std::vector<uint8_t> m_rotations;   // per-element rotation, 1..3

    void collect_rotations(ShapeContext& ctx) {
        m_rotations.resize(ctx.total_elements);
        for (size_t i = 0; i < ctx.total_elements; ++i)
            m_rotations[i] = static_cast<uint8_t>(ctx.prng.generate_range_u64(1, 3));
    }

    void apply_rotations(container_t& data, bool inverse) {
        const size_t bits = bit_mode_to_size(data.global_mode());
        if (bits % 8 != 0)
            throw std::logic_error("NibbleRotateShape requires a whole-byte width");
        const size_t bytes_per_element = bits / 8;

        for (size_t i = 0; i < data.element_count() && i < m_rotations.size(); ++i) {
            const uint8_t r = inverse
                ? static_cast<uint8_t>((4 - m_rotations[i]) % 4)
                : m_rotations[i];
            if (r == 0) continue;

            std::vector<uint8_t> bytes(bytes_per_element);
            for (size_t b = 0; b < bytes_per_element; ++b)
                bytes[b] = data.get_byte(i * bytes_per_element + b);

            for (auto& byte : bytes) {
                const uint8_t high = static_cast<uint8_t>((byte >> 4) & 0x0F);
                const uint8_t low  = static_cast<uint8_t>(byte & 0x0F);
                const uint8_t rh = static_cast<uint8_t>(((high << r) | (high >> (4 - r))) & 0x0F);
                const uint8_t rl = static_cast<uint8_t>(((low  << r) | (low  >> (4 - r))) & 0x0F);
                byte = static_cast<uint8_t>((rh << 4) | rl);
            }

            for (size_t b = 0; b < bytes_per_element; ++b)
                data.set_byte(i * bytes_per_element + b, bytes[b]);
        }
    }

public:
    explicit NibbleRotateShape(const DistributionParams& params = DistributionParams())
        : ShapeTransform(params) {}

    void transform(container_t& data, ShapeContext& ctx) override {
        collect_rotations(ctx);
        apply_rotations(data, false);
    }

    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        collect_rotations(ctx);
        apply_rotations(data, true);
    }

    std::string name() const override { return "NibbleRotateShape"; }
};

} // namespace genetic_cipher
```

The reader will observe three things about the subclass.

First, the subclass collects its rotations in `collect_rotations`, which is called from both `transform` and `inverse_transform`. The collection must be the same in both directions, because the inverse needs the same rotations to invert them. The collection uses the `ShapeContext`'s PRNG, which is reseeded from the operation's position; the reseeding ensures the same rotations are collected in both directions.

Second, the subclass stores the rotations in `m_rotations`, which is a member of the subclass, not of the context. The storage is necessary because the inverse is called after the forward, and the rotations must persist across the two calls. The subclass's lifetime is the cipher's lifetime; the rotations are overwritten on each call.

Third, the subclass uses the container's `get_byte` and `set_byte` methods, not its `get_element` and `set_element` methods. The byte methods address the container's packed storage stream, independent of the element's width; the element methods would require the width to be a whole number of bytes, which the subclass already requires, and would be slower because they unpack and repack the element. The byte methods are the right choice for a byte-level transform.

### The Registration

The reader registers the subclass with the cipher:

```cpp
MyCipher cipher;
cipher.register_custom_transform(
    std::make_unique<genetic_cipher::NibbleRotateShape>());
```

The registration is a run-time operation; the cipher stores the transform in a vector and calls it during encryption and decryption. The reader who registers a transform must ensure the transform's `name()` is unique, because the cipher uses the name to order the custom transforms in the pipeline's inverse walk.

## Chapter XVIII — The Extension Checklist

The reader who adds a new operation should follow this checklist.

1. **Choose the mechanism.** A value-level operation is a compile-time tag; a positional operation may be a tag or a `ShapeTransform` subclass. Choose the tag for value-level operations, and the subclass for positional operations with complex geometry.

2. **Name the tag or class.** Follow the project's naming convention. A tag is a noun in CamelCase; a subclass is a class name in CamelCase with a `Shape` or `Transform` suffix.

3. **Document the behaviour and inverse.** The tag's or class's comment must state what the operation does and what its inverse is. The reader who cannot state the inverse in one sentence has probably not understood the operation.

4. **Implement the inverse.** The inverse must be exact: the composition of the forward and the inverse must be the identity on every element and every width the operation supports. The reader should test the round trip at several widths, including the narrow ones and the wide ones.

5. **Handle the widths.** A value-level operation must handle widths from one through the container's maximum. A width the operation cannot handle must be rejected with a clear exception, not silently truncated. The `BufferBitwiseTransform`'s rejection of `BLOCK` is a model.

6. **Handle the widths' PRNG consumption.** The operation's PRNG draws must be the same in both directions. The reseeding from position ensures this if the operation draws the same number of values in the same order; the reader who draws a different number in the inverse will find the round trip fails.

7. **Add the dispatch.** A compile-time tag needs the cipher's dispatch to know it. The reader adds the dispatch as a template specialisation or an `if constexpr` branch, and rebuilds the cipher.

8. **Test.** The reader tests the operation alone (a cipher with the operation as its only operation), with another operation (a cipher with the new operation and a known operation), and at several widths. The tests must verify the round trip and the ciphertext's length.

9. **Document the settings.** The operation's settings (if any) must be documented in the cipher's settings reference. The reader who reads `scatter_passes` and expects it to affect the new operation will be disappointed if the new operation consults a different setting or none.

10. **Review.** The project's review checks the naming convention, the documentation, the inverse's exactness, and the PRNG's consumption. The reader who follows the checklist will pass the review; the reader who skips a step will be asked to revise.

---

# Part Four — Quick Reference

## Chapter XIX — The Families at a Glance

| Family | Members | Level | Settings |
|---|---|---|---|
| Buffer | `BufferBitwiseTransform`, `RadixDictionaryTransform` | Buffer | None |
| Permutation | `Scatter`, `Shuffle`, `Permute`, `Rotate`, `Flip`, `Swap`, `ChunkPermute`, `FractalPermute`, `ParallelScatter`, `ParallelShuffle` | Position | `scatter_passes`, `shuffle_passes`, `enable_rotation`, `enable_flip` |
| Mixing | `Diffuse`, `Mix`, `ChunkCascade`, `Cascade`, `Spiral`, `Interleave`, `Entangle`, `Avalanche`, `ChaosInject`, `BufferMixer`, `DualBlockWeave`, `InstructionCascade`, `StateMachineMix`, `LoopFusion`, `BlockResonance`, `ParallelDiffuse` | Value | `diffusion_rounds`, `enable_avalanche_boost` |
| Bitwise | `BitwiseNot`, `BitwiseRotL`, `BitwiseRotR`, `BitwiseReverse`, `BitwiseSwapNibbles`, `BitwiseGrayCode`, `BitwiseXor`, `BitwiseAnd`, `BitwiseOr` | Value | None |
| Arithmetic | `ArithmeticNegate`, `ArithmeticAdd`, `ArithmeticSub`, `ArithmeticMul`, `ArithmeticDiv` | Value | None |
| Byte/Word | `ByteSwap`, `ByteReverse`, `ByteRotate`, `WordSwap`, `WordMix` | Value | None |
| Transform | `TransformXorShift`, `TransformChaCha`, `TransformAES`, `TransformPQC` | Value | `TransformPQC` has key requirements |
| Mode stack | `PushMode`, `PopMode`, `SwitchMode`, `ModeCycle`, `ModeFeedback` | Both | `BitModeList` |
| Noise | `NoiseWhite`, `NoisePink`, `NoiseBrown`, `NoiseGaussian`, `NoiseImpulse`, `NoiseQuantum`, `NoiseAdaptive`, `NoiseStructured`, `NoiseChaotic` | Value | `noise_level`, `enable_*_noise`, `enable_adaptive_noise` |
| Geometric | `SquareTransform`, `CircleTransform`, `TriangleTransform`, `PentagonTransform`, `HexagonTransform`, `OctagonTransform`, `RegularPolygonTransform<N>`, `PolygonTransform`, `SpiralTransform`, `VoronoiTransform`, `FractalTransform`, `MobiusTransform`, `HyperbolicTransform`, `NestedSubdivide`, `StripBandWeave` | Position | `shape_distribution`, `enable_3d_shapes`, `enable_adaptive_shapes` |

## Chapter XX — The Inverses at a Glance

| Operation | Inverse |
|---|---|
| `BufferBitwiseTransform` | Repeat choices, reverse each |
| `RadixDictionaryTransform` | Regenerate base and dictionaries, apply inverse permutations |
| `Scatter`, `Shuffle`, `Permute`, `FractalPermute` | Inverse permutation |
| `Diffuse` | Subtract in reverse order |
| `Mix` | Implementation's inverse |
| `Rotate` | Rotate by complementary offset |
| `Flip` | Same operation |
| `Swap` | Same swaps in reverse order |
| `ChunkPermute` | Inverse chunk permutation |
| `ChunkCascade` | Subtract in reverse chunk order |
| `Cascade` | Subtract in reverse chain order |
| `Spiral` | Subtract in reverse spiral order |
| `Interleave` | De-interleave |
| `Entangle` | Unmix |
| `Avalanche` | Same XOR |
| `ChaosInject` | Subtract the same value |
| `BufferMixer` | Implementation's inverse |
| `DualBlockWeave` | De-weave |
| `InstructionCascade` | Repeat choices, reverse each |
| `StateMachineMix` | Reverse the machine |
| `LoopFusion` | Unfused passes' inverses in reverse order |
| `BlockResonance` | Reverse the block-local mixing |
| `BitwiseNot` | Same operation |
| `BitwiseRotL` | `BitwiseRotR` with the same amount |
| `BitwiseRotR` | `BitwiseRotL` with the same amount |
| `BitwiseReverse` | Same operation |
| `BitwiseSwapNibbles` | Same operation (byte-or-wider), complementary rotation (narrower) |
| `BitwiseGrayCode` | Gray-to-binary conversion |
| `BitwiseXor` | Same operation |
| `BitwiseAnd` | Multiply by the modular inverse |
| `BitwiseOr` | Apply the same mask's inverse |
| `ArithmeticNegate` | Same operation |
| `ArithmeticAdd` | `ArithmeticSub` with the same value |
| `ArithmeticSub` | `ArithmeticAdd` with the same value |
| `ArithmeticMul` | Multiply by the modular inverse |
| `ArithmeticDiv` | Multiply by the odd value |
| `ByteSwap` | Same operation |
| `ByteReverse` | Same operation |
| `ByteRotate` | Rotate in the opposite direction |
| `WordSwap` | Same operation |
| `WordMix` | Implementation's inverse |
| `TransformXorShift` | Same operations in reverse order with inverse shifts |
| `TransformChaCha` | Inverse quarter-round in reverse order |
| `TransformAES` | Inverse tables |
| `TransformPQC` | Authenticated envelope's inverse |
| `PushMode` | `PopMode` |
| `PopMode` | `PushMode` |
| `SwitchMode` | `SwitchMode` with the same draws |
| `ModeCycle` | Rotate by the opposite offset |
| `ModeFeedback` | Same operation with the same draws |
| Noise operations | Subtract the same samples |
| Shape transforms | The transform's inverse (per `ShapeTransform::inverse_transform`) |

## Chapter XXI — The API at a Glance

| Call | Purpose |
|---|---|
| `GeneticCipher<Mode, Ops...>` | Construct a cipher type with the given mode and operations |
| `set_password(std::string_view)` | Set the user password |
| `set_electronic_password(std::string_view)` | Set the electronic password |
| `settings()` (const) | Read the cipher's settings |
| `settings()` (non-const) | Modify the cipher's settings |
| `encrypt(const container_t&)` | Encrypt a container |
| `decrypt(const container_t&)` | Decrypt a container |
| `register_custom_transform(std::unique_ptr<ShapeTransform>)` | Register a run-time shape transform |

---

*End of Cipher Operations.*

*Volume VI, treating the shape transforms and their geometric arithmetic in detail, is in preparation.*
