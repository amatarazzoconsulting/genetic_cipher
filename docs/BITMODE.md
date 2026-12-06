# BitMode and the Mode Stack

## A Complete Reference to Element Widths, Arbitrary Stack Sizes, and Their Arithmetic

---

## Preface

This book treats two of the cipher's most consequential mechanisms: the `BitMode` — the width of an element — and the mode stack — the cipher's mechanism for holding several widths at once and selecting among them. The two are related but distinct. The `BitMode` is a number, one to one hundred and twenty-eight. The mode stack is a vector of those numbers, pushed and popped by the mode-stack tags. A reader who conflates them will find the cipher's behaviour surprising; a reader who keeps them apart will find the cipher's arithmetic transparent.

The book is in five parts. Part One treats the container and how data is added to it — the substrate on which the bit modes operate. Part Two treats the `BitMode` itself: the enumeration, the factory, the compile-time spelling, and the arithmetic of widths. Part Three treats the mode stack: the tags, the stack's states, the PRNG's choices, and the inverse walk. Part Four treats the modular arithmetic at each width, including the widths that do not divide the byte. Part Five is a set of worked examples, from a one-element stack to an arbitrary-depth stack, with the syntax for each style of mode declaration.

A caution the project's documentation repeats, and which this book repeats: the mode stack does **not** repack or reinterpret the container. `PushMode` does not change the container's element width; it changes the stack's top, and the mask that the mode-stack tags apply. The container's storage remains at its original width. A reader who expects `PushMode` to change the packing will be disappointed, and the disappointment is the most common misunderstanding the project's review encounters.

---

# Part One — The Container and the Addition of Data

## Chapter I — The Container's Structure

The container is the cipher's unit of work. It is a doubly-linked list of nodes, each node holding a byte array, an element count, a bit mode, a tag, and a node id. The container's public interface exposes the element count, the total byte count, the node count, the global mode, and the byte and element accessors.

### The Node

A node is a fixed-capacity byte array with a size and an element count. The size is the number of bytes the node's elements occupy; the capacity is the size of the allocated array, which is at least the size and may be larger. The element count is the number of elements the node holds, and the bit mode is the width of those elements. The node's data is packed MSB-first: the first element's most significant bit is the first byte's most significant bit, and the elements continue bit by bit across the bytes' boundaries.

The reader should note that the node's `size_bytes` is not the same as its `capacity_bytes`. The size is the number of bytes the elements occupy; the capacity is the allocated array's size, which the container grows when it needs more room. The reader who inspects a node's capacity will find it is typically larger than its size, because the container doubles the capacity on each reallocation.

### The Container's Counts

The container maintains three counts: the total element count, the total byte count, and the node count. The counts are updated when a node is linked or unlinked, and they are the basis for the container's `element_count()`, `total_bytes()`, and `node_count()` methods. The reader who adds data to the container updates the counts through the container's methods, not by manipulating the nodes directly.

### The Global Mode

The container's global mode is the width that new nodes are created at. It is set by the container's constructor and by the `reinterpret_width` method. The reader who sets the global mode to `BYTE` and appends elements gets byte-mode nodes; the reader who sets it to a width of thirteen gets thirteen-bit nodes. The global mode is not the same as the mode stack's top; the stack's top is a separate concept, and Chapter XII treats the distinction.

### The Position Cache

The container maintains a position cache, which records the last node and the last element's offset. The cache is invalidated when the container's structure changes, and it is used by the element accessors to find a node without walking the list from the head. The reader who accesses elements sequentially will find the cache makes the accesses fast; the reader who accesses them randomly will find the cache is invalidated on each access, and the walk dominates.

## Chapter II — The Bulk Window

The container provides a bulk window, which stages the elements into a flat vector, runs a transformation, and writes the vector back. The window is the mechanism by which the value-level operations (the bitwise, arithmetic, byte, and transform tags) act on the container. The reader who implements a new operation will find the bulk window is the natural place to work.

### `begin_bulk`

The `begin_bulk` method reads every node's elements into the bulk vector. The vector's size is the container's total element count, and each entry is one element's value. The method also builds the mask array if the container's nodes have different widths; a uniform-width container skips the mask array, which makes the bulk window faster for the common case.

### `end_bulk`

The `end_bulk` method writes the bulk vector back into the nodes. The write is in the same order as the read; the reader who changes the vector's order between `begin_bulk` and `end_bulk` gets a permuted container, which is the basis of the permutation operations.

### The In-Bulk Accessors

The `get_element` and `set_element` methods check the bulk window's active flag. If the window is active, the methods read and write the bulk vector directly; if not, they walk the container's nodes. The check is a single atomic load, which the compiler can inline; the reader who calls `get_element` in a tight loop will find the in-bulk path is fast, and the out-of-bulk path is slower because it walks the nodes.

The wide accessors — `get_element_wide` and `set_element_wide` — do not have an in-bulk path. They walk the nodes directly, and they throw an exception if the bulk window is active, because the bulk vector holds `uint64_t` values, not `u128` values. The reader who needs wide accessors in a bulk window must close the window first, or use the byte accessors, which address the container's packed storage stream.

## Chapter III — Adding Data

The container provides seven methods for adding data: `append_elements`, `append_elements_wide`, `append_zero_elements`, `append_element`, `append_bytes`, `append_packed_bytes`, and `resize`. The reader should choose the method that matches their data's form and the container's width.

### `append_elements`

```cpp
void append_elements(const uint64_t* elements, size_t count, const std::string& tag = "");
```

The method appends `count` elements from a `uint64_t` array. The elements are masked to the container's global mode's width; an element whose value exceeds the width is truncated by the mask. The method is the natural choice for value-level data at widths up to sixty-four bits.

The method's implementation takes a fast path when the width divides eight and a bit-exact path otherwise. The fast path writes each element's bytes most-significant first; the bit-exact path walks the bits MSB-first and packs them across the bytes' boundaries. The two paths produce the same result; the fast path is faster, and the bit-exact path is the one that handles widths like nine and thirteen.

The reader should note that the fast path's "most-significant byte first" is not the machine's default for a multi-byte store. On a little-endian machine, a naive `memcpy` of a `uint64_t` writes the least-significant byte first, and the container's `get_element` would then read a different value from the one written. The header's comment on the fast path records that this was once a bug, and the bit-exact path was added to fix it. The reader who writes their own append method should follow the same convention.

### `append_elements_wide`

```cpp
void append_elements_wide(const u128* elements, size_t count, const std::string& tag = "");
```

The method appends `count` elements from a `u128` array. It supports widths from one through one hundred and twenty-eight bits. The elements are masked to the global mode's width; an element whose value exceeds the width is truncated by the `width_mask128` function. The method is the natural choice for widths above sixty-four bits.

### `append_zero_elements`

```cpp
void append_zero_elements(size_t count, const std::string& tag = "");
```

The method appends `count` zero elements at the container's global mode's width. It is the natural choice when the container is to be padded, and it is faster than `append_elements` with a zero-filled array because it does not read the array.

### `append_element`

```cpp
void append_element(uint64_t element, const std::string& tag = "");
```

The method appends a single element. It is a convenience wrapper around `append_elements` with a count of one.

### `append_bytes`

```cpp
void append_bytes(const uint8_t* bytes, size_t byte_count, const std::string& tag = "");
```

The method appends `byte_count` bytes to the container, honouring the container's global mode. The element count is computed as `(byte_count * 8 + bits - 1) / bits`, and the stored bytes are the bytes themselves, zero-padded to the element count's full width. The method is the natural choice for plaintext data, which is typically a byte array.

The reader should note that the method *does not* reinterpret the bytes as elements at the container's width. It stores the bytes as-is and computes the element count from the bits. A reader who appends a byte array to a thirteen-bit container gets ceiling(*n* × 8 / 13) elements, and the last element's low bits are zero. The `get_element` method reads the elements at thirteen bits each, which may not match the reader's intent if they expected the bytes to be read at eight bits each. The reader who needs a byte-level view should use `get_byte` and `set_byte`, which address the packed storage stream independent of the element width.

### `append_packed_bytes`

```cpp
void append_packed_bytes(const uint8_t* bytes, size_t byte_count,
                         size_t element_count, const std::string& tag = "");
```

The method appends `element_count` elements from a packed byte array. The array's byte count must equal `bits_to_bytes(element_count * bits)`, where `bits` is the global mode's width; the method throws `std::invalid_argument` if the counts do not match. The method is the natural choice for data that has already been packed at the container's width, such as a ciphertext that was produced by the same width.

### `resize`

```cpp
void resize(size_t new_byte_size);
```

The method pads the container to at least `new_byte_size` bytes. If the container is already larger, the method does nothing; if smaller, the method appends zero elements until the byte count reaches the requested size. The method is the natural choice for the `minimum_encrypted_size` padding, which the cipher applies after the plaintext's elements.

## Chapter IV — Tags

The container's nodes carry a string tag, which the reader may use to name a node. The tag is set by the append methods' `tag` parameter, and it is exposed by the `read_tagged_chunk`, `get_node_by_tag`, and `tag_current_node` methods. The tags are a convenience for the reader who wants to identify a node later; they do not affect the container's packing or the cipher's arithmetic.

The `read_tagged_chunk` method returns the node's elements as a `std::vector<uint64_t>`. It uses the same MSB-first codec as `get_element`, so its result matches the elements the container holds. The reader who reads a tagged chunk at a width above sixty-four bits will find the method throws, because the chunk's elements do not fit in a `uint64_t`.

## Chapter V — Mode Changes

The container provides two methods for changing a node's mode: `set_node_mode` and `set_node_mode_by_tag`. The methods repack the node's elements from the old mode to the new mode, which is a lossless operation only if the new mode's width is a multiple of the old mode's width (or vice versa). The reader who changes a node's mode from byte to word16 gets twice as many elements, each half the size; the reader who changes from word16 to byte gets half as many elements, each twice the size.

The container also provides `collapse_node` and `collapse_all`, which repack a node's elements to byte mode. The `collapse_all` method repacks every node, which is the basis for the container's `to_bytes` method's behaviour when the reader wants a byte-level view.

The `reinterpret_width` method is the container-wide version of `set_node_mode`. It re-views the whole container at another element width without copying, which is valid only when one width divides the other and every node's element count is compatible with the change. The method is the basis for the reader who wants to change the container's width without changing its bytes.

---

# Part Two — The BitMode

## Chapter VI — The Enumeration

The `BitMode` enumeration names the common widths:

```cpp
enum class BitMode : uint8_t {
    BIT_1 = 1,
    BIT_2 = 2,
    BIT_3 = 3,
    NIBBLE = 4,
    BIT_5 = 5,
    BIT_6 = 6,
    BYTE = 8,
    WORD16 = 16,
    WORD32 = 32,
    WORD64 = 64,
    BLOCK = 128
};
```

The enumeration's underlying type is `uint8_t`, which is large enough to hold any width from one to one hundred and twenty-eight. The values are the widths themselves, not arbitrary identifiers; `static_cast<size_t>(BitMode::BYTE)` is eight, and `bit_mode_to_size(BitMode::WORD32)` is thirty-two.

The reader should note that the enumeration does not name every width. Widths of nine, thirteen, seventeen, twenty-seven, forty, and the others that the previous volumes treated are not enumerated; they are created by the factory.

## Chapter VII — The Factory

The `make_bit_mode` factory creates a `BitMode` value for any width in the legal range:

```cpp
constexpr BitMode make_bit_mode(size_t bits) {
    if (!is_valid_bit_width(bits))
        throw std::invalid_argument("Bit width must be between 1 and 128");
    return static_cast<BitMode>(bits);
}
```

The factory's check is a range check; a width outside [1, 128] throws `std::invalid_argument`. The factory is `constexpr`, so a reader who calls it with a compile-time constant gets a compile-time value. The reader who calls it with a run-time value gets a run-time check, and the exception is the failure mode.

The factory's name is deliberately not `make_bit_mode` for a *specific* width; it takes the width as an argument. The reader who writes `make_bit_mode(13)` gets a thirteen-bit mode; the reader who writes `make_bit_mode(9)` gets a nine-bit mode. The factory does not have a separate function for each width, because the enumeration would be too large.

## Chapter VIII — The Compile-Time Spelling

The `bitmode::size<N>` template is the compile-time spelling of a width:

```cpp
namespace bitmode {
    template<size_t N>
    struct size {
        static_assert(is_valid_bit_width(N), "bitmode::size<N> requires 1 <= N <= 128");
        static constexpr size_t  bits  = N;
        static constexpr BitMode value = static_cast<BitMode>(N);
    };
}
```

The template's `static_assert` checks the width at compile time, so a reader who writes `bitmode::size<129>` gets a compile-time error, not a run-time exception. The template's `value` is the `BitMode` for the width, and `bits` is the width itself.

The reader should use the compile-time spelling when the width is known at compile time, and the factory when it is not. The compile-time spelling is the one the mode lists use, because the list's contents must be compile-time constants:

```cpp
using NineBitModes = genetic_cipher::BitModeList<
    genetic_cipher::bitmode::size<9>,
    genetic_cipher::bitmode::size<18>,
    genetic_cipher::bitmode::size<36>>;
```

## Chapter IX — The Mode List

The `BitModeList` template holds an ordered set of widths:

```cpp
template<typename... Sizes>
struct BitModeList {
    static_assert(sizeof...(Sizes) > 0, "BitModeList needs at least one bitmode::size<N>");
    static constexpr size_t count = sizeof...(Sizes);
    static constexpr std::array<BitMode, sizeof...(Sizes)> modes{Sizes::value...};
    static constexpr BitMode at(uint64_t index) { return modes[static_cast<size_t>(index % count)]; }
    static constexpr bool contains(BitMode m) {
        for (BitMode x : modes) if (x == m) return true;
        return false;
    }
};
```

The list's `at` method returns the width at the given index, wrapping the index modulo the count. The list's `contains` method checks whether a width is in the list. The list's `modes` array is the list's contents, in the order the template parameters gave them.

The list is the source of the mode-stack tags' choices. The `PushMode`, `SwitchMode`, and `ModeFeedback` tags draw their widths from the list, not from the container's global mode. The reader who constructs a cipher with a list of three widths and uses `PushMode` gets one of the three widths, chosen by the operation's PRNG.

The list's order matters for reproducibility. The reader who reverses the list's order gets a different ciphertext, because the PRNG's `index % count` draw maps to a different width. The reader who adds a width to the list gets a different ciphertext, because the `count` changes and the draw's mapping changes.

The default list is:

```cpp
using DefaultBitModes = BitModeList<
    bitmode::size<1>, bitmode::size<2>, bitmode::size<3>, bitmode::size<4>,
    bitmode::size<8>, bitmode::size<16>, bitmode::size<32>, bitmode::size<64>>;
```

The default list's order and size are deliberately preserved from the cipher's earlier versions, so that existing ciphertexts continue to decrypt. The reader who changes the default list's order or size changes the cipher's behaviour for every cipher that uses the default; the reader who needs a different list should pass it as the first template parameter to `GeneticCipherT`, leaving the default for the code that depends on it.

## Chapter X — The Width's Arithmetic

The width's arithmetic is the subject of Volume I's Chapter VII, which this chapter summarises. The width *w* determines the mask *2^w − 1*, and every addition, subtraction, multiplication, and noise sample is reduced by the mask. The reduction is exact for widths up to sixty-four in `uint64_t` arithmetic, and for widths up to one hundred and twenty-eight in `u128` arithmetic.

The reader should recall that the width's mask is computed by `width_mask` for widths up to sixty-four and by `width_mask128` for widths above sixty-four. The two functions handle the boundary cases (w = 64 and w = 128) by returning all-ones, which avoids the undefined shift by the width.

The width's arithmetic is exact for every width in the legal range, but the *intermediate* arithmetic's width matters. A reader who multiplies two forty-bit values in `uint64_t` gets the low sixty-four bits of the product, which is correct modulo 2^40 only if 2^64 is a multiple of 2^40 — which it is, because 40 divides 64. A reader who multiplies two twenty-seven-bit values in `uint64_t` gets the low sixty-four bits, which is *not* correct modulo 2^27, because 27 does not divide 64. The correct arithmetic for twenty-seven bits is the `u128` path, which computes the full product and reduces it. The reader who uses the `modular_t` structure for a width that does not divide sixty-four will find the multiplication is inexact; the `modular128_t` structure is the correct choice.

---

# Part Three — The Mode Stack

## Chapter XI — The Stack's State

The mode stack is a `std::vector<BitMode>` that the cipher maintains. Its top is the current mode. Its bottom is the base mode, which is set by the cipher's constructor and never popped. The stack's size is one (the base only) at the cipher's construction, and it grows when a `PushMode` tag is applied.

The cipher maintains a history of the stack's states, one for each operation in the list. The history is an array of `std::vector<BitMode>`, indexed by the operation's position. The `PushMode`, `PopMode`, `SwitchMode`, `ModeCycle`, and `ModeFeedback` tags update the history, and the inverse walk restores the stack's snapshots as it walks the list backward.

The reader should understand that the history is a *record*, not a *stack*. The cipher's actual stack is a single vector; the history is the sequence of the stack's states at each operation. The inverse walk uses the history to know what the stack's state was before each operation, which is what makes the inverse's stack changes exact.

## Chapter XII — The Stack Versus the Container

The most common misunderstanding the project's review encounters is the conflation of the mode stack's top with the container's global mode. The two are different:

- The container's global mode is the width at which new nodes are created and at which the `append_*` methods pack their data. It is set by the container's constructor and by `reinterpret_width`. It does not change when the mode stack changes.
- The mode stack's top is the width the mode-stack tags use to compute their masks. It changes when the tags are applied. It does not change the container's global mode.

A reader who uses `PushMode` to push a thirteen-bit mode and then calls `get_element` will find the element is read at the container's global mode's width, not at thirteen bits. The reader who expects the element to be read at thirteen bits must call `reinterpret_width` before the read, or use the `get_byte` accessor for a byte-level view.

The mode stack's effect is on the *mask* that the tags apply, not on the *packing* of the container. The mask is a PRNG-derived value XORed into the container's bytes at the width's granularity; it changes the bytes' values, not their layout. The reader who XORs the ciphertext with the same mask at the same positions recovers the pre-mask bytes, regardless of the container's global mode.

## Chapter XIII — The Tags

The five mode-stack tags are:

| Tag | State Transition and Data Effect |
|---|---|
| `PushMode` | Chooses and pushes a mode, then XOR-masks the data using that mode. |
| `PopMode` | XOR-masks the data, then removes the top mode if more than one mode is present. |
| `SwitchMode` | If the stack has at least two entries, swaps its top with a PRNG-selected entry; then applies a PRNG-selected mode mask. |
| `ModeCycle` | Rotates the mode-stack entries by a PRNG-selected offset and XOR-masks the data using the mode at that offset; the inverse rotates by the opposite offset and repeats the mask. |
| `ModeFeedback` | Selects a mode from the operation PRNG and replaces the top entry (if present), then applies that mode's mask. |

### `PushMode`

The tag draws an index from the operation's PRNG, reduces it modulo the mode list's count, and pushes the corresponding width. It then XOR-masks the data using the pushed width's mask. The mask is drawn from the same PRNG, so the reader who pushes the same width twice gets different masks.

The inverse is a `PopMode`, which the cipher's inverse walk pairs automatically. The reader who pushes without popping gets a stack that ends at a different mode than it started; the round trip still passes, because the inverse walk restores the stack's snapshots, but the stack's final state differs from its initial state.

### `PopMode`

The tag XOR-masks the data using the current top's width, then pops the top if the stack has more than one entry. If the stack has one entry (the base), the tag leaves it in place; the stack does not become empty.

The inverse is a `PushMode`, which the cipher's inverse walk pairs automatically. The reader who pops without a push finds the stack unchanged, and only the mask is applied.

### `SwitchMode`

The tag checks the stack's size. If the stack has at least two entries, it draws an index from the PRNG, reduces it modulo the stack's size, and swaps the top with the entry at that index. It then draws a mask width from the PRNG (reduced modulo the mode list's count) and XOR-masks the data using that width's mask.

The inverse is the same operation with the same PRNG draws. The reader who switches twice returns the stack to its original order, because the second switch's draws are independent of the first's; the reader who needs an exact inverse must use the same operation, not its complement.

### `ModeCycle`

The tag draws an offset from the PRNG, reduces it modulo the stack's size, and rotates the stack's entries by that offset. It then draws a mode from the PRNG (reduced modulo the mode list's count) and XOR-masks the data using that mode's mask.

The inverse is a `ModeCycle` with the opposite offset. The reader who cycles by *k* must invert by *n* − *k* (where *n* is the stack's size), which the implementation does by drawing the same offset and computing its complement.

### `ModeFeedback`

The tag draws a mode from the PRNG (reduced modulo the mode list's count) and replaces the stack's top with it, if the stack has at least one entry. It then XOR-masks the data using the new top's mask.

The inverse is the same operation with the same PRNG draws. The reader who applies `ModeFeedback` twice gets the second draw's mode, not the first's; the operation does not save the old top, because the inverse walk's snapshot restoration is what recovers the old top.

## Chapter XIV — The PRNG's Choices

The tags' PRNG draws are the key to their reproducibility. Each draw is made from the operation's reseeded PRNG, which is reseeded with a token derived from the operation's position and tag identity. The reader who reorders the operation list changes the positions, and the draws change; the reader who uses the same list in both directions gets the same draws.

The draws' *order* matters. `PushMode` draws an index, then a mask width; `SwitchMode` draws an index, then a mask width; `ModeCycle` draws an offset, then a mode; `ModeFeedback` draws a mode. The inverse must draw in the same order and use the same values, which the reseeding ensures.

The reader who finds the round trip failing at a mode-stack tag should check three things: the list's order, the reseed token's derivation, and the draws' order. The first is a configuration error; the second is a bug in the cipher's reseeding; the third is a bug in the tag's implementation. The project's tests cover all three, and the reader who adds a new tag (Chapter XXV) should add tests for all three.

## Chapter XV — The Inverse Walk

The cipher's `decrypt` method walks the operation list in reverse. At each operation, it restores the stack's snapshot from the history, then applies the operation's inverse. The restoration is what makes the stack's state at each operation the same in both directions.

The reader should understand the restoration's order. The history records the stack's state *before* each operation; the inverse walk restores the state before the operation, applies the inverse, and moves to the previous operation. The reader who restores the state after the operation, rather than before, gets a stack that is one step ahead, and the inverse's mask is applied at the wrong width.

The restoration is a `std::vector<BitMode>` copy, which is O(*n*) in the stack's size. The reader who uses a deep stack (Chapter XXII) will find the copy is a small cost relative to the operation's other work; the reader who uses a shallow stack will find the copy is negligible.

## Chapter XVI — The Stack's Depth

The stack's depth is the number of entries it holds. The base is one entry; each `PushMode` adds one; each `PopMode` removes one (if the stack has more than one entry). The depth's maximum is the number of `PushMode` tags in the list, plus one for the base.

The reader who pushes *k* times and pops *k* times gets back to the base; the reader who pushes *k* times and pops *j* < *k* times ends at a depth of *k* − *j* + 1. The reader who pushes *k* times and never pops ends at a depth of *k* + 1, which is legitimate but makes the stack's state depend on the operations' order.

The reader who needs a specific depth should count the pushes and pops. The reader who needs an arbitrary depth should use a loop in the operation list, but the list is compile-time, so a loop is a template recursion. Chapter XXII treats the template recursion.

---

# Part Four — The Modular Arithmetic

## Chapter XVII — The Mask

The width *w* determines the mask *2^w − 1*. The mask is the mechanism by which the width is enforced; every value that is reduced to the width is ANDed with the mask. The reader who knows the mask knows the width's arithmetic.

The mask's computation is:

```cpp
constexpr uint64_t width_mask(size_t bits) {
    return (bits >= 64) ? ~uint64_t(0) : ((uint64_t(1) << bits) - 1);
}
```

The conditional handles the boundary case *w* = 64, where the shift by sixty-four is undefined. The reader who writes the shift without the conditional will find the mask is wrong on some compilers and right on others, and the wrongness is silent.

The 128-bit mask is:

```cpp
constexpr u128 width_mask128(size_t bits) {
    if (bits >= 128) return {~uint64_t(0), ~uint64_t(0)};
    if (bits > 64)   return {width_mask(bits - 64), ~uint64_t(0)};
    return {0, width_mask(bits)};
}
```

The boundary cases are handled by return statements, not by shifts. The reader who uses `width_mask128` for a width above one hundred and twenty-eight will find the mask is all-ones, which is the maximum the `u128` type can represent; the width's arithmetic is then modulo 2^128, not modulo 2^*w*, which is a silent error.

## Chapter XVIII — The Addition and Subtraction

The addition is `(a + b) & mask`; the subtraction is `(a - b) & mask`. The mask is applied after the operation, not before; applying it before would give the same result only because the operands are already reduced, and the code does not assume that.

The reader should note the overflow and underflow behaviour. The addition may overflow the `uint64_t` at widths near sixty-four, and the mask clears the overflow. The subtraction may underflow, and the mask clears the borrow. The results are correct modulo 2^*w* for widths that divide sixty-four; for widths that do not, the `uint64_t` arithmetic's wrap is not a multiple of 2^*w*, and the mask of the wrapped result is not the result modulo 2^*w*. The `u128` path is the correct one for widths that do not divide sixty-four.

## Chapter XIX — The Multiplication and Division

The multiplication is `(a * b) & mask`; the division is `(a * inverse_odd(b)) & mask`, where `inverse_odd` computes the modular inverse of an odd value. The reader should note that the multiplication's intermediate product may exceed the width, and the mask reduces it; for widths that do not divide sixty-four, the intermediate product's wrap in `uint64_t` is not a multiple of 2^*w*, and the `u128` path is the correct one.

The `inverse_odd` routine is:

```cpp
constexpr uint64_t inverse_odd(uint64_t a) const {
    uint64_t x = a;
    for (int i = 0; i < 6; ++i) x *= 2 - a * x;
    return x & mask;
}
```

The iteration doubles the number of correct bits on each pass; six passes give sixty-four correct bits, which is enough for any width up to sixty-four. The `u128` version uses seven passes, which gives one hundred and twenty-eight correct bits.

The reader should note that the inverse is exact only for odd values. An even value is not invertible modulo 2^*w*, because *2* divides both the value and the modulus. The implementation's arithmetic operations choose odd multipliers and divisors, so the inverse exists; the reader who needs to invert an even value must use a different modulus, which the cipher does not support.

## Chapter XX — The Rotation

The rotation is `((v << r) | (v >> (w - r))) & mask`, with a special case for *r* = 0. The reader should note the mask at the end: without it, the `v << r` term would set bits above the width, and those bits would leak into the next operation.

The rotation's inverse is the rotation by *w* − *r*. The reader who rotates left by *r* must rotate right by *r* to recover, which is the rotation left by *w* − *r*.

The `u128` version is the same construction on `u128_shl` and `u128_shr`, with the same mask and the same special case.

## Chapter XXI — The Widths That Do Not Divide the Byte

The widths that do not divide eight — nine, thirteen, seventeen, twenty-seven, forty, and the others — are the ones that exercise the arithmetic's boundaries. The reader should understand three things about them.

First, the packing is bit-exact. The `append_elements` method's fast path is not taken; the bit-exact path walks the bits MSB-first and packs them across the bytes' boundaries. The `get_element` method reads them in the same order.

Second, the arithmetic's intermediate width matters. A reader who multiplies two twenty-seven-bit values in `uint64_t` gets the low sixty-four bits, which is correct modulo 2^27 only if the product fits in sixty-four bits. The product of two twenty-seven-bit values is at most fifty-four bits, which fits; the reader who multiplies two forty-bit values gets a product of at most eighty bits, which does not fit, and the `uint64_t` arithmetic's wrap is not a multiple of 2^40. The correct arithmetic for forty bits is the `u128` path.

Third, the brown noise's walk's period is 2^*w*, which for narrow widths is short. A nine-bit brown noise's walk has a period of 512 elements, which a long message will exceed; the reader who uses a nine-bit brown noise for a long message should expect the walk to revisit its states. The reader who needs a longer period should use a wider width or a different noise.

---

# Part Five — Worked Examples

The examples show the syntax for constructing a cipher with each style of mode declaration. They are not complete programs; they are the type declarations and the settings, which the reader may paste into their own programs.

## Chapter XXII — A Single-Width Cipher

The simplest cipher uses one width, set by the initial mode parameter. The mode stack has one entry (the base), and no mode-stack tags are used.

```cpp
using ByteCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;
```

The cipher's global mode is `BYTE`, and the container's nodes are byte-mode. The operations are value-level; none of them touches the mode stack. The reader who encrypts a byte array gets a byte-mode ciphertext.

## Chapter XXIII — A Cipher with a Mode List and a Push

The next cipher uses a mode list and a single `PushMode`. The list's widths are the ones the push may select; the push's PRNG draw selects one of them.

```cpp
using NineBitModes = genetic_cipher::BitModeList<
    genetic_cipher::bitmode::size<9>,
    genetic_cipher::bitmode::size<18>,
    genetic_cipher::bitmode::size<36>>;

using PushCipher = genetic_cipher::GeneticCipherT<
    NineBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::Mix,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche>;
```

The cipher's global mode is `BYTE`, but the `PushMode` pushes one of the list's widths and masks the data at that width. The `Mix` operates at the pushed width; the `PopMode` unmasks the data and returns the stack to its base. The `Avalanche` operates at the base width.

The reader should note that the push and pop are paired; the stack returns to its base, and the cipher's final state is the same as its initial state. The reader who wants the cipher's final state to differ should omit the pop, which Chapter XXIV treats.

## Chapter XXIV — A Cipher with a Nested Push

A nested push uses two pushes and two pops, creating a stack of depth three at the deepest point:

```cpp
using NestedPushCipher = genetic_cipher::GeneticCipherT<
    NineBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,    // stack: base, A
    genetic_cipher::PushMode,    // stack: base, A, B
    genetic_cipher::Mix,         // operates at B's width
    genetic_cipher::PopMode,     // stack: base, A
    genetic_cipher::Diffuse,     // operates at A's width
    genetic_cipher::PopMode,     // stack: base
    genetic_cipher::Avalanche>;  // operates at the base's width
```

The reader should note that the two pushes draw their widths independently from the PRNG. The first push's width (A) and the second push's width (B) are independent draws; the reader who needs them to be the same must use a `ModeFeedback` or a `ModeCycle`, not two pushes.

## Chapter XXV — A Cipher with a Switch

The `SwitchMode` tag swaps the stack's top with another entry. A cipher that uses a switch must have at least two entries on the stack for the switch to have an effect.

```cpp
using SwitchCipher = genetic_cipher::GeneticCipherT<
    NineBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,    // stack: base, A
    genetic_cipher::PushMode,    // stack: base, A, B
    genetic_cipher::SwitchMode,  // swaps top (B) with A or base
    genetic_cipher::Mix,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche>;
```

The reader should note that the switch's swap is a *swap*, not a *replacement*; the stack's entries are the same set after the switch, only their order differs. The reader who needs a replacement should use `ModeFeedback`, which replaces the top.

## Chapter XXVI — A Cipher with a Cycle

The `ModeCycle` tag rotates the stack's entries. A cipher that uses a cycle must have at least two entries for the rotation to have an effect.

```cpp
using CycleCipher = genetic_cipher::GeneticCipherT<
    NineBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,    // stack: base, A
    genetic_cipher::PushMode,    // stack: base, A, B
    genetic_cipher::ModeCycle,   // rotates the stack by k
    genetic_cipher::Mix,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche>;
```

The cycle's offset is drawn from the PRNG and reduced modulo the stack's size. The reader should note that the cycle does not change the stack's *set* of modes, only their order; the stack's top after a cycle is the mode that was at the offset before.

## Chapter XXVII — A Cipher with a Feedback

The `ModeFeedback` tag replaces the stack's top with a PRNG-selected width from the mode list.

```cpp
using FeedbackCipher = genetic_cipher::GeneticCipherT<
    NineBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,    // stack: base, A
    genetic_cipher::ModeFeedback, // stack: base, C (C from the list)
    genetic_cipher::Mix,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche>;
```

The reader should note that the feedback's replacement is from the *mode list*, not from the stack; the stack's other entries are unchanged. The feedback's name is misleading; the mode selection is PRNG-derived, not derived from the payload's content.

## Chapter XXVIII — An Arbitrary-Depth Stack

An arbitrary-depth stack uses a template recursion to apply the pushes and the pops. The recursion's depth is a template parameter.

```cpp
template<size_t N, typename Cipher>
struct PushNPops;

template<size_t N, typename... Ops>
struct PushNPops<N, genetic_cipher::GeneticCipherT<NineBitModes, genetic_cipher::BitMode::BYTE, Ops...>> {
    // A type-level recursion that pushes N times, applies a mixing, and pops N times.
};
```

The reader should note that the template recursion is not the cipher's own mechanism; the cipher's list is compile-time, and the recursion is a way to generate the list at compile time. The reader who needs a stack of arbitrary depth must either write the list explicitly (for a small depth) or use a template recursion (for a large depth).

The recursion's syntax is:

```cpp
using DeepStackCipher = genetic_cipher::GeneticCipherT<
    NineBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::PushMode,
    genetic_cipher::PushMode,
    genetic_cipher::PushMode,
    genetic_cipher::PushMode,
    genetic_cipher::Mix,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche>;
```

The reader who writes the list explicitly gets a stack of depth six at the deepest point; the reader who uses a recursion can generate the list for any depth, at the cost of template instantiation time.

## Chapter XXIX — The Stack's Inverse

The inverse of a stack operation is the same operation with the same PRNG draws, or the complementary operation for the push/pop pair. The reader who writes their own decryption must apply the inverse order:

```text
Encryption: PushMode, PushMode, Mix, PopMode, Diffuse, PopMode, Avalanche
Decryption: Avalanche⁻¹, PopMode⁻¹ (= PushMode), Diffuse⁻¹,
            PopMode⁻¹ (= PushMode), Mix⁻¹, PopMode⁻¹ (= PushMode), PopMode⁻¹ (= PushMode)
```

The reader should note that the decryption's `PushMode` inverses are the *inverse walk's* pairing, not the encryption's `PopMode`s. The inverse walk restores the stack's snapshot before each operation, so the stack's state at each inverse operation is the same as at the corresponding forward operation. The reader who applies the inverses without the snapshot restoration gets a stack that is one step off, and the masks are applied at the wrong widths.

The cipher's `decrypt` method does the restoration automatically; the reader who writes their own decryption must implement the restoration. The project's tests cover the round trip for every stack depth and every combination of tags, and the reader who adds a new tag (Chapter XXX) should add the same tests.

## Chapter XXX — Adding a New Mode-Stack Tag

A new mode-stack tag follows the compile-time tag convention (Volume V, Chapter I) and adds the following to the cipher's dispatch:

1. The tag's behaviour: the state transition and the data effect.
2. The PRNG draws: the number and order of the `generate_u64` calls.
3. The inverse: the operation that undoes the tag's effect.
4. The history's update: the stack's state before and after the tag.

The reader who adds a tag should follow the checklist in Volume V, Chapter XVIII, and should add tests for the round trip at every stack depth the tag can encounter. The project's review checks the tag's PRNG draws' order and the inverse's exactness; a tag whose inverse draws in a different order will fail the round trip at the first element, and the failure is silent without the tests.

---

## Appendix — The Stack's States at Each Operation

The table records the stack's state at each operation for the nested cipher of Chapter XXIV, with the widths labelled by the PRNG's draws.

| Operation | Stack Before | Draws | Stack After | Mask Width |
|---|---|---|---|---|
| PushMode | {base} | index=1 → A | {base, A} | A |
| PushMode | {base, A} | index=2 → B | {base, A, B} | B |
| Mix | {base, A, B} | — | {base, A, B} | B |
| PopMode | {base, A, B} | — | {base, A} | B |
| Diffuse | {base, A} | — | {base, A} | A |
| PopMode | {base, A} | — | {base} | A |
| Avalanche | {base} | — | {base} | base |

The reader should note that the pop's mask width is the *current top's* width, not the popped entry's width. The pop masks the data at the top's width, then removes the top; the next operation sees the new top's width. The reader who expects the pop's mask to be at the popped width's width will find the ciphertext differs from their expectation.

The table's "draws" column records the PRNG's choices; the reader who reproduces the draws with the same seed gets the same stack. The draws' order is the order the tags call `generate_u64`; the reader who reorders the draws gets a different stack, and the round trip fails.

---

*End of BitMode and the Mode Stack.*

*Volume VII, treating the container's node management and the streaming interface in detail, is in preparation.*
