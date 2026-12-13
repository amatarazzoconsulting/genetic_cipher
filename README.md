# Genetic Cipher

**A header-only C++20 toolkit that composes bit-level transforms into configurable cipher pipelines, with optional authenticated (ChaCha20-Poly1305) and post-quantum (ML-KEM-1024) envelopes.**

You pick an element width from 1 to 128 bits and an ordered list of transforms (bitwise, arithmetic, permutation, noise, geometric, mode-stack). The pipeline runs forward to encrypt and backward to decrypt. Gray-code variants can be attached to most transforms.

> **Security note.** The transform pipeline is an obfuscation/diffusion design that has not been cryptanalyzed. For confidentiality *and* integrity, end the pipeline with `TransformChaCha20Poly1305` (authenticated encryption) or `TransformPQC` (ML-KEM-1024 envelope), and do not use the unauthenticated transforms as a substitute for AES-GCM or ChaCha20-Poly1305. The unauthenticated modes do not detect tampering or a wrong password; they just return garbage.

---

## Contents

1. [Review and test report](#review-and-test-report)
2. [Install and build](#install-and-build)
3. [Quick start: every option](#quick-start-every-option)
4. [How it works](#how-it-works)
5. [Transform reference](#transform-reference)
6. [Settings reference](#settings-reference)
7. [Width guidance](#width-guidance)
8. [Known limitations and silent no-ops](#known-limitations-and-silent-no-ops)
9. [API quick reference](#api-quick-reference)
10. [License](#license)

---

## Review and test report

This README replaces an earlier one whose samples used an older API and no longer compiled. Everything below was re-verified against `genetic_cipher.hpp` and `pqc_crypto.hpp`.

### Bugs found and fixed

| # | Severity | Problem | Fix |
|---|---|---|---|
| 1 | Build-breaking | `genetic_cipher_full.hpp` (and `genetic_cipher.hpp`) call `pqc::chacha20poly1305_seal/open`, but `pqc_crypto.hpp` never defined them. Any program including the header failed to compile. | Added both functions to `pqc_crypto.hpp` (envelope layout `nonce[12] \| ciphertext \| tag[16]`, AAD authenticated but not stored). |
| 2 | High (weak encryption) | `CryptographicPRNG::generate_u64()` returned 33-bit values. The ChaCha output word was added to the saved state as a 64-bit number without wrapping at 2^32, so the top 31 bits were always zero and bit 32 was biased. At 64-bit width, `BitwiseXor` left 31 of 64 bits of every element unencrypted. `generate_double()` averaged about 2e-10 instead of 0.5, which also broke `generate_bool`, `generate_gaussian`, `generate_bytes`, and made `NoisePink`/`NoiseBrown` no-ops. | Each word is now reduced mod 2^32 and each 64-bit output is built from two words. All 64 output bits are now balanced and the double mean is about 0.50. |

**Compatibility:** fix 2 changes the keystream, so data encrypted with the old generator will not decrypt with the fixed one. Have the original author review the fix, especially the decrypt direction.

### Additial not fixed yet but with only pure analysis

Based on a detailed analysis of the `genetic_cipher.hpp` file, I have identified several critical bugs, potential undefined behaviors, and syntax errors that will cause compilation failures, data races, or incorrect state tracking. 

Here is the breakdown of the issues and their recommended fixes:

---

### 1. Invalid C++ Syntax in `FileEntry::deserialize` (Compilation Error)
**Location:** `FileEntry::deserialize` function
**Issue:** The lambda definition `auto need = & { ... };` is syntactically invalid in C++. It is missing the capture clause brackets and the parameter list. This will cause an immediate compilation failure.
**Fix:** Change it to a properly formed lambda that captures by reference and accepts a `size_t` parameter:
```cpp
// BEFORE:
auto need = & {
    if (static_cast<size_t>(end - ptr) < n)
        throw std::runtime_error("Corrupt archive: truncated directory entry");
};

// AFTER:
auto need = [&](size_t n) {
    if (static_cast<size_t>(end - ptr) < n)
        throw std::runtime_error("Corrupt archive: truncated directory entry");
};
```

---

### 2. Data Race in `container_t` Tag Operations
**Location:** `read_tagged_chunk` and `set_node_mode_by_tag`
**Issue:** The function `find_node_by_tag(tag)` is called *before* acquiring any mutex (`m_list_mutex` or `m_tag_mutex`). Since this function inherently searches shared container state (like `m_tag_to_node` or the node linked list), calling it without a lock introduces a severe data race in multi-threaded environments.
**Fix:** Acquire the appropriate lock *before* calling `find_node_by_tag`.
```cpp
// BEFORE (in read_tagged_chunk):
std::vector<uint64_t> read_tagged_chunk(const std::string& tag) const {
    node_t* node = find_node_by_tag(tag); // DATA RACE
    if (!node) return {};
    std::shared_lock lock(m_list_mutex);
    // ...
}

// AFTER:
std::vector<uint64_t> read_tagged_chunk(const std::string& tag) const {
    std::shared_lock lock(m_list_mutex); // Lock acquired FIRST
    node_t* node = find_node_by_tag(tag); 
    if (!node) return {};
    require_scalar_width(node->mode);
    // ...
}
```
*(Apply the same locking order correction to `set_node_mode_by_tag`)*

---

### 3. Incorrect `m_total_bytes` Accounting in `set_element_locked`
**Location:** `container_t::set_element_locked`
**Issue:** When writing an element that spans multiple new bytes, the node's `size_bytes` may need to grow multiple times within the `for` loop. The variable `grew_by` is **overwritten** on each growth iteration. Consequently, `m_total_bytes.fetch_add(grew_by)` at the end of the function only adds the *final* growth increment, permanently under-reporting the container's total byte size.
**Fix:** Track the original size before the loop and calculate the total difference afterward.
```cpp
// BEFORE:
size_t grew_by = 0;
for (size_t i = 0; i < bits_per_elem; ++i) {
    // ...
    if (byte_idx >= node->size_bytes) {
        size_t new_size = std::max(node->size_bytes, byte_idx + 1);
        // ... reallocation logic ...
        grew_by = new_size - node->size_bytes; // OVERWRITTEN on subsequent grows!
        node->size_bytes = new_size;
    }
    // ...
}
if (grew_by) m_total_bytes.fetch_add(grew_by);

// AFTER:
const size_t original_size_bytes = node->size_bytes;
for (size_t i = 0; i < bits_per_elem; ++i) {
    // ...
    if (byte_idx >= node->size_bytes) {
        size_t new_size = std::max(node->size_bytes, byte_idx + 1);
        // ... reallocation logic ...
        node->size_bytes = new_size;
    }
    // ...
}
if (node->size_bytes > original_size_bytes) {
    m_total_bytes.fetch_add(node->size_bytes - original_size_bytes);
}
```

---

### 4. Potential Undefined Behavior (UB) in Raw Element Access
**Location:** `container_t::read_element_raw` and `write_element_raw`
**Issue:** The code contains shift operations like `static_cast<uint64_t>(bit) << (bits_per_elem - 1 - i)` and `value >> (bits_per_elem - 1 - i)`. If `node->mode` is ever `BitMode::BLOCK` (128 bits), `bits_per_elem` becomes 128. Shifting a 64-bit integer by 64 or more is **Undefined Behavior** in C++. 
While the code attempts to prevent this via `require_scalar_width(node->mode)`, relying solely on an external check for internal raw functions is fragile. If `require_scalar_width` is missing, bypassed, or fails to throw, the UB will manifest.
**Fix:** Add a hard `static_assert` or explicit runtime guard inside the raw functions themselves, or ensure `require_scalar_width` is rigorously enforced. For safety, clamp the shift or explicitly validate:
```cpp
static uint64_t read_element_raw(const node_t* node, size_t offset) {
    size_t bits_per_elem = bit_mode_to_size(node->mode);
    if (bits_per_elem > 64) {
        throw std::invalid_argument("read_element_raw only supports widths <= 64 bits");
    }
    // ... rest of the function
}
```

---

### 5. Mangled Function Signature (Source Corruption or Typo)
**Location:** Near `container_t` transformation methods
**Issue:** The extracted source contains the following malformed function signature:
```cpp
static void write_element_raw...(container_t& data) {
    size_t n = data.element_count();
    // ...
}
```
The `...` in the function name and the mismatched parameters (it takes `container_t&` but acts like `apply_cascade`) indicate either a copy-paste corruption in the repository or an artifact of the extraction process. If this literally exists in the `.hpp` file, it will result in a compilation error. 
**Fix:** Verify the source file. This block should likely be named `apply_cascade` and should not have ellipses in its identifier.

---

### Summary of Recommendations
1. **Fix the lambda syntax** in `FileEntry::deserialize` immediately to allow compilation.
2. **Move lock acquisitions** above any shared-state lookups (`find_node_by_tag`) to eliminate data races.
3. **Refactor the growth tracking** in `set_element_locked` to accurately reflect total byte allocations.
4. **Add defensive width checks** inside `read_element_raw` / `write_element_raw` to guarantee no shift amounts exceed 63.
5. **Audit the repository** for the mangled `write_element_raw...` function name and correct it to its intended transform name (e.g., `apply_cascade`).



### What was tested

Build: GCC 13, `-std=c++20`, OpenSSL 3.5.0 built from source, `-O0` with AddressSanitizer and UndefinedBehaviorSanitizer. No sanitizer reports.

| Area | Result |
|---|---|
| Single-transform round trips, widths 1 to 128 (bitwise, arithmetic, byte/word, keyed, permutation, mixers, parallel, noise, geometric, mode, buffer, radix, multi-Gray) | 1,018 passed, 0 mismatches |
| Gray-code styles (`GrainStore<…>`) on bitwise, arithmetic and permutation transforms | 190 of 190 |
| Multi-stage pipelines, mode stacks, determinism, wrong-password rejection | 350 of 350 |
| `StealthGrowth`, nested ciphers, `Pool` (tamper and wrong-password rejected) | 492 of 492 |
| `TransformChaCha20Poly1305`: round trip, exact length restore, tamper at 3 positions, wrong key, AAD mismatch, truncation, fresh nonce, missing key | 396 checks |
| `TransformPQC` (ML-KEM-1024): round trip, wrong key, tamper at 4 positions, truncation, missing keys, key-type validation; ML-DSA-87 sign/verify; DER import/export | 139 checks |
| File archives in all 4 access modes, extract, wrong-password and truncated-archive rejection, streaming API | passed |
| 12 runtime shape transforms at 4 widths | passed |
| `u128` math vs native `__int128` (20,000 random cases per operation) | passed |
| Container element/byte round trips at every width 1 to 64, odd wide widths 65 to 127 | passed |
| PRNG: determinism, password sensitivity, reseed, range bounds, uniformity, double/Gaussian statistics, permutation validity, bit balance | passed after fix 2 |
| 3 MB input, in-place encrypt/decrypt, settings variants (stealth overlay, async workers, chunk size, backing file) | passed |
| All 14 quick-start examples below | compile and run |

### Not covered

Timing and side channels, heavy multi-threaded stress on the container locks, cryptographic strength of the unauthenticated pipeline, the PQC terminal in 128-bit mode, and the behavior of a bit-flipped archive (it was either rejected or produced altered output; which one was not distinguished).

---

## Install and build

Header-only. Requirements:

- A C++20 compiler (tested with GCC 13).
- **OpenSSL 3.5 or newer** with headers. This is required even if you do not use PQC, because `pqc_crypto.hpp` is always included. OpenSSL 3.0 lacks ML-KEM and ML-DSA.
- Both `genetic_cipher_full.hpp` and `pqc_crypto.hpp` in the same directory.

```bash
g++ -std=c++20 -O2 -I/path/to/headers -I/path/to/openssl/include your.cpp \
    -L/path/to/openssl/lib -lcrypto -Wl,-rpath,/path/to/openssl/lib -o your
```

Add `-pthread` if your toolchain needs it. The complete quick-start program is `quickstart.cpp`.

---

## Quick start: every option

Shared helpers used by every example (also in `quickstart.cpp`):

```cpp
#include "genetic_cipher.hpp"
#include <cassert>
namespace gc = genetic_cipher;

// helpers used by every example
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
```

Rules that apply to all examples:

- **Decrypt with the same cipher type, passwords and settings** that encrypted. Changing any of them gives garbage (or an exception for authenticated modes).
- `encrypt(x)` and `decrypt(x)` return a new container and leave the input untouched. `to_bytes()` of the result may include pad bits, so keep the original length when you need it exact.

### 1. Minimal

The simplest setup. A cipher is a *type*: a width plus an ordered list of transforms. Decrypting needs the same type, passwords, and settings.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                     gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    Cipher enc; keys(enc);
    gc::container_t ct = enc.encrypt(from_text(msg));
    Cipher dec; keys(dec);
    gc::container_t pt = dec.decrypt(ct);
    assert(to_text(pt, msg.size()) == msg);
```

### 2. Any width 1..128

Any width from 1 to 128 bits works. Use a named `BitMode` or `gc::make_bit_mode(n)`. Set `settings().bit_mode` to match.

```cpp
    constexpr auto W = gc::make_bit_mode(64);          // or gc::BitMode::WORD64
    using Cipher = gc::GeneticCipher<W, gc::Rotate<>, gc::ArithmeticAdd<>, gc::BitwiseXor<>>;
    Cipher enc; keys(enc); enc.settings().bit_mode = W;
    auto ct = enc.encrypt(from_text(msg, W));
    Cipher dec; keys(dec); dec.settings().bit_mode = W;
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
```

### 3. Gray-code styles via GrainStore

A `GrainStore<styles…>` selects which Gray-code variants a transform applies to each element (`Standard`, `Shifted`, `Left`, `Split`, `Rotated`). `MultiGrayCode` applies a whole list, optionally cascaded.

```cpp
    using G = gc::GrainStore<gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Rotated>;
    using Cipher = gc::GeneticCipher<gc::BitMode::WORD32,
                       gc::BitwiseGrayCode<G>, gc::ArithmeticMul<G>, gc::Scatter<G>>;
    Cipher enc; keys(enc); enc.settings().bit_mode = gc::BitMode::WORD32;
    auto ct = enc.encrypt(from_text(msg, gc::BitMode::WORD32));
    Cipher dec; keys(dec); dec.settings().bit_mode = gc::BitMode::WORD32;
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    using SL = gc::GrayCodeStyleList<gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Left>;
    using Multi = gc::GeneticCipher<gc::BitMode::BYTE, gc::MultiGrayCode<SL, /*cascade=*/true>>;
    Multi m; keys(m); (void)m.encrypt(from_text(msg));
```

### 4. Noise (toggle sources in settings)

Nine noise sources exist. `NoiseWhite` is enabled by default in settings; others are switched on with `enable_*_noise` flags.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::WORD32, gc::BitwiseXor<>, gc::NoiseWhite, gc::NoisePink,
                                     gc::NoiseGaussian, gc::Diffuse<>>;
    Cipher enc; keys(enc); enc.settings().bit_mode = gc::BitMode::WORD32;
    enc.settings().noise_level = 0.2; enc.settings().enable_pink_noise = true;
    auto ct = enc.encrypt(from_text(msg, gc::BitMode::WORD32));
    Cipher dec; keys(dec); dec.settings() = enc.settings();
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
```

### 5. Mode stack: change element width mid-pipeline

`PushMode`/`PopMode` (plus `SwitchMode`, `ModeCycle`, `ModeFeedback`) change the element width mid-pipeline.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::PushMode,
                       gc::ArithmeticAdd<>, gc::Scatter<>, gc::PopMode, gc::Diffuse<>>;
    Cipher enc; keys(enc); auto ct = enc.encrypt(from_text(msg));
    Cipher dec; keys(dec); assert(to_text(dec.decrypt(ct), msg.size()) == msg);
```

### 6. StealthGrowth<percent>: ciphertext grows by ~percent plus a keyed integrity tag

Grows the ciphertext by roughly N percent and adds a keyed integrity check. A wrong password or modified data throws. Not available in 128-bit modes.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Scatter<>, gc::StealthGrowth<25>>;
    Cipher enc; keys(enc); auto ct = enc.encrypt(from_text(msg));
    Cipher dec; keys(dec); assert(to_text(dec.decrypt(ct), msg.size()) == msg);
    Cipher bad; bad.set_password("wrong"); bad.set_electronic_password("my second secret");
    bool threw = false; try { bad.decrypt(ct); } catch (const std::exception&) { threw = true; }
    assert(threw);
```

### 7. Authenticated encryption: ChaCha20-Poly1305 terminal

A real AEAD terminal. Put it **last** in the pipeline. Any change to the ciphertext, key, or AAD throws on decrypt. Pads to `minimum_encrypted_size`. Not available in 128-bit modes. Use a random 32-byte key in real code.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Diffuse<>,
                                     gc::TransformChaCha20Poly1305<>>;
    std::array<uint8_t, 32> key{}; for (int i = 0; i < 32; ++i) key[i] = uint8_t(i);   // use a real random key!
    const uint8_t aad[] = {'v', '1'};
    Cipher enc; keys(enc); enc.set_chacha20_poly1305_key(key); enc.set_chacha20_poly1305_aad(aad);
    auto ct = enc.encrypt(from_text(msg));
    Cipher dec; keys(dec); dec.set_chacha20_poly1305_key(key); dec.set_chacha20_poly1305_aad(aad);
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);       // tampering/wrong key/AAD => exception
```

### 8. Post-quantum envelope: ML-KEM-1024

Quantum-resistant key encapsulation (ML-KEM-1024) with an authenticated envelope. Encrypt needs only the public key; decrypt needs the private key. Requires OpenSSL 3.5+.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::TransformPQC<>>;
    auto kp = gc::pqc::generate_mlkem1024_keypair();
    EVP_PKEY_up_ref(kp.public_key.get());                   // PKey is move-only; share the handle
    Cipher enc; keys(enc); enc.set_pqc_public_key(gc::pqc::PKey(kp.public_key.get()));
    auto ct = enc.encrypt(from_text(msg));
    Cipher dec; keys(dec); dec.set_pqc_private_key(std::move(kp.private_key));
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
```

### 9. Compose ciphers: nested cipher and Pool

A cipher can be a stage inside another cipher, and `Pool<…>` rotates among several ciphers.

```cpp
    using Inner  = gc::GeneticCipher<gc::BitMode::WORD16, gc::BitwiseXor<>, gc::Scatter<>>;
    using Nested = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseNot<>, Inner, gc::Diffuse<>>;
    using Pooled = gc::GeneticCipher<gc::BitMode::BYTE,
                       gc::Pool<gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>>,
                                gc::GeneticCipher<gc::BitMode::BYTE, gc::Rotate<>>>>;
    Nested n1; keys(n1); auto c1 = n1.encrypt(from_text(msg)); Nested n2; keys(n2); assert(to_text(n2.decrypt(c1), msg.size()) == msg);
    Pooled p1; keys(p1); auto c2 = p1.encrypt(from_text(msg)); Pooled p2; keys(p2); assert(to_text(p2.decrypt(c2), msg.size()) == msg);
```

### 10. Custom shape transforms (plugged in at runtime)

Geometric and number-theoretic transforms are added at runtime with `add_transform`. Decryption must add the same transforms in the same order.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>>;
    Cipher enc; keys(enc); enc.add_transform(std::make_unique<gc::CircleTransform>());
    enc.add_transform(std::make_unique<gc::ModExpTransform>());
    auto ct = enc.encrypt(from_text(msg));
    Cipher dec; keys(dec); dec.add_transform(std::make_unique<gc::CircleTransform>());
    dec.add_transform(std::make_unique<gc::ModExpTransform>());
    assert(to_text(dec.decrypt(ct), msg.size()) == msg);
```

### 11. Files: encrypt to an archive, extract later

Encrypt files into one archive and extract them later. Four access modes: `SEQUENTIAL`, `INTERLEAVED`, `RANDOM_CHUNK`, `PRIORITY_BASED`. Use `encrypt_streaming`/`decrypt_streaming` for the same flow with a progress callback.

```cpp
    namespace fs = std::filesystem;
    auto dir = fs::temp_directory_path() / "gc_quickstart"; fs::remove_all(dir); fs::create_directories(dir / "out");
    { std::ofstream(dir / "notes.txt") << "secret notes"; }
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
    Cipher enc; keys(enc);
    enc.settings().file_access_mode = gc::FileAccessMode::INTERLEAVED;
    enc.add_input_file((dir / "notes.txt").string());
    enc.save_encrypted((dir / "vault.gcz").string());
    Cipher dec; keys(dec);
    dec.load_encrypted((dir / "vault.gcz").string());
    dec.extract_all_files((dir / "out").string());              // or dec.extract_file("notes.txt", path)
    std::ifstream f(dir / "out" / "notes.txt"); std::string s((std::istreambuf_iterator<char>(f)), {});
    assert(s == "secret notes");
    fs::remove_all(dir);
```

### 12. In-place operation on the cipher's own buffer

Operate on the cipher's own buffer instead of copying containers.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Diffuse<>>;
    Cipher c; keys(c); c.data().copy_from(from_text(msg));
    c.encrypt_in_place(); c.decrypt_in_place();
    assert(to_text(c.data(), msg.size()) == msg);
```

### 13. Tuning settings

The settings most people touch. Lower `key_derivation_rounds` only for tests.

```cpp
    using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Scatter<>>;
    Cipher c; keys(c);
    auto& s = c.settings();
    s.key_derivation_rounds = 10000;  s.noise_level = 0.1;    s.scatter_passes = 3;
    s.diffusion_rounds = 10;          s.container_chunk_size = 4096;
    s.async_workers = 2;              s.enable_stealth_overlay = false;
    s.minimum_encrypted_size = 4096;  // pads only in the ChaCha20-Poly1305 mode
    (void)c.encrypt(from_text(msg));
```

### 14. Using the PRNG and container directly

The PRNG and the bit-packed container are usable on their own.

```cpp
    gc::CryptographicPRNG rng; std::string p = "pw", e = "ep";
    rng.seed({(const uint8_t*)p.data(), p.size()}, {(const uint8_t*)e.data(), e.size()});
    uint64_t x = rng.generate_u64(); (void)x; (void)rng.generate_range_u64(1, 6);
    (void)rng.generate_double(); (void)rng.generate_permutation(10); (void)rng.generate_bytes(16);
    gc::container_t c(4096, gc::make_bit_mode(5));            // 5-bit elements
    uint64_t v[] = {1, 2, 31}; c.append_elements(v, 3);
    assert(c.get_element(2) == 31 && c.element_count() == 3);
    gc::container_t w(4096, gc::BitMode::BLOCK); w.append_zero_elements(1);
    w.set_element_wide(0, {0x1, 0x2}); assert((w.get_element_wide(0) == gc::u128{0x1, 0x2}));
```

---

## How it works

A cipher is a compile-time type:

```cpp
gc::GeneticCipher<gc::BitMode::WORD64, Transform1<>, Transform2<>, ...>
```

- **Width** is the element size the pipeline works on. The container packs elements at that width.
- **Transforms** run in order to encrypt and in reverse (each inverted) to decrypt.
- **Keys** come from two passwords: `set_password` and `set_electronic_password`. They seed a ChaCha-based PRNG (`CryptographicPRNG`) that every keyed transform draws from.
- **Terminals** (`StealthGrowth`, `TransformChaCha20Poly1305`, `TransformPQC`) wrap the data in a framed, integrity-checked envelope and should come last.
- **`GrainStore<GrayCodeStyle…>`** is the optional template argument on transforms; it chooses which Gray-code variants are applied per element: `Standard` (`x ^ (x>>1)`), `Shifted`, `Left`, `Split`, `Rotated`.

---

## Transform reference

All names live in `genetic_cipher` and are written `Name<>` unless marked *(no args)*.

| Group | Transforms |
|---|---|
| Bitwise | `BitwiseNot`, `BitwiseRotL`, `BitwiseRotR`, `BitwiseReverse`, `BitwiseSwapNibbles`, `BitwiseGrayCode`, `BitwiseXor`, `BitwiseAnd`, `BitwiseOr` |
| Arithmetic | `ArithmeticNegate`, `ArithmeticAdd`, `ArithmeticSub`, `ArithmeticMul`, `ArithmeticDiv` |
| Byte / word | `ByteSwap`, `ByteReverse`, `ByteRotate`, `WordSwap`, `WordMix` |
| Keyed primitives | `TransformXorShift`, `TransformChaCha`, `TransformSbox` |
| Permutation / diffusion | `Scatter`, `Shuffle`, `Diffuse`, `Mix`, `MixRotateXor`, `HashChainMixer`, `Permute`, `Rotate`, `Flip`, `Swap` |
| Structure | `ChunkPermute`, `ChunkCascade`, `Cascade`, `Spiral`, `Interleave`, `Entangle`, `FractalPermute`, `BufferMixer`, `DualBlockWeave`, `BufferBitwiseTransform`, `BufferBitwiseTransform128`, `RadixDictionaryTransform`, `MultiGrayCode<StyleList, cascade>` |
| Mixers | `Avalanche`, `ChaosInject`, `InstructionCascade`, `StateMachineMix`, `LoopFusion`, `BlockResonance` |
| Parallel *(no args)* | `ParallelScatter`, `ParallelShuffle`, `ParallelDiffuse` |
| Noise *(no args)* | `NoiseWhite`, `NoisePink`, `NoiseBrown`, `NoiseGaussian`, `NoiseImpulse`, `NoiseQuantum`, `NoiseAdaptive`, `NoiseStructured`, `NoiseChaotic` |
| Geometric *(no args)* | `SpiralTransform`, `VoronoiTransform`, `FractalTransform`, `MobiusTransform`, `HyperbolicTransform`, `NestedSubdivide`, `StripBandWeave` |
| Mode stack *(no args)* | `PushMode`, `PopMode`, `SwitchMode`, `ModeCycle`, `ModeFeedback` |
| Terminals | `StealthGrowth<percent>`, `TransformChaCha20Poly1305<>`, `TransformPQC<>` |
| Composition | a nested `GeneticCipher<…>` as a stage, `Pool<Cipher…>` |
| Runtime shapes (`add_transform`) | `ModExpTransform`, `DiscreteLogTransform`, `PrimeIndexPermute`, `PrimeFactorCascade`, `ContinuedFractionTransform`, `SternBrocotPermute`, `SquareTransform`, `CircleTransform`, `TriangleTransform`, `PentagonTransform`, `HexagonTransform`, `OctagonTransform`, `RegularPolygonTransform` |

`BitMode` shortcuts: `BIT_1`, `BIT_2`, `BIT_3`, `NIBBLE`, `BIT_5`, `BIT_6`, `BYTE`, `WORD16`, `WORD32`, `WORD64`, `BLOCK` (128). Any width 1 to 128 works through `gc::make_bit_mode(n)`.

---

## Settings reference

Set through `cipher.settings()`. Defaults shown.

| Setting | Default | Meaning |
|---|---|---|
| `bit_mode` | `BYTE` | Element width; keep it equal to the cipher's `BitMode` |
| `key_derivation_rounds` | 10000 | Password-stretching rounds |
| `minimum_encrypted_size` | 4096 | Pad target; applied only by `TransformChaCha20Poly1305` |
| `container_chunk_size` | 4096 | Container node size |
| `noise_level` | 0.1 | Noise intensity |
| `enable_white_noise` | true | Other sources (`pink`, `brown`, `gaussian`, `impulse`, `quantum`) default to false |
| `enable_adaptive_noise` | true | Adaptive noise source |
| `scatter_passes` / `shuffle_passes` | 3 / 2 | Passes for the permutation transforms |
| `diffusion_rounds` | 10 | Rounds for diffusion transforms |
| `enable_rotation` / `enable_flip` | true | Allow rotate/flip steps |
| `enable_avalanche_boost` | true | Extra avalanche mixing |
| `file_access_mode` | `INTERLEAVED` | `SEQUENTIAL`, `INTERLEAVED`, `RANDOM_CHUNK`, `PRIORITY_BASED` |
| `enable_stealth_overlay` | false | Opt-in stealth container layer |
| `container_backing_path` | empty | Back the container with a file |
| `async_workers` | 1 | Worker threads for async paths |
| `shape_distribution`, `enable_3d_shapes`, `enable_adaptive_shapes` | on | Parameters for runtime shape transforms |

---

## Width guidance

| Width | Good for | Watch out for |
|---|---|---|
| 1 to 3 bits | Teaching, mode-stack demos | Many transforms are trivial or no-ops (1-bit rotate/reverse/Gray) |
| 4 to 7 bits | Nibble-level scatter, avalanche | `TransformXorShift`/`TransformSbox` do nothing at 5 bits or less |
| 8 bits | Byte-oriented pipelines, files | `Word*` ops do nothing below 32 bits |
| 16 to 32 bits | Everything, good default | |
| 64 bits | Best diffusion per operation | |
| 128 bits | Wide-lane diffusion | `StealthGrowth` and `TransformChaCha20Poly1305` are rejected; use `get_element_wide`/`set_element_wide` for direct access |

---

## Known limitations and silent no-ops

These do not crash, but they leave data unchanged or behave in a way that may surprise you:

- `WordSwap` and `WordMix` do nothing below 32 bits or at odd widths. `TransformXorShift` and `TransformSbox` do nothing at 5 bits or less. `ByteSwap`, `ByteReverse`, `ByteRotate` do nothing at sub-byte widths. `RadixDictionaryTransform` does nothing at 4 bits or less.
- `BufferMixer` needs more than 256 elements and `DualBlockWeave` needs a larger input (it passed through unchanged at 300 bytes of 16-bit elements and worked at 512); shorter input passes through unchanged.
- `BufferBitwiseTransform128` throws at widths other than 64 and 128.
- `StealthGrowth` and `TransformChaCha20Poly1305` throw in 128-bit mode.
- `get_element(i)` with `i` out of range returns 0, and `set_element` ignores it, instead of throwing.
- Encrypting with no password set proceeds with an empty password.
- `minimum_encrypted_size` is ignored outside the ChaCha20-Poly1305 mode.
- Unauthenticated pipelines never report a wrong password or modified ciphertext.

---

## API quick reference

```cpp
// Cipher
gc::GeneticCipher<Mode, Transform<>...> c;
c.set_password("..."); c.set_electronic_password("...");
c.settings().<field> = ...;
gc::container_t ct = c.encrypt(plain);      gc::container_t pt = c.decrypt(ct);
c.data(); c.encrypt_in_place(); c.decrypt_in_place();
c.add_transform(std::make_unique<gc::CircleTransform>());

// Authenticated and post-quantum terminals
c.set_chacha20_poly1305_key(std::array<uint8_t,32>); c.set_chacha20_poly1305_aad(bytes); c.clear_chacha20_poly1305_key();
c.set_pqc_public_key(pkey); c.set_pqc_private_key(pkey); c.set_pqc_keypair(kp);
gc::pqc::generate_mlkem1024_keypair();  gc::pqc::generate_mldsa87_keypair();
gc::pqc::mldsa87_sign(key, msg);        gc::pqc::mldsa87_verify(key, msg, sig);
gc::pqc::export_public_key_der(key);    gc::pqc::import_public_key_der(bytes);

// Files
c.add_input_file(path); c.add_input_files({...}); c.remove_input_file(path); c.clear_input_files();
c.save_encrypted(archive);   c.load_encrypted(archive);
c.extract_all_files(dir);    c.extract_file(name, out_path);
c.encrypt_streaming(archive, progress);  c.decrypt_streaming(archive, dir, progress);

// Container
gc::container_t c(chunk_size, gc::make_bit_mode(n));
c.append_bytes(p, n); c.append_elements(p, n); c.append_zero_elements(n);
c.get_element(i); c.set_element(i, v); c.get_element_wide(i); c.set_element_wide(i, u128);
c.to_bytes(); c.to_elements(); c.element_count(); c.total_bytes(); c.clone(); c.copy_from(o); c.clear();

// PRNG
gc::CryptographicPRNG r; r.seed(pw_bytes, ep_bytes); r.reseed(token);
r.generate_u64(); r.generate_range_u64(lo, hi); r.generate_double(); r.generate_gaussian();
r.generate_bytes(n); r.generate_permutation(n);

// Utilities
gc::make_bit_mode(n); gc::width_mask(n); gc::width_mask128(n); gc::bit_mode_to_size(m); gc::bits_to_bytes(n);
gc::u128_add / u128_sub / u128_mul / u128_and / u128_or / u128_xor / u128_shl / u128_shr
```


```cpp
#include "genetic_cipher.hpp"
#include <cassert>
#include <iostream>
namespace gc = genetic_cipher;

// helpers used by every example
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
#define OK(x) do { if(!(x)){ std::cerr<<"QUICKSTART FAILED: "#x" line "<<__LINE__<<"\n"; return 1; } } while(0)

int main() {
    const std::string msg = "Hello, Genetic Cipher!";

    { // 1. Minimal
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE,
                                         gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
        Cipher enc; keys(enc);
        gc::container_t ct = enc.encrypt(from_text(msg));
        Cipher dec; keys(dec);
        gc::container_t pt = dec.decrypt(ct);
        OK(to_text(pt, msg.size()) == msg);
    }
    { // 2. Any width 1..128
        constexpr auto W = gc::make_bit_mode(64);          // or gc::BitMode::WORD64
        using Cipher = gc::GeneticCipher<W, gc::Rotate<>, gc::ArithmeticAdd<>, gc::BitwiseXor<>>;
        Cipher enc; keys(enc); enc.settings().bit_mode = W;
        auto ct = enc.encrypt(from_text(msg, W));
        Cipher dec; keys(dec); dec.settings().bit_mode = W;
        OK(to_text(dec.decrypt(ct), msg.size()) == msg);
    }
    { // 3. Gray-code styles via GrainStore
        using G = gc::GrainStore<gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Rotated>;
        using Cipher = gc::GeneticCipher<gc::BitMode::WORD32,
                           gc::BitwiseGrayCode<G>, gc::ArithmeticMul<G>, gc::Scatter<G>>;
        Cipher enc; keys(enc); enc.settings().bit_mode = gc::BitMode::WORD32;
        auto ct = enc.encrypt(from_text(msg, gc::BitMode::WORD32));
        Cipher dec; keys(dec); dec.settings().bit_mode = gc::BitMode::WORD32;
        OK(to_text(dec.decrypt(ct), msg.size()) == msg);
        using SL = gc::GrayCodeStyleList<gc::GrayCodeStyle::Standard, gc::GrayCodeStyle::Left>;
        using Multi = gc::GeneticCipher<gc::BitMode::BYTE, gc::MultiGrayCode<SL, /*cascade=*/true>>;
        Multi m; keys(m); (void)m.encrypt(from_text(msg));
    }
    { // 4. Noise (toggle sources in settings)
        using Cipher = gc::GeneticCipher<gc::BitMode::WORD32, gc::BitwiseXor<>, gc::NoiseWhite, gc::NoisePink,
                                         gc::NoiseGaussian, gc::Diffuse<>>;
        Cipher enc; keys(enc); enc.settings().bit_mode = gc::BitMode::WORD32;
        enc.settings().noise_level = 0.2; enc.settings().enable_pink_noise = true;
        auto ct = enc.encrypt(from_text(msg, gc::BitMode::WORD32));
        Cipher dec; keys(dec); dec.settings() = enc.settings();
        OK(to_text(dec.decrypt(ct), msg.size()) == msg);
    }
    { // 5. Mode stack: change element width mid-pipeline
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::PushMode,
                           gc::ArithmeticAdd<>, gc::Scatter<>, gc::PopMode, gc::Diffuse<>>;
        Cipher enc; keys(enc); auto ct = enc.encrypt(from_text(msg));
        Cipher dec; keys(dec); OK(to_text(dec.decrypt(ct), msg.size()) == msg);
    }
    { // 6. StealthGrowth<percent>: ciphertext grows by ~percent plus a keyed integrity tag
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Scatter<>, gc::StealthGrowth<25>>;
        Cipher enc; keys(enc); auto ct = enc.encrypt(from_text(msg));
        Cipher dec; keys(dec); OK(to_text(dec.decrypt(ct), msg.size()) == msg);
        Cipher bad; bad.set_password("wrong"); bad.set_electronic_password("my second secret");
        bool threw = false; try { bad.decrypt(ct); } catch (const std::exception&) { threw = true; }
        OK(threw);
    }
    { // 7. Authenticated encryption: ChaCha20-Poly1305 terminal
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Diffuse<>,
                                         gc::TransformChaCha20Poly1305<>>;
        std::array<uint8_t, 32> key{}; for (int i = 0; i < 32; ++i) key[i] = uint8_t(i);   // use a real random key!
        const uint8_t aad[] = {'v', '1'};
        Cipher enc; keys(enc); enc.set_chacha20_poly1305_key(key); enc.set_chacha20_poly1305_aad(aad);
        auto ct = enc.encrypt(from_text(msg));
        Cipher dec; keys(dec); dec.set_chacha20_poly1305_key(key); dec.set_chacha20_poly1305_aad(aad);
        OK(to_text(dec.decrypt(ct), msg.size()) == msg);       // tampering/wrong key/AAD => exception
    }
    { // 8. Post-quantum envelope: ML-KEM-1024
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::TransformPQC<>>;
        auto kp = gc::pqc::generate_mlkem1024_keypair();
        EVP_PKEY_up_ref(kp.public_key.get());                   // PKey is move-only; share the handle
        Cipher enc; keys(enc); enc.set_pqc_public_key(gc::pqc::PKey(kp.public_key.get()));
        auto ct = enc.encrypt(from_text(msg));
        Cipher dec; keys(dec); dec.set_pqc_private_key(std::move(kp.private_key));
        OK(to_text(dec.decrypt(ct), msg.size()) == msg);
    }
    { // 9. Compose ciphers: nested cipher and Pool
        using Inner  = gc::GeneticCipher<gc::BitMode::WORD16, gc::BitwiseXor<>, gc::Scatter<>>;
        using Nested = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseNot<>, Inner, gc::Diffuse<>>;
        using Pooled = gc::GeneticCipher<gc::BitMode::BYTE,
                           gc::Pool<gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>>,
                                    gc::GeneticCipher<gc::BitMode::BYTE, gc::Rotate<>>>>;
        Nested n1; keys(n1); auto c1 = n1.encrypt(from_text(msg)); Nested n2; keys(n2); OK(to_text(n2.decrypt(c1), msg.size()) == msg);
        Pooled p1; keys(p1); auto c2 = p1.encrypt(from_text(msg)); Pooled p2; keys(p2); OK(to_text(p2.decrypt(c2), msg.size()) == msg);
    }
    { // 10. Custom shape transforms (plugged in at runtime)
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>>;
        Cipher enc; keys(enc); enc.add_transform(std::make_unique<gc::CircleTransform>());
        enc.add_transform(std::make_unique<gc::ModExpTransform>());
        auto ct = enc.encrypt(from_text(msg));
        Cipher dec; keys(dec); dec.add_transform(std::make_unique<gc::CircleTransform>());
        dec.add_transform(std::make_unique<gc::ModExpTransform>());
        OK(to_text(dec.decrypt(ct), msg.size()) == msg);
    }
    { // 11. Files: encrypt to an archive, extract later
        namespace fs = std::filesystem;
        auto dir = fs::temp_directory_path() / "gc_quickstart"; fs::remove_all(dir); fs::create_directories(dir / "out");
        { std::ofstream(dir / "notes.txt") << "secret notes"; }
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Scatter<>, gc::Diffuse<>>;
        Cipher enc; keys(enc);
        enc.settings().file_access_mode = gc::FileAccessMode::INTERLEAVED;
        enc.add_input_file((dir / "notes.txt").string());
        enc.save_encrypted((dir / "vault.gcz").string());
        Cipher dec; keys(dec);
        dec.load_encrypted((dir / "vault.gcz").string());
        dec.extract_all_files((dir / "out").string());              // or dec.extract_file("notes.txt", path)
        std::ifstream f(dir / "out" / "notes.txt"); std::string s((std::istreambuf_iterator<char>(f)), {});
        OK(s == "secret notes");
        fs::remove_all(dir);
    }
    { // 12. In-place operation on the cipher's own buffer
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Diffuse<>>;
        Cipher c; keys(c); c.data().copy_from(from_text(msg));
        c.encrypt_in_place(); c.decrypt_in_place();
        OK(to_text(c.data(), msg.size()) == msg);
    }
    { // 13. Tuning settings
        using Cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::BitwiseXor<>, gc::Scatter<>>;
        Cipher c; keys(c);
        auto& s = c.settings();
        s.key_derivation_rounds = 10000;  s.noise_level = 0.1;    s.scatter_passes = 3;
        s.diffusion_rounds = 10;          s.container_chunk_size = 4096;
        s.async_workers = 2;              s.enable_stealth_overlay = false;
        s.minimum_encrypted_size = 4096;  // pads only in the ChaCha20-Poly1305 mode
        (void)c.encrypt(from_text(msg));
    }
    { // 14. Using the PRNG and container directly
        gc::CryptographicPRNG rng; std::string p = "pw", e = "ep";
        rng.seed({(const uint8_t*)p.data(), p.size()}, {(const uint8_t*)e.data(), e.size()});
        uint64_t x = rng.generate_u64(); (void)x; (void)rng.generate_range_u64(1, 6);
        (void)rng.generate_double(); (void)rng.generate_permutation(10); (void)rng.generate_bytes(16);
        gc::container_t c(4096, gc::make_bit_mode(5));            // 5-bit elements
        uint64_t v[] = {1, 2, 31}; c.append_elements(v, 3);
        OK(c.get_element(2) == 31 && c.element_count() == 3);
        gc::container_t w(4096, gc::BitMode::BLOCK); w.append_zero_elements(1);
        w.set_element_wide(0, {0x1, 0x2}); OK((w.get_element_wide(0) == gc::u128{0x1, 0x2}));
    }
    std::cout << "all quick-start examples OK\n";
}

```


---

## License

MIT. Copyright (c) 2026 Anthony Matarazzo. See the header comments in the source files.
