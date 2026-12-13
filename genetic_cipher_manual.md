# Genetic Cipher Production Manual

**Version 2.0.0 — Companion to `genetic_cipher.hpp`, `pqc_crypto.hpp`, `genetic_prng.hpp`, `genetic_cipher_prng_adapter.hpp`, and `gcgen.cpp`**

---

## Part 0: The Shared Template File

Every example in this manual is short because the boilerplate lives in one shared file. The template supplies includes, hex formatting, file I/O, and a default `main`. The examples contain the actual cipher, PQC, and pool calls.

### 0.1 `template_app.hpp`

```cpp
// template_app.hpp — shared scaffolding for all manual examples.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace demo {

using Bytes = std::vector<std::uint8_t>;

inline Bytes text(const char* s)        { return Bytes(s, s + std::strlen(s)); }
inline Bytes text(const std::string& s) { return Bytes(s.begin(), s.end()); }

inline Bytes slurp(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + path);
    return Bytes(std::istreambuf_iterator<char>(f), {});
}
inline void spit(const std::string& path, std::span<const std::uint8_t> data) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("cannot create " + path);
    f.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
}

inline std::string hex(std::span<const std::uint8_t> b) {
    static constexpr char d[] = "0123456789abcdef";
    std::string s; s.reserve(b.size() * 2);
    for (auto c : b) { s.push_back(d[c >> 4]); s.push_back(d[c & 15]); }
    return s;
}
inline std::string hex(const Bytes& b) { return hex(std::span<const std::uint8_t>(b)); }

inline const char* arg(int argc, char** argv, int i, const char* dflt) {
    return (i < argc) ? argv[i] : dflt;
}

} // namespace demo

#ifdef DEMO_MAIN
int main(int argc, char** argv) {
    try { return demo_run(argc, argv); }
    catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
#endif
```

Each example defines `int demo_run(int argc, char** argv);` and compiles with `-DDEMO_MAIN=1`. Compilation for every example:

```bash
g++ -std=c++20 -O2 -DDEMO_MAIN=1 \
    -I. -I/path/to/headers \
    example.cpp template_app.cpp \
    -lcrypto -lpthread \
    -o example
```

---

## Part I: What the Genetic Cipher Provides

`genetic_cipher.hpp` defines a templated deterministic-mixing cipher, `GeneticCipherT`, plus the containers and metadata structures it uses. The cipher is **not** a standard construction and has no published cryptanalysis. Its security rests on the PQC-delivered key and on the mixing properties of the transform pipeline. Treat it as a high-throughput obfuscation layer, not as a replacement for AES-GCM or ChaCha20-Poly1305. The PQC layer in Part III provides the actual confidentiality guarantee.

### I.1 The Cipher Type

```cpp
template<typename ModeList, BitMode InitialMode, typename... Operations>
class GeneticCipherT;
```

| Template parameter | Meaning | Typical value |
|--------------------|---------|---------------|
| `ModeList` | Pool of element widths the cipher may switch between | `DefaultBitModes` (1,2,3,4,8,16,32,64) |
| `InitialMode` | Element width at construction | `BitMode::BYTE` |
| `Operations...` | Ordered list of transform stages | `BitwiseXor`, `Rotate`, `Flip` |

The operation list is the wire format. Encryption applies the stages in order; decryption applies the inverse in reverse order. Every operation type in the header is a class template parameterised on element width and (for some) on a grain store or mixer pack. The header supplies scalar transforms (1–64 bit) and wide accessors (1–128 bit). Elements wider than 64 bits use `get_element_wide`/`set_element_wide` and cannot be combined with the scalar transforms.

### I.2 Element Widths and Modes

| Mode | Bits | Scalar transforms allowed |
|------|------|---------------------------|
| `BIT_1` … `NIBBLE` | 1–4 | yes |
| `BIT_5`, `BIT_6` | 5–6 | yes |
| `BYTE` | 8 | yes |
| `WORD16`, `WORD32`, `WORD64` | 16–64 | yes |
| `BLOCK` | 128 | no — use wide accessors |

`make_bit_mode(n)` builds a mode from an integer; `width_mask(n)` returns the scalar mask; `modular_t{bits}` and `modular128_t{bits}` provide arithmetic modulo `2^bits`. `BitModeList<...>` is the pool the cipher may switch between at runtime via the mode operations (`PushMode`, `PopMode`, `SwitchMode`, `ModeCycle`, `ModeFeedback`).

### I.3 The Container

`container_t` is the element store. It holds a linked list of nodes, each with its own bit mode and optional tag. Element access is bit-packed MSB-first. The container supports:

- `append_elements(const uint64_t*, size_t, tag)` — bulk append in the current global mode.
- `get_element(i)` / `set_element(i, v)` — scalar access (1–64 bit).
- `get_element_wide(i)` / `set_element_wide(i, u128)` — wide access (1–128 bit).
- `get_byte(i)` / `set_byte(i, v)` — byte access over the packed stream.
- `begin_bulk()` / `end_bulk()` — snapshot the whole container into a flat vector, let the caller mutate it, write it back. `bulk_guard` is the RAII wrapper and **must** be used in application code: a throw between begin and end leaves the mutex locked and deadlocks later operations.
- `to_bytes()` / `append_bytes(...)` — byte stream conversion.
- `set_backing_path(path)` / `flush()` / `reload()` — file-backed mode.
- `stealth_data()` / `has_stealth()` / `clear_stealth()` — optional child container for hidden payloads.

The container is thread-safe for the locked accessors and for one bulk window at a time. Two threads cannot open bulk windows concurrently; `begin_bulk` takes `m_bulk_mutex` and holds it until `end_bulk`.

### I.4 Settings

`EncryptionSettings` controls pipeline behaviour. The fields that `gcgen` marks as `pipeline` are read by the cipher; those marked `inert` in `settings_table()` are declared but never read by the current header. `gcgen` emits inert settings as comments and warns about them.

| Field | Type | Effect |
|-------|------|--------|
| `scatter_passes` | integer | Pipeline |
| `shuffle_passes` | integer | Pipeline |
| `diffusion_rounds` | integer | Pipeline |
| `noise_level` | real | Pipeline |
| `enable_rotation`, `enable_flip` | bool | Pipeline |
| `parallel_threads` | integer | Pipeline |
| `minimum_encrypted_size` | integer | Pipeline |
| `shape_distribution.*` | mixed | Pipeline |
| `chunk_size`, `file_access_mode` | mixed | I/O |
| `window_size`, `stream_buffer_size`, `read_buffer_size`, `container_chunk_size` | integer | Inert |
| `key_derivation_rounds`, `preserve_timestamps`, `enable_avalanche_boost`, `delete_input_after_encryption` | mixed | Inert |
| `enable_3d_shapes`, `enable_adaptive_shapes`, `enable_*_noise` | bool | Inert |

### I.5 The Directory Format

`DirectoryManager` stores `FileEntry` records for archives. `serialize()` writes a version header, file count, directory hash, and one entry per file. `deserialize_and_verify()` returns `false` on any integrity failure and clears the directory. `FileEntry` carries filename, original path, sizes, offsets, hash, timestamp, chunk map, stored mode, and access mode. The directory hash is order-independent (it sorts filenames before hashing), so a reload produces the same hash.

### I.6 Example — Hand-Written Cipher Object

**`example_cipher_basic.cpp`:**

```cpp
#include "template_app.hpp"
#include "genetic_cipher.hpp"
#include <iostream>

using MyCipher = genetic_cipher::GeneticCipherT<
    genetic_cipher::DefaultBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::BitwiseXor,
    genetic_cipher::Rotate,
    genetic_cipher::SelectablePrng<genetic_prng::EnhancedPrng>>;

int demo_run(int, char**) {
    const demo::Bytes pt = demo::text("embedded plaintext; no file needed");
    const std::string pw = "password", ep = "electronic-password";

    MyCipher enc;
    enc.seed(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size()),
             std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size()));
    const auto ct = enc.encrypt(pt);

    MyCipher dec;
    dec.seed(/* same seeds */);
    const auto out = dec.decrypt(ct);

    std::cout << "plaintext  (" << pt.size() << " B): "
              << std::string(pt.begin(), pt.end()) << "\n"
              << "ciphertext (" << ct.size() << " B): "
              << demo::hex(ct).substr(0, 48) << "...\n"
              << "roundtrip: " << (out == pt ? "OK" : "FAILED") << "\n";
    return out == pt ? 0 : 2;
}
```

The cipher is default-constructible; `seed` initialises the PRNG adapter from the two byte spans. `encrypt`/`decrypt` take and return `std::vector<uint8_t>`. The embedded text means the example needs no external file.

---

## Part II: `gcgen` — Component Generation

`gcgen` reads a `.gc` definition and emits a complete component: a `_core.hpp` with the cipher type aliases, a `_component.cpp` with the C ABI, a `_loader.hpp` with an embedded SHA-256 and dlopen wrapper, and optional Python, test, console, file-processor, and socket targets. It is a build-time tool, standard-library only, and does **not** read existing `.hpp` files across invocations. Each run produces a complete component from one definition.

### II.1 The `.gc` Format

The file begins with a required `/* … */` comment block, then indentation-structured sections. Tabs are forbidden. Indented lines under an operation become its parameters.

```
/* Example: minimal xor+rotate cipher. */
component roundtrip
    version 1.0.0
    prng CryptographicPRNG

targets emit-only

settings
    minimum_encrypted_size 4096
    scatter_passes 3

pipeline
    width byte
    xor
    rotate
```

Sections: `component`, `build`, `targets`, `declares`, `settings`, `params`, `pipeline`, `cipher`, `pool`. Each has a fixed key set defined in the parser. An unknown key or operation is a hard error — the parser is deliberately strict because an unregistered tag would be a silent no-op in both encryption and decryption.

### II.2 CLI

```
gcgen --input FILE       .gc definition
      --pipeline TEXT    inline definition (alternative to --input)
      --out DIR          output root (default ./build)
      --log FILE         append log
      --platform NAME    output subdirectory label
      --prng NAME        override the .gc prng setting
      --target NAME      override the .gc targets list (repeatable)
      --emit-only        generate sources, stop before compilation
      --run-tests        build and run the harness
      --verbose          echo compiler output
```

Supported `--prng` values, exactly as listed in `main`: `CryptographicPRNG`, `GeneticPrng`, `LegacyGeneticPrng`, `EnhancedPrng`, `ChaChaPrng`, `UltimatePrng`. Any other value is rejected before emission.

### II.3 Generated Output

Without `--emit-only`, one run writes:

```
build/roundtrip/linux/
├── roundtrip_core.hpp
├── roundtrip_component.cpp
├── roundtrip_loader.hpp
├── roundtrip.py             (target python)
├── roundtrip_tests.cpp      (target tests)
├── roundtrip_console.cpp    (target console)
├── roundtrip_files.cpp      (target fileproc)
├── roundtrip_socket.cpp     (target socket)
├── libroundtrip.so
└── libroundtrip_socket.so   (target socket)
```

`_loader.hpp` is emitted twice: first with a 64-zero placeholder hash, then after `sha256_file(libpath)` with the real value. The second emission overwrites the first at the same path.

**Generated `_core.hpp` (type-alias portion, abridged):**

```cpp
#pragma once
#include "genetic_prng.hpp"
#include "genetic_cipher_prng_adapter.hpp"
#define GENETIC_CIPHER_PRNG_TYPE genetic_cipher::CryptographicPRNG
#include "genetic_cipher.hpp"
#undef GENETIC_CIPHER_PRNG_TYPE

namespace gc = genetic_cipher;
using selected_prng_t = genetic_cipher::CryptographicPRNG;

namespace roundtrip_core {

gc::EncryptionSettings base_settings() {
    gc::EncryptionSettings s;
    s.minimum_encrypted_size = 4096;
    s.scatter_passes = 3;
    return s;
}

using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::BitwiseXor,
    gc::Rotate
>;

inline constexpr size_t kWidthBits = 8;
inline constexpr size_t kParamCount = 0;
// ... params_schema, canonical_params, extend_ep, transform ...

} // namespace roundtrip_core
```

The `#define GENETIC_CIPHER_PRNG_TYPE … #undef` pair scopes the backend selection to the `#include` and cannot leak into the rest of the translation unit. `transform(pw, pwlen, ep, eplen, pv, plen, in, inlen, fwd)` is the single entry point: it canonicalises the params TLV, extends the electronic password with the canonical blob, builds a `container_t`, seeds `pipeline_t`, and runs `encrypt_container` or `decrypt_container`.

**Generated `_component.cpp` (abridged):**

```cpp
#include "roundtrip_core.hpp"
namespace core = roundtrip_core;

#if defined(_WIN32)
# define GC_EXPORT extern "C" __declspec(dllexport)
#else
# define GC_EXPORT extern "C" __attribute__((visibility("default")))
#endif

enum { GC_OK=0, GC_TOO_SMALL=1, GC_EMPTY=-1, GC_FAIL=-2, GC_ARG=-3 };
static thread_local std::string g_err;

GC_EXPORT const char* gc_last_error(void)        { return g_err.c_str(); }
GC_EXPORT const char* gc_params_schema(void)     { return core::params_schema(); }
GC_EXPORT uint32_t    gc_abi_version(void)       { return 1; }
GC_EXPORT const char* gc_component_name(void)    { return "roundtrip"; }
GC_EXPORT const char* gc_component_version(void) { return "1.0.0"; }
GC_EXPORT const char* gc_prng_name(void)         { return "CryptographicPRNG"; }
GC_EXPORT uint64_t    gc_width_bits(void)        { return core::kWidthBits; }
GC_EXPORT uint64_t    gc_stage_count(void)       { return core::pipeline_t::operation_count; }

GC_EXPORT int gc_encrypt(...) { return run_ex(..., true);  }
GC_EXPORT int gc_decrypt(...) { return run_ex(..., false); }
```

### II.4 Multiple Ciphers and Pools

A `.gc` may declare several named ciphers and a pool that round-robins them. Each cipher has its own `settings` and `pipeline`. The pool selects a cipher and a round count from a deterministic PRNG schedule.

```
/* Three ciphers composed by a pool. */
component multicipher
    version 2.0.0
    prng UltimatePrng

targets emit-only

cipher fast
    pipeline
        width byte
        xor
        rotate

cipher deep
    pipeline
        width byte
        xor
        rotate
        flip

cipher wide
    pipeline
        width word16
        xor
        word_mix

pool main
    seed 0xDEADBEEFCAFEBABE
    run 1 4
    member fast
    member deep
    member wide
```

The generated `_core.hpp` contains `fast_t`, `deep_t`, `wide_t`, `pipeline_t` (equal to the first cipher), the `member_settings<I>()` specialisations, and:

```cpp
using pool_main_t = gc_pool_t<fast_t, deep_t, wide_t>;
```

The `gc_pool_t` template (emitted alongside) implements `schedule(seed, rounds, lo, hi)` and `apply(container, seed, rounds, lo, hi, fwd, key, canon)`. The schedule depends only on `(seed, rounds, lo, hi, N)`, so decryption regenerates it and walks it backwards.

### II.5 Loader Header

The loader embeds `kExpectedSha256`, `kLibraryFile`, and `kAbiVersion`, and provides `component` with `apply()` and `apply_pool()`. On construction it verifies the library’s SHA-256 and checks the ABI version. A mismatch throws before any symbol is resolved.

```cpp
namespace gc_loader_roundtrip {
class component {
public:
    using crypt_fn   = int(*)(const uint8_t*,size_t,const uint8_t*,size_t,
                              const uint8_t*,size_t,uint8_t*,size_t,size_t*);
    using crypt_ex_fn= int(*)(const uint8_t*,size_t,const uint8_t*,size_t,
                              const uint8_t*,size_t,const uint8_t*,size_t,
                              uint8_t*,size_t,size_t*);
    using pool_fn    = int(*)(uint64_t,uint64_t,uint64_t,
                              const uint8_t*,size_t,const uint8_t*,size_t,
                              const uint8_t*,size_t,uint8_t*,size_t,size_t*);
    // ...
    std::vector<uint8_t> apply(crypt_fn fn, const std::string& pw,
                               const std::string& ep,
                               const uint8_t* in, size_t n) const;
    std::vector<uint8_t> apply_pool(pool_fn fn, uint64_t which, uint64_t rounds,
                                    uint64_t seed, const std::string& pw,
                                    const std::string& ep,
                                    const uint8_t* in, size_t n) const;
};
}
```

The loader’s hash check is explicitly **tamper detection, not prevention**. Anyone who can rewrite the shared library can also rewrite the expected hash in the header.

### II.6 Example — Calling a Generated Component

**`example_component.cpp`:**

```cpp
#include "template_app.hpp"
#include "roundtrip_core.hpp"
#include <iostream>

int demo_run(int, char**) {
    const demo::Bytes pt = demo::text("generated component roundtrip");
    const std::string pw = "pw", ep = "ep";

    const auto ct = roundtrip_core::transform(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size(),
        reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size(),
        nullptr, 0, pt.data(), pt.size(), true);

    const auto out = roundtrip_core::transform(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size(),
        reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size(),
        nullptr, 0, ct.data(), ct.size(), false);

    std::cout << "ciphertext " << ct.size() << " B, roundtrip "
              << (out == pt ? "OK" : "FAILED") << "\n";
    return out == pt ? 0 : 2;
}
```

`roundtrip_core::transform` is emitted directly into `_core.hpp`. The first call encrypts, the second decrypts. `_loader.hpp` is not used here; it is for the shared-library path where the component is loaded at runtime.

---

## Part III: PQC Envelope Layer

`pqc_crypto.hpp` provides ML-KEM-1024 key encapsulation, ML-DSA-87 signatures, HKDF-SHA384, AES-256-GCM, and ChaCha20-Poly1305. It requires OpenSSL 3.5+ with a provider exposing ML-KEM-1024 and ML-DSA-87. The header does not implement PQC math; it is an EVP integration layer.

The only authenticated confidentiality in this library comes from this layer. The genetic cipher’s key should arrive inside an ML-KEM envelope, not from a user password.

### III.1 The Envelope Format

`seal(recipient_pub, plaintext, external_aad)` produces:

```
"GCPQ" | version:u8 | kem_id:u8 | flags:u16 | kem_ct_len:u32 |
nonce[12] | ciphertext_len:u64 | kem_ciphertext | ciphertext | tag[16]
```

The fixed header, KEM ciphertext, and `external_aad` are authenticated by AES-256-GCM. The AES key is HKDF-SHA384 of the ML-KEM shared secret, salted with the envelope nonce and bound to a fixed info string. `open` recomputes the AAD, decapsulates, derives, and decrypts. Any modification to any field causes `open` to throw before returning plaintext.

### III.2 Key Lifecycle

```cpp
using namespace genetic_cipher::pqc;

KeyPair kem = generate_mlkem1024_keypair();
Bytes pub_der = export_public_key_der(kem.public_key.get());

// Sender:
PKey recipient_pub = import_public_key_der(pub_der);
Bytes envelope = seal(recipient_pub.get(), plaintext, aad);

// Recipient:
Bytes recovered = open(kem.private_key.get(), envelope, aad);
```

`KeyPair` holds both halves as `unique_ptr<EVP_PKEY>`. Copy is deleted. Private DER export uses `i2d_PrivateKey`, not `i2d_PUBKEY`.

### III.3 Signatures

```cpp
KeyPair signer = generate_mldsa87_keypair();
Bytes sig = mldsa87_sign(signer.private_key.get(), message);
bool ok  = mldsa87_verify(signer.public_key.get(), message, sig);
```

ML-DSA-87 signatures are several kilobytes. The header does not pre-hash or stream; the caller must chunk large messages.

### III.4 ChaCha20-Poly1305 Helpers

`chacha20poly1305_seal(key, plaintext, aad)` and `chacha20poly1305_open(key, envelope, aad)` are symmetric AEAD for cases with a pre-shared 32-byte key. Envelope: `nonce[12] | ciphertext | tag[16]`. AAD is authenticated but not stored. The `chacha_aead` terminal operation in `genetic_cipher.hpp` uses these.

### III.5 What the Layer Does Not Do

No certificate chains, no X.509 path validation, no hybrid classical+PQC key exchange. It is pure PQC. If your threat model requires hybrid key establishment, compose it yourself.

---

## Part IV: A PQC-Wrapped Genetic Cipher Object

This example shows the recommended production pattern: an ephemeral cipher key generated with `RAND_bytes`, sealed to the recipient’s ML-KEM public key, used to seed a hand-written `GeneticCipherT`, and recovered on the receiving side by opening the envelope first.

**`example_pqc_cipher.cpp`:**

```cpp
#include "template_app.hpp"
#include "pqc_crypto.hpp"
#include "genetic_cipher.hpp"
#include "genetic_prng.hpp"
#include "genetic_cipher_prng_adapter.hpp"
#include <iostream>

using MyPrng = genetic_cipher::SelectablePrng<genetic_prng::EnhancedPrng>;

using MyCipher = genetic_cipher::GeneticCipherT<
    genetic_cipher::DefaultBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::BitwiseXor,
    genetic_cipher::Rotate,
    MyPrng>;

int demo_run(int, char**) {
    using namespace genetic_cipher::pqc;

    // 1. Recipient generates once, offline. Public key distributed.
    KeyPair kem = generate_mlkem1024_keypair();
    const Bytes pub_der = export_public_key_der(kem.public_key.get());

    // 2. Sender imports the public key.
    PKey recipient_pub = import_public_key_der(pub_der);

    // 3. Embedded plaintext.
    const demo::Bytes pt = demo::text(
        "PQC-wrapped genetic cipher: the cipher key arrives inside the envelope.");

    // 4. Ephemeral 32-byte cipher key, CSPRNG.
    std::array<std::uint8_t, 32> ephemeral{};
    if (RAND_bytes(ephemeral.data(), 32) != 1)
        throw std::runtime_error(openssl_error("RAND_bytes"));

    // 5. Seal the ephemeral key to the recipient.
    const demo::Bytes aad = demo::text("session-2026-02-14");
    Bytes envelope = seal(recipient_pub.get(),
        std::span<const std::uint8_t>(ephemeral.data(), 32),
        std::span<const std::uint8_t>(aad));

    // 6. Seed the cipher from the ephemeral key, encrypt.
    MyCipher enc;
    enc.seed(std::span<const std::uint8_t>(ephemeral.data(), 32), {});
    const demo::Bytes ct = enc.encrypt(pt);

    // 7. Recipient opens the envelope, seeds its own cipher, decrypts.
    Bytes recovered_key = open(kem.private_key.get(),
        std::span<const std::uint8_t>(envelope),
        std::span<const std::uint8_t>(aad));

    MyCipher dec;
    dec.seed(std::span<const std::uint8_t>(recovered_key), {});
    const demo::Bytes out = dec.decrypt(ct);

    std::cout << "envelope   : " << envelope.size()  << " B\n"
              << "ciphertext : " << ct.size()        << " B\n"
              << "recovered  : " << out.size()       << " B\n"
              << "roundtrip  : " << (out == pt ? "OK" : "FAILED") << "\n";
    return out == pt ? 0 : 2;
}
```

The order is PQC first: `seal` authenticates the ephemeral key before the genetic cipher ever sees it. `open` authenticates before returning the key; a modified envelope throws and no decryption is attempted. `OPENSSL_cleanse` of the shared secret and derived key happens inside `seal`/`open`; the caller does not need to wipe those.

---

## Part V: A Pool Object, Encapsulated

Two ways to obtain a pool: hand-written `RoundRobinSkipEngine` over child PRNGs, or a `gcgen`-generated `gc_pool_t` over named ciphers. Both are shown here.

### V.1 Hand-Written `RoundRobinSkipEngine`

`genetic_prng.hpp` exposes `RoundRobinSkipEngine<Children...>` and the alias `UltimatePrng = RoundRobinSkipEngine<EnhancedPrng, EnhancedPrng, EnhancedPrng, EnhancedPrng>`. It reshuffles child order, skips a bounded number of outputs per pass, and applies a derivation mode selected from `DIRECT`, `XOR_SALT`, `ADD_SALT`, `ROTATE_MIX`, `MULTIPLY_MIX`, `CHAOTIC_MAP_MIX`. The salt array is updated after every output.

**`example_roundrobin.cpp`:**

```cpp
#include "template_app.hpp"
#include "genetic_prng.hpp"
#include "genetic_cipher_prng_adapter.hpp"
#include <iostream>

using MyPool = genetic_prng::RoundRobinSkipEngine<
    genetic_prng::ConglomeratePrng<
        genetic_prng::SplitMix64Engine,
        genetic_prng::Xoshiro256PlusPlusEngine>,
    genetic_prng::EnhancedPrng,
    genetic_prng::ChaChaPrng>;

int demo_run(int, char**) {
    MyPool pool(0xC0FFEE1234567890ULL);

    std::cout << "pool integrity: "
              << (pool.verify_integrity() ? "OK" : "FAILED") << "\n";

    const auto salt = pool.get_salt();
    std::cout << "salt[0]: 0x" << std::hex << salt[0] << std::dec << "\n";

    for (int i = 0; i < 5; ++i) {
        const std::uint64_t v = pool.generate_u64();
        std::cout << "output " << i << ": 0x" << std::hex << v << std::dec << "\n";
    }

    const auto perm = pool.generate_permutation(8);
    std::cout << "permutation:";
    for (auto x : perm) std::cout << " " << x;
    std::cout << "\n";
    return 0;
}
```

Children of `RoundRobinSkipEngine` must expose `seed_all(uint64_t)`, `generate_u64()`, and `verify_integrity() const`. `ConglomeratePrng` and `RoundRobinSkipEngine` do. `SelectablePrng` does not, so it cannot be a direct child.

### V.2 Generated `gc_pool_t` — Encapsulated

From the `multicipher.gc` in Part II.4, the generated `_core.hpp` declares:

```cpp
using pool_main_t = gc_pool_t<fast_t, deep_t, wide_t>;
```

The `gc_pool_t` template (emitted into the same header) has:

```cpp
template<typename... Members>
class gc_pool_t {
public:
    static constexpr size_t size();
    static std::vector<rec> schedule(uint64_t seed, size_t rounds,
                                     size_t lo, size_t hi);
    void apply(gc::container_t& d, uint64_t seed, size_t rounds,
               size_t lo, size_t hi, bool fwd, gc_pool_key k,
               const std::vector<uint8_t>& canon);
};
```

`rec` is `{size_t member, size_t rounds}`. `schedule` uses `selected_prng_t` seeded from the given seed to draw member indices and round counts; it never reads data, so decryption regenerates the identical schedule and walks it in reverse. `apply` runs each member’s `encrypt_container` or `decrypt_container` for its slice of rounds, with the member’s own `member_settings<I>()` and the same `canon` params blob extended into the electronic password.

**`example_pool_encapsulated.cpp`:**

```cpp
#include "template_app.hpp"
#include "multicipher_core.hpp"
#include <iostream>

namespace core = multicipher_core;

int demo_run(int, char**) {
    // 1. Build a container with embedded plaintext.
    genetic_cipher::container_t c(4096, genetic_cipher::BitMode::BYTE);
    const demo::Bytes pt = demo::text(
        "pool payload: three ciphers, one schedule, walked backwards for decrypt");
    c.append_bytes(pt.data(), pt.size());

    // 2. Choose parameters. Seed and rounds drive the schedule.
    const std::uint64_t seed   = 0xDEADBEEFCAFEBABEULL;
    const std::size_t   rounds = 24;
    const std::size_t   lo = 1, hi = 4;

    // 3. Canonical params blob (empty here; pool_main has no params).
    const std::vector<std::uint8_t> canon =
        core::canonical_params(nullptr, 0);

    // 4. Key material.
    const std::string pw = "pool-password";
    const std::string ep = "pool-electronic";
    core::gc_pool_key key{
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size(),
        reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size()
    };

    // 5. Encrypt.
    core::pool_main_t pool;
    pool.apply(c, seed, rounds, lo, hi, /*fwd=*/true, key, canon);

    const auto ct = c.to_bytes();
    std::cout << "ciphertext " << ct.size() << " B after " << rounds
              << " pool rounds\n";

    // 6. Decrypt with a fresh pool on the ciphertext container.
    genetic_cipher::container_t d(4096, genetic_cipher::BitMode::BYTE);
    d.append_bytes(ct.data(), ct.size());
    core::pool_main_t pool2;
    pool2.apply(d, seed, rounds, lo, hi, /*fwd=*/false, key, canon);

    const auto out = d.to_bytes();
    std::cout << "recovered  " << out.size() << " B, roundtrip "
              << (out == pt ? "OK" : "FAILED") << "\n";

    // 7. Inspect the schedule without touching data.
    const auto sched = core::pool_main_t::schedule(seed, rounds, lo, hi);
    std::cout << "schedule:";
    for (const auto& r : sched)
        std::cout << " [m=" << r.member << " r=" << r.rounds << "]";
    std::cout << "\n";
    return out == pt ? 0 : 2;
}
```

The pool is encapsulated: the schedule is recomputed from `(seed, rounds, lo, hi, N)` on both sides; the ciphertext container is just bytes; the key is a `gc_pool_key` struct. Nothing about the schedule is transmitted. If the seed, rounds, or the member list differs, decryption fails; the pool does not authenticate the ciphertext beyond what the member ciphers provide, so a MAC (or the `chacha_aead` terminal) is required if tampering is in scope.

### V.3 Pool Over the C ABI

The generated `_component.cpp` exposes `gc_pool_count`, `gc_pool_name`, `gc_pool_members`, `gc_pool_encrypt/decrypt`, and `gc_pool_encrypt_ex/decrypt_ex`. The `_loader.hpp` wraps them as `apply_pool(fn, which, rounds, seed, pw, ep, in, n)`. The console binary exposes `pool list`, `pool enc <name> <rounds> <seed> <in> <out>`, `pool dec …`. Credentials come from `GC_PASSWORD` and `GC_ELECTRONIC`, never argv.

---

## Part VI: PRNG Backend Selection

`gcgen` sets the backend via `--prng` or `prng` in the `.gc`. The generated `_core.hpp` contains a scoped `#define`/`#undef` around the `#include "genetic_cipher.hpp"`. Hand-written code uses the same pattern locally.

### VI.1 Values `gcgen` Accepts

| `--prng` | Generated type |
|----------|----------------|
| `CryptographicPRNG` | `genetic_cipher::CryptographicPRNG` |
| `GeneticPrng` | `SelectablePrng<genetic_prng::GeneticPrng>` |
| `LegacyGeneticPrng` | `SelectablePrng<genetic_prng::LegacyGeneticPrng>` |
| `EnhancedPrng` | `SelectablePrng<genetic_prng::EnhancedPrng>` |
| `ChaChaPrng` | `SelectablePrng<genetic_prng::ChaChaPrng>` |
| `UltimatePrng` | `SelectablePrng<genetic_prng::UltimatePrng>` |

Any other value is rejected by `gcgen` before emission.

### VI.2 Hand-Written `#define`

```cpp
// myprng.hpp
#pragma once
#include "genetic_prng.hpp"
#include "genetic_cipher_prng_adapter.hpp"

#define GC_PRNG_ENGINE genetic_prng::AdaptiveRanrotEngine
using MyPrng = genetic_cipher::SelectablePrng<GC_PRNG_ENGINE>;
```

`SelectablePrng` checks the engine with `requires` and produces a `static_assert` failure if neither `seed(uint64_t)` nor `seed_all(uint64_t)` exists. The three experimental engines (`AdaptiveRanrotEngine`, `Box3DEngine`, `DynamicTapEngine`) satisfy both and compile, but have no published statistical analysis. The header itself states that these engines are deterministic PRNGs, not CSPRNGs, and are not for key generation.

**Example:**

```cpp
#include "template_app.hpp"
#include "myprng.hpp"
#include "genetic_cipher.hpp"
#include <iostream>

using C = genetic_cipher::GeneticCipherT<
    genetic_cipher::DefaultBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::BitwiseXor,
    MyPrng>;

int demo_run(int, char**) {
    C c;
    const std::string pw = "pw", ep = "ep";
    c.seed(std::span<const std::uint8_t>(
             reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size()),
           std::span<const std::uint8_t>(
             reinterpret_cast<const std::uint8_t*>(ep.data()), ep.size()));
    const auto pt = demo::text("backend: AdaptiveRanrotEngine");
    const auto ct = c.encrypt(pt);
    C d; d.seed(/* same seeds */);
    const auto out = d.decrypt(ct);
    std::cout << "roundtrip: " << (out == pt ? "OK" : "FAILED") << "\n";
    return out == pt ? 0 : 2;
}
```

---

## Part VII: Long-Running Operation

The generated `socket` target is the intended path for a continuous link. Each frame is `"GCS1" | u64 counter LE | u32 len LE | ciphertext`; the counter is injected into the component’s `nonce` parameter (index 1), and the receiver rejects any counter ≤ the last seen. That is anti-replay, not a MAC.

For the hand-written cipher, the pattern is stateless per message: derive a per-message key or electronic password from a counter, and reseed each side independently. `reseed(token)` avalanches the master seed with the token and does **not** add entropy; it is for synchronisation, not key rotation.

**`example_stream.cpp`:**

```cpp
#include "template_app.hpp"
#include "pqc_crypto.hpp"
#include "genetic_cipher.hpp"
#include "genetic_prng.hpp"
#include "genetic_cipher_prng_adapter.hpp"
#include <iostream>

using C = genetic_cipher::GeneticCipherT<
    genetic_cipher::DefaultBitModes,
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::BitwiseXor,
    genetic_cipher::SelectablePrng<genetic_prng::EnhancedPrng>>;

int demo_run(int, char**) {
    const std::string pw = "session-password", ep = "session-electronic";
    for (std::uint64_t n = 1; n <= 5; ++n) {
        const demo::Bytes pt = demo::text("message-" + std::to_string(n));
        const std::string per_msg = ep + std::to_string(n);
        C enc;
        enc.seed(std::span<const std::uint8_t>(
                   reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size()),
                 std::span<const std::uint8_t>(
                   reinterpret_cast<const std::uint8_t*>(per_msg.data()), per_msg.size()));
        const auto ct = enc.encrypt(pt);
        C dec;
        dec.seed(/* same */);
        const auto out = dec.decrypt(ct);
        std::cout << "msg " << n << ": "
                  << (out == pt ? "OK" : "DESYNC") << "\n";
        if (out != pt) return 3;
    }
    return 0;
}
```

For true long-running state, keep the cipher object alive across messages; both sides advance in lockstep and any lost message desynchronises the stream. Combine with the pool from Part V for periodic rekeying: rebuild the pool’s seed from a fresh PQC envelope and start a new epoch.

---

## Part VIII: Operational Checklist

**Before deployment**

- [ ] `openssl list -kem-algorithms | grep ML-KEM` reports ML-KEM-1024.
- [ ] `openssl list -signature-algorithms | grep ML-DSA` reports ML-DSA-87.
- [ ] Generate the recipient ML-KEM keypair offline; store the private key in an HSM or encrypted keystore. Export public DER for distribution.
- [ ] Run a full `seal`/`open` round-trip and a one-byte-flip test on the envelope; the flip must cause `open` to throw.
- [ ] If using `gcgen`, run once with `--emit-only` and inspect `_core.hpp` for the expected type aliases and stage list.

**Per session**

- [ ] `RAND_bytes` a fresh 32-byte ephemeral key. Never reuse.
- [ ] `seal` it to the recipient’s ML-KEM public key with a session AAD.
- [ ] Seed the cipher (or the pool) from the ephemeral key.
- [ ] Transmit the envelope, then the ciphertext.
- [ ] On receipt, `open` first; if it throws, abort.

**Periodic**

- [ ] Rotate ML-KEM keypairs per your crypto period.
- [ ] Watch OpenSSL releases for provider updates to ML-KEM and ML-DSA.
- [ ] If using experimental PRNG engines, run Dieharder/PractRand against the specific compiled binary; compiler optimisation level changes the results.
- [ ] Regenerate `gcgen` components when `genetic_cipher.hpp` changes, and re-run the harness (`--run-tests`) to confirm the wire format is unchanged.

**Known limitations**

- The genetic cipher is not a standard; no external cryptanalysis of the full construction has been published. The PQC layer provides the confidentiality guarantee.
- The directory format does not record the PRNG backend, so archives produced under one backend cannot be decrypted under another unless the backend is known out-of-band.
- `container_t` permits one bulk window at a time; a throw between `begin_bulk` and `end_bulk` deadlocks without `bulk_guard`.
- `deserialize_and_verify` clears the directory on any integrity failure; there is no partial recovery.
- `gcgen`’s loader hash is tamper detection, not prevention; an attacker who can rewrite the library can rewrite the expected hash.
- The `socket` target rejects definitions without a `u64 nonce` parameter at index 1; this is by design.

---

*End of manual. Describes version 2.0.0 of the headers and `gcgen.cpp`. Behaviour may change without notice.*
