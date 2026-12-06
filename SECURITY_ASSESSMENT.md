<!-- coderabbit-ai-generated:v1 -->

# Genetic Cipher implementation instructions and security assessment

**Project status: EXPERIMENTAL — NOT SECURITY VALIDATED — NOT FOR PRODUCTION PROTECTION**  
**Assessment date:** 2026-12-05  
**Assessed source files:** `genetic_cipher.hpp` and `pqc_crypto.hpp` in the working source set.

## Conclusion

Genetic Cipher is an experimental, header-oriented C++ transformation and encryption research library. It has useful reversible transformations and selected round-trip and sanitizer tests, but it has no independently established security level comparable to AES-256-GCM or ChaCha20-Poly1305. It has not undergone a complete cryptographic design review, independent implementation audit, protocol review, or sustained adversarial testing.

**Do not use the experimental Genetic Cipher pipeline by itself to protect sensitive production data.** Correct round trips, apparently random output, avalanche measurements, successful compilation, or passing sanitizers do not demonstrate resistance to cryptanalysis.

The project contains two materially different security paths:

1. **Experimental Genetic transformations.** The operation pipeline, custom PRNG, reversible mixers, shape transforms, and related storage/archive code are project-specific code. They are not standardized encryption algorithms and do not provide authenticated encryption merely by being composed together.
2. **Optional `TransformPQC` envelope.** The terminal envelope path calls OpenSSL EVP APIs for ML-KEM-1024 key encapsulation, HKDF-SHA384 key derivation, and AES-256-GCM authenticated encryption. This is a substantially better-defined cryptographic boundary, but the integration, key lifecycle, metadata coverage, serialization, provider configuration, and application protocol still require testing and review. It does not make the other Genetic transformations independently secure.

The appropriate present classification is **experimental software with partial functional regression coverage**. No formal security certification, FIPS validation of this application, or production readiness is claimed.

## Implementation instructions and warning for users

The following warning should appear in the README, API documentation, examples, and release notes:

> Genetic Cipher is experimental software. It has not been independently security-audited and has no established cryptographic security level. Do not use the Genetic transformation pipeline as the sole protection for sensitive or production data. Reversible transformations and round-trip tests are not proof of confidentiality, integrity, authenticity, or resistance to known-plaintext, chosen-plaintext, chosen-ciphertext, side-channel, or implementation attacks. Use established, authenticated cryptographic protocols for production systems.

Implementation rules:

- Treat the Genetic operations as experimental data transformations, not as replacements for standardized encryption.
- Do not describe a mixer, permutation, diffusion stage, S-box, or custom PRNG as a secure hash, secure cipher, or cryptographic primitive unless it has been independently analyzed and standardized or otherwise credibly validated.
- Do not use a Genetic-only pipeline to encrypt production secrets. Do not rely on operation count, algorithm names, output appearance, or transform complexity as a security argument.
- If experimenting with the optional `TransformPQC` path, keep it as the final operation. The implementation enforces that placement at compile time and permits it only once.
- Use a trusted, authenticated distribution channel for the recipient's ML-KEM public key. ML-KEM encapsulation does not authenticate the sender or prove who supplied the public key.
- Keep private keys out of source code, logs, test fixtures, command lines, and unprotected configuration files. Use a managed key store or an appropriately protected operating-system facility for any real deployment experiment.
- Do not reuse a single GeneticCipher object concurrently unless the API has been specifically reviewed and tested for that usage. Prefer one independently configured object per operation/thread until thread-safety is established.
- Preserve the exact key, format version, operation sequence, mode, and configuration needed to decrypt test fixtures. Do not assume old ciphertext will remain compatible after a transform or format change.
- Keep test data synthetic. Never use real customer, employee, health, financial, authentication, or other sensitive data for experiments.
- Record the compiler, compiler flags, OpenSSL version, provider configuration, test command, and source revision for every test run.

## Reproduce the currently recorded regression tests

The working source set requires C++20, the OpenSSL development headers and `libcrypto`, and pthread support. The previously recorded integration environment used GCC 14.2.0 and OpenSSL 3.5.5. The commands below assume the header files and test sources are in the current directory.

```sh
g++ --version
openssl version -a
pkg-config --modversion openssl

g++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
    -I. hash_chain_mixer_roundtrip.cpp -lcrypto -pthread \
    -o hash_chain_mixer_roundtrip
./hash_chain_mixer_roundtrip

g++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
    -I. mixer_extensions_full_chain_test.cpp -lcrypto -pthread \
    -o mixer_extensions_full_chain_test
./mixer_extensions_full_chain_test
```

Sanitizer run for the mixer-chain regression:

```sh
g++ -std=c++20 -O1 -g -Wall -Wextra -Wpedantic -Werror \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -I. hash_chain_mixer_roundtrip.cpp -lcrypto -pthread \
    -o hash_chain_mixer_roundtrip_san
ASAN_OPTIONS=detect_leaks=1 ./hash_chain_mixer_roundtrip_san
```

These are direct compiler commands because a complete, maintained CMake/CTest project configuration was not part of the assessed working source set. Do not publish CMake/CTest instructions until those build files and test targets exist and have been exercised.

### Tests recorded for this source set

- `MixRotateXor` + `HashChainMixer` + `Diffuse` + `Avalanche` round trips were exercised at element widths 1, 2, 3, 4, 5, 6, 8, 16, 32, and 64 bits, with 257 elements per width.
- The same mixer-chain regression was run under AddressSanitizer and UndefinedBehaviorSanitizer.
- A larger chain containing the mixer stages, the six mathematical transforms (`ModExpTransform`, `DiscreteLogTransform`, `PrimeIndexPermute`, `PrimeFactorCascade`, `ContinuedFractionTransform`, and `SternBrocotPermute`), and `StealthGrowth<4>` recovered a 137-byte test payload.
- The recorded mixer inventory check found declarations and dispatch branches for the 34 mixer tags listed in the checked-in mixer extension README, plus the newly integrated `MixRotateXor` and `HashChainMixer` tags.

These results establish only the tested round-trip behavior for those inputs and configurations. They do not establish exhaustive correctness for every operation, parameter, input size, mode-stack configuration, file/archive path, or compiler/platform. The above test record does **not** establish that the PQC envelope has passed a complete negative-test, interoperability, fuzz, or security test suite.

## Correctness findings and implementation observations

- The recent mixer integration adds `MixRotateXor` and `HashChainMixer` to the operation dispatch. The hash-chain implementation is a reversible sequential value mixer; it is not a cryptographic hash and must not be represented as one.
- The `HashChainMixer` implementation uses a width-dependent bijective substitution for sub-byte widths, rather than truncating an arbitrary 8-bit S-box output. Its chain state is regenerated deterministically from the operation PRNG state, so decryption does not depend on a separately persisted `StealthStorage` scatter map.
- The `StealthStorage` blend/extract path stores scatter positions and original bytes in object state. A fresh decryptor cannot reconstruct that in-memory state from ciphertext alone. Do not describe this feature as a self-contained, portable ciphertext format unless the metadata is explicitly serialized, authenticated, and tested.
- Scalar transform operations are limited to 1–64-bit values. The container has wider storage accessors, but the optional `TransformPQC` stage explicitly rejects modes wider than 64 bits. The `BLOCK = 128` enum value must not be interpreted as proof that every transform or the PQC envelope supports 128-bit scalar elements.
- The normal Genetic pipeline pads short input to `minimum_encrypted_size`. The optional PQC frame stores the element count it receives after this padding. The current framing does not preserve a separate original unpadded plaintext length, so callers must not assume that decrypting a padded short input automatically restores its original byte length.
- The optional PQC frame authenticates its own fixed header, KEM ciphertext, and encrypted payload through AES-GCM. The current `TransformPQC` call supplies no external AAD, and archive/directory metadata stored outside that payload is not automatically included in the AEAD authentication boundary.
- A successful round trip does not prove malformed-input handling, format compatibility, rollback protection, safe archive extraction, or resistance to maliciously constructed files.

## Security experiments and what they do not prove

The recorded tests are functional round-trip and sanitizer tests. They are not a cryptanalysis campaign. No defensible security-bit estimate, brute-force cost, or comparative security ranking can be assigned from the available results.

| Property | Experimental Genetic-only pipeline | Optional `TransformPQC` envelope |
| --- | --- | --- |
| Reversible round trip | Tested for selected chains and inputs | Must be covered by a dedicated PQC regression suite for each supported provider/build |
| Ciphertext authentication | Not provided by ordinary mixers/transforms | AES-256-GCM tag is used by the envelope |
| Wrong-key rejection | Not guaranteed by ordinary transforms | Expected to fail at GCM authentication for a wrong recipient private key; negative tests still required |
| Modified-ciphertext rejection | Not guaranteed by ordinary transforms | GCM authentication is designed to reject modifications; mutation/fuzz tests still required |
| Sender identity/authentication | Not provided | Not provided by ML-KEM encapsulation or the current envelope alone |
| Post-quantum key establishment | Not provided by custom Genetic operations | ML-KEM-1024 is invoked through OpenSSL EVP |
| Post-quantum signatures | Not automatically part of the envelope | ML-DSA-87 helper functions exist separately; signatures are not automatically attached to `TransformPQC` ciphertext |
| Production security rating | None established | No application-level rating or certification established |

Do not compare payload bit-change percentages between Genetic transformations and AEAD algorithms as if they were security measurements. Diffusion and avalanche are statistical characteristics, not proof of confidentiality or authentication.

## Design gaps and security risks found by inspection

### 1. Custom PRNG and key derivation are not suitable as a production cryptographic foundation

`CryptographicPRNG` contains a custom ChaCha-inspired quarter-round construction, but it is not the standardized ChaCha20 stream cipher or the RFC 8439 ChaCha20-Poly1305 construction. Its state layout, word handling, round/output construction, seeding, nonce handling, and operation reseeding are project-specific. The fact that it resembles a known primitive does not inherit that primitive's security analysis.

The seed path mixes password bytes with custom arithmetic and ten fixed mixing rounds. The `EncryptionSettings::key_derivation_rounds` member is declared but is not read by the PRNG seed path. There is no established password KDF in this path, no per-message salt, and no demonstrated work factor. A weak password remains weak; custom mixing does not create entropy.

The per-operation reseed token is deterministic for a given operation position and key material. Repeated use of the same password/settings and operation sequence can therefore reproduce internal operation streams. The in-memory Genetic pipeline does not add a unique per-message nonce/salt that makes repeated encryptions safely independent.

**Required remediation:** replace the custom key schedule and PRNG for security-sensitive use with established cryptographic APIs, a reviewed password KDF where passwords are accepted, fresh salt/nonce handling, and a documented key lifecycle. Do not attempt to repair this risk merely by adding more rounds or mixers.

### 2. Genetic-only operation chains do not authenticate ciphertext

The ordinary mixer and transform dispatches are reversible transformations. They do not inherently produce a MAC or AEAD tag. A decryptor can therefore return modified or wrong-key-derived data without a reliable integrity failure. A long chain of reversible operations does not create message authentication.

**Required remediation:** use a standardized AEAD construction such as AES-GCM or ChaCha20-Poly1305 for confidentiality and integrity, with correct nonce management and authenticated metadata. Treat any unauthenticated transform output as untrusted input.

### 3. PQC envelope does not authenticate the sender

The optional envelope performs ML-KEM encapsulation to a recipient public key, derives a symmetric key with HKDF-SHA384, and encrypts/authenticates the framed payload using AES-256-GCM. This can provide confidentiality to the holder of the corresponding private key and integrity of the envelope contents.

It does **not** prove who created the envelope. Anyone with the recipient's public key can encapsulate a secret and create a valid encrypted message. The separate ML-DSA-87 signing and verification helpers in `pqc_crypto.hpp` are not automatically invoked by `TransformPQC`, and the current envelope does not bind a trusted sender identity, certificate, or signature to the payload.

**Required remediation:** define an authenticated sender protocol. Sign a canonical, versioned transcript or envelope with ML-DSA (or another approved signature scheme), verify the signature against a trusted identity/key before accepting the content, and specify certificate/key distribution, rotation, revocation, and trust policy.

### 4. PQC integration and envelope need dedicated protocol testing

The code calls OpenSSL EVP interfaces by algorithm name (`ML-KEM-1024`, `ML-DSA-87`) and depends on a provider that implements them. A successful compile or availability of an algorithm name is not a full validation of the protocol or provider.

The envelope uses a custom `GCPQ` v1 binary format. The container wrapper adds a `GCPD` frame with mode, element count, and payload length. These formats need independent test vectors, strict parser fuzzing, malformed/truncated/oversized length tests, version-negotiation tests, cross-version interoperability tests, and review of all authenticated versus unauthenticated metadata.

The implementation currently uses `TransformPQC` without external AAD. The lower-level `pqc::seal` and `pqc::open` functions accept external AAD, but the transform does not expose or supply application metadata through that argument.

### 5. Key lifecycle and key storage are application responsibilities

The current API accepts/generated OpenSSL `EVP_PKEY` objects and keeps key objects in the cipher instance. The assessed code does not define a complete durable key-management system: protected private-key storage, backup/recovery, rotation, revocation, access control, identity validation, key expiry, audit logging, or compromise response.

Do not serialize private keys casually or embed them in the ciphertext. The recipient public key must be authenticated by the application before encryption; otherwise a substituted public key can redirect confidentiality to an attacker.

### 6. Sensitive material cleanup is incomplete as a whole-system guarantee

The PQC helper explicitly calls `OPENSSL_cleanse` on selected shared-secret and derived-key arrays on the normal return path. This does not establish comprehensive zeroization of every temporary, provider allocation, exception path, key object, allocator copy, or compiler-generated copy. Exceptions before those cleanup calls can bypass them.

**Required remediation:** use scoped secret-buffer types with guaranteed cleanup, minimize copies, define key ownership, review exception paths, and document the limitations of memory zeroization in C++ and the OpenSSL provider.

### 7. Archive, file, and directory handling has not received a security audit

The recorded work did not comprehensively audit hostile archive input, path traversal, absolute paths, symlink handling, duplicate names, filename normalization, directory metadata parsing, resource exhaustion, partial writes, atomic replacement, TOCTOU races, or cleanup after I/O failure. A directory hash or checksum is not a cryptographic authenticator unless keyed and authenticated as part of a reviewed construction.

**Required remediation:** treat archive metadata and paths as attacker-controlled, implement a strict extraction policy, authenticate all security-relevant metadata, fuzz every parser, and test filesystem behavior in a sandbox with hostile fixtures.

### 8. Side-channel and concurrency properties are unknown

No constant-time review has been performed for custom arithmetic, branches, table lookups, memory access patterns, or error handling. No systematic concurrent-use or race analysis has been completed for the complete cipher object and its containers, transforms, file queues, and stream state.

**Required remediation:** do not process high-value secrets in environments where timing/cache/physical side channels are in scope until reviewed. Define an explicit thread-safety contract and run ThreadSanitizer and stress tests for supported concurrent patterns.

### 9. Other operation tags are not automatically cryptographic primitives

Names such as `TransformAES`, `TransformChaCha`, `HashChainMixer`, `Avalanche`, `Diffuse`, and noise-related operations must not be interpreted as claims of standards conformance. In particular, the project-specific `TransformAES` and `TransformChaCha` operations must not be described as full AES or RFC 8439 ChaCha20-Poly1305 merely because their names are similar. Their implementation must be assessed separately from the OpenSSL AES-GCM envelope.

## Post-quantum cryptography (PQC) integration

The optional PQC layer is in `pqc_crypto.hpp`, included by `genetic_cipher.hpp` using:

```cpp
#include "pqc_crypto.hpp"
```

The current implementation delegates the PQC mathematics to OpenSSL. It does not implement lattice arithmetic itself.

| Component | Current implementation | Purpose | Important limitation |
| --- | --- | --- | --- |
| ML-KEM-1024 | OpenSSL EVP key generation, encapsulation, and decapsulation | Establishes a shared secret with the recipient | Does not authenticate the sender or the recipient public-key source |
| HKDF-SHA384 | OpenSSL EVP KDF | Derives a 256-bit AES key from the KEM shared secret and nonce/context | Key derivation does not fix weak or unauthenticated application key management |
| AES-256-GCM | OpenSSL EVP AEAD | Encrypts and authenticates the envelope payload | Requires correct nonce handling and complete AAD coverage |
| ML-DSA-87 | Separate sign/verify helper functions | Post-quantum digital signatures | Not automatically integrated into `TransformPQC` or sender identity policy |

### Standards relationship

- **ML-KEM** is standardized in NIST FIPS 203. It is a key-encapsulation mechanism, not a bulk data cipher. The code selects ML-KEM-1024.
- **ML-DSA** is standardized in NIST FIPS 204. It is a digital-signature algorithm. The code exposes ML-DSA-87 helper functions.
- **AES-256-GCM** is the symmetric authenticated-encryption component used after KEM and key derivation. It is not itself a post-quantum public-key algorithm; its role is bulk encryption and authentication under the derived symmetric key.

NIST has published FIPS 203 and FIPS 204 as final standards. NIST's FIPS 203 page also records a planning note about an issue to be corrected in a future revision; implementations should track current errata and official updates rather than treating a standard as permanently static.

### Current `TransformPQC` envelope layout

The low-level envelope documented in `pqc_crypto.hpp` is:

```text
"GCPQ" | version:u8 | kem_id:u8 | flags:u16 | kem_ct_len:u32 |
nonce[12] | ciphertext_len:u64 | kem_ciphertext | ciphertext | tag[16]
```

The container wrapper places a `GCPD` frame inside the authenticated envelope. It includes a frame version, original scalar bit mode, element count, payload length, and packed payload. The `GCPQ` header and KEM ciphertext are included in the AES-GCM associated data; caller-provided external AAD is also supported by the low-level API. `TransformPQC` currently calls the API without external AAD.

### PQC integration constraints

- `TransformPQC` must be the last operation and may occur only once.
- It requires an ML-KEM-1024 public key for encryption and an ML-KEM-1024 private key for decryption.
- It supports scalar modes up to 64 bits; the 128-bit `BLOCK` mode is rejected by this path.
- It cannot be combined with custom shape transforms in the current pipeline.
- ML-DSA-87 helpers exist separately; the transform does not automatically sign ciphertext or bind a sender identity.
- The public key must be authenticated out of band or through a separately validated certificate/key-distribution protocol.
- A dedicated test suite should cover valid round trips, wrong private keys, altered tags, altered headers, altered KEM ciphertext, truncation, appended bytes, oversized length fields, wrong AAD, malformed keys, unsupported providers, and cross-provider/cross-version interoperability.

Do not advertise the PQC option as a complete secure messaging protocol. It is an envelope primitive integration that still needs protocol and operational controls.

## OpenSSL dependency and SSL/TLS distinction

### Source and library locations

Within this source layout:

```text
repository-root/
├── genetic_cipher.hpp
├── pqc_crypto.hpp
├── SECURITY_ASSESSMENT.md
└── tests/                         # recommended location for maintained tests
```

`genetic_cipher.hpp` includes `pqc_crypto.hpp` from the same include directory. `pqc_crypto.hpp` includes OpenSSL headers such as:

```cpp
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/x509.h>
#include <openssl/rand.h>
#include <openssl/err.h>
```

The code uses OpenSSL's **`libcrypto`** APIs. On common Linux installations the headers are under `/usr/include/openssl/` and the shared library is commonly named `libcrypto.so` under the system library directory (for example `/usr/lib`, `/usr/lib64`, or a multiarch directory). Exact paths depend on the operating system, package manager, architecture, and custom OpenSSL installation.

Find the active installation instead of hardcoding a path:

```sh
openssl version -a
pkg-config --modversion openssl
pkg-config --variable=includedir openssl
pkg-config --variable=libdir openssl
pkg-config --cflags --libs openssl
ldconfig -p 2>/dev/null | grep -E 'libcrypto|libssl'
```

For this code, a typical Linux link command is:

```sh
g++ -std=c++20 your_program.cpp -lcrypto -pthread
```

In CMake, link the crypto component (for example, `OpenSSL::Crypto`) and require an OpenSSL version/provider that exposes the required algorithms. Do not add a hardcoded library path unless the build system explicitly targets a controlled installation.

### This project does not currently implement SSL/TLS

The assessed headers contain no `SSL_*` or `TLS_*` API calls, no `SSL_CTX` setup, no TLS handshake, no certificate verification flow, and no inclusion of `<openssl/ssl.h>`. The code links to `libcrypto` for cryptographic primitives. OpenSSL's separate **`libssl`** library provides SSL/TLS protocol APIs; it is not used by the current Genetic Cipher headers.

Therefore:

- Do not call Genetic Cipher an SSL library, TLS library, TLS implementation, HTTPS client, or secure transport layer.
- Do not claim that an encrypted local container is protected in transit.
- If network transport is required, use a separately configured and verified TLS implementation (for example, OpenSSL `libssl`) with certificate and hostname verification, supported protocol versions, safe cipher/group configuration, and a documented trust model.
- Treat application-level `TransformPQC` and TLS as separate layers. OpenSSL 3.5+ also supports post-quantum and hybrid TLS key-exchange groups, but this project does not configure or invoke those TLS features merely by using `libcrypto`.

OpenSSL 3.5 introduced EVP support for ML-KEM and ML-DSA. The working integration was previously compiled against OpenSSL 3.5.5. For new builds, use a currently maintained, security-patched OpenSSL release with the required provider algorithms; as of this assessment date, the OpenSSL 3.5 release line has newer patch releases available. Re-run the full test matrix after every OpenSSL/provider update.

## Required work before any production consideration

1. **Cryptographic redesign:** replace the custom PRNG/key schedule for security-sensitive use; define entropy, password KDF, per-message nonce/salt, key separation, and key lifecycle.
2. **Authenticated format:** define a versioned authenticated envelope covering payload, lengths, mode, operation/configuration identifiers, archive metadata, and all security-relevant fields.
3. **Sender authentication:** integrate ML-DSA signing into a documented protocol or use another reviewed identity/authentication mechanism. Define trust anchors, key distribution, rotation, and revocation.
4. **PQC protocol review:** obtain independent review of the ML-KEM/HKDF/AES-GCM composition, envelope framing, error handling, and provider behavior.
5. **Automated tests:** create a maintained CMake/CTest suite for every operation, inverse, supported width, mode transition, empty/short/large input, repeated use, and fresh-object decrypt. Include negative tests for tampering and wrong keys.
6. **Fuzzing:** fuzz all parsers, archive metadata, envelope lengths, and file extraction paths with sanitizers enabled.
7. **Memory and side-channel review:** inspect secret lifetime, exception paths, constant-time requirements, compiler behavior, and provider interactions.
8. **Concurrency review:** define supported sharing patterns and run ThreadSanitizer, stress, and fault-injection tests.
9. **Archive/filesystem review:** validate path normalization, traversal prevention, symlink policy, atomic writes, crash recovery, resource limits, and metadata authentication.
10. **Independent audit:** commission a qualified cryptographic security review and publish the scope, findings, remediation status, and tested commit identifier.
11. **Release engineering:** pin supported OpenSSL/provider versions, track security advisories, publish reproducible builds and test results, and define a vulnerability-reporting process.

Until these items are complete, keep the project labeled experimental and restrict use to synthetic data, research, and controlled interoperability testing.

## Primary references

- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
- [OpenSSL 3.5 release announcement](https://openssl-library.org/post/2025-04-08-openssl-35-final-release/)
- [OpenSSL provider key management documentation](https://docs.openssl.org/master/man7/provider-keymgmt/)
- [NIST SP 800-38D — Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869)
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439)

---

**Assessment limitation:** This document is a source-informed engineering assessment of the inspected working files and recorded tests. It is not a formal penetration test, cryptographic proof, certification, or substitute for an independent audit. Findings should be revalidated against the exact commit and complete repository before publication as a release security statement.
