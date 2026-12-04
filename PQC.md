# Post-quantum cryptography integration

This project includes an optional OpenSSL-backed post-quantum envelope and
detached-signature API. It is separate from the reversible GeneticCipher
operations: it uses standardized algorithms supplied by OpenSSL and does not
make the other transforms cryptographically secure.

## Requirements and failure behavior

- C++20 and OpenSSL 3.5 or newer are required to build the header-based targets.
- The active OpenSSL provider must offer `ML-KEM-1024` and `ML-DSA-87`.
  Key-generation or crypto calls throw an exception if the algorithm/provider
  is unavailable; the library does not substitute a different algorithm.
- CMake links the Crypto component of OpenSSL. Configure `OPENSSL_ROOT_DIR`
  when the desired OpenSSL installation is not the system default.

## Envelope construction

`genetic_cipher::pqc::seal()` and `open()` implement the byte envelope:

1. ML-KEM-1024 encapsulates to the recipient's public key and produces a
   ciphertext plus a 32-byte shared secret.
2. HKDF-SHA384 derives a 256-bit AES key from that secret, the fresh 12-byte
   nonce, and the domain-separation string
   `genetic_cipher/pqc-envelope/v1/aes-256-gcm`.
3. AES-256-GCM encrypts the plaintext and authenticates the fixed envelope
   header, KEM ciphertext, and optional caller-supplied associated data.

The version 1 wire layout is big-endian for integer fields:

| Field | Size |
| --- | ---: |
| Magic `GCPQ` | 4 bytes |
| Version (`1`), KEM identifier (`1`), flags (`0`) | 4 bytes |
| KEM ciphertext length | 4 bytes |
| GCM nonce | 12 bytes |
| Encrypted plaintext length | 8 bytes |
| ML-KEM ciphertext | As declared |
| AES-GCM ciphertext | As declared |
| GCM authentication tag | 16 bytes |

`seal(public_key, plaintext, aad)` and `open(private_key, envelope, aad)`
must use the same `aad`. Envelope tampering, an incorrect private key, or
different associated data causes opening to fail rather than returning
unauthenticated plaintext. The envelope is randomized; encrypting identical
input repeatedly produces different output.

## Using `TransformPQC`

`TransformPQC` is a terminal operation in a `GeneticCipher` operation list.
It may appear once and must be last; these constraints are checked at compile
time. It wraps the result of earlier operations as one authenticated envelope.
The encrypting instance needs an ML-KEM-1024 public key via
`set_pqc_public_key()`, and the decrypting instance needs the matching private
key via `set_pqc_private_key()`. Each instance must use the same preceding
operation list and compatible settings. `set_pqc_keypair()` is available when
one instance needs both keys.

The stage adds an authenticated `GCPD` frame inside the envelope. It records
the container bit mode, element count, and packed data, so decryption restores
the original supported bit mode and element sequence before reversing prior
operations. Supported modes are 1, 2, 3, 4, 5, 6, 8, 16, 32, and 64 bits;
the 128-bit `BLOCK` mode is not supported by the scalar container. Existing
minimum-size padding is applied before the operation list and remains in the
decrypted result, as it does for other GeneticCipher pipelines.

Runtime-added shape transforms (`add_transform`) cannot be combined with
`TransformPQC`: those transforms currently run outside the compile-time
operation list, so allowing them after the envelope would either expose the
envelope to non-authenticated manipulation or break decryption ordering.
Ordinary compile-time operations may precede the terminal PQC stage, but they
are experimental and do not add a security guarantee.

```cpp
using namespace genetic_cipher;

auto keys = pqc::generate_mlkem1024_keypair();
GeneticCipher<BitMode::BYTE, BitwiseXor, TransformPQC> sender;
sender.set_pqc_public_key(std::move(keys.public_key));
auto ciphertext = sender.encrypt(input);

GeneticCipher<BitMode::BYTE, BitwiseXor, TransformPQC> receiver;
receiver.set_pqc_private_key(std::move(keys.private_key));
auto recovered = receiver.decrypt(ciphertext);
```

The archive and streaming entry points use the same terminal stage. The
encrypted payload contains the concatenated file data, but the archive's
directory, names, offsets, and other metadata are stored outside the PQC
envelope and are **not authenticated by it**. Do not treat archive metadata as
trusted or rely on this integration as a defense against hostile archives.
The current implementation handles a whole envelope in memory; `TransformPQC`
does not provide incremental or chunked authenticated encryption.

## Keys and detached signatures

`pqc::generate_mlkem1024_keypair()` creates an encryption key pair.
`pqc::generate_mldsa87_keypair()` creates a separate signing key pair;
the two key types are not interchangeable.

- Public keys can be imported/exported as SubjectPublicKeyInfo DER or PEM.
- Private keys can be imported/exported as passphrase-encrypted PKCS#8 DER or
  PEM. Export and import require a non-empty passphrase.
- `pqc::mldsa87_sign(private_key, message)` returns a detached signature.
  `pqc::mldsa87_verify(public_key, message, signature)` returns `false` for an
  invalid signature and throws if verification cannot be performed.
- Signatures are not automatically included in the envelope. Applications
  that need sender authentication must define what is signed, transmit the
  signature and signer public key through a trusted mechanism, and verify
  before trusting the plaintext.

Key generation and serialization do not provide identity binding, certificate
validation, key rotation, revocation, secure key storage, or passphrase
management. Protect private keys and their passphrases and authenticate
recipient/signing public keys through an appropriate application-level
mechanism.

## Security scope

The PQC envelope provides confidentiality and integrity for its plaintext
under the assumptions of the selected OpenSSL provider and the named
algorithms. This feature has not received an independent cryptographic review.
It does not protect the GeneticCipher password/PRNG path, authenticate the
archive directory, establish who owns a public key, or make arbitrary
transform-only pipelines secure. Review the [security assessment](SECURITY_ASSESSMENT.md)
before making a deployment decision.
