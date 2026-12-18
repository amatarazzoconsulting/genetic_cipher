# Usage examples

> **Security warning:** Genetic Cipher's transform pipeline is experimental and
> is not suitable for protecting sensitive data. Correct round trips, randomized
> transforms, visual-looking ciphertext, and a long electronic-password buffer do
> not establish cryptographic security. The examples below illustrate the API;
> they are not recommendations for production encryption. See
> [SECURITY_ASSESSMENT.md](SECURITY_ASSESSMENT.md) for known limitations and the
> authenticated-encryption comparison.

The template arguments execute in order during encryption. Decryption applies
their inverse operations in reverse order. A writer and reader must use the same
operation list, password, electronic password, bit-mode/settings, and input
length. Most operations are deterministic for the same key material and
operation position; this code does not add a per-message nonce or authenticate
the output.

## 1. Start with a small reversible pipeline

The first `GeneticCipher` template argument is the initial `BitMode` (default
`BitMode::BYTE`); operation types follow it. Runtime settings may override this
initial mode.

This example shows `Scatter` and `Diffuse` separately, without treating either
as a secure cipher:

```cpp
using SimpleCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Scatter<>,
    genetic_cipher::Diffuse<>>;

genetic_cipher::EncryptionSettings settings;
settings.bit_mode = genetic_cipher::BitMode::BYTE;
settings.minimum_encrypted_size = 0;
settings.scatter_passes = 2;
settings.diffusion_rounds = 4;

SimpleCipher writer(settings);
writer.set_password("PASSWORD");
writer.set_electronic_password("demo-only-electronic-password");
auto encrypted = writer.encrypt(plaintext_container);

SimpleCipher reader(settings);
reader.set_password("PASSWORD");
reader.set_electronic_password("demo-only-electronic-password");
auto recovered = reader.decrypt(encrypted);
```

`Scatter` applies PRNG-driven permutations to element positions. The number of
permutation passes is controlled by `scatter_passes`. `Diffuse` adds rotated,
width-bounded neighboring values in both directions for `diffusion_rounds`
passes; modular carries can mix changes across bit positions.
Scatter changes where values appear; diffusion changes their values. Their
purpose here is to demonstrate reversible processing stages, not to promise
confidentiality or defeat statistical or cryptanalytic attacks.

## 2. Try different bit modes and settings

The container's bit mode determines how bytes are grouped into elements. Use
the same mode for input, encryption, and decryption. For example, a word-mode
container can be constructed as:

```cpp
genetic_cipher::EncryptionSettings settings;
settings.bit_mode = genetic_cipher::BitMode::WORD16;
settings.minimum_encrypted_size = 0;
settings.parallel_threads = 4;
settings.chunk_size = 64 * 1024;
settings.stream_buffer_size = 1024 * 1024;
settings.scatter_passes = 3;
settings.diffusion_rounds = 8;
settings.shape_distribution.coverage_percentage = 90.0;
settings.shape_distribution.subdivision_percentage = 75.0;
settings.shape_distribution.min_subdivision_size = 16;
settings.shape_distribution.max_subdivision_size = 256;
settings.shape_distribution.recursive_subdivisions = true;
settings.shape_distribution.recursion_depth = 3;

genetic_cipher::container_t words(4096, settings.bit_mode);
```

Other supported scalar modes include `BIT_1`, `BIT_2`, `BIT_3`, `NIBBLE`,
`BIT_5`, `BIT_6`, `BYTE`, `WORD32`, and `WORD64`. `BLOCK` is 128 bits, while
the scalar container stores 64-bit values; do not assume that mode is supported
by every operation.

Settings only affect operations that consult them. In particular,
`key_derivation_rounds` is currently not a configurable password KDF, and
`parallel_threads` does not mean every transform runs in parallel. See the
security assessment before relying on any setting as a security control.

## 3. Add deterministic noise operations

Noise tags apply reproducible bit flips driven by the operation keystream:

```cpp
using NoisyDemo = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::NoiseWhite,
    genetic_cipher::Scatter<>,
    genetic_cipher::NoiseAdaptive,
    genetic_cipher::Diffuse<>>;

genetic_cipher::EncryptionSettings settings;
settings.bit_mode = genetic_cipher::BitMode::BYTE;
settings.minimum_encrypted_size = 0;
settings.noise_level = 0.03;
settings.scatter_passes = 3;
settings.diffusion_rounds = 8;
```

The noise is reversible only because the matching inverse pass reproduces the
same flips from the same key, settings, input size, and operation position. It
does not add entropy or authentication. Changing the data length or settings
can prevent recovery; avoid combining noise options casually. `enable_white_noise`
and related enable flags are settings fields, but a noise tag is selected by
including it in the template operation list.

## 4. Stack operations and nested shape subdivision

Mode-stack tags delimit operations that use additional mode-dependent masks.
`PushMode` selects and pushes a mode; `PopMode` removes the top entry when a
nested entry exists. They do not repack the container or change its actual
element-access width. While a nested mode is active, ordinary operations are
bracketed by PRNG-derived masks at the selected mode width. `SwitchMode` swaps
the top entry with a PRNG-selected stack entry, `ModeCycle` rotates the stack
entries, and `ModeFeedback` sets the top entry from the operation PRNG (not from
the payload). Decryption reverses these stack transitions.

```cpp
using NestedShapeDemo = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::SquareTransform,
    genetic_cipher::NoiseWhite,
    genetic_cipher::Scatter<>,
    genetic_cipher::PushMode,
    genetic_cipher::NestedSubdivide,
    genetic_cipher::Diffuse<>,
    genetic_cipher::PopMode,
    genetic_cipher::SpiralTransform,
    genetic_cipher::PopMode>;

genetic_cipher::EncryptionSettings settings;
settings.bit_mode = genetic_cipher::BitMode::BYTE;
settings.minimum_encrypted_size = 0;
settings.noise_level = 0.02;
settings.scatter_passes = 3;
settings.diffusion_rounds = 8;
settings.shape_distribution.coverage_percentage = 90.0;
settings.shape_distribution.subdivision_percentage = 75.0;
settings.shape_distribution.min_subdivision_size = 16;
settings.shape_distribution.recursion_depth = 3;
```

`SquareTransform` and `SpiralTransform` reorder selected shape regions.
`NestedSubdivide` recursively partitions the element range and applies a
PRNG-derived reversible mask to leaf regions. Coverage, subdivision, minimum
size, and recursion depth control shape-transform behavior or the nested
operation as implemented. More operations do not imply more security.

For a complete nested-width program using the new buffer transforms, see
[`examples/operations.cpp`](examples/operations.cpp) and the operation catalog
in [`operations.md`](operations.md). The example runs the same nested mode
pipeline over BYTE, WORD16, and WORD64 containers, verifies each round trip,
and prints a ciphertext hexdump. The selected modes affect the nested masks;
each container still accesses its values using its own scalar width.

## 5. Runnable text and command-line file example

[`examples/usage.cpp`](examples/usage.cpp) is a small C++20 program. With no
arguments, it encrypts and decrypts a paragraph in memory, prints a ciphertext
hexdump, then prints the recovered text. With file arguments it reads each file
as bytes and writes a transformed byte buffer:

```sh
cmake -S . -B build
cmake --build build --target usage_example

# Encrypt one or more files into OUTPUT_DIR/*.gcipher
./build/usage_example encrypt encrypted-files notes.txt report.txt

# Decrypt those files into OUTPUT_DIR/*.decrypted
./build/usage_example decrypt recovered-files \
  encrypted-files/notes.txt.gcipher encrypted-files/report.txt.gcipher
```

The example sets `minimum_encrypted_size` to zero so its raw byte-buffer output
has the same length as the input. It uses `PASSWORD` and creates a 1 MiB
electronic-password buffer filled with the hard-coded byte `0xA5`, as requested
for a reproducible demonstration. This value is public, repeated, and has no
meaningful secret entropy. Do not copy it, hard-code real passwords, or treat a
large buffer as a substitute for random key material and an established KDF.
The byte pattern may be replaced with securely provisioned key material for
testing, but doing so does not make the rest of this pipeline production-safe.

The demo's ordered pipeline is:

1. `PushMode` selects a mode for following work.
2. `SquareTransform`, `NoiseWhite`, and `BufferBitwiseTransform` demonstrate
   shape, deterministic noise, and per-element reversible bitwise stages.
3. `Scatter` permutes positions; a second `PushMode` starts a nested mode scope.
4. `RadixDictionaryTransform`, `NestedSubdivide`, `Diffuse`, `ModeCycle`, and
   `ModeFeedback` demonstrate the dictionary buffer, recursive processing, and
   mode-stack state changes.
5. `PopMode` closes the nested scope; `BufferBitwiseTransform` and
   `SpiralTransform` run before the last `PopMode` closes the outer scope.

The hexdump simply shows output bytes as hexadecimal and printable characters.
Ordinary prose often becomes bytes that look unrelated to the original, but
that appearance is not evidence that an attacker cannot recover the input.
An authorized reader needs the matching operation sequence, secrets, settings,
and compatible input length. A wrong password or modified payload may produce
garbage rather than a clear error because these transforms do not authenticate
the result. Do not attempt to decrypt data you do not own or have permission to
access.

For example, the fixed paragraph input in the updated program begins with this
ciphertext hexdump on a matching build:

```text
00000000  5f 8b d3 28 4c 74 e6 bf aa 49 f6 67 ac 18 2a 31
00000010  59 ca ac 20 6c 79 5d c9 f0 39 3f f2 49 85 2b 49
00000020  21 cd fe dc 0d 36 76 32 9e f4 c0 b4 25 0d 08 02
```

The output is deterministic for this demonstration's fixed operation sequence
and demo key material; it is not an example of secure ciphertext.

For real applications, use a well-reviewed authenticated-encryption API such as
AES-GCM or ChaCha20-Poly1305 with correct nonce management and a standard
password KDF/key-management design. The optional `TransformPQC` stage has
separate ML-KEM/AES-GCM requirements and caveats; it does not make the
transform-only pipeline or archive metadata safe. Read [PQC.md](PQC.md) and
[SECURITY_ASSESSMENT.md](SECURITY_ASSESSMENT.md).
