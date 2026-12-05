# Runnable Examples

These are the build-validated C++ examples in this directory:

- [usage.cpp](usage.cpp) encrypts public-domain excerpts with the full demo operation stack, prints complete hexdumps and byte statistics, then verifies each round trip.
- [operations.cpp](operations.cpp) encrypts the same excerpt through 8-bit, 16-bit, and 64-bit container modes and verifies each round trip.
- [low_bits_plus_expansion.cpp](low_bits_plus_expansion.cpp) runs the low-bit operation stack on three public-domain science-fiction passages.
- [micro_bit_crusher.cpp](micro_bit_crusher.cpp), [sub_byte_labyrinth.cpp](sub_byte_labyrinth.cpp), and [omni_mode_entropy_forge.cpp](omni_mode_entropy_forge.cpp) are runnable versions of the three named pipelines in the low-bit expansion document. Their individual hexdump reports are [MicroBitCrusher](micro_bit_crusher.md), [SubByteLabyrinth](sub_byte_labyrinth.md), and [OmniModeEntropyForge](omni_mode_entropy_forge.md). Their common output and statistics helpers are in [low_bits_cipher_support.hpp](low_bits_cipher_support.hpp).
- [output.md](output.md) contains captured plaintext, hexdumps, and statistics for the usage and bit-mode examples.
- [low_bits_plus_expansion.md](low_bits_plus_expansion.md#runnable-companion-and-captured-output) documents the low-bit sample and includes its captured output.
- [Arbitrary Bit Modes](Arbitrary%20Bit%20Modes.md) documents bit elements that are not partitioned within the power of 2 boundaries and greater that 8. such as elements sized at 9, 13, or 38 bits. The math and access functions handles these internally through nesting primitives to account for modular math within dynamic bitwidths.
Both examples use the public demonstration values `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`. Do not reuse them for real data. The byte-frequency and Shannon-entropy figures describe these samples only; they are not measures or guarantees of cryptographic security. See the [security assessment](../SECURITY_ASSESSMENT.md).

The other Markdown files in this directory contain exploratory snippets. They are not build-validated source examples and make no verified security claims.

Build and run from the repository root:

```sh
cmake -S . -B build
cmake --build build --target usage_example operations_example low_bits_example micro_bit_crusher_example sub_byte_labyrinth_example omni_mode_entropy_forge_example -j2
./build/usage_example
./build/operations_example
./build/low_bits_example
./build/micro_bit_crusher_example
./build/sub_byte_labyrinth_example
./build/omni_mode_entropy_forge_example
```
