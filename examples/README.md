# Runnable Examples

These are the build-validated C++ examples in this directory:

- [usage.cpp](usage.cpp) encrypts public-domain excerpts with the full demo operation stack, prints complete hexdumps and byte statistics, then verifies each round trip.
- [operations.cpp](operations.cpp) encrypts the same excerpt through 8-bit, 16-bit, and 64-bit container modes and verifies each round trip.
- [output.md](output.md) contains the captured plaintext, hexdumps, and statistics from a successful run of both programs.

Both examples use the public demonstration values `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`. Do not reuse them for real data. The byte-frequency and Shannon-entropy figures describe these samples only; they are not measures or guarantees of cryptographic security. See the [security assessment](../SECURITY_ASSESSMENT.md).

The other Markdown files in this directory contain exploratory snippets. They are not build-validated source examples and make no verified security claims.

Build and run from the repository root:

```sh
cmake -S . -B build
cmake --build build --target usage_example operations_example -j2
./build/usage_example
./build/operations_example
```