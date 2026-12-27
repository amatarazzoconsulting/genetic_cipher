# gcgen 4.1.0 — OpenSSL dependency build

This update keeps the existing gcgen v4 component-factory workflow and adds an opt-in OpenSSL 3.5 LTS source-build path.

## Quick start

From the `genetic_cipher` repository root:

```bash
python gcgen.py --fetch-openssl --input cipher.yaml --include . --build
```

The first run:

1. Downloads the official OpenSSL 3.5.10 release archive.
2. Downloads the official SHA-256 sidecar (or uses `--openssl-sha256` if explicitly supplied).
3. Verifies the archive before extracting it.
4. Rejects archive entries containing path traversal, links, or special files.
5. Configures and builds OpenSSL for the local host platform.
6. Installs OpenSSL under `.gcgen/deps/openssl`.
7. Adds the include and library paths to gcgen's direct compiler commands and generated CMake project.
8. Links the component against both OpenSSL SSL and Crypto libraries.

The verified archive is cached under `.gcgen/cache/openssl`, so subsequent builds reuse it. The installed dependency is reused when its version marker matches.

## Dependency-only build

To download, verify, build, and install OpenSSL without generating a component:

```bash
python gcgen.py --fetch-openssl --openssl-only
```

Then build components using the installed prefix without another download:

```bash
python gcgen.py --openssl-prefix-only \
  --openssl-prefix .gcgen/deps/openssl \
  --input cipher.yaml --include . --build
```

## Options

| Option | Purpose | Default |
|---|---|---|
| `--fetch-openssl` | Download, verify, build and install OpenSSL before component generation | Off |
| `--openssl-version VERSION` | Select an exact OpenSSL 3.5.x release | `3.5.10` |
| `--openssl-prefix PATH` | Installation prefix; also used with `--openssl-prefix-only` | `.gcgen/deps/openssl` |
| `--openssl-cache PATH` | Cache for archives and extracted source | `.gcgen/cache/openssl` |
| `--openssl-sha256 HEX` | Supply a trusted 64-character SHA-256 digest instead of fetching the release sidecar | Official sidecar |
| `--openssl-jobs N` | Parallel OpenSSL build jobs | CPU count |
| `--openssl-static-only` | Configure OpenSSL without shared libraries | Off |
| `--openssl-force` | Force reconfiguration and rebuild | Off |
| `--openssl-prefix-only` | Use an already installed OpenSSL prefix | Off |
| `--openssl-only` | Build/configure OpenSSL and exit | Off |

## Platform requirements

- **Linux and macOS:** Perl, `make` or `gmake`, and a working C/C++ toolchain.
- **Windows/MSVC:** Perl and Visual Studio Build Tools with `nmake`, run from a configured developer command prompt.
- **Python:** 3.9 or newer, consistent with gcgen's existing requirement.

The automatic source build targets the local host. It intentionally refuses to use a host-built OpenSSL library for an Emscripten, custom, different-platform, or different-architecture build.

For cross-compilation, build OpenSSL for the target architecture with the appropriate target toolchain, then use that installation:

```bash
python gcgen.py --openssl-prefix-only \
  --openssl-prefix /path/to/target/openssl \
  --input cipher.yaml --include . --build
```

The supplied prefix must contain `include/openssl/opensslv.h` and OpenSSL 3.5 or newer. The generated CMake project receives `OPENSSL_ROOT_DIR`, and the direct compiler path receives the include and library directories.

## Build integration details

When an OpenSSL prefix is selected, gcgen adds `ssl` and `crypto` to the normalized toolchain link list. GCC/Clang and Emscripten command construction now includes configured library directories and link libraries. MSVC uses the OpenSSL Windows library names (`libssl.lib` and `libcrypto.lib`).

Generated CMake projects use:

```cmake
find_package(OpenSSL 3.5 REQUIRED COMPONENTS SSL Crypto)
target_link_libraries(component PRIVATE OpenSSL::SSL OpenSSL::Crypto)
```

The generated CMake target setup also applies compile definitions, include directories, library directories, compile flags, and link flags only to targets that were actually created. This fixes static-only output configurations.

## Security and supply-chain notes

- The source archive is downloaded over HTTPS and checked against the OpenSSL release SHA-256 sidecar before extraction.
- The checksum is an integrity check, not an independent signature verification. For high-assurance release pipelines, also verify the OpenSSL PGP signature against the signing-key fingerprint published by OpenSSL.
- The bootstrap does not configure or claim a FIPS-validated provider. Do not infer FIPS validation from the OpenSSL version alone.
- OpenSSL 3.5.10 is the current 3.5 LTS release used as this generator's default; keep the selected version updated as OpenSSL publishes security releases.

## Existing gcgen functionality

The OpenSSL changes do not replace the YAML parser, legacy `.gc` conversion, operation registry, pipeline and pool model, Python adapters, C++ extensions, process chains, C ABI v2, generated loader, sealing, Python bindings, front-ends, applications, pkg-config output, or supported compiler-family selection.
