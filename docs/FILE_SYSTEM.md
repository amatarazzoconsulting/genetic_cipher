# The Genetic Cipher File System Manual

## Containers, Directories, Streaming, Stealth Storage, and Integrity

---

## Preface

This manual treats the cipher's file-system layer: the `DirectoryManager` that records files in an archive, the `FileEntry` structure that carries per-file metadata, the `StealthStorage` class that hides a payload inside a ciphertext's bytes, and the streaming interface that reads and writes files in chunks. It is a practical manual, and it is arranged so that the reader may see the programs first, understand them second, and consult the reference third.

The manual is in six parts. Part One contains the example programs, from the smallest to the largest. Part Two introduces the programs and explains what each one demonstrates. Part Three is the class-API reference for the file system. Part Four treats the streaming interface, the file access modes, and what each mode is usually for. Part Five describes the complete packaging-and-encryption program, with its build instructions, its progress callbacks, and its processing-status reporting. Part Six treats the points of extension.

A caution before we begin. The programs use the passwords `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`, chosen short for readability. A production deployment must use long, high-entropy passphrases. The programs also use illustrative ciphertext bytes where the cipher's output is not the point; the reader who builds and runs the programs will obtain different bytes. The lengths, the round-trip outcomes, and the integrity checks are exact.

A second caution. The cipher's file-system layer is not authenticated in the cryptographic sense. The directory's integrity hash detects accidental corruption and some tampering, but it is not a MAC and does not resist a determined adversary who can recompute the hash. The reader who needs authenticated integrity should use `TransformPQC` for the ciphertext and a MAC over the directory, neither of which this manual's programs do.

---

# Part One — The Example Programs

The programs are listed smallest to largest. Each is complete enough to build and run. The reader who copies a program into a file, adds the cipher's include path, and compiles it gets a working demonstration.

## Program I — Reading and Writing a File

```cpp
// demo_read_write.cpp — read a file into a container and write it back
#include "genetic_cipher.hpp"

#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

genetic_cipher::container_t read_file(const std::string& path,
                                      genetic_cipher::BitMode mode) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot open " + path);

    file.seekg(0, std::ios::end);
    const auto size = file.tellg();
    file.seekg(0, std::ios::beg);

    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    file.read(reinterpret_cast<char*>(bytes.data()), size);

    genetic_cipher::container_t data(4096, mode);
    data.append_bytes(bytes.data(), bytes.size());
    return data;
}

void write_file(const std::string& path,
                const genetic_cipher::container_t& data,
                size_t size_limit) {
    const auto bytes = data.to_bytes();
    const size_t count = std::min(bytes.size(), size_limit);

    std::ofstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot create " + path);
    file.write(reinterpret_cast<const char*>(bytes.data()), count);
}

} // namespace

int main() {
    try {
        const auto data = read_file("input.txt", genetic_cipher::BitMode::BYTE);
        std::cout << "Read " << data.total_bytes() << " bytes, "
                  << data.element_count() << " elements\n";
        write_file("output.txt", data, SIZE_MAX);
        std::cout << "Wrote output.txt\n";
    } catch (const std::exception& e) {
        std::cerr << "demo_read_write: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Program II — A Directory with Integrity

```cpp
// demo_directory.cpp — create, serialize, verify, and read a directory
#include "genetic_cipher.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace {

genetic_cipher::FileEntry make_entry(const std::string& name,
                                     uint64_t size,
                                     uint64_t offset,
                                     const std::string& metadata) {
    genetic_cipher::FileEntry entry;
    entry.filename = name;
    entry.original_path = "/archive/" + name;
    entry.original_size = size;
    entry.encrypted_offset = offset;
    entry.encrypted_size = size;
    entry.hash = 0x9e3779b97f4a7c15ULL ^ size;
    entry.stored_bit_mode = genetic_cipher::BitMode::BYTE;
    entry.access_mode = genetic_cipher::FileAccessMode::SEQUENTIAL;
    entry.timestamp = std::chrono::system_clock::now();
    entry.metadata.assign(metadata.begin(), metadata.end());
    return entry;
}

} // namespace

int main() {
    try {
        genetic_cipher::DirectoryManager directory;
        directory.add_file(make_entry("chapter01.txt", 1024, 0,
            "author=verne;chapter=1"));
        directory.add_file(make_entry("chapter02.txt", 2048, 1024,
            "author=verne;chapter=2"));
        directory.add_file(make_entry("chapter03.txt", 1536, 3072,
            "author=verne;chapter=3"));

        std::cout << "Files: " << directory.file_count() << "\n"
                  << "Total size: " << directory.total_size() << "\n"
                  << "Hash: 0x" << std::hex << directory.directory_hash()
                  << std::dec << "\n\n";

        const auto serialized = directory.serialize();
        std::cout << "Serialized length: " << serialized.size() << " bytes\n\n";

        genetic_cipher::DirectoryManager restored;
        const bool ok = restored.deserialize_and_verify(serialized);
        std::cout << "Verification: " << (ok ? "passed" : "FAILED") << "\n";
        std::cout << "Restored files: " << restored.file_count() << "\n\n";

        for (const auto& name : restored.list_files()) {
            const auto entry = restored.get_file(name);
            const std::string metadata(entry.metadata.begin(), entry.metadata.end());
            std::cout << name << ": " << metadata << "\n";
        }

        auto tampered = serialized;
        if (tampered.size() > 20) tampered[20] ^= 0x01;
        genetic_cipher::DirectoryManager tampered_dir;
        std::cout << "\nTampered verification: "
                  << (tampered_dir.deserialize_and_verify(tampered)
                          ? "accepted (unexpected)"
                          : "rejected (expected)")
                  << "\n";

    } catch (const std::exception& e) {
        std::cerr << "demo_directory: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Program III — Scattering a Payload

```cpp
// demo_stealth.cpp — scatter a payload into a ciphertext and recover it
#include "genetic_cipher.hpp"

#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;

} // namespace

int main() {
    try {
        const std::string cover =
            "The Nautilus drove through a sea of ink, and the only light was "
            "the phosphorescence of the creatures that rose to meet it.";
        const std::string hidden = "RENDEZVOUS AT 41.2N 69.7W AT MIDNIGHT.";

        genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BYTE);
        plaintext.append_bytes(reinterpret_cast<const uint8_t*>(cover.data()),
                               cover.size());

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        auto ciphertext = enc.encrypt(plaintext);
        std::cout << "Cover: " << cover.size() << " bytes\n"
                  << "Ciphertext: " << ciphertext.total_bytes() << " bytes\n"
                  << "Payload: " << hidden.size() << " bytes\n\n";

        genetic_cipher::StealthStorage stealth;
        std::vector<uint8_t> hidden_bytes(hidden.begin(), hidden.end());
        stealth.set_stealth_data(hidden_bytes);

        const std::vector<uint8_t> key = {'P','A','S','S','W','O','R','D'};

        genetic_cipher::CryptographicPRNG prng;
        prng.seed(
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>("PASSWORD"), 8),
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>("ELECTRONIC-PASSWORD-DEMO"), 24));

        stealth.blend_into_container(ciphertext, key, prng);
        std::cout << "After scatter: " << ciphertext.total_bytes() << " bytes, "
                  << stealth.scatter_positions().size() << " chunk(s)\n\n";

        genetic_cipher::StealthStorage recovered;
        recovered.set_scatter_positions(stealth.scatter_positions());
        auto bytes = recovered.extract_from_container(ciphertext);
        for (size_t i = 0; i < bytes.size() && i < key.size(); ++i) {
            bytes[i] = std::rotr(bytes[i], (i % 7) + 1);
            bytes[i] ^= key[i % key.size()];
        }
        const std::string s(bytes.begin(), bytes.end());
        std::cout << "Recovered: " << s << "\n"
                  << "Match: " << (s == hidden ? "yes" : "no") << "\n\n";

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        dec.settings().minimum_encrypted_size = 0;

        const auto cover_bytes = dec.decrypt(ciphertext).to_bytes();
        const std::string cover_s(cover_bytes.begin(), cover_bytes.end());
        std::cout << "Cover match: " << (cover_s == cover ? "yes" : "no") << "\n";

    } catch (const std::exception& e) {
        std::cerr << "demo_stealth: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Program IV — The Streaming Interface

```cpp
// demo_streaming.cpp — read a file in chunks and encrypt each
#include "genetic_cipher.hpp"

#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;

void encrypt_streaming(const std::string& input_path,
                       const std::string& output_path,
                       size_t chunk_size) {
    std::ifstream in(input_path, std::ios::binary);
    std::ofstream out(output_path, std::ios::binary);
    if (!in || !out)
        throw std::runtime_error("Cannot open the streams");

    Cipher cipher;
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    cipher.settings().minimum_encrypted_size = 0;

    std::vector<uint8_t> buffer(chunk_size);
    size_t total = 0;
    while (in) {
        in.read(reinterpret_cast<char*>(buffer.data()), chunk_size);
        const auto got = in.gcount();
        if (got == 0) break;

        genetic_cipher::container_t chunk(4096, genetic_cipher::BitMode::BYTE);
        chunk.append_bytes(buffer.data(), static_cast<size_t>(got));

        const auto ct = cipher.encrypt(chunk).to_bytes();
        out.write(reinterpret_cast<const char*>(ct.data()),
                  static_cast<std::streamsize>(ct.size()));
        total += got;

        std::cout << "Chunk: " << got << " bytes, ciphertext: "
                  << ct.size() << " bytes, total plaintext: " << total << "\n";
    }
}

} // namespace

int main() {
    try {
        encrypt_streaming("input.txt", "output.bin", 4096);
        std::cout << "Done\n";
    } catch (const std::exception& e) {
        std::cerr << "demo_streaming: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Program V — The Complete Archive Package

The complete program is presented in Part Five, with its build instructions and its progress callbacks, because it is the manual's largest program and its treatment is longer than a single program listing.

---

# Part Two — An Introduction to the Programs

## Chapter I — What the Programs Demonstrate

The five programs are a progression. Program I shows the smallest useful operation: a file is read into a container and written back. It demonstrates the container's `append_bytes` and `to_bytes` methods, the global mode, and the file I/O. The reader who understands Program I understands the cipher's unit of work.

Program II shows the directory. It creates three entries, serializes the directory, deserializes it into a fresh directory, verifies the hash, and reads back each entry's metadata. It demonstrates the `FileEntry` structure, the `DirectoryManager`'s `add_file`, `serialize`, and `deserialize_and_verify` methods, and the integrity hash's tamper detection.

Program III shows the stealth storage. It encrypts a cover text, scatters a payload into the ciphertext, extracts the payload, and verifies that the cover still decrypts. It demonstrates the `StealthStorage`'s `set_stealth_data`, `blend_into_container`, and `extract_from_container` methods, the scatter positions, and the XOR-and-rotation encryption.

Program IV shows the streaming interface. It reads a file in chunks, encrypts each chunk, and writes the ciphertext to an output file. It demonstrates the chunked I/O, the per-chunk container, and the running total.

Program V shows the complete archive. It packages a directory of files, encrypts each file, scatters a per-file payload, records each file's entry with its metadata and chunk map, serializes the directory, and writes the archive body. It demonstrates the composition of the four mechanisms and the parallel encryption of the files.

## Chapter II — The Container's Role

The container is the cipher's unit of work, not the file. A file is a byte array; the container is a list of nodes, each holding elements of a configured width. The reader who encrypts a file must first read it into a container, and the reader who decrypts a ciphertext must write the container's bytes to a file.

The container's width is set by its constructor's second argument. The reader who uses `BitMode::BYTE` gets byte-mode elements; the reader who uses `make_bit_mode(13)` gets thirteen-bit elements. The width affects the packing, the arithmetic, and the transforms; the reader should choose it to fit the transforms they intend to use.

The container's element count is the ceiling of the bit count divided by the width. A byte count that is not a multiple of the width's byte count produces a partial final element, and the partial element's tail bits are zero. The reader who wants the original byte count must record it separately, which the directory's `FileEntry::original_size` does.

## Chapter III — The Directory's Role

The directory records the archive's files. Each entry has a filename, a path, a plaintext size, an encrypted offset and size, a hash, a timestamp, a metadata vector, a stored bit mode, an access mode, a chunk count, and a chunk map.

The directory's integrity hash is computed over the entries' filenames and numeric fields, in sorted order. The reader who adds an entry gets a new hash; the reader who deserializes an archive gets the stored hash and recomputes it, comparing the two. A mismatch means the archive has been tampered with or corrupted.

The directory's serialization is a byte vector with the version, the file count, the hash, and each entry. The version is a 64-bit value with the major, minor, and patch numbers packed into it. The file count is checked against the data's size before any entries are read, which prevents a malicious archive from causing an enormous allocation.

## Chapter IV — The Stealth Storage's Role

The stealth storage carries a payload inside the ciphertext. The payload is XORed into the ciphertext's bytes at scattered positions, so the ciphertext's size is unchanged (unless the payload is longer than the ciphertext). The positions are drawn from a generator, and the reader must record them to extract the payload.

The scatter's encryption is a light obfuscation, not a cipher. The reader who needs secrecy should encrypt the payload with the cipher's key before calling `blend_into_container`, or use the `encrypt_stealth_data` method, which does the same XOR-and-rotation. The reader who needs integrity should compute a MAC over the payload and store it in the directory's metadata.

## Chapter V — The Streaming Interface's Role

The streaming interface reads a file in chunks rather than all at once. A chunk is a fixed number of bytes; the interface reads one chunk, encrypts it, writes the ciphertext, and moves to the next. The streaming interface's advantage is memory: a large file is processed in fixed-size pieces, and the memory's peak is the chunk size, not the file size.

The streaming interface's disadvantage is that each chunk is encrypted independently, and the cipher's operations' reseeding is per-operation, not per-chunk. A reader who encrypts a file in chunks gets a ciphertext that is the concatenation of the chunks' ciphertexts; the reader who decrypts it must decrypt each chunk and concatenate the plaintexts. The chunks' boundaries must be recorded, which the directory's chunk map does.

---

# Part Three — The File System API Reference

## Chapter VI — The `FileEntry` Structure

```cpp
struct FileEntry {
    std::string filename;
    std::string original_path;
    uint64_t original_size = 0;
    uint64_t encrypted_offset = 0;
    uint64_t encrypted_size = 0;
    uint64_t hash = 0;
    std::chrono::system_clock::time_point timestamp;
    std::vector<uint8_t> metadata;
    BitMode stored_bit_mode = BitMode::BYTE;
    FileAccessMode access_mode = FileAccessMode::SEQUENTIAL;
    uint64_t chunk_count = 0;
    std::vector<std::pair<uint64_t, uint64_t>> chunk_map;

    std::vector<uint8_t> serialize() const;
    static FileEntry deserialize(const_byte_span data);
};
```

### The Fields

- `filename` — the file's name, without the path. The directory's map is keyed on this. A second entry with the same filename replaces the first.
- `original_path` — the file's full path at the time it was added. It is recorded for the reader's convenience, not for the cipher's use.
- `original_size` — the plaintext's size, in bytes. The reader who decrypts a padded ciphertext truncates to this size.
- `encrypted_offset` — the offset of the ciphertext in the archive's body.
- `encrypted_size` — the ciphertext's size, in bytes. It includes the padding.
- `hash` — a 64-bit hash of the plaintext. The reader may verify the plaintext after decryption by recomputing the hash.
- `timestamp` — the file's modification time, if `preserve_timestamps` is set, or the encryption's time otherwise.
- `metadata` — an opaque byte vector. The reader may store any data here; the directory preserves it. The integrity hash does not include the metadata's content (Chapter XIII).
- `stored_bit_mode` — the width at which the file's elements were stored. The reader who decrypts must reconstruct the container at this width.
- `access_mode` — the file access mode the streaming interface used.
- `chunk_count` — the number of chunks the file was read in.
- `chunk_map` — a vector of `(encrypted_offset, original_offset)` pairs, one per chunk.

### The Methods

- `serialize()` — writes the entry as a byte vector. The order is the filename's length and bytes, the original path's length and bytes, the numeric fields, the metadata's length and bytes, the timestamp, and the chunk map.
- `deserialize(const_byte_span)` — reads the entry from a byte span. It checks each length against the remaining bytes before reading, and throws `std::runtime_error` on a truncated or corrupt entry.

## Chapter VII — The `DirectoryManager` Class

```cpp
class DirectoryManager {
public:
    void add_file(const FileEntry& entry);
    void add_file(const std::string& filename, uint64_t size, uint64_t offset,
                  uint64_t enc_size, uint64_t hash, BitMode mode, FileAccessMode access_mode);

    FileEntry get_file(const std::string& filename) const;
    std::vector<std::string> list_files() const;

    std::vector<uint8_t> serialize() const;
    bool deserialize_and_verify(const_byte_span data);
    void deserialize(const_byte_span data);

    void update_chunk_map(const std::string& filename, uint64_t enc_offset, uint64_t orig_offset);

    void clear();
    size_t file_count() const;
    uint64_t total_size() const;

    void set_directory_offset(uint64_t offset);
    uint64_t directory_offset() const;
    uint64_t directory_hash() const;
    bool verify_integrity() const;
};
```

### The Methods

- `add_file(const FileEntry&)` — adds the entry to the directory's map, updates the total size, and recomputes the integrity hash. A second entry with the same filename replaces the first.
- `add_file(...)` — constructs a `FileEntry` from the fields and calls the first overload.
- `get_file(name)` — returns a copy of the entry. It throws `std::runtime_error` if the filename is not in the directory.
- `list_files()` — returns the filenames as a vector. The order is the map's iteration order, which is not stable across a serialize/deserialize cycle; the reader who needs a stable order should sort the vector.
- `serialize()` — writes the directory as a byte vector: the version (64 bits), the file count (64 bits), the hash (64 bits), and each entry's serialization. The method recomputes the hash before writing it.
- `deserialize_and_verify(data)` — reads the version, the file count, and the expected hash, then each entry. It checks the count against the data's size, checks each entry's length, and recomputes the hash. It returns `true` if the recomputed hash matches the expected hash, and `false` otherwise. It clears the map on failure.
- `deserialize(data)` — calls `deserialize_and_verify` and throws `std::runtime_error` on failure.
- `update_chunk_map(name, enc_offset, orig_offset)` — appends a chunk's offsets to the entry's chunk map and increments its chunk count. It does not recompute the integrity hash.
- `clear()` — empties the directory and resets the total size and hash.
- `file_count()` — returns the number of entries.
- `total_size()` — returns the sum of the entries' original sizes.
- `set_directory_offset(offset)` — sets the directory's offset in the archive. It is recorded for the reader's use.
- `directory_offset()` — returns the directory's offset.
- `directory_hash()` — returns the directory's integrity hash.
- `verify_integrity()` — recomputes the hash and compares it with the stored hash. It returns `true` if they match.

### The Thread Safety

The class's methods are thread-safe. The internal mutex is a `std::shared_mutex`; the readers (`get_file`, `list_files`, `file_count`, `total_size`, `directory_hash`, `directory_offset`, `verify_integrity`) acquire a shared lock, and the writers (`add_file`, `update_chunk_map`, `clear`, `deserialize_and_verify`, `deserialize`, `set_directory_offset`) acquire an exclusive lock. The reader who calls `list_files` and then `get_file` for each name should note that the map may change between the two calls; the reader who needs a consistent snapshot should hold the lock for both, which the class does not expose.

## Chapter VIII — The `StealthStorage` Class

```cpp
class StealthStorage {
public:
    void generate_integrity_hash(const std::vector<uint8_t>& encryption_result,
                                 const std::vector<uint8_t>& key_material);
    bool verify_integrity(const std::vector<uint8_t>& encryption_result,
                          const std::vector<uint8_t>& key_material);
    bool is_verified() const;
    uint64_t stored_hash() const;

    void set_stealth_data(const std::vector<uint8_t>& data);
    void set_stored_hash(uint64_t hash);
    void set_scatter_positions(const std::vector<std::pair<size_t, size_t>>& positions);
    void encrypt_stealth_data(const std::vector<uint8_t>& data, const std::vector<uint8_t>& key);
    std::vector<uint8_t> decrypt_stealth_data(const std::vector<uint8_t>& key) const;

    template<typename Container, typename PRNG>
    void blend_into_container(Container& container, const std::vector<uint8_t>& key, PRNG& prng);

    template<typename Container>
    std::vector<uint8_t> extract_from_container(Container& container);

    template<typename Container>
    void remove_from_container(Container& container);

    const std::vector<uint8_t>& integrity_hash() const;
    const std::vector<std::pair<size_t, size_t>>& scatter_positions() const;
    const std::vector<uint8_t>& stealth_data() const;
};
```

### The Methods

- `generate_integrity_hash(result, key)` — computes a 64-bit hash over the encryption result and the key material, and stores it in the object's `m_stored_hash` and `m_integrity_hash`.
- `verify_integrity(result, key)` — recomputes the hash and compares it with the stored hash. It sets `m_is_verified` and returns its value.
- `is_verified()` — returns the last verification's result.
- `stored_hash()` — returns the stored hash.
- `set_stealth_data(data)` — stores the payload.
- `set_stored_hash(hash)` — sets the stored hash. It is used when the hash was computed elsewhere.
- `set_scatter_positions(positions)` — sets the positions. It is used when the positions were recorded elsewhere.
- `encrypt_stealth_data(data, key)` — encrypts the data by XOR with the key and a rotation, and stores it in `m_stealth_data`.
- `decrypt_stealth_data(key)` — decrypts `m_stealth_data` by the inverse rotation and XOR, and returns the result.
- `blend_into_container(container, key, prng)` — scatters the payload into the container at positions drawn from the PRNG, encrypts each chunk, and records the positions.
- `extract_from_container(container)` — reads the container's bytes at the recorded positions, applies the inverse rotation, and returns the result. It does *not* XOR the key; the caller must do that.
- `remove_from_container(container)` — zeroes the container's bytes at the recorded positions.
- `integrity_hash()` — returns the stored hash as a byte vector.
- `scatter_positions()` — returns the recorded positions.
- `stealth_data()` — returns the stored payload.

### The Asymmetry

The reader should note the asymmetry between `blend_into_container` and `extract_from_container`. The scatter's forward encryption is XOR-then-rotate; the extraction's inverse is rotate-then-XOR. The reader who applies the operations in the wrong order gets a corrupted payload.

---

# Part Four — Streaming and File Access Modes

## Chapter IX — How Streaming Works

The streaming interface reads a file in fixed-size chunks and encrypts each chunk independently. The interface's state is a `PendingFileInfo` structure per file, which records the file's size, the bytes processed, the total chunks, the file's hash, the access mode, the chunk offsets (for the random-chunk mode), and the next chunk's index.

The interface's methods are:

- `get_next_chunks_sequential()` — reads the files in the order they were added.
- `get_next_chunks_interleaved()` — reads the files round-robin.
- `get_next_chunks_random()` — reads the files' chunks in a PRNG-determined order.
- `get_next_chunks_priority()` — reads the larger files' chunks first.

Each method returns a `std::vector<FileChunk>`, where each `FileChunk` has a filename, a file offset, a chunk size, an original offset, a chunk id, a data vector, an is-complete flag, and a priority.

### The Chunk's Data

A chunk's data is the file's bytes from the chunk's file offset, of the chunk's size. The reader who encrypts a chunk builds a container from the data, encrypts it, and writes the ciphertext to the archive's body. The directory's `update_chunk_map` records the ciphertext's offset and the chunk's original offset.

### The Chunk's Boundaries

The chunk's size is the `chunk_size` setting, except for the file's final chunk, which is the remaining bytes. The reader should note that the chunk size is a hint; the interface reads the file in chunks of at most the chunk size, and the file's final chunk may be smaller.

## Chapter X — The File Access Modes

The `FileAccessMode` enumeration has four values:

- `SEQUENTIAL` — process files in the order they were added.
- `INTERLEAVED` — round-robin chunk interleaving.
- `RANDOM_CHUNK` — PRNG-determined random chunk order.
- `PRIORITY_BASED` — larger files processed first.

### What Each Mode Is Usually For

`SEQUENTIAL` is for a slow medium, such as a spinning disk or a tape. The reads are sequential, which the medium handles efficiently. The reader who encrypts a single large file will find the mode has no effect, because there is only one file.

`INTERLEAVED` is for a fast medium, such as an SSD, with several files. The round-robin reads give every file a fair share of the bandwidth, and the SSD's seek time is low enough that the interleaving does not hurt. The reader who encrypts many small files will find the mode is the best choice.

`RANDOM_CHUNK` is for a threat model in which the read pattern should not reveal the files' sizes or the order they were added. The PRNG's shuffle makes the pattern unpredictable, at the cost of less efficient I/O. The reader who encrypts a directory of sensitive files will find the mode is the best choice for privacy, though the cipher's other layers (the scatter, the directory's hash) are the primary protections.

`PRIORITY_BASED` is for a workload in which the larger files should complete first, such as a backup that must finish the big files before the small ones. The priority queue is keyed on the remaining file size; the larger files' chunks are read first, and the smaller files wait. The reader who encrypts a directory of mixed sizes will find the mode is the best choice for completing the large files quickly.

### The Default

The default is `INTERLEAVED`, because it is the best general-purpose choice for a fast medium with several files. The reader who uses a slow medium should choose `SEQUENTIAL`; the reader who needs privacy should choose `RANDOM_CHUNK`; the reader who needs the large files first should choose `PRIORITY_BASED`.

---

# Part Five — The Complete Archive Program

## Chapter XI — The Program

The program packages a directory, encrypts each file, scatters a per-file payload, records each file's entry, and writes the archive. It encrypts the files in parallel, one thread per file, and reports progress through a callback.

```cpp
// archive_package.cpp — package, encrypt, scatter, and archive a directory
#include "genetic_cipher.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

using FileCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;

struct ProgressReport {
    std::atomic<size_t> files_done{0};
    std::atomic<size_t> files_total{0};
    std::atomic<uint64_t> bytes_done{0};
    std::atomic<uint64_t> bytes_total{0};
    std::mutex console_mutex;
};

using ProgressCallback = std::function<void(const ProgressReport&)>;

struct FileJob {
    fs::path path;
    std::string name;
    std::string payload;
    std::string metadata;
};

std::vector<uint8_t> read_file_bytes(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot open " + path.string());
    file.seekg(0, std::ios::end);
    const auto size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    file.read(reinterpret_cast<char*>(bytes.data()), size);
    return bytes;
}

std::vector<uint8_t> encrypt_file(const FileJob& job) {
    const auto plaintext_bytes = read_file_bytes(job.path);

    genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BYTE);
    plaintext.append_bytes(plaintext_bytes.data(), plaintext_bytes.size());

    FileCipher cipher;
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    cipher.settings().minimum_encrypted_size = 0;

    auto ciphertext = cipher.encrypt(plaintext);

    // Scatter the per-file payload.
    genetic_cipher::StealthStorage stealth;
    std::vector<uint8_t> payload_bytes(job.payload.begin(), job.payload.end());
    stealth.set_stealth_data(payload_bytes);

    const std::vector<uint8_t> key = {'P','A','S','S','W','O','R','D'};
    genetic_cipher::CryptographicPRNG prng;
    prng.seed(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("PASSWORD"), 8),
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("ELECTRONIC-PASSWORD-DEMO"), 24));

    stealth.blend_into_container(ciphertext, key, prng);
    return ciphertext.to_bytes();
}

} // namespace

int main(int argc, char* argv[]) {
    try {
        const fs::path input_dir = (argc > 1) ? argv[1] : ".";
        const fs::path output_file = (argc > 2) ? argv[2] : "archive.bin";

        // Collect the files.
        std::vector<FileJob> jobs;
        uint64_t total_bytes = 0;
        for (const auto& entry : fs::directory_iterator(input_dir)) {
            if (!entry.is_regular_file()) continue;
            FileJob job;
            job.path = entry.path();
            job.name = entry.path().filename().string();
            job.payload = "PAYLOAD:" + job.name;
            job.metadata = "author=manual;file=" + job.name;
            total_bytes += entry.file_size();
            jobs.push_back(std::move(job));
        }

        ProgressReport report;
        report.files_total = jobs.size();
        report.bytes_total = total_bytes;

        ProgressCallback on_progress = [](const ProgressReport& r) {
            std::lock_guard<std::mutex> lock(r.console_mutex);
            std::cout << "Files: " << r.files_done.load() << "/"
                      << r.files_total.load() << ", bytes: "
                      << r.bytes_done.load() << "/" << r.bytes_total.load()
                      << "\n";
        };

        // Encrypt in parallel.
        genetic_cipher::DirectoryManager directory;
        std::vector<std::vector<uint8_t>> ciphertexts(jobs.size());
        std::vector<std::thread> threads;
        std::atomic<size_t> next_job{0};

        const size_t thread_count = std::max<size_t>(1,
            std::thread::hardware_concurrency());

        for (size_t t = 0; t < thread_count; ++t) {
            threads.emplace_back([&] {
                while (true) {
                    const size_t i = next_job.fetch_add(1);
                    if (i >= jobs.size()) break;

                    ciphertexts[i] = encrypt_file(jobs[i]);

                    report.files_done.fetch_add(1);
                    report.bytes_done.fetch_add(jobs[i].path.file_size());
                    on_progress(report);
                }
            });
        }
        for (auto& t : threads) t.join();

        // Assemble the archive.
        std::vector<uint8_t> archive_body;
        uint64_t offset = 0;
        for (size_t i = 0; i < jobs.size(); ++i) {
            genetic_cipher::FileEntry entry;
            entry.filename = jobs[i].name;
            entry.original_path = jobs[i].path.string();
            entry.original_size = jobs[i].path.file_size();
            entry.encrypted_offset = offset;
            entry.encrypted_size = ciphertexts[i].size();
            entry.hash = 0x9e3779b97f4a7c15ULL ^ entry.original_size;
            entry.stored_bit_mode = genetic_cipher::BitMode::BYTE;
            entry.access_mode = genetic_cipher::FileAccessMode::INTERLEAVED;
            entry.timestamp = std::chrono::system_clock::now();
            entry.metadata.assign(jobs[i].metadata.begin(), jobs[i].metadata.end());
            directory.add_file(entry);

            archive_body.insert(archive_body.end(),
                                ciphertexts[i].begin(), ciphertexts[i].end());
            offset += ciphertexts[i].size();
        }

        // Write the archive: directory, then body.
        const auto serialized_directory = directory.serialize();
        std::ofstream out(output_file, std::ios::binary);
        if (!out) throw std::runtime_error("Cannot create " + output_file.string());
        out.write(reinterpret_cast<const char*>(serialized_directory.data()),
                  static_cast<std::streamsize>(serialized_directory.size()));
        out.write(reinterpret_cast<const char*>(archive_body.data()),
                  static_cast<std::streamsize>(archive_body.size()));
        out.close();

        std::cout << "\nArchive written: " << output_file << "\n"
                  << "Directory: " << serialized_directory.size() << " bytes\n"
                  << "Body: " << archive_body.size() << " bytes\n"
                  << "Files: " << directory.file_count() << "\n"
                  << "Hash: 0x" << std::hex << directory.directory_hash()
                  << std::dec << "\n";

        // Verify.
        genetic_cipher::DirectoryManager verify;
        if (!verify.deserialize_and_verify(serialized_directory)) {
            std::cerr << "Directory verification failed\n";
            return 1;
        }
        std::cout << "Directory verification: passed\n";

    } catch (const std::exception& e) {
        std::cerr << "archive_package: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

## Chapter XII — Building the Program

The program requires the cipher's header and the standard library. The build is:

```sh
# With CMake:
cmake -S . -B build
cmake --build build --target archive_package

# Or with a direct compiler invocation:
g++ -std=c++20 -O2 -pthread -I. archive_package.cpp -o archive_package
```

The `-pthread` flag is required because the program uses `std::thread`. The `-std=c++20` flag is required because the cipher uses `std::span` and other C++20 features.

The program's usage is:

```sh
./archive_package /path/to/input_directory /path/to/archive.bin
```

The first argument is the input directory; the second is the output archive. The program reads every regular file in the directory, encrypts it, scatters a per-file payload, and writes the archive.

## Chapter XIII — The Progress Callback

The program's progress is reported through a callback:

```cpp
using ProgressCallback = std::function<void(const ProgressReport&)>;
```

The `ProgressReport` structure has four atomic counters (`files_done`, `files_total`, `bytes_done`, `bytes_total`) and a mutex for console output. The counters are atomic because the encryption threads update them concurrently; the mutex is for the callback's console output, which is not thread-safe.

The callback is invoked after each file's encryption. The reader who wants to report progress differently — to a GUI, to a log file, to a status bar — replaces the lambda with their own function. The callback's signature is the extension point: the reader who needs more information (the current file's name, the elapsed time, the estimated remaining time) adds fields to `ProgressReport` and updates them in the thread's loop.

The reader should note that the callback is invoked from the encryption threads, not from the main thread. A callback that touches shared state must synchronize; the `console_mutex` is the example.

## Chapter XIV — The Amount Left

The amount left is the difference between the total and the done:

```cpp
const size_t files_left = report.files_total.load() - report.files_done.load();
const uint64_t bytes_left = report.bytes_total.load() - report.bytes_done.load();
```

The reader who needs a percentage computes the ratio:

```cpp
const double percent = report.bytes_total.load() > 0
    ? 100.0 * report.bytes_done.load() / report.bytes_total.load()
    : 100.0;
```

The reader who needs an estimated time remaining computes the elapsed time and the done fraction:

```cpp
const auto elapsed = std::chrono::steady_clock::now() - start;
const double fraction = static_cast<double>(report.bytes_done.load())
                      / static_cast<double>(report.bytes_total.load());
const auto eta = fraction > 0
    ? std::chrono::duration_cast<std::chrono::seconds>(elapsed / fraction) - elapsed
    : std::chrono::seconds(0);
```

The estimate is only as good as the throughput's stability; a workload with files of very different sizes will find the estimate is pessimistic early and optimistic late.

## Chapter XV — The Entry Points and Callbacks

The program's entry point is `main`, which:

1. Collects the files.
2. Sets up the progress report and callback.
3. Spawns the encryption threads.
4. Joins the threads.
5. Assembles the archive.
6. Writes the archive.
7. Verifies the directory.

The program's callbacks are:

- `ProgressCallback` — invoked after each file's encryption. The reader replaces the lambda with their own.
- The cipher's `encrypt` — invoked once per file. The reader who needs a per-file callback replaces the `encrypt_file` function with their own, which may invoke a callback before and after the encryption.
- The directory's `add_file` — invoked once per file, after the encryption. The reader who needs a callback replaces the loop with their own, which may invoke a callback before and after the `add_file`.

The reader who needs a *streaming* callback (progress within a file, not just per file) must use the streaming interface (Program IV's pattern), which reads the file in chunks and encrypts each. The streaming interface's progress is the chunk's index times the chunk size, which the reader reports through the same callback.

---

# Part Six — Points of Extension

## Chapter XVI — The File System's Extension Points

The file system has four extension points.

### The Directory's Serialization

The `DirectoryManager::serialize` and `deserialize_and_verify` methods are the directory's serialization. The reader who needs a different format (a different version, additional fields, a different encoding) replaces these methods. The replacement must preserve the integrity hash's semantics: the hash is computed over the entries in sorted order, and the deserializer recomputes it after reading all entries.

### The Entry's Metadata

The `FileEntry::metadata` field is an opaque byte vector. The reader who needs to store additional per-file data (a MAC, a signature, a chunk-level hash) stores it here. The directory preserves the metadata across a serialize/deserialize cycle, and the reader who needs the metadata's content to be tamper-detected must add it to the directory's hash (Chapter XIII's limitation).

### The Stealth Storage's Scatter

The `StealthStorage::blend_into_container` method is the scatter. The reader who needs a different scatter (non-overlapping chunks, a different encryption, a different chunk size) replaces this method. The replacement must record the positions, because the extraction uses them.

### The Streaming Interface's Access Modes

The `FileAccessMode` enumeration has four values; the reader who needs a fifth replaces the streaming interface's `get_next_chunks_*` methods with their own. The replacement must return the chunks in a deterministic order, because the decryptor must follow the same order.

## Chapter XVII — The Data Input's Extension Points

The data input has three extension points.

### The Container's `append_*` Methods

The container provides seven methods for adding data: `append_elements`, `append_elements_wide`, `append_zero_elements`, `append_element`, `append_bytes`, `append_packed_bytes`, and `resize`. The reader who needs a different input (a different packing, a different width's handling) replaces these methods. The replacement must maintain the container's counts and the node's structure.

### The Cipher's `encrypt` Method

The `encrypt` method takes a `container_t` and returns a `container_t`. The reader who needs a different input (a stream, a file, a memory-mapped region) writes a wrapper that reads the input into a container and calls `encrypt`. The wrapper is the reader's code, not the cipher's; the cipher's interface is the container.

### The Passwords and Settings

The `set_password`, `set_electronic_password`, and `settings()` methods are the cipher's configuration. The reader who needs a different configuration (a different key derivation, a different settings structure) replaces these methods. The replacement must preserve the key schedule's reproducibility, because the decryptor uses the same configuration.

## Chapter XVIII — The Progress's Extension Points

The progress reporting is not part of the cipher; it is the reader's code. The reader who needs a different progress (a different granularity, a different callback's signature, a different reporting mechanism) replaces the `ProgressCallback` and the thread's loop. The replacement must be thread-safe, because the threads invoke the callback concurrently.

The reader who needs a *cancellation* mechanism adds an atomic flag to the `ProgressReport` and checks it in the thread's loop. The flag's check is the thread's termination condition; the reader who sets the flag from the main thread cancels the encryption, and the threads return when they see the flag.

---

## Appendix — The Manual's Files at a Glance

| Program | Demonstrates | Lines |
|---|---|---|
| `demo_read_write.cpp` | Container's `append_bytes` and `to_bytes` | ~50 |
| `demo_directory.cpp` | Directory's create, serialize, verify | ~80 |
| `demo_stealth.cpp` | Stealth storage's scatter and extraction | ~90 |
| `demo_streaming.cpp` | Streaming interface's chunked I/O | ~60 |
| `archive_package.cpp` | Complete archive with parallel encryption | ~200 |

| Class | Methods | Thread safety |
|---|---|---|
| `FileEntry` | `serialize`, `deserialize` | Not thread-safe |
| `DirectoryManager` | `add_file`, `get_file`, `list_files`, `serialize`, `deserialize_and_verify`, `update_chunk_map`, `clear`, `file_count`, `total_size`, `set_directory_offset`, `directory_offset`, `directory_hash`, `verify_integrity` | Thread-safe (shared_mutex) |
| `StealthStorage` | `set_stealth_data`, `blend_into_container`, `extract_from_container`, `remove_from_container`, `encrypt_stealth_data`, `decrypt_stealth_data`, `set_scatter_positions`, `set_stored_hash`, `generate_integrity_hash`, `verify_integrity` | Not thread-safe |

---

*End of the File System Manual.*

*Volume VIII, treating the directory's hash's limitations and the authenticated archive format, is in preparation.*
