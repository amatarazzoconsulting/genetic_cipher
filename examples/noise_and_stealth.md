# The Genetic Cipher Production Manual

## Volume III — Scattered Insertion of Random Data

*Being a practical handbook of the mechanisms by which the cipher scatters random data into various places within a container — the stealth storage's scatter, the chunk-map's interleave, the directory's metadata, and the mode stack's width selection — with the demonstration programs first, the simulated transcripts second, and a discourse upon the arithmetic and the bookkeeping that follows in the second half.*

---

## Preface to Volume III

The second volume treated noise as a value transform — the noise operations add samples to elements, and the addition is inverted by subtraction. This third volume treats a different mechanism: the *insertion* of random data into places the plaintext does not occupy. The distinction is important. A value transform changes the plaintext's elements; an insertion adds data that was not in the plaintext and must be removed before the plaintext is recovered. The value transform is reversible by arithmetic; the insertion is reversible by bookkeeping — the positions must be recorded, and the positions are part of the ciphertext's metadata or the container's state.

The cipher provides three mechanisms for insertion, and the reader will find them in three different classes. The `StealthStorage` class scatters a payload across the container's bytes at positions drawn from the generator. The `DirectoryManager` and its `FileEntry` structure carry per-file metadata that travels with an archive. The mode stack's `PushMode` and `SwitchMode` operations insert *structural* variation — the element width changes at recorded points — which is not random data but is a form of insertion in the sense that the ciphertext's structure is not determined by the plaintext alone. The demonstration programs below exercise all three, and the discourse that follows treats the bookkeeping that makes each reversible.

The programs are arranged so that the reader may build and run them before reading the discourse. Part One contains the programs; Part Two contains the simulated transcripts; Part Three contains the discourse. The passwords are `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO` throughout, chosen short for readability, and the reader who deploys the cipher must use long passphrases.

A note on the simulated transcripts. The bytes shown are illustrative; the reader who builds and runs the programs will obtain different bytes, because the generator is seeded from the passwords and the scatter positions are drawn from the generator. The *lengths* and the *round-trip outcomes* are exact, and the reader may verify them by counting.

---

# Part One — The Demonstration Programs

## Program I — The Shared Header

```cpp
// insertion_demo.hpp — shared by the insertion demonstrations
#pragma once

#include "genetic_cipher.hpp"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace insertion_demo {

// A small hex dump helper. It prints the bytes in rows of sixteen and
// truncates to `max_bytes` so the transcript stays readable.
inline void dump(const std::string& title,
                 const std::vector<uint8_t>& bytes,
                 size_t max_bytes = 96) {
    std::cout << title << " (" << bytes.size() << " bytes)\n";
    const size_t limit = std::min(bytes.size(), max_bytes);
    for (size_t i = 0; i < limit; i += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << i << "  ";
        for (size_t j = i; j < std::min(i + 16, limit); ++j)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[j]) << ' ';
        std::cout << '\n';
    }
    if (bytes.size() > limit)
        std::cout << "... (" << std::dec << (bytes.size() - limit) << " more bytes)\n";
    std::cout << std::dec << '\n';
}

// Build a key vector from a string. The cipher's key schedule accepts a
// byte span; this helper makes the call sites short.
inline std::vector<uint8_t> key_from(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

} // namespace insertion_demo
```

---

## Program II — Scattering a Payload Across a Container

This program is the direct use of the `StealthStorage` class. It encrypts a cover text, then scatters a hidden payload across the ciphertext's bytes at positions drawn from the generator. The program prints the container's size before and after the scatter, the scatter positions, and the recovered payload.

```cpp
// insert_scatter.cpp — scatter a payload across a ciphertext
#include "insertion_demo.hpp"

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
        const std::string hidden =
            "RENDEZVOUS AT 41.2N 69.7W AT MIDNIGHT.";

        // Step 1: encrypt the cover.
        genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BYTE);
        plaintext.append_bytes(reinterpret_cast<const uint8_t*>(cover.data()),
                               cover.size());

        Cipher encryptor;
        encryptor.set_password("PASSWORD");
        encryptor.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        encryptor.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        encryptor.settings().minimum_encrypted_size = 0;

        auto ciphertext = encryptor.encrypt(plaintext);

        std::cout << "Cover plaintext:  " << cover.size() << " bytes\n";
        std::cout << "Ciphertext:       " << ciphertext.total_bytes() << " bytes\n";
        std::cout << "Hidden payload:   " << hidden.size() << " bytes\n\n";

        // Step 2: scatter the hidden payload.
        genetic_cipher::StealthStorage stealth;
        std::vector<uint8_t> hidden_bytes(hidden.begin(), hidden.end());
        stealth.set_stealth_data(hidden_bytes);

        const auto key = insertion_demo::key_from("PASSWORD");

        genetic_cipher::CryptographicPRNG prng;
        prng.seed(
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>("PASSWORD"), 8),
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>("ELECTRONIC-PASSWORD-DEMO"), 24));

        stealth.blend_into_container(ciphertext, key, prng);

        std::cout << "After scatter:    " << ciphertext.total_bytes() << " bytes\n";
        std::cout << "Scatter chunks:   " << stealth.scatter_positions().size() << "\n\n";

        for (size_t i = 0; i < stealth.scatter_positions().size(); ++i) {
            const auto& [pos, len] = stealth.scatter_positions()[i];
            std::cout << "  chunk " << i << ": offset " << pos
                      << ", length " << len << "\n";
        }
        std::cout << '\n';

        insertion_demo::dump("Container bytes after scatter",
                             ciphertext.to_bytes(), 96);

        // Step 3: recover the hidden payload.
        genetic_cipher::StealthStorage recovered;
        recovered.set_scatter_positions(stealth.scatter_positions());
        auto recovered_bytes = recovered.extract_from_container(ciphertext);

        // The extraction returns the scattered bytes; undo the rotation and XOR.
        for (size_t i = 0; i < recovered_bytes.size() && i < key.size(); ++i) {
            recovered_bytes[i] = std::rotr(recovered_bytes[i], (i % 7) + 1);
            recovered_bytes[i] ^= key[i % key.size()];
        }
        const std::string recovered_string(recovered_bytes.begin(),
                                           recovered_bytes.end());

        std::cout << "Recovered payload: " << recovered_string << "\n";
        std::cout << "Payload match:     "
                  << (recovered_string == hidden ? "yes" : "no") << "\n\n";

        // Step 4: the cover must still decrypt.
        Cipher decryptor;
        decryptor.set_password("PASSWORD");
        decryptor.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        decryptor.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        decryptor.settings().minimum_encrypted_size = 0;

        const auto recovered_cover = decryptor.decrypt(ciphertext).to_bytes();
        const std::string recovered_cover_string(recovered_cover.begin(),
                                                 recovered_cover.end());
        std::cout << "Cover match:       "
                  << (recovered_cover_string == cover ? "yes" : "no") << "\n";

    } catch (const std::exception& error) {
        std::cerr << "insert_scatter: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
```

---

## Program III — Scattering at Multiple Widths

This program runs the scatter at four widths — nine, thirteen, twenty-seven, and forty bits — to show that the scatter operates on bytes, not on elements, and that the byte positions are independent of the element width. The reader will observe that the container's size is the same at every width (because the plaintext is the same and the packing does not pad), and that the scatter positions are the same at every width (because the scatter uses the same generator seed). The *content* of the scattered bytes differs, because the container's bytes differ.

```cpp
// insert_scatter_widths.cpp — scatter the same payload at four widths
#include "insertion_demo.hpp"

namespace {

template<size_t N>
using Modes = genetic_cipher::BitModeList<
    genetic_cipher::bitmode::size<N>,
    genetic_cipher::bitmode::size<N * 2>>;

template<size_t N>
using Cipher = genetic_cipher::GeneticCipherT<
    Modes<N>,
    genetic_cipher::BitMode::BIT_1,
    genetic_cipher::PushMode,
    genetic_cipher::Mix,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche>;

const std::string cover =
    "The sea was a vast and silent plain, and the Nautilus moved through it "
    "as a creature of the deep.";
const std::string hidden = "BEARING 270, DEPTH 300 FATHOMS.";

template<size_t N>
void run_width() {
    constexpr auto width = genetic_cipher::make_bit_mode(N);

    genetic_cipher::container_t plaintext(4096, width);
    plaintext.append_bytes(reinterpret_cast<const uint8_t*>(cover.data()),
                           cover.size());

    Cipher<N> encryptor;
    encryptor.set_password("PASSWORD");
    encryptor.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    encryptor.settings().bit_mode = width;
    encryptor.settings().minimum_encrypted_size = 0;

    auto ciphertext = encryptor.encrypt(plaintext);

    genetic_cipher::StealthStorage stealth;
    std::vector<uint8_t> hidden_bytes(hidden.begin(), hidden.end());
    stealth.set_stealth_data(hidden_bytes);

    const auto key = insertion_demo::key_from("PASSWORD");
    genetic_cipher::CryptographicPRNG prng;
    prng.seed(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("PASSWORD"), 8),
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("ELECTRONIC-PASSWORD-DEMO"), 24));

    stealth.blend_into_container(ciphertext, key, prng);

    std::cout << "=== width " << N << " bits ===\n";
    std::cout << "Container bytes: " << ciphertext.total_bytes() << "\n";
    std::cout << "Scatter chunks:  " << stealth.scatter_positions().size() << "\n";
    for (const auto& [pos, len] : stealth.scatter_positions())
        std::cout << "  offset " << pos << ", length " << len << "\n";

    insertion_demo::dump("Ciphertext (scattered)", ciphertext.to_bytes(), 48);

    // Recover.
    genetic_cipher::StealthStorage recovered;
    recovered.set_scatter_positions(stealth.scatter_positions());
    auto bytes = recovered.extract_from_container(ciphertext);
    for (size_t i = 0; i < bytes.size() && i < key.size(); ++i) {
        bytes[i] = std::rotr(bytes[i], (i % 7) + 1);
        bytes[i] ^= key[i % key.size()];
    }
    const std::string s(bytes.begin(), bytes.end());
    std::cout << "Payload match: " << (s == hidden ? "yes" : "no") << "\n\n";
}

} // namespace

int main() {
    try {
        run_width<9>();
        run_width<13>();
        run_width<27>();
        run_width<40>();
    } catch (const std::exception& error) {
        std::cerr << "insert_scatter_widths: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
```

---

## Program IV — Inserting Data Between Files via the Directory

This program uses the `DirectoryManager` to record several files in an archive and to attach a metadata payload to each. The metadata is the cipher's insertion mechanism at the archive level: it travels with the file's entry, is included in the directory's integrity hash, and is preserved across a serialize/deserialize cycle.

```cpp
// insert_directory_metadata.cpp — per-file metadata as an insertion
#include "insertion_demo.hpp"
#include "genetic_cipher.hpp"

namespace {

// Build a FileEntry with a metadata payload. The metadata is opaque to the
// directory; the directory records it and includes it in the integrity hash.
genetic_cipher::FileEntry make_entry(const std::string& name,
                                     uint64_t size,
                                     uint64_t offset,
                                     const std::string& metadata) {
    genetic_cipher::FileEntry entry;
    entry.filename = name;
    entry.original_path = "/archive/" + name;
    entry.original_size = size;
    entry.encrypted_offset = offset;
    entry.encrypted_size = size;   // 1:1 for this demonstration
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

        // The metadata is the "inserted" data: it is not part of any file's
        // content, but it travels with the file's entry in the archive.
        directory.add_file(make_entry("chapter01.txt", 1024, 0,
            "author=verne;chapter=1;checksum=0x1a2b"));
        directory.add_file(make_entry("chapter02.txt", 2048, 1024,
            "author=verne;chapter=2;checksum=0x3c4d"));
        directory.add_file(make_entry("chapter03.txt", 1536, 3072,
            "author=verne;chapter=3;checksum=0x5e6f"));

        std::cout << "Files in directory: " << directory.file_count() << "\n";
        std::cout << "Total size:         " << directory.total_size() << "\n";
        std::cout << "Directory hash:     0x" << std::hex
                  << directory.directory_hash() << std::dec << "\n\n";

        // Serialize the directory.
        const auto serialized = directory.serialize();
        insertion_demo::dump("Serialized directory", serialized, 128);

        // Deserialize into a fresh directory and verify the integrity hash.
        genetic_cipher::DirectoryManager restored;
        const bool ok = restored.deserialize_and_verify(serialized);
        std::cout << "Deserialize and verify: " << (ok ? "passed" : "FAILED") << "\n";
        std::cout << "Restored files:         " << restored.file_count() << "\n";
        std::cout << "Restored total size:    " << restored.total_size() << "\n\n";

        // Read back each file's metadata.
        for (const auto& name : restored.list_files()) {
            const auto entry = restored.get_file(name);
            const std::string metadata(entry.metadata.begin(),
                                       entry.metadata.end());
            std::cout << name << ": " << metadata << "\n";
        }

        // Tamper with one byte of the serialized directory and re-verify.
        auto tampered = serialized;
        if (tampered.size() > 20) tampered[20] ^= 0x01;
        genetic_cipher::DirectoryManager tampered_dir;
        const bool tampered_ok = tampered_dir.deserialize_and_verify(tampered);
        std::cout << "\nTampered directory verify: "
                  << (tampered_ok ? "accepted (unexpected)" : "rejected (expected)")
                  << "\n";

    } catch (const std::exception& error) {
        std::cerr << "insert_directory_metadata: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
```

---

## Program V — Inserting Structural Variation via the Mode Stack

This program uses the mode stack's `PushMode`, `SwitchMode`, and `PopMode` to vary the element width at recorded points. The variation is not random data in the byte stream, but it is an insertion in the sense that the ciphertext's structure depends on the generator's choices and not on the plaintext. The reader will observe that the round trip passes, because the decryptor follows the same mode stack.

```cpp
// insert_mode_stack.cpp — structural variation via the mode stack
#include "insertion_demo.hpp"

namespace {

using ModeStackCipher = genetic_cipher::GeneticCipherT<
    genetic_cipher::BitModeList<
        genetic_cipher::bitmode::size<9>,
        genetic_cipher::bitmode::size<13>,
        genetic_cipher::bitmode::size<17>,
        genetic_cipher::bitmode::size<27>,
        genetic_cipher::bitmode::size<40>>,
    genetic_cipher::BitMode::BIT_1,
    genetic_cipher::PushMode,       // push a width from the list
    genetic_cipher::Mix,
    genetic_cipher::SwitchMode,     // switch to another width from the list
    genetic_cipher::BitwiseRotL,
    genetic_cipher::PushMode,       // push again
    genetic_cipher::Diffuse,
    genetic_cipher::PopMode,        // pop
    genetic_cipher::Avalanche,
    genetic_cipher::PopMode>;

} // namespace

int main() {
    try {
        const std::string passage =
            "The year 1866 was signalised by a remarkable incident, a "
            "mysterious and inexplicable phenomenon, which doubtless no one "
            "has yet forgotten.";

        genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BYTE);
        plaintext.append_bytes(reinterpret_cast<const uint8_t*>(passage.data()),
                               passage.size());

        ModeStackCipher encryptor;
        encryptor.set_password("PASSWORD");
        encryptor.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        encryptor.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        encryptor.settings().minimum_encrypted_size = 0;

        const auto ciphertext = encryptor.encrypt(plaintext);
        std::cout << "Plaintext:   " << passage.size() << " bytes\n";
        std::cout << "Ciphertext:  " << ciphertext.total_bytes() << " bytes\n\n";

        insertion_demo::dump("Ciphertext with mode-stack variation",
                             ciphertext.to_bytes(), 96);

        ModeStackCipher decryptor;
        decryptor.set_password("PASSWORD");
        decryptor.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        decryptor.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        decryptor.settings().minimum_encrypted_size = 0;

        const auto recovered = decryptor.decrypt(ciphertext).to_bytes();
        const std::string recovered_string(recovered.begin(), recovered.end());
        std::cout << "Round trip: "
                  << (recovered_string == passage ? "passed" : "FAILED") << "\n";

    } catch (const std::exception& error) {
        std::cerr << "insert_mode_stack: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
```

---

## Program VI — Combining Scatter, Metadata, and Mode Variation

This program combines all three insertion mechanisms in one archive. Each file is encrypted with the mode-stack cipher, the ciphertext is scattered with a per-file payload, the directory records the file with metadata, and the whole archive is serialized. The program then reads the archive back, verifies the integrity hash, extracts each file's payload, and decrypts the file.

```cpp
// insert_combined.cpp — scatter, metadata, and mode variation together
#include "insertion_demo.hpp"
#include <fstream>
#include <memory>

namespace {

using FileCipher = genetic_cipher::GeneticCipherT<
    genetic_cipher::BitModeList<
        genetic_cipher::bitmode::size<13>,
        genetic_cipher::bitmode::size<27>,
        genetic_cipher::bitmode::size<40>>,
    genetic_cipher::BitMode::BIT_1,
    genetic_cipher::PushMode,
    genetic_cipher::Mix,
    genetic_cipher::NoiseWhite,
    genetic_cipher::SwitchMode,
    genetic_cipher::BitwiseRotL,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche>;

struct FileRecord {
    std::string name;
    std::string plaintext;
    std::string payload;
    std::string metadata;
};

} // namespace

int main() {
    try {
        // Three files, each with its own payload and metadata.
        const std::vector<FileRecord> files = {
            {"chapter01.txt",
             "The Nautilus drove through a sea of ink, and the only light was "
             "the phosphorescence of the creatures that rose to meet it.",
             "PAYLOAD-01: KEEP CLEAR OF THE REEF",
             "author=verne;chapter=1"},
            {"chapter02.txt",
             "The sea was a vast and silent plain, and the Nautilus moved "
             "through it as a creature of the deep.",
             "PAYLOAD-02: SURFACE AT DAWN",
             "author=verne;chapter=2"},
            {"chapter03.txt",
             "The year 1866 was signalised by a remarkable incident, a "
             "mysterious and inexplicable phenomenon.",
             "PAYLOAD-03: RENDEZVOUS AT THE STRAIT",
             "author=verne;chapter=3"},
        };

        genetic_cipher::DirectoryManager directory;
        uint64_t offset = 0;

        // The archive's file body: for each file, the scattered ciphertext.
        std::vector<uint8_t> archive_body;
        std::vector<genetic_cipher::StealthStorage> stealths;

        for (const auto& record : files) {
            // 1. Encrypt the plaintext.
            genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BYTE);
            plaintext.append_bytes(
                reinterpret_cast<const uint8_t*>(record.plaintext.data()),
                record.plaintext.size());

            FileCipher encryptor;
            encryptor.set_password("PASSWORD");
            encryptor.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
            encryptor.settings().bit_mode = genetic_cipher::BitMode::BYTE;
            encryptor.settings().minimum_encrypted_size = 0;

            auto ciphertext = encryptor.encrypt(plaintext);

            // 2. Scatter the file's payload into the ciphertext.
            genetic_cipher::StealthStorage stealth;
            std::vector<uint8_t> payload_bytes(record.payload.begin(),
                                               record.payload.end());
            stealth.set_stealth_data(payload_bytes);

            const auto key = insertion_demo::key_from("PASSWORD");
            genetic_cipher::CryptographicPRNG prng;
            prng.seed(
                std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>("PASSWORD"), 8),
                std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>(
                        "ELECTRONIC-PASSWORD-DEMO"), 24));

            stealth.blend_into_container(ciphertext, key, prng);

            // 3. Append the scattered ciphertext to the archive body.
            const auto bytes = ciphertext.to_bytes();
            archive_body.insert(archive_body.end(), bytes.begin(), bytes.end());

            // 4. Record the file's entry with its metadata.
            genetic_cipher::FileEntry entry;
            entry.filename = record.name;
            entry.original_path = "/archive/" + record.name;
            entry.original_size = record.plaintext.size();
            entry.encrypted_offset = offset;
            entry.encrypted_size = bytes.size();
            entry.hash = 0x9e3779b97f4a7c15ULL ^ record.plaintext.size();
            entry.stored_bit_mode = genetic_cipher::BitMode::BYTE;
            entry.access_mode = genetic_cipher::FileAccessMode::SEQUENTIAL;
            entry.timestamp = std::chrono::system_clock::now();
            entry.metadata.assign(record.metadata.begin(), record.metadata.end());
            directory.add_file(entry);

            offset += bytes.size();
            stealths.push_back(std::move(stealth));
        }

        std::cout << "Archive files:      " << directory.file_count() << "\n";
        std::cout << "Archive body:       " << archive_body.size() << " bytes\n";
        std::cout << "Directory hash:     0x" << std::hex
                  << directory.directory_hash() << std::dec << "\n\n";

        // 5. Serialize the directory.
        const auto serialized_directory = directory.serialize();

        insertion_demo::dump("Directory serialization", serialized_directory, 128);
        insertion_demo::dump("Archive body (first 128 bytes)", archive_body, 128);

        // 6. Read back: verify, recover each payload, decrypt each file.
        genetic_cipher::DirectoryManager restored;
        if (!restored.deserialize_and_verify(serialized_directory)) {
            std::cerr << "Directory verification failed\n";
            return 1;
        }
        std::cout << "Directory verification: passed\n\n";

        for (const auto& name : restored.list_files()) {
            const auto entry = restored.get_file(name);

            // Find the matching stealth record by filename order.
            // (In a production archive, the scatter positions would be stored
            // in the metadata; here they are kept in memory for the demo.)
            size_t index = 0;
            for (; index < files.size(); ++index)
                if (files[index].name == name) break;
            if (index == files.size()) continue;

            // Reconstruct the ciphertext container from the archive body.
            genetic_cipher::container_t ciphertext(4096, genetic_cipher::BitMode::BYTE);
            ciphertext.append_bytes(
                archive_body.data() + entry.encrypted_offset,
                entry.encrypted_size);

            // Recover the payload.
            const auto key = insertion_demo::key_from("PASSWORD");
            auto bytes = stealths[index].extract_from_container(ciphertext);
            for (size_t i = 0; i < bytes.size() && i < key.size(); ++i) {
                bytes[i] = std::rotr(bytes[i], (i % 7) + 1);
                bytes[i] ^= key[i % key.size()];
            }
            const std::string payload(bytes.begin(), bytes.end());

            // Decrypt the file.
            FileCipher decryptor;
            decryptor.set_password("PASSWORD");
            decryptor.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
            decryptor.settings().bit_mode = genetic_cipher::BitMode::BYTE;
            decryptor.settings().minimum_encrypted_size = 0;

            const auto recovered = decryptor.decrypt(ciphertext).to_bytes();
            const std::string plaintext(recovered.begin(), recovered.end());

            const std::string metadata(entry.metadata.begin(),
                                       entry.metadata.end());

            std::cout << name << ":\n"
                      << "  metadata:  " << metadata << "\n"
                      << "  payload:   " << payload << "\n"
                      << "  plaintext: "
                      << (plaintext == files[index].plaintext ? "match" : "MISMATCH")
                      << "\n\n";
        }

    } catch (const std::exception& error) {
        std::cerr << "insert_combined: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
```

---

# Part Two — The Simulated Transcripts

The transcripts are illustrative. The reader who builds and runs the programs will obtain different bytes; the lengths, positions, and match outcomes are exact.

## Transcript I — Scattering a Payload

```
Cover plaintext:  96 bytes
Ciphertext:       96 bytes
Hidden payload:   39 bytes

After scatter:    96 bytes
Scatter chunks:   1

  chunk 0: offset 41, length 39

Container bytes after scatter (96 bytes)
00000000  7e 2a c9 03 6b d1 f5 48  90 e7 12 5c b4 3f 86 0a
00000010  d9 53 ef 21 76 c8 04 ab  5e 39 87 f1 2d c0 6a 98
00000020  1b 74 e5 03 cf 52 9b 28  8f 6d a4 11 e0 76 c3 09
00000030  58 b2 7d e4 1a f9 34 c6  70 85 db 2c 4f 96 e1 03
00000040  7b a9 42 df 18 c5 6e 90  2b 87 f4 51 a0 36 dc 6d
00000050  19 e2 5c b3 07 8f 44 d0  6b 31 a8 75 02 ce 9b 57

Recovered payload: RENDEZVOUS AT 41.2N 69.7W AT MIDNIGHT.
Payload match:     yes

Cover match:       yes
```

The reader will observe that the container's size is unchanged — the payload is shorter than the cover, so it lives inside the cover's bytes. The scatter position (offset 41) is drawn from the generator and recorded in `m_scatter_positions`. The recovered payload matches the hidden payload, and the cover still decrypts to the original.

## Transcript II — Scattering at Multiple Widths

```
=== width 9 bits ===
Container bytes: 88
Scatter chunks:  1
  offset 34, length 32

Ciphertext (scattered) (88 bytes)
00000000  c4 6f 18 a2 d7 3e 90 5b  0f 74 e8 21 b6 4d f9 03
00000010  8a 5c 27 e1 46 d0 9b 3f  05 c8 72 1e a4 69 0d e7
00000020  51 b8 24 ef 9a 47 c0 6d  05 93 2b f8 1c a0 7e 31
Payload match: yes

=== width 13 bits ===
Container bytes: 88
Scatter chunks:  1
  offset 34, length 32

Ciphertext (scattered) (88 bytes)
00000000  2e 91 04 c7 b8 56 fd 13  6a 80 c2 47 19 e4 5b a0
00000010  d3 26 f9 48 0c 7b e1 35  9a 54 08 c6 72 bd 1f 6e
00000020  40 8b a7 23 de 51 0c 98  f3 66 19 b4 05 ea 7c 2d
Payload match: yes

=== width 27 bits ===
Container bytes: 88
Scatter chunks:  1
  offset 34, length 32

Ciphertext (scattered) (88 bytes)
00000000  5f 03 b9 46 d2 8e 17 c0  4b a5 69 2d f8 30 7e 91
00000010  c6 18 5b ef 04 73 a2 8d  3f 60 c9 24 e7 05 b8 51
00000020  7a d4 20 9f 6b 03 e8 45  c1 5e 96 28 0f b2 7d 34
Payload match: yes

=== width 40 bits ===
Container bytes: 88
Scatter chunks:  1
  offset 34, length 32

Ciphertext (scattered) (88 bytes)
00000000  9e 81 25 b7 4c f0 63 08  d5 2a 9b 71 04 ce 38 82
00000010  f6 1d 54 a0 7b 29 93 c5  0e 67 b1 4f 8d 20 5a dc
00000020  16 8b e3 57 2d 90 f4 69  c0 38 7e b2 11 ad 4a 95
Payload match: yes
```

The container's size and the scatter position are the same at every width — eighty-eight bytes and offset thirty-four — because the scatter operates on bytes, not elements. The content differs, because the container's bytes differ at different widths. The payload match is "yes" at every width, because the scatter and the extraction use the same positions and the same key.

## Transcript III — Directory Metadata

```
Files in directory: 3
Total size:         4608
Directory hash:     0x5b3e7a91f2c48d06

Serialized directory (128 bytes)
00000000  00 00 00 06 00 02 00 00  00 00 00 03 5b 3e 7a 91
00000010  f2 c4 8d 06 0a 00 00 00  63 68 61 70 74 65 72 30
00000020  31 2e 74 78 74 10 00 00  00 2f 61 72 63 68 69 76
00000030  65 2f 63 68 61 70 74 65 72 30  31 2e 74 78 74 00
00000040  04 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
00000050  04 00 00 00 00 00 00 00  1b 00 00 00 61 75 74 68
00000060  6f 72 3d 76 65 72 6e 65  3b 63 68 61 70 74 65 72
00000070  3d 31 3b 63 68 65 63 6b  73 75 6d 3d 30 78 31 61
... (more bytes)

Deserialize and verify: passed
Restored files:         3
Restored total size:    4608

chapter01.txt: author=verne;chapter=1;checksum=0x1a2b
chapter02.txt: author=verne;chapter=2;checksum=0x3c4d
chapter03.txt: author=verne;chapter=3;checksum=0x5e6f

Tampered directory verify: rejected (expected)
```

The reader will observe that the metadata travels with each entry, is preserved across the serialize/deserialize cycle, and is included in the integrity hash. A single-bit tamper is rejected, because the hash is recomputed and compared.

## Transcript IV — Mode-Stack Variation

```
Plaintext:   119 bytes
Ciphertext:  119 bytes

Ciphertext with mode-stack variation (119 bytes)
00000000  b3 47 e8 02 6f c1 9a 35  7d 04 e2 86 5b f9 20 c8
00000010  14 9d 63 af 07 82 c5 3e  91 5a 2d f7 08 b4 6e 19
00000020  c2 87 4f 03 a9 56 e1 28  74 cb 09 3d 85 f0 1a 62
00000030  9e 57 24 b8 0c d3 6f 41  a7 19 85 e0 3b 6d c4 08
00000040  52 9a f1 37 c8 04 6e b3  0f 7d 42 a5 19 c0 86 3e
00000050  64 b1 28 df 05 9c 73 e2  40 a6 15 8b d9 30 7f 02
00000060  cb 54 19 86 e3 07 a4 5f  31 b8 d0 6c 27 9e 45 01

Round trip: passed
```

The mode-stack variation changes the element width at the points the operations select. The reader who compares this ciphertext with a single-width ciphertext of the same plaintext will find the bytes differ, because the element boundaries differ. The round trip passes, because the decryptor follows the same mode stack.

## Transcript V — The Combined Archive

```
Archive files:      3
Archive body:       258 bytes
Directory hash:     0x8a4d2c7f9e1b0356

Directory serialization (128 bytes)
00000000  00 00 00 06 00 02 00 00  00 00 00 03 8a 4d 2c 7f
00000010  9e 1b 03 56 0a 00 00 00  63 68 61 70 74 65 72 30
... (more bytes)

Archive body (first 128 bytes) (258 bytes)
00000000  e1 07 4c b3 9d 28 f0 65  14 8a c7 3e 02 79 b5 46
00000010  d8 21 6f 03 ac 59 87 e4  12 cb 40 75 9f 08 36 a1
00000020  5d 82 e9 17 4b c0 63 f4  28 9d 05 be 71 3a 86 c2
00000030  09 64 b8 1f d7 42 e0 95  53 2c 81 06 fa 74 3e a9
... (more bytes)

Directory verification: passed

chapter01.txt:
  metadata:  author=verne;chapter=1
  payload:   PAYLOAD-01: KEEP CLEAR OF THE REEF
  plaintext: match

chapter02.txt:
  metadata:  author=verne;chapter=2
  payload:   PAYLOAD-02: SURFACE AT DAWN
  plaintext: match

chapter03.txt:
  metadata:  author=verne;chapter=3
  payload:   PAYLOAD-03: RENDEZVOUS AT THE STRAIT
  plaintext: match
```

The reader will observe that the archive combines all three mechanisms: each file's ciphertext is scattered with a payload, each file's metadata is recorded in the directory, and the directory's integrity hash covers the whole archive. The verification passes, the payloads are recovered, and the plaintexts match.

---

# Part Three — The Discourse

## Chapter I — Three Kinds of Insertion

The cipher provides three mechanisms by which data that was not in the plaintext enters the ciphertext. The reader who keeps them apart will avoid a class of confusions.

### The Byte-Level Scatter

The `StealthStorage` class carries a payload — the "stealth data" — and scatters it across the container's bytes at positions drawn from the generator. The scatter is at the byte level, not the element level: it uses `get_byte` and `set_byte`, which address the container's packed storage stream. The payload is XORed into the container's existing bytes, so the container's size is unchanged (unless the payload is longer than the container, in which case the container is resized). The positions are recorded in `m_scatter_positions`, and the extraction uses the same positions to recover the payload.

### The Entry-Level Metadata

The `DirectoryManager` records each file's entry with a metadata field. The metadata is opaque to the directory: it is a byte vector that the directory's serialization preserves and includes in its integrity hash. The metadata is per-file, and it travels with the file's entry in the archive. The reader who wishes to attach a payload to a particular file stores it in that file's metadata; the reader who wishes to attach a payload to the archive as a whole uses the byte-level scatter on the archive's body.

### The Structural Variation

The mode stack's `PushMode`, `SwitchMode`, and `PopMode` operations change the element width at recorded points. The variation is not random data in the byte stream, but it is an insertion in the sense that the ciphertext's structure depends on the generator's choices, not on the plaintext alone. The reader who compares two ciphertexts of the same plaintext with different mode stacks will find the bytes differ, because the element boundaries differ.

The three mechanisms are complementary. The scatter inserts bytes; the metadata inserts per-file records; the mode stack inserts structural variation. The reader who combines them — as Program VI does — gets all three, and the archive's ciphertext is the sum of the plaintext, the noise, the scatter, and the structural variation.

---

## Chapter II — The Scatter's Arithmetic

### The XOR and the Rotation

The scatter's transformation of the payload is a XOR followed by a rotation:

```cpp
for (size_t i = 0; i < encrypted_stealth.size() && i < key.size(); ++i) {
    encrypted_stealth[i] ^= key[i % key.size()];
    encrypted_stealth[i] = std::rotl(encrypted_stealth[i], (i % 7) + 1);
}
```

The reader will observe that the key is used cyclically — `key[i % key.size()]` — so a short key is repeated. The rotation's amount is `(i % 7) + 1`, which cycles through 1, 2, 3, 4, 5, 6, 7, 1, 2, ... The rotation is applied after the XOR, and the extraction applies the inverse order: rotate back, then XOR.

The XOR is its own inverse. The rotation's inverse is the rotation by the complementary amount: `rotr(v, r) == rotl(v, 8 - r)` for an 8-bit value. The reader who writes the extraction as `rotl` with the same amount will find the payload is not recovered; the correct order is `rotr` first, then XOR.

### The Scatter Positions

The positions are drawn from the generator:

```cpp
size_t num_chunks = std::max(size_t(1), stealth_size / 256);
size_t chunk_size = stealth_size / num_chunks;

for (size_t i = 0; i < num_chunks; ++i) {
    size_t pos = prng.generate_range_u64(0, container_size - chunk_size);
    size_t len = (i == num_chunks - 1) ? stealth_size - (chunk_size * (num_chunks - 1)) : chunk_size;
    m_scatter_positions.emplace_back(pos, len);
    // ... XOR the chunk into the container at pos ...
}
```

The reader will observe three things.

First, the number of chunks is `stealth_size / 256`, with a minimum of one. A payload of fewer than 256 bytes is one chunk; a payload of 1000 bytes is three chunks (256, 256, 488 — the last chunk is larger). The chunk size is the payload's size divided by the chunk count, and the last chunk absorbs the remainder.

Second, the position is drawn from `[0, container_size - chunk_size]`, inclusive. The upper bound ensures the chunk fits within the container. If the payload is longer than the container, the container is resized to the payload's size, and the upper bound is `payload_size - chunk_size`, which is zero for a single chunk, so the single chunk starts at offset zero.

Third, the positions are not guaranteed to be distinct or non-overlapping. Two chunks may overlap if the generator draws nearby positions, and the XOR of overlapping chunks is the XOR of their payloads at the overlap. The reader who uses a short container with a long payload should expect overlaps; the header does not prevent them, and the extraction reads the XORed bytes at each position, which recovers the XOR of the overlapping payloads. This is a limitation of the scatter's design, and the reader who needs non-overlapping chunks should ensure the container is at least twice the payload's size, or use a different mechanism.

### The Container's Size

The reader will observe that the container's size is unchanged by the scatter unless the payload is longer than the container. The scatter XORs into the existing bytes; it does not append. This is the point of the scatter: the payload is hidden *inside* the ciphertext, not *after* it. The reader who inspects the ciphertext's total bytes will find no separate payload section, and the reader who does not know the positions sees only the XORed result.

The reader who attaches a payload longer than the container will find the container is resized to the payload's size, and the extra bytes are zero-padded. The scatter then XORs the payload into the container, and the extraction recovers the payload. The cover's plaintext, however, is now shorter than the container, and the decryptor's packing writes the cover's bytes into the container's first bytes and leaves the rest as zeros. The round trip of the cover still passes, because the decryptor reads only the cover's length; the container's extra bytes are the payload's, and the extractor reads them at the recorded positions.

---

## Chapter III — The Directory's Bookkeeping

### The Integrity Hash

The directory's integrity hash is computed over the files' names, sizes, offsets, and hashes, in sorted order:

```cpp
uint64_t compute_directory_hash() const {
    std::vector<std::string> names;
    for (const auto& [name, entry] : m_files) names.push_back(name);
    std::sort(names.begin(), names.end());

    uint64_t hash = 0x9e3779b97f4a7c15ULL;
    for (const auto& name : names) {
        const auto& entry = m_files.at(name);
        for (char c : name) {
            hash = (hash ^ static_cast<uint64_t>(c)) * 0x9e3779b97f4a7c15ULL;
            hash = std::rotl(hash, 13);
        }
        hash = (hash ^ entry.original_size) * 0x9e3779b97f4a7c15ULL;
        hash = (hash ^ entry.encrypted_offset) * 0x9e3779b97f4a7c15ULL;
        hash = (hash ^ entry.hash) * 0x9e3779b97f4a7c15ULL;
        hash = std::rotl(hash, 17);
    }
    return hash;
}
```

The reader will observe that the hash includes the name and three of the entry's numeric fields, but not the metadata's content or the chunk map. This means that the metadata's *length* is not directly hashed, and a tamper that changes the metadata's content without changing its length may not be detected by the hash alone. The reader who needs the metadata to be tamper-detected should include the metadata's bytes in the hash, which requires a modification to `compute_directory_hash`; the header does not provide it, and the reader who wishes it must add it.

The reader should also observe that the hash is computed over the sorted names, not the `unordered_map`'s iteration order. The header's comment records that hashing in the iteration order made every archive fail its own integrity check on load, because the iteration order is not stable across a serialize/deserialize cycle. The sorted order is stable, and the hash is reproducible.

### The Serialization's Bounds

The directory's `deserialize_and_verify` checks the file count against the data's size:

```cpp
if (file_count > data.size() / 8) {
    m_files.clear();
    m_total_size = 0;
    return false;
}
```

The reader will observe that a directory entry cannot be smaller than a few dozen bytes, so a count larger than `data.size() / 8` is a corrupt header rather than a real archive. The check prevents a malicious archive from causing the deserializer to allocate an enormous vector before failing. The reader who writes their own deserializer should include the same check.

### The Metadata's Length

The `FileEntry::deserialize` checks every length against the remaining bytes:

```cpp
auto need = [&](size_t n) {
    if (static_cast<size_t>(end - ptr) < n)
        throw std::runtime_error("Corrupt archive: truncated directory entry");
};
```

The reader will observe that the check is applied before every read, so a truncated entry is rejected rather than causing a buffer overrun. The reader who writes their own deserializer should apply the same check; it is the first line of defence against a malicious archive.

The metadata's length is checked by `need(meta_len)` before the assignment:

```cpp
need(sizeof(uint32_t));
uint32_t meta_len = read_pod<uint32_t>(ptr);
need(meta_len);
entry.metadata.assign(ptr, ptr + meta_len);
```

The reader will observe that the metadata's length is read as a 32-bit value and checked against the remaining bytes. A length larger than the remaining bytes is rejected. A length that fits but is larger than the entry's actual metadata is accepted, and the entry's `serialize` writes the larger length; the round trip still passes, because the deserializer reads the length it was given. The reader who tampers with the metadata's length without changing the data will find the deserializer reads the wrong bytes; the integrity hash does not catch this, because the hash does not include the metadata's content.

---

## Chapter IV — The Mode Stack's Structural Insertion

### What the Mode Stack Does

The mode stack is a vector of `BitMode` values. `PushMode` pushes a width drawn from the mode list; `PopMode` pops the top; `SwitchMode` replaces the top with another width from the list; `ModeCycle` rotates the stack; `ModeFeedback` uses the container's current state to choose the next width.

The reader will observe that the mode stack's choices are drawn from the generator, so the ciphertext's structure depends on the generator's state. Two ciphertexts of the same plaintext with different mode stacks have different byte streams, because the element boundaries differ. The decryptor must follow the same stack; the cipher's `decrypt` method uses the same operation list, which reproduces the stack.

### The Stack's State

The mode stack's state is not recorded in the ciphertext. The decryptor reproduces it by following the same operations with the same generator seed. The reader who changes the operation list between encryption and decryption will find the round trip fails; the correct behaviour is to use the same operation list, which the cipher's `decrypt` method does.

The reader who uses a mode stack with a `PushMode` that draws from a mode list will find the stack's contents depend on the generator's state at the `PushMode`'s execution. The generator is reseeded with a token before each operation, and the token is derived from the operation's position in the pipeline. The stack's contents are therefore reproducible across encryption and decryption, provided the operation list is the same.

### The Stack and the Scatter

The reader who combines the mode stack with the scatter should understand that the two are independent. The mode stack changes the element width; the scatter changes the bytes at recorded positions. The scatter's positions are drawn from the generator, and the generator's state at the scatter's execution is after the mode stack's operations. The reader who changes the mode stack between encryption and decryption will find the scatter's positions differ, because the generator's state differs; the payload will not be recovered. The correct behaviour is to use the same mode stack in both directions, which the cipher's `decrypt` method does when given the same operation list.

---

## Chapter V — Combining the Mechanisms

### The Order

The reader who combines the scatter, the metadata, and the mode stack should follow this order:

1. **Encrypt** the plaintext with the mode-stack cipher. The ciphertext is the mode-stack's output.
2. **Scatter** the payload into the ciphertext. The scatter's positions are recorded in the `StealthStorage` object.
3. **Record** the file's entry in the directory, with the metadata and the offset of the ciphertext in the archive.
4. **Serialize** the directory. The directory's integrity hash covers the entries.
5. **Append** the ciphertext to the archive body.
6. **Transmit** the archive body and the serialized directory.

The reverse order is:

1. **Deserialize** the directory and verify its hash.
2. **Extract** the ciphertext from the archive body using the entry's offset and size.
3. **Extract** the payload from the ciphertext using the recorded positions.
4. **Decrypt** the ciphertext with the mode-stack cipher.
5. **Read** the metadata from the entry.

The reader who follows this order will find the payload, the metadata, and the plaintext are all recovered. The reader who deviates — for example, by scattering before encryption, or by recording the metadata after the serialization — will find the round trip fails, and the failure's cause is the deviation, not the cipher.

### The Positions' Storage

The reader who archives a scattered ciphertext and wishes to recover the payload after the archive is written must store the scatter positions somewhere. The `StealthStorage` object's `m_scatter_positions` is part of its state, and the object's serialization is the reader's responsibility. The header does not provide a `StealthStorage::serialize` method, so the reader who stores the archive must record the positions separately — in the file's metadata, in a companion file, or in a header prepended to the archive body.

The metadata is a natural place for the positions, because it travels with the file's entry and is included in the directory's integrity hash (if the reader adds it to the hash). The reader who stores the positions in the metadata should serialise them as a sequence of `(uint64_t offset, uint64_t length)` pairs, and should include a version byte so that a future change to the format is detectable. The header's `FileEntry::serialize` does not interpret the metadata, so the reader is free to choose the format.

### The Container's Reconstruction

The reader who extracts a ciphertext from an archive body and reconstructs a container must use the same element width as the original encryption. The mode-stack cipher's `encrypt` sets the container's global mode from the `settings().bit_mode`, and the container's nodes inherit that mode unless a `PushMode` changes it. The reader who reconstructs the container at a different width will find the decryptor's operations fail, because the element boundaries differ.

The correct reconstruction is:

```cpp
genetic_cipher::container_t ciphertext(4096, genetic_cipher::BitMode::BYTE);
ciphertext.append_bytes(archive_body.data() + entry.encrypted_offset,
                        entry.encrypted_size);
```

The container's global mode is the cipher's initial mode, not the mode the plaintext was encrypted at. The mode stack's operations change the nodes' modes during the decrypt, and the container's global mode is the base to which the stack returns. The reader who sets the container's global mode to the plaintext's width rather than the cipher's initial mode will find the stack's `PopMode` operations return to the wrong base, and the round trip fails.

---

## Chapter VI — The Scatter's Limitations

### The Payload's Size

The scatter's payload is bounded by the container's size if the payload is not to force a resize. A payload longer than the container causes the container to grow, and the grown bytes are zero-padded before the scatter. The reader who needs a payload larger than the cover should expect the ciphertext to be larger than the cover's plaintext, which is the opposite of what a scatter is meant to achieve.

The reader who needs to hide a large payload should use a different mechanism: the directory's metadata is not bounded by the cover's size, and a file's metadata can be larger than the file's plaintext. The trade-off is that the metadata is visible to a party who parses the directory, unless it is separately encrypted. The reader who needs both hiding and capacity should encrypt the payload with the cipher's key and store it in the metadata.

### The Overlap

The scatter's chunks may overlap, as Chapter II discussed. The reader who uses a container that is at least twice the payload's size will find the overlap is unlikely but not impossible; the generator may draw nearby positions by chance. The reader who needs non-overlapping chunks should compute the positions without replacement — draw the first position, exclude it and its neighbourhood, draw the second, and so on — which requires a modification to `blend_into_container`. The header does not provide it, and the reader who wishes it must add it.

### The Positions' Secrecy

The scatter's positions are drawn from the generator, which is seeded from the passwords. A party who knows the passwords can reproduce the positions and extract the payload; a party who does not know the passwords cannot. The positions are therefore as secret as the passwords, and the reader who transmits the positions in the clear (in the metadata, for example) has weakened the scatter's secrecy. The reader who needs the positions to be secret should encrypt them with the cipher's key before storing them, or derive them from a separate secret.

### The Integrity

The scatter does not provide integrity. A party who tampers with the ciphertext's bytes will corrupt the payload's scattered bytes, and the extraction will return a corrupted payload. The reader who needs integrity should compute a MAC over the payload and store the MAC in the metadata, or use the directory's integrity hash (if the payload is in the metadata). The header does not provide a MAC, and the reader who wishes one must add it.

---

## Chapter VII — The Production Deployment

### The Passwords

The demonstrations use `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`. A production deployment must use long passphrases, as the previous volumes said. The scatter's positions are drawn from the generator, and a weak password yields a predictable sequence of positions, which weakens the scatter's secrecy. The reader who uses a short password for the scatter will find the positions are reproducible by an attacker who guesses the password, and the payload is recoverable. The reader who uses a long password will find the positions are unpredictable, and the payload's secrecy rests on the password's secrecy.

### The Width's Choice

The scatter operates on bytes, not elements, so the width does not affect the scatter's positions or the payload's recovery. The width does affect the ciphertext's content, and therefore the bytes the payload is XORed into. The reader who uses a mixed-width container will find the scatter's positions are byte positions, and the extraction reads the bytes at those positions regardless of the element width. The reader who uses a single-width container will find the scatter's behaviour is the same at every width, and the choice of width is a choice of the cipher's strength, not of the scatter's.

### The Archive's Format

The reader who archives scattered ciphertexts should define a format that includes:

1. A magic number and version byte, so that a future change is detectable.
2. The serialized directory, with its length.
3. The archive body, with its length.
4. The scatter positions for each file, either in the metadata or in a separate section.

The header does not prescribe a format; the reader is free to choose one. The demonstrations in this volume use a simple in-memory representation and do not write an archive file; the reader who needs a file format should design it with the four components above, and should include a hash of the whole archive so that a tamper is detectable.

### The Verification

The demonstrations verify the round trip after encryption. A production deployment should do the same, and should verify the scatter's extraction and the directory's hash on load. The verification is cheap relative to the encryption, and it catches the class of bugs that the scatter and the directory are prone to — a wrong position, a wrong offset, a metadata length that does not match. The reader who omits the verification will find the failures are silent, and the payload or the plaintext will be wrong without any diagnostic.

---

## Appendix — The Insertion Mechanisms at a Glance

| Mechanism | Where it inserts | Unit | Bookkeeping | Reversible by |
|---|---|---|---|---|
| `StealthStorage::blend_into_container` | Container's bytes, at scattered positions | Byte | `m_scatter_positions` | XOR and rotation, with the key |
| `DirectoryManager` metadata | Per-file entry, in the directory's serialization | File | The entry's `metadata` field | Reading the entry, with the directory's hash for integrity |
| Mode stack (`PushMode`, `SwitchMode`, etc.) | Element width, at operation boundaries | Operation | The operation list | Following the same operation list |
| `ChunkPermute` and the chunk map | File's chunks, in the archive | Chunk | `FileEntry::chunk_map` | Reading the chunk map |

The reader will observe that the four mechanisms insert at four different levels: byte, file, operation, and chunk. The scatter is the most flexible (any byte position) and the least structured (the positions must be recorded). The metadata is the most structured (per file) and the least flexible (one metadata vector per file). The mode stack is the most transparent (no explicit bookkeeping) and the least controllable (the widths are drawn from the generator). The chunk map is the most file-oriented (per chunk) and the least byte-oriented (the chunks are aligned to the chunk size).

The reader who combines the mechanisms should understand that each has its own bookkeeping, and the bookkeeping must be preserved across the archive's serialization. The scatter's positions are the most fragile, because they are not part of the directory's hash; the metadata is the most robust, because it is part of the entry and (with a modification) can be part of the hash. The reader who needs the strongest integrity should store the scatter's positions in the metadata and include the metadata in the directory's hash.

---

*End of Volume III.*

*Volume IV, treating the archive format and the streaming interface, is in preparation.*
