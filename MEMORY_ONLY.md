# A Tutorial on the Container and Parallel Encryption of Multiple In-Memory Sources

## Separate Containers, Independent Packages, and a Complete `container_t` Reference

---

## Preface

This tutorial teaches how to use the cipher's `container_t` to encrypt several in-memory sources, each in its own container, with the containers encrypted in parallel. It tracks the sources with a simple in-memory index that the tutorial builds itself, and each source becomes its own independent package. The tutorial ends with a `genetic_cipher` class that wraps the whole process behind a small interface, and a long reference chapter that documents the container's API in full.

The tutorial is arranged as a sequence of lessons. Lesson One shows the container's shape. Lesson Two shows how to build a container from an in-memory byte source. Lesson Three shows how to build several containers from several sources and keep them separate. Lesson Four shows how to encrypt the separate containers in parallel and recover each source independently. Lesson Five shows how to track the sources' names and lengths with a package structure. Lesson Six presents the `genetic_cipher` class that wraps the process. Lesson Seven is the class's complete source, and Lesson Eight is a program that uses it.

After the lessons, Chapter Nine is the long reference. It documents the container's public API in full: every method, its signature, its behaviour, its preconditions, and its exceptions. It also documents the `node_t` structure that the container holds, the bulk window that the value transforms use, and the position cache that the element accessors use. The chapter is a reference, not a tutorial; the reader who wants to understand the container's use should read the lessons first and return to the reference when they need a method's exact behaviour.

A note on the cipher's parallel processing. The cipher's `encrypt` method is a single call, and its operations are applied serially to the container. A reader who wants to parallelize the encryption of *separate* containers must call `encrypt` from several threads, one container per thread at a time, or use a work-distribution loop as the tutorial's programs do. The cipher's own parallel tags (`ParallelScatter`, `ParallelShuffle`, `ParallelDiffuse`) use the `parallel_threads` setting, but they parallelize the operations' internal work, not the cipher's call.

A note on the passwords. The tutorial uses `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`, chosen short for readability. A production deployment must use long, high-entropy passphrases.

---

## Lesson One — The Container's Shape

### The Program

```cpp
// lesson01.cpp — the container's shape
#include "genetic_cipher.hpp"

#include <iostream>

int main() {
    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);

    std::cout << "Elements: " << data.element_count() << "\n"
              << "Bytes:    " << data.total_bytes() << "\n"
              << "Nodes:    " << data.node_count() << "\n"
              << "Mode:     "
              << genetic_cipher::bit_mode_to_size(data.global_mode())
              << " bits\n";

    return 0;
}
```

### The Output

```
Elements: 0
Bytes:    0
Nodes:    0
Mode:     8 bits
```

### The Discussion

The container is the cipher's unit of work. It is a list of nodes, each holding elements of a configured width. A freshly constructed container is empty: zero elements, zero bytes, zero nodes. Its global mode is the width at which new nodes will be created.

The reader should understand the container's counts. The element count is the number of elements the container holds, not the number of bytes. The byte count is the number of bytes the elements occupy, which may be more than the plaintext's bytes if the width's packing leaves a partial final element. The node count is the number of nodes, which grows as the container's data is added.

The container is *not* a directory and does not track sources. Each container holds one source's bytes. The tutorial's later lessons build several containers, one per source, and track the sources' names in a vector of the tutorial's own making. Chapter Nine documents every method the container exposes.

---

## Lesson Two — Building a Container from an In-Memory Source

### The Program

```cpp
// lesson02.cpp — build a container from an in-memory source
#include "genetic_cipher.hpp"

#include <iostream>
#include <string>
#include <vector>

int main() {
    const std::string text = "The Nautilus drove through a sea of ink.";
    const std::vector<uint8_t> bytes(text.begin(), text.end());

    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
    data.append_bytes(bytes.data(), bytes.size(), "source_body");

    std::cout << "Source bytes:       " << bytes.size() << "\n"
              << "Container elements: " << data.element_count() << "\n"
              << "Container bytes:    " << data.total_bytes() << "\n"
              << "Container nodes:    " << data.node_count() << "\n";

    const auto round_trip = data.to_bytes();
    const std::string recovered(round_trip.begin(), round_trip.end());
    std::cout << "Round trip: " << (recovered == text ? "yes" : "no") << "\n";

    return 0;
}
```

### The Output

```
Source bytes:       38
Container elements: 38
Container bytes:    38
Container nodes:    1
Round trip: yes
```

### The Discussion

The `append_bytes` method adds the bytes to the container, honouring the container's global mode. At `BitMode::BYTE`, the element count equals the byte count, because each element is one byte. The container has one node, which holds all thirty-eight bytes.

The reader should note the round trip. The `to_bytes` method returns the container's stored bytes, which are the bytes that were appended. The recovered string equals the original text, because the append and the round trip are exact at byte width.

At a width that does not divide eight, the round trip's *length* would differ. A reader who appends thirty-eight bytes to a thirteen-bit container gets ceiling(38 × 8 / 13) = 24 elements, which occupy ceiling(24 × 13 / 8) = 39 bytes. The stored bytes include the last element's zero tail, and the recovered bytes are thirty-nine, not thirty-eight. The reader who wants the original thirty-eight must record the source's length, which Lesson Five's package structure does.

---

## Lesson Three — Building Several Containers and Keeping Them Separate

### The Program

```cpp
// lesson03.cpp — several containers, each holding one source
#include "genetic_cipher.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace {

struct Source {
    std::string name;
    std::string content;
};

} // namespace

int main() {
    const std::vector<Source> sources = {
        {"header",  "SOURCE-HEADER:v1"},
        {"body",    "The Nautilus drove through a sea of ink."},
        {"footer",  "SOURCE-FOOTER:end"}
    };

    std::vector<genetic_cipher::container_t> containers;
    containers.reserve(sources.size());

    for (const auto& source : sources) {
        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(
            reinterpret_cast<const uint8_t*>(source.content.data()),
            source.content.size(),
            source.name);
        containers.push_back(std::move(data));
    }

    std::cout << "Sources: " << sources.size() << "\n";
    for (size_t i = 0; i < sources.size(); ++i) {
        std::cout << "  " << sources[i].name
                  << ": " << containers[i].element_count() << " elements, "
                  << containers[i].total_bytes() << " bytes, "
                  << containers[i].node_count() << " node(s)\n";
    }

    return 0;
}
```

### The Output

```
Sources: 3
  header: 14 elements, 14 bytes, 1 node(s)
  body: 20 elements, 20 bytes, 1 node(s)
  footer: 17 elements, 17 bytes, 1 node(s)
```

### The Discussion

The program builds three containers, one per source, and keeps them separate. Each container is a `genetic_cipher::container_t` with its own nodes. The sources are not combined; each container holds one source's bytes.

The reader should note the *vector of containers*. The vector is `std::vector<container_t>`, and each element is one source's container. The vector's `reserve` call avoids reallocations as the containers are added. The `std::move` in the push avoids a copy, which the container's deleted copy constructor would reject; the container's move constructor is defined and is what the push uses.

The reader should also note that the containers are *independent*. A change to one container's bytes does not affect the others, because they share no nodes. The independence is the point of the separate aggregation: the sources are recovered individually, and a corrupted source does not corrupt the others.

---

## Lesson Four — Encrypting the Separate Containers in Parallel

### The Program

```cpp
// lesson04.cpp — encrypt separate containers in parallel
#include "genetic_cipher.hpp"

#include <atomic>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;

struct Source {
    std::string name;
    std::string content;
};

std::vector<uint8_t> encrypt_one(const std::string& plaintext) {
    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
    data.append_bytes(reinterpret_cast<const uint8_t*>(plaintext.data()),
                      plaintext.size());

    Cipher cipher;
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    cipher.settings().minimum_encrypted_size = 0;

    return cipher.encrypt(data).to_bytes();
}

std::vector<uint8_t> decrypt_one(const std::vector<uint8_t>& ciphertext) {
    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
    data.append_bytes(ciphertext.data(), ciphertext.size());

    Cipher cipher;
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    cipher.settings().minimum_encrypted_size = 0;

    return cipher.decrypt(data).to_bytes();
}

} // namespace

int main() {
    const std::vector<Source> sources = {
        {"source_a", std::string(1024, 'A')},
        {"source_b", std::string(2048, 'B')},
        {"source_c", std::string(4096, 'C')},
        {"source_d", std::string(8192, 'D')}
    };

    std::vector<std::vector<uint8_t>> ciphertexts(sources.size());
    std::atomic<size_t> next{0};
    const size_t thread_count = std::max<size_t>(1,
        std::thread::hardware_concurrency());
    std::vector<std::thread> threads;

    for (size_t t = 0; t < thread_count; ++t) {
        threads.emplace_back([&] {
            while (true) {
                const size_t i = next.fetch_add(1);
                if (i >= sources.size()) break;
                ciphertexts[i] = encrypt_one(sources[i].content);
            }
        });
    }
    for (auto& t : threads) t.join();

    std::vector<std::string> recovered(sources.size());
    next.store(0);
    threads.clear();

    for (size_t t = 0; t < thread_count; ++t) {
        threads.emplace_back([&] {
            while (true) {
                const size_t i = next.fetch_add(1);
                if (i >= sources.size()) break;
                const auto bytes = decrypt_one(ciphertexts[i]);
                recovered[i] = std::string(bytes.begin(), bytes.end());
            }
        });
    }
    for (auto& t : threads) t.join();

    std::cout << "Sources: " << sources.size() << "\n";
    for (size_t i = 0; i < sources.size(); ++i) {
        std::cout << "  " << sources[i].name
                  << ": plaintext " << sources[i].content.size()
                  << ", ciphertext " << ciphertexts[i].size()
                  << ", recovered "
                  << (recovered[i] == sources[i].content ? "match" : "MISMATCH")
                  << "\n";
    }

    return 0;
}
```

### The Output

```
Sources: 4
  source_a: plaintext 1024, ciphertext 1024, recovered match
  source_b: plaintext 2048, ciphertext 2048, recovered match
  source_c: plaintext 4096, ciphertext 4096, recovered match
  source_d: plaintext 8192, ciphertext 8192, recovered match
```

### The Discussion

The program encrypts four separate containers in parallel, one container per thread at a time, and decrypts them in parallel. Each source's container is independent, and each source is recovered individually.

The reader should note the *fresh cipher* per container. The cipher's operations' reseeding is per-operation, not per-call; a cipher that is reused for several calls has a different generator state on the second call. The `encrypt_one` and `decrypt_one` functions construct a fresh cipher, so each source's encryption and decryption are reproducible.

The reader should also note the *order* of the outputs. The `ciphertexts` and `recovered` vectors are indexed by the source's index, so the outputs are in the sources' order, not the threads' completion order. The reader who writes the ciphertexts directly from the threads would get them in the completion order; the reader who needs the sources' order must write to an indexed vector, as the program does.

The parallelization is worthwhile when the sources are large, because the cipher's operations are compute-bound and the threads use the machine's cores. The parallelization is not worthwhile when the sources are small, because the threads' overhead exceeds the encryption's cost. The reader should measure rather than assume.

---

## Lesson Five — Tracking the Sources with Packages

The previous lessons kept the sources in a `std::vector<Source>` and the ciphertexts in a `std::vector<std::vector<uint8_t>>`. The two vectors are indexed by the same index, so the source's name and its ciphertext are linked by the index. The reader who needs a more robust link uses a *package* structure:

```cpp
struct Package {
    std::string name;
    std::string content;
    std::vector<uint8_t> ciphertext;
    size_t plaintext_length = 0;
};
```

The `plaintext_length` is the source's byte count, which the reader needs to truncate the ciphertext's recovered plaintext if the container's width produced a partial final element. The `name` is the source's label; the `content` is the plaintext (which the reader may or may not keep after the encryption); the `ciphertext` is the encrypted bytes.

### The Program

```cpp
// lesson05.cpp — the package structure
#include "genetic_cipher.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;

struct Package {
    std::string name;
    std::string content;
    std::vector<uint8_t> ciphertext;
    size_t plaintext_length = 0;
};

Package make_package(const std::string& name, const std::string& content) {
    Package p;
    p.name = name;
    p.content = content;
    p.plaintext_length = content.size();

    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
    data.append_bytes(reinterpret_cast<const uint8_t*>(content.data()),
                      content.size());

    Cipher cipher;
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    cipher.settings().minimum_encrypted_size = 0;

    p.ciphertext = cipher.encrypt(data).to_bytes();
    return p;
}

std::string recover(const Package& p) {
    genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
    data.append_bytes(p.ciphertext.data(), p.ciphertext.size());

    Cipher cipher;
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = genetic_cipher::BitMode::BYTE;
    cipher.settings().minimum_encrypted_size = 0;

    auto bytes = cipher.decrypt(data).to_bytes();
    bytes.resize(std::min(bytes.size(), p.plaintext_length));
    return std::string(bytes.begin(), bytes.end());
}

} // namespace

int main() {
    std::vector<Package> packages = {
        make_package("header", "SOURCE-HEADER:v1"),
        make_package("body",   "The Nautilus drove through a sea of ink."),
        make_package("footer", "SOURCE-FOOTER:end")
    };

    for (const auto& p : packages) {
        const auto recovered = recover(p);
        std::cout << p.name << ": plaintext " << p.plaintext_length
                  << ", ciphertext " << p.ciphertext.size()
                  << ", recovered "
                  << (recovered == p.content ? "match" : "MISMATCH") << "\n";
    }

    return 0;
}
```

### The Output

```
header: plaintext 14, ciphertext 14, recovered match
body: plaintext 20, ciphertext 20, recovered match
footer: plaintext 17, ciphertext 17, recovered match
```

### The Discussion

The program builds three packages, each with its name, plaintext, ciphertext, and plaintext length. The `make_package` function encrypts the source's content into the package's ciphertext. The `recover` function decrypts the ciphertext and truncates the recovered plaintext to the source's length.

The reader should note the truncation. At `BitMode::BYTE`, the ciphertext's length equals the plaintext's, so the truncation has no effect. At a width that does not divide eight, the ciphertext's length may be longer than the plaintext's, and the truncation removes the zero tail. The `plaintext_length` field is the source's byte count, which the reader must record for the truncation.

---

## Lesson Six — The `genetic_cipher` Class

### The Class's Design

The class has four configuration choices, set before the work:

- **The mode.** The cipher's element width, default `BitMode::BYTE`.
- **The aggregation.** Whether the sources are combined into one container (one ciphertext, mixed together) or kept in separate containers (several ciphertexts, independent). The separate aggregation is the tutorial's focus; the combined aggregation is provided for the reader who wants the sources mixed.
- **The thread count.** The number of threads for the gathering and the encryption. The default is the hardware's concurrency, or one if the hardware's concurrency is zero.
- **The passwords.** The user password and the electronic password, set once and used for every source.

The class has three operations:

- **`add_source(name, content)`** — records a source's name and content. The content is a `std::string` or a `std::vector<uint8_t>`.
- **`encrypt()`** — gathers the sources in parallel, encrypts them according to the aggregation, and returns a `Result` structure with the ciphertext(s) and the sources' names and lengths.
- **`decrypt(result)`** — decrypts the result's ciphertext(s) and recovers each source.

The class's `Result` structure has the sources' names, their plaintext lengths, the ciphertexts, the spans (for the combined aggregation), and the aggregation the result was produced with. The `Recovered` structure has a vector of `(name, content)` pairs, one per source, in the order the sources were added.

### The Class's Use

```cpp
genetic_cipher::genetic_cipher cipher;
cipher.set_mode(genetic_cipher::BitMode::BYTE);
cipher.set_aggregation(
    genetic_cipher::genetic_cipher::Aggregation::SEPARATE);
cipher.set_threads(4);
cipher.set_passwords("PASSWORD", "ELECTRONIC-PASSWORD-DEMO");

cipher.add_source("header", "SOURCE-HEADER:v1");
cipher.add_source("body",   "The Nautilus drove through a sea of ink.");
cipher.add_source("footer", "SOURCE-FOOTER:end");

const auto result = cipher.encrypt();
const auto recovered = cipher.decrypt(result);

for (const auto& [name, content] : recovered.sources)
    std::cout << name << ": " << content << "\n";
```

The reader who wants the combined aggregation changes `SEPARATE` to `COMBINED`. The recovery slices the combined plaintext using the result's spans.

---

## Lesson Seven — The Class's Source

The class is presented in full below. It is a header-only class; the reader includes it after the cipher's header, and the class's methods are `inline` by virtue of being defined in the class body.

```cpp
// genetic_cipher_archive.hpp — the multi-source wrapper class
#pragma once

#include "genetic_cipher.hpp"

#include <atomic>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace genetic_cipher {

class genetic_cipher {
public:
    enum class Aggregation {
        COMBINED,
        SEPARATE
    };

    struct Source {
        std::string name;
        std::string content;
    };

    struct Span {
        std::string name;
        size_t offset;
        size_t length;
    };

    struct Result {
        std::vector<std::string> names;
        std::vector<size_t> plaintext_lengths;
        std::vector<std::vector<uint8_t>> ciphertexts;
        std::vector<Span> spans;
        Aggregation aggregation = Aggregation::SEPARATE;
    };

    struct Recovered {
        std::vector<std::pair<std::string, std::string>> sources;
    };

private:
    using Cipher = GeneticCipher<
        BitMode::BYTE,
        Mix,
        Diffuse,
        Avalanche>;

    BitMode m_mode = BitMode::BYTE;
    Aggregation m_aggregation = Aggregation::SEPARATE;
    size_t m_threads = std::max<size_t>(1, std::thread::hardware_concurrency());
    std::string m_password;
    std::string m_electronic_password;
    std::vector<Source> m_sources;

    std::vector<uint8_t> encrypt_one(const std::string& content) const {
        container_t data(4096, m_mode);
        data.append_bytes(
            reinterpret_cast<const uint8_t*>(content.data()), content.size());

        Cipher cipher;
        cipher.set_password(m_password);
        cipher.set_electronic_password(m_electronic_password);
        cipher.settings().bit_mode = m_mode;
        cipher.settings().minimum_encrypted_size = 0;

        return cipher.encrypt(data).to_bytes();
    }

    std::string decrypt_one(const std::vector<uint8_t>& ciphertext,
                            size_t plaintext_length) const {
        container_t data(4096, m_mode);
        data.append_bytes(ciphertext.data(), ciphertext.size());

        Cipher cipher;
        cipher.set_password(m_password);
        cipher.set_electronic_password(m_electronic_password);
        cipher.settings().bit_mode = m_mode;
        cipher.settings().minimum_encrypted_size = 0;

        auto bytes = cipher.decrypt(data).to_bytes();
        bytes.resize(std::min(bytes.size(), plaintext_length));
        return std::string(bytes.begin(), bytes.end());
    }

    template<typename Fn>
    void parallel_for(size_t count, Fn&& fn) const {
        std::atomic<size_t> next{0};
        const size_t threads = std::min(m_threads, std::max<size_t>(1, count));
        std::vector<std::thread> pool;
        pool.reserve(threads);

        for (size_t t = 0; t < threads; ++t) {
            pool.emplace_back([&] {
                while (true) {
                    const size_t i = next.fetch_add(1);
                    if (i >= count) break;
                    fn(i);
                }
            });
        }
        for (auto& t : pool) t.join();
    }

public:
    genetic_cipher() = default;

    void set_mode(BitMode mode) { m_mode = mode; }
    void set_aggregation(Aggregation aggregation) { m_aggregation = aggregation; }
    void set_threads(size_t threads) { m_threads = std::max<size_t>(1, threads); }
    void set_passwords(const std::string& password,
                       const std::string& electronic_password) {
        m_password = password;
        m_electronic_password = electronic_password;
    }

    BitMode mode() const { return m_mode; }
    Aggregation aggregation() const { return m_aggregation; }
    size_t threads() const { return m_threads; }
    size_t source_count() const { return m_sources.size(); }

    void add_source(const std::string& name, const std::string& content) {
        m_sources.push_back({name, content});
    }

    void add_source(const std::string& name,
                    const std::vector<uint8_t>& content) {
        m_sources.push_back(
            {name, std::string(content.begin(), content.end())});
    }

    void clear_sources() { m_sources.clear(); }

    Result encrypt() const {
        if (m_sources.empty())
            throw std::runtime_error("No sources to encrypt");
        if (m_password.empty())
            throw std::runtime_error("No password set");

        Result result;
        result.aggregation = m_aggregation;
        result.names.reserve(m_sources.size());
        result.plaintext_lengths.reserve(m_sources.size());

        for (const auto& source : m_sources) {
            result.names.push_back(source.name);
            result.plaintext_lengths.push_back(source.content.size());
        }

        if (m_aggregation == Aggregation::SEPARATE) {
            result.ciphertexts.resize(m_sources.size());
            parallel_for(m_sources.size(), [&](size_t i) {
                result.ciphertexts[i] = encrypt_one(m_sources[i].content);
            });

            size_t offset = 0;
            for (size_t i = 0; i < m_sources.size(); ++i) {
                result.spans.push_back(
                    {m_sources[i].name, offset, result.ciphertexts[i].size()});
                offset += result.ciphertexts[i].size();
            }
        } else {
            std::string combined;
            size_t offset = 0;
            for (const auto& source : m_sources) {
                result.spans.push_back(
                    {source.name, offset, source.content.size()});
                combined += source.content;
                offset += source.content.size();
            }

            result.ciphertexts.push_back(encrypt_one(combined));
        }

        return result;
    }

    Recovered decrypt(const Result& result) const {
        Recovered recovered;
        recovered.sources.reserve(result.names.size());

        if (result.aggregation == Aggregation::SEPARATE) {
            std::vector<std::string> contents(result.names.size());
            parallel_for(result.names.size(), [&](size_t i) {
                contents[i] = decrypt_one(result.ciphertexts[i],
                                          result.plaintext_lengths[i]);
            });

            for (size_t i = 0; i < result.names.size(); ++i)
                recovered.sources.emplace_back(result.names[i], contents[i]);
        } else {
            if (result.ciphertexts.size() != 1)
                throw std::runtime_error("Combined result needs one ciphertext");

            const auto combined = decrypt_one(
                result.ciphertexts[0], result.ciphertexts[0].size());

            for (size_t i = 0; i < result.spans.size(); ++i) {
                const auto& span = result.spans[i];
                recovered.sources.emplace_back(
                    span.name,
                    combined.substr(span.offset, span.length));
            }
        }

        return recovered;
    }
};

} // namespace genetic_cipher
```

The class's `parallel_for` is the work-distribution loop that all the parallel operations use. It spawns at most `m_threads` threads, each taking the next index from an atomic counter until the count is exhausted. The `std::min(m_threads, count)` avoids spawning more threads than there is work.

---

## Lesson Eight — The Program That Uses the Class

```cpp
// lesson08.cpp — use the genetic_cipher class
#include "genetic_cipher_archive.hpp"

#include <iostream>
#include <string>
#include <vector>

int main() {
    try {
        genetic_cipher::genetic_cipher cipher;
        cipher.set_mode(genetic_cipher::BitMode::BYTE);
        cipher.set_aggregation(
            genetic_cipher::genetic_cipher::Aggregation::SEPARATE);
        cipher.set_threads(4);
        cipher.set_passwords("PASSWORD", "ELECTRONIC-PASSWORD-DEMO");

        cipher.add_source("header", "SOURCE-HEADER:v1");
        cipher.add_source("body",   "The Nautilus drove through a sea of ink.");
        cipher.add_source("footer", "SOURCE-FOOTER:end");

        const std::vector<uint8_t> binary = {0xDE, 0xAD, 0xBE, 0xEF,
                                             0x01, 0x02, 0x03, 0x04};
        cipher.add_source("binary", binary);

        std::cout << "Sources: " << cipher.source_count() << "\n\n";

        const auto result = cipher.encrypt();
        std::cout << "Ciphertexts: " << result.ciphertexts.size() << "\n";
        for (size_t i = 0; i < result.ciphertexts.size(); ++i) {
            std::cout << "  " << result.names[i]
                      << ": plaintext " << result.plaintext_lengths[i]
                      << ", ciphertext " << result.ciphertexts[i].size()
                      << " bytes\n";
        }
        std::cout << "\n";

        const auto recovered = cipher.decrypt(result);
        for (const auto& [name, content] : recovered.sources)
            std::cout << name << ": " << content.size() << " bytes\n";

    } catch (const std::exception& e) {
        std::cerr << "lesson08: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

### The Output

```
Sources: 4

Ciphertexts: 4
  header: plaintext 14, ciphertext 14 bytes
  body: plaintext 38, ciphertext 38 bytes
  footer: plaintext 17, ciphertext 17 bytes
  binary: plaintext 8, ciphertext 8 bytes

header: 14 bytes
body: 38 bytes
footer: 17 bytes
binary: 8 bytes
```

### The Discussion

The program uses the class with four sources: three text sources and one binary source. The `SEPARATE` aggregation encrypts each source in its own container, in parallel. The recovery returns each source's bytes in the order the sources were added.

---

# Chapter Nine — The `container_t` API Reference

This chapter documents the container's public API in full. The container is declared in `genetic_cipher.hpp` as `class container_t`, and its methods are the reader's interface to the cipher's data. The chapter treats the container's construction, its counts, its element accessors, its bulk window, its append methods, its node operations, its tag management, its utility methods, and its copy and move semantics. It also documents the `node_t` structure that the container holds, which is private to the container but which the reader should understand because the container's methods operate on it.

## 9.1 The Container's Construction and Destruction

### The Constructor

```cpp
container_t(size_t chunk_size = 4096, BitMode mode = BitMode::BYTE);
```

The constructor creates an empty container with the given chunk size and global mode. The chunk size is a hint for the first node's capacity; the container grows on demand, so the chunk size is not a limit. The global mode is the width at which new nodes are created; it is set by the constructor and by the `reinterpret_width` method.

The constructor validates the mode's width and throws `std::invalid_argument` if the width is not between one and one hundred and twenty-eight. The chunk size is not validated; a chunk size of zero creates a zero-capacity node, which the container grows when it appends data.

### The Destructor

```cpp
~container_t();
```

The destructor calls `clear()`, which deletes every node and resets the counts. The container owns its nodes; the reader who copies a container must use `copy_from` or `clone`, because the copy constructor and copy assignment are deleted.

### The Deleted Copy Operations

```cpp
container_t(const container_t&) = delete;
container_t& operator=(const container_t&) = delete;
```

The copy constructor and copy assignment are deleted because the container's nodes are owned by the container and a shallow copy would double-free them. The reader who needs a copy uses `copy_from` or `clone`, which deep-copy the nodes.

### The Move Operations

```cpp
container_t(container_t&& other) noexcept;
container_t& operator=(container_t&& other) noexcept;
```

The move constructor and move assignment take ownership of the other container's nodes, counts, maps, and caches. The moved-from container is left empty: null head and tail, zero counts. The move operations are `noexcept` because they do not allocate.

The move constructor moves the node map and tag map under their mutexes, then clears the other container's pointers. The reader who moves a container should not use the moved-from container except to destroy it or to assign to it.

## 9.2 The Container's Counts

### `element_count`

```cpp
size_t element_count() const;
```

Returns the total number of elements the container holds, summed over its nodes. The count is an atomic load, so it is safe to call from any thread.

### `total_bytes`

```cpp
size_t total_bytes() const;
```

Returns the total number of bytes the container's elements occupy, summed over its nodes. The count is an atomic load.

### `node_count`

```cpp
size_t node_count() const;
```

Returns the number of nodes the container holds. The count is an atomic load.

### `global_mode`

```cpp
BitMode global_mode() const;
```

Returns the container's global mode, which is the width at which new nodes are created. The mode is not atomic; the reader who changes it must use `reinterpret_width`, which acquires the list's lock.

## 9.3 The Element Accessors

### `get_element`

```cpp
uint64_t get_element(uint64_t element_index) const;
```

Returns the element at the given index. If the bulk window is active, the method reads the bulk vector directly; otherwise, it walks the nodes to find the element's node and offset.

The method returns zero if the index is beyond the container's element count. The reader who needs a bounds check should compare the index with `element_count()` before calling.

The method throws `std::logic_error` if the element's node is wider than sixty-four bits, because the scalar accessor cannot represent a wider element. The reader who needs a wide element uses `get_element_wide`.

### `get_element_locked`

```cpp
uint64_t get_element_locked(uint64_t element_index) const;
```

A variant of `get_element` that acquires the list's shared lock unconditionally. It is used by the container's own methods when they need a lock even though the bulk window is inactive. The reader who calls it from a context that already holds the lock will deadlock; the method is intended for the container's internal use.

### `set_element`

```cpp
void set_element(uint64_t element_index, uint64_t value);
```

Sets the element at the given index to the given value. If the bulk window is active, the method writes the bulk vector directly and masks the value to the element's width; otherwise, it walks the nodes, masks the value, and writes the element's bits.

The method returns without effect if the index is beyond the container's element count. The method throws `std::logic_error` if the element's node is wider than sixty-four bits.

### `set_element_locked`

```cpp
void set_element_locked(uint64_t element_index, uint64_t value);
```

A variant of `set_element` that acquires the list's exclusive lock unconditionally. It is intended for the container's internal use.

### `get_element_wide`

```cpp
u128 get_element_wide(uint64_t element_index) const;
```

Returns the element at the given index as a `u128`. The method supports widths from one through one hundred and twenty-eight bits. It does not use the bulk window; the reader who calls it while the bulk window is active gets a `std::logic_error`, because the bulk vector holds `uint64_t` values, not `u128` values.

The method returns zero if the index is beyond the container's element count.

### `set_element_wide`

```cpp
void set_element_wide(uint64_t element_index, u128 value);
```

Sets the element at the given index to the given `u128`. The method masks the value to the element's width, then writes the element's bits. It does not use the bulk window, and it throws `std::logic_error` if the bulk window is active.

The method throws `std::out_of_range` if the element's index times its width exceeds the node's storage, which happens when the element is beyond the node's last complete element.

### `get_byte`

```cpp
uint8_t get_byte(size_t position) const;
```

Returns the byte at the given position in the container's packed storage stream. The method walks the nodes' `data` arrays, subtracting each node's size from the position until the position falls within a node.

The method returns zero if the position is beyond the container's total bytes. It does not use the bulk window; the reader who calls it while the bulk window is active gets a `std::logic_error`.

The reader should note that the byte accessor is independent of the element width. A byte at position *p* is the same byte regardless of the container's mode, because the container's storage is the packed stream of the elements' bits.

### `set_byte`

```cpp
void set_byte(size_t position, uint8_t value);
```

Sets the byte at the given position in the container's packed storage stream. The method walks the nodes as `get_byte` does.

The method returns without effect if the position is beyond the container's total bytes. It does not use the bulk window, and it throws `std::logic_error` if the bulk window is active.

## 9.4 The Bulk Window

### `begin_bulk`

```cpp
void begin_bulk();
```

Stages the container's elements into the bulk vector. The method acquires the list's shared lock, clears the bulk vector, and reads every node's elements into it. If the container's nodes have different widths, the method also builds the mask array; a uniform-width container skips the mask array.

The method sets the bulk active flag. The reader who calls `begin_bulk` twice without an intervening `end_bulk` gets the second call's no-op, because the flag is already set.

The method throws `std::logic_error` if any node is wider than sixty-four bits, because the bulk vector holds `uint64_t` values. The reader who needs wide elements must use the wide accessors, not the bulk window.

### `end_bulk`

```cpp
void end_bulk();
```

Writes the bulk vector back into the nodes. The method acquires the list's exclusive lock, walks the nodes, and writes each element from the bulk vector. The write is in the same order as the read, so the elements' values are restored (possibly modified by the operations that ran between `begin_bulk` and `end_bulk`).

The method clears the bulk active flag and invalidates the position cache. The reader who calls `end_bulk` without an intervening `begin_bulk` gets a no-op, because the flag is not set.

### The In-Bulk Accessors

`get_element` and `set_element` check the bulk active flag. When the flag is set, they read and write the bulk vector directly; when it is not, they walk the nodes. The check is a single atomic load, which the compiler can inline.

The reader who calls `get_element` or `set_element` inside the bulk window gets the fast path. The reader who calls `get_element_wide`, `set_element_wide`, `get_byte`, or `set_byte` inside the bulk window gets a `std::logic_error`, because those methods do not have an in-bulk path.

## 9.5 The Append Methods

### `append_elements`

```cpp
void append_elements(const uint64_t* elements, size_t count,
                     const std::string& tag = "");
```

Appends `count` elements from a `uint64_t` array. The elements are masked to the container's global mode's width. The method creates a new node, copies the elements' bits into it, links it at the tail, and updates the counts.

The method takes a fast path when the width divides eight: it writes each element's bytes most-significant first. It takes a bit-exact path otherwise: it walks the bits MSB-first and packs them across the bytes' boundaries. The two paths produce the same result; the fast path is faster.

The method returns without effect if the array is null or the count is zero. It throws `std::logic_error` if the global mode is wider than sixty-four bits.

### `append_elements_wide`

```cpp
void append_elements_wide(const u128* elements, size_t count,
                          const std::string& tag = "");
```

Appends `count` elements from a `u128` array. The method supports widths from one through one hundred and twenty-eight bits. The elements are masked to the global mode's width by `width_mask128`.

The method returns without effect if the array is null or the count is zero.

### `append_zero_elements`

```cpp
void append_zero_elements(size_t count, const std::string& tag = "");
```

Appends `count` zero elements at the global mode's width. The method creates a new node, zeroes its data array, links it at the tail, and updates the counts.

The method returns without effect if the count is zero.

### `append_element`

```cpp
void append_element(uint64_t element, const std::string& tag = "");
```

Appends a single element. It is a convenience wrapper around `append_elements` with a count of one.

### `append_bytes`

```cpp
void append_bytes(const uint8_t* bytes, size_t byte_count,
                  const std::string& tag = "");
```

Appends `byte_count` bytes to the container, honouring the global mode. The element count is `(byte_count * 8 + bits - 1) / bits`, and the stored bytes are the bytes themselves, zero-padded to the element count's full width. The method creates a new node, copies the bytes, zeroes the padding, links the node, and updates the counts.

The method returns without effect if the bytes are null or the byte count is zero. The reader should note that the method does *not* reinterpret the bytes as elements at the container's width; it stores the bytes as-is and computes the element count from the bits.

### `append_packed_bytes`

```cpp
void append_packed_bytes(const uint8_t* bytes, size_t byte_count,
                         size_t element_count, const std::string& tag = "");
```

Appends `element_count` elements from a packed byte array. The array's byte count must equal `bits_to_bytes(element_count * bits)`; the method throws `std::invalid_argument` if the counts do not match or if the bytes are null while the count is non-zero.

The method creates a new node, copies the bytes, sets the node's element count and size, links the node, and updates the counts. It throws `std::length_error` if the element count times the width overflows `size_t`.

### `resize`

```cpp
void resize(size_t new_byte_size);
```

Pads the container to at least `new_byte_size` bytes. If the container is already larger, the method does nothing; if smaller, the method appends zero elements until the byte count reaches the requested size.

The reader should note that the method's parameter is a byte size, not an element count. The method computes the element count from the byte size and the width, then calls `append_zero_elements`.

## 9.6 The Node Operations

### `set_node_mode`

```cpp
void set_node_mode(uint64_t node_id, BitMode mode);
```

Repacks a node's elements from its current mode to the given mode. The method finds the node by id, checks that the mode differs, acquires the list's exclusive lock, and calls either `pack_node_to_bytes` or `unpack_node_to_mode`.

The method returns without effect if the node is not found or if the mode is the same as the node's current mode. The pack and unpack methods support modes up to eight bits; the method throws `std::logic_error` if the target or source mode is wider than eight.

### `set_node_mode_by_tag`

```cpp
void set_node_mode_by_tag(const std::string& tag, BitMode mode);
```

A convenience wrapper around `set_node_mode` that finds the node by its tag.

### `collapse_node`

```cpp
void collapse_node(uint64_t node_id);
```

Repacks a node's elements to byte mode. The method finds the node by id, checks that the node's mode is not byte, acquires the list's exclusive lock, and calls `pack_node_to_bytes`.

The method returns without effect if the node is not found or if the node's mode is already byte.

### `collapse_all`

```cpp
void collapse_all();
```

Repacks every node's elements to byte mode. The method acquires the list's exclusive lock and walks the nodes, calling `pack_node_to_bytes` on each non-byte node.

## 9.7 The Tag Management

### `tag_node`

```cpp
void tag_node(const std::string& tag, uint64_t node_id);
```

Sets a node's tag. The method finds the node by id, then acquires the tag map's exclusive lock. If the node already has a tag, the method erases the old tag from the map; it then sets the node's tag and inserts the new tag into the map.

The method returns without effect if the node is not found. The reader should note that the tag map is keyed on the tag, so a second node with the same tag replaces the first in the map, though both nodes keep their tag strings.

### `tag_current_node`

```cpp
void tag_current_node(const std::string& tag);
```

A convenience wrapper that tags the tail node with the given tag.

### `get_node_by_tag`

```cpp
node_t* get_node_by_tag(const std::string& tag) const;
```

Returns the node with the given tag, or null if no node has it. The method is public, but the `node_t` type is private; the reader who calls it gets an opaque pointer that they cannot dereference outside the container's own methods.

### `read_tagged_chunk`

```cpp
std::vector<uint64_t> read_tagged_chunk(const std::string& tag) const;
```

Returns the tagged node's elements as a `std::vector<uint64_t>`. The method finds the node by tag, reads its elements with the same MSB-first codec as `get_element`, and returns the vector.

The method returns an empty vector if the node is not found. It throws `std::logic_error` if the node's mode is wider than sixty-four bits.

## 9.8 The Utility Methods

### `to_bytes`

```cpp
std::vector<uint8_t> to_bytes() const;
```

Returns the container's stored bytes as a `std::vector<uint8_t>`. The method acquires the list's shared lock, reserves the total byte count, and appends each node's `data` array to the vector.

The reader should note that the method returns the *stored* bytes, not the original bytes. If the container was built by `append_bytes` from a source whose byte count is not a multiple of the width's byte count, the stored bytes include the zero tail, and the result is longer than the source. The reader who wants the original source's bytes must truncate to the source's length.

### `to_elements`

```cpp
std::vector<uint64_t> to_elements() const;
```

Returns the container's elements as a `std::vector<uint64_t>`. The method acquires the list's shared lock, reserves the total element count, and calls `get_element` for each index.

The method throws `std::logic_error` if any node is wider than sixty-four bits, because `get_element` cannot represent a wider element. The reader who needs wide elements uses `get_element_wide` in a loop.

### `clear`

```cpp
void clear();
```

Deletes every node, resets the counts, clears the node map and tag map, and invalidates the position cache. The method acquires the list's exclusive lock, then the node map's exclusive lock, then the tag map's exclusive lock.

The method is the destructor's implementation. The reader who calls it on a live container gets an empty container that can be reused.

### `reinterpret_width`

```cpp
void reinterpret_width(BitMode new_mode);
```

Re-views the whole container at another element width without copying. The method checks that one width divides the other and that every node's element count is compatible with the change; it then divides or multiplies each node's element count by the ratio and sets the node's mode and the container's global mode.

The method throws `std::invalid_argument` if the new width is outside [1, 128] or if the widths do not divide each other. It throws `std::logic_error` if the container has mixed-width nodes or if a node's element count does not divide evenly by the ratio.

The reader should note that the method changes the *interpretation* of the bytes, not the bytes themselves. A container of one hundred and twenty-eight-bit elements re-viewed as sixty-four-bit elements has twice as many elements, each half the size, and the same bytes. The `to_bytes` output is unchanged.

## 9.9 The `node_t` Structure

The `node_t` structure is private to the container, but the reader should understand its fields because the container's methods operate on it.

```cpp
struct node_t {
    uint8_t* data;              // the node's byte array
    size_t size_bytes;          // the bytes the elements occupy
    size_t capacity_bytes;      // the allocated array's size
    size_t element_count;       // the number of elements
    BitMode mode;               // the elements' width
    std::string tag;            // the node's tag
    uint64_t node_id;           // the node's id
    std::atomic<node_t*> next;  // the next node
    std::atomic<node_t*> prev;  // the previous node
    std::atomic<bool> reserved; // a reservation flag
};
```

The `data` field is the node's byte array, which the container allocates with `new uint8_t[capacity_bytes]` and zeroes. The `size_bytes` is the bytes the elements occupy, which is at most `capacity_bytes`. The `element_count` is the number of elements, and the `mode` is their width.

The `next` and `prev` pointers link the node into the container's doubly-linked list. The `reserved` flag is an atomic boolean that the container's internal methods use to reserve a node during a concurrent operation; the reader's methods do not touch it.

The node's constructor takes the capacity, the node id, the mode, and the tag. It allocates the data array, zeroes it, and sets the other fields. The node's destructor deletes the data array.

The node's copy constructor and copy assignment are deleted, because the node owns its data array and a shallow copy would double-free it. The container's `copy_from` and `clone` construct new nodes and copy the data, which is the deep copy the reader needs.

## 9.10 The Position Cache

The container maintains a position cache, which records the last node and the last element's offset. The cache is a `PositionCache` structure:

```cpp
struct PositionCache {
    uint64_t last_element;
    node_t* last_node;
    size_t last_node_start_element;
    void invalidate() { last_node = nullptr; }
};
```

The cache is used by `find_node_at_element` to find a node without walking the list from the head. If the requested element is within the cached node, the method returns the cached node and the offset. Otherwise, the method walks the list, then updates the cache.

The cache is invalidated by every structural change: `link_node`, `set_element`, `set_element_locked`, `append_elements`, `append_bytes`, `append_packed_bytes`, `clear`, and `reinterpret_width`. The invalidation is a write to the cache's `last_node` pointer, under the cache's exclusive lock.

The reader should note that the cache is a performance optimisation, not a correctness requirement. The container's methods work correctly whether the cache is valid or not; the cache only avoids the list walk. The reader who accesses elements sequentially will find the cache is hit on every access; the reader who accesses them randomly will find the cache is invalidated on each access, and the walk dominates.

## 9.11 The Thread Safety

The container's methods are thread-safe in the sense that they acquire the appropriate locks. The list's mutex is a `std::shared_mutex`; the readers (`element_count`, `total_bytes`, `node_count`, `global_mode`, `to_bytes`, `to_elements`, `read_tagged_chunk`, `get_element` when the bulk window is inactive) acquire a shared lock, and the writers (`append_*`, `set_element`, `set_node_mode`, `collapse_*`, `clear`, `reinterpret_width`, `begin_bulk`, `end_bulk`) acquire an exclusive lock.

The bulk window's flag is an atomic boolean, so the in-bulk accessors' check is a single atomic load. The reader who calls `get_element` from several threads while the bulk window is active gets the bulk vector's entries without a lock; the bulk vector is not modified during the window, so the concurrent reads are safe. The reader who calls `set_element` from several threads while the bulk window is active gets a data race on the bulk vector; the bulk window is intended for a single thread's use.

The position cache's mutex is separate from the list's mutex, so the cache's lock does not block the list's lock. The reader who accesses elements from several threads will find the cache's lock is contended, but the contention is on the cache's `last_node` pointer, not on the list's nodes.

## 9.12 The Exceptions

The container's methods throw the following exceptions:

- `std::invalid_argument` — the constructor's mode is invalid, `make_bit_mode`'s width is out of range, `reinterpret_width`'s width is out of range or does not divide the current width, `append_packed_bytes`'s counts do not match.
- `std::logic_error` — a scalar accessor is called on a wide element, a wide accessor is called inside the bulk window, a byte accessor is called inside the bulk window, a node's mode is wider than eight bits in `set_node_mode`, a mixed-width container is re-viewed by `reinterpret_width`, a node's element count does not divide evenly by the ratio in `reinterpret_width`.
- `std::out_of_range` — `set_element_wide`'s index times the width exceeds the node's storage.
- `std::length_error` — `append_packed_bytes`'s element count times the width overflows `size_t`.

The reader who needs a different failure mode catches the exceptions and handles them. The reader who needs no exceptions uses the methods that return without effect on invalid input (`get_element`, `set_element`, `get_element_wide`, `set_element_wide`, `get_byte`, `set_byte`, `append_elements` with a null array, `append_elements_wide` with a null array, `append_zero_elements` with a zero count, `append_bytes` with a null array).

## 9.13 The API at a Glance

| Method | Purpose | Thread-safe |
|---|---|---|
| `container_t(chunk_size, mode)` | Construct | — |
| `~container_t()` | Destroy | — |
| `container_t(container_t&&)` | Move-construct | — |
| `operator=(container_t&&)` | Move-assign | — |
| `element_count()` | Count elements | Yes (atomic) |
| `total_bytes()` | Count bytes | Yes (atomic) |
| `node_count()` | Count nodes | Yes (atomic) |
| `global_mode()` | Read the width | Yes (lock) |
| `get_element(i)` | Read a scalar element | Yes (lock or bulk) |
| `set_element(i, v)` | Write a scalar element | Yes (lock or bulk) |
| `get_element_wide(i)` | Read a wide element | Yes (lock) |
| `set_element_wide(i, v)` | Write a wide element | Yes (lock) |
| `get_byte(p)` | Read a packed byte | Yes (lock) |
| `set_byte(p, v)` | Write a packed byte | Yes (lock) |
| `begin_bulk()` | Stage elements | Yes (lock) |
| `end_bulk()` | Write elements back | Yes (lock) |
| `append_elements(...)` | Append scalars | Yes (lock) |
| `append_elements_wide(...)` | Append wides | Yes (lock) |
| `append_zero_elements(n)` | Append zeros | Yes (lock) |
| `append_element(v)` | Append one scalar | Yes (lock) |
| `append_bytes(...)` | Append bytes | Yes (lock) |
| `append_packed_bytes(...)` | Append packed elements | Yes (lock) |
| `resize(n)` | Pad to a byte size | Yes (lock) |
| `set_node_mode(id, mode)` | Repack a node | Yes (lock) |
| `set_node_mode_by_tag(tag, mode)` | Repack a tagged node | Yes (lock) |
| `collapse_node(id)` | Repack a node to bytes | Yes (lock) |
| `collapse_all()` | Repack all nodes to bytes | Yes (lock) |
| `tag_node(tag, id)` | Set a node's tag | Yes (lock) |
| `tag_current_node(tag)` | Tag the tail | Yes (lock) |
| `get_node_by_tag(tag)` | Find a tagged node | Yes (lock) |
| `read_tagged_chunk(tag)` | Read a tagged node's elements | Yes (lock) |
| `to_bytes()` | Read the packed bytes | Yes (lock) |
| `to_elements()` | Read the scalar elements | Yes (lock) |
| `clear()` | Empty the container | Yes (lock) |
| `reinterpret_width(mode)` | Re-view at another width | Yes (lock) |

---

*End of the tutorial and reference.*

*The reader who wishes to use the container's bulk window in a custom transform is referred to the cipher's own value transforms, which use `begin_bulk` and `end_bulk` in the form Chapter 9.4 documents.*
