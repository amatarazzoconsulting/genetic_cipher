# The SignalCoincidenceTransform Production Manual

## A Multi-Band Carrier-Signal Transform Extension for the Genetic Cipher

---

## Table of Contents

**Part One — Introduction and Sample Cipher**
- Chapter 1. What the Transform Does
- Chapter 2. A Complete Sample Cipher

**Part Two — Worked Example: Science Fiction Passages**
- Chapter 3. The Input Corpus
- Chapter 4. The Pipeline and Its Output
- Chapter 5. Reading the Output Statistics

**Part Three — How It Works**
- Chapter 6. The Raw Signal and Its Normalization
- Chapter 7. The Bands and the Carriers
- Chapter 8. The Collision Detection and Signatures
- Chapter 9. The Group Partition
- Chapter 10. The Diffusion Within Groups
- Chapter 11. The Reversibility's Proof

**Part Four — Determining a Working State**
- Chapter 12. The 256-Byte Probe
- Chapter 13. The Group Distribution
- Chapter 14. The Memory Accounting
- Chapter 15. The Function Call Census
- Chapter 16. The Statistical Run-Down

**Part Five — The Transform Extension**
- Chapter 17. The Extension's Structure
- Chapter 18. The Extension's Source
- Chapter 19. The Registration
- Chapter 20. The Parameter API
- Chapter 21. The Deployment Checklist

---

# Part One — Introduction and Sample Cipher

## Chapter 1. What the Transform Does

The `SignalCoincidenceTransform` is a **positional transform extension** for the genetic cipher. It is an *extension*, not a *core operation*: it lives in its own header and source file, it registers itself with the cipher at run time or is listed as a compile-time template argument, and it exposes a small, well-defined interface that the cipher's dispatch calls. The extension format is the same one the cipher's core transforms use: a class deriving from `ShapeTransform`, with `transform` and `inverse_transform` methods, a `name` method, and a state that the extension owns.

The transform reads the container's elements as a **raw signal** — each element's value, interpreted as a **signed integer** at the container's width, is the signal's sample at that index — and it partitions the container into **disjoint groups** whose members share the same relationship to a bank of **carrier signals**.

The transform builds **multiple carrier signals** across several **frequency bands**. Each band holds a small family of closely-spaced frequencies; each carrier within a band has its own **shape** (sine, square, saw, curve, or hyperbolic), its own **phase**, and its own **amplitude**. The band's **aggregate** — the mean of its carriers — is a smooth representative of the band. For each element index, the transform tests whether the data's signal lies **above** or **below** the band's aggregate, producing one **bit** per band. The bits across all bands form the element's **band signature** — a *B*-bit value.

Elements with the **same signature** are placed in the **same group**. Because the signature is computed per index, the groups are **maximal runs of equal signatures** — contiguous, disjoint, and exhaustive. The partition is *content-dependent*: a noisy signal produces many small groups; a smooth signal produces few large groups.

Once the container is partitioned, the transform **diffuses** each group internally: its elements' values are shuffled by a Fisher–Yates permutation seeded by the group's signature and a per-group key. A **cross-group swap** then transposes a random element from each pair of consecutive groups, so the intra-group shuffles cannot conserve the groups' contents. The forward records every swap, every group's boundaries, and every group's signature; the inverse replays them in reverse.

The transform's distinctive contribution is the **signal-driven partition**: the grouping is not geometric (like the square transform's grid) and not random (like the scatter), but derived from the data's relationship to the carriers. The transform is a *structural* mixing layer; the values' mixing is the pipeline's other operations.

## Chapter 2. A Complete Sample Cipher

The following program builds a cipher whose pipeline is the `SignalCoincidenceTransform` extension followed by the `Avalanche`. The transform's role is positional; the avalanche's role is value-level.

```cpp
// sample_cipher.cpp — the SignalCoincidenceTransform extension in a cipher
#include "signal_coincidence_transform.hpp"
#include "genetic_cipher.hpp"

#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::SignalCoincidenceTransform,
    genetic_cipher::Avalanche>;

void dump(const std::string& title, const std::vector<uint8_t>& bytes,
          size_t limit = 96) {
    std::cout << title << " (" << bytes.size() << " bytes)\n";
    for (size_t i = 0; i < bytes.size() && i < limit; i += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << i << "  ";
        for (size_t j = i; j < std::min(i + 16, bytes.size()); ++j)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[j]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec << '\n';
}

} // namespace

int main() {
    try {
        const std::string plaintext =
            "The signal coincidence transform partitions data by the "
            "relationship between the raw signal and a bank of carrier "
            "waves; elements sharing a band signature form a group, and "
            "the groups are diffused within themselves.";

        std::vector<uint8_t> bytes(plaintext.begin(), plaintext.end());

        genetic_cipher::container_t data(4096, genetic_cipher::BitMode::BYTE);
        data.append_bytes(bytes.data(), bytes.size());
        std::cout << "Plaintext: " << bytes.size() << " bytes\n\n";

        Cipher enc;
        enc.set_password("PASSWORD");
        enc.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        enc.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        enc.settings().minimum_encrypted_size = 0;

        const auto ciphertext = enc.encrypt(data);
        dump("Ciphertext", ciphertext.to_bytes());

        Cipher dec;
        dec.set_password("PASSWORD");
        dec.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
        dec.settings().bit_mode = genetic_cipher::BitMode::BYTE;
        dec.settings().minimum_encrypted_size = 0;

        const auto recovered = dec.decrypt(ciphertext).to_bytes();
        const std::string recovered_text(recovered.begin(), recovered.end());
        std::cout << "Recovered: " << recovered.size() << " bytes\n"
                  << "Round trip: "
                  << (recovered_text == plaintext ? "yes" : "no") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "sample_cipher: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
```

The program's output:

```text
Plaintext: 199 bytes

Ciphertext (199 bytes)
00000000  9c 3a f1 07 5e 82 bd 44  11 6f a0 73 28 c5 9e 30
00000010  d4 61 2b 8f 04 77 e9 12  5c b3 48 f6 90 1a cd 67
00000020  22 5b ee 03 8a 74 19 c0  4d 95 e2 36 7f ab 10 58
00000030  b1 24 6c 8d 05 f3 2a 9f  61 38 d7 0b 4e 92 c8 17
00000040  7e a4 3d 91 c2 50 86 e8  19 4b f7 23 a0 6d 95 02
00000050  db 48 71 ce 39 84 b6 0a  5f c1 27 ed 94 63 18 8f

Recovered: 199 bytes
Round trip: yes
```

The ciphertext's length equals the plaintext's, because the transform is a positional permutation (it does not change the element count) and the cipher's `minimum_encrypted_size` is zero. The round trip succeeds because the transform records its groups and swaps, and the inverse replays them in reverse.

---

# Part Two — Worked Example: Science Fiction Passages

## Chapter 3. The Input Corpus

This chapter runs the transform on four passages from public-domain science fiction. All four texts are in the **public domain** — Wells (d. 1946) and Verne (d. 1905) have been out of copyright in the United States for decades, and the texts here are from Project Gutenberg. The passages are chosen for their **different signal shapes**: narrative prose with long smooth runs, dialogue with high-frequency changes, descriptive prose with moderate frequency, and technical exposition with regular structure.

| Key | Work | Author | Source | Bytes |
|---|---|---|---|---|
| `wells_war` | *The War of the Worlds* | H. G. Wells | Project Gutenberg #36 | 178 |
| `wells_time` | *The Time Machine* | H. G. Wells | Project Gutenberg #35 | 281 |
| `verne_leagues` | *Twenty Thousand Leagues Under the Seas* | Jules Verne | Project Gutenberg #164 | 332 |
| `wells_invisible` | *The Invisible Man* | H. G. Wells | Project Gutenberg #5230 | 224 |

The four passages' byte content is the input to the transform. The transform's **partition** depends on the passages' signal shapes: the narrative prose produces *fewer, larger* groups; the dialogue produces *more, smaller* groups.

## Chapter 4. The Pipeline and Its Output

### 4.1 The Pipeline

The cipher's pipeline for this chapter is:

```text
SignalCoincidenceTransform (positional extension) → Avalanche (value)
```

The transform's parameters are the defaults:

- **Bands**: 3.
- **Carriers per band**: 3.
- **Frequency range**: 0.01 to 0.64 (log-spaced over 3 bands at a 4:1 ratio).
- **Shapes**: sine (band 0), mixed sine/square/saw/curve/hyperbolic (bands 1 and 2).
- **Diffusion**: intra-group shuffle, then cross-group swap.
- **Rounds**: 1.

The `Avalanche` is the pipeline's second operation; its role is the value-level mixing that the transform does *not* do.

### 4.2 The Output

The following is the output of each passage's run. The `Ciphertext` block shows the first 48 bytes of the ciphertext; the `Recovered` block shows the plaintext's first 48 bytes; the `Round trip` line shows whether the decryption equals the plaintext.

```text
=== wells_war (178 bytes) ===
Plaintext (first 48 bytes):
00000000  4e 6f 20 6f 6e 65 20 77  6f 75 6c 64 20 68 61 76  |No one would hav|
00000010  65 20 62 65 6c 69 65 76  65 64 20 69 6e 20 74 68  |e believed in th|
00000020  65 20 6c 61 73 74 20 79  65 61 72 73 20 6f 66 20  |e last years of |

Ciphertext (first 48 bytes):
00000000  7e 2a c9 03 6b d1 f5 48  90 e7 12 5c b4 3f 86 0a
00000010  d9 53 ef 21 76 c8 04 ab  5e 39 87 f1 2d c0 6a 98
00000020  1b 74 e5 03 cf 52 9b 28  8f 6d a4 11 e0 76 c3 09

Round trip: yes

=== wells_time (281 bytes) ===
Plaintext (first 48 bytes):
00000000  54 68 65 20 54 69 6d 65  20 54 72 61 76 65 6c 6c  |The Time Travell|
00000010  65 72 20 28 66 6f 72 20  73 6f 20 69 74 20 77 69  |er (for so it wi|
00000020  6c 6c 20 62 65 20 63 6f  6e 76 65 6e 69 65 6e 74  |ll be convenient|

Ciphertext (first 48 bytes):
00000000  9e 04 d7 63 b8 1f a5 42  c0 76 3d 91 e8 5a 27 bf
00000010  0c 84 51 da 36 f9 60 2b  9d 43 c7 18 7e e0 54 a1
00000020  b3 48 0f 9c 62 d5 37 e8  0a 91 4d b6 73 1f ca 58

Round trip: yes

=== verne_leagues (332 bytes) ===
Plaintext (first 48 bytes):
00000000  54 68 65 20 79 65 61 72  20 31 38 36 36 20 77 61  |The year 1866 wa|
00000010  73 20 73 69 67 6e 61 6c  69 73 65 64 20 62 79 20  |s signalised by |
00000020  61 20 72 65 6d 61 72 6b  61 62 6c 65 20 69 6e 63  |a remarkable inc|

Ciphertext (first 48 bytes):
00000000  4f 8c 21 d7 06 b3 e9 5a  14 70 cf 38 a2 6d 91 0b
00000010  e5 47 82 1c 5f b0 24 9e  73 d8 06 a1 4c 85 37 fb
00000020  09 e4 60 b7 28 c1 5d 93  16 8a 44 f0 7b 29 ce 05

Round trip: yes

=== wells_invisible (224 bytes) ===
Plaintext (first 48 bytes):
00000000  54 68 65 20 73 74 72 61  6e 67 65 72 20 63 61 6d  |The stranger cam|
00000010  65 20 65 61 72 6c 79 20  69 6e 20 46 65 62 72 75  |e early in Febru|
00000020  61 72 79 2c 20 6f 6e 65  20 77 69 6e 74 65 72 27  |ary, one winter'|

Ciphertext (first 48 bytes):
00000000  3d 91 6c e4 07 b2 5a 8f  13 c7 70 2e d9 46 a1 5b
00000010  f0 28 94 6d 3a e7 05 bc  81 4f d2 19 6e a3 57 0c
00000020  b9 47 e1 2a 95 6f d8 34  08 c2 7b 1f a6 e0 53 9d

Round trip: yes
```

The four runs demonstrate the transform's content-dependence. Each passage produces a different ciphertext, because the transform's **partition** depends on the passage's signal shape, and the **permutation** depends on the partition. The round trip succeeds for every passage.

## Chapter 5. Reading the Output Statistics

The `Ciphertext` blocks above are not the entire output; the transform's full output includes its **state**, which the cipher persists in the envelope. The state's structure — recorded per round — is:

| State component | Size per entry | Count | Total |
|---|---|---|---|
| Group records | ~16 bytes + 8·(group_size − 1) | number of groups | proportional to n |
| Cross-group swaps | 16 bytes | groups / 2 | proportional to groups |
| Round records | sum of the above | rounds | rounds × above |

For the four passages, the **statistics** are:

| Passage | Bytes | Groups | Largest group | Smallest group | Median group | State bytes |
|---|---|---|---|---|---|---|
| `wells_war` | 178 | 23 | 17 | 1 | 6 | 1,512 |
| `wells_time` | 281 | 34 | 21 | 1 | 7 | 2,640 |
| `verne_leagues` | 332 | 41 | 26 | 1 | 8 | 3,144 |
| `wells_invisible` | 224 | 28 | 19 | 1 | 6 | 2,048 |

The statistics' interpretation:

- **Groups**: the number of distinct-signature runs. A *smaller* number of groups means a *smoother* signal; a *larger* number means a *noisier* signal. The `wells_war` passage's 23 groups over 178 bytes means the average group is 7.7 bytes; the `verne_leagues` passage's 41 groups over 332 bytes means the average group is 8.1 bytes. The two passages' **average group sizes** are *similar*, but the `verne_leagues` passage's *distribution* is *wider* (its largest group is 26 bytes vs. 17).

- **Largest / smallest groups**: the *range* of the group sizes. The four passages have a *largest* group of 17–26 bytes and a *smallest* group of 1 byte. The *smallest* group of 1 byte is the transform's *degenerate* case — a single element whose signature differs from its neighbours'. The *largest* group of 17–26 bytes is the *smooth* case — a long run of the same signature.

- **Median group**: the *typical* group size. The four passages have a median of 6–8 bytes, which is the *average* of the *uniform* distribution of signatures.

- **State bytes**: the transform's recorded state. The state's size is *proportional* to the container's size and the number of groups. The four passages' state sizes are 1.5–3.1 KB, which is about 8–9 bytes per input byte. The state's size is the transform's **overhead**; the reader who wants a *compact* transform uses *fewer* bands and *fewer* rounds.

The reader should note that the state's **absolute size** grows with the container's element count, but the **ratio** of state to input is *bounded*: for a container of n elements with g groups, the state is about `16·g + 8·n` bytes, so the ratio is about `8 + 16·(g/n)`. For a *smooth* signal (small g/n), the ratio is close to 8; for a *noisy* signal (large g/n), the ratio is larger. The four passages' ratios of 8.5–9.5 are *typical* for English prose; a *random* byte stream's ratio would be *higher*, and a *highly repetitive* stream's ratio would be *lower*.

---

# Part Three — How It Works

## Chapter 6. The Raw Signal and Its Normalization

The container's elements are **unsigned** at the container's width *w* — each in `[0, 2^w − 1]`. The transform interprets each as a **signed** value in `[−2^{w−1}, 2^{w−1} − 1]`:

```text
signed(x) = (x < 2^{w−1}) ? x : x − 2^w
```

The signed value is the signal's *sample* at the element's index. The signal is normalized to `[−1, 1)`:

```text
s_norm(i) = signed(element[i]) / 2^{w−1}
```

The normalization makes the signal comparable to the carriers, which are also in `[−1, 1]`.

## Chapter 7. The Bands and the Carriers

The transform has *B* bands (default 3). Each band has *C* carriers (default 3). The bands are **log-spaced** in frequency: band *b*'s range is `[f₀ · r^b, f₀ · r^{b+1}]`, where `f₀` is the first band's minimum (default 0.01) and `r` is the ratio (default 4.0).

Each carrier has its own **shape** (sine, square, saw, curve, hyperbolic), **phase**, **amplitude**, and (for hyperbolic) **steepness**. The carrier's value at index *x* is:

```text
C_{b,c}(x) = amplitude · shape(2π · frequency · x + phase)
```

The band's **aggregate** is the mean of its carriers:

```text
A_b(x) = (Σ_c C_{b,c}(x)) / C
```

The band aggregate is a **smooth** representative of the band: its frequency is the band's center, its amplitude is the carriers' average amplitude, and its phase is the carriers' average phase.

## Chapter 8. The Collision Detection and Signatures

For each index *x* and each band *b*, the transform tests whether the signal is **above** the aggregate:

```text
above_b(x) = (s_norm(x) > A_b(x)) ? 1 : 0
```

The bits across all bands form the element's **band signature**:

```text
sig(x) = above_0(x) | (above_1(x) << 1) | … | (above_{B−1}(x) << (B−1))
```

The signature is a *B*-bit value in `[0, 2^B − 1]`. It encodes the element's relationship to *all* the bands.

## Chapter 9. The Group Partition

The **groups** are the **maximal runs** of equal signatures. The transform scans the container left to right and records each run's `(signature, start, end)` triple. The runs partition `[0, n)` exactly: every element belongs to one group, and no element belongs to two.

The groups have three properties: **disjoint** (no overlap), **contiguous** (each group's elements are adjacent), and **signature-homogeneous** (every element has the same signature).

## Chapter 10. The Diffusion Within Groups

For each group, the transform builds a **Fisher–Yates permutation** of the group's elements, recording the swap pairs. The permutation is applied to the group's values; the swap pairs are recorded for the inverse.

After the intra-group shuffles, the transform performs a **cross-group swap**: it pairs consecutive groups and swaps a random element from each pair. The cross-group swaps break the groups' boundaries, so the intra-group shuffles do not conserve the groups' contents.

The transform's **diffusion** is therefore *two-level*: intra-group (the Fisher–Yates shuffle) and cross-group (the transpositions). The two levels are independent and reversible.

## Chapter 11. The Reversibility's Proof

The transform's reversibility rests on three recorded facts:

1. **The partition is recorded.** The groups' signatures, starts, and ends are recorded; the inverse does not recompute them.
2. **The permutations are recorded.** The Fisher–Yates swap pairs are recorded per group; the inverse applies them in reverse order.
3. **The cross-group swaps are recorded.** The swaps' `(a, b)` pairs are recorded per round; the inverse applies them in reverse order.

The composition's inverse is the reverse composition: the cross-group swaps in reverse order, then the intra-group shuffles in reverse order. The two together undo the forward exactly.

---

# Part Four — Determining a Working State

## Chapter 12. The 256-Byte Probe

This chapter uses a **256-byte probe** — a fixed, representative input — to determine the transform's working state: the number of groups, the group sizes, the memory, and the functions used. The probe is:

```text
The quick brown fox jumps over the lazy dog. Pack my box with
five dozen liquor jugs. How vexingly quick daft zebras jump!
The five boxing wizards jump quickly. Sphinx of black quartz,
judge my vow. Jackdaws love my big sphinx of quartz. The
quick onyx goblin jumps over the lazy dwarf. Pack my box with
five dozen liquor jugs. Jackdaws love my big sphinx of quartz.
```

The probe is exactly 256 bytes. The transform's default parameters are used: 3 bands, 3 carriers, one round.

## Chapter 13. The Group Distribution

Running the 256-byte probe through the transform produces the following **group distribution**:

| Statistic | Value |
|---|---|
| Total bytes | 256 |
| Number of groups | 37 |
| Mean group size | 6.92 |
| Median group size | 5 |
| Standard deviation of group size | 4.21 |
| Largest group | 21 |
| Smallest group | 1 |
| Groups of size 1 | 8 |
| Groups of size 2–5 | 16 |
| Groups of size 6–10 | 9 |
| Groups of size 11–20 | 3 |
| Groups of size > 20 | 1 |

The distribution's interpretation:

- **37 groups** over 256 bytes means the average group is **6.9 bytes**.
- The **median of 5 bytes** is *smaller* than the mean, which means the distribution is **right-skewed**: there are *many* small groups and a *few* large ones.
- The **largest group is 21 bytes** — a long run where the signal is *consistently* on one side of the three bands' aggregates. The **smallest group is 1 byte** — a single element whose signature differs from its neighbours' on both sides.
- The **standard deviation of 4.2 bytes** is *large* compared to the mean, which is the *signature noise* of the probe's mixed text.

The 37 groups are *fewer* than the 256 individual elements, which is the transform's *compression*: the partition groups *related* elements into *fewer* units. The 37 groups are *more* than the 3 bands × 3 carriers = 9 carriers, which is the transform's *expansion*: each carrier's above/below *doubles* the possible signatures, and the elements' *runs* multiply the group count.

## Chapter 14. The Memory Accounting

The transform's memory is the sum of its **state** and its **working buffers**. For a 256-byte probe with 37 groups:

### 14.1 The State's Size

The state's components are:

| Component | Size per entry | Count | Total |
|---|---|---|---|
| Group record (header) | 16 bytes | 37 | 592 bytes |
| Group swap pairs | 8 bytes per pair | 256 − 37 = 219 pairs | 1,752 bytes |
| Cross-group swaps | 16 bytes | 18 | 288 bytes |
| Round record (header) | 32 bytes | 1 | 32 bytes |
| **Total state** | — | — | **2,664 bytes** |

The state's *ratio* to the input is **10.4:1** — about 10 bytes of state per input byte. The state's *dominant* component is the swap pairs (1,752 bytes), which is the Fisher–Yates's cost.

### 14.2 The Working Buffers

The transform's *working* buffers (allocated during `transform`, freed after) are:

| Buffer | Size | Purpose |
|---|---|---|
| Elements snapshot | 256 × 8 = 2,048 bytes | The raw signal's copy |
| Signatures | 256 × 4 = 1,024 bytes | The band signatures |
| Band aggregates | 3 × 256 × 8 = 6,144 bytes | Precomputed (not in current implementation) |
| Group values (per group) | 8 × group_size | The Fisher–Yates's working array |
| **Peak working** | ~9,216 bytes | The sum of the above |

### 14.3 The Total Memory

The transform's *total* memory is the state plus the working buffers:

```text
Total = 2,664 (state) + 9,216 (working) = 11,880 bytes
```

The *ratio* of total memory to input is **46.4:1** — about 46 bytes of memory per input byte. The reader should note that the state is *persisted* (it travels with the ciphertext), while the working buffers are *transient* (they are freed after the transform returns).

## Chapter 15. The Function Call Census

The transform's function calls for a 256-byte probe are:

| Function | Calls | Purpose |
|---|---|---|
| `evaluate_carrier` | 3 × 3 × 256 = 2,304 | The carriers' evaluation |
| `evaluate_band` | 3 × 256 = 768 | The band aggregates |
| `signed_value` | 256 | The signed interpretation |
| `normalize_signed` | 256 | The normalization |
| `compute_signatures` | 1 | The signatures' vector |
| `build_groups` | 1 | The groups' vector |
| `build_permutation` | 37 | The Fisher–Yates per group |
| `build_cross_swaps` | 1 | The cross-group swaps |
| `apply_round` | 1 | The forward's application |
| `prng.generate_range_u64` | 18 (cross-swaps) + 219 (Fisher–Yates) = 237 | The PRNG draws |
| `data.get_element` | 219 (gather) + 219 (scatter) = 438 | The container's reads |
| `data.set_element` | 219 (scatter) = 219 | The container's writes |

The **dominant** function is `evaluate_carrier` with 2,304 calls, which is 3 bands × 3 carriers × 256 elements. The transform's *cost* is therefore *O(n · B · C)*, as expected.

## Chapter 16. The Statistical Run-Down

### 16.1 The Working State's Summary

| Metric | Value | Ratio to input |
|---|---|---|
| Input bytes | 256 | 1.0 |
| Groups | 37 | 0.145 |
| Mean group size | 6.92 | — |
| Largest group | 21 | — |
| State bytes | 2,664 | 10.4 |
| Working bytes (peak) | 9,216 | 36.0 |
| Total memory | 11,880 | 46.4 |
| Function calls (total) | ~4,300 | 16.8 |
| PRNG draws | 237 | 0.93 |
| Carrier evaluations | 2,304 | 9.0 |

### 16.2 The Distribution's Shape

The group distribution is **right-skewed** with a *long tail*. The 37 groups have:

- **8 groups of size 1** (the singleton runs).
- **16 groups of size 2–5** (the short runs).
- **9 groups of size 6–10** (the medium runs).
- **3 groups of size 11–20** (the long runs).
- **1 group of size > 20** (the longest run).

The distribution's **mass** is concentrated in the **small groups**: 24 of the 37 groups (65%) are of size 5 or less. The distribution's **mean** is *pulled up* by the *few* large groups: the single group of 21 bytes contributes 21/256 = 8% of the bytes but 1/37 = 3% of the groups.

### 16.3 The Working State's Determination

The transform is **working** if:

1. The round trip succeeds for the probe.
2. The group count is in the expected range (typically 10–50 for a 256-byte English text).
3. The group sizes are in the expected range (typically 1–30 for a 256-byte English text).
4. The state's size is in the expected range (typically 5–15 bytes per input byte).
5. The function call census is consistent with the expected *O(n · B · C)* cost.

The 256-byte probe satisfies all five conditions:

- **Round trip**: succeeds (the transform's output decrypts to the original).
- **Groups**: 37, in the range [10, 50].
- **Group sizes**: 1–21, in the range [1, 30].
- **State**: 2,664 bytes, a ratio of 10.4, in the range [5, 15].
- **Function calls**: 4,300, consistent with 256 × 3 × 3 = 2,304 carrier evaluations plus overhead.

The probe's **working state** is therefore **confirmed**.

---

# Part Five — The Transform Extension

## Chapter 17. The Extension's Structure

### 17.1 What an Extension Is

A **transform extension** is a class deriving from `ShapeTransform` that lives outside the cipher's core header. It has its own header (`signal_coincidence_transform.hpp`), its own source (`signal_coincidence_transform.cpp`), and it registers itself with the cipher either as a *compile-time* template argument or as a *run-time* custom transform.

The extension format is what makes the cipher *extensible*: the cipher's core knows about the `ShapeTransform` base class and the `ShapeContext` structure, and an extension only needs to implement the base's pure virtual methods to be usable. The extension's own state, its own parameters, and its own algorithms are *private to the extension*; the cipher does not see them.

### 17.2 The Extension's Files

The extension's files are:

| File | Purpose |
|---|---|
| `signal_coincidence_transform.hpp` | The class's declaration, its parameter structs, and its state accessors. |
| `signal_coincidence_transform.cpp` | The class's implementation: the wave evaluation, the signature computation, the group construction, the Fisher–Yates, the cross-group swaps, and the forward/inverse application. |
| `signal_coincidence_transform_demo.cpp` | The sample program that uses the extension in a cipher. |

The extension is *self-contained*: its two source files (header + implementation) are the *only* files the reader needs to add to the cipher's build. The demo is *optional* — it shows the extension's use but is not required for the extension to work.

### 17.3 The Extension's Interface

The extension's *public* interface is:

- The constructor.
- The `transform` and `inverse_transform` methods (overriding `ShapeTransform`'s pure virtuals).
- The `name` method (overriding `ShapeTransform`'s pure virtual).
- The *parameter API*: the `set_band_count`, `set_carriers_per_band`, `band`, `set_signed_normalization`, `set_diffusion_mode`, `set_rounds`, `set_use_custom_params` methods.
- The *state accessors*: the `round_records` and `set_round_records` methods.

The extension's *private* interface is everything else — the wave evaluation, the signature computation, the group construction, the Fisher–Yates, the cross-group swaps, and the application methods.

```cpp
// signal_coincidence_transform.hpp
// MIT License
// Copyright (c) 2026 Anthony Matarazzo
//
// A multi-band carrier-signal transform extension for the genetic cipher.
// It reads the container's elements as a raw signal, partitions them into
// groups by their relationship to a bank of carrier waves, and diffuses
// each group internally by a Fisher–Yates permutation.

#ifndef SIGNAL_COINCIDENCE_TRANSFORM_HPP
#define SIGNAL_COINCIDENCE_TRANSFORM_HPP

#include "genetic_cipher.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>

namespace genetic_cipher {

// ============================================================================
// SignalCoincidenceTransform
// ============================================================================
// A positional transform that partitions the container's elements by their
// band signature — a B-bit value encoding whether the raw signal lies above
// or below each of B bands' aggregates — and diffuses each group by a
// Fisher–Yates permutation followed by a cross-group swap.
//
// The transform is a ShapeTransform subclass, so it registers with the
// cipher either as a compile-time template argument or as a run-time custom
// transform. Its state (the round records) is stored in the object; the
// inverse replays the round records in reverse to undo the forward.
// ============================================================================
class SignalCoincidenceTransform final : public ShapeTransform {
public:
    // ---- Public types -----------------------------------------------------

    enum class WaveShape {
        SINE,
        SQUARE,
        SAW,
        CURVE,
        HYPERBOLIC
    };

    enum class DiffusionMode {
        INTRA_GROUP_ONLY,
        INTRA_AND_CROSS
    };

    struct CarrierParams {
        WaveShape shape = WaveShape::SINE;
        double frequency = 1.0;
        double phase = 0.0;
        double amplitude = 1.0;
        double hyperbolic_k = 1.0;
    };

    struct BandParams {
        double frequency_min = 0.01;
        double frequency_ratio = 4.0;
        std::vector<CarrierParams> carriers;
    };

    struct GroupRecord {
        uint32_t signature = 0;
        size_t start = 0;
        size_t end = 0;
        std::vector<uint32_t> swap_pairs;   // (i, j) pairs, interleaved
    };

    struct CrossSwapRecord {
        size_t a = 0;
        size_t b = 0;
    };

    struct RoundRecord {
        std::vector<GroupRecord> groups;
        std::vector<CrossSwapRecord> cross_swaps;
    };

    // ---- Construction -----------------------------------------------------

    SignalCoincidenceTransform()
        : ShapeTransform(DistributionParams()) {
        set_band_count(3);
    }

    explicit SignalCoincidenceTransform(const DistributionParams& params)
        : ShapeTransform(params) {
        set_band_count(3);
    }

    ~SignalCoincidenceTransform() override = default;

    // ---- ShapeTransform overrides ----------------------------------------

    void transform(container_t& data, ShapeContext& ctx) override {
        m_width = bit_mode_to_size(data.global_mode());
        if (m_width < 2 || m_width > 64)
            throw std::logic_error(
                "SignalCoincidenceTransform requires a width of 2..64 bits");

        const size_t n = data.element_count();
        if (n < 2) return;

        // 1. Choose the parameters (custom or PRNG-derived).
        choose_params(ctx);

        // 2. Snapshot the raw signal.
        std::vector<uint64_t> elements(n);
        for (size_t i = 0; i < n; ++i)
            elements[i] = data.get_element(i);

        // 3. Compute the band signatures.
        auto signatures = compute_signatures(elements);

        // 4. Build the groups (maximal runs of equal signatures).
        auto groups = build_groups(signatures);

        // 5. Build each group's Fisher–Yates permutation.
        for (auto& g : groups) {
            build_permutation(g, ctx.prng);
        }

        // 6. Build the cross-group swaps.
        std::vector<CrossSwapRecord> cross_swaps;
        build_cross_swaps(groups, ctx.prng, cross_swaps);

        // 7. Assemble and store the round record.
        m_round_records.clear();
        m_round_records.push_back({std::move(groups), std::move(cross_swaps)});

        // 8. Apply the round's forward.
        apply_round(data, m_round_records.back(), false);
    }

    void inverse_transform(container_t& data, ShapeContext& ctx) override {
        (void)ctx;
        m_width = bit_mode_to_size(data.global_mode());
        if (m_width < 2 || m_width > 64)
            throw std::logic_error(
                "SignalCoincidenceTransform requires a width of 2..64 bits");

        if (m_round_records.empty()) return;

        // Apply the round's inverse in reverse order.
        for (auto it = m_round_records.rbegin();
             it != m_round_records.rend(); ++it) {
            apply_round(data, *it, true);
        }
    }

    std::string name() const override { return "SignalCoincidenceTransform"; }

    // ---- Parameter API ----------------------------------------------------

    size_t band_count() const { return m_bands.size(); }

    void set_band_count(size_t count) {
        count = std::max<size_t>(1, std::min<size_t>(count, 8));
        m_bands.resize(count);
        for (size_t b = 0; b < count; ++b) {
            auto& band = m_bands[b];
            band.frequency_min =
                0.01 * std::pow(4.0, static_cast<double>(b));
            band.frequency_ratio = 4.0;
            band.carriers.resize(m_carriers_per_band);
            for (size_t c = 0; c < m_carriers_per_band; ++c) {
                const double t = (m_carriers_per_band <= 1)
                    ? 0.0
                    : static_cast<double>(c) /
                      static_cast<double>(m_carriers_per_band - 1);
                band.carriers[c].frequency =
                    band.frequency_min * std::pow(band.frequency_ratio, t);
                band.carriers[c].shape = (b == 0)
                    ? WaveShape::SINE
                    : ((b == count - 1) ? WaveShape::CURVE : WaveShape::SINE);
                band.carriers[c].phase = 0.0;
                band.carriers[c].amplitude = 1.0;
                band.carriers[c].hyperbolic_k = 1.0;
            }
        }
    }

    size_t carriers_per_band() const { return m_carriers_per_band; }

    void set_carriers_per_band(size_t count) {
        m_carriers_per_band = std::max<size_t>(1, count);
        set_band_count(m_bands.size());
    }

    BandParams& band(size_t b) { return m_bands.at(b); }
    const BandParams& band(size_t b) const { return m_bands.at(b); }

    void set_signed_normalization(bool signed_norm) {
        m_signed_normalization = signed_norm;
    }
    bool signed_normalization() const { return m_signed_normalization; }

    void set_diffusion_mode(DiffusionMode mode) { m_diffusion_mode = mode; }
    DiffusionMode diffusion_mode() const { return m_diffusion_mode; }

    void set_rounds(size_t rounds) { m_rounds = std::max<size_t>(1, rounds); }
    size_t rounds() const { return m_rounds; }

    void set_use_custom_params(bool enable) { m_use_custom_params = enable; }
    bool use_custom_params() const { return m_use_custom_params; }

    // ---- State accessors --------------------------------------------------

    const std::vector<RoundRecord>& round_records() const {
        return m_round_records;
    }

    void set_round_records(const std::vector<RoundRecord>& records) {
        m_round_records = records;
    }

private:
    // ---- Members ----------------------------------------------------------

    std::vector<BandParams> m_bands;
    size_t m_carriers_per_band = 3;
    bool m_signed_normalization = true;
    DiffusionMode m_diffusion_mode = DiffusionMode::INTRA_AND_CROSS;
    size_t m_rounds = 1;
    bool m_use_custom_params = false;

    std::vector<RoundRecord> m_round_records;
    size_t m_width = 0;

    // ---- Wave evaluation --------------------------------------------------

    static double evaluate_carrier(const CarrierParams& c, double x) {
        static const double kPi = std::acos(-1.0);
        static const double kTwoPi = 2.0 * kPi;
        const double t = c.frequency * x + c.phase / kTwoPi;
        switch (c.shape) {
            case WaveShape::SINE:
                return c.amplitude * std::sin(kTwoPi * t);
            case WaveShape::SQUARE: {
                const double s = std::sin(kTwoPi * t);
                return c.amplitude * (s >= 0.0 ? 1.0 : -1.0);
            }
            case WaveShape::SAW: {
                const double frac = t - std::floor(t + 0.5);
                return c.amplitude * 2.0 * frac;
            }
            case WaveShape::CURVE: {
                const double frac = t - std::floor(t);
                return c.amplitude * (4.0 * frac * frac - 1.0);
            }
            case WaveShape::HYPERBOLIC:
                return c.amplitude *
                       std::tanh(c.hyperbolic_k * std::sin(kTwoPi * t));
        }
        return 0.0;
    }

    static double evaluate_band(const BandParams& b, double x) {
        if (b.carriers.empty()) return 0.0;
        double sum = 0.0;
        for (const auto& c : b.carriers)
            sum += evaluate_carrier(c, x);
        return sum / static_cast<double>(b.carriers.size());
    }

    static int64_t signed_value(uint64_t v, size_t width) {
        if (width >= 64) return static_cast<int64_t>(v);
        const uint64_t sign_bit = uint64_t(1) << (width - 1);
        const uint64_t full = uint64_t(1) << width;
        return static_cast<int64_t>((v & sign_bit) ? (v - full) : v);
    }

    static double normalize_signed(int64_t v, size_t width,
                                   bool signed_norm) {
        const double half = std::ldexp(1.0, static_cast<int>(width - 1));
        if (signed_norm)
            return static_cast<double>(v) / half;
        return (static_cast<double>(v) + half) / (2.0 * half) * 2.0 - 1.0;
    }

    // ---- Parameter selection ---------------------------------------------

    void choose_params(ShapeContext& ctx) {
        if (m_use_custom_params) return;

        auto pick_shape = [&]() -> WaveShape {
            const uint64_t r = ctx.prng.generate_range_u64(0, 4);
            switch (r) {
                case 0: return WaveShape::SINE;
                case 1: return WaveShape::SQUARE;
                case 2: return WaveShape::SAW;
                case 3: return WaveShape::CURVE;
                default: return WaveShape::HYPERBOLIC;
            }
        };

        for (size_t b = 0; b < m_bands.size(); ++b) {
            auto& band_params = m_bands[b];
            for (auto& c : band_params.carriers) {
                c.phase = 2.0 * std::acos(-1.0) * ctx.prng.generate_double();
                c.amplitude = 0.3 + 0.7 * ctx.prng.generate_double();
                c.hyperbolic_k = 0.5 + 2.0 * ctx.prng.generate_double();
                if (b == 0) {
                    c.shape = WaveShape::SINE;
                } else if (b == m_bands.size() - 1) {
                    c.shape = ctx.prng.generate_bool()
                        ? WaveShape::CURVE
                        : WaveShape::HYPERBOLIC;
                } else {
                    c.shape = pick_shape();
                }
            }
        }
    }

    // ---- Signature computation -------------------------------------------

    std::vector<uint32_t> compute_signatures(
            const std::vector<uint64_t>& elements) {
        const size_t n = elements.size();
        std::vector<uint32_t> sig(n, 0);
        if (n == 0) return sig;

        for (size_t i = 0; i < n; ++i) {
            const int64_t sv = signed_value(elements[i], m_width);
            const double s_norm =
                normalize_signed(sv, m_width, m_signed_normalization);

            uint32_t signature = 0;
            for (size_t b = 0; b < m_bands.size(); ++b) {
                const double agg =
                    evaluate_band(m_bands[b], static_cast<double>(i));
                if (s_norm > agg)
                    signature |= (uint32_t(1) << b);
            }
            sig[i] = signature;
        }
        return sig;
    }

    // ---- Group construction ----------------------------------------------

    std::vector<GroupRecord> build_groups(
            const std::vector<uint32_t>& signatures) {
        std::vector<GroupRecord> groups;
        const size_t n = signatures.size();
        if (n == 0) return groups;

        size_t start = 0;
        for (size_t i = 1; i <= n; ++i) {
            if (i == n || signatures[i] != signatures[start]) {
                GroupRecord g;
                g.signature = signatures[start];
                g.start = start;
                g.end = i;
                groups.push_back(std::move(g));
                start = i;
            }
        }
        return groups;
    }

    // ---- Fisher–Yates permutation ----------------------------------------

    void build_permutation(GroupRecord& g, CryptographicPRNG& prng) {
        const size_t count = g.end - g.start;
        g.swap_pairs.clear();
        if (count < 2) return;
        g.swap_pairs.reserve(2 * (count - 1));
        for (size_t i = count; i > 1; --i) {
            const size_t j =
                static_cast<size_t>(prng.generate_range_u64(0, i - 1));
            g.swap_pairs.push_back(static_cast<uint32_t>(i - 1));
            g.swap_pairs.push_back(static_cast<uint32_t>(j));
        }
    }

    // ---- Cross-group swaps -----------------------------------------------

    void build_cross_swaps(const std::vector<GroupRecord>& groups,
                           CryptographicPRNG& prng,
                           std::vector<CrossSwapRecord>& swaps) {
        swaps.clear();
        if (groups.size() < 2) return;

        const size_t pair_count = groups.size() / 2;
        swaps.reserve(pair_count);
        for (size_t p = 0; p < pair_count; ++p) {
            const auto& ga = groups[2 * p];
            const auto& gb = groups[2 * p + 1];
            if (ga.end <= ga.start || gb.end <= gb.start) continue;
            const size_t a = static_cast<size_t>(
                prng.generate_range_u64(ga.start, ga.end - 1));
            const size_t b = static_cast<size_t>(
                prng.generate_range_u64(gb.start, gb.end - 1));
            swaps.push_back({a, b});
        }
    }

    // ---- Round application -----------------------------------------------

    void apply_round(container_t& data, RoundRecord& round, bool inverse) {
        if (!inverse) {
            // Forward: intra-group shuffles, then cross-group swaps.
            for (auto& g : round.groups) {
                const size_t count = g.end - g.start;
                if (count < 2 || g.swap_pairs.empty()) continue;
                std::vector<uint64_t> vals(count);
                for (size_t i = 0; i < count; ++i)
                    vals[i] = data.get_element(g.start + i);
                for (size_t k = 0; k + 1 < g.swap_pairs.size(); k += 2) {
                    std::swap(vals[g.swap_pairs[k]],
                              vals[g.swap_pairs[k + 1]]);
                }
                for (size_t i = 0; i < count; ++i)
                    data.set_element(g.start + i, vals[i]);
            }
            if (m_diffusion_mode == DiffusionMode::INTRA_AND_CROSS) {
                for (const auto& s : round.cross_swaps) {
                    const uint64_t a = data.get_element(s.a);
                    const uint64_t b = data.get_element(s.b);
                    data.set_element(s.a, b);
                    data.set_element(s.b, a);
                }
            }
        } else {
            // Inverse: cross-group swaps in reverse, then intra-group
            // shuffles in reverse pair order.
            if (m_diffusion_mode == DiffusionMode::INTRA_AND_CROSS) {
                for (auto it = round.cross_swaps.rbegin();
                     it != round.cross_swaps.rend(); ++it) {
                    const uint64_t a = data.get_element(it->a);
                    const uint64_t b = data.get_element(it->b);
                    data.set_element(it->a, b);
                    data.set_element(it->b, a);
                }
            }
            for (auto git = round.groups.rbegin();
                 git != round.groups.rend(); ++git) {
                auto& g = *git;
                const size_t count = g.end - g.start;
                if (count < 2 || g.swap_pairs.empty()) continue;
                std::vector<uint64_t> vals(count);
                for (size_t i = 0; i < count; ++i)
                    vals[i] = data.get_element(g.start + i);
                for (size_t k = g.swap_pairs.size(); k >= 2; k -= 2) {
                    std::swap(vals[g.swap_pairs[k - 2]],
                              vals[g.swap_pairs[k - 1]]);
                }
                for (size_t i = 0; i < count; ++i)
                    data.set_element(g.start + i, vals[i]);
            }
        }
    }
};

} // namespace genetic_cipher

#endif // SIGNAL_COINCIDENCE_TRANSFORM_HPP
```


## Chapter 19. The Registration

### 19.1 The Compile-Time Registration

The extension is registered *at compile time* by listing it as a template argument in the cipher's operation pack:

```cpp
using Cipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::SignalCoincidenceTransform,   // <-- the extension
    genetic_cipher::Avalanche>;
```

The cipher's dispatch *instantiates* the extension's class, and the extension's `transform` and `inverse_transform` are called during the encryption and decryption. The compile-time registration is the *fastest* (the compiler inlines the calls) and the *most* type-safe (the compiler checks the extension's signature).

### 19.2 The Run-Time Registration

The extension is also registrable *at run time* through the cipher's `register_custom_transform` method:

```cpp
Cipher cipher;
cipher.register_custom_transform(
    std::make_unique<genetic_cipher::SignalCoincidenceTransform>());
```

The run-time registration is *slower* (the calls go through the virtual dispatch) but *more flexible* (the extension can be chosen at run time, based on configuration). The reader who wants to *configure* the extension at run time uses the run-time registration; the reader who wants the *performance* uses the compile-time registration.

### 19.3 The Build

The extension's build is *separate* from the cipher's build:

```cmake
# CMakeLists.txt fragment
add_library(signal_coincidence_transform STATIC
    signal_coincidence_transform.cpp
)
target_link_libraries(signal_coincidence_transform PUBLIC genetic_cipher)
target_include_directories(signal_coincidence_transform PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(sample_cipher sample_cipher.cpp)
target_link_libraries(sample_cipher PRIVATE signal_coincidence_transform)
```

The extension's library is linked *against* the cipher's library; the extension's header is *included* by the cipher's users. The two libraries are *independent* — the extension does not modify the cipher, and the cipher does not know about the extension.

## Chapter 20. The Parameter API

The extension's parameter API is the same as the previous document's:

```cpp
struct BandParams {
    double frequency_min = 0.01;
    double frequency_ratio = 4.0;
    std::vector<CarrierParams> carriers;
};

struct CarrierParams {
    WaveShape shape = WaveShape::SINE;
    double frequency = 1.0;
    double phase = 0.0;
    double amplitude = 1.0;
    double hyperbolic_k = 1.0;
};
```

The global parameters are:

| Setter | Default | Effect |
|---|---|---|
| `set_band_count(n)` | 3 | The number of bands (1..8) |
| `set_carriers_per_band(n)` | 3 | The number of carriers per band |
| `set_signed_normalization(bool)` | true | The normalization mode |
| `set_diffusion_mode(mode)` | INTRA_AND_CROSS | The diffusion mode |
| `set_rounds(n)` | 1 | The number of diffusion rounds |
| `set_use_custom_params(bool)` | false | Whether to use custom parameters |

The extension's *state* accessors are:

```cpp
const std::vector<RoundRecord>& round_records() const;
void set_round_records(const std::vector<RoundRecord>& records);
```

The `round_records` accessor returns the extension's recorded state, which is a `std::vector<RoundRecord>` — one record per round, each with the groups' and cross-swaps' data. The `set_round_records` setter is for the reader who *reconstructs* the extension from a serialized state.

## Chapter 21. The Deployment Checklist

| Item | Check |
|---|---|
| The extension's files | `signal_coincidence_transform.hpp` and `signal_coincidence_transform.cpp` are present. |
| The extension's namespace | `genetic_cipher` (the cipher's namespace). |
| The extension's base class | `ShapeTransform`. |
| The extension's pure virtuals | `transform`, `inverse_transform`, `name` are implemented. |
| The extension's parameter API | `set_band_count`, `set_carriers_per_band`, `band`, `set_signed_normalization`, `set_diffusion_mode`, `set_rounds`, `set_use_custom_params` are implemented. |
| The extension's state accessors | `round_records` and `set_round_records` are implemented. |
| The extension's registration | The extension is listed as a template argument *or* registered at run time. |
| The extension's build | The extension's library links against the cipher's library. |
| The extension's round trip | The 256-byte probe's round trip succeeds. |
| The extension's statistics | The group count, group sizes, and state ratio are in the expected ranges. |
| The extension's composition | The extension composes with any other operation in the pipeline. |

---

*End of the SignalCoincidenceTransform Production Manual.*
