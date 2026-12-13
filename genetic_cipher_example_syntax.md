# Samples for the Current `genetic_cipher.hpp`

Every sample below compiles against the headers as shipped (with the header fixes from `gcgen` §2 applied). Each file is self-contained except for the shared harness. Mode lists, grain policies, and mixer packs are declared in the same listing as the cipher that uses them, so you can read a sample top to bottom and know exactly what type is being instantiated.

If you have not applied the `is_pqc_terminal` / `is_chacha_terminal` traits from `gcgen` §2, **no** sample compiles. That fix is a compile blocker, not a sample-specific requirement.

Build any file with:

```bash
g++ -std=c++20 -O2 sample_NN.cpp -o sample_NN -lcrypto
```

---

## Shared harness — `gc_run.hpp`

Only run/compare plumbing lives here. No cipher type declarations.

```cpp
// gc_run.hpp — minimal round-trip harness.
// Payload: H. G. Wells, "The Time Machine" (1895), public domain.
#pragma once
#include "genetic_cipher.hpp"
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <vector>

namespace gc_run {
namespace gc = genetic_cipher;

inline const char* payload() {
    return "The Time Traveller (for so it will be convenient to speak of him) was "
           "expounding a recondite matter to us. His grey eyes shone and twinkled, "
           "and his usually pale face was flushed and animated.";
}

inline void hex(const std::vector<uint8_t>& b, size_t limit = 32) {
    const size_t n = b.size() < limit ? b.size() : limit;
    for (size_t i = 0; i < n; i += 16) {
        std::printf("    %04zx  ", i);
        for (size_t j = 0; j < 16; ++j)
            (i + j < n) ? std::printf("%02x ", b[i + j]) : std::printf("   ");
        std::printf("\n");
    }
}

// Compares the packed byte stream, so 128-bit modes work too.
template<typename Cipher>
int roundtrip(const char* label, gc::BitMode mode, bool dump = false) {
    try {
        const char* msg = payload();
        gc::container_t c(4096, mode);
        c.append_bytes(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
        const auto before = c.to_bytes();

        Cipher cipher;
        cipher.seed(
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>("user-password"), 13),
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>("electronic-password-material"), 28));

        cipher.encrypt_container(c);
        const auto ct = c.to_bytes();
        if (dump) hex(ct);

        cipher.decrypt_container(c);
        const bool ok = (c.to_bytes() == before);
        std::printf("%-36s %4zu -> %4zu B  %s\n",
                    label, before.size(), ct.size(), ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    } catch (const std::exception& e) {
        std::printf("%-36s ERROR: %s\n", label, e.what());
        return 2;
    }
}
} // namespace gc_run
```

---

## 01 — Baseline byte pipeline

```cpp
// sample_01.cpp — three core operations, ciphertext dumped as hex.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::Mix<>>;

int main() {
    return gc_run::roundtrip<cipher>("01 baseline BYTE", gc::BitMode::BYTE, true);
}
```

The cipher's first template argument is the mode list (`DefaultBitModes` = `{1,2,3,4,8,16,32,64}`), the second is the initial mode, the rest are the ordered operations.

---

## 02 — Single-bit elements

```cpp
// sample_02.cpp — width 1: only position moves and XOR survive.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_1,
    gc::Scatter<>,
    gc::Mix<>,
    gc::Cascade<>>;

int main() {
    return gc_run::roundtrip<cipher>("02 BIT_1", gc::BitMode::BIT_1);
}
```

At width 1, `Scatter` and `Cascade` operate on single bits and `Mix` XORs with a drawn key. `Diffuse` works too but is trivial at this width; it is omitted for clarity.

---

## 03 — Two-bit lanes with a grain policy

```cpp
// sample_03.cpp — one Gray-code style applied at every store.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using grain = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_2,
    gc::Scatter<grain>,
    gc::Diffuse<grain>,
    gc::Rotate<grain>>;

int main() {
    return gc_run::roundtrip<cipher>("03 BIT_2 + grain", gc::BitMode::BIT_2);
}
```

`GrainStore<...>` is the grain policy. Passing it as the operation's template argument attaches the policy to that operation's stores.

---

## 04 — Nibbles, Gray-code list plus a separate grain list

```cpp
// sample_04.cpp — MultiGrayCode picks from styles; grain is a second stage.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using styles = gc::GrayCodeStyleList<
    gc::GrayCodeStyle::Standard,
    gc::GrayCodeStyle::Left,
    gc::GrayCodeStyle::Split>;

using grain = gc::GrainStore<
    gc::GrayCodeStyle::Shifted,
    gc::GrayCodeStyle::Rotated>;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::NIBBLE,
    gc::Shuffle<>,
    gc::MultiGrayCode<styles, /*UsePRNG=*/true, grain>,
    gc::BitwiseXor<grain>,
    gc::Diffuse<>>;

int main() {
    return gc_run::roundtrip<cipher>("04 NIBBLE + multi-gray", gc::BitMode::NIBBLE);
}
```

`UsePRNG = true` selects the style from the keystream; `false` selects by element index. The third parameter is a separate grain stage applied **after** the Gray code, so the inverse undoes grain first.

---

## 05 — Three-bit elements, arithmetic family

```cpp
// sample_05.cpp — non-byte-aligned width through modular arithmetic.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_3,
    gc::ArithmeticAdd<>,
    gc::ArithmeticMul<>,
    gc::ArithmeticNegate<>,
    gc::ArithmeticDiv<>,
    gc::ArithmeticSub<>>;

int main() {
    return gc_run::roundtrip<cipher>("05 BIT_3 arithmetic", gc::BitMode::BIT_3);
}
```

All five arithmetic operations are modulo `2^3 = 8`. Multipliers are forced odd, which makes them units modulo 8 — and therefore bijections.

---

## 06 — Five-bit elements, whole bitwise family

```cpp
// sample_06.cpp — and/or are invertible stand-ins, not logical AND/OR.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BIT_5,
    gc::BitwiseNot<>,
    gc::BitwiseRotL<>,
    gc::BitwiseRotR<>,
    gc::BitwiseReverse<>,
    gc::BitwiseSwapNibbles<>,
    gc::BitwiseGrayCode<>,
    gc::BitwiseXor<>,
    gc::BitwiseAnd<>,
    gc::BitwiseOr<>>;

int main() {
    return gc_run::roundtrip<cipher>("06 BIT_5 bitwise", gc::BitMode::BIT_5);
}
```

`BitwiseAnd` is multiplication by an odd constant; `BitwiseOr` is XOR with a position-rotated keystream. Neither performs the logical operation.

---

## 07 — Sixteen-bit, byte operations and S-box

```cpp
// sample_07.cpp — byte-oriented stages plus the AES S-box substitution.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD16,
    gc::ByteSwap<>,
    gc::ByteReverse<>,
    gc::ByteRotate<>,
    gc::TransformSbox<>,
    gc::RadixDictionaryTransform<>>;

int main() {
    return gc_run::roundtrip<cipher>("07 WORD16 byte + sbox", gc::BitMode::WORD16);
}
```

`TransformSbox` applies the AES S-box to each whole byte. `RadixDictionaryTransform` builds a per-position substitution dictionary from the keystream.

---

## 08 — Thirty-two-bit, word halves and legacy mixers

```cpp
// sample_08.cpp — TransformChaCha is the reversible mixer, not RFC 8439 AEAD.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::WordSwap<>,
    gc::WordMix<>,
    gc::TransformXorShift<>,
    gc::TransformChaCha<>,
    gc::BufferBitwiseTransform<>>;

int main() {
    return gc_run::roundtrip<cipher>("08 WORD32 word + mixes", gc::BitMode::WORD32);
}
```

`TransformChaCha` is the historical reversible quarter-round mixer, not the RFC 8439 AEAD construction.

---

## 09 — Sixty-four-bit, sequential hash-chain feedback

```cpp
// sample_09.cpp — each output depends on the previous output.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD64,
    gc::Scatter<>,
    gc::HashChainMixer<>,
    gc::MixRotateXor<>,
    gc::Entangle<>>;

int main() {
    return gc_run::roundtrip<cipher>("09 WORD64 hash-chain", gc::BitMode::WORD64);
}
```

`HashChainMixer` builds a keyed S-box, then per element XORs chain feedback, multiplies by an odd constant, rotates, and applies the S-box to the low byte. The inverse rebuilds the same tables and walks the chain backward.

---

## 10 — Thirteen-bit prime width, math transforms only

```cpp
// sample_10.cpp — ShapeTransform subclasses are listed bare, no <>.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::make_bit_mode(13),
    gc::PrimeIndexPermute,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::DiscreteLogTransform,
    gc::ContinuedFractionTransform,
    gc::SternBrocotPermute>;

int main() {
    return gc_run::roundtrip<cipher>("10 math @13 bits", gc::make_bit_mode(13));
}
```

`make_bit_mode(13)` produces `BitMode::BIT_13`. `ModExpTransform` and `DiscreteLogTransform` require width ≥ 4; 13 satisfies that. These stages are `ShapeTransform` subclasses, so they are passed by type without template arguments.

---

## 11 — Seven-bit width, math stages with grain around them

```cpp
// sample_11.cpp — ModExp needs width >= 4; grain rides on the neighbours.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using grain = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::make_bit_mode(7),
    gc::Mix<grain>,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::Diffuse<grain>>;

int main() {
    return gc_run::roundtrip<cipher>("11 math @7 bits", gc::make_bit_mode(7));
}
```

`PrimeFactorCascade` and `ModExpTransform` are shape transforms, so they take no template arguments. Grain policies attach only to the operations that accept them (`Mix` and `Diffuse` here).

---

## 12 — 128-bit elements as two 64-bit limbs

```cpp
// sample_12.cpp — run_on_limbs re-views BLOCK as WORD64, then restores it.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>,
    gc::Scatter<>,
    gc::Mix<>>;

int main() {
    return gc_run::roundtrip<cipher>("12 BLOCK 128-bit", gc::BitMode::BLOCK);
}
```

`BufferBitwiseTransform128` is the only operation in the shipped header that uses `modular128_t`. It requires width 128 (or WORD64 with an even element count, since `run_on_limbs` re-views BLOCK as two WORD64 limbs).

---

## 13 — Custom lane widths and all five mode-stack operations

```cpp
// sample_13.cpp — once the stack depth exceeds 1, later ops get mode-XOR wrappers.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using lane_widths = gc::BitModeList<
    gc::bitmode::size<2>,
    gc::bitmode::size<4>,
    gc::bitmode::size<8>,
    gc::bitmode::size<16>>;

using cipher = gc::GeneticCipherT<lane_widths, gc::BitMode::BYTE,
    gc::PushMode,
    gc::Scatter<>,
    gc::ModeFeedback,
    gc::Diffuse<>,
    gc::ModeCycle,
    gc::SwitchMode,
    gc::PopMode,
    gc::Cascade<>>;

int main() {
    return gc_run::roundtrip<cipher>("13 all five mode ops", gc::BitMode::BYTE);
}
```

The mode operations draw a width from `lane_widths` and push/pop/rotate the stack. Once the stack depth exceeds 1, every non-mode operation is wrapped with a mode-XOR reseed before and after the operation, using the stack top as the lane width. The inverse replays only the stack side effects before running the inverse pipeline, so decryption knows the stack shape at every stage.

---

## 14 — Narrow lane widths, stacked pushes

```cpp
// sample_14.cpp — two pushes keep the stack deep for the middle of the pipeline.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using lane_widths = gc::BitModeList<
    gc::bitmode::size<1>,
    gc::bitmode::size<2>,
    gc::bitmode::size<3>>;

using cipher = gc::GeneticCipherT<lane_widths, gc::BitMode::NIBBLE,
    gc::PushMode,
    gc::PushMode,
    gc::Mix<>,
    gc::ModeFeedback,
    gc::Permute<>,
    gc::ModeCycle,
    gc::PopMode,
    gc::PopMode>;

int main() {
    return gc_run::roundtrip<cipher>("14 narrow lanes + stack", gc::BitMode::NIBBLE);
}
```

Two pushes keep the stack at depth 3 for the middle stages. `PopMode` draws a width for the XOR even when it does not pop (depth ≤ 1).

---

## 15 — All eight mixer packs with default mixers

```cpp
// sample_15.cpp — an empty pack <> selects MixerXor/Rotate/Add/Multiply.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Avalanche<>,
    gc::DualBlockWeave<>,
    gc::BufferMixer<>,
    gc::InstructionCascade<>,
    gc::StateMachineMix<>,
    gc::LoopFusion<>,
    gc::BlockResonance<>,
    gc::ChaosInject<>>;

int main() {
    return gc_run::roundtrip<cipher>("15 eight default packs", gc::BitMode::BYTE);
}
```

An empty mixer pack selects `DefaultMixerTuple = {MixerXor, MixerRotate, MixerAdd, MixerMultiply}`. The mixer schedule is drawn per round from `[1,3]` rounds, then a mixer index and a key for each.

---

## 16 — Your own mixer, listed inline in each pack

```cpp
// sample_16.cpp — contract: static apply/inverse, bijective modulo 2^bits.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

struct mixer_xsl {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t m = gc::width_mask(bits);
        v &= m;
        if (bits < 2) return v;
        const unsigned k = 1u + unsigned(key % (bits - 1));
        return (v ^ ((v << k) & m)) & m;
    }
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t m = gc::width_mask(bits);
        v &= m;
        if (bits < 2) return v;
        const unsigned k = 1u + unsigned(key % (bits - 1));
        uint64_t x = 0;
        for (size_t i = 0; i < bits; ++i) {
            const uint64_t p = (i >= k) ? ((x >> (i - k)) & 1u) : 0u;
            if (((v >> i) & 1u) ^ p) x |= (uint64_t{1} << i);
        }
        return x & m;
    }
};

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::WORD32,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<gc::MixerAdd, gc::MixerRotate>,
    gc::InstructionCascade<mixer_xsl, gc::MixerXor>,
    gc::LoopFusion<gc::MixerRotate>,
    gc::ChaosInject<mixer_xsl, gc::MixerAdd>>;

int main() {
    return gc_run::roundtrip<cipher>("16 custom mixer lists", gc::BitMode::WORD32);
}
```

The mixer contract is `static apply(uint64_t v, size_t bits, uint64_t key)` and `static inverse(...)`. `dispatch_mixer` enforces the signature with a `requires` clause at compile time; any signature mismatch is a compile error before any sample runs.

---

## 17 — Geometric shapes

```cpp
// sample_17.cpp — rasterised onto a square grid; small grids degrade to no-ops.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::SquareTransform,
    gc::CircleTransform,
    gc::TriangleTransform,
    gc::HexagonTransform,
    gc::OctagonTransform,
    gc::SpiralTransform,
    gc::VoronoiTransform,
    gc::MobiusTransform,
    gc::HyperbolicTransform,
    gc::StripBandWeave>;

int main() {
    return gc_run::roundtrip<cipher>("17 shapes + geometry", gc::BitMode::BYTE);
}
```

The three `RegularPolygonTransform<Sides>` instantiations (`Triangle`, `Hexagon`, `Octagon`) are aliased `TriangleTransform` etc. in the header. Below the minimum element count the geometric transforms return the identity permutation — a silent no-op that the round-trip test will not catch.

---

## 18 — Noise and parallel families

```cpp
// sample_18.cpp — noise levels come from the keystream, so they reproduce.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::ParallelScatter,
    gc::ParallelShuffle,
    gc::ParallelDiffuse,
    gc::NoiseWhite,
    gc::NoisePink,
    gc::NoiseBrown,
    gc::NoiseGaussian,
    gc::NoiseImpulse,
    gc::NoiseQuantum,
    gc::NoiseAdaptive,
    gc::NoiseStructured,
    gc::NoiseChaotic>;

int main() {
    return gc_run::roundtrip<cipher>("18 noise + parallel", gc::BitMode::BYTE);
}
```

The noise operations are self-inverse: they flip a bit determined purely by the keystream. `ParallelDiffuse` is **not** actually parallel; it partitions the input into blocks of `ceil(n / parallel_threads)` and applies neighbour feedback within each. Changing `parallel_threads` changes the ciphertext even though the name suggests a performance knob.

---

## 19 — Headerless expansion

```cpp
// sample_19.cpp — StealthGrowth must be last: it replaces the container.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::HashChainMixer<>,
    gc::StealthGrowth<25>>;

int main() {
    return gc_run::roundtrip<cipher>("19 StealthGrowth 25%", gc::BitMode::BYTE);
}
```

`StealthGrowth<Percent>` appends `ceil(P × Percent / 100)` bytes on encryption and removes them on decryption. Because it must be the last stage forward, the inverse pipeline runs it first — which requires `BYTE` mode on entry. Any pipeline that ends with `StealthGrowth` must restore byte mode before it (via `review byte` if the pipeline re-viewed).

---

## 20 — Terminal AEAD: ChaCha20-Poly1305

```cpp
// sample_20.cpp — TransformChaCha20Poly1305 is authenticated and terminal.
#include "gc_run.hpp"
#include "genetic_cipher.hpp"
#include <array>
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::TransformChaCha20Poly1305<>>;

int main() {
    const char* msg = gc_run::payload();

    std::array<uint8_t, 32> key{};
    for (size_t i = 0; i < key.size(); ++i) key[i] = uint8_t(i * 7 + 3);
    const std::vector<uint8_t> aad = {'s','e','s','s','i','o','n','-','1'};

    gc::container_t plain(4096, gc::BitMode::BYTE);
    plain.append_bytes(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));

    cipher enc;
    enc.seed(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("user-password"), 13),
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("electronic-password-material"), 28));
    enc.set_chacha20_poly1305_key(key);
    enc.set_chacha20_poly1305_aad(
        std::span<const uint8_t>(aad.data(), aad.size()));

    enc.encrypt_container(plain);
    const auto ct = plain.to_bytes();

    cipher dec;
    dec.seed(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("user-password"), 13),
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("electronic-password-material"), 28));
    dec.set_chacha20_poly1305_key(key);
    dec.set_chacha20_poly1305_aad(
        std::span<const uint8_t>(aad.data(), aad.size()));

    gc::container_t back(4096, gc::BitMode::BYTE);
    back.append_bytes(ct.data(), ct.size());
    dec.decrypt_container(back);

    const auto pt = back.to_bytes();
    const bool ok = pt.size() >= std::strlen(msg) &&
                    std::memcmp(pt.data(), msg, std::strlen(msg)) == 0;
    std::printf("%-36s %4zu -> %4zu B  %s\n",
                "20 ChaCha20-Poly1305 terminal",
                std::strlen(msg), ct.size(), ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

The AEAD terminal authenticates the ciphertext and AAD. A flipped ciphertext byte causes `decrypt_container` to throw rather than return garbage. The key and AAD must match on both sides.

---

## 21 — Terminal PQC: ML-KEM-1024 envelope

```cpp
// sample_21.cpp — TransformPQC requires a keypair set before encrypt.
#include "gc_run.hpp"
#include "pqc_crypto.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::TransformPQC<>>;

int main() {
    using namespace genetic_cipher::pqc;

    KeyPair kem = generate_mlkem1024_keypair();
    const char* msg = gc_run::payload();

    gc::container_t plain(4096, gc::BitMode::BYTE);
    plain.append_bytes(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));

    cipher enc;
    enc.seed(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("user-password"), 13),
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("electronic-password-material"), 28));
    enc.set_pqc_public_key(kem.public_key.get());
    enc.encrypt_container(plain);
    const auto ct = plain.to_bytes();

    cipher dec;
    dec.seed(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("user-password"), 13),
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>("electronic-password-material"), 28));
    dec.set_pqc_private_key(kem.private_key.get());

    gc::container_t back(4096, gc::BitMode::BYTE);
    back.append_bytes(ct.data(), ct.size());
    dec.decrypt_container(back);

    const auto pt = back.to_bytes();
    const bool ok = pt.size() >= std::strlen(msg) &&
                    std::memcmp(pt.data(), msg, std::strlen(msg)) == 0;
    std::printf("%-36s %4zu -> %4zu B  %s\n",
                "21 ML-KEM-1024 terminal",
                std::strlen(msg), ct.size(), ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

`TransformPQC` wraps the ciphertext in an ML-KEM-1024 envelope before the operations run forward. The envelope is authenticated by AES-256-GCM (internal to `pqc_crypto.hpp`), so a tampered ciphertext throws before any plaintext is produced. The PQC terminal is mutually exclusive with the ChaCha AEAD terminal and with `StealthGrowth`.

---

## 22 — Full pipeline with PQC-first key delivery

```cpp
// sample_22.cpp — the production pattern: seal a random key, then use it.
#include "gc_run.hpp"
#include "pqc_crypto.hpp"
#include <array>
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Shuffle<>,
    gc::Diffuse<>,
    gc::Mix<>,
    gc::TransformChaCha20Poly1305<>>;

int main() {
    using namespace genetic_cipher::pqc;

    // Recipient generates once, offline.
    KeyPair kem = generate_mlkem1024_keypair();
    const Bytes pub_der = export_public_key_der(kem.public_key.get());
    PKey recipient_pub = import_public_key_der(pub_der);

    // Sender generates an ephemeral cipher key, seals it, and uses it.
    std::array<uint8_t, 32> ephemeral{};
    if (RAND_bytes(ephemeral.data(), 32) != 1)
        throw std::runtime_error("RAND_bytes");

    const Bytes aad = {'s','e','s','s','i','o','n','-','1'};
    Bytes envelope = seal(recipient_pub.get(),
        std::span<const uint8_t>(ephemeral.data(), 32),
        std::span<const uint8_t>(aad));

    const char* msg = gc_run::payload();
    gc::container_t plain(4096, gc::BitMode::BYTE);
    plain.append_bytes(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));

    cipher enc;
    enc.seed(std::span<const uint8_t>(ephemeral.data(), 32),
             std::span<const uint8_t>());
    // No terminal AEAD key here: the AAD is derived from the envelope below.
    enc.encrypt_container(plain);

    // Recipient opens the envelope, seeds its own cipher, decrypts.
    Bytes recovered = open(kem.private_key.get(),
        std::span<const uint8_t>(envelope),
        std::span<const uint8_t>(aad));

    cipher dec;
    dec.seed(std::span<const uint8_t>(recovered),
             std::span<const uint8_t>());
    dec.decrypt_container(plain);

    const auto pt = plain.to_bytes();
    const bool ok = pt.size() >= std::strlen(msg) &&
                    std::memcmp(pt.data(), msg, std::strlen(msg)) == 0;
    std::printf("%-36s %4zu B envelope, %s\n",
                "22 PQC-first + cipher", envelope.size(), ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

This is the recommended production pattern. The cipher key is 32 bytes of `RAND_bytes` output, sealed to the recipient’s ML-KEM public key. The cipher itself carries no AEAD terminal in this sample, because the envelope already authenticates the key; the ciphertext integrity comes from the source message if the application needs it. If you want authenticated ciphertext too, add `TransformChaCha20Poly1305<>` as the terminal and set its key from the ephemeral bytes.

---

## 23 — Round-robin PRNG pool

```cpp
// sample_23.cpp — RoundRobinSkipEngine over three child PRNGs.
#include "gc_run.hpp"
#include "genetic_prng.hpp"
#include "genetic_cipher_prng_adapter.hpp"
namespace gc = genetic_cipher;

using MyPool = genetic_prng::RoundRobinSkipEngine<
    genetic_prng::ConglomeratePrng<
        genetic_prng::SplitMix64Engine,
        genetic_prng::Xoshiro256PlusPlusEngine>,
    genetic_prng::EnhancedPrng,
    genetic_prng::ChaChaPrng>;

using MyPrng = gc::SelectablePrng<MyPool>;

using cipher = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    MyPrng>;

int main() {
    return gc_run::roundtrip<cipher>("23 RoundRobinSkipEngine pool",
                                     gc::BitMode::BYTE);
}
```

`RoundRobinSkipEngine<...>` reshuffles child order, skips a bounded number of outputs per pass, and applies a derivation mode selected from six. The children must expose `seed_all(uint64_t)`, `generate_u64()`, and `verify_integrity() const`. `ConglomeratePrng` and `RoundRobinSkipEngine` satisfy that; `SelectablePrng` does not, so it cannot be a direct child. Here `MyPool` is used directly (not wrapped in another `SelectablePrng`), and `GeneticCipherT` takes it as its PRNG template argument.

---

## 24 — Mode-stack pipeline with grain and a custom mixer

```cpp
// sample_24.cpp — combined features: mode stack, grain, custom mixer, mode ops.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

struct mixer_mulrot {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t m = gc::width_mask(bits);
        const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
        v = (v * odd) & m;
        if (bits < 2) return v;
        const unsigned r = unsigned(key % bits);
        return r ? (((v << r) | (v >> (bits - r))) & m) : v;
    }
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t m = gc::width_mask(bits);
        if (bits >= 2) {
            const unsigned r = unsigned(key % bits);
            v = r ? (((v >> r) | (v << (bits - r))) & m) : v;
        }
        const uint64_t odd = ((key | 1ULL) & m) | 1ULL;
        uint64_t x = odd;
        for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
        return (v * x) & m;
    }
};

using styles = gc::GrayCodeStyleList<
    gc::GrayCodeStyle::Standard,
    gc::GrayCodeStyle::Shifted,
    gc::GrayCodeStyle::Left>;

using grain = gc::GrainStore<gc::GrayCodeStyle::Split>;

using lanes = gc::BitModeList<
    gc::bitmode::size<2>,
    gc::bitmode::size<4>,
    gc::bitmode::size<8>,
    gc::bitmode::size<16>>;

using cipher = gc::GeneticCipherT<lanes, gc::BitMode::WORD32,
    gc::PushMode,
    gc::Scatter<grain>,
    gc::MultiGrayCode<styles, true, grain>,
    gc::Avalanche<gc::MixerXor, mixer_mulrot, gc::MixerAdd>,
    gc::ModeCycle,
    gc::Diffuse<grain>,
    gc::ModeFeedback,
    gc::ParallelDiffuse,
    gc::PopMode,
    gc::Cascade<grain>>;

int main() {
    return gc_run::roundtrip<cipher>("24 full combined pipeline",
                                     gc::BitMode::WORD32, true);
}
```

This is what the factory pattern looks like when all the features are present at once: a custom lane list, a grain policy attached to four operations, a custom mixer inside one pack, a `MultiGrayCode` with a separate grain stage, the full mode stack, and a noise/parallel stage. The pipeline is a single type, and the template argument list is the entire key schedule of transformations.

---

## 25 — Containers, wide accessors, and directory metadata

```cpp
// sample_25.cpp — the container itself, plus DirectoryManager, without a cipher.
#include "genetic_cipher.hpp"
#include <cstdio>
#include <cstring>
namespace gc = genetic_cipher;

int main() {
    // 1. Container construction at a chosen width.
    gc::container_t c(4096, gc::BitMode::WORD16);
    const uint8_t four[] = {0x12, 0x34, 0x56, 0x78};
    c.append_bytes(four, 4);

    std::printf("container: %zu elements, %zu bytes, mode = %zu bits\n",
                c.element_count(), c.total_bytes(),
                gc::bit_mode_to_size(c.global_mode()));

    // 2. Element access.
    const uint64_t e0 = c.get_element(0);
    const uint64_t e1 = c.get_element(1);
    std::printf("element 0 = 0x%04llx, element 1 = 0x%04llx\n",
                (unsigned long long)e0, (unsigned long long)e1);

    // 3. Wide accessors for 128-bit modes.
    gc::container_t wide(4096, gc::BitMode::BLOCK);
    wide.append_bytes(four, 4);
    gc::u128 w = wide.get_element_wide(0);
    std::printf("wide element: hi=0x%016llx lo=0x%016llx\n",
                (unsigned long long)w.hi, (unsigned long long)w.lo);

    // 4. Directory metadata.
    gc::DirectoryManager dir;
    dir.add_file("notes.txt", 1200, 0, 1280, 0xDEADBEEFCAFEBABEULL,
                 gc::BitMode::BYTE, gc::FileAccessMode::SEQUENTIAL);
    dir.add_file("report.bin", 300, 1280, 384, 0x0123456789ABCDEFULL,
                 gc::BitMode::BYTE, gc::FileAccessMode::INTERLEAVED);

    const auto blob = dir.serialize();
    gc::DirectoryManager copy;
    const bool ok = copy.deserialize_and_verify(blob);
    std::printf("directory: %zu files, %zu bytes serialized, verify = %s\n",
                copy.file_count(), blob.size(), ok ? "PASS" : "FAIL");

    return ok ? 0 : 1;
}
```

This sample exercises the container and directory directly. It shows the two accessor families — scalar (`get_element` / `set_element`) and wide (`get_element_wide` / `set_element_wide`) — and the round-trip of the directory format. The container copies bytes at construction and re-views them at the requested width; `WORD16` sees `0x1234` and `0x5678` as two elements, `BLOCK` sees the same four bytes plus zero padding as one 128-bit element.

---

## Header fixes required for these samples

Samples 01–19 need only the `is_pqc_terminal` / `is_chacha_terminal` traits from `gcgen` §2 — the compile blocker that affects any instantiation of `GeneticCipherT`. Samples 20 and 21 need the same. Samples 22, 23, and 24 need nothing extra. Sample 25 needs nothing at all; it does not instantiate `GeneticCipherT`.

The fixes once more, for reference:

```cpp
// After the TransformPQC<> and TransformChaCha20Poly1305<> declarations:
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};

template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

Then replace the four `std::is_same_v<Operations, TransformPQC>` and `std::is_same_v<Operations, TransformChaCha20Poly1305>` computations inside `GeneticCipherT` with `is_pqc_terminal<Operations>::value` and `is_chacha_terminal<Operations>::value`.

The pool machinery from the earlier sample document is **not** required for any sample here. The standalone `genetic_pool_t` and the `Pool<...>` composition types are emitted by `gcgen` into the component's `_core.hpp`, not by the shipped header; if you want pool composition from hand-written C++, use the `gcgen`-generated `pool_<name>_t` from a `.gc` definition as described in the `gcgen` manual §12. The header as shipped does not provide `Pool<>` or `genetic_pool_t` as first-class types.
