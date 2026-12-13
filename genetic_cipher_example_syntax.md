Samples first, header changes after. Every list — mode widths, Gray-code styles, grain policies, mixer packs — is declared in the same listing as the cipher that uses it.

**Samples 01–19 run against your v6.3 as-is** (after Change 1 below, which is a compile blocker). **Samples 20–22 need the pool patch**, given in the second half.

---

## Shared harness — `gc_run.hpp`

Only the run/compare plumbing lives here. No lists.

```cpp
// gc_run.hpp — minimal round-trip harness.
// Payload: H. G. Wells, "The Time Machine" (1895), public domain.
#pragma once
#include "genetic_cipher.hpp"
#include <cstdio>
#include <cstring>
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
        cipher.set_password("user-password");
        cipher.set_electronic_password("electronic-password-material");

        cipher.encrypt_container(c);
        const auto ct = c.to_bytes();
        if (dump) hex(ct);

        cipher.decrypt_container(c);
        const bool ok = (c.to_bytes() == before);
        std::printf("%-34s %4zu -> %4zu B  %s\n",
                    label, before.size(), ct.size(), ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    } catch (const std::exception& e) {
        std::printf("%-34s ERROR: %s\n", label, e.what());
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

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::Diffuse<>,
    gc::Mix<>>;

int main() {
    return gc_run::roundtrip<cipher>("01 baseline BYTE", gc::BitMode::BYTE, true);
}
```

## 02 — Single-bit elements

```cpp
// sample_02.cpp — width 1: only position moves and XOR survive.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BIT_1,
    gc::Scatter<>,
    gc::Mix<>,
    gc::Cascade<>>;

int main() {
    return gc_run::roundtrip<cipher>("02 BIT_1", gc::BitMode::BIT_1);
}
```

## 03 — Two-bit lanes with a grain policy

```cpp
// sample_03.cpp — one Gray-code style applied at every store.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using grain = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using cipher = gc::GeneticCipher<gc::BitMode::BIT_2,
    gc::Scatter<grain>,
    gc::Diffuse<grain>,
    gc::Rotate<grain>>;

int main() {
    return gc_run::roundtrip<cipher>("03 BIT_2 + grain", gc::BitMode::BIT_2);
}
```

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

using cipher = gc::GeneticCipher<gc::BitMode::NIBBLE,
    gc::Shuffle<>,
    gc::MultiGrayCode<styles, /*UsePRNG=*/true, grain>,
    gc::BitwiseXor<grain>,
    gc::Diffuse<>>;

int main() {
    return gc_run::roundtrip<cipher>("04 NIBBLE + multi-gray", gc::BitMode::NIBBLE);
}
```

## 05 — Three-bit elements, arithmetic family

```cpp
// sample_05.cpp — non-byte-aligned width through modular arithmetic.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BIT_3,
    gc::ArithmeticAdd<>,
    gc::ArithmeticMul<>,
    gc::ArithmeticNegate<>,
    gc::ArithmeticDiv<>,
    gc::ArithmeticSub<>>;

int main() {
    return gc_run::roundtrip<cipher>("05 BIT_3 arithmetic", gc::BitMode::BIT_3);
}
```

## 06 — Five-bit elements, whole bitwise family

```cpp
// sample_06.cpp — AND/OR are invertible stand-ins, not logical AND/OR.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BIT_5,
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

## 07 — Sixteen-bit, byte operations and S-box

```cpp
// sample_07.cpp — byte-oriented stages plus the AES S-box substitution.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::WORD16,
    gc::ByteSwap<>,
    gc::ByteReverse<>,
    gc::ByteRotate<>,
    gc::TransformSbox<>,
    gc::RadixDictionaryTransform<>>;

int main() {
    return gc_run::roundtrip<cipher>("07 WORD16 byte + sbox", gc::BitMode::WORD16);
}
```

## 08 — Thirty-two-bit, word halves and legacy mixers

```cpp
// sample_08.cpp — TransformChaCha is the reversible mixer, not RFC 8439 AEAD.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::WORD32,
    gc::WordSwap<>,
    gc::WordMix<>,
    gc::TransformXorShift<>,
    gc::TransformChaCha<>,
    gc::BufferBitwiseTransform<>>;

int main() {
    return gc_run::roundtrip<cipher>("08 WORD32 word + mixes", gc::BitMode::WORD32);
}
```

## 09 — Sixty-four-bit, sequential hash-chain feedback

```cpp
// sample_09.cpp — each output depends on the previous output.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::WORD64,
    gc::Scatter<>,
    gc::HashChainMixer<>,
    gc::MixRotateXor<>,
    gc::Entangle<>>;

int main() {
    return gc_run::roundtrip<cipher>("09 WORD64 hash-chain", gc::BitMode::WORD64);
}
```

## 10 — Thirteen-bit prime width, math transforms only

```cpp
// sample_10.cpp — ShapeTransform subclasses are listed bare, no <>.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::make_bit_mode(13),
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

## 11 — Seven-bit width, math stages with grain around them

```cpp
// sample_11.cpp — ModExp needs width >= 4; grain rides on the neighbours.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using grain = gc::GrainStore<gc::GrayCodeStyle::Rotated>;

using cipher = gc::GeneticCipher<gc::make_bit_mode(7),
    gc::Mix<grain>,
    gc::PrimeFactorCascade,
    gc::ModExpTransform,
    gc::Diffuse<grain>>;

int main() {
    return gc_run::roundtrip<cipher>("11 math @7 bits", gc::make_bit_mode(7));
}
```

## 12 — 128-bit elements as two 64-bit limbs

```cpp
// sample_12.cpp — run_on_limbs re-views BLOCK as WORD64, then restores it.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>,
    gc::Scatter<>,
    gc::Mix<>>;

int main() {
    return gc_run::roundtrip<cipher>("12 BLOCK 128-bit", gc::BitMode::BLOCK);
}
```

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

## 15 — All eight mixer packs with default mixers

```cpp
// sample_15.cpp — an empty pack <> selects MixerXor/Rotate/Add/Multiply.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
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

using cipher = gc::GeneticCipher<gc::BitMode::WORD32,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<gc::MixerAdd, gc::MixerRotate>,
    gc::InstructionCascade<mixer_xsl, gc::MixerXor>,
    gc::LoopFusion<gc::MixerRotate>,
    gc::ChaosInject<mixer_xsl, gc::MixerAdd>>;

int main() {
    return gc_run::roundtrip<cipher>("16 custom mixer lists", gc::BitMode::WORD32);
}
```

## 17 — Geometric shapes

```cpp
// sample_17.cpp — rasterised onto a square grid; small grids degrade to no-ops.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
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

## 18 — Noise and parallel families

```cpp
// sample_18.cpp — noise levels come from the keystream, so they reproduce.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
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

## 19 — Headerless expansion

```cpp
// sample_19.cpp — StealthGrowth must be last: it replaces the container.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>,
    gc::HashChainMixer<>,
    gc::StealthGrowth<25>>;

int main() {
    return gc_run::roundtrip<cipher>("19 StealthGrowth 25%", gc::BitMode::BYTE);
}
```

---

## 20 — Standalone pool *(needs the patch below)*

```cpp
// sample_20.cpp — PRNG picks a member and a run length; the schedule is recorded.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using member_a = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Mix<>>;
using member_b = gc::GeneticCipher<gc::BitMode::BYTE, gc::Permute<>, gc::Cascade<>>;
using member_c = gc::GeneticCipher<gc::BitMode::BYTE, gc::Rotate<>, gc::TransformXorShift<>>;

using pool = gc::genetic_pool_t<
    gc::pool_member_t<member_a>,
    gc::pool_member_t<member_b>,
    gc::pool_member_t<member_c>>;

int main() {
    const char* msg = gc_run::payload();
    gc::container_t plain(4096, gc::BitMode::BYTE);
    plain.append_bytes(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
    const auto before = plain.to_bytes();

    pool p(0xA5A5A5A5A5A5A5A5ULL);
    p.run_range(2, 6).passwords("user-password", "electronic-password-material");

    p.load(plain);
    p.encrypt(24);
    auto ct = p.extract();

    p.load(ct);            // reseeds selection, KEEPS the recorded schedule
    p.decrypt(24);

    const bool ok = (p.extract().to_bytes() == before);
    std::printf("%-34s %4zu -> %4zu B  %s\n", "20 standalone pool",
                before.size(), ct.total_bytes(), ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

## 21 — Contiguous ciphers become a pool automatically

```cpp
// sample_21.cpp — the three inner ciphers collapse into ONE stage.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using inner_a = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Mix<>>;
using inner_b = gc::GeneticCipher<gc::BitMode::BYTE, gc::Permute<>, gc::Cascade<>>;
using inner_c = gc::GeneticCipher<gc::BitMode::BYTE, gc::Rotate<>, gc::TransformXorShift<>>;

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Shuffle<>,
    inner_a, inner_b, inner_c,     // -> Pool<inner_a, inner_b, inner_c>
    gc::Diffuse<>>;                // 3 stages, not 6

int main() {
    std::printf("stages = %zu\n", cipher::stage_group_count);
    return gc_run::roundtrip<cipher>("21 auto-grouped run", gc::BitMode::BYTE);
}
```

## 22 — Explicit `Pool` as a barrier, and a nested pool

```cpp
// sample_22.cpp — an explicit Pool never merges with its neighbours.
#include "gc_run.hpp"
namespace gc = genetic_cipher;

using inner_a = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Mix<>>;
using inner_b = gc::GeneticCipher<gc::BitMode::BYTE, gc::Permute<>, gc::Cascade<>>;
using inner_c = gc::GeneticCipher<gc::BitMode::BYTE, gc::Rotate<>, gc::HashChainMixer<>>;

using grain = gc::GrainStore<gc::GrayCodeStyle::Standard>;

using cipher = gc::GeneticCipher<gc::BitMode::NIBBLE,
    gc::Scatter<grain>,
    gc::Pool<inner_a, inner_b>,            // explicit group
    gc::BitwiseGrayCode<>,
    gc::Pool<gc::Pool<inner_a, inner_c>, inner_b>,   // nested pool
    gc::Diffuse<grain>>;

int main() {
    std::printf("stages = %zu\n", cipher::stage_group_count);
    return gc_run::roundtrip<cipher>("22 explicit + nested Pool", gc::BitMode::NIBBLE);
}
```

Build any of them: `g++ -std=c++20 -O2 sample_NN.cpp -o sample_NN -lcrypto`

---

# Changes to `genetic_cipher.hpp`

Change 1 is required for **every** sample. Changes 2–8 are required only for samples 20–22.

### Change 1 — terminal-stage traits *(compile blocker)*

`TransformPQC` is a class template, so `std::is_same_v<Operations, TransformPQC>` passes a template-name where a type is required — ill-formed on any instantiation. Insert after the `TransformChaCha20Poly1305` declaration:

```cpp
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};
template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

Then in `GeneticCipherT`, replace all four computations:

```cpp
static constexpr size_t pqc_transform_count =
    (size_t{0} + ... + (is_pqc_terminal<Operations>::value ? 1 : 0));
static constexpr bool pqc_transform_is_last = [] {
    if constexpr (sizeof...(Operations) == 0) return false;
    else return is_pqc_terminal<std::tuple_element_t<
        sizeof...(Operations) - 1, std::tuple<Operations...>>>::value;
}();
static constexpr size_t chacha_aead_count =
    (size_t{0} + ... + (is_chacha_terminal<Operations>::value ? 1 : 0));
static constexpr bool chacha_aead_is_last = [] {
    if constexpr (sizeof...(Operations) == 0) return false;
    else return is_chacha_terminal<std::tuple_element_t<
        sizeof...(Operations) - 1, std::tuple<Operations...>>>::value;
}();
```

### Change 2 — forward declaration

Insert after `using DefaultBitModes = ...;`

```cpp
template<typename ModeList, BitMode InitialMode, typename... Operations>
class GeneticCipherT;
```

### Change 3 — pool machinery

Insert immediately before `GeneticCipherT`'s definition (after `FileChunk`).

```cpp
template<typename T> struct is_genetic_cipher : std::false_type {};
template<typename M, BitMode B, typename... O>
struct is_genetic_cipher<GeneticCipherT<M, B, O...>> : std::true_type {};

template<typename... Ciphers> struct Pool;

template<typename T> struct is_pool : std::false_type {};
template<typename... C> struct is_pool<Pool<C...>> : std::true_type {};

template<typename T> struct is_pool_member
    : std::bool_constant<is_genetic_cipher<T>::value || is_pool<T>::value> {};

template<typename... Ciphers>
struct Pool {
    static_assert(sizeof...(Ciphers) > 0, "Pool needs at least one member");
    static_assert((is_pool_member<Ciphers>::value && ...),
                  "Pool members must be GeneticCipher instantiations or nested Pools");
    static constexpr size_t count = sizeof...(Ciphers);
    using members = std::tuple<Ciphers...>;
};

// A run of ONE collapses to the bare cipher; an explicit Pool is a barrier.
template<typename Tuple, typename T> struct tuple_push;
template<typename... A, typename T> struct tuple_push<std::tuple<A...>, T> {
    using type = std::tuple<A..., T>;
};

template<typename Run> struct flush_run;
template<> struct flush_run<std::tuple<>> { using type = void; };
template<typename A> struct flush_run<std::tuple<A>> { using type = A; };
template<typename A, typename B, typename... R>
struct flush_run<std::tuple<A, B, R...>> { using type = Pool<A, B, R...>; };

template<typename Done, typename Run, typename... Rest> struct partition_impl;

template<bool Extend, typename Done, typename Run, typename H, typename... T>
struct partition_step;

template<typename Done, typename Run, typename H, typename... T>
struct partition_step<true, Done, Run, H, T...> {
    using type = typename partition_impl<
        Done, typename tuple_push<Run, H>::type, T...>::type;
};
template<typename Done, typename Run, typename H, typename... T>
struct partition_step<false, Done, Run, H, T...> {
    using flushed = typename flush_run<Run>::type;
    using done2 = std::conditional_t<std::is_void_v<flushed>, Done,
                                     typename tuple_push<Done, flushed>::type>;
    using type = typename partition_impl<
        typename tuple_push<done2, H>::type, std::tuple<>, T...>::type;
};
template<typename Done, typename Run>
struct partition_impl<Done, Run> {
    using flushed = typename flush_run<Run>::type;
    using type = std::conditional_t<std::is_void_v<flushed>, Done,
                                    typename tuple_push<Done, flushed>::type>;
};
template<typename Done, typename Run, typename H, typename... T>
struct partition_impl<Done, Run, H, T...> {
    using type = typename partition_step<
        is_genetic_cipher<H>::value, Done, Run, H, T...>::type;
};

template<typename... Ops>
using partition_stages_t =
    typename partition_impl<std::tuple<>, std::tuple<>, Ops...>::type;

template<typename T> struct has_terminal_stage
    : std::bool_constant<is_pqc_terminal<T>::value || is_chacha_terminal<T>::value> {};
template<typename M, BitMode B, typename... O>
struct has_terminal_stage<GeneticCipherT<M, B, O...>>
    : std::bool_constant<(has_terminal_stage<O>::value || ...)> {};
template<typename... C> struct has_terminal_stage<Pool<C...>>
    : std::bool_constant<(has_terminal_stage<C>::value || ...)> {};

template<typename... O> struct nested_terminal_ok {
    static constexpr bool value =
        !(((is_genetic_cipher<O>::value || is_pool<O>::value) &&
           has_terminal_stage<O>::value) || ...);
};
```

### Change 4 — class head

Add after the existing `static_assert`s:

```cpp
static_assert(nested_terminal_ok<Operations...>::value,
              "Terminal AEAD/PQC stages are not allowed inside nested ciphers or Pools");

using stage_groups = partition_stages_t<Operations...>;
static constexpr size_t stage_count = std::tuple_size_v<stage_groups>;
static constexpr size_t kMaxNestDepth = 4;
uint64_t m_pipeline_salt = 0;
size_t   m_nest_depth    = 0;
```

Change `m_mode_history` to size by stages, and make `op_token` a const member:

```cpp
std::array<std::vector<BitMode>, stage_count + 1> m_mode_history;

uint64_t op_token(size_t index) const {
    return 0x9E3779B97F4A7C15ULL * (static_cast<uint64_t>(index) + 1) ^ m_pipeline_salt;
}
```

Add to the `public:` section:

```cpp
void set_pipeline_salt(uint64_t s) { m_pipeline_salt = s; }
void set_nest_depth(size_t d)      { m_nest_depth = d; }
using mode_list = ModeList;
static constexpr BitMode initial_mode = InitialMode;
static constexpr size_t stage_group_count = stage_count;
```

### Change 5 — nested execution

```cpp
template<typename Nested>
void run_nested_cipher(container_t& data, bool inverse, uint64_t salt) {
    if (m_nest_depth + 1 > kMaxNestDepth)
        throw std::logic_error("genetic_cipher: nesting depth limit exceeded");
    Nested child;
    child.settings() = m_settings;
    child.settings().bit_mode = data.global_mode();
    child.set_password(const_byte_span(m_user_password.data(), m_user_password.size()));
    child.set_electronic_password(const_byte_span(m_electronic_password.data(),
                                                  m_electronic_password.size()));
    child.set_pipeline_salt(salt);
    child.set_nest_depth(m_nest_depth + 1);
    if (inverse) child.decrypt_container(data);
    else         child.encrypt_container(data);
}

template<typename P, size_t I = 0>
void dispatch_pool(container_t& data, size_t selected, bool inverse, uint64_t salt) {
    if constexpr (I < std::tuple_size_v<typename P::members>) {
        if (I == selected) {
            using M = std::tuple_element_t<I, typename P::members>;
            const uint64_t ms = salt ^ (0xD6E8FEB86659FD93ULL * (I + 1));
            if constexpr (is_pool<M>::value) {
                const uint64_t s2 = m_prng.generate_u64();
                const size_t k2 = static_cast<size_t>(
                    m_prng.generate_range_u64(0, M::count - 1));
                dispatch_pool<M>(data, k2, inverse, ms ^ s2);
            } else {
                run_nested_cipher<M>(data, inverse, ms);
            }
            return;
        }
        dispatch_pool<P, I + 1>(data, selected, inverse, salt);
    } else {
        throw std::logic_error("Pool: member index out of range");
    }
}
```

### Change 6 — dispatch branches

Insert in **both** `apply_operation_impl` and `apply_reverse_operation_impl`, immediately before the `std::is_base_of_v<ShapeTransform, T>` branch. Shown for forward; inverse is identical with `true`:

```cpp
else if constexpr (is_pool<T>::value) {
    const uint64_t salt = m_prng.generate_u64();
    const size_t k = static_cast<size_t>(m_prng.generate_range_u64(0, T::count - 1));
    dispatch_pool<T>(data, k, /*inverse=*/false, salt);
}
else if constexpr (is_genetic_cipher<T>::value) {
    const uint64_t salt = m_prng.generate_u64();
    run_nested_cipher<T>(data, /*inverse=*/false, salt);
}
```

Draw order — salt then index — is what makes selection agree between directions with no recorded schedule.

### Change 7 — structural branch and stage-driven folds

In `run_forward` and `run_inverse`, add alongside the `StealthGrowth` case:

```cpp
} else if constexpr (is_genetic_cipher<T>::value || is_pool<T>::value) {
    m_prng.reseed(op_token(Index));
    apply_operation<T>(data);      // child owns its bulk windows
```

Replace the three folds:

```cpp
template<size_t... Is>
void prepare_mode_history(std::index_sequence<Is...>) {
    (simulate_mode_operation<std::tuple_element_t<Is, stage_groups>, Is>(), ...);
}
template<size_t... Is>
void encrypt_ops(container_t& target, std::index_sequence<Is...>) {
    (run_forward<std::tuple_element_t<Is, stage_groups>, Is>(target), ...);
}
template<size_t... Is>
void decrypt_ops(container_t& target, std::index_sequence<Is...>) {
    ( run_inverse<std::tuple_element_t<stage_count - 1 - Is, stage_groups>,
                  stage_count - 1 - Is>(target), ... );
}
```

Every `std::index_sequence_for<Operations...>{}` becomes `std::make_index_sequence<stage_count>{}` — three call sites.

### Change 8 — standalone `genetic_pool_t`

Insert after the `GeneticCipher` alias, before the namespace close.

```cpp
template<typename Cipher, BitMode Width = BitMode::BYTE>
struct pool_member_t {
    using cipher = Cipher;
    static constexpr BitMode width = Width;
};

struct pool_width_view {
    container_t& c;
    BitMode orig;
    pool_width_view(container_t& cc, BitMode want) : c(cc), orig(cc.global_mode()) {
        if (orig != want) c.reinterpret_width(want);
    }
    ~pool_width_view() { if (c.global_mode() != orig) c.reinterpret_width(orig); }
    pool_width_view(const pool_width_view&) = delete;
};

template<typename... Members>
class genetic_pool_t {
    static_assert(sizeof...(Members) > 0, "genetic_pool_t needs members");
    static constexpr size_t N = sizeof...(Members);

    std::tuple<typename Members::cipher...> m_members;
    container_t        m_data;
    EncryptionSettings m_settings;
    std::mt19937_64    m_rng;
    uint64_t           m_seed;
    size_t m_min_run = 1, m_max_run = 4;
    size_t m_active = 0, m_remaining = 0;

    struct run_record { size_t member, rounds; };
    std::vector<run_record> m_history;

    template<size_t I>
    static void run_member(genetic_pool_t& self, size_t rounds, bool fwd) {
        using M = std::tuple_element_t<I, std::tuple<Members...>>;
        auto& m = std::get<I>(self.m_members);
        m.settings() = self.m_settings;
        pool_width_view view(self.m_data, M::width);
        for (size_t r = 0; r < rounds; ++r) {
            if (fwd) m.encrypt_container(self.m_data);
            else     m.decrypt_container(self.m_data);
        }
    }
    template<size_t... Is>
    void dispatch(std::index_sequence<Is...>, size_t idx, size_t rounds, bool fwd) {
        using Fn = void (*)(genetic_pool_t&, size_t, bool);
        static constexpr Fn table[] = { &run_member<Is>... };
        if (idx >= N) throw std::logic_error("genetic_pool_t: member index out of range");
        table[idx](*this, rounds, fwd);
    }
    void select_next() {
        m_active    = size_t(m_rng() % N);
        m_remaining = m_min_run + size_t(m_rng() % (m_max_run - m_min_run + 1));
    }
    template<size_t I>
    void seed_one(const std::string& pw, const std::string& ep) {
        auto& m = std::get<I>(m_members);
        m.settings() = m_settings;
        m.set_password(pw);
        m.set_electronic_password(ep);
    }
    template<size_t... Is>
    void seed_all(const std::string& pw, const std::string& ep, std::index_sequence<Is...>) {
        (seed_one<Is>(pw, ep), ...);
    }

public:
    explicit genetic_pool_t(uint64_t seed = 0x9E3779B97F4A7C15ULL)
        : m_data(4096, BitMode::BYTE), m_rng(seed), m_seed(seed) {}

    EncryptionSettings& settings() { return m_settings; }
    container_t& data() { return m_data; }
    static constexpr size_t size() { return N; }
    size_t selected() const { return m_active; }

    genetic_pool_t& run_range(size_t lo, size_t hi) {
        m_min_run = lo ? lo : 1;
        m_max_run = hi < m_min_run ? m_min_run : hi;
        return *this;
    }
    genetic_pool_t& passwords(const std::string& pw, const std::string& ep) {
        seed_all(pw, ep, std::make_index_sequence<N>{}); return *this;
    }
    // Reseeds selection but PRESERVES the schedule; encrypt() clears it.
    void load(const container_t& src) {
        m_data.copy_from(src);
        m_rng.seed(m_seed);
        m_active = 0; m_remaining = 0;
    }
    container_t extract() const { return m_data.clone(); }

    void encrypt(size_t rounds) {
        m_history.clear();
        size_t done = 0;
        while (done < rounds) {
            if (!m_remaining) select_next();
            const size_t chunk = std::min(rounds - done, m_remaining);
            m_history.push_back({m_active, chunk});
            dispatch(std::make_index_sequence<N>{}, m_active, chunk, true);
            done += chunk; m_remaining -= chunk;
        }
    }
    void decrypt(size_t rounds) {
        if (m_history.empty())
            throw std::logic_error("genetic_pool_t: no schedule to replay");
        size_t done = 0;
        for (size_t k = m_history.size(); k-- > 0 && done < rounds;) {
            const auto& r = m_history[k];
            const size_t chunk = std::min(rounds - done, r.rounds);
            m_active = r.member;
            dispatch(std::make_index_sequence<N>{}, r.member, chunk, false);
            done += chunk;
        }
    }
};
```

---

**Two things to know before you run these.** Auto-grouping changes meaning: `inner_a, inner_b, inner_c` in a row used to be three sequential stages and now becomes one PRNG-selected stage — a different cipher, not a stronger one. Sample 21 prints `stages = 3` so you can see the collapse directly. And I have not compiled any of this; the harness prints real byte counts and PASS/FAIL when you run it. The first check worth making is that sample 21's ciphertext **differs** from the same pipeline with the three inner ciphers deleted — if the bytes match, the Change 6 branches are not being reached.
