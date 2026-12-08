Twenty examples below, plus one helper header that reduces each example to a single call. First, a prerequisite — nothing instantiates without it.

## Prerequisite patch to `genetic_cipher.hpp`

`TransformPQC` and `TransformChaCha20Poly1305` are class **templates**, so `std::is_same_v<Operations, TransformPQC>` passes a template-name where a type is required — ill-formed on every instantiation. Add these traits just after the `TransformChaCha20Poly1305` declaration:

```cpp
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};
template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};
```

Then in `GeneticCipherT`, replace all four uses:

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

Traits rather than `TransformPQC<>` so a custom grain policy is still detected — matching what `GC_IS_OPERATION` already does in the dispatcher.

---

## `gc_demo.hpp` — the helper

```cpp
// gc_demo.hpp - shared harness for the twenty genetic-cipher examples.
// Payload: H. G. Wells, "The Time Machine" (1895) - public domain.
#pragma once
#include "genetic_cipher.hpp"
#include <cstdio>
#include <cstring>
#include <functional>
#include <random>
#include <string>
#include <tuple>
#include <vector>

namespace demo {
namespace gc = genetic_cipher;

// ---------------------------------------------------------------- payload ---
inline const char* kText =
    "The Time Traveller (for so it will be convenient to speak of him) was "
    "expounding a recondite matter to us. His grey eyes shone and twinkled, and "
    "his usually pale face was flushed and animated. The fire burned brightly, "
    "and the soft radiance of the incandescent lights in the lilies of silver "
    "caught the bubbles that flashed and passed in our glasses.";

inline const char* kUserPassword       = "time-traveller-user-password";
inline const char* kElectronicPassword =
    "electronic-password-material-0123456789-abcdefghijklmnopqrstuvwxyz-"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ-!@#$%^&*()-the-fourth-dimension";

// Tile the passage to an exact byte count, for size-scaled runs.
inline std::string payload(size_t bytes) {
    const std::string base(kText);
    std::string out;
    out.reserve(bytes);
    while (out.size() < bytes) out.append(base);
    out.resize(bytes);
    return out;
}

// ------------------------------------------------------------------ output ---
inline void hex_dump(const std::vector<uint8_t>& b, size_t limit = 48) {
    const size_t n = std::min(limit, b.size());
    for (size_t i = 0; i < n; i += 16) {
        std::printf("    %04zx  ", i);
        for (size_t j = 0; j < 16; ++j)
            (i + j < n) ? std::printf("%02x ", b[i + j]) : std::printf("   ");
        std::printf(" |");
        for (size_t j = 0; j < 16 && i + j < n; ++j) {
            const uint8_t c = b[i + j];
            std::printf("%c", (c >= 32 && c < 127) ? char(c) : '.');
        }
        std::printf("|\n");
    }
    if (b.size() > n) std::printf("    ... %zu more bytes\n", b.size() - n);
}

inline double changed(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size() || a.empty()) return 1.0;
    size_t d = 0;
    for (size_t i = 0; i < a.size(); ++i) if (a[i] != b[i]) ++d;
    return double(d) / double(a.size());
}

inline void report(const char* label, size_t bits, size_t elems,
                   const std::vector<uint8_t>& in, const std::vector<uint8_t>& ct,
                   bool ok, const char* note = nullptr) {
    std::printf("%-40s w=%-3zu n=%-6zu %5zu->%-5zu B  %5.1f%%  %s%s%s\n",
                label, bits, elems, in.size(), ct.size(), 100.0 * changed(in, ct),
                ok ? "PASS" : "FAIL", note ? "  [" : "", note ? note : "");
    if (note) std::printf("]\n");
}

// ------------------------------------------------------- single-cipher run ---
// Compares the packed byte stream, so 128-bit modes work too (to_elements()
// would throw require_scalar_width there).
template<typename Cipher>
int run(const char* label, gc::BitMode mode,
        const std::function<void(gc::EncryptionSettings&)>& tune = nullptr,
        size_t bytes = 0, bool dump = false) {
    const std::string text = bytes ? payload(bytes) : std::string(kText);
    try {
        gc::container_t c(4096, mode);
        c.append_bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
        const auto before = c.to_bytes();
        const size_t elems = c.element_count();

        Cipher cipher;
        if (tune) tune(cipher.settings());
        cipher.set_password(kUserPassword);
        cipher.set_electronic_password(kElectronicPassword);

        cipher.encrypt_container(c);
        const auto ct = c.to_bytes();
        if (dump) { std::printf("  ciphertext:\n"); hex_dump(ct); }

        cipher.decrypt_container(c);
        const bool ok = (c.to_bytes() == before);
        report(label, bit_mode_to_size(mode), elems, before, ct, ok);
        return ok ? 0 : 1;
    } catch (const std::exception& e) {
        std::printf("%-40s ERROR: %s\n", label, e.what());
        return 2;
    }
}

// ------------------------------------------------------------- width view ---
// Re-view a container at another width for the duration of a member call.
// Valid only when one width divides the other (reinterpret_width enforces it).
struct width_view {
    gc::container_t& c;
    gc::BitMode orig;
    width_view(gc::container_t& cc, gc::BitMode want) : c(cc), orig(cc.global_mode()) {
        if (orig != want) c.reinterpret_width(want);
    }
    ~width_view() { if (c.global_mode() != orig) c.reinterpret_width(orig); }
    width_view(const width_view&) = delete;
};

// -------------------------------------------------------------- pool type ---
// v6.3 ships no pool, so this is built on the public API only. Each member
// runs against the pool's shared container; Width re-views it for that member.
template<typename Cipher, gc::BitMode Width = gc::BitMode::BYTE>
struct member_t {
    using cipher = Cipher;
    static constexpr gc::BitMode width = Width;
};

template<typename... Members>
class pool_t {
    static_assert(sizeof...(Members) > 0, "pool needs members");
    static constexpr size_t N = sizeof...(Members);

    std::tuple<typename Members::cipher...> m_members;
    gc::container_t        m_data;
    gc::EncryptionSettings m_settings;
    std::mt19937_64        m_rng;
    uint64_t               m_seed;
    size_t m_min_run = 1, m_max_run = 4;
    size_t m_active = 0, m_remaining = 0;

    struct rec { size_t member, rounds; };
    std::vector<rec> m_history;

    std::function<uint64_t(uint64_t, size_t)> m_pre, m_post;   // optional

    template<size_t I>
    static void run_member(pool_t& self, size_t rounds, bool fwd) {
        using M = std::tuple_element_t<I, std::tuple<Members...>>;
        auto& m = std::get<I>(self.m_members);
        m.settings() = self.m_settings;
        width_view view(self.m_data, M::width);
        for (size_t r = 0; r < rounds; ++r) {
            if (fwd) m.encrypt_container(self.m_data);
            else     m.decrypt_container(self.m_data);
        }
    }
    template<size_t... Is>
    void dispatch(std::index_sequence<Is...>, size_t idx, size_t rounds, bool fwd) {
        using Fn = void (*)(pool_t&, size_t, bool);
        static constexpr Fn table[] = { &run_member<Is>... };
        if (idx >= N) throw std::logic_error("pool: member index out of range");
        table[idx](*this, rounds, fwd);
    }
    void select_next() {
        m_active    = size_t(m_rng() % N);
        m_remaining = m_min_run + size_t(m_rng() % (m_max_run - m_min_run + 1));
    }
    void apply_element(const std::function<uint64_t(uint64_t, size_t)>& fn) {
        if (!fn) return;
        const size_t bits = bit_mode_to_size(m_data.global_mode());
        const uint64_t mask = gc::width_mask(bits);
        gc::container_t::bulk_guard guard(m_data);
        for (uint64_t i = 0; i < m_data.element_count(); ++i)
            m_data.set_element(i, fn(m_data.get_element(i), bits) & mask);
    }

public:
    explicit pool_t(uint64_t seed = 0x9E3779B97F4A7C15ULL)
        : m_data(4096, gc::BitMode::BYTE), m_rng(seed), m_seed(seed) {}

    gc::EncryptionSettings& settings() { return m_settings; }
    pool_t& container_width(gc::BitMode m) {
        m_data.reinterpret_width(m); m_settings.bit_mode = m; return *this;
    }
    pool_t& run_range(size_t lo, size_t hi) {
        m_min_run = lo ? lo : 1;
        m_max_run = hi < m_min_run ? m_min_run : hi;
        return *this;
    }
    pool_t& pre(std::function<uint64_t(uint64_t, size_t)> f)  { m_pre  = std::move(f); return *this; }
    pool_t& post(std::function<uint64_t(uint64_t, size_t)> f) { m_post = std::move(f); return *this; }

    pool_t& passwords(const std::string& pw, const std::string& ep) {
        seed_all(pw, ep, std::make_index_sequence<N>{});
        return *this;
    }
    // Reseeds selection but PRESERVES the recorded schedule, so
    // extract() -> load() -> decrypt() can replay it. encrypt() clears it.
    void load(const gc::container_t& src) {
        m_data.copy_from(src);
        m_rng.seed(m_seed);
        m_active = 0; m_remaining = 0;
    }
    gc::container_t extract() const { return m_data.clone(); }
    static constexpr size_t size() { return N; }
    size_t selected() const { return m_active; }

    void encrypt(size_t rounds) {
        m_history.clear();
        size_t done = 0;
        while (done < rounds) {
            if (!m_remaining) select_next();
            const size_t chunk = std::min(rounds - done, m_remaining);
            m_history.push_back({m_active, chunk});
            apply_element(m_pre);
            dispatch(std::make_index_sequence<N>{}, m_active, chunk, true);
            apply_element(m_post);
            done += chunk; m_remaining -= chunk;
        }
    }
    void decrypt(size_t rounds) {
        if (m_history.empty()) throw std::logic_error("pool: no schedule to replay");
        size_t done = 0;
        for (size_t k = m_history.size(); k-- > 0 && done < rounds;) {
            const auto& r = m_history[k];
            const size_t chunk = std::min(rounds - done, r.rounds);
            m_active = r.member;
            apply_element(m_post);                                  // self-inverse
            dispatch(std::make_index_sequence<N>{}, r.member, chunk, false);
            apply_element(m_pre);
            done += chunk;
        }
    }

private:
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
};

template<typename Pool>
int run_pool(const char* label, size_t rounds, size_t bytes = 0) {
    const std::string text = bytes ? payload(bytes) : std::string(kText);
    try {
        Pool pool;
        pool.passwords(kUserPassword, kElectronicPassword);
        gc::container_t plain(4096, pool.settings().bit_mode);
        plain.append_bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
        const auto before = plain.to_bytes();
        const size_t elems = plain.element_count();

        pool.load(plain);
        pool.encrypt(rounds);
        const auto ct = pool.extract().to_bytes();

        gc::container_t cipher_only(4096, pool.settings().bit_mode);
        cipher_only.append_bytes(ct.data(), ct.size());
        pool.load(cipher_only);
        pool.decrypt(rounds);
        const auto after = pool.extract().to_bytes();

        const bool ok = (before == after);
        char note[64];
        std::snprintf(note, sizeof note, "%zu members, %zu rounds", Pool::size(), rounds);
        report(label, bit_mode_to_size(pool.settings().bit_mode), elems, before, ct, ok, note);
        return ok ? 0 : 1;
    } catch (const std::exception& e) {
        std::printf("%-40s ERROR: %s\n", label, e.what());
        return 2;
    }
}

// --------------------------------------------------------- shared aliases ---
using grain_std = gc::GrainStore<gc::GrayCodeStyle::Standard>;
using grain_rot = gc::GrainStore<gc::GrayCodeStyle::Rotated, gc::GrayCodeStyle::Split>;
using grain_mix = gc::GrainStore<gc::GrayCodeStyle::Shifted, gc::GrayCodeStyle::Left,
                                 gc::GrayCodeStyle::Rotated>;
using gray_list = gc::GrayCodeStyleList<gc::GrayCodeStyle::Standard,
                                        gc::GrayCodeStyle::Left,
                                        gc::GrayCodeStyle::Split>;

// A user mixer: width-bounded left xorshift. Contract is static apply/inverse,
// bijective modulo 2^bits.
struct mixer_xsl {
    static uint64_t apply(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t m = gc::width_mask(bits); v &= m;
        if (bits < 2) return v;
        const unsigned k = 1u + unsigned(key % (bits - 1));
        return (v ^ ((v << k) & m)) & m;
    }
    static uint64_t inverse(uint64_t v, size_t bits, uint64_t key) {
        const uint64_t m = gc::width_mask(bits); v &= m;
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

// A second user mixer: odd-multiply then rotate, both invertible.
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
        uint64_t odd = ((key | 1ULL) & m) | 1ULL;
        uint64_t x = odd;
        for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
        return (v * x) & m;
    }
};
} // namespace demo
```

---

## `examples.cpp` — twenty ciphers

```cpp
#include "gc_demo.hpp"
namespace gc = genetic_cipher;
using namespace demo;

// 01 — baseline byte pipeline, first ciphertext dumped as hex
using C01 = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Diffuse<>, gc::Mix<>>;

// 02 — single-bit elements: only position moves and XOR survive
using C02 = gc::GeneticCipher<gc::BitMode::BIT_1, gc::Scatter<>, gc::Mix<>, gc::Cascade<>>;

// 03 — two-bit lanes with positional grain on every stage
using C03 = gc::GeneticCipher<gc::BitMode::BIT_2,
    gc::Scatter<grain_std>, gc::Diffuse<grain_std>, gc::Rotate<grain_rot>>;

// 04 — nibbles: PRNG-selected Gray family, then a separate grain stage
using C04 = gc::GeneticCipher<gc::BitMode::NIBBLE,
    gc::Shuffle<grain_rot>, gc::MultiGrayCode<gray_list, true, grain_mix>,
    gc::BitwiseXor<grain_mix>, gc::Diffuse<grain_std>>;

// 05 — three-bit elements (non-byte-aligned) through the arithmetic family
using C05 = gc::GeneticCipher<gc::BitMode::BIT_3,
    gc::ArithmeticAdd<>, gc::ArithmeticMul<>, gc::ArithmeticNegate<>,
    gc::ArithmeticDiv<>, gc::ArithmeticSub<>>;

// 06 — five-bit elements through the whole bitwise family
using C06 = gc::GeneticCipher<gc::BitMode::BIT_5,
    gc::BitwiseNot<>, gc::BitwiseRotL<>, gc::BitwiseRotR<>, gc::BitwiseReverse<>,
    gc::BitwiseSwapNibbles<>, gc::BitwiseGrayCode<>, gc::BitwiseXor<>,
    gc::BitwiseAnd<>, gc::BitwiseOr<>>;

// 07 — 16-bit: byte-oriented ops plus the AES S-box substitution
using C07 = gc::GeneticCipher<gc::BitMode::WORD16,
    gc::ByteSwap<>, gc::ByteReverse<>, gc::ByteRotate<>, gc::TransformSbox<>,
    gc::RadixDictionaryTransform<>>;

// 08 — 32-bit: word halves, xorshift, legacy quarter-round mixer
using C08 = gc::GeneticCipher<gc::BitMode::WORD32,
    gc::WordSwap<>, gc::WordMix<>, gc::TransformXorShift<>, gc::TransformChaCha<>,
    gc::BufferBitwiseTransform<>>;

// 09 — 64-bit: sequential hash-chain feedback and rotate-then-XOR
using C09 = gc::GeneticCipher<gc::BitMode::WORD64,
    gc::Scatter<>, gc::HashChainMixer<>, gc::MixRotateXor<>, gc::Entangle<>>;

// 10 — 13-bit prime width, mathematical transforms only
using C10 = gc::GeneticCipher<gc::make_bit_mode(13),
    gc::PrimeIndexPermute, gc::PrimeFactorCascade, gc::ModExpTransform,
    gc::DiscreteLogTransform, gc::ContinuedFractionTransform, gc::SternBrocotPermute>;

// 11 — 7-bit width, math stages carrying grain on the surrounding ops
using C11 = gc::GeneticCipher<gc::make_bit_mode(7),
    gc::Mix<grain_rot>, gc::PrimeFactorCascade, gc::ModExpTransform,
    gc::Diffuse<grain_std>>;

// 12 — 128-bit elements, processed as two 64-bit limbs by run_on_limbs
using C12 = gc::GeneticCipher<gc::BitMode::BLOCK,
    gc::BufferBitwiseTransform128<>, gc::Scatter<>, gc::Mix<>>;

// 13 — custom mode list and all five mode-stack operations
using modes_wide = gc::BitModeList<gc::bitmode::size<2>, gc::bitmode::size<4>,
                                   gc::bitmode::size<8>, gc::bitmode::size<16>>;
using C13 = gc::GeneticCipherT<modes_wide, gc::BitMode::BYTE,
    gc::PushMode, gc::Scatter<>, gc::ModeFeedback, gc::Diffuse<>,
    gc::ModeCycle, gc::SwitchMode, gc::PopMode, gc::Cascade<>>;

// 14 — narrow lane list; stack depth stays >1 so later ops get mode-XOR wrappers
using modes_narrow = gc::BitModeList<gc::bitmode::size<1>, gc::bitmode::size<2>,
                                     gc::bitmode::size<3>>;
using C14 = gc::GeneticCipherT<modes_narrow, gc::BitMode::NIBBLE,
    gc::PushMode, gc::PushMode, gc::Mix<>, gc::ModeFeedback,
    gc::Permute<>, gc::ModeCycle, gc::PopMode, gc::PopMode>;

// 15 — all eight mixer packs with the default mixer tuple
using C15 = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Avalanche<>, gc::DualBlockWeave<>, gc::BufferMixer<>, gc::InstructionCascade<>,
    gc::StateMachineMix<>, gc::LoopFusion<>, gc::BlockResonance<>, gc::ChaosInject<>>;

// 16 — explicit mixer lists, including two user-supplied mixers
using C16 = gc::GeneticCipher<gc::BitMode::WORD32,
    gc::Avalanche<gc::MixerXor, mixer_xsl, gc::MixerMultiply>,
    gc::DualBlockWeave<mixer_mulrot, gc::MixerAdd>,
    gc::InstructionCascade<mixer_xsl, mixer_mulrot>,
    gc::LoopFusion<gc::MixerRotate>,
    gc::ChaosInject<mixer_mulrot, gc::MixerXor, gc::MixerAdd>>;

// 17 — geometric shapes, plain geometric tags, noise and parallel families
using C17 = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::SquareTransform, gc::CircleTransform, gc::HexagonTransform,
    gc::TriangleTransform, gc::OctagonTransform,
    gc::SpiralTransform, gc::VoronoiTransform, gc::FractalTransform,
    gc::MobiusTransform, gc::HyperbolicTransform, gc::NestedSubdivide,
    gc::StripBandWeave, gc::ParallelScatter, gc::ParallelDiffuse,
    gc::NoiseWhite, gc::NoiseChaotic, gc::NoiseStructured>;

// 18 — headerless expansion; StealthGrowth must be last
using C18 = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Scatter<>, gc::HashChainMixer<>, gc::StealthGrowth<25>>;

// 19 — pool of three byte-mode ciphers, PRNG-selected per run
using P19 = pool_t<
    member_t<gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Mix<>>>,
    member_t<gc::GeneticCipher<gc::BitMode::BYTE, gc::Permute<>, gc::Cascade<>>>,
    member_t<gc::GeneticCipher<gc::BitMode::BYTE, gc::Rotate<>, gc::TransformXorShift<>>>>;

// 20 — pool with per-member widths and self-inverse pre/post element ops
using P20 = pool_t<
    member_t<gc::GeneticCipher<gc::BitMode::BYTE,   gc::Scatter<>, gc::Diffuse<>>, gc::BitMode::BYTE>,
    member_t<gc::GeneticCipher<gc::BitMode::NIBBLE, gc::Mix<>, gc::BitwiseGrayCode<>>, gc::BitMode::NIBBLE>,
    member_t<gc::GeneticCipher<gc::BitMode::BYTE,   gc::HashChainMixer<>>, gc::BitMode::BYTE>>;

int main() {
    int fails = 0;
    fails += run<C01>("01 baseline BYTE",        gc::BitMode::BYTE, nullptr, 0, true);
    fails += run<C02>("02 BIT_1 lanes",          gc::BitMode::BIT_1);
    fails += run<C03>("03 BIT_2 + grain",        gc::BitMode::BIT_2);
    fails += run<C04>("04 NIBBLE + multi-gray",  gc::BitMode::NIBBLE);
    fails += run<C05>("05 BIT_3 arithmetic",     gc::BitMode::BIT_3);
    fails += run<C06>("06 BIT_5 bitwise sweep",  gc::BitMode::BIT_5);
    fails += run<C07>("07 WORD16 byte + sbox",   gc::BitMode::WORD16);
    fails += run<C08>("08 WORD32 word + mixes",  gc::BitMode::WORD32);
    fails += run<C09>("09 WORD64 hash-chain",    gc::BitMode::WORD64);
    fails += run<C10>("10 math @13 bits",        gc::make_bit_mode(13));
    fails += run<C11>("11 math @7 bits",         gc::make_bit_mode(7));
    fails += run<C12>("12 BLOCK 128-bit limbs",  gc::BitMode::BLOCK);
    fails += run<C13>("13 all five mode ops",    gc::BitMode::BYTE);
    fails += run<C14>("14 narrow lanes + stack", gc::BitMode::NIBBLE);
    fails += run<C15>("15 eight default packs",  gc::BitMode::BYTE);
    fails += run<C16>("16 custom mixer lists",   gc::BitMode::WORD32);
    fails += run<C17>("17 shapes + noise",       gc::BitMode::BYTE,
                    [](gc::EncryptionSettings& s) {
                        s.noise_level = 0.02;
                        s.shape_distribution.coverage_percentage = 90.0;
                    });
    fails += run<C18>("18 StealthGrowth 25%",    gc::BitMode::BYTE);
    fails += run_pool<P19>("19 pool of three",   24);
    fails += run_pool<P20>("20 pool + widths",   16);
    std::printf("\n%s (%d failures)\n", fails ? "FAILURES" : "ALL PASS", fails);
    return fails;
}
```

Build: `g++ -std=c++20 -O2 examples.cpp -o examples -lcrypto`

---

## Notes that matter when you run these

**Syntax split.** Half the tags are templates, half are plain structs. `Scatter<>`, `Diffuse<Grain>`, `Avalanche<M...>`, `StealthGrowth<25>` need arguments; `PushMode`, `NoiseWhite`, `ParallelScatter`, `SpiralTransform` and the `ShapeTransform` subclasses (`SquareTransform`, `ModExpTransform`, …) are listed bare. Writing `NoiseWhite<>` will not compile.

**Pool semantics.** v6.3 ships no pool, so `pool_t` is helper code built on the public API. Selection depends only on the recorded schedule, and `load()` deliberately preserves that schedule while `encrypt()` clears it — that ordering is what makes `extract → load → decrypt` invert correctly. In example 20 the `width_view` re-views BYTE↔NIBBLE around each member; `reinterpret_width` requires one width to divide the other, so BYTE↔13-bit would throw.

**Pre/post must be self-inverse.** `pool_t::pre`/`post` are applied in the same direction on both passes, so only involutions (XOR with a constant, bit reversal, byte swap) are correct there. I left them unset in both pool examples for that reason.

**Width guards.** `ModExpTransform` and `DiscreteLogTransform` no-op below 4 bits but still consume PRNG output, so examples 10–11 use 13 and 7. `BufferBitwiseTransform128` requires WORD64 with an even element count — example 12 gets that from `run_on_limbs`, which re-views BLOCK as two limbs.

**Unverified.** I have not compiled or run these; no tool budget this turn. The harness prints real element counts, byte counts, changed-byte percentage and PASS/FAIL when you execute it — I'm not going to invent the numbers. If something fails, the likeliest candidates are example 12 (limb re-view) and example 17 (shape coverage at small element counts, where `Grid2D` side length is under 4 and several shapes become no-ops). Tell me which line reports FAIL or ERROR and I'll trace that path.
