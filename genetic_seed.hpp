// genetic_seed.hpp
// Dynamic, power-of-two-sized seed material for the genetic PRNG suite and
// GeneticCipherT.
//
// Design
//   root      = SHAKE256(domain || electronic_password)            (64 bytes)
//   stretched = iterated SHAKE256 over the user password, seeded by root
//   material  = SHAKE256(domain || root || api_seed || stretched || width)
//               squeezed to N bytes, where N is a power of two.
//
// * The ELECTRONIC PASSWORD is the seed root: every other input is bound to it.
// * The API SEED (anything the caller passes to set_seed / seed_wide) is mixed
//   in as a second, independent input of any length.
// * N is a power of two in [kMinSeedBytes, kMaxSeedBytes]. By default it is
//   sized from what the selected PRNG actually needs (see seed_bytes_required()).
// * Sub-seeds handed to individual engines are also power-of-two sized and are
//   domain-separated, so no engine shares material with another.
//
// What this does NOT do: widening the seed does not create entropy. The result
// is exactly as unpredictable as the electronic password, password and API
// seed together. SHAKE256 is a standard primitive, but the PRNG engines that
// consume this material are still experimental, non-CSPRNG constructions
// (except ChaCha20). The password stretch is iterated SHAKE256: it adds a
// sequential work factor but is NOT memory-hard; for low-entropy passwords
// derive the API seed with Argon2id/scrypt and pass that instead.
#ifndef GENETIC_SEED_HPP
#define GENETIC_SEED_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace genetic_seed {

inline constexpr size_t kMinSeedBytes = 16;          // 128 bits
inline constexpr size_t kMaxSeedBytes = size_t{1} << 20; // 1 MiB

constexpr bool is_pow2(size_t n) noexcept { return n != 0 && (n & (n - 1)) == 0; }

constexpr size_t next_pow2(size_t n) {
    size_t p = 1;
    while (p < n) {
        if (p > (static_cast<size_t>(-1) >> 1))
            throw std::length_error("next_pow2 overflow");
        p <<= 1;
    }
    return p;
}

inline void secure_zero(void* p, size_t n) noexcept {
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n--) *v++ = 0;
}

// ---------------------------------------------------------------------------
// SHAKE256 (FIPS 202), portable Keccak-f[1600]. No external dependencies.
// ---------------------------------------------------------------------------
class Shake256 {
    uint64_t st_[25] = {};
    size_t pos_ = 0;
    bool squeezing_ = false;
    static constexpr size_t kRate = 136;

    static uint64_t rotl(uint64_t x, int r) { return (x << r) | (x >> (64 - r)); }

    static void keccakf(uint64_t s[25]) {
        static constexpr uint64_t RC[24] = {
            0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
            0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
            0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
            0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
            0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
            0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
            0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
            0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
        static constexpr int rotc[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                                         27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
        static constexpr int piln[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                                         15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
        for (int round = 0; round < 24; ++round) {
            uint64_t bc[5];
            for (int i = 0; i < 5; ++i)
                bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
            for (int i = 0; i < 5; ++i) {
                const uint64_t t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1);
                for (int j = 0; j < 25; j += 5) s[j + i] ^= t;
            }
            uint64_t t = s[1];
            for (int i = 0; i < 24; ++i) {
                const int j = piln[i];
                const uint64_t tmp = s[j];
                s[j] = rotl(t, rotc[i]);
                t = tmp;
            }
            for (int j = 0; j < 25; j += 5) {
                for (int i = 0; i < 5; ++i) bc[i] = s[j + i];
                for (int i = 0; i < 5; ++i)
                    s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
            s[0] ^= RC[round];
        }
    }

    void xor_byte(size_t i, uint8_t b) { st_[i >> 3] ^= static_cast<uint64_t>(b) << (8 * (i & 7)); }
    uint8_t get_byte(size_t i) const { return static_cast<uint8_t>(st_[i >> 3] >> (8 * (i & 7))); }

public:
    Shake256() = default;
    ~Shake256() { secure_zero(st_, sizeof(st_)); }

    void absorb(const uint8_t* data, size_t n) {
        if (squeezing_) throw std::logic_error("Shake256: absorb after squeeze");
        for (size_t i = 0; i < n; ++i) {
            xor_byte(pos_++, data[i]);
            if (pos_ == kRate) { keccakf(st_); pos_ = 0; }
        }
    }
    void absorb(std::span<const uint8_t> d) { absorb(d.data(), d.size()); }
    void absorb_u64(uint64_t v) {
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>(v >> (8 * i));
        absorb(b, 8);
    }
    // Length-prefixed field: makes concatenated inputs unambiguous.
    void absorb_field(std::span<const uint8_t> d) { absorb_u64(d.size()); absorb(d); }
    void absorb_field(std::string_view s) {
        absorb_field(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(s.data()), s.size()));
    }

    void squeeze(uint8_t* out, size_t n) {
        if (!squeezing_) {
            xor_byte(pos_, 0x1F);
            xor_byte(kRate - 1, 0x80);
            keccakf(st_);
            pos_ = 0;
            squeezing_ = true;
        }
        for (size_t i = 0; i < n; ++i) {
            if (pos_ == kRate) { keccakf(st_); pos_ = 0; }
            out[i] = get_byte(pos_++);
        }
    }
};

// ---------------------------------------------------------------------------
// Parameters carried from EncryptionSettings down to the PRNG layer.
// ---------------------------------------------------------------------------
struct SeedParams {
    size_t seed_bytes = 0;  // 0 = auto (sized from the PRNG); else a power of two
    size_t kdf_rounds = 1;  // password-stretch iterations (>= 1)
};

inline void validate_seed_bytes(size_t n) {
    if (!is_pow2(n) || n < kMinSeedBytes || n > kMaxSeedBytes)
        throw std::invalid_argument(
            "seed width must be a power of two between 16 bytes and 1 MiB");
}

inline size_t resolve_seed_bytes(size_t requested, size_t engine_required) {
    if (requested != 0) { validate_seed_bytes(requested); return requested; }
    size_t n = next_pow2(engine_required < kMinSeedBytes ? kMinSeedBytes : engine_required);
    if (n > kMaxSeedBytes) n = kMaxSeedBytes;
    return n;
}

// Domain-separated expansion of existing material into a power-of-two sized
// sub-seed. Output width is bound into the hash, so a 32-byte child is not a
// prefix of the 64-byte child.
inline std::vector<uint8_t> expand(std::span<const uint8_t> material,
                                   std::string_view label, uint64_t index,
                                   size_t out_bytes) {
    if (!is_pow2(out_bytes))
        throw std::invalid_argument("seed expansion width must be a power of two");
    Shake256 h;
    h.absorb_field(std::string_view("genetic-seed/v1/expand"));
    h.absorb_field(label);
    h.absorb_u64(index);
    h.absorb_u64(out_bytes);
    h.absorb_field(material);
    std::vector<uint8_t> out(out_bytes);
    h.squeeze(out.data(), out.size());
    return out;
}

// Sequential little-endian reader used by engines to fill their state.
class SeedReader {
    std::span<const uint8_t> m_;
    size_t pos_ = 0;
public:
    explicit SeedReader(std::span<const uint8_t> m) : m_(m) {}
    uint64_t u64() {
        if (pos_ + 8 > m_.size()) throw std::length_error("seed material exhausted");
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(m_[pos_ + i]) << (8 * i);
        pos_ += 8;
        return v;
    }
};

// Fold arbitrary-width material to 64 bits. Only used as a compatibility
// fallback for engines that have no wide-seed path (hard 64-bit ceiling).
inline uint64_t fold64(std::span<const uint8_t> material) {
    Shake256 h;
    h.absorb_field(std::string_view("genetic-seed/v1/fold64"));
    h.absorb_field(material);
    uint8_t b[8];
    h.squeeze(b, 8);
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(b[i]) << (8 * i);
    return v;
}

// ---------------------------------------------------------------------------
// SeedMaterial: power-of-two sized, wiped on destruction.
// ---------------------------------------------------------------------------
class SeedMaterial {
    std::vector<uint8_t> bytes_;
    std::array<uint8_t, 64> prk_{};

    void finish() {
        Shake256 h;
        h.absorb_field(std::string_view("genetic-seed/v1/prk"));
        h.absorb_field(std::span<const uint8_t>(bytes_));
        h.squeeze(prk_.data(), prk_.size());
    }
public:
    SeedMaterial() = default;
    SeedMaterial(const SeedMaterial&) = default;
    SeedMaterial& operator=(const SeedMaterial&) = default;
    SeedMaterial(SeedMaterial&&) noexcept = default;
    SeedMaterial& operator=(SeedMaterial&&) noexcept = default;
    ~SeedMaterial() {
        if (!bytes_.empty()) secure_zero(bytes_.data(), bytes_.size());
        secure_zero(prk_.data(), prk_.size());
    }

    // electronic_password -> root. api_seed and password are bound to it.
    // Throws if every input is empty (there is nothing to derive a key from)
    // unless allow_unkeyed is set; unkeyed material is public and fixed.
    static SeedMaterial derive(std::span<const uint8_t> electronic_password,
                               std::span<const uint8_t> api_seed,
                               std::span<const uint8_t> password,
                               size_t bytes, size_t kdf_rounds = 1,
                               bool allow_unkeyed = false) {
        validate_seed_bytes(bytes);
        if (!allow_unkeyed && electronic_password.empty() && api_seed.empty() && password.empty())
            throw std::invalid_argument("seed derivation needs at least one non-empty input");
        if (kdf_rounds == 0) kdf_rounds = 1;

        std::array<uint8_t, 64> root{};
        {
            Shake256 h;
            h.absorb_field(std::string_view("genetic-seed/v1/root"));
            h.absorb_field(electronic_password);
            h.squeeze(root.data(), root.size());
        }
        std::array<uint8_t, 64> stretched{};
        {
            Shake256 h;
            h.absorb_field(std::string_view("genetic-seed/v1/password"));
            h.absorb(root.data(), root.size());
            h.absorb_field(password);
            h.squeeze(stretched.data(), stretched.size());
        }
        for (size_t i = 1; i < kdf_rounds; ++i) {
            Shake256 h;
            h.absorb_field(std::string_view("genetic-seed/v1/iterate"));
            h.absorb_u64(i);
            h.absorb(root.data(), root.size());
            h.absorb(stretched.data(), stretched.size());
            h.squeeze(stretched.data(), stretched.size());
        }
        SeedMaterial m;
        m.bytes_.resize(bytes);
        {
            Shake256 h;
            h.absorb_field(std::string_view("genetic-seed/v1/material"));
            h.absorb(root.data(), root.size());
            h.absorb_field(api_seed);
            h.absorb(stretched.data(), stretched.size());
            h.absorb_u64(bytes);
            h.squeeze(m.bytes_.data(), m.bytes_.size());
        }
        m.finish();
        secure_zero(root.data(), root.size());
        secure_zero(stretched.data(), stretched.size());
        return m;
    }

    size_t size() const noexcept { return bytes_.size(); }
    bool empty() const noexcept { return bytes_.empty(); }
    std::span<const uint8_t> bytes() const noexcept { return bytes_; }

    // Same-width material bound to a token (per-stage reseed). Uses the
    // 64-byte PRK, so the cost does not scale with the seed width.
    std::vector<uint8_t> derive_token(uint64_t token, size_t out_bytes) const {
        return expand(std::span<const uint8_t>(prk_), "token", token, out_bytes);
    }
    SeedMaterial token_material(uint64_t token) const {
        SeedMaterial m;
        m.bytes_ = derive_token(token, bytes_.size());
        m.finish();
        return m;
    }
};

} // namespace genetic_seed
#endif // GENETIC_SEED_HPP
