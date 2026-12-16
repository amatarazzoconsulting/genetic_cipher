// gc_libseal.hpp - sealing of generated component libraries.
//
// Used by gcgen (to seal a built library) and by every generated loader (to
// open it). Built only on genetic_seed.hpp (SHAKE256, FIPS 202).
//
//   key    = iterated-SHAKE256 stretch of a secret (SeedMaterial::derive)
//   blob   = "GCLB" | ver(1) | nonce(16) | ciphertext | mac(32)
//   cipher = plaintext XOR SHAKE256(domain, key, nonce)      (stream)
//   mac    = SHAKE256(domain, key, nonce, len, ciphertext)   (encrypt-then-MAC)
//   hash   = SHAKE256-256 over the bytes, domain separated
//
// The MAC distinguishes "wrong key / tampered" from corruption before anything
// is decrypted or executed. Pinned hashes are tamper DETECTION: an attacker who
// can rewrite the library can rewrite a hash embedded next to it. The secret is
// never embedded.
#ifndef GC_LIBSEAL_HPP
#define GC_LIBSEAL_HPP
#include "genetic_seed.hpp"
#include <cstdint>
#include <cstring>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace gc_libseal {

inline constexpr size_t kNonce = 16, kMac = 32, kHeader = 5 + kNonce;
inline constexpr size_t kKeyRounds = 20000;

inline std::vector<uint8_t> derive_key(std::string_view secret) {
    if (secret.empty()) throw std::invalid_argument("gc_libseal: empty library key");
    const std::span<const uint8_t> pw(reinterpret_cast<const uint8_t*>(secret.data()), secret.size());
    auto m = genetic_seed::SeedMaterial::derive({}, std::span<const uint8_t>{}, pw, 32, kKeyRounds);
    return genetic_seed::expand(m.bytes(), "gc-libseal/v1/key", 0, 32);
}

inline std::string hash_hex(std::span<const uint8_t> data) {
    genetic_seed::Shake256 h;
    h.absorb_field(std::string_view("gc-libseal/v1/hash"));
    h.absorb_u64(data.size());
    h.absorb(data);
    uint8_t d[32]; h.squeeze(d, 32);
    static const char* x = "0123456789abcdef";
    std::string s; for (uint8_t b : d) { s += x[b >> 4]; s += x[b & 15]; }
    return s;
}

namespace detail {
inline void keystream_xor(std::span<const uint8_t> key, const uint8_t* nonce,
                          uint8_t* data, size_t n) {
    genetic_seed::Shake256 h;
    h.absorb_field(std::string_view("gc-libseal/v1/stream"));
    h.absorb_field(key);
    h.absorb(nonce, kNonce);
    uint8_t buf[4096];
    for (size_t off = 0; off < n;) {
        const size_t k = std::min(sizeof buf, n - off);
        h.squeeze(buf, k);
        for (size_t i = 0; i < k; ++i) data[off + i] ^= buf[i];
        off += k;
    }
    genetic_seed::secure_zero(buf, sizeof buf);
}
inline void mac(std::span<const uint8_t> key, const uint8_t* nonce,
                const uint8_t* ct, size_t n, uint8_t out[kMac]) {
    genetic_seed::Shake256 h;
    h.absorb_field(std::string_view("gc-libseal/v1/mac"));
    h.absorb_field(key);
    h.absorb(nonce, kNonce);
    h.absorb_u64(n);
    h.absorb(ct, n);
    h.squeeze(out, kMac);
}
} // namespace detail

inline bool is_sealed(std::span<const uint8_t> blob) {
    return blob.size() >= kHeader + kMac && std::memcmp(blob.data(), "GCLB", 4) == 0;
}

inline std::vector<uint8_t> seal(std::span<const uint8_t> plain, std::string_view secret) {
    const auto key = derive_key(secret);
    std::vector<uint8_t> out(kHeader + plain.size() + kMac);
    std::memcpy(out.data(), "GCLB", 4);
    out[4] = 1;
    std::random_device rd;
    for (size_t i = 0; i < kNonce; i += 4) {
        const uint32_t r = rd();
        for (size_t j = 0; j < 4; ++j) out[5 + i + j] = uint8_t(r >> (8 * j));
    }
    std::memcpy(out.data() + kHeader, plain.data(), plain.size());
    detail::keystream_xor(key, out.data() + 5, out.data() + kHeader, plain.size());
    detail::mac(key, out.data() + 5, out.data() + kHeader, plain.size(), out.data() + kHeader + plain.size());
    return out;
}

inline std::vector<uint8_t> open(std::span<const uint8_t> blob, std::string_view secret) {
    if (!is_sealed(blob) || blob[4] != 1) throw std::runtime_error("gc_libseal: not a sealed library");
    const auto key = derive_key(secret);
    const size_t n = blob.size() - kHeader - kMac;
    uint8_t tag[kMac];
    detail::mac(key, blob.data() + 5, blob.data() + kHeader, n, tag);
    uint8_t diff = 0;
    for (size_t i = 0; i < kMac; ++i) diff |= uint8_t(tag[i] ^ blob[kHeader + n + i]);
    if (diff) throw std::runtime_error("gc_libseal: authentication failed (wrong key or tampered library)");
    std::vector<uint8_t> out(blob.begin() + kHeader, blob.begin() + kHeader + n);
    detail::keystream_xor(key, blob.data() + 5, out.data(), n);
    return out;
}

} // namespace gc_libseal
#endif
