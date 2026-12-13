// pqc_crypto.hpp
// MIT License
// Copyright (c) 2026 Anthony Matarazzo
//
// Post-quantum envelope layer for genetic_cipher.
// Requires OpenSSL 3.5+ with a provider implementing ML-KEM-1024 and ML-DSA-87.
// This is an EVP integration layer; it deliberately does not implement PQC math.

#ifndef GENETIC_CIPHER_PQC_CRYPTO_HPP
#define GENETIC_CIPHER_PQC_CRYPTO_HPP

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/x509.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>

namespace genetic_cipher::pqc {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

struct PKeyDeleter { void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); } };
struct PKeyCtxDeleter { void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); } };
struct MdCtxDeleter { void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); } };
struct KdfCtxDeleter { void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); } };
using PKey = std::unique_ptr<EVP_PKEY, PKeyDeleter>;
using PKeyCtx = std::unique_ptr<EVP_PKEY_CTX, PKeyCtxDeleter>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;
using KdfCtx = std::unique_ptr<EVP_KDF_CTX, KdfCtxDeleter>;

inline std::string openssl_error(const char* what) {
    unsigned long e = ERR_get_error();
    char buffer[256]{};
    if (e) ERR_error_string_n(e, buffer, sizeof(buffer));
    return std::string(what) + (e ? ": " + std::string(buffer) : "");
}
inline void require(bool ok, const char* what) {
    if (!ok) throw std::runtime_error(openssl_error(what));
}
inline void put_u32(Bytes& b, std::uint32_t v) {
    for (int i = 3; i >= 0; --i) b.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
}
inline void put_u64(Bytes& b, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) b.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
}
inline std::uint32_t get_u32(View b, std::size_t& p) {
    if (b.size() - p < 4) throw std::runtime_error("Truncated PQC envelope");
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v = (v << 8) | b[p++];
    return v;
}
inline std::uint64_t get_u64(View b, std::size_t& p) {
    if (b.size() - p < 8) throw std::runtime_error("Truncated PQC envelope");
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | b[p++];
    return v;
}
inline void append(Bytes& out, View in) {
    out.insert(out.end(), in.begin(), in.end());
}

struct KeyPair {
    PKey private_key;
    PKey public_key;
};

inline Bytes export_public_key_der(EVP_PKEY* key) {
    int len = i2d_PUBKEY(key, nullptr);
    require(len > 0, "Public-key DER sizing failed");
    Bytes der(static_cast<std::size_t>(len));
    unsigned char* cursor = der.data();
    require(i2d_PUBKEY(key, &cursor) == len, "Public-key DER export failed");
    return der;
}
inline PKey import_public_key_der(View der) {
    if (der.empty() || der.size() > static_cast<std::size_t>(LONG_MAX))
        throw std::invalid_argument("Invalid public-key DER size");
    const unsigned char* cursor = der.data();
    EVP_PKEY* key = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(der.size()));
    require(key != nullptr && cursor == der.data() + der.size(), "Public-key DER import failed");
    return PKey(key);
}

inline PKey public_only_copy(EVP_PKEY* key) {
    int len = i2d_PUBKEY(key, nullptr);
    require(len > 0, "Public-key DER sizing failed");
    Bytes der(static_cast<std::size_t>(len));
    unsigned char* cursor = der.data();
    require(i2d_PUBKEY(key, &cursor) == len, "Public-key DER export failed");
    const unsigned char* read_cursor = der.data();
    EVP_PKEY* pub = d2i_PUBKEY(nullptr, &read_cursor, len);
    require(pub != nullptr, "Public-key DER import failed");
    return PKey(pub);
}

inline KeyPair generate_mlkem1024_keypair() {
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr));
    require(bool(ctx), "ML-KEM-1024 provider unavailable");
    require(EVP_PKEY_keygen_init(ctx.get()) > 0, "ML-KEM keygen init failed");
    EVP_PKEY* raw = nullptr;
    require(EVP_PKEY_keygen(ctx.get(), &raw) > 0, "ML-KEM keygen failed");
    PKey priv(raw);
    PKey pub = public_only_copy(priv.get());
    return {std::move(priv), std::move(pub)};
}

inline KeyPair generate_mldsa87_keypair() {
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-87", nullptr));
    require(bool(ctx), "ML-DSA-87 provider unavailable");
    require(EVP_PKEY_keygen_init(ctx.get()) > 0, "ML-DSA keygen init failed");
    EVP_PKEY* raw = nullptr;
    require(EVP_PKEY_keygen(ctx.get(), &raw) > 0, "ML-DSA keygen failed");
    PKey priv(raw);
    PKey pub = public_only_copy(priv.get());
    return {std::move(priv), std::move(pub)};
}

struct Encapsulation {
    Bytes ciphertext;
    std::array<std::uint8_t, 32> shared_secret{};
};

inline Encapsulation mlkem1024_encapsulate(EVP_PKEY* recipient_public_key) {
    if (!recipient_public_key) throw std::invalid_argument("Missing ML-KEM public key");
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, recipient_public_key, nullptr));
    require(bool(ctx), "ML-KEM context creation failed");
    require(EVP_PKEY_encapsulate_init(ctx.get(), nullptr) > 0, "ML-KEM encapsulation init failed");
    std::size_t ct_len = 0, ss_len = 0;
    require(EVP_PKEY_encapsulate(ctx.get(), nullptr, &ct_len, nullptr, &ss_len) > 0,
            "ML-KEM output sizing failed");
    if (ss_len != 32) throw std::runtime_error("Unexpected ML-KEM-1024 shared-secret size");
    Encapsulation out;
    out.ciphertext.resize(ct_len);
    require(EVP_PKEY_encapsulate(ctx.get(), out.ciphertext.data(), &ct_len,
                                 out.shared_secret.data(), &ss_len) > 0,
            "ML-KEM encapsulation failed");
    out.ciphertext.resize(ct_len);
    return out;
}

inline std::array<std::uint8_t, 32>
mlkem1024_decapsulate(EVP_PKEY* recipient_private_key, View kem_ciphertext) {
    if (!recipient_private_key) throw std::invalid_argument("Missing ML-KEM private key");
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, recipient_private_key, nullptr));
    require(bool(ctx), "ML-KEM context creation failed");
    require(EVP_PKEY_decapsulate_init(ctx.get(), nullptr) > 0, "ML-KEM decapsulation init failed");
    std::size_t ss_len = 32;
    std::array<std::uint8_t, 32> secret{};
    require(EVP_PKEY_decapsulate(ctx.get(), secret.data(), &ss_len,
                                 kem_ciphertext.data(), kem_ciphertext.size()) > 0,
            "ML-KEM decapsulation failed");
    if (ss_len != secret.size()) throw std::runtime_error("Unexpected ML-KEM shared-secret size");
    return secret;
}

inline std::array<std::uint8_t, 32>
hkdf_sha384(View ikm, View salt, View info) {
    EVP_KDF* raw_kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    require(raw_kdf != nullptr, "HKDF provider unavailable");
    KdfCtx ctx(EVP_KDF_CTX_new(raw_kdf));
    EVP_KDF_free(raw_kdf);
    require(bool(ctx), "HKDF context creation failed");

    char digest[] = "SHA384";
    char mode[] = "EXTRACT_AND_EXPAND";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            const_cast<std::uint8_t*>(ikm.data()), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            const_cast<std::uint8_t*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
            const_cast<std::uint8_t*>(info.data()), info.size()),
        OSSL_PARAM_construct_end()
    };
    std::array<std::uint8_t, 32> key{};
    require(EVP_KDF_derive(ctx.get(), key.data(), key.size(), params) > 0,
            "HKDF-SHA384 derivation failed");
    return key;
}

inline Bytes aes256gcm_encrypt(View key, View nonce, View aad, View plaintext,
                               std::array<std::uint8_t, 16>& tag) {
    if (key.size() != 32 || nonce.size() != 12) throw std::invalid_argument("AES-256-GCM key/nonce size");
    if (plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::length_error("AES-GCM input too large");
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "AES-GCM context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(raw, EVP_CIPHER_CTX_free);
    require(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1,
            "AES-GCM init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1,
            "AES-GCM nonce setup failed");
    require(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
            "AES-GCM key setup failed");
    int n = 0;
    if (!aad.empty()) require(EVP_EncryptUpdate(ctx.get(), nullptr, &n, aad.data(),
                                               static_cast<int>(aad.size())) == 1, "AES-GCM AAD failed");
    Bytes out(plaintext.size() + 16);
    int written = 0;
    if (!plaintext.empty()) {
        require(EVP_EncryptUpdate(ctx.get(), out.data(), &n, plaintext.data(),
                                  static_cast<int>(plaintext.size())) == 1, "AES-GCM encrypt failed");
        written = n;
    }
    require(EVP_EncryptFinal_ex(ctx.get(), out.data() + written, &n) == 1, "AES-GCM final failed");
    written += n;
    out.resize(static_cast<std::size_t>(written));
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) == 1,
            "AES-GCM tag extraction failed");
    return out;
}

inline Bytes aes256gcm_decrypt(View key, View nonce, View aad, View ciphertext, View tag) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16)
        throw std::invalid_argument("AES-256-GCM key/nonce/tag size");
    if (ciphertext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::length_error("AES-GCM input too large");
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "AES-GCM context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(raw, EVP_CIPHER_CTX_free);
    require(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1,
            "AES-GCM init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1,
            "AES-GCM nonce setup failed");
    require(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
            "AES-GCM key setup failed");
    int n = 0;
    if (!aad.empty()) require(EVP_DecryptUpdate(ctx.get(), nullptr, &n, aad.data(),
                                               static_cast<int>(aad.size())) == 1, "AES-GCM AAD failed");
    Bytes out(ciphertext.size() + 16);
    int written = 0;
    if (!ciphertext.empty()) {
        require(EVP_DecryptUpdate(ctx.get(), out.data(), &n, ciphertext.data(),
                                  static_cast<int>(ciphertext.size())) == 1, "AES-GCM decrypt failed");
        written = n;
    }
    std::array<std::uint8_t, 16> tag_copy{};
    std::memcpy(tag_copy.data(), tag.data(), tag_copy.size());
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag_copy.data()) == 1,
            "AES-GCM tag setup failed");
    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + written, &n) != 1)
        throw std::runtime_error("PQC envelope authentication failed (wrong key, AAD, or modified data)");
    written += n;
    out.resize(static_cast<std::size_t>(written));
    return out;
}

// Envelope v1:
// "GCPQ" | version:u8 | kem_id:u8 | flags:u16 | kem_ct_len:u32 |
// nonce[12] | ciphertext_len:u64 | kem_ciphertext | ciphertext | tag[16]
// Caller-supplied AAD is authenticated in addition to the complete fixed header
// and KEM ciphertext. The same AAD must be supplied when opening.
inline Bytes seal(EVP_PKEY* recipient_mlkem_public_key, View plaintext, View external_aad = {}) {
    auto kem = mlkem1024_encapsulate(recipient_mlkem_public_key);
    std::array<std::uint8_t, 12> nonce{};
    require(RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) == 1, "CSPRNG nonce generation failed");
    static constexpr std::uint8_t info_raw[] = "genetic_cipher/pqc-envelope/v1/aes-256-gcm";
    auto key = hkdf_sha384(kem.shared_secret, nonce, View(info_raw, sizeof(info_raw) - 1));

    if (kem.ciphertext.size() > UINT32_MAX) throw std::length_error("KEM ciphertext too large");
    Bytes header{'G','C','P','Q',1,1,0,0};
    put_u32(header, static_cast<std::uint32_t>(kem.ciphertext.size()));
    append(header, nonce);
    put_u64(header, plaintext.size());
    Bytes aad = header;
    append(aad, kem.ciphertext);
    append(aad, external_aad);

    std::array<std::uint8_t, 16> tag{};
    Bytes ciphertext = aes256gcm_encrypt(key, nonce, aad, plaintext, tag);
    Bytes out = header;
    append(out, kem.ciphertext);
    append(out, ciphertext);
    append(out, tag);
    OPENSSL_cleanse(kem.shared_secret.data(), kem.shared_secret.size());
    OPENSSL_cleanse(key.data(), key.size());
    return out;
}

inline Bytes open(EVP_PKEY* recipient_mlkem_private_key, View envelope, View external_aad = {}) {
    constexpr std::size_t fixed = 8 + 4 + 12 + 8;
    if (envelope.size() < fixed + 16 || std::memcmp(envelope.data(), "GCPQ", 4) != 0)
        throw std::runtime_error("Invalid PQC envelope");
    if (envelope[4] != 1 || envelope[5] != 1 || envelope[6] != 0 || envelope[7] != 0)
        throw std::runtime_error("Unsupported PQC envelope version/algorithm");
    std::size_t p = 8;
    const auto kem_len = get_u32(envelope, p);
    if (envelope.size() - p < 12) throw std::runtime_error("Truncated PQC nonce");
    View nonce = envelope.subspan(p, 12); p += 12;
    const auto cipher_len = get_u64(envelope, p);
    if (kem_len > envelope.size() - p) throw std::runtime_error("Invalid KEM ciphertext length");
    View kem_ct = envelope.subspan(p, kem_len); p += kem_len;
    if (cipher_len > envelope.size() - p || envelope.size() - p != cipher_len + 16)
        throw std::runtime_error("Invalid ciphertext length");
    View ciphertext = envelope.subspan(p, static_cast<std::size_t>(cipher_len)); p += static_cast<std::size_t>(cipher_len);
    View tag = envelope.subspan(p, 16);

    auto secret = mlkem1024_decapsulate(recipient_mlkem_private_key, kem_ct);
    static constexpr std::uint8_t info_raw[] = "genetic_cipher/pqc-envelope/v1/aes-256-gcm";
    auto key = hkdf_sha384(secret, nonce, View(info_raw, sizeof(info_raw) - 1));
    View header = envelope.first(fixed);
    Bytes aad(header.begin(), header.end());
    append(aad, kem_ct);
    append(aad, external_aad);
    Bytes plain = aes256gcm_decrypt(key, nonce, aad, ciphertext, tag);
    OPENSSL_cleanse(secret.data(), secret.size());
    OPENSSL_cleanse(key.data(), key.size());
    return plain;
}

// ChaCha20-Poly1305 envelope (used by TransformChaCha20Poly1305):
// nonce[12] | ciphertext | tag[16]; AAD is authenticated but not stored.
inline Bytes chacha20poly1305_seal(View key, View plaintext, View aad = {}) {
    if (key.size() != 32) throw std::invalid_argument("ChaCha20-Poly1305 key size");
    if (plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::length_error("ChaCha20-Poly1305 input too large");
    std::array<std::uint8_t, 12> nonce{};
    require(RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) == 1, "CSPRNG nonce generation failed");
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "ChaCha20-Poly1305 context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(raw, EVP_CIPHER_CTX_free);
    require(EVP_EncryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1, "ChaCha20-Poly1305 init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1, "ChaCha20-Poly1305 nonce setup failed");
    require(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1, "ChaCha20-Poly1305 key setup failed");
    int n = 0;
    if (!aad.empty()) require(EVP_EncryptUpdate(ctx.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())) == 1, "ChaCha20-Poly1305 AAD failed");
    Bytes out(12 + plaintext.size() + 16);
    std::memcpy(out.data(), nonce.data(), 12);
    int written = 0;
    if (!plaintext.empty()) {
        require(EVP_EncryptUpdate(ctx.get(), out.data() + 12, &n, plaintext.data(), static_cast<int>(plaintext.size())) == 1, "ChaCha20-Poly1305 encrypt failed");
        written = n;
    }
    require(EVP_EncryptFinal_ex(ctx.get(), out.data() + 12 + written, &n) == 1, "ChaCha20-Poly1305 final failed");
    written += n;
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, 16, out.data() + 12 + written) == 1, "ChaCha20-Poly1305 tag extraction failed");
    out.resize(12 + static_cast<std::size_t>(written) + 16);
    return out;
}

inline Bytes chacha20poly1305_open(View key, View envelope, View aad = {}) {
    if (key.size() != 32) throw std::invalid_argument("ChaCha20-Poly1305 key size");
    if (envelope.size() < 12 + 16) throw std::runtime_error("Truncated ChaCha20-Poly1305 envelope");
    const std::size_t clen = envelope.size() - 12 - 16;
    if (clen > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::length_error("ChaCha20-Poly1305 input too large");
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "ChaCha20-Poly1305 context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(raw, EVP_CIPHER_CTX_free);
    require(EVP_DecryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1, "ChaCha20-Poly1305 init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1, "ChaCha20-Poly1305 nonce setup failed");
    require(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), envelope.data()) == 1, "ChaCha20-Poly1305 key setup failed");
    int n = 0;
    if (!aad.empty()) require(EVP_DecryptUpdate(ctx.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())) == 1, "ChaCha20-Poly1305 AAD failed");
    Bytes out(clen + 16);
    int written = 0;
    if (clen) {
        require(EVP_DecryptUpdate(ctx.get(), out.data(), &n, envelope.data() + 12, static_cast<int>(clen)) == 1, "ChaCha20-Poly1305 decrypt failed");
        written = n;
    }
    std::array<std::uint8_t, 16> tag{};
    std::memcpy(tag.data(), envelope.data() + 12 + clen, 16);
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, 16, tag.data()) == 1, "ChaCha20-Poly1305 tag setup failed");
    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + written, &n) != 1)
        throw std::runtime_error("ChaCha20-Poly1305 authentication failed (wrong key, AAD, or modified data)");
    written += n;
    out.resize(static_cast<std::size_t>(written));
    return out;
}

inline Bytes mldsa87_sign(EVP_PKEY* private_key, View message) {
    if (!private_key) throw std::invalid_argument("Missing ML-DSA-87 private key");
    MdCtx ctx(EVP_MD_CTX_new());
    require(bool(ctx), "ML-DSA signing context allocation failed");
    require(EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                  private_key, nullptr) == 1, "ML-DSA signing init failed");
    std::size_t sig_len = 0;
    require(EVP_DigestSign(ctx.get(), nullptr, &sig_len, message.data(), message.size()) == 1,
            "ML-DSA signature sizing failed");
    Bytes signature(sig_len);
    require(EVP_DigestSign(ctx.get(), signature.data(), &sig_len,
                           message.data(), message.size()) == 1, "ML-DSA signing failed");
    signature.resize(sig_len);
    return signature;
}

inline bool mldsa87_verify(EVP_PKEY* public_key, View message, View signature) {
    if (!public_key) throw std::invalid_argument("Missing ML-DSA-87 public key");
    MdCtx ctx(EVP_MD_CTX_new());
    require(bool(ctx), "ML-DSA verification context allocation failed");
    require(EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                    public_key, nullptr) == 1, "ML-DSA verification init failed");
    const int result = EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                                        message.data(), message.size());
    if (result < 0) throw std::runtime_error(openssl_error("ML-DSA verification error"));
    return result == 1;
}

} // namespace genetic_cipher::pqc
#endif
