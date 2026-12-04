// MIT License
// Copyright (c) 2026 Anthony Matarazzo

#ifndef GENETIC_CIPHER_PQC_CRYPTO_HPP
#define GENETIC_CIPHER_PQC_CRYPTO_HPP

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/buffer.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace genetic_cipher::pqc {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

struct PKeyDeleter { void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); } };
struct PKeyCtxDeleter { void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); } };
struct MdCtxDeleter { void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); } };
struct KdfCtxDeleter { void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); } };
struct BioDeleter { void operator()(BIO* p) const noexcept { BIO_free(p); } };
using PKey = std::unique_ptr<EVP_PKEY, PKeyDeleter>;
using PKeyCtx = std::unique_ptr<EVP_PKEY_CTX, PKeyCtxDeleter>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;
using KdfCtx = std::unique_ptr<EVP_KDF_CTX, KdfCtxDeleter>;
using Bio = std::unique_ptr<BIO, BioDeleter>;

inline std::string openssl_error(const char* what) {
    unsigned long error = ERR_get_error();
    char buffer[256]{};
    if (error) ERR_error_string_n(error, buffer, sizeof(buffer));
    return std::string(what) + (error ? ": " + std::string(buffer) : "");
}

inline void require(bool ok, const char* what) {
    if (!ok) throw std::runtime_error(openssl_error(what));
}

inline void append(Bytes& out, View in) {
    out.insert(out.end(), in.begin(), in.end());
}

inline void put_u32(Bytes& out, std::uint32_t value) {
    for (int i = 3; i >= 0; --i)
        out.push_back(static_cast<std::uint8_t>(value >> (i * 8)));
}

inline void put_u64(Bytes& out, std::uint64_t value) {
    for (int i = 7; i >= 0; --i)
        out.push_back(static_cast<std::uint8_t>(value >> (i * 8)));
}

inline std::uint32_t get_u32(View bytes, std::size_t& pos) {
    if (pos > bytes.size() || bytes.size() - pos < 4)
        throw std::runtime_error("Truncated PQC envelope");
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) value = (value << 8) | bytes[pos++];
    return value;
}

inline std::uint64_t get_u64(View bytes, std::size_t& pos) {
    if (pos > bytes.size() || bytes.size() - pos < 8)
        throw std::runtime_error("Truncated PQC envelope");
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | bytes[pos++];
    return value;
}

struct KeyPair {
    PKey private_key;
    PKey public_key;
};

inline Bytes export_public_key_der(EVP_PKEY* key) {
    if (!key) throw std::invalid_argument("Missing public key");
    int length = i2d_PUBKEY(key, nullptr);
    require(length > 0, "Public-key DER sizing failed");
    Bytes der(static_cast<std::size_t>(length));
    unsigned char* cursor = der.data();
    require(i2d_PUBKEY(key, &cursor) == length, "Public-key DER export failed");
    return der;
}

inline PKey import_public_key_der(View der) {
    if (der.empty() || der.size() > static_cast<std::size_t>(LONG_MAX))
        throw std::invalid_argument("Invalid public-key DER size");
    const unsigned char* cursor = der.data();
    EVP_PKEY* key = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(der.size()));
    if (!key || cursor != der.data() + der.size()) {
        EVP_PKEY_free(key);
        throw std::runtime_error(openssl_error("Public-key DER import failed"));
    }
    return PKey(key);
}

inline std::string export_public_key_pem(EVP_PKEY* key) {
    if (!key) throw std::invalid_argument("Missing public key");
    Bio bio(BIO_new(BIO_s_mem()));
    require(bool(bio), "Public-key PEM buffer allocation failed");
    require(PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Public-key PEM export failed");
    BUF_MEM* memory = nullptr;
    BIO_get_mem_ptr(bio.get(), &memory);
    require(memory != nullptr, "Public-key PEM buffer unavailable");
    return std::string(memory->data, memory->length);
}

inline PKey import_public_key_pem(std::string_view pem) {
    if (pem.empty() || pem.size() > static_cast<std::size_t>(INT_MAX))
        throw std::invalid_argument("Invalid public-key PEM size");
    Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    require(bool(bio), "Public-key PEM buffer allocation failed");
    EVP_PKEY* key = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    require(key != nullptr, "Public-key PEM import failed");
    return PKey(key);
}

inline void validate_private_export(EVP_PKEY* key, std::string_view password) {
    if (!key) throw std::invalid_argument("Missing private key");
    if (password.empty() || password.size() > static_cast<std::size_t>(INT_MAX))
        throw std::invalid_argument("Private-key export requires a non-empty passphrase");
}

inline Bytes encrypted_private_key_der(EVP_PKEY* key, std::string_view password) {
    validate_private_export(key, password);
    using P8Info = std::unique_ptr<PKCS8_PRIV_KEY_INFO,
                                  decltype(&PKCS8_PRIV_KEY_INFO_free)>;
    using X509Sig = std::unique_ptr<X509_SIG, decltype(&X509_SIG_free)>;
    P8Info info(EVP_PKEY2PKCS8(key), PKCS8_PRIV_KEY_INFO_free);
    require(bool(info), "Private-key PKCS#8 conversion failed");
    X509Sig encrypted(PKCS8_encrypt(
        -1, EVP_aes_256_cbc(), password.data(), static_cast<int>(password.size()),
        nullptr, 0, 200000, info.get()), X509_SIG_free);
    require(bool(encrypted), "Private-key encryption failed");
    const int length = i2d_X509_SIG(encrypted.get(), nullptr);
    require(length > 0, "Private-key DER sizing failed");
    Bytes der(static_cast<std::size_t>(length));
    unsigned char* cursor = der.data();
    require(i2d_X509_SIG(encrypted.get(), &cursor) == length,
            "Private-key DER encoding failed");
    return der;
}

inline std::string export_private_key_pem(EVP_PKEY* key, std::string_view password) {
    const Bytes der = encrypted_private_key_der(key, password);
    Bio bio(BIO_new(BIO_s_mem()));
    require(bool(bio), "Private-key PEM buffer allocation failed");
    require(PEM_write_bio(bio.get(), "ENCRYPTED PRIVATE KEY", nullptr,
                          der.data(), static_cast<long>(der.size())) > 0,
            "Encrypted private-key PEM export failed");
    BUF_MEM* memory = nullptr;
    BIO_get_mem_ptr(bio.get(), &memory);
    require(memory != nullptr, "Private-key PEM buffer unavailable");
    return std::string(memory->data, memory->length);
}

inline Bytes export_private_key_der(EVP_PKEY* key, std::string_view password) {
    return encrypted_private_key_der(key, password);
}

inline PKey import_private_key_der(View der, std::string_view password) {
    if (der.empty() || der.size() > static_cast<std::size_t>(LONG_MAX))
        throw std::invalid_argument("Invalid private-key DER size");
    if (password.empty() || password.size() > static_cast<std::size_t>(INT_MAX))
        throw std::invalid_argument("Private-key import requires a non-empty passphrase");
    const unsigned char* cursor = der.data();
    X509_SIG* raw_encrypted = d2i_X509_SIG(nullptr, &cursor, static_cast<long>(der.size()));
    if (!raw_encrypted || cursor != der.data() + der.size()) {
        X509_SIG_free(raw_encrypted);
        throw std::runtime_error(openssl_error("Encrypted private-key DER import failed"));
    }
    std::unique_ptr<X509_SIG, decltype(&X509_SIG_free)> encrypted(raw_encrypted, X509_SIG_free);
    PKCS8_PRIV_KEY_INFO* raw_info = PKCS8_decrypt(
        encrypted.get(), password.data(), static_cast<int>(password.size()));
    require(raw_info != nullptr, "Encrypted private-key DER decryption failed");
    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)>
        info(raw_info, PKCS8_PRIV_KEY_INFO_free);
    EVP_PKEY* key = EVP_PKCS82PKEY(info.get());
    require(key != nullptr, "Private-key DER import failed");
    return PKey(key);
}

inline PKey import_private_key_pem(std::string_view pem, std::string_view password) {
    if (pem.empty() || pem.size() > static_cast<std::size_t>(INT_MAX))
        throw std::invalid_argument("Invalid private-key PEM size");
    if (password.empty() || password.size() > static_cast<std::size_t>(INT_MAX))
        throw std::invalid_argument("Private-key import requires a non-empty passphrase");
    Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    require(bool(bio), "Private-key PEM buffer allocation failed");
    std::string passphrase(password);
    EVP_PKEY* key = PEM_read_bio_PrivateKey(
        bio.get(), nullptr, nullptr, passphrase.data());
    require(key != nullptr, "Encrypted private-key PEM import failed");
    return PKey(key);
}

inline PKey public_only_copy(EVP_PKEY* key) {
    Bytes der = export_public_key_der(key);
    return import_public_key_der(der);
}

inline KeyPair generate_mlkem1024_keypair() {
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr));
    require(bool(ctx), "ML-KEM-1024 provider unavailable");
    require(EVP_PKEY_keygen_init(ctx.get()) > 0, "ML-KEM keygen init failed");
    EVP_PKEY* raw = nullptr;
    require(EVP_PKEY_keygen(ctx.get(), &raw) > 0, "ML-KEM keygen failed");
    PKey private_key(raw);
    PKey public_key = public_only_copy(private_key.get());
    return {std::move(private_key), std::move(public_key)};
}

inline KeyPair generate_mldsa87_keypair() {
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-87", nullptr));
    require(bool(ctx), "ML-DSA-87 provider unavailable");
    require(EVP_PKEY_keygen_init(ctx.get()) > 0, "ML-DSA keygen init failed");
    EVP_PKEY* raw = nullptr;
    require(EVP_PKEY_keygen(ctx.get(), &raw) > 0, "ML-DSA keygen failed");
    PKey private_key(raw);
    PKey public_key = public_only_copy(private_key.get());
    return {std::move(private_key), std::move(public_key)};
}

struct Secret32 {
    std::array<std::uint8_t, 32> value{};
    ~Secret32() { OPENSSL_cleanse(value.data(), value.size()); }
};

struct Encapsulation {
    Bytes ciphertext;
    Secret32 shared_secret;
};

inline Encapsulation mlkem1024_encapsulate(EVP_PKEY* public_key) {
    if (!public_key || EVP_PKEY_is_a(public_key, "ML-KEM-1024") != 1)
        throw std::invalid_argument("Expected an ML-KEM-1024 public key");
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, public_key, nullptr));
    require(bool(ctx), "ML-KEM context creation failed");
    require(EVP_PKEY_encapsulate_init(ctx.get(), nullptr) > 0,
            "ML-KEM encapsulation init failed");
    std::size_t ciphertext_length = 0, secret_length = 0;
    require(EVP_PKEY_encapsulate(ctx.get(), nullptr, &ciphertext_length,
                                 nullptr, &secret_length) > 0,
            "ML-KEM output sizing failed");
    if (secret_length != 32)
        throw std::runtime_error("Unexpected ML-KEM-1024 shared-secret size");
    Encapsulation result;
    result.ciphertext.resize(ciphertext_length);
    require(EVP_PKEY_encapsulate(ctx.get(), result.ciphertext.data(), &ciphertext_length,
                                 result.shared_secret.value.data(), &secret_length) > 0,
            "ML-KEM encapsulation failed");
    if (secret_length != result.shared_secret.value.size())
        throw std::runtime_error("Unexpected ML-KEM-1024 shared-secret size");
    result.ciphertext.resize(ciphertext_length);
    return result;
}

inline Secret32 mlkem1024_decapsulate(EVP_PKEY* private_key, View ciphertext) {
    if (!private_key || EVP_PKEY_is_a(private_key, "ML-KEM-1024") != 1)
        throw std::invalid_argument("Expected an ML-KEM-1024 private key");
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, private_key, nullptr));
    require(bool(ctx), "ML-KEM context creation failed");
    require(EVP_PKEY_decapsulate_init(ctx.get(), nullptr) > 0,
            "ML-KEM decapsulation init failed");
    Secret32 secret;
    std::size_t secret_length = secret.value.size();
    require(EVP_PKEY_decapsulate(ctx.get(), secret.value.data(), &secret_length,
                                 ciphertext.data(), ciphertext.size()) > 0,
            "ML-KEM decapsulation failed");
    if (secret_length != secret.value.size())
        throw std::runtime_error("Unexpected ML-KEM shared-secret size");
    return secret;
}

inline Secret32 hkdf_sha384(View input, View salt, View info) {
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
            const_cast<std::uint8_t*>(input.data()), input.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            const_cast<std::uint8_t*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
            const_cast<std::uint8_t*>(info.data()), info.size()),
        OSSL_PARAM_construct_end()
    };
    Secret32 key;
    require(EVP_KDF_derive(ctx.get(), key.value.data(), key.value.size(), params) > 0,
            "HKDF-SHA384 derivation failed");
    return key;
}

inline Bytes aes256gcm_encrypt(View key, View nonce, View aad, View plaintext,
                               std::array<std::uint8_t, 16>& tag) {
    if (key.size() != 32 || nonce.size() != 12)
        throw std::invalid_argument("AES-256-GCM key/nonce size");
    if (plaintext.size() > static_cast<std::size_t>(INT_MAX) ||
        aad.size() > static_cast<std::size_t>(INT_MAX))
        throw std::length_error("AES-GCM input too large");
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "AES-GCM context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
        ctx(raw, EVP_CIPHER_CTX_free);
    require(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1,
            "AES-GCM init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1,
            "AES-GCM nonce setup failed");
    require(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
            "AES-GCM key setup failed");
    int count = 0;
    if (!aad.empty())
        require(EVP_EncryptUpdate(ctx.get(), nullptr, &count, aad.data(),
                                  static_cast<int>(aad.size())) == 1, "AES-GCM AAD failed");
    Bytes output(plaintext.size() + 16);
    int written = 0;
    if (!plaintext.empty()) {
        require(EVP_EncryptUpdate(ctx.get(), output.data(), &count, plaintext.data(),
                                  static_cast<int>(plaintext.size())) == 1,
                "AES-GCM encrypt failed");
        written = count;
    }
    require(EVP_EncryptFinal_ex(ctx.get(), output.data() + written, &count) == 1,
            "AES-GCM final failed");
    written += count;
    output.resize(static_cast<std::size_t>(written));
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) == 1,
            "AES-GCM tag extraction failed");
    return output;
}

inline Bytes aes256gcm_decrypt(View key, View nonce, View aad, View ciphertext, View tag) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16)
        throw std::invalid_argument("AES-256-GCM key/nonce/tag size");
    if (ciphertext.size() > static_cast<std::size_t>(INT_MAX) ||
        aad.size() > static_cast<std::size_t>(INT_MAX))
        throw std::length_error("AES-GCM input too large");
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    require(raw != nullptr, "AES-GCM context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
        ctx(raw, EVP_CIPHER_CTX_free);
    require(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1,
            "AES-GCM init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1,
            "AES-GCM nonce setup failed");
    require(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
            "AES-GCM key setup failed");
    int count = 0;
    if (!aad.empty())
        require(EVP_DecryptUpdate(ctx.get(), nullptr, &count, aad.data(),
                                  static_cast<int>(aad.size())) == 1, "AES-GCM AAD failed");
    Bytes output(ciphertext.size() + 16);
    int written = 0;
    if (!ciphertext.empty()) {
        require(EVP_DecryptUpdate(ctx.get(), output.data(), &count, ciphertext.data(),
                                  static_cast<int>(ciphertext.size())) == 1,
                "AES-GCM decrypt failed");
        written = count;
    }
    std::array<std::uint8_t, 16> tag_copy{};
    std::memcpy(tag_copy.data(), tag.data(), tag_copy.size());
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag_copy.data()) == 1,
            "AES-GCM tag setup failed");
    if (EVP_DecryptFinal_ex(ctx.get(), output.data() + written, &count) != 1)
        throw std::runtime_error("PQC envelope authentication failed (wrong key or modified data)");
    written += count;
    output.resize(static_cast<std::size_t>(written));
    return output;
}

inline Bytes seal(EVP_PKEY* recipient_public_key, View plaintext, View external_aad = {}) {
    auto kem = mlkem1024_encapsulate(recipient_public_key);
    std::array<std::uint8_t, 12> nonce{};
    require(RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) == 1,
            "CSPRNG nonce generation failed");
    static constexpr std::uint8_t info_raw[] =
        "genetic_cipher/pqc-envelope/v1/aes-256-gcm";
    Secret32 key = hkdf_sha384(kem.shared_secret.value, nonce,
                               View(info_raw, sizeof(info_raw) - 1));
    if (kem.ciphertext.size() > UINT32_MAX)
        throw std::length_error("KEM ciphertext too large");
    Bytes header{'G','C','P','Q',1,1,0,0};
    put_u32(header, static_cast<std::uint32_t>(kem.ciphertext.size()));
    append(header, nonce);
    put_u64(header, plaintext.size());
    Bytes aad = header;
    append(aad, kem.ciphertext);
    append(aad, external_aad);
    std::array<std::uint8_t, 16> tag{};
    Bytes ciphertext = aes256gcm_encrypt(key.value, nonce, aad, plaintext, tag);
    Bytes output = header;
    append(output, kem.ciphertext);
    append(output, ciphertext);
    append(output, tag);
    return output;
}

inline Bytes open(EVP_PKEY* recipient_private_key, View envelope, View external_aad = {}) {
    constexpr std::size_t fixed = 8 + 4 + 12 + 8;
    if (!recipient_private_key ||
        EVP_PKEY_is_a(recipient_private_key, "ML-KEM-1024") != 1)
        throw std::invalid_argument("Expected an ML-KEM-1024 private key");
    if (envelope.size() < fixed + 16 ||
        std::memcmp(envelope.data(), "GCPQ", 4) != 0)
        throw std::runtime_error("Invalid PQC envelope");
    if (envelope[4] != 1 || envelope[5] != 1 ||
        envelope[6] != 0 || envelope[7] != 0)
        throw std::runtime_error("Unsupported PQC envelope version/algorithm");
    std::size_t pos = 8;
    const std::uint32_t kem_length = get_u32(envelope, pos);
    if (envelope.size() - pos < 12)
        throw std::runtime_error("Truncated PQC nonce");
    View nonce = envelope.subspan(pos, 12);
    pos += 12;
    const std::uint64_t ciphertext_length = get_u64(envelope, pos);
    if (kem_length > envelope.size() - pos)
        throw std::runtime_error("Invalid KEM ciphertext length");
    View kem_ciphertext = envelope.subspan(pos, kem_length);
    pos += kem_length;
    const std::size_t remaining = envelope.size() - pos;
    if (ciphertext_length > remaining || remaining - static_cast<std::size_t>(ciphertext_length) != 16)
        throw std::runtime_error("Invalid ciphertext length");
    View ciphertext = envelope.subspan(pos, static_cast<std::size_t>(ciphertext_length));
    pos += static_cast<std::size_t>(ciphertext_length);
    View tag = envelope.subspan(pos, 16);

    Secret32 secret = mlkem1024_decapsulate(recipient_private_key, kem_ciphertext);
    static constexpr std::uint8_t info_raw[] =
        "genetic_cipher/pqc-envelope/v1/aes-256-gcm";
    Secret32 key = hkdf_sha384(secret.value, nonce, View(info_raw, sizeof(info_raw) - 1));
    View header = envelope.first(fixed);
    Bytes aad(header.begin(), header.end());
    append(aad, kem_ciphertext);
    append(aad, external_aad);
    return aes256gcm_decrypt(key.value, nonce, aad, ciphertext, tag);
}

inline Bytes mldsa87_sign(EVP_PKEY* private_key, View message) {
    if (!private_key || EVP_PKEY_is_a(private_key, "ML-DSA-87") != 1)
        throw std::invalid_argument("Expected an ML-DSA-87 private key");
    MdCtx ctx(EVP_MD_CTX_new());
    require(bool(ctx), "ML-DSA signing context allocation failed");
    require(EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                  private_key, nullptr) == 1,
            "ML-DSA signing init failed");
    std::size_t signature_length = 0;
    require(EVP_DigestSign(ctx.get(), nullptr, &signature_length,
                           message.data(), message.size()) == 1,
            "ML-DSA signature sizing failed");
    Bytes signature(signature_length);
    require(EVP_DigestSign(ctx.get(), signature.data(), &signature_length,
                           message.data(), message.size()) == 1,
            "ML-DSA signing failed");
    signature.resize(signature_length);
    return signature;
}

inline bool mldsa87_verify(EVP_PKEY* public_key, View message, View signature) {
    if (!public_key || EVP_PKEY_is_a(public_key, "ML-DSA-87") != 1)
        throw std::invalid_argument("Expected an ML-DSA-87 public key");
    MdCtx ctx(EVP_MD_CTX_new());
    require(bool(ctx), "ML-DSA verification context allocation failed");
    require(EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                    public_key, nullptr) == 1,
            "ML-DSA verification init failed");
    const int result = EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                                        message.data(), message.size());
    if (result < 0) throw std::runtime_error(openssl_error("ML-DSA verification error"));
    return result == 1;
}

} // namespace genetic_cipher::pqc

#endif
