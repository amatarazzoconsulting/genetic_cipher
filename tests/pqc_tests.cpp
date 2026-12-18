#include "../genetic_cipher.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;
size_t checks = 0;

void check(bool condition, const char* label) {
    ++checks;
    if (!condition) {
        ++failures;
        std::cerr << "FAIL " << label << '\n';
    }
}

template<class Fn>
void expect_error(Fn&& fn, const char* label) {
    try {
        fn();
        check(false, label);
    } catch (const std::exception&) {
        check(true, label);
    }
}

} // namespace

int main() {
    using namespace genetic_cipher;
    using namespace genetic_cipher::pqc;
    constexpr char passphrase[] = "test-only-private-key-passphrase";
    const std::string message = "post-quantum signatures are separate from encryption";
    const View message_view(reinterpret_cast<const std::uint8_t*>(message.data()), message.size());

    auto kem = generate_mlkem1024_keypair();
    auto kem_public_der = export_public_key_der(kem.public_key.get());
    auto kem_public = import_public_key_der(kem_public_der);
    auto kem_public_pem = export_public_key_pem(kem.public_key.get());
    auto kem_public_from_pem = import_public_key_pem(kem_public_pem);
    auto kem_private_der = export_private_key_der(kem.private_key.get(), passphrase);
    auto kem_private_from_der = import_private_key_der(kem_private_der, passphrase);
    auto kem_private_pem = export_private_key_pem(kem.private_key.get(), passphrase);
    auto kem_private_from_pem = import_private_key_pem(kem_private_pem, passphrase);
    expect_error([&] {
        (void)import_private_key_pem(kem_private_pem, "incorrect passphrase");
    }, "private PEM rejects wrong passphrase");
    auto public_key_passed_as_private = import_public_key_der(kem_public_der);
    expect_error([&] {
        GeneticCipher<BitMode::BYTE, TransformPQC<>> invalid_receiver;
        invalid_receiver.set_pqc_private_key(std::move(public_key_passed_as_private));
    }, "public-only key rejected as private key");

    const std::vector<std::uint8_t> source{0, 1, 2, 0, 127, 128, 254, 255};
    const View source_view(source.data(), source.size());
    const auto envelope = seal(kem_public_from_pem.get(), source_view);
    check(open(kem_private_from_pem.get(), envelope) == source,
          "standalone KEM envelope roundtrip");
    auto altered_envelope = envelope;
    altered_envelope.back() ^= 1;
    expect_error([&] { (void)open(kem_private_from_pem.get(), altered_envelope); },
                 "envelope rejects tampering");

    auto signing = generate_mldsa87_keypair();
    auto signature = mldsa87_sign(signing.private_key.get(), message_view);
    check(mldsa87_verify(signing.public_key.get(), message_view, signature),
          "ML-DSA signature verifies");
    auto changed_message = message;
    changed_message[0] ^= 1;
    check(!mldsa87_verify(signing.public_key.get(),
                          View(reinterpret_cast<const std::uint8_t*>(changed_message.data()),
                               changed_message.size()),
                          signature),
          "ML-DSA signature rejects changed message");
    auto signing_private_pem = export_private_key_pem(signing.private_key.get(), passphrase);
    auto signing_private_from_pem = import_private_key_pem(signing_private_pem, passphrase);
    auto signing_public_pem = export_public_key_pem(signing.public_key.get());
    auto signing_public_from_pem = import_public_key_pem(signing_public_pem);
    auto imported_signature = mldsa87_sign(signing_private_from_pem.get(), message_view);
    check(mldsa87_verify(signing_public_from_pem.get(), message_view, imported_signature),
          "ML-DSA PEM key import roundtrip");

    GeneticCipher<BitMode::BYTE, PushMode, BitwiseXor<>, PopMode, TransformPQC<>> encryptor;
    GeneticCipher<BitMode::BYTE, PushMode, BitwiseXor<>, PopMode, TransformPQC<>> decryptor;
    encryptor.set_password("same-transform-seed");
    decryptor.set_password("same-transform-seed");
    encryptor.settings().minimum_encrypted_size = 0;
    decryptor.settings().minimum_encrypted_size = 0;
    encryptor.set_pqc_public_key(std::move(kem_public));
    decryptor.set_pqc_private_key(std::move(kem_private_from_der));
    container_t input(128, BitMode::BIT_3);
    const std::array<std::uint64_t, 6> values{0, 1, 7, 3, 5, 6};
    input.append_elements(values.data(), values.size());
    auto ciphertext = encryptor.encrypt(input);
    check(ciphertext.global_mode() == BitMode::BYTE, "PQC stage emits byte-mode envelope");
    auto plaintext = decryptor.decrypt(ciphertext);
    check(plaintext.global_mode() == BitMode::BIT_3 &&
          plaintext.to_elements() == std::vector<std::uint64_t>(values.begin(), values.end()),
          "PQC transform restores packed container and prior operation");
    check(encryptor.encrypt(input).to_bytes() != ciphertext.to_bytes(),
          "PQC envelopes use fresh randomness");
    auto tampered = ciphertext.clone();
    tampered.set_element(0, tampered.get_element(0) ^ 1);
    expect_error([&] { (void)decryptor.decrypt(tampered); },
                 "GeneticCipher PQC stage rejects tampering");

    auto archive_keys = generate_mlkem1024_keypair();
    GeneticCipher<BitMode::BYTE, TransformPQC<>> archive_encryptor;
    GeneticCipher<BitMode::BYTE, TransformPQC<>> archive_decryptor;
    archive_encryptor.set_pqc_public_key(std::move(archive_keys.public_key));
    archive_decryptor.set_pqc_private_key(std::move(archive_keys.private_key));

    const auto root = std::filesystem::temp_directory_path() /
        ("genetic_cipher_pqc_tests_" + std::to_string(std::chrono::steady_clock::now()
                                                           .time_since_epoch().count()));
    const auto input_file = root / "input.bin";
    const auto archive_file = root / "archive.gc";
    const auto output_dir = root / "restored";
    const auto output_file = output_dir / input_file.filename();
    std::filesystem::create_directories(root);
    {
        std::ofstream file(input_file, std::ios::binary);
        file.write(reinterpret_cast<const char*>(source.data()),
                   static_cast<std::streamsize>(source.size()));
    }
    archive_encryptor.add_input_file(input_file.string());
    archive_encryptor.encrypt_streaming(archive_file.string());
    archive_decryptor.decrypt_streaming(archive_file.string(), output_dir.string());
    std::vector<std::uint8_t> restored(source.size());
    {
        std::ifstream file(output_file, std::ios::binary);
        file.read(reinterpret_cast<char*>(restored.data()),
                  static_cast<std::streamsize>(restored.size()));
        check(file.gcount() == static_cast<std::streamsize>(restored.size()) &&
              restored == source,
              "PQC archive streaming roundtrip");
    }
    std::filesystem::remove_all(root);

    std::cout << checks << " checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
