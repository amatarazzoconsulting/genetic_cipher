#include "../genetic_cipher.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <string>

namespace {

using BufferDemo = genetic_cipher::GeneticCipher<genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::BufferBitwiseTransform<>,
    genetic_cipher::PushMode,
    genetic_cipher::RadixDictionaryTransform<>,
    genetic_cipher::SwitchMode,
    genetic_cipher::ModeCycle,
    genetic_cipher::ModeFeedback,
    genetic_cipher::BufferBitwiseTransform<>,
    genetic_cipher::PopMode,
    genetic_cipher::RadixDictionaryTransform<>,
    genetic_cipher::PopMode>;

void configure(BufferDemo& cipher, genetic_cipher::BitMode mode) {
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = mode;
    cipher.settings().minimum_encrypted_size = 0;
}

void print_statistics(size_t plaintext_size,
                      const std::vector<std::uint8_t>& ciphertext) {
    std::array<size_t, 256> frequencies{};
    for (const auto byte : ciphertext) ++frequencies[byte];

    size_t unique_values = 0;
    double entropy = 0.0;
    for (const auto frequency : frequencies) {
        if (frequency == 0) continue;
        ++unique_values;
        const double probability = static_cast<double>(frequency) / ciphertext.size();
        entropy -= probability * std::log2(probability);
    }

    std::cout << "Plaintext bytes: " << plaintext_size << '\n'
              << "Ciphertext bytes: " << ciphertext.size() << '\n'
              << "Ciphertext/plaintext size ratio: " << std::fixed << std::setprecision(3)
              << static_cast<double>(ciphertext.size()) / plaintext_size << "x\n"
              << "Distinct ciphertext byte values: " << unique_values << " / 256\n"
              << "Ciphertext byte Shannon entropy: " << std::setprecision(3) << entropy
              << " bits/byte (descriptive only)\n" << std::defaultfloat;
}

void print_hexdump(const genetic_cipher::container_t& data) {
    const auto bytes = data.to_bytes();
    const size_t count = bytes.size();
    for (size_t offset = 0; offset < count; offset += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(4) << offset << "  ";
        for (size_t i = offset; i < std::min(offset + 16, count); ++i)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[i]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec;
}

} // namespace

int main() {
    const std::string paragraph =
        "It is a truth universally acknowledged, that a single man in possession of "
        "a good fortune, must be in want of a wife.";
    constexpr genetic_cipher::BitMode modes[] = {
        genetic_cipher::BitMode::BYTE,
        genetic_cipher::BitMode::WORD16,
        genetic_cipher::BitMode::WORD64
    };

    for (const auto mode : modes) {
        genetic_cipher::container_t input(4096, mode);
        input.append_bytes(reinterpret_cast<const std::uint8_t*>(paragraph.data()),
                           paragraph.size());

        BufferDemo encryptor;
        configure(encryptor, mode);
        const auto ciphertext = encryptor.encrypt(input);

        BufferDemo decryptor;
        configure(decryptor, mode);
        const auto recovered = decryptor.decrypt(ciphertext);
        if (recovered.to_bytes() != input.to_bytes()) {
            std::cerr << "Round trip failed for " << genetic_cipher::bit_mode_to_size(mode)
                      << "-bit container mode\n";
            return 1;
        }

        std::cout << genetic_cipher::bit_mode_to_size(mode)
                  << "-bit container mode\n"
                  << "Password: PASSWORD\nElectronic password: ELECTRONIC-PASSWORD-DEMO\n"
                  << "Plaintext:\n" << paragraph << "\n";
        print_statistics(paragraph.size(), ciphertext.to_bytes());
        std::cout << "\nCiphertext hexdump:\n";
        print_hexdump(ciphertext);
        std::cout << '\n';
    }
}
