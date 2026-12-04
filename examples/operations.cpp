#include "../genetic_cipher.hpp"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <string>

namespace {

using BufferDemo = genetic_cipher::GeneticCipher<genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::BufferBitwiseTransform,
    genetic_cipher::PushMode,
    genetic_cipher::RadixDictionaryTransform,
    genetic_cipher::SwitchMode,
    genetic_cipher::ModeCycle,
    genetic_cipher::ModeFeedback,
    genetic_cipher::BufferBitwiseTransform,
    genetic_cipher::PopMode,
    genetic_cipher::RadixDictionaryTransform,
    genetic_cipher::PopMode>;

void configure(BufferDemo& cipher, genetic_cipher::BitMode mode) {
    cipher.set_password("example-only-password");
    cipher.set_electronic_password("example-only-electronic-password");
    cipher.settings().bit_mode = mode;
    cipher.settings().minimum_encrypted_size = 0;
}

void print_hexdump(const genetic_cipher::container_t& data, size_t limit = 64) {
    const auto bytes = data.to_bytes();
    const size_t count = std::min(bytes.size(), limit);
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
        "A short paragraph demonstrates reversible buffer operations across "
        "byte, sixteen-bit, and sixty-four-bit container access modes.";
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
                  << "-bit container mode; ciphertext hexdump:\n";
        print_hexdump(ciphertext);
    }
}
