#pragma once

#include "../genetic_cipher.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace low_bits_examples {

struct Passage {
    const char* title;
    const char* source;
    const char* text;
};

inline constexpr Passage war_of_the_worlds{
    "The War of the Worlds", "H. G. Wells, Project Gutenberg ebook 36",
    "No one would have believed in the last years of the nineteenth century that this "
    "world was being watched keenly and closely by intelligences greater than man's "
    "and yet as mortal as his own; that as men busied themselves about their various "
    "concerns they were scrutinised and studied, perhaps almost as narrowly as a man "
    "with a microscope might scrutinise the transient creatures that swarm and multiply "
    "in a drop of water."};

inline constexpr Passage the_time_machine{
    "The Time Machine", "H. G. Wells, Project Gutenberg ebook 35",
    "The Time Traveller (for so it will be convenient to speak of him) was expounding "
    "a recondite matter to us. His pale grey eyes shone and twinkled, and his usually "
    "pale face was flushed and animated. The fire burned brightly, and the soft "
    "radiance of the incandescent lights in the lilies of silver caught the bubbles "
    "that flashed and passed in our glasses."};

inline constexpr Passage twenty_thousand_leagues{
    "Twenty Thousand Leagues Under the Seas", "Jules Verne, Project Gutenberg ebook 164",
    "The year 1866 was signalised by a remarkable incident, a mysterious and "
    "inexplicable phenomenon, which doubtless no one has yet forgotten. Not to mention "
    "rumours which agitated the maritime population, and excited the public mind, even "
    "in the interior of continents, seafaring men were particularly excited."};

template <typename Cipher>
void configure(Cipher& cipher, genetic_cipher::BitMode mode) {
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = mode;
    cipher.settings().minimum_encrypted_size = 0;
}

inline void print_statistics(size_t plaintext_size, const std::vector<std::uint8_t>& bytes) {
    std::array<size_t, 256> frequencies{};
    for (const auto byte : bytes) ++frequencies[byte];

    size_t unique_values = 0;
    double entropy = 0.0;
    for (const auto frequency : frequencies) {
        if (frequency == 0) continue;
        ++unique_values;
        const double probability = static_cast<double>(frequency) / bytes.size();
        entropy -= probability * std::log2(probability);
    }

    std::cout << "Plaintext bytes: " << plaintext_size << '\n'
              << "Ciphertext bytes: " << bytes.size() << '\n'
              << "Ciphertext/plaintext size ratio: " << std::fixed << std::setprecision(3)
              << static_cast<double>(bytes.size()) / plaintext_size << "x\n"
              << "Distinct ciphertext byte values: " << unique_values << " / 256\n"
              << "Ciphertext byte Shannon entropy: " << std::setprecision(3) << entropy
              << " bits/byte (descriptive only)\n" << std::defaultfloat;
}

inline void print_hexdump(const std::vector<std::uint8_t>& bytes) {
    for (size_t offset = 0; offset < bytes.size(); offset += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << offset << "  ";
        for (size_t i = offset; i < std::min(offset + 16, bytes.size()); ++i)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[i]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec;
}

template <typename Cipher>
void run(const char* cipher_name, const Passage& passage, genetic_cipher::BitMode mode) {
    const std::string text = passage.text;
    genetic_cipher::container_t plaintext(4096, mode);
    plaintext.append_bytes(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());

    Cipher encryptor;
    configure(encryptor, mode);
    const auto ciphertext = encryptor.encrypt(plaintext);
    const auto ciphertext_bytes = ciphertext.to_bytes();

    Cipher decryptor;
    configure(decryptor, mode);
    if (decryptor.decrypt(ciphertext).to_bytes() != plaintext.to_bytes())
        throw std::runtime_error(std::string("Round trip failed for ") + cipher_name);

    std::cout << "## " << cipher_name << "\n"
              << "Source: " << passage.source << '\n'
              << "Starting mode: " << genetic_cipher::bit_mode_to_size(mode) << " bits\n"
              << "Password: PASSWORD\nElectronic password: ELECTRONIC-PASSWORD-DEMO\n"
              << "Plaintext:\n" << text << "\n\n";
    print_statistics(text.size(), ciphertext_bytes);
    std::cout << "\nCiphertext hexdump:\n";
    print_hexdump(ciphertext_bytes);
    std::cout << "Round trip: passed\n";
}

} // namespace low_bits_examples