#include "../genetic_cipher.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using LowBitDemo = genetic_cipher::GeneticCipher<genetic_cipher::BitMode::BIT_1,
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

struct Passage {
    const char* title;
    const char* source;
    const char* text;
};

void configure(LowBitDemo& cipher) {
    cipher.set_password("PASSWORD");
    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");
    cipher.settings().bit_mode = genetic_cipher::BitMode::BIT_1;
    cipher.settings().minimum_encrypted_size = 0;
}

void print_statistics(size_t plaintext_size, const std::vector<std::uint8_t>& ciphertext) {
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

void print_hexdump(const std::vector<std::uint8_t>& bytes) {
    for (size_t offset = 0; offset < bytes.size(); offset += 16) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << offset << "  ";
        for (size_t i = offset; i < std::min(offset + 16, bytes.size()); ++i)
            std::cout << std::setw(2) << static_cast<unsigned>(bytes[i]) << ' ';
        std::cout << '\n';
    }
    std::cout << std::dec;
}

void demonstrate(const Passage& passage) {
    const std::string plaintext_text = passage.text;
    genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BIT_1);
    plaintext.append_bytes(reinterpret_cast<const std::uint8_t*>(plaintext_text.data()),
                           plaintext_text.size());

    LowBitDemo encryptor;
    configure(encryptor);
    const auto ciphertext = encryptor.encrypt(plaintext);
    const auto ciphertext_bytes = ciphertext.to_bytes();

    LowBitDemo decryptor;
    configure(decryptor);
    const auto recovered = decryptor.decrypt(ciphertext).to_bytes();
    if (recovered != plaintext.to_bytes())
        throw std::runtime_error(std::string("Round trip failed for ") + passage.title);

    std::cout << "## " << passage.title << "\n"
              << "Source: " << passage.source << '\n'
              << "Initial bit mode: BIT_1\n"
              << "Password: PASSWORD\nElectronic password: ELECTRONIC-PASSWORD-DEMO\n"
              << "Plaintext:\n" << plaintext_text << "\n\n";
    print_statistics(plaintext_text.size(), ciphertext_bytes);
    std::cout << "\nCiphertext hexdump:\n";
    print_hexdump(ciphertext_bytes);
    std::cout << "Round trip: passed\n\n";
}

} // namespace

int main() {
    constexpr Passage passages[] = {
        {"The War of the Worlds", "H. G. Wells, Project Gutenberg ebook 36",
         "No one would have believed in the last years of the nineteenth century that this "
         "world was being watched keenly and closely by intelligences greater than man's "
         "and yet as mortal as his own; that as men busied themselves about their various "
         "concerns they were scrutinised and studied, perhaps almost as narrowly as a man "
         "with a microscope might scrutinise the transient creatures that swarm and multiply "
         "in a drop of water."},
        {"The Time Machine", "H. G. Wells, Project Gutenberg ebook 35",
         "The Time Traveller (for so it will be convenient to speak of him) was expounding "
         "a recondite matter to us. His pale grey eyes shone and twinkled, and his usually "
         "pale face was flushed and animated. The fire burned brightly, and the soft "
         "radiance of the incandescent lights in the lilies of silver caught the bubbles "
         "that flashed and passed in our glasses."},
        {"Twenty Thousand Leagues Under the Seas", "Jules Verne, Project Gutenberg ebook 164",
         "The year 1866 was signalised by a remarkable incident, a mysterious and "
         "inexplicable phenomenon, which doubtless no one has yet forgotten. Not to mention "
         "rumours which agitated the maritime population, and excited the public mind, even "
         "in the interior of continents, seafaring men were particularly excited."}
    };

    try {
        for (const auto& passage : passages) demonstrate(passage);
    } catch (const std::exception& error) {
        std::cerr << "low_bits_example: " << error.what() << '\n';
        return 1;
    }
}