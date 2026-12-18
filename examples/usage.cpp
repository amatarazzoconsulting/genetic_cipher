#include "../genetic_cipher.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using DemoCipher = genetic_cipher::GeneticCipher<genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::SquareTransform,
    genetic_cipher::NoiseWhite,
    genetic_cipher::BufferBitwiseTransform<>,
    genetic_cipher::Scatter<>,
    genetic_cipher::PushMode,
    genetic_cipher::RadixDictionaryTransform<>,
    genetic_cipher::NestedSubdivide,
    genetic_cipher::Diffuse<>,
    genetic_cipher::ModeCycle,
    genetic_cipher::ModeFeedback,
    genetic_cipher::PopMode,
    genetic_cipher::BufferBitwiseTransform<>,
    genetic_cipher::SpiralTransform,
    genetic_cipher::PopMode>;

void configure(DemoCipher& cipher) {
    cipher.set_password("PASSWORD");

    cipher.set_electronic_password("ELECTRONIC-PASSWORD-DEMO");

    auto& settings = cipher.settings();
    settings.bit_mode = genetic_cipher::BitMode::BYTE;
    settings.minimum_encrypted_size = 0;
    settings.scatter_passes = 3;
    settings.diffusion_rounds = 8;
    settings.noise_level = 0.02;
    settings.shape_distribution.coverage_percentage = 90.0;
    settings.shape_distribution.subdivision_percentage = 75.0;
    settings.shape_distribution.min_subdivision_size = 16;
    settings.shape_distribution.recursion_depth = 3;
}

std::vector<std::uint8_t> read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open input file: " + path.string());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void write_file(const std::filesystem::path& path, const std::vector<std::uint8_t>& bytes) {
    std::ofstream output(path, std::ios::binary);
    if (!output) throw std::runtime_error("Cannot create output file: " + path.string());
    if (!bytes.empty())
        output.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
    if (!output) throw std::runtime_error("Failed writing output file: " + path.string());
}

void print_hexdump(const std::vector<std::uint8_t>& bytes) {
    constexpr size_t width = 16;
    for (size_t offset = 0; offset < bytes.size(); offset += width) {
        std::cout << std::hex << std::setfill('0') << std::setw(8) << offset << "  ";
        for (size_t i = 0; i < width; ++i) {
            if (offset + i < bytes.size())
                std::cout << std::setw(2) << static_cast<unsigned>(bytes[offset + i]) << ' ';
            else
                std::cout << "   ";
        }
        std::cout << " |";
        for (size_t i = 0; i < width && offset + i < bytes.size(); ++i) {
            const auto c = bytes[offset + i];
            std::cout << (std::isprint(c) ? static_cast<char>(c) : '.');
        }
        std::cout << "|\n";
    }
    std::cout << std::dec;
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

void demonstrate_text_buffer() {
    struct Sample {
        const char* title;
        const char* paragraph;
    };
    constexpr std::array<Sample, 3> samples{{
        {"Alice's Adventures in Wonderland",
         "Alice was beginning to get very tired of sitting by her sister on the bank, "
         "and of having nothing to do: once or twice she had peeped into the book her "
         "sister was reading, but it had no pictures or conversations in it."},
        {"Pride and Prejudice",
         "It is a truth universally acknowledged, that a single man in possession of "
         "a good fortune, must be in want of a wife."},
        {"Moby-Dick",
         "Call me Ishmael. Some years ago, never mind how long precisely, having little "
         "or no money in my purse, and nothing particular to interest me on shore, I "
         "thought I would sail about a little and see the watery part of the world."}
    }};

    for (const auto& sample : samples) {
        const std::string paragraph = sample.paragraph;
        genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BYTE);
        plaintext.append_bytes(reinterpret_cast<const std::uint8_t*>(paragraph.data()),
                               paragraph.size());

        DemoCipher encryptor;
        configure(encryptor);
        const auto ciphertext = encryptor.encrypt(plaintext);
        const auto encrypted_bytes = ciphertext.to_bytes();

        std::cout << "## " << sample.title << "\n"
                  << "Password: PASSWORD\nElectronic password: ELECTRONIC-PASSWORD-DEMO\n"
                  << "Plaintext:\n" << paragraph << "\n\n";
        print_statistics(paragraph.size(), encrypted_bytes);
        std::cout << "\nCiphertext hexdump:\n";
        print_hexdump(encrypted_bytes);

        DemoCipher decryptor;
        configure(decryptor);
        const auto recovered = decryptor.decrypt(ciphertext).to_bytes();
        if (recovered != plaintext.to_bytes())
            throw std::runtime_error("Text-buffer round trip did not recover the input");
        std::cout << "Recovered text:\n"
                  << std::string(recovered.begin(), recovered.end()) << "\n\n";
    }
}

void process_files(bool decrypt, const std::filesystem::path& output_directory,
                   int first_path, int argc, char** argv) {
    std::filesystem::create_directories(output_directory);
    for (int i = first_path; i < argc; ++i) {
        const std::filesystem::path input_path(argv[i]);
        const auto input_bytes = read_file(input_path);
        genetic_cipher::container_t input(4096, genetic_cipher::BitMode::BYTE);
        input.append_bytes(input_bytes.data(), input_bytes.size());

        DemoCipher cipher;
        configure(cipher);
        const auto output_container = decrypt ? cipher.decrypt(input) : cipher.encrypt(input);
        const auto output_bytes = output_container.to_bytes();

        const std::string suffix = decrypt ? ".decrypted" : ".gcipher";
        const auto output_path = output_directory / (input_path.filename().string() + suffix);
        write_file(output_path, output_bytes);
        std::cout << (decrypt ? "Decrypted " : "Encrypted ") << input_path << " -> "
                  << output_path << '\n';
        std::cout << "Output hexdump (first 128 bytes):\n";
        print_hexdump(std::vector<std::uint8_t>(
            output_bytes.begin(),
            output_bytes.begin() + std::min<size_t>(output_bytes.size(), 128)));
    }
}

void print_usage(const char* program) {
    std::cerr << "Usage:\n"
              << "  " << program << "                         # run text-buffer demo\n"
              << "  " << program << " encrypt OUTPUT_DIR INPUT_FILE...\n"
              << "  " << program << " decrypt OUTPUT_DIR CIPHERTEXT_FILE...\n";
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 1) {
            demonstrate_text_buffer();
            return 0;
        }
        if (argc < 4 || (std::string(argv[1]) != "encrypt" &&
                         std::string(argv[1]) != "decrypt")) {
            print_usage(argv[0]);
            return 2;
        }
        process_files(std::string(argv[1]) == "decrypt", argv[2], 3, argc, argv);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "usage_example: " << error.what() << '\n';
        return 1;
    }
}
