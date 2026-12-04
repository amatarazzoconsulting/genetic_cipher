#include "../genetic_cipher.hpp"

#include <algorithm>
#include <cctype>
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
    genetic_cipher::BufferBitwiseTransform,
    genetic_cipher::Scatter,
    genetic_cipher::PushMode,
    genetic_cipher::RadixDictionaryTransform,
    genetic_cipher::NestedSubdivide,
    genetic_cipher::Diffuse,
    genetic_cipher::ModeCycle,
    genetic_cipher::ModeFeedback,
    genetic_cipher::PopMode,
    genetic_cipher::BufferBitwiseTransform,
    genetic_cipher::SpiralTransform,
    genetic_cipher::PopMode>;

void configure(DemoCipher& cipher) {
    cipher.set_password("PASSWORD");

    // Deliberately fixed demo material. This is not a secure key source.
    const std::vector<std::uint8_t> electronic_password(1024 * 1024, 0xA5);
    cipher.set_electronic_password(electronic_password);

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

void demonstrate_text_buffer() {
    const std::string paragraph =
        "A small text buffer makes a useful demonstration of the data path. "
        "The program turns these characters into bytes, applies the configured "
        "operation sequence, and prints the resulting bytes as hexadecimal. "
        "The hexdump is only a display format; it does not measure or guarantee "
        "the strength of the transformation.";
    genetic_cipher::container_t plaintext(4096, genetic_cipher::BitMode::BYTE);
    plaintext.append_bytes(reinterpret_cast<const std::uint8_t*>(paragraph.data()),
                           paragraph.size());

    DemoCipher encryptor;
    configure(encryptor);
    const auto ciphertext = encryptor.encrypt(plaintext);
    const auto encrypted_bytes = ciphertext.to_bytes();

    std::cout << "Sample plaintext:\n" << paragraph << "\n\nCiphertext hexdump:\n";
    print_hexdump(encrypted_bytes);

    DemoCipher decryptor;
    configure(decryptor);
    const auto recovered = decryptor.decrypt(ciphertext).to_bytes();
    if (recovered != plaintext.to_bytes())
        throw std::runtime_error("Text-buffer round trip did not recover the input");
    std::cout << "\nRecovered text:\n"
              << std::string(recovered.begin(), recovered.end()) << '\n';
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
