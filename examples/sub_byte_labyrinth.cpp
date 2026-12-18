#include "low_bits_cipher_support.hpp"

namespace {

using SubByteLabyrinth = genetic_cipher::GeneticCipher<genetic_cipher::BitMode::NIBBLE,
    genetic_cipher::BitwiseSwapNibbles<>,
    genetic_cipher::BitwiseRotL<>,
    genetic_cipher::PushMode,
    genetic_cipher::FractalTransform,
    genetic_cipher::NoiseGaussian,
    genetic_cipher::PushMode,
    genetic_cipher::ArithmeticMul<>,
    genetic_cipher::BitwiseAnd<>,
    genetic_cipher::PopMode,
    genetic_cipher::Diffuse<>,
    genetic_cipher::PopMode,
    genetic_cipher::ChaosInject<>,
    genetic_cipher::NoiseQuantum>;

} // namespace

int main() {
    try {
        low_bits_examples::run<SubByteLabyrinth>("SubByteLabyrinth",
            low_bits_examples::the_time_machine, genetic_cipher::BitMode::NIBBLE);
    } catch (const std::exception& error) {
        std::cerr << "sub_byte_labyrinth_example: " << error.what() << '\n';
        return 1;
    }
}