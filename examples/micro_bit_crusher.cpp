#include "low_bits_cipher_support.hpp"

namespace {

using MicroBitCrusher = genetic_cipher::GeneticCipher<genetic_cipher::BitMode::BIT_1,
    genetic_cipher::BitwiseReverse<>,
    genetic_cipher::PushMode,
    genetic_cipher::BitwiseGrayCode<>,
    genetic_cipher::NoiseChaotic,
    genetic_cipher::PushMode,
    genetic_cipher::ArithmeticAdd<>,
    genetic_cipher::TransformXorShift<>,
    genetic_cipher::PopMode,
    genetic_cipher::BitwiseXor<>,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche<>,
    genetic_cipher::NoiseImpulse>;

} // namespace

int main() {
    try {
        low_bits_examples::run<MicroBitCrusher>("MicroBitCrusher",
            low_bits_examples::war_of_the_worlds, genetic_cipher::BitMode::BIT_1);
    } catch (const std::exception& error) {
        std::cerr << "micro_bit_crusher_example: " << error.what() << '\n';
        return 1;
    }
}