#include "low_bits_cipher_support.hpp"

namespace {

using OmniModeEntropyForge = genetic_cipher::GeneticCipher<genetic_cipher::BitMode::BIT_1,
    genetic_cipher::BitwiseNot<>,
    genetic_cipher::PushMode,
    genetic_cipher::BitwiseRotR<>,
    genetic_cipher::PushMode,
    genetic_cipher::ArithmeticSub<>,
    genetic_cipher::PushMode,
    genetic_cipher::SpiralTransform,
    genetic_cipher::PushMode,
    genetic_cipher::NoisePink,
    genetic_cipher::PushMode,
    genetic_cipher::BitwiseOr<>,
    genetic_cipher::TransformXorShift<>,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::PopMode,
    genetic_cipher::Avalanche<>,
    genetic_cipher::NoiseStructured>;

} // namespace

int main() {
    try {
        low_bits_examples::run<OmniModeEntropyForge>("OmniModeEntropyForge",
            low_bits_examples::twenty_thousand_leagues, genetic_cipher::BitMode::BIT_1);
    } catch (const std::exception& error) {
        std::cerr << "omni_mode_entropy_forge_example: " << error.what() << '\n';
        return 1;
    }
}