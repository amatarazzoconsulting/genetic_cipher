#include "genetic_cipher.hpp"
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace genetic_cipher;

int main() {
    using Cipher = GeneticCipher<BitMode::BYTE,
        MixRotateXor<>,
        HashChainMixer<>,
        Diffuse<>,
        Avalanche<>,
        ModExpTransform,
        DiscreteLogTransform,
        PrimeIndexPermute,
        PrimeFactorCascade,
        ContinuedFractionTransform,
        SternBrocotPermute,
        StealthGrowth<4>>;

    const std::string input =
        "The mixer extension chain must preserve exact reversibility while "
        "composing value mixers, mathematical transforms, and structural growth.";
    std::vector<uint8_t> bytes(input.begin(), input.end());
    container_t plain(4096, BitMode::BYTE);
    plain.append_bytes(bytes.data(), bytes.size());

    Cipher enc;
    enc.set_password("mixer-extension-integration-test");
    enc.set_electronic_password("mixer-extension-electronic-test");
    enc.settings().bit_mode = BitMode::BYTE;
    enc.settings().minimum_encrypted_size = 0;
    const auto encrypted = enc.encrypt(plain);

    Cipher dec;
    dec.set_password("mixer-extension-integration-test");
    dec.set_electronic_password("mixer-extension-electronic-test");
    dec.settings().bit_mode = BitMode::BYTE;
    dec.settings().minimum_encrypted_size = 0;
    const auto recovered = dec.decrypt(encrypted).to_bytes();
    if (recovered != bytes) throw std::runtime_error("full chain round-trip mismatch");
    std::cout << "Full mixer + six math transforms + StealthGrowth chain: PASS ("
              << recovered.size() << " bytes)\n";
}
