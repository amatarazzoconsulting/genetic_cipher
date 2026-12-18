#include "genetic_cipher.hpp"
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <vector>
using namespace genetic_cipher;

template<BitMode Mode, typename... Ops>
void check(const char* label) {
    using Cipher = GeneticCipher<Mode, Ops...>;
    Cipher cipher;
    cipher.set_password("multi-transform-mixer-policy-regression-key");
    container_t input(8192, Mode);
    constexpr size_t bits = static_cast<size_t>(Mode);
    const uint64_t mask = bits == 64 ? UINT64_MAX : ((uint64_t{1} << bits) - 1);
    std::vector<uint64_t> values(513);
    for (size_t i = 0; i < values.size(); ++i)
        values[i] = (0x9E3779B97F4A7C15ULL * (i + 17) ^ (i * 0xD6E8FEB86659FD93ULL)) & mask;
    input.append_elements(values.data(), values.size());
    const auto encrypted = cipher.encrypt(input);
    const auto decrypted = cipher.decrypt(encrypted);
    for (size_t i = 0; i < values.size(); ++i) {
        if (decrypted.get_element(i) != values[i])
            throw std::runtime_error(std::string(label) + " failed at element " + std::to_string(i));
    }
    std::cout << label << " PASS\n";
}

using Custom = std::tuple<MixerXor, MixerAdd, MixerRotate, MixerMultiply>;

int main() {
    check<BitMode::BIT_1, Avalanche<>>("Avalanche<> default BIT_1");
    check<BitMode::BYTE, Avalanche<MixerXor, MixerAdd, MixerRotate>>("Avalanche<> custom BYTE");
    check<BitMode::WORD32, ChaosInject<>>("ChaosInject<> default WORD32");
    check<BitMode::WORD64, ChaosInject<MixerMultiply, MixerXor>>("ChaosInject<> custom WORD64");
    check<BitMode::BIT_3, InstructionCascade<>>("InstructionCascade<> default BIT_3");
    check<BitMode::WORD16, InstructionCascade<MixerRotate, MixerAdd, MixerXor>>("InstructionCascade<> custom WORD16");
    check<BitMode::BYTE, BufferMixer<MixerXor, MixerAdd>>("BufferMixer<> custom BYTE");
    check<BitMode::BYTE, DualBlockWeave<MixerXor, MixerRotate>>("DualBlockWeave<> custom BYTE");
    check<BitMode::BYTE, StateMachineMix<MixerXor, MixerAdd>>("StateMachineMix<> custom BYTE");
    check<BitMode::BYTE, LoopFusion<MixerXor, MixerMultiply>>("LoopFusion<> custom BYTE");
    check<BitMode::BYTE, BlockResonance<MixerXor, MixerRotate>>("BlockResonance<> custom BYTE");
}
