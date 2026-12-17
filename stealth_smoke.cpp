#include "genetic_cipher.hpp"
#include <cassert>
#include <cstdint>
#include <vector>
using namespace genetic_cipher;
int main() {
  using C = GeneticCipher<BitMode::BYTE, StealthGrowth<40>>;
  C enc, dec;
  enc.set_password(std::string("pw")); enc.set_electronic_password(std::string("ep"));
  dec.set_password(std::string("pw")); dec.set_electronic_password(std::string("ep"));
  for (std::size_t n : {1u, 7u, 64u, 257u}) {
    container_t input(4096, BitMode::BYTE);
    std::vector<std::uint8_t> bytes(n);
    for (std::size_t i=0;i<n;++i) bytes[i]=static_cast<std::uint8_t>(i*37u+11u);
    input.append_bytes(bytes.data(), bytes.size());
    auto expected=input.clone();
    enc.encrypt_container(input);
    dec.decrypt_container(input);
    assert(input.total_bytes()==expected.total_bytes());
    for(std::size_t i=0;i<bytes.size();++i) assert(input.get_byte(i)==bytes[i]);
  }
}
