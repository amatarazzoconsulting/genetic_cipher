#include "genetic_cipher.hpp"
#include <cassert>
#include <cstdint>
#include <iostream>
#include <vector>
using namespace genetic_cipher;
using C = GeneticCipher<BitMode::BYTE, StealthGrowth<40>>;
static void setup(C& c, const char* pw="edge-pass", const char* ep="edge-device") {
  c.set_password(std::string(pw)); c.set_electronic_password(std::string(ep));
}
static void roundtrip(BitMode mode, std::size_t n) {
  C enc, dec; setup(enc); setup(dec);
  container_t data(4096, mode);
  const unsigned bits=bit_mode_to_size(mode);
  const uint64_t mask=bits==64 ? UINT64_MAX : ((uint64_t(1)<<bits)-1);
  std::vector<uint64_t> values(n);
  for (std::size_t i=0;i<n;++i) {
    values[i]=(uint64_t(i)*0x9E3779B97F4A7C15ULL ^ (i<<17) ^ 0xA5A5A5A5ULL)&mask;
    data.append_element(values[i]);
  }
  enc.encrypt_container(data);
  assert(data.global_mode()==BitMode::BYTE);
  dec.decrypt_container(data);
  assert(data.global_mode()==mode);
  assert(data.element_count()==n);
  for (std::size_t i=0;i<n;++i) assert(data.get_element(i)==values[i]);
}
int main() {
  for (BitMode mode : {BitMode::BIT_1,BitMode::BIT_2,BitMode::BIT_3,
       BitMode::BIT_5,BitMode::BIT_6,BitMode::NIBBLE,BitMode::BYTE,
       BitMode::WORD16,BitMode::WORD32,BitMode::WORD64}) {
    for (std::size_t n : {1u,2u,7u,64u,257u}) roundtrip(mode,n);
  }
  // Wrong key must fail the keyed payload check.
  {
    C enc, dec; setup(enc); setup(dec,"wrong-pass","edge-device");
    container_t data(4096,BitMode::BYTE); data.append_element(0x41); data.append_element(0x42);
    enc.encrypt_container(data); bool rejected=false;
    try { dec.decrypt_container(data); } catch (...) { rejected=true; }
    assert(rejected);
  }
  // A changed expanded byte must be rejected.
  {
    C enc, dec; setup(enc); setup(dec);
    container_t data(4096,BitMode::BYTE); data.append_element(0x1234); data.append_element(0x5678);
    enc.encrypt_container(data); data.set_byte(data.total_bytes()/2, uint8_t(data.get_byte(data.total_bytes()/2)^0x80));
    bool rejected=false; try { dec.decrypt_container(data); } catch (...) { rejected=true; }
    assert(rejected);
  }
  std::cout << "StealthGrowth edge tests passed\n";
}
