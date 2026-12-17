#include "genetic_cipher.hpp"
#include <cassert>
#include <iostream>
using namespace genetic_cipher;
template<std::size_t P> using C = GeneticCipher<BitMode::BYTE, StealthGrowth<P>>;
template<std::size_t P> void tagged_and_growth() {
  C<P> enc, dec;
  enc.set_password(std::string("same-password")); enc.set_electronic_password(std::string("same-device"));
  dec.set_password(std::string("same-password")); dec.set_electronic_password(std::string("same-device"));
  container_t d(4096,BitMode::BYTE);
  d.append_element(0x11,"alpha"); d.append_element(0x2233,"beta"); d.append_element(0x445566,"gamma");
  auto before=d.snapshot_segments();
  enc.encrypt_container(d); dec.decrypt_container(d);
  auto after=d.snapshot_segments();
  assert(after.size()==before.size());
  for(std::size_t i=0;i<before.size();++i) {
    assert(after[i].tag==before[i].tag);
    assert(after[i].mode==before[i].mode);
    assert(after[i].element_count==before[i].element_count);
    assert(after[i].bytes==before[i].bytes);
  }
}
int main() {
  tagged_and_growth<10>(); tagged_and_growth<40>(); tagged_and_growth<100>();
  C<40> c; c.set_password(std::string("p")); c.set_electronic_password(std::string("e"));
  container_t empty(4096,BitMode::BYTE); bool rejected=false;
  try { c.encrypt_container(empty); } catch (...) { rejected=true; }
  assert(rejected);
  std::cout << "StealthGrowth additional edge tests passed\n";
}
