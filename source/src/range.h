// Codificador de rango (range coder) estilo LZMA, carry-less via cache.
// Probabilidades de 11 bits en [0,2048], init 1024. Simetrico enc/dec.
#pragma once
#include "common.h"
namespace pk {
constexpr u32 TOP = 1u << 24;
struct Enc {
  std::vector<u8> out;
  u64 low = 0;
  u32 range = 0xFFFFFFFFu;
  u8 cache = 0;
  u64 cache_size = 1;
  void shift_low() {
    if ((u32)low < 0xFF000000u || (low >> 32) != 0) {
      u8 t = cache;
      do { out.push_back((u8)(t + (u8)(low >> 32))); t = 0xFF; } while (--cache_size);
      cache = (u8)(low >> 24);
    }
    ++cache_size;
    low = (u64)((u32)low << 8);
  }
  void encode_bit(u32& prob, u32 bit) {
    u32 bound = (range >> 11) * prob;
    if (bit == 0) { range = bound; prob += (2048u - prob) >> 5; }
    else { low += bound; range -= bound; prob -= prob >> 5; }
    if (range < TOP) { range <<= 8; shift_low(); }
  }
  void flush() { for (int i = 0; i < 5; ++i) shift_low(); }
};
struct Dec {
  const u8* buf;
  size_t len;
  size_t pos = 0;
  u32 range = 0xFFFFFFFFu;
  u32 code = 0;
  Dec(const u8* b, size_t l) : buf(b), len(l) { for (int i = 0; i < 5; ++i) code = (code << 8) | get(); }
  u32 get() { return pos < len ? buf[pos++] : 0; }
  u32 decode_bit(u32& prob) {
    u32 bound = (range >> 11) * prob;
    u32 bit;
    if (code < bound) { range = bound; prob += (2048u - prob) >> 5; bit = 0; }
    else { code -= bound; range -= bound; prob -= prob >> 5; bit = 1; }
    if (range < TOP) { range <<= 8; code = (code << 8) | get(); }
    return bit;
  }
};
} // namespace pk
