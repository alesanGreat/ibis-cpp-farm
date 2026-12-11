// unpack: valida cabecera, decodifica tokens con bounds checks y verifica CRC32.
// Nunca lee fuera de rango ni hace asignaciones descontroladas: orig <= 16 MiB,
// plen == inlen - HDR (chequeo de tamano exacto) y cada token se valida antes de
// copiar. Ante cualquier inconsistencia retorna false (exit != 0 en el CLI).
#include "models.h"
namespace pk {
bool unpack(const u8* in, size_t inlen, std::vector<u8>& out) {
  out.clear();
  if (inlen == 0) return true; // archivo vacio en modo tal cual
  if (inlen < 8 || std::memcmp(in, MAGIC, 8) != 0) {
    // modo "guardar tal cual": la entrada no tiene magic -> se devuelve igual
    out.assign(in, in + inlen);
    return true;
  }
  if (inlen < HDR) return false;
  u32 orig = get32(in + 8);
  u32 plen = get32(in + 12);
  u32 crc = get32(in + 16);
  if (orig > MAX_INPUT) return false;
  if ((u64)plen + HDR != (u64)inlen) return false; // truncado o con bytes extra
  if (plen > 2u * (u32)MAX_INPUT) return false;
  Dec dec(in + HDR, plen);
  Models m;
  m.init();
  out.reserve(orig);
  u8 prevb = 0;
  int lastmatch = 0;
  while (out.size() < orig) {
    u32 bit = dec.decode_bit(m.pflag[lastmatch]);
    if (bit == 0) {
      u8 b = lit_dec(dec, m, prevb);
      out.push_back(b);
      prevb = b;
      lastmatch = 0;
    } else {
      u32 L, D;
      if (!len_dec(dec, m, L) || !dist_dec(dec, m, D)) return false;
      if (L < MIN_LEN || D == 0 || (size_t)D > out.size() || (u64)out.size() + L > (u64)orig) return false;
      size_t src = out.size() - D;
      for (u32 i = 0; i < L; ++i) out.push_back(out[src + i]); // copia byte a byte (solapada OK)
      prevb = out.back();
      lastmatch = 1;
    }
  }
  return crc32(out.data(), out.size()) == crc;
}
} // namespace pk
