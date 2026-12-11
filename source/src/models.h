// Modelos adaptativos del stream de tokens (compartidos por enc y dec).
// Token: flag(1 bit) + [literal: 8 bits via arbol binario con contexto=byte previo]
//                    o [match: len + dist codificados por slots de bits].
#pragma once
#include "range.h"
namespace pk {
struct Models {
  u32 pflag[2];        // contexto: ultimo token fue match (0/1)
  u32 plit[256][256];  // arbol binario order-1: [byte previo][nodo 1..255]
  u32 plenslot[32];    // arbol 5 bits para slot = bitlen(len-3) (0..20)
  u32 plenbits[21][20];// bits bajos del valor len, contexto [slot][i]
  u32 pdslot[32];      // arbol 5 bits para slot = bitlen(dist-1) (0..24)
  u32 pdbits[25][24];  // bits bajos del valor dist, contexto [slot][i]
  void init() {
    for (int i = 0; i < 2; ++i) pflag[i] = 1024;
    for (auto& row : plit) for (auto& p : row) p = 1024;
    for (auto& p : plenslot) p = 1024;
    for (auto& row : plenbits) for (auto& p : row) p = 1024;
    for (auto& p : pdslot) p = 1024;
    for (auto& row : pdbits) for (auto& p : row) p = 1024;
  }
};
inline void tree5_enc(Enc& e, u32* p, u32 v) {
  u32 node = 1;
  for (int i = 4; i >= 0; --i) { u32 b = (v >> i) & 1u; e.encode_bit(p[node], b); node = node * 2 + b; }
}
inline u32 tree5_dec(Dec& d, u32* p) {
  u32 node = 1, v = 0;
  for (int i = 4; i >= 0; --i) { u32 b = d.decode_bit(p[node]); v = (v << 1) | b; node = node * 2 + b; }
  return v;
}
inline void lit_enc(Enc& e, Models& m, u8 prev, u8 b) {
  u32 node = 1;
  for (int i = 7; i >= 0; --i) { u32 bt = (b >> i) & 1u; e.encode_bit(m.plit[prev][node], bt); node = node * 2 + bt; }
}
inline u8 lit_dec(Dec& d, Models& m, u8 prev) {
  u32 node = 1; u8 b = 0;
  for (int i = 7; i >= 0; --i) { u32 bt = d.decode_bit(m.plit[prev][node]); b = (u8)((b << 1) | bt); node = node * 2 + bt; }
  return b;
}
// len: v = L-3, slot = bitlen(v); si slot>0, los slot-1 bits bajos de v (r = v - 2^(slot-1)).
inline void len_enc(Enc& e, Models& m, u32 L) {
  u32 v = L - MIN_LEN;
  int bl = bitlen(v);
  tree5_enc(e, m.plenslot, (u32)bl);
  if (bl > 0) {
    u32 r = v - (1u << (bl - 1));
    for (int i = bl - 2; i >= 0; --i) e.encode_bit(m.plenbits[bl][i], (r >> i) & 1u);
  }
}
inline bool len_dec(Dec& d, Models& m, u32& L) {
  u32 bl = tree5_dec(d, m.plenslot);
  if (bl > 20) return false; // fuera de rango -> corrupto
  u32 v = 0;
  if (bl > 0) {
    v = 1u << (bl - 1);
    for (int i = (int)bl - 2; i >= 0; --i) v |= d.decode_bit(m.plenbits[bl][i]) << i;
  }
  L = v + MIN_LEN;
  return true;
}
// dist: w = D-1, slot = bitlen(w); si slot>0, los slot-1 bits bajos de w.
inline void dist_enc(Enc& e, Models& m, u32 D) {
  u32 w = D - 1;
  int sl = bitlen(w);
  tree5_enc(e, m.pdslot, (u32)sl);
  if (sl > 0) {
    u32 r = w - (1u << (sl - 1));
    for (int i = sl - 2; i >= 0; --i) e.encode_bit(m.pdbits[sl][i], (r >> i) & 1u);
  }
}
inline bool dist_dec(Dec& d, Models& m, u32& D) {
  u32 sl = tree5_dec(d, m.pdslot);
  if (sl > 24) return false; // fuera de rango -> corrupto
  u32 w = 0;
  if (sl > 0) {
    w = 1u << (sl - 1);
    for (int i = (int)sl - 2; i >= 0; --i) w |= d.decode_bit(m.pdbits[sl][i]) << i;
  }
  D = w + 1;
  return true;
}
} // namespace pk
