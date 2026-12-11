// pack: parseo optimal (DP) sobre cadenas hash + emision con range coder.
#include "models.h"
#include <cmath>
namespace pk {
namespace {
constexpr int HASH_BITS = 17;
constexpr u32 HSIZE = 1u << HASH_BITS;
constexpr u32 NONE = 0xFFFFFFFFu;
constexpr int MAX_CHAIN = 128;
constexpr u32 NICE_LEN = 256; // con un match tan largo ya no seguimos buscando
inline u32 hash3(const u8* p) { u32 x = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16); return (x * 2654435761u) >> (32 - HASH_BITS); }
// costo estatico en bits*256 (solo para el parseo; el codigo real es adaptativo)
inline u32 len_cost(u32 L) { return 320u + (u32)bitlen(L - MIN_LEN) * 384u; }
inline u32 dist_cost(u32 D) { return 320u + (u32)bitlen(D - 1) * 384u; }
inline u32 match_cost(u32 L, u32 D) { return 192u + len_cost(L) + dist_cost(D); }

// Recorre la cadena hash de la posicion p (candidatos mas cercanos primero) y llama
// fn(len, dist) por cada match valido. Las cadenas SOLO contienen posiciones < p
// (se insertan despues de consultar), asi que dist = p - cand >= 1 siempre.
// El recorrido es determinista e identico en las dos pasadas (DP y emision).
template <class F>
void for_each_match(const u8* d, size_t n, u32 p, const u32* head, const u32* prev, F&& fn) {
  if ((size_t)p + 3 > n) return;
  u32 h = hash3(d + p);
  u32 cand = head[h];
  int steps = 0;
  u32 bestlen = 0;
  u32 maxlen = (u32)std::min<size_t>(MAX_LEN, n - p);
  while (cand != NONE && steps < MAX_CHAIN) {
    u32 dist = p - cand; // >= 1 por construccion
    if (bestlen >= maxlen || bestlen >= NICE_LEN) break;
    if (cand + bestlen < n && d[cand + bestlen] == d[p + bestlen]) {
      u32 lim = std::min(maxlen, bestlen + 1);
      u32 l = 0;
      while (l < lim && d[cand + l] == d[p + l]) ++l;
      if (l > bestlen) { lim = maxlen; while (l < lim && d[cand + l] == d[p + l]) ++l; bestlen = l; }
      if (l >= MIN_LEN) fn(l, dist);
    }
    cand = prev[cand];
    ++steps;
  }
}

std::vector<u8> compress_payload(const u8* d, size_t n) {
  Enc enc;
  enc.out.reserve(n / 2 + 64);
  Models m;
  m.init();
  if (n > 0) {
    // costo de literal estimado order-1 (par prev,b) con piso de 2 bits:
    // un literal nunca es "gratis" para el DP (solo se usa en el parseo).
    u32 cnt[256] = { 0 };
    std::vector<u32> pair(256u * 256u, 0);
    for (size_t i = 0; i < n; ++i) {
      ++cnt[d[i]];
      if (i > 0) ++pair[(size_t)d[i - 1] * 256u + d[i]];
    }
    std::vector<u32> litcost(256u * 256u);
    for (int a = 0; a < 256; ++a) {
      double tot = (double)cnt[a] + 256.0;
      for (int b = 0; b < 256; ++b) {
        double c = -256.0 * std::log2((pair[(size_t)a * 256u + b] + 1.0) / tot);
        if (c < 512.0) c = 512.0;
        if (c > 4096.0) c = 4096.0;
        litcost[(size_t)a * 256u + b] = (u32)(c + 0.5);
      }
    }
    // DP hacia adelante sobre el DAG de tokens: cost[p] = costo minimo (bits*256)
    // de comprimir el prefijo d[0..p). Las cadenas se insertan DESPUES de consultar
    // cada posicion, asi que en p solo hay predecesores < p (ventana = archivo entero).
    const u32 INF = 0xFFFFFFFFu;
    std::vector<u32> head(HSIZE, NONE);
    std::vector<u32> prev(n, NONE);
    std::vector<u32> cost(n + 1, INF);
    cost[0] = 0;
    for (size_t p = 0; p < n; ++p) {
      u32 base = cost[p];
      u32 lc = base + litcost[(size_t)(p ? d[p - 1] : 0) * 256u + d[p]];
      if (lc < cost[p + 1]) cost[p + 1] = lc;
      for_each_match(d, n, (u32)p, head.data(), prev.data(), [&](u32 l, u32 dist) {
        u32 c = base + match_cost(l, dist);
        if (c < cost[p + l]) cost[p + l] = c;
      });
      if (p + 3 <= n) { u32 h = hash3(d + p); prev[p] = head[h]; head[h] = (u32)p; }
    }
    // emision hacia adelante reconstruyendo las mismas cadenas (insertar hasta p)
    std::fill(head.begin(), head.end(), NONE);
    std::fill(prev.begin(), prev.end(), NONE);
    u8 prevb = 0;
    int lastmatch = 0;
    size_t p = 0, inserted = 0;
    while (p < n) {
      while (inserted < p) {
        if (inserted + 3 <= n) { u32 h = hash3(d + inserted); prev[inserted] = head[h]; head[h] = (u32)inserted; }
        ++inserted;
      }
      bool emitted = false;
      for_each_match(d, n, (u32)p, head.data(), prev.data(), [&](u32 l, u32 dist) {
        if (!emitted && cost[p] + match_cost(l, dist) == cost[p + l]) {
          enc.encode_bit(m.pflag[lastmatch], 1);
          len_enc(enc, m, l);
          dist_enc(enc, m, dist);
          prevb = d[p + l - 1];
          p += l;
          lastmatch = 1;
          emitted = true;
        }
      });
      if (!emitted) {
        enc.encode_bit(m.pflag[lastmatch], 0);
        lit_enc(enc, m, prevb, d[p]);
        prevb = d[p];
        ++p;
        lastmatch = 0;
      }
    }
  }
  enc.flush();
  return enc.out;
}
} // namespace

std::vector<u8> pack(const u8* d, size_t n) {
  std::vector<u8> payload = compress_payload(d, n);
  size_t total = HDR + payload.size();
  bool magic_prefixed = n >= 8 && std::memcmp(d, MAGIC, 8) == 0;
  // modo "guardar tal cual": si no achica, se copia la entrada byte a byte.
  // Excepcion: entradas que empiezan con MAGIC usan siempre modo comprimido,
  // para que unpack nunca las confunda con un archivo comprimido.
  if (!magic_prefixed && total >= n) return n ? std::vector<u8>(d, d + n) : std::vector<u8>();
  std::vector<u8> out;
  out.reserve(total);
  out.insert(out.end(), MAGIC, MAGIC + 8);
  put32(out, (u32)n);
  put32(out, (u32)payload.size());
  put32(out, crc32(d, n));
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}
} // namespace pk
