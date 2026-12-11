// --selftest: ida y vuelta byte a byte, determinismo, no-agrandar, rechazo de
// corruptos, tabla de resultados y resumen. Lee data/ si la encuentra y ademas
// genera casos en memoria (vacio, 1 byte, ceros, texto, pseudoaleatorio 1 MiB,
// estructurado, etc.).
#include "common.h"
#include <filesystem>
namespace pk {
namespace {
struct XorShift {
  u64 s;
  explicit XorShift(u64 seed) : s(seed ? seed : 0x9E3779B97F4A7C15ULL) {}
  u32 next() { s ^= s >> 12; s ^= s << 25; s ^= s >> 27; return (u32)((s * 2685821657736338717ULL) >> 32); }
  void fill(std::vector<u8>& v) { for (size_t i = 0; i < v.size(); ++i) v[i] = (u8)(next() & 0xFF); }
};
u64 ms_now() {
  return (u64)std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
}
std::vector<u8> make_text(size_t n) {
  static const char para[] = "Packrat comprime sin perdida: ida y vuelta exacta byte a byte, formato determinista y robusto ante archivos corruptos. ";
  std::vector<u8> v(n);
  for (size_t i = 0; i < n; ++i) v[i] = (u8)para[i % (sizeof(para) - 1)];
  return v;
}
std::vector<u8> make_struct(size_t n) {
  std::vector<u8> v(n);
  for (size_t i = 0; i + 4 <= n; i += 4) {
    u32 x = (u32)((i / 4) % 1000) | (u32)(((i / 4) / 1000) << 10);
    v[i] = (u8)x; v[i + 1] = (u8)(x >> 8); v[i + 2] = (u8)(x >> 16); v[i + 3] = (u8)(x >> 24);
  }
  return v;
}
std::string find_data_dir(const char* argv0) {
  namespace fs = std::filesystem;
  std::vector<fs::path> bases;
  std::error_code ec;
  fs::path cwd = fs::current_path(ec);
  if (!ec) bases.push_back(cwd);
  if (argv0 && *argv0) {
    fs::path a(argv0);
    if (a.has_parent_path()) {
      fs::path ed = a.parent_path();
      bases.push_back(ed);
      bases.push_back(ed / "..");
      bases.push_back(ed / ".." / "..");
      bases.push_back(ed / ".." / ".." / "..");
    }
  }
  bases.push_back(cwd / "..");
  bases.push_back(cwd / ".." / "..");
  const char* subs[] = { "data", "source/data", "../data", "../../source/data" };
  for (auto& b : bases) {
    for (const char* sub : subs) {
      fs::path c = b / sub;
      std::error_code e2;
      if (fs::is_directory(c, e2)) {
        std::error_code e3;
        bool any = false;
        for (fs::directory_iterator it(c, e3), end; it != end && !e3; it.increment(e3)) {
          if (it->is_regular_file()) { any = true; break; }
        }
        if (any) return c.string();
      }
    }
  }
  return std::string();
}
} // namespace

int run_selftest(const char* argv0) {
  struct Case { std::string name; std::vector<u8> data; };
  std::vector<Case> cases;
  std::string dd = find_data_dir(argv0);
  if (!dd.empty()) {
    namespace fs = std::filesystem;
    std::vector<fs::path> files;
    std::error_code ec;
    for (fs::directory_iterator it(dd, ec), end; it != end && !ec; it.increment(ec))
      if (it->is_regular_file()) files.push_back(it->path());
    std::sort(files.begin(), files.end());
    for (auto& f : files) {
      std::vector<u8> d;
      if (read_file(f.string(), d)) cases.push_back({ "data/" + f.filename().string(), std::move(d) });
    }
    std::printf("data dir: %s (%zu archivos)\n", dd.c_str(), files.size());
  } else {
    std::printf("aviso: no se encontro data/; solo casos en memoria\n");
  }
  { std::vector<u8> v; cases.push_back({ "mem:vacio", std::move(v) }); }
  { std::vector<u8> v(1, 0x41); cases.push_back({ "mem:1byte", std::move(v) }); }
  { std::vector<u8> v(8); XorShift x(1); x.fill(v); cases.push_back({ "mem:rand8", std::move(v) }); }
  { std::vector<u8> v(1000); XorShift x(2); x.fill(v); cases.push_back({ "mem:rand1000", std::move(v) }); }
  { std::vector<u8> v(65536, 0); cases.push_back({ "mem:ceros64k", std::move(v) }); }
  { cases.push_back({ "mem:texto256k", make_text(256 * 1024) }); }
  { std::vector<u8> v(1024 * 1024); XorShift x(0xC0FFEE); x.fill(v); cases.push_back({ "mem:rand1m", std::move(v) }); }
  { cases.push_back({ "mem:struct256k", make_struct(256 * 1024) }); }
  { std::vector<u8> v(65536); for (size_t i = 0; i < v.size(); ++i) v[i] = (u8)(i & 0xFF); cases.push_back({ "mem:bytes64k", std::move(v) }); }

  std::printf("%-20s %10s %10s %8s %8s %8s  %s\n", "caso", "orig", "pack", "ratio", "tpack", "tunpack", "checks");
  int pass = 0, fail = 0;
  size_t tot_o = 0, tot_p = 0;
  double tp = 0.0, tu = 0.0;
  for (auto& c : cases) {
    size_t n = c.data.size();
    std::fprintf(stderr, "ini %s (%zu bytes)\n", c.name.c_str(), n);
    std::fflush(stderr);
    u64 t0 = ms_now();
    std::vector<u8> pk = pack(c.data.data(), n);
    u64 t1 = ms_now();
    std::vector<u8> un;
    bool uok = unpack(pk.data(), pk.size(), un);
    u64 t2 = ms_now();
    bool roundtrip = uok && un == c.data;
    std::vector<u8> pk2 = pack(c.data.data(), n);
    bool det = (pk2 == pk);
    bool noagr = (n < 8) || (pk.size() <= n);
    bool corrupt_ok = true;
    std::string why;
    if (pk.size() >= HDR + 1 && std::memcmp(pk.data(), MAGIC, 8) == 0) {
      std::vector<u8> bad(pk.begin(), pk.end() - 1); // truncado
      std::vector<u8> o2;
      if (unpack(bad.data(), bad.size(), o2)) { corrupt_ok = false; why += "trunc-aceptado "; }
      u32 plen = get32(pk.data() + 12);
      (void)plen;
      // un bit cambiado en cabecera (orig/plen/crc) o en los primeros bytes del code
      // (el byte 20 es el cache inicial y el decodificador lo descarta; 21..24 si se leen)
      size_t offs[5] = { 8, 12, 16, 21, 24 };
      for (int i = 0; i < 5; ++i) {
        size_t off = offs[i];
        if (off >= pk.size()) continue;
        std::vector<u8> f = pk;
        f[off] = (u8)(f[off] ^ 0x01);
        std::vector<u8> o3;
        if (unpack(f.data(), f.size(), o3)) { corrupt_ok = false; why += "bitflip-aceptado "; break; }
      }
      std::vector<u8> g(MAGIC, MAGIC + 8); // basura con magic
      XorShift x(7);
      for (int i = 0; i < 40; ++i) g.push_back((u8)(x.next() & 0xFF));
      std::vector<u8> o4;
      if (unpack(g.data(), g.size(), o4)) { corrupt_ok = false; why += "basura-aceptada "; }
    }
    bool ok = roundtrip && det && noagr && corrupt_ok;
    if (!roundtrip) why += "roundtrip ";
    if (!det) why += "determinismo ";
    if (!noagr) why += "agranda ";
    double ratio = n ? (double)pk.size() / (double)n : 0.0;
    std::printf("%-20s %10zu %10zu %8.4f %8.1f %8.1f  %s%s\n", c.name.c_str(), n, pk.size(), ratio,
                (double)(t1 - t0), (double)(t2 - t1), ok ? "OK" : "FALLO", why.c_str());
    std::fflush(stdout);
    tp += (double)(t1 - t0);
    tu += (double)(t2 - t1);
    tot_o += n;
    tot_p += pk.size();
    if (ok) ++pass; else ++fail;
  }
  // corpus de desempeno de ~4 MiB: texto + aleatorio + estructurado + ceros
  u64 q0 = ms_now();
  std::vector<std::vector<u8>> corpus;
  corpus.push_back(make_text(1024 * 1024));
  { std::vector<u8> v(1024 * 1024); XorShift x(42); x.fill(v); corpus.push_back(std::move(v)); }
  corpus.push_back(make_struct(1024 * 1024));
  corpus.push_back(std::vector<u8>(1024 * 1024, 0));
  size_t perf_n = 0;
  for (auto& d : corpus) {
    std::fprintf(stderr, "ini perf (%zu bytes)\n", d.size());
    std::fflush(stderr);
    std::vector<u8> pk = pack(d.data(), d.size());
    std::vector<u8> un;
    bool ok = unpack(pk.data(), pk.size(), un) && un == d;
    if (!ok) { ++fail; std::printf("FALLO corpus perf (roundtrip)\n"); }
    perf_n += d.size();
  }
  u64 q1 = ms_now();
  double perf_ms = (double)(q1 - q0);
  bool perf_ok = perf_ms < 15000.0;
  std::printf("corpus %zu bytes (~4 MiB): pack+unpack total %.1f ms (limite 15000) %s\n",
              perf_n, perf_ms, perf_ok ? "OK" : "FALLO");
  double ratio_tot = tot_o ? (double)tot_p / (double)tot_o : 0.0;
  std::printf("RESUMEN: casos OK %d/%d, ratio total %.4f (%zu -> %zu), pack %.1f ms + unpack %.1f ms\n",
              pass, pass + fail, ratio_tot, tot_o, tot_p, tp, tu);
  if (fail == 0 && perf_ok) { std::printf("SELFTEST PASS\n"); return 0; }
  std::printf("SELFTEST FAIL\n");
  return 1;
}
} // namespace pk
