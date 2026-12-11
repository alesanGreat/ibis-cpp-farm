#include "common.h"
namespace pk {
u32 crc32(const u8* p, size_t n) {
  static u32 tbl[256];
  static bool init = false;
  if (!init) {
    for (u32 i = 0; i < 256; ++i) {
      u32 c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      tbl[i] = c;
    }
    init = true;
  }
  u32 c = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; ++i) c = tbl[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
  return ~c;
}
bool read_file(const std::string& path, std::vector<u8>& out) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  f.seekg(0, std::ios::end);
  std::streamoff sz = f.tellg();
  if (sz < 0) return false;
  f.seekg(0, std::ios::beg);
  out.resize((size_t)sz);
  if (sz > 0) {
    f.read(reinterpret_cast<char*>(out.data()), sz);
    if (!f) return false;
  }
  return true;
}
bool write_file(const std::string& path, const u8* p, size_t n) {
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) return false;
  if (n > 0) f.write(reinterpret_cast<const char*>(p), (std::streamsize)n);
  return (bool)f;
}
} // namespace pk
