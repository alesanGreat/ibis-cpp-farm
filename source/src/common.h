// Packrat (Ibis) - compresor sin perdida, C++17, solo libreria estandar.
#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#include <string>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <fstream>
#include <algorithm>
namespace pk {
using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i64 = std::int64_t;
constexpr size_t MAX_INPUT = 16u << 20;   // 16 MiB maximo de entrada
constexpr size_t HDR = 20;                 // magic(8) + orig(4) + plen(4) + crc(4)
constexpr u32 MIN_LEN = 3;                // longitud minima de match
constexpr u32 MAX_LEN = 1024;             // longitud maxima de match (tope de busqueda y emision)
constexpr u32 MAX_DIST = 16u << 20;       // ventana = archivo entero (<= 16 MiB)
inline const u8 MAGIC[8] = { 0x89, 'I', 'B', 'I', 'S', 'P', 'K', 0x01 };
inline int bitlen(u32 v) { int r = 0; while (v) { ++r; v >>= 1; } return r; }
inline void put32(std::vector<u8>& o, u32 v) {
  o.push_back((u8)v); o.push_back((u8)(v >> 8)); o.push_back((u8)(v >> 16)); o.push_back((u8)(v >> 24));
}
inline u32 get32(const u8* p) {
  return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
u32 crc32(const u8* p, size_t n);
bool read_file(const std::string& path, std::vector<u8>& out);
bool write_file(const std::string& path, const u8* p, size_t n);
std::vector<u8> pack(const u8* d, size_t n);
bool unpack(const u8* in, size_t inlen, std::vector<u8>& out);
int run_selftest(const char* argv0);
} // namespace pk
