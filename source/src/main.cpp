// CLI: press.exe pack <entrada> <salida> | unpack <entrada> <salida> | --selftest
#include "common.h"
int main(int argc, char** argv) {
  using namespace pk;
  if (argc >= 2 && std::strcmp(argv[1], "--selftest") == 0)
    return run_selftest(argc > 0 ? argv[0] : 0);
  if (argc == 4 && std::strcmp(argv[1], "pack") == 0) {
    std::vector<u8> in;
    if (!read_file(argv[2], in)) { std::fprintf(stderr, "error: no se puede leer la entrada '%s'\n", argv[2]); return 1; }
    if (in.size() > MAX_INPUT) { std::fprintf(stderr, "error: la entrada supera el maximo de 16 MiB\n"); return 1; }
    std::vector<u8> out = pack(in.data(), in.size());
    if (!write_file(argv[3], out.data(), out.size())) { std::fprintf(stderr, "error: no se puede escribir la salida '%s'\n", argv[3]); return 1; }
    return 0;
  }
  if (argc == 4 && std::strcmp(argv[1], "unpack") == 0) {
    std::vector<u8> in;
    if (!read_file(argv[2], in)) { std::fprintf(stderr, "error: no se puede leer la entrada '%s'\n", argv[2]); return 1; }
    std::vector<u8> out;
    if (!unpack(in.data(), in.size(), out)) { std::fprintf(stderr, "error: '%s' no es un archivo Packrat valido o esta danado\n", argv[2]); return 1; }
    if (!write_file(argv[3], out.data(), out.size())) { std::fprintf(stderr, "error: no se puede escribir la salida '%s'\n", argv[3]); return 1; }
    return 0;
  }
  std::fprintf(stderr, "uso: press.exe pack <entrada> <salida>\n       press.exe unpack <entrada> <salida>\n       press.exe --selftest\n");
  return 2;
}
