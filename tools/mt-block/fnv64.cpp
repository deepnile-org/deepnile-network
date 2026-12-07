// FNV-1a 64 of a byte range of a file, as mt-shard names its cache files (16 hex digits).
//   fnv64 <file> <offset> <length>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <vector>
int main(int argc, char ** argv) {
    if (argc < 4) { fprintf(stderr, "usage: fnv64 <file> <offset> <length>\n"); return 2; }
    FILE * f = fopen(argv[1], "rb"); if (!f) { fprintf(stderr, "cannot open\n"); return 1; }
    const uint64_t off = strtoull(argv[2], nullptr, 10), len = strtoull(argv[3], nullptr, 10);
    _fseeki64(f, (long long) off, SEEK_SET);
    uint64_t h = 14695981039346656037ULL, left = len;
    std::vector<unsigned char> b(1 << 20);
    while (left > 0) {
        const size_t n = fread(b.data(), 1, (size_t) (left < b.size() ? left : b.size()), f);
        if (n == 0) { fprintf(stderr, "short file\n"); return 1; }
        for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 1099511628211ULL; }
        left -= n;
    }
    printf("%016llx\n", (unsigned long long) h);
    return 0;
}
