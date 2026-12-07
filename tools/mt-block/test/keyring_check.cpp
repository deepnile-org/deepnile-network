// keyring_check: test_keyring.sh's driver (link-security-spec 9e, round 377); not a program of the device. It reads a key
// file with mt-id.h's load_key, as every program of the device does, and seals with mt-id.h's one Linux writer.
//   keyring_check seal FILE [HEX64]  "sealed PUB" (FILE written, mode 0600) | "nokeyring WHY" | "refused WHY"; exit 0, 3, 4
//   keyring_check read FILE          "key PUB" | "refused WHY"; exit 0, 1
//   keyring_check form FILE HEX64    FILE written in the plain form (64 hex, a newline): the writer's fallback (9e)
//   keyring_check unlock FILE        mt-id.h's keyring_unlock, the owner's program's step: "unlocked" | "refused WHY"
//   keyring_check many FILE N        N reads of FILE in one process (round P93's KR16, SEC-I9): "call I MS ms threads T:
//                                    WORDS" for each, then "threads after call 2: A, after call N: B, most C"
// PUB is the device key (Ed25519) the seed gives, so a seal and a read of one seed print one PUB.
#include "mt-id.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

static bool put(const char * file, const std::string & b) {
    const int fd = open(file, O_WRONLY | O_CREAT | O_EXCL, 0600); if (fd < 0) return false;
    const bool ok = write(fd, b.data(), b.size()) == (ssize_t) b.size(); return close(fd) == 0 && ok;
}
int main(int argc, char ** argv) {
    if (argc < 3) { fprintf(stderr, "keyring_check seal FILE [HEX64] | read FILE | form FILE HEX64\n"); return 2; }
    const std::string cmd = argv[1]; const char * file = argv[2];
    if (cmd == "unlock") {   // the owner's program's step at its start (9e's keyring_unlock)
        std::string raw; if (FILE * f = fopen(file, "rb")) { char b[256]; size_t n; while ((n = fread(b, 1, sizeof b, f)) > 0 && raw.size() < 4096) raw.append(b, n); fclose(f); }
        const std::string w = mtid::keyring_unlock(raw, file);
        if (!w.empty()) { printf("refused %s\n", w.c_str()); return 1; }
        printf("unlocked\n"); return 0;
    }
    if (cmd == "many") {   // P93's KR16: N reads in one process, the process's threads counted from /proc/self/task
        const int n = argc >= 4 ? atoi(argv[3]) : 0;
        if (n < 2 || n > 1000) { fprintf(stderr, "many FILE N: N from 2 to 1000\n"); return 2; }
        auto tasks = [] { int c = 0; if (DIR * d = opendir("/proc/self/task")) { while (dirent * e = readdir(d)) if (e->d_name[0] != '.') ++c; closedir(d); } return c; };
        int at2 = 0, most = 0;
        for (int i = 1; i <= n; ++i) {
            const auto a = std::chrono::steady_clock::now();
            mtid::DevKey k; const std::string w = mtid::load_key(file, k);
            const long ms = (long) std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - a).count();
            const int th = tasks(); if (th > most) most = th; if (i == 2) at2 = th;
            printf("call %d %ld ms threads %d: %s\n", i, ms, th, w.empty() ? ("key " + k.name()).c_str() : ("refused " + w).c_str());
            fflush(stdout);
        }
        printf("threads after call 2: %d, after call %d: %d, most %d\n", at2, n, tasks(), most);
        return 0;
    }
    if (cmd == "read") {
        mtid::DevKey k; const std::string w = mtid::load_key(file, k);
        if (!w.empty()) { printf("refused %s\n", w.c_str()); return 1; }
        printf("key %s\n", k.name().c_str()); return 0;
    }
    uint8_t seed[32], sk[64], pk[32];
    if (argc >= 4) { if (!mtid::unhex(argv[3], seed, 32)) { fprintf(stderr, "HEX64: 64 lower-case hex\n"); return 2; } }
    else if (!mtid::os_random(seed, 32)) { fprintf(stderr, "no random source\n"); return 2; }
    mtid::ed25519_keypair(seed, sk, pk); crypto_wipe(sk, 64);
    if (cmd == "form") { const bool ok = put(file, mtid::hex(seed, 32) + "\n"); crypto_wipe(seed, 32); printf(ok ? "plain %s\n" : "cannot write\n", mtid::hex(pk, 32).c_str()); return ok ? 0 : 2; }
    if (cmd != "seal") return 2;
    std::string bytes; bool nokr = false; const std::string w = mtid::seal_seed_keyring(seed, "DeepNile test key", bytes, &nokr); crypto_wipe(seed, 32);
    if (!w.empty()) { printf("%s %s\n", nokr ? "nokeyring" : "refused", w.c_str()); return nokr ? 3 : 4; }
    if (!put(file, bytes)) { printf("refused cannot write %s\n", file); return 4; }
    printf("sealed %s\n", mtid::hex(pk, 32).c_str()); return 0;
}
