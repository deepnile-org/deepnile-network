// wit_check: HS-O3's messages in a session outside mt-block (tools\mt-block\mt-wit.h; docs\block-layer-spec.md 8p, 8n.1; HS3.1b, round
// 673). No model, no network, no card.
//   wit_check selftest    mt-wit.h's own checks (the same as mt-block's selftest line "(HS3.1b)"), then the device-wide lock in a folder of
//                         the system's temporary one: one create of a name, a second refused with the first's bytes, a second commitment
//                         told apart, a folder that is not there refused, a lock a day old pruned (its folder left empty); exit 0 when all hold
// Built: cl /nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 wit_check.cpp ..\..\crypto\monocypher\monocypher.c /Fe:wit_check.exe
//        (g++ -std=c++17 -O2 wit_check.cpp ../../crypto/monocypher/monocypher.c -o wit_check)
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS   // a test driver's own temporary files
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../mt-wit.h"
#include <cstdlib>
#ifndef _WIN32
#include <sys/time.h>
#include <utime.h>
#endif

using namespace mtdraw;

static std::string temp_dir() {
#ifdef _WIN32
    char b[MAX_PATH + 1]; const DWORD n = GetTempPathA(MAX_PATH, b); std::string t = n ? std::string(b, n) : std::string(".\\");
    t += "wit_check-" + std::to_string((unsigned long) GetCurrentProcessId());
#else
    const char * e = getenv("TMPDIR"); std::string t = std::string(e && *e ? e : "/tmp") + "/wit_check-" + std::to_string((unsigned long) getpid());
#endif
    return t;
}
static void age_file(const std::string & p, double days) {   // its modification time set back
#ifdef _WIN32
    HANDLE h = CreateFileA(p.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    FILETIME ft; GetSystemTimeAsFileTime(&ft); uint64_t v = ((uint64_t) ft.dwHighDateTime << 32) | ft.dwLowDateTime; v -= (uint64_t) (days * 864000000000.0);
    ft.dwLowDateTime = (DWORD) v; ft.dwHighDateTime = (DWORD) (v >> 32); SetFileTime(h, nullptr, nullptr, &ft); CloseHandle(h);
#else
    struct timeval tv[2]; gettimeofday(&tv[0], nullptr); tv[0].tv_sec -= (time_t) (days * 86400.0); tv[1] = tv[0]; utimes(p.c_str(), tv);
#endif
}
static double unix_ms_now() {
#ifdef _WIN32
    FILETIME ft; GetSystemTimeAsFileTime(&ft); const uint64_t v = ((uint64_t) ft.dwHighDateTime << 32) | ft.dwLowDateTime; return (double) ((v - 116444736000000000ull) / 10000ull);
#else
    struct timeval tv; gettimeofday(&tv, nullptr); return tv.tv_sec * 1000.0 + tv.tv_usec / 1000.0;
#endif
}
static std::string lock_case() {
    const std::string d = temp_dir(); if (!make_dir(d)) return "no temporary folder";
    uint8_t sd[32]; mtid::DevKey hd, me; for (int i = 0; i < 32; i++) sd[i] = (uint8_t) (i + 3); mtid::ed25519_keypair(sd, hd.sk, hd.pk);
    for (int i = 0; i < 32; i++) sd[i] = (uint8_t) (i + 90); mtid::ed25519_keypair(sd, me.sk, me.pk);
    const std::string conv(8, '\x07'), hk = key_of(hd), c1 = c_of(std::string(32, '\x01')), c2 = c_of(std::string(32, '\x02'));
    const Endc e1 = endc_make(hd, key_of(me), conv, 1, c1, 2, 50, 0), e2 = endc_make(hd, key_of(me), conv, 1, c2, 2, 50, 0);
    Endc got; std::string w; std::string why;
    int a = mtwit::member_endc(endc_bytes(e1), hk, me, conv, d, 51, 0, zeros(48), got, w);
    if (a != mtwit::MA_WIT || w.size() != 137) why = std::string("the first T_ENDC: ") + mtwit::mact_name(a);
    if (why.empty()) { a = mtwit::member_endc(endc_bytes(e1), hk, me, conv, d, 51, 0, zeros(48), got, w); if (a != mtwit::MA_HELD || !w.empty()) why = std::string("the same commitment again: ") + mtwit::mact_name(a); }
    if (why.empty()) { a = mtwit::member_endc(endc_bytes(e2), hk, me, conv, d, 51, 0, zeros(48), got, w); if (a != mtwit::MA_SECOND) why = std::string("a second commitment: ") + mtwit::mact_name(a); }
    if (why.empty()) { a = mtwit::member_endc(endc_bytes(e1), hk, me, conv, d + sep() + "no-such-folder", 51, 0, zeros(48), got, w); if (a != mtwit::MA_LOCK_ERR) why = std::string("a folder not there: ") + mtwit::mact_name(a); }
    const std::string f = d + sep() + wit_lock_name(hk, conv, 1);
    if (why.empty() && mtwit::lock_prune(d, unix_ms_now()) != 0) why = "a fresh lock pruned";
    age_file(f, 1.5);
    if (why.empty() && mtwit::lock_prune(d, unix_ms_now()) != 1) why = "a lock a day and a half old not pruned";
    if (why.empty() && mtwit::member_endc(endc_bytes(e1), hk, me, conv, d, 51, 0, zeros(48), got, w) != mtwit::MA_WIT) why = "the name free again after the prune";
    remove(f.c_str());
#ifdef _WIN32
    RemoveDirectoryA(d.c_str());
#else
    rmdir(d.c_str());
#endif
    return why;
}
int main(int argc, char ** argv) {
    if (argc >= 2 && std::string(argv[1]) == "selftest") {
        const std::string a = mtwit::selftest(), b = a.empty() ? lock_case() : std::string("not run");
        printf("wit_check selftest (mt-wit.h, block-layer-spec 8p, 8n.1): %s; the device-wide lock: %s\n", a.empty() ? "ok" : ("WRONG: " + a).c_str(), b.empty() ? "ok" : ("WRONG: " + b).c_str());
        return a.empty() && b.empty() ? 0 : 1;
    }
    printf("usage: wit_check selftest\n"); return 2;
}
