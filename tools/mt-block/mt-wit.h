// mt-wit.h: HS-O3's messages in a session, the parts that read no socket and start no thread (HS3.1b; docs\block-layer-spec.md 8p and
// 8n.1; round 673). For head-serve and a member in mt-block.cpp, and for its own driver tools\mt-block\test\wit_check.cpp:
//  - the beacon's answers: the node's `beacon <n> <96 hex> [<age_ms>]` lines (link-spec 17.2) and 8n.1's chain file, which the test
//    switch MT_BLOCK_TEST_BEACON stands in for the node with (`newest` and `round` lines);
//  - the beacon file a process uses (cfg_of): a test chain only under that switch (DRW-I6), quicknet only with blst (HS3.7: not in this
//    build, so no beacon and form W); the clock's round on the file's chain, or on quicknet's genesis and period without one;
//  - the member's device-wide lock (an atomic create of <MT_BLOCK_WIT_DIR>/<wit_lock_name>, holding the first T_ENDC's 122 bytes so a
//    second commitment is told apart in any process of the device key), its answer to a T_ENDC (member_endc), its WRECs;
//  - the head's commitment a (conv, j) (Commit): the keys a T_ENDC went to, each key's first T_WIT classified under the head's one lock
//    (head_wit, on 8n's classify), the second and late ones counted, the record's entries, the draw's validity (draw_classes) and its
//    EXDRAW's fields (exd_of).
// Integers little-endian unless said (mt-draw.h's).
#pragma once
#include "mt-draw.h"
#include <map>
#include <set>
#ifndef _WIN32
#include <cerrno>
#endif
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")   // RegGetValueA (boot_id_os)
#endif

namespace mtwit {

static const uint64_t QN_GENESIS = 1692803367;   // drand quicknet (hs-o3-design appendix A.1): a clock's round without a beacon file
static const uint32_t QN_PERIOD = 3;
static const uint32_t WACK_WAIT_MS = 10000;      // 2.6: a member waits 10 s for its T_WACK
static const uint32_t SEAL_AFTER_MS = 10000;     // round 673 (decided, named in 8p's as-built): a record sealed no earlier than 10 s after the T_ENDC's send
static const size_t WRECS_KEPT = 256;            // round 673 (named): the member's WRECs kept in memory until the economy's seal (G.30), the oldest dropped past it

// ---- the beacon's answers (8p; 8n.1)
struct Rnd { bool ok = false; uint64_t n = 0; std::string sig; uint64_t age_ms = 0; };
inline bool dec(const std::string & t, uint64_t & v) {   // decimal digits only, no leading zero, no wrap
    if (t.empty() || t.size() > 20 || (t.size() > 1 && t[0] == '0')) return false;
    v = 0; for (char c : t) { if (c < '0' || c > '9') return false; const uint64_t d = (uint64_t) (c - '0'); if (v > (UINT64_MAX - d) / 10) return false; v = v * 10 + d; }
    return true;
}
inline std::vector<std::string> words(const std::string & l0) {
    std::string l = l0; while (!l.empty() && (l.back() == '\r' || l.back() == '\n')) l.pop_back();
    std::vector<std::string> w; size_t a = 0;
    for (;;) { const size_t b = l.find(' ', a); w.push_back(l.substr(a, b == std::string::npos ? std::string::npos : b - a)); if (b == std::string::npos) break; a = b + 1; }
    return w;
}
inline bool round_of(const std::string & tn, const std::string & th, Rnd & r) {
    return dec(tn, r.n) && r.n >= 1 && r.n <= mtdraw::ROUND_MAX && mtdraw::unhexs(th, 48, r.sig);
}
// the node's answer: `beacon <n> <96 hex> <age_ms>` to `beacon newest`, `beacon <n> <96 hex>` to `beacon round <n>`; anything else none
inline Rnd parse_node(const std::string & line, bool newest) {
    const std::vector<std::string> w = words(line); Rnd r;
    if (w.size() != (newest ? 4u : 3u) || w[0] != "beacon" || !round_of(w[1], w[2], r)) return Rnd();
    if (newest && !dec(w[3], r.age_ms)) return Rnd();
    r.ok = true; return r;
}
// 8n.1's chain file for MT_BLOCK_TEST_BEACON: its `newest` line, or the `round` line of n; other lines ignored, a malformed one alone
inline Rnd file_ask(const std::string & text, bool newest, uint64_t n) {
    size_t a = 0;
    while (a < text.size()) {
        size_t b = text.find('\n', a); if (b == std::string::npos) b = text.size();
        const std::vector<std::string> w = words(text.substr(a, b - a)); a = b + 1;
        Rnd r;
        if (newest && w.size() == 4 && w[0] == "newest" && round_of(w[1], w[2], r) && dec(w[3], r.age_ms)) { r.ok = true; return r; }
        if (!newest && w.size() == 3 && w[0] == "round" && round_of(w[1], w[2], r) && r.n == n) { r.ok = true; return r; }
    }
    return Rnd();
}

// ---- the beacon file a process uses (MT_BLOCK_BEACON)
struct Cfg { bool on = false; std::string why; mtdraw::Beacon b; };
inline Cfg cfg_of(bool have, const std::string & text, bool test_switch) {
    Cfg c; if (!have) { c.why = "no beacon file (MT_BLOCK_BEACON)"; return c; }
    c.b = mtdraw::parse_beacon(text); if (!c.b.ok) { c.why = "the beacon file: " + c.b.why; return c; }
    for (auto & ch : c.b.chains) {
        if (ch.test && !test_switch) { c.why = "a test chain without MT_BLOCK_TEST_BEACON (DRW-I6)"; return c; }
#ifndef MT_DRAW_BLST
        if (!ch.test) { c.why = "a quicknet chain: this build has no blst (HS3.7)"; return c; }
#endif
    }
    c.on = true; return c;
}
// the round of a wall clock on the file's chain whose window holds it (8n), else on quicknet's genesis and period
inline uint64_t clock_round(const Cfg & c, int64_t wall_ms) {
    if (c.on) for (auto & ch : c.b.chains) {
        const uint64_t n = mtdraw::round_at_ms(wall_ms, ch.genesis, ch.period), t = mtdraw::round_time(n, ch.genesis, ch.period);
        if (ch.from_t <= t && (ch.until_t == 0 || t < ch.until_t)) return n;
    }
    return mtdraw::round_at_ms(wall_ms, QN_GENESIS, QN_PERIOD);
}
inline const mtdraw::Params & params(const Cfg & c) { static const mtdraw::Params def; return c.on ? c.b.P : def; }

// the boot's id (16 bytes: hs-o3-design 2.8, the open draw's): Windows' BootId (the registry's count of this machine's boots), Linux's
// boot_id, macOS's kern.bootsessionuuid, hashed; unknown: 16 random bytes, so every process is another boot and the wall clock bounds an
// open draw's window (named)
inline std::string boot_id_os() {
    std::string src;
#ifdef _WIN32
    DWORD v = 0, sz = sizeof v;
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", "BootId", RRF_RT_REG_DWORD, nullptr, &v, &sz) == ERROR_SUCCESS) src = "win-bootid " + std::to_string((unsigned long) v);
#elif defined(__APPLE__)
    char b[80] = { 0 }; size_t n = sizeof b - 1; if (sysctlbyname("kern.bootsessionuuid", b, &n, nullptr, 0) == 0) src = std::string("mac ") + b;
#else
    std::string t; if (mtdraw::read_file("/proc/sys/kernel/random/boot_id", t, 256)) src = "linux " + t;
#endif
    if (src.empty()) { uint8_t r[16] = { 0 }; mtid::os_random(r, 16); return std::string((const char *) r, 16); }
    return mtdraw::b2b(16, "DNILE-BOOT1" + src);
}

// ---- the member's device-wide lock (8p): 1 created (it holds bytes), 0 the device holds it already (its bytes in had; "" unreadable),
// -1 the folder is not usable. Owner-only: 0600 on POSIX; on Windows the program's data folder's own rights (named)
inline int lock_create(const std::string & path, const std::string & bytes, std::string & had) {
    had.clear();
#ifdef _WIN32
    HANDLE h = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_EXISTS || e == ERROR_ALREADY_EXISTS || e == ERROR_SHARING_VIOLATION) { mtdraw::read_file(path, had, 4096); return 0; }
        return -1;
    }
    DWORD w = 0; WriteFile(h, bytes.data(), (DWORD) bytes.size(), &w, nullptr); CloseHandle(h);
#else
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) { if (errno == EEXIST) { mtdraw::read_file(path, had, 4096); return 0; } return -1; }
    const ssize_t w = write(fd, bytes.data(), bytes.size()); (void) w; close(fd);
#endif
    return 1;   // the lock is the file's existence: a short write leaves it held and unreadable (a second commitment then not told apart: counted)
}
// the lock files older than a day removed (at a member's start: 2.6); how many went
inline int lock_prune(const std::string & dir, double now_unix_ms) {
    int n = 0;
    for (auto & f : mtdraw::list_dir(dir)) {
        if (f.size() != 16) continue;
        const std::string p = dir + mtdraw::sep() + f; double t = -1;
#ifdef _WIN32
        WIN32_FILE_ATTRIBUTE_DATA a; if (GetFileAttributesExA(p.c_str(), GetFileExInfoStandard, &a)) { const uint64_t ft = ((uint64_t) a.ftLastWriteTime.dwHighDateTime << 32) | a.ftLastWriteTime.dwLowDateTime; if (ft > 116444736000000000ull) t = (double) ((ft - 116444736000000000ull) / 10000ull); }
#else
        struct stat st; if (stat(p.c_str(), &st) == 0) t = (double) st.st_mtime * 1000.0;
#endif
        if (t >= 0 && now_unix_ms - t > 86400000.0 && remove(p.c_str()) == 0) n++;
    }
    return n;
}

// ---- the member's answer to a T_ENDC (8p): what it does, and its T_WIT's 137 bytes when it sends one
enum MAct { MA_WIT = 1, MA_BAD_MSG, MA_BAD_SIG, MA_NO_DIR, MA_HELD, MA_SECOND, MA_LOCK_ERR };
inline const char * mact_name(int a) {
    return a == MA_WIT ? "its T_WIT sent" : a == MA_BAD_MSG ? "not a T_ENDC" : a == MA_BAD_SIG ? "its signature fails (no T_WIT)" : a == MA_NO_DIR ? "no lock folder (MT_BLOCK_WIT_DIR): no T_WIT"
         : a == MA_HELD ? "this device answered it already (the lock file): no T_WIT" : a == MA_SECOND ? "a second commitment (another c, form, n_h or n_vh than the device's first): no T_WIT"
         : a == MA_LOCK_ERR ? "the lock folder is not usable: no T_WIT" : "?";
}
inline int member_endc(const std::string & body, const std::string & hk, const mtid::DevKey & me, const std::string & conv, const std::string & dir,
                       uint64_t n_m, uint64_t n_vm, const std::string & svm, mtdraw::Endc & e, std::string & wit137) {
    wit137.clear();
    if (!mtdraw::endc_parse(body, e)) return MA_BAD_MSG;
    if (!mtdraw::endc_check(e, hk, mtdraw::key_of(me), conv)) return MA_BAD_SIG;
    if (dir.empty()) return MA_NO_DIR;
    std::string had; const int lk = lock_create(dir + mtdraw::sep() + mtdraw::wit_lock_name(hk, conv, e.j), body, had);
    if (lk < 0) return MA_LOCK_ERR;
    if (lk == 0) { mtdraw::Endc f; if (mtdraw::endc_parse(had, f) && (f.c != e.c || f.form != e.form || f.n_h != e.n_h || f.n_vh != e.n_vh)) return MA_SECOND; return MA_HELD; }
    wit137 = mtdraw::wit_bytes(mtdraw::wit_make(me, hk, conv, e, n_m, n_vm, n_vm ? svm : mtdraw::zeros(48)));
    return MA_WIT;
}
// a kind-1 WREC (2.8): the T_ENDC's fields and its T_WIT (M_W rebuilt), its T_WACK (110 zeros: none), the reply's ms, the stranger bit
inline mtdraw::Wrec wrec1(const std::string & hk, const std::string & mk, const std::string & conv, const mtdraw::Endc & e, const std::string & wit137, const std::string & wack110, uint32_t reply_ms, bool stranger) {
    mtdraw::Wrec w; w.kind = 1; mtdraw::Wit t; mtdraw::wit_parse(wit137, t);
    mtdraw::MW m; m.hk = hk; m.mk = mk; m.conv = conv; m.j = e.j; m.c = e.c; m.form = e.form; m.n_h = e.n_h; m.n_vh = e.n_vh; m.n_m = t.n_m; m.n_vm = t.n_vm; m.svm = t.svm;
    w.mw = mtdraw::m_w(m); w.sig_w = t.sig; w.sig_e = e.sig; w.wack = wack110.size() == 110 ? wack110 : mtdraw::zeros(110); w.reply_ms = reply_ms; w.bit = stranger ? 1 : 0;
    w.hk = hk; w.mk = mk; w.conv = conv; return w;
}
inline mtdraw::Wrec wrec2(const std::string & hk, const std::string & mk, const std::string & conv, uint8_t why, uint32_t steps, uint32_t first_pos) {
    mtdraw::Wrec w; w.kind = 2; w.hk = hk; w.mk = mk; w.conv = conv; w.why = why; w.steps = steps; w.first_pos = first_pos; return w;
}
// a member's check of its T_WACK: its signature under the head's proven key, its j and the h of the T_WIT it sent
inline bool wack_ok(const std::string & body, const std::string & hk, const std::string & mk, const std::string & conv, uint32_t j, const std::string & wit137, mtdraw::Wack & a) {
    return mtdraw::wack_parse(body, a) && a.j == j && a.h == mtdraw::wit_hash(wit137) && mtdraw::wack_check(a, hk, mk, conv);
}

// ---- the head's commitment a (conv, j) (8p), under the head's one lock (every block's engine shares it)
struct Key { bool endc = false, got = false, acked = false; uint8_t status = 0; std::string vote; };
struct Commit {
    uint32_t j = 0; std::string hk, conv, s, c; uint8_t form = 2; uint64_t n_h = 0, n_vh = 0; double t0 = 0; uint64_t t_wall = 0; uint32_t p1 = 0;
    bool draw = false, classed = false, sealed = false; std::set<std::string> strangers; std::map<std::string, Key> keys;
    int dv = -1; uint64_t r = 0; std::string sigma_r;   // the draw's validity at CLASSED (DV_*), its round and, once verified, its σ_r
    std::vector<mtdraw::Entry> full; std::vector<mtdraw::Short> shorts;
    int n_second = 0, n_after_park = 0, n_after_seal = 0, n_bad = 0, n_unsent = 0, n_endc = 0, n_no_vote = 0;
};
// a T_WIT read for its key: 0 neither acknowledged nor listed (why says which), else its status 1-5, its entry kept for the record
inline int head_wit(Commit & C, const std::string & mk, const std::string & wit, bool parked, double now, const mtdraw::Beacon * B, const mtdraw::Params & P, std::string & why) {
    why.clear();
    auto it = C.keys.find(mk); if (it == C.keys.end() || !it->second.endc) { why = "no T_ENDC went to its key"; C.n_unsent++; return 0; }
    Key & k = it->second;
    mtdraw::Sent S; S.hk = C.hk; S.conv = C.conv; S.c = C.c; S.j = C.j; S.form = C.form; S.n_h = C.n_h; S.n_vh = C.n_vh;
    mtdraw::Seen W; W.mk = mk; W.first = !k.got; W.parked = parked; W.stranger = C.strangers.count(mk) > 0;
    const double ar = now - C.t0; W.arrival = (uint32_t) (ar < 0 ? 0.0 : ar > 4.0e9 ? 4.0e9 : ar);
    if (W.first && C.sealed) { k.got = true; why = "after the record"; C.n_after_seal++; return 0; }
    uint64_t m = 0; const int st = mtdraw::classify(S, W, wit, B, P, m, why);
    if (st == 0) { if (!W.first) C.n_second++; else { C.n_after_park++; k.got = true; } return 0; }
    k.got = true; k.status = (uint8_t) st;
    if (st <= 3) {
        mtdraw::Wit w; mtdraw::wit_parse(wit, w); mtdraw::Entry x; x.key = mk; x.n_m = w.n_m; x.n_vm = w.n_vm; x.svm = w.svm; x.sig_w = w.sig;
        x.status = (uint8_t) st; x.arrival = W.arrival; x.vote = (st != 3 && k.vote.size() == 196) ? k.vote : mtdraw::zeros(196); C.full.push_back(x);
    } else { mtdraw::Short q; q.h = mtdraw::wit_hash(wit); q.status = (uint8_t) st; q.arrival = W.arrival; C.shorts.push_back(q); if (st == 4) C.n_bad++; }
    return st;
}
// WIT_WAIT's end (CLASSED, 2.7): DV_OK with r (form D: the round rule; W: 0); else why the draw is void
enum { DV_OK = 0, DV_NO_COUNTED = 1, DV_LIVE = 2, DV_NO_ROUND = 3 };
inline int draw_classes(const Commit & C, const mtdraw::Params & P, uint64_t & r, std::string & live_key) {
    bool any = false; for (auto & x : C.full) if (x.status == 1 || x.status == 2) any = true;
    if (!any) return DV_NO_COUNTED;
    if (C.form == 1) { mtdraw::round_rule(C.n_h, C.full, P, r); return DV_OK; }
    for (auto & x : C.full) if ((x.status == 1 || x.status == 2) && x.n_vm > C.n_vh + P.live) { live_key = x.key; return DV_LIVE; }
    r = 0; return DV_OK;
}
// the record's draw part (2.8) from a commitment: its d and result computed here (unsigned; exd_seal signs it)
inline mtdraw::Exdraw exd_of(const Commit & C, const std::string & model16, const std::string & chain32, uint64_t r, const std::string & sigma_r, uint16_t e, uint8_t B, uint8_t U, uint16_t cal, uint32_t N, uint32_t epoch) {
    mtdraw::Exdraw x; x.hk = C.hk; x.t = C.t_wall; x.conv = C.conv; x.model = model16.size() == 16 ? model16 : mtdraw::zeros(16);
    x.form = C.form; x.chain = C.form == 1 ? chain32 : mtdraw::zeros(32); x.s = C.s; x.c = C.c; x.j = C.j; x.p1 = C.p1; x.n_h = C.n_h; x.n_vh = C.n_vh;
    x.r = C.form == 1 ? r : 0; x.sigma_r = C.form == 1 ? sigma_r : mtdraw::zeros(48); x.e = e; x.B = B; x.U = U; x.cal = cal; x.N = N; x.epoch = epoch;
    x.full = C.full; x.shorts = C.shorts;
    std::sort(x.full.begin(), x.full.end(), [](const mtdraw::Entry & a, const mtdraw::Entry & b) { return a.key < b.key; });   // d_W reads the set in key order whatever this order
    x.result = mtdraw::decoy_of(mtdraw::d_of(x), mtdraw::t_p(e, cal)) ? 1 : 0;
    return x;
}

// ---- the selftest (mt-block's "(HS3.1b)" line; wit_check selftest): no file, no clock, no socket; "" or what failed
inline std::string selftest() {
    using namespace mtdraw;
    std::string K; for (int i = 1; i <= 32; i++) K.push_back((char) i);
    const std::string s1 = test_round(K, 1), s42 = test_round(K, 42);
    {   Rnd a = parse_node("beacon 42 " + hex(s42) + " 1500", true); if (!a.ok || a.n != 42 || a.sig != s42 || a.age_ms != 1500) return "the node's newest line";
        if (parse_node("beacon 42 " + hex(s42), true).ok || !parse_node("beacon 42 " + hex(s42), false).ok || parse_node("beacon none", true).ok || parse_node("beacon 042 " + hex(s42), false).ok
            || parse_node("beacon 0 " + hex(s42), false).ok || parse_node("beacon 42 " + hex(s42).substr(2), false).ok || parse_node("beacon 1099511627777 " + hex(s42), false).ok) return "the node's lines refused";
        const std::string f = "key " + hex(K) + std::string(128, '0') + "\nround 1 " + hex(s1) + "\r\nround 42 " + hex(s42) + "\nround 43 zz\nsomething else\nnewest 42 " + hex(s42) + " 9\n";
        if (!file_ask(f, false, 1).ok || file_ask(f, false, 42).sig != s42 || file_ask(f, false, 43).ok || file_ask(f, true, 0).age_ms != 9 || file_ask("round 1 " + hex(s1), true, 0).ok) return "the chain file";
        if (hex(test_round(K, 10)) != "606f46f0214e7a17ba522f7bba020a7841b700a10b0dc3d159338d785a581d4e815e2b17d1f64c30f27d5d329663ce3e"
            || hex(s42) != "34dac0bccf7d70d83c41b37aa1b5d5e311a0e6d2c6883f04af319a63d054af5b8f305ece393ba39e1d1e5b8b1789ccc9"
            || hex(test_round(K, ROUND_MAX)) != "1b5fd2c2d161fa620d1a7a791d358e6c7eac6b069d2eefd0f5880238a8d55d65148748cb6d93622f21cf7cb78bb3c7aa") return "8n.1's vectors";
    }
    const std::string bf = std::string("{\"v\":2,\"chains\":[{\"name\":\"t\",\"hash\":\"") + std::string(64, 'b') + "\",\"key\":\"" + hex(K) + std::string(128, '0') + "\",\"period\":3,\"genesis\":1692803367,\"scheme\":\"" + TEST_SCHEME
        + "\",\"dst\":\"-\",\"from_t\":0,\"until_t\":0}],\"relays\":[],\"k\":30,\"grid\":10,\"v_wide\":100,\"stall_s\":600,\"window_s\":7200}";
    const Cfg cf = cfg_of(true, bf, true);
    if (!cf.on || cfg_of(true, bf, false).on || cfg_of(false, "", true).on || cfg_of(true, "{", true).on) return "the beacon file's use";
    if (clock_round(cf, 1692803367000ll + 2999) != 1 || clock_round(cf, 1692803367000ll + 3000) != 2 || clock_round(Cfg(), 1692803367000ll + 6000) != 3) return "the clock's round";
    // a T_ENDC to a member, its T_WIT, the head's statuses, the draw and its record
    uint8_t sd[32]; mtid::DevKey hd, m1, m2, m3;
    auto mk = [&](mtid::DevKey & k, int b) { for (int i = 0; i < 32; i++) sd[i] = (uint8_t) (i * 7 + b); mtid::ed25519_keypair(sd, k.sk, k.pk); };
    mk(hd, 1); mk(m1, 2); mk(m2, 3); mk(m3, 4);
    const std::string conv = std::string("\x11\x22\x33\x44\x55\x66\x77\x88", 8), hk = key_of(hd);
    Commit C; C.j = 1; C.hk = hk; C.conv = conv; C.s = std::string(32, '\x05'); C.c = c_of(C.s); C.form = 1; C.n_vh = 39000000; C.n_h = 39000002; C.t0 = 1000; C.t_wall = 1692803367000ull + 117000000000ull; C.p1 = 300; C.draw = true;
    for (const mtid::DevKey * k : { &m1, &m2, &m3 }) { Key & x = C.keys[key_of(*k)]; x.endc = true; x.vote = vote_make(*k, hk, conv, std::string(32, 'a'), 0, 25, 64, std::string(32, '\x09'), std::string(32, '\x01'), 100, 8, std::string(16, '\x02')); }
    C.strangers.insert(key_of(m1)); C.strangers.insert(key_of(m3));
    const Endc e1 = endc_make(hd, key_of(m1), conv, 1, C.c, 1, C.n_h, C.n_vh);
    Endc got; std::string w1;
    if (member_endc(endc_bytes(e1), hk, m1, conv, "", 39000003, 39000001, test_round(K, 39000001), got, w1) != MA_NO_DIR || !w1.empty()) return "a member with no lock folder";
    Endc bad = e1; bad.sig[3] ^= 1; if (member_endc(endc_bytes(bad), hk, m1, conv, "x", 1, 0, zeros(48), got, w1) != MA_BAD_SIG) return "a T_ENDC whose signature fails";
    if (member_endc("DNEC3", hk, m1, conv, "x", 1, 0, zeros(48), got, w1) != MA_BAD_MSG) return "a T_ENDC cut short";
    w1 = wit_bytes(wit_make(m1, hk, conv, e1, 39000003, 39000001, test_round(K, 39000001)));
    const Endc e2 = endc_make(hd, key_of(m2), conv, 1, C.c, 1, C.n_h, C.n_vh); const std::string w2 = wit_bytes(wit_make(m2, hk, conv, e2, 39000004, 0, zeros(48)));
    const Endc e3 = endc_make(hd, key_of(m3), conv, 1, C.c, 1, C.n_h, C.n_vh); const std::string w3 = wit_bytes(wit_make(m3, hk, conv, e3, 39000500, 0, zeros(48)));
    std::string why; const Params P = cf.b.P;
    if (head_wit(C, key_of(m1), w1, false, 1400, &cf.b, P, why) != 1) return "a counted T_WIT: " + why;
    if (head_wit(C, key_of(m1), w1, false, 1500, &cf.b, P, why) != 0 || C.n_second != 1) return "a second T_WIT";
    if (head_wit(C, key_of(m2), w2, false, 1600, &cf.b, P, why) != 5) return "a member not a stranger";
    if (head_wit(C, key_of(m3), w3, false, 1700, &cf.b, P, why) != 2) return "a clamped clock";
    { Commit D = C; D.keys[key_of(m3)].got = false; D.full.pop_back(); if (head_wit(D, key_of(m3), w3, true, 7000, &cf.b, P, why) != 0 || why != "after the park") return "a late T_WIT after the park"; }
    { Commit D = C; D.keys[key_of(m3)].got = false; D.full.pop_back(); if (head_wit(D, key_of(m3), w3, false, 7000, &cf.b, P, why) != 3 || !all_zero(D.full.back().vote)) return "a late T_WIT unparked"; }
    { Commit D = C; D.sealed = true; D.keys[key_of(m3)].got = false; if (head_wit(D, key_of(m3), w3, false, 7000, &cf.b, P, why) != 0 || D.n_after_seal != 1) return "a T_WIT after the record"; }
    { Commit D = C; D.keys.erase(key_of(m3)); if (head_wit(D, key_of(m3), w3, false, 1700, &cf.b, P, why) != 0 || D.n_unsent != 1) return "a T_WIT with no T_ENDC"; }
    { Commit D = C; std::string wb = w2; wb[30] ^= 1; D.keys[key_of(m2)].got = false; D.strangers.insert(key_of(m2)); if (head_wit(D, key_of(m2), wb, false, 1600, &cf.b, P, why) != 4) return "a bad T_WIT"; }
    uint64_t r = 0; std::string lk;
    if (draw_classes(C, P, r, lk) != DV_OK || r != gridceil((std::max)(39000003ull, 39000002ull + 100) + 30, 10)) return "the round rule at CLASSED";
    { Commit D = C; D.full.clear(); if (draw_classes(D, P, r, lk) != DV_NO_COUNTED) return "no counted witness"; }
    { Commit D = C; D.form = 2; D.full[0].n_vm = D.n_vh + P.live + 1; uint64_t r2; if (draw_classes(D, P, r2, lk) != DV_LIVE || lk != key_of(m1)) return "W against a live beacon"; }
    draw_classes(C, P, r, lk);
    Exdraw x = exd_of(C, std::string(16, '\x0c'), cf.b.chains[0].hash, r, test_round(K, r), 999, 1, 3, 4000, 0, 0);
    if (x.result != 1) return "T_p at e 999 and CAL 4,000";
    const std::string rec = exd_seal(x, hd);
    const Verdict v = draw_verify(rec, &cf.b, nullptr, nullptr);
    if (v.exit != 0 || v.label != 1 || !v.decoy || !v.test_chain) return "the sealed record under draw-verify: " + std::to_string(v.exit) + " " + v.why;
    // the member's WRECs against the record
    mtdraw::Wack a1 = wack_make(hd, key_of(m1), conv, 1, wit_hash(w1), 1, 400);
    if (!wack_ok(wack_bytes(a1), hk, key_of(m1), conv, 1, w1, a1)) return "a T_WACK the member checks";
    { mtdraw::Wack b = a1; b.sig[1] ^= 1; mtdraw::Wack o; if (wack_ok(wack_bytes(b), hk, key_of(m1), conv, 1, w1, o) || wack_ok(wack_bytes(a1), hk, key_of(m1), conv, 1, w2, o)) return "a bad T_WACK taken"; }
    const std::string wr = wrec_bytes(wrec1(hk, key_of(m1), conv, e1, w1, wack_bytes(a1), 412, true)) + wrec_bytes(wrec2(hk, key_of(m2), conv, 1, 7, 0));
    std::vector<Wrec> W; if (!wrecs_parse(wr, W, why) || W.size() != 2 || wrec_bytes(W[0]).size() != 448 || wrec_bytes(W[1]).size() != 87) return "the WRECs' bytes";
    const Verdict v2 = draw_verify(rec, &cf.b, &W, nullptr);
    if (v2.exit != 0) return "the record with its member's WRECs: " + std::to_string(v2.exit) + " " + v2.why;
    { mtdraw::Wack bad4 = wack_make(hd, key_of(m1), conv, 1, wit_hash(w1), 4, 400); std::vector<Wrec> W4{ wrec1(hk, key_of(m1), conv, e1, w1, wack_bytes(bad4), 412, true) };
      if (draw_verify(rec, &cf.b, &W4, nullptr).exit != 7) return "a head's T_WACK unlike its record (U2)"; }
    return "";
}

}   // namespace mtwit
