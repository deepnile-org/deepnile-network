// draw_check: the hidden exams' draw outside mt-block (tools\mt-block\mt-draw.h; docs\block-layer-spec.md 8n; HS-O3's piece HS3.1a, round
// 612). No model, no network, no card. Its cases are the design's P frame (docs\plans\hs-o3-design.md 7):
//   draw_check selftest                   mt-draw.h's own checks (the same as mt-block's selftest line "(HS-O3)"); exit 0 when all hold
//   draw_check verify REC [BEACON] [WRECS] the same draw-verify as `mt-block draw-verify` (its exits 0-7; MT_BLOCK_EXAM_SHARE from the environment)
//   draw_check gen DIR N SEED             SX2's records: N EXDRAWs of both forms, 1-16 stranger blocks, every T_WIT's inputs, a test beacon
//                                         file (DIR\beacon.json), DIR\gen.txt (each record's d, r, result and thirds) for draw_verify.py --sx2
//   draw_check sx1 SEED                   SX1: 100,000 draws a form at each e(N) and CAL, and in a test table of four cells
//   draw_check sx4 SEED                   SX4: the round rule over 10,000 random witness sets
//   draw_check sx24                       SX24's pure half, in a folder of the system's temporary one (left empty)
//   draw_check sx35                       SX35's values, one a line, for draw_verify.py --sx35 to compare with Python's integers
// Built: cl /nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 draw_check.cpp ..\..\crypto\monocypher\monocypher.c /Fe:draw_check.exe
//        (g++ -std=c++17 -O2 draw_check.cpp ../../crypto/monocypher/monocypher.c -o draw_check)
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS   // fopen and getenv: a test driver's own files and switches
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../mt-draw.h"
#include <cmath>
#include <cstdlib>
#include <map>

using namespace mtdraw;

// a deterministic stream (BLAKE2b in counter mode over the seed): every case of a seed is the same on every machine
struct Rng {
    std::string seed; uint64_t ctr = 0; std::string buf; size_t at = 0;
    explicit Rng(const std::string & s) : seed(s) {}
    std::string bytes(size_t n) { std::string o; while (o.size() < n) { if (at >= buf.size()) { buf = b2b(64, seed + le(ctr++, 8)); at = 0; } const size_t k = (std::min)(n - o.size(), buf.size() - at); o += buf.substr(at, k); at += k; } return o; }
    uint64_t u64() { return get(bytes(8), 0, 8); }
    uint64_t below(uint64_t n) { return n == 0 ? 0 : u64() % n; }
    bool chance(int pct) { return (int) below(100) < pct; }
    mtid::DevKey key() { mtid::DevKey k; const std::string s = bytes(32); mtid::ed25519_keypair((const uint8_t *) s.data(), k.sk, k.pk); return k; }
};
static std::string test_beacon_json(const std::string & tkey, const std::string & chash) {
    return std::string("{\"v\":2,\"chains\":[{\"name\":\"test\",\"hash\":\"") + hex(chash) + "\",\"key\":\"" + hex(tkey) + std::string(128, '0') + "\",\"period\":3,\"genesis\":1692803367,\"scheme\":\""
        + TEST_SCHEME + "\",\"dst\":\"-\",\"from_t\":0,\"until_t\":0}],\"relays\":[\"http://127.0.0.1:1\"],\"k\":30,\"grid\":10,\"v_wide\":100,\"stall_s\":600,\"window_s\":7200}";
}
static std::string table40() {   // a test table: cell (B, U) = 1000 + 75 x ((B - 1) x 5 + U - 1), 1,000-3,925
    std::string t = "150:50:50:5000:"; for (int i = 0; i < 40; i++) t += (i ? "," : "") + std::to_string(1000 + 75 * i); return t;
}

// one draw made as a head makes it: n T_WITs classified, the record built and sealed; inputs written for the second implementation
struct Made { std::string rec, wits, line; bool valid = false; };
static Made make_one(Rng & g, const Beacon & bc, const std::string & tkey, const Share & sh, int form, int idx) {
    Made M; const mtid::DevKey hd = g.key(); Exdraw x;
    const uint64_t R0 = 39000000 + g.below(1000000);   // the true round at the commitment
    x.conv = g.bytes(8); x.model = g.bytes(16); x.form = (uint8_t) form; x.s = g.bytes(32); x.c = c_of(x.s); x.t = 1764300000000ull + g.below(1000000000);
    x.p1 = 100 + (uint32_t) g.below(1500); x.n_vh = R0 - g.below(30); x.n_h = (std::max)(R0 - (g.chance(20) ? g.below(600) : 0), x.n_vh);
    x.B = (uint8_t) (1 + g.below(8)); x.U = (uint8_t) (1 + g.below(5)); const uint64_t Ns[] = { 0, 50, 500, 2525, 5000, 1000000 }; x.N = (uint32_t) Ns[g.below(6)]; x.epoch = x.N ? 7 : 0;
    x.e = (uint16_t) e_of(sh, x.N); x.cal = (uint16_t) cal_of(sh, x.B, x.U);
    Sent S; S.hk = key_of(hd); S.conv = x.conv; S.c = x.c; S.j = 1; S.form = x.form; S.n_h = x.n_h; S.n_vh = x.n_vh;
    const int n = 1 + (int) g.below(8); bool honest_done = false;
    for (int i = 0; i < n; i++) {
        const mtid::DevKey mk = g.key(); const Endc en = endc_make(hd, key_of(mk), x.conv, 1, x.c, x.form, x.n_h, x.n_vh);
        Seen W; W.mk = key_of(mk); W.stranger = !honest_done || g.chance(80); W.first = !honest_done || g.chance(90);
        W.arrival = (uint32_t) (!honest_done || g.chance(80) ? g.below(5001) : 5001 + g.below(4000)); W.parked = W.arrival > WIT_WAIT_MS && g.chance(50);
        uint64_t n_m = R0 + g.below(5) - 2, n_vm = R0 - g.below(29);
        if (honest_done && g.chance(25)) n_m = R0 + 100 + g.below(1000);   // past the clamp
        if (honest_done && g.chance(15)) n_m = R0 - 40 - g.below(100);      // behind
        if (g.chance(20)) n_vm = 0;
        if (form == 2 && n_vm > x.n_vh + 50) n_vm = x.n_vh + g.below(50);   // a W draw that holds: no live proof in its set
        std::string svm = n_vm ? test_round(tkey, n_vm) : zeros(48);
        const bool bad_sig = honest_done && g.chance(8), bad_svm = honest_done && g.chance(8);
        if (bad_svm) { if (n_vm == 0) n_vm = R0 - 3; svm = test_round(tkey, n_vm + 1); }
        Wit w = wit_make(mk, key_of(hd), x.conv, en, n_m, n_vm, svm); std::string wb = wit_bytes(w);
        if (bad_sig) wb[80] ^= 4;
        uint64_t m = 0; std::string why; const int st = classify(S, W, wb, &bc, bc.P, m, why);
        char ln[200]; snprintf(ln, sizeof ln, " %d %d %d %u %d %llu\n", W.first ? 1 : 0, W.parked ? 1 : 0, W.stranger ? 1 : 0, W.arrival, st, (unsigned long long) m);
        M.wits += hex(W.mk) + " " + hex(wb) + ln;
        if (st >= 1 && st <= 3) {
            Wit ww; wit_parse(wb, ww); Entry e; e.key = W.mk; e.n_m = ww.n_m; e.n_vm = ww.n_vm; e.svm = ww.svm; e.sig_w = ww.sig; e.status = (uint8_t) st; e.arrival = W.arrival; e.vote = zeros(196);
            if (st != 3) { const uint32_t pos0 = (uint32_t) g.below(x.p1), rows = 1 + (uint32_t) g.below(8); e.vote = vote_make(mk, key_of(hd), x.conv, hex(g.bytes(16)), 0, 19, 2048, sha256("kind"), g.bytes(32), pos0, rows, g.bytes(16)); }
            x.full.push_back(e);
        } else if (st >= 4) { Short q; q.h = wit_hash(wb); q.status = (uint8_t) st; q.arrival = W.arrival; x.shorts.push_back(q); }
        if (i == 0) honest_done = true;
    }
    bool counted = false; for (auto & e : x.full) if (e.status == 1 || e.status == 2) counted = true;
    if (!counted) return M;
    if (form == 1) { round_rule(x.n_h, x.full, bc.P, x.r); x.chain = bc.chains[0].hash; x.sigma_r = test_round(tkey, x.r); }
    else { x.r = 0; x.chain = zeros(32); x.sigma_r = zeros(48); for (auto & e : x.full) if ((e.status == 1 || e.status == 2) && e.n_vm > x.n_vh + bc.P.live) return M; }
    const std::string d = d_of(x); x.result = decoy_of(d, t_p(x.e, x.cal)) ? 1 : 0;
    M.rec = exd_seal(x, hd);
    const int nb = 1 + (int) g.below(16); std::string th; for (int b = 0; b < nb; b++) th += third_of(d, (uint32_t) b) ? '1' : '0';
    char ln[400]; snprintf(ln, sizeof ln, "%04d %d %s %llu %d %s\n", idx, form, hex(d).c_str(), (unsigned long long) x.r, x.result, th.c_str()); M.line = ln;
    M.valid = true; return M;
}
static int gen_cmd(const std::string & dir, int n, const std::string & seed) {
    Rng g("DNILE-SX2-" + seed); const std::string tkey = g.bytes(32), ch = g.bytes(32);
    const std::string bj = test_beacon_json(tkey, ch); Beacon bc = parse_beacon(bj); if (!bc.ok) { printf("gen: the test beacon: %s\n", bc.why.c_str()); return 1; }
    Share sh; std::string why; if (!parse_share(table40(), sh, why)) { printf("gen: the table: %s\n", why.c_str()); return 1; }
    make_dir(dir); if (!write_file(dir + sep() + "beacon.json", bj)) { printf("gen: cannot write in %s\n", dir.c_str()); return 1; }
    std::string lines; int made = 0, tries = 0, by_form[3] = { 0, 0, 0 }, ok_verify = 0;
    while (made < n && tries < n * 20) {
        tries++; const int form = 1 + made % 2; Made M = make_one(g, bc, tkey, sh, form, made);
        if (!M.valid) continue;
        char nm[32]; snprintf(nm, sizeof nm, "rec-%04d", made);
        if (!write_file(dir + sep() + nm + ".exd", M.rec) || !write_file(dir + sep() + nm + ".wits", M.wits)) { printf("gen: cannot write\n"); return 1; }
        const Verdict v = draw_verify(M.rec, &bc, nullptr, &sh); if (v.exit == 0) ok_verify++; else printf("gen: record %d: draw-verify exit %d (%s)\n", made, v.exit, v.why.c_str());
        lines += M.line; by_form[form]++; made++;
    }
    write_file(dir + sep() + "gen.txt", lines);
    printf("SX2 gen: %d records (form D %d, W %d) in %d tries; draw-verify holds for %d; the table %s\n", made, by_form[1], by_form[2], tries, ok_verify, "1000+75i");
    return made == n && ok_verify == n ? 0 : 1;
}

static int sx1_cmd(const std::string & seed) {
    Rng g("DNILE-SX1-" + seed); const std::string tkey = g.bytes(32), chash = g.bytes(32);
    const mtid::DevKey a = g.key(), b = g.key(); std::vector<Entry> set(2);
    set[0].key = key_of(a); set[1].key = key_of(b); for (auto & e : set) { e.n_m = 39000000; e.n_vm = 38999990; e.svm = test_round(tkey, e.n_vm); e.sig_w = g.bytes(64); e.status = 1; }
    struct Cfg { uint32_t e, cal; std::string name; };
    Share sh; std::string why; parse_share("150:50:50:5000:1000", sh, why);
    std::vector<Cfg> cfg;
    for (uint64_t N : { 0ull, 500ull, 5000ull }) for (uint32_t cal : { 1000u, 1300u }) cfg.push_back({ e_of(sh, N), cal, "N " + std::to_string(N) + " CAL " + std::to_string(cal) });
    for (uint32_t cal : { 1000u, 1300u, 2000u, 4000u }) cfg.push_back({ e_of(sh, 0), cal, "the table's cell of CAL " + std::to_string(cal) });
    const int D = 100000; int fails = 0, checks = 0; uint64_t thirds[3][4] = { { 0 } }, draws[3] = { 0 };
    for (int form = 1; form <= 2; form++) for (auto & c : cfg) {
        const uint64_t tp = t_p(c.e, c.cal); const double p = (double) tp / 18446744073709551616.0; uint64_t yes = 0;
        for (int i = 0; i < D; i++) {
            const std::string s = g.bytes(32), cc = c_of(s); std::string d;
            if (form == 1) { const uint64_t r = 39000000 + 10 * g.below(100000); d = d_D(s, cc, chash, r, test_round(tkey, r)); } else d = d_W(s, cc, set);
            if (decoy_of(d, tp)) yes++;
            for (int bl = 0; bl < 4; bl++) if (third_of(d, (uint32_t) bl)) thirds[form][bl]++;
            draws[form]++;
        }
        const double mu = D * p, sd = std::sqrt(D * p * (1 - p)), z = sd > 0 ? ((double) yes - mu) / sd : 0;
        const bool ok = std::fabs(z) <= 3; checks++; if (!ok) fails++;
        printf("SX1 form %c, e %u, %s: %llu decoys of %d, T_p's share %.5f (expected %.1f, sigma %.1f, z %+.2f) %s\n", form == 1 ? 'D' : 'W', c.e, c.name.c_str(), (unsigned long long) yes, D, p, mu, sd, z, ok ? "ok" : "WRONG");
    }
    for (int form = 1; form <= 2; form++) for (int bl = 0; bl < 4; bl++) {
        const double n = (double) draws[form], mu = n / 4, sd = std::sqrt(n * 0.25 * 0.75), z = ((double) thirds[form][bl] - mu) / sd; const bool ok = std::fabs(z) <= 3; checks++; if (!ok) fails++;
        printf("SX1 form %c, third readings at block %d: %llu of %.0f (z %+.2f) %s\n", form == 1 ? 'D' : 'W', bl, (unsigned long long) thirds[form][bl], n, z, ok ? "ok" : "WRONG");
    }
    printf("SX1: %d of %d checks within 3 sigma\n", checks - fails, checks);
    return fails ? 1 : 0;
}

static int sx4_cmd(const std::string & seed) {
    Rng g("DNILE-SX4-" + seed); const std::string tkey = g.bytes(32), chash = g.bytes(32);
    Beacon bc = parse_beacon(test_beacon_json(tkey, chash)); const Params P = bc.P;
    std::map<std::string, int> n; int wrong = 0; const int SETS = 10000;
    auto bad = [&](const std::string & w) { if (wrong < 20) printf("SX4 WRONG: %s\n", w.c_str()); wrong++; };
    for (int it = 0; it < SETS; it++) {
        const mtid::DevKey hd = g.key(); const uint64_t R0 = 39000000 + g.below(1000000);
        const int kind = (int) g.below(4);   // 0 a fresh head, 1 backdating 10 rounds, 2 backdating 500, 3 a head whose node lags 83 s
        Sent S; S.hk = key_of(hd); S.conv = g.bytes(8); S.c = c_of(g.bytes(32)); S.j = 1; S.form = 1;
        S.n_vh = kind == 3 ? R0 - 28 : R0 - g.below(6); S.n_h = kind == 1 ? R0 - 10 : kind == 2 ? R0 - 500 : (std::max)(R0, S.n_vh);
        if (kind == 1 || kind == 2) S.n_vh = (std::min)(S.n_vh, S.n_h);
        const int nw = (int) g.below(6); bool honest = false; std::vector<Entry> full; int shorts = 0;
        struct Hon { uint64_t n_m, n_vm; }; std::vector<Hon> hon;
        for (int i = 0; i < nw; i++) {
            const mtid::DevKey mk = g.key(); const Endc en = endc_make(hd, key_of(mk), S.conv, 1, S.c, 1, S.n_h, S.n_vh);
            const int wk = (int) g.below(6);   // 0 honest (clock right, n_vm fresh), 1 honest with an 83 s old n_vm, 2 ahead within V, 3 past V, 4 behind with n_vm, 5 behind without; and a bad σ_vm at times
            uint64_t n_m = R0 + g.below(3) - 1, n_vm = R0 - g.below(6);
            if (wk == 1) n_vm = R0 - 28;
            if (wk == 2) n_m = R0 + g.below(P.V);
            if (wk == 3) n_m = R0 + P.V + 1 + g.below(2000);
            if (wk == 4) { n_m = R0 - 20 - g.below(200); n_vm = R0 - g.below(6); }
            if (wk == 5) { n_m = R0 - 20 - g.below(200); n_vm = 0; }
            std::string svm = n_vm ? test_round(tkey, n_vm) : zeros(48); const bool badsvm = g.chance(5);
            if (badsvm) { if (!n_vm) n_vm = R0 - 2; svm = test_round(tkey, n_vm + 3); }
            const Wit w = wit_make(mk, S.hk, S.conv, en, n_m, n_vm, svm); Seen W; W.mk = key_of(mk); W.arrival = (uint32_t) g.below(5000);
            uint64_t m = 0; std::string why; const int st = classify(S, W, wit_bytes(w), &bc, P, m, why);
            if (badsvm) { if (st != 4) bad("a bad σ_vm classed " + std::to_string(st)); n["bad, listed by its hash"]++; shorts++; continue; }
            const uint64_t base = (std::max)(S.n_h, n_vm);
            if ((n_m > base + P.V) != (st == 2)) bad("status " + std::to_string(st) + " for n_m " + std::to_string((long long) (n_m - base)) + " past max(n_h, n_vm)");
            if (st == 2) n["clamped (status 2)"]++; else if (st == 1) n["counted (status 1)"]++; else bad("status " + std::to_string(st));
            Entry e; e.key = W.mk; e.n_m = n_m; e.n_vm = n_vm; e.svm = svm; e.sig_w = w.sig; e.status = (uint8_t) st; full.push_back(e);
            if (wk <= 1) { honest = true; hon.push_back({ n_m, n_vm }); }
        }
        uint64_t r = 0; const bool valid = round_rule(S.n_h, full, P, r);
        if (full.empty()) { if (valid) bad("a draw valid with no counted witness"); n["void: no counted witness"]++; continue; }
        if (!valid) { bad("void with a counted witness"); continue; }
        uint64_t mx = S.n_h; for (auto & e : full) mx = (std::max)(mx, m_of(e, S.n_h, P.V));
        if (r != gridceil(mx + P.K, P.G) || r % P.G != 0) bad("r off the rule");
        if (honest) {
            for (auto & h : hon) if (r < h.n_vm + P.K || r < h.n_m + P.K) bad("r before an honest witness's n_vm + K or clock + K");
            if (r <= R0) bad("r a round made at the commitment, with an honest witness"); else n["with an honest witness: r a round not yet made at the commitment"]++;
            if (kind == 1 || kind == 2) n[kind == 1 ? "backdated 10, an honest witness: r in the future" : "backdated 500, an honest witness: r in the future"]++;
            if (kind == 3) n["the head's node 83 s behind, an honest witness: r in the future"]++;
        }
        if (full.size() == 1) { const uint64_t lim = (std::max)(S.n_h, full[0].n_vm) + P.V + P.K + P.G - 1; if (r > lim) bad("one witness moved r past V + K + G - 1"); else n["one witness: r within V + K + G - 1 of max(n_h, its n_vm)"]++; }
        (void) shorts;
    }
    for (auto & p : n) printf("SX4 %s: %d\n", p.first.c_str(), p.second);
    printf("SX4: %d sets, %d WRONG\n", SETS, wrong);
    return wrong ? 1 : 0;
}

static int sx24_cmd() {
    const char * tmp = getenv("TEMP"); if (!tmp) tmp = getenv("TMPDIR"); if (!tmp) tmp = "/tmp";
    char nm[64]; snprintf(nm, sizeof nm, "dn-sx24-%llu", (unsigned long long) (uintptr_t) &nm % 1000000);
    const std::string dir = std::string(tmp) + sep() + nm; int wrong = 0;
    auto bad = [&](const char * w) { printf("SX24 WRONG: %s\n", w); wrong++; };
    if (!make_dir(dir)) { printf("SX24: cannot make %s\n", dir.c_str()); return 1; }
    Rng g("DNILE-SX24"); const mtid::DevKey hd = g.key(), mk = g.key();
    auto rec_of = [&](uint64_t t, std::string & s_out, std::string & c_out) {
        Exdraw x; x.conv = g.bytes(8); x.model = g.bytes(16); x.form = 2; x.s = g.bytes(32); x.c = c_of(x.s); x.t = t; x.p1 = 50; x.n_h = x.n_vh = 39000000; x.e = 150; x.B = 1; x.U = 3; x.cal = 1000;
        Entry e; e.key = key_of(mk); e.n_m = 39000001; e.svm = zeros(48); e.sig_w = g.bytes(64); e.status = 1; e.arrival = 10; e.vote = g.bytes(196); x.full.push_back(e);
        x.chain = zeros(32); x.sigma_r = zeros(48); x.result = 1; s_out = x.s; c_out = x.c; return exd_seal(x, hd);
    };
    // a "no": the caller keeps nothing (keep_yes is never called): the folder stays empty
    if (!list_dir(dir).empty()) bad("the folder not empty at the start");
    const uint64_t T0 = 1764300000000ull, DAY = 86400000ull;
    std::string s1, c1; const std::string r1 = rec_of(T0, s1, c1);
    Pending p; p.c16 = c1.substr(0, 16); p.model = g.bytes(16); p.d = b2b(32, s1 + c1); p.drawn_at = T0;
    if (keep_yes(dir, r1, p, c1) != 0) bad("keep_yes");
    const auto files = list_dir(dir), pend = list_dir(dir + sep() + "pending");
    if (files.size() != 1 || files[0] != hex(c1.substr(0, 8)) + ".exd" || pend.size() != 1) bad("one .exd and one pending entry for a yes");
    std::string pb; read_file(dir + sep() + "pending" + sep() + pend[0], pb);
    if (pb.size() != 78 || pb.find(s1) != std::string::npos || pb.find(key_of(mk)) != std::string::npos || pb.find(key_of(hd)) != std::string::npos) bad("the pending entry holds more than the draw's numbers");
    if (prune(dir, T0 + 7 * DAY - 1) != 0 || list_dir(dir + sep() + "pending").size() != 1) bad("pruned before 7 days");
    if (prune(dir, T0 + 7 * DAY) != 1 || !list_dir(dir + sep() + "pending").empty() || list_dir(dir).size() != 1) bad("the pending entry at 7 days");
    if (prune(dir, T0 + 30 * DAY - 1) != 0 || list_dir(dir).size() != 1) bad("pruned before 30 days");
    if (prune(dir, T0 + 30 * DAY) != 1 || !list_dir(dir).empty()) bad("the .exd at 30 days");
    int removed = 0;
    for (int i = 0; i < 9; i++) { std::string s, c; const std::string r = rec_of(T0 + (uint64_t) i, s, c); Pending q; q.c16 = c.substr(0, 16); q.model = p.model; q.d = b2b(32, s + c); q.drawn_at = T0 + (uint64_t) i; const int k = keep_yes(dir, r, q, c); if (k < 0) bad("keep_yes"); else removed += k; }
    if (list_dir(dir + sep() + "pending").size() != 8 || removed != 1) bad("at most 8 pending, the ninth removing the oldest");
    prune(dir, T0 + 31 * DAY);
    const bool empty = list_dir(dir).empty() && list_dir(dir + sep() + "pending").empty();
    if (!empty) bad("the folder not empty at the end");
#ifdef _WIN32
    RemoveDirectoryA((dir + sep() + "pending").c_str()); RemoveDirectoryA(dir.c_str());
#else
    rmdir((dir + sep() + "pending").c_str()); rmdir(dir.c_str());
#endif
    printf("SX24 (pure half): a no leaves no file; a yes one .exd and one pending entry of 78 bytes (no s, no key); pending gone at 7 days, the .exd at 30; at most 8 pending: %s\n", wrong ? "WRONG" : "ok");
    return wrong ? 1 : 0;
}

static int sx35_cmd() {
    for (uint32_t e : { 0u, 1u, 50u, 100u, 150u, 499u, 500u, 501u, 998u, 999u }) for (uint32_t c : { 1u, 999u, 1000u, 1300u, 4000u, 65535u }) printf("tp %u %u %llu\n", e, c, (unsigned long long) t_p(e, c));
    Share sh; std::string why; parse_share("150:50:50:5000:1000", sh, why);
    for (uint64_t N : { 0ull, 49ull, 50ull, 51ull, 2525ull, 4999ull, 5000ull, 5001ull, 1000000000ull }) printf("e %llu %u\n", (unsigned long long) N, e_of(sh, N));
    for (long long k : { -1ll, 0ll, 2999ll, 3000ll, 6999ll, 7000ll, 14999ll, 15000ll, 34999ll, 35000ll, 1000000ll }) printf("u %lld %d\n", k, u_class(k));
    for (uint64_t x : { 0ull, 1ull, 9ull, 10ull, 11ull, 39000129ull, 39000130ull, 39000131ull, 1099511627776ull }) printf("g %llu %llu\n", (unsigned long long) x, (unsigned long long) gridceil(x, 10));
    Share t; parse_share(table40(), t, why); for (int B = 1; B <= 8; B++) for (int U = 1; U <= 5; U++) printf("cell %d %d %u\n", B, U, cal_of(t, B, U));
    for (int b : { 0, 1, 8, 9, 100 }) printf("b %d %d\n", b, cell_b(b));
    return 0;
}

int main(int argc, char ** argv) {
    if (argc < 2) { fprintf(stderr, "draw_check selftest | verify REC [BEACON] [WRECS] | gen DIR N SEED | sx1 SEED | sx4 SEED | sx24 | sx35\n"); return 2; }
    const std::string c = argv[1];
    if (c == "selftest") { const std::string w = selftest(); printf("draw_check selftest (mt-draw.h, block-layer-spec 8n): %s\n", w.empty() ? "ok" : ("WRONG: " + w).c_str()); return w.empty() ? 0 : 1; }
    if (c == "verify" && argc >= 3) return verify_main(argc, argv);
    if (c == "gen" && argc >= 5) return gen_cmd(argv[2], atoi(argv[3]), argv[4]);
    if (c == "sx1" && argc >= 3) return sx1_cmd(argv[2]);
    if (c == "sx4" && argc >= 3) return sx4_cmd(argv[2]);
    if (c == "sx24") return sx24_cmd();
    if (c == "sx35") return sx35_cmd();
    fprintf(stderr, "draw_check: unknown command\n"); return 2;
}
