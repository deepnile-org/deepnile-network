// bin-check: the release's data files in {bin} taken by the commit's own mt-block code before build-block.ps1's collect copies them
// (round 790, 2 Dec 2026; docs\update-trust-spec.md 4e "The source's files and the data files in {bin}", RB-I15; open item E.14 (i)).
// Part of the build line, as build-block.ps1 is; never shipped. -Step block builds it in its hold from this file and the commit's
// tools\mt-block headers (/I <the source's tools\mt-block>), with blst's objects and /DMT_DRAW_BLST when the source names MT_DRAW_BLST:
//   cl /nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 [/DMT_DRAW_BLST] /I <src>\tools\mt-block bin-check.cpp <src>\tools\crypto\monocypher\monocypher.c [blst's objects]
//   bin-check what                           the checks this build holds: "seed", and "share beacon" when the source holds mt-wit.h
//   bin-check share <file>                   head-serve's exam share: the engine's rule (program-spec 81.2), then mtdraw::parse_share
//   bin-check beacon <file> [<unix seconds>] the beacon file as MT_BLOCK_BEACON is read (mtdraw::read_file 64 KiB, mtwit::cfg_of without
//                                            the test switch); each chain's key by blst; quicknet's round 42 (hs-o3-design A.1); a chain of now
//   bin-check seed <file>                    the decoy seed as MT_BLOCK_EXAM_SEED_FILE is read (DecoySeed::load); its slots; its space; 1,000 turns
// One line on standard output: "ok: ..." and exit 0, or "refused: <why>" and exit 1; a usage fault exit 2.
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "decoy.h"
#if __has_include("mt-wit.h")
#define BC_WIT 1
#include "mt-wit.h"
#endif
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <set>
#include <string>
#include <vector>

static int ok(const std::string & t) { printf("ok: %s\n", t.c_str()); return 0; }
static int no(const std::string & t) { printf("refused: %s\n", t.c_str()); return 1; }
static bool read_all(const char * path, std::string & out, size_t cap) {
    FILE * f = fopen(path, "rb"); if (!f) return false; out.clear(); char b[4096]; size_t n;
    while ((n = fread(b, 1, sizeof b, f)) > 0) { out.append(b, n); if (out.size() > cap) { fclose(f); return false; } }
    fclose(f); return true;
}

// ---- the seed (integrity-spec 9.2; decoy.h): what head-serve's exam takes, and what a turn made from it must never show
static bool slot_known(const DecoySeed::Lang & lg, const std::string & k) {
    int a = 0, b = 0;
    if (sscanf(k.c_str(), "num:%d-%d", &a, &b) == 2) return b >= a;
    if (k == "year" || k == "pct" || k == "money") return true;
    if (sscanf(k.c_str(), "code:%d", &a) == 1) return a >= 6 && a <= 12;
    auto it = lg.slots.find(k); return it != lg.slots.end() && !it->second.empty();
}
static std::string text_fault(const DecoySeed::Lang & lg, const std::string & t) {   // "" when every slot of the text is filled and no { or [ is open
    for (size_t i = 0; i < t.size(); i++) {
        if (t[i] == '{') { const size_t e = t.find('}', i); if (e == std::string::npos) return "an unclosed { in \"" + t.substr(0, 60) + "\"";
            const std::string k = t.substr(i + 1, e - i - 1); if (!slot_known(lg, k)) return "the slot {" + k + "} has no value in language " + lg.id; i = e; }
        else if (t[i] == '[') { if (t.find(']', i) == std::string::npos) return "an unclosed [ in \"" + t.substr(0, 60) + "\""; }
    }
    return "";
}
static int check_seed(const char * path) {
    DecoySeed sd; std::string err;
    if (!sd.load(path, err)) return no("DecoySeed::load: " + err + " (head-serve's exam would make no decoy)");
    size_t nt = 0; std::set<std::string> kinds; std::string spaces;
    for (auto & lg : sd.langs) {
        for (auto & t : lg.templates) { const std::string f = text_fault(lg, t); if (!f.empty()) return no("a template: " + f); nt++; }
        auto cl = lg.slots.find("clause");
        if (cl != lg.slots.end()) for (auto & v : cl->second) { const std::string f = text_fault(lg, v.s); if (!f.empty()) return no("a clause: " + f); }
        for (auto & s : lg.slots) kinds.insert(s.first);
        const double sp = decoy_space_log10(lg);
        if (!(sp >= 12.0)) { char b[160]; snprintf(b, sizeof b, "language %s's space is 10^%.1f turns, under integrity-spec 9.2's 10^12", lg.id.c_str(), sp); return no(b); }
        char b[64]; snprintf(b, sizeof b, "%s%s 10^%.1f", spaces.empty() ? "" : ", ", lg.id.c_str(), sp); spaces += b;
    }
    std::mt19937_64 g(20261116); std::set<std::string> seen; size_t inline_line = 0, left = 0;
    for (int i = 0; i < 1000; i++) {
        const std::string t = decoy_turn(sd, g); seen.insert(t);
        if (sd.lines.count(t)) inline_line++;
        if (t.find_first_of("{}[]") != std::string::npos) left++;
    }
    if (inline_line) return no(std::to_string(inline_line) + " of 1,000 turns are a line of the seed (E3)");
    if (left) return no(std::to_string(left) + " of 1,000 turns hold a { } [ or ] (a slot left: test_decoy's X5a)");
    char b[512]; snprintf(b, sizeof b, "%zu languages, %zu templates, %zu slot kinds; the space %s; 1,000 turns of seed 20261116: %zu different, none a seed line, none with a slot left (DecoySeed::load, integrity-spec 9.2)",
                          sd.langs.size(), nt, kinds.size(), spaces.c_str(), seen.size());
    return ok(b);
}

#ifdef BC_WIT
// ---- the exam share (program-spec 81.2's engine rule, then head-serve's grammar as wit_setup parses MT_BLOCK_EXAM_SHARE)
static int check_share(const char * path) {
    std::string t; if (!read_all(path, t, 1024)) return no("cannot read it, or over 1,024 bytes");
    size_t a = 0, b = t.size(); auto sp = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (a < b && sp(t[a])) a++; while (b > a && sp(t[b - 1])) b--;
    const std::string v = t.substr(a, b - a);
    if (v.empty() || v.size() > 600 || v.find_first_not_of("0123456789:,") != std::string::npos) return no("not 1 to 600 characters of digits, ':' and ',' (program-spec 81.2): the engine would give head-serve 0");
    mtdraw::Share sh; std::string why;
    if (!mtdraw::parse_share(v, sh, why)) return no("head-serve would refuse \"" + v.substr(0, 40) + "\": " + why + " (EXAM share refused: no exams)");
    if (!sh.on) return ok("\"" + v + "\": no exams (head-serve's grammar: off)");
    return ok("head-serve's grammar takes it: E_MAX " + std::to_string(sh.e_max) + ", E_MIN " + std::to_string(sh.e_min) + ", N " + std::to_string(sh.n_small) + "-" + std::to_string(sh.n_big)
              + ", CAL " + std::to_string(sh.cal.size()) + (sh.cal.size() == 1 ? " value" : " values"));
}

// ---- the beacon file (hs-o3-design 2.5; block-layer-spec 8n, 8p)
static const char * const QN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";   // hs-o3-design 2.5, A.1
static const char * const QN_SIG42 = "95a9f9f5b231b7714de1553105d8ffdf3dcda24cfdb1e689319bccf79a9c8ce430a91b811fbfaf763900bc998b5d686a";   // A.1: quicknet's round 42
static int check_beacon(const char * path, int64_t now_s) {
    std::string t;
    if (!mtdraw::read_file(path, t, 1 << 16)) return no("not readable as MT_BLOCK_BEACON is read (mtdraw::read_file, 64 KiB at most)");
    const mtwit::Cfg c = mtwit::cfg_of(true, t, false);
    if (!c.on) return no(c.why + " (mtwit::cfg_of without the test switch: a member and head-serve would run with no beacon)");
    std::string chains; bool any_now = false;
    for (auto & ch : c.b.chains) {
        std::string what = ch.name + " " + mtdraw::hex(ch.hash).substr(0, 8) + ".. " + ch.scheme;
        if (!ch.test) {
#ifdef MT_DRAW_BLST
            const int w = mtdraw::bls_why(ch.key, ch.dst, 1, std::string(48, '\0'));   // the key's five checks first; 48 zero bytes then fail at their encoding (7)
            if (w >= 1 && w <= 5) return no("the chain " + ch.name + "'s key: " + mtdraw::bls_why_name(w) + " (blst; hs-o3-design 2.5)");
            if (w != 7) return no("the chain " + ch.name + "'s key: blst's checks ended at " + std::to_string(w) + " (" + mtdraw::bls_why_name(w) + "), not at the zero signature's encoding");
            what += ", the key in G2, canonical, not infinity (blst)";
            // drand quicknet (appendix A.1): its hash, or a key under which A.1's round 42 verifies, names it; then all of A.1's facts hold
            std::string s42; mtdraw::unhexs(QN_SIG42, 48, s42);
            const bool qh = mtdraw::hex(ch.hash) == QN_HASH; const int v = mtdraw::bls_why(ch.key, ch.dst, 42, s42);
            if (qh || v == 0) {
                if (!qh) return no("the chain " + ch.name + "'s key verifies quicknet's round 42 under another hash: the relays' path would name a chain drand does not serve");
                if (v != 0) return no("the chain " + ch.name + " has quicknet's hash, and appendix A.1's round 42 does not verify with its key and DST: " + mtdraw::bls_why_name(v));
                if (ch.period != 3 || ch.genesis != 1692803367ull) return no("the chain " + ch.name + " has quicknet's hash with a period or genesis not appendix A.1's (3 s, 1692803367)");
                what += ", quicknet by appendix A.1 (its hash, period and genesis; round 42 verifies)";
            }
#else
            return no("a quicknet chain in a build without blst");   // (cfg_of refuses it first; kept for a source that changes that)
#endif
        }
        const int64_t now_ms = now_s * 1000;
        const uint64_t n = mtdraw::round_at_ms(now_ms, ch.genesis, ch.period), rt = mtdraw::round_time(n, ch.genesis, ch.period);
        const bool here = n > 0 && ch.from_t <= rt && (ch.until_t == 0 || rt < ch.until_t);
        if (here) { any_now = true; what += ", its window holds round " + std::to_string((unsigned long long) n) + " now"; }
        chains += (chains.empty() ? "" : "; ") + what;
    }
    if (!any_now) return no("no chain's window holds the time " + std::to_string((long long) now_s) + ": every draw would be form W");
    const mtdraw::Params & P = mtwit::params(c);
    return ok(std::to_string(c.b.chains.size()) + (c.b.chains.size() == 1 ? " chain (" : " chains (") + chains + "); k " + std::to_string(P.K) + ", grid " + std::to_string(P.G)
              + ", v_wide " + std::to_string(P.V) + ", stall_s " + std::to_string(P.stall_s) + ", window_s " + std::to_string(P.window_s) + " (mtwit::cfg_of)");
}
#endif

int main(int argc, char ** argv) {
    const std::string w = argc >= 2 ? argv[1] : "";
    if (w == "what") {
#ifdef BC_WIT
        printf("seed share beacon%s\n",
#ifdef MT_DRAW_BLST
               " (blst)"
#else
               " (no blst)"
#endif
        );
#else
        printf("seed\n");
#endif
        return 0;
    }
    if (w == "seed" && argc == 3) return check_seed(argv[2]);
#ifdef BC_WIT
    if (w == "share" && argc == 3) return check_share(argv[2]);
    if (w == "beacon" && (argc == 3 || argc == 4)) return check_beacon(argv[2], argc == 4 ? (int64_t) atoll(argv[3]) : (int64_t) time(nullptr));
#endif
    printf("usage: bin-check what | seed <file>%s\n",
#ifdef BC_WIT
           " | share <file> | beacon <file> [<unix seconds>]"
#else
           " (this source has no mt-wit.h: no share or beacon check)"
#endif
    );
    return 2;
}
