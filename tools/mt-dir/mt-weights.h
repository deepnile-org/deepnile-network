// mt-weights.h: a node's own weights of the keys it meets (docs\directory-spec.md 3a.3; plan 03's round 03.3, its other half).
// Each node's own: never sent, never trusted from others (DIR-I10). A key's weight grows with the UTC days its card was
// seen fresh (60 days kept in a mask) and, at a head, with the clean checks of its trust file; it halves at each outvote
// (the trust file's) and while a TWICE of it is kept. Between members the only order is age. No clock here: the time is
// given (unix seconds), as the directory's sans-IO rule says.
//   D\weights:  "DNWT1 DAY" then one line a key: KEYHEX first_seen_unix days60 twice outvotes clean
//     days60: 15 hex digits, bit i = the UTC day DAY - i; twice: the unix second a TWICE of it was kept (0 none)
//   the trust file (mt-block's MT_BLOCK_TRUST, block-layer-spec I22): KEYHEX clean bad ... (5 to 12 fields); read only
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace mtw {

static const int DAYS = 60, YOUNG_DAYS = 3, AGE_FULL = 30, CLEAN_FULL = 50;
static const uint64_t MASK60 = (1ull << 60) - 1;
static const size_t LINES_MAX = 100000;
static const size_t TWICE_MARKS_MAX = 1000;   // round 815 (directory-spec 3a.4's "Kept (m6)", DIR-I103): kept marks at once, the oldest out
static const double TWICE_KEEP_S = 90 * 86400.0, W_MIN = 0.05;

inline std::string hex(const std::string & raw) { static const char * d = "0123456789abcdef"; std::string o; for (unsigned char c : raw) { o += d[c >> 4]; o += d[c & 15]; } return o; }
inline bool unhex(const std::string & h, std::string & raw) {   // lower-case hex only (a key's one spelling)
    if (h.size() % 2) return false; raw.assign(h.size() / 2, '\0');
    for (size_t i = 0; i < h.size(); i++) { const char c = h[i]; int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; if (v < 0) return false; raw[i / 2] = (char) (raw[i / 2] << 4 | v); }
    return true;
}
inline int bits(uint64_t m) { int n = 0; for (m &= MASK60; m; m &= m - 1) n++; return n; }

struct Line { uint64_t first_seen = 0, days60 = 0; double twice = 0; int outvotes = 0, clean = 0; };

class Weights {
public:
    uint32_t day = 0;                 // the masks' anchor: bit 0 is this UTC day
    bool has_trust = false;           // a head with a trust file: q from its clean checks
    bool dirty = false; int skipped = 0;
    uint64_t capped = 0;              // round 815 (DIR-I103): marks the cap cleared (the set's and the load's), since the start
    std::map<std::string, Line> by;   // by the key's 32 raw bytes

    void roll(uint32_t today) {   // the masks moved to today (old days leave: the weight decays)
        if (today <= day) { if (day == 0) day = today; return; }
        const uint32_t sh = today - day;
        for (auto & kv : by) kv.second.days60 = sh >= (uint32_t) DAYS ? 0 : (kv.second.days60 << sh) & MASK60;
        day = today; dirty = true;
    }
    void see(const std::string & key, uint64_t unix_s) {   // its card passed the five steps: today's bit
        roll((uint32_t) (unix_s / 86400)); auto it = by.find(key);
        if (it == by.end()) { if (by.size() >= LINES_MAX) drop_fewest(); Line l; l.first_seen = unix_s; it = by.emplace(key, l).first; dirty = true; }
        if (!(it->second.days60 & 1)) { it->second.days60 |= 1; dirty = true; }
    }
    bool knows(const std::string & key) const { return by.count(key) > 0; }
    int days(const std::string & key) const { auto it = by.find(key); return it == by.end() ? 0 : bits(it->second.days60); }
    bool young(const std::string & key) const { return days(key) < YOUNG_DAYS; }
    bool spans(int d) const { for (auto & kv : by) if (bits(kv.second.days60) >= d) return true; return false; }   // round 522 (directory-spec 3a.3, DIR-I73): this node's own record holds a key seen on d UTC days or more
    bool twice_kept(const std::string & key, double unix_s) const { auto it = by.find(key); return it != by.end() && it->second.twice > 0 && unix_s - it->second.twice < TWICE_KEEP_S; }
    size_t twice_count(double unix_s) const { size_t n = 0; for (auto & kv : by) if (kv.second.twice > 0 && unix_s - kv.second.twice < TWICE_KEEP_S) n++; return n; }
    // a TWICE kept for `key`: true when its mark is fresh (none kept); round 815 (3a.4's marks' cap, DIR-I103): with 1,000 kept the
    // oldest kept mark of another key is cleared first (equal seconds: the smaller key), named in *cleared; a new line at the
    // 100,000 lines' cap drops the fewest days' first, as see() does
    bool twice_set(const std::string & key, double unix_s, std::string * cleared = nullptr) {
        if (cleared) cleared->clear();
        auto it = by.find(key);
        if (it == by.end()) { if (by.size() >= LINES_MAX) drop_fewest(); Line nl; nl.first_seen = (uint64_t) unix_s; it = by.emplace(key, nl).first; dirty = true; }
        Line & l = it->second; if (!l.first_seen) l.first_seen = (uint64_t) unix_s;
        if (l.twice > 0 && unix_s - l.twice < TWICE_KEEP_S) return false;
        size_t n = 0; auto lo = by.end();
        for (auto jt = by.begin(); jt != by.end(); ++jt) {
            const Line & m = jt->second; if (jt->first == key || m.twice <= 0 || unix_s - m.twice >= TWICE_KEEP_S) continue;
            n++; if (lo == by.end() || m.twice < lo->second.twice) lo = jt;   // (the map's order is the key's: a tie keeps the smaller key)
        }
        if (n >= TWICE_MARKS_MAX && lo != by.end()) { lo->second.twice = 0; capped++; if (cleared) *cleared = lo->first; }
        l.twice = unix_s; dirty = true; return true;
    }
    void trust(const std::string & key, int clean, int bad) { auto it = by.find(key); if (it == by.end()) return; if (it->second.clean != clean || it->second.outvotes != bad) { it->second.clean = clean; it->second.outvotes = bad; dirty = true; } }
    // w = max(0.05, min(days, 30) / 30 x q) x 0.5^outvotes x 0.5^(a TWICE kept); q = min(clean, 50) / 50 with a trust file, else 1
    double weight(const std::string & key, double unix_s) const {
        auto it = by.find(key); if (it == by.end()) return W_MIN;
        const Line & l = it->second; const double q = has_trust ? (double) std::min(l.clean, CLEAN_FULL) / CLEAN_FULL : 1.0;
        double w = std::max(W_MIN, (double) std::min(bits(l.days60), AGE_FULL) / AGE_FULL * q);
        w *= std::pow(0.5, std::max(0, l.outvotes)); if (twice_kept(key, unix_s)) w *= 0.5;
        return w;
    }
    std::string save_text(double unix_s) {   // the lines kept: a key seen in the last 60 days, or holding a TWICE
        roll((uint32_t) (unix_s / 86400)); char b[200]; snprintf(b, sizeof b, "DNWT1 %u\n", (unsigned) day); std::string s = b;
        for (auto it = by.begin(); it != by.end();) {
            const Line & l = it->second; const bool tw = l.twice > 0 && unix_s - l.twice < TWICE_KEEP_S;
            if ((l.days60 & MASK60) == 0 && !tw) { it = by.erase(it); continue; }
            snprintf(b, sizeof b, " %llu %015llx %.0f %d %d\n", (unsigned long long) l.first_seen, (unsigned long long) (l.days60 & MASK60), tw ? l.twice : 0.0, l.outvotes, l.clean);
            s += hex(it->first) + b; ++it;
        }
        dirty = false; return s;
    }
    // round 969 (directory-spec 10.16, AGE-I1, AGE-I2; open item G.20 (a)): a key's age for the block layer, from this
    // node's own record alone. "DNAG1 DAY" then one line a key seen in the last 60 days: KEYHEX FIRSTDAY LASTDAY DAYS
    // (UTC day numbers, unix seconds / 86400; DAYS: the days seen of the last 60). Nothing is changed here (const: the
    // masks are read as of `unix_s` without being moved); a key with no day left in the mask has no line
    std::string ages_text(double unix_s) const {
        const uint32_t today = (uint32_t) (unix_s / 86400), anchor = today > day ? today : day, sh = anchor - day;
        char b[120]; snprintf(b, sizeof b, "DNAG1 %u\n", (unsigned) anchor); std::string s = b;
        for (auto & kv : by) {
            const uint64_t m = sh >= (uint32_t) DAYS ? 0 : (kv.second.days60 << sh) & MASK60; if (!m) continue;
            uint32_t low = 0; while (!((m >> low) & 1)) low++;
            const uint32_t last = anchor - low; uint32_t first = (uint32_t) (kv.second.first_seen / 86400); if (first == 0 || first > last) first = last;   // (a first second after the last day seen: a clock that moved; never a first day after the last)
            snprintf(b, sizeof b, " %u %u %d\n", (unsigned) first, (unsigned) last, bits(m)); s += hex(kv.first) + b;
        }
        return s;
    }
    // "" or why; a line that does not parse is skipped (counted in `skipped`), the rest kept
    std::string load_text(const std::string & s, double unix_s) {
        by.clear(); skipped = 0; day = 0; size_t o = 0; bool head = false;
        while (o < s.size()) {
            size_t e = s.find('\n', o); if (e == std::string::npos) e = s.size(); std::string ln = s.substr(o, e - o); o = e + 1;
            while (!ln.empty() && (ln.back() == '\r' || ln.back() == ' ')) ln.pop_back(); if (ln.empty()) continue;
            if (!head) { unsigned d = 0; char extra = 0; if (sscanf(ln.c_str(), "DNWT1 %u%c", &d, &extra) != 1) { by.clear(); return "not a weights file (its first line)"; } day = d; head = true; continue; }
            char kh[80] = { 0 }; unsigned long long fs = 0, m = 0; double tw = 0; int ov = 0, cl = 0; char extra = 0; std::string raw;
            if (sscanf(ln.c_str(), "%79s %llu %llx %lf %d %d%c", kh, &fs, &m, &tw, &ov, &cl, &extra) != 6 || strlen(kh) != 64 || !unhex(kh, raw) || ov < 0 || cl < 0 || tw < 0 || m > MASK60) { skipped++; continue; }
            Line l; l.first_seen = fs; l.days60 = m; l.twice = tw; l.outvotes = ov; l.clean = cl;
            if (by.size() < LINES_MAX) by[raw] = l;
        }
        if (!head) return "an empty weights file";
        roll((uint32_t) (unix_s / 86400)); cap_marks(unix_s); return "";
    }
private:
    void cap_marks(double unix_s) {   // round 815 (DIR-I103): a file of more than 1,000 kept marks keeps the newest 1,000
        std::vector<std::pair<double, std::string>> kept;
        for (auto & kv : by) if (kv.second.twice > 0 && unix_s - kv.second.twice < TWICE_KEEP_S) kept.push_back({ kv.second.twice, kv.first });
        if (kept.size() <= TWICE_MARKS_MAX) return;
        std::sort(kept.begin(), kept.end());
        for (size_t i = 0; i + TWICE_MARKS_MAX < kept.size(); i++) { by[kept[i].second].twice = 0; capped++; }
        dirty = true;
    }
    void drop_fewest() {   // at the cap: the key of the fewest days out (no TWICE kept first)
        auto lo = by.end(); for (auto it = by.begin(); it != by.end(); ++it) if (lo == by.end() || bits(it->second.days60) < bits(lo->second.days60) || (bits(it->second.days60) == bits(lo->second.days60) && it->second.twice < lo->second.twice)) lo = it;
        if (lo != by.end()) by.erase(lo);
    }
};

// the trust file's lines: KEYHEX clean bad ... (mt-block's; a line named by an address, or cut, skipped); -> lines skipped
inline int trust_read(const std::string & s, std::map<std::string, std::pair<int, int>> & out) {
    out.clear(); int skip = 0; size_t o = 0;
    while (o < s.size()) {
        size_t e = s.find('\n', o); if (e == std::string::npos) e = s.size(); const std::string ln = s.substr(o, e - o); o = e + 1;
        if (ln.empty() || ln == "\r") continue;
        char kh[256] = { 0 }; int c = 0, b = 0; std::string raw;
        if (sscanf(ln.c_str(), "%255s %d %d", kh, &c, &b) != 3 || strlen(kh) != 64 || !unhex(kh, raw) || c < 0 || b < 0) { skip++; continue; }
        out[raw] = { c, b };
    }
    return skip;
}

// ---- the selftest (mt-node's ID line): the formula's values, the mask's roll, young, the file read back, a damaged line
// skipped, the trust file read; round 815: the marks' cap (1,001 marks, a tie of seconds, a file of 1,002)
inline bool selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const double u0 = 1795000000.0; const uint32_t d0 = (uint32_t) (u0 / 86400);
    Weights W; const std::string a(32, 'a'), b(32, 'b'), c(32, 'c');
    W.see(a, (uint64_t) u0);
    if (std::fabs(W.weight(a, u0) - 0.05) > 1e-12 || std::fabs(W.weight(c, u0) - 0.05) > 1e-12) return bad("a new key's weight is not 0.05 (never 0)");
    if (!W.young(a)) return bad("a key seen on one day is not young");
    for (int i = 1; i < 45; i++) W.see(a, (uint64_t) (u0 + 86400.0 * i));
    const double u45 = u0 + 86400.0 * 44;
    if (W.days(a) != 45 || W.young(a)) return bad("45 days seen: the mask does not count 45, or the key is still young");
    if (std::fabs(W.weight(a, u45) - 1.0) > 1e-12) return bad("30 days or more and no trust file: the weight is not 1 (between members the only order is age)");
    W.see(b, (uint64_t) u45); W.see(b, (uint64_t) (u45 + 86400)); W.see(b, (uint64_t) (u45 + 2 * 86400)); const double u47 = u45 + 2 * 86400;
    if (W.days(b) != 3 || W.young(b)) return bad("three days seen: not 3, or still young");
    if (std::fabs(W.weight(b, u47) - std::max(0.05, 3.0 / 30.0)) > 1e-12) return bad("three days: the weight is not 3/30");
    W.has_trust = true; W.trust(b, 25, 1);
    if (std::fabs(W.weight(b, u47) - std::max(0.05, 3.0 / 30.0 * 0.5) * 0.5) > 1e-12) return bad("q = 25/50 and one outvote: the formula");
    W.twice_set(b, u47); if (std::fabs(W.weight(b, u47) - 0.05 * 0.5 * 0.5) > 1e-12) return bad("a TWICE kept does not halve the weight");
    if (W.twice_kept(b, u47 + TWICE_KEEP_S + 1)) return bad("a TWICE is kept past its 90 days");
    W.roll(W.day + 61); if (W.days(a) != 0) return bad("61 days later the mask still counts days");
    const double ulate = (double) W.day * 86400.0;
    const std::string txt = W.save_text(ulate);
    if (W.knows(a)) return bad("a key seen on no day of the last 60 and no TWICE is not dropped at the save");
    if (!W.knows(b)) return bad("a key holding a TWICE is dropped at the save");
    Weights V; std::string damaged = txt + "zz not a line\n" + hex(c) + " 1 fffffffffffffff 0 0\n";
    if (!V.load_text(damaged, ulate).empty() || V.skipped != 2 || !V.knows(b) || V.by[b].outvotes != 1 || V.by[b].clean != 25) return bad("the weights file not read back, or its damaged lines not skipped (two)");
    { Weights X; X.load_text("DNWT1 " + std::to_string(d0) + "\n" + hex(a) + " 1 000000000000007 0 0 0\n", u0); X.roll(d0 + 2);
      if (X.days(a) != 3 || X.by[a].days60 != 0x1C) return bad("the mask is not shifted by the days since its file's day"); }
    std::map<std::string, std::pair<int, int>> tr;
    const int sk = trust_read(hex(a) + " 60 2 0 3 cpu 0 0\n" + "10.0.0.1:41000 5 0 0 0\n" + hex(c) + " 7 0 0 0\n", tr);
    if (sk != 1 || tr.size() != 2 || tr[a].first != 60 || tr[a].second != 2 || tr[c].first != 7) return bad("the trust file's lines by key not read (an address line not skipped)");
    {   // round 815 (3a.4's marks' cap, DIR-I103): 1,000 kept at most, the oldest of another key out; the load keeps the newest 1,000
        auto K = [](int i) { std::string k(32, 'k'); k[0] = (char) (i >> 8); k[1] = (char) (i & 255); return k; };
        Weights C; std::string gone;
        for (int i = 0; i < 1000; i++) if (!C.twice_set(K(i), u0 + i, &gone) || !gone.empty()) return bad("a mark under the cap not fresh, or another mark cleared");
        if (C.twice_count(u0 + 1000) != 1000 || C.capped != 0) return bad("1,000 marks set: not 1,000 kept");
        if (!C.twice_set(K(1000), u0 + 1000, &gone) || gone != K(0) || C.twice_kept(K(0), u0 + 1000) || !C.twice_kept(K(1000), u0 + 1000) || C.twice_count(u0 + 1000) != 1000 || C.capped != 1)
            return bad("the 1,001st mark: the oldest not cleared or not named, or not 1,000 kept");
        if (C.twice_set(K(1000), u0 + 1001, &gone) || !gone.empty() || C.capped != 1 || C.twice_count(u0 + 1001) != 1000) return bad("a kept mark set again cleared another");
        Weights E;
        for (int i = 0; i < 1000; i++) E.twice_set(K(i), (i == 7 || i == 3) ? u0 : u0 + 100 + i);
        if (!E.twice_set(K(2000), u0 + 5000, &gone) || gone != K(3)) return bad("two oldest marks of one second: the smaller key not the one cleared");
        if (!E.twice_set(K(2001), u0 + 5001, &gone) || gone != K(7)) return bad("the second of the two oldest not cleared next");
        std::string txt2 = "DNWT1 " + std::to_string(d0) + "\n"; char lb[80];
        for (int i = 0; i < 1002; i++) { snprintf(lb, sizeof lb, " 1 000000000000001 %.0f 0 0\n", u0 + i); txt2 += hex(K(i)) + lb; }
        Weights F; if (!F.load_text(txt2, u0 + 2000).empty() || F.by.size() != 1002 || F.twice_count(u0 + 2000) != 1000 || F.capped != 2 || F.twice_kept(K(0), u0 + 2000) || F.twice_kept(K(1), u0 + 2000) || !F.twice_kept(K(2), u0 + 2000))
            return bad("a file of 1,002 kept marks: not the newest 1,000 kept, or not 2 counted");
    }
    return true;
}

// round 969 (directory-spec 10.16): the ages' text on a record made by hand
inline bool ages_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const uint64_t u0 = 20000ull * 86400 + 100; Weights W; const std::string a(32, 'a'), b(32, 'b'), c(32, 'c');
    W.see(a, u0); W.see(a, u0 + 86400); W.see(a, u0 + 3 * 86400); W.see(b, u0 + 3 * 86400);
    const std::string t0 = W.ages_text((double) (u0 + 3 * 86400));
    if (t0 != "DNAG1 20003\n" + hex(a) + " 20000 20003 3\n" + hex(b) + " 20003 20003 1\n") return bad("a key of three days and one of one day are not said so");
    const bool dirty0 = W.dirty; const uint32_t day0 = W.day; const std::string t5 = W.ages_text((double) (u0 + 8 * 86400));   // five days later, nothing seen since: the last day stays, the text's day moves, the record is not touched
    if (t5 != "DNAG1 20008\n" + hex(a) + " 20000 20003 3\n" + hex(b) + " 20003 20003 1\n" || W.day != day0 || W.dirty != dirty0) return bad("read five days later: a line moved, or the record was changed by the reading");
    if (W.ages_text((double) (u0 + 70 * 86400)) != "DNAG1 20070\n") return bad("a key not seen for 60 days still has a line");
    (void) W.twice_set(c, (double) u0 + 3 * 86400); if (W.ages_text((double) (u0 + 3 * 86400)) != t0) return bad("a key known by a TWICE alone, never seen, has a line");
    Weights E; if (E.ages_text((double) u0) != "DNAG1 20000\n") return bad("an empty record gives more than its first line");
    return true;
}
}  // namespace mtw
