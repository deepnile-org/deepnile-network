// mt-figures.h: the hidden exams' figures, their pure parts (HS-O3's piece HS3.2; docs\block-layer-spec.md 8o, docs\plans\hs-o3-design.md 3.6
// and 3.6c; round 614). The figures a head keeps of its person's use, counts only, and the rules that read them: the figures file, decayed
// counts with the release's prior, the pause records and the stall fit's conservative estimator, the turn fit, stops per tenth, the first
// prompt's 1 / r weighting, the keyed tags, the decoys' projects and openings with the one marking rule, the trigram identifier. No clock,
// socket or model: head-serve's exam loop (HS3.3) feeds and reads them; tools\mt-block\test\figures_check.cpp tests them.
// Round 786 (8q "HS3.3c3b2a as built"): the decoys' `x cut`, the drawn decoy's plan, the local estimate and the soonest second.
#pragma once
#include "mt-draw.h"
#include <cmath>
#include <map>
#include <random>
#include <set>

namespace mtfig {

static const double HALF_FIG = 200, HALF_PAUSE = 2000, PRIOR_W = 50, Z95 = 1.645, FIT_STALL = 0.95;
static const int PBINS = 121, SUPPORT = 52, TAGS_MAX = 64, ACTIVE_MIN_DAYS = 30;
enum Ending { E_OP = 0, E_CLOSE = 1, E_CLOSE600 = 2 };
static const char * const END_NAME[3] = { "op", "close", "close600" };
inline double keep_of(double half) { return std::pow(2.0, -1.0 / half); }

// ---- decayed counts (8o)
struct Hist {
    double width = 1, total = 0; std::vector<double> c;
    Hist() {}
    Hist(double w, int bins) : width(w), c((size_t) bins, 0.0) {}
    int bin(double x) const { if (c.empty()) return 0; const double b = std::floor((x < 0 ? 0 : x) / width); return b >= (double) c.size() - 1 ? (int) c.size() - 1 : (int) b; }
    void add(double x) { const double k = keep_of(HALF_FIG); for (auto & v : c) v *= k; total = total * k + 1; if (!c.empty()) c[(size_t) bin(x)] += 1; }
};
struct Share { double hits = 0, total = 0; void add(bool hit) { const double k = keep_of(HALF_FIG); hits = hits * k + (hit ? 1 : 0); total = total * k + 1; } };
// the release's prior (named in 8o: the design's 3.6c assumptions until measured figures replace it)
inline double prior_share(const std::string & name, int bin, const Hist & h) {
    const int n = (int) h.c.size(); if (n == 0) return 0;
    auto at = [&](double x) { return h.bin(x) == bin ? 1.0 : 0.0; };
    if (name == "first") return 0.6 * at(300) + 0.4 * at(1000);
    if (name == "later") return at(80);
    if (name == "words") return at(150);
    if (name == "turns") { const double p = 0.25; return bin == 0 ? 0 : (bin == n - 1 ? std::pow(1 - p, n - 2) : p * std::pow(1 - p, bin - 1)); }   // geometric, a mean of 4
    if (name == "procs") return bin == 1 ? 1.0 : 0.0;
    return 1.0 / n;
}
inline double prior_hits(const std::string & name) {
    if (name.compare(0, 4, "stop") == 0) return 0.02;   // an answer stopped at each tenth
    if (name == "cont") return 0.3; if (name == "resume") return 0.2; if (name == "system") return 0.4; return 0.0;
}
inline double hist_p(const Hist & h, const std::string & name, int bin) { return h.total + PRIOR_W > 0 ? (h.c[(size_t) bin] + PRIOR_W * prior_share(name, bin, h)) / (h.total + PRIOR_W) : 0; }
inline double share_p(const Share & s, const std::string & name) { return (s.hits + PRIOR_W * prior_hits(name)) / (s.total + PRIOR_W); }

// ---- the pause records and the fits (8o; 3.6)
struct Pauses {
    double w[3][PBINS];
    Pauses() { for (auto & e : w) for (double & v : e) v = 0; }
    static int bin_of(double s) { const double b = std::floor((s < 0 ? 0 : s) / 5.0); return b >= PBINS - 1 ? PBINS - 1 : (int) b; }
    void add(double len_s, int ending) { const double k = keep_of(HALF_PAUSE); for (auto & e : w) for (double & v : e) v *= k; w[ending][bin_of(len_s)] += 1; }
    double alive(int from) const { double n = 0; for (int e = 0; e < 3; e++) for (int b = from < 0 ? 0 : from; b < PBINS; b++) n += w[e][b]; return n; }
    double ops(int b0, int b1) const { double k = 0; for (int b = b0 < 0 ? 0 : b0; b < b1 && b < PBINS; b++) k += w[E_OP][b]; return k; }
    double weight() const { return alive(0); }
};
inline double wilson_upper(double k, double n, double z = Z95) {
    if (n <= 0) return 1; const double p = k / n, z2 = z * z;
    return (p + z2 / (2 * n) + z * std::sqrt(p * (1 - p) / n + z2 / (4 * n * n))) / (1 + z2 / n);
}
struct Fit { bool ok = false; double n = 0, k = 0, ub = 1; };
// a part of d seconds that must not be cut, e seconds into a pause: n >= 52 and the Wilson upper bound of k / n at most 0.05
inline Fit stall_fit(const Pauses & P, double e, double d) {
    Fit f; const int b0 = (int) std::floor(e / 5.0), b1 = (int) std::ceil((e + d) / 5.0);
    f.n = P.alive(b0); f.k = P.ops(b0, b1); f.ub = wilson_upper(f.k, f.n); f.ok = f.n >= SUPPORT && f.ub <= 1 - FIT_STALL; return f;
}
// the whole turn of D seconds: its op share at most 1 - T (T 1/2, 2/3 or 3/4)
inline bool turn_fit(const Pauses & P, double e, double D, double T) {
    const int b0 = (int) std::floor(e / 5.0), b1 = (int) std::ceil((e + D) / 5.0); const double n = P.alive(b0);
    return n >= 1 && P.ops(b0, b1) / n <= 1 - T;
}
inline double turn_threshold(double decoy_cut, double his_stop) { if (decoy_cut > his_stop * 1.25) return 0.75; if (decoy_cut > his_stop) return 2.0 / 3; return 0.5; }
inline double plan_stop(double his_t, double decoy_cut_t) { const double p = his_t - decoy_cut_t; return p > 0 ? p : 0; }
// the first prompt's band, his histogram weighted by 1 / r (r under 0.05: left out, *skewed set); u uniform in [0, 1)
inline int draw_first_band(const Hist & his, const std::vector<double> & r, double u, bool * skewed) {
    std::vector<double> w(his.c.size(), 0.0); double t = 0; if (skewed) *skewed = false;
    for (size_t b = 0; b < his.c.size(); b++) {
        const double p = hist_p(his, "first", (int) b); if (p <= 0) continue;
        const double rb = b < r.size() ? r[b] : 1.0;
        if (rb < 0.05) { if (skewed) *skewed = true; continue; }
        w[b] = p / rb; t += w[b];
    }
    if (t <= 0) return -1;
    double a = u * t; for (size_t b = 0; b < w.size(); b++) { if (a < w[b]) return (int) b; a -= w[b]; }
    for (size_t b = w.size(); b-- > 0;) if (w[b] > 0) return (int) b;
    return -1;
}

// ---- keyed tags (8o)
struct Tag { std::string tag; double count = 0; int64_t day = 0; };   // tag: 16 hex
struct Tags {
    std::vector<Tag> t[2];   // 0 "sys", 1 "open"
    static std::string make(const std::string & key32, const std::string & text) { return mtdraw::hex(mtdraw::b2b_keyed(8, key32, text)); }
    void see(int kind, const std::string & key32, const std::string & text, int64_t day) {
        if (key32.size() != 32) return;   // no tag key: no tag (8o)
        const std::string g = make(key32, text); const double k = keep_of(HALF_FIG);
        for (auto & x : t[kind]) x.count *= k;
        for (auto & x : t[kind]) if (x.tag == g) { x.count += 1; x.day = day; return; }
        Tag n; n.tag = g; n.count = 1; n.day = day;
        if ((int) t[kind].size() < TAGS_MAX) { t[kind].push_back(n); return; }
        size_t lo = 0; for (size_t i = 1; i < t[kind].size(); i++) if (t[kind][i].count < t[kind][lo].count || (t[kind][i].count == t[kind][lo].count && t[kind][i].day < t[kind][lo].day)) lo = i;
        t[kind][lo] = n;
    }
    std::vector<double> active(int kind, int64_t today) const {   // the decayed counts of the active real clusters, largest first
        std::vector<double> o; for (auto & x : t[kind]) if (x.count >= 2 && today - x.day <= ACTIVE_MIN_DAYS) o.push_back(x.count);
        std::sort(o.begin(), o.end(), [](double a, double b) { return a > b; }); return o;
    }
};

// ---- the decoys' projects and openings: one rule for every mark (8o; 3.6)
struct Project { std::string id, seed; int kind = 0; double target = 0, uses = 0, weight = 0; bool retired = false; };
struct Registry {
    std::vector<Project> p; std::set<std::string> gone;   // retired ids: never drawn again
    int active(int kind) const { int n = 0; for (auto & x : p) if (!x.retired && x.kind == kind) n++; return n; }
    // as many active decoy projects of a kind as the head's active real clusters (at most 64), weights by rank, targets from their counts
    void sync(int kind, const std::vector<double> & real, std::mt19937_64 & g) {
        const int want = (int) (std::min)(real.size(), (size_t) TAGS_MAX);
        while (active(kind) < want) {
            Project x; x.kind = kind; std::string b(24, '\0'); for (auto & ch : b) ch = (char) (g() & 255);
            x.id = b.substr(0, 8); x.seed = b.substr(8, 16);
            if (gone.count(x.id)) continue;
            std::uniform_int_distribution<size_t> pick(0, real.size() - 1); x.target = std::ceil(real[pick(g)]); if (x.target < 2) x.target = 2;
            p.push_back(x);
        }
        std::vector<Project *> act; for (auto & x : p) if (!x.retired && x.kind == kind) act.push_back(&x);
        for (size_t i = 0; i < act.size(); i++) {
            if ((int) i >= want) { act[i]->retired = true; act[i]->weight = 0; gone.insert(act[i]->id); continue; }   // more than his active clusters: retired unmarked (its carriers run on)
            act[i]->weight = real[i];
        }
    }
    std::string draw(int kind, double u) const {   // by weight; "" none
        double t = 0; for (auto & x : p) if (!x.retired && x.kind == kind) t += x.weight;
        if (t <= 0) return ""; double a = u * t;
        for (auto & x : p) if (!x.retired && x.kind == kind) { if (a < x.weight) return x.id; a -= x.weight; }
        for (size_t i = p.size(); i-- > 0;) if (!p[i].retired && p[i].kind == kind && p[i].weight > 0) return p[i].id;
        return "";
    }
    Project * find(const std::string & id) { for (auto & x : p) if (x.id == id) return &x; return nullptr; }
    bool use(const std::string & id) { Project * x = find(id); if (!x || x->retired) return false; x->uses += 1; if (x->uses >= x->target) { x->retired = true; gone.insert(id); } return true; }
    bool mark(const std::string & id) { Project * x = find(id); if (!x || x->retired) return false; x->retired = true; gone.insert(id); return true; }
};
// the decoys and plans that carry a project or opening (the caller's; here for SX30's pure half and HS3.3's use)
struct Carrier { std::string decoy, project, opening; int state = 0; bool sent_rows = false; };   // state: 0 a plan with nothing sent, 1 parked, 2 resume-pending, 3 running, 4 closed
struct MarkOut { std::vector<std::string> closed, redrawn; };
inline MarkOut mark_all(Registry & R, std::vector<Carrier> & C, const std::string & id) {
    MarkOut o; R.mark(id);
    for (auto & c : C) {
        if (c.state == 4 || (c.project != id && c.opening != id)) continue;
        if (c.state == 0 && !c.sent_rows) { if (c.project == id) c.project.clear(); if (c.opening == id) c.opening.clear(); o.redrawn.push_back(c.decoy); }
        else { c.state = 4; o.closed.push_back(c.decoy); }
    }
    return o;
}

// ---- the trigram identifier (8o; Cavnar and Trenkle 1994)
inline bool next_cp(const std::string & s, size_t & i, uint32_t & cp) {
    if (i >= s.size()) return false; const unsigned char c = (unsigned char) s[i];
    int n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 1;
    if (i + n > s.size()) n = 1;
    cp = n == 1 ? c : n == 2 ? (c & 31u) : n == 3 ? (c & 15u) : (c & 7u);
    for (int k = 1; k < n; k++) cp = cp << 6 | ((unsigned char) s[i + k] & 63u);
    i += (size_t) n; return true;
}
inline bool is_letter(uint32_t cp) {
    if (cp < 0x80) return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z');
    if (cp == 0xD7 || cp == 0xF7) return false;
    if (cp < 0xC0) return false;                                    // Latin-1's signs
    if ((cp >= 0x0600 && cp <= 0x061F) || (cp >= 0x0660 && cp <= 0x066D) || (cp >= 0x06F0 && cp <= 0x06F9) || cp == 0x06D4) return false;   // Arabic signs and digits
    if (cp >= 0x2000 && cp <= 0x206F) return false;                 // general punctuation
    if (cp >= 0x3000 && cp <= 0x303F) return false;                 // CJK signs
    if (cp >= 0xFF00 && cp <= 0xFF20) return false;                 // full-width signs and digits
    return true;
}
inline uint32_t lower(uint32_t cp) { if (cp >= 'A' && cp <= 'Z') return cp + 32; if (cp >= 0xC0 && cp <= 0xDE && cp != 0xD7) return cp + 32; return cp; }
inline void put_cp(std::string & o, uint32_t cp) {
    if (cp < 0x80) o.push_back((char) cp); else if (cp < 0x800) { o.push_back((char) (0xC0 | (cp >> 6))); o.push_back((char) (0x80 | (cp & 63))); }
    else if (cp < 0x10000) { o.push_back((char) (0xE0 | (cp >> 12))); o.push_back((char) (0x80 | ((cp >> 6) & 63))); o.push_back((char) (0x80 | (cp & 63))); }
    else { o.push_back((char) (0xF0 | (cp >> 18))); o.push_back((char) (0x80 | ((cp >> 12) & 63))); o.push_back((char) (0x80 | ((cp >> 6) & 63))); o.push_back((char) (0x80 | (cp & 63))); }
}
inline int letters(const std::string & s) { int n = 0; size_t i = 0; uint32_t cp; while (next_cp(s, i, cp)) if (is_letter(cp)) n++; return n; }
inline void count_trigrams(const std::string & s, std::map<std::string, double> & m) {
    std::vector<uint32_t> v; v.push_back(' '); size_t i = 0; uint32_t cp;
    while (next_cp(s, i, cp)) { if (is_letter(cp)) v.push_back(lower(cp)); else if (v.back() != ' ') v.push_back(' '); }
    if (v.back() != ' ') v.push_back(' ');
    for (size_t k = 0; k + 2 < v.size(); k++) { std::string t; put_cp(t, v[k]); put_cp(t, v[k + 1]); put_cp(t, v[k + 2]); m[t] += 1; }
}
inline std::vector<std::string> ranking(const std::map<std::string, double> & m, size_t top = 300) {
    std::vector<std::pair<double, std::string>> v; for (auto & x : m) v.emplace_back(-x.second, x.first);
    std::sort(v.begin(), v.end()); std::vector<std::string> o; for (size_t i = 0; i < v.size() && i < top; i++) o.push_back(v[i].second); return o;
}
struct Profile { std::string lang; std::map<std::string, int> rank; };
inline Profile make_profile(const std::string & lang, const std::vector<std::string> & texts) {
    std::map<std::string, double> m; for (auto & t : texts) count_trigrams(t, m);
    Profile p; p.lang = lang; const auto r = ranking(m); for (size_t i = 0; i < r.size(); i++) p.rank[r[i]] = (int) i; return p;
}
inline double distance(const Profile & p, const std::vector<std::string> & turn) {
    if (turn.empty()) return 1; double s = 0;
    for (size_t i = 0; i < turn.size(); i++) { auto it = p.rank.find(turn[i]); s += it == p.rank.end() ? 300.0 : std::fabs((double) it->second - (double) i); }
    return s / (300.0 * (double) turn.size());
}
// "" when no profile takes it; "none-short" under 20 letters; "none-seed" further than dmax from every profile; else the language
inline std::string identify(const std::vector<Profile> & ps, const std::string & turn, double dmax, double * best = nullptr) {
    if (letters(turn) < 20) { if (best) *best = 1; return "none-short"; }
    std::map<std::string, double> m; count_trigrams(turn, m); const auto r = ranking(m);
    double bd = 2; std::string bl; for (auto & p : ps) { const double d = distance(p, r); if (d < bd) { bd = d; bl = p.lang; } }
    if (best) *best = bd; return bd <= dmax ? bl : "none-seed";
}

// ---- the figures file (8o): DNFIG1, one item a line
struct Figures {
    std::map<std::string, Hist> h; std::map<std::string, Share> s; std::map<std::string, double> lang; Tags tags; Registry reg; Pauses pause;
    std::vector<double> gaps; std::vector<std::string> keep; int bad = 0;   // keep: lines of kinds this version does not use, written back as read
    Share xcut[10];   // round 786 (8q c3b2a (9)): the decoys' "x cut <t> <hits> <total>", each decoy answer's last end a sample each tenth
    Share rtext;   // round 992 (8q round 992 (1) (d)): "x rshape <hits> <total>": his processes opened with a resume, a hit when it was read as text (D6); written only once counted
    std::map<std::string, std::map<std::string, std::pair<double, int64_t>>> vec;   // round 990 (8q round 990 (2)): "v <model> <vector> <count> <day>": each model's (32 hex) chain class vectors, their decayed counts, the day last seen
    Figures() {
        h["first"] = Hist(32, 256); h["later"] = Hist(32, 256); h["words"] = Hist(16, 128); h["turns"] = Hist(1, 64); h["procs"] = Hist(1, 32);
        for (int t = 0; t < 10; t++) s["stop" + std::to_string(t)] = Share(); s["cont"] = Share(); s["resume"] = Share(); s["system"] = Share();
    }
};
inline std::string num(double v) { char b[64]; snprintf(b, sizeof b, "%.4f", v); std::string s = b; while (!s.empty() && s.back() == '0') s.pop_back(); if (!s.empty() && s.back() == '.') s.pop_back(); return s.empty() ? "0" : s; }
inline std::string write_figures(const Figures & F) {
    std::string o = "DNFIG1\n";
    for (auto & x : F.h) { o += "h " + x.first + " " + num(x.second.width) + " " + num(x.second.total); for (double v : x.second.c) o += " " + num(v); o += "\n"; }
    for (auto & x : F.s) o += "s " + x.first + " " + num(x.second.hits) + " " + num(x.second.total) + "\n";
    for (auto & x : F.lang) o += "l " + x.first + " " + num(x.second) + "\n";
    for (int k = 0; k < 2; k++) for (auto & t : F.tags.t[k]) o += std::string("t ") + (k ? "open " : "sys ") + t.tag + " " + num(t.count) + " " + std::to_string(t.day) + "\n";
    for (auto & p : F.reg.p) o += std::string("p ") + (p.kind ? "open " : "sys ") + mtdraw::hex(p.id) + " " + mtdraw::hex(p.seed) + " " + num(p.target) + " " + num(p.uses) + " " + num(p.weight) + " " + (p.retired ? "1" : "0") + "\n";
    for (auto & g : F.reg.gone) { bool listed = false; for (auto & p : F.reg.p) if (p.id == g) listed = true; if (!listed) o += "g " + mtdraw::hex(g) + "\n"; }
    for (int e = 0; e < 3; e++) { o += std::string("r ") + END_NAME[e]; for (int b = 0; b < PBINS; b++) o += " " + num(F.pause.w[e][b]); o += "\n"; }
    if (!F.gaps.empty()) { o += "x gaps"; for (double g : F.gaps) o += " " + num(g); o += "\n"; }
    for (int t = 0; t < 10; t++) if (F.xcut[t].total > 0) o += "x cut " + std::to_string(t) + " " + num(F.xcut[t].hits) + " " + num(F.xcut[t].total) + "\n";   // round 786
    if (F.rtext.total > 0) o += "x rshape " + num(F.rtext.hits) + " " + num(F.rtext.total) + "\n";   // round 992
    for (auto & m : F.vec) for (auto & v : m.second) o += "v " + m.first + " " + v.first + " " + num(v.second.first) + " " + std::to_string(v.second.second) + "\n";   // round 990
    for (auto & k : F.keep) o += k + "\n";
    return o;
}
inline bool parse_num(const std::string & t, double & v) {
    if (t.empty() || t.size() > 24) return false; bool dot = false, dig = false;
    for (char c : t) { if (c >= '0' && c <= '9') dig = true; else if (c == '.' && !dot) dot = true; else return false; }
    if (!dig) return false; v = atof(t.c_str()); return std::isfinite(v);
}
// round 990 (block-layer-spec 8q round 990 (2); HS3.4d's vectors, design 3.5): a vector is one class a block in block order ('2' own,
// '3' a friend's, '4' a stranger's), 1 to 8 blocks; a model 32 lower-case hex; at most 64 vectors a model. A count multiplies every
// vector of its model by 0.98 (the lane's figure, named), drops one under 0.01, adds 1 to the one seen. The draw: a vector of nb blocks
// with a '4' in it, by its count; "" none (VEC-I1: never one without a stranger block)
static const int VEC_MAX = 64; static const double VEC_DECAY = 0.98, VEC_DROP = 0.01;
inline bool vec_ok(const std::string & v) { if (v.empty() || v.size() > 8) return false; for (char c : v) if (c < '2' || c > '4') return false; return true; }
inline bool vec_model_ok(const std::string & m) { if (m.size() != 32) return false; for (char c : m) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false; return true; }
inline bool vec_count(Figures & F, const std::string & model, const std::string & v, int64_t day) {
    if (!vec_model_ok(model) || !vec_ok(v)) return false;
    auto & M = F.vec[model];
    for (auto it = M.begin(); it != M.end();) { it->second.first *= VEC_DECAY; if (it->second.first < VEC_DROP && it->first != v) it = M.erase(it); else ++it; }
    auto & e = M[v]; e.first += 1.0; e.second = day;
    while ((int) M.size() > VEC_MAX) { auto lo = M.end(); for (auto it = M.begin(); it != M.end(); ++it) if (it->first != v && (lo == M.end() || it->second.first < lo->second.first)) lo = it; if (lo == M.end()) break; M.erase(lo); }
    return true;
}
inline std::string vec_draw(const Figures & F, const std::string & model, int nb, double u01) {
    auto mi = F.vec.find(model); if (mi == F.vec.end() || nb < 1) return std::string();
    double tot = 0; for (auto & v : mi->second) if ((int) v.first.size() == nb && v.first.find('4') != std::string::npos && v.second.first > 0) tot += v.second.first;
    if (!(tot > 0)) return std::string();
    double x = (u01 < 0 ? 0 : u01 >= 1 ? 0.999999999 : u01) * tot; std::string last;
    for (auto & v : mi->second) { if ((int) v.first.size() != nb || v.first.find('4') == std::string::npos || !(v.second.first > 0)) continue; last = v.first; if (x < v.second.first) return v.first; x -= v.second.first; }
    return last;
}
// true: read (bad lines dropped, counted in F.bad); false: not a figures file (the prior alone)
inline bool read_figures(const std::string & text, Figures & F, std::string & why) {
    F = Figures(); if (text.size() > (1u << 20)) { why = "over 1 MB"; return false; }
    if (text.compare(0, 7, "DNFIG1\n") != 0) { why = "not DNFIG1"; return false; }
    size_t a = 7;
    while (a < text.size()) {
        size_t b = text.find('\n', a); if (b == std::string::npos) b = text.size();
        const std::string ln = text.substr(a, b - a); a = b + 1; if (ln.empty()) continue;
        const std::vector<std::string> f = mtdraw::split(ln, ' '); bool ok = false; std::vector<double> v;
        auto nums = [&](size_t from) { v.clear(); for (size_t i = from; i < f.size(); i++) { double x; if (!parse_num(f[i], x)) return false; v.push_back(x); } return true; };
        if (f[0] == "h" && f.size() >= 5 && F.h.count(f[1]) && nums(2) && v.size() == F.h[f[1]].c.size() + 2 && v[0] == F.h[f[1]].width) { Hist & H = F.h[f[1]]; H.total = v[1]; for (size_t i = 0; i < H.c.size(); i++) H.c[i] = v[i + 2]; ok = true; }
        else if (f[0] == "s" && f.size() == 4 && F.s.count(f[1]) && nums(2) && v[0] <= v[1]) { F.s[f[1]].hits = v[0]; F.s[f[1]].total = v[1]; ok = true; }
        else if (f[0] == "l" && f.size() == 3 && nums(2)) { F.lang[f[1]] = v[0]; ok = true; }
        else if (f[0] == "t" && f.size() == 5 && (f[1] == "sys" || f[1] == "open") && f[2].size() == 16 && nums(3)) { Tag t; t.tag = f[2]; t.count = v[0]; t.day = (int64_t) v[1]; F.tags.t[f[1] == "open"].push_back(t); ok = (int) F.tags.t[f[1] == "open"].size() <= TAGS_MAX; }
        else if (f[0] == "p" && f.size() == 8 && (f[1] == "sys" || f[1] == "open") && nums(4)) {
            Project p; p.kind = f[1] == "open"; ok = mtdraw::unhexs(f[2], 8, p.id) && mtdraw::unhexs(f[3], 16, p.seed) && v.size() == 4 && (v[3] == 0 || v[3] == 1);
            if (ok) { p.target = v[0]; p.uses = v[1]; p.weight = v[2]; p.retired = v[3] == 1; F.reg.p.push_back(p); if (p.retired) F.reg.gone.insert(p.id); }
        }
        else if (f[0] == "g" && f.size() == 2) { std::string id; ok = mtdraw::unhexs(f[1], 8, id); if (ok) F.reg.gone.insert(id); }
        else if (f[0] == "r" && f.size() == (size_t) PBINS + 2 && nums(2)) { int e = -1; for (int k = 0; k < 3; k++) if (f[1] == END_NAME[k]) e = k; ok = e >= 0; if (ok) for (int k = 0; k < PBINS; k++) F.pause.w[e][k] = v[(size_t) k]; }
        else if (f[0] == "x" && f.size() >= 2 && f[1] == "gaps" && nums(2) && v.size() <= 50) { F.gaps = v; ok = true; }
        else if (f[0] == "x" && f.size() == 5 && f[1] == "cut" && nums(2) && v[0] == std::floor(v[0]) && v[0] <= 9 && v[1] <= v[2]) { F.xcut[(int) v[0]].hits = v[1]; F.xcut[(int) v[0]].total = v[2]; ok = true; }   // round 786 (8q c3b2a (9))
        else if (f[0] == "x" && f.size() == 4 && f[1] == "rshape" && nums(2) && v[0] <= v[1]) { F.rtext.hits = v[0]; F.rtext.total = v[1]; ok = true; }   // round 992 (8q round 992 (1) (d))
        else if (f[0] == "v" && f.size() == 5 && vec_model_ok(f[1]) && vec_ok(f[2]) && nums(3) && v[1] == std::floor(v[1]) && (int) F.vec[f[1]].size() < VEC_MAX) { F.vec[f[1]][f[2]] = { v[0], (int64_t) v[1] }; ok = true; }   // round 990 (8q round 990 (2))
        else if (f[0] != "h" && f[0] != "s" && f[0] != "l" && f[0] != "t" && f[0] != "p" && f[0] != "g" && f[0] != "r" && f[0] != "v" && !(f[0] == "x" && f.size() >= 2 && (f[1] == "gaps" || f[1] == "cut" || f[1] == "rshape"))) { F.keep.push_back(ln); ok = true; }   // FIG-I7
        if (!ok) F.bad++;
    }
    return true;
}

// ---- round 786 (block-layer-spec 8q "HS3.3c3b2a as built" (3), (4), (5), (9), (10)): the drawn decoy's pure parts. Its plan from his
// figures (the counts with the release's prior), the local estimate of a part's seconds, the soonest second of a part, the decoys' own
// counts (x cut) and his turns' languages (l). No clock, socket or model: head-serve's decoy loop feeds and reads them
inline int tenth_of(int w, int mw) { return mw > 0 ? (std::min)(9, (std::max)(0, (int) std::floor(10.0 * w / mw))) : -1; }   // c3b1's stop_tenth
inline double median(std::vector<double> v) { if (v.empty()) return 0; std::sort(v.begin(), v.end()); const size_t n = v.size(); return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2; }
inline void lang_add(Figures & F, const std::string & id) { const double k = keep_of(HALF_FIG); for (auto & x : F.lang) x.second *= k; F.lang[id] += 1; }   // FIG-I4
inline void cut_add(Figures & F, int words, int mw, bool cut) { const int t = tenth_of(words, mw); for (int i = 0; i < 10; i++) F.xcut[i].add(cut && i == t); }
inline double cut_share(const Figures & F, int t) { return F.xcut[t].total > 0 ? F.xcut[t].hits / F.xcut[t].total : 0.0; }
inline double decoy_cut_share(const Figures & F) { double s = 0; for (int t = 0; t < 10; t++) s += cut_share(F, t); return s; }
inline double his_stop_share(const Figures & F) { double s = 0; for (int t = 0; t < 10; t++) { const std::string n = "stop" + std::to_string(t); auto it = F.s.find(n); if (it != F.s.end()) s += share_p(it->second, n); } return s; }
// a bin by its distribution (hist_p) among the bins from `from`; u uniform in [0, 1); -1 none
inline int draw_bin(const Hist & h, const std::string & name, int from, double u) {
    const int b0 = from < 0 ? 0 : from; double t = 0; for (int b = b0; b < (int) h.c.size(); b++) t += hist_p(h, name, b);
    if (t <= 0) return -1; double a = u * t;
    for (int b = b0; b < (int) h.c.size(); b++) { const double p = hist_p(h, name, b); if (a < p) return b; a -= p; }
    for (int b = (int) h.c.size(); b-- > b0;) if (hist_p(h, name, b) > 0) return b;
    return -1;
}
inline double lt_prior(int b) { return b <= 0 ? 0.0 : b >= PBINS - 1 ? 1.0 / (PBINS - 1) : 1.0 / b - 1.0 / (b + 1); }   // 3.6c's gaps, their 5 s minimum
struct PlanTurn { int pos = 0, mw = 0, stop_w = -1, stop_t = -1; bool cont = false; double gap_ms = 0; };
struct Plan { int procs = 1; std::vector<PlanTurn> turns; bool cut = false; };   // cut: made to fit the context
inline Plan draw_plan(const Figures & F, std::mt19937_64 & g, int ctx) {
    std::uniform_real_distribution<double> U(0.0, 1.0); Plan P;
    const Hist & hp = F.h.at("procs"), & ht = F.h.at("turns"), & h1 = F.h.at("first"), & hl = F.h.at("later"), & hw = F.h.at("words");
    {   const int n = (int) hp.c.size(); std::vector<double> S((size_t) n + 1, 0.0); S[1] = 1;   // its processes: h procs read as a survival (11)
        const double den = (n > 1 ? hp.c[1] : 0.0) + PRIOR_W;
        for (int p = 2; p < n; p++) S[(size_t) p] = (std::min)(S[(size_t) p - 1], (std::min)(1.0, hp.c[(size_t) p] / den));
        double a = U(g); P.procs = n - 1;
        for (int p = 1; p < n; p++) { const double q = S[(size_t) p] - S[(size_t) p + 1]; if (a < q) { P.procs = p; break; } a -= q; }
    }
    int nt = draw_bin(ht, "turns", 1, U(g)); if (nt < 1) nt = 1;
    auto band = [&](const Hist & h, int bb) { const int w = (int) h.width; return bb * w + (int) std::floor(U(g) * w); };   // uniform in its band
    for (int k = 0; k < nt; k++) {
        PlanTurn t; const int bp = k == 0 ? draw_first_band(h1, std::vector<double>(), U(g), nullptr) : draw_bin(hl, "later", 0, U(g));
        t.pos = (std::max)(1, band(k == 0 ? h1 : hl, bp < 0 ? 0 : bp));
        const int bw = draw_bin(hw, "words", 0, U(g)); t.mw = (std::min)(2048, (std::max)(2, band(hw, bw < 0 ? 0 : bw) + 1));
        P.turns.push_back(t);
    }
    if (ctx > 0) {   // the context: the first turn alone at most half of it; the turns kept while their sum is at most ctx - 16
        const int lim = ctx - 16; PlanTurn & t0 = P.turns[0];
        if (t0.pos > ctx / 2) { t0.pos = ctx / 2; P.cut = true; }
        if (t0.pos + t0.mw > lim) { t0.mw = (std::max)(2, lim - t0.pos); P.cut = true; }
        int sum = t0.pos + t0.mw; size_t keep = 1;
        for (size_t k = 1; k < P.turns.size(); k++) { if (sum + P.turns[k].pos + P.turns[k].mw > lim) break; sum += P.turns[k].pos + P.turns[k].mw; keep++; }
        if (keep < P.turns.size()) { P.turns.resize(keep); P.cut = true; }
    }
    double pt[10], st = 0; for (int t = 0; t < 10; t++) { const std::string n = "stop" + std::to_string(t); pt[t] = plan_stop(share_p(F.s.at(n), n), cut_share(F, t)); st += pt[t]; }
    std::vector<double> gw((size_t) PBINS, 0.0); double gt = 0; for (int bb = 0; bb < PBINS; bb++) { gw[(size_t) bb] = F.pause.w[E_OP][bb] + PRIOR_W * lt_prior(bb); gt += gw[(size_t) bb]; }
    const double gmed = median(F.gaps);
    for (size_t k = 0; k < P.turns.size(); k++) {
        PlanTurn & t = P.turns[k];
        if (st > 0 && U(g) < (std::min)(1.0, st)) {   // a planned stop: its tenth by the p_t, its word uniform among that tenth's words
            double a = U(g) * st; int tt = 9; for (int i = 0; i < 10; i++) { if (a < pt[i]) { tt = i; break; } a -= pt[i]; }
            std::vector<int> ws; for (int w = 1; w < t.mw; w++) if (tenth_of(w, t.mw) == tt) ws.push_back(w);
            if (!ws.empty()) { t.stop_w = ws[(size_t) std::floor(U(g) * (double) ws.size()) % ws.size()]; t.stop_t = tt; t.cont = U(g) < share_p(F.s.at("cont"), "cont"); }
        }
        if (k > 0 && gt > 0) {   // its gap: a bin of his op pauses with the LT prior, uniform in it, less the median of x gaps, at least 0
            double a = U(g) * gt; int gb = PBINS - 1; for (int bb = 0; bb < PBINS; bb++) { if (a < gw[(size_t) bb]) { gb = bb; break; } a -= gw[(size_t) bb]; }
            t.gap_ms = (std::max)(0.0, (gb * 5.0 + U(g) * 5.0) * 1000.0 - gmed);
        }
    }
    return P;
}
// round 992 (block-layer-spec 8q round 992 (1) (d)): the share of his real resumes read as text, its prior 0 (the lane's figure: no real
// resume seen, no decoy resumed by text); and a resumed decoy's plan for this process: draw_plan's within the context less the history's
// positions, its first turn a later turn (h later), its processes the record's. No turn: under 64 positions left, or none fits
inline double rtext_p(const Figures & F) { return (F.rtext.hits + PRIOR_W * 0.0) / (F.rtext.total + PRIOR_W); }
inline Plan draw_plan_resumed(const Figures & F, std::mt19937_64 & g, int ctx, int hist, int procs) {
    Plan P; const int room = ctx - hist; if (hist < 0 || room < 64) return P;
    P = draw_plan(F, g, room); if (P.turns.empty()) return P;
    std::uniform_real_distribution<double> U(0.0, 1.0); const Hist & hl = F.h.at("later"); const int w = (int) hl.width;
    const int bp = draw_bin(hl, "later", 0, U(g)); PlanTurn & t0 = P.turns[0];
    t0.pos = (std::max)(1, (bp < 0 ? 0 : bp) * w + (int) std::floor(U(g) * w));
    const int lim = room - 16;
    if (t0.pos > room / 2) { t0.pos = room / 2; P.cut = true; }
    if (t0.pos + t0.mw > lim) { t0.mw = (std::max)(2, lim - t0.pos); P.cut = true; }
    if (t0.pos + t0.mw > lim) { P.turns.clear(); return P; }
    if (t0.stop_w >= t0.mw) { t0.stop_w = -1; t0.stop_t = -1; t0.cont = false; }
    int sum = t0.pos + t0.mw; size_t keep = 1;
    for (size_t k = 1; k < P.turns.size(); k++) { if (sum + P.turns[k].pos + P.turns[k].mw > lim) break; sum += P.turns[k].pos + P.turns[k].mw; keep++; }
    if (keep < P.turns.size()) { P.turns.resize(keep); P.cut = true; }
    P.procs = (std::max)(1, (std::min)(32, procs));
    return P;
}
// the local estimate (4): his live steps' and first steps' ms, his turns' positions, his answers' words
struct Rates { bool ok = false; double t_step = 0, t_first = 0, pos_med = 1, w_step = 1; };
inline Rates rates_of(const std::vector<double> & steps_ms, const std::vector<double> & first_ms, const std::vector<double> & pos, double words) {
    Rates R; if ((steps_ms.empty() && first_ms.empty()) || pos.empty()) return R;
    R.t_step = median(steps_ms.empty() ? first_ms : steps_ms); R.t_first = median(first_ms.empty() ? steps_ms : first_ms);
    R.pos_med = (std::max)(1.0, median(pos)); R.w_step = (std::max)(1.0, words / (double) (steps_ms.size() + first_ms.size())); R.ok = true; return R;
}
inline double turn_s(const Rates & R, double pos, double w) { return (R.t_first * pos / R.pos_med + w / R.w_step * R.t_step) / 1000.0; }
inline double cont_s(const Rates & R, double w) { return w / R.w_step * R.t_step / 1000.0; }
inline double stall_s(const Rates & R, double pos, bool first, int blocks) { return 1.5 * R.t_first * pos / R.pos_med / 1000.0 + (first ? 0.3 + 0.1 * blocks : 0.0); }
// the soonest integer second from `from` to `to` at which the turn fit holds for D at T; -1 none (5)
inline int earliest_s(const Pauses & P, int from, int to, double D, double T) { for (int s = from < 0 ? 0 : from; s <= to; s++) if (turn_fit(P, s, D, T)) return s; return -1; }

// ---- the selftest: "" or what failed
inline std::string selftest() {
    if (std::fabs(wilson_upper(0, 52) - 0.0495) > 0.0005 || std::fabs(wilson_upper(0, 51) - 0.0504) > 0.0005) return "the Wilson bound at the support";
    if (std::fabs(wilson_upper(5, 100) - 0.0995) > 0.002) return "the Wilson bound at 5 of 100";
    Pauses P; for (int i = 0; i < 60; i++) P.add(400, E_CLOSE600);
    Fit f = stall_fit(P, 10, 20); if (!f.ok || f.n < 52) return "the fit with 60 long records";
    Pauses Q; for (int i = 0; i < 51; i++) Q.add(400, E_CLOSE600); if (stall_fit(Q, 10, 20).ok) return "the fit under its support";
    Pauses R; for (int i = 0; i < 100; i++) R.add(i % 10 == 0 ? 17 : 400, i % 10 == 0 ? E_OP : E_CLOSE600); if (stall_fit(R, 10, 20).ok || !stall_fit(R, 20, 20).ok) return "the fit with ops in the part";
    if (!turn_fit(R, 10, 20, 0.5) || turn_threshold(0.3, 0.2) != 0.75 || turn_threshold(0.21, 0.2) != 2.0 / 3 || turn_threshold(0.1, 0.2) != 0.5) return "the turn fit";
    Pauses D; D.add(10, E_OP); for (int i = 0; i < 2000; i++) D.add(400, E_CLOSE); if (std::fabs(D.w[E_OP][2] - 0.5) > 0.001) return "the 2,000-pause half-life";
    Hist H(32, 256); for (int i = 0; i < 200; i++) H.add(300); H.add(5000); if (std::fabs(hist_p(H, "first", H.bin(5000)) - 1.0 / (H.total + PRIOR_W)) > 1e-9 || H.bin(5000) != 156) return "a histogram's decay and prior";
    double sum = 0; for (int b = 0; b < 256; b++) sum += hist_p(H, "first", b); if (std::fabs(sum - 1) > 1e-9) return "a distribution's sum";
    Figures F; F.h["first"].add(300); F.s["stop3"].add(true); F.lang["en"] = 3; F.pause.add(42, E_OP); F.keep.push_back("z future 1 2 3");
    Tags & T = F.tags; const std::string key(32, 'k'); T.see(0, key, "system text", 20000); T.see(0, key, "system text", 20001); T.see(0, "", "x", 20001);
    if (T.t[0].size() != 1 || T.t[0][0].tag != Tags::make(key, "system text") || T.active(0, 20010).size() != 0) return "the tags";
    T.see(0, key, "system text", 20002); if (T.active(0, 20010).size() != 1 || !T.active(0, 20040).empty()) return "the active clusters";
    std::mt19937_64 g(7); F.reg.sync(0, T.active(0, 20010), g); if (F.reg.active(0) != 1) return "the registry's sync";
    const std::string id = F.reg.draw(0, 0.3); std::vector<Carrier> C = { { "d1", id, "", 1, true }, { "d2", id, "", 0, false }, { "d3", "", "", 3, true } };
    const MarkOut mo = mark_all(F.reg, C, id); if (mo.closed.size() != 1 || mo.redrawn.size() != 1 || !C[1].project.empty() || F.reg.draw(0, 0.3) == id || F.reg.active(0) != 0) return "the one marking rule";
    F.reg.sync(0, T.active(0, 20010), g); if (F.reg.active(0) != 1 || F.reg.draw(0, 0.3) == id) return "a retired project replaced, never drawn again";
    const std::string w = write_figures(F); Figures G; std::string why;
    if (!read_figures(w, G, why) || G.bad != 0 || write_figures(G) != w) return "the file's round trip: " + why;
    if (w.find("system text") != std::string::npos || w.find(key) != std::string::npos) return "the file holds a text or the key";
    if (read_figures("DNFIG2\n", G, why) || !read_figures("DNFIG1\nh first 32 x\n", G, why) || G.bad != 1) return "a bad file and a bad line";
    Profile en = make_profile("en", { "the quick brown fox jumps over the lazy dog and the cat", "what is the price of the new car in the city this year" });
    if (identify({ en }, "short one", 0.9) != "none-short" || identify({ en }, "the price of the car this year in the city", 0.95) != "en") return "the identifier";
    std::vector<double> r(256, 1.0); r[(size_t) H.bin(1000)] = 0.01; bool sk = false; const int band = draw_first_band(H, r, 0.999, &sk);
    if (!sk || band == H.bin(1000)) return "the 1 / r weighting's floor";
    if (plan_stop(0.05, 0.02) != 0.05 - 0.02 || plan_stop(0.01, 0.02) != 0) return "stops per tenth";
    {   // round 786 (8q c3b2a): the plan from his counts, cut to the context; the processes' survival; the soonest second; the estimate; x cut; l
        Figures X; X.h["turns"].c[2] = 1000; X.h["turns"].total = 1000; X.h["first"].c[1] = 1000; X.h["first"].total = 1000; X.h["later"].c[0] = 1000; X.h["later"].total = 1000;
        X.h["words"].c[1] = 1000; X.h["words"].total = 1000; for (int t = 0; t < 10; t++) X.s["stop" + std::to_string(t)].total = 1000; X.s["cont"].total = 1000;
        X.pause.w[E_OP][0] = 1000; X.pause.w[E_CLOSE600][PBINS - 1] = 100;
        std::mt19937_64 g2(786); int two = 0; const int n = 400;
        for (int i = 0; i < n; i++) {
            const Plan p = draw_plan(X, g2, 2048); if (p.procs != 1 || p.turns.empty()) return "the plan's processes and turns";
            if (p.turns.size() == 2 && p.turns[0].pos >= 32 && p.turns[0].pos <= 63 && p.turns[1].pos >= 1 && p.turns[1].pos <= 31 && p.turns[0].mw >= 17 && p.turns[0].mw <= 32 && p.turns[1].gap_ms < 5000) two++;
            int sum = 0; for (auto & t : p.turns) { sum += t.pos + t.mw; if (t.mw < 2 || t.mw > 2048 || t.gap_ms < 0 || (t.stop_w >= 0 && (t.stop_w >= t.mw || tenth_of(t.stop_w, t.mw) != t.stop_t))) return "a plan's turn"; }
            if (sum > 2048 - 16 || p.turns[0].pos > 1024 || p.turns[0].gap_ms != 0) return "a plan over the context";
        }
        if (two < n * 70 / 100) return "the plan's shares from his counts";
        for (int i = 0; i < 50; i++) { const Plan p = draw_plan(X, g2, 100); int sum = 0; for (auto & t : p.turns) sum += t.pos + t.mw; if (p.turns[0].pos > 50 || sum > 84) return "a plan cut to a small context"; }
        Figures Y; Y.h["procs"].c[1] = 100; Y.h["procs"].c[2] = 50; std::mt19937_64 g3(7); int p2 = 0; for (int i = 0; i < 3000; i++) if (draw_plan(Y, g3, 2048).procs == 2) p2++;
        if (std::fabs(p2 / 3000.0 - 50.0 / 150) > 0.04) return "the processes' survival";
        if (earliest_s(X.pause, 0, 580, 3, 0.5) != 5 || earliest_s(X.pause, 7, 580, 3, 0.5) != 7) return "the soonest second";
        Pauses Z; for (int i = 0; i < 100; i++) Z.add(400, E_CLOSE600); if (earliest_s(Z, 0, 580, 3, 0.5) != 0) return "the soonest second without ops";
        const Rates RR = rates_of({ 100, 100, 300 }, { 500 }, { 40, 20 }, 8);
        if (!RR.ok || RR.t_step != 100 || RR.t_first != 500 || RR.pos_med != 30 || RR.w_step != 2 || std::fabs(turn_s(RR, 60, 10) - 1.5) > 1e-9 || std::fabs(cont_s(RR, 10) - 0.5) > 1e-9
            || std::fabs(stall_s(RR, 60, true, 2) - 2.0) > 1e-9 || rates_of({}, {}, { 30 }, 0).ok) return "the local estimate";
        Figures C; cut_add(C, 12, 40, true); cut_add(C, 40, 40, false); const double k = keep_of(HALF_FIG);
        if (std::fabs(C.xcut[3].hits - k) > 1e-9 || std::fabs(C.xcut[3].total - (1 + k)) > 1e-9 || C.xcut[0].hits != 0 || std::fabs(decoy_cut_share(C) - cut_share(C, 3)) > 1e-12) return "x cut";
        const std::string cw = write_figures(C); Figures C2; std::string why2;
        if (!read_figures(cw, C2, why2) || C2.bad != 0 || write_figures(C2) != cw || cw.find("x cut 3 ") == std::string::npos) return "x cut's round trip";
        if (!read_figures("DNFIG1\nx cut 10 1 2\nx cut 3 3 2\nx cut 3 1\nx cut 2.5 0 1\n", C2, why2) || C2.bad != 4 || !C2.keep.empty()) return "a bad x cut line";
        Figures L; lang_add(L, "en"); lang_add(L, "en"); lang_add(L, "ar"); if (std::fabs(L.lang["en"] - (k + k * k)) > 1e-9 || L.lang["ar"] != 1) return "the l counts' decay";
        if (tenth_of(5, 0) != -1 || tenth_of(39, 40) != 9 || tenth_of(4, 40) != 1) return "the tenth";
    }
    return "";
}

}   // namespace mtfig
