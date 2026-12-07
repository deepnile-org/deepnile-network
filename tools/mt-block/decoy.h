// DeepNile: the hidden exams' made-up user turns (docs\integrity-spec.md 9.2). From the release's public seed file
// (tools\integrity\decoy-seed.txt) and the head's own random numbers only: no user's words are read here (E2). A random
// template of a language drawn by weight, its slots filled at random, then one to three context sentences of their own
// slots (round 281b: the space of turns 10^12 or more, so two draws never meet), then a tail. A turn is never a line
// of the seed (E3). Header-only: the head (mt-block) and the test's driver (tools\integrity\decoy_gen_main.cpp) share it.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

struct DecoySeed {
    struct Val { double w = 1; std::string s; };
    struct Lang { std::string id; double w = 1; std::map<std::string, std::vector<Val>> slots; std::vector<std::string> templates; };
    std::vector<Lang> langs;
    std::set<std::string> lines;   // every value and template as written: a turn equals none of them (E3)

    bool load(const std::string & path, std::string & err) {
        FILE * f = fopen(path.c_str(), "rb"); if (!f) { err = "cannot open " + path; return false; }
        std::string all; char b[4096]; size_t n; while ((n = fread(b, 1, sizeof b, f)) > 0) all.append(b, n); fclose(f);
        if (all.size() >= 3 && (unsigned char) all[0] == 0xEF && (unsigned char) all[1] == 0xBB && (unsigned char) all[2] == 0xBF) all.erase(0, 3);
        size_t pos = 0; int ln = 0;
        while (pos <= all.size()) {
            size_t e = all.find('\n', pos); if (e == std::string::npos) e = all.size();
            std::string l = all.substr(pos, e - pos); pos = e + 1; ln++;
            if (!l.empty() && l.back() == '\r') l.pop_back();
            if (l.empty() || l[0] == '#') { if (e == all.size()) break; continue; }
            if (l[0] == '[') {   // [lang XX W]
                char id[32] = {}; double w = 1;
                if (sscanf(l.c_str(), "[lang %31s %lf]", id, &w) < 1) { err = "line " + std::to_string(ln) + ": a bad language line"; return false; }
                Lang g; g.id = id; if (!g.id.empty() && g.id.back() == ']') g.id.pop_back(); g.w = w > 0 ? w : 1; langs.push_back(g);
            } else if (l[0] == '@') {
                if (langs.empty()) { err = "line " + std::to_string(ln) + ": a value before any language"; return false; }
                const size_t sp = l.find(' '); const std::string kind = l.substr(1, sp == std::string::npos ? std::string::npos : sp - 1);
                std::string rest = sp == std::string::npos ? "" : l.substr(sp + 1);
                if (kind == "template") { if (rest.empty()) { err = "line " + std::to_string(ln) + ": an empty template"; return false; } langs.back().templates.push_back(rest); lines.insert(rest); }
                else {
                    double w = 1; { char * end = nullptr; const double x = strtod(rest.c_str(), &end); if (end != rest.c_str() && (*end == ' ' || *end == 0)) { w = x; rest = *end == ' ' ? std::string(end + 1) : std::string(); } }
                    Val v; v.w = w > 0 ? w : 1; v.s = rest; langs.back().slots[kind].push_back(v); if (!rest.empty()) lines.insert(rest);
                }
            } else { err = "line " + std::to_string(ln) + ": neither a language, a value nor a comment"; return false; }
            if (e == all.size()) break;
        }
        for (auto & g : langs) if (g.templates.empty()) { err = "language " + g.id + " has no template"; return false; }
        if (langs.empty()) { err = "no language"; return false; }
        return true;
    }
};

template <typename T> static const T & decoy_pick(const std::vector<T> & v, std::mt19937_64 & g) { return v[std::uniform_int_distribution<size_t>(0, v.size() - 1)(g)]; }
static const DecoySeed::Val * decoy_wpick(const std::vector<DecoySeed::Val> & v, std::mt19937_64 & g) {
    if (v.empty()) return nullptr; double t = 0; for (auto & x : v) t += x.w;
    double r = std::uniform_real_distribution<double>(0, t)(g); for (auto & x : v) { if (r < x.w) return &x; r -= x.w; } return &v.back();
}
// plan 06.8 (integrity-spec 9.7): the values a turn draws, each slot's kind and value ("num", "year", "pct", "money": the
// amount's digits; a slot's own name otherwise), for the bait record; collecting them draws nothing (the same turn)
typedef std::vector<std::pair<std::string, std::string>> DecoyValues;
static const int DECOY_MONEY_AMOUNTS = 470;   // the distinct amounts decoy_money gives (50 to 2,000,000, rounded as people say it)
static std::string decoy_money(const DecoySeed::Lang & lg, std::mt19937_64 & g, DecoyValues * values = nullptr) {
    const double x = std::exp(std::uniform_real_distribution<double>(std::log(50.0), std::log(2000000.0))(g));
    long long a = (long long) x; const long long step = a >= 100000 ? 10000 : a >= 10000 ? 1000 : a >= 1000 ? 100 : a >= 100 ? 10 : 5; a = (a / step) * step; if (a <= 0) a = step;
    std::string s = std::to_string(a); if (values) values->push_back({ "money", s }); auto it = lg.slots.find("unit");
    if (it != lg.slots.end() && !it->second.empty()) s += " " + decoy_wpick(it->second, g)->s;
    return s;
}
// round 514 (G.8 (b): the seed's text bait was weak, common names and 470 money amounts): {code:N}, N 6-12, a rare marker people write
// (an order, a booking, a ticket): N of Crockford's 32 letters and digits (no I, L, O, U), at least one letter and one digit (drawn
// again otherwise); its value always among the bait record's values
static const char * DECOY_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static std::string decoy_code(int n, std::mt19937_64 & g) {
    for (;;) {
        std::string s; for (int i = 0; i < n; i++) s += DECOY_CODE_ALPHABET[std::uniform_int_distribution<int>(0, 31)(g)];
        if (s.find_first_of("0123456789") != std::string::npos && s.find_first_not_of("0123456789") != std::string::npos) return s;
    }
}
// a text's slots ({kind}, {num:A-B}, {year}, {pct}, {money}, {code:N}) and parts ([a|b|c]) filled at random
static std::string decoy_fill(const DecoySeed::Lang & lg, const std::string & t, std::mt19937_64 & g, DecoyValues * values = nullptr) {
    std::string o;
    for (size_t i = 0; i < t.size(); ) {
        if (t[i] == '{') {
            const size_t e = t.find('}', i); if (e == std::string::npos) { o += t.substr(i); break; }
            const std::string k = t.substr(i + 1, e - i - 1); i = e + 1;
            int a = 0, b = 0;
            std::string val, kind = k;   // (plan 06.8: the same draws in the same order as before; only what they gave is kept)
            if (sscanf(k.c_str(), "num:%d-%d", &a, &b) == 2 && b >= a) { val = std::to_string(std::uniform_int_distribution<int>(a, b)(g)); kind = "num"; }
            else if (k == "year") val = std::to_string(std::uniform_int_distribution<int>(1990, 2026)(g));
            else if (k == "pct") val = std::to_string(std::uniform_int_distribution<int>(1, 99)(g));
            else if (k == "money") { o += decoy_money(lg, g, values); continue; }
            else if (sscanf(k.c_str(), "code:%d", &a) == 1 && a >= 6 && a <= 12) { val = decoy_code(a, g); kind = "code"; }   // round 514 (G.8 (b))
            else { auto it = lg.slots.find(k); const DecoySeed::Val * v = it == lg.slots.end() ? nullptr : decoy_wpick(it->second, g); val = v ? v->s : k; }
            o += val; if (values) values->push_back({ kind, val });
        } else if (t[i] == '[') {
            const size_t e = t.find(']', i); if (e == std::string::npos) { o += t.substr(i); break; }
            std::vector<std::string> alt; std::string cur; for (size_t j = i + 1; j < e; j++) { if (t[j] == '|') { alt.push_back(cur); cur.clear(); } else cur += t[j]; } alt.push_back(cur);
            o += decoy_pick(alt, g); i = e + 1;
        } else o += t[i++];
    }
    return o;
}
// one user turn; *lang gets its language
static std::string decoy_turn(const DecoySeed & sd, std::mt19937_64 & g, std::string * lang = nullptr, DecoyValues * values = nullptr) {
    double tw = 0; for (auto & l : sd.langs) tw += l.w;
    double r = std::uniform_real_distribution<double>(0, tw)(g); const DecoySeed::Lang * lg = &sd.langs.back();
    for (auto & l : sd.langs) { if (r < l.w) { lg = &l; break; } r -= l.w; }
    if (lang) *lang = lg->id;
    std::string o = decoy_fill(*lg, decoy_pick(lg->templates, g), g, values);
    auto cl = lg->slots.find("clause");
    if (cl != lg->slots.end() && !cl->second.empty()) {   // one to three context sentences, all different, in a random order
        std::vector<size_t> idx(cl->second.size()); for (size_t i = 0; i < idx.size(); i++) idx[i] = i;
        std::shuffle(idx.begin(), idx.end(), g);
        const size_t k = std::min<size_t>(idx.size(), (size_t) std::uniform_int_distribution<int>(1, 3)(g));
        for (size_t j = 0; j < k; j++) o += " " + decoy_fill(*lg, cl->second[idx[j]].s, g, values);
    }
    auto it = lg->slots.find("tail");
    if (it != lg->slots.end()) { const DecoySeed::Val * v = decoy_wpick(it->second, g); if (v && !v->s.empty()) o += " " + v->s; }
    return o;
}
// the number of different turns a text can give (its slots' and parts' choices multiplied)
static double decoy_text_space(const DecoySeed::Lang & lg, const std::string & t) {
    double n = 1;
    for (size_t i = 0; i < t.size(); ) {
        if (t[i] == '{') {
            const size_t e = t.find('}', i); if (e == std::string::npos) break;
            const std::string k = t.substr(i + 1, e - i - 1); i = e + 1; int a = 0, b = 0;
            if (sscanf(k.c_str(), "num:%d-%d", &a, &b) == 2 && b >= a) n *= (double) (b - a + 1);
            else if (k == "year") n *= 37; else if (k == "pct") n *= 99;
            else if (k == "money") { auto u = lg.slots.find("unit"); n *= DECOY_MONEY_AMOUNTS * (double) (u == lg.slots.end() || u->second.empty() ? 1 : u->second.size()); }
            else if (sscanf(k.c_str(), "code:%d", &a) == 1 && a >= 6 && a <= 12) n *= std::pow(32.0, a) - std::pow(22.0, a) - std::pow(10.0, a);   // round 514: a letter and a digit at least
            else { auto it = lg.slots.find(k); n *= (double) (it == lg.slots.end() || it->second.empty() ? 1 : it->second.size()); }
        } else if (t[i] == '[') {
            const size_t e = t.find(']', i); if (e == std::string::npos) break;
            double alts = 1; for (size_t j = i + 1; j < e; j++) if (t[j] == '|') alts++; n *= alts; i = e + 1;
        } else i++;
    }
    return n;
}
// log10 of a language's space of turns: the templates' fillings, times the ordered context sentences (one to three,
// different), times the tails
static double decoy_space_log10(const DecoySeed::Lang & lg) {
    double tpl = 0; for (auto & t : lg.templates) tpl += decoy_text_space(lg, t);
    double s1 = 0, s2 = 0, s3 = 0; auto cl = lg.slots.find("clause");
    if (cl != lg.slots.end()) for (auto & c : cl->second) { const double x = decoy_text_space(lg, c.s); s1 += x; s2 += x * x; s3 += x * x * x; }
    const double cls = cl == lg.slots.end() ? 1 : s1 + (s1 * s1 - s2) + (s1 * s1 * s1 - 3 * s1 * s2 + 2 * s3);   // ordered sequences of 1, 2 and 3 different sentences
    auto tl = lg.slots.find("tail"); const double tails = tl == lg.slots.end() ? 1 : (double) tl->second.size();
    return std::log10(tpl) + std::log10(cls > 0 ? cls : 1) + std::log10(tails);
}
