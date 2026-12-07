// mt-advice.h: what this device is advised to hold, sans-IO (docs\directory-spec.md 12b; plan 05's round 05.7; the adviser
// of member-offer-spec 7). It reads only what the device already has: its own head view of the models (03.9's states and
// counts), the blocks it holds, the parts' sizes the program wrote (D\parts.txt) and the planner's share (the offer's
// share_mb). The order: blocks NOT AVAILABLE, then AT RISK, then the thinnest (fewest holders with room reached: a chain's
// capacity is the minimum over its blocks); at most 5 entries; an entry stays 10 minutes. AV-I6: advice never starts a
// download (this file decides a list; the node writes it; the owner says yes to each download). No clock here: given.
// v9.5n (directory-spec 12b.5 (6); decision 139): the FILL: the candidates in their order, each taken ("take" 1) when the
// held parts, the taken ones and it fit the share together; the list grows past 5 with the fill's entries (64 in all).
// Inside one need: fewest reached, the smaller part, none nearby first, the first layer, the model. Advice only.
// (The plan placed it in tools\mt-dir; that folder was another helper's on 18 Nov: here, beside mt-node.cpp.)
// v9.5p (directory-spec 14.6; plan 09.2, UN4): in a model with a template (Model::units) the blocks are units; inside one
// need and one count of holders reached, a unit adjacent to a held run of the model comes first (the run with it within
// R_MAX), before the smaller part. A model without a template: v9.5n's order exactly.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace advice {

enum Need { NOT_AVAILABLE = 0, AT_RISK = 1, THIN = 2 };   // the rank: a lower one is advised first
inline const char * need_name(int n) { return n == NOT_AVAILABLE ? "NOT_AVAILABLE" : n == AT_RISK ? "AT_RISK" : "THIN"; }
using Key = std::tuple<std::string, uint16_t, uint16_t>;   // the model (32 lower-case hex), the block's first and last layers

struct Blk { uint16_t first = 0, last = 0; int reached = 0, nets = 0, nearby = 0, claimed_room = 0; bool measured = false, searched_none = false; };
struct Model { std::string model; bool unknown = true; std::vector<Blk> blocks; bool units = false; };   // v9.5p: units, the model has a template (its blocks are units: the adjacency tie)
struct Part { double size_mb = 0; std::string manifest; };
struct Entry { std::string model; uint16_t first = 0, last = 0; double size_mb = 0; int need = THIN, with_room = 0, nearby = 0; std::string why, manifest; double since = 0; bool take = false; };   // v9.5n: take, the fill's mark
struct Conf { size_t max_entries = 5; double hold_s = 600; size_t max_list = 64; int r_max = 8; int k_max = 8; };   // (v9.7y: k_max, directory-spec 3a.5b's K_MAX runs a key at once)   // v9.5p: r_max, a run's units at most (the tie's bound)   // v9.5n: max_list, the list with the fill's entries (named)

inline int need_of(const Blk & b) {   // 12b.5 (2), from 12.2's block states
    if (b.reached == 0) return b.searched_none ? NOT_AVAILABLE : AT_RISK;
    if (b.reached == 1 || b.nets < 2) return AT_RISK;
    return THIN;
}
inline std::string why_of(const Blk & b, int need) {
    char w[200];
    if (need == NOT_AVAILABLE) snprintf(w, sizeof w, "no holder online: a search found none; the model is not available without it");
    else if (b.reached == 0) snprintf(w, sizeof w, "its holders all went: at risk while the search for one runs");
    else if (b.reached == 1) snprintf(w, sizeof w, "one holder with room: at risk");
    else if (need == AT_RISK) snprintf(w, sizeof w, "%d holders with room, all of one network: at risk", b.reached);
    else if (b.nearby == 0) snprintf(w, sizeof w, "%d holders with room, none nearby: one here helps the most", b.reached);
    else snprintf(w, sizeof w, "%d holders with room: among the model's thinnest blocks", b.reached);
    return w;
}

class Advice {
public:
    void setup(const Conf & c) { c_ = c; }
    const std::vector<Entry> & entries() const { return e_; }
    void restore(const std::vector<Entry> & prev) { e_ = prev; }   // the one-shot: the previous file's entries (their since: the hold across runs)
    int key_cap = 0;   // v9.7y (directory-spec 3a.5b, DIR-I87): candidates left out because the device holds K_MAX runs
    int no_part = 0, too_big = 0, second = 0;   // the last update's candidates left out, by why (dir advice says them)
    int fill_n = 0; double fill_mb = 0, held_sum_mb = 0;   // v9.5n: the fill's count and total; the held parts' sizes
    // true when the entries changed (a key, a need, a count): the node then writes D\advice.json
    bool update(const std::vector<Model> & models, const std::set<Key> & held, const std::map<Key, Part> & parts, double share_mb, double now) {
        no_part = too_big = second = 0; key_cap = 0;
        std::map<std::string, double> held_mb; std::set<std::string> held_model;   // a model of which this device holds a block, and those blocks' sizes
        for (auto & k : held) { held_model.insert(std::get<0>(k)); auto p = parts.find(k); held_mb[std::get<0>(k)] += p != parts.end() ? p->second.size_mb : (share_mb > 0 ? share_mb : 0); }
        struct Cand { Entry e; std::tuple<int, int, int, double, int, uint16_t, std::string> rank; };   // v9.5n: need, reached, the part's size, none nearby first, the first layer, the model; v9.5p: after reached, adjacent to a held run first
        std::vector<Cand> cs; std::map<Key, Entry> now_of;
        // v9.5p (directory-spec 14.6, UN4): each model's held runs (its held units, consecutive by layers) and a unit adjacent to one
        struct Run { uint16_t first = 0, last = 0; int n = 0; }; std::map<std::string, std::vector<Run>> runs;
        { std::map<std::string, std::vector<std::pair<uint16_t, uint16_t>>> hu; for (auto & k : held) hu[std::get<0>(k)].push_back({ std::get<1>(k), std::get<2>(k) });
          for (auto & kv : hu) { auto v = kv.second; std::sort(v.begin(), v.end()); auto & rs = runs[kv.first];
              for (auto & x : v) { if (!rs.empty() && (uint32_t) rs.back().last + 1 == (uint32_t) x.first) { rs.back().last = x.second; rs.back().n++; } else { Run r; r.first = x.first; r.last = x.second; r.n = 1; rs.push_back(r); } } } }
        // v9.7y (directory-spec 3a.5b, DIR-I87): the device's held runs (a model without a template: a held block a run; with one: its
        // held units consecutive by layers, R_MAX units a run at most) and the candidates that would open a new run
        int runs_held = 0; std::set<Key> opens_k; { std::set<std::string> um; for (auto & m : models) if (m.units) um.insert(m.model);
            for (auto & kv : runs) { if (!um.count(kv.first)) continue; for (auto & r : kv.second) runs_held += (r.n + c_.r_max - 1) / c_.r_max; }
            for (auto & k : held) if (!um.count(std::get<0>(k))) runs_held++; }
        auto adjacent = [&](const Model & m, const Blk & b) { if (!m.units) return false; auto it = runs.find(m.model); if (it == runs.end()) return false;
            for (auto & r : it->second) if (((uint32_t) r.last + 1 == (uint32_t) b.first || (uint32_t) b.last + 1 == (uint32_t) r.first) && r.n + 1 <= c_.r_max) return true;
            return false; };
        for (auto & m : models) {
            if (m.unknown) continue;
            for (auto & b : m.blocks) {
                if (!b.measured && !b.searched_none) continue;
                const Key k(m.model, b.first, b.last);
                if (held.count(k)) continue;
                auto p = parts.find(k); if (p == parts.end()) { no_part++; continue; }
                if (share_mb > 0 && p->second.size_mb > share_mb) { too_big++; continue; }
                if (held_model.count(m.model) && (share_mb <= 0 || held_mb[m.model] + p->second.size_mb > share_mb)) { second++; continue; }
                Entry e; e.model = m.model; e.first = b.first; e.last = b.last; e.size_mb = p->second.size_mb; e.manifest = p->second.manifest;
                e.need = need_of(b); e.with_room = b.reached; e.nearby = b.nearby; e.why = why_of(b, e.need); e.since = now;
                if (!adjacent(m, b)) opens_k.insert(k);   // (v9.7y: a new run)
                now_of[k] = e; cs.push_back({ e, std::make_tuple(e.need, e.with_room, adjacent(m, b) ? 0 : 1, e.size_mb, b.nearby > 0 ? 1 : 0, e.first, e.model) });
            }
        }
        std::stable_sort(cs.begin(), cs.end(), [](const Cand & a, const Cand & b) { return a.rank < b.rank; });
        std::map<Key, double> since; for (auto & x : e_) since[Key(x.model, x.first, x.last)] = x.since;
        std::vector<Entry> out; std::set<Key> in; int room = c_.k_max - runs_held; std::set<Key> cut_k;   // (v9.7y, 3a.5b: the new runs it may list; the candidates the cut left out)
        for (auto & x : e_) {   // the hold: an entry younger than 10 minutes stays (unless the device now holds it), its counts brought up to date
            const Key k(x.model, x.first, x.last);
            if (held.count(k) || now - x.since >= c_.hold_s || out.size() >= c_.max_entries) continue;
            if (opens_k.count(k) || !now_of.count(k)) { if (room <= 0) { cut_k.insert(k); continue; } room--; }   // v9.7y (3a.5b): new runs listed up to K_MAX less those held
            auto c = now_of.find(k); Entry y = c != now_of.end() ? c->second : x; y.since = x.since; out.push_back(y); in.insert(k);
        }
        for (auto & c : cs) {
            if (out.size() >= c_.max_entries) break;
            const Key k(c.e.model, c.e.first, c.e.last); if (in.count(k)) continue;
            if (opens_k.count(k)) { if (room <= 0) { cut_k.insert(k); continue; } room--; }   // v9.7y (3a.5b): new runs listed up to K_MAX less those held
            Entry y = c.e; auto s = since.find(k); if (s != since.end()) y.since = s->second;   // (still advised: its first time kept)
            out.push_back(y); in.insert(k);
        }
        // v9.5n (12b.5 (6), decision 139): the fill. The candidates in their order, each taken when the held parts, the taken
        // ones and it fit the share together (one that does not fit skipped, the next tried); the share unknown: the list's
        // first entry that is still a candidate, for a device that holds nothing (the first advice, its 10-minute hold kept),
        // none for one that holds something. The taken not listed yet join the list (64 in all: named). Advice only: the
        // program loads, with the owner's yes (AV-I6)
        held_sum_mb = 0; for (auto & kv : held_mb) held_sum_mb += kv.second;
        std::set<Key> take;
        int runs_n = runs_held;   // v9.7y (3a.5b): the fill opens no run past K_MAX (its own new runs counted as it goes)
        if (share_mb > 0) { double used = held_sum_mb; for (auto & c : cs) { if (take.size() >= c_.max_list) break; const Key ck(c.e.model, c.e.first, c.e.last); if (opens_k.count(ck) && runs_n >= c_.k_max) { cut_k.insert(ck); continue; }
            if (used + c.e.size_mb <= share_mb) { if (opens_k.count(ck)) runs_n++; used += c.e.size_mb; take.insert(Key(c.e.model, c.e.first, c.e.last)); } } }
        else if (held.empty()) for (auto & x : out) { const Key k(x.model, x.first, x.last); if (now_of.count(k)) { take.insert(k); break; } }
        for (auto & c : cs) { if (out.size() >= c_.max_list) break; const Key k(c.e.model, c.e.first, c.e.last); if (!take.count(k) || in.count(k)) continue;
            Entry y = c.e; auto s = since.find(k); if (s != since.end()) y.since = s->second; out.push_back(y); in.insert(k); }
        key_cap = 0; for (auto & k : cut_k) if (!in.count(k)) key_cap++;   // (v9.7y, 3a.5b: each candidate the cut left out of the list, once)
        fill_n = 0; fill_mb = 0; for (auto & x : out) { x.take = take.count(Key(x.model, x.first, x.last)) > 0; if (x.take) { fill_n++; fill_mb += x.size_mb; } }
        bool changed = out.size() != e_.size();
        for (size_t i = 0; !changed && i < out.size(); i++) changed = out[i].model != e_[i].model || out[i].first != e_[i].first || out[i].last != e_[i].last || out[i].need != e_[i].need || out[i].with_room != e_[i].with_room || out[i].take != e_[i].take;
        e_ = out; return changed;
    }
    std::string json(double now, double share_mb) const {   // D\advice.json (12b.6)
        char b[1200]; snprintf(b, sizeof b, "{\"t\": %.0f, \"share_mb\": %.0f, \"fill_n\": %d, \"fill_mb\": %.0f, \"held_mb\": %.0f, \"entries\": [", now, share_mb, fill_n, fill_mb, held_sum_mb); std::string s = b;   // (v9.5n: 1,200: a why and a manifest of 255 overran 600)
        for (size_t i = 0; i < e_.size(); i++) { const Entry & x = e_[i];
            snprintf(b, sizeof b, "%s{\"model\": \"%s\", \"layers\": \"%u:%u\", \"first\": %u, \"last\": %u, \"size_mb\": %.0f, \"state\": \"%s\", \"with_room\": %d, \"nearby\": %d, \"why\": \"%s\", \"manifest\": \"%s\", \"since\": %.0f, \"take\": %d}",
                     i ? ", " : "", x.model.c_str(), (unsigned) x.first, (unsigned) x.last + 1, (unsigned) x.first, (unsigned) x.last, x.size_mb, need_name(x.need), x.with_room, x.nearby, x.why.c_str(), x.manifest.c_str(), x.since, x.take ? 1 : 0);
            s += b; }
        return s + "]}";
    }
private:
    Conf c_; std::vector<Entry> e_;
};

// ---- the readers (the one-shot's files; the node's own memory needs none of them)
inline bool hex32(const std::string & s) { if (s.size() != 32) return false; for (char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false; return true; }
inline std::string jstr(const std::string & s, const char * key, size_t from = 0) {   // "key": "value" (no escapes: our own files only)
    const std::string k = std::string("\"") + key + "\": \""; const size_t a = s.find(k, from); if (a == std::string::npos) return "";
    const size_t b = s.find('"', a + k.size()); return b == std::string::npos ? "" : s.substr(a + k.size(), b - a - k.size());
}
inline bool jnum(const std::string & s, const char * key, double & v, size_t from = 0) {
    const std::string k = std::string("\"") + key + "\":"; const size_t a = s.find(k, from); if (a == std::string::npos) return false;
    const char * p = s.c_str() + a + k.size(); char * e = nullptr; v = strtod(p, &e); return e != p;
}
// one line of D\models.status (12.4, as mt-avail.h writes it): its blocks [first, last, claimed_members, claimed_room, reached,
// reached_nets, nearby]; no search flag a block in the file: a block with none reached is NOT AVAILABLE when its model is (named)
inline bool parse_status_line(const std::string & line, Model & m) {
    m = Model(); m.model = jstr(line, "model"); const std::string st = jstr(line, "state");
    if (!hex32(m.model) || st.empty()) return false;
    m.unknown = st == "UNKNOWN"; const bool na = st == "NOT_AVAILABLE";
    size_t i = line.find("\"blocks\": ["); if (i == std::string::npos) return false; i += 11;
    while (true) {
        while (i < line.size() && (line[i] == ' ' || line[i] == ',')) i++;
        if (i >= line.size() || line[i] == ']') break;
        if (line[i] != '[') return false;
        long v[7]; const char * p = line.c_str() + i + 1;
        for (int k = 0; k < 7; k++) { char * e = nullptr; v[k] = strtol(p, &e, 10); if (e == p) return false; p = e; while (*p == ' ' || *p == ',') p++; }
        if (*p != ']') return false;
        if (v[0] < 0 || v[1] < v[0] || v[1] > 65535) return false;
        Blk b; b.first = (uint16_t) v[0]; b.last = (uint16_t) v[1]; b.claimed_room = (int) v[3]; b.reached = (int) v[4]; b.nets = (int) v[5]; b.nearby = (int) v[6];
        b.measured = true; b.searched_none = b.reached == 0 && na; m.blocks.push_back(b);
        i = (size_t) (p - line.c_str()) + 1;
    }
    {   // round 522 (directory-spec 12.4's search flag, 12b.4): the line's "search", when it has one, decides a block with none reached:
        // "none" NOT AVAILABLE's need, "running" or "no" not; a word not of the three, or no "search" at all: as before (the model's state)
        size_t s = line.find("\"search\": ["); size_t k = 0;
        if (s != std::string::npos) { s += 11;
            while (k < m.blocks.size()) {
                while (s < line.size() && (line[s] == ' ' || line[s] == ',')) s++;
                if (s >= line.size() || line[s] != '"') break;
                const size_t e = line.find('"', s + 1); if (e == std::string::npos) break;
                const std::string w = line.substr(s + 1, e - s - 1); s = e + 1; Blk & b = m.blocks[k++];
                if (w == "none") b.searched_none = b.reached == 0; else if (w == "running" || w == "no") b.searched_none = false;
            } }
    }
    return true;
}
// D\parts.txt: "MODELHEX FIRST LAST SIZE_MB MANIFEST" a line ('#' a comment); a damaged line skipped and counted
inline int parse_parts(const std::string & text, std::map<Key, Part> & out) {
    int bad = 0; size_t i = 0;
    while (i < text.size()) {
        size_t j = text.find('\n', i); if (j == std::string::npos) j = text.size();
        std::string l = text.substr(i, j - i); i = j + 1;
        while (!l.empty() && (l.back() == '\r' || l.back() == ' ' || l.back() == '\t')) l.pop_back();
        if (l.empty() || l[0] == '#') continue;
        char mh[80] = { 0 }, mf[256] = { 0 }; unsigned f = 0, la = 0; double mb = 0;
        if (sscanf(l.c_str(), "%79s %u %u %lf %255s", mh, &f, &la, &mb, mf) != 5 || !hex32(mh) || la < f || la > 65535 || !(mb > 0 && mb < 1e7)) { bad++; continue; }
        Part p; p.size_mb = mb; p.manifest = mf; for (char & c : p.manifest) if (c == '"' || c == '\\' || (unsigned char) c < 0x20) c = '_';
        out[Key(mh, (uint16_t) f, (uint16_t) la)] = p;
    }
    return bad;
}
// the previous D\advice.json's entries (the hold across the one-shot's runs)
inline std::vector<Entry> parse_prev(const std::string & js) {
    std::vector<Entry> out; size_t i = 0;
    while ((i = js.find("{\"model\": \"", i)) != std::string::npos) {
        Entry e; e.model = jstr(js, "model", i); double f = -1, l = -1, s = 0, n = 0; std::string st = jstr(js, "state", i);
        if (hex32(e.model) && jnum(js, "first", f, i) && jnum(js, "last", l, i) && jnum(js, "since", s, i) && f >= 0 && l >= f && l <= 65535) {
            e.first = (uint16_t) f; e.last = (uint16_t) l; e.since = s; e.need = st == "NOT_AVAILABLE" ? NOT_AVAILABLE : st == "AT_RISK" ? AT_RISK : THIN;
            if (jnum(js, "size_mb", n, i)) e.size_mb = n;
            out.push_back(e);
        }
        i += 10;
    }
    return out;
}
inline double offer_share(const std::string & offer_json) { double v = 0; return jnum(offer_json, "share_mb", v) && v > 0 && v < 1e9 ? v : 0; }   // 0: unknown

// ---- the selftest ADV (mt-node's)
inline bool selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const std::string M1(32, 'a'), M2(32, 'b'), M3(32, 'c');
    auto B = [](uint16_t f, uint16_t l, int reached, int nets, int nearby, bool none = false) { Blk b; b.first = f; b.last = l; b.reached = reached; b.nets = nets; b.nearby = nearby; b.measured = true; b.searched_none = none; return b; };
    auto P = [](double mb) { Part p; p.size_mb = mb; p.manifest = "part.json"; return p; };
    std::map<Key, Part> parts; for (uint16_t f = 0; f < 70; f += 10) { parts[Key(M1, f, f + 9)] = P(1000); parts[Key(M2, f, f + 9)] = P(1000); }
    parts[Key(M1, 70, 79)] = P(1500);
    Model m1; m1.model = M1; m1.unknown = false;
    m1.blocks = { B(0, 9, 5, 3, 2), B(10, 19, 2, 2, 1), B(20, 29, 0, 0, 0, true), B(30, 39, 1, 1, 1), B(40, 49, 3, 2, 0), B(50, 59, 2, 2, 0), B(60, 69, 4, 3, 1) };
    Advice a; a.setup(Conf());
    a.update({ m1 }, {}, parts, 0, 0);
    { const auto & e = a.entries(); if (e.size() != 5 || e[0].first != 20 || e[0].need != NOT_AVAILABLE || e[1].first != 30 || e[1].need != AT_RISK || e[2].first != 50 || e[3].first != 10 || e[4].first != 40)
        return bad("the order: NOT AVAILABLE, AT RISK, then the thinnest (fewer reached, then none nearby first), at most 5"); }
    { Advice s; s.setup(Conf()); Model mb = m1; mb.blocks = { B(70, 79, 1, 1, 0) }; s.update({ mb }, {}, parts, 1200, 0);
      if (!s.entries().empty() || s.too_big != 1) return bad("a block larger than the share advised");
      s.update({ mb }, {}, parts, 0, 1); if (s.entries().size() != 1 || s.entries()[0].size_mb != 1500) return bad("the share unknown: the block not shown with its size"); }
    { Advice s; s.setup(Conf()); const std::set<Key> held = { Key(M1, 0, 9) };
      s.update({ m1 }, held, parts, 0, 0); if (!s.entries().empty() || s.second == 0) return bad("a second block of a held model advised with the share unknown");
      s.update({ m1 }, held, parts, 1800, 0); if (!s.entries().empty()) return bad("a second block advised when the share does not hold both");
      s.update({ m1 }, held, parts, 2000, 0); if (s.entries().size() != 5) return bad("a second block not advised when the share holds both");
      for (auto & x : s.entries()) if (x.first == 0) return bad("a held block advised again"); }
    { Advice s; s.setup(Conf()); Model m = m1; m.blocks = { B(0, 9, 3, 2, 1), B(10, 19, 4, 2, 1), B(20, 29, 5, 2, 1), B(30, 39, 6, 2, 1), B(40, 49, 7, 2, 1), B(50, 59, 8, 2, 1) };
      s.update({ m }, {}, parts, 0, 0); if (s.entries().size() != 5 || s.entries().back().first != 40) return bad("the hold's set-up");
      m.blocks[5].reached = 2;   // a thinner block appears: the five held for 10 minutes still
      s.update({ m }, {}, parts, 0, 300); bool has50 = false; for (auto & x : s.entries()) has50 |= x.first == 50;
      if (s.entries().size() != 5 || has50 || s.entries().back().first != 40) return bad("an entry dropped before its 10 minutes");
      s.update({ m }, {}, parts, 0, 601); has50 = false; bool has40 = false; for (auto & x : s.entries()) { has50 |= x.first == 50; has40 |= x.first == 40; }
      if (!has50 || has40 || s.entries()[0].first != 50) return bad("after 10 minutes the thinner block not advised first");
      for (auto & x : s.entries()) if (x.first == 0 && x.since != 0) return bad("a block still advised lost its first time");
      s.update({ m }, { Key(M1, 50, 59) }, parts, 0, 602); for (auto & x : s.entries()) if (x.first == 50) return bad("an entry kept after the device took it"); }
    { Advice s; s.setup(Conf()); Model a2; a2.model = M2; a2.unknown = false; a2.blocks = { B(0, 9, 0, 0, 0, true) }; Model a3; a3.model = M3; a3.unknown = true; a3.blocks = { B(0, 9, 0, 0, 0, true) };
      parts[Key(M3, 0, 9)] = P(500); Model mm = m1; mm.blocks = { B(0, 9, 1, 1, 0) };
      s.update({ mm, a2, a3 }, {}, parts, 0, 0);
      if (s.entries().size() != 2 || s.entries()[0].model != M2 || s.entries()[1].model != M1) return bad("two models: the NOT AVAILABLE block of the second not first, or an UNKNOWN model advised");
      Model m4; m4.model = M1; m4.unknown = false; m4.blocks = { B(90, 99, 0, 0, 0, true) }; Advice t; t.setup(Conf()); t.update({ m4 }, {}, parts, 0, 0);
      if (!t.entries().empty() || t.no_part != 1) return bad("a block with no part advised"); }
    { Model r; const std::string l = "{\"model\": \"" + M1 + "\", \"state\": \"NOT_AVAILABLE\", \"since\": 100, \"last_available\": 90, \"blocks\": [[0, 9, 3, 2, 2, 2, 1], [10, 19, 1, 0, 0, 0, 0]]}";
      if (!parse_status_line(l, r) || r.unknown || r.blocks.size() != 2 || r.blocks[0].reached != 2 || r.blocks[0].nearby != 1 || !r.blocks[1].searched_none || r.blocks[0].searched_none) return bad("a models.status line not read back");
      if (parse_status_line("{\"model\": \"xyz\", \"state\": \"AVAILABLE\", \"blocks\": []}", r)) return bad("a models.status line with a bad hash taken");
      std::map<Key, Part> pp; const int nb = parse_parts("# a comment\n" + M1 + " 0 9 812.5 m1-0-9.json\r\nnot a line\n" + M1 + " 9 3 10 x\n", pp);
      if (nb != 2 || pp.size() != 1 || pp[Key(M1, 0, 9)].size_mb != 812.5 || pp[Key(M1, 0, 9)].manifest != "m1-0-9.json") return bad("parts.txt not read, or a damaged line taken");
      Advice s; s.setup(Conf()); Model q = m1; q.blocks = { B(0, 9, 1, 1, 0) }; s.update({ q }, {}, parts, 0, 1234); const std::string js = s.json(1300, 0);
      const std::vector<Entry> back = parse_prev(js); if (back.size() != 1 || back[0].first != 0 || back[0].last != 9 || back[0].since != 1234 || js.find("\"layers\": \"0:10\"") == std::string::npos) return bad("advice.json not read back (its since, its layers)");
      if (offer_share("{\"places\": 2, \"share_mb\": 4096}") != 4096 || offer_share("{\"places\": 2}") != 0) return bad("the offer's share_mb not read"); }
    { // v9.5n (12b.5 (6), decision 139): the fill. A share of 1,000 MB (ten layers of 100 MB) over ten parts of one or two layers
      // whose spreads run 0 to 9: the two missing, the one at risk, then the thinnest; of two equally thin, the smaller part
      // first (8 before 6-7); 9-10 (200 MB) skipped for 11 (100 MB): exactly ten layers
        struct R { uint16_t f, l; int reached, nets; double mb; };
        const R rs[] = { { 0, 1, 0, 0, 200 }, { 2, 3, 0, 0, 200 }, { 4, 5, 1, 1, 200 }, { 6, 7, 2, 2, 200 }, { 8, 8, 2, 2, 100 }, { 9, 10, 3, 2, 200 }, { 11, 11, 4, 2, 100 }, { 12, 13, 5, 2, 200 }, { 14, 14, 6, 2, 100 }, { 15, 15, 9, 2, 100 } };
        std::map<Key, Part> fp; Model fm; fm.model = M3; fm.unknown = false;
        for (auto & r : rs) { fp[Key(M3, r.f, r.l)] = P(r.mb); fm.blocks.push_back(B(r.f, r.l, r.reached, r.nets, 1, r.reached == 0)); }
        fp[Key(M3, 16, 17)] = P(200);
        auto marks = [](const Advice & s, std::vector<uint16_t> & listed, std::vector<uint16_t> & took) { listed.clear(); took.clear(); for (auto & x : s.entries()) { listed.push_back(x.first); if (x.take) took.push_back(x.first); } };
        std::vector<uint16_t> li, tk;
        { Advice s; s.setup(Conf()); s.update({ fm }, {}, fp, 1000, 0); marks(s, li, tk);
          if (tk != std::vector<uint16_t>({ 0, 2, 4, 8, 6, 11 }) || li != std::vector<uint16_t>({ 0, 2, 4, 8, 6, 11 }) || s.fill_n != 6 || s.fill_mb != 1000 || s.held_sum_mb != 0)
              return bad("the fill: not the missing, the one at risk, then the thinnest (the smaller part first), one too big skipped: ten layers");
          if (s.json(0, 1000).find("\"fill_n\": 6, \"fill_mb\": 1000, \"held_mb\": 0, ") == std::string::npos || s.json(0, 1000).find("\"take\": 1}") == std::string::npos) return bad("advice.json without the fill's count, total or marks"); }
        { Advice s; s.setup(Conf()); s.update({ fm }, { Key(M3, 16, 17) }, fp, 1000, 0); marks(s, li, tk);
          if (tk != std::vector<uint16_t>({ 0, 2, 4, 8, 11 }) || s.fill_mb != 800 || s.held_sum_mb != 200) return bad("the fill beside a held part of 200 MB: not 800 MB, the held part not counted"); }
        { Advice s; s.setup(Conf()); s.update({ fm }, {}, fp, 0, 0); marks(s, li, tk);
          if (tk != std::vector<uint16_t>({ 0 }) || li.size() != 5) return bad("the share unknown, nothing held: not the first entry only");
          s.update({ fm }, { Key(M3, 16, 17) }, fp, 0, 1); marks(s, li, tk); if (!tk.empty()) return bad("the share unknown, a part held: an entry taken"); }
    }
    { // v9.7y (directory-spec 3a.5b, DIR-I87): a device holding 8 blocks (runs) of models without a template is advised no 9th; at 7, one
      Model m; m.model = M2; m.unknown = false; std::map<Key, Part> kp; std::set<Key> held;
      for (uint16_t i = 0; i < 10; i++) { m.blocks.push_back(B((uint16_t) (i * 10), (uint16_t) (i * 10 + 9), 2, 2, 0)); kp[Key(M2, (uint16_t) (i * 10), (uint16_t) (i * 10 + 9))] = P(100); if (i < 8) held.insert(Key(M2, (uint16_t) (i * 10), (uint16_t) (i * 10 + 9))); }
      Advice s; s.setup(Conf()); s.update({ m }, held, kp, 100000, 0);
      if (!s.entries().empty() || s.key_cap != 2) return bad("(3a.5b) a 9th run advised to a device holding 8 (or key_cap not 2)");
      held.erase(Key(M2, 70, 79)); Advice t; t.setup(Conf()); t.update({ m }, held, kp, 100000, 0); int took = 0; for (auto & x : t.entries()) took += x.take;
      if (t.entries().size() != 1 || took != 1 || t.key_cap != 2) return bad("(3a.5b) at 7 runs held: not one entry advised and taken (the 8th), the other two cut"); }
    return true;
}

// ---- v9.5p: the selftest UN's adviser part (directory-spec 14.6, UN4): 12 units of 100 MB whose holders reached run 0, 4, 0,
// 1, 4, (held), (held), (held), 5, 2, 3, 2, the run of units 5-7 held, a share of 1,000 MB: the fill takes units 0, 2, 3, 9,
// 11, 10 and 4 (4, adjacent to the held run, before 1, as thin); without a template unit 1 in its place (K_MAX 64 for it; at
// 3a.5b's K_MAX 8, 3 blocks held, the fill stops at 8 runs: 0, 2, 3, 9 and 11, round 800); a run already at R_MAX gives no tie
// (the lower unit first)
inline bool units_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const std::string M(32, 'd'); std::map<Key, Part> parts; Model m; m.model = M; m.unknown = false; m.units = true; std::set<Key> held;
    const int reached[12] = { 0, 4, 0, 1, 4, 3, 3, 3, 5, 2, 3, 2 };
    for (int k = 0; k < 12; k++) { const uint16_t f = (uint16_t) (1 + 4 * k), l = (uint16_t) (f + 3); Part p; p.size_mb = 100; p.manifest = "unit.json"; parts[Key(M, f, l)] = p;
        Blk b; b.first = f; b.last = l; b.reached = reached[k]; b.nets = reached[k]; b.nearby = 1; b.measured = true; b.searched_none = reached[k] == 0; m.blocks.push_back(b);
        if (k >= 5 && k <= 7) held.insert(Key(M, f, l)); }
    auto took = [&](const Model & x, const std::set<Key> & h, double share, int kmax = 8) { Conf cf; cf.k_max = kmax; Advice s; s.setup(cf);   // (round 800: kmax)
    s.update({ x }, h, parts, share, 0); std::vector<int> v; for (auto & e : s.entries()) if (e.take) v.push_back((e.first - 1) / 4); std::sort(v.begin(), v.end()); return v; };
    if (took(m, held, 1000) != std::vector<int>({ 0, 2, 3, 4, 9, 10, 11 })) return bad("UN4: not the missing, the one at risk, the thinnest, and unit 4 (adjacent to the held run) before unit 1");
    { Model n = m; n.units = false; if (took(n, held, 1000, 64) != std::vector<int>({ 0, 1, 2, 3, 9, 10, 11 })) return bad("a model without a template: the adjacency tie looked at (v9.5n's order changed; K_MAX 64 here)");
      if (took(n, held, 1000) != std::vector<int>({ 0, 2, 3, 9, 11 })) return bad("(3a.5b) a model without a template, 3 blocks held: the fill not stopped at K_MAX 8 runs (0, 2, 3, 9 and 11)"); }
    { Model r = m; std::set<Key> h8; const int rr[12] = { 2, 9, 2, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
      for (int k = 0; k < 12; k++) { r.blocks[(size_t) k].reached = rr[k]; r.blocks[(size_t) k].nets = rr[k]; r.blocks[(size_t) k].searched_none = false; if (k >= 3 && k <= 10) h8.insert(Key(M, r.blocks[(size_t) k].first, r.blocks[(size_t) k].last)); }
      if (took(r, h8, 900) != std::vector<int>({ 0 })) return bad("a run at R_MAX: unit 2's adjacency taken (the run would be 9 units)"); }
    return true;
}

}  // namespace advice
