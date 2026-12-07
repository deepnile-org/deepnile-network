// decoy-shape.h: the shaped decoy turn (HS-O3's piece HS3.2, "decoy_turn's target length and language"; docs\block-layer-spec.md 8o; round
// 616). Beside decoy.h, which stays as it is (the one-shot head's exams): a turn of the seed's words only (E2), new and no line of the seed
// (E3, FIG-I9), in a language drawn from his counts of the seed's languages, its length the nearest of up to 8 candidates to a target the
// caller measures in its own unit (head-serve: the model's tokens; the test: words). Header-only, as decoy.h.
#pragma once
#include "decoy.h"
#include <functional>

struct DecoyShape {
    std::map<std::string, double> lang;   // his counts of the seed's languages (the figures' `l` lines)
    double none_seed = 0, none_short = 0; // his "none: not in the seed" and "none: short"
    double target = 0;                    // the target length, in the caller's unit; 0: decoy_turn's own (one to three clauses)
};
// the language: his counts of the seed's languages, or the seed's weights when he has none or more than half "none: not in the seed"
static const DecoySeed::Lang * decoy_shape_lang(const DecoySeed & sd, const DecoyShape & sh, std::mt19937_64 & g) {
    double his = 0; for (auto & l : sd.langs) { auto it = sh.lang.find(l.id); if (it != sh.lang.end() && it->second > 0) his += it->second; }
    const double counted = his + sh.none_seed;
    const bool prior = his <= 0 || sh.none_seed > counted / 2;
    double tw = 0; for (auto & l : sd.langs) { auto it = sh.lang.find(l.id); tw += prior ? l.w : (it != sh.lang.end() && it->second > 0 ? it->second : 0); }
    double r = std::uniform_real_distribution<double>(0, tw)(g);
    for (auto & l : sd.langs) { auto it = sh.lang.find(l.id); const double w = prior ? l.w : (it != sh.lang.end() && it->second > 0 ? it->second : 0); if (r < w) return &l; r -= w; }
    return &sd.langs.back();
}
static std::string decoy_shape_one(const DecoySeed::Lang & lg, std::mt19937_64 & g, size_t k, DecoyValues * values) {
    std::string o = decoy_fill(lg, decoy_pick(lg.templates, g), g, values);
    auto cl = lg.slots.find("clause");
    if (cl != lg.slots.end() && !cl->second.empty() && k > 0) {
        std::vector<size_t> idx(cl->second.size()); for (size_t i = 0; i < idx.size(); i++) idx[i] = i;
        std::shuffle(idx.begin(), idx.end(), g);
        for (size_t j = 0; j < k && j < idx.size(); j++) o += " " + decoy_fill(lg, cl->second[idx[j]].s, g, values);
    }
    auto it = lg.slots.find("tail");
    if (it != lg.slots.end()) { const DecoySeed::Val * v = decoy_wpick(it->second, g); if (v && !v->s.empty()) o += " " + v->s; }
    return o;
}
static std::string decoy_turn_shaped(const DecoySeed & sd, std::mt19937_64 & g, const DecoyShape & sh, const std::function<double(const std::string &)> & len,
                                     std::string * lang = nullptr, DecoyValues * values = nullptr) {
    const DecoySeed::Lang * lg = decoy_shape_lang(sd, sh, g); if (lang) *lang = lg->id;
    auto cl = lg->slots.find("clause"); const size_t nc = cl == lg->slots.end() ? 0 : cl->second.size();
    if (sh.target <= 0) { const size_t k = nc ? (std::min)(nc, (size_t) std::uniform_int_distribution<int>(1, 3)(g)) : 0; return decoy_shape_one(*lg, g, k, values); }
    std::string best; double bd = -1; DecoyValues bv;
    const size_t kmax = (std::min)((size_t) 7, nc);
    for (size_t k = 0; k <= kmax; k++) {
        DecoyValues v; const std::string t = decoy_shape_one(*lg, g, k, values ? &v : nullptr); const double d = std::fabs(len(t) - sh.target);
        if (bd < 0 || d < bd) { bd = d; best = t; bv = v; }
    }
    if (values) *values = bv;
    return best;
}
