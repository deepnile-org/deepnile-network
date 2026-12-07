// mt-agg.h: the network's means by push-sum with additive masks, sans-IO (docs\latency-observability-spec.md B4.1; plan 05's
// round 05.8). Kempe, Dobra and Gehrke (2003): each device keeps (s, w) pairs a counter and release, halves them every 10 s
// and sends a half to one random neighbour of its swarm's active view; s / w converges to the weighted mean everywhere.
// Before its first half leaves, a device sends three masks (r, 0) an item to random neighbours and keeps (s - sum r, w)
// (Bonawitz et al. 2017's pairwise masks without their dropout recovery): the sums are unchanged, no frame shows its value.
// Masks are normal with sd 3 x vmax, clipped to +-10 x vmax (B4.1's correction: big masks make one loss or one hostile mask
// ruin an epoch). Push-sum is not Byzantine-robust: every bound below limits a hostile device's harm, none removes it.
// No clock and no socket here: given. (The plan placed it in tools\mt-dir; that folder was another helper's on 18 Nov.)
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <random>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace agg {

static const uint8_t F_AGG = 0x60;                 // the directory's datagram type (B4.1: 0x40 is 03.10's DIALBACK_REQ)
static const size_t HDR = 9, ITEM_B = 22, MAX_ITEMS = 14;
static const double MASK_SD = 3.0, MASK_CLIP = 10.0, PAIR_SLACK = 40.0, W_MAX = 8.0;
static const double MASK_AT = 20.0, PUSH_EVERY = 10.0, MASK_TAKE_S = 90.0, EARLY_S = 60.0;
inline double vmax(uint16_t c) { return c == 1 ? 60.0 : (c == 2 || c == 3) ? 1000.0 : (c >= 4 && c <= 20) ? 1.0 : 0.0; }   // the largest honest value; 0: not a counter
inline double vscale(uint16_t c) { return c == 1 ? 2.0 : (c == 2 || c == 3) ? 50.0 : (c >= 4 && c <= 20) ? 0.5 : 0.0; }   // a typical value's size: the masks' scale (B4.1)
using IKey = std::pair<uint32_t, uint16_t>;   // (release, counter)
struct Out { std::string to, bytes; };
struct Stats { uint64_t frames_in = 0, frames_out = 0, items_in = 0, masks_in = 0, masks_out = 0, bad = 0, late = 0, rate = 0, not_nbr = 0, early = 0, held_back = 0; };   // (v9.5o: held_back, B4.4)

inline void put_u16(std::string & o, uint16_t v) { o.push_back((char) (v & 255)); o.push_back((char) (v >> 8)); }
inline void put_u32(std::string & o, uint32_t v) { for (int i = 0; i < 4; i++) o.push_back((char) ((v >> (8 * i)) & 255)); }
inline void put_f64(std::string & o, double d) { uint64_t u; memcpy(&u, &d, 8); for (int i = 0; i < 8; i++) o.push_back((char) ((u >> (8 * i)) & 255)); }
inline uint32_t get_u32(const char * p) { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t) (uint8_t) p[i] << (8 * i); return v; }
inline uint16_t get_u16(const char * p) { return (uint16_t) ((uint8_t) p[0] | (uint16_t) (uint8_t) p[1] << 8); }
inline double get_f64(const char * p) { uint64_t u = 0; for (int i = 0; i < 8; i++) u |= (uint64_t) (uint8_t) p[i] << (8 * i); double d; memcpy(&d, &u, 8); return d; }

class PushSum {
public:
    struct Last { uint32_t epoch = 0; std::map<IKey, std::tuple<double, double, bool>> items; };   // estimate, w, spoiled
    Stats st;
    // rnd: 64 random bits (the system's random source in mt-node: the masks must not be guessed)
    void setup(const std::string & swarm8, std::function<uint64_t()> rnd) { sid_ = swarm8; sid_.resize(8, '\0'); rnd_ = rnd; }
    uint32_t epoch() const { return ep_; }
    const Last & last() const { return last_; }
    const std::map<IKey, std::pair<double, double>> & pairs() const { return p_; }
    std::map<IKey, double> estimates() const { std::map<IKey, double> e; for (auto & kv : p_) if (kv.second.second > 0) e[kv.first] = kv.second.first / kv.second.second; return e; }
    std::vector<Out> take_out() { std::vector<Out> o; o.swap(out_); return o; }
    // an epoch starts: the one before is finished (its estimates kept as last); this device's values put with its weight a
    void epoch_start(uint32_t ep, const std::map<IKey, double> & values, double a, double t) {
        if (ep_ != 0) {
            last_ = Last(); last_.epoch = ep_;
            for (auto & kv : p_) { const double w = kv.second.second, v = vmax(kv.first.second); const double e = w > 0 ? kv.second.first / w : 0;
                last_.items[kv.first] = std::make_tuple(e, w, !(w > 0) || e < -0.001 * v || e > v * 1.001); }   // outside [0, vmax]: a loss before mixing (B4.1)
        }
        ep_ = ep; t0_ = t; p_.clear(); masks_from_.clear(); masked_ = false; t_push_ = t + MASK_AT + PUSH_EVERY;
        a = std::max(0.01, std::min(1.0, a));
        for (auto & kv : values) { const double v = vmax(kv.first.second); if (v > 0 && kv.second >= 0 && kv.second <= v) p_[kv.first] = { kv.second * a, a }; }
        own_ = !p_.empty(); mine_ = p_;   // v9.5o (B4.4): its own pair, to take out exactly when it holds back
        std::vector<std::pair<std::string, std::string>> early; early.swap(early_);
        for (auto & f : early) on_frame(f.first, f.second, t, nb_);   // frames of this epoch that came before it started here
    }
    void tick(double t, const std::vector<std::string> & nbrs) {
        nb_ = nbrs;
        if (ep_ == 0) return;
        if (!masked_ && t >= t0_ + MASK_AT) {   // three masks an item, over at least two neighbours; fewer than two: this device keeps its values out of this epoch (v9.5o, B4.4, O-I2b)
            masked_ = true;
            if (nbrs.size() < 2) {   // (was: only with none) its own pair taken out exactly: what others sent it stays (O-I4)
                if (own_) { for (auto & kv : mine_) { auto it = p_.find(kv.first); if (it == p_.end()) continue; it->second.first -= kv.second.first; it->second.second -= kv.second.second; if (it->second.second < 1e-12) it->second.second = 0; }
                            own_ = false; st.held_back++; }
            }
            else {
                std::map<std::string, std::vector<std::tuple<uint16_t, uint32_t, double, double>>> to;
                for (auto & kv : mine_) { auto pt = p_.find(kv.first); if (pt == p_.end()) continue; const double v = vscale(kv.first.second);
                    size_t j3[3]; for (int j = 0; j < 3; j++) j3[j] = pick(nbrs.size());
                    if (j3[0] == j3[1] && j3[1] == j3[2]) j3[2] = (j3[0] + 1 + pick(nbrs.size() - 1)) % nbrs.size();   // v9.5o (B4.4): never all three to one neighbour
                    for (int j = 0; j < 3; j++) { double r = normal() * MASK_SD * v; r = std::max(-MASK_CLIP * v, std::min(MASK_CLIP * v, r));
                        to[nbrs[j3[j]]].push_back(std::make_tuple(kv.first.second, kv.first.first, r, 0.0)); pt->second.first -= r; st.masks_out++; } }
                for (auto & kv : to) emit(kv.first, kv.second);
            }
        }
        if (masked_ && t >= t_push_ && !nbrs.empty() && !p_.empty()) {   // halve every pair, the half to one random neighbour
            t_push_ = t + PUSH_EVERY + (u01() * 2.0 - 1.0);
            std::vector<std::tuple<uint16_t, uint32_t, double, double>> half;
            for (auto & kv : p_) { if (!(kv.second.second > 0)) continue;   // v9.5o (B4.4): a pair of weight 0 (masks only) waits: a half of weight 0 would be taken as a mask
                kv.second.first /= 2; kv.second.second /= 2; half.push_back(std::make_tuple(kv.first.second, kv.first.first, kv.second.first, kv.second.second)); }
            if (half.empty()) return;
            const std::string & to = nbrs[pick(nbrs.size())]; emit(to, half);
            if (first_push_.empty()) for (auto & h : half) first_push_[IKey(std::get<1>(h), std::get<0>(h))] = std::get<3>(h) > 0 ? std::get<2>(h) / std::get<3>(h) : 0;
        }
    }
    const std::map<IKey, double> & first_push() const { return first_push_; }   // what its first half showed (s / w): O-I2's measure
    void on_frame(const std::string & from, const std::string & b, double t, const std::vector<std::string> & nbrs) {
        st.frames_in++;
        if (b.size() < HDR + 5 || (uint8_t) b[0] != F_AGG || b.compare(1, 8, sid_) != 0) { st.bad++; return; }
        if (std::find(nbrs.begin(), nbrs.end(), from) == nbrs.end()) { st.not_nbr++; return; }   // only its swarm's active view
        const uint32_t ep = get_u32(b.data() + HDR); const size_t n = (uint8_t) b[HDR + 4];
        if (n < 1 || n > MAX_ITEMS || b.size() != HDR + 5 + n * ITEM_B) { st.bad++; return; }
        if (ep == ep_ + 1 && ep_ != 0) { if (early_.size() < 64) { early_.push_back({ from, b }); st.early++; } else st.late++; return; }   // the next epoch, before it began here (clocks a little apart)
        if (ep != ep_ || ep_ == 0) { st.late++; return; }
        auto & fr = rate_[from]; if (t - fr.first >= 1.0) fr = { t, 0 }; if (++fr.second > 8) { st.rate++; return; }   // at most 8 frames a second from one sender
        for (size_t i = 0; i < n; i++) {
            const char * q = b.data() + HDR + 5 + i * ITEM_B; const uint16_t c = get_u16(q); const uint32_t rel = get_u32(q + 2); const double s = get_f64(q + 6), w = get_f64(q + 14); const double v = vmax(c), vs = vscale(c);
            if (v <= 0 || !std::isfinite(s) || !std::isfinite(w) || w < 0) { st.bad++; continue; }
            const IKey k(rel, c);
            if (w == 0) {   // a mask: only in the epoch's first 90 s, bounded, at most 3 from one sender an item
                int & m = masks_from_[std::make_pair(from, k)];
                if (t - t0_ > MASK_TAKE_S || std::fabs(s) > MASK_CLIP * vs || m >= 3) { st.bad++; continue; }
                m++; p_[k].first += s; st.masks_in++; st.items_in++; continue;
            }
            if (w > W_MAX || std::fabs(s) > w * v + PAIR_SLACK * vs) { st.bad++; continue; }
            auto & x = p_[k]; x.first += s; x.second += w; st.items_in++;
        }
    }
private:
    void emit(const std::string & to, const std::vector<std::tuple<uint16_t, uint32_t, double, double>> & items) {
        for (size_t i = 0; i < items.size(); i += MAX_ITEMS) {
            const size_t n = std::min(MAX_ITEMS, items.size() - i);
            std::string o(1, (char) F_AGG); o += sid_; put_u32(o, ep_); o.push_back((char) n);
            for (size_t j = i; j < i + n; j++) { put_u16(o, std::get<0>(items[j])); put_u32(o, std::get<1>(items[j])); put_f64(o, std::get<2>(items[j])); put_f64(o, std::get<3>(items[j])); }
            out_.push_back({ to, o }); st.frames_out++;
        }
    }
    double u01() { return ((rnd_() >> 11) + 0.5) / 9007199254740992.0; }   // (0, 1)
    size_t pick(size_t n) { return (size_t) (rnd_() % n); }
    double normal() { const double u1 = u01(), u2 = u01(); return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2); }
    std::string sid_; std::function<uint64_t()> rnd_; uint32_t ep_ = 0; double t0_ = 0, t_push_ = 0; bool masked_ = false, own_ = false;
    std::map<IKey, std::pair<double, double>> p_, mine_; Last last_; std::vector<Out> out_; std::vector<std::string> nb_;   // (v9.5o: mine_, its own pair at the epoch's start)
    std::map<std::pair<std::string, IKey>, int> masks_from_; std::map<std::string, std::pair<double, int>> rate_;
    std::vector<std::pair<std::string, std::string>> early_; std::map<IKey, double> first_push_;
};

// ---- an in-memory network (the selftest's 50 devices; tools\obs\agg-sim.cpp's 1,000): frames delivered at once, in order
struct SimConf { int n = 50, deg = 5, rounds = 40; uint64_t seed = 1; double leave = 0; int leave_round = -1; bool doubled = false; int double_rounds = 180;
    std::function<void(int, int, const std::string &)> on_deliver; };   // (19 Nov, B4.4's R3g: every frame delivered, sender, receiver, bytes: agg-sim's per-receiver measure)
struct SimOut { double mean1 = 0, mean4 = 0, max_rel_err = 0, mass_err_w = 0, mass_err_s = 0, corr = 0; int spoiled = 0, devices = 0, rounds_to_double = -1; double min_ratio = 0; uint64_t bad = 0;
    uint64_t held_back = 0; int small_view = 0; };   // (R3g: the devices that held back; those whose view at the start held fewer than two)
inline SimOut sim(const SimConf & c) {
    std::mt19937_64 g(c.seed); auto r64 = [&g]() { return g(); };
    std::uniform_real_distribution<double> U(0, 1); SimOut o; o.devices = c.n;
    std::vector<PushSum> d((size_t) c.n); std::vector<std::string> key((size_t) c.n); std::vector<std::vector<std::string>> nb((size_t) c.n); std::map<std::string, int> idx;
    for (int i = 0; i < c.n; i++) { key[(size_t) i] = "dev" + std::to_string(i); idx[key[(size_t) i]] = i; d[(size_t) i].setup(std::string("swarm-01"), r64); }
    for (int i = 0; i < c.n; i++) for (int k = 0; k < c.deg; k++) { int j = (int) (g() % (uint64_t) c.n); if (j == i) continue;
        auto & a = nb[(size_t) i]; auto & b = nb[(size_t) j]; if (std::find(a.begin(), a.end(), key[(size_t) j]) == a.end()) { a.push_back(key[(size_t) j]); b.push_back(key[(size_t) i]); } }   // an active view is symmetric
    std::vector<double> v1((size_t) c.n), v4((size_t) c.n), wa((size_t) c.n); std::vector<bool> gone((size_t) c.n, false);
    double sw = 0, s1 = 0, s4 = 0;
    for (int i = 0; i < c.n; i++) { v1[(size_t) i] = U(g) * 6.0; v4[(size_t) i] = U(g); wa[(size_t) i] = 0.01 + 0.99 * U(g); sw += wa[(size_t) i]; s1 += v1[(size_t) i] * wa[(size_t) i]; s4 += v4[(size_t) i] * wa[(size_t) i]; }
    o.mean1 = s1 / sw; o.mean4 = s4 / sw;
    const IKey K1(1002003u, 1), K4(1002003u, 4);
    auto deliver = [&](int i, double t) { for (auto & f : d[(size_t) i].take_out()) { auto it = idx.find(f.to); if (it == idx.end() || gone[(size_t) it->second]) continue; if (c.on_deliver) c.on_deliver(i, it->second, f.bytes); d[(size_t) it->second].on_frame(key[(size_t) i], f.bytes, t, nb[(size_t) it->second]); } };
    auto live_nb = [&](int i) { std::vector<std::string> v; for (auto & k : nb[(size_t) i]) if (!gone[(size_t) idx[k]]) v.push_back(k); return v; };
    auto run_epoch = [&](uint32_t ep, double t0, int rounds, bool dbl, std::function<void(int, double)> each_round) {
        for (int i = 0; i < c.n; i++) if (!gone[(size_t) i]) { std::map<IKey, double> vals; vals[K1] = dbl ? std::min(60.0, 2 * v1[(size_t) i]) : v1[(size_t) i]; vals[K4] = v4[(size_t) i]; d[(size_t) i].epoch_start(ep, vals, wa[(size_t) i], t0); }
        std::vector<int> order((size_t) c.n); for (int i = 0; i < c.n; i++) order[(size_t) i] = i;
        const int secs = (int) MASK_AT + 10 * (rounds + 1) + 1;
        for (int s = 0; s <= secs; s++) {   // a tick a second, as mt-node's: t0 + 20 s the masks, then a half every 10 s (+-1 s)
            const double t = t0 + s + 0.5;
            std::shuffle(order.begin(), order.end(), g);
            for (int i : order) if (!gone[(size_t) i]) { d[(size_t) i].tick(t, live_nb(i)); deliver(i, t); }
            if (each_round && s >= (int) MASK_AT && (s - (int) MASK_AT) % 10 == 0) each_round((s - (int) MASK_AT) / 10, t);
        }
    };
    run_epoch(1, 0.0, c.rounds, false, [&](int r, double) {
        if (r == c.leave_round && c.leave > 0) { const int k = (int) (c.leave * c.n); for (int x = 0; x < k; x++) gone[(size_t) (g() % (uint64_t) c.n)] = true; } });
    double mw = 0, ms1 = 0; int live = 0;
    for (int i = 0; i < c.n; i++) { if (gone[(size_t) i]) continue; live++; auto e = d[(size_t) i].estimates();
        const double e1 = e.count(K1) ? e[K1] : -1, e4 = e.count(K4) ? e[K4] : -1;
        o.max_rel_err = std::max(o.max_rel_err, std::max(std::fabs(e1 - o.mean1) / std::max(o.mean1, 0.01 * 60), std::fabs(e4 - o.mean4) / std::max(o.mean4, 0.01)));
        auto p = d[(size_t) i].pairs(); mw += p.count(K1) ? p[K1].second : 0; ms1 += p.count(K1) ? p[K1].first : 0;
        o.bad += d[(size_t) i].st.bad; }
    for (int i = 0; i < c.n; i++) { o.held_back += d[(size_t) i].st.held_back; if (nb[(size_t) i].size() < 2) o.small_view++; }
    o.mass_err_w = std::fabs(mw - sw) / sw; o.mass_err_s = std::fabs(ms1 - s1) / (sw * 60.0);
    { double sx = 0, sy = 0, sxx = 0, syy = 0, sxy = 0; int m = 0;   // O-I2's measure: each device's value against what its first half showed
      for (int i = 0; i < c.n; i++) { auto fp = d[(size_t) i].first_push(); if (!fp.count(K4)) continue; const double x = v4[(size_t) i], y = fp[K4]; sx += x; sy += y; sxx += x * x; syy += y * y; sxy += x * y; m++; }
      if (m > 2) { const double cv = sxy / m - sx / m * sy / m, vx = sxx / m - sx / m * sx / m, vy = syy / m - sy / m * sy / m; o.corr = vx > 0 && vy > 0 ? cv / std::sqrt(vx * vy) : 0; } }
    if (c.doubled) {   // the next epoch: one release's crash value doubled at its start (O-I1: seen within 30 minutes)
        run_epoch(2, 3600.0, c.double_rounds, true, [&](int r, double) {
            if (o.rounds_to_double >= 0) return; double mn = 1e18;
            for (int i = 0; i < c.n; i++) if (!gone[(size_t) i]) { auto e = d[(size_t) i].estimates(); mn = std::min(mn, e.count(K1) ? e[K1] / o.mean1 : 0); }
            o.min_ratio = mn; if (mn >= 1.8) o.rounds_to_double = r; });
        for (int i = 0; i < c.n; i++) if (!gone[(size_t) i] && std::get<2>(d[(size_t) i].last().items.count(K1) ? d[(size_t) i].last().items.at(K1) : std::make_tuple(0.0, 0.0, true))) o.spoiled++;
    }
    (void) live;
    return o;
}

// ---- v9.5o: the selftest AS (mt-node's; latency-observability-spec B4.4, O-I2b): one neighbour: nothing of the value sent,
// a neighbour's mask received before kept; two neighbours: each gets one or two of the three masks of every item over 200
// draws, never three, and no half of weight 0; three devices in a line: the ends hold back, the middle one's value is every
// estimate, the mass kept, and neither neighbour alone recovers it
inline bool small_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    std::mt19937_64 g(11); auto r64 = [&g]() { return g(); }; const IKey K(1002003u, 4);
    auto frames = [](PushSum & p) { std::vector<std::tuple<std::string, double, double>> v; for (auto & o : p.take_out()) { const size_t n = (uint8_t) o.bytes[HDR + 4];
        for (size_t i = 0; i < n; i++) { const char * q = o.bytes.data() + HDR + 5 + i * ITEM_B; v.push_back(std::make_tuple(o.to, get_f64(q + 6), get_f64(q + 14))); } } return v; };
    {   PushSum p; p.setup("swarm-01", r64); std::map<IKey, double> vals; vals[K] = 0.7; p.epoch_start(5, vals, 1.0, 0.0);
        std::string m(1, (char) F_AGG); m += "swarm-01"; put_u32(m, 5); m.push_back(1); put_u16(m, K.second); put_u32(m, K.first); put_f64(m, 0.25); put_f64(m, 0.0);
        p.on_frame("x", m, 10.0, { "x" });   // the neighbour's mask, before our masking time
        for (int s = 0; s < 120; s++) p.tick(20.5 + s, { "x" });
        if (!frames(p).empty()) return bad("a device with one neighbour sent something of its own (a mask or a half)");
        if (p.st.held_back != 1 || std::fabs(p.pairs().at(K).first - 0.25) > 1e-12 || p.pairs().at(K).second != 0) return bad("the hold-back did not take out exactly its own pair (the neighbour's mask kept)"); }
    {   int three = 0; for (int e = 0; e < 200; e++) {
            PushSum p; p.setup("swarm-01", r64); std::map<IKey, double> vals; vals[K] = 0.3; p.epoch_start((uint32_t) (10 + e), vals, 1.0, 0.0);
            p.tick(20.5, { "x", "y" }); std::map<std::string, int> per; int masks = 0;
            for (auto & f : frames(p)) { if (std::get<2>(f) != 0) return bad("something other than a mask went out at the masking time"); per[std::get<0>(f)]++; masks++; }
            if (masks != 3) return bad("not three masks for the item");
            for (auto & kv : per) if (kv.second > 2) three++; }
        if (three) return bad("three masks of an item went to one neighbour"); }
    {   PushSum A, B, C; A.setup("swarm-01", r64); B.setup("swarm-01", r64); C.setup("swarm-01", r64);
        std::map<IKey, double> va, vb, vc; va[K] = 0.1; vb[K] = 0.6; vc[K] = 0.9; A.epoch_start(7, va, 1.0, 0.0); B.epoch_start(7, vb, 0.5, 0.0); C.epoch_start(7, vc, 1.0, 0.0);
        std::map<std::string, PushSum *> by = { { "a", &A }, { "b", &B }, { "c", &C } };
        std::map<std::string, std::vector<std::string>> nb = { { "a", { "b" } }, { "b", { "a", "c" } }, { "c", { "b" } } };
        double got_a = 0, got_c = 0, half_a = 0, half_c = 0; bool first_a = true, first_c = true;
        for (int s = 0; s <= 900; s++) { const double t = s + 0.5;
            for (auto & kv : by) { kv.second->tick(t, nb[kv.first]);
                for (auto & o : kv.second->take_out()) { if (kv.first == "b") { const size_t n = (uint8_t) o.bytes[HDR + 4];
                        for (size_t i = 0; i < n; i++) { const char * q = o.bytes.data() + HDR + 5 + i * ITEM_B; const double s2 = get_f64(q + 6), w2 = get_f64(q + 14);
                            if (w2 == 0) (o.to == "a" ? got_a : got_c) += s2; else if (o.to == "a" && first_a) { half_a = s2; first_a = false; } else if (o.to == "c" && first_c) { half_c = s2; first_c = false; } } }
                    by[o.to]->on_frame(kv.first, o.bytes, t, nb[o.to]); } } }
        if (A.st.held_back != 1 || C.st.held_back != 1 || B.st.held_back != 0) return bad("in a line of three the ends did not hold back, or the middle did");
        for (auto * p : { &A, &B, &C }) { const auto e = p->estimates(); if (!e.count(K) || std::fabs(e.at(K) - 0.6) > 1e-6) return bad("an estimate is not the one contributor's value (0.6)"); }
        double sw = 0, ss = 0; for (auto * p : { &A, &B, &C }) { sw += p->pairs().at(K).second; ss += p->pairs().at(K).first; }
        if (std::fabs(sw - 0.5) > 1e-9 || std::fabs(ss - 0.3) > 1e-9) return bad("the mass not kept in a line of three (O-I4)");
        if (std::fabs((got_a + (first_a ? 0 : 2 * half_a)) - 0.3) < 1e-9 || std::fabs((got_c + (first_c ? 0 : 2 * half_c)) - 0.3) < 1e-9) return bad("one neighbour alone recovered the middle device's value (O-I2b)"); }
    return true;
}

// ---- the selftest AG (mt-node's)
inline bool selftest(std::string & why) {
    if (!small_selftest(why)) return false;   // v9.5o (B4.4): agg-sim's --selftest runs it too
    auto bad = [&](const char * w) { why = w; return false; };
    SimConf c; c.n = 50; c.rounds = 40; c.seed = 7; const SimOut o = sim(c);
    if (o.mass_err_w > 1e-9 || o.mass_err_s > 1e-9) return bad("the mass not kept (O-I4)");
    if (o.max_rel_err > 0.01) return bad("an estimate more than 1% from the weighted mean after 40 rounds");
    if (o.bad != 0) return bad("an honest frame refused");
    std::mt19937_64 g(3); PushSum p; p.setup("swarm-01", [&g]() { return g(); }); std::map<IKey, double> vals; vals[IKey(1, 1)] = 3.0;
    p.epoch_start(5, vals, 1.0, 0.0); const std::vector<std::string> nb = { "x", "y" };
    auto frame = [](uint32_t ep, uint16_t cn, double s, double w, const char * sid) { std::string o(1, (char) F_AGG); o += sid; put_u32(o, ep); o.push_back(1); put_u16(o, cn); put_u32(o, 1); put_f64(o, s); put_f64(o, w); return o; };
    const uint64_t b0 = p.st.bad; p.on_frame("x", frame(5, 1, 100 * 2.0, 0, "swarm-01"), 1.0, nb); if (p.st.bad != b0 + 1) return bad("a mask of 100 x its scale taken");
    p.on_frame("x", frame(5, 1, 30.0, 50.0, "swarm-01"), 1.0, nb); if (p.st.bad != b0 + 2) return bad("a pair of weight 50 taken");
    p.on_frame("z", frame(5, 1, 1.0, 0.5, "swarm-01"), 1.0, nb); if (p.st.not_nbr != 1) return bad("a frame from a key outside the active view taken");
    p.on_frame("x", frame(3, 1, 1.0, 0.5, "swarm-01"), 1.0, nb); if (p.st.late != 1) return bad("a frame of an old epoch taken");
    p.on_frame("x", frame(5, 1, 1.0, 0.5, "swarm-99"), 1.0, nb); if (p.st.bad != b0 + 3) return bad("a frame of another swarm taken");
    p.on_frame("x", frame(5, 77, 1.0, 0.5, "swarm-01"), 1.0, nb); if (p.st.bad != b0 + 4) return bad("a counter that is not one taken");
    p.on_frame("y", frame(5, 1, 6.0, 0.5, "swarm-01"), 1.0, nb); const auto e = p.estimates(); if (std::fabs(e.at(IKey(1, 1)) - 6.0) > 1e-12) return bad("an honest pair not added (3 x 1 + 6 over 1.5)");
    return true;
}

}  // namespace agg
