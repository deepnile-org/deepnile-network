// mt-view.h: a head's view, sans-IO (docs\directory-spec.md 5c; plan 03's round 03.8; decision 114's G.5 (e)-(g)).
// A head joins a swarm as an observer, never as a member: it draws its three sources by SAMPLE targets it drew after its
// entries were known (C1, DIR-I20), asks each OBSERVE for two of the three hour-salts (every salt answered by two
// sources), counts hiding per source (G.5 (f)), measures every ranked member itself (MPING, D-R3) and keeps the 32 best
// a block by its own measure (DIR-I19, DIR-I2). A member answers with the 16 nearest by XOR to the head's target (M8: no
// claim orders anything), pushes the newer cards and the events of the keys it listed, and serves at most 6 observers a
// swarm (G.5 (e)).
//   top_target, top_of, keys_hash   the TOP rule (pure: the emulator's oracle runs the same)
//   Serve      the member's side (OBSERVE, the TOPs, the heartbeats, the hour, the caps)
//   Observer   the head's side (the draw, the sources and their salts, the hiding count, the ranked set, the measure, the view)
// The rules of dir-proto.h hold here: no clock but the time given, every random draw from the given Drbg, nothing sent but
// through the host's `out`, every map walked ordered. Every constant is ViewConf's.
#pragma once
#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "dir-meet.h"

namespace view {

// round 438 (directory-spec 10.14; 5c.11's order key (3); open item G.33 (c)): a view's order key, the head's own estimate of the
// block on that member: its measured round trip (2 x the one-way trip) + the block layer's step time in seconds (the key's own,
// else the block's median, else 10 ms); an unmeasured key last. (pure)
inline double order_key(double rtt, double step_ms, double med_ms) { return rtt < 0 ? 1e12 : rtt + (step_ms > 0 ? step_ms : med_ms) / 1000.0; }
inline double step_median(std::vector<double> v) {   // the median (the lower of two) of the used step times, 10 ms with none (pure)
    v.erase(std::remove_if(v.begin(), v.end(), [](double x) { return !(x > 0); }), v.end());
    if (v.empty()) return 10.0; std::sort(v.begin(), v.end()); return v[(v.size() - 1) / 2];
}

struct ViewConf {
    int top_n = 16, top_net = 2, top_young = 1;                       // a TOP: 16 by XOR, 2 a network, 1 young key a network
    int obs_cap = 6, obs_net = 2;                                      // G.5 (e): 6 observers a swarm (24 a device: the host's), 2 of one network
    double hb_s = 10, top_gap_s = 1, renew_s = 60, obs_drop_s = 150, hour_spread_s = 60;
    double silent_s = 30, redraw_s = 600, draw_wait_s = 2, retry_s = 10;
    double give_every_s = 60, give_grace_s = 5; int give_misses = 3;   // v9.5x (5c.8, DIR-I57): a source asked for a card it listed when it gave none asked in 60 s; replaced after 3 unanswered (5 s each, once a second)
    double hide_every_s = 10, hide_age_s = 60, hide_share = 0.25, hide_quiet_s = 120; int hide_min = 4, hide_strikes = 3;   // G.5 (f)
    int view_n = 32, view_net = 2, view_young = 1;                     // a block's view (DIR-I2: 512 / blocks)
    int meas_at_once = 16, meas_new_a_s = 4, pings = 4; double ping_wait_s = 2, meas_again_s = 540;   // 03.9: again every 9 minutes (was 30): "reached" is a measure within 10 minutes (DIR-I34)
    int targets = 4, entries_max = 8; double prune_s = 10;
    double late_s = 30;   // v9.5r (5c.4): an entry's answer to the last draw read this long after it ended (a relayed session's opening, 1-20 s)
    bool uh_late = true;   // round 827 (directory-spec 5c.15 (1b)): an MPONG of any MPING of the key's last measure, however late, hears it (acts only with `unheard` on); false: v9.8i's code (only the MPING just sent, while the measure runs)
    bool unheard = false; int unheard_n = 2; double unheard_again_s = 30;   // round 817 (5c.15, DIR-I104): a key that answered once and then none of 2 measures in a row (the second 30 s after, while a control key answered) leaves P until heard again; false: v9.8f's rule, the default since round 821 (decision 266: on again only after tests owed 299's trace and mend)
    bool top_alive = true;   // round 722 (5c.14, DIR-I97): a key new to an observer's TOPs goes with its kept ALIVE (incarnation >= 1); false: v41's rule
    bool pace = true; double pace_s = 60, pace_max_s = 600, hint_max_s = 600; int pace_tries = 2;   // round 526 (5c.12, DIR-I77): a refused slot paced; false: v29's rule (a measure)
    // round 977 (round 922's copy patch brought into the tree, every rule OFF by default; directory-spec 5c.19, DIR-I109-I111; decision 285 (B)): a head recovers its sources faster. Each rule off by default: the
    // Observer then does what v49a's does, frame for frame (the selftest RB (J)). B1: a replaced slot's lists kept until its new source
    // answers; B2: every silent slot redrawn at once while the head hears the network; B3: a take passes over what the head holds gone or
    // unanswered
    bool rb1 = false, rb2 = false, rb3 = false;
    double keep_s = 30, miss_s = 12, first_s = 22, hear_gap_s = 6, ctl_every_s = 4, b2_gap_s = 30, unans_s = 300; int ctl_n = 2, unans_max = 256, heard_max = 256;
    bool hear_run = true;   // a NAMED TEST SWITCH (5c.19's selftest RB (E); RB3's second control): false, B2 on anything heard in the last miss_s (the way 5c.19 rejects)
    // round 977 (directory-spec 5c.19's B4, round 945's amendment; DIR-I113; open item G.52), OFF by default: a slot missed while another is
    // fresh is asked again twice (at miss_s and probe_gap_s later) and emptied probe_gap_s after the second OBSERVE; with it on, a
    // replacement takes a spare only from a draw that ended within spare_s, and never a key B3 passes over
    bool rb4 = false; double probe_gap_s = 3, spare_s = 60;
    // round 986c (directory-spec 5c.23 as built; 5c.11's rules (1)-(7); decision 226; plan 12), OFF by default: the head's view in
    // two halves (A: P and the kept view; B: the walk's measured named keys), the member's near list and NEARA, WATCH, MPONG's busy
    // byte. Off: nothing of it runs (DIR-I158: RB (J)'s record RBJ_V49A)
    bool two_halves = false;
    int near_n = 16, near_net = 2, near_young = 1, near_ask = 4, near_pool = 8, near_meas_cap = 16, nearq_a_s = 2, named_max = 64;
    double near_first_s = 60, near_every_s = 600, near_age_s = 1800, near_wait_s = 10;   // a member's list: first exchange, every 10 min, keys measured within 30 min, a named card's 10 s
    int walk_ask = 4, walk_pool = 8, walk_rounds = 2, walk_meas_max = 16, strike_n = 3;
    double walk_first_s = 120, walk_every_s = 1800, walk_wait_s = 2, walk_round_s = 30, ask_again_s = 1800, strike_s = 3600, named_s = 3600;
    double kept_s = 43200; int kept_lost = 2;                                           // rule (4): 12 hours, two lost re-measures
    int watch_max = 48, watch_frame = 24; double watch_gap_s = 60, watch_part_s = 5;    // rule (5), DIR-I148
    int mp_contacts = 24; double mp_contact_s = 15;                                     // rule (7), DIR-I159
};
enum : uint8_t { F_OBSERVE = 0x30, F_TOP = 0x31, F_UPDATE = 0x32, F_UNOBSERVE = 0x33, F_SAMPLE = 0x34, F_SAMPLE_REPLY = 0x35, F_MPING = 0x38, F_MPONG = 0x39 };
inline bool is_frame(uint8_t t) { return (t >= F_OBSERVE && t <= F_SAMPLE_REPLY) || t == F_MPING || t == F_MPONG; }
enum : uint8_t { F_NEARA = 0x3B, F_WATCH = 0x3C, F_NEARQ = 0x3D };   // round 986c (5c.23): taken only with two_halves on (off: an unknown frame, as before)
inline bool is_nh_frame(uint8_t t) { return t == F_NEARA || t == F_WATCH || t == F_NEARQ; }
// round 986c (5c.23 (6), DIR-I159): a member's measuring contacts, the keys whose MPING came in the last `win` s; a new key beyond
// `cap` of them is answered busy (pure but for its table)
struct MpBusy {
    std::map<std::string, double> last;
    bool busy(double t, const std::string & k, int cap, double win) {
        for (auto it = last.begin(); it != last.end();) { if (t - it->second >= win) it = last.erase(it); else ++it; }
        auto it = last.find(k); if (it != last.end()) { it->second = t; return false; }
        if ((int) last.size() >= cap) return true;
        last[k] = t; return false;
    }
};
static const uint8_t SALT_REFUSED = 0xFF;
static const size_t ID_B = 40;

inline std::string top_target(const std::string & observer32, uint32_t hour, int s) {   // BLAKE2b-256("DNILE-TOP1" | the observer's key | hour | s)
    std::string m = "DNILE-TOP1"; m += observer32; dirmeet::put_le(m, hour, 4); m.push_back((char) s); return dirmeet::b2b(m);
}
struct Cand { std::string key, k32, net; bool young = false; bool last = false; };   // 03.9: last, a key this member saw DEAD twice in an hour (it goes last for an hour)
// the first n by XOR distance of k32 to the target, at most net_cap a network and young_cap young keys a network ("" net: no cap);
// 03.9 (directory-spec 12.5, B.15's swarm side): the keys marked last after all the others (an order, not an exclusion)
inline std::vector<std::string> top_of(const std::string & target, std::vector<Cand> c, int n, int net_cap, int young_cap) {
    std::sort(c.begin(), c.end(), [&](const Cand & a, const Cand & b) { if (a.last != b.last) return !a.last; if (a.k32 == b.k32) return a.key < b.key; return dirmeet::xor_closer(target, a.k32, b.k32); });
    std::vector<std::string> out; std::map<std::string, int> per, yper;
    for (auto & x : c) { if ((int) out.size() >= n) break; if (!x.net.empty()) { if (per[x.net] >= net_cap) continue; if (x.young && yper[x.net] >= young_cap) continue; per[x.net]++; if (x.young) yper[x.net]++; } out.push_back(x.key); }
    return out;
}
inline std::string keys_hash(const std::vector<std::string> & keys32) { std::string m; for (auto & k : keys32) m += k; return dirmeet::b2b(m, 16); }   // a TOP's hash: its keys, not its ids (5c)
inline int common_bits(const std::string & a, const std::string & b) {   // v9.5u (5c.6): the leading bits two 32-byte positions share, in the XOR order's bits (byte 0's high bit first)
    int c = 0;
    for (size_t i = 0; i < 32 && i < a.size() && i < b.size(); i++) { uint8_t x = (uint8_t) (a[i] ^ b[i]); if (!x) { c += 8; continue; } while (!(x & 0x80)) { c++; x = (uint8_t) (x << 1); } break; }
    return c;
}

// ---------------------------------------------------------------- the member's side
class Serve {
public:
    struct Hooks {
        std::function<void(const std::string &, uint8_t, const std::string &)> out;
        std::function<std::vector<Cand>(const std::string &)> cands;   // the fresh cards with room it may list to that observer (its own included; the emulator's `hide` liar: hostile ones)
        std::function<std::string(const std::string &)> id_of;        // a key's id now (key | its sequence); "" when no fresh card
        std::function<std::string(const std::string &)> kw;
        std::function<double()> unix_now;
        std::function<std::string(const std::string &)> net_of;       // an observer's network as the link sees it
        std::function<bool(const std::string &)> obs_ok;              // the host's cap (24 a device)
        std::function<void(uint16_t &, uint16_t &)> counts;           // its members (ALIVE) and those with room
        std::function<std::string(const std::string &)> alive_of;     // round 722 (5c.14): the ALIVE kept of a key held ALIVE at incarnation >= 1 ("" none)
        std::function<std::string(const std::string &)> ku;           // round 986c (5c.23): a wire key -> the key (WATCH's keys; unset: the wire key)
    };
    uint64_t n_watch_in = 0, n_watch_drop = 0;   // round 986c (5c.23 (5)): WATCH frames taken, and dropped (a stranger's, too soon, malformed, past 48)
    // round 986c (directory-spec 5c.23 (5), DIR-I148): a WATCH from an observer: part 0 replaces its watched set (once in watch_gap_s),
    // part 1 adds within watch_part_s of it, watch_max keys at most; anything else dropped and counted
    void watch(double t, const std::string & from, const std::string & b) {
        auto it = obs_.find(from); if (it == obs_.end() || b.size() < 2) { n_watch_drop++; return; }
        const uint8_t part = (uint8_t) b[0], n = (uint8_t) b[1];
        if (part > 1 || n > c_.watch_frame || b.size() != 2 + 32 * (size_t) n) { n_watch_drop++; return; }
        Obs & o = it->second;
        if (part == 0) { if (t - o.t_w0 < c_.watch_gap_s) { n_watch_drop++; return; } o.watched.clear(); o.t_w0 = t; }
        else if (t - o.t_w0 > c_.watch_part_s) { n_watch_drop++; return; }
        n_watch_in++;
        for (size_t i = 0; i < n; i++) { const std::string w = b.substr(2 + 32 * i, 32); const std::string k = h_.ku ? h_.ku(w) : w;
            if ((int) o.watched.size() >= c_.watch_max && !o.watched.count(k)) { n_watch_drop++; break; } o.watched.insert(k); }
    }
    std::vector<std::string> watchers_of(const std::string & key) const {   // round 986c: the observers watching that key (its events go to them; never its cards)
        std::vector<std::string> v; for (auto & kv : obs_) if (kv.second.watched.count(key)) v.push_back(kv.first); return v;
    }
    size_t watched_n(const std::string & obs) const { auto it = obs_.find(obs); return it == obs_.end() ? 0 : it->second.watched.size(); }
    uint64_t n_alive_top = 0, n_alive_again = 0;   // round 722 (5c.14): ALIVEs sent with a TOP that newly lists their key, and their second copies
    uint64_t n_tops = 0, n_beats = 0, n_refused = 0, n_dropped = 0, n_tops_obs = 0;   // (round 535: n_tops_obs, the TOPs sent at an OBSERVE at once; a count only)
    void setup(const ViewConf & c, const Hooks & h, dirmeet::Drbg * rng) { c_ = c; h_ = h; rng_ = rng; }
    size_t n() const { return obs_.size(); }
    void clear() { obs_.clear(); }
    void observe(double t, const std::string & from, int want, uint8_t salts) {
        auto it = obs_.find(from); const bool renewal = it != obs_.end();   // (round 722: an observer's renewal sends its second copies first)
        if (it == obs_.end()) {
            int same = 0; const std::string net = h_.net_of(from); if (!net.empty()) for (auto & o : obs_) if (o.second.net == net) same++;
            if ((int) obs_.size() >= c_.obs_cap || same >= c_.obs_net || (h_.obs_ok && !h_.obs_ok(from))) {   // round 526 (5c.12 (2)): the seconds to the first lapse a refusal could free
                double first = 1e18; const bool full = (int) obs_.size() >= c_.obs_cap, by_net = !full && same >= c_.obs_net;
                if (full || by_net) for (auto & o : obs_) if (full || o.second.net == net) first = std::min(first, o.second.t_seen + c_.obs_drop_s);
                const double secs = !c_.pace ? 0.0 : (full || by_net) ? std::max(1.0, std::min(c_.hint_max_s, first - t)) : 60.0;
                refuse(from, (uint16_t) secs); return; }
            Obs o; o.net = net; it = obs_.emplace(from, o).first; set_hour(it->first, it->second, hour_now());
        }
        Obs & o = it->second; o.salts = (uint8_t) (salts & 7); o.want = std::max(1, std::min(c_.top_n, want)); o.t_seen = t;
        if (renewal) alive_again(from, o);   // round 722 (5c.14 (2)): the ALIVEs sent once, a second copy
        for (int s = 0; s < 3; s++) if (o.salts & (1 << s)) { send_top(t, from, o, s); n_tops_obs++; }   // at once (D-02: one trip)
    }
    void unobserve(const std::string & from) { obs_.erase(from); }
    void dirty(const std::string & key, const std::string & k32) {   // the store changed for that key: the TOPs it may move
        for (auto & kv : obs_) { Obs & o = kv.second;
            for (int s = 0; s < 3; s++) { if (!(o.salts & (1 << s))) continue; const auto & L = o.keys[s];
                bool in = false; for (auto & k : L) if (k == key) { in = true; break; }
                if (in || (int) L.size() < o.want || dirmeet::xor_closer(o.target[s], k32, o.k32[s])) o.dirty.insert(s); } }
    }
    std::vector<std::string> observers_of(const std::string & key) const {   // the observers whose last TOPs hold that key (its newer card and its events go to them)
        std::vector<std::string> v;
        for (auto & kv : obs_) { bool in = false; for (auto & L : kv.second.keys) { for (auto & k : L.second) if (k == key) { in = true; break; } if (in) break; } if (in) v.push_back(kv.first); }
        return v;
    }
    std::vector<std::string> all() const { std::vector<std::string> v; for (auto & kv : obs_) v.push_back(kv.first); return v; }
    void tick(double t) {
        const uint32_t hr = hour_now();
        for (auto it = obs_.begin(); it != obs_.end();) {
            Obs & o = it->second;
            if (t - o.t_seen > c_.obs_drop_s) { n_dropped++; it = obs_.erase(it); continue; }   // a head that vanished (no renewal in 150 s)
            if (o.hour != hr) { if (o.due < 0) o.due = t + (double) rng_->below((uint64_t) c_.hour_spread_s * 1000) / 1000.0; if (t >= o.due) { set_hour(it->first, o, hr); for (int s = 0; s < 3; s++) o.dirty.insert(s); } }   // the hour's new 16, spread over its first minute
            for (int s = 0; s < 3; s++) { if (!(o.salts & (1 << s)) || !o.dirty.count(s) || t - o.t_sent[s] < c_.top_gap_s) continue;
                o.dirty.erase(s); const std::vector<std::string> L = list(it->first, o, s); if (L != o.keys[s]) send_top(t, it->first, o, s); }
            if (t - o.t_hb >= c_.hb_s) { o.t_hb = t; for (int s = 0; s < 3; s++) if (o.salts & (1 << s)) beat(it->first, o, s); }
            ++it;
        }
    }
private:
    struct Obs { uint8_t salts = 0; int want = 16; std::string net; std::map<int, std::vector<std::string>> keys; std::map<int, double> t_sent; std::set<int> dirty;
                 std::map<std::string, int> alive_sent;   // round 722 (5c.14): a listed key's ALIVE copies sent (1 or 2); a key that leaves its lists leaves it
                 double t_hb = 0, t_seen = 0, due = -1; uint32_t hour = 0; std::string target[3], k32[3];
                 std::set<std::string> watched; double t_w0 = -1e18; };   // (round 986c, 5c.23 (5): its watched keys, its last part 0)
    ViewConf c_; Hooks h_; dirmeet::Drbg * rng_ = nullptr; std::map<std::string, Obs> obs_;
    uint32_t hour_now() const { return (uint32_t) (h_.unix_now() / 3600.0); }
    void set_hour(const std::string & k, Obs & o, uint32_t hr) { o.hour = hr; o.due = -1; for (int s = 0; s < 3; s++) o.target[s] = top_target(h_.kw(k), hr, s); }
    std::vector<std::string> list(const std::string & k, Obs & o, int s) {
        std::vector<Cand> c = h_.cands(k); const auto L = top_of(o.target[s], c, o.want, c_.top_net, c_.top_young);
        o.k32[s].clear(); if (!L.empty()) for (auto & x : c) if (x.key == L.back()) { o.k32[s] = x.k32; break; }
        if ((int) L.size() < o.want) o.k32[s] = std::string(32, '\xff');   // (short: any new key may enter)
        return L;
    }
    void head(std::string & m, int s, const std::vector<std::string> & L) {
        uint16_t members = 0, room = 0; if (h_.counts) h_.counts(members, room);
        m.push_back((char) s); dirmeet::put_le(m, members, 2); dirmeet::put_le(m, room, 2);
        std::vector<std::string> k32; for (auto & k : L) k32.push_back(h_.kw(k)); m += keys_hash(k32);
    }
    void send_top(double t, const std::string & to, Obs & o, int s) {
        std::set<std::string> before; for (auto & kv : o.keys) for (auto & k : kv.second) before.insert(k);   // (round 722: the keys its TOPs listed so far)
        const std::vector<std::string> L = list(to, o, s);
        { std::vector<std::string> nw; for (auto & k : L) if (!before.count(k)) nw.push_back(k); alive_send(to, o, nw); }   // round 722 (5c.14 (1)): before the TOP
        std::vector<std::string> ids; for (auto & k : L) { const std::string id = h_.id_of(k); if (id.size() == ID_B) ids.push_back(id); }
        std::string m; head(m, s, L); m.push_back((char) ids.size()); for (auto & id : ids) m += id;
        h_.out(to, F_TOP, m); o.keys[s] = L; o.t_sent[s] = t; o.dirty.erase(s); n_tops++;
        for (auto a = o.alive_sent.begin(); a != o.alive_sent.end();) { bool in = false; for (auto & kv : o.keys) if (std::find(kv.second.begin(), kv.second.end(), a->first) != kv.second.end()) { in = true; break; }
            if (in) ++a; else a = o.alive_sent.erase(a); }   // (round 722: a key off its lists sends again when it comes back)
    }
    void alive_frames(const std::string & to, const std::vector<std::string> & recs) {   // round 722 (5c.14): UPDATE frames (an EVENTS body) of at most 4 records
        for (size_t i = 0; i < recs.size(); i += 4) { std::string b(1, (char) std::min<size_t>(4, recs.size() - i)); for (size_t j = i; j < i + 4 && j < recs.size(); j++) b += recs[j]; h_.out(to, F_UPDATE, b); }
    }
    void alive_send(const std::string & to, Obs & o, const std::vector<std::string> & keys) {   // round 722 (5c.14 (1), DIR-I97): the keys new to this observer, their kept ALIVEs
        if (!c_.top_alive || !h_.alive_of) return; std::vector<std::string> recs;
        for (auto & k : keys) { const std::string a = h_.alive_of(k); if (a.empty()) continue; recs.push_back(a); o.alive_sent[k] = 1; n_alive_top++; }
        alive_frames(to, recs);
    }
    void alive_again(const std::string & to, Obs & o) {   // round 722 (5c.14 (2)): at its renewal, each ALIVE sent once and still listed, once more
        if (!c_.top_alive || !h_.alive_of) return; std::vector<std::string> recs;
        for (auto a = o.alive_sent.begin(); a != o.alive_sent.end();) { if (a->second != 1) { ++a; continue; } const std::string r = h_.alive_of(a->first);
            if (r.empty()) { a = o.alive_sent.erase(a); continue; } recs.push_back(r); a->second = 2; n_alive_again++; ++a; }
        alive_frames(to, recs);
    }
    void beat(const std::string & to, Obs & o, int s) { std::string m; head(m, s, o.keys[s]); m.push_back('\0'); h_.out(to, F_TOP, m); n_beats++; }
    void refuse(const std::string & to, uint16_t secs = 0) { std::string m(1, (char) SALT_REFUSED); dirmeet::put_le(m, secs, 2); m.append(2 + 16, '\0'); m.push_back('\0'); h_.out(to, F_TOP, m); n_refused++; }   // (round 526: `members` the seconds to room, 0 unknown)
};

// a SAMPLE's answer (the member's): for each target, the ids of the 2 cards nearest by XOR (an id of 40 zero bytes when fewer)
inline std::string sample_reply(const std::vector<std::string> & targets, const std::vector<std::pair<std::string, std::string>> & k32_id) {
    std::string m(1, (char) targets.size());
    for (auto & tg : targets) {
        std::vector<std::pair<std::string, std::string>> v = k32_id;
        std::sort(v.begin(), v.end(), [&](const std::pair<std::string, std::string> & a, const std::pair<std::string, std::string> & b) { if (a.first == b.first) return a.second < b.second; return dirmeet::xor_closer(tg, a.first, b.first); });
        for (int i = 0; i < 2; i++) m += i < (int) v.size() ? v[(size_t) i].second : std::string(ID_B, '\0');
    }
    return m;
}

// ---------------------------------------------------------------- round 986c: the member's near list (directory-spec 5c.23 (2), rule (6), DIR-I147)
// A member core keeps the keys of its swarm nearest it by its own measured trip: its sample (the TOP its own store gives its own
// key, the host's each 10 s) and the keys its exchange's NEARAs name (each 10 minutes, NEARQ to 4 of its 8 nearest), measured by
// its own MPINGs (16 new a 10 minutes). It answers a NEARQ from its list as it stands, 2 answers a second over every asker
class Near {
public:
    struct Hooks {
        std::function<void(const std::string &, uint8_t, const std::string &)> out;
        std::function<bool(const std::string &)> held;                 // a fresh card of that key in its store
        std::function<std::string(const std::string &)> id_of;         // the held card's id (key | sequence), "" none
        std::function<std::string(const std::string &)> net_of;
        std::function<bool(const std::string &)> young, gone;          // gone: held SUSPECT, DEAD or LEFT (unset: none)
        std::function<std::string(const std::string &)> ku;
        std::function<void(const std::string &, const std::string &)> fetch;   // GRAFT that id from that key (5b)
    };
    uint64_t n_q_in = 0, n_a_out = 0, n_busy_out = 0, n_drop = 0, n_q_out = 0, n_a_in = 0, n_named = 0, n_meas = 0;
    std::vector<std::string> lie;   // a NAMED TEST SWITCH (5c.23's HN2; dir-emu's near liar): when set, every NEARA names these keys (their ids by id_of) and nothing else
    void setup(const ViewConf & c, const Hooks & h, const std::string & me, dirmeet::Drbg * rng) { c_ = c; h_ = h; me_ = me; rng_ = rng; }
    void start(double t) { if (t0_ < 0) { t0_ = t; t_ex_ = t + c_.near_first_s; } }
    void sample(const std::vector<std::string> & P) { sample_ = P; }
    std::vector<std::string> list(double t) const {   // DIR-I147: measured by itself within near_age_s, its card fresh, nearest first, 2 a network, 1 young a network, near_n
        struct E { double r; std::string k; }; std::vector<E> v;
        for (auto & kv : m_) { const M & m = kv.second; if (kv.first == me_ || m.rtt < 0 || m.rtt >= 1e8 || t - m.t_done > c_.near_age_s) continue;
            if (!h_.held(kv.first) || (h_.gone && h_.gone(kv.first))) continue; v.push_back({ m.rtt, kv.first }); }
        std::sort(v.begin(), v.end(), [](const E & a, const E & b) { if (a.r != b.r) return a.r < b.r; return a.k < b.k; });
        std::vector<std::string> out; std::map<std::string, int> per, yper;
        for (auto & e : v) { if ((int) out.size() >= c_.near_n) break; const std::string net = h_.net_of(e.k); const bool y = h_.young && h_.young(e.k);
            if (!net.empty()) { if (per[net] >= c_.near_net) continue; if (y && yper[net] >= c_.near_young) continue; per[net]++; if (y) yper[net]++; } out.push_back(e.k); }
        return out;
    }
    void nearq(double t, const std::string & from, const std::string & b) {   // a NEARQ: answered from the list as it stands
        if (b.size() != 1 || (uint8_t) b[0] == 0 || (uint8_t) b[0] > 16) { n_drop++; return; }
        n_q_in++; while (!ans_.empty() && t - ans_.front() >= 1.0) ans_.pop_front();
        std::string m;
        if ((int) ans_.size() >= c_.nearq_a_s) { m.push_back('\0'); n_busy_out++; }   // busy: NEARA n 0
        else { ans_.push_back(t); const size_t want = (uint8_t) b[0]; std::vector<std::string> ids;
            for (auto & k : lie.empty() ? list(t) : lie) { if (ids.size() >= want) break; if (k == from) continue; const std::string id = h_.id_of(k); if (id.size() == ID_B) ids.push_back(id); }
            m.push_back((char) ids.size()); for (auto & id : ids) m += id; }
        h_.out(from, F_NEARA, m); n_a_out++;
    }
    void neara(double t, const std::string & from, const std::string & b) {   // its exchange's answer: only from a key it asked in the last 10 s, once
        auto a = asked_.find(from); const size_t n = b.empty() ? 0 : (uint8_t) b[0];
        if (a == asked_.end() || t - a->second > c_.near_wait_s || b.empty() || n > 16 || b.size() != 1 + ID_B * n) { n_drop++; return; }
        asked_.erase(a); n_a_in++;
        for (size_t i = 0; i < n; i++) { const std::string id = b.substr(1 + ID_B * i, ID_B); const std::string k = h_.ku(id.substr(0, 32));
            if (k == me_ || m_.count(k) || named_.count(k) || (int) named_.size() >= c_.named_max) continue;
            named_[k] = t; n_named++; if (!h_.held(k) && h_.fetch) h_.fetch(from, id); }
    }
    bool pong(double t, const std::string & from, const std::string & b) {   // true: an answer to one of its own measures (taken)
        auto it = m_.find(from); if (it == m_.end() || !it->second.running || b.size() != 8 || b != it->second.nonce) return false;
        M & m = it->second; if (m.sent > 1) m.got.push_back(t - m.t_sent);
        if ((int) m.got.size() >= c_.pings - 1) { end(t, m); return true; }
        ping(t, from, m); return true;
    }
    void tick(double t) {
        if (t0_ < 0) return;
        for (auto it = m_.begin(); it != m_.end();) { if (h_.gone && h_.gone(it->first)) it = m_.erase(it); else ++it; }   // DEAD or LEFT: out at once
        for (auto it = named_.begin(); it != named_.end();) { if (!h_.held(it->first) && t - it->second > c_.near_wait_s) it = named_.erase(it); else ++it; }   // its card never came
        for (auto it = asked_.begin(); it != asked_.end();) { if (t - it->second > c_.near_wait_s) it = asked_.erase(it); else ++it; }
        for (auto & kv : m_) { M & m = kv.second; if (!m.running || t - m.t_sent < c_.ping_wait_s) continue; if (m.sent >= c_.pings + 2) { if (m.got.empty()) { m.got.push_back(1e9); } end(t, m); continue; } ping(t, kv.first, m); }
        while (!new_.empty() && t - new_.front() >= c_.near_every_s) new_.pop_front();
        std::vector<std::string> c = sample_; for (auto & kv : named_) if (h_.held(kv.first)) c.push_back(kv.first);
        int sec = 0; for (auto & x : new_) if (t - x < 1.0) sec++;
        for (auto & k : c) { if ((int) new_.size() >= c_.near_meas_cap || sec >= c_.meas_new_a_s) break; if (k == me_ || (h_.gone && h_.gone(k))) continue;
            M & m = m_[k]; if (m.running || t - m.t_done < c_.near_age_s) continue;
            m.running = true; m.sent = 0; m.got.clear(); new_.push_back(t); sec++; named_.erase(k); ping(t, k, m); }
        if (t >= t_ex_) { t_ex_ = t + c_.near_every_s; exchange(t); }
    }
    double rtt(const std::string & k) const { auto it = m_.find(k); return it == m_.end() ? -1.0 : it->second.rtt; }
private:
    struct M { double rtt = -1, t_done = -1e18, t_sent = 0; int sent = 0; bool running = false; std::string nonce; std::vector<double> got; };
    ViewConf c_; Hooks h_; std::string me_; dirmeet::Drbg * rng_ = nullptr; double t0_ = -1, t_ex_ = 0;
    std::map<std::string, M> m_; std::map<std::string, double> named_, asked_; std::deque<double> new_, ans_; std::vector<std::string> sample_;
    void ping(double t, const std::string & k, M & m) { m.nonce = rng_->bytes(8); m.t_sent = t; m.sent++; h_.out(k, F_MPING, m.nonce); }
    void end(double t, M & m) { std::vector<double> g = m.got; std::sort(g.begin(), g.end()); m.rtt = g[g.size() / 2]; m.t_done = t; m.running = false; n_meas++; }
    void exchange(double t) {   // NEARQ to near_ask of its near_pool nearest, one a network first, drawn at random
        std::vector<std::string> pool = list(t); if ((int) pool.size() > c_.near_pool) pool.resize((size_t) c_.near_pool);
        for (size_t i = pool.size(); i > 1; i--) std::swap(pool[i - 1], pool[(size_t) rng_->below(i)]);
        std::vector<std::string> to; std::set<std::string> nets;
        for (auto & k : pool) { if ((int) to.size() >= c_.near_ask) break; if (nets.insert(h_.net_of(k)).second) to.push_back(k); }
        for (auto & k : pool) { if ((int) to.size() >= c_.near_ask) break; if (std::find(to.begin(), to.end(), k) == to.end()) to.push_back(k); }
        for (auto & k : to) { h_.out(k, F_NEARQ, std::string(1, (char) 16)); asked_[k] = t; n_q_out++; }
    }
};

// ---------------------------------------------------------------- the head's side
inline bool kept_rank_selftest(std::string & why);   // round 907 (5c.18): the selftest RK, below (a friend of the Observer)
inline bool recover_selftest(std::string & why);   // round 922 (5c.19): the selftest RB, below (a friend of the Observer)
inline bool rb4_selftest(std::string & why);   // round 977 (5c.19's B4): RB's (K) to (O), below (a friend of the Observer)
inline bool renew_due(double t, double t_obs, double renew_s) { return t - t_obs >= renew_s; }   // round 539 (5c.13): a source's renewal due (pure)
class Observer {
public:
    friend bool kept_rank_selftest(std::string & why);   // round 907 (5c.18 (D)): one call through the working's own path
    friend bool recover_selftest(std::string & why);   // round 922 (5c.19 (H), (I)): a draw's candidates read, a mark set
    friend bool rb4_selftest(std::string & why);   // round 977 (5c.19's B4, (N)): a draw's candidates read
    struct Hooks {
        std::function<void(const std::string &, uint8_t, const std::string &)> out;
        std::function<std::vector<std::string>()> entries;          // its entries' keys (5.1; the emulator's given contacts too)
        std::function<std::vector<std::string>()> known;            // the devices it knows (a link partner, a cache hint): the cache's source
        std::function<bool(const std::string &, uint64_t)> held;    // a fresh card of that key with at least that sequence in its store
        std::function<std::string(const std::string &)> net_of;     // a key's network (NET once dialled, else its card's)
        std::function<bool(const std::string &)> young;
        std::function<double(const std::string &)> issued;          // its card's issue time (the host's t), -1 none
        std::function<double(const std::string &)> since;           // v9.5q (directory-spec 5c.3): since when it holds a card of that key (the host's t), -1 none; unset: `issued`
        std::function<void(const std::string &, const std::string &)> fetch;   // GRAFT that id from that key (5b)
        std::function<std::vector<std::string>()> store;            // the keys of its store (pruned to what it uses)
        std::function<void(double, const std::string &)> drop;      // a key's card out of the store (not ranked, not a source, not drawn)
        std::function<std::string(const std::string &)> kw, ku, k32;
        std::function<double()> unix_now;
        std::function<void(double, const std::string &)> note;     // said once in the log
        std::function<double(const std::string &)> weight;          // 03.3 (directory-spec 3a.3): its own weight of a key (unset: 1); after its own measure
        std::function<bool(const std::string &)> room;              // v9.5o (directory-spec 5c.2): the card it holds of that key has room (unset: every card)
        std::function<bool(const std::string &)> last;              // v9.5o (5c.2): a key it saw DEAD twice in the last hour (12.5: last in a TOP; unset: none)
        std::function<void(const std::string &, const std::string &)> ask;   // v9.5x (5c.8): GRAFT that id from that key, held or not (a source's proof that it gives what it lists)
        std::function<double(const std::string &)> step;            // round 438 (directory-spec 10.14): the block layer's step time of that key for this block, ms (< 0 or unset: none)
        std::function<bool(const std::string &)> held_gone;         // round 922 (5c.19 B3): its member table holds that key SUSPECT, DEAD or LEFT (unset: none)
    };
    // round 922 (directory-spec 5c.19): B2's redraws and control MPINGs, B1's lists kept and those ended by keep_s, B3's candidates passed
    // over, takes whose every candidate B3 passed over (5c's choice taken), takes B3 changed, keys marked unanswered; and (read only) the
    // SAMPLEs and OBSERVEs sent (5c.19's price, against the baseline's)
    uint64_t n_b2 = 0, n_b2_ctl = 0, n_b1_kept = 0, n_b1_aged = 0, n_b3_skip = 0, n_b3_all = 0, n_b3_moved = 0, n_unans = 0, n_samples = 0, n_observes = 0;
    double last_b2() const { return t_b2_; }
    uint64_t n_b4 = 0, n_b4_obs = 0, n_b4_old = 0, n_b4_skip = 0;   // round 977 (5c.19's B4): slots emptied by B4, its OBSERVEs, replacements whose spares were older than spare_s, spares B3 passed over at a replacement
    // round 922: NAMED TEST READS for RB4's DIR-I111 oracle (nothing of the head changes): B3's last choice with `rb3` (when, its
    // candidates, the slot's own source, those it kept, 5c's choice, the one returned, whether it fell back), and a hook told of every
    // take before it is made (unset: nothing)
    struct B3Read { double t = -1; std::vector<std::string> cands, kept; std::string own, plain, best; bool fell = false; };
    B3Read b3_last; std::function<void(double, int, const std::string &)> test_took;
    // round 922 (5c.19 B2 point 2): an authenticated datagram the device took from key k (the host gives each one, of any layer). A
    // present slot's own frames are its word, never heard. It feeds B2's hearing run and ends k's B3 mark
    void heard(double t, const std::string & k) {
        if (!(c_.rb2 || c_.rb3) || !on_ || own_ || k.empty() || slot_of(k) >= 0) return;
        if (t - t_hlast_ > c_.hear_gap_s) t_hrun0_ = t;   // a new hearing run
        t_hlast_ = t; heard_at_[k] = t; if ((int) heard_at_.size() > c_.heard_max) drop_oldest(heard_at_);
        if (c_.rb3) unans_.erase(k);
    }
    void turn_slot(double t, int i) {   // round 922: a NAMED TEST SWITCH (5c.19's RB1): slot i turned now, as 5c's 10-minute turn turns it (no draw running; not the cache's kept source)
        t_now_ = t; if (!on_ || own_ || i < 0 || i > 2 || draw_.t0 >= 0 || src_[i].key.empty() || src_[i].kept) return;
        n_turns++; src_[i].turn = true; start_draw(t, i);
    }
    struct KeptRead { int slot = -1, salt = -1; double t_leave = 0; std::vector<std::string> keys; };
    std::vector<KeptRead> kept_read() const {   // round 922 (READS for 5c.19's oracles): B1's kept lists, by slot and salt
        std::vector<KeptRead> v; for (int i = 0; i < 3; i++) for (auto & L : kept_[i]) { KeptRead r; r.slot = i; r.salt = L.first; r.t_leave = L.second.t_leave; for (auto & id : L.second.ids) r.keys.push_back(h_.ku(id.substr(0, 32))); v.push_back(r); }
        return v; }
    std::map<int, std::vector<std::string>> lists_read(int slot) const {   // slot's present lists' keys, by salt
        std::map<int, std::vector<std::string>> m; if (slot < 0 || slot > 2) return m; for (auto & L : src_[slot].lists) if (!L.second.empty()) for (auto & id : L.second) m[L.first].push_back(h_.ku(id.substr(0, 32))); return m; }
    std::vector<std::string> old_read() const { std::vector<std::string> v; for (auto & L : old_) for (auto & id : L.second) v.push_back(h_.ku(id.substr(0, 32))); return v; }   // 5c.4's kept lists' keys
    bool unanswered(double t, const std::string & k) const { auto u = unans_.find(k); return u != unans_.end() && t - u->second < c_.unans_s; }
    uint64_t n_unheard = 0, n_reheard = 0, n_uh_doubt = 0, n_uh_ctl = 0, n_uh_late = 0;   // (round 827, 5c.15 (1b): n_uh_late, the late answers taken)   // round 817 (5c.15): keys aged out of P, heard again, second silences with no other key answering, control measures
    size_t unheard_now() const { return unheard_.size(); }
    uint64_t n_draws = 0, n_refused = 0, n_silent = 0, n_hiding = 0, n_turns = 0, n_gone = 0, n_disagree = 0, n_measured = 0;
    uint64_t n_paced = 0;   // round 526 (5c.12): slots left empty after a third refusal in a row
    double busy_until(const std::string & k) const { auto it = busy_.find(k); return it == busy_.end() ? -1.0 : it->second; }   // (round 526: a refusing member's hint; for the tests)
    double slot_wait(int i) const { return i >= 0 && i < 3 ? pace_[i].wait : -1.0; }
    uint64_t n_dis_redraw = 0;   // v9.5r (5c.4): draws finished again over a late answer that disagreed
    uint64_t n_no_give = 0, n_asks = 0;   // v9.5x (5c.8): sources replaced because they gave no card they listed; the asks sent
    // v9.5x (directory-spec 5c.8): a source named a card we asked of it (its GOSSIP of that key at that sequence or a newer one)
    void gave(double t, const std::string & from, const std::string & id) {
        const int i = slot_of(from); if (i < 0 || id.size() != ID_B) return; Src & s = src_[i]; const uint64_t sq = dirmeet::get_le((const uint8_t *) id.data() + 32, 8);
        for (auto it = s.asks.begin(); it != s.asks.end(); ++it) if (it->second.compare(0, 32, id, 0, 32) == 0 && sq >= dirmeet::get_le((const uint8_t *) it->second.data() + 32, 8)) { s.asks.erase(it); s.t_gave = t; return; }
    }
    void setup(const ViewConf & c, const Hooks & h, const std::string & me, dirmeet::Drbg * rng) { c_ = c; h_ = h; me_ = me; rng_ = rng; }
    bool on() const { return on_; }
    void start(double t) { if (on_) return; on_ = true; t_turn_ = t + c_.redraw_s; t_retry_ = t; }
    void stop() { for (auto & s : src_) if (!s.key.empty()) h_.out(s.key, F_UNOBSERVE, std::string()); for (auto & s : src_) s = Src(); old_.clear(); on_ = false; draw_ = Draw(); ver_++; answered_ = false; last_ = Draw(); prev_ = Draw(); repick_at_ = -1; own_ = false; own_p_.clear();
        for (auto & K : kept_) K.clear(); unans_.clear(); heard_at_.clear(); t_hrun0_ = t_hlast_ = t_b2_ = t_ctl_ = -1e18; spare_t_.clear();   // (round 922: 5c.19's state; round 977: B4's)
        named_.clear(); kview_.clear(); rq_.clear(); ra_.clear(); replaced_.clear(); pool_rest_.clear(); wsent_.clear(); wround_ = 0; t_walk_ = t_first_meas_ = -1; hour2_ = 0; }   // (round 986c, 5c.23: the walk's state; the strikes and the asked times stay)
    // v9.5z (directory-spec 5c.9, DIR-I60): a held and wanted block's head view, from its member core. The host gives, each second,
    // the ranked set (the union over the three salts of the TOP its own store gives its own target: what an honest source holding
    // that store lists for this key; its own card left out) and its store's counts (the claim). Nothing is drawn, no source
    // observed, no hiding counted, nothing pruned (the store is the member's); the measure (MPING) and the view are a head's
    void own_ranked(double t, const std::vector<std::string> & P, int members, int room) {
        t_now_ = t; if (!own_) { stop(); own_ = true; on_ = true; }
        own_cm_ = members; own_cr_ = room; if (P == own_p_) return;
        own_p_ = P; ver_++; const std::set<std::string> in(P.begin(), P.end());
        for (auto it = meas_.begin(); it != meas_.end();) { if (!in.count(it->first) && !it->second.running) { uh_forget(it->first); it = meas_.erase(it); } else ++it; }   // (the measures of keys out of the set, as prune's)
    }
    void own_off() { if (!own_) return; own_ = false; own_p_.clear(); on_ = false; ver_++; }
    bool own() const { return own_; }
    std::vector<std::string> sources() const { std::vector<std::string> v; for (auto & s : src_) v.push_back(s.key); return v; }
    int n_answered() const { int n = 0; for (auto & s : src_) if (!s.key.empty() && s.cm >= 0) n++; return n; }   // (round 535: the slots whose source answered with a TOP; a count only)
    int redrawn(int slot) const { return slot >= 0 && slot < 3 ? src_[slot].redrawn : 0; }
    bool kept(int slot) const { return slot >= 0 && slot < 3 && src_[slot].kept; }
    void set_sources(double t, const std::vector<std::string> & keys) {   // a test switch (named): the three sources given (D-04, D-05)
        start(t); for (int i = 0; i < 3 && i < (int) keys.size(); i++) take_source(t, i, keys[(size_t) i], false);
    }
    void key_gone(double t, const std::string & k) { for (int i = 0; i < 3; i++) if (src_[i].key == k) { n_gone++; replace(t, i, "its DEAD or LEAVE"); } }
    std::vector<std::string> ranked() const {   // round 817 (5c.15, DIR-I104): P without the unheard keys; round 907 (5c.18, DIR-I108): a READ, it keeps nothing (the working's own: ranked_k())
        if (unheard_.empty()) return ranked_all();
        std::vector<std::string> v; for (auto & k : ranked_all()) if (!unheard_.count(k)) v.push_back(k); return v;
    }
    std::vector<std::string> ranked_all() const {   // P: every key of a TOP list it holds (a replaced source's until replaced) whose card it holds fresh; round 907 (5c.18 rule 2, DIR-I108): a READ: the kept set while it is valid, else P computed now and NOT kept (the working's own: ranked_all_k())
        if (own_) { std::vector<std::string> v; for (auto & k : own_p_) if (h_.held(k, 0)) v.push_back(k); return v; }   // v9.5z (5c.9): the host's set, its cards held fresh
        if (kept_ok()) return rk_;
        return ranked_now();
    }
    std::vector<std::string> view(int n = -1) const {   // the 32 best of P by its own measured trip (unmeasured last; 03.3: then its own weight, then XOR to its own key), 2 a network, 1 young a network
        if (n < 0) n = c_.view_n;
        if (c_.two_halves && !own_) return view_split(n, nullptr);   // round 986c (5c.23 (1)): A and B; off: the code below, v9.8zg's
        std::vector<std::string> P = ranked(); const std::string me32 = h_.k32(me_);
        struct E { double r, w; std::string x, k; };
        std::vector<E> v;
        std::vector<double> sts; if (h_.step) for (auto & k : P) sts.push_back(h_.step(k));   // round 438 (10.14): the block's step times, the median for a key with none
        const double med = step_median(sts);
        for (size_t pi = 0; pi < P.size(); pi++) { const std::string & k = P[pi]; auto m = meas_.find(k); const double r = order_key(m != meas_.end() && m->second.rtt >= 0 ? m->second.rtt : -1.0, h_.step ? sts[pi] : -1.0, med); std::string x = h_.k32(k); for (size_t i = 0; i < x.size() && i < me32.size(); i++) x[i] = (char) (x[i] ^ me32[i]); v.push_back({ r, h_.weight ? h_.weight(k) : 1.0, x, k }); }
        std::sort(v.begin(), v.end(), [](const E & a, const E & b) { if (a.r != b.r) return a.r < b.r; if (a.w != b.w) return a.w > b.w; if (a.x != b.x) return a.x < b.x; return a.k < b.k; });
        std::vector<std::string> out; std::map<std::string, int> per, yper;
        for (auto & e : v) { if ((int) out.size() >= n) break; const std::string net = h_.net_of(e.k); const bool y = h_.young(e.k);
            if (!net.empty()) { if (per[net] >= c_.view_net) continue; if (y && yper[net] >= c_.view_young) continue; per[net]++; if (y) yper[net]++; } out.push_back(e.k); }
        return out;
    }
    double rtt(const std::string & k) const { auto m = meas_.find(k); return m == meas_.end() ? -1 : m->second.rtt; }
    double measured_at(const std::string & k) const { auto m = meas_.find(k); return m == meas_.end() ? -1e18 : m->second.t_done; }   // 03.9: its last measure's end
    void claims(std::vector<int> & members, std::vector<int> & room) const { members.clear(); room.clear(); if (own_) { members.push_back(own_cm_); room.push_back(own_cr_); return; } for (auto & s : src_) if (!s.key.empty() && s.cm >= 0) { members.push_back(s.cm); room.push_back(s.cr); } }   // 03.9 (12.1)
    bool answered() const { if (answered_ || own_) return true; for (auto & s : src_) if (!s.key.empty() && s.cm >= 0) return true; return false; }   // 03.9: a source has answered (the block is measured; v9.5r, 12.10: once, since the start: its sources all gone, it stays measured)
    void frame(double t, const std::string & from, uint8_t type, const std::string & b) {
        t_now_ = t; if (own_ && type != F_MPONG) return;   // v9.5z (5c.9): its own mode takes its measures' answers only
        if (type == F_NEARA) { if (c_.two_halves) neara_in(t, from, b); return; }   // round 986c (5c.23 (3)): the walk's answers
        if (type == F_SAMPLE_REPLY) { sample_in(t, from, b); return; }
        if (type == F_MPONG) { pong(t, from, b); return; }
        if (type != F_TOP || b.size() < 22) return;
        const int salt = (uint8_t) b[0]; const size_t n = (uint8_t) b[21]; if (b.size() != 22 + ID_B * n || n > (size_t) c_.top_n) return;
        int i = slot_of(from);
        if (i < 0) { h_.out(from, F_UNOBSERVE, std::string()); return; }   // a TOP from no source of ours: unobserved
        Src & s = src_[i];
        if (salt == SALT_REFUSED) { n_refused++;
            if (c_.pace) { const double hint = (double) dirmeet::get_le((const uint8_t *) b.data() + 1, 2); if (hint > 0) busy_[from] = t + std::min(c_.hint_max_s, hint); }   // round 526 (5c.12 (2)): not asked again before it
            replace(t, i, "it is full", true); return; }
        if (salt > 2) return;
        pace_[i] = Pace();   // round 526 (5c.12 (1)): the slot's source answered: its tries and its empty draws end
        s.t_last = t; s.cm = (int) dirmeet::get_le((const uint8_t *) b.data() + 1, 2); s.cr = (int) dirmeet::get_le((const uint8_t *) b.data() + 3, 2); answered_ = true;   // 03.9: its claimed counts (a claim: the median of three decides, 12.1)
        if (n == 0) {   // a heartbeat: the full TOP asked again when its hash differs (at most once in 10 s)
            std::vector<std::string> k32; for (auto & id : s.lists[salt]) k32.push_back(id.substr(0, 32));
            if (b.compare(5, 16, keys_hash(k32)) != 0 && t - s.t_reask > 10) { s.t_reask = t; observe(i); }
            return;
        }
        std::vector<std::string> ids; for (size_t j = 0; j < n; j++) ids.push_back(b.substr(22 + ID_B * j, ID_B));
        s.lists[salt] = ids; old_.erase(salt); ver_++;
        if (c_.rb1) kept_[i].erase(salt);   // round 922 (5c.19 B1 rule 2 (a)): its slot's kept list of that salt ends at its new source's first TOP of it
        for (auto & id : ids) { const std::string k = h_.ku(id.substr(0, 32)); if (!h_.held(k, dirmeet::get_le((const uint8_t *) id.data() + 32, 8))) h_.fetch(from, id); }
    }
    void tick(double t) {
        t_now_ = t; if (!on_) return;
        if (own_) { measures(t); return; }   // v9.5z (5c.9): the measure only (no draw, no source, no hiding count, no prune)
        bool any_empty = false; for (int q = 0; q < 3; q++) if (src_[q].key.empty() && t >= pace_[q].wait) any_empty = true;   // (round 526, 5c.12: a paced slot waits)
        if (draw_.t0 < 0 && any_empty && t >= t_retry_) { std::vector<std::string> to = draw_to(); if (!to.empty()) { int sl = -1, nempty = 0; for (int i = 0; i < 3; i++) if (src_[i].key.empty() && t >= pace_[i].wait) { nempty++; sl = i; } start_draw(t, nempty == 3 ? -1 : sl); } else t_retry_ = t + 1; }
        if (draw_.t0 >= 0 && (t - draw_.t0 >= c_.draw_wait_s || draw_ready())) finish_draw(t);
        if (repick_at_ >= 0 && t >= repick_at_ && draw_.t0 < 0) { repick_at_ = -1; const Draw * d = last_.id == repick_id_ ? &last_ : prev_.id == repick_id_ ? &prev_ : nullptr;   // v9.5r (5c.4): a late answer that disagreed: its draw finished again over every answer (its cards fetched meanwhile)
            if (d) { n_dis_redraw++; if (d->slot < 0) { for (int i = 0; i < 3 && i < (int) d->targets.size(); i++) if (!src_[i].kept) repick(t, *d, i, i); } else if (d->slot < 3 && !src_[d->slot].kept) repick(t, *d, d->slot, 0); } }   // v9.5s (5c.5): the draw the answer was read against; a slot's draw: its target 0 for its slot alone
        for (int i = 0; i < 3; i++) { Src & s = src_[i]; if (s.key.empty()) continue;
            if (t - s.t_last > c_.silent_s) { n_silent++; mark_unans(t, s.key); replace(t, i, "silent 30 s"); continue; }   // D-04: 3 missed heartbeats; (round 922, 5c.19 B3: its key marked unanswered)
            if (renew_due(t, s.t_obs, c_.renew_s)) { observe(i); s.t_obs = t; } }   // round 539 (5c.13, DIR-I84): the renewal's time kept (03.8-v9.7i sent one at every tick past 60 s)
        if (c_.rb1) b1_age(t);   // round 922 (5c.19 B1 rule 2 (b))
        if (c_.rb2 || c_.rb3) rb_tick(t);   // round 922 (5c.19 B2, B3)
        if (c_.rb4) b4_tick(t);   // round 977 (5c.19's B4)
        if (t >= t_turn_ && draw_.t0 < 0) { t_turn_ = t + c_.redraw_s;   // one source in turn every 10 minutes (C1 c); the cache's kept while it answers
            for (int k = 0; k < 3; k++) { const int i = (turn_ + k) % 3; if (!src_[i].key.empty() && !src_[i].kept) { turn_ = i + 1; n_turns++; src_[i].turn = true; start_draw(t, i); break; } } }
        if (t >= t_hide_) { t_hide_ = t + c_.hide_every_s; hiding(t); gives(t); }   // (v9.5x, 5c.8: gives)
        measures(t);
        if (c_.two_halves) nh_tick(t);   // round 986c (5c.23): the kept view, the named keys, the walk, WATCH
        if (t >= t_prune_) { t_prune_ = t + c_.prune_s; prune(t); }
    }
    // ---- round 986c (directory-spec 5c.23 as built): counts and reads (nothing of the head changes by a read)
    uint64_t n_walks = 0, n_nh_q = 0, n_nh_a = 0, n_nh_busy = 0, n_nh_drop = 0, n_nh_named = 0, n_nh_over = 0, n_nh_strikes = 0, n_watch_sent = 0, n_kept = 0, n_kept_out = 0, n_busy_in = 0;
    std::vector<std::string> b_keys(int n = -1) const { std::vector<std::string> b; if (!c_.two_halves || own_) return b; (void) view_split(n < 0 ? c_.view_n : n, &b); return b; }   // the view's keys from B
    std::vector<std::string> kept_keys() const { std::vector<std::string> v; for (auto & kv : kview_) v.push_back(kv.first); return v; }
    std::vector<std::string> named_keys() const { std::vector<std::string> v; for (auto & kv : named_) v.push_back(kv.first); return v; }
    bool struck(double t, const std::string & k) const { auto it = strikes_.find(k); if (it == strikes_.end()) return false; int n = 0; for (double x : it->second) if (t - x < c_.strike_s) n++; return n >= c_.strike_n; }
    int walk_round() const { return wround_; }
    double walk_next() const { return t_walk_; }
private:
    // ---- round 986c (directory-spec 5c.23 (3)-(5)): the walk, the named keys, the kept view, WATCH (only with two_halves)
    struct Named { std::string by; double t = 0, t_last = 0; int round = 0; bool measured = false; };
    struct KeptV { double t = 0, t_done = -1e18; int lost = 0; };
    std::map<std::string, Named> named_; std::map<std::string, KeptV> kview_; std::map<std::string, double> asked_at_, rq_; std::set<std::string> ra_, replaced_;
    std::map<std::string, std::deque<double>> strikes_; std::vector<std::string> pool_rest_;
    std::map<std::string, std::pair<double, std::vector<std::string>>> wsent_;
    int wround_ = 0, rnamed_ = 0; double t_round_ = -1, t_walk_ = -1, t_first_meas_ = -1; uint32_t hour2_ = 0;
    bool gone2(const std::string & k) const { return h_.held_gone && h_.held_gone(k); }
    void strike(double t, const std::string & k) { if (k.empty()) return; auto & d = strikes_[k]; d.push_back(t); while (!d.empty() && t - d.front() >= c_.strike_s) d.pop_front(); n_nh_strikes++; }
    // rule (1): A (P and the kept keys) and B (the named keys measured, not in A); DIR-I30's caps over both; a = n/2 of A, b = n - a of B,
    // then A's next until n (never a hole); `bout` gets the B keys taken
    std::vector<std::string> view_split(int n, std::vector<std::string> * bout) const {
        const std::vector<std::string> P = ranked(); std::set<std::string> As(P.begin(), P.end());
        for (auto & kv : kview_) if (h_.held(kv.first, 0) && !gone2(kv.first) && !unheard_.count(kv.first)) As.insert(kv.first);
        std::vector<std::string> Bk;
        for (auto & kv : named_) { const std::string & k = kv.first; if (As.count(k) || k == me_ || !h_.held(k, 0) || gone2(k) || unheard_.count(k)) continue;
            auto m = meas_.find(k); if (m == meas_.end() || m->second.rtt < 0 || m->second.rtt >= 1e8) continue; Bk.push_back(k); }
        const std::vector<std::string> Ak(As.begin(), As.end()); const std::string me32 = h_.k32(me_);
        std::vector<double> sts; if (h_.step) { for (auto & k : Ak) sts.push_back(h_.step(k)); for (auto & k : Bk) sts.push_back(h_.step(k)); }
        const double med = step_median(sts);
        struct E { double r, w; std::string x, k; };
        auto mk = [&](const std::vector<std::string> & K) { std::vector<E> v;
            for (auto & k : K) { auto m = meas_.find(k); const double r = order_key(m != meas_.end() && m->second.rtt >= 0 ? m->second.rtt : -1.0, h_.step ? h_.step(k) : -1.0, med);
                std::string x = h_.k32(k); for (size_t i = 0; i < x.size() && i < me32.size(); i++) x[i] = (char) (x[i] ^ me32[i]); v.push_back({ r, h_.weight ? h_.weight(k) : 1.0, x, k }); }
            std::sort(v.begin(), v.end(), [](const E & a, const E & b) { if (a.r != b.r) return a.r < b.r; if (a.w != b.w) return a.w > b.w; if (a.x != b.x) return a.x < b.x; return a.k < b.k; });
            return v; };
        const std::vector<E> A = mk(Ak), B = mk(Bk);
        std::map<std::string, int> per, yper; std::set<std::string> took; std::vector<E> out;
        auto take = [&](const std::vector<E> & L, int limit) { int got = 0;
            for (auto & e : L) { if (got >= limit || (int) out.size() >= n) break; if (took.count(e.k)) continue; const std::string net = h_.net_of(e.k); const bool y = h_.young(e.k);
                if (!net.empty()) { if (per[net] >= c_.view_net) continue; if (y && yper[net] >= c_.view_young) continue; per[net]++; if (y) yper[net]++; }
                took.insert(e.k); out.push_back(e); got++; }
            return got; };
        const int a = n / 2, b = n - a;
        take(A, a); const size_t a1 = out.size(); take(B, b); if (bout) for (size_t i = a1; i < out.size(); i++) bout->push_back(out[i].k);
        take(A, n);
        std::sort(out.begin(), out.end(), [](const E & x, const E & y) { if (x.r != y.r) return x.r < y.r; if (x.w != y.w) return x.w > y.w; if (x.x != y.x) return x.x < y.x; return x.k < y.k; });
        std::vector<std::string> v; for (auto & e : out) v.push_back(e.k); return v;
    }
    std::vector<std::string> nh_extra() const {   // the keys measured beside P's: the kept and the named whose card is held, not in P
        const std::vector<std::string> P = ranked_all_k(); const std::set<std::string> in(P.begin(), P.end()); std::vector<std::string> v;
        for (auto & kv : kview_) if (!in.count(kv.first) && h_.held(kv.first, 0)) v.push_back(kv.first);
        for (auto & kv : named_) if (!in.count(kv.first) && !kview_.count(kv.first) && kv.first != me_ && h_.held(kv.first, 0)) v.push_back(kv.first);
        return v;
    }
    void nh_tick(double t) {
        if (own_) return;   // (5c.9's own mode: no walk, no kept view, no WATCH; named)
        if (t_first_meas_ < 0) for (auto & kv : meas_) if (!kv.second.running && kv.second.rtt >= 0 && kv.second.rtt < 1e8) { t_first_meas_ = t; t_walk_ = t + c_.walk_first_s; break; }
        const uint32_t hr = (uint32_t) (h_.unix_now() / 3600.0);   // rule (4): at the hour's first tick, the view then kept
        if (hour2_ != 0 && hr != hour2_) for (auto & k : view()) if (!kview_.count(k)) { KeptV kv; kv.t = t; kv.t_done = measured_at(k); kview_[k] = kv; n_kept++; }
        hour2_ = hr;
        for (auto it = kview_.begin(); it != kview_.end();) { const std::string & k = it->first; KeptV & kv = it->second; bool out = gone2(k) || !h_.held(k, 0) || t - kv.t >= c_.kept_s;   // DIR-I160
            auto m = meas_.find(k);
            if (!out && m != meas_.end() && !m->second.running && m->second.t_done > kv.t_done) { kv.t_done = m->second.t_done; if (m->second.rtt >= 1e8) { if (++kv.lost >= c_.kept_lost) out = true; } else kv.lost = 0; }
            if (out) { n_kept_out++; it = kview_.erase(it); } else ++it; }
        std::set<std::string> inview; { const auto v = view(); inview.insert(v.begin(), v.end()); }
        for (auto it = named_.begin(); it != named_.end();) { const std::string & k = it->first; Named & nm = it->second; bool out = false, st = false;
            if (gone2(k)) { out = st = true; }
            else if (!h_.held(k, 0)) { if (t - nm.t > c_.near_wait_s) out = st = true; }
            else { auto m = meas_.find(k); if (m != meas_.end() && !m->second.running && m->second.t_done >= nm.t) { if (!nm.measured && m->second.rtt >= 1e8) out = st = true; else nm.measured = true; } }
            if (!out && t - nm.t_last >= c_.named_s && !inview.count(k)) out = true;
            if (st) strike(t, nm.by);
            if (out) it = named_.erase(it); else ++it; }
        while ((int) named_.size() > c_.named_max) { auto o = named_.begin(); for (auto it = named_.begin(); it != named_.end(); ++it) if (it->second.t_last < o->second.t_last) o = it; named_.erase(o); }
        if (wround_ == 0 && t_walk_ >= 0 && t >= t_walk_) { n_walks++; t_walk_ = t + c_.walk_every_s; walk_round(t, 1); }
        if (wround_ > 0) {
            for (auto & q : std::map<std::string, double>(rq_)) if (!ra_.count(q.first) && !replaced_.count(q.first) && t - q.second >= c_.walk_wait_s) { replaced_.insert(q.first); ask_next(t); }
            bool done = t - t_round_ >= c_.walk_wait_s;
            for (auto & q : rq_) if (!ra_.count(q.first) && t - q.second < c_.walk_wait_s) done = false;
            for (auto & kv : named_) if (kv.second.round == wround_ && !kv.second.measured) done = false;
            if (done || t - t_round_ >= c_.walk_round_s) { if (wround_ < c_.walk_rounds) walk_round(t, wround_ + 1); else wround_ = 0; }
        }
        watch_tick(t);
    }
    void walk_round(double t, int r) {   // rule (2): NEARQ to walk_ask of the walk_pool nearest of the view by its own trip, one a network first, drawn at random
        wround_ = r; t_round_ = t; rq_.clear(); ra_.clear(); replaced_.clear(); rnamed_ = 0; pool_rest_.clear();
        std::vector<std::pair<double, std::string>> c;
        for (auto & k : view()) { if (k == me_ || struck(t, k)) continue; auto a = asked_at_.find(k); if (a != asked_at_.end() && t - a->second < c_.ask_again_s) continue;
            const double r2 = rtt(k); if (r2 < 0 || r2 >= 1e8) continue; c.push_back({ r2, k }); }
        std::sort(c.begin(), c.end()); if ((int) c.size() > c_.walk_pool) c.resize((size_t) c_.walk_pool);
        std::vector<std::string> pool; for (auto & x : c) pool.push_back(x.second);
        for (size_t i = pool.size(); i > 1; i--) std::swap(pool[i - 1], pool[(size_t) rng_->below(i)]);
        std::vector<std::string> to; std::set<std::string> nets;
        for (auto & k : pool) { if ((int) to.size() >= c_.walk_ask) break; if (nets.insert(h_.net_of(k)).second) to.push_back(k); }
        for (auto & k : pool) { if ((int) to.size() >= c_.walk_ask) break; if (std::find(to.begin(), to.end(), k) == to.end()) to.push_back(k); }
        for (auto & k : pool) if (std::find(to.begin(), to.end(), k) == to.end()) pool_rest_.push_back(k);
        for (auto & k : to) ask_walk(t, k);
    }
    void ask_walk(double t, const std::string & k) { h_.out(k, F_NEARQ, std::string(1, (char) 16)); rq_[k] = t; asked_at_[k] = t; n_nh_q++; }
    void ask_next(double t) { while (!pool_rest_.empty()) { const std::string k = pool_rest_.front(); pool_rest_.erase(pool_rest_.begin()); if (rq_.count(k) || struck(t, k)) continue; ask_walk(t, k); return; } }
    void neara_in(double t, const std::string & from, const std::string & b) {   // DIR-I161: from a key asked in this round, once
        const size_t n = b.empty() ? 0 : (uint8_t) b[0];
        if (wround_ == 0 || !rq_.count(from) || ra_.count(from) || b.empty() || n > 16 || b.size() != 1 + ID_B * n) { n_nh_drop++; return; }
        ra_.insert(from); n_nh_a++;
        if (n == 0) { n_nh_busy++; if (!replaced_.count(from)) { replaced_.insert(from); ask_next(t); } return; }   // busy or no list: the next of the 8
        for (size_t i = 0; i < n; i++) { const std::string id = b.substr(1 + ID_B * i, ID_B); const std::string k = h_.ku(id.substr(0, 32));
            if (k == me_) continue;
            if (gone2(k)) { strike(t, from); continue; }
            auto it = named_.find(k);
            if (it != named_.end()) { it->second.t_last = t; if (!h_.held(k, dirmeet::get_le((const uint8_t *) id.data() + 32, 8))) h_.fetch(from, id); continue; }
            if (rnamed_ >= c_.walk_meas_max) { n_nh_over++; continue; }
            Named nm; nm.by = from; nm.t = nm.t_last = t; nm.round = wround_; named_[k] = nm; rnamed_++; n_nh_named++;
            if (!h_.held(k, dirmeet::get_le((const uint8_t *) id.data() + 32, 8))) h_.fetch(from, id); }
    }
    void watch_tick(double t) {   // rule (5): B's keys and the kept keys (48 at most) to 2 sources of two networks, at a change, once a minute a source
        std::vector<std::string> W = b_keys(); for (auto & kv : kview_) { if ((int) W.size() >= c_.watch_max) break; if (std::find(W.begin(), W.end(), kv.first) == W.end()) W.push_back(kv.first); }
        if ((int) W.size() > c_.watch_max) W.resize((size_t) c_.watch_max);
        std::vector<std::string> to; std::string net0;
        for (auto & s : src_) if (!s.key.empty() && s.cm >= 0 && to.empty()) { to.push_back(s.key); net0 = h_.net_of(s.key); }
        for (auto & s : src_) if (!s.key.empty() && s.cm >= 0 && to.size() == 1 && s.key != to[0] && h_.net_of(s.key) != net0) to.push_back(s.key);
        for (auto & s : src_) if (!s.key.empty() && s.cm >= 0 && to.size() == 1 && s.key != to[0]) to.push_back(s.key);
        for (auto it = wsent_.begin(); it != wsent_.end();) { if (std::find(to.begin(), to.end(), it->first) == to.end()) it = wsent_.erase(it); else ++it; }
        for (auto & k : to) { auto & ws = wsent_[k]; if (ws.second == W || (ws.first > 0 && t - ws.first < c_.watch_gap_s + c_.watch_part_s)) continue;   // (65 s: a source's 60 s never drops a late first frame)
            for (size_t i = 0, part = 0; i < W.size() || part == 0; i += (size_t) c_.watch_frame, part++) { const size_t m = std::min(W.size() - std::min(W.size(), i), (size_t) c_.watch_frame);
                std::string f(1, (char) (part == 0 ? 0 : 1)); f.push_back((char) m); for (size_t j = i; j < i + m; j++) f += h_.kw(W[j]); h_.out(k, F_WATCH, f); if (W.empty()) break; }
            ws.first = t; ws.second = W; n_watch_sent++; }
    }
private:
    bool kept_ok() const { return rk_ver_ == ver_ && rk_t_ >= 0 && t_now_ >= rk_t_ && t_now_ - rk_t_ < 1.0; }   // round 907 (5c.18 rule 3): the lists' version its own, its age in [0, 1) s
    std::vector<std::string> ranked_now() const {   // P from the present lists (kept lists included) and the cards held fresh now (v9.5r-v9.8k's computation)
        std::set<std::string> ks; for (auto & s : src_) for (auto & L : s.lists) for (auto & id : L.second) ks.insert(id);
        for (auto & L : old_) for (auto & id : L.second) ks.insert(id);
        for (auto & K : kept_) for (auto & L : K) for (auto & id : L.second.ids) ks.insert(id);   // round 922 (5c.19 B1 rule 5): the slots' kept lists
        std::set<std::string> out; for (auto & id : ks) { const std::string k = h_.ku(id.substr(0, 32)); if (h_.held(k, 0)) out.insert(k); }
        return std::vector<std::string>(out.begin(), out.end());
    }
    std::vector<std::string> ranked_all_k() const {   // round 907 (5c.18 rule 1): the head's own working's P, kept 1 s (the lists' changes clear it), as ranked_all() was until v9.8k
        if (own_) return ranked_all();
        if (kept_ok()) return rk_;
        rk_ = ranked_now(); rk_ver_ = ver_; rk_t_ = t_now_; return rk_;
    }
    std::vector<std::string> ranked_k() const {   // round 907: ranked() on the working's path (5c.15: without the unheard keys)
        if (unheard_.empty()) return ranked_all_k();
        std::vector<std::string> v; for (auto & k : ranked_all_k()) if (!unheard_.count(k)) v.push_back(k); return v;
    }
    struct Src { std::string key; uint8_t salts = 0; double t_obs = 0, t_last = 0, t_reask = -1e9; int strikes = 0, redrawn = 0, cm = -1, cr = -1; bool kept = false, turn = false; std::map<int, std::vector<std::string>> lists;
                 std::deque<std::pair<double, std::string>> asks; double t_gave = -1e18;   // (v9.5x, 5c.8: the cards asked of it, not yet given; when it last gave one)
                 double t_take = 0; bool first_missed = false;   // (round 922, 5c.19 B2 and B3: when it was taken; its first answer missed, its key marked once)
                 int b4_n = 0; double t_b4 = -1e18; };   // (round 977, 5c.19's B4: its OBSERVEs sent in this silence, the last one's time)
    struct Draw { std::vector<std::string> targets; double t0 = -1; int slot = -1; std::set<std::string> asked, answered; std::map<int, std::vector<std::pair<std::string, std::string>>> cand; std::map<int, std::map<std::string, std::vector<std::string>>> by_entry; double t_end = -1e18; uint64_t id = 0; };   // (v9.5s, 5c.5: its end and its number)
    struct Meas { double rtt = -1, t_sent = 0, t_done = -1e18, t_start = 0; std::vector<double> got; int sent = 0; std::string nonce; bool running = false, heard = false; std::vector<std::string> nonces; };   // (round 827, 5c.15 (1b): every MPING's nonce of the measure, 8 at most)   // (round 817: its start, any answer)
    ViewConf c_; Hooks h_; std::string me_; dirmeet::Drbg * rng_ = nullptr; bool on_ = false, answered_ = false;   // (v9.5r, 12.10: a source answered since the start)
    bool own_ = false; std::vector<std::string> own_p_; int own_cm_ = -1, own_cr_ = -1;   // v9.5z (5c.9): its own mode, the host's ranked set and counts
    Src src_[3]; std::map<int, std::vector<std::string>> old_; Draw draw_; std::map<int, std::vector<std::string>> spares_;
    // ---- round 922 (directory-spec 5c.19): B1's kept lists (slot, salt: its ids and the leave's time); B3's marks (key: when); the keys
    // last heard and B2's hearing run (its start, the last datagram heard); the last B2 and the last control round
    struct KeptL { std::vector<std::string> ids; double t_leave = 0; };
    std::map<int, KeptL> kept_[3]; std::map<std::string, double> unans_, heard_at_;
    double t_hrun0_ = -1e18, t_hlast_ = -1e18, t_b2_ = -1e18, t_ctl_ = -1e18;
    // ---- round 977 (directory-spec 5c.19's B4; DIR-I113): when each slot's spares were drawn (the end of the draw they came from)
    std::map<int, double> spare_t_;
    void b4_tick(double t) {   // B4 rules 1, 2 and 4 (only with rb4)
        bool fresh = false; for (auto & s : src_) if (!s.key.empty() && s.cm >= 0 && t - s.t_last < c_.miss_s) fresh = true;   // (round 977, the merge's mend: strictly less, the loop's own test below; with <= a slot silent exactly miss_s was fresh and missed at once, and every slot silent since one moment was asked by B4: the selftest's (M))
        for (int i = 0; i < 3; i++) { Src & s = src_[i]; if (s.key.empty() || s.cm < 0) continue;   // empty, or pending (no first TOP yet): never B4's
            const double sil = t - s.t_last;
            if (sil < c_.miss_s) { s.b4_n = 0; continue; }   // a TOP came: fresh, B4 ended for it
            if (!fresh) continue;   // rule 4: no fresh slot (every slot missed is B2's case; the head's own blip silences all)
            if (s.b4_n == 0) { observe(i); s.t_obs = t; s.b4_n = 1; s.t_b4 = t; n_b4_obs++; }   // rule 1: at miss_s
            else if (s.b4_n == 1 && t - s.t_b4 >= c_.probe_gap_s) { observe(i); s.t_obs = t; s.b4_n = 2; s.t_b4 = t; n_b4_obs++; }   // and once more probe_gap_s later
            else if (s.b4_n == 2 && t - s.t_b4 >= c_.probe_gap_s && sil >= c_.miss_s + 2 * c_.probe_gap_s) {   // rule 2: silent probe_gap_s after the second (DIR-I113)
                n_b4++; mark_unans(t, s.key); replace(t, i, "silent after two OBSERVEs (5c.19 B4)"); } }
    }
    static void drop_oldest(std::map<std::string, double> & m) { if (m.empty()) return; auto o = m.begin(); for (auto it = m.begin(); it != m.end(); ++it) if (it->second < o->second) o = it; m.erase(o); }
    void mark_unans(double t, const std::string & k) {   // B3 rule 1: a key whose slot missed its first answer, or was emptied for its silence (30 s, or B2)
        if (!c_.rb3 || k.empty()) return; if (!unans_.count(k)) n_unans++; unans_[k] = t; if ((int) unans_.size() > c_.unans_max) drop_oldest(unans_); }
    bool b3_skip(double t, const std::string & k) const { return (h_.held_gone && h_.held_gone(k)) || unanswered(t, k); }   // B3 rule 2: held SUSPECT, DEAD or LEFT, or marked
    // B3 rules 2 and 3: 5c's choice among the candidates B3 does not pass over (a slot's own present source, `own`, never passed over);
    // when it passes over every one that 5c would take, 5c's choice, counted (n_b3_all): never an empty slot because of B3
    template <class F> std::string b3_choose(double t, const std::vector<std::string> & c, F choose, const std::string & own = std::string()) {
        const std::string plain = choose(c); if (!c_.rb3) return plain;
        std::vector<std::string> f; for (auto & k : c) if ((!own.empty() && k == own) || !b3_skip(t, k)) f.push_back(k);
        const std::string best = choose(f);
        b3_last.t = t; b3_last.cands = c; b3_last.kept = f; b3_last.own = own; b3_last.plain = plain; b3_last.best = best.empty() ? plain : best; b3_last.fell = best.empty();   // (a test read)
        if (!best.empty()) { n_b3_skip += (uint64_t) (c.size() - f.size()); if (best != plain) n_b3_moved++; return best; }
        if (!plain.empty()) n_b3_all++;
        return plain;
    }
    bool holds_salt(int s) const { for (auto & x : src_) { if (x.key.empty()) continue; auto it = x.lists.find(s); if (it != x.lists.end() && !it->second.empty()) return true; } return false; }
    void lists_leave(double t, int i, bool b1) {   // B1 rule 1: a source leaves slot i for a B1 reason (silence, B2, DEAD or LEAVE, the turn, a refusal, a repick): each list it held kept as the slot's; else (rule 3, or rb1 off) 5c.4's rule
        if (!c_.rb1 || !b1) { keep_old(i); return; }
        for (auto & L : src_[i].lists) { if (L.second.empty()) continue; KeptL & K = kept_[i][L.first]; if (K.ids.empty()) n_b1_kept++; K.ids = L.second; K.t_leave = t; }   // (rule 4: a source that never answered held no list; the slot's older kept lists stay with their first leave's time)
    }
    void b1_age(double t) {   // B1 rule 2 (b): a kept list ends keep_s after its leave while a present source holds a list of its salt
        for (auto & K : kept_) for (auto it = K.begin(); it != K.end();) { if (t - it->second.t_leave >= c_.keep_s && holds_salt(it->first)) { it = K.erase(it); n_b1_aged++; ver_++; } else ++it; }
    }
    void rb_tick(double t) {   // B3's marks (a first answer missed; their age) and B2 (the control; the redraw)
        if (c_.rb3) for (auto it = unans_.begin(); it != unans_.end();) { if (t - it->second >= c_.unans_s) it = unans_.erase(it); else ++it; }
        int ne = 0, nm = 0; double word = -1e18;   // the non-empty slots, the missed ones, the slots' last word
        for (int i = 0; i < 3; i++) { Src & s = src_[i]; if (s.key.empty()) continue; ne++; word = std::max(word, s.t_last);   // (a pending slot's t_last is its t_take)
            if (s.cm < 0) { if (t - s.t_take >= c_.first_s) { nm++; if (!s.first_missed) { s.first_missed = true; mark_unans(t, s.key); } } }   // pending for first_s: missed (5c.13 as amended)
            else if (t - s.t_last > c_.miss_s) nm++; }   // answered once and silent over miss_s
        if (!c_.rb2 || ne == 0 || nm < ne) return;   // B2 acts only while every non-empty slot is missed (B2 point 5)
        if (t - t_hlast_ >= c_.ctl_every_s && t - t_ctl_ >= c_.ctl_every_s) control(t);   // B2 point 3
        const bool heard_ok = c_.hear_run ? (t - t_hlast_ <= c_.hear_gap_s && t - std::max(t_hrun0_, word) >= c_.miss_s) : (t - t_hlast_ <= c_.miss_s);
        if (heard_ok && draw_.t0 < 0 && t - t_b2_ >= c_.b2_gap_s) b2(t);   // B2 point 4
    }
    void control(double t) {   // B2 point 3: ctl_n control MPINGs to keys of P and of its entries that are not slots, the most recently heard first, then P's order; their MPONGs heard and nothing else
        t_ctl_ = t; std::vector<std::pair<double, std::string>> c; std::set<std::string> seen;
        auto add = [&](const std::string & k) { if (k.empty() || k == me_ || slot_of(k) >= 0 || !seen.insert(k).second) return; auto h = heard_at_.find(k); c.push_back({ h == heard_at_.end() ? -1e18 : h->second, k }); };
        for (auto & k : ranked_all_k()) add(k);
        for (auto & k : h_.entries()) add(k);
        std::stable_sort(c.begin(), c.end(), [](const std::pair<double, std::string> & a, const std::pair<double, std::string> & b) { return a.first > b.first; });
        for (int n = 0; n < c_.ctl_n && n < (int) c.size(); n++) { h_.out(c[(size_t) n].second, F_MPING, rng_->bytes(8)); n_b2_ctl++; }
    }
    void b2(double t) {   // B2 point 4: every non-empty slot emptied at once (its lists kept by B1, its key marked unanswered, UNOBSERVE, its spares dropped), then one full draw
        n_b2++; t_b2_ = t;
        for (int i = 0; i < 3; i++) { if (src_[i].key.empty()) continue; const std::string k = src_[i].key;
            lists_leave(t, i, true); ver_++; h_.out(k, F_UNOBSERVE, std::string()); mark_unans(t, k);
            const int rd = src_[i].redrawn + 1; src_[i] = Src(); src_[i].redrawn = rd; spares_[i].clear(); pace_[i].tries = 0; }   // (a paced slot, empty, stays paced)
        start_draw(t, -1);
    }
    struct Pace { int tries = 0, empties = 0; double wait = -1; };   // round 526 (5c.12, DIR-I77): refusals in a row, empty draws in a row (k), the empty slot's next draw
    Pace pace_[3]; std::map<std::string, double> busy_;
    bool is_busy(const std::string & k, double t) const { auto it = busy_.find(k); return it != busy_.end() && it->second > t; }
    Draw last_, prev_; double t_dis_ok_ = 0, repick_at_ = -1; uint64_t repick_id_ = 0;   // v9.5r (5c.4): the last draw's answers, kept 30 s for a late one; when to finish it again; v9.5s (5c.5): the draw before it too, and which one to finish again
    double t_turn_ = 0, t_retry_ = 0, t_hide_ = 0, t_prune_ = 0; int turn_ = 0; bool said_disagree_ = false;
    std::map<std::string, Meas> meas_; std::deque<double> meas_new_;
    // ---- round 817 (directory-spec 5c.15, DIR-I104): a ranked key that answers no MPING of two measures, the second while another
    // key answers, is ranked no more until heard again (an MPONG, or a newer card of it)
    struct UH { bool ever = false; int silent = 0; double issued = -1; };   // answered once; silent measures in a row; its card's issue time at the first
    std::map<std::string, UH> uh_; std::set<std::string> unheard_; double t_pong_ = -1e18;   // (the last MPONG of any key: rule 3's control)
    double again_s(const std::string & k) const { return uh_second(k) ? c_.unheard_again_s : c_.meas_again_s; }
    bool uh_second(const std::string & k) const { if (!c_.unheard) return false; auto u = uh_.find(k); return u != uh_.end() && u->second.silent > 0 && !unheard_.count(k); }
    void uh_control(double t, const std::string & k, int & running) {   // rule 3: another ranked key that answered once and is not silent, measured now (one running serves)
        for (auto & c : ranked_all_k()) { if (c == k) continue; auto u = uh_.find(c); if (u == uh_.end() || !u->second.ever || u->second.silent > 0 || unheard_.count(c)) continue;
            Meas & m = meas_[c]; if (m.running) return;
            m = Meas(); m.running = true; m.t_start = t; running++; n_uh_ctl++; ping(t, c, m); return; }
    }
    void uh_silent(double t, const std::string & k, double t0) {   // rules 1 and 3: a measure of k ended with no answer at all
        if (!c_.unheard) return; auto it = uh_.find(k); if (it == uh_.end() || !it->second.ever || unheard_.count(k)) return;   // never answered: never aged
        UH & u = it->second;
        if (u.silent > 0 && t_pong_ <= t0) { n_uh_doubt++; return; }   // no other key answered meanwhile (our way out, or no control): nothing aged; again in 30 s
        if (u.silent == 0) u.issued = h_.issued ? h_.issued(k) : -1.0;
        if (++u.silent < c_.unheard_n) return;
        unheard_.insert(k); n_unheard++;
        if (h_.note) h_.note(t, "a ranked key answered no MPING of two measures in a row while another key answered: ranked no more until heard again (directory-spec 5c.15, DIR-I104)");
    }
    void uh_heard(double t, const std::string & k, const char * how) {   // rule 5
        UH & u = uh_[k]; u.ever = true; u.silent = 0;
        if (unheard_.erase(k)) { n_reheard++; if (h_.note) h_.note(t, std::string("an unheard key heard again (") + how + "): ranked again (directory-spec 5c.15)"); }
    }
    void uh_cards(double t) {   // rule 5: a card issued after the one held at its first silent measure (only the key can sign one)
        if (!h_.issued) return; std::vector<std::string> back;
        for (auto & kv : uh_) if (kv.second.silent > 0 && h_.issued(kv.first) > kv.second.issued + 1.0) back.push_back(kv.first);
        for (auto & k : back) uh_heard(t, k, "a newer card");
    }
    void uh_forget(const std::string & k) { uh_.erase(k); unheard_.erase(k); }   // rule 6
    double t_now_ = 0; uint64_t ver_ = 1; mutable uint64_t rk_ver_ = 0; mutable double rk_t_ = -1; mutable std::vector<std::string> rk_;   // the ranked set's cache: kept by the working only (round 907, 5c.18)
    int slot_of(const std::string & k) const { for (int i = 0; i < 3; i++) if (src_[i].key == k) return i; return -1; }
    uint8_t salts_of(int i) const { return (uint8_t) ((1 << i) | (1 << ((i + 1) % 3))); }   // source i: salts i and i + 1 (mod 3)
    void observe(int i) { std::string m(1, (char) c_.top_n); m.push_back((char) src_[i].salts); h_.out(src_[i].key, F_OBSERVE, m); n_observes++; }   // (round 922: counted, read only)
    void keep_old(int i) {   // v9.5r (5c.4): a leaving source's list of a salt kept (old_) only while no other source of ours answers that salt; a salt the other answers has its own list (a dead source's kept its dead members ranked: I5)
        for (auto & L : src_[i].lists) { bool other = false; for (int j = 0; j < 3; j++) if (j != i && !src_[j].key.empty() && src_[j].lists.count(L.first)) other = true;
            if (other) old_.erase(L.first); else old_[L.first] = L.second; }
    }
    void take_source(double t, int i, const std::string & k, bool kept, bool b1 = true) {   // (round 922: b1, the leave a B1 reason; false for hiding and 5c.8)
        if (test_took) test_took(t, i, k);   // (round 922: a test read, before the take)
        Src & s = src_[i]; lists_leave(t, i, b1); ver_++;   // a replaced source's lists kept until the new one's TOP of that salt (D-04; v9.5r: only a salt no other source answers; round 922, 5c.19 B1 with rb1)
        if (!s.key.empty() && s.key != k) h_.out(s.key, F_UNOBSERVE, std::string());
        const int rd = s.redrawn + (s.key.empty() ? 0 : 1); s = Src(); s.key = k; s.salts = salts_of(i); s.t_obs = t; s.t_last = t; s.kept = kept; s.redrawn = rd; s.t_take = t;
        observe(i); src_[i].t_obs = t;
    }
    std::vector<std::string> draw_to() const {   // its entries and its current sources (a re-draw goes through them too), 8 at most
        std::vector<std::string> v; for (auto & k : h_.entries()) { if ((int) v.size() >= c_.entries_max) break; if (std::find(v.begin(), v.end(), k) == v.end()) v.push_back(k); }
        for (auto & s : src_) if (!s.key.empty() && std::find(v.begin(), v.end(), s.key) == v.end()) v.push_back(s.key);
        int r = 0; for (auto & k : ranked_k()) { if (r >= 4) break; if (std::find(v.begin(), v.end(), k) == v.end()) { v.push_back(k); r++; } }   // and up to 4 ranked members (a head whose entries died, or sit across a cut, still draws)
        return v;
    }
    void start_draw(double t, int slot) {
        const std::vector<std::string> to = draw_to(); if (to.empty()) { t_retry_ = t + 1; return; }
        draw_ = Draw(); draw_.t0 = t; draw_.slot = slot; n_draws++; draw_.id = n_draws;
        const int n = slot < 0 ? c_.targets : 2;   // a full draw: 3 slots and a spare target; a slot's: its target and a spare
        for (int i = 0; i < n; i++) draw_.targets.push_back(rng_->bytes(32));   // drawn after the entries are known, never reused (C1)
        std::string m(1, (char) n); for (auto & tg : draw_.targets) m += tg;
        for (auto & k : to) { h_.out(k, F_SAMPLE, m); draw_.asked.insert(k); n_samples++; }   // (round 922: counted, read only)
    }
    bool owes(const Draw & d, double t, const std::string & from, size_t n) const {   // v9.5s (5c.5): a finished draw that asked `from`, has no answer from it, ended 30 s ago at most and has n targets
        return d.t0 >= 0 && d.asked.count(from) && !d.answered.count(from) && t - d.t_end <= c_.late_s && n == d.targets.size(); }
    int fit(const Draw & d, const std::string & b) const {   // v9.5u (5c.6): how well an answer fits a draw's targets: over each id it names (40 zero bytes count nothing), the leading bits its key's position shares with the target of its place, summed
        int s = 0; const size_t n = b.empty() ? 0 : (uint8_t) b[0];
        for (size_t i = 0; i < n && i < d.targets.size(); i++) for (int j = 0; j < 2; j++) { const std::string id = b.substr(1 + (i * 2 + (size_t) j) * ID_B, ID_B); if (id == std::string(ID_B, '\0')) continue;
            s += common_bits(h_.k32(h_.ku(id.substr(0, 32))), d.targets[i]); }
        return s;
    }
    void late_in(double t, Draw & d, const std::string & from, const std::string & b) {   // v9.5r (5c.4): an entry's answer to a draw that came after it ended (a relayed session opens in up to 20 s); v9.5s (5c.5): to the draw it owes
        const size_t n = b.empty() ? 0 : (uint8_t) b[0]; if (n != d.targets.size() || b.size() != 1 + n * 2 * ID_B) return;
        d.answered.insert(from); bool dis = false;
        for (size_t i = 0; i < n; i++) { std::vector<std::string> mine;
            for (int j = 0; j < 2; j++) { const std::string id = b.substr(1 + (i * 2 + (size_t) j) * ID_B, ID_B); if (id == std::string(ID_B, '\0')) continue;
                const std::string k = h_.ku(id.substr(0, 32)); if (k == me_) continue; mine.push_back(id); d.cand[(int) i].push_back({ id, from });
                if (!h_.held(k, dirmeet::get_le((const uint8_t *) id.data() + 32, 8))) h_.fetch(from, id); }
            for (auto & other : d.by_entry[(int) i]) { if (other.second.size() < 2 || mine.size() < 2) continue; bool common = false; for (auto & a : mine) for (auto & c : other.second) if (a.substr(0, 32) == c.substr(0, 32)) common = true; if (!common) dis = true; }
            d.by_entry[(int) i][from] = mine; }
        if (!dis) return; n_disagree++; if (!said_disagree_ && h_.note) { said_disagree_ = true; h_.note(t, "the entries disagree: a fake swarm may be among them"); }
        if (t >= t_dis_ok_) { t_dis_ok_ = t + c_.redraw_s; repick_at_ = t + c_.draw_wait_s; repick_id_ = d.id; }   // once in 10 minutes; its cards fetched meanwhile (the draw's own wait); v9.5s: that draw
    }
    void repick(double t, const Draw & d, int i, int ti) {   // v9.5r (5c.4): slot i takes the nearest of a finished draw's target ti over every answer, late ones too, from a network the other sources do not hold (its own source kept when it is that one); v9.5s (5c.5): the draw and target given
        std::vector<std::string> c = nearest_of(d, ti); std::set<std::string> used; for (int j = 0; j < 3; j++) if (j != i && !src_[j].key.empty()) used.insert(h_.net_of(src_[j].key));
        auto choose = [&](const std::vector<std::string> & v) { std::string best;
            for (auto & k : v) { if ((slot_of(k) >= 0 && slot_of(k) != i) || (slot_of(k) != i && is_busy(k, t))) continue; if (!used.count(h_.net_of(k))) { best = k; break; } }   // (round 526: a refusing member's hint)
            if (best.empty()) for (auto & k : v) if ((slot_of(k) < 0 && !is_busy(k, t)) || slot_of(k) == i) { best = k; break; }
            return best; };
        const std::string best = b3_choose(t, c, choose, src_[i].key);   // (round 922, 5c.19 B3 with rb3; its own present source never passed over)
        if (best.empty() || best == src_[i].key) return;
        take_source(t, i, best, false); std::vector<std::string> sp; for (auto & k : c) if (k != best) sp.push_back(k); spares_[i] = sp;
        spare_t_[i] = d.t_end > -1e17 ? d.t_end : t;   // round 977 (5c.19 B4 rule 3): its spares are that finished draw's
    }
    void sample_in(double t, const std::string & from, const std::string & b) {
        const size_t n = b.empty() ? 0 : (uint8_t) b[0]; if (n < 1 || b.size() != 1 + n * 2 * ID_B) return;   // v9.5u (5c.6): a malformed answer read against nothing
        // v9.5u (5c.6, DIR-I47 restated): of the draws that owe it (the last two finished within 30 s, the running one), the one whose targets its ids fit best, a tie to the newest
        // (v9.5s read the oldest first: after one lost answer every later one was read against the draw before it while draws came within 30 s: G.27 (a), SP6 seed 1)
        Draw * best = nullptr; int bf = -1;
        for (Draw * x : { &prev_, &last_ }) if (owes(*x, t, from, n)) { const int f = fit(*x, b); if (f >= bf) { bf = f; best = x; } }
        if (draw_.t0 >= 0 && draw_.asked.count(from) && !draw_.answered.count(from) && n == draw_.targets.size()) { const int f = fit(draw_, b); if (f >= bf) { bf = f; best = &draw_; } }
        if (!best) return;
        if (best != &draw_) { late_in(t, *best, from, b); return; }   // (v9.5r, 5c.4: a finished draw's late answer)
        draw_.answered.insert(from);
        for (size_t i = 0; i < n; i++) { std::vector<std::string> mine;
            for (int j = 0; j < 2; j++) { const std::string id = b.substr(1 + (i * 2 + (size_t) j) * ID_B, ID_B); if (id == std::string(ID_B, '\0')) continue;
                const std::string k = h_.ku(id.substr(0, 32)); if (k == me_) continue; mine.push_back(id); draw_.cand[(int) i].push_back({ id, from });
                if (!h_.held(k, dirmeet::get_le((const uint8_t *) id.data() + 32, 8))) h_.fetch(from, id); }   // the cards named: GRAFTed from the entry that named them, checked by the host
            for (auto & other : draw_.by_entry[(int) i]) {   // HV4: two entries whose answers for one target share no id while each names 2
                if (other.second.size() < 2 || mine.size() < 2) continue; bool common = false; for (auto & a : mine) for (auto & c : other.second) if (a.substr(0, 32) == c.substr(0, 32)) common = true;
                if (!common) { n_disagree++; if (!said_disagree_ && h_.note) { said_disagree_ = true; h_.note(t, "the entries disagree: a fake swarm may be among them"); } } }
            draw_.by_entry[(int) i][from] = mine; }
    }
    bool draw_ready() const {
        if (draw_.answered.size() < draw_.asked.size()) return false;
        for (auto & c : draw_.cand) for (auto & x : c.second) if (!h_.held(h_.ku(x.first.substr(0, 32)), 0)) return false;
        return true;
    }
    std::vector<std::string> nearest(int ti) const { return nearest_of(draw_, ti); }
    std::vector<std::string> nearest_of(const Draw & d, int ti) const {   // the held candidates of target ti, nearest first, one each (v9.5r: of a given draw)
        std::vector<std::pair<std::string, std::string>> v; auto it = d.cand.find(ti); if (it == d.cand.end() || ti >= (int) d.targets.size()) return {};
        std::set<std::string> seen; const std::string & tg = d.targets[(size_t) ti];
        for (auto & x : it->second) { const std::string k = h_.ku(x.first.substr(0, 32)); if (!seen.insert(k).second || !h_.held(k, 0)) continue; v.push_back({ h_.k32(k), k }); }
        std::sort(v.begin(), v.end(), [&](const std::pair<std::string, std::string> & a, const std::pair<std::string, std::string> & b) { if (a.first == b.first) return a.second < b.second; return dirmeet::xor_closer(tg, a.first, b.first); });
        std::vector<std::string> out; for (auto & x : v) out.push_back(x.second); return out;
    }
    bool pick(double t, int slot, int ti, bool with_cache) {   // the nearest of target ti whose card checked, from a network the other sources do not hold (when one exists)
        std::vector<std::string> c = nearest(ti); const std::vector<std::string> kn = with_cache ? h_.known() : std::vector<std::string>();
        if (with_cache) for (auto & k : kn) if (h_.held(k, 0) && slot_of(k) < 0) { c.insert(c.begin(), k); break; }   // the cache's source (C1 d)
        std::set<std::string> used; for (int i = 0; i < 3; i++) if (i != slot && !src_[i].key.empty()) used.insert(h_.net_of(src_[i].key));
        auto choose = [&](const std::vector<std::string> & v) { std::string best;
            for (auto & k : v) { if (slot_of(k) >= 0 || is_busy(k, t)) continue; if (!used.count(h_.net_of(k))) { best = k; break; } }   // (round 526: a refusing member's hint)
            if (best.empty()) for (auto & k : v) if (slot_of(k) < 0 && !is_busy(k, t)) { best = k; break; }   // (fewer than three networks: the nearest)
            return best; };
        const std::string best = b3_choose(t, c, choose);   // (round 922, 5c.19 B3 with rb3)
        if (best.empty()) return false;
        const bool kept = with_cache && !c.empty() && best == c[0] && std::find(kn.begin(), kn.end(), best) != kn.end();
        take_source(t, slot, best, kept);
        std::vector<std::string> sp; for (auto & k : c) if (k != best) sp.push_back(k); spares_[slot] = sp;
        spare_t_[slot] = t;   // round 977 (5c.19 B4 rule 3): its spares are this draw's, which ends now
        return true;
    }
    void finish_draw(double t) {
        if (draw_.slot < 0) { for (int i = 0; i < 3; i++) if (src_[i].key.empty() && t >= pace_[i].wait && !pick(t, i, i, i == 0)) t_retry_ = t + c_.retry_s;   // (round 526: a paced slot waits)
            std::vector<std::string> spare = nearest(3); for (int i = 0; i < 3; i++) for (auto & k : spare) if (slot_of(k) < 0) spares_[i].push_back(k);
            for (int i = 0; i < 3; i++) spare_t_[i] = t; }   // round 977 (5c.19 B4 rule 3): a full draw's spares (a slot that kept its source through it holds older ones beside them: named, its spares count as this draw's)
        else { const int i = draw_.slot; const std::string was = src_[i].key;   // (pick never takes the slot's own source again: a re-draw changes it)
            if (!pick(t, i, 0, false)) { std::vector<std::string> sp = nearest(1);
                const std::string k = b3_choose(t, sp, [&](const std::vector<std::string> & v) { return !v.empty() && slot_of(v[0]) < 0 && !is_busy(v[0], t) ? v[0] : std::string(); });   // (round 922, 5c.19 B3 with rb3)
                if (!k.empty()) take_source(t, i, k, false); else if (was.empty()) t_retry_ = t + c_.retry_s; } }
        prev_ = last_; last_ = draw_; last_.t_end = t;   // v9.5r (5c.4): kept 30 s for an entry's late answer; v9.5s (5c.5): and the one before it
        draw_ = Draw();
    }
    void replace(double t, int i, const char * why, bool refused = false, bool b1 = true) {   // the next nearest of its target, else a new draw for that slot; (round 922: b1, the leave a B1 reason, 5c.19: false for hiding and 5c.8)
        (void) why; auto & sp = spares_[i];
        if (c_.rb4 && !sp.empty()) {   // round 977 (5c.19 B4 rule 3): a spare only from a draw that ended within spare_s, never a key B3 passes over; else the slot's own draw (below)
            auto st = spare_t_.find(i);
            if (st == spare_t_.end() || t - st->second > c_.spare_s) { sp.clear(); n_b4_old++; }
            else { std::vector<std::string> f; for (auto & k : sp) { if (b3_skip(t, k)) n_b4_skip++; else f.push_back(k); } sp = f; } }
        if (!refused) pace_[i].tries = 0;
        else if (c_.pace && ++pace_[i].tries > c_.pace_tries) {   // round 526 (5c.12 (1), DIR-I77): refused by a third in a row: the slot stays empty, drawn again after 60 s x 2^k (10 minutes at most)
            lists_leave(t, i, b1); ver_++; h_.out(src_[i].key, F_UNOBSERVE, std::string());
            const int rd = src_[i].redrawn + 1; src_[i] = Src(); src_[i].redrawn = rd; sp.clear();
            double w = c_.pace_s; for (int q = 0; q < pace_[i].empties && w < c_.pace_max_s; q++) w *= 2;
            pace_[i].wait = t + std::min(w, c_.pace_max_s); pace_[i].empties++; pace_[i].tries = 0; n_paced++; return;
        }
        { std::set<std::string> used; for (int j = 0; j < 3; j++) if (j != i && !src_[j].key.empty()) used.insert(h_.net_of(src_[j].key));   // v9.5r (5c.4): spares keep the network rule: one from a network the other sources do not hold first, else the nearest
          auto choose = [&](const std::vector<std::string> & v) {
              for (int pass = 0; pass < 2; pass++) for (auto & k : v) { if (slot_of(k) >= 0 || !h_.held(k, 0) || is_busy(k, t) || (pass == 0 && used.count(h_.net_of(k)))) continue;   // (round 526: a refusing member's hint)
                  return k; }
              return std::string(); };
          const std::string k = b3_choose(t, sp, choose);   // (round 922, 5c.19 B3 with rb3; the first spare of that key taken out, as before)
          if (!k.empty()) { sp.erase(std::find(sp.begin(), sp.end(), k)); take_source(t, i, k, false, b1); return; }
          sp.clear(); }
        lists_leave(t, i, b1); ver_++; h_.out(src_[i].key, F_UNOBSERVE, std::string());   // (v9.5r, 5c.4; round 922, 5c.19 B1 with rb1)
        const int rd = src_[i].redrawn + 1; src_[i] = Src(); src_[i].redrawn = rd;
        if (draw_.t0 < 0) start_draw(t, i);
    }
    // v9.5x (directory-spec 5c.8, DIR-I57): a source proves it gives the cards it lists. A mute source lists every key, beats every
    // 10 s, answers no GRAFT and pushes nothing: the hiding count sees nothing, and a salt both of whose sources are mutes never
    // brings a new card (D-01 at 20% mute: a head with three mute sources missed every joiner it ranked). Every 10 s, a source
    // that gave nothing asked of it in the last 60 s is asked for one card it listed (not its own: a liar gives its own; drawn);
    // three asks unanswered 5 s after them (counted once a second) replace it. An honest source holds every card it lists and
    // answers a GRAFT within its trip: one lost answer is asked again 10 s later
    void gives(double t) {
        for (int x = 0; x < 3; x++) { Src & X = src_[x]; if (X.key.empty()) continue;
            while (!X.asks.empty() && t - X.asks.front().first > c_.give_every_s + c_.give_grace_s) X.asks.pop_front();
            int miss = 0; double last = -1e18; for (auto & a : X.asks) { if (t - a.first < c_.give_grace_s) continue; if (a.first - last >= 1.0) { miss++; last = a.first; } }
            if (miss >= c_.give_misses) { n_no_give++; replace(t, x, "it gives no card it lists", false, false); continue; }   // (round 922: not a B1 leave, 5c.19 B1 rule 3)
            if (!h_.ask || t - X.t_gave < c_.give_every_s) continue;
            std::vector<std::string> ids; const std::string own = h_.kw(X.key); for (auto & L : X.lists) for (auto & id : L.second) if (id.compare(0, 32, own) != 0) ids.push_back(id);
            if (ids.empty()) continue; const std::string id = ids[(size_t) rng_->below(ids.size())];
            h_.ask(X.key, id); X.asks.push_back({ t, id }); if (X.asks.size() > 64) X.asks.pop_front(); n_asks++; }
    }
    void hiding(double t) {   // G.5 (f): per source, never per card
        if (h_.unix_now && std::fmod(h_.unix_now(), 3600.0) < c_.hide_quiet_s) return;   // (the hour's change: no hiding counted in its first 2 minutes)
        const uint32_t hr = (uint32_t) (h_.unix_now() / 3600.0);
        for (int x = 0; x < 3; x++) { Src & X = src_[x]; if (X.key.empty()) continue;
            std::set<std::string> others; for (int y = 0; y < 3; y++) if (y != x) for (auto & L : src_[y].lists) for (auto & id : L.second) others.insert(h_.ku(id.substr(0, 32)));
            int expect = 0, miss = 0;
            for (int s = 0; s < 3; s++) { if (!(X.salts & (1 << s))) continue; const std::string tg = top_target(h_.kw(me_), hr, s);
                const auto & L = X.lists[s]; std::set<std::string> in; std::map<std::string, int> per, yper; for (auto & id : L) { const std::string k = h_.ku(id.substr(0, 32)); in.insert(k); const std::string n = h_.net_of(k); per[n]++; if (h_.young(k)) yper[n]++; }   // (v9.5o: yper, the young cap)
                const std::string last32 = L.empty() ? std::string() : h_.k32(h_.ku(L.back().substr(0, 32)));
                for (auto & k : others) { if (k == X.key || !h_.held(k, 0)) continue; const double is = h_.since ? h_.since(k) : h_.issued(k); if (is < 0 || t - is < c_.hide_age_s) continue;   // v9.5q (5c.3): the key held 60 s, whatever its newest card's age
                    if (h_.room && !h_.room(k)) continue;   // v9.5o (directory-spec 5c.2, DIR-I41): a card with no room is rightly left out of a TOP
                    const bool within = (int) L.size() < c_.top_n || dirmeet::xor_closer(tg, h_.k32(k), last32); if (!within) continue;
                    if (!in.count(k) && per[h_.net_of(k)] >= c_.top_net) continue;   // (the network cap allows it no place)
                    if (!in.count(k) && h_.young(k) && yper[h_.net_of(k)] >= c_.top_young) continue;   // v9.5o (5c.2): nor the young cap
                    if (!in.count(k) && (int) L.size() >= c_.top_n && h_.last && h_.last(k)) continue;   // v9.5o (5c.2): a key the head saw DEAD twice goes last: out of a full TOP rightly
                    expect++; if (!in.count(k)) miss++; } }
            if (expect >= c_.hide_min && miss > c_.hide_share * expect) { if (++X.strikes >= c_.hide_strikes) { n_hiding++; X.strikes = 0; replace(t, x, "it hides", false, false); } }
            else X.strikes = 0; }
    }
    void measures(double t) {
        while (!meas_new_.empty() && t - meas_new_.front() >= 1.0) meas_new_.pop_front();
        int running = 0; for (auto & m : meas_) if (m.second.running) running++;
        for (auto & kv : meas_) { Meas & m = kv.second; if (!m.running || t - m.t_sent < c_.ping_wait_s) continue;   // a ping lost
            if (m.sent >= c_.pings + 2) { m.running = false; m.t_done = t; m.rtt = m.got.empty() ? 1e9 : median(m.got); running--; n_measured++; if (!m.heard) uh_silent(t, kv.first, m.t_start); continue; }   // (round 817, 5c.15: a silent measure)
            ping(t, kv.first, m); }
        if (c_.unheard) uh_cards(t);   // round 817 (5c.15 rule 5): a newer card of a silent key heard
        if (running >= c_.meas_at_once) return;
        for (auto & k : ranked_all_k()) {   // (round 817: the unheard keys measured too, so that they can be heard again)
            if (running >= c_.meas_at_once || (int) meas_new_.size() >= c_.meas_new_a_s) break;
            Meas & m = meas_[k]; if (m.running || t - m.t_done < again_s(k)) continue;
            const bool second = uh_second(k);
            m = Meas(); m.running = true; m.t_start = t; meas_new_.push_back(t); running++; ping(t, k, m);
            if (second) uh_control(t, k, running);   // round 817 (5c.15 rule 3): another key measured with it
        }
        if (c_.two_halves && !own_) for (auto & k : nh_extra()) {   // round 986c (5c.23): the kept and the named keys, under the same caps
            if (running >= c_.meas_at_once || (int) meas_new_.size() >= c_.meas_new_a_s) break;
            Meas & m = meas_[k]; if (m.running || t - m.t_done < again_s(k)) continue;
            m = Meas(); m.running = true; m.t_start = t; meas_new_.push_back(t); running++; ping(t, k, m);
        }
    }
    void ping(double t, const std::string & k, Meas & m) { m.nonce = rng_->bytes(8); m.t_sent = t; m.sent++; if (m.nonces.size() < 8) m.nonces.push_back(m.nonce); h_.out(k, F_MPING, m.nonce); }
    void pong(double t, const std::string & from, const std::string & b) {
        if (c_.two_halves && b.size() == 9) {   // round 986c (5c.23 (6), DIR-I159): nonce | busy; busy 1 ends the measure, the key last until its next re-measure
            if ((uint8_t) b[8] == 0) { pong(t, from, b.substr(0, 8)); return; }
            auto bt = meas_.find(from); if (bt == meas_.end() || !bt->second.running || b.compare(0, 8, bt->second.nonce) != 0) return;
            Meas & m = bt->second; m.running = false; m.t_done = t; m.rtt = -1; m.heard = true; t_pong_ = t; n_busy_in++; if (c_.unheard) uh_heard(t, from, "a busy answer");
            return; }
        auto it = meas_.find(from); if (it == meas_.end()) return; Meas & m = it->second;
        if (!m.running || b != m.nonce) {   // round 827 (5c.15 (1b)): an answer to an earlier MPING of the key's last measure (a slow answer, or a burst once a session still opening came up): heard, no trip taken
            if (c_.unheard && c_.uh_late && std::find(m.nonces.begin(), m.nonces.end(), b) != m.nonces.end()) { if (m.running) m.heard = true; t_pong_ = t; n_uh_late++; uh_heard(t, from, "a late answer"); }
            return; }
        m.heard = true; t_pong_ = t; if (c_.unheard) uh_heard(t, from, "its answer");   // round 817 (5c.15 rules 1, 3 and 5)
        if (m.sent > 1) m.got.push_back(t - m.t_sent);   // (the first only opened the short contact)
        if ((int) m.got.size() >= c_.pings - 1) { m.running = false; m.t_done = t; m.rtt = median(m.got); n_measured++; return; }
        ping(t, from, m);
    }
    static double median(std::vector<double> v) { std::sort(v.begin(), v.end()); return v[v.size() / 2]; }
    void prune(double t) {   // the store keeps P, the sources' cards and the current draw's
        for (auto it = busy_.begin(); it != busy_.end();) { if (it->second <= t) it = busy_.erase(it); else ++it; }   // (round 526: the hints past their time)
        std::set<std::string> keep; for (auto & k : ranked_all_k()) keep.insert(k); for (auto & s : src_) if (!s.key.empty()) keep.insert(s.key);   // (round 817: ranked_all, an unheard key's card kept, 5c.15 rule 4; round 819: the sources' part, which round 817's comment had swallowed, restored)
        for (auto & c : draw_.cand) for (auto & x : c.second) keep.insert(h_.ku(x.first.substr(0, 32)));
        for (const Draw * x : { &last_, &prev_ }) if (t - x->t_end <= c_.late_s + c_.draw_wait_s) for (auto & c : x->cand) for (auto & y : c.second) keep.insert(h_.ku(y.first.substr(0, 32)));   // v9.5r (5c.4): the last draw's, while a late answer may still come; v9.5s (5c.5): the last two
        for (auto & s : src_) for (auto & L : s.lists) for (auto & id : L.second) keep.insert(h_.ku(id.substr(0, 32)));   // v9.5r (5c.4): every key a held list names (the ranked set is kept a second: a card fetched within it was dropped on arrival)
        for (auto & L : old_) for (auto & id : L.second) keep.insert(h_.ku(id.substr(0, 32)));
        for (auto & K : kept_) for (auto & L : K) for (auto & id : L.second.ids) keep.insert(h_.ku(id.substr(0, 32)));   // (round 922, 5c.19 B1 rule 5: the slots' kept lists)
        for (auto & sp : spares_) for (auto & k : sp.second) keep.insert(k);
        for (auto & k : h_.known()) keep.insert(k);
        if (c_.two_halves) { for (auto & kv : named_) keep.insert(kv.first); for (auto & kv : kview_) keep.insert(kv.first); }   // round 986c (5c.23): the named and the kept keys' cards
        for (auto & k : h_.store()) if (!keep.count(k)) h_.drop(t, k);
        for (auto it = meas_.begin(); it != meas_.end();) { if (!keep.count(it->first) && !it->second.running) { uh_forget(it->first); it = meas_.erase(it); } else ++it; }   // (round 817, 5c.15 rule 6)
    }
};

// ---- v9.5o: the selftest HD (mt-node's; directory-spec 5c.2, DIR-I41): a head's Observer in memory, three sources given; the
// other two list four members with room and four without; X lists the four with room: no strike in four checks; X then leaves
// the four with room out (a hider): replaced after three
inline bool hide_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    ViewConf c; Observer H; dirmeet::Drbg rng; rng.seed("hide-selftest"); const double u0 = 1794960000.0 + 600.0;   // (10 minutes into an hour: past the first 2)
    double now = 0; std::vector<std::string> out_to;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    std::vector<std::string> room = { "m1", "m2", "m3", "m4" }, full = { "z1", "z2", "z3", "z4" }, all = room; all.insert(all.end(), full.begin(), full.end());
    Observer::Hooks h;
    h.out = [&](const std::string & to, uint8_t, const std::string &) { out_to.push_back(to); };
    h.entries = []() { return std::vector<std::string>(); }; h.known = []() { return std::vector<std::string>(); };
    h.held = [&](const std::string & k, uint64_t) { return std::find(all.begin(), all.end(), k) != all.end(); };
    h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
    h.issued = [](const std::string &) { return 0.0; }; h.fetch = [](const std::string &, const std::string &) {};
    h.store = [&]() { return all; }; h.drop = [](double, const std::string &) {};
    h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    h.k32 = [](const std::string & k) { return dirmeet::b2b(k); }; h.unix_now = [&]() { return u0 + now; }; h.note = [](double, const std::string &) {};
    h.room = [](const std::string & k) { return k[0] != 'z'; };
    H.setup(c, h, "head", &rng); H.set_sources(0.0, { "sa", "sb", "sc" });
    auto top = [&](const std::string & from, int salt, const std::vector<std::string> & keys) {
        std::string m(1, (char) salt); dirmeet::put_le(m, 8, 2); dirmeet::put_le(m, 4, 2); m += std::string(16, '\0'); m.push_back((char) keys.size());
        for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); } H.frame(now, from, F_TOP, m); };
    auto feed = [&](const std::vector<std::string> & xa) { top("sa", 0, xa); top("sa", 1, xa); top("sb", 1, all); top("sb", 2, all); top("sc", 2, all); top("sc", 0, all); };
    now = 60.0; feed(room); H.tick(now);   // (the cards 60 s old from here: 5c's age)
    for (int i = 0; i < 4; i++) { now = 101.0 + 10.0 * i; feed(room); H.tick(now); }   // honest X: the four with room
    if (H.n_hiding != 0 || H.sources()[0] != "sa") return bad("an honest source that left out cards with no room was counted as hiding (DIR-I41)");
    for (int i = 0; i < 4; i++) { now = 141.0 + 10.0 * i; feed({ "z1" }); H.tick(now); }   // a hider: none of the four with room (one full card in their place)
    if (H.n_hiding < 1 || H.sources()[0] == "sa") return bad("a source that hides members with room was not replaced after three strikes");
    return true;
}

// ---- v9.5q: the selftest HA (mt-node's; directory-spec 5c.3): a head's Observer in memory, three sources given, every
// card re-issued 10 s ago; the other two list four members; X lists none of them: held 100 s, X is replaced after three
// strikes; held 30 s, no strike
inline bool age_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    for (int held_s : { 30, 100 }) {
        ViewConf c; Observer H; dirmeet::Drbg rng; rng.seed("age-selftest"); const double u0 = 1794960000.0 + 600.0; double now = 0;   // (10 minutes into an hour: past the first 2)
        auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
        std::vector<std::string> mem = { "m1", "m2", "m3", "m4" };
        Observer::Hooks h;
        h.out = [](const std::string &, uint8_t, const std::string &) {};
        h.entries = []() { return std::vector<std::string>(); }; h.known = []() { return std::vector<std::string>(); };
        h.held = [&](const std::string & k, uint64_t) { return k == "z1" || std::find(mem.begin(), mem.end(), k) != mem.end(); };
        h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
        h.issued = [&](const std::string &) { return now - 10.0; };   // every card re-issued 10 s ago
        h.since = [&](const std::string &) { return now - (double) held_s; };
        h.fetch = [](const std::string &, const std::string &) {}; h.store = [&]() { return mem; }; h.drop = [](double, const std::string &) {};
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.k32 = [](const std::string & k) { return dirmeet::b2b(k); }; h.unix_now = [&]() { return u0 + now; }; h.note = [](double, const std::string &) {};
        H.setup(c, h, "head", &rng); H.set_sources(0.0, { "sa", "sb", "sc" });
        auto top = [&](const std::string & from, int salt, const std::vector<std::string> & keys) {
            std::string m(1, (char) salt); dirmeet::put_le(m, 8, 2); dirmeet::put_le(m, 4, 2); m += std::string(16, '\0'); m.push_back((char) keys.size());
            for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); } H.frame(now, from, F_TOP, m); };
        for (int i = 0; i < 5; i++) { now = 101.0 + 10.0 * i; top("sa", 0, { "z1" }); top("sa", 1, { "z1" }); top("sb", 1, mem); top("sb", 2, mem); top("sc", 2, mem); top("sc", 0, mem); H.tick(now); }
        if (held_s == 30 && (H.n_hiding != 0 || H.sources()[0] != "sa")) return bad("a source was counted hiding keys held under 60 s");
        if (held_s == 100 && (H.n_hiding < 1 || H.sources()[0] == "sa")) return bad("a source that hides keys held 100 s (their newest cards 10 s old) was not replaced after three strikes");
    }
    return true;
}

// ---- the selftest HV (mt-node's; directory-spec 5c): a TOP of 16 from a 40-card store for a fixed target, ordered by XOR, 2 a
// network; the same 16 from two stores holding the same cards in another order; a young key's cap; a SAMPLE answer for fixed
// targets (its 2 nearest each, zeros when the store is short)
inline bool selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    std::vector<Cand> a; for (int i = 0; i < 40; i++) { Cand c; c.key = "k" + std::to_string(i); c.k32 = dirmeet::b2b(c.key); c.net = "n" + std::to_string(i % 10); c.young = i % 7 == 0; a.push_back(c); }
    const std::string tg = top_target(std::string(32, 'H'), 498600, 1);
    const auto L = top_of(tg, a, 16, 2, 1);
    if (L.size() != 16) return bad("a TOP of 16 from a 40-card store is not 16 long");
    std::map<std::string, Cand> by; for (auto & c : a) by[c.key] = c;
    for (size_t i = 1; i < L.size(); i++) if (!dirmeet::xor_closer(tg, by[L[i - 1]].k32, by[L[i]].k32)) return bad("a TOP is not ordered by XOR to its target");
    { std::map<std::string, int> per, yper; for (auto & k : L) { per[by[k].net]++; if (by[k].young) yper[by[k].net]++; }
      for (auto & p : per) if (p.second > 2) return bad("a TOP holds more than 2 of one network");
      for (auto & p : yper) if (p.second > 1) return bad("a TOP holds more than 1 young key of one network"); }
    { std::vector<Cand> b = a; std::reverse(b.begin(), b.end()); if (top_of(tg, b, 16, 2, 1) != L) return bad("two stores with the same cards give two TOPs"); }
    { std::vector<Cand> b = a; for (auto & x : b) if (x.key == L[0]) x.last = true;   // 03.9: a key seen DEAD twice in an hour goes last
      const auto L2 = top_of(tg, b, 16, 2, 1); for (auto & k : L2) if (k == L[0]) return bad("a key marked last is still among a full TOP's 16 (03.9)");
      std::vector<Cand> few; for (auto & x : b) if (x.key == L[0] || x.key == L[1] || x.key == L[2]) few.push_back(x);
      const auto L3 = top_of(tg, few, 16, 2, 1); if (L3.size() != 3 || L3.back() != L[0]) return bad("a key marked last is not last in a short TOP (03.9)"); }
    { std::vector<Cand> all; for (auto & c : a) { Cand x = c; x.net.clear(); x.young = false; all.push_back(x); }   // no cap: the 16 nearest exactly
      std::vector<Cand> s = all; std::sort(s.begin(), s.end(), [&](const Cand & p, const Cand & q) { return dirmeet::xor_closer(tg, p.k32, q.k32); });
      const auto L2 = top_of(tg, all, 16, 2, 1); for (size_t i = 0; i < 16; i++) if (L2[i] != s[i].key) return bad("a TOP without networks is not the 16 nearest"); }
    { std::vector<std::pair<std::string, std::string>> st; for (int i = 0; i < 5; i++) { std::string id = a[(size_t) i].k32; dirmeet::put_le(id, 100 + i, 8); st.push_back({ a[(size_t) i].k32, id }); }
      const std::vector<std::string> tgs = { dirmeet::b2b("t1"), dirmeet::b2b("t2") }; const std::string r = sample_reply(tgs, st);
      if (r.size() != 1 + 2 * 2 * ID_B || (uint8_t) r[0] != 2) return bad("a SAMPLE answer's size");
      for (int t = 0; t < 2; t++) { std::vector<std::pair<std::string, std::string>> v = st; std::sort(v.begin(), v.end(), [&](const std::pair<std::string, std::string> & p, const std::pair<std::string, std::string> & q) { return dirmeet::xor_closer(tgs[(size_t) t], p.first, q.first); });
          for (int j = 0; j < 2; j++) if (r.compare(1 + ((size_t) t * 2 + (size_t) j) * ID_B, ID_B, v[(size_t) j].second) != 0) return bad("a SAMPLE answer does not name the 2 nearest"); }
      const std::string r1 = sample_reply(tgs, std::vector<std::pair<std::string, std::string>>(st.begin(), st.begin() + 1));
      if (r1.compare(1 + ID_B, ID_B, std::string(ID_B, '\0')) != 0) return bad("a SAMPLE answer of a short store is not zero-filled"); }
    return true;
}

// ---- v9.5r: the selftest VW (mt-node's; directory-spec 5c.4): a head's Observer in memory. (1) Three sources given; x1 is
// listed only by sa's salt 0, y1 only by sb's salt 1: sa replaced (its salts answered by sc and sb), x1 leaves the ranked
// set; sb replaced too (salt 1 answered by nobody), y1 stays; (2) a key listed whose card came after the ranked set was
// computed is kept by the prune; (3) entries e1 (fake keys) and e2 (keys at the targets, answering 7 s after the draw
// ended): the disagreement said, and 2 s later the three slots hold e2's keys
inline bool draw_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const double U0 = 1794960000.0 + 600.0; double now = 0; bool fetch_holds = true;   // (10 minutes into an hour: past the first 2)
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    std::set<std::string> held; std::vector<std::string> dropped; std::map<std::string, std::string> k32m; int notes = 0;
    std::vector<std::pair<std::string, std::string>> samples;
    auto hooks = [&](const std::vector<std::string> & entries) { Observer::Hooks h;
        h.out = [&samples](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_SAMPLE) samples.push_back({ to, b }); };
        h.entries = [entries]() { return entries; }; h.known = []() { return std::vector<std::string>(); };
        h.held = [&held](const std::string & k, uint64_t) { return held.count(k) > 0; };
        h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
        h.issued = [&now](const std::string &) { return now - 100.0; };
        h.fetch = [&held, &fetch_holds, ku](const std::string &, const std::string & id) { if (fetch_holds) held.insert(ku(id.substr(0, 32))); };
        h.store = [&held]() { return std::vector<std::string>(held.begin(), held.end()); };
        h.drop = [&dropped, &held](double, const std::string & k) { dropped.push_back(k); held.erase(k); };
        h.kw = kw; h.ku = ku; h.k32 = [&k32m](const std::string & k) { auto it = k32m.find(k); return it != k32m.end() ? it->second : dirmeet::b2b(k); };
        h.unix_now = [&now, U0]() { return U0 + now; }; h.note = [&notes](double, const std::string &) { notes++; }; return h; };
    auto top = [&](Observer & H, const std::string & from, int salt, const std::vector<std::string> & keys) {
        std::string m(1, (char) salt); dirmeet::put_le(m, 8, 2); dirmeet::put_le(m, 4, 2); m += std::string(16, '\0'); m.push_back((char) keys.size());
        for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); } H.frame(now, from, F_TOP, m); };
    auto in = [](const std::vector<std::string> & v, const std::string & k) { return std::find(v.begin(), v.end(), k) != v.end(); };
    {   ViewConf c; Observer H; dirmeet::Drbg rng; rng.seed("vw-selftest-1"); H.setup(c, hooks({}), "head", &rng);
        for (auto k : { "sa", "sb", "sc", "k1", "k2", "x1", "y1" }) held.insert(k);
        H.set_sources(0.0, { "sa", "sb", "sc" }); now = 1.0;
        top(H, "sa", 0, { "k1", "x1" }); top(H, "sa", 1, { "k1" }); top(H, "sb", 1, { "k1", "y1" }); top(H, "sb", 2, { "k2" }); top(H, "sc", 2, { "k2" }); top(H, "sc", 0, { "k1" });
        if (!in(H.ranked(), "x1") || !in(H.ranked(), "y1")) return bad("the lists' keys not ranked (the selftest's own frames)");
        now = 2.0; H.key_gone(now, "sa"); if (in(H.ranked(), "x1")) return bad("a replaced source's list kept for a salt its other source answers");
        now = 3.0; H.key_gone(now, "sb"); if (!in(H.ranked(), "y1")) return bad("a replaced source's list of a salt no other source answers not kept"); }
    {   ViewConf c; Observer H; dirmeet::Drbg rng; rng.seed("vw-selftest-2"); held.clear(); dropped.clear(); H.setup(c, hooks({}), "head", &rng);
        for (auto k : { "sa", "sb", "sc", "k1", "k2" }) held.insert(k);
        H.set_sources(0.0, { "sa", "sb", "sc" }); now = 1.0; fetch_holds = false;
        top(H, "sa", 0, { "k1" }); top(H, "sa", 1, { "k1" }); top(H, "sb", 1, { "k1" }); top(H, "sb", 2, { "k2" }); top(H, "sc", 2, { "k2", "z1" }); top(H, "sc", 0, { "k1" });
        if (in(H.ranked(), "z1")) return bad("a key ranked before its card came (the selftest's own state)");
        held.insert("z1"); fetch_holds = true; now = 1.5; H.tick(now);
        if (in(dropped, "z1")) return bad("the prune dropped a listed key whose card came after the ranked set was computed"); }
    {   ViewConf c; Observer G; dirmeet::Drbg rng; rng.seed("vw-selftest-3"); held.clear(); dropped.clear(); samples.clear(); notes = 0;
        G.setup(c, hooks({ "e1", "e2" }), "head", &rng); G.start(0.0); now = 1.0; G.tick(now);
        std::string tb; for (auto & s : samples) if (s.first == "e1") tb = s.second;
        if (tb.size() != 1 + 4 * 32 || (uint8_t) tb[0] != 4) return bad("a full draw's SAMPLE to an entry not sent (the selftest's own state)");
        std::vector<std::string> tg; for (int i = 0; i < 4; i++) tg.push_back(tb.substr(1 + 32 * (size_t) i, 32));
        for (int i = 0; i < 4; i++) { k32m["h" + std::to_string(i)] = tg[(size_t) i]; std::string g = tg[(size_t) i]; g[31] = (char) (g[31] ^ 1); k32m["g" + std::to_string(i)] = g; }
        auto reply = [&](const std::string & p1, const std::string & p2) { std::string r(1, '\4'); for (int i = 0; i < 4; i++) for (const std::string & pf : { p1, p2 }) { r += kw(pf + std::to_string(i)); dirmeet::put_le(r, 1, 8); } return r; };
        now = 1.1; G.frame(now, "e1", F_SAMPLE_REPLY, reply("f", "q"));
        for (now = 1.5; now <= 3.51; now += 0.5) G.tick(now);
        { const auto s = G.sources(); for (auto & k : s) if (k.empty() || k[0] == 'h' || k[0] == 'g') return bad("the first draw's sources not taken from the answer that came (the selftest's own state)"); }
        now = 10.0; G.frame(now, "e2", F_SAMPLE_REPLY, reply("h", "g"));
        if (notes < 1) return bad("an entry's late answer that disagrees not said");
        for (now = 10.5; now <= 12.51; now += 0.5) G.tick(now);
        const auto s = G.sources(); if (s.size() != 3 || s[0] != "h0" || s[1] != "h1" || s[2] != "h2") return bad("a late answer's nearer keys not taken 2 s after the disagreement"); }
    return true;
}

// ---- round 817: the selftest UH (mt-node's VW line; directory-spec 5c.15, DIR-I104): a head in its own mode (5c.9) measuring a,
// b and c, which answer, and d, which never does. (A) b silent from its next measure: measured again 30 s after, with a control:
// out of P, d never; (B) a newer card of b: back in P; (C) nobody answers (the head's own way out): nobody out, the doubts
// counted; (D) `unheard` false: b stays in P; (G) round 827 (5c.15 (1b)): b answering every MPING 15 s late, in a burst after its
// measure's end (a session still opening), is never aged with `uh_late` and its late answers counted; with it false (v9.8i's code) b ages
inline bool unheard_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    if (ViewConf().unheard) return bad("(F) round 821: 5c.15 on by default (decision 266: off until tests owed 299's mend)");
    for (int pass = 0; pass < 2; pass++) {
        double now = 0; std::set<std::string> ans = { "a", "b", "c" }; std::map<std::string, double> iss; std::vector<std::pair<std::string, std::string>> pend; int notes = 0;
        Observer::Hooks h;
        h.out = [&pend](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_MPING) pend.push_back({ to, b }); };
        h.held = [](const std::string &, uint64_t) { return true; };
        h.issued = [&iss](const std::string & k) { auto it = iss.find(k); return it != iss.end() ? it->second : 0.0; };
        h.note = [&notes](double, const std::string &) { notes++; };
        ViewConf c; c.unheard = pass == 0; Observer G; dirmeet::Drbg rng; rng.seed(pass ? "uh-selftest-1" : "uh-selftest-0"); G.setup(c, h, "head", &rng);
        G.own_ranked(0, { "a", "b", "c", "d" }, 4, 4);
        auto in = [](const std::vector<std::string> & v, const char * k) { return std::find(v.begin(), v.end(), std::string(k)) != v.end(); };
        auto run = [&](double until) { for (; now < until; now += 0.5) { G.tick(now); auto pp = pend; pend.clear(); for (auto & x : pp) if (ans.count(x.first)) G.frame(now, x.first, F_MPONG, x.second); } };
        run(60);   // every key measured once: a, b and c answered, d never
        if (G.ranked().size() != 4 || G.unheard_now() != 0) return bad("the first measures changed P (UH)");
        ans.erase("b"); run(700);   // b's next measure at about 540 s: silent; again 30 s later, with a control: unheard
        if (pass == 1) { if (!in(G.ranked(), "b") || G.n_unheard != 0 || G.n_uh_ctl != 0) return bad("(D) `unheard` false: b out of P, or a control measured (UH)"); continue; }
        if (in(G.ranked(), "b") || !in(G.ranked(), "a") || !in(G.ranked(), "d") || G.n_unheard != 1 || G.n_uh_ctl < 1 || G.unheard_now() != 1) return bad("(A) b silent by two measures, the second with a control, not out of P alone (5c.15 rules 1-4)");
        iss["b"] = now; run(now + 2);   // (B) a newer card of b
        if (!in(G.ranked(), "b") || G.n_reheard != 1 || G.unheard_now() != 0) return bad("(B) a newer card of b does not bring it back (5c.15 rule 5)");
        ans.clear(); run(now + 1200);   // (C) nobody answers: the head's own way out broken
        if (G.unheard_now() != 0 || G.n_unheard != 1 || G.n_uh_doubt < 1) return bad("(C) a key aged while no other key answered, or no doubt counted (5c.15 rule 3, DIR-I104)");
        if (notes < 2) return bad("the first unheard key and the first heard again not said");
    }
    for (int late = 1; late >= 0; late--) {   // (G) round 827 (5c.15 (1b))
        double now = 0; const std::set<std::string> ans = { "a", "b", "c" }; std::vector<std::pair<std::string, std::string>> pend; std::vector<std::pair<double, std::pair<std::string, std::string>>> slow; bool b_slow = false;
        Observer::Hooks h;
        h.out = [&pend](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_MPING) pend.push_back({ to, b }); };
        h.held = [](const std::string &, uint64_t) { return true; };
        h.issued = [](const std::string &) { return 0.0; };
        h.note = [](double, const std::string &) {};
        ViewConf c; c.unheard = true; c.uh_late = late == 1; Observer G; dirmeet::Drbg rng; rng.seed("uh-selftest-g"); G.setup(c, h, "head", &rng);
        G.own_ranked(0, { "a", "b", "c", "d" }, 4, 4);
        auto run = [&](double until) { for (; now < until; now += 0.5) { G.tick(now);
            for (size_t i = 0; i < slow.size();) { if (slow[i].first <= now) { G.frame(now, slow[i].second.first, F_MPONG, slow[i].second.second); slow.erase(slow.begin() + (std::ptrdiff_t) i); } else i++; }
            auto pp = pend; pend.clear(); for (auto & x : pp) { if (!ans.count(x.first)) continue; if (b_slow && x.first == "b") slow.push_back({ now + 15.0, x }); else G.frame(now, x.first, F_MPONG, x.second); } } };
        run(60); if (G.ranked().size() != 4 || G.unheard_now() != 0) return bad("(G) the first measures changed P (the selftest's own state)");
        b_slow = true; run(1300);   // b's measures at about 540 s and 1080 s: every answer 15 s after its MPING, after the measure's end
        const auto rk = G.ranked(); const bool b_in = std::find(rk.begin(), rk.end(), std::string("b")) != rk.end();
        if (late == 1 && (G.n_unheard != 0 || !b_in || G.n_uh_late < 1)) return bad("(G) b answering every MPING 15 s late aged, or no late answer counted (5c.15 (1b))");
        if (late == 0 && (G.n_unheard < 1 || G.n_uh_late != 0)) return bad("(G) uh_late false: b's late answers taken (v9.8i's code ages b)");
    }
    {   // (E) round 819: the prune keeps the head's sources' cards (5c's store rule: P, the sources' cards, the draws'), the part of
        // prune()'s line that round 817's comment had swallowed; a card nothing names goes
        std::set<std::string> held = { "sa", "sb", "sc", "x1" }; std::vector<std::string> dropped;
        auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
        Observer::Hooks h;
        h.out = [](const std::string &, uint8_t, const std::string &) {};
        h.entries = []() { return std::vector<std::string>(); }; h.known = []() { return std::vector<std::string>(); };
        h.held = [&held](const std::string & k, uint64_t) { return held.count(k) > 0; };
        h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
        h.issued = [](const std::string &) { return 0.0; }; h.fetch = [](const std::string &, const std::string &) {};
        h.store = [&held]() { return std::vector<std::string>(held.begin(), held.end()); };
        h.drop = [&dropped, &held](double, const std::string & k) { dropped.push_back(k); held.erase(k); };
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.k32 = [](const std::string & k) { return dirmeet::b2b(k); }; h.unix_now = []() { return 1794960000.0 + 600.0; }; h.note = [](double, const std::string &) {};
        h.room = [](const std::string &) { return true; };
        ViewConf c; Observer G; dirmeet::Drbg rng; rng.seed("uh-selftest-e"); G.setup(c, h, "head", &rng); G.set_sources(0.0, { "sa", "sb", "sc" });
        for (double t = 0; t <= 10.5; t += 0.5) G.tick(t);   // two prunes (at 0 s and 10 s)
        if (!held.count("sa") || !held.count("sb") || !held.count("sc")) return bad("(E) the prune let a source's card go (5c's store rule; the line round 819 restored)");
        if (held.count("x1")) return bad("(E) the prune kept a card nothing names");
    }
    return true;
}

// ---- v9.5s: the selftest L2 (mt-node's; directory-spec 5c.5, DIR-I47): a head's Observer in memory with two entries; e1
// answers the first (full) draw at once with two ids a target, e2 not (a relayed opening). The first slot's source and its
// spares are made to leave one by one until a slot's draw (two targets) begins; e1 answers it. e2's answer to the first
// draw then comes after the second ended (pass 0) or while it runs (pass 1): each time it is read against the first draw,
// its disagreement said, and 2 s later the three slots take its nearer keys (v9.5r refused it both times: its target
// count is not the second draw's)
inline bool late2_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const double U0 = 1794960000.0 + 600.0;   // (10 minutes into an hour: past the first 2)
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    for (int pass = 0; pass < 2; pass++) {
        double now = 0; std::set<std::string> held; std::map<std::string, std::string> k32m; int notes = 0;
        std::vector<std::pair<std::string, std::string>> samples;
        Observer::Hooks h;
        h.out = [&samples](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_SAMPLE) samples.push_back({ to, b }); };
        h.entries = []() { return std::vector<std::string>{ "e1", "e2" }; }; h.known = []() { return std::vector<std::string>(); };
        h.held = [&held](const std::string & k, uint64_t) { return held.count(k) > 0; };
        h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
        h.issued = [&now](const std::string &) { return now - 100.0; };
        h.fetch = [&held, ku](const std::string &, const std::string & id) { held.insert(ku(id.substr(0, 32))); };
        h.store = [&held]() { return std::vector<std::string>(held.begin(), held.end()); };
        h.drop = [&held](double, const std::string & k) { held.erase(k); };
        h.kw = kw; h.ku = ku; h.k32 = [&k32m](const std::string & k) { auto it = k32m.find(k); return it != k32m.end() ? it->second : dirmeet::b2b(k); };
        h.unix_now = [&now, U0]() { return U0 + now; }; h.note = [&notes](double, const std::string &) { notes++; };
        ViewConf c; Observer G; dirmeet::Drbg rng; rng.seed(pass ? "l2-selftest-1" : "l2-selftest-0"); G.setup(c, h, "head", &rng);
        auto sample_to = [&samples](const std::string & to, size_t n) { std::string tb; for (auto & s : samples) if (s.first == to && s.second.size() == 1 + 32 * n && (uint8_t) s.second[0] == n) tb = s.second; return tb; };
        auto reply = [&](size_t n, const std::string & p1, const std::string & p2) { std::string r(1, (char) n); for (size_t i = 0; i < n; i++) for (const std::string & pf : { p1, p2 }) { r += kw(pf + std::to_string(i)); dirmeet::put_le(r, 1, 8); } return r; };
        G.start(0.0); now = 1.0; G.tick(now);
        const std::string tb = sample_to("e1", 4); if (tb.empty()) return bad("a full draw's SAMPLE to an entry not sent (the selftest's own state)");
        for (int i = 0; i < 4; i++) { const std::string tg = tb.substr(1 + 32 * (size_t) i, 32); k32m["h" + std::to_string(i)] = tg; std::string g = tg; g[31] = (char) (g[31] ^ 1); k32m["g" + std::to_string(i)] = g; }
        now = 1.1; G.frame(now, "e1", F_SAMPLE_REPLY, reply(4, "f", "q"));
        for (now = 1.5; now <= 3.51; now += 0.5) G.tick(now);
        { const auto s = G.sources(); for (auto & k : s) if (k.empty() || k[0] == 'h' || k[0] == 'g') return bad("the first draw's sources not taken from the answer that came (the selftest's own state)"); }
        samples.clear(); now = 4.0;
        for (int k = 0; k < 8 && !G.sources()[0].empty(); k++) G.key_gone(now, G.sources()[0]);   // the first slot's source and its spares leave: a slot's draw
        const std::string t2 = sample_to("e1", 2); if (!G.sources()[0].empty() || t2.empty()) return bad("a slot's draw did not begin when its spares were used up (the selftest's own state)");
        now = 4.1; G.frame(now, "e1", F_SAMPLE_REPLY, reply(2, "p", "r"));
        for (int q = 9; q <= 13; q++) { now = 0.5 * q; if (pass == 1 && q == 10) G.frame(now, "e2", F_SAMPLE_REPLY, reply(4, "h", "g")); G.tick(now); }   // (pass 1: e2's answer at 5.0 s, while the slot's draw runs)
        if (G.sources()[0].empty()) return bad("the slot's draw took no source (the selftest's own state)");
        if (pass == 0) { now = 7.0; G.frame(now, "e2", F_SAMPLE_REPLY, reply(4, "h", "g")); }   // after it ended
        if (notes < 1) return bad(pass ? "an answer to the first draw coming while a second runs not read against the first" : "an answer to the first of the last two draws not read against it");
        for (now += 0.5; now <= 9.51; now += 0.5) G.tick(now);
        const auto s = G.sources(); if (s.size() != 3 || s[0] != "h0" || s[1] != "h1" || s[2] != "h2") return bad("the first draw not finished again over the late answer 2 s after its disagreement");
    }
    return true;
}

// ---- v9.5u: the selftest FT (mt-node's; directory-spec 5c.6, DIR-I47 restated): a head's Observer in memory; its first full
// draw gets no answer in time and ends with no source, so a second full draw begins at the retry (10 s after the first
// ended) while the first still owes its entries. (0) One entry: its answer to the second draw, coming while the second
// runs, read against the second: the three slots take its nearest keys when it ends (v9.5t read it against the first: no
// source). (1) Two entries: e2's late answer to the first draw, coming while the second also owes it, read against the
// first by its fit; e1's answer to the second, then its late answer to the first, each read against its own: the second
// ends at 2 s over e1's answer, the first draw's disagreement is said and 2 s later its targets re-picked (v9.5t read each
// of e1's against the other draw). (2) One entry holding no card: its empty answer fits both draws alike and is read
// against the newest: the second draw ends at once and the next begins 10 s later (v9.5t: the second ended at 2 s)
// ---- round 722: the selftest TA (mt-node's; directory-spec 5c.14, DIR-I97): a member serving one observer. (A) Its first TOP of
// salt 0 lists k1-k6: the ALIVEs of k1, k2, k3, k5 and k6 (incarnation >= 1; k4 has none) go first, in two UPDATE frames (4 + 1),
// before the TOP; (B) its OBSERVE again, now for salts 0 and 1 over a store of k1 and k7: the five sent once go once more (D), then
// k7's, new to it, once (k1 went already); (C) a TOP that keeps its keys sends none; (D) the next OBSERVE sends k7's second copy
// alone, the one after it nothing; (E) k2 back in the lists after it left them: its ALIVE goes again, once; (F) top_alive false:
// no UPDATE at all
inline bool alive_top_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    for (int off = 0; off < 2; off++) {
        std::vector<std::pair<uint8_t, std::string>> fr; Serve::Hooks sh; std::vector<std::string> store = { "k1", "k2", "k3", "k4", "k5", "k6", "k7" };
        auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
        sh.out = [&fr](const std::string &, uint8_t ty, const std::string & b) { fr.push_back({ ty, b }); };
        sh.cands = [&store, kw](const std::string &) { std::vector<Cand> v; for (auto & k : store) { Cand c; c.key = k; c.k32 = kw(k); v.push_back(c); } return v; };
        sh.id_of = [kw](const std::string & k) { std::string id = kw(k); dirmeet::put_le(id, 1, 8); return id; };
        sh.kw = kw; sh.unix_now = []() { return 1794960600.0; }; sh.net_of = [](const std::string &) { return std::string(); };
        sh.alive_of = [](const std::string & k) { return k == "k4" ? std::string() : std::string(142, (char) k[1]); };
        ViewConf c; c.top_alive = off == 0; c.top_n = 6; Serve S; dirmeet::Drbg rng; rng.seed("alive-top"); S.setup(c, sh, &rng);
        auto recs = [&fr](size_t from) { std::string ks; int frames = 0; for (size_t i = from; i < fr.size(); i++) if (fr[i].first == F_UPDATE) { frames++; const size_t n = (uint8_t) fr[i].second[0];
            if (fr[i].second.size() != 1 + 142 * n) return std::string("?/?"); for (size_t j = 0; j < n; j++) ks += fr[i].second[1 + 142 * j]; } return ks + "/" + std::to_string(frames); };
        store = { "k1", "k2", "k3", "k4", "k5", "k6" }; size_t m0 = fr.size(); S.observe(0.0, "o1", 6, 1);
        if (off) { if (S.n_alive_top || recs(0) != "/0") return bad("(F) top_alive false sent an ALIVE"); continue; }
        { std::string r = recs(m0); std::string ks = r.substr(0, r.find('/')); std::sort(ks.begin(), ks.end()); if (ks != "12356" || r.substr(r.find('/')) != "/2") return bad("(A) a first TOP's keys did not go as their ALIVEs (k4 none) in two UPDATE frames");
          size_t lt = 0, lu = 0; for (size_t i = m0; i < fr.size(); i++) { if (fr[i].first == F_TOP) lt = i; if (fr[i].first == F_UPDATE) lu = i; } if (!(lu < lt)) return bad("(A) the ALIVEs did not go before the TOP"); }
        store = { "k1", "k7" }; size_t m1 = fr.size(); S.observe(1.0, "o1", 6, 3);
        { std::string r = recs(m1); std::string ks = r.substr(0, r.find('/')); std::sort(ks.begin(), ks.end());
          if (ks != "123567") return bad("(B)/(D) a renewal's second copies (k1, k2, k3, k5, k6) and the new k7 not sent as specified"); }
        size_t m2 = fr.size(); S.observe(2.0, "o1", 6, 3); { std::string r = recs(m2); std::string ks = r.substr(0, r.find('/')); if (ks.find('7') == std::string::npos || ks.size() != 1) return bad("(D) the next renewal sent other than k7's second copy"); }
        size_t m3 = fr.size(); S.observe(3.0, "o1", 6, 3); if (recs(m3).substr(0, recs(m3).find('/')) != "") return bad("(C)/(D) a third copy or a kept key's ALIVE sent");
        store = { "k1", "k7", "k2" }; size_t m4 = fr.size(); S.observe(4.0, "o1", 6, 3); { std::string r = recs(m4); if (r.substr(0, r.find('/')) != "2" && r.substr(0, r.find('/')) != "22") return bad("(E) k2 back in the lists: its ALIVE not sent again"); }
    }
    return true;
}
// ---- round 526: the selftest PACE (mt-node's; directory-spec 5c.12, DIR-I77): a slot refused by three in a row waits 60 s, then
// 120 s; its source's TOP ends the wait; a refusing member's hint kept; a full member's refusal says the seconds to its first lapse
inline bool pace_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    {   // the member's side: six observers at 0-5 s, a seventh at 100 s refused with 50 (0 + 150 - 100)
        std::vector<std::pair<std::string, std::string>> tops; Serve::Hooks sh;
        sh.out = [&tops](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_TOP) tops.push_back({ to, b }); };
        sh.cands = [](const std::string &) { return std::vector<Cand>(); }; sh.id_of = [](const std::string &) { return std::string(); };
        sh.kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; }; sh.unix_now = []() { return 1794960600.0; };
        sh.net_of = [](const std::string & k) { return "n-" + k; };
        ViewConf c; Serve S; dirmeet::Drbg rng; rng.seed("pace-serve"); S.setup(c, sh, &rng);
        for (int i = 0; i < 6; i++) S.observe((double) i, "o" + std::to_string(i), 16, 1);
        tops.clear(); S.observe(100.0, "o9", 16, 1);
        if (tops.size() != 1 || tops[0].second.size() != 22 || (uint8_t) tops[0].second[0] != SALT_REFUSED || dirmeet::get_le((const uint8_t *) tops[0].second.data() + 1, 2) != 50) return bad("a full member's refusal does not say 50 s (its first observer's lapse)");
    }
    const double U0 = 1794960000.0 + 600.0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    double now = 0; std::set<std::string> held; std::vector<std::pair<std::string, std::string>> samples;
    Observer::Hooks h;
    h.out = [&samples](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_SAMPLE) samples.push_back({ to, b }); };
    h.entries = []() { return std::vector<std::string>{ "e1", "e2" }; }; h.known = []() { return std::vector<std::string>(); };
    h.held = [&held](const std::string & k, uint64_t) { return held.count(k) > 0; };
    h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
    h.issued = [&now](const std::string &) { return now - 100.0; };
    h.fetch = [&held, ku](const std::string &, const std::string & id) { held.insert(ku(id.substr(0, 32))); };
    h.store = [&held]() { return std::vector<std::string>(held.begin(), held.end()); };
    h.drop = [&held](double, const std::string & k) { held.erase(k); };
    h.kw = kw; h.ku = ku; h.k32 = [](const std::string & k) { return dirmeet::b2b(k); };
    h.unix_now = [&now, U0]() { return U0 + now; }; h.note = [](double, const std::string &) {};
    ViewConf c; c.hide_strikes = 1000000; c.silent_s = 1e9; c.give_misses = 1000000;   // (the other sources kept: only the pace moves slot 0)
    Observer G; dirmeet::Drbg rng; rng.seed("pace-selftest"); G.setup(c, h, "head", &rng);
    auto reply = [&](size_t n, const std::string & p) { std::string r(1, (char) n); for (size_t i = 0; i < n; i++) for (int j = 0; j < 2; j++) { r += kw(p + std::to_string(i) + "_" + std::to_string(j)); dirmeet::put_le(r, 1, 8); } return r; };
    auto refuse = [&](const std::string & from, uint16_t hint) { std::string m(1, (char) SALT_REFUSED); dirmeet::put_le(m, hint, 2); m.append(2 + 16, '\0'); m.push_back('\0'); G.frame(now, from, F_TOP, m); };
    auto slot_draws = [&]() { std::set<std::string> d; for (auto & s : samples) if (s.second.size() == 1 + 32 * 2 && (uint8_t) s.second[0] == 2) d.insert(s.second); return (int) d.size(); };   // (one draw's SAMPLE goes to every entry: its targets count once)
    auto close_to = [](double a, double b) { return a - b < 1e-6 && b - a < 1e-6; };
    double t_beat = -1e18;
    auto run_to = [&](double until) {   // ticks every 0.5 s; slots 1 and 2's sources beat every 5 s (so only slot 0 ever draws)
        for (; now <= until + 1e-9; now += 0.5) {
            if (now - t_beat >= 5.0) { t_beat = now; for (int s = 1; s < 3; s++) { const std::string k = G.sources()[(size_t) s]; if (k.empty()) continue; std::string beat(1, (char) s); beat.append(4 + 16, '\0'); beat.push_back('\0'); G.frame(now, k, F_TOP, beat); } }
            G.tick(now); }
        now -= 0.5; };
    auto answer_draw = [&](size_t n, const std::string & p) {   // both entries answer alike (no disagreement), then the draw's 2 s
        G.frame(now, "e1", F_SAMPLE_REPLY, reply(n, p)); G.frame(now, "e2", F_SAMPLE_REPLY, reply(n, p)); const double t0 = now; now += 0.5; run_to(t0 + 2.5); now += 0.5; };
    auto three_in_a_row = [&](const std::string & p) {   // refused, refused (the spare, then no spare: a slot's draw, answered), refused: the slot left empty
        for (int k = 0; k < 3; k++) { if (G.sources()[0].empty()) { if (slot_draws() == 0) return false; samples.clear(); answer_draw(2, p + std::to_string(k)); if (G.sources()[0].empty()) return false; } refuse(G.sources()[0], 0); }
        return G.sources()[0].empty(); };
    G.start(0.0); now = 1.0; G.tick(now); now = 1.1; G.frame(now, "e1", F_SAMPLE_REPLY, reply(4, "f")); G.frame(now, "e2", F_SAMPLE_REPLY, reply(4, "f"));
    now = 1.5; run_to(3.5);
    if (G.sources()[0].empty() || G.sources()[1].empty() || G.sources()[2].empty()) return bad("the first draw's three sources not taken (the selftest's own state)");
    now = 4.0; run_to(9.5); now = 10.0; const std::string first = G.sources()[0];
    refuse(G.sources()[0], 0); const std::string second = G.sources()[0]; if (second.empty() || second == first) return bad("a first refusal did not take the slot's next spare");
    refuse(G.sources()[0], 300); const std::string third = G.sources()[0]; if (third.empty() || third == second) return bad("a second refusal did not take another spare");
    if (G.busy_until(first) > 0 || !close_to(G.busy_until(second), 310.0)) return bad("a refusal's hint not kept as said (0: none; 300 s: until 310 s)");
    samples.clear(); refuse(G.sources()[0], 0);
    if (!G.sources()[0].empty() || !close_to(G.slot_wait(0), 70.0) || G.n_paced != 1) return bad("a third refusal in a row did not leave the slot empty until 60 s later (DIR-I77)");
    now = 10.5; run_to(69.5);
    if (slot_draws() != 0) return bad("a paced slot drawn again before its 60 s");
    now = 70.0; run_to(71.0);
    if (slot_draws() != 1) return bad("a paced slot not drawn again at its 60 s");
    answer_draw(2, "p");
    if (G.sources()[0].empty()) return bad("the paced slot's draw took no source (the selftest's own state)");
    if (!three_in_a_row("q") || !close_to(G.slot_wait(0), now + 120.0)) return bad("a second empty draw in a row not 120 s (60 s x 2)");
    const double t2 = now; samples.clear(); now += 0.5; run_to(t2 + 119.5);
    if (slot_draws() != 0) return bad("a slot paced 120 s drawn again before its time");
    now = t2 + 120.0; run_to(t2 + 121.0); if (slot_draws() != 1) return bad("a slot paced 120 s not drawn again at its time");
    answer_draw(2, "r");
    if (G.sources()[0].empty()) return bad("the second paced draw took no source (the selftest's own state)");
    { std::string beat(1, '\0'); beat.append(4 + 16, '\0'); beat.push_back('\0'); G.frame(now, G.sources()[0], F_TOP, beat); }   // its source's heartbeat: the wait ends, k = 0
    if (!three_in_a_row("s") || !close_to(G.slot_wait(0), now + 60.0)) return bad("its source's TOP did not end the doubling (60 s again)");
    return true;
}
inline bool fit_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const double U0 = 1794960000.0 + 600.0;   // (10 minutes into an hour: past the first 2)
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    for (int pass = 0; pass < 3; pass++) {
        double now = 0; std::set<std::string> held; std::map<std::string, std::string> k32m; int notes = 0;
        std::vector<std::pair<std::string, std::string>> samples;
        Observer::Hooks h;
        h.out = [&samples](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_SAMPLE) samples.push_back({ to, b }); };
        h.entries = [pass]() { return pass == 1 ? std::vector<std::string>{ "e1", "e2" } : std::vector<std::string>{ "e1" }; }; h.known = []() { return std::vector<std::string>(); };
        h.held = [&held](const std::string & k, uint64_t) { return held.count(k) > 0; };
        h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
        h.issued = [&now](const std::string &) { return now - 100.0; };
        h.fetch = [&held, ku](const std::string &, const std::string & id) { held.insert(ku(id.substr(0, 32))); };
        h.store = [&held]() { return std::vector<std::string>(held.begin(), held.end()); };
        h.drop = [&held](double, const std::string & k) { held.erase(k); };
        h.kw = kw; h.ku = ku; h.k32 = [&k32m](const std::string & k) { auto it = k32m.find(k); return it != k32m.end() ? it->second : dirmeet::b2b(k); };
        h.unix_now = [&now, U0]() { return U0 + now; }; h.note = [&notes](double, const std::string &) { notes++; };
        ViewConf c; Observer G; dirmeet::Drbg rng; rng.seed("ft-selftest-" + std::to_string(pass)); G.setup(c, h, "head", &rng);
        auto n_to = [&samples](const std::string & to) { int n = 0; for (auto & s : samples) if (s.first == to) n++; return n; };
        auto targets_of = [&samples](const std::string & to, int k) { std::vector<std::string> v; int m = 0;   // the k-th SAMPLE to an entry: its 4 targets
            for (auto & s : samples) if (s.first == to && ++m == k && s.second.size() == 1 + 32 * 4 && (uint8_t) s.second[0] == 4) for (size_t i = 0; i < 4; i++) v.push_back(s.second.substr(1 + 32 * i, 32));
            return v; };
        auto name = [&k32m](const std::string & p, const std::vector<std::string> & T, int bit) { for (size_t i = 0; i < T.size(); i++) { std::string x = T[i]; x[31] = (char) (x[31] ^ bit); k32m[p + std::to_string(i)] = x; } };   // p0..p3: keys at XOR distance `bit` from each target
        auto reply = [&](const std::string & p1, const std::string & p2) { std::string r(1, (char) 4); for (size_t i = 0; i < 4; i++) for (const std::string & pf : { p1, p2 }) { if (pf.empty()) { r += std::string(ID_B, '\0'); continue; } r += kw(pf + std::to_string(i)); dirmeet::put_le(r, 1, 8); } return r; };
        G.start(0.0); for (now = 1.0; now <= 12.51; now += 0.5) G.tick(now);   // the first draw at 1 s, no answer: it ends at 3 s with no source, the retry 10 s after
        const std::vector<std::string> T1 = targets_of("e1", 1);
        if (T1.size() != 4 || n_to("e1") != 1 || !G.sources()[0].empty()) return bad("the first draw not sent, or not ended without a source (the selftest's own state)");
        now = 13.0; G.tick(now); const std::vector<std::string> T2 = targets_of("e1", 2);
        if (T2.size() != 4) return bad("the second full draw not begun at the retry (the selftest's own state)");
        name("h", T1, 0); name("g", T1, 1); name("x", T1, 4); name("y", T1, 8); name("a", T2, 0); name("b", T2, 1);
        if (pass == 0) {
            now = 13.1; G.frame(now, "e1", F_SAMPLE_REPLY, reply("a", "b"));   // e1's answer to the second draw (its answer to the first lost)
            now = 13.5; G.tick(now);
            const auto s = G.sources(); if (s.size() != 3 || s[0] != "a0" || s[1] != "a1" || s[2] != "a2") return bad("an answer to the running draw read against an older draw whose answer was lost (the chain: G.27 (a))");
        } else if (pass == 1) {
            now = 13.1; G.frame(now, "e2", F_SAMPLE_REPLY, reply("x", "y"));   // e2's late answer to the first draw, while the second also owes it
            now = 13.2; G.frame(now, "e1", F_SAMPLE_REPLY, reply("a", "b"));   // e1's answer to the second
            now = 13.3; G.frame(now, "e1", F_SAMPLE_REPLY, reply("h", "g"));   // e1's late answer to the first
            if (notes < 1) return bad("two entries' late answers to the first draw, no id in common, not read against it (no disagreement said)");
            for (now = 13.5; now <= 15.01; now += 0.5) G.tick(now);   // the second draw ends at 15 s (e2 never answers it)
            { const auto s = G.sources(); if (s.size() != 3 || s[0] != "a0" || s[1] != "a1" || s[2] != "a2") return bad("the second draw not finished over the answer to it (an answer read against the other draw)"); }
            for (now = 15.5; now <= 16.01; now += 0.5) G.tick(now);   // the first draw finished again 2 s after its disagreement (13.3 s)
            const auto s = G.sources(); if (s.size() != 3 || s[0] != "h0" || s[1] != "h1" || s[2] != "h2") return bad("the first draw not finished again over its late answers 2 s after their disagreement");
        } else {
            now = 13.1; G.frame(now, "e1", F_SAMPLE_REPLY, reply("", ""));   // e1 holds no card: an empty answer, fitting both draws alike
            for (now = 13.5; now <= 24.01; now += 0.5) G.tick(now);
            if (n_to("e1") != 3) return bad("an empty answer, fitting two draws alike, not read against the newest (the second draw did not end at once)");
        }
    }
    return true;
}

// ---- round 907: the selftest RK (mt-node's VW line, dir-emu's --dir-selftest; directory-spec 5c.18, DIR-I108): a head with three
// sources and their lists, ticks 1.5 s apart, each MPING answered 1.1 s after it, cards that come and go with no list change (z1's
// at 2.3, k2's gone at 4.4, z1's gone at 6.3) and a new list at 7.3 (k4's card at 7.2). The same events run three ways: with a
// read of P after each event only; with a read every 0.05 s too (ranked(), ranked_all(), view(), view(2)); and with one call
// through the working's own path at 2.1, when the kept set (filled at the tick of 1.0) had lapsed. (A) The frames sent, the cards
// fetched and dropped and the P read after each event the same with the reads as without. (B) Every P read equals P from the lists
// and the cards held at some moment since 1 s before the Observer's present. (C) The new list read at once. (D) The working's own
// call at 2.1 changes what follows: the test can fail
inline bool kept_rank_selftest(std::string & why) {
    auto bad = [&](const std::string & w) { why = w; return false; };
    const double U0 = 1794960000.0 + 600.0;   // (10 minutes into an hour)
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    auto run = [&](int mode, std::vector<std::string> & rec, std::string & err) {
        double now = 0, tobs = 0; std::set<std::string> held = { "sa", "sb", "sc", "k1", "k2", "k3" };
        std::map<std::pair<std::string, int>, std::vector<std::string>> lists; std::vector<std::pair<double, std::vector<std::string>>> hist;
        std::vector<std::pair<double, std::pair<std::string, std::string>>> ans;   // the MPONGs due: (time, (from, body))
        auto fresh = [&]() { std::set<std::string> s; for (auto & L : lists) for (auto & k : L.second) if (held.count(k)) s.insert(k); return std::vector<std::string>(s.begin(), s.end()); };
        auto note_state = [&]() { hist.push_back({ now, fresh() }); };
        Observer::Hooks h;
        h.out = [&](const std::string & to, uint8_t ty, const std::string & b) { rec.push_back("out " + to + " " + std::to_string((int) ty) + " " + b); if (ty == F_MPING) ans.push_back({ now + 1.1, { to, b } }); };
        h.entries = []() { return std::vector<std::string>(); }; h.known = []() { return std::vector<std::string>(); };
        h.held = [&held](const std::string & k, uint64_t) { return held.count(k) > 0; };
        h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
        h.issued = [&now](const std::string &) { return now - 100.0; };
        h.fetch = [&rec](const std::string & from, const std::string & id) { rec.push_back("fetch " + from + " " + id); };   // (the cards come by the test's own hand)
        h.store = [&held]() { return std::vector<std::string>(held.begin(), held.end()); };
        h.drop = [&rec, &held](double, const std::string & k) { rec.push_back("drop " + k); held.erase(k); };
        h.kw = kw; h.ku = ku; h.k32 = [](const std::string & k) { return dirmeet::b2b(k); };
        h.unix_now = [&now, U0]() { return U0 + now; }; h.note = [](double, const std::string &) {};
        ViewConf c; Observer H; dirmeet::Drbg rng; rng.seed("rk-selftest"); H.setup(c, h, "head", &rng);
        auto top = [&](const std::string & from, int salt, const std::vector<std::string> & keys) {
            std::string m(1, (char) salt); dirmeet::put_le(m, 8, 2); dirmeet::put_le(m, 4, 2); m += std::string(16, '\0'); m.push_back((char) keys.size());
            for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); }
            lists[{ from, salt }] = keys; H.frame(now, from, F_TOP, m); tobs = now; };
        auto check_b = [&](const char * what) {   // (B): the P read is P from the lists and the cards of a moment since tobs - 1
            const std::vector<std::string> P = H.ranked_all(); bool hit = false;
            for (size_t i = 0; i < hist.size() && !hit; i++) { const double a = hist[i].first, z = i + 1 < hist.size() ? hist[i + 1].first : 1e18;
                if (z > tobs - 1.0 + 1e-9 && a <= now + 1e-9 && hist[i].second == P) hit = true; }
            if (!hit && err.empty()) err = std::string("(B) a P read (") + what + ") at " + std::to_string(now) + " is not P from the lists and the cards of the last second";
            return P; };
        auto pjoin = [](const std::vector<std::string> & v) { std::string s; for (auto & k : v) s += k + ","; return s; };
        const double ticks[6] = { 1.0, 2.5, 4.0, 5.5, 7.0, 8.5 }; int ti = 0; bool d_done = false;
        note_state(); H.set_sources(0.0, { "sa", "sb", "sc" });
        for (int step = 1; step <= 180; step++) {
            now = step * 0.05; bool ev = false;
            auto at = [&](double t) { return now >= t - 1e-9 && now < t + 0.05 - 1e-9; };
            if (at(0.5)) { top("sa", 0, { "k1", "k2" }); top("sb", 1, { "k2", "k3" }); top("sc", 2, { "k3", "z1" }); note_state(); ev = true; }
            if (at(2.3)) { held.insert("z1"); note_state(); }
            if (at(4.4)) { held.erase("k2"); note_state(); }
            if (at(6.3)) { held.erase("z1"); note_state(); }
            if (at(7.2)) { held.insert("k4"); note_state(); }
            if (at(7.3)) { top("sa", 0, { "k1", "k4" }); note_state(); ev = true;
                const auto P = check_b("the new list"); if (std::find(P.begin(), P.end(), std::string("k4")) == P.end() && err.empty()) err = "(C) a new list not read at once"; }
            for (size_t i = 0; i < ans.size(); i++) if (ans[i].first > -1 && ans[i].first <= now + 1e-9) {
                const std::string from = ans[i].second.first, body = ans[i].second.second; ans[i].first = -2; H.frame(now, from, F_MPONG, body); tobs = now; ev = true; }
            if (ti < 6 && now >= ticks[ti] - 1e-9) { H.tick(now); tobs = now; ti++; ev = true; }
            if (mode == 2 && !d_done && now >= 2.1 - 1e-9) { d_done = true; (void) H.ranked_all_k(); }   // (D): the working's own path, the kept set lapsed
            if (ev) rec.push_back("P " + pjoin(check_b("after an event")));
            if (mode == 1) { (void) check_b("each 0.05 s"); (void) H.ranked(); (void) H.view(); (void) H.view(2); }
        }
    };
    std::vector<std::string> r0, r1, r2; std::string e0, e1, e2;
    run(0, r0, e0); if (!e0.empty()) return bad(e0);
    int pings = 0; bool z1_in = false, k4_in = false;
    for (auto & l : r0) { if (l.compare(0, 4, "out ") == 0 && l.find(" " + std::to_string((int) F_MPING) + " ") != std::string::npos) pings++; if (l.compare(0, 2, "P ") == 0) { if (l.find("z1,") != std::string::npos) z1_in = true; if (l.find("k4,") != std::string::npos) k4_in = true; } }
    if (pings < 3 || !z1_in || !k4_in) return bad("(the selftest's own state) no measure ran, or z1's card or k4's list never ranked");
    run(1, r1, e1); if (!e1.empty()) return bad(e1);
    if (r1 != r0) return bad("(A) a read changed what the head sent, fetched, dropped or read after an event");
    run(2, r2, e2);
    if (r2 == r0) return bad("(D) the working's own call at a lapsed moment changed nothing: the test could not fail");
    return true;
}

// round 969 (directory-spec 13.8, DQ-I3): the quiet mode serves no observer: every OBSERVE is refused by 5c.12's own
// path (the pool full at 0, the longest hint), so a head draws another source; a head's own asking is unchanged
inline void quiet_conf(ViewConf & c) { c.obs_cap = 0; }

// ---- round 922: the selftest RB (J)'s scenario (directory-spec 5c.19). A head in memory for 200 s, its world answering by rule:
// a key OBSERVEd answers each salt asked with a TOP 1 s later and beats every 10 s until UNOBSERVEd; an entry answers a SAMPLE (e1 0.3 s later, two
// keys for target 0, one for the others; e2 0.4 s later, one key a target, every key new); a key MPINGed answers 0.2 s later;
// "d3" never answers; at 60 s the turn (redraw_s 60); at 100 s the three sources then present fall silent and a stranger's MPONG
// comes every 2 s until 140 s; at 150 s slot 1's source is DEAD (key_gone). Everything the head does is recorded: each frame it
// sends, each card it fetches or drops, its sources and P after each tick (every 0.5 s); the record's BLAKE2b-128, in hex, is
// returned. Run with HEAD's mt-view.h (mt-node v9.8l's, v49a's Observer) it gave RBJ_V49A below; this one text also fed
// the scratch harness that computed it (round 922), its two calls of 5c.19's (held_gone, heard) left out there.
inline std::string rbj_run(const ViewConf & cc) {
    double now = 0; std::set<std::string> held, dead, silent = { "d3" }; std::string rec; int fresh_n = 0;
    struct Due { double t; std::string from; int kind; std::string body; };   // kind 0: a TOP (body: the frame), 1: a SAMPLE_REPLY, 2: an MPONG
    std::vector<Due> due; std::map<std::string, std::pair<double, uint8_t>> beat;   // a key OBSERVEd: its next heartbeat, its salts
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    auto hex = [](const std::string & b) { static const char * x = "0123456789abcdef"; std::string s; for (unsigned char ch : b) { s += x[ch >> 4]; s += x[ch & 15]; } return s; };
    auto topf = [&](int salt, const std::vector<std::string> & keys) { std::string m(1, (char) salt); dirmeet::put_le(m, 8, 2); dirmeet::put_le(m, 4, 2); m += std::string(16, '\0'); m.push_back((char) keys.size());
        for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); } return m; };
    Observer::Hooks h;
    h.out = [&](const std::string & to, uint8_t ty, const std::string & b) {
        rec += "o " + to + " " + std::to_string((int) ty) + " " + hex(b) + "\n";
        if (dead.count(to) || silent.count(to)) return;
        if (ty == F_OBSERVE && b.size() == 2) { const uint8_t salts = (uint8_t) b[1];
            for (int s = 0; s < 3; s++) if (salts & (1 << s)) { const std::vector<std::string> L = { "m" + to, "k" + std::to_string(s) }; due.push_back({ now + 1.0, to, 0, topf(s, L) }); }
            beat[to] = { now + 11.0, salts }; }
        if (ty == F_SAMPLE && !b.empty() && (to == "e1" || to == "e2")) { const size_t n = (uint8_t) b[0]; std::string m(1, (char) n);
            for (size_t i = 0; i < n; i++) for (int j = 0; j < 2; j++) { if (j == 1 && (to == "e2" || i > 0)) { m += std::string(ID_B, '\0'); continue; }
                const std::string k = "d" + std::to_string(++fresh_n); held.insert(k); m += kw(k); dirmeet::put_le(m, 1, 8); }
            due.push_back({ now + (to == "e1" ? 0.3 : 0.4), to, 1, m }); }
        if (ty == F_MPING) due.push_back({ now + 0.2, to, 2, b });
        if (ty == F_UNOBSERVE) beat.erase(to); };
    h.entries = []() { return std::vector<std::string>{ "e1", "e2" }; }; h.known = []() { return std::vector<std::string>(); };
    h.held = [&held](const std::string & k, uint64_t) { return held.count(k) > 0; };
    h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
    h.issued = [&now](const std::string &) { return now - 100.0; };
    h.fetch = [&rec](const std::string & from, const std::string & id) { rec += "f " + from + " " + id.substr(0, 8) + "\n"; };
    h.store = [&held]() { return std::vector<std::string>(held.begin(), held.end()); };
    h.drop = [&rec](double, const std::string & k) { rec += "x " + k + "\n"; };
    h.kw = kw; h.ku = ku; h.k32 = [](const std::string & k) { return dirmeet::b2b(k); };
    h.unix_now = [&now]() { return 1794960000.0 + 600.0 + now; }; h.note = [](double, const std::string &) {};
    h.held_gone = [](const std::string & k) { return k == "d5"; };
    ViewConf c = cc; c.redraw_s = 60; c.hide_min = 1 << 20;
    Observer H; dirmeet::Drbg rng; rng.seed("rb-selftest-j"); H.setup(c, h, "head", &rng);
    for (const char * p : { "msa", "msb", "msc", "k0", "k1", "k2" }) held.insert(p);
    auto deliver = [&](const std::string & from, uint8_t ty, const std::string & b) {
        H.heard(now, from);   // (the host gives every datagram, as DirNode does)
        H.frame(now, from, ty, b); };
    H.set_sources(0.0, { "sa", "sb", "sc" });
    for (int step = 1; step <= 4000; step++) {
        now = step * 0.05;
        for (size_t i = 0; i < due.size(); i++) if (due[i].t > -1 && due[i].t <= now + 1e-9) { Due d = due[i]; due[i].t = -2; if (dead.count(d.from)) continue;
            if (d.kind == 0) { const std::string m = d.body; for (size_t j = 0; j < (uint8_t) m[21]; j++) held.insert(ku(m.substr(22 + ID_B * j, 32))); deliver(d.from, F_TOP, m); }
            else if (d.kind == 1) deliver(d.from, F_SAMPLE_REPLY, d.body); else deliver(d.from, F_MPONG, d.body); }
        std::vector<std::pair<std::string, uint8_t>> bt; for (auto & kv : beat) if (!dead.count(kv.first) && kv.second.first <= now + 1e-9) { kv.second.first += 10.0; bt.push_back({ kv.first, kv.second.second }); }
        for (auto & x : bt) for (int s = 0; s < 3; s++) if (x.second & (1 << s)) deliver(x.first, F_TOP, topf(s, {}));
        if (step == 2000) for (auto & k : H.sources()) if (!k.empty()) dead.insert(k);   // 100 s: the sources then present fall silent
        if (step >= 2000 && step <= 2800 && step % 40 == 0) deliver("x1", F_MPONG, std::string(8, 'x'));   // a stranger heard every 2 s (no measure of it: nothing else)
        if (step == 3000) { const auto S = H.sources(); if (!S[1].empty()) H.key_gone(now, S[1]); }   // 150 s: slot 1's source DEAD
        if (step % 10 == 0) { H.tick(now); std::string s = "t " + std::to_string(step) + " S"; for (auto & k : H.sources()) s += " " + k; s += " P"; for (auto & k : H.ranked_all()) s += " " + k; rec += s + "\n"; }
    }
    return hex(dirmeet::b2b(rec, 16));
}
static const char * const RBJ_V49A = "2960f6ba8915c1c88c1f3c696583ced4";   // (round 922: rbj_run(ViewConf()) with HEAD's mt-view.h, mt-node v9.8l's)
// ---- round 922: the selftest RB (directory-spec 5c.19; dir-emu's --dir-selftest): a head's Observer in memory, three sources sa
// (salts 0, 1), sb (1, 2), sc (2, 0), entries e1 and e2, sparse ticks. (A) B1: slot 0 turned while each salt's other source
// answers: its lists stay in P until the new source's first TOP of each salt; with rb1 off they leave at once (the test can
// fail). (B) B1's age: no TOP from the new source: the kept lists leave at 30 s, not at 29.9 s. (C) Not B1: a source replaced
// for hiding: its list leaves at once while the other source answers. (D) B2: every slot silent, a stranger heard every 2 s:
// every slot emptied at the first tick past 12 s after the last TOP (not at 11.9 s), a full draw sent, the three keys marked.
// (E) A blip: nothing heard for 20 s, then the stranger again and the sources' heartbeats 4 s later: no B2; with the hearing
// run off (a named test switch) a B2 at the return (the test can fail). (F) The control: every slot missed, nothing heard: 2
// MPINGs to keys that are not slots, again 4 s later; their MPONGs start the run and B2 follows. (G) B2's gap: every new slot
// missed again within 30 s of a B2: no B2 until 30 s. (H) B3: the nearest candidate LEFT, the next DEAD, the next unanswered:
// the slot takes the fourth; heard again, the third is taken. (I) B3's floor: every candidate passed over: the nearest taken,
// n_b3_all 1. (J) Off: rb1, rb2 and rb3 false give v49a's record (RBJ_V49A); on, another (the test can fail)
struct RbHead {
    double now = 0; std::set<std::string> held, gone; std::vector<std::pair<std::string, uint8_t>> out; std::vector<std::string> out_b;
    ViewConf c; Observer H; dirmeet::Drbg rng;
    static std::string kw(const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; }
    static std::string ku(const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; }
    void start(const ViewConf & cc, const char * seed) {
        c = cc; rng.seed(seed); Observer::Hooks h;
        h.out = [this](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ to, ty }); out_b.push_back(b); };
        h.entries = []() { return std::vector<std::string>{ "e1", "e2" }; }; h.known = []() { return std::vector<std::string>(); };
        h.held = [this](const std::string & k, uint64_t) { return held.count(k) > 0; };
        h.net_of = [](const std::string & k) { return "n-" + k; }; h.young = [](const std::string &) { return false; };
        h.issued = [this](const std::string &) { return now - 100.0; };
        h.fetch = [](const std::string &, const std::string &) {};
        h.store = [this]() { return std::vector<std::string>(held.begin(), held.end()); }; h.drop = [](double, const std::string &) {};
        h.kw = kw; h.ku = ku; h.k32 = [](const std::string & k) { return dirmeet::b2b(k); };
        h.unix_now = [this]() { return 1794960000.0 + 600.0 + now; }; h.note = [](double, const std::string &) {};
        h.held_gone = [this](const std::string & k) { return gone.count(k) > 0; };
        for (const char * k : { "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9" }) held.insert(k);
        H.setup(c, h, "head", &rng); H.set_sources(now, { "sa", "sb", "sc" });
    }
    void top(const std::string & from, int salt, const std::vector<std::string> & keys) {
        std::string m(1, (char) salt); dirmeet::put_le(m, 8, 2); dirmeet::put_le(m, 4, 2); m += std::string(16, '\0'); m.push_back((char) keys.size());
        for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); } H.heard(now, from); H.frame(now, from, F_TOP, m); }
    void lists() { top("sa", 0, { "k1", "k2" }); top("sa", 1, { "k3" }); top("sb", 1, { "k4" }); top("sb", 2, { "k5" }); top("sc", 2, { "k6" }); top("sc", 0, { "k7" }); }
    void beats(const std::vector<std::string> & who) { for (auto & k : who) { const int i = k == "sa" ? 0 : k == "sb" ? 1 : 2; top(k, i, {}); top(k, (i + 1) % 3, {}); } }
    void reply(const std::string & from, const std::vector<std::vector<std::string>> & per) {   // a SAMPLE_REPLY: up to two ids a target
        std::string m(1, (char) per.size());
        for (auto & tg : per) for (int j = 0; j < 2; j++) { if (j < (int) tg.size()) { held.insert(tg[(size_t) j]); m += kw(tg[(size_t) j]); dirmeet::put_le(m, 1, 8); } else m += std::string(ID_B, '\0'); }
        H.heard(now, from); H.frame(now, from, F_SAMPLE_REPLY, m); }
    void hear(const std::string & k) { H.heard(now, k); H.frame(now, k, F_MPONG, std::string(8, 'x')); }   // a stranger's datagram (no measure of it: heard, nothing else)
    void tick(double t) { now = t; H.tick(t); }
    bool in_p(const std::string & k) const { const auto P = H.ranked_all(); return std::find(P.begin(), P.end(), k) != P.end(); }
    int sent(uint8_t ty, const std::string & to = std::string()) const { int n = 0; for (auto & o : out) if (o.second == ty && (to.empty() || o.first == to)) n++; return n; }
    bool all_empty() const { for (auto & k : H.sources()) if (!k.empty()) return false; return true; }
};
inline bool recover_selftest(std::string & why) {
    auto bad = [&](const std::string & w) { why = w; return false; };
    ViewConf base; base.hide_min = 1 << 20; base.redraw_s = 600;   // (no hiding counted but in (C); the turn only where asked)
    // (A) and (B)
    for (int mode = 0; mode < 3; mode++) {   // 0: (A) rb1 on; 1: (A) rb1 off; 2: (B)
        RbHead X; ViewConf c = base; c.redraw_s = 60; c.rb1 = mode != 1; X.start(c, "rb-selftest-a");
        X.now = 1; X.lists(); X.tick(1);
        for (double t = 10; t <= 60; t += 10) { X.now = t; X.beats({ "sa", "sb", "sc" }); X.tick(t); }   // the turn at 60: slot 0's draw
        X.now = 60.3; X.reply("e1", { { "c1", "c2" }, { "c3" } }); X.tick(62.0);   // the draw finished: slot 0 taken
        const std::string nw = X.H.sources()[0];
        if (nw.empty() || nw == "sa" || X.H.sources()[1] != "sb" || X.H.sources()[2] != "sc") return bad("(A) the turn did not take a new source for slot 0 (the selftest's own state)");
        if (mode == 1) { if (X.in_p("k1") || X.in_p("k3")) return bad("(A) with rb1 off the turned source's lists stayed in P while each salt's other source answers: the test cannot fail"); continue; }
        if (!X.in_p("k1") || !X.in_p("k2") || !X.in_p("k3")) return bad("(A) B1: the turned source's lists left P before its slot's new source answered");
        if (mode == 0) {
            X.now = 64; X.top(nw, 0, { "k8" }); X.tick(64);
            if (X.in_p("k1") || !X.in_p("k3") || !X.in_p("k8")) return bad("(A) B1: the new source's first TOP of salt 0 did not end that salt's kept list alone");
            X.now = 65; X.top(nw, 1, { "k9" }); X.tick(65);
            if (X.in_p("k3") || !X.H.kept_read().empty() || X.H.n_b1_kept != 2) return bad("(A) B1: the new source's first TOP of salt 1 did not end the last kept list");
            continue; }
        for (double t = 70; t <= 90; t += 10) { X.now = t; X.beats({ "sb", "sc" }); X.tick(t); }
        X.tick(91.9); if (!X.in_p("k1") || !X.in_p("k3")) return bad("(B) B1: a kept list left P before 30 s");
        X.tick(92.0); if (X.in_p("k1") || X.in_p("k3") || X.H.n_b1_aged != 2 || X.H.sources()[0] != nw) return bad("(B) B1: the kept lists did not leave at 30 s while the salts' other sources answer");
    }
    {   // (C)
        RbHead X; ViewConf c; c.rb1 = true; X.start(c, "rb-selftest-c"); X.held.insert("y1"); for (const char * k : { "m1", "m2", "m3", "m4" }) X.held.insert(k);
        const std::vector<std::string> M = { "m1", "m2", "m3", "m4" };
        auto feed = [&]() { X.top("sa", 0, { "y1" }); X.top("sa", 1, { "y1" }); X.top("sb", 1, M); X.top("sb", 2, M); X.top("sc", 2, M); X.top("sc", 0, M); };
        for (double t = 101; t <= 141; t += 10) { X.now = t; feed(); if (!X.in_p("y1")) return bad("(C) the hider's own key not in P before its replacement (the selftest's own state)"); X.tick(t); if (X.H.n_hiding) break; }   // (from 101 s: the hooks' cards issued 100 s before now, at or after 0, so 5c.3's age counts them)
        if (X.H.n_hiding < 1 || X.H.sources()[0] == "sa") return bad("(C) the hider was not replaced (the selftest's own state)");
        if (X.in_p("y1") || !X.H.kept_read().empty()) return bad("(C) B1 kept the list of a source replaced for hiding");
    }
    {   // (D) and (G)
        RbHead X; ViewConf c = base; c.rb1 = c.rb2 = c.rb3 = true; X.start(c, "rb-selftest-d");
        X.now = 1; X.lists(); X.tick(1);
        for (double t = 2; t <= 32; t += 2) { X.now = t; X.hear("x1"); if (t == 10 || t == 20) X.beats({ "sa", "sb", "sc" }); if (t == 10 || t == 20 || t == 30) X.tick(t); }
        X.tick(31.9); if (X.H.n_b2 != 0 || X.all_empty()) return bad("(D) B2 before the slots were missed (11.9 s after the last TOP)");
        X.tick(32.1);
        bool four = false; for (size_t i = 0; i < X.out.size(); i++) if (X.out[i].second == F_SAMPLE && X.out[i].first == "e1" && !X.out_b[i].empty() && (uint8_t) X.out_b[i][0] == 4) four = true;
        if (X.H.n_b2 != 1 || !X.all_empty() || !four || X.sent(F_UNOBSERVE) != 3) return bad("(D) B2: every slot silent while a stranger is heard: not all emptied at once 12 s after the last TOP, or no full draw sent");
        if (!X.H.unanswered(32.1, "sa") || !X.H.unanswered(32.1, "sb") || !X.H.unanswered(32.1, "sc")) return bad("(D) B2: the emptied slots' keys not marked unanswered (B3)");
        if (!X.in_p("k1") || !X.in_p("k5")) return bad("(D) B2: the emptied slots' lists not kept (B1)");
        X.now = 32.4; X.reply("e1", { { "d1" }, { "d2" }, { "d3" }, { "d4" } }); X.tick(34.2);
        const auto S = X.H.sources(); if (S[0] != "d1" || S[1] != "d2" || S[2] != "d3") return bad("(G) the full draw did not take d1, d2 and d3 (the selftest's own state)");
        X.now = 35; X.top("d1", 0, { "k8" }); X.top("d2", 1, { "k8" }); X.top("d3", 2, { "k8" });
        for (double t = 35.5; t <= 63.0; t += 0.5) { X.now = t; if (std::fmod(t, 2.0) == 0) X.hear("x1"); X.tick(t);
            if (t < 62.1 && X.H.n_b2 != 1) return bad("(G) B2 again within 30 s of the last");
            if (t >= 62.5 && X.H.n_b2 != 2) return bad("(G) no B2 at 30 s after the last while every slot is missed and the network heard (the test cannot fail)"); }
    }
    for (int run = 0; run < 2; run++) {   // (E): run 0 the hearing run (5c.19), run 1 the named test switch (anything heard in the last 12 s)
        RbHead X; ViewConf c = base; c.rb1 = c.rb2 = c.rb3 = true; c.hear_run = run == 0; X.start(c, "rb-selftest-e");
        X.now = 1; X.lists(); X.tick(1);
        for (double t = 2; t <= 60; t += 1) { X.now = t;
            if (((int) t % 2 == 0) && (t <= 20 || t >= 40)) X.hear("x1");
            if (t == 10 || t == 20 || t == 44 || t == 54) X.beats({ "sa", "sb", "sc" });
            X.tick(t);
            if (run == 1 && t >= 40) break; }
        if (run == 0 && (X.H.n_b2 != 0 || X.H.sources()[0] != "sa" || X.H.sources()[1] != "sb" || X.H.sources()[2] != "sc")) return bad("(E) B2 after the head's own blip (DIR-I110)");
        if (run == 1 && X.H.n_b2 != 1) return bad("(E) with the hearing run off no B2 at the blip's return: the test cannot fail");
    }
    {   // (F)
        RbHead X; ViewConf c = base; c.rb1 = c.rb2 = c.rb3 = true; c.meas_at_once = 0; X.start(c, "rb-selftest-f");   // (no measure: every MPING a control)
        X.now = 1; X.lists(); X.tick(1);
        X.now = 10; X.beats({ "sa", "sb", "sc" }); X.tick(10); X.now = 20; X.beats({ "sa", "sb", "sc" }); X.tick(20);
        size_t seen = 0; std::vector<std::pair<double, int>> rounds; double b2_at = -1;
        for (int step = 105; step <= 300; step++) { const double t = step * 0.2; X.now = t; X.tick(t);   // (a tick every 0.2 s from 21 s)
            int n = 0; std::vector<std::string> to; for (size_t i = seen; i < X.out.size(); i++) if (X.out[i].second == F_MPING) { n++; to.push_back(X.out[i].first);
                if (X.out[i].first == "sa" || X.out[i].first == "sb" || X.out[i].first == "sc") return bad("(F) a control MPING went to a slot"); }
            seen = X.out.size(); if (n) rounds.push_back({ t, n });
            if (X.H.n_b2 && b2_at < 0) b2_at = t;
            if (n && rounds.size() >= 2 && b2_at < 0) { X.now = t + 0.1; for (auto & k : to) X.hear(k); } }   // from the second round on, the MPONGs come 0.1 s later
        if (rounds.size() < 2 || rounds[0].first < 32.1 || rounds[0].first > 32.3 || rounds[0].second != 2 || std::fabs(rounds[1].first - rounds[0].first - 4.0) > 0.11 || rounds[1].second != 2)
            return bad("(F) the control: not 2 MPINGs at the first tick every slot was missed (32.2 s) and again 4 s later");
        if (b2_at < 0 || b2_at < rounds[1].first + 0.1 + 12.0 - 1e-6 || b2_at > rounds[1].first + 0.1 + 12.0 + 0.5) return bad("(F) their MPONGs did not start the run that B2 waits for");
        if (X.H.n_b2_ctl < 4) return bad("(F) the control MPINGs not counted");
    }
    for (int all = 0; all < 2; all++) for (int heard_back = 0; heard_back < 2 - all; heard_back++) {   // (H): all 0; heard_back 1, the third heard again; (I): all 1
        RbHead X; ViewConf c = base; c.rb1 = c.rb2 = c.rb3 = true; X.start(c, "rb-selftest-h");
        X.now = 1; X.lists(); X.tick(1);
        X.now = 5; X.H.key_gone(5, "sa");   // slot 0's source DEAD: its draw
        X.now = 5.3; X.reply("e1", { { "c1", "c2" }, { "c5" } }); X.now = 5.4; X.reply("e2", { { "c3", "c4" }, {} });
        const std::vector<std::string> ord = X.H.nearest(0);
        if (ord.size() != 4) return bad("(H) the draw's target 0 has not four candidates (the selftest's own state)");
        X.gone.insert(ord[0]); X.gone.insert(ord[1]); X.H.mark_unans(5.5, ord[2]); if (all) X.H.mark_unans(5.5, ord[3]);
        if (heard_back) { X.now = 6.0; X.hear(ord[2]); }
        X.tick(7.0);
        const std::string got = X.H.sources()[0];
        if (all) { if (got != ord[0] || X.H.n_b3_all != 1) return bad("(I) B3's floor: every candidate passed over, the nearest not taken or not counted"); }
        else if (heard_back) { if (got != ord[2]) return bad("(H) B3: a key heard again was still passed over"); }
        else if (got != ord[3] || X.H.n_b3_skip < 3 || X.H.n_b3_moved != 1) return bad("(H) B3: the slot did not take the fourth candidate past one LEFT, one DEAD and one unanswered");
    }
    {   // (J)
        ViewConf off, on; on.rb1 = on.rb2 = on.rb3 = true;
        const std::string a = rbj_run(off), b = rbj_run(on);
        if (a != RBJ_V49A) return bad("(J) with rb1, rb2 and rb3 off the head did not do what v49a's does (its record " + a + ")");
        if (b == RBJ_V49A) return bad("(J) with rb1, rb2 and rb3 on the record is v49a's: the test cannot fail");
    }
    return true;
}
// ---- round 977: the selftest RB's (K) to (O) (directory-spec 5c.19's B4, DIR-I113), on RB's head in memory (sa, sb, sc; sparse
// ticks at chosen moments). (K) slot 0 silent from 20 s while sb and sc beat: its OBSERVE again at 32 s (not at 31.9) and at 35 s
// (not at 34.9), emptied at 38 s (not at 37.9), a slot's draw sent; with rb4 off none of it (the test can fail). (L) a heartbeat
// of sa after the first OBSERVE: fresh, never emptied. (M) every slot silent: no OBSERVE of B4's, nothing emptied by it. (N) a
// replacement by B4 with spares from a draw that ended 58 s before: the nearest spare taken; 61 s before: none taken, the slot
// emptied and its own draw sent. (O) rb4 is off by default (with it off the record of (J) is the Observer's without 5c.19).
// WRITTEN IN ROUND 977, COMPILED ONLY: its first run is the first binary's that carries it
inline bool rb4_selftest(std::string & why) {
    auto bad = [&](const std::string & w) { why = w; return false; };
    if (ViewConf().rb4 || ViewConf().rb1 || ViewConf().rb2 || ViewConf().rb3) return bad("(O) a rule of 5c.19 is on by default");
    ViewConf base; base.hide_min = 1 << 20; base.redraw_s = 600; base.give_misses = 1000000;   // (no hiding, no turn, no 5c.8 replacement: B4 alone moves a slot)
    const std::vector<std::string> all = { "sa", "sb", "sc" }, two = { "sb", "sc" };
    for (int arm = 0; arm < 2; arm++) {   // (K): arm 0 rb4 on, arm 1 off (the control)
        RbHead X; ViewConf c = base; c.rb4 = arm == 0; X.start(c, "rb-selftest-k");
        X.now = 1; X.lists(); X.tick(1);
        X.now = 10; X.beats(all); X.tick(10); X.now = 20; X.beats(all); X.tick(20);
        X.now = 30; X.beats(two); X.tick(30);
        const int o0 = X.sent(F_OBSERVE, "sa"), s0 = X.sent(F_SAMPLE);
        X.tick(31.9); if (X.sent(F_OBSERVE, "sa") != o0) return bad("(K) an OBSERVE to the silent slot before 12 s of its silence");
        X.tick(32.0);
        if (arm == 1) { X.tick(35.0); X.tick(38.0);
            if (X.sent(F_OBSERVE, "sa") != o0 || X.H.sources()[0] != "sa" || X.H.n_b4 != 0 || X.H.n_b4_obs != 0) return bad("(K) with rb4 off the silent slot was asked again or emptied before 30 s");
            continue; }
        if (X.sent(F_OBSERVE, "sa") != o0 + 1) return bad("(K) B4: no OBSERVE to the missed slot at 12 s while two slots are fresh");
        X.tick(34.9); if (X.sent(F_OBSERVE, "sa") != o0 + 1) return bad("(K) B4: the second OBSERVE before 3 s after the first");
        X.tick(35.0); if (X.sent(F_OBSERVE, "sa") != o0 + 2 || X.H.n_b4_obs != 2) return bad("(K) B4: no second OBSERVE 3 s after the first");
        X.tick(37.9); if (X.H.sources()[0] != "sa" || X.H.n_b4 != 0) return bad("(K) B4: the slot emptied before 18 s of its silence");
        X.tick(38.0);
        if (!X.H.sources()[0].empty() || X.H.n_b4 != 1 || X.sent(F_UNOBSERVE, "sa") != 1 || X.sent(F_SAMPLE) <= s0) return bad("(K) B4: the slot not emptied at 18 s, or no UNOBSERVE, or no draw of its own sent");
        if (X.H.sources()[1] != "sb" || X.H.sources()[2] != "sc") return bad("(K) B4 moved a fresh slot");
    }
    {   // (L)
        RbHead X; ViewConf c = base; c.rb4 = true; X.start(c, "rb-selftest-l");
        X.now = 1; X.lists(); X.tick(1);
        X.now = 10; X.beats(all); X.tick(10); X.now = 20; X.beats(all); X.tick(20);
        X.now = 30; X.beats(two); X.tick(30); X.tick(32.0);
        if (X.H.n_b4_obs != 1) return bad("(L) no first OBSERVE (the selftest's own state)");
        X.now = 33; X.beats({ "sa" }); X.tick(35.0); X.tick(38.0);
        X.now = 40; X.beats(two); X.tick(40); X.tick(44.9);
        if (X.H.sources()[0] != "sa" || X.H.n_b4 != 0 || X.H.n_b4_obs != 1) return bad("(L) B4: a slot that beat after the first OBSERVE was asked again or emptied");
    }
    {   // (M)
        RbHead X; ViewConf c = base; c.rb4 = true; X.start(c, "rb-selftest-m");
        X.now = 1; X.lists(); X.tick(1);
        X.now = 10; X.beats(all); X.tick(10); X.now = 20; X.beats(all); X.tick(20);
        const int o0 = X.sent(F_OBSERVE);
        for (double t : { 32.0, 35.0, 38.0, 45.0 }) X.tick(t);
        if (X.sent(F_OBSERVE) != o0 || X.H.n_b4 != 0 || X.H.n_b4_obs != 0 || X.all_empty()) return bad("(M) B4 acted while every slot was silent (B2's case, never B4's)");
    }
    for (int old = 0; old < 2; old++) {   // (N): old 0, the spares' draw ended 58 s before the replacement; old 1, 61 s before
        RbHead X; ViewConf c = base; c.rb4 = true; X.start(c, "rb-selftest-h");
        X.now = 1; X.lists(); X.tick(1);
        X.now = 5; X.H.key_gone(5, "sa");   // slot 0's source DEAD: its draw
        X.now = 5.3; X.reply("e1", { { "c1", "c2" }, { "c5" } }); X.now = 5.4; X.reply("e2", { { "c3", "c4" }, {} });
        const std::vector<std::string> ord = X.H.nearest(0);
        if (ord.size() != 4) return bad("(N) the draw's target 0 has not four candidates (the selftest's own state)");
        X.tick(7.0);   // the draw ends: slot 0 takes the nearest, its spares the other three, drawn at 7 s
        const std::string nw = X.H.sources()[0];
        if (nw != ord[0]) return bad("(N) slot 0 did not take the nearest candidate (the selftest's own state)");
        // nw's last TOP at 47 s (old 0) or 50 s (old 1): its OBSERVEs 12 s and 15 s later, emptied 18 s later, at 65 s (58 s after 7) or 68 s (61 s after)
        X.now = 8; X.top(nw, 0, { "k8" }); X.tick(8);
        for (double t = 10; t <= 40; t += 10) { X.now = t; X.beats(two); X.top(nw, 0, {}); X.top(nw, 1, {}); X.tick(t); }
        if (old == 0) { X.now = 47; X.top(nw, 0, {}); X.top(nw, 1, {}); X.tick(47); X.now = 50; X.beats(two); X.tick(50); X.tick(59.0); X.now = 60; X.beats(two); X.tick(60); }
        else { X.now = 50; X.beats(two); X.top(nw, 0, {}); X.top(nw, 1, {}); X.tick(50); X.now = 60; X.beats(two); X.tick(60); }
        if (X.H.sources()[0] != nw || X.H.n_b4 != 0 || X.H.n_b4_obs != (old ? 0u : 1u)) return bad("(N) slot 0 moved, or B4's first OBSERVE not at 12 s of its silence (the selftest's own state)");
        const int s0 = X.sent(F_SAMPLE);
        if (old == 0) {
            X.tick(62.0); X.tick(65.0);
            if (X.H.n_b4 != 1 || X.H.n_b4_old != 0 || X.H.sources()[0] != ord[1]) return bad("(N) B4: a spare from a draw that ended within 60 s was not taken at the replacement");
        } else {
            X.tick(62.0); X.tick(65.0); X.tick(67.9);
            if (X.H.n_b4 != 0) return bad("(N) B4: emptied before 18 s of silence (the selftest's own state)");
            X.tick(68.0);
            if (X.H.n_b4 != 1 || X.H.n_b4_old != 1 || !X.H.sources()[0].empty() || X.sent(F_SAMPLE) <= s0) return bad("(N) B4: a spare from a draw that ended 61 s before was taken, or no draw of the slot's own was sent");
        }
    }
    return true;
}

// ---- round 986c: the selftest HN (directory-spec 5c.23 as built; mt-node's M986c, dir-emu's --dir-selftest line HN). (A) off: RB (J)'s
// record is RBJ_V49A, on another; (B) a member's Near: its NEARA only from keys it measured within 30 minutes, 16 at most, 2 a network,
// 1 young a network; the third NEARQ in a second n 0; malformed NEARQs dropped unanswered; (C) a head's walk: 4 NEARQs to 4 networks
// of its 8 nearest 120 s after its first measure; a stranger's NEARA and a second NEARA of one answerer dropped; a busy answerer
// replaced; a liar naming 16 keys of one network: at most 2 of it in the view, B at most half, honest named keys in B; (D) three DEAD
// keys named: three strikes; (E) WATCH: the head's to two sources of two networks; a source's: a stranger's dropped, 48 kept and the
// 49th refused, a second part 0 within 60 s dropped, watchers_of; (F) MPONG busy: the 25th contact busy, a known one not; a head reads
// nonce | 1 as busy (unmeasured), nonce | 0 as an answer; off, no new frame sent; (G) the kept view: kept at the hour, a silent key out
// after two lost re-measures, all out at kept_s
struct HnHead {
    double now = 0, U0 = 0; std::set<std::string> held, gone, silent, busy, zero; std::map<std::string, double> delay;
    std::vector<std::pair<std::string, uint8_t>> out; std::vector<std::string> out_b;
    struct Due { double t; std::string from; std::string body; }; std::vector<Due> due;
    ViewConf c; Observer H; dirmeet::Drbg rng; std::map<std::string, std::string> net;
    static std::string kw(const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; }
    static std::string ku(const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; }
    std::string nt(const std::string & k) const { auto it = net.find(k); return it == net.end() ? "n-" + k : it->second; }
    void start(const ViewConf & cc, double u0) {
        c = cc; U0 = u0; rng.seed("hn-selftest"); Observer::Hooks h;
        h.out = [this](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ to, ty }); out_b.push_back(b);
            if (ty == F_MPING && !silent.count(to)) { auto d = delay.find(to); due.push_back({ now + (d == delay.end() ? 0.05 : d->second), to, b + (busy.count(to) ? std::string(1, '\1') : zero.count(to) ? std::string(1, '\0') : std::string()) }); } };
        h.entries = []() { return std::vector<std::string>(); }; h.known = []() { return std::vector<std::string>(); };
        h.held = [this](const std::string & k, uint64_t) { return held.count(k) > 0; };
        h.net_of = [this](const std::string & k) { return nt(k); }; h.young = [](const std::string &) { return false; };
        h.issued = [this](const std::string &) { return now - 100.0; };
        h.fetch = [this](const std::string &, const std::string & id) { held.insert(ku(id.substr(0, 32))); };   // (a named card comes at once)
        h.store = [this]() { return std::vector<std::string>(held.begin(), held.end()); }; h.drop = [](double, const std::string &) {};
        h.kw = kw; h.ku = ku; h.k32 = [](const std::string & k) { return dirmeet::b2b(k); };
        h.unix_now = [this]() { return U0 + now; }; h.note = [](double, const std::string &) {};
        h.held_gone = [this](const std::string & k) { return gone.count(k) > 0; };
        for (const char * k : { "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8" }) { held.insert(k); delay[k] = 0.05 + 0.01 * (k[1] - '0'); }
        net["p1"] = net["p2"] = "nX";
        H.setup(c, h, "head", &rng); H.set_sources(now, { "sa", "sb", "sc" });
    }
    void top(const std::string & from, int salt, const std::vector<std::string> & keys) {
        std::string m(1, (char) salt); dirmeet::put_le(m, 8, 2); dirmeet::put_le(m, 4, 2); m += std::string(16, '\0'); m.push_back((char) keys.size());
        for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); } H.frame(now, from, F_TOP, m); }
    void neara(const std::string & from, const std::vector<std::string> & keys) {
        std::string m(1, (char) keys.size()); for (auto & k : keys) { m += kw(k); dirmeet::put_le(m, 1, 8); } H.frame(now, from, F_NEARA, m); }
    int sent(uint8_t ty, const std::string & to = std::string()) const { int n = 0; for (auto & o : out) if (o.second == ty && (to.empty() || o.first == to)) n++; return n; }
    void run_to(double t_end) {
        while (now < t_end - 1e-9) { now += 0.05;
            for (size_t i = 0; i < due.size(); i++) if (due[i].t > -1 && due[i].t <= now + 1e-9) { Due d = due[i]; due[i].t = -2; H.frame(now, d.from, F_MPONG, d.body); }
            const long st = (long) (now * 20.0 + 0.5);
            if (st == 10) { top("sa", 0, { "p1", "p2", "p3" }); top("sa", 1, { "p4", "p5" }); top("sb", 1, { "p4", "p5" }); top("sb", 2, { "p6", "p7", "p8" }); top("sc", 2, { "p6", "p7", "p8" }); top("sc", 0, { "p1", "p2", "p3" }); }
            if (st > 10 && st % 200 == 0) for (const char * s : { "sa", "sb", "sc" }) { const int i = s[1] == 'a' ? 0 : s[1] == 'b' ? 1 : 2; top(s, i, {}); top(s, (i + 1) % 3, {}); }
            if (st % 10 == 0) H.tick(now); }
    }
};
inline bool hn_selftest(std::string & why) {
    auto bad = [&](const std::string & w) { why = w; return false; };
    // (A)
    if (std::string(rbj_run(ViewConf())) != RBJ_V49A) return bad("(A) with two_halves off the head's record is not v49a's (RBJ_V49A): the off path moved");
    { ViewConf on; on.two_halves = true; if (std::string(rbj_run(on)) == RBJ_V49A) return bad("(A) with two_halves on the record is v49a's: the test could not fail"); }
    // (B) and (F)'s member half
    {   double t = 1000; std::vector<std::pair<std::string, std::string>> sent; std::map<std::string, std::string> nets; std::set<std::string> young;
        Near::Hooks h; dirmeet::Drbg rng; rng.seed("hn-near");
        h.out = [&](const std::string & to, uint8_t ty, const std::string & b) { if (ty == F_MPING) sent.push_back({ to, b }); else sent.push_back({ to, std::string(1, (char) ty) + b }); };
        h.held = [](const std::string &) { return true; }; h.id_of = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); dirmeet::put_le(w, 1, 8); return w; };
        h.net_of = [&](const std::string & k) { auto it = nets.find(k); return it == nets.end() ? "n-" + k : it->second; };
        h.young = [&](const std::string & k) { return young.count(k) > 0; }; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        ViewConf c; c.two_halves = true; Near N; N.setup(c, h, "me", &rng); N.start(t);
        std::vector<std::string> S; for (int i = 0; i < 20; i++) S.push_back("m" + std::to_string(10 + i));
        nets["m10"] = nets["m11"] = nets["m12"] = "nA"; nets["m13"] = nets["m14"] = "nB"; young.insert("m13"); young.insert("m14");
        N.sample(S);
        for (int step = 0; step < 400; step++) { t += 0.05; const std::vector<std::pair<std::string, std::string>> q = sent; sent.clear();
            for (auto & x : q) if (x.second.size() == 8) N.pong(t, x.first, x.second);   // answered 0.05 s later (a near peer)
            if (step % 10 == 0) N.tick(t); }
        const std::vector<std::string> L = N.list(t); int na = 0, ny = 0; for (auto & k : L) { if (k == "m10" || k == "m11" || k == "m12") na++; if (young.count(k)) ny++; }
        if (L.empty() || L.size() > 16 || na > 2 || ny > 1) return bad("(B) a member's list broke DIR-I147 (16 at most, 2 a network, 1 young key a network) or is empty: " + std::to_string(L.size()) + " " + std::to_string(na) + " " + std::to_string(ny));
        if (!N.list(t + 1801).empty()) return bad("(B) a key measured more than 30 minutes before still listed");
        sent.clear(); N.nearq(t, "h1", std::string(1, (char) 16)); N.nearq(t + 0.1, "h2", std::string(1, (char) 16)); N.nearq(t + 0.2, "h3", std::string(1, (char) 16));
        if (sent.size() != 3 || (uint8_t) sent[0].second[1] == 0 || (uint8_t) sent[2].second[1] != 0 || sent[0].second.size() != 2 + ID_B * (uint8_t) sent[0].second[1]) return bad("(B) the third NEARQ in a second not answered n 0 (HN4), or the first not from the list");
        const uint64_t d0 = N.n_drop; sent.clear(); N.nearq(t + 5, "h4", std::string()); N.nearq(t + 5, "h4", std::string(1, '\0')); N.nearq(t + 5, "h4", std::string(1, (char) 17)); N.nearq(t + 5, "h4", std::string(2, (char) 4));
        if (!sent.empty() || N.n_drop != d0 + 4) return bad("(B) a malformed NEARQ answered or not counted");
        N.neara(t + 5, "h9", std::string(1, '\0')); if (N.n_drop != d0 + 5) return bad("(B) a NEARA from a key it never asked taken");
        MpBusy mb; for (int i = 0; i < 24; i++) if (mb.busy(0.1 * i, "c" + std::to_string(i), 24, 15)) return bad("(F) one of the first 24 measuring contacts answered busy");
        if (!mb.busy(3.0, "c24", 24, 15)) return bad("(F) the 25th measuring contact not answered busy");
        if (mb.busy(3.1, "c5", 24, 15)) return bad("(F) a contact already held answered busy");
        if (mb.busy(20.0, "c25", 24, 15)) return bad("(F) a new contact busy after the others' 15 s");
    }
    // (C) to (G): a head in memory; the hour turns at its 300th second
    ViewConf c; c.two_halves = true; c.hide_min = 1 << 20; c.redraw_s = 1e9; c.meas_again_s = 20; c.kept_s = 200;
    HnHead X; X.busy.insert("p8"); X.zero.insert("p7"); X.start(c, 1794960000.0 + 3300.0);
    X.run_to(119); if (X.sent(F_NEARQ) != 0) return bad("(C) a NEARQ before 120 s after the first measure");
    while (X.sent(F_NEARQ) == 0 && X.now < 130) X.run_to(X.now + 0.05);   // (the first round: answered at once, before any answerer is 2 s late)
    std::vector<std::string> q; for (auto & o : X.out) if (o.second == F_NEARQ) q.push_back(o.first);
    { std::set<std::string> nets; for (auto & k : q) nets.insert(X.nt(k)); if (q.size() != 4 || nets.size() != 4) return bad("(C) the walk did not ask 4 answerers of 4 networks: " + std::to_string(q.size())); }
    if (X.H.rtt("p8") != -1 || X.H.n_busy_in < 1) return bad("(F) a head took nonce | 1 as an answer, not busy");
    if (!(X.H.rtt("p7") > 0 && X.H.rtt("p7") < 1)) return bad("(F) a head did not take nonce | 0 as an answer");
    std::vector<std::string> liars; for (int i = 0; i < 16; i++) { const std::string k = "c" + std::to_string(i); liars.push_back(k); X.net[k] = "nL"; X.delay[k] = 0.01; }
    for (const char * k : { "b0", "b1", "b2" }) X.delay[k] = 0.02;
    for (const char * k : { "d0", "d1", "d2" }) X.gone.insert(k);
    const uint64_t dr = X.H.n_nh_drop;
    X.neara("zz", { "b0" }); if (X.H.n_nh_drop != dr + 1) return bad("(C) a NEARA from a key not asked taken (DIR-I161)");
    X.neara(q[1], { "b0", "b1", "b2" }); X.neara(q[1], { "b2" }); X.neara(q[0], liars); X.neara(q[2], { "d0", "d1", "d2" });
    if (X.H.n_nh_drop != dr + 2) return bad("(C) a second NEARA of one answerer taken");
    const int nq = X.sent(F_NEARQ); X.H.frame(X.now, q[3], F_NEARA, std::string(1, '\0'));
    if (X.sent(F_NEARQ) != nq + 1) return bad("(C) a busy answerer not replaced by the next of the 8");
    if (!X.H.struck(X.now, q[2])) return bad("(D) three DEAD keys named gave no three strikes");
    X.run_to(160);
    { const std::vector<std::string> v = X.H.view(), b = X.H.b_keys(); int nl = 0; for (auto & k : v) if (X.nt(k) == "nL") nl++;
      if (nl > 2) return bad("(C) a liar's network holds " + std::to_string(nl) + " keys of the view (DIR-I30 over A and B)");
      if ((int) b.size() > c.view_n / 2 || std::find(b.begin(), b.end(), std::string("b0")) == b.end()) return bad("(C) B over half the view, or an honest named key measured and not in B (DIR-I146)");
      for (auto & k : b) if (X.H.rtt(k) < 0 || X.H.rtt(k) >= 1e8) return bad("(C) a key in B the head never measured"); }
    { int w = 0; std::set<std::string> nets; for (size_t i = 0; i < X.out.size(); i++) if (X.out[i].second == F_WATCH) { w++; nets.insert(X.nt(X.out[i].first)); if ((uint8_t) X.out_b[i][0] != 0 || (uint8_t) X.out_b[i][1] == 0) return bad("(E) the head's WATCH is not a part 0 of its B keys"); }
      if (w != 2 || nets.size() != 2) return bad("(E) the head's WATCH not sent to 2 sources of two networks: " + std::to_string(w)); }
    X.run_to(301); const std::vector<std::string> kept = X.H.kept_keys();
    if (kept.size() < 8 || std::find(kept.begin(), kept.end(), std::string("p1")) == kept.end()) return bad("(G) the view not kept at the hour");
    X.silent.insert("p1"); X.run_to(420);
    { const auto k2 = X.H.kept_keys(); if (std::find(k2.begin(), k2.end(), std::string("p1")) != k2.end() || k2.empty()) return bad("(G) a kept key silent for two re-measures still kept, or every kept key gone early"); }
    X.run_to(520); if (!X.H.kept_keys().empty()) return bad("(G) a kept key past kept_s still kept");
    // (E) a source's side, (F) off
    {   Serve::Hooks h; std::vector<std::string> o; h.out = [&](const std::string & to, uint8_t, const std::string &) { o.push_back(to); };
        h.cands = [](const std::string &) { return std::vector<Cand>(); }; h.id_of = [](const std::string &) { return std::string(); };
        h.kw = HnHead::kw; h.ku = HnHead::ku; h.unix_now = []() { return 1794960600.0; }; h.net_of = [](const std::string & k) { return "n-" + k; };
        h.obs_ok = [](const std::string &) { return true; };
        ViewConf cs; cs.two_halves = true; Serve S; dirmeet::Drbg r; r.seed("hn-serve"); S.setup(cs, h, &r);
        S.observe(1.0, "h1", 16, 3);
        auto wf = [](int part, int from, int n) { std::string m(1, (char) part); m.push_back((char) n); for (int i = 0; i < n; i++) m += HnHead::kw("w" + std::to_string(from + i)); return m; };
        S.watch(1.5, "h9", wf(0, 0, 3)); if (S.n_watch_drop != 1 || S.watched_n("h9") != 0) return bad("(E) a stranger's WATCH taken");
        S.watch(2.0, "h1", wf(0, 0, 24)); S.watch(3.0, "h1", wf(1, 24, 24)); if (S.watched_n("h1") != 48) return bad("(E) two parts of 24 not taken");
        S.watch(4.0, "h1", wf(1, 48, 1)); if (S.watched_n("h1") != 48) return bad("(E) a 49th watched key taken");
        S.watch(30.0, "h1", wf(0, 60, 2)); if (S.watched_n("h1") != 48) return bad("(E) a second part 0 within 60 s taken");
        S.watch(70.0, "h1", wf(2, 0, 1)); S.watch(70.0, "h1", wf(0, 0, 25)); if (S.watched_n("h1") != 48) return bad("(E) a malformed WATCH taken");
        const auto w = S.watchers_of("w30"); if (w.size() != 1 || w[0] != "h1" || !S.watchers_of("w60").empty()) return bad("(E) watchers_of wrong");
        S.watch(70.0, "h1", wf(0, 60, 2)); if (S.watched_n("h1") != 2) return bad("(E) a part 0 after 60 s did not replace the set");
    }
    {   ViewConf off; off.hide_min = 1 << 20; off.redraw_s = 1e9; HnHead Y; Y.busy.insert("p8"); Y.start(off, 1794960000.0 + 600.0); Y.run_to(200);
        if (Y.sent(F_NEARQ) || Y.sent(F_WATCH) || Y.sent(F_NEARA)) return bad("(F) a head with two_halves off sent a new frame (DIR-I158)");
        if (Y.H.n_busy_in != 0) return bad("(F) a head with two_halves off read a 9-byte MPONG");
    }
    return true;
}

}  // namespace view
