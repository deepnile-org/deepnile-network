// mt-dialback.h: a member's reachability proved by a third device, sans-IO (docs\directory-spec.md 13; plan 03's round
// 03.10; AutoNAT's idea, libp2p, and its v2 rule against amplification: a dial-back goes only to the asker's own address
// as its neighbour observes it).
//   0x40 DIALBACK_REQ   nonce (16) | port (u16)                                              the asker A to 3 of its neighbours
//   0x42 DIALBACK_FWD   nonce (16) | port (u16) | family (u8) | IP (4 or 16) | A's key (32)  N to one of its own neighbours M
//   0x43 DIALBACK_SENT  nonce (16) | status (u8: 0 sent, 1 refused)                          M to N
//   0x41 DIALBACK_DONE  nonce (16) | sent (u8: 1 a 'B' was sent, 0 none)                     N to A
//   'B' (outside the sessions, from a socket other than M's door): "MTD3" | 'B' | nonce (16)  21 bytes, M to A's IP and port
// A counts a 'B' only from an address it never sent to (link-path-spec 8d's contacted set: the host's `stranger`):
// REACHABLE when 2 of 3 came within 5 s of their DONE; NOT REACHABLE when fewer came although 2 voters said a 'B' was sent
// (a 'B' that came from an address A sent to is a void vote, not a miss); otherwise the round says nothing and the last
// verdict stands until its 30 minutes end (decided 18 Nov, delegated: in a swarm so small that A has sent to every member,
// no third node exists, and "nobody could try" must not read as "closed"). M refuses when it holds a ticket of A (A sent
// to M: its router would let M in), when it sent to that IP before (A would not count it; N then tries another M, 3 at
// most), or when it sent a 'B' to that IP in the last 10 minutes; N answers one request a requester and an IP in 10 minutes.
// Round 530 (directory-spec 13.7, open item B.56 (b)): a stranger's packet is a witness too (the host judges it: DIR-I79):
// witnesses of 2 networks within valid_s make the strangers' verdict; the newest evidence of either kind decides; a NOT
// REACHABLE round forgets the witnesses before it (DIR-I80).
// The rules of dir-proto.h hold here: no clock but the time given, every random draw from the given Drbg, nothing sent but
// through the host's hooks, every map walked ordered.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "dir-meet.h"

namespace dialback {

enum : uint8_t { F_REQ = 0x40, F_DONE = 0x41, F_FWD = 0x42, F_SENT = 0x43 };
inline bool is_frame(uint8_t t) { return t >= F_REQ && t <= F_SENT; }
static const size_t NONCE_B = 16, B_SIZE = 21, WIT_MAX = 64;   // (round 530: 13.7's networks held)
inline std::string b_packet(const std::string & nonce) { return std::string("MTD3B", 5) + nonce; }   // 21 bytes: smaller than the request that caused it
// round 977 (directory-spec 13.6b): the request of a dial-back over IPv6, REQ6: frame 0x40 with a body of 19 bytes,
// nonce (16) | port (u16) | family (u8) = 6. DialBack::frame reads a REQ of exactly 18 bytes and nothing else, so a node
// that does not know REQ6 drops it at that size check before any use: no answer, and the asker's round says nothing.
// The host of a second DialBack (the IPv6 door's) adds the byte on the way out and takes it off on the way in.
static const size_t REQ6_B = NONCE_B + 3;
inline std::string req6_body(const std::string & req18) { return req18.size() == NONCE_B + 2 ? req18 + std::string(1, '\6') : std::string(); }
inline bool req6_parse(const std::string & b, std::string & req18) { if (b.size() != REQ6_B || (uint8_t) b[NONCE_B + 2] != 6) return false; req18 = b.substr(0, NONCE_B + 2); return true; }

struct Conf {
    double every_s = 1500, valid_s = 1800;   // a round every 25 minutes, so a verdict is renewed inside its 30 minutes (DIR-I25)
    double round_s = 10, done_b_s = 5, fwd_wait_s = 5, b_ip_gap_s = 600, req_gap_s = 600, few_s = 5;
    int ask_n = 3, need = 2, fwd_tries = 3;
    void test_period(double v) { every_s = v; valid_s = v * 1.2; req_gap_s = b_ip_gap_s = v / 3; }   // (a test switch's: every figure in the same proportions)
};
struct Hooks {
    std::function<void(const std::string &, uint8_t, const std::string &)> out;   // (to key, frame type, body): the host adds the header
    std::function<std::vector<std::string>()> peers;                              // its active view
    std::function<std::string(const std::string &)> net_of;                       // a key's network as the link sees it
    std::function<bool(const std::string &)> young;
    std::function<bool(const std::string &, std::string &)> observed;             // N: the asker's IP as N observes it: family (u8) | 4 or 16 bytes; false: none (a relayed session)
    std::function<bool(const std::string &)> holds_ticket;                        // M: it holds a ticket of that key (that key sent to it)
    std::function<bool(const std::string &)> contacted_ip;                        // M: it sent to that IP (family | IP), any port: the asker would not count its 'B'
    std::function<bool(const std::string &, uint16_t, const std::string &)> send_b;   // M: the 'B' to (family | IP, port) from a socket other than its door
    std::function<uint16_t()> door_port;                                          // A: the port its door answers at (the STUN-mapped one)
    std::function<std::string(const std::string &)> kw, ku;                       // a key -> its 32 bytes; back
};

class DialBack {
public:
    uint64_t n_asked = 0, n_rounds = 0, n_reach = 0, n_not = 0, n_noev = 0, n_req = 0, n_req_ignored = 0, n_fwd = 0, n_b_sent = 0, n_b_refused = 0, n_b_in = 0, n_b_known = 0, n_done = 0;
    uint64_t n_wit = 0, n_wit_forgot = 0;   // round 530 (13.7): witnesses taken; NOT REACHABLE verdicts that forgot some
    void setup(const Conf & c, const Hooks & h, const std::string & me, dirmeet::Drbg * rng) { c_ = c; h_ = h; me_ = me; rng_ = rng; }
    void set_asker(bool on) { asker_ = on; }
    bool asker() const { return asker_; }
    void ask_now() { t_next_ = -1e18; }   // (a new STUN address: at once)
    bool db_reachable(double t) const { return have_ && verdict_ && t - t_verdict_ <= c_.valid_s; }   // the dial-back's own: a proving round within 30 minutes (DIR-I25 before round 530)
    // DIR-I25 (round 530, 13.7 (3)): the newest evidence decides: the strangers' verdict while it is newer than the last round's, else the round's
    bool reachable(double t) const { if (wit_newer()) return t - t_wit_ <= c_.valid_s; return db_reachable(t); }
    const char * decided_by() const { return wit_newer() ? "strangers" : have_ ? "dialback" : "-"; }
    // a stranger's packet (13.7 (1)): the host has judged it (DIR-I79); net: its network. The newest a network, 64 at most, valid_s
    void witness(double t, const std::string & net) {
        n_wit++;
        for (auto it = wit_.begin(); it != wit_.end();) { if (t - it->second > c_.valid_s) it = wit_.erase(it); else ++it; }
        if (!wit_.count(net) && wit_.size() >= WIT_MAX) { auto old = wit_.begin(); for (auto i = wit_.begin(); i != wit_.end(); ++i) if (i->second < old->second) old = i; wit_.erase(old); }
        wit_[net] = t;
        if ((int) wit_.size() >= c_.need) t_wit_ = t;   // (2): 2 networks held within valid_s: the strangers' verdict, renewed by each later witness
    }
    int witnesses(double t) const { int n = 0; for (auto & w : wit_) if (t - w.second <= c_.valid_s) n++; return n; }
    bool has_verdict() const { return have_; }
    bool verdict() const { return verdict_; }
    double verdict_t() const { return t_verdict_; }
    int last_count() const { return last_got_; }   // the 'B's counted in the last round that ended
    // round 974 (directory-spec 13.6a, DIR-I122): the verdict and the witnesses are about the device's door, not about a core. The host
    // keeps them (keep()) and gives them to the next asking core (take()): only to one that holds nothing of its own, and never a
    // round in flight. Times are the host's one clock, as every time given here.
    struct Kept { bool have = false, verdict = false; double t_verdict = -1e18, t_wit = -1e18; int last_got = -1, last_said = -1; std::map<std::string, double> wit;
                  bool any() const { return have || t_wit > -1e17 || !wit.empty(); } };
    Kept keep() const { Kept k; k.have = have_; k.verdict = verdict_; k.t_verdict = t_verdict_; k.t_wit = t_wit_; k.last_got = last_got_; k.last_said = last_said_; k.wit = wit_; return k; }
    bool take(const Kept & k) {
        if (have_ || t_wit_ > -1e17 || !wit_.empty() || !k.any()) return false;
        have_ = k.have; verdict_ = k.verdict; t_verdict_ = k.t_verdict; t_wit_ = k.t_wit; last_got_ = k.last_got; last_said_ = k.last_said; wit_ = k.wit; return true;
    }
    int last_said() const { return last_said_; }   // its voters that said a 'B' was sent (and whose vote was not void)
    // the asker: every every_s (and at once when asked), 3 active neighbours from 3 networks, never young (DIR-I30)
    void tick(double t) {
        if (asker_ && !round_ && t >= t_next_) start(t);
        if (round_) { bool all = true; for (auto & a : asks_) if (a.t_done < 0) all = false;
            if ((all && t - last_done() > c_.done_b_s) || t - t0_ > c_.round_s + c_.done_b_s) close(t); }
        for (auto it = fwd_.begin(); it != fwd_.end();) {   // N: no SENT in 5 s: DONE, none sent as far as N knows
            if (t - it->second.t > c_.fwd_wait_s) { done_to(it->second.asker, it->first, false); it = fwd_.erase(it); } else ++it; }
        if (t >= t_prune_) { t_prune_ = t + 60;
            for (auto it = req_last_.begin(); it != req_last_.end();) { if (t - it->second > c_.req_gap_s) it = req_last_.erase(it); else ++it; }
            for (auto it = b_last_.begin(); it != b_last_.end();) { if (t - it->second > c_.b_ip_gap_s) it = b_last_.erase(it); else ++it; } }
    }
    // a 'B' on the door: its nonce, and whether its source address is one this node never sent to (the host's contacted set)
    void b_in(double t, const std::string & nonce, bool stranger) {
        if (nonce.size() != NONCE_B) return; n_b_in++;
        for (auto & a : asks_) if (a.nonce == nonce) { if (!stranger) { n_b_known++; a.known = true; return; } if (a.t_b < 0) a.t_b = t; return; }
    }
    void frame(double t, const std::string & from, uint8_t type, const std::string & b) {
        switch (type) {
        case F_REQ: {   // N: the asker A, one of its active neighbours
            if (b.size() != NONCE_B + 2 || !is_peer(from)) return; n_req++;
            std::string ip; if (!h_.observed || !h_.observed(from, ip)) { done_to(from, b.substr(0, NONCE_B), false); return; }
            const std::string rk = h_.kw(from) + ip; auto l = req_last_.find(rk); if (l != req_last_.end() && t - l->second < c_.req_gap_s) { n_req_ignored++; return; }   // one a requester and an IP in 10 minutes
            req_last_[rk] = t;
            Fwd f; f.asker = from; f.port = (uint16_t) dirmeet::get_le((const uint8_t *) b.data() + NONCE_B, 2); f.ip = ip; f.t = t;
            const std::string nonce = b.substr(0, NONCE_B); fwd_[nonce] = f; forward(t, nonce); return;
        }
        case F_FWD: {   // M: from N, its active neighbour
            if (b.size() < NONCE_B + 3 || !is_peer(from)) return; const uint8_t fam = (uint8_t) b[NONCE_B + 2]; const size_t n = fam == 4 ? 4 : fam == 6 ? 16 : 0;
            if (n == 0 || b.size() != NONCE_B + 3 + n + 32) return;
            const std::string nonce = b.substr(0, NONCE_B), ip = b.substr(NONCE_B + 2, 1 + n), asker = h_.ku(b.substr(NONCE_B + 3 + n, 32));
            const uint16_t port = (uint16_t) dirmeet::get_le((const uint8_t *) b.data() + NONCE_B, 2);
            uint8_t st = 0; auto bl = b_last_.find(ip);
            if (asker == me_ || (h_.holds_ticket && h_.holds_ticket(asker)) || (h_.contacted_ip && h_.contacted_ip(ip)) || (bl != b_last_.end() && t - bl->second < c_.b_ip_gap_s) || !h_.send_b || !h_.send_b(ip, port, nonce)) { st = 1; n_b_refused++; }
            else { b_last_[ip] = t; n_b_sent++; }   // DIR-I24: only to the IP N observed for the asker; at most one 'B' an IP in 10 minutes
            h_.out(from, F_SENT, nonce + std::string(1, (char) st)); return;
        }
        case F_SENT: {   // N: M's answer
            if (b.size() != NONCE_B + 1) return; const std::string nonce = b.substr(0, NONCE_B); auto it = fwd_.find(nonce); if (it == fwd_.end() || it->second.m != from) return;
            if ((uint8_t) b[NONCE_B] == 0) { done_to(it->second.asker, nonce, true); fwd_.erase(it); return; }
            if (it->second.tries >= c_.fwd_tries) { done_to(it->second.asker, nonce, false); fwd_.erase(it); return; }
            forward(t, nonce); return;   // refused: another M
        }
        case F_DONE: {   // A: N's answer
            if (b.size() != NONCE_B + 1) return; const std::string nonce = b.substr(0, NONCE_B);
            for (auto & a : asks_) if (a.nonce == nonce && a.to == from && a.t_done < 0) { a.t_done = t; a.sent = (uint8_t) b[NONCE_B] == 1; n_done++; } return;
        }
        default: return;
        }
    }
private:
    struct Ask { std::string to, nonce; double t_sent = 0, t_done = -1, t_b = -1; bool sent = false, known = false; };
    struct Fwd { std::string asker, ip, m; uint16_t port = 0; double t = 0; int tries = 0; std::set<std::string> tried; };
    Conf c_; Hooks h_; std::string me_; dirmeet::Drbg * rng_ = nullptr; bool asker_ = false, round_ = false, have_ = false, verdict_ = false;
    double t_next_ = 0, t0_ = 0, t_verdict_ = -1e18, t_prune_ = 0, t_wit_ = -1e18; int last_got_ = -1, last_said_ = -1;
    std::map<std::string, double> wit_;   // round 530 (13.7): a network -> its newest witness
    bool wit_newer() const { return t_wit_ > -1e17 && (!have_ || t_wit_ > t_verdict_); }
    std::vector<Ask> asks_; std::map<std::string, Fwd> fwd_; std::map<std::string, double> req_last_, b_last_;
    bool is_peer(const std::string & k) const { for (auto & p : h_.peers()) if (p == k) return true; return false; }
    double last_done() const { double m = -1e18; for (auto & a : asks_) m = std::max(m, a.t_done); return m; }
    void done_to(const std::string & asker, const std::string & nonce, bool sent) { h_.out(asker, F_DONE, nonce + std::string(1, (char) (sent ? 1 : 0))); }
    void forward(double t, const std::string & nonce) {   // N: to one of its active neighbours that is not the asker (M checks it holds no ticket of A and never sent to it)
        auto it = fwd_.find(nonce); if (it == fwd_.end()) return; Fwd & f = it->second;
        std::vector<std::string> c; for (auto & p : h_.peers()) if (p != f.asker && !f.tried.count(p)) c.push_back(p);
        if (c.empty()) { done_to(f.asker, nonce, false); fwd_.erase(it); return; }   // none to forward to: DONE, none sent
        const std::string m = c[(size_t) rng_->below(c.size())]; f.m = m; f.tried.insert(m); f.tries++; f.t = t;
        std::string body = nonce; dirmeet::put_le(body, f.port, 2); body += f.ip; body += h_.kw(f.asker); h_.out(m, F_FWD, body); n_fwd++;
    }
    void start(double t) {   // a round: 3 neighbours from 3 networks, not young
        t_next_ = t + c_.every_s; std::vector<std::string> p = h_.peers(); rng_->shuffle(p);
        std::vector<std::string> pick; std::set<std::string> nets;
        for (auto & k : p) { if ((int) pick.size() >= c_.ask_n) break; if (h_.young && h_.young(k)) continue; const std::string n = h_.net_of ? h_.net_of(k) : std::string(); if (!n.empty() && nets.count(n)) continue; nets.insert(n); pick.push_back(k); }
        if ((int) pick.size() < c_.need) { t_next_ = t + c_.few_s; return; }   // too few voters (fewer than 2 networks): nothing sent, again in 5 s (the last verdict kept)
        asks_.clear(); round_ = true; t0_ = t; n_rounds++;
        const uint16_t port = h_.door_port ? h_.door_port() : 0;
        for (auto & k : pick) { Ask a; a.to = k; a.nonce = rng_->bytes(NONCE_B); a.t_sent = t; std::string body = a.nonce; dirmeet::put_le(body, port, 2); h_.out(k, F_REQ, body); asks_.push_back(a); n_asked++; }
    }
    void close(double t) {   // 2 of 3 came: reachable; fewer came although 2 said "sent" (their votes not void): not; else nothing said
        int got = 0, said = 0;
        for (auto & a : asks_) { if (a.t_done < 0) continue; if (a.t_b >= 0 && std::fabs(a.t_b - a.t_done) <= c_.done_b_s) got++; if (a.sent && !a.known) said++; }
        last_got_ = got; last_said_ = said; round_ = false; asks_.clear();
        if (got >= c_.need) { verdict_ = true; have_ = true; t_verdict_ = t; n_reach++; }
        else if (said >= c_.need) { verdict_ = false; have_ = true; t_verdict_ = t; n_not++; if (!wit_.empty() || t_wit_ > -1e17) n_wit_forgot++; wit_.clear(); t_wit_ = -1e18; }   // (round 530, DIR-I80: the witnesses before it forgotten)
        else { n_noev++; t_next_ = std::min(t_next_, t0_ + c_.req_gap_s); }   // nobody could try: again once the voters' 10 minutes passed; the last verdict stands until its 30 minutes end
    }
};

// ---- the selftest DB (mt-node's): an asker, three neighbours and their neighbours in memory; the 'B' from a third node
// only; an open asker reachable; asked again within 10 minutes: ignored, the verdict stands; a filtered asker (the 'B's sent,
// none arrives) not reachable; a 'B' from an address it sent to a void vote (no verdict); M refuses when it holds the
// asker's ticket (no verdict); a verdict ends after its 30 minutes; round 530 (13.7): witnesses of one network no verdict, of two
// reachable by strangers (the round's own unchanged), a NOT REACHABLE round forgets them, two new networks again, 30 minutes, the cap
inline bool selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    struct Net { std::map<std::string, DialBack> n; std::map<std::string, std::vector<std::string>> peers; std::vector<std::pair<std::string, std::pair<uint8_t, std::string>>> q;
                 std::vector<std::pair<std::string, std::string>> bs; std::map<std::string, std::set<std::string>> tickets; bool open = true; };
    Net N; std::map<std::string, dirmeet::Drbg> rng;
    const std::vector<std::string> names = { "A", "N1", "N2", "N3", "M1", "M2", "M3" };
    N.peers["A"] = { "N1", "N2", "N3" }; N.peers["N1"] = { "A", "M1" }; N.peers["N2"] = { "A", "M2" }; N.peers["N3"] = { "A", "M3" }; N.peers["M1"] = { "N1" }; N.peers["M2"] = { "N2" }; N.peers["M3"] = { "N3" };
    for (auto & k : names) { rng[k].seed("db-selftest|" + k); Hooks h; const std::string me = k;
        h.out = [&N, me](const std::string & to, uint8_t ty, const std::string & b) { N.q.push_back({ to, { ty, me + "|" + b } }); };
        h.peers = [&N, me]() { return N.peers[me]; }; h.net_of = [](const std::string & x) { return x; }; h.young = [](const std::string &) { return false; };
        h.observed = [](const std::string & x, std::string & ip) { ip = std::string(1, '\4') + std::string(3, 'i') + std::string(1, x[0]); return true; };
        h.holds_ticket = [&N, me](const std::string & x) { return N.tickets[me].count(x) > 0; };
        h.send_b = [&N](const std::string & ip, uint16_t, const std::string & nonce) { N.bs.push_back({ ip, nonce }); return true; };
        h.door_port = []() { return (uint16_t) 41000; }; h.kw = [](const std::string & x) { std::string w = x; w.resize(32, '\0'); return w; }; h.ku = [](const std::string & w) { std::string x = w; while (!x.empty() && x.back() == '\0') x.pop_back(); return x; };
        N.n[k].setup(Conf(), h, k, &rng[k]); }
    double t = 0; DialBack & A = N.n["A"];
    auto pump = [&](double until, bool b_from_stranger) {
        while (t < until) { t += 0.1;
            for (int round = 0; round < 8 && !N.q.empty(); round++) { auto q = N.q; N.q.clear();
                for (auto & m : q) { const size_t bar = m.second.second.find('|'); N.n[m.first].frame(t, m.second.second.substr(0, bar), m.second.first, m.second.second.substr(bar + 1)); } }
            for (auto & b : N.bs) if (N.open && b.first[4] == 'A') A.b_in(t, b.second, b_from_stranger); N.bs.clear();
            for (auto & k : names) N.n[k].tick(t); }
    };
    A.set_asker(true); pump(17, true);
    if (!A.reachable(t) || A.last_count() != 3 || A.last_said() != 3) return bad("an open asker with three honest voters: not reachable by 3 of 3");
    if (N.n["M1"].n_b_sent != 1 || N.n["N1"].n_b_sent != 0) return bad("the 'B' did not come from the third node (M), or came from the asked neighbour");
    A.ask_now(); pump(35, true);   // again at once: each N ignores a requester and an IP asked within 10 minutes: the round says nothing
    if (N.n["N1"].n_req_ignored != 1 || A.n_noev != 1 || !A.reachable(t)) return bad("a request asked again within 10 minutes not ignored, or its silent round changed the verdict");
    // a filtered asker: the 'B's are sent, none arrives (its router drops what it did not ask for)
    N.open = false; A.ask_now(); t += 700; pump(t + 17, true);
    if (A.reachable(t) || !A.has_verdict() || A.verdict() || A.last_count() != 0 || A.last_said() != 3) return bad("a filtered asker (three 'B's sent, none arrived) is not NOT REACHABLE");
    // open again: reachable again
    N.open = true; A.ask_now(); t += 700; pump(t + 17, true);
    if (!A.reachable(t)) return bad("an asker open again is not reachable again");
    // a 'B' from an address the asker sent to: a void vote: no verdict, the last one stands
    A.ask_now(); t += 700; { const uint64_t n0 = A.n_noev; pump(t + 17, false); if (A.n_b_known < 3 || A.n_noev != n0 + 1 || A.last_count() != 0) return bad("a 'B' from an address the asker sent to was counted, or read as a closed door"); }
    // M holds the asker's ticket (the asker sent to it): it refuses, N finds no other M: DONE, none sent: no verdict
    N.tickets["M1"].insert("A"); N.tickets["M2"].insert("A"); N.tickets["M3"].insert("A"); A.ask_now(); t += 700;
    { const uint64_t r0 = N.n["M1"].n_b_refused, n0 = A.n_noev; pump(t + 17, true); if (N.n["M1"].n_b_refused != r0 + 1 || A.n_noev != n0 + 1 || A.last_said() != 0) return bad("an M holding the asker's ticket sent a 'B', or its refusal read as a closed door"); }
    // the last proving round is more than 30 minutes old: no longer reachable (DIR-I25)
    if (!A.reachable(t)) return bad("a verdict under 30 minutes old no longer says reachable (two silent rounds changed it)");
    t += 400; if (A.reachable(t)) return bad("a verdict older than 30 minutes still says reachable (DIR-I25)");
    // round 530 (13.7): the strangers' witnesses. One network (twice): no verdict; a second network: reachable, by strangers, the round's own verdict unchanged
    if (A.witnesses(t) != 0 || std::string(A.decided_by()) != "dialback") return bad("witnesses held, or a verdict not the dial-back's, before any witness");
    A.witness(t, "net-x"); A.witness(t + 1, "net-x"); t += 1;
    if (A.reachable(t) || A.witnesses(t) != 1) return bad("two witnesses of one network made a verdict (13.7 (2): two networks)");
    A.witness(t + 1, "net-y"); t += 1;
    if (!A.reachable(t) || A.witnesses(t) != 2 || std::string(A.decided_by()) != "strangers" || A.db_reachable(t) || !A.verdict()) return bad("witnesses of two networks not reachable by strangers, or the dial-back's own verdict changed by them");
    // a NOT REACHABLE round after them: not reachable, none held (DIR-I80); one new witness: still not; a second network: reachable
    N.open = false; N.tickets.clear(); A.ask_now(); t += 700; pump(t + 17, true);
    if (A.reachable(t) || A.witnesses(t) != 0 || A.n_wit_forgot != 1 || std::string(A.decided_by()) != "dialback") return bad("a NOT REACHABLE round after the witnesses did not forget them (DIR-I80)");
    A.witness(t, "net-x"); if (A.reachable(t)) return bad("one witness after a NOT REACHABLE round made it reachable");
    A.witness(t + 1, "net-z"); t += 1; if (!A.reachable(t)) return bad("two new networks after a NOT REACHABLE round not reachable");
    // the strangers' verdict ends 30 minutes after its last witness; the networks' cap
    t += 1801; if (A.reachable(t) || A.witnesses(t) != 0) return bad("a strangers' verdict older than 30 minutes still says reachable (DIR-I25)");
    for (int i = 0; i < 70; i++) A.witness(t + 0.01 * i, "net-" + std::to_string(i));
    t += 1; if (A.witnesses(t) != (int) WIT_MAX || !A.reachable(t)) return bad("more networks than the cap: not 64 held, or not reachable");
    return true;
}

}  // namespace dialback
