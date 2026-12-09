// mt-swarm.h: a swarm's membership, sans-IO (docs\directory-spec.md 5a; plan 03's round 03.6; decision 114's G.5 points).
// HyParView's views (Leitao, Pereira, Rodrigues 2007), guarded (M2: a JOIN never evicts; 1 neighbour a network, 2 young of
// 5), and SWIM's failure detector (Das, Gupta, Motivala 2002) with Lifeguard (Dadgar et al. 2018) over them, with the
// change home routers force: NO INDIRECT PROBE (a probe needs a session, and only X could introduce its accuser to its
// other neighbours): the indirect evidence is the other neighbours' own direct probes, triggered by a SUSPECT flooded at
// once (the buddy rule), and an accuser proves it is X's neighbour by a ticket X signed (its degree inside: G.5 (b)).
// A DEAD has no authority by itself (G.5 (c)): every node reaches DEAD by its own rule from the accusations it holds.
// The rules of dir-proto.h hold here: no clock but the time given, every random draw from the given Drbg, nothing sent but
// through the host's `out`, every map walked ordered. Every constant is SwarmConf's (an option of dir-emu.exe).
#pragma once
#include <cmath>
#include <cstdio>   // round 944: short_one_selftest's snprintf
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "dir-meet.h"

namespace swarm {

struct SwarmConf {
    int active = 5, passive = 30, arwl = 6, prwl = 3;          // HyParView's views and walks
    double period_s = 0.5, probe_timeout_s = 0.2;               // SWIM: T and the probe's timeout (both x (LHM + 1); v9.5r, 5a.4: beyond the session's own trip)
    int probe_tries = 3;                                        // v9.6h (5a.16 (3)): PINGs before a SUSPECT, each at the one before's timeout (v9.5r-v9.6f, 5a.4: 2)
    double susp_min_s = 2.0, susp_max_s = 20.0;                 // Tmin's floor, Tmax's ceiling (M3 a)
    double shuffle_s = 10, fill_s = 2, ticket_renew_s = 60, ticket_valid_s = 180, selfcheck_s = 30, keep_s = 600, wake_gap_s = 5, join_wait_s = 5;
    int lhm_max = 8, pig_events = 6; size_t pig_bytes = 1200 - 9 - 5;   // G.5 (a): at most 6 events and 1,200 bytes a frame
    int acc_susp_10s = 2, acc_dead_60s = 1;                     // G.5 (c): forwarded from one accuser
    int net_cap = 1, young_cap = 2, passive_net_cap = 4;        // the view's guard (M2, DIR-I30)
    int join_fan = 3;                                           // v9.5t (5a.7, DIR-I49): a member alone JOINs this many contacts at once
    bool lone_extra = true, bye_heard = true;                   // v9.8c (5a.25 (2), (3), DIR-I100, DIR-I101): a member alone, its contacts spent, JOINs the keys that reached it, its passive view, its fresh cards' keys (at most join_fan - 1 a fan); its goodbye also to every key that reached it or is passive, over a session up (false: v9.8b's rules)
    double silent_s = 60, quiet_s = 600;                        // v9.5t (5a.7, DIR-I50): the silent-neighbour rule's minute; a dropped key kept out so long
    double silent_grace_s = 5; int silent_items = 3;            // v9.5v (5a.9, DIR-I50 restated): an item counts once told 5 s before the minute's end; a neighbour is dropped at 3 unanswered (once a second)
    int cut_min = 8; double cut_share = 0.03;                   // v9.5t (5a.8, DIR-I32): an accuser cut when refuted >= cut_min times and > cut_share of its PINGs, in the hour
    int void_k = 3; double proof_again_s = 60;
    bool alive_unknown = true;   // round 722 (5c.14 (4)): an ALIVE taken for a key held not at all tells the store too (its card kept apart for a forgotten record); false: v9.7t's rule
    double retry_keep_s = 3600, retry_gap_s = 5, retry_rand_s = 300; int retry_max = 256;   // v9.7r (5a.22): a holder tries its DEAD again (retry_keep_s 0: off)                  // v9.7q (5a.21, DIR-I90): an accuser flagged by this many subjects voided here; a proof to a sender (or to our heads) once an accuser in this long; void_k 0: 5a.21 off (v9.7p's)
    double stry_gap_s = 1.0; bool stry_at_dead = true;           // v9.7x (5a.24 (1), (2), DIR-I94, DIR-I99): the suspicion's tries' own cap, one a stry_gap_s a member (0: 5a.23's cap shared with 5a.22's, v9.7w's); a lone accuser's DEAD of an untried suspicion tried at once (false: v9.7w's)
    double susp_try_s = 3.0;                                    // v9.7t (5a.23, DIR-I94): a suspicion taken from another's accusation (no ticket of its key held) tried at its subject this long (+- 25%) after; 0: off (v9.7s's)
    int card_fan = 8;                                           // v9.5w (5a.10, DIR-I52): a member alone sends its card to this many contacts at each lone fan (the JOINed ones counted)
    double deaf_again_s = 600;                                  // v9.5x (5a.11 (5)): a deaf minute never asks a member it asked in the last 10 minutes
    double own_ask_s = 10, own_again_s = 600, own_repeat_s = 2.5; int own_misses = 3;   // v9.5y (5a.12, DIR-I58): a neighbour that relayed nothing in a minute asked every 10 s for our own card (not again for 10 minutes once answered; repeated at 2.5 s); 3 misses in a row: dropped (0: off)
    double again_s = 30;                                        // v9.6d (5a.15 (2b), DIR-I64 restated): a record seen here this long before, sent again, is answered with the ALIVE that beats it (the flood's echoes and the piggyback's repeats come sooner)
    double dead_floor_s = 1.5;                                 // v9.6h (5a.16 (4), DIR-I67): DEAD at once by the confirmations never sooner than this after this node took the member SUSPECT (a member 2 s slow refutes inside it); 0: none (v9.6f's); negative: the suspicion timer's Tmin; round 528 (5a.18, decision 248 (k)): 1.5 s (v9.6h-v9.7a: 2.5)
    double answer_cap_s = 3.0;                                 // v9.6h (5a.17, DIR-I68): an ACK of our PING to X at most this long after it is X's answer; a late one teaches X's answer time, and a probe's last PING waits for it; 0: off (v9.6h's probe)
    double ping_gap = 0.0;                                     // round 372 (open item 34 (l)): a probe's PING k + 1 (k >= 2) sent this share of PING k's own timeout after it (1: 5a.4's pace; 0: at once); round 528 (5a.18, decision 248 (k)): 0, the third PING with the second (v9.6h-v9.7a: 1)
    double short_one_s = 0.0;                                  // round 944 (5a.27, DIR-I112): one ticket holder short (degree >= 4, C = degree - 2: at least three holders accusing) DEAD this long after this node took the member SUSPECT, never sooner than dead_floor (0: off, Lifeguard's timer as before; dir-emu v50 --short-one-s; mt-node with a version the manager decides)
};
// round 944 (directory-spec 5a.27): the suspicion timer as one pure function (Swarm::susp_timeout's body), so its selftest reads it.
// S the members held ALIVE or SUSPECT plus one, deg the freshest accusing ticket's degree, C the confirmations (the accusers less one),
// floor the full confirmation's floor (Swarm::dead_floor)
inline double swarm_susp_time(const SwarmConf & c, double S, int deg, int C, double floor) {
    const double Tmin = std::max(c.susp_min_s, 4.0 * std::log10(std::max(S, 1.0)) * c.period_s), Tmax = std::min(6.0 * Tmin, c.susp_max_s);
    const int K = std::max(1, std::min(3, deg - 1));
    if (deg >= 3 && C >= deg - 1) return floor;   // v9.6h (5a.16 (4)): every other ticket holder confirmed and the floor held it: DEAD at the floor's end
    if (c.short_one_s > 0 && deg >= 4 && C == deg - 2) return std::max(c.short_one_s, floor);   // round 944 (5a.27): one holder short
    return std::max(Tmin, Tmax - (Tmax - Tmin) * std::log((double) C + 1.0) / std::log((double) K + 1.0));
}
// round 969 (directory-spec 13.8, DQ-I1 to DQ-I3; open item B.46 (b)): the quiet mode's membership, one place for its figures.
// Only a member's OWN clocks and sizes change: an active view of 2, and the periods nobody else's rule waits on ten times
// longer (the probe's period T, the shuffle, the self-check, the ask for its own card). What the other members' rules hold
// it to stays as it is: the ticket's renewal (their ticket_valid_s), the probe's timeout and the answers to their PINGs,
// the KEEP, the fill of a missing neighbour, the silent-neighbour rule's minute, every suspicion bound. Off unless asked
// (mt-node's --dir-quiet); its bytes are NOT measured (9a's SS5 with these figures is owed before any device runs it)
inline void quiet_conf(SwarmConf & c) { c.active = 2; c.period_s *= 10; c.shuffle_s *= 10; c.selfcheck_s *= 10; c.own_ask_s *= 10; }
inline bool quiet_selftest(std::string & why) {
    SwarmConf d, q; quiet_conf(q);
    if (q.active != 2 || q.period_s != d.period_s * 10 || q.shuffle_s != d.shuffle_s * 10 || q.selfcheck_s != d.selfcheck_s * 10 || q.own_ask_s != d.own_ask_s * 10) { why = "13.8: a quiet member's own clocks are not ten times the defaults, or its view is not 2"; return false; }
    if (q.ticket_renew_s != d.ticket_renew_s || q.ticket_valid_s != d.ticket_valid_s || q.probe_timeout_s != d.probe_timeout_s || q.keep_s != d.keep_s || q.fill_s != d.fill_s || q.silent_s != d.silent_s || q.susp_min_s != d.susp_min_s || q.susp_max_s != d.susp_max_s || q.join_wait_s != d.join_wait_s || q.passive != d.passive || q.net_cap != d.net_cap || q.young_cap != d.young_cap)
        { why = "13.8 (DQ-I1): a value the other members' rules hold a member to changed"; return false; }
    if (!(q.ticket_renew_s * 2 < q.ticket_valid_s)) { why = "13.8 (DQ-I1): a quiet member's ticket would lapse between two renewals"; return false; }
    // its own suspicion is never quicker than a full member's (the timer's Tmin grows with T): at 600 members, one accuser of a degree-5 ticket
    if (swarm_susp_time(q, 601.0, 5, 0, 1.5) < swarm_susp_time(d, 601.0, 5, 0, 1.5)) { why = "13.8 (DQ-I2): a quiet member takes a neighbour DEAD sooner than a full member"; return false; }
    return true;
}
// round 944 (5a.27, DIR-I112): the timer's cases, at S = 601 (600 members) with the defaults (T 0.5 s, Tmin 5.56 s, Tmax 20 s)
inline bool short_one_selftest(std::string & why) {
    auto close_to = [](double a, double b) { return std::fabs(a - b) < 0.01; };   // (round 946: not `near`, a macro of windows.h, which mt-node includes first)
    SwarmConf on; on.short_one_s = 2.5; SwarmConf off;   // off: short_one_s 0
    const double S = 601.0, Tmin = 4.0 * std::log10(S) * 0.5, fl = 1.5;
    const double life = [&](int C, int K) { return std::max(Tmin, 20.0 - (20.0 - Tmin) * std::log(C + 1.0) / std::log(K + 1.0)); }(2, 3);
    struct Cs { const char * n; const SwarmConf * c; int deg, C; double floor, want; };
    const Cs cs[] = {
        { "(A) 4 of 5 accusing: 2.5 s", &on, 5, 3, fl, 2.5 },
        { "(B) 3 of 5 accusing: Lifeguard's 8.56 s", &on, 5, 2, fl, life },
        { "(C) 2 of 3 accusing (degree 3): Lifeguard's 10.89 s", &on, 3, 1, fl, std::max(Tmin, 20.0 - (20.0 - Tmin) * std::log(2.0) / std::log(3.0)) },
        { "(D) 3 of 4 accusing: 2.5 s", &on, 4, 2, fl, 2.5 },
        { "(E) 5 of 5 accusing: the floor", &on, 5, 4, fl, fl },
        { "(F) off, 4 of 5 accusing: Tmin", &off, 5, 3, fl, Tmin },
        { "(G) a floor of Tmin (dead_floor_s < 0), 4 of 5 accusing: never sooner than it", &on, 5, 3, Tmin, Tmin },
        { "(H) a stale ticket's degree 2, 2 accusers: Lifeguard's", &on, 2, 1, fl, std::max(Tmin, 20.0 - (20.0 - Tmin) * std::log(2.0) / std::log(2.0)) },
    };
    for (auto & k : cs) { const double got = swarm_susp_time(*k.c, S, k.deg, k.C, k.floor);
        if (!close_to(got, k.want)) { char b[200]; snprintf(b, sizeof b, "%s: %.3f s, wanted %.3f s", k.n, got, k.want); why = b; return false; } }
    if (!close_to(life, 8.56) || !close_to(Tmin, 5.56)) { why = "the arithmetic's reference values moved"; return false; }
    return true;
}
enum : uint8_t { F_JOIN = 0x01, F_FWDJOIN = 0x02, F_NEIGHBOR = 0x03, F_NREPLY = 0x04, F_DISC = 0x05, F_SHUFFLE = 0x06, F_SHREPLY = 0x07, F_TICKET = 0x08, F_SELFQ = 0x09, F_SELFA = 0x0A,
                 F_PING = 0x10, F_ACK = 0x11, F_EVENTS = 0x14 };   // (0x12 and 0x13, PING_REQ and NACK of the first draft: never used, never reused)
enum : uint8_t { E_ALIVE = 1, E_SUSPECT = 2, E_DEAD = 3, E_LEAVE = 4 };
enum { M_UNKNOWN = 0, M_ALIVE = 1, M_SUSPECT = 2, M_DEAD = 3, M_LEFT = 4 };
static const size_t TICKET_B = 73, ALIVE_B = 142, ACCUSE_B = 214, LEAVE_B = 109;
static const uint8_t ALIVE_CUT = 0x80;   // v9.6h (5a.16 (1), DIR-I32 restated): bit 7 of an ALIVE's degree byte (byte 45): its subject cut off the accuser its `refutes` names (5a.8). A degree is at most 127; no node before v9.6h sets that bit or reads that byte (the degree rides in the ticket: G.5 (b))
inline size_t ev_size(uint8_t k) { return k == E_ALIVE ? ALIVE_B : k == E_SUSPECT || k == E_DEAD ? ACCUSE_B : k == E_LEAVE ? LEAVE_B : 0; }
inline bool is_frame(uint8_t t) { return (t >= F_JOIN && t <= F_SELFA) || t == F_PING || t == F_ACK || t == F_EVENTS; }

struct Hooks {   // the host's (the DirNode's): every effect on the world goes through these
    std::function<void(const std::string &, uint8_t, const std::string &)> out;   // (to key, frame type, body): the host adds the header
    std::function<std::string(const std::string &)> sign;                           // a message -> its 64-byte signature by this node's key
    std::function<bool(const std::string &, const std::string &, const std::string &)> verify;   // (key, message, signature)
    std::function<std::string(const std::string &)> kw;                             // a key -> its 32 bytes on the wire
    std::function<std::string(const std::string &)> ku;                             // 32 bytes -> a key
    std::function<std::string(const std::string &)> net_of;                         // a key's network as the link sees it ("" unknown)
    std::function<bool(const std::string &)> young;                                 // seen on fewer than 3 days (03.3)
    std::function<int(const std::string &)> path_of;                                // 0 direct, 1 relayed, 2 the link repaths
    std::function<double(const std::string &)> rtt_of;                              // a round trip in seconds (0 unknown)
    std::function<bool(const std::string &)> has_card;                              // a checked card of that key in the store
    std::function<bool(const std::string &)> member_card;                           // v9.5o (directory-spec 5a.2, DIR-I38): a fresh checked card of that key for this swarm's block (the gate of JOIN, FORWARDJOIN, NEIGHBOR); unset: has_card
    std::function<std::vector<std::string>()> store;                                // the keys of the store (for the shuffle's half and the self-check)
    std::function<std::string()> own_card;                                          // our card's bytes (a JOIN carries it)
    std::function<void(double, const std::string &, const std::string &)> card_in;  // a card a JOIN or FORWARDJOIN carried (the host checks it: its five steps)
    std::function<std::string(const std::string &)> card_key;                       // a card's key (read only: its checks are card_in's)
    std::function<std::vector<std::string>()> heads;                                // the heads it serves (the flood goes to them too)
    std::function<void(uint32_t)> inc_raised;                                       // the host writes it (<dir>\inc)
    std::function<void(double, const std::string &, int)> on_state;                 // a member's state changed (ALIVE, DEAD, LEFT)
    std::function<void(double, int, const std::string &)> note;                     // (t, what, key): the host's events (1 joined, 2 refuted, 3 cut, 4 wake; v9.5q: 5 the JOIN's contact refused us)
    std::function<void(double, const std::string &, bool)> on_link;                 // 03.7: an active link made (true) or gone (false): the spread's anti-entropy
    std::function<void(double, const std::string &, const std::string &)> event_to;   // v9.7q (5a.21 (2)): (key, an EVENTS body): the host sends it as UPDATE to the observers whose TOPs hold that key
    std::function<void(double, const std::string &, const std::string &)> event_out;   // 03.8: an event flooded (event, from): the host sends it as UPDATE to the observers whose TOPs hold its subject
    std::function<void(double, int, const std::string &, const std::string &, const std::string &)> trace;   // round 724: a NAMED TEST READ (dir-emu's --sw-trace): (t, what, subject, a, b) at a suspicion's steps; unset in mt-node: nothing changes
    std::function<double(const std::string &)> card_issued;                         // v9.6c (5a.14, DIR-I63): the issue, on this node's clock, of the key's card in the store (-1e18 none; unset: none)
};
struct Hostile { bool mute = false, liar_suspect = false; };

class Swarm {
public:
    Swarm() {}
    void setup(const SwarmConf & c, const Hooks & h, const std::string & me, dirmeet::Drbg * rng, bool head) { c_ = c; h_ = h; me_ = me; rng_ = rng; head_ = head; }
    void set_hostile(const Hostile & x) { hz_ = x; }
    void set_unix0(double u) { unix0_ = u; }
    void set_inc(uint32_t inc) { inc_ = inc; }
    void set_head(bool h) { head_ = h; }
    void set_trace(const std::function<void(double, int, const std::string &, const std::string &, const std::string &)> & f) { h_.trace = f; }   // round 724 (a test read: dir-emu's --sw-trace)
    uint32_t inc() const { return inc_; }
    int lhm() const { return lhm_; }
    double answer_of(const std::string & k) const { auto it = ans_.find(k); return it == ans_.end() ? -1.0 : it->second; }   // v9.6h (5a.17): k's learned answer time (s), -1 none
    size_t active_n() const { return active_.size(); }
    size_t passive_n() const { return passive_.size(); }
    const std::vector<std::string> & passive() const { return passive_; }   // v9.5w (5a.10): a deaf member asks one of them first
    bool is_cut(const std::string & k, double t) const { return cut(k, t); }   // v9.8c (5a.25 (2)): a key cut here (5a.8), never JOINed by a lone fan
    std::vector<std::string> active() const { std::vector<std::string> v; for (auto & n : active_) v.push_back(n.key); return v; }
    int state_of(const std::string & k) const { auto it = mem_.find(k); return it == mem_.end() ? M_UNKNOWN : it->second.st; }
    uint32_t inc_of(const std::string & k) const { auto it = mem_.find(k); return it == mem_.end() ? 0 : it->second.inc; }
    bool holds_ticket(const std::string & k) const { return held_.count(k) > 0; }   // 03.10 (directory-spec 13): we hold a ticket of k (k is our neighbour: it sent to us)
    bool is_quiet(const std::string & k, double t) const { return quiet(k, t); }   // v9.5x (5a.11): the cache leaves out a neighbour we dropped as silent
    uint64_t n_flooded = 0, n_refuted = 0, n_dead = 0, n_suspects = 0, n_dropped = 0, n_cut = 0, n_pig_stale = 0;   // (round 537: n_pig_stale, 5a.19)
    // round 537 (directory-spec 5a.19, DIR-I83): a SUSPECT or DEAD of a subject held ALIVE at a higher incarnation is stale (pure)
    static bool pig_stale(uint8_t kind, uint32_t ev_inc, bool held, int held_st, uint32_t held_inc) { return (kind == E_SUSPECT || kind == E_DEAD) && held && held_st == M_ALIVE && held_inc > ev_inc; }
    uint64_t n_join_refused = 0, n_nb_refused = 0;   // v9.5o (5a.2): JOINs and NEIGHBORs refused for want of a member's card
    uint64_t n_join_no = 0;   // v9.5q (5a.3): refusals by our JOIN's contact that ended the wait
    uint64_t n_nb_swapped = 0;   // v9.5x (5a.11, DIR-I55): high NEIGHBORs taken in the place of the neighbour that held the guard
    uint64_t n_relink_nb = 0, n_relink_disc = 0, n_retried = 0, n_realive = 0, n_revived = 0;   // v9.5r (5a.4): one-sided links taken back and told; PINGs sent again; older accusations answered; keys revived by a newer card
    uint64_t n_quiet = 0;   // v9.5t (5a.7): silent neighbours dropped
    uint64_t n_old_life = 0;   // v9.6c (5a.14, DIR-I63): LEAVEs and accusations older than the subject's card held: about an earlier life, ignored
    uint64_t n_beaten = 0;     // v9.6c (5a.15, DIR-I64): records of a lower incarnation answered with the subject's ALIVE held
    uint64_t n_unbeaten = 0;   // v9.6c (5a.15 (2a), DIR-I64 restated; round 359): such records left unanswered: the ALIVE held was not signed after the record's mark
    uint64_t n_beaten_seen = 0;   // v9.6d (5a.15 (2b), DIR-I64 restated; round 361): of n_beaten, the answers to a record seen here 30 s or more before (5a's seen set dropped it silently before)
    uint64_t n_ans_taught = 0, n_ans_late = 0, n_ans_forgot = 0;   // v9.6h (5a.17; round 372): answers that set or raised a target's answer time; probes answered by an ACK after its PING's own timeout; answer times forgotten
    uint64_t n_flags = 0, n_cut_raise = 0, n_floor_held = 0, n_same_inc = 0;   // v9.6h (5a.16; round 369): flags taken (an accuser voided here about a subject by that subject's word); cuts said by a raise; DEADs at once held by the floor; first-seen ALIVEs of the incarnation a SUSPECT holds, kept SUSPECT (34 (g))
    uint64_t n_stry_at_dead = 0, n_stry_held_end = 0;   // v9.7x (5a.24 (3)): suspicions tried at their lone accuser's DEAD; ended untried because a ticket of the key came to be held
    uint64_t n_stry_entries = 0, n_stry_sent = 0, n_stry_ok = 0, n_stry_alive_first = 0, n_stry_dead_first = 0, n_stry_noans = 0, n_try_proofs = 0;   // v9.7t (5a.23): suspicions to try made; tries sent; answered within 10 s; ended ALIVE before their try; ended DEAD before it; tried and not answered within 10 s; the void's proofs sent by a subject with its answer (DIR-I95)
    uint64_t n_self_again = 0;   // v9.7s (5a.22 rule 2, round 714): a record of us seen already, sent again by another node, answered with our current ALIVE
    uint64_t n_retry_sent = 0, n_retry_ok = 0, n_retry_streak = 0;   // v9.7r (5a.22): tries sent (a held record to its subject alone), tries answered by an ALIVE that beat them within 10 s, tries of a streak
    size_t retry_n() const { return dretry_.size(); }   // v9.7r (5a.22): the keys this member will try again
    uint64_t n_voided_drop = 0, n_self_drop = 0, n_proof_sent = 0, n_withdrawn = 0;   // v9.7q (5a.21): accusations dropped as their accuser's void's; of us from a cut or voided accuser itself (no raise); proofs sent (to a forwarder, to our heads); accusations withdrawn by a flag

    void start(double t) { raise(t, "a start"); t_last_tick_ = t; }   // every start (m2)
    bool started() const { return t_last_tick_ >= 0; }
    void reset(double t) {   // a restart (the emulator's device back online: its sessions are gone): views, tickets, table, probes cleared; the incarnation raised
        active_.clear(); passive_.clear(); held_.clear(); mem_.clear(); susp_.clear(); n_alive_ = 0; probes_.clear(); sent_.clear(); ans_.clear(); pig_.clear(); seen_.clear(); nb_asked_.clear(); nb_asked_high_.clear(); my_accused_.clear(); relink_.clear(); retry_.clear();
        rr_.clear(); rr_i_ = 0; join_to_.clear(); join_set_.clear(); self_nonce_.clear(); lhm_ = 0; t_next_probe_ = t_fill_ = t_shuffle_ = t; t_self_ = t + c_.selfcheck_s; start(t);
        self_streak_ = 0; self_alive_run_ = 0; self_asked_.clear();   // (5a.20)
        self_again_t_.clear(); my_alive_.clear(); my_alive_inc_ = 0;   // v9.7s (5a.22 rule 2)
        stry_.clear();   // v9.7t (5a.23)
        dretry_.clear(); t_stry_ = -1e18; t_retry_ = -1e18; t_retry_scan_ = -1e18; t_retry_rand_ = -1; retry_streak_until_ = -1; retry_miss_ = 0;   // v9.7r (5a.22)
    }
    void join(double t, const std::string & contact) {   // JOIN with its card; every JOIN raises the incarnation (m2)
        if (head_ || contact == me_) return;   // v9.5r (5a.4): a JOIN raises nothing (the start and the wake raise; a refutation answers what others hold): the short view's JOINs (5a.3) raised it every 5 s and told only the contact
        std::string b(1, (char) c_.arwl); const std::string card = h_.own_card(); b += lp(card); h_.out(contact, F_JOIN, b);
        join_to_ = contact; join_set_.assign(1, contact); t_join_ = t; nb_asked_[contact] = t;
    }
    // v9.5t (directory-spec 5a.7, DIR-I49): a member alone JOINs up to join_fan contacts at once (the host gives them in its
    // order); its wait (5 s) ends when every one of them that can still answer (not sent our NEIGHBOR high since our start:
    // one already asked never answers again) refused it, or runs out, as one JOIN's did
    void join_many(double t, const std::vector<std::string> & cs) {
        if (head_) return; std::vector<std::string> v; for (auto & k : cs) if (!k.empty() && k != me_ && std::find(v.begin(), v.end(), k) == v.end() && (int) v.size() < std::max(1, c_.join_fan)) v.push_back(k);
        if (v.empty()) return; for (auto & k : v) { std::string b(1, (char) c_.arwl); b += lp(h_.own_card()); h_.out(k, F_JOIN, b); nb_asked_[k] = t; }
        join_to_ = v[0]; join_set_.clear(); for (auto & k : v) if (!nb_asked_high_.count(k)) join_set_.push_back(k); t_join_ = t;
    }
    void leave(double t) {   // the goodbye: a LEAVE signed by us, flooded (D-03's 0.5 s)
        if (head_) return; std::string e(1, (char) E_LEAVE); e += h_.kw(me_); put(e, inc_, 4); put(e, ms(t), 8); e += h_.sign("DNILE-EV1" + e);
        seen(e); flood(t, e, std::string());
    }
    void frame(double t, const std::string & from, uint8_t type, const std::string & b) {
        if (head_ && type != F_EVENTS) { if (type == F_NEIGHBOR) h_.out(from, F_NREPLY, std::string(1, '\0')); return; }   // a head keeps the table only
        switch (type) {
        case F_JOIN: case F_FWDJOIN: {
            if (b.size() < 3) return; const int ttl = (uint8_t) b[0]; size_t at = 1; std::string card; if (!lp_get(b, at, card)) return;
            const std::string j = card_key(card); if (j.empty() || j == me_) return;
            if (type == F_JOIN && j != from) return;   // a JOIN is the joiner's own (its card names the sender)
            if (cut(j, t)) return;
            h_.card_in(t, card, from);
            if (!may_member(j)) { if (type == F_JOIN) n_join_refused++; return; }   // v9.5o (directory-spec 5a.2, DIR-I38): a JOIN or FORWARDJOIN only with a member's card of the joiner (a day or observer card, another block's, a refused one, or one whose proof waits: nothing of it used)
            if (type == F_JOIN) {   // a JOIN never evicts: a free slot, else only forwarded (M2)
                if (!is_active(j) && (int) active_.size() < c_.active && guard(j) && !quiet(j, t)) { add_active(t, j); reply_yes(t, j); } else passive_add(j);   // (v9.5t: never a key dropped as silent, 5a.7)
                for (auto & n : snapshot()) if (n != j && !hz_.mute) { std::string f(1, (char) c_.arwl); f += lp(card); h_.out(n, F_FWDJOIN, f); }
                return;
            }
            if (is_active(j)) return;
            if (ttl == 0 || active_.size() <= 1) { if ((int) active_.size() < c_.active && guard(j) && !quiet(j, t)) { nb_asked_[j] = t; h_.out(j, F_NEIGHBOR, nb_body(false)); } else passive_add(j); return; }   // (v9.5q, 5a.3: with our card: the joiner holds none of ours)
            if (ttl == c_.prwl) passive_add(j);
            if (hz_.mute) return;
            std::vector<std::string> v; for (auto & n : snapshot()) if (n != from && n != j) v.push_back(n);
            if (v.empty()) { passive_add(j); return; }
            std::string f(1, (char) (ttl - 1)); f += lp(card); h_.out(v[(size_t) rng_->below(v.size())], F_FWDJOIN, f);
            return;
        }
        case F_NEIGHBOR: {
            if (b.size() < 1) return; const bool high = b[0] != 0;
            if (cut(from, t) || quiet(from, t)) { h_.out(from, F_NREPLY, std::string(1, '\0')); return; }   // an accuser we cut off (v9.5t, 5a.7: or a neighbour we dropped as silent, 10 minutes)
            if (is_active(from)) { reply_yes(t, from); return; }
            if (b.size() > 3) { size_t at = 1; std::string card; if (lp_get(b, at, card) && at == b.size() && card_key(card) == from) h_.card_in(t, card, from); }   // v9.5q (5a.3): the card it carries (its sender's own), checked by the host first; then the gate as before
            if (!may_member(from)) { n_nb_refused++; h_.out(from, F_NREPLY, std::string(1, '\0')); return; }   // v9.5o (5a.2): never from a key with no member's card here (no slot, no eviction, no passive entry)
            if (!guard(from)) {   // v9.5x (5a.11, DIR-I55): a high one takes the place of the newest neighbour whose leaving lets the guard take it (D-07 seed 2: the network cap held both late newcomers out at their one reachable contact)
                int nv = -1; if (high) for (size_t i = 0; i < active_.size(); i++) if (guard(from, (int) i) && (nv < 0 || active_[i].t_added > active_[(size_t) nv].t_added)) nv = (int) i;
                if (nv < 0) { h_.out(from, F_NREPLY, std::string(1, '\0')); return; }
                const std::string ev = active_[(size_t) nv].key; remove_active(t, ev, true); n_nb_swapped++; add_active(t, from); reply_yes(t, from); return;
            }
            if ((int) active_.size() >= c_.active) {
                if (!high) { h_.out(from, F_NREPLY, std::string(1, '\0')); passive_add(from); return; }
                size_t nv = 0; for (size_t i = 1; i < active_.size(); i++) if (active_[i].t_added > active_[nv].t_added) nv = i;   // a high one evicts the newest neighbour
                const std::string ev = active_[nv].key; remove_active(t, ev, true);
            }
            add_active(t, from); reply_yes(t, from); return;
        }
        case F_NREPLY: {
            if (b.size() < 1) return;
            if (b[0] == 0) {   // refused: the next fill tries another
                if (active_.empty() && t - t_join_ < c_.join_wait_s) { auto js = std::find(join_set_.begin(), join_set_.end(), from);   // v9.5q (5a.3): our JOIN's contact said no: an answer; v9.5t (5a.7): when every contact of our JOINs said no, the next ones at once
                    if (js != join_set_.end()) { join_set_.erase(js); if (join_set_.empty()) { t_join_ = t - c_.join_wait_s; n_join_no++; if (h_.note) h_.note(t, 5, from); } } }
                return; }
            if (b.size() != 1 + TICKET_B) return;
            if (!ticket_ok(from, me_, b.substr(1), ms(t))) return;
            if (!is_active(from)) {
                if (!nb_asked_.count(from) || (int) active_.size() >= c_.active || !guard(from) || quiet(from, t)) { h_.out(from, F_DISC, std::string()); return; }
                add_active(t, from);
            }
            { Held hd; hd.raw = b.substr(1); hd.t = t; held_[from] = hd; }   // (add_active sent it our ALIVE: our new incarnation, flooded by the contact)
            return;
        }
        case F_DISC: if (is_active(from)) remove_active(t, from, false); return;
        case F_TICKET: if (b.size() == TICKET_B && is_active(from) && ticket_ok(from, me_, b, ms(t))) held_[from] = { b, t }; return;
        case F_SHUFFLE: {
            if (b.size() < 34) return; const std::string origin = h_.ku(b.substr(0, 32)); const int ttl = (uint8_t) b[32], n = (uint8_t) b[33];
            if (n > 8 || b.size() != (size_t) 34 + 32 * n || origin == me_) return;
            std::vector<std::string> keys; for (int i = 0; i < n; i++) keys.push_back(h_.ku(b.substr((size_t) 34 + 32 * i, 32)));
            std::vector<std::string> v; for (auto & x : snapshot()) if (x != from && x != origin) v.push_back(x);
            if (ttl > 0 && !v.empty() && !hz_.mute) { std::string f = b; f[32] = (char) (ttl - 1); h_.out(v[(size_t) rng_->below(v.size())], F_SHUFFLE, f); return; }
            std::vector<std::string> mine = passive_; rng_->shuffle(mine); if ((int) mine.size() > n) mine.resize((size_t) n);
            std::string r(1, (char) mine.size()); for (auto & k : mine) r += h_.kw(k);
            if (h_.has_card(origin)) h_.out(origin, F_SHREPLY, r);
            for (auto & k : keys) passive_add(k);
            return;
        }
        case F_SHREPLY: { if (b.size() < 1) return; const int n = (uint8_t) b[0]; if (n > 8 || b.size() != (size_t) 1 + 32 * n) return; for (int i = 0; i < n; i++) passive_add(h_.ku(b.substr((size_t) 1 + 32 * i, 32))); return; }
        case F_SELFQ: {
            if (b.size() != 8) return; auto it = mem_.find(from); const int st = it == mem_.end() ? M_UNKNOWN : it->second.st; const uint32_t inc = it == mem_.end() ? 0 : it->second.inc;
            std::string a = b; a.push_back((char) st); put(a, inc, 4); h_.out(from, F_SELFA, a); return;
        }
        case F_SELFA: {
            if (b.size() != 13 || b.compare(0, 8, self_nonce_) != 0 || from != self_to_) return; self_nonce_.clear();
            const int st = (uint8_t) b[8];
            if (st == M_SUSPECT || st == M_DEAD) {   // our five neighbours may all lie: a new ALIVE, flooded by the asked member (SW5)
                const uint32_t seen_inc = (uint32_t) get(b, 9, 4); if (seen_inc >= inc_) { inc_ = seen_inc; raise(t, "the self-check"); }   // (v9.5r, 5a.4: what it holds of an older incarnation is answered by our current ALIVE, no raise)
                std::string e = alive(t, std::string(32, '\0')); seen(e); h_.out(from, F_EVENTS, std::string(1, '\1') + e); flood(t, e, std::string());
                if (self_streak_ == 0) self_streak_ = 1;   // 5a.20 (2): a hit starts a streak (this ask its first)
                self_alive_run_ = 0; t_self_ = t + 10.0;   // (the streak's next ask 10 s later)
            } else if (self_streak_ > 0) self_alive_run_++;   // 5a.20 (2): an answer of ALIVE (or nothing held) toward the 3 in a row
            return;
        }
        case F_PING: case F_ACK: {
            if (b.size() < 5) return; const uint32_t seq = (uint32_t) get(b, 0, 4); const int m = (uint8_t) b[4]; size_t at = 5;
            if (type == F_PING) { std::string a; put(a, seq, 4); a += pig(t, from); h_.out(from, F_ACK, a); ping_in(t, from); if (!head_ && !is_active(from)) relink(t, from); }   // (v9.5t, 5a.8: counted for the cut rule)   // v9.5r (5a.4, DIR-I45): a PING from a key outside the active view: the link is one-sided
            else if (c_.answer_cap_s > 0) ack_in(t, from, seq);   // v9.6h (5a.17): an ACK to any PING of the open probe answers it, and is its key's answer
            else for (auto it = probes_.begin(); it != probes_.end(); ++it) if (it->key == from && it->seq == seq) { probes_.erase(it); if (lhm_ > 0) lhm_--; break; }   // a successful probe: LHM - 1
            for (int i = 0; i < m && at < b.size(); i++) { const size_t n = ev_size((uint8_t) b[at]); if (!n || at + n > b.size()) break; event_in(t, from, b.substr(at, n)); at += n; }
            return;
        }
        case F_EVENTS: {
            if (b.size() < 1) return; const int m = (uint8_t) b[0]; size_t at = 1;
            for (int i = 0; i < m && i < 4 && at < b.size(); i++) { const size_t n = ev_size((uint8_t) b[at]); if (!n || at + n > b.size()) break; event_in(t, from, b.substr(at, n)); at += n; }
            return;
        }
        default: return;
        }
    }
    void tick(double t) {
        if (t_last_tick_ >= 0 && t - t_last_tick_ > c_.wake_gap_s && !head_) {   // a wake from sleep: its incarnation raised, its probe state cleared, nobody suspected from timers that ran before the gap
            raise(t, "a wake"); probes_.clear(); sent_.clear(); ans_.clear(); for (auto & k : susp_) { auto m = mem_.find(k); if (m != mem_.end()) m->second.t_susp = t; }
            std::string e = alive(t, std::string(32, '\0')); seen(e); flood(t, e, std::string()); if (h_.note) h_.note(t, 4, me_);
            t_next_probe_ = t + period();
        }
        t_last_tick_ = t;
        // the suspicion timers and the DEAD rule (each node by its own clock)
        std::vector<std::string> dead;
        if (t >= t_cnt_) { t_cnt_ = t + 1.0; n_alive_ = 0; for (auto & kv : mem_) if (kv.second.st == M_ALIVE || kv.second.st == M_SUSPECT) n_alive_++; }   // the members' count, a second old at most
        for (auto & k : susp_) { auto it = mem_.find(k); if (it != mem_.end() && it->second.st == M_SUSPECT && t - it->second.t_susp >= susp_timeout(it->second)) dead.push_back(k); }
        for (auto & k : dead) { if (h_.trace) { auto it = mem_.find(k); h_.trace(t, 8, k, std::to_string((int) it->second.acc.size() - 1), std::to_string(degree_of(it->second))); }   // (round 724: the test read)
            if (c_.stry_at_dead) { auto se = stry_.find(k); auto mm = mem_.find(k);   // v9.7x (5a.24 (2), DIR-I99): DEAD on one accuser's word, its suspicion untried: tried at once (inside its cap)
                if (se != stry_.end() && se->second.t_try < 0 && !se->second.at_dead && mm != mem_.end() && mm->second.acc.size() <= 1) { se->second.at_dead = true; se->second.due = std::min(se->second.due, t); n_stry_at_dead++; } }
            declare_dead(t, k); }
        if (t >= t_prune_) { t_prune_ = t + 10;
            for (auto it = mem_.begin(); it != mem_.end();) { if ((it->second.st == M_DEAD || it->second.st == M_LEFT) && t - it->second.t_st > c_.keep_s) it = mem_.erase(it); else ++it; }   // DEAD and LEFT kept 10 minutes
            for (auto it = seen_.begin(); it != seen_.end();) { if (t - it->second > c_.keep_s) it = seen_.erase(it); else ++it; }   // the flood's seen set, 10 minutes (03.7: this loop sat inside the comment above in 03.6's code: the set was never pruned)
            for (auto it = cut_.begin(); it != cut_.end();) { if (it->second <= t) it = cut_.erase(it); else ++it; }
            for (auto it = flags_of_.begin(); it != flags_of_.end();) {   // v9.7q (5a.21): flags past their hour and their proofs
                for (auto f = it->second.begin(); f != it->second.end();) { if (f->second <= t) { flag_ev_.erase({ f->first, it->first }); f = it->second.erase(f); } else ++f; }
                if (it->second.empty()) it = flags_of_.erase(it); else ++it; }
            for (auto it = my_flag_ev_.begin(); it != my_flag_ev_.end();) { if (!cut(it->first, t)) it = my_flag_ev_.erase(it); else ++it; }
            for (auto it = proof_sent_.begin(); it != proof_sent_.end();) { if (t - it->second >= c_.proof_again_s) it = proof_sent_.erase(it); else ++it; }
            for (auto it = proof_t_.begin(); it != proof_t_.end();) { if (t - it->second >= 10) it = proof_t_.erase(it); else ++it; }
            for (auto it = proof_heads_.begin(); it != proof_heads_.end();) { if (t - it->second >= c_.proof_again_s) it = proof_heads_.erase(it); else ++it; }
            for (auto it = quiet_.begin(); it != quiet_.end();) { if (it->second <= t) it = quiet_.erase(it); else ++it; }
            for (auto it = ans_.begin(); it != ans_.end();) { if (!is_active(it->first) && !held_.count(it->first)) it = ans_.erase(it); else ++it; }   // v9.6h (5a.17 (5)): a key neither in the view nor a ticket held: its answer time forgotten
            for (auto it = sent_.begin(); it != sent_.end();) { if (t - it->g.t_sent > c_.answer_cap_s) it = sent_.erase(it); else ++it; }
            { const int64_t mn = (int64_t) std::floor(t / 60.0); for (auto it = pings_.begin(); it != pings_.end();) { if (it->second.empty() || it->second.back().first <= mn - 60) it = pings_.erase(it); else ++it; } } }
        if (head_) return;
        // the probes that got no ACK
        for (auto it = probes_.begin(); it != probes_.end();) {
            if (t - it->t_sent <= it->timeout) { ++it; continue; }
            const Probe p = *it; it = probes_.erase(it);
            if (h_.path_of(p.key) == 2) continue;   // the link repaths: probed again next period, no accusation before it tried another path (C3 6)
            if (p.tries < c_.probe_tries) { retry_.push_back(p); continue; }   // v9.5r (5a.4): a lost datagram is no death: the PING again once, then SUSPECT
            ended(p); accuse(t, p.key);   // (v9.6h, 5a.17: its PINGs' answers may still come and teach)
        }
        for (auto & p : retry_) if (is_active(p.key) || held_.count(p.key)) { probe(t, p.key, p.tries + 1, &p); n_retried++; } else ended(p);   // (v9.6h, 5a.17: the probe's PINGs go on with it)
        retry_.clear();
        // the probe cycle: the next active neighbour in a shuffled round-robin
        if (!active_.empty() && t >= t_next_probe_) {
            if (rr_i_ >= rr_.size()) { rr_ = active(); rng_->shuffle(rr_); rr_i_ = 0; }
            const std::string x = rr_[rr_i_++];
            if (is_active(x)) probe(t, x);
            t_next_probe_ = t + period();
        }
        if (hz_.liar_suspect && t >= t_lie_) { t_lie_ = t + c_.period_s; for (auto & n : active()) accuse(t, n); }   // a switch of the emulator: it suspects its neighbours as often as the limits let it
        // tickets renewed every 60 s (never riding only on piggyback)
        if (t >= t_renew_) { t_renew_ = t + c_.ticket_renew_s; for (auto & n : active_) h_.out(n.key, F_TICKET, ticket(t, n.key)); }
        // the view fills itself; the shuffle; the passive check; the self-check
        if (active_.empty() && !join_set_.empty() && t - t_join_ >= 1.0 && t - t_join_ < c_.join_wait_s) for (auto & k : join_set_) if (!nb_asked_high_.count(k)) { nb_asked_high_.insert(k); h_.out(k, F_NEIGHBOR, nb_body(true)); }   // a joiner still alone: NEIGHBOR high to its contact (a JOIN never evicts; a high NEIGHBOR from an empty view may); v9.5q (5a.3): 1 s after the JOIN on its own clock, with our card (it may arrive before the JOIN); v9.5t (5a.7): to each contact of its JOINs that has not refused
        if ((int) active_.size() < c_.active && t >= t_fill_) {
            t_fill_ = t + c_.fill_s; std::vector<std::string> c;
            for (auto & k : passive_) { auto a = nb_asked_.find(k); if ((a == nb_asked_.end() || t - a->second > 10) && guard(k)) c.push_back(k); }   // (v9.5w, 5a.10: only a key the view's guard would take: one it refused at its yes was asked again every 12 s, a third of a short view's fills in SP1 at 20% mute)
            if (!c.empty()) { const std::string k = c[(size_t) rng_->below(c.size())]; nb_asked_[k] = t; h_.out(k, F_NEIGHBOR, nb_body(active_.empty())); }   // v9.5w (5a.10): with our card, as every NEIGHBOR (a member among mutes holds no card of ours: 5a.2's gate refused every fill's offer to it, SP1 at 20% mute)
        }
        if (!active_.empty() && t >= t_shuffle_) { t_shuffle_ = t + c_.shuffle_s; shuffle(t); passive_check(t); }
        if (t >= t_self_ && !active_.empty()) {   // 5a.20: every 30 s, and a streak after a hit (one ask a 10 s, at most 8, until 3 ALIVE in a row)
            if (self_streak_ > 0) {
                if (!self_nonce_.empty()) { self_nonce_.clear(); self_alive_run_++; }   // (a SELFQ unanswered within 10 s: counted as ALIVE in a streak)
                if (self_alive_run_ >= 3 || self_streak_ >= 8) { self_streak_ = 0; self_alive_run_ = 0; self_asked_.clear(); }
            }
            if (self_streak_ > 0) { t_self_ = t + 10.0; if (self_check(t, true)) self_streak_++; else { self_streak_ = 0; self_alive_run_ = 0; self_asked_.clear(); t_self_ = t + c_.selfcheck_s; } }
            else { t_self_ = t + c_.selfcheck_s; self_asked_.clear(); self_check(t, false); }
        }
        if ((c_.retry_keep_s > 0 || c_.susp_try_s > 0) && !head_ && !hz_.mute) retry_tick(t);   // (v9.7t, 5a.23: and the suspicion's try)   // v9.7r (5a.22): a holder tries its DEAD again
        if (nb_asked_.size() > 256) for (auto it = nb_asked_.begin(); it != nb_asked_.end();) { if (t - it->second > 60) it = nb_asked_.erase(it); else ++it; }
    }
    bool joining(double t) const { return !join_to_.empty() && t - t_join_ < c_.join_wait_s; }
    // v9.5t (directory-spec 5a.7, DIR-I50): the host's silent-neighbour rule reads when a neighbour was taken and the degree its
    // ticket says, and drops one: a DISCONNECT, out of the passive view, refused a slot for quiet_s (10 minutes)
    double added_at(const std::string & k) const { for (auto & n : active_) if (n.key == k) return n.t_added; return -1; }
    int ticket_degree(const std::string & k) const { auto h = held_.find(k); return h == held_.end() || h->second.raw.size() != TICKET_B ? -1 : (int) (uint8_t) h->second.raw[8]; }
    void drop_quiet(double t, const std::string & k) { if (!is_active(k)) return; quiet_[k] = t + c_.quiet_s; remove_active(t, k, true); passive_.erase(std::remove(passive_.begin(), passive_.end(), k), passive_.end()); n_quiet++; }
    // v9.5r (5a.4): a card of X issued after this node took X DEAD or LEFT (checked by the host, signed by X) is X's own word
    // that it lives (DIR-I14): ALIVE again here, its incarnation as held, its accusations cleared, so the accusations of its
    // newer incarnation count (a head that missed X's new ALIVE held it DEAD and ignored them: AV2)
    bool revive(double t, const std::string & k, double issued) {   // (v9.5t, 5a.6: "after it" is after the record's own time, not after this node heard it)
        auto m = mem_.find(k); if (m == mem_.end() || (m->second.st != M_DEAD && m->second.st != M_LEFT && m->second.st != M_SUSPECT) || issued <= ev_t(m->second)) return false;   // (v9.6c, 5a.14 (2): a SUSPECT key too, every accusation it holds older than the card)
        m->second.st = M_ALIVE; m->second.acc.clear(); m->second.last_ev.clear(); m->second.t_ev = 0; m->second.t_st = t; susp_.erase(k); n_revived++; return true;
    }
    // v9.5t (directory-spec 5a.6, d1, DIR-I48): the time, on this node's clock, of the newest record that holds k DEAD or LEFT
    // here (its LEAVE's own time, else its accusations'), or when it went so here when none carried one; -1e18 when k is
    // neither: a card of k issued at or before it is kept apart by the store, a later one revives k
    double state_ev_t(const std::string & k) const { auto it = mem_.find(k); if (it == mem_.end() || (it->second.st != M_DEAD && it->second.st != M_LEFT)) return -1e18; return ev_t(it->second); }
    // v9.5t (directory-spec 5a.6, d2): the records a SYNC carries: for each key held DEAD or LEFT here (kept 10 minutes) the event
    // that took it there (its LEAVE, else the last accusation counted: our own DEAD when we held its ticket), the newest first,
    // `max` at most, never one of `to` itself; `only` given: those keys alone
    std::string alive_of(const std::string & k) const {   // round 722 (5c.14): the latest ALIVE a key signed, kept here, when it is held ALIVE at incarnation >= 1
        auto m = mem_.find(k); if (m == mem_.end() || m->second.st != M_ALIVE || m->second.alive_ev.size() != ALIVE_B || (uint32_t) get(m->second.alive_ev, 33, 4) < 1) return std::string();
        return m->second.alive_ev; }
    std::vector<std::string> records(double t, const std::string & to, const std::set<std::string> * only, size_t max) const {
        std::vector<std::pair<double, std::string>> v;
        for (auto & kv : mem_) { const Member & m = kv.second; if ((m.st != M_DEAD && m.st != M_LEFT) || m.last_ev.empty() || kv.first == to || t - m.t_st > c_.keep_s) continue;
            if (only && !only->count(kv.first)) continue; v.push_back({ m.t_st, m.last_ev }); }
        std::stable_sort(v.begin(), v.end(), [](const std::pair<double, std::string> & a, const std::pair<double, std::string> & b) { return a.first > b.first; });
        std::vector<std::string> out; for (auto & x : v) { if (out.size() >= max) break; out.push_back(x.second); } return out;
    }

private:
    struct Nb { std::string key; double t_added = 0; };
    struct Retry { std::string rec; double t_dead = 0, next = 0, t_try = -1; int tries = 0; bool in_streak = false; };   // v9.7r (5a.22): the record held, when the key went DEAD here, the next due try, the last try, the scheduled tries made
    std::map<std::string, double> self_again_t_; std::string my_alive_; uint32_t my_alive_inc_ = 0;   // v9.7s (5a.22 rule 2): when each sender was last answered; our ALIVE of this incarnation, signed once
    struct STry { double due = 0, t_try = -1; bool at_dead = false; };   // (v9.7x, 5a.24 (2): at_dead, kept past a lone accuser's DEAD to be tried)   // v9.7t (5a.23): a suspicion's try: when it is due, when it went (-1 not yet)
    std::map<std::string, STry> stry_; double t_stry_ = -1e18;   // (v9.7x, 5a.24 (1): the last suspicion's try, its own cap)
    std::map<std::string, Retry> dretry_; double t_retry_ = -1e18, t_retry_scan_ = -1e18, t_retry_rand_ = -1, retry_streak_until_ = -1; int retry_miss_ = 0;
    struct Held { std::string raw; double t = 0; };   // a ticket we hold from X (73 bytes) and when it came
    struct Acc { uint64_t t_ms = 0; int degree = 0; };
    struct Member { int st = M_UNKNOWN; uint32_t inc = 0; double t_st = 0, t_susp = 0; std::map<std::string, Acc> acc; std::string last_ev; uint64_t t_ev = 0; std::string alive_ev; };   // (v9.6c, 5a.15: alive_ev, the latest ALIVE the key signed)   // (v9.5t, 5a.6: t_ev, the newest record's own time, unix ms: its LEAVE's, its accusations')
    double ev_t(const Member & m) const { return m.t_ev ? (double) m.t_ev / 1000.0 - unix0_ : m.t_st; }   // v9.5t (5a.6): on this node's clock
    struct Pig { std::string ev; int left = 0; };
    struct Ping { uint32_t seq = 0; double t_sent = 0, own = 0, base = 0; bool teach = false; };   // v9.6h (5a.17): a PING of a probe: its seq, its sending, its own timeout (x (LHM + 1)) and that at LHM 0, whether its answer may teach
    struct Probe { std::string key; uint32_t seq = 0; double t_sent = 0, timeout = 0; int tries = 1; std::vector<Ping> pings; };   // (v9.5r: tries, 5a.4; v9.6h, 5a.17: pings, the probe's PINGs so far, kept only with answer_cap_s > 0; timeout: when its next step comes)
    struct Sent { std::string key; Ping g; };   // v9.6h (5a.17 (5)): a PING of an ended probe whose answer may still come (answer_cap_s after its sending)
    std::deque<Sent> sent_; std::map<std::string, double> ans_;   // v9.6h (5a.17 (5)): those PINGs, 64 at most; each target's learned answer time A(X)
    std::vector<Probe> retry_;   // v9.5r (5a.4): probes whose PING goes again this tick
    std::map<std::string, double> relink_;   // v9.5r (5a.4): the last answer to a one-sided PING, a key (one each 2 s)
    SwarmConf c_; Hooks h_; std::string me_; dirmeet::Drbg * rng_ = nullptr; bool head_ = false; Hostile hz_; double unix0_ = 0;
    uint32_t inc_ = 0; int lhm_ = 0; double t_last_tick_ = -1, t_next_probe_ = 0, t_renew_ = 0, t_fill_ = 0, t_shuffle_ = 0, t_self_ = 0, t_prune_ = 0, t_lie_ = 0, t_join_ = -1e9;
    std::vector<Nb> active_; std::vector<std::string> passive_; std::map<std::string, Held> held_; std::map<std::string, Member> mem_;
    std::set<std::string> susp_; size_t n_alive_ = 0; double t_cnt_ = 0;   // the members SUSPECT now (their timers); the members ALIVE or SUSPECT (a second old)
    std::map<std::string, double> seen_, nb_asked_; std::set<std::string> nb_asked_high_, my_accused_; std::deque<Pig> pig_;
    std::vector<std::string> rr_; size_t rr_i_ = 0; std::vector<Probe> probes_; uint32_t seq_ = 1; std::string join_to_, self_nonce_, self_to_;
    int self_streak_ = 0, self_alive_run_ = 0; uint64_t self_p_ = 0; std::set<std::string> self_asked_;   // 5a.20 (v9.7p): the streak's asks, its ALIVE answers in a row, the period, the members asked
    std::vector<std::string> join_set_;   // v9.5t (5a.7): the contacts of our last JOINs that have not refused (join_to_ its first)
    std::map<std::string, std::deque<double>> fw_susp_, fw_dead_;   // an accuser's SUSPECTs (10 s) and DEADs (60 s) forwarded
    std::map<std::pair<std::string, std::string>, double> acc_last_, cut_;   // (accuser, subject) -> last counted; (subject, accuser) -> cut off until
    std::map<std::string, std::vector<std::pair<std::string, double>>> refutes_;   // X -> (the accuser its ALIVE answered, when)
    std::map<std::string, double> cut_mine_;   // the accusers we cut off (refuted twice in an hour; v9.5t: by 5a.8's share), until
    std::map<std::string, std::map<std::string, double>> flags_of_;   // v9.7q (5a.21 (1)): accuser -> (subject -> its flag's end): the flags held here, by accuser
    std::map<std::pair<std::string, std::string>, std::string> flag_ev_;   // (subject, accuser) -> the newest flagged ALIVE taken: the proof
    std::map<std::string, std::string> my_flag_ev_;   // accuser -> our own flagged ALIVE naming it (while we cut it off)
    std::map<std::pair<std::string, std::string>, double> proof_sent_; std::map<std::string, double> proof_t_, proof_heads_;   // (sender, accuser), sender, accuser -> when a proof went
    bool voided(const std::string & acc, double t) const {   // v9.7q (5a.21 (1), DIR-I90): flagged by void_k distinct subjects, each flag unexpired
        if (c_.void_k <= 0) return false; auto it = flags_of_.find(acc); if (it == flags_of_.end()) return false;
        int n = 0; for (auto & kv : it->second) if (kv.second > t) n++; return n >= c_.void_k; }
    std::vector<std::string> void_proof(const std::string & acc, double t) const {   // the flagged ALIVEs that void acc here (void_k of them)
        std::vector<std::string> evs; auto it = flags_of_.find(acc); if (it == flags_of_.end()) return evs;
        for (auto & kv : it->second) if (kv.second > t) { auto f = flag_ev_.find({ kv.first, acc }); if (f != flag_ev_.end()) { evs.push_back(f->second); if ((int) evs.size() >= std::max(1, c_.void_k)) break; } }
        return evs; }
    static std::string ev_body(const std::vector<std::string> & evs) { std::string b(1, (char) evs.size()); for (auto & e : evs) b += e; return b; }
    void withdraw(double t, const std::string & acc, const std::string & only) {   // v9.7q (5a.21 (1)): acc's accusations held here dropped (of `only`, or of every member); a member SUSPECT by them alone is ALIVE again at its held incarnation
        if (c_.void_k <= 0 || (hz_.liar_suspect && acc == me_)) return;
        std::vector<std::string> back;
        for (auto & k : susp_) { if (!only.empty() && k != only) continue; auto it = mem_.find(k); if (it == mem_.end() || it->second.st != M_SUSPECT) continue;
            if (it->second.acc.erase(acc)) { n_withdrawn++; if (it->second.acc.empty()) back.push_back(k); } }
        for (auto & k : back) { Member & m = mem_[k]; m.st = M_ALIVE; m.last_ev.clear(); m.t_ev = 0; m.t_st = t; susp_.erase(k); if (h_.on_state) h_.on_state(t, k, M_ALIVE); }
    }
    void proof(double t, const std::string & to, const std::string & subj, const std::string & acc, bool fl) {   // v9.7q (5a.21 (3)): a node that forwarded what we drop is told why (once a (sender, accuser) a 60 s, once a sender a 10 s)
        auto pt = proof_t_.find(to); if (pt != proof_t_.end() && t - pt->second < 10) return;
        auto ps = proof_sent_.find({ to, acc }); if (ps != proof_sent_.end() && t - ps->second < c_.proof_again_s) return;
        std::vector<std::string> evs; if (fl) { auto f = flag_ev_.find({ subj, acc }); if (f != flag_ev_.end()) evs.push_back(f->second); } else evs = void_proof(acc, t);
        if (evs.empty()) return;
        h_.out(to, F_EVENTS, ev_body(evs)); proof_t_[to] = t; proof_sent_[{ to, acc }] = t; n_proof_sent++;
    }
    void proof_heads(double t, const std::string & acc) {   // v9.7q (5a.21 (2)): an accusation of us we dropped: the proof to the heads we serve (they may have taken its accuser's own copy), once an accuser a 60 s
        auto ps = proof_heads_.find(acc); if (ps != proof_heads_.end() && t - ps->second < c_.proof_again_s) return;
        std::vector<std::string> evs; if (cut(acc, t)) { auto f = my_flag_ev_.find(acc); if (f != my_flag_ev_.end()) evs.push_back(f->second); }
        if (evs.empty()) evs = void_proof(acc, t);
        if (evs.empty()) return;
        proof_heads_[acc] = t; n_proof_sent++; const std::string b = ev_body(evs);
        if (h_.event_to) h_.event_to(t, me_, b); else if (h_.heads) for (auto & hd : h_.heads()) h_.out(hd, F_EVENTS, b);
    }
    std::map<std::string, std::deque<std::pair<int64_t, uint32_t>>> pings_;   // v9.5t (5a.8): the PINGs each key sent us, a count a minute, the last hour
    void ping_in(double t, const std::string & k) { auto & q = pings_[k]; const int64_t mn = (int64_t) std::floor(t / 60.0); if (q.empty() || q.back().first != mn) q.push_back({ mn, 1 }); else q.back().second++;
        while (!q.empty() && q.front().first <= mn - 60) q.pop_front(); }
    uint32_t pings_in(const std::string & k, double t) const { auto it = pings_.find(k); if (it == pings_.end()) return 0; const int64_t mn = (int64_t) std::floor(t / 60.0); uint32_t n = 0; for (auto & x : it->second) if (x.first > mn - 60) n += x.second; return n; }
    bool cut(const std::string & k, double t) const { auto it = cut_mine_.find(k); return it != cut_mine_.end() && it->second > t; }
    // v9.6c (directory-spec 5a.14 (1), DIR-I63): a record (a LEAVE, an accusation) whose own time is before the issue of the card of its
    // subject held in the store is about an earlier life of that key (its card is its own word that it lived after: DIR-I14)
    bool old_life(const std::string & k, uint64_t at_ms) const { if (!h_.card_issued) return false; const double ci = h_.card_issued(k); return ci > -1e17 && ci > (double) at_ms / 1000.0 - unix0_; }
    std::map<std::string, double> quiet_;   // v9.5t (5a.7): the neighbours we dropped as silent, until
    // v9.6c (directory-spec 5a.15, DIR-I64): a SUSPECT, DEAD or LEAVE of a lower incarnation than the subject's ALIVE we hold, from
    // another node (a flood's, a SYNC's records: 5a.6 (d2)), is answered to its sender with that ALIVE, once a (sender, key) a minute:
    // the sender takes it by 5a's rule (a higher incarnation beats a lower SUSPECT and DEAD), so a refuted death never outlives its
    // refutation where a SYNC partner heard it (SW2: deaths carried by SYNC, their refutation flooded once)
    // (2a) (round 359; G.27 (bg)): only with an ALIVE signed AFTER the record's mark, both read on the subject's own clock: `mark_ms` is
    // a LEAVE's own time (the subject signed it) and an accusation's TICKET's time (the ticket the subject signed for the accuser,
    // never the accusation's own time: that is the accuser's clock, and a refutation follows its accusation by tens of milliseconds).
    // A ticket signed at or after the ALIVE held proves the accusation was made after that ALIVE: the accuser's word is the newer one,
    // and the ALIVE says nothing against it (v22 answered it too: the accuser took a gone member ALIVE again and accused it anew only
    // at its next failed probe). The record itself is dropped as before (5a: a lower incarnation); counted in n_unbeaten
    // (2b) (v9.6d, round 361): `again` for a record seen here before (beaten_again): its answer shares the (sender, key) minute, and
    // one that (2a) leaves unanswered is not counted again; it says whether it answered
    std::map<std::pair<std::string, std::string>, double> beat_;
    bool beaten(double t, const std::string & from, const std::string & subj, const Member & m, uint32_t inc, uint64_t mark_ms, bool again = false) {
        if (from.empty() || head_ || hz_.mute || m.alive_ev.size() != ALIVE_B || (uint32_t) get(m.alive_ev, 33, 4) <= inc) return false;
        if (get(m.alive_ev, 37, 8) <= mark_ms) { if (!again) n_unbeaten++; return false; }   // (2a): the ALIVE held is not newer than the record's mark: no answer
        auto w = beat_.find({ from, subj }); if (w != beat_.end() && t - w->second < 60) return false;
        if (beat_.size() > 4096) for (auto it = beat_.begin(); it != beat_.end();) { if (t - it->second >= 60) it = beat_.erase(it); else ++it; }
        beat_[{ from, subj }] = t; h_.out(from, F_EVENTS, std::string(1, '\1') + m.alive_ev); n_beaten++; if (again) n_beaten_seen++;
        return true;
    }
    // v9.6d (directory-spec 5a.15 (2b), DIR-I64 restated; round 361; G.27 (bi)): a SUSPECT, DEAD or LEAVE about another key that 5a's
    // seen set holds, first seen here again_s (30 s) or more before, sent again by another node. A flood's echoes along other edges and
    // the piggyback's repeats come within that, and their senders hold the ALIVE or are about to; whoever still sends the record later
    // holds it as its state (a SYNC partner's records, 5a.6 (d2)) or took it late as new. It is answered as a first sighting would be
    // by (2) and (2a), after the same checks (the state and the incarnation; an accusation's cut, 5a.8, and its ticket, DIR-I32), and
    // nothing else is done: neither applied, counted nor forwarded, the seen entry's time unchanged. v9.6c dropped it silently, so a
    // refuted death sent by SYNC to members that had seen its SUSPECT got no answer from any of them (SW2 seeds 2 and 3 on dir-emu v23)
    void beaten_again(double t, const std::string & from, const std::string & subj, uint8_t k, const std::string & e, uint32_t inc) {
        auto it = mem_.find(subj); if (it == mem_.end()) return; const Member & m = it->second;
        if (m.st == M_UNKNOWN || inc >= m.inc || m.alive_ev.size() != ALIVE_B) return;
        if (k == E_LEAVE) { beaten(t, from, subj, m, inc, get(e, 37, 8), true); return; }
        if (m.st == M_LEFT) return;   // (as a first sighting: an accusation of a key held LEFT is not answered)
        const std::string acc = h_.ku(e.substr(37, 32)); const std::string tk = e.substr(77, TICKET_B);
        { auto c = cut_.find({ subj, acc }); if (c != cut_.end() && c->second > t && !(hz_.liar_suspect && acc == me_)) return; }
        if (!ticket_ok(subj, acc, tk, get(e, 69, 8))) return;
        beaten(t, from, subj, m, inc, get(tk, 0, 8), true);
    }
    bool quiet(const std::string & k, double t) const { auto it = quiet_.find(k); return it != quiet_.end() && it->second > t; }
    // v9.6h (directory-spec 5a.16 (1), DIR-I32 restated; round 369): a refuting ALIVE with ALIVE_CUT is its subject's own signed word that it
    // cut the accuser it names off (5a.8, which only the subject can count: the PINGs between the two). That accuser's SUSPECTs and DEADs
    // about the subject are then neither counted nor forwarded here (cut_, read where 5a read it) until an hour after the ALIVE's own time
    // (the subject's clock), and never longer than an hour from now: a replayed old flag voids nothing more. An ALIVE without the bit (a
    // node before v9.6h, or a refutation of an accuser not cut) voids nobody
    void take_cut(double t, const std::string & x, const std::string & acc, uint64_t at_ms, const std::string & ev = std::string()) {
        if (acc.empty() || acc == x) return;
        const double until = std::min((double) at_ms / 1000.0 - unix0_, t) + 3600.0; if (until <= t) return;
        auto it = cut_.find({ x, acc }); if (it != cut_.end() && it->second >= until) return;
        cut_[{ x, acc }] = until; n_flags++;
        if (c_.void_k > 0) { flags_of_[acc][x] = until; if (!ev.empty()) flag_ev_[{ x, acc }] = ev;   // v9.7q (5a.21 (1)): kept by accuser, with its proof
            withdraw(t, acc, voided(acc, t) ? std::string() : x); }   // its accusation of x held here withdrawn; once voided, every one of it
    }

    static void put(std::string & o, uint64_t v, int n) { dirmeet::put_le(o, v, n); }
    static uint64_t get(const std::string & s, size_t at, int n) { return dirmeet::get_le((const uint8_t *) s.data() + at, n); }
    static std::string lp(const std::string & b) { std::string o; put(o, b.size(), 2); return o + b; }
    static bool lp_get(const std::string & s, size_t & at, std::string & out) { if (at + 2 > s.size()) return false; const size_t n = (size_t) get(s, at, 2); if (n > s.size() - at - 2) return false; out = s.substr(at + 2, n); at += 2 + n; return true; }
    uint64_t ms(double t) const { const double u = (unix0_ + t) * 1000.0; return u > 0 ? (uint64_t) u : 0; }
    double period() const { return c_.period_s * (lhm_ + 1); }
    std::vector<std::string> snapshot() const { return active(); }
    bool is_active(const std::string & k) const { for (auto & n : active_) if (n.key == k) return true; return false; }
    std::string card_key(const std::string & card) const { return h_.card_key ? h_.card_key(card) : std::string(); }
    void raise(double t, const char * why) { (void) t; (void) why; inc_++; if (h_.inc_raised) h_.inc_raised(inc_); }
    bool may_member(const std::string & k) const { return h_.member_card ? h_.member_card(k) : h_.has_card(k); }   // v9.5o (5a.2, DIR-I38)
    bool guard(const std::string & k, int but = -1) const {   // at most 1 neighbour a network and 2 young keys of 5 (M2, DIR-I30); v9.5x (5a.11): `but`, read as if that neighbour had left
        const std::string net = h_.net_of(k); int same = 0, young = 0; const bool y = h_.young(k);
        for (size_t i = 0; i < active_.size(); i++) { if ((int) i == but) continue; const Nb & n = active_[i]; if (!net.empty() && h_.net_of(n.key) == net) same++; if (h_.young(n.key)) young++; }
        return same < c_.net_cap && (!y || young < c_.young_cap);
    }
    std::string ticket(double t, const std::string & holder) const {   // time (u64 ms) | degree (u8) | sig over "DNILE-NB1" | X | holder | time | degree
        std::string b; put(b, ms(t), 8); b.push_back((char) active_.size());
        return b + h_.sign("DNILE-NB1" + h_.kw(me_) + h_.kw(holder) + b);
    }
    bool ticket_ok(const std::string & x, const std::string & holder, const std::string & tk, uint64_t at_ms) const {   // signed by X, naming the holder, at most 180 s old at `at_ms`
        if (tk.size() != TICKET_B) return false; const uint64_t tt = get(tk, 0, 8);
        if (tt > at_ms + 5000 || (at_ms > tt && at_ms - tt > (uint64_t) (c_.ticket_valid_s * 1000))) return false;
        return h_.verify(x, "DNILE-NB1" + h_.kw(x) + h_.kw(holder) + tk.substr(0, 9), tk.substr(9));
    }
    std::string nb_body(bool high) const { std::string b(1, (char) (high ? 1 : 0)); const std::string oc = h_.own_card ? h_.own_card() : std::string(); if (!oc.empty()) b += lp(oc); return b; }   // v9.5q (5a.3): a NEIGHBOR's priority and our card
    void reply_yes(double t, const std::string & k) { std::string r(1, '\1'); r += ticket(t, k); h_.out(k, F_NREPLY, r); }
    void renew_all(double t) { for (auto & n : active_) h_.out(n.key, F_TICKET, ticket(t, n.key)); }   // at every change of the view (its degree)
    void add_active(double t, const std::string & k) {
        if (is_active(k) || k == me_) return; const bool first = active_.empty();
        Nb n; n.key = k; n.t_added = t; active_.push_back(n);
        for (auto it = passive_.begin(); it != passive_.end(); ++it) if (*it == k) { passive_.erase(it); break; }
        renew_all(t);
        { std::string e = alive(t, std::string(32, '\0')); seen(e); h_.out(k, F_EVENTS, std::string(1, '\1') + e); }   // our ALIVE to the new neighbour
        auto m = mem_.find(k); if (m != mem_.end() && (m->second.st == M_SUSPECT || m->second.st == M_DEAD) && !m->second.last_ev.empty()) h_.out(k, F_EVENTS, std::string(1, '\1') + m->second.last_ev);   // what we hold against it: it refutes at once
        if (first && h_.note) h_.note(t, 1, k);
        if (h_.on_link) h_.on_link(t, k, true);   // 03.7
    }
    void remove_active(double t, const std::string & k, bool tell) {
        for (auto it = active_.begin(); it != active_.end(); ++it) if (it->key == k) { active_.erase(it); break; }
        held_.erase(k); if (tell) h_.out(k, F_DISC, std::string());
        if (state_of(k) != M_LEFT) passive_add(k);   // (a DEAD one kept too: the passive check finds the other half of a split again, P44)
        renew_all(t);
        if (h_.on_link) h_.on_link(t, k, false);   // 03.7
    }
    void relink(double t, const std::string & k) {   // v9.5r (5a.4, DIR-I45): taken back by a NEIGHBOR when the view is short and the guard and the gate allow (its ticket comes in the reply), else told by a DISCONNECT
        if (k.empty() || k == me_) return; auto r = relink_.find(k); if (r != relink_.end() && t - r->second < c_.fill_s) return; relink_[k] = t;
        if (relink_.size() > 256) for (auto it = relink_.begin(); it != relink_.end();) { if (t - it->second > 60) it = relink_.erase(it); else ++it; }
        if ((int) active_.size() < c_.active && !cut(k, t) && !quiet(k, t) && state_of(k) != M_LEFT && may_member(k) && guard(k)) { nb_asked_[k] = t; h_.out(k, F_NEIGHBOR, nb_body(false)); n_relink_nb++; }
        else { h_.out(k, F_DISC, std::string()); n_relink_disc++; }
    }
    void passive_add(const std::string & k) {   // only with a checked card, at most 4 a network, 30 at most
        if (k.empty() || k == me_ || is_active(k)) return; for (auto & x : passive_) if (x == k) return;
        if (!h_.has_card(k) || state_of(k) == M_LEFT || cut(k, t_last_tick_) || quiet(k, t_last_tick_)) return;
        const std::string net = h_.net_of(k); int same = 0; if (!net.empty()) for (auto & x : passive_) if (h_.net_of(x) == net) same++;
        if (same >= c_.passive_net_cap) return;
        if ((int) passive_.size() >= c_.passive) passive_.erase(passive_.begin() + (long) rng_->below(passive_.size()));
        passive_.push_back(k);
    }
    std::string alive(double t, const std::string & refutes32, bool cut_flag = false) const {   // (v9.6h, 5a.16 (1): cut_flag, the degree byte's bit 7)
        std::string e(1, (char) E_ALIVE); e += h_.kw(me_); put(e, inc_, 4); put(e, ms(t), 8); e.push_back((char) ((active_.size() & 0x7F) | (cut_flag ? ALIVE_CUT : 0))); e += refutes32;
        return e + h_.sign("DNILE-EV1" + e);
    }
    std::string seen_key(const std::string & e) const {   // (kind, subject, incarnation, accuser)
        const uint8_t k = (uint8_t) e[0]; std::string s = e.substr(0, 1 + 32 + 4); if (k == E_SUSPECT || k == E_DEAD) s += e.substr(37, 32); return s;
    }
    void seen(const std::string & e) { seen_[seen_key(e)] = t_last_tick_; }
    void flood(double t, const std::string & e, const std::string & except) {   // at once, to every active neighbour but the one it came from, and the heads; then piggybacked
        (void) t; n_flooded++;
        for (auto & n : active_) if (n.key != except) h_.out(n.key, F_EVENTS, std::string(1, '\1') + e);
        if (h_.event_out) h_.event_out(t, e, except);   // 03.8 (5c): to the observers whose TOPs hold its subject, as UPDATE
        else if (h_.heads) for (auto & hd : h_.heads()) if (hd != except) h_.out(hd, F_EVENTS, std::string(1, '\1') + e);
        const double S = (double) members_alive() + 1.0; Pig p; p.ev = e; p.left = 2 * (int) std::ceil(std::log10(S + 1.0)); pig_.push_front(p);
        while (pig_.size() > 64) pig_.pop_back();
    }
    std::string pig(double t, const std::string & to) {   // the piggyback: what concerns `to` first, then the newest; 6 events and 1,200 bytes at most (G.5 (a))
        (void) t; std::string body; int m = 0; std::vector<std::string> evs;
        auto mt = mem_.find(to); if (mt != mem_.end() && (mt->second.st == M_SUSPECT || mt->second.st == M_DEAD) && !mt->second.last_ev.empty()) evs.push_back(mt->second.last_ev);
        for (auto & p : pig_) if (p.left > 0) {
            if (p.ev.size() >= 37) { const uint8_t k = (uint8_t) p.ev[0]; auto sm = mem_.find(h_.ku(p.ev.substr(1, 32)));   // round 537 (5a.19, DIR-I83): a beaten event's repeats end here
                if (pig_stale(k, (uint32_t) get(p.ev, 33, 4), sm != mem_.end(), sm != mem_.end() ? sm->second.st : M_UNKNOWN, sm != mem_.end() ? sm->second.inc : 0)) { p.left = 0; n_pig_stale++; continue; } }
            evs.push_back(p.ev); }
        std::set<std::string> took;
        for (auto & e : evs) { if (m >= c_.pig_events || body.size() + e.size() > c_.pig_bytes) break; if (!took.insert(e).second) continue; body += e; m++; }
        for (auto & p : pig_) if (took.count(p.ev) && p.left > 0) p.left--;
        while (!pig_.empty() && pig_.back().left <= 0) pig_.pop_back();
        return std::string(1, (char) m) + body;
    }
    size_t members_alive() const { return n_alive_; }
    double dead_floor() const {   // v9.6h (5a.16 (4)): the floor on DEAD at once; a negative dead_floor_s: Tmin (as susp_timeout's)
        if (c_.dead_floor_s >= 0) return c_.dead_floor_s;
        const double S = (double) members_alive() + 1.0; return std::max(c_.susp_min_s, 4.0 * std::log10(std::max(S, 1.0)) * c_.period_s);
    }
    double susp_timeout(const Member & m) const {   // max(Tmin, Tmax - (Tmax - Tmin) log(C + 1) / log(K + 1)) (Lifeguard; M3 a); round 944: swarm_susp_time, 5a.27's branch in it
        return swarm_susp_time(c_, (double) members_alive() + 1.0, degree_of(m), std::max(0, (int) m.acc.size() - 1), dead_floor());   // (with no floor event_in took a full confirmation DEAD at once)
    }
    int degree_of(const Member & m) const { uint64_t best = 0; int d = 0; for (auto & a : m.acc) if (a.second.t_ms >= best) { best = a.second.t_ms; d = a.second.degree; } return d; }   // the freshest accusing ticket's (G.5 (b))
    void probe(double t, const std::string & x, int tries = 1, const Probe * prev = nullptr) {   // (v9.6h, 5a.17: prev, the probe whose next PING this is)
        Probe p; p.key = x; p.seq = seq_++; p.t_sent = t; p.tries = tries;
        const double rtt = h_.rtt_of(x); const double base = rtt > 0 ? (h_.path_of(x) == 1 ? 2.0 : 1.0) * rtt + c_.probe_timeout_s : c_.probe_timeout_s; p.timeout = base * (lhm_ + 1);   // v9.5r (5a.4): 200 ms beyond the session's own trip (a direct trip across regions is 120-330 ms: 200 ms alone failed every such probe); over a relay twice its trip, as before
        if (c_.answer_cap_s > 0) {   // v9.6h (5a.17 (3)): the probe's PINGs kept (an ACK to any of them answers it); its last PING waits for the target's own answer time (not x (LHM + 1): measured here)
            if (prev) p.pings = prev->pings;
            Ping g; g.seq = p.seq; g.t_sent = t; g.own = p.timeout; g.base = base; g.teach = is_active(x) && h_.path_of(x) != 2; p.pings.push_back(g);   // (5a.17 (2): only a PING over the active link teaches)
            if (tries >= 2 && tries < c_.probe_tries) p.timeout *= c_.ping_gap;   // (open item 34 (l), measured only: 1 by default)
            else if (tries >= c_.probe_tries) { auto a = ans_.find(x); if (a != ans_.end()) p.timeout = std::max(p.timeout, a->second + c_.probe_timeout_s); }
        }
        std::string b; put(b, p.seq, 4); b += pig(t, x); h_.out(x, F_PING, b); probes_.push_back(p);
        if (c_.answer_cap_s > 0 && tries < c_.probe_tries && p.timeout <= 0) { const Probe q = probes_.back(); probes_.pop_back(); n_retried++; probe(t, x, tries + 1, &q); }   // (ping_gap 0: the next PING at once)
    }
    // v9.6h (directory-spec 5a.17, DIR-I68; round 372): X's own answer to our PING. An ACK answers the open probe any of whose PINGs it
    // names (LHM - 1), else, within the cap, it is an ended probe's PING's late answer; either way it may teach X's answer time
    void ack_in(double t, const std::string & from, uint32_t seq) {
        for (auto it = probes_.begin(); it != probes_.end(); ++it) {
            if (it->key != from) continue;
            for (size_t i = 0; i < it->pings.size(); i++) if (it->pings[i].seq == seq) {
                const Probe p = *it; probes_.erase(it); if (lhm_ > 0) lhm_--;   // a successful probe: LHM - 1
                const Ping g = p.pings[i]; if (t - g.t_sent > g.own) n_ans_late++;
                for (size_t j = 0; j < p.pings.size(); j++) if (j != i) { sent_.push_back({ p.key, p.pings[j] }); while (sent_.size() > 64) sent_.pop_front(); }
                learn(t, from, g); return;
            }
        }
        for (auto it = sent_.begin(); it != sent_.end(); ++it) if (it->key == from && it->g.seq == seq) { const Ping g = it->g; sent_.erase(it); learn(t, from, g); return; }
    }
    void learn(double t, const std::string & x, const Ping & g) {   // 5a.17 (2), (4): a late answer sets or raises A(X); one no longer halves it (or brings it to the answer); forgotten once at or under X's own timeout at LHM 0
        const double a = t - g.t_sent; if (!g.teach || a < 0 || a > c_.answer_cap_s) return;
        auto it = ans_.find(x);
        if (it == ans_.end()) { if (a > g.base) { ans_[x] = a; n_ans_taught++; } return; }
        if (a > it->second) { it->second = a; n_ans_taught++; return; }
        it->second = std::max(a, it->second / 2); if (it->second <= g.base) { ans_.erase(it); n_ans_forgot++; }
    }
    void ended(const Probe & p) { for (auto & g : p.pings) { sent_.push_back({ p.key, g }); while (sent_.size() > 64) sent_.pop_front(); } }   // 5a.17 (5): a probe failed or dropped: its PINGs' answers may still come within the cap
    void accuse(double t, const std::string & x) {   // no ACK: SUSPECT(X), signed with the ticket X gave us, flooded
        auto hd = held_.find(x); if (hd == held_.end() || !ticket_ok(x, me_, hd->second.raw, ms(t))) return;   // only a ticket holder may accuse X
        Member & m = mem_[x]; if (m.st == M_DEAD || m.st == M_LEFT) return;
        auto al = acc_last_.find({ me_, x }); if (al != acc_last_.end() && t - al->second < 10) return;   // one an accuser a subject a 10 s
        std::string e(1, (char) E_SUSPECT); e += h_.kw(x); put(e, m.inc, 4); e += h_.kw(me_); put(e, ms(t), 8); e += hd->second.raw; e += h_.sign("DNILE-EV1" + e);
        my_accused_.insert(x); n_suspects++; event_in(t, std::string(), e);
    }
    void declare_dead(double t, const std::string & x) {
        Member & m = mem_[x]; if (m.st == M_DEAD || m.st == M_LEFT) return;
        m.st = M_DEAD; m.t_st = t; n_dead++; my_accused_.erase(x); susp_.erase(x); ans_.erase(x);   // a real crash says nothing of its probers (LHM unchanged)
        if (is_active(x)) remove_active(t, x, false);
        if (h_.on_state) h_.on_state(t, x, M_DEAD);
        auto hd = held_.find(x);
        if (hd != held_.end() && ticket_ok(x, me_, hd->second.raw, ms(t)) && !head_) {   // a ticket holder that reached DEAD by its rule signs and floods its DEAD (an accusation, no authority by itself)
            std::string e(1, (char) E_DEAD); e += h_.kw(x); put(e, m.inc, 4); e += h_.kw(me_); put(e, ms(t), 8); e += hd->second.raw; e += h_.sign("DNILE-EV1" + e);
            seen(e); m.last_ev = e; if (ms(t) > m.t_ev) m.t_ev = ms(t); flood(t, e, std::string());
        }
        held_.erase(x);
    }
    bool budget(double t, const std::string & acc, uint8_t kind) {   // G.5 (c): from one accuser at most 2 SUSPECTs in 10 s and 1 DEAD a minute forwarded
        auto & q = kind == E_DEAD ? fw_dead_[acc] : fw_susp_[acc]; const double w = kind == E_DEAD ? 60 : 10; const int cap = kind == E_DEAD ? c_.acc_dead_60s : c_.acc_susp_10s;
        while (!q.empty() && t - q.front() > w) q.pop_front();
        if ((int) q.size() >= cap) return false; q.push_back(t); return true;
    }
    void refute(double t, const std::string & accuser, const std::string & via, uint32_t at_inc, bool raise_inc = true) {   // a SUSPECT or DEAD about us: inc + 1, an ALIVE naming the accuser, flooded and sent back where it came from
        auto & r = refutes_[me_]; size_t old = 0; while (old < r.size() && t - r[old].second >= 3600) old++; r.erase(r.begin(), r.begin() + (long) old);   // (v9.5t: kept an hour, no more)   (v9.6h: counted first; nothing is sent between, so the frames go as before)
        r.push_back({ accuser, t }); int n = 0; for (auto & x : r) if (x.first == accuser) n++;
        const bool cut_now = n >= c_.cut_min && (double) n > c_.cut_share * (double) pings_in(accuser, t);   // v9.5t (directory-spec 5a.8): refuted more than 3% of the PINGs it sent us in the hour, and 8 times at least (v9.5s: twice)
        if (cut_now) cut_mine_[accuser] = t + 3600;   // no new ticket, no NEIGHBOR, no JOIN from it for an hour
        const bool flag = cut(accuser, t);   // v9.6h (5a.16 (1)): every refuting ALIVE that names an accuser we cut off says so (this cut's own too): the others void it on our word alone
        if (raise_inc) { if (at_inc >= inc_) inc_ = at_inc; raise(t, "a refutation"); n_refuted++; }
        else { n_realive++;   // v9.5r (5a.4): an accusation of an older incarnation: our current ALIVE (no new raise: SW7), flooded, as a refutation
            if (cut_now) { raise(t, "a cut"); n_cut_raise++; } }   // v9.6h (5a.16 (1)): the ALIVE that says a cut is of a new incarnation, so that it passes every node's seen set and is flooded on
        if (lhm_ < c_.lhm_max) lhm_++;   // a refuted suspicion of itself (Lifeguard)
        std::string e = alive(t, h_.kw(accuser), flag); if (flag) my_flag_ev_[accuser] = e; seen(e); flood(t, e, std::string()); if (!via.empty() && !is_active(via)) h_.out(via, F_EVENTS, std::string(1, '\1') + e);
        if (cut_now && is_active(accuser)) { remove_active(t, accuser, true); passive_.erase(std::remove(passive_.begin(), passive_.end(), accuser), passive_.end()); n_cut++; if (h_.note) h_.note(t, 3, accuser); }   // refuted twice in an hour: cut off (no new ticket)
        if (h_.note) h_.note(t, 2, accuser);
    }
    void event_in(double t, const std::string & from, const std::string & e) {   // an event heard (or our own, from == ""): checked, counted, flooded once
        const uint8_t k = (uint8_t) e[0]; if (e.size() != ev_size(k)) { n_dropped++; return; }
        const std::string subj = h_.ku(e.substr(1, 32)); const uint32_t inc = (uint32_t) get(e, 33, 4);
        const std::string signer = (k == E_SUSPECT || k == E_DEAD) ? h_.ku(e.substr(37, 32)) : subj;
        if (!h_.verify(signer, "DNILE-EV1" + e.substr(0, e.size() - 64), e.substr(e.size() - 64))) { n_dropped++; return; }   // DIR-I14: only X's own signature raises X
        if (k != E_ALIVE && subj != me_ && old_life(subj, get(e, k == E_LEAVE ? 37 : 69, 8))) { n_old_life++; if (h_.trace) h_.trace(t, 36, subj, signer, from); return; }   // v9.6c (5a.14, DIR-I63): a LEAVE or an accusation made before the subject's card held: about an earlier life, neither applied, counted nor forwarded, and not marked seen (a later one of the same identity counts)
        const std::string sk = seen_key(e);
        { auto sn = seen_.find(sk); if (sn != seen_.end() && !from.empty()) { if (k != E_ALIVE && subj != me_ && t - sn->second >= c_.again_s) beaten_again(t, from, subj, k, e, inc);
            else if ((k == E_SUSPECT || k == E_DEAD) && subj == me_ && c_.retry_keep_s > 0) self_again(t, from, signer, inc);   // v9.7s (5a.22 rule 2, round 714): a try of a record we saw
            return; } }   // v9.6d (5a.15 (2b)): a record seen 30 s or more before, sent again: answered with the ALIVE that beats it, and nothing more
        seen_[sk] = t;
        if (k == E_ALIVE) {
            if (subj == me_) return;
            const std::string ref = e.substr(1 + 32 + 4 + 8 + 1, 32);
            if (((uint8_t) e[45] & ALIVE_CUT) && ref != std::string(32, '\0')) take_cut(t, subj, h_.ku(ref), get(e, 37, 8), e);   // v9.6h (5a.16 (1)): the subject's own word that it cut that accuser off, taken whatever we hold of the subject
            Member & m = mem_[subj];
            if ((m.st == M_DEAD || m.st == M_LEFT) && inc <= m.inc) { if (h_.trace) h_.trace(t, 23, subj, from, std::to_string(inc)); return; }   // a late ALIVE of the same incarnation: refused (SWIM)
            if (m.st == M_SUSPECT && inc <= m.inc) { if (h_.trace) h_.trace(t, 22, subj, from, std::to_string(inc));   // v9.6h (5a.16 (5); open item 34 (g)): only a higher incarnation beats a SUSPECT (5a, SWIM); v9.5c-v9.6f took a first-seen ALIVE of the incarnation suspected as ALIVE and cleared its accusations
                if (inc == m.inc) { n_same_inc++; if (m.alive_ev.size() != ALIVE_B || (uint32_t) get(m.alive_ev, 33, 4) < inc) m.alive_ev = e; }   // (kept as the latest ALIVE it signed: 5a.15 (1))
                return;
            }
            if (m.st != M_UNKNOWN && inc < m.inc) return;
            const bool higher = m.st == M_UNKNOWN || inc > m.inc, was_down = m.st == M_DEAD || m.st == M_SUSPECT || m.st == M_LEFT, was_unknown = m.st == M_UNKNOWN;   // (round 722, 5c.14 (4): was_unknown)   // (v9.6c, 5a.15: from LEFT too, the host told: its card kept apart comes back)
            if (ref != std::string(32, '\0')) {   // a refutation: the accuser it names (v9.6h, 5a.16 (2): two refutations alone void nobody; 5a's count of them here is gone)
                if (my_accused_.count(subj)) { my_accused_.erase(subj); if (lhm_ < c_.lhm_max) lhm_++; }   // our probe failed and its target was alive: the fault was here
            }
            if (inc >= m.inc) m.alive_ev = e;   // v9.6c (5a.15): the latest ALIVE it signed, to answer a record it beats
            m.st = M_ALIVE; m.inc = std::max(m.inc, inc); m.acc.clear(); m.last_ev.clear(); m.t_ev = 0; m.t_st = t; susp_.erase(subj);
            if (!is_active(subj)) passive_add(subj);   // a member heard ALIVE (signed by itself) is a candidate for the view
            if ((was_down || ((was_unknown || higher) && c_.alive_unknown)) && h_.on_state) h_.on_state(t, subj, M_ALIVE);   // (round 722, 5c.14 (4): a key held not at all too; round 725, 5c.14 (4b): and a key held ALIVE that this ALIVE raises, so a card kept apart while the key was ALIVE at the death's incarnation comes back at its raise)
            if (h_.trace && (was_down || was_unknown)) h_.trace(t, was_unknown ? 21 : 20, subj, from, std::to_string(inc));   // (round 724: the test read)
            if (higher && !hz_.liar_suspect && (!hz_.mute || from.empty())) flood(t, e, from);
            return;
        }
        if (k == E_LEAVE) {
            if (subj == me_) return; Member & m = mem_[subj]; if (m.st != M_UNKNOWN && inc < m.inc) { beaten(t, from, subj, m, inc, get(e, 37, 8)); return; }   // (v9.6c, 5a.15: answered with the ALIVE that beats it, when signed after this LEAVE's own time)
            m.st = M_LEFT; m.inc = inc; m.t_st = t; m.acc.clear(); susp_.erase(subj); ans_.erase(subj); m.t_ev = get(e, 37, 8); m.last_ev = e;   // (v9.5t, 5a.6: the LEAVE's own time; the LEAVE kept as its record, for SYNC)
            if (is_active(subj)) remove_active(t, subj, false); passive_.erase(std::remove(passive_.begin(), passive_.end(), subj), passive_.end()); held_.erase(subj);
            if (h_.on_state) h_.on_state(t, subj, M_LEFT);
            if (!hz_.mute || from.empty()) flood(t, e, from);
            return;
        }
        // SUSPECT or DEAD: counted only with a valid ticket of its subject naming the accuser (DIR-I32)
        const std::string acc = signer; const uint64_t et = get(e, 69, 8); const std::string tk = e.substr(77, TICKET_B);
        if (subj != me_ && !(hz_.liar_suspect && acc == me_)) {   // (v9.5t, 5a.8: the emulator's liar does not obey the others' rule about itself: it fell silent after two refutations, and no subject's cut was ever tried)
            auto c = cut_.find({ subj, acc }); const bool fl = c != cut_.end() && c->second > t, vd = !fl && voided(acc, t);   // v9.6h (5a.16 (1)): flagged by its subject; v9.7q (5a.21 (1), DIR-I90): voided by three subjects' flags
            if (fl || vd) { if (fl) n_dropped++; else n_voided_drop++; if (h_.trace) h_.trace(t, 7, subj, acc, from);
                if (c_.void_k > 0 && !from.empty() && from != acc && ticket_ok(subj, acc, tk, et)) proof(t, from, subj, acc, fl);   // v9.7q (5a.21 (3)): a forwarder that did not know is told
                return; } }
        if (!ticket_ok(subj, acc, tk, et)) { n_dropped++; if (h_.trace) h_.trace(t, 35, subj, acc, from); return; }
        if (subj == me_) {
            if (c_.void_k > 0 && from == acc && (cut(acc, t) || voided(acc, t))) { n_self_drop++; seen_.erase(sk); proof_heads(t, acc); if (h_.trace) h_.trace(t, 30, me_, acc, from); return; }   // (round 708's mend: the record leaves the seen set, so a copy someone else forwards is answered)   // v9.7q (5a.21 (2), DIR-I91): every node holding our flag or its void drops it, so nobody took it: no raise; our heads get the proof
            if (c_.susp_try_s > 0 && c_.void_k > 0 && !from.empty() && from != acc && voided(acc, t)) try_proof(t, from, acc);   // v9.7t (5a.23 (4), DIR-I95): the stale node that sent it learns the void
            if (h_.trace) h_.trace(t, 31, me_, acc, from); if (inc >= inc_) refute(t, acc, from, inc); else refute(t, acc, from, inc, false); return; }   // (v9.5r, 5a.4: an accusation of an older incarnation is answered too, by our current ALIVE: a JOIN's raise told nobody but the contact)
        Member & m = mem_[subj]; const bool tr_new = m.st == M_UNKNOWN || m.st == M_ALIVE;   // (round 724: the test read)
        if (m.st == M_LEFT || (m.st != M_UNKNOWN && inc < m.inc)) { if (m.st != M_LEFT) beaten(t, from, subj, m, inc, get(tk, 0, 8)); return; }   // (v9.6c, 5a.15: answered with the ALIVE that beats it, when signed after this accusation's ticket)
        { auto al = acc_last_.find({ acc, subj }); if (al != acc_last_.end() && t - al->second < 10 && m.acc.count(acc)) return; acc_last_[{ acc, subj }] = t; }
        if (acc_last_.size() > 8192) acc_last_.clear();
        Acc a; a.t_ms = get(tk, 0, 8); a.degree = (uint8_t) tk[8]; m.acc[acc] = a; m.last_ev = e; if (et > m.t_ev) m.t_ev = et;   // (v9.5t, 5a.6: the newest accusation's own time)
        if (m.st == M_UNKNOWN || m.st == M_ALIVE) { m.st = M_SUSPECT; m.inc = std::max(m.inc, inc); m.t_susp = t; susp_.insert(subj);
            if (c_.susp_try_s > 0 && !head_ && !hz_.mute && !from.empty() && acc != me_ && !held_.count(subj)) stry_new(t, subj); }   // v9.7t (5a.23 (1)): taken from another's accusation, no ticket of it held: tried at its subject 3 s +- 25% later
        if (h_.trace) h_.trace(t, (tr_new && m.st == M_SUSPECT ? (held_.count(subj) ? 2 : 1) : 3) + (k == E_DEAD ? 10 : 0), subj, acc, from);   // (round 724: the test read)
        if ((!hz_.mute || from.empty()) && budget(t, acc, k)) flood(t, e, from);
        // the buddy probe (C3 2): a ticket holder of X that hears SUSPECT(X) probes X at once, the SUSPECT inside
        if (!head_ && acc != me_ && held_.count(subj) && m.st == M_SUSPECT) {
            if (hz_.liar_suspect) accuse(t, subj);   // (a colluder confirms at once)
            else { bool pending = false; for (auto & p : probes_) if (p.key == subj) pending = true; if (!pending) probe(t, subj); }
        }
        const int deg = degree_of(m), C = (int) m.acc.size() - 1;
        if (m.st == M_SUSPECT && deg >= 3 && C >= deg - 1) { if (t - m.t_susp >= dead_floor()) { if (h_.trace) h_.trace(t, 9, subj, std::to_string(C), std::to_string(deg)); declare_dead(t, subj); } else n_floor_held++; }   // every other ticket holder confirmed: DEAD at once (C3 3); v9.6h (5a.16 (4), DIR-I67): never sooner than the floor after we took it SUSPECT (the tick declares it at the floor's end; a refutation inside the floor beats it)
    }
    void self_again(double t, const std::string & from, const std::string & acc, uint32_t inc) {   // v9.7s (5a.22 rule 2): a record of us seen
        // already, sent again by `from`: our current ALIVE to it alone (signed once an incarnation), once a sender per 5 s; no raise
        // (its incarnation is below ours), no flood; nothing to an accuser we cut or voided (5a.21 (2)), nothing for one of our own incarnation
        if (inc >= inc_ || (from == acc && (cut(acc, t) || voided(acc, t)))) { if (h_.trace) h_.trace(t, 33, me_, acc, from); return; }
        auto it = self_again_t_.find(from); if (it != self_again_t_.end() && t - it->second < 5.0) { if (h_.trace) h_.trace(t, 34, me_, acc, from); return; }
        if (self_again_t_.size() >= 4096) self_again_t_.clear(); self_again_t_[from] = t;
        if (my_alive_.empty() || my_alive_inc_ != inc_) { my_alive_ = alive(t, std::string(32, '\0')); my_alive_inc_ = inc_; seen(my_alive_); }
        h_.out(from, F_EVENTS, std::string(1, '\1') + my_alive_); n_self_again++; if (h_.trace) h_.trace(t, 32, me_, acc, from);
        if (c_.susp_try_s > 0 && c_.void_k > 0 && from != acc && voided(acc, t)) try_proof(t, from, acc);   // v9.7t (5a.23 (4), DIR-I95)
    }
    // v9.7t (directory-spec 5a.23, DIR-I94, DIR-I95): the suspicion's try. A member that took a key SUSPECT by another's accusation
    // and holds no ticket of it (no buddy probe of its own carries the record) sends that record to the subject alone, once a
    // suspicion, susp_try_s +- 25% (a hash of the member, the key and the time) after taking it, inside 5a.22's cap and before its
    // DEAD tries; the entry ends when the key leaves SUSPECT here, when a ticket of it is held, or 10 s after its try
    void try_proof(double t, const std::string & to, const std::string & acc) { const uint64_t p0 = n_proof_sent; proof(t, to, me_, acc, false); if (n_proof_sent != p0) n_try_proofs++; }
    void stry_new(double t, const std::string & k) {
        if (stry_.size() >= (size_t) std::max(1, c_.retry_max)) return;
        STry s; s.due = t + c_.susp_try_s * (0.75 + 0.5 * (double) (fnv(me_ + "|" + k + "|" + std::to_string((long long) std::floor(t * 1000.0))) % 10001) / 10000.0);
        stry_[k] = s; n_stry_entries++; if (h_.trace) h_.trace(t, 4, k, std::to_string(s.due), std::string());
    }
    bool stry_tick(double t) {   // true when a try went (the cap's slot taken)
        for (auto it = stry_.begin(); it != stry_.end();) {
            auto m = mem_.find(it->first); const int st = m == mem_.end() ? M_UNKNOWN : m->second.st; bool end = false;
            if (st != M_SUSPECT && !(st == M_DEAD && it->second.at_dead)) { end = true;   // (v9.7x, 5a.24 (2): an entry kept at its lone accuser's DEAD lives on to its try)
                if (it->second.t_try < 0) { if (st == M_DEAD) n_stry_dead_first++; else if (st == M_ALIVE) n_stry_alive_first++; }
                else if (st == M_ALIVE && t - it->second.t_try <= 10.0) n_stry_ok++; else n_stry_noans++; }
            else if (it->second.t_try >= 0) { if (t - it->second.t_try > 10.0) { end = true; n_stry_noans++; } }   // tried, no answer within 10 s: spent (its suspicion runs on)
            else if (st == M_SUSPECT && held_.count(it->first)) { end = true; n_stry_held_end++; }   // its neighbour now: the buddy probe carries the record (v9.7x: counted, 5a.24 (3))
            if (end) it = stry_.erase(it); else ++it; }
        const bool streak = t < retry_streak_until_ && retry_miss_ < 5;
        if (c_.stry_gap_s > 0 ? t < t_stry_ + c_.stry_gap_s : t < t_retry_ + (streak ? 1.0 : c_.retry_gap_s)) return false;   // v9.7x (5a.24 (1), DIR-I94): their own cap, one a stry_gap_s (0: DIR-I92's cap, shared with 5a.22's tries)
        auto best = stry_.end(); for (auto it = stry_.begin(); it != stry_.end(); ++it) if (it->second.t_try < 0 && it->second.due <= t && (best == stry_.end() || it->second.due < best->second.due)) best = it;
        if (best == stry_.end()) return false;
        auto m = mem_.find(best->first); if (m == mem_.end() || m->second.last_ev.empty()) { stry_.erase(best); return false; }
        h_.out(best->first, F_EVENTS, std::string(1, '\1') + m->second.last_ev); best->second.t_try = t; if (c_.stry_gap_s > 0) t_stry_ = t; else t_retry_ = t; n_stry_sent++; if (h_.trace) h_.trace(t, 5, best->first, std::string(), std::string()); return true;
    }
    // v9.7r (directory-spec 5a.22, DIR-I92, DIR-I93): a holder tries its DEAD again: the record that took a key DEAD here, sent again
    // to that key alone at its ages 20 s, 60 s, 3, 10 and 30 minutes and an hour (each moved up to 25% either way by a hash of the
    // pair: the holders of one death do not try together), one try a 5 s at most, the entry due first; one entry not yet due every
    // 5 minutes; a try answered within 10 s by an ALIVE that beats it starts a streak (one a second over the rest, the newest
    // first, for 60 s or until 5 in a row go unanswered). No record and no signature made; a LEFT key never tried.
    static uint64_t fnv(const std::string & s) { uint64_t h = 1469598103934665603ull; for (unsigned char ch : s) { h ^= ch; h *= 1099511628211ull; } return h; }
    double retry_age(const std::string & k, int i) const { static const double A[6] = { 20, 60, 180, 600, 1800, 3600 };
        return A[i] * (0.75 + 0.5 * (double) (fnv(me_ + "|" + k + "|" + std::to_string(i)) % 10001) / 10000.0); }
    void retry_send(double t, const std::string & k, Retry & r, bool streak) { h_.out(k, F_EVENTS, std::string(1, '\1') + r.rec); r.t_try = t; r.in_streak = streak; n_retry_sent++; if (h_.trace) h_.trace(t, 10, k, streak ? "s" : "", std::string()); }
    void retry_tick(double t) {
        if (c_.retry_keep_s <= 0) { if (!stry_.empty()) stry_tick(t); return; }   // v9.7t (5a.23): the suspicion's tries alone (5a.22 off)
        if (t_retry_rand_ < 0) t_retry_rand_ = t + c_.retry_rand_s;   // (round 712's mend) the 5-minute clock from the member's first retry tick
        if (t >= t_retry_scan_ + 1.0) { t_retry_scan_ = t;
            for (auto & kv : mem_) { const Member & m = kv.second; if (m.st != M_DEAD || m.last_ev.empty() || kv.first == me_ || t - m.t_st > c_.retry_keep_s) continue;
                auto it = dretry_.find(kv.first); if (it != dretry_.end() && it->second.rec == m.last_ev) continue;   // (a newer record: a new schedule)
                Retry r; r.rec = m.last_ev; r.t_dead = m.t_st; r.next = m.t_st + retry_age(kv.first, 0); dretry_[kv.first] = r; }
            for (auto it = dretry_.begin(); it != dretry_.end();) {
                Retry & r = it->second; auto m = mem_.find(it->first); bool end = t - r.t_dead > c_.retry_keep_s || (h_.has_card && !h_.has_card(it->first));
                if (m != mem_.end() && m->second.st != M_DEAD) { end = true;   // ALIVE again (or LEFT): the entry ends; answered within 10 s of a try: a streak
                    if (m->second.st != M_LEFT && r.t_try >= 0 && t - r.t_try <= 10.0) { n_retry_ok++; retry_streak_until_ = t + 60.0; retry_miss_ = 0; } }
                else if (r.in_streak && t - r.t_try > 10.0) { r.in_streak = false; retry_miss_++; }
                if (end) it = dretry_.erase(it); else ++it; }
            while (dretry_.size() > (size_t) c_.retry_max) { auto old = dretry_.begin(); for (auto it = dretry_.begin(); it != dretry_.end(); ++it) if (it->second.t_dead < old->second.t_dead) old = it; dretry_.erase(old); } }
        if (!stry_.empty() && stry_tick(t) && c_.stry_gap_s <= 0) return;   // v9.7t (5a.23 (3)): a suspicion's try first, inside the shared cap (v9.7x, 5a.24 (1): with its own cap it holds no DEAD try back)
        if (dretry_.empty()) { if (t >= t_retry_rand_) t_retry_rand_ = t + c_.retry_rand_s; return; }   // (the clock runs with an empty list)
        if (t < retry_streak_until_ && retry_miss_ < 5) {   // a streak: one try a second, the newest first, not one tried in the last 10 s
            if (t < t_retry_ + 1.0) return;
            auto best = dretry_.end(); for (auto it = dretry_.begin(); it != dretry_.end(); ++it) if ((it->second.t_try < 0 || t - it->second.t_try > 10.0) && (best == dretry_.end() || it->second.t_dead > best->second.t_dead)) best = it;
            if (best != dretry_.end()) { retry_send(t, best->first, best->second, true); t_retry_ = t; n_retry_streak++; }
            return; }
        if (t < t_retry_ + c_.retry_gap_s) return;
        auto due = dretry_.end(); for (auto it = dretry_.begin(); it != dretry_.end(); ++it) if (it->second.tries < 6 && it->second.next <= t && (due == dretry_.end() || it->second.next < due->second.next)) due = it;
        if (due != dretry_.end()) { Retry & r = due->second; retry_send(t, due->first, r, false); r.tries++; r.next = r.tries < 6 ? r.t_dead + retry_age(due->first, r.tries) : 1e18; t_retry_ = t; return; }
        if (t >= t_retry_rand_) { t_retry_rand_ = t + c_.retry_rand_s;   // (round 712's mend) drawn among the entries already tried once
            std::vector<std::map<std::string, Retry>::iterator> cs; for (auto it = dretry_.begin(); it != dretry_.end(); ++it) if (it->second.tries >= 1) cs.push_back(it);
            if (!cs.empty()) { auto it = cs[(size_t) (fnv(me_ + "|" + std::to_string((long long) t)) % cs.size())]; retry_send(t, it->first, it->second, false); t_retry_ = t; } }
    }
    void shuffle(double t) {   // 3 active keys, 2 passive, 2 from its own store by BLAKE2b(its key | the hour) (M2)
        std::vector<std::string> a = active(), p = passive_, st = h_.store ? h_.store() : std::vector<std::string>();
        rng_->shuffle(a); rng_->shuffle(p); std::vector<std::string> keys;
        for (size_t i = 0; i < a.size() && i < 3; i++) keys.push_back(a[i]);
        for (size_t i = 0; i < p.size() && i < 2; i++) keys.push_back(p[i]);
        { std::string m = h_.kw(me_); dirmeet::put_le(m, (uint64_t) ((unix0_ + t) / 3600.0), 4); const std::string tg = dirmeet::b2b(m);
          std::sort(st.begin(), st.end(), [&](const std::string & x, const std::string & y) { return dirmeet::xor_closer(tg, dirmeet::key32(x), dirmeet::key32(y)); });
          int n = 0; for (auto & k : st) { if (n >= 2) break; if (k == me_ || std::find(keys.begin(), keys.end(), k) != keys.end()) continue; keys.push_back(k); n++; } }
        if (a.empty()) return; std::string b = h_.kw(me_); b.push_back((char) c_.prwl); b.push_back((char) keys.size()); for (auto & k : keys) b += h_.kw(k);
        h_.out(a[(size_t) rng_->below(a.size())], F_SHUFFLE, b);
    }
    void passive_check(double t) {   // one passive key a shuffle: a PING with what we hold against it (it refutes at once: how two halves of a split find each other again, P44)
        std::vector<std::string> c; for (auto & k : passive_) if (!is_active(k)) c.push_back(k); if (c.empty()) return;
        const std::string k = c[(size_t) rng_->below(c.size())]; std::string b; put(b, seq_++, 4); b += pig(t, k); h_.out(k, F_PING, b);
    }
    bool self_check(double t, bool streak) {   // 5a.20 (v9.7p): every 30 s SELFQ to the member nearest BLAKE2b(its key | floor(unix / 30)) in its store, outside its active view; in a streak the next nearest of that period's order not yet asked
        std::vector<std::string> st = h_.store ? h_.store() : std::vector<std::string>();
        if (!streak) self_p_ = (uint64_t) ((unix0_ + t) / c_.selfcheck_s);
        std::string m = h_.kw(me_); dirmeet::put_le(m, self_p_, 4); const std::string tg = dirmeet::b2b(m);
        std::string best, bk; for (auto & k : st) { if (k == me_ || is_active(k) || self_asked_.count(k)) continue; const std::string kk = dirmeet::key32(k); if (best.empty() || dirmeet::xor_closer(tg, kk, bk)) { best = k; bk = kk; } }
        if (best.empty()) return false; self_asked_.insert(best); self_nonce_ = rng_->bytes(8); self_to_ = best; h_.out(best, F_SELFQ, self_nonce_); return true;
    }
};

// ---- a five-node swarm in memory (mt-node's selftest SW; directory-spec 5a): views made by JOINs and NEIGHBORs, a LEAVE
// removes, a crash is DEAD once the other ticket holders confirmed, a SUSPECT without a valid ticket is ignored, a forged
// ALIVE refused, a refuted accuser cut off. The stand-in signature (BLAKE2b-512 of a per-key secret) tests the protocol, not
// the curve (mt-node's own check of its Ed25519 hooks is beside it). Messages take 5 ms; the time goes by 10 ms.
inline bool selftest(std::string & why) {
    struct Q { double t; int from, to; uint8_t ty; std::string body; };
    const int N = 5; std::vector<Swarm> sw((size_t) N); std::vector<dirmeet::Drbg> rng((size_t) N); std::vector<bool> down((size_t) N, false);
    std::vector<std::map<std::string, int>> st((size_t) N); std::vector<Q> q; double now = 0;
    auto name = [](int i) { return std::string("n") + std::to_string(i); };
    auto idx = [](const std::string & k) { return k.size() == 2 && k[0] == 'n' ? k[1] - '0' : -1; };
    auto bad = [&](const char * w) { why = w; return false; };
    for (int i = 0; i < N; i++) {
        rng[(size_t) i].seed("sw-selftest-" + std::to_string(i)); Hooks h;
        h.out = [&, i](const std::string & to, uint8_t ty, const std::string & b) { const int j = idx(to); if (j >= 0 && j != i) q.push_back({ now + 0.005, i, j, ty, b }); };
        h.sign = [i, name](const std::string & m) { return dirmeet::b2b("sw-sig|" + name(i) + "|" + m, 64); };
        h.verify = [](const std::string & k, const std::string & m, const std::string & s) { return s.size() == 64 && dirmeet::b2b("sw-sig|" + k + "|" + m, 64) == s; };
        h.kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
        h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
        h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string &) { return 0.01; };
        h.has_card = [idx](const std::string & k) { return idx(k) >= 0; };
        h.store = [i, name]() { std::vector<std::string> v; for (int j = 0; j < 5; j++) if (j != i) v.push_back(name(j)); return v; };
        h.own_card = [i, name]() { return name(i); }; h.card_key = [](const std::string & c) { return c; };
        h.card_in = [](double, const std::string &, const std::string &) {};
        h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {};
        h.on_state = [&st, i](double, const std::string & k, int s) { st[(size_t) i][k] = s; };
        SwarmConf c; sw[(size_t) i].setup(c, h, name(i), &rng[(size_t) i], false); sw[(size_t) i].set_unix0(1794960000.0);
    }
    auto run = [&](double until) {
        while (now < until) {
            now += 0.01;
            std::vector<Q> due, rest; for (auto & m : q) (m.t <= now ? due : rest).push_back(m); q.swap(rest);
            for (auto & m : due) if (!down[(size_t) m.to] && !down[(size_t) m.from]) sw[(size_t) m.to].frame(now, name(m.from), m.ty, m.body);
            for (int i = 0; i < N; i++) if (!down[(size_t) i]) sw[(size_t) i].tick(now);
        }
    };
    for (int i = 0; i < N; i++) sw[(size_t) i].start(0);
    for (int i = 1; i < N; i++) sw[(size_t) i].join(0, "n0");
    run(30);
    for (int i = 0; i < N; i++) if (sw[(size_t) i].active_n() != 4) return bad("five nodes did not make a full mesh of active views in 30 s");
    for (int i = 0; i < N; i++) for (int j = 0; j < N; j++) if (i != j && sw[(size_t) i].state_of(name(j)) != M_ALIVE) return bad("a member is not ALIVE at every other after the JOINs");
    sw[4].leave(now); run(now + 1.0); down[4] = true;   // a LEAVE removes at once
    for (int i = 0; i < 4; i++) if (sw[(size_t) i].state_of("n4") != M_LEFT || sw[(size_t) i].active_n() != 3) return bad("a LEAVE did not remove its member at once");
    run(now + 5.0);   // (the tickets renewed with the degree 3)
    { // a SUSPECT whose ticket is not valid (signed by n0 itself, not by its subject n1): ignored, not forwarded
        std::string e(1, (char) E_SUSPECT); std::string k1 = "n1", k0 = "n0"; k1.resize(32, '\0'); k0.resize(32, '\0');
        e += k1; dirmeet::put_le(e, sw[1].inc(), 4); e += k0; dirmeet::put_le(e, (uint64_t) ((1794960000.0 + now) * 1000.0), 8);
        std::string tk; dirmeet::put_le(tk, (uint64_t) ((1794960000.0 + now) * 1000.0), 8); tk.push_back((char) 3); tk += dirmeet::b2b("sw-sig|n0|forged", 64); e += tk;
        e += dirmeet::b2b("sw-sig|n0|DNILE-EV1" + e, 64);
        sw[2].frame(now, "n0", F_EVENTS, std::string(1, '\1') + e); run(now + 0.5);
        if (sw[2].state_of("n1") != M_ALIVE) return bad("a SUSPECT without a valid ticket was counted");
    }
    { // a forged ALIVE (its signature not n4's): refused, n4 stays LEFT
        std::string e(1, (char) E_ALIVE); std::string k4 = "n4"; k4.resize(32, '\0'); e += k4; dirmeet::put_le(e, 1000, 4); dirmeet::put_le(e, (uint64_t) ((1794960000.0 + now) * 1000.0), 8); e.push_back((char) 3); e += std::string(32, '\0');
        e += dirmeet::b2b("sw-sig|n2|DNILE-EV1" + e, 64);
        sw[0].frame(now, "n2", F_EVENTS, std::string(1, '\1') + e); run(now + 0.5);
        if (sw[0].state_of("n4") != M_LEFT) return bad("a forged ALIVE was taken");
    }
    down[3] = true; const double t_crash = now; run(now + 8.0);   // a crash: SUSPECT flooded, the buddy probes, DEAD when the other ticket holders confirmed (degree 3: C = 2)
    for (int i = 0; i < 3; i++) if (sw[(size_t) i].state_of("n3") != M_DEAD) return bad("a crash was not DEAD at every member within 8 s");
    (void) t_crash;
    { Hostile h; h.liar_suspect = true; sw[0].set_hostile(h); }   // a liar: n1 refutes it, and cuts it off (v9.5t, 5a.8: 8 times at least and over 3% of its PINGs: one accusation in 10 s, about 80 s)
    run(now + 120.0);
    if (sw[1].state_of("n0") == M_UNKNOWN || sw[1].n_refuted < 2 || sw[1].n_cut < 1) return bad("a refuted accuser was not cut off after two refutations");
    { const auto a = sw[1].active(); for (auto & k : a) if (k == "n0") return bad("a refuted accuser is still in its subject's active view"); }
    if (sw[1].state_of("n1") != M_UNKNOWN) return bad("a node holds itself in its own table");
    if (sw[2].state_of("n1") == M_DEAD) return bad("the liar's accusations made an honest member DEAD");
    return true;
}

// ---- v9.5t: the selftest CU (mt-node's; directory-spec 5a.8, DIR-I32): X, a member in memory, takes aa and bb as neighbours. aa
// sends it a PING a second and a SUSPECT of it every 10 s: refuted 3 times it is kept (v9.5s cut at 2), refuted 8 times with 80
// of its PINGs in the hour it is cut off. bb sends ten PINGs a second and is refuted 9 times, about 1% of them: kept
inline bool cut_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    const double U0 = 1794960000.0; int n_out = 0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("cu-sig|" + k + "|" + m, 64); };
    Hooks h; h.out = [&n_out](const std::string &, uint8_t, const std::string &) { n_out++; };
    h.sign = [sig](const std::string & m) { return sig("xx", m); }; h.verify = [sig](const std::string & k, const std::string & m, const std::string & s2) { return s2.size() == 64 && sig(k, m) == s2; };
    h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
    h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string &) { return 0.01; };
    h.has_card = [](const std::string &) { return true; }; h.store = []() { return std::vector<std::string>(); };
    h.own_card = []() { return std::string("xx"); }; h.card_key = [](const std::string & c2) { return c2; }; h.card_in = [](double, const std::string &, const std::string &) {};
    h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {};
    SwarmConf c; Swarm X; dirmeet::Drbg r; r.seed("cu-selftest"); X.setup(c, h, "xx", &r, false); X.set_unix0(U0); X.start(0.0);
    X.frame(0.5, "aa", F_NEIGHBOR, std::string(1, '\1')); X.frame(0.6, "bb", F_NEIGHBOR, std::string(1, '\1'));
    auto active = [&X](const std::string & k) { for (auto & a : X.active()) if (a == k) return true; return false; };
    if (!active("aa") || !active("bb")) return bad("two NEIGHBORs into free slots not taken (the selftest's own frames)");
    auto ms = [U0](double t) { return (uint64_t) ((U0 + t) * 1000.0); };
    auto suspect = [&](const std::string & acc, double t) { std::string tk; dirmeet::put_le(tk, ms(t - 0.1), 8); tk.push_back((char) 2); tk += sig("xx", "DNILE-NB1" + kw("xx") + kw(acc) + tk);
        std::string e(1, (char) E_SUSPECT); e += kw("xx"); dirmeet::put_le(e, X.inc(), 4); e += kw(acc); dirmeet::put_le(e, ms(t), 8); e += tk; e += sig(acc, "DNILE-EV1" + e); X.frame(t, acc, F_EVENTS, std::string(1, '\1') + e); };
    uint32_t sq = 1; auto ping = [&](const std::string & from, double t) { std::string b; dirmeet::put_le(b, sq++, 4); b.push_back('\0'); X.frame(t, from, F_PING, b); };
    for (int s = 1; s <= 80; s++) { const double t = (double) s; ping("aa", t); for (int k = 0; k < 10; k++) ping("bb", t + 0.05 * k);
        if (s % 10 == 0) suspect("aa", t + 0.5); if (s % 10 == 5 && s < 90) suspect("bb", t + 0.5);
        if (s == 30 && (X.n_cut != 0 || !active("aa"))) return bad("an accuser refuted 3 times in an hour cut off (v9.5s's rule: twice; 5% loss refutes an honest neighbour about once in a hundred probes)"); }
    suspect("bb", 85.5);
    if (X.n_cut != 1 || active("aa")) return bad("an accuser refuted 8 times with 80 of its PINGs in the hour not cut off");
    if (!active("bb")) return bad("an accuser refuted 9 times with 800 of its PINGs in the hour (about 1%) cut off");
    return true;
}

// ---- v9.5r: the selftest SY (mt-node's; directory-spec 5a.4, DIR-I45): members in memory with stand-in signatures. A, its
// view short, answers b's PING with an ACK and a NEIGHBOR; B, its view full, answers d's with a DISCONNECT; C probes its
// neighbour c (a trip of 300 ms, a period of 5 s): its second PING at the first's timeout (0.5 s), its SUSPECT only at the
// second's (1.0 s); a JOIN raises nothing; a SUSPECT of D's older incarnation is answered by D's current ALIVE naming its
// accuser, no raise; one of its current incarnation by a raise
inline bool link_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    struct O { std::string to; uint8_t ty; std::string b; };
    std::vector<O> out; const double U0 = 1794960000.0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("sy-sig|" + k + "|" + m, 64); };
    auto mk = [&](const std::string & me, int active, double period, Swarm & s, dirmeet::Drbg & r) {
        Hooks h; h.out = [&out](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ to, ty, b }); };
        h.sign = [me, sig](const std::string & m) { return sig(me, m); };
        h.verify = [sig](const std::string & k, const std::string & m, const std::string & s2) { return s2.size() == 64 && sig(k, m) == s2; };
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
        h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string & k) { return k == "c" ? 0.3 : 0.01; };
        h.has_card = [](const std::string &) { return true; }; h.store = []() { return std::vector<std::string>(); };
        h.own_card = [me]() { return me; }; h.card_key = [](const std::string & c2) { return c2; }; h.card_in = [](double, const std::string &, const std::string &) {};
        h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {};
        SwarmConf c; c.active = active; c.period_s = period; r.seed("sy-selftest-" + me); s.setup(c, h, me, &r, false); s.set_unix0(U0); };
    auto count = [&](const std::string & to, uint8_t ty) { int n = 0; for (auto & o : out) if (o.to == to && o.ty == ty) n++; return n; };
    auto ticket = [&](const std::string & x, const std::string & holder, double t, int degree) { std::string b; dirmeet::put_le(b, (uint64_t) ((U0 + t) * 1000.0), 8); b.push_back((char) degree); return b + sig(x, "DNILE-NB1" + kw(x) + kw(holder) + b); };
    auto ping = [](uint32_t seq) { std::string b; dirmeet::put_le(b, seq, 4); b.push_back('\0'); return b; };
    {   Swarm A; dirmeet::Drbg ra; mk("a", 5, 0.5, A, ra); A.start(0.0); out.clear();
        A.frame(1.0, "b", F_PING, ping(7));
        if (count("b", F_ACK) != 1 || count("b", F_NEIGHBOR) != 1 || count("b", F_DISC) != 0) return bad("a PING from a key outside a short view not answered by an ACK and a NEIGHBOR");
        out.clear(); A.frame(1.5, "b", F_PING, ping(8)); if (count("b", F_NEIGHBOR) != 0) return bad("a one-sided link answered twice within 2 s"); }
    {   Swarm B; dirmeet::Drbg rb; mk("bb", 1, 0.5, B, rb); B.start(0.0); B.frame(0.5, "c", F_NEIGHBOR, std::string(1, '\1')); out.clear();
        if (B.active_n() != 1) return bad("a NEIGHBOR high into an empty view not taken (the selftest's own frame)");
        B.frame(1.0, "d", F_PING, ping(9));
        if (count("d", F_ACK) != 1 || count("d", F_DISC) != 1 || count("d", F_NEIGHBOR) != 0) return bad("a PING from a key outside a full view not answered by an ACK and a DISCONNECT"); }
    {   Swarm C; dirmeet::Drbg rc; mk("cc", 5, 5.0, C, rc); C.start(0.0); C.frame(0.5, "c", F_NEIGHBOR, std::string(1, '\1')); C.frame(0.6, "c", F_TICKET, ticket("c", "cc", 0.6, 3));
        if (C.active_n() != 1 || !C.holds_ticket("c")) return bad("a neighbour and its ticket not taken (the selftest's own frames)");
        out.clear(); double t_ping1 = -1, t_ping2 = -1, t_ping3 = -1, t_susp = -1; int pings = 0;   // (its first tick at 2.0: the probe cycle's first PING)
        for (double t = 2.0; t < 3.8; t += 0.01) { const size_t before = out.size(); C.tick(t);
            for (size_t i = before; i < out.size(); i++) { if (out[i].to == "c" && out[i].ty == F_PING) { pings++; if (pings == 1) t_ping1 = t; if (pings == 2) t_ping2 = t; if (pings == 3) t_ping3 = t; } }
            if (t_susp < 0 && C.n_suspects > 0) t_susp = t; }
        if (pings != 3 || t_ping1 > 2.005 || t_ping2 < 2.49 || t_ping2 > 2.53 || t_ping3 < 2.49 || t_ping3 > 2.53) return bad("a probe unanswered for its trip + 200 ms (0.5 s) not sent again then, its third PING with its second (round 528, 5a.18; v9.6h-v9.7a: each at the one before's timeout)");
        if (t_susp < 2.99 || t_susp > 3.04) return bad("a SUSPECT before the third PING's timeout, or none after it (1.0 s: round 528's probe)"); }
    {   Swarm D; dirmeet::Drbg rd; mk("dd", 5, 0.5, D, rd); D.start(0.0); const uint32_t i0 = D.inc(); D.join(0.2, "x");
        if (D.inc() != i0) return bad("a JOIN raised the incarnation");
        D.frame(0.5, "c", F_NEIGHBOR, std::string(1, '\1')); out.clear();
        auto suspect = [&](uint32_t inc, double t) { std::string e(1, (char) E_SUSPECT); e += kw("dd"); dirmeet::put_le(e, inc, 4); e += kw("c"); dirmeet::put_le(e, (uint64_t) ((U0 + t) * 1000.0), 8);
            e += ticket("dd", "c", t, 1); e += sig("c", "DNILE-EV1" + e); D.frame(t, "c", F_EVENTS, std::string(1, '\1') + e); };
        suspect(i0 - 1, 1.0); bool alive = false;
        for (auto & o : out) if (o.to == "c" && o.ty == F_EVENTS && o.b.size() == 1 + ALIVE_B && (uint8_t) o.b[1] == E_ALIVE && dirmeet::get_le((const uint8_t *) o.b.data() + 34, 4) == i0 && o.b.compare(47, 32, kw("c")) == 0) alive = true;
        if (D.inc() != i0 || !alive || D.n_realive != 1) return bad("a SUSPECT of an older incarnation not answered by the current ALIVE naming its accuser, or the incarnation raised");
        suspect(i0, 2.0); if (D.inc() != i0 + 1 || D.n_refuted != 1) return bad("a SUSPECT of the current incarnation not refuted by a raise"); }
    return true;
}

// ---- v9.6h: the selftest OF (mt-node's next; directory-spec 5a.16, DIR-I32 restated, DIR-I67; round 369): members in memory with
// stand-in signatures. (A) X refutes aa, which sent it 10 PINGs, eight times 11 s apart: refutations 1-7 carry no flag, the eighth
// (5a.8's cut) carries ALIVE_CUT and aa leaves X's view. (B) Y took X's first two refutations (no flag): aa's next SUSPECT of X counts
// there (two refutations void nobody). (C) Z took the eighth: aa's SUSPECT of X is dropped there; (D) W took a flagged ALIVE timed over an
// hour before: aa counts. (E) X2's eighth refutation of cc answers an accusation of an older incarnation: the cut raises it. (F) V holds
// m SUSPECT at incarnation 2: m's first-seen ALIVE of incarnation 2 leaves it SUSPECT (34 (g)), of incarnation 3 takes it ALIVE. (G) the
// floor (2.5 s): three accusers of a degree-3 member within 0.6 s: SUSPECT until 2.5 s after the first, DEAD at the next tick after;
// with no floor DEAD at the third; a refutation inside the floor beats it
inline bool others_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    struct O { std::string to; uint8_t ty; std::string b; };
    std::vector<O> out; const double U0 = 1794960000.0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("of-sig|" + k + "|" + m, 64); };
    auto ms = [U0](double t) { return (uint64_t) ((U0 + t) * 1000.0); };
    auto mk = [&](const std::string & me, double floor_s, Swarm & s, dirmeet::Drbg & r) {
        Hooks h; h.out = [&out](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ to, ty, b }); };
        h.sign = [me, sig](const std::string & m) { return sig(me, m); };
        h.verify = [sig](const std::string & k, const std::string & m, const std::string & s2) { return s2.size() == 64 && sig(k, m) == s2; };
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
        h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string &) { return 0.01; };
        h.has_card = [](const std::string &) { return true; }; h.store = []() { return std::vector<std::string>(); };
        h.own_card = [me]() { return me; }; h.card_key = [](const std::string & c2) { return c2; }; h.card_in = [](double, const std::string &, const std::string &) {};
        h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {};
        SwarmConf c; c.dead_floor_s = floor_s; r.seed("of-selftest-" + me); s.setup(c, h, me, &r, false); s.set_unix0(U0); };
    auto ticket = [&](const std::string & x, const std::string & holder, double t, int degree) { std::string b; dirmeet::put_le(b, ms(t), 8); b.push_back((char) degree); return b + sig(x, "DNILE-NB1" + kw(x) + kw(holder) + b); };
    auto accuse = [&](const std::string & x, uint32_t inc, const std::string & acc, double t, int degree) { std::string e(1, (char) E_SUSPECT); e += kw(x); dirmeet::put_le(e, inc, 4); e += kw(acc); dirmeet::put_le(e, ms(t), 8);
        e += ticket(x, acc, t - 0.1, degree); return e + sig(acc, "DNILE-EV1" + e); };
    auto alive = [&](const std::string & x, uint32_t inc, double t, const std::string & refutes, bool flag) { std::string e(1, (char) E_ALIVE); e += kw(x); dirmeet::put_le(e, inc, 4); dirmeet::put_le(e, ms(t), 8);
        e.push_back((char) (3 | (flag ? ALIVE_CUT : 0))); e += refutes.empty() ? std::string(32, '\0') : kw(refutes); return e + sig(x, "DNILE-EV1" + e); };
    auto ev = [](Swarm & s, double t, const std::string & from, const std::string & e) { s.frame(t, from, F_EVENTS, std::string(1, '\1') + e); };
    auto last_alive = [&](const std::string & x, const std::string & refutes) { std::string a; for (auto & o : out) if (o.ty == F_EVENTS && o.b.size() == 1 + ALIVE_B && (uint8_t) o.b[1] == E_ALIVE && o.b.compare(2, 32, kw(x)) == 0 && o.b.compare(47, 32, kw(refutes)) == 0) a = o.b.substr(1); return a; };
    auto ping = [](uint32_t seq) { std::string b; dirmeet::put_le(b, seq, 4); b.push_back('\0'); return b; };
    std::vector<std::string> refs;
    {   Swarm X; dirmeet::Drbg rx; mk("xx", 0.0, X, rx); X.start(0.0); X.frame(0.5, "aa", F_NEIGHBOR, std::string(1, '\1')); X.frame(0.6, "bb", F_NEIGHBOR, std::string(1, '\1'));
        for (uint32_t s = 1; s <= 10; s++) X.frame((double) s, "aa", F_PING, ping(s));
        for (int i = 0; i < 8; i++) { out.clear(); const double t = 20.0 + 11.0 * i; ev(X, t, "aa", accuse("xx", X.inc(), "aa", t, 2)); refs.push_back(last_alive("xx", "aa")); }
        for (int i = 0; i < 8; i++) { if (refs[(size_t) i].size() != ALIVE_B) return bad("(A) a refutation sent no ALIVE naming its accuser");
            if ((((uint8_t) refs[(size_t) i][45] & ALIVE_CUT) != 0) != (i == 7)) return bad("(A) the flag not on the eighth refutation only (5a.8's cut), or on another"); }
        bool in_view = false; for (auto & k : X.active()) if (k == "aa") in_view = true;
        if (X.n_cut != 1 || in_view) return bad("(A) the accuser not cut off at its eighth refutation"); }
    {   Swarm Y; dirmeet::Drbg ry; mk("yy", 0.0, Y, ry); Y.start(0.0);
        ev(Y, 100.0, "xx", refs[0]); ev(Y, 100.1, "xx", refs[1]); const uint32_t i2 = (uint32_t) dirmeet::get_le((const uint8_t *) refs[1].data() + 33, 4);
        ev(Y, 101.0, "aa", accuse("xx", i2, "aa", 101.0, 2));
        if (Y.state_of("xx") != M_SUSPECT || Y.n_flags != 0) return bad("(B) two refutations without the flag voided their accuser (5a's count of two: gone)"); }
    {   Swarm Z; dirmeet::Drbg rz; mk("zz", 0.0, Z, rz); Z.start(0.0);
        ev(Z, 100.0, "xx", refs[7]); const uint32_t i8 = (uint32_t) dirmeet::get_le((const uint8_t *) refs[7].data() + 33, 4);
        ev(Z, 101.0, "aa", accuse("xx", i8, "aa", 101.0, 2));
        if (Z.state_of("xx") != M_ALIVE || Z.n_flags != 1) return bad("(C) the flagged refutation did not void its accuser's next SUSPECT of its subject"); }
    {   Swarm W; dirmeet::Drbg rw; mk("ww", 0.0, W, rw); W.start(0.0);
        ev(W, 3800.0, "xx", alive("xx", 40, 100.0, "aa", true));
        ev(W, 3801.0, "aa", accuse("xx", 40, "aa", 3801.0, 2));
        if (W.state_of("xx") != M_SUSPECT || W.n_flags != 0) return bad("(D) a flag timed over an hour before voided its accuser"); }
    {   Swarm X2; dirmeet::Drbg rx2; mk("x2", 0.0, X2, rx2); X2.start(0.0); X2.frame(0.5, "cc", F_NEIGHBOR, std::string(1, '\1'));
        for (int i = 0; i < 7; i++) { const double t = 20.0 + 11.0 * i; ev(X2, t, "cc", accuse("x2", X2.inc(), "cc", t, 1)); }
        const uint32_t i7 = X2.inc(); out.clear(); ev(X2, 120.0, "cc", accuse("x2", 0, "cc", 120.0, 1));   // (incarnation 0: older than any it held, and never seen: 1-7 were the seven's)
        const std::string a8 = last_alive("x2", "cc");
        if (X2.inc() != i7 + 1 || X2.n_cut_raise != 1 || a8.size() != ALIVE_B || !((uint8_t) a8[45] & ALIVE_CUT) || (uint32_t) dirmeet::get_le((const uint8_t *) a8.data() + 33, 4) != i7 + 1)
            return bad("(E) a cut on an accusation of an older incarnation not said by a raised, flagged ALIVE"); }
    {   Swarm V; dirmeet::Drbg rv; mk("vv", 0.0, V, rv); V.start(0.0);
        ev(V, 50.0, "a1", accuse("m", 2, "a1", 50.0, 3));
        if (V.state_of("m") != M_SUSPECT) return bad("(F) a SUSPECT not taken (the selftest's own frame)");
        ev(V, 50.5, "m", alive("m", 2, 49.0, "", false));
        if (V.state_of("m") != M_SUSPECT || V.n_same_inc != 1) return bad("(F) an ALIVE of the incarnation suspected beat the SUSPECT (34 (g): only a higher one does)");
        ev(V, 51.0, "m", alive("m", 3, 50.9, "a1", false));
        if (V.state_of("m") != M_ALIVE) return bad("(F) an ALIVE of a higher incarnation did not beat the SUSPECT"); }
    {   Swarm F0, F1, F2; dirmeet::Drbg r0, r1, r2; mk("f0", 0.0, F0, r0); mk("f1", 2.5, F1, r1); mk("f2", 2.5, F2, r2);
        for (Swarm * f : { &F0, &F1, &F2 }) { f->start(99.0); for (double t = 99.0; t < 100.0; t += 0.1) f->tick(t);
            for (int i = 0; i < 3; i++) { const double t = 100.0 + 0.3 * i; ev(*f, t, "a" + std::to_string(i + 1), accuse("m", 1, "a" + std::to_string(i + 1), t, 3)); } }
        if (F0.state_of("m") != M_DEAD) return bad("(G) with no floor, a member every other ticket holder confirmed not DEAD at once");
        if (F1.state_of("m") != M_SUSPECT || F1.n_floor_held < 1) return bad("(G) DEAD at once before the floor");
        ev(F2, 102.0, "m", alive("m", 2, 102.0, "a1", false));
        double t_dead = -1; for (double t = 100.6; t < 103.5; t += 0.1) { F1.tick(t); F2.tick(t); if (t_dead < 0 && F1.state_of("m") == M_DEAD) t_dead = t; }
        if (t_dead < 102.45 || t_dead > 102.65) return bad("(G) not DEAD at the floor's end (2.5 s after the first counted accusation)");
        if (F2.state_of("m") != M_ALIVE) return bad("(G) a refutation inside the floor did not beat the SUSPECT"); }
    return true;
}

// ---- v9.7q: the selftest VD (mt-node's; directory-spec 5a.21, DIR-I90, DIR-I91; round 708): members in memory with stand-in
// signatures. (A) B took s1's and s2's flags on aa: aa's SUSPECT of m1 counts; s3's flag withdraws it and voids aa; aa's SUSPECT of
// m2 is then neither counted nor forwarded. (B) X that cut aa (eight refutations) drops aa's own SUSPECT of X: no raise, nothing to
// its neighbours, its flagged ALIVE to its heads (once in 60 s); the same SUSPECT forwarded by ss is refuted (a raise, flagged).
// (C) B answers ss's forward of aa's SUSPECT of m3 with the three flagged ALIVEs, and not again within 60 s. (D) T, holding m4 SUSPECT
// by aa alone, takes those three: aa voided, m4 ALIVE. (E) Y holding aa voided by three others drops aa's own SUSPECT of Y (no raise)
// and sends its heads the three flags. (F) void_k 0: v9.7p's rules (aa's SUSPECT of m2 counted at a node holding the three flags)
inline bool void_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    struct O { std::string to; uint8_t ty; std::string b; };
    std::vector<O> out; std::vector<std::pair<std::string, std::string>> to_heads; const double U0 = 1794960000.0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("vd-sig|" + k + "|" + m, 64); };
    auto ms = [U0](double t) { return (uint64_t) ((U0 + t) * 1000.0); };
    auto mk = [&](const std::string & me, Swarm & s, dirmeet::Drbg & r, int void_k) {
        Hooks h; h.out = [&out](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ to, ty, b }); };
        h.sign = [me, sig](const std::string & m) { return sig(me, m); };
        h.verify = [sig](const std::string & k, const std::string & m, const std::string & s2) { return s2.size() == 64 && sig(k, m) == s2; };
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
        h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string &) { return 0.01; };
        h.has_card = [](const std::string &) { return true; }; h.store = []() { return std::vector<std::string>(); };
        h.own_card = [me]() { return me; }; h.card_key = [](const std::string & c2) { return c2; }; h.card_in = [](double, const std::string &, const std::string &) {};
        h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {};
        h.event_to = [&to_heads](double, const std::string & k, const std::string & b) { to_heads.push_back({ k, b }); };
        SwarmConf c; c.void_k = void_k; r.seed("vd-selftest-" + me); s.setup(c, h, me, &r, false); s.set_unix0(U0); };
    auto ticket = [&](const std::string & x, const std::string & holder, double t, int degree) { std::string b; dirmeet::put_le(b, ms(t), 8); b.push_back((char) degree); return b + sig(x, "DNILE-NB1" + kw(x) + kw(holder) + b); };
    auto accuse = [&](const std::string & x, uint32_t inc, const std::string & acc, double t, int degree) { std::string e(1, (char) E_SUSPECT); e += kw(x); dirmeet::put_le(e, inc, 4); e += kw(acc); dirmeet::put_le(e, ms(t), 8);
        e += ticket(x, acc, t - 0.1, degree); return e + sig(acc, "DNILE-EV1" + e); };
    auto alive = [&](const std::string & x, uint32_t inc, double t, const std::string & refutes, bool flag) { std::string e(1, (char) E_ALIVE); e += kw(x); dirmeet::put_le(e, inc, 4); dirmeet::put_le(e, ms(t), 8);
        e.push_back((char) (3 | (flag ? ALIVE_CUT : 0))); e += refutes.empty() ? std::string(32, '\0') : kw(refutes); return e + sig(x, "DNILE-EV1" + e); };
    auto ev = [](Swarm & s, double t, const std::string & from, const std::string & e) { s.frame(t, from, F_EVENTS, std::string(1, '\1') + e); };
    auto ping = [](uint32_t seq) { std::string b; dirmeet::put_le(b, seq, 4); b.push_back('\0'); return b; };
    auto sent_events = [&](const std::string & to) { int n = 0; for (auto & o : out) if (o.ty == F_EVENTS && (to.empty() || o.to == to)) n++; return n; };
    const std::string f1 = alive("s1", 5, 10.0, "aa", true), f2 = alive("s2", 5, 10.1, "aa", true), f3 = alive("s3", 5, 12.0, "aa", true);
    std::string proof3;
    {   Swarm B; dirmeet::Drbg rb; mk("bb", B, rb, 3); B.start(0.0); B.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        ev(B, 10.0, "s1", f1); ev(B, 10.1, "s2", f2);
        ev(B, 11.0, "aa", accuse("m1", 1, "aa", 11.0, 3));
        if (B.state_of("m1") != M_SUSPECT) return bad("(A) two subjects' flags voided their accuser about a third member");
        ev(B, 12.0, "s3", f3);
        if (B.state_of("m1") != M_ALIVE || B.n_withdrawn != 1) return bad("(A) the third flag did not withdraw the voided accuser's SUSPECT held (or withdrew another)");
        out.clear(); ev(B, 13.0, "aa", accuse("m2", 1, "aa", 13.0, 3));
        if (B.state_of("m2") == M_SUSPECT || B.n_voided_drop != 1) return bad("(A) a voided accuser's SUSPECT was counted");
        if (sent_events("") != 0) return bad("(A) a voided accuser's SUSPECT was forwarded, or its own copy answered");
        out.clear(); ev(B, 14.0, "ss", accuse("m3", 1, "aa", 14.0, 3));
        if (B.state_of("m3") == M_SUSPECT || sent_events("ss") != 1 || sent_events("") != 1) return bad("(C) a forwarder of a voided accuser's SUSPECT not sent the proof, or another sent");
        for (auto & o : out) if (o.to == "ss") proof3 = o.b;
        if (proof3.size() != 1 + 3 * ALIVE_B || (uint8_t) proof3[0] != 3) return bad("(C) the proof is not the three flagged ALIVEs");
        out.clear(); ev(B, 30.0, "ss", accuse("m3", 1, "aa", 30.0, 3)); ev(B, 31.0, "ss", accuse("m5", 1, "aa", 31.0, 3));
        if (sent_events("ss") != 0) return bad("(C) the proof sent to the same forwarder again within 60 s"); }
    {   Swarm T; dirmeet::Drbg rt; mk("tt", T, rt, 3); T.start(0.0);
        ev(T, 11.0, "aa", accuse("m4", 1, "aa", 11.0, 3));
        if (T.state_of("m4") != M_SUSPECT) return bad("(D) a SUSPECT not taken (the selftest's own frame)");
        T.frame(15.0, "bb", F_EVENTS, proof3);
        if (T.state_of("m4") != M_ALIVE || T.n_flags != 3 || T.n_withdrawn != 1) return bad("(D) the proof's three flags did not void the accuser and withdraw its SUSPECT");
        ev(T, 16.0, "aa", accuse("m6", 1, "aa", 16.0, 3));
        if (T.state_of("m6") == M_SUSPECT) return bad("(D) the accuser voided by the proof still counted"); }
    {   Swarm X; dirmeet::Drbg rx; mk("xx", X, rx, 3); X.start(0.0); X.frame(0.5, "aa", F_NEIGHBOR, std::string(1, '\1')); X.frame(0.6, "bb", F_NEIGHBOR, std::string(1, '\1'));
        for (uint32_t s = 1; s <= 10; s++) X.frame((double) s, "aa", F_PING, ping(s));
        for (int i = 0; i < 8; i++) { const double t = 20.0 + 11.0 * i; ev(X, t, "aa", accuse("xx", X.inc(), "aa", t, 2)); }
        if (X.n_cut != 1) return bad("(B) the accuser not cut off at its eighth refutation (the selftest's own frames)");
        const uint32_t i8 = X.inc(); out.clear(); to_heads.clear();
        ev(X, 120.0, "aa", accuse("xx", i8, "aa", 120.0, 2));
        if (X.inc() != i8 || X.n_self_drop != 1 || sent_events("") != 0) return bad("(B) an accusation from an accuser we cut off, sent by itself, raised us or was answered to members");
        if (to_heads.size() != 1 || to_heads[0].first != "xx" || to_heads[0].second.size() != 1 + ALIVE_B || !((uint8_t) to_heads[0].second[1 + 45] & ALIVE_CUT))
            return bad("(B) our heads not sent our flagged ALIVE naming the accuser we cut off");
        ev(X, 130.0, "aa", accuse("xx", i8, "aa", 130.0, 2));
        if (to_heads.size() != 1) return bad("(B) the proof to our heads sent again within 60 s");
        out.clear(); ev(X, 131.0, "ss", accuse("xx", i8, "aa", 131.0, 2));
        bool flagged = false; for (auto & o : out) if (o.ty == F_EVENTS && o.b.size() == 1 + ALIVE_B && (uint8_t) o.b[1] == E_ALIVE && ((uint8_t) o.b[1 + 45] & ALIVE_CUT)) flagged = true;
        if (X.inc() != i8 + 1 || !flagged) return bad("(B) the same accusation forwarded by another node not refuted by a raise with the flag"); }
    {   Swarm Y; dirmeet::Drbg ry; mk("yy", Y, ry, 3); Y.start(0.0); Y.frame(0.5, "aa", F_NEIGHBOR, std::string(1, '\1'));
        ev(Y, 10.0, "s1", f1); ev(Y, 10.1, "s2", f2); ev(Y, 12.0, "s3", f3);
        const uint32_t i0 = Y.inc(); out.clear(); to_heads.clear();
        ev(Y, 20.0, "aa", accuse("yy", i0, "aa", 20.0, 1));
        if (Y.inc() != i0 || Y.n_self_drop != 1 || sent_events("") != 0) return bad("(E) a voided accuser's own SUSPECT of us raised us or was answered to members");
        if (to_heads.size() != 1 || to_heads[0].second.size() != 1 + 3 * ALIVE_B) return bad("(E) our heads not sent the three flags of the void"); }
    {   Swarm Z; dirmeet::Drbg rz; mk("zz", Z, rz, 0); Z.start(0.0);
        ev(Z, 10.0, "s1", f1); ev(Z, 10.1, "s2", f2); ev(Z, 12.0, "s3", f3);
        ev(Z, 13.0, "aa", accuse("m2", 1, "aa", 13.0, 3));
        if (Z.state_of("m2") != M_SUSPECT || Z.n_voided_drop != 0) return bad("(F) void_k 0 is not v9.7p's rules"); }
    return true;
}

// ---- v9.7r: the selftest RT (directory-spec 5a.22, DIR-I92, DIR-I93): a holder tries its DEAD again, in memory
inline bool retry_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    struct O { double t; std::string to; uint8_t ty; std::string b; };
    std::vector<O> out; double now = 0; const double U0 = 1794960000.0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("rt-sig|" + k + "|" + m, 64); };
    auto ms = [U0](double t) { return (uint64_t) ((U0 + t) * 1000.0); };
    auto mk = [&](const std::string & me, Swarm & s, dirmeet::Drbg & r) {
        Hooks h; h.out = [&out, &now](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ now, to, ty, b }); };
        h.sign = [me, sig](const std::string & m) { return sig(me, m); };
        h.verify = [sig](const std::string & k, const std::string & m, const std::string & s2) { return s2.size() == 64 && sig(k, m) == s2; };
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
        h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string &) { return 0.01; };
        h.has_card = [](const std::string &) { return true; }; h.store = []() { return std::vector<std::string>(); };
        h.own_card = [me]() { return me; }; h.card_key = [](const std::string & c2) { return c2; }; h.card_in = [](double, const std::string &, const std::string &) {};
        h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {};
        SwarmConf c; c.susp_try_s = 0; r.seed("rt-selftest-" + me); s.setup(c, h, me, &r, false); s.set_unix0(U0); };   // (v9.7t: RT tests 5a.22 alone; 5a.23 is SQ's)
    auto ticket = [&](const std::string & x, const std::string & holder, double t, int degree) { std::string b; dirmeet::put_le(b, ms(t), 8); b.push_back((char) degree); return b + sig(x, "DNILE-NB1" + kw(x) + kw(holder) + b); };
    auto accuse = [&](const std::string & x, uint32_t inc, const std::string & acc, double t) { std::string e(1, (char) E_SUSPECT); e += kw(x); dirmeet::put_le(e, inc, 4); e += kw(acc); dirmeet::put_le(e, ms(t), 8);
        e += ticket(x, acc, t - 0.1, 3); return e + sig(acc, "DNILE-EV1" + e); };
    auto alive = [&](const std::string & x, uint32_t inc, double t) { std::string e(1, (char) E_ALIVE); e += kw(x); dirmeet::put_le(e, inc, 4); dirmeet::put_le(e, ms(t), 8);
        e.push_back((char) 3); e += std::string(32, '\0'); return e + sig(x, "DNILE-EV1" + e); };
    auto leave = [&](const std::string & x, uint32_t inc, double t) { std::string e(1, (char) E_LEAVE); e += kw(x); dirmeet::put_le(e, inc, 4); dirmeet::put_le(e, ms(t), 8); return e + sig(x, "DNILE-EV1" + e); };
    auto ev = [&now](Swarm & s, double t, const std::string & from, const std::string & e) { now = t; s.frame(t, from, F_EVENTS, std::string(1, '\1') + e); };
    auto run = [&now](Swarm & s, double t0, double t1) { for (double t = t0; t <= t1 + 1e-9; t += 0.1) { now = t; s.tick(t); } };
    auto tries = [&](const std::string & to, double a, double b) { int n = 0; for (auto & o : out) if (o.ty == F_EVENTS && o.to == to && o.t >= a && o.t <= b) n++; return n; };
    if (ev_size(E_LEAVE) != leave("x", 1, 0).size()) return bad("(C) the selftest's LEAVE is not a LEAVE's size");
    Swarm B; dirmeet::Drbg rb; mk("bb", B, rb); now = 0; B.start(0.0); B.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
    const std::string sx = accuse("xx", 1, "aa", 10.0);
    ev(B, 10.0, "nn", sx); ev(B, 10.1, "nn", accuse("yy", 1, "aa", 10.1)); ev(B, 10.2, "nn", accuse("ww", 1, "aa", 10.2)); ev(B, 10.3, "nn", accuse("vv", 1, "aa", 10.3)); ev(B, 10.6, "nn", leave("zz", 1, 10.6));
    double tdx = -1, t = 10.7; for (; t < 90.0; t += 0.1) { now = t; B.tick(t); if (tdx < 0 && B.state_of("xx") == M_DEAD) tdx = t; if (tdx >= 0 && B.state_of("vv") == M_DEAD) break; }
    if (tdx < 0 || B.state_of("yy") != M_DEAD || B.state_of("ww") != M_DEAD || B.state_of("vv") != M_DEAD) return bad("(A) the four SUSPECTs did not end DEAD at the holder by its own clock");
    double txx = -1; for (t += 0.1; t < tdx + 45.0 && txx < 0; t += 0.1) { now = t; B.tick(t); for (auto & o : out) if (o.ty == F_EVENTS && o.to == "xx") txx = o.t; }
    if (txx < 0) return bad("(A) the DEAD not tried within 20 s + 25% and the 5-s cap");
    if (txx < tdx + 14.0) return bad("(A) a DEAD tried before its first age (20 s less 25%)");
    for (auto & o : out) if (o.ty == F_EVENTS && o.to == "xx" && o.b != std::string(1, '\1') + sx) return bad("(A) a try did not carry the record held, alone");
    { std::vector<double> ts; for (auto & o : out) if (o.ty == F_EVENTS && o.to != "nn") ts.push_back(o.t); std::sort(ts.begin(), ts.end());
      for (size_t i = 1; i < ts.size(); i++) if (ts[i] - ts[i - 1] < 4.99) return bad("(D) two tries outside a streak less than 5 s apart"); }
    run(B, t, txx + 0.9); ev(B, txx + 1.0, "xx", alive("xx", 2, txx + 0.9)); run(B, txx + 1.1, txx + 3.5);
    if (B.state_of("xx") != M_ALIVE || B.n_retry_ok != 1 || B.retry_n() != 3) return bad("(B) the subject's ALIVE did not end its entry as a success");
    if (tries("yy", txx + 1.0, txx + 3.5) + tries("ww", txx + 1.0, txx + 3.5) + tries("vv", txx + 1.0, txx + 3.5) < 1 || B.n_retry_streak < 1) return bad("(B) a success did not start a streak (a try within about a second)");
    run(B, txx + 3.6, txx + 120.0);
    if (B.n_retry_streak > 60) return bad("(B) a streak over 60 tries");
    for (auto & o : out) if (o.ty == F_EVENTS && o.to == "zz") return bad("(C) a LEFT key was tried");
    run(B, txx + 120.1, tdx + 3700.0);
    if (B.retry_n() != 0) return bad("(E) an entry outlived its hour");
    const int nx = tries("yy", 0, 1e9) + tries("ww", 0, 1e9) + tries("vv", 0, 1e9); run(B, tdx + 3700.1, tdx + 3800.0);
    if (tries("yy", 0, 1e9) + tries("ww", 0, 1e9) + tries("vv", 0, 1e9) != nx) return bad("(E) a try after the hour");
    // (G) (round 712's mend) a member past its first 5 minutes takes a new DEAD: not tried before its first age (the random draw
    // takes only an entry tried once)
    { Swarm G; dirmeet::Drbg rg; mk("gg", G, rg); now = 0; G.start(0.0); G.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1')); run(G, 0.6, 400.0);
      ev(G, 400.0, "nn", accuse("qq", 1, "aa", 400.0)); double tdq = -1, tg = 400.1; for (; tg < 490.0 && tdq < 0; tg += 0.1) { now = tg; G.tick(tg); if (G.state_of("qq") == M_DEAD) tdq = tg; }
      if (tdq < 0) return bad("(G) the SUSPECT did not end DEAD at the holder by its own clock");
      run(G, tg, tdq + 40.0); double tq = -1; for (auto & o : out) if (o.ty == F_EVENTS && o.to == "qq" && (tq < 0 || o.t < tq)) tq = o.t;
      if (tq < 0) return bad("(G) the DEAD not tried within 20 s + 25% after the member's first 5 minutes");
      if (tq < tdq + 14.0) return bad("(G) a DEAD tried before its first age after the member's first 5 minutes (the random draw)"); }
    // (F) copies of one record from three holders: the subject raises once and cuts nobody
    Swarm X; dirmeet::Drbg rx; mk("xx", X, rx); now = 0; X.start(0.0); X.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
    const uint32_t i0 = X.inc(); const std::string rec = accuse("xx", i0, "aa", 20.0);
    ev(X, 40.0, "h1", rec); const uint32_t i1 = X.inc(); ev(X, 41.0, "h2", rec); ev(X, 42.0, "h3", rec);
    if (i1 != i0 + 1 || X.inc() != i1) return bad("(F) copies of one record from three holders raised the subject more than once");
    if (X.n_cut != 0) return bad("(F) copies of one record cut its accuser");
    // (H) (round 714, 5a.22 rule 2) X saw rec first-hand (40.0) and raised; the copies from h2 and h3 were answered; a holder's try of
    // rec 20 s later is answered with X's current ALIVE to that holder alone, once in 5 s, with no raise; another holder answered too
    { auto to_n = [&](const std::string & to, double a, double b) { int n = 0; for (auto & o : out) if (o.to == to && o.t >= a && o.t <= b) n++; return n; };
      if (X.n_self_again != 2) return bad("(H) the copies from h2 and h3 not answered once each");
      const uint32_t ih = X.inc(); const size_t o0 = out.size(); ev(X, 62.0, "h1", rec);
      if (to_n("h1", 61.9, 62.1) != 1 || out.size() != o0 + 1) return bad("(H) a try of a record seen not answered to the holder alone");
      { const std::string & b = out.back().b; if (out.back().ty != F_EVENTS || b.size() != 1 + ev_size(E_ALIVE) || (uint8_t) b[1] != E_ALIVE || (uint32_t) dirmeet::get_le((const uint8_t *) b.data() + 34, 4) != ih) return bad("(H) the answer is not X's current ALIVE"); }
      if (X.inc() != ih) return bad("(H) a try of a record seen raised the subject");
      ev(X, 64.0, "h1", rec); if (to_n("h1", 63.9, 64.1) != 0) return bad("(H) the same holder answered twice within 5 s");
      ev(X, 68.0, "h1", rec); ev(X, 68.5, "h4", rec); if (to_n("h1", 67.9, 68.1) != 1 || to_n("h4", 68.4, 68.6) != 1) return bad("(H) a later try, or another holder's, not answered");
      if (X.inc() != ih) return bad("(H) the answers raised the subject"); }
    why = "ok"; return true;
}
// ---- v9.7t: the selftest SQ (directory-spec 5a.23, DIR-I94, DIR-I95): the suspicion's try, members in memory, stand-in signatures,
// 0.1-s ticks. (A) Y takes aa's SUSPECT of xx from nn (no ticket of xx): one try 2.25-3.75 s later, that record alone, to xx
// alone; (B) xx's raised ALIVE ends it: no second try; (C) a ticket holder of xx makes no entry; (D) a suspicion DEAD before its
// due time (three accusers of degree 3: DEAD at the floor) is never tried by it; (E) a suspicion's try due with a DEAD's goes
// first, and every try keeps the 5-s cap; (F) a subject holding aa voided refutes aa's record sent by another node and sends that
// node the three flags, once in 60 s; (G) susp_try_s 0 makes no entry
inline bool stry_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    struct O { double t; std::string to; uint8_t ty; std::string b; };
    std::vector<O> out; double now = 0; const double U0 = 1794960000.0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("sq-sig|" + k + "|" + m, 64); };
    auto ms = [U0](double t) { return (uint64_t) ((U0 + t) * 1000.0); };
    auto mk = [&](const std::string & me, Swarm & s, dirmeet::Drbg & r, double susp_try, double gap = 1.0, bool at_dead = true) {   // (v9.7x: the gap and at_dead, 5a.24)
        Hooks h; h.out = [&out, &now](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ now, to, ty, b }); };
        h.sign = [me, sig](const std::string & m) { return sig(me, m); };
        h.verify = [sig](const std::string & k, const std::string & m, const std::string & s2) { return s2.size() == 64 && sig(k, m) == s2; };
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
        h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string &) { return 0.01; };
        h.has_card = [](const std::string &) { return true; }; h.store = []() { return std::vector<std::string>(); };
        h.own_card = [me]() { return me; }; h.card_key = [](const std::string & c2) { return c2; }; h.card_in = [](double, const std::string &, const std::string &) {};
        h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {}; h.event_to = [](double, const std::string &, const std::string &) {};
        SwarmConf c; c.susp_try_s = susp_try; c.stry_gap_s = gap; c.stry_at_dead = at_dead; r.seed("sq-selftest-" + me); s.setup(c, h, me, &r, false); s.set_unix0(U0); };
    auto ticket = [&](const std::string & x, const std::string & holder, double t, int degree) { std::string b; dirmeet::put_le(b, ms(t), 8); b.push_back((char) degree); return b + sig(x, "DNILE-NB1" + kw(x) + kw(holder) + b); };
    auto accuse = [&](const std::string & x, uint32_t inc, const std::string & acc, double t, int degree) { std::string e(1, (char) E_SUSPECT); e += kw(x); dirmeet::put_le(e, inc, 4); e += kw(acc); dirmeet::put_le(e, ms(t), 8);
        e += ticket(x, acc, t - 0.1, degree); return e + sig(acc, "DNILE-EV1" + e); };
    auto alive = [&](const std::string & x, uint32_t inc, double t, const std::string & refutes, bool flag) { std::string e(1, (char) E_ALIVE); e += kw(x); dirmeet::put_le(e, inc, 4); dirmeet::put_le(e, ms(t), 8);
        e.push_back((char) (3 | (flag ? ALIVE_CUT : 0))); e += refutes.empty() ? std::string(32, '\0') : kw(refutes); return e + sig(x, "DNILE-EV1" + e); };
    auto ev = [&now](Swarm & s, double t, const std::string & from, const std::string & e) { now = t; s.frame(t, from, F_EVENTS, std::string(1, '\1') + e); };
    auto run = [&now](Swarm & s, double t0, double t1) { for (double t = t0; t <= t1 + 1e-9; t += 0.1) { now = t; s.tick(t); } };
    auto sends = [&](const std::string & to, double a, double b) { int n = 0; for (auto & o : out) if (o.ty == F_EVENTS && o.to == to && o.t >= a && o.t <= b) n++; return n; };
    auto first = [&](const std::string & to, double a) { double f = -1; for (auto & o : out) if (o.ty == F_EVENTS && o.to == to && o.t >= a && (f < 0 || o.t < f)) f = o.t; return f; };
    {   Swarm Y; dirmeet::Drbg ry; mk("yy", Y, ry, 3.0); now = 0; Y.start(0.0); Y.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        const std::string rx = accuse("xx", 1, "aa", 10.0, 3); out.clear(); ev(Y, 10.0, "nn", rx);
        if (Y.state_of("xx") != M_SUSPECT || Y.n_stry_entries != 1) return bad("(A) a SUSPECT taken from another's accusation made no entry");
        run(Y, 10.1, 14.5); const double tx = first("xx", 0);
        if (tx < 0) return bad("(A) no try within 3.75 s of taking the SUSPECT");
        if (tx < 10.0 + 2.25 - 1e-6 || tx > 10.0 + 3.75 + 0.1 + 1e-6) return bad("(A) the try outside 2.25-3.75 s of taking the SUSPECT");
        if (sends("xx", 0, 1e9) != 1) return bad("(A) more than one try of one suspicion");
        for (auto & o : out) if (o.ty == F_EVENTS && o.to == "xx" && o.b != std::string(1, '\1') + rx) return bad("(A) the try did not carry the record held, alone");
        ev(Y, tx + 0.5, "xx", alive("xx", 2, tx + 0.4, "aa", false)); run(Y, tx + 0.6, 40.0);
        if (Y.state_of("xx") != M_ALIVE || Y.n_stry_ok != 1 || sends("xx", 0, 1e9) != 1) return bad("(B) the subject's ALIVE did not end the suspicion as an answered try, or a second try went"); }
    {   Swarm C; dirmeet::Drbg rc; mk("cc", C, rc, 3.0); now = 0; C.start(0.0); C.frame(0.5, "xx", F_NEIGHBOR, std::string(1, '\1')); C.frame(0.6, "xx", F_TICKET, ticket("xx", "cc", 0.6, 3));
        if (!C.holds_ticket("xx")) return bad("(C) the selftest's ticket not held (its own frame)");
        out.clear(); ev(C, 10.0, "nn", accuse("xx", 1, "aa", 10.0, 3)); run(C, 10.1, 14.5);
        if (C.n_stry_entries != 0 || C.n_stry_sent != 0) return bad("(C) a ticket holder made a suspicion's entry or a try"); }
    {   Swarm D; dirmeet::Drbg rd; mk("dd", D, rd, 3.0); now = 0; D.start(0.0); D.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        out.clear(); ev(D, 10.0, "nn", accuse("qq", 1, "a1", 10.0, 3)); ev(D, 10.1, "nn", accuse("qq", 1, "a2", 10.1, 3)); ev(D, 10.2, "nn", accuse("qq", 1, "a3", 10.2, 3));
        run(D, 10.3, 26.0);
        if (D.state_of("qq") != M_DEAD) return bad("(D) three accusers of degree 3 did not end DEAD at the floor (the selftest's own frame)");
        if (sends("qq", 0, 26.0) != 0 || D.n_stry_dead_first != 1 || D.n_stry_sent != 0) return bad("(D) a suspicion DEAD before its due time was tried by it"); }
    {   // (E): the twin T finds when its DEAD of d1 is tried with nothing else; E takes s1 so that s1's try holds the cap over that time, then s2 due before the cap frees
        double td = -1;
        {   Swarm T; dirmeet::Drbg rt; mk("ee", T, rt, 3.0, 0.0); now = 0; T.start(0.0); T.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
            out.clear(); ev(T, 10.0, "nn", accuse("d1", 1, "a1", 10.0, 3)); ev(T, 10.1, "nn", accuse("d1", 1, "a2", 10.1, 3)); ev(T, 10.2, "nn", accuse("d1", 1, "a3", 10.2, 3));
            run(T, 10.3, 45.0); td = first("d1", 0); }
        if (td < 20.0) return bad("(E) the twin's DEAD not tried in 15-25 s (the selftest's own frame)");
        Swarm X; dirmeet::Drbg rx; mk("ee", X, rx, 3.0, 0.0); now = 0; X.start(0.0); X.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        out.clear(); ev(X, 10.0, "nn", accuse("d1", 1, "a1", 10.0, 3)); ev(X, 10.1, "nn", accuse("d1", 1, "a2", 10.1, 3)); ev(X, 10.2, "nn", accuse("d1", 1, "a3", 10.2, 3));
        const double ts1 = std::floor((td - 7.0) * 10.0 + 0.5) / 10.0, ts2 = std::floor((td - 3.5) * 10.0 + 0.5) / 10.0;
        run(X, 10.3, ts1 - 0.1); ev(X, ts1, "nn", accuse("s1", 1, "aa", ts1, 3)); run(X, ts1 + 0.1, ts2 - 0.1); ev(X, ts2, "nn", accuse("s2", 1, "aa", ts2, 3)); run(X, ts2 + 0.1, td + 12.0);
        const double t1 = first("s1", 0), t2 = first("s2", 0), t3 = first("d1", 0);
        if (t1 < 0 || t2 < 0 || t3 < 0) return bad("(E) a try missing (s1, s2 or the DEAD's)");
        if (!(t1 < t2 && t2 < t3)) return bad("(E) the suspicion's try due with a DEAD's did not go first");
        if (t2 - t1 < 4.99 || t3 - t2 < 4.99 || t2 - t1 > 5.11) return bad("(E) the tries did not keep the shared 5-s cap");
        std::vector<double> ts; for (auto & o : out) if (o.ty == F_EVENTS && o.to != "nn") ts.push_back(o.t); std::sort(ts.begin(), ts.end());
        for (size_t i = 1; i < ts.size(); i++) if (ts[i] - ts[i - 1] < 4.99) return bad("(E) two tries less than 5 s apart"); }
    {   Swarm Z; dirmeet::Drbg rz; mk("zz", Z, rz, 3.0); now = 0; Z.start(0.0); Z.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        ev(Z, 10.0, "s1", alive("s1", 5, 10.0, "aa", true)); ev(Z, 10.1, "s2", alive("s2", 5, 10.1, "aa", true)); ev(Z, 12.0, "s3", alive("s3", 5, 12.0, "aa", true));
        const uint32_t i0 = Z.inc(); out.clear(); ev(Z, 20.0, "yy", accuse("zz", i0, "aa", 20.0, 3));
        int proof = 0; for (auto & o : out) if (o.ty == F_EVENTS && o.to == "yy" && o.b.size() == 1 + 3 * ALIVE_B && (uint8_t) o.b[0] == 3) proof++;
        if (Z.inc() != i0 + 1) return bad("(F) a voided accuser's record sent by another node not refuted by a raise");
        if (proof != 1 || Z.n_try_proofs != 1) return bad("(F) the node that sent it not sent the void's three flags");
        out.clear(); ev(Z, 30.0, "yy", accuse("zz", Z.inc(), "aa", 30.0, 3));
        for (auto & o : out) if (o.ty == F_EVENTS && o.to == "yy" && o.b.size() == 1 + 3 * ALIVE_B) return bad("(F) the proof sent to the same node again within 60 s"); }
    {   Swarm G; dirmeet::Drbg rg; mk("gg", G, rg, 0.0); now = 0; G.start(0.0); G.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        out.clear(); ev(G, 10.0, "nn", accuse("xx", 1, "aa", 10.0, 3)); run(G, 10.1, 20.0);
        if (G.n_stry_entries != 0 || sends("xx", 0, 1e9) != 0) return bad("(G) susp_try_s 0 made an entry or a try"); }
    {   // v9.7x (5a.24 (1), DIR-I94): (I) two suspicions taken together, both tried within 6 s, at least 1 s apart (the shared 5-s cap would hold the second past 6 s)
        Swarm I; dirmeet::Drbg ri; mk("ii", I, ri, 3.0); now = 0; I.start(0.0); I.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        out.clear(); ev(I, 10.0, "nn", accuse("x1", 1, "aa", 10.0, 3)); ev(I, 10.1, "nn", accuse("x2", 1, "aa", 10.1, 3)); run(I, 10.2, 17.0);
        const double a1 = first("x1", 0), a2 = first("x2", 0);
        if (a1 < 0 || a2 < 0 || a1 > 16.0 || a2 > 16.0) return bad("(I) two suspicions taken together not both tried within 6 s (their own 1-s cap)");
        if (std::fabs(a1 - a2) < 0.99 || I.n_stry_sent != 2) return bad("(I) two suspicion's tries less than 1 s apart, or not two"); }
    for (int w = 0; w < 2; w++) {   // v9.7x (5a.24 (2), DIR-I99): (J) susp_try_s 60 (due past the DEAD): the lone accuser's DEAD tried at once; stry_at_dead false: not before 5a.22's first age
        Swarm J; dirmeet::Drbg rj; mk("jj", J, rj, 60.0, 1.0, w == 0); now = 0; J.start(0.0); J.frame(0.5, "nn", F_NEIGHBOR, std::string(1, '\1'));
        out.clear(); ev(J, 10.0, "nn", accuse("xx", 1, "aa", 10.0, 3)); double td = -1;
        for (double t = 10.1; t <= 45.0 + 1e-9; t += 0.1) { now = t; J.tick(t); if (td < 0 && J.state_of("xx") == M_DEAD) td = t; }
        if (td < 0) return bad("(J) the lone accuser's SUSPECT not DEAD by 45 s (the selftest's own frame)");
        const double f = first("xx", 0);
        if (w == 0 && (f < td - 1e-6 || f > td + 1.2 || J.n_stry_at_dead != 1 || J.n_stry_sent != 1)) return bad("(J) a suspicion untried at its lone accuser's DEAD not tried at once");
        if (w == 1 && ((f >= 0 && f < td + 14.5) || J.n_stry_dead_first != 1 || J.n_stry_at_dead != 0)) return bad("(J) stry_at_dead false: a try before 5a.22's first age, or the entry not ended at the DEAD"); }
    why = "ok"; return true;
}
// ---- v9.6h: the selftest AT (mt-node's next; directory-spec 5a.17, DIR-I68; round 372): members in memory with stand-in signatures,
// 10-ms ticks. C's neighbour c (a trip of 50 ms: its timeout 0.25 s at LHM 0) answers each PING 2.05 s late. C1: (A) the first probe:
// three PINGs 0.25 s apart, a SUSPECT at the third's timeout, no answer time yet; (B) its ACKs teach A(c) of about 2.05 s, and c's
// refutation keeps it; (C) the next probe (LHM 1 after the refutation: PINGs 0.5 s apart) is answered by its first PING's ACK, 2.05 s
// after it: three PINGs, no SUSPECT, LHM 0; (D) an ACK from another key with the seq of a PING to c, and one of a seq never sent, teach
// nothing; (E) an ACK 3.5 s after its PING teaches nothing; (F) c on time again (50 ms): A(c) held after three answers, forgotten at
// the fourth, and an unanswered probe's SUSPECT at its third PING's timeout again. C2: (G) c crashed with A(c) about 2.05 s: the
// SUSPECT 2.75 s after the probe's first PING (its last PING's sending + A(c) + 200 ms); (H) c's LEAVE forgets A(c). C3: (H) a wake
// (a tick gap over 5 s) forgets it
inline bool answer_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    struct O { std::string to; uint8_t ty; std::string b; };
    std::vector<O> out; const double U0 = 1794960000.0;
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("at-sig|" + k + "|" + m, 64); };
    auto ms = [U0](double t) { return (uint64_t) ((U0 + t) * 1000.0); };
    auto mk = [&](const std::string & me, Swarm & s, dirmeet::Drbg & r) {
        Hooks h; h.out = [&out](const std::string & to, uint8_t ty, const std::string & b) { out.push_back({ to, ty, b }); };
        h.sign = [me, sig](const std::string & m) { return sig(me, m); };
        h.verify = [sig](const std::string & k, const std::string & m, const std::string & s2) { return s2.size() == 64 && sig(k, m) == s2; };
        h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        h.net_of = [](const std::string & k) { return "net-" + k; }; h.young = [](const std::string &) { return false; };
        h.path_of = [](const std::string &) { return 0; }; h.rtt_of = [](const std::string & k) { return k == "c" ? 0.05 : 0.01; };
        h.has_card = [](const std::string &) { return true; }; h.store = []() { return std::vector<std::string>(); };
        h.own_card = [me]() { return me; }; h.card_key = [](const std::string & c2) { return c2; }; h.card_in = [](double, const std::string &, const std::string &) {};
        h.heads = []() { return std::vector<std::string>(); }; h.inc_raised = [](uint32_t) {};
        SwarmConf c; c.period_s = 5.0; c.ping_gap = 1.0; c.dead_floor_s = 2.5; r.seed("at-selftest-" + me); s.setup(c, h, me, &r, false); s.set_unix0(U0);   // (round 528: AT's own frame is v9.6h's probe, by name)
        s.start(0.0); s.frame(0.5, "c", F_NEIGHBOR, std::string(1, '\1'));
        std::string tb; dirmeet::put_le(tb, ms(0.6), 8); tb.push_back((char) 3); s.frame(0.6, "c", F_TICKET, tb + sig("c", "DNILE-NB1" + kw("c") + kw(me) + tb)); };
    auto alive = [&](uint32_t inc, double t, const std::string & refutes) { std::string e(1, (char) E_ALIVE); e += kw("c"); dirmeet::put_le(e, inc, 4); dirmeet::put_le(e, ms(t), 8);
        e.push_back((char) 3); e += refutes.empty() ? std::string(32, '\0') : kw(refutes); return std::string(1, '\1') + e + sig("c", "DNILE-EV1" + e); };
    auto ack = [](uint32_t seq) { std::string b; dirmeet::put_le(b, seq, 4); b.push_back('\0'); return b; };
    struct Ack { double t; uint32_t seq; };
    std::vector<std::pair<double, uint32_t>> pings; double t_susp = -1, t_lhm0 = -1;
    // S ticks from t0 to t1; a PING to c sent at t is answered `delay(t)` s later (< 0: never); every PING's time, the first SUSPECT's
    // and the first time LHM is 0 are kept
    auto run = [&](Swarm & S, std::vector<Ack> & acks, double t0, double t1, const std::function<double(double)> & delay) {
        for (double t = t0; t < t1 - 1e-9; t += 0.01) {
            for (size_t i = 0; i < acks.size();) { if (acks[i].t <= t + 1e-9) { const uint32_t sq = acks[i].seq; acks.erase(acks.begin() + (long) i); S.frame(t, "c", F_ACK, ack(sq)); } else i++; }
            if (t_lhm0 < 0 && S.lhm() == 0) t_lhm0 = t;
            const uint64_t s0 = S.n_suspects; out.clear(); S.tick(t);
            for (auto & o : out) if (o.to == "c" && o.ty == F_PING) { const uint32_t sq = (uint32_t) dirmeet::get_le((const uint8_t *) o.b.data(), 4); pings.push_back({ t, sq }); const double dl = delay(t); if (dl >= 0) acks.push_back({ t + dl, sq }); }
            if (t_susp < 0 && S.n_suspects > s0) t_susp = t;
        }
    };
    auto slow = [](double) { return 2.05; };
    {   Swarm C1; dirmeet::Drbg r1; mk("c1", C1, r1); std::vector<Ack> a1;
        run(C1, a1, 2.0, 4.0, slow);
        if (pings.size() != 3 || pings[1].first - pings[0].first < 0.249 || pings[1].first - pings[0].first > 0.275 || pings[2].first - pings[1].first < 0.249 || pings[2].first - pings[1].first > 0.275)
            return bad("(A) a first probe of a slow target not three PINGs at 5a.4's pace (its trip + 200 ms)");
        if (t_susp < 0 || t_susp - pings[0].first < 0.75 || t_susp - pings[0].first > 0.80 || C1.answer_of("c") >= 0) return bad("(A) a first probe of a slow target not failed at its third PING's timeout, or an answer time held before any answer");
        run(C1, a1, 4.0, 5.0, slow); const double A1 = C1.answer_of("c");
        if (A1 < 2.04 || A1 > 2.07 || C1.n_ans_taught < 1) return bad("(B) a slow target's late ACKs did not teach its answer time (about 2.05 s)");
        out.clear(); C1.frame(5.0, "c", F_EVENTS, alive(1, 5.0, "c1"));
        if (C1.state_of("c") != M_ALIVE || C1.lhm() != 1 || C1.answer_of("c") != A1) return bad("(B) c's refutation forgot its answer time (or the selftest's own refutation not taken)");
        pings.clear(); t_susp = -1; t_lhm0 = -1; const uint64_t sus0 = C1.n_suspects;
        run(C1, a1, 5.0, 9.3, slow);
        const double A2 = C1.answer_of("c");
        if (pings.size() >= 2) C1.frame(9.3, "zz", F_ACK, ack(pings[1].second));   // (D) another key's ACK with the seq of a PING to c (its own ACK still to come)
        C1.frame(9.3, "c", F_ACK, ack(999999u));                                      // (D) a seq never sent
        if (C1.answer_of("c") != A2 || C1.answer_of("zz") >= 0) return bad("(D) an ACK from another key, or of a seq never sent, taught an answer time");
        run(C1, a1, 9.3, 11.0, slow);
        if (pings.size() != 3 || pings[1].first - pings[0].first < 0.49 || pings[1].first - pings[0].first > 0.52 || C1.n_suspects != sus0 || C1.n_ans_late < 1)
            return bad("(C) the next probe of a target that taught its answer time not three PINGs at 5a.4's pace, or not answered (a SUSPECT)");
        if (t_lhm0 < pings[0].first + 2.04 || t_lhm0 > pings[0].first + 2.09) return bad("(C) the probe not answered by its first PING's ACK, 2.05 s after it (an ACK to any PING of the probe answers it)");
        pings.clear(); t_susp = -1;
        run(C1, a1, 11.0, 21.0, [](double t) { return t > 17.2 && t < 17.4 ? 3.5 : 2.05; });   // (E) the probe at 17 s: its second PING's ACK 3.5 s late
        { const double a = C1.answer_of("c"); if (pings.size() != 3 || t_susp >= 0 || a < 2.04 || a > 2.07) return bad("(E) an ACK 3.5 s after its PING (over the cap) taught, or the probe not answered"); }
        run(C1, a1, 21.0, 36.0, [](double) { return 0.05; });   // (F) answers at 22, 27, 32
        if (C1.answer_of("c") < 0) return bad("(F) the answer time forgotten before the fourth on-time answer");
        run(C1, a1, 36.0, 38.0, [](double) { return 0.05; });   // the fourth, at 37
        if (C1.answer_of("c") >= 0 || C1.n_ans_forgot != 1) return bad("(F) four on-time answers did not forget the answer time (halved each: 5a.17 (2))");
        pings.clear(); t_susp = -1;
        run(C1, a1, 38.0, 44.0, [](double) { return -1.0; });   // c silent: the probe at 42
        if (pings.size() != 3 || t_susp < 0 || t_susp - pings[0].first < 0.75 || t_susp - pings[0].first > 0.80) return bad("(F) with the answer time forgotten, an unanswered probe not failed at its third PING's timeout"); }
    {   Swarm C2; dirmeet::Drbg r2; mk("c2", C2, r2); std::vector<Ack> a2; pings.clear(); t_susp = -1;
        run(C2, a2, 2.0, 5.0, slow); C2.frame(5.0, "c", F_EVENTS, alive(1, 5.0, "c2")); run(C2, a2, 5.0, 12.0, slow);
        const double A3 = C2.answer_of("c"); pings.clear(); t_susp = -1;
        run(C2, a2, 12.0, 21.0, [](double) { return -1.0; });   // crashed: the probe at 17
        if (A3 < 2.04 || A3 > 2.07 || pings.size() != 3 || t_susp < 0 || t_susp - pings[0].first < 2.74 || t_susp - pings[0].first > 2.82)
            return bad("(G) a crash of a target with an answer time of 2.05 s not SUSPECTed 2.75 s after the probe's first PING (its last PING's sending + A + 200 ms)");
        std::string e(1, (char) E_LEAVE); e += kw("c"); dirmeet::put_le(e, 1, 4); dirmeet::put_le(e, ms(21.0), 8); e += sig("c", "DNILE-EV1" + e);
        C2.frame(21.0, "c", F_EVENTS, std::string(1, '\1') + e);
        if (C2.state_of("c") != M_LEFT || C2.answer_of("c") >= 0) return bad("(H) a LEAVE (LEFT here) did not forget the answer time"); }
    {   Swarm C3; dirmeet::Drbg r3; mk("c3", C3, r3); std::vector<Ack> a3; pings.clear(); t_susp = -1;
        run(C3, a3, 2.0, 5.0, slow); const double A4 = C3.answer_of("c");
        C3.tick(11.5);   // a tick gap of 6.5 s: a wake
        if (A4 < 2.04 || C3.answer_of("c") >= 0) return bad("(H) a wake (a tick gap over 5 s) did not forget the answer time"); }
    return true;
}

}  // namespace swarm
