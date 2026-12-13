// The directory's protocol, sans-IO (docs\directory-spec.md 5.1 and 11; plan 03's rounds 03.4 and 03.5). No socket and
// no clock: the node is given a time and a message from a key (or, raw, from an address), and gives back messages to
// keys (or, raw, to addresses) and events. The emulator (dir-emu.cpp) runs hundreds of these in one process; mt-node
// runs one a held or wanted block (v9.5b), its link carrying the bytes.
//
// 03.5 (built 18 Nov): FINDING A SWARM replaces the frame's join by the DHT: the devices it knows first (WHO / WHO_CARD),
// then the eight daily meeting points of its region interleaved with region 0's (dir-meet.h: the keys, the sampling,
// the sealed Q and its answer, the Q budget), 3 disjoint paths and the density check in the DHT client (the emulator's
// Dht, mt-node's dht_start_disjoint), entries (never sources), the JOIN to the first entry at once; the holder's
// announces (only while its door is reachable), its answers to Qs and WHOs, a thin swarm's helper (an observer).
// 03.7 (built 18 Nov, directory-spec 5b): CARDS SPREAD INSIDE A SWARM (mt-spread.h: lazy push, GRAFT at once, the
// anti-entropy's SYNC_HASH, plan 06's evidence items) replace the frame's flood of cards (`C`); a card lives an hour.
// 03.8 (built 18 Nov, directory-spec 5c): A HEAD'S VIEW (mt-view.h: the member's Serve, the head's Observer) replaces the
// frame's `W`, `Q`, `A` and `J`: a head draws three sources by SAMPLE, observes them (OBSERVE, TOP, UPDATE), counts hiding
// per source, measures the ranked members itself (MPING) and keeps the 32 best a block (head_view). The card is the host's:
// the emulator's stand-in (650 bytes counted on the wire) or mt-card's in mt-node (card_check: its five steps), carried
// length-prefixed (u16 | card).
// 09.2 (v9.5p, directory-spec 14): the directory by unit. A core is a unit's (mt-node: its block model | lo | hi - 1); a
// card whose run holds its unit is its block's (`mine`, `covers`): the emulator's stand-in carries the run as its first
// unit's label and a span, mt-node marks a covering run with the core's label; a run over R_MAX is refused (run_big).
//
// Rules every body keeps (directory-spec 11.5): the time is only what it is given (never time(), never a clock);
// every random draw comes from the node's Drbg (seeded by its host: one seed, one run); it sends only through its
// outbox (the network decides delay, loss, sessions and routers); every map it walks is ordered (std::map, never an
// unordered one).
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include "dir-meet.h"
#include "mt-swarm.h"   // 03.6 (directory-spec 5a): a swarm's membership, one Swarm a DirNode
#include "mt-spread.h"  // 03.7 (directory-spec 5b): cards (and plan 06's evidence) spread inside a swarm, one Spread a DirNode
#include "mt-view.h"    // 03.8 (directory-spec 5c): a head's view (the member's Serve, the head's Observer)
#include "mt-avail.h"   // 03.9 (directory-spec 12): a model's availability (the counts a block, the states, the hysteresis)
#include "mt-dialback.h"   // 03.10 (directory-spec 13): a member's reachability proved by a third device

namespace dir {

struct DirIn { double t; std::string from_key; std::string bytes; bool raw = false; };    // raw: a datagram outside the sessions (a Q, its answer): from_key is the address
struct DirOut { std::string to_key; std::string bytes; bool raw = false; };               // raw: to_key is an address (as the DHT gave it)
enum { EV_CARD_NEW = 1, EV_CARD_GONE = 2, EV_JOINED = 3, EV_ANSWER = 4, EV_TWICE = 5, EV_LAPSED = 6, EV_ENTRY = 7, EV_NOTE = 9, EV_CARD_UPD = 10, EV_ITEM = 11 };   // 10: a newer card of a key held (text: its sequence); 11: a new item (03.7)
struct DirEvent { double t; int kind; std::string key; std::string text; };

// The DHT is outside the node: a message to the key "dht" is a request its host does (the emulator's Dht, mt-node's
// disjoint lookups with the density check):
//   'G' point (20)   get_peers at that meeting point; the answer comes from "dht": 'g' point (20) | n (u16) | n x (length (u8) | address)
//   'P' point (20)   announce_peer there (the node's own door; nothing comes back)
//   'A' point (20)   round 977 (directory-spec 5.1e): announce_peer there on the IPv6 DHT (only from a core with NodeConf::meet6
//                    whose host said its IPv6 door is proved: set_reach6; a host that does not know the letter drops the request)
//   from "dht": 'h'  round 977 (5.1e): a point's addresses from the IPv6 DHT, 'g''s layout; read only with NodeConf::meet6, and the
//                    point's IPv4 lookup stays in flight (the stop rule's "every point tried on IPv4" is the IPv4 answers' alone)
static const char * const DHT_KEY = "dht";
// Every frame (user 1 of the sealed datagram): type (u8) | swarm id (8) | body (03.6's header; 03.5's carry region 0's
// swarm id: one swarm a block until 03.6, named in directory-spec 5.1)
enum : uint8_t { T_WHO = 0x36, T_WHO_CARD = 0x37 };   // (03.7: the frame's `C` is gone: mt-spread.h's GOSSIP; 03.8: `W`, `Q`, `A`, `J` gone: mt-view.h)
static const size_t HDR = 9;

// The frame's stand-in card (the emulator's; mt-node fills it from mt-card's card and keeps the bytes in `wire`)
struct Card { std::string key; uint16_t block = 0; uint64_t seq = 0; double issued = 0; uint32_t life = 3600; uint8_t variant = 0; bool gone = false;
              bool reach = false;   // field 14: its door is reachable (8d's PROVED)
              std::string net;      // its network as its field 11 says (a hint: the /16, or an IPv6 /48)
              bool local = false;   // 03.7: its field 11 names a loopback address (a hand-over card: never stored, never passed on)
              uint8_t room = 2, claim = 1;   // 03.8: field 9's free places (a TOP lists only cards with room); field 8's speed claim, a multiple (it orders nothing: HV3)
              bool obs = false;     // v9.5o (5a.2): the emulator's observer card (no field 6): every check refuses it, as mt-node's refuses a card without field 6
              uint8_t span = 1;     // v9.5p (14.2): the run's units from `block` on (the stand-in's; mt-node: 1, or R_MAX + 1 for a run over R_MAX holding the core's unit)
              uint8_t ways = 3;     // v9.6a (directory-spec 10.9 (1), 3a.5's S-04 restated): bit 0 its field 11, bit 1 its field 17 (mt-node's; the emulator's stand-ins name both)
              std::string wire; };  // the card's bytes (mt-node)
// v9.6a (directory-spec 3a.5's S-04 restated, 10.9 (1)): a newer card of a key and block held is taken when it came by a SYNC, or was
// issued at least `gap` (10 s) after the one held, or adds field 11 or 17 the one held lacked (a member's first way in after its start)
inline bool rate_take(double issued, double held_issued, uint8_t ways, uint8_t held_ways, bool by_sync, double gap) { return by_sync || issued >= held_issued + gap || (ways & ~held_ways & 3) != 0; }
static const int CARD_WIRE_B = 650;   // what a card costs on the wire in the emulator (03.7's figure; swarmsim's CARD_B)
static const int R_MAX = 8;           // v9.5p (directory-spec 14.2; units-spec 3): a run is at most 8 units
// v9.7w (round 727; directory-spec 3a.5b, open item B.45, DIR-I85 and DIR-I86): at most K_MAX blocks (runs) of one key at once
// in one host's views, counted by the host across its cores (one core is one block and sees no other: 3a.5's named reason).
// held: a key -> its runs -> the cores holding a card of that run (a run seen by several unit cores is one entry); at: (core,
// key) -> the run that core holds. Arrival order decides: the first K_MAX stay until one leaves, nothing is evicted
static const int K_MAX = 8;
struct KeyCap {
    std::map<std::string, std::map<std::string, std::set<int>>> held; std::map<std::pair<int, std::string>, std::string> at;
    bool may(const std::string & k, const std::string & run) const { auto h = held.find(k); return h == held.end() || h->second.count(run) || (int) h->second.size() < K_MAX; }
    void take(int core, const std::string & k, const std::string & run) { auto a = at.find({ core, k }); if (a != at.end()) { if (a->second == run) return; drop(core, k); } held[k][run].insert(core); at[{ core, k }] = run; }
    void drop(int core, const std::string & k) { auto a = at.find({ core, k }); if (a == at.end()) return; auto h = held.find(k);
        if (h != held.end()) { auto r = h->second.find(a->second); if (r != h->second.end()) { r->second.erase(core); if (r->second.empty()) h->second.erase(r); } if (h->second.empty()) held.erase(h); }
        at.erase(a); }
    void drop_core(int core) { std::vector<std::string> ks; for (auto a = at.lower_bound({ core, std::string() }); a != at.end() && a->first.first == core; ++a) ks.push_back(a->first.second); for (auto & k : ks) drop(core, k); }
    int blocks(const std::string & k) const { auto h = held.find(k); return h == held.end() ? 0 : (int) h->second.size(); }
};

static inline void put_u(std::string & o, uint64_t v, int n) { for (int i = 0; i < n; i++) o.push_back((char) (v >> (8 * i))); }
static inline uint64_t get_u(const std::string & s, size_t at, int n) { uint64_t v = 0; for (int i = 0; i < n; i++) v |= (uint64_t) (uint8_t) s[at + i] << (8 * i); return v; }
// the stand-in: key length (1), key, block (2), seq (8), issued ms (8), life (4), variant (1), gone (1), reach (1), net (2), local (1), room (1), claim (1), obs (1: v9.5o; v9.5p: bit 0 obs, bits 1-7 the run's span - 1: a span-1 card is v9's bytes)
static inline std::string card_put(const Card & c) {
    std::string o; o.push_back((char) c.key.size()); o += c.key; put_u(o, c.block, 2); put_u(o, c.seq, 8);
    put_u(o, (uint64_t) (c.issued * 1000.0 + 0.5), 8); put_u(o, c.life, 4); o.push_back((char) c.variant); o.push_back((char) (c.gone ? 1 : 0));
    o.push_back((char) (c.reach ? 1 : 0)); put_u(o, (uint64_t) atoi(c.net.c_str()), 2); o.push_back((char) (c.local ? 1 : 0)); o.push_back((char) c.room); o.push_back((char) c.claim); o.push_back((char) ((c.obs ? 1 : 0) | ((std::min(std::max((int) c.span, 1), 128) - 1) << 1))); return o;
}
static inline bool card_get(const std::string & s, size_t & at, Card & c) {
    if (at >= s.size()) return false; const size_t kl = (uint8_t) s[at];
    if (kl == 0 || at + 1 + kl + 31 > s.size()) return false;
    c.key = s.substr(at + 1, kl); size_t p = at + 1 + kl;
    c.block = (uint16_t) get_u(s, p, 2); c.seq = get_u(s, p + 2, 8); c.issued = get_u(s, p + 10, 8) / 1000.0;
    c.life = (uint32_t) get_u(s, p + 18, 4); c.variant = (uint8_t) s[p + 22]; c.gone = s[p + 23] != 0; c.reach = s[p + 24] != 0;
    c.net = std::to_string(get_u(s, p + 25, 2)); c.local = s[p + 27] != 0; c.room = (uint8_t) s[p + 28]; c.claim = (uint8_t) s[p + 29]; c.obs = ((uint8_t) s[p + 30] & 1) != 0; c.span = (uint8_t) (1 + ((uint8_t) s[p + 30] >> 1)); at = p + 31; return true;
}
static inline std::string lp(const std::string & b) { std::string o; put_u(o, b.size(), 2); return o + b; }
static inline bool lp_get(const std::string & s, size_t & at, std::string & out) {
    if (at + 2 > s.size()) return false; const size_t n = (size_t) get_u(s, at, 2); if (n > s.size() - at - 2) return false;
    out = s.substr(at + 2, n); at += 2 + n; return true;
}
// 03.5's (directory-spec 5.1):
//   0x36 WHO       model (16) | first (u16) | last (u16) | nonce (8)
//   0x37 WHO_CARD  nonce (8) | length (u16) | card
// A frame's bytes on the emulator's wire (msg_wire; the datagram's overhead is the network's): a stand-in card carried
// counts CARD_WIRE_B (03.7: GOSSIP, JOIN and FORWARDJOIN too; WHO_CARD and the frame's `A` as before)
static inline size_t msg_wire(const std::string & b) {
    if (b.size() < HDR) return b.size();
    const uint8_t t = (uint8_t) b[0]; size_t at = HDR, n = 0, sb = 0; std::string x;
    auto cnt = [&](const std::string & c) { if (!c.empty()) { n++; sb += c.size(); } };
    if (t == T_WHO_CARD) { at = HDR + 8; if (lp_get(b, at, x)) cnt(x); }
    else if (t == spread::F_GOSSIP && b.size() >= HDR + spread::GOSSIP_HDR && (uint8_t) b[HDR + 41] == spread::K_CARD) cnt(b.substr(HDR + spread::GOSSIP_HDR));
    else if (t == swarm::F_JOIN || t == swarm::F_FWDJOIN) { at = HDR + 1; if (lp_get(b, at, x)) cnt(x); }
    else if (t == swarm::F_NEIGHBOR && b.size() > HDR + 1) { at = HDR + 1; if (lp_get(b, at, x)) cnt(x); }   // v9.5q (5a.3): a NEIGHBOR's card
    return b.size() - sb + n * (size_t) CARD_WIRE_B;
}

struct Hostile {   // directory-spec 11's switches the body carries (the emulator carries flap and announce-flood)
    bool mute = false;          // never relays
    bool old_cards = false;     // answers and relays the oldest card it holds of a key
    bool hide = false;          // to a head, only hostile cards
    bool twice = false;         // signs two cards with one sequence
    bool join_flood = false;    // five JOINs a minute at one honest contact
    bool liar_suspect = false;  // (03.6's SWIM: no effect on this body)
    bool fake_swarm = false;    // its WHO answers name hostile cards only (03.5); SAMPLE and TOP are 03.8's
    bool local_card = false;    // 03.7 (SP5): its own card is a hand-over card (field 11 loopback), published as if public
    int counts_lie = -1;        // 03.9 (AV3, AV3b): its TOPs claim this many members and with room (0, 65535), whatever it holds
    bool day_join = false;      // v9.5o (5a.2, JG1): its own card is an observer card (no field 6) and it JOINs one contact every 12 s (NEIGHBOR high when alone)
    bool other_block = false;   // v9.5o (5b.2, BK1): every 10 s it GOSSIPs, for 8 keys it holds, a newer card of another block (made: the stand-in carries no signature) to its active view and observers
    bool any() const { return mute || old_cards || hide || twice || join_flood || liar_suspect || fake_swarm || local_card || counts_lie >= 0 || day_join || other_block; }
};

struct NodeConf {
    std::string key; uint16_t block = 0;
    bool member = true;          // it holds the block (publishes a card)
    bool reachable = false;      // 03.5: its door is reachable (8d's PROVED, or 03.10's dial-back): only then it announces
    bool thin_helper = false;    // 03.5 (M1): a reachable holder of the previous block observing this one: it announces a thin swarm's points and answers its Q
    int region = 13;             // 1..27 (directory-spec 5.1), 0 "anywhere"
    std::string net;             // its own network (its card's field 11 hint)
    std::string seed;            // the Drbg's seed (the emulator: from the run's seed; mt-node: the system's random source)
    double unix0 = 1794960000.0 + 12 * 3600.0;   // unix seconds at t = 0 (the emulator: 18 Nov 2026 12:00 UTC; mt-node sets its own)
    int contacts_max = 96;       // N_DIR (DIR-I29): the frame's body never knows more
    int fanout = 8;              // the frame's flood: to this many of the keys it knows, the first ones (and to its subscribers)
    double reissue_s = 1800;     // every 30 minutes (03.7)
    bool apart_whole = true;     // round 826 (directory-spec 5c.14 (4c)): an ALIVE that ends an apart-keeping ends it whole (the kept card's copy leaves stale_); false: v9.8i's code
    uint32_t life_s = 3600;
    Hostile h;
    swarm::SwarmConf sw;         // 03.6: the membership's timers and bounds (directory-spec 5a)
    spread::SpreadConf sp;       // 03.7: the spread's timers and bounds (directory-spec 5b)
    view::ViewConf vw;           // 03.8: a head's view and a member's serving (directory-spec 5c)
    uint8_t room = 2, claim = 1; // 03.8: the emulator's card: its free places, its speed claim (HV3)
    bool dialback = false;       // 03.10 (directory-spec 13): it asks for dial-backs (mt-node: its one asking core) and answers them; off: the emulator's older cases
    bool relay_offer = false;    // 03.10: its relay offer is on (field 14 only while the last dial-back said reachable: DIR-I25)
    bool no_announce = false;    // round 974 (directory-spec 13.8, DQ-I3): it announces at no meeting point, whatever its door or its dial-back says (a quiet member; false: as before)
    bool meet6 = false;          // round 977 (directory-spec 5.1e): the meeting points on the IPv6 DHT (the search's IPv6 half of its budget and entries, the stop rule, the 'A' announce; false: as before)
    dialback::Conf db;           // 03.10: the dial-back's timers
    uint16_t run0 = 0xFFFF; uint8_t span = 1;   // v9.5p (14.2): the emulator's own card's run: its first unit and its units (0xFFFF: its own block)
};

class DirNode {
public:
    explicit DirNode(const NodeConf & c) : c_(c) {
        rng_.seed(c.seed.empty() ? "dir-seed|" + c.key : c.seed); reachable_ = c.reachable; unix0_ = c.unix0;
        card_check = [](const std::string & b, double, Card & out) { size_t at = 0; return card_get(b, at, out) && at == b.size() && !out.obs ? 1 : -1; };   // (v9.5o: an observer card refused, as mt-node's check refuses a card without field 6)
        card_bytes = [](const Card & x) { return card_put(x); };
        run_of = [](const Card & x) { return "b" + std::to_string(x.block) + "+" + std::to_string(x.span); };   // v9.7w (3a.5b): a stand-in run: its first unit and its units
        addr_info = [](const std::string & a, std::string & ip, std::string & net) { const size_t p = a.find('|'); if (p == std::string::npos) return false; net = a.substr(0, p); ip = a.substr(p + 1); return !ip.empty(); };
        blk_of = [](uint16_t b) { std::string s(16, 'E'); put_u(s, b, 2); put_u(s, b, 2); return s; };
        // 03.6's stand-ins (the emulator's; mt-node sets the device key's Ed25519, its keys as they are, the link's networks and paths)
        sign = [this](const std::string & m) { return dirmeet::b2b("emu-sig|" + c_.key + "|" + m, 64); };   // NAMED STAND-IN: the emulator's nodes never forge
        verify = [](const std::string & k, const std::string & m, const std::string & s) { return s.size() == 64 && dirmeet::b2b("emu-sig|" + k + "|" + m, 64) == s; };
        kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
        ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
        card_key = [](const std::string & b) { size_t at = 0; Card x; return card_get(b, at, x) ? x.key : std::string(); };
        card_kseq = [](const std::string & b, std::string & k, uint64_t & s) { size_t at = 0; Card x; if (!card_get(b, at, x) || at != b.size()) return false; k = x.key; s = x.seq; return true; };
        item_new = [](double, uint8_t, const std::string &) {};
        net_of = [](const std::string &) { return std::string(); }; young_of = [](const std::string &) { return false; };
        path_of = [](const std::string &) { return 0; }; rtt_of = [](const std::string &) { return 0.0; }; inc_raised = [](uint32_t) {};
        up_of = [](const std::string &) { return false; };   // v9.5s (5a.5): no session known up (the host's)
        swarm::Hooks hk;
        hk.out = [this](const std::string & to, uint8_t ty, const std::string & body) { if (ty == swarm::F_FWDJOIN) carried_note(to, body); send(to, hdr(ty, c_.block) + body); };   // (v9.6c, 5a.13: a card we FORWARDJOIN is that neighbour's from us)
        hk.sign = [this](const std::string & m) { return sign(m); }; hk.verify = [this](const std::string & k, const std::string & m, const std::string & s) { return verify(k, m, s); };
        hk.kw = [this](const std::string & k) { return kw(k); }; hk.ku = [this](const std::string & w) { return ku(w); };
        hk.net_of = [this](const std::string & k) { return net_of(k); }; hk.young = [this](const std::string & k) { return young_of(k); };
        hk.path_of = [this](const std::string & k) { return path_of(k); }; hk.rtt_of = [this](const std::string & k) { return rtt_of(k); };
        hk.has_card = [this](const std::string & k) { return view_.count(k) > 0 || stale_.count(k) > 0; };
        hk.member_card = [this](const std::string & k) { auto v = view_.find(k); if (v != view_.end() && member_fresh(v->second)) return true; auto s = stale_.find(k); return s != stale_.end() && member_fresh(s->second); };   // v9.5o (5a.2, DIR-I38)
        hk.store = [this]() { std::vector<std::string> v; for (auto & kv : view_) if (mine(kv.second)) v.push_back(kv.first); for (auto & kv : stale_) if (!view_.count(kv.first)) v.push_back(kv.first); return v; };
        hk.own_card = [this]() { if (!have_own_) return std::string(); if (c_.h.twice) { Card b = own_; b.variant = (uint8_t) (twice_n_++ % 2); return card_bytes(b); } return card_bytes(own_); };   // (v12c: the emulator's `twice` liar's JOINs and NEIGHBORs carry its two cards in turn too)
        hk.card_in = [this](double t, const std::string & b, const std::string & from) { card_in(t, b, from); };
        hk.card_key = [this](const std::string & b) { return card_key(b); };
        hk.card_issued = [this](const std::string & k) { auto v = view_.find(k); return v == view_.end() ? -1e18 : v->second.issued; };   // v9.6c (5a.14, DIR-I63): a card in the store (not one kept apart)
        hk.heads = []() { return std::vector<std::string>(); };   // (03.8: the events go to the observers by event_out)
        hk.event_to = [this](double, const std::string & k, const std::string & b) {   // v9.7q (5a.21 (2)): an EVENTS body as UPDATE to the observers whose TOPs hold key k (a subject's proof to its heads)
            std::vector<std::string> obs = sv_.observers_of(k); if (c_.vw.two_halves) for (auto & w : sv_.watchers_of(k)) if (std::find(obs.begin(), obs.end(), w) == obs.end()) obs.push_back(w);   // (round 986c, 5c.23 (5): the observers watching it)
            for (auto & o : obs) send(o, hdr(view::F_UPDATE, c_.block) + b); };
        hk.event_out = [this](double t, const std::string & e, const std::string & except) {   // 03.8 (5c): UPDATE to the observers whose TOPs hold its subject
            if (e.size() < 33) return; const std::string subj = ku(e.substr(1, 32)); std::vector<std::string> obs = sv_.observers_of(subj);
            if (c_.vw.two_halves) for (auto & w : sv_.watchers_of(subj)) if (std::find(obs.begin(), obs.end(), w) == obs.end()) obs.push_back(w);   // (round 986c, 5c.23 (5), DIR-I148: its events to the observers watching it; never its cards)
            for (auto & o : obs) if (o != except) send(o, hdr(view::F_UPDATE, c_.block) + std::string(1, '\1') + e);
            if ((uint8_t) e[0] == swarm::E_LEAVE && subj == c_.key && except.empty()) { bye_measured(t, e, obs); bye_heard(t, e, obs); } };   // (v9.8c, 5a.25 (3): and to every key that reached us or is passive, over a session up)   // v9.5s (5a.5): our own goodbye also straight to the keys that measured us
        hk.inc_raised = [this](uint32_t n) { inc_raised(n); };
        hk.on_state = [this](double t, const std::string & k, int st) { member_state(t, k, st); };
        hk.note = [this](double t, int what, const std::string & k) { if (what == 1 && !joined_ && c_.member) { joined_ = true; ev(t, EV_JOINED, k, "a neighbour"); } if (what == 4) { sp_.wake(t); wake_t_ = t; own_wake(); }   // 03.7: a wake's SYNC (v9.5w, 5a.10: what was issued while it slept is nobody's fault; v9.5y, 5a.12: and what was asked before it)
            if (what == 5) { for (auto & e : entries_) if (e.key == k) e.t_tried = -1e9; join_step(t); member_join_tick(t); } };   // v9.5q (5a.3): our JOIN's contact refused us: the next entry or contact at once
        hk.on_link = [this](double t, const std::string & k, bool up) { sp_.link(t, k, up); };   // 03.7: the anti-entropy at each new link
        sw_.setup(c_.sw, hk, c_.key, &rng_, !c_.member);
        spread::Hooks sh2;   // 03.7 (directory-spec 5b): the spread's hooks; the store is view_ (one DirNode a block: (key, block))
        sh2.out = [this](const std::string & to, uint8_t ty, const std::string & body) { send(to, hdr(ty, c_.block) + body); };
        sh2.peers = [this]() { return sw_.active(); };
        sh2.heads = [this]() { return sv_.all(); };   // (items only, to every observer: the cards go to them by push_heads, the keys of their TOPs)
        sh2.ups = [this]() { std::vector<std::string> v; if (!c_.member) for (auto & k : ob_.sources()) if (!k.empty()) v.push_back(k); return v; };   // 03.8: a head's own items to its sources
        sh2.kw = [this](const std::string & k) { return kw(k); }; sh2.ku = [this](const std::string & w) { return ku(w); };
        sh2.wants = [this](const std::string & k, uint64_t s) { return wants(k, s); };
        sh2.bytes_of = [this](const std::string & k, uint64_t s) { return bytes_of(k, s); };
        sh2.fresh = [this]() { return fresh(); };
        sh2.take = [this](double t, const std::string & b, const std::string & from, int round, bool by_sync) { cur_round_ = round; cur_sync_ = by_sync; const int r = card_in(t, b, from); cur_round_ = 0; cur_sync_ = false; return r; };
        sh2.card_id = [this](const std::string & b, std::string & k, uint64_t & s) { return card_kseq(b, k, s); };
        sh2.verify = [this](const std::string & k, const std::string & m, const std::string & s) { return verify(k, m, s); };
        sh2.unix_now = [this]() { return unix_s(t_last_); };
        sh2.item_new = [this](double t, uint8_t kind, const std::string & b) { ev(t, EV_ITEM, std::string(1, (char) kind), std::string()); if (kind == spread::K_TWICE) twice_effect(t, b); item_new(t, kind, b); };
        sh2.twice_ok = [this](const std::string & w, std::string & k) { return twice_check(w, k); };
        sh2.revoke_ok = [this](const std::string & w, std::string & dev, uint64_t & fr) { if (!revoke_ok || w.size() != spread::REVOKE_ITEM_B) return -1; return revoke_ok(w, bytes_of(ku(w.substr(37, 32)), 0), dev, fr); };   // round 977 (5b.5): the device a REVOKE names stands at its bytes 37..68
        sh2.revoke_new = [this](double t, const std::string & w) { if (revoke_new) revoke_new(t, w); };
        sh2.item_ok = [this](uint8_t k, const std::string & b) { return item_ok && item_ok(k, b); };   // v9.5p (4d)   // 03.3 (3a.4): the host's check (mt-card's twice_check in mt-node)
        sh2.records = [this](double t, const std::string & to, const std::set<std::string> * only) {   // v9.5t (directory-spec 5a.6, d2): our DEAD and LEAVE records with a SYNC, as EVENTS (a v9.5s node counts them as the events they are)
            if (!c_.member || !sw_.started()) return; const std::vector<std::string> r = sw_.records(t, to, only, REC_MAX);
            for (size_t i = 0; i < r.size(); i += 4) { std::string b(1, (char) std::min<size_t>(4, r.size() - i)); for (size_t j = i; j < i + 4 && j < r.size(); j++) b += r[j]; send(to, hdr(swarm::F_EVENTS, c_.block) + b); }
            n_rec_sent_ += r.size(); };
        sh2.relayed = [this](double t, const std::string & k) { relayed_t_[k] = t; };   // v9.5t (5a.7): the silent-neighbour rule's record
        sh2.heard = [this](double t, const std::string & k, const std::string & id) { if (c_.member) heard_note(t, k, id); else ob_.gave(t, k, id); };   // v9.5v (5a.9); v9.5x (5c.8): a head's source answered a card asked of it
        sh2.told = [this](double t, const std::string & k, const std::string & id) { if (c_.member) told_note(t, k, id); };   // v9.5v (5a.9)
        sh2.knows = [this](const std::string & k) { return view_.count(k) > 0 || stale_.count(k) > 0 || gone_seen_.count(k) > 0 || knows_key(k); };   // m6
        sp_.setup(c_.sp, sh2, c_.key, &rng_); sp_.set_mute(c_.h.mute);
        view::Serve::Hooks vh;   // 03.8 (directory-spec 5c): the member's side
        vh.out = [this](const std::string & to, uint8_t ty, const std::string & body) { send(to, hdr(ty, c_.block) + body); };
        vh.cands = [this](const std::string &) { return cands(); };
        vh.id_of = [this](const std::string & k) { if (k == c_.key) return have_own_ ? sp_.id_of(k, own_.seq) : std::string(); auto it = view_.find(k); return it == view_.end() ? std::string() : sp_.id_of(k, it->second.seq); };
        vh.kw = [this](const std::string & k) { return kw(k); }; vh.unix_now = [this]() { return unix_s(t_last_); };
        vh.net_of = [this](const std::string & k) { return net_of(k); }; vh.obs_ok = [this](const std::string & k) { return observer_ok(k); };
        vh.counts = [this](uint16_t & m, uint16_t & r) { size_t a = have_own_ ? 1 : 0, b = have_own_ && own_.room ? 1 : 0; for (auto & kv : view_) { a++; if (kv.second.room) b++; } m = (uint16_t) std::min<size_t>(a, 65535); r = (uint16_t) std::min<size_t>(b, 65535);
            if (c_.h.counts_lie >= 0) m = r = (uint16_t) std::min(c_.h.counts_lie, 65535); };   // (03.9's liar: AV3, AV3b)
        vh.alive_of = [this](const std::string & k) { return c_.member && sw_.started() ? sw_.alive_of(k) : std::string(); };   // round 722 (5c.14, DIR-I97)
        vh.ku = [this](const std::string & w) { return ku(w); };   // round 986c (5c.23 (5)): WATCH's keys
        sv_.setup(c_.vw, vh, &rng_);
        if (c_.vw.two_halves) {   // round 986c (directory-spec 5c.23 (2)): a member core's near list (off: never set up, never ticked)
            view::Near::Hooks nh; nh.out = vh.out;
            nh.held = [this](const std::string & k) { auto it = view_.find(k); return it != view_.end() && it->second.issued + it->second.life >= t_last_; };
            nh.id_of = [this](const std::string & k) { auto it = view_.find(k); return it == view_.end() ? std::string() : sp_.id_of(k, it->second.seq); };
            nh.net_of = [this](const std::string & k) { return net_of(k); }; nh.young = [this](const std::string & k) { return young_of(k); };
            nh.gone = [this](const std::string & k) { const int st = sw_.state_of(k); return st == swarm::M_SUSPECT || st == swarm::M_DEAD || st == swarm::M_LEFT; };
            nh.ku = [this](const std::string & w) { return ku(w); };
            nh.fetch = [this](const std::string & from, const std::string & id) { sp_.fetch(t_last_, from, id, spread::K_CARD); };
            nr_.setup(c_.vw, nh, c_.key, &rng_); }
        view::Observer::Hooks oh;   // 03.8: the head's side
        oh.out = vh.out;
        oh.entries = [this]() { std::vector<std::string> v; for (auto & e : entries_) v.push_back(e.key); for (auto & k : contacts_) if (std::find(v.begin(), v.end(), k) == v.end()) v.push_back(k); return v; };
        oh.known = [this]() { return known_; };
        oh.held = [this](const std::string & k, uint64_t s) { auto it = view_.find(k); return it != view_.end() && it->second.seq >= s && it->second.issued + it->second.life >= t_last_; };
        oh.net_of = [this](const std::string & k) { const std::string n = net_of(k); if (!n.empty()) return n; auto it = view_.find(k); return it == view_.end() ? std::string() : it->second.net; };
        oh.young = [this](const std::string & k) { return young_of(k); };
        oh.issued = [this](const std::string & k) { auto it = view_.find(k); return it == view_.end() ? -1.0 : it->second.issued; };
        oh.since = [this](const std::string & k) { if (!view_.count(k)) return -1.0; auto h = held_since_.find(k); return h == held_since_.end() ? -1.0 : h->second; };   // v9.5q (5c.3)
        oh.fetch = [this](const std::string & from, const std::string & id) { sp_.fetch(t_last_, from, id, spread::K_CARD);
            for (auto & s : ob_.sources()) if (!s.empty() && s != from) sp_.fetch(t_last_, s, id, spread::K_CARD); };   // v9.5x (5c.8): the other sources as its next announcers (members: they hold it), GRAFTed after 5b's 500 ms when the one that named it gives nothing
        oh.ask = [this](const std::string & from, const std::string & id) { send(from, hdr(spread::F_GRAFT, c_.block) + id + std::string(1, '\0') + std::string(1, (char) spread::K_CARD)); };   // v9.5x (5c.8): a source asked for a card it listed
        oh.store = [this]() { std::vector<std::string> v; for (auto & kv : view_) v.push_back(kv.first); return v; };
        oh.drop = [this](double t, const std::string & k) { if (view_.erase(k)) ev(t, EV_CARD_GONE, k, "pruned"); };
        oh.kw = [this](const std::string & k) { return kw(k); }; oh.ku = [this](const std::string & w) { return ku(w); }; oh.k32 = [this](const std::string & k) { return k32(k); };
        oh.unix_now = [this]() { return unix_s(t_last_); };
        oh.note = [this](double t, const std::string & s) { ev(t, EV_NOTE, std::string(), s); };
        oh.weight = [this](const std::string & k) { return weight_of(k); };   // 03.3 (3a.3): the head's own weights, after its own measure
        oh.step = [this](const std::string & k) { return step_of(k); };   // round 438 (10.14, DIR-I71): the head's own block layer's measure
        oh.room = [this](const std::string & k) { auto it = view_.find(k); return it != view_.end() && it->second.room > 0; };   // v9.5o (5c.2, DIR-I41): the held card's room
        oh.last = [this](const std::string & k) { auto lu = last_until_.find(k); return lu != last_until_.end() && lu->second > t_last_; };   // v9.5o (5c.2): DEAD twice in an hour here (12.5)
        oh.held_gone = [this](const std::string & k) { const int st = sw_.state_of(k); return st == swarm::M_SUSPECT || st == swarm::M_DEAD || st == swarm::M_LEFT; };   // round 922 (5c.19 B3): its member table (its sources' UPDATEs)
        ob_.setup(c_.vw, oh, c_.key, &rng_);
        swarm::Hostile sh; sh.mute = c_.h.mute; sh.liar_suspect = c_.h.liar_suspect; sw_.set_hostile(sh); sw_.set_unix0(unix0_);
        dialback::Hooks dh;   // 03.10 (directory-spec 13): the dial-back's hooks (the host's: the observed address, the 'B' from another socket, the door's port)
        dh.out = [this](const std::string & to, uint8_t ty, const std::string & body) { send(to, hdr(ty, c_.block) + body); };
        dh.peers = [this]() { return sw_.active(); }; dh.net_of = [this](const std::string & k) { return net_of(k); }; dh.young = [this](const std::string & k) { return young_of(k); };
        dh.observed = [this](const std::string & k, std::string & ip) { return observed_ip(k, ip); };
        dh.holds_ticket = [this](const std::string & k) { return sw_.holds_ticket(k); };
        dh.contacted_ip = [this](const std::string & ip) { return contacted_ip(ip); };
        dh.send_b = [this](const std::string & ip, uint16_t port, const std::string & nonce) { return send_b(ip, port, nonce); };
        dh.door_port = [this]() { return door_port(); };
        dh.kw = [this](const std::string & k) { return kw(k); }; dh.ku = [this](const std::string & w) { return ku(w); };
        db_.setup(c_.db, dh, c_.key, &rng_);
    }
    DirNode(const DirNode &) = delete; DirNode & operator=(const DirNode &) = delete;   // (its hooks hold `this`)
    // The host's hooks (the emulator's stand-ins by default; mt-node sets mt-card's checks and its addresses)
    std::function<int(const std::string &, double, Card &)> card_check;   // 1 checked (out filled), 0 its proof waits its turn, -1 refused
    std::function<std::string(const Card &)> card_bytes;
    std::function<std::string(const Card &)> run_of;   // v9.7w (3a.5b): a card's run for the host's count (the stand-in's block and span; mt-node: field 6's model | first | last)
    std::function<bool(const std::string &, std::string &, std::string &)> addr_info;   // an address -> its IP and its network (false: not one)
    std::function<std::string(uint16_t)> blk_of;   // a block's label -> model (16) | first (u16) | last (u16)
    std::function<std::string(const std::string &)> sign;   // 03.6: a message -> 64 bytes signed by this node's key
    std::function<bool(const std::string &, const std::string &, const std::string &)> verify;   // (key, message, signature)
    std::function<std::string(const std::string &)> kw, ku, card_key;   // a key -> 32 bytes on the wire; back; a card's key
    std::function<std::string(const std::string &)> net_of;   // a key's network as the link sees it ("" unknown: no cap)
    std::function<bool(const std::string &)> young_of;         // seen on fewer than 3 days (03.3's weights)
    std::function<int(const std::string &)> path_of;           // 0 direct, 1 relayed, 2 the link repaths (02.15's change 10)
    std::function<double(const std::string &)> rtt_of;         // a round trip in seconds (0 unknown)
    std::function<bool(const std::string &)> up_of;            // v9.5s (5a.5): a session to that key is up now (a goodbye opens none)
    std::function<void(uint32_t)> inc_raised;                  // the host keeps the incarnation (<dir>\inc)
    std::function<bool(const std::string &, std::string &, uint64_t &)> card_kseq;   // 03.7: a card's key and sequence, read only (the GOSSIP's id is checked against them)
    std::function<void(double, uint8_t, const std::string &)> item_new;            // 03.7: a new item from the swarm (mt-node writes it to --dir-evidence)
    std::function<int(const std::string &, const std::string &, std::string &, uint64_t &)> revoke_ok;   // round 977 (directory-spec 5b.5, DIR-I131): kind 6's check by the host: (the REVOKE's 141 bytes, the bytes of the card this core holds of the device it names or "", the device's 32 bytes out, its `from` out): 1 this swarm's, 0 well signed and not this swarm's, -1 refused; unset: none taken (the emulator's)
    std::function<void(double, const std::string &)> revoke_new;                                           // round 977 (5b.5): a REVOKE kept new from the swarm
    std::function<bool(uint8_t, const std::string &)> item_ok;                     // v9.5p (update-trust-spec 4d): kind 9's check by the host (the release's signature); unset: no head taken (the emulator's)
    std::function<bool(const std::string &)> observer_ok = [](const std::string &) { return true; };   // 03.8: the host's cap (mt-node: 24 observers a device)
    // 03.3 (directory-spec 3a): the TWICE's check and making (the emulator's stand-in: two stand-in cards of one key, one block,
    // one sequence, other bytes; mt-node: mt-card's twice_check and twice_make), a key the host knows (its weights file), a key's weight
    std::function<bool(const std::string &, std::string &)> twice_check = [](const std::string & ev, std::string & k) {
        std::string a, b; if (!spread::twice_split(ev, a, b) || a == b) return false; size_t i = 0, j = 0; Card x, y;
        if (!card_get(a, i, x) || i != a.size() || !card_get(b, j, y) || j != b.size()) return false;
        if (x.key != y.key || x.seq != y.seq || x.block != y.block) return false; k = x.key; return true; };
    std::function<std::string(const std::string &, const std::string &)> twice_make = [](const std::string & a, const std::string & b) { return spread::twice_wrap(a, b); };
    std::function<bool(const std::string &)> knows_key = [](const std::string &) { return false; };
    std::function<double(const std::string &)> weight_of = [](const std::string &) { return 1.0; };
    std::function<double(const std::string &)> step_of = [](const std::string &) { return -1.0; };   // round 438 (directory-spec 10.14): the block layer's step time of a key for this block, ms (-1 none)
    // 03.10 (directory-spec 13): the dial-back's I/O (the emulator's stand-ins: an address is a device's index; mt-node: the
    // session's real address, a fresh socket for the 'B', the STUN-mapped port, the 8d contacted set)
    std::function<bool(const std::string &, std::string &)> observed_ip = [](const std::string &, std::string &) { return false; };
    std::function<bool(const std::string &, uint16_t, const std::string &)> send_b = [](const std::string &, uint16_t, const std::string &) { return false; };
    std::function<uint16_t()> door_port = []() { return (uint16_t) 0; };
    std::function<bool(const std::string &)> addr_stranger = [](const std::string &) { return false; };   // a raw packet's source this node never sent to
    std::function<bool(const std::string &)> contacted_ip = [](const std::string &) { return false; };    // M: this node sent to that IP (family | IP) before
    dialback::DialBack & dialback() { return db_; }
    void set_dialback_asker(bool on) { db_.set_asker(on && c_.dialback); }
    bool dial_reachable(double t) const { return db_.reachable(t); }
    // round 977 (directory-spec 13.6b): the host's second DialBack (the IPv6 door's) hears this swarm's dial-back frames after
    // the core's own took them (unset: nothing), and sends its own with this swarm's header
    std::function<void(double, const std::string &, uint8_t, const std::string &)> dialback_tap;
    void dialback_out(const std::string & to, uint8_t ty, const std::string & body) { send(to, hdr(ty, c_.block) + body); }
    // round 977 (5.1e): the host's word on the IPv6 door (DIR-I118), and on a node with no IPv4 DHT at all
    void set_reach6(bool r) { reach6_ = r; }
    void set_meet6_only(bool o) { meet6_only_ = o; }
    int entries6() const { int n = 0; for (auto & e : entries_) if (e.v6) n++; return n; }
    uint64_t q6_sent() const { return n_q6_; }
    uint64_t a6_sent() const { return n_p6_sent_; }
    // the relay candidates of its store (`dir relays`): cards with field 14, by its own measured trip (unmeasured last), at most 2
    // a network and 1 young key a network (DIR-I30); (key, trip in s or -1)
    std::vector<std::pair<std::string, double>> relays(size_t n) const {
        std::vector<std::pair<double, std::string>> v;
        for (auto & kv : view_) { const Card & c = kv.second; if (!c.reach || c.gone || c.issued + c.life < t_last_) continue;
            double r = c_.member ? rtt_of(kv.first) : ob_.rtt(kv.first); if (r <= 0 || r >= 1e8) r = -1; v.push_back({ r < 0 ? 1e12 : r, kv.first }); }
        std::sort(v.begin(), v.end()); std::vector<std::pair<std::string, double>> out; std::map<std::string, int> per, yper;
        for (auto & e : v) { if (out.size() >= n) break; std::string net = net_of(e.second); if (net.empty()) { auto it = view_.find(e.second); if (it != view_.end()) net = it->second.net; }
            const bool y = young_of(e.second); if (!net.empty()) { if (per[net] >= 2) continue; if (y && yper[net] >= 1) continue; per[net]++; if (y) yper[net]++; }
            out.push_back({ e.second, e.first >= 1e11 ? -1.0 : e.first }); }
        return out;
    }
    std::set<std::string> * hostile_keys = nullptr;   // (the colluders know each other: `hide` and `fake-swarm` show only theirs)
    swarm::Swarm & swarm() { return sw_; }
    spread::Spread & spreader() { return sp_; }
    std::string swarm_sid() const { return sid(c_.block); }   // its frames' swarm id (the emulator routes a key held for two blocks by it)
    // 03.8 (directory-spec 5c): a head's view
    std::vector<std::string> head_view() const { return ob_.view(view_cap_); }   // the 32 best a block by its own measure: what mt-node writes to --dir-cards
    std::vector<std::string> ranked() const { return ob_.ranked(); }             // P: the keys of its TOP lists whose cards it holds (DIR-I1's "ranked")
    std::vector<std::string> sources() const { return ob_.sources(); }
    view::Observer & observer() { return ob_; }
    void turn_slot(double t, int i) { t_last_ = t; ob_.turn_slot(t, i); }   // round 922: a NAMED TEST SWITCH (5c.19's RB1): the head's slot i turned now
    view::Serve & server() { return sv_; }
    size_t observers_n() const { return sv_.n(); }
    void set_view_cap(int n) { view_cap_ = std::max(1, std::min(c_.vw.view_n, n)); }   // (mt-node: 512 / the blocks it wants)
    void set_sources(double t, const std::vector<std::string> & keys) { t_last_ = t; for (auto & k : keys) contact(k); ob_.set_sources(t, keys); }   // a test switch (named): the head's three sources given (D-04, D-05)
    void unwant(double t) {   // (mt-node's `dir drop`)
        (void) t; wants_.clear(); ob_.stop();
        if (!c_.member) {   // round 1006 (12.4's "a drop ends the episode", DIR-I164): the zero time and the last empty search forgotten; an empty search's rest cut to 30 s from its end
            if (st_ == S_BACKOFF && last_none_t_ > -1e17) t_backoff_ = std::min(t_backoff_, last_none_t_ + 30.0);
            zero_since_ = -1; last_none_t_ = -1e18; force_search_ = false; backoff_n_ = 0;
        }
    }
    int offer_revoke(double t, const std::string & w) { t_last_ = t; return sp_.offer_revoke(t, w); }   // round 977 (directory-spec 5b.5): a REVOKE the host holds: 1 kept new, 2 held, 0 not this swarm's, -1 refused, -2 the cap, -3 the option off (SpreadConf::revoke_swarm)
    bool offer_item(double t, uint8_t kind, const std::string & b) { t_last_ = t; const bool ok = sp_.offer(t, kind, b); return ok; }   // 03.7: an item of our own evidence folder (or the emulator's)
    void set_inc(uint32_t n) { sw_.set_inc(n); }
    void restart(double t) {   // the emulator: its device back online (its sessions are gone; 03.7: its store starts empty, refilled by SYNC at its new links, 9a.4)
        if (kc_) kc_->drop_core(kc_core_);   // v9.7w (3a.5b): its view empty, its runs no longer held at the host
        sw_.reset(t); sp_.reset(); sv_.clear(); joined_ = false; ci_ = 0; joined_to_.clear(); relayed_t_.clear(); heard_.clear(); told_.clear(); t_quiet_ = -1; carded_.clear(); missed_.clear(); wake_t_ = t; deaf_asked_.clear(); own_ask_.clear(); t_own_ = -1; held_since_.clear(); view_.clear(); stale_.clear(); dead_seq_.clear(); dead_inc_.clear(); gone_seen_.clear(); first_.clear(); pend_.clear(); measured_by_.clear(); reached_.clear(); alone_since_ = -1; joined_alone_.clear(); }
    void set_room(uint8_t r) { c_.room = r; }   // v9.5o (the emulator's HV6: a member that fills and empties; its next publish carries it)
    bool wants_id(const std::string & k, uint64_t s) const { return wants(k, s); }   // v9.5o (5b.2): the spread's view of an id (the selftest BK)
    uint64_t other_block() const { return n_other_blk_; }
    uint64_t key_cap() const { return n_key_cap_; }   // v9.7w (3a.5b): the cards refused by the host's K_MAX
    void set_key_cap(KeyCap * kc, int core) { if (kc_) kc_->drop_core(kc_core_); kc_ = kc; kc_core_ = core; if (kc_) for (auto & kv : view_) kc_->take(core, kv.first, run_of(kv.second)); }   // v9.7w: the host's count and this core's number in it
    ~DirNode() { if (kc_) kc_->drop_core(kc_core_); }   // v9.7w: a core made again or ended holds nothing at its host
    uint64_t run_big() const { return n_run_big_; }   // v9.5p (14.2)
    uint64_t bye_direct() const { return n_bye_direct_; }   // v9.5s (5a.5): goodbyes sent straight to a key that measured us
    uint64_t lone_joins() const { return n_lone_extra_; }   // v9.8c (5a.25 (2)): JOINs of a lone fan to keys not its contacts
    uint64_t bye_heard_n() const { return n_bye_heard_; }   // v9.8c (5a.25 (3)): goodbyes sent to keys that reached us or are passive
    bool kept_apart(const std::string & k) const { return stale_.count(k) > 0; }   // round 826 (5c.14 (4c)): a card of that key kept apart (a read: the selftest KA and the emulator)
    uint64_t kept_dead() const { return n_kept_dead_; }   // v9.5t (5a.6): cards kept apart for a death or a goodbye held here
    uint64_t records_sent() const { return n_rec_sent_; }   // v9.5t (5a.6): DEAD and LEAVE records sent with a SYNC
    void set_swarm_hostile(bool liar, bool mute) { swarm::Hostile sh; sh.liar_suspect = liar; sh.mute = mute; sw_.set_hostile(sh); c_.h.liar_suspect = liar; c_.h.mute = mute; sp_.set_mute(mute); }   // the emulator's cases (SW5)

    const NodeConf & conf() const { return c_; }
    const std::vector<std::pair<char, std::string>> & drops() const { return drops_; }   // v9.5y (the emulator's count): the neighbours this member dropped, 's' as silent (5a.9, 5a.10), 'o' by the asks (5a.12)
    const std::map<std::string, Card> & view() const { return view_; }
    const std::vector<std::string> & contacts() const { return contacts_; }
    bool joined() const { return joined_; }
    uint64_t own_seq() const { return have_own_ ? own_.seq : 0; }
    double own_issued() const { return have_own_ ? own_.issued : -1; }
    bool marked_last(const std::string & k, double t) const { auto lu = last_until_.find(k); return lu != last_until_.end() && lu->second > t; }   // (dir-emu v13, decision 152: this member's own "DEAD twice in the hour", 12.5, which its TOPs use)
    size_t entries() const { return entries_.size(); }
    int search_state() const { return st_; }
    void set_reachable(bool r) { reachable_ = r; }
    void set_unix0(double u) { unix0_ = u; sw_.set_unix0(u); }
    void set_member(bool m) { const bool was = c_.member; c_.member = m; sw_.set_head(!m);   // (mt-node: a block it starts or stops holding)
        if (m && !was && ob_.on() && !ob_.own()) ob_.stop();   // v9.5z (5c.9): a head that comes to hold its block observes no more (UNOBSERVE to its sources): its view from its own store
        if (!m && was) { if (ob_.own()) ob_.own_off(); if (wants_.count(c_.block) && !ob_.on()) ob_.start(t_last_); } }   // v9.5z (5c.9): a wanted block it stops holding: its sources drawn as a head's
    void drop_own() { have_own_ = false; }       // (mt-node: its published card GONE; the goodbye is 03.6's LEAVE)
    std::string card_wire(const std::string & k) const {   // the card it holds of a key (mt-node dials it to send there)
        for (auto & e : entries_) if (e.key == k) return e.c.wire;
        auto v = view_.find(k); if (v != view_.end()) return v->second.wire;
        auto kn = known_card_.find(k); if (kn != known_card_.end()) return kn->second;
        return std::string();
    }
    std::string stat() {
        char b[1100]; snprintf(b, sizeof b, "active=%zu passive=%zu inc=%u lhm=%d suspects=%llu dead=%llu refuted=%llu cut=%llu flooded=%llu dropped=%llu search=%s entries=%zu joined=%d who=%llu/%llu/%llu lookups=%llu q=%llu/%llu answered=%llu trials=%llu announced=%llu thin=%llu failed=%llu",
            sw_.active_n(), sw_.passive_n(), (unsigned) sw_.inc(), sw_.lhm(), (unsigned long long) sw_.n_suspects, (unsigned long long) sw_.n_dead, (unsigned long long) sw_.n_refuted, (unsigned long long) sw_.n_cut,
            (unsigned long long) sw_.n_flooded, (unsigned long long) sw_.n_dropped,
            st_ == S_IDLE ? "idle" : st_ == S_ASKING ? "asking" : st_ == S_LOOKING ? "looking" : st_ == S_ENTERED ? "entered" : "backoff", entries_.size(), joined_ ? 1 : 0,
            (unsigned long long) n_who_sent_, (unsigned long long) n_who_cards_, (unsigned long long) n_who_ans_, (unsigned long long) n_g_sent_, (unsigned long long) n_q_sent_,
            (unsigned long long) n_a_got_, (unsigned long long) n_q_answered_, (unsigned long long) n_trials_, (unsigned long long) n_p_sent_, (unsigned long long) n_thin_ann_, (unsigned long long) n_failed_);
        char vb[400]; snprintf(vb, sizeof vb, " observers=%zu tops=%llu beats=%llu obs_refused=%llu draws=%llu src_refused=%llu src_silent=%llu src_hiding=%llu turns=%llu disagree=%llu measured=%llu ranked=%zu",
            sv_.n(), (unsigned long long) sv_.n_tops, (unsigned long long) sv_.n_beats, (unsigned long long) sv_.n_refused, (unsigned long long) ob_.n_draws, (unsigned long long) ob_.n_refused, (unsigned long long) ob_.n_silent,
            (unsigned long long) ob_.n_hiding, (unsigned long long) ob_.n_turns, (unsigned long long) ob_.n_disagree, (unsigned long long) ob_.n_measured, c_.member && !ob_.own() ? (size_t) 0 : ob_.ranked().size());   // (v9.5z, 5c.9: a held and wanted core's own ranked set)
        return std::string(b) + vb + " " + sp_.stat() + " unheard=" + std::to_string(ob_.unheard_now()) + " unheard_out=" + std::to_string((unsigned long long) ob_.n_unheard) + " reheard=" + std::to_string((unsigned long long) ob_.n_reheard)   // round 817 (5c.15)
            + " unheard_doubt=" + std::to_string((unsigned long long) ob_.n_uh_doubt) + " unheard_ctl=" + std::to_string((unsigned long long) ob_.n_uh_ctl)
            + " rate_dropped=" + std::to_string((unsigned long long) n_rate_drop_) + " local_refused=" + std::to_string((unsigned long long) n_local_)
            + " join_refused=" + std::to_string((unsigned long long) sw_.n_join_refused) + " nb_refused=" + std::to_string((unsigned long long) sw_.n_nb_refused)   // v9.5o (5a.2)
            + (sw_.n_nb_swapped ? " nb_swapped=" + std::to_string((unsigned long long) sw_.n_nb_swapped) : std::string())   // v9.5x (5a.11): said once a high NEIGHBOR took the place of the neighbour that held the guard
            + (ob_.n_no_give ? " no_give=" + std::to_string((unsigned long long) ob_.n_no_give) : std::string())   // v9.5x (5c.8): said once a source was replaced for giving no card it listed
            + " other_block=" + std::to_string((unsigned long long) n_other_blk_)   // v9.5o (5b.2)
            + (n_key_cap_ ? " key_cap=" + std::to_string((unsigned long long) n_key_cap_) : std::string())   // v9.7w (3a.5b): said once one was refused
            + (n_run_big_ ? " run_big=" + std::to_string((unsigned long long) n_run_big_) : std::string())   // v9.5p (14.2): said once one was refused (without a template the line is v9.5o's)
            + (n_kept_dead_ ? " dead_kept=" + std::to_string((unsigned long long) n_kept_dead_) : std::string())   // v9.5t (5a.6): said once one was kept apart
            + (sw_.n_quiet ? " quiet=" + std::to_string((unsigned long long) sw_.n_quiet) : std::string())   // v9.5t (5a.7): said once a silent neighbour was dropped
            + (sw_.n_old_life ? " old_life=" + std::to_string((unsigned long long) sw_.n_old_life) : std::string())   // v9.6c (5a.14): said once an earlier life's record was ignored
            + (sw_.n_beaten ? " beaten=" + std::to_string((unsigned long long) sw_.n_beaten) : std::string())   // v9.6c (5a.15): said once a record was answered with the ALIVE that beats it
            + (sw_.n_unbeaten ? " unbeaten=" + std::to_string((unsigned long long) sw_.n_unbeaten) : std::string())   // v9.6c (5a.15 (2a)): said once such a record was left unanswered (the ALIVE held not signed after its mark)
            + (sw_.n_beaten_seen ? " beaten_seen=" + std::to_string((unsigned long long) sw_.n_beaten_seen) : std::string())   // v9.6d (5a.15 (2b)): said once a record seen 30 s or more before was answered (a part of beaten=)
            + (sw_.n_flags ? " cutflags=" + std::to_string((unsigned long long) sw_.n_flags) : std::string()) + (sw_.n_cut_raise ? " cut_raise=" + std::to_string((unsigned long long) sw_.n_cut_raise) : std::string())   // v9.6h (5a.16 (1)): said once a subject's flag voided an accuser here, once our cut was said by a raise
            + (sw_.n_floor_held ? " floor_held=" + std::to_string((unsigned long long) sw_.n_floor_held) : std::string()) + (sw_.n_same_inc ? " same_inc=" + std::to_string((unsigned long long) sw_.n_same_inc) : std::string())   // v9.6h (5a.16 (4), (5)): said once the floor held a DEAD at once, once an ALIVE of the incarnation suspected was kept SUSPECT
            + (sw_.n_ans_taught ? " ans_taught=" + std::to_string((unsigned long long) sw_.n_ans_taught) : std::string()) + (sw_.n_ans_late ? " ans_late=" + std::to_string((unsigned long long) sw_.n_ans_late) : std::string())   // v9.6h (5a.17): said once a late answer taught a target's answer time, once a probe was answered by an ACK after its PING's own timeout
            + (n_deaf_ ? " deaf=" + std::to_string((unsigned long long) n_deaf_) : std::string()) + (n_carded_ ? " carded=" + std::to_string((unsigned long long) n_carded_) : std::string())   // v9.5w (5a.10): said once a deaf minute asked outside, once a lone start sent its card to contacts
            + (n_own_drop_ ? " own_drop=" + std::to_string((unsigned long long) n_own_drop_) : std::string());   // v9.5y (5a.12): said once a neighbour was dropped for answering no ask for our own card
    }

    void contact(const std::string & k, bool reach = false, const std::string & hint_card = std::string(), const std::string & net = std::string()) {   // a key of its swarm it knows (the frame's contacts: its last swarm's members, an entry); v9.5x (5a.11): reach, the hint's flag (its door reachable: the card's field 14); v9.5y (10.8 (2)): a cache hint's card (kept to dial it as a hint only: DIR-I12) and its network (the lone fan's one a network first)
        if (k == c_.key || k.empty()) return;
        auto more = [&]() { if (reach) reach_.insert(k); if (!hint_card.empty() && known_card_.size() < 256) known_card_[k] = hint_card; if (!net.empty()) contact_net_[k] = net; };
        for (auto & x : contacts_) if (x == k) { more(); return; }
        if ((int) contacts_.size() >= c_.contacts_max) return;
        contacts_.push_back(k); more();
    }
    // v9.5x (directory-spec 5a.11, 10.1, DIR-I56): the cache's choice (the host writes them as dir.cache's hints): up to n members
    // of this swarm whose fresh member card we hold, never our own, never one held DEAD or LEFT nor dropped as silent, the
    // reachable ones (field 14) first, at most per_net a network (the link's NET, else the card's field 11 hint), each class
    // in the order of BLAKE2b("DNILE-CACHE1" | our key | the key): no key grinds a place in it without ours
    std::vector<std::string> cache_hints(size_t n, int per_net = 4) const {
        struct H { std::string ord, key, net; bool reach = false; }; std::vector<H> v;
        for (auto & kv : view_) { const Card & c = kv.second; if (kv.first == c_.key || !member_fresh(c)) continue;
            const int st = sw_.state_of(kv.first); if (st == swarm::M_DEAD || st == swarm::M_LEFT || sw_.is_quiet(kv.first, t_last_)) continue;
            H h; h.key = kv.first; h.reach = c.reach; h.net = net_of(kv.first); if (h.net.empty()) h.net = c.net; h.ord = dirmeet::b2b("DNILE-CACHE1" + kw(c_.key) + kw(kv.first), 16); v.push_back(h); }
        std::sort(v.begin(), v.end(), [](const H & a, const H & b) { if (a.reach != b.reach) return a.reach; return a.ord < b.ord; });
        std::vector<std::string> out; std::map<std::string, int> per;
        for (auto & h : v) { if (out.size() >= n) break; if (!h.net.empty() && per[h.net] >= per_net) continue; per[h.net]++; out.push_back(h.key); }
        return out;
    }
    void know(const std::string & k, const std::string & hint_card = std::string()) {   // a device it knows (a cache hint, a link partner, a paired device, an invitation's card): asked WHO first (5.1)
        if (k == c_.key || k.empty() || known_.size() >= 64) return; for (auto & x : known_) if (x == k) return;
        known_.push_back(k); if (!hint_card.empty()) known_card_[k] = hint_card;
    }
    void want(double t, uint16_t block, int sources) {   // a head: its Observer draws its sources through its entries (its search's, and the contacts it was given: 03.8)
        (void) sources; wants_.insert(block); t_last_ = t; if (!c_.member) ob_.start(t);
        search_tick(t);
    }
    void ask(double t, const std::string & to, uint16_t block, int top = 16, uint8_t salts = 1) {   // D-02: one question, one answer (03.8: OBSERVE, its first TOP; v9.5q: the salts given, so a source asked keeps serving its own; the emulator's only)
        std::string m = hdr(view::F_OBSERVE, block); m.push_back((char) top); m.push_back((char) salts); send(to, m); asked_[to] = t;
    }
    void publish(double t) {   // the emulator: its own stand-in card, a new sequence (03.2: max(last + 1, the time in microseconds))
        if (!c_.member) return;
        if (have_own_ && t - t_issued_ < c_.sp.rate_gap_s) { pub_due_ = t_issued_ + c_.sp.rate_gap_s; return; }   // 03.7: the issuer waits out its 10 s, then sends its latest state (m5)
        pub_due_ = -1;
        const uint64_t us = (uint64_t) (t * 1e6); seq_ = us > seq_ ? us : seq_ + 1;
        Card me; me.key = c_.key; me.block = c_.span > 1 && c_.run0 != 0xFFFF ? c_.run0 : c_.block; me.span = c_.span; me.seq = seq_; me.issued = t; me.life = c_.life_s; me.reach = c_.dialback ? (c_.relay_offer && db_.reachable(t)) : reachable_; me.net = c_.net; me.local = c_.h.local_card; me.room = c_.room; me.claim = c_.claim; me.obs = c_.h.day_join;   // 03.10: field 14 by the dial-back (DIR-I25)
        set_own(t, me);
    }
    void set_own(double t, const Card & me) {   // its own card (mt-node: the published card, checked; `wire` its bytes)
        t_issued_ = t; own_ = me; have_own_ = true; t_last_ = t; if (!sw_.started()) sw_.start(t);
        sp_.announce(t, me.key, me.seq, spread::K_CARD, 0, std::string()); push_heads(t, me, std::string(), 0);   // 03.7 (5b): IHAVE to the active view (a `twice` liar answers the GRAFTs with its two cards in turn)
        meet_tick(t); search_tick(t); member_join_tick(t);
    }
    void leave(double t) {   // its goodbye: a LEAVE signed by it, flooded to its active view and the heads it serves (03.6; the frame's gone card is gone)
        if (!have_own_) return; if (sw_.started()) sw_.leave(t); have_own_ = false;
    }
    void on_tick(double t) {
        t_last_ = t;
        if (have_own_ && c_.member && own_.wire.empty() && (t - t_issued_ >= c_.reissue_s || (pub_due_ >= 0 && t >= pub_due_))) publish(t);   // (the emulator's re-issue, and a change that waited out its 10 s; mt-node re-issues itself: set_own)
        if (t >= t_lapse_) { t_lapse_ = t + 1.0;   // a card past its life lapses (looked at once a second: the ticks are 0.1 s since 03.6)
            for (auto it = view_.begin(); it != view_.end();) { if (it->second.issued + it->second.life < t) { ev(t, EV_LAPSED, it->first, ""); sv_.dirty(it->first, k32(it->first)); it = view_.erase(it); } else ++it; } }
        if (c_.h.other_block && c_.member) other_block_liar(t);   // v9.5o (BK1)
        if ((c_.h.join_flood || c_.h.day_join) && !contacts_.empty() && t - t_jf_ >= 12.0) { sw_.join(t, contacts_[0]); t_jf_ = t; }   // (v9.5o: a day-join liar too, its observer card in the JOIN)   // five JOINs a minute at one contact (03.6's JOIN)
        if (!sw_.started() && (have_own_ || !c_.member)) sw_.start(t);
        if (sw_.started()) sw_.tick(t);
        quiet_tick(t);   // v9.5t (5a.7): a silent neighbour dropped
        own_ask_tick(t);   // v9.5y (5a.12): a quiet neighbour asked for our own card
        sp_.tick(t);   // 03.7: the IHAVE batches, the GRAFT timers, the anti-entropy
        if (c_.dialback) { db_.tick(t); const bool r = db_.reachable(t);   // 03.10 (13): the verdict; a change re-issues the card (field 14: DIR-I25) and moves the announce rule
            if (r != db_was_) { db_was_ = r; if (have_own_ && c_.member && own_.wire.empty()) publish(t); } }   // (the emulator's; its 10 s between issues kept: m5)
        if (c_.member) { sv_.tick(t); own_view_tick(t); if (c_.vw.two_halves) near_tick(t); } else ob_.tick(t);   // (round 986c, 5c.23 (2): its near list)   // 03.8: the TOPs and heartbeats it serves; the head's draw, sources, hiding count and measures; v9.5z (5c.9): a held and wanted block's head view from its own store
        pend_tick(t); meet_tick(t); search_tick(t); member_join_tick(t);
    }
    void on_message(const DirIn & m) {
        const std::string & b = m.bytes; if (b.empty()) return;
        struct KScope { DirNode * n; ~KScope() { if (n) n->k_cur_cls_ = 0; } } kscope{ kc4_on_ && !m.raw && m.from_key != DHT_KEY ? this : nullptr }; if (kscope.n) k_in(m.t, m.from_key, b);   // round 983 (3b.13e (B)): the counting, read only; off by default (nothing but this test)
        if (!m.raw && m.from_key != DHT_KEY) { t_heard_ = m.t; if (!c_.member) ob_.heard(m.t, m.from_key); }   // 03.9: the head's own line (no frame heard 15 s: UNKNOWN, never NOT AVAILABLE); round 922 (5c.19 B2 point 2): every datagram a head takes, heard (the Observer leaves out its slots' own)
        if (m.from_key == DHT_KEY && !m.raw) { dht_in(m.t, b); return; }
        if (m.raw) { raw_in(m.t, m.from_key, b); return; }
        if (b.size() < HDR) return;
        const uint8_t ty = (uint8_t) b[0];
        if (swarm::is_frame(ty)) {   // 03.6 (directory-spec 5a): the membership's frames, of its own block's swarm only
            if (b.compare(1, 8, sid(c_.block)) != 0) { n_drop_++; return; }
            if (!sw_.started()) sw_.start(m.t);
            t_last_ = m.t; if (c_.member) reached_note(m.t, m.from_key, ty); sw_.frame(m.t, m.from_key, ty, b.substr(HDR)); member_join_tick(m.t); return;   // (v9.8c, 5a.25 (1): who reached us)   // (v9.5o: the frame's time before the gate reads a card's freshness)
        }
        if (c_.vw.two_halves && view::is_nh_frame(ty)) {   // round 986c (directory-spec 5c.23): NEARQ, NEARA, WATCH, of its own block's swarm only
            if (b.compare(1, 8, sid(c_.block)) != 0) { n_drop_++; return; }
            t_last_ = m.t; nh_in(m.t, m.from_key, ty, b.substr(HDR)); return;
        }
        if (view::is_frame(ty)) {   // 03.8 (directory-spec 5c): a head's view, of its own block's swarm only
            if (b.compare(1, 8, sid(c_.block)) != 0) { n_drop_++; return; }
            t_last_ = m.t; view_in(m.t, m.from_key, ty, b.substr(HDR)); return;
        }
        if (spread::is_frame(ty)) {   // 03.7 (directory-spec 5b): the spread's frames, of its own block's swarm only
            if (b.compare(1, 8, sid(c_.block)) != 0) { n_drop_++; return; }
            t_last_ = m.t; sp_.frame(m.t, m.from_key, ty, b.substr(HDR)); return;
        }
        if (dialback::is_frame(ty)) {   // 03.10 (directory-spec 13): the dial-back's frames, of its own block's swarm only
            if (b.compare(1, 8, sid(c_.block)) != 0 || !c_.dialback) { n_drop_++; return; }
            t_last_ = m.t; db_.frame(m.t, m.from_key, ty, b.substr(HDR)); if (dialback_tap) dialback_tap(m.t, m.from_key, ty, b.substr(HDR));   /* round 977 (13.6b) */ return;
        }
        switch (ty) {
        case T_WHO: who_in(m.t, m.from_key, b); break;
        case T_WHO_CARD: {
            if (b.size() < HDR + 10) break; const std::string nonce = b.substr(HDR, 8);
            if (!who_nonce_.count(nonce)) { n_drop_++; break; }
            size_t at = HDR + 8; std::string cb; if (!lp_get(b, at, cb) || cb.empty()) break;
            n_who_cards_++; entry_in(m.t, cb, std::string(), std::string());
            break;
        }
        default: break;
        }
    }
    // 03.9 (directory-spec 12.1): this block's counts at a head. Claimed: the median of its sources' TOP figures; reached: the
    // holders with room of its ranked set it measured itself within ac.reach_s, their networks, those within the hop budget.
    // None reached: one fresh search (WHO, every point, the daytime regions, region 0); searched_none once it found none (DIR-I23)
    double heard() const { return t_heard_; }
    avail::Block avail_block(double t, const avail::Conf & ac) {
        avail::Block b; const std::string bl = blk_of(c_.block); b.first = (uint16_t) get_u(bl, 16, 2); b.last = (uint16_t) get_u(bl, 18, 2);
        std::vector<int> cm, cr; ob_.claims(cm, cr); b.claimed_n = (int) cm.size(); b.claimed_members = avail::median3(cm); b.claimed_room = avail::median3(cr);
        std::set<std::string> nets;
        for (auto & k : ob_.ranked()) { auto it = view_.find(k); if (it == view_.end() || !it->second.room) continue;
            const double r = ob_.rtt(k), td = ob_.measured_at(k); if (r < 0 || r >= 1e8 || t - td > ac.reach_s) continue;
            b.reached++; const std::string n = net_of(k); nets.insert(n.empty() ? it->second.net : n); if (r * 1000.0 / 2.0 <= ac.near_ms) b.nearby++; }
        b.reached_nets = (int) nets.size(); b.measured = ob_.answered();
        if (b.reached > 0) zero_since_ = -1;
        else if (zero_since_ < 0) { zero_since_ = t; force_search_ = true; search_tick(t); }
        b.searched_none = b.reached == 0 && zero_since_ >= 0 && last_none_t_ >= zero_since_;
        return b;
    }
    std::vector<DirOut> outbox() { std::vector<DirOut> o; o.swap(out_); return o; }
    std::vector<DirEvent> events() { std::vector<DirEvent> e; e.swap(evs_); return e; }

private:
    enum { S_IDLE = 0, S_ASKING = 1, S_LOOKING = 2, S_ENTERED = 3, S_BACKOFF = 4 };
    struct Pt { std::string key; int region = 0; uint32_t day = 0; };
    struct Entry { std::string key, net; Card c; double t = 0; bool tried = false; double t_tried = -1; bool v6 = false; /* round 977 (5.1e): it came by an IPv6 answer alone */ };
    struct QOut { std::string point, ip; uint8_t e_sk[32]; double t = 0; };
    struct Pend { std::string bytes, from, net, ip; double t = 0; bool entry = false; };

    NodeConf c_; dirmeet::Drbg rng_; bool reachable_ = false; double unix0_ = 0;
    std::map<std::string, Card> view_, first_; std::vector<std::string> contacts_; std::set<std::string> reach_;   // (v9.5x, 5a.11: reach_, the contacts whose hint says reachable)
    std::map<std::string, std::string> contact_net_;   // (v9.5y, 10.8 (2): a cache hint's network, the lone fan's when no session or card says one)
    bool contacts_tried() const { for (auto & k : contacts_) if (!joined_to_.count(k)) return false; return true; }   // (v9.5y, 10.8 (3): each contact JOINed once since the start)
    std::map<std::string, double> asked_; std::set<uint16_t> wants_; std::vector<DirOut> out_; std::vector<DirEvent> evs_;
    Card own_; bool have_own_ = false, joined_ = false; uint64_t seq_ = 0; double t_issued_ = 0, t_jf_ = -1e9, pub_due_ = -1;
    spread::Spread sp_; int cur_round_ = 0; bool cur_sync_ = false; uint64_t n_rate_drop_ = 0, n_local_ = 0, twice_n_ = 0;   // 03.7
    // ---- round 986c (directory-spec 5c.23): the member's near list, its measuring contacts, the dispatch of the new frames (two_halves only)
    view::Near nr_; view::MpBusy mpc_; double t_nsample_ = -1e18; uint64_t n_mp_busy_ = 0, n_nh_off_ = 0;
    void near_tick(double t) {
        if (!have_own_) return; nr_.start(t);
        if (t >= t_nsample_) { t_nsample_ = t + 10.0;   // its sample: the union over the three hour-salts of the TOP its store gives its own key (5c.9's P)
            std::vector<view::Cand> cs = cands(); cs.erase(std::remove_if(cs.begin(), cs.end(), [&](const view::Cand & x) { return x.key == c_.key; }), cs.end());
            const uint32_t hr = (uint32_t) (unix_s(t) / 3600.0); std::set<std::string> P;
            for (int s = 0; s < 3; s++) for (auto & k : view::top_of(view::top_target(kw(c_.key), hr, s), cs, c_.vw.top_n, c_.vw.top_net, c_.vw.top_young)) P.insert(k);
            nr_.sample(std::vector<std::string>(P.begin(), P.end())); }
        nr_.tick(t);
    }
    void nh_in(double t, const std::string & from, uint8_t ty, const std::string & b) {
        if (ty == view::F_NEARQ) { if (c_.member && have_own_) nr_.nearq(t, from, b); else n_nh_off_++; return; }
        if (ty == view::F_NEARA) { if (c_.member) nr_.neara(t, from, b); else ob_.frame(t, from, ty, b); return; }
        if (ty == view::F_WATCH) { if (c_.member) sv_.watch(t, from, b); else n_nh_off_++; return; }
    }
public:
    std::string nh_text() const {   // round 986c: the two halves' counts of this core (a read; mt-node's `dir status` with --dir-two-halves)
        char s[512];
        if (c_.member) snprintf(s, sizeof s, "member near=%u nearq_in=%llu neara_out=%llu busy_out=%llu nearq_out=%llu named=%llu meas=%llu drop=%llu mp_busy=%llu watch_in=%llu watch_drop=%llu",
            (unsigned) nr_.list(t_last_).size(), (unsigned long long) nr_.n_q_in, (unsigned long long) nr_.n_a_out, (unsigned long long) nr_.n_busy_out, (unsigned long long) nr_.n_q_out, (unsigned long long) nr_.n_named, (unsigned long long) nr_.n_meas, (unsigned long long) nr_.n_drop, (unsigned long long) n_mp_busy_, (unsigned long long) sv_.n_watch_in, (unsigned long long) sv_.n_watch_drop);
        else snprintf(s, sizeof s, "head walks=%llu nearq=%llu neara=%llu busy=%llu drop=%llu named=%llu over=%llu strikes=%llu b=%u kept=%u kept_out=%llu watch=%llu mp_busy_in=%llu",
            (unsigned long long) ob_.n_walks, (unsigned long long) ob_.n_nh_q, (unsigned long long) ob_.n_nh_a, (unsigned long long) ob_.n_nh_busy, (unsigned long long) ob_.n_nh_drop, (unsigned long long) ob_.n_nh_named, (unsigned long long) ob_.n_nh_over, (unsigned long long) ob_.n_nh_strikes, (unsigned) ob_.b_keys(view_cap_).size(), (unsigned) ob_.kept_keys().size(), (unsigned long long) ob_.n_kept_out, (unsigned long long) ob_.n_watch_sent, (unsigned long long) ob_.n_busy_in);
        return s;
    }
    view::Near & near_list() { return nr_; }
    std::string frame_hdr(uint8_t ty) const { return hdr(ty, c_.block); }   // round 986c: a frame's header of this core's swarm (dir-emu's HN4 injects NEARQs)
private:
    view::Serve sv_; view::Observer ob_; int view_cap_ = 32; std::map<std::string, std::string> k32_; std::map<std::string, double> sample_last_; std::map<std::string, std::pair<double, int>> mping_n_;   // 03.8
    std::string k32(const std::string & k) { auto it = k32_.find(k); if (it != k32_.end()) return it->second; if (k32_.size() > 65536) k32_.clear(); return k32_[k] = dirmeet::key32(k); }
    // v9.5z (directory-spec 5c.9, DIR-I60): a held and wanted block's head view from this member core's own store. Each second its
    // ranked set is the union over the three hour-salts of the TOP its store gives its own target (5c's rule: 16 by XOR, 2 a network,
    // 1 young key a network, a key DEAD twice in the hour last), its own card left out, and its store's counts the claim; the
    // Observer measures and ranks it as a head's. Not wanted: off (`dir drop`)
    double t_ownv_ = -1e18;
    void own_view_tick(double t) {
        if (!wants_.count(c_.block)) { if (ob_.own()) ob_.own_off(); return; }
        if (t >= t_ownv_ || !ob_.own()) { t_ownv_ = t + 1.0;
            std::vector<view::Cand> cs = cands(); cs.erase(std::remove_if(cs.begin(), cs.end(), [&](const view::Cand & x) { return x.key == c_.key; }), cs.end());
            const uint32_t hr = (uint32_t) (unix_s(t) / 3600.0); std::set<std::string> P;
            for (int s = 0; s < 3; s++) for (auto & k : view::top_of(view::top_target(kw(c_.key), hr, s), cs, c_.vw.top_n, c_.vw.top_net, c_.vw.top_young)) P.insert(k);
            size_t m = have_own_ ? 1 : 0, r = have_own_ && own_.room ? 1 : 0; for (auto & kv : view_) { m++; if (kv.second.room) r++; }   // (the counts its TOPs claim: vh.counts')
            ob_.own_ranked(t, std::vector<std::string>(P.begin(), P.end()), (int) std::min<size_t>(m, 65535), (int) std::min<size_t>(r, 65535)); }
        ob_.tick(t);
    }
    std::vector<view::Cand> cands() {   // the fresh cards with room a TOP may list (its own included; a `hide` or `fake-swarm` liar's: hostile ones only)
        std::vector<view::Cand> v; const bool liar = c_.h.hide || c_.h.fake_swarm;
        if (c_.member && have_own_ && !own_.gone && own_.room && (!liar || is_hostile(own_.key))) { view::Cand x; x.key = own_.key; x.k32 = k32(own_.key); x.net = own_.net; x.young = young_of(own_.key); v.push_back(x); }
        for (auto & kv : view_) { const Card & c = kv.second; if (!mine(c) || c.gone || !c.room || c.issued + c.life < t_last_ || (liar && !is_hostile(c.key))) continue;
            view::Cand x; x.key = kv.first; x.k32 = k32(kv.first); x.net = c.net; x.young = young_of(kv.first);
            { auto lu = last_until_.find(kv.first); x.last = lu != last_until_.end() && lu->second > t_last_; }   // 03.9: seen DEAD twice in an hour here: last for an hour
            v.push_back(x); }
        return v;
    }
    void view_in(double t, const std::string & from, uint8_t ty, const std::string & b) {   // 03.8 (directory-spec 5c)
        switch (ty) {
        case view::F_OBSERVE: if (c_.member && have_own_ && b.size() == 2) sv_.observe(t, from, (uint8_t) b[0], (uint8_t) b[1]); return;
        case view::F_UNOBSERVE: sv_.unobserve(from); return;
        case view::F_SAMPLE: {
            if (!c_.member || b.empty()) return; const size_t n = (uint8_t) b[0]; if (n < 1 || n > 4 || b.size() != 1 + 32 * n) return;
            auto l = sample_last_.find(from); if (l != sample_last_.end() && t - l->second < 1.0) return; if (sample_last_.size() > 4096) sample_last_.clear(); sample_last_[from] = t;   // one SAMPLE an asker a second
            std::vector<std::string> tg; for (size_t i = 0; i < n; i++) tg.push_back(b.substr(1 + 32 * i, 32));
            std::vector<std::pair<std::string, std::string>> st; const bool liar = c_.h.hide || c_.h.fake_swarm;
            if (have_own_ && !own_.gone && (!liar || is_hostile(own_.key))) st.push_back({ k32(own_.key), sp_.id_of(own_.key, own_.seq) });
            for (auto & kv : view_) { const Card & c = kv.second; if (!mine(c) || c.gone || c.issued + c.life < t || (liar && !is_hostile(c.key))) continue; st.push_back({ k32(kv.first), sp_.id_of(kv.first, c.seq) }); }
            send(from, hdr(view::F_SAMPLE_REPLY, c_.block) + view::sample_reply(tg, st)); return;
        }
        case view::F_MPING: {
            if (b.size() != 8) return; auto & q = mping_n_[from]; if (t - q.first >= 1.0) { q.first = t; q.second = 0; } if (++q.second > 4) return;   // 4 a key a second
            if (mping_n_.size() > 4096) mping_n_.clear(); if (c_.member) measured(t, from);
            if (c_.vw.two_halves && c_.member && mpc_.busy(t, from, c_.vw.mp_contacts, c_.vw.mp_contact_s)) { n_mp_busy_++; send(from, hdr(view::F_MPONG, c_.block) + b + std::string(1, '\1')); return; }   // round 986c (5c.23 (6), DIR-I159): busy as nonce | 1; busy 0 stays 8 bytes
            send(from, hdr(view::F_MPONG, c_.block) + b); return;   // (v9.5s, 5a.5: who measured us)
        }
        case view::F_UPDATE: if (!c_.member && b.size() >= 1) { if (!sw_.started()) sw_.start(t); sw_.frame(t, from, swarm::F_EVENTS, b); } return;   // the events of its TOPs' keys: the head's member table (a DEAD or LEAVE takes a card out)
        case view::F_TOP: {
            auto q = asked_.find(from); if (q != asked_.end() && b.size() >= 22 && ((uint8_t) b[21] > 0 || (uint8_t) b[0] == view::SALT_REFUSED)) { ev(t, EV_ANSWER, from, std::to_string(t - q->second)); asked_.erase(q); }   // D-02 (v9.5q: a full TOP or a refusal answers, never a heartbeat)
            if (!c_.member && !joined_) { joined_ = true; ev(t, EV_JOINED, from, "a TOP"); }
            if (!c_.member) ob_.frame(t, from, ty, b); return;
        }
        case view::F_SAMPLE_REPLY: case view::F_MPONG:
            if (!c_.member && !joined_ && ty == view::F_SAMPLE_REPLY) { joined_ = true; ev(t, EV_JOINED, from, "a SAMPLE"); }   // (WH1: a card's door from an entry)
            if (c_.vw.two_halves && c_.member && ty == view::F_MPONG && nr_.pong(t, from, b)) return;   // round 986c (5c.23 (2)): its near list's own measure
            if (!c_.member || (ty == view::F_MPONG && ob_.own())) ob_.frame(t, from, ty, b); return;   // (v9.5z, 5c.9: a held and wanted core's measures)
        default: return;
        }
    }
    std::map<std::string, uint64_t> gone_seen_; std::vector<Pend> pend_;
    bool member_fresh(const Card & c) const { return mine(c) && !c.gone && !c.obs && c.issued + c.life >= t_last_; }   // v9.5o (5a.2): a member's card: this block's, fresh
    // v9.5p (directory-spec 14.2, DIR-I42): a card is block b's when its block is b, or its run (span > 1) holds b and is at most R_MAX units
    bool covers(const Card & c, uint16_t b) const { if (c.span > R_MAX) return false; return c.span <= 1 ? c.block == b : (c.block <= b && (int) b < (int) c.block + (int) c.span); }
    bool mine(const Card & c) const { return covers(c, c_.block); }
    uint64_t n_run_big_ = 0;
    uint64_t n_kept_dead_ = 0;   // v9.5t (5a.6): cards of keys held DEAD or LEFT kept apart, issued before that record
    static const size_t REC_MAX = 16; uint64_t n_rec_sent_ = 0;   // v9.5t (5a.6, d2): the records a SYNC carries, at most; how many went
    // v9.5t (directory-spec 5a.7, DIR-I50): every minute, a silent neighbour is dropped (the view refills).
    // v9.5v (directory-spec 5a.9, DIR-I50 restated, DIR-I51): judged item by item. An item taken new from another sender (not
    // one a SYNC's digest asked) and announced lazily to a neighbour is answered when that neighbour names its id to us (an
    // IHAVE entry or a GOSSIP: it had it; a GRAFT: it takes it from us). Every minute, a neighbour in the view through the
    // judged span (w0 - g, t - g], whose ticket says 2 neighbours or more, that announced nothing not its own in (w0 - g, t] and
    // left at least silent_items items told it in that span unanswered, counted once a second, is dropped. (v9.5t judged it by
    // any other neighbour's announcement: one that took every item of a quiet minute from us is silent towards us by
    // Plumtree's design, and one item in the minute's last second reached one neighbour only: G.27 (c), SP6 seed 2.)
    std::map<std::string, double> relayed_t_; double t_quiet_ = -1, quiet_w0_ = 0;
    std::map<std::string, std::map<std::string, double>> heard_;   // v9.5v (5a.9): a neighbour -> the ids it named to us, when (kept 2 minutes)
    std::map<std::string, std::deque<std::pair<double, std::string>>> told_;   // v9.5v (5a.9): a neighbour -> the items told it, when (until judged)
    void heard_note(double t, const std::string & k, const std::string & id) { auto & h = heard_[k]; if (h.size() >= 4096 && !h.count(id)) return; h[id] = t; }
    void told_note(double t, const std::string & k, const std::string & id) { auto & q = told_[k]; if (q.size() >= 4096) q.pop_front(); q.push_back({ t, id }); }
    // v9.6c (directory-spec 5a.13, DIR-I50 and DIR-I51 restated): a card we send a neighbour inside a FORWARDJOIN (at a JOIN, or as a
    // walk's hop) is that neighbour's from us: it announces it to everyone but us and never GRAFTs it (it holds it), as an eager
    // child. Its id is noted as heard from that neighbour, so the IHAVE of it told to that neighbour, before or after, is answered
    // (SW4 on dir-emu v21: a contact dropped its four honest neighbours as silent on a join flood's cards)
    uint64_t n_carried_ = 0;
    void carried_note(const std::string & to, const std::string & body) {
        if (!c_.member || body.size() < 3) return; const size_t n = (size_t) get_u(body, 1, 2); if (n > body.size() - 3) return;
        std::string k; uint64_t s = 0; if (!card_kseq(body.substr(3, n), k, s) || k.empty()) return;
        heard_note(t_last_, to, sp_.id_of(k, s)); n_carried_++;
    }
    int owed(const std::string & k, double lo, double hi) const {   // v9.5v (5a.9): the items told k in (lo, hi] that it left unanswered, counted once a second
        auto q = told_.find(k); if (q == told_.end()) return 0; auto h = heard_.find(k); int n = 0; double last = -1e18;
        for (auto & e : q->second) { if (e.first <= lo || e.first > hi) continue; if (h != heard_.end() && h->second.count(e.second)) continue;
            if (e.first - last >= 1.0) { n++; last = e.first; } }
        return n + missed_owed(k, lo, hi);   // (v9.5w, 5a.10: and the cards it should have named to us)
    }
    // v9.5w (directory-spec 5a.10, DIR-I50 restated): a card taken new by a SYNC's digest, issued at least g (5 s) before we took it,
    // and at least g after a neighbour came into the view and after our last wake (or start), is one that neighbour should have
    // named to us: an honest one took it within DIR-I17's 5 s and announced it to every neighbour but its source, and its source
    // was not us (we lacked it). Left unnamed (no IHAVE, GOSSIP or GRAFT of its id from it), it counts as an item that neighbour
    // left unanswered, judged in the minute in which we took it, once a second by issue time (one lost IHAVE batch is one).
    // Evidence where 5a.9 had none: a member whose neighbours are all mute takes nothing, tells nothing, and its deaf minute's
    // ask outside brings what they kept from it (G.27 (k))
    struct Miss { double t = 0, issued = 0; std::string id; };
    std::map<std::string, std::deque<Miss>> missed_;   // a neighbour -> the cards a SYNC brought that it should have named, until judged
    double wake_t_ = -1e18;   // our last wake or start (what was issued while we slept is nobody's fault)
    void missed_note(double t, const Card & c, const std::string & from) {
        const double g = c_.sw.silent_grace_s; if (!c_.member || c.issued > t - g) return; const std::string id = sp_.id_of(c.key, c.seq);
        for (auto & k : sw_.active()) { if (k == from) continue; const double a = sw_.added_at(k); if (a < 0 || std::max(a, wake_t_) > c.issued - g) continue;
            auto & q = missed_[k]; if (q.size() >= 4096) q.pop_front(); Miss m; m.t = t; m.issued = c.issued; m.id = id; q.push_back(m); }
    }
    int missed_owed(const std::string & k, double lo, double hi) const {
        auto q = missed_.find(k); if (q == missed_.end()) return 0; auto h = heard_.find(k); std::vector<double> is;
        for (auto & m : q->second) { if (m.t <= lo || m.t > hi) continue; if (h != heard_.end() && h->second.count(m.id)) continue; is.push_back(m.issued); }
        std::sort(is.begin(), is.end()); int n = 0; double last = -1e18; for (double x : is) if (x - last >= 1.0) { n++; last = x; } return n;
    }
    // v9.5w (directory-spec 5a.10, DIR-I53): a deaf minute (nothing taken new from another sender but by a SYNC's digest) asks one
    // member outside the active view for a SYNC: one of its passive keys, else a member of its store, else a contact, drawn (the
    // anti-entropy with a random member of Demers et al. 1987: a member whose neighbours are all mute gets no digest from them)
    uint64_t n_deaf_ = 0, n_carded_ = 0; std::set<std::string> carded_;   // (carded_: the contacts sent our card since the start, 5a.10's lone fan)
    // v9.5x (directory-spec 5a.11 (5)): drawn from its passive keys, its store's members and its contacts together, never one asked
    // in the last deaf_again_s (600 s): a member among mutes whose one or two passive keys were mutes asked them every minute and
    // got nothing (SP1 at 20% mute seed 1: one member deaf from before 305 s to after 419 s, 20 cards missed)
    std::map<std::string, double> deaf_asked_;
    // v9.5y (directory-spec 5a.12, DIR-I58): every own_ask_s (10 s) a neighbour that has been in the view 10 s, relayed nothing to us in
    // the last minute (5a.7's sign), has no ask outstanding and answered none in the last own_again_s (600 s) is sent a GRAFT for our
    // own card (our key at sequence 0: 5b answers with the card of ours it holds). Every neighbour took us only with our card (5a.2's
    // gate, DIR-I38) and 5b keeps it current (DIR-I17): an honest one always answers, within its trip. Unanswered own_repeat_s (2.5 s):
    // asked once more; unanswered silent_grace_s (5 s): a miss; a relay or an answer clears the misses; own_misses (3) in a row drop
    // it as 5a.7 drops a silent one. A quiet swarm tells nothing and takes nothing, so 5a.9 and 5a.10 have no evidence: a member
    // among mutes stayed deaf until the cards flowed (SP1 at 20% mute, v18: 89 and 91 of 100)
    struct OwnAsk { double t_ask = -1, t_ans = -1e18; bool again = false; int misses = 0; };
    std::map<std::string, OwnAsk> own_ask_; double t_own_ = -1; uint64_t n_own_asks_ = 0, n_own_drop_ = 0;
    std::vector<std::pair<char, std::string>> drops_;   // (the emulator's count: 's' dropped as silent, 'o' by the asks; 4,096 at most)
    void drop_note(char why, const std::string & k) { if (drops_.size() < 4096) drops_.push_back({ why, k }); }
    std::string own_graft() const { return hdr(spread::F_GRAFT, c_.block) + sp_.id_of(c_.key, 0) + std::string(1, '\0') + std::string(1, (char) spread::K_CARD); }
    void own_answered(double t, const std::string & k) { auto it = own_ask_.find(k); if (it == own_ask_.end()) return; it->second.t_ans = t; it->second.t_ask = -1; it->second.again = false; it->second.misses = 0; }
    void own_wake() { for (auto & kv : own_ask_) { kv.second.t_ask = -1; kv.second.again = false; kv.second.misses = 0; } }
    void own_ask_tick(double t) {
        if (!c_.member || !sw_.started() || !have_own_ || c_.sw.own_ask_s <= 0) return;
        const std::vector<std::string> act = sw_.active(); const std::set<std::string> on(act.begin(), act.end());
        for (auto it = own_ask_.begin(); it != own_ask_.end();) { if (!on.count(it->first)) it = own_ask_.erase(it); else ++it; }
        std::vector<std::string> drop;
        for (auto & kv : own_ask_) { OwnAsk & a = kv.second; if (a.t_ask < 0) continue;
            auto r = relayed_t_.find(kv.first); if (r != relayed_t_.end() && r->second >= a.t_ask) { a.t_ask = -1; a.again = false; a.misses = 0; continue; }   // it relayed meanwhile: it passes things on
            if (t - a.t_ask >= c_.sw.silent_grace_s) { a.t_ask = -1; a.again = false; if (++a.misses >= c_.sw.own_misses) drop.push_back(kv.first); }
            else if (!a.again && t - a.t_ask >= c_.sw.own_repeat_s) { a.again = true; send(kv.first, own_graft()); n_own_asks_++; } }
        for (auto & k : drop) { own_ask_.erase(k); sw_.drop_quiet(t, k); n_own_drop_++; drop_note('o', k); }
        if (t_own_ < 0) t_own_ = t + c_.sw.own_ask_s; if (t < t_own_) return; t_own_ = t + c_.sw.own_ask_s;
        for (auto & k : sw_.active()) { const double ad = sw_.added_at(k); if (ad < 0 || t - ad < c_.sw.own_ask_s) continue;
            auto r = relayed_t_.find(k); if (r != relayed_t_.end() && t - r->second < c_.sw.silent_s) { auto oa = own_ask_.find(k); if (oa != own_ask_.end()) oa->second.misses = 0; continue; }
            OwnAsk & a = own_ask_[k]; if (a.t_ask >= 0 || t - a.t_ans < c_.sw.own_again_s) continue;
            a.t_ask = t; a.again = false; send(k, own_graft()); n_own_asks_++; }
    }
    void deaf_ask(double t, double w0) {
        if (sp_.took_at() > w0) return;
        const std::vector<std::string> a = sw_.active();
        for (auto it = deaf_asked_.begin(); it != deaf_asked_.end();) { if (t - it->second >= c_.sw.deaf_again_s) it = deaf_asked_.erase(it); else ++it; }
        auto out = [&](const std::string & k) { return k != c_.key && !k.empty() && std::find(a.begin(), a.end(), k) == a.end() && sw_.state_of(k) != swarm::M_DEAD && sw_.state_of(k) != swarm::M_LEFT && !deaf_asked_.count(k); };
        std::vector<std::string> cand; std::set<std::string> in;
        auto add = [&](const std::string & k) { if (out(k) && in.insert(k).second) cand.push_back(k); };
        for (auto & k : sw_.passive()) add(k); for (auto & kv : view_) if (member_fresh(kv.second)) add(kv.first); for (auto & k : contacts_) add(k);
        if (cand.empty()) return; const std::string k = cand[(size_t) rng_.below(cand.size())]; deaf_asked_[k] = t; sp_.sync_to(t, k); n_deaf_++;
    }
    // v9.5w (directory-spec 5a.10, DIR-I52): a member alone sends its card also to contacts it did not JOIN, card_fan in all with
    // the JOINed ones, each once a start: a GOSSIP of its own card (one datagram; a member that takes it new spreads it as any
    // card). Its JOINs' first session may be a mute's while its honest contacts' come later (relayed), or its contacts offline:
    // D-01 at 20% mute (G.27 (l))
    void card_fan_out(const std::vector<std::string> & joined, const std::vector<std::string> & ord) {   // (v9.5x, 5a.11: in the lone fan's order)
        if (!have_own_ || c_.sw.card_fan <= 0 || ord.empty()) return; for (auto & k : joined) carded_.insert(k);
        int n = (int) joined.size(); std::string g;
        for (size_t j = 0; j < ord.size() && n < c_.sw.card_fan; j++) { const std::string & k = ord[(ci_ + j) % ord.size()];
            if (carded_.count(k)) continue; carded_.insert(k); if (g.empty()) g = gossip_msg(own_); send(k, g); n_carded_++; n++; }
    }
    // v9.5x (directory-spec 5a.11, DIR-I54): the lone fan's order: the reachable contacts (the hint's flag, or field 14 of the card
    // we hold of that key), the first of each network first, then the other reachable ones, then the rest, each in the contacts'
    // order. A strict joiner's sessions that come up in time are its direct ones, to reachable members (11.2): its card goes to
    // several of them at once, of distinct networks (Bitcoin Core's outbound peers: listening addresses, one an address group). A
    // member with no reachable contact keeps the contacts' order
    bool contact_reach(const std::string & k) const { if (reach_.count(k)) return true; auto v = view_.find(k); if (v != view_.end()) return v->second.reach; auto s = stale_.find(k); return s != stale_.end() && s->second.reach; }
    std::vector<std::string> fan_order() const {
        std::vector<std::string> a, b, c; std::set<std::string> nets;
        for (auto & k : contacts_) { if (!contact_reach(k)) { c.push_back(k); continue; }
            std::string n = net_of(k); if (n.empty()) { auto v = view_.find(k); if (v != view_.end()) n = v->second.net; } if (n.empty()) { auto cn = contact_net_.find(k); if (cn != contact_net_.end()) n = cn->second; } if (n.empty()) n = "key " + k;
            if (nets.insert(n).second) a.push_back(k); else b.push_back(k); }
        a.insert(a.end(), b.begin(), b.end()); a.insert(a.end(), c.begin(), c.end()); return a;
    }
    void quiet_tick(double t) {
        if (!c_.member || !sw_.started()) return;
        if (t_quiet_ < 0) { t_quiet_ = t + c_.sw.silent_s; quiet_w0_ = t; return; }
        if (t < t_quiet_) return;
        const double w0 = quiet_w0_, g = c_.sw.silent_grace_s; quiet_w0_ = t; t_quiet_ = t + c_.sw.silent_s; std::vector<std::string> silent;
        for (auto & k : sw_.active()) { auto r = relayed_t_.find(k); if (r != relayed_t_.end() && r->second > w0 - g) continue;   // it relays: never judged silent
            if (sw_.added_at(k) >= 0 && sw_.added_at(k) <= w0 - g && sw_.ticket_degree(k) >= 2 && owed(k, w0 - g, t - g) >= c_.sw.silent_items) silent.push_back(k); }
        for (auto & k : silent) { sw_.drop_quiet(t, k); drop_note('s', k); }
        deaf_ask(t, w0);   // v9.5w (5a.10, DIR-I53)
        { const std::vector<std::string> act = sw_.active(); const std::set<std::string> on(act.begin(), act.end());   // (what the next minute needs: the items told after t - g; two minutes of what was heard)
          for (auto it = told_.begin(); it != told_.end();) { if (!on.count(it->first)) { it = told_.erase(it); continue; } auto & q = it->second; while (!q.empty() && q.front().first <= t - g) q.pop_front(); ++it; }
          for (auto it = missed_.begin(); it != missed_.end();) { if (!on.count(it->first)) { it = missed_.erase(it); continue; } auto & q = it->second; while (!q.empty() && q.front().t <= t - g) q.pop_front(); ++it; }   // (v9.5w)
          for (auto it = heard_.begin(); it != heard_.end();) { if (!on.count(it->first)) { it = heard_.erase(it); continue; } auto & h = it->second;
              for (auto j = h.begin(); j != h.end();) { if (t - j->second > 2 * c_.sw.silent_s) j = h.erase(j); else ++j; } ++it; } }
        for (auto it = relayed_t_.begin(); it != relayed_t_.end();) { if (t - it->second > 2 * c_.sw.silent_s) it = relayed_t_.erase(it); else ++it; }
    }
    KeyCap * kc_ = nullptr; int kc_core_ = 0; uint64_t n_key_cap_ = 0; std::map<std::string, uint64_t> kc_refused_; std::map<std::string, double> kc_said_;   // v9.7w (3a.5b)
    void key_cap_refuse(double t, const std::string & k, uint64_t seq) {   // v9.7w (3a.5b, DIR-I86): counted; its id not wanted while the host is full; the key said once an hour
        n_key_cap_++; { auto & r = kc_refused_[k]; if (seq > r) r = seq; } if (kc_refused_.size() > 4096) kc_refused_.erase(kc_refused_.begin());
        auto sd = kc_said_.find(k); if (sd != kc_said_.end() && t - sd->second < 3600) return; kc_said_[k] = t; if (kc_said_.size() > 4096) kc_said_.erase(kc_said_.begin());
        ev(t, EV_NOTE, k, "key_cap: a card of a block refused, its key holds K_MAX blocks at this host (directory-spec 3a.5b)"); }
    uint64_t n_other_blk_ = 0; std::set<std::pair<std::string, uint64_t>> other_ids_; std::deque<std::pair<std::string, uint64_t>> other_q_; double t_ob_ = -1e9;   // v9.5o (5b.2)
    void other_note(const std::string & k, uint64_t s) { if (!other_ids_.insert({ k, s }).second) return; other_q_.push_back({ k, s }); while (other_q_.size() > 4096) { other_ids_.erase(other_q_.front()); other_q_.pop_front(); } }
    void other_block_liar(double t) {   // (the emulator's `other-block` liar, BK1: a key's newer card of another block, pushed into this swarm)
        if (t - t_ob_ < 10.0) return; t_ob_ = t; int n = 0;
        for (auto & kv : view_) { if (n >= 8) break; if (!mine(kv.second)) continue; n++;
            Card x = kv.second; x.block = (uint16_t) (c_.block + 1); x.span = 1; x.seq = kv.second.seq + 1; x.issued = t; const std::string w = card_bytes(x);
            std::string m = hdr(spread::F_GOSSIP, c_.block) + sp_.id_of(x.key, x.seq); m.push_back('\1'); m.push_back((char) spread::K_CARD); put_u(m, w.size(), 2); m += w;
            for (auto & k : sw_.active()) send(k, m); for (auto & o : sv_.all()) send(o, m); }
    }
    std::map<std::string, std::deque<double>> dead_t_; std::map<std::string, double> last_until_;   // 03.9: the DEADs a key had here in the last hour; last in TOPs until
    // v9.5s (directory-spec 5a.5, DIR-I46): the keys whose MPING we answered, with its time (32 at most: the oldest out); our
    // goodbye's LEAVE goes straight to those of the last 10 minutes that are not observers getting it anyway, over a session up
    static const size_t MEASURED_MAX = 32; static constexpr double MEASURED_S = 600.0;
    std::map<std::string, double> measured_by_; uint64_t n_bye_direct_ = 0;
    void measured(double t, const std::string & k) {
        measured_by_[k] = t; if (measured_by_.size() <= MEASURED_MAX) return;
        auto old = measured_by_.begin(); for (auto it = measured_by_.begin(); it != measured_by_.end(); ++it) if (it->second < old->second) old = it;
        measured_by_.erase(old); }
    void bye_measured(double t, const std::string & e, const std::vector<std::string> & obs) {
        for (auto & kv : measured_by_) { if (t - kv.second > MEASURED_S || std::find(obs.begin(), obs.end(), kv.first) != obs.end() || !up_of || !up_of(kv.first)) continue;
            send(kv.first, hdr(view::F_UPDATE, c_.block) + std::string(1, '\1') + e); n_bye_direct_++; } }
    // v9.8c (directory-spec 5a.25 (3), DIR-I101): our own LEAVE also as an EVENTS frame to each key that reached us in the last 10
    // minutes and each passive key, not a neighbour (the flood's), an observer (5c's UPDATE) or a head that measured us in the last
    // 10 minutes (5a.5's), over a session up only (DIR-I46: a goodbye opens no session); one frame a key
    void bye_heard(double t, const std::string & e, const std::vector<std::string> & obs) {
        if (!c_.sw.bye_heard || !up_of) return; const std::vector<std::string> a = sw_.active(); std::set<std::string> done(a.begin(), a.end()); done.insert(obs.begin(), obs.end()); done.insert(c_.key);
        for (auto & kv : measured_by_) if (t - kv.second <= MEASURED_S) done.insert(kv.first);
        std::vector<std::string> to; for (auto & r : reached_) if (t - r.second <= MEASURED_S) to.push_back(r.first); for (auto & k : sw_.passive()) to.push_back(k);
        const std::string f = hdr(swarm::F_EVENTS, c_.block) + std::string(1, '\1') + e;
        for (auto & k : to) { if (k.empty() || !done.insert(k).second || !up_of(k)) continue; send(k, f); n_bye_heard_++; } }
    dialback::DialBack db_; bool db_was_ = false;   // 03.10 (directory-spec 13)
    bool reach6_ = false, meet6_only_ = false, ann4_ = true, ann6_ = false; int q6_ = 0; uint64_t n_q6_ = 0, n_p6_sent_ = 0;   // round 977 (5.1e): the IPv6 door's word; which DHTs an announce goes to; the search's Qs to IPv6
    bool force_search_ = false, fresh_ = false; double zero_since_ = -1, last_none_t_ = -1e18, t_heard_ = -1e18;   // 03.9: a fresh search when a head reaches no holder; the last search that found none; the last frame heard
    // 03.6: the membership (mt-swarm.h); the cards of members DEAD or LEFT (kept: the passive view dials them, an ALIVE brings them back)
    swarm::Swarm sw_; std::map<std::string, Card> stale_; std::map<std::string, uint64_t> dead_seq_; size_t ci_ = 0; double t_last_ = 0, t_lapse_ = 0;
    std::map<std::string, uint32_t> dead_inc_;   // round 722 (5c.14 (4), DIR-I48 amended): the incarnation of the record each card kept apart was kept for
    std::set<std::string> joined_to_;   // v9.5q (5a.3): the contacts JOINed since the start
    // v9.8c (directory-spec 5a.25, DIR-I100): the keys that reached us (rule 1: the last 16 that sent a frame of the membership,
    // a refusal excepted, the newest last, with its time); the aloneness (from the first lone fan to a neighbour taken) and the
    // keys JOINed in it; a lone fan's other keys once the contacts are spent (rule 2): the keys that reached us from 60 s before
    // the aloneness on (newest first), the passive view, the keys of fresh cards held (drawn); never DEAD, LEFT, cut, quiet, a
    // contact or ourselves, each once an aloneness
    std::vector<std::pair<std::string, double>> reached_; double alone_since_ = -1; std::set<std::string> joined_alone_; uint64_t n_lone_extra_ = 0, n_bye_heard_ = 0;
    void reached_note(double t, const std::string & k, uint8_t ty) {
        if (k.empty() || k == c_.key || ty == swarm::F_NREPLY || ty == swarm::F_DISC) return;
        for (auto it = reached_.begin(); it != reached_.end(); ++it) if (it->first == k) { reached_.erase(it); break; }
        reached_.push_back({ k, t }); if (reached_.size() > 16) reached_.erase(reached_.begin()); }
    std::vector<std::string> lone_extra(size_t n) {
        std::vector<std::string> out; std::set<std::string> in; const double t = t_last_;
        auto ok = [&](const std::string & k) { const int st = sw_.state_of(k);
            return !k.empty() && k != c_.key && !joined_alone_.count(k) && !in.count(k) && !is_contact(k) && st != swarm::M_DEAD && st != swarm::M_LEFT && !sw_.is_cut(k, t) && !sw_.is_quiet(k, t); };
        for (auto it = reached_.rbegin(); it != reached_.rend() && out.size() < n; ++it) if (it->second >= alone_since_ - 60.0 && ok(it->first)) { in.insert(it->first); out.push_back(it->first); }
        for (auto & k : sw_.passive()) { if (out.size() >= n) break; if (ok(k)) { in.insert(k); out.push_back(k); } }
        if (out.size() < n) { std::vector<std::string> f; for (auto & kv : view_) if (member_fresh(kv.second) && ok(kv.first)) f.push_back(kv.first);
            while (out.size() < n && !f.empty()) { const size_t i = (size_t) rng_.below(f.size()); in.insert(f[i]); out.push_back(f[i]); f.erase(f.begin() + (long) i); } }
        return out; }
    void member_state(double t, const std::string & k, int st) {
        if (st == swarm::M_DEAD || st == swarm::M_LEFT) {
            if (!c_.member) ob_.key_gone(t, k);   // 03.8: a source DEAD or LEFT: its slot re-drawn
            if (st == swarm::M_DEAD) {   // 03.9 (12.5, B.15's swarm side): DEAD (no LEAVE) twice in one hour: last in its TOPs for an hour
                auto & q = dead_t_[k]; while (!q.empty() && t - q.front() > 3600) q.pop_front(); q.push_back(t);
                if (q.size() >= 2) { last_until_[k] = t + 3600; sv_.dirty(k, k32(k)); }
                if (dead_t_.size() > 4096) { for (auto it = dead_t_.begin(); it != dead_t_.end();) { if (t - it->second.back() > 3600) it = dead_t_.erase(it); else ++it; } for (auto it = last_until_.begin(); it != last_until_.end();) { if (it->second <= t) it = last_until_.erase(it); else ++it; } } }
            auto it = view_.find(k); if (it == view_.end()) return; sv_.dirty(k, k32(k));
            stale_[k] = it->second; dead_seq_[k] = it->second.seq; dead_inc_[k] = sw_.inc_of(k); if (dead_inc_.size() > 4096) dead_inc_.erase(dead_inc_.begin()); view_.erase(it); ev(t, EV_CARD_GONE, k, st == swarm::M_DEAD ? "dead" : "left");
            if (stale_.size() > 4096) stale_.erase(stale_.begin());
        } else if (st == swarm::M_ALIVE) {
            if (c_.sw.alive_unknown) { auto di = dead_inc_.find(k); if (di != dead_inc_.end() && sw_.inc_of(k) <= di->second) return; if (di == dead_inc_.end() && !dead_seq_.count(k)) return; dead_inc_.erase(k); }   // round 722 (5c.14 (4)): only an ALIVE above the death it was kept apart for; round 725 (4b): and only an ALIVE that ends an apart-keeping brings a card back (a raise tells the store too; a card dropped for a TWICE is never restored by one)
            auto sl = stale_.find(k); dead_seq_.erase(k);
            if (sl != stale_.end() && !view_.count(k) && sl->second.issued + sl->second.life >= t) { if (kc_ && !kc_->may(k, run_of(sl->second))) key_cap_refuse(t, k, sl->second.seq); else { view_[k] = sl->second; ev(t, EV_CARD_NEW, k, "alive again"); sv_.dirty(k, k32(k)); } }
            if (c_.apart_whole && sl != stale_.end()) stale_.erase(sl);   // round 826 (5c.14 (4c)): the apart-keeping ended whole: a card of that sequence fetched after (the view having dropped it: a head's prune) is wanted and taken   // (v9.7w, 3a.5b: the host's count asked too)
        }
    }
    void member_join_tick(double t) {   // a holder alone: its JOIN to the next of its contacts (its last swarm's members, its entries), 5 s each
        t_last_ = t;
        if (sw_.active_n() > 0) alone_since_ = -1;   // v9.8c (5a.25 (2)): a neighbour taken ends the aloneness
        if (!c_.member || !have_own_ || !sw_.started() || sw_.joining(t) || contacts_.empty()) return;
        if (sw_.active_n() == 0) { std::vector<std::string> ks; const size_t fan = (size_t) std::max(1, c_.sw.join_fan);   // v9.5t (5a.7, DIR-I49): alone, the next three contacts at once
            if (alone_since_ < 0) { alone_since_ = t; joined_alone_.clear(); }   // v9.8c (5a.25 (2)): the aloneness starts at its first lone fan
            bool spent = c_.sw.lone_extra; for (auto & k : contacts_) if (!joined_alone_.count(k)) { spent = false; break; }
            if (spent && fan > 1) { ks = lone_extra(fan - 1); n_lone_extra_ += ks.size(); }   // v9.8c (5a.25 (2), DIR-I100): its contacts spent, at most join_fan - 1 other keys it knows
            const size_t n = std::min(contacts_.size(), fan - ks.size());   // (the contacts' cycle fills the rest: one slot at least stays a contact's)
            const std::vector<std::string> ord = fan_order();   // v9.5x (5a.11, DIR-I54): reachable contacts first, one a network first
            for (size_t i = 0; i < n; i++) ks.push_back(ord[ci_++ % ord.size()]); for (auto & k : ks) { joined_to_.insert(k); joined_alone_.insert(k); } sw_.join_many(t, ks); card_fan_out(ks, ord); return; }   // (v9.5w, 5a.10: and its card to the others)
        if ((int) sw_.active_n() >= c_.sw.active) return;   // v9.5q (5a.3, DIR-I44): a short view JOINs, 5 s apart, each contact once a start whose card it does not hold (another component, or gone)
        const std::vector<std::string> a = sw_.active();
        for (auto & k : contacts_) { if (joined_to_.count(k) || view_.count(k) || stale_.count(k) || std::find(a.begin(), a.end(), k) != a.end()) continue; joined_to_.insert(k); sw_.join(t, k); return; }
    }
    // the search (5.1)
    int st_ = S_IDLE, backoff_n_ = 0; double t_next_lookup_ = 0, t_backoff_ = 0; std::vector<Pt> pts_; size_t next_pt_ = 0, n_main_ = 0;
    std::map<std::string, double> inflight_; std::map<std::string, uint32_t> pt_day_; std::vector<Entry> entries_; std::map<std::string, std::vector<QOut>> q_out_;
    std::map<std::string, double> silent_, who_nonce_, who_last_, trial_last_, ans_last_; dirmeet::QBudget budget_;
    std::vector<std::string> known_; std::map<std::string, std::string> known_card_;
    double t_ann_ = 0, t_thin_ = 0, trial_sec_t_ = -1e9; int trial_sec_n_ = 0;
    uint64_t n_who_sent_ = 0, n_who_cards_ = 0, n_who_ans_ = 0, n_who_drop_ = 0, n_g_sent_ = 0, n_q_sent_ = 0, n_a_got_ = 0, n_a_bad_ = 0, n_q_silent_ = 0, n_q_answered_ = 0,
             n_trials_ = 0, n_trial_drop_ = 0, n_ans_drop_ = 0, n_q_unopened_ = 0, n_p_sent_ = 0, n_thin_ann_ = 0, n_failed_ = 0, n_drop_ = 0, n_raw_drop_ = 0;

    void send(const std::string & to, const std::string & b) { if (kc4_on_) k_out(to, b);   /* round 983 (3b.13e (B)): read only, off by default */ out_.push_back({ to, b, false }); }
    void send_raw(const std::string & to, const std::string & b) { out_.push_back({ to, b, true }); }
    std::map<std::string, double> held_since_;   // v9.5q (5c.3): since when a card of each key is in the store (the Observer's hiding age)
    void ev(double t, int k, const std::string & key, const std::string & text) { evs_.push_back({ t, k, key, text });
        if (k == EV_CARD_NEW) held_since_.emplace(key, t); else if (k == EV_CARD_GONE || k == EV_LAPSED) held_since_.erase(key);
        if (kc_) { if (k == EV_CARD_NEW || k == EV_CARD_UPD) { auto v = view_.find(key); if (v != view_.end()) kc_->take(kc_core_, key, run_of(v->second)); } else if (k == EV_CARD_GONE || k == EV_LAPSED) kc_->drop(kc_core_, key); } }   // v9.7w (3a.5b): the host's count follows the view   // (every entry into the store says NEW, every exit GONE or LAPSED)
    double unix_s(double t) const { return unix0_ + t; }
    bool is_contact(const std::string & k) const { for (auto & x : contacts_) if (x == k) return true; return false; }
    bool is_hostile(const std::string & k) const { return hostile_keys && hostile_keys->count(k); }
    bool shown_to_head(const Card & c) const { return !c_.h.hide || is_hostile(c.key); }
    const Card & out_version(const Card & c) const { if (c_.h.old_cards) { auto f = first_.find(c.key); if (f != first_.end()) return f->second; } return c; }
    std::string sid(uint16_t b) const { const std::string bl = blk_of(b); return dirmeet::swarm_id(bl.substr(0, 16), (uint16_t) get_u(bl, 16, 2), (uint16_t) get_u(bl, 18, 2), 0); }
    std::string hdr(uint8_t type, uint16_t b) const { return std::string(1, (char) type) + sid(b); }
    std::string gossip_msg(const Card & c, int round = 0) {   // 03.7: a card as a GOSSIP frame (the heads' push)
        const std::string w = card_bytes(c); std::string m = hdr(spread::F_GOSSIP, c_.block) + sp_.id_of(c.key, c.seq); m.push_back((char) std::min(round, 255)); m.push_back((char) spread::K_CARD); put_u(m, w.size(), 2); return m + w; }
    // 03.7: the spread's view of the store (directory-spec 5b)
    bool wants(const std::string & k, uint64_t s) const {
        if (k == c_.key) return false;
        if (other_ids_.count({ k, s })) return false;   // v9.5o (5b.2): an id known to be another block's card
        if (kc_) { auto r = kc_refused_.find(k); if (r != kc_refused_.end() && r->second >= s && !view_.count(k) && kc_->blocks(k) >= K_MAX) return false; }   // v9.7w (3a.5b): refused by the cap and the host still full: not asked again
        { auto it = view_.find(k); if (it != view_.end() && it->second.seq >= s) return false; }
        { auto it = stale_.find(k); if (it != stale_.end() && it->second.seq >= s) return false; }
        { auto g = gone_seen_.find(k); if (g != gone_seen_.end() && g->second >= s) return false; }
        return true;
    }
    std::string bytes_of(const std::string & k, uint64_t s) {
        if (k == c_.key) { if (!have_own_ || own_.gone || own_.seq < s) return std::string();
            if (c_.h.twice) { Card b = own_; b.variant = (uint8_t) (twice_n_++ % 2); return card_bytes(b); }   // (the `twice` liar: its two cards of one sequence in turn)
            return card_bytes(own_); }
        if (c_.h.mute) return std::string();
        auto it = view_.find(k); if (it == view_.end() || it->second.seq < s || it->second.issued + it->second.life < t_last_) return std::string();
        return card_bytes(out_version(it->second));
    }
    std::vector<std::pair<std::string, uint64_t>> fresh() const {
        std::vector<std::pair<std::string, uint64_t>> v; if (have_own_ && !own_.gone && mine(own_)) v.push_back({ own_.key, own_.seq });
        for (auto & kv : view_) if (mine(kv.second) && !kv.second.gone && kv.second.issued + kv.second.life >= t_last_) v.push_back({ kv.first, kv.second.seq });
        return v;
    }
    void push_heads(double t, const Card & c, const std::string & from, int round) {   // 03.8 (5c): a newer card to the observers whose TOPs hold its key
        (void) t; if (!c_.member || (c_.h.mute && c.key != c_.key) || !shown_to_head(c)) return;
        for (auto & o : sv_.observers_of(c.key)) if (o != from) send(o, gossip_msg(c.key == c_.key ? c : out_version(c), round));
    }
    std::string key_of(const std::string & bl, int region, uint32_t day, int i) const { return dirmeet::meet_key(bl.substr(0, 16), (uint16_t) get_u(bl, 16, 2), (uint16_t) get_u(bl, 18, 2), (uint16_t) region, day, (uint8_t) i); }
    int card_in(double t, const std::string & bytes, const std::string & from) {   // a frame's card: checked by the host first (DIR-I12); 1 new, 2 held or not taken, 0 its proof waits, -1 refused
        Card c; const int r = card_check(bytes, t, c);
        if (r == 0) { if (pend_.size() < 256) { Pend p; p.bytes = bytes; p.from = from; p.t = t; pend_.push_back(p); } return 0; }
        if (r < 0) return -1;
        return take(t, c, from);
    }
    void pend_tick(double t) {   // the cards whose proof waited its turn (mt-node's one Argon2id worker): again, 60 s at most
        if (pend_.empty()) return; std::vector<Pend> p; p.swap(pend_);
        for (auto & x : p) { if (t - x.t > 60) continue; Card c; const int r = card_check(x.bytes, t, c);
            if (r == 0) pend_.push_back(x); else if (r > 0) { if (x.entry) entry_take(t, c, x.net, x.ip); else take(t, c, x.from); } else if (x.entry && !x.ip.empty()) silent_[x.ip] = t + dirmeet::SILENT_S; }
    }
    void twice_effect(double t, const std::string & e) {   // 03.3 (3a.4): a TWICE kept or seen: the key's card of that sequence (or older) out of the store, that sequence never taken again
        std::string a, b, k; uint64_t s = 0; if (!spread::twice_split(e, a, b) || !card_kseq(a, k, s)) return;
        uint64_t & g = gone_seen_[k]; if (s > g) g = s;
        auto it = view_.find(k); if (it != view_.end() && it->second.seq <= s) { view_.erase(it); sv_.dirty(k, k32(k)); ev(t, EV_CARD_GONE, k, "twice"); }
        ev(t, EV_TWICE, k, "kept");
    }
    int take(double t, const Card & c, const std::string & from) {   // a card heard: newer by sequence, or not taken (1 taken and announced, 2 not, -1 refused)
        if (c.key == c_.key) { if (!from.empty()) own_answered(t, from); return 2; }   // (v9.5y, 5a.12: a checked card of our key from a neighbour answers our ask)
        if (c.local) { n_local_++; return -1; }   // 03.7: a hand-over card (field 11 loopback, M5): never stored, never passed on (CARD-I2)
        if (c.gone) return -1;                     // (the frame's goodbye card: gone since 03.6's LEAVE)
        if (c.span > R_MAX) { n_run_big_++; other_note(c.key, c.seq); return -1; }   // v9.5p (directory-spec 14.2, DIR-I42): a run over R_MAX holding this unit: refused, never stored or passed on
        if (!mine(c)) { n_other_blk_++; other_note(c.key, c.seq); return -1; }   // v9.5o (directory-spec 5b.2, DIR-I39): another block's card is not this store's: it never replaces, announces or serves as this block's card of the key
        auto it = view_.find(c.key);
        if (it != view_.end() && it->second.seq == c.seq && (it->second.variant != c.variant || (!c.wire.empty() && !it->second.wire.empty() && c.wire != it->second.wire))) {   // 03.3 (3a.4): two cards of one key, one block, one sequence
            ev(t, EV_TWICE, c.key, "seen"); const std::string e = twice_make(card_bytes(it->second), card_bytes(c));
            if (!e.empty() && !sp_.offer(t, spread::K_TWICE, e)) twice_effect(t, e);   // kept and spread (its effect through item_new); not taken: its effect here anyway
            return 2; }
        if (it != view_.end() && it->second.seq >= c.seq) return 2;
        { auto g = gone_seen_.find(c.key); if (g != gone_seen_.end() && g->second >= c.seq) return 2; }
        if (c.issued + c.life < t) return 2;   // lapsed already
        if (it != view_.end() && !rate_take(c.issued, it->second.issued, c.ways, it->second.ways, cur_sync_, c_.sp.rate_gap_s)) { n_rate_drop_++; return 2; }   // 03.7 (03.3's S-04): one card a key a block in 10 s, by issue time; SYNC's outside it; v9.6a (10.9 (1)): and a card that adds field 11 or 17 the held one lacked
        { const int mst = sw_.state_of(c.key);   // v9.5t (directory-spec 5a.6, d1, DIR-I48): a card of a key held DEAD or LEFT, issued at or before that record, kept apart even when no card of it was held then (a SYNC from a node that missed the death, a late GOSSIP); its sequence marked, so it stays apart once the record is forgotten
          if ((mst == swarm::M_DEAD || mst == swarm::M_LEFT) && c.issued <= sw_.state_ev_t(c.key)) {
              auto sl = stale_.find(c.key); if (sl == stale_.end() || sl->second.seq < c.seq) stale_[c.key] = c;
              { auto & d0 = dead_seq_[c.key]; if (c.seq > d0) d0 = c.seq; } { auto & i0 = dead_inc_[c.key]; i0 = std::max(i0, sw_.inc_of(c.key)); } n_kept_dead_++;   // (round 722: and the record's incarnation)
              if (stale_.size() > 4096) stale_.erase(stale_.begin()); if (dead_seq_.size() > 4096) dead_seq_.erase(dead_seq_.begin());
              return 2; } }
        { auto ds = dead_seq_.find(c.key); if (ds != dead_seq_.end()) { if (c.seq <= ds->second) { stale_[c.key] = c; return 2; }   // 03.6: a card of a member DEAD or LEFT, not newer than the one it had then: kept stale (its passive entry), not in the view
            dead_seq_.erase(ds); stale_.erase(c.key); dead_inc_.erase(c.key); } }
        if (kc_ && it == view_.end() && !kc_->may(c.key, run_of(c))) { key_cap_refuse(t, c.key, c.seq); return 3; }   // v9.7w (directory-spec 3a.5b, DIR-I85, DIR-I86): a fresh key's card of a run its key does not hold here, K_MAX held: never stored, announced, passed on or served (3: nobody's fault)
        sw_.revive(t, c.key, c.issued);   // v9.5r (5a.4): a newer one, issued after its DEAD or LEFT: its state ALIVE again (its own signed word); v9.5t (5a.6): also when no card of it was held then
        if (c_.h.old_cards && !first_.count(c.key)) first_[c.key] = c;   // (only an old-cards liar keeps the first version)
        const bool fresh = it == view_.end(); view_[c.key] = c; ev(t, fresh ? EV_CARD_NEW : EV_CARD_UPD, c.key, fresh ? std::string() : std::to_string((unsigned long long) c.seq));
        sv_.dirty(c.key, k32(c.key));   // 03.8: the TOPs it serves may move
        if (cur_sync_) missed_note(t, c, from);   // v9.5w (5a.10): a card a SYNC brought: the neighbours that should have named it
        sp_.announce(t, c.key, c.seq, spread::K_CARD, cur_round_ + 1, from, fresh); push_heads(t, c, from, cur_round_ + 1);   // 03.7: IHAVE to the active view, GOSSIP to the heads that asked (v9.5x, 5a.11 (4): a key new to the store is news, pushed at once to the two that relayed to us the latest)
        return 1;
    }

    // ---- the search (directory-spec 5.1): ASKING (the WHOs) -> LOOKING (the points, one a second) -> ENTERED -> IDLE; BACKOFF on none
    bool search_need() const {   // a member alone (no neighbour, no passive key, no contact), or a head with no source
        if (c_.member) return have_own_ && sw_.active_n() == 0 && sw_.passive_n() == 0 && (contacts_.empty() || contacts_tried()) && !sw_.joining(t_last_);   // (v9.5y, 10.8 (3): or each contact JOINed once, its JOIN's wait over: a spent cache searches)
        return (!joined_ && contacts_.empty() && !wants_.empty()) || (force_search_ && !wants_.empty());   // 03.9: or a fresh search (none reached)
    }
    std::vector<Pt> point_order(double t) {
        const double u = unix_s(t); const uint32_t day = (uint32_t) (u / 86400.0); const std::string bl = blk_of(c_.block);
        auto pts_of = [&](int region, uint32_t d) { std::vector<Pt> v; for (int i = 1; i <= dirmeet::POINTS; i++) { Pt p; p.key = key_of(bl, region, d, i); p.region = region; p.day = d; v.push_back(p); } rng_.shuffle(v); return v; };
        std::vector<Pt> out; const std::vector<Pt> own = pts_of(c_.region, day), zero = pts_of(0, day);
        for (int i = 0; i < dirmeet::POINTS; i++) { out.push_back(own[(size_t) i]); if (c_.region != 0) out.push_back(zero[(size_t) i]); }
        if (std::fmod(u, 86400.0) < 600 && day > 0) {   // within 10 minutes after 00:00 UTC: the day before's too
            const std::vector<Pt> o2 = pts_of(c_.region, day - 1), z2 = pts_of(0, day - 1);
            for (int i = 0; i < dirmeet::POINTS; i++) { out.push_back(o2[(size_t) i]); if (c_.region != 0) out.push_back(z2[(size_t) i]); }
        }
        n_main_ = out.size();
        for (int r : dirmeet::daytime_regions(c_.region, u, 8)) { const std::vector<Pt> v = pts_of(r, day); out.push_back(v[0]); out.push_back(v[1]); }   // the daytime regions: two points each
        return out;
    }
    void search_start(double t) {
        fresh_ = force_search_; force_search_ = false;   // 03.9 (v9.5r, 12.10: a fresh search runs every point and says when it found none, joined or not)
        st_ = known_.empty() ? S_LOOKING : S_ASKING; budget_.reset(); entries_.clear(); inflight_.clear(); who_nonce_.clear(); q6_ = 0;   // (round 977: the IPv6 half of the budget)
        for (auto & kv : q_out_) for (auto & q : kv.second) crypto_wipe(q.e_sk, 32); q_out_.clear();
        pts_ = point_order(t); next_pt_ = 0; pt_day_.clear(); for (auto & p : pts_) pt_day_[p.key] = p.day;
        t_next_lookup_ = st_ == S_ASKING ? t + 2.0 : t;   // the DHT 2 s after the WHOs (at once when it knows no device)
        for (size_t i = 0; i < known_.size() && i < 8; i++) {
            std::string nonce = rng_.bytes(8); who_nonce_[nonce] = t;
            send(known_[i], hdr(T_WHO, c_.block) + blk_of(c_.block) + nonce); n_who_sent_++;
        }
    }
    int entry_nets() const { std::set<std::string> s; for (auto & e : entries_) s.insert(e.net); return (int) s.size(); }
    void search_tick(double t) {
        if (st_ == S_IDLE) { if (!search_need()) return; search_start(t); }
        if (st_ == S_BACKOFF) { if (t < t_backoff_) return; if (joined_) { st_ = S_IDLE; return; } search_start(t); }
        for (auto it = q_out_.begin(); it != q_out_.end();) {   // an address that sent no card in 2 s: not asked again for 10 minutes
            auto & v = it->second;
            for (auto q = v.begin(); q != v.end();) { if (t - q->t > dirmeet::Q_WAIT_S) { silent_[q->ip] = t + dirmeet::SILENT_S; crypto_wipe(q->e_sk, 32); q = v.erase(q); n_q_silent_++; } else ++q; }
            if (v.empty()) it = q_out_.erase(it); else ++it;
        }
        for (auto it = inflight_.begin(); it != inflight_.end();) { if (t - it->second > 30) it = inflight_.erase(it); else ++it; }
        if (silent_.size() > 4096) for (auto it = silent_.begin(); it != silent_.end();) { if (it->second <= t) it = silent_.erase(it); else ++it; }
        join_step(t);
        const bool two = entries_.size() >= 2 && entry_nets() >= 2
            && dirmeet::stop6_ok(c_.meet6 && !meet6_only_, entries6(), (int) entries_.size(), next_pt_ >= n_main_ && inflight_.empty());   // round 977 (5.1e, DIR-I120): never on IPv6 entries alone while the IPv4 DHT answers
        if (st_ == S_ASKING || st_ == S_LOOKING) {
            if (two || (!fresh_ && joined_ && next_pt_ >= n_main_ && inflight_.empty())) { st_ = S_ENTERED; return; }   // (v9.5r: a fresh search does not stop at the main points because it joined before)
            if (st_ == S_ASKING && t >= t_next_lookup_) st_ = S_LOOKING;
            if (st_ == S_LOOKING) {
                if (next_pt_ < pts_.size() && (int) inflight_.size() < dirmeet::INFLIGHT_MAX && t >= t_next_lookup_) {
                    std::string m = "G"; m += pts_[next_pt_].key; send(DHT_KEY, m); inflight_[pts_[next_pt_].key] = t; next_pt_++; n_g_sent_++; t_next_lookup_ = t + dirmeet::LOOKUP_GAP_S;
                }
                if (next_pt_ >= pts_.size() && inflight_.empty() && q_out_.empty()) {
                    if (entries_.empty()) { st_ = S_BACKOFF; t_backoff_ = t + std::min(120.0, 30.0 * (double) (1 << std::min(backoff_n_, 2))); backoff_n_++; n_failed_++; last_none_t_ = t; }   // 03.9: a search that found none (DIR-I23)
                    else st_ = S_ENTERED;
                }
            }
        }
        if (st_ == S_ENTERED && joined_) { st_ = S_IDLE; backoff_n_ = 0; }
    }
    void join_step(double t) {   // a holder JOINs its first entry at once (speed first), the next one when it is silent 5 s; a head subscribes through up to `sources` entries
        if (entries_.empty()) return;
        if (!c_.member) {   // 03.8: a head's entries feed its Observer's draw (its hooks read them); no answer 5 s after the last one came: the search again
            for (auto & e : entries_) if (!e.tried) { e.tried = true; e.t_tried = t; }
            if (!wants_.empty() && !ob_.on()) ob_.start(t);
            if (!joined_ && st_ == S_ENTERED) { bool waiting = false; for (auto & e : entries_) if (t - e.t_tried < 5.0) waiting = true; if (!waiting) { st_ = S_BACKOFF; t_backoff_ = t + 30; } }
            return;
        }
        if (joined_) return;
        for (auto & e : entries_) if (e.tried && t - e.t_tried < 5.0) return;   // waiting for that one's answer
        for (auto & e : entries_) if (!e.tried) { e.tried = true; e.t_tried = t; contact(e.key, e.c.reach); member_join_tick(t); return; }   // 03.6: its JOIN (with its card) from member_join_tick (v9.5x, 5a.11: its card's field 14 as the contact's flag)
        if (st_ == S_ENTERED) { st_ = S_BACKOFF; t_backoff_ = t + 30; }   // every entry silent: the search again
    }
    void dht_in(double t, const std::string & b) {   // 'g' point (20) | n (u16) | n x (length (u8) | address)
        if (b.size() < 23 || (b[0] != 'g' && !(c_.meet6 && b[0] == 'h'))) return;   // round 977 (5.1e): 'h', the IPv6 DHT's answer
        const std::string point = b.substr(1, 20); if (b[0] == 'g') inflight_.erase(point); auto pd = pt_day_.find(point); if (pd == pt_day_.end()) return;
        const size_t n = (size_t) get_u(b, 21, 2); size_t at = 23; std::vector<std::string> addrs;
        for (size_t i = 0; i < n && at < b.size(); i++) { const size_t l = (uint8_t) b[at]; if (at + 1 + l > b.size()) break; addrs.push_back(b.substr(at + 1, l)); at += 1 + l; }
        if (st_ != S_ASKING && st_ != S_LOOKING) return;
        rng_.shuffle(addrs);   // the Q budget in a random order (C1 a)
        for (auto & a : addrs) {
            std::string ip, net; if (!addr_info(a, ip, net) || ip == c_.key) continue;
            auto s = silent_.find(ip); if (s != silent_.end() && s->second > t) continue;
            const bool a6 = c_.meet6 && dirmeet::net_is6(net); if (a6 && !dirmeet::q6_room(meet6_only_, q6_)) continue;   // round 977 (5.1e, DIR-I120): at most 32 of the 64 to IPv6
            if (!budget_.take(ip, net)) continue;
            if (a6) { q6_++; n_q6_++; }
            QOut q; uint8_t E[32]; dirmeet::one_time(rng_, q.e_sk, E); q.point = point; q.ip = ip; q.t = t;
            const std::string bl = blk_of(c_.block);
            const std::string body = dirmeet::q_body(bl.substr(0, 16), (uint16_t) get_u(bl, 16, 2), (uint16_t) get_u(bl, 18, 2), pd->second);
            send_raw(a, dirmeet::q_make(q.e_sk, point, body, rng_.bytes(dirmeet::Q_SIZE - 72))); q_out_[a].push_back(q); n_q_sent_++;
        }
    }
    void raw_in(double t, const std::string & addr, const std::string & b) {
        if (b.size() == dirmeet::Q_SIZE) { q_answer(t, addr, b); return; }
        if (b.size() == dialback::B_SIZE && b.compare(0, 5, "MTD3B") == 0) { if (c_.dialback) db_.b_in(t, b.substr(5), addr_stranger(addr)); return; }   // 03.10: a dial-back's 'B'
        auto it = q_out_.find(addr); if (it == q_out_.end()) { n_raw_drop_++; return; }   // an answer only from an address with a Q of ours outstanding
        std::string card; bool opened = false; const std::string ip = it->second.front().ip;
        for (auto & q : it->second) if (dirmeet::a_open(b, q.e_sk, q.point, card)) { opened = true; break; }
        for (auto & q : it->second) crypto_wipe(q.e_sk, 32); q_out_.erase(it);
        if (!opened) { silent_[ip] = t + dirmeet::SILENT_S; n_a_bad_++; return; }
        n_a_got_++; std::string ip2, net; addr_info(addr, ip2, net);   // the entry's network: the address that answered (5.1)
        entry_in(t, card, net, ip);
    }
    void entry_in(double t, const std::string & bytes, const std::string & net, const std::string & ip) {
        Card c; const int r = card_check(bytes, t, c);
        if (r == 0) { if (pend_.size() < 256) { Pend p; p.bytes = bytes; p.net = net; p.ip = ip; p.t = t; p.entry = true; pend_.push_back(p); } return; }
        if (r < 0) { if (!ip.empty()) silent_[ip] = t + dirmeet::SILENT_S; return; }
        entry_take(t, c, net, ip);
    }
    void entry_take(double t, const Card & c, const std::string & net0, const std::string & ip) {   // an entry: a checked card of the block, never a source (C1 b)
        if (!mine(c) || c.gone || c.issued + c.life < t) { if (!ip.empty()) silent_[ip] = t + dirmeet::SILENT_S; return; }   // another block, or old: the address silent 10 minutes
        if (c.key == c_.key) return;
        const std::string net = net0.empty() ? c.net : net0;
        const bool e6 = c_.meet6 && !ip.empty() && dirmeet::net_is6(net0);   // round 977 (5.1e): the entry came by an IPv6 answer
        for (auto & e : entries_) if (e.key == c.key) { if (c.seq > e.c.seq) e.c = c; if (!e6) e.v6 = false; return; }   // (found by the other family or by WHO as well: no longer "by IPv6 alone")
        if (entries_.size() >= 8) return;
        if (e6 && entries6() >= dirmeet::ENT6_MAX) return;   // round 977 (DIR-I120): at most 4 of the 8 by IPv6
        int same = 0; for (auto & e : entries_) if (e.net == net) same++; if (same >= 2) return;   // at most 2 a network
        Entry e; e.key = c.key; e.net = net; e.c = c; e.t = t; e.v6 = e6; entries_.push_back(e); ev(t, EV_ENTRY, c.key, net);
        if (c_.member && !ip.empty() && entries_.size() < 2 && (st_ == S_ASKING || st_ == S_LOOKING)) {   // v9.5q (5.1c): a lone entry a Q gave is asked WHO at once (its session is the JOIN's): up to 4 more
            std::string nonce = rng_.bytes(8); who_nonce_[nonce] = t; send(c.key, hdr(T_WHO, c_.block) + blk_of(c_.block) + nonce); n_who_sent_++; }
        if (!c_.member) take(t, c, std::string());   // 03.8: a head holds its entries' checked cards (a known device's is the cache's source: 5c)
        join_step(t); search_tick(t);
    }
    // ---- the holder's side: its announces, its answers to Qs and WHOs (5.1)
    int reach_count(uint16_t b, double t) const { int n = 0; for (auto & kv : view_) if (covers(kv.second, b) && kv.second.reach && !kv.second.gone && kv.second.issued + kv.second.life >= t) n++; return n; }
    int cards_of(uint16_t b) const { int n = 0; for (auto & kv : view_) if (covers(kv.second, b) && !kv.second.gone) n++; return n; }
    void announce_block(uint16_t b, uint32_t day, int R, bool sample) {
        const std::string bl = blk_of(b); std::vector<int> regions = { c_.region }; if (c_.region != 0) regions.push_back(0);   // its region's 8 and region 0's 8
        for (int region : regions) for (int i = 1; i <= dirmeet::POINTS; i++) {
            const std::string p = key_of(bl, region, day, i); if (sample && !dirmeet::sampled(dirmeet::key32(c_.key), p, R)) continue;
            if (ann4_) { std::string m = "P"; m += p; send(DHT_KEY, m); n_p_sent_++; }
            if (ann6_) { std::string m6 = "A"; m6 += p; send(DHT_KEY, m6); n_p6_sent_++; }   // round 977 (5.1e, DIR-I118): the same point on the IPv6 DHT
        }
    }
    void meet_tick(double t) {   // only a holder whose door is reachable announces (M1): 8d's PROVED, or 03.10's last dial-back
        if (c_.no_announce) return;   // round 974 (13.8, DQ-I3): v9.8w and v9.8x held a quiet member back by `reachable_` alone, and its dial-back's verdict still announced it
        const bool r4 = reachable_ || (c_.dialback && db_.reachable(t)), r6 = c_.meet6 && reach6_;   // round 977 (5.1e): each family by its own door's proof; without meet6 r6 is false and every line below is as it was
        if (!r4 && !r6) return;
        ann4_ = r4; ann6_ = r6;
        const double u = unix_s(t); const uint32_t day = (uint32_t) (u / 86400.0); const bool late = std::fmod(u, 86400.0) >= 86400.0 - 600.0;   // from 23:50 UTC also the next day's
        if (c_.member && have_own_ && t >= t_ann_) {
            t_ann_ = t + dirmeet::ANNOUNCE_S; const int R = 1 + reach_count(c_.block, t);
            announce_block(c_.block, day, R, true); if (late) announce_block(c_.block, day + 1, R, true);
        }
        if (c_.thin_helper && r4 && t >= t_thin_) {   // a thin swarm's points (all 16, not sampled), while it observes cards of it (v9.5q, 5.1c: the helper is the block's observer core: its own block)
            bool any = false; ann6_ = false;   // (round 977: the helper's announces stay on IPv4: 5.1d's named line)
            for (uint16_t b : wants_) if ((b != c_.block || !c_.member) && reach_count(b, t) < dirmeet::THIN_R && cards_of(b) > 0) { announce_block(b, day, 0, false); if (late) announce_block(b, day + 1, 0, false); n_thin_ann_++; any = true; }
            if (any) t_thin_ = t + dirmeet::ANNOUNCE_S;
        }
    }
    void answer_points(double t, std::vector<std::pair<uint16_t, Pt>> & out) {   // the points it can be found at: its block's, and the thin swarms' it helps (16 a block, the other day's near midnight)
        const double u = unix_s(t); const uint32_t day = (uint32_t) (u / 86400.0); const double tod = std::fmod(u, 86400.0);
        std::vector<uint32_t> days = { day }; if (tod < 600 && day > 0) days.push_back(day - 1); if (tod >= 86400.0 - 600.0) days.push_back(day + 1);
        std::vector<uint16_t> blocks; if (c_.member && have_own_) blocks.push_back(c_.block);
        if (c_.thin_helper && reachable_) for (uint16_t b : wants_) if ((b != c_.block || !c_.member) && reach_count(b, t) < dirmeet::THIN_R) blocks.push_back(b);   // (v9.5q, 5.1c: the helper is its block's observer core)
        for (uint16_t b : blocks) { const std::string bl = blk_of(b);
            std::vector<int> regions = { c_.region }; if (c_.region != 0) regions.push_back(0);
            for (uint32_t d : days) for (int region : regions) for (int i = 1; i <= dirmeet::POINTS; i++) { Pt p; p.key = key_of(bl, region, d, i); p.region = region; p.day = d; out.push_back({ b, p }); } }
    }
    std::string thin_card(uint16_t b, const std::string & q) const {   // one card of the view it observes: the key nearest by XOR to the Q's E
        const std::string e = q.substr(0, 32); const Card * best = nullptr; std::string bk;
        for (auto & kv : view_) { const Card & c = kv.second; if (!covers(c, b) || c.gone) continue; const std::string k = dirmeet::key32(c.key); if (!best || dirmeet::xor_closer(e, k, bk)) { best = &c; bk = k; } }
        return best ? card_bytes(*best) : std::string();
    }
    void q_answer(double t, const std::string & addr, const std::string & q) {   // a 1,200-byte packet: tried as a Q (one trial a second an address, 50 a second in all)
        auto lt = trial_last_.find(addr); if (lt != trial_last_.end() && t - lt->second < 1.0) { n_trial_drop_++; return; }
        if (t - trial_sec_t_ >= 1.0) { trial_sec_t_ = t; trial_sec_n_ = 0; }
        if (++trial_sec_n_ > 50) { n_trial_drop_++; return; }
        if (trial_last_.size() > 4096) trial_last_.clear(); trial_last_[addr] = t; n_trials_++;
        std::vector<std::pair<uint16_t, Pt>> cands; answer_points(t, cands);
        for (auto & cp : cands) {
            std::string body; if (!dirmeet::q_open(q, cp.second.key, body)) continue;   // the trial opens first: no X25519 before (DIR-I13)
            const std::string bl = blk_of(cp.first);
            if (body != dirmeet::q_body(bl.substr(0, 16), (uint16_t) get_u(bl, 16, 2), (uint16_t) get_u(bl, 18, 2), cp.second.day)) continue;
            auto al = ans_last_.find(addr); if (al != ans_last_.end() && t - al->second < 1.0) { n_ans_drop_++; return; }   // one answer a second to one address
            const std::string card = cp.first == c_.block && c_.member && have_own_ ? card_bytes(own_) : thin_card(cp.first, q);
            if (card.empty() || card.size() > dirmeet::CARD_PUB_MAX) return;
            uint8_t h_sk[32], H[32]; dirmeet::one_time(rng_, h_sk, H);
            const std::string a = dirmeet::a_make(h_sk, (const uint8_t *) q.data(), cp.second.key, card); crypto_wipe(h_sk, 32);
            if (a.empty() || a.size() > q.size()) return;   // DIR-I13: never more bytes than the Q
            if (ans_last_.size() > 4096) ans_last_.clear(); ans_last_[addr] = t; send_raw(addr, a); n_q_answered_++; return;
        }
        n_q_unopened_++;
    }
    void who_in(double t, const std::string & from, const std::string & b) {   // WHO: the asker's own card first, then the nearest fresh cards, 2 a network, 4 at most
        if (b.size() != HDR + 28) return;
        auto w = who_last_.find(from); if (w != who_last_.end() && t - w->second < 1.0) { n_who_drop_++; return; }
        if (who_last_.size() > 4096) who_last_.clear(); who_last_[from] = t; n_who_ans_++;
        const std::string nonce = b.substr(HDR + 20, 8); std::vector<const Card *> out;
        if (b.compare(HDR, 20, blk_of(c_.block)) == 0) {
            if (c_.member && have_own_ && !own_.gone && (!c_.h.fake_swarm || is_hostile(own_.key))) out.push_back(&own_);
            const std::string tg = dirmeet::who_target(dirmeet::key32(from), (uint32_t) (unix_s(t) / 3600.0));
            std::vector<std::pair<std::string, const Card *>> cs;
            for (auto & kv : view_) { const Card & c = kv.second; if (!mine(c) || c.gone || c.issued + c.life < t || (c_.h.fake_swarm && !is_hostile(c.key))) continue; cs.push_back({ dirmeet::key32(c.key), &c }); }
            std::sort(cs.begin(), cs.end(), [&](const std::pair<std::string, const Card *> & x, const std::pair<std::string, const Card *> & y) { return dirmeet::xor_closer(tg, x.first, y.first); });
            std::map<std::string, int> per; if (!out.empty()) per[own_.net]++;
            for (auto & x : cs) { if (out.size() >= 4) break; if (per[x.second->net] >= 2) continue; per[x.second->net]++; out.push_back(x.second); }
        }
        if (out.empty()) { std::string m = hdr(T_WHO_CARD, c_.block) + nonce; put_u(m, 0, 2); send(from, m); return; }
        for (auto * c : out) send(from, hdr(T_WHO_CARD, c_.block) + nonce + lp(card_bytes(*c)));
    }
    // ---- round 983 (directory-spec 3b.13e (B); mt-node v9.8zd behind --pay-kinds; BUILT, NOT RUN but the self checks): THE
    // COUNTING ONLY of directory work (the ledger's kind 4). OFF unless the host turns it on (set_kcount); then every frame of
    // this swarm that leaves through send() and every one on_message() takes is looked at once, and nothing of a frame, a
    // timer, a draw or the outbox changes (KC4-I1). An ASK is a WHO, a SAMPLE, an OBSERVE, a SYNC_HASH or a GRAFT; its ANSWER a
    // WHO_CARD, a SAMPLE_REPLY, a TOP or an UPDATE, a SYNC, a GOSSIP. The answerer: an answer sent to a key inside the call that
    // took that key's ask of its class is ASKED (the body makes those four answers there); a TOP or an UPDATE to a key whose
    // OBSERVE came and whose UNOBSERVE did not; anything else of an answer's type is PUSHED. The asker: a WHO_CARD with a nonce it
    // sent that key; one SAMPLE_REPLY a SAMPLE; a TOP or an UPDATE from a key it OBSERVEs; a SYNC within the spread's own
    // sync_ask_s of its SYNC_HASH; a GOSSIP whose id it GRAFTed from that key. The amount is the frame's bytes as the core holds
    // them (type, swarm id, body). The swarm's own frames, MPING and MPONG and the dial-back are not counted (membership and
    // measures are each member's own). Named: the marks are bounded and forgotten WHOLE when full (the house's way: who_last_),
    // a neighbour's sums are kept for KSUM_MAX keys (the one heard longest ago leaves); no signed count is made here
public:
    struct KSum { uint64_t ask_in = 0, ans_out = 0, ans_out_n = 0, push_out = 0, ask_out = 0, ans_in = 0, ans_in_n = 0, push_in = 0; double t = 0; };
    static const size_t KSUM_MAX = 256;
    void set_kcount(bool on) { kc4_on_ = on; if (!on) { ksum_.clear(); k_obs_in_.clear(); k_obs_out_.clear(); k_nonce_.clear(); k_samp_.clear(); k_sync_.clear(); k_graft_.clear(); k_cur_cls_ = 0; k_cur_from_.clear(); } }
    bool kcount() const { return kc4_on_; }
    const std::map<std::string, KSum> & ksums() const { return ksum_; }
    static int k_ask_class(uint8_t ty) { return ty == T_WHO ? 1 : ty == view::F_SAMPLE ? 2 : ty == view::F_OBSERVE ? 3 : ty == spread::F_SYNC_HASH ? 4 : ty == spread::F_GRAFT ? 5 : 0; }
    static int k_ans_class(uint8_t ty) { return ty == T_WHO_CARD ? 1 : ty == view::F_SAMPLE_REPLY ? 2 : (ty == view::F_TOP || ty == view::F_UPDATE) ? 3 : ty == spread::F_SYNC ? 4 : ty == spread::F_GOSSIP ? 5 : 0; }
private:
    bool kc4_on_ = false; std::map<std::string, KSum> ksum_; std::string k_cur_from_; int k_cur_cls_ = 0; double k_t_ = 0;
    std::set<std::string> k_obs_in_, k_obs_out_; std::map<std::string, std::string> k_nonce_; std::map<std::string, int> k_samp_; std::map<std::string, double> k_sync_;
    std::set<std::pair<std::string, std::string>> k_graft_;
    KSum * k_sum(const std::string & k, double t) {
        auto it = ksum_.find(k);
        if (it == ksum_.end()) { if (ksum_.size() >= KSUM_MAX) { auto old = ksum_.begin(); for (auto j = ksum_.begin(); j != ksum_.end(); ++j) if (j->second.t < old->second.t) old = j; ksum_.erase(old); } it = ksum_.emplace(k, KSum()).first; }
        it->second.t = t; return &it->second;
    }
    void k_out(const std::string & to, const std::string & b) {
        if (b.size() < HDR || to == DHT_KEY) return; const uint8_t ty = (uint8_t) b[0]; const double t = std::max(k_t_, t_last_);
        if (ty == view::F_UNOBSERVE) { k_obs_out_.erase(to); return; }
        if (const int c = k_ask_class(ty)) { k_sum(to, t)->ask_out++;
            if (c == 1 && b.size() == HDR + 28) { if (k_nonce_.size() >= 1024) k_nonce_.clear(); k_nonce_[b.substr(HDR + 20, 8)] = to; }
            else if (c == 2) { if (k_samp_.size() >= 1024) k_samp_.clear(); int & n = k_samp_[to]; if (n < 8) n++; }
            else if (c == 3) { if (k_obs_out_.size() >= 1024) k_obs_out_.clear(); k_obs_out_.insert(to); }
            else if (c == 4) { if (k_sync_.size() >= 1024) k_sync_.clear(); k_sync_[to] = t; }
            else if (c == 5 && b.size() >= HDR + 40) { if (k_graft_.size() >= 4096) k_graft_.clear(); k_graft_.insert({ to, b.substr(HDR, 40) }); }
            return; }
        if (const int c = k_ans_class(ty)) { KSum * s = k_sum(to, t); const bool asked = c == 3 ? k_obs_in_.count(to) > 0 : (k_cur_cls_ == c && k_cur_from_ == to);
            if (asked) { s->ans_out += b.size(); s->ans_out_n++; } else s->push_out += b.size(); }
    }
    void k_in(double t, const std::string & from, const std::string & b) {
        k_t_ = t; if (b.size() < HDR || b.compare(1, 8, sid(c_.block)) != 0) return; const uint8_t ty = (uint8_t) b[0];
        if (ty == view::F_UNOBSERVE) { k_obs_in_.erase(from); return; }
        if (const int c = k_ask_class(ty)) { k_sum(from, t)->ask_in++; k_cur_from_ = from; k_cur_cls_ = c; if (c == 3) { if (k_obs_in_.size() >= 1024) k_obs_in_.clear(); k_obs_in_.insert(from); } return; }
        if (const int c = k_ans_class(ty)) { KSum * s = k_sum(from, t); bool asked = false;
            if (c == 1) { if (b.size() >= HDR + 8) { auto n = k_nonce_.find(b.substr(HDR, 8)); asked = n != k_nonce_.end() && n->second == from; } }
            else if (c == 2) { auto n = k_samp_.find(from); if (n != k_samp_.end() && n->second > 0) { asked = true; n->second--; } }
            else if (c == 3) asked = k_obs_out_.count(from) > 0;
            else if (c == 4) { auto n = k_sync_.find(from); asked = n != k_sync_.end() && t - n->second <= c_.sp.sync_ask_s; }
            else if (b.size() >= HDR + 40) asked = k_graft_.count({ from, b.substr(HDR, 40) }) > 0;
            if (asked) { s->ans_in += b.size(); s->ans_in_n++; } else s->push_in += b.size(); }
    }
};

// ---- v9.5o: the selftest JN (mt-node's; directory-spec 5a.2, DIR-I38): one member in memory whose active view holds one (so
// a high NEIGHBOR would evict): a JOIN with an observer card and a NEIGHBOR high from a key with no card here are refused,
// nobody evicted, nothing forwarded nor stored; a JOIN with a member's card is answered with a ticket; a NEIGHBOR high from
// a key whose member's card came by GOSSIP is taken (M2's rule: it evicts the newest)
inline bool join_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.member = true; c.seed = "join-selftest"; c.sw.active = 1; DirNode X(c);
    X.publish(1.0); (void) X.outbox();
    auto card = [](const std::string & k, uint16_t blk, uint64_t seq, bool obs) { Card x; x.key = k; x.block = blk; x.seq = seq; x.issued = 1.0; x.life = 3600; x.obs = obs; return card_put(x); };
    const std::string sid = X.swarm_sid();
    auto frame = [&](uint8_t ty, const std::string & body) { return std::string(1, (char) ty) + sid + body; };
    auto join = [&](const std::string & cb) { return frame(swarm::F_JOIN, std::string(1, (char) 6) + lp(cb)); };
    int y = 0, n = 0, f = 0;
    auto replies = [&](const std::string & to) { y = n = f = 0; for (auto & o : X.outbox()) { if (o.raw || o.bytes.size() < HDR + 1) continue; const uint8_t ty = (uint8_t) o.bytes[0];
        if (ty == swarm::F_FWDJOIN) f++; if (o.to_key == to && ty == swarm::F_NREPLY) { if (o.bytes[HDR] != 0) y++; else n++; } } };
    double t = 2.0;
    X.on_message({ t, "obs1", join(card("obs1", 0, 10, true)), false }); replies("obs1");
    if (y || f || X.swarm().active_n() != 0 || X.view().count("obs1")) return bad("a JOIN with an observer card took a slot, a ticket, a forward or a place in the store");
    X.on_message({ t += 0.1, "m1", join(card("m1", 0, 11, false)), false }); replies("m1");
    if (y != 1 || X.swarm().active_n() != 1 || !X.view().count("m1")) return bad("a JOIN with a member's card not answered with a ticket");
    X.on_message({ t += 0.1, "k3", frame(swarm::F_NEIGHBOR, std::string(1, '\1')), false }); replies("k3");
    if (y || n != 1 || X.swarm().active_n() != 1 || X.swarm().active()[0] != "m1") return bad("a NEIGHBOR high from a key with no card here not refused, or a neighbour evicted for it");
    { const std::string cb = card("m2", 0, 12, false); std::string g = frame(spread::F_GOSSIP, X.spreader().id_of("m2", 12)); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb;
      X.on_message({ t += 0.1, "m1", g, false }); (void) X.outbox(); }
    if (!X.view().count("m2")) return bad("a member's card by GOSSIP not taken (the selftest's own frame)");
    X.on_message({ t += 0.1, "m2", frame(swarm::F_NEIGHBOR, std::string(1, '\1')), false }); replies("m2");
    if (y != 1 || X.swarm().active_n() != 1 || X.swarm().active()[0] != "m2") return bad("a NEIGHBOR high from a key whose member's card is held not taken (M2: it evicts the newest)");
    if (X.swarm().n_join_refused != 1 || X.swarm().n_nb_refused != 1) return bad("the refusals not counted (join_refused 1, nb_refused 1)");
    return true;
}

// ---- v9.5q: the selftest CJ (mt-node's; directory-spec 5a.3, DIR-I44): members in memory. X (contacts c1-c5) JOINs c1, c2
// and c3 alone (v9.5t, 5a.7: three at once); with c1 its neighbour and c4's card held, its short view JOINs c5 5 s later,
// never c4, and nothing after; Z takes a slot for a NEIGHBOR carrying w1's member card (no card of w1 held before), refuses
// one carrying an observer card and one whose card names another key. (v9.5t: the joiner's NEIGHBOR high and its refusal
// moved to J3)
inline bool sjoin_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto card = [](const std::string & k, uint64_t seq, bool obs) { Card x; x.key = k; x.block = 0; x.seq = seq; x.issued = 1.0; x.life = 3600; x.obs = obs; return card_put(x); };
    auto of = [](DirNode & n, uint8_t ty) { std::vector<DirOut> v; for (auto & o : n.outbox()) if (!o.raw && o.bytes.size() > HDR && (uint8_t) o.bytes[0] == ty) v.push_back(o); return v; };
    auto keys = [](const std::vector<DirOut> & v) { std::vector<std::string> k; for (auto & o : v) k.push_back(o.to_key); return k; };
    { NodeConf c; c.key = "x0"; c.block = 0; c.seed = "sjoin-selftest-x"; DirNode X(c); for (const char * k : { "c1", "c2", "c3", "c4", "c5" }) X.contact(k);
      X.publish(1.0); if (keys(of(X, swarm::F_JOIN)) != std::vector<std::string>{ "c1", "c2", "c3" }) return bad("a member alone did not JOIN its first three contacts");
      const std::string sid = X.swarm_sid();
      X.on_message({ 1.2, "c1", std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(card("c1", 2, false)), false }); (void) X.outbox();
      if (X.swarm().active_n() != 1) return bad("a JOIN with a member's card did not take a slot (the selftest's own frame)");
      { const std::string cb = card("c4", 3, false); std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of("c4", 3); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb;
        X.on_message({ 1.3, "c1", g, false }); (void) X.outbox(); }
      if (!X.view().count("c4")) return bad("c4's card by GOSSIP not taken (the selftest's own frame)");
      X.on_tick(3.0); if (!of(X, swarm::F_JOIN).empty()) return bad("a short view JOINed within its JOIN's 5 s");
      X.on_tick(6.1); if (keys(of(X, swarm::F_JOIN)) != std::vector<std::string>{ "c5" }) return bad("a short view did not JOIN the one contact whose card it lacks (or JOINed one whose card it holds, or more than one)");
      X.on_tick(10.0); if (!of(X, swarm::F_JOIN).empty()) return bad("a short view JOINed within its JOIN's 5 s");
      X.on_tick(14.0); if (!of(X, swarm::F_JOIN).empty()) return bad("a short view JOINed a contact twice, or one whose card it holds"); }   // (ticks under 5 s apart: no wake)
    { NodeConf c; c.key = "z0"; c.block = 0; c.seed = "sjoin-selftest-z"; DirNode Z(c); Z.publish(1.0); (void) Z.outbox(); const std::string sid = Z.swarm_sid();
      auto nbr = [&](const std::string & from, const std::string & cb) { Z.on_message({ 2.0, from, std::string(1, (char) swarm::F_NEIGHBOR) + sid + std::string(1, '\0') + lp(cb), false });
          int y = 0, n = 0; for (auto & o : of(Z, swarm::F_NREPLY)) if (o.to_key == from) { if (o.bytes[HDR] != 0) y++; else n++; } return y > 0 ? 1 : n > 0 ? 0 : -1; };
      if (nbr("w1", card("w1", 5, false)) != 1 || Z.swarm().active_n() != 1 || !Z.view().count("w1")) return bad("a NEIGHBOR carrying a member's card from a key with no card held did not take a slot");
      if (nbr("w2", card("w2", 6, true)) != 0 || Z.swarm().active_n() != 1 || Z.view().count("w2")) return bad("a NEIGHBOR carrying an observer card took a slot");
      if (nbr("w3", card("w9", 7, false)) != 0 || Z.swarm().active_n() != 1 || Z.view().count("w9")) return bad("a NEIGHBOR carrying a card that names another key was used"); }
    return true;
}

// ---- v9.5t: the selftest J3 (mt-node's; directory-spec 5a.7, DIR-I49): J, a member alone with four contacts, JOINs the first
// three at once; 1 s later, still alone, it sends each of them a NEIGHBOR high carrying its card; two refusals leave it waiting
// for the third; the third's sends it to the next three at once (q4, q1, q2); 1 s later its NEIGHBOR high goes to q4 alone
// (q1 and q2 answered already), and q4's refusal alone ends that wait (counted twice in all); nothing more within its 5 s
inline bool join3_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "j0"; c.block = 0; c.seed = "join3-selftest"; DirNode J(c); for (const char * k : { "q1", "q2", "q3", "q4" }) J.contact(k);
    auto of = [&J](uint8_t ty) { std::vector<DirOut> v; for (auto & o : J.outbox()) if (!o.raw && o.bytes.size() > HDR && (uint8_t) o.bytes[0] == ty) v.push_back(o); return v; };
    auto keys = [](const std::vector<DirOut> & v) { std::vector<std::string> k; for (auto & o : v) k.push_back(o.to_key); return k; };
    const std::vector<std::string> first = { "q1", "q2", "q3" };
    J.publish(1.0); if (keys(of(swarm::F_JOIN)) != first) return bad("a member alone did not JOIN three of its contacts at once");
    J.on_tick(1.5); if (!of(swarm::F_NEIGHBOR).empty()) return bad("a joiner sent a NEIGHBOR within 1 s of its JOINs");
    J.on_tick(2.05); const std::vector<DirOut> nb = of(swarm::F_NEIGHBOR);
    if (keys(nb) != first) return bad("a joiner still alone did not send each contact of its JOINs a NEIGHBOR high 1 s after them");
    for (auto & o : nb) { const std::string body = o.bytes.substr(HDR); size_t at = 1; std::string cb; Card y; size_t a2 = 0;
        if (body.empty() || body[0] != 1 || !lp_get(body, at, cb) || at != body.size() || !card_get(cb, a2, y) || y.key != "j0") return bad("a joiner's NEIGHBOR is not high or does not carry its card"); }
    auto refuse = [&J](double t, const char * k) { J.on_message({ t, k, std::string(1, (char) swarm::F_NREPLY) + J.swarm_sid() + std::string(1, '\0'), false }); };
    refuse(2.2, "q1"); refuse(2.3, "q2"); if (!of(swarm::F_JOIN).empty()) return bad("a joiner refused by two of its three contacts JOINed again before the third answered");
    refuse(2.4, "q3"); if (keys(of(swarm::F_JOIN)) != std::vector<std::string>{ "q4", "q1", "q2" }) return bad("a joiner refused by its three contacts did not JOIN the next three at once");
    if (J.swarm().n_join_no != 1) return bad("the refusals that ended the wait not counted once");
    J.on_tick(3.0); if (!of(swarm::F_NEIGHBOR).empty()) return bad("a NEIGHBOR within 1 s of the second JOINs");
    J.on_tick(3.45); if (keys(of(swarm::F_NEIGHBOR)) != std::vector<std::string>{ "q4" }) return bad("the second JOINs' NEIGHBOR high not to the one contact not asked before");
    refuse(3.5, "q4"); if (keys(of(swarm::F_JOIN)) != std::vector<std::string>{ "q3", "q4", "q1" }) return bad("a refusal by the one contact that could still answer did not end the wait (one asked before never answers again)");
    if (J.swarm().n_join_no != 2) return bad("the second wait's end not counted");
    J.on_tick(4.0); J.on_tick(8.0); if (!of(swarm::F_JOIN).empty()) return bad("a joiner JOINed again within its JOINs' 5 s");
    return true;
}

// ---- v9.8c: the selftest LJ (mt-node's; directory-spec 5a.25 (1), (2), DIR-I100): L, a member alone with contacts q1 and q2,
// JOINs both; m1's PING and m2's SELFQ reach it; both contacts refuse: its next fan JOINs m2, m1 (the newest first) and q1; m3's
// PING, the fan after the wait JOINs m3 and q2, q1 (no key twice in the aloneness); the next, the contacts only; m4's NEIGHBOR
// with its card taken ends the aloneness; m4's DISCONNECT, the next aloneness's first fan JOINs the contacts only, then (both
// refusing) m4 and m3 again with a contact. With lone_extra false: the contacts only, every fan
inline bool lone_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    for (int w = 0; w < 2; w++) {
        NodeConf c; c.key = "l0"; c.block = 0; c.seed = "lone-selftest"; c.sw.lone_extra = w == 0; DirNode L(c); L.contact("q1"); L.contact("q2");
        const std::string sid = L.swarm_sid();
        auto joins = [&L]() { std::vector<std::string> k; for (auto & o : L.outbox()) if (!o.raw && o.bytes.size() > HDR && (uint8_t) o.bytes[0] == swarm::F_JOIN) k.push_back(o.to_key); return k; };
        auto in = [&](double t, const char * k, uint8_t ty, const std::string & body) { L.on_message({ t, k, std::string(1, (char) ty) + sid + body, false }); };
        auto ping = [&](double t, const char * k) { std::string b; put_u(b, 7, 4); b.push_back('\0'); in(t, k, swarm::F_PING, b); };
        auto refuse = [&](double t, const char * k) { in(t, k, swarm::F_NREPLY, std::string(1, '\0')); };
        typedef std::vector<std::string> V;
        L.publish(1.0); if (joins() != V{ "q1", "q2" }) return bad("(a) a member alone did not JOIN its two contacts");
        ping(1.5, "m1"); in(1.6, "m2", swarm::F_SELFQ, std::string(8, 'n')); (void) joins();
        refuse(2.0, "q1"); refuse(2.1, "q2"); const V j2 = joins();
        if (w == 0 && j2 != V{ "m2", "m1", "q1" }) return bad("(b) its contacts spent and refusing, the next fan did not JOIN the two keys that reached it (the newest first) and a contact");
        if (w == 1 && j2 != V{ "q1", "q2" }) return bad("(b) lone_extra false: the next fan not the contacts only");
        ping(3.0, "m3"); (void) joins(); L.on_tick(7.2); const V j3 = joins();
        if (w == 0 && j3 != V{ "m3", "q2", "q1" }) return bad("(c) the fan after the wait did not JOIN the new key and two contacts, or JOINed a key twice in one aloneness");
        if (w == 1 && j3 != V{ "q1", "q2" }) return bad("(c) lone_extra false: a fan not the contacts only");
        L.on_tick(12.3); const V j4 = joins(); for (auto & k : j4) if (k[0] != 'q') return bad("(d) a key JOINed twice in one aloneness");
        if (w == 0 && L.lone_joins() != 3) return bad("(d) the lone fans' other keys not counted 3");
        if (w == 1) { if (L.lone_joins() != 0) return bad("lone_extra false: a lone JOIN counted"); continue; }
        Card x; x.key = "m4"; x.block = 0; x.seq = 5; x.issued = 13.0; x.life = 3600; std::string nb(1, '\1'); nb += lp(card_put(x));
        in(13.0, "m4", swarm::F_NEIGHBOR, nb); if (L.swarm().active_n() != 1) return bad("(e) m4's NEIGHBOR with its card not taken (the selftest's own frame)");
        L.on_tick(13.5); (void) joins(); in(14.0, "m4", swarm::F_DISC, std::string()); if (L.swarm().active_n() != 0) return bad("(e) m4's DISCONNECT did not empty the view (the selftest's own frame)");
        L.on_tick(17.4); const V j5 = joins(); if (j5 != V{ "q1", "q2" } && j5 != V{ "q2", "q1" }) return bad("(e) a new aloneness's first fan not its contacts only (the aloneness did not end at the neighbour)");
        refuse(17.6, "q1"); refuse(17.7, "q2"); const V j6 = joins();
        if (j6.size() != 3 || j6[0] != "m4" || j6[1] != "m3" || j6[2][0] != 'q') return bad("(f) the new aloneness's spent fan did not JOIN m4 and m3 again (the newest first) and a contact");
    }
    return true;
}

// ---- v9.8c: the selftest LB (mt-node's; directory-spec 5a.25 (3), DIR-I101): B, a member alone, reached by m3 at 10 s, by m1 at
// 670 s and m2 at 671 s, sessions up to m1 and m3 only: its goodbye at 672 s goes as one EVENTS frame (its LEAVE) to m1 alone (m2
// down, m3 reached 662 s before); with bye_heard false to nobody
inline bool lone_bye_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    for (int w = 0; w < 2; w++) {
        NodeConf c; c.key = "b0"; c.block = 0; c.seed = "lone-bye-selftest"; c.sw.bye_heard = w == 0; DirNode B(c); B.contact("q1");
        std::set<std::string> up = { "m1", "m3" }; B.up_of = [&up](const std::string & k) { return up.count(k) > 0; };
        const std::string sid = B.swarm_sid();
        auto ping = [&](double t, const char * k) { std::string b = std::string(1, (char) swarm::F_PING) + sid; put_u(b, 9, 4); b.push_back('\0'); B.on_message({ t, k, b, false }); (void) B.outbox(); };
        B.publish(1.0); (void) B.outbox(); ping(10.0, "m3"); ping(670.0, "m1"); ping(671.0, "m2");
        B.leave(672.0); std::map<std::string, int> ev; for (auto & o : B.outbox()) if (!o.raw && o.bytes.size() > HDR && (uint8_t) o.bytes[0] == swarm::F_EVENTS) { const std::string body = o.bytes.substr(HDR);
            if (body.size() < 2 || body[0] != 1 || (uint8_t) body[1] != swarm::E_LEAVE) return bad("an EVENTS frame of the goodbye not one LEAVE"); ev[o.to_key]++; }
        if (w == 0 && (ev.size() != 1 || ev["m1"] != 1)) return bad("the goodbye's EVENTS not to m1 alone, once (m2's session down, m3 reached over 10 minutes before)");
        if (w == 0 && B.bye_heard_n() != 1) return bad("the goodbye to a key that reached us not counted once");
        if (w == 1 && !ev.empty()) return bad("bye_heard false: a goodbye's EVENTS sent");
    }
    return true;
}

// ---- v9.5r: the selftest RV (mt-node's; directory-spec 5a.4): a member in memory holds m1's card; m1's LEAVE takes it out
// (LEFT); the card it held then brings nothing back; a newer card issued after the LEAVE is taken and m1 is ALIVE again
inline bool revive_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "revive-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto card = [](const std::string & k, uint64_t seq, double issued) { Card x; x.key = k; x.block = 0; x.seq = seq; x.issued = issued; x.life = 3600; return card_put(x); };
    auto gossip = [&](double t, const std::string & k, uint64_t seq, const std::string & cb) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, seq);
        g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t, "p1", g, false }); (void) X.outbox(); };
    gossip(2.0, "m1", 10, card("m1", 10, 2.0)); if (!X.view().count("m1")) return bad("m1's card by GOSSIP not taken (the selftest's own frame)");
    std::string e(1, (char) swarm::E_LEAVE); std::string k = "m1"; k.resize(32, '\0'); e += k; put_u(e, 5, 4); put_u(e, (uint64_t) ((c.unix0 + 3.0) * 1000.0), 8);
    e += dirmeet::b2b("emu-sig|m1|DNILE-EV1" + e, 64);
    X.on_message({ 3.0, "p1", std::string(1, (char) swarm::F_EVENTS) + sid + std::string(1, '\1') + e, false }); (void) X.outbox();
    if (X.view().count("m1") || X.swarm().state_of("m1") != swarm::M_LEFT) return bad("m1's LEAVE did not take it out (the selftest's own frame)");
    gossip(4.0, "m1", 10, card("m1", 10, 2.0)); if (X.view().count("m1") || X.swarm().state_of("m1") != swarm::M_LEFT) return bad("the card held at a LEAVE brought its member back");
    gossip(20.0, "m1", 30, card("m1", 30, 19.0)); if (!X.view().count("m1") || X.swarm().state_of("m1") != swarm::M_ALIVE) return bad("a newer card issued after a LEAVE did not make its member ALIVE again");
    return true;
}

// ---- v9.5t: the selftest DS (mt-node's; directory-spec 5a.6, DIR-I48): X, a member in memory, holds no card of m1 when m1's
// LEAVE comes, nor of m2 when three DEADs of degree 3 make it DEAD: a card of each issued before that record (a later sequence
// of m2's too, still issued before) stays out of the view; a card of m1 issued after its LEAVE is taken and m1 is ALIVE again
// (5a.4's revive, now without a card held at the death); m2's card is still kept out once its record is forgotten (10 minutes)
// (v9.6h: no floor on DEAD at once here: the three DEADs of one instant are 5a.6's case; 5a.16's floor is the selftest OF's)
inline bool stale_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "stale-selftest"; c.sw.dead_floor_s = 0; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    auto gossip = [&](double t, const std::string & k, uint64_t seq, double issued) { Card x; x.key = k; x.block = 0; x.seq = seq; x.issued = issued; x.life = 3600; const std::string cb = card_put(x);
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, seq); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb;
        X.on_message({ t, "p1", g, false }); (void) X.outbox(); (void) X.events(); };
    auto events = [&](double t, const std::string & e) { X.on_message({ t, "p1", std::string(1, (char) swarm::F_EVENTS) + sid + std::string(1, '\1') + e, false }); (void) X.outbox(); (void) X.events(); };
    { std::string e(1, (char) swarm::E_LEAVE); e += k32("m1"); put_u(e, 5, 4); put_u(e, ms(3.0), 8); e += sig("m1", "DNILE-EV1" + e); events(3.0, e); }
    if (X.swarm().state_of("m1") != swarm::M_LEFT) return bad("m1's LEAVE not taken (the selftest's own frame)");
    for (const char * a : { "a1", "a2", "a3" }) {   // three holders of m2's ticket (degree 3): DEAD at once (C = degree - 1)
        std::string tk; put_u(tk, ms(4.0), 8); tk.push_back((char) 3); tk += sig("m2", "DNILE-NB1" + k32("m2") + k32(a) + tk);
        std::string e(1, (char) swarm::E_DEAD); e += k32("m2"); put_u(e, 7, 4); e += k32(a); put_u(e, ms(5.0), 8); e += tk; e += sig(a, "DNILE-EV1" + e); events(5.0, e); }
    if (X.swarm().state_of("m2") != swarm::M_DEAD) return bad("three DEADs of degree 3 did not make m2 DEAD (the selftest's own frames)");
    gossip(6.0, "m1", 10, 2.0); if (X.view().count("m1")) return bad("a card of a key held LEFT, issued before its LEAVE, taken into the view (no card of it held at the LEAVE)");
    gossip(6.1, "m2", 20, 4.0); gossip(6.2, "m2", 21, 4.5); if (X.view().count("m2")) return bad("a card of a key held DEAD, issued before its DEAD, taken into the view (no card of it held at the DEAD)");
    gossip(7.0, "m1", 30, 6.5); if (!X.view().count("m1") || X.swarm().state_of("m1") != swarm::M_ALIVE) return bad("a card issued after a LEAVE (no card held then) not taken, or its member not ALIVE again");
    for (double t = 10.0; t <= 700.0; t += 5.0) { X.on_tick(t); (void) X.outbox(); (void) X.events(); }   // (ticks 5 s apart: no wake; a record is forgotten after 10 minutes)
    if (X.swarm().state_of("m2") != swarm::M_UNKNOWN) return bad("m2's DEAD not forgotten after 10 minutes (the selftest's own clock)");
    gossip(701.0, "m2", 21, 4.5); if (X.view().count("m2")) return bad("a card issued before a DEAD taken into the view once the DEAD was forgotten");
    return true;
}

// ---- v9.7v (round 725; directory-spec 5c.14 (4) and (4b), DIR-I48 amended; tests owed 263): the selftest KA (mt-node's): X, a member
// in memory, holds m2 DEAD at incarnation 7 (three DEADs of degree 3) and keeps m2's card issued before that DEAD apart; ten
// minutes on the record is forgotten (m2 held not at all). (A) an ALIVE of m2 at incarnation 7, not above the death's, takes m2
// ALIVE in the table and leaves the card apart (the same card sent again stays out); (B) its raise, an ALIVE of incarnation 8, ends
// the apart-keeping (4b: the raise of a key held ALIVE tells the store): the card kept is in the view; (C) with alive_unknown
// false (v9.7t's path) neither ALIVE tells the store: the card stays apart; (D) round 826 (5c.14 (4c)): the card is kept apart
// through (A), and the ALIVE of (B) that ended the apart-keeping leaves nothing apart (apart_whole); with apart_whole false (v9.8i's
// code) its copy stays apart, the fault that kept a head from fetching that card again once its prune had dropped it
inline bool kept_alive_selftest(std::string & why) {
    auto run = [&why](bool au, bool aw) {
        NodeConf c; c.key = "x0"; c.block = 0; c.seed = "kept-alive-selftest"; c.sw.dead_floor_s = 0; c.sw.alive_unknown = au; c.apart_whole = aw; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
        auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
        auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
        auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
        auto gossip = [&](double t, const std::string & k, uint64_t seq, double issued) { Card x; x.key = k; x.block = 0; x.seq = seq; x.issued = issued; x.life = 3600; const std::string cb = card_put(x);
            std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, seq); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb;
            X.on_message({ t, "p1", g, false }); (void) X.outbox(); (void) X.events(); };
        auto events = [&](double t, const std::string & e) { X.on_message({ t, "p1", std::string(1, (char) swarm::F_EVENTS) + sid + std::string(1, '\1') + e, false }); (void) X.outbox(); (void) X.events(); };
        auto alive = [&](double at, uint32_t inc) { std::string e(1, (char) swarm::E_ALIVE); e += k32("m2"); put_u(e, inc, 4); put_u(e, ms(at), 8); e.push_back((char) 3); e += std::string(32, '\0'); return e + sig("m2", "DNILE-EV1" + e); };
        for (const char * a : { "a1", "a2", "a3" }) {   // three holders of m2's ticket (degree 3): DEAD at once (C = degree - 1), incarnation 7
            std::string tk; put_u(tk, ms(4.0), 8); tk.push_back((char) 3); tk += sig("m2", "DNILE-NB1" + k32("m2") + k32(a) + tk);
            std::string e(1, (char) swarm::E_DEAD); e += k32("m2"); put_u(e, 7, 4); e += k32(a); put_u(e, ms(5.0), 8); e += tk; e += sig(a, "DNILE-EV1" + e); events(5.0, e); }
        if (X.swarm().state_of("m2") != swarm::M_DEAD) { why = "three DEADs of degree 3 did not make m2 DEAD (the selftest's own frames)"; return false; }
        gossip(6.0, "m2", 21, 4.5); if (X.view().count("m2")) { why = "a card issued before m2's DEAD taken into the view"; return false; }
        for (double t = 10.0; t <= 700.0; t += 5.0) { X.on_tick(t); (void) X.outbox(); (void) X.events(); }   // (ticks 5 s apart: no wake; the record forgotten after 10 minutes)
        if (X.swarm().state_of("m2") != swarm::M_UNKNOWN) { why = "m2's DEAD not forgotten after 10 minutes (the selftest's own clock)"; return false; }
        events(701.0, alive(700.5, 7));
        if (X.swarm().state_of("m2") != swarm::M_ALIVE || X.swarm().inc_of("m2") != 7) { why = "(A) m2's ALIVE of incarnation 7 not taken into the table (the selftest's own frame)"; return false; }
        if (X.view().count("m2")) { why = "(A) an ALIVE not above the death's incarnation brought the card kept apart back"; return false; }
        gossip(702.0, "m2", 21, 4.5); if (X.view().count("m2")) { why = "(A) the card kept apart, sent again after an ALIVE not above its death's incarnation, taken"; return false; }
        if (!X.kept_apart("m2")) { why = "(D) the card not kept apart after (A) (the selftest's own path)"; return false; }
        events(703.0, alive(702.5, 8));
        if (X.swarm().state_of("m2") != swarm::M_ALIVE || X.swarm().inc_of("m2") != 8) { why = "(B) m2's raise to incarnation 8 not taken (the selftest's own frame)"; return false; }
        if (au && !X.view().count("m2")) { why = "(B) the raise of a key held ALIVE, above the incarnation its card was kept apart for, did not end the apart-keeping"; return false; }
        if (!au && X.view().count("m2")) { why = "(C) with alive_unknown false an ALIVE told the store (the card in the view)"; return false; }
        if (au && aw && X.kept_apart("m2")) { why = "(D) the ALIVE that ended the apart-keeping left the card's copy apart (5c.14 (4c))"; return false; }
        if (au && !aw && !X.kept_apart("m2")) { why = "(D) apart_whole false emptied the apart store (v9.8i's code keeps the copy)"; return false; }
        if (!au && !X.kept_apart("m2")) { why = "(D) with alive_unknown false the card no longer kept apart"; return false; }
        return true; };
    return run(true, true) && run(false, true) && run(true, false);
}

// ---- v9.7w (round 727; directory-spec 3a.5b, open item B.45): the selftest KC (mt-node's). One host's count over three cores
// (blocks 0, 1 and 2); z9 and r5 hold 7 runs each elsewhere at the host. (A) z9's block-0 card taken by A: its 8th; (B) its
// block-1 card refused by B (counted key_cap, not stored, its id not wanted while the host is full); (C) a newer block-0 card
// taken by A (a held block is never refused); (D) z9's goodbye at A frees the slot: B wants the card again and takes it; (E)
// a run of r5 over units 1-2, seen by B and C, counted once (C takes it at 8 runs); (F) a restart of B frees what B held
inline bool key_cap_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    KeyCap kc; for (int r = 0; r < 7; r++) { kc.take(100 + r, "z9", "elsewhere" + std::to_string(r)); kc.take(200 + r, "r5", "elsewhere" + std::to_string(r)); }
    NodeConf ca, cb, cc; ca.key = "a0"; ca.block = 0; ca.seed = "key-cap-selftest-a"; cb.key = "b0"; cb.block = 1; cb.seed = "key-cap-selftest-b"; cc.key = "c0"; cc.block = 2; cc.seed = "key-cap-selftest-c";
    DirNode A(ca), B(cb), C(cc); int core = 1; for (DirNode * n : { &A, &B, &C }) { n->set_key_cap(&kc, core++); n->publish(1.0); (void) n->outbox(); (void) n->events(); }
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&ca](double t) { return (uint64_t) ((ca.unix0 + t) * 1000.0); };
    auto gossip = [](DirNode & X, double t, const std::string & k, uint16_t blk, uint8_t span, uint64_t seq, double issued) { Card x; x.key = k; x.block = blk; x.span = span; x.seq = seq; x.issued = issued; x.life = 3600; const std::string w = card_put(x);
        std::string g = std::string(1, (char) spread::F_GOSSIP) + X.swarm_sid() + X.spreader().id_of(k, seq); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, w.size(), 2); g += w;
        X.on_message({ t, "p1", g, false }); (void) X.outbox(); (void) X.events(); };
    gossip(A, 5.0, "z9", 0, 1, 5, 4.5);
    if (!A.view().count("z9") || kc.blocks("z9") != 8) return bad("(A) the 8th block of a key not taken");
    gossip(B, 6.0, "z9", 1, 1, 5, 4.5);
    if (B.view().count("z9") || B.key_cap() != 1 || kc.blocks("z9") != 8) return bad("(B) a 9th block's card of a key not refused, or not counted key_cap");
    if (B.wants_id("z9", 5)) return bad("(B) a card refused by the cap wanted again while the host holds 8 blocks of its key");
    gossip(A, 20.0, "z9", 0, 1, 6, 19.5);
    { auto v = A.view().find("z9"); if (v == A.view().end() || v->second.seq != 6 || A.key_cap() != 0) return bad("(C) a newer card of a held block refused"); }
    { std::string e(1, (char) swarm::E_LEAVE); e += k32("z9"); put_u(e, 1, 4); put_u(e, ms(21.0), 8); e += sig("z9", "DNILE-EV1" + e);
      A.on_message({ 21.5, "p1", std::string(1, (char) swarm::F_EVENTS) + A.swarm_sid() + std::string(1, '\1') + e, false }); (void) A.outbox(); (void) A.events(); }
    if (A.view().count("z9") || kc.blocks("z9") != 7) return bad("(D) a goodbye did not free its block's slot (the selftest's own LEAVE)");
    if (!B.wants_id("z9", 5)) return bad("(D) a card refused by the cap not wanted again once a slot is free");
    gossip(B, 22.0, "z9", 1, 1, 5, 4.5);
    if (!B.view().count("z9") || kc.blocks("z9") != 8) return bad("(D) the card refused before not taken once a slot is free");
    gossip(B, 23.0, "r5", 1, 2, 3, 22.5); gossip(C, 23.5, "r5", 1, 2, 3, 22.5);
    if (!B.view().count("r5") || !C.view().count("r5") || kc.blocks("r5") != 8 || C.key_cap() != 0) return bad("(E) a run seen by two unit cores not counted once");
    B.restart(30.0); if (kc.blocks("z9") != 7 || kc.blocks("r5") != 8) return bad("(F) a restart did not free what its core held (r5 stays: core C holds its run)");
    return true;
}

// ---- v9.5t: the selftest SR (mt-node's; directory-spec 5a.6, d2): X, a member in memory, holds m1 LEFT (its LEAVE) and m2 DEAD
// (three DEADs), no card of either. Asked a SYNC_HASH by y0, it sends its digest and both records; Y, a node that knows nothing
// (a restart), takes them: m1 LEFT, m2 SUSPECT (a DEAD is one accusation), and keeps m1's card issued before its LEAVE out of
// its view. X asks z9, its new neighbour, and z9's digest lists m2's card: X sends z9 m2's record alone
// (v9.6h: no floor on DEAD at once here: the three DEADs of one instant are 5a.6's case; 5a.16's floor is the selftest OF's)
inline bool records_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "records-selftest-x"; c.sw.dead_floor_s = 0; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    auto events = [&](DirNode & n, double t, const std::string & from, const std::vector<std::string> & ev) { std::string b(1, (char) ev.size()); for (auto & e : ev) b += e;
        n.on_message({ t, from, std::string(1, (char) swarm::F_EVENTS) + sid + b, false }); (void) n.outbox(); (void) n.events(); };
    auto recs_to = [&](const std::string & to, int & digests) { std::vector<std::string> r; digests = 0;
        for (auto & o : X.outbox()) { if (o.raw || o.to_key != to || o.bytes.size() < HDR + 1) continue; const uint8_t ty = (uint8_t) o.bytes[0]; if (ty == spread::F_SYNC) digests++; if (ty != swarm::F_EVENTS) continue;
            const std::string b = o.bytes.substr(HDR); size_t at = 1; for (int i = 0; i < (uint8_t) b[0] && at < b.size(); i++) { const size_t n = swarm::ev_size((uint8_t) b[at]); if (!n || at + n > b.size()) break; r.push_back(b.substr(at, n)); at += n; } }
        return r; };
    auto has = [&](const std::vector<std::string> & r, const std::string & k, bool leave) { for (auto & e : r) if (e.compare(1, 32, k32(k)) == 0 && (leave ? (uint8_t) e[0] == swarm::E_LEAVE : ((uint8_t) e[0] == swarm::E_DEAD || (uint8_t) e[0] == swarm::E_SUSPECT))) return true; return false; };
    { std::string e(1, (char) swarm::E_LEAVE); e += k32("m1"); put_u(e, 5, 4); put_u(e, ms(3.0), 8); e += sig("m1", "DNILE-EV1" + e); events(X, 3.0, "p1", { e }); }
    for (const char * a : { "a1", "a2", "a3" }) { std::string tk; put_u(tk, ms(4.0), 8); tk.push_back((char) 3); tk += sig("m2", "DNILE-NB1" + k32("m2") + k32(a) + tk);
        std::string e(1, (char) swarm::E_DEAD); e += k32("m2"); put_u(e, 7, 4); e += k32(a); put_u(e, ms(5.0), 8); e += tk; e += sig(a, "DNILE-EV1" + e); events(X, 5.0, "p1", { e }); }
    if (X.swarm().state_of("m1") != swarm::M_LEFT || X.swarm().state_of("m2") != swarm::M_DEAD) return bad("m1 LEFT and m2 DEAD not taken (the selftest's own frames)");
    { std::string sh; put_u(sh, 0, 2); sh += std::string(16, '\0'); X.on_message({ 6.0, "y0", std::string(1, (char) spread::F_SYNC_HASH) + sid + sh, false }); }
    int dg = 0; const std::vector<std::string> ry = recs_to("y0", dg);
    if (!dg) return bad("a SYNC_HASH that differs not answered by a digest (the selftest's own frame)");
    if (!has(ry, "m1", true) || !has(ry, "m2", false)) return bad("a SYNC's digest sent without the DEAD and LEAVE records of the last 10 minutes");
    NodeConf cy; cy.key = "y0"; cy.block = 0; cy.seed = "records-selftest-y"; DirNode Y(cy); Y.publish(1.0); (void) Y.outbox();
    for (size_t i = 0; i < ry.size(); i += 4) events(Y, 6.1, "x0", std::vector<std::string>(ry.begin() + (long) i, ry.begin() + (long) std::min(ry.size(), i + 4)));
    if (Y.swarm().state_of("m1") != swarm::M_LEFT || Y.swarm().state_of("m2") != swarm::M_SUSPECT) return bad("a node that knew nothing did not take the records: a LEAVE (LEFT) and a DEAD (one accusation: SUSPECT)");
    { Card x; x.key = "m1"; x.block = 0; x.seq = 10; x.issued = 2.0; x.life = 3600; const std::string cb = card_put(x); std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + Y.spreader().id_of("m1", 10);
      g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; Y.on_message({ 6.2, "w5", g, false }); (void) Y.outbox(); }
    if (Y.view().count("m1")) return bad("a node took the card of a member its SYNC said had left (issued before the LEAVE)");
    { Card z; z.key = "z9"; z.block = 0; z.seq = 3; z.issued = 6.0; z.life = 3600; X.on_message({ 7.0, "z9", std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(card_put(z)), false }); }
    bool asked = false; for (auto & o : X.outbox()) if (!o.raw && o.to_key == "z9" && o.bytes.size() > HDR && (uint8_t) o.bytes[0] == spread::F_SYNC_HASH) asked = true;
    if (!asked) return bad("a new neighbour of a higher key not asked a SYNC_HASH (the selftest's own frames)");
    { std::string b; b.push_back('\0'); b.push_back('\1'); b.push_back('\1'); b += X.spreader().id_of("m2", 20); b.push_back((char) spread::K_CARD); b += std::string(4, 'v');
      X.on_message({ 7.2, "z9", std::string(1, (char) spread::F_SYNC) + sid + b, false }); }
    const std::vector<std::string> rz = recs_to("z9", dg);
    if (!has(rz, "m2", false) || has(rz, "m1", true) || rz.size() != 1) return bad("a digest listing a card of a key held DEAD not answered by that key's record alone");
    return true;
}

// ---- v9.5t: the selftest SN (mt-node's; directory-spec 5a.7, DIR-I50): X, a member in memory, takes n1-n4 as neighbours (their
// tickets of degree 3, n4's of degree 1) and answers their probes. In their first minute nobody is judged; in a minute in which
// n1 and n2 announce cards and n3 and n4 nothing, n3 is dropped (a DISCONNECT) and n4 kept (degree 1); n3's NEIGHBOR is then
// refused; in a minute in which nobody announces, nobody is dropped. (v9.5v, 5a.9: the cards are three, X takes each from its
// announcer's GOSSIP and tells the others: n3 left the three unanswered) (v9.5y, 5a.12: the four answer X's ask for its own
// card, as honest neighbours do: an answer is not relaying, so n3 is still judged)
inline bool silent_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "silent-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    X.on_tick(1.0); (void) X.outbox();
    const char * nbs[] = { "n1", "n2", "n3", "n4" };
    for (int i = 0; i < 4; i++) { const std::string k = nbs[i]; Card y; y.key = k; y.block = 0; y.seq = 2; y.issued = 1.0; y.life = 3600;
        X.on_message({ 1.1 + 0.01 * i, k, std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(card_put(y)), false });
        std::string tk; put_u(tk, ms(1.2), 8); tk.push_back((char) (i == 3 ? 1 : 3)); tk += sig(k, "DNILE-NB1" + k32(k) + k32("x0") + tk);
        X.on_message({ 1.2 + 0.01 * i, k, std::string(1, (char) swarm::F_TICKET) + sid + tk, false }); }
    (void) X.outbox(); if (X.swarm().active_n() != 4) return bad("four JOINs did not make four neighbours (the selftest's own frames)");
    Card xc; xc.key = "x0"; xc.block = 0; xc.seq = X.own_seq(); xc.issued = X.own_issued(); xc.life = 3600; const std::string xb = card_put(xc);   // (v9.5y, 5a.12: X's card as its neighbours hold it)
    auto own_card = [&](double t, const std::string & from) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of("x0", xc.seq); g.push_back('\0'); g.push_back((char) spread::K_CARD); put_u(g, xb.size(), 2); g += xb; X.on_message({ t, from, g, false }); };
    std::set<std::string> disc;
    auto step = [&](double t) { X.on_tick(t); const std::vector<DirOut> out = X.outbox(); (void) X.events();
        for (auto & o : out) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_DISC) disc.insert(o.to_key);
            if (ty == swarm::F_PING && o.bytes.size() >= HDR + 4) { std::string a = std::string(1, (char) swarm::F_ACK) + sid + o.bytes.substr(HDR, 4); a.push_back('\0'); X.on_message({ t + 0.02, o.to_key, a, false }); }   // (its probes answered)
            if (ty == spread::F_GRAFT && o.bytes.size() >= HDR + 40 && o.bytes.compare(HDR, 32, k32("x0")) == 0) own_card(t + 0.05, o.to_key); }   // (v9.5y, 5a.12: an honest neighbour answers our ask for our own card)
        (void) X.outbox(); (void) X.events(); };
    auto ihave = [&](double t, const std::string & from, const std::string & k, uint64_t s) { std::string b(1, '\1'); b += X.spreader().id_of(k, s); b.push_back('\0'); b.push_back((char) spread::K_CARD);
        X.on_message({ t, from, std::string(1, (char) spread::F_IHAVE) + sid + b, false }); (void) X.outbox(); };
    for (int i = 4; i <= 122; i++) step(0.5 * i);   // (to 61 s: the minute they were taken in)
    if (X.swarm().active_n() != 4 || !disc.empty()) return bad("a neighbour dropped in the minute it was taken in");
    auto gossip = [&](double t, const std::string & from, const std::string & k, uint64_t s) { Card y; y.key = k; y.block = 0; y.seq = s; y.issued = t - 0.5; y.life = 3600; const std::string cb = card_put(y);
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, s); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t, from, g, false }); (void) X.outbox(); };
    for (int i = 123; i <= 242; i++) { const double t = 0.5 * i; step(t);   // (to 121 s; v9.5v: each card announced, then its GOSSIP: X takes it and tells the others)
        if (i == 140) { ihave(t + 0.1, "n1", "m7", 5); gossip(t + 0.2, "n1", "m7", 5); } if (i == 160) { ihave(t + 0.1, "n2", "m8", 6); gossip(t + 0.2, "n2", "m8", 6); }
        if (i == 180) { ihave(t + 0.1, "n1", "m9", 7); gossip(t + 0.2, "n1", "m9", 7); } }
    { const std::vector<std::string> a = X.swarm().active(); const bool has3 = std::find(a.begin(), a.end(), "n3") != a.end(), has4 = std::find(a.begin(), a.end(), "n4") != a.end();
      if (has3 || !disc.count("n3")) return bad("a neighbour of degree 3 that announced nothing in a minute in which two others did not dropped (with a DISCONNECT)");
      if (!has4 || disc.count("n4") || a.size() != 3) return bad("a silent neighbour of degree 1 dropped, or another neighbour with it"); }
    X.on_message({ 121.5, "n3", std::string(1, (char) swarm::F_NEIGHBOR) + sid + std::string(1, '\0'), false });
    { int no = 0; for (auto & o : X.outbox()) if (!o.raw && o.to_key == "n3" && o.bytes.size() > HDR && (uint8_t) o.bytes[0] == swarm::F_NREPLY && o.bytes[HDR] == 0) no++;
      if (no != 1 || X.swarm().active_n() != 3) return bad("a neighbour dropped as silent taken back by its NEIGHBOR within 10 minutes"); }
    for (int i = 244; i <= 364; i++) step(0.5 * i);   // (to 182 s: nobody announces)
    if (X.swarm().active_n() != 3) return bad("a neighbour dropped in a minute in which nobody announced anything");
    return true;
}

// ---- v9.5v: the selftest SI (mt-node's; directory-spec 5a.9, DIR-I50 restated, DIR-I51): X, a member in memory, takes n1-n4
// as neighbours (their tickets of degree 3) and answers their probes; n1 announces cards, X takes each from n1's GOSSIP and
// tells n2-n4. (1) The found case (round 333, SP6 seed 2): X's second minute quiet until a card 0.5 s before its end; n2-n4
// answer it a second later: nobody dropped (v9.5u dropped n2, n3 and n4). (2) The children: in the third minute three cards
// 10 s apart, n2 and n4 taking each from X (a GRAFT), n3 announcing each (it had it): nobody dropped (v9.5u dropped n2 and
// n4). (3) The mute: in the fourth, n4 neither announcing nor asking three cards: n4 dropped with a DISCONNECT, the others
// kept. (4) In the fifth, two cards that n3 leaves unanswered: kept. (5) In the sixth, three cards within 0.4 s that n3
// leaves unanswered: counted once, kept. (v9.5y, 5a.12: the four answer X's ask for its own card, as honest neighbours do)
inline bool silent_items_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "silent-items-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    X.on_tick(1.0); (void) X.outbox();
    const char * nbs[] = { "n1", "n2", "n3", "n4" };
    for (int i = 0; i < 4; i++) { const std::string k = nbs[i]; Card y; y.key = k; y.block = 0; y.seq = 2; y.issued = 1.0; y.life = 3600;
        X.on_message({ 1.1 + 0.01 * i, k, std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(card_put(y)), false });
        std::string tk; put_u(tk, ms(1.2), 8); tk.push_back((char) 3); tk += sig(k, "DNILE-NB1" + k32(k) + k32("x0") + tk);
        X.on_message({ 1.2 + 0.01 * i, k, std::string(1, (char) swarm::F_TICKET) + sid + tk, false }); }
    (void) X.outbox(); if (X.swarm().active_n() != 4) return bad("four JOINs did not make four neighbours (the selftest's own frames)");
    Card xc; xc.key = "x0"; xc.block = 0; xc.seq = X.own_seq(); xc.issued = X.own_issued(); xc.life = 3600; const std::string xb = card_put(xc);   // (v9.5y, 5a.12: X's card as its neighbours hold it)
    auto own_card = [&](double t, const std::string & from) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of("x0", xc.seq); g.push_back('\0'); g.push_back((char) spread::K_CARD); put_u(g, xb.size(), 2); g += xb; X.on_message({ t, from, g, false }); };
    std::set<std::string> disc;
    auto step = [&](double t) { X.on_tick(t); const std::vector<DirOut> out = X.outbox(); (void) X.events();
        for (auto & o : out) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_DISC) disc.insert(o.to_key);
            if (ty == swarm::F_PING && o.bytes.size() >= HDR + 4) { std::string a = std::string(1, (char) swarm::F_ACK) + sid + o.bytes.substr(HDR, 4); a.push_back('\0'); X.on_message({ t + 0.02, o.to_key, a, false }); }   // (its probes answered)
            if (ty == spread::F_GRAFT && o.bytes.size() >= HDR + 40 && o.bytes.compare(HDR, 32, k32("x0")) == 0) own_card(t + 0.05, o.to_key); }   // (v9.5y, 5a.12: an honest neighbour answers our ask for our own card)
        (void) X.outbox(); (void) X.events(); };
    auto ihave = [&](double t, const std::string & from, const std::string & k, uint64_t s) { std::string b(1, '\1'); b += X.spreader().id_of(k, s); b.push_back('\0'); b.push_back((char) spread::K_CARD);
        X.on_message({ t, from, std::string(1, (char) spread::F_IHAVE) + sid + b, false }); (void) X.outbox(); };
    auto graft = [&](double t, const std::string & from, const std::string & k, uint64_t s) { std::string g = std::string(1, (char) spread::F_GRAFT) + sid + X.spreader().id_of(k, s); g.push_back('\1'); g.push_back((char) spread::K_CARD);
        X.on_message({ t, from, g, false }); (void) X.outbox(); };
    auto offer = [&](double t, const std::string & k, uint64_t s) { ihave(t, "n1", k, s); Card y; y.key = k; y.block = 0; y.seq = s; y.issued = t - 0.5; y.life = 3600; const std::string cb = card_put(y);   // n1 announces a card; its GOSSIP answers X's GRAFT
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, s); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t + 0.05, "n1", g, false }); (void) X.outbox(); };
    auto has = [&](const char * k) { const std::vector<std::string> a = X.swarm().active(); return std::find(a.begin(), a.end(), std::string(k)) != a.end(); };
    for (int i = 4; i <= 122; i++) step(0.5 * i);   // (to 61 s: the minute they were taken in)
    if (X.swarm().active_n() != 4 || !disc.empty()) return bad("a neighbour dropped in the minute it was taken in");
    for (int i = 123; i <= 242; i++) { const double t = 0.5 * i; step(t); if (i == 241) offer(t, "m1", 5); }   // (1) to 121 s: one card at 120.5 s
    if (X.swarm().active_n() != 4 || !disc.empty()) return bad("neighbours dropped as silent at a quiet minute's end whose one card came from one neighbour 0.5 s before it (the found case)");
    for (int i = 243; i <= 362; i++) { const double t = 0.5 * i; step(t);   // (2) to 181 s: m1 answered a second late; three cards that n2 and n4 take from X, n3 had
        if (i == 243) { graft(t + 0.3, "n3", "m1", 5); graft(t + 0.4, "n4", "m1", 5); ihave(t + 0.6, "n2", "m1", 5); }
        if (i == 260 || i == 280 || i == 300) { const uint64_t s = (uint64_t) (i / 20 - 11); const std::string k = "m" + std::to_string(s); offer(t, k, s); ihave(t + 0.2, "n3", k, s); graft(t + 0.3, "n2", k, s); graft(t + 0.4, "n4", k, s); } }
    if (X.swarm().active_n() != 4 || !disc.empty()) return bad("neighbours that took each card from us (a GRAFT) dropped as silent");
    for (int i = 363; i <= 482; i++) { const double t = 0.5 * i; step(t);   // (3) to 241 s: three cards; n4 neither announces nor asks them
        if (i == 380 || i == 400 || i == 420) { const uint64_t s = (uint64_t) (i / 20 - 14); const std::string k = "m" + std::to_string(s); offer(t, k, s); ihave(t + 0.2, "n3", k, s); graft(t + 0.3, "n2", k, s); } }
    if (has("n4") || !disc.count("n4")) return bad("a neighbour of degree 3 that left three cards told it unanswered in a minute not dropped (with a DISCONNECT)");
    if (X.swarm().active_n() != 3 || disc.size() != 1) return bad("a neighbour that answered each card dropped with the silent one");
    for (int i = 483; i <= 602; i++) { const double t = 0.5 * i; step(t);   // (4) to 301 s: two cards that n3 leaves unanswered
        if (i == 500 || i == 520) { const uint64_t s = (uint64_t) (i / 20 - 17); const std::string k = "m" + std::to_string(s); offer(t, k, s); graft(t + 0.3, "n2", k, s); } }
    if (!has("n3") || X.swarm().active_n() != 3) return bad("a neighbour that left two cards unanswered dropped (three are needed)");
    for (int i = 603; i <= 722; i++) { const double t = 0.5 * i; step(t);   // (5) to 361 s: three cards within 0.4 s that n3 leaves unanswered
        if (i == 620) for (int j = 0; j < 3; j++) { const uint64_t s = (uint64_t) (10 + j); const std::string k = "m" + std::to_string(s); offer(t + 0.2 * j, k, s); graft(t + 0.2 * j + 0.3, "n2", k, s); } }
    if (!has("n3") || X.swarm().active_n() != 3) return bad("a neighbour that left three cards told within one second unanswered dropped (they count once)");
    return true;
}

// ---- v9.6c: the selftest FJ (mt-node's; directory-spec 5a.13, DIR-I50 and DIR-I51 restated): X, a member in memory, takes n1-n4
// as neighbours (their tickets of degree 3) and answers their probes and its asks for its own card. (1) In its second minute three
// JOINs of new keys j1-j3 in three different seconds (j1 takes X's free slot): X takes each card new, tells it to its neighbours (an
// IHAVE) and sends it to n1-n4 in its FORWARDJOINs; nobody answers otherwise (each took the card from X): nobody dropped as silent
// (v9.6a's headers drop n1-n4). (2) In its third minute three cards from n1's GOSSIP; n3 announces each, n2 asks each (a GRAFT), n4
// neither: n4 dropped with a DISCONNECT, the others kept (the rule still finds a silent neighbour)
inline bool fwdjoin_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "fwdjoin-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    X.on_tick(1.0); (void) X.outbox();
    const char * nbs[] = { "n1", "n2", "n3", "n4" };
    for (int i = 0; i < 4; i++) { const std::string k = nbs[i]; Card y; y.key = k; y.block = 0; y.seq = 2; y.issued = 1.0; y.life = 3600;
        X.on_message({ 1.1 + 0.01 * i, k, std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(card_put(y)), false });
        std::string tk; put_u(tk, ms(1.2), 8); tk.push_back((char) 3); tk += sig(k, "DNILE-NB1" + k32(k) + k32("x0") + tk);
        X.on_message({ 1.2 + 0.01 * i, k, std::string(1, (char) swarm::F_TICKET) + sid + tk, false }); }
    (void) X.outbox(); if (X.swarm().active_n() != 4) return bad("four JOINs did not make four neighbours (the selftest's own frames)");
    Card xc; xc.key = "x0"; xc.block = 0; xc.seq = X.own_seq(); xc.issued = X.own_issued(); xc.life = 3600; const std::string xb = card_put(xc);
    auto own_card = [&](double t, const std::string & from) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of("x0", xc.seq); g.push_back('\0'); g.push_back((char) spread::K_CARD); put_u(g, xb.size(), 2); g += xb; X.on_message({ t, from, g, false }); };
    std::set<std::string> disc; std::map<std::string, int> fj, ih;
    auto step = [&](double t) { X.on_tick(t); const std::vector<DirOut> out = X.outbox(); (void) X.events();
        for (auto & o : out) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_DISC) disc.insert(o.to_key);
            if (ty == spread::F_IHAVE) ih[o.to_key]++;
            if (ty == swarm::F_PING && o.bytes.size() >= HDR + 4) { std::string a = std::string(1, (char) swarm::F_ACK) + sid + o.bytes.substr(HDR, 4); a.push_back('\0'); X.on_message({ t + 0.02, o.to_key, a, false }); }   // (its probes answered)
            if (ty == spread::F_GRAFT && o.bytes.size() >= HDR + 40 && o.bytes.compare(HDR, 32, k32("x0")) == 0) own_card(t + 0.05, o.to_key); }   // (5a.12: an honest neighbour answers our ask for our own card)
        (void) X.outbox(); (void) X.events(); };
    auto join = [&](double t, const std::string & k, uint64_t s) { Card y; y.key = k; y.block = 0; y.seq = s; y.issued = t - 0.5; y.life = 3600;
        X.on_message({ t, k, std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(card_put(y)), false });
        for (auto & o : X.outbox()) if (!o.raw && o.bytes.size() > HDR && (uint8_t) o.bytes[0] == swarm::F_FWDJOIN) fj[o.to_key]++; };
    auto ihave = [&](double t, const std::string & from, const std::string & k, uint64_t s) { std::string b(1, '\1'); b += X.spreader().id_of(k, s); b.push_back('\0'); b.push_back((char) spread::K_CARD);
        X.on_message({ t, from, std::string(1, (char) spread::F_IHAVE) + sid + b, false }); (void) X.outbox(); };
    auto graft = [&](double t, const std::string & from, const std::string & k, uint64_t s) { std::string g = std::string(1, (char) spread::F_GRAFT) + sid + X.spreader().id_of(k, s); g.push_back('\1'); g.push_back((char) spread::K_CARD);
        X.on_message({ t, from, g, false }); (void) X.outbox(); };
    auto offer = [&](double t, const std::string & k, uint64_t s) { ihave(t, "n1", k, s); Card y; y.key = k; y.block = 0; y.seq = s; y.issued = t - 0.5; y.life = 3600; const std::string cb = card_put(y);   // n1 announces a card; its GOSSIP answers X's GRAFT
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, s); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t + 0.05, "n1", g, false }); (void) X.outbox(); };
    auto has = [&](const char * k) { const std::vector<std::string> a = X.swarm().active(); return std::find(a.begin(), a.end(), std::string(k)) != a.end(); };
    for (int i = 4; i <= 122; i++) step(0.5 * i);   // (to 61 s: the minute they were taken in)
    if (X.swarm().active_n() != 4 || !disc.empty()) return bad("a neighbour dropped in the minute it was taken in");
    ih.clear();
    for (int i = 123; i <= 242; i++) { const double t = 0.5 * i; step(t);   // (1) to 121 s: three JOINs, 5 s apart
        if (i == 160 || i == 170 || i == 180) { const uint64_t s = (uint64_t) (i / 10 - 15); join(t + 0.1, "j" + std::to_string(s), s); } }
    for (int i = 0; i < 4; i++) if (fj[nbs[i]] != 3 || ih[nbs[i]] < 1) return bad("a JOIN's card not sent in a FORWARDJOIN and told by an IHAVE to each neighbour (the selftest's own premise)");
    if (!disc.empty() || !has("n1") || !has("n2") || !has("n3") || !has("n4")) return bad("neighbours sent each JOIN's card in our FORWARDJOINs dropped as silent (they took it from us)");
    for (int i = 243; i <= 362; i++) { const double t = 0.5 * i; step(t);   // (2) to 181 s: three cards from n1; n3 announces each, n2 asks each, n4 neither
        if (i == 260 || i == 280 || i == 300) { const uint64_t s = (uint64_t) (i / 20 - 3); const std::string k = "m" + std::to_string(s); offer(t, k, s); ihave(t + 0.2, "n3", k, s); graft(t + 0.3, "n2", k, s); } }
    if (has("n4") || !disc.count("n4")) return bad("a neighbour of degree 3 that left three cards told it unanswered in a minute not dropped (with a DISCONNECT)");
    if (!has("n1") || !has("n2") || !has("n3") || disc.size() != 1) return bad("a neighbour that answered each card dropped with the silent one");
    return true;
}

// ---- v9.6c: the selftest OL (mt-node's; directory-spec 5a.14, DIR-I63): Y, a member in memory, takes m's card issued at 29.5 s from
// n1's GOSSIP. m's LEAVE of incarnation 1 timed 20 s (an earlier life's, as a SYNC partner sends it): ignored, the card kept, m
// not LEFT (v9.6a's headers keep the card apart and take m LEFT); a1's accusation of incarnation 2 timed 21 s: not counted; a1's
// timed 41 s (the same identity: not marked seen before): m SUSPECT; m's newer card issued at 41.8 s: m ALIVE, the newer card
// held; a LEAVE of incarnation 2 timed 43.5 s: m LEFT, its card kept apart
inline bool old_life_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "y0"; c.block = 0; c.seed = "old-life-selftest"; DirNode Y(c); Y.publish(1.0); (void) Y.outbox(); const std::string sid = Y.swarm_sid();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    auto tick = [&](double t) { Y.on_tick(t); (void) Y.outbox(); (void) Y.events(); };
    auto card = [&](double t, uint64_t s, double issued) { Card y; y.key = "m"; y.block = 0; y.seq = s; y.issued = issued; y.life = 3600; const std::string cb = card_put(y);
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + Y.spreader().id_of("m", s); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; Y.on_message({ t, "n1", g, false }); (void) Y.outbox(); };
    auto events = [&](double t, const std::string & e) { Y.on_message({ t, "n1", std::string(1, (char) swarm::F_EVENTS) + sid + std::string(1, '\1') + e, false }); (void) Y.outbox(); };
    auto leave = [&](double at, uint32_t inc) { std::string e(1, (char) swarm::E_LEAVE); e += k32("m"); put_u(e, inc, 4); put_u(e, ms(at), 8); return e + sig("m", "DNILE-EV1" + e); };
    auto suspect = [&](double at, const std::string & acc, uint32_t inc) { std::string tk; put_u(tk, ms(at - 1.0), 8); tk.push_back((char) 3); tk += sig("m", "DNILE-NB1" + k32("m") + k32(acc) + tk);
        std::string e(1, (char) swarm::E_SUSPECT); e += k32("m"); put_u(e, inc, 4); e += k32(acc); put_u(e, ms(at), 8); e += tk; return e + sig(acc, "DNILE-EV1" + e); };
    auto held = [&](uint64_t s) { auto v = Y.view().find("m"); return v != Y.view().end() && v->second.seq == s; };
    for (int i = 2; i <= 59; i++) tick(0.5 * i);   // (to 29.5 s)
    card(30.0, 30, 29.5); tick(30.1); if (!held(30)) return bad("m's card not taken (the selftest's own frames)");
    events(31.0, leave(20.0, 1)); tick(31.1);
    if (!held(30) || Y.swarm().state_of("m") == swarm::M_LEFT) return bad("a LEAVE older than the card held took the key LEFT and kept its card apart");
    events(32.0, suspect(21.0, "a1", 2)); tick(32.1);
    if (Y.swarm().state_of("m") == swarm::M_SUSPECT) return bad("an accusation older than the card held counted");
    for (int i = 65; i <= 82; i++) tick(0.5 * i);   // (to 41 s)
    events(41.2, suspect(41.0, "a1", 2)); tick(41.3);
    if (Y.swarm().state_of("m") != swarm::M_SUSPECT) return bad("an accusation after the card's issue not counted (or the earlier one of its identity marked seen)");
    card(42.0, 42, 41.8); tick(42.1);
    if (!held(42) || Y.swarm().state_of("m") != swarm::M_ALIVE) return bad("a newer card issued after every accusation held did not take the suspected key ALIVE");
    events(44.0, leave(43.5, 2)); tick(44.1);
    if (held(42) || Y.swarm().state_of("m") != swarm::M_LEFT) return bad("a LEAVE after the card's issue not applied (the key LEFT, its card kept apart)");
    return true;
}

// ---- v9.6c: the selftest BR (mt-node's; directory-spec 5a.15, DIR-I64): X, a member in memory, holds m's card and m's ALIVE of
// incarnation 2. (1) n2 sends a DEAD of m of incarnation 1: X answers n2 with m's ALIVE of incarnation 2, once (the same again within
// a minute: nothing); n3's SUSPECT of incarnation 1: answered to n3; n2's after 61 s: answered again. (2) Y holds m LEFT at
// incarnation 1 (its LEAVE), m's card kept apart: m's ALIVE of incarnation 2 takes m ALIVE and its card back (v9.6a's headers
// keep the card apart). (3) (round 359, 5a.15 (2a)) the ALIVE is timed 5.0 s: n4's SUSPECT timed 9.0 s whose ticket m signed at
// 4.9 s: answered (the rule reads the ticket's time, m's own clock); n5's whose ticket is of 5.0 s and n6's DEAD whose ticket is
// of 59 s: not answered, counted, m still ALIVE at incarnation 2; n7's LEAVE of incarnation 1 timed 4.0 s: answered; n8's LEAVE of
// incarnation 0 timed 6.5 s: not answered (round 358's headers answer all five). (4) (round 361, 5a.15 (2b)) Z holds m's card; b1's
// SUSPECT of incarnation 1 (its ticket of 99.0 s) from n1 at 100.0 s and b2's (its ticket of 100.06 s) at 100.08 s, then m's ALIVE of
// incarnation 2 timed 100.05 s: m ALIVE. b1's SUSPECT again from n3 at 101.0 s and from n4 at 129.9 s: not answered (seen under 30 s
// before: the flood's own); from n5 at 130.5 s: answered to n5 with that ALIVE; from n5 at 140.0 s: not (a minute); from n6 at
// 141.0 s: answered; b2's again from n7 at 142.0 s: not answered and not counted ((2a): its ticket not before the ALIVE); m still
// ALIVE at incarnation 2 (v9.6c's headers answer none of them)
inline bool beaten_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "beaten-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    NodeConf cy = c; cy.key = "y0"; cy.seed = "beaten-selftest-y"; DirNode Y(cy); Y.publish(1.0); (void) Y.outbox();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    auto card = [&](DirNode & N, double t, uint64_t s, double issued) { Card y; y.key = "m"; y.block = 0; y.seq = s; y.issued = issued; y.life = 3600; const std::string cb = card_put(y);
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + N.spreader().id_of("m", s); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; N.on_message({ t, "n1", g, false }); (void) N.outbox(); };
    auto alive = [&](double at, uint32_t inc) { std::string e(1, (char) swarm::E_ALIVE); e += k32("m"); put_u(e, inc, 4); put_u(e, ms(at), 8); e.push_back((char) 3); e += std::string(32, '\0'); return e + sig("m", "DNILE-EV1" + e); };
    auto accuse = [&](uint8_t kind, double at, const std::string & acc, uint32_t inc, double tk_at = -1.0) { std::string tk; put_u(tk, ms(tk_at < 0 ? at - 1.0 : tk_at), 8); tk.push_back((char) 3); tk += sig("m", "DNILE-NB1" + k32("m") + k32(acc) + tk);   // (round 359: tk_at, the ticket's own time)
        std::string e(1, (char) kind); e += k32("m"); put_u(e, inc, 4); e += k32(acc); put_u(e, ms(at), 8); e += tk; return e + sig(acc, "DNILE-EV1" + e); };
    auto leave = [&](double at, uint32_t inc) { std::string e(1, (char) swarm::E_LEAVE); e += k32("m"); put_u(e, inc, 4); put_u(e, ms(at), 8); return e + sig("m", "DNILE-EV1" + e); };
    const std::string a2 = alive(5.0, 2);
    auto send_ev = [&](DirNode & N, double t, const std::string & from, const std::string & e) { N.on_message({ t, from, std::string(1, (char) swarm::F_EVENTS) + sid + std::string(1, '\1') + e, false });
        int got = 0; for (auto & o : N.outbox()) if (!o.raw && o.to_key == from && o.bytes.size() == HDR + 1 + a2.size() && (uint8_t) o.bytes[0] == swarm::F_EVENTS && o.bytes.compare(HDR + 1, a2.size(), a2) == 0) got++; return got; };
    X.on_tick(2.0); (void) X.outbox(); card(X, 3.0, 3, 2.5); send_ev(X, 6.0, "n1", a2);
    if (X.swarm().state_of("m") != swarm::M_ALIVE || X.swarm().inc_of("m") != 2) return bad("m's ALIVE of incarnation 2 not taken (the selftest's own frames)");
    if (send_ev(X, 10.0, "n2", accuse(swarm::E_DEAD, 4.0, "a1", 1)) != 1) return bad("a DEAD of a lower incarnation than the ALIVE held not answered to its sender with that ALIVE");
    if (X.swarm().state_of("m") != swarm::M_ALIVE) return bad("a DEAD of a lower incarnation than the ALIVE held taken");
    if (send_ev(X, 20.0, "n2", accuse(swarm::E_DEAD, 4.5, "a4", 1)) != 0) return bad("a sender answered twice about one key within a minute");
    if (send_ev(X, 21.0, "n3", accuse(swarm::E_SUSPECT, 4.6, "a5", 1)) != 1) return bad("a SUSPECT of a lower incarnation from another sender not answered");
    if (send_ev(X, 71.5, "n2", accuse(swarm::E_DEAD, 4.7, "a6", 1)) != 1) return bad("a sender not answered again after a minute");
    if (X.swarm().n_unbeaten != 0) return bad("a record whose mark is before the ALIVE held counted as unanswered");
    if (send_ev(X, 80.0, "n4", accuse(swarm::E_SUSPECT, 9.0, "a7", 1, 4.9)) != 1) return bad("a SUSPECT timed after the ALIVE held, its ticket signed before that ALIVE, not answered (the rule reads the ticket's time, the subject's own clock)");
    if (send_ev(X, 81.0, "n5", accuse(swarm::E_SUSPECT, 9.0, "a8", 1, 5.0)) != 0 || X.swarm().n_unbeaten != 1) return bad("a SUSPECT whose ticket is not older than the ALIVE held answered with that ALIVE, or not counted");
    if (send_ev(X, 82.0, "n6", accuse(swarm::E_DEAD, 60.0, "a9", 1, 59.0)) != 0 || X.swarm().n_unbeaten != 2) return bad("a DEAD whose ticket is newer than the ALIVE held answered with that ALIVE, or not counted");
    if (X.swarm().state_of("m") != swarm::M_ALIVE || X.swarm().inc_of("m") != 2) return bad("a record of a lower incarnation left unanswered was taken");
    if (send_ev(X, 83.0, "n7", leave(4.0, 1)) != 1) return bad("a LEAVE of a lower incarnation timed before the ALIVE held not answered");
    if (send_ev(X, 84.0, "n8", leave(6.5, 0)) != 0 || X.swarm().n_unbeaten != 3) return bad("a LEAVE of a lower incarnation timed after the ALIVE held answered with that ALIVE, or not counted");
    if (X.swarm().n_beaten_seen != 0) return bad("an answer to a record seen here for the first time counted as one to a record seen before");
    Y.on_tick(2.0); (void) Y.outbox(); card(Y, 3.0, 3, 2.5); send_ev(Y, 4.5, "n1", leave(4.0, 1)); Y.on_tick(4.6); (void) Y.outbox();
    if (Y.swarm().state_of("m") != swarm::M_LEFT || Y.view().count("m")) return bad("m's LEAVE not taken, its card not kept apart (the selftest's own frames)");
    send_ev(Y, 6.0, "n1", a2); Y.on_tick(6.1); (void) Y.outbox();
    if (Y.swarm().state_of("m") != swarm::M_ALIVE || !Y.view().count("m")) return bad("an ALIVE of a higher incarnation than a LEAVE held did not bring the key's card kept apart back");
    NodeConf cz = c; cz.key = "z0"; cz.seed = "beaten-selftest-z"; DirNode Z(cz); Z.publish(1.0); (void) Z.outbox();   // (4) (round 361, 5a.15 (2b))
    Z.on_tick(2.0); (void) Z.outbox(); card(Z, 3.0, 3, 2.5);
    const std::string s1 = accuse(swarm::E_SUSPECT, 99.9, "b1", 1, 99.0), s2 = accuse(swarm::E_SUSPECT, 100.07, "b2", 1, 100.06), a3 = alive(100.05, 2);
    auto send_z = [&](double t, const std::string & from, const std::string & e) { Z.on_message({ t, from, std::string(1, (char) swarm::F_EVENTS) + sid + std::string(1, '\1') + e, false });
        int got = 0; for (auto & o : Z.outbox()) if (!o.raw && o.to_key == from && o.bytes.size() == HDR + 1 + a3.size() && (uint8_t) o.bytes[0] == swarm::F_EVENTS && o.bytes.compare(HDR + 1, a3.size(), a3) == 0) got++; return got; };
    send_z(100.0, "n1", s1); send_z(100.08, "n2", s2);
    if (Z.swarm().state_of("m") != swarm::M_SUSPECT) return bad("(4) m's SUSPECTs not taken (the selftest's own frames)");
    send_z(100.1, "n1", a3);
    if (Z.swarm().state_of("m") != swarm::M_ALIVE || Z.swarm().inc_of("m") != 2) return bad("(4) m's ALIVE of incarnation 2 not taken (the selftest's own frames)");
    if (send_z(101.0, "n3", s1) != 0 || send_z(129.9, "n4", s1) != 0) return bad("a record seen here under 30 s before answered (the flood's own echo or repeat)");
    if (send_z(130.5, "n5", s1) != 1 || Z.swarm().n_beaten_seen != 1) return bad("a record seen here 30 s or more before, of a lower incarnation than the ALIVE held, not answered to its sender with that ALIVE (or not counted)");
    if (send_z(140.0, "n5", s1) != 0) return bad("a record seen before answered twice to one sender about one key within a minute");
    if (send_z(141.0, "n6", s1) != 1 || Z.swarm().n_beaten_seen != 2) return bad("a record seen before not answered to another sender");
    const uint64_t ub = Z.swarm().n_unbeaten;
    if (send_z(142.0, "n7", s2) != 0 || Z.swarm().n_unbeaten != ub) return bad("a record seen before whose ticket is not older than the ALIVE held answered, or counted as unanswered again");
    if (Z.swarm().state_of("m") != swarm::M_ALIVE || Z.swarm().inc_of("m") != 2) return bad("a record seen before was taken");
    return true;
}

// ---- v9.5w: the selftest DF (mt-node's; directory-spec 5a.10, DIR-I50 restated, DIR-I52, DIR-I53): X, a member in memory,
// takes n1 and n2 as neighbours (tickets of degree 3; they answer its probes, relay nothing and never answer a GRAFT: mutes, v9.5y:
// but for X's own card, 5a.12's ask, so that DF tests 5a.10's evidence alone) and
// p1 and q1 as passive keys (their cards from n1 at 2 s; q1 in n1's network). (1) X's view short: its 2 s fill's NEIGHBOR to p1
// carries X's card, and none goes to q1 (the guard would refuse it: one neighbour a network). (2) Its first minute took p1's and
// q1's cards: no ask outside; its second minute took nothing (n2's IHAVE of its own new card at 105 s, never answered): at its
// end X sends one passive key (outside its view) a SYNC_HASH, and nobody else one. (3) That key's digest names n2's new card and
// two others, issued at 100, 102 and 104 s; their GOSSIPs from it: at the next minute's end n1, which never named them, is
// dropped with a DISCONNECT; n2, which named its own (one left of three), kept. (4) Y, alone with six contacts, JOINs three and
// sends its card (a GOSSIP) to the three others at once; its next lone fan 5 s later JOINs those three and sends no card again
inline bool deaf_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "deaf-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    X.net_of = [](const std::string & k) { return k == "n1" || k == "q1" ? std::string("net-a") : std::string(); };
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    auto cardb = [](const std::string & k, uint64_t s, double issued) { Card y; y.key = k; y.block = 0; y.seq = s; y.issued = issued; y.life = 3600; return card_put(y); };
    auto gossip = [&](double t, const std::string & from, const std::string & k, uint64_t s, double issued) { const std::string cb = cardb(k, s, issued);
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, s); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t, from, g, false }); };
    X.on_tick(1.0); (void) X.outbox();
    for (int i = 0; i < 2; i++) { const std::string k = i ? "n2" : "n1";
        X.on_message({ 1.1 + 0.01 * i, k, std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(cardb(k, 2, 1.0)), false });
        std::string tk; put_u(tk, ms(1.2), 8); tk.push_back((char) 3); tk += sig(k, "DNILE-NB1" + k32(k) + k32("x0") + tk);
        X.on_message({ 1.2 + 0.01 * i, k, std::string(1, (char) swarm::F_TICKET) + sid + tk, false }); }
    gossip(2.0, "n1", "p1", 2, 1.5); gossip(2.0, "n1", "q1", 2, 1.5); X.on_message({ 2.1, "n1", std::string(1, (char) swarm::F_SHREPLY) + sid + std::string(1, '\2') + k32("p1") + k32("q1"), false });
    (void) X.outbox(); if (X.swarm().active_n() != 2 || X.swarm().passive_n() != 2 || !X.view().count("p1")) return bad("two neighbours and two passive keys with their cards not taken (the selftest's own frames)");
    Card xc; xc.key = "x0"; xc.block = 0; xc.seq = X.own_seq(); xc.issued = X.own_issued(); xc.life = 3600; const std::string xb = card_put(xc);   // (v9.5y, 5a.12: X's card as its neighbours hold it)
    auto own_card = [&](double t, const std::string & from) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of("x0", xc.seq); g.push_back('\0'); g.push_back((char) spread::K_CARD); put_u(g, xb.size(), 2); g += xb; X.on_message({ t, from, g, false }); };
    std::set<std::string> disc; int nb_card = 0, nb_bare = 0, nb_q1 = 0; std::vector<std::pair<double, std::string>> sync_to; std::vector<std::pair<std::string, std::string>> grafts;
    auto step = [&](double t) { X.on_tick(t); const std::vector<DirOut> out = X.outbox(); (void) X.events();
        for (auto & o : out) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_DISC) disc.insert(o.to_key);
            if (ty == swarm::F_NEIGHBOR && o.to_key == "p1") (o.bytes.size() > HDR + 3 ? nb_card : nb_bare)++;
            if (ty == swarm::F_NEIGHBOR && o.to_key == "q1") nb_q1++;
            if (ty == spread::F_SYNC_HASH) sync_to.push_back({ t, o.to_key });
            if (ty == spread::F_GRAFT && o.bytes.size() >= HDR + 40) grafts.push_back({ o.to_key, o.bytes.substr(HDR, 40) });
            if (ty == swarm::F_PING && o.bytes.size() >= HDR + 4 && (o.to_key == "n1" || o.to_key == "n2")) { std::string a = std::string(1, (char) swarm::F_ACK) + sid + o.bytes.substr(HDR, 4); a.push_back('\0'); X.on_message({ t + 0.02, o.to_key, a, false }); }   // (its probes answered)
            if (ty == spread::F_GRAFT && o.bytes.size() >= HDR + 40 && o.bytes.compare(HDR, 32, k32("x0")) == 0 && (o.to_key == "n1" || o.to_key == "n2")) own_card(t + 0.05, o.to_key); }   // (v9.5y, 5a.12: the ask for X's own card answered)
        (void) X.outbox(); (void) X.events(); };
    for (int i = 22; i <= 122; i++) step(0.5 * i);   // (to 61 s: its first minute)
    if (nb_card < 1 || nb_bare != 0) return bad("a short view's 2 s fill sent its NEIGHBOR to a passive key without our card (a member among mutes holds none of ours: SP1 at 20% mute)");
    if (nb_q1 != 0) return bad("a short view's 2 s fill asked a passive key its guard would refuse (one neighbour a network)");
    for (auto & s2 : sync_to) if (s2.second == "p1" || s2.second == "q1") return bad("a minute in which a card was taken new from a neighbour asked outside the view for a SYNC");
    { std::string b(1, '\1'); b += X.spreader().id_of("n2", 3); b.push_back('\0'); b.push_back((char) spread::K_CARD); X.on_message({ 105.0, "n2", std::string(1, (char) spread::F_IHAVE) + sid + b, false }); (void) X.outbox(); }   // n2 names its new card (issued 104 s); its GRAFTs never answered
    sync_to.clear(); for (int i = 123; i <= 242; i++) step(0.5 * i);   // (to 121 s: its second minute, nothing taken)
    std::string asked; { int pk = 0, other = 0; for (auto & s2 : sync_to) { if (s2.first < 120.9) continue; if (s2.second == "p1" || s2.second == "q1") { pk++; asked = s2.second; } else other++; }
      if (pk != 1 || other != 0) return bad("a deaf minute (nothing taken new) did not ask one member outside its view (a passive key) for a SYNC at its end, or asked another"); }
    { std::string dg; dg.push_back('\0'); dg.push_back('\1'); dg.push_back('\3');   // its digest: n2's card (104 s), m1 (100 s), m2 (102 s)
      const struct { const char * k; uint64_t s; double is; } e[] = { { "n2", 3, 104.0 }, { "m1", 5, 100.0 }, { "m2", 6, 102.0 } };
      for (auto & x : e) { dg += X.spreader().id_of(x.k, x.s); dg.push_back((char) spread::K_CARD); dg += dirmeet::b2b(cardb(x.k, x.s, x.is), 4); }
      grafts.clear(); X.on_message({ 121.3, asked, std::string(1, (char) spread::F_SYNC) + sid + dg, false }); (void) X.outbox();
      for (auto & x : e) gossip(121.5, asked, x.k, x.s, x.is); (void) X.outbox();
      if (!X.view().count("m1") || !X.view().count("m2") || X.view().at("n2").seq != 3) return bad("the cards an outside member's digest named not taken from it (the selftest's own frames)"); }
    for (int i = 243; i <= 362; i++) step(0.5 * i);   // (to 181 s: the next minute's end judges)
    { const std::vector<std::string> a = X.swarm().active(); const bool has1 = std::find(a.begin(), a.end(), "n1") != a.end(), has2 = std::find(a.begin(), a.end(), "n2") != a.end();
      if (has1 || !disc.count("n1")) return bad("a neighbour of degree 3 that never named three cards a SYNC brought, issued in three seconds after it came into the view, not dropped (with a DISCONNECT)");
      if (!has2 || disc.count("n2")) return bad("a neighbour that named one of the three (its own) dropped: two left unnamed are not three"); }
    {   NodeConf cy; cy.key = "y0"; cy.block = 0; cy.seed = "deaf-selftest-y"; DirNode Y(cy); for (int i = 1; i <= 6; i++) Y.contact("c" + std::to_string(i));
        std::map<std::string, int> joins, cards; auto take = [&](double t) { Y.on_tick(t); for (auto & o : Y.outbox()) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_JOIN) joins[o.to_key]++; if (ty == spread::F_GOSSIP && o.bytes.size() > HDR + 32 && o.bytes.compare(HDR, 32, k32("y0")) == 0) cards[o.to_key]++; } (void) Y.events(); };
        Y.publish(1.0); for (auto & o : Y.outbox()) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_JOIN) joins[o.to_key]++; if (ty == spread::F_GOSSIP && o.bytes.size() > HDR + 32 && o.bytes.compare(HDR, 32, k32("y0")) == 0) cards[o.to_key]++; }
        if (joins.size() != 3 || cards.size() != 3) return bad("a member alone with six contacts did not JOIN three and send its card to the three others at once");
        for (auto & j : joins) if (cards.count(j.first)) return bad("a contact JOINed was sent our card again by a GOSSIP");
        for (int i = 11; i <= 75; i++) take(0.1 * i);   // (to 7.5 s: its next lone fan at 6 s)
        if (joins.size() != 6) return bad("a member still alone after 5 s did not JOIN its next three contacts");
        for (auto & k : cards) if (k.second != 1) return bad("a contact sent our card twice in one start"); if (cards.size() != 3) return bad("a lone fan's card sent again to contacts that had it"); }
    return true;
}

// ---- v9.5x: the selftest RF (mt-node's; directory-spec 5a.11, DIR-I54): Y, a member alone, holds the cards of six of its eight
// contacts (c2, c4, c5, c7 reachable, c2 and c4 of one network; c1, c3 not): its three JOINs go to c2, c5 and c7 (the reachable
// ones of three networks), its card to c4 (the other reachable one), then to c1, c3, c6 and c8 in their order; Z, whose
// contacts' cards say none is reachable, JOINs its first three in their order (v9.5w's)
inline bool reach_first_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto fan = [&k32](DirNode & N, std::vector<std::string> & joins, std::vector<std::string> & cards, const std::string & me) {
        for (auto & o : N.outbox()) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_JOIN) joins.push_back(o.to_key);
            if (ty == spread::F_GOSSIP && o.bytes.size() > HDR + 32 && o.bytes.compare(HDR, 32, k32(me)) == 0) cards.push_back(o.to_key); } };
    auto give = [](DirNode & N, double t, const std::string & k, bool reach, const char * net) { Card x; x.key = k; x.block = 0; x.seq = 10; x.issued = t; x.life = 3600; x.reach = reach; x.net = net;
        const std::string cb = card_put(x); std::string g = std::string(1, (char) spread::F_GOSSIP) + N.swarm_sid() + N.spreader().id_of(k, 10); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb;
        N.on_message({ t, "p0", g, false }); (void) N.outbox(); (void) N.events(); };
    {   NodeConf c; c.key = "y0"; c.block = 0; c.seed = "reach-selftest-y"; DirNode Y(c); for (int i = 1; i <= 8; i++) Y.contact("c" + std::to_string(i));
        give(Y, 0.5, "c1", false, "11"); give(Y, 0.5, "c2", true, "12"); give(Y, 0.5, "c3", false, "13"); give(Y, 0.5, "c4", true, "12"); give(Y, 0.5, "c5", true, "15"); give(Y, 0.5, "c7", true, "17");
        if (Y.view().size() != 6) return bad("the contacts' cards not taken (the selftest's own frames)");
        Y.publish(1.0); std::vector<std::string> joins, cards; fan(Y, joins, cards, "y0");
        if (joins != std::vector<std::string>{ "c2", "c5", "c7" }) return bad("a member alone did not JOIN its reachable contacts of three networks first (their cards' field 14)");
        if (cards != std::vector<std::string>{ "c4", "c1", "c3", "c6", "c8" }) return bad("a member alone did not send its card to its other reachable contact first, then to the others in their order"); }
    {   NodeConf c; c.key = "z0"; c.block = 0; c.seed = "reach-selftest-z"; DirNode Z(c); for (int i = 1; i <= 4; i++) Z.contact("d" + std::to_string(i));
        give(Z, 0.5, "d1", false, "21"); give(Z, 0.5, "d2", false, "22");
        Z.publish(1.0); std::vector<std::string> joins, cards; fan(Z, joins, cards, "z0");
        if (joins != std::vector<std::string>{ "d1", "d2", "d3" } || cards != std::vector<std::string>{ "d4" }) return bad("a member with no reachable contact did not keep its contacts' order"); }
    return true;
}

// ---- v9.5x: the selftest NG (mt-node's; directory-spec 5a.11, DIR-I55): X, a member with five neighbours (n1..n5 of five networks,
// n1 and n3 young), taken by low NEIGHBORs: (1) j1's NEIGHBOR high, of n2's network (n2 not the newest): j1 taken, n2 disconnected,
// n5 kept; (2) j2's high, young, at a view holding two young keys: the newest young one (n3) leaves for it; (3) j3's high, young
// and of n4's network, at a view whose two young keys are others: refused, nobody moved; (4) j4's low, of n5's network: refused,
// nobody moved
inline bool guard_swap_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "guard-selftest-x"; DirNode X(c);
    X.net_of = [](const std::string & k) { if (k == "j1") return std::string("N2"); if (k == "j3") return std::string("N4"); if (k == "j4") return std::string("N5"); return k.size() == 2 && k[0] == 'n' ? std::string("N") + k[1] : "M" + k; };
    X.young_of = [](const std::string & k) { return k == "n1" || k == "n3" || k == "j2" || k == "j3"; };
    X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto nb = [&](double t, const std::string & k, bool high) { Card x; x.key = k; x.block = 0; x.seq = 10; x.issued = t; x.life = 3600; const std::string cb = card_put(x);
        std::string b(1, (char) (high ? 1 : 0)); put_u(b, cb.size(), 2); b += cb; X.on_message({ t, k, std::string(1, (char) swarm::F_NEIGHBOR) + sid + b, false });
        int yes = -1; std::set<std::string> disc; for (auto & o : X.outbox()) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_NREPLY && o.to_key == k && o.bytes.size() > HDR) yes = o.bytes[HDR] ? 1 : 0; if (ty == swarm::F_DISC) disc.insert(o.to_key); }
        (void) X.events(); return std::make_pair(yes, disc); };
    auto has = [&X](const char * k) { const std::vector<std::string> a = X.swarm().active(); return std::find(a.begin(), a.end(), k) != a.end(); };
    for (int i = 1; i <= 5; i++) if (nb(2.0 + 0.1 * i, "n" + std::to_string(i), false).first != 1) return bad("a low NEIGHBOR into a free slot refused (the selftest's own view)");
    if (X.swarm().active_n() != 5) return bad("the selftest's view not full");
    { auto r = nb(3.0, "j1", true); if (r.first != 1) return bad("a high NEIGHBOR whose network a neighbour other than the newest shares refused: the guard read before the move (D-07 seed 2's late newcomers)");
      if (r.second != std::set<std::string>{ "n2" } || has("n2") || !has("j1") || !has("n5")) return bad("a high NEIGHBOR held out by the network cap did not take the place of that network's neighbour (with a DISCONNECT), the newest kept"); }
    { auto r = nb(3.1, "j2", true); if (r.first != 1 || r.second != std::set<std::string>{ "n3" } || has("n3") || !has("n1") || !has("j2")) return bad("a young high NEIGHBOR at a view with two young keys did not take the newest young one's place"); }
    { auto r = nb(3.2, "j3", true); if (r.first != 0 || !r.second.empty() || X.swarm().active_n() != 5) return bad("a high NEIGHBOR that both caps hold out, each by another neighbour, taken or a neighbour moved"); }
    { auto r = nb(3.3, "j4", false); if (r.first != 0 || !r.second.empty() || !has("n5")) return bad("a low NEIGHBOR the guard refuses taken or a neighbour moved"); }
    if (X.stat().find(" nb_swapped=2") == std::string::npos) return bad("the moves not counted in dir status (nb_swapped)");
    return true;
}

// ---- v9.5x: the selftest CH (mt-node's; directory-spec 5a.11 (2), 10.1, DIR-I56): X holds the cards of m1..m8 (m1-m5 and m7
// reachable; m1, m2, m3 and m7 of one network) and m9's, a member that LEFT: its cache of 6, at most 2 a network: two of the four
// of that network, then m4 and m5, then m6 and m8 (m7's network full), no m9, every reachable one before the others; W, its
// contacts given with their hints' flags (w2 and w4 reachable, no card held), JOINs w2, w4 and w1, and sends its card to w3
inline bool cache_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "cache-selftest-x"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto give = [&](double t, const std::string & k, bool reach, const char * net) { Card x; x.key = k; x.block = 0; x.seq = 10; x.issued = t; x.life = 3600; x.reach = reach; x.net = net;
        const std::string cb = card_put(x); std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, 10); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb;
        X.on_message({ t, "p0", g, false }); (void) X.outbox(); (void) X.events(); };
    give(2.0, "m1", true, "31"); give(2.0, "m2", true, "31"); give(2.0, "m3", true, "31"); give(2.0, "m4", true, "34"); give(2.0, "m5", true, "35");
    give(2.0, "m6", false, "36"); give(2.0, "m7", true, "31"); give(2.0, "m8", false, "38"); give(2.0, "m9", true, "39");
    { std::string e(1, (char) swarm::E_LEAVE); std::string k = "m9"; k.resize(32, '\0'); e += k; put_u(e, 5, 4); put_u(e, (uint64_t) ((c.unix0 + 3.0) * 1000.0), 8); e += dirmeet::b2b("emu-sig|m9|DNILE-EV1" + e, 64);
      X.on_message({ 3.0, "p0", std::string(1, (char) swarm::F_EVENTS) + sid + std::string(1, '\1') + e, false }); (void) X.outbox(); (void) X.events(); }
    if (X.view().count("m9") || X.view().size() != 8) return bad("the cards or m9's LEAVE not taken (the selftest's own frames)");
    const std::vector<std::string> h = X.cache_hints(6, 2);
    if (h.size() != 6) return bad("the cache's choice not 6 hints when 7 fit its caps");
    int net31 = 0; bool other = false; for (auto & k : h) { if (k == "m9") return bad("a member that LEFT kept in the cache"); if (k == "m1" || k == "m2" || k == "m3" || k == "m7") net31++;
        const bool r = k != "m6" && k != "m8"; if (!r) other = true; else if (other) return bad("a reachable member after one that is not, in the cache's order"); }
    if (net31 != 2) return bad("more than the cap of one network in the cache, or fewer than it allows");
    if (std::find(h.begin(), h.end(), "m4") == h.end() || std::find(h.begin(), h.end(), "m5") == h.end() || std::set<std::string>{ h[4], h[5] } != std::set<std::string>{ "m6", "m8" }) return bad("the cache's choice did not keep the reachable members of other networks, then the others");
    if (X.cache_hints(6, 2) != h) return bad("the cache's order not the same twice");
    {   NodeConf cw; cw.key = "w0"; cw.block = 0; cw.seed = "cache-selftest-w"; DirNode W(cw); W.contact("w1"); W.contact("w2", true); W.contact("w3"); W.contact("w4", true);
        W.publish(1.0); std::vector<std::string> joins, cards;
        for (auto & o : W.outbox()) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0]; if (ty == swarm::F_JOIN) joins.push_back(o.to_key);
            if (ty == spread::F_GOSSIP && o.bytes.size() > HDR + 32 && o.bytes.compare(HDR, 32, k32("w0")) == 0) cards.push_back(o.to_key); }
        if (joins != std::vector<std::string>{ "w2", "w4", "w1" } || cards != std::vector<std::string>{ "w3" }) return bad("a contact's hint flag did not order the lone fan as a card's field 14 does"); }
    return true;
}

// ---- v9.5x: the selftest EN (mt-node's; directory-spec 5a.11 (4)): X with five neighbours n1..n5, of which n2, n3 and n4 relayed
// an item to it at 5.0, 5.2 and 5.1 s and n5 nothing: (1) n1's GOSSIP of m1's card, a key new to X: a GOSSIP of it at once to n3
// and n4 (the latest relayers), an IHAVE to n2 and n5 at the batch, nothing back to n1; (2) m1's newer card from n2: no GOSSIP,
// IHAVEs only; (3) twelve new keys' cards from n1 within 0.1 s: eagerly 8 of them (the burst), the others IHAVEs only; n5
// never sent one eagerly
inline bool news_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "news-selftest-x"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto card = [](const std::string & k, uint64_t seq, double t) { Card x; x.key = k; x.block = 0; x.seq = seq; x.issued = t; x.life = 3600; return card_put(x); };
    for (int i = 1; i <= 5; i++) { const std::string k = "n" + std::to_string(i); const std::string cb = card(k, 10, 2.0); std::string b(1, '\0'); put_u(b, cb.size(), 2); b += cb;
        X.on_message({ 2.0 + 0.1 * i, k, std::string(1, (char) swarm::F_NEIGHBOR) + sid + b, false }); }
    (void) X.outbox(); (void) X.events(); if (X.swarm().active_n() != 5) return bad("the selftest's five neighbours not taken");
    X.on_tick(3.0); (void) X.outbox();
    auto ihave_of = [&](double t, const std::string & from, const std::string & k) { std::string b(1, '\1'); b += X.spreader().id_of(k, 7); b.push_back('\1'); b.push_back((char) spread::K_CARD);
        X.on_message({ t, from, std::string(1, (char) spread::F_IHAVE) + sid + b, false }); (void) X.outbox(); (void) X.events(); };
    ihave_of(5.0, "n2", "z2"); ihave_of(5.2, "n3", "z3"); ihave_of(5.1, "n4", "z4");
    auto gossip = [&](double t, const std::string & from, const std::string & k, uint64_t seq) { const std::string cb = card(k, seq, t); std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, seq);
        g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t, from, g, false }); };
    auto sent = [&](const std::string & k, std::set<std::string> & gos, std::set<std::string> & ih) { for (auto & o : X.outbox()) { if (o.raw || o.bytes.size() < HDR + 32) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == spread::F_GOSSIP && o.bytes.compare(HDR, 32, k32(k)) == 0) gos.insert(o.to_key);
            if (ty == spread::F_IHAVE) { const size_t n = (uint8_t) o.bytes[HDR]; for (size_t i = 0; i < n; i++) if (o.bytes.compare(HDR + 1 + 42 * i, 32, k32(k)) == 0) ih.insert(o.to_key); } } (void) X.events(); };
    {   gossip(10.0, "n1", "m1", 20); std::set<std::string> gos, ih; sent("m1", gos, ih); X.on_tick(10.2); sent("m1", gos, ih);
        if (gos != std::set<std::string>{ "n3", "n4" }) return bad("a card of a key new to us not pushed at once to the two neighbours that relayed to us the latest");
        if (ih != std::set<std::string>{ "n2", "n5" }) return bad("the other neighbours of a new key's card not told by an IHAVE (its sender left out)"); }
    {   gossip(30.0, "n2", "m1", 40); std::set<std::string> gos, ih; sent("m1", gos, ih); X.on_tick(30.2); sent("m1", gos, ih);
        if (!gos.empty()) return bad("a newer card of a key held pushed eagerly (only news is)");
        if (ih.size() != 4 || ih.count("n2")) return bad("a newer card of a key held not told by IHAVEs"); }
    {   std::map<std::string, int> eager; int ih_only = 0; bool to5 = false;
        for (int i = 0; i < 12; i++) gossip(50.0 + 0.005 * i, "n1", "b" + std::to_string(i), 60);
        std::vector<DirOut> o1 = X.outbox(); X.on_tick(50.2); std::vector<DirOut> o2 = X.outbox(); o1.insert(o1.end(), o2.begin(), o2.end()); (void) X.events();
        for (int i = 0; i < 12; i++) { const std::string k = "b" + std::to_string(i); int g = 0; for (auto & o : o1) if (!o.raw && o.bytes.size() > HDR + 32 && (uint8_t) o.bytes[0] == spread::F_GOSSIP && o.bytes.compare(HDR, 32, k32(k)) == 0) { g++; if (o.to_key == "n5") to5 = true; }
            if (g) eager[k] = g; else ih_only++; }
        if (eager.size() != 8 || ih_only != 4) return bad("a burst of twelve new keys not bounded at eight pushed eagerly");
        if (to5) return bad("a card pushed eagerly to a neighbour that never relayed to us"); }
    return true;
}

// ---- v9.5x: the selftest SG (mt-node's; directory-spec 5c.8, DIR-I57): H, a head whose sources are s1, s2 and s3 (s2 a mute: it
// answers no GRAFT), holds a1..a5: (1) s2's TOP names a9, which H lacks: H GRAFTs it from s2, and 0.5 s later from another
// source, which gives it; (2) over 60 s of heartbeats, s1 and s3 answer every card H asks of them (s3's first answer lost) and
// s2 none: s2 replaced, said once in dir status (no_give=1), s1 and s3 kept
inline bool source_gives_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "hh"; c.block = 0; c.member = false; c.seed = "gives-selftest-h"; DirNode H(c); const std::string sid = H.swarm_sid();
    std::map<std::string, std::string> cards;   // id -> its card's bytes
    auto card = [&](const std::string & k, uint64_t seq) { Card x; x.key = k; x.block = 0; x.seq = seq; x.issued = 1.0; x.life = 3600; const std::string cb = card_put(x); const std::string id = H.spreader().id_of(k, seq); cards[id] = cb; return id; };
    auto gossip = [&](double t, const std::string & from, const std::string & id) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + id; g.push_back('\1'); g.push_back((char) spread::K_CARD);
        put_u(g, cards[id].size(), 2); g += cards[id]; H.on_message({ t, from, g, false }); };
    std::vector<std::string> a; for (int i = 1; i <= 5; i++) a.push_back(card("a" + std::to_string(i), 10)); const std::string a9 = card("a9", 10);
    H.want(1.0, 0, 3); (void) H.outbox(); for (auto & id : a) gossip(1.0, "p0", id); (void) H.outbox(); (void) H.events();
    if (H.view().size() != 5) return bad("the head did not take a1..a5 (the selftest's own frames)");
    H.set_sources(2.0, { "s1", "s2", "s3" }); (void) H.outbox();
    auto top = [&](double t, const std::string & from, int salt, const std::vector<std::string> & ids) { std::string b(1, (char) salt); put_u(b, 6, 2); put_u(b, 6, 2); b += std::string(16, '\0'); b.push_back((char) ids.size());
        for (auto & id : ids) b += id; H.on_message({ t, from, std::string(1, (char) view::F_TOP) + sid + b, false }); };
    top(2.1, "s1", 0, { a[0], a[1] }); top(2.1, "s1", 1, { a[2] }); top(2.1, "s3", 2, { a[3] }); top(2.1, "s3", 0, { a[4] }); top(2.1, "s2", 2, { a[3] });
    top(2.2, "s2", 1, { a[2], a9 });
    std::map<std::string, std::vector<std::string>> asked;   // a source -> the ids GRAFTed of it, in order
    auto grafts = [&]() { for (auto & o : H.outbox()) if (!o.raw && o.bytes.size() == HDR + 42 && (uint8_t) o.bytes[0] == spread::F_GRAFT) asked[o.to_key].push_back(o.bytes.substr(HDR, 40)); (void) H.events(); };
    grafts(); if (asked["s2"].empty() || asked["s2"].back() != a9) return bad("a card a source's TOP named and the head lacks not GRAFTed from that source (the selftest's own frames)");
    H.on_tick(2.75); grafts();
    std::string other; for (auto & k : { "s1", "s3" }) for (auto & id : asked[k]) if (id == a9) other = k;
    if (other.empty()) return bad("a listed card its source never gave not GRAFTed from another source 0.5 s later (a salt whose sources are mutes stays blind)");
    gossip(2.8, other, a9); if (!H.view().count("a9")) return bad("the other source's answer not taken");
    std::map<std::string, size_t> answered; bool lost3 = false;
    for (int k = 0; k < 600; k++) { const double t = 3.0 + 0.1 * k;
        if (k % 100 == 0) for (auto & s : { "s1", "s2", "s3" }) for (int salt = 0; salt < 3; salt++) { std::string b(1, (char) salt); put_u(b, 6, 2); put_u(b, 6, 2); b += std::string(16, '\0'); b.push_back('\0'); H.on_message({ t, s, std::string(1, (char) view::F_TOP) + sid + b, false }); }
        H.on_tick(t); grafts();
        for (auto & s : { "s1", "s3" }) { auto & v = asked[s]; for (size_t i = answered[s]; i < v.size(); i++) { if (std::string(s) == "s3" && !lost3 && v[i] != a9) { lost3 = true; continue; } if (cards.count(v[i])) gossip(t + 0.05, s, v[i]); } answered[s] = v.size(); } }
    const std::vector<std::string> src = H.sources();
    if (src.size() != 3 || src[0] != "s1" || src[2] != "s3") return bad("a source that answered what it was asked replaced (one answer lost: asked again)");
    if (src[1] == "s2") return bad("a source that gave none of the cards it listed and was asked kept after 60 s");
    if (H.stat().find(" no_give=1") == std::string::npos) return bad("the replacement not said in dir status (no_give)");
    return true;
}

// ---- v9.5x: the selftest DA (mt-node's; directory-spec 5a.11 (5)): X, alone with one passive key p1 that never answers a SYNC, holds
// the cards of m1..m4: its deaf minutes ask p1 at most once in 10 minutes, and the others in turn, never one twice; after 10
// minutes p1 may be asked again
inline bool deaf_ask_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "deafask-selftest-x"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto kk = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto gossip = [&](double t, const std::string & from, const std::string & k) { Card x; x.key = k; x.block = 0; x.seq = 10; x.issued = t; x.life = 3600; const std::string cb = card_put(x);
        std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, 10); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t, from, g, false }); (void) X.outbox(); (void) X.events(); };
    for (auto & k : { "p1", "m1", "m2", "m3", "m4" }) gossip(1.5, "p0", k);
    X.on_message({ 1.6, "p0", std::string(1, (char) swarm::F_SHREPLY) + sid + std::string(1, '\1') + kk("p1"), false }); (void) X.outbox(); (void) X.events();
    if (X.swarm().passive_n() != 1 || X.view().size() != 5) return bad("the passive key and the cards not taken (the selftest's own frames)");
    std::map<std::string, int> asked; std::vector<std::string> order;
    for (int i = 20; i <= 10000; i++) { const double t = 0.1 * i; X.on_tick(t);
        for (auto & o : X.outbox()) if (!o.raw && o.bytes.size() >= HDR && (uint8_t) o.bytes[0] == spread::F_SYNC_HASH && (o.to_key == "p1" || o.to_key[0] == 'm')) { asked[o.to_key]++; order.push_back(o.to_key); }
        (void) X.events();
        if (t <= 300.0 && asked["p1"] > 1) return bad("a deaf minute asked a passive key that gave nothing again within 10 minutes (an asked mute gives nothing: SP1 at 20% mute)"); }
    if (order.size() < 5) return bad("deaf minutes did not ask outside the view (the selftest's own frames)");
    std::set<std::string> first5(order.begin(), order.begin() + 5); if (first5.size() != 5) return bad("a deaf minute asked a member twice before it had asked each of the others it knows");
    if (asked["p1"] < 2) return bad("a member asked 10 minutes ago not asked again");
    return true;
}

// ---- v9.5y: the selftest OA (mt-node's; directory-spec 5a.12, DIR-I58): X, a member in memory, takes n1-n4 as neighbours (their
// tickets of degree 3, n4's of degree 1) and answers their PINGs; nothing is told or taken (a quiet swarm). n1 answers each GRAFT for
// X's card, n2 none (a mute), n3 relays an IHAVE every 20 s, n4 answers only the second GRAFT of each ask (the first lost): n2 is
// dropped with a DISCONNECT 35-45 s after it came, said in dir status (own_drop=1); n1 and n4 are asked once in 300 s and kept; n3
// is never asked; every ask is a GRAFT for X's key at sequence 0, none to a neighbour in the view under 10 s
inline bool own_ask_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "own-ask-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox(); const std::string sid = X.swarm_sid();
    auto k32 = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("emu-sig|" + k + "|" + m, 64); };
    auto ms = [&c](double t) { return (uint64_t) ((c.unix0 + t) * 1000.0); };
    X.on_tick(1.0); (void) X.outbox();
    const char * nbs[] = { "n1", "n2", "n3", "n4" };
    for (int i = 0; i < 4; i++) { const std::string k = nbs[i]; Card y; y.key = k; y.block = 0; y.seq = 2; y.issued = 1.0; y.life = 3600;
        X.on_message({ 1.1 + 0.01 * i, k, std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(card_put(y)), false });
        std::string tk; put_u(tk, ms(1.2), 8); tk.push_back((char) (i == 3 ? 1 : 3)); tk += sig(k, "DNILE-NB1" + k32(k) + k32("x0") + tk);
        X.on_message({ 1.2 + 0.01 * i, k, std::string(1, (char) swarm::F_TICKET) + sid + tk, false }); }
    (void) X.outbox(); (void) X.events(); if (X.swarm().active_n() != 4) return bad("four JOINs did not make four neighbours (the selftest's own frames)");
    Card xc; xc.key = "x0"; xc.block = 0; xc.seq = X.own_seq(); xc.issued = X.own_issued(); xc.life = 3600; const std::string xb = card_put(xc);   // (X's card as its neighbours hold it)
    auto own_card = [&](double t, const std::string & from) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of("x0", xc.seq); g.push_back('\0'); g.push_back((char) spread::K_CARD); put_u(g, xb.size(), 2); g += xb; X.on_message({ t, from, g, false }); };
    std::set<std::string> disc; std::map<std::string, int> grafts; double t_drop = -1; bool not_zero = false, early = false;
    for (int i = 12; i <= 3000; i++) { const double t = 0.1 * i;
        if (i % 200 == 0) { std::string b(1, '\1'); b += X.spreader().id_of("z" + std::to_string(i), 1); b.push_back('\0'); b.push_back((char) spread::K_CARD); X.on_message({ t, "n3", std::string(1, (char) spread::F_IHAVE) + sid + b, false }); }   // n3 relays an id every 20 s
        X.on_tick(t); const std::vector<DirOut> out = X.outbox();
        for (auto & o : out) { if (o.raw || o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
            if (ty == swarm::F_DISC) { disc.insert(o.to_key); if (o.to_key == "n2" && t_drop < 0) t_drop = t; }
            if (ty == swarm::F_PING && o.bytes.size() >= HDR + 4) { std::string a = std::string(1, (char) swarm::F_ACK) + sid + o.bytes.substr(HDR, 4); a.push_back('\0'); X.on_message({ t + 0.02, o.to_key, a, false }); }   // (its probes answered)
            if (ty == spread::F_GRAFT && o.bytes.size() == HDR + 42 && o.bytes.compare(HDR, 32, k32("x0")) == 0) {
                if (o.bytes.compare(HDR + 32, 8, std::string(8, '\0')) != 0) not_zero = true; if (t < 1.1 + 10.0) early = true;
                const int g = ++grafts[o.to_key]; if (o.to_key == "n1" || (o.to_key == "n4" && g % 2 == 0)) own_card(t + 0.05, o.to_key); } }
        (void) X.outbox(); (void) X.events(); }
    const std::vector<std::string> a = X.swarm().active(); auto has = [&a](const char * k) { return std::find(a.begin(), a.end(), std::string(k)) != a.end(); };
    if (has("n2") || !disc.count("n2")) return bad("a mute neighbour in a quiet swarm (it answers no ask for our own card) not dropped with a DISCONNECT");
    if (t_drop - 1.11 < 34.9 || t_drop - 1.11 > 45.2) return bad("a mute neighbour not dropped 35-45 s after it came (three asks 10 s apart, each unanswered 5 s)");
    if (grafts["n2"] != 6) return bad("an unanswered ask not sent twice (its repeat at 2.5 s), or a neighbour asked again once dropped");
    if (!has("n1") || !has("n3") || !has("n4") || disc.size() != 1) return bad("a neighbour that answered an ask or its repeat, or relayed, dropped");
    if (grafts["n1"] != 1 || grafts["n4"] != 2) return bad("a neighbour that answered asked again within 10 minutes");
    if (grafts["n3"] != 0) return bad("a neighbour that relayed in the last minute asked");
    if (not_zero || early) return bad("an ask that is not a GRAFT of our key at sequence 0, or one before 10 s in the view");
    if (X.stat().find(" own_drop=1") == std::string::npos) return bad("the drop not said in dir status (own_drop)");
    return true;
}

// ---- v9.5y: the selftest CS (mt-node's; directory-spec 10.8 (3), DIR-I59): Y, a member alone with four contacts that never answer and
// one known device k9: its lone fans JOIN c1-c3, then c4 (with c1 and c2) 5 s later; it searches (a WHO to k9) only once each contact
// was JOINed and that JOIN's wait ran out, never before; Z, the same with no known device, sends its first DHT lookup then
inline bool spent_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    for (int z = 0; z < 2; z++) {
        NodeConf c; c.key = z ? "z0" : "y0"; c.block = 0; c.seed = z ? "spent-selftest-z" : "spent-selftest-y"; DirNode Y(c); for (int i = 1; i <= 4; i++) Y.contact("c" + std::to_string(i)); if (!z) Y.know("k9");
        std::set<std::string> joined; double t_all = -1, t_search = -1;
        auto look = [&](double t) { for (auto & o : Y.outbox()) { if (o.raw) continue;
                if (o.to_key == DHT_KEY && !o.bytes.empty() && o.bytes[0] == 'G' && t_search < 0) t_search = t;
                if (o.bytes.size() < HDR) continue; const uint8_t ty = (uint8_t) o.bytes[0];
                if (ty == swarm::F_JOIN) { joined.insert(o.to_key); if (joined.size() == 4 && t_all < 0) t_all = t; }
                if (ty == T_WHO && o.to_key == "k9" && t_search < 0) t_search = t; } (void) Y.events(); };
        Y.publish(1.0); look(1.0);
        for (int i = 11; i <= 400; i++) { const double t = 0.1 * i; Y.on_tick(t); look(t); }
        if (t_all < 0) return bad("a member alone did not JOIN each of its four contacts in its lone fans (the selftest's own frames)");
        if (t_search < 0) return bad(z ? "a member alone with no known device that JOINed each of its contacts once never looked up the DHT (a cache whose every member is gone kept it alone)" : "a member alone that JOINed each of its contacts once never searched (a WHO to its known device): a cache whose every member is gone kept it alone");
        if (t_search < t_all + 4.9) return bad("a member alone searched before each contact was JOINed and its JOIN's wait ran out"); }
    return true;
}

// ---- v9.5s: the selftest GB (mt-node's; directory-spec 5a.5, DIR-I46): X, a member in memory, measured (MPING) by h3 at
// 50 s, h1 at 650 s and h2 at 655 s, its host's sessions up to h1 and h3 only: its goodbye at 700 s goes as an UPDATE to h1
// alone (h2's session down: none opened; h3's measure 650 s old). Y, measured by 40 keys, sends it to the newest 32. H, a
// head that holds X's card, takes that UPDATE from X (not its source) and drops the card
inline bool bye_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto mping = [](DirNode & n, double t, const std::string & from) { n.on_message({ t, from, std::string(1, (char) view::F_MPING) + n.swarm_sid() + std::string(8, 'n'), false }); (void) n.outbox(); };
    auto byes = [](const std::vector<DirOut> & out, std::set<std::string> & to, std::string & body) {
        for (auto & o : out) if (!o.raw && o.bytes.size() > HDR + 1 && (uint8_t) o.bytes[0] == view::F_UPDATE && (uint8_t) o.bytes[HDR] == 1 && (uint8_t) o.bytes[HDR + 1] == swarm::E_LEAVE) { to.insert(o.to_key); body = o.bytes; } };
    NodeConf c; c.key = "x0"; c.block = 0; c.seed = "bye-selftest-x"; DirNode X(c); X.publish(1.0); (void) X.outbox();
    X.up_of = [](const std::string & k) { return k == "h1" || k == "h3"; };
    mping(X, 50.0, "h3"); mping(X, 650.0, "h1"); mping(X, 655.0, "h2");
    X.leave(700.0); std::set<std::string> to; std::string upd; byes(X.outbox(), to, upd);
    if (to.count("h2")) return bad("a goodbye sent to a key whose session is down (a goodbye opens no session)");
    if (to.count("h3")) return bad("a goodbye sent to a key that measured the member 650 s before (10 minutes at most)");
    if (to.size() != 1 || !to.count("h1") || X.bye_direct() != 1) return bad("a goodbye not sent straight to the key that measured the member with its session up");
    NodeConf cy; cy.key = "y0"; cy.block = 0; cy.seed = "bye-selftest-y"; DirNode Y(cy); Y.publish(1.0); (void) Y.outbox();
    Y.up_of = [](const std::string &) { return true; };
    for (int i = 0; i < 40; i++) mping(Y, 10.0 + i, "k" + std::to_string(i));
    Y.leave(100.0); std::set<std::string> ty; std::string uy; byes(Y.outbox(), ty, uy);
    if (ty.size() != 32 || ty.count("k7") || !ty.count("k8") || !ty.count("k39")) return bad("a member measured by 40 keys did not send its goodbye to the newest 32");
    NodeConf ch; ch.key = "hh"; ch.block = 0; ch.member = false; ch.seed = "bye-selftest-h"; DirNode H(ch); const std::string sid = H.swarm_sid();
    H.want(1.0, 0, 3); (void) H.outbox(); (void) H.events();
    { Card x; x.key = "x0"; x.block = 0; x.seq = 10; x.issued = 600.0; x.life = 3600; const std::string cb = card_put(x);
      std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + H.spreader().id_of("x0", 10); g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb;
      H.on_message({ 600.0, "s1", g, false }); (void) H.outbox(); }
    if (!H.view().count("x0")) return bad("the head did not take x0's card (the selftest's own frame)");
    H.on_message({ 700.05, "x0", upd, false }); (void) H.outbox();
    if (H.view().count("x0")) return bad("a head did not drop a member's card on its LEAVE sent straight from it as an UPDATE");
    return true;
}

// ---- v9.5r: the selftest AF (mt-node's; directory-spec 12.10): a head core in memory, three sources given, one answers:
// measured; its three sources leave: still measured; reaching none, its fresh search (it had joined) looks up more than the
// 16 main points (every point, the daytime regions' too) and says it found none
inline bool fresh_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "h0"; c.block = 0; c.member = false; c.seed = "fresh-selftest"; DirNode T(c); const std::string sid = T.swarm_sid();
    T.want(1.0, 0, 3); T.set_sources(1.0, { "s1", "s2", "s3" }); (void) T.outbox(); (void) T.events();
    std::string hb = std::string(1, (char) view::F_TOP) + sid; hb.push_back('\0'); put_u(hb, 5, 2); put_u(hb, 5, 2); hb += std::string(16, '\0'); hb.push_back('\0');   // a heartbeat: salt 0, 5 members, 5 with room
    T.on_message({ 2.0, "s1", hb, false }); (void) T.outbox();
    for (const char * k : { "s1", "s2", "s3" }) T.observer().key_gone(2.2, k);
    (void) T.outbox(); avail::Conf ac;
    { const avail::Block b0 = T.avail_block(2.3, ac); if (!b0.measured || b0.reached != 0 || b0.searched_none) return bad("a block whose three sources left is no longer measured (12.1: once)"); }
    int g = 0; bool none = false;
    for (double t = 2.4; t < 120.0 && !none; t += 0.1) { T.on_tick(t);
        for (auto & o : T.outbox()) if (!o.raw && o.to_key == DHT_KEY && o.bytes.size() == 21 && o.bytes[0] == 'G') { g++; std::string a = "g" + o.bytes.substr(1, 20); put_u(a, 0, 2); T.on_message({ t, DHT_KEY, a, false }); }
        (void) T.outbox(); (void) T.events(); none = T.avail_block(t, ac).searched_none; }
    if (!none || g <= 16) return bad("a head that had joined, reaching none, did not look up every point and say it found none");
    return true;
}

// ---- round 1006: the selftest M1006 (mt-node's; directory-spec 12.4's "a drop ends the episode", DIR-I164): a head core
// wanting a block with no holder (every lookup answered empty) says none; dropped and wanted again 5 s after that search's
// end: running at once, no lookup until 30 s after the end, then a search to its end and none again; dropped and wanted
// again 60 s after the second end: a lookup within 1 s. Before round 1006 the want again said none at once
inline bool episode_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "h0"; c.block = 0; c.member = false; c.seed = "episode-selftest"; DirNode T(c); avail::Conf ac;
    auto run = [&](double t0, double t1, double & t_g, double & t_none) {   // ticks every 0.1 s, every DHT lookup answered empty; true at the first none
        t_g = -1; t_none = -1;
        for (double t = t0; t < t1; t += 0.1) { T.on_tick(t);
            for (auto & o : T.outbox()) if (!o.raw && o.to_key == DHT_KEY && o.bytes.size() == 21 && o.bytes[0] == 'G') { if (t_g < 0) t_g = t; std::string a = "g" + o.bytes.substr(1, 20); put_u(a, 0, 2); T.on_message({ t, DHT_KEY, a, false }); }
            (void) T.outbox(); (void) T.events(); if (T.avail_block(t, ac).searched_none) { t_none = t; return true; } }
        return false; };
    T.want(1.0, 0, 3); double g1, n1, g2, n2, g3, n3;
    if (!run(1.0, 300.0, g1, n1) || g1 < 0) return bad("a head core wanting a block with no holder never said none (the selftest's own frame)");
    T.unwant(n1 + 1.0); (void) T.outbox(); T.want(n1 + 5.0, 0, 3);
    if (T.avail_block(n1 + 5.0, ac).searched_none) return bad("dropped and wanted again: none at once, its last episode's empty search kept (12.4: a drop ends the episode)");
    if (!run(n1 + 5.0, n1 + 300.0, g2, n2) || g2 < 0) return bad("wanted again: no new search to its end, or none never said again");
    if (g2 < n1 + 30.0 - 0.05) return bad("wanted again 5 s after an empty search: a lookup before 30 s after its end (DIR-I164)");
    if (g2 > n1 + 31.0) return bad("wanted again 5 s after an empty search: no lookup within 1 s of the 30 s");
    if (n2 <= g2) return bad("none said again before the new search ran");
    T.unwant(n2 + 1.0); (void) T.outbox(); T.want(n2 + 60.0, 0, 3);
    if (!run(n2 + 60.0, n2 + 400.0, g3, n3) || g3 < 0 || g3 > n2 + 61.0) return bad("wanted again 60 s after an empty search: no lookup within 1 s");
    return true;
}

// ---- v9.5q: the selftest TN (mt-node's; directory-spec 5.1c): T, a head core of block 0 marked as the thin swarm's helper
// (reachable), holds two cards of block 0 by GOSSIP: it announces block 0's 16 points and answers a Q of one of them with
// one of the two cards; M, a member with no device known, takes the card a Q's answer gives as its first entry and sends
// that entry a WHO and its JOIN
inline bool thin_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto card = [](const std::string & k, uint64_t seq) { Card x; x.key = k; x.block = 0; x.seq = seq; x.issued = 1.0; x.life = 3600; return card_put(x); };
    dirmeet::Drbg r; r.seed("thin-selftest"); const std::string model = std::string(16, 'E');   // (blk_of(0): the stand-in's model, layers 0 to 0)
    NodeConf tc; tc.key = "t0"; tc.block = 0; tc.member = false; tc.reachable = true; tc.thin_helper = true; tc.seed = "thin-selftest-t"; DirNode T(tc);
    T.know("a1"); T.know("a2"); T.want(1.0, 0, 3); (void) T.outbox(); const std::string sid = T.swarm_sid();   // (known devices: the Observer's prune keeps their cards, as it keeps its ranked set's in the emulator)
    for (const char * k : { "a1", "a2" }) { const std::string cb = card(k, 3); std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + T.spreader().id_of(k, 3);
        g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; T.on_message({ 1.5, "a1", g, false }); }
    (void) T.outbox();
    if (!T.view().count("a1") || !T.view().count("a2")) return bad("the helper did not hold the two cards (the selftest's own frames)");
    T.on_tick(2.0); int pn = 0; for (auto & o : T.outbox()) if (!o.raw && o.to_key == DHT_KEY && o.bytes.size() == 21 && o.bytes[0] == 'P') pn++;
    if (pn != 16) return bad("the helper did not announce its block's 16 points");
    const uint32_t day = (uint32_t) ((tc.unix0 + 3.0) / 86400.0); const std::string point = dirmeet::meet_key(model, 0, 0, (uint16_t) tc.region, day, 3);
    uint8_t e_sk[32], E[32]; dirmeet::one_time(r, e_sk, E);
    const std::string q = dirmeet::q_make(e_sk, point, dirmeet::q_body(model, 0, 0, day), r.bytes(dirmeet::Q_SIZE - 72));
    T.on_message({ 3.0, "9|asker", q, true }); std::string ans; for (auto & o : T.outbox()) if (o.raw && o.to_key == "9|asker") ans = o.bytes;
    if (ans.empty() || ans.size() > q.size()) return bad("the helper did not answer a Q of its block's point (or answered with more bytes than the Q)");
    std::string got; if (!dirmeet::a_open(ans, e_sk, point, got)) return bad("the helper's answer does not open");
    crypto_wipe(e_sk, 32);
    { size_t at = 0; Card x; if (!card_get(got, at, x) || (x.key != "a1" && x.key != "a2")) return bad("the helper's answer is not a card of its view"); }
    NodeConf mc; mc.key = "m0"; mc.block = 0; mc.seed = "thin-selftest-m"; DirNode M(mc);
    M.publish(1.0); std::string gpoint; for (auto & o : M.outbox()) if (!o.raw && o.to_key == DHT_KEY && o.bytes.size() == 21 && o.bytes[0] == 'G') { gpoint = o.bytes.substr(1, 20); break; }
    if (gpoint.empty()) return bad("a member alone with no device known did not look its points up");
    const std::string addr = "7|h1"; std::string g = "g" + gpoint; put_u(g, 1, 2); g.push_back((char) addr.size()); g += addr;
    M.on_message({ 1.2, DHT_KEY, g, false }); std::string mq; for (auto & o : M.outbox()) if (o.raw && o.to_key == addr) mq = o.bytes;
    if (mq.size() != dirmeet::Q_SIZE) return bad("the member sent no Q to the address the DHT gave");
    std::string body; if (!dirmeet::q_open(mq, gpoint, body)) return bad("the member's Q does not open under its point (the selftest's own holder)");
    uint8_t h_sk[32], H[32]; dirmeet::one_time(r, h_sk, H);
    const std::string a = dirmeet::a_make(h_sk, (const uint8_t *) mq.data(), gpoint, card("h1", 4)); crypto_wipe(h_sk, 32);
    M.on_message({ 1.4, addr, a, true }); int who = 0, join = 0;
    for (auto & o : M.outbox()) if (!o.raw && o.to_key == "h1" && o.bytes.size() > HDR) { if ((uint8_t) o.bytes[0] == T_WHO) who++; if ((uint8_t) o.bytes[0] == swarm::F_JOIN) join++; }
    if (who != 1 || join != 1) return bad("a member's lone entry from a Q not asked WHO and JOINed");
    return true;
}

// ---- v9.5p: the selftest TH's DirNode part (mt-node's; update-trust-spec 4d, UT-I11): a member in memory with a host check
// that takes a timestamp holding "GOOD-HEAD": a head it takes kept; one it refuses, one whose speaker's signature is
// forged and one 25 hours old not kept; 300 speakers' heads: 256 kept (the oldest out)
inline bool heads_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.member = true; c.seed = "heads-selftest"; DirNode X(c); X.publish(1.0); (void) X.outbox();
    X.item_ok = [](uint8_t k, const std::string & w) { return k == spread::K_HEAD && w.find("GOOD-HEAD") != std::string::npos; };
    auto item = [](const std::string & spk, uint64_t tms, const std::string & ts, bool forge) { std::string k = spk; k.resize(32, '\0'); std::string r = "DNTH1" + k; put_u(r, tms, 8); put_u(r, ts.size(), 2); r += ts;
        return r + dirmeet::b2b("emu-sig|" + (forge ? std::string("someone") : spk) + "|" + std::string("DNILE-HEAD1") + r, 64); };
    const uint64_t ms = (uint64_t) ((c.unix0 + 2.0) * 1000.0);
    auto heads = [&]() { size_t n = 0; for (auto & it : X.spreader().items()) if (it.second.kind == spread::K_HEAD) n++; return n; };
    if (!X.offer_item(2.0, spread::K_HEAD, item("s1", ms, "{GOOD-HEAD}", false))) return bad("a head the host's check takes not kept");
    if (X.offer_item(2.1, spread::K_HEAD, item("s2", ms, "{A-BAD-HEAD}", false))) return bad("a head the host's check refuses kept");
    if (X.offer_item(2.2, spread::K_HEAD, item("s3", ms, "{GOOD-HEAD}", true))) return bad("a head whose speaker's signature is forged kept");
    if (X.offer_item(2.3, spread::K_HEAD, item("s4", ms - 90000000ull, "{GOOD-HEAD}", false))) return bad("a head 25 hours old kept");
    if (heads() != 1) return bad("not one head kept");
    for (int i = 0; i < 300; i++) X.offer_item(3.0 + 0.001 * i, spread::K_HEAD, item("p" + std::to_string(i), ms + 1000 + (uint64_t) i, "{GOOD-HEAD}", false));
    if (heads() != 256) return bad("not 256 heads kept a swarm");
    return true;
}

// ---- v9.5p: the selftest UN's DirNode part (mt-node's; directory-spec 14.2, DIR-I42): unit 1's core in memory, its own
// card a run of units 0-2; a span-1 stand-in card is v9's bytes, a span rides in the last byte; a run card of units 0-2 by
// GOSSIP taken, one of 9 units refused (run_big), one of units 2-3 refused (another block); a JOIN with this unit's own
// card and one with a run card holding it each take a slot (the gate, DIR-I38)
inline bool units_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 1; c.member = true; c.seed = "units-selftest"; c.run0 = 0; c.span = 3; DirNode X(c);
    X.publish(1.0); (void) X.outbox();
    auto card = [](const std::string & k, uint16_t blk, uint8_t span, uint64_t seq) { Card x; x.key = k; x.block = blk; x.span = span; x.seq = seq; x.issued = (double) seq; x.life = 3600; return card_put(x); };
    { Card y; y.key = "q"; y.block = 4; size_t at = 0; Card z; const std::string b1 = card_put(y); if (!card_get(b1, at, z) || z.span != 1 || b1.back() != 0) return bad("a span-1 card's stand-in bytes are not v9's (its last byte)");
      y.span = 9; y.obs = true; at = 0; const std::string b9 = card_put(y); if (!card_get(b9, at, z) || z.span != 9 || !z.obs || b9.size() != b1.size()) return bad("a run's span not carried in the stand-in's last byte"); }
    const std::string sid = X.swarm_sid(); double t = 30.0;
    auto gossip = [&](const std::string & k, uint64_t seq, const std::string & cb) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, seq);
        g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t += 0.1, "p1", g, false }); (void) X.outbox(); };
    gossip("m1", 11, card("m1", 0, 3, 11)); if (!X.view().count("m1")) return bad("a run card of units 0-2 not taken by unit 1's core");
    gossip("m9", 12, card("m9", 0, 9, 12)); if (X.view().count("m9") || X.run_big() != 1) return bad("a run card of 9 units taken, or not counted run_big");
    gossip("m2", 13, card("m2", 2, 2, 13)); if (X.view().count("m2") || X.other_block() != 1) return bad("a run card of units 2-3 taken by unit 1's core");
    auto join = [&](const std::string & k, const std::string & cb) { X.on_message({ t += 0.1, k, std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(cb), false }); (void) X.outbox(); };
    join("m3", card("m3", 1, 1, 14)); if (!X.view().count("m3") || X.swarm().active_n() != 1) return bad("a JOIN with this unit's own card refused");
    join("m4", card("m4", 0, 2, 15)); if (!X.view().count("m4") || X.swarm().active_n() != 2) return bad("a JOIN with a run card holding this unit refused by the gate");
    return true;
}

// ---- v9.5o: the selftest BK (mt-node's; directory-spec 5b.2, DIR-I39): one member in memory holding m1's card of its
// block; m1's newer card of another block, by GOSSIP and by JOIN, is refused, the held card untouched, the id not wanted
// again; a newer card of this block still taken
inline bool block_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    NodeConf c; c.key = "x0"; c.block = 0; c.member = true; c.seed = "block-selftest"; DirNode X(c);
    X.publish(1.0); (void) X.outbox();
    auto card = [](const std::string & k, uint16_t blk, uint64_t seq) { Card x; x.key = k; x.block = blk; x.seq = seq; x.issued = (double) seq; x.life = 3600; return card_put(x); };   // (issued at its sequence's second: past 5b's 10 s between a key's cards)
    const std::string sid = X.swarm_sid(); double t = 30.0;
    auto gossip = [&](const std::string & from, const std::string & k, uint64_t seq, const std::string & cb) { std::string g = std::string(1, (char) spread::F_GOSSIP) + sid + X.spreader().id_of(k, seq);
        g.push_back('\1'); g.push_back((char) spread::K_CARD); put_u(g, cb.size(), 2); g += cb; X.on_message({ t += 0.1, from, g, false }); (void) X.outbox(); };
    auto held = [&](uint16_t blk, uint64_t seq) { auto it = X.view().find("m1"); return it != X.view().end() && it->second.block == blk && it->second.seq == seq; };
    gossip("p1", "m1", 11, card("m1", 0, 11)); if (!held(0, 11)) return bad("a card of this block not taken (the selftest's own frame)");
    gossip("p1", "m1", 20, card("m1", 1, 20)); if (!held(0, 11)) return bad("a newer card of another block by GOSSIP replaced this block's card of the key");
    if (X.wants_id("m1", 20)) return bad("the id of another block's card still wanted");
    { const std::string cb = card("m9", 1, 21); X.on_message({ t += 0.1, "m9", std::string(1, (char) swarm::F_JOIN) + sid + std::string(1, (char) 6) + lp(cb), false }); (void) X.outbox(); }
    if (!held(0, 11) || X.view().count("m9") || X.swarm().active_n() != 0) return bad("a JOIN with another block's card was stored or took a slot");
    if (X.other_block() != 2) return bad("the other block's cards not counted (2)");
    gossip("p1", "m1", 22, card("m1", 0, 22)); if (!held(0, 22)) return bad("a newer card of this block not taken after the other block's");
    return true;
}

// ---- the selftest HV's second half (mt-node's; directory-spec 5c): a swarm of 12 DirNodes and one head in memory with the
// emulator's stand-ins (cards, signatures; 6 networks), messages 5 to 15 ms, ticks of 0.1 s: the members form their swarm and
// spread their cards; the head draws three sources from three networks by SAMPLE through its three given entries, observes
// them, ranks and measures the members, and keeps a view ordered by its measure; a member serves at most 6 observers; a
// source that dies is replaced within 40 s. The protocol's run, not the network's (the emulator's cases are that)
inline bool head_selftest(std::string & why) {
    struct M { double t; std::string from, to, bytes; };
    const int N = 12; std::vector<std::unique_ptr<DirNode>> v; std::map<std::string, int> idx; std::vector<M> q; double now = 0; long step = 0; std::set<std::string> down;
    auto bad = [&](const char * w) { why = w; return false; };
    auto net = [](const std::string & k) { return std::to_string(1 + (k.size() > 1 ? (k[1] - '0') % 6 : 0) + 6 * (k[0] == 'h')); };
    for (int i = 0; i <= N; i++) {
        NodeConf c; c.key = i < N ? "m" + std::string(1, (char) ('0' + i % 10)) + std::string(i >= 10 ? 1 : 0, 'x') : "h0"; c.block = 0; c.member = i < N; c.seed = "head-selftest-" + std::to_string(i); c.net = net(c.key);
        v.emplace_back(new DirNode(c)); idx[c.key] = i; v.back()->net_of = net;
    }
    auto pump = [&](double until) {
        while (now < until) {
            step++; now = 0.01 * (double) step; std::vector<M> due, rest; for (auto & m : q) (m.t <= now ? due : rest).push_back(m); q.swap(rest);
            for (auto & m : due) { auto it = idx.find(m.to); if (it == idx.end() || down.count(m.to) || down.count(m.from)) continue; v[(size_t) it->second]->on_message({ now, m.from, m.bytes, false }); }
            if (step % 10 == 0) for (size_t i = 0; i < v.size(); i++) if (!down.count(v[i]->conf().key)) v[i]->on_tick(now);
            for (size_t i = 0; i < v.size(); i++) { const std::string me = v[i]->conf().key; for (auto & o : v[i]->outbox()) { if (o.raw || o.to_key == DHT_KEY) continue;
                const uint64_t h = dirmeet::get_le((const uint8_t *) dirmeet::b2b(me + "|" + o.to_key).data(), 8); q.push_back({ now + 0.005 + (double) (h % 11) / 1000.0, me, o.to_key, o.bytes }); } (void) v[i]->events(); }
        }
    };
    for (int i = 0; i < N; i++) for (int j = 1; j <= 3; j++) v[(size_t) i]->contact(v[(size_t) ((i + j) % N)]->conf().key);
    for (int i = 0; i < N; i++) v[(size_t) i]->publish(0.01 * i);
    pump(10.0);
    DirNode & H = *v[(size_t) N]; for (int j = 0; j < 3; j++) H.contact(v[(size_t) (4 * j)]->conf().key);
    H.want(now, 0, 3); pump(now + 40.0);
    for (int i = 0; i < N; i++) if (v[(size_t) i]->view().size() < (size_t) N - 1) return bad("the members did not spread every card in 50 s");
    const auto src = H.sources(); std::set<std::string> sn, sk; for (auto & k : src) { if (k.empty()) return bad("the head has not three sources after 40 s"); sk.insert(k); sn.insert(net(k)); }
    if (sk.size() != 3 || sn.size() != 3) return bad("the head's three sources are not three keys of three networks");
    const auto P = H.ranked(); if (P.size() < 10) return bad("the head's ranked set holds fewer than 10 of the 12 members");
    const auto hv = H.head_view(); if (hv.empty() || hv.size() > 32) return bad("the head's view is empty or over 32");
    for (size_t j = 0; j + 1 < hv.size(); j++) { const double x = H.observer().rtt(hv[j]), y = H.observer().rtt(hv[j + 1]); if (x < 0 || (y >= 0 && x > y + 1e-12)) return bad("the head's view is not ordered by its own measure (or a member of it is unmeasured after 40 s)"); }
    for (int i = 0; i < N; i++) if (v[(size_t) i]->observers_n() > 6) return bad("a member serves more than 6 observers");
    const std::string dead = src[1]; down.insert(dead); pump(now + 40.0);
    const auto src2 = H.sources(); for (auto & k : src2) if (k == dead) return bad("a dead source was not replaced within 40 s");
    for (auto & k : src2) if (k.empty()) return bad("a dead source's slot is empty 40 s after");
    return true;
}

// ---- v9.5z: the selftest OV (mt-node's; directory-spec 5c.9, DIR-I60): a held and wanted block's head view. head_selftest's world
// of twelve members in memory; m0 also wants its own block: its head view holds members of its swarm, never itself; its ranked set
// is exactly the union over the three salts of the TOP its own store gives its own target (an honest source's answer); its view is
// ordered by its own measure (MPING); it sends no OBSERVE and no SAMPLE, no member serves it as an observer, its store is not
// pruned; `dir drop` empties the view and a new `dir want` fills it again; when m0 stops holding the block (its goodbye) while it
// still wants it, it draws three sources as a head. Every call here is v9.5y's (on v9.5y's headers its view is empty: WRONG)
inline bool own_view_selftest(std::string & why) {
    struct M { double t; std::string from, to, bytes; };
    const int N = 12; std::vector<std::unique_ptr<DirNode>> v; std::map<std::string, int> idx; std::vector<M> q; double now = 0; long step = 0;
    auto bad = [&](const char * w) { why = w; return false; };
    auto net = [](const std::string & k) { return std::to_string(1 + (k.size() > 1 ? (k[1] - '0') % 6 : 0)); };
    for (int i = 0; i < N; i++) {
        NodeConf c; c.key = "m" + std::string(1, (char) ('0' + i % 10)) + std::string(i >= 10 ? 1 : 0, 'x'); c.block = 0; c.member = true; c.seed = "own-view-selftest-" + std::to_string(i); c.net = net(c.key);
        v.emplace_back(new DirNode(c)); idx[c.key] = i; v.back()->net_of = net;
    }
    bool watch = false; size_t asked = 0;   // (m0's OBSERVEs and SAMPLEs while it holds the block)
    auto pump = [&](double until) {
        while (now < until) {
            step++; now = 0.01 * (double) step; std::vector<M> due, rest; for (auto & m : q) (m.t <= now ? due : rest).push_back(m); q.swap(rest);
            for (auto & m : due) { auto it = idx.find(m.to); if (it == idx.end()) continue; v[(size_t) it->second]->on_message({ now, m.from, m.bytes, false }); }
            if (step % 10 == 0) for (size_t i = 0; i < v.size(); i++) v[i]->on_tick(now);
            for (size_t i = 0; i < v.size(); i++) { const std::string me = v[i]->conf().key; for (auto & o : v[i]->outbox()) { if (o.raw || o.to_key == DHT_KEY) continue;
                if (i == 0 && watch && !o.bytes.empty() && ((uint8_t) o.bytes[0] == view::F_OBSERVE || (uint8_t) o.bytes[0] == view::F_SAMPLE)) asked++;
                const uint64_t h = dirmeet::get_le((const uint8_t *) dirmeet::b2b(me + "|" + o.to_key).data(), 8); q.push_back({ now + 0.005 + (double) (h % 11) / 1000.0, me, o.to_key, o.bytes }); } (void) v[i]->events(); }
        }
    };
    for (int i = 0; i < N; i++) for (int j = 1; j <= 3; j++) v[(size_t) i]->contact(v[(size_t) ((i + j) % N)]->conf().key);
    for (int i = 0; i < N; i++) v[(size_t) i]->publish(0.01 * i);
    pump(10.0);
    DirNode & X = *v[0]; watch = true; X.want(now, 0, 3); pump(now + 40.0);
    if (X.view().size() < (size_t) N - 1) return bad("the members did not spread every card in 50 s");
    const auto hv = X.head_view(); if (hv.empty() || hv.size() > 32) return bad("a held and wanted block's head view is empty (or over 32)");
    for (auto & k : hv) if (k == X.conf().key || !idx.count(k)) return bad("its head view holds its own key, or a key that is no member");
    std::vector<view::Cand> cs; for (auto & kv : X.view()) { if (kv.first == X.conf().key || !kv.second.room) continue; view::Cand c; c.key = kv.first; c.k32 = dirmeet::key32(kv.first); c.net = kv.second.net; cs.push_back(c); }
    const uint32_t hr = (uint32_t) ((X.conf().unix0 + now) / 3600.0); std::set<std::string> U;
    for (int s = 0; s < 3; s++) for (auto & k : view::top_of(view::top_target(X.kw(X.conf().key), hr, s), cs, 16, 2, 1)) U.insert(k);
    const auto P = X.ranked(); if (std::set<std::string>(P.begin(), P.end()) != U) return bad("its ranked set is not the union of the TOPs its own store gives its own target for the three salts");
    for (size_t j = 0; j + 1 < hv.size(); j++) { const double a = X.observer().rtt(hv[j]), b = X.observer().rtt(hv[j + 1]); if (a < 0 || (b >= 0 && a > b + 1e-12)) return bad("its head view is not ordered by its own measure (or a key of it is unmeasured after 40 s)"); }
    if (asked) return bad("a member core that wants its own block sent an OBSERVE or a SAMPLE");
    for (int i = 1; i < N; i++) if (v[(size_t) i]->observers_n() > 0) return bad("a member serves a held and wanted core as an observer");
    if (X.view().size() < (size_t) N - 1) return bad("its store was pruned by its head view");
    watch = false; X.unwant(now); pump(now + 2.0); if (!X.head_view().empty()) return bad("dir drop: its head view not emptied");
    X.want(now, 0, 3); pump(now + 10.0); if (X.head_view().empty()) return bad("wanted again: no head view within 10 s");
    X.leave(now); X.set_member(false); X.drop_own(); pump(now + 40.0);
    for (auto & k : X.sources()) if (k.empty()) return bad("a wanted block it stops holding drew no three sources as a head within 40 s");
    return true;
}

// ---- round 983 (directory-spec 3b.13e (B)): the selftest KC (mt-node's M983 and dir-emu's --dir-selftest): the counting of
// directory work is off by default and holds nothing; turned on it changes no frame a node sends (a twin without it sends the
// same bytes); an answer made inside an ask's call is ASKED at the answerer, the same type unasked is PUSHED; a TOP follows an
// OBSERVE until the UNOBSERVE; the asker tells an answer to its own ask from a push by the nonce and by the key it observes
inline bool kcount_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto mk = [](const char * seed, bool member) { NodeConf c; c.key = member ? "x0" : "h0"; c.block = 0; c.member = member; c.seed = seed; return c; };
    DirNode X(mk("kcount-selftest", true)), Y(mk("kcount-selftest", true)); if (X.kcount() || !X.ksums().empty()) return bad("KC4-I1: the counting is on, or holds a sum, by default");
    X.set_kcount(true); X.publish(1.0); Y.publish(1.0); (void) X.outbox(); (void) Y.outbox(); (void) X.events(); (void) Y.events(); const std::string sid = X.swarm_sid();
    auto same = [&](const std::vector<DirOut> & a, const std::vector<DirOut> & b) { if (a.size() != b.size()) return false; for (size_t i = 0; i < a.size(); i++) if (a[i].to_key != b[i].to_key || a[i].bytes != b[i].bytes || a[i].raw != b[i].raw) return false; return true; };
    auto of = [](const std::vector<DirOut> & v, const char * to, int cls, uint64_t & n) { uint64_t by = 0; n = 0; for (auto & o : v) if (!o.raw && o.to_key == to && o.bytes.size() >= HDR && DirNode::k_ans_class((uint8_t) o.bytes[0]) == cls) { by += o.bytes.size(); n++; } return by; };
    {   // a WHO answered: the WHO_CARDs made in its call are ASKED
        std::string blk(16, 'E'); put_u(blk, 0, 2); put_u(blk, 0, 2); const std::string who = std::string(1, (char) T_WHO) + sid + blk + std::string(8, 'n');
        X.on_message({ 2.0, "a1", who, false }); Y.on_message({ 2.0, "a1", who, false }); const std::vector<DirOut> ox = X.outbox(), oy = Y.outbox();
        if (!same(ox, oy)) return bad("KC4-I1: a node that counts answered a WHO with other frames than its twin");
        uint64_t n = 0; const uint64_t by = of(ox, "a1", 1, n); auto s = X.ksums().find("a1");
        if (n < 1 || s == X.ksums().end() || s->second.ask_in != 1 || s->second.ans_out != by || s->second.ans_out_n != n || s->second.push_out != 0) return bad("a WHO's answer is not counted as asked, byte for byte");
        if (!Y.ksums().empty()) return bad("KC4-I1: a node that does not count holds a sum");
    }
    {   // a WHO_CARD nobody asked for: PUSHED at the receiver
        const std::string wc = std::string(1, (char) T_WHO_CARD) + sid + std::string(8, 'z') + std::string(2, '\0'); X.on_message({ 2.5, "a2", wc, false }); (void) X.outbox();
        auto s = X.ksums().find("a2"); if (s == X.ksums().end() || s->second.push_in != wc.size() || s->second.ans_in != 0 || s->second.ans_in_n != 0) return bad("a WHO_CARD with a nonce never sent is not counted as pushed");
    }
    {   // an OBSERVE: every TOP and UPDATE to that key is ASKED until its UNOBSERVE; the twin sends the same frames
        std::string ob = std::string(1, (char) view::F_OBSERVE) + sid; ob.push_back((char) 16); ob.push_back((char) 1);
        X.on_message({ 3.0, "h1", ob, false }); Y.on_message({ 3.0, "h1", ob, false }); uint64_t by = 0, n = 0, k = 0;
        for (double t = 3.0; t < 8.0; t += 0.1) { X.on_tick(t); Y.on_tick(t); const std::vector<DirOut> ox = X.outbox(), oy = Y.outbox(); (void) X.events(); (void) Y.events();
            if (!same(ox, oy)) return bad("KC4-I1: a node that counts served an observer with other frames than its twin"); by += of(ox, "h1", 3, k); n += k; }
        auto s = X.ksums().find("h1"); if (s == X.ksums().end() || s->second.ask_in != 1 || s->second.ans_out != by || s->second.ans_out_n != n || s->second.push_out != 0) return bad("the TOPs an observer was sent are not counted as asked, byte for byte");
        X.on_message({ 8.0, "h1", std::string(1, (char) view::F_UNOBSERVE) + sid, false }); (void) X.outbox();
    }
    {   // the asker: an OBSERVE sent, a TOP from that key ASKED, a TOP from another key PUSHED; the UNOBSERVE ends it
        DirNode H(mk("kcount-selftest-h", false)); H.set_kcount(true); H.ask(1.0, "s9", 0);
        uint64_t asks = 0; for (auto & o : H.outbox()) if (!o.raw && o.to_key == "s9" && o.bytes.size() >= HDR && DirNode::k_ask_class((uint8_t) o.bytes[0]) == 3) asks++;
        auto s = H.ksums().find("s9"); if (asks != 1 || s == H.ksums().end() || s->second.ask_out != 1) return bad("an OBSERVE sent is not counted as an ask of ours");
        std::string hb = std::string(1, (char) view::F_TOP) + H.swarm_sid(); hb.push_back('\0'); put_u(hb, 5, 2); put_u(hb, 5, 2); hb += std::string(16, '\0'); hb.push_back('\0');
        H.on_message({ 2.0, "s9", hb, false }); H.on_message({ 2.1, "zz", hb, false }); (void) H.outbox(); (void) H.events();
        s = H.ksums().find("s9"); auto z = H.ksums().find("zz");
        if (s == H.ksums().end() || s->second.ans_in != hb.size() || s->second.ans_in_n != 1 || s->second.push_in != 0) return bad("a TOP from a key we OBSERVE is not counted as asked");
        if (z == H.ksums().end() || z->second.push_in != hb.size() || z->second.ans_in != 0) return bad("a TOP from a key we do not OBSERVE is not counted as pushed");
        std::string other = hb; other[1] = (char) (other[1] ^ 1); H.on_message({ 2.2, "s9", other, false }); (void) H.outbox();
        s = H.ksums().find("s9"); if (s->second.ans_in != hb.size()) return bad("a frame of another swarm was counted");
        H.set_kcount(false); if (!H.ksums().empty() || H.kcount()) return bad("turned off, the sums stay");
    }
    return true;
}

}  // namespace dir

// ---- round 983 (directory-spec 10.17.5; mt-node v9.8zd behind --dir-look; BUILT, NOT RUN but the self checks): THE LOOKS'
// TABLE, sans-IO, the host's (mt-node's `dir holders MODELHEX FIRST LAST`; the emulator's cases HF1 to HF6 run this very
// code). A look is a block somebody asked the holders of, with the cores its host resolved (one a unit); it is not a want.
// Its bounds are its own: LOOKS_MAX looks, CORES_MAX different cores over all of them, LIFE_S after its last asking. The
// table holds no card and sends nothing: the host starts the cores `ask` names fresh, lets go those `end` frees, and asks
// `due` once a second. No clock, no draw, ordered maps alone (11.5's rules)
namespace dirlook {
static const int LOOKS_MAX = 2, CORES_MAX = 4, FILES_MAX = 16, SET_MAX = 32;
static const double LIFE_S = 600.0;
struct Look { std::vector<std::string> cores; double t_start = 0, t_asked = 0; };
struct Table {
    std::map<std::string, Look> looks;   // by block: model (16) | first (2) | last (2)
    bool looking(const std::string & blk) const { return looks.count(blk) > 0; }
    bool holds(const std::string & core) const { for (auto & kv : looks) for (auto & c : kv.second.cores) if (c == core) return true; return false; }
    std::set<std::string> cores() const { std::set<std::string> s; for (auto & kv : looks) s.insert(kv.second.cores.begin(), kv.second.cores.end()); return s; }
    // 1: a look started (`fresh`: its cores no look held before; the host starts them); 0: the look was there, its clock set
    // again; -1: LOOKS_MAX looks already; -2: with it more than CORES_MAX cores; -3: no core given
    int ask(double t, const std::string & blk, const std::vector<std::string> & cs, std::vector<std::string> & fresh) {
        fresh.clear(); auto it = looks.find(blk); if (it != looks.end()) { it->second.t_asked = t; return 0; }
        if (cs.empty()) return -3; if ((int) looks.size() >= LOOKS_MAX) return -1;
        const std::set<std::string> before = cores(); std::set<std::string> all = before; all.insert(cs.begin(), cs.end()); if ((int) all.size() > CORES_MAX) return -2;
        Look l; l.t_start = l.t_asked = t; for (auto & c : cs) { bool had = false; for (auto & x : l.cores) if (x == c) had = true; if (!had) l.cores.push_back(c); }
        for (auto & c : l.cores) if (!before.count(c)) fresh.push_back(c);
        looks[blk] = l; return 1;
    }
    // a look taken out (its time ran out, or its block became wanted): `freed`: its cores no other look holds
    bool end(const std::string & blk, std::vector<std::string> & freed) {
        freed.clear(); auto it = looks.find(blk); if (it == looks.end()) return false; const std::vector<std::string> cs = it->second.cores; looks.erase(it);
        for (auto & c : cs) if (!holds(c)) freed.push_back(c);
        return true;
    }
    std::vector<std::string> due(double t) const { std::vector<std::string> v; for (auto & kv : looks) if (t - kv.second.t_asked >= LIFE_S) v.push_back(kv.first); return v; }   // (in the map's order)
};
// the selftest LK (mt-node's M983 and dir-emu's --dir-selftest): DIR-I153's bounds and clock as pure statements
inline bool selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto B = [](char m, int a, int z) { std::string s(16, m); s.push_back((char) (a & 255)); s.push_back((char) (a >> 8)); s.push_back((char) (z & 255)); s.push_back((char) (z >> 8)); return s; };
    Table T; std::vector<std::string> fr;
    if (T.ask(0.0, B('a', 0, 3), {}, fr) != -3 || !T.looks.empty()) return bad("a look with no core was taken");
    if (T.ask(1.0, B('a', 0, 7), { B('a', 0, 3), B('a', 4, 7) }, fr) != 1 || fr.size() != 2 || !T.looking(B('a', 0, 7)) || !T.holds(B('a', 4, 7)) || T.holds(B('a', 0, 7))) return bad("a first look: not started with its two cores");
    if (T.ask(100.0, B('a', 0, 7), { B('a', 0, 3) }, fr) != 0 || !fr.empty() || T.looks[B('a', 0, 7)].cores.size() != 2 || T.looks[B('a', 0, 7)].t_asked != 100.0 || T.looks[B('a', 0, 7)].t_start != 1.0) return bad("asked again: not the same look with its clock set again");
    if (T.ask(2.0, B('b', 0, 9), { B('b', 0, 3), B('b', 4, 7), B('b', 8, 9) }, fr) != -2 || T.looks.size() != 1) return bad("DIR-I153: a fifth core was taken");
    if (T.ask(2.0, B('a', 4, 9), { B('a', 4, 7), B('a', 8, 9) }, fr) != 1 || fr.size() != 1 || fr[0] != B('a', 8, 9)) return bad("a second look sharing a core: its fresh cores are not the one new core");
    if (T.ask(3.0, B('c', 0, 0), { B('c', 0, 0) }, fr) != -1 || T.looks.size() != 2 || T.cores().size() != 3) return bad("DIR-I153: a third look was taken");
    if (!T.due(601.9).empty() || T.due(602.0).size() != 1 || T.due(602.0)[0] != B('a', 4, 9)) return bad("DIR-I153: a look is not due 600 s after its last asking, or one asked again is due by its start");
    if (!T.end(B('a', 4, 9), fr) || fr.size() != 1 || fr[0] != B('a', 8, 9) || T.holds(B('a', 8, 9)) || !T.holds(B('a', 4, 7))) return bad("a look ended: the core another look holds was freed, or its own was not");
    if (T.end(B('a', 4, 9), fr) || !fr.empty()) return bad("a look ended twice");
    if (T.due(700.0).size() != 1 || !T.end(B('a', 0, 7), fr) || fr.size() != 2 || !T.looks.empty() || !T.cores().empty()) return bad("the last look ended: its cores are not all freed");
    if (T.ask(701.0, B('c', 0, 0), { B('c', 0, 0), B('c', 0, 0) }, fr) != 1 || fr.size() != 1 || T.looks[B('c', 0, 0)].cores.size() != 1) return bad("a core named twice is two cores");
    return true;
}
}  // namespace dirlook
