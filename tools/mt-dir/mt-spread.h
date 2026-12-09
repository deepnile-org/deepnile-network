// mt-spread.h: cards (and plan 06's evidence) spread inside a swarm, sans-IO (docs\directory-spec.md 5b; plan 03's round
// 03.7). Plumtree over HyParView (Leitao, Pereira, Rodrigues 2007), its first step: LAZY PUSH ONLY (step A: IHAVE in
// 50 ms batches, GRAFT at once to the first announcer, the next one after 500 ms), Plumtree's eager tree (step B) behind
// SpreadConf::plumtree (false: a named next step until 03.1's SS5 or I2 and D-01 ask for it), and an anti-entropy that
// costs a hash when nothing changed (SYNC_HASH; the digest only when the hashes differ; one digest, the asker's IHAVEs
// cover the other direction). Items: plan 06's EXVF (one datagram) and EXEV (in pieces of 1,024 bytes), checked by their
// signatures before they are kept or passed on (DIR-I36), at most 4 new a signer an hour passed on.
// The card store is the host's (dir-proto.h's DirNode: one a block); this class holds the protocol's state and the items.
// v9.5p (update-trust-spec 4d, the audit's finding 4): kind 9, a tree head ("DNTH1": a speaker's signed wrapper of the
// release's signed timestamp.json), carried in pieces as an EXEV (3 at most), kept 24 hours, 256 a swarm, taken only when
// the host's item_ok (the release's signature) passes after the speaker's.
// The rules of dir-proto.h hold here: no clock but the time given, every random draw from the given Drbg, nothing sent but
// through the host's `out`, every map walked ordered. Every constant is SpreadConf's (an option of dir-emu.exe).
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

namespace spread {

struct SpreadConf {
    double batch_s = 0.05, graft_wait_s = 0.5, sync_s = 60, sync_ask_s = 5, digest_wait_s = 2, bad_s = 600, rate_gap_s = 10;
    double piece_wait_s = 0.5, asm_keep_s = 10, item_keep_s = 90 * 86400.0, skew_s = 120;
    double head_keep_s = 86400; size_t heads_max = 256;   // v9.5p (4d): a head item kept 24 hours, 256 a swarm (the evidence never crowded out)
    int ihave_max = 24, sync_n = 26, announcers = 8, piece_tries = 4, item_per_signer = 16, item_new_hour = 4;
    int head_per_speaker = 8;   // round 523 (directory-spec 5b, DIR-I76): a speaker's heads (kind 9) kept apart from its evidence, 8 at most (24 hours each)
    double twice_wait_s = 120; size_t twice_wait_max = 256;   // round 523 (3a.4, DIR-I75): an IHAVE of a TWICE of a key unknown here, remembered
    double graft_rate = 100, graft_burst = 600;   // GOSSIP answers to one asker: 100 a second, 600 at once (a restarted member's refill)
    size_t pend_max = 4096, items_max = 2000, card_max = 1100, digest_take_max = 4000;
    bool plumtree = false; int plum_gap = 3;   // step B (PLUMTREE_EAGER): off until a test needs it
    int news_eager = 2; double news_relay_s = 60, news_rate = 4, news_burst = 8; bool revoke_swarm = false; size_t rev_max = 64; int rev_tries = 6; double rev_retry_s = 2, rev_keep_s = 3600, rev_ask_rate = 4, rev_ask_burst = 8;   /* round 977 (directory-spec 5b.5; the struct's last members; off: kind 6 ignored as before): 64 REVOKEs a core; an unacknowledged IHAVE said 6 times (at 0, 2, 6, 14, 30, 62 s); dropped an hour after its device's card left the store; 4 asks a second to one announcer (8 at once) */   // v9.5x (5a.11 (4)): a key new to us goes as a GOSSIP to the 2 neighbours that relayed to us the latest (60 s), 4 such cards a second (8 at once), the rest lazily
};
enum : uint8_t { F_GOSSIP = 0x20, F_IHAVE = 0x21, F_GRAFT = 0x22, F_PRUNE = 0x23, F_SYNC = 0x24, F_SYNC_HASH = 0x25 };
enum : uint8_t { K_CARD = 1, K_TWICE = 5, K_REVOKE = 6, K_EXVF = 7, K_EXEV = 8, K_HEAD = 9 };   // v9.5p: 9, a tree head (update-trust-spec 4d)   // 5: 03.3's TWICE (directory-spec 3a.4, built 18 Nov); 6 reserved (03.11's REVOKE: ignored in this version)
static const size_t ID_B = 40, PIECE_B = 1024, EXEV_MAX = 65536, EXVF_MAX = 512, GOSSIP_HDR = 44;
static const size_t HEAD_TS_MAX = 2048, HEAD_MAX = 5 + 32 + 8 + 2 + HEAD_TS_MAX + 64;   // v9.5p: a head item's timestamp.json, and the item (3 pieces at most)   // GOSSIP's body before its bytes: id | round | kind | length
static const size_t SYNC_E = 45;   // 03.3 (18 Nov): a SYNC entry: id (40) | kind (1) | the first 4 bytes of BLAKE2b of its bytes (4): 3 + 26 x 45 = 1,173 bytes
static const size_t TWICE_MAX = 5 + 2 * (2 + 1200);   // 03.3: "DNTW1" | two length-prefixed cards: 3 pieces at most
static const uint64_t TWICE_T = 0xFFFFFFFFFFFFFFFFull;   // a TWICE's id: the key | 0xFF..FF (5b); kept 90 days from its keeping, 1,000 at most
static const int PIECES_MAX = 64;
inline bool is_frame(uint8_t t) { return t >= F_GOSSIP && t <= F_SYNC_HASH; }
inline bool is_item(uint8_t k) { return k == K_EXVF || k == K_EXEV || k == K_TWICE || k == K_HEAD; }
inline bool is_pieced(uint8_t k) { return k == K_EXEV || k == K_TWICE || k == K_HEAD; }   // carried in pieces of 1,024 bytes (an EXVF is one datagram)
// 03.3 (3a.4): a TWICE's two cards' bytes ("DNTW1" | la (u16) | A | lb (u16) | B); false: not one
inline bool twice_split(const std::string & ev, std::string & a, std::string & b) {
    if (ev.size() < 9 || ev.size() > TWICE_MAX || ev.compare(0, 5, "DNTW1") != 0) return false;
    const size_t na = (size_t) dirmeet::get_le((const uint8_t *) ev.data() + 5, 2); if (7 + na + 2 > ev.size()) return false;
    const size_t nb = (size_t) dirmeet::get_le((const uint8_t *) ev.data() + 7 + na, 2); if (9 + na + nb != ev.size()) return false;
    a = ev.substr(7, na); b = ev.substr(9 + na, nb); return true;
}
inline std::string twice_wrap(const std::string & a, const std::string & b) { std::string e = "DNTW1"; dirmeet::put_le(e, a.size(), 2); e += a; dirmeet::put_le(e, b.size(), 2); e += b; return e; }
static const size_t TWICE_KEEP_MAX = 1000;
static const uint64_t REVOKE_T = 0xFFFFFFFFFFFFFFFEull;   // round 977 (5b.5): a REVOKE's id: the revoked device's key | 0xFF..FE (one a device key)
static const size_t REVOKE_ITEM_B = 141;                  // mt-card.h's REVOKE_B ("DNOR1" | owner | device | from | sig): one datagram
static const uint8_t REV_HELD = 0xFF, REV_SEEN = 0xFE;    // the acknowledgement: a GRAFT of 43 bytes of kind 6 whose last byte says "held here" or "seen, not this swarm's to keep"

// an item's structure (integrity-spec 9.6b's EXEV, 6b's EXVF): its signer (32), its t (unix ms); false: not one. Its
// signature covers every byte before its last 64, under item_domain(kind)
inline bool item_fields(uint8_t kind, const std::string & r, std::string & signer32, uint64_t & t_ms) {
    const uint8_t * p = (const uint8_t *) r.data();
    if (kind == K_EXEV) { if (r.size() < 77 + 64 || r.size() > EXEV_MAX || r.compare(0, 5, "DNEX1") != 0) return false; signer32 = r.substr(5, 32); t_ms = dirmeet::get_le(p + 69, 8); return true; }
    if (kind == K_EXVF) {
        if (r.size() < 71 + 1 + 8 + 64 || r.size() > EXVF_MAX || r.compare(0, 5, "DNXV1") != 0) return false;   // v9.5r (5b.3): the kind at 71, as integrity-spec 6b and mt-block's exvf_body (it was read at 72)
        const size_t kl = (size_t) dirmeet::get_le(p + 69, 2); if (71 + kl + 1 + 8 + 64 != r.size()) return false;
        signer32 = r.substr(37, 32); t_ms = dirmeet::get_le(p + 71 + kl + 1, 8); return true;
    }
    if (kind == K_HEAD) {   // v9.5p (4d): "DNTH1" | speaker (32) | t (u64 ms) | n (u16) | timestamp.json (n) | sig (64)
        if (r.size() < 47 + 1 + 64 || r.size() > HEAD_MAX || r.compare(0, 5, "DNTH1") != 0) return false;
        const size_t n = (size_t) dirmeet::get_le(p + 45, 2); if (n > HEAD_TS_MAX || 47 + n + 64 != r.size()) return false;
        signer32 = r.substr(5, 32); t_ms = dirmeet::get_le(p + 37, 8); return true;
    }
    return false;
}
inline const char * item_domain(uint8_t kind) { return kind == K_EXEV ? "DNILE-EXEV1" : kind == K_HEAD ? "DNILE-HEAD1" : "DNILE-EXVF1"; }

struct Hooks {   // the host's (the DirNode's)
    std::function<void(const std::string &, uint8_t, const std::string &)> out;   // (to key, frame type, body): the host adds the header
    std::function<std::vector<std::string>()> peers;   // the active view
    std::function<std::vector<std::string>()> heads;   // the heads it serves (03.7: the frame's subscribers): GOSSIP pushed at once
    std::function<std::vector<std::string>()> ups;     // a head's: the members it observes (its own items go to them)
    std::function<std::string(const std::string &)> kw, ku;   // a key -> its 32 bytes; back
    std::function<bool(const std::string &, uint64_t)> wants;   // the store lacks that card (key, sequence)
    std::function<std::string(const std::string &, uint64_t)> bytes_of;   // the held card of that key whose sequence is at least the one asked; "" none
    std::function<std::vector<std::pair<std::string, uint64_t>>()> fresh;   // the fresh cards (key, sequence): SYNC's
    std::function<int(double, const std::string &, const std::string &, int, bool)> take;   // (t, bytes, from, round, by SYNC): 1 new (the host announces it), 2 held already, 0 its proof waits, -1 refused; v9.7w: 3 not taken by a host's limit (3a.5b's K_MAX)
    std::function<bool(const std::string &, std::string &, uint64_t &)> card_id;   // a card's key and sequence (read only)
    std::function<bool(const std::string &, const std::string &, const std::string &)> verify;   // (key, message, signature): an item's signer
    std::function<double()> unix_now;   // unix seconds now (an item's age)
    std::function<void(double, uint8_t, const std::string &)> item_new;   // a new item from the swarm (mt-node writes it to --dir-evidence)
    std::function<bool(const std::string &, std::string &)> twice_ok;      // 03.3 (3a.4): a TWICE checked by the host (mt-card's twice_check), its key out; unset: none taken
    std::function<bool(const std::string &)> knows;                        // 03.3 (m6): a key this node holds a card or a weights line for (a TWICE is kept only for one)
    std::function<bool(uint8_t, const std::string &)> item_ok;             // v9.5p (4d): the host's check of a kind it judges (a tree head: the release's signature); unset: none taken
    std::function<void(double, const std::string &, const std::set<std::string> *)> records;   // v9.5t (directory-spec 5a.6, d2): the host sends `to` its DEAD and LEAVE records (nullptr: the newest; else of those keys); unset: none
    std::function<void(double, const std::string &)> relayed;   // v9.5t (directory-spec 5a.7): `from` announced (IHAVE, GOSSIP) an id that is not its own: the host's silent-neighbour rule
    std::function<void(double, const std::string &, const std::string &)> heard;   // v9.5v (directory-spec 5a.9): `from` named this id to us: an IHAVE entry or a GOSSIP (it has it), a GRAFT (it asks it from us)
    std::function<void(double, const std::string &, const std::string &)> told; std::function<int(const std::string &, std::string &, uint64_t &)> revoke_ok; std::function<void(double, const std::string &)> revoke_new;   /* round 977 (5b.5, DIR-I131; the struct's last members): revoke_ok, the host's check of a REVOKE's 141 bytes: 1 this swarm's (its signature checks and a held card of its device shows field 13 by its owner; the device's 32 bytes and its `from` out), 0 well signed and not this swarm's to keep, -1 not a REVOKE or wrongly signed; unset: none taken. revoke_new: a REVOKE kept new from the swarm */    // v9.5v (5a.9): we announced this id lazily to `to`: an item taken new from another sender, not one a SYNC's digest asked
};

class Spread {
public:
    struct Item { uint8_t kind = 0; std::string bytes, signer; uint64_t t_ms = 0; double t_got = 0, u_got = 0; };   // u_got: unix seconds at its keeping (a TWICE's 90 days)
    uint64_t n_gossip_in = 0, n_gossip_out = 0, n_graft = 0, n_ihave = 0, n_bad = 0, n_sync = 0, n_digest = 0, n_given_up = 0, n_prune = 0, n_items = 0, n_held_back = 0, n_graft_limited = 0, n_pend_full = 0, n_vprobe = 0;
    uint64_t n_regraft = 0;   // v9.5t (5b.4): a lone announcer GRAFTed a second time
    uint64_t n_news = 0;   // v9.5x (5a.11 (4)): cards of a key new to us pushed eagerly
    void setup(const SpreadConf & c, const Hooks & h, const std::string & me, dirmeet::Drbg * rng) { c_ = c; h_ = h; me_ = me; rng_ = rng; }
    void set_mute(bool m) { mute_ = m; }
    const SpreadConf & conf() const { return c_; }
    std::string id_of(const std::string & key, uint64_t seq) const { std::string s = h_.kw(key); dirmeet::put_le(s, seq, 8); return s; }
    const std::map<std::string, Item> & items() const { return items_; }
    bool has_item(const std::string & id) const { return items_.count(id) > 0; }
    uint64_t n_twice_late = 0, n_twice_wait_full = 0;   // round 523 (3a.4, DIR-I75): TWICEs pulled once their key was known; IHAVEs not remembered (256 full)
    void reset() { batch_.clear(); batch_t_.clear(); pend_.clear(); asm_.clear(); dig_.clear(); sync_asked_.clear(); lazy_.clear(); got_.clear(); t_took_ = -1e18; relay_t_.clear(); }   // a restart (the items are the host's to keep: kept)

    // the host took a new card, or an item is new here: announced to every active neighbour but `except`, pushed to the heads
    // v9.5x (directory-spec 5a.11 (4)): `news`, a card of a key new to the host's store: taken from another sender and not by a
    // SYNC's digest, it goes as a GOSSIP at once to the news_eager active neighbours that relayed to us the latest (within
    // news_relay_s; a mute never relays, so it is always told lazily and 5a.9 keeps its evidence), the others an IHAVE; at most
    // news_rate such cards a second (a joiner's card reaches the heads' sources in hops of one trip, not three)
    void announce(double t, const std::string & key, uint64_t seq, uint8_t kind, int round, const std::string & except, bool news = false) {
        if (!except.empty() && !in_sync_) t_took_ = t;   // v9.5w (5a.10): taken new from another sender, not by a SYNC's digest: this member hears
        if (mute_ && key != me_) return;   // (a mute never relays: the emulator's hostile switch)
        const std::string id = id_of(key, seq); const int r = std::min(round, 255);
        std::set<std::string> eager;
        if (news && kind == K_CARD && !except.empty() && !in_sync_ && c_.news_eager > 0) {
            std::vector<std::pair<double, std::string>> el; for (auto & p : h_.peers()) { if (p == except || p == key || (c_.plumtree && !lazy_.count(p))) continue;
                auto rt = relay_t_.find(p); if (rt != relay_t_.end() && t - rt->second <= c_.news_relay_s) el.push_back({ rt->second, p }); }
            std::sort(el.begin(), el.end(), [](const std::pair<double, std::string> & a, const std::pair<double, std::string> & b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
            if (!el.empty() && news_token(t)) { for (size_t j = 0; j < el.size() && (int) j < c_.news_eager; j++) eager.insert(el[j].second); n_news++; } }
        for (auto & p : h_.peers()) { if (p == except || (kind == K_CARD && p == key)) continue;
            if ((c_.plumtree && !lazy_.count(p)) || eager.count(p)) gossip_send(t, p, id, kind, r, -1);
            else { batch_add(t, p, id, r, kind); if (h_.told && !except.empty() && !in_sync_) h_.told(t, p, id); } }   // (v9.5v, 5a.9: an eager push's child answers nothing, a lazy one answers each item)
        for (auto & hd : h_.heads()) if (hd != except) gossip_send(t, hd, id, kind, r, -1);
        if (is_item(kind) && except.empty()) for (auto & u : h_.ups()) batch_add(t, u, id, r, kind);   // our own item: to the members we observe
        if (c_.plumtree) got_[id] = { r, except, t };
    }
    // an item offered by the host (a file of its evidence folder): checked, kept, announced; false: refused or held already
    bool offer(double t, uint8_t kind, const std::string & bytes) { std::string id; return item_take(t, kind, bytes, std::string(), 0, id) == 1; }
    void fetch(double t, const std::string & from, const std::string & id, uint8_t kind) { if (want_id(id, kind)) pend_add(t, from, id, 0, kind, false); }   // 03.8: a head GRAFTs what a TOP or a SAMPLE named
    void push_store(double t, const std::string & head) {   // (03.7's W, named) every fresh card and item to that head as GOSSIP
        for (auto & f : h_.fresh()) if (!mute_ || f.first == me_) gossip_send(t, head, id_of(f.first, f.second), K_CARD, 0, -1);
        for (auto & it : items_) if (!mute_) gossip_send(t, head, it.first, it.second.kind, 0, -1);
    }
    void link(double t, const std::string & k, bool up) {   // a new active link: the lower key's SYNC_HASH (one exchange); a link down: its batch gone
        if (c_.revoke_swarm) rev_link(t, k, up);   // round 977 (5b.5)
        if (!up) { batch_.erase(k); batch_t_.erase(k); lazy_.erase(k); relay_t_.erase(k); return; }   // (v9.5x: and its relaying, 5a.11 (4))
        lazy_.erase(k); if (h_.kw(me_) < h_.kw(k)) sync_hash_send(t, k);
    }
    void wake(double t) { for (auto & p : h_.peers()) sync_hash_send(t, p); }   // (a member that slept: what it missed)
    // v9.5w (directory-spec 5a.10, DIR-I53): a SYNC_HASH to any member (a deaf member's ask outside its active view; the answer is a
    // SYNC's as at a link: a digest when the stores differ, nothing when they are one); when we last took an item new from another
    // sender but by a SYNC's digest (the host's deaf minute)
    void sync_to(double t, const std::string & k) { sync_hash_send(t, k); }
    double took_at() const { return t_took_; }

    // ---- round 977 (directory-spec 5b.5; open item B.46 (b)): kind 6, a REVOKE in the swarm as an acknowledged record. Nothing of
    // this runs unless SpreadConf::revoke_swarm (off: a frame of kind 6 is ignored exactly as before, DIR-I130). A held REVOKE is
    // kept apart from items_: SYNC's entries and its hash never hold one (DIR-I134), so two neighbours of which one has the option
    // off still agree on their SYNC_HASH. The frames are 5b's own: an IHAVE entry of kind 6 names it, a GRAFT of 42 bytes asks it,
    // a GOSSIP of kind 6 carries its 141 bytes in one datagram, and a GRAFT of 43 bytes whose last byte is REV_HELD or REV_SEEN is
    // the acknowledgement (a member without the option answers none of the three: gossip_send finds no item of that id).
    struct RevTo { int tries = 0; double next = 0; bool acked = false; };
    struct Rev { std::string bytes; uint64_t from = 0; double t_got = 0, t_card = 0; int round = 0; std::map<std::string, RevTo> to; };
    uint64_t n_rev_kept = 0, n_rev_in = 0, n_rev_ihave = 0, n_rev_ask = 0, n_rev_ack_in = 0, n_rev_ack_out = 0, n_rev_giveup = 0, n_rev_full = 0, n_rev_bad = 0, n_rev_seen = 0, n_rev_ask_limited = 0, n_rev_dropped = 0, n_rev_unasked = 0;
    const std::map<std::string, Rev> & revokes() const { return revokes_; }
    static std::string rev_id(const std::string & dev32) { std::string s = dev32.substr(0, 32); s.resize(32, '\0'); dirmeet::put_le(s, REVOKE_T, 8); return s; }
    // the host offers a REVOKE it holds: 1 kept new, 2 held already, 0 not this swarm's (no held card of its device shows field 13
    // by its owner), -1 refused, -2 the cap, -3 the option is off
    int offer_revoke(double t, const std::string & w) {
        if (!c_.revoke_swarm) return -3;
        for (auto & kv : revokes_) if (kv.second.bytes == w) return 2;   // (held: no second check of its signature)
        std::string dev; uint64_t fr = 0; if (w.size() != REVOKE_ITEM_B || !h_.revoke_ok) return -1;
        const int ok = h_.revoke_ok(w, dev, fr); if (ok <= 0) return ok < 0 ? -1 : 0;
        return rev_keep(t, w, dev, fr, std::string(), 0);
    }
private:
    std::map<std::string, Rev> revokes_; std::map<std::string, std::pair<double, double>> rev_tok_; std::map<std::pair<std::string, std::string>, double> rev_asked_; double rev_t_ = -1e18;
    int rev_keep(double t, const std::string & w, const std::string & dev, uint64_t fr, const std::string & from, int round) {   // checked by the caller
        const std::string id = rev_id(dev); auto it = revokes_.find(id);
        if (it != revokes_.end()) { if (it->second.bytes == w || it->second.from <= fr) return 2;   // one a device key: the earliest `from` stands (directory-spec 3b.9's rule)
            revokes_.erase(it); }
        else if (revokes_.size() >= c_.rev_max) { n_rev_full++; return -2; }
        Rev x; x.bytes = w; x.from = fr; x.t_got = x.t_card = t; x.round = std::max(0, std::min(round, 255)); revokes_[id] = x; n_rev_kept++;
        if (!from.empty() && h_.revoke_new) h_.revoke_new(t, w);
        rev_spread(t, id, from); return 1;
    }
    std::vector<std::string> rev_targets() const { std::set<std::string> s; for (auto & p : h_.peers()) s.insert(p); for (auto & hd : h_.heads()) s.insert(hd); if (h_.ups) for (auto & u : h_.ups()) s.insert(u);   /* a head's own sources: how a REVOKE enters a swarm from a head that observes it */ s.erase(me_); return std::vector<std::string>(s.begin(), s.end()); }
    void rev_ihave_send(double t, const std::string & to, const std::string & id, Rev & r) {   // one IHAVE of one entry; the next at 2, 4, 8, 16, 32 s
        RevTo & x = r.to[to]; std::string m(1, '\1'); m += id; m.push_back((char) r.round); m.push_back((char) K_REVOKE); h_.out(to, F_IHAVE, m); n_rev_ihave++;
        x.tries++; x.next = t + c_.rev_retry_s * (double) (1 << std::min(x.tries - 1, 10));
    }
    void rev_spread(double t, const std::string & id, const std::string & except) {
        auto it = revokes_.find(id); if (it == revokes_.end()) return;
        if (!except.empty()) it->second.to[except].acked = true;   // (its sender holds it)
        if (mute_) return;   // (a mute never relays: the emulator's hostile switch)
        for (auto & p : rev_targets()) if (p != except && !it->second.to.count(p)) rev_ihave_send(t, p, id, it->second);
    }
    void rev_ack(const std::string & to, const std::string & id, uint8_t how) { std::string g = id; g.push_back('\0'); g.push_back((char) K_REVOKE); g.push_back((char) how); h_.out(to, F_GRAFT, g); n_rev_ack_out++; }
    bool rev_ask_token(const std::string & from, double t) {   // the asks to one announcer: rev_ask_rate a second, rev_ask_burst at once
        if (rev_tok_.size() > 4096) rev_tok_.clear();
        auto ins = rev_tok_.emplace(from, std::make_pair(c_.rev_ask_burst, t)); auto & g = ins.first->second;
        g.first = std::min(c_.rev_ask_burst, g.first + (t - g.second) * c_.rev_ask_rate); g.second = t; if (g.first < 1) return false; g.first -= 1; return true;
    }
    static bool rev_is_id(const std::string & id) { return id.size() == ID_B && dirmeet::get_le((const uint8_t *) id.data() + 32, 8) == REVOKE_T; }
    void rev_ihave(double t, const std::string & from, const std::string & id, int round) {
        if (!rev_is_id(id)) return;
        auto it = revokes_.find(id);
        if (it != revokes_.end()) { it->second.to[from].acked = true; rev_ack(from, id, REV_HELD); return; }   // held: said so, and its sender needs no copy from us
        if (is_bad(from, id, t)) return;
        if (!rev_ask_token(from, t)) { n_rev_ask_limited++; return; }
        if (rev_asked_.size() > 4096) rev_asked_.clear();
        rev_asked_[{ from, id }] = t;
        std::string g = id; g.push_back((char) std::max(0, std::min(round, 255))); g.push_back((char) K_REVOKE); h_.out(from, F_GRAFT, g); n_rev_ask++;
    }
    void rev_graft(double t, const std::string & from, const std::string & id, int how) {   // how: -1 an ask (42 bytes), else the 43rd byte
        if (!rev_is_id(id)) return;
        auto it = revokes_.find(id);
        if (how == (int) REV_HELD || how == (int) REV_SEEN) { n_rev_ack_in++; if (it != revokes_.end()) { auto x = it->second.to.find(from); if (x != it->second.to.end()) x->second.acked = true; }   /* only one we told: no state for a stranger's word */ return; }
        if (how >= 0 || it == revokes_.end() || mute_) return;   // (a piece number: a REVOKE is one datagram; not held: nothing to give)
        if (!graft_token(from, t)) { n_graft_limited++; return; }
        std::string m = id; m.push_back((char) it->second.round); m.push_back((char) K_REVOKE); dirmeet::put_le(m, it->second.bytes.size(), 2); m += it->second.bytes; h_.out(from, F_GOSSIP, m); n_gossip_out++;
    }
    void rev_gossip(double t, const std::string & from, const std::string & id, int round, const std::string & w) {
        n_rev_in++; if (!rev_is_id(id) || is_bad(from, id, t)) return;
        { auto a = rev_asked_.find({ from, id }); if (a == rev_asked_.end() || t - a->second > 10) { n_rev_unasked++; return; } rev_asked_.erase(a); }   // only what we asked of that sender within 10 s (no signature is checked for a stranger's push)
        { auto it = revokes_.find(id); if (it != revokes_.end() && it->second.bytes == w) { it->second.to[from].acked = true; rev_ack(from, id, REV_HELD); return; } }
        std::string dev; uint64_t fr = 0; const int r = (w.size() == REVOKE_ITEM_B && h_.revoke_ok) ? h_.revoke_ok(w, dev, fr) : -1;
        if (r < 0 || rev_id(dev) != id) { mark_bad(from, id, t); n_rev_bad++; return; }   // not a REVOKE, wrongly signed, or under another device's id (DIR-I131)
        if (r == 0) { n_rev_seen++; rev_ack(from, id, REV_SEEN); return; }   // well signed, not this swarm's to keep: its sender stops, nobody is blamed
        const int k = rev_keep(t, w, dev, fr, from, round + 1);
        rev_ack(from, id, k == 1 || k == 2 ? REV_HELD : REV_SEEN);
    }
    void rev_link(double t, const std::string & k, bool up) {   // a link down: its state gone; a new link: every held REVOKE named to it once more
        for (auto & kv : revokes_) kv.second.to.erase(k);
        rev_tok_.erase(k);
        if (up && !mute_) for (auto & kv : revokes_) rev_ihave_send(t, k, kv.first, kv.second);
    }
    void rev_tick(double t) {   // once a second: the retries, the targets that came, a REVOKE whose device's card is held no more
        if (t - rev_t_ < 1.0) return; rev_t_ = t;
        for (auto it = rev_asked_.begin(); it != rev_asked_.end();) { if (t - it->second > 10) it = rev_asked_.erase(it); else ++it; }
        if (revokes_.empty()) return;
        const std::vector<std::string> tg = rev_targets(); const std::set<std::string> ts(tg.begin(), tg.end());
        for (auto it = revokes_.begin(); it != revokes_.end();) {
            Rev & r = it->second;
            if (!h_.bytes_of(h_.ku(it->first.substr(0, 32)), 0).empty()) r.t_card = t;
            else if (t - r.t_card > c_.rev_keep_s) { it = revokes_.erase(it); n_rev_dropped++; continue; }
            for (auto x = r.to.begin(); x != r.to.end();) { if (!ts.count(x->first)) x = r.to.erase(x); else ++x; }
            if (!mute_) for (auto & p : tg) {
                auto x = r.to.find(p);
                if (x == r.to.end()) { rev_ihave_send(t, p, it->first, r); continue; }
                if (x->second.acked || t < x->second.next) continue;
                if (x->second.tries >= c_.rev_tries) { x->second.acked = true; n_rev_giveup++; continue; }   // six said, none acknowledged: a member without the option; nothing more over this link
                rev_ihave_send(t, p, it->first, r);
            }
            ++it;
        }
    }
public:
    void frame(double t, const std::string & from, uint8_t type, const std::string & b) {
        switch (type) {
        case F_IHAVE: {
            if (b.size() < 1) return; const size_t n = (uint8_t) b[0]; if (n > (size_t) c_.ihave_max || b.size() != 1 + 42 * n) return; n_ihave++;
            { const std::string fk = h_.kw(from), mk = h_.kw(me_); for (size_t i = 0; i < n; i++) if (b.compare(1 + 42 * i, 32, fk) != 0 && b.compare(1 + 42 * i, 32, mk) != 0) { if (h_.relayed) h_.relayed(t, from); relay_t_[from] = t; break; } }   // v9.5t (5a.7); v9.5x (5a.11 (4)): news goes eagerly along links that relay; v9.5y (5a.12): our own key: not relaying
            if (h_.heard) for (size_t i = 0; i < n; i++) h_.heard(t, from, b.substr(1 + 42 * i, ID_B));   // v9.5v (5a.9)
            for (size_t i = 0; i < n; i++) {
                const std::string id = b.substr(1 + 42 * i, ID_B); const int round = (uint8_t) b[1 + 42 * i + 40]; const uint8_t kind = (uint8_t) b[1 + 42 * i + 41];
                if (c_.revoke_swarm && kind == K_REVOKE) { rev_ihave(t, from, id, round); continue; }   // round 977 (5b.5)
                if (is_bad(from, id, t)) continue;
                if (!want_id(id, kind)) {   // step B's optimisation: an IHAVE 3 rounds below the GOSSIP that came: its sender grafted, the GOSSIP's pruned
                    if (kind == K_TWICE) twice_wait_note(t, from, id, round);   // round 523 (3a.4, DIR-I75): a TWICE of a key unknown here, remembered 120 s
                    if (c_.plumtree) { auto g = got_.find(id); if (g != got_.end() && round + c_.plum_gap <= g->second.round && !g->second.from.empty() && g->second.from != from) {
                        h_.out(from, F_GRAFT, id + std::string(1, (char) round) + std::string(1, (char) kind)); h_.out(g->second.from, F_PRUNE, std::string()); lazy_.insert(g->second.from); n_prune++; g->second.from = from; } }
                    continue;
                }
                pend_add(t, from, id, round, kind, false);
            }
            return;
        }
        case F_GRAFT: {
            if (b.size() != 42 && b.size() != 43) return; const std::string id = b.substr(0, ID_B); const int round = (uint8_t) b[40]; const uint8_t kind = (uint8_t) b[41];
            if (c_.revoke_swarm && kind == K_REVOKE) { rev_graft(t, from, id, b.size() == 43 ? (int) (uint8_t) b[42] : -1); return; }   // round 977 (5b.5): an ask, or the acknowledgement
            if (h_.heard) h_.heard(t, from, id);   // v9.5v (5a.9): it asks it from us: it takes it from us
            if (c_.plumtree) lazy_.erase(from);   // its sender becomes eager
            if (!graft_token(from, t)) { n_graft_limited++; return; }
            if (mute_ && h_.ku(id.substr(0, 32)) != me_) return;   // (a mute answers nobody's GRAFT but for its own)
            gossip_send(t, from, id, kind, round, b.size() == 43 ? (int) (uint8_t) b[42] : -1); return;
        }
        case F_GOSSIP: gossip_in(t, from, b); return;
        case F_PRUNE: if (c_.plumtree) { lazy_.insert(from); n_prune++; } return;
        case F_SYNC_HASH: {
            if (b.size() != 18) return; std::string mine; const uint16_t n = sync_hash(mine);
            if ((uint16_t) dirmeet::get_le((const uint8_t *) b.data(), 2) == n && b.compare(2, 16, mine) == 0) return;   // the same: nothing more (M4)
            if (mute_) return;   // (a mute answers no SYNC)
            auto l = dig_sent_.find(from); if (l != dig_sent_.end() && t - l->second < 10) return; dig_sent_[from] = t;   // one digest to one asker in 10 s
            digest_send(from); if (h_.records) h_.records(t, from, nullptr); return;   // (v9.5t, 5a.6: our deaths of the last 10 minutes with it, as memberlist's push-pull)
        }
        case F_SYNC: {
            if (b.size() < 3) return; const int part = (uint8_t) b[0], parts = (uint8_t) b[1], n = (uint8_t) b[2];
            if (parts < 1 || part >= parts || n > c_.sync_n || b.size() != (size_t) 3 + SYNC_E * n) return;
            auto a = sync_asked_.find(from); if (a == sync_asked_.end() || t - a->second > c_.sync_ask_s) return;   // a digest only from a node we asked
            Dig & d = dig_[from]; if (d.parts != parts) { d = Dig(); d.parts = parts; d.t = t; }
            if (!d.got.insert(part).second) return;
            for (int i = 0; i < n; i++) { const size_t at = (size_t) 3 + SYNC_E * i; d.ents.push_back({ b.substr(at, ID_B), (uint8_t) b[at + 40], b.substr(at + 41, 4) }); }
            if ((int) d.got.size() == d.parts) { Dig x = d; dig_.erase(from); sync_asked_.erase(from); digest_done(t, from, x.ents); }
            return;
        }
        default: return;
        }
    }
    void tick(double t) {
        if (c_.revoke_swarm) rev_tick(t);   // round 977 (5b.5)
        if (!twice_wait_.empty() && t - twice_wait_t_ >= 1.0) { twice_wait_t_ = t;   // round 523 (3a.4, DIR-I75): once a second, a remembered TWICE pulled once its key is known
            for (auto it = twice_wait_.begin(); it != twice_wait_.end();) {
                const TwWait & w = it->second;
                if (t - w.t > c_.twice_wait_s || items_.count(it->first)) { it = twice_wait_.erase(it); continue; }
                if (h_.knows && h_.knows(h_.ku(it->first.substr(0, 32)))) { pend_add(t, w.from, it->first, w.round, K_TWICE, false); n_twice_late++; it = twice_wait_.erase(it); continue; }
                ++it; } }
        for (auto it = batch_.begin(); it != batch_.end();) {   // the IHAVE batches: at the first tick 50 ms after their first entry
            if (t - batch_t_[it->first] < c_.batch_s) { ++it; continue; }
            const auto & v = it->second;
            for (size_t i = 0; i < v.size(); i += (size_t) c_.ihave_max) { const size_t n = std::min(v.size() - i, (size_t) c_.ihave_max); std::string m(1, (char) n);
                for (size_t j = i; j < i + n; j++) { m += v[j].id; m.push_back((char) v[j].round); m.push_back((char) v[j].kind); } h_.out(it->first, F_IHAVE, m); }
            batch_t_.erase(it->first); it = batch_.erase(it);
        }
        std::vector<std::string> due;
        for (auto & kv : pend_) { const Pend & p = kv.second;
            if (!want_id(kv.first, p.kind)) { due.push_back(kv.first); continue; }
            if (is_pieced(p.kind)) { auto a = asm_.find(kv.first + p.cur); if (a != asm_.end() && a->second.tries < c_.piece_tries) continue; }   // its pieces are coming
            if (t - p.t >= c_.graft_wait_s) due.push_back(kv.first); }
        for (auto & id : due) graft_next(t, id, true);
        for (auto it = asm_.begin(); it != asm_.end();) {   // an EXEV's missing pieces: GRAFTed by number from the same sender
            Asm & a = it->second;
            if (t - a.t0 > c_.asm_keep_s || a.tries >= c_.piece_tries) { it = asm_.erase(it); continue; }
            if (t - a.t_last >= c_.piece_wait_s) { a.t_last = t; a.tries++; int k = 0;
                for (int i = 0; i < a.pieces && k < 16; i++) if (!a.got.count(i)) { std::string g = a.id; g.push_back((char) a.round); g.push_back((char) a.kind); g.push_back((char) i); h_.out(a.from, F_GRAFT, g); n_graft++; k++; } }
            ++it;
        }
        if (t >= t_sync_) { t_sync_ = t + c_.sync_s; const auto p = h_.peers(); if (!p.empty()) sync_hash_send(t, p[(size_t) rng_->below(p.size())]); }
        for (auto it = dig_.begin(); it != dig_.end();) { if (t - it->second.t > c_.digest_wait_s) it = dig_.erase(it); else ++it; }
        if (t >= t_prune_) { t_prune_ = t + 10;
            for (auto it = bad_.begin(); it != bad_.end();) { if (it->second <= t) it = bad_.erase(it); else ++it; }
            for (auto it = sync_asked_.begin(); it != sync_asked_.end();) { if (t - it->second > c_.sync_ask_s) it = sync_asked_.erase(it); else ++it; }
            for (auto it = dig_sent_.begin(); it != dig_sent_.end();) { if (t - it->second > 10) it = dig_sent_.erase(it); else ++it; }
            for (auto it = got_.begin(); it != got_.end();) { if (t - it->second.t > 60) it = got_.erase(it); else ++it; }
            for (auto it = gtok_.begin(); it != gtok_.end();) { if (t - it->second.second > 60) it = gtok_.erase(it); else ++it; }
            if (h_.unix_now) { const double u = h_.unix_now(); for (auto it = items_.begin(); it != items_.end();) { const double t0 = it->second.kind == K_TWICE ? it->second.u_got : (double) it->second.t_ms / 1000.0; if (t0 + keep_of(it->second.kind) < u) it = items_.erase(it); else ++it; } }   // (a TWICE: 90 days from its keeping)
            for (auto it = sig_new_.begin(); it != sig_new_.end();) { auto & q = it->second; while (!q.empty() && t - q.front() > 3600) q.pop_front(); if (q.empty()) it = sig_new_.erase(it); else ++it; }
        }
    }
    std::string stat() const {
        char b[460]; snprintf(b, sizeof b, "gossip_in=%llu gossip_out=%llu ihave=%llu graft=%llu bad=%llu given_up=%llu sync=%llu digests=%llu items=%zu held_back=%llu pending=%zu twice_late=%llu twice_wait_full=%llu",
            (unsigned long long) n_gossip_in, (unsigned long long) n_gossip_out, (unsigned long long) n_ihave, (unsigned long long) n_graft, (unsigned long long) n_bad, (unsigned long long) n_given_up,
            (unsigned long long) n_sync, (unsigned long long) n_digest, items_.size(), (unsigned long long) n_held_back, pend_.size(), (unsigned long long) n_twice_late, (unsigned long long) n_twice_wait_full);   // (round 523: twice_late=, twice_wait_full=)
        return b;
    }

private:
    struct Ent { std::string id; int round = 0; uint8_t kind = 0; };
    struct Pend { uint8_t kind = 0; std::string cur; double t = 0; bool by_sync = false; int round = 0; std::deque<std::pair<std::string, int>> ann; int tries = 1; };   // (v9.5t: tries, the GRAFTs to `cur`, 5b.4)
    struct Asm { std::string id, from; int pieces = 0, round = 0, tries = 0; double t0 = 0, t_last = 0; std::map<int, std::string> got; uint8_t kind = K_EXEV; };
    struct DEnt { std::string id; uint8_t kind = 0; std::string vh; };   // 03.3: a digest's entry: its id, kind and the first 4 bytes of BLAKE2b of its bytes
    struct Dig { int parts = 0; std::set<int> got; std::vector<DEnt> ents; double t = 0; };
    struct Got { int round = 0; std::string from; double t = 0; };
    SpreadConf c_; Hooks h_; std::string me_; dirmeet::Drbg * rng_ = nullptr; bool mute_ = false, in_sync_ = false; double t_sync_ = 30, t_prune_ = 0, t_took_ = -1e18;   // (v9.5w: t_took_, 5a.10)   // (the first periodic SYNC 30 s in: the links' own come first)
    std::map<std::string, std::vector<Ent>> batch_; std::map<std::string, double> batch_t_;
    std::map<std::string, Pend> pend_; std::map<std::string, Asm> asm_; std::map<std::string, Dig> dig_;
    std::map<std::pair<std::string, std::string>, double> bad_;   // (sender, id) -> ignored until
    std::map<std::string, double> sync_asked_, dig_sent_; std::set<std::string> lazy_; std::map<std::string, Got> got_;
    std::map<std::string, std::pair<double, double>> gtok_;   // an asker's GRAFT tokens and when they were counted
    std::map<std::string, Item> items_; std::map<std::string, std::deque<double>> sig_new_;
    struct TwWait { std::string from; int round = 0; double t = 0; };   // round 523 (3a.4, DIR-I75)
    std::map<std::string, TwWait> twice_wait_; double twice_wait_t_ = -1e18;
    void twice_wait_note(double t, const std::string & from, const std::string & id, int round) {   // only a TWICE refused because its key is unknown here
        if (id.size() != ID_B || dirmeet::get_le((const uint8_t *) id.data() + 32, 8) != TWICE_T || items_.count(id) || !h_.twice_ok || !h_.knows || h_.knows(h_.ku(id.substr(0, 32)))) return;
        if (twice_wait_.count(id)) return;
        if (twice_wait_.size() >= c_.twice_wait_max) { n_twice_wait_full++; return; }
        TwWait w; w.from = from; w.round = round; w.t = t; twice_wait_[id] = w;
    }

    double keep_of(uint8_t k) const { return k == K_HEAD ? c_.head_keep_s : c_.item_keep_s; }   // v9.5p: a head 24 hours, the evidence 90 days
    bool is_bad(const std::string & from, const std::string & id, double t) const { auto it = bad_.find({ from, id }); return it != bad_.end() && it->second > t; }
    void mark_bad(const std::string & from, const std::string & id, double t) { if (bad_.size() < 65536) bad_[{ from, id }] = t + c_.bad_s; n_bad++; }
    bool want_id(const std::string & id, uint8_t kind) const {
        if (id.size() != ID_B) return false; const uint64_t s = dirmeet::get_le((const uint8_t *) id.data() + 32, 8);
        if (kind == K_CARD) return h_.wants(h_.ku(id.substr(0, 32)), s);
        if (kind == K_TWICE) { if (s != TWICE_T || items_.count(id) || !h_.twice_ok) return false; return !h_.knows || h_.knows(h_.ku(id.substr(0, 32))); }   // 03.3 (m6): only for a key it knows
        if (is_item(kind)) { if (items_.count(id)) return false; if (h_.unix_now && (double) s / 1000.0 + keep_of(kind) < h_.unix_now()) return false; return true; }
        return false;   // 6: reserved
    }
    std::map<std::string, double> relay_t_;   // v9.5x (5a.11 (4)): when each neighbour last relayed something to us (5a.7's sign)
    double news_tok_ = -1, news_t_ = 0;   // v9.5x (5a.11 (4)): the news' token bucket
    bool news_token(double t) { if (news_tok_ < 0) { news_tok_ = c_.news_burst; news_t_ = t; } news_tok_ = std::min(c_.news_burst, news_tok_ + (t - news_t_) * c_.news_rate); news_t_ = t; if (news_tok_ < 1) return false; news_tok_ -= 1; return true; }
    bool graft_token(const std::string & from, double t) {   // a token bucket a GRAFT's asker: 100 a second, 600 at once
        auto & g = gtok_[from]; if (g.second == 0 && g.first == 0) { g.first = c_.graft_burst; g.second = t; }
        g.first = std::min(c_.graft_burst, g.first + (t - g.second) * c_.graft_rate); g.second = t;
        if (g.first < 1) return false; g.first -= 1; return true;
    }
    void batch_add(double t, const std::string & p, const std::string & id, int round, uint8_t kind) {
        auto & v = batch_[p]; if (v.size() >= 4096) return; for (auto & e : v) if (e.id == id) return;
        if (v.empty()) batch_t_[p] = t; Ent e; e.id = id; e.round = round; e.kind = kind; v.push_back(e);
    }
    void pend_add(double t, const std::string & from, const std::string & id, int round, uint8_t kind, bool by_sync) {
        auto it = pend_.find(id);
        if (it == pend_.end()) {
            if (pend_.size() >= c_.pend_max) { n_pend_full++; return; }
            Pend p; p.kind = kind; p.cur = from; p.t = t; p.by_sync = by_sync; p.round = round; pend_[id] = p;
            h_.out(from, F_GRAFT, id + std::string(1, (char) round) + std::string(1, (char) kind)); n_graft++; return;   // GRAFT at once (M3 e)
        }
        Pend & p = it->second; if (from == p.cur) return; for (auto & a : p.ann) if (a.first == from) return;
        if ((int) p.ann.size() < c_.announcers) p.ann.push_back({ from, round });
    }
    void graft_next(double t, const std::string & id, bool timed = false) {   // no GOSSIP in 500 ms: the next announcer; none left: given up (SYNC repairs)
        auto it = pend_.find(id); if (it == pend_.end()) return; Pend & p = it->second;
        if (timed && p.ann.empty() && p.tries < 2 && want_id(id, p.kind) && !is_bad(p.cur, id, t)) {   // v9.5t (directory-spec 5b.4): none left, the last one GRAFTed a second time first (a GRAFT or its GOSSIP lost), never after a bad frame
            p.tries++; p.t = t; h_.out(p.cur, F_GRAFT, id + std::string(1, (char) p.round) + std::string(1, (char) p.kind)); n_graft++; n_regraft++; return; }
        if (p.ann.empty() || !want_id(id, p.kind)) { if (want_id(id, p.kind)) n_given_up++; pend_.erase(it); return; }
        p.cur = p.ann.front().first; p.round = p.ann.front().second; p.ann.pop_front(); p.t = t; p.tries = 1;
        h_.out(p.cur, F_GRAFT, id + std::string(1, (char) p.round) + std::string(1, (char) p.kind)); n_graft++;
    }
    void gossip_send(double t, const std::string & to, const std::string & id, uint8_t kind, int round, int piece) {
        (void) t;
        if (kind == K_CARD) {
            const std::string w = h_.bytes_of(h_.ku(id.substr(0, 32)), dirmeet::get_le((const uint8_t *) id.data() + 32, 8)); if (w.empty()) return;
            std::string k; uint64_t s = 0; if (!h_.card_id(w, k, s)) return;
            std::string m = id_of(k, s); m.push_back((char) round); m.push_back((char) K_CARD); dirmeet::put_le(m, w.size(), 2); m += w; h_.out(to, F_GOSSIP, m); n_gossip_out++; return;
        }
        auto it = items_.find(id); if (it == items_.end() || it->second.kind != kind) return;
        const std::string & w = it->second.bytes;
        if (kind == K_EXVF) { std::string m = id; m.push_back((char) round); m.push_back((char) kind); dirmeet::put_le(m, w.size(), 2); m += w; h_.out(to, F_GOSSIP, m); n_gossip_out++; return; }
        const int pieces = (int) ((w.size() + PIECE_B - 1) / PIECE_B);
        for (int i = 0; i < pieces; i++) { if (piece >= 0 && i != piece) continue;
            const std::string ch = w.substr((size_t) i * PIECE_B, PIECE_B); std::string m = id; m.push_back((char) round); m.push_back((char) kind); dirmeet::put_le(m, ch.size() + 2, 2);
            m.push_back((char) i); m.push_back((char) pieces); m += ch; h_.out(to, F_GOSSIP, m); n_gossip_out++; }
    }
    void gossip_in(double t, const std::string & from, const std::string & b) {
        if (b.size() < GOSSIP_HDR) return; const std::string id = b.substr(0, ID_B); const int round = (uint8_t) b[40]; const uint8_t kind = (uint8_t) b[41];
        const size_t len = (size_t) dirmeet::get_le((const uint8_t *) b.data() + 42, 2); if (b.size() != GOSSIP_HDR + len) return;
        if (c_.revoke_swarm && kind == K_REVOKE) { rev_gossip(t, from, id, round, b.substr(GOSSIP_HDR)); return; }   // round 977 (5b.5)
        if (is_bad(from, id, t)) return; n_gossip_in++; const std::string w = b.substr(GOSSIP_HDR);
        const bool own = id.compare(0, 32, h_.kw(me_)) == 0;   // v9.5y (5a.12): a card of our own key answers our ask (no neighbour announces it to us): not relaying
        if (!own && id.compare(0, 32, h_.kw(from)) != 0) { if (h_.relayed) h_.relayed(t, from); relay_t_[from] = t; }   // v9.5t (5a.7); v9.5x (5a.11 (4))
        if (h_.heard) h_.heard(t, from, id);   // v9.5v (5a.9)
        auto pn = pend_.find(id); const bool by_sync = pn != pend_.end() && pn->second.by_sync;
        struct SyncMark { bool & b; ~SyncMark() { b = false; } } sync_mark{ in_sync_ }; in_sync_ = by_sync;   // v9.5v (5a.9): what a SYNC's digest asked is told to nobody's account (an old card a new link's digest brings is held by the others already)
        if (kind == K_CARD) {
            std::string k; uint64_t s = 0;
            if (w.size() > c_.card_max || !h_.card_id(w, k, s) || id_of(k, s) != id) { mark_bad(from, id, t); graft_next(t, id); return; }   // a GOSSIP must carry its own id (an older card under a newer id: a bad frame)
            const int r = h_.take(t, w, from, round, by_sync);
            if (r == 1 || r == 2 || r == 3) pend_.erase(id);   // (v9.7w, directory-spec 3a.5b: 3, not taken by a host's limit: nobody's fault, neither a duplicate nor a bad frame)
            if (r == 2 && c_.plumtree && is_peer(from) && !own) { lazy_.insert(from); h_.out(from, F_PRUNE, std::string()); n_prune++; }   // a duplicate: its sender lazy (v9.5y: not our own card, the answer to our ask)
            if (r < 0) { mark_bad(from, id, t); graft_next(t, id); }
            return;
        }
        if (kind == K_EXVF) { std::string got; if (!item_id(kind, w, got) || got != id || item_take(t, kind, w, from, round, got) < 0) { mark_bad(from, id, t); graft_next(t, id); } return; }
        if (!is_pieced(kind) || w.size() < 3) return;
        const int piece = (uint8_t) w[0], pieces = (uint8_t) w[1];
        if (pieces < 1 || pieces > PIECES_MAX || piece >= pieces || w.size() - 2 > PIECE_B || (piece < pieces - 1 && w.size() - 2 != PIECE_B)) { mark_bad(from, id, t); return; }
        if (!want_id(id, kind)) return;
        const std::string ak = id + from; auto ai = asm_.find(ak);   // one assembly a sender (interleaved senders never stall each other)
        if (ai == asm_.end()) { if (asm_.size() >= 256 || ((kind == K_TWICE || kind == K_HEAD) && pieces > 3)) return; Asm na; na.id = id; na.from = from; na.pieces = pieces; na.round = round; na.t0 = t; na.kind = kind; ai = asm_.emplace(ak, na).first; }
        else if (ai->second.pieces != pieces) { asm_.erase(ai); mark_bad(from, id, t); return; }   // one sender, two piece counts: a bad frame
        Asm & a = ai->second; a.got[piece] = w.substr(2); a.t_last = t;
        if ((int) a.got.size() < a.pieces) return;
        std::string whole; for (auto & pc : a.got) whole += pc.second;
        for (auto it = asm_.begin(); it != asm_.end();) { if (it->second.id == id) it = asm_.erase(it); else ++it; }
        std::string got; if (!item_id(kind, whole, got) || got != id || item_take(t, kind, whole, from, round, got) < 0) { mark_bad(from, id, t); graft_next(t, id); }
    }
    bool item_id(uint8_t kind, const std::string & w, std::string & id) const {
        if (kind == K_TWICE) { std::string k; if (!h_.twice_ok || !h_.twice_ok(w, k)) return false; id = id_of(k, TWICE_T); return true; }   // 03.3: the key the host's check names
        std::string s32; uint64_t tms = 0; if (!item_fields(kind, w, s32, tms)) return false; id = id_of(h_.ku(s32), tms); return true; }
    int twice_take(double t, const std::string & w, const std::string & from, int round, std::string & id_out) {   // 03.3 (3a.4, DIR-I11): checked by the host, kept for a key it knows, one a key, 1,000 at most, 90 days
        std::string k; if (!h_.twice_ok || w.size() > TWICE_MAX || !h_.twice_ok(w, k)) return -1;
        id_out = id_of(k, TWICE_T); pend_.erase(id_out);
        if (items_.count(id_out)) return 2;
        if (h_.knows && !h_.knows(k)) return 2;   // m6: a key unknown here: neither kept nor passed on (not a fault of its sender)
        { size_t n = 0; auto old = items_.end(); for (auto it = items_.begin(); it != items_.end(); ++it) if (it->second.kind == K_TWICE) { n++; if (old == items_.end() || it->second.u_got < old->second.u_got) old = it; }
          if (n >= TWICE_KEEP_MAX && old != items_.end()) items_.erase(old); }
        Item x; x.kind = K_TWICE; x.bytes = w; x.signer = k; x.t_ms = TWICE_T; x.t_got = t; x.u_got = h_.unix_now ? h_.unix_now() : 0; items_[id_out] = x; n_items++;
        if (h_.item_new) h_.item_new(t, K_TWICE, w);   // (the host's effect: the key's card of that sequence dropped, its weight halved, its file written)
        announce(t, k, TWICE_T, K_TWICE, round + 1, from); return 1;   // (one a key: the 4 an hour of a signer does not bind it)
    }
    // an item: its structure, its signature, its age; kept by (signer, t); 16 a signer, 2,000 in all; 4 new a signer an hour passed on.
    // 1 new, 2 held already, -1 refused; id_out its id
    int item_take(double t, uint8_t kind, const std::string & w, const std::string & from, int round, std::string & id_out) {
        if (kind == K_TWICE) return twice_take(t, w, from, round, id_out);
        std::string s32; uint64_t tms = 0; if (!item_fields(kind, w, s32, tms)) return -1;
        const std::string signer = h_.ku(s32);
        if (!h_.verify(signer, item_domain(kind) + w.substr(0, w.size() - 64), w.substr(w.size() - 64))) return -1;   // DIR-I36: never kept nor passed on unchecked
        if (h_.unix_now) { const double u = h_.unix_now(), ts = (double) tms / 1000.0; if (ts > u + c_.skew_s || ts + keep_of(kind) < u) return -1; }
        if (kind == K_HEAD && (!h_.item_ok || !h_.item_ok(kind, w))) return -1;   // v9.5p (4d, UT-I11): the release's signature, checked by the host before anything is kept or passed on
        id_out = id_of(signer, tms); pend_.erase(id_out);
        if (items_.count(id_out)) return 2;
        { std::vector<std::string> mine; for (auto & it : items_) if (it.second.signer == signer && (it.second.kind == K_HEAD) == (kind == K_HEAD)) mine.push_back(it.first);   // 16 a signer: its oldest out; round 523 (5b, DIR-I76): its heads, 8, counted apart
          if ((int) mine.size() >= (kind == K_HEAD ? c_.head_per_speaker : c_.item_per_signer)) { std::string old = mine[0]; for (auto & m : mine) if (items_[m].t_ms < items_[old].t_ms) old = m; items_.erase(old); } }
        if (kind == K_HEAD) { size_t n = 0; auto old = items_.end(); for (auto it = items_.begin(); it != items_.end(); ++it) if (it->second.kind == K_HEAD) { n++; if (old == items_.end() || it->second.t_ms < old->second.t_ms) old = it; }
            if (n >= c_.heads_max && old != items_.end()) items_.erase(old); }   // v9.5p (4d): 256 heads a swarm, the oldest head out (never an evidence item)
        if (items_.size() >= c_.items_max) { auto old = items_.begin(); for (auto it = items_.begin(); it != items_.end(); ++it) if (it->second.t_ms < old->second.t_ms) old = it; items_.erase(old); }
        Item x; x.kind = kind; x.bytes = w; x.signer = signer; x.t_ms = tms; x.t_got = t; items_[id_out] = x; n_items++;
        if (!from.empty() && h_.item_new) h_.item_new(t, kind, w);
        auto & q = sig_new_[(kind == K_HEAD ? std::string("h") : std::string("e")) + signer]; while (!q.empty() && t - q.front() > 3600) q.pop_front();   // (round 523, DIR-I76: a speaker's heads have their own 4 an hour)
        if ((int) q.size() >= c_.item_new_hour) { n_held_back++; return 1; }   // kept where it landed, never announced (DIR-I36)
        q.push_back(t); announce(t, signer, tms, kind, round + 1, from); return 1;
    }
    bool is_peer(const std::string & k) const { for (auto & p : h_.peers()) if (p == k) return true; return false; }
    std::string vhash(const std::string & bytes) const { return dirmeet::b2b(bytes, 4); }   // 03.3: a version's 4 bytes (two cards of one id that differ show here)
    std::vector<DEnt> entries() const {   // every fresh card and held item: (id, kind, its bytes' 4-byte hash), sorted
        std::vector<DEnt> v;
        for (auto & f : h_.fresh()) { DEnt e; e.id = id_of(f.first, f.second); e.kind = K_CARD; e.vh = vhash(h_.bytes_of(f.first, f.second)); v.push_back(e); }
        for (auto & it : items_) { DEnt e; e.id = it.first; e.kind = it.second.kind; e.vh = vhash(it.second.bytes); v.push_back(e); }
        std::sort(v.begin(), v.end(), [](const DEnt & a, const DEnt & b) { return a.id != b.id ? a.id < b.id : a.kind < b.kind; }); return v;
    }
    uint16_t sync_hash(std::string & h16) const {
        const auto v = entries(); std::string m; for (auto & e : v) { m += e.id; m.push_back((char) e.kind); m += e.vh; }
        h16 = dirmeet::b2b(m, 16); return (uint16_t) std::min<size_t>(v.size(), 65535);
    }
    void sync_hash_send(double t, const std::string & p) { std::string h; std::string m; dirmeet::put_le(m, sync_hash(h), 2); m += h; h_.out(p, F_SYNC_HASH, m); sync_asked_[p] = t; n_sync++; }
    void digest_send(const std::string & to) {
        auto v = entries(); if (mute_) { std::vector<DEnt> o; for (auto & e : v) if (h_.ku(e.id.substr(0, 32)) == me_) o.push_back(e); v.swap(o); }
        const size_t per = (size_t) c_.sync_n, cap = per * 255; if (v.size() > cap) v.resize(cap);
        const int parts = std::max(1, (int) ((v.size() + per - 1) / per));
        for (int p = 0; p < parts; p++) { const size_t a = (size_t) p * per, n = std::min(per, v.size() > a ? v.size() - a : 0);
            std::string m; m.push_back((char) p); m.push_back((char) parts); m.push_back((char) n);
            for (size_t i = a; i < a + n; i++) { m += v[i].id; m.push_back((char) v[i].kind); m += v[i].vh; } h_.out(to, F_SYNC, m); }
        n_digest++;
    }
    void digest_done(double t, const std::string & from, const std::vector<DEnt> & theirs) {
        std::map<std::string, uint64_t> their_seq; std::set<std::string> their_items, their_keys; size_t took = 0; int probes = 0;   // (v9.5t: their_keys, 5a.6)
        std::map<std::string, std::string> mine; for (auto & e : entries()) if (e.kind == K_CARD) mine[e.id] = e.vh;
        for (auto & e : theirs) {
            if (e.kind == K_CARD) { const std::string k = e.id.substr(0, 32); const uint64_t s = dirmeet::get_le((const uint8_t *) e.id.data() + 32, 8); uint64_t & m = their_seq[k]; if (s > m) m = s; their_keys.insert(h_.ku(k));
                auto my = mine.find(e.id); if (my != mine.end() && my->second != e.vh && probes < 8) { probes++; n_vprobe++; h_.out(from, F_GRAFT, e.id + std::string(1, '\0') + std::string(1, (char) K_CARD)); } }   // 03.3: one id, two versions: its card fetched (step 5 sees the TWICE)
            else if (is_item(e.kind)) their_items.insert(e.id);
            if (took < c_.digest_take_max && want_id(e.id, e.kind)) { pend_add(t, from, e.id, 0, e.kind, true); took++; }   // what we lack: GRAFTed from it (by SYNC)
        }
        for (auto & f : h_.fresh()) { if (mute_ && f.first != me_) continue; auto it = their_seq.find(h_.kw(f.first)); if (it == their_seq.end() || it->second < f.second) batch_add(t, from, id_of(f.first, f.second), 0, K_CARD); }   // what it lacks: our IHAVEs
        if (!mute_) for (auto & it : items_) if (!their_items.count(it.first)) batch_add(t, from, it.first, 0, it.second.kind);
        if (!mute_ && h_.records && !their_keys.empty()) h_.records(t, from, &their_keys);   // v9.5t (5a.6): a card it holds of a key we hold DEAD or LEFT: that record
    }
};

// ---- the selftest SP (mt-node's; directory-spec 5b): five nodes in a line 0-1-2-3-4 with stand-in cards ("SC|key|seq|flag":
// flag b a card that fails its checks, l a hand-over card with a loopback field 11) and stand-in signatures (BLAKE2b-512 of a
// per-key secret: the protocol, not the curve). A card made at 0 crosses the line in order; an older card is not passed on;
// a bad card and a loopback card are not passed on; an EXEV of three pieces crosses the line; a forged EXVF is held by nobody;
// a node that missed a card (its line cut) has it after its wake's SYNC.
inline bool selftest(std::string & why) {
    struct Q { double t; int from, to; uint8_t ty; std::string body; };
    const int N = 5; std::vector<Spread> sp((size_t) N); std::vector<dirmeet::Drbg> rng((size_t) N); std::vector<std::map<std::string, std::pair<uint64_t, std::string>>> st((size_t) N);
    std::vector<std::map<std::string, double>> got_t((size_t) N); std::vector<Q> q; double now = 0; bool cut4 = false; std::vector<std::vector<int>> seen_old((size_t) N);
    auto name = [](int i) { return std::string("n") + std::to_string(i); };
    auto idx = [](const std::string & k) { return k.size() == 2 && k[0] == 'n' ? k[1] - '0' : -1; };
    auto bad = [&](const char * w) { why = w; return false; };
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    auto card = [](const std::string & k, uint64_t s, char flag) { return "SC|" + k + "|" + std::to_string(s) + "|" + std::string(1, flag); };
    auto parse = [](const std::string & w, std::string & k, uint64_t & s, char & flag) {
        if (w.compare(0, 3, "SC|") != 0) return false; const size_t a = w.find('|', 3), z = a == std::string::npos ? a : w.find('|', a + 1);
        if (z == std::string::npos || z + 2 != w.size()) return false; k = w.substr(3, a - 3); s = strtoull(w.substr(a + 1, z - a - 1).c_str(), nullptr, 10); flag = w[z + 1]; return true; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("sp-sig|" + k + "|" + m, 64); };
    for (int i = 0; i < N; i++) {
        rng[(size_t) i].seed("sp-selftest-" + std::to_string(i)); Hooks h;
        h.out = [&, i](const std::string & to, uint8_t ty, const std::string & b) { const int j = idx(to); if (j < 0 || j == i) return; if (cut4 && (i == 4 || j == 4)) return; q.push_back({ now + 0.005, i, j, ty, b }); };
        h.peers = [i, name]() { std::vector<std::string> v; if (i > 0) v.push_back(name(i - 1)); if (i < 4) v.push_back(name(i + 1)); return v; };
        h.heads = []() { return std::vector<std::string>(); }; h.ups = []() { return std::vector<std::string>(); }; h.kw = kw; h.ku = ku;
        h.wants = [&st, i, name](const std::string & k, uint64_t s) { if (k == name(i)) return false; auto it = st[(size_t) i].find(k); return it == st[(size_t) i].end() || it->second.first < s; };
        h.bytes_of = [&st, i](const std::string & k, uint64_t s) { auto it = st[(size_t) i].find(k); return it != st[(size_t) i].end() && it->second.first >= s ? it->second.second : std::string(); };
        h.fresh = [&st, i]() { std::vector<std::pair<std::string, uint64_t>> v; for (auto & kv : st[(size_t) i]) v.push_back({ kv.first, kv.second.first }); return v; };
        h.card_id = [parse](const std::string & w, std::string & k, uint64_t & s) { char f = 0; return parse(w, k, s, f); };
        h.take = [&, i](double t, const std::string & w, const std::string & from, int round, bool) {
            std::string k; uint64_t s = 0; char f = 0; if (!parse(w, k, s, f) || f != 'g') return -1;   // b: fails its checks; l: a hand-over card (refused by Spread's rule, the host's check)
            auto it = st[(size_t) i].find(k); if (it != st[(size_t) i].end() && it->second.first >= s) { if (it->second.first > s) seen_old[(size_t) i].push_back(1); return 2; }
            st[(size_t) i][k] = { s, w }; got_t[(size_t) i][k + "|" + std::to_string(s)] = t; sp[(size_t) i].announce(t, k, s, K_CARD, round + 1, from); return 1; };
        h.verify = [sig](const std::string & k, const std::string & m, const std::string & s) { return s.size() == 64 && sig(k, m) == s; };
        h.unix_now = [&now]() { return 1794960000.0 + now; }; h.item_new = [](double, uint8_t, const std::string &) {};
        SpreadConf c; sp[(size_t) i].setup(c, h, name(i), &rng[(size_t) i]);
    }
    auto run = [&](double until) {
        while (now < until) {
            now += 0.01; std::vector<Q> due, rest; for (auto & m : q) (m.t <= now ? due : rest).push_back(m); q.swap(rest);
            for (auto & m : due) sp[(size_t) m.to].frame(now, name(m.from), m.ty, m.body);
            for (int i = 0; i < N; i++) sp[(size_t) i].tick(now);
        }
    };
    auto inject = [&](int at, int from, const std::string & w) { std::string k; uint64_t s = 0; char f = 0; parse(w, k, s, f); std::string m = sp[0].id_of(k, s); m.push_back('\0'); m.push_back((char) K_CARD); dirmeet::put_le(m, w.size(), 2); m += w; sp[(size_t) at].frame(now, name(from), F_GOSSIP, m); };
    const uint64_t s10 = 1794960000000010ull;
    st[0]["n0"] = { s10, card("n0", s10, 'g') }; sp[0].announce(now, "n0", s10, K_CARD, 0, std::string()); run(now + 2.0);
    for (int i = 1; i < N; i++) if (!st[(size_t) i].count("n0") || st[(size_t) i]["n0"].first != s10) return bad("a card made at node 0 did not cross a 5-node line in 2 s");
    for (int i = 2; i < N; i++) if (!(got_t[(size_t) i]["n0|" + std::to_string(s10)] > got_t[(size_t) i - 1]["n0|" + std::to_string(s10)])) return bad("a card did not cross the line in order");
    inject(2, 1, card("n0", s10 - 5, 'g')); run(now + 1.0);
    if (seen_old[2].empty() || !seen_old[3].empty() || st[3]["n0"].first != s10) return bad("an older card was taken or passed on");
    inject(0, 1, card("n9", s10 + 7, 'b')); inject(0, 1, card("n8", s10 + 8, 'l')); run(now + 1.5);
    for (int i = 0; i < N; i++) if (st[(size_t) i].count("n9") || st[(size_t) i].count("n8")) return bad("a bad card or a loopback card was taken or passed on");
    {   // an EXEV of 2,500 bytes (three pieces) from node 4 crosses the line; a forged EXVF is held by nobody
        std::string ex = "DNEX1" + kw("n4") + std::string(32, 'x'); dirmeet::put_le(ex, (uint64_t) ((1794960000.0 + now) * 1000.0), 8); ex += std::string(2500 - ex.size() - 64, 'e'); ex += sig("n4", "DNILE-EXEV1" + ex);
        if (!sp[4].offer(now, K_EXEV, ex)) return bad("a good EXEV was refused at its own node");
        std::string vf = "DNXV1" + std::string(32, 'h') + kw("n1"); dirmeet::put_le(vf, 3, 2); vf += "cpu"; vf.push_back('\0'); dirmeet::put_le(vf, (uint64_t) ((1794960000.0 + now) * 1000.0), 8); vf += sig("n2", "DNILE-EXVF1" + vf);
        if (sp[1].offer(now, K_EXVF, vf)) return bad("a forged EXVF was taken");
        run(now + 3.0);
        const std::string id = sp[0].id_of("n4", dirmeet::get_le((const uint8_t *) ex.data() + 69, 8));
        for (int i = 0; i < N; i++) if (!sp[(size_t) i].has_item(id) || sp[(size_t) i].items().at(id).bytes != ex) return bad("an EXEV of three pieces did not cross the line whole");
        for (int i = 0; i < N; i++) for (auto & it : sp[(size_t) i].items()) if (it.second.kind == K_EXVF) return bad("a forged EXVF is held");
    }
    cut4 = true; const uint64_t s30 = s10 + 1000000; st[0]["k1"] = { s30, card("k1", s30, 'g') }; sp[0].announce(now, "k1", s30, K_CARD, 0, std::string()); run(now + 2.0);   // (a key no node owns: a node never takes a card of its own key)
    if (st[4].count("k1") || !st[3].count("k1")) return bad("the cut node got the card, or its neighbour did not");
    cut4 = false; sp[4].wake(now); run(now + 3.0);
    if (!st[4].count("k1") || st[4]["k1"].first != s30) return bad("a node that missed a card does not have it after its wake's SYNC");
    return true;
}

// ---- v9.5t: the selftest G2 (mt-node's; directory-spec 5b.4): a node told of a card by one neighbour alone GRAFTs it at once
// and, no GOSSIP in 0.5 s, GRAFTs the same neighbour a second time before it gives the card up; told by two, it tries the second
// after 0.5 s, then that one a second time, and gives up only after
inline bool graft2_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    std::vector<std::pair<std::string, uint8_t>> out; Spread sp; dirmeet::Drbg rng; rng.seed("g2-selftest"); Hooks h;
    h.out = [&out](const std::string & to, uint8_t ty, const std::string &) { out.push_back({ to, ty }); };
    h.peers = []() { return std::vector<std::string>{ "p1", "p2" }; }; h.heads = []() { return std::vector<std::string>(); }; h.ups = []() { return std::vector<std::string>(); };
    h.kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; }; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    h.wants = [](const std::string &, uint64_t) { return true; }; h.bytes_of = [](const std::string &, uint64_t) { return std::string(); };
    h.fresh = []() { return std::vector<std::pair<std::string, uint64_t>>(); }; h.take = [](double, const std::string &, const std::string &, int, bool) { return -1; };
    h.card_id = [](const std::string &, std::string &, uint64_t &) { return false; }; h.verify = [](const std::string &, const std::string &, const std::string &) { return false; };
    h.unix_now = []() { return 1794960000.0; }; h.item_new = [](double, uint8_t, const std::string &) {};
    SpreadConf c; sp.setup(c, h, "n0", &rng);
    auto ihave = [&](double t, const std::string & from, const std::string & k) { std::string b(1, '\1'); b += sp.id_of(k, 7); b.push_back('\0'); b.push_back((char) K_CARD); sp.frame(t, from, F_IHAVE, b); };
    auto grafts = [&](const std::string & to) { int n = 0; for (auto & o : out) if (o.first == to && o.second == F_GRAFT) n++; return n; };
    ihave(1.0, "p1", "m5"); if (grafts("p1") != 1) return bad("an IHAVE not GRAFTed at once (the selftest's own frame)"); out.clear();
    sp.tick(1.3); if (grafts("p1") != 0) return bad("a GRAFT sent again within 0.5 s");
    sp.tick(1.55); if (grafts("p1") != 1 || sp.n_given_up != 0) return bad("a card told by one neighbour alone, no GOSSIP in 0.5 s, given up without a second GRAFT to it"); out.clear();
    sp.tick(2.1); if (grafts("p1") != 0 || sp.n_given_up != 1) return bad("a card GRAFTed twice from a silent lone announcer not given up after the second"); out.clear();
    ihave(3.0, "p1", "m6"); ihave(3.1, "p2", "m6"); out.clear();
    sp.tick(3.55); if (grafts("p2") != 1 || grafts("p1") != 0) return bad("a silent first announcer GRAFTed again while a second one was left"); out.clear();
    sp.tick(4.1); if (grafts("p2") != 1 || sp.n_given_up != 1) return bad("the last announcer of two not GRAFTed a second time"); out.clear();
    sp.tick(4.7); if (grafts("p1") + grafts("p2") != 0 || sp.n_given_up != 2) return bad("a card not given up after its last announcer's second GRAFT");
    return true;
}

// ---- v9.5r: the selftest XV (mt-node's; directory-spec 5b.3): an EXVF made byte for byte as integrity-spec 6b and mt-block's
// exvf_body make it ("DNXV1" | the EXEV's hash | the verifier's key | its kind, u16 length and bytes | outcome | t | sig):
// its signer and t read; kept by a node and announced to its neighbour; one signed by another key and one of the old
// 72-byte layout (a byte before the kind) refused
inline bool exvf_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto sig = [](const std::string & k, const std::string & m) { return dirmeet::b2b("xv-sig|" + k + "|" + m, 64); };
    const double U0 = 1794960000.0; const uint64_t tms = (uint64_t) ((U0 + 5.0) * 1000.0);
    auto exvf = [&](const std::string & signer, const std::string & by, bool old_layout) { std::string r = "DNXV1" + std::string(32, 'h') + kw(signer); dirmeet::put_le(r, 3, 2);
        if (old_layout) r.push_back('\0'); r += "cpu"; r.push_back('\0'); dirmeet::put_le(r, tms, 8); return r + sig(by, std::string("DNILE-EXVF1") + r); };
    { std::string s32; uint64_t t = 0; const std::string g = exvf("v1", "v1", false);
      if (g.size() != 147 || !item_fields(K_EXVF, g, s32, t) || s32 != kw("v1") || t != tms) return bad("an EXVF of integrity-spec 6b's layout not read (its signer, its t)"); }
    std::vector<std::pair<std::string, uint8_t>> out; Spread sp; dirmeet::Drbg rng; rng.seed("xv-selftest"); Hooks h;
    h.out = [&out](const std::string & to, uint8_t ty, const std::string &) { out.push_back({ to, ty }); };
    h.peers = []() { return std::vector<std::string>{ "p1" }; }; h.heads = []() { return std::vector<std::string>(); }; h.ups = []() { return std::vector<std::string>(); };
    h.kw = kw; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    h.wants = [](const std::string &, uint64_t) { return false; }; h.bytes_of = [](const std::string &, uint64_t) { return std::string(); };
    h.fresh = []() { return std::vector<std::pair<std::string, uint64_t>>(); }; h.take = [](double, const std::string &, const std::string &, int, bool) { return -1; };
    h.card_id = [](const std::string &, std::string &, uint64_t &) { return false; };
    h.verify = [sig](const std::string & k, const std::string & m, const std::string & s) { return s.size() == 64 && sig(k, m) == s; };
    h.unix_now = [U0]() { return U0 + 6.0; }; h.item_new = [](double, uint8_t, const std::string &) {};
    SpreadConf c; sp.setup(c, h, "n0", &rng);
    if (!sp.offer(6.0, K_EXVF, exvf("v1", "v1", false)) || !sp.has_item(sp.id_of("v1", tms))) return bad("a good EXVF of 6b's layout not kept");
    sp.tick(6.1); int ihave = 0; for (auto & o : out) if (o.first == "p1" && o.second == F_IHAVE) ihave++;
    if (ihave != 1) return bad("a kept EXVF not announced to the neighbour");
    if (sp.offer(6.2, K_EXVF, exvf("v2", "v3", false)) || sp.has_item(sp.id_of("v2", tms))) return bad("an EXVF signed by another key kept");
    if (sp.offer(6.3, K_EXVF, exvf("v4", "v4", true)) || sp.has_item(sp.id_of("v4", tms))) return bad("an EXVF of the old 72-byte layout kept");
    return true;
}

// ---- round 523: the selftests LK (mt-node's; directory-spec 3a.4's late TWICE, DIR-I75; 5b's caps a kind, DIR-I76)
inline Hooks lk_hooks(std::vector<std::pair<std::string, uint8_t>> & out, bool & knows_k) {
    Hooks h;
    h.out = [&out](const std::string & to, uint8_t ty, const std::string &) { out.push_back({ to, ty }); };
    h.peers = []() { return std::vector<std::string>{ "p1", "p2" }; }; h.heads = []() { return std::vector<std::string>(); }; h.ups = []() { return std::vector<std::string>(); };
    h.kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; }; h.ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    h.wants = [](const std::string &, uint64_t) { return true; }; h.bytes_of = [](const std::string &, uint64_t) { return std::string(); };
    h.fresh = []() { return std::vector<std::pair<std::string, uint64_t>>(); }; h.take = [](double, const std::string &, const std::string &, int, bool) { return -1; };
    h.card_id = [](const std::string &, std::string &, uint64_t &) { return false; }; h.verify = [](const std::string &, const std::string &, const std::string &) { return true; };
    h.unix_now = []() { return 1794960000.0; }; h.item_new = [](double, uint8_t, const std::string &) {};
    h.twice_ok = [](const std::string &, std::string & k) { k = "kx"; return true; }; h.knows = [&knows_k](const std::string & k) { return (k == "kx" || k == "ky") && knows_k; };
    h.item_ok = [](uint8_t, const std::string &) { return true; };
    return h;
}
inline bool late_twice_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    std::vector<std::pair<std::string, uint8_t>> out; bool knows = false; Spread sp; dirmeet::Drbg rng; rng.seed("lk-selftest"); Hooks h = lk_hooks(out, knows);
    SpreadConf c; sp.setup(c, h, "n0", &rng);
    auto ihave_tw = [&](double t, const std::string & from, const char * key = "kx") { std::string b(1, '\1'); b += sp.id_of(key, TWICE_T); b.push_back('\0'); b.push_back((char) K_TWICE); sp.frame(t, from, F_IHAVE, b); };
    auto grafts = [&](const std::string & to) { int n = 0; for (auto & o : out) if (o.first == to && o.second == F_GRAFT) n++; return n; };
    ihave_tw(1.0, "p1"); sp.tick(1.0); if (grafts("p1") != 0) return bad("a TWICE of a key unknown here GRAFTed (m6)");
    sp.tick(2.5); if (grafts("p1") != 0 || sp.n_twice_late != 0) return bad("a remembered TWICE pulled while its key is still unknown");
    knows = true; sp.tick(3.6); if (grafts("p1") != 1 || sp.n_twice_late != 1) return bad("a remembered TWICE not pulled within a second of its key known (DIR-I75)");
    out.clear(); knows = false; ihave_tw(10.0, "p2"); sp.tick(10.0); sp.tick(131.5); knows = true; sp.tick(133.0);
    if (grafts("p2") != 0 || sp.n_twice_late != 1) return bad("a remembered TWICE pulled after its 120 s");
    out.clear(); knows = true; ihave_tw(140.0, "p1", "ky"); if (grafts("p1") != 1 || sp.n_twice_late != 1) return bad("a TWICE of a known key not GRAFTed at once, as before");
    return true;
}
inline bool kinds_selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    std::vector<std::pair<std::string, uint8_t>> out; bool knows = true; Spread sp; dirmeet::Drbg rng; rng.seed("lk-selftest2"); Hooks h = lk_hooks(out, knows);
    SpreadConf c; sp.setup(c, h, "n0", &rng);
    const std::string S(32, 's'); const uint64_t u = 1794960000ull;
    auto le8 = [](uint64_t v) { std::string s; for (int i = 0; i < 8; i++) s.push_back((char) (v >> (8 * i))); return s; };
    auto exev = [&](uint64_t tms) { return std::string("DNEX1") + S + std::string(32, 'x') + le8(tms) + std::string(64, 'g'); };
    auto head = [&](uint64_t tms) { return std::string("DNTH1") + S + le8(tms) + std::string("\x02\x00", 2) + "{}" + std::string(64, 'g'); };
    const uint64_t held0 = sp.n_held_back;
    for (int i = 0; i < 16; i++) if (!sp.offer(1.0 + i, K_EXEV, exev((u - 5000 + (uint64_t) i) * 1000))) return bad("an evidence item of the selftest's own frame not taken");
    if (sp.n_held_back - held0 != 12) return bad("a signer's 16 new evidence items in an hour: not 4 passed on and 12 held back");
    const uint64_t held1 = sp.n_held_back;
    for (int i = 0; i < 8; i++) if (!sp.offer(20.0 + i, K_HEAD, head((u - 3000 + (uint64_t) i) * 1000))) return bad("a head of the selftest's own frame not taken");
    if (sp.n_held_back - held1 != 4) return bad("a speaker's 8 new heads in an hour with 16 evidence items: not their own 4 passed on (DIR-I76: shared with the evidence)");
    for (int i = 0; i < 16; i++) if (!sp.has_item(sp.id_of(S, (u - 5000 + (uint64_t) i) * 1000))) return bad("a head pushed out the speaker's evidence (DIR-I76)");
    for (int i = 0; i < 8; i++) if (!sp.has_item(sp.id_of(S, (u - 3000 + (uint64_t) i) * 1000))) return bad("a speaker's 8 heads not all kept beside its 16 evidence items");
    if (!sp.offer(30.0, K_HEAD, head((u - 2000) * 1000)) || sp.has_item(sp.id_of(S, (u - 3000) * 1000)) || !sp.has_item(sp.id_of(S, (u - 3000 + 1) * 1000))) return bad("a ninth head did not push out the oldest head only");
    for (int i = 0; i < 16; i++) if (!sp.has_item(sp.id_of(S, (u - 5000 + (uint64_t) i) * 1000))) return bad("a ninth head pushed out evidence");
    if (!sp.offer(31.0, K_EXEV, exev((u - 1000) * 1000)) || sp.has_item(sp.id_of(S, (u - 5000) * 1000))) return bad("a seventeenth evidence item did not push out the oldest evidence item");
    return true;
}

// ---- round 977 (directory-spec 5b.5): kind 6's pure check, in memory: four nodes in a line (n0 - n1 - n2 - n3), stand-in REVOKEs
// ("DNOR1" | owner | device | from | BLAKE2b-512 of them) and a stand-in store (a device's card "held" with field 13 by an owner).
// With the option off nothing of kind 6 is kept, asked, answered or marked bad; with it on at n0, n1 and n2 a REVOKE crosses
// the line, each link acknowledged; n3 (off: a member of an older version) answers nothing and is told six times, then no more;
// a REVOKE no card of this swarm names is acknowledged as seen and not kept; a forged one marks its sender bad for that id;
// an unasked GOSSIP is not checked; the earlier `from` of two stands; items() (SYNC's entries) never holds one.
inline bool selftest_revoke(std::string & why) {
    struct Q { double t; int from, to; uint8_t ty; std::string body; };
    const int N = 4; std::vector<Spread> sp((size_t) N); std::vector<dirmeet::Drbg> rng((size_t) N); std::vector<std::set<std::string>> cards((size_t) N); std::vector<Q> q; double now = 0;
    std::vector<int> n_new((size_t) N, 0); int ih23 = 0; uint64_t out_n = 0;
    auto name = [](int i) { return std::string("n") + std::to_string(i); };
    auto idx = [](const std::string & k) { return k.size() == 2 && k[0] == 'n' ? k[1] - '0' : -1; };
    auto bad = [&](const char * w) { why = w; return false; };
    auto kw = [](const std::string & k) { std::string w = k; w.resize(32, '\0'); return w; };
    auto ku = [](const std::string & w) { std::string k = w; while (!k.empty() && k.back() == '\0') k.pop_back(); return k; };
    auto rv = [&](const std::string & owner, const std::string & dev, uint64_t from, bool forged) { std::string b = "DNOR1" + kw(owner) + kw(dev); dirmeet::put_le(b, from, 8); std::string s = dirmeet::b2b("rv-sig|" + b, 64); if (forged) s[0] ^= 1; return b + s; };
    auto mk = [&](int i, bool on) {
        rng[(size_t) i].seed("rv-selftest-" + std::to_string(i)); Hooks h;
        h.out = [&, i](const std::string & to, uint8_t ty, const std::string & b) { const int j = idx(to); if (j < 0 || j >= N || j == i) return; out_n++;
            if (i == 2 && j == 3 && ty == F_IHAVE && b.size() == 43 && (uint8_t) b[42] == K_REVOKE) ih23++; q.push_back({ now + 0.005, i, j, ty, b }); };
        h.peers = [i, name, N]() { std::vector<std::string> v; if (i > 0) v.push_back(name(i - 1)); if (i < N - 1) v.push_back(name(i + 1)); return v; };
        h.heads = []() { return std::vector<std::string>(); }; h.ups = []() { return std::vector<std::string>(); }; h.kw = kw; h.ku = ku;
        h.wants = [](const std::string &, uint64_t) { return false; };
        h.bytes_of = [&cards, i](const std::string & k, uint64_t) { for (auto & c : cards[(size_t) i]) if (c.compare(0, k.size() + 1, k + "|") == 0) return std::string("card"); return std::string(); };
        h.fresh = []() { return std::vector<std::pair<std::string, uint64_t>>(); };
        h.card_id = [](const std::string &, std::string &, uint64_t &) { return false; };
        h.take = [](double, const std::string &, const std::string &, int, bool) { return -1; };
        h.verify = [](const std::string &, const std::string &, const std::string &) { return false; };
        h.unix_now = [&now]() { return 1794960000.0 + now; }; h.item_new = [](double, uint8_t, const std::string &) {};
        h.revoke_ok = [&cards, i, ku](const std::string & w, std::string & dev, uint64_t & fr) {
            if (w.size() != REVOKE_ITEM_B || w.compare(0, 5, "DNOR1") != 0 || dirmeet::b2b("rv-sig|" + w.substr(0, 77), 64) != w.substr(77)) return -1;
            dev = w.substr(37, 32); fr = dirmeet::get_le((const uint8_t *) w.data() + 69, 8);
            return cards[(size_t) i].count(ku(dev) + "|" + ku(w.substr(5, 32))) ? 1 : 0; };
        h.revoke_new = [&n_new, i](double, const std::string &) { n_new[(size_t) i]++; };
        SpreadConf c; c.revoke_swarm = on; sp[(size_t) i] = Spread(); sp[(size_t) i].setup(c, h, name(i), &rng[(size_t) i]);
    };
    auto run = [&](double until) {
        while (now < until) { now += 0.05;
            for (size_t k = 0; k < q.size();) { if (q[k].t <= now) { const Q m = q[k]; q.erase(q.begin() + (long) k); sp[(size_t) m.to].frame(now, name(m.from), m.ty, m.body); } else k++; }
            for (int i = 0; i < N; i++) sp[(size_t) i].tick(now); } };
    const std::string R1 = rv("ownerA", "devX", 1000, false), idX = Spread::rev_id(kw("devX"));
    // (1) the option off everywhere: nothing of kind 6 is kept, asked, answered or blamed; no frame leaves for it
    for (int i = 0; i < N; i++) { mk(i, false); cards[(size_t) i].insert("devX|ownerA"); }
    if (sp[0].offer_revoke(0.0, R1) != -3) return bad("5b.5: a REVOKE offered with the option off");
    { std::string ih(1, '\1'); ih += idX; ih.push_back('\0'); ih.push_back((char) K_REVOKE); const uint64_t o0 = out_n, b0 = sp[1].n_bad;
      sp[1].frame(0.1, "n0", F_IHAVE, ih);
      std::string g = idX; g.push_back('\0'); g.push_back((char) K_REVOKE); dirmeet::put_le(g, R1.size(), 2); g += R1; sp[1].frame(0.2, "n0", F_GOSSIP, g);
      std::string gr = idX; gr.push_back('\0'); gr.push_back((char) K_REVOKE); sp[1].frame(0.3, "n0", F_GRAFT, gr); gr.push_back((char) REV_HELD); sp[1].frame(0.4, "n0", F_GRAFT, gr);
      if (out_n != o0 || sp[1].n_bad != b0 || !sp[1].revokes().empty() || !sp[1].items().empty() || sp[1].n_rev_in || sp[1].n_rev_ask) return bad("5b.5 (DIR-I130): a frame of kind 6 did something with the option off"); }
    // (2) on at n0, n1, n2; n3 off (an older member): the REVOKE crosses, each link acknowledged, n3 told six times and no more
    q.clear(); now = 0; ih23 = 0; for (int i = 0; i < N; i++) mk(i, i < 3);
    if (sp[0].offer_revoke(0.0, R1) != 1 || sp[0].offer_revoke(0.0, R1) != 2) return bad("5b.5: a good REVOKE of a held card's owner not kept once");
    run(100.0);
    if (!sp[1].revokes().count(idX) || !sp[2].revokes().count(idX) || !sp[3].revokes().empty()) return bad("5b.5: the REVOKE did not cross the three members with the option (or reached the one without)");
    if (n_new[1] != 1 || n_new[2] != 1 || n_new[0] != 0) return bad("5b.5: the host not told once of a REVOKE new from the swarm");
    if (ih23 != 6 || sp[2].n_rev_giveup != 0) return bad("5b.5 (DIR-I132): a member without the option was not told six times in 62 s");
    { auto & to = sp[0].revokes().at(idX).to; auto a = to.find("n1"); if (a == to.end() || !a->second.acked || sp[0].n_rev_giveup != 0 || sp[0].n_rev_ack_in < 1) return bad("5b.5 (DIR-I133): n1 kept it and n0 holds no acknowledgement"); }
    for (int i = 0; i < N; i++) if (!sp[(size_t) i].items().empty() || sp[(size_t) i].n_bad) return bad("5b.5 (DIR-I134): a REVOKE among the items, or somebody blamed on the good path");
    { const int k = ih23; run(300.0); if (ih23 != k || sp[2].n_rev_giveup != 1) return bad("5b.5: an IHAVE to a member that never acknowledged after the six, or it was not left at 126 s"); }
    // (3) a REVOKE of a device whose card n2 does not hold: n1 keeps it, n2 says "seen" and keeps nothing
    const std::string R2 = rv("ownerB", "devY", 2000, false), idY = Spread::rev_id(kw("devY")); cards[0].insert("devY|ownerB"); cards[1].insert("devY|ownerB");
    if (sp[0].offer_revoke(now, R2) != 1) return bad("5b.5: the second REVOKE not kept"); run(now + 5.0);
    if (!sp[1].revokes().count(idY) || sp[2].revokes().count(idY) || sp[2].n_rev_seen != 1 || sp[2].n_bad) return bad("5b.5: a REVOKE no held card names was kept, or its sender blamed");
    { auto & to = sp[1].revokes().at(idY).to; auto a = to.find("n2"); if (a == to.end() || !a->second.acked) return bad("5b.5: `seen` did not stop its sender"); }
    if (sp[2].offer_revoke(now, rv("ownerC", "devX", 5, false)) != 0) return bad("5b.5 (DIR-I131): a REVOKE by an owner the held card does not show was taken");
    // (4) a forged REVOKE: asked (its IHAVE), its GOSSIP checked, its sender bad for that id; an unasked GOSSIP is not checked at all
    cards[1].insert("devZ|ownerA"); const std::string idZ = Spread::rev_id(kw("devZ")), RZ = rv("ownerA", "devZ", 7, true);
    { std::string g = idZ; g.push_back('\0'); g.push_back((char) K_REVOKE); dirmeet::put_le(g, RZ.size(), 2); g += RZ; const uint64_t u0 = sp[1].n_rev_unasked;
      sp[1].frame(now, "n0", F_GOSSIP, g); if (sp[1].n_rev_unasked != u0 + 1 || sp[1].n_rev_bad) return bad("5b.5: an unasked GOSSIP of kind 6 was checked");
      std::string ih(1, '\1'); ih += idZ; ih.push_back('\0'); ih.push_back((char) K_REVOKE); const uint64_t a0 = sp[1].n_rev_ask; sp[1].frame(now, "n0", F_IHAVE, ih);
      if (sp[1].n_rev_ask != a0 + 1) return bad("5b.5: an IHAVE of a REVOKE not held was not asked");
      sp[1].frame(now + 0.01, "n0", F_GOSSIP, g); if (sp[1].n_rev_bad != 1 || sp[1].revokes().count(idZ)) return bad("5b.5 (DIR-I131): a forged REVOKE kept, or its sender not marked");
      const uint64_t a1 = sp[1].n_rev_ask; sp[1].frame(now + 0.02, "n0", F_IHAVE, ih); if (sp[1].n_rev_ask != a1) return bad("5b.5: a sender marked bad for an id was asked again"); }
    // (5) two good REVOKEs of one device: the earlier `from` stands, the later is "held already"
    { const std::string early = rv("ownerA", "devX", 900, false), late = rv("ownerA", "devX", 1500, false);
      if (sp[0].offer_revoke(now, late) != 2 || sp[0].revokes().at(idX).from != 1000) return bad("5b.5: a later REVOKE of a device replaced the held one");
      if (sp[0].offer_revoke(now, early) != 1 || sp[0].revokes().at(idX).from != 900) return bad("5b.5: an earlier REVOKE of a device did not take the held one's place"); }
    // (6) the cap, and a REVOKE dropped an hour after its device's card left the store
    { mk(3, true); SpreadConf c = sp[3].conf(); int kept = 0, full = 0;
      for (int i = 0; i < (int) c.rev_max + 2; i++) { const std::string d = "dv" + std::to_string(i); cards[3].insert(d + "|ownerA"); const int r = sp[3].offer_revoke(now, rv("ownerA", d, 1, false)); if (r == 1) kept++; else if (r == -2) full++; }
      if (kept != (int) c.rev_max || full != 2 || sp[3].revokes().size() != c.rev_max) return bad("5b.5 (DIR-I132): the cap of held REVOKEs");
      cards[3].clear(); const double t0 = now; q.clear(); run(t0 + c.rev_keep_s - 5); if (sp[3].revokes().size() != c.rev_max) return bad("5b.5: a REVOKE dropped before its hour"); run(t0 + c.rev_keep_s + 5); if (!sp[3].revokes().empty()) return bad("5b.5: a REVOKE kept past an hour without its device's card"); }
    return true;
}

}  // namespace spread
