// mt-wc.h: the work count in a block session (docs/block-layer-spec.md 8l; round 968, 9 Dec 2026). A head signs, for each member
// that serves a stranger's conversation, a running count of the rows that member answered (T_WCOUNT, type 30); the member checks
// each count, keeps the newest and stops serving a head that falls too far behind (the bound AHEAD). The counts' bytes, their
// checks and the bound's states are the ledger's pure header's (dn-econ.h, namespace dnecon), which is NOT part of the published
// tree: this file includes it only when it lies beside the tree and MT_NO_PAY is not defined (the link program's way). Without it
// every function below that needs it is a stub, mt-block builds the same, and its selftest says the path is not in the build.
//
// OFF by default: nothing here is reached unless MT_BLOCK_ECONOMY=1 and MT_BLOCK_ECONOMY_DIR names a folder. No release profile
// sets either. Unset: no field in a HELLO or a HELLO_OK, no message of type 30 or 31 sent or accepted, no file read or written.
//
// The folder (the node or the engine writes the first two; mt-block writes the last two):
//   rules.txt        lines of words; `#` a comment; a first word this build does not know is skipped and counted:
//                      net CLUSTER POOL            the network's two names, 64 hex each (once; without it nothing is counted)
//                      tkey EPOCH KEY              a ticket key (64 hex) for the tickets of that epoch; EPOCH 0: of every epoch
//                                                  (THE LAB'S SHORTCUT, named: one ticket key for all epochs)
//                      intake KEY                  the key (64 hex) this device seals its kept counts to (without it a kept
//                                                  count still moves the bound and is not stored: said)
//                      active MODEL A0 A1 ...      the release's active parameters of a model's units (MODEL 32 hex; decimal)
//   tickets.txt      a head's stock: a ticket a line, 230 hex
//   used/<ID>        a folder a ticket this device's heads have shown (ID: the ticket id, 32 hex): made by the head that takes
//                    the ticket, so two head processes never show one ticket
//   counts/<EPOCH>/<CHANNEL>.wc   a member's newest kept count of a channel, sealed (kc_make below gives the bytes)
//
// Nothing here changes what a member computes or what a head sends it as work: counting reads the number of rows of a step that
// was answered. One thing paces: in a counted session a head queues a STEP only while the rows that wait unanswered and the rows
// answered since its last signed count are together fewer than PACE_ROWS (pace_hold), so that a count is never queued behind work
// its member must do first: before any STEP an honest head's member is at most PACE_ROWS - 1 rows ahead of its newest count.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>
#if !defined(MT_NO_PAY) && __has_include("../ledger/dn-econ.h")
#include "../ledger/dn-econ.h"
#define MT_WC_PAY 1
#endif

namespace mtwc {

typedef std::string B;   // bytes
static const uint16_t T_WCOUNT = 30, T_WCHAN = 31;   // head -> member, tagged control payloads: a count (222 or 262 bytes); a new channel (131: channel 16 | ticket 115)
static const uint32_t E_COUNT = 11;                  // ERROR COUNT: "no ticket", "the ticket", "the ticket is spent", "no count", "bad counts"
static const size_t WCHAN_B = 131, TICKET_B = 115, KC_FIXED_B = 57;
static const uint64_t PACE_ROWS = 512;               // half of AHEAD (1,024 rows): a counted member's rows unanswered and uncounted at which its head queues no further STEP
static const uint32_t TKEY_ANY = 0;                  // rules.txt's `tkey 0 KEY`: THE LAB'S SHORTCUT, one ticket key for every epoch

inline bool built() {
#ifdef MT_WC_PAY
    return true;
#else
    return false;
#endif
}
inline const char * not_built() { return "not in this build (MT_NO_PAY, or no ledger header beside the tree)"; }

// ---- the switch (read once), the folder, the owner's strictness
inline bool env_on() { static const bool v = [] { const char * e = getenv("MT_BLOCK_ECONOMY"); return e && atoi(e) == 1; }(); return v; }
inline std::string dir() { static const std::string d = [] { const char * e = getenv("MT_BLOCK_ECONOMY_DIR"); return std::string(e ? e : ""); }(); return d; }
inline bool on() { return built() && env_on() && !dir().empty(); }
inline bool require() { static const bool v = [] { const char * e = getenv("MT_BLOCK_ECONOMY_REQUIRE"); return e && atoi(e) == 1; }(); return v; }

// ---- small pure pieces (in every build)
inline bool hex_ok(const std::string & h, size_t bytes) { if (h.size() != bytes * 2) return false; for (char c : h) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false; return true; }
inline B unhex(const std::string & h) {   // after hex_ok
    B o; auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; i + 1 < h.size(); i += 2) o.push_back((char) (nib(h[i]) << 4 | nib(h[i + 1]))); return o;
}
inline std::string hex(const B & s) { static const char * d = "0123456789abcdef"; std::string o; for (unsigned char c : s) { o += d[c >> 4]; o += d[c & 15]; } return o; }
inline std::vector<std::string> words(const std::string & l) {
    std::vector<std::string> w; size_t i = 0;
    while (i < l.size()) { while (i < l.size() && (l[i] == ' ' || l[i] == '\t')) i++; size_t j = i; while (j < l.size() && l[j] != ' ' && l[j] != '\t') j++; if (j > i) w.push_back(l.substr(i, j - i)); i = j; }
    return w;
}
inline bool num(const std::string & w, uint64_t & v) {   // decimal digits alone, within 64 bits
    v = 0; if (w.empty() || w.size() > 20) return false;
    for (char c : w) { if (c < '0' || c > '9') return false; const uint64_t d = (uint64_t) (c - '0'); if (v > (~0ull - d) / 10) return false; v = v * 10 + d; }
    return true;
}
inline void lp(std::string & t, const std::string & f) { const uint32_t n = (uint32_t) f.size(); for (int i = 0; i < 4; i++) t.push_back((char) (n >> (8 * i))); t += f; }
// what a head signs beside MTB2-HD1 when its join shows a ticket ("hsig3"): "MTB2-HD3", then each with its u32 LE length before
// it: MTB2-HD1's whole text, the ticket's hex as sent, the channel's hex as sent
inline std::string join_text(const std::string & hd1, const std::string & ptk_hex, const std::string & chn_hex) { std::string t = "MTB2-HD3"; lp(t, hd1); lp(t, ptk_hex); lp(t, chn_hex); return t; }
// the pacing of a counted session (pure): true, the head queues no further STEP to this member now. unanswered: the rows of the
// STEPs queued to it and not answered; uncounted: the rows it answered since the head's last signed count. With nothing
// unanswered a STEP is always queued (the member is then `uncounted` rows ahead, under a count's 256)
inline bool pace_hold(bool counted, uint64_t unanswered, uint64_t uncounted) { return counted && unanswered > 0 && (unanswered >= PACE_ROWS || uncounted >= PACE_ROWS - unanswered); }

// round 972 (block-layer-spec 8l.2): a count's time against the count's OWN epoch, as the ledger settles it: kept from `allow`
// seconds before the epoch's first second to `allow` seconds after its last (the ledger's WC_TIME_S, 600). The ledger's own
// check at a member compares the time with the member's clock and the epoch with the member's day, each within ten minutes; near a
// midnight both can hold for a count whose time lies outside its epoch's own window, which the ledger then drops with its pay.
inline bool time_in_epoch(uint32_t epoch, uint64_t time, uint64_t allow) {
    const uint64_t start = (uint64_t) epoch * 86400; return time + allow >= start && time < start + 86400 + allow;
}
// round 972 (block-layer-spec 8l.5): a tier's number in a count from its name in the default table (tiers-fairness-spec 7): max 1,
// fast 2, medium 3, slow 4, in any case; any other name, or none: 0 (no tier). The head's own tier: set once at a plain head's
// start from its MT_BLOCK_TIER, read where a head opens a channel; 0 in every other process. It is the head's word in its count:
// nothing computed reads it, and a member of today judges no tier.
inline uint8_t tier_no(const std::string & name) {
    std::string n; for (char c : name) n.push_back((char) (c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c));
    return n == "max" ? 1 : n == "fast" ? 2 : n == "medium" ? 3 : n == "slow" ? 4 : 0;
}
inline uint8_t & head_tier_ref() { static uint8_t t = 0; return t; }

// ---- rules.txt
struct Rules { bool ok = false; std::string why; B cluster, pool, intake, xkey; std::map<uint32_t, B> tkey; std::map<std::string, std::vector<uint64_t>> active; int skipped = 0; };   // xkey: round 972 (8l.9): the node's X25519 key for what a member hands over sealed
inline Rules rules_parse(const std::string & text) {
    Rules r; if (text.size() > 262144) { r.why = "more than 256 KB"; return r; }
    size_t i = 0; int nets = 0, intakes = 0, xkeys = 0;
    while (i < text.size()) {
        size_t j = text.find('\n', i); if (j == std::string::npos) j = text.size();
        std::string l = text.substr(i, j - i); i = j + 1;
        while (!l.empty() && (l.back() == '\r' || l.back() == ' ' || l.back() == '\t')) l.pop_back();
        if (l.empty() || l[0] == '#') continue;
        const std::vector<std::string> w = words(l); if (w.empty()) continue;
        if (w[0] == "net") {
            if (w.size() != 3 || !hex_ok(w[1], 32) || !hex_ok(w[2], 32) || nets++) { r.why = "its net line (net CLUSTER POOL, 64 hex each, once)"; return r; }
            r.cluster = unhex(w[1]); r.pool = unhex(w[2]);
        } else if (w[0] == "tkey") {
            uint64_t e = 0;
            if (w.size() != 3 || !num(w[1], e) || e > 0xffffffffull || !hex_ok(w[2], 32) || r.tkey.size() >= 16 || r.tkey.count((uint32_t) e)) { r.why = "a tkey line (tkey EPOCH KEY, 64 hex, an epoch once, 16 at most)"; return r; }
            r.tkey[(uint32_t) e] = unhex(w[2]);
        } else if (w[0] == "intake") {
            if (w.size() != 2 || !hex_ok(w[1], 32) || intakes++) { r.why = "its intake line (intake KEY, 64 hex, once)"; return r; }
            r.intake = unhex(w[1]);
        } else if (w[0] == "xkey") {   // round 972 (block-layer-spec 8l.7, 8l.9)
            if (w.size() != 2 || !hex_ok(w[1], 32) || xkeys++) { r.why = "its xkey line (xkey KEY, 64 hex, once)"; return r; }
            r.xkey = unhex(w[1]);
        } else if (w[0] == "active") {
            if (w.size() < 3 || w.size() > 1026 || !hex_ok(w[1], 16) || r.active.count(w[1]) || r.active.size() >= 64) { r.why = "an active line (active MODEL A0 A1 ..., MODEL 32 hex once, 1,024 units and 64 models at most)"; return r; }
            std::vector<uint64_t> a; for (size_t k = 2; k < w.size(); k++) { uint64_t v = 0; if (!num(w[k], v)) { r.why = "an active line with a figure that is not a decimal number"; return r; } a.push_back(v); }
            r.active[w[1]] = a;
        } else r.skipped++;
    }
    if (nets != 1) { r.why = "no net line"; return r; }
    r.ok = true; return r;
}
inline bool read_file(const std::string & path, std::string & out, size_t max) {
    out.clear(); FILE * f = fopen(path.c_str(), "rb"); if (!f) return false;
    char b[4096]; size_t k; while ((k = fread(b, 1, sizeof b, f)) > 0 && out.size() <= max) out.append(b, k);
    fclose(f); return out.size() <= max;
}
inline Rules rules_load() {
    Rules r; if (dir().empty()) { r.why = "no folder (MT_BLOCK_ECONOMY_DIR)"; return r; }
    std::string t; if (!read_file(dir() + "/rules.txt", t, 262144)) { r.why = "rules.txt cannot be read, or is over 256 KB"; return r; }
    r = rules_parse(t); if (!r.ok) r.why = "rules.txt: " + r.why; return r;
}
// round 973 (block-layer-spec 8l.12): a file's time and size, to read it again only when it changed (false: no such file, or not readable)
inline bool file_stamp(const std::string & path, long long & t, unsigned long long & sz) {
    std::error_code e1, e2; const auto wt = std::filesystem::last_write_time(path, e1); const auto z = std::filesystem::file_size(path, e2);
    if (e1 || e2) return false;
    t = (long long) wt.time_since_epoch().count(); sz = (unsigned long long) z; return true;
}
// rules.txt through a kept copy: read again only when its time or size differs from the kept read's; a read that fails is not kept
// (where a member hands a witness's record over: a few an answer; a join and a new channel read the file itself, 8l.7)
inline Rules rules_cached() {
    static std::mutex mu; static Rules kept; static long long kt = 0; static unsigned long long ks = 0; static bool have = false;
    if (dir().empty()) return rules_load();
    long long t = 0; unsigned long long sz = 0; const bool st = file_stamp(dir() + "/rules.txt", t, sz);
    std::lock_guard<std::mutex> g(mu);
    if (st && have && t == kt && sz == ks) return kept;
    Rules r = rules_load(); have = st && r.ok; if (have) { kept = r; kt = t; ks = sz; }
    return r;
}
// round 973 (block-layer-spec 8l.7, 8l.12, WC-I9): denied.txt, the denied tickets' ids: an id a line, 32 lower-case hex; `#` a
// comment; any other line skipped (returned: how many). A form proposed to the node's lane, which writes the file
inline size_t denied_parse(const std::string & text, std::set<std::string> & ids) {
    ids.clear(); size_t skipped = 0, i = 0;
    while (i < text.size()) {
        size_t j = text.find('\n', i); if (j == std::string::npos) j = text.size();
        std::string ln = text.substr(i, j - i); i = j + 1;
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        if (ln.empty() || ln[0] == '#') continue;
        if (hex_ok(ln, 16)) ids.insert(ln); else skipped++;
    }
    return skipped;
}
// 0: not in the list, or the folder holds no list; 1: denied; 2: a list is there and cannot be read whole (why)
inline int denied_has(const B & id16, std::string & why) {
    static std::mutex mu; static std::set<std::string> kept; static long long kt = 0; static unsigned long long ks = 0; static bool have = false;
    why.clear(); if (dir().empty()) return 0;
    const std::string path = dir() + "/denied.txt"; long long t = 0; unsigned long long sz = 0;
    if (!file_stamp(path, t, sz)) return 0;
    std::lock_guard<std::mutex> g(mu);
    if (!(have && t == kt && sz == ks)) {
        std::string txt; have = false;
        if (!read_file(path, txt, 1048576)) { why = "denied.txt cannot be read, or is over 1 MB"; return 2; }
        denied_parse(txt, kept); kt = t; ks = sz; have = true;
    }
    return kept.count(hex(id16)) ? 1 : 0;
}

// ---- a session's slice as a count names it: the model's hash, its first unit, its units, and A, the sum of those units' active
// parameters (economy-protocol-spec 3.2: A comes from the release, never from the member). split..last: the slice's layers;
// U, S0, L: the units template's line (units of U layers from layer S0 to L - 1; the last unit may be shorter)
struct Slice { bool ok = false; std::string why; B model; uint16_t first = 0, units = 0; uint64_t A = 0; };
inline Slice slice_of(const Rules & r, const std::string & model_hex, int split, int last, int U, int S0, int L) {
    Slice s;
    if (U <= 0 || S0 < 0 || L <= S0 || !hex_ok(model_hex, 16)) { s.why = "no units template (a count names a model's units)"; return s; }
    const int end = last + 1;
    if (split < S0 || end <= split || end > L || (split - S0) % U != 0 || ((end - S0) % U != 0 && end != L)) { s.why = "a slice off the template's unit edges"; return s; }
    const int first = (split - S0) / U, units = (end - split + U - 1) / U;
    if (first > 0xffff || units < 1 || units > 0xffff) { s.why = "a slice of too many units"; return s; }
    const auto a = r.active.find(model_hex);
    if (a == r.active.end() || a->second.size() < (size_t) (first + units)) { s.why = "the rules file names no active parameters for this model's units"; return s; }
    uint64_t A = 0; for (int k = first; k < first + units; k++) { const uint64_t v = a->second[(size_t) k]; if (v > ~0ull - A) { s.why = "active parameters above 64 bits"; return s; } A += v; }
    if (A == 0) { s.why = "active parameters of zero"; return s; }
    s.model = unhex(model_hex); s.first = (uint16_t) first; s.units = (uint16_t) units; s.A = A; s.ok = true; return s;
}

struct Msg { uint16_t type = 0; B body; };

#ifdef MT_WC_PAY
// ================================================================ with the ledger's header
inline dnecon::Net net_of(const Rules & r) { dnecon::Net n; n.cluster = r.cluster; n.pool = r.pool; n.dist = B(32, '\0'); return n; }
inline dnecon::Key key_of(const uint8_t sk[64], const uint8_t pk[32]) { dnecon::Key k; memcpy(k.sk, sk, 64); memcpy(k.pk, pk, 32); return k; }
inline bool tkey_for(const Rules & r, uint32_t epoch, B & key) { auto i = r.tkey.find(epoch); if (i == r.tkey.end() || epoch == TKEY_ANY) i = r.tkey.find(TKEY_ANY); if (i == r.tkey.end()) return false; key = i->second; return true; }

// ---- a kept count as the member writes it for its node (counts/<EPOCH>/<CHANNEL>.wc, written as .tmp and renamed):
//   "DNKC1" | epoch (u32) | channel (16) | kind (u8) | seq (u32) | amount (u64) | A (u64) | micro WU (u64) | the count's flags (u8)
//   | len (u16) | the sealed entry | BLAKE2b-256 of every byte before it.
// The sealed entry is the count, its ticket and n_seen sealed to the intake's key, as the node's counts file stores one: the plain
// fields are those a counts file's row holds (and A, so that the node can put the row with the header's own function). No head key
// is readable in it.
struct KC { uint32_t epoch = 0, seq = 0; uint8_t kind = 0, flags = 0; uint64_t amount = 0, A = 0, micro = 0; B channel, sealed; };
inline B kc_make(const dnecon::WCount & c, uint64_t micro, const B & sealed) {
    B b = "DNKC1"; dnecon::put(b, c.epoch, 4); b += c.channel; b.push_back((char) c.kind); dnecon::put(b, c.seq, 4); dnecon::put(b, c.amount, 8); dnecon::put(b, c.A, 8); dnecon::put(b, micro, 8);
    b.push_back((char) c.flags); dnecon::put(b, sealed.size(), 2); b += sealed; return b + dnecon::blake(b);
}
inline std::string kc_read(const B & b, KC & out) {
    out = KC(); if (b.size() < KC_FIXED_B + 32 || b.compare(0, 5, "DNKC1") != 0) return "not a kept count's file";
    if (dnecon::blake(b.substr(0, b.size() - 32)) != b.substr(b.size() - 32)) return "a kept count's file whose hash fails";
    KC k; k.epoch = (uint32_t) dnecon::get(b, 5, 4); k.channel = b.substr(9, 16); k.kind = (uint8_t) b[25]; k.seq = (uint32_t) dnecon::get(b, 26, 4); k.amount = dnecon::get(b, 30, 8); k.A = dnecon::get(b, 38, 8);
    k.micro = dnecon::get(b, 46, 8); k.flags = (uint8_t) b[54]; const size_t ln = (size_t) dnecon::get(b, 55, 2);
    if (b.size() != KC_FIXED_B + ln + 32 || ln < dnecon::CENTRY_SEALED_MIN || ln > dnecon::CENTRY_SEALED_MAX) return "a kept count's file of a wrong size";
    k.sealed = b.substr(KC_FIXED_B, ln); out = k; return "";
}

// ---- the head's side: one member session's channel
struct HeadSess {
    bool pend = false, on = false, stopped = false, no_more = false;   // pend: a ticket and a channel shown in the join, its HELLO_OK not read yet
    std::string ptk_hex, chn_hex; B ticket; dnecon::PTicket t; dnecon::WChannel ch; dnecon::Net net; uint64_t used_before = 0; uint32_t steps = 0;
};
struct Spare { B ticket; dnecon::PTicket t; };   // a ticket this process took and did not use (its join failed, or its member counts none)
inline std::mutex & spare_mu() { static std::mutex m; return m; }
inline std::vector<Spare> & spares() { static std::vector<Spare> v; return v; }
// a ticket of this head, valid in the epoch: a spare of this process first, else the first line of tickets.txt that checks and that
// no head of this device has shown (the claim: used/<ID> made by this call alone)
inline bool ticket_take(const B & head_pk, uint32_t ep, B & ticket, dnecon::PTicket & t, std::string & why) {
    {   std::lock_guard<std::mutex> g(spare_mu()); auto & v = spares();
        for (size_t i = 0; i < v.size(); i++) if (dnecon::pticket_for_session(v[i].t, head_pk, ep).empty()) { ticket = v[i].ticket; t = v[i].t; v.erase(v.begin() + (long) i); return true; } }
    if (!on()) { why = "no ticket held"; return false; }
    const Rules r = rules_load(); if (!r.ok) { why = r.why; return false; }
    std::string text; if (!read_file(dir() + "/tickets.txt", text, 1u << 20)) { why = "no tickets.txt in the folder (the node writes a head's tickets there)"; return false; }
    std::error_code ec; std::filesystem::create_directories(dir() + "/used", ec);
    const dnecon::Net net = net_of(r); size_t i = 0; int seen = 0;
    while (i < text.size()) {
        size_t j = text.find('\n', i); if (j == std::string::npos) j = text.size();
        std::string l = text.substr(i, j - i); i = j + 1; while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
        if (!hex_ok(l, TICKET_B)) continue;
        const B tk = unhex(l); dnecon::PTicket p; if (!dnecon::pticket_read(tk, p).empty() || !dnecon::pticket_for_session(p, head_pk, ep).empty()) continue;
        B key; if (tkey_for(r, p.epoch, key) && !dnecon::pticket_check(tk, net, key, p).empty()) continue;   // a ticket key held: its signature too
        seen++;
        std::error_code e2; if (!std::filesystem::create_directory(dir() + "/used/" + hex(p.id), e2) || e2) continue;   // shown already
        ticket = tk; t = p; return true;
    }
    why = seen ? "every ticket of this head in tickets.txt was shown already" : "tickets.txt holds no ticket of this head that is valid today"; return false;
}
inline void ticket_back(const B & ticket, const dnecon::PTicket & t) { std::lock_guard<std::mutex> g(spare_mu()); if (spares().size() < 256) spares().push_back({ ticket, t }); }
inline void head_begin(HeadSess & w, const Rules & r, const Slice & sl, const B & head_pk, const B & ticket, const dnecon::PTicket & t, const B & chan16, uint32_t ep) {
    w = HeadSess(); w.net = net_of(r); w.ticket = ticket; w.t = t;
    dnecon::WCount & c = w.ch.c; c.kind = 1; c.epoch = ep; c.channel = chan16; c.receiver = head_pk; c.ticket = t.id; c.model = sl.model; c.first = sl.first; c.units = sl.units; c.A = sl.A;
    c.tier = head_tier_ref(); c.m = 1000;   // round 972: a plain head's own tier (0: none; head-serve carries none yet); no load view is computed yet: m 1x (block-layer-spec 8l.5)
    w.ptk_hex = hex(ticket); w.chn_hex = hex(chan16); w.pend = true;
}
// at a join: true, the HELLO shows w.ptk_hex and w.chn_hex; false with why (empty: the switch is off, say nothing)
inline bool head_offer(HeadSess & w, const uint8_t head_pk[32], const std::string & model_hex, int split, int last, int U, int S0, int L, const uint8_t rnd16[16], uint64_t now, std::string & why) {
    w = HeadSess(); why.clear(); if (!on()) return false;
    const Rules r = rules_load(); if (!r.ok) { why = r.why; return false; }
    const Slice sl = slice_of(r, model_hex, split, last, U, S0, L); if (!sl.ok) { why = sl.why; return false; }
    const B hk((const char *) head_pk, 32); const uint32_t ep = (uint32_t) (now / 86400); B tk; dnecon::PTicket t;
    if (!ticket_take(hk, ep, tk, t, why)) return false;
    head_begin(w, r, sl, hk, tk, t, B((const char *) rnd16, 16), ep); return true;
}
// its HELLO_OK: counting is on when the member said "wc":1 and showed its key; else the ticket goes back to this process's spares
inline bool head_open(HeadSess & w, bool said, const std::string & member_key_hex) {
    if (!w.pend) return false; w.pend = false;
    if (!said || !hex_ok(member_key_hex, 32)) { ticket_back(w.ticket, w.t); w = HeadSess(); return false; }
    w.ch.c.worker = unhex(member_key_hex); w.on = true; return true;
}
inline void head_gone(HeadSess & w) { if (w.pend) ticket_back(w.ticket, w.t); w = HeadSess(); }   // its join never came to a HELLO_OK
inline B head_sign(HeadSess & w, const dnecon::Key & k, uint64_t now, bool final_) {
    B b = dnecon::wchannel_sign(w.ch, k, w.net, now, final_);
    static const bool bad = [] { const char * e = getenv("MT_BLOCK_TEST_BAD_COUNT"); return e && atoi(e) == 1; }();   // a test switch (named: MT_BLOCK_TEST_BAD_COUNT): every count's signature wrong
    if (bad && !b.empty()) b[b.size() - 1] = (char) (b[b.size() - 1] ^ 1);
    return b;
}
inline bool head_muted(const HeadSess & w) {
    static const int nc = [] { const char * e = getenv("MT_BLOCK_TEST_NO_COUNT"); return e ? atoi(e) : 0; }();   // a test switch (named: MT_BLOCK_TEST_NO_COUNT): no count after its N-th answered step
    return nc > 0 && (int) w.steps > nc;
}
inline bool head_paced(const HeadSess & w) { return w.on && !w.stopped && !head_muted(w); }   // its STEPs are paced (pace_hold)
inline uint64_t head_uncounted(const HeadSess & w) { return w.ch.since; }
inline unsigned long long head_seq(const HeadSess & w) { return w.ch.c.seq; }
inline unsigned long long head_amount(const HeadSess & w) { return w.ch.c.amount; }
// a new channel in the same session (T_WCHAN): at the epoch's change with the same ticket while it is valid and under half its
// limit, else with a new one; at half the limit with a new one. A final count of the old channel goes first when the member's
// clock rule would still take it. The rows answered and not yet counted open the new channel's amount (the member does the same).
inline bool head_roll(HeadSess & w, const dnecon::Key & k, const uint8_t rnd16[16], uint64_t now, bool half, std::vector<Msg> & out, std::string & say) {
    const uint32_t ep = (uint32_t) (now / 86400); const B hk = w.ch.c.receiver; B nt = w.ticket; dnecon::PTicket t2 = w.t;
    const bool same = !half && dnecon::pticket_for_session(w.t, hk, ep).empty();
    if (!same) { std::string why; if (!ticket_take(hk, ep, nt, t2, why)) { say = why; return false; } }
    if (ep == w.ch.c.epoch || (ep == w.ch.c.epoch + 1 && now % 86400 < dnecon::WC_TIME_S)) { const B f = head_sign(w, k, now, true); if (!f.empty()) out.push_back({ T_WCOUNT, f }); }
    const uint64_t carry = w.ch.since; uint64_t signed_price = 0; if (!dnecon::wu_micro(w.ch.c.amount - carry, w.ch.c.A, signed_price)) signed_price = ~0ull;
    dnecon::WChannel n; n.c = w.ch.c; n.c.epoch = ep; n.c.channel.assign((const char *) rnd16, 16); n.c.seq = 0; n.c.amount = carry; n.c.ticket = t2.id; n.c.flags = 0; n.c.commit.clear(); n.since = carry; n.steps_since = carry ? 1 : 0;
    out.push_back({ T_WCHAN, n.c.channel + nt });
    w.used_before = same ? (signed_price > ~0ull - w.used_before ? ~0ull : w.used_before + signed_price) : 0;
    w.ch = n; w.ticket = nt; w.t = t2; return true;
}
// an answer of `rows` rows was read from this member: the messages to queue to it now (a count when one is due; a new channel)
inline void head_answer(HeadSess & w, uint64_t rows, const uint8_t sk[64], const uint8_t pk[32], const uint8_t rnd16[16], uint64_t now, std::vector<Msg> & out, std::string & say) {
    say.clear(); if (!w.on || w.stopped) return;
    const bool due = dnecon::wchannel_serve(w.ch, rows); w.steps++;
    if (head_muted(w)) return;
    const uint32_t ep = (uint32_t) (now / 86400); uint64_t price = 0; if (!dnecon::wu_micro(w.ch.c.amount, w.ch.c.A, price)) price = ~0ull;
    const bool new_day = ep != w.ch.c.epoch, half = w.t.limit > 0 && (w.used_before >= w.t.limit / 2 || price >= w.t.limit / 2 - w.used_before);
    if (new_day || (half && !w.no_more)) {
        dnecon::Key k = key_of(sk, pk); std::string why; const bool rolled = head_roll(w, k, rnd16, now, half, out, why); crypto_wipe(k.sk, 64);
        if (rolled) return;
        if (new_day) { w.stopped = true; say = "no ticket for the new epoch (" + why + "): this session's counts stop here; its member will end it at its bound"; return; }
        w.no_more = true; say = "half of its ticket's limit is used and no other ticket is held (" + why + "): the channel goes on to the limit";
    }
    if (due) { dnecon::Key k = key_of(sk, pk); const B b = head_sign(w, k, now, false); crypto_wipe(k.sk, 64); if (!b.empty()) out.push_back({ T_WCOUNT, b }); }
}
// before a BYE of the head: the channel's final count (empty: nothing to say: nothing served, or its epoch has passed)
inline B head_final(HeadSess & w, const uint8_t sk[64], const uint8_t pk[32], uint64_t now) {
    if (!w.on || w.stopped) { w.on = false; return B(); }
    w.on = false; const uint32_t ep = (uint32_t) (now / 86400);
    if (head_muted(w) || w.ch.c.amount == 0 || !(ep == w.ch.c.epoch || (ep == w.ch.c.epoch + 1 && now % 86400 < dnecon::WC_TIME_S))) return B();
    dnecon::Key k = key_of(sk, pk); const B b = head_sign(w, k, now, true); crypto_wipe(k.sk, 64); return b;
}

// ---- the member's side: one session's channel, its checks and its bound
struct MemSess {
    bool on = false, fin = false, stored_said = false;   // fin: the channel's final count was kept: no STEP is served until a new channel
    dnecon::Net net; dnecon::WSession s; dnecon::WBound b; dnecon::PTicket t; B ticket, intake; uint32_t kept = 0, dropped = 0; uint64_t last_price = 0;
    Rules rk;   // the join's rules without the active figures: a new channel's ticket is checked by them when the file cannot be read then
};
inline std::mutex & chan_mu() { static std::mutex m; return m; }
inline std::set<std::pair<uint32_t, B>> & chans() { static std::set<std::pair<uint32_t, B>> s; return s; }
// a channel id is taken once an epoch (economy-protocol-spec 4.1): this process's list, and the kept counts on the disk
inline bool chan_hold(uint32_t ep, const B & ch) {
    std::lock_guard<std::mutex> g(chan_mu());
    if (!dir().empty()) { std::error_code ec; if (std::filesystem::exists(dir() + "/counts/" + std::to_string(ep) + "/" + hex(ch) + ".wc", ec)) return false; }
    if (chans().size() >= 65536) chans().clear();   // a bound of memory: the disk's check stays
    return chans().insert({ ep, ch }).second;
}
inline std::string ticket_ok(const Rules & r, const B & tk, const B & head_pk, uint32_t ep, dnecon::PTicket & t) {
    dnecon::PTicket f; std::string e = dnecon::pticket_read(tk, f); if (!e.empty()) return e;
    B key; if (!tkey_for(r, f.epoch, key)) return "no ticket key is held for the ticket's epoch";
    e = dnecon::pticket_check(tk, net_of(r), key, t); if (!e.empty()) return e;
    return dnecon::pticket_for_session(t, head_pk, ep);
}
inline std::string member_begin(MemSess & w, const Rules & r, const Slice & sl, const B & head_pk, const B & my_pk, const B & tk, const B & chan16, uint64_t now) {
    w = MemSess(); const uint32_t ep = (uint32_t) (now / 86400); dnecon::PTicket t;
    const std::string e = ticket_ok(r, tk, head_pk, ep, t); if (!e.empty()) return e;
    { std::string dw; const int dn = denied_has(t.id, dw); if (dn == 1) return "a denied ticket (denied.txt: the ledger's list)"; if (dn == 2) return dw; }   // round 973 (block-layer-spec 8l.12, WC-I9): before the channel is held
    if (!chan_hold(ep, chan16)) return "a channel this member already holds this epoch";
    w.net = net_of(r); w.t = t; w.ticket = tk; w.intake = r.intake; w.rk = r; w.rk.active.clear();
    w.s.kind = 1; w.s.tier = dnecon::WS_TIER_ANY; w.s.m_lo = 0; w.s.m_hi = 0xffff;   // the tier and m are not judged yet (block-layer-spec 8l.5)
    w.s.channel = chan16; w.s.worker = my_pk; w.s.receiver = head_pk; w.s.ticket = t.id; w.s.model = sl.model; w.s.first = sl.first; w.s.units = sl.units; w.s.A = sl.A;
    w.b.kind = 1; w.b.limit = t.limit; w.on = true; return "";
}
// at a join, before a place is taken: 1 counted (the HELLO_OK says "wc":1); 0 served uncounted (why: what to say; empty: nothing);
// 2 refuse "no ticket"; 3 refuse "the ticket" (2 and 3 only under MT_BLOCK_ECONOMY_REQUIRE=1, the owner's)
inline int member_join(MemSess & w, bool named, bool own_or_friend, const uint8_t hk[32], const uint8_t my_pk[32], const std::string & ptk_hex, const std::string & chn_hex, bool sig_ok,
                       const std::string & model_hex, int split, int last, int U, int S0, int L, uint64_t now, std::string & why) {
    w = MemSess(); why.clear(); if (!on()) return 0;
    if (own_or_friend) { if (!ptk_hex.empty()) why = "its head is this device's own or a friend's: no ticket read, no count asked (WC-I3)"; return 0; }
    const bool req = require();
    if (ptk_hex.empty() && chn_hex.empty()) { why = "no ticket shown"; return req ? 2 : 0; }
    auto bad = [&](const std::string & x) { why = x; return req ? 3 : 0; };
    if (!named) return bad("its head proves no key");
    if (!hex_ok(ptk_hex, TICKET_B) || !hex_ok(chn_hex, 16)) return bad("a ticket or a channel of a wrong size");
    if (!sig_ok) return bad("the head's signature of its ticket and channel (MTB2-HD3) is wrong or missing");
    const Rules r = rules_load(); if (!r.ok) return bad("this member's " + r.why);
    const Slice sl = slice_of(r, model_hex, split, last, U, S0, L); if (!sl.ok) return bad("this member's slice: " + sl.why);
    const std::string e = member_begin(w, r, sl, B((const char *) hk, 32), B((const char *) my_pk, 32), unhex(ptk_hex), unhex(chn_hex), now);
    if (!e.empty()) { w = MemSess(); return bad(e); }
    return 1;
}
inline std::string store(MemSess & w, const dnecon::WCount & c, const B & count, uint64_t micro, uint64_t n_seen, const uint8_t eph_sk[32]) {
    if (dir().empty()) return "no folder";
    if (w.intake.size() != 32) return "the rules file names no intake key";
    if (!eph_sk) return "no random bytes for its seal";
    B sealed; const std::string e = dnecon::seal(w.intake, dnecon::centry_plain(count, w.ticket, n_seen), B((const char *) eph_sk, 32), sealed); if (!e.empty()) return e;
    const std::string d = dir() + "/counts/" + std::to_string(c.epoch); std::error_code ec; std::filesystem::create_directories(d, ec); if (ec) return "its folder cannot be made";
    const std::string p = d + "/" + hex(c.channel) + ".wc", tmp = p + ".tmp"; const B b = kc_make(c, micro, sealed);
    FILE * f = fopen(tmp.c_str(), "wb"); if (!f) return "its file cannot be written";
    const bool okw = fwrite(b.data(), 1, b.size(), f) == b.size(); const bool okc = fclose(f) == 0; if (!okw || !okc) return "its file cannot be written";
    std::filesystem::rename(tmp, p, ec); return ec ? "its file cannot be renamed" : "";
}
// a T_WCOUNT or a T_WCHAN of this session: 0 the session goes on; 1 it ends "the ticket is spent"; 2 it ends "bad counts".
// line: what to say (empty: nothing)
inline int member_msg(MemSess & w, uint16_t type, const B & body, uint64_t now, uint64_t n_seen, const uint8_t eph_sk[32], std::string & line) {
    line.clear(); if (!w.on) return 0;
    auto drop = [&](const std::string & x) { dnecon::wbound_dropped(w.b); w.dropped++; line = "dropped: " + x; return w.b.state == dnecon::WB_ENDED && w.b.end == dnecon::WB_END_BAD ? 2 : 0; };
    if (type == T_WCHAN) {
        if (body.size() != WCHAN_B) return drop("a new channel of a wrong size");
        Rules r = rules_load(); if (!r.ok) r = w.rk;   // the file's keys when it reads, else the join's
        const B ch = body.substr(0, 16), tk = body.substr(16); const uint32_t ep = (uint32_t) (now / 86400); dnecon::PTicket t;
        const std::string e = ticket_ok(r, tk, w.s.receiver, ep, t); if (!e.empty()) return drop("a new channel: " + e);
        if (!chan_hold(ep, ch)) return drop("a new channel this member already holds this epoch");
        const uint64_t carry = w.b.served - w.b.counted, used = t.id == w.t.id ? (w.last_price > ~0ull - w.b.used_before ? ~0ull : w.b.used_before + w.last_price) : 0;
        dnecon::WBound nb; nb.kind = 1; nb.served = carry; nb.limit = t.limit; nb.used_before = used; nb.bad = w.b.bad;
        w.b = nb; w.t = t; w.ticket = tk; w.s.channel = ch; w.s.ticket = t.id; w.s.last_seq = 0; w.s.last_amount = 0; w.fin = false; w.last_price = 0; w.intake = r.intake;
        line = "a new channel: " + std::to_string((unsigned long long) carry) + " rows served and not counted open it"; return 0;
    }
    dnecon::WCount c; w.s.served = w.b.served;
    int code = dnecon::wcount_worker_check(body, w.net, w.s, now, c);
    if (code == 0 && !dnecon::pticket_for_session(w.t, w.s.receiver, c.epoch).empty()) code = 8;   // the ticket's epochs (economy-protocol-spec 4.4)
    if (code) return drop(dnecon::wcount_reason(code));
    if (!time_in_epoch(c.epoch, c.time, dnecon::WC_TIME_S)) return drop("its time is outside its own epoch (by more than 10 minutes)");   // round 972 (block-layer-spec 8l.2): the ledger would drop it at the epoch's settling
    uint64_t price = 0; if (!dnecon::wu_micro(c.amount, c.A, price)) price = ~0ull;
    dnecon::wbound_count(w.b, c.amount, price); w.s.last_seq = c.seq; w.s.last_amount = c.amount; w.last_price = price; w.kept++; if (c.flags & dnecon::WC_FINAL) w.fin = true;
    const std::string se = store(w, c, body, price, n_seen, eph_sk);
    if (!se.empty() && !w.stored_said) { w.stored_said = true; line = "not stored (" + se + "): the count still moves the bound; its pay is this device's loss"; }
    return w.b.state == dnecon::WB_ENDED && w.b.end == dnecon::WB_END_SPENT ? 1 : 0;
}
// before a STEP is computed: true, compute it; false: it is held (WAITING), or the channel is over (member_wait says which)
inline bool member_may(MemSess & w, uint64_t now) { if (!w.on) return true; if (w.fin) return false; return dnecon::wbound_may_serve(w.b, now); }
// while a STEP is held: 0 still waiting; 1 ended, "no count" (COUNT_WAIT passed, or the channel's final count came and no new channel)
inline int member_wait(MemSess & w, uint64_t now) { if (!w.on) return 0; if (w.fin || w.b.state >= dnecon::WB_ENDED) return 1; dnecon::wbound_tick(w.b, now); return w.b.state >= dnecon::WB_ENDED ? 1 : 0; }
inline void member_served(MemSess & w, uint64_t rows) { if (w.on) dnecon::wbound_served(w.b, rows); }
inline unsigned long long member_served_n(const MemSess & w) { return (unsigned long long) w.b.served; }
inline unsigned long long member_counted_n(const MemSess & w) { return (unsigned long long) w.b.counted; }
inline void member_close(MemSess & w) { if (w.on) dnecon::wbound_close(w.b); w = MemSess(); }
// round 978 (block-layer-spec 8l.13, WC-I11; economy-protocol-spec 20.3 (c)): after a count of this channel was kept: true when the
// channel's ticket is a line of the folder's denied.txt now: the bound is ended (the ledger's wbound_denied) and the session ends
// with ERROR "the ticket is denied". A list that cannot be read whole ends nothing here (named in the spec)
inline bool member_denied(MemSess & w) {
    if (!w.on || w.b.state >= dnecon::WB_ENDED) return false;
    std::string why; if (denied_has(w.t.id, why) != 1) return false;
    dnecon::wbound_denied(w.b); return true;
}
// round 978 (block-layer-spec 8q, "HS3.5a's wiring"): the head's channel of this session now (16 bytes; empty: none)
inline B head_channel(const HeadSess & w) { return w.ch.c.channel.size() == 16 ? w.ch.c.channel : B(); }

// ---- a test one-shot (named: a lab ticket from a test key, so that no suite file spells a text of the ledger's):
//   mt-block wc-ticket <ticket key seed, 64 hex> <cluster 64 hex> <pool 64 hex> <epoch> <ticket id 32 hex> <head key 64 hex> <limit> [<valid>]
// prints the ticket (230 hex) and the ticket key's public half (64 hex)
inline int ticket_cmd(int argc, char ** argv) {
    uint64_t ep = 0, lim = 0, valid = dnecon::TICKET_VALID;
    if (argc < 9 || !hex_ok(argv[2], 32) || !hex_ok(argv[3], 32) || !hex_ok(argv[4], 32) || !num(argv[5], ep) || ep > 0xffffffffull || !hex_ok(argv[6], 16) || !hex_ok(argv[7], 32) || !num(argv[8], lim) || lim == 0 || (argc > 9 && (!num(argv[9], valid) || valid < 1 || valid > 255))) {
        fprintf(stderr, "usage: mt-block wc-ticket <ticket key seed, 64 hex> <cluster 64 hex> <pool 64 hex> <epoch> <ticket id 32 hex> <head key 64 hex> <limit> [<valid>] (a test one-shot: a lab ticket)\n"); return 2; }
    dnecon::Net n; n.cluster = unhex(argv[3]); n.pool = unhex(argv[4]); n.dist = B(32, '\0'); dnecon::Key k = dnecon::key_from_seed(unhex(argv[2]));
    const B t = dnecon::pticket_make(k, n, (uint32_t) ep, unhex(argv[6]), dnecon::ticket_head_hash(unhex(argv[7])), lim, (uint8_t) valid);
    printf("%s %s\n", hex(t).c_str(), hex(k.pub()).c_str()); crypto_wipe(k.sk, 64); return 0;
}
#else
// ================================================================ without the ledger's header: the same names, nothing behind them
struct HeadSess { bool pend = false, on = false; std::string ptk_hex, chn_hex; };
struct MemSess { bool on = false; };
inline bool head_offer(HeadSess &, const uint8_t *, const std::string &, int, int, int, int, int, const uint8_t *, uint64_t, std::string & why) { why.clear(); return false; }
inline bool head_open(HeadSess &, bool, const std::string &) { return false; }
inline void head_gone(HeadSess &) {}
inline void head_answer(HeadSess &, uint64_t, const uint8_t *, const uint8_t *, const uint8_t *, uint64_t, std::vector<Msg> &, std::string & say) { say.clear(); }
inline B head_final(HeadSess &, const uint8_t *, const uint8_t *, uint64_t) { return B(); }
inline bool head_paced(const HeadSess &) { return false; }
inline uint64_t head_uncounted(const HeadSess &) { return 0; }
inline unsigned long long head_seq(const HeadSess &) { return 0; }
inline unsigned long long head_amount(const HeadSess &) { return 0; }
inline int member_join(MemSess &, bool, bool, const uint8_t *, const uint8_t *, const std::string &, const std::string &, bool, const std::string &, int, int, int, int, int, uint64_t, std::string & why) { why.clear(); return 0; }
inline int member_msg(MemSess &, uint16_t, const B &, uint64_t, uint64_t, const uint8_t *, std::string & line) { line.clear(); return 0; }
inline bool member_may(MemSess &, uint64_t) { return true; }
inline int member_wait(MemSess &, uint64_t) { return 0; }
inline void member_served(MemSess &, uint64_t) {}
inline unsigned long long member_served_n(const MemSess &) { return 0; }
inline unsigned long long member_counted_n(const MemSess &) { return 0; }
inline void member_close(MemSess &) {}
inline bool member_denied(MemSess &) { return false; }   // round 978
inline B head_channel(const HeadSess &) { return B(); }   // round 978
inline int ticket_cmd(int, char **) { fprintf(stderr, "wc-ticket: %s\n", not_built()); return 2; }
#endif

// ---- the selftest's pure checks (no file, no socket, no clock): true, and what was checked
inline bool selftest(std::string & what) {
    bool ok = true; const std::string ca(64, 'a'), cb(64, 'b'), k1(64, '1'), mh = "000102030405060708090a0b0c0d0e0f";
    {   // rules.txt and the slice
        const Rules r = rules_parse("# a comment\r\nnet " + ca + " " + cb + "\ntkey 0 " + k1 + "\ntkey 20001 " + cb + "\nintake " + k1 + "\nactive " + mh + " 1000000 2000000 3000000 4000000\nlater 1 2\n");
        ok = ok && r.ok && r.skipped == 1 && r.cluster == B(32, (char) 0xaa) && r.pool == B(32, (char) 0xbb) && r.tkey.size() == 2 && r.intake.size() == 32 && r.active.count(mh) == 1;
        ok = ok && !rules_parse("tkey 0 " + k1 + "\n").ok && !rules_parse("net " + ca + " " + cb + "\nnet " + ca + " " + cb + "\n").ok && !rules_parse("net " + ca + " XY\n").ok && !rules_parse("net " + ca + " " + cb + "\nactive " + mh + " 12x\n").ok
                && !rules_parse("net " + ca + " " + cb + "\ntkey 5 " + k1 + "\ntkey 5 " + k1 + "\n").ok && !rules_parse("net " + ca + " " + cb + "\nintake " + ca.substr(1) + "\n").ok;
        const Slice s = slice_of(r, mh, 4, 11, 4, 0, 16), s2 = slice_of(r, mh, 12, 14, 4, 0, 15);
        ok = ok && s.ok && s.first == 1 && s.units == 2 && s.A == 5000000 && s.model.size() == 16 && s2.ok && s2.first == 3 && s2.units == 1 && s2.A == 4000000;
        ok = ok && !slice_of(r, mh, 5, 11, 4, 0, 16).ok && !slice_of(r, mh, 4, 10, 4, 0, 16).ok && !slice_of(r, mh, 4, 19, 4, 0, 20).ok && !slice_of(r, mh, 4, 11, 0, -1, -1).ok && !slice_of(r, std::string(32, '9'), 4, 11, 4, 0, 16).ok && !slice_of(r, mh, 0, 16, 4, 0, 16).ok;
        ok = ok && join_text("a", "b", "c") != join_text("a", "b", "d") && join_text("a", "b", "c") != join_text("a", "bc", "") && join_text("x", "", "").compare(0, 8, "MTB2-HD3") == 0;
        ok = ok && !pace_hold(true, 511, 0) && pace_hold(true, 512, 0) && pace_hold(true, 300, 212) && !pace_hold(true, 300, 211) && !pace_hold(true, 0, 5000) && pace_hold(true, 1, ~0ull) && !pace_hold(false, 100000, 100000)
                && hex_ok("0a", 1) && !hex_ok("0A", 1) && !hex_ok("0a0", 1);
        uint64_t v = 0; ok = ok && num("18446744073709551615", v) && v == ~0ull && !num("18446744073709551616", v) && !num("", v) && !num("1 ", v);
    }
#ifdef MT_WC_PAY
    {   // a head and a member, in memory: fixed test keys, a lab ticket
        Rules r = rules_parse("net " + ca + " " + cb + "\nactive " + mh + " 1000000 2000000 3000000 4000000\n");
        const dnecon::Key head = dnecon::key_from_seed(dnecon::blake("mt-wc selftest: a head")), other = dnecon::key_from_seed(dnecon::blake("mt-wc selftest: another head")),
                          mem = dnecon::key_from_seed(dnecon::blake("mt-wc selftest: a member")), tk = dnecon::key_from_seed(dnecon::blake("mt-wc selftest: a ticket key"));
        r.tkey[TKEY_ANY] = tk.pub();
        uint8_t isk[32], ipk[32]; { const B s = dnecon::blake("mt-wc selftest: an intake"); memcpy(isk, s.data(), 32); crypto_x25519_public_key(ipk, isk); } r.intake.assign((const char *) ipk, 32);
        const Slice sl = slice_of(r, mh, 4, 11, 4, 0, 16); const dnecon::Net net = net_of(r);
        const uint32_t ep = 20000; const uint64_t now = (uint64_t) ep * 86400 + 3600; const uint8_t rnd[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6 };
        auto ticket = [&](const char * id, const dnecon::Key & h, uint64_t limit) { return dnecon::pticket_make(tk, net, ep, dnecon::blake(id).substr(0, 16), dnecon::ticket_head_hash(h.pub()), limit); };
        auto chan = [&](const char * s) { return dnecon::blake(s).substr(0, 16); };
        auto pair_ = [&](HeadSess & hw, MemSess & mw, const char * id, uint64_t limit) {
            const B t = ticket(id, head, limit); dnecon::PTicket p; if (!dnecon::pticket_read(t, p).empty()) return false;
            head_begin(hw, r, sl, head.pub(), t, p, chan(id), ep); if (!head_open(hw, true, hex(mem.pub()))) return false;
            return member_begin(mw, r, sl, head.pub(), mem.pub(), t, chan(id), now).empty();
        };
        std::vector<Msg> out; std::string say, line; const uint8_t eph[32] = { 1 };
        {   // WC1's shape: 64 steps of 4 rows, a count every 16 steps, each kept; the final count; no STEP after it
            HeadSess hw; MemSess mw; ok = ok && pair_(hw, mw, "t1", 1ull << 40); int counts = 0;
            for (int k = 0; k < 64 && ok; k++) { ok = ok && member_may(mw, now); member_served(mw, 4); out.clear(); head_answer(hw, 4, head.sk, head.pk, rnd, now, out, say);
                for (auto & m : out) { counts++; ok = ok && m.type == T_WCOUNT && m.body.size() == 222 && member_msg(mw, m.type, m.body, now, 7, eph, line) == 0; } }
            ok = ok && counts == 4 && mw.kept == 4 && mw.b.counted == 256 && mw.b.state == dnecon::WB_COVERED && mw.s.last_seq == 4;
            member_served(mw, 3); out.clear(); head_answer(hw, 3, head.sk, head.pk, rnd, now, out, say); ok = ok && out.empty();
            const B f = head_final(hw, head.sk, head.pk, now); ok = ok && f.size() == 222 && !hw.on && member_msg(mw, T_WCOUNT, f, now, 7, eph, line) == 0 && mw.fin && mw.b.counted == 259 && !member_may(mw, now) && member_wait(mw, now) == 1;
            dnecon::WCount c; ok = ok && dnecon::wcount_read(f, c).empty() && (c.flags & dnecon::WC_FINAL) && c.A == 5000000 && c.first == 1 && c.units == 2 && c.m == 1000 && c.tier == 0 && c.worker == mem.pub() && c.receiver == head.pub();
            B sealed, plain; dnecon::CEntry ce; KC kc;   // the kept count's file: its plain fields, and the entry opened by the intake's secret
            ok = ok && dnecon::seal(r.intake, dnecon::centry_plain(f, mw.ticket, 7), B((const char *) eph, 32), sealed).empty();
            const B file = kc_make(c, 1295, sealed); B broken = file; broken[30] = (char) (broken[30] ^ 1);
            ok = ok && kc_read(file, kc).empty() && kc.epoch == ep && kc.channel == chan("t1") && kc.kind == 1 && kc.seq == 5 && kc.amount == 259 && kc.A == 5000000 && kc.micro == 1295 && kc.flags == 1 && kc.sealed == sealed && !kc_read(broken, kc).empty()
                    && dnecon::seal_open(B((const char *) isk, 32), sealed, plain).empty() && dnecon::centry_read(plain, ce).empty() && ce.c.amount == 259 && ce.n_seen == 7 && ce.t.id == c.ticket;
            ok = ok && file.find(head.pub()) == std::string::npos;   // no head key readable (ECO-I19)
        }
        {   // WC2's shape: no count: served to AHEAD, then WAITING, then "no count" after COUNT_WAIT
            HeadSess hw; MemSess mw; ok = ok && pair_(hw, mw, "t2", 1ull << 40);
            for (int k = 0; k < 4; k++) { ok = ok && member_may(mw, now); member_served(mw, 255); } ok = ok && member_may(mw, now); member_served(mw, 4);
            ok = ok && !member_may(mw, now) && mw.b.state == dnecon::WB_WAITING && member_wait(mw, now + 4) == 0 && member_wait(mw, now + 5) == 1 && mw.b.end == dnecon::WB_END_NO_COUNT;
        }
        {   // a count that comes while a STEP is held: COVERED again
            HeadSess hw; MemSess mw; ok = ok && pair_(hw, mw, "t2b", 1ull << 40); member_served(mw, 512); member_served(mw, 512); ok = ok && !member_may(mw, now);
            out.clear(); head_answer(hw, 512, head.sk, head.pk, rnd, now, out, say); ok = ok && out.size() == 1 && member_msg(mw, T_WCOUNT, out[0].body, now, 0, eph, line) == 0 && member_may(mw, now) && member_wait(mw, now + 9) == 0;
        }
        {   // WC3's shape: a wrong signature dropped; the third ends "bad counts"; a count above what was served; an old seq
            HeadSess hw; MemSess mw; ok = ok && pair_(hw, mw, "t3", 1ull << 40); int ends = 0;
            for (int k = 0; k < 3; k++) { member_served(mw, 256); out.clear(); head_answer(hw, 256, head.sk, head.pk, rnd, now, out, say); ok = ok && out.size() == 1; if (out.size() == 1) { B b = out[0].body; b[b.size() - 1] = (char) (b[b.size() - 1] ^ 1); ends += member_msg(mw, T_WCOUNT, b, now, 0, eph, line); } }
            ok = ok && ends == 2 && mw.kept == 0 && mw.dropped == 3 && mw.b.end == dnecon::WB_END_BAD && line.find("signature") != std::string::npos;
            HeadSess h2; MemSess m2; ok = ok && pair_(h2, m2, "t3b", 1ull << 40); member_served(m2, 100); out.clear(); head_answer(h2, 256, head.sk, head.pk, rnd, now, out, say);
            ok = ok && out.size() == 1 && member_msg(m2, T_WCOUNT, out[0].body, now, 0, eph, line) == 0 && m2.dropped == 1 && line.find("above what was served") != std::string::npos;
            member_served(m2, 156); ok = ok && member_msg(m2, T_WCOUNT, out[0].body, now, 0, eph, line) == 0 && m2.kept == 1 && member_msg(m2, T_WCOUNT, out[0].body, now, 0, eph, line) == 0 && m2.dropped == 2 && line.find("seq") != std::string::npos;
        }
        {   // WC4, WC9: the ticket of another head; a ticket key that did not sign it; a channel given twice
            MemSess mw; const B t = ticket("t4", other, 1000);
            ok = ok && member_begin(mw, r, sl, head.pub(), mem.pub(), t, chan("t4"), now).find("another head") != std::string::npos && !mw.on;
            Rules r2 = r; r2.tkey[TKEY_ANY] = other.pub(); ok = ok && member_begin(mw, r2, sl, head.pub(), mem.pub(), ticket("t4b", head, 1000), chan("t4b"), now).find("not signed") != std::string::npos;
            r2.tkey.clear(); ok = ok && member_begin(mw, r2, sl, head.pub(), mem.pub(), ticket("t4b", head, 1000), chan("t4b"), now).find("no ticket key") != std::string::npos;
            ok = ok && member_begin(mw, r, sl, head.pub(), mem.pub(), ticket("t4c", head, 1000), chan("t1"), now).find("already holds") != std::string::npos;
            ok = ok && !member_begin(mw, r, sl, head.pub(), mem.pub(), ticket("t4d", head, 1000), chan("t4d"), now + 3 * 86400).empty();   // past its three epochs
        }
        {   // WC5's shape: the ticket spent (a limit of 1,500 micro: 300 rows at A 5,000,000); the head with no other ticket goes on to the limit
            HeadSess hw; MemSess mw; ok = ok && pair_(hw, mw, "t5", 1500); int r1 = -1, r2 = -1;
            member_served(mw, 256); out.clear(); head_answer(hw, 256, head.sk, head.pk, rnd, now, out, say); ok = ok && out.size() == 1 && hw.no_more && !say.empty(); if (out.size() == 1) r1 = member_msg(mw, T_WCOUNT, out[0].body, now, 0, eph, line);
            member_served(mw, 256); out.clear(); head_answer(hw, 256, head.sk, head.pk, rnd, now, out, say); ok = ok && out.size() == 1; if (out.size() == 1) r2 = member_msg(mw, T_WCOUNT, out[0].body, now, 0, eph, line);
            ok = ok && r1 == 0 && r2 == 1 && mw.b.end == dnecon::WB_END_SPENT && mw.kept == 2;
        }
        {   // a new channel: at half the limit with a spare ticket (a final count, then T_WCHAN); at the epoch's change with the same ticket
            HeadSess hw; MemSess mw; ok = ok && pair_(hw, mw, "t6", 2000);
            { const B t = ticket("t6s", head, 1ull << 40); dnecon::PTicket p; dnecon::pticket_read(t, p); ticket_back(t, p); }
            member_served(mw, 256); out.clear(); head_answer(hw, 256, head.sk, head.pk, rnd, now, out, say);   // 1,280 micro: over half of 2,000
            ok = ok && out.size() == 2 && out[0].type == T_WCOUNT && out[1].type == T_WCHAN && out[1].body.size() == WCHAN_B && member_msg(mw, T_WCOUNT, out[0].body, now, 0, eph, line) == 0 && mw.fin && member_msg(mw, T_WCHAN, out[1].body, now, 0, eph, line) == 0
                    && !mw.fin && mw.b.served == 0 && mw.b.used_before == 0 && mw.b.limit == (1ull << 40) && member_may(mw, now) && hw.ch.c.seq == 0 && hw.ch.c.amount == 0;
            const uint64_t day2 = (uint64_t) (ep + 1) * 86400 + 100; const uint8_t rnd2[16] = { 2 };
            member_served(mw, 10); out.clear(); head_answer(hw, 10, head.sk, head.pk, rnd2, day2, out, say);   // the first answer of the new day: a final count of the old epoch (inside the clock rule), then the channel
            ok = ok && out.size() == 2 && out[0].type == T_WCOUNT && out[1].type == T_WCHAN && member_msg(mw, T_WCOUNT, out[0].body, day2, 0, eph, line) == 0 && member_msg(mw, T_WCHAN, out[1].body, day2, 0, eph, line) == 0 && mw.b.used_before == 50 && hw.used_before == 50 && hw.ch.c.epoch == ep + 1;
            const uint64_t day3 = (uint64_t) (ep + 2) * 86400 + 7200; const uint8_t rnd3[16] = { 3 };
            member_served(mw, 20); out.clear(); head_answer(hw, 20, head.sk, head.pk, rnd3, day3, out, say);   // hours after the next midnight: no final count (it would be dropped), the rows carried
            ok = ok && out.size() == 1 && out[0].type == T_WCHAN && member_msg(mw, T_WCHAN, out[0].body, day3, 0, eph, line) == 0 && mw.b.served == 20 && hw.ch.c.amount == 20 && hw.ch.since == 20;
            for (int k = 0; k < 15; k++) { member_served(mw, 1); out.clear(); head_answer(hw, 1, head.sk, head.pk, rnd3, day3, out, say); }
            ok = ok && out.size() == 1 && out[0].type == T_WCOUNT && member_msg(mw, T_WCOUNT, out[0].body, day3, 0, eph, line) == 0 && mw.b.counted == 35 && mw.s.last_seq == 1;
            const uint64_t day5 = (uint64_t) (ep + 4) * 86400 + 7200; out.clear(); member_served(mw, 1); head_answer(hw, 1, head.sk, head.pk, rnd3, day5, out, say);   // the ticket's epochs are over and none is held: the counts stop, said
            ok = ok && out.empty() && hw.stopped && !say.empty() && head_final(hw, head.sk, head.pk, day5).empty();
        }
    }
    what = "rules.txt (7 forms), a slice's units and A (8 cases), MTB2-HD3's text, the pacing's rule (7 cases); through the ledger's header with fixed test keys: counts every 16 steps kept and the final one (WC1), the bound at AHEAD and COUNT_WAIT (WC2), a held STEP freed by a count, a wrong signature, an amount above what was served and an old seq dropped, three ending it (WC3), another head's ticket, another ticket key, none, a channel twice, a ticket past its epochs (WC4, WC9), the ticket spent (WC5), a new channel at half the limit and at the epoch's change with its carried rows, the kept count's file and its sealed entry opened";
#else
    what = std::string("rules.txt (7 forms), a slice's units and A (8 cases), MTB2-HD3's text, the pacing's rule (7 cases); THE PAY PATH IS ") + not_built() + ": T_WCOUNT is neither sent nor read";
#endif
    return ok;
}

}   // namespace mtwc
