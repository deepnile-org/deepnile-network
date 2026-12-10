// mt-ev.h: a failed exam's evidence to the byte, for a ledger: DNEX4 (docs/block-layer-spec.md 8l.10; docs/integrity-spec.md 6b,
// 6c, 9.6b; round 972, 9 Dec 2026). A FORMAT and its pure functions: no socket, no file, no clock. It needs mt-id.h and mt-draw.h
// alone, so another program can include it as it includes mt-draw.h.
//
// NO SESSION AND NO GOSSIP CARRIES A DNEX4. Since round 981 one FILE does (block-layer-spec 8l.14): the evidence file this device's
// node carries, written by a decoy's own head process beside its DNEX2 (mt-block.cpp's evf_hand), with MT_BLOCK_ECONOMY on.
// mt-block.cpp's own EXEV (DNEX1, DNEX2), its files, its gossip and the ladder that reads them
// are what they were, byte for byte. DNEX3 was the name design 3.8 gave a second reading's record of two conversations; decided
// (round 987, plan 12 Q51, decision 298): ONE form, a served conversation's exam's evidence is a DNEX4 too (ev4_served), of the
// deciding reading's one conversation; no DNEX3 is ever written (block-layer-spec 8l.14). DNEX4 is DNEX2's
// fields in DNEX2's order, then what a ledger lacked: each key's network inside what the accuser signs, and the network's own two
// names (the cluster's and the pool's, 32 bytes each) inside the signature's text, so that a record signed in one network verifies
// in no other.
//
// Bytes (integers little-endian):
//   "DNEX4" | accuser (32) | examinee (32) | t (u64, unix ms) | block (32: its identity's 32 hex characters) | split, last, width
//   (3 x u32; width 1 to 65,536) | conv (8) | kind: len (u16) and bytes | n_tok (u32, 4,096 at most) x token (u32) | n_msg (u32, 1
//   to 4,096) x (pos0 (u32) | rows (u32, 1 to 512) | SHA-256 of its input rows (32)) | failed (u32, below n_msg) | n_votes (u32, 64
//   at most) x (key (32) | hash (16) | the voter's signature of its vote statement (64; zeros: unsigned) | the voter's network (8))
//   | SHA-256 of the rows file (32) | where the networks come from (u8: 1, 2 or 3) | the accuser's network (8) | the examinee's
//   network (8) | sig (64): Ed25519 by the accuser over "DNILE-EXEV4" | cluster (32) | pool (32) | every byte before the signature.
//   65,536 bytes at most.
// A network (8): type (u8) | 7 bytes. 0 not known (zeros); 4 an IPv4 /16 (2 bytes, 5 zeros); 6 an IPv6 /48 (6 bytes, a zero); 1 a
// tag (the lab's networks by tag): the first 7 bytes of BLAKE2b-256 of the tag's text.
// Where from: 1 the accuser's own link (each key's address as its head saw it); 2 the directory's cards; 3 a file of the accuser's
// (THE LAB'S STAND-IN, named).
// The networks are the ACCUSER's word: a voter signs its vote statement, which names no network and is not changed here.
#pragma once
#include "mt-draw.h"

namespace mtev {

static const size_t EV_MAX_B = 65536, EV_TOK_MAX = 4096, EV_MSG_MAX = 4096, EV_VOTES_MAX = 64, NET_B = 8;
static const uint32_t EV_ROWS_MAX = 512, EV_WIDTH_MAX = 65536;   // a message's rows (block-layer-spec I16); a row's width
enum { NET_NONE = 0, NET_TAG = 1, NET_V4 = 4, NET_V6 = 6 };
enum { SRC_LINK = 1, SRC_CARDS = 2, SRC_FILE = 3 };

// ---- a network's 8 bytes
inline std::string net_none() { return std::string(NET_B, '\0'); }
inline bool net_ok(const std::string & n) {
    if (n.size() != NET_B) return false; const uint8_t t = (uint8_t) n[0];
    auto z = [&](size_t from) { for (size_t i = from; i < NET_B; i++) if (n[i]) return false; return true; };
    return t == NET_NONE ? z(1) : t == NET_V4 ? z(3) : t == NET_V6 ? z(7) : t == NET_TAG;
}
// from the text a head holds for a network: "a.b" (an IPv4 /16), 12 hex digits (an IPv6 /48), empty (not known), anything else a tag
inline std::string net_of_text(const std::string & t) {
    std::string n = net_none(); if (t.empty()) return n;
    const size_t dot = t.find('.');
    if (dot != std::string::npos && dot >= 1 && dot <= 3 && t.size() - dot - 1 >= 1 && t.size() - dot - 1 <= 3 && t.find('.', dot + 1) == std::string::npos) {
        bool dig = true; for (size_t i = 0; i < t.size(); i++) if (i != dot && (t[i] < '0' || t[i] > '9')) dig = false;
        if (dig) { const int a = atoi(t.c_str()), b = atoi(t.c_str() + dot + 1); if (a <= 255 && b <= 255) { n[0] = (char) NET_V4; n[1] = (char) a; n[2] = (char) b; return n; } }
    }
    if (t.size() == 12) {
        bool hx = true; for (char c : t) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) hx = false;
        if (hx) { auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }; n[0] = (char) NET_V6; for (int i = 0; i < 6; i++) n[1 + i] = (char) (nib(t[2 * i]) << 4 | nib(t[2 * i + 1])); return n; }
    }
    n[0] = (char) NET_TAG; const std::string h = mtdraw::b2b(32, t); for (int i = 0; i < 7; i++) n[1 + i] = h[i]; return n;
}

struct Msg { uint32_t pos0 = 0, rows = 0; std::string h_in; };            // h_in: SHA-256 of its input rows (32)
struct Vote { std::string key, hash, sig, net; };                         // 32, 16, 64 (zeros: unsigned), 8
struct Ev {
    std::string accuser, examinee, block, conv, kind, rows_hash, acc_net, exm_net, sig;   // 32, 32, 32, 8, any, 32, 8, 8, 64
    uint64_t t = 0; uint32_t split = 0, last = 0, width = 0, failed = 0; uint8_t net_src = 0;
    std::vector<uint32_t> tokens; std::vector<Msg> msgs; std::vector<Vote> votes;
};
inline std::string fit(const std::string & s, size_t n) { std::string r = s; r.resize(n, '\0'); return r; }
// the bytes before the signature (fields of a wrong size are padded or cut to their size: ev_read judges the result)
inline std::string ev_body(const Ev & e) {
    using mtdraw::put; std::string s = "DNEX4"; s += fit(e.accuser, 32); s += fit(e.examinee, 32); put(s, e.t, 8); s += fit(e.block, 32);
    put(s, e.split, 4); put(s, e.last, 4); put(s, e.width, 4); s += fit(e.conv, 8); put(s, e.kind.size(), 2); s += e.kind;
    put(s, e.tokens.size(), 4); for (uint32_t t : e.tokens) put(s, t, 4);
    put(s, e.msgs.size(), 4); for (auto & m : e.msgs) { put(s, m.pos0, 4); put(s, m.rows, 4); s += fit(m.h_in, 32); }
    put(s, e.failed, 4);
    put(s, e.votes.size(), 4); for (auto & v : e.votes) { s += fit(v.key, 32); s += fit(v.hash, 16); s += fit(v.sig, 64); s += fit(v.net, NET_B); }
    s += fit(e.rows_hash, 32); s.push_back((char) e.net_src); s += fit(e.acc_net, NET_B); s += fit(e.exm_net, NET_B);
    return s;
}
inline std::string ev_text(const std::string & cluster32, const std::string & pool32, const std::string & body) { return "DNILE-EXEV4" + cluster32 + pool32 + body; }
// the form alone (no signature): "" or why not
inline std::string ev_read(const std::string & r, Ev & out) {
    out = Ev(); if (r.size() > EV_MAX_B) return "longer than an EXEV may be (65,536 bytes)";
    if (r.size() < 5 || r.compare(0, 5, "DNEX4") != 0) return "not a DNEX4";
    mtdraw::Rd d(r); d.take(5); Ev e;
    e.accuser = d.take(32); e.examinee = d.take(32); e.t = d.u(8); e.block = d.take(32); e.split = (uint32_t) d.u(4); e.last = (uint32_t) d.u(4); e.width = (uint32_t) d.u(4); e.conv = d.take(8);
    const size_t kl = (size_t) d.u(2); if (!d.ok || r.size() - d.o < kl) return "a DNEX4 cut short (its kind)"; e.kind = d.take(kl);
    const uint64_t nt = d.u(4); if (!d.ok || nt > EV_TOK_MAX || (r.size() - d.o) / 4 < nt) return "a damaged DNEX4 (its tokens)";
    for (uint64_t i = 0; i < nt; i++) e.tokens.push_back((uint32_t) d.u(4));
    const uint64_t nm = d.u(4); if (!d.ok || nm == 0 || nm > EV_MSG_MAX || (r.size() - d.o) / 40 < nm) return "a damaged DNEX4 (its messages)";
    for (uint64_t i = 0; i < nm; i++) { Msg m; m.pos0 = (uint32_t) d.u(4); m.rows = (uint32_t) d.u(4); m.h_in = d.take(32); if (m.rows < 1 || m.rows > EV_ROWS_MAX || m.pos0 > 0x7fffffffu) return "a damaged DNEX4 (a message's rows or position)"; e.msgs.push_back(m); }
    e.failed = (uint32_t) d.u(4);
    const uint64_t nv = d.u(4); if (!d.ok || nv > EV_VOTES_MAX || e.failed >= nm || (r.size() - d.o) / 120 < nv) return "a damaged DNEX4 (its votes or its failed message)";
    for (uint64_t i = 0; i < nv; i++) { Vote v; v.key = d.take(32); v.hash = d.take(16); v.sig = d.take(64); v.net = d.take(NET_B); if (d.ok && !net_ok(v.net)) return "a DNEX4 with a voter's network of an unknown form"; e.votes.push_back(v); }
    e.rows_hash = d.take(32); e.net_src = (uint8_t) d.u(1); e.acc_net = d.take(NET_B); e.exm_net = d.take(NET_B); e.sig = d.take(64);
    if (!d.end()) return d.ok ? "a DNEX4 with bytes after its signature" : "a DNEX4 cut short";
    if (e.width == 0 || e.width > EV_WIDTH_MAX) return "a damaged DNEX4 (its width)";
    if (e.net_src < SRC_LINK || e.net_src > SRC_FILE) return "a DNEX4 that does not say where its networks come from";
    if (!net_ok(e.acc_net) || !net_ok(e.exm_net)) return "a DNEX4 with a network of an unknown form";
    out = e; return "";
}
// signs it with the accuser's key (e.accuser becomes that key); the record's bytes, or empty when its form would not read back
inline std::string ev_seal(Ev & e, const mtid::DevKey & k, const std::string & cluster32, const std::string & pool32) {
    if (cluster32.size() != 32 || pool32.size() != 32) return std::string();
    e.accuser = mtdraw::key_of(k); const std::string b = ev_body(e); e.sig = mtdraw::sign(k, ev_text(cluster32, pool32, b));
    const std::string r = b + e.sig; Ev chk; return ev_read(r, chk).empty() ? r : std::string();
}
// the signature, under the network's two names (EV4-I1)
inline bool ev_check(const std::string & r, const std::string & cluster32, const std::string & pool32) {
    Ev e; if (cluster32.size() != 32 || pool32.size() != 32 || !ev_read(r, e).empty()) return false;
    return mtdraw::sig_ok(e.sig, e.accuser, ev_text(cluster32, pool32, r.substr(0, r.size() - 64)));
}
inline std::string ev_hash(const std::string & r) { return mtdraw::sha256(r); }   // the name a penalty's record and a verification's record give an EXEV
// which votes are their voters' own signed word, from the record alone (integrity-spec 6c): the chain over the messages 0..failed
// (32 zeros, then SHA-256("DNILE-CHAIN1" | chain | pos0 | rows | h_in) a message), the statement "DNILE-VOTE1" | block | split | last
// | width | the accuser's key | conv | SHA-256 of the kind | the chain | the failed message's pos0 and rows | the vote's hash.
// A SECOND COPY of mt-block.cpp's rule (vote_chain_next, vote_prefix, vote_statement), compared with it in the selftest.
inline std::vector<char> ev_votes(const Ev & e) {
    std::vector<char> ok(e.votes.size(), 0); if (e.failed >= e.msgs.size()) return ok;
    using mtdraw::le; std::string ch(32, '\0');
    for (uint32_t i = 0; i <= e.failed; i++) ch = mtdraw::sha256("DNILE-CHAIN1" + ch + le(e.msgs[i].pos0, 4) + le(e.msgs[i].rows, 4) + fit(e.msgs[i].h_in, 32));
    std::string blk = e.block; blk.resize(32, '0');
    const std::string pre = "DNILE-VOTE1" + blk + le(e.split, 4) + le(e.last, 4) + le(e.width, 4) + fit(e.accuser, 32) + fit(e.conv, 8) + mtdraw::sha256(e.kind);
    for (size_t i = 0; i < e.votes.size(); i++) {
        const Vote & v = e.votes[i]; if (v.sig.size() != 64 || mtdraw::all_zero(v.sig) || v.key.size() != 32 || v.hash.size() != 16) continue;
        ok[i] = mtdraw::sig_ok(v.sig, v.key, pre + ch + le(e.msgs[e.failed].pos0, 4) + le(e.msgs[e.failed].rows, 4) + v.hash) ? 1 : 0;
    }
    return ok;
}
// a DNEX2's bytes (mt-block.cpp's own record) into the fields; every network not known, no source, no signature: the accuser fills
// the networks and signs again (only the accuser can: ev_seal). "" or why not. The DNEX2's own signature is NOT judged here.
inline std::string ev_from2(const std::string & r, Ev & out) {
    out = Ev(); if (r.size() < 5 || r.size() > EV_MAX_B || r.compare(0, 5, "DNEX2") != 0) return "not a DNEX2";
    mtdraw::Rd d(r); d.take(5); Ev e;
    e.accuser = d.take(32); e.examinee = d.take(32); e.t = d.u(8); e.block = d.take(32); e.split = (uint32_t) d.u(4); e.last = (uint32_t) d.u(4); e.width = (uint32_t) d.u(4); e.conv = d.take(8);
    const size_t kl = (size_t) d.u(2); if (!d.ok || r.size() - d.o < kl) return "a DNEX2 cut short"; e.kind = d.take(kl);
    const uint64_t nt = d.u(4); if (!d.ok || nt > EV_TOK_MAX || (r.size() - d.o) / 4 < nt) return "a damaged DNEX2"; for (uint64_t i = 0; i < nt; i++) e.tokens.push_back((uint32_t) d.u(4));
    const uint64_t nm = d.u(4); if (!d.ok || nm == 0 || nm > EV_MSG_MAX || (r.size() - d.o) / 40 < nm) return "a damaged DNEX2"; for (uint64_t i = 0; i < nm; i++) { Msg m; m.pos0 = (uint32_t) d.u(4); m.rows = (uint32_t) d.u(4); m.h_in = d.take(32); e.msgs.push_back(m); }
    e.failed = (uint32_t) d.u(4);
    const uint64_t nv = d.u(4); if (!d.ok || nv > EV_VOTES_MAX || (r.size() - d.o) / 112 < nv) return "a damaged DNEX2"; for (uint64_t i = 0; i < nv; i++) { Vote v; v.key = d.take(32); v.hash = d.take(16); v.sig = d.take(64); v.net = net_none(); e.votes.push_back(v); }
    e.rows_hash = d.take(32); d.take(64); if (!d.end()) return "a damaged DNEX2";
    e.acc_net = net_none(); e.exm_net = net_none(); out = e; return "";
}

// ---- round 981 (block-layer-spec 8l.14): the evidence file this device's node carries (docs/directory-spec.md 3b.13b), and a DNEX2
// made into the DNEX4 that goes into it. Pure: the bytes, the name, the rule of each key's network. The node's own reader is the
// check of a file; evf_read is a second copy of its rule, for the selftest.
//   "DNXV1" | epoch (u32) | form (u8: 0) | len (u16) | the DNEX4 (len: 5 to 65,535) | BLAKE2b-256 of every byte before it
//   its place: evidence/<EPOCH>/<ID>.ev in the work folder; ID: 32 hex, the first 16 bytes of SHA-256 of the DNEX4
static const size_t EVF_FIXED_B = 12, EVF_LEN_MAX = 65535, EVF_PATH_B = 2000;   // EVF_PATH_B: what the node's path carries today (a larger record waits there)
inline std::string evf_id(const std::string & rec) { return mtdraw::hex(mtdraw::sha256(rec).substr(0, 16)); }
inline std::string evf_make(uint32_t epoch, const std::string & rec) {   // empty: not a DNEX4, or longer than the file's length field holds
    if (rec.size() < 5 || rec.size() > EVF_LEN_MAX || rec.compare(0, 5, "DNEX4") != 0) return std::string();
    std::string b = "DNXV1"; mtdraw::put(b, epoch, 4); b.push_back('\0'); mtdraw::put(b, rec.size(), 2); b += rec; return b + mtdraw::b2b(32, b);
}
inline bool evf_read(const std::string & b, uint32_t epoch, const std::string & name_hex, std::string & rec) {   // the wrapper alone: the record is not judged
    rec.clear(); if (b.size() < EVF_FIXED_B + 5 + 32 || b.size() > EVF_FIXED_B + EVF_LEN_MAX + 32 || b.compare(0, 5, "DNXV1") != 0 || mtdraw::b2b(32, b.substr(0, b.size() - 32)) != b.substr(b.size() - 32)) return false;
    const size_t ln = (size_t) mtdraw::get(b, 10, 2); if ((uint32_t) mtdraw::get(b, 5, 4) != epoch || (uint8_t) b[9] != 0 || ln < 5 || b.size() != EVF_FIXED_B + ln + 32) return false;
    const std::string r = b.substr(EVF_FIXED_B, ln); if (r.compare(0, 5, "DNEX4") != 0 || evf_id(r) != name_hex) return false; rec = r; return true;
}
inline std::string evf_rel(uint32_t epoch, const std::string & id) { return "evidence/" + std::to_string(epoch) + "/" + id + ".ev"; }
// each key's network, from the text its head holds for it (8l.14): the lab's file's line for the key (from_file), else its candidate's
// (a tag, the route's NET, the /16 of the address dialed). The record's source is its examinee's: 3 (a file of the accuser's: THE LAB'S
// STAND-IN) when that text came from the file or is a tag, else 1 (the accuser's own link). Under 3 a text is taken as it is; under 1
// only a candidate's own text that is an IPv4 /16 or an IPv6 /48 routed between networks; anything else is "not known" (EVF-I5)
struct NetIn { std::string text; bool from_file = false; };
inline NetIn net_in(const std::string & text, bool from_file) { NetIn n; n.text = text; n.from_file = from_file; return n; }
inline bool net_routed(const std::string & n) {
    if (!net_ok(n)) return false; const uint8_t t = (uint8_t) n[0], a = (uint8_t) n[1], b = (uint8_t) n[2];
    if (t == NET_V4) return !(a == 0 || a == 10 || a == 127 || a >= 224 || (a == 100 && b >= 64 && b <= 127) || (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168));
    return t == NET_V6 && (a & 0xe0) == 0x20;   // 2000::/3
}
inline uint8_t src_of(const NetIn & exm) { return exm.from_file || (!exm.text.empty() && (uint8_t) net_of_text(exm.text)[0] == NET_TAG) ? (uint8_t) SRC_FILE : (uint8_t) SRC_LINK; }
inline std::string net_for(uint8_t src, const NetIn & k) {
    if (k.text.empty()) return net_none(); const std::string n = net_of_text(k.text);
    if (src == SRC_FILE) return n;
    return !k.from_file && net_routed(n) ? n : net_none();
}
struct Nets { NetIn acc, exm; std::vector<std::pair<std::string, NetIn>> voters; };   // voters: each by its key (32)
// a DNEX2's bytes (the accuser's own record) into its DNEX4, sealed under the network's two names: "" and rec, or why not
inline std::string ev4_of2(const std::string & dnex2, const mtid::DevKey & k, const std::string & cluster32, const std::string & pool32, const Nets & n, std::string & rec, uint8_t & src) {
    rec.clear(); src = 0; Ev e; const std::string w = ev_from2(dnex2, e); if (!w.empty()) return w;
    if (e.accuser != mtdraw::key_of(k)) return "a DNEX2 of another accuser";
    if (cluster32.size() != 32 || pool32.size() != 32) return "the network's two names are not 32 bytes each";
    src = src_of(n.exm); e.net_src = src; e.acc_net = net_for(src, n.acc); e.exm_net = net_for(src, n.exm);
    for (auto & v : e.votes) { v.net = net_none(); for (auto & kv : n.voters) if (kv.first == v.key) { v.net = net_for(src, kv.second); break; } }
    rec = ev_seal(e, k, cluster32, pool32); if (rec.empty()) return "its DNEX4 does not read back (a field outside block-layer-spec 8l.10's bounds)";
    return "";
}

// round 987 (block-layer-spec 8l.14, "The served conversation's exam", decided: plan 12 Q51, decision 298): ONE form. A served
// conversation's exam's evidence is a DNEX4 of the DECIDING reading's one conversation (design 3.8: only the last reading's outcome is
// evidence): its messages, its failed message, its votes with their voters' own signatures, its rows file's hash, as that reading keeps
// them (HS3.5c's and HS3.5d's, not built), each key's network by EVF-I5's one-source rule, sealed under the network's two names. A
// record never holds votes of two conversations. "" and rec, or why not
struct Served { std::string examinee, block, conv, kind, rows_hash; uint64_t t = 0; uint32_t split = 0, last = 0, width = 0, failed = 0; std::vector<uint32_t> tokens; std::vector<Msg> msgs; std::vector<Vote> votes; };
inline std::string ev4_served(const Served & s, const mtid::DevKey & k, const std::string & cluster32, const std::string & pool32, const Nets & n, std::string & rec, uint8_t & src) {
    rec.clear(); src = 0;
    if (cluster32.size() != 32 || pool32.size() != 32) return "the network's two names are not 32 bytes each";
    if (s.examinee.size() != 32 || s.block.size() != 32 || s.conv.size() != 8 || s.rows_hash.size() != 32) return "a reading's part of a wrong size";
    if (s.msgs.empty() || s.failed >= s.msgs.size()) return "no failed message among its messages";
    if (s.votes.empty()) return "no vote";
    for (auto & v : s.votes) if (v.key.size() != 32 || v.hash.size() != 16 || v.sig.size() != 64) return "a vote of a wrong size";
    if (s.examinee == mtdraw::key_of(k)) return "the examinee is the accuser";
    Ev e; e.examinee = s.examinee; e.t = s.t; e.block = s.block; e.split = s.split; e.last = s.last; e.width = s.width; e.conv = s.conv; e.kind = s.kind;
    e.tokens = s.tokens; e.msgs = s.msgs; e.failed = s.failed; e.votes = s.votes; e.rows_hash = s.rows_hash;
    src = src_of(n.exm); e.net_src = src; e.acc_net = net_for(src, n.acc); e.exm_net = net_for(src, n.exm);
    for (auto & v : e.votes) { v.net = net_none(); for (auto & kv : n.voters) if (kv.first == v.key) { v.net = net_for(src, kv.second); break; } }
    rec = ev_seal(e, k, cluster32, pool32); if (rec.empty()) return "its DNEX4 does not read back (a field outside block-layer-spec 8l.10's bounds)";
    return "";
}
// round 987: a served exam's DNEX4 made, read back, verified under its names and no others, its votes' verdicts, its file; six refusals
inline std::string selftest_served() {
    using namespace mtdraw;
    uint8_t sd[32]; auto mk = [&](int b) { mtid::DevKey k; for (int i = 0; i < 32; i++) sd[i] = (uint8_t) (i * 7 + b); mtid::ed25519_keypair(sd, k.sk, k.pk); return k; };
    const mtid::DevKey acc = mk(11), exm = mk(12), v2 = mk(13);
    const std::string cl(32, '\x1a'), po(32, '\x1b'), other(32, '\x1c');
    Served s; s.examinee = key_of(exm); s.t = 1765300000000ull; s.block = "fedcba9876543210fedcba9876543210"; s.split = 0; s.last = 24; s.width = 8; s.conv = std::string("\x10\x32\x54\x76\x98\xba\xdc\xfe", 8);
    s.kind = "stranger fedcba9876543210 | r1"; s.tokens = { 7, 8 }; s.msgs = { { 0, 3, sha256("reading rows 0") }, { 3, 1, sha256("reading rows 1") } }; s.failed = 1; s.rows_hash = sha256("the reading's rows file");
    const std::string hA(16, '\x0a'), hB(16, '\x0b');
    s.votes = { { s.examinee, hA, sign(exm, "a vote " + hA), std::string() }, { key_of(v2), hB, sign(v2, "a vote " + hB), std::string() } };
    Nets n; n.acc = net_in("home-acc", true); n.exm = net_in("home-x", true); n.voters = { { key_of(v2), net_in("home-y", true) } };
    std::string rec; uint8_t src = 0; const std::string w = ev4_served(s, acc, cl, po, n, rec, src); Ev b;
    if (!w.empty() || rec.empty() || src != SRC_FILE) return "a served exam's DNEX4 made: " + w;
    if (!ev_read(rec, b).empty() || b.accuser != key_of(acc) || b.examinee != s.examinee || b.conv != s.conv || b.msgs.size() != 2 || b.failed != 1 || b.votes.size() != 2 || b.rows_hash != s.rows_hash
        || b.exm_net != net_of_text("home-x") || b.votes[0].net != net_none() || b.votes[1].net != net_of_text("home-y") || b.acc_net != net_of_text("home-acc")) return "a served exam's DNEX4 read back";
    if (!ev_check(rec, cl, po) || ev_check(rec, other, po) || ev_check(rec, cl, other)) return "a served exam's DNEX4 under the network's two names";
    if (ev_votes(b) != std::vector<char>{ 0, 0 }) return "a served exam's votes: signatures of another statement are no vote's";
    if (evf_make(20432, rec).empty()) return "a served exam's DNEX4 in the node's file";
    { Served f = s; f.failed = 2; if (ev4_served(f, acc, cl, po, n, rec, src).empty()) return "a failed message past its messages"; }
    { Served f = s; f.votes.clear(); if (ev4_served(f, acc, cl, po, n, rec, src).empty()) return "no vote"; }
    { Served f = s; f.votes[1].sig.resize(63); if (ev4_served(f, acc, cl, po, n, rec, src).empty()) return "a vote's signature of 63 bytes"; }
    { Served f = s; f.examinee = key_of(acc); if (ev4_served(f, acc, cl, po, n, rec, src).empty()) return "the accuser as its own examinee"; }
    { Served f = s; f.conv.resize(7); if (ev4_served(f, acc, cl, po, n, rec, src).empty()) return "a conversation of 7 bytes"; }
    if (ev4_served(s, acc, cl.substr(1), po, n, rec, src).empty() || !rec.empty()) return "a cluster name of 31 bytes";
    return "";
}

// ---- the selftest's pure checks: "" or what failed
inline std::string selftest() {
    using namespace mtdraw;
    if (mtdraw::hex(net_of_text("192.0")) != "04c0000000000000" || mtdraw::hex(net_of_text("20010db80001")) != "0620010db8000100" || net_of_text("") != net_none() || (uint8_t) net_of_text("home-a")[0] != NET_TAG
        || net_of_text("home-a") == net_of_text("home-b") || (uint8_t) net_of_text("300.1")[0] != NET_TAG || (uint8_t) net_of_text("1.2.3")[0] != NET_TAG) return "a network's bytes from its text";
    { std::string n = net_of_text("192.0"); n[5] = 1; if (net_ok(n)) return "an IPv4 network with a byte after it"; n = net_none(); n[0] = 9; if (net_ok(n)) return "a network of an unknown type";
      n = net_none(); n[3] = 1; if (net_ok(n)) return "no network with a byte in it"; if (!net_ok(net_of_text("192.0")) || !net_ok(net_of_text("20010db80001")) || !net_ok(net_of_text("x")) || !net_ok(net_none())) return "a good network refused"; }
    uint8_t sd[32]; auto mk = [&](int b) { mtid::DevKey k; for (int i = 0; i < 32; i++) sd[i] = (uint8_t) (i * 5 + b); mtid::ed25519_keypair(sd, k.sk, k.pk); return k; };
    const mtid::DevKey acc = mk(1), exm = mk(2), v2 = mk(3), v3 = mk(4);
    const std::string cl(32, '\x0a'), po(32, '\x0b'), other(32, '\x0c');
    Ev e; e.examinee = key_of(exm); e.t = 1700000000000ull; e.block = "0123456789abcdef0123456789abcdef"; e.split = 25; e.last = 39; e.width = 4; e.conv = std::string("\x01\x23\x45\x67\x89\xab\xcd\xef", 8);
    e.kind = "own 0123456789abcdef | n1"; e.tokens = { 1, 2, 3 }; e.msgs = { { 0, 2, sha256("rows 0") }, { 2, 1, sha256("rows 1") } }; e.failed = 1; e.rows_hash = sha256("the rows file");
    e.net_src = SRC_LINK; e.acc_net = net_of_text("192.0"); e.exm_net = net_of_text("20010db80001"); e.accuser = key_of(acc);
    {   std::string ch(32, '\0'); for (auto & m : e.msgs) ch = sha256("DNILE-CHAIN1" + ch + le(m.pos0, 4) + le(m.rows, 4) + m.h_in);
        const std::string pre = "DNILE-VOTE1" + e.block + le(25, 4) + le(39, 4) + le(4, 4) + e.accuser + e.conv + sha256(e.kind);
        const std::string hA(16, '\xaa'), hB(16, '\xbb'); auto sg = [&](const mtid::DevKey & k, const std::string & h) { return sign(k, pre + ch + le(2, 4) + le(1, 4) + h); };
        e.votes = { { e.examinee, hA, sg(exm, hA), e.exm_net }, { key_of(v2), hB, sg(v2, hB), net_of_text("198.51") }, { key_of(v3), hB, mtdraw::zeros(64), net_none() } }; }
    const std::string rec = ev_seal(e, acc, cl, po); Ev b;
    if (rec.empty() || rec.size() != 5 + 32 + 32 + 8 + 32 + 12 + 8 + 2 + e.kind.size() + 4 + 12 + 4 + 80 + 4 + 4 + 3 * 120 + 32 + 1 + 8 + 8 + 64) return "a DNEX4's size";
    if (!ev_read(rec, b).empty() || b.accuser != key_of(acc) || b.examinee != e.examinee || b.t != e.t || b.kind != e.kind || b.tokens != e.tokens || b.msgs.size() != 2 || b.msgs[1].h_in != e.msgs[1].h_in || b.failed != 1
        || b.votes.size() != 3 || b.votes[1].net != net_of_text("198.51") || b.net_src != SRC_LINK || b.acc_net != e.acc_net || b.exm_net != e.exm_net || ev_body(b) + b.sig != rec) return "a DNEX4 read back";
    if (!ev_check(rec, cl, po) || ev_check(rec, other, po) || ev_check(rec, cl, other) || ev_check(rec, po, cl)) return "a DNEX4's signature under the network's two names (EV4-I1)";
    if (ev_votes(b) != std::vector<char>{ 1, 1, 0 }) return "a DNEX4's votes";
    { Ev f = b; f.votes[1].hash[0] ^= 1; const std::string fr = ev_seal(f, acc, cl, po); Ev f2; if (fr.empty() || !ev_read(fr, f2).empty() || !ev_check(fr, cl, po) || ev_votes(f2) != std::vector<char>{ 1, 0, 0 }) return "a forged vote signed again by the accuser"; }
    { std::string x = rec; x[rec.size() - 64 - 16 - 1 - 1] ^= 1; Ev q; if (!ev_read(x, q).empty() || ev_check(x, cl, po)) return "a changed rows hash still verifies"; }
    { std::string x = rec; x[rec.size() - 64 - 16 + 3] ^= 1; Ev q; if (ev_read(x, q).empty()) return "an IPv4 network with a byte after its two"; }
    { std::string x = rec; x[rec.size() - 64 - 17] = 0; Ev q; if (ev_read(x, q).empty()) return "no source of the networks"; x[rec.size() - 64 - 17] = 4; if (ev_read(x, q).empty()) return "an unknown source of the networks"; }
    { Ev q; if (ev_read(rec.substr(0, rec.size() - 1), q).empty() || ev_read(rec + "x", q).empty() || ev_read("DNEX2" + rec.substr(5), q).empty() || ev_read(std::string(EV_MAX_B + 1, 'x'), q).empty()) return "a DNEX4 of a wrong length or magic"; }
    { Ev f = b; f.failed = 2; if (!ev_seal(f, acc, cl, po).empty()) return "a failed message past the messages"; f = b; f.width = 0; if (!ev_seal(f, acc, cl, po).empty()) return "a width of zero"; f = b; f.msgs[0].rows = 513; if (!ev_seal(f, acc, cl, po).empty()) return "a message of 513 rows";
      f = b; f.net_src = 0; if (!ev_seal(f, acc, cl, po).empty()) return "a record sealed without its networks' source"; f = b; if (!ev_seal(f, acc, cl.substr(1), po).empty()) return "a cluster name of 31 bytes"; }
    if (ev_hash(rec).size() != 32 || ev_hash(rec) == ev_hash(rec.substr(1))) return "a DNEX4's hash";
    return "";
}
// round 981 (block-layer-spec 8l.14): the evidence file's bytes against a vector made OUTSIDE this code from the node's reader's rules
// (a record of 64 bytes: "DNEX4", then the bytes 1 to 59; epoch 20431), its refusals, the rule of a key's network. No file is written
inline std::string selftest_file() {
    std::string rec = "DNEX4"; for (int i = 1; i < 60; i++) rec.push_back((char) i);
    const std::string f = evf_make(20431, rec), id = evf_id(rec); std::string back;
    if (f.size() != 108 || mtdraw::hex(f.substr(0, 12)) != "444e585631cf4f0000004000" || f.substr(12, 64) != rec || mtdraw::hex(f.substr(76)) != "228deae66398dcfa2da21258ae3586d3761eea122eff8ef33099dfdc5ab8af35"   // the file's last 32 bytes: its BLAKE2b-256 (a public test vector)
        || mtdraw::hex(mtdraw::sha256(f)) != "a100e99155e0c86dc723b0348510dd3dcdc626418f8c26bf2e9872fcdf9104be" || id != "f9801bc138d790e7d3dfd14d80f46cc5") return "the evidence file's bytes against the vector";
    if (!evf_read(f, 20431, id, back) || back != rec || evf_rel(20431, id) != "evidence/20431/f9801bc138d790e7d3dfd14d80f46cc5.ev") return "the evidence file read back, its place";
    auto again = [](std::string b) { b.resize(b.size() - 32); return b + mtdraw::b2b(32, b); };   // a changed file under a good hash
    { std::string x = f; x[20] = (char) (x[20] ^ 1); if (evf_read(x, 20431, id, back)) return "a changed byte"; }
    { std::string x = f; x[9] = 1; if (evf_read(again(x), 20431, id, back)) return "form 1"; }
    { std::string x = f; x[10] = (char) (x[10] + 1); if (evf_read(again(x), 20431, id, back)) return "a length that is not the file's"; }
    { std::string x = f, r2 = rec; x[12] = 'X'; r2[0] = 'X'; if (evf_read(again(x), 20431, evf_id(r2), back)) return "a record that is not a DNEX4"; }
    if (evf_read(f, 20432, id, back) || evf_read(f, 20431, evf_id(rec + "x"), back) || evf_read(f.substr(0, 40), 20431, id, back)) return "another epoch, another name, a cut file";
    if (!evf_make(1, "DNEX2" + rec.substr(5)).empty() || !evf_make(1, "DNEX").empty()) return "a record the file has no place for";
    { const std::string big = "DNEX4" + std::string(EVF_LEN_MAX - 5, 'x'); const std::string fb = evf_make(7, big); if (fb.size() != EVF_FIXED_B + EVF_LEN_MAX + 32 || !evf_read(fb, 7, evf_id(big), back) || back != big) return "a record of 65,535 bytes"; }
    { const std::string big = "DNEX4" + std::string(EVF_LEN_MAX - 4, 'x'); if (big.size() != 65536 || !evf_make(7, big).empty()) return "a record of 65,536 bytes made"; }
    const NetIn tag = net_in("home-a", false), v4 = net_in("198.51", false), prv = net_in("192.168", false), lo = net_in("127.0", false), v6 = net_in("20010db80001", false), ula = net_in("fd0012345678", false), filed = net_in("198.51", true), none = net_in("", false);
    if (src_of(tag) != SRC_FILE || src_of(filed) != SRC_FILE || src_of(v4) != SRC_LINK || src_of(none) != SRC_LINK || src_of(prv) != SRC_LINK) return "a record's source by its examinee's text";
    if (net_for(SRC_FILE, tag) != net_of_text("home-a") || net_for(SRC_FILE, prv) != net_of_text("192.168") || net_for(SRC_FILE, filed) != net_of_text("198.51") || net_for(SRC_FILE, none) != net_none()) return "a key's network under the lab's file";
    if (net_for(SRC_LINK, v4) != net_of_text("198.51") || net_for(SRC_LINK, v6) != net_of_text("20010db80001") || net_for(SRC_LINK, tag) != net_none() || net_for(SRC_LINK, prv) != net_none() || net_for(SRC_LINK, lo) != net_none()
        || net_for(SRC_LINK, ula) != net_none() || net_for(SRC_LINK, filed) != net_none() || net_for(SRC_LINK, none) != net_none() || net_for(SRC_LINK, net_in("10.1", false)) != net_none() || net_for(SRC_LINK, net_in("172.20", false)) != net_none()
        || net_for(SRC_LINK, net_in("100.64", false)) != net_none() || net_for(SRC_LINK, net_in("169.254", false)) != net_none() || net_for(SRC_LINK, net_in("224.0", false)) != net_none() || net_for(SRC_LINK, net_in("0.1", false)) != net_none()
        || net_for(SRC_LINK, net_in("172.32", false)) == net_none() || net_for(SRC_LINK, net_in("100.128", false)) == net_none()) return "a key's network under the link's source";
    return "";
}

}   // namespace mtev
