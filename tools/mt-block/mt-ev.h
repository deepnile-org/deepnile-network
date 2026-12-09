// mt-ev.h: a failed exam's evidence to the byte, for a ledger: DNEX4 (docs/block-layer-spec.md 8l.10; docs/integrity-spec.md 6b,
// 6c, 9.6b; round 972, 9 Dec 2026). A FORMAT and its pure functions: no socket, no file, no clock. It needs mt-id.h and mt-draw.h
// alone, so another program can include it as it includes mt-draw.h.
//
// NOTHING WRITES A DNEX4 IN A SESSION. mt-block.cpp's own EXEV (DNEX1, DNEX2), its files, its gossip and the ladder that reads them
// are what they were, byte for byte; DNEX3 is the name a second reading's record keeps (block-layer-spec 7z). DNEX4 is DNEX2's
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

}   // namespace mtev
