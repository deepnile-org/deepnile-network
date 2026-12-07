// mt-pake.h: CPace, the suite CPACE-X25519-SHA512, for pairing by a short code (docs\link-pake-spec.md 2 and 5; open item
// G.32 (5); round 803, 3 Dec 2026, the mt-node lane's helper). Pinned to draft-irtf-cfrg-cpace-21 (23 April 2026; not an
// RFC): its sections 6.3 (lv_cat, transcript_ir, transcript_oc), 7.2 (the run), 8.1 (the generator), 8.2 (X25519) and its
// appendices A.1-A.5. The primitives are the tree's: Monocypher 4.0.3's crypto_x25519 and crypto_elligator_map
// (tools\crypto\monocypher, never modified) and tools\crypto\dn-sign.h's SHA-512. Nothing here draws a random number: the
// caller gives the scalars (its system's random source), so the selftest runs the draft's own vectors (link-pake-spec 10's
// PK0, the draft's appendix B.1 copied byte for byte).
//
// The one step that is ours, named: the draft maps a 255-bit field element r (decodeUCoordinate of the hash's first 32
// bytes, bit 255 cleared) with RFC 9380's Elligator 2, Z = 2; Monocypher's crypto_elligator_map is that map but reads only
// 254 bits (it clears bit 254 too, its representatives being 254 bits long). The map depends on r only through r^2, so
// map(r) = map(p - r): r is reduced mod p = 2^255 - 19, and if it is 2^254 or more it is replaced by p - r (below 2^254),
// which Monocypher reads whole. B.1.1's vector has bit 254 set, so PK0 checks this step.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <initializer_list>
#include <functional>
#include <map>
#include <vector>
#if __has_include("../crypto/dn-sign.h")
#include "../crypto/dn-sign.h"
#else
#include "dn-sign.h"   // (a flat package carries it beside the sources)
#endif

namespace dnpake {

static const char * const PAKE_VERSION = "mt-pake 3 (round 806: the life a field, won(); mt-pake 2, round 805: the run of link-pake-spec 5-7, sans-IO; mt-pake 1, round 803: CPACE-X25519-SHA512 of draft-irtf-cfrg-cpace-21)";

inline std::string prepend_len(const std::string & d) {   // A.1.1: LEB128 of the length, then the bytes
    std::string o; size_t n = d.size();
    for (;;) { if (n < 128) o += (char) n; else o += (char) ((n & 0x7f) + 0x80); n >>= 7; if (n == 0) break; }
    return o + d;
}
inline std::string lv_cat(std::initializer_list<std::string> a) { std::string o; for (auto & s : a) o += prepend_len(s); return o; }   // A.1.3
inline std::string o_cat(const std::string & a, const std::string & b) {   // A.3.1-A.3.2
    const size_t m = a.size() < b.size() ? a.size() : b.size(); int c = 0;
    for (size_t i = 0; i < m && c == 0; i++) c = (uint8_t) a[i] > (uint8_t) b[i] ? 1 : (uint8_t) a[i] < (uint8_t) b[i] ? -1 : 0;
    const bool larger = c != 0 ? c > 0 : a.size() > b.size();
    return std::string("oc") + (larger ? a + b : b + a);
}
inline std::string transcript_ir(const std::string & Ya, const std::string & ADa, const std::string & Yb, const std::string & ADb) {
    return lv_cat({Ya, ADa}) + lv_cat({Yb, ADb});   // A.3.4: the initiator-responder order (link-pake-spec 5: N is A, H is B)
}
inline std::string transcript_oc(const std::string & Ya, const std::string & ADa, const std::string & Yb, const std::string & ADb) {
    return o_cat(lv_cat({Ya, ADa}), lv_cat({Yb, ADb}));   // A.3.6 (PK0 checks it; the pairing does not use it)
}
inline std::string generator_string(const std::string & dsi, const std::string & prs, const std::string & ci, const std::string & sid,
                                    size_t s_in_bytes = 128) {   // A.2 (SHA-512's input block: 128 bytes)
    const long z = (long) s_in_bytes - 1 - (long) prepend_len(prs).size() - (long) prepend_len(dsi).size();
    return lv_cat({dsi, prs, std::string(z > 0 ? (size_t) z : 0, '\0'), ci, sid});
}

namespace detail {
inline const uint8_t * P() {   // p = 2^255 - 19, little endian
    static const uint8_t p[32] = {0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
    return p;
}
inline bool geq(const uint8_t a[32], const uint8_t b[32]) {   // a >= b (both little endian); public values only
    for (int i = 31; i >= 0; i--) { if (a[i] != b[i]) return a[i] > b[i]; }
    return true;
}
inline void sub(uint8_t o[32], const uint8_t a[32], const uint8_t b[32]) {   // o = a - b (a >= b)
    int br = 0; for (int i = 0; i < 32; i++) { int d = (int) a[i] - (int) b[i] - br; br = d < 0; o[i] = (uint8_t) (d + (br ? 256 : 0)); }
}
}   // namespace detail

// 8.1-8.2 and A.4-A.5: g = Elligator2(decodeUCoordinate(SHA-512(generator_string)[0:32], 255)). field (optional): the
// decoded element as the draft prints it (bit 255 cleared, before any reduction), for PK0.
inline void calculate_generator(uint8_t g[32], const std::string & prs, const std::string & ci, const std::string & sid,
                                uint8_t field[32] = nullptr, uint8_t hash32[32] = nullptr) {
    const std::string gs = generator_string("CPace255", prs, ci, sid, 128);
    uint8_t h[64]; dncrypto::sha512((const uint8_t *) gs.data(), gs.size(), h);
    if (hash32) memcpy(hash32, h, 32);
    uint8_t r[32]; memcpy(r, h, 32); r[31] &= 0x7f;   // decodeUCoordinate(.., 255)
    if (field) memcpy(field, r, 32);
    if (detail::geq(r, detail::P())) detail::sub(r, r, detail::P());   // r mod p (r < 2^255 < 2p)
    if (r[31] & 0x40) detail::sub(r, detail::P(), r);   // r >= 2^254: p - r, the same r^2, below 2^254 (the header's note)
    crypto_elligator_map(g, r);
    crypto_wipe(h, 64); crypto_wipe(r, 32);
}
inline void scalar_mult(uint8_t out[32], const uint8_t y[32], const uint8_t pt[32]) { crypto_x25519(out, y, pt); }   // 8.2: X25519(y, g)
// 8.2: scalar_mult_vfy; false when the result is G.I (all zeros: a low-order point, bit 255 ignored as RFC 7748 says)
inline bool scalar_mult_vfy(uint8_t K[32], const uint8_t y[32], const uint8_t Y[32]) {
    crypto_x25519(K, y, Y); uint8_t acc = 0; for (int i = 0; i < 32; i++) acc |= K[i]; return acc != 0;
}
// 7.2: ISK = SHA-512(lv_cat(DSI || "_ISK", sid, K) || transcript); ir true: transcript_ir (the pairing's), false: transcript_oc
inline void isk(uint8_t out[64], const std::string & sid, const uint8_t K[32], const std::string & Ya, const std::string & ADa,
                const std::string & Yb, const std::string & ADb, bool ir = true) {
    const std::string m = lv_cat({std::string("CPace255_ISK"), sid, std::string((const char *) K, 32)})
                        + (ir ? transcript_ir(Ya, ADa, Yb, ADb) : transcript_oc(Ya, ADa, Yb, ADb));
    dncrypto::sha512((const uint8_t *) m.data(), m.size(), out);
}

// PK0: draft-irtf-cfrg-cpace-21's appendix A.1 and B.1 vectors (the X25519 suite), byte for byte. why: the first miss.
inline bool selftest(std::string & why) {
    auto unhex = [](const char * h) { std::string o; for (size_t i = 0; h[i] && h[i + 1]; i += 2) {
        auto v = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }; o += (char) (v(h[i]) * 16 + v(h[i + 1])); } return o; };
    auto same = [&](const uint8_t * a, const char * hex) { const std::string b = unhex(hex); return memcmp(a, b.data(), b.size()) == 0; };
    auto bad = [&](const char * w) { why = std::string("PK0 WRONG at ") + w; return false; };
    // A.1.2 and A.1.4
    if (prepend_len("") != unhex("00") || prepend_len("1234") != unhex("0431323334")) return bad("A.1.2 prepend_len");
    { std::string r127, r128; for (int i = 0; i < 128; i++) { if (i < 127) r127 += (char) i; r128 += (char) i; }
      if (prepend_len(r127).substr(0, 2) != unhex("7f00") || prepend_len(r127).size() != 128) return bad("A.1.2 prepend_len(127 bytes)");
      if (prepend_len(r128).substr(0, 3) != unhex("800100") || prepend_len(r128).size() != 130) return bad("A.1.2 prepend_len(128 bytes)"); }
    if (lv_cat({"1234", "5", "", "678"}) != unhex("043132333401350003363738")) return bad("A.1.4 lv_cat");
    // B.1.1: the generator
    const std::string prs = "Password", ci = unhex("0b415f696e69746961746f720b425f726573706f6e646572"),
                      sid = unhex("7e4b4791d6a8ef019b936c79fb7f2c57");
    if (generator_string("CPace255", prs, ci, sid, 128) != unhex(
        "0843506163653235350850617373776f72646d0000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000180b415f696e69746961746f720b425f726573706f6e646572107e4b4791d6a8ef019b936c79fb7f2c57"))
        return bad("B.1.1 generator_string");
    uint8_t g[32], f[32], h32[32]; calculate_generator(g, prs, ci, sid, f, h32);
    if (!same(h32, "03998087bdb1a2617bbe25ef5a7c18cd4f84f902328701790958755ee4aed1d3")) return bad("B.1.1 the generator string's hash");
    if (!same(f, "03998087bdb1a2617bbe25ef5a7c18cd4f84f902328701790958755ee4aed153")) return bad("B.1.1 the decoded field element");
    if (!same(g, "d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f")) return bad("B.1.1 the generator g (the map)");
    // B.1.2-B.1.4
    const std::string ya = unhex("21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080"),
                      yb = unhex("848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a");
    uint8_t Ya[32], Yb[32], Ka[32], Kb[32];
    scalar_mult(Ya, (const uint8_t *) ya.data(), g); scalar_mult(Yb, (const uint8_t *) yb.data(), g);
    if (!same(Ya, "1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32")) return bad("B.1.2 Ya");
    if (!same(Yb, "248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623")) return bad("B.1.3 Yb");
    if (!scalar_mult_vfy(Ka, (const uint8_t *) ya.data(), Yb) || !scalar_mult_vfy(Kb, (const uint8_t *) yb.data(), Ya)) return bad("B.1.4 K refused");
    if (!same(Ka, "5b067effbdc0b2a0e1d907b21ebb25cfedb96a852179a847c37e43ee71322c6b") || memcmp(Ka, Kb, 32) != 0) return bad("B.1.4 K");
    // B.1.5-B.1.6: the transcripts and ISK
    const std::string sYa((const char *) Ya, 32), sYb((const char *) Yb, 32);
    if (transcript_ir(sYa, "ADa", sYb, "ADb") != unhex("201d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f320341446120248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea3218562303414462"))
        return bad("B.1.5 transcript_ir");
    uint8_t ir[64], oc[64]; isk(ir, sid, Ka, sYa, "ADa", sYb, "ADb", true); isk(oc, sid, Ka, sYa, "ADa", sYb, "ADb", false);
    if (!same(ir, "6e19b875f7a561d6b3ca3dbb9ef42ac55de3e717881018204b8922b4d5e53bb2aa82c300bea7b65d2b671da71922ddf6472301b79bc270adfa8bf413285f2263"))
        return bad("B.1.5 ISK (initiator-responder)");
    if (transcript_oc(sYa, "ADa", sYb, "ADb") != unhex("6f6320248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea3218562303414462201d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f3203414461"))
        return bad("B.1.6 transcript_oc");
    if (!same(oc, "eef745e2f6e7ae2b1a1e53da340e777167a07fe150436648c51fb199c11f3cbabfc683a2b48e1af5881940dc398d375c95e6b4ae9948a45b8770de0656382be4"))
        return bad("B.1.6 ISK (parallel)");
    // B.1.10: low-order points; u0-u5 and u7 abort, u6 and u8-ub give the draft's q
    const std::string s = unhex("af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff");
    static const char * const U[12] = {
        "0000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880", "4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7"};
    static const char * const Q[12] = {
        "", "", "", "", "", "", "d8e2c776bbacd510d09fd9278b7edcd25fc5ae9adfba3b6e040e8d3b71b21806", "",
        "c85c655ebe8be44ba9c0ffde69f2fe10194458d137f09bbff725ce58803cdb38", "db64dafa9b8fdd136914e61461935fe92aa372cb056314e1231bc4ec12417456",
        "e062dcd5376d58297be2618c7498f55baa07d7e03184e8aada20bca28888bf7a", "993c6ad11c4c29da9a56f7691fd0ff8d732e49de6250b6c2e80003ff4629a175"};
    for (int i = 0; i < 12; i++) {
        const std::string u = unhex(U[i]); uint8_t q[32]; const bool ok = scalar_mult_vfy(q, (const uint8_t *) s.data(), (const uint8_t *) u.data());
        if (!*Q[i]) { if (ok) { static char w[48]; snprintf(w, sizeof w, "B.1.10 u%x not refused", i); return bad(w); } }
        else if (!ok || !same(q, Q[i])) { static char w[48]; snprintf(w, sizeof w, "B.1.10 q%x", i); return bad(w); }
    }
    why = "ok"; return true;
}

// ---- mt-pake 2 (round 805): the run of link-pake-spec 5-7, sans-IO. The caller owns the sockets, the clock and the random
// source; every datagram in and out goes through these two objects. PakeH is the home device (it shows the code), PakeN the
// new one (it types it). N is CPace's A and H its B (transcript_ir). Nothing here writes a log: counts and states only (PK-I6).
using Rnd = std::function<void(uint8_t *, size_t)>;
static const size_t PKA_LEN = 134, PKB_LEN = 86, PK_SID = 32;
namespace detail {
inline std::string lbl(const char * label, const uint8_t isk[64]) { return std::string(label) + std::string((const char *) isk, 64); }
inline void kdf32(uint8_t out[32], const char * label, const uint8_t isk[64]) {   // BLAKE2b-256(label | ISK)
    std::string l = lbl(label, isk); crypto_blake2b(out, 32, (const uint8_t *) l.data(), l.size()); crypto_wipe(&l[0], l.size());
}
inline std::string tag16(const char * label, const uint8_t isk[64], const std::string & m) {   // BLAKE2b-128 keyed with kdf32(label)
    uint8_t k[32], t[16]; kdf32(k, label, isk); crypto_blake2b_keyed(t, 16, k, 32, (const uint8_t *) m.data(), m.size()); crypto_wipe(k, 32);
    return std::string((const char *) t, 16);
}
inline std::string seal(const uint8_t k[32], const std::string & m, const Rnd & rnd) {   // nonce (24) | mac (16) | cipher
    std::string o(40 + m.size(), '\0'); rnd((uint8_t *) &o[0], 24);
    crypto_aead_lock((uint8_t *) &o[0] + 40, (uint8_t *) &o[0] + 24, k, (const uint8_t *) o.data(), nullptr, 0, (const uint8_t *) m.data(), m.size());
    return o;
}
inline bool unseal(std::string & m, const uint8_t k[32], const std::string & s) {
    if (s.size() < 40) return false; m.assign(s.size() - 40, '\0');
    return crypto_aead_unlock((uint8_t *) &m[0], (const uint8_t *) s.data() + 24, k, (const uint8_t *) s.data(), nullptr, 0, (const uint8_t *) s.data() + 40, m.size()) == 0;
}
inline bool same(const std::string & a, const std::string & b) {   // constant time for equal sizes
    if (a.size() != b.size()) return false; uint8_t d = 0; for (size_t i = 0; i < a.size(); i++) d |= (uint8_t) (a[i] ^ b[i]); return d == 0;
}
inline std::string hdr(char type) { return std::string("DNPK1") + type; }
}   // namespace detail

// link-pake-spec 3: nine digits, a uniform draw of 10^9 (a 32-bit draw at or above 4*10^9 is drawn again: no modulo bias)
inline std::string draw_code(const Rnd & rnd) {
    for (;;) { uint8_t b[4]; rnd(b, 4); const uint32_t v = b[0] | (uint32_t) b[1] << 8 | (uint32_t) b[2] << 16 | (uint32_t) b[3] << 24;
        if (v >= 4000000000u) continue; char s[16]; snprintf(s, sizeof s, "%09u", (unsigned) (v % 1000000000u)); return s; }
}

struct PakeH {   // the home device: one code, its five tries (link-pake-spec 5-6)
    enum St { SHOWING, CONFIRM, PAIRING, DONE, DEAD };
    St st = SHOWING; std::string why; int tries = 5;
    double life = 300.0;   // mt-pake 3 (link-pake-spec 12): the code's life (section 3: 5 minutes; a friend's code 24 hours, section 9)
    uint64_t n_pkb = 0, n_low = 0, n_limit = 0, n_wrong = 0, n_repeat = 0;
    std::string peer_key, peer_name, peer_system;   // from the proving PKC: shown to the owner (PK-R4), never logged
    PakeH(const std::string & code, const std::string & ci, const std::string & my_key, Rnd rnd, double t)
        : code_(code), ci_(ci), key_(my_key), rnd_(std::move(rnd)), t0_(t) {}
    ~PakeH() { crypto_wipe(&code_[0], code_.size()); for (auto & r : runs_) crypto_wipe(r.second.isk, 64); }
    std::string datagram(double t, const std::string & d) {   // the answer to send back to d's source, or empty
        tick(t);
        if (d.size() < 6 || d.compare(0, 5, "DNPK1") != 0) return std::string();
        const std::string sid = d.size() >= 6 + PK_SID ? d.substr(6, PK_SID) : std::string();
        if (d[5] == 'A' && d.size() == PKA_LEN) return on_pka(t, sid, d.substr(38, 32));
        if (d[5] == 'C' && d.size() >= 6 + PK_SID + 16 + 40) return on_pkc(t, sid, d.substr(38, 16), d.substr(54));
        return std::string();
    }
    void tick(double t) {
        for (auto & r : runs_) if (r.second.open && t - r.second.t_pkb > 10.0) { r.second.open = false; n_wrong++; }   // no PKC in 10 s: the try kept (PK-I2)
        if (st == SHOWING && t - t0_ > life) die("the code's 5 minutes");
        if (st == CONFIRM && t - t0_ > life) { refuse_pkd(); die("the code's end before the owner's word"); }
        if (st == SHOWING && tries <= 0 && open_runs() == 0) die("5 wrong tries");
        if (st == PAIRING && t - t_pkd_ > 60.0) die("no link pairing within 60 s");
    }
    std::string approve(double t, bool yes) {   // the owner's word on CONFIRM: PKD
        if (st != CONFIRM) return std::string();
        if (yes) { pkd_ = mk_pkd(key_, 1); st = PAIRING; t_pkd_ = t; } else { refuse_pkd(); die("not approved"); t_pkd_ = t; }
        return pkd_;
    }
    void paired() { if (st == PAIRING) st = DONE; }   // link-pairing-spec 6's PAIRED
    bool invite(uint8_t S[32]) const {   // S = BLAKE2b-256("DNPK-INVITE1" | ISK) of the proving run
        auto it = runs_.find(won_); if (it == runs_.end() || (st != PAIRING && st != DONE)) return false; detail::kdf32(S, "DNPK-INVITE1", it->second.isk); return true;
    }
    int open_runs() const { int n = 0; for (auto & r : runs_) n += r.second.open; return n; }
    const std::string & won() const { return won_; }   // mt-pake 3: the proving run's sid (empty before CONFIRM)
private:
    struct Run { std::string Ya, Yb, pkb; uint8_t isk[64] = {0}; double t_pkb = 0; bool open = false, low = false; };
    std::string code_, ci_, key_; Rnd rnd_; double t0_, t_last_ = -1e18, t_pkd_ = 0; std::map<std::string, Run> runs_; std::string won_, pkd_;
    void die(const char * w) { st = DEAD; why = w; }
    std::string mk_pkd(const std::string & key32, uint8_t one) {
        auto & r = runs_[won_]; uint8_t kb[32]; detail::kdf32(kb, "DNPK-SEALB1", r.isk);
        std::string p = key32; p += (char) one; std::string o = detail::hdr('D') + won_ + detail::seal(kb, p, rnd_); crypto_wipe(kb, 32); return o;
    }
    void refuse_pkd() { if (!won_.empty() && pkd_.empty()) pkd_ = mk_pkd(std::string(32, '\0'), 0); }
    std::string on_pka(double t, const std::string & sid, const std::string & Ya) {
        auto it = runs_.find(sid);
        if (it != runs_.end()) { if (it->second.open && detail::same(it->second.Ya, Ya)) { n_repeat++; return it->second.pkb; } return std::string(); }   // a repeat: the same PKB, no try
        if (st != SHOWING) return std::string();   // CONFIRM and after: every other run refused (PK-I3); DEAD: nothing
        if (t - t_last_ < 1.0 || open_runs() >= 4 || tries <= 0) { n_limit++; return std::string(); }
        t_last_ = t;
        uint8_t g[32], yb[32], K[32], Yb[32]; calculate_generator(g, code_, ci_, sid); rnd_(yb, 32);
        Run r; r.Ya = Ya;
        if (!scalar_mult_vfy(K, yb, (const uint8_t *) Ya.data())) {   // a low-order Ya: refused, the try counted (section 7, PK12)
            r.low = true; runs_[sid] = r; tries--; n_low++; n_wrong++; crypto_wipe(yb, 32); crypto_wipe(K, 32); tick(t); return std::string();
        }
        scalar_mult(Yb, yb, g); r.Yb.assign((const char *) Yb, 32);
        isk(r.isk, sid, K, Ya, std::string(), r.Yb, std::string(), true);
        r.pkb = detail::hdr('B') + sid + r.Yb + detail::tag16("DNPK-KCB1", r.isk, sid + Ya + r.Yb);
        r.t_pkb = t; r.open = true; tries--; n_pkb++;   // the try taken the moment PKB goes (PK-I2)
        crypto_wipe(yb, 32); crypto_wipe(K, 32); crypto_wipe(g, 32);
        runs_[sid] = r; return r.pkb;
    }
    std::string on_pkc(double t, const std::string & sid, const std::string & tagA, const std::string & sealed) {
        auto it = runs_.find(sid); if (it == runs_.end() || it->second.low) return std::string();
        if (sid == won_ && !pkd_.empty() && t - t_pkd_ <= 60.0) return pkd_;   // PKD lost: the same PKD again (section 7)
        Run & r = it->second; if (!r.open || st != SHOWING) return std::string();
        r.open = false;
        if (!detail::same(tagA, detail::tag16("DNPK-KCA1", r.isk, sid + r.Yb + r.Ya))) { n_wrong++; tick(t); return std::string(); }   // the try stays
        uint8_t ka[32]; detail::kdf32(ka, "DNPK-SEALA1", r.isk); std::string p; const bool ok = detail::unseal(p, ka, sealed); crypto_wipe(ka, 32);
        size_t ln = p.size() > 32 ? (uint8_t) p[32] : 0, ls = p.size() > 33 + ln ? (uint8_t) p[33 + ln] : 0;
        if (!ok || p.size() < 34 || ln > 64 || ls > 32 || p.size() != 34 + ln + ls) { n_wrong++; tick(t); return std::string(); }
        peer_key = p.substr(0, 32); peer_name = p.substr(33, ln); peer_system = p.substr(34 + ln, ls);
        tries++; won_ = sid; st = CONFIRM;   // the try given back; the code spent for any other run (PK-I3)
        for (auto & o : runs_) o.second.open = false;
        return std::string();   // no answer before the owner's word (PK-I4, PK-I5)
    }
};

struct PakeN {   // the new device: one run at a time against one H (link-pake-spec 5-6)
    enum St { LOOKING, RUNNING, CONFIRMED, PAIRING, FAILED };
    St st = LOOKING; std::string why; uint64_t n_dropped = 0;
    double life = 300.0;   // mt-pake 3: how long after its first try N gives up (section 6)
    std::string peer_key;   // H's static link key, from PKD
    PakeN(const std::string & code, const std::string & ci, const std::string & my_key, const std::string & name, const std::string & system, Rnd rnd)
        : code_(code), ci_(ci), key_(my_key), name_(name.substr(0, 64)), sys_(system.substr(0, 32)), rnd_(std::move(rnd)) {}
    ~PakeN() { crypto_wipe(&code_[0], code_.size()); crypto_wipe(ya_, 32); crypto_wipe(isk_, 64); }
    std::string pka(double t, const std::string & sid) {   // a run with an H found (sid = nN | nH): PKA
        if (st == CONFIRMED || st == PAIRING || st == FAILED || sid.size() != PK_SID) return std::string();
        if (t_first_ < 0) t_first_ = t;
        uint8_t g[32], Ya[32]; calculate_generator(g, code_, ci_, sid); rnd_(ya_, 32); scalar_mult(Ya, ya_, g); crypto_wipe(g, 32);
        sid_ = sid; Ya_.assign((const char *) Ya, 32); pka_ = detail::hdr('A') + sid + Ya_ + std::string(64, '\0');
        st = RUNNING; t_sent_ = t; n_sent_ = 1; return pka_;
    }
    std::string datagram(double t, const std::string & d) {   // PKB: PKC or nothing (H dropped); PKD: the end of the PAKE
        if (d.size() < 6 + PK_SID || d.compare(0, 5, "DNPK1") != 0 || d.compare(6, PK_SID, sid_) != 0) return std::string();
        if (d[5] == 'B' && d.size() == PKB_LEN && st == RUNNING) {
            const std::string Yb = d.substr(38, 32); uint8_t K[32];
            if (!scalar_mult_vfy(K, ya_, (const uint8_t *) Yb.data())) { drop(); return std::string(); }   // a low-order Yb: as a wrong tagB
            isk(isk_, sid_, K, Ya_, std::string(), Yb, std::string(), true); crypto_wipe(K, 32);
            if (!detail::same(d.substr(70, 16), detail::tag16("DNPK-KCB1", isk_, sid_ + Ya_ + Yb))) { drop(); return std::string(); }   // a wrong H or a wrong code: nothing more to it (PK-I4)
            uint8_t ka[32]; detail::kdf32(ka, "DNPK-SEALA1", isk_);
            std::string p = key_; p += (char) name_.size(); p += name_; p += (char) sys_.size(); p += sys_;
            pkc_ = detail::hdr('C') + sid_ + detail::tag16("DNPK-KCA1", isk_, sid_ + Yb + Ya_) + detail::seal(ka, p, rnd_); crypto_wipe(ka, 32);
            st = CONFIRMED; t_sent_ = t; return pkc_;
        }
        if (d[5] == 'D' && st == CONFIRMED) {
            uint8_t kb[32]; detail::kdf32(kb, "DNPK-SEALB1", isk_); std::string p; const bool ok = detail::unseal(p, kb, d.substr(6 + PK_SID)); crypto_wipe(kb, 32);
            if (!ok || p.size() != 33) return std::string();
            if (p[32] == 1) { peer_key = p.substr(0, 32); st = PAIRING; } else { st = FAILED; why = "not approved"; }
        }
        return std::string();
    }
    std::string tick(double t) {   // a datagram to send again, or empty
        if ((st == LOOKING || st == RUNNING || st == CONFIRMED) && t_first_ >= 0 && t - t_first_ > life) { why = st == CONFIRMED ? "the code's end" : "not found"; st = FAILED; return std::string(); }
        if (st == RUNNING && t - t_sent_ >= 1.0) { if (n_sent_ >= 3) { drop(); return std::string(); } n_sent_++; t_sent_ = t; return pka_; }   // the same sid, at most 3 times
        if (st == CONFIRMED && t - t_sent_ >= 2.0) { t_sent_ = t; return pkc_; }   // PKD lost: PKC again every 2 s
        return std::string();
    }
    bool invite(uint8_t S[32]) const { if (st != PAIRING) return false; detail::kdf32(S, "DNPK-INVITE1", isk_); return true; }
private:
    std::string code_, ci_, key_, name_, sys_; Rnd rnd_; uint8_t ya_[32] = {0}, isk_[64] = {0};
    std::string sid_, Ya_, pka_, pkc_; double t_first_ = -1, t_sent_ = 0; int n_sent_ = 0;
    void drop() { st = LOOKING; n_dropped++; sid_.clear(); }
};

// PKR: the run at the unit level (link-pake-spec 10's PK3, PK4, PK8, PK10 and PK12, and the right run, a refusal, repeats,
// the limits and the code's end), with a fixed random source. why: the first miss.
inline bool run_selftest(std::string & why) {
    uint64_t ctr = 0; Rnd rnd = [&ctr](uint8_t * o, size_t n) { for (size_t i = 0; i < n; i++) { uint8_t h[1]; std::string s = "pkr-" + std::to_string(ctr++); crypto_blake2b(h, 1, (const uint8_t *) s.data(), s.size()); o[i] = h[0]; } };
    auto bad = [&](const char * w) { why = std::string("PKR WRONG at ") + w; return false; };
    const std::string ci = "DNPK1pair", code = "428913705", kN(32, '\x11'), kH(32, '\x22');
    auto sid = [](char c) { return std::string(32, c); };
    {   // the right run: PKA 134, PKB 86 (smaller), PKC, CONFIRM with the try back, PKD no larger than PKC, the same invite
        PakeH H(code, ci, kH, rnd, 0.0); PakeN N(code, ci, kN, "laptop", "Windows 11", rnd);
        const std::string a = N.pka(0.0, sid('a')); const std::string b = H.datagram(0.1, a);
        if (a.size() != PKA_LEN || b.size() != PKB_LEN || H.tries != 4) return bad("(a) PKA/PKB sizes or the try taken");
        const std::string c = N.datagram(0.2, b); if (N.st != PakeN::CONFIRMED || c.size() < 128) return bad("(a) PKC");
        if (!H.datagram(0.3, c).empty() || H.st != PakeH::CONFIRM || H.tries != 5 || H.peer_key != kN || H.peer_name != "laptop" || H.peer_system != "Windows 11") return bad("(a) CONFIRM");
        PakeN N2(code, ci, std::string(32, '\x33'), "other", "Linux", rnd);   // PK8: a second N with the right code after CONFIRM
        if (!H.datagram(2.0, N2.pka(2.0, sid('b'))).empty()) return bad("(a) PK8: a second run after CONFIRM answered");
        const std::string d = H.approve(3.0, true); if (d.empty() || d.size() > c.size() || H.st != PakeH::PAIRING) return bad("(a) PKD");
        N.datagram(3.1, d); uint8_t s1[32], s2[32];
        if (N.st != PakeN::PAIRING || N.peer_key != kH || !H.invite(s1) || !N.invite(s2) || memcmp(s1, s2, 32) != 0) return bad("(a) PAIRING and the invite S");
        if (H.datagram(4.0, c) != d) return bad("(a) a repeated PKC: the same PKD");
        H.paired(); if (H.st != PakeH::DONE) return bad("(a) DONE");
    }
    {   // a repeated PKA: the same PKB, one try; the same sid with another Ya: nothing
        PakeH H(code, ci, kH, rnd, 0.0); PakeN N(code, ci, kN, "n", "s", rnd); const std::string a = N.pka(0.0, sid('c'));
        const std::string b1 = H.datagram(0.1, a), b2 = H.datagram(0.5, a); if (b1.empty() || b1 != b2 || H.tries != 4 || H.n_repeat != 1) return bad("(b) a repeated PKA");
        std::string a2 = a; a2[40] ^= 1; if (!H.datagram(2.0, a2).empty() || H.tries != 4) return bad("(b) the same sid with another Ya answered");
        if (N.tick(1.0) != a || N.tick(2.0) != a || !N.tick(3.0).empty() || N.st != PakeN::LOOKING) return bad("(b) N's PKA again at 1 s, at most 3 times");
    }
    {   // PK3: a wrong code: N drops H at tagB; H's try kept after 10 s; the 5th wrong run kills the code; nothing after DEAD
        PakeH H(code, ci, kH, rnd, 0.0);
        for (int i = 0; i < 5; i++) { PakeN N("428913704", ci, kN, "n", "s", rnd); const double t = 20.0 * i;
            const std::string b = H.datagram(t, N.pka(t, sid((char) ('d' + i)))); if (b.empty()) return bad("(c) PK3: no PKB to a wrong code");
            if (!N.datagram(t + 0.1, b).empty() || N.st != PakeN::LOOKING || N.n_dropped != 1) return bad("(c) PK3: N did not drop the H of a wrong tagB");
            H.tick(t + 10.05); if (H.tries != 4 - i) return bad("(c) PK3: the wrong try not kept"); H.tick(t + 10.2);
            if (i < 4 && H.st != PakeH::SHOWING) return bad("(c) PK3: dead before the 5th wrong try"); }
        if (H.st != PakeH::DEAD || H.why != "5 wrong tries") return bad("(c) PK3: not DEAD at the 5th wrong try");
        PakeN N(code, ci, kN, "n", "s", rnd); if (!H.datagram(200.0, N.pka(200.0, sid('k'))).empty()) return bad("(c) a PKA answered after DEAD");
    }
    {   // PK4: PKA, then silence after PKB: the try still taken at 9.9 s and kept after 10 s; PK12: a low-order Ya: no answer, a try, its repeat free
        PakeH H(code, ci, kH, rnd, 0.0); PakeN N(code, ci, kN, "n", "s", rnd); H.datagram(0.0, N.pka(0.0, sid('l')));
        H.tick(9.9); if (H.open_runs() != 1 || H.tries != 4) return bad("(d) PK4 at 9.9 s"); H.tick(10.1); if (H.open_runs() != 0 || H.tries != 4 || H.st != PakeH::SHOWING) return bad("(d) PK4 after 10 s");
        std::string lo = detail::hdr('A') + sid('m') + std::string(1, '\x01') + std::string(31, '\0') + std::string(64, '\0');
        if (!H.datagram(12.0, lo).empty() || H.tries != 3 || H.n_low != 1) return bad("(d) PK12: a low-order Ya");
        if (!H.datagram(14.0, lo).empty() || H.tries != 3) return bad("(d) PK12: its repeat took a try");
        std::string c = detail::hdr('C') + sid('l') + std::string(16, '\0') + std::string(60, '\0'); if (!H.datagram(15.0, c).empty() || H.st != PakeH::SHOWING) return bad("(d) a PKC after the run's 10 s");
    }
    {   // limits: 1 a second, 4 open runs, no try left; a forged tagA kept as a wrong try; a refusal: PKD 0, N FAILED, H DEAD
        PakeH H(code, ci, kH, rnd, 0.0); std::vector<std::string> pkas;
        for (int i = 0; i < 6; i++) { PakeN N(code, ci, kN, "n", "s", rnd); pkas.push_back(N.pka(0.0, sid((char) ('n' + i)))); }
        if (H.datagram(0.0, pkas[0]).empty() || !H.datagram(0.5, pkas[1]).empty() || H.n_limit != 1) return bad("(e) 1 a second");
        H.datagram(1.0, pkas[1]); H.datagram(2.0, pkas[2]); H.datagram(3.0, pkas[3]);
        if (H.open_runs() != 4 || !H.datagram(4.0, pkas[4]).empty() || H.tries != 1) return bad("(e) 4 open runs");
        PakeH H2(code, ci, kH, rnd, 0.0); PakeN N(code, ci, kN, "laptop", "Windows 11", rnd); const std::string c = N.datagram(0.1, H2.datagram(0.0, N.pka(0.0, sid('u'))));
        std::string cf = c; cf[40] ^= 1; if (!H2.datagram(0.2, cf).empty() || H2.st != PakeH::SHOWING || H2.tries != 4 || H2.n_wrong != 1) return bad("(e) a forged tagA");
        PakeH H3(code, ci, kH, rnd, 0.0); PakeN N3(code, ci, kN, "laptop", "Windows 11", rnd); const std::string c3 = N3.datagram(0.1, H3.datagram(0.0, N3.pka(0.0, sid('v'))));
        H3.datagram(0.2, c3); const std::string d0 = H3.approve(1.0, false);
        if (d0.size() > c3.size() || H3.st != PakeH::DEAD || H3.why != "not approved") return bad("(e) the refusal at H");
        if (N3.tick(2.5) != c3 || H3.datagram(2.6, c3) != d0) return bad("(e) PKD 0 again on a repeated PKC");
        N3.datagram(2.7, d0); if (N3.st != PakeN::FAILED || N3.why != "not approved" || !N3.peer_key.empty()) return bad("(e) the refusal at N");
    }
    {   // the code's 5 minutes; draw_code: nine digits, a draw at or above 4*10^9 drawn again
        PakeH H(code, ci, kH, rnd, 0.0); H.tick(299.0); if (H.st != PakeH::SHOWING) return bad("(f) dead before 5 minutes"); H.tick(300.5); if (H.st != PakeH::DEAD) return bad("(f) alive after 5 minutes");
        int k = 0; Rnd r2 = [&k](uint8_t * o, size_t n) { for (size_t i = 0; i < n; i++) o[i] = k == 0 ? 0xff : (uint8_t) (i == 0 ? 7 : 0); k++; };
        const std::string s = draw_code(r2); if (s != "000000007" || k != 2) return bad("(f) draw_code");
    }
    {   // (g) mt-pake 3: a life of 8 s at both (a friend's 24 hours and the test switch use the same field); won() the proving sid
        PakeH H(code, ci, kH, rnd, 0.0); H.life = 8.0; H.tick(7.9); if (H.st != PakeH::SHOWING) return bad("(g) H dead before its life of 8 s"); H.tick(8.5); if (H.st != PakeH::DEAD) return bad("(g) H alive after its life of 8 s");
        PakeH H2(code, ci, kH, rnd, 0.0); H2.life = 8.0; PakeN N(code, ci, kN, "n", "s", rnd); N.life = 8.0;
        const std::string a = N.pka(0.0, sid('w')); const std::string c = N.datagram(0.2, H2.datagram(0.1, a)); H2.datagram(0.3, c);
        if (H2.st != PakeH::CONFIRM || H2.won() != sid('w')) return bad("(g) won() is not the proving run's sid");
        N.tick(7.9); if (N.st != PakeN::CONFIRMED) return bad("(g) N gave up before its life"); N.tick(8.5); if (N.st != PakeN::FAILED) return bad("(g) N waits past its life");
        H2.tick(8.5); if (H2.st != PakeH::DEAD) return bad("(g) CONFIRM past the code's life");
    }
    why = "ok"; return true;
}

}   // namespace dnpake
