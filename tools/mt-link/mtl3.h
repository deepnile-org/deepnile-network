// mtl3.h: the link's security core (docs\link-security-spec.md): Noise_IK_25519_ChaChaPoly_BLAKE2b on Monocypher 4.0.3,
// the transport's sealed packets and their replay window. No primitive is written here: X25519, ChaCha20-Poly1305 (IETF)
// and BLAKE2b are Monocypher's; this file is Noise's state machine (revision 34), HMAC and HKDF over BLAKE2b, and the
// bookkeeping. mtl3::selftest() checks the primitives against their RFCs' vectors and the whole handshake and transport
// against the published Noise vector (cacophony, Noise_IK_25519_ChaChaPoly_BLAKE2b).
#pragma once
#if __has_include("../crypto/monocypher/monocypher.h")
#include "../crypto/monocypher/monocypher.h"   // round 308 (plan 08.3): Monocypher in tools\crypto, the three programs' one folder
#else
#include "monocypher/monocypher.h"   // (the Mac's flat package of mt-node: monocypher\ beside mt-node.cpp)
#endif
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace mtl3 {
typedef std::vector<uint8_t> bytes;

inline void hash2(uint8_t out[64], const uint8_t * a, size_t na, const uint8_t * b = nullptr, size_t nb = 0) {
    crypto_blake2b_ctx c; crypto_blake2b_init(&c, 64);
    crypto_blake2b_update(&c, a, na); if (nb) crypto_blake2b_update(&c, b, nb);
    crypto_blake2b_final(&c, out);   // (the inputs are read before the output is written: out may be a or b)
}
// HMAC (RFC 2104) over BLAKE2b, block 128 bytes, as Noise uses it
inline void hmac(uint8_t out[64], const uint8_t * key, size_t nk, const uint8_t * data, size_t nd) {
    uint8_t k[128] = { 0 }, ip[128], op[128], in[64];
    if (nk > 128) hash2(k, key, nk); else memcpy(k, key, nk);
    for (int i = 0; i < 128; i++) { ip[i] = (uint8_t) (k[i] ^ 0x36); op[i] = (uint8_t) (k[i] ^ 0x5c); }
    hash2(in, ip, 128, data, nd); hash2(out, op, 128, in, 64);
    crypto_wipe(k, sizeof k); crypto_wipe(ip, sizeof ip); crypto_wipe(op, sizeof op); crypto_wipe(in, sizeof in);
}
// Noise's HKDF: two outputs of 64 bytes
inline void hkdf2(const uint8_t ck[64], const uint8_t * ikm, size_t n, uint8_t o1[64], uint8_t o2[64]) {
    uint8_t tk[64], b[65]; hmac(tk, ck, 64, ikm, n);
    const uint8_t one = 1; hmac(o1, tk, 64, &one, 1);
    memcpy(b, o1, 64); b[64] = 2; hmac(o2, tk, 64, b, 65);
    crypto_wipe(tk, sizeof tk); crypto_wipe(b, sizeof b);
}
// ChaChaPoly with Noise's nonce: 4 zero bytes, then the 64-bit counter little endian (RFC 8439's layout)
inline void nonce12(uint8_t out[12], uint64_t n) { memset(out, 0, 4); for (int i = 0; i < 8; i++) out[4 + i] = (uint8_t) (n >> (8 * i)); }
// one message each time: a fresh context, so it is plain RFC 8439 (Monocypher's stream form moves its key after a message)
inline void seal(const uint8_t k[32], uint64_t n, const uint8_t * ad, size_t nad, const uint8_t * p, size_t np, uint8_t * out /* np + 16 */) {
    uint8_t nn[12]; nonce12(nn, n); crypto_aead_ctx c; crypto_aead_init_ietf(&c, k, nn);
    crypto_aead_write(&c, out, out + np, ad, nad, p, np); crypto_wipe(&c, sizeof c);
}
inline bool open(const uint8_t k[32], uint64_t n, const uint8_t * ad, size_t nad, const uint8_t * c, size_t nc, uint8_t * out /* nc - 16 */) {
    if (nc < 16) return false;
    uint8_t nn[12]; nonce12(nn, n); crypto_aead_ctx x; crypto_aead_init_ietf(&x, k, nn);
    const int r = crypto_aead_read(&x, out, c + nc - 16, ad, nad, c, nc - 16); crypto_wipe(&x, sizeof x);
    return r == 0;
}

struct Cipher {   // Noise's CipherState
    uint8_t k[32]; bool has = false; uint64_t n = 0;
    void init(const uint8_t key[32]) { memcpy(k, key, 32); has = true; n = 0; }
    bytes enc(const uint8_t * ad, size_t nad, const uint8_t * p, size_t np) {
        if (!has) return bytes(p, p + np);
        bytes o(np + 16); seal(k, n++, ad, nad, p, np, o.data()); return o;
    }
    bool dec(const uint8_t * ad, size_t nad, const uint8_t * c, size_t nc, bytes & out) {
        if (!has) { out.assign(c, c + nc); return true; }
        if (nc < 16) return false;
        out.resize(nc - 16); if (!open(k, n, ad, nad, c, nc, out.data())) { out.clear(); return false; }
        n++; return true;
    }
    void wipe() { crypto_wipe(k, sizeof k); has = false; n = 0; }
};

// Noise IK: <- s ... -> e, es, s, ss / <- e, ee, se. The initiator knows the responder's static public key.
struct Handshake {
    uint8_t ck[64], h[64]; Cipher cs;
    uint8_t s_sk[32], s_pk[32], e_sk[32], e_pk[32], rs[32], re[32];
    bool initiator = false;
    void mix_hash(const uint8_t * d, size_t n) { hash2(h, h, 64, d, n); }
    void mix_key(const uint8_t * ikm, size_t n) { uint8_t o1[64], o2[64]; hkdf2(ck, ikm, n, o1, o2); memcpy(ck, o1, 64); cs.init(o2); crypto_wipe(o1, 64); crypto_wipe(o2, 64); }
    void dh(const uint8_t sk[32], const uint8_t pk[32]) { uint8_t d[32]; crypto_x25519(d, sk, pk); mix_key(d, 32); crypto_wipe(d, 32); }
    bytes enc_hash(const uint8_t * p, size_t n) { bytes c = cs.enc(h, 64, p, n); mix_hash(c.data(), c.size()); return c; }
    bool dec_hash(const uint8_t * c, size_t n, bytes & p) { if (!cs.dec(h, 64, c, n, p)) return false; mix_hash(c, n); return true; }
    // static secret key; the responder's static public key (the initiator's knowledge; the responder passes nullptr)
    void init(bool ini, const uint8_t * prologue, size_t np, const uint8_t ssk[32], const uint8_t * rs_pk) {
        static const char name[] = "Noise_IK_25519_ChaChaPoly_BLAKE2b";
        memset(h, 0, 64); memcpy(h, name, sizeof name - 1); memcpy(ck, h, 64); cs = Cipher();
        mix_hash(prologue, np);
        initiator = ini; memcpy(s_sk, ssk, 32); crypto_x25519_public_key(s_pk, s_sk);
        if (ini) { memcpy(rs, rs_pk, 32); mix_hash(rs, 32); } else mix_hash(s_pk, 32);   // the pre-message "<- s"
    }
    void ephemeral(const uint8_t esk[32]) { memcpy(e_sk, esk, 32); crypto_x25519_public_key(e_pk, e_sk); }
    bytes write1(const uint8_t * payload, size_t n) {   // -> e, es, s, ss
        bytes m(e_pk, e_pk + 32); mix_hash(e_pk, 32); dh(e_sk, rs);
        bytes c = enc_hash(s_pk, 32); m.insert(m.end(), c.begin(), c.end()); dh(s_sk, rs);
        c = enc_hash(payload, n); m.insert(m.end(), c.begin(), c.end()); return m;
    }
    bool read1(const uint8_t * m, size_t n, bytes & payload) {
        if (n < 32 + 48 + 16) return false;
        memcpy(re, m, 32); mix_hash(re, 32); dh(s_sk, re);
        bytes r; if (!dec_hash(m + 32, 48, r)) return false; memcpy(rs, r.data(), 32);
        dh(s_sk, rs);
        return dec_hash(m + 80, n - 80, payload);
    }
    bytes write2(const uint8_t * payload, size_t n) {   // <- e, ee, se
        bytes m(e_pk, e_pk + 32); mix_hash(e_pk, 32); dh(e_sk, re); dh(e_sk, rs);
        bytes c = enc_hash(payload, n); m.insert(m.end(), c.begin(), c.end()); return m;
    }
    bool read2(const uint8_t * m, size_t n, bytes & payload) {
        if (n < 32 + 16) return false;
        memcpy(re, m, 32); mix_hash(re, 32); dh(e_sk, re); dh(s_sk, re);
        return dec_hash(m + 32, n - 32, payload);
    }
    // the two transport keys: the initiator sends with k1 and receives with k2; the responder the other way round
    void split(uint8_t send[32], uint8_t recv[32]) {
        uint8_t o1[64], o2[64]; hkdf2(ck, nullptr, 0, o1, o2);
        if (initiator) { memcpy(send, o1, 32); memcpy(recv, o2, 32); } else { memcpy(send, o2, 32); memcpy(recv, o1, 32); }
        crypto_wipe(o1, 64); crypto_wipe(o2, 64);
    }
    void wipe() { crypto_wipe(ck, 64); crypto_wipe(s_sk, 32); crypto_wipe(e_sk, 32); cs.wipe(); }
};

// The replay window (RFC 6479's idea): the greatest counter accepted and the 2047 below it
struct Window {
    uint64_t top = 0; bool any = false; uint64_t bits[32] = { 0 };   // bit d: counter top - d seen
    bool fresh(uint64_t c) const {
        if (!any || c > top) return true;
        const uint64_t d = top - c; if (d >= 2048) return false;
        return !((bits[d / 64] >> (d % 64)) & 1);
    }
    void mark(uint64_t c) {   // only after the packet's seal opened
        if (!any) { any = true; top = c; memset(bits, 0, sizeof bits); bits[0] = 1; return; }
        if (c > top) {
            const uint64_t sh = c - top; top = c;
            if (sh >= 2048) memset(bits, 0, sizeof bits);
            else {
                const unsigned ws = (unsigned) (sh / 64), bs = (unsigned) (sh % 64);
                for (int i = 31; i >= 0; i--) {
                    uint64_t v = 0;
                    if (i >= (int) ws) v = bits[i - ws] << bs;
                    if (bs && i >= (int) ws + 1) v |= bits[i - ws - 1] >> (64 - bs);
                    bits[i] = v;
                }
            }
            bits[0] |= 1; return;
        }
        const uint64_t d = top - c; if (d < 2048) bits[d / 64] |= 1ull << (d % 64);
    }
};

inline bytes unhex(const char * s) { bytes o; for (size_t i = 0; s[i] && s[i + 1]; i += 2) { unsigned v; sscanf(s + i, "%2x", &v); o.push_back((uint8_t) v); } return o; }
inline bool same(const uint8_t * a, const bytes & b, size_t n) { return b.size() == n && memcmp(a, b.data(), n) == 0; }
inline bool same(const bytes & a, const bytes & b) { return a == b; }

// The checks (docs\link-security-spec.md section 8); "why" names the first that failed
inline bool selftest(std::string & why) {
    uint8_t o[64];
    {   // RFC 7748 section 5.2, the first vector
        bytes k = unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), u = unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        crypto_x25519(o, k.data(), u.data());
        if (!same(o, unhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"), 32)) { why = "X25519 (RFC 7748 5.2)"; return false; }
    }
    {   // RFC 7748 section 6.1
        bytes a = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"), b = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        bytes ap = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"), bp = unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        bytes K = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        crypto_x25519_public_key(o, a.data()); if (!same(o, ap, 32)) { why = "X25519 public key (RFC 7748 6.1)"; return false; }
        crypto_x25519_public_key(o, b.data()); if (!same(o, bp, 32)) { why = "X25519 public key (RFC 7748 6.1)"; return false; }
        crypto_x25519(o, a.data(), bp.data()); if (!same(o, K, 32)) { why = "X25519 shared (RFC 7748 6.1)"; return false; }
        crypto_x25519(o, b.data(), ap.data()); if (!same(o, K, 32)) { why = "X25519 shared (RFC 7748 6.1)"; return false; }
    }
    {   // RFC 8439 section 2.8.2
        const char * pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        bytes key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"), nonce = unhex("070000004041424344454647"), ad = unhex("50515253c0c1c2c3c4c5c6c7");
        bytes ct = unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116");
        bytes tag = unhex("1ae10b594f09e26a7e902ecbd0600691");
        const size_t n = strlen(pt); bytes c(n), mac(16);
        crypto_aead_ctx x; crypto_aead_init_ietf(&x, key.data(), nonce.data()); crypto_aead_write(&x, c.data(), mac.data(), ad.data(), ad.size(), (const uint8_t *) pt, n);
        if (c != ct || mac != tag) { why = "ChaCha20-Poly1305 (RFC 8439 2.8.2)"; return false; }
        bytes p(n); crypto_aead_init_ietf(&x, key.data(), nonce.data());
        if (crypto_aead_read(&x, p.data(), mac.data(), ad.data(), ad.size(), c.data(), n) != 0 || memcmp(p.data(), pt, n) != 0) { why = "ChaCha20-Poly1305 open (RFC 8439)"; return false; }
        c[5] ^= 1; crypto_aead_init_ietf(&x, key.data(), nonce.data());
        if (crypto_aead_read(&x, p.data(), mac.data(), ad.data(), ad.size(), c.data(), n) == 0) { why = "ChaCha20-Poly1305 took a changed byte"; return false; }
    }
    {   // RFC 7693 appendix A: BLAKE2b-512("abc")
        hash2(o, (const uint8_t *) "abc", 3);
        if (!same(o, unhex("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"), 64)) { why = "BLAKE2b (RFC 7693)"; return false; }
    }
    {   // the published Noise vector (cacophony): Noise_IK_25519_ChaChaPoly_BLAKE2b, prologue "John Galt"
        bytes pro = unhex("4a6f686e2047616c74");
        bytes is = unhex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"), ie = unhex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
        bytes rs_pk = unhex("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62");
        bytes rsk = unhex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"), re = unhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");
        const char * P[6] = { "4c756477696720766f6e204d69736573", "4d757272617920526f746862617264", "462e20412e20486179656b", "4361726c204d656e676572", "4a65616e2d426170746973746520536179", "457567656e2042f6686d20766f6e2042617765726b" };
        const char * C[6] = {
            "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944ba83a447b38c83e327ad936929812f624884847b7831e95e197b2f797088efdd2f88f1db7e1fb0e99c64419097af91cee64e470f4b6fcd9298ce0b56fe20f86e13bf70439c538e3602a7127af71a29cc",
            "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088439f069b267a06b3de3ecb1043bcb098e9af91d9c64748d998c7b47890871571",
            "cd54383060e7a28434cca27fb1cc524cfbabeb18181589df219d07", "a856d3bf0246bfc476c655009cd1ed677b8dcc5b349ae8ef2a05f2",
            "49063084b2c51f098337cb8a13739ac848f907e67cfb2cc8a8b60586467aa02fc7", "8b9709d23b47e4639df7678d7a21741eba4ef1e9c60383001c7435549c20f9d56f30e935d3" };
        Handshake I, R; I.init(true, pro.data(), pro.size(), is.data(), rs_pk.data()); I.ephemeral(ie.data());
        R.init(false, pro.data(), pro.size(), rsk.data(), nullptr); R.ephemeral(re.data());
        bytes p0 = unhex(P[0]), m0 = I.write1(p0.data(), p0.size());
        if (m0 != unhex(C[0])) { why = "Noise IK message 1 (cacophony)"; return false; }
        bytes got; if (!R.read1(m0.data(), m0.size(), got) || got != p0) { why = "Noise IK message 1 read"; return false; }
        bytes p1 = unhex(P[1]), m1 = R.write2(p1.data(), p1.size());
        if (m1 != unhex(C[1])) { why = "Noise IK message 2 (cacophony)"; return false; }
        if (!I.read2(m1.data(), m1.size(), got) || got != p1) { why = "Noise IK message 2 read"; return false; }
        if (memcmp(I.h, R.h, 64) != 0 || !same(I.h, unhex("1c8fa891cb414fedba6daa7c6f4ae0a6d98e5f9768cc9cecd27e805614943ee9c8a1b27fbfb76dc197255c8aa69f6b4285c423840b8bedf45e652ca64f797d81"), 64)) { why = "Noise IK handshake hash"; return false; }
        uint8_t is_send[32], is_recv[32], rs_send[32], rs_recv[32]; I.split(is_send, is_recv); R.split(rs_send, rs_recv);
        if (memcmp(is_send, rs_recv, 32) || memcmp(is_recv, rs_send, 32)) { why = "Noise IK split"; return false; }
        for (int i = 2; i < 6; i++) {   // the transport: initiator, responder, initiator, responder; counters 0, 0, 1, 1
            const bool from_i = i % 2 == 0; const uint64_t n = (uint64_t) ((i - 2) / 2);
            bytes p = unhex(P[i]), c(p.size() + 16); seal(from_i ? is_send : rs_send, n, nullptr, 0, p.data(), p.size(), c.data());
            if (c != unhex(C[i])) { why = "Noise transport message " + std::to_string(i + 1) + " (cacophony)"; return false; }
            bytes back(p.size()); if (!open(from_i ? rs_recv : is_recv, n, nullptr, 0, c.data(), c.size(), back.data()) || back != p) { why = "Noise transport open"; return false; }
            c[0] ^= 0x80; if (open(from_i ? rs_recv : is_recv, n, nullptr, 0, c.data(), c.size(), back.data())) { why = "the transport took a changed byte"; return false; }
        }
        // a wrong static key: the responder's first read fails
        bytes wrong = unhex("0000000000000000000000000000000000000000000000000000000000000001");
        Handshake W; W.init(false, pro.data(), pro.size(), wrong.data(), nullptr); W.ephemeral(re.data());
        if (W.read1(m0.data(), m0.size(), got)) { why = "Noise IK took a message for another key"; return false; }
    }
    {   // the replay window
        Window w; const uint64_t seq[] = { 5, 3, 9, 3, 5, 4000, 1953, 1952, 4000, 2500 };
        const bool want[] = { true, true, true, false, false, true, true, false, false, true };
        for (int i = 0; i < 10; i++) {
            const bool f = w.fresh(seq[i]); if (f != want[i]) { why = "replay window at " + std::to_string(seq[i]); return false; }
            if (f) w.mark(seq[i]);
        }
    }
    return true;
}
}   // namespace mtl3
