// mt-draw.h: the hidden exams' draw of a served conversation, its pure parts (HS-O3's piece HS3.1a; docs\block-layer-spec.md 8n,
// docs\plans\hs-o3-design.md 2.4-2.8; round 612). One copy for head-serve, `mt-block draw-verify` and tools\mt-block\test\draw_check.cpp;
// tools\mt-block\suite\draw_verify.py is the second implementation it is compared with byte for byte (DRW-I1).
//
// Here: MT_BLOCK_EXAM_SHARE's grammar, e(N), T_p exactly, the cell (B, U); the beacon file and its chains (drand quicknet, verified only
// with blst: HS3.7; the test chain `dnile-test-blake2b-48`, a named shortcut of the tests); round_at, gridceil and ROUND_MAX; c; T_ENDC,
// T_WIT and T_WACK's bytes, signatures and checks; a T_WIT's status (classify); the round rule; d of forms D and W, the result and the
// thirds; EXDRAW (DNXD6 and DNXO3), the open draw (DNXU4), the pending decoy (DNXP1), WREC (DNWR3, kinds 1 and 2); the files' life;
// draw-verify with the ledger's check (U1-U7) and the label. Nothing here sends, reads a node or a clock (but `now` given by callers).
// Integers little-endian unless said; drand's round inside its own message big-endian.
#pragma once
#include "mt-id.h"
#ifdef MT_DRAW_BLST   // round 680 (8n.2; HS3.7): drand quicknet's rounds verified with blst (tools\mt-block\blst: its C with its Windows assembly by ml64 under MSVC, its portable C under gcc and clang; round 683)
#include "blst/bindings/blst.h"
#endif
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace mtdraw {

static const uint64_t ROUND_MAX = 1ull << 40;       // 8n: no round field above it (DRW-I5)
static const uint32_t WIT_WAIT_MS = 5000;           // 2.6: WIT_WAIT
static const char * const QUICKNET_SCHEME = "bls-unchained-g1-rfc9380";
static const char * const QUICKNET_DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";
static const char * const TEST_SCHEME = "dnile-test-blake2b-48";   // 8n: the test chain, a named shortcut of the tests before HS3.7

// ---- bytes
inline void put(std::string & s, uint64_t v, int n) { for (int i = 0; i < n; i++) s.push_back((char) (v >> (8 * i))); }
inline std::string le(uint64_t v, int n) { std::string s; put(s, v, n); return s; }
inline uint64_t get(const std::string & s, size_t o, int n) { uint64_t v = 0; for (int i = n - 1; i >= 0; i--) v = v << 8 | (uint8_t) s[o + i]; return v; }
inline bool all_zero(const std::string & s) { for (char c : s) if (c) return false; return true; }
inline std::string zeros(size_t n) { return std::string(n, '\0'); }
inline std::string hex(const std::string & s) { return mtid::hex((const uint8_t *) s.data(), s.size()); }
struct Rd {   // a reader that never reads past its end (ok false then)
    const std::string & s; size_t o = 0; bool ok = true;
    explicit Rd(const std::string & x) : s(x) {}
    std::string take(size_t n) { if (!ok || s.size() - o < n) { ok = false; return std::string(n, '\0'); } std::string r = s.substr(o, n); o += n; return r; }
    uint64_t u(int n) { if (!ok || s.size() - o < (size_t) n) { ok = false; return 0; } uint64_t v = get(s, o, n); o += n; return v; }
    bool end() const { return ok && o == s.size(); }
};

// ---- SHA-256 (FIPS 180-4): a second copy beside mt-block.cpp's (named in 8n: both move to tools\crypto with plan 08's cleanup)
inline std::string sha256(const std::string & m) {
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
    uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    std::string d = m; const uint64_t bits = (uint64_t) m.size() * 8; d.push_back((char) 0x80);
    while (d.size() % 64 != 56) d.push_back('\0');
    for (int i = 7; i >= 0; i--) d.push_back((char) (bits >> (8 * i)));
    auto ror = [](uint32_t x, int r) { return (x >> r) | (x << (32 - r)); };
    for (size_t o = 0; o < d.size(); o += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) w[i] = (uint32_t) (uint8_t) d[o + 4 * i] << 24 | (uint32_t) (uint8_t) d[o + 4 * i + 1] << 16 | (uint32_t) (uint8_t) d[o + 4 * i + 2] << 8 | (uint8_t) d[o + 4 * i + 3];
        for (int i = 16; i < 64; i++) { const uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3), s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10); w[i] = w[i - 16] + s0 + w[i - 7] + s1; }
        uint32_t a = h[0], b = h[1], c = h[2], dd = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            const uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25), ch = (e & f) ^ (~e & g), t1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22), mj = (a & b) ^ (a & c) ^ (b & c), t2 = S0 + mj;
            hh = g; g = f; f = e; e = dd + t1; dd = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += dd; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::string out(32, '\0'); for (int i = 0; i < 8; i++) for (int j = 0; j < 4; j++) out[4 * i + j] = (char) (h[i] >> (24 - 8 * j));
    return out;
}
inline std::string b2b(size_t n, const std::string & m) { std::string o(n, '\0'); crypto_blake2b((uint8_t *) &o[0], n, (const uint8_t *) m.data(), m.size()); return o; }
inline std::string b2b_keyed(size_t n, const std::string & key, const std::string & m) {
    std::string o(n, '\0'); crypto_blake2b_keyed((uint8_t *) &o[0], n, (const uint8_t *) key.data(), key.size(), (const uint8_t *) m.data(), m.size()); return o;
}
inline bool sig_ok(const std::string & sig, const std::string & key, const std::string & text) {
    return sig.size() == 64 && key.size() == 32 && mtid::ed25519_verify((const uint8_t *) sig.data(), (const uint8_t *) key.data(), text);
}
inline std::string sign(const mtid::DevKey & k, const std::string & text) { uint8_t s[64]; mtid::ed25519_sign(s, k.sk, k.pk, text); return std::string((const char *) s, 64); }
inline std::string key_of(const mtid::DevKey & k) { return std::string((const char *) k.pk, 32); }

// ---- rounds (2.5; 8n)
inline uint64_t round_at_ms(int64_t t_ms, uint64_t genesis, uint32_t period) {   // 0 before genesis
    const int64_t g = (int64_t) genesis * 1000; if (period == 0 || t_ms < g) return 0; return (uint64_t) (t_ms - g) / ((uint64_t) period * 1000) + 1;
}
inline uint64_t round_time(uint64_t n, uint64_t genesis, uint32_t period) { return n == 0 ? genesis : genesis + (n - 1) * (uint64_t) period; }
inline uint64_t gridceil(uint64_t x, uint32_t G) { return G == 0 ? x : (x + G - 1) / G * G; }

// ---- MT_BLOCK_EXAM_SHARE (8n's grammar), e(N), T_p, the cell
struct Share { bool on = false; uint32_t e_max = 0, e_min = 0, n_small = 0, n_big = 0; std::vector<uint32_t> cal; };
inline bool digits(const std::string & t, uint64_t & v, uint64_t mx) {
    if (t.empty() || t.size() > 10) return false; v = 0; for (char c : t) { if (c < '0' || c > '9') return false; v = v * 10 + (uint64_t) (c - '0'); } return v <= mx;
}
inline std::vector<std::string> split(const std::string & s, char sep) { std::vector<std::string> o; size_t a = 0; for (;;) { size_t b = s.find(sep, a); o.push_back(s.substr(a, b == std::string::npos ? std::string::npos : b - a)); if (b == std::string::npos) return o; a = b + 1; } }
// true: the value holds (on false: no exams, `why` said once by the caller); "0", "" and E_MAX 0 hold with on = false
inline bool parse_share(const std::string & v, Share & out, std::string & why) {
    out = Share(); why.clear();
    if (v.empty() || v == "0") return true;
    const std::vector<std::string> f = split(v, ':');
    if (f.size() != 5) { why = "not E_MAX:E_MIN:N_SMALL:N_BIG:CAL"; return false; }
    uint64_t a[4];
    for (int i = 0; i < 4; i++) if (!digits(f[i], a[i], 4294967295ull)) { why = "field " + std::to_string(i + 1) + " is not a number"; return false; }
    if (a[0] > 999) { why = "E_MAX above 999"; return false; }
    if (a[1] > a[0]) { why = "E_MIN above E_MAX"; return false; }
    if (a[2] >= a[3]) { why = "N_SMALL not below N_BIG"; return false; }
    const std::vector<std::string> c = split(f[4], ',');
    if (c.size() != 1 && c.size() != 40) { why = "CAL is neither one value nor 40"; return false; }
    for (auto & x : c) { uint64_t y; if (!digits(x, y, 4000) || y < 1000) { why = "a CAL outside 1000-4000"; return false; } out.cal.push_back((uint32_t) y); }
    out.e_max = (uint32_t) a[0]; out.e_min = (uint32_t) a[1]; out.n_small = (uint32_t) a[2]; out.n_big = (uint32_t) a[3]; out.on = out.e_max > 0;
    return true;
}
inline uint32_t e_of(const Share & s, uint64_t N) {
    uint64_t f = 0;
    if (N < s.n_big) { f = (uint64_t) (s.n_big - N) * 1000 / (s.n_big - s.n_small); if (f > 1000) f = 1000; }
    return s.e_min + (uint32_t) ((uint64_t) (s.e_max - s.e_min) * f / 1000);
}
// min(2^64 - 1, floor(e x CAL x 2^64 / ((1000 - e) x 1000))) exactly (DRW-I2); 0 for e 0 and outside e's domain (1000 and above)
inline uint64_t t_p(uint32_t e, uint32_t cal) {
    if (e == 0 || cal == 0 || e >= 1000) return 0;
    const uint64_t X = (uint64_t) e * cal, Y = (uint64_t) (1000 - e) * 1000;
    if (X >= Y) return UINT64_MAX;
    uint64_t r = X, q = 0;
    for (int i = 0; i < 2; i++) { r <<= 32; q = (q << 32) | (r / Y); r %= Y; }   // X < Y < 2^20: each r below 2^52
    return q;
}
inline int u_class(long long kbit) { if (kbit < 0) return 3; if (kbit < 3000) return 1; if (kbit < 7000) return 2; if (kbit < 15000) return 3; if (kbit < 35000) return 4; return 5; }
inline int cell_b(int blocks) { return blocks < 1 ? 1 : blocks > 8 ? 8 : blocks; }
inline uint32_t cal_of(const Share & s, int B, int U) { if (s.cal.empty()) return 0; if (s.cal.size() == 1) return s.cal[0]; return s.cal[(size_t) (B - 1) * 5 + (size_t) (U - 1)]; }
inline bool decoy_of(const std::string & d, uint64_t tp) { return get(d, 0, 8) < tp; }
inline bool third_of(const std::string & d, uint32_t b) { return (uint8_t) b2b(32, "DNILE-EXTHIRD1" + d + le(b, 4))[0] < 64; }

// ---- the beacon file (8n): a strict small JSON reader for its one shape
struct J { int t = 0; std::string s; uint64_t n = 0; bool neg = false, frac = false; std::vector<J> a; std::vector<std::pair<std::string, J>> o; };   // t: 0 null 1 bool 2 num 3 str 4 arr 5 obj
struct JP {
    const std::string & s; size_t i = 0; std::string why;
    explicit JP(const std::string & x) : s(x) {}
    void ws() { while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++; }
    bool fail(const char * w) { if (why.empty()) why = w; return false; }
    bool str(std::string & out) {
        if (i >= s.size() || s[i] != '"') return fail("a string expected"); i++;
        while (i < s.size() && s[i] != '"') {
            unsigned char c = (unsigned char) s[i++];
            if (c < 0x20) return fail("a control character in a string");
            if (c != '\\') { out.push_back((char) c); continue; }
            if (i >= s.size()) return fail("a string cut");
            const char e = s[i++];
            if (e == '"' || e == '\\' || e == '/') out.push_back(e); else if (e == 'b') out.push_back('\b'); else if (e == 'f') out.push_back('\f');
            else if (e == 'n') out.push_back('\n'); else if (e == 'r') out.push_back('\r'); else if (e == 't') out.push_back('\t');
            else if (e == 'u') {
                auto h4 = [&](uint32_t & v) { if (s.size() - i < 4) return false; v = 0; for (int k = 0; k < 4; k++) { const char x = s[i++]; v <<= 4; if (x >= '0' && x <= '9') v |= (uint32_t) (x - '0'); else if (x >= 'a' && x <= 'f') v |= (uint32_t) (x - 'a' + 10); else if (x >= 'A' && x <= 'F') v |= (uint32_t) (x - 'A' + 10); else return false; } return true; };
                uint32_t cp; if (!h4(cp)) return fail("a bad \\u escape");
                if (cp >= 0xD800 && cp <= 0xDBFF) { uint32_t lo; if (s.size() - i < 6 || s[i] != '\\' || s[i + 1] != 'u') return fail("a lone surrogate"); i += 2; if (!h4(lo) || lo < 0xDC00 || lo > 0xDFFF) return fail("a lone surrogate"); cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); }
                else if (cp >= 0xDC00 && cp <= 0xDFFF) return fail("a lone surrogate");
                if (cp < 0x80) out.push_back((char) cp); else if (cp < 0x800) { out.push_back((char) (0xC0 | (cp >> 6))); out.push_back((char) (0x80 | (cp & 63))); }
                else if (cp < 0x10000) { out.push_back((char) (0xE0 | (cp >> 12))); out.push_back((char) (0x80 | ((cp >> 6) & 63))); out.push_back((char) (0x80 | (cp & 63))); }
                else { out.push_back((char) (0xF0 | (cp >> 18))); out.push_back((char) (0x80 | ((cp >> 12) & 63))); out.push_back((char) (0x80 | ((cp >> 6) & 63))); out.push_back((char) (0x80 | (cp & 63))); }
            } else return fail("a bad escape");
        }
        if (i >= s.size()) return fail("a string cut"); i++; return true;
    }
    bool val(J & v, int depth) {
        if (depth > 4) return fail("nested deeper than 4");
        ws(); if (i >= s.size()) return fail("a value expected");
        const char c = s[i];
        if (c == '{') {
            v.t = 5; i++; ws(); if (i < s.size() && s[i] == '}') { i++; return true; }
            for (;;) {
                ws(); std::string k; if (!str(k)) return false;
                for (auto & p : v.o) if (p.first == k) return fail("a duplicate key");
                ws(); if (i >= s.size() || s[i] != ':') return fail("':' expected"); i++;
                J x; if (!val(x, depth + 1)) return false; v.o.emplace_back(k, x);
                ws(); if (i < s.size() && s[i] == ',') { i++; continue; } if (i < s.size() && s[i] == '}') { i++; return true; } return fail("',' or '}' expected");
            }
        }
        if (c == '[') {
            v.t = 4; i++; ws(); if (i < s.size() && s[i] == ']') { i++; return true; }
            for (;;) { J x; if (!val(x, depth + 1)) return false; v.a.push_back(x); ws(); if (i < s.size() && s[i] == ',') { i++; continue; } if (i < s.size() && s[i] == ']') { i++; return true; } return fail("',' or ']' expected"); }
        }
        if (c == '"') { v.t = 3; return str(v.s); }
        if (s.compare(i, 4, "true") == 0) { v.t = 1; v.n = 1; i += 4; return true; }
        if (s.compare(i, 5, "false") == 0) { v.t = 1; i += 5; return true; }
        if (s.compare(i, 4, "null") == 0) { v.t = 0; i += 4; return true; }
        if (c == '-' || (c >= '0' && c <= '9')) {
            v.t = 2; if (c == '-') { v.neg = true; i++; }
            if (i >= s.size() || s[i] < '0' || s[i] > '9') return fail("a bad number");
            if (s[i] == '0' && i + 1 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '9') return fail("a number with a leading zero");
            int nd = 0; while (i < s.size() && s[i] >= '0' && s[i] <= '9') { if (++nd > 19) return fail("a number too long"); v.n = v.n * 10 + (uint64_t) (s[i] - '0'); i++; }
            if (i < s.size() && (s[i] == '.' || s[i] == 'e' || s[i] == 'E')) { v.frac = true; while (i < s.size() && (s[i] == '.' || s[i] == 'e' || s[i] == 'E' || s[i] == '+' || s[i] == '-' || (s[i] >= '0' && s[i] <= '9'))) i++; }
            return true;
        }
        return fail("a value expected");
    }
};
inline const J * jget(const J & o, const char * k) { if (o.t != 5) return nullptr; for (auto & p : o.o) if (p.first == k) return &p.second; return nullptr; }
inline bool jint(const J & o, const char * k, uint64_t lo, uint64_t hi, uint64_t & v, std::string & why) {
    const J * x = jget(o, k); if (!x || x->t != 2 || x->neg || x->frac || x->n < lo || x->n > hi) { why = std::string("\"") + k + "\" missing or out of range"; return false; } v = x->n; return true;
}
inline bool jstr(const J & o, const char * k, std::string & v, std::string & why) { const J * x = jget(o, k); if (!x || x->t != 3) { why = std::string("\"") + k + "\" missing"; return false; } v = x->s; return true; }
inline bool unhexs(const std::string & h, size_t n, std::string & out) { out.assign(n, '\0'); return mtid::unhex(h, (uint8_t *) &out[0], n); }

struct Chain { std::string name, hash, key, scheme, dst; uint32_t period = 0; uint64_t genesis = 0, from_t = 0, until_t = 0; bool test = false; };
struct Params { uint32_t G = 10, K = 30, V = 100, live = 100, window_s = 7200, stall_s = 600; };
struct Beacon { bool ok = false; std::string why; std::vector<Chain> chains; Params P; };
inline Beacon parse_beacon(const std::string & text) {
    Beacon b; if (text.size() > 65536) { b.why = "over 64 KB"; return b; }
    JP p(text); J root; if (!p.val(root, 1)) { b.why = p.why; return b; } p.ws(); if (p.i != text.size()) { b.why = "bytes after the object"; return b; }
    if (root.t != 5) { b.why = "not an object"; return b; }
    uint64_t v; std::string w;
    if (!jint(root, "v", 2, 2, v, w)) { b.why = "\"v\" is not 2"; return b; }
    const J * ch = jget(root, "chains"); if (!ch || ch->t != 4 || ch->a.empty() || ch->a.size() > 4) { b.why = "\"chains\" not 1-4 objects"; return b; }
    const J * rl = jget(root, "relays"); if (!rl || rl->t != 4) { b.why = "\"relays\" missing"; return b; }
    for (auto & x : rl->a) if (x.t != 3) { b.why = "a relay that is not a string"; return b; }
    uint64_t k, g, vw, st, wn;
    if (!jint(root, "k", 1, 1000, k, b.why) || !jint(root, "grid", 1, 100, g, b.why) || !jint(root, "v_wide", 1, 1000, vw, b.why)
        || !jint(root, "stall_s", 60, 86400, st, b.why) || !jint(root, "window_s", 600, 86400, wn, b.why)) return b;
    for (auto & c : ch->a) {
        Chain C; std::string hh, kk; uint64_t per, gen, ft, ut;
        if (c.t != 5 || !jstr(c, "name", C.name, b.why) || !jstr(c, "hash", hh, b.why) || !jstr(c, "key", kk, b.why) || !jstr(c, "scheme", C.scheme, b.why) || !jstr(c, "dst", C.dst, b.why)
            || !jint(c, "period", 1, 60, per, b.why) || !jint(c, "genesis", 1, 1ull << 40, gen, b.why) || !jint(c, "from_t", 0, 1ull << 40, ft, b.why) || !jint(c, "until_t", 0, 1ull << 40, ut, b.why)) return b;
        if (!unhexs(hh, 32, C.hash)) { b.why = "a chain's hash is not 64 lower-case hex"; return b; }
        if (!unhexs(kk, 96, C.key)) { b.why = "a chain's key is not 192 lower-case hex"; return b; }
        if (ut != 0 && ut <= ft) { b.why = "a chain's until_t not above its from_t"; return b; }
        C.period = (uint32_t) per; C.genesis = gen; C.from_t = ft; C.until_t = ut;
        if (C.scheme == TEST_SCHEME) {
            if (all_zero(C.key.substr(0, 32)) || !all_zero(C.key.substr(32))) { b.why = "a test chain's key is not 32 bytes then 64 zeros"; return b; }
            C.test = true;
        } else if (C.scheme == QUICKNET_SCHEME) {
            if (C.dst != QUICKNET_DST) { b.why = "a quicknet chain with another DST"; return b; }
        } else { b.why = "a scheme other than the two named"; return b; }
        b.chains.push_back(C);
    }
    b.P.G = (uint32_t) g; b.P.K = (uint32_t) k; b.P.V = (uint32_t) vw; b.P.stall_s = (uint32_t) st; b.P.window_s = (uint32_t) wn;
    b.P.live = (uint32_t) (st / b.chains[0].period / 2);
    b.ok = true; return b;
}
inline const Chain * chain_for(const Beacon * b, uint64_t n) {
    if (!b || !b->ok) return nullptr;
    for (auto & c : b->chains) { const uint64_t t = round_time(n, c.genesis, c.period); if (c.from_t <= t && (c.until_t == 0 || t < c.until_t)) return &c; }
    return nullptr;
}
inline std::string test_round(const std::string & key32, uint64_t n) {   // the test chain's round n (8n)
    std::string m(8, '\0'); for (int i = 0; i < 8; i++) m[i] = (char) (n >> (56 - 8 * i));
    return b2b_keyed(48, key32, "DNILE-TESTBCN1" + sha256(m));
}
enum Ver { V_OK = 0, V_BAD = 1, V_NOBLS = 2, V_NOCHAIN = 3 };
#ifdef MT_DRAW_BLST
// round 680 (block-layer-spec 8n.2; SX-I9, hs-o3-design A.2): a quicknet round, its checks in their order; 0 when it verifies, else the first
// that fails: 1 the key's length, 2 its encoding, 3 the key infinity, 4 not in G2, 5 not canonical; 6 the signature's length, 7 its encoding,
// 8 infinity, 9 not in G1, 10 not canonical; 11 the pairing check fails
inline int bls_why(const std::string & key96, const std::string & dst, uint64_t n, const std::string & sig48) {
    if (key96.size() != 96) return 1;
    blst_p2_affine pk; if (blst_p2_uncompress(&pk, (const byte *) key96.data()) != BLST_SUCCESS) return 2;
    if (blst_p2_affine_is_inf(&pk)) return 3;
    if (!blst_p2_affine_in_g2(&pk)) return 4;
    byte kc[96]; blst_p2_affine_compress(kc, &pk); if (memcmp(kc, key96.data(), 96) != 0) return 5;
    if (sig48.size() != 48) return 6;
    blst_p1_affine sg; if (blst_p1_uncompress(&sg, (const byte *) sig48.data()) != BLST_SUCCESS) return 7;
    if (blst_p1_affine_is_inf(&sg)) return 8;
    if (!blst_p1_affine_in_g1(&sg)) return 9;
    byte sc[48]; blst_p1_affine_compress(sc, &sg); if (memcmp(sc, sig48.data(), 48) != 0) return 10;
    std::string m(8, '\0'); for (int i = 0; i < 8; i++) m[i] = (char) (n >> (56 - 8 * i));
    const std::string h = sha256(m);
    return blst_core_verify_pk_in_g2(&pk, &sg, true, (const byte *) h.data(), 32, (const byte *) dst.data(), dst.size(), nullptr, 0) == BLST_SUCCESS ? 0 : 11;
}
inline const char * bls_why_name(int w) {
    static const char * n[] = { "verifies", "the key's length", "the key's encoding", "the key is infinity", "the key not in G2", "the key not canonical",
                                "the signature's length", "the signature's encoding", "the signature is infinity", "the signature not in G1", "the signature not canonical", "the pairing check fails" };
    return w >= 0 && w <= 11 ? n[w] : "?";
}
#endif
inline Ver verify_round(const Beacon * b, uint64_t n, const std::string & sig48) {
    const Chain * c = chain_for(b, n); if (!c) return V_NOCHAIN;
    if (!c->test) {
#ifdef MT_DRAW_BLST
        if (n == 0 || n > ROUND_MAX) return V_BAD;
        return bls_why(c->key, c->dst, n, sig48) == 0 ? V_OK : V_BAD;   // round 680 (8n.2): SX-I9's checks
#else
        return V_NOBLS;   // drand quicknet: blst's (SX-I9), HS3.7
#endif
    }
    if (sig48.size() != 48 || n == 0 || n > ROUND_MAX) return V_BAD;
    return test_round(c->key.substr(0, 32), n) == sig48 ? V_OK : V_BAD;
}
// a T_WIT's σ_vm: n_vm 0 with zeros, or a round that verifies on its chain (V_OK); V_BAD otherwise; V_NOBLS / V_NOCHAIN unknown
inline Ver svm_check(const Beacon * b, uint64_t n_vm, const std::string & svm) {
    if (n_vm == 0) return all_zero(svm) && svm.size() == 48 ? V_OK : V_BAD;
    if (n_vm > ROUND_MAX) return V_BAD;
    return verify_round(b, n_vm, svm);
}

// ---- the commitment and the messages (2.6; block-layer-spec 5)
inline std::string c_of(const std::string & s) { return b2b(32, "DNILE-EXC2" + s); }
inline std::string m_e(const std::string & hk, const std::string & mk, const std::string & conv, uint32_t j, const std::string & c, uint8_t form, uint64_t n_h, uint64_t n_vh) {
    return "DNILE-EXEC3" + hk + mk + conv + le(j, 4) + c + std::string(1, (char) form) + le(n_h, 8) + le(n_vh, 8);   // 136
}
struct Endc { uint32_t j = 0; std::string c; uint8_t form = 0; uint64_t n_h = 0, n_vh = 0; std::string sig; };
inline std::string endc_bytes(const Endc & e) { return "DNEC3" + le(e.j, 4) + e.c + std::string(1, (char) e.form) + le(e.n_h, 8) + le(e.n_vh, 8) + e.sig; }   // 122
inline bool endc_parse(const std::string & b, Endc & e) {
    if (b.size() != 122 || b.compare(0, 5, "DNEC3") != 0) return false;
    Rd r(b); r.take(5); e.j = (uint32_t) r.u(4); e.c = r.take(32); e.form = (uint8_t) r.u(1); e.n_h = r.u(8); e.n_vh = r.u(8); e.sig = r.take(64); return r.end();
}
inline Endc endc_make(const mtid::DevKey & head, const std::string & mk, const std::string & conv, uint32_t j, const std::string & c, uint8_t form, uint64_t n_h, uint64_t n_vh) {
    Endc e; e.j = j; e.c = c; e.form = form; e.n_h = n_h; e.n_vh = n_vh; e.sig = sign(head, m_e(key_of(head), mk, conv, j, c, form, n_h, n_vh)); return e;
}
inline bool endc_check(const Endc & e, const std::string & hk, const std::string & mk, const std::string & conv) { return sig_ok(e.sig, hk, m_e(hk, mk, conv, e.j, e.c, e.form, e.n_h, e.n_vh)); }
struct MW { std::string hk, mk, conv, c, svm; uint32_t j = 0; uint8_t form = 0; uint64_t n_h = 0, n_vh = 0, n_m = 0, n_vm = 0; };
inline std::string m_w(const MW & w) {
    return "DNILE-EXW5" + w.hk + w.mk + w.conv + le(w.j, 4) + w.c + std::string(1, (char) w.form) + le(w.n_h, 8) + le(w.n_vh, 8) + le(w.n_m, 8) + le(w.n_vm, 8) + w.svm;   // 199
}
inline bool mw_parse(const std::string & b, MW & w) {
    if (b.size() != 199 || b.compare(0, 10, "DNILE-EXW5") != 0) return false;
    Rd r(b); r.take(10); w.hk = r.take(32); w.mk = r.take(32); w.conv = r.take(8); w.j = (uint32_t) r.u(4); w.c = r.take(32); w.form = (uint8_t) r.u(1);
    w.n_h = r.u(8); w.n_vh = r.u(8); w.n_m = r.u(8); w.n_vm = r.u(8); w.svm = r.take(48); return r.end();
}
struct Wit { uint32_t j = 0; uint64_t n_m = 0, n_vm = 0; std::string svm, sig; };
inline std::string wit_bytes(const Wit & w) { return "DNEW5" + le(w.j, 4) + le(w.n_m, 8) + le(w.n_vm, 8) + w.svm + w.sig; }   // 137
inline bool wit_parse(const std::string & b, Wit & w) {
    if (b.size() != 137 || b.compare(0, 5, "DNEW5") != 0) return false;
    Rd r(b); r.take(5); w.j = (uint32_t) r.u(4); w.n_m = r.u(8); w.n_vm = r.u(8); w.svm = r.take(48); w.sig = r.take(64); return r.end();
}
inline Wit wit_make(const mtid::DevKey & mem, const std::string & hk, const std::string & conv, const Endc & e, uint64_t n_m, uint64_t n_vm, const std::string & svm) {
    Wit w; w.j = e.j; w.n_m = n_m; w.n_vm = n_vm; w.svm = svm;
    MW m; m.hk = hk; m.mk = key_of(mem); m.conv = conv; m.j = e.j; m.c = e.c; m.form = e.form; m.n_h = e.n_h; m.n_vh = e.n_vh; m.n_m = n_m; m.n_vm = n_vm; m.svm = svm;
    w.sig = sign(mem, m_w(m)); return w;
}
inline std::string wit_hash(const std::string & wit137) { return b2b(32, wit137); }
struct Wack { uint32_t j = 0; std::string h, sig; uint8_t status = 0; uint32_t arrival = 0; };
inline std::string wack_text(const std::string & hk, const std::string & mk, const std::string & conv, uint32_t j, const std::string & h, uint8_t st, uint32_t arr) {
    return "DNILE-EXWA3" + hk + mk + conv + le(j, 4) + h + std::string(1, (char) st) + le(arr, 4);   // 124
}
inline std::string wack_bytes(const Wack & a) { return "DNEA3" + le(a.j, 4) + a.h + std::string(1, (char) a.status) + le(a.arrival, 4) + a.sig; }   // 110
inline bool wack_parse(const std::string & b, Wack & a) {
    if (b.size() != 110 || b.compare(0, 5, "DNEA3") != 0) return false;
    Rd r(b); r.take(5); a.j = (uint32_t) r.u(4); a.h = r.take(32); a.status = (uint8_t) r.u(1); a.arrival = (uint32_t) r.u(4); a.sig = r.take(64); return r.end();
}
inline Wack wack_make(const mtid::DevKey & head, const std::string & mk, const std::string & conv, uint32_t j, const std::string & h, uint8_t st, uint32_t arr) {
    Wack a; a.j = j; a.h = h; a.status = st; a.arrival = arr; a.sig = sign(head, wack_text(key_of(head), mk, conv, j, h, st, arr)); return a;
}
inline bool wack_check(const Wack & a, const std::string & hk, const std::string & mk, const std::string & conv) { return sig_ok(a.sig, hk, wack_text(hk, mk, conv, a.j, a.h, a.status, a.arrival)); }
inline std::string wit_lock_name(const std::string & hk, const std::string & conv, uint32_t j) { return hex(b2b(8, hk + conv + le(j, 4))); }   // 2.6: {data}/D/wit/<16 hex>

// ---- a T_WIT's status (2.7; 8n's classify). 0: neither acknowledged nor listed (why says which); 1-5 the status; m for 1 and 2
struct Sent { std::string hk, conv, c; uint32_t j = 0; uint8_t form = 0; uint64_t n_h = 0, n_vh = 0; };
struct Seen { std::string mk; bool first = true, parked = false, stranger = true; uint32_t arrival = 0; };
inline int classify(const Sent & S, const Seen & W, const std::string & wit, const Beacon * B, const Params & P, uint64_t & m, std::string & why) {
    m = 0; why.clear();
    if (!W.first) { why = "a second T_WIT"; return 0; }
    if (W.arrival > WIT_WAIT_MS && W.parked) { why = "after the park"; return 0; }
    Wit w;
    if (!wit_parse(wit, w)) { why = "not a T_WIT"; return 4; }
    if (w.j != S.j) { why = "another j"; return 4; }
    if (w.n_m > ROUND_MAX || w.n_vm > ROUND_MAX) { why = "a round past ROUND_MAX"; return 4; }
    MW x; x.hk = S.hk; x.mk = W.mk; x.conv = S.conv; x.j = S.j; x.c = S.c; x.form = S.form; x.n_h = S.n_h; x.n_vh = S.n_vh; x.n_m = w.n_m; x.n_vm = w.n_vm; x.svm = w.svm;
    if (!sig_ok(w.sig, W.mk, m_w(x))) { why = "its signature"; return 4; }
    if (svm_check(B, w.n_vm, w.svm) != V_OK) { why = "its σ_vm"; return 4; }
    if (!W.stranger) { why = "own or friend"; return 5; }
    if (W.arrival > WIT_WAIT_MS) { why = "late"; return 3; }
    const uint64_t base = (std::max)(S.n_h, w.n_vm);
    if (w.n_m <= base + P.V) { m = (std::max)(w.n_m, w.n_vm); return 1; }
    m = base + P.V; why = "clamped"; return 2;
}

// ---- EXDRAW (2.8): the draw part DNXD6 and the outcome part DNXO3
struct Entry { std::string key, svm, sig_w, vote; uint64_t n_m = 0, n_vm = 0; uint8_t status = 0; uint32_t arrival = 0; };   // statuses 1-3: 361 bytes
struct Short { std::string h; uint8_t status = 0; uint32_t arrival = 0; };                                                   // statuses 4, 5: 37 bytes
struct Outcome { std::string c16, decoy_id, sig; uint64_t first_join = 0; uint16_t turns = 0; uint8_t procs = 0, outcome = 0, pass = 0, fail = 0, vd = 0; std::vector<std::pair<uint8_t, uint8_t>> blocks; };
struct Exdraw {
    std::string hk, conv, model, chain, s, c, sigma_r, sig; uint64_t t = 0, n_h = 0, n_vh = 0, r = 0; uint8_t form = 0, B = 0, U = 0, result = 0;
    uint32_t j = 1, p1 = 0, N = 0, epoch = 0; uint16_t e = 0, cal = 0; std::vector<Entry> full; std::vector<Short> shorts; bool has_out = false; Outcome out;
};
inline uint64_t m_of(const Entry & x, uint64_t n_h, uint32_t V) { return x.status == 1 ? (std::max)(x.n_m, x.n_vm) : (std::max)(n_h, x.n_vm) + V; }
inline bool round_rule(uint64_t n_h, const std::vector<Entry> & full, const Params & P, uint64_t & r) {
    uint64_t mx = n_h; bool any = false;
    for (auto & x : full) if (x.status == 1 || x.status == 2) { any = true; mx = (std::max)(mx, m_of(x, n_h, P.V)); }
    if (!any) return false; r = gridceil(mx + P.K, P.G); return true;
}
inline std::string d_D(const std::string & s, const std::string & c, const std::string & chain, uint64_t r, const std::string & sigma_r) {
    return b2b(32, "DNILE-EXDRAW2D" + s + c + chain + le(r, 8) + sha256(sigma_r));
}
inline std::string d_W(const std::string & s, const std::string & c, const std::vector<Entry> & full) {   // the set: statuses 1 and 2, in increasing key order
    std::vector<const Entry *> set; for (auto & x : full) if (x.status == 1 || x.status == 2) set.push_back(&x);
    std::sort(set.begin(), set.end(), [](const Entry * a, const Entry * b) { return a->key < b->key; });
    std::string m = "DNILE-EXDRAW4W" + s + c; std::string body; uint32_t k = 0;
    for (const Entry * x : set) if (k < 255) { k++; body += x->key + le(x->n_m, 8) + le(x->n_vm, 8) + x->svm + x->sig_w; }
    return b2b(32, m + std::string(1, (char) k) + body);
}
inline std::string d_of(const Exdraw & x) { return x.form == 1 ? d_D(x.s, x.c, x.chain, x.r, x.sigma_r) : d_W(x.s, x.c, x.full); }
inline std::string entry_bytes(const Entry & x) { return x.key + le(x.n_m, 8) + le(x.n_vm, 8) + x.svm + x.sig_w + std::string(1, (char) x.status) + le(x.arrival, 4) + x.vote; }
inline std::string entry_wit(const Entry & x, uint32_t j) { Wit w; w.j = j; w.n_m = x.n_m; w.n_vm = x.n_vm; w.svm = x.svm; w.sig = x.sig_w; return wit_bytes(w); }
// the fields from the head's key to the short entries (DNXD6's and DNXU4's common part, without σ_r)
inline std::string exd_fields(const Exdraw & x, bool with_sigma) {
    std::string b = x.hk + le(x.t, 8) + x.conv + x.model + x.chain + std::string(1, (char) x.form) + x.s + x.c + le(x.j, 4) + le(x.p1, 4) + le(x.n_h, 8) + le(x.n_vh, 8) + le(x.r, 8);
    if (with_sigma) b += x.sigma_r;
    b += le(x.e, 2) + std::string(1, (char) x.B) + std::string(1, (char) x.U) + le(x.cal, 2) + le(x.N, 4) + le(x.epoch, 4);
    b += std::string(1, (char) x.full.size()); for (auto & f : x.full) b += entry_bytes(f);
    b += std::string(1, (char) x.shorts.size()); for (auto & q : x.shorts) b += q.h + std::string(1, (char) q.status) + le(q.arrival, 4);
    return b;
}
inline std::string exd_body(const Exdraw & x) { return "DNXD6" + exd_fields(x, true) + std::string(1, (char) x.result); }   // signed with "DNILE-EXDRAW6" before it
inline std::string out_body(const Outcome & o) {
    std::string b = "DNXO3" + o.c16 + o.decoy_id + le(o.first_join, 8) + le(o.turns, 2) + std::string(1, (char) o.procs) + std::string(1, (char) o.outcome) + std::string(1, (char) o.blocks.size());
    for (auto & p : o.blocks) { b.push_back((char) p.first); b.push_back((char) p.second); }
    b.push_back((char) o.pass); b.push_back((char) o.fail); b.push_back((char) o.vd); return b;
}
// sorts the entries into the canonical order (full by key, short by h), signs, returns the draw part's bytes (327 + 361k + 37q)
inline std::string exd_seal(Exdraw & x, const mtid::DevKey & head) {
    std::sort(x.full.begin(), x.full.end(), [](const Entry & a, const Entry & b) { return a.key < b.key; });
    std::sort(x.shorts.begin(), x.shorts.end(), [](const Short & a, const Short & b) { return a.h < b.h; });
    if (x.full.size() > 255) x.full.resize(255);
    if (x.shorts.size() > 255) x.shorts.resize(255);
    x.hk = key_of(head); const std::string b = exd_body(x); x.sig = sign(head, "DNILE-EXDRAW6" + b); return b + x.sig;
}
inline std::string out_seal(Outcome & o, const mtid::DevKey & head) { const std::string b = out_body(o); o.sig = sign(head, "DNILE-EXDRAW5O" + b); return b + o.sig; }
// parse (exit 1 of draw-verify on false): the draw part, then an outcome part or nothing
inline bool exd_parse(const std::string & b, Exdraw & x, std::string & why, size_t * draw_len = nullptr) {
    Rd r(b); if (r.take(5) != "DNXD6") { why = "not DNXD6"; return false; }
    x.hk = r.take(32); x.t = r.u(8); x.conv = r.take(8); x.model = r.take(16); x.chain = r.take(32); x.form = (uint8_t) r.u(1); x.s = r.take(32); x.c = r.take(32);
    x.j = (uint32_t) r.u(4); x.p1 = (uint32_t) r.u(4); x.n_h = r.u(8); x.n_vh = r.u(8); x.r = r.u(8); x.sigma_r = r.take(48); x.e = (uint16_t) r.u(2);
    x.B = (uint8_t) r.u(1); x.U = (uint8_t) r.u(1); x.cal = (uint16_t) r.u(2); x.N = (uint32_t) r.u(4); x.epoch = (uint32_t) r.u(4);
    const size_t k = (size_t) r.u(1); x.full.clear();
    for (size_t i = 0; i < k && r.ok; i++) { Entry f; f.key = r.take(32); f.n_m = r.u(8); f.n_vm = r.u(8); f.svm = r.take(48); f.sig_w = r.take(64); f.status = (uint8_t) r.u(1); f.arrival = (uint32_t) r.u(4); f.vote = r.take(196); x.full.push_back(f); }
    const size_t q = (size_t) r.u(1); x.shorts.clear();
    for (size_t i = 0; i < q && r.ok; i++) { Short s; s.h = r.take(32); s.status = (uint8_t) r.u(1); s.arrival = (uint32_t) r.u(4); x.shorts.push_back(s); }
    x.result = (uint8_t) r.u(1); x.sig = r.take(64);
    if (!r.ok) { why = "cut short"; return false; }
    if (draw_len) *draw_len = r.o;
    if (x.form != 1 && x.form != 2) { why = "a form neither D nor W"; return false; }
    for (auto & f : x.full) if (f.status < 1 || f.status > 3) { why = "a full entry of status " + std::to_string(f.status); return false; }
    for (auto & s : x.shorts) if (s.status != 4 && s.status != 5) { why = "a short entry of status " + std::to_string(s.status); return false; }
    x.has_out = false;
    if (r.o == b.size()) return true;
    Outcome & o = x.out; if (r.take(5) != "DNXO3") { why = "bytes after the draw part that are not DNXO3"; return false; }
    o.c16 = r.take(16); o.decoy_id = r.take(8); o.first_join = r.u(8); o.turns = (uint16_t) r.u(2); o.procs = (uint8_t) r.u(1); o.outcome = (uint8_t) r.u(1);
    const size_t nb = (size_t) r.u(1); o.blocks.clear(); for (size_t i = 0; i < nb && r.ok; i++) { const uint8_t a = (uint8_t) r.u(1), c = (uint8_t) r.u(1); o.blocks.emplace_back(a, c); }
    o.pass = (uint8_t) r.u(1); o.fail = (uint8_t) r.u(1); o.vd = (uint8_t) r.u(1); o.sig = r.take(64);
    if (!r.end()) { why = r.ok ? "bytes after the outcome part" : "the outcome part cut short"; return false; }
    if (o.c16 != x.c.substr(0, 16)) { why = "an outcome part of another c"; return false; }
    x.has_out = true; return true;
}
// a vote's statement (integrity-spec 6c; mt-block.cpp's vote_statement): 183 bytes from the entry's 196 and the record's head key and conv
inline std::string vote_text(const std::string & hk, const std::string & conv, const std::string & v) {
    return "DNILE-VOTE1" + v.substr(0, 32) + v.substr(32, 12) + hk + conv + v.substr(44, 32) + v.substr(76, 32) + v.substr(108, 4) + v.substr(112, 4) + v.substr(116, 16);
}
inline std::string vote_make(const mtid::DevKey & mem, const std::string & hk, const std::string & conv, const std::string & block32, uint32_t split, uint32_t last, uint32_t width,
                             const std::string & kind_hash, const std::string & chain, uint32_t pos0, uint32_t rows, const std::string & hash16) {
    std::string v = block32 + le(split, 4) + le(last, 4) + le(width, 4) + kind_hash + chain + le(pos0, 4) + le(rows, 4) + hash16;
    return v + sign(mem, vote_text(hk, conv, v + zeros(64)));
}

// ---- the open draw (DNXU4), the pending decoy (DNXP1)
struct OpenDraw { Exdraw x; uint64_t mono_ms = 0; std::string boot; };
inline std::string open_bytes(const OpenDraw & o) { return "DNXU4" + exd_fields(o.x, false) + le(o.mono_ms, 8) + o.boot; }
inline bool open_parse(const std::string & b, OpenDraw & o) {
    if (b.compare(0, 5, "DNXU4") != 0 || b.size() < 5 + 24) return false;
    // the same fields as DNXD6's without σ_r, result and signature: rebuilt into a DNXD6 frame to reuse one parser
    const std::string f = b.substr(5, b.size() - 5 - 24);
    const size_t fixed = 32 + 8 + 8 + 16 + 32 + 1 + 32 + 32 + 4 + 4 + 8 + 8 + 8;   // up to r
    if (f.size() < fixed) return false;
    std::string d = "DNXD6" + f.substr(0, fixed) + zeros(48) + f.substr(fixed) + std::string(1, '\0') + zeros(64);
    std::string why; size_t n = 0; if (!exd_parse(d, o.x, why, &n) || n != d.size() || o.x.has_out) return false;
    o.mono_ms = get(b, b.size() - 24, 8); o.boot = b.substr(b.size() - 16); return true;
}
// its window's end (2.7): on the same boot by the monotonic clock, on another by the wall clock (named in the design)
inline bool open_expired(const OpenDraw & o, const Chain & c, const Params & P, uint64_t now_mono_ms, uint64_t now_wall_ms, const std::string & boot_now) {
    const uint64_t r_ms = round_time(o.x.r, c.genesis, c.period) * 1000;
    if (boot_now == o.boot) { const int64_t ahead = (int64_t) r_ms - (int64_t) o.x.t; const int64_t end = (int64_t) o.mono_ms + ahead + (int64_t) P.window_s * 1000; return (int64_t) now_mono_ms >= end; }
    return now_wall_ms >= r_ms + (uint64_t) P.window_s * 1000;
}
struct Pending { std::string c16, model, d; uint64_t drawn_at = 0; uint8_t carried = 0; };
inline std::string pending_bytes(const Pending & p) { return "DNXP1" + p.c16 + p.model + p.d + le(p.drawn_at, 8) + std::string(1, (char) p.carried); }   // 78
inline bool pending_parse(const std::string & b, Pending & p) {
    if (b.size() != 78 || b.compare(0, 5, "DNXP1") != 0) return false;
    Rd r(b); r.take(5); p.c16 = r.take(16); p.model = r.take(16); p.d = r.take(32); p.drawn_at = r.u(8); p.carried = (uint8_t) r.u(1); return r.end();
}

// ---- WREC (2.8): kind 1 (448 bytes), kind 2 (87 bytes); a wrecs file is WRECs one after another
struct Wrec { uint8_t kind = 0; std::string mw, sig_w, sig_e, wack; uint32_t reply_ms = 0; uint8_t bit = 0; std::string hk, mk, conv; uint8_t why = 0; uint32_t steps = 0, first_pos = 0; };
inline std::string wrec_bytes(const Wrec & w) {
    if (w.kind == 1) return "DNWR3" + std::string(1, '\1') + w.mw + w.sig_w + w.sig_e + w.wack + le(w.reply_ms, 4) + std::string(1, (char) w.bit);
    return "DNWR3" + std::string(1, '\2') + w.hk + w.mk + w.conv + std::string(1, (char) w.why) + le(w.steps, 4) + le(w.first_pos, 4);
}
inline bool wrecs_parse(const std::string & b, std::vector<Wrec> & out, std::string & why) {
    Rd r(b);
    while (r.ok && r.o < b.size()) {
        if (r.take(5) != "DNWR3") { why = "not a WREC at byte " + std::to_string(r.o - 5); return false; }
        Wrec w; w.kind = (uint8_t) r.u(1);
        if (w.kind == 1) { w.mw = r.take(199); w.sig_w = r.take(64); w.sig_e = r.take(64); w.wack = r.take(110); w.reply_ms = (uint32_t) r.u(4); w.bit = (uint8_t) r.u(1); MW m; if (r.ok && mw_parse(w.mw, m)) { w.hk = m.hk; w.mk = m.mk; w.conv = m.conv; } else if (r.ok) { why = "a kind-1 WREC whose M_W does not parse"; return false; } }
        else if (w.kind == 2) { w.hk = r.take(32); w.mk = r.take(32); w.conv = r.take(8); w.why = (uint8_t) r.u(1); w.steps = (uint32_t) r.u(4); w.first_pos = (uint32_t) r.u(4); }
        else { why = "a WREC of kind " + std::to_string(w.kind); return false; }
        if (!r.ok) { why = "a WREC cut short"; return false; }
        out.push_back(w);
    }
    return true;
}

// ---- draw-verify (2.8; 8n's order of checks). exit: 0 holds, 1 not a record, 2 a signature or c, 3 a rule, 4 the result, 5 no verdict, 6 a σ, 7 U1-U7
struct Verdict { int exit = 1; int label = 0; bool head_sig = false, decoy = false, test_chain = false; std::string why; std::vector<std::string> notes; };
inline Verdict draw_verify(const std::string & rec, const Beacon * bcn, const std::vector<Wrec> * wrecs, const Share * table) {
    Verdict V; Exdraw x; std::string why;
    if (!exd_parse(rec, x, why)) { V.exit = 1; V.why = why; return V; }
    const Params P = bcn && bcn->ok ? bcn->P : Params();
    V.head_sig = sig_ok(x.sig, x.hk, "DNILE-EXDRAW6" + exd_body(x));
    // (2) the beacon
    if (x.form == 1) {
        const Chain * c = chain_for(bcn, x.r);
        if (!c) { V.exit = 5; V.why = bcn && bcn->ok ? "no chain of the file holds r's time" : "form D without the chain's file"; return V; }
        if (!c->test) { V.exit = 5; V.why = "form D without blst (HS3.7)"; return V; }
        V.test_chain = true;
        if (c->hash != x.chain) { V.exit = 6; V.why = "the record's chain is not the file's chain of r"; return V; }
        if (verify_round(bcn, x.r, x.sigma_r) != V_OK) { V.exit = 6; V.why = "σ_r does not verify"; return V; }
    }
    for (auto & f : x.full) {
        const Ver v = svm_check(bcn, f.n_vm, f.svm);
        if (v == V_NOBLS || v == V_NOCHAIN) { V.exit = 5; V.why = v == V_NOBLS ? "a σ_vm without blst (HS3.7)" : "a σ_vm without its chain's file"; return V; }
        if (v != V_OK) { V.exit = 6; V.why = "a σ_vm does not verify (" + hex(f.key).substr(0, 16) + ")"; return V; }
        if (f.n_vm > 0 && chain_for(bcn, f.n_vm)->test) V.test_chain = true;
    }
    // (3) the signatures and c
    if (c_of(x.s) != x.c) { V.exit = 2; V.why = "c is not BLAKE2b-256(\"DNILE-EXC2\" | s)"; return V; }
    if (!V.head_sig) { V.exit = 2; V.why = "the head's signature of the draw part"; return V; }
    if (x.has_out && !sig_ok(x.out.sig, x.hk, "DNILE-EXDRAW5O" + out_body(x.out))) { V.exit = 2; V.why = "the head's signature of the outcome part"; return V; }
    for (auto & f : x.full) {
        MW m; m.hk = x.hk; m.mk = f.key; m.conv = x.conv; m.j = x.j; m.c = x.c; m.form = x.form; m.n_h = x.n_h; m.n_vh = x.n_vh; m.n_m = f.n_m; m.n_vm = f.n_vm; m.svm = f.svm;
        if (!sig_ok(f.sig_w, f.key, m_w(m))) { V.exit = 2; V.why = "a witness's sig_W (" + hex(f.key).substr(0, 16) + ")"; return V; }
        if ((f.status == 1 || f.status == 2) && !all_zero(f.vote) && !sig_ok(f.vote.substr(132, 64), f.key, vote_text(x.hk, x.conv, f.vote))) { V.exit = 2; V.why = "a witness's vote (" + hex(f.key).substr(0, 16) + ")"; return V; }
    }
    // (4) the rules
    auto rule = [&](const std::string & w) { V.exit = 3; V.why = w; return V; };
    if (x.j != 1) return rule("j is not 1");
    if (x.n_h > ROUND_MAX || x.n_vh > ROUND_MAX || x.r > ROUND_MAX) return rule("a round past ROUND_MAX");
    if (x.e > 999) return rule("e of 1000 or more");
    for (size_t i = 0; i < x.full.size(); i++) {
        const Entry & f = x.full[i];
        if (f.n_m > ROUND_MAX || f.n_vm > ROUND_MAX) return rule("a round past ROUND_MAX");
        if (i > 0 && !(x.full[i - 1].key < f.key)) return rule(x.full[i - 1].key == f.key ? "one key listed twice" : "the full entries not in key order");
        const uint64_t base = (std::max)(x.n_h, f.n_vm);
        if (f.status == 1 && f.n_m > base + P.V) return rule("status 1 past the clamp");
        if (f.status == 2 && f.n_m <= base + P.V) return rule("status 2 within the clamp");
        if (f.status == 3 && f.arrival <= WIT_WAIT_MS) return rule("late with its arrival within WIT_WAIT");
        if ((f.status == 1 || f.status == 2) && f.arrival > WIT_WAIT_MS) return rule("counted with its arrival past WIT_WAIT");
        if (f.status == 3 && !all_zero(f.vote)) return rule("a late entry carrying a vote");
        if (f.status == 1 || f.status == 2) {
            if (all_zero(f.vote)) return rule("a counted entry with no vote");
            if (get(f.vote, 108, 4) >= x.p1) return rule("a counted entry's vote not begun before p1");
        }
    }
    for (size_t i = 1; i < x.shorts.size(); i++) if (!(x.shorts[i - 1].h < x.shorts[i].h)) return rule("the short entries not in h order");
    bool counted = false; for (auto & f : x.full) if (f.status == 1 || f.status == 2) counted = true;
    if (!counted) return rule("no counted witness");
    if (x.form == 1) { uint64_t r = 0; round_rule(x.n_h, x.full, P, r); if (r != x.r) return rule("r is not gridceil(max(n_h, every counted m) + K)"); }
    else {
        if (x.r != 0 || !all_zero(x.chain) || !all_zero(x.sigma_r)) return rule("form W with a round");
        for (auto & f : x.full) if ((f.status == 1 || f.status == 2) && f.n_vm > x.n_vh + P.live) return rule("form W against a live beacon");
    }
    if (x.B < 1 || x.B > 8 || x.U < 1 || x.U > 5) return rule("a cell outside 1-8 x 1-5");
    if (table && table->on) {
        if (x.e != e_of(*table, x.N)) return rule("e is not e(N) of the table");
        if (x.cal != cal_of(*table, x.B, x.U)) return rule("a CAL the table does not give for the record's cell");
    } else V.notes.push_back("e and CAL not checked: no table given");
    // (5) the result
    const std::string d = d_of(x);
    V.decoy = decoy_of(d, t_p(x.e, x.cal));
    if ((V.decoy ? 1 : 0) != x.result) { V.exit = 4; V.why = "the result differs"; return V; }
    // (6) the WRECs: the ledger's check and the label
    std::vector<std::string> lower;
    if (x.form == 2) lower.push_back("form W");
    for (auto & f : x.full) if (f.status == 2) { lower.push_back("a clamped witness in the record"); break; }
    bool witnessed = false; int used_n = 0;
    std::vector<std::pair<std::string, std::string>> acks;   // (member key, the head's T_WACK bytes)
    if (wrecs) for (auto & w : *wrecs) {
        if (w.hk != x.hk || w.conv != x.conv) { V.notes.push_back("a WREC not this record's (another head or conv)"); continue; }
        if (w.kind == 2) {
            if (w.steps >= 1) { used_n++; lower.push_back("a kind-2 WREC (why " + std::to_string(w.why) + ")"); } else V.notes.push_back("a kind-2 WREC of no step: not applied");
            continue;
        }
        MW m; if (!mw_parse(w.mw, m) || m.j != 1 || !sig_ok(w.sig_w, m.mk, m_w(m)) || !sig_ok(w.sig_e, m.hk, m_e(m.hk, m.mk, m.conv, m.j, m.c, m.form, m.n_h, m.n_vh))) { V.notes.push_back("a WREC that does not verify: nothing"); continue; }
        used_n++;
        if (m.c != x.c || m.form != x.form || m.n_h != x.n_h || m.n_vh != x.n_vh) { V.exit = 7; V.why = "U1: a T_ENDC the head signed over another commitment"; return V; }
        Wit wt; wt.j = 1; wt.n_m = m.n_m; wt.n_vm = m.n_vm; wt.svm = m.svm; wt.sig = w.sig_w; const std::string h = wit_hash(wit_bytes(wt));
        Wack a; const bool heads = !all_zero(w.wack) && wack_parse(w.wack, a) && a.j == 1 && a.h == h && wack_check(a, x.hk, m.mk, x.conv);
        if (!heads) { lower.push_back("a kind-1 WREC with no T_WACK of the head"); continue; }
        for (auto & p : acks) if (p.first == m.mk && p.second != w.wack) { V.exit = 7; V.why = "U7: two T_WACKs of one key for j 1"; return V; }
        acks.emplace_back(m.mk, w.wack);
        int st = 0; uint32_t arr = 0; const Entry * ent = nullptr;
        for (auto & f : x.full) if (wit_hash(entry_wit(f, 1)) == h) { st = f.status; arr = f.arrival; ent = &f; }
        for (auto & q : x.shorts) if (q.h == h) { st = q.status; arr = q.arrival; }
        if (st == 0) { V.exit = 7; V.why = "U2: an acknowledged T_WIT missing from the record"; return V; }
        if (st != a.status || arr != a.arrival) { V.exit = 7; V.why = "U2: an acknowledged T_WIT listed with another status or arrival"; return V; }
        const Ver sv = svm_check(bcn, m.n_vm, m.svm);
        if (sv == V_NOBLS || sv == V_NOCHAIN) V.notes.push_back("U3 not checked for one WREC: its σ_vm has no chain here");
        else { const bool good = sv == V_OK && m.n_m <= ROUND_MAX && m.n_vm <= ROUND_MAX; if ((a.status == 4) == good) { V.exit = 7; V.why = a.status == 4 ? "U3: a good T_WIT acknowledged bad" : "U3: a bad T_WIT acknowledged good"; return V; } }
        (void) ent;
        if (a.status == 3) lower.push_back("a late witness's WREC");
        if (a.status == 5 && w.bit == 1) lower.push_back("not a stranger to the head, a stranger by its own word");
        if ((a.status == 1 || a.status == 2) && w.bit == 0) lower.push_back("a counted witness that holds the head among its own or friends");
        if (a.status == 1 && w.bit == 1) witnessed = true;
    }
    if (used_n == 0) lower.push_back("no WREC given");
    V.exit = 0; V.label = (x.form == 1 && lower.empty() && witnessed) ? 2 : 1;
    if (V.label == 1 && lower.empty()) lower.push_back("no counted witness's WREC");
    for (auto & l : lower) V.notes.push_back("label 1: " + l);
    return V;
}

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4996)   // fopen: the program's own files, by paths it made
#endif
// ---- the files' life (8n; DRW-I8). A "no" writes nothing; a "yes" one .exd and one pending entry; owner-only, a temporary file moved over
inline bool write_file(const std::string & path, const std::string & bytes) {
    const std::string tmp = path + ".tmp";
#ifdef _WIN32
    FILE * f = fopen(tmp.c_str(), "wb"); if (!f) return false;
    const bool ok = fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size(); if (fclose(f) != 0 || !ok) { remove(tmp.c_str()); return false; }
    return MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
#else
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600); if (fd < 0) return false;
    const bool ok = write(fd, bytes.data(), bytes.size()) == (ssize_t) bytes.size(); if (close(fd) != 0 || !ok) { unlink(tmp.c_str()); return false; }
    return rename(tmp.c_str(), path.c_str()) == 0;
#endif
}
inline bool read_file(const std::string & path, std::string & out, size_t cap = 1 << 20) {
    FILE * f = fopen(path.c_str(), "rb"); if (!f) return false; out.clear(); char b[4096]; size_t n;
    while ((n = fread(b, 1, sizeof b, f)) > 0) { out.append(b, n); if (out.size() > cap) { fclose(f); return false; } }
    fclose(f); return true;
}
inline std::vector<std::string> list_dir(const std::string & dir) {
    std::vector<std::string> o;
#ifdef _WIN32
    WIN32_FIND_DATAA d; HANDLE h = FindFirstFileA((dir + "\\*").c_str(), &d); if (h == INVALID_HANDLE_VALUE) return o;
    do { if (!(d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) o.push_back(d.cFileName); } while (FindNextFileA(h, &d)); FindClose(h);
#else
    DIR * D = opendir(dir.c_str()); if (!D) return o; while (struct dirent * e = readdir(D)) { const std::string n = e->d_name; struct stat st; if (stat((dir + "/" + n).c_str(), &st) == 0 && S_ISREG(st.st_mode)) o.push_back(n); } closedir(D);
#endif
    std::sort(o.begin(), o.end()); return o;
}
inline bool make_dir(const std::string & d) {
#ifdef _WIN32
    return CreateDirectoryA(d.c_str(), nullptr) != 0 || GetLastError() == ERROR_ALREADY_EXISTS;
#else
    return mkdir(d.c_str(), 0700) == 0 || errno == EEXIST;
#endif
}
inline std::string sep() {
#ifdef _WIN32
    return "\\";
#else
    return "/";
#endif
}
// a "yes": <dir>/<16 hex of c>.exd and <dir>/pending/<16 hex of c>; at most 8 pending (a ninth removes the oldest by drawn at)
inline int keep_yes(const std::string & dir, const std::string & exd, const Pending & p, const std::string & c) {
    const std::string n = hex(c.substr(0, 8)); int removed = 0;
    if (!make_dir(dir) || !make_dir(dir + sep() + "pending")) return -1;
    if (!write_file(dir + sep() + n + ".exd", exd)) return -1;
    const std::string pd = dir + sep() + "pending";
    std::vector<std::pair<uint64_t, std::string>> have;
    for (auto & f : list_dir(pd)) { if (f.size() != 16) continue; std::string b; Pending q; if (read_file(pd + sep() + f, b) && pending_parse(b, q)) have.emplace_back(q.drawn_at, f); }
    std::sort(have.begin(), have.end());
    while (have.size() >= 8) { remove((pd + sep() + have.front().second).c_str()); have.erase(have.begin()); removed++; }
    if (!write_file(pd + sep() + n, pending_bytes(p))) return -1;
    return removed;
}
// the 30 days of an .exd (from its t) and the 7 days of a pending entry (from its drawn at); returns how many went
inline int prune(const std::string & dir, uint64_t now_ms) {
    int n = 0; const uint64_t D30 = 30ull * 86400000, D7 = 7ull * 86400000;
    for (auto & f : list_dir(dir)) {
        if (f.size() != 20 || f.compare(16, 4, ".exd") != 0) continue;
        std::string b; Exdraw x; std::string why;
        if (read_file(dir + sep() + f, b) && exd_parse(b, x, why) && x.t + D30 <= now_ms) { remove((dir + sep() + f).c_str()); n++; }
    }
    const std::string pd = dir + sep() + "pending";
    for (auto & f : list_dir(pd)) { std::string b; Pending q; if (f.size() == 16 && read_file(pd + sep() + f, b) && pending_parse(b, q) && q.drawn_at + D7 <= now_ms) { remove((pd + sep() + f).c_str()); n++; } }
    return n;
}

// `mt-block draw-verify <record> [<beacon file>|-] [<wrecs file>]` and `draw_check verify`: one command (8n), argv[2] the record; the CAL table
// from MT_BLOCK_EXAM_SHARE in the environment (named in 8n)
inline int verify_main(int argc, char ** argv) {
    std::string rec, bt, wt, why;
    if (!read_file(argv[2], rec, 1 << 22)) { printf("draw-verify: exit 1: cannot read %s\n", argv[2]); return 1; }
    Beacon bc; const Beacon * B = nullptr;
    if (argc > 3 && strcmp(argv[3], "-") != 0) { if (!read_file(argv[3], bt)) { printf("draw-verify: cannot read the beacon file\n"); return 5; } bc = parse_beacon(bt); if (!bc.ok) printf("draw-verify: note: the beacon file does not check (%s)\n", bc.why.c_str()); B = &bc; }
    std::vector<Wrec> W; const std::vector<Wrec> * Wp = nullptr;
    if (argc > 4) { if (!read_file(argv[4], wt, 1 << 24) || !wrecs_parse(wt, W, why)) { printf("draw-verify: exit 1: not a wrecs file (%s)\n", why.c_str()); return 1; } Wp = &W; }
    Share sh; const Share * T = nullptr; const char * ev = getenv("MT_BLOCK_EXAM_SHARE");
    if (ev && *ev) { if (parse_share(ev, sh, why)) T = &sh; else printf("draw-verify: note: MT_BLOCK_EXAM_SHARE refused (%s)\n", why.c_str()); }
    const Verdict v = draw_verify(rec, B, Wp, T);
    for (auto & n : v.notes) printf("draw-verify: note: %s\n", n.c_str());
    if (v.exit == 0) printf("draw-verify: holds: label %d (%s); decoy %s; the head's signature holds%s\n", v.label, v.label == 2 ? "witnessed" : "an honest head's draw, bounded by the cap", v.decoy ? "yes" : "no", v.test_chain ? "; a test chain (no beacon's unforgeability shown)" : "");
    else printf("draw-verify: exit %d: %s; the head's signature %s\n", v.exit, v.why.c_str(), v.head_sig ? "holds" : "does not hold");
    return v.exit;
}
#ifdef _MSC_VER
#pragma warning(pop)
#endif

// ---- the selftest (mt-block's `(HS-O3)` line, draw_check selftest): every vector and rule once; "" or what failed
inline std::string selftest() {
    auto H = [](const std::string & s) { return hex(s); };
    if (H(sha256("abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || H(sha256("")) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") return "SHA-256's vectors";
    if (H(b2b(32, "abc")) != "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319") return "BLAKE2b-256's vector";
    if (H(c_of(zeros(32))) != "ea2146d79fe913619cbfd5a6e3f27eaf84126b25ca15ddc59022033403818d8d") return "c";
    if (wit_lock_name(zeros(32), zeros(8), 1) != "2503f3d24a9ac492") return "the lock file's name";
    std::string key; for (int i = 1; i <= 32; i++) key.push_back((char) i);
    if (H(test_round(key, 1)) != "69826194f30054498c57c6f17832c15499fce69453afc88c3801f727f8e198c6d91d50c1019e633677b546ac7f966146") return "the test chain's round 1";
    if (H(test_round(key, 10)) != "606f46f0214e7a17ba522f7bba020a7841b700a10b0dc3d159338d785a581d4e815e2b17d1f64c30f27d5d329663ce3e") return "the test chain's round 10";
#ifdef MT_DRAW_BLST
    {   // round 680 (8n.2): quicknet's round 42 (hs-o3-design A.1) verifies with its pinned key and its DST, and its randomness; round 41 with it does not
        std::string qk, q42; unhexs("83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a", 96, qk);
        unhexs("95a9f9f5b231b7714de1553105d8ffdf3dcda24cfdb1e689319bccf79a9c8ce430a91b811fbfaf763900bc998b5d686a", 48, q42);
        if (bls_why(qk, QUICKNET_DST, 42, q42) != 0 || bls_why(qk, QUICKNET_DST, 41, q42) != 11 || H(sha256(q42)) != "8ada64bae5c6c0f5540a6a13af56e663240edfbd2c76ac6a8f27671eb7259ce3") return "quicknet's round 42 (blst)";
    }
#endif
    if (round_at_ms(1692803367000ll, 1692803367, 3) != 1 || round_at_ms(1692803369999ll, 1692803367, 3) != 1 || round_at_ms(1692803370000ll, 1692803367, 3) != 2 || round_at_ms(1692803366999ll, 1692803367, 3) != 0) return "round_at";
    if (gridceil(30, 10) != 30 || gridceil(31, 10) != 40 || gridceil(0, 10) != 0 || gridceil(1, 10) != 10) return "gridceil";
    Share sh; std::string why;
    if (!parse_share("150:50:50:5000:1000", sh, why) || !sh.on || e_of(sh, 0) != 150 || e_of(sh, 50) != 150 || e_of(sh, 2525) != 100 || e_of(sh, 5000) != 50 || e_of(sh, 1000000000) != 50) return "e(N)";
    if (t_p(150, 1000) != 3255307777713450285ull || t_p(100, 1300) != 2664529699535824122ull || t_p(50, 4000) != 3883525068149379287ull || t_p(500, 1000) != UINT64_MAX || t_p(0, 4000) != 0) return "T_p";
    const char * badv[] = { "150:50:50:5000", "1000:50:50:5000:1000", "150:200:50:5000:1000", "150:50:50:50:1000", "150:50:50:5000:999", "150:50:50:5000:4001", "150:50:50:5000:1000,1000", "+150:50:50:5000:1000", "150:50: 50:5000:1000" };
    for (const char * b : badv) if (parse_share(b, sh, why)) return std::string("the grammar took ") + b;
    if (!parse_share("0", sh, why) || sh.on || !parse_share("", sh, why) || sh.on || !parse_share("0:0:50:5000:1000", sh, why) || sh.on) return "the grammar's off values";
    std::string t40 = "150:50:50:5000:"; for (int i = 0; i < 40; i++) t40 += (i ? "," : "") + std::to_string(1000 + i * 10);
    if (!parse_share(t40, sh, why) || cal_of(sh, 1, 1) != 1000 || cal_of(sh, 8, 5) != 1390 || cal_of(sh, 2, 3) != 1070) return "the CAL table's cells";
    if (u_class(2999) != 1 || u_class(3000) != 2 || u_class(6999) != 2 || u_class(7000) != 3 || u_class(14999) != 3 || u_class(15000) != 4 || u_class(34999) != 4 || u_class(35000) != 5 || u_class(-1) != 3) return "the uplink classes";
    if (cell_b(0) != 1 || cell_b(9) != 8 || cell_b(4) != 4) return "the cell's B";
    // the beacon file
    const std::string bf = std::string("{\"v\":2,\"chains\":[{\"name\":\"test\",\"hash\":\"") + std::string(64, 'a') + "\",\"key\":\"" + H(key) + std::string(128, '0') + "\",\"period\":3,\"genesis\":1692803367,\"scheme\":\"" + TEST_SCHEME
        + "\",\"dst\":\"-\",\"from_t\":0,\"until_t\":0}],\"relays\":[\"http://x\"],\"k\":30,\"grid\":10,\"v_wide\":100,\"stall_s\":600,\"window_s\":7200}";
    Beacon bc = parse_beacon(bf); if (!bc.ok || bc.P.live != 100 || bc.P.K != 30) return "the beacon file: " + bc.why;
    if (parse_beacon(bf.substr(0, bf.size() - 1)).ok || parse_beacon("{\"v\":2,\"v\":2}").ok) return "the beacon file took a bad one";
    std::string bk = bf; bk.replace(bk.find("\"k\":30"), 6, "\"k\":0"); if (parse_beacon(bk).ok) return "the beacon file took k 0";
    if (verify_round(&bc, 7, test_round(key, 7)) != V_OK || verify_round(&bc, 7, test_round(key, 8)) != V_BAD) return "the test chain's check";
    // a record of each form, verified
    uint8_t seed[32]; mtid::DevKey hd, m1, m2;
    for (int i = 0; i < 32; i++) { seed[i] = (uint8_t) (i + 7); }
    mtid::ed25519_keypair(seed, hd.sk, hd.pk);
    for (int i = 0; i < 32; i++) { seed[i] = (uint8_t) (i + 70); }
    mtid::ed25519_keypair(seed, m1.sk, m1.pk);
    for (int i = 0; i < 32; i++) { seed[i] = (uint8_t) (i + 140); }
    mtid::ed25519_keypair(seed, m2.sk, m2.pk);
    for (int form = 1; form <= 2; form++) {
        Exdraw x; x.conv = std::string("\1\2\3\4\5\6\7\x08", 8); x.model = zeros(16); x.form = (uint8_t) form; x.s = std::string(32, 'S'); x.c = c_of(x.s); x.p1 = 200; x.t = 1764300000000ull;
        x.n_vh = 39000000; x.n_h = 39000000; x.e = 150; x.B = 2; x.U = 3; x.cal = 1000;
        const Endc en1 = endc_make(hd, key_of(m1), x.conv, 1, x.c, x.form, x.n_h, x.n_vh), en2 = endc_make(hd, key_of(m2), x.conv, 1, x.c, x.form, x.n_h, x.n_vh);
        if (!endc_check(en1, key_of(hd), key_of(m1), x.conv) || endc_bytes(en1).size() != 122) return "T_ENDC";
        Sent S; S.hk = key_of(hd); S.conv = x.conv; S.c = x.c; S.j = 1; S.form = x.form; S.n_h = x.n_h; S.n_vh = x.n_vh;
        const Wit w1 = wit_make(m1, key_of(hd), x.conv, en1, 39000005, 39000002, test_round(key, 39000002)), w2 = wit_make(m2, key_of(hd), x.conv, en2, 39000900, 0, zeros(48));
        Seen a1; a1.mk = key_of(m1); a1.arrival = 400; Seen a2; a2.mk = key_of(m2); a2.arrival = 800; uint64_t mm1, mm2; std::string w;
        if (classify(S, a1, wit_bytes(w1), &bc, bc.P, mm1, w) != 1 || mm1 != 39000005 || classify(S, a2, wit_bytes(w2), &bc, bc.P, mm2, w) != 2 || mm2 != 39000100) return "classify";
        Seen a3 = a1; a3.parked = true; a3.arrival = 7000; if (classify(S, a3, wit_bytes(w1), &bc, bc.P, mm1, w) != 0) return "classify after the park";
        Seen a4 = a1; a4.arrival = 7000; if (classify(S, a4, wit_bytes(w1), &bc, bc.P, mm1, w) != 3) return "classify late";
        Seen a5 = a1; a5.stranger = false; if (classify(S, a5, wit_bytes(w1), &bc, bc.P, mm1, w) != 5) return "classify own";
        std::string bad = wit_bytes(w1); bad[30] ^= 1; if (classify(S, a1, bad, &bc, bc.P, mm1, w) != 4) return "classify bad";
        const std::string blk(32, 'b'), kh = sha256("kind"), chn(32, 'c'), h16(16, 'h');
        Entry e1; e1.key = key_of(m1); e1.n_m = w1.n_m; e1.n_vm = w1.n_vm; e1.svm = w1.svm; e1.sig_w = w1.sig; e1.status = 1; e1.arrival = 400; e1.vote = vote_make(m1, key_of(hd), x.conv, blk, 0, 19, 2048, kh, chn, 190, 8, h16);
        Entry e2 = e1; e2.key = key_of(m2); e2.n_m = w2.n_m; e2.n_vm = 0; e2.svm = zeros(48); e2.sig_w = w2.sig; e2.status = 2; e2.arrival = 800; e2.vote = vote_make(m2, key_of(hd), x.conv, blk, 20, 39, 2048, kh, chn, 190, 8, h16);
        x.full = { e1, e2 };
        if (form == 1) { round_rule(x.n_h, x.full, bc.P, x.r); if (x.r != 39000130) return "the round rule"; x.chain = bc.chains[0].hash; x.sigma_r = test_round(key, x.r); }
        else { x.r = 0; x.chain = zeros(32); x.sigma_r = zeros(48); }
        x.result = decoy_of(d_of(x), t_p(x.e, x.cal)) ? 1 : 0;
        const std::string rec = exd_seal(x, hd);
        if (rec.size() != 327 + 361 * 2) return "the record's size";
        Verdict v = draw_verify(rec, &bc, nullptr, nullptr);
        if (v.exit != 0 || v.label != 1) return "draw-verify of form " + std::to_string(form) + ": exit " + std::to_string(v.exit) + " " + v.why;
        std::string r2 = rec; r2[200] ^= 1; if (draw_verify(r2, &bc, nullptr, nullptr).exit == 0) return "draw-verify took a changed record";
        Exdraw y; if (!exd_parse(rec, y, w) || exd_body(y) != exd_body(x)) return "the record's round trip";
        OpenDraw od; od.x = x; od.mono_ms = 12345; od.boot = std::string(16, 'B'); OpenDraw od2; if (!open_parse(open_bytes(od), od2) || exd_fields(od2.x, false) != exd_fields(x, false) || od2.mono_ms != 12345) return "the open draw's round trip";
        Pending p; p.c16 = x.c.substr(0, 16); p.model = x.model; p.d = d_of(x); p.drawn_at = 7; Pending p2; if (!pending_parse(pending_bytes(p), p2) || p2.d != p.d) return "the pending entry's round trip";
    }
    return "";
}

}   // namespace mtdraw
