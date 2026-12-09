// dir-meet.h: the pure parts of finding a swarm (docs\directory-spec.md 5.1 and 5.1a; plan 03's round 03.5). No clock and
// no socket: the time and every random byte are given, so the emulator (dir-emu.cpp) and mt-node run the same code.
//   meet_key      a meeting point's 20-byte key (BEP 5's info_hash): BLAKE2b-256("DNILE-MEET1" | model | first | last |
//                 region | day | i)[0..20]
//   swarm_id      BLAKE2b-256("DNILE-SWARM1" | model | first | last | region)[0..8] (03.6's frame header)
//   who_target    BLAKE2b-256("DNILE-WHO1" | the asker's key | hour): a WHO's cards are the nearest to it by XOR
//   sampled       the announce sampling: BLAKE2b-256(key | point)'s first 8 bytes (LE) mod 1000 < 1000 x min(1, 64 / R)
//   frac, n_estimate, suspect   the density check: f = XOR distance / the id space; N the median over ranks 4..16 of
//                 i / f_i of a lookup of a target the node drew itself (never the point looked up: 5.1); suspect when
//                 f_i < (i / N) / 2^8
//   QBudget       one Q an IP, two a network, 64 a search
//   q_make, q_open, a_make, a_open   the sealed Q (exactly 1,200 bytes) and its answer (at most 1,148)
//   Drbg          every random draw of a node: BLAKE2b-512 keyed with its 32-byte seed over a counter
//   daytime_regions   the search's fallback: the regions whose local time is 08:00-24:00, the nearest offset first
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>
#if __has_include("../crypto/monocypher/monocypher.h")
#include "../crypto/monocypher/monocypher.h"
#elif __has_include("monocypher/monocypher.h")
#include "monocypher/monocypher.h"   // (the Mac's flat package of mt-node: monocypher\ beside the source, as mtl3.h)
#else
#include "monocypher.h"
#endif

namespace dirmeet {

static const int POINTS = 8;              // eight daily points a (block, region)
static const int PATHS = 3;               // S/Kademlia's disjoint paths
static const int PATH_K = 8;              // each path's answer: its 8 closest unsuspected
static const int PATH_KEEP = 24;          // each path keeps 3 x 8
static const int DENS_BITS = 8;           // suspect when 2^8 times closer than its rank allows
static const int Q_MAX = 64, Q_NET_MAX = 2;   // the Q budget (C1 a)
static const size_t Q_SIZE = 1200;        // a Q is exactly this
static const size_t CARD_PUB_MAX = 1100;  // a published card (03.2)
static const size_t A_MAX = 32 + CARD_PUB_MAX + 16;   // an answer, at most 1,148 (DIR-I13: never more than the Q)
static const int ANNOUNCERS = 64;         // about 64 announcers a point
static const int INFLIGHT_MAX = 8;        // lookups in flight at once (the public DHT is shared)
static const double LOOKUP_GAP_S = 1.0;   // one new lookup a second
static const double Q_WAIT_S = 2.0;       // an address that sends no card in 2 s ...
static const double SILENT_S = 600;       // ... is not asked again for 10 minutes
static const double ANNOUNCE_S = 900;     // every 15 minutes
static const int THIN_R = 8;              // a thin swarm: fewer than 8 reachable members

inline void put_le(std::string & o, uint64_t v, int n) { for (int i = 0; i < n; i++) o.push_back((char) (v >> (8 * i))); }
inline uint64_t get_le(const uint8_t * p, int n) { uint64_t v = 0; for (int i = 0; i < n; i++) v |= (uint64_t) p[i] << (8 * i); return v; }
inline std::string b2b(const std::string & m, size_t out = 32) { uint8_t h[64]; crypto_blake2b(h, out, (const uint8_t *) m.data(), m.size()); return std::string((const char *) h, out); }

inline std::string meet_key(const std::string & model16, uint16_t first, uint16_t last, uint16_t region, uint32_t day, uint8_t i) {
    std::string m = "DNILE-MEET1"; m += model16; put_le(m, first, 2); put_le(m, last, 2); put_le(m, region, 2); put_le(m, day, 4); m.push_back((char) i);
    return b2b(m).substr(0, 20);
}
inline std::string swarm_id(const std::string & model16, uint16_t first, uint16_t last, uint16_t region) {
    std::string m = "DNILE-SWARM1"; m += model16; put_le(m, first, 2); put_le(m, last, 2); put_le(m, region, 2); return b2b(m).substr(0, 8);
}
inline std::string who_target(const std::string & asker_key, uint32_t hour) { std::string m = "DNILE-WHO1"; m += asker_key; put_le(m, hour, 4); return b2b(m); }
inline std::string key32(const std::string & k) { return k.size() == 32 ? k : b2b(k); }   // (the emulator's keys are short names: their hash stands in)
inline bool xor_closer(const std::string & t32, const std::string & a32, const std::string & b32) {   // a nearer to t than b (32 bytes each)
    for (size_t i = 0; i < 32; i++) { const uint8_t x = (uint8_t) (a32[i] ^ t32[i]), y = (uint8_t) (b32[i] ^ t32[i]); if (x != y) return x < y; }
    return false;
}
inline bool sampled(const std::string & key, const std::string & point, int R) {
    const std::string h = b2b(key + point); const uint64_t u = get_le((const uint8_t *) h.data(), 8);
    const uint64_t thr = R <= ANNOUNCERS ? 1000 : (uint64_t) (1000 * ANNOUNCERS) / (uint64_t) R;
    return u % 1000 < thr;
}

// ---- the density check (5.1)
inline double frac(const uint8_t * a, const uint8_t * b, size_t n) { double f = 0, s = 1.0 / 256; for (size_t i = 0; i < n; i++) { f += (double) (a[i] ^ b[i]) * s; s /= 256; } return f; }
inline double frac_u64(uint64_t a, uint64_t b) { return (double) (a ^ b) * (1.0 / 18446744073709551616.0); }
inline double median(std::vector<double> v) { if (v.empty()) return 0; std::sort(v.begin(), v.end()); return v[v.size() / 2]; }
// fs: the shares of the nodes that answered a lookup, ascending. One estimate of N: the median over ranks 4..16 of i / f_i;
// 0 when there are fewer than 16 (a lookup too short to say)
inline double n_estimate(const std::vector<double> & fs) {
    if (fs.size() < 16) return 0; std::vector<double> v;
    for (int i = 4; i <= 16; i++) { const double f = fs[(size_t) i - 1]; if (f > 0) v.push_back((double) i / f); }
    return median(v);
}
inline bool suspect(double f, int rank, double N) { return N > 0 && f < ((double) rank / N) / (double) (1 << DENS_BITS); }

// ---- the Q budget (C1 a): one an IP whatever the port, two a network, 64 a search
struct QBudget {
    std::set<std::string> ips; std::map<std::string, int> nets; int n = 0;
    void reset() { ips.clear(); nets.clear(); n = 0; }
    bool take(const std::string & ip, const std::string & net) {
        if (n >= Q_MAX || ips.count(ip)) return false; auto it = nets.find(net); if (it != nets.end() && it->second >= Q_NET_MAX) return false;
        ips.insert(ip); nets[net]++; n++; return true;
    }
};

// ---- every random draw of a node (BLAKE2b-512 keyed with its seed over a counter)
struct Drbg {
    uint8_t key[32] = { 0 }; uint64_t ctr = 0; uint8_t buf[64] = { 0 }; int used = 64;
    void seed(const std::string & s) { crypto_blake2b(key, 32, (const uint8_t *) s.data(), s.size()); ctr = 0; used = 64; }
    void fill(uint8_t * p, size_t n) {
        while (n > 0) {
            if (used == 64) { uint8_t c[8]; for (int i = 0; i < 8; i++) c[i] = (uint8_t) (ctr >> (8 * i)); ctr++; crypto_blake2b_keyed(buf, 64, key, 32, c, 8); used = 0; }
            const size_t k = std::min(n, (size_t) (64 - used)); memcpy(p, buf + used, k); used += (int) k; p += k; n -= k;
        }
    }
    uint64_t u64() { uint8_t b[8]; fill(b, 8); return get_le(b, 8); }
    uint64_t below(uint64_t n) { return n ? u64() % n : 0; }
    std::string bytes(size_t n) { std::string s(n, '\0'); if (n) fill((uint8_t *) &s[0], n); return s; }
    template <class T> void shuffle(std::vector<T> & v) { for (size_t i = v.size(); i > 1; i--) std::swap(v[i - 1], v[(size_t) below(i)]); }
};

// ---- the sealed Q and its answer (5.1)
inline bool bad_first(uint8_t b) { return b == 'd' || b == 'M'; }   // mt-node's door reads those as the DHT's and the link's
inline void one_time(Drbg & r, uint8_t sk[32], uint8_t pk[32]) { do { r.fill(sk, 32); crypto_x25519_public_key(pk, sk); } while (bad_first(pk[0])); }
inline std::string q_body(const std::string & model16, uint16_t first, uint16_t last, uint32_t day) { std::string b = model16; put_le(b, first, 2); put_le(b, last, 2); put_le(b, day, 4); return b; }   // 24 bytes
inline void kq_of(uint8_t kq[32], const std::string & point20, const uint8_t E[32]) {
    std::string m = "DNILE-Q1"; m += point20; m.append((const char *) E, 32); crypto_blake2b(kq, 32, (const uint8_t *) m.data(), m.size());
}
inline std::string q_make(const uint8_t e_sk[32], const std::string & point20, const std::string & body24, const std::string & pad) {
    uint8_t E[32], kq[32]; const uint8_t nonce[24] = { 0 }; crypto_x25519_public_key(E, e_sk); kq_of(kq, point20, E);
    std::string o((const char *) E, 32); o.resize(32 + 24 + 16);
    crypto_aead_lock((uint8_t *) &o[32], (uint8_t *) &o[56], kq, nonce, nullptr, 0, (const uint8_t *) body24.data(), 24);
    crypto_wipe(kq, 32); o += pad; o.resize(Q_SIZE, '\0'); return o;
}
inline bool q_open(const std::string & q, const std::string & point20, std::string & body24) {
    if (q.size() != Q_SIZE || point20.size() != 20) return false;
    uint8_t kq[32]; const uint8_t nonce[24] = { 0 }; kq_of(kq, point20, (const uint8_t *) q.data()); body24.assign(24, '\0');
    const bool ok = crypto_aead_unlock((uint8_t *) &body24[0], (const uint8_t *) q.data() + 56, kq, nonce, nullptr, 0, (const uint8_t *) q.data() + 32, 24) == 0;
    crypto_wipe(kq, 32); if (!ok) body24.clear(); return ok;
}
inline void ka_of(uint8_t ka[32], const uint8_t shared[32], const std::string & point20) {
    std::string m = "DNILE-A1"; m.append((const char *) shared, 32); m += point20; crypto_blake2b(ka, 32, (const uint8_t *) m.data(), m.size()); crypto_wipe(&m[0], m.size());
}
// the answer: H (32) | the card sealed under ka | tag (16); "" when the card is too long for the anti-amplification rule
inline std::string a_make(const uint8_t h_sk[32], const uint8_t E[32], const std::string & point20, const std::string & card) {
    if (card.empty() || card.size() > CARD_PUB_MAX) return std::string();
    uint8_t H[32], sh[32], ka[32]; const uint8_t nonce[24] = { 0 }; crypto_x25519_public_key(H, h_sk); crypto_x25519(sh, h_sk, E); ka_of(ka, sh, point20); crypto_wipe(sh, 32);
    std::string o((const char *) H, 32); o.resize(32 + card.size() + 16);
    crypto_aead_lock((uint8_t *) &o[32], (uint8_t *) &o[32 + card.size()], ka, nonce, nullptr, 0, (const uint8_t *) card.data(), card.size());
    crypto_wipe(ka, 32); return o;
}
inline bool a_open(const std::string & a, const uint8_t e_sk[32], const std::string & point20, std::string & card) {
    if (a.size() < 32 + 1 + 16 || a.size() > A_MAX) return false;
    uint8_t sh[32], ka[32]; const uint8_t nonce[24] = { 0 }; crypto_x25519(sh, e_sk, (const uint8_t *) a.data()); ka_of(ka, sh, point20); crypto_wipe(sh, 32);
    const size_t n = a.size() - 48; card.assign(n, '\0');
    const bool ok = crypto_aead_unlock((uint8_t *) &card[0], (const uint8_t *) a.data() + 32 + n, ka, nonce, nullptr, 0, (const uint8_t *) a.data() + 32, n) == 0;
    crypto_wipe(ka, 32); if (!ok) card.clear(); return ok;
}

// ---- regions (5.1; a named first step until 03.1's SS8)
inline int region_of_minutes(int m) { const int r = 13 + (m - ((m % 60 + 60) % 60)) / 60; return r < 1 ? 1 : r > 27 ? 27 : r; }
inline int local_hour(int region, double unix_s) { const long long h = (long long) std::floor(unix_s / 3600.0) + (region - 13); return (int) (((h % 24) + 24) % 24); }
inline std::vector<int> daytime_regions(int own, double unix_s, int max_n) {
    std::vector<int> v;
    for (int d = 1; d <= 26 && (int) v.size() < max_n; d++)
        for (int s = -1; s <= 1 && (int) v.size() < max_n; s += 2) { const int r = own + s * d; if (r >= 1 && r <= 27 && local_hour(r, unix_s) >= 8) v.push_back(r); }
    return v;
}
// ---- round 977 (directory-spec 5.1e: the meeting points on the IPv6 DHT, 5.1d's design as built; DIR-I118 to DIR-I121). Pure.
static const int Q6_MAX = 32;             // of a search's 64 Qs, at most 32 to IPv6 addresses (a node whose IPv4 DHT answers)
static const int ENT6_MAX = 4;            // of a search's 8 entries, at most 4 by IPv6 answers
inline bool net_is6(const std::string & net) { return net.size() >= 2 && net[0] == '6' && net[1] == ':'; }   // mt-node's network text of an IPv6 address ("6:" + its /48)
inline bool v6_global(const uint8_t ip[16]) { return (ip[0] & 0xE0) == 0x20; }                                 // 2000::/3
inline bool v6_hw(const uint8_t ip[16]) { return ip[11] == 0xff && ip[12] == 0xfe; }   // an interface id formed from a hardware number (EUI-64): the 12th and 13th bytes are ff fe
inline std::string v6_net64(const uint8_t ip[16]) { return std::string((const char *) ip, 8); }               // an address's /64: the Q budget's "one an address" on IPv6
inline std::string v6_net48(const uint8_t ip[16]) { return std::string((const char *) ip, 6); }               // its /48: the budget's network
// the stop rule (DIR-I120): on: the node has both families and its IPv4 DHT answers. n6 of the n entries came by IPv6
// answers; v4_done: every own and region-0 point was tried on IPv4 and none is in flight. Off: 5.1's rule alone.
inline bool stop6_ok(bool on, int n6, int n, bool v4_done) { return !on || n6 < n || v4_done; }
// may this address still take a Q (the budget's IPv6 half)? only6: a node with no IPv4 DHT at all (its search may spend all 64 there)
inline bool q6_room(bool only6, int q6_sent) { return only6 || q6_sent < Q6_MAX; }
// the receive rule's new case (DIR-I121): a stranger's packet on the IPv6 socket is a Q's trial only at exactly 1,200 bytes
// with a first byte neither 'd' nor 'M', and only on a node that announces on the IPv6 DHT now
inline bool q6_trial(bool announcing6, size_t n, uint8_t first) { return announcing6 && n == Q_SIZE && !bad_first(first); }
// who announces (DIR-I118): the IPv6 DHT ready, a global address not formed from a hardware number, the dial-back over IPv6
// REACHABLE within its 30 minutes for the address the node sends from now
inline bool announce6_ok(bool dht6_ready, const uint8_t ip[16], bool door6_proved, bool same_addr) { return dht6_ready && v6_global(ip) && !v6_hw(ip) && door6_proved && same_addr; }

}  // namespace dirmeet
