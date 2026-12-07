// mt-minver.h: the network's mandatory minimum protocol version (docs\update-trust-spec.md section 5b; decision 93;
// round 288). One signed statement: "from the deadline on, the minimum is N".
//   "DNV1" (4) | sequence (u64) | minimum pv (u32) | deadline (u64, unix s) | issued (u64) | signature (64)
// The signature: Ed25519 by the release key over "DNILE-MINVER1" and the 32 bytes before it. Little-endian.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include "mt-id.h"

namespace mtmv {

static const size_t STMT_BYTES = 96;
struct Stmt { uint64_t seq = 0, deadline = 0, issued = 0; uint32_t min_pv = 0; };

inline void put(std::string & s, uint64_t v, int n) { for (int i = 0; i < n; i++) s.push_back((char) (v >> (8 * i))); }
inline uint64_t get(const std::string & s, size_t o, int n) { uint64_t v = 0; for (int i = 0; i < n; i++) v |= (uint64_t) (uint8_t) s[o + i] << (8 * i); return v; }

inline std::string make(const mtid::DevKey & release, const Stmt & s) {   // the statement as it travels (96 bytes)
    std::string b = "DNV1"; put(b, s.seq, 8); put(b, s.min_pv, 4); put(b, s.deadline, 8); put(b, s.issued, 8);
    uint8_t sig[64]; mtid::ed25519_sign(sig, release.sk, release.pk, "DNILE-MINVER1" + b); b.append((const char *) sig, 64); return b;
}
// Its structure and its signature by the release key. False: nothing of it is used (MV-I1).
inline bool read(const std::string & raw, const uint8_t release_pk[32], Stmt & s) {
    if (raw.size() != STMT_BYTES || memcmp(raw.data(), "DNV1", 4) != 0) return false;
    if (!mtid::ed25519_verify((const uint8_t *) raw.data() + 32, release_pk, "DNILE-MINVER1" + raw.substr(0, 32))) return false;
    s.seq = get(raw, 4, 8); s.min_pv = (uint32_t) get(raw, 12, 4); s.deadline = get(raw, 16, 8); s.issued = get(raw, 24, 8); return true;
}
// May `n` replace `held`? (held_have false: any right statement is taken.) 1 yes; 0 not newer; -1 a lower minimum (refused, MV-I2)
inline int replaces(const Stmt & n, bool held_have, const Stmt & held) {
    if (!held_have) return 1;
    if (n.seq <= held.seq) return 0;
    if (n.min_pv < held.min_pv) return -1;
    return 1;
}

}   // namespace mtmv
