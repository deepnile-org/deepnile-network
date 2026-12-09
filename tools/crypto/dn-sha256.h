// dn-sha256.h: DeepNile's SHA-256 (FIPS 180-4), one copy for every program of the network (round 984).
//
// Until round 984 the same hash was written three times: tools\mt-link\mt-node.cpp (v3: the hellos' proof and the DHT
// names), tools\mt-block\mt-block.cpp (the same struct; plan 06.9b gave its add() the whole blocks straight from the
// input) and tools\mt-block\mt-draw.h (a one-shot form over a padded copy). The three differed in how they buffer their
// input and never in a digest. The struct below is mt-block.cpp's, moved here unchanged, with the two call forms the
// programs use; so every hash any program makes is byte for byte what it made before (the invariant CR-I2;
// dncrypto::sha256_selftest() checks it in every program's selftest against digests made outside this code).
// HMAC (RFC 2104) stays mt-node.cpp's: one program uses it.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace dncrypto {

struct Sha256 {
    uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    uint64_t len = 0; unsigned char b[64]; size_t n = 0;
    static uint32_t ror(uint32_t x, int r) { return (x >> r) | (x << (32 - r)); }
    void block(const unsigned char * p) {
        static const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
        uint32_t w[64];
        for (int i = 0; i < 16; i++) w[i] = (uint32_t) p[4 * i] << 24 | (uint32_t) p[4 * i + 1] << 16 | (uint32_t) p[4 * i + 2] << 8 | p[4 * i + 3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3), s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25), ch = (e & f) ^ (~e & g), t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22), mj = (a & bb) ^ (a & c) ^ (bb & c), t2 = S0 + mj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void add(const void * d, size_t m) {
        const unsigned char * p = (const unsigned char *) d; len += m;
        while (m) { if (n == 0 && m >= 64) { block(p); p += 64; m -= 64; continue; } size_t k = 64 - n < m ? 64 - n : m; memcpy(b + n, p, k); n += k; p += k; m -= k; if (n == 64) { block(b); n = 0; } }   // plan 06.9b: whole blocks straight from the input (the same digest, fewer copies)
    }
    std::string done() {
        uint64_t bits = len * 8; unsigned char x = 0x80; add(&x, 1); x = 0; while (n != 56) add(&x, 1);
        unsigned char L[8]; for (int i = 0; i < 8; i++) L[i] = (unsigned char) (bits >> (56 - 8 * i)); add(L, 8);
        std::string out(32, '\0'); for (int i = 0; i < 8; i++) for (int j = 0; j < 4; j++) out[4 * i + j] = (char) (h[i] >> (24 - 8 * j));
        return out;
    }
};
// the two call forms: mt-block.cpp's (a pointer and a length) and mt-node.cpp's and mt-draw.h's (a string of bytes)
inline std::string sha256(const void * p, size_t n) { Sha256 s; s.add(p, n); return s.done(); }
inline std::string sha256(const std::string & m) { Sha256 s; s.add(m.data(), m.size()); return s.done(); }

// CR-I2's check, pure (no file, no socket, no wait): FIPS 180-4's examples ("abc", the empty message, the 56-byte
// message of two blocks) and 1,000 times 'a'; then every length from 0 to 300 bytes (byte i of the message of length n is
// (7 i + n) mod 256), each digest folded into one (acc = SHA-256(acc | digest), from 32 zero bytes): the folded digest
// below was made by Python's hashlib, outside this code. The same messages given in pieces (1, 70, 3, 64, 129 and 7
// bytes in turn: a piece that fills the buffer, whole blocks taken straight from the input, a tail kept) must fold to
// the same digest, and both call forms must agree. "" or what failed
inline std::string sha256_selftest() {
    auto H = [](const std::string & s) { static const char * d = "0123456789abcdef"; std::string o; for (unsigned char c : s) { o += d[c >> 4]; o += d[c & 15]; } return o; };
    if (H(sha256("abc", 3)) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") return "FIPS 180-4's abc";   // a digest
    if (H(sha256(std::string())) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") return "the empty message";   // a digest
    if (H(sha256(std::string("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))) != "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") return "FIPS 180-4's two blocks";   // a digest
    if (H(sha256(std::string(1000, 'a'))) != "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3") return "1,000 times a";   // a digest
    static const size_t piece[6] = { 1, 70, 3, 64, 129, 7 };
    std::string acc(32, '\0'), acc2(32, '\0'); size_t turn = 0;
    for (size_t n = 0; n <= 300; n++) {
        std::string m(n, '\0'); for (size_t i = 0; i < n; i++) m[i] = (char) ((i * 7 + n) & 0xff);
        const std::string d1 = sha256(m);
        if (sha256(m.data(), m.size()) != d1) return "the two call forms at " + std::to_string(n) + " bytes";
        Sha256 s; for (size_t o = 0; o < n; ) { const size_t want = piece[turn++ % 6], k = want < n - o ? want : n - o; s.add(m.data() + o, k); o += k; }
        const std::string d2 = s.done();
        if (d2 != d1) return "a message of " + std::to_string(n) + " bytes given in pieces";
        acc = sha256(acc + d1); acc2 = sha256(acc2 + d2);
    }
    if (H(acc) != "e9c1cb85b033bd655ad8a25e9f27fcc5964feadd30f31b57be5c704274feaae1" || acc2 != acc) return "the lengths 0 to 300 folded";   // a digest
    return "";
}

}   // namespace dncrypto
