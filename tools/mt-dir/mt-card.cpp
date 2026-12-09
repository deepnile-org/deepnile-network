// mt-card: the directory's card as a tool (docs\directory-spec.md section 4a; round 287). No network in it.
//   mt-card selftest                         every failure case of the spec, every cut length, 20,000 random changes
//   mt-card rate                             this PC's proof hashes a second, and the d that costs ten minutes of one core
//   mt-card rate2 [SECONDS]                  03.3: kind 2's Argon2id evaluations a second on one core (idle: say what else ran),
//                                            the d for 480 s of one core (D_MIN_NET) and for 1 s (D_OBS_NET)
//   mt-card proof KEYFILE D                  a nonce for the key in KEYFILE (made if absent), its tries and seconds
//   mt-card proof2 KEYFILE D                 03.3: a kind-2 nonce, with all cores but one (64 MiB a thread, never into the
//                                            last 2 GB of free RAM), its tries and seconds
//   mt-card make KEYFILE OUT D [name=value ...]   a card signed by KEYFILE's key, its proof of D bits
//        seq= issued= ttl= link=HEX64 model=HEX32 split= last= width= kind= t1= t512= uplink= free= jd= asn= region=
//        cluster= addr=A.B.C.D:PORT (up to 8) addr6=HEX32:PORT next=KEYHEX64:MS (up to 8) owner=KEYFILE relay= version=
//        x=TYPE:HEX (a field this version does not know) pkind=1|2 (03.3: the proof's kind; 1 by default)
//        srelays=HEX (v9.3k, link-path-spec 19a: field 17 as mt-node's `srelays` answers it; empty: no field)
//        commit=P,S,N,T (plan 05.2, member-offer-spec 13: field 19, places, state 0-2, notice seconds, since)
//        line=F,MB (plan 03.8 / 05.3, member-offer-spec 16: field 16, flags (1 metered), the day's commitment in MB)
//        disk=MODELHEX:FIRST:LAST:WIDTH:SECONDS (the audit's finding 10, directory-spec 15.1: field 20, a part on disk; up to 8)
//   mt-card show FILE                        its fields (structure only: nothing is checked)
//   mt-card check FILE D_MIN [NOW [KIND_MIN]]   "OK ..." (exit 0) or "REFUSED: why" (exit 1); KIND_MIN 1 by default
//   mt-card cmp NEW HELD                     step 5: "newer" | "same" | "older" | "two cards with one number"
//   mt-card owner new KEYFILE RECOVERYOUT    03.11 (directory-spec 3b): the owner key (made if absent), its recovery key (made once,
//                                            its seed never printed) and KEYFILE.ownrec; owner pair OWNERKEY DEVICEKEYHEX OUT (the
//                                            device's .owner: field 13 and the OWNREC); owner revoke ...; owner succeed ...; owner check
//   mt-card twice A B OUT                    03.3 (directory-spec 3a.4): the TWICE of two card files of one key, one block, one
//                                            sequence (refused otherwise); twice-check FILE [D_MIN [KIND_MIN]]: "OK key ..." or "REFUSED: why"
//   mt-card minver make KEYFILE OUT SEQ MIN DEADLINE [ISSUED]   the network's minimum-version statement (update-trust-spec 5b),
//                                            signed by KEYFILE's key (the release key), written as hex text
//   mt-card minver show FILE RELEASEKEYHEX   its fields, or "REFUSED" (exit 1)
//   mt-card --version                        the tool's version (round 521, open item G.6): the selftest's line ends with it too
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>
#include <thread>
#include <vector>
#include "mt-card.h"
#ifndef _WIN32
#include <unistd.h>
#endif
#include "../mt-block/mt-minver.h"   // round 288: the network's minimum-version statement

using namespace mtcard;
static const char * const MT_CARD_VERSION = "mt-card r984 (mt-id.h E.9 (e))";   // round 984: built on tools\crypto's one random source (dn-random.h) through mt-id.h, whose bounded Linux keyring calls (E.9 (e), open item G.49 (c)) the version now names; nothing of the tool itself changed     // round 521 (open item G.6): the version, the round of its build (a new binary, a new name and a new version)

static std::string read_file(const char * p) { std::string s; if (FILE * f = fopen(p, "rb")) { char b[4096]; size_t n; while ((n = fread(b, 1, sizeof b, f)) > 0) s.append(b, n); fclose(f); } return s; }
static bool write_file(const char * p, const std::string & s) { FILE * f = fopen(p, "wb"); if (!f) return false; const bool ok = fwrite(s.data(), 1, s.size(), f) == s.size(); fclose(f); return ok; }
static std::string unhex_s(const std::string & h) { std::string o(h.size() / 2, '\0'); if (h.size() % 2 || !mtid::unhex(h, (uint8_t *) &o[0], o.size())) return std::string(); return o; }
static double secs() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
// 03.3: free RAM in bytes (the drive's rule: a kind-2 search never takes the last 2 GB: 64 MiB a thread)
static double free_ram() {
#ifdef _WIN32
    MEMORYSTATUSEX m; m.dwLength = sizeof m; return GlobalMemoryStatusEx(&m) ? (double) m.ullAvailPhys : 0.0;
#else
    const long pg = sysconf(_SC_AVPHYS_PAGES), sz = sysconf(_SC_PAGESIZE); return pg > 0 && sz > 0 ? (double) pg * (double) sz : 0.0;
#endif
}
// a kind-2 proof with all cores but one, each thread its own 64 MiB work area (nonces i, i + T, i + 2T, ...)
static uint64_t proof2_search(const uint8_t key[32], int d, uint8_t nonce[8], int & threads) {
    const int hw = (int) std::thread::hardware_concurrency(); int T = hw > 1 ? hw - 1 : 1;
    const double room = free_ram() - 2.0 * 1024 * 1024 * 1024; const int by_ram = room > 0 ? (int) (room / (double) PROOF2_WORK) : 0;
    if (T > by_ram) T = by_ram; if (T < 1) T = 1;
    threads = T; std::atomic<bool> found{ false }; std::atomic<uint64_t> tries{ 0 }, best{ UINT64_MAX };
    std::vector<std::thread> v;
    for (int i = 0; i < T; i++) v.emplace_back([&, i]() {
        void * w = malloc(PROOF2_WORK); if (!w) return;
        uint8_t n[8];
        for (uint64_t k = (uint64_t) i; !found.load(); k += (uint64_t) T) {
            for (int j = 0; j < 8; j++) n[j] = (uint8_t) (k >> (8 * j));
            tries++;
            if (proof2_ok(key, n, d, w)) { uint64_t b = best.load(); while (k < b && !best.compare_exchange_weak(b, k)) {} found = true; }
        }
        free(w);
    });
    for (auto & t : v) t.join();
    const uint64_t k = best.load(); if (k == UINT64_MAX) return 0;
    for (int j = 0; j < 8; j++) nonce[j] = (uint8_t) (k >> (8 * j));
    return tries.load();
}

static Card sample(const mtid::DevKey & k, int d, uint64_t seq, uint64_t issued) {
    Card c; uint8_t nonce[8]; proof_make(k.pk, d, nonce);
    c.f[F_KEY] = std::string((const char *) k.pk, 32);
    c.f[F_LINK] = std::string(32, '\x11');
    c.f[F_PROOF] = std::string((const char *) nonce, 8) + std::string(1, (char) d);
    c.f[F_SEQ] = f_u(seq, 8); c.f[F_TIME] = f_time(issued, 300);
    c.f[F_BLOCK] = std::string(16, '\xab') + f_u(25, 2) + f_u(39, 2) + f_u(2048, 4);
    c.f[F_KIND] = "CUDA0 NVIDIA GeForce RTX 4060 | mt-block v2.23 | chunks 64";
    c.f[F_MEASURED] = f_f32(5.6f) + f_f32(128.0f) + f_u(20000, 4);
    c.f[F_ROOM] = f_u(4, 1) + f_u(0, 1); c.f[F_WHERE] = f_u(64512, 4) + f_u(3, 2) + f_u(17, 2);
    c.f[F_ADDRS] = std::string("\x04\xc0\x00\x02\x07", 5) + f_u(41000, 2) + std::string(1, '\x06') + std::string(16, '\x20') + f_u(41001, 2);
    c.f[F_NEXT] = std::string(32, '\x33') + f_u(12, 2);
    c.f[F_RELAY] = f_u(4000, 4); c.f[F_VERSION] = f_u(1, 4);
    return c;
}

static int selftest() {
    int fails = 0; auto must = [&](bool ok, const char * what) { if (!ok) { fails++; printf("  FAIL: %s\n", what); } };
    must(mtid::selftest(), "Ed25519 (RFC 8032) and the session keys");
    mtid::DevKey k, other, owner; mtid::load_key(nullptr, k); mtid::load_key(nullptr, other); mtid::load_key(nullptr, owner);
    const int D = 8; const uint64_t now = 1794000000ull;
    Card c = sample(k, D, 7, now - 10); c.f[F_OWNER] = owner_field(owner, k.pk); c.f[200] = "a field of a later version";
    const std::string w = seal(c, k); Card r;
    must(check(w, r, D, now).empty(), "a right card passes");
    must(r.f == c.f && body(r) + w.substr(w.size() - 64) == w, "what is read is what was written, and it spells the same bytes (CARD-I3)");
    must(has(r, 200) && fld(r, 200) == "a field of a later version", "a type this version does not know is kept");
    {   // round 974 (link-spec 15b): field 21, the store door: read only as two bytes that are not 0; any other form is no door, and the card still passes
        must(store_door(r) == 0, "a card with no field 21 names no store door");
        Card s = c; s.f[F_STORE] = f_u(45400, 2); Card q; must(check(seal(s, k), q, D, now).empty() && store_door(q) == 45400, "field 21: the store door read back");
        s.f[F_STORE] = f_u(45400, 3); must(check(seal(s, k), q, D, now).empty() && store_door(q) == 0, "a field 21 of three bytes: no store door, the card still passes (SP-I7)");
        s.f[F_STORE] = f_u(0, 2); must(check(seal(s, k), q, D, now).empty() && store_door(q) == 0, "a field 21 naming port 0: no store door");
        s.f[F_STORE] = std::string(); must(check(seal(s, k), q, D, now).empty() && store_door(q) == 0, "an empty field 21: no store door");
        must(F_STORE > F_DISK && F_STORE == 21, "field 21 is the highest type this version names");
    }
    // every byte changed, every cut length, one byte more: none passes (CARD-I1, CARD-I4)
    size_t passed = 0;
    for (size_t i = 0; i < w.size(); i++) for (int b = 0; b < 8; b += 7) { std::string x = w; x[i] = (char) (x[i] ^ (1 << b)); Card t; if (check(x, t, D, now).empty()) passed++; else if (!t.f.empty()) passed += 1000; }
    must(passed == 0, "a card with any one bit changed is refused, and nothing of it is kept (CARD-I2)");
    passed = 0; for (size_t n = 0; n < w.size(); n++) { Card t; if (check(w.substr(0, n), t, D, now).empty()) passed++; }
    { Card t; if (check(w + "x", t, D, now).empty()) passed++; }
    must(passed == 0, "a cut card, at every length, and a card with a byte more are refused");
    // the failure cases of the spec, one by one (each signed again by the key, so only the named fault is there)
    auto why4 = [&](Card x, const mtid::DevKey & by, int dmin, uint64_t t) { Card o; return check(seal(x, by), o, dmin, t); };
    auto why = [&](Card x, const mtid::DevKey & by) { return why4(x, by, D, now); };
    { Card x = c; x.f.erase(F_SEQ); must(why(x, k) == "a required field is missing", "a required field missing"); }
    { Card x = c; x.f[F_TIME] = f_time(now - 10, 3601); must(why(x, k) == "a time to live over 3600 s", "a time to live over 3600"); }   // plan 03.7 (5b, M4): TTL_MAX 3,600
    { Card x = c; x.f[F_TIME] = f_time(now - 10, 3600); must(why(x, k).empty(), "a time to live of 3600 s taken"); }
    { Card x = c; std::string a; for (int i = 0; i < 9; i++) a += std::string("\x04\x0a\x00\x00\x01", 5) + f_u(1000 + i, 2); x.f[F_ADDRS] = a; must(why(x, k) == "more than 8 addresses", "9 addresses"); }
    { Card x = c; x.f[F_ADDRS] = std::string("\x05\x0a\x00\x00\x01\x00\x00", 7); must(!why(x, k).empty(), "an address of an unknown family"); }
    { Card x = c; x.f[F_NEXT] = std::string(33, '\x01'); must(!why(x, k).empty(), "a next-block list that is not whole entries"); }
    { Card x = c; x.f[F_KIND] = std::string(181, 'k'); must(why(x, k) == "a kind longer than 180 bytes", "a kind of 181 bytes (plan 05.2: 180 at most)"); }
    {   // plan 03.8 / 05.3 (member-offer-spec 16): field 16, the line: 5 bytes, one spelling (m11)
        Card x = c; x.f[F_LINE] = f_u(1, 1) + f_u(128, 4); Card t;
        must(check(seal(x, k), t, D, now).empty() && get(fld(t, F_LINE), 1, 4) == 128, "field 16 of 5 bytes passes, read back");
        for (size_t n : { (size_t) 4, (size_t) 6 }) { Card y = c; y.f[F_LINE] = std::string(n, '\x01'); must(why(y, k) == "a field of the wrong size", n == 4 ? "field 16 of 4 bytes refused" : "field 16 of 6 bytes refused"); }
    }
    {   // plan 05.2 (member-offer-spec 13): field 19, the commitment: 8 bytes, one spelling
        Card x = c; x.f[F_COMMIT] = f_u(3, 1) + f_u(2, 1) + f_u(120, 2) + f_u(now - 5, 4); Card t;
        must(check(seal(x, k), t, D, now).empty() && fld(t, F_COMMIT) == x.f[F_COMMIT] && get(fld(t, F_COMMIT), 2, 2) == 120, "field 19 of 8 bytes passes, read back");
        for (size_t n : { (size_t) 7, (size_t) 9 }) { Card y = c; y.f[F_COMMIT] = std::string(n, '\x01'); must(why(y, k) == "a field of the wrong size", n == 7 ? "field 19 of 7 bytes refused" : "field 19 of 9 bytes refused"); }
    }
    {   // the audit's finding 10 (directory-spec 15.1): field 20, the parts on disk: 26 x n, n 1-8
        const std::string e1 = std::string(16, '\x07') + f_u(10, 2) + f_u(19, 2) + f_u(4096, 4) + f_u(12, 2);
        Card x = c; x.f[F_DISK] = e1 + e1; Card t; must(check(seal(x, k), t, D, now).empty() && fld(t, F_DISK) == x.f[F_DISK], "field 20 of two 26-byte entries passes, read back");
        { Card y = c; y.f[F_DISK] = e1.substr(0, 25); must(!why(y, k).empty(), "field 20 of 25 bytes refused"); }
        { Card y = c; std::string n9; for (int i = 0; i < 9; i++) n9 += e1; y.f[F_DISK] = n9; must(!why(y, k).empty(), "field 20 of 9 entries refused"); }
        { Card y = c; y.f[F_DISK] = std::string(16, '\0') + e1.substr(16); must(!why(y, k).empty(), "a part on disk with a zero model refused"); }
        { Card y = c; y.f[F_DISK] = std::string(16, '\x07') + f_u(19, 2) + f_u(10, 2) + f_u(4096, 4) + f_u(12, 2); must(!why(y, k).empty(), "a part on disk whose first layer is after its last refused"); }
    }
    { Card x = c; x.f[F_LINK] = std::string(31, '\x11'); must(why(x, k) == "a field of the wrong size", "a link key of 31 bytes"); }
    must(why4(c, k, D + 12, now) == "its proof is weaker than the network asks", "a proof weaker than the minimum");
    { Card x = c; uint8_t n2[8]; uint64_t s = 0; for (;;) { for (int i = 0; i < 8; i++) n2[i] = (uint8_t) (s >> (8 * i)); if (!proof_ok(k.pk, n2, D)) break; s++; }
      x.f[F_PROOF] = std::string((const char *) n2, 8) + std::string(1, (char) D); must(why(x, k) == "its proof is false", "a nonce that does not give the zero bits"); }
    must(why(c, other) == "its signature is wrong", "a card signed by another key");
    { Card x = c; x.f[F_OWNER] = owner_field(owner, other.pk); must(why(x, k) == "the owner's signature is wrong", "an owner's signature over another device's key"); }
    must(why4(c, k, D, now + 291) == "expired" && why4(c, k, D, now + 289).empty(), "expired at issued + time to live, not before");
    { Card x = c; x.f[F_TIME] = f_time(now + 121, 300); must(!why(x, k).empty(), "issued 121 s ahead: refused"); x.f[F_TIME] = f_time(now + 119, 300); must(why(x, k).empty(), "issued 119 s ahead: taken"); }
    // the structure's faults, built by hand (a signature cannot matter: step 1 fails first)
    auto raw = [&](const std::string & fields) { std::string b = "DNC1"; put(b, 6 + fields.size() + 64, 2); b += fields + std::string(64, '\0'); return b; };
    auto fl = [&](uint8_t t, const std::string & v) { std::string s(1, (char) t); put(s, v.size(), 2); return s + v; };
    const std::string need = fl(F_KEY, std::string(32, 'k')) + fl(F_PROOF, std::string(9, '\0')) + fl(F_SEQ, f_u(1, 8)) + fl(F_TIME, f_time(now, 60));
    { Card t; must(parse(raw(need), t).empty(), "the smallest card's structure passes"); }
    { Card t; must(parse(raw(fl(F_PROOF, std::string(9, '\0')) + fl(F_KEY, std::string(32, 'k')) + fl(F_SEQ, f_u(1, 8)) + fl(F_TIME, f_time(now, 60))), t) == "fields out of order, or one twice", "fields out of order"); }
    { Card t; must(parse(raw(need + fl(F_TIME, f_time(now, 60))), t) == "fields out of order, or one twice", "a field twice"); }
    { Card t; std::string x = raw(need); x[4] = (char) (x[4] + 1); must(parse(x, t) == "its length field is not its length", "a wrong length field"); }
    { Card t; std::string f2 = need + std::string(1, (char) 99) + f_u(5000, 2); must(parse(raw(f2), t) == "a field longer than the card", "a field's length that points outside the card"); }
    { Card t; must(parse(raw(need + fl(99, std::string(1100, 'z'))), t) == "longer than 1200 bytes", "a card over 1200 bytes"); }
    { Card t; must(parse(std::string("DNC2") + raw(need).substr(4), t) == "not a card (its first bytes)", "another magic"); }
    // step 5
    Card c8 = c; c8.f[F_SEQ] = f_u(8, 8); Card c7b = c; c7b.f[F_KIND] = "another kind"; Card p7, p8, p7b; const std::string w8 = seal(c8, k), w7b = seal(c7b, k);
    must(check(w8, p8, D, now).empty() && check(w7b, p7b, D, now).empty(), "the cards of step 5 pass");
    must(newer(w8, p8, w, r) == 1 && newer(w, r, w8, p8) == -1 && newer(w, r, w, r) == 0 && newer(w7b, p7b, w, r) == -2, "newer, older, the same again, two cards with one number");
    {   // 03.3 (directory-spec 3a.4): the TWICE: two real cards of one key, one block, one sequence pass; each bad case refused;
        // 1,000 random byte changes never pass a wrong one
        const std::string ev = twice_make(w, w7b); std::string key;
        must(twice_check(ev, key, D).empty() && key == std::string((const char *) k.pk, 32), "a TWICE of two cards of one key, one block, one sequence passes and names the key");
        must(twice_check(twice_make(w, w), key, D) == "its two cards are the same bytes", "a TWICE of one card twice refused");
        { Card o2 = sample(other, D, 7, now - 10); const std::string wo = seal(o2, other);   // (its own proof; one sequence, one block)
          must(twice_check(twice_make(w, wo), key, D) == "its two cards are of two keys", "a TWICE of two keys refused"); }
        must(twice_check(twice_make(w, w8), key, D) == "its two cards carry two sequences", "a TWICE of two sequences refused");
        { Card b2 = c7b; b2.f[F_BLOCK] = std::string(16, '\xab') + f_u(40, 2) + f_u(59, 2) + f_u(2048, 4); const std::string wb = seal(b2, k);
          must(twice_check(twice_make(w, wb), key, D) == "its two cards are not of the same block", "a TWICE of two blocks refused (M5)"); }
        { Card s1 = c, s2 = c7b; s1.f.erase(F_BLOCK); s2.f.erase(F_BLOCK); must(twice_check(twice_make(seal(s1, k), seal(s2, k)), key, D) == "a card without a block (only a member's cards make a TWICE)", "a TWICE of observer cards refused"); }
        must(twice_check(ev, key, D + 12) == "card A: its proof is weaker than the network asks", "a TWICE under the minimum d refused");
        must(twice_check(ev.substr(0, ev.size() - 1), key, D) != "" && twice_check(ev + "x", key, D) != "" && twice_check("DNTW2" + ev.substr(5), key, D) != "", "a TWICE cut, longer, or of another magic refused");
        size_t wrong = 0; uint64_t r2 = 0x9e3779b97f4a7c15ull;
        for (int i = 0; i < 1000; i++) { r2 ^= r2 << 13; r2 ^= r2 >> 7; r2 ^= r2 << 17; std::string x = ev; const size_t at = (size_t) (r2 % x.size()); x[at] = (char) (x[at] ^ (1 + (r2 >> 32) % 255)); std::string k2; if (twice_check(x, k2, D).empty()) wrong++; }
        must(wrong == 0, "1,000 random byte changes of a TWICE: none passes");
    }
    {   // 03.11 (directory-spec 3b): the owner key: each message right passes; a changed byte, another key, another owner, a replay
        // with another nonce or to another session refused; a decoy and a real OWNP have one length
        mtid::DevKey ow2, rec, rec2, head, member, stranger; for (mtid::DevKey * x : { &ow2, &rec, &rec2, &head, &member, &stranger }) mtid::load_key(nullptr, *x);
        const std::string O((const char *) owner.pk, 32), O2((const char *) ow2.pk, 32), HD((const char *) head.pk, 32), MD((const char *) member.pk, 32);
        std::string a1, a2; uint64_t u = 0;
        const std::string orec = ownrec_make(owner, rec.pk, now);
        must(orec.size() == OWNREC_B && ownrec_check(orec, a1, a2).empty() && a1 == O && a2 == std::string((const char *) rec.pk, 32), "an OWNREC made is the OWNREC read");
        { std::string x = orec; x[40] ^= 1; must(!ownrec_check(x, a1, a2).empty(), "an OWNREC with a byte changed refused"); }
        const std::string ask = ownask_make(member, O);
        must(ask.size() == OWNASK_B && ownask_check(ask, O, a1).empty() && a1 == MD, "an OWNASK to its owner taken"); must(!ownask_check(ask, O2, a1).empty(), "an OWNASK read by another owner refused");
        const std::string fh = owner_field(owner, head.pk), fm = owner_field(owner, member.pk), fs = owner_field(ow2, stranger.pk);
        must(owner_field_check(fm, MD, a1).empty() && a1 == O && !owner_field_check(fm, HD, a1).empty(), "field 13 checked over its device key only");
        const std::string rv = revoke_make(owner, MD, now);
        must(rv.size() == REVOKE_B && revoke_check(rv, a1, a2, u).empty() && a1 == O && a2 == MD && u == now, "a REVOKE made is the REVOKE read");
        { std::string x = rv; x[50] ^= 1; must(!revoke_check(x, a1, a2, u).empty(), "a REVOKE with a byte changed refused"); }
        const std::string rv2 = revoke_make(owner, HD, now + 1);
        must(revokes_hash({ rv, rv2 }) == revokes_hash({ rv2, rv, rv }) && revokes_hash({ rv }) != revokes_hash({ rv, rv2 }) && revokes_hash({}).size() == 16, "the revokes' hash: one list, one hash, in any order");
        {   // directory-spec 3b.9 (mt-node v9.8m): the device records and a removal that arrived
            DevRec dr; const std::string nm = "\xd9\x84\xd8\xa7\xd8\xa8", sy = "Windows 11";
            const std::string d1 = devrec_make(owner, MD, 1, now, 0, nm, sy), dh = devrec_make(owner, HD, 1, now, DEVREC_HOME, "", "");
            must(d1.size() == DEVREC_MIN_B + nm.size() + sy.size() && devrec_check(d1, dr).empty() && dr.owner == O && dr.device == MD && dr.seq == 1 && dr.since == now && dr.flags == 0 && dr.name == nm && dr.system == sy, "a DEVREC made is the DEVREC read");
            must(dh.size() == DEVREC_MIN_B && devrec_check(dh, dr).empty() && dr.flags == DEVREC_HOME && dr.name.empty() && dr.system.empty(), "a DEVREC with the home flag and no name: 148 bytes");
            must(devrec_make(owner, MD, 1, now, 0, std::string(64, 'a'), std::string(32, 'b')).size() == DEVREC_MAX_B, "the longest DEVREC: 244 bytes");
            { bool all = true; for (size_t i = 0; i < d1.size(); i++) { std::string x = d1; x[i] ^= 1; if (devrec_check(x, dr).empty()) all = false; } must(all && dr.device.empty(), "a DEVREC with any byte changed refused, nothing of it kept"); }
            must(devrec_check(devrec_make(ow2, MD, 1, now, 0, nm, sy), dr).empty() && dr.owner == O2 && dr.owner != O, "a DEVREC of another owner names that owner (the holder's check)");
            { std::string x = d1.substr(0, d1.size() - 64); x[81] = 2; must(!devrec_check(x + own_sig(owner, "DNILE-DEVREC1", x), dr).empty() && devrec_make(owner, MD, 1, now, 2, nm, sy).empty(), "a DEVREC with a set flag bit other than 0 refused, though signed"); }
            { std::string b = "DNOD1"; b.append((const char *) owner.pk, 32); b += MD; put(b, 1, 4); put(b, now, 8); b.push_back('\0'); b.push_back('\3'); b += "a\nb"; b.push_back('\0');
              must(!devrec_check(b + own_sig(owner, "DNILE-DEVREC1", b), dr).empty() && devrec_make(owner, MD, 1, now, 0, "a\nb", "").empty() && devrec_make(owner, MD, 1, now, 0, "a\x7f", "").empty(), "a DEVREC whose name holds a control byte refused, though signed"); }
            { std::string b = "DNOD1"; b.append((const char *) owner.pk, 32); b += MD; put(b, 1, 4); put(b, now, 8); b.push_back('\0'); b.push_back((char) 65); b += std::string(65, 'a'); b.push_back('\0');
              must(!devrec_check(b + own_sig(owner, "DNILE-DEVREC1", b), dr).empty() && devrec_make(owner, MD, 1, now, 0, std::string(65, 'a'), "").empty() && devrec_make(owner, MD, 1, now, 0, "", std::string(33, 'a')).empty(), "65 bytes of name and 33 of system refused, though signed"); }
            must(devrec_make(owner, MD, 1, now, 0, "\xc0\xaf", "").empty() && devrec_make(owner, MD, 1, now, 0, "\xed\xa0\x80", "").empty() && devrec_make(owner, MD, 1, now, 0, "\xd9", "").empty() && devrec_make(owner, MD, 0, now, 0, "", "").empty(), "a name that is not UTF-8 and the sequence 0 refused");
            must(devrec_text_fit("a\tb\x7f", 64) == "a b " && devrec_text_fit(std::string(63, 'a') + "\xd9\x84", 64) == std::string(63, 'a') && devrec_text_fit("ab\xc0\xaf" "cd", 64) == "ab" && devrec_text_fit(std::string(40, 'x'), 32).size() == 32, "a name fitted: a control byte a space, cut at the last whole character within the limit");
            must(devrec_newer(2, 1) == 1 && devrec_newer(2, 2) == 0 && devrec_newer(1, 2) == -1, "of two DEVRECs of one device the higher sequence replaces, the same is kept, a lower is dropped");
            const std::string h1 = devs_hash({ { MD, 1 }, { HD, 1 } }, {});
            must(h1.size() == 16 && h1 == devs_hash({ { HD, 1 }, { MD, 1 } }, {}) && h1 != devs_hash({ { MD, 2 }, { HD, 1 } }, {}) && h1 != devs_hash({ { MD, 1 } }, {}) && h1 != devs_hash({ { MD, 1 }, { HD, 1 } }, { MD }) && devs_hash({}, { MD, HD }) == devs_hash({}, { HD, MD, MD }), "devs: equal sets in any order one hash, another after a rename, a record less or a GONE more");
            const std::string rvd = revoke_make(owner, MD, now), gn = gone_make(member, rvd); std::string go, gd; uint64_t gf = 0;
            must(gn.size() == GONE_B && gone_check(gn, go, gd, gf).empty() && go == O && gd == MD && gf == now, "a GONE made is the GONE read");
            { bool all = true; for (size_t i = 0; i < gn.size(); i++) { std::string x = gn; x[i] ^= 1; if (gone_check(x, go, gd, gf).empty()) all = false; } must(all, "a GONE with any byte changed refused"); }
            must(!gone_check(gone_make(head, rvd), go, gd, gf).empty() && !gone_check(rvd + own_sig(member, "DNILE-REVOKE1", rvd), go, gd, gf).empty() && gone_make(member, rvd.substr(1)).empty(), "a GONE signed by another device than its REVOKE names, or under another domain, refused");
        }
        {   // directory-spec 3b.10 (mt-node v9.8n): FRIEND, UNFRIEND, FRDEV, FRLAB, the offer, the digest and the sums
            const mtid::DevKey & lo = O < O2 ? owner : ow2; const mtid::DevKey & hi = O < O2 ? ow2 : owner; const std::string LO = O < O2 ? O : O2, HI = O < O2 ? O2 : O;
            std::string fa, fb; uint64_t fm = 0;
            const std::string body = friend_body(HI, LO, now), half = friend_sign1(lo, body), full = friend_sign2(hi, half);
            must(body.size() == FRIEND_BODY_B && body == friend_body(LO, HI, now) && friend_body(O, O, now).empty() && half.size() == FRIEND_HALF_B && full.size() == FRIEND_B, "a FRIEND's body names the lower key first, either way it is asked; 77, 141 and 205 bytes");
            must(friend_half_check(half, fa, fb, fm).empty() && fa == LO && fb == HI && fm == now && friend_check(full, fa, fb, fm).empty() && fa == LO && fb == HI && fm == now, "a FRIEND made is the FRIEND read");
            must(friend_sign1(hi, body).empty() && friend_sign2(lo, half).empty() && !friend_check(half + own_sig(lo, "DNILE-FRIEND1", half), fa, fb, fm).empty() && !friend_check(half, fa, fb, fm).empty(), "the higher key never signs first, the lower never second; one signature is no FRIEND (ECO-I10)");
            { bool all = true; for (size_t i = 0; i < full.size(); i++) { std::string x = full; x[i] ^= 1; if (friend_check(x, fa, fb, fm).empty()) all = false; } must(all && fa.empty(), "a FRIEND with any byte changed refused, nothing of it kept"); }
            { std::string sw = "DNFR1" + HI + LO; put(sw, now, 8); const std::string h2 = sw + own_sig(hi, "DNILE-FRIEND1", sw); must(!friend_half_check(h2, fa, fb, fm).empty() && !friend_check(h2 + own_sig(lo, "DNILE-FRIEND1", h2), fa, fb, fm).empty(), "a FRIEND whose keys are out of order refused, though signed by both"); }
            std::string us, uo; uint64_t ut = 0; const std::string un = unfriend_make(owner, O2, now + 9);
            must(un.size() == UNFRIEND_B && unfriend_check(un, us, uo, ut).empty() && us == O && uo == O2 && ut == now + 9 && unfriend_make(owner, O, now).empty(), "an UNFRIEND made is the UNFRIEND read; never of one's own key");
            { bool all = true; for (size_t i = 0; i < un.size(); i++) { std::string x = un; x[i] ^= 1; if (unfriend_check(x, us, uo, ut).empty()) all = false; } must(all, "an UNFRIEND with any byte changed refused"); }
            { std::string b = "DNFU1" + O + O2; put(b, now, 8); must(!unfriend_check(b + own_sig(ow2, "DNILE-UNFRIEND1", b), us, uo, ut).empty() && !unfriend_check(b + own_sig(owner, "DNILE-FRIEND1", b), us, uo, ut).empty(), "an UNFRIEND signed by the other key, or under another domain, refused"); }
            std::string dow; uint32_t dsq = 0; std::vector<std::string> dvs; uint64_t dt = 0; const std::string fd = frdev_make(owner, 3, { MD, HD }, now);
            must(fd.size() == FRDEV_MIN_B + 64 && frdev_check(fd, dow, dsq, dvs, dt).empty() && dow == O && dsq == 3 && dvs.size() == 2 && dvs[0] == MD && dvs[1] == HD && dt == now, "an FRDEV made is the FRDEV read");
            must(frdev_make(owner, 1, {}, now).size() == FRDEV_MIN_B && frdev_check(frdev_make(owner, 1, {}, now), dow, dsq, dvs, dt).empty() && dvs.empty() && frdev_make(owner, 0, { MD }, now).empty() && frdev_make(owner, 1, { MD.substr(1) }, now).empty(), "an FRDEV of no device: 115 bytes; the sequence 0 and a short key refused");
            must(frdev_check(frdev_make(owner, 1, std::vector<std::string>(256, MD), now), dow, dsq, dvs, dt).empty() && dvs.size() == 256 && frdev_make(owner, 1, std::vector<std::string>(257, MD), now).empty(), "an FRDEV of 256 devices read, of 257 not made (the wire's bound)");
            { bool all = true; for (size_t i = 0; i < fd.size(); i++) { std::string x = fd; x[i] ^= 1; if (frdev_check(x, dow, dsq, dvs, dt).empty()) all = false; } must(all && dvs.empty(), "an FRDEV with any byte changed refused, nothing of it kept"); }
            { std::string x = fd.substr(0, fd.size() - 64 - 8); x += HD; put(x, now, 8); must(!frdev_check(x + fd.substr(fd.size() - 64), dow, dsq, dvs, dt).empty(), "an FRDEV with a device added after its count refused"); }
            std::string lw, lf, ln; uint32_t lq = 0; const std::string nm2 = "\xd8\xb5\xd8\xa7\xd8\xad\xd8\xa8", fl = frlab_make(owner, O2, 2, nm2);
            must(fl.size() == FRLAB_MIN_B + nm2.size() && frlab_check(fl, lw, lf, lq, ln).empty() && lw == O && lf == O2 && lq == 2 && ln == nm2 && frlab_make(owner, O2, 1, "").size() == FRLAB_MIN_B, "an FRLAB made is the FRLAB read; an empty name 138 bytes");
            must(frlab_make(owner, O2, 1, std::string(65, 'a')).empty() && frlab_make(owner, O2, 1, "a\nb").empty() && frlab_make(owner, O2, 1, "\xc0\xaf").empty() && frlab_make(owner, O2, 0, "a").empty() && frlab_make(owner, O2, 1, std::string(64, 'a')).size() == FRLAB_MIN_B + 64, "65 bytes of name, a control byte, a name that is not UTF-8 and the sequence 0 refused; 64 bytes taken");
            { bool all = true; for (size_t i = 0; i < fl.size(); i++) { std::string x = fl; x[i] ^= 1; if (frlab_check(x, lw, lf, lq, ln).empty()) all = false; } must(all, "an FRLAB with any byte changed refused"); }
            { std::string b = "DNFL1" + O + O2; put(b, 1, 4); b.push_back((char) 3); b += "a\tb"; must(!frlab_check(b + own_sig(owner, "DNILE-FRLAB1", b), lw, lf, lq, ln).empty(), "an FRLAB whose name holds a control byte refused, though signed"); }
            const std::string h1(32, '\x31'), h2(32, '\x32'), of = froffer_make(owner, orec, MD, h1); std::string oo, od;
            must(of.size() == FROFFER_B && froffer_check(of, h1, oo, od).empty() && oo == O && od == MD && !froffer_check(of, h2, oo, od).empty() && oo.empty() && froffer_make(owner, orec, MD, h1.substr(1)).empty(), "an FR_OFFER checks under its own session's hash and under no other's (a replay in another session)");
            must(!froffer_check(orec + MD + own_sig(ow2, "DNILE-FROFFER1", orec + MD + h1), h1, oo, od).empty() && !froffer_check(orec + MD + own_sig(owner, "DNILE-OWNREC1", orec + MD + h1), h1, oo, od).empty() && !froffer_check(orec + HD + of.substr(OWNREC_B + 32), h1, oo, od).empty(), "an FR_OFFER signed by another owner than its OWNREC's, under another domain, or with another device key, refused");
            must(fr_digest(1, 0, 0, 0).size() == 8 && fr_digest(1, 0, 0, 0) != fr_digest(2, 0, 0, 0) && fr_digest(1, 0, 0, 0) != fr_digest(1, 1, 0, 0) && fr_digest(1, 0, 0, 0) != fr_digest(1, 0, 1, 0) && fr_digest(1, 0, 0, 0) != fr_digest(1, 0, 0, 1) && fr_digest(7, 8, 9, 10) == fr_digest(7, 8, 9, 10), "a friend's digest follows made, the ending, his FRDEV's seq and the name's seq");
            must(fsum_hash({ { O, fr_digest(1, 0, 0, 0) }, { O2, fr_digest(2, 0, 0, 0) } }) == fsum_hash({ { O2, fr_digest(2, 0, 0, 0) }, { O, fr_digest(1, 0, 0, 0) } }) && fsum_hash({ { O, fr_digest(1, 0, 0, 0) } }) != fsum_hash({ { O, fr_digest(1, 0, 1, 0) } }) && fsum_hash({}).size() == 16 && frsum_make(O, 1, 2, 3, 4).size() == FRSUM_B, "the sums: equal sets in any order one hash, another after a change; FR_SUM 56 bytes");
        }
        {   // directory-spec 3b.11 (mt-node v9.8o): RECNEW, RECNO and `recs`
            const std::string RK((const char *) rec.pk, 32), R2((const char *) rec2.pk, 32), nrec = ownrec_make(owner, rec2.pk, now + 9);
            const std::string sg = recnew_make(nrec, RK, &rec), un = recnew_make(nrec, RK, nullptr); std::string xr, xo; uint64_t xm = 0;
            must(sg.size() == RECNEW_B && un.size() == RECNEW_B && recnew_check(sg, xr, xo, xm).empty() && xr == nrec && xo == O && xm == now + 9 && recnew_check(un, xr, xo, xm).empty() && ownrec_made(orec) == now && recnew_make(nrec.substr(1), RK, &rec).empty() && recnew_make(nrec, RK.substr(1), &rec).empty(), "a RECNEW made is the RECNEW read: 242 bytes, its OWNREC, owner and made");
            must(recnew_signed(sg, RK) && !recnew_signed(un, RK) && !recnew_signed(sg, R2) && !recnew_signed(recnew_make(nrec, RK, &rec2), RK) && !recnew_signed(recnew_make(nrec, R2, &rec2), RK), "a RECNEW is signed only by the recovery key this device holds: 64 zero bytes, another key's signature and a key not held are unsigned");
            { bool all = true; for (size_t i = 5 + OWNREC_B; i < sg.size(); i++) { std::string x = sg; x[i] ^= 1; if (recnew_signed(x, RK)) all = false; } must(all, "a RECNEW with any byte of its old key or its signature changed is not signed"); }
            { std::string x = sg; x[50] ^= 1; must(!recnew_check(x, xr, xo, xm).empty() && xr.empty() && !recnew_check(sg.substr(1), xr, xo, xm).empty() && !recnew_check("DNRX1" + sg.substr(5), xr, xo, xm).empty(), "a RECNEW whose OWNREC does not check, of another size or under another tag refused"); }
            must(recnew_hash(sg).size() == 32 && recnew_hash(sg) != recnew_hash(un) && recnew_hash(sg) == recnew_hash(sg), "a RECNEW's hash covers its signature");
            const std::string no = recno_make(member, O, recnew_hash(un), now + 3); std::string no_o, no_h, no_d; uint64_t no_t = 0;
            must(no.size() == RECNO_B && recno_check(no, no_o, no_h, no_d, no_t).empty() && no_o == O && no_h == recnew_hash(un) && no_d == MD && no_t == now + 3 && recno_make(member, O.substr(1), recnew_hash(un), now).empty() && recno_make(member, O, std::string(31, 'h'), now).empty(), "a RECNO made is the RECNO read: 173 bytes, its owner, hash, device and time");
            { bool all = true; for (size_t i = 0; i < no.size(); i++) { std::string x = no; x[i] ^= 1; if (recno_check(x, no_o, no_h, no_d, no_t).empty()) all = false; } must(all, "a RECNO with any byte changed refused"); }
            { std::string b = "DNRX1" + O + recnew_hash(un) + MD; put(b, now, 8); must(!recno_check(b + own_sig(head, "DNILE-RECNO1", b), no_o, no_h, no_d, no_t).empty() && !recno_check(b + own_sig(member, "DNILE-RECNEW1", b), no_o, no_h, no_d, no_t).empty(), "a RECNO signed by another device than it names, or under another domain, refused"); }
            const std::string h1 = recnew_hash(sg), h2 = recnew_hash(un);
            must(recs_hash(orec, std::string(), {}).size() == 16 && recs_hash(orec, std::string(), {}) == recs_hash(orec, std::string(32, '\0'), {}) && recs_hash(orec, std::string(), {}) != recs_hash(nrec, std::string(), {}) && recs_hash(orec, h1, {}) != recs_hash(orec, std::string(), {}) && recs_hash(orec, std::string(), { h1 }) != recs_hash(orec, h1, {}) && recs_hash(orec, std::string(), { h1, h2 }) != recs_hash(orec, std::string(), { h1 }), "recs follows the held OWNREC, the waiting RECNEW and each held RECNO");
        }
        const std::string sc = succeed_make(rec, O, O2, now + 5);
        must(succeed_check(sc, orec, a1, u).empty() && a1 == O2 && u == now + 5, "a SUCCEED by the OWNREC's recovery key taken");
        must(!succeed_check(succeed_make(rec2, O, O2, now + 5), orec, a1, u).empty(), "a SUCCEED by another recovery key refused");
        const std::string HL(32, '\x61'), ML(32, '\x62'), SL(32, '\x63'); uint8_t nn[16]; mtid::os_random(nn, 16); const std::string nonce((const char *) nn, 16), r16 = revokes_hash({ rv2 });
        const std::string q = ownq_make(head, fh, r16, ML, nonce); std::string hd, rq, nq;
        must(q.size() == OWNQ_B && ownq_open(q, O, ML, hd, rq, nq).empty() && hd == HD && rq == r16 && nq == nonce, "an OWNQ opens at a device of its owner, names the head and its revokes");
        must(!ownq_open(q, O2, ML, hd, rq, nq).empty(), "an OWNQ does not open under another owner key (DIR-I33)");
        must(!ownq_open(q, O, SL, hd, rq, nq).empty(), "an OWNQ bound to another member's link key refused");
        { std::string x = q; x[100] ^= 1; must(!ownq_open(x, O, ML, hd, rq, nq).empty(), "an OWNQ with a byte changed refused"); }
        must(!ownq_open(ownq_make(stranger, fs, r16, ML, nonce), O, ML, hd, rq, nq).empty(), "a stranger's OWNQ (another owner) does not open");
        const std::string p = ownp_make(member, fm, r16, nonce, HL), dcy = ownp_decoy();
        must(p.size() == OWNP_B && dcy.size() == OWNP_B && p.compare(0, 5, dcy, 0, 5) == 0, "an OWNP and a decoy have one length and one magic (DIR-I33)");
        must(ownp_open(p, O, nonce, HL, MD, rq).empty() && rq == r16, "an OWNP opens at its head: own");
        must(!ownp_open(dcy, O, nonce, HL, MD, rq).empty(), "a decoy does not open");
        uint8_t n2[16]; mtid::os_random(n2, 16); must(!ownp_open(p, O, std::string((const char *) n2, 16), HL, MD, rq).empty(), "an OWNP replayed with another nonce refused");
        must(!ownp_open(p, O, nonce, SL, MD, rq).empty(), "an OWNP replayed to another head (link key) refused");
        must(!ownp_open(p, O, nonce, HL, HD, rq).empty(), "an OWNP claimed for another device key refused");
        must(!ownp_open(p, O2, nonce, HL, MD, rq).empty(), "an OWNP read by another owner refused");
    }
    {   // round 288: the minimum-version statement (update-trust-spec 5b)
        mtmv::Stmt a; a.seq = 5; a.min_pv = 2; a.deadline = now + 3600; a.issued = now; mtmv::Stmt g, h2 = a;
        const std::string st = mtmv::make(owner, a); size_t ok2 = 0;
        must(st.size() == mtmv::STMT_BYTES && mtmv::read(st, owner.pk, g) && g.seq == 5 && g.min_pv == 2 && g.deadline == now + 3600 && g.issued == now, "a statement made is the statement read");
        must(!mtmv::read(st, other.pk, g), "a statement another key signed is not taken (MV-I1)");
        for (size_t i = 0; i < st.size(); i++) { std::string x = st; x[i] = (char) (x[i] ^ 1); if (mtmv::read(x, owner.pk, g)) ok2++; }
        for (size_t n = 0; n < st.size(); n++) if (mtmv::read(st.substr(0, n), owner.pk, g)) ok2++;
        must(ok2 == 0, "a statement with any one bit changed, or cut at any length, is not taken");
        h2.seq = 6; h2.min_pv = 1; must(mtmv::replaces(h2, true, a) == -1, "a higher sequence with a lower minimum is refused (MV-I2)");
        h2.min_pv = 3; must(mtmv::replaces(h2, true, a) == 1 && mtmv::replaces(a, true, a) == 0 && mtmv::replaces(a, false, a) == 1, "newer replaces, the same does not, the first is taken");
    }
    {   // v9.3k (link-path-spec 19a): field 17, the strangers' relays
        const uint8_t ip1[4] = { 192, 0, 2, 9 }, ip2[4] = { 198, 51, 100, 3 }; uint8_t k1[32], k2[32]; memset(k1, 0x51, 32); memset(k2, 0x52, 32);
        Card x = c; x.f[F_SRELAYS] = srelay_entry4(ip1, 41100, k1) + srelay_entry4(ip2, 41200, k2); Card t;
        const std::string w2 = seal(x, k); const auto v = (check(w2, t, D, now).empty() ? srelays_read(t) : std::vector<SRelay>());
        must(v.size() == 2 && v[0].fam == 4 && memcmp(v[0].addr, ip1, 4) == 0 && v[0].port == 41100 && memcmp(v[0].key, k1, 32) == 0 && v[1].port == 41200 && memcmp(v[1].key, k2, 32) == 0, "field 17: two relays written and read back");
        { Card y = c; std::string a5; for (int i = 0; i < 5; i++) a5 += srelay_entry4(ip1, (uint16_t) (41100 + i), k1); y.f[F_SRELAYS] = a5; must(why(y, k) == "the strangers' relays: none, or more than 4", "field 17: five relays refused"); }
        { Card y = c; y.f[F_SRELAYS] = srelay_entry4(ip1, 41100, k1).substr(0, 38); must(why(y, k) == "the strangers' relays: not whole entries", "field 17: a cut entry refused"); }
        { Card y = c; std::string e = srelay_entry4(ip1, 41100, k1); e[0] = 5; y.f[F_SRELAYS] = e; must(why(y, k) == "the strangers' relays: not whole entries", "field 17: a family 5 refused"); }
        { Card y = c; y.f[F_SRELAYS] = std::string(); must(why(y, k) == "the strangers' relays: none, or more than 4", "field 17: an empty field refused (one spelling)"); }
        {   // the card's bound: every field at its largest, field 17 with four IPv6 entries
            Card y = c; y.f.erase(200); y.f[F_KIND] = std::string(180, 'k'); std::string a8; for (int i = 0; i < 8; i++) a8 += std::string(1, '\x06') + std::string(16, (char) (0x20 + i)) + f_u(41000 + i, 2); y.f[F_ADDRS] = a8;
            std::string n8; for (int i = 0; i < 8; i++) n8 += std::string(32, (char) (0x30 + i)) + f_u(12, 2); y.f[F_NEXT] = n8;
            y.f[F_OWNER] = owner_field(owner, k.pk); y.f[F_PROOF] = std::string(fld(c, F_PROOF)) + std::string(1, '\x02');   // (a 10-byte proof: its size only; not checked here)
            std::string s4; for (int i = 0; i < 4; i++) s4 += std::string(1, '\x06') + std::string(16, (char) (0x40 + i)) + f_u(42000 + i, 2) + std::string(32, (char) (0x50 + i)); y.f[F_SRELAYS] = s4;
            y.f[16] = std::string(5, '\x16'); y.f[F_PORT] = f_u(41000, 2); y.f[F_COMMIT] = f_u(4, 1) + f_u(1, 1) + f_u(120, 2) + f_u(now, 4);   // plan 05.2: field 16 (plan 03.8's 5 bytes, not built), 18 and 19 too
            const std::string wy = seal(y, k); Card ty; must(wy.size() <= CARD_MAX && parse(wy, ty).empty(), "every field at its largest (16, 17 with four IPv6 relays, 18, 19; the kind 180 bytes): inside 1,200 bytes");
            printf("  (the largest card: %zu bytes)\n", wy.size());
        }
    }
    // 20,000 random changes: a changed card never passes, and checking never reads outside (the run itself)
    uint8_t sd[8]; mtid::os_random(sd, 8); uint64_t rng = 0; for (int i = 0; i < 8; i++) rng = rng << 8 | sd[i];
    if (rng == 0) rng = 1; const uint64_t seed = rng;
    auto rnd = [&]() { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; };
    passed = 0;
    for (int i = 0; i < 20000; i++) {
        std::string x = w; const int kind = (int) (rnd() % 4), n = 1 + (int) (rnd() % 4);
        for (int j = 0; j < n; j++) {
            if (kind == 0 && !x.empty()) x[rnd() % x.size()] = (char) rnd();
            else if (kind == 1) x.insert(x.begin() + (size_t) (rnd() % (x.size() + 1)), (char) rnd());
            else if (kind == 2 && !x.empty()) x.erase(x.begin() + (size_t) (rnd() % x.size()));
            else if (!x.empty()) { const size_t a = rnd() % x.size(), b2 = rnd() % x.size(); std::swap(x[a], x[b2]); }
        }
        Card t; if (x != w && check(x, t, D, now).empty()) passed++;
    }
    must(passed == 0, "20,000 random changes: none passes");
    {   // 03.3: kind 2 (Argon2id through Monocypher 4): RFC 9106's Argon2id vector (section 5.3: 4 lanes, 3 passes, 32 KiB, with
        // a key and associated data); a kind-2 proof at d = 2 made and checked; the kinds' refusals
        must(D_KIND_NET == 2 && D_OBS_NET >= 1 && D_MIN_NET > D_OBS_NET, "the network's minimums (D_KIND_NET 2, D_MIN_NET above D_OBS_NET)");
        void * wa = malloc(PROOF2_WORK); must(wa != nullptr, "the 64 MiB work area");
        if (wa) {
            uint8_t pw[32], salt[16], key8[8], ad12[12], tag[32]; memset(pw, 1, 32); memset(salt, 2, 16); memset(key8, 3, 8); memset(ad12, 4, 12);
            crypto_argon2_config cf; cf.algorithm = CRYPTO_ARGON2_ID; cf.nb_blocks = 32; cf.nb_passes = 3; cf.nb_lanes = 4;
            crypto_argon2_inputs in; in.pass = pw; in.salt = salt; in.pass_size = 32; in.salt_size = 16;
            crypto_argon2_extras ex; ex.key = key8; ex.ad = ad12; ex.key_size = 8; ex.ad_size = 12;
            crypto_argon2(tag, 32, wa, cf, in, ex);
            must(mtid::hex(tag, 32) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", "Argon2id: RFC 9106's vector (section 5.3)");
            uint8_t n2[8]; proof2_make(k.pk, 2, n2, wa);
            Card x = c; x.f[F_PROOF] = proof_field(n2, 2, 2); const std::string w2 = seal(x, k); Card r2;
            must(proof_kind(x.f[F_PROOF]) == 2 && check(w2, r2, 2, now, 2, wa).empty() && r2.f == x.f, "a kind-2 card at d = 2 passes at the kind minimum 2");
            must(check(w2, r2, 3, now, 2, wa) == "its proof is weaker than the network asks", "a kind-2 card under the d asked");
            must(check(w, r2, D, now, 2, wa) == "its proof is of a kind the network no longer takes", "a kind-1 card at the kind minimum 2");
            must(check(w2, r2, 2, now, 1, wa).empty(), "a kind-2 card where both kinds are taken");
            { Card y = x; y.f[F_PROOF][9] = (char) 3; Card t; must(check(seal(y, k), t, 2, now, 1, wa) == "a proof of a kind this version does not know" && t.f.empty(), "a 10-byte proof whose kind byte is 3"); }
            { Card y = x; y.f[F_PROOF] = std::string(11, '\x02'); Card t; must(check(seal(y, k), t, 2, now, 1, wa) == "a field of the wrong size", "an 11-byte proof"); }
            { uint8_t n3[8]; uint64_t s3 = 0; for (;;) { for (int i = 0; i < 8; i++) n3[i] = (uint8_t) (s3 >> (8 * i)); if (!proof2_ok(k.pk, n3, 2, wa)) break; s3++; }
              Card y = x; y.f[F_PROOF] = proof_field(n3, 2, 2); Card t; must(check(seal(y, k), t, 2, now, 2, wa) == "its proof is false" && t.f.empty(), "a kind-2 nonce that does not give the zero bits"); }
            { Card y = x; y.f[F_PROOF] = proof_field(n2, 2, 1); Card t; const std::string e1 = check(seal(y, k), t, 2, now, 1, wa);   // the same nonce as kind 1: its own hash decides
              uint8_t hb[32]; proof_hash(hb, k.pk, n2); must(e1.empty() == (zero_bits(hb) >= 2), "a kind-2 nonce read as kind 1 is judged by kind 1's hash"); }
            { Card t; must(check_but_proof(w2, t, 2, now, 2).empty() && fld(t, F_PROOF) == x.f[F_PROOF], "check_but_proof passes the cheap steps without the hash"); }
            free(wa);
        }
    }
    printf("selftest: the card (directory-spec 4a): %s (%d faults; a card of %zu bytes; the random changes' seed %016llx) (%s)\n", fails ? "WRONG" : "ok", fails, w.size(), (unsigned long long) seed, MT_CARD_VERSION);   // (round 521: the version)
    return fails ? 1 : 0;
}

static int usage() { fprintf(stderr, "usage: mt-card selftest | --version | rate | rate2 [SECONDS] | proof KEYFILE D | proof2 KEYFILE D | make KEYFILE OUT D [name=value ...] [pkind=2] [commit=P,S,N,T] [line=F,MB] [disk=MODELHEX:FIRST:LAST:WIDTH:SECONDS] | show FILE | check FILE D_MIN [NOW [KIND_MIN]] | cmp NEW HELD | twice A B OUT | twice-check FILE [D_MIN [KIND_MIN]] | owner new KEYFILE RECOVERYOUT | owner pair OWNERKEY DEVICEKEYHEX OUT | owner revoke OWNERKEY DEVICEKEYHEX OUT [FROM] | owner succeed RECOVERYFILE OLDHEX NEWHEX OUT [TIME] | owner check FILE [DEVICEKEYHEX|OWNRECFILE] | minver make KEYFILE OUT SEQ MIN DEADLINE [ISSUED] | minver show FILE RELEASEKEYHEX\n"); return 2; }

int main(int argc, char ** argv) {
    if (argc < 2) return usage();
    const std::string cmd = argv[1];
    if (cmd == "selftest") return selftest();
    if (cmd == "--version") { printf("%s\n", MT_CARD_VERSION); return 0; }   // round 521 (G.6)
    if (cmd == "minver" && argc >= 8 && std::string(argv[2]) == "make") {
        mtid::DevKey k; const std::string bad = mtid::load_key(argv[3], k); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
        mtmv::Stmt st; st.seq = strtoull(argv[5], nullptr, 10); st.min_pv = (uint32_t) strtoul(argv[6], nullptr, 10); st.deadline = strtoull(argv[7], nullptr, 10);
        st.issued = argc > 8 ? strtoull(argv[8], nullptr, 10) : (uint64_t) time(nullptr);
        const std::string raw = mtmv::make(k, st);
        if (!write_file(argv[4], mtid::hex((const uint8_t *) raw.data(), raw.size()) + "\n")) { fprintf(stderr, "cannot write %s\n", argv[4]); return 1; }
        printf("made %s: sequence %llu, minimum %u, deadline %llu; release key %s\n", argv[4], (unsigned long long) st.seq, st.min_pv, (unsigned long long) st.deadline, k.name().c_str());
        return 0;
    }
    if (cmd == "minver" && argc == 5 && std::string(argv[2]) == "show") {
        std::string h = read_file(argv[3]); while (!h.empty() && (h.back() == '\n' || h.back() == '\r' || h.back() == ' ')) h.pop_back();
        const std::string raw = unhex_s(h); uint8_t rk[32]; mtmv::Stmt st;
        if (!mtid::unhex(argv[4], rk, 32) || raw.size() != mtmv::STMT_BYTES || !mtmv::read(raw, rk, st)) { printf("REFUSED: not a statement the release key signed\n"); return 1; }
        printf("OK sequence %llu minimum %u deadline %llu issued %llu\n", (unsigned long long) st.seq, st.min_pv, (unsigned long long) st.deadline, (unsigned long long) st.issued);
        return 0;
    }
    if (cmd == "rate") {
        mtid::DevKey k; mtid::load_key(nullptr, k); uint8_t n[8] = { 0 }, h[32]; const double t0 = secs(); uint64_t i = 0;
        for (; i < (1u << 21); i++) { n[0] = (uint8_t) i; n[1] = (uint8_t) (i >> 8); n[2] = (uint8_t) (i >> 16); proof_hash(h, k.pk, n); }
        const double dt = secs() - t0, rate = (double) i / dt; int d = 0; while (rate * 600.0 > (double) (1ull << (d + 1))) d++;
        printf("proof hashes: %.2f million a second on one core here; ten minutes of one core is about 2^%d tries: d = %d\n", rate / 1e6, d, d);
        return 0;
    }
    if (cmd == "rate2" && argc <= 3) {   // 03.3: one core, the machine idle (never beside a timing test; say what else ran)
        const double want = argc == 3 ? atof(argv[2]) : 3.0;
        mtid::DevKey k; mtid::load_key(nullptr, k); uint8_t n[8] = { 0 }, h[32];
        void * wa = malloc(PROOF2_WORK); if (!wa) { fprintf(stderr, "no 64 MiB for the work area\n"); return 1; }
        proof2_hash(h, k.pk, n, wa);   // once first: the work area's pages touched, not counted
        const double t0 = secs(); double t = t0; uint64_t i = 0;
        while (i < 5 || t - t0 < want) { i++; for (int j = 0; j < 8; j++) n[j] = (uint8_t) (i >> (8 * j)); proof2_hash(h, k.pk, n, wa); t = secs(); }
        free(wa);
        const double rate = (double) i / (t - t0);
        const int d480 = (int) std::lround(std::log2(480.0 * rate)), d1 = (std::max)(1, (int) std::lround(std::log2(rate)));   // (windows.h's max)
        printf("Argon2id (64 MiB, 1 pass, 1 lane): %.2f evaluations a second on one core here (one is %.0f ms; %llu in %.1f s)\n", rate, 1000.0 / rate, (unsigned long long) i, t - t0);
        printf("480 s of one core: d = %d (mean 2^%d tries = %.0f s); about 1 s: d = %d (mean %.2f s); this build's D_MIN_NET %d, D_OBS_NET %d\n", d480, d480, std::ldexp(1.0, d480) / rate, d1, std::ldexp(1.0, d1) / rate, D_MIN_NET, D_OBS_NET);
        return 0;
    }
    if (cmd == "proof2" && argc == 4) {   // 03.3: kind 2
        mtid::DevKey k; const std::string bad = mtid::load_key(argv[2], k); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
        uint8_t n[8]; int T = 0; const double t0 = secs(); const uint64_t tries = proof2_search(k.pk, atoi(argv[3]), n, T);
        if (!tries) { fprintf(stderr, "no work area could be made\n"); return 1; }
        printf("key %s nonce %s d %d kind 2 tries %llu seconds %.2f threads %d\n", k.name().c_str(), mtid::hex(n, 8).c_str(), atoi(argv[3]), (unsigned long long) tries, secs() - t0, T);
        return 0;
    }
    if (cmd == "proof" && argc == 4) {
        mtid::DevKey k; const std::string bad = mtid::load_key(argv[2], k); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
        uint8_t n[8]; const double t0 = secs(); const uint64_t tries = proof_make(k.pk, atoi(argv[3]), n);
        printf("key %s nonce %s d %d tries %llu seconds %.2f\n", k.name().c_str(), mtid::hex(n, 8).c_str(), atoi(argv[3]), (unsigned long long) tries, secs() - t0);
        return 0;
    }
    if (cmd == "make" && argc >= 5) {
        mtid::DevKey k; std::string bad = mtid::load_key(argv[2], k); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
        const int d = atoi(argv[4]); Card c; uint8_t nonce[8]; int pkind = 1;
        for (int i = 5; i < argc; i++) if (std::string(argv[i]) == "pkind=2") pkind = 2; else if (std::string(argv[i]).rfind("pkind=", 0) == 0 && std::string(argv[i]) != "pkind=1") return usage();
        if (pkind == 2) { int T = 0; if (!proof2_search(k.pk, d, nonce, T)) { fprintf(stderr, "no work area could be made\n"); return 1; } } else proof_make(k.pk, d, nonce);
        c.f[F_KEY] = std::string((const char *) k.pk, 32); c.f[F_PROOF] = proof_field(nonce, d, pkind);
        uint64_t seq = 1, issued = (uint64_t) time(nullptr), ttl = 300; std::string model(16, '\0'), addrs, next, disk; uint64_t split = 0, last = 0, width = 0; bool blk = false;
        float t1 = 0, t512 = 0; uint64_t uplink = 0, fr = 0, jd = 0, asn = 0, region = 0, cluster = 0; bool meas = false, room = false, where = false;
        for (int i = 5; i < argc; i++) {
            const std::string a = argv[i]; const size_t e = a.find('='); if (e == std::string::npos) return usage();
            const std::string n = a.substr(0, e), v = a.substr(e + 1);
            if (n == "pkind") continue;   // 03.3 (read above)
            if (n == "seq") seq = strtoull(v.c_str(), nullptr, 10); else if (n == "issued") issued = strtoull(v.c_str(), nullptr, 10); else if (n == "ttl") ttl = strtoull(v.c_str(), nullptr, 10);
            else if (n == "link") c.f[F_LINK] = unhex_s(v);
            else if (n == "model") { model = unhex_s(v); blk = true; } else if (n == "split") { split = atoi(v.c_str()); blk = true; } else if (n == "last") { last = atoi(v.c_str()); blk = true; } else if (n == "width") { width = atoi(v.c_str()); blk = true; }
            else if (n == "kind") c.f[F_KIND] = v;
            else if (n == "t1") { t1 = (float) atof(v.c_str()); meas = true; } else if (n == "t512") { t512 = (float) atof(v.c_str()); meas = true; } else if (n == "uplink") { uplink = atoi(v.c_str()); meas = true; }
            else if (n == "free") { fr = atoi(v.c_str()); room = true; } else if (n == "jd") { jd = atoi(v.c_str()); room = true; }
            else if (n == "asn") { asn = strtoull(v.c_str(), nullptr, 10); where = true; } else if (n == "region") { region = atoi(v.c_str()); where = true; } else if (n == "cluster") { cluster = atoi(v.c_str()); where = true; }
            else if (n == "addr") { unsigned q[4], port; if (sscanf(v.c_str(), "%u.%u.%u.%u:%u", &q[0], &q[1], &q[2], &q[3], &port) != 5) return usage(); addrs.push_back('\x04'); for (unsigned x : q) addrs.push_back((char) x); addrs += f_u(port, 2); }
            else if (n == "addr6") { const size_t cpos = v.find(':'); const std::string h = unhex_s(v.substr(0, cpos)); if (cpos == std::string::npos || h.size() != 16) return usage(); addrs.push_back('\x06'); addrs += h + f_u(atoi(v.c_str() + cpos + 1), 2); }
            else if (n == "next") { const size_t cpos = v.find(':'); const std::string h = unhex_s(v.substr(0, cpos)); if (cpos == std::string::npos || h.size() != 32) return usage(); next += h + f_u(atoi(v.c_str() + cpos + 1), 2); }
            else if (n == "owner") { mtid::DevKey o; bad = mtid::load_key(v.c_str(), o); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; } c.f[F_OWNER] = owner_field(o, k.pk); }
            else if (n == "relay") c.f[F_RELAY] = f_u(strtoull(v.c_str(), nullptr, 10), 4); else if (n == "version") c.f[F_VERSION] = f_u(strtoull(v.c_str(), nullptr, 10), 4);
            else if (n == "x") { const size_t cpos = v.find(':'); if (cpos == std::string::npos) return usage(); c.f[(uint8_t) atoi(v.c_str())] = unhex_s(v.substr(cpos + 1)); }
            else if (n == "store") { const unsigned long long sp = strtoull(v.c_str(), nullptr, 10); if (sp < 1 || sp > 65535) return usage(); c.f[F_STORE] = f_u(sp, 2); }   // round 974 (link-spec 15b): field 21
            else if (n == "srelays") { if (!v.empty()) { const std::string h = unhex_s(v); if (h.empty()) return usage(); c.f[F_SRELAYS] = h; } }   // v9.3k
            else if (n == "line") { unsigned long long fl = 0, mb = 0; if (sscanf(v.c_str(), "%llu,%llu", &fl, &mb) != 2) return usage(); c.f[F_LINE] = f_u(fl, 1) + f_u(mb, 4); }   // plan 03.8 / 05.3
            else if (n == "disk") { char mh[40] = { 0 }; unsigned f = 0, l = 0, sec = 0; unsigned long long wd = 0;   // the audit's finding 10 (15.1): field 20, one entry
                if (sscanf(v.c_str(), "%32[0-9a-f]:%u:%u:%llu:%u", mh, &f, &l, &wd, &sec) != 5 || strlen(mh) != 32 || f > 65535 || l > 65535 || sec > 65535) return usage(); disk += unhex_s(mh) + f_u(f, 2) + f_u(l, 2) + f_u(wd, 4) + f_u(sec, 2); }
            else if (n == "commit") { unsigned long long p = 0, s = 0, nt = 0, t0 = 0; if (sscanf(v.c_str(), "%llu,%llu,%llu,%llu", &p, &s, &nt, &t0) != 4) return usage(); c.f[F_COMMIT] = f_u(p, 1) + f_u(s, 1) + f_u(nt, 2) + f_u(t0, 4); }   // plan 05.2
            else return usage();
        }
        c.f[F_SEQ] = f_u(seq, 8); c.f[F_TIME] = f_time(issued, (uint32_t) ttl);
        if (blk) c.f[F_BLOCK] = (model.size() == 16 ? model : std::string(16, '\0')) + f_u(split, 2) + f_u(last, 2) + f_u(width, 4);
        if (meas) c.f[F_MEASURED] = f_f32(t1) + f_f32(t512) + f_u(uplink, 4);
        if (room) c.f[F_ROOM] = f_u(fr, 1) + f_u(jd, 1);
        if (where) c.f[F_WHERE] = f_u(asn, 4) + f_u(region, 2) + f_u(cluster, 2);
        if (!addrs.empty()) c.f[F_ADDRS] = addrs;
        if (!next.empty()) c.f[F_NEXT] = next;
        if (!disk.empty()) c.f[F_DISK] = disk;   // (its checks are parse's: a card that breaks them is made, and refused by check)
        const std::string w = seal(c, k);
        if (!write_file(argv[3], w)) { fprintf(stderr, "cannot write %s\n", argv[3]); return 1; }
        printf("made %s: %zu bytes, key %s, seq %llu\n", argv[3], w.size(), k.name().c_str(), (unsigned long long) seq);
        return 0;
    }
    if (cmd == "show" && argc == 3) {
        Card c; const std::string w = read_file(argv[2]), e = parse(w, c);
        if (!e.empty()) { printf("NOT A CARD: %s\n", e.c_str()); return 1; }
        printf("card of %zu bytes (its structure only: nothing was checked)\n", w.size());
        for (auto & kv : c.f) {
            const std::string & v = kv.second; const int t = kv.first;
            if (t == F_KEY) printf("  1 key %s\n", mtid::hex((const uint8_t *) v.data(), 32).c_str());
            else if (t == F_LINK) printf("  2 link key %s\n", mtid::hex((const uint8_t *) v.data(), 32).c_str());
            else if (t == F_PROOF) printf("  3 proof nonce %s d %d kind %d\n", mtid::hex((const uint8_t *) v.data(), 8).c_str(), (int) (uint8_t) v[8], proof_kind(v));
            else if (t == F_SEQ) printf("  4 sequence %llu\n", (unsigned long long) get(v, 0, 8));
            else if (t == F_TIME) printf("  5 issued %llu ttl %llu\n", (unsigned long long) get(v, 0, 8), (unsigned long long) get(v, 8, 4));
            else if (t == F_BLOCK) printf("  6 block model %s layers %llu-%llu width %llu\n", mtid::hex((const uint8_t *) v.data(), 16).c_str(), (unsigned long long) get(v, 16, 2), (unsigned long long) get(v, 18, 2), (unsigned long long) get(v, 20, 4));
            else if (t == F_KIND) printf("  7 kind %s\n", v.c_str());
            else if (t == F_MEASURED) { float a, b; memcpy(&a, v.data(), 4); memcpy(&b, v.data() + 4, 4); printf("  8 measured t1 %.2f t512 %.1f uplink %llu\n", a, b, (unsigned long long) get(v, 8, 4)); }
            else if (t == F_ROOM) printf("  9 room free %d jd %d\n", (int) (uint8_t) v[0], (int) (uint8_t) v[1]);
            else if (t == F_WHERE) printf("  10 where asn %llu region %llu cluster %llu\n", (unsigned long long) get(v, 0, 4), (unsigned long long) get(v, 4, 2), (unsigned long long) get(v, 6, 2));
            else if (t == F_ADDRS) { size_t p = 0; while (p < v.size()) { const size_t n = v[p] == 4 ? 4 : 16; printf("  11 address v%d %s port %llu\n", (int) v[p], mtid::hex((const uint8_t *) v.data() + p + 1, n).c_str(), (unsigned long long) get(v, p + 1 + n, 2)); p += 3 + n; } }
            else if (t == F_NEXT) { for (size_t p = 0; p < v.size(); p += 34) printf("  12 next %s rtt %llu\n", mtid::hex((const uint8_t *) v.data() + p, 32).c_str(), (unsigned long long) get(v, p + 32, 2)); }
            else if (t == F_OWNER) printf("  13 owner %s\n", mtid::hex((const uint8_t *) v.data(), 32).c_str());
            else if (t == F_RELAY) printf("  14 relay %llu\n", (unsigned long long) get(v, 0, 4));
            else if (t == F_VERSION) printf("  15 version %llu\n", (unsigned long long) get(v, 0, 4));
            else if (t == F_LINE) printf("  16 line metered %d committed %llu MB\n", (int) ((uint8_t) v[0] & 1), (unsigned long long) get(v, 1, 4));   // plan 03.8 / 05.3
            else if (t == F_COMMIT) { static const char * stn[] = { "OFFERED", "COMMITTED", "LOWERING" }; const int s = (int) (uint8_t) v[1]; printf("  19 commit places %d state %s notice %llu since %llu\n", (int) (uint8_t) v[0], s < 3 ? stn[s] : "?", (unsigned long long) get(v, 2, 2), (unsigned long long) get(v, 4, 4)); }   // plan 05.2
            else if (t == F_DISK) { for (size_t q = 0; q + 26 <= v.size(); q += 26) printf("  20 on disk model %s layers %llu-%llu width %llu load %llu s\n", mtid::hex((const uint8_t *) v.data() + q, 16).c_str(), (unsigned long long) get(v, q + 16, 2), (unsigned long long) get(v, q + 18, 2), (unsigned long long) get(v, q + 20, 4), (unsigned long long) get(v, q + 24, 2)); }   // the audit's finding 10
            else if (t == F_SRELAYS) { for (auto & e : srelays_read(c)) printf("  17 strangers' relay v%d %s port %u key %s\n", (int) e.fam, mtid::hex(e.addr, e.fam == 4 ? 4 : 16).c_str(), (unsigned) e.port, mtid::hex(e.key, 32).c_str()); }   // v9.3k
            else if (t == F_STORE && store_door(c) != 0) printf("  21 store door %u\n", (unsigned) store_door(c));   // round 974 (link-spec 15b)
            else printf("  %d (not known to this version) %s\n", t, mtid::hex((const uint8_t *) v.data(), v.size()).c_str());
        }
        return 0;
    }
    if (cmd == "check" && (argc >= 4 && argc <= 6)) {
        Card c; const std::string w = read_file(argv[2]); const uint64_t now = argc >= 5 ? strtoull(argv[4], nullptr, 10) : (uint64_t) time(nullptr);
        const int kind_min = argc == 6 ? atoi(argv[5]) : 1;   // 03.3
        const std::string e = check(w, c, atoi(argv[3]), now, kind_min);
        if (!e.empty()) { printf("REFUSED: %s\n", e.c_str()); return 1; }
        printf("OK key %s seq %llu\n", mtid::hex((const uint8_t *) fld(c, F_KEY).data(), 32).c_str(), (unsigned long long) get(fld(c, F_SEQ), 0, 8));
        return 0;
    }
    if (cmd == "owner" && argc >= 3) {   // 03.11 (directory-spec 3b): the owner key's messages, as hex text files; a seed is never printed
        const std::string sub = argv[2];
        auto hexline = [](const std::string & b) { return mtid::hex((const uint8_t *) b.data(), b.size()); };
        auto lines = [](const std::string & s) { std::vector<std::string> v; std::string l; for (char ch : s) { if (ch == '\n' || ch == '\r') { if (!l.empty()) v.push_back(l); l.clear(); } else if (ch != ' ') l.push_back(ch); } if (!l.empty()) v.push_back(l); return v; };
        if (sub == "new" && argc == 5) {   // owner new KEYFILE RECOVERYOUT: the owner key (made if absent), a recovery key (made), KEYFILE.ownrec
            mtid::DevKey o, r; std::string bad = mtid::load_key(argv[3], o); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
            { FILE * f = fopen(argv[4], "rb"); if (f) { fclose(f); fprintf(stderr, "%s exists: a recovery key is made once (never overwritten)\n", argv[4]); return 1; } }
            bad = mtid::load_key(argv[4], r); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
            const std::string rec = ownrec_make(o, r.pk, (uint64_t) time(nullptr)); const std::string out = std::string(argv[3]) + ".ownrec";
            if (!write_file(out.c_str(), hexline(rec) + "\n")) { fprintf(stderr, "cannot write %s\n", out.c_str()); return 1; }
            printf("owner key %s; its recovery key's seed is in %s (keep it offline: it is never printed); the OWNREC in %s\n", o.name().c_str(), argv[4], out.c_str()); return 0;
        }
        if ((sub == "pair" || sub == "revoke") && (argc == 6 || (sub == "revoke" && argc == 7))) {   // owner pair OWNERKEY DEVICEKEYHEX OUT | owner revoke OWNERKEY DEVICEKEYHEX OUT [FROM]
            mtid::DevKey o; const std::string bad = mtid::load_key(argv[3], o); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
            const std::string dev = unhex_s(argv[4]); if (dev.size() != 32) return usage();
            std::string out;
            if (sub == "pair") { const std::vector<std::string> rl = lines(read_file((std::string(argv[3]) + ".ownrec").c_str())); if (rl.empty()) { fprintf(stderr, "no %s.ownrec (owner new first)\n", argv[3]); return 1; }
                out = hexline(owner_field(o, (const uint8_t *) dev.data())) + "\n" + rl[0] + "\n"; }   // the device's <key file>.owner: field 13, then the OWNREC
            else out = hexline(revoke_make(o, dev, argc == 7 ? strtoull(argv[6], nullptr, 10) : (uint64_t) time(nullptr))) + "\n";
            if (!write_file(argv[5], out)) { fprintf(stderr, "cannot write %s\n", argv[5]); return 1; }
            printf("made %s: %s of device %s by owner %s\n", argv[5], sub == "pair" ? "a pairing (field 13 and the OWNREC)" : "a REVOKE", argv[4], o.name().c_str()); return 0;
        }
        if (sub == "succeed" && (argc == 7 || argc == 8)) {   // owner succeed RECOVERYFILE OLDHEX NEWHEX OUT [TIME]
            mtid::DevKey r; const std::string bad = mtid::load_key(argv[3], r); if (!bad.empty()) { fprintf(stderr, "%s\n", bad.c_str()); return 1; }
            const std::string a = unhex_s(argv[4]), b = unhex_s(argv[5]); if (a.size() != 32 || b.size() != 32) return usage();
            if (!write_file(argv[6], hexline(succeed_make(r, a, b, argc == 8 ? strtoull(argv[7], nullptr, 10) : (uint64_t) time(nullptr))) + "\n")) { fprintf(stderr, "cannot write %s\n", argv[6]); return 1; }
            printf("made %s: a SUCCEED of owner %s by owner %s\n", argv[6], argv[4], argv[5]); return 0;
        }
        if (sub == "check" && (argc == 4 || argc == 5)) {   // owner check FILE [DEVICEKEYHEX | OWNRECFILE]: "OK ..." or "REFUSED: why"
            const std::vector<std::string> v = lines(read_file(argv[3])); if (v.empty()) { printf("REFUSED: an empty file\n"); return 1; }
            const std::string m = unhex_s(v[0]); std::string a, b, e; uint64_t u = 0;
            if (v.size() == 2 && m.size() == OWNF_B) {   // a device's .owner file: field 13 (over the device key given) and the OWNREC of the same owner
                const std::string dev = argc == 5 ? unhex_s(argv[4]) : std::string(); if (dev.size() != 32) { printf("REFUSED: a pairing is checked against its device key (DEVICEKEYHEX)\n"); return 1; }
                e = owner_field_check(m, dev, a); if (e.empty()) { std::string o2, r2; e = ownrec_check(unhex_s(v[1]), o2, r2); if (e.empty() && o2 != a) e = "the OWNREC is another owner's"; }
                if (!e.empty()) { printf("REFUSED: %s\n", e.c_str()); return 1; } printf("OK pairing of device %s by owner %s\n", argv[4], mtid::hex((const uint8_t *) a.data(), 32).c_str()); return 0;
            }
            if (m.compare(0, 5, "DNOK1") == 0) { e = ownrec_check(m, a, b); if (!e.empty()) { printf("REFUSED: %s\n", e.c_str()); return 1; } printf("OK OWNREC owner %s\n", mtid::hex((const uint8_t *) a.data(), 32).c_str()); return 0; }
            if (m.compare(0, 5, "DNOR1") == 0) { e = revoke_check(m, a, b, u); if (!e.empty()) { printf("REFUSED: %s\n", e.c_str()); return 1; } printf("OK REVOKE owner %s device %s from %llu\n", mtid::hex((const uint8_t *) a.data(), 32).c_str(), mtid::hex((const uint8_t *) b.data(), 32).c_str(), (unsigned long long) u); return 0; }
            if (m.compare(0, 5, "DNOS1") == 0) {
                if (argc != 5) { printf("REFUSED: a SUCCEED is checked against the old owner's OWNREC (OWNRECFILE)\n"); return 1; }
                const std::vector<std::string> r = lines(read_file(argv[4])); e = r.empty() ? std::string("no OWNREC") : succeed_check(m, unhex_s(r[0]), a, u);
                if (!e.empty()) { printf("REFUSED: %s\n", e.c_str()); return 1; } printf("OK SUCCEED new owner %s from %llu\n", mtid::hex((const uint8_t *) a.data(), 32).c_str(), (unsigned long long) u); return 0;
            }
            printf("REFUSED: not an owner message this version knows\n"); return 1;
        }
        return usage();
    }
    if (cmd == "twice" && argc == 5) {   // 03.3 (directory-spec 3a.4): the evidence of a key that signed twice, from two card files
        const std::string a = read_file(argv[2]), b = read_file(argv[3]), ev = twice_make(a, b); std::string key;
        const std::string e = ev.empty() ? std::string("a card over 1200 bytes") : twice_check(ev, key, 0, 1);
        if (!e.empty()) { printf("REFUSED: %s\n", e.c_str()); return 1; }
        if (!write_file(argv[4], ev)) { fprintf(stderr, "cannot write %s\n", argv[4]); return 1; }
        printf("made %s: a TWICE of %zu bytes, key %s\n", argv[4], ev.size(), mtid::hex((const uint8_t *) key.data(), 32).c_str());
        return 0;
    }
    if (cmd == "twice-check" && argc >= 3 && argc <= 5) {   // "OK key KEYHEX" (exit 0) or "REFUSED: why" (exit 1)
        const std::string ev = read_file(argv[2]); std::string key;
        const std::string e = twice_check(ev, key, argc >= 4 ? atoi(argv[3]) : 0, argc == 5 ? atoi(argv[4]) : 1);
        if (!e.empty()) { printf("REFUSED: %s\n", e.c_str()); return 1; }
        printf("OK key %s\n", mtid::hex((const uint8_t *) key.data(), 32).c_str()); return 0;
    }
    if (cmd == "cmp" && argc == 4) {
        Card a, b; const std::string wa = read_file(argv[2]), wb = read_file(argv[3]);
        if (!parse(wa, a).empty() || !parse(wb, b).empty() || fld(a, F_KEY) != fld(b, F_KEY)) { printf("not two cards of one key\n"); return 1; }
        const int n = newer(wa, a, wb, b); printf("%s\n", n == 1 ? "newer" : n == 0 ? "same" : n == -1 ? "older" : "two cards with one number");
        return 0;
    }
    return usage();
}
