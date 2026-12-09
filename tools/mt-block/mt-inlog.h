// mt-inlog.h: the head's kept input, its bound and its sealed spill (chain-spec 27.10, stage 2's storage half; round 973,
// mt-block v2.240). In the star a head keeps every message it sent a block (its log), so that a block's new member is fed that
// block's input alone. This header gives the log a bound: beyond the conversation's figure (MT_BLOCK_INLOG_MB, default 256; an
// equal share a block) the OLDEST messages' rows leave RAM for a spill file, sealed, and are read back, checked, when a member
// is fed them.
//
// What it is and is not:
//   - storage of the same bytes: a row read back is the row that was sent, in its message's place, or the read fails and
//     nothing is fed (LN-I11); no row is computed, ordered or batched differently by anything here;
//   - a row leaves RAM only after its sealed record is written whole and flushed (LN-I10): put() says no, the caller keeps it;
//   - the key: 32 random bytes of the system's, made at the first spill, held in this process's RAM alone, written nowhere
//     (LN-I12); the caller locks its page (key_ptr, key_lock_due). A file left by a process that ended is noise;
//   - the cipher: XChaCha20-Poly1305 (Monocypher's crypto_aead_lock); the nonce is the record's number, a counter from 1 that
//     is never used twice (a failed write's number is spent too); the tag covers the rows and
//     "DNIL1" | number (u64) | pos0 (u32) | n (u32) | width (u32), little-endian;
//   - the file: <MT_BLOCK_INLOG_DIR>/inlog-<pid>-<16 hex>.sp, one a process; a record is its sealed rows and the 16-byte tag at an
//     offset the head keeps in RAM; no header, no index. Removed when its last record dies, at the process's end, and (any
//     inlog-*.sp of the folder) at the next process's first spill;
//   - no folder given: nothing is spilled (the caller keeps every row in RAM, as before round 973).
// Round 975 (chain-spec 27.10, LN-I14): a dead record's place in the file is used again by a later record (Free: the free
// places by offset, neighbours joined, a place at the file's end drawing the end back). Every record is still sealed under a
// new number, so no nonce is used twice whatever place its bytes rest in; a live record's place is never in the list.
// Named limits: the file's size on the disk does not shrink while any record of it lives; a write that failed is tried again
// after 60 s.
// The selftest (selftest()) is pure: the record's seal and its refusals, the rule of when a message may leave RAM, the figure's
// reading; it opens no file.
#pragma once
#include "mt-id.h"   // Monocypher (through dn-sign.h) and mtid::os_random, mtid::hex
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <vector>
#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace mtil {

// ---- the figure and the folder (read once a process)
inline double mb_of(const char * e) { if (!e || !*e) return 256.0; const double x = atof(e); return x > 0 ? x : 0.0; }   // pure; 0 (or less, or not a number): no bound
inline double budget_mb() { static const double v = mb_of(getenv("MT_BLOCK_INLOG_MB")); return v; }
inline std::string dir() { static const std::string d = [] { const char * e = getenv("MT_BLOCK_INLOG_DIR"); return std::string(e ? e : ""); }(); return d; }

// ---- when a message may leave RAM (pure): the block's rows in RAM pass its share, and the message is older than the step
// being sent (i: the message's place in the log; live_from: the first message of the step in flight)
inline bool may_spill(uint64_t ram_bytes, uint64_t share_bytes, size_t i, size_t live_from) { return ram_bytes > share_bytes && i < live_from; }

// ---- a record (pure): the rows sealed, then the tag
static const size_t TAG_B = 16;
inline void nonce_of(uint64_t no, uint8_t n24[24]) { memset(n24, 0, 24); for (int i = 0; i < 8; i++) n24[i] = (uint8_t) (no >> (8 * i)); }
inline std::string ad_of(uint64_t no, int32_t pos0, uint32_t n, uint32_t width) {
    std::string a = "DNIL1"; for (int i = 0; i < 8; i++) a += (char) (uint8_t) (no >> (8 * i));
    const uint32_t f[3] = { (uint32_t) pos0, n, width }; for (uint32_t x : f) for (int i = 0; i < 4; i++) a += (char) (uint8_t) (x >> (8 * i));
    return a;
}
inline void rec_seal(const uint8_t key[32], uint64_t no, int32_t pos0, uint32_t n, uint32_t width, const float * rows, std::vector<uint8_t> & out) {
    const size_t b = (size_t) n * (size_t) width * 4; out.assign(b + TAG_B, 0); uint8_t nn[24]; nonce_of(no, nn); const std::string ad = ad_of(no, pos0, n, width);
    crypto_aead_lock(out.data(), out.data() + b, key, nn, (const uint8_t *) ad.data(), ad.size(), (const uint8_t *) rows, b);
}
inline bool rec_open(const uint8_t key[32], uint64_t no, int32_t pos0, uint32_t n, uint32_t width, const uint8_t * rec, size_t rec_len, std::vector<float> & rows) {
    const size_t b = (size_t) n * (size_t) width * 4; rows.clear(); if (rec_len != b + TAG_B || b == 0) return false;
    rows.assign((size_t) n * (size_t) width, 0.0f); uint8_t nn[24]; nonce_of(no, nn); const std::string ad = ad_of(no, pos0, n, width);
    if (crypto_aead_unlock((uint8_t *) rows.data(), rec + b, key, nn, (const uint8_t *) ad.data(), ad.size(), rec, b) != 0) { rows.clear(); return false; }
    return true;
}

// ---- the free places of the file (pure; round 975, LN-I14): dead records' places by offset. give: a place back, joined with
// a free neighbour on either side; one that then ends at the file's end draws the end back and is not kept. take: the first
// place that holds len bytes (the rest of a larger one stays free); false: none, the caller writes at the end
struct Free {
    std::map<uint64_t, uint64_t> m;   // offset -> length
    uint64_t bytes() const { uint64_t b = 0; for (auto & kv : m) b += kv.second; return b; }
    void give(uint64_t off, uint64_t len, uint64_t & end) {
        if (len == 0) return;
        auto nx = m.lower_bound(off);
        if (nx != m.begin()) { auto pv = std::prev(nx); if (pv->first + pv->second == off) { off = pv->first; len += pv->second; m.erase(pv); } }
        if (nx != m.end() && off + len == nx->first) { len += nx->second; m.erase(nx); }
        if (off + len == end) end = off; else m[off] = len;
    }
    bool take(uint64_t len, uint64_t & off) {
        for (auto it = m.begin(); it != m.end(); ++it) if (it->second >= len) { off = it->first; const uint64_t rest = it->second - len; m.erase(it); if (rest) m[off + len] = rest; return true; }
        return false;
    }
};

// ---- the store: one file a process, every block's and every parked conversation's records in it
struct Store {
    std::mutex mu; uint8_t key[32] = { 0 }; bool keyed = false, lock_due = false, swept = false, at_exit = false;
    FILE * f = nullptr; std::string path, bad_why; uint64_t next_no = 1, end = 0, live = 0; time_t bad_until = 0;
    uint64_t n_put = 0, n_get = 0, n_bad = 0, b_put = 0;
    Free fr; uint64_t gen = 0, n_reuse = 0;   // round 975: the file's free places; the file's count (a record of an earlier file frees nothing here); places used again
};
inline Store & store() { static Store * s = new Store; return *s; }   // never destroyed: a record may die after the statics
inline bool seek64(FILE * f, uint64_t off) {
#ifdef _WIN32
    return _fseeki64(f, (long long) off, SEEK_SET) == 0;
#else
    return fseeko(f, (off_t) off, SEEK_SET) == 0;
#endif
}
inline void close_file_l(Store & S) { if (S.f) { fclose(S.f); S.f = nullptr; std::error_code ec; std::filesystem::remove(std::filesystem::u8path(S.path), ec); } S.end = 0; S.fr.m.clear(); }
inline void at_exit_close() {   // the process's end: the file removed, the key wiped (a thread still inside the store: left as it is, removed at the next start)
    Store & S = store(); if (!S.mu.try_lock()) return;
    close_file_l(S); crypto_wipe(S.key, 32); S.keyed = false; S.mu.unlock();
}
struct Ref {   // a spilled message's place; its death frees the record (and the file with its last)
    uint64_t no = 0, off = 0; uint32_t n = 0, width = 0; int32_t pos0 = 0; uint64_t gen = 0;
    Ref() = default; Ref(const Ref &) = delete; Ref & operator=(const Ref &) = delete;
    ~Ref() {   // round 975 (LN-I14): its place free for a later record; a record of an earlier file (gen) is not this file's
        Store & S = store(); std::lock_guard<std::mutex> g(S.mu); if (gen != S.gen || !S.f) return;
        if (S.live > 0 && --S.live == 0) close_file_l(S); else S.fr.give(off, (uint64_t) n * (uint64_t) width * 4 + TAG_B, S.end);
    }
};
inline uint64_t reused() { Store & S = store(); std::lock_guard<std::mutex> g(S.mu); return S.n_reuse; }   // round 975: records written into a dead record's place
inline bool key_lock_due() { Store & S = store(); std::lock_guard<std::mutex> g(S.mu); const bool d = S.lock_due; S.lock_due = false; return d; }   // true once, after the key is made
inline void * key_ptr() { return store().key; }
inline void figures(uint64_t & puts, uint64_t & gets, uint64_t & bad, uint64_t & live, uint64_t & bytes) { Store & S = store(); std::lock_guard<std::mutex> g(S.mu); puts = S.n_put; gets = S.n_get; bad = S.n_bad; live = S.live; bytes = S.b_put; }

// a message's rows into the spill: its place, or null (why) and nothing has changed for the caller
inline std::shared_ptr<const Ref> put(int32_t pos0, uint32_t n, uint32_t width, const float * rows, std::string & why) {
    why.clear(); Store & S = store(); std::lock_guard<std::mutex> g(S.mu); const time_t now = time(nullptr);
    auto fail = [&](const std::string & w) { why = w; S.bad_why = w; S.bad_until = now + 60; return std::shared_ptr<const Ref>(); };
    if (dir().empty()) { why = "no folder (MT_BLOCK_INLOG_DIR)"; return nullptr; }
    if (n == 0 || width == 0 || !rows) { why = "an empty message"; return nullptr; }
    if (S.bad_until && now < S.bad_until) { why = S.bad_why; return nullptr; }
    if (!S.keyed) { if (!mtid::os_random(S.key, 32)) return fail("no random bytes for its key"); S.keyed = true; S.lock_due = true; }
    if (!S.f) {
        std::error_code ec;
        if (!S.swept) {   // files a process that ended left: unreadable (their keys are gone), removed
            S.swept = true;
            for (std::filesystem::directory_iterator it(std::filesystem::u8path(dir()), ec), en; !ec && it != en; it.increment(ec)) {
                const std::string nm = it->path().filename().u8string();
                if (nm.size() > 9 && nm.compare(0, 6, "inlog-") == 0 && nm.compare(nm.size() - 3, 3, ".sp") == 0) { std::error_code e2; std::filesystem::remove(it->path(), e2); }
            }
        }
        uint8_t r8[8]; if (!mtid::os_random(r8, 8)) return fail("no random bytes for its file's name");
#ifdef _WIN32
        const long pid = (long) _getpid();
#else
        const long pid = (long) getpid();
#endif
        S.path = dir() + "/inlog-" + std::to_string(pid) + "-" + mtid::hex(r8, 8) + ".sp"; S.end = 0;
#ifdef _WIN32
        S.f = _wfopen(std::filesystem::u8path(S.path).wstring().c_str(), L"w+b");
#else
        S.f = fopen(S.path.c_str(), "w+b");
#endif
        if (!S.f) return fail("its file cannot be made in the folder");
        S.gen++; S.live = 0; S.fr.m.clear();   // round 975: a new file: no place of an earlier one is its
        if (!S.at_exit) { S.at_exit = true; atexit(at_exit_close); }
    }
    const uint64_t no = S.next_no++;   // spent whatever happens next: a nonce is never used twice
    std::vector<uint8_t> rec; rec_seal(S.key, no, pos0, n, width, rows, rec);
    uint64_t at = S.end; const bool re = S.fr.take(rec.size(), at);   // round 975 (LN-I14): a dead record's place first, else the file's end
    if (!re) at = S.end;
    if (!seek64(S.f, at) || fwrite(rec.data(), 1, rec.size(), S.f) != rec.size() || fflush(S.f) != 0) {
        clearerr(S.f); if (re) S.fr.give(at, rec.size(), S.end);   // the place back: what a short write left in it is no record's
        if (S.live == 0) close_file_l(S);
        return fail("a write to its file failed (the disk full?)");
    }
    auto r = std::make_shared<Ref>(); r->no = no; r->off = at; r->n = n; r->width = width; r->pos0 = pos0; r->gen = S.gen;
    if (re) S.n_reuse++; else S.end += rec.size();
    S.live++; S.n_put++; S.b_put += rec.size();
    return r;
}
// a spilled message's rows back, checked: null (why) when the record does not read as it was written
inline std::shared_ptr<const std::vector<float>> get(const Ref & r, std::string & why) {
    why.clear(); Store & S = store(); std::lock_guard<std::mutex> g(S.mu);
    auto fail = [&](const char * w) { why = w; S.n_bad++; return std::shared_ptr<const std::vector<float>>(); };
    if (!S.f || !S.keyed) return fail("the spill file is not open");
    std::vector<uint8_t> rec((size_t) r.n * (size_t) r.width * 4 + TAG_B);
    if (!seek64(S.f, r.off) || fread(rec.data(), 1, rec.size(), S.f) != rec.size()) { clearerr(S.f); return fail("its record is not in the file whole"); }
    auto v = std::make_shared<std::vector<float>>();
    if (!rec_open(S.key, r.no, r.pos0, r.n, r.width, rec.data(), rec.size(), *v)) return fail("its record is not what was written (the tag fails)");
    S.n_get++; return v;
}

// ---- round 975: the free places' rules (pure): "" or what failed
inline std::string selftest_free() {
    Free f; uint64_t end = 300, off = 0;
    f.give(100, 50, end);
    if (f.take(60, off)) return "a place too small given";
    f.give(200, 100, end);
    if (end != 200 || f.m.size() != 1) return "the end drawn back by a place that reaches it";
    f.give(150, 50, end);
    if (end != 100 || !f.m.empty()) return "neighbours joined down to the end";
    end = 300; f.give(0, 40, end); f.give(80, 20, end); f.give(40, 40, end);
    if (f.m.size() != 1 || f.m.begin()->first != 0 || f.m.begin()->second != 100 || f.bytes() != 100) return "three places joined";
    if (!f.take(30, off) || off != 0 || f.m.size() != 1 || f.m.begin()->first != 30 || f.m.begin()->second != 70) return "a place cut from a larger one";
    if (!f.take(70, off) || off != 30 || !f.m.empty()) return "a place taken whole";
    if (f.take(1, off)) return "a place from nothing";
    {   // 400 gives and takes against a map of the bytes in use: no place given out twice, none lost
        Free g; uint64_t e = 0; std::vector<std::pair<uint64_t, uint64_t>> liv; std::vector<uint8_t> use; uint32_t x = 12345;
        for (int i = 0; i < 400; i++) {
            x = x * 1664525u + 1013904223u; const uint64_t len = 16 + (x >> 24) % 96;
            if (liv.size() > 3 && (x >> 8) % 3 == 0) { const size_t k = (size_t) ((x >> 12) % liv.size()); for (uint64_t b = liv[k].first; b < liv[k].first + liv[k].second; b++) use[(size_t) b] = 0; g.give(liv[k].first, liv[k].second, e); liv.erase(liv.begin() + (long) k); continue; }
            uint64_t at = 0; if (!g.take(len, at)) { at = e; e += len; }
            if (use.size() < e) use.resize((size_t) e, 0);
            for (uint64_t b = at; b < at + len; b++) { if (use[(size_t) b]) return "a live record's place given to another"; use[(size_t) b] = 1; }
            liv.push_back({ at, len });
        }
        uint64_t lv = 0; for (auto & p : liv) lv += p.second;
        if (lv + g.bytes() != e) return "a place lost (live and free do not make the file)";
        for (auto & kv : g.m) if (kv.first + kv.second > e) return "a free place past the end";
    }
    return "";
}
// ---- round 975: a check on a real file, for the suite's LN14 through the test one-shot `mt-block inlog-check` (a file in
// MT_BLOCK_INLOG_DIR, removed with its last record): "" or what failed. One thread; the store's fields are read as they stand
inline std::string file_check() {
    if (dir().empty()) return "no folder (MT_BLOCK_INLOG_DIR)";
    Store & S = store(); std::string why;
    std::vector<float> a(64, 1.5f), b(32, -2.0f), c(64, 3.25f), d(64, 4.0f), e(16, 5.0f);
    auto same = [&](const std::shared_ptr<const Ref> & r, const std::vector<float> & v) { std::string w; auto g = get(*r, w); return g && g->size() == v.size() && memcmp(g->data(), v.data(), v.size() * 4) == 0; };
    auto ra = put(0, 1, 64, a.data(), why); if (!ra) return "the first record: " + why;
    auto rb = put(1, 1, 32, b.data(), why); auto rc = put(2, 1, 64, c.data(), why); if (!rb || !rc) return "the second and third records: " + why;
    if (ra->off != 0 || rb->off != 272 || rc->off != 416 || S.end != 688) return "three records one after another";
    const std::string path = S.path;
    ra.reset();
    auto rd = put(3, 1, 64, d.data(), why); if (!rd) return "a record after a death: " + why;
    if (rd->off != 0 || S.end != 688 || reused() != 1) return "a dead record's place not used again";
    if (!same(rb, b) || !same(rc, c) || !same(rd, d)) return "the records around a place used again do not read as written";
    rc.reset(); if (S.end != 416) return "the end not drawn back by the last record's death";
    auto re = put(4, 1, 16, e.data(), why); if (!re || re->off != 416 || S.end != 496) return "a record at the drawn-back end";
    rd.reset(); rb.reset(); if (S.fr.m.size() != 1 || S.fr.m.begin()->first != 0 || S.fr.m.begin()->second != 416) return "two dead neighbours not joined";
    auto rf = put(5, 1, 32, b.data(), why); if (!rf || rf->off != 0 || reused() != 2) return "a smaller record into a joined place";
    if (!same(re, e) || !same(rf, b)) return "the last records do not read as written";
    if (!(rf->no > re->no && re->no > 0)) return "a record's number not new";
    {   // a byte of a live record changed in the file (through the store's own stream): its read fails, the other reads
        unsigned char ch = 0; if (!seek64(S.f, 420) || fread(&ch, 1, 1, S.f) != 1) return "the file not read";
        ch ^= 0x55; if (!seek64(S.f, 420) || fwrite(&ch, 1, 1, S.f) != 1 || fflush(S.f) != 0) return "the file not written";
    }
    if (same(re, e)) return "a changed record read as written";
    if (!same(rf, b)) return "a record beside a changed one does not read";
    re.reset(); rf.reset();
    std::error_code ec; if (std::filesystem::exists(std::filesystem::u8path(path), ec)) return "the file left after its last record";
    return "";
}

// ---- the selftest (pure: no file, no folder): "" or what failed
inline std::string selftest() {
    uint8_t k[32], k2[32]; for (int i = 0; i < 32; i++) { k[i] = (uint8_t) (i * 7 + 1); k2[i] = (uint8_t) (i * 7 + 2); }
    std::vector<float> rows(12); for (int i = 0; i < 12; i++) rows[(size_t) i] = 0.25f * (float) i - 1.0f;
    std::vector<uint8_t> rec; rec_seal(k, 5, 100, 3, 4, rows.data(), rec);
    if (rec.size() != 48 + TAG_B) return "a record's size";
    if (memcmp(rec.data(), rows.data(), 48) == 0) return "a record that holds its rows readably";
    std::vector<float> back;
    if (!rec_open(k, 5, 100, 3, 4, rec.data(), rec.size(), back) || back.size() != 12 || memcmp(back.data(), rows.data(), 48) != 0) return "a record read back";
    { std::vector<uint8_t> c = rec; c[7] ^= 1; if (rec_open(k, 5, 100, 3, 4, c.data(), c.size(), back) || !back.empty()) return "a changed row byte taken"; }
    { std::vector<uint8_t> c = rec; c[48 + 3] ^= 1; if (rec_open(k, 5, 100, 3, 4, c.data(), c.size(), back)) return "a changed tag taken"; }
    if (rec_open(k, 6, 100, 3, 4, rec.data(), rec.size(), back)) return "another record's number taken";
    if (rec_open(k, 5, 101, 3, 4, rec.data(), rec.size(), back)) return "another position taken";
    if (rec_open(k, 5, 100, 4, 3, rec.data(), rec.size(), back)) return "another shape taken";
    if (rec_open(k2, 5, 100, 3, 4, rec.data(), rec.size(), back)) return "another key taken";
    if (rec_open(k, 5, 100, 3, 4, rec.data(), rec.size() - 1, back)) return "a short record taken";
    { std::vector<uint8_t> r2; rec_seal(k, 6, 100, 3, 4, rows.data(), r2); if (memcmp(r2.data(), rec.data(), 48) == 0) return "two numbers, one stream"; }
    if (!may_spill(101, 100, 0, 1) || may_spill(100, 100, 0, 1) || may_spill(101, 100, 1, 1) || may_spill(101, 100, 5, 1)) return "when a message may leave RAM";
    if (mb_of(nullptr) != 256.0 || mb_of("") != 256.0 || mb_of("64") != 64.0 || mb_of("0") != 0.0 || mb_of("-3") != 0.0 || mb_of("x") != 0.0) return "the figure's reading";
    if (ad_of(1, 2, 3, 4).size() != 5 + 8 + 12) return "the tag's other bytes";
    { const std::string fw = selftest_free(); if (!fw.empty()) return "the free places: " + fw; }   // round 975
    return "";
}

}   // namespace mtil
