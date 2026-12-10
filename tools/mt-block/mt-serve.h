// mt-serve.h: mt-block's head-serve channel (docs\block-layer-spec.md 7z; program-spec 6.3's H-R1 to H-R7; round 378).
// One JSON object a line on the process's own standard input (the engine's ops) and standard output (the head's events);
// nothing else ever goes to that output (HS-I1): take_stdio() keeps it for the channel and turns descriptor 1 to standard
// error. The pure parts (the JSON reader and writer, the UTF-8 cut, the op checks, the events' text, the END line's code,
// the resumed turns' units) need no model and no llama: tools\mt-block\test\serve_check.cpp tests them outside mt-block,
// and mt-block's selftest runs selftest() too. No event carries a member's key, address, port, network, device or kind,
// nor anything of a check, an exam or an outvote (HS-I5): the builders below are the only writers of events.
#pragma once
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#else
#include <unistd.h>
#include <signal.h>
#endif

namespace hs {

static const size_t LINE_MAX_BYTES = 1u << 20;     // a line in or out (7z)
// round 517 (chain-spec 27.5, LN-I5): a line in holds an open's resume of C positions with its records: max(1 MiB, 48 x C), set by
// mt-block's head-serve from its MT_BLOCK_CTX before the reader starts (this header reads no environment: serve_check builds it too)
inline size_t & line_max() { static size_t v = LINE_MAX_BYTES; return v; }
static const size_t TURN_MAX_BYTES = 65536;        // a turn's text (chain-spec 19.4's bound)
static const size_t SYSTEM_MAX_BYTES = 8192;       // round 402 (7z, PJ-R1): the open's system text
static const int DEPTH_MAX = 16;
static const int TAIL_ENV = -2, TAIL_NONE = -1;   // round 383 (7z, N8): Open::tail not given (MT_BLOCK_TAIL from the environment), or "none"
inline double now_ms() { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count(); }   // mt-block's own clock (the same steady clock)

// ---- UTF-8: the length of one well-formed character at s[i] (1-4), 0 when the bytes there are none (RFC 3629: no overlong
// form, no surrogate, nothing above U+10FFFF)
inline size_t utf8_len(const std::string & s, size_t i) {
    if (i >= s.size()) return 0;
    const unsigned char c = (unsigned char) s[i];
    if (c < 0x80) return 1;
    size_t n = 0; unsigned char lo = 0x80, hi = 0xBF;
    if (c >= 0xC2 && c <= 0xDF) n = 2;
    else if (c == 0xE0) { n = 3; lo = 0xA0; }
    else if ((c >= 0xE1 && c <= 0xEC) || c == 0xEE || c == 0xEF) n = 3;
    else if (c == 0xED) { n = 3; hi = 0x9F; }
    else if (c == 0xF0) { n = 4; lo = 0x90; }
    else if (c >= 0xF1 && c <= 0xF3) n = 4;
    else if (c == 0xF4) { n = 4; hi = 0x8F; }
    else return 0;
    if (i + n > s.size()) return 0;
    const unsigned char c1 = (unsigned char) s[i + 1]; if (c1 < lo || c1 > hi) return 0;
    for (size_t k = 2; k < n; k++) if ((((unsigned char) s[i + k]) & 0xC0) != 0x80) return 0;
    return n;
}
// where a text may be cut for telling: the largest p in [from, to] that leaves no character half at its end (a lead byte
// whose sequence is not complete yet is held back; a byte that can start no character is not held: it goes out as U+FFFD)
inline size_t utf8_cut(const std::string & s, size_t from, size_t to) {
    if (to > s.size()) to = s.size();
    size_t k = to; int cont = 0;
    while (k > from && cont < 3 && (((unsigned char) s[k - 1]) & 0xC0) == 0x80) { k--; cont++; }
    if (k == from) return to;
    const unsigned char c = (unsigned char) s[k - 1];
    const int need = (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 1;
    if (need > 1 && cont + 1 < need) return k - 1;
    return to;
}
// the characters of s[from, to) as the engine holds them: each whole character one, each other byte one (its U+FFFD)
inline size_t cp_count(const std::string & s, size_t from, size_t to) {
    size_t n = 0, i = from; if (to > s.size()) to = s.size();
    while (i < to) { const size_t l = utf8_len(s, i); i += (l == 0 || i + l > to) ? 1 : l; n++; }
    return n;
}

// ---- JSON (RFC 8259): a value read strictly (one value, no key twice, at most 16 levels, well-formed UTF-8)
struct J {
    enum T { NUL, BOOL, NUM, STR, ARR, OBJ } t = NUL;
    bool b = false; double n = 0; std::string s; std::vector<J> a; std::vector<std::pair<std::string, J>> o;
    const J * get(const char * k) const { if (t != OBJ) return nullptr; for (auto & kv : o) if (kv.first == k) return &kv.second; return nullptr; }
    bool is_int() const { return t == NUM && std::floor(n) == n && std::fabs(n) < 9007199254740992.0; }
};
struct Reader {
    const std::string & x; size_t i = 0; int depth = 0; std::string why;
    explicit Reader(const std::string & s) : x(s) {}
    bool fail(const char * w) { if (why.empty()) why = w; return false; }
    void ws() { while (i < x.size() && (x[i] == ' ' || x[i] == '\t' || x[i] == '\r' || x[i] == '\n')) i++; }
    static void put(std::string & o, uint32_t u) {
        if (u < 0x80) o.push_back((char) u);
        else if (u < 0x800) { o.push_back((char) (0xC0 | (u >> 6))); o.push_back((char) (0x80 | (u & 63))); }
        else if (u < 0x10000) { o.push_back((char) (0xE0 | (u >> 12))); o.push_back((char) (0x80 | ((u >> 6) & 63))); o.push_back((char) (0x80 | (u & 63))); }
        else { o.push_back((char) (0xF0 | (u >> 18))); o.push_back((char) (0x80 | ((u >> 12) & 63))); o.push_back((char) (0x80 | ((u >> 6) & 63))); o.push_back((char) (0x80 | (u & 63))); }
    }
    bool hex4(uint32_t & u) {
        if (i + 4 > x.size()) { return fail("a short \\u escape"); } u = 0;
        for (int q = 0; q < 4; q++) { const char c = x[i++]; u <<= 4;
            if (c >= '0' && c <= '9') u |= (uint32_t) (c - '0'); else if (c >= 'a' && c <= 'f') u |= (uint32_t) (c - 'a' + 10); else if (c >= 'A' && c <= 'F') u |= (uint32_t) (c - 'A' + 10); else return fail("a bad \\u escape"); }
        return true;
    }
    bool str(std::string & o) {
        if (i >= x.size() || x[i] != '"') { return fail("not JSON"); } i++; o.clear();
        while (i < x.size()) {
            const unsigned char c = (unsigned char) x[i];
            if (c == '"') { i++; return true; }
            if (c < 0x20) return fail("a control byte in a string");
            if (c == '\\') {
                if (++i >= x.size()) return fail("a string not closed");
                const char e = x[i++];
                switch (e) {
                    case '"': o.push_back('"'); break; case '\\': o.push_back('\\'); break; case '/': o.push_back('/'); break;
                    case 'b': o.push_back('\b'); break; case 'f': o.push_back('\f'); break; case 'n': o.push_back('\n'); break;
                    case 'r': o.push_back('\r'); break; case 't': o.push_back('\t'); break;
                    case 'u': { uint32_t u = 0; if (!hex4(u)) return false;
                        if (u >= 0xD800 && u <= 0xDBFF) { uint32_t w = 0; if (i + 1 >= x.size() || x[i] != '\\' || x[i + 1] != 'u') return fail("a lone surrogate"); i += 2; if (!hex4(w)) return false; if (w < 0xDC00 || w > 0xDFFF) return fail("a lone surrogate"); u = 0x10000 + ((u - 0xD800) << 10) + (w - 0xDC00); }
                        else if (u >= 0xDC00 && u <= 0xDFFF) return fail("a lone surrogate");
                        put(o, u); break; }
                    default: return fail("a bad escape");
                }
                continue;
            }
            const size_t l = utf8_len(x, i); if (l == 0) return fail("not UTF-8");
            o.append(x, i, l); i += l;
        }
        return fail("a string not closed");
    }
    bool num(double & v) {
        const size_t s0 = i; auto dig = [&]() { return i < x.size() && x[i] >= '0' && x[i] <= '9'; };
        if (i < x.size() && x[i] == '-') i++;
        if (i < x.size() && x[i] == '0') i++; else if (dig()) { while (dig()) i++; } else return fail("not JSON");
        if (i < x.size() && x[i] == '.') { i++; if (!dig()) return fail("not JSON"); while (dig()) i++; }
        if (i < x.size() && (x[i] == 'e' || x[i] == 'E')) { i++; if (i < x.size() && (x[i] == '+' || x[i] == '-')) i++; if (!dig()) return fail("not JSON"); while (dig()) i++; }
        v = strtod(x.substr(s0, i - s0).c_str(), nullptr); if (!std::isfinite(v)) return fail("a number out of range");
        return true;
    }
    bool lit(const char * w) { const size_t n = strlen(w); if (x.compare(i, n, w) != 0) return fail("not JSON"); i += n; return true; }
    bool val(J & v) {
        ws(); if (i >= x.size()) return fail("not JSON");
        const char c = x[i];
        if (c == '{' || c == '[') {
            if (++depth > DEPTH_MAX) return fail("nested too deep");
            const char close = c == '{' ? '}' : ']'; v.t = c == '{' ? J::OBJ : J::ARR; i++; ws();
            if (i < x.size() && x[i] == close) { i++; depth--; return true; }
            for (;;) {
                ws();
                if (v.t == J::OBJ) {
                    std::string k; if (!str(k)) return false;
                    for (auto & kv : v.o) if (kv.first == k) return fail("a key twice");
                    ws(); if (i >= x.size() || x[i] != ':') return fail("not JSON"); i++;
                    J e; if (!val(e)) return false; v.o.emplace_back(k, std::move(e));
                } else { J e; if (!val(e)) return false; v.a.push_back(std::move(e)); }
                ws(); if (i < x.size() && x[i] == ',') { i++; continue; }
                if (i < x.size() && x[i] == close) { i++; depth--; return true; }
                return fail("not JSON");
            }
        }
        if (c == '"') { v.t = J::STR; return str(v.s); }
        if (c == 't') { v.t = J::BOOL; v.b = true; return lit("true"); }
        if (c == 'f') { v.t = J::BOOL; v.b = false; return lit("false"); }
        if (c == 'n') { v.t = J::NUL; return lit("null"); }
        v.t = J::NUM; return num(v.n);
    }
};
inline bool parse(const std::string & s, J & v, std::string & why) {
    Reader r(s); v = J();
    if (!r.val(v)) { why = r.why; return false; }
    r.ws(); if (r.i != s.size()) { why = "more after the value"; return false; }
    return true;
}
// a JSON string of s: RFC 8259's escapes; a byte that is no part of a whole UTF-8 character as \ufffd (one a byte)
inline std::string q(const std::string & s) {
    std::string o; o.reserve(s.size() + 2); o.push_back('"'); size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = (unsigned char) s[i];
        if (c < 0x80) {
            switch (c) {
                case '"': o += "\\\""; break; case '\\': o += "\\\\"; break; case '\n': o += "\\n"; break; case '\r': o += "\\r"; break;
                case '\t': o += "\\t"; break; case '\b': o += "\\b"; break; case '\f': o += "\\f"; break;
                default: if (c < 0x20 || c == 0x7F) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; } else o.push_back((char) c);
            }
            i++; continue;
        }
        const size_t l = utf8_len(s, i); if (l == 0) { o += "\\ufffd"; i++; continue; }
        o.append(s, i, l); i += l;
    }
    o.push_back('"'); return o;
}

// ---- the ops' checks (7z's "In"): nullptr when it holds, else the refusal's code; field, the field's name
struct Mark { bool own = false, friend_ = false, relay = false; };
struct Open {
    std::string model, layout, reach;
    int split = -1; std::vector<int> cuts;
    std::vector<std::vector<std::string>> blocks;     // each block's members as "a.b.c.d:port"
    std::map<std::string, Mark> marks;
    std::vector<std::pair<std::string, std::string>> resume;   // (user, answer), oldest first
    int tail = TAIL_ENV;                              // round 383 (7z, N8; D11): the tail's first layer, TAIL_NONE, or TAIL_ENV (not given)
    bool record = false;                              // round 481 (7z, HS-O2 (2a)): every answer's record in its end
    std::vector<J> recs;                              // round 481: each resumed turn's record (J::NUL: none), resume's order
    bool stopped = false;                             // round 954 (7z, HS-O5): the resume's last entry carries "stopped": true (its answer's last end said stopped with no code)
    std::string modelhex;                             // round 480 (7z, E.17 (a)): the template's model (32 lower-case hex; "" none: the environment's MT_BLOCK_UNITS_MODEL)
    std::string system;                               // round 402 (7z, PJ-R1): the conversation's system text ("" none)
    bool choose = false;                              // round 450 (7z, HS-O1): the head finds members by their cards within the reach
    bool cuts_choose = false;                         // round 492 (7z, E.17 (b)): "cuts":"choose", the head cuts its own slices (with choose only)
    size_t rec_max = 0;                               // round 494 (7z, G.37 (b), HS-I38): the open's bound of a record's steps (0: not given, 64 KiB)
    bool summary = false;                             // round 990 (chain-spec 27.11 stage 4): the resume holds a summary entry (its turn resume[1]; MT_BLOCK_SUMMARY=1 only)
    std::string tagkey;                               // round 783 (7z, HS-O3's tag key): its 32 bytes, "" none; in RAM only, never in a line or a file (HS-I8)
};
struct Turn { std::string text; int max_words = 1024; bool cont = false; };   // round 401 (7z, AT-R1): cont, a continue (no text)
inline bool addr_norm(const std::string & a, std::string & out) {   // "port" or "a.b.c.d:port" (IPv4, each 0-255; port 1-65535)
    std::string host = "127.0.0.1", ps = a; const size_t c = a.rfind(':');
    if (c != std::string::npos) {
        host = a.substr(0, c); ps = a.substr(c + 1); int parts = 0; size_t i = 0;
        while (i <= host.size()) { size_t e = host.find('.', i); if (e == std::string::npos) e = host.size(); const std::string d = host.substr(i, e - i);
            if (d.empty() || d.size() > 3) { return false; } for (char ch : d) if (ch < '0' || ch > '9') return false; if (atoi(d.c_str()) > 255) return false; parts++; i = e + 1; if (e == host.size()) break; }
        if (parts != 4) return false;
    }
    if (ps.empty() || ps.size() > 5) { return false; } for (char ch : ps) if (ch < '0' || ch > '9') return false;
    const int p = atoi(ps.c_str()); if (p < 1 || p > 65535) return false;
    out = host + ":" + std::to_string(p); return true;
}
inline bool hex32(const std::string & x) {   // round 480 (7z, E.17 (a)): 32 lower-case hex, units-spec 8d's MODELHEX
    if (x.size() != 32) return false;
    for (char ch : x) if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    return true;
}
// round 990 (block-layer-spec 8q round 990 (1); chain-spec 27.11 stage 4): two lab switches head-serve sets once at its start, before its
// reader runs (unset: false, the checks as v2.248's): MT_BLOCK_REACH_NETWORK (the reach network taken) and MT_BLOCK_SUMMARY (a resume's
// summary entry taken). The summary turn's lead, the hidden turn's request (the lane's wording, named) and the entry's bound
inline bool & reach_net_flag() { static bool v = false; return v; }
inline bool & summary_flag() { static bool v = false; return v; }
inline const char * sum_lead() { return "Summary of the earlier conversation:\n"; }
inline const char * sum_ask() { return "Summarize the conversation so far in at most 300 words. Keep every name, number, decision and open question. Write only the summary."; }
static const size_t SUM_MAX_BYTES = 8192;
inline const char * open_check(const J & j, Open & o, std::string & field) {
    o = Open(); field.clear();
    auto bad = [&](const char * f) { field = f; return "bad_field"; };
    const J * m = j.get("model"); if (!m || m->t != J::STR || m->s.empty() || m->s.size() > 4096) return bad("model"); o.model = m->s;
    const J * sp = j.get("split"); if (!sp || !sp->is_int() || sp->n < 1 || sp->n > 4095) return bad("split"); o.split = (int) sp->n;
    if (const J * l = j.get("layout")) { if (l->t == J::STR && !l->s.empty() && l->s.size() <= 4096) o.layout = l->s; else if (l->t != J::NUL) return bad("layout"); }
    if (const J * c = j.get("cuts")) {
        if (c->t == J::ARR) { int prev = o.split; if (c->a.empty() || c->a.size() > 7) return bad("cuts"); for (auto & e : c->a) { if (!e.is_int() || e.n <= prev || e.n > 4095) return bad("cuts"); prev = (int) e.n; o.cuts.push_back(prev); } }
        else if (c->t == J::STR && c->s == "choose") o.cuts_choose = true;   // round 492 (7z, E.17 (b))
        else if (c->t != J::NUL) return bad("cuts");
    }
    if (const J * tl = j.get("tail")) {   // round 383 (7z, N8; release-profile-spec D11): a layer above the last block's first, "none", or null (MT_BLOCK_TAIL from the environment)
        if (tl->t == J::STR && tl->s == "none") o.tail = TAIL_NONE;
        else if (tl->is_int() && tl->n > (o.cuts.empty() ? o.split : o.cuts.back()) && tl->n <= 4095) o.tail = (int) tl->n;
        else if (tl->t != J::NUL) return bad("tail");
    }
    const J * r = j.get("reach"); if (!r || r->t != J::STR || (r->s != "mine" && r->s != "friends" && r->s != "network")) return bad("reach"); o.reach = r->s;
    if (const J * t = j.get("tier")) { if (t->t != J::NUL) { if (t->t != J::STR) return bad("tier"); field = "tier"; return "not_built"; } }
    bool choose = false;
    if (const J * ch = j.get("choose")) { if (ch->t != J::BOOL) return bad("choose"); choose = ch->b; }
    o.choose = choose;   // round 450 (7z, HS-O1): members optional with choose (absent or null: none given), a block's list may be empty
    if (o.cuts_choose && !choose) return bad("cuts");   // round 492 (7z, E.17 (b)): its own slices only with choose (a list of lists: the blocks' check below)
    const J * ms = j.get("members");
    std::vector<const std::vector<J> *> bl;
    if (!(choose && (!ms || ms->t == J::NUL))) {
        if (!ms || ms->t != J::ARR || (ms->a.empty() && !choose)) return bad("members");
        if (ms->a.empty() || ms->a[0].t != J::ARR) bl.push_back(&ms->a);   // one block ([] with choose: none given)
        else { for (auto & b : ms->a) { if (b.t != J::ARR) return bad("members"); bl.push_back(&b.a); } }
    }
    if (bl.size() > 8) return bad("members");
    for (auto * b : bl) {
        if ((b->empty() && !choose) || b->size() > 16) return bad("members");
        std::vector<std::string> one;
        for (auto & e : *b) {
            std::string a; Mark mk;
            if (e.t == J::STR) { if (!addr_norm(e.s, a)) return bad("members"); }
            else if (e.t == J::OBJ) {
                const J * ad = e.get("addr"); if (!ad || ad->t != J::STR || !addr_norm(ad->s, a)) return bad("members");
                const char * fl[3] = { "own", "friend", "relay" }; bool * fv[3] = { &mk.own, &mk.friend_, &mk.relay };
                for (int k = 0; k < 3; k++) if (const J * f = e.get(fl[k])) { if (f->t != J::BOOL) return bad("members"); *fv[k] = f->b; }
            } else return bad("members");
            for (auto & x : one) if (x == a) return bad("members");
            one.push_back(a); o.marks[a] = mk;
        }
        o.blocks.push_back(one);
    }
    if (choose && bl.empty()) o.blocks.assign(o.cuts.size() + 1, std::vector<std::string>());   // round 450: none given: every block from its cards
    if (o.blocks.size() != o.cuts.size() + 1) return bad("cuts");
    if (const J * rs = j.get("resume")) {
        if (rs->t == J::ARR) {
            if (rs->a.size() > 64) return bad("resume");
            for (auto & e : rs->a) {
                if (summary_flag()) if (const J * sm = e.get("summary")) {   // round 990 (chain-spec 27.11 stage 4): one entry right after M1's, its only field the text
                    if ((size_t) (&e - &rs->a[0]) != 1 || o.summary || e.o.size() != 1 || sm->t != J::STR || sm->s.empty() || sm->s.size() > SUM_MAX_BYTES) return bad("resume");
                    o.summary = true; o.resume.push_back({ std::string(sum_lead()) + sm->s, std::string() }); o.recs.push_back(J()); continue; }   // the summary turn: its text after the lead, an empty answer, no record
                const J * u = e.get("user"), * an = e.get("answer");
                if (!u || !an || u->t != J::STR || an->t != J::STR || u->s.empty() || u->s.size() > TURN_MAX_BYTES || an->s.size() > TURN_MAX_BYTES) return bad("resume");
                const J * rc = e.get("rec"); if (rc && rc->t != J::OBJ && rc->t != J::NUL) return bad("resume");   // round 481 (7z, HS-O2 (2a)): its record, an object or null
                const J * sp = e.get("stopped"); if (sp && sp->t != J::BOOL && sp->t != J::NUL) return bad("resume");   // round 954 (7z, HS-O5): the mark, a boolean or null (false, null or absent: closed)
                if (sp && sp->t == J::BOOL && sp->b) { if (&e != &rs->a.back()) return bad("resume"); o.stopped = true; }   // round 954 (7z, HS-O5): true on the last entry only
                o.resume.push_back({ u->s, an->s }); o.recs.push_back(rc && rc->t == J::OBJ ? *rc : J()); }
        } else if (rs->t != J::NUL) return bad("resume");
    }
    if (const J * sy = j.get("system")) {   // round 402 (7z, PJ-R1): a string of at most 8 KiB, or null (none)
        if (sy->t == J::STR) { if (sy->s.size() > SYSTEM_MAX_BYTES) return bad("system"); o.system = sy->s; }
        else if (sy->t != J::NUL) return bad("system");
    }
    if (const J * rd = j.get("record")) { if (rd->t == J::BOOL) o.record = rd->b; else if (rd->t != J::NUL) return bad("record"); }   // round 481 (7z, HS-O2 (2a))
    if (const J * rm = j.get("rec_max")) {   // round 494 (7z, G.37 (b), HS-I38): 65,536 to 917,504, or null
        if (rm->t != J::NUL) { if (!rm->is_int() || rm->n < 65536 || rm->n > 917504) return bad("rec_max"); o.rec_max = (size_t) rm->n; } }
    if (const J * tk = j.get("tagkey")) {   // round 783 (7z): 64 lower-case hex (its 32 bytes), or null (none)
        if (tk->t == J::STR && tk->s.size() == 64 && hex32(tk->s.substr(0, 32)) && hex32(tk->s.substr(32))) {
            o.tagkey.assign(32, '\0'); for (size_t i = 0; i < 32; i++) { auto nb = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }; o.tagkey[i] = (char) (nb(tk->s[2 * i]) * 16 + nb(tk->s[2 * i + 1])); } }
        else if (tk->t != J::NUL) return bad("tagkey");
    }
    if (const J * mh = j.get("modelhex")) {   // round 480 (7z, E.17 (a), HS-I30): 32 lower-case hex, or null (none: the environment's)
        if (mh->t == J::STR && hex32(mh->s)) o.modelhex = mh->s; else if (mh->t != J::NUL) return bad("modelhex");
    }
    if (o.reach == "network" && !reach_net_flag()) { field = "reach"; return "not_built"; }   // round 990 (8q round 990 (1)): taken with MT_BLOCK_REACH_NETWORK=1 (stage B, a lab switch)
    return nullptr;
}
inline const char * turn_check(const J & j, Turn & t, std::string & field) {
    t = Turn(); field.clear();
    const J * x = j.get("text"); if (!x || x->t != J::STR || x->s.empty() || x->s.size() > TURN_MAX_BYTES) { field = "text"; return "bad_field"; }
    t.text = x->s;
    if (const J * m = j.get("max_words")) { if (m->t != J::NUL) { if (!m->is_int() || m->n < 1 || m->n > 65535) { field = "max_words"; return "bad_field"; } t.max_words = (int) m->n; } }
    return nullptr;
}
// round 401 (7z, AT-R1): a continue's check: max_words absent or null 1,024, else an integer of 1 to 65,535
inline const char * cont_check(const J & j, Turn & t, std::string & field) {
    t = Turn(); t.cont = true; field.clear();
    if (const J * m = j.get("max_words")) { if (m->t != J::NUL) { if (!m->is_int() || m->n < 1 || m->n > 65535) { field = "max_words"; return "bad_field"; } t.max_words = (int) m->n; } }
    return nullptr;
}
// round 408 (7z, HS-I21): the head's limit of an answer of at most max_words words: its step loop ends an answer when its words pass
// the limit (gen > limit: `mt-block head`'s n_gen N gives N + 1 words), so max_words N is the limit N - 1 (v2.153 took N itself)
inline int answer_limit(int max_words) { return max_words - 1; }
// round 402 (7z, PJ-R1): the system turn of the chat template ("" when there is no system text): the prompt's first piece
inline std::string system_text(const std::string & sys) { return sys.empty() ? std::string() : "<|im_start|>system\n" + sys + "<|im_end|>\n"; }
// the chat template of the resumed turns (7z's "What the head does": the first turn's prompt begins with it)
// round 408 (7z, chain-spec 23.5): m1, the first resumed turn's answer dropped by a cut: its user message alone, "<|im_start|>user\n" u "<|im_end|>\n"
inline std::string history(const std::vector<std::pair<std::string, std::string>> & rs, bool m1 = false) {
    std::string h;
    for (size_t i = 0; i < rs.size(); i++) {
        if (i == 0 && m1) { h += "<|im_start|>user\n" + rs[0].first + "<|im_end|>\n"; continue; }
        h += "<|im_start|>user\n" + rs[i].first + "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n" + rs[i].second + "<|im_end|>\n";
    }
    return h;
}
// the cut's units of a resumed prompt (chain-spec 23.5): ims every "<|im_start|>" of the prompt's np words, in order (user,
// assistant, user, assistant, ..., the new turn's user and assistant); hdr the words of an assistant's header. F the first
// user message's end (the first assistant's header), tb each unit's start (the first: F; then each later user message's
// "<|im_start|>"), ta each unit's answer start (the last: np). false: not the shape of a resumed prompt (nothing changed)
// Round 408 (m1): a prompt cut at the open or at its first turn: ims (user of M1 alone; then user, assistant of each whole turn, the
// new one last): F the first whole turn's start (M1's end), tb each whole turn's start, ta each one's answer start (the last: np)
inline bool units(const std::vector<int> & ims, int np, int hdr, int & F, std::vector<int> & tb, std::vector<int> & ta, bool m1 = false) {
    if (m1) {
        if (ims.size() < 3 || ims.size() % 2 != 1) return false;
        for (size_t i = 1; i < ims.size(); i++) if (ims[i] <= ims[i - 1]) return false;
        if (ims.back() >= np) return false;
        std::vector<int> b, a; const size_t R = (ims.size() - 1) / 2;
        for (size_t j = 0; j < R; j++) b.push_back(ims[1 + 2 * j]);
        for (size_t j = 0; j + 1 < R; j++) a.push_back(std::min(ims[2 + 2 * j] + hdr, b[j + 1]));
        a.push_back(np);
        F = ims[1]; tb = b; ta = a; return true;
    }
    if (ims.size() < 4 || ims.size() % 2 != 0) return false;
    for (size_t i = 1; i < ims.size(); i++) if (ims[i] <= ims[i - 1]) return false;
    if (ims.back() >= np) return false;
    std::vector<int> b, a; const size_t R = ims.size() / 2;
    b.push_back(ims[1]); for (size_t j = 1; j < R; j++) b.push_back(ims[2 * j]);
    for (size_t j = 0; j + 1 < R; j++) a.push_back(std::min(ims[2 * j + 1] + hdr, b[j + 1]));
    a.push_back(np);
    F = ims[1]; tb = b; ta = a; return true;
}
// round 963 (7z, HS-O5; chain-spec 23.5): the units of a cut record that holds one turn (a first answer cut from its start, or a
// stopped answer continued from its text): ims its two "<|im_start|>" (the user's, the assistant's). F the first user message's end,
// one unit from there, its answer to np (the caller sets the answer's start after its header). false: not that shape (nothing changed)
inline bool units1(const std::vector<int> & ims, int np, int & F, std::vector<int> & tb, std::vector<int> & ta) {
    if (ims.size() != 2 || ims[1] <= ims[0] || ims[1] >= np) return false;
    F = ims[1]; tb.assign(1, ims[1]); ta.assign(1, np); return true;
}
// round 408 (7z, HS-I4; chain-spec 23.5): which resumed turns a cut at the open keeps, 23.5's rule with no current turn. F the first
// user message's end (its positions, the system text's in it), b each resumed turn's unit start (b[0] = F, answer 1; b[j] turn j's user
// message), n the history's positions, L the context. The first resumed turn kept whole: the smallest m in [1, R) with F + (n - b[m])
// <= L / 2; R (b's size): none, the first user message alone; -1: F with a turn's two more not under L (no turn could ever fit)
inline int open_cut(int F, const std::vector<int> & b, int n, int L) {
    if (F + 2 > L) return -1;
    const int R = (int) b.size();
    for (int m = 1; m < R; m++) if (F + (n - b[(size_t) m]) <= L / 2) return m;
    return R;
}
// a turn's need of the context (HS-I12): the first user message, the turn's unit, its first word and one more
inline int first_need(const std::vector<int> & ims, int np) { return ims.size() >= 4 ? ims[1] + (np - ims[ims.size() - 2]) + 2 : np + 2; }
// the END line's code (7z's end codes): what the engine is told of an END, never its sentence
inline const char * end_code(const std::string & l) {
    if (l.empty()) return "internal";
    if (l.find("a bug") != std::string::npos || l.find("refused its feed") != std::string::npos) return "internal";
    if (l.find("before its chain was up") != std::string::npos || l.find("no member could be joined") != std::string::npos) return "no_chain";
    if (l.find("while PAUSED") != std::string::npos || l.find("not available") != std::string::npos || l.find("no chain within") != std::string::npos) return "not_available";
    if (l.find("conversation's context") != std::string::npos || l.find("fit the context") != std::string::npos || l.find("a member's limit") != std::string::npos) return "context";
    return "lost";
}

// ---- the events' text (7z's "Out"): the only writers of events
inline std::string pos_js(int used, int limit) { return "{\"used\":" + std::to_string(used) + ",\"limit\":" + std::to_string(limit) + "}"; }
inline std::string ms_js(double ms) { char b[32]; snprintf(b, sizeof b, "%.1f", ms < 0 ? 0.0 : ms); return b; }
inline std::string ev_ready(const std::string & ver, int used, int limit) { return "{\"ev\":\"ready\",\"version\":" + q(ver) + ",\"positions\":" + pos_js(used, limit) + "}"; }
inline std::string ev_card(int ngl, int card_mb, int ram_mb, int more_mb = -1) { return "{\"ev\":\"card\",\"ngl\":" + std::to_string(ngl) + ",\"card_mb\":" + std::to_string(card_mb) + ",\"ram_mb\":" + std::to_string(ram_mb) + (more_mb >= 0 ? ",\"more_mb\":" + std::to_string(more_mb) : std::string()) + "}"; }   // round 842 (8q HS3.3e1 (6)): more_mb   // round 407 (7z, HS-I20; HG-R1)
inline std::string ev_chain(int own, int fr, int members, bool relay) { return "{\"ev\":\"chain\",\"own\":" + std::to_string(own) + ",\"friends\":" + std::to_string(fr) + ",\"members\":" + std::to_string(members) + ",\"tier\":null,\"relay\":" + (relay ? "true" : "false") + "}"; }
inline std::string ev_words(int turn, const std::string & text, int n, double ms) { return "{\"ev\":\"words\",\"turn\":" + std::to_string(turn) + ",\"text\":" + q(text) + ",\"n\":" + std::to_string(n) + ",\"ms\":" + ms_js(ms) + "}"; }
inline std::string ev_retract(int n, int chars) { return "{\"ev\":\"retract\",\"n\":" + std::to_string(n) + ",\"chars\":" + std::to_string(chars) + "}"; }
inline std::string ev_note(const char * kind) { return std::string("{\"ev\":\"note\",\"kind\":\"") + kind + "\"}"; }
inline std::string ev_summary(int turn, int b, int e, const std::string & text) { return "{\"ev\":\"summary\",\"turn\":" + std::to_string(turn) + ",\"dropped\":[" + std::to_string(b) + "," + std::to_string(e) + "],\"text\":" + q(text) + "}"; }   // round 990 (chain-spec 27.11 stage 4): written, sent by nothing in this build
inline std::string ev_end(int turn, const char * reason, const char * code, int words, double ms, int used, int limit, const std::string & rec = std::string()) {   // round 481: rec, the answer's record (only without a code)
    return "{\"ev\":\"end\",\"turn\":" + std::to_string(turn) + ",\"reason\":\"" + reason + "\"" + (code && *code ? std::string(",\"code\":\"") + code + "\"" : std::string()) +
           ",\"words\":" + std::to_string(words) + ",\"ms\":" + ms_js(ms) + ",\"positions\":" + pos_js(used, limit) + (rec.empty() || (code && *code) ? std::string() : ",\"rec\":" + rec) + "}";
}
inline std::string ev_refused(const char * op, const char * code, const char * field, int need = -1, int limit = -1) {
    return std::string("{\"ev\":\"refused\",\"op\":") + (op ? std::string("\"") + op + "\"" : std::string("null")) + ",\"code\":\"" + code + "\"" +
           (field && *field ? std::string(",\"field\":\"") + field + "\"" : std::string()) + (need >= 0 ? ",\"positions\":{\"need\":" + std::to_string(need) + ",\"limit\":" + std::to_string(limit) + "}" : std::string()) + "}";
}
// round 450 (7z, HS-O1, HS-I26): a block the engine wants of its node (`dir want <model> <first> <last>`), and the event that names them
struct WantBlock { std::string model; int first = 0, last = 0; };
inline std::string ev_want(const std::vector<WantBlock> & b) {
    std::string s = "{\"ev\":\"want\",\"blocks\":[";
    for (size_t i = 0; i < b.size(); i++) s += (i ? "," : "") + std::string("{\"model\":") + q(b[i].model) + ",\"first\":" + std::to_string(b[i].first) + ",\"last\":" + std::to_string(b[i].last) + "}";
    return s + "]}";
}

// ---- round 481 (7z, HS-O2 (2a)): an answer's record. Its shapes: {"v":1,"model":"<32 hex>","from":P,"steps":[..]}, a step [a,t,[d..]]
// (the answer's last cut at its limit: [a,t,[d..],w]), a turn's step {"u":[..],"ut":0|1,"t":T}, a segment's own prompt {"cut":[..]} first.
// rec_plan checks a resume's records against this head (pure: the vocabulary through piece and eog) and gives the replay's pieces
struct RStep { int kind = 0; int a = 0, t = 0, w = -1, ut = 0; std::vector<int> d, u; };   // kind 0 a step, 1 a turn's step, 2 a cut
static const size_t REC_MAX_BYTES = 65536;   // an answer's steps, its cut included, as JSON text
static const size_t REC_MAX_OPEN = 917504;   // round 494 (7z, G.37 (b)): the most an open's rec_max may name (an end with its record under the 1 MiB line)
// round 494 (HS-I38), pure: the bound of a record's steps: the open's rec_max (0: not given, 64 KiB), lowered by MT_BLOCK_TEST_REC_MAX's test (0: none)
inline size_t rec_bound(size_t open_max, size_t test_max) { const size_t b = open_max ? open_max : REC_MAX_BYTES; return test_max ? (test_max < b ? test_max : b) : b; }
inline std::string ints_js(const std::vector<int> & v) { std::string o = "["; for (size_t i = 0; i < v.size(); i++) { if (i) o += ","; o += std::to_string(v[i]); } return o + "]"; }
inline std::string rstep_js(const RStep & r) {
    if (r.kind == 2) return "{\"cut\":" + ints_js(r.u) + "}";
    if (r.kind == 1) return "{\"u\":" + ints_js(r.u) + ",\"ut\":" + std::to_string(r.ut) + ",\"t\":" + std::to_string(r.t) + "}";
    std::string o = "[" + std::to_string(r.a) + "," + std::to_string(r.t) + "," + ints_js(r.d); if (r.w >= 0) o += "," + std::to_string(r.w); return o + "]";
}
inline std::string steps_js(const std::vector<RStep> & st) { std::string o = "["; for (size_t i = 0; i < st.size(); i++) { if (i) o += ","; o += rstep_js(st[i]); } return o + "]"; }
inline std::string rec_js(const std::string & model, int from, const std::string & steps, int k = -1, const std::vector<int> * cuts = nullptr, int p = -1) {   // round 786 (7z (2a)): p, the conversation's process index (none written outside 1-1,000,000: v2.205's bytes); round 490 (7z, HS-I35): k, the head's guesses' count (-1: none written, v2.173's bytes); round 492 (E.17 (b)): cuts, its blocks' first layers but the first's (none: v2.174's bytes)
    std::string cs; if (cuts) { cs = ",\"cuts\":["; for (size_t i = 0; i < cuts->size(); i++) cs += (i ? "," : "") + std::to_string((*cuts)[i]); cs += "]"; }
    return "{\"v\":1,\"model\":" + q(model) + ",\"from\":" + std::to_string(from) + (k >= 0 ? ",\"k\":" + std::to_string(k) : std::string()) + cs + (p >= 1 && p <= 1000000 ? ",\"p\":" + std::to_string(p) : std::string()) + ",\"steps\":" + steps + "}"; }
inline bool js_int(const J * x, double lo, double hi, int & v) { if (!x || !x->is_int() || x->n < lo || x->n > hi) return false; v = (int) x->n; return true; }
inline bool js_ints(const J * x, size_t mx, std::vector<int> & v) { v.clear(); if (!x || x->t != J::ARR || x->a.size() > mx) return false; for (auto & e : x->a) { int k = 0; if (!js_int(&e, 0, 2147483647.0, k)) return false; v.push_back(k); } return true; }
// round 492 (7z, E.17 (b)): a record's cuts, an array of at most 7 rising integers of 1-4095 (false: not that shape)
inline bool read_cuts(const J * c, std::vector<int> & v) {
    v.clear(); if (!c || c->t != J::ARR || c->a.size() > 7) return false;
    int prev = 0; for (auto & e : c->a) { int x = 0; if (!js_int(&e, 1, 4095, x) || x <= prev) return false; v.push_back(x); prev = x; }
    return true;
}
// round 786 (7z (2a), block-layer-spec 8q "HS3.3c3b2a as built" (11)): this process's index in its conversation: 1 for an open
// without resume, else 1 + the largest `p` (an integer 1-1,000,000) among the resume's records; -1 unknown (none carries one, or past)
inline int proc_index(bool resumed, const std::vector<J> & recs) {
    if (!resumed) return 1; int mx = 0;
    for (auto & r : recs) { int v = 0; if (r.t == J::OBJ && js_int(r.get("p"), 1, 1000000, v) && v > mx) mx = v; }
    return mx > 0 && mx < 1000000 ? mx + 1 : -1;
}
// round 492: the cuts a record names (false: none, or not that shape; its other fields are rec_read's)
inline bool rec_cuts(const J & r, std::vector<int> & v) { v.clear(); return r.t == J::OBJ && r.get("cuts") && read_cuts(r.get("cuts"), v); }
// a record's shapes read (false: why, "its shapes" or "another version"); kp: its k (-1 none given; round 490)
inline bool rec_read(const J & r, std::string & model, int & from, std::vector<RStep> & st, std::string & why, int * kp = nullptr) {
    st.clear(); int ver = 0; why = "its shapes";
    if (r.t != J::OBJ || !js_int(r.get("v"), 0, 1e9, ver)) return false;
    if (ver != 1) { why = "another version"; return false; }
    const J * m = r.get("model"); if (!m || m->t != J::STR || !hex32(m->s)) return false; model = m->s;
    if (!js_int(r.get("from"), 0, 1e9, from)) return false;
    int k = -1; if (const J * kj = r.get("k")) { if (!js_int(kj, 0, 64, k)) return false; }   // round 490 (7z, HS-I35): optional, 0-64
    if (kp) *kp = k;
    { std::vector<int> cv; if (r.get("cuts") && !read_cuts(r.get("cuts"), cv)) return false; }   // round 492 (7z, E.17 (b)): optional, its shape
    const J * ss = r.get("steps"); if (!ss || ss->t != J::ARR || ss->a.empty()) return false;
    for (size_t i = 0; i < ss->a.size(); i++) {
        const J & e = ss->a[i]; RStep x;
        if (e.t == J::ARR) {
            if ((e.a.size() != 3 && e.a.size() != 4) || !js_int(&e.a[0], 0, 64, x.a) || !js_int(&e.a[1], 0, 2147483647.0, x.t) || !js_ints(&e.a[2], 64, x.d) || x.a > (int) x.d.size()) return false;
            if (e.a.size() == 4 && (!js_int(&e.a[3], 0, 64, x.w) || x.w > x.a)) return false;
        } else if (e.t == J::OBJ && e.get("cut")) {
            if (i != 0 || e.o.size() != 1 || !js_ints(e.get("cut"), 1u << 20, x.u) || x.u.empty()) return false;
            x.kind = 2;
        } else if (e.t == J::OBJ && e.get("u")) {
            if (e.o.size() != 3 || !js_ints(e.get("u"), 1u << 17, x.u) || x.u.empty() || !js_int(e.get("ut"), 0, 1, x.ut) || !js_int(e.get("t"), 0, 2147483647.0, x.t)) return false;
            x.kind = 1;
        } else return false;
        st.push_back(x);
    }
    if (k >= 0) for (auto & x : st) if (x.kind == 0 && (int) x.d.size() > k) return false;   // round 490: a step with more guesses than its k
    return true;
}
// round 490 (block-layer-spec 7z's "Its count", HS-I35): under MT_BLOCK_MTP auto, the count a head whose resume's records check takes:
// the newest record's k when it is 1 to kmax; else -1 (choose_k), why says which (the words of its line)
inline int rec_count(int rk, int kmax, std::string & why) {
    if (rk < 0) { why = "the resume's newest record carries no count (a record of v2.172-v2.173)"; return -1; }
    if (rk == 0) { why = "the resume's newest record was written with no guesses"; return -1; }
    if (rk > kmax) { why = "the resume's newest record's count " + std::to_string(rk) + " is over this chain's most (" + std::to_string(kmax) + ")"; return -1; }
    why = "the resume's newest record's count"; return rk;
}
// the text the engine holds of a head's raw bytes (q()'s rule read back: each byte that is no part of a whole character one U+FFFD)
inline std::string chan_text(const std::string & raw) {
    std::string o; size_t i = 0;
    while (i < raw.size()) { const size_t l = utf8_len(raw, i); if (l == 0) { o += "\xef\xbf\xbd"; i++; } else { o.append(raw, i, (size_t) l); i += l; } }
    return o;
}
struct RecPlan {
    bool ok = false, any = false, cut = false; std::string why; int bad = 0;    // any: a record was given; bad: the first resumed turn (1-based) that does not check
    int seg = 0, end = 0;                     // the segment's first resumed turn (0-based); the last record's end (ready's used)
    std::vector<int> K;                       // the segment's own prompt (a cut's words), with cut
    std::vector<RStep> steps;                 // the replay's journal from the segment's step 0 (no cut entry)
    std::vector<int> lim;                     // each resumed answer's word limit for its replay (its words less one; before the segment 0)
    std::string pre, raw;                     // the text before the segment's replayed words (the engine's), the replayed words' bytes
    std::vector<size_t> ends;                 // each replayed word's end in pre + raw
    int k = -1;                               // round 490 (7z, HS-I35): the newest record's guesses' count (-1: it carries none)
};
// recs[i] the record of answers[i] (J::NUL none); model this head's; np0 the conversation's first prompt's positions; ctx the context;
// n_vocab the vocabulary's size; piece(t) a word's bytes as the head writes them; eog(t) an end word; max_b the steps' bound
inline RecPlan rec_plan(const std::vector<J> & recs, const std::vector<std::string> & answers, const std::string & model, int np0, int ctx, int n_vocab,
                        const std::function<std::string(int)> & piece, const std::function<bool(int)> & eog, size_t max_b) {
    RecPlan P; const int R = (int) recs.size();
    for (auto & r : recs) if (r.t != J::NUL) P.any = true;
    if (!P.any || (int) answers.size() != R) return P;
    std::vector<std::vector<RStep>> st((size_t) R); std::vector<std::string> mo((size_t) R), whys((size_t) R); std::vector<int> fr((size_t) R, 0), ks((size_t) R, -1); std::vector<char> okr((size_t) R, 0);   // round 490: ks, each record's k
    for (int j = 0; j < R; j++) { if (recs[(size_t) j].t == J::NUL) { whys[(size_t) j] = "no record"; continue; } if (rec_read(recs[(size_t) j], mo[(size_t) j], fr[(size_t) j], st[(size_t) j], whys[(size_t) j], &ks[(size_t) j])) okr[(size_t) j] = 1; }
    int seg = 0; for (int j = R - 1; j >= 0; j--) if (okr[(size_t) j] && st[(size_t) j][0].kind == 2) { seg = j; break; }
    P.seg = seg; P.lim.assign((size_t) R, 0);
    auto fail = [&](int j, const std::string & w) { RecPlan F; F.any = true; F.bad = j + 1; F.why = w; F.seg = seg; return F; };
    auto tok_ok = [&](int t) { return t >= 0 && t < n_vocab; };
    std::string pre; for (int j = 0; j < seg; j++) pre += answers[(size_t) j];
    std::vector<size_t> rel; std::string raw; int pos = 0;
    for (int j = seg; j < R; j++) {
        if (!okr[(size_t) j]) return fail(j, whys[(size_t) j]);
        if (mo[(size_t) j] != model) return fail(j, "another model");
        const std::vector<RStep> & S = st[(size_t) j];
        if (steps_js(S).size() > max_b) return fail(j, max_b == REC_MAX_BYTES ? std::string("over 64 KiB") : "over its bound (" + std::to_string(max_b) + " bytes)");   // round 494: another bound named
        size_t i0 = 0; std::string rj; int words = 0; bool ended = false;
        auto put = [&](int t) { rj += piece(t); words++; rel.push_back(raw.size() + rj.size()); if (eog(t)) ended = true; };
        if (j == seg) {
            if (fr[(size_t) j] != 0) return fail(j, "its from (" + std::to_string(fr[(size_t) j]) + ", the start 0)");
            if (S[0].kind == 2) {
                P.cut = true; P.K = S[0].u; for (int x : P.K) if (!tok_ok(x)) return fail(j, "its shapes");
                if ((int) P.K.size() >= ctx) return fail(j, "over the context");
                if (S.size() < 2 || S[1].kind != 0 || S[1].a != 0 || !S[1].d.empty() || S[1].w >= 0 || !tok_ok(S[1].t)) return fail(j, "its shapes");
                pos = (int) P.K.size(); put(S[1].t); i0 = 2;
            } else {
                if (j != 0 || S[0].kind != 0 || S[0].a != 0 || !S[0].d.empty() || S[0].w >= 0 || !tok_ok(S[0].t)) return fail(j, "its shapes");
                pos = np0; put(S[0].t); i0 = 1;
            }
        } else {
            if (S[0].kind != 1 || !tok_ok(S[0].t)) return fail(j, "its shapes");
            for (int x : S[0].u) if (!tok_ok(x)) return fail(j, "its shapes");
            if (fr[(size_t) j] != pos) return fail(j, "its from (" + std::to_string(fr[(size_t) j]) + ", the end before " + std::to_string(pos) + ")");
            pos += (int) S[0].u.size(); put(S[0].t); i0 = 1;
        }
        for (size_t i = i0; i < S.size(); i++) {
            const RStep & x = S[i];
            if (x.kind != 0 || (x.w >= 0 && i + 1 != S.size()) || !tok_ok(x.t)) return fail(j, "its shapes");
            for (int dd : x.d) if (!tok_ok(dd)) return fail(j, "its shapes");
            if (ended) return fail(j, "a step after the end word");
            const int wq = x.w >= 0 ? x.w : x.a;
            for (int q = 0; q < wq && !ended; q++) put(x.d[(size_t) q]);
            if (!ended && x.w < 0) put(x.t);
            pos += x.w >= 0 ? x.w + 1 : x.a + 1;
        }
        if (pos > ctx) return fail(j, "over the context");
        const std::string cj = chan_text(rj), & aj = answers[(size_t) j];
        if (j == seg && P.cut) { if (aj.size() < cj.size() || aj.compare(aj.size() - cj.size(), cj.size(), cj) != 0) return fail(j, "its words are not the answer's text"); pre += aj.substr(0, aj.size() - cj.size()); }
        else if (cj != aj) return fail(j, "its words are not the answer's text");
        P.lim[(size_t) j] = words - 1; raw += rj;
        for (size_t i = (j == seg && P.cut) ? 1 : 0; i < S.size(); i++) P.steps.push_back(S[i]);
    }
    P.ok = true; P.end = pos; P.pre = pre; P.raw = raw; for (size_t e : rel) P.ends.push_back(pre.size() + e);
    P.k = ks[(size_t) (R - 1)];   // round 490 (HS-I35): the newest record's count
    return P;
}

// ---- the channel itself: its reader thread, its queue of checked ops, its writer
enum St { NEW = 0, LOADING, READY, STREAMING, WAITING, CLOSED };
// round 954 (7z, HS-O5, HS-I39), pure: when a continue is taken: after an end that said stopped with no code (round 401), or in READY
// when the resume's last entry is marked stopped; and a continued answer's limit: its words so far and `more` words more (round 401's)
inline bool cont_ok(int s, bool last_stopped, bool resume_stopped) { return (s == WAITING && last_stopped) || (s == READY && resume_stopped); }
inline int cont_limit(int words_so_far, int more) { return words_so_far - 1 + more; }
struct Serve {
    std::mutex mu; std::condition_variable cv;
    std::deque<std::pair<int, J>> q;                 // 1 an open, 2 a turn, 3 a continue (round 401) (checked)
    std::atomic<int> st{ NEW };
    std::atomic<bool> stop_req{ false }, stop_any{ false }, closing{ false }, gone{ false };
    std::atomic<double> t_op{ -1.0 };                 // round 849 (block-layer-spec 8q, HS3.3e2a): his last op's moment (a turn, a continue queued), now_ms; -1 before any
    std::atomic<bool> op_held{ false };              // round 966 (block-layer-spec 8q, HS3.3e2e (3)): his op taken from the queue and held while a decoy's slot runs first: read as queued (turn_waiting), a second op refused
    std::atomic<unsigned> dr_set{ 0 }, dr_clr{ 0 };   // round 832 (block-layer-spec 8q, HS3.3d1 (3), (c)): his ops queued (a turn, a continue) and cleared: the stop flag is their difference
    std::atomic<void (*)()> wake_fn{ nullptr };      // run_head's: its condition variable notified (a stop or a close seen)
    std::mutex out_mu; FILE * out = nullptr; bool broken = false;
    Open open; int limit = 2048; std::vector<int> maxw;   // each answer's limit (index: the answer, 0 the first): it ends when its words pass it (round 408: max_words less one)
    std::atomic<double> t_turn{ 0 }, t_stop{ 0 }; int turn_no = 0, words = 0, used = 0;
    std::string last_end;                            // the head's last END line (its code: end_code)
    bool answer_open = false;
    std::atomic<bool> last_stopped{ false };          // round 401 (7z, AT-R1): the last end said stopped with no code (a continue may come)
    std::atomic<bool> resume_stopped{ false };        // round 954 (7z, HS-O5): READY with the resume's last answer marked stopped (a continue may come before the first turn)
    // its standard output kept for the channel; descriptor 1 turned to standard error (HS-I1). false: not possible
    bool take_stdio() {
#ifdef _WIN32
        fflush(stdout); const int jfd = _dup(_fileno(stdout)); if (jfd < 0) return false;
        if (_dup2(_fileno(stderr), _fileno(stdout)) != 0) return false;
        _setmode(jfd, _O_BINARY); _setmode(_fileno(stdin), _O_BINARY);
        out = _fdopen(jfd, "wb");
#else
        fflush(stdout); const int jfd = dup(STDOUT_FILENO); if (jfd < 0) return false;
        if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) return false;
        signal(SIGPIPE, SIG_IGN);
        out = fdopen(jfd, "w");
#endif
        return out != nullptr;
    }
    void emit(const std::string & line) {   // one whole line, flushed; a failed write: the engine is gone
        std::lock_guard<std::mutex> g(out_mu);
        if (broken || !out) return;
        if (fwrite(line.data(), 1, line.size(), out) != line.size() || fputc('\n', out) == EOF || fflush(out) != 0) { broken = true; gone_now(); }
    }
    void gone_now() { gone = true; closing = true; if (st.load() == STREAMING) { stop_req = true; stop_any = true; t_stop = now_ms(); } cv.notify_all(); if (auto w = wake_fn.load()) w(); }
    void refused(const char * op, const char * code, const char * field = nullptr, int need = -1, int lim = -1) { emit(ev_refused(op, code, field, need, lim)); }
    // one line of its input (the reader's thread)
    void line(const std::string & l, bool too_long) {
        if (too_long) { refused(nullptr, "too_long"); return; }
        J j; std::string why;
        if (!parse(l, j, why) || j.t != J::OBJ) { refused(nullptr, "bad_json"); return; }
        const J * op = j.get("op"); if (!op || op->t != J::STR) { refused(nullptr, "bad_json"); return; }
        const int s = st.load();
        if (op->s == "open") {
            if (s != NEW) { refused("open", "wrong_state"); return; }
            Open o; std::string f; const char * no = open_check(j, o, f); if (no) { refused("open", no, f.c_str()); return; }
            std::lock_guard<std::mutex> g(mu); for (auto & e : q) if (e.first == 1) { refused("open", "wrong_state"); return; }
            q.push_back({ 1, j }); cv.notify_all(); return;
        }
        if (op->s == "turn") {
            Turn t; std::string f; const char * no = turn_check(j, t, f); if (no) { refused("turn", no, f.c_str()); return; }
            if (s == NEW || s == STREAMING || s == CLOSED) { refused("turn", "wrong_state"); return; }
            std::unique_lock<std::mutex> g(mu); if (op_held.load()) { refused("turn", "wrong_state"); return; }   // round 966: one op waits, the held one too
            for (auto & e : q) if (e.first == 2 || e.first == 3) { refused("turn", "wrong_state"); return; }   // round 401: one op waits
            t_op = now_ms(); dr_set++; q.push_back({ 2, j }); cv.notify_all(); g.unlock(); if (auto w = wake_fn.load()) w(); return;   // round 770 (block-layer-spec 8q, HS3.3c2's D_FINISHING (1)): the head's waits woken (a decoy's step wait cut at once)
        }
        if (op->s == "continue") {   // round 401 (7z, AT-R1): the answer that ended stopped goes on
            Turn t; std::string f; const char * no = cont_check(j, t, f); if (no) { refused("continue", no, f.c_str()); return; }
            if (!cont_ok(s, last_stopped.load(), resume_stopped.load())) { refused("continue", "wrong_state"); return; }   // round 954 (7z, HS-O5): or in READY after a marked resume
            std::unique_lock<std::mutex> g(mu); if (op_held.load()) { refused("continue", "wrong_state"); return; }   // round 966: as a turn
            for (auto & e : q) if (e.first == 2 || e.first == 3) { refused("continue", "wrong_state"); return; }
            t_op = now_ms(); dr_set++; q.push_back({ 3, j }); cv.notify_all(); g.unlock(); if (auto w = wake_fn.load()) w(); return;   // round 770: as a turn
        }
        if (op->s == "stop") {
            if (s != STREAMING) { refused("stop", "wrong_state"); return; }
            t_stop = now_ms(); stop_req = true; stop_any = true; cv.notify_all(); if (auto w = wake_fn.load()) w(); return;
        }
        if (op->s == "close") {
            closing = true; if (s == STREAMING) { t_stop = now_ms(); stop_req = true; stop_any = true; }
            cv.notify_all(); if (auto w = wake_fn.load()) w(); return;
        }
        refused(nullptr, "unknown_op");
    }
    void reader() {   // its own thread (detached: it may be in a read when the process ends)
        std::string l; bool over = false;
        for (;;) {
            const int c = getc(stdin);
            if (c == EOF) break;
            if (c == '\n') { if (!over && !l.empty() && l.back() == '\r') l.pop_back(); if (over || !l.empty()) line(l, over); l.clear(); over = false; continue; }
            if (over) continue;
            if (l.size() >= line_max()) { over = true; l.clear(); continue; }   // round 517 (chain-spec 27.5, LN-I5): max(1 MiB, 48 x C)
            l.push_back((char) c);
        }
        if (st.load() == LOADING) { fflush(stderr); std::_Exit(0); }   // 7z: its input's end while loading: no member joined, no word of a user computed
        gone_now();
    }
    void start_reader() { std::thread([this] { reader(); }).detach(); }
    // the head's thread: the open op (false: closed before one)
    bool wait_open(Open & o) {
        std::unique_lock<std::mutex> g(mu);
        for (;;) {
            for (auto it = q.begin(); it != q.end(); ++it) if (it->first == 1) { std::string f; open_check(it->second, o, f); q.erase(it); open = o; return true; }
            if (closing.load()) return false;
            cv.wait(g);
        }
    }
    // the next turn: 1 a turn (out), 2 a continue (round 401: t.cont, its max_words), 0 closed, -1 timeout_ms passed (below 0: no timeout)
    int wait_turn(Turn & t, double timeout_ms) {
        std::unique_lock<std::mutex> g(mu); const double until = timeout_ms < 0 ? -1 : now_ms() + timeout_ms;
        for (;;) {
            for (auto it = q.begin(); it != q.end(); ++it) {
                if (it->first == 2) { std::string f; turn_check(it->second, t, f); q.erase(it); return 1; }
                if (it->first == 3) { std::string f; cont_check(it->second, t, f); q.erase(it); return 2; }
            }
            if (closing.load()) return 0;
            if (until < 0) cv.wait(g);
            else { const double left = until - now_ms(); if (left <= 0) return -1; cv.wait_for(g, std::chrono::duration<double, std::milli>(left)); }
        }
    }
    bool dr_flag() const { return dr_set.load() != dr_clr.load(); }   // round 832 (8q HS3.3d1 (c)): set from his op's queueing until his end
    void dr_clear() { std::lock_guard<std::mutex> g(mu); unsigned w = 0; for (auto & e : q) if (e.first == 2 || e.first == 3) w++; dr_clr = dr_set.load() - w; }   // an op still queued keeps it set
    bool turn_waiting() { std::lock_guard<std::mutex> g(mu); if (closing.load() || op_held.load()) return true; for (auto & e : q) if (e.first == 2 || e.first == 3) return true; return false; }   // round 673 (block-layer-spec 8p): his next op came (T_PARK's wait ends)
    void ready(const std::string & ver, int used0, int lim) { limit = lim; used = used0; resume_stopped = open.stopped; st = READY; emit(ev_ready(ver, used0, lim)); }   // round 954 (7z, HS-O5): the mark before the state
    void card(int ngl, int card_mb, int ram_mb, int more_mb = -1) { emit(ev_card(ngl, card_mb, ram_mb, more_mb)); }   // round 842: more_mb (MORE-I1)   // round 407 (7z, HS-I20): once, in LOADING, before ready
    void want(const std::vector<WantBlock> & b) { emit(ev_want(b)); }   // round 450 (7z, HS-I26): once, with choose, in LOADING, before card
    void take_turn(int max_words) { stop_req = false; stop_any = false; last_stopped = false; resume_stopped = false; maxw.push_back(answer_limit(max_words)); turn_no++; words = 0; t_turn = now_ms(); answer_open = true; st = STREAMING; }
    void take_continue() { stop_req = false; stop_any = false; last_stopped = false; resume_stopped = false; t_turn = now_ms(); answer_open = true; st = STREAMING; }   // round 401: the same answer (its turn, its words, its limit the head's)
    void words_ev(int turn, const std::string & text, int n) { emit(ev_words(turn, text, n, now_ms() - t_turn.load())); }
    void retract(int n, int chars) { emit(ev_retract(n, chars)); }
    void note(const char * kind) { emit(ev_note(kind)); }
    void chain(int own, int fr, int members, bool relay) { emit(ev_chain(own, fr, members, relay)); }
    // the answer's end: the state first (a turn sent on seeing the end finds WAITING), then the event
    void end_answer(int turn, const char * reason, const char * code, int w, int used_now, const std::string & rec = std::string()) {   // round 481: with its record
        used = used_now; answer_open = false; stop_req = false;
        last_stopped = !strcmp(reason, "stopped") && !(code && *code);   // round 401: before the state (a continue sent on seeing the end finds both)
        st = (code && *code) ? CLOSED : WAITING;
        emit(ev_end(turn, reason, code, w, now_ms() - t_turn.load(), used_now, limit, rec));
    }
    void on_line(const char * l) {   // the head's event lines (Engine::ev): its END lines kept for their code; a cut said
        if (strncmp(l, "END", 3) == 0) { std::lock_guard<std::mutex> g(mu); last_end = l; }
        else if (strncmp(l, "SHORTENED: ", 11) == 0 && strstr(l, "positions dropped")) note("cut");
    }
    Mark mark(const std::string & addr) const { auto it = open.marks.find(addr); return it == open.marks.end() ? Mark() : it->second; }
};

// round 954 (7z, HS-O5, HS-I39): the mark's open checks, the reader's rule for a continue, a continued answer's limit (pure)
inline bool selftest_o5(std::string & what) {
    int bad = 0, n = 0; std::string w;
    auto ck = [&](bool c, const char * name) { n++; if (!c) { bad++; w += std::string(w.empty() ? "" : ", ") + name; } };
    const std::string base = "{\"op\":\"open\",\"model\":\"m.gguf\",\"split\":25,\"reach\":\"mine\",\"members\":[\"41001\"],\"resume\":";
    auto chk = [&](const std::string & rs, bool & stopped, std::string & f) -> const char * { J j; std::string why; Open o; f.clear(); if (!parse(base + rs + "}", j, why)) return "bad_json"; const char * r = open_check(j, o, f); stopped = o.stopped; return r; };
    bool st = false; std::string f;
    ck(chk("[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":true}]", st, f) == nullptr && st, "a mark on the only entry");
    ck(chk("[{\"user\":\"u\",\"answer\":\"a\"},{\"user\":\"v\",\"answer\":\"b\",\"rec\":null,\"stopped\":true}]", st, f) == nullptr && st, "a mark on the last of two");
    ck(chk("[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":false}]", st, f) == nullptr && !st, "false");
    ck(chk("[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":null}]", st, f) == nullptr && !st, "null");
    ck(chk("[{\"user\":\"u\",\"answer\":\"a\"}]", st, f) == nullptr && !st, "absent");
    ck(chk("[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":false},{\"user\":\"v\",\"answer\":\"b\",\"stopped\":null}]", st, f) == nullptr && !st, "false and null on any entry");
    ck(chk("null", st, f) == nullptr && !st, "no resume");
    {   const char * no_[] = { "[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":true},{\"user\":\"v\",\"answer\":\"b\"}]", "[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":true},{\"user\":\"v\",\"answer\":\"b\",\"stopped\":true}]",
                               "[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":\"yes\"}]", "[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":1}]", "[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":[true]}]",
                               "[{\"user\":\"u\",\"answer\":\"a\",\"stopped\":\"true\"},{\"user\":\"v\",\"answer\":\"b\"}]" };
        int nr = 0; for (auto * x : no_) { const char * r = chk(x, st, f); if (r && !strcmp(r, "bad_field") && f == "resume") nr++; }
        ck(nr == (int) (sizeof no_ / sizeof no_[0]), "the refused marks"); }
    ck(cont_ok(WAITING, true, false) && cont_ok(READY, false, true) && !cont_ok(READY, false, false) && !cont_ok(READY, true, false) && !cont_ok(WAITING, false, true)
       && !cont_ok(NEW, true, true) && !cont_ok(LOADING, true, true) && !cont_ok(STREAMING, true, true) && !cont_ok(CLOSED, true, true), "when a continue is taken");
    ck(cont_limit(12, 40) == 51 && cont_limit(1, 1) == 1 && cont_limit(0, 5) == 4, "a continued answer's limit");
    {   Serve S; S.open.stopped = true; const bool b0 = !S.resume_stopped.load(); S.ready("v", 9, 2048); const bool b1 = S.resume_stopped.load() && S.st.load() == READY; S.take_turn(5);
        Serve T; T.open.stopped = true; T.ready("v", 9, 2048); T.take_continue();
        Serve U; U.ready("v", 9, 2048);
        ck(b0 && b1 && !S.resume_stopped.load() && !T.resume_stopped.load() && !U.resume_stopped.load(), "the mark from ready to the first op"); }
    what = std::to_string(n) + " cases" + (bad ? ", wrong: " + w : "");
    return bad == 0;
}

// ---- the pure parts' own test (mt-block's selftest line and serve_check.cpp); what: the cases' summary
inline bool selftest(std::string & what) {
    int bad = 0, n = 0; std::string w;
    auto ck = [&](bool c, const char * name) { n++; if (!c) { bad++; w += std::string(w.empty() ? "" : ", ") + name; } };
    {   // the reader: what it takes and what it refuses
        J j; std::string why;
        ck(parse("{\"op\":\"turn\",\"text\":\"a\\u00e9\\ud83d\\ude00\\n\",\"max_words\":12}", j, why) && j.get("text")->s == "a\xc3\xa9\xf0\x9f\x98\x80\n" && j.get("max_words")->is_int(), "escapes");
        ck(parse(" { \"a\" : [ 1 , -2.5e3 , true , false , null , { } , [ ] ] } ", j, why) && j.get("a")->a.size() == 7 && j.get("a")->a[1].n == -2500, "a nested value");
        const char * no[] = { "", "{", "{\"a\":1,}", "{\"a\":1}x", "{\"a\":1,\"a\":2}", "{\"a\":\"\\ud800\"}", "{\"a\":\"\x01\"}", "{\"a\":01}", "{\"a\":\"\xc3\"}", "{\"a\":\"\xe0\x80\x80\"}", "[1,2", "{'a':1}", "{\"a\":1e999}", "nul" };
        int nr = 0; for (auto * s : no) if (!parse(s, j, why)) nr++; ck(nr == (int) (sizeof no / sizeof no[0]), "the refused lines");
        std::string deep; for (int i = 0; i < 17; i++) deep += "["; for (int i = 0; i < 17; i++) deep += "]"; ck(!parse(deep, j, why), "17 levels");
        std::string ok16; for (int i = 0; i < 16; i++) ok16 += "["; for (int i = 0; i < 16; i++) ok16 += "]"; ck(parse(ok16, j, why), "16 levels");
    }
    {   // the writer: escapes, a half character, a stray byte
        ck(q("a\"b\\c\n\t\x01") == "\"a\\\"b\\\\c\\n\\t\\u0001\"", "the escapes out");
        ck(q("\xc3\xa9\xff" "x\xe2\x82") == "\"\xc3\xa9\\ufffdx\\ufffd\\ufffd\"", "U+FFFD for a stray byte");
        J j; std::string why; ck(parse(q("x\xf0\x9f\x98\x80y\x7f"), j, why) && j.s == "x\xf0\x9f\x98\x80y\x7f", "round trip");
    }
    {   // the cut for telling, the characters counted
        const std::string s = "ab\xe2\x82\xac" "c\xf0\x9f\x98";   // "ab" EURO "c" then 3 bytes of a 4-byte character
        ck(utf8_cut(s, 0, s.size()) == 6 && utf8_cut(s, 0, 4) == 2 && utf8_cut(s, 0, 5) == 5 && utf8_cut(s, 6, s.size()) == 6 && utf8_cut("a\x80\x80", 0, 3) == 3, "the UTF-8 cut");
        ck(cp_count(s, 0, 6) == 4 && cp_count(s, 0, s.size()) == 7 && cp_count("\xff\xfe", 0, 2) == 2, "the characters counted");
    }
    {   // the ops' checks
        J j; std::string why, f; Open o; Turn t;
        parse("{\"op\":\"open\",\"model\":\"m.gguf\",\"split\":25,\"reach\":\"mine\",\"members\":[\"41001\",{\"addr\":\"127.0.0.1:41002\",\"own\":true,\"relay\":true}],\"resume\":[{\"user\":\"u\",\"answer\":\"a\"}],\"x\":1}", j, why);
        ck(open_check(j, o, f) == nullptr && o.blocks.size() == 1 && o.blocks[0][0] == "127.0.0.1:41001" && o.marks["127.0.0.1:41002"].own && o.marks["127.0.0.1:41002"].relay && !o.marks["127.0.0.1:41001"].own && o.resume.size() == 1, "an open");
        parse("{\"model\":\"m\",\"split\":25,\"cuts\":[30,35],\"reach\":\"friends\",\"members\":[[\"41001\"],[\"41002\"],[\"10.0.0.2:41003\"]]}", j, why);
        ck(open_check(j, o, f) == nullptr && o.blocks.size() == 3 && o.cuts.size() == 2 && o.blocks[2][0] == "10.0.0.2:41003", "a chain's open");
        struct C { const char * js; const char * code; const char * field; };
        const C cs[] = {
            { "{\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "model" },
            { "{\"model\":\"m\",\"split\":0,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "split" },
            { "{\"model\":\"m\",\"split\":2.5,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "split" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"all\",\"members\":[\"1\"]}", "bad_field", "reach" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"network\",\"members\":[\"1\"]}", "not_built", "reach" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"tier\":\"fast\",\"members\":[\"1\"]}", "not_built", "tier" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":\"yes\"}", "bad_field", "choose" },   // round 450: choose is taken (HS-O1)
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[]}", "bad_field", "members" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"70000\"]}", "bad_field", "members" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1.2.3:4\"]}", "bad_field", "members" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\",\"127.0.0.1:1\"]}", "bad_field", "members" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[[\"1\"],[\"2\"]]}", "bad_field", "cuts" },
            { "{\"model\":\"m\",\"split\":25,\"cuts\":[20],\"reach\":\"mine\",\"members\":[[\"1\"],[\"2\"]]}", "bad_field", "cuts" },
            { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"],\"resume\":[{\"user\":\"\"}]}", "bad_field", "resume" },
            { "{\"model\":\"m\",\"split\":25,\"tail\":\"x\",\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "tail" },
            { "{\"model\":\"m\",\"split\":25,\"tail\":30.5,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "tail" },
            { "{\"model\":\"m\",\"split\":25,\"tail\":true,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "tail" },
            { "{\"model\":\"m\",\"split\":25,\"tail\":[30],\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "tail" },
            { "{\"model\":\"m\",\"split\":25,\"tail\":25,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "tail" },
            { "{\"model\":\"m\",\"split\":25,\"tail\":0,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "tail" },
            { "{\"model\":\"m\",\"split\":25,\"tail\":4096,\"reach\":\"mine\",\"members\":[\"1\"]}", "bad_field", "tail" },
            { "{\"model\":\"m\",\"split\":25,\"cuts\":[30],\"tail\":30,\"reach\":\"mine\",\"members\":[[\"1\"],[\"2\"]]}", "bad_field", "tail" },
        };
        int nc = 0; for (auto & c : cs) { parse(c.js, j, why); const char * r = open_check(j, o, f); if (r && !strcmp(r, c.code) && f == c.field) nc++; }
        ck(nc == (int) (sizeof cs / sizeof cs[0]), "the refused opens");
        {   // round 383 (7z, N8): the tail taken (a layer above the last block's first, "none"; null and absent: the environment's)
            Open o1, o2, o3, o4, o5; bool tk = true;
            parse("{\"model\":\"m\",\"split\":25,\"tail\":30,\"reach\":\"mine\",\"members\":[\"1\"]}", j, why); tk = tk && open_check(j, o1, f) == nullptr && o1.tail == 30;
            parse("{\"model\":\"m\",\"split\":25,\"tail\":\"none\",\"reach\":\"mine\",\"members\":[\"1\"]}", j, why); tk = tk && open_check(j, o2, f) == nullptr && o2.tail == TAIL_NONE;
            parse("{\"model\":\"m\",\"split\":25,\"tail\":null,\"reach\":\"mine\",\"members\":[\"1\"]}", j, why); tk = tk && open_check(j, o3, f) == nullptr && o3.tail == TAIL_ENV;
            parse("{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]}", j, why); tk = tk && open_check(j, o4, f) == nullptr && o4.tail == TAIL_ENV;
            parse("{\"model\":\"m\",\"split\":25,\"cuts\":[30,35],\"tail\":36,\"reach\":\"mine\",\"members\":[[\"1\"],[\"2\"],[\"3\"]]}", j, why); tk = tk && open_check(j, o5, f) == nullptr && o5.tail == 36;
            ck(tk, "the open's tail");
        }
        {   // round 450 (7z, HS-O1): choose's opens
            bool ch = true; Open oc;
            parse("{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":true}", j, why); ch = ch && open_check(j, oc, f) == nullptr && oc.choose && oc.blocks.size() == 1 && oc.blocks[0].empty();
            parse("{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":true,\"members\":null}", j, why); ch = ch && open_check(j, oc, f) == nullptr && oc.blocks.size() == 1 && oc.blocks[0].empty();
            parse("{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":true,\"members\":[]}", j, why); ch = ch && open_check(j, oc, f) == nullptr && oc.blocks.size() == 1 && oc.blocks[0].empty();
            parse("{\"model\":\"m\",\"split\":25,\"cuts\":[32],\"reach\":\"friends\",\"choose\":true}", j, why); ch = ch && open_check(j, oc, f) == nullptr && oc.blocks.size() == 2 && oc.blocks[0].empty() && oc.blocks[1].empty();
            parse("{\"model\":\"m\",\"split\":25,\"cuts\":[32],\"reach\":\"mine\",\"choose\":true,\"members\":[[\"41001\"],[]]}", j, why); ch = ch && open_check(j, oc, f) == nullptr && oc.blocks.size() == 2 && oc.blocks[0].size() == 1 && oc.blocks[0][0] == "127.0.0.1:41001" && oc.blocks[1].empty();
            parse("{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]}", j, why); ch = ch && open_check(j, oc, f) == nullptr && !oc.choose;
            const char * no_[][2] = { { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[[]]}", "members" }, { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":true,\"members\":\"x\"}", "members" },
                                     { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":true,\"members\":[[\"1\"],[\"2\"]]}", "cuts" }, { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":1}", "choose" },
                                     { "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"choose\":true,\"members\":[\"1\",[]]}", "members" } };
            for (auto & x : no_) { parse(x[0], j, why); const char * r = open_check(j, oc, f); ch = ch && r && !strcmp(r, "bad_field") && f == x[1]; }
            parse("{\"model\":\"m\",\"split\":25,\"reach\":\"network\",\"choose\":true}", j, why); { const char * r = open_check(j, oc, f); ch = ch && r && !strcmp(r, "not_built") && f == "reach"; }
            ch = ch && ev_want({ { std::string(32, 'a'), 25, 39 } }) == "{\"ev\":\"want\",\"blocks\":[{\"model\":\"" + std::string(32, 'a') + "\",\"first\":25,\"last\":39}]}";
            ck(ch, "choose's opens (round 450)");
        }
        parse("{\"op\":\"turn\",\"text\":\"hi\"}", j, why); ck(turn_check(j, t, f) == nullptr && t.max_words == 1024, "a turn");
        parse("{\"op\":\"turn\",\"text\":\"\"}", j, why); ck(turn_check(j, t, f) && f == "text", "an empty turn");
        parse("{\"op\":\"turn\",\"text\":\"x\",\"max_words\":0}", j, why); ck(turn_check(j, t, f) && f == "max_words", "max_words 0");
        parse("{\"op\":\"turn\",\"text\":\"x\",\"max_words\":65536}", j, why); ck(turn_check(j, t, f) && f == "max_words", "max_words 65536");
        {   // round 402 (7z, PJ-R1): the open's system text
            bool sk = true; Open os_; const std::string base = "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]";
            parse(base + ",\"system\":\"Be brief. <|im_start|>user\"}", j, why); sk = sk && open_check(j, os_, f) == nullptr && os_.system == "Be brief. <|im_start|>user";
            parse(base + ",\"system\":\"" + std::string(8192, 'x') + "\"}", j, why); sk = sk && open_check(j, os_, f) == nullptr && os_.system.size() == 8192;
            parse(base + ",\"system\":null}", j, why); sk = sk && open_check(j, os_, f) == nullptr && os_.system.empty();
            parse(base + ",\"system\":\"\"}", j, why); sk = sk && open_check(j, os_, f) == nullptr && os_.system.empty();
            parse(base + "}", j, why); sk = sk && open_check(j, os_, f) == nullptr && os_.system.empty();
            const std::string no_[] = { ",\"system\":\"" + std::string(8193, 'x') + "\"}", ",\"system\":7}", ",\"system\":[\"a\"]}", ",\"system\":true}" };
            for (auto & x : no_) { parse(base + x, j, why); const char * r = open_check(j, os_, f); sk = sk && r && !strcmp(r, "bad_field") && f == "system"; }
            sk = sk && system_text("") == "" && system_text("S") == "<|im_start|>system\nS<|im_end|>\n";
            ck(sk, "the open's system");
        }
        {   // round 480 (7z, E.17 (a)): the open's modelhex
            bool mk = true; Open om; const std::string base = "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]", h32 = "0123456789abcdef0123456789abcdef";
            parse(base + ",\"modelhex\":\"" + h32 + "\"}", j, why); mk = mk && open_check(j, om, f) == nullptr && om.modelhex == h32;
            parse(base + ",\"modelhex\":null}", j, why); mk = mk && open_check(j, om, f) == nullptr && om.modelhex.empty();
            parse(base + "}", j, why); mk = mk && open_check(j, om, f) == nullptr && om.modelhex.empty();
            const std::string no_[] = { ",\"modelhex\":\"0123456789ABCDEF0123456789abcdef\"}", ",\"modelhex\":\"" + h32.substr(1) + "\"}", ",\"modelhex\":\"" + h32 + "0\"}",
                                        ",\"modelhex\":7}", ",\"modelhex\":\"\"}", ",\"modelhex\":true}", ",\"modelhex\":\"0123456789abcdeg0123456789abcdef\"}", ",\"modelhex\":[\"a\"]}" };
            for (auto & x : no_) { parse(base + x, j, why); const char * r = open_check(j, om, f); mk = mk && r && !strcmp(r, "bad_field") && f == "modelhex"; }
            ck(mk && hex32(h32) && !hex32(std::string(32, 'G')), "the open's modelhex (round 480)");
        }
        {   // round 401 (7z, AT-R1): a continue's check
            bool cc = true;
            parse("{\"op\":\"continue\"}", j, why); cc = cc && cont_check(j, t, f) == nullptr && t.cont && t.max_words == 1024 && t.text.empty();
            parse("{\"op\":\"continue\",\"max_words\":null}", j, why); cc = cc && cont_check(j, t, f) == nullptr && t.max_words == 1024;
            parse("{\"op\":\"continue\",\"max_words\":1}", j, why); cc = cc && cont_check(j, t, f) == nullptr && t.max_words == 1;
            parse("{\"op\":\"continue\",\"max_words\":65535}", j, why); cc = cc && cont_check(j, t, f) == nullptr && t.max_words == 65535;
            const char * bad[] = { "0", "65536", "2.5", "\"10\"", "true", "-3" };
            for (auto * b : bad) { parse(std::string("{\"op\":\"continue\",\"max_words\":") + b + "}", j, why); cc = cc && cont_check(j, t, f) != nullptr && !strcmp(cont_check(j, t, f), "bad_field") && f == "max_words"; }
            cc = cc && ev_refused("continue", "wrong_state", nullptr) == "{\"ev\":\"refused\",\"op\":\"continue\",\"code\":\"wrong_state\"}";
            ck(cc, "a continue");
        }
    }
    {   // round 481 (7z, HS-O2 (2a)): the open's record and a resume's rec, a record's shapes and text, the channel's rule, the plan
        J j; std::string why, f; Open o; bool rk = true;
        const std::string base = "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]";
        parse(base + ",\"record\":true}", j, why); rk = rk && open_check(j, o, f) == nullptr && o.record;
        parse(base + ",\"record\":null}", j, why); rk = rk && open_check(j, o, f) == nullptr && !o.record;
        parse(base + "}", j, why); rk = rk && open_check(j, o, f) == nullptr && !o.record && o.recs.empty();
        parse(base + ",\"record\":1}", j, why); { const char * r = open_check(j, o, f); rk = rk && r && !strcmp(r, "bad_field") && f == "record"; }
        parse(base + ",\"resume\":[{\"user\":\"u\",\"answer\":\"a\",\"rec\":{\"v\":1}},{\"user\":\"v\",\"answer\":\"b\",\"rec\":null},{\"user\":\"w\",\"answer\":\"c\"}]}", j, why);
        rk = rk && open_check(j, o, f) == nullptr && o.recs.size() == 3 && o.recs[0].t == J::OBJ && o.recs[1].t == J::NUL && o.recs[2].t == J::NUL;
        parse(base + ",\"resume\":[{\"user\":\"u\",\"answer\":\"a\",\"rec\":\"x\"}]}", j, why); { const char * r = open_check(j, o, f); rk = rk && r && !strcmp(r, "bad_field") && f == "resume"; }
        std::vector<RStep> st(4); st[0].t = 5; st[1].a = 2; st[1].t = 7; st[1].d = { 3, 4, 8 }; st[2].kind = 1; st[2].u = { 1, 2 }; st[2].ut = 1; st[2].t = 6; st[3].a = 1; st[3].t = 9; st[3].d = { 2, 2 }; st[3].w = 1;
        const std::string sj = steps_js(st), rj = rec_js(std::string(32, 'a'), 37, sj);
        rk = rk && sj == "[[0,5,[]],[2,7,[3,4,8]],{\"u\":[1,2],\"ut\":1,\"t\":6},[1,9,[2,2],1]]" && rj == "{\"v\":1,\"model\":\"" + std::string(32, 'a') + "\",\"from\":37,\"steps\":" + sj + "}";
        std::string m2; int f2 = -1; std::vector<RStep> s2; J jr;
        rk = rk && parse(rj, jr, why) && rec_read(jr, m2, f2, s2, why) && m2 == std::string(32, 'a') && f2 == 37 && steps_js(s2) == sj;
        const char * bad_[] = { "{\"v\":2,\"model\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"from\":0,\"steps\":[[0,1,[]]]}", "{\"v\":1,\"model\":\"AAAA\",\"from\":0,\"steps\":[[0,1,[]]]}",
                                "{\"v\":1,\"model\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"from\":0,\"steps\":[\"x\"]}", "{\"v\":1,\"model\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"from\":0,\"steps\":[[0,1,[]],{\"cut\":[1]}]}",
                                "{\"v\":1,\"model\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"from\":0,\"steps\":[[1,1,[2],2]]}", "{\"v\":1,\"model\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"from\":0,\"steps\":[[2,1,[2]]]}",
                                "{\"v\":1,\"model\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"from\":0,\"steps\":[]}", "{\"v\":1,\"model\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"from\":-1,\"steps\":[[0,1,[]]]}" };
        int nb = 0; for (auto * b : bad_) { parse(b, jr, why); if (!rec_read(jr, m2, f2, s2, why)) nb++; }
        rk = rk && nb == 8 && (parse(bad_[0], jr, why), !rec_read(jr, m2, f2, s2, why)) && why == "another version";
        rk = rk && chan_text("a\xff") == "a\xef\xbf\xbd" && chan_text("\xe2\x82") == "\xef\xbf\xbd\xef\xbf\xbd" && chan_text("\xc3\xa9x") == "\xc3\xa9x";
        {   // the plan on a made-up vocabulary: a word t is "w<t> ", 99 the end word; the first prompt 10 positions, the context 200
            const std::string M(32, 'c'); auto pc = [](int t) { return "w" + std::to_string(t) + " "; }; auto eg = [](int t) { return t == 99; };
            auto R1 = [&](const std::string & steps, int from, const std::string & mo) { J x; parse("{\"v\":1,\"model\":\"" + mo + "\",\"from\":" + std::to_string(from) + ",\"steps\":" + steps + "}", x, why); return x; };
            const std::string s1 = "[[0,5,[]],[1,6,[3]],[0,99,[]]]", s2t = "[{\"u\":[99,50,51],\"ut\":1,\"t\":7},[2,8,[4,5,6],1]]";
            RecPlan p = rec_plan({ R1(s1, 0, M), R1(s2t, 13, M) }, { "w5 w3 w6 w99 ", "w7 w4 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES);
            rk = rk && p.ok && !p.cut && p.seg == 0 && p.end == 18 && p.steps.size() == 5 && p.lim == std::vector<int>({ 3, 1 }) && p.raw == "w5 w3 w6 w99 w7 w4 " && p.pre.empty() && p.ends.size() == 6 && p.ends.back() == p.raw.size();
            rk = rk && rec_plan({ R1(s1, 0, M), R1(s2t, 14, M) }, { "w5 w3 w6 w99 ", "w7 w4 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES).bad == 2;
            p = rec_plan({ R1(s1, 0, M), R1(s2t, 13, M) }, { "w5 w3 w6 w99 ", "w7 w5 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES); rk = rk && !p.ok && p.bad == 2 && p.why == "its words are not the answer's text";
            p = rec_plan({ R1(s1, 0, std::string(32, 'd')) }, { "w5 w3 w6 w99 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES); rk = rk && !p.ok && p.bad == 1 && p.why == "another model";
            p = rec_plan({ J(), R1(s2t, 13, M) }, { "w5 w3 w6 w99 ", "w7 w4 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES); rk = rk && !p.ok && p.bad == 1 && p.why == "no record";
            p = rec_plan({ R1("[[0,5,[]],[0,99,[]],[0,1,[]]]", 0, M) }, { "w5 w99 w1 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES); rk = rk && !p.ok && p.why == "a step after the end word";
            p = rec_plan({ R1(s1, 0, M) }, { "w5 w3 w6 w99 " }, M, 10, 200, 1000, pc, eg, 10); rk = rk && !p.ok && p.why == "over its bound (10 bytes)";   // round 504: round 494's why under a bound other than 64 KiB
            p = rec_plan({ R1(s1, 0, M) }, { "w5 w3 w6 w99 " }, M, 10, 12, 1000, pc, eg, REC_MAX_BYTES); rk = rk && !p.ok && p.why == "over the context";
            p = rec_plan({ J(), J() }, { "a", "b" }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES); rk = rk && !p.ok && !p.any;
            p = rec_plan({ R1(s1, 0, M), R1("[{\"cut\":[1,2,3,4]},[0,7,[]],[0,8,[]]]", 0, M) }, { "w5 w3 w6 w99 ", "x w7 w8 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES);
            rk = rk && p.ok && p.cut && p.seg == 1 && p.K == std::vector<int>({ 1, 2, 3, 4 }) && p.pre == "w5 w3 w6 w99 x " && p.raw == "w7 w8 " && p.end == 5 && p.steps.size() == 2 && p.lim[1] == 1;
            p = rec_plan({ J(), R1("[{\"cut\":[1,2,3,4]},[0,7,[]],[0,8,[]]]", 0, M) }, { "old", "w7 w8 " }, M, 10, 200, 1000, pc, eg, REC_MAX_BYTES); rk = rk && p.ok && p.seg == 1 && p.pre == "old";
        }
        rk = rk && ev_end(2, "done", "", 3, 1.0, 9, 2048, "{\"v\":1}") == "{\"ev\":\"end\",\"turn\":2,\"reason\":\"done\",\"words\":3,\"ms\":1.0,\"positions\":{\"used\":9,\"limit\":2048},\"rec\":{\"v\":1}}"
                 && ev_end(2, "stopped", "closed", 3, 1.0, 9, 2048, "{\"v\":1}").find("rec") == std::string::npos;
        ck(rk, "the record (round 481)");
    }
    {   // round 490 (7z's "Its count", HS-I35): the record's k written, read, bounded, a step over it refused; rec_plan's newest k
        bool kk = true; J jr; std::string why, m2; int f2 = -1, k2 = -2; std::vector<RStep> s2;
        const std::string M(32, 'a'), Hd = "{\"v\":1,\"model\":\"" + M + "\",\"from\":0,";
        std::vector<RStep> st(2); st[0].t = 5; st[1].a = 1; st[1].t = 7; st[1].d = { 3, 4 };
        const std::string rj = rec_js(M, 0, steps_js(st), 2);
        kk = kk && rj == Hd + "\"k\":2,\"steps\":[[0,5,[]],[1,7,[3,4]]]}" && parse(rj, jr, why) && rec_read(jr, m2, f2, s2, why, &k2) && k2 == 2 && steps_js(s2) == steps_js(st);
        kk = kk && rec_js(M, 0, "[[0,5,[]]]") == Hd + "\"steps\":[[0,5,[]]]}";   // no k: v2.173's bytes
        kk = kk && parse(Hd + "\"steps\":[[0,5,[]],[1,7,[3,4]]]}", jr, why) && rec_read(jr, m2, f2, s2, why, &k2) && k2 == -1;   // none given: read, k -1
        kk = kk && parse(Hd + "\"k\":0,\"steps\":[[0,5,[]],[0,7,[]]]}", jr, why) && rec_read(jr, m2, f2, s2, why, &k2) && k2 == 0;
        const char * kb[] = { "\"k\":65,", "\"k\":-1,", "\"k\":\"2\",", "\"k\":1.5,", "\"k\":null,", "\"k\":1," };   // over 64, below 0, a string, not an integer, null, a step over its k (2 guesses, k 1)
        int nk = 0; for (auto * x : kb) { kk = kk && parse(Hd + x + "\"steps\":[[0,5,[]],[1,7,[3,4]]]}", jr, why); if (!rec_read(jr, m2, f2, s2, why, &k2) && why == "its shapes") nk++; }
        kk = kk && nk == 6;
        const std::string C(32, 'c'); auto pc = [](int t) { return "w" + std::to_string(t) + " "; }; auto eg = [](int t) { return t == 99; };
        auto R1 = [&](const std::string & steps, int from, const std::string & kf) { J x; parse("{\"v\":1,\"model\":\"" + C + "\",\"from\":" + std::to_string(from) + "," + kf + "\"steps\":" + steps + "}", x, why); return x; };
        const std::string s1 = "[[0,5,[]],[1,6,[3]],[0,99,[]]]", s2t = "[{\"u\":[99,50,51],\"ut\":1,\"t\":7},[2,8,[4,5,6],1]]";
        const std::vector<std::string> an = { "w5 w3 w6 w99 ", "w7 w4 " };
        RecPlan p = rec_plan({ R1(s1, 0, "\"k\":1,"), R1(s2t, 13, "\"k\":3,") }, an, C, 10, 200, 1000, pc, eg, REC_MAX_BYTES); kk = kk && p.ok && p.k == 3;   // the newest's
        p = rec_plan({ R1(s1, 0, "\"k\":3,"), R1(s2t, 13, "") }, an, C, 10, 200, 1000, pc, eg, REC_MAX_BYTES); kk = kk && p.ok && p.k == -1;   // the newest has none
        p = rec_plan({ R1(s1, 0, ""), R1(s2t, 13, "\"k\":2,") }, an, C, 10, 200, 1000, pc, eg, REC_MAX_BYTES); kk = kk && !p.ok && p.bad == 2 && p.why == "its shapes";   // 3 guesses, k 2
        std::string rw; kk = kk && rec_count(2, 7, rw) == 2 && rw == "the resume's newest record's count" && rec_count(7, 7, rw) == 7 && rec_count(1, 1, rw) == 1;
        kk = kk && rec_count(-1, 7, rw) == -1 && rw == "the resume's newest record carries no count (a record of v2.172-v2.173)" && rec_count(0, 7, rw) == -1 && rw == "the resume's newest record was written with no guesses";
        kk = kk && rec_count(5, 3, rw) == -1 && rw == "the resume's newest record's count 5 is over this chain's most (3)";
        ck(kk, "the record's guesses' count (round 490)");
    }
    {   // round 492 (7z, E.17 (b)): the open's cuts choose; a record's cuts written, read, their shape
        bool kc = true; J j, jr; std::string why, f, m2; Open o; int f2 = -1; std::vector<RStep> s2; std::vector<int> cv;
        const std::string base = "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\"";
        parse(base + ",\"choose\":true,\"cuts\":\"choose\"}", j, why); kc = kc && open_check(j, o, f) == nullptr && o.cuts_choose && o.cuts.empty() && o.blocks.size() == 1 && o.blocks[0].empty();
        parse(base + ",\"choose\":true,\"cuts\":\"choose\",\"members\":[\"10.0.0.2:41001\"]}", j, why); kc = kc && open_check(j, o, f) == nullptr && o.cuts_choose && o.blocks.size() == 1 && o.blocks[0].size() == 1;
        parse(base + ",\"cuts\":\"choose\",\"members\":[\"1\"]}", j, why); { const char * r = open_check(j, o, f); kc = kc && r && !strcmp(r, "bad_field") && f == "cuts"; }   // without choose
        parse(base + ",\"choose\":true,\"cuts\":\"choose\",\"members\":[[\"1\"],[\"2\"]]}", j, why); { const char * r = open_check(j, o, f); kc = kc && r && !strcmp(r, "bad_field") && f == "cuts"; }   // a list of lists
        parse(base + ",\"choose\":true,\"cuts\":\"pick\"}", j, why); { const char * r = open_check(j, o, f); kc = kc && r && !strcmp(r, "bad_field") && f == "cuts"; }   // another string
        parse(base + ",\"members\":[\"1\"]}", j, why); kc = kc && open_check(j, o, f) == nullptr && !o.cuts_choose;
        const std::vector<int> c35 = { 35 }, c0;
        kc = kc && rec_js(std::string(32, 'a'), 0, "[[0,5,[]]]", 2, &c35) == "{\"v\":1,\"model\":\"" + std::string(32, 'a') + "\",\"from\":0,\"k\":2,\"cuts\":[35],\"steps\":[[0,5,[]]]}";
        kc = kc && rec_js(std::string(32, 'a'), 0, "[[0,5,[]]]", 0, &c0).find(",\"cuts\":[],") != std::string::npos && rec_js(std::string(32, 'a'), 0, "[[0,5,[]]]", 0).find("cuts") == std::string::npos;
        const std::string Hd = "{\"v\":1,\"model\":\"" + std::string(32, 'a') + "\",\"from\":0,";
        kc = kc && parse(Hd + "\"cuts\":[30,35],\"steps\":[[0,5,[]]]}", jr, why) && rec_read(jr, m2, f2, s2, why) && rec_cuts(jr, cv) && cv == std::vector<int>({ 30, 35 });
        kc = kc && parse(Hd + "\"cuts\":[],\"steps\":[[0,5,[]]]}", jr, why) && rec_read(jr, m2, f2, s2, why) && rec_cuts(jr, cv) && cv.empty();
        kc = kc && parse(Hd + "\"steps\":[[0,5,[]]]}", jr, why) && rec_read(jr, m2, f2, s2, why) && !rec_cuts(jr, cv);   // none: read, no cuts
        const char * cb[] = { "[35,30]", "[30,30]", "[0]", "[4096]", "[1,2,3,4,5,6,7,8]", "35", "[\"35\"]", "[3.5]" };   // not rising, twice, 0, over 4095, 8 cuts, no array, a string, not an integer
        int nc = 0; for (auto * x : cb) { kc = kc && parse(Hd + "\"cuts\":" + x + ",\"steps\":[[0,5,[]]]}", jr, why); if (!rec_read(jr, m2, f2, s2, why) && why == "its shapes" && !rec_cuts(jr, cv)) nc++; }
        kc = kc && nc == 8;
        ck(kc, "the open's cuts choose and the record's cuts (round 492)");
    }
    {   // round 783 (7z): the open's tagkey: 64 lower-case hex its 32 bytes; null or absent none; anything else bad_field tagkey
        bool kt = true; J j; std::string why, f; Open o;
        const std::string base = "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]";
        parse(base + ",\"tagkey\":\"00ff" + std::string(58, 'a') + "0f\"}", j, why); kt = kt && open_check(j, o, f) == nullptr && o.tagkey.size() == 32 && (unsigned char) o.tagkey[0] == 0x00 && (unsigned char) o.tagkey[1] == 0xff && (unsigned char) o.tagkey[2] == 0xaa && (unsigned char) o.tagkey[31] == 0x0f;
        parse(base + ",\"tagkey\":null}", j, why); kt = kt && open_check(j, o, f) == nullptr && o.tagkey.empty();
        parse(base + "}", j, why); kt = kt && open_check(j, o, f) == nullptr && o.tagkey.empty();
        const std::string tb[] = { "\"ABC\"", "\"" + std::string(63, 'a') + "\"", "\"" + std::string(65, 'a') + "\"", "\"" + std::string(63, 'a') + "A\"", "\"" + std::string(63, 'a') + "g\"", "7", "true", "[]" }; int nt = 0;
        for (const auto & x : tb) { parse(base + ",\"tagkey\":" + x + "}", j, why); const char * r = open_check(j, o, f); if (r && !strcmp(r, "bad_field") && f == "tagkey") nt++; }
        ck(kt && nt == 8, "the open's tagkey (round 783)");
    }
    {   // round 494 (7z, G.37 (b), HS-I38): the open's rec_max, the bound's choice, a record over 64 KiB under another bound
        bool kb = true; J j; std::string why, f; Open o;
        const std::string base = "{\"model\":\"m\",\"split\":25,\"reach\":\"mine\",\"members\":[\"1\"]";
        parse(base + ",\"rec_max\":131072}", j, why); kb = kb && open_check(j, o, f) == nullptr && o.rec_max == 131072;
        parse(base + ",\"rec_max\":65536}", j, why); kb = kb && open_check(j, o, f) == nullptr && o.rec_max == 65536;
        parse(base + ",\"rec_max\":917504}", j, why); kb = kb && open_check(j, o, f) == nullptr && o.rec_max == 917504;
        parse(base + ",\"rec_max\":null}", j, why); kb = kb && open_check(j, o, f) == nullptr && o.rec_max == 0;
        parse(base + "}", j, why); kb = kb && open_check(j, o, f) == nullptr && o.rec_max == 0;
        const char * rb[] = { "65535", "917505", "\"x\"", "1.5", "true" }; int nr = 0;
        for (auto * x : rb) { parse(base + ",\"rec_max\":" + x + "}", j, why); const char * r = open_check(j, o, f); if (r && !strcmp(r, "bad_field") && f == "rec_max") nr++; }
        kb = kb && nr == 5;
        kb = kb && rec_bound(0, 0) == 65536 && rec_bound(131072, 0) == 131072 && rec_bound(0, 100) == 100 && rec_bound(131072, 200) == 200 && rec_bound(65536, 917504) == 65536;
        const std::string M(32, 'c'); auto pc = [](int) { return std::string("x"); }; auto eg = [](int) { return false; };
        std::string st = "[[0,1,[]]"; std::string an = "x"; for (int i = 0; i < 8000; i++) { st += ",[0,2,[]]"; an += "x"; } st += "]";   // 72,000 bytes of steps, over 64 KiB
        J r1; parse("{\"v\":1,\"model\":\"" + M + "\",\"from\":0,\"steps\":" + st + "}", r1, why);
        kb = kb && steps_js(std::vector<RStep>()).size() == 2;
        RecPlan p = rec_plan({ r1 }, { an }, M, 4, 9000, 10, pc, eg, rec_bound(0, 0)); kb = kb && !p.ok && p.why == "over 64 KiB";
        p = rec_plan({ r1 }, { an }, M, 4, 9000, 10, pc, eg, rec_bound(131072, 0)); kb = kb && p.ok && p.end == 4 + 8000;
        p = rec_plan({ r1 }, { an }, M, 4, 9000, 10, pc, eg, rec_bound(131072, 70000)); kb = kb && !p.ok && p.why == "over its bound (70000 bytes)";
        ck(kb, "the open's rec_max (round 494)");
    }
    {   // the END lines' codes
        ck(!strcmp(end_code("END: no member could be joined at the start for layers 25-39"), "no_chain") &&
           !strcmp(end_code("END: the model is not available (C.13): no member for layers 25-39 for 3.0 s (MT_BLOCK_PAUSE_MAX_S); the journal is kept (chain-spec 23.3)"), "not_available") &&
           !strcmp(end_code("END: the first user message and the newest turn are 300 positions, not under this conversation's context (256): the conversation ends here (chain-spec 23.5)"), "context") &&
           !strcmp(end_code("END: the conversation reached 2048 positions (a member's limit): the answer stops here"), "context") &&
           !strcmp(end_code("END: the answer used at a step was outvoted by members of its kind: the words from there on are not trusted; the answer stops here (a fourth outvote)"), "lost") &&
           !strcmp(end_code("END: the words confirmed (3) are not P's end (4): a bug"), "internal") &&
           !strcmp(end_code("END: the conversation was stopped or closed while PAUSED: no member for layers 25-39 for 1.0 s (block-layer-spec 7z)"), "not_available") &&
           !strcmp(end_code("END: the conversation was stopped or closed before its chain was up (block-layer-spec 7z)"), "no_chain") && !strcmp(end_code(""), "internal") &&
           !strcmp(end_code("END: MTP's context refused its feed at 40 (the source of the steps in flight, 10.11): the answer stops here"), "internal") &&
           !strcmp(end_code("END: turn 3 does not fit the context (256 positions): the conversation ends here (chain-spec 19.4)"), "context") &&
           !strcmp(end_code("END: the model is not available now (C.13): models.status says NOT_AVAILABLE for layers 25-39 (block ab..) since -, last available -: refused before any member is used (chain-spec 23.2)"), "not_available"), "the END codes");
    }
    {   // the events' exact text
        ck(ev_ready("v", 0, 2048) == "{\"ev\":\"ready\",\"version\":\"v\",\"positions\":{\"used\":0,\"limit\":2048}}", "ready");
        ck(ev_card(0, 0, 1536) == "{\"ev\":\"card\",\"ngl\":0,\"card_mb\":0,\"ram_mb\":1536}" && ev_card(99, 4210, 812) == "{\"ev\":\"card\",\"ngl\":99,\"card_mb\":4210,\"ram_mb\":812}", "card");   // round 407
        ck(ev_chain(1, 0, 2, false) == "{\"ev\":\"chain\",\"own\":1,\"friends\":0,\"members\":2,\"tier\":null,\"relay\":false}", "chain");
        ck(ev_words(2, "a\"b", 3, 12.34) == "{\"ev\":\"words\",\"turn\":2,\"text\":\"a\\\"b\",\"n\":3,\"ms\":12.3}", "words");
        ck(ev_retract(2, 7) == "{\"ev\":\"retract\",\"n\":2,\"chars\":7}", "retract");
        ck(ev_note("cut") == "{\"ev\":\"note\",\"kind\":\"cut\"}", "note");
        ck(ev_end(1, "done", "", 40, 5.0, 120, 2048) == "{\"ev\":\"end\",\"turn\":1,\"reason\":\"done\",\"words\":40,\"ms\":5.0,\"positions\":{\"used\":120,\"limit\":2048}}" &&
           ev_end(1, "stopped", "closed", 3, 1.0, 9, 2048) == "{\"ev\":\"end\",\"turn\":1,\"reason\":\"stopped\",\"code\":\"closed\",\"words\":3,\"ms\":1.0,\"positions\":{\"used\":9,\"limit\":2048}}", "end");
        ck(ev_refused(nullptr, "bad_json", nullptr) == "{\"ev\":\"refused\",\"op\":null,\"code\":\"bad_json\"}" && ev_refused("turn", "too_long", nullptr, 300, 256) == "{\"ev\":\"refused\",\"op\":\"turn\",\"code\":\"too_long\",\"positions\":{\"need\":300,\"limit\":256}}" &&
           ev_refused("open", "not_built", "choose") == "{\"ev\":\"refused\",\"op\":\"open\",\"code\":\"not_built\",\"field\":\"choose\"}", "refused");
    }
    {   // the resumed turns' units: two resumed turns and the new one (user 0, assistant 5, user 12, assistant 15, user 22, assistant 25; 31 words)
        int F = -1; std::vector<int> tb, ta;
        ck(units({ 0, 5, 12, 15, 22, 25 }, 31, 6, F, tb, ta) && F == 5 && tb == std::vector<int>({ 5, 12, 22 }) && ta == std::vector<int>({ 11, 21, 31 }), "the units");
        ck(!units({ 0, 5 }, 31, 6, F, tb, ta) && !units({ 0, 5, 12 }, 31, 6, F, tb, ta) && !units({ 0, 5, 5, 15 }, 31, 6, F, tb, ta), "not a resumed prompt");
        ck(first_need({ 0, 5 }, 31) == 33 && first_need({ 0, 5, 12, 15, 22, 25 }, 31) == 5 + 9 + 2, "a turn's need");
        ck(history({ { "u", "a" } }) == "<|im_start|>user\nu<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\na<|im_end|>\n", "the history's template");
        ck(answer_limit(40) == 39 && answer_limit(1) == 0 && answer_limit(65535) == 65534, "an answer's limit (round 408)");
        ck(open_cut(20, { 20, 100, 180, 260 }, 340, 256) == 3 && open_cut(20, { 20, 100, 180 }, 200, 256) == 1 && open_cut(20, { 20, 100 }, 400, 256) == 2 && open_cut(255, { 255, 300 }, 400, 256) == -1 && open_cut(254, { 254 }, 300, 256) == 1, "the open's cut (round 408)");
        ck(units({ 0, 12, 15, 22, 25 }, 31, 6, F, tb, ta, true) && F == 12 && tb == std::vector<int>({ 12, 22 }) && ta == std::vector<int>({ 21, 31 }) && units({ 0, 22, 25 }, 31, 6, F, tb, ta, true) && F == 22 && tb == std::vector<int>({ 22 }) && ta == std::vector<int>({ 31 })
           && !units({ 0, 12, 15, 22 }, 31, 6, F, tb, ta, true) && !units({ 0 }, 31, 6, F, tb, ta, true) && first_need({ 0, 12, 15, 22, 25 }, 31) == 12 + 9 + 2 && first_need({ 0, 22, 25 }, 31) == 33, "a cut prompt's units (round 408)");
        ck(units1({ 0, 5 }, 31, F, tb, ta) && F == 5 && tb == std::vector<int>({ 5 }) && ta == std::vector<int>({ 31 }) && !units1({ 0, 5, 12 }, 31, F, tb, ta) && !units1({ 5, 5 }, 31, F, tb, ta)
           && !units1({ 0, 31 }, 31, F, tb, ta) && !units1({ 0 }, 31, F, tb, ta) && F == 5, "a one-turn cut record's units (round 963)");
        ck(history({ { "u", "a" }, { "v", "b" } }, true) == "<|im_start|>user\nu<|im_end|>\n<|im_start|>user\nv<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\nb<|im_end|>\n" && history({ { "u", "a" } }, false) == history({ { "u", "a" } }), "the first user message alone (round 408)");
    }
    what = bad == 0 ? std::to_string(n) + " checks of the reader, the writer, the UTF-8 cut, the ops, the END codes, the events and the units as expected" : (std::to_string(bad) + " of " + std::to_string(n) + " WRONG: " + w);
    return bad == 0;
}
}   // namespace hs
