// mt-proj.h: the hidden exams' later stages, their pure parts (docs/block-layer-spec.md 8q: "HS3.3e3", "HS3.4's parts, and HS3.4a",
// "HS3.5's parts, and HS3.5a"; round 976). No clock, no socket, no file: functions the head calls and the selftest proves.
//   HS3.3e3: a decoy's project (a system text) and opening (a repeated first turn): each one's text made again from its 16-byte
//            seed and the release's public seed file (never written, never a line of the seed), the draw that gives a plan one, and
//            the mark read from a decoy's end (a stall, a prompt cut by a close: mt-figures.h's mark_all is the one marking rule).
//            Used by head-serve only with MT_BLOCK_EXAM_PROJECTS=1 (a lab switch, off).
//   HS3.4a:  the two exclusion sets of a process (X_host, X_decoy) and their two rules. NOT wired: no chooser calls them yet.
//   HS3.5a:  the verdict on counts (PASS only when every answered message was compared and matched) and the outcome part made
//            from the blocks' classes, how each was judged and the verdicts. NOT wired: no decoy's end calls them yet.
// Header-only, as mt-figures.h; included once (mt-block.cpp).
#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <random>
#include <set>
#include <string>
#include <utility>
#include <vector>
#include "decoy.h"
#include "decoy-shape.h"
#include "mt-draw.h"
#include "mt-figures.h"

namespace mtproj {

// ---- HS3.3e3 (2): a project's or an opening's text, made again from its seed at every use
// one generator a (seed, kind): the standard's seed_seq and mt19937_64 (the same numbers on every system); what the seed file's
// fillers draw from it is the library's own (decoy.h), so a text is the same across one head's processes, not across systems (named)
inline std::mt19937_64 gen_of(const std::string & seed16, int kind) {
    uint32_t w[5] = { 0, 0, 0, 0, (uint32_t) kind };
    for (size_t i = 0; i < 16 && i < seed16.size(); i++) w[i / 4] |= (uint32_t) (uint8_t) seed16[i] << (8 * (i % 4));
    std::seed_seq q(w, w + 5); return std::mt19937_64(q);
}
// kind 0, a project: a system text of two to four of a language's context sentences, their slots filled (no template, no tail);
// kind 1, an opening: a first turn as decoy-shape.h makes one (a template, one to three context sentences, a tail).
// The language by the seed file's own weights (a function of the seed alone, so the text never changes with his figures).
// "": no text (a seed of another size, no language, a language with fewer than two context sentences for a project, or eight
// draws that each gave a line of the seed: E3)
inline std::string text_of(const DecoySeed & sd, const std::string & seed16, int kind, std::string * lang = nullptr) {
    if (sd.langs.empty() || seed16.size() != 16 || (kind != 0 && kind != 1)) return std::string();
    std::mt19937_64 g = gen_of(seed16, kind);
    double tw = 0; for (auto & l : sd.langs) tw += l.w;
    double r = std::uniform_real_distribution<double>(0, tw)(g); const DecoySeed::Lang * lg = &sd.langs.back();
    for (auto & l : sd.langs) { if (r < l.w) { lg = &l; break; } r -= l.w; }
    if (lang) *lang = lg->id;
    for (int tries = 0; tries < 8; tries++) {
        std::string o;
        if (kind == 1) o = decoy_shape_one(*lg, g, (size_t) std::uniform_int_distribution<int>(1, 3)(g), nullptr);
        else {
            auto cl = lg->slots.find("clause");
            if (cl == lg->slots.end() || cl->second.size() < 2) return std::string();
            std::vector<size_t> idx(cl->second.size()); for (size_t i = 0; i < idx.size(); i++) idx[i] = i;
            std::shuffle(idx.begin(), idx.end(), g);
            const size_t k = (std::min)(idx.size(), (size_t) std::uniform_int_distribution<int>(2, 4)(g));
            for (size_t j = 0; j < k; j++) { if (j) o += " "; o += decoy_fill(*lg, cl->second[idx[j]].s, g, nullptr); }
        }
        if (!o.empty() && !sd.lines.count(o)) return o;
    }
    return std::string();
}

// ---- HS3.3e3 (3): which plan carries one
// the share of his first turns (kind 1) or system texts (kind 0) that fall in an active cluster: the active tags' decayed counts
// over every tag's of that kind (the figures keep no repeat share of their own: the lane's reading, named in the spec)
inline double repeat_share(const mtfig::Tags & T, int kind, int64_t today) {
    double a = 0, all = 0;
    for (auto & x : T.t[kind]) { all += x.count; if (x.count >= 2 && today - x.day <= mtfig::ACTIVE_MIN_DAYS) a += x.count; }
    return all > 0 ? a / all : 0.0;
}
struct Carry { std::string project, opening; };   // the registry's ids (8 bytes each); "" none
// the registry brought to his active clusters (as many active decoy projects and openings as he has active real clusters of each
// kind), then: a project with the chance of his share of conversations with a system text, an opening with the repeat share
// of his first turns; each drawn among the active ones by weight. None while the registry has none of the kind.
inline Carry take(mtfig::Figures & F, int64_t today, std::mt19937_64 & g) {
    Carry c; std::uniform_real_distribution<double> U(0.0, 1.0);
    F.reg.sync(0, F.tags.active(0, today), g); F.reg.sync(1, F.tags.active(1, today), g);
    const double us = U(g), up = U(g), uo = U(g), uq = U(g);   // four numbers always, whatever is taken
    if (us < mtfig::share_p(F.s.at("system"), "system")) c.project = F.reg.draw(0, up);
    if (uo < repeat_share(F.tags, 1, today)) c.opening = F.reg.draw(1, uq);
    return c;
}

// ---- HS3.3e3 (4): the mark, read from a decoy's end
enum { M_NONE = 0, M_STALL = 1, M_CUT = 2, M_READING = 3, M_FAIL = 4, M_HOST = 5, M_OTHER = 6 };
inline bool begins(const std::string & s, const char * p) { return s.rfind(p, 0) == 0; }
inline bool holds(const std::string & s, const char * p) { return s.find(p) != std::string::npos; }
// how: the decoy's end as its record says it; sent: a row of a prompt of its was handed over to a member.
// The ends that mark nothing are named one by one; every other CLOSED end of a decoy that sent rows is a mark (M_OTHER): a new
// end's words can only widen the marks, never let a marked project be used again (SX-I45). M_READING, M_FAIL and M_HOST are
// given by their own callers (HS3.5's readings and verdicts, HS3.4's close for the host), never read from an end's words.
inline int mark_of(const std::string & how, bool sent) {
    if (!sent) return M_NONE;                                                   // no row reached a member (a JOINING end, a prompt not handed over)
    if (begins(how, "PENDING: ") || begins(how, "D_DONE")) return M_NONE;        // back to PENDING; its plan's turns done
    if (begins(how, "CLOSED: a planned process break")) return M_NONE;           // its plan's own end of a process
    if (begins(how, "CLOSED: a stall")) return M_STALL;                          // 3.3's stalls, at his op or at the gate's closing
    if (holds(how, "no row of it written to any member") || holds(how, "nothing of the turn sent")) return M_NONE;   // a later turn's prompt never handed over
    if (begins(how, "CLOSED: its prompt not sent")) return M_NONE;
    if (begins(how, "CLOSED: its catch-up's rows not kept")) return M_NONE;      // closed at its prompt's END, as an answer's stop (HS3.3e2c)
    if (how == "CLOSED: his close" || begins(how, "CLOSED: his close (it was waiting between its turns)")) return M_NONE;   // a close between its turns, as a real conversation's
    if (begins(how, "CLOSED: his close")) return M_CUT;                          // any other close of his found it inside a prompt (its abandon, its wait)
    if (begins(how, "CLOSED: ")) return M_OTHER;                                 // a member lost, a local refusal: the safe side
    return M_NONE;
}
inline const char * mark_name(int m) {
    return m == M_STALL ? "a stall" : m == M_CUT ? "its prompt cut by a close" : m == M_READING ? "a second reading" : m == M_FAIL ? "a FAIL"
         : m == M_HOST ? "closed for the host" : m == M_OTHER ? "closed with rows sent, by no end that is named unmarked" : "none";
}

// ---- HS3.4a: the two exclusion sets of a process (design 3.5; SX-I39). Keys and networks as the caller names them (a device's
// key in hex; a stranger's NET as the head's link sees it, "" unknown)
struct XSets {
    std::set<std::string> host, host_net;            // X_host: every device a session of the host conversation reached in this process, for good; its strangers' networks
    std::map<std::string, std::string> decoy;        // X_decoy: every device holding a session of a decoy or a reading, live or parked -> its network when it is a stranger ("" else)
    void host_add(const std::string & key, const std::string & net, bool stranger) { host.insert(key); if (stranger && !net.empty()) host_net.insert(net); }
    void decoy_add(const std::string & key, const std::string & net, bool stranger) { decoy[key] = stranger ? net : std::string(); }
    void decoy_drop(const std::string & key) { decoy.erase(key); }     // its last decoy or reading session ended
    bool decoy_has_net(const std::string & net) const { if (net.empty()) return false; for (auto & kv : decoy) if (kv.second == net) return true; return false; }
    // a block of a decoy or a reading on this candidate: 0 allowed, 1 never (a device of X_host), 2 never (a network of a stranger of X_host)
    int decoy_may(const std::string & key, const std::string & net) const { return host.count(key) ? 1 : (!net.empty() && host_net.count(net)) ? 2 : 0; }
    // the host's chooser at this candidate: 0 take it, 1 skip (a device of X_decoy), 2 skip (a network of a stranger of X_decoy)
    int host_skip(const std::string & key, const std::string & net) const { return decoy.count(key) ? 1 : decoy_has_net(net) ? 2 : 0; }
    // a block of the host with no other candidate at once: it takes the device (his speed first). Returns the keys of X_decoy
    // whose decoys the caller closes at once, before the join (BYE to all their members; a mark, M_HOST): the device itself
    // and every stranger of X_decoy on its network; then the device is X_host's.
    std::vector<std::string> host_takes(const std::string & key, const std::string & net, bool stranger) {
        std::vector<std::string> close;
        for (auto & kv : decoy) if (kv.first == key || (!net.empty() && kv.second == net)) close.push_back(kv.first);
        for (auto & k : close) decoy.erase(k);
        host_add(key, net, stranger); return close;
    }
};

// ---- HS3.5a: the verdict on counts, and the outcome part (design 3.7's "judged on what was answered", 2.8's DNXO3)
enum { V_PASS = 1, V_FAIL = 2, V_VOID = 3 };   // the claim's numbers (economy-protocol-spec's EXCLAIM: 1 PASS, 2 FAIL, 3 VOID)
struct Judged { int answered = 0, compared = 0, mismatched = 0; bool outvoted = false; };   // the examinee's answered messages; those a member of its kind from another network compared (a live checker's or a second reading's); those that differed; a clear majority of its kind against it (E6)
// FAIL by the outvote; PASS only when it answered one message at least and EVERY answered message was compared and matched;
// else VOID (nothing answered, one against one with no third, or a message left uncompared: a second reading's to settle)
inline int verdict_of(const Judged & j) {
    if (j.outvoted) return V_FAIL;
    if (j.answered <= 0 || j.compared < 0 || j.mismatched < 0 || j.compared > j.answered) return V_VOID;
    if (j.mismatched > 0) return V_VOID;
    return j.compared == j.answered ? V_PASS : V_VOID;
}
inline const char * verdict_name(int v) { return v == V_PASS ? "PASS" : v == V_FAIL ? "FAIL" : "VOID"; }
struct BlockJ { int cls = 0, how = 0; };   // a block's class (2 own, 3 a friend's, 4 a stranger's: head-serve's reach classes) and how it was judged (0 not, 1 a live checker, 2 a second reading, 3 both)
enum { END_DONE = 1, END_MARK = 2, END_CLOSED = 3 };   // the outcome byte: its plan's turns done (or its planned process break); closed at a mark; closed otherwise
// the outcome part's fields from a decoy's end; "" made (o filled, not yet signed: mtdraw::out_seal signs it), else why not.
// verdicts: one a judged member (V_PASS, V_FAIL, V_VOID); the three counts are theirs, so a claim's verdicts always fit them
inline std::string outcome_make(mtdraw::Outcome & o, const std::string & c32, const std::string & decoy_id8, uint64_t first_join, int turns, int procs, int end,
                                const std::vector<BlockJ> & blocks, const std::vector<int> & verdicts) {
    if (c32.size() != 32) return "the draw's c is not 32 bytes";
    if (decoy_id8.size() != 8) return "the decoy's id is not 8 bytes";
    if (turns < 0 || turns > 65535) return "its turns do not fit 16 bits";
    if (procs < 1 || procs > 255) return "its processes are not 1 to 255";
    if (end < END_DONE || end > END_CLOSED) return "its end is not one of the three";
    if (blocks.empty() || blocks.size() > 255) return "its blocks are not 1 to 255";
    for (auto & b : blocks) { if (b.cls < 2 || b.cls > 4) return "a block's class is not own, a friend's or a stranger's"; if (b.how < 0 || b.how > 3) return "how a block was judged is not 0 to 3"; }
    int n[4] = { 0, 0, 0, 0 };
    for (int v : verdicts) { if (v < V_PASS || v > V_VOID) return "a verdict that is not PASS, FAIL or VOID"; n[v]++; }
    if (n[V_PASS] > 255 || n[V_FAIL] > 255 || n[V_VOID] > 255) return "more than 255 verdicts of one kind";
    bool judged = false; for (auto & b : blocks) if (b.how != 0) judged = true;
    if (!judged && (n[V_PASS] > 0 || n[V_FAIL] > 0)) return "a PASS or a FAIL with no block judged";
    o = mtdraw::Outcome(); o.c16 = c32.substr(0, 16); o.decoy_id = decoy_id8; o.first_join = first_join; o.turns = (uint16_t) turns; o.procs = (uint8_t) procs; o.outcome = (uint8_t) end;
    for (auto & b : blocks) o.blocks.push_back({ (uint8_t) b.cls, (uint8_t) b.how });
    o.pass = (uint8_t) n[V_PASS]; o.fail = (uint8_t) n[V_FAIL]; o.vd = (uint8_t) n[V_VOID];
    return std::string();
}

// round 987 (block-layer-spec 8q, "Round 987: plan 12's answers in mt-block" (1); "The idle exam: its design" (3); plan 12 Q1, decision
// 290): the idle exam's examinee among one stranger block's candidates. Eligible: its card says idle, and this head has not examined it
// in the last hour (last_s 0: never by this head; a time ahead of the clock: not eligible). Of the eligible, a never-examined EARNING
// device first (never: no exam of it known to the caller; earning: it serves strangers' counted work), so "no exam was drawn" cannot
// last; the head's own random r picks within the group. -1 none eligible (8q's (7): PENDING again). group: 1 the first group, 2 any
// eligible, 0 none. The idle exam itself has no code (IDLE-I6: p_idle and IDLE_EXAM_CAP null): the selftest alone calls this
struct IdleC { bool idle = false, earning = false, never = false; uint64_t last_s = 0; };
static const uint64_t IDLE_AGAIN_S = 3600;
inline int idle_pick(const std::vector<IdleC> & c, uint64_t now_s, uint64_t r, int * group = nullptr) {
    std::vector<int> all, first;
    for (size_t i = 0; i < c.size(); i++) { const IdleC & x = c[i]; if (!x.idle) continue; if (x.last_s && (x.last_s > now_s || now_s - x.last_s < IDLE_AGAIN_S)) continue;
        all.push_back((int) i); if (x.earning && x.never) first.push_back((int) i); }
    const std::vector<int> & g = first.empty() ? all : first; if (group) *group = g.empty() ? 0 : first.empty() ? 2 : 1;
    return g.empty() ? -1 : g[(size_t) (r % g.size())];
}
// round 987 (8q HS3.4c (6) built; plan 12 Q49, decision 298): the person's choosers rank a device a decoy holds after every other; a rank,
// never a removal (XS-I8: no chooser finds fewer candidates). last_of: the held ones moved after the rest, each part in its order;
// prefer_free: a list drawn from at random loses its held ones only when one that is not held stays; before_rank: (rank, score) in order
template <class T, class P> inline void last_of(std::vector<T> & v, P held) { std::stable_partition(v.begin(), v.end(), [&](const T & x) { return !held(x); }); }
template <class T, class P> inline void prefer_free(std::vector<T> & v, P held) { std::vector<T> f; for (auto & x : v) if (!held(x)) f.push_back(x); if (!f.empty() && f.size() < v.size()) v.swap(f); }
inline bool before_rank(int r1, double s1, int r2, double s2) { return r1 < r2 || (r1 == r2 && s1 < s2); }

// ---- the selftest's cases ("" ok, else the first that failed). rec, hk, vs: a draw's record with an outcome part made here,
// its head's key and its members' verdicts, for the caller to carry through the claim maker (mt-xc.h) in the form that has it
inline std::string selftest(std::string & rec, std::string & hk, std::vector<std::pair<std::string, uint8_t>> & vs) {
    DecoySeed sd; {
        DecoySeed::Lang L; L.id = "en"; L.w = 1; L.templates = { "tell me about {topic} in {num:1-900} words", "what changed in {topic} since {year}?" };
        auto val = [](const char * s) { DecoySeed::Val v; v.s = s; return v; };
        L.slots["topic"] = { val("the new tax"), val("gold prices"), val("the bus lines"), val("solar panels") };
        L.slots["clause"] = { val("I read about {topic} last week."), val("It cost {num:10-9999} here."), val("My neighbour says {pct} of it is wrong."), val("We moved in {year}."), val("Nobody explains {topic} well.") };
        L.slots["tail"] = { val("thanks") };
        for (auto & t : L.templates) sd.lines.insert(t);
        for (auto & kv : L.slots) for (auto & v : kv.second) sd.lines.insert(v.s);
        sd.langs.push_back(L);
    }
    {   // a text from its seed: the same at every call, another for another seed or kind, never a line of the seed
        const std::string s1(16, '\x11'), s2 = std::string(8, '\x22') + std::string(8, '\x33'), s3 = std::string(15, '\x44') + std::string(1, '\x45');
        std::string lg; const std::string a = text_of(sd, s1, 0, &lg), a2 = text_of(sd, s1, 0), b = text_of(sd, s2, 0), c = text_of(sd, s3, 0), o1 = text_of(sd, s1, 1), o1b = text_of(sd, s1, 1);
        if (a.empty() || a != a2 || lg != "en") return "a project's text made again from its seed";
        if (o1.empty() || o1 != o1b || o1 == a) return "an opening's text made again from its seed, another than the project's";
        if (a == b && b == c) return "three seeds gave one text";
        if (sd.lines.count(a) || sd.lines.count(o1)) return "a text that is a line of the seed";
        if (!text_of(sd, std::string(15, '\x11'), 0).empty() || !text_of(sd, s1, 2).empty() || !text_of(DecoySeed(), s1, 0).empty()) return "a seed of another size, another kind or no language gives no text";
        DecoySeed one = sd; one.langs[0].slots["clause"].resize(1);
        if (!text_of(one, s1, 0).empty() || text_of(one, s1, 1).empty()) return "a language with one context sentence: no project, an opening still";
    }
    {   // the repeat share and the draw
        mtfig::Tags T; auto tag = [](const char * g, double n, int64_t day) { mtfig::Tag t; t.tag = g; t.count = n; t.day = day; return t; };
        T.t[1] = { tag("aaaaaaaaaaaaaaaa", 5, 20000), tag("bbbbbbbbbbbbbbbb", 1, 20000), tag("cccccccccccccccc", 3, 19960) };
        const double r = repeat_share(T, 1, 20000); if (r < 5.0 / 9 - 1e-9 || r > 5.0 / 9 + 1e-9 || repeat_share(T, 0, 20000) != 0) return "the repeat share";
        mtfig::Figures F; std::mt19937_64 g(976);
        const Carry c0 = take(F, 20000, g); if (!c0.project.empty() || !c0.opening.empty() || F.reg.active(0) != 0 || F.reg.active(1) != 0) return "no project and no opening while he has no active cluster";
        F.tags.t[0] = { tag("dddddddddddddddd", 6, 20000), tag("eeeeeeeeeeeeeeee", 4, 19999) }; F.tags.t[1] = { tag("aaaaaaaaaaaaaaaa", 9, 20000) };
        F.s["system"].hits = 100000; F.s["system"].total = 100000;
        int np = 0, no = 0; for (int i = 0; i < 40; i++) { const Carry c = take(F, 20000, g); if (!c.project.empty()) { np++; if (!F.reg.find(c.project) || F.reg.find(c.project)->kind != 0) return "a project drawn that the registry does not hold"; } if (!c.opening.empty()) { no++; if (!F.reg.find(c.opening) || F.reg.find(c.opening)->kind != 1) return "an opening drawn that the registry does not hold"; } }
        if (F.reg.active(0) != 2 || F.reg.active(1) != 1 || np < 30 || no != 40) return "as many active projects and openings as his active clusters, drawn at his shares";
        // the one marking rule on the plans of a process: a plan that sent nothing is drawn again without it, the id never drawn again
        const std::string id = F.reg.draw(0, 0.1); std::vector<mtfig::Carrier> C(2); C[0].decoy = "plan-a"; C[0].project = id; C[1].decoy = "plan-b"; C[1].opening = F.reg.draw(1, 0.5);
        const mtfig::MarkOut mo = mtfig::mark_all(F.reg, C, id);
        if (mo.redrawn.size() != 1 || mo.redrawn[0] != "plan-a" || !mo.closed.empty() || !C[0].project.empty() || C[1].opening.empty() || F.reg.active(0) != 1) return "a marked project retired, its unsent plan drawn again without it";
        for (int i = 0; i < 50; i++) if (F.reg.draw(0, i / 50.0) == id) return "a retired project drawn again";
        F.reg.sync(0, F.tags.active(0, 20000), g); if (F.reg.active(0) != 2 || F.reg.find(id) == nullptr || !F.reg.find(id)->retired) return "a retired project replaced while his active count holds";
    }
    {   // the mark read from an end
        struct R { const char * how; bool sent; int m; };
        static const R rs[] = {
            { "CLOSED: a stall at his op: block 2 owed the prompt's rows", true, M_STALL }, { "CLOSED: a stall at the gate's closing: a message cut", true, M_STALL },
            { "CLOSED: a stall at his op: x", false, M_NONE },
            { "PENDING: JOINING ended: his op", false, M_NONE }, { "PENDING: its prompt not sent: his op (no row of it written to any member: as JOINING's end)", false, M_NONE },
            { "D_DONE: its plan's turns done", true, M_NONE }, { "CLOSED: a planned process break (its plan: 2 processes)", true, M_NONE },
            { "CLOSED: his close", true, M_NONE }, { "CLOSED: his close (it was waiting between its turns)", true, M_NONE },
            { "CLOSED: his close, its turn 2's prompt owed (no row of it written to any member: not a stall)", true, M_NONE },
            { "CLOSED: his close, in its prompt's abandon (its catch-up not run)", true, M_CUT }, { "CLOSED: his close, in its turn 3's prompt's abandon (its catch-up not run)", true, M_CUT },
            { "CLOSED: its catch-up's rows not kept at its prompt's end (no room)", true, M_NONE },
            { "CLOSED: its HPARK out refused at its turn 2's prompt: x (nothing of the turn sent: not a stall)", true, M_NONE },
            { "CLOSED: its HPARK back failed: x", true, M_OTHER }, { "CLOSED: a member lost in its step", true, M_OTHER }, { "", true, M_NONE },
        };
        for (auto & r : rs) if (mark_of(r.how, r.sent) != r.m) return std::string("the mark of the end \"") + r.how + "\"";
        if (std::string(mark_name(M_STALL)) != "a stall" || std::string(mark_name(M_HOST)) != "closed for the host") return "a mark's name";
    }
    {   // X_host and X_decoy
        XSets X; X.host_add("K1", "net-a", true); X.host_add("K2", "net-b", false); X.decoy_add("K5", "net-e", true); X.decoy_add("K6", "net-f", false);
        if (X.decoy_may("K1", "net-z") != 1 || X.decoy_may("K9", "net-a") != 2 || X.decoy_may("K9", "net-b") != 0 || X.decoy_may("K9", "") != 0 || X.decoy_may("K2", "") != 1) return "no decoy block on a device of X_host or on a network of its strangers";
        if (X.host_skip("K5", "") != 1 || X.host_skip("K9", "net-e") != 2 || X.host_skip("K9", "net-f") != 0 || X.host_skip("K9", "") != 0 || X.host_skip("K1", "net-a") != 0) return "the host's chooser skips X_decoy and its strangers' networks";
        const std::vector<std::string> cl = X.host_takes("K7", "net-e", true);
        if (cl.size() != 1 || cl[0] != "K5" || X.decoy.count("K5") || X.host_skip("K7", "net-e") != 0 || X.decoy_may("K7", "") != 1 || X.decoy_may("K8", "net-e") != 2) return "the host takes a device of X_decoy's network: that decoy closed, the device X_host's for good";
        X.decoy_drop("K6"); if (X.host_skip("K6", "") != 0 || !X.host_takes("K6", "", false).empty() || X.decoy_may("K6", "") != 1) return "a device out of X_decoy at its last session's end";
    }
    {   // the verdict on counts
        auto J = [](int a, int c, int m, bool o) { Judged j; j.answered = a; j.compared = c; j.mismatched = m; j.outvoted = o; return j; };
        if (verdict_of(J(5, 5, 0, false)) != V_PASS || verdict_of(J(5, 4, 0, false)) != V_VOID || verdict_of(J(0, 0, 0, false)) != V_VOID || verdict_of(J(5, 5, 1, false)) != V_VOID
            || verdict_of(J(5, 5, 1, true)) != V_FAIL || verdict_of(J(0, 0, 0, true)) != V_FAIL || verdict_of(J(3, 4, 0, false)) != V_VOID || verdict_of(J(1, 1, 0, false)) != V_PASS) return "the verdict on counts";
        if (std::string(verdict_name(V_PASS)) != "PASS" || std::string(verdict_name(V_FAIL)) != "FAIL" || std::string(verdict_name(V_VOID)) != "VOID") return "a verdict's name";
    }
    {   // the outcome part: made, sealed, read back by the draw's own reader; its refusals
        using namespace mtdraw;
        uint8_t seed[32]; auto mk = [&](int b) { mtid::DevKey k; for (int i = 0; i < 32; i++) seed[i] = (uint8_t) (i * 5 + b); mtid::ed25519_keypair(seed, k.sk, k.pk); return k; };
        const mtid::DevKey head = mk(1), m1 = mk(2), m2 = mk(3), m3 = mk(4);
        Exdraw x; x.t = 20000ull * 86400000ull + 5000; x.conv = std::string(8, '\x21'); x.model = std::string(16, '\x0c'); x.chain = zeros(32); x.form = 2; x.s = std::string(32, '\x05'); x.c = c_of(x.s);
        x.j = 1; x.p1 = 300; x.n_h = 39000002; x.n_vh = 39000000; x.r = 0; x.sigma_r = zeros(48); x.e = 150; x.B = 2; x.U = 3; x.cal = 1000; x.N = 0; x.epoch = 0; x.result = 1;
        { Entry f; f.key = std::string(32, '\x40'); f.n_m = 39000003; f.n_vm = 0; f.svm = zeros(48); f.sig_w = std::string(64, '\x07'); f.status = 1; f.arrival = 400; f.vote = std::string(196, '\x08'); x.full.push_back(f); }
        std::string draw = exd_seal(x, head);
        Outcome o; BlockJ b1; b1.cls = 2; b1.how = 0; BlockJ b2; b2.cls = 4; b2.how = 1;
        auto J = [](int a, int c, int m, bool ov) { Judged j; j.answered = a; j.compared = c; j.mismatched = m; j.outvoted = ov; return j; };
        const std::vector<int> v3 = { verdict_of(J(7, 7, 0, false)), verdict_of(J(7, 6, 0, false)), verdict_of(J(7, 7, 2, true)) };
        if (!outcome_make(o, x.c, std::string(8, '\x31'), 39000040, 3, 1, END_DONE, { b1, b2 }, v3).empty()) return "an outcome part made";
        if (o.pass != 1 || o.vd != 1 || o.fail != 1 || o.blocks.size() != 2 || o.outcome != END_DONE || o.c16 != x.c.substr(0, 16)) return "the outcome part's counts are its verdicts'";
        const std::string sealed = out_seal(o, head); if (sealed.size() != 109 + 2 * 2) return "the outcome part's 109 + 2b bytes";
        Exdraw y; std::string why; if (!exd_parse(draw + sealed, y, why) || !y.has_out || y.out.pass != 1 || y.out.fail != 1 || y.out.vd != 1 || y.out.turns != 3 || y.out.blocks.size() != 2 || y.out.blocks[1].first != 4 || y.out.blocks[1].second != 1) return "the record with its outcome part read back (" + why + ")";
        if (!sig_ok(y.out.sig, y.hk, "DNILE-EXDRAW5O" + out_body(y.out))) return "the outcome part's signature";
        Outcome q; BlockJ bad = b2; bad.cls = 1;
        if (outcome_make(q, x.c.substr(1), std::string(8, '\x31'), 0, 1, 1, END_DONE, { b2 }, v3).empty() || outcome_make(q, x.c, std::string(7, '\x31'), 0, 1, 1, END_DONE, { b2 }, v3).empty()
            || outcome_make(q, x.c, std::string(8, '\x31'), 0, 1, 0, END_DONE, { b2 }, v3).empty() || outcome_make(q, x.c, std::string(8, '\x31'), 0, 1, 1, 4, { b2 }, v3).empty()
            || outcome_make(q, x.c, std::string(8, '\x31'), 0, 1, 1, END_DONE, {}, v3).empty() || outcome_make(q, x.c, std::string(8, '\x31'), 0, 1, 1, END_DONE, { bad }, v3).empty()
            || outcome_make(q, x.c, std::string(8, '\x31'), 0, 1, 1, END_DONE, { b2 }, { 4 }).empty() || outcome_make(q, x.c, std::string(8, '\x31'), 0, 1, 1, END_MARK, { b1 }, { V_PASS }).empty()
            || !outcome_make(q, x.c, std::string(8, '\x31'), 0, 1, 1, END_MARK, { b1 }, { V_VOID }).empty()) return "the outcome part's refusals";
        rec = draw + sealed; hk = key_of(head);
        vs = { { key_of(m1), (uint8_t) v3[0] }, { key_of(m2), (uint8_t) v3[1] }, { key_of(m3), (uint8_t) v3[2] } };
    }
    return std::string();
}

}   // namespace mtproj
