// mt-avail.h: a model's availability as one head sees it, sans-IO (docs\directory-spec.md 12; plan 03's round 03.9, C.13).
// A count of claims is a claim (the review's M9): the claimed counts are the median of the head's three sources' TOP
// figures, and AVAILABLE and AT RISK rest only on holders the head itself reached in the last 10 minutes (DIR-I34). The
// worst block decides; a worse state is taken after it held 10 s, a better one after 60 s (DIR-I22: at most one change in
// 10 s); NOT AVAILABLE is said only after a fresh search found no holder (DIR-I23); the head's own line down is UNKNOWN,
// never NOT AVAILABLE. No clock here: the time is given.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace avail {

enum State { AVAILABLE = 0, SLOW = 1, AT_RISK = 2, UNKNOWN = 3, NOT_AVAILABLE = 4 };   // the rank: a higher one is worse
inline const char * name(int s) { return s == AVAILABLE ? "AVAILABLE" : s == SLOW ? "SLOW" : s == AT_RISK ? "AT_RISK" : s == NOT_AVAILABLE ? "NOT_AVAILABLE" : "UNKNOWN"; }

struct Conf {
    double worse_s = 10, better_s = 60, first_s = 10, na_leave_s = 30;   // the hysteresis (12.3)
    double reach_s = 600;        // a holder counts as reached when the head measured it within 10 minutes
    double near_ms = 40;         // a hop's budget, one way (latency-observability-spec A1): a round trip of 80 ms at most
    double disagree_s = 600; int disagree_claim = 4;   // DIR-DISAGREE: the median claims 4 or more with room, none reached for 10 minutes
};
struct Block {   // one block's counts at a head (12.1)
    uint16_t first = 0, last = 0;
    int claimed_members = 0, claimed_room = 0, claimed_n = 0;   // the median of its sources' TOP figures, and how many sources gave one
    int reached = 0, reached_nets = 0, nearby = 0;             // holders with room it reached itself in the last 10 minutes, their networks, those within the hop budget (nearby: windows.h makes `near` a macro)
    bool measured = false;                                     // its sources answered and its draw ended (else: not measured yet)
    bool searched_none = false;                                // a fresh search, started after it reached none, found no holder
};
inline int median3(std::vector<int> v) { if (v.empty()) return 0; std::sort(v.begin(), v.end()); return v[(v.size() - 1) / 2]; }   // (two figures: the lower; one source that inflates or hides moves nothing)
inline int block_state(const Block & b) {
    if (b.reached == 0) return b.searched_none ? NOT_AVAILABLE : b.measured ? AT_RISK : UNKNOWN;   // (its holders gone, its fresh search running: AT RISK until the search says; never measured: UNKNOWN)
    if (b.reached == 1 || b.reached_nets < 2) return AT_RISK;
    if (b.nearby == 0) return SLOW;   // every holder far (or slow: plan 04's HELLO figures, not here)
    return AVAILABLE;
}
inline int model_state(const std::vector<Block> & bs, bool line_up) {   // the worst block decides; the head's line down: UNKNOWN
    if (!line_up || bs.empty()) return UNKNOWN;
    int worst = AVAILABLE; bool unmeasured = false;
    for (auto & b : bs) { if (!b.measured && b.reached == 0 && !b.searched_none) { unmeasured = true; continue; } worst = std::max(worst, block_state(b)); }
    if (worst == NOT_AVAILABLE) return NOT_AVAILABLE;
    if (unmeasured) return UNKNOWN;
    return worst;
}

class Model {   // one model's state with its hysteresis (12.3)
public:
    int state = UNKNOWN, cand = UNKNOWN; double since = 0, cand_since = 0, last_available = -1, last_change = -1e18; bool known = false;
    struct Change { double t; int from, to; double held; };
    std::vector<Change> changes;   // (the emulator's cases and the log read them)
    std::vector<Block> blocks;
    void setup(const Conf & c) { c_ = c; }
    std::vector<int> disagree_new;   // the blocks (their index) that became DIR-DISAGREE at this tick: said once an episode
    bool tick(double t, const std::vector<Block> & bs, bool line_up) {   // true when the state changed
        blocks = bs; const int c = model_state(bs, line_up); disagree_new.clear();
        if (dz_.size() != bs.size()) { dz_.assign(bs.size(), -1); dsaid_.assign(bs.size(), false); }
        for (size_t i = 0; i < bs.size(); i++) {   // the median claims 4 or more with room while the head reached none for 10 minutes
            if (line_up && bs[i].claimed_room >= c_.disagree_claim && bs[i].reached == 0) { if (dz_[i] < 0) dz_[i] = t; if (t - dz_[i] >= c_.disagree_s && !dsaid_[i]) { dsaid_[i] = true; disagree_new.push_back((int) i); } }
            else { dz_[i] = -1; dsaid_[i] = false; } }
        if (c != cand) { cand = c; cand_since = t; }
        if (state == AVAILABLE) last_available = t;
        if (c == state) return false;
        double hold = !known ? c_.first_s : c > state ? c_.worse_s : c_.better_s;
        if (state == NOT_AVAILABLE) hold = std::max(hold, c_.na_leave_s);
        if (t - cand_since < hold || t - last_change < c_.worse_s) return false;   // DIR-I22: at most one change in 10 s
        changes.push_back({ t, state, c, t - cand_since }); state = c; since = t; last_change = t; if (c != UNKNOWN) known = true;
        if (state == AVAILABLE) last_available = t;
        return true;
    }
    // its JSON line (12.4): {"model": hex, "state": ..., "since": unix, "last_available": unix, "blocks": [[first, last, claimed_members, claimed_with_room, reached, reached_nets, near], ...]}
    std::string json(const std::string & model_hex, double unix0) const {
        char b[200]; std::string s = "{\"model\": \"" + model_hex + "\", \"state\": \"" + std::string(name(state)) + "\", ";
        snprintf(b, sizeof b, "\"since\": %.0f, \"last_available\": %.0f, \"blocks\": [", unix0 + since, last_available < 0 ? 0.0 : unix0 + last_available); s += b;
        for (size_t i = 0; i < blocks.size(); i++) { const Block & x = blocks[i];
            snprintf(b, sizeof b, "%s[%u, %u, %d, %d, %d, %d, %d]", i ? ", " : "", (unsigned) x.first, (unsigned) x.last, x.claimed_members, x.claimed_room, x.reached, x.reached_nets, x.nearby); s += b; }
        return s + "]}";
    }
private:
    Conf c_; std::vector<double> dz_; std::vector<bool> dsaid_;
};

// ---- the selftest AV (mt-node's): the states from made-up counts; the hysteresis (10 s worse, 60 s better, the first in
// 10 s); NOT AVAILABLE only after a search found none; the line down is UNKNOWN; the median of three
inline bool selftest(std::string & why) {
    auto bad = [&](const char * w) { why = w; return false; };
    auto blk = [](int reached, int nets, int nb, bool none = false) { Block b; b.reached = reached; b.reached_nets = nets; b.nearby = nb; b.measured = true; b.searched_none = none; return b; };
    if (median3({ 0, 3, 65535 }) != 3 || median3({ 7 }) != 7 || median3({ 2, 9 }) != 2) return bad("the median of the sources' claims");
    if (model_state({ blk(3, 2, 2), blk(2, 2, 1) }, true) != AVAILABLE) return bad("two reached holders of two networks a block: not AVAILABLE");
    if (model_state({ blk(3, 2, 2), blk(1, 1, 1) }, true) != AT_RISK) return bad("one reached holder: not AT RISK");
    if (model_state({ blk(3, 1, 3) }, true) != AT_RISK) return bad("reached holders of one network only: not AT RISK");
    if (model_state({ blk(3, 2, 0) }, true) != SLOW) return bad("every holder far: not SLOW");
    if (model_state({ blk(3, 2, 2), blk(0, 0, 0) }, true) != AT_RISK) return bad("none reached, its search running: not AT RISK (never NOT AVAILABLE before the search: DIR-I23)");
    { Block u; if (model_state({ blk(3, 2, 2), u }, true) != UNKNOWN) return bad("a block never measured: not UNKNOWN"); }
    if (model_state({ blk(3, 2, 2), blk(0, 0, 0, true) }, true) != NOT_AVAILABLE) return bad("none reached and a search found none: not NOT AVAILABLE");
    if (model_state({ blk(0, 0, 0, true) }, false) != UNKNOWN) return bad("the head's own line down: not UNKNOWN");
    Model m; m.setup(Conf()); double t = 0; const std::vector<Block> good = { blk(3, 2, 2) }, risk = { blk(1, 1, 1) }, gone = { blk(0, 0, 0, true) };
    for (; t < 9.5; t += 0.5) m.tick(t, good, true);
    if (m.state != UNKNOWN) return bad("the first state taken before 10 s");
    for (; t < 12; t += 0.5) m.tick(t, good, true);
    if (m.state != AVAILABLE) return bad("the first state not taken after 10 s");
    const double t0 = t; for (; t < t0 + 9.5; t += 0.5) m.tick(t, risk, true);
    if (m.state != AVAILABLE) return bad("a worse state taken before it held 10 s");
    for (; t < t0 + 11; t += 0.5) m.tick(t, risk, true);
    if (m.state != AT_RISK || m.changes.back().held < 10 || m.changes.back().held > 10.6) return bad("a worse state not taken 10 s after it began");
    const double t1 = t; for (; t < t1 + 59.5; t += 0.5) m.tick(t, good, true);
    if (m.state != AT_RISK) return bad("a better state taken before it held 60 s");
    for (; t < t1 + 61; t += 0.5) m.tick(t, good, true);
    if (m.state != AVAILABLE) return bad("a better state not taken 60 s after it began");
    const double t2 = t; for (; t < t2 + 5; t += 0.5) m.tick(t, risk, true); for (; t < t2 + 30; t += 0.5) m.tick(t, good, true);
    if (m.state != AVAILABLE || m.changes.size() != 3) return bad("a worse state of 5 s changed the state (one device coming and going)");
    for (; t < t2 + 45; t += 0.5) m.tick(t, gone, false);
    if (m.state != UNKNOWN) return bad("the head's line down 15 s: not UNKNOWN");
    for (size_t i = 1; i < m.changes.size(); i++) if (m.changes[i].t - m.changes[i - 1].t < 10) return bad("two changes within 10 s (DIR-I22)");
    for (auto & c : m.changes) if (c.to == NOT_AVAILABLE) return bad("NOT AVAILABLE said with the line down");
    return true;
}

}  // namespace avail
