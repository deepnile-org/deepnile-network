// serve_check: mt-block's head-serve channel (tools\mt-block\mt-serve.h; docs\block-layer-spec.md 7z; round 378) outside
// mt-block: no model, no llama, no card.
//   serve_check selftest   the pure parts' own test (the same as mt-block's selftest line "(round 378)"); exit 0 when every
//                          check holds
//   serve_check serve      a stand-in head on the same channel code (hs::Serve): it reads the ops and writes the events as
//                          head-serve does, its "answer" a word "w<k> " every SERVE_CHECK_STEP_MS (50) with no model. A turn
//                          whose text is "retract-test" takes its third and fourth words back after the sixth word and
//                          writes them again; "fail-test" ends the head with end failed lost. Its positions: the turns'
//                          bytes and its words. A continue (round 401) goes on with the stopped answer's words; in READY after a marked resume (round 963) it is turn 1. Its card event (round 407): 0, 0, 0. For the channel's cases (test_head_serve.py --stub) and for a program's
//                          fake head; it is not the head (its words are no model's).
// Built: cl /nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 serve_check.cpp /Fe:serve_check.exe   (g++ -std=c++17 -O2 -pthread)
#include "../mt-serve.h"
#include <string>

static int stand_in() {
    hs::Serve & S = *new hs::Serve();   // never freed: its reader thread may outlive main's return
    if (!S.take_stdio()) { fprintf(stderr, "serve_check: its standard output could not be taken\n"); return 1; }
    S.start_reader();
    hs::Open o;
    for (;;) { if (!S.wait_open(o)) return 0; if (!o.choose) break; S.refused("open", "not_built", "choose"); }   // round 450 (7z): no cards here: refused as by a head with no MT_BLOCK_CARDS
    S.st = hs::LOADING;
    const double step_ms = getenv("SERVE_CHECK_STEP_MS") ? atof(getenv("SERVE_CHECK_STEP_MS")) : 50.0;
    const int lim = getenv("MT_BLOCK_CTX") ? atoi(getenv("MT_BLOCK_CTX")) : 2048;
    std::this_thread::sleep_for(std::chrono::milliseconds(200));   // its "load"
    int used = (int) (hs::system_text(o.system) + hs::history(o.resume)).size() / 4;   // round 402 (7z, PJ-R1): the system text counted too
    S.card(0, 0, 0);   // round 407 (7z, HS-I20): the stand-in has no model and no card decision: its figures 0
    if (used + 2 > lim && !o.resume.empty()) {   // round 408 (7z, HS-I4): a resume over the context cut at the open, after the card event as the head's; round 495 (G.35 (d)): by chain-spec 23.5's rule over the stand-in's count
        typedef std::vector<std::pair<std::string, std::string>> Rs;
        auto cnt = [&](const Rs & k) { return (int) (hs::system_text(o.system) + hs::history(k, true)).size() / 4; };   // M1 alone, then the turns kept whole
        const Rs m1(o.resume.begin(), o.resume.begin() + 1); const int R = (int) o.resume.size(), f = cnt(m1);
        if (f + 2 > lim) { S.emit(hs::ev_end(0, "failed", "start", 0, 0, 0, lim)); return 1; }   // its first user message alone does not fit: refused before ready, as the head's
        Rs kept = m1;
        for (int w = R - 1; w >= 1; w--) { Rs k = m1; k.insert(k.end(), o.resume.end() - w, o.resume.end()); if (cnt(k) <= lim / 2) { kept = k; break; } }   // the newest whole turns within half the context (shorten_plan's B)
        S.note("cut"); used = cnt(kept);
    }
    S.ready("serve_check stand-in (no model)", used, lim);
    int members = 0; for (auto & b : o.blocks) members += (int) b.size();
    int own = 0, fr = 0; bool rl = false; for (auto & kv : o.marks) { own += kv.second.own; fr += kv.second.friend_; rl = rl || kv.second.relay; }
    bool chain_said = false; int k = 0; std::string told;
    for (;;) {
        hs::Turn t; const int w = S.wait_turn(t, -1.0);
        if (w != 1 && w != 2) return 0;
        int k_max = 0;
        if (w == 2 && S.turn_no == 0 && !o.resume.empty()) {   // round 963 (7z, HS-O5): a continue in READY (the reader takes it only after a resume whose last answer is marked stopped): this head's turn 1, its words counted on from the stand-in's count of that answer's text
            const int w0 = (int) o.resume.back().second.size() / 4; k = w0 > 0 ? w0 : 1; told.clear();
            S.take_turn(t.max_words); S.maxw.back() = hs::cont_limit(k, t.max_words); k_max = k + t.max_words;
            if (!chain_said) { S.chain(own, fr, members, rl); chain_said = true; }
        }
        else if (w == 2) { S.take_continue(); k_max = k + t.max_words; }   // round 401 (7z, AT-R1): the stopped answer goes on, its words counted on
        else {
            const int need = used + (int) t.text.size() / 4 + 2;
            if (need > lim) { S.refused("turn", "too_long", nullptr, need, lim); continue; }
            S.take_turn(t.max_words); used = need - 2; k = 0; told.clear(); k_max = t.max_words;
            if (!chain_said) { S.chain(own, fr, members, rl); chain_said = true; }
            if (t.text == "fail-test") { S.end_answer(S.turn_no, "failed", "lost", 0, used); return 1; }
        }
        bool stopped = false, taken = false;
        while (k < k_max) {
            std::this_thread::sleep_for(std::chrono::duration<double, std::milli>(step_ms));
            const std::string wd = "w" + std::to_string(k + 1) + " "; k++; used++;
            S.words_ev(S.turn_no, wd, 1); told += wd;
            if (t.text == "retract-test" && k == 6 && !taken) {   // once: the third to the sixth word back, then written again from the third (decision 97's "shown, then taken back")
                taken = true;
                S.retract(4, (int) hs::cp_count(told, told.size() - 12, told.size())); k = 2; used -= 4; told.resize(told.size() - 12);
            }
            if (S.stop_req.exchange(false)) { stopped = true; break; }
            if (used >= lim) break;
        }
        S.end_answer(S.turn_no, stopped ? "stopped" : "done", S.closing.load() ? "closed" : "", k, used);
        if (S.closing.load()) return 0;
    }
}

int main(int argc, char ** argv) {
    if (argc >= 2 && std::string(argv[1]) == "selftest") {
        std::string w; const bool ok = hs::selftest(w);
        printf("serve_check selftest (round 378): head-serve's channel %s (%s)\n", ok ? "ok" : "WRONG", w.c_str());
        return ok ? 0 : 1;
    }
    if (argc >= 2 && std::string(argv[1]) == "serve") return stand_in();
    fprintf(stderr, "usage: serve_check selftest | serve\n");
    return 2;
}
