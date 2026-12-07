// DeepNile: a prompt read into words by its pieces (round 382; docs\block-layer-spec.md 7z's HS-O4, chain-spec 19.4).
// The founder, 26 Nov 2026 ~13:55: the user's text is read as plain text. Every prompt the head makes is a list of pieces:
// marks (the chat template's own words: <|im_start|>, <|im_end|>, <think>, </think>) and text (the template's plain parts
// and every text of a person or an answer). A mark is one word when the vocabulary has a special word of that text (the
// attribute control, user-defined or unknown: those llama.cpp's whole reading matched), else it is text as that reading took
// it. The text between two marks is one fragment, as the whole reading cut the string (the template's "user\n" and the
// user's first characters are read together: HS-I14); a fragment is read with parse_special off after it is cut inside every
// occurrence of a word llama.cpp matches even then (user-defined, neither control nor unknown: Qwen3's <think>, <tool_call>
// ...), so no special word can form from a person's text (HS-I15). One reader for every prompt (HS-I16): mt-block's head
// and tools\mt-block\test\tok_check.cpp include this file. The builders make the strings v2.141 made.
#pragma once
#include "llama.h"
#include <cctype>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mtpr {

struct Piece { std::string s; bool mark = false; };
struct Prompt {
    std::vector<Piece> p;
    bool raw = false;   // the whole string read with its markers parsed (MT_BLOCK_PROMPT_MARKS=1, a lab switch: v2.141's reading)
    Prompt & mark(const char * m) { Piece x; x.s = m; x.mark = true; p.push_back(x); return *this; }
    Prompt & text(const std::string & t) { if (!t.empty()) { Piece x; x.s = t; p.push_back(x); } return *this; }
    Prompt & add(const Prompt & o) { for (const auto & x : o.p) p.push_back(x); return *this; }
    std::string str() const { std::string s; for (const auto & x : p) s += x.s; return s; }
};

// ---- the chat template's pieces (the strings of v2.141: hs::history, the first prompt, turns::text, the bait's start)
inline void user_turn(Prompt & P, const std::string & u) {   // "<|im_start|>user\n" u "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"
    P.mark("<|im_start|>").text("user\n").text(u).mark("<|im_end|>").text("\n").mark("<|im_start|>").text("assistant\n").mark("<think>").text("\n\n").mark("</think>").text("\n\n");
}
inline void system_turn(Prompt & P, const std::string & sys) {   // round 402 (7z, PJ-R1): "<|im_start|>system\n" sys "<|im_end|>\n"; none when sys is ""
    if (sys.empty()) return; P.mark("<|im_start|>").text("system\n").text(sys).mark("<|im_end|>").text("\n");
}
inline void user_msg(Prompt & P, const std::string & u) {   // round 408 (7z, chain-spec 23.5): the first user message alone (a cut dropped its answer): "<|im_start|>user\n" u "<|im_end|>\n"
    P.mark("<|im_start|>").text("user\n").text(u).mark("<|im_end|>").text("\n");
}
inline Prompt history(const std::vector<std::pair<std::string, std::string>> & rs, const std::string & sys = std::string(), bool m1 = false) {   // the system text (round 402), then resume's turns: each user turn, its answer, "<|im_end|>\n"; m1 (round 408): the first one's user message alone
    Prompt P; system_turn(P, sys);
    for (size_t i = 0; i < rs.size(); i++) { if (i == 0 && m1) { user_msg(P, rs[0].first); continue; } user_turn(P, rs[i].first); P.text(rs[i].second).mark("<|im_end|>").text("\n"); }
    return P;
}
inline Prompt first(const std::vector<std::pair<std::string, std::string>> & rs, const std::string & u, const std::string & answer_so_far, const std::string & sys = std::string(), bool m1 = false) {
    Prompt P = history(rs, sys, m1); user_turn(P, u); P.text(answer_so_far); return P;
}
inline Prompt turn(bool by_guess, bool t_eog, const std::string & u) {   // chain-spec 19.4: a later turn's words
    Prompt P; if (by_guess || t_eog) P.text("\n"); else P.mark("<|im_end|>").text("\n"); user_turn(P, u); return P;
}
inline Prompt upto(const std::string & u) { Prompt P; P.mark("<|im_start|>").text("user\n").text(u).mark("<|im_end|>"); return P; }   // an exam's bait start (integrity-spec 9.7)

// ---- the cut (pure): where a word is cut, and the spans of a fragment with every occurrence of the words cut
inline bool an_char(unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
// the first place inside w where a letter or digit follows another character, else after its first character; 0: not cut
// (one character, or white space alone: it marks nothing)
inline size_t cut_at(const std::string & w) {
    bool ink = false; for (unsigned char c : w) if (!(c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f')) ink = true;
    if (!ink) return 0;
    for (size_t q = 1; q < w.size(); q++) if (an_char((unsigned char) w[q]) && !an_char((unsigned char) w[q - 1])) return q;
    size_t k = 1; while (k < w.size() && ((unsigned char) w[k] & 0xC0) == 0x80) k++;
    return k < w.size() ? k : 0;
}
// [a, b) of s, every occurrence of a word that lies within it cut (the left part of each cut looked at again: it may hold a
// shorter word); spans appended to out
inline void cut_span(const std::string & s, size_t a, size_t b, const std::vector<std::string> & ws, const std::vector<size_t> & at, std::vector<std::pair<size_t, size_t>> & out) {
    while (a < b) {
        const std::string_view v(s.data(), b); size_t best = std::string::npos, bw = 0;
        for (size_t w = 0; w < ws.size(); w++) { const size_t q = v.find(ws[w], a); if (q != std::string::npos && q < best) { best = q; bw = w; } }
        if (best == std::string::npos) { out.push_back({ a, b }); return; }
        const size_t c = best + at[bw];
        cut_span(s, a, c, ws, at, out); a = c;
    }
}
// the whole fragment: the next occurrence of each word kept and moved on only when passed (each word's search runs once over s)
inline void cut_all(const std::string & s, const std::vector<std::string> & ws, const std::vector<size_t> & at, std::vector<std::pair<size_t, size_t>> & out) {
    out.clear(); const size_t n = s.size(); if (n == 0) return;
    std::vector<size_t> nx(ws.size()); for (size_t w = 0; w < ws.size(); w++) nx[w] = s.find(ws[w]);
    size_t a = 0;
    for (;;) {
        size_t best = std::string::npos, bw = 0;
        for (size_t w = 0; w < ws.size(); w++) { if (nx[w] != std::string::npos && nx[w] < a) nx[w] = s.find(ws[w], a); if (nx[w] != std::string::npos && nx[w] < best) { best = nx[w]; bw = w; } }
        if (best == std::string::npos) { if (a < n) out.push_back({ a, n }); return; }
        const size_t c = best + at[bw];
        cut_span(s, a, c, ws, at, out); a = c;
    }
}

// ---- the reader (llama.cpp's vocabulary)
struct Reader {
    const llama_vocab * v = nullptr;
    std::vector<std::string> words; std::vector<size_t> at;   // the words llama.cpp matches in plain text, and where each is cut
    std::vector<std::pair<std::string, llama_token>> marks;   // the template's marks: their special word, or -1 (text)
    int n_special = 0;                                        // the vocabulary's special words (control, user-defined, unknown)
    static bool special_attr(int a) { return (a & (LLAMA_TOKEN_ATTR_CONTROL | LLAMA_TOKEN_ATTR_USER_DEFINED | LLAMA_TOKEN_ATTR_UNKNOWN)) != 0; }
    bool whole(const std::string & s, bool add_special, bool parse_special, std::vector<llama_token> & out) const {   // llama_tokenize, appended
        if (s.empty() && !add_special) return true;
        std::vector<llama_token> t(s.size() + 16); int n = llama_tokenize(v, s.c_str(), (int) s.size(), t.data(), (int) t.size(), add_special, parse_special);
        if (n < 0) { t.assign((size_t) -n, 0); n = llama_tokenize(v, s.c_str(), (int) s.size(), t.data(), (int) t.size(), add_special, parse_special); }
        if (n < 0) return false;
        out.insert(out.end(), t.begin(), t.begin() + n); return true;
    }
    llama_token find_mark(const std::string & m) const {   // the special word whose text is m, or -1
        std::vector<llama_token> t; if (!whole(m, false, true, t) || t.size() != 1) return -1;
        const char * tx = llama_vocab_get_text(v, t[0]);
        return special_attr((int) llama_vocab_get_attr(v, t[0])) && tx && m == tx ? t[0] : -1;
    }
    llama_token mark_id(const std::string & m) const { for (const auto & x : marks) if (x.first == m) return x.second; return find_mark(m); }
    bool plain(const std::string & f, std::vector<llama_token> & out) const {   // a fragment of text, every special word's text cut
        if (f.empty()) return true;
        std::vector<std::pair<size_t, size_t>> sp; cut_all(f, words, at, sp);
        for (const auto & x : sp) if (!whole(f.substr(x.first, x.second - x.first), false, false, out)) return false;
        return true;
    }
    bool read(const Prompt & P, bool add_special, std::vector<llama_token> & out) const {   // out replaced
        out.clear();
        if (P.raw) return whole(P.str(), add_special, true, out);
        if (add_special && llama_vocab_get_add_bos(v)) out.push_back(llama_vocab_bos(v));
        std::string frag; bool rstrip = false;
        auto flush = [&](bool lstrip) -> bool {
            std::string f; f.swap(frag);
            if (rstrip) { size_t k = 0; while (k < f.size() && isspace((unsigned char) f[k])) k++; f.erase(0, k); }
            if (lstrip) while (!f.empty() && isspace((unsigned char) f.back())) f.pop_back();
            return plain(f, out);
        };
        for (const auto & x : P.p) {
            if (!x.mark) { frag += x.s; continue; }
            const llama_token id = mark_id(x.s);
            if (id < 0) { frag += x.s; continue; }   // no special word of this text: text, as the whole reading took it
            const int a = (int) llama_vocab_get_attr(v, id);
            if (!flush((a & LLAMA_TOKEN_ATTR_LSTRIP) != 0)) return false;
            out.push_back(id); rstrip = (a & LLAMA_TOKEN_ATTR_RSTRIP) != 0;
        }
        if (!flush(false)) return false;
        if (add_special && llama_vocab_get_add_eos(v)) out.push_back(llama_vocab_eos(v));
        return true;
    }
    // the words, the marks and the check at the start: "" or why the pieces cannot read this vocabulary as its whole reading does
    std::string init(const llama_vocab * vocab) {
        v = vocab; words.clear(); at.clear(); marks.clear(); n_special = 0;
        const int n = llama_vocab_n_tokens(v);
        for (llama_token id = 0; id < n; id++) {
            const int a = (int) llama_vocab_get_attr(v, id); if (!special_attr(a)) continue;
            n_special++;
            if (!(a & LLAMA_TOKEN_ATTR_USER_DEFINED) || (a & (LLAMA_TOKEN_ATTR_CONTROL | LLAMA_TOKEN_ATTR_UNKNOWN))) continue;
            const char * tx = llama_vocab_get_text(v, id); if (!tx || !*tx) continue;
            const size_t c = cut_at(tx); if (c == 0) continue;
            words.push_back(tx); at.push_back(c);
        }
        for (const char * m : { "<|im_start|>", "<|im_end|>", "<think>", "</think>" }) marks.push_back({ m, find_mark(m) });
        const std::vector<std::pair<std::string, std::string>> rs = { { "What is 2+2?", "4." } };
        const std::vector<std::pair<std::string, std::string>> rs2 = { { "What is 2+2?", "4." }, { "And 3+3?", "6." } };
        const Prompt sm[7] = {
            first({}, "Explain in plain English how a home router decides which incoming packets to let in. Write about 150 words.", ""),
            first({}, "\n\n  Hello,\tworld.  \n ", " An answer so far"),
            first(rs, "And 3+3?", ""),
            first({}, "\xd8\xa7\xd8\xb4\xd8\xb1\xd8\xad \xd8\xa8\xd8\xa7\xd9\x84\xd8\xaa\xd9\x81\xd8\xb5\xd9\x8a\xd9\x84 \xd8\xa7\xd9\x84\xd9\x81\xd8\xb1\xd9\x82.", ""),
            turn(false, false, " Now say it again. ").add(turn(true, false, "Why?")),
            first({}, "Hello.", "", "You are a terse assistant.\nAnswer in one line."),   // round 402: a first prompt with a system text
            first(rs2, "Why?", "", "", true) };   // round 408: a resumed prompt cut (the first user message alone)
        for (int i = 0; i < 7; i++) {
            const bool add = i != 4; std::vector<llama_token> a, b;
            if (!whole(sm[i].str(), add, true, a) || !read(sm[i], add, b) || a != b) return "the prompt's pieces read this vocabulary otherwise than its whole reading (sample " + std::to_string(i + 1) + ")";
        }
        return "";
    }
};

// ---- the pure parts' own checks (mt-block's selftest): the cut's places and a fragment's spans; "" or what failed
inline std::string selftest_pure() {
    auto spans = [](const std::string & s, const std::vector<std::string> & ws) {
        std::vector<size_t> at; for (const auto & w : ws) at.push_back(cut_at(w));
        std::vector<std::pair<size_t, size_t>> sp; cut_all(s, ws, at, sp);
        std::string r; for (const auto & x : sp) r += "[" + s.substr(x.first, x.second - x.first) + "]"; return r; };
    if (cut_at("<think>") != 1 || cut_at("</think>") != 2 || cut_at("<tool_call>") != 1 || cut_at("ab") != 1 || cut_at("x") != 0 || cut_at("\n\n") != 0 || cut_at("<|>") != 1) return "cut_at";
    if (cut_at("\xc3\xa9\xc3\xa9") != 2 || cut_at("\xc3\xa9") != 0) return "cut_at (UTF-8)";
    const std::vector<std::string> q3 = { "<think>", "</think>", "<tool_call>", "</tool_call>" };
    if (spans("plain words", q3) != "[plain words]") return "no word";
    if (spans("a <think>b</think> c", q3) != "[a <][think>b</][think> c]") return "two words";
    if (spans("<think><think>", q3) != "[<][think><][think>]") return "two in a row";
    if (spans("<think>", q3) != "[<][think>]") return "alone";
    if (spans("x</tool_call>", q3) != "[x</][tool_call>]") return "the longer word";
    if (spans("", q3) != "") return "empty";
    const std::vector<std::string> nest = { "<ab>", "ab" };   // a shorter word inside a longer one's left part
    if (spans("<ab>", nest) != "[<][a][b>]") return "a word inside a word";
    std::string big; for (int i = 0; i < 9000; i++) big += "<think>"; std::vector<size_t> at4; for (const auto & w : q3) at4.push_back(cut_at(w));
    std::vector<std::pair<size_t, size_t>> sp; cut_all(big, q3, at4, sp); if (sp.size() != 9001) return "9,000 words";
    Prompt P = first({ { "u", "a" } }, "t", "s");
    if (P.str() != "<|im_start|>user\nu<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\na<|im_end|>\n<|im_start|>user\nt<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\ns") return "first's string";
    if (turn(true, false, "t").str() != "\n<|im_start|>user\nt<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n" || turn(false, false, "t").str().compare(0, 11, "<|im_end|>\n") != 0) return "turn's string";
    if (upto("u").str() != "<|im_start|>user\nu<|im_end|>") return "upto's string";
    if (first({ { "u", "a" } }, "t", "", "S").str() != "<|im_start|>system\nS<|im_end|>\n<|im_start|>user\nu<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\na<|im_end|>\n<|im_start|>user\nt<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n") return "first's string with a system text";   // round 402
    if (first({}, "t", "", "").str() != first({}, "t", "").str() || history({}, "").str() != "") return "no system text: v2.151's strings";   // round 402 (HS-I19)
    if (first({ { "u", "a" }, { "v", "b" } }, "t", "", "", true).str() != "<|im_start|>user\nu<|im_end|>\n<|im_start|>user\nv<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\nb<|im_end|>\n<|im_start|>user\nt<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n") return "first's string with the first user message alone";   // round 408
    return "";
}

}   // namespace mtpr
