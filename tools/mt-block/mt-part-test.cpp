// Round 139 (M4a, E-01 / E-02 / E-04 inside one process): the same greedy answer from the whole model and from the
// model in three parts (llama_mt_set_part): layers [0,S) from the tokens -> layers [S,n) from that hidden state ->
// the heads from that hidden state. One model, four contexts. Prints where the two token streams part (if they do),
// both texts, and the time a step takes each way.
//   mt-part-test <model.gguf> [split=25] [n_gen=128] [prompt-file]
// The manager is off here (LLAMA_MT_SPLIT=0: the experts stay on the CPU, the rest on the card), so both ways run
// the same kernels on the same devices.
#include "llama.h"
#include "llama-ext.h"
#include "ggml-backend.h"
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

static double now_ms() { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

static llama_context * make_ctx(llama_model * model, bool embd) {
    llama_context_params cp = llama_context_default_params();
    cp.n_ctx = 2048; cp.n_batch = 512; cp.n_ubatch = 512; cp.n_seq_max = 1;
    cp.embeddings = embd;
    cp.pooling_type = LLAMA_POOLING_TYPE_NONE;
    return llama_init_from_model(model, cp);
}

static int argmax(const float * v, int n) { int b = 0; for (int i = 1; i < n; i++) if (v[i] > v[b]) b = i; return b; }

// tokens -> logits of the last row (whole model)
static const float * dec_tokens(llama_context * ctx, const std::vector<llama_token> & t, int pos0, bool all_out) {
    llama_batch b = llama_batch_init((int) t.size(), 0, 1);
    for (size_t i = 0; i < t.size(); i++) {
        b.token[i] = t[i]; b.pos[i] = pos0 + (int) i; b.n_seq_id[i] = 1; b.seq_id[i][0] = 0;
        b.logits[i] = all_out || i + 1 == t.size();
    }
    b.n_tokens = (int) t.size();
    const int r = llama_decode(ctx, b);
    llama_batch_free(b);
    if (r != 0) { fprintf(stderr, "decode failed: %d\n", r); exit(1); }
    return nullptr;
}

// hidden rows in -> decode (every row an output)
static void dec_embd(llama_context * ctx, const std::vector<float> & h, int n_embd, int pos0, bool all_out) {
    const int n = (int) (h.size() / n_embd);
    llama_batch b = llama_batch_init(n, n_embd, 1);
    memcpy(b.embd, h.data(), h.size() * sizeof(float));
    // round 139h: Qwen3.5/3.6 use M-RoPE: a batch of hidden states (not tokens) must carry 4 positions per row,
    // section-major, as a text token's [p, p, p, 0] (llama-batch.cpp reads pos[j * n_tokens + i]); llama_batch_init
    // allocates one per row, so with only that the other three sections were read past the array (the fault of 139c-g)
    const int NP = 4;
    free(b.pos);
    b.pos = (llama_pos *) malloc(sizeof(llama_pos) * (size_t) n * NP);
    for (int i = 0; i < n; i++) { for (int j = 0; j < NP; j++) { b.pos[(size_t) j * n + i] = j < 3 ? pos0 + i : 0; } }
    for (int i = 0; i < n; i++) { b.n_seq_id[i] = 1; b.seq_id[i][0] = 0; b.logits[i] = all_out || i + 1 == n; }
    b.n_tokens = n;
    const int r = llama_decode(ctx, b);
    llama_batch_free(b);
    if (r != 0) { fprintf(stderr, "decode (embd) failed: %d\n", r); exit(1); }
}

static std::vector<float> rows(llama_context * ctx, int n, int n_embd) {
    std::vector<float> out((size_t) n * n_embd);
    for (int i = 0; i < n; i++) {
        const float * e = llama_get_embeddings_ith(ctx, i);
        if (!e) { fprintf(stderr, "no hidden state for row %d\n", i); exit(1); }
        memcpy(out.data() + (size_t) i * n_embd, e, n_embd * sizeof(float));
    }
    return out;
}

static std::string piece(const llama_vocab * v, llama_token t) {
    char buf[256]; const int n = llama_token_to_piece(v, t, buf, sizeof buf, 0, false);
    return n > 0 ? std::string(buf, n) : std::string();
}

int main(int argc, char ** argv) {
    if (argc < 2) { fprintf(stderr, "usage: mt-part-test <model.gguf> [split] [n_gen] [prompt-file]\n"); return 2; }
    const char * path = argv[1];
    const int split = argc > 2 ? atoi(argv[2]) : 25;
    const int n_gen = argc > 3 ? atoi(argv[3]) : 128;
    std::string user = "Explain in plain English how a home router decides which incoming packets to let in. Write about 150 words.";
    if (argc > 4) { std::ifstream f(argv[4]); std::stringstream ss; ss << f.rdbuf(); user = ss.str(); }
    const std::string prompt = "<|im_start|>user\n" + user + "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n";

    _putenv("LLAMA_MT_SPLIT=0");
    ggml_backend_load_all();
    llama_backend_init();

    llama_model_params mp = llama_model_default_params();
    mp.n_gpu_layers = getenv("MT_PART_NGL") ? atoi(getenv("MT_PART_NGL")) : 99;   // round 139d: 0 = all on the CPU
    ggml_backend_dev_t cpu = ggml_backend_dev_by_type(GGML_BACKEND_DEVICE_TYPE_CPU);
    llama_model_tensor_buft_override ov[2] = { { "\\.ffn_(up|down|gate)_exps", ggml_backend_dev_buffer_type(cpu) }, { nullptr, nullptr } };
    mp.tensor_buft_overrides = ov;
    llama_model * model = llama_model_load_from_file(path, mp);
    if (!model) { fprintf(stderr, "model load failed\n"); return 1; }
    const llama_vocab * vocab = llama_model_get_vocab(model);
    const int n_embd = llama_model_n_embd(model);
    const int n_vocab = llama_vocab_n_tokens(vocab);

    std::vector<llama_token> pt(4096);
    const int np = llama_tokenize(vocab, prompt.c_str(), (int) prompt.size(), pt.data(), (int) pt.size(), true, true);
    if (np <= 0) { fprintf(stderr, "tokenize failed\n"); return 1; }
    pt.resize(np);
    fprintf(stderr, "prompt: %d tokens; split at layer %d; n_embd %d\n", np, split, n_embd);

    // (1) the whole model
    llama_context * full = make_ctx(model, false);
    std::vector<llama_token> ref; double t_full = 0; int n_full = 0;
    std::vector<std::vector<float>> ref_logits;   // round 139c: the whole model's logits at every step
    {
        dec_tokens(full, pt, 0, false);
        ref_logits.emplace_back(llama_get_logits_ith(full, -1), llama_get_logits_ith(full, -1) + n_vocab);
        llama_token t = argmax(llama_get_logits_ith(full, -1), n_vocab);
        for (int k = 0; k < n_gen; k++) {
            ref.push_back(t);
            if (llama_vocab_is_eog(vocab, t)) break;
            const double t0 = now_ms();
            dec_tokens(full, { t }, np + k, false);
            t_full += now_ms() - t0; n_full++;
            ref_logits.emplace_back(llama_get_logits_ith(full, -1), llama_get_logits_ith(full, -1) + n_vocab);
            t = argmax(llama_get_logits_ith(full, -1), n_vocab);
        }
    }
    llama_free(full);

    // (2) three parts
    // round 139e: MT_PART_MODE=whole2: the "parts" side is the whole model again, in a context made like the parts'
    // (embeddings on, every prompt row an output): does that setting alone change the numbers?
    if (getenv("MT_PART_MODE") && std::string(getenv("MT_PART_MODE")) == "whole2") {
        llama_context * w2 = make_ctx(model, true);
        double kl_sum = 0; int same_top = 0, n_cmp = 0;
        dec_tokens(w2, pt, 0, true);
        for (size_t k = 0; k < ref.size(); k++) {
            const float * lp = llama_get_logits_ith(w2, -1);
            const float * lr = ref_logits[k].data();
            double mr = lr[0], mp = lp[0];
            for (int i = 1; i < n_vocab; i++) { if (lr[i] > mr) mr = lr[i]; if (lp[i] > mp) mp = lp[i]; }
            double zr = 0, zp = 0;
            for (int i = 0; i < n_vocab; i++) { zr += exp(lr[i] - mr); zp += exp(lp[i] - mp); }
            double kl = 0;
            for (int i = 0; i < n_vocab; i++) { const double pr = exp(lr[i] - mr) / zr; kl += pr * ((lr[i] - mr - log(zr)) - (lp[i] - mp - log(zp))); }
            kl_sum += kl; n_cmp++; if (argmax(lr, n_vocab) == argmax(lp, n_vocab)) same_top++;
            if (getenv("MT_PART_STEPS") && k < 12) printf("KL whole2 step %zu %.6f\n", k, kl);
            if (k + 1 >= ref.size()) break;
            dec_tokens(w2, { ref[k] }, np + (int) k, true);
        }
        printf("WHOLE2 steps %d: same top token %d, mean KLD %.6f\n", n_cmp, same_top, n_cmp ? kl_sum / n_cmp : 0.0);
        llama_free(w2); llama_model_free(model); return 0;
    }
    llama_context * front = make_ctx(model, true);
    llama_context * member = make_ctx(model, true);
    llama_context * heads = make_ctx(model, false);
    if (!llama_mt_set_part(front, 1, split) || !llama_mt_set_part(member, 4, split) || !llama_mt_set_part(heads, 3, 0)) {
        fprintf(stderr, "llama_mt_set_part refused\n"); return 1;
    }
    std::vector<llama_token> got; double t_parts = 0, t_f = 0, t_m = 0, t_h = 0; int n_parts = 0;
    const bool forced = getenv("MT_PART_FORCED") != nullptr;   // round 139c: feed the parts the whole model's tokens
    double kl_sum = 0, kl_max = 0; int top_same = 0, n_cmp = 0;
    auto compare = [&](const float * lp, size_t k) {
        if (k >= ref_logits.size()) return;
        const float * lr = ref_logits[k].data();
        double mr = lr[0], mp = lp[0];
        for (int i = 1; i < n_vocab; i++) { if (lr[i] > mr) mr = lr[i]; if (lp[i] > mp) mp = lp[i]; }
        double zr = 0, zp = 0;
        for (int i = 0; i < n_vocab; i++) { zr += exp(lr[i] - mr); zp += exp(lp[i] - mp); }
        double kl = 0;
        for (int i = 0; i < n_vocab; i++) { const double pr = exp(lr[i] - mr) / zr; if (pr > 0) kl += pr * ((lr[i] - mr - log(zr)) - (lp[i] - mp - log(zp))); }
        kl_sum += kl; if (kl > kl_max) kl_max = kl; n_cmp++;
        if (getenv("MT_PART_STEPS")) fprintf(stdout, "KL step %zu %.6f same=%d\n", k, kl, argmax(lr, n_vocab) == argmax(lp, n_vocab));
        if (argmax(lr, n_vocab) == argmax(lp, n_vocab)) top_same++;
    };
    {
        dec_tokens(front, pt, 0, true);
        std::vector<float> h = rows(front, np, n_embd);
        dec_embd(member, h, n_embd, 0, true);
        std::vector<float> h2 = rows(member, np, n_embd);
        std::vector<float> last(h2.end() - n_embd, h2.end());
        dec_embd(heads, last, n_embd, np - 1, true);
        compare(llama_get_logits_ith(heads, -1), 0);
        llama_token t = argmax(llama_get_logits_ith(heads, -1), n_vocab);
        if (forced && !ref.empty()) t = ref[0];
        for (int k = 0; k < n_gen; k++) {
            got.push_back(t);
            if (llama_vocab_is_eog(vocab, t)) break;
            const double t0 = now_ms();
            dec_tokens(front, { t }, np + k, true);
            std::vector<float> a = rows(front, 1, n_embd);
            const double t1 = now_ms();
            dec_embd(member, a, n_embd, np + k, true);
            std::vector<float> b2 = rows(member, 1, n_embd);
            const double t2 = now_ms();
            dec_embd(heads, b2, n_embd, np + k, true);
            compare(llama_get_logits_ith(heads, -1), (size_t) k + 1);
            t = argmax(llama_get_logits_ith(heads, -1), n_vocab);
            if (forced) { if ((size_t) k + 1 < ref.size()) t = ref[k + 1]; else break; }
            const double t3 = now_ms();
            t_f += t1 - t0; t_m += t2 - t1; t_h += t3 - t2; t_parts += t3 - t0; n_parts++;
        }
    }

    size_t same = 0; while (same < ref.size() && same < got.size() && ref[same] == got[same]) same++;
    std::string s_ref, s_got;
    for (auto t : ref) s_ref += piece(vocab, t);
    for (auto t : got) s_got += piece(vocab, t);
    printf("RESULT tokens whole=%zu parts=%zu same_prefix=%zu identical=%s\n", ref.size(), got.size(), same,
           (same == ref.size() && same == got.size()) ? "yes" : "NO");
    if (forced) printf("FORCED steps compared %d: same top token %d (%.2f%%), mean KLD %.6f, max KLD %.6f\n", n_cmp, top_same, n_cmp ? 100.0 * top_same / n_cmp : 0.0, n_cmp ? kl_sum / n_cmp : 0.0, kl_max);
    printf("STEP whole %.2f ms; parts %.2f ms (front %.2f, member %.2f, heads %.2f)\n",
           n_full ? t_full / n_full : 0.0, n_parts ? t_parts / n_parts : 0.0, n_parts ? t_f / n_parts : 0.0,
           n_parts ? t_m / n_parts : 0.0, n_parts ? t_h / n_parts : 0.0);
    printf("TEXT whole: %s\n---\nTEXT parts: %s\n", s_ref.c_str(), s_got.c_str());
    llama_free(front); llama_free(member); llama_free(heads);
    llama_model_free(model);
    return 0;
}
