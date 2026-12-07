# Round 274 (docs\integrity-spec.md section 5): how far inside the cross-kind tolerance a member can steer the words.
# The real 35B writes three answers on this PC alone (temperature 0); its final hidden state (after the output norm) is
# taken at every position (llama-server --embeddings --pooling none); the output weights are read from the file. For
# each answer position: the smallest relative change of the last member's row (the measure the tolerance uses) that
# makes the head's word another one, along the first-order best direction (a floor of what an attacker can do).
#   python steer_measure.py collect OUTDIR     (two server runs under the memory guard: the answers, then the states)
#   python steer_measure.py analyze OUTDIR     (numpy; the server stopped)
import json, os, subprocess, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); LAB = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(LAB, 'tools', 'mt-block', 'suite')); sys.path.insert(0, os.path.join(LAB, 'src', 'llama.cpp', 'gguf-py'))
MODEL = os.path.join(LAB, 'models', 'Qwen3.6-35B-A3B-UD-Q4_K_XL-MTP.gguf')
SERVER = os.path.join(LAB, 'llama.cpp-mt-r291', 'llama-server.exe'); PORT = 8097   # (round 274b, plan 01.10: the lab's RPC library, its own copy;
# the live folder's is a hard link to the official build's, which loaded the official RPC library and re-sent weights to the friend: round 264l)
GUARD_MB = float(os.environ.get('STEER_GUARD_MB', '30'))   # (round 274b) the link guard: MB to the friend during one load
def ft_wire_out():   # (round 274b) the ft link's own counter of bytes on the wire to the friend (127.0.0.1:41850, as r264-writer-3dev.ps1's FtOut); -1 unknown
    import socket
    try:
        c = socket.create_connection(('127.0.0.1', 41850), timeout=4); c.sendall(b'status\n'); c.settimeout(4); b = b''
        while True:
            try: d = c.recv(65536)
            except socket.timeout: break
            if not d: break
            b += d
        c.close()
        for line in b.decode(errors='replace').split('\n'):
            if 'SESSION ft' in line:
                for w in line.split():
                    if w.startswith('wire_out='): return int(w[9:])
    except Exception: pass
    return -1
QS = [   # round 215's (and round 264's) three questions
    "<|im_start|>user\nExplain briefly, in five points, the difference between RAM and an SSD, and why reading from an SSD is slower than reading from RAM.<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n",
    "<|im_start|>user\nWrite a Python function that merges two sorted lists into one sorted list, with a docstring and a short example.<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n",
    "<|im_start|>user\nاشرح بالتفصيل الفرق بين الذاكرة العشوائية والقرص الصلب، ولماذا القراءة من القرص أبطأ.<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"]
EPS = [0.01, 0.02, 0.05, 0.074, 0.10, 0.25]

def post(path, body, t=900):
    r = urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:%d%s' % (PORT, path), json.dumps(body).encode(), {'Content-Type': 'application/json'}), timeout=t)
    return json.loads(r.read().decode())

def server(out, extra):
    from memguard import guard, avail_gb
    guard(14, 'the 35B server')   # the founder's rule: never page to the SSD
    if os.environ.get('STEER_RPC'):   # round 274b (the founder, 16 Nov: "tonight"): the 35B's layers on the Mac (0-15) and the friend
        # (16-39) through the links, as round 264's: this PC holds the output only, so its memory stays far from the guard
        args = [SERVER, '-m', MODEL, '-ngl', '99', '-fa', 'on', '-t', '6', '-c', '4096', '-np', '1', '-b', '2048', '-ub', '2048',
                '--rpc', '127.0.0.2:50052,127.0.0.1:50320', '-dev', 'CUDA0,RPC0,RPC1', '-ts', '0,16,24', '-ot', r'^output\.weight=CUDA0,^output_norm\.weight=CUDA0',
                '--load-mode', 'none',   # (round 310: round 264b's lesson) the file read tensor by tensor, never mapped: mapped, the
                # 21.7 GB file's pages took this PC's free memory from ~20 GB to under 2 GB in 11 s (rounds 264 and 310)
                '--host', '127.0.0.1', '--port', str(PORT)] + extra
    else:
        args = [SERVER, '-m', MODEL, '-ngl', '99', '-fa', 'on', '-t', '6', '-c', '4096', '-np', '1', '-b', '2048', '-ub', '2048', '-dev', 'CUDA0',
                '-ot', r'blk\.([0-9]|[1-3][0-9]|40)\.ffn_(up|down|gate)_exps=CPU,^output\.weight=CUDA0,^output_norm\.weight=CUDA0',
                '--host', '127.0.0.1', '--port', str(PORT)] + extra
    env = dict(os.environ)
    if os.environ.get('STEER_RPC'):   # (round 274b) the metered line's rule: no weight sent, every byte counted
        env.update({'LLAMA_MT_RPC_NOSEND_WEIGHTS': '1', 'LLAMA_MT_RPC_COUNT': '1', 'LLAMA_MT_RPC_COUNT_FILE': out + '.count.txt'})
    ft0 = ft_wire_out() if os.environ.get('STEER_RPC') else -1
    if os.environ.get('STEER_RPC'): print('the friend\'s line before the load: wire_out %d' % ft0, flush=True)
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env)
    stop = [False]; loading = [True]
    def watch():   # the watchdog: under 3 GB free, the server is killed at once
        while not stop[0] and p.poll() is None:
            if avail_gb() < 3.0: print('WATCHDOG: %.1f GB free: the server killed' % avail_gb(), flush=True); p.kill(); return
            if loading[0] and ft0 >= 0:   # (round 274b) the link guard while loading
                f1 = ft_wire_out()
                if f1 >= 0 and f1 - ft0 > GUARD_MB * 1048576: print('LINK GUARD: %.1f MB to the friend during the load: the server killed' % ((f1 - ft0) / 1048576), flush=True); p.kill(); return
            time.sleep(1)
    threading.Thread(target=watch, daemon=True).start()
    t0 = time.time()
    while time.time() - t0 < 900:
        if p.poll() is not None: raise SystemExit('the server ended while loading (%s)' % out)
        try:
            if urllib.request.urlopen('http://127.0.0.1:%d/health' % PORT, timeout=2).status == 200: break
        except Exception: time.sleep(2)
    loading[0] = False
    if ft0 >= 0: f1 = ft_wire_out(); print('the friend\'s line during the load: %.2f MB' % ((f1 - ft0) / 1048576 if f1 >= 0 else -1), flush=True)
    print('server up in %.0f s (%s); free %.1f GB' % (time.time() - t0, ' '.join(extra) or 'plain', avail_gb()), flush=True)
    return p, stop

def collect(out):
    import numpy as np
    from memguard import drive_resets_since
    os.makedirs(out, exist_ok=True); t_round = time.time(); res = []
    p, stop = server(os.path.join(out, 'server-gen.txt'), [])
    try:
        for i, q in enumerate(QS):
            r = post('/completion', {'prompt': q, 'n_predict': 256, 'temperature': 0, 'top_k': 1, 'cache_prompt': False, 'return_tokens': True})
            pt = post('/tokenize', {'content': q, 'add_special': False, 'parse_special': True})['tokens']
            res.append({'q': i, 'prompt_tokens': pt, 'answer_tokens': r['tokens'], 'text': r['content']})
            print('answer %d: %d prompt tokens, %d answer tokens' % (i, len(pt), len(r['tokens'])), flush=True)
    finally: stop[0] = True; p.kill(); p.wait()
    time.sleep(3)
    p, stop = server(os.path.join(out, 'server-embd.txt'), ['--embeddings', '--pooling', 'none'])
    try:
        for r in res:
            toks = r['prompt_tokens'] + r['answer_tokens']
            e = post('/embedding', {'content': toks})
            emb = e[0]['embedding'] if isinstance(e, list) else e['embedding']
            a = np.array(emb, dtype=np.float32); np.save(os.path.join(out, 'embd-%d.npy' % r['q']), a)
            print('states %d: %s' % (r['q'], a.shape), flush=True)
    finally: stop[0] = True; p.kill(); p.wait()
    json.dump(res, open(os.path.join(out, 'answers.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    print('the SSD resets during the collection: %d' % drive_resets_since(t_round), flush=True)

def analyze(out):
    import numpy as np
    from gguf import GGUFReader
    from gguf.quants import dequantize
    rd = GGUFReader(MODEL); T = {t.name: t for t in rd.tensors}
    W = dequantize(T['output.weight'].data, T['output.weight'].tensor_type).astype(np.float32).reshape(-1, 2048)   # (vocab, d)
    gam = np.array(T['output_norm.weight'].data, dtype=np.float32).reshape(-1)
    V, d = W.shape; R = np.sqrt(d); print('output weights %s, norm %s' % (W.shape, gam.shape), flush=True)
    res = json.load(open(os.path.join(out, 'answers.json'), encoding='utf-8'))
    # the file's norm weight must be the one applied (a zero-centred norm would store weight - 1): the state divided by it
    # is then exactly RMS 1 at every position (r / rms(r)); else the measure is refused, not guessed
    E0 = np.load(os.path.join(out, 'embd-0.npy'))[:64]; rms = np.sqrt(np.mean((E0 / gam) ** 2, axis=1))
    print('the state / the norm weight: RMS %.4f to %.4f (1.0 expected)' % (rms.min(), rms.max()), flush=True)
    if abs(rms.min() - 1) > 0.02 or abs(rms.max() - 1) > 0.02:
        rms1 = np.sqrt(np.mean((E0 / (1 + gam)) ** 2, axis=1))
        if abs(rms1.min() - 1) <= 0.02 and abs(rms1.max() - 1) <= 0.02: gam = 1 + gam; print('the norm is zero-centred: 1 + weight used', flush=True)
        else: raise SystemExit('the norm weight does not explain the states: the measure is not made')
    any_eps, forced, match, n_pos = [], [], 0, 0
    for r in res:
        E = np.load(os.path.join(out, 'embd-%d.npy' % r['q'])); npt = len(r['prompt_tokens']); ans = r['answer_tokens']
        for j in range(len(ans)):
            n = E[npt - 1 + j]; nt = n / gam; nt = nt / np.sqrt(np.mean(nt * nt))   # the state on the norm's sphere (RMS 1)
            L = W @ (gam * nt); order = np.argsort(-L)[:11]; a = int(order[0]); n_pos += 1; match += a == ans[j]
            def logits_at(b, eps):   # the row moved by a relative eps orthogonally to it, toward b against a
                g = gam * (W[b] - W[a]); gp = g - (g @ nt) / (nt @ nt) * nt; u = gp / (np.linalg.norm(gp) + 1e-30)
                r2 = nt + eps * R * u; r2 = r2 / np.sqrt(np.mean(r2 * r2)); return W @ (gam * r2)
            eb = []
            for b in order[1:]:
                b = int(b); g = gam * (W[b] - W[a]); gp = g - (g @ nt) / (nt @ nt) * nt
                e0 = (L[a] - L[b]) / (R * np.linalg.norm(gp) + 1e-30)   # the tie, in the plane (exact for the pair)
                got = None
                for f in (1.001, 1.05, 1.2, 1.5, 2.0):
                    Lx = logits_at(b, e0 * f)
                    if int(np.argmax(Lx)) == b: got = e0 * f; break
                eb.append((e0, got))
            # any other word: the cheapest tie, checked that the top word changed
            e_any = None
            for e0, _ in sorted(eb, key=lambda x: x[0]):
                b = int(order[1 + [x[0] for x in eb].index(e0)])
                if int(np.argmax(logits_at(b, e0 * 1.001))) != a: e_any = e0 * 1.001; break
            any_eps.append(e_any if e_any is not None else 9.9); forced.append([g if g is not None else 9.9 for _, g in eb])
        print('answer %d done (%d positions)' % (r['q'], len(ans)), flush=True)
    any_eps = np.array(any_eps); forced = np.array(forced)
    out_j = {'positions': n_pos, 'top_word_is_the_answer': match / n_pos, 'eps': EPS,
             'changed_any': [float(np.mean(any_eps <= e)) for e in EPS],
             'forced_pairs_top10': [float(np.mean(forced <= e)) for e in EPS],
             'positions_all_top10_forced': [float(np.mean(np.all(forced <= e, axis=1))) for e in EPS],
             'median_eps_any': float(np.median(any_eps))}
    json.dump(out_j, open(os.path.join(out, 'steer.json'), 'w'), indent=1)
    print('positions %d; the top word is the answer\'s at %.1f%% (the states taken in one batch: a check of the setup)' % (n_pos, 100 * match / n_pos))
    print('median relative change to change the word: %.4f' % out_j['median_eps_any'])
    for k, e in enumerate(EPS):
        print('eps %.3f: the word changed at %5.1f%% of positions; a chosen top-10 word forced at %5.1f%% of (position, word) pairs; all 9 forced at %5.1f%% of positions'
              % (e, 100 * out_j['changed_any'][k], 100 * out_j['forced_pairs_top10'][k], 100 * out_j['positions_all_top10_forced'][k]))

if __name__ == '__main__':
    {'collect': collect, 'analyze': analyze}[sys.argv[1]](sys.argv[2])
