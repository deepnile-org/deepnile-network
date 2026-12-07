# The exposure measure (plan 06's round 06.12; privacy-spec 4's Z3; open item A-C3): how much of a user's words a member
# could read from the rows it receives, layer boundary by layer boundary, on the real 35B, with published methods and
# without any user's words (the project's own documents and the decoy generator's made-up turns).
#   python exposure_measure.py collect OUTDIR [--layers 1,2,4,8,12,16,24,32,36,39] [--mtblock EXE] [--limit N]
#   python exposure_measure.py analyze OUTDIR
#   python exposure_measure.py --selfcheck            (no model: the tap against a fake head, the ridge and the lens on
#                                                     made-up data; a build check of seconds)
# collect: for each boundary L, each text chunk is the prompt of `mt-block head <35B> L 1 <out> <port>` with the head on
# the processor (MT_BLOCK_HEAD_NGL=0: only layers 0..L-1 are read), MT_BLOCK_ID=0 (the tap has no key: a test switch),
# and at the port the row tap (row_tap.py) keeping the rows the member starting at L would receive. The token ids come
# from llama-tokenize on the head's exact prompt (its template: user, the text, the empty thinking block) - NOT the
# journal the plan named: the journal keeps the steps' words, not the prompt's ids (a deviation, named). A conversation
# the head drew as a hidden exam (its line "EXAM: ...") holds a made-up turn, not the chunk: it is void and not used.
# The memory: memguard's guard before each head (about 2 GB + L/40 of the 20.5 GB file), and a watchdog process that
# kills the head when the page file is written (over 2,000 pages a second three seconds in a row, or 20,000 once): that
# L is then "not measured" (the plan's failure case).
# analyze (numpy): (1) the input probe: a ridge regression from the row (2048) to the input token's embedding (the model's
# own token_embd, dequantized), trained on the training chunks; on the test chunks the token recovered is the nearest
# embedding by cosine: top-1 and top-5 shares, English, Arabic and the decoys apart; (2) the logit lens (nostalgebraist
# 2020): the output norm and the output matrix applied to the row: the share of positions whose top-1 is the next input
# token; (3) the tuned lens (Belrose et al. 2023), approximated: a ridge from the row at L to the row at the last
# boundary (39), then (2). All three are floors: trained decoders (Vec2Text, Morris et al. 2023) recover more.
# The rule it proposes (the founder confirms): k = the smallest L whose input top-1 is under 5% in both languages; j = the
# smallest count of last layers whose boundary's lens top-1 is under 5%. EX2's sanity check: the input top-1 at L = 1 above
# 90%, or the setup is wrong and nothing is concluded.
import argparse, glob, json, os, random, re, socket, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); LAB = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(LAB, 'tools', 'mt-block', 'suite')); sys.path.insert(0, os.path.join(LAB, 'src', 'llama.cpp', 'gguf-py'))
MODEL = os.path.join(LAB, 'models', 'Qwen3.6-35B-A3B-UD-Q4_K_XL-MTP.gguf')
MTBLOCK = os.path.join(LAB, 'llama.cpp-mt-r278b', 'mt-block-r06-9.exe')
TOKENIZE = os.path.join(LAB, 'llama.cpp-mt-r291', 'llama-tokenize.exe')
DECOY = os.path.join(LAB, 'tools', 'mt-block', 'out', 'decoy_gen-r06-8.exe'); SEED = os.path.join(HERE, 'decoy-seed.txt')
LAYERS = [1, 2, 4, 8, 12, 16, 24, 32, 36, 39]
PREFIX, SUFFIX = '<|im_start|>user\n', '<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n'
AR = re.compile('[؀-ۿ]')

# ---------------------------------------------------------------- the texts (the project's own words, never a user's)
def chunks_of(paras, cap):
    out, cur = [], ''
    for p in paras:
        p = p.strip()
        if not p: continue
        if len(cur) + len(p) + 2 > cap and cur: out.append(cur); cur = ''
        cur = (cur + '\n\n' + p) if cur else p[:cap]
    if cur: out.append(cur)
    return out
def build_texts(rng):
    en_files = sorted(glob.glob(os.path.join(LAB, 'docs', '*-spec.md')))
    en = []
    for f in en_files: en += chunks_of([p for p in open(f, encoding='utf-8').read().split('\n\n') if not AR.search(p)], 4000)
    ar = chunks_of([p for p in open(os.path.join(LAB, 'docs', 'tried-register.md'), encoding='utf-8').read().split('\n') if len(AR.findall(p)) > 20], 2500)
    rng.shuffle(en); rng.shuffle(ar)
    def take(src, budget, per):   # budget in estimated tokens
        got, n = [], 0
        while src and n < budget: c = src.pop(); got.append(c); n += len(c) / per
        return got
    T = []
    for lang, src, per in (('en', en, 4.0), ('ar', ar, 2.5)):
        for c in take(src, 10000, per): T.append({'lang': lang, 'split': 'train', 'text': c})
        for c in take(src, 2500, per): T.append({'lang': lang, 'split': 'test', 'text': c})
    if os.path.exists(DECOY) and os.path.exists(SEED):
        r = subprocess.run([DECOY, SEED, '200', '281'], capture_output=True, timeout=120)
        turns = [l.split(b'\t', 1) for l in r.stdout.split(b'\n') if b'\t' in l]
        # 200 turns joined ten to a chunk (a head start costs more than its rows)
        for i in range(0, len(turns), 10):
            T.append({'lang': 'decoy', 'split': 'test', 'text': '\n\n'.join(t[1].decode('utf-8', 'replace') for t in turns[i:i + 10])})
    for i, t in enumerate(T): t['id'] = 'c%03d-%s-%s' % (i, t['lang'], t['split'])
    return T

def tokenize(text, tmp):
    open(tmp, 'w', encoding='utf-8', newline='').write(PREFIX + text + SUFFIX)
    r = subprocess.run([TOKENIZE, '-m', MODEL, '-f', tmp, '--ids', '--log-disable'], capture_output=True, text=True, timeout=300)
    m = re.findall(r'\[([0-9, ]+)\]', r.stdout)
    if not m: raise RuntimeError('llama-tokenize gave no ids: %s' % (r.stderr or r.stdout)[-300:])
    return [int(x) for x in m[-1].split(',') if x.strip()]

# ---------------------------------------------------------------- collect
WATCHDOG = r'''param([int]$Pid0, [string]$Out)
$pc = New-Object System.Diagnostics.PerformanceCounter('Memory', 'Pages Output/sec'); $null = $pc.NextValue(); $hot = 0
while ($true) {
  Start-Sleep 1
  if (-not (Get-Process -Id $Pid0 -ErrorAction SilentlyContinue)) { break }
  $po = $pc.NextValue(); if ($po -gt 2000) { $hot++ } else { $hot = 0 }
  if ($hot -ge 3 -or $po -gt 20000) { Stop-Process -Id $Pid0 -Force -ErrorAction SilentlyContinue; Set-Content $Out ("KILLED: the page file written {0:N0} pages a second" -f $po); break }
}
'''
def free_port(rng):
    for _ in range(200):
        p = rng.randrange(43000, 44000); s = socket.socket()
        try: s.bind(('127.0.0.1', p)); s.close(); return p
        except OSError: s.close()
    raise RuntimeError('no free port in 43000-43999')
def rows_for(prefix, n_tok, width):   # the rows of positions 0..n_tok-1 from the session that holds them all (a later STEP at a position wins: rollbacks)
    import numpy as np
    best = None
    for idx in sorted(glob.glob(prefix + '-s*.idx')):
        k = idx[:-4]; raw = open(k + '.rows', 'rb').read(); A = np.frombuffer(raw, dtype=np.float32).reshape(-1, width) if raw else np.zeros((0, width), np.float32)
        pos = {}; at = 0
        for line in open(idx):
            p0, n = (int(x) for x in line.split())
            for j in range(n): pos[p0 + j] = at + j
            at += n
        if all(p in pos for p in range(n_tok)): best = A[[pos[p] for p in range(n_tok)]]; break
    return best
def collect(out, layers, mtblock, limit):
    import numpy as np
    from memguard import guard, MemoryGuard
    from row_tap import RowTap
    os.makedirs(out, exist_ok=True); rng = random.Random(612)
    cj = os.path.join(out, 'chunks.json')
    if os.path.exists(cj): T = json.load(open(cj, encoding='utf-8'))
    else:
        T = build_texts(rng)
        for t in T: t['tokens'] = tokenize(t['text'], os.path.join(out, 'tok.tmp'))
        json.dump(T, open(cj, 'w', encoding='utf-8'), ensure_ascii=False)
    if limit: T = T[:limit]
    print('%d chunks: %s tokens' % (len(T), sum(len(t['tokens']) for t in T)), flush=True)
    open(os.path.join(out, 'watchdog.ps1'), 'w').write(WATCHDOG)
    log = open(os.path.join(out, 'collect.jsonl'), 'a')
    for L in layers:
        d = os.path.join(out, 'L%02d' % L); os.makedirs(d, exist_ok=True)
        try: guard(2.0 + 20.5 * L / 40, 'the head with layers 0..%d on the processor' % (L - 1))
        except MemoryGuard as x: log.write(json.dumps({'L': L, 'not_measured': str(x)}) + '\n'); log.flush(); print('L %d: not measured (%s)' % (L, x), flush=True); continue
        for t in T:
            npy = os.path.join(d, t['id'] + '.npy')
            if os.path.exists(npy): continue
            port = free_port(rng); prefix = os.path.join(d, t['id']); tap = RowTap(port, prefix).start()
            pf = prefix + '.prompt.txt'; open(pf, 'w', encoding='utf-8', newline='').write(t['text'])
            env = dict(os.environ); env.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_ID': '0', 'MT_BLOCK_HEAD_NGL': '0'})
            for k in ('MT_BLOCK_JOURNAL', 'MT_BLOCK_RESUME', 'MT_BLOCK_PREFIX_FILE'): env.pop(k, None)
            hl = open(prefix + '.head.txt', 'w'); t0 = time.time()
            p = subprocess.Popen([mtblock, 'head', MODEL, str(L), '1', prefix + '.out.txt', str(port)], stdout=hl, stderr=subprocess.STDOUT, env=env, cwd=os.path.dirname(mtblock))
            wd = subprocess.Popen(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', os.path.join(out, 'watchdog.ps1'), str(p.pid), prefix + '.watchdog.txt'])
            try: p.wait(1800)
            except subprocess.TimeoutExpired: p.kill(); p.wait(30)
            tap.stop(); hl.close()
            try: wd.wait(10)
            except subprocess.TimeoutExpired: wd.kill()
            head = open(prefix + '.head.txt', encoding='utf-8', errors='replace').read()
            rec = {'L': L, 'id': t['id'], 'tokens': len(t['tokens']), 'exit': p.returncode, 's': round(time.time() - t0, 1), 'tap_errors': tap.errors}
            if os.path.exists(prefix + '.watchdog.txt'): rec['killed'] = open(prefix + '.watchdog.txt').read().strip()
            if 'EXAM: this conversation is a hidden exam' in head: rec['void'] = 'a hidden exam (a made-up turn, not the chunk)'
            else:
                width = 2048; R = rows_for(prefix, len(t['tokens']), width)
                if R is None: rec['void'] = 'the rows do not cover the prompt (%d sessions)' % tap.n_sessions
                elif not np.isfinite(R).all(): rec['void'] = 'rows not finite'
                else: np.save(npy, R.astype(np.float32)); rec['ok'] = True
            for f in glob.glob(prefix + '-s*.rows') + glob.glob(prefix + '-s*.idx'): os.replace(f, f + '.done')   # (kept, renamed: a rerun starts clean)
            log.write(json.dumps(rec) + '\n'); log.flush()
            print('L %2d %s: %s' % (L, t['id'], 'ok' if rec.get('ok') else rec.get('void') or rec.get('killed') or 'exit %s' % p.returncode), flush=True)
            if rec.get('killed'): print('L %d: stopped by the watchdog: not measured further' % L, flush=True); break

# ---------------------------------------------------------------- analyze
def ridge(X, Y, lam_rel=1e-2):
    import numpy as np
    G = X.T @ X; lam = lam_rel * np.trace(G) / G.shape[0]
    for _ in range(4):
        try: return np.linalg.solve(G + lam * np.eye(G.shape[0], dtype=G.dtype), X.T @ Y), lam
        except np.linalg.LinAlgError: lam *= 10   # the plan's failure case: a larger ridge, said in the report
    raise RuntimeError('the ridge does not solve')
def nearest_hits(P, En, truth, k=5, step=256):
    import numpy as np
    h1 = h5 = 0
    for i in range(0, len(P), step):
        S = (P[i:i + step] / (np.linalg.norm(P[i:i + step], axis=1, keepdims=True) + 1e-12)) @ En.T
        top = np.argpartition(-S, k, axis=1)[:, :k]; best = top[np.arange(len(top)), np.argmax(S[np.arange(len(top))[:, None], top], axis=1)]
        tr = truth[i:i + step]; h1 += int((best == tr).sum()); h5 += int((top == tr[:, None]).any(axis=1).sum())
    return h1, h5
def lens_hits(H, W, gam, nxt, step=256):
    import numpy as np
    h = 0
    for i in range(0, len(H), step):
        x = H[i:i + step]; x = x / np.sqrt(np.mean(x * x, axis=1, keepdims=True) + 1e-6) * gam
        h += int((np.argmax(x @ W.T, axis=1) == nxt[i:i + step]).sum())
    return h
def analyze(out):
    import numpy as np
    from gguf import GGUFReader
    from gguf.quants import dequantize
    from memguard import guard
    guard(10, 'the analysis (the embedding and output matrices, ~6 GB)')
    rd = GGUFReader(MODEL); Tn = {t.name: t for t in rd.tensors}
    E = dequantize(Tn['token_embd.weight'].data, Tn['token_embd.weight'].tensor_type).astype(np.float32).reshape(-1, 2048)
    W = dequantize(Tn['output.weight'].data, Tn['output.weight'].tensor_type).astype(np.float32).reshape(-1, 2048)
    gam = np.array(Tn['output_norm.weight'].data, dtype=np.float32).reshape(-1)
    En = E / (np.linalg.norm(E, axis=1, keepdims=True) + 1e-12)
    T = json.load(open(os.path.join(out, 'chunks.json'), encoding='utf-8')); byid = {t['id']: t for t in T}
    def load(L, split, lang=None, only=None):   # only: the chunk ids to take (the tuned lens needs the same chunks at two boundaries)
        X, tok, nxt, ids_used = [], [], [], []
        for t in T:
            if t['split'] != split or (lang and t['lang'] != lang) or (only is not None and t['id'] not in only): continue
            f = os.path.join(out, 'L%02d' % L, t['id'] + '.npy')
            if not os.path.exists(f): continue
            R = np.load(f); ids = np.array(t['tokens'][:len(R)]); X.append(R); tok.append(ids); nxt.append(np.append(ids[1:], -1)); ids_used.append(t['id'])
        if not X: return None, None, None, []
        return np.concatenate(X), np.concatenate(tok), np.concatenate(nxt), ids_used
    def have(L, split): return set(t['id'] for t in T if t['split'] == split and os.path.exists(os.path.join(out, 'L%02d' % L, t['id'] + '.npy')))
    table = []
    for L in LAYERS:
        Xtr, ttr, _, _ = load(L, 'train')
        if Xtr is None: table.append({'L': L, 'not_measured': True}); continue
        Wr, lam = ridge(Xtr.astype(np.float64), E[ttr].astype(np.float64)); Wr = Wr.astype(np.float32)
        tuned = None; both = have(L, 'train') & have(39, 'train')
        if L != 39 and both:   # the tuned lens: the row at L mapped to the row at the last boundary, on the chunks both hold
            Xa, _, _, _ = load(L, 'train', only=both); Xb, _, _, _ = load(39, 'train', only=both)
            if Xa is not None and Xb is not None and Xa.shape == Xb.shape: tuned, _ = ridge(Xa.astype(np.float64), Xb.astype(np.float64)); tuned = tuned.astype(np.float32)
        row = {'L': L, 'ridge_lambda': float(lam)}
        for lang in ('en', 'ar', 'decoy'):
            Xt, tt, nt, _ = load(L, 'test', lang)
            if Xt is None: continue
            h1, h5 = nearest_hits(Xt @ Wr, En, tt); keep = nt >= 0
            row['%s_positions' % lang] = int(len(tt)); row['%s_input_top1' % lang] = h1 / len(tt); row['%s_input_top5' % lang] = h5 / len(tt)
            row['%s_lens_top1' % lang] = lens_hits(Xt[keep], W, gam, nt[keep]) / max(1, int(keep.sum()))
            if tuned is not None: row['%s_tuned_top1' % lang] = lens_hits((Xt @ tuned)[keep], W, gam, nt[keep]) / max(1, int(keep.sum()))
        table.append(row); print(json.dumps(row), flush=True)
    ok = [r for r in table if not r.get('not_measured')]
    k = next((r['L'] for r in ok if r.get('en_input_top1', 1) < 0.05 and r.get('ar_input_top1', 1) < 0.05), None)
    lens_ok = [r['L'] for r in ok if r.get('en_lens_top1', 1) < 0.05 and r.get('ar_lens_top1', 1) < 0.05]
    j = (40 - max(lens_ok)) if lens_ok else None
    ex2 = next((r.get('en_input_top1', 0) > 0.9 and r.get('ar_input_top1', 0) > 0.9 for r in ok if r['L'] == 1), None)
    res = {'table': table, 'proposed_first_layers_kept': k, 'proposed_last_layers_kept': j, 'EX2_L1_above_90': ex2,
           'note': 'floors (ridge probe, logit lens, an approximated tuned lens); trained decoders recover more; the founder confirms the rule'}
    json.dump(res, open(os.path.join(out, 'analysis.json'), 'w'), indent=1)
    print('EX2 (L=1 input top-1 above 90%%): %s; proposed: the head keeps the first %s layers and the last %s' % (ex2, k, j))

# ---------------------------------------------------------------- the build check (no model)
def selfcheck():
    import numpy as np
    from row_tap import RowTap, hdr, recv_n, T_HELLO, T_HELLO_OK, T_STEP, T_ANSWER, T_BYE
    import tempfile
    d = tempfile.mkdtemp(prefix='exposure-'); port = free_port(random.Random(1)); prefix = os.path.join(d, 'x'); tap = RowTap(port, prefix).start()
    w = 8; c = socket.create_connection(('127.0.0.1', port), timeout=5)
    js = json.dumps({'v': 2, 'model': 'ab' * 16, 'split': 4, 'last': 40, 'n_embd': w, 'inst': 'selfcheck', 'intent': 'join', 'conv': '0' * 16}).encode()
    c.sendall(hdr(T_HELLO, 1, 0, 0, len(js)) + js); h = recv_n(c, 24); ok_js = json.loads(recv_n(c, struct.unpack('<I', h[20:24])[0]))
    rows = np.arange(3 * w, dtype=np.float32).reshape(3, w)
    c.sendall(hdr(T_STEP, 2, 0, 3, rows.nbytes) + rows.tobytes()); a = recv_n(c, 24); _, t, mid, p0, n, nb = struct.unpack('<HHIiII', a[4:]); body = recv_n(c, nb)
    c.sendall(hdr(T_BYE, 3, 0, 0, 0)); c.close(); time.sleep(0.3); tap.stop()
    got = rows_for(prefix, 3, w)
    ok1 = ok_js['split'] == 4 and ok_js['last'] == 40 and t == T_ANSWER and mid == 2 and nb == 8 + rows.nbytes and got is not None and np.array_equal(got, rows)
    rng = np.random.default_rng(0); E = rng.standard_normal((500, 16)).astype(np.float32); tok = rng.integers(0, 500, 2000)
    M = rng.standard_normal((16, 16)).astype(np.float32); X = E[tok] @ M + 0.01 * rng.standard_normal((2000, 16)).astype(np.float32)
    Wr, _ = ridge(X[:1500].astype(np.float64), E[tok[:1500]].astype(np.float64), 1e-6)
    En = E / np.linalg.norm(E, axis=1, keepdims=True); h1, h5 = nearest_hits(X[1500:] @ Wr.astype(np.float32), En, tok[1500:])
    ok2 = h1 / 500 > 0.95 and h5 >= h1
    print('exposure_measure selfcheck: the tap %s; the probe on made-up data top-1 %.3f top-5 %.3f %s' % ('ok' if ok1 else 'FAILED', h1 / 500, h5 / 500, 'ok' if ok2 else 'FAILED'))
    return 0 if ok1 and ok2 else 1

if __name__ == '__main__':
    if '--selfcheck' in sys.argv: sys.exit(selfcheck())
    ap = argparse.ArgumentParser(); ap.add_argument('cmd', choices=['collect', 'analyze']); ap.add_argument('out')
    ap.add_argument('--layers', default=','.join(map(str, LAYERS))); ap.add_argument('--mtblock', default=MTBLOCK); ap.add_argument('--limit', type=int, default=0)
    A = ap.parse_args()
    if A.cmd == 'collect': collect(A.out, [int(x) for x in A.layers.split(',')], A.mtblock, A.limit)
    else: analyze(A.out)
