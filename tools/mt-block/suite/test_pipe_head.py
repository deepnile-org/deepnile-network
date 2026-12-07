# M251a: the pipeline's head (docs\write-correct-spec.md 10.6, draft 3; PL1-PL7, PL-T1..T6) on the 35B: the head on
# this PC (layers 0-24, its card), members of layers 25-39 on this PC's CPU (the block suite's), the writer the 0.8B
# (the same word list). Every run's out file keeps its words (MT_BLOCK_TOKENS) and, for the references, the top two's
# gap at every word (MT_BLOCK_GAPS): a difference from the plain run is allowed only at a near tie (I1), and the
# chain's own batched guesser (MTP, today's) is run as the measure of what a batch of rows already changes.
# Plan 07.1 (M252; write-correct-spec 5, "How the line is checked"; decision 100): NEAR is 0.10, and w1, w2, flip and
# d1member are judged word by word by a forced plain run (MT_BLOCK_FORCE = the run's out file, GAPS 1: the plain choice and
# the second at every position of P): a changed word is allowed only under 0.10 and only as the second choice; each one
# logged; PL-I8 (the forced run's top1 is the plain run's words before P's first changed word). Needs mt-block v2.51 on.
# Round 398 (G.29 (w); decision 199, write-correct-spec 5): a changed word is allowed when its own distance below the plain run's top
# (the forced run's FORCED line, its fifth field) is under 0.10, whatever its rank; the judge is run_suite.py's own pj_judge (read
# from its source, so the two suites judge alike), PL-I9's disagreements of the forced run's own lines a failure. A head before
# v2.139 says no distance: its second word is judged by the gap, another rank not allowed (pj_judge's rule).
# Round 952: FB1 by MT_BLOCK_MTP_FLIP=every (--only fb or fb1; mt-block v2.231).
# Round 951: FB4 (--only fb or fb4), PL-F2's own test by MT_BLOCK_TEST_FALLBACK (mt-block v2.230; write-correct-spec 10.13).
#   python test_pipe_head.py [--exe ...] [--old ...] [--only name,name] [--out DIR]
#   python test_pipe_head.py --judge-check [--out DIR]     the judge on made lines: no model, no process
import argparse, os, re, subprocess, sys, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt\mt-block-r251.exe'))
ap.add_argument('--old', default=os.path.join(TREE, r'llama.cpp-mt\mt-block-r250.exe'), help='the binary before the head changed (PL7)')
ap.add_argument('--only', default='')
ap.add_argument('--words', type=int, default=128)
ap.add_argument('--out', default='', help='its folder (round 398; default: pipe-head-HHMMSS beside this file)')
ap.add_argument('--judge-check', action='store_true', help='round 398: the judge on made lines (no model, no process), then exit')
ap.add_argument('--model', default=os.path.join(TREE, r'models\Qwen3.6-35B-A3B-UD-Q4_K_XL-MTP.gguf'), help='round 679 (G.42 (f)): the head\'s model (the 35B needs about 26 GB free)')
ap.add_argument('--part', default='', help='round 679: the members\' file (default: the 35B\'s part25-40 with the 35B, else --model)')
ap.add_argument('--writer', default=os.path.join(TREE, r'models\Qwen3.5-0.8B-Q8_0.gguf'))
A = ap.parse_args()
MODEL = A.model; PART = A.part or (os.path.join(TREE, r'models\Qwen3.6-35B-A3B-part25-40.gguf') if os.path.basename(A.model) == 'Qwen3.6-35B-A3B-UD-Q4_K_XL-MTP.gguf' else A.model)   # round 679
WRITER = A.writer
OUT = A.out or os.path.join(os.path.join(TREE, r'results\r670-r699'), 'pipe-head-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # round 679: no test output inside tools\
ONLY = set(x for x in A.only.split(',') if x); RES = []; procs = []; NEAR = 0.10   # plan 07.1: decision 100's line (M251a had 0.05); round 398: vs_ref's measure only
def load_pj_judge():   # round 398 (G.29 (w); decision 199): run_suite.py's own pj_judge and its figures PJ_NEAR, PJ_DIGIT, read from its source by its AST (importing it would run its cases)
    import ast
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'run_suite.py'), encoding='utf-8').read()
    keep = [n for n in ast.parse(src).body if (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ('PJ_NEAR', 'PJ_DIGIT') for t in n.targets))
            or (isinstance(n, ast.FunctionDef) and n.name == 'pj_judge')]
    assert len(keep) == 3, 'run_suite.py has not one pj_judge, one PJ_NEAR and one PJ_DIGIT (%d found)' % len(keep)
    ns = {}; exec(compile(ast.Module(body=keep, type_ignores=[]), 'run_suite.py (its pj_judge)', 'exec'), ns)
    return ns['pj_judge'], ns['PJ_NEAR']
PJ_JUDGE, PJ_NEAR = load_pj_judge()
def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True); open(os.path.join(OUT, 'test.log'), 'a', encoding='utf-8').write(line + '\n')
def check(name, ok, detail=''): RES.append((name, ok)); log('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail))
def want(n): return not ONLY or n in ONLY
def nowipe_env(exe):   # round 947b (decision 131, zero-backends-design 10c; run_suite.py's own rule): a member of a binary outside the 278c folders
    return {} if 'r278c' in os.path.basename(os.path.dirname(os.path.abspath(exe))) else {'MT_BLOCK_TEST_NOWIPE_OK': '1'}   # serves only with the test switch
class Member:
    def __init__(self, port, tag, env=None):
        self.port = port; e = dict(os.environ); e.update({'LLAMA_MT_PART_LAYERS': '25:40', 'LLAMA_MT_PART': '4:25', 'MT_BLOCK_INFLIGHT': '2', 'MT_BLOCK_RS': '5'}); e.update(nowipe_env(A.exe)); e.update(env or {})
        self.out = os.path.join(OUT, tag + '.txt')
        self.p = subprocess.Popen([A.exe, 'member', PART, '25', str(port)], stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e); procs.append(self.p)
        t0 = time.time()
        while time.time() - t0 < 300 and self.p.poll() is None and 'MEMBER ready' not in open(self.out).read(): time.sleep(0.5)
        self.ready = 'MEMBER ready' in open(self.out).read()
    def kill(self):
        try: self.p.kill()
        except Exception: pass
def head(tag, ports, env=None, exe=None, faults=None, n=None):
    e = dict(os.environ); e.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_TOKENS': '1', 'MT_BLOCK_RS': '5'}); e.update(env or {})
    o = os.path.join(OUT, tag + '.txt')
    args = [exe or A.exe, 'head', MODEL, '25', str(n or A.words), o, ','.join(str(p) for p in ports)] + ([faults] if faults else [])
    t = time.time(); p = subprocess.run(args, stdout=open(o + '.stdout', 'w'), stderr=open(o + '.err', 'w'), env=e, timeout=1800)
    r = parse(o); r['rc'] = p.returncode; r['secs'] = time.time() - t; r['out'] = o; return r
def parse(o):
    r = {'tok': [], 'text': None, 'steps': [], 'events': [], 'gap': {}, 'g2': {}, 'forced': [], 'fd': {}, 'pipe': '', 'writer': '', 'words': None, 'parts': [], 'mtpsrc': ''}   # round 398: fd, the FORCED lines by position (pj_fdist's form)
    if not os.path.exists(o): return r
    s = open(o, encoding='utf-8', errors='replace').read(); i = s.find('\nTEXT '); r['text'] = s[i + 6:] if i >= 0 else None
    for ln in s[:i if i >= 0 else len(s)].splitlines():
        if ln.startswith('TOKENS'): r['tok'] = ln.split()[1:]
        elif ln.startswith('STEPTIME '):
            d = dict(x.split('=') for x in ln.split()[3:] if '=' in x); d['k'] = int(ln.split()[1]); r['steps'].append(d)
        elif ln.startswith('GAP '):
            f = ln.split(); r['gap'][int(f[2])] = float(f[3])
            if len(f) >= 6: r['g2'][int(f[2])] = (float(f[3]), int(f[4]), int(f[5]))   # plan 07.1: the plain choice and the second
        elif ln.startswith('FORCED '):
            f = ln.split(); r['forced'].append((int(f[2]), int(f[3]), int(f[4])))
            try: r['fd'][int(f[2])] = (int(f[3]), int(f[4]), float(f[5]) if len(f) >= 6 else None)   # round 398 (decision 199): the word's own distance below top1 (none from a head before v2.139); the last line a position
            except ValueError: r['fd'].pop(int(f[2]), None)   # a line that does not read is no line: pj_judge says "no FORCED line"
        elif ln.startswith('PIPE D'): r['pipe'] = ln
        elif ln.startswith('WRITER '): r['writer'] = ln
        elif ln.startswith('MTPSRC '): r['mtpsrc'] = ln   # plan 07.5
        elif ln.startswith('PARTS '):   # plan 07.5: PARTS <step> <host>:<port> rows=<n> comp=<ms> queue=<q> wait=<ms>
            f = ln.split(); kv = dict(x.split('=') for x in f[3:] if '=' in x); r['parts'].append((int(f[1]), f[2], int(kv.get('rows', -1)), float(kv.get('comp', -1)), int(kv.get('queue', -1)), float(kv.get('wait', -1))))
        elif ln.startswith('WORDS '): r['words'] = int(ln.split()[1])
        elif ln.startswith(('step ', 'CANCELLED', 'PIPE:', 'END', 'CHECKED', 'KILL', 'RELEASE', 'PROMOTE', 'FALLBACK')): r['events'].append(ln)   # plan 07.10 B: FALLBACK
    return r
def first_diff(a, b): return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), None if len(a) == len(b) else min(len(a), len(b)))
def vs_ref(r, ref):   # (allowed, text): equal, or the first difference at a near tie of the plain run (I1)
    d = first_diff(r['tok'], ref['tok'])
    if d is None and r['tok']: return True, 'equal'
    if not r['tok']: return False, 'no words'
    g = ref['gap'].get(d)
    return (g is not None and g < NEAR), 'first difference at word %d (the plain run\'s top two %s apart)' % (d, '%.4f' % g if g is not None else '?')
def forced(r, tag):   # plan 07.1: the plain chain (m1) forced to take r's words, its GAP lines at every position
    return head(tag, [m1.port], {'MT_BLOCK_GAPS': '1', 'MT_BLOCK_FORCE': r['out']}, n=max(A.words, len(r['tok'])))   # (a writer's last step may pass n words: the forced run stops after P's last itself)
def judge(r, fr, against=None):   # plan 07.1 (write-correct-spec 5): (ok, text): every word of P against the forced run there; PL-I8 (against: the plain run of another prompt; plan 07.10 B's FB3). Round 398 (decision 199): by run_suite.py's pj_judge
    P = [int(x) for x in r['tok']]
    if r['rc'] != 0 or not P: return False, 'the run failed or wrote no words (rc %s)' % r['rc']
    if fr['rc'] != 0: return False, 'the forced run failed (rc %s)' % fr['rc']
    if [int(x) for x in fr['tok']] != P[:len(fr['tok'])]: return False, 'the forced run\'s words are not P\'s (a bug)'
    if len(fr['tok']) < len(P): return False, 'P ends early (the forced run took %d of its %d words: an end word inside P)' % (len(fr['tok']), len(P))
    miss = [i for i in range(len(P)) if i not in fr['g2']]
    if miss: return False, 'no GAP line with its top two at word %d (an older binary?)' % miss[0]
    ch, faults = PJ_JUDGE(P, fr['g2'], fr.get('fd', {}))   # round 398: (i, P[i], its distance or None, top1, top2, the gap, allowed, note) a changed word; the forced run's own disagreements (PL-I9)
    for c in ch: log('     changed word %d: P took %d, %s below the plain run\'s top %d%s; the plain run\'s top two %.4f apart (top1 %d, top2 %d): %s' % (
        c[0], c[1], '%.4f' % c[2] if c[2] is not None else 'no distance', c[3], c[7], c[5], c[3], c[4], 'allowed (under %.2f below the top, any rank: decision 199)' % PJ_NEAR if c[6] else 'NOT ALLOWED'))
    for f_ in faults: log('     the forced run\'s own lines disagree (PL-I9): %s' % f_)
    first = ch[0][0] if ch else len(P); ref = [int(x) for x in (against or REF)['tok']]
    i8 = all(fr['g2'][i][1] == ref[i] for i in range(min(first, len(ref))))   # PL-I8
    bad = [c for c in ch if not c[6]]
    return (not bad and not faults and i8), '%d changed words, %d not allowed; the forced run\'s lines %s; PL-I8 %s' % (len(ch), len(bad), 'agree' if not faults else 'DISAGREE %d times (PL-I9)' % len(faults), 'ok' if i8 else 'FAILS')
if A.judge_check:   # round 398 (G.29 (w)): the judge on made lines (no model, no process): each case's verdict as decision 199 and pj_judge say
    def run_of(tok): return {'rc': 0, 'tok': [str(x) for x in tok]}
    def fr_of(tok, g2, fd): return {'rc': 0, 'tok': [str(x) for x in tok], 'g2': g2, 'fd': fd}
    G3 = {0: (0.5, 5, 7), 1: (0.0403, 9, 4), 2: (0.9, 6, 1)}
    REF = run_of([5, 9, 6])
    cases = [
        ('no changed word', run_of([5, 9, 6]), fr_of([5, 9, 6], G3, {}), None, True),
        ('a third word 0.0431 below the top: allowed (refused before decision 199)', run_of([5, 8, 6]), fr_of([5, 8, 6], G3, {1: (9, 8, 0.0431)}), None, True),
        ('the second word: its distance the gap', run_of([5, 4, 6]), fr_of([5, 4, 6], G3, {1: (9, 4, 0.0403)}), None, True),
        ('a far second 0.12: not allowed', run_of([5, 4, 6]), fr_of([5, 4, 6], {**G3, 1: (0.12, 9, 4)}, {1: (9, 4, 0.12)}), None, False),
        ('the line itself: 0.1000 not allowed', run_of([5, 8, 6]), fr_of([5, 8, 6], {**G3, 1: (0.05, 9, 4)}, {1: (9, 8, 0.1000)}), None, False),
        ('the line itself: 0.0999 allowed', run_of([5, 8, 6]), fr_of([5, 8, 6], {**G3, 1: (0.05, 9, 4)}, {1: (9, 8, 0.0999)}), None, True),
        ('a head before v2.139: the second word by its gap', run_of([5, 4, 6]), fr_of([5, 4, 6], G3, {1: (9, 4, None)}), None, True),
        ('a head before v2.139: another rank not allowed', run_of([5, 8, 6]), fr_of([5, 8, 6], G3, {1: (9, 8, None)}), None, False),
        ('no FORCED line for a changed word (PL-I9)', run_of([5, 8, 6]), fr_of([5, 8, 6], G3, {}), None, False),
        ('a FORCED line naming another word (PL-I9)', run_of([5, 8, 6]), fr_of([5, 8, 6], G3, {1: (9, 3, 0.02)}), None, False),
        ('PL-I8: the forced run\'s top1 before the first change is not the plain run\'s', run_of([5, 8, 6]), fr_of([5, 8, 6], G3, {1: (9, 8, 0.0431)}), run_of([7, 9, 6]), False),
        ('the forced run not P\'s words', run_of([5, 8, 6]), fr_of([5, 9, 6], G3, {}), None, False),
    ]
    bad_ = []
    for name, r_, fr_, against_, want_ in cases:
        got, why = judge(r_, fr_, against_)
        log('%s  judge-check: %s: %s (%s)' % ('PASS' if got == want_ else 'FAIL', name, 'allowed' if got else 'not allowed', why))
        if got != want_: bad_.append(name)
    fo = os.path.join(OUT, 'judge-forced.txt')   # the FORCED lines read from a file as a forced run writes them (the last line a position; a line that does not read is no line)
    open(fo, 'w', encoding='utf-8', newline='').write('HEAD x\nGAP 3 2 0.0403 836 1141\nFORCED 3 2 836 279 0.0431\nFORCED 4 3 10 11\nFORCED 5 4 7 8 x\nFORCED 9 2 836 279 0.0612\nTOKENS 5 9 279\nTEXT FORCED 9 9 1 2 0.5\n')
    rd = parse(fo)['fd'] == {2: (836, 279, 0.0612), 3: (10, 11, None)}
    log('%s  judge-check: the FORCED lines read (the fifth field; a head before v2.139\'s line; a line that does not read; nothing after TEXT)' % ('PASS' if rd else 'FAIL'))
    if not rd: bad_.append('the FORCED lines read')
    log('judge-check: %d of %d as decision 199 says (the judge: run_suite.py\'s pj_judge, PJ_NEAR %.2f)%s' % (len(cases) + 1 - len(bad_), len(cases) + 1, PJ_NEAR, ('; FAILED: %s' % bad_) if bad_ else ''))
    sys.exit(0 if not bad_ else 1)
def pf(r, key):
    m = re.search(r'\b' + key + r' (\d+)', r['pipe']); return int(m.group(1)) if m else -1
P = [52800]
def port(): P[0] += 1; return P[0]
try:
    m1 = Member(port(), 'm1'); log('member m1 ready: %s' % m1.ready)
    REF = head('ref', [m1.port], {'MT_BLOCK_GAPS': '1'}); REF2 = head('ref2', [m1.port])
    check('0 the plain chain is deterministic (two plain runs, the same words)', REF['rc'] == 0 and REF['tok'] and REF['tok'] == REF2['tok'], '(%d words)' % len(REF['tok']))
    if want('pl7'):
        old = head('pl7-old', [m1.port], exe=A.old)
        check('PL7 without the writer r251 is r250 (the same text)', old['rc'] == 0 and old['text'] == REF['text'], '(%s)' % ('same' if old['text'] == REF['text'] else 'DIFFERS'))
    if want('mtp'):
        mt = head('mtp3', [m1.port], {'MT_BLOCK_MTP': '3'}); ok, why = vs_ref(mt, REF)
        log('     the measure: the chain\'s MTP (3 guesses, batched rows) against the plain run: %s; %s' % (why, ' '.join(l for l in [str(mt['words'])])))
    if want('w1'):
        w1 = head('w1', [m1.port], {'MT_BLOCK_WRITER': WRITER}); ok, why = judge(w1, forced(w1, 'w1-forced'))
        check('PL-T1/I1 the writer, D = 1: every changed word under 0.10 below the plain run\'s top, any rank (decision 199) (07.1)', w1['rc'] == 0 and ok, '(%s; %s; %s)' % (why, w1['pipe'], w1['writer']))
    if want('w2'):
        w2 = head('w2', [m1.port], {'MT_BLOCK_WRITER': WRITER, 'MT_BLOCK_PIPE': '2'}); ok, why = judge(w2, forced(w2, 'w2-forced'))
        two = sum(1 for s in w2['steps'] if s.get('inflight') == '2'); pl1 = all(int(s.get('inflight', '1')) <= 2 for s in w2['steps'])
        # PL3: after a step with a mismatch (kept < rows - 1 - c) the next resolved step starts at that step's pos0 + c
        st = w2['steps']; bad = [s['k'] for s, nx in zip(st, st[1:]) if int(s['kept']) < int(s['rows']) - 1 - int(s['c']) and int(nx['pos0']) != int(s['pos0']) + int(s['c'])]
        check('PL2 the writer, D = 2: every changed word under 0.10 below the plain run\'s top, any rank (decision 199) (07.1)', w2['rc'] == 0 and ok, '(%s; %s)' % (why, w2['pipe']))
        check('PL1 never more than 2 steps in flight; 2 in flight on a third of the steps or more', w2['rc'] == 0 and len(st) > 0 and pl1 and two * 3 >= len(st), '(%d of %d steps resolved with 2 in flight)' % (two, len(st)))
        check('PL3 after a mismatch the next step starts at the copy (pos0 + c)', w2['rc'] == 0 and len(st) > 0 and not bad, '(%s)' % (('steps %s' % bad[:5]) if bad else '%d resends' % pf(w2, 'resends')))
    if want('flip'):
        wf = head('w2-flip', [m1.port], {'MT_BLOCK_WRITER': WRITER, 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_WRITER_FLIP': '10,30,50,51,70'}); ok, why = judge(wf, forced(wf, 'w2-flip-forced'))
        fl = re.search(r'flipped (\d+)', wf['writer']); nfl = int(fl.group(1)) if fl else -1
        check('PL-T2 forced mismatches (5 flipped words): resends; every changed word under 0.10 below the plain run\'s top, any rank (decision 199) (07.1)', wf['rc'] == 0 and ok and pf(wf, 'resends') >= 1 and nfl >= 1, '(%s; flipped %d; %s)' % (why, nfl, wf['pipe']))
    if want('d1member'):
        m0 = Member(port(), 'm-inflight1', {'MT_BLOCK_INFLIGHT': '1'})
        wd = head('w2-inflight1', [m0.port], {'MT_BLOCK_WRITER': WRITER, 'MT_BLOCK_PIPE': '2'}); ok, why = judge(wd, forced(wd, 'w2-inflight1-forced'))
        low = any('D lowered from 2 to 1' in e for e in wd['events'])
        check('PL-T4 a member with inflight 1: D lowered to 1 (PL1); every changed word under 0.10 below the plain run\'s top, any rank (decision 199) (07.1)', wd['rc'] == 0 and low and ok and pf(wd, 'cancelled') == 0, '(%s; %s)' % (why, wd['pipe']))
        m0.kill()
    if want('takeover'):
        ma = Member(port(), 'm-a'); mb = Member(port(), 'm-b')
        wt = head('w2-takeover', [ma.port, mb.port], {'MT_BLOCK_WRITER': WRITER, 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_LAG': '1000'}, faults='%d@20+30' % ma.p.pid); ok, why = vs_ref(wt, REF)
        killed = any(e.startswith('KILL') for e in wt['events']); after = [s for s in wt['steps'] if s['k'] >= 20]
        took = bool(after) and all(s.get('member') == '1' for s in after[2:])
        check('PL-T5 the lead killed with steps in flight: the follower takes over, P the plain run\'s (or a near tie)', wt['rc'] == 0 and killed and took and ok, '(%s; %s)' % (why, wt['pipe']))
        ma.kill(); mb.kill()
    if want('joiner'):
        mc = Member(port(), 'm-c', {'MT_BLOCK_DELAY_MS': '70'}); md = Member(port(), 'm-d')   # M251b: the lead slowed (J1's), so the joiner can catch up on a shared CPU
        wj = head('w2-joiner', [mc.port], {'MT_BLOCK_WRITER': WRITER, 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_JOIN': '%d@40' % md.port, 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_PROMOTE': '0', 'MT_BLOCK_WRITER_FLIP': '10,30'}); ok, why = vs_ref(wj, REF)
        ch = [e for e in wj['events'] if e.startswith('CHECKED') and '(port %d)' % md.port in e]
        mt_ = int(re.search(r': (\d+) same-kind', ch[0]).group(1)) if ch else 0; mm = int(re.search(r'(\d+) mismatches', ch[0]).group(1)) if ch else -1
        caught = any('(port %d) has caught up' % md.port in e for e in wj['events'])
        check('PL-T6 a joiner fed a log with resends: caught up, its answers the lead\'s (I15)', wj['rc'] == 0 and caught and mt_ > 0 and mm == 0, '(caught up %s, %d same-kind matches, %d mismatches; %s)' % (caught, mt_, mm, wj['pipe']))
        mc.kill(); md.kill()
    if want('mtp2'):   # plan 07.5 (write-correct-spec 10.11): MTP as the pipeline's source
        M2 = {'MT_BLOCK_MTP': '3', 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_RS': '5'}
        pm = head('mtp2', [m1.port], dict(M2, MT_BLOCK_PARTS='1')); ok, why = judge(pm, forced(pm, 'mtp2-forced'))
        st = pm['steps']; two = sum(1 for s in st if s.get('inflight') == '2')
        check('PM1 PIPE 2 with MTP 3: P by the forced check (every changed word under 0.10 below the plain run\'s top, any rank (decision 199))', pm['rc'] == 0 and ok, '(%s; %s; %s)' % (why, pm['pipe'], pm['mtpsrc']))
        check('PM1 2 in flight on a third of the steps or more', pm['rc'] == 0 and two * 3 >= len(st) and len(st) > 0, '(%d of %d steps resolved with 2 in flight)' % (two, len(st)))
        ks = set(p[0] for p in pm['parts']); badp = [p for p in pm['parts'] if not (0 < p[3] <= p[5])]
        check('PM5 MT_BLOCK_PARTS: a PARTS line for every resolved step, 0 < comp <= wait on every line', pm['rc'] == 0 and st and all(s['k'] in ks for s in st) and pm['parts'] and not badp,
              '(%d lines, %d steps; %d lines out of the rule%s)' % (len(pm['parts']), len(st), len(badp), (': ' + str(badp[:3])) if badp else ''))
        pf2 = head('mtp2-flip', [m1.port], dict(M2, MT_BLOCK_MTP_FLIP='10,30,50,51,70')); ok, why = judge(pf2, forced(pf2, 'mtp2-flip-forced'))
        fl2 = re.search(r'flipped (\d+)', pf2['mtpsrc']); nfl = int(fl2.group(1)) if fl2 else -1
        st = pf2['steps']; bad = [s['k'] for s, nx in zip(st, st[1:]) if int(s['kept']) < int(s['rows']) - 1 - int(s['c']) and int(nx['pos0']) != int(s['pos0']) + int(s['c'])]
        check('PM2 MTP forced mismatches: resends >= 1, PL3, P by the forced check', pf2['rc'] == 0 and ok and pf(pf2, 'resends') >= 1 and nfl >= 1 and not bad, '(%s; flipped %d; PL3 %s; %s)' % (why, nfl, 'ok' if not bad else 'steps %s' % bad[:5], pf2['pipe']))
        m0 = Member(port(), 'm-inflight1-mtp', {'MT_BLOCK_INFLIGHT': '1'})
        d1 = head('mtp3-d1-ref', [m0.port], {'MT_BLOCK_MTP': '3', 'MT_BLOCK_RS': '5'}); p3 = head('mtp2-inflight1', [m0.port], M2)
        low = any('D lowered from 2 to 1' in e for e in p3['events'])
        check('PM3 an inflight-1 member: D lowered to 1, P the D = 1 MTP run\'s text (PL7)', p3['rc'] == 0 and d1['rc'] == 0 and low and p3['text'] == d1['text'] and p3['text'], '(%s)' % ('same text' if p3['text'] == d1['text'] else 'the texts DIFFER'))
        m0.kill()
        p4 = head('mtp2-writer', [m1.port], dict(M2, MT_BLOCK_WRITER=WRITER), n=8)
        err = open(os.path.join(OUT, 'mtp2-writer.txt.err'), encoding='utf-8', errors='replace').read()
        check('PM4 PIPE 2 with MTP and a writer: refused at the start', p4['rc'] == 1 and 'one source of guesses only' in err, '(exit %s)' % p4['rc'])
    if want('fb') or want('fb1'):   # round 952 (write-correct-spec 10.13): FB1 with MT_BLOCK_MTP_FLIP=every (v2.231); its own name for --only
        M2 = {'MT_BLOCK_MTP': '3', 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_RS': '5'}
        f1 = head('fb1', [m1.port], dict(M2, MT_BLOCK_MTP_FLIP='every')); ok, why = judge(f1, forced(f1, 'fb1-forced'))
        ev1 = f1['events']; low = [e for e in ev1 if e.startswith('PIPE: b lowered to')]
        i_w = [i for i, e in enumerate(ev1) if e.startswith('FALLBACK waits for one resend')]; i_g = [i for i, e in enumerate(ev1) if e.startswith('FALLBACK ') and not e.startswith('FALLBACK waits')]
        lg1 = ''.join(open(x, encoding='utf-8', errors='replace').read() for x in (f1['out'], f1['out'] + '.err') if os.path.exists(x))
        check('FB1 every guess flipped, each time (MT_BLOCK_MTP_FLIP=every): b lowered to 2 and 1, then one FALLBACK through one resend from its copy (PL-F2); no rollback refused; P by the forced check (PL-F1)',
              f1['rc'] == 0 and len(low) == 2 and len(i_w) == 1 and len(i_g) == 1 and i_w[0] < i_g[0] and 'rollback refused' not in lg1 and ok,
              '(exit %s; %s; %s; %s; %s; %s)' % (f1['rc'], why, '; '.join(x[:40] for x in low), ev1[i_w[0]][:60] if i_w else 'no waits line', ev1[i_g[0]][:90] if i_g else 'no FALLBACK', 'a rollback refused' if 'rollback refused' in lg1 else 'no refusal'))
    if want('fb'):   # plan 07.10 B (write-correct-spec 10.13): FALLBACK, the memory over many steps, a long prompt
        M2 = {'MT_BLOCK_MTP': '3', 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_RS': '5'}
        try:
            import psutil
        except Exception:
            psutil = None
        if psutil is None: check('FB2 (PL-T7) the member\'s memory flat over many steps', False, '(no psutil here)')
        elif m1.p.poll() is not None: check('FB2 (PL-T7) the member\'s memory flat over many steps', False, '(m1 ended, exit %s: nothing to read)' % m1.p.returncode)   # round 947b
        else:
            e2 = dict(os.environ); e2.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_TOKENS': '1'}); e2.update(M2); e2['MT_BLOCK_MTP_FLIP'] = ','.join(str(i) for i in range(0, 2000, 7))
            o2 = os.path.join(OUT, 'fb2.txt'); mp = psutil.Process(m1.p.pid); at = {}
            p2 = subprocess.Popen([A.exe, 'head', MODEL, '25', '1800', o2, str(m1.port)], stdout=open(o2 + '.stdout', 'w'), stderr=open(o2 + '.err', 'w'), env=e2)
            t2 = time.time()
            while p2.poll() is None and time.time() - t2 < 3600:
                n2 = (open(o2, encoding='utf-8', errors='replace').read().count('\nSTEPTIME ') if os.path.exists(o2) else 0)
                for mark in (100, 600):
                    if n2 >= mark and mark not in at: at[mark] = mp.memory_info().private
                if n2 > 300: at['last'] = mp.memory_info().private; at['n'] = n2
                time.sleep(0.2)
            hi = at.get(600, at.get('last')); lo = at.get(100)
            check('FB2 (PL-T7) the member\'s private bytes at its 600th step (or its last) within 2% of its 100th', p2.returncode == 0 and lo and hi and abs(hi - lo) <= 0.02 * lo, '(%s MB at 100, %s MB at %s)' % ('%.1f' % (lo / 1e6) if lo else '?', '%.1f' % (hi / 1e6) if hi else '?', 600 if 600 in at else at.get('n')))
        lp = os.path.join(OUT, 'fb3-prompt.txt'); lc = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'long-context.txt'), encoding='utf-8').read()
        open(lp, 'w', encoding='utf-8', newline='').write(lc + '\n\nSummarize the text above in five points.')   # round 950 (G.54 (b)): one copy (two, 2,782 positions, were over the 2,048 context)
        f3r = head('fb3-ref', [m1.port], {'MT_BLOCK_PROMPT_FILE': lp})   # the plain run of this prompt (PL-I8's reference)
        f3 = head('fb3', [m1.port], dict(M2, MT_BLOCK_PROMPT_FILE=lp, MT_BLOCK_MTP_FLIP='1'))
        f3f = head('fb3-forced', [m1.port], {'MT_BLOCK_GAPS': '1', 'MT_BLOCK_FORCE': f3['out'], 'MT_BLOCK_PROMPT_FILE': lp}, n=max(A.words, len(f3['tok']))); ok, why = judge(f3, f3f, f3r)
        rows0 = next((int(s['rows']) for s in f3['steps'] if s['k'] == 0), 0)
        logs = ''.join(open(x, encoding='utf-8', errors='replace').read() for x in (f3['out'], f3['out'] + '.err', m1.out, m1.out + '.err') if os.path.exists(x))
        check('FB3 a prompt of more than 1024 tokens (3 messages), PIPE 2, a flip at word 1: P by the forced check, no ROLLBACK_REFUSED', f3['rc'] == 0 and rows0 > 1024 and ok and 'ROLLBACK_REFUSED' not in logs, '(the prompt %d rows; %s)' % (rows0, why))
    if want('fb') or want('fb4'):   # round 951 (write-correct-spec 10.13, PL-F2's test): FB4, a FALLBACK forced at round 947d's case (MT_BLOCK_TEST_FALLBACK, v2.230)
        M2 = {'MT_BLOCK_MTP': '3', 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_RS': '5'}
        f4 = head('fb4', [m1.port], dict(M2, MT_BLOCK_TEST_FALLBACK='5', MT_BLOCK_MTP_FLIP=','.join(str(i) for i in range(0, 400, 2)))); ok4, why4 = judge(f4, forced(f4, 'fb4-forced'))
        ev4 = f4['events']; at4 = lambda p: [i for i, e in enumerate(ev4) if e.startswith(p)]
        i_f, i_w, i_g = at4('PIPE: FALLBACK forced at step'), at4('FALLBACK waits for one resend'), at4('FALLBACK forced by MT_BLOCK_TEST_FALLBACK')
        lg4 = ''.join(open(x, encoding='utf-8', errors='replace').read() for x in (f4['out'], f4['out'] + '.err') if os.path.exists(x))
        check('FB4 (round 951, PL-F2) a FALLBACK forced at a mismatch while a later step is in flight (MT_BLOCK_TEST_FALLBACK=5, a test switch): one resend from its copy first, alone, then D = 1; no rollback refused; P by the forced check',
              f4['rc'] == 0 and len(i_f) == 1 and len(i_w) == 1 and len(i_g) == 1 and i_f[0] < i_w[0] < i_g[0] and 'rollback refused' not in lg4 and ok4,
              '(exit %s; %s; %s; %s; %s)' % (f4['rc'], why4, ev4[i_f[0]][:80] if i_f else 'no forced line', ev4[i_w[0]][:60] if i_w else 'no waits line', 'a rollback refused' if 'rollback refused' in lg4 else 'no refusal'))
    # plan 07.8's wmtp case (WM1, WM2) taken out with its code: round 397 (decision 233; write-correct-spec 10.6.2)
    if want('refuse'):
        rf = head('refuse', [m1.port], {'MT_BLOCK_PIPE': '2'}, n=8)
        err = open(os.path.join(OUT, 'refuse.txt.err'), encoding='utf-8', errors='replace').read()
        check('a pipeline without a writer is refused at the start', rf['rc'] == 1 and 'needs a writer' in err, '(exit %s)' % rf['rc'])
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); log('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): log('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)   # round 947d: the exit says the checks (it was 0 whatever they said)
