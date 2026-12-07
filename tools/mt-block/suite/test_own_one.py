# Round 837 (3 Dec 2026; the mt-block lane's helper, rounds 837-849; tests owed 312): the own run in one context, block-layer-spec 8r
# (mt-block v2.212, round 835's code amended in round 837). The mini's own run (head "-") on the CPU: CUDA_VISIBLE_DEVICES=-1 and
# MT_BLOCK_HEAD_NGL=0 on every process, each under memguard.py's guard; one pass each (decision 262).
#   OO1 MT_BLOCK_TEST_OWN_ONE=1: exit 0; the OWN one line once; the output file's "OWN1 calls" line with any other 0 and the one
#       context's count equal to the STEPTIME lines (OWN1-I1); no "computes layers" line (the local path never made); a text
#   OO2 MT_BLOCK_TEST_OWN_ONE=0 (the control): exit 0; no OWN one line; the count line with the one context 0 and any other three times
#       the STEPTIME lines (front, block, heads a step); the local path's "computes layers" line once
#   OO3-OO6 MT_BLOCK_TEST_OWN_ONE=1 with MT_BLOCK_MTP=3, MT_BLOCK_SPEC=2, MT_BLOCK_JOURNAL=<a path>, MT_BLOCK_RESUME=1: the refusal line
#       naming it, exit 1, within 30 s, no llama_model_loader line (refused before the load)
#   OO7 MT_BLOCK_TEST_OWN_ONE=1 on a head given a member's address (nobody listens there): the "not used" line once, before any
#       llama_model_loader line; the head is stopped by the case once the line is read (or after 60 s)
# OO1's and OO2's texts are compared and the result written, not judged (decision 264 (2): two graphs are judged by the forced check).
#   python tools\mt-block\suite\test_own_one.py --exe llama.cpp-mt-r278b\mt-block-r835.exe --out <folder> [--only OO1,OO3]
import argparse, os, re, socket, subprocess, sys, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', required=True)
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--n', type=int, default=16)
ap.add_argument('--prompt', default='Explain in plain English how a home router decides which incoming packets to let in.')
ap.add_argument('--only', default='')
ap.add_argument('--out', required=True)
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.out = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.out)
os.makedirs(ARGS.out, exist_ok=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []
def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    with open(os.path.join(ARGS.out, 'own-one.log'), 'a', encoding='utf-8', newline='\n') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-5s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(n): return os.path.join(ARGS.out, n)
def rd(p):
    try: return open(p, 'rb').read().replace(b'\r\n', b'\n').decode('utf-8', 'replace')
    except OSError: return ''
BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TAIL': 'none', 'MT_BLOCK_TOKENS': '1', 'MT_BLOCK_FLUSH': '1'}
PF = F('prompt.txt'); open(PF, 'w', encoding='utf-8', newline='\n').write(ARGS.prompt)
def clean_env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MT_BLOCK_') or k.startswith('MTL_') or k.startswith('LLAMA_MT_'): e.pop(k)
    e.update(BASE_ENV); e['MT_BLOCK_PROMPT_FILE'] = PF; e.update(extra or {}); return e
def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
GB = os.path.getsize(ARGS.model) / 2 ** 30
def own(tag, extra, ports='-', timeout=900):
    out = F(tag + '.txt'); guard(GB + 1.0, 'the own run ' + tag); t0 = time.time()
    p = subprocess.Popen([ARGS.exe, 'head', ARGS.model, '25', str(ARGS.n - 1), out, ports], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=clean_env(extra))
    try: p.wait(timeout)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
    return p.returncode, out, time.time() - t0
def text_of(s):
    i = s.find('\nTEXT '); return s[i + 6:].rstrip('\n') if i >= 0 else ''
def calls(s):
    m = re.search(r'^OWN1 calls: the one context (\d+), any other (\d+) \(block-layer-spec 8r, OWN1-I1\)$', s, re.M)
    return (int(m.group(1)), int(m.group(2))) if m else None
def steps(s): return len(re.findall(r'^STEPTIME \d+ ', s, re.M))
ONE = 'OWN: one context (MT_BLOCK_TEST_OWN_ONE=1, a test switch; block-layer-spec 8r)'
texts = {}
if want('OO1'):
    rc, out, dt = own('OO1', {'MT_BLOCK_TEST_OWN_ONE': '1'}); s = rd(out); c = calls(s); n = steps(s); texts['OO1'] = text_of(s)
    ok = rc == 0 and s.count(ONE) == 1 and c is not None and c[1] == 0 and c[0] == n and n == ARGS.n and 'computes layers' not in s and len(texts['OO1']) > 0
    result('OO1', ok, 'exit %s in %.1f s; the OWN one line %d; calls %s; STEPTIME lines %d (of %d words); "computes layers" %d; text %d chars' % (rc, dt, s.count(ONE), c, n, ARGS.n, s.count('computes layers'), len(texts['OO1'])))
if want('OO2'):
    rc, out, dt = own('OO2', {'MT_BLOCK_TEST_OWN_ONE': '0'}); s = rd(out); c = calls(s); n = steps(s); texts['OO2'] = text_of(s)
    ok = rc == 0 and s.count(ONE) == 0 and c is not None and c[0] == 0 and c[1] == 3 * n and n == ARGS.n and s.count('computes layers') == 1 and len(texts['OO2']) > 0
    result('OO2', ok, 'exit %s in %.1f s; the OWN one line %d; calls %s; STEPTIME lines %d (of %d words); "computes layers" %d; text %d chars' % (rc, dt, s.count(ONE), c, n, ARGS.n, s.count('computes layers'), len(texts['OO2'])))
if 'OO1' in texts and 'OO2' in texts:
    a, b = texts['OO1'], texts['OO2']; k = next((q for q in range(min(len(a), len(b))) if a[q] != b[q]), None)
    log('OO1 against OO2 (written, not judged: decision 264 (2)): %s' % ('the same text' if a == b else 'they part at character %s: one %r, three %r' % (k if k is not None else min(len(a), len(b)), a[(k or 0):(k or 0) + 50], b[(k or 0):(k or 0) + 50])))
for name, extra, why in (('OO3', {'MT_BLOCK_MTP': '3'}, 'MT_BLOCK_MTP or MT_BLOCK_SPEC'), ('OO4', {'MT_BLOCK_SPEC': '2'}, 'MT_BLOCK_MTP or MT_BLOCK_SPEC'),
                         ('OO5', {'MT_BLOCK_JOURNAL': F('OO5.journal.txt')}, 'MT_BLOCK_JOURNAL or MT_BLOCK_RESUME'), ('OO6', {'MT_BLOCK_RESUME': '1'}, 'MT_BLOCK_JOURNAL or MT_BLOCK_RESUME')):
    if not want(name): continue
    e = {'MT_BLOCK_TEST_OWN_ONE': '1'}; e.update(extra)
    rc, out, dt = own(name, e, timeout=60); er = rd(out + '.err')
    line = 'MT_BLOCK_TEST_OWN_ONE with %s' % why
    ok = rc == 1 and er.count(line) == 1 and 'refused at the start (block-layer-spec 8r)' in er and dt < 30 and 'llama_model_loader' not in er
    result(name, ok, 'exit %s in %.1f s; "%s" %d; llama_model_loader lines %d' % (rc, dt, line, er.count(line), er.count('llama_model_loader')))
if want('OO7'):
    out = F('OO7.txt'); guard(GB + 1.0, 'the head OO7'); t0 = time.time(); pt = free_port()
    p = subprocess.Popen([ARGS.exe, 'head', ARGS.model, '25', '3', out, '127.0.0.1:%d' % pt], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=clean_env({'MT_BLOCK_TEST_OWN_ONE': '1', 'MT_BLOCK_PAUSE_MAX_S': '5'}))
    NU = 'MT_BLOCK_TEST_OWN_ONE without the own run, or not 0 or 1: not used (block-layer-spec 8r)'
    while time.time() - t0 < 60 and p.poll() is None and NU not in rd(out + '.err'): time.sleep(0.2)
    time.sleep(1.0); seen = time.time() - t0
    if p.poll() is None: p.kill()
    p.wait(); er = rd(out + '.err'); i = er.find(NU); j = er.find('llama_model_loader')
    ok = er.count(NU) == 1 and (j < 0 or i < j)
    result('OO7', ok, 'the "not used" line %d (at %d, the first llama_model_loader line at %d); stopped by the case after %.1f s, exit %s' % (er.count(NU), i, j, seen, p.returncode))
n_ok = sum(1 for _, ok in RESULTS if ok)
log('SUMMARY %d of %d' % (n_ok, len(RESULTS)))
sys.exit(0 if n_ok == len(RESULTS) else 1)
