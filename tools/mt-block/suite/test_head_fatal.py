# Round 463 (docs\block-layer-spec.md 7's "A decode of the head's own that fails", HD-I2; open items G.29 (j), D.14): a head whose own decode
# fails ends by exit 1, never an abort, and under head-serve its last event is an `end` with a code. MT_BLOCK_TEST_HEAD_DECODE_FAIL=N (a test
# switch, named) makes the head's N-th decode after its I/O thread started fail. One fake member (chain-spec 15), the mini 35B's head on the
# CPU (CUDA_VISIBLE_DEVICES=-1, MT_BLOCK_HEAD_NGL=0), every model process under memguard's guard.
#   HD1  head-serve, N 40 (inside the first answer): `end` failed `internal` its last event, exit 1, the HEAD line, the member's session ended
#   HD2  `mt-block head`, the same N: exit 1, its HEAD line
#   HD3  written down: HD1 and HD2 on the binary before (no such switch: they end ordinarily)
#   python tools\mt-block\suite\test_head_fatal.py [--exe ...\mt-block-r463.exe] [--old-exe ...\mt-block-r462.exe] [--only HD1] [--out DIR]
import argparse, json, os, socket, subprocess, sys, threading, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r463.exe'))
ap.add_argument('--old-exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r462.exe'))
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--only', default='')
ap.add_argument('--out', default=os.path.join(os.path.join(TREE, r'results\r460-r479\r463'), 'hd-' + time.strftime('%H%M%S')))
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.old_exe, ARGS.out = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.old_exe), os.path.abspath(ARGS.out); os.makedirs(ARGS.out, exist_ok=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []; PROCS = []
import atexit
def _kill_all():
    for p in PROCS:
        try: p.kill()
        except Exception: pass
atexit.register(_kill_all)
def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    with open(os.path.join(ARGS.out, 'hd.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-5s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def written(name, what): log('%-5s WRITTEN DOWN  %s' % (name, what))
def want(name): return not ONLY or name in ONLY
def F(name): return os.path.join(ARGS.out, name)
def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''
BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
P = [44900 + (os.getpid() % 100) * 10]
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 44900
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()
class Member:   # a fake member of the mini's layers 25..
    def __init__(self, tag):
        self.port = port(); e = dict(os.environ); e.update(BASE_ENV)
        e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_FAKE': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1'})
        guard(0.05, 'member ' + tag); self.out = F(tag + '.txt')
        self.p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, '25', str(self.port)], stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < 120 and 'MEMBER ready' not in rd(self.out) and self.p.poll() is None: time.sleep(0.2)
        self.ready = 'MEMBER ready' in rd(self.out)
    def text(self): return rd(self.out)
    def kill(self):
        try: self.p.kill()
        except Exception: pass
T1 = 'Explain in plain English how a home router decides which incoming packets to let in. zq-marker-463'
def serve_case(exe, tag, env):   # head-serve: open, one turn of 80 words; (the events, exit, its error stream)
    m = Member(tag + '-m'); e = dict(os.environ); e.update(BASE_ENV); e.update(env)
    guard(5.0, 'head ' + tag); errp = F(tag + '.head.err')
    p = subprocess.Popen([exe, 'head-serve', F(tag + '.head.txt')], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(errp, 'wb'), env=e, bufsize=0); PROCS.append(p)
    ev = []; lock = threading.Lock()
    def rdr():
        for l in iter(p.stdout.readline, b''):
            try: j = json.loads(l.decode('utf-8'))
            except Exception: j = {'ev': '?bad line?'}
            with lock: ev.append(j)
    th = threading.Thread(target=rdr, daemon=True); th.start()
    def send(x):
        try: p.stdin.write((json.dumps(x) + '\n').encode('utf-8')); p.stdin.flush()
        except OSError: pass
    send({'op': 'open', 'model': ARGS.model, 'split': 25, 'layout': None, 'cuts': None, 'tail': 'none', 'reach': 'mine', 'tier': None, 'members': ['127.0.0.1:%d' % m.port], 'choose': False})
    t0 = time.time()
    while time.time() - t0 < 300 and not any(x.get('ev') == 'ready' for x in ev) and p.poll() is None: time.sleep(0.1)
    send({'op': 'turn', 'text': T1, 'max_words': 80})
    t0 = time.time()
    while time.time() - t0 < 180 and not any(x.get('ev') == 'end' for x in ev) and p.poll() is None: time.sleep(0.1)
    try: p.stdin.close()   # an ordinary end (the binary before) waits for the next turn: its input's end closes it
    except OSError: pass
    try: rc = p.wait(30)
    except subprocess.TimeoutExpired: p.kill(); rc = None
    th.join(5); time.sleep(1.5)   # the member sees the connection end
    mt = m.text(); m.kill()
    return ev, rc, rd(errp), mt
def plain_case(exe, tag, env):   # `mt-block head`, 80 words
    m = Member(tag + '-m'); pf = F(tag + '-prompt.txt'); open(pf, 'w', encoding='utf-8', newline='\n').write(T1)
    e = dict(os.environ); e.update(BASE_ENV); e.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_TAIL': 'none'}); e.update(env)
    guard(5.0, 'head ' + tag); out = F(tag + '.txt')
    try: r = subprocess.run([exe, 'head', ARGS.model, '25', '79', out, str(m.port)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=300); rc = r.returncode
    except subprocess.TimeoutExpired: rc = None
    time.sleep(1.0); mt = m.text(); m.kill()
    return rc, rd(out + '.err'), mt
FAIL = {'MT_BLOCK_TEST_HEAD_DECODE_FAIL': '40'}
def cases():
    if want('HD1'):
        ev, rc, err, mt = serve_case(ARGS.exe, 'HD1', FAIL)
        last = ev[-1] if ev else {}; ends = [x for x in ev if x.get('ev') == 'end']; words = sum(1 for x in ev if x.get('ev') == 'words')
        line = next((l for l in err.splitlines() if l.startswith('HEAD: ') and 'the head ends here, exit 1 (block-layer-spec 7, HD-I2)' in l), '')
        ok = rc == 1 and len(ends) == 1 and last is ends[0] and last.get('reason') == 'failed' and last.get('code') == 'internal' and words > 0 and bool(line) and 'BYTES session' in mt
        result('HD1', ok, 'exit %s; ends %s, the last event %s; words events before it %d; the line "%s"; the member\'s session ended %s' % (rc, [(x.get('reason'), x.get('code')) for x in ends], last.get('ev'), words, line[:140], 'BYTES session' in mt))
    if want('HD2'):
        rc, err, mt = plain_case(ARGS.exe, 'HD2', FAIL)
        line = next((l for l in err.splitlines() if l.startswith('HEAD: ') and 'HD-I2' in l), '')
        ok = rc == 1 and bool(line)
        result('HD2', ok, 'exit %s; the line "%s"; the member\'s session ended %s' % (rc, line[:140], 'BYTES session' in mt))
    if want('HD3'):
        ev, rc1, err1, _ = serve_case(ARGS.old_exe, 'HD3-serve', FAIL); rc2, err2, _ = plain_case(ARGS.old_exe, 'HD3-plain', FAIL)
        ends = [(x.get('reason'), x.get('code')) for x in ev if x.get('ev') == 'end']
        written('HD3', 'on %s: head-serve exit %s, its ends %s; mt-block head exit %s (no such switch: an ordinary end expected)' % (os.path.basename(ARGS.old_exe), rc1, ends, rc2))
if __name__ == '__main__':
    log('round 463 test_head_fatal on %s, free RAM %.1f GB, out results\\%s, %s' % (os.path.basename(ARGS.exe), avail_gb(), os.path.relpath(ARGS.out, os.path.join(TREE, r'results')), time.strftime('%H:%M:%S')))
    t0 = time.time()
    try: cases()
    finally: _kill_all()
    n_ok = sum(1 for _, ok in RESULTS if ok)
    log('SUMMARY: %d of %d passed in %.0f s' % (n_ok, len(RESULTS), time.time() - t0))
    sys.exit(0 if n_ok == len(RESULTS) else 1)
