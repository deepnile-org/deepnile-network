# Round 265 (open item B.18): the head's own takeover (MT_BLOCK_LOCAL=1: the head computes the members' layers itself
# when no member is left) must give the same words as the run that kept its member. Round 160 (c) found it rebuilt the
# state from the log in one batch, so a near tie moved; the code now replays the log message by message. On the mini
# 35B, under the memory guard: a reference run (the member to the end), then the same with the member killed at step
# 29 (the head computes alone from there). The head and the member both with shared weights (the same CPU kernels).
#   python test_local_takeover.py EXE [MODEL]
import os, sys, time, subprocess, re
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb, drive_resets_since, MemoryGuard
EXE = sys.argv[1]; MODEL = sys.argv[2] if len(sys.argv) > 2 else os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'local-takeover-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
procs = []; RES = []; t0 = time.time()
def log(*x): line = ' '.join(str(v) for v in x); print(line, flush=True); open(os.path.join(OUT, 'log.txt'), 'a', encoding='utf-8').write(line + '\n')
def check(name, ok, detail=''): RES.append((name, ok)); log('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail))
def member(port, tag):
    guard(2.5, 'member ' + tag)
    e = dict(os.environ); e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1'})
    out = os.path.join(OUT, tag + '.txt'); p = subprocess.Popen([EXE, 'member', MODEL, '25', str(port)], stdout=open(out, 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p)
    t = time.time()
    while time.time() - t < 240 and p.poll() is None and 'MEMBER ready' not in open(out).read(): time.sleep(0.5)
    return p
def head(tag, port, n, faults=None, env=None):
    guard(4, 'head ' + tag)
    e = dict(os.environ); e.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_TOKENS': '1', 'MT_BLOCK_SHARE_WEIGHTS': '1'}); e.update(env or {})
    o = os.path.join(OUT, tag + '.txt')
    rc = subprocess.run([EXE, 'head', MODEL, '25', str(n), o, str(port)] + ([faults] if faults else []), stdout=open(o + '.stdout', 'w'), stderr=open(o + '.err', 'w'), env=e, timeout=900).returncode
    s = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
    tok = re.search(r'^TOKENS (.*)$', s, re.M)
    return rc, (tok.group(1).split() if tok else []), [l for l in s.splitlines() if 'computes layers' in l or 'answers again' in l or l.startswith('END')]
try:
    m = member(52931, 'm-ref')
    rc0, ref, _ = head('ref', 52931, 96)
    m.kill(); time.sleep(1.5)
    m2 = member(52932, 'm-kill')
    rc1, got, ev = head('local', 52932, 96, faults='%d@29' % m2.pid, env={'MT_BLOCK_LOCAL': '1', 'MT_BLOCK_LAST_WAIT_MS': '1000'})
    d = next((i for i, (x, y) in enumerate(zip(got, ref)) if x != y), None)
    alone = any('computes layers' in e for e in ev)
    log('events: ' + ' | '.join(e[:110] for e in ev))
    check('the head computed alone after the member was killed', rc1 == 0 and alone, '(exit %s)' % rc1)
    check('B.18: its words are the reference run\'s', rc0 == 0 and bool(ref) and got == ref, '(%d words; %s)' % (len(ref), 'the same' if got == ref else 'first difference at word %s' % d))
except MemoryGuard as ex:
    log('STOP: ' + str(ex))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    log('the SSD resets during the run: %d; the lowest free memory checked: %.1f GB' % (drive_resets_since(t0), avail_gb()))
k = sum(1 for _, ok in RES if ok); log('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): log('ALL PASS')
