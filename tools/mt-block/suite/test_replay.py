# Round 268 (block-layer-spec.md section 9, case H4c): the journal's replay goes out ahead. On the mini 35B, under the
# memory guard: a reference run (no journal), a first run writing a journal, then resumes from copies of it: one step at
# a time (AHEAD=1), 8 ahead, 8 ahead with the lead killed in the replay (a follower takes it), 8 ahead with the only
# member killed in the replay (the head computes alone). Every resume's tokens must be the reference's (I2).
#   python test_replay.py EXE [MODEL]
import os, sys, time, subprocess, re, shutil
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb, drive_resets_since, MemoryGuard
EXE = sys.argv[1]; MODEL = sys.argv[2] if len(sys.argv) > 2 else os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'replay-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
FIRST, FULL, KILL = 200, 240, 20
procs = []; RES = []; t0 = time.time(); low = [99.0]
def log(*x): line = ' '.join(str(v) for v in x); print(line, flush=True); open(os.path.join(OUT, 'log.txt'), 'a', encoding='utf-8').write(line + '\n')
def check(name, ok, detail=''): RES.append((name, ok)); log('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail))
def member(port, tag):
    guard(2.5, 'member ' + tag); low[0] = min(low[0], avail_gb())
    e = dict(os.environ); e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1'})
    out = os.path.join(OUT, tag + '.txt'); p = subprocess.Popen([EXE, 'member', MODEL, '25', str(port)], stdout=open(out, 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p)
    t = time.time()
    while time.time() - t < 240 and p.poll() is None and 'MEMBER ready' not in open(out).read(): time.sleep(0.5)
    return p
def head(tag, ports, n, faults=None, env=None):
    guard(4, 'head ' + tag); low[0] = min(low[0], avail_gb())
    e = dict(os.environ); e.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_TOKENS': '1', 'MT_BLOCK_SHARE_WEIGHTS': '1'}); e.update(env or {})
    o = os.path.join(OUT, tag + '.txt')
    rc = subprocess.run([EXE, 'head', MODEL, '25', str(n), o, ','.join(str(p) for p in ports)] + ([faults] if faults else []), stdout=open(o + '.stdout', 'w'), stderr=open(o + '.err', 'w'), env=e, timeout=900).returncode
    s = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
    tok = re.search(r'^TOKENS (.*)$', s, re.M)
    ev = [l for l in s.splitlines() if any(w in l for w in ('RESUME', 'END', 'EMERGENCY', 'left its journal', 'computes layers', 'gave no answer', 'is gone', 'dropped'))]
    rs = re.search(r'^RESUMED: (\d+) steps replayed in ([0-9.]+) ms', s, re.M)
    return rc, (tok.group(1).split() if tok else []), ev, (int(rs.group(1)), float(rs.group(2))) if rs else None
def first_diff(a, b): return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), None if len(a) == len(b) else min(len(a), len(b)))
def resume(tag, ports, ahead, faults=None, extra=None):
    jf = os.path.join(OUT, tag + '-journal.txt'); shutil.copyfile(J, jf)
    env = {'MT_BLOCK_JOURNAL': jf, 'MT_BLOCK_RESUME': '1', 'MT_BLOCK_REPLAY_AHEAD': str(ahead)}; env.update(extra or {})
    return head(tag, ports, FULL, faults, env)
try:
    a = member(52951, 'a')
    rc0, ref, _, _ = head('ref', [52951], FULL)
    J = os.path.join(OUT, 'first-journal.txt')
    rcf, firstt, _, _ = head('first', [52951], FIRST, env={'MT_BLOCK_JOURNAL': J})
    nj = sum(1 for l in open(J) if l.startswith('S '))
    log('reference: exit %s, %d tokens; first: exit %s, %d tokens, the journal %d steps' % (rc0, len(ref), rcf, len(firstt), nj))
    check('the first run is the reference\'s beginning', rc0 == 0 and rcf == 0 and bool(ref) and firstt == ref[:len(firstt)], '(%d of %d tokens)' % (len(firstt), len(ref)))
    out = {}
    for tag, ahead in (('a-ahead1', 1), ('b-ahead8', 8)):
        rc, tk, ev, rs = resume(tag, [52951], ahead); out[tag] = rs
        left = [e for e in ev if 'left its journal' in e]
        log('%s: %s' % (tag, ' | '.join(e[:100] for e in ev[:6])))
        check('(%s) the resume\'s tokens are the reference\'s, the journal never left' % tag, rc == 0 and tk == ref and not left and rs is not None,
              '(exit %s; %s; left %d; %s)' % (rc, 'the same' if tk == ref else 'first difference at %s' % first_diff(tk, ref), len(left), 'RESUMED %d steps in %.0f ms' % rs if rs else 'no RESUMED'))
    if out.get('a-ahead1') and out.get('b-ahead8'):
        (n1, t1), (n8, t8) = out['a-ahead1'], out['b-ahead8']
        check('(b) the replay ahead takes at most 75% of one at a time (the prediction)', t8 <= 0.75 * t1, '(%d steps: %.0f ms, %.1f ms a step, against %.0f ms, %.1f ms a step: %.0f%%)' % (n8, t8, t8 / max(1, n8), t1, t1 / max(1, n1), 100.0 * t8 / t1))
    a.kill(); time.sleep(1.5)
    c1 = member(52952, 'c-lead'); c2 = member(52953, 'c-follower')
    rc, tk, ev, rs = resume('c-lead-killed', [52952, 52953], 8, faults='%d@%d' % (c1.pid, KILL))
    log('c: ' + ' | '.join(e[:110] for e in ev[:8]))
    check('(c) the lead killed in the replay: the follower takes it, the reference\'s tokens', rc == 0 and tk == ref and c1.poll() is not None,
          '(exit %s; %s; %s)' % (rc, 'the same' if tk == ref else 'first difference at %s' % first_diff(tk, ref), 'RESUMED %d steps in %.0f ms' % rs if rs else 'no RESUMED'))
    c2.kill(); time.sleep(1.5)
    d1 = member(52954, 'd-only')
    rc, tk, ev, rs = resume('d-local', [52954], 8, faults='%d@%d' % (d1.pid, KILL), extra={'MT_BLOCK_LOCAL': '1', 'MT_BLOCK_LAST_WAIT_MS': '1000'})
    alone = any('computes layers' in e for e in ev)
    log('d: ' + ' | '.join(e[:110] for e in ev[:8]))
    check('(d) the only member killed in the replay: the head computes alone, the reference\'s tokens', rc == 0 and alone and tk == ref,
          '(exit %s; alone %s; %s)' % (rc, alone, 'the same' if tk == ref else 'first difference at %s' % first_diff(tk, ref)))
except MemoryGuard as ex:
    log('STOP: ' + str(ex))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    rs_ = drive_resets_since(t0)
    log('the SSD resets during the run: %d; the lowest free memory checked: %.1f GB' % (rs_, low[0]))
    RES.append(('the SSD no reset', rs_ == 0))
k = sum(1 for _, ok in RES if ok); log('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): log('ALL PASS')
