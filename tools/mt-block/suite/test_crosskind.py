# Round 266 (work order item 11: the cross-kind tolerance on longer answers): two members of different kinds (this
# PC's CPU only; this PC's card, its experts on the card too) answering every step of a long answer (MT_BLOCK_CMP=1:
# the head waits for both and compares them row by row), on the mini 35B, under the memory guard. Does an honest
# member of another kind ever differ from the one used by more than the tolerance (0.25 a row), which would drop it?
#   python test_crosskind.py EXE [words]
import os, sys, time, subprocess, re, statistics
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb, drive_resets_since, MemoryGuard
EXE = sys.argv[1]; WORDS = int(sys.argv[2]) if len(sys.argv) > 2 else 1000
MODEL = os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'crosskind-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
procs = []; t0 = time.time()
def log(*x): line = ' '.join(str(v) for v in x); print(line, flush=True); open(os.path.join(OUT, 'log.txt'), 'a', encoding='utf-8').write(line + '\n')
def member(port, tag, env):
    guard(3, 'member ' + tag)
    e = dict(os.environ); e.update({'LLAMA_MT_PART': '4:25'}); e.update(env)
    out = os.path.join(OUT, tag + '.txt'); p = subprocess.Popen([EXE, 'member', MODEL, '25', str(port)], stdout=open(out, 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p)
    t = time.time()
    while time.time() - t < 240 and p.poll() is None and 'MEMBER ready' not in open(out).read(): time.sleep(0.5)
    k = [l for l in open(out).read().splitlines() if 'MEMBER kind' in l]
    return p, (k[0].split('kind:', 1)[1].strip() if k else '?')
try:
    a, ka = member(52941, 'cpu', {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_SHARE_WEIGHTS': '1'})
    b, kb = member(52942, 'card', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99'})   # round 266b: really on the card (members are on the CPU unless MT_BLOCK_NGL)
    off = [l for l in open(os.path.join(OUT, 'card.txt.err'), errors='replace').read().splitlines() if 'offloaded' in l]; log('the card member: ' + (off[0].strip() if off else '?'))
    log('kinds: cpu "%s" | card "%s"' % (ka[-70:], kb[-70:]))
    guard(4, 'head')
    o = os.path.join(OUT, 'head.txt'); e = dict(os.environ); e.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_CMP': '1', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_PROMOTE': '0', 'MT_BLOCK_SHARE_WEIGHTS': '1'})
    rc = subprocess.run([EXE, 'head', MODEL, '25', str(WORDS), o, '52941,52942'], stdout=open(o + '.stdout', 'w'), stderr=open(o + '.err', 'w'), env=e, timeout=3600).returncode
    s = open(o, encoding='utf-8', errors='replace').read()
    cmp = [l for l in s.splitlines() if l.startswith('CMP ')]
    def f(l, k): m = re.search(r'\b' + k + r'=([0-9.e+-]+)', l); return float(m.group(1)) if m else None
    rmax = [f(l, 'rel_max') for l in cmp]; rmean = [f(l, 'rel_mean') for l in cmp]; same = [f(l, 'same_top') for l in cmp]; gap = [f(l, 'gap') for l in cmp]
    words = re.search(r'^WORDS (\d+)', s, re.M)
    chk = [l for l in s.splitlines() if l.startswith('CHECKED')]; drops = [l for l in s.splitlines() if 'differs from the one used by' in l]
    log('head exit %s, %s words, %d steps compared' % (rc, words.group(1) if words else '?', len(cmp)))
    if cmp:
        srt = sorted(rmax)
        log('rel_max a step: median %.4f, 99th %.4f, max %.4f; rel_mean median %.4f; steps over 0.25: %d; the top word the same at %.1f%% of steps' % (
            statistics.median(rmax), srt[int(0.99 * (len(srt) - 1))], max(rmax), statistics.median(rmean), sum(1 for x in rmax if x > 0.25), 100.0 * sum(same) / len(same)))
        flips = [(l.split()[1], g) for l, sm, g in zip(cmp, same, gap) if sm == 0]
        log('steps where the top word differed (step, the used one\'s top-two gap): %s' % (', '.join('%s:%.4f' % x for x in flips[:20]) or 'none'))
    for l in chk: log(l[:160])
    log('drops for a cross-kind difference: %d %s' % (len(drops), drops[0][:140] if drops else ''))
except MemoryGuard as ex:
    log('STOP: ' + str(ex))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    log('the SSD resets during the run: %d; free now %.1f GB' % (drive_resets_since(t0), avail_gb()))
