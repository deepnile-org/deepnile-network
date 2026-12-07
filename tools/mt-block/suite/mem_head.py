# Round 259b: how much memory the 35B head takes while it answers (its experts are the file's pages, read only as they
# are used), beside one member with shared weights. Under the guard, with a watchdog: every process is killed at once if
# the free memory falls under 3 GB. The free memory every half second; the SSD's resets over the run.
#   python mem_head.py EXE [words]
import os, sys, time, threading, subprocess
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb, drive_resets_since, MemoryGuard
EXE = sys.argv[1]; WORDS = int(sys.argv[2]) if len(sys.argv) > 2 else 128
MODEL = os.path.join(TREE, r'models\Qwen3.6-35B-A3B-UD-Q4_K_XL-MTP.gguf'); PART = os.path.join(TREE, r'models\Qwen3.6-35B-A3B-part25-40.gguf')
MINI = os.environ.get('MINI')   # round 260: the mini 35B, one file for the head and the member (no part file)
if MINI: MODEL = PART = MINI
RUNS = int(os.environ.get('RUNS', '1'))
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'mem-head-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
procs = []; t0 = time.time(); low = [99.0]; killed = [False]
def log(*x): line = ' '.join(str(v) for v in x); print(line, flush=True); open(os.path.join(OUT, 'log.txt'), 'a').write(line + '\n')
def watchdog():
    while not killed[0] and time.time() - t0 < 900:
        a = avail_gb(); low[0] = min(low[0], a)
        if a < 3.0:
            killed[0] = True; log('WATCHDOG: %.1f GB free: every process killed' % a)
            for p in procs:
                try: p.kill()
                except Exception: pass
            return
        time.sleep(0.5)
threading.Thread(target=watchdog, daemon=True).start()
try:
    a0 = avail_gb(); log('free before: %.1f GB' % a0)
    guard(8.5, 'the member')
    e = dict(os.environ); e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1'})
    if not MINI: e['LLAMA_MT_PART_LAYERS'] = '25:40'
    mo = os.path.join(OUT, 'member.txt'); mp = subprocess.Popen([EXE, 'member', PART, '25', '52911'], stdout=open(mo, 'w'), stderr=open(mo + '.err', 'w'), env=e); procs.append(mp)
    t = time.time()
    while time.time() - t < 300 and mp.poll() is None and 'MEMBER ready' not in open(mo).read(): time.sleep(0.5)
    time.sleep(3); a1 = avail_gb(); log('the member (shared weights) ready: free %.1f GB (it took %.1f)' % (a1, a0 - a1))
    guard(8.0, 'the head (a first guess: 8 GB; the watchdog stops it at 3 GB free)')
    texts = []
    for run in range(RUNS):
        ho = os.path.join(OUT, 'head-%d.txt' % run); h = dict(os.environ); h.update({'MT_BLOCK_FLUSH': '1'})
        hp = subprocess.Popen([EXE, 'head', MODEL, '25', str(WORDS), ho, '52911'], stdout=open(ho + '.stdout', 'w'), stderr=open(ho + '.err', 'w'), env=h); procs.append(hp)
        lowest = 99.0; t = time.time()
        while hp.poll() is None and time.time() - t < 600 and not killed[0]:
            lowest = min(lowest, avail_gb()); time.sleep(0.5)
        body = open(ho, encoding='utf-8', errors='replace').read() if os.path.exists(ho) else ''
        words = [l for l in body.splitlines() if l.startswith('WORDS')]; i = body.find('\nTEXT '); texts.append(body[i + 6:] if i >= 0 else None)
        log('head run %d ended (exit %s): %s; the lowest free memory while it ran: %.1f GB (so the head took ~%.1f GB beside the member)' % (run + 1, hp.poll(), words[0] if words else 'no words', lowest, a1 - lowest))
        if killed[0]: break
    if RUNS > 1: log('the same words every run: %s (%r...)' % (all(x == texts[0] for x in texts) and texts[0] is not None, (texts[0] or '')[:60]))
except MemoryGuard as ex:
    log('STOP: ' + str(ex))
finally:
    killed[0] = True
    for p in procs:
        try: p.kill()
        except Exception: pass
    time.sleep(2)
    log('the lowest free memory over the run: %.1f GB; the SSD resets during the run: %d' % (low[0], drive_resets_since(t0)))
