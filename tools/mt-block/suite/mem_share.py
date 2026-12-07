# Round 259: does MT_BLOCK_SHARE_WEIGHTS=1 make two members of the 35B's part on this PC share one copy of the
# weights? Under the memory guard (memguard.py): the free memory before and after each member is ready, and the
# SSD's resets (stornvme 129) over the whole run. One member without sharing (its private copy measured), then two
# with it. And the answers: a step through each, the shared member's against the repacked one's (its kind differs).
#   python mem_share.py EXE
import os, sys, time, json, struct, random, subprocess
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb, drive_resets_since, MemoryGuard
EXE = sys.argv[1]; PART = os.path.join(TREE, r'models\Qwen3.6-35B-A3B-part25-40.gguf')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'mem-share-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
procs = []; t0 = time.time()
def member(port, share, tag):
    e = dict(os.environ); e.update({'LLAMA_MT_PART_LAYERS': '25:40', 'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1' if share else '0'})
    out = os.path.join(OUT, tag + '.txt')
    p = subprocess.Popen([EXE, 'member', PART, '25', str(port)], stdout=open(out, 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p)
    t = time.time()
    while time.time() - t < 300 and p.poll() is None and 'MEMBER ready' not in open(out).read(): time.sleep(0.5)
    time.sleep(3)
    s = open(out).read(); k = [l for l in s.splitlines() if 'MEMBER kind' in l]
    return p, ('MEMBER ready' in s), (k[0].split('kind:', 1)[1].strip() if k else '')
def log(*x): line = ' '.join(str(v) for v in x); print(line, flush=True); open(os.path.join(OUT, 'log.txt'), 'a').write(line + '\n')
try:
    a0 = avail_gb(); log('free before: %.1f GB' % a0)
    guard(10, 'a member, its own copy')
    p1, ok1, k1 = member(52901, False, 'private'); a1 = avail_gb()
    log('one member, its own copy (repacked): ready %s, free %.1f GB (it took %.1f GB); kind: %s' % (ok1, a1, a0 - a1, k1[-60:]))
    p1.kill(); time.sleep(4); a2 = avail_gb(); log('after it stopped: free %.1f GB' % a2)
    guard(10, 'the first shared member')
    p2, ok2, k2 = member(52902, True, 'shared-1'); a3 = avail_gb(); log('one member, shared weights: ready %s, free %.1f GB (it took %.1f GB); kind: %s' % (ok2, a3, a2 - a3, k2[-60:]))
    guard(8.5, 'the second shared member (8.5 GB: as much as a private copy, so even unshared it leaves the margin)')
    p3, ok3, k3 = member(52903, True, 'shared-2'); a4 = avail_gb(); log('a second shared member: ready %s, free %.1f GB (it took %.1f GB more)' % (ok3, a4, a3 - a4))
except MemoryGuard as e:
    log('STOP: ' + str(e))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    time.sleep(2)
    log('the SSD resets during the run: %d' % drive_resets_since(t0))
