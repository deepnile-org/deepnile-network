# mt-node v9.5o (docs\link-path-spec.md 23, PORT-I1; the audit of 19 Nov 2026, finding 23): an open device keeps its first
# port between runs. Sealed nodes (keys), a fake DHT, on 127.0.0.x outside every home (MTL_TEST_PUBLIC), each seeking a
# partner by --peers (so its first port is a fresh one, v6's rule).
#   KP1 A with MTL_TEST_OPEN=1 (a test switch with MTL_TEST: it takes itself as proved open): KEYFILE.port written within 70 s
#       ("DNPORT1 PORT open T", PORT its PORTS line's first); A killed and started again: its PORTS line's first port the
#       same, kept=PORT, "kept from the last run" in its log; up with its partner again
#   KP2 B without MTL_TEST_OPEN: no KEYFILE.port after 70 s; killed and started again: another first port, kept=0
#   python test_keepport.py BIN [--only KP1,KP2]
# Its ports: 41800-41880. About 4 minutes. Written 19 Nov, NOT RUN (code first, tests at the end). NEEDS v9.5o (SKIP before).
# Round 357 (23 Nov), the frame only, KP1's and KP2's check lines unchanged: each --seek names its side (A maps a local
# port to B's MAP_TO, B allows it: mt-node refuses a seek with neither since v3, so in round 356 every node ended at its
# start and the waits on dead nodes passed the list's 600 s); a ctl call to a node that ended returns at once.
import argparse, os, re, socket, subprocess, sys, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 5, 'o'): print('SKIP: the kept port needs mt-node v9.5o (this is %s)' % (BIN_V,)); sys.exit(0)
DHTP, UDP0, CTL0 = 41801, 41820, 41860
MAP0, MAP_TO = 41840, 41839   # (round 357) A's local map port (MAP0 + its idx) and the port B allows (nothing listens there)
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'keepport-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []; BY_CTL = {}
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)
    e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'a'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p)
    if '--ctl' in args: BY_CTL[int(args[args.index('--ctl') + 1].rsplit(':', 1)[1])] = p
    return p
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0
    for _ in range(40):
        p = BY_CTL.get(port)
        if (p is not None and p.poll() is not None) or time.time() > t_end: return ''   # (round 357) its process ended, or 10 s of refused connects
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except OSError: return ''
        finally: s.close()
    return ''
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def key(tag):
    k = os.path.join(OUT, tag + '.x25519'); pub = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]; return k, pub
def ports(ctlp):
    l = next((x for x in ctl(ctlp, 'status').splitlines() if x.startswith('PORTS ')), '')
    m = re.search(r'first=(\d+)', l); k = re.search(r'kept=(\d+)', l); return (int(m.group(1)) if m else -1, int(k.group(1)) if k else -1)
def up(ctlp, name): return any(l.startswith('SESSION ' + name + ' ') and ': up |' in l for l in ctl(ctlp, 'status').splitlines())

def pair_case(tag, idx, env_a):
    ka, pa = key(tag + 'a'); kb, pb = key(tag + 'b')
    open(os.path.join(OUT, tag + 'a.peers'), 'w').write('b %s\n' % pb); open(os.path.join(OUT, tag + 'b.peers'), 'w').write('a %s\n' % pa)
    def node(side, k, peers, me, peer, ip, i, env):
        return start([BIN, '--udp', str(UDP0 + i), '--ctl', '127.0.0.1:%d' % (CTL0 + i), '--bind', ip, '--keys', k, '--peers', peers, '--relay-offer', 'off', '--stun', 'none',
                      '--dht-boot', '127.0.0.1:%d' % DHTP, '--seek', '%s %s %s %s' % (tag, me, peer, ('map 127.0.0.1:%d=%d' % (MAP0 + i, MAP_TO)) if side == 'a' else ('allow %d' % MAP_TO))],
                     os.path.join(OUT, '%s%s.out' % (tag, side)), dict({'MTL_TEST_PUBLIC': '1', 'MTL_TEST': '1'}, **env))
    pA = node('a', ka, os.path.join(OUT, tag + 'a.peers'), 'a', 'b', '127.0.0.%d' % (61 + idx), idx, env_a)
    pB = node('b', kb, os.path.join(OUT, tag + 'b.peers'), 'b', 'a', '127.0.0.%d' % (71 + idx), idx + 1, {})
    t1, _ = wait(lambda: up(CTL0 + idx, tag), 60)
    first0, kept0 = ports(CTL0 + idx); pf = ka + '.port'
    t2, _ = wait(lambda: os.path.exists(pf), 70)
    line = open(pf).read() if os.path.exists(pf) else ''
    pA.kill(); time.sleep(1.5)
    pA2 = node('a', ka, os.path.join(OUT, tag + 'a.peers'), 'a', 'b', '127.0.0.%d' % (61 + idx), idx, env_a)
    t3, _ = wait(lambda: up(CTL0 + idx, tag), 60)
    first1, kept1 = ports(CTL0 + idx)
    log = open(os.path.join(OUT, tag + 'a.out'), errors='replace').read()
    for p in (pA2, pB):
        try: p.kill()
        except Exception: pass
    return t1, first0, kept0, t2, line, t3, first1, kept1, log

start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
time.sleep(0.7)
want = lambda c: not ONLY or c in ONLY
try:
    if want('KP1'):
        t1, f0, k0, t2, line, t3, f1, k1, log = pair_case('kp1', 0, {'MTL_TEST_OPEN': '1'})
        check('KP1', t1 is not None and t2 is not None and line.startswith('DNPORT1 %d open ' % f0) and t3 is not None and f1 == f0 and k1 == f0 and 'kept from the last run' in log,
              'up %s s; .port after %s s: %r; restarted: up %s s, first %d -> %d, kept=%d' % (t1, t2, line.strip(), t3, f0, f1, k1))
    if want('KP2'):
        t1, f0, k0, t2, line, t3, f1, k1, log = pair_case('kp2', 4, {})
        check('KP2', t1 is not None and t2 is None and not line and f1 != f0 and k1 == 0,
              'up %s s; no .port in 70 s (%r); restarted: first %d -> %d, kept=%d' % (t1, line.strip(), f0, f1, k1))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
