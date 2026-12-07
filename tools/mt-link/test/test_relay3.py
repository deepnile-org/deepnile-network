# docs\link-path-spec.md section 8c (open item B.21): the relay keeps one registration per PAIR, so one device with two
# partners is served for both. A: ONE node with two partners (B, C); A behind a symmetric router, B and C each behind a
# port-restricted one: no direct path can exist (the matrix, round 203b), so the relay must carry both pairs.
#   1 both pairs up and sealed, both through the relay
#   2 data through both pairs at the same time, intact
#   3 B restarted while A-C carries data: A-C's data intact, its resets unchanged (R-I1); A-B up again through the relay
#   python test_relay3.py BIN [--cap 60]
# (run on v8.2b first: there the registrations overwrite each other and one pair must starve)
import argparse, hashlib, os, socket, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--cap', type=float, default=60.0)
A = ap.parse_args()
BIN = os.path.abspath(A.bin)
HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, RELAYP = 30500, 46901, 3498, 48100
TYPES = {'symmetric': dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
         'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0)}
HOMES = {'a': (51, 'symmetric'), 'b': (52, 'port-restricted'), 'c': (53, 'port-restricted')}
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'relay3-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=HERE); procs.append(p); return p
def ctl(port, line):
    for _ in range(30):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def sess(port, name):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('SESSION %s ' % name): return l
    return ''
up = lambda l: ': up |' in l and 'sealed=yes' in l
relayed = lambda l: 'via=relay' in l or 'relay:' in l
def resets(l):
    try: return int(l.split('resets=')[1].split()[0])
    except Exception: return -1
def wait(port, name, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = sess(port, name)
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.25)
    return None, sess(port, name)
def transfer(port, seconds=3):
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False
    c.settimeout(20); sent = bytearray(); got = bytearray()
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = hashlib.sha256(str(k).encode()).digest() * 64; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.005)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < 20: time.sleep(0.1)
    c.close(); th.join(2)
    return bytes(got) == bytes(sent) and len(sent) > 50000
class Bg:
    def __init__(s, port, seconds): s.r = None; s.t = threading.Thread(target=lambda: setattr(s, 'r', transfer(port, seconds))); s.t.start()
    def result(s): s.t.join(90); return bool(s.r)
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(16)
    def run():
        while True:
            c, _ = srv.accept()
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    c.sendall(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
def F(n): return os.path.join(HERE, 'r3_' + n)
def make_key(n):
    if os.path.exists(F(n)): os.remove(F(n))
    out = subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout
    return out.split('public key ')[1].split()[0]
def check(name, ok, detail=''):
    RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)

echo_srv(ECHO)
dht = start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun = start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
for nm, (h, t) in HOMES.items():
    args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47100 + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
    for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
    start(args, os.path.join(OUT, 'natbox-%d.out' % h))
kr = F('relay'); make_key('relay')
start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 100), '--keys', kr, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], os.path.join(OUT, 'relay.out'), {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
pk = {n: make_key(n) for n in ('a', 'b', 'c')}
open(F('pa'), 'w').write('b %s\nc %s\n' % (pk['b'], pk['c'])); open(F('pb'), 'w').write('a %s\n' % pk['a']); open(F('pc'), 'w').write('a %s\n' % pk['a'])
SEEKS = {'a': ['rb a b map 127.0.0.1:31201=%d lz4' % ECHO, 'rc a c map 127.0.0.1:31202=%d lz4' % ECHO], 'b': ['rb b a allow %d' % ECHO], 'c': ['rc c a allow %d' % ECHO]}
CTL = {'a': 43201, 'b': 43202, 'c': 43203}; UDP = {'a': 42201, 'b': 42202, 'c': 42203}
P = {}; n = [0]
def node(nm):
    h = HOMES[nm][0]; n[0] += 1
    args = [BIN, '--udp', str(UDP[nm]), '--ctl', '127.0.0.1:%d' % CTL[nm], '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--relay', '127.0.0.1:%d' % RELAYP, '--bind', '127.%d.0.2' % h, '--keys', F(nm), '--peers', F('p' + nm)]
    for s in SEEKS[nm]: args += ['--seek', s]
    P[nm] = start(args, os.path.join(OUT, '%s-%d.out' % (nm, n[0])), {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + h)})
time.sleep(0.8)
try:
    for nm in ('b', 'c', 'a'): node(nm); time.sleep(0.4)
    tb, lb = wait(CTL['a'], 'rb', up, A.cap); tc, lc = wait(CTL['a'], 'rc', up, A.cap)
    check('1 both pairs up and sealed', tb is not None and tc is not None, '(a-b %s s, a-c %s s)' % (tb, tc))
    check('1 both through the relay (no direct path can exist here)', relayed(lb) and relayed(lc), '(a-b %s / a-c %s)' % ('relay' if relayed(lb) else 'not', 'relay' if relayed(lc) else 'not'))
    b1 = Bg(31201, 4); b2 = Bg(31202, 4); r1 = b1.result(); r2 = b2.result()
    check('2 data through both pairs at once, intact', r1 and r2, '(a-b %s, a-c %s)' % (r1, r2))
    open(os.path.join(OUT, 'status-2-a.txt'), 'w').write(ctl(CTL['a'], 'status')); open(os.path.join(OUT, 'status-2-relay.txt'), 'w').write(ctl(RELAYP + 100, 'status'))
    r0 = resets(sess(CTL['a'], 'rc')); bg = Bg(31202, 8); time.sleep(1)
    P['b'].kill(); time.sleep(1.5); node('b')
    t3, l3 = wait(CTL['a'], 'rb', lambda l: up(l) and resets(l) > 0, A.cap)
    ok_c = bg.result(); same = resets(sess(CTL['a'], 'rc')) == r0
    check('3 A-C untouched while B restarted (R-I1): its data intact, its resets unchanged', ok_c and same, '(data %s, resets same %s)' % (ok_c, same))
    check('3 A-B up again through the relay, a transfer intact', t3 is not None and transfer(31201), '(%s s)' % t3)
    open(os.path.join(OUT, 'status-3-a.txt'), 'w').write(ctl(CTL['a'], 'status')); open(os.path.join(OUT, 'status-3-relay.txt'), 'w').write(ctl(RELAYP + 100, 'status'))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('r3_'):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys)
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
