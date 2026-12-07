# v9.3f (docs\link-security-spec.md 9c; decision 93; plan 02's 02.5): the network's minimum-version statement on the link.
# Two nodes in one home (a full-cone router, as test_cookie.py's CK1); statements made by tools\mt-dir\out\mt-card.exe
# "minver make" with a release key this test makes (never a real one); every node is given that key (MTL_RELEASE_KEY).
#   T-MV1 A holds a statement (minimum 1, its deadline past), B none: after up B holds it (its file written), a transfer whole
#   T-MV2 a cut statement (A) and one another key signed (B): ignored and counted, nothing held, the session up (MV-I1)
#   T-MV3 the deadline past, B at protocol 0 (MTL_TEST_PV): A's goodbye, A's log names the version, B's own log says it
#         is below, B still runs; A answers B nothing for the hold (MTL_TEST_MV_HOLD_S 20); B again at 1: up after it
#   T-MV4 B the older binary (--old: no frame): the deadline ahead: up, and A logs B as protocol 0 after 30 s, nothing
#         refused (MV-I4); the deadline past: A's goodbye 30 s after up
#   T-MV5 B holds a higher sequence with a lower minimum: A refuses it (counted), keeps its own (MV-I2)
#   T-MV6 (v9.3g, round 305) both current, both holding a statement past its deadline: B restarts (the same keys), and
#         new keys every 15 s (MTL_REKEY_S): up again, and 40 s later still up on both sides, no goodbye and nobody
#         judged protocol 0 (v9.3f sent its frame once per run: a restarted partner judged it 0 after 30 s)
#   python test_minver.py BIN [--old ..\out\mt-node-v93e.exe] [--only T-MV1,T-MV3] [--out DIR]
# Round 700: --out DIR (the run's folder made there, its keys and statements in it); T-MV3 reads B's "below" line up to 3 s after
# A's goodbye (it read it at the same instant); v9.7m sends A's F_MINVER before the goodbye (link-security-spec 9c, MV-L1's order).
import argparse, hashlib, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'out', 'mt-node-v93e.exe'))
ap.add_argument('--only', default=''); ap.add_argument('--out', default=''); A = ap.parse_args()   # (round 700: --out, the run's folder made there)
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old); HERE = os.path.dirname(os.path.abspath(__file__))
CARD = os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe')
ECHO, DHTP, STUNP, HOME, LANP, MAPP = 30590, 46991, 3598, 79, 42441, 31441
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'minver-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 700: --out)
procs = []; RES = []
def want(n): return not A.only or n in A.only.split(',')
def check(name, ok, detail=''): RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None)
    for k in ('MTL_RELEASE_KEY', 'MT_BLOCK_RELEASE_KEY', 'MTL_TEST_PV', 'MTL_TEST_MV_HOLD_S'): e.pop(k, None)
    e.update(env or {})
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
def sess(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('SESSION lab ')), '')
def mvline(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('minver: ')), '')
up = lambda l: ': up |' in l and 'sealed=yes' in l
def wait(fn, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = fn()
        if v: return round(time.time() - t0, 1), v
        time.sleep(0.25)
    return None, fn()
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
def transfer(port, seconds=2):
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
    c.close(); th.join(2); return bytes(got) == bytes(sent) and len(sent) > 50000
def F(n): return os.path.join(OUT, 'mv_' + n)   # (round 700: in the run's folder, not tools\)
def make_key(n):
    for f in (F(n), F(n) + '.relays'):
        if os.path.exists(f): os.remove(f)
    return subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
def stmt(name, keyfile, seq, mn, deadline):   # a statement in hex in F(name); returns the release key's hex
    out = subprocess.run([CARD, 'minver', 'make', keyfile, F(name), str(seq), str(mn), str(deadline)], capture_output=True, text=True).stdout
    return out.split('release key ')[1].split()[0]
def fresh(name, text=''):   # a node's statement file: empty (none held) or given
    p = F(name)
    with open(p, 'w') as f: f.write(text)
    return p
def log(p): return open(p.out, encoding='utf-8', errors='replace').read()
n_ = [0]
def node(role, host, ctlp, mvfile=None, env=None, binary=None):
    n_[0] += 1; b = binary or BIN
    seek = ('lab mac pc allow %d lan %d' % (ECHO, LANP)) if role == 'mac' else ('lab pc mac map 127.0.0.1:%d=%d lan %d lz4' % (MAPP, ECHO, LANP))
    args = [b, '--udp', str(LANP), '--ctl', '127.0.0.1:%d' % ctlp, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--bind', '127.%d.0.%d' % (HOME, host), '--keys', F(role), '--peers', F('p_' + role), '--seek', seek] + (['--minver', mvfile] if mvfile and b == BIN else [])
    e = {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + HOME), 'MTL_NO_HOME': '1', 'MTL_NO_V6': '1', 'MTL_RELEASE_KEY': REL, 'MTL_TEST_MV_HOLD_S': '20'}; e.update(env or {})
    out = os.path.join(OUT, '%s-%d.out' % (role, n_[0]))
    p = start(args, out, e); p.out = out; return p
def kill(*ps):
    for p in ps:
        try: p.kill()
        except Exception: pass
    time.sleep(0.6)

echo_srv(ECHO)
start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
start([sys.executable, 'natbox.py', '--home', str(HOME), '--inside', str(47100 + HOME), '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--bcast', '1', '--lan', '1',
       '--log', os.path.join(OUT, 'natbox.log')], os.path.join(OUT, 'natbox.out'))
pk = {r: make_key(r) for r in ('pc', 'mac')}
open(F('p_pc'), 'w').write('mac %s\n' % pk['mac']); open(F('p_mac'), 'w').write('pc %s\n' % pk['pc'])
RK, OK2 = F('release.key'), F('other.key')
for f in (RK, OK2):
    if os.path.exists(f): os.remove(f)
now = int(time.time())
REL = stmt('s_past', RK, 1, 1, 100)                  # minimum 1, its deadline long past
stmt('s_future', RK, 1, 1, now + 3600)               # the same minimum, its deadline an hour ahead
stmt('s_lower', RK, 2, 0, 100)                        # a higher sequence with a lower minimum (MV-I2)
stmt('s_other', OK2, 3, 1, 100)                       # another key's (MV-I1)
past = open(F('s_past')).read().strip()
time.sleep(0.8)
try:
    if want('T-MV1'):
        a = node('pc', 2, 43441, fresh('a1', past)); time.sleep(0.4); b = node('mac', 3, 43442, fresh('b1'))
        t, l = wait(lambda: (lambda x: x if up(x) else '')(sess(43441)), 30)
        t2, mb = wait(lambda: (lambda x: x if 'held seq=1' in x else '')(mvline(43442)), 15)
        fb = open(F('b1')).read().strip() if os.path.exists(F('b1')) else ''
        tr = transfer(MAPP) if t is not None else False
        check('T-MV1 a statement spreads over a session: B holds it, its file written, the transfer whole (MV-I5)', t is not None and t2 is not None and fb == past and tr,
              '(up %s s; B %s; B\'s file %s; transfer %s)' % (t, mb[:60], 'written' if fb == past else 'NOT', tr))
        kill(a, b)
    if want('T-MV2'):
        cut = past[:150]
        a = node('pc', 2, 43441, fresh('a2', cut)); time.sleep(0.4); b = node('mac', 3, 43442, fresh('b2', open(F('s_other')).read().strip()))
        t, l = wait(lambda: (lambda x: x if up(x) else '')(sess(43441)), 30); time.sleep(2)
        ma, mb = mvline(43441), mvline(43442)
        check('T-MV2 a cut statement and another key\'s: ignored and counted, nothing held, the session up (MV-I1)',
              t is not None and ma.startswith('minver: none') and mb.startswith('minver: none') and 'bad 0' not in mb, '(up %s s; A %s | B %s)' % (t, ma[:60], mb[:60]))
        kill(a, b)
    if want('T-MV3'):
        a = node('pc', 2, 43441, fresh('a3', past)); time.sleep(0.4); b = node('mac', 3, 43442, fresh('b3'), env={'MTL_TEST_PV': '0'})
        t_bye, _ = wait(lambda: 'goodbye; not answered' in log(a), 40)
        t_below, _ = wait(lambda: 'below the network\'s minimum' in log(b), 3); below_b = t_below is not None   # (round 700: up to 3 s after A's goodbye)
        time.sleep(6); still = b.poll() is None; held_off = not up(sess(43441))
        kill(b); b2 = node('mac', 3, 43442, fresh('b3b'))
        t_back, _ = wait(lambda: (lambda x: x if up(x) else '')(sess(43441)), 45)
        check('T-MV3 the deadline past, B at protocol 0: A\'s goodbye, B says it is below and runs on, A answers nothing for the hold; B at 1: up after it (MV-I3, MV-L1)',
              t_bye is not None and below_b and still and held_off and t_back is not None, '(goodbye after %s s; B below %s; B running %s; off during the hold %s; up again %s s later)' % (t_bye, below_b, still, held_off, t_back))
        kill(a, b2)
    if want('T-MV4'):
        a = node('pc', 2, 43441, fresh('a4', open(F('s_future')).read().strip())); time.sleep(0.4); b = node('mac', 3, 43442, binary=OLD)
        t, l = wait(lambda: (lambda x: x if up(x) else '')(sess(43441)), 30)
        t_note, _ = wait(lambda: 'PARTNER mac: protocol 0, the network\'s minimum 1 from' in log(a), 40)
        ok1 = t is not None and t_note is not None and up(sess(43441)) and 'goodbye' not in log(a)
        kill(a, b)
        a = node('pc', 2, 43441, fresh('a4b', past)); time.sleep(0.4); b = node('mac', 3, 43442, binary=OLD)
        t2, _ = wait(lambda: (lambda x: x if up(x) else '')(sess(43441)), 30)
        t_bye, _ = wait(lambda: 'goodbye; not answered' in log(a), 45)
        check('T-MV4 an older partner (no frame): the deadline ahead, up and logged as protocol 0, nothing refused (MV-I4); past: the goodbye about 30 s after up',
              ok1 and t2 is not None and t_bye is not None, '(ahead: up %s s, logged after %s s; past: up %s s, goodbye %s s later)' % (t, t_note, t2, t_bye))
        kill(a, b)
    if want('T-MV5'):
        a = node('pc', 2, 43441, fresh('a5', past)); time.sleep(0.4); b = node('mac', 3, 43442, fresh('b5', open(F('s_lower')).read().strip()))
        t, l = wait(lambda: (lambda x: x if up(x) else '')(sess(43441)), 30); time.sleep(3)
        ma = mvline(43441)
        check('T-MV5 a higher sequence with a lower minimum: refused and counted, the one held kept (MV-I2)', t is not None and 'seq=1' in ma and 'bad 0' not in ma and 'lower minimum' in log(a),
              '(up %s s; A %s)' % (t, ma[:70]))
        kill(a, b)
    if want('T-MV6'):
        rk = {'MTL_TEST': '1', 'MTL_REKEY_S': '15'}
        a = node('pc', 2, 43441, fresh('a6', past), env=rk); time.sleep(0.4); b = node('mac', 3, 43442, fresh('b6', past), env=rk)
        t, _ = wait(lambda: (lambda x: x if up(x) else '')(sess(43441)), 30)
        kill(b); b2 = node('mac', 3, 43442, fresh('b6b', past), env=rk)
        t2, _ = wait(lambda: (lambda x: x if up(x) and up(sess(43442)) else '')(sess(43441)), 45)
        time.sleep(40)
        ua, ub = up(sess(43441)), up(sess(43442)); la, lb = log(a), log(b2)
        bye = 'goodbye; not answered' in la or 'goodbye; not answered' in lb; zero = 'protocol 0' in la or 'protocol 0' in lb
        rek = la.count('new keys') + lb.count('new keys')
        check('T-MV6 both current, B restarts, new keys every 15 s: up again, still up 40 s later, no goodbye, nobody judged protocol 0',
              t is not None and t2 is not None and ua and ub and not bye and not zero,
              '(up %s s; again %s s after the restart; 40 s later A up %s, B up %s; goodbye %s; protocol 0 named %s; new keys %d)' % (t, t2, ua, ub, bye, zero, rek))
        kill(a, b2)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT), flush=True)
if RES and k == len(RES): print('ALL PASS', flush=True)   # (run_list's rule: round 307)
sys.exit(0 if RES and k == len(RES) else 1)
