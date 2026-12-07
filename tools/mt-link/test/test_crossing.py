# v9.0 (open item B.30, docs\link-security-spec.md 9b): two first messages that cross.
#   X1 two v9.0 nodes started at once with no glare window (MTL_TEST_GLARE_WINDOW_S=0: both answer each other), ten
#      times with fresh keys (either key the lower): up within 3 s every time, a transfer intact
#   X2 a v9.0 node and a v8.6d node started at once, ten times, the old one on either side: up within 10 s every time
#      (round 271's CK4 case: 3 of 11 over 10 s on v8.9)
#   python test_crossing.py BIN [--old out\mt-node-v86d.exe] [--runs 10]
import argparse, hashlib, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'out', 'mt-node-v86d.exe'))
ap.add_argument('--runs', type=int, default=10); A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old); HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, HOME, LANP, MAPP = 30840, 47241, 3838, 74, 42521, 31521
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'crossing-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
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
        except OSError: time.sleep(0.05)
    return ''
def sess(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('SESSION lab ')), '')
up = lambda l: ': up |' in l and 'sealed=yes' in l
def wait_up(port, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if up(sess(port)): return round(time.time() - t0, 1)
        time.sleep(0.1)
    return None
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
def transfer(port, seconds=1):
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
    c.close(); th.join(2); return bytes(got) == bytes(sent) and len(sent) > 20000
def F(n): return os.path.join(HERE, 'xk_' + n)
def keys():
    pk = {}
    for r in ('pc', 'mac'):
        for f in (F(r), F(r) + '.%s.partners' % r, F(r) + '.relays'):
            if os.path.exists(f): os.remove(f)
        pk[r] = subprocess.run([BIN, '--make-keys', F(r)], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
    open(F('p_pc'), 'w').write('mac %s\n' % pk['mac']); open(F('p_mac'), 'w').write('pc %s\n' % pk['pc'])
    return pk
def node(role, host, ctlp, binary, tag, env):
    seek = ('lab mac pc allow %d lan %d' % (ECHO, LANP)) if role == 'mac' else ('lab pc mac map 127.0.0.1:%d=%d lan %d' % (MAPP, ECHO, LANP))
    args = [binary, '--udp', str(LANP), '--ctl', '127.0.0.1:%d' % ctlp, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--bind', '127.%d.0.%d' % (HOME, host), '--keys', F(role), '--peers', F('p_' + role), '--seek', seek]
    e = {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + HOME), 'MTL_NO_HOME': '1', 'MTL_NO_V6': '1'}; e.update(env)
    return start(args, os.path.join(OUT, '%s.out' % tag), e)
def check(name, ok, detail=''): RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
echo_srv(ECHO)
start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
start([sys.executable, 'natbox.py', '--home', str(HOME), '--inside', str(47100 + HOME), '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--bcast', '1', '--lan', '1',
       '--log', os.path.join(OUT, 'natbox.log')], os.path.join(OUT, 'natbox.out'))
time.sleep(0.8)
try:
    for label, mode in (('X1', 'new'), ('X2', 'old')):
        times, ok_t, kept = [], 0, 0
        for i in range(A.runs):
            pk = keys(); old_side = ('pc' if i % 2 == 0 else 'mac') if mode == 'old' else None
            env = {'MTL_TEST_GLARE_WINDOW_S': '0'} if mode == 'new' else {}
            M = node('mac', 3, 43522, OLD if old_side == 'mac' else BIN, '%s-%d-mac' % (label, i), env)
            P = node('pc', 2, 43521, OLD if old_side == 'pc' else BIN, '%s-%d-pc' % (label, i), env)
            t = wait_up(43521, 20); times.append(t)
            tr = transfer(MAPP) if t is not None else False
            ok_t += tr
            for f in ('%s-%d-mac' % (label, i), '%s-%d-pc' % (label, i)):
                kept += open(os.path.join(OUT, f + '.out'), encoding='utf-8', errors='replace').read().count('keep ours pending')
            for p in (M, P):
                try: p.kill()
                except Exception: pass
            time.sleep(1.5)
        bound = 3 if mode == 'new' else 10
        good = all(t is not None and t <= bound for t in times) and ok_t == A.runs
        check('%s %s: up within %d s every time, a transfer intact' % (label, 'two v9.0 nodes, no glare window' if mode == 'new' else 'a v9.0 node and a v8.6d node', bound), good,
              '(up in %s s; transfers %d of %d; "keep ours pending" %d times)' % (times, ok_t, A.runs, kept))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('xk_'):
            try: os.remove(os.path.join(HERE, f))
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
