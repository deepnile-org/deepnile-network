# Round 248b: the home network's broadcast (the seek's "lan PORT") still reaches the partner. Two nodes of one home
# whose router loops nothing back (hairpin 0) but lets the broadcast through (bcast 1) and the LAN's unicast (lan 1);
# the home record is off (MTL_NO_HOME), so the broadcast is the only way they can meet. (Round 248 found v8.5-v8.6c
# swallowing every broadcast hello as an IPv6 stand-in: 255.255.255.255 sat in 240.0.0.0/4.)
#   1 up and sealed within 30 s; 2 a transfer intact; 3 the mac side restarted: up again within 30 s
#   --echo (mt-node v9.3l, link-security-spec 8b; plan 02's 02.10 SE1): the router gives each node its own broadcast back
#   (natbox --bcast-echo 1, as a real stack does); 4 after 60 s both nodes count own_echo above 0, and hs_bad and the
#   cookie's mac1_bad stay 0 (SEC-I1). On a binary before v9.3l the same run says which counter the echo moved (the
#   test of the test: SE1's baseline), and 4 fails there.
#   python test_bcast.py BIN [--echo]
import argparse, hashlib, os, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--echo', action='store_true'); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, HOME, LANP = 30520, 46921, 3518, 71, 42401
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'bcast-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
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
def sess(port):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('SESSION lab '): return l
    return ''
up = lambda l: ': up |' in l and 'sealed=yes' in l
def wait(port, pred, cap=30):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(sess(port)): return round(time.time() - t0, 1)
        time.sleep(0.25)
    return None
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
def F(n): return os.path.join(HERE, 'bc_' + n)
def make_key(n):
    if os.path.exists(F(n)): os.remove(F(n))
    return subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
def check(name, ok, detail=''): RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
echo_srv(ECHO)
start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
start([sys.executable, 'natbox.py', '--home', str(HOME), '--inside', str(47100 + HOME), '--map', 'eim', '--filter', 'apdf', '--hairpin', '0', '--pp', '1', '--bcast', '1', '--lan', '1',
       '--log', os.path.join(OUT, 'natbox.log')] + (['--bcast-echo', '1'] if A.echo else []), os.path.join(OUT, 'natbox.out'))
pk = {r: make_key(r) for r in ('pc', 'mac')}
open(F('p_pc'), 'w').write('mac %s\n' % pk['mac']); open(F('p_mac'), 'w').write('pc %s\n' % pk['pc'])
n = [0]
def node(role, host, ctlp):
    n[0] += 1
    seek = ('lab mac pc allow %d lan %d' % (ECHO, LANP)) if role == 'mac' else ('lab pc mac map 127.0.0.1:31401=%d lan %d lz4' % (ECHO, LANP))
    args = [BIN, '--udp', str(LANP), '--ctl', '127.0.0.1:%d' % ctlp, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--bind', '127.%d.0.%d' % (HOME, host), '--keys', F(role), '--peers', F('p_' + role), '--seek', seek]
    return start(args, os.path.join(OUT, '%s-%d.out' % (role, n[0])), {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + HOME), 'MTL_NO_HOME': '1', 'MTL_NO_V6': '1'})
time.sleep(0.8)
try:
    M = node('mac', 3, 43402); time.sleep(0.5); P = node('pc', 2, 43401)
    t1 = wait(43401, up); check('1 up and sealed by the home network (the broadcast, then its unicast)', t1 is not None, '(%s s)' % t1)
    check('2 a transfer intact', t1 is not None and transfer(31401))
    M.kill(); time.sleep(1.5); M = node('mac', 3, 43402)
    t3 = wait(43401, lambda l: up(l) and 'resets=0' not in l); check('3 the mac side restarted: up again', t3 is not None, '(%s s)' % t3)
    if A.echo:   # SE1: our own broadcast come back is dropped before any check (SEC-I1)
        time.sleep(60); import re
        def cnt(port, k): m_ = re.search(r'\b%s=(\d+)' % k, sess(port)); return int(m_.group(1)) if m_ else -1
        vals = {(nm, k): cnt(pt, k) for nm, pt in (('pc', 43401), ('mac', 43402)) for k in ('own_echo', 'hs_bad', 'mac1_bad')}
        check('4 each node\'s own broadcast counted own_echo, never hs_bad nor mac1_bad (SEC-I1)', all(vals[(nm, 'own_echo')] > 0 and vals[(nm, 'hs_bad')] == 0 and vals[(nm, 'mac1_bad')] == 0 for nm in ('pc', 'mac')),
              ' '.join('%s.%s=%d' % (nm, k, v) for (nm, k), v in sorted(vals.items())))
    nb = open(os.path.join(OUT, 'natbox.log')).read().splitlines()[-1] if os.path.exists(os.path.join(OUT, 'natbox.log')) else ''
    print('   natbox: ' + ' '.join(x for x in nb.split() if x.startswith(('bcast=', 'lan=', 'hairpin_lost='))), flush=True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('bc_'):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys)
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
