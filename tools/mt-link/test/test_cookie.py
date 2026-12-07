# v8.8: the cookie under load (docs\link-security-spec.md section 9a). Two nodes of one home (the LAN path).
#   CK1 no load: up and sealed; the first messages are 'J' and the partner is known to speak them
#   CK2 2000 random 'J's a second at the "mac" node for 3 s: every one dropped by mac1, no X25519 for them; a transfer intact
#   CK3 right-mac1 'J's from 50 false addresses (a sender that knows the public key) for 8 s, the "pc" node restarted
#       during it: cookies sent, no X25519 for the flood, the pc back (with its mac2) within 5 s
#   CK4 a v8.8 node with a v8.6d node, both ways: up within 10 s (the 'I' fallback)
#   CK5 a cookie reply that answers no first message of ours: refused, nothing else changes
#   python test_cookie.py BIN [--old out\mt-node-v86d.exe]
import argparse, hashlib, os, random, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'out', 'mt-node-v86d.exe')); A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old); HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, HOME, LANP, MAPP = 30540, 46941, 3538, 73, 42421, 31421
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'cookie-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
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
def ck(port):   # the node's cookie counters
    l = sess(port); i = l.find(' | cookie '); d = {}
    for w in (l[i + 10:].split(' | ')[0].split() if i >= 0 else []):
        if '=' in w: k, v = w.split('=', 1); d[k] = int(v) if v.isdigit() else v
    return d
up = lambda l: ': up |' in l and 'sealed=yes' in l
def wait(port, pred, cap=30):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(sess(port)): return round(time.time() - t0, 1)
        time.sleep(0.25)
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
def F(n): return os.path.join(HERE, 'ck_' + n)
def make_key(n):
    if os.path.exists(F(n)): os.remove(F(n))
    return subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
def check(name, ok, detail=''): RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def flood(target, seconds, pk=None, sources=1, rate=2000):   # 'J's: random (pk None) or with a right mac1 for pk
    k1 = hashlib.blake2b(b'MTL3 mac1' + bytes.fromhex(pk), digest_size=32).digest() if pk else None
    socks = []
    for i in range(sources):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.%d' % (10 + i), 0)); socks.append(s)
    t0 = time.time(); n = 0
    while time.time() - t0 < seconds:
        body = b'MTL3J' + os.urandom(4 + 32 + 48 + 16 + 8)
        if k1: body += hashlib.blake2b(body, digest_size=16, key=k1).digest() + bytes(16)
        else: body += os.urandom(32)
        try: socks[n % sources].sendto(body, target)
        except OSError: pass
        n += 1
        if n % 50 == 0: time.sleep(max(0, n / rate - (time.time() - t0)))
    for s in socks: s.close()
    return n
echo_srv(ECHO)
start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
start([sys.executable, 'natbox.py', '--home', str(HOME), '--inside', str(47100 + HOME), '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--bcast', '1', '--lan', '1',
       '--log', os.path.join(OUT, 'natbox.log')], os.path.join(OUT, 'natbox.out'))
pk = {r: make_key(r) for r in ('pc', 'mac')}
open(F('p_pc'), 'w').write('mac %s\n' % pk['mac']); open(F('p_mac'), 'w').write('pc %s\n' % pk['pc'])
n = [0]
def node(role, host, ctlp, binary=None):
    n[0] += 1
    seek = ('lab mac pc allow %d lan %d' % (ECHO, LANP)) if role == 'mac' else ('lab pc mac map 127.0.0.1:%d=%d lan %d lz4' % (MAPP, ECHO, LANP))
    args = [binary or BIN, '--udp', str(LANP), '--ctl', '127.0.0.1:%d' % ctlp, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--bind', '127.%d.0.%d' % (HOME, host), '--keys', F(role), '--peers', F('p_' + role), '--seek', seek]
    p = start(args, os.path.join(OUT, '%s-%d.out' % (role, n[0])), {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + HOME), 'MTL_NO_HOME': '1', 'MTL_NO_V6': '1'}); p.out = os.path.join(OUT, '%s-%d.out' % (role, n[0])); return p
def first_sock(p, host):   # the node's public mapping of its first socket (the home router is full cone here: anyone may send)
    for _ in range(40):
        m = re.findall(r'MAPPED (127\.0\.0\.\d+):(\d+)', open(p.out, encoding='utf-8', errors='replace').read())
        if m: return (m[-1][0], int(m[-1][1]))
        time.sleep(0.25)
    return None
time.sleep(0.8)
try:
    M = node('mac', 3, 43422); time.sleep(0.5); P = node('pc', 2, 43421)
    t1 = wait(43421, up); a, b = ck(43421), ck(43422); MAC = first_sock(M, 3)
    check('CK1 no load: up and sealed with \'J\' first messages', t1 is not None and (a.get('j_in', 0) + b.get('j_in', 0)) > 0 and 'yes' in (a.get('peer_j'), b.get('peer_j')), '(%s s; pc %s; mac %s)' % (t1, a, b))
    b0 = ck(43422); sent = flood(MAC, 3); b1 = ck(43422)
    check('CK2 random \'J\'s: dropped by mac1, no X25519 for them; a transfer intact', b1.get('mac1_bad', 0) - b0.get('mac1_bad', 0) >= sent * 0.9 and b1.get('dh', 0) - b0.get('dh', 0) <= 2 and transfer(MAPP),
          '(%d sent, mac1_bad +%d, dh +%d)' % (sent, b1.get('mac1_bad', 0) - b0.get('mac1_bad', 0), b1.get('dh', 0) - b0.get('dh', 0)))
    b0 = ck(43422); res = {}
    th = threading.Thread(target=lambda: res.update(n=flood(MAC, 8, pk['mac'], 50))); th.start(); time.sleep(1.0)
    P.kill(); time.sleep(0.5); tk = time.time(); P = node('pc', 2, 43421)
    t3 = wait(43421, up, 15); t3 = round(time.time() - tk, 1) if t3 is not None else None
    th.join(); b1 = ck(43422)
    real = 20 + 3   # (9a.2) the first MTL_HS_LOAD (20) first messages of a second are taken before the load is seen; the pc's own handshakes a few more
    check('CK3 a flood of right-mac1 \'J\'s from 50 addresses: cookies, no X25519 for the flood, the restarted pc back within 5 s',
          t3 is not None and t3 <= 5 and b1.get('c_sent', 0) - b0.get('c_sent', 0) > 0 and b1.get('dh', 0) - b0.get('dh', 0) <= real and b1.get('mac2_ok', 0) - b0.get('mac2_ok', 0) >= 1,
          '(%s sent; back in %s s; c_sent +%d, dh +%d, mac2_ok +%d)' % (res.get('n'), t3, b1.get('c_sent', 0) - b0.get('c_sent', 0), b1.get('dh', 0) - b0.get('dh', 0), b1.get('mac2_ok', 0) - b0.get('mac2_ok', 0)))
    a0 = ck(43421)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.9', 0))
    for _ in range(20): s.sendto(b'MTL3C' + os.urandom(4 + 24 + 32), first_sock(P, 2))
    s.close(); time.sleep(0.5); a1 = ck(43421)
    check('CK5 a cookie reply for no first message of ours: refused, the link as it was', a1.get('c_got', 0) == a0.get('c_got', 0) and a1.get('c_bad', 0) - a0.get('c_bad', 0) >= 1 and up(sess(43421)) and transfer(MAPP),
          '(c_bad +%d)' % (a1.get('c_bad', 0) - a0.get('c_bad', 0)))
    M.kill(); time.sleep(1.5); M = node('mac', 3, 43422, OLD); t4a = wait(43421, lambda l: up(l) and 'resets=0' not in l, 20)
    P.kill(); M.kill(); time.sleep(1.5); M = node('mac', 3, 43422); P = node('pc', 2, 43421, OLD); t4b = wait(43422, up, 20)
    check('CK4 with a v8.6d node, both ways: up within 10 s', t4a is not None and t4a <= 10 and t4b is not None and t4b <= 10, '(the mac old: %s s; the pc old: %s s)' % (t4a, t4b))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('ck_'):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys)
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
