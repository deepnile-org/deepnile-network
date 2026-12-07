# mt-node v8.5's IPv6 paths (docs\link-path-spec.md section 12). A pair that needs the relay over IPv4 (A behind a symmetric
# router, B behind a port-restricted one: no direct IPv4 path can exist), both also on IPv6 behind a home firewall each
# (fw6net.py: apdf, no translation):
#   1 up through the relay, then the IPv6 path nominated by both sides and the relay left within 60 s (P-I7)
#   2 a transfer intact on it; the IPv6 counters moving on both sides
#   3 B started again with a new IPv6 address: up again, and on IPv6 again within 60 s
#   4 a pair where only one side has IPv6 (C: MTL_NO_V6): as v8.4, the relay; no IPv6 candidate taken (V6-I3)
#   --flood (v9.5o, link-path-spec 18a's "A live pair's stand-in is never pushed out", V6-I7; the audit's finding 14): only
#     this part: b's home firewall lets anything in (eif); a-b up on IPv6; for 30 s a third process sends b MTL3-prefixed
#     frames from 6,000 ports of one IPv6 host: the pair stays up on IPv6 at every 1 s look, b's fail= does not rise, its
#     fresh pool holds at most 1,024 and pushed some out, a transfer intact after (NEEDS v9.5o: run_list's `ipv6flood`;
#     written 19 Nov, NOT RUN)
#   python test_ipv6.py BIN [--cap 60] [--flood]
import argparse, hashlib, ipaddress, os, re, socket, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--cap', type=float, default=60.0)
ap.add_argument('--flood', action='store_true')   # v9.5o (V6-I7): only the flood part
A = ap.parse_args()
BIN = os.path.abspath(A.bin)
HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, RELAYP, FW6P = 30510, 46911, 3508, 48300, 47300
TYPES = {'symmetric': dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
         'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0)}
HOMES = {'a': (61, 'symmetric'), 'b': (62, 'port-restricted'), 'c': (63, 'port-restricted')}
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'ipv6-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None)
    for k in ('MTL_FW6', 'MTL_TEST_V6', 'MTL_NO_V6'): e.pop(k, None)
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
def sess(port, name):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('SESSION %s ' % name): return l
    return ''
def v6line(port):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('IPV6 '): return l
    return ''
def num(l, k):
    m = re.search(r'\b%s=(\d+)' % k, l); return int(m.group(1)) if m else -1
up = lambda l: ': up |' in l and 'sealed=yes' in l
on_v6 = lambda l: ' nom=first>240.' in l   # the nominated path: a stand-in of an IPv6 endpoint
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
def F(n): return os.path.join(HERE, 'v6t_' + n)
def make_key(n):
    if os.path.exists(F(n)): os.remove(F(n))
    out = subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout
    return out.split('public key ')[1].split()[0]
def check(name, ok, detail=''):
    RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)

echo_srv(ECHO)
start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
for nm, (h, t) in HOMES.items():
    args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47100 + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
    for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
    start(args, os.path.join(OUT, 'natbox-%d.out' % h))
start([sys.executable, 'fw6net.py', '--port', str(FW6P), '--fw', 'fd00:61::/32=apdf,fd00:62::/32=%s,fd00:63::/32=apdf' % ('eif' if A.flood else 'apdf'), '--log', os.path.join(OUT, 'fw6.log')], os.path.join(OUT, 'fw6.out'))   # (v9.5o: b's home open to anyone in --flood)
make_key('relay')
start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 100), '--keys', F('relay'), '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], os.path.join(OUT, 'relay.out'), {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1'})
pk = {n: make_key(n) for n in ('a', 'b', 'c')}
open(F('pa'), 'w').write('b %s\nc %s\n' % (pk['b'], pk['c'])); open(F('pb'), 'w').write('a %s\n' % pk['a']); open(F('pc'), 'w').write('a %s\n' % pk['a'])
SEEKS = {'a': ['sb a b map 127.0.0.1:31301=%d lz4' % ECHO, 'sc a c map 127.0.0.1:31302=%d lz4' % ECHO], 'b': ['sb b a allow %d' % ECHO], 'c': ['sc c a allow %d' % ECHO]}
CTL = {'a': 43301, 'b': 43302, 'c': 43303}; UDP = {'a': 42301, 'b': 42302, 'c': 42303}
V6 = {'a': 'fd00:61::2', 'b': 'fd00:62::2', 'c': None}
P = {}; n = [0]
def node(nm, v6=None):
    h = HOMES[nm][0]; n[0] += 1
    args = [BIN, '--udp', str(UDP[nm]), '--ctl', '127.0.0.1:%d' % CTL[nm], '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--relay', '127.0.0.1:%d' % RELAYP, '--bind', '127.%d.0.2' % h, '--keys', F(nm), '--peers', F('p' + nm)]
    for s in SEEKS[nm]: args += ['--seek', s]
    env = {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + h)}
    if v6: env.update({'MTL_FW6': '127.0.0.1:%d' % FW6P, 'MTL_TEST_V6': v6})
    else: env['MTL_NO_V6'] = '1'
    P[nm] = start(args, os.path.join(OUT, '%s-%d.out' % (nm, n[0])), env)
time.sleep(0.8)
try:
  if A.flood:   # v9.5o (V6-I7): only the flood part
    node('b', V6['b']); time.sleep(0.4); node('a', V6['a'])
    t1, l = wait(CTL['a'], 'sb', lambda l: up(l) and on_v6(l), 2 * A.cap); check('F a-b up on IPv6', t1 is not None, '(%s s)' % t1)
    vb0 = v6line(CTL['b']); bport = num(vb0, 'port'); fb0 = num(vb0, 'fail'); stop = threading.Event(); sent = [0]
    def flood():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); src = ipaddress.IPv6Address('fd00:66::9').packed; dst = ipaddress.IPv6Address(V6['b']).packed; i = 0; t0 = time.time()
        while not stop.is_set() and time.time() - t0 < 30:
            pt = 1000 + i % 6000; i += 1
            s.sendto(b'NB6' + src + pt.to_bytes(2, 'big') + dst + bport.to_bytes(2, 'big') + b'MTL3J' + os.urandom(20), ('127.0.0.1', FW6P)); sent[0] += 1
            if i % 50 == 0: time.sleep(0.05)
    th = threading.Thread(target=flood, daemon=True); th.start(); off = 0; looks = 0; t0 = time.time()
    while time.time() - t0 < 30:
        looks += 1; l = sess(CTL['a'], 'sb')
        if not (up(l) and on_v6(l)): off += 1
        time.sleep(1.0)
    stop.set(); th.join(2); vb = v6line(CTL['b'])
    check('F the pair stayed up on IPv6 through the flood (V6-I7)', looks > 20 and off == 0, '(%d of %d looks off IPv6; %d frames sent)' % (off, looks, sent[0]))
    check('F the flood reached b and filled only its fresh pool', num(vb, 'v6_fresh_out') > 0 and 0 < num(vb, 'v6_fresh') <= 1024, '(v6_fresh %d, v6_fresh_out %d, v6_refused %d)' % (num(vb, 'v6_fresh'), num(vb, 'v6_fresh_out'), num(vb, 'v6_refused')))
    check('F b\'s sends to its pair never failed (fail= unchanged)', num(vb, 'fail') == fb0, '(%d -> %d)' % (fb0, num(vb, 'fail')))
    check('F a transfer intact after it', transfer(31301))
  else:
      for nm in ('b', 'c'): node(nm, V6[nm]); time.sleep(0.4)
      node('a', V6['a'])
      t1, l = wait(CTL['a'], 'sb', up, A.cap); check('1 a-b up and sealed (through the relay first)', t1 is not None, '(%s s)' % t1)
      t2, l = wait(CTL['a'], 'sb', lambda l: up(l) and on_v6(l), A.cap); lb = sess(CTL['b'], 'sb')
      check('1 the IPv6 path nominated by a, the relay left', t2 is not None and 'via=relay' not in l, '(%s s; %s)' % (t2, l[l.find(' nom='):].split()[0] if ' nom=' in l else '?'))
      t2b, lb = wait(CTL['b'], 'sb', lambda l: up(l) and on_v6(l), A.cap)
      check('1 ... and by b', t2b is not None, '(%s s)' % t2b)
      va0, vb0 = v6line(CTL['a']), v6line(CTL['b'])
      check('2 a transfer intact on IPv6', transfer(31301))
      va1, vb1 = v6line(CTL['a']), v6line(CTL['b'])
      check('2 the IPv6 counters moved on both sides', num(va1, 'out') > num(va0, 'out') and num(vb1, 'in') > num(vb0, 'in'), '(a out %d->%d, b in %d->%d)' % (num(va0, 'out'), num(va1, 'out'), num(vb0, 'in'), num(vb1, 'in')))
      open(os.path.join(OUT, 'status-2-a.txt'), 'w').write(ctl(CTL['a'], 'status')); open(os.path.join(OUT, 'status-2-b.txt'), 'w').write(ctl(CTL['b'], 'status'))
      P['b'].kill(); time.sleep(1.5); node('b', 'fd00:62::3')
      t3, l = wait(CTL['a'], 'sb', lambda l: up(l) and on_v6(l) and resets(l) > 0, A.cap)
      check('3 b with a new IPv6 address: up again and on IPv6', t3 is not None, '(%s s)' % t3)
      check('3 a transfer intact after it', t3 is not None and transfer(31301))
      t4, lc = wait(CTL['a'], 'sc', up, A.cap); lc2 = sess(CTL['c'], 'sc')
      check('4 a-c (c without IPv6) up, through the relay, not on IPv6 (V6-I3)', t4 is not None and not on_v6(lc) and not on_v6(lc2) and v6line(CTL['c']).startswith('IPV6 none'), '(%s s)' % t4)
      check('4 a transfer intact on it', t4 is not None and transfer(31302))
      open(os.path.join(OUT, 'status-4-a.txt'), 'w').write(ctl(CTL['a'], 'status'))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('v6t_'):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys)
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
