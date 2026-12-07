# v9.3e (docs\link-path-spec.md 8d "The relay's front door", open item B.33, round 303): every member relays when a
# pair needs it, so its relay must not be a tool against itself or others. An open member (outside every home, at
# 127.0.0.30) relays for a pair behind two symmetric routers (the pair is given the member's address with --relay, so
# nothing waits on the DHT); floods come from 127.0.0.10 and up (on Windows the whole 127/8 answers without setup).
#   RD1 no load: the pair registers through the door, no cookie reply, its transfer whole
#   RD2 random-mac1 registrations, 2,000 a second for 5 s: counted as mac1_bad, no X25519 for them (RF-I1), the pair whole
#   RD3 right-mac1 registrations from 50 false sources for 8 s (the relay's key is public); the pair's client restarted
#       at second 2: cookie replies sent, the X25519s at most the load line's plus the pair's own (RF-I2), the client's
#       registration taken again (live) within 5 s of its start, the pair up through the relay again (a timing case)
#   RD4 the old binary (--old) as the client with the new relay, and as the relay with the new client: whole (RF-I6)
#   RD5 short key questions, 1,000 a second for 5 s from one source: at most 6 answers to it; a padded question gets an
#       answer of its own size with the door's flag (RF-I3)
#   (RF-I5, a cookie reply opens only with its own mac1: the selftest's RD; a reply cannot be replayed from outside the
#   emulation without the relay's own address and port.)
#   python test_relaydoor.py BIN [--old ..\out\mt-node-v93d.exe] [--only RD1,RD3] [--runs 1] [--cap 60]
import argparse, hashlib, os, re, socket, struct, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'out', 'mt-node-v93d.exe'))
ap.add_argument('--only', default=''); ap.add_argument('--runs', type=int, default=1); ap.add_argument('--cap', type=float, default=60.0)
A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
ECHO, DHTP, STUNP, NB, UDP0, CTL0, MAP0 = 30580, 46961, 3548, 46100, 46200, 46300, 46400   # below 49152, outside 41xxx (B.31)
M_IP = '127.0.0.30'
TYPES = {'symmetric': dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0)}
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'relaydoor-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None)
    for k in list(e):
        if k.startswith('MTL_TEST_RELAY_') or k == 'MTL_RELAY_REG_LOAD': e.pop(k)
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
        except OSError: time.sleep(0.05)
    return ''
def line(port, start_): return next((l for l in ctl(port, 'status').splitlines() if l.startswith(start_)), '')
def sess(port): return line(port, 'SESSION lab ')
def rline(port): return line(port, 'relay: ')
def rnum(l, k):
    m = re.search(r'\b%s=(-?[\d.]+)' % k, l)
    return float(m.group(1)) if m else -1.0
def wait(get, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = get()
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.2)
    return None, get()
up = lambda l: ': up |' in l and 'sealed=yes' in l
def transfer(port, seconds, size, gap, least):   # there and back through an echo: whole and in order
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False
    c.settimeout(30); sent = bytearray(); got = bytearray()
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = (hashlib.sha256(str(k).encode()).digest() * (size // 32 + 1))[:size]; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(gap)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < 40: time.sleep(0.1)
    c.close(); th.join(2)
    return bytes(got) == bytes(sent) and len(sent) >= least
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
def F(n): return os.path.join(HERE, 'rd_' + n)
def make_key(n, b=None):   # (public key, device id)
    for f in (F(n), F(n) + '.relays'):
        if os.path.exists(f): os.remove(f)
    out = subprocess.run([b or BIN, '--make-keys', F(n)], capture_output=True, text=True, cwd=HERE).stdout
    return out.split('public key ')[1].split()[0], out.split('device id ')[1].split()[0]
def check(name, ok, detail=''):
    RES.append((name, bool(ok))); print('%-4s %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)

class Case:
    def __init__(s, name, k):
        s.name, s.k, s.mine, s.t0 = name, k, [], time.time()
        s.out = os.path.join(OUT, name); os.makedirs(s.out, exist_ok=True)
        s.run([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], 'dht.out'); time.sleep(0.5)
    def run(s, args, out, env=None):
        p = start(args, os.path.join(s.out, out), env); s.mine.append(p); return p
    def natbox(s, home, kind):
        args = [sys.executable, 'natbox.py', '--home', str(home), '--inside', str(NB + home), '--life', '120', '--log', os.path.join(s.out, 'natbox-%d.log' % home)]
        for k, v in TYPES[kind].items(): args += ['--' + k, str(v)]
        return s.run(args, 'natbox-%d.out' % home)
    def node(s, i, tag, home, seeks=(), extra=(), env=None, b=None, n_out=0):   # home None: outside every home, at M_IP
        udp, c = UDP0 + 10 * s.k + i, CTL0 + 10 * s.k + i
        args = [b or BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--bind', M_IP if home is None else '127.%d.0.2' % home, '--keys', F('%s_%s' % (s.name, tag)), '--peers', F('%s_p%s' % (s.name, tag))] + list(extra)
        for q in seeks: args += ['--seek', q]
        e = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'} if home is None else {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home)}
        e.update(env or {})
        p = s.run(args, '%s%s.out' % (tag, '' if n_out == 0 else '-%d' % n_out), e); return c, udp, p
    def member(s, b=None):   # M: keys, one partner's key on file (a node needs one), no seek, never --relay-serve
        pub, _ = make_key('%s_m' % s.name, b); px, _ = make_key('%s_mx' % s.name, b)
        open(F('%s_pm' % s.name), 'w').write('x %s\n' % px)
        c, udp, p = s.node(0, 'm', None, b=b); return c, udp, pub
    def pair(s, i, ha, hb, target, relay, b=None):   # a pair behind two symmetric routers, given the member as its relay
        ta, tb = 'a%d' % i, 'b%d' % i
        pa, ida = make_key('%s_%s' % (s.name, ta), b); pb, idb = make_key('%s_%s' % (s.name, tb), b)
        open(F('%s_p%s' % (s.name, ta)), 'w').write('b %s\n' % pb); open(F('%s_p%s' % (s.name, tb)), 'w').write('a %s\n' % pa)
        for h in (ha, hb): s.natbox(h, 'symmetric')
        time.sleep(0.4); lp = MAP0 + 10 * s.k + i; ex = ['--relay', relay]
        cb, _, qb = s.node(i + 1, tb, hb, seeks=['lab b a allow %d' % target], extra=ex, b=b); time.sleep(0.3)
        sa = ['lab a b map 127.0.0.1:%d=%d' % (lp, target)]
        ca, _, qa = s.node(i, ta, ha, seeks=sa, extra=ex, b=b)
        return dict(ca=ca, cb=cb, lp=lp, ta=ta, tb=tb, qa=qa, i=i, ha=ha, sa=sa, ex=ex, b=b)
    def restart_a(s, p, n):   # the pair's a: killed, started again on the same keys and ports
        try: p['qa'].kill()
        except Exception: pass
        time.sleep(0.5)
        _, _, q = s.node(p['i'], p['ta'], p['ha'], seeks=p['sa'], extra=p['ex'], b=p['b'], n_out=n); p['qa'] = q
    def keep(s, name, port): open(os.path.join(s.out, 'status-%s.txt' % name), 'w').write(ctl(port, 'status'))
    def close(s):
        for p in s.mine:
            try: p.kill()
            except Exception: pass
        time.sleep(0.3)

def now_ms(): return int(time.time() * 1000)
def reg_flood(target, seconds, relay_pk=None, sources=1, rate=2000):   # registrations with a fresh time: random mac1, or a right one for relay_pk
    k1 = hashlib.blake2b(b'MTR3 mac1' + bytes.fromhex(relay_pk), digest_size=32).digest() if relay_pk else None
    socks = []
    for j in range(sources):
        q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); q.bind(('127.0.0.%d' % (10 + j), 0)); socks.append(q)
    t0 = time.time(); n = 0
    while time.time() - t0 < seconds:
        body = b'MTR3R' + os.urandom(32 + 16) + struct.pack('<Q', now_ms()) + os.urandom(16)
        m1 = hashlib.blake2b(body, digest_size=16, key=k1).digest() if k1 else os.urandom(16)
        try: socks[n % sources].sendto(body + m1 + bytes(16), target)
        except OSError: pass
        n += 1
        if n % 50 == 0: time.sleep(max(0, n / rate - (time.time() - t0)))
    for q in socks: q.close()
    return n
via_of = lambda udp: 'relay:%s:%d' % (M_IP, udp)

def rd1():
    c = Case('rd1', 1)
    try:
        m, mudp, _ = c.member(); p = c.pair(1, 71, 72, ECHO, '%s:%d' % (M_IP, mudp))
        ta, la = wait(lambda: sess(p['ca']), lambda l: up(l) and via_of(mudp) in l, A.cap)
        tr = transfer(p['lp'], 4, 1024, 0.01, 100000) if ta is not None else False
        l = rline(m)
        check('RD1 no load: the pair up through the member, its transfer whole, no cookie reply, no mac1 refused', ta is not None and tr and rnum(l, 'door_c_sent') == 0 and rnum(l, 'door_mac1_bad') == 0 and rnum(l, 'door_dh') >= 1,
              '(up %s s, transfer %s; door_c_sent %d door_mac1_bad %d door_dh %d)' % (ta, tr, rnum(l, 'door_c_sent'), rnum(l, 'door_mac1_bad'), rnum(l, 'door_dh')))
        c.keep('m', m)
    finally: c.close()

def rd2():
    c = Case('rd2', 2)
    try:
        m, mudp, _ = c.member(); p = c.pair(1, 73, 74, ECHO, '%s:%d' % (M_IP, mudp))
        ta, _ = wait(lambda: sess(p['ca']), lambda l: up(l) and via_of(mudp) in l, A.cap)
        l0 = rline(m); n = reg_flood((M_IP, mudp), 5.0) if ta is not None else 0
        time.sleep(0.5); l1 = rline(m); tr = transfer(p['lp'], 3, 1024, 0.01, 50000) if ta is not None else False
        bad, dh = rnum(l1, 'door_mac1_bad') - rnum(l0, 'door_mac1_bad'), rnum(l1, 'door_dh') - rnum(l0, 'door_dh')
        check('RD2 random-mac1 registrations: each refused by mac1, no X25519 for them (RF-I1), the pair whole', ta is not None and bad >= 0.9 * n and dh <= 4 and tr,
              '(sent %d, door_mac1_bad +%d, door_dh +%d, transfer %s)' % (n, bad, dh, tr))
        c.keep('m', m)
    finally: c.close()

def rd3(run=1):
    c = Case('rd3-%d' % run, 3)
    try:
        m, mudp, mpk = c.member(); p = c.pair(1, 75, 76, ECHO, '%s:%d' % (M_IP, mudp))
        ta, _ = wait(lambda: sess(p['ca']), lambda l: up(l) and via_of(mudp) in l, A.cap)
        if ta is None: check('RD3 the pair up before the flood', False, ''); return
        l0 = rline(m); res = {}
        th = threading.Thread(target=lambda: res.setdefault('n', reg_flood((M_IP, mudp), 8.0, mpk, sources=50))); th.start()
        time.sleep(2.0); c.restart_a(p, 1); t_start = time.time()
        live = '%s:%d(live)' % (M_IP, mudp)
        t_live, rl = wait(lambda: line(p['ca'], 'RELAYS '), lambda l: live in l, 15)
        la_c = rline(p['ca'])
        th.join(); l1 = rline(m)
        t_up, la = wait(lambda: sess(p['ca']), lambda l: up(l) and via_of(mudp) in l, A.cap)
        dh, cs = rnum(l1, 'door_dh') - rnum(l0, 'door_dh'), rnum(l1, 'door_c_sent') - rnum(l0, 'door_c_sent')
        check('RD3 right-mac1 registrations from 50 false sources: cookie replies, X25519s within the load line and the pair\'s own (RF-I2)', cs >= 50 and dh <= 50 + 4,
              '(sent %s, door_c_sent +%d, door_dh +%d)' % (res.get('n'), cs, dh))
        check('RD3 the client restarted under the flood: its registration taken again within 5 s (a cookie reply, then mac2), the pair up again', t_live is not None and t_live <= 5.0 and rnum(la_c, 'door_c_got') >= 1 and t_up is not None,
              '(live after %s s, its door_c_got %d, up %s s later)' % (t_live, rnum(la_c, 'door_c_got'), t_up))
        c.keep('m', m); c.keep('a', p['ca'])
    finally: c.close()

def rd4():
    for tag, mb, pb in (('rd4a', BIN, OLD), ('rd4b', OLD, BIN)):
        c = Case(tag, 4)
        try:
            m, mudp, _ = c.member(b=mb); p = c.pair(1, 77, 78, ECHO, '%s:%d' % (M_IP, mudp), b=pb)
            ta, la = wait(lambda: sess(p['ca']), lambda l: up(l) and via_of(mudp) in l, A.cap)
            tr = transfer(p['lp'], 3, 1024, 0.01, 50000) if ta is not None else False
            check('RD4 %s: the %s as the relay, the %s as the pair: up through it, whole (RF-I6)' % (tag, 'new' if mb == BIN else 'old', 'old' if pb == OLD else 'new'), ta is not None and tr, '(up %s s, transfer %s)' % (ta, tr))
            c.keep('m', m)
        finally: c.close()

def rd5():
    c = Case('rd5', 5)
    try:
        m, mudp, _ = c.member(); time.sleep(2.0)
        q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); q.bind(('127.0.0.10', 0)); q.settimeout(0.2); got = []
        stop = [False]
        def rx():
            while not stop[0]:
                try: d, _ = q.recvfrom(2048); got.append(len(d))
                except OSError: pass
        th = threading.Thread(target=rx); th.start()
        l0 = rline(m); t0 = time.time(); n = 0
        while time.time() - t0 < 5.0:
            q.sendto(b'MTR3K', (M_IP, mudp)); n += 1
            if n % 50 == 0: time.sleep(max(0, n / 1000 - (time.time() - t0)))
        time.sleep(1.0); short = list(got); got.clear()
        q.sendto(b'MTR3K' + bytes(32) + b'\x01', (M_IP, mudp)); time.sleep(1.5); stop[0] = True; th.join(); q.close()
        l1 = rline(m); lim = rnum(l1, 'door_k_limited') - rnum(l0, 'door_k_limited')
        check('RD5 short key questions from one source: at most 6 answers to it, the rest limited (RF-I3)', len(short) <= 6 and all(x == 37 for x in short) and lim >= n - 6,
              '(sent %d, answers %d %s, door_k_limited +%d)' % (n, len(short), sorted(set(short)), lim))
        check('RD5 a padded key question: an answer of its own size, 38 bytes, with the door\'s flag', got == [38], '(answers %s)' % got)
        c.keep('m', m)
    finally: c.close()

open(os.path.join(HERE, 'fake_dht.log'), 'w').close()
echo_srv(ECHO)
start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
time.sleep(0.5)
try:
    for name, fn in (('RD1', rd1), ('RD2', rd2), ('RD3', rd3), ('RD4', rd4), ('RD5', rd5)):
        if ONLY and name not in ONLY: continue
        for k in range(A.runs if name == 'RD3' else 1):
            try: fn(k + 1) if name == 'RD3' else fn()
            except Exception as e: check('%s ran to its end' % name, False, '(%s: %s)' % (type(e).__name__, e))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
print('== %d of %d checks pass (out: %s)' % (sum(1 for _, ok in RES if ok), len(RES), OUT), flush=True)
if RES and all(ok for _, ok in RES): print('ALL PASS', flush=True)   # (run_list's rule: round 307 marked 8 of 8 FAIL without it)
sys.exit(0 if RES and all(ok for _, ok in RES) else 1)
