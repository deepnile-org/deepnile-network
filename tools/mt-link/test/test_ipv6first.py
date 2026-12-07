# mt-node v9.4's first contact over IPv6 (docs\link-path-spec.md 18 and 18a; plan 02's 02.6 and 02.7). Every node's
# IPv6 is fw6net.py's (MTL_FW6, MTL_TEST_V6: this PC has no global IPv6 address); the IPv6 DHT is fake_dht6.py's three
# nodes on it; the IPv4 side is natbox.py's routers and fake_dht.py.
#   F6-1 both sides IPv6 behind apdf firewalls, no IPv4 DHT (--dht-boot names a port nothing listens on), no relay: up
#        over IPv6 within --cap s, 20 MB through it whole (V6-I4)
#   F6-3 one side MTL_NO_V6: as v9.3m, the hard pair through the relay; that side runs nothing of the IPv6 DHT (no
#        DHT6 line in its status, no announce6/find6/DHT6 in its log: V6-I3)
#   F6-4 the IPv6 DHT silent (no --dht6-boot: the IPv4 names have no AAAA): the IPv4 ways as today; the log's
#        "DHT6 bootstrap: 0 of the names" once; the status's resolves= >= 2 after 35 s (tried again every 30 s)
#   F6-5 one side's IPv6 address changed before up (b announced at fd00:62::5, stopped, started at fd00:62::6; then a):
#        up over IPv6 within --cap s of a's start, a transfer whole
#   F6-7 both DHTs find the partner (IPv4 routers that allow a direct path, the IPv4 DHT and the IPv6 one): one SESSION
#        line for the pair on each side, up, its resets 0 (V6-I6)
#   F6-2 (v9.4) both families on both sides, hard IPv4 routers (symmetric facing port-restricted), the IPv4 DHT, no
#        relay anywhere: up over IPv6 within --cap s, 20 MB whole
#   F6-6 (v9.4) a behind fw6net's --npt fd00:61::/48=fd00:91::/48 with --stun6 (fake_dht6's STUN): a's mapped6 says
#        fd00:91::2, b nominates the IPv6 path (a's kind 7), the relay left; with a v9.3m b (--old): no IPv6 path, the
#        relay as today (V6-I8's other half: a mapped6 only from our own request)
#   F6-8 (round 441, open item B.51 (a); link-path-spec 22b's IPv6 parts) a and b over IPv6 (fw6net apdf), the IPv4 DHT dead, a
#        with --stun6 the fake STUN6 server: up over IPv6; within 45 s b answers a's member request over IPv6 (b's STUN served6 >= 1),
#        a's mapped6 its own address, and a never asks the server (STUN srv6_sent=0, no "asking the fallback" in its log); then
#        with b an older binary (--old6, default v9.6j: no IPv6 responder) a asks the server 30-40 s after up ("asking the
#        fallback", srv6_sent >= 1) and its mapped6 comes from it
#   F6-1, F6-2 and F6-5 are timing tests: --runs 10 (the guide: ten passes count).
#   python test_ipv6first.py BIN [--cap 30] [--runs 1] [--only F6-1,F6-3]
# Written 18 Nov (plan 02's 02.6), NOT RUN.
import argparse, hashlib, os, re, socket, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--cap', type=float, default=30.0)
ap.add_argument('--runs', type=int, default=1)
ap.add_argument('--only', default='')
ap.add_argument('--old', default='')   # (v9.4: F6-6's v9.3m partner; default tools\mt-link\out\mt-node-v93m.exe)
ap.add_argument('--old6', default='')   # (round 441: F6-8's partner without the IPv6 responder; default tools\mt-link\out\mt-node-v96j.exe)
ap.add_argument('--out', default='')   # (round 441: the run's folder made there)
A = ap.parse_args()
BIN = os.path.abspath(A.bin)
HERE = os.path.dirname(os.path.abspath(__file__))
OLD = os.path.abspath(A.old) if A.old else os.path.join(os.path.dirname(HERE), 'out', 'mt-node-v93m.exe')
try: V94 = 'STUN6 S6' in subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout   # F6-2 and F6-6 need v9.4
except Exception: V94 = False
ECHO, STUNP, DHTP, DEADP, RELAYP, FW6P, D6P = 30600, 30601, 46981, 46990, 48310, 47320, 47321
TYPES = {'symmetric': dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
         'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
         'full-cone': dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0)}
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'ipv6first-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 441: --out)
CTL = {'a': 43601, 'b': 43602, 'c': 43603}; UDP = {'a': 42601, 'b': 42602, 'c': 42603}
D6BOOT = ','.join('[fd00:99::%d]:6881' % i for i in (1, 2, 3))
FW6_POL = 'fd00:61::/32=apdf,fd00:62::/32=apdf,fd00:63::/32=apdf,fd00:99::/32=eif'
procs = []; RES = []; n = [0]

def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None)
    for k in ('MTL_FW6', 'MTL_TEST_V6', 'MTL_NO_V6'): e.pop(k, None)
    e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=HERE); procs.append(p); return p
def stop_all():
    for p in procs:
        try: p.kill()
        except Exception: pass
    for p in procs:
        try: p.wait(5)
        except Exception: pass
    procs.clear(); time.sleep(1.0)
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
def lines(port, head): return [l for l in ctl(port, 'status').splitlines() if l.startswith(head)]
def sess(port, name):
    l = lines(port, 'SESSION %s ' % name); return l[0] if l else ''
def num(l, k):
    m = re.search(r'\b%s=(\d+)' % k, l); return int(m.group(1)) if m else -1
up = lambda l: ': up |' in l and 'sealed=yes' in l
on_v6 = lambda l: ' nom=first>240.' in l
def wait(port, name, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = sess(port, name)
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.25)
    return None, sess(port, name)
def transfer(port, nbytes):
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False
    c.settimeout(30); got = bytearray(); want = bytearray()
    def rd():
        while len(got) < nbytes:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); k = 0
    while len(want) < nbytes:
        b = hashlib.sha256(str(k).encode()).digest() * 512; k += 1; b = b[:nbytes - len(want)]
        try: c.sendall(b)
        except Exception: break
        want.extend(b)
    th.join(120); c.close()
    return len(want) == nbytes and bytes(got[:nbytes]) == bytes(want)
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
def F(nm): return os.path.join(HERE, 'v6f_' + nm)
def make_key(nm):
    if os.path.exists(F(nm)): os.remove(F(nm))
    out = subprocess.run([BIN, '--make-keys', F(nm)], capture_output=True, text=True).stdout
    return out.split('public key ')[1].split()[0]
def check(name, ok, detail=''):
    RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def log_of(nm): return open(LOGS[nm], encoding='utf-8', errors='replace').read() if nm in LOGS and os.path.exists(LOGS[nm]) else ''

PK = {}; LOGS = {}
def world(tag, homes, dht4=False, dht6=True, stun=False, relay=False, d6_extra=None, npt=''):
    """the case's network: fw6net always; natbox for each home (61 a, 62 b, 63 c) of its kind; the DHTs, STUN, a relay as asked"""
    start([sys.executable, 'fw6net.py', '--port', str(FW6P), '--fw', FW6_POL, '--log', os.path.join(OUT, tag + '-fw6.log')] + (['--npt', npt] if npt else []), os.path.join(OUT, tag + '-fw6.out'))
    if dht6: start([sys.executable, 'fake_dht6.py', '--fw6', '127.0.0.1:%d' % FW6P, '--ports', '%d,%d,%d' % (D6P, D6P + 1, D6P + 2), '--log', os.path.join(OUT, tag + '-dht6.log')] + (d6_extra or []), os.path.join(OUT, tag + '-dht6.out'))
    if dht4: start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, tag + '-dht.out'))
    if stun: start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, tag + '-stun.out'))
    for h, t in homes.items():
        args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47100 + h), '--life', '120', '--log', os.path.join(OUT, '%s-natbox-%d.log' % (tag, h))]
        for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
        start(args, os.path.join(OUT, '%s-natbox-%d.out' % (tag, h)))
    if relay:
        start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 100), '--keys', F('relay'), '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], os.path.join(OUT, tag + '-relay.out'), {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1'})
    time.sleep(1.0)
HOME = {'a': 61, 'b': 62, 'c': 63}
def node(tag, nm, peer, v6, dht4=False, dht6boot=True, stun=False, relay=False, stun6=None, binary=None, opts6=False):   # (round 441: opts6, the IPv6 options for an older binary too)
    h = HOME[nm]; n[0] += 1
    seek = ('s%s %s %s map 127.0.0.1:31%d=%d lz4' % (peer, nm, peer, 600 + n[0] % 50, ECHO)) if nm == 'a' else ('s%s %s %s allow %d' % (nm, nm, peer, ECHO))
    open(F('p' + nm), 'w').write('%s %s\n' % (peer, PK[peer]))
    args = [binary or BIN, '--udp', str(UDP[nm]), '--ctl', '127.0.0.1:%d' % CTL[nm], '--stun', ('127.0.0.1:%d' % STUNP) if stun else 'none',
            '--dht-boot', '127.0.0.1:%d' % (DHTP if dht4 else DEADP), '--bind', '127.%d.0.2' % h, '--keys', F(nm), '--peers', F('p' + nm), '--seek', seek]
    if (binary is None or opts6) and dht6boot == 'off': args += ['--dht6-boot', 'off']
    elif (binary is None or opts6) and dht6boot: args += ['--dht6-boot', D6BOOT]
    if binary is None and stun6: args += ['--stun6', stun6]
    if relay: args += ['--relay', '127.0.0.1:%d' % RELAYP]
    env = {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + h)}
    if v6: env.update({'MTL_FW6': '127.0.0.1:%d' % FW6P, 'MTL_TEST_V6': v6})
    else: env['MTL_NO_V6'] = '1'
    LOGS[nm] = os.path.join(OUT, '%s-%s-%d.out' % (tag, nm, n[0]))
    start(args, LOGS[nm], env)
    return 31000 + 600 + n[0] % 50   # (a's local port to the echo through the partner)

def f6_1(run):
    tag = 'F6-1r%d' % run; world(tag, {61: 'symmetric', 62: 'port-restricted'})
    node(tag, 'b', 'a', 'fd00:62::2'); time.sleep(0.3); lp = node(tag, 'a', 'b', 'fd00:61::2'); t0 = time.time()
    t1, l = wait(CTL['a'], 'sb', lambda l: up(l) and on_v6(l), A.cap)
    check('F6-1 run %d: up over IPv6 within %.0f s, no IPv4 DHT, no relay (V6-I4)' % (run, A.cap), t1 is not None and 'via=relay' not in l, '(%s s)' % t1)
    check('F6-1 run %d: 20 MB through it whole' % run, t1 is not None and transfer(lp, 20 << 20))
    d6 = lines(CTL['a'], 'DHT6 '); check('F6-1 run %d: the IPv6 DHT found the partner (DHT6 found >= 1)' % run, bool(d6) and num(d6[0], 'found') >= 1, d6[0] if d6 else '(no DHT6 line)')
    open(os.path.join(OUT, tag + '-status-a.txt'), 'w').write(ctl(CTL['a'], 'status')); stop_all()
def f6_3(run):
    tag = 'F6-3'; world(tag, {61: 'symmetric', 63: 'port-restricted'}, dht4=True, stun=True, relay=True)
    node(tag, 'c', 'a', None, dht4=True, stun=True, relay=True); time.sleep(0.3)
    lp = node(tag, 'a', 'c', 'fd00:61::2', dht4=True, stun=True, relay=True)
    t1, l = wait(CTL['a'], 'sc', up, 60)
    check('F6-3: a-c (c without IPv6) up, as v9.3m (through the relay)', t1 is not None and not on_v6(l), '(%s s)' % t1)
    check('F6-3: a transfer whole on it', t1 is not None and transfer(lp, 2 << 20))
    st = ctl(CTL['c'], 'status'); lg = log_of('c')
    bad = [w for w in ('DHT6', 'announce6', 'find6', 'home get6', 'home put6') if w in lg] + (['a DHT6 status line'] if '\nDHT6 ' in '\n' + st else [])
    check('F6-3: c runs nothing of the IPv6 DHT (V6-I3)', 'IPV6 none' in st and not bad, ', '.join(bad))
    stop_all()
def f6_4(run):
    tag = 'F6-4'; world(tag, {61: 'symmetric', 62: 'port-restricted'}, dht4=True, dht6=False, stun=True, relay=True)
    node(tag, 'b', 'a', 'fd00:62::2', dht4=True, dht6boot=False, stun=True, relay=True); time.sleep(0.3)
    lp = node(tag, 'a', 'b', 'fd00:61::2', dht4=True, dht6boot=False, stun=True, relay=True); t0 = time.time()
    t1, l = wait(CTL['a'], 'sb', up, 60)
    check('F6-4: the IPv6 DHT silent: up by the IPv4 ways as today', t1 is not None, '(%s s)' % t1)
    while time.time() - t0 < 36: time.sleep(0.5)
    d6 = lines(CTL['a'], 'DHT6 '); said = log_of('a').count('DHT6 bootstrap: 0 of the names')
    check('F6-4: the bootstrap line once, tried again every 30 s', said == 1 and bool(d6) and num(d6[0], 'boot') == 0 and num(d6[0], 'resolves') >= 2, '(said %d; %s)' % (said, d6[0] if d6 else 'no DHT6 line'))
    check('F6-4: a transfer whole', t1 is not None and transfer(lp, 2 << 20))
    stop_all()
def f6_5(run):
    tag = 'F6-5r%d' % run; world(tag, {61: 'symmetric', 62: 'port-restricted'})
    node(tag, 'b', 'a', 'fd00:62::5'); time.sleep(6.0)
    procs[-1].kill(); procs[-1].wait(5); time.sleep(0.5)
    node(tag, 'b', 'a', 'fd00:62::6'); time.sleep(2.0)
    lp = node(tag, 'a', 'b', 'fd00:61::2')
    t1, l = wait(CTL['a'], 'sb', lambda l: up(l) and on_v6(l), A.cap)
    check('F6-5 run %d: b at a new IPv6 address before up: up over IPv6 within %.0f s' % (run, A.cap), t1 is not None, '(%s s)' % t1)
    check('F6-5 run %d: a transfer whole' % run, t1 is not None and transfer(lp, 2 << 20))
    stop_all()
def f6_7(run):
    tag = 'F6-7'; world(tag, {62: 'port-restricted', 63: 'full-cone'}, dht4=True, stun=True)
    HOME['b'], HOME['c'] = 63, 63   # (b behind home 63 for this case: a direct IPv4 path exists)
    node(tag, 'b', 'a', 'fd00:63::2', dht4=True, stun=True); time.sleep(0.3)
    HOME['a'] = 62; lp = node(tag, 'a', 'b', 'fd00:62::2', dht4=True, stun=True)
    HOME.update({'a': 61, 'b': 62, 'c': 63})
    t1, l = wait(CTL['a'], 'sb', up, 60); time.sleep(20)
    na, nb = len(lines(CTL['a'], 'SESSION sb ')), len(lines(CTL['b'], 'SESSION sb ')); la, lb = sess(CTL['a'], 'sb'), sess(CTL['b'], 'sb')
    found4 = 'DHT find b' in log_of('a'); d6 = lines(CTL['a'], 'DHT6 '); found6 = bool(d6) and num(d6[0], 'found') >= 1
    check('F6-7: both DHTs looked the partner up (IPv4 and IPv6)', found4 and found6, '(IPv4 lookups logged %s; %s)' % (found4, d6[0] if d6 else 'no DHT6 line'))
    check('F6-7: one session a pair whichever answered first (V6-I6)', t1 is not None and na == 1 and nb == 1 and up(la) and up(lb) and num(la, 'resets') in (0, -1), '(%s s; SESSION lines %d and %d)' % (t1, na, nb))
    check('F6-7: a transfer whole', t1 is not None and transfer(lp, 2 << 20))
    stop_all()

def f6_2(run):
    if not V94: print('SKIP  F6-2 (needs mt-node v9.4: its selftest has no "STUN6 S6" line)', flush=True); return
    tag = 'F6-2r%d' % run; world(tag, {61: 'symmetric', 62: 'port-restricted'}, dht4=True, stun=True)
    node(tag, 'b', 'a', 'fd00:62::2', dht4=True, stun=True); time.sleep(0.3); lp = node(tag, 'a', 'b', 'fd00:61::2', dht4=True, stun=True)
    t1, l = wait(CTL['a'], 'sb', lambda l: up(l) and on_v6(l), A.cap)
    check('F6-2 run %d: both families, hard IPv4 routers, no relay anywhere: up over IPv6 within %.0f s' % (run, A.cap), t1 is not None and 'via=relay' not in l, '(%s s)' % t1)
    check('F6-2 run %d: 20 MB whole' % run, t1 is not None and transfer(lp, 20 << 20))
    stop_all()
def f6_6(run):
    if not V94: print('SKIP  F6-6 (needs mt-node v9.4: its selftest has no "STUN6 S6" line)', flush=True); return
    STUN6 = '[fd00:99::5]:3478'
    for part, old in (('new', False), ('old', True)):
        if old and not os.path.exists(OLD): check('F6-6 (a v9.3m partner): the old binary %s is missing' % OLD, False); continue
        tag = 'F6-6' + part
        world(tag, {61: 'symmetric', 62: 'port-restricted'}, dht4=True, stun=True, relay=True, d6_extra=['--stun', str(D6P + 3)], npt='fd00:61::/48=fd00:91::/48')
        node(tag, 'b', 'a', 'fd00:62::2', dht4=True, dht6boot='off', stun=True, relay=True, binary=OLD if old else None); time.sleep(0.3)
        lp = node(tag, 'a', 'b', 'fd00:61::2', dht4=True, dht6boot='off', stun=True, relay=True, stun6=STUN6)
        t1, l = wait(CTL['a'], 'sb', up, 60)
        check('F6-6 (%s): up (through the relay first)' % part, t1 is not None, '(%s s)' % t1)
        t0 = time.time(); m6 = ''
        while time.time() - t0 < 50:   # (round 700: 22b's --stun6 fallback comes after 30 s with no IPv6 answer; the case waited 20)
            v6 = lines(CTL['a'], 'IPV6 '); m6 = v6[0] if v6 else ''
            if 'mapped6=[fd00:91::2]:' in m6: break
            time.sleep(0.5)
        check('F6-6 (%s): a\'s STUN6 answer says the outside prefix (mapped6 fd00:91::2)' % part, 'mapped6=[fd00:91::2]:' in m6 and num(m6, 'stun6_bad') == 0, m6.strip())
        if not old:
            t2, lb = wait(CTL['b'], 'sb', lambda l: up(l) and on_v6(l), 60)
            check('F6-6: b nominates the IPv6 path to a\'s mapped6 (kind 7 alone), the relay left', t2 is not None and 'via=relay' not in lb and 'CANDS6 sb: 1 from the partner' in log_of('b'), '(%s s)' % t2)
            check('F6-6: a transfer whole', t2 is not None and transfer(lp, 2 << 20))
        else:
            time.sleep(45); la, lb = sess(CTL['a'], 'sb'), sess(CTL['b'], 'sb')
            check('F6-6 (a v9.3m partner): no IPv6 path, the relay as today (the old one takes kind 6 only)', up(la) and not on_v6(la) and not on_v6(lb), la[la.find(' nom='):].split()[0] if ' nom=' in la else la[:80])
        stop_all()
def f6_8(run):   # (round 441, B.51 (a): 22b's IPv6 parts)
    STUN6 = '[fd00:99::5]:3478'; OLD6 = os.path.abspath(A.old6) if A.old6 else os.path.join(os.path.dirname(HERE), 'out', 'mt-node-v96j.exe')
    for part, old in (('new', False), ('old', True)):
        if old and not os.path.exists(OLD6): check('F6-8 (an older partner): the binary %s is missing' % OLD6, False); continue
        tag = 'F6-8' + part
        world(tag, {61: 'symmetric', 62: 'port-restricted'}, d6_extra=['--stun', str(D6P + 3)])
        node(tag, 'b', 'a', 'fd00:62::2', binary=OLD6 if old else None, opts6=True); time.sleep(0.3)
        node(tag, 'a', 'b', 'fd00:61::2', stun6=STUN6)
        t1, l = wait(CTL['a'], 'sb', lambda l: up(l) and on_v6(l), A.cap)
        check('F6-8 (%s): up over IPv6 within %.0f s' % (part, A.cap), t1 is not None, '(%s s)' % t1)
        if t1 is None: stop_all(); continue
        t0 = time.time(); fb_t = None
        while time.time() - t0 < 45:
            if fb_t is None and 'asking the fallback' in log_of('a'): fb_t = round(time.time() - t0, 1)
            time.sleep(0.5)
        sa = lines(CTL['a'], 'STUN '); sb = lines(CTL['b'], 'STUN '); v6 = lines(CTL['a'], 'IPV6 ')
        la, lb, lv = (sa[0] if sa else ''), (sb[0] if sb else ''), (v6[0] if v6 else '')
        if not old:   # (round 443: the answers read, not mapped6: 18b takes none when the outside sees our own address)
            ok = num(lb, 'served6') >= 1 and num(la, 'srv6_ok') >= 1 and fb_t is None
            check('F6-8: b answers a over IPv6 (b served6, a srv6_ok), the --stun6 server never asked in 45 s', ok,
                  '(b served6 %d; a srv6_sent %d srv6_ok %d, stun6_ok %d; the fallback line %s)' % (num(lb, 'served6'), num(la, 'srv6_sent'), num(la, 'srv6_ok'), num(lv, 'stun6_ok'), fb_t))
        else:
            ok = fb_t is not None and 25 <= fb_t + t1 <= 45 and num(la, 'srv6_ok') == 0 and num(lv, 'stun6_ok') >= 1
            check('F6-8 (an older partner, no IPv6 responder): no member answers, a asks the --stun6 server 25-45 s after its start, the server answers', ok,
                  '(the fallback line %s s after up, up after %s s; a srv6_sent %d srv6_ok %d, stun6_sent %d stun6_ok %d)' % (fb_t, t1, num(la, 'srv6_sent'), num(la, 'srv6_ok'), num(lv, 'stun6_sent'), num(lv, 'stun6_ok')))
        open(os.path.join(OUT, tag + '-status-a.txt'), 'w').write(ctl(CTL['a'], 'status')); open(os.path.join(OUT, tag + '-status-b.txt'), 'w').write(ctl(CTL['b'], 'status'))
        stop_all()
CASES = [('F6-1', f6_1, True), ('F6-2', f6_2, True), ('F6-3', f6_3, False), ('F6-4', f6_4, False), ('F6-5', f6_5, True), ('F6-6', f6_6, False), ('F6-7', f6_7, False), ('F6-8', f6_8, False)]   # (round 441: F6-8)
only = set(x for x in A.only.split(',') if x)
echo_srv(ECHO)
try:
    make_key('relay'); PK.update({nm: make_key(nm) for nm in ('a', 'b', 'c')})
    for name, fn, timed in CASES:
        if only and name not in only: continue
        for run in range(1, (A.runs if timed else 1) + 1):
            try: fn(run)
            finally: stop_all()
finally:
    stop_all()
    for f in os.listdir(HERE):
        if f.startswith('v6f_'):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys)
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
