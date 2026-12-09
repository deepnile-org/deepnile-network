# v9.2 (docs\link-path-spec.md section 8d): the relay on members, in the emulation. Nobody here is started with
# --relay-serve: a member M becomes a relay by its owner's offer and by being MEASURED reachable. Nodes with keys, each
# case with a fake DHT of its own (the relays' name starts empty), two STUN servers, homes behind natbox.py.
#   RO1 an open member (no router), the default offer: TRIAL, announced; a stranger registers: PROVED (and after a
#       proof's life with no new stranger: TRIAL again)
#   RO2 a member behind a port-restricted router: TRIAL, no stranger's packet arrives, NO; it announces no more; it
#       tries again after the wait
#   RO3 the offer off: no announce, a registration is not answered, nothing passed (RM1)
#   RO4 the point of it all: a pair no direct path can join (two hard routers) and an open member: the pair finds it
#       under the relays' name by itself and its data goes through it, whole and in order
#   RO5 the ceiling: two pairs at full speed through a member with offer 800: each carried between 300 and 460 kbit a
#       second over 20 s, the whole never over 800 in any second (RM3), both transfers whole
#   RO6 full: offer 128 (two pairs' floor): a third pair's registration is not answered, the first two go on (RM4)
#   RO7 the public address changes (the router's box started again: its mappings are new): TRIAL again
#   RO12 (round 977, lane L; link-path-spec 8d; v9.8z on; written, not run): RO5 with the member started with
#       --relay-window-mend (a pair's bucket Q/2 of its share deep): RO5's own checks (their lines still say RO5), the
#       status line's `bucket=half-q`, and `q_late` reported, to set beside RO5's of the same binary (--runs repeats it)
# The times are shortened by test switches, named: MTL_TEST_RELAY_TRIAL_S, MTL_TEST_RELAY_PROOF_S,
# MTL_TEST_RELAY_RETRY_S, MTL_TEST_RELAY_ANN_S (seconds). What RO5 measures is the member's own count of what it
# carried (its status), sampled by this test's clock: 10% is left for that clock in "any second"; the member's own
# highest second is checked with no margin but one packet. (The same arithmetic runs in --selftest on a clock of its own.)
#   python test_relayoffer.py BIN [--only RO1,RO5] [--cap 90] [--json out.json] [--member-bin BIN2]
# Its ports lie in 36000-36499 (below 49152, open item B.31; no other test of this folder uses them).
# Round 380's review (26 Nov, the manager): --member-bin, a lab diagnostic: the member M of the Case cases (RO1-RO6) runs
# BIN2 while every other node runs BIN (which binary's change moves RO5); the checks still follow BIN's version.
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); ap.add_argument('--cap', type=float, default=90.0); ap.add_argument('--json', default=''); ap.add_argument('--runs', type=int, default=1)
ap.add_argument('--member-bin', default='')
ap.add_argument('--out', default='')   # (round 440: --out, the run's folder made there)
A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
MBIN = os.path.abspath(A.member_bin) if A.member_bin else BIN
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout   # (v9.3's checks on v9.3 and later)
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2))) if _m else (0, 0)
_ml = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_VL = (int(_ml.group(1)), int(_ml.group(2)), _ml.group(3)) if _ml else (0, 0, '')   # (round 301b) the letter too
ECHO, SINK, DHTP, STUNP, NB, UDP0, CTL0, MAP0 = 36010, 36011, 36021, 36030, 36100, 36200, 36300, 36400
M_IP = '127.0.0.30'   # the open member's address: outside every home (no home has the number 30, 1 or 2)
TYPES = {   # the router matrix's (test_matrix.py)
    'full-cone':       dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'symmetric':       dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),   # two of them: no direct path, no search (test_birthday.py's BS2)
}
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'relayoffer-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 440: --out)
procs = []; RES = []; R = {}
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None)
    for k in list(e):
        if k.startswith('MTL_TEST_RELAY_'): e.pop(k)   # (each node gets only the switches its case names)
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
def line(port, start_):
    return next((l for l in ctl(port, 'status').splitlines() if l.startswith(start_)), '')
def sess(port): return line(port, 'SESSION lab ')
def rline(port): return line(port, 'relay: ')
def rstate(l): m = re.match(r'relay: (\w+)', l); return m.group(1) if m else ''
def rnum(l, k):
    m = re.search(r'\b%s=(-?[\d.]+)' % k, l)
    return float(m.group(1)) if m else -1.0
def rhead(l):   # (offer, pairs, over-ceiling drops)
    m = re.search(r'\(offer (\d+) kbit, pairs (\d+), over-ceiling drops (\d+)\)', l)
    return tuple(int(x) for x in m.groups()) if m else (-1, -1, -1)
def rwhy(l): return l.split(' why=', 1)[1].strip() if ' why=' in l else ''
def rpairs(text): return {m.group(1): int(m.group(2)) for m in re.finditer(r'^relay-pair (\S+) bytes=(\d+)', text, re.M)}
def wait(get, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = get()
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.25)
    return None, get()
up = lambda l: ': up |' in l and 'sealed=yes' in l
def resets(l):
    try: return int(l.split('resets=')[1].split()[0])
    except Exception: return -1
def log(path): return open(path, encoding='utf-8', errors='replace').read() if os.path.exists(path) else ''
def announces(ip, t0):   # the fake DHT's own record: when each announce from this address came (the test's clock and its own are one)
    ts = []
    for l in log(os.path.join(HERE, 'fake_dht.log')).splitlines():
        w = l.split()
        try:
            if len(w) >= 5 and w[2] == 'announce_peer' and w[3] == 'from' and w[4].rsplit(':', 1)[0] == ip and float(w[0]) >= t0: ts.append(float(w[0]))
        except ValueError: pass
    return ts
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
class Sink:   # the far end of a one-way transfer: how much came, and its hash in the order it came
    def __init__(s, port):
        s.n = 0; s.h = hashlib.sha256(); s.lock = threading.Lock()
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(4)
        def run():
            while True:
                c, _ = srv.accept(); threading.Thread(target=s.take, args=(c,), daemon=True).start()
        threading.Thread(target=run, daemon=True).start()
    def take(s, c):
        while True:
            try: d = c.recv(1 << 16)
            except OSError: break
            if not d: break
            with s.lock: s.n += len(d); s.h.update(d)
        c.close()
class Push:   # one way, as fast as the link takes it: `total` bytes; the socket stays open until the far end has them
    def __init__(s, port, total):
        s.sent = 0; s.h = hashlib.sha256(); s.ok = True
        try: s.c = socket.create_connection(('127.0.0.1', port), timeout=10); s.c.settimeout(180)
        except OSError: s.c = None; s.ok = False; return
        s.t = threading.Thread(target=s.run, args=(total,), daemon=True); s.t.start()
    def run(s, total):
        k = 0
        while s.sent < total:
            b = hashlib.sha256(str(k).encode()).digest() * 128; k += 1
            try: s.c.sendall(b)
            except Exception: s.ok = False; break
            s.h.update(b); s.sent += len(b)
    def close(s):
        if s.c: s.c.close()
def F(n): return os.path.join(HERE, 'ro_' + n)
def make_key(n):   # (public key, device id)
    for f in (F(n), F(n) + '.relays'):
        if os.path.exists(f): os.remove(f)
    out = subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True, cwd=HERE).stdout
    return out.split('public key ')[1].split()[0], out.split('device id ')[1].split()[0]
def check(name, ok, detail=''):
    RES.append((name, bool(ok))); print('%-4s %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)

class Case:
    def __init__(s, name, k):
        s.name, s.k, s.mine, s.t0, s.nb = name, k, [], time.time(), {}
        s.out = os.path.join(OUT, name); os.makedirs(s.out, exist_ok=True)
        s.run([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], 'dht.out'); time.sleep(0.5)
    def run(s, args, out, env=None):
        p = start(args, os.path.join(s.out, out), env); s.mine.append(p); return p
    def natbox(s, home, kind, **over):
        t = dict(TYPES[kind]); t.update(over)
        args = [sys.executable, 'natbox.py', '--home', str(home), '--inside', str(NB + home), '--life', '120', '--log', os.path.join(s.out, 'natbox-%d.log' % home)]
        for k, v in t.items(): args += ['--' + k, str(v)]
        s.nb[home] = s.run(args, 'natbox-%d.out' % home); return s.nb[home]
    def node(s, i, tag, home, seeks=(), extra=(), env=None):   # home None: outside every home, at M_IP
        udp, c = UDP0 + 10 * s.k + i, CTL0 + 10 * s.k + i
        args = [MBIN if tag == 'm' else BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--bind', M_IP if home is None else '127.%d.0.2' % home, '--keys', F('%s_%s' % (s.name, tag)), '--peers', F('%s_p%s' % (s.name, tag))] + list(extra)
        for q in seeks: args += ['--seek', q]
        e = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'} if home is None else {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home)}
        e.update(env or {})
        s.run(args, '%s.out' % tag, e); return c, udp
    def member(s, home=None, extra=(), env=None):   # M: keys, one partner's key on file (a node needs one), no seek, never --relay-serve
        make_key('%s_m' % s.name); pub, _ = make_key('%s_mx' % s.name)
        open(F('%s_pm' % s.name), 'w').write('x %s\n' % pub)
        return s.node(0, 'm', home, extra=extra, env=env)
    def stranger(s, i, home, kind='port-restricted'):   # a node that looks for a partner who is not there: it registers with every relay it finds
        make_key('%s_s%d' % (s.name, i)); pub, _ = make_key('%s_sx%d' % (s.name, i))
        open(F('%s_ps%d' % (s.name, i)), 'w').write('d %s\n' % pub)
        s.natbox(home, kind); time.sleep(0.4)
        return s.node(i, 's%d' % i, home, seeks=['lab s d allow %d' % ECHO])
    def pair(s, i, ha, hb, target, extra=()):   # a pair behind two hard routers: a listens on MAP0 + ..., b exposes `target`
        ta, tb = 'a%d' % i, 'b%d' % i
        pa, ida = make_key('%s_%s' % (s.name, ta)); pb, idb = make_key('%s_%s' % (s.name, tb))
        open(F('%s_p%s' % (s.name, ta)), 'w').write('b %s\n' % pb); open(F('%s_p%s' % (s.name, tb)), 'w').write('a %s\n' % pa)
        for h in (ha, hb): s.natbox(h, 'symmetric')
        time.sleep(0.4); lp = MAP0 + 10 * s.k + i
        cb, _ = s.node(i + 1, tb, hb, seeks=['lab b a allow %d' % target], extra=extra); time.sleep(0.3)
        ca, _ = s.node(i, ta, ha, seeks=['lab a b map 127.0.0.1:%d=%d' % (lp, target)], extra=extra)
        return dict(ca=ca, cb=cb, lp=lp, key='-'.join(x[:8] for x in sorted((ida, idb))), ta=ta, tb=tb)
    def announced(s, c, ip, cap=20):   # M in TRIAL and its announce taken by the fake DHT
        t, l = wait(lambda: rline(c), lambda l: rstate(l) == 'TRIAL' and rnum(l, 'announces') >= 1, cap)
        t2, _ = wait(lambda: announces(ip, s.t0), lambda a: len(a) >= 1, 10) if t is not None else (None, None)
        return t is not None and t2 is not None, l
    def keep(s, name, port):
        open(os.path.join(s.out, 'status-%s.txt' % name), 'w').write(ctl(port, 'status'))
    def close(s):
        for p in s.mine:
            try: p.kill()
            except Exception: pass
        time.sleep(0.3)

def ro1():
    c = Case('ro1', 1)
    try:
        m, mudp = c.member(env={'MTL_TEST_RELAY_TRIAL_S': '40', 'MTL_TEST_RELAY_PROOF_S': '15'})
        ok, l = c.announced(m, M_IP)
        check('RO1 an open member with the default offer: TRIAL, announced under the relays\' name', ok and rhead(l)[0] == 4000 and rnum(l, 'lab') == 0, l[:150])
        time.sleep(3); l = rline(m)
        check('RO1 no stranger yet: not proved (RM2)', rstate(l) == 'TRIAL' and rnum(l, 'proofs') == 0, l[:110])
        s1, _ = c.stranger(1, 61)
        t, l = wait(lambda: rline(m), lambda l: rstate(l) == 'PROVED', 30)
        check('RO1 a stranger registers: PROVED', t is not None and rnum(l, 'proofs') >= 1, '(%s s) %s' % (t, l[:110]))
        t, rl = wait(lambda: line(s1, 'RELAYS '), lambda l: '%s:%d(live)' % (M_IP, mudp) in l, 15)
        check('RO1 the stranger is served by it', t is not None, rl[:140])
        c.keep('m-proved', m)
        t, l = wait(lambda: rline(m), lambda l: rstate(l) == 'TRIAL' and rnum(l, 'trials') >= 2, 30)   # the same stranger registers on: it is no stranger any more
        check('RO1 a proof\'s life over with no new stranger: TRIAL again', t is not None, '(%s s) %s' % (t, l[:110]))
        c.keep('m-end', m)
    finally: c.close()

def ro2():
    c = Case('ro2', 2)
    try:
        c.natbox(62, 'port-restricted'); time.sleep(0.4)
        m, mudp = c.member(home=62, env={'MTL_TEST_RELAY_TRIAL_S': '12', 'MTL_TEST_RELAY_RETRY_S': '25', 'MTL_TEST_RELAY_ANN_S': '3'})
        ok, l = c.announced(m, '127.0.0.62')
        check('RO2 a member behind a port-restricted router: TRIAL, announced', ok, l[:110])
        s1, _ = c.stranger(1, 61)
        t, rl = wait(lambda: line(s1, 'RELAYS '), lambda l: '127.0.0.62:%d(?)' % mudp in l, 15)
        check('RO2 a stranger finds it and asks: nothing comes back', t is not None, rl[:140])
        t, l = wait(lambda: rline(m), lambda l: rstate(l) == 'NO', 25); t_no = time.time()
        check('RO2 no stranger\'s packet arrived: NO after the trial', t is not None and rnum(l, 'proofs') == 0 and 'without proof' in rwhy(l), '(%s s) %s' % (t, l[-120:]))
        a1 = rnum(l, 'announces'); time.sleep(10); l2 = rline(m); late = [x for x in announces('127.0.0.62', c.t0) if x > t_no + 1.0]
        check('RO2 it announces no more', rstate(l2) == 'NO' and rnum(l2, 'announces') == a1 and a1 >= 2 and not late, '(announces %d then %d; at the DHT after NO: %d)' % (a1, rnum(l2, 'announces'), len(late)))
        c.keep('m-no', m)
        t, l = wait(lambda: rline(m), lambda l: rstate(l) == 'TRIAL' and rnum(l, 'trials') >= 2, 30)
        check('RO2 it tries again after the wait', t is not None, '(%s s) %s' % (t, l[:110]))
    finally: c.close()

def ro3():
    c = Case('ro3', 3)
    try:
        m, mudp = c.member(extra=['--relay-offer', 'off'])
        p = c.pair(1, 63, 64, ECHO, extra=['--relay', '%s:%d' % (M_IP, mudp)])   # the pair is GIVEN the member's address: it never announces
        time.sleep(22); l = rline(m); la = sess(p['ca']); ra = line(p['ca'], 'RELAYS ')
        check('RO3 the offer off: OFF, no announce (RM1)', rstate(l) == 'OFF' and 'offer off' in l and rnum(l, 'announces') == 0 and not announces(M_IP, c.t0), l[:110])
        check('RO3 a registration is not answered (not even its key question)', '%s:%d(?)' % (M_IP, mudp) in ra and 'RELAY %s:%d: its key' % (M_IP, mudp) not in log(os.path.join(c.out, 'a1.out')), ra[:140])
        check('RO3 nothing passed (RM1): the pair has no way', rnum(l, 'passed') == 0 and not up(la), '(passed %d; the pair %s)' % (rnum(l, 'passed'), 'up' if up(la) else 'not up'))
        c.keep('m', m); c.keep('a', p['ca'])
    finally: c.close()

def ro4():
    c = Case('ro4', 4)
    try:
        m, mudp = c.member()
        ok, l = c.announced(m, M_IP)
        p = c.pair(1, 63, 64, ECHO)   # no --relay: the pair finds the member under the relays' name
        via = 'relay:%s:%d' % (M_IP, mudp)
        ta, la = wait(lambda: sess(p['ca']), lambda l: up(l) and via in l, A.cap); tb, lb = wait(lambda: sess(p['cb']), lambda l: up(l) and via in l, 20)
        check('RO4 a pair no direct path can join is up through a member nobody started as a relay', ok and ta is not None and tb is not None, '(a %s s, b %s s) %s' % (ta, tb, la[:90]))
        tr = transfer(p['lp'], 4, 1024, 0.01, 100000) if ta is not None else False
        l = rline(m); la = sess(p['ca'])
        check('RO4 its data goes through the member, whole and in order', tr and via in la and rnum(l, 'passed') > 200, '(transfer %s, passed %d)' % (tr, rnum(l, 'passed')))
        check('RO4 the member is PROVED by the pair\'s own registrations, not the lab\'s switch', rstate(l) == 'PROVED' and rnum(l, 'proofs') >= 1 and rnum(l, 'lab') == 0 and 'RELAY: this node passes' not in log(os.path.join(c.out, 'm.out')), l[:150])
        c.keep('m', m); c.keep('a', p['ca']); c.keep('b', p['cb'])
    finally: c.close()

def ro5(run=1, mend=False):   # round 965 (B.37): --runs repeats it, as RO9: the sinks' counts and hashes begin anew at each run; round 977, lane L: mend = RO12
    nm = 'ro12' if mend else 'ro5'
    c = Case(nm if run == 1 else '%s-%d' % (nm, run), 8 if mend else 5)
    for k in SINKS:
        with k.lock: k.n = 0; k.h = hashlib.sha256()
    try:
        m, mudp = c.member(extra=['--relay-offer', '800'] + (['--relay-window-mend'] if mend else []))
        ok, _ = c.announced(m, M_IP); via = 'relay:%s:%d' % (M_IP, mudp)
        ps = [c.pair(1, 65, 66, SINK + 1), c.pair(3, 67, 68, SINK + 2)]
        ts = [wait(lambda p=p: sess(p['ca']), lambda l: up(l) and via in l, A.cap)[0] for p in ps]
        check('RO5 two pairs up through the member (offer 800)', ok and all(t is not None for t in ts), '(%s s)' % ts)
        if all(t is not None for t in ts):
            TOTAL = 1600 * 1024   # more than a share carries in the 24 s below: each pair wants more the whole time
            pu = [Push(p['lp'], TOTAL) for p in ps]; time.sleep(4)   # (the first bursts and the moment one pair was alone are over)
            S = []
            for _ in range(21):
                st = ctl(m, 'status'); tm = time.time(); rl = next((x for x in st.splitlines() if x.startswith('relay: ')), '')
                S.append((tm, rnum(rl, 'carried_bytes'), rpairs(st), rl)); time.sleep(max(0.0, 1.0 - (time.time() - tm)))
            dt = S[-1][0] - S[0][0]
            if BIN_V >= (9, 3):   # v9.3 (8d's queue, B.36): the whole near the offer, the queue used and bounded
                whole_kbit = (S[-1][1] - S[0][1]) * 8 / 1000.0 / dt; qb = [rnum(x[3], 'q_bytes') for x in S]
                queued = rnum(S[-1][3], 'queued'); late = rnum(S[-1][3], 'q_late')
                check('RO5 v9.3: the whole at least 90% of the offer over 20 s (the queue: delay before loss)', whole_kbit >= 720, '(%.0f kbit/s)' % whole_kbit)
                qs = float(os.environ['MTL_RELAY_QUEUE_MS']) / 1000.0 if os.environ.get('MTL_RELAY_QUEUE_MS') else (0.050 if BIN_VL == (9, 3, '') else 0.200)
                bound = 800 * 125.0 * qs + 2 * 2 * 1400   # the spec's invariant: the queues together at most C x Q (and two packets a pair)
                check('RO5 v9.3: the queue used and never over its bound (RO8; late ones are dropped by design, counted)', queued > 0 and max(qb) <= bound,
                      '(queued %s, q_bytes at most %s of %.0f, q_late %s)' % (queued, max(qb), bound, late))
                stl = ctl(m, 'status'); lp = next((x for x in stl.splitlines() if x.startswith('LOOP ')), ''); rl2 = next((x for x in stl.splitlines() if x.startswith('relay: ')), '')   # (round 440, B.37: information)
                def fv(l, k):
                    g = re.search(r'\b%s=(\S+)' % k, l); return g.group(1) if g else '-'
                print('note RO5 (round 440, B.37): the whole %.0f kbit/s; the member q_late=%s q_stall_ms=%s, its loop turn_max_ms=%s stalls=%s' % (whole_kbit, fv(rl2, 'q_late'), fv(rl2, 'q_stall_ms'), fv(lp, 'turn_max_ms'), fv(lp, 'stalls')), flush=True)
            rate = [((S[-1][2].get(p['key'], 0) - S[0][2].get(p['key'], 0)) * 8 / 1000.0 / dt) if p['key'] in S[0][2] and p['key'] in S[-1][2] else -1.0 for p in ps]
            secs = [(S[i + 1][1] - S[i][1]) * 8 / 1000.0 / (S[i + 1][0] - S[i][0]) for i in range(len(S) - 1)]
            borrows = BIN_VL >= (9, 3, 'c') and os.environ.get('MTL_RELAY_BORROW', '1') != '0'   # v9.3c on (8d, RM5; v9.3d paces it, RM7)
            if borrows:   # a pair may use what the other leaves: the floor stays (never starved), the ceiling is the whole's (RM3, below)
                check('RO5 each pair carried at least 300 kbit a second over 20 s (never starved; it may use what the other leaves: RM5)', all(r >= 300 for r in rate),
                      '(%s kbit/s over %.1f s; borrowed %.0f KB)' % (', '.join('%.0f' % r for r in rate), dt, rnum(S[-1][3], 'borrowed') / 1024.0))
            else:
                check('RO5 each pair carried between 300 and 460 kbit a second over 20 s', all(300 <= r <= 460 for r in rate), '(%s kbit/s over %.1f s)' % (', '.join('%.0f' % r for r in rate), dt))
            check('RO5 the whole never over 800 in any second, by this test\'s clock (10%% left for it) (RM3)', max(secs) <= 800 * 1.10 + 12, '(the highest second %.0f kbit, the mean %.0f)' % (max(secs), sum(secs) / len(secs)))
            t_end = time.time()
            while time.time() - t_end < 150 and not all(k.n >= u.sent for k, u in zip(SINKS, pu)): time.sleep(0.25)
            l = rline(m)
            check('RO5 the member\'s own highest second: the offer and one packet at most (RM3)', 0 < rnum(l, 'peak_kbit') <= 800 + 12 and rhead(l)[2] > 0, l[:200])
            whole = [u.ok and u.sent == TOTAL and k.n == u.sent and k.h.hexdigest() == u.h.hexdigest() for k, u in zip(SINKS, pu)]
            check('RO5 both transfers whole and in order', all(whole), '(%s; %s of %d bytes; %.0f s after the 20)' % (whole, [k.n for k in SINKS], TOTAL, time.time() - t_end))
            check('RO5 neither pair cut meanwhile', all(up(sess(p['ca'])) and via in sess(p['ca']) for p in ps), '')
            for u in pu: u.close()
            R[nm if run == 1 else '%s-%d' % (nm, run)] = dict(rate=rate, seconds=secs, peak=rnum(l, 'peak_kbit'), drops=rhead(l)[2], got=[k.n for k in SINKS], q_late=rnum(l, 'q_late'), q_full=rnum(l, 'q_full'))
            if mend: check('RO12 the member says its bucket is Q/2 of a share (8d, RM9); its late drops are reported, not judged', 'bucket=half-q' in l, '(q_late %.0f, q_full %.0f) %s' % (rnum(l, 'q_late'), rnum(l, 'q_full'), l[-70:].strip()))
            else: check('RO5 the default bucket: the status line names no mend', 'bucket=' not in l, l[-70:].strip())
        c.keep('m', m)
        for i, p in enumerate(ps): c.keep('a%d' % i, p['ca'])
    finally: c.close()

def ro6():
    c = Case('ro6', 6)
    try:
        m, mudp = c.member(extra=['--relay-offer', '128'])
        ok, _ = c.announced(m, M_IP); via = 'relay:%s:%d' % (M_IP, mudp)
        ps = [c.pair(1, 65, 66, ECHO), c.pair(3, 67, 68, ECHO)]
        ts = [wait(lambda p=p: sess(p['ca']), lambda l: up(l) and via in l, A.cap)[0] for p in ps]
        t2, l = wait(lambda: rline(m), lambda l: rhead(l)[1] == 2, 15)
        check('RO6 offer 128: two pairs carried', ok and all(t is not None for t in ts) and t2 is not None, '(%s s) %s' % (ts, l[:80]))
        r0 = [resets(sess(p['ca'])) for p in ps]
        p3 = c.pair(5, 63, 64, ECHO); time.sleep(25)
        l = rline(m); l3 = sess(p3['ca']); r3 = line(p3['ca'], 'RELAYS ')
        check('RO6 a third pair\'s registration is not answered (full)', rnum(l, 'full_regs') > 0 and '%s:%d(live)' % (M_IP, mudp) not in r3 and not up(l3), '(full_regs %d) %s' % (rnum(l, 'full_regs'), r3[:120]))
        tr = [transfer(p['lp'], 3, 100, 0.1, 2000) for p in ps]
        same = [resets(sess(p['ca'])) == r for p, r in zip(ps, r0)]
        check('RO6 the first two go on (RM4): up through it, their resets unchanged, data whole', all(tr) and all(same) and all(up(sess(p['ca'])) and via in sess(p['ca']) for p in ps) and rhead(rline(m))[1] == 2,
              '(transfers %s, resets same %s) %s' % (tr, same, rline(m)[:80]))
        c.keep('m', m); c.keep('a3', p3['ca'])
        for i, p in enumerate(ps): c.keep('a%d' % i, p['ca'])
    finally: c.close()

def ro7():
    c = Case('ro7', 7)
    try:
        c.natbox(62, 'full-cone', pp=0); time.sleep(0.4)   # anything comes in; no port kept: a box started again gives another one
        m, mudp = c.member(home=62)
        ok, l = c.announced(m, '127.0.0.62')
        s1, _ = c.stranger(1, 61)
        t, l = wait(lambda: rline(m), lambda l: rstate(l) == 'PROVED', 30); a0 = line(m, 'MAPPED ')
        check('RO7 a member behind a router that lets anything in: PROVED', ok and t is not None, '(%s s) %s' % (t, l[:110]))
        c.nb[62].kill(); time.sleep(0.5); c.natbox(62, 'full-cone', pp=0)
        t, l = wait(lambda: rline(m), lambda l: rstate(l) == 'TRIAL' and rnum(l, 'trials') >= 2, 60); a1 = line(m, 'MAPPED ')
        check('RO7 the public address changes: TRIAL again (the old proof was the old address\'s)', t is not None and a1 != a0 and 'the public address changed' in log(os.path.join(c.out, 'm.out')), '(%s s) %s -> %s' % (t, a0[7:], a1[7:]))
        c.keep('m', m)
    finally: c.close()

# v9.3f (B.35): members of their own ports (RO9 starts 12 of them), the relays' name for strangers, the order of answers
def member_at(c, j, home, kind='port-restricted', extra=(), env=None):   # a member relay j: its own keys, a partner on file it never seeks
    tag = 'mm%d' % j; make_key('%s_%s' % (c.name, tag)); px, _ = make_key('%s_%sx' % (c.name, tag))
    open(F('%s_p%s' % (c.name, tag)), 'w').write('x %s\n' % px)
    if home is not None: c.natbox(home, kind); time.sleep(0.2)
    udp, cp = 37000 + 20 * c.k + j, 37400 + 20 * c.k + j
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % cp, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--bind', M_IP if home is None else '127.%d.0.2' % home, '--keys', F('%s_%s' % (c.name, tag)), '--peers', F('%s_p%s' % (c.name, tag))] + list(extra)
    e = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'} if home is None else {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home)}
    e.update({'MTL_TEST_RELAY_ANN_S': '3'}); e.update(env or {})
    c.run(args, '%s.out' % tag, e); return cp, udp

def ro9(run=1):
    c = Case('ro9-%d' % run, 9)
    try:
        opens = [member_at(c, 0, None), member_at(c, 1, None)]
        for j in range(10): member_at(c, 2 + j, 81 + j)
        time.sleep(4.0)   # every member in TRIAL and announced (each 3 s)
        t0 = time.time(); p = c.pair(1, 93, 94, ECHO)   # no --relay: the pair finds them under the relays' name
        vias = ['relay:%s:%d' % (M_IP, u) for _, u in opens]
        t, la = wait(lambda: sess(p['ca']), lambda l: up(l) and any(v in l for v in vias), 40)
        tr = transfer(p['lp'], 3, 1024, 0.01, 50000) if t is not None else False
        rl = line(p['ca'], 'RELAYS ')
        check('RO9 run %d: 12 members found, 10 unreachable: the pair through an open one within 20 s of its start, whole (B.35)' % run, t is not None and t <= 20 and tr,
              '(through an open member after %s s; transfer %s; %s)' % (t, tr, rl[:150]))
        c.keep('a', p['ca'])
    finally: c.close()

def ro10():
    c = Case('ro10', 10)
    try:
        ma, ua = member_at(c, 0, None, env={'MTL_TEST_RELAY_PROOF_S': '600'})
        s1, _ = c.stranger(1, 61); sp = c.mine[-1]   # a stranger proves member A (it registers with what the DHT names: A alone so far)
        t, l = wait(lambda: rline(ma), lambda l: rstate(l) == 'PROVED', 30)
        sp.kill()   # (gone before B is announced: B stays in TRIAL)
        mb, ub = member_at(c, 1, None)
        time.sleep(4.0)
        p = c.pair(3, 95, 96, ECHO); va, vb = '%s:%d' % (M_IP, ua), '%s:%d' % (M_IP, ub)
        tb, lr = wait(lambda: line(p['ca'], 'RELAYS '), lambda l: ('%s(live)' % va) in l and ('%s(live)' % vb) in l, 40)
        lg = log(os.path.join(c.out, 'a3.out')); ia, ib = lg.find('RELAY %s answers' % va), lg.find('RELAY %s answers' % vb)
        rk = lr.split(' rank=')[1].split()[0] if ' rank=' in (lr or '') else ''   # v9.3g: the picked in their rank (round 305: the first answer follows whose key came first, not the rank)
        # Round 376 (B.49): RC-I1 is "the PROVED first, then the quickest". The pair's own registrations prove B too (RO4's
        # path), and between two PROVED the rank is the quickest; so A first is asked only while B is not shown +P.
        # (Round 376: B was shown +P in 20 runs of 20: a pair proves every member it registers with, so PROVED before
        # TRIAL is the selftest's "relay find" in one process, not this case's.)
        ents = [e for e in rk.split(',') if e]; names = [e[:-2] if e.endswith('+P') else e for e in ents]; prov = [e.endswith('+P') for e in ents]
        in_rank = all(not prov[j] or prov[i] for i in range(len(ents)) for j in range(i + 1, len(ents)))   # no PROVED after one that is not
        b_p = vb in names and prov[names.index(vb)]
        check('RO10 two open members, one PROVED by a stranger: the PROVED before the others (RC-I1), A first while B is not PROVED, both live',
              t is not None and tb is not None and va in names and prov[names.index(va)] and vb in names and in_rank and (b_p or names[0] == va),
              '(A PROVED after %s s; both live after %s s; rank %s; B %s; first answers in a\'s log: A at %d, B at %d)' % (t, tb, rk, 'PROVED too: the order not tested' if b_p else 'not PROVED', ia, ib))
        c.keep('a', p['ca'])
    finally: c.close()

def ro11():
    c = Case('ro11', 11)
    try:
        tag = 'lone'; make_key('%s_%s' % (c.name, tag)); open(F('%s_p%s' % (c.name, tag)), 'w').write('')   # no partner on file
        udp, cp = 37000 + 20 * c.k, 37400 + 20 * c.k
        c.run([BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % cp, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
               '--bind', M_IP, '--keys', F('%s_%s' % (c.name, tag)), '--peers', F('%s_p%s' % (c.name, tag)), '--relay-offer', '4000'], '%s.out' % tag,
              {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_TEST_RELAY_ANN_S': '3'})
        t, l = wait(lambda: rline(cp), lambda l: rstate(l) == 'TRIAL', 20)
        p = c.pair(1, 97, 98, ECHO); via = 'relay:%s:%d' % (M_IP, udp)
        ta, la = wait(lambda: sess(p['ca']), lambda l: up(l) and via in l, 40)
        tr = transfer(p['lp'], 3, 1024, 0.01, 50000) if ta is not None else False
        check('RO11 a member with an offer and no partner on file: it starts, TRIAL, and carries a pair', t is not None and ta is not None and tr, '(TRIAL after %s s; the pair through it after %s s; transfer %s)' % (t, ta, tr))
        c.keep('m', cp)
    finally: c.close()

open(os.path.join(HERE, 'fake_dht.log'), 'w').close()   # (the fake DHT's record: this run's alone)
echo_srv(ECHO); SINKS = [Sink(SINK + 1), Sink(SINK + 2)]
start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
time.sleep(0.5)
try:
    v93f = BIN_VL >= (9, 3, 'f')   # RO9-RO11: v9.3f on (B.35)
    for name, fn in (('RO1', ro1), ('RO2', ro2), ('RO3', ro3), ('RO4', ro4), ('RO5', ro5), ('RO6', ro6), ('RO7', ro7)) + ((('RO9', ro9), ('RO10', ro10), ('RO11', ro11)) if v93f else ()) + ((('RO12', lambda run=1: ro5(run, True)),) if BIN_VL >= (9, 8, 'z') else ()):   # round 977, lane L
        if ONLY and name not in ONLY: continue
        if name in ('RO9', 'RO5', 'RO12'):   # (round 965: RO5 too; round 977: RO12)
            for k in range(A.runs):
                try: fn(k + 1)
                except Exception as e: check('%s ran to its end' % name, False, '(%s: %s)' % (type(e).__name__, e))
            continue
        try: fn()
        except Exception as e: check('%s ran to its end' % name, False, '(%s: %s)' % (type(e).__name__, e))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('ro_'):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys, peers and caches)
            except OSError: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
if A.json: json.dump(dict(checks=RES, figures=R), open(A.json, 'w'), indent=1)
sys.exit(0 if RES and n == len(RES) else 1)
