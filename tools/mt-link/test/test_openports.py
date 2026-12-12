# mt-node v9.6n (round 386; docs\link-spec.md 15; the program's N-R5, its open item E.15 (f)): the members' doors changed on the
# control port with no restart (`open-ports LIST`). Sealed open nodes (keys, no --peers) outside every home (MTL_TEST_PUBLIC), a fake
# DHT, two STUN servers, cards made by the card tool (tools\mt-dir\out\mt-card.exe): test_dial.py's frame. Three local echo servers
# stand in for three members' doors (E1, E2, E3). M is the member's node, started as the program starts it (--open, --ctl-token: every
# command of the test to M goes after its token's line); H a head that dials M's card (no token: the lab's control).
#   OP0  the selftest's OP line ok (v9.6n only)
#   OP1  the start: M with --open-ports E1: H's map to E1 echoes; H's map to E2 (the same session) is refused at M (its REFUSED line)
#   OP2  an added door: `open-ports E1,E2` answered "ok 2"; H's map to E2 echoes at once (its first bytes back within 1 s of the
#        answer), on the same session (M's in_ok unchanged: no new stranger), E1's stream open before it untouched (it still echoes)
#   OP3  a removed door: with a stream open through E2's map, `open-ports E1` answered "ok 1"; that stream ends within 1 s, M's log
#        says why ("its door left the open ports (link-spec 15)"), a new stream to E2 is refused, E1's stream still echoes
#   OP4  the line without the token (alone, and before a second line) and after a wrong token: nothing answered, M's refused= up by
#        three, the list (DIAL ports=) and the doors unchanged
#   OP5  each refused line (no list, two words, 0, 65536, a sign, a leading zero, an empty entry, a port twice, 17 ports, 96 bytes,
#        M's own control port): its "err" and its why; the list, ports_refused= and E1's open stream as the rule says
#   OP6  `open-ports -` answered "ok 0": E1's open stream ends within 1 s, a new one refused; then `open-ports E1`: E1 echoes again
#   OP7  the same list again: "ok 1", E1's open stream untouched, ports_closed= unchanged
#   OP8  the start's rule: --open-ports 0, 1,1, "80,", abc, 17 ports, the node's own --ctl port, and the option twice: exit 2 and a
#        line naming link-spec 15, each within 10 s; "-" and an empty value: the node starts, its DIAL line says ports=-
#   OP9  a lab node with no token takes the command as every command ("ok 2", ports= the new list)
#   OPF  --passes flips of a door (the timing part: ten passes count): `open-ports E1,E3`, H's map to E3 echoes within 1 s of the
#        answer; with a stream open through it, `open-ports E1`: that stream ends within 1 s, a new one to E3 is refused; E1's
#        stream echoes through every flip
#   --old (v9.6m): OP1 and OP2 only, the measure of what was wrong: v9.6m answers the command "?" and E2 stays refused
#   python test_openports.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--passes 10] [--old] [--out DIR] [--json out.json]
# Its ports: 36600-36699 (no other test of this folder uses them). Every key and token is this test's own throwaway, never printed;
# its folder (keys, cards, logs) is made under --out (default: this folder). About 2 minutes.
import argparse, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--passes', type=int, default=10); ap.add_argument('--old', action='store_true'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
AR = ap.parse_args()
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'openports-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
DHTP, STUNP, E1, E2, E3, UDP0, CTL0 = 36601, 36610, 36620, 36621, 36622, 36630, 36660   # (UDP0 + idx and CTL0 + idx: idx 0-19)
procs = []; RES = []; RJ = {}
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); RJ[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None, cwd=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MT_BLOCK_'): e.pop(k)
    e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=cwd or OUT); procs.append(p); return p
def ctl(port, line=None, token=None, tmo=3.0, raw=None):   # one control connection: its whole answer ('' when closed with nothing)
    payload = raw if raw is not None else (('auth %s\n' % token if token else '') + line + '\n').encode()
    t_end = time.time() + 10.0   # (round 432, open item G.27 (w)) a dead node's call ends after 10 s of refused connects, not 40 tries (about 82 s)
    for _ in range(40):
        if time.time() > t_end: break
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall(payload); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except socket.timeout: return 'TIMEOUT'
        except OSError: return ''
        finally: s.close()
    return ''
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % k, l or ''); return int(m.group(1)) if m else -1
def word(l, k):
    m = re.search(r'\b%s=(\S+)' % k, l or ''); return m.group(1) if m else None
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(64)
    def run():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    try: c.sendall(d)
                    except OSError: break
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
def stream(addr, tmo=3.0):   # a new connection through a map: (seconds until its first bytes came back, the open socket), (None, None) when refused
    host, port = addr.rsplit(':', 1); t0 = time.time()
    try: c = socket.create_connection((host, int(port)), timeout=tmo)
    except OSError: return None, None
    try:
        msg = b'doors-' + os.urandom(8).hex().encode(); c.settimeout(tmo); c.sendall(msg); got = b''
        while len(got) < len(msg):
            d = c.recv(64)
            if not d: break
            got += d
        if got == msg: return round(time.time() - t0, 3), c
    except OSError: pass
    c.close(); return None, None
def ping(c, n=20000, tmo=5.0):   # n bytes through an open stream come back whole
    if c is None: return False
    data = os.urandom(n); got = b''; t0 = time.time()
    try: c.settimeout(tmo); c.sendall(data)
    except OSError: return False
    while len(got) < n and time.time() - t0 < tmo:
        try: d = c.recv(65536)
        except OSError: return False
        if not d: return False
        got += d
    return got == data
def ended(c, t_from, cap):   # seconds from t_from until the open stream c ends (EOF or reset), None if it is still open after cap
    if c is None: return None
    c.settimeout(0.02)
    while time.time() - t_from < cap:
        try:
            d = c.recv(65536)
            if not d: return round(time.time() - t_from, 3)
        except socket.timeout: continue
        except OSError: return round(time.time() - t_from, 3)
    return None

class Node:   # one mt-node, an open node at its own address (outside every home); token: the program's mode (--ctl-token)
    def __init__(s, tag, idx, ip, extra=(), token=False, own=None):
        s.tag, s.ctl, s.udp, s.ip = tag, CTL0 + idx, UDP0 + idx, ip
        s.key = F(tag + '.x25519'); s.ckey = F(tag + '.ed25519')
        s.pub = subprocess.run([BIN, '--make-keys', s.key], capture_output=True, text=True, cwd=OUT).stdout.split('public key ')[1].split()[0]
        s.token = os.urandom(32).hex() if token else None
        extra = list(extra)
        if token: s.tf = F(tag + '.ctl-token'); open(s.tf, 'w', newline='\n').write(s.token + '\n'); extra += ['--ctl-token', s.tf]
        if own is not None: s.own = s.card('own', **own); extra += ['--card', s.own]
        args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--bind', ip, '--keys', s.key, '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8'] + extra
        s.out = F(tag + '.out'); s.p = start(args, s.out, {'MTL_TEST_NET4_BITS': '32', 'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
    def ask(s, line, tmo=3.0): return ctl(s.ctl, line, s.token, tmo)
    def line(s, start_): return next((l for l in s.ask('status').splitlines() if l.startswith(start_)), '')
    def dline(s): return s.line('DIAL ')
    def mapped(s, cap=10):
        t, l = wait(lambda: (lambda x: x if x.startswith('MAPPED ') and '?' not in x else '')(s.line('MAPPED ')), cap)
        return l.split()[1] if l else ''
    def card(s, name, d=8, member=False, addr=''):   # a card of this node's device key (the card tool's `make`)
        path = F('%s.%s.card' % (s.tag, name))
        a = ['make', s.ckey, path, str(d), 'seq=1', 'issued=%d' % int(time.time()), 'ttl=300', 'link=' + s.pub, 'pkind=1']
        if addr: a.append('addr=' + addr)
        if member: a += ['model=' + 'ab' * 16, 'split=0', 'last=9', 'width=4096']
        subprocess.run([CARD] + a, capture_output=True, text=True, cwd=OUT); return path
    def log(s): return open(s.out, encoding='utf-8', errors='replace').read()
    def stop(s):
        try: s.p.kill()
        except Exception: pass

try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=120).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if not AR.old and BIN_V < (9, 6, 'n'): print('SKIP: open-ports needs mt-node v9.6n (this is %s; --old runs OP1 and OP2 as the measure)' % (BIN_V,)); sys.exit(3)
print('test_openports: %s (%s)%s; out %s' % (BIN, 'v%d.%d%s' % BIN_V, ' --old' if AR.old else '', OUT), flush=True)
for p in (E1, E2, E3): echo_srv(p)
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], F('dht.out'), cwd=HERE)
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], F('stun1.out'), cwd=HERE)
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], F('stun2.out'), cwd=HERE)
time.sleep(0.7)
def refused_at(M, port): return len([l for l in M.log().splitlines() if 'REFUSED' in l and ('a stream to port %d' % port) in l])
try:
    if not AR.old:
        opl = [l for l in _st.splitlines() if l.startswith('selftest: open ports OP')]
        check('OP0', len(opl) == 1 and ' OP ok ' in opl[0] + ' ', (opl[0][:140] if opl else 'no OP line') + ' ...')
    M = Node('m', 0, '127.0.0.121', extra=['--open', '--open-ports', str(E1)], token=True)
    H = Node('h', 1, '127.0.0.122', own={})
    ma = M.mapped(); H.mapped(); mc = M.card('member', member=True, addr=ma)
    # ---- OP1 the start
    r1 = H.ask('dial %s %d' % (mc, E1), 25.0).strip(); r2 = H.ask('dial %s %d' % (mc, E2), 25.0).strip()
    map1 = r1.split()[1] if r1.startswith('ok ') else ''; map2 = r2.split()[1] if r2.startswith('ok ') else ''
    t1, c1 = stream(map1) if map1 else (None, None)
    rf0 = refused_at(M, E2); t2, c2 = stream(map2) if map2 else (None, None); time.sleep(0.3); rf1 = refused_at(M, E2)
    l0 = M.dline()
    check('OP1', t1 is not None and ping(c1) and map2 != '' and t2 is None and rf1 == rf0 + 1 and word(l0, 'ports') == str(E1),
          'dial E1 %r, E2 %r; E1 echoes after %s s, E2 refused: %s (M\'s REFUSED lines for E2 %d -> %d); DIAL ports=%s' % (r1, r2, t1, t2 is None, rf0, rf1, word(l0, 'ports')))
    in_ok0 = num(l0, 'in_ok')
    # ---- OP2 an added door
    a2 = M.ask('open-ports %d,%d' % (E1, E2)); t_ok = time.time()
    t3, c3 = stream(map2) if map2 else (None, None); dt2 = round(time.time() - t_ok, 3) if t3 is not None else None
    l2 = M.dline()
    ok2 = a2 == 'ok 2\n' and t3 is not None and dt2 <= 1.0 and ping(c3) and num(l2, 'in_ok') == in_ok0 and ping(c1) and word(l2, 'ports') == '%d,%d' % (E1, E2)
    check('OP2', ok2, 'answer %r; E2 echoes %s s after it (first bytes %s s after the connect); in_ok %d -> %d; E1\'s stream still echoes %s; DIAL ports=%s'
          % (a2, dt2, t3, in_ok0, num(l2, 'in_ok'), ping(c1), word(l2, 'ports')))
    if AR.old: raise SystemExit
    # ---- OP3 a removed door
    pc0 = num(l2, 'ports_closed'); rf2 = refused_at(M, E2)
    a3 = M.ask('open-ports %d' % E1); t_ok = time.time(); e3 = ended(c3, t_ok, 3.0)
    t4, c4 = stream(map2); time.sleep(0.3); rf3 = refused_at(M, E2); l3 = M.dline(); lg = M.log()
    why_ok = 'its door left the open ports (link-spec 15)' in lg and ('OPEN-PORTS %d (was %d,%d): 1 stream of strangers closed' % (E1, E1, E2)) in lg
    check('OP3', a3 == 'ok 1\n' and e3 is not None and e3 <= 1.0 and t4 is None and rf3 == rf2 + 1 and why_ok and ping(c1) and num(l3, 'ports_closed') == pc0 + 1 and word(l3, 'ports') == str(E1),
          'answer %r; E2\'s open stream ended %s s after it; a new one refused %s (REFUSED %d -> %d); the why and the OPEN-PORTS line in M\'s log %s; E1 still echoes %s; ports_closed %d -> %d; DIAL ports=%s'
          % (a3, e3, t4 is None, rf2, rf3, why_ok, ping(c1), pc0, num(l3, 'ports_closed'), word(l3, 'ports')))
    # ---- OP4 no token, a wrong token
    cl0 = M.line('CTL '); n_set0 = num(l3, 'ports_set')
    b1 = ctl(M.ctl, raw=('open-ports %d,%d\n' % (E1, E2)).encode(), tmo=5.0)
    b2 = ctl(M.ctl, raw=('open-ports %d,%d\nstatus\n' % (E1, E2)).encode(), tmo=5.0)
    b3 = ctl(M.ctl, raw=('auth %s\nopen-ports %d,%d\n' % (os.urandom(32).hex(), E1, E2)).encode(), tmo=5.0)
    cl1 = M.line('CTL '); l4 = M.dline(); t5, c5 = stream(map2)
    check('OP4', b1 == '' and b2 == '' and b3 == '' and num(cl1, 'refused') == num(cl0, 'refused') + 3 and word(l4, 'ports') == str(E1) and num(l4, 'ports_set') == n_set0 and t5 is None and ping(c1),
          'answers %r %r %r; refused= %d -> %d; DIAL ports=%s, ports_set %d -> %d; E2 still refused %s; E1 still echoes %s'
          % (b1, b2, b3, num(cl0, 'refused'), num(cl1, 'refused'), word(l4, 'ports'), n_set0, num(l4, 'ports_set'), t5 is None, ping(c1)))
    # ---- OP5 each refused line
    l17 = ','.join(str(1000 + i) for i in range(17)); l96 = ','.join(str(50000 + i) for i in range(16)) + '0'
    bad = [('open-ports', 'open-ports takes one list'), ('open-ports %d %d' % (E1, E2), 'open-ports takes one list'), ('open-ports 0', 'a port is a number'),
           ('open-ports 65536', 'a port is a number'), ('open-ports +%d' % E2, 'a port is a number'), ('open-ports 0%d' % E2, 'a port is a number'),
           ('open-ports %d,' % E1, 'a port is a number'), ('open-ports %d,%d' % (E2, E2), 'port %d is listed twice' % E2), ('open-ports ' + l17, 'at most 16 ports'),
           ('open-ports ' + l96, 'longer than 95 bytes'), ('open-ports %d' % M.ctl, "port %d is this node's own control port" % M.ctl)]
    pr0 = num(l4, 'ports_refused'); got = []
    for line_, why in bad:
        a = M.ask(line_); l = M.dline(); ok_ = a.startswith('err ') and why in a and a.endswith('\n') and a.count('\n') == 1 and word(l, 'ports') == str(E1)
        got.append(ok_ or '%r -> %r (ports=%s)' % (line_[:40], a.strip()[:80], word(l, 'ports')))
    l5 = M.dline(); badl = [g for g in got if g is not True]
    check('OP5', not badl and num(l5, 'ports_refused') == pr0 + len(bad) and ping(c1),
          '%d of %d refused as specified%s; ports_refused %d -> %d; E1 still echoes %s' % (len(got) - len(badl), len(got), (': ' + '; '.join(badl)) if badl else '', pr0, num(l5, 'ports_refused'), ping(c1)))
    # ---- OP6 no door, then a door again
    a6 = M.ask('open-ports -'); t_ok = time.time(); e6 = ended(c1, t_ok, 3.0); t6, c6 = stream(map1); l6 = M.dline()
    a6b = M.ask('open-ports %d' % E1); t7, c1 = stream(map1)
    check('OP6', a6 == 'ok 0\n' and e6 is not None and e6 <= 1.0 and t6 is None and word(l6, 'ports') == '-' and a6b == 'ok 1\n' and t7 is not None and ping(c1),
          'answer %r; E1\'s open stream ended %s s after it; a new one refused %s; DIAL ports=%s; then %r: E1 echoes again after %s s' % (a6, e6, t6 is None, word(l6, 'ports'), a6b, t7))
    # ---- OP7 the same list again
    pc7 = num(M.dline(), 'ports_closed'); a7 = M.ask('open-ports %d' % E1); time.sleep(0.3); l7 = M.dline()
    check('OP7', a7 == 'ok 1\n' and ping(c1) and num(l7, 'ports_closed') == pc7, 'answer %r; E1\'s open stream echoes %s; ports_closed %d -> %d' % (a7, ping(c1), pc7, num(l7, 'ports_closed')))
    # ---- OPF the flips (the timing part)
    r3 = H.ask('dial %s %d' % (mc, E3), 25.0).strip(); map3 = r3.split()[1] if r3.startswith('ok ') else ''; flips = []
    for k in range(AR.passes):
        fa = M.ask('open-ports %d,%d' % (E1, E3)); t_ok = time.time(); ta, ca = stream(map3) if map3 else (None, None); da = round(time.time() - t_ok, 3) if ta is not None else None
        fb = M.ask('open-ports %d' % E1); t_ok = time.time(); eb = ended(ca, t_ok, 3.0); tb, cb = stream(map3) if map3 else (None, None)
        e1ok = ping(c1)
        ok_ = fa == 'ok 2\n' and da is not None and da <= 1.0 and fb == 'ok 1\n' and eb is not None and eb <= 1.0 and tb is None and e1ok
        flips.append(ok_); print('#   flip %d: added: %r, E3 echoes %s s after it; removed: %r, its stream ended %s s after it, a new one refused %s; E1 echoes %s' % (k + 1, fa.strip(), da, fb.strip(), eb, tb is None, e1ok), flush=True)
        RJ.setdefault('OPF-flips', []).append({'added_s': da, 'ended_s': eb, 'refused_after': tb is None, 'e1': e1ok, 'ok': ok_})
    check('OPF', len(flips) == AR.passes and all(flips), '%d of %d flips within 1 s each way (map %r)' % (sum(1 for f in flips if f), AR.passes, r3))
    M.stop(); H.stop()
    # ---- OP8 the start's rule
    l17s = ','.join(str(1000 + i) for i in range(17)); rows = []
    for k, (args_, why) in enumerate([(['--open-ports', '0'], 'a port is a number'), (['--open-ports', '1,1'], 'port 1 is listed twice'), (['--open-ports', '80,'], 'a port is a number'),
                                      (['--open-ports', 'abc'], 'a port is a number'), (['--open-ports', l17s], 'at most 16 ports'), (['--open-ports', 'CTL'], "this node's own control port"),
                                      (['--open-ports', '80', '--open-ports', '81'], 'given twice')]):
        args_ = [str(CTL0 + 10 + k) if x == 'CTL' else x for x in args_]   # (this row's own --ctl port: k is the row's, read here)
        kf = F('op8-%d.x25519' % k); subprocess.run([BIN, '--make-keys', kf], capture_output=True, text=True, cwd=OUT)
        try: r = subprocess.run([BIN, '--udp', str(UDP0 + 10 + k), '--ctl', '127.0.0.1:%d' % (CTL0 + 10 + k), '--keys', kf, '--open', '--stun', 'none', '--dht-boot', 'off', '--relay-offer', 'off'] + args_,
                                capture_output=True, text=True, timeout=10, cwd=OUT); rc, er = r.returncode, r.stderr
        except subprocess.TimeoutExpired: rc, er = 'timeout', ''
        rows.append((rc == 2 and why in er and '(link-spec 15)' in er) or '%s: exit %s %r' % (' '.join(args_)[:40], rc, er.strip()[-100:]))
    goods = []
    for k, v in enumerate(['-', '']):
        n = Node('op8g%d' % k, 18 + k, '127.0.0.%d' % (131 + k), extra=['--open', '--open-ports', v]); t_, l = wait(lambda: n.dline(), 10)
        goods.append((word(l, 'ports') == '-' and n.p.poll() is None) or 'ports %r: %s' % (v, (l or 'no DIAL line')[:60])); n.stop()
    badr = [x for x in rows + goods if x is not True]
    check('OP8', not badr, '%d of %d start rules as specified%s' % (len(rows) + len(goods) - len(badr), len(rows) + len(goods), (': ' + '; '.join(badr)) if badr else ''))
    # ---- OP9 a lab node with no token
    L = Node('lab', 5, '127.0.0.125', extra=['--open', '--open-ports', str(E1)]); wait(lambda: L.dline(), 10)
    a9 = L.ask('open-ports %d,%d' % (E1, E2)); l9 = L.dline(); L.stop()
    check('OP9', a9 == 'ok 2\n' and word(l9, 'ports') == '%d,%d' % (E1, E2), 'answer %r; DIAL ports=%s (CTL token=%s)' % (a9, word(l9, 'ports'), 'off'))
    # ---- OP10 (round 971, mt-node v9.8x; link-spec 15a) the store door on the control port. WRITTEN, NOT RUN. A lab node with a member's
    # door E1 and a test switch for the door's 180 s: the line's answers, each refusal, the DIAL line's words, the lapse (a third process, started here by hand with the switch). The dial of
    # a stranger THROUGH the door is the selftest's M971 in memory; with real processes it is owed (it needs a dialed pair as OP1's).
    S = Node('store', 6, '127.0.0.126', extra=['--open', '--open-ports', str(E1)]); wait(lambda: S.dline(), 10); d0 = S.dline()
    a1 = S.ask('store-port %d' % E2); d1 = S.dline(); bads = [S.ask(x) for x in ('store-port', 'store-port 0', 'store-port %d,%d' % (E2, E3), 'store-port %d' % E1, 'store-port %d' % S.ctl, 'store-port 0%d' % E2)]
    a2 = S.ask('open-ports %d,%d' % (E1, E2)); d2 = S.dline(); a3 = S.ask('store-port %d' % E3); a4 = S.ask('store-port -'); d4 = S.dline(); S.stop()
    kf = F('store3.x25519'); subprocess.run([BIN, '--make-keys', kf], capture_output=True, text=True, cwd=OUT)
    p3 = start([BIN, '--udp', str(UDP0 + 8), '--ctl', '127.0.0.1:%d' % (CTL0 + 8), '--keys', kf, '--open', '--stun', 'none', '--dht-boot', 'off', '--relay-offer', 'off', '--card', F('store3.own.card')], F('store3.out'), {'MTL_TEST': '1', 'MTL_TEST_STORE_LIFE_S': '3'})
    wait(lambda: ctl(CTL0 + 8, 'status'), 10); b1 = ctl(CTL0 + 8, 'store-port %d' % E2); l1 = next((l for l in ctl(CTL0 + 8, 'status').splitlines() if l.startswith('DIAL ')), ''); time.sleep(5.0); l2 = next((l for l in ctl(CTL0 + 8, 'status').splitlines() if l.startswith('DIAL ')), '')
    check('OP10', word(d0, 'store') == '-' and a1 == 'ok %d\n' % E2 and word(d1, 'store') == str(E2) and all(x.startswith('err ') for x in bads) and a2 == 'err port %d is the store door (store-port)\n' % E2 and word(d2, 'ports') == str(E1) and word(d2, 'store') == str(E2)
          and a3 == 'ok %d\n' % E3 and a4 == 'ok -\n' and word(d4, 'store') == '-' and num(d4, 'store_set') == 3 and num(d4, 'store_refused') == 6 and b1 == 'ok %d\n' % E2 and word(l1, 'store') == str(E2) and word(l2, 'store') == '-' and num(l2, 'store_lapsed') == 1,
          'store=%s at the start; `store-port %d` %r, store=%s; six lines of a wrong form %r; `open-ports` naming the door %r (ports=%s); another door %r; `-` %r, store=%s, store_set=%s, store_refused=%s; with a life of 3 s: %r, store=%s, 5 s later store=%s, store_lapsed=%s' % (
              word(d0, 'store'), E2, a1, word(d1, 'store'), [x.strip()[:40] for x in bads], a2, word(d2, 'ports'), a3, a4, word(d4, 'store'), word(d4, 'store_set'), word(d4, 'store_refused'), b1, word(l1, 'store'), word(l2, 'store'), word(l2, 'store_lapsed')))
    # ---- OP11 (round 974, mt-node v9.8y; link-spec 15b) `dial CARDFILE store` and the DIAL line's two words. WRITTEN, NOT RUN. The third
    # process of OP10 (open, no token) is asked to dial three cards of the stopped node's device key, made by the card tool (its `x=21:HEX`,
    # which every version of the tool takes): one with no field 21, one whose field 21 is three bytes, one that names port 0. Each must be
    # answered `err the card names no store door` from the card's structure, and no session must appear. A node that publishes no card says
    # store_card=0. OWED: the published card read back with field 21 (it needs a hand-over member), the dial through to a listener.
    def card21(name, hexv):
        path = F('store3.%s.card' % name); a = ['make', S.ckey, path, '8', 'seq=1', 'issued=%d' % int(time.time()), 'ttl=300', 'link=' + S.pub, 'pkind=1'] + (['x=21:' + hexv] if hexv else [])
        subprocess.run([CARD] + a, capture_output=True, text=True, cwd=OUT); return path
    card21('own', '')   # P997m: store3's own card (its --card, read at each dial): a dialer with none is refused before the dialed card's store door is read (mt-node's dc_control)
    n_before = len([l for l in ctl(CTL0 + 8, 'status').splitlines() if l.startswith('SESSION ')])
    r11 = [ctl(CTL0 + 8, 'dial %s store' % card21(n, h)) for n, h in (('none', ''), ('three', '58b100'), ('zero', '0000'))]
    r11p = ctl(CTL0 + 8, 'dial %s stores' % card21('word', '58b1')); l11 = next((l for l in ctl(CTL0 + 8, 'status').splitlines() if l.startswith('DIAL ')), '')
    n_after = len([l for l in ctl(CTL0 + 8, 'status').splitlines() if l.startswith('SESSION ')])
    check('OP11', all(x == 'err the card names no store door\n' for x in r11) and r11p == 'err a port 1-65535, or -\n' and word(l11, 'store_card') == '0' and num(l11, 'store_nofit') == 0 and n_after == n_before and all(os.path.exists(F('store3.%s.card' % n)) for n in ('none', 'three', 'zero', 'word')),
          '`dial CARD store` on a card with no field 21, one of three bytes, one naming port 0: %r; the word `stores` in the port\'s place: %r; the DIAL line ends store_card=%s store_nofit=%s; sessions %d -> %d' % (
              [x.strip() for x in r11], r11p.strip(), word(l11, 'store_card'), word(l11, 'store_nofit'), n_before, n_after))
    # ---- OP12 (round 982, mt-node v9.8zc; link-spec 15c, CTL-I5, CTL-I6) a quoted word on the `dial` line. WRITTEN, NOT RUN. On OP10's
    # third process: OP11's card with no field 21, copied into a folder whose name holds a space. The unquoted line must answer as
    # before (the path is cut at its space, and the next word is no port); the quoted line must READ the card (its answer is the
    # card's own: no store door); a path with no space answers alike quoted and unquoted; the four refusals. No session may appear.
    # OWED: a quoted dial that goes through to a holder (it needs OP11's owed pair).
    if 'M982' in subprocess.run([BIN, '--selftest'], capture_output=True, text=True).stdout:
        def qq(path): return '"' + path.replace('\\', '\\\\').replace('"', '\\"') + '"'
        sp = F('store3 with a space'); os.makedirs(sp, exist_ok=True); plain = F('store3.none.card'); spaced = os.path.join(sp, 'a card.card'); open(spaced, 'wb').write(open(plain, 'rb').read())
        a12 = ctl(CTL0 + 8, 'dial %s store' % spaced); b12 = ctl(CTL0 + 8, 'dial %s store' % qq(spaced)); c12 = ctl(CTL0 + 8, 'dial %s store' % plain); d12 = ctl(CTL0 + 8, 'dial %s "store"' % qq(plain))
        bad12 = [ctl(CTL0 + 8, x) for x in ('dial "%s store' % spaced.replace('\\', '\\\\'), 'dial "%s" store' % spaced if '\\' in spaced else 'dial "a\\b" store', 'dial %sx store' % qq(spaced), 'dial "" store')]
        want12 = ['err dial: a quoted word with no closing quote\n', 'err dial: in a quoted word a backslash stands before a quote or a backslash alone\n', "err dial: a space after a quoted word's closing quote\n", 'err dial: an empty quoted word\n']
        n12 = len([l for l in ctl(CTL0 + 8, 'status').splitlines() if l.startswith('SESSION ')])
        check('OP12', a12 == 'err a port 1-65535, or -\n' and b12 == 'err the card names no store door\n' and c12 == b12 and d12 == b12 and bad12 == want12 and n12 == n_before,
              'a card in a folder named with a space, unquoted %r, quoted %r; with no space, unquoted %r, quoted with a quoted `store` %r; the four refusals %r; sessions %d -> %d' % (
                  a12.strip(), b12.strip(), c12.strip(), d12.strip(), [x.strip() for x in bad12], n_before, n12))
    else: print('NOTE OP12 (link-spec 15c) needs a binary of round 982 (its selftest names M982)', flush=True)
except SystemExit: pass
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if AR.json: json.dump(RJ, open(AR.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
