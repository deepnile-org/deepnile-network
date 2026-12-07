# v9.3k (docs\link-path-spec.md section 19a; open item B.40): strangers through the member's relays. A member behind a
# router that lets only answers in is dialed through the relays its card names (field 17): a relay introduces the
# stranger (sealed), the member knocks its address once and registers the pair there; direct where the routers allow it,
# carried by that relay where they do not. v9.3j's DHT meeting point is gone. Sealed nodes (keys, no --peers), a fake
# DHT, two STUN servers, homes behind natbox.py, open relays outside every home (127.0.0.4x: MTL_TEST_PUBLIC). The card
# tool makes the cards (kind 1 at d 8: the nodes' test switches --dir-kind 1 --dir-dmin 8), the member's with
# `srelays=` from its node's own `srelays` answer.
#   ST1 the point: a head behind a port-restricted router dials a member behind one, the member's card naming two open
#       relays: "ok" within 20 s, an echo whole, the path direct, the first relay's intros 1, the second relay's s_in 0
#       and intros 0 (ST-I1), the member's knocks >= 1, no announce_peer at the fake DHT from either home (ST-I1); on
#       v9.3m and later also ST-I8: the first relay's log says "STRANGERS: an introduction" and names neither key
#   ST2 two hard routers (both symmetric): "ok", the path relayed (through the first relay), an echo whole; the second
#       relay carried nothing (ST-I5)
#   ST3 the door: 2,000 random 134-byte 'S's: the relay's door_mac1_bad up by them, its door_dh and intros unchanged;
#       50 right-mac1 'S's without mac2 (mac1 computed here from the relay's public key): cookie replies, no
#       introduction, no X25519, the member's knocks unchanged (ST-I2)
#   ST4 the card's first relay does not hold the member: its 's' 1 ("not here"), the second introduces: "ok"
#   ST5 seven heads of one network in a minute (the relay counts /16: MTL_TEST_NET4_BITS=16 there): six "ok", the
#       seventh "err not reached", the relay's st_rate 1 (ST-I6)
#   ST6 a short contact ("dial <card> -") to a port-restricted member: "ok"; nothing carried at the relay (pairs 0,
#       passed 0), both logs say "no carrying"
#   ST7 old and new (--old BIN, a v9.3j binary; skipped without it): a v9.3j head and a v9.3k port-restricted member:
#       "err not reached" (named in 19a); a v9.3k member whose only relay is a v9.3j node: `srelays` empty after 30 s
#   ST9 (v9.5o, directory-spec 10.7, DIR-I40) ST2's two symmetric homes and the member's relay; the head's node with --dir
#       and --dir-cards, `dir want` the member's block, `dir feed` its card (field 18, its door port: x=18:): within 40 s the
#       head's .route is five tokens, 127.0.1.x PORT NET OWN relay (NEEDS v9.5o: SKIP before)
#   ST9b (round 432, open item G.19 (c); directory-spec 10.7's "the link goes off the relay") ST9's frame on homes 225 and 226, both
#       routers with natbox's --open-file: once the head's .route says `relay` (40 s at most), both routers open (eim, eif) and
#       the link proves a direct path: the .route rewritten with four tokens (no `relay`) within 90 s (DIR-I40: the mark
#       follows the session within 0.5 s of its change). (round 435: round 432's "its NET no longer the relayed one" dropped:
#       the relay and the member's home are one /16 on this frame, and the .route's NET is a /16)
#   ST8 the head's router restarted (natbox again, no port kept) while the pair is up direct: up again within 15 s
#       through the pair relay (a new introduction: the relay's again >= 1); a timing case: --runs 10 at the end
#       (round 357, decision 201: or the pair relay carrying the way back, its passed count up after the restart: on
#       v9.3m and v9.6a the head's session comes BACK on relay:<the pair relay> at its QUIET, then goes direct again, with
#       no new introduction; the rule's point, up again within 15 s through the pair relay, kept)
#   python test_strangers.py BIN [--old OLDBIN] [--card-exe ..\..\mt-dir\out\mt-card.exe] [--only ST1,ST3] [--runs N] [--json out.json] [--st8-cap S]
#   (round 387, link-path-spec 22c: --st8-cap S, ST8's wait after the restart, 30 s by default; its pass is still up again within 15 s)
# Its ports: 39000-39999 (below 49152, open item B.31; no other test of this folder uses them). About 6 minutes; at most
# 10 nodes at once. Written 17 Nov, NOT RUN (the founder's order: every round's code first; the tests at the end; run it
# once on v9.3j first, the test of the test: ST1 and ST2 must fail there).
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default='')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default=''); ap.add_argument('--runs', type=int, default=1); ap.add_argument('--json', default='')
ap.add_argument('--st8-cap', type=float, default=30.0)   # (round 387: the measure of how long the old address is kept)
A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old) if A.old else ''; CARD = os.path.abspath(A.card_exe); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
def bin_v(b):
    try: st = subprocess.run([b, '--selftest'], capture_output=True, text=True, timeout=60).stdout
    except Exception: st = ''
    m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', st); return (int(m.group(1)), int(m.group(2)), m.group(3)) if m else (0, 0, '')
BIN_V = bin_v(BIN)
if BIN_V < (9, 3, 'j'): print('SKIP: strangers need mt-node v9.3j or later (this is %s)' % (BIN_V,)); sys.exit(0)
NEW = BIN_V >= (9, 3, 'k')   # (on v9.3j: the test of the test; the member's card has no field 17 there)
V93M = BIN_V >= (9, 3, 'm')   # (v9.3m: the relay's log names no one, ST-I8)
DHTP, STUNP, ECHO, NB, UDP0, CTL0 = 39001, 39010, 39020, 39050, 39300, 39600   # (natbox's inside port: NB + home, 39261-39272)
TYPES = {'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
         'symmetric':       dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0)}
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'strangers-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []; R = {}; NODES = []; BOXES = {}
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)   # (each node gets only the switches its case names)
    e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0   # (round 432, open item G.27 (w)) a dead node's call ends after 10 s of refused connects, not 40 tries (about 82 s)
    for _ in range(40):
        if time.time() > t_end: break
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except socket.timeout: return 'TIMEOUT'
        except OSError: return ''
        finally: s.close()
    return ''
def line(port, start_): return next((l for l in ctl(port, 'status').splitlines() if l.startswith(start_)), '')
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % k, l); return int(m.group(1)) if m else -1
def dials(port): return [tuple(l.split()) for l in ctl(port, 'dials').splitlines()[1:] if len(l.split()) == 6]
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def check(name, ok, detail): RES.append((name, ok)); R[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(64)
    def run():
        while True:
            c, _ = srv.accept()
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
def echo_through(addr, n=200000):
    host, port = addr.rsplit(':', 1)
    try: c = socket.create_connection((host, int(port)), timeout=10)
    except OSError: return False
    c.settimeout(15); data = b''.join(hashlib.sha256(str(i).encode()).digest() for i in range(n // 32)); got = bytearray()
    def rd():
        while len(got) < len(data):
            try: d = c.recv(1 << 16)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start()
    try: c.sendall(data)
    except OSError: pass
    th.join(20); c.close(); return bytes(got) == data

class Node:   # one mt-node; ip: an open node (outside every home), or home H behind natbox; relay: its offer on (4000)
    def __init__(s, tag, idx, ip=None, home=None, extra=(), env=None, own=None, relay=False, binary=None):
        s.tag, s.ctl, s.udp, s.ip = tag, CTL0 + idx, UDP0 + idx, ip
        b = binary or BIN
        s.key = os.path.join(OUT, tag + '.x25519'); s.ckey = os.path.join(OUT, tag + '.ed25519')
        s.pub = subprocess.run([b, '--make-keys', s.key], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
        extra = list(extra)
        if own is not None: s.own = s.card('own', **own); extra += ['--card', s.own]
        args = [b, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--bind', ip if ip else '127.%d.0.2' % home, '--keys', s.key, '--relay-offer', '4000' if relay else 'off', '--dir-kind', '1', '--dir-dmin', '8'] + extra
        e = {'MTL_TEST_NET4_BITS': '32'}
        e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'} if ip else {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home)})
        e.update(env or {}); s.out = os.path.join(OUT, tag + '.out'); s.p = start(args, s.out, e); NODES.append(s)
    def addr(s): return '%s:%d' % (s.ip, s.udp)
    def mapped(s, cap=10):
        t, l = wait(lambda: (lambda x: x if x.startswith('MAPPED ') and '?' not in x else '')(line(s.ctl, 'MAPPED ')), cap)
        return l.split()[1] if l else ''
    def card(s, name, d=8, member=False, ttl=300, addr='', srelays='', seq=1, x=''):   # (v9.5o: x=TYPE:HEX, a field as it is: ST9's 18)
        path = os.path.join(OUT, '%s.%s.card' % (s.tag, name))
        a = ['make', s.ckey, path, str(d), 'seq=%d' % seq, 'issued=%d' % int(time.time()), 'ttl=%d' % ttl, 'link=' + s.pub, 'pkind=1']
        if addr: a.append('addr=' + addr)
        if srelays: a.append('srelays=' + srelays)
        if x: a.append('x=' + x)
        if member: a += ['model=' + 'ab' * 16, 'split=0', 'last=9', 'width=4096']
        r = subprocess.run([CARD] + a, capture_output=True, text=True); m = re.search(r'key ([0-9a-f]{64})', r.stdout)
        s.dev = m.group(1) if m else ''; return path
    def srelays(s): w = ctl(s.ctl, 'srelays').split(); return (int(w[1]), w[2] if len(w) > 2 else '') if len(w) >= 2 and w[0] == 'SRELAYS' else (0, '')
    def log(s): return open(s.out, encoding='utf-8', errors='replace').read()
    def dial(s, card, port, extra='', tmo=25.0): return ctl(s.ctl, 'dial %s %s%s' % (card, port, (' ' + extra) if extra else ''), tmo).strip()
    def dline(s): return line(s.ctl, 'DIAL ')
    def sline(s): return line(s.ctl, 'STRANGERS ')
    def rline(s): return line(s.ctl, 'relay: ')
    def stop(s):
        try: s.p.kill()
        except Exception: pass
def stop_all():
    for n in NODES: n.stop()
    NODES.clear()
    for h, p in list(BOXES.items()):
        try: p.kill()
        except Exception: pass
    BOXES.clear(); time.sleep(0.5)
def natbox(h, kind='port-restricted', **over):
    t = dict(TYPES[kind]); t.update(over)
    args = [sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
    for k, v in t.items(): args += ['--' + k, str(v)]
    BOXES[h] = start(args, os.path.join(OUT, 'natbox-%d-%d.out' % (h, int(time.time() * 1000) % 100000))); return BOXES[h]
def entry(ip, port, pub):   # one entry of field 17: family 4, the address, the port (little-endian), the relay's link key
    return '04' + ''.join('%02x' % int(b) for b in ip.split('.')) + '%02x%02x' % (port & 255, port >> 8) + pub
def first_relay(hexf):   # the first entry's port (round 357: its two bytes are hex 10-13, after the family and the address; it read 12-15 before)
    return int(hexf[10:12], 16) | int(hexf[12:14], 16) << 8 if len(hexf) >= 78 else 0
def member(tag, idx, home, relays, kind='port-restricted', cap=25, extra=(), env=None, nb=None):   # a member behind its router, given its relays; its card once srelays names them (round 432: nb, natbox's options)
    natbox(home, kind, **(nb or {})); time.sleep(0.4)
    m = Node(tag, idx, home=home, extra=['--open', '--open-ports', str(ECHO)] + sum([['--relay', r.addr()] for r in relays], []) + list(extra), env=env)
    t, sr = wait(lambda: (lambda v: v if v[0] >= len(relays) else None)(m.srelays()), cap) if NEW else (None, (0, ''))
    sr = sr or m.srelays()
    m.mc = m.card('member', member=True, addr=m.mapped(), srelays=sr[1]); m.sr = sr
    return m, t
def dht_announces(ips, t0):   # the fake DHT's announce_peer lines from these addresses after t0
    p = os.path.join(OUT, 'fake_dht.log'); n = 0
    if not os.path.exists(p): return -1
    for l in open(p, encoding='utf-8', errors='replace'):
        w = l.split()
        try:
            if len(w) >= 5 and w[2] == 'announce_peer' and w[3] == 'from' and w[4].rsplit(':', 1)[0] in ips and float(w[0]) >= t0: n += 1
        except ValueError: pass
    return n

echo_srv(ECHO)
dht = start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun1 = start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
stun2 = start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
time.sleep(0.7)
want = lambda c: not ONLY or c in ONLY
try:
    if want('ST1'):   # the point
        r1 = Node('st1r1', 1, ip='127.0.0.41', relay=True); r2 = Node('st1r2', 2, ip='127.0.0.42', relay=True); r1.mapped(); r2.mapped()
        t0 = time.time(); m, tm = member('st1m', 3, 211, [r1, r2])
        natbox(212); time.sleep(0.4); h = Node('st1h', 4, home=212, own=dict()); h.mapped()
        first = r1 if first_relay(m.sr[1]) == r1.udp else r2; second = r2 if first is r1 else r1
        ta = time.time(); r = h.dial(m.mc, ECHO); dt = time.time() - ta
        loc = r.split()[1] if r.startswith('ok ') else ''; e_ok = bool(loc) and echo_through(loc)
        wait(lambda: [x for x in dials(h.ctl) if x[2] == 'direct'], 5); dh = dials(h.ctl)
        f1, f2 = first.sline(), second.sline(); ann = dht_announces(('127.0.0.211', '127.0.0.212'), t0)
        ok = m.sr[0] == 2 and r.startswith('ok 127.') and dt <= 20.5 and e_ok and len(dh) == 1 and dh[0][2] == 'direct' and num(f1, 'intros') == 1 and num(f2, 's_in') == 0 and num(f2, 'intros') == 0 and num(m.dline(), 'knocks') >= 1 and ann == 0
        fl = first.log(); i8 = 'STRANGERS: an introduction' in fl and h.pub[:16] not in fl and m.pub[:16] not in fl   # ST-I8 (v9.3m)
        if V93M: ok = ok and i8
        print('     ST-I8: the first relay\'s log names %s' % ('no one' if i8 else 'a key (or has no introduction line)'), flush=True)
        check('ST1', ok, 'srelays %s after %s s; dial %r in %.1f s; echo %s; head dials %s; first relay intros %d, second s_in %d intros %d; member knocks %d; announces at the DHT from the homes %d' %
              (m.sr[0], tm, r, dt, e_ok, dh, num(f1, 'intros'), num(f2, 's_in'), num(f2, 'intros'), num(m.dline(), 'knocks'), ann))
        stop_all()
    if want('ST2'):   # two hard routers: the pair relay carries
        r1 = Node('st2r1', 11, ip='127.0.0.41', relay=True); r2 = Node('st2r2', 12, ip='127.0.0.42', relay=True); r1.mapped(); r2.mapped()
        m, tm = member('st2m', 13, 213, [r1, r2], kind='symmetric')
        natbox(214, 'symmetric'); time.sleep(0.4); h = Node('st2h', 14, home=214, own=dict()); h.mapped()
        first = r1 if first_relay(m.sr[1]) == r1.udp else r2; second = r2 if first is r1 else r1
        ta = time.time(); r = h.dial(m.mc, ECHO, tmo=30); dt = time.time() - ta
        _, dh = wait(lambda: [x for x in dials(h.ctl) if x[2] == 'relayed'], 10)
        loc = r.split()[1] if r.startswith('ok ') else ''; e_ok = bool(loc) and echo_through(loc, 100000)
        l1, l2 = first.rline(), second.rline()
        ok = r.startswith('ok 127.') and bool(dh) and e_ok and num(l1, 'passed') > 0 and num(l2, 'passed') == 0
        check('ST2', ok, 'dial %r in %.1f s; head dials %s; echo %s; first relay passed %d, second %d' % (r, dt, dh, e_ok, num(l1, 'passed'), num(l2, 'passed')))
        stop_all()
    if want('ST9') and BIN_V < (9, 5, 'o'): print('SKIP ST9: the relayed mark on a .route needs v9.5o (this is %s)' % (BIN_V,))
    elif want('ST9'):   # v9.5o (directory-spec 10.7, DIR-I40): a relayed member's .route ends in `relay`
        r1 = Node('st9r1', 91, ip='127.0.0.41', relay=True); r1.mapped()
        m, tm = member('st9m', 92, 219, [r1], kind='symmetric')
        mc = m.card('member9', member=True, addr=m.mapped(), srelays=m.sr[1], seq=2, x='18:%02x%02x' % (ECHO & 255, ECHO >> 8))
        natbox(220, 'symmetric'); time.sleep(0.4)
        D9 = os.path.join(OUT, 'st9h-dir'); C9 = os.path.join(OUT, 'st9h-cards'); os.makedirs(D9, exist_ok=True); os.makedirs(C9, exist_ok=True)
        h = Node('st9h', 93, home=220, own=dict(), extra=['--dir', D9, '--dir-cards', C9], env={'MTL_TEST': '1'}); h.mapped()
        rw = ctl(h.ctl, 'dir want %s 0 9' % ('ab' * 16)); rf = ctl(h.ctl, 'dir feed %s' % mc)
        rp = os.path.join(C9, '%s-0-9.route' % m.dev)
        t9, rt = wait(lambda: (lambda q: open(q).read() if os.path.exists(q) else '')(rp), 40); tok = (rt or '').split()
        check('ST9', rw.startswith('ok') and rf.startswith('ok') and len(tok) == 5 and tok[4] == 'relay' and tok[0].startswith('127.0.1.'),
              'want %r, feed %r; the .route after %s s: %r' % (rw.strip(), rf.strip(), t9, (rt or '').strip()))
        stop_all()
    if want('ST9b') and BIN_V < (9, 5, 'o'): print('SKIP ST9b: the relayed mark on a .route needs v9.5o (this is %s)' % (BIN_V,))
    elif want('ST9b'):   # (round 432, G.19 (c)) the routers open: the .route loses `relay`
        OF = os.path.join(OUT, 'st9b.open')
        r1 = Node('st9br1', 94, ip='127.0.0.43', relay=True); r1.mapped()
        m, tm = member('st9bm', 95, 225, [r1], kind='symmetric', nb={'open-file': OF})
        mc = m.card('member9b', member=True, addr=m.mapped(), srelays=m.sr[1], seq=2, x='18:%02x%02x' % (ECHO & 255, ECHO >> 8))
        natbox(226, 'symmetric', **{'open-file': OF}); time.sleep(0.4)
        D9 = os.path.join(OUT, 'st9bh-dir'); C9 = os.path.join(OUT, 'st9bh-cards'); os.makedirs(D9, exist_ok=True); os.makedirs(C9, exist_ok=True)
        h = Node('st9bh', 96, home=226, own=dict(), extra=['--dir', D9, '--dir-cards', C9], env={'MTL_TEST': '1'}); h.mapped()
        rw = ctl(h.ctl, 'dir want %s 0 9' % ('ab' * 16)); rf = ctl(h.ctl, 'dir feed %s' % mc)
        rp = os.path.join(C9, '%s-0-9.route' % m.dev)
        rd = lambda: (lambda q: open(q).read() if os.path.exists(q) else '')(rp)
        t1, rt1 = wait(lambda: (lambda x: x if len(x.split()) == 5 and x.split()[4] == 'relay' else '')(rd()), 40); tok1 = (rt1 or '').split()
        open(OF, 'w').write('open\n'); to = time.time()
        t2, rt2 = wait(lambda: (lambda x: x if len(x.split()) == 4 else '')(rd()), 90); tok2 = (rt2 or '').split()
        hl = h.log(); said = 'relay' in hl and ('ROUTE' in hl or '.route' in hl)
        check('ST9b', rw.startswith('ok') and rf.startswith('ok') and t1 is not None and t2 is not None and tok2[0].startswith('127.0.1.'),   # (round 435: the NET clause dropped)
              'want %r, feed %r; the .route relayed after %s s: %r; the routers opened; four tokens %s s after: %r' % (rw.strip(), rf.strip(), t1, (rt1 or '').strip(), t2, (rt2 or '').strip()))
        stop_all()
    if want('ST3') and NEW:   # the door in front of 'S'
        r1 = Node('st3r1', 21, ip='127.0.0.41', relay=True); r1.mapped()
        m, tm = member('st3m', 22, 215, [r1])
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sk.bind(('127.0.0.1', 0))
        l0, s0, k0 = r1.rline(), r1.sline(), num(m.dline(), 'knocks')
        for i in range(2000):
            sk.sendto(b'MTR3S' + os.urandom(129), ('127.0.0.41', r1.udp))
            if i % 200 == 199: time.sleep(0.1)
        time.sleep(1.0); l1 = r1.rline()
        bad = num(l1, 'door_mac1_bad') - num(l0, 'door_mac1_bad'); dh1 = num(l1, 'door_dh') - num(l0, 'door_dh')
        k1 = hashlib.blake2b(b'MTR3 mac1' + bytes.fromhex(r1.pub), digest_size=32).digest()
        for i in range(50):
            body = b'MTR3S' + os.urandom(32) + os.urandom(24 + 25 + 16); body += hashlib.blake2b(body, digest_size=16, key=k1).digest() + b'\x00' * 16
            sk.sendto(body, ('127.0.0.41', r1.udp)); time.sleep(0.02)
        time.sleep(1.0); l2, s2 = r1.rline(), r1.sline(); sk.close()
        ok = bad >= 1990 and dh1 == 0 and num(l2, 'door_c_sent') - num(l1, 'door_c_sent') >= 1 and num(l2, 'door_dh') == num(l1, 'door_dh') and num(s2, 'intros') == num(s0, 'intros') and num(s2, 'seal_bad') == num(s0, 'seal_bad') and num(m.dline(), 'knocks') == k0
        check('ST3', ok, 'random: mac1_bad +%d, dh +%d; right mac1 without mac2: cookies +%d, dh +%d, intros %d -> %d, seal_bad %d -> %d; member knocks %d -> %d' %
              (bad, dh1, num(l2, 'door_c_sent') - num(l1, 'door_c_sent'), num(l2, 'door_dh') - num(l1, 'door_dh'), num(s0, 'intros'), num(s2, 'intros'), num(s0, 'seal_bad'), num(s2, 'seal_bad'), k0, num(m.dline(), 'knocks')))
        stop_all()
    if want('ST4') and NEW:   # the card's first relay does not hold the member
        r1 = Node('st4r1', 31, ip='127.0.0.41', relay=True); r2 = Node('st4r2', 32, ip='127.0.0.42', relay=True, extra=['--dht-boot', 'off']); r1.mapped(); r2.mapped()   # (R2 never announces: the member cannot find it and welcome there)
        m, tm = member('st4m', 33, 216, [r1])
        mc = m.card('two', member=True, addr=m.mapped(), srelays=entry('127.0.0.42', r2.udp, r2.pub) + m.sr[1], seq=2)
        natbox(217); time.sleep(0.4); h = Node('st4h', 34, home=217, own=dict()); h.mapped()
        r = h.dial(mc, ECHO); s1, s2 = r1.sline(), r2.sline()
        ok = r.startswith('ok 127.') and num(s2, 'not_here') == 1 and num(s1, 'intros') == 1 and 'the member is not here' in h.log()
        check('ST4', ok, 'dial %r; the first (not holding) not_here %d; the second intros %d' % (r, num(s2, 'not_here'), num(s1, 'intros')))
        stop_all()
    if want('ST5') and NEW:   # seven heads of one network in a minute
        r1 = Node('st5r1', 41, ip='127.0.0.41', relay=True, env={'MTL_TEST_NET4_BITS': '16'}); r1.mapped()
        m, tm = member('st5m', 42, 218, [r1])
        hs = [Node('st5h%d' % i, 43 + i, ip='127.0.0.%d' % (51 + i), own=dict()) for i in range(7)]
        for x in hs: x.mapped()
        t0 = time.time(); rs = [x.dial(m.mc, ECHO) for x in hs]; dt = time.time() - t0
        oks = sum(1 for r in rs[:6] if r.startswith('ok ')); s1 = r1.sline()
        ok = dt < 60 and oks == 6 and rs[6].startswith('err not reached') and num(s1, 'st_rate') == 1 and num(s1, 'intros') == 6
        check('ST5', ok, '%d of the first 6 ok, the seventh %r, in %.1f s; relay intros %d, st_rate %d' % (oks, rs[6], dt, num(s1, 'intros'), num(s1, 'st_rate')))
        stop_all()
    if want('ST6') and NEW:   # a short contact: no carrying
        r1 = Node('st6r1', 51, ip='127.0.0.41', relay=True); r1.mapped()
        m, tm = member('st6m', 52, 219, [r1])
        h = Node('st6h', 53, ip='127.0.0.60', own=dict()); h.mapped()
        r = h.dial(m.mc, '-'); time.sleep(3); l1 = r1.rline()
        ok = r == 'ok' and num(l1, 'passed') == 0 and re.search(r'pairs 0\b', l1) is not None and 'no carrying' in h.log() and 'no carrying' in m.log()
        check('ST6', ok, 'short contact %r; relay passed %d, %s; head says no carrying: %s; member: %s' % (r, num(l1, 'passed'), (re.search(r'pairs \d+', l1) or [''])[0], 'no carrying' in h.log(), 'no carrying' in m.log()))
        stop_all()
    if want('ST7') and NEW:   # old and new
        if not OLD or bin_v(OLD) >= (9, 3, 'k'): print('SKIP ST7: --old must name a v9.3j binary', flush=True)
        else:
            r1 = Node('st7r1', 61, ip='127.0.0.41', relay=True); r1.mapped()
            m, tm = member('st7m', 62, 220, [r1])
            natbox(221); time.sleep(0.4); h = Node('st7h', 63, home=221, own=dict(), binary=OLD); h.mapped()
            r_old = h.dial(m.mc, ECHO)
            ro = Node('st7ro', 64, ip='127.0.0.43', relay=True, binary=OLD); ro.mapped()
            natbox(222); time.sleep(0.4); m2 = Node('st7m2', 65, home=222, extra=['--open', '--open-ports', str(ECHO), '--relay', ro.addr(), '--dht-boot', 'off']); time.sleep(30)   # (no DHT: the old relay is its only one)
            n2 = m2.srelays()
            ok = r_old.startswith('err not reached') and n2[0] == 0 and n2[1] == ''
            check('ST7', ok, 'a v9.3j head to a v9.3k port-restricted member: %r; a v9.3k member with only a v9.3j relay: srelays %s' % (r_old, n2))
        stop_all()
    if want('ST8') and NEW:   # the head's router restarted while up: up again through a new introduction
        times = []
        for run in range(A.runs):
            r1 = Node('st8r1-%d' % run, 71, ip='127.0.0.41', relay=True); r1.mapped()
            m, tm = member('st8m-%d' % run, 72, 223, [r1])
            natbox(224, pp=0); time.sleep(0.4); h = Node('st8h-%d' % run, 73, home=224, own=dict()); h.mapped()
            r = h.dial(m.mc, ECHO); loc = r.split()[1] if r.startswith('ok ') else ''
            wait(lambda: [x for x in dials(h.ctl) if x[2] == 'direct'], 5); a0 = h.mapped()
            p0 = num(r1.rline(), 'passed'); BOXES[224].kill(); time.sleep(0.5); natbox(224, pp=0); tb = time.time()
            t, _ = wait(lambda: [x for x in dials(h.ctl) if x[1] == 'up' and x[2] in ('direct', 'relayed')] and h.mapped(2) != a0 and echo_through(loc, 20000), A.st8_cap, 0.5)
            s1 = r1.sline(); p1 = num(r1.rline(), 'passed'); up_again = t is not None and t <= 15
            times.append(t)
            check('ST8 run %d' % (run + 1), r.startswith('ok ') and up_again and (num(s1, 'again') >= 1 or num(s1, 'intros') >= 2 or p1 > p0 >= 0),
                  'dial %r; up again (echo whole) after the router restarted: %s s; relay intros %d again %d; the pair relay passed %d -> %d' % (r, t, num(s1, 'intros'), num(s1, 'again'), p0, p1))
            stop_all()
        if A.runs > 1: print('ST8 times: %s' % times, flush=True)
finally:
    stop_all()
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
