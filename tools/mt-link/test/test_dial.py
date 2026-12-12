# v9.3j (docs\link-path-spec.md section 19; plan 02's 02.15): dial by card, the open member, short contacts, hints,
# expected keys, the sealed datagram. Sealed nodes (keys, no --peers), a fake DHT, two STUN servers; homes behind
# natbox.py where a case says so, else open nodes outside every home (127.0.0.1xx: MTL_TEST_PUBLIC). Cards are made by
# the card tool (tools\mt-dir\out\mt-card.exe); the nodes take kind 1 at d 8 by their test switches (--dir-kind 1
# --dir-dmin 8), but DL1, which takes the network's kind 2 (Argon2id) at d 3. Every member counts a stranger's network
# by its whole address here (MTL_TEST_NET4_BITS=32, a test switch: natbox's homes and these nodes all sit in 127.0/16).
#   DL1  a head dials a member known only by its card (two port-restricted homes; kind-2 cards): "ok" within 20 s, a TCP
#        echo through the map whole, the path direct, each side's proof check counted (argon >= 1). v9.3k (19a): the
#        first contact goes through an open relay the member's card names (field 17, from the member's `srelays`)
#   DL2  the member's card with one byte changed: "err the card does not check", no packet to the member (its log: no
#        stranger; its handshakes unchanged), no partner left at the head
#   DL3  the head's F_CARD names another link key ("as" a card made with another key): the member drops the session
#        (link_bad 1, the key excluded), the dial "err ...", nothing served
#   DL4  an --open member: the head is served on --open-ports (an echo) and refused on any other port (the stream closed,
#        the member's REFUSED line), though a program listens there; a stranger that sends no card (MTL_TEST_NO_FCARD, a
#        test switch) dropped in 5 s (no_card 1), and its next try within 60 s not answered (excluded >= 1)
#   DL5  nine serving strangers in a minute (nine networks): eight "ok", the ninth refused (rate 1)
#   DL5b forty datagram-only strangers in a minute: 32 "ok", the other 8 refused (rate 8)
#   DL6  a dialed partner idle (MTL_TEST_IDLE_S=15, a test switch for the 10 minutes): undialed at both ends in 25 s
#   DL7  a short contact: a datagram each way delivered (through --dgram, its sender's device key named); one sent while
#        the member drops the head's packets (testdrop) never arrives, nor later (never resent); a hint (an expired
#        card, "hint"): the directory's datagrams (user 1) pass, another user's do not until a fresh card is dialed;
#        then the same key dialed with a port: the member moves it to the serving pool, an echo through the map
#   DL8  the pool of maps (MTL_TEST_MAP_POOL=3, a test switch for the 254): a 4th dial undials the idle longest; with a
#        stream open on each of 3 partners, a 4th dial is "err full"
#   DL9  eight expected dialers ("expect" for each) in a minute, then nine strangers: the eight expected and the first
#        eight strangers served, the ninth refused (the expected spent none of the minute's 8 nor of the 16 places)
#   DL9b sixteen serving strangers at once (two minutes: 8 a minute) and an expected key: it is served and none of the
#        sixteen closed; then a 17th "expect" line alive is answered "full"
#   DL10 (v9.5z, link-path-spec 19b, round 347) crossing dials by card: two open members, each dialling the other's card
#        with its own as F_CARD at the same moment, their first messages held back by testdrop for 0.3 s so that both dials
#        wait and cross; four pairs of fresh keys (either key the lower). Three pairs short to short: both "ok" within 20 s
#        and one session between them, the lower key's dial (up, short) and its entry at the higher (in-dir); the higher's
#        dial yielded (Y = 1); the lower's holds (H) reported, not judged (round 352, decision 197: when the lower's own dial
#        is up before the higher's first message reaches it, it has nothing to hold, and LP-X2's outcome, one session, the
#        lower's dial, the higher yielded, is whole: G.27 (ai); rounds 347 and 351 saw H = 0 at a pair in 5 runs, every one
#        with Y = 1, one session and hs_bad 0; H >= 0 still needs the DIAL line's crossed= field). The fourth: A's dial with
#        maps (its echo port) and B's short: both "ok", an echo through A's map whole, A's dial up "full"; one session
#        when A's key is the lower (B's short dial yielded), two when it is the higher (a dial with maps never yields).
#        v9.5y: both dials "err not reached" (each side dropped the other's first message as "a role that is not its key's")
#   DL11 (v9.8zk, round 1001; directory-spec G.5 (d), link-spec K1's exception) a short contact in use, datagrams only, kept:
#        datagrams each way, then for 130 s a datagram each way every 15 s (so its 30 s idle never comes: 1001's fourth
#        addendum; nothing reliable, so nothing K1 counts as progress, its KEEPs 25 s apart): no "60 s without progress"
#        reset at either end (no RESET line at all), the dial still up and short, the member's entry in-dir, every exchange
#        through; then the member stopped, the head's program still sending every 10 s: the head's 40 s QUIET ("nothing
#        from it in 40 s") and its "60 s without a packet" within 75 s. v9.5c to v9.8zj fail it (both ends reset 60 s
#        after UP, as round 997's night: 135 such resets)
#   python test_dial.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--only DL1,DL7] [--json out.json]
# Its ports: 38000-38999 (below 49152, open item B.31; no other test of this folder uses them). About 11 minutes; at most
# 41 nodes at once (DL5b: ~10 MB each).
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default=''); ap.add_argument('--json', default='')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 3, 'j'): print('SKIP: dial by card needs mt-node v9.3j or later (this is %s)' % (BIN_V,)); sys.exit(0)
DHTP, STUNP, ECHO, OTHER, NB, UDP0, CTL0, APP0 = 38001, 38010, 38020, 38021, 38050, 38300, 38600, 38900   # (natbox's inside port: NB + home, 38251-38252)
TYPES = {'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0)}
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'dial-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []; R = {}; NODES = []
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
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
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
def dials(port):   # [(id, state, path, local, idle, kind)]
    return [tuple(l.split()) for l in ctl(port, 'dials').splitlines()[1:] if len(l.split()) == 6]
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
def echo_through(addr, n=200000):   # bytes sent through a map come back whole (the member's echo); False when refused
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

class Node:   # one mt-node; ip: an open node's own address (outside every home), or None with home: behind natbox's home H
    # own: a dict for card(): this node dials, and its own (observer) card, made before it starts, is given by --card
    def __init__(s, tag, idx, ip=None, home=None, extra=(), env=None, own=None):
        s.tag, s.ctl, s.udp = tag, CTL0 + idx, UDP0 + idx
        s.key = os.path.join(OUT, tag + '.x25519'); s.ckey = os.path.join(OUT, tag + '.ed25519')
        s.pub = subprocess.run([BIN, '--make-keys', s.key], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
        extra = list(extra)
        if own is not None: s.own = s.card('own', **own); extra += ['--card', s.own]
        args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--bind', ip if ip else '127.%d.0.2' % home, '--keys', s.key, '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8'] + extra
        e = {'MTL_TEST_NET4_BITS': '32'}
        e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'} if ip else {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home)})
        e.update(env or {}); s.out = os.path.join(OUT, tag + '.out'); s.p = start(args, s.out, e); NODES.append(s)
    def mapped(s, cap=10):
        t, l = wait(lambda: (lambda x: x if x.startswith('MAPPED ') and '?' not in x else '')(line(s.ctl, 'MAPPED ')), cap)
        return l.split()[1] if l else ''
    def card(s, name, d=8, member=False, pkind=1, ttl=300, issued=None, addr='', link=None, seq=1, srelays=''):   # a card of this node's device key: its path and the device key's hex (v9.3k: srelays, field 17 in hex)
        path = os.path.join(OUT, '%s.%s.card' % (s.tag, name))
        a = ['make', s.ckey, path, str(d), 'seq=%d' % seq, 'issued=%d' % (issued if issued is not None else int(time.time())), 'ttl=%d' % ttl, 'link=' + (link or s.pub), 'pkind=%d' % pkind]
        if addr: a.append('addr=' + addr)
        if srelays: a.append('srelays=' + srelays)
        if member: a += ['model=' + 'ab' * 16, 'split=0', 'last=9', 'width=4096']
        r = subprocess.run([CARD] + a, capture_output=True, text=True); m = re.search(r'key ([0-9a-f]{64})', r.stdout)
        s.dev = m.group(1) if m else ''; return path
    def log(s): return open(s.out, encoding='utf-8', errors='replace').read()
    def dial(s, card, port, extra='', tmo=25.0): return ctl(s.ctl, 'dial %s %s%s' % (card, port, (' ' + extra) if extra else ''), tmo).strip()
    def dline(s): return line(s.ctl, 'DIAL ')
    def stop(s):
        try: s.p.kill()
        except Exception: pass
def stop_all():
    for n in NODES: n.stop()
    NODES.clear()
def natbox(h):
    args = [sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
    for k, v in TYPES['port-restricted'].items(): args += ['--' + k, str(v)]
    return start(args, os.path.join(OUT, 'natbox-%d.out' % h))
def member_card(m, **kw):   # the member's own card: its block, its link key, the address strangers knock at
    return m.card('member', member=True, addr=m.mapped() if 'addr' not in kw else kw.pop('addr'), **kw)
def head(tag, idx, ip, extra=(), env=None, **kw):   # an open node that dials: its observer card (no block) given by --card
    return Node(tag, idx, ip=ip, extra=extra, env=env, own=kw)

echo_srv(ECHO); echo_srv(OTHER)
dht = start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun1 = start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
stun2 = start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
time.sleep(0.7)
want = lambda c: not ONLY or c in ONLY
try:
    if want('DL1'):   # two port-restricted homes, kind-2 cards (Argon2id at d 3): the first contact meets on the DHT (v9.3k: through the member's relay)
        nb1, nb2 = natbox(201), natbox(202); time.sleep(0.5)
        rx = []   # v9.3k (19a): an open relay (its offer on) the member registers its welcome with; its card names it (field 17)
        if BIN_V >= (9, 3, 'k'): rl1 = Node('dl1r', 145, ip='127.0.0.99', extra=['--relay-offer', '4000']); rl1.mapped(); rx = ['--relay', '127.0.0.99:%d' % rl1.udp]
        m = Node('dl1m', 1, home=201, extra=['--open', '--open-ports', str(ECHO), '--dir-kind', '2', '--dir-dmin', '3'] + rx)
        sr = ''
        if rx:
            _, w_ = wait(lambda: (lambda x: x if len(x) >= 3 and x[0] == 'SRELAYS' and x[1] != '0' else None)(ctl(m.ctl, 'srelays').split()), 25)
            sr = w_[2] if w_ else ''
        mc = member_card(m, d=3, pkind=2, srelays=sr)
        h = Node('dl1h', 2, home=202, extra=['--dir-kind', '2', '--dir-dmin', '3'], own=dict(d=3, pkind=2)); h.mapped()
        t0 = time.time(); r = h.dial(mc, ECHO); dt = time.time() - t0
        loc = r.split()[1] if r.startswith('ok ') else ''
        echo_ok = bool(loc) and echo_through(loc)
        wait(lambda: [x for x in dials(h.ctl) if x[2] == 'direct'], 5)   # (the nominated path checked: a second after "ok" at most)
        dh, dm = dials(h.ctl), dials(m.ctl)
        ok = r.startswith('ok 127.') and dt <= 20.5 and echo_ok and len(dh) == 1 and dh[0][1] == 'up' and dh[0][2] == 'direct' and len(dm) == 1 and dm[0][5] == 'in-serving' and num(h.dline(), 'argon') >= 1 and num(m.dline(), 'argon') >= 1
        check('DL1', ok, 'dial: %r in %.1f s; echo whole: %s; head dials %s; member dials %s; argon head %d member %d; knocks %d' % (r, dt, echo_ok, dh, dm, num(h.dline(), 'argon'), num(m.dline(), 'argon'), num(m.dline(), 'knocks')))
        stop_all(); nb1.kill(); nb2.kill(); time.sleep(0.5)
    if want('DL2'):   # a card with one byte changed: refused before any packet
        m = Node('dl2m', 3, ip='127.0.0.101', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        h = head('dl2h', 4, '127.0.0.102'); h.mapped()
        w = bytearray(open(mc, 'rb').read()); w[len(w) // 2] ^= 0x10; bad = mc + '.bad'; open(bad, 'wb').write(bytes(w))
        r = h.dial(bad, ECHO); time.sleep(2)
        ok = r == 'err the card does not check' and 'STRANGER' not in m.log() and not dials(h.ctl) and not dials(m.ctl) and num(h.dline(), 'card_bad') == 1
        check('DL2', ok, 'dial: %r; the member saw a stranger: %s; head partners %s; card_bad %d' % (r, 'STRANGER' in m.log(), dials(h.ctl), num(h.dline(), 'card_bad')))
        stop_all()
    if want('DL3'):   # the head's F_CARD names another link key: the member drops it, the key excluded
        m = Node('dl3m', 5, ip='127.0.0.103', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        h = head('dl3h', 6, '127.0.0.104'); h.mapped()
        other = subprocess.run([BIN, '--make-keys', os.path.join(OUT, 'dl3-other.x25519')], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
        wrong = h.card('wrong', link=other, seq=2)
        r = h.dial(mc, ECHO, 'as ' + wrong); time.sleep(1)
        l = m.dline(); ok = r.startswith('err') and num(l, 'link_bad') == 1 and not [x for x in dials(m.ctl) if x[1] == 'in'] and 'its card\'s link key is not its handshake\'s' in m.log()
        check('DL3', ok, 'dial: %r; member link_bad %d; member dials %s' % (r, num(l, 'link_bad'), dials(m.ctl)))
        stop_all()
    if want('DL4'):   # --open-ports only; no card: dropped in 5 s, then not answered for 60 s
        m = Node('dl4m', 7, ip='127.0.0.105', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        h = head('dl4h', 8, '127.0.0.106'); h.mapped()
        r1 = h.dial(mc, ECHO); e1 = r1.startswith('ok ') and echo_through(r1.split()[1])
        r2 = h.dial(mc, OTHER); e2 = r2.startswith('ok ') and echo_through(r2.split()[1], 20000); time.sleep(0.5)
        refused = 'REFUSED' in m.log() and ('port %d' % OTHER) in m.log()
        n = head('dl4n', 9, '127.0.0.107', env={'MTL_TEST_NO_FCARD': '1'}); n.mapped()
        t0 = time.time(); r3 = n.dial(mc, ECHO); t3 = time.time() - t0
        nc = num(m.dline(), 'no_card'); r4 = n.dial(mc, ECHO); ex = num(m.dline(), 'excluded')
        ok = e1 and r2.startswith('ok ') and not e2 and refused and r3.startswith('err') and nc == 1 and r4.startswith('err') and ex >= 1
        check('DL4', ok, 'open port: %r echo %s; other port: %r echo %s (refused at the member: %s); no card: %r after %.1f s, no_card %d; again: %r, excluded %d' % (r1, e1, r2, e2, refused, r3, t3, nc, r4, ex))
        stop_all()
    if want('DL5'):   # nine serving strangers in a minute, nine networks
        m = Node('dl5m', 10, ip='127.0.0.108', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        hs = [head('dl5s%d' % i, 11 + i, '127.0.0.%d' % (111 + i)) for i in range(9)]
        for x in hs: x.mapped()
        t0 = time.time(); rs = [x.dial(mc, ECHO) for x in hs]; dt = time.time() - t0
        oks = sum(1 for r in rs if r.startswith('ok ')); l = m.dline()
        ok = dt < 60 and oks == 8 and rs[8].startswith('err') and num(l, 'rate') == 1
        check('DL5', ok, '%d of 9 ok in %.1f s; the ninth: %r; member rate %d' % (oks, dt, rs[8], num(l, 'rate')))
        stop_all()
    if want('DL5b'):   # forty datagram-only strangers in a minute: 32 taken
        m = Node('dl5bm', 30, ip='127.0.0.109', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        hs = [head('dl5bs%d' % i, 31 + i, '127.0.0.%d' % (120 + i)) for i in range(40)]
        for x in hs: x.mapped()
        rs = [None] * 40; t0 = time.time()
        def go(i): rs[i] = hs[i].dial(mc, '-')
        for k in range(0, 40, 8):
            th = [threading.Thread(target=go, args=(i,)) for i in range(k, k + 8)]
            for x in th: x.start()
            for x in th: x.join()
        dt = time.time() - t0; oks = sum(1 for r in rs if r == 'ok'); l = m.dline()
        ok = dt < 60 and oks == 32 and num(l, 'rate') == 8 and len([x for x in dials(m.ctl) if x[5] == 'in-dir']) == 32
        check('DL5b', ok, '%d of 40 ok in %.1f s; refused %s; member rate %d; in-dir %d' % (oks, dt, sorted(set(r for r in rs if r != 'ok')), num(l, 'rate'), len([x for x in dials(m.ctl) if x[5] == 'in-dir'])))
        stop_all()
    if want('DL6'):   # a dialed partner idle (15 s here for the 10 minutes): undialed at both ends
        m = Node('dl6m', 80, ip='127.0.0.160', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        h = head('dl6h', 81, '127.0.0.161', env={'MTL_TEST_IDLE_S': '15'}); h.mapped()
        r = h.dial(mc, ECHO); t1, _ = wait(lambda: not dials(h.ctl) and not dials(m.ctl), 30)
        ok = r.startswith('ok ') and t1 is not None and 13 <= t1 <= 25 and 'idle 10 minutes' in h.log()
        check('DL6', ok, 'dial: %r; both ends empty after %s s; the head\'s reason said: %s' % (r, t1, 'idle 10 minutes' in h.log()))
        stop_all()
    if want('DL7'):   # datagrams both ways; one dropped on the way is never resent; a hint's gate
        am = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); am.bind(('127.0.0.1', APP0)); am.settimeout(0.2)
        ah = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); ah.bind(('127.0.0.1', APP0 + 1)); ah.settimeout(0.2)
        m = Node('dl7m', 82, ip='127.0.0.162', extra=['--open', '--open-ports', str(ECHO), '--dgram', '127.0.0.1:%d' % APP0], env={'MTL_TEST': '1'}); mc = member_card(m)   # (MTL_TEST: its testdrop, v9.6l's link-spec 14)
        h = head('dl7h', 83, '127.0.0.163', extra=['--dgram', '127.0.0.1:%d' % (APP0 + 1)]); h.mapped()
        hdev = h.dev
        def local_port(n): mm = re.search(r'taken from it at 127\.0\.0\.1:(\d+)', n.log()); return int(mm.group(1)) if mm else 0
        def recv_all(sk, secs):
            got = []; t0 = time.time()
            while time.time() - t0 < secs:
                try: got.append(sk.recv(4096))
                except socket.timeout: pass
            return got
        r = h.dial(mc, '-'); mdev = m.dev   # (the member's device key: its card's field 1)
        hp, mp = local_port(h), local_port(m)
        ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x07' + b'to the member', ('127.0.0.1', hp)); g1 = recv_all(am, 2)
        am.sendto(b'DG1' + bytes.fromhex(hdev) + b'\x07' + b'to the head', ('127.0.0.1', mp)); g2 = recv_all(ah, 2)
        both = g1 == [b'DG1' + bytes.fromhex(hdev) + b'\x07' + b'to the member'] and g2 == [b'DG1' + bytes.fromhex(mdev) + b'\x07' + b'to the head']
        out0 = num(h.dline(), 'out'); ctl(m.ctl, 'testdrop %d' % h.udp); time.sleep(0.2)
        ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x07' + b'lost', ('127.0.0.1', hp)); time.sleep(1.0); ctl(m.ctl, 'testdrop 0')
        g3 = recv_all(am, 4); out1 = num(h.dline(), 'out')
        ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x07' + b'after', ('127.0.0.1', hp)); g4 = recv_all(am, 2)
        never = b'lost' not in b''.join(g3 + g4) and out1 == out0 + 1 and any(x.endswith(b'after') for x in g4)
        # the hint: an expired card is "old" without hint; with it, user 1 only until a fresh card
        ctl(h.ctl, 'undial ' + mdev); time.sleep(1)
        old = m.card('old', member=True, addr=m.mapped(), issued=int(time.time()) - 400, ttl=300, seq=3)
        r_old = h.dial(old, '-'); r_hint = h.dial(old, '-', 'hint')
        ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x02' + b'user two', ('127.0.0.1', hp)); ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x01' + b'the directory', ('127.0.0.1', hp)); g5 = recv_all(am, 2)
        fresh = m.card('fresh', member=True, addr=m.mapped(), seq=4); r_fresh = h.dial(fresh, '-')
        ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x02' + b'user two again', ('127.0.0.1', hp)); g6 = recv_all(am, 2)
        hint_ok = r_old == 'err the card is old' and r_hint == 'ok' and [x[-13:] for x in g5] == [b'the directory'] and r_fresh == 'ok' and any(x.endswith(b'user two again') for x in g6)
        r_up = h.dial(fresh, ECHO); up_ok = r_up.startswith('ok ') and echo_through(r_up.split()[1], 50000)   # the short contact becomes a dialed partner: the member moves it to the serving pool
        ok = r == 'ok' and hp > 0 and mp > 0 and both and never and hint_ok and up_ok
        check('DL7', ok, 'short contact: %r; both ways: %s; one dropped never came (out %d -> %d): %s; old: %r, hint: %r, through the hint: %s, fresh: %r, user 2 after: %s; with a port then: %r echo %s' % (r, both, out0, out1, never, r_old, r_hint, g5, r_fresh, bool(g6), r_up, up_ok))
        am.close(); ah.close(); stop_all()
    if want('DL8'):   # the pool of maps (3 here for the 254)
        ms = [Node('dl8m%d' % i, 84 + i, ip='127.0.0.%d' % (164 + i), extra=['--open', '--open-ports', str(ECHO)]) for i in range(4)]
        cs = [member_card(x) for x in ms]
        h = head('dl8h', 90, '127.0.0.170', env={'MTL_TEST_MAP_POOL': '3'}); h.mapped()
        rs = []
        for i in range(3): rs.append(h.dial(cs[i], ECHO)); time.sleep(1.5)
        r4 = h.dial(cs[3], ECHO); time.sleep(1)
        ids = [x[0] for x in dials(h.ctl)]
        first_gone = ms[0].dev not in ids and all(x.dev in ids for x in ms[1:])
        held = []   # a stream open on each of the 3: none idle
        for x in dials(h.ctl):
            hp_, pt = x[3].split(',')[0].rsplit(':', 1)
            try: held.append(socket.create_connection((hp_, int(pt)), timeout=5))
            except OSError: pass
        time.sleep(1.5); r5 = h.dial(cs[0], ECHO)
        for c in held: c.close()
        ok = all(r.startswith('ok ') for r in rs) and r4.startswith('ok ') and first_gone and 'the pool of maps is full' in h.log() and len(held) == 3 and r5 == 'err full'
        check('DL8', ok, 'three: %s; the 4th: %r, the idle longest undialed: %s; with a stream on each of 3: %r' % ([r[:2] for r in rs], r4, first_gone, r5))
        stop_all()
    if want('DL9'):   # eight expected, then nine strangers, in one minute
        m = Node('dl9m', 100, ip='127.0.0.171', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        ex = [head('dl9e%d' % i, 101 + i, '127.0.0.%d' % (172 + i)) for i in range(8)]
        st = [head('dl9s%d' % i, 110 + i, '127.0.0.%d' % (180 + i)) for i in range(9)]
        for x in ex + st: x.mapped()
        for x in ex: ctl(m.ctl, 'expect %s 120' % x.pub)
        t0 = time.time(); re_ = [x.dial(mc, ECHO) for x in ex]; rs = [x.dial(mc, ECHO) for x in st]; dt = time.time() - t0
        dm = dials(m.ctl); l = m.dline()
        ok = dt < 60 and all(r.startswith('ok ') for r in re_) and all(r.startswith('ok ') for r in rs[:8]) and rs[8].startswith('err') and len([x for x in dm if x[5] == 'in-expected']) == 8 and len([x for x in dm if x[5] == 'in-serving']) == 8 and num(l, 'rate') == 1
        check('DL9', ok, 'expected: %d ok; strangers: %d ok, the ninth %r; in %.1f s; member: expected %d, serving %d, rate %d' % (sum(1 for r in re_ if r.startswith('ok')), sum(1 for r in rs[:8] if r.startswith('ok')), rs[8], dt,
              len([x for x in dm if x[5] == 'in-expected']), len([x for x in dm if x[5] == 'in-serving']), num(l, 'rate')))
        stop_all()
    if want('DL9b'):   # sixteen serving strangers at once, then an expected key; a 17th expect line
        m = Node('dl9bm', 120, ip='127.0.0.190', extra=['--open', '--open-ports', str(ECHO)]); mc = member_card(m)
        st = [head('dl9bs%d' % i, 121 + i, '127.0.0.%d' % (191 + i)) for i in range(16)]
        e = head('dl9be', 140, '127.0.0.210')
        for x in st + [e]: x.mapped()
        r1 = [x.dial(mc, ECHO) for x in st[:8]]; time.sleep(61); mc = member_card(m, seq=2)   # (the minute's 8 again; a fresh card)
        r2 = [x.dial(mc, ECHO) for x in st[8:]]
        serving = len([x for x in dials(m.ctl) if x[5] == 'in-serving'])
        ctl(m.ctl, 'expect %s 120' % e.pub); r3 = e.dial(mc, ECHO); time.sleep(1)
        dm = dials(m.ctl); serving2 = len([x for x in dm if x[5] == 'in-serving']); expd = len([x for x in dm if x[5] == 'in-expected'])
        lines = [ctl(m.ctl, 'expect %s 60' % ('%064x' % (i + 1))).strip() for i in range(16)]   # 1 alive + 15 = 16; the 17th full
        ok = all(r.startswith('ok ') for r in r1 + r2) and serving == 16 and r3.startswith('ok ') and serving2 == 16 and expd == 1 and num(m.dline(), 'evicted') == 0 and lines[:15] == ['ok'] * 15 and lines[15] == 'full'
        check('DL9b', ok, 'sixteen: %d ok, serving %d; the expected key: %r; serving after %d, expected %d, evicted %d; expect lines: %s' % (sum(1 for r in r1 + r2 if r.startswith('ok')), serving, r3, serving2, expd, num(m.dline(), 'evicted'), lines[13:]))
        stop_all()
    if want('DL10'):   # (v9.5z, link-path-spec 19b) crossing dials by card: the header
        trials = []
        for k in range(4):
            a = Node('dl10a%d' % k, 150 + 2 * k, ip='127.0.0.%d' % (41 + 2 * k), extra=['--open', '--open-ports', str(ECHO)], env={'MTL_TEST': '1'})   # (MTL_TEST: their testdrop, v9.6l's link-spec 14)
            b = Node('dl10b%d' % k, 151 + 2 * k, ip='127.0.0.%d' % (42 + 2 * k), extra=['--open', '--open-ports', str(ECHO)], env={'MTL_TEST': '1'})
            ca, cb = member_card(a), member_card(b); maps = k == 3; out = {}
            ctl(a.ctl, 'testdrop %d' % b.udp); ctl(b.ctl, 'testdrop %d' % a.udp)   # (both dials wait: their first messages cross once the drops end)
            th = [threading.Thread(target=lambda: out.__setitem__('a', a.dial(cb, ECHO if maps else '-', 'as ' + ca))), threading.Thread(target=lambda: out.__setitem__('b', b.dial(ca, '-', 'as ' + cb)))]
            t0 = time.time()
            for x in th: x.start()
            time.sleep(0.3); ctl(a.ctl, 'testdrop 0'); ctl(b.ctl, 'testdrop 0')
            for x in th: x.join(30)
            dt = round(time.time() - t0, 1); time.sleep(2.0)
            ra, rb = out.get('a', ''), out.get('b', ''); a_low = bytes.fromhex(a.pub) < bytes.fromhex(b.pub); lo, hi = (a, b) if a_low else (b, a)
            ents = [x for x in dials(a.ctl) if x[0] in (b.dev, 'link:' + b.pub)] + [x for x in dials(b.ctl) if x[0] in (a.dev, 'link:' + a.pub)]
            def crossed(n): m = re.search(r'crossed=(\d+)/(\d+)', n.dline()); return (int(m.group(1)), int(m.group(2))) if m else (-1, -1)
            hb = [max([int(v) for v in re.findall(r'hs_bad=(\d+)', ctl(n.ctl, 'status'))] or [0]) for n in (a, b)]
            if not maps:
                ok = ra == 'ok' and rb == 'ok' and dt <= 20.5 and len(ents) == 2 and sorted((x[1], x[5]) for x in ents) == [('in', 'in-dir'), ('up', 'short')] \
                     and [x for x in dials(lo.ctl) if x[5] == 'short' and x[1] == 'up'] and crossed(lo)[0] >= 0 and crossed(hi)[1] == 1
                why = 'short to short: %r %r in %s s; entries %s; the lower (%s) crossed %s, the higher %s; hs_bad %s' % (ra, rb, dt, [(x[1], x[5]) for x in ents], 'a' if a_low else 'b', crossed(lo), crossed(hi), hb)
            else:
                loc = ra.split()[1] if ra.startswith('ok ') else ''; echo = bool(loc) and echo_through(loc, 50000)
                fa = [x for x in dials(a.ctl) if x[0] == b.dev and x[5] == 'full' and x[1] == 'up']
                ok = ra.startswith('ok 127.') and rb == 'ok' and dt <= 20.5 and echo and len(fa) == 1 and len(ents) == (2 if a_low else 4)
                why = 'with maps (a) and short (b): %r %r in %s s; echo %s; a lower %s; entries %s; crossed a %s b %s; hs_bad %s' % (ra, rb, dt, echo, a_low, [(x[1], x[5]) for x in ents], crossed(a), crossed(b), hb)
            trials.append((ok, why)); stop_all(); time.sleep(0.5)
        check('DL10', all(t[0] for t in trials), ' | '.join(t[1] for t in trials))
    if want('DL11'):   # (v9.8zk, round 1001) an idle short contact past K1's 60 s, kept; its partner gone, still found
        am = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); am.bind(('127.0.0.1', APP0 + 2)); am.settimeout(0.2)
        ah = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); ah.bind(('127.0.0.1', APP0 + 3)); ah.settimeout(0.2)
        m = Node('dl11m', 170, ip='127.0.0.230', extra=['--open', '--open-ports', str(ECHO), '--dgram', '127.0.0.1:%d' % (APP0 + 2)]); mc = member_card(m)
        h = head('dl11h', 171, '127.0.0.231', extra=['--dgram', '127.0.0.1:%d' % (APP0 + 3)]); h.mapped(); hdev = h.dev
        def lport(n): mm = re.search(r'taken from it at 127\.0\.0\.1:(\d+)', n.log()); return int(mm.group(1)) if mm else 0
        def rall(sk, secs):
            got = []; t0 = time.time()
            while time.time() - t0 < secs:
                try: got.append(sk.recv(4096))
                except socket.timeout: pass
            return got
        def both_ways(tag):
            ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x07' + tag + b' to the member', ('127.0.0.1', hp)); g1 = rall(am, 2)
            am.sendto(b'DG1' + bytes.fromhex(hdev) + b'\x07' + tag + b' to the head', ('127.0.0.1', mp)); g2 = rall(ah, 2)
            return g1 == [b'DG1' + bytes.fromhex(hdev) + b'\x07' + tag + b' to the member'] and g2 == [b'DG1' + bytes.fromhex(mdev) + b'\x07' + tag + b' to the head']
        def k1(n): return len(re.findall(r'RESET .*60 s without progress', n.log()))
        def gone(n): return len(re.findall(r'RESET .*60 s without a packet', n.log()))
        r = h.dial(mc, '-'); mdev = m.dev; hp, mp = lport(h), lport(m)
        first = r == 'ok' and hp > 0 and mp > 0 and both_ways(b'first')
        # round 1001's fourth addendum: the night's resets were short contacts in use (datagrams within every 30 s, so
        # never undialed), and a short contact with nothing sent is undialed at 30 s ("a short contact idle 30 s")
        # before K1's 60 s: the exchanges below keep it in use for K1's 60 s twice over, nothing reliable sent
        t_a = time.time(); ex = []
        while time.time() - t_a < 130:
            time.sleep(max(0.0, 15 - (time.time() - t_a) % 15)); ex.append(both_ways(b'k%d' % len(ex)))
        dh, dm = dials(h.ctl), dials(m.ctl); kh, km = k1(h), k1(m); rs = len(re.findall(r'^\S+ RESET ', h.log() + m.log(), re.M))
        kept = kh == 0 and km == 0 and rs == 0 and [x[1] for x in dh] == ['up'] and [x[5] for x in dh] == ['short'] and [x[5] for x in dm] == ['in-dir'] and all(ex) and len(ex) >= 8 and both_ways(b'after')
        g0 = gone(h); m.stop(); t_k = time.time()
        def sending():   # the head's program still sends to the stopped member (its short contact stays in use)
            if int(time.time() - t_k) % 10 == 0: ah.sendto(b'DG1' + bytes.fromhex(mdev) + b'\x07gone?', ('127.0.0.1', hp)); time.sleep(1)
            return gone(h) > g0
        t_g, _ = wait(sending, 75, 0.5)
        found = t_g is not None and 'nothing from it in 40 s' in h.log()
        ok = first and kept and found
        check('DL11', ok, 'short contact: %r, both ways: %s; after 130 s of datagrams only (%d of %d exchanges through): K1 resets head %d member %d, RESET lines %d, head dials %s, member %s, both ways again: %s; the member stopped: the head\'s "60 s without a packet" after %s s, its 40 s QUIET said: %s'
              % (r, first, sum(ex), len(ex), kh, km, rs, [(x[1], x[5]) for x in dh], [(x[1], x[5]) for x in dm], kept, t_g, 'nothing from it in 40 s' in h.log()))
        am.close(); ah.close(); stop_all()
finally:
    stop_all()
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
