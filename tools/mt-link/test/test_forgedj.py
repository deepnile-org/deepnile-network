# mt-node v9.3m (docs\link-path-spec.md 19, "A stranger's first message needs mac2"; open item B.41; link-security-spec
# 9a.2): an --open member answers a stranger's first message only when its mac2 proves its source. A forged source gets
# at most one cookie reply a second (65 bytes, smaller than the 'J' it answers) and nothing more: no message 2, no
# hellos, no session. Sealed nodes (keys), cards by the card tool (kind 1 at d 8: the nodes' test switches --dir-kind 1
# --dir-dmin 8), the member open outside every home (MTL_TEST_PUBLIC), dialers behind natbox.py.
#   FJ1 a dialer behind natbox --spoof-src 127.0.0.77 (every packet out leaves from that other address; what comes back
#       there is counted by natbox and never delivered: the dialer is an attacker that forges its source, the address
#       a victim's): for its whole dial (20 s, "err not reached"), the victim's address gets only 'C's (spoof_other 0),
#       at most one a second to one port (spoof_c_burst <= 1), fewer bytes than the dialer sent (no amplification);
#       the member made no stranger's session (its `dials` empty, in_ok 0) and counted its cookie replies (st_cookie)
#   FJ2 the same dial without the spoof: "ok" within 20 s (one cookie round trip more), an echo whole, st_cookie >= 1
#   FJ3 a partner by --peers of an open member comes up with no cookie sent (the member's c_sent 0: CK-I4 for partners)
#   FJ4 (v9.5o, link-path-spec 19's "A stranger's paths", DC-I6 rewritten): a dialer whose own candidates name two
#       addresses of a UDP sink (the test switch MTL_TEST_CANDS_EXTRA): the dial "ok", an echo whole, and in the 40 s after
#       it the sink gets nothing from the member; the member's DIAL line counts cands_refused >= 1 (NEEDS v9.5o: SKIP before)
#   python test_forgedj.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--only FJ1,FJ3]
# Its ports: 35000-35499 (below 49152, open item B.31; no other test of this folder uses them). About 2 minutes.
# Written 17 Nov, NOT RUN (the founder's order: every round's code first; the tests at the end). Run it once on v9.3l
# first, the test of the test: FJ1 must fail there (the member answers the forged source with message 2 and hellos).
import argparse, hashlib, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default=''); A = ap.parse_args()
BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 3, 'j'): print('SKIP: dial by card needs mt-node v9.3j or later (this is %s)' % (BIN_V,)); sys.exit(0)
DHTP, STUNP, ECHO, NB, UDP0, CTL0 = 35001, 35010, 35020, 35050, 35300, 35400   # (natbox's inside port: NB + home, 35281-35285)
TYPES = {'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0)}
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'forgedj-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []; NODES = []; BOXES = {}
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)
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
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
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
def box_counts(h):   # natbox's last status line's counters
    try: last = [l for l in open(os.path.join(OUT, 'natbox-%d.log' % h)).read().splitlines() if 'maps=' in l][-1]
    except (OSError, IndexError): return {}
    return {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', last)}

class Node:   # one mt-node; ip: outside every home, or home H behind natbox
    def __init__(s, tag, idx, ip=None, home=None, extra=(), env=None, own=None, peers=None):
        s.tag, s.ctl, s.udp, s.ip = tag, CTL0 + idx, UDP0 + idx, ip
        s.key = os.path.join(OUT, tag + '.x25519'); s.ckey = os.path.join(OUT, tag + '.ed25519')
        s.pub = subprocess.run([BIN, '--make-keys', s.key], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
        extra = list(extra)
        if own is not None: s.own = s.card('own'); extra += ['--card', s.own]
        if peers: pf = os.path.join(OUT, tag + '.peers'); open(pf, 'w').write(peers); extra += ['--peers', pf]
        s.args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--bind', ip if ip else '127.%d.0.2' % home, '--keys', s.key, '--relay-offer', 'off',
                  '--dir-kind', '1', '--dir-dmin', '8'] + extra
        e = {'MTL_TEST_NET4_BITS': '32'}
        e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'} if ip else {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home)})
        e.update(env or {}); s.env = e; s.out = os.path.join(OUT, tag + '.out'); s.p = None; NODES.append(s)
    def go(s): s.p = start(s.args, s.out, s.env); return s
    def card(s, name, d=8, member=False, ttl=300, addr=''):
        path = os.path.join(OUT, '%s.%s.card' % (s.tag, name))
        a = ['make', s.ckey, path, str(d), 'seq=1', 'issued=%d' % int(time.time()), 'ttl=%d' % ttl, 'link=' + s.pub, 'pkind=1']
        if addr: a.append('addr=' + addr)
        if member: a += ['model=' + 'ab' * 16, 'split=0', 'last=9', 'width=4096']
        subprocess.run([CARD] + a, capture_output=True, text=True); return path
    def log(s): return open(s.out, encoding='utf-8', errors='replace').read()
    def dial(s, card, port, tmo=25.0): return ctl(s.ctl, 'dial %s %s' % (card, port), tmo).strip()
    def dline(s): return line(s.ctl, 'DIAL ')
    def dials(s): return [l for l in ctl(s.ctl, 'dials').splitlines()[1:] if l.strip()]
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
    for k, v in t.items(): args += ['--' + k.replace('_', '-'), str(v)]
    BOXES[h] = start(args, os.path.join(OUT, 'natbox-%d.out' % h)); return BOXES[h]
def member(tag, idx, ip, peers=None, dht=False, more=()):   # an open member outside every home; its card names its own address
    m = Node(tag, idx, ip=ip, extra=['--open', '--open-ports', str(ECHO), '--stun', 'none'] + (['--dht-boot', '127.0.0.1:%d' % DHTP] if dht else ['--dht-boot', 'off']) + list(more), peers=peers).go()
    m.mc = m.card('member', member=True, addr='%s:%d' % (ip, m.udp)); time.sleep(0.6); return m

echo_srv(ECHO)
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun.out'))
time.sleep(0.7)
want = lambda c: not ONLY or c in ONLY
try:
    if want('FJ1'):   # the forged source
        m = member('fj1m', 1, '127.0.0.41')
        natbox(231, spoof_src='127.0.0.77'); time.sleep(0.4)
        h = Node('fj1h', 2, home=231, own=dict(), extra=['--stun', 'none', '--dht-boot', 'off']).go(); time.sleep(1.0)
        d0 = m.dline(); ta = time.time(); r = h.dial(m.mc, ECHO, tmo=30); dt = time.time() - ta
        time.sleep(6.0); bc = box_counts(231); d1 = m.dline(); md = m.dials()
        other_kinds = [l.strip() for l in open(os.path.join(OUT, 'natbox-231.log'), errors='replace') if 'SPOOF OTHER' in l][:3]
        ok = (r.startswith('err') and bc.get('spoof_other', -1) == 0 and bc.get('spoof_c', 0) >= 1 and 0 <= bc.get('spoof_c_burst', -1) <= 1 and bc.get('spoof_in_b', 1 << 40) < bc.get('out_b', 0)
              and num(d1, 'in_ok') == 0 and not md and num(d1, 'st_cookie') - max(0, num(d0, 'st_cookie')) >= 1)
        check('FJ1', ok, 'dial %r after %.1f s; back to the forged address: %d cookies (%d at most in a second to a port), %d other packets %s, %d bytes back for %d sent; the member: in_ok %d, dials %s, st_cookie %d, st_i %d' %
              (r, dt, bc.get('spoof_c', -1), bc.get('spoof_c_burst', -1), bc.get('spoof_other', -1), other_kinds, bc.get('spoof_in_b', -1), bc.get('out_b', -1), num(d1, 'in_ok'), md[:2], num(d1, 'st_cookie'), num(d1, 'st_i')))
        stop_all()
    if want('FJ2'):   # the same dial, its source its own: one cookie round trip, then served
        m = member('fj2m', 11, '127.0.0.42')
        natbox(232); time.sleep(0.4)
        h = Node('fj2h', 12, home=232, own=dict(), extra=['--stun', 'none', '--dht-boot', 'off']).go(); time.sleep(1.0)
        ta = time.time(); r = h.dial(m.mc, ECHO); dt = time.time() - ta
        loc = r.split()[1] if r.startswith('ok ') else ''; e_ok = bool(loc) and echo_through(loc); d1 = m.dline()
        check('FJ2', r.startswith('ok 127.') and dt <= 20.5 and e_ok and num(d1, 'st_cookie') >= 1 and num(d1, 'in_ok') >= 1,
              'dial %r in %.1f s; echo %s; the member: st_cookie %d, in_ok %d' % (r, dt, e_ok, num(d1, 'st_cookie'), num(d1, 'in_ok')))
        stop_all()
    if want('FJ4') and BIN_V < (9, 5, 'o'): print('SKIP FJ4: a stranger\'s candidates are taken before v9.5o (this is %s)' % (BIN_V,))
    elif want('FJ4'):   # v9.5o (DC-I6): a stranger's candidates never sent anything
        SINK = ('127.0.0.88', 35060); got = []
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sk.bind(SINK); sk.settimeout(0.5)
        sk2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sk2.bind((SINK[0], SINK[1] + 1)); sk2.settimeout(0.5)
        stop_sink = threading.Event()
        def sink(s):
            while not stop_sink.is_set():
                try: b, a = s.recvfrom(65536); got.append((a, len(b)))
                except OSError: pass
        for s_ in (sk, sk2): threading.Thread(target=sink, args=(s_,), daemon=True).start()
        m = member('fj4m', 31, '127.0.0.44')
        natbox(234); time.sleep(0.4)
        h = Node('fj4h', 32, home=234, own=dict(), extra=['--stun', 'none', '--dht-boot', 'off'], env={'MTL_TEST': '1', 'MTL_TEST_CANDS_EXTRA': '%s:%d,%s:%d' % (SINK[0], SINK[1], SINK[0], SINK[1] + 1)}).go(); time.sleep(1.0)
        ta = time.time(); r = h.dial(m.mc, ECHO); dt = time.time() - ta
        loc = r.split()[1] if r.startswith('ok ') else ''; e_ok = bool(loc) and echo_through(loc)
        time.sleep(40.0); stop_sink.set(); d1 = m.dline(); from_m = [g for g in got if g[0][0] == '127.0.0.44']
        check('FJ4', r.startswith('ok 127.') and e_ok and not from_m and num(d1, 'cands_refused') >= 1,
              'dial %r in %.1f s; echo %s; the sink got %d packets from the member (%d in all); the member: cands_refused %d' % (r, dt, e_ok, len(from_m), len(got), num(d1, 'cands_refused')))
        sk.close(); sk2.close(); stop_all()
    if want('FJ3'):   # a partner by --peers: no cookie (CK-I4)
        kp = os.path.join(OUT, 'fj3p.x25519'); pp = subprocess.run([BIN, '--make-keys', kp], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
        m = member('fj3m', 21, '127.0.0.43', peers='p %s\n' % pp, dht=True, more=['--seek', 'lab m p allow %d' % ECHO])
        natbox(233); time.sleep(0.4)
        open(os.path.join(OUT, 'fj3p.peers'), 'w').write('m %s\n' % m.pub)
        pargs = [BIN, '--udp', str(UDP0 + 22), '--ctl', '127.0.0.1:%d' % (CTL0 + 22), '--bind', '127.233.0.2', '--keys', kp, '--peers', os.path.join(OUT, 'fj3p.peers'), '--relay-offer', 'off',
                 '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--seek', 'lab p m map 127.0.0.1:%d=%d' % (ECHO + 1, ECHO)]
        pnode = start(pargs, os.path.join(OUT, 'fj3p.out'), {'MTL_NATBOX': '127.0.0.1:%d' % (NB + 233)})
        t, l = wait(lambda: (lambda x: x if ': up |' in x and 'sealed=yes' in x else '')(line(m.ctl, 'SESSION lab ')), 45)
        l = line(m.ctl, 'SESSION lab ')
        check('FJ3', t is not None and num(l, 'c_sent') == 0, 'up after %s s; the member sent %d cookie replies to its partner (CK-I4: none)' % (t, num(l, 'c_sent')))
        pnode.kill(); stop_all()
finally:
    stop_all()
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
