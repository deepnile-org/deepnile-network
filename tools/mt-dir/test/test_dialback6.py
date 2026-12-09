# The dial-back over IPv6 (docs/directory-spec.md 13.6b; mt-node's option --dir-dialback6; round 977). WRITTEN, NOT RUN: no
# line of this file has been executed (py_compile alone).
# The frame: one block's swarm of holders, each behind its own symmetric natbox.py home with no STUN and a dead IPv4 DHT (so
# no IPv4 path, no IPv4 dial-back and no mapped address exist: test_ipv6first.py's F6-1), each with an IPv6 address on
# fw6net.py in 2001:db8::/32 (13.6b and 5.1e read "global" as 2000::/3). The asker A is invited with three voters' cards
# (N1-N3, three /48s); the voters are invited with each other's and with three more members' (M1-M3) and never with A's:
# an M must not know A's address (13.6b's M), which is test_dialback.py's lesson of round 347 again.
# THE FRAME'S ASSUMPTIONS, unproved until a first run: (1) a card published by a node with MTL_TEST_V6 names its IPv6 address
# and members invited with it reach each other over IPv6 alone; (2) a card of A that reaches an M by the swarm's spread makes
# no stand-in of A's address there before the round (if it does, every M refuses, DB6-1 fails with `silent=` rising and the
# frame, not the code, is what to mend: more voters kept apart, as round 347 did); (3) fw6net delivers a frame whose
# source port it has never seen (M's fresh socket) to an `eif` home and drops it at an `apdf` one.
#   DB6-1  A's home open (eif): DIRV6 door=reachable count>=2 said=count within 60 s (the dial-back's period cut to 30 s by
#          the test switch MTD_TEST_DIALBACK_S); b6_in >= 2; no DIRDB verdict (the IPv4 dial-back has no mapped address here)
#   DB6-2  A's home lets in only answers (apdf): door=not within 60 s, b6_in=0, the voters' b_out rose
#   DB6-3  the voters WITHOUT the option (v9.8y's behaviour): A's door stays "-" for 90 s, its silent= rises, and no voter
#          has a DIRV6 line or sent a 'B' (b_out=0): an older node reads nothing wrongly (13.6b)
#   DB6-4  A without the option, the voters with it: A has no DIRV6 line; every voter's req6=0
#   python test_dialback6.py BIN [--card-exe .../mt-card.exe] [--out DIR] [--only DB6-1]
# Each is a timing case: ten passes count. The real trial needs devices with global IPv6 addresses: this file is the
# emulation's only. Ports: fw6net 47360, natbox inside 45901-45907, the nodes 45910-45939. Throwaway keys, never printed.
import argparse, os, re, socket, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); LINK = os.path.join(HERE, '..', '..', 'mt-link', 'test')
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--card-exe', default=os.path.join(HERE, '..', 'out', 'mt-card.exe'))
ap.add_argument('--out', default=''); ap.add_argument('--only', default=''); ap.add_argument('--runs', type=int, default=1)
A = ap.parse_args(); BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); ONLY = set(x for x in A.only.split(',') if x)
if b'--dir-dialback6' not in open(BIN, 'rb').read(): print('NOT READY: test_dialback6 needs round 977\'s mt-node (--dir-dialback6); %s has none' % BIN); sys.exit(3)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'dialback6-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
FW6P, NB, UDP0, CTL0 = 47360, 45900, 45910, 45925; MODEL = 'd6' * 16
procs = []; RES = []
def want(c): return not ONLY or c in ONLY
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def stop_all():
    for p in procs:
        try: p.kill()
        except Exception: pass
    for p in procs:
        try: p.wait(5)
        except Exception: pass
    procs.clear(); time.sleep(1.0)
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0
    while time.time() < t_end:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=tmo); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def wait(pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(): return round(time.time() - t0, 1)
        time.sleep(0.25)
    return None
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % re.escape(k), l); return int(m.group(1)) if m else -1
class Node:
    def __init__(s, tag, i, v6, opt):
        s.i, s.ctl = i, CTL0 + i; s.d = os.path.join(OUT, '%s-n%d' % (tag, i)); s.own = os.path.join(s.d, 'own')
        for x in (s.d, s.own): os.makedirs(x, exist_ok=True)
        s.key = os.path.join(s.d, 'device.key')
        subprocess.run([CARD, 'make', s.key, os.path.join(s.own, '0-9.card'), '8', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=3600', 'model=' + MODEL, 'split=0', 'last=9',
                        'width=4096', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % (45950 + i)], capture_output=True, text=True)
        args = [BIN, '--udp', str(UDP0 + i), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', 'none', '--dht-boot', '127.0.0.1:47399', '--dht6-boot', 'off', '--bind', '127.%d.0.2' % (240 + i), '--device-key', s.key,
                '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8', '--dir', s.d, '--dir-own', s.own, '--open'] + (['--dir-dialback6'] if opt else [])
        e = {'MTL_NATBOX': '127.0.0.1:%d' % (NB + 1 + i), 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1', 'MTD_TEST_DIALBACK_S': '30', 'MTL_FW6': '127.0.0.1:%d' % FW6P, 'MTL_TEST_V6': v6}
        s.p = start(args, os.path.join(OUT, '%s-n%d.out' % (tag, i)), e)
    def pub(s):
        try: return open(os.path.join(s.d, 'pub', '0-9.card'), 'rb').read()
        except OSError: return b''
    def st(s): return ctl(s.ctl, 'dir status')
    def v6(s):
        for l in s.st().splitlines():
            if l.startswith('DIRV6 '): return l
        return ''
    def door(s):
        m = re.search(r' door=(\S+)', s.v6()); return m.group(1) if m else ''
    def b_out(s):
        m = re.search(r'b_out=(\d+)', s.st()); return int(m.group(1)) if m else 0
def invite(n, cards, tag):
    part = [c for c in cards if c][:4]; f = os.path.join(n.d, 'invite-%s.bin' % tag)
    open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); return ctl(n.ctl, 'dir invite ' + f).strip()
def world(tag, a_policy, a_opt, v_opt):
    pol = '2001:db8:61::/48=%s,' % a_policy + ','.join('2001:db8:%x::/48=eif' % (0x70 + j) for j in range(6))
    start([sys.executable, os.path.join(LINK, 'fw6net.py'), '--port', str(FW6P), '--fw', pol, '--log', os.path.join(OUT, tag + '-fw6.log')], os.path.join(OUT, tag + '-fw6.out'))
    for i in range(7):
        start([sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(240 + i), '--inside', str(NB + 1 + i), '--life', '120', '--map', 'apdm', '--filter', 'apdf', '--hairpin', '0', '--pp', '0', '--q133', '0', '--openers', '0',
               '--log', os.path.join(OUT, '%s-natbox-%d.log' % (tag, i))], os.path.join(OUT, '%s-natbox-%d.out' % (tag, i)))
    time.sleep(1.0)
    a = Node(tag, 0, '2001:db8:61::2', a_opt); vs = [Node(tag, 1 + j, '2001:db8:%x::2' % (0x70 + j), v_opt) for j in range(6)]
    if wait(lambda: all(n.pub() for n in [a] + vs), 30) is None: check(tag + ' setup: every node published its card <= 30 s', False); return None, None
    time.sleep(3.0); vc = [v.pub() for v in vs]
    for j, v in enumerate(vs): invite(v, [vc[k] for k in range(6) if k != j][:4], 'v')   # the voters among themselves, never A's card
    invite(a, vc[:3], 'a')                                                              # A knows N1-N3 only
    return a, vs
def db6_1(run):
    a, vs = world('DB6-1r%d' % run, 'eif', True, True)
    if a is None: stop_all(); return
    t = wait(lambda: a.door() == 'reachable', 60); l = a.v6(); dbl = [x for x in a.st().splitlines() if x.startswith('DIRDB')]
    check('DB6-1 run %d: an open IPv6 home: door=reachable <= 60 s by at least 2 voters, all agreeing' % run, t is not None and num(l, 'count') >= 2 and num(l, 'said') == num(l, 'count') and num(l, 'b6_in') >= 2, '(%s s; %s)' % (t, l.strip()))
    check('DB6-1 run %d: the IPv4 dial-back took no verdict from it (DIRDB as without the option)' % run, bool(dbl) and ('asker=-' in dbl[0] or 'verdict=-' in dbl[0]), '(%s)' % (dbl[0][:120] if dbl else 'no DIRDB line'))
    stop_all()
def db6_2(run):
    a, vs = world('DB6-2r%d' % run, 'apdf', True, True)
    if a is None: stop_all(); return
    t = wait(lambda: a.door() == 'not', 60); l = a.v6(); out = sum(v.b_out() for v in vs)
    check('DB6-2 run %d: a home that lets in only answers: door=not <= 60 s, no \'B\' arrived, the voters sent theirs' % run, t is not None and num(l, 'b6_in') == 0 and out >= 2, '(%s s; the voters\' b_out %d; %s)' % (t, out, l.strip()))
    stop_all()
def db6_3(run):
    a, vs = world('DB6-3r%d' % run, 'eif', True, False)
    if a is None: stop_all(); return
    time.sleep(90.0); l = a.v6()
    check('DB6-3 run %d: voters without the option: no verdict in 90 s, the rounds silent; no voter has a DIRV6 line or sent a \'B\'' % run,
          a.door() == '-' and num(l, 'silent') >= 1 and all(v.v6() == '' and v.b_out() == 0 for v in vs), '(%s)' % l.strip())
    stop_all()
def db6_4(run):
    a, vs = world('DB6-4r%d' % run, 'eif', False, True)
    if a is None: stop_all(); return
    time.sleep(60.0)
    check('DB6-4 run %d: the asker without the option: no DIRV6 line; no voter read a request of 19 bytes (req6=0)' % run, a.v6() == '' and all(num(v.v6(), 'req6') == 0 for v in vs), '(%s)' % [num(v.v6(), 'req6') for v in vs])
    stop_all()
try:
    for name, fn in (('DB6-1', db6_1), ('DB6-2', db6_2), ('DB6-3', db6_3), ('DB6-4', db6_4)):
        if not want(name): continue
        for run in range(1, A.runs + 1):
            try: fn(run)
            except Exception as ex: check('%s: the case ran to its end' % name, False, '(%r)' % ex); stop_all()
finally:
    stop_all()
print('RESULT: %d of %d PASS (folder %s)' % (sum(RES), len(RES), OUT)); sys.exit(0 if RES and all(RES) else 1)
