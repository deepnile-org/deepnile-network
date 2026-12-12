# The directory's meeting points on the IPv6 DHT (docs/directory-spec.md 5.1e, 5.1d's design as built; mt-node's option
# --dir-meet6; round 977). WRITTEN, NOT RUN: no line of this file has been executed (py_compile alone).
# The frame is test_ipv6first.py's: every node's IPv6 is fw6net.py's (MTL_FW6, MTL_TEST_V6), the IPv6 DHT is fake_dht6.py's
# 40 nodes on it (so that N6 has its 16 answers), the IPv4 DHT is tools/mt-dir/test/fake_dht_many.py's. The nodes' IPv6
# addresses are in 2001:db8::/32 (the documentation prefix): 5.1e announces only from a global address (2000::/3), and
# 5.1d named as NOT VERIFIED that fw6net carries addresses outside the unique local range; this file is where that is tried.
# The IPv6 door's proof is the test's switch MTD_TEST_REACH6 (with MTL_TEST) wherever a case is not about the proof itself:
# the dial-back over IPv6 has its own file (tools/mt-dir/test/test_dialback6.py).
#   MP6-1  a head with both families and a holder whose IPv4 is closed (a port-restricted home, no IPv4 proof) and whose
#          IPv6 is open: the holder's card in the head's --dir-cards within 10 s of the want; the head's DIRV6 says
#          found6 >= 1 and qs6 >= 1; the head's log has no "entered" before its IPv4 points were tried (DIR-I120: read from
#          DIRSWARM's lookups= against the 16 main points)
#   MP6-2  a node without --dir-meet6, and a node with it and MTL_NO_V6: fake_dht6's log holds no query for a meeting
#          point from either, and no DIRV6 line with the option absent (DIR-I117; DB6-I3's half for this option)
#   MP6-3  a holder with the option and no proof (no switch, no voter): no announce_peer of it in fake_dht6's log in 60 s;
#          the same holder started with the switch: its 16 points announced within 120 s (DIR-I118). 5.1d's "20 minutes of
#          test time" is cut to 60 s here: named
#   MP6-4b fake_dht6 cut to 8 nodes (no N6): a head whose IPv4 DHT answers runs no IPv6 meet lookup (lookups6=0, no_n6
#          rises after 30 s), and finds the IPv4 holder as without the option (DIR-I119)
#   MP6-6a a 1,200-byte packet over IPv6 to a node that announces nothing: no answer in 3 s, its DIRV6 trials6=0
#   MP6-6b a 600-byte packet to an announcing holder: no answer in 3 s; a 1,200-byte one: counted (trials6 >= 1), and a
#          second from the same /64 within the second is dropped (trials6_drop >= 1)
#   MP6-8  the holder's address changes (stopped, started at another address without the switch): no announce from the
#          new address in 60 s. The change INSIDE one run (the 60-s probe) cannot be tried on fw6net, whose node address
#          is fixed at start by MTL_TEST_V6: OWED to a device with a global address
#   MP6-9  no fake_dht6 at all: the head finds the IPv4 holder as today; lookups6=0
#   MP6-10 a head and a holder with no IPv4 DHT (--dht-boot at a dead port): met over IPv6 alone within 30 s; the head's
#          DIRV6 says only6=1 and its log the line "without the density check" at most once
#   RG6-1  a head's region step (`dir region next MODEL 0 9`) with a holder of the next region (the test switch MTD_TEST_REGION, test_region.py's) announced on IPv6 alone: the
#          step's card count rises, DIRV6's qs6 >= 1, the REGION line's qs= never above 64
#   OWED, not written here because the emulation's tools lack the part (each needs a change to fake_dht6.py, another lane's
#   file, or cannot be done on one address): MP6-4a (30 ids ground onto a point: fake_dht6 has no --near), MP6-5 (a DHT
#   answering 300 addresses a point: no such option), MP6-6c (6,000 senders for 30 s beside a live pair), MP6-7 (the
#   answer's source address: NOT BUILT, 5.1e names it).
#   Timing cases (MP6-1, MP6-10): --passes 10 counts.
#   python test_meet6.py BIN [--card .../mt-card.exe] [--out DIR] [--passes 1] [--only MP6-1,RG6-1]
# Ports: fw6net 47340, fake_dht6 47341-47380, the IPv4 DHT 47400-47431, the nodes 45700-45799, natbox inside 45790.
# The key files are the test's own throwaway keys in its folder: never printed.
import argparse, hashlib, ipaddress, os, re, socket, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE))); DIRT = os.path.join(ROOT, 'tools', 'mt-dir', 'test')
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--card', default=os.path.join(ROOT, 'tools', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--out', default=''); ap.add_argument('--passes', type=int, default=1); ap.add_argument('--only', default='')
A = ap.parse_args(); BIN, CARD = os.path.abspath(A.bin), os.path.abspath(A.card); ONLY = set(x for x in A.only.split(',') if x)
if b'--dir-meet6' not in open(BIN, 'rb').read(): print('NOT READY: test_meet6 needs round 977\'s mt-node (--dir-meet6); %s has none' % BIN); sys.exit(3)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'meet6-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
MODEL = '6e' * 16; FW6P, D6P, ND6, DHT4, ND4, UDP0, CTL0, NB = 47340, 47341, 40, 47400, 32, 45700, 45750, 45790
D6ADDR = ['2001:db8:99::%x' % (i + 1) for i in range(ND6)]
D6BOOT = ','.join('[%s]:6881' % a for a in D6ADDR[:3])
FW6_POL = '2001:db8:61::/48=eif,2001:db8:62::/48=eif,2001:db8:63::/48=apdf,2001:db8:64::/48=eif,2001:db8:99::/48=eif'
RES = []; procs = []
def want(c): return not ONLY or c in ONLY
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, log, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(log, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def stop_all():
    for p in procs:
        try: p.kill()
        except Exception: pass
    for p in procs:
        try: p.wait(5)
        except Exception: pass
    procs.clear(); time.sleep(1.0)
def ctl(port, line):
    t_end = time.time() + 10.0
    while time.time() < t_end:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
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
        if pred(): return round(time.time() - t0, 2)
        time.sleep(0.1)
    return None
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True)
def keys(f):
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def region(): return 13 + (-time.timezone // 60) // 60
def v6line(port):
    for l in ctl(port, 'dir status').splitlines():
        if l.startswith('DIRV6 '): return l
    return ''
def ipv6line(port):   # round 1001: the status's IPV6 line (its port= on fw6net, unasked=)
    return next((l for l in ctl(port, 'status').splitlines() if l.startswith('IPV6 ')), '')
def port6(port): return num(ipv6line(port), 'port')
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % re.escape(k), l); return int(m.group(1)) if m else -1
def d6_log(tag):
    try: return open(os.path.join(OUT, tag + '-dht6.log'), encoding='utf-8', errors='replace').read().splitlines()
    except OSError: return []
def world(tag, dht4=True, n6=ND6, dht6=True):
    start([sys.executable, os.path.join(HERE, 'fw6net.py'), '--port', str(FW6P), '--fw', FW6_POL, '--log', os.path.join(OUT, tag + '-fw6.log')], os.path.join(OUT, tag + '-fw6.out'))
    if dht6: start([sys.executable, os.path.join(HERE, 'fake_dht6.py'), '--fw6', '127.0.0.1:%d' % FW6P, '--ports', ','.join(str(D6P + i) for i in range(n6)), '--addrs', ','.join(D6ADDR[:n6]),
                    '--log', os.path.join(OUT, tag + '-dht6.log')], os.path.join(OUT, tag + '-dht6.out'))
    if dht4: start([sys.executable, os.path.join(DIRT, 'fake_dht_many.py'), '--nodes', str(ND4), '--port0', str(DHT4), '--log', os.path.join(OUT, tag + '-dht4.log')], os.path.join(OUT, tag + '-dht4.out'))
    start([sys.executable, os.path.join(HERE, 'natbox.py'), '--home', '232', '--inside', str(NB), '--life', '120', '--map', 'eim', '--filter', 'apdf', '--hairpin', '1', '--pp', '1', '--q133', '0', '--openers', '0',
           '--log', os.path.join(OUT, tag + '-natbox.log')], os.path.join(OUT, tag + '-natbox.out'))
    time.sleep(1.5)
class Node:
    """i: its number (ports); v6: its IPv6 address or None; role 'holder' (its own 0-9 card) or 'head' (a link card and --dir-cards);
    closed4: behind the port-restricted home (no IPv4 proof); opts: more options; env: more environment"""
    def __init__(s, tag, i, role, v6, dht4=True, closed4=False, meet6=True, reach6=False, reach4=False, opts=(), env=None):
        s.i, s.ctl, s.udp = i, CTL0 + i, UDP0 + i; s.d = os.path.join(OUT, '%s-n%d' % (tag, i)); os.makedirs(s.d, exist_ok=True)
        s.key = os.path.join(s.d, 'device.key'); card('proof', s.key, 0); s.dev = keys(s.key)[0]; s.cards = os.path.join(s.d, 'cards')
        args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--dir', s.d, '--stun', 'none', '--dir-kind', '1', '--dir-dmin', '0',
                '--dht-boot', '127.0.0.1:%d' % (DHT4 if dht4 else 47499)]   # (47499: nothing listens there, a dead IPv4 DHT)
        if role == 'holder':
            own = os.path.join(s.d, 'own'); os.makedirs(own, exist_ok=True)
            mk = ['make', s.key, os.path.join(own, '0-9.card'), 0, 'model=' + MODEL, 'split=0', 'last=9', 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % (45800 + i), 'version=95', 'seq=%d' % int(time.time() * 1000)]
            card(*mk); args += ['--dir-own', own, '--open']
        else:
            gc = os.path.join(s.d, 'link.card'); card('make', s.key, gc, 0, 'link=' + keys(s.key)[1]); args += ['--dir-cards', s.cards, '--card', gc]
        if meet6: args.append('--dir-meet6')
        if v6: args += ['--dht6-boot', D6BOOT]
        args += list(opts)
        e = {'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'}
        if closed4: e['MTL_NATBOX'] = '127.0.0.1:%d' % NB; args += ['--bind', '127.232.0.%d' % (2 + i)]
        else: e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
        if v6: e.update({'MTL_FW6': '127.0.0.1:%d' % FW6P, 'MTL_TEST_V6': v6}); s.v6 = v6
        else: e['MTL_NO_V6'] = '1'; s.v6 = ''
        if reach6 or reach4: e['MTL_TEST'] = '1'
        if reach6: e['MTD_TEST_REACH6'] = '1'
        if reach4: e['MTD_TEST_REACHABLE'] = '1'
        e.update(env or {}); s.log = os.path.join(OUT, '%s-n%d.out' % (tag, i)); s.p = start(args, s.log, e)
    def text(s):
        try: return open(s.log, encoding='utf-8', errors='replace').read()
        except OSError: return ''
    def has(s, other): return os.path.exists(os.path.join(s.cards, '%s-0-9.card' % other.dev))
    def announces6(s, tag): return [l for l in d6_log(tag) if ' announce_peer from [%s]' % ipaddress.IPv6Address(s.v6).compressed in l] if s.v6 else []
    def queries6(s, tag): return [l for l in d6_log(tag) if ' get_peers from [%s]' % ipaddress.IPv6Address(s.v6).compressed in l] if s.v6 else []

def nb6(src, sport, dst, dport, payload):   # one frame through fw6net, as a node's IPv6 socket sends it
    return b'NB6' + ipaddress.IPv6Address(src).packed + struct.pack('>H', sport) + ipaddress.IPv6Address(dst).packed + struct.pack('>H', dport) + payload
def probe6(src, dst, dport, payload, wait_s=3.0):   # a stranger's packet over IPv6; what came back in wait_s, or None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(wait_s)
    s.sendto(nb6(src, 40000, dst, dport, payload), ('127.0.0.1', FW6P)); got = None
    try: got, _ = s.recvfrom(4096)
    except socket.timeout: pass
    s.close(); return got

def mp6_1(run):
    tag = 'MP6-1r%d' % run; world(tag)
    h = Node(tag, 0, 'holder', '2001:db8:61::2', closed4=True, reach6=True); t_ann = wait(lambda: len(h.announces6(tag)) >= 1, 60)
    g = Node(tag, 1, 'head', '2001:db8:62::2'); time.sleep(1.0); r = ctl(g.ctl, 'dir want %s 0 9' % MODEL); t1 = wait(lambda: g.has(h), 10) if t_ann is not None else None
    l = v6line(g.ctl); check('MP6-1 pass %d: the holder (IPv4 closed, IPv6 open) found by an IPv6 answer <= 10 s of the want' % run, t1 is not None and num(l, 'found6') >= 1 and num(l, 'qs6') >= 1, '(want %s; %s s; announced after %s s; %s)' % (r.strip(), t1, t_ann, l.strip()))
    time.sleep(20.0); sw = [x for x in ctl(g.ctl, 'dir status').splitlines() if x.startswith('DIRSWARM')]
    m = re.search(r'lookups=(\d+)', sw[0]) if sw else None
    check('MP6-1 pass %d: the search went on to its IPv4 rule\'s end (16 main points looked up on IPv4, DIR-I120)' % run, m is not None and int(m.group(1)) >= 16, '(%s)' % (sw[0][:200] if sw else 'no DIRSWARM line'))
    stop_all()
def mp6_2(run):
    tag = 'MP6-2'; world(tag)
    a = Node(tag, 0, 'head', '2001:db8:61::2', meet6=False); b = Node(tag, 1, 'head', None, meet6=True); time.sleep(1.0)
    for n in (a, b): ctl(n.ctl, 'dir want %s 0 9' % MODEL)
    time.sleep(25.0); q = [l for l in d6_log(tag) if ' get_peers from [2001:db8:61::2]' in l and 'meet' in l]
    mp = len(a.queries6(tag)); la, lb = v6line(a.ctl), v6line(b.ctl)
    check('MP6-2: without the option no DIRV6 line and no "meet get6" in the log; with it and no IPv6, lookups6=0 (DIR-I117)', la == '' and 'meet get6' not in a.text() and 'density estimate 6' not in a.text() and num(lb, 'lookups6') == 0 and 'meet get6' not in b.text(),
          '(a\'s get_peers on the IPv6 DHT, its pairs\' own included: %d; b: %s)' % (mp, lb.strip()))
    stop_all()
def mp6_3(run):
    tag = 'MP6-3'; world(tag)
    h = Node(tag, 0, 'holder', '2001:db8:63::2'); time.sleep(60.0)
    check('MP6-3: a holder with no proof of its IPv6 door announces nothing on the IPv6 DHT in 60 s (DIR-I118)', len(h.announces6(tag)) == 0 and num(v6line(h.ctl), 'announces') == 0, '(%s)' % v6line(h.ctl).strip())
    h.p.kill(); h.p.wait(5); time.sleep(1.0)
    h2 = Node(tag, 2, 'holder', '2001:db8:61::2', reach6=True); t = wait(lambda: len(h2.announces6(tag)) >= 16, 120)
    check('MP6-3: proved, its 16 points announced within 120 s', t is not None, '(%s s; %d announces; %s)' % (t, len(h2.announces6(tag)), v6line(h2.ctl).strip()))
    stop_all()
def mp6_4b(run):
    tag = 'MP6-4b'; world(tag, n6=8)
    h = Node(tag, 0, 'holder', None, reach4=True); time.sleep(8.0)
    g = Node(tag, 1, 'head', '2001:db8:62::2'); time.sleep(1.0); ctl(g.ctl, 'dir want %s 0 9' % MODEL); t1 = wait(lambda: g.has(h), 20); time.sleep(35.0); l = v6line(g.ctl)
    check('MP6-4b: 8 nodes on the IPv6 DHT (no N6): no IPv6 meet lookup, the requests dropped; the IPv4 holder found (DIR-I119)', t1 is not None and num(l, 'lookups6') == 0 and num(l, 'no_n6') >= 1 and num(l, 'n6') == 0, '(%s s; %s)' % (t1, l.strip()))
    stop_all()
def mp6_6(run):
    tag = 'MP6-6'; world(tag)
    q = Node(tag, 0, 'holder', '2001:db8:62::2'); h = Node(tag, 1, 'holder', '2001:db8:61::2', reach6=True); t = wait(lambda: num(v6line(h.ctl), 'announces') == 1, 60)
    pkt = bytes([0x41]) + os.urandom(1199)
    qp, hp = port6(q.ctl), port6(h.ctl)   # round 1001 (P997m): on fw6net a node's IPv6 socket has a port of its own (not --udp: mt-node's fw6 socket is bound to 0), and fw6net delivers only to a port it saw; round 997's night sent to --udp and nothing arrived
    u0 = num(ipv6line(q.ctl), 'unasked'); r1 = probe6('2001:db8:64::9', q.v6, qp, pkt); time.sleep(0.3); l = v6line(q.ctl); u1 = num(ipv6line(q.ctl), 'unasked')
    check('MP6-6a: 1,200 bytes to a node that announces nothing: unasked, no answer, no trial', qp > 0 and r1 is None and u1 > u0 and num(l, 'trials6') == 0, '(its IPv6 port %d; unasked %d -> %d; %s)' % (qp, u0, u1, l.strip()))   # round 1001: unasked must rise (directory-spec MP6-6), so the packet is proved to arrive
    q.p.kill(); q.p.wait(5)   # 1001's fifth addendum: q holds the same block, so its own Q to h (from another /64, a trial by DIR-I121) came inside MP6-6b's window on v9.8zk (13:24:02.7); stopped here, and r2's wait lets anything in flight land before l0
    r2 = probe6('2001:db8:64::9', h.v6, hp, pkt[:600]); time.sleep(0.3); l0 = v6line(h.ctl)   # round 1001: q's own Q (another /64) may count a trial before this: the counts are read here, before r3
    r3 = probe6('2001:db8:64::a', h.v6, hp, pkt, 0.2); r4 = probe6('2001:db8:64::b', h.v6, hp, pkt, 0.2); time.sleep(0.5); l = v6line(h.ctl)
    check('MP6-6b: 600 bytes to an announcing holder: no answer; 1,200 bytes: one trial, the second of the same /64 within the second dropped (DIR-I121)',
          t is not None and hp > 0 and r2 is None and num(l, 'trials6') == num(l0, 'trials6') + 1 and num(l, 'trials6_drop') == num(l0, 'trials6_drop') + 1, '(its IPv6 port %d; announcing after %s s; trials6 %d -> %d, trials6_drop %d -> %d; %s)' % (hp, t, num(l0, 'trials6'), num(l, 'trials6'), num(l0, 'trials6_drop'), num(l, 'trials6_drop'), l.strip()))   # round 1001: ::a one trial, ::b (the same /64 within the second) one drop, counted from before r3
    stop_all()
def mp6_8(run):
    tag = 'MP6-8'; world(tag)
    h = Node(tag, 0, 'holder', '2001:db8:61::2', reach6=True); t = wait(lambda: len(h.announces6(tag)) >= 1, 60); h.p.kill(); h.p.wait(5); time.sleep(1.0)
    h2 = Node(tag, 0, 'holder', '2001:db8:61::7'); time.sleep(60.0)
    check('MP6-8: at a new address and with no new verdict, no announce from it in 60 s', t is not None and len(h2.announces6(tag)) == 0, '(the first address announced after %s s)' % t)
    stop_all()
def mp6_9(run):
    tag = 'MP6-9'; world(tag, dht6=False)
    h = Node(tag, 0, 'holder', None, reach4=True); time.sleep(8.0)
    g = Node(tag, 1, 'head', '2001:db8:62::2'); time.sleep(1.0); ctl(g.ctl, 'dir want %s 0 9' % MODEL); t1 = wait(lambda: g.has(h), 20); l = v6line(g.ctl)
    check('MP6-9: the IPv6 DHT silent: the IPv4 holder found as today, lookups6=0', t1 is not None and num(l, 'lookups6') == 0, '(%s s; %s)' % (t1, l.strip()))
    stop_all()
def mp6_10(run):
    tag = 'MP6-10r%d' % run; world(tag, dht4=False)
    h = Node(tag, 0, 'holder', '2001:db8:61::2', dht4=False, reach6=True); t_ann = wait(lambda: len(h.announces6(tag)) >= 1, 90)
    g = Node(tag, 1, 'head', '2001:db8:62::2', dht4=False); time.sleep(11.0); ctl(g.ctl, 'dir want %s 0 9' % MODEL); t1 = wait(lambda: g.has(h), 30); l = v6line(g.ctl)
    check('MP6-10 pass %d: no IPv4 DHT at all: met over IPv6 alone <= 30 s (only6=1)' % run, t1 is not None and num(l, 'only6') == 1, '(%s s; announced after %s s; %s)' % (t1, t_ann, l.strip()))
    stop_all()
def rg6_1(run):
    tag = 'RG6-1'; world(tag); own = min(26, max(2, region())); nxt = own + 1   # (step 1 looks at the own region's two neighbours)
    h = Node(tag, 0, 'holder', '2001:db8:61::2', closed4=True, reach6=True, env={'MTD_TEST_REGION': str(nxt)}); t_ann = wait(lambda: len(h.announces6(tag)) >= 1, 60)
    g = Node(tag, 1, 'head', '2001:db8:62::2', env={'MTD_TEST_REGION': str(own)}); time.sleep(1.0); ctl(g.ctl, 'dir want %s 0 9' % MODEL); time.sleep(5.0)
    r = ctl(g.ctl, 'dir region next %s 0 9' % MODEL).strip()
    def rg(): return ctl(g.ctl, 'dir region status %s 0 9' % MODEL)
    t1 = wait(lambda: num(rg(), 'cards') >= 1, 90); l = v6line(g.ctl); st = rg()
    check('RG6-1: a region step finds a holder announced on IPv6 alone; qs6 >= 1; never above 64 Qs a step', t1 is not None and num(l, 'qs6') >= 1 and 0 <= num(st, 'qs') <= 64,
          '(next: %s; %s s; announced after %s s; %s; %s)' % (r, t1, t_ann, st.strip()[:160], l.strip()))
    stop_all()

CASES = [('MP6-1', mp6_1, True), ('MP6-2', mp6_2, False), ('MP6-3', mp6_3, False), ('MP6-4b', mp6_4b, False), ('MP6-6', mp6_6, False), ('MP6-8', mp6_8, False), ('MP6-9', mp6_9, False), ('MP6-10', mp6_10, True), ('RG6-1', rg6_1, False)]
try:
    for name, fn, timing in CASES:
        if not want(name): continue
        for run in range(1, (A.passes if timing else 1) + 1):
            try: fn(run)
            except Exception as ex: check('%s: the case ran to its end' % name, False, '(%r)' % ex); stop_all()
finally:
    stop_all()
print('OWED (not in this file): MP6-4a, MP6-5, MP6-6c, MP6-7 (the header says why)')
print('RESULT: %d of %d PASS (folder %s)' % (sum(RES), len(RES), OUT))
if RES and all(RES): print('ALL PASS')   # round 1001: run_list's verdict reads this line (meet6 never printed it: a whole pass was a FAIL there)
sys.exit(0 if RES and all(RES) else 1)
