# mt-node v9.6l (round 384; docs\directory-spec.md 10.10, link-path-spec 19a's note; O-R1's mt-node half, member-offer-spec 18):
# the offer's "public". Nodes on 127.0.0.71-76, outside every home (MTL_TEST_PUBLIC), a fake DHT (127.0.0.1:46501-46503), two
# STUN fakes (127.0.0.1 and 127.0.0.2:46510), an echo server (127.0.0.1:46520). M is the member under test: its device key, its
# hand-over card of block 0-15 (made by tools\mt-dir\out\mt-card.exe), --open, its relay offer on (the default), --offer M.offer,
# and F as its link partner by key (--peers, --seek: F maps 127.0.0.1:46521 to M's 46520). S, S2 and S3 are strangers' heads that
# hold M's published card as a hint (`dir invite`), so their search asks M WHO over a short contact (5.1). F is the friend's head
# (a link partner by key: its search asks M WHO over their session). P2 is a member whose offer says public false from its start.
# Every head's --card is its own day card (`<dir>\day.card`, as release-profile-spec 4.2 gives it): its directory core's short
# contacts and its dials then carry one identity (run 3, 26 Nov: with an observer card of its device key a dial after the core's
# short contact was refused, "its card again does not check").
#   PV1 M PUBLIC: its core held (DIRSWARM held=1), its relay out of OFF and announced on the DHT (the fake DHT's peers of the
#       relays' name hold M's address), a 44-byte STUN request answered with 32 bytes; S's search takes M's card as an entry
#   PV7 P2 PRIVATE from its start: "public false at the start" and "handed to no swarm (private)" said, no core held in 20 s,
#       `relay: OFF (private)`, the DHT's relays' name never holds P2's address (40 s), no STUN answer
#   PV2 M turns PRIVATE (the offer's seq 2): within 1.5 s OFFER public=0, no core held, `relay: OFF (private)`; an EV1 `relay`
#       event "off"; no STUN answer; its relay announces counted no more for 40 s
#   PV3 the friends' path: F's search, its session with M up, asks M WHO: M's who_friends >= 1 and F's log takes M's card as an
#       entry <= 20 s; an echo through F's map to M's 46520 whole (the link partner reaches it)
#   PV4 a stranger while M is PRIVATE: S2's search (M's card as its hint) gets no entry of M in 25 s and M's who_others >= 1;
#       a dial by card from S2 with M's door port still served by the link: "ok", an echo whole (mt-block answers a stranger's
#       head as a full member: member-offer-spec 18, not this test's)
#   PV5 M PUBLIC again (seq 3): within 4 s a core held again, a published card of a higher sequence, the relay out of OFF, the STUN
#       request answered; S3 (a new stranger) takes M's card as an entry <= 25 s
#   PV6 the reading rules: `"public": 0` read as private, said once ("neither true nor false"), bad=1; a damaged file keeps it
#       private, said ("damaged"); an older seq put back ignored (old=1, said); a good newer offer public: bad=0
#   PV8 a node with no --offer: OFFER file=off public=1 (the lab's nodes as before)
#   PVF the edges ten times (--passes N, default 10): PRIVATE within 1.5 s of the offer's write (OFFER public=0, no core held,
#       relay OFF (private)), PUBLIC within 4 s (a core held, the relay out of OFF); the timing part, ten passes count
#   python test_private.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--passes 10] [--out DIR] [--json out.json]
# Ports 46500-46599 (no other test uses them). About 4 minutes. The key files are the test's own throwaway keys in its folder:
# never printed (sizes and the first 8 bytes' hex of public keys only).
import argparse, hashlib, json, os, re, socket, struct, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--passes', type=int, default=10); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(A.out or HERE, 'private-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)   # (absolute: the nodes run in it)
DHTP, STUNP, ECHO, MAPP = 46501, 46510, 46520, 46521
MODEL = '5e' * 16; MAGIC = 0x2112A442
procs = []; RES = []; R = {}
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); R[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32'}); e.update(env or {})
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
def sline(port, pre): return next((l for l in ctl(port, 'status').splitlines() if l.startswith(pre)), '')
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % k, l); return int(m.group(1)) if m else -1
def held(port): return any(l.startswith('DIRSWARM ') and ' held=1 ' in l for l in ctl(port, 'status').splitlines())
def wait(pred, cap, step=0.1):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
def log(path): return open(path, encoding='utf-8', errors='replace').read()
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True)
def keys(f):   # (device key, link key) by mt-node's own reading
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def fields(b):
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; n = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + n]; o += 3 + n
    return f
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
def echo_through(host, port, n=100000):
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
def stun_ask(ip, port):   # a member's 44-byte Binding request (PADDING 20, link-path-spec 22b): the answer's length, or 0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.79', 0)); s.settimeout(1.0)
    req = struct.pack('!HHI', 0x0001, 24, MAGIC) + os.urandom(12) + struct.pack('!HH', 0x0026, 20) + b'\0' * 20
    try: s.sendto(req, (ip, port)); return len(s.recvfrom(2048)[0])
    except OSError: return 0
    finally: s.close()
def benc(x):
    if isinstance(x, int): return b'i%de' % x
    if isinstance(x, bytes): return b'%d:%s' % (len(x), x)
    if isinstance(x, dict): return b'd' + b''.join(benc(k) + benc(v) for k, v in sorted(x.items())) + b'e'
    raise TypeError(x)
RELAY_NAME = hashlib.sha256(b'COMMON relay v1').digest()[:20]   # mt-node's relay_dht_name()
def bdec(b, i=0):   # (fake_dht.py's)
    c = b[i:i + 1]
    if c == b'i': j = b.index(b'e', i); return int(b[i + 1:j]), j + 1
    if c == b'l':
        i += 1; out = []
        while b[i:i + 1] != b'e': v, i = bdec(b, i); out.append(v)
        return out, i + 1
    if c == b'd':
        i += 1; out = {}
        while b[i:i + 1] != b'e': k, i = bdec(b, i); v, i = bdec(b, i); out[k] = v
        return out, i + 1
    j = b.index(b':', i); n = int(b[i:j]); return b[j + 1:j + 1 + n], j + 1 + n
def dht_relays():   # the addresses the fake DHT holds under the relays' name (its three nodes)
    out = set()
    for p in (DHTP, DHTP + 1, DHTP + 2):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.0)
        try:
            s.sendto(benc({b't': b'pv', b'y': b'q', b'q': b'get_peers', b'a': {b'id': b'x' * 20, b'info_hash': RELAY_NAME}}), ('127.0.0.1', p))
            m, _ = bdec(s.recvfrom(65536)[0])
            for v in m.get(b'r', {}).get(b'values', []):
                if len(v) == 6: out.add('%s:%d' % (socket.inet_ntoa(v[:4]), int.from_bytes(v[4:6], 'big')))
        except (OSError, ValueError, IndexError): pass
        finally: s.close()
    return out
def offer(path, seq, pub=None, raw=None):   # the engine's way: a temporary file and a rename
    t = raw if raw is not None else json.dumps(dict([('v', 1), ('seq', seq), ('stop_now', False), ('places', 2)] + ([('public', pub)] if pub is not None else [])))
    tmp = path + '.tmp'; open(tmp, 'w').write(t); os.replace(tmp, path)
def evs(path): return [json.loads(l[4:]) for l in log(path).splitlines() if l.startswith('EV1 ')]

class Node:
    def __init__(s, tag, i, ip, member=False, offer_pub=None, extra=(), peers=None, seek=None, head=False):
        s.tag, s.ip, s.udp, s.ctl = tag, ip, 46530 + 2 * i, 46531 + 2 * i
        s.key = F(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = F(tag + '-dir'); args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--dir', s.d, '--bind', ip,
                                       '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0']
        s.pub = ''
        if member:
            own = F(tag + '-own'); os.makedirs(own, exist_ok=True)
            card('make', s.key, os.path.join(own, '0-15.card'), 0, 'model=' + MODEL, 'split=0', 'last=15', 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % ECHO, 'version=95', 'ttl=3600', 'seq=%d' % int(time.time() * 1000))
            args += ['--dir-own', own, '--open', '--open-ports', str(ECHO)]; s.pub = os.path.join(s.d, 'pub', '0-15.card')
        else: args += ['--relay-offer', 'off']
        if head:
            s.cards = F(tag + '-cards'); s.card = os.path.join(s.d, 'day.card')   # its own day card, as the profile gives --card (one identity for its core's short contacts and its dials)
            args += ['--dir-cards', s.cards, '--card', s.card]
        s.offer = ''
        if offer_pub is not None: s.offer = F(tag + '.offer'); offer(s.offer, 1, offer_pub); args += ['--offer', s.offer]
        if peers: args += ['--peers', peers, '--seek', seek]
        s.out = F(tag + '.out'); s.p = start(args + list(extra), s.out)
    def st(s): return ctl(s.ctl, 'status')
    def offer_line(s): return sline(s.ctl, 'OFFER ')
    def relay_line(s): return sline(s.ctl, 'relay: ')
    def stop(s):
        try: s.p.kill()
        except Exception: pass
def pub_ready(n):   # its published card exists and names its field-11 address
    try: b = open(n.pub, 'rb').read()
    except OSError: return False
    return 11 in fields(b)
def invite(head, members):   # "DNIV1" | n | n x (length u16 LE | card)
    path = F(head.tag + '.inv'); cs = [open(m.pub, 'rb').read() for m in members]
    open(path, 'wb').write(b'DNIV1' + bytes([len(cs)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in cs)); return ctl(head.ctl, 'dir invite ' + path).strip()
def entry_of(head, m): return re.search(r'DIR: [0-9a-f]+\.\. 0-15: an entry %s' % m.dev[:16], log(head.out)) is not None
def want(head): return ctl(head.ctl, 'dir want %s 0 15' % MODEL).strip()
def seq_of(path):
    try: return int.from_bytes(fields(open(path, 'rb').read()).get(4, b'\0' * 8)[:8], 'little')
    except OSError: return -1

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_private: %s or %s missing' % (BIN, CARD))
echo_srv(ECHO)
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], F('dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], F('stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], F('stun2.out'))
time.sleep(0.7)
try:
    # the frame: M (its partner F) and F, each with the other's link key
    mk, fk = F('M.key'), F('F.key'); card('proof', mk, 0); card('proof', fk, 0); _, mlink = keys(mk); _, flink = keys(fk)
    open(F('M.peers'), 'w').write('fr %s\n' % flink); open(F('F.peers'), 'w').write('dev %s\n' % mlink)
    M = Node('M', 0, '127.0.0.71', member=True, offer_pub=True, peers=F('M.peers'), seek='lab dev fr allow %d' % ECHO)
    Fh = Node('F', 1, '127.0.0.72', head=True, peers=F('F.peers'), seek='lab fr dev map 127.0.0.1:%d=%d' % (MAPP, ECHO))
    time.sleep(1.0); ctl(M.ctl, 'hint lab %s:%d' % (Fh.ip, Fh.udp)); ctl(Fh.ctl, 'hint lab %s:%d' % (M.ip, M.udp))
    wait(lambda: pub_ready(M), 20)
    # ---- PV1: M PUBLIC
    t_h, _ = wait(lambda: held(M.ctl), 20)
    t_r, rl = wait(lambda: (lambda l: l if l and not l.startswith('relay: OFF') else '')(M.relay_line()), 30)
    t_d, _ = wait(lambda: any(a.startswith(M.ip + ':') for a in dht_relays()), 40, 0.5)
    sa = stun_ask(M.ip, M.udp)
    S = Node('S', 2, '127.0.0.73', head=True); time.sleep(1.0); inv = invite(S, [M]); w = want(S)
    t_e, _ = wait(lambda: entry_of(S, M), 25, 0.25)
    ol = M.offer_line()
    check('PV1', t_h is not None and t_r is not None and t_d is not None and sa == 32 and t_e is not None,
          'PUBLIC: core held after %s s; relay %r after %s s; on the DHT as a relay after %s s; STUN answer %d bytes; S invited %r, want %r, M an entry at S after %s s; %r' % (t_h, rl[:40], t_r, t_d, sa, inv, w, t_e, ol.strip()))
    # ---- PV7: P2 PRIVATE from its start
    P2 = Node('P2', 3, '127.0.0.75', member=True, offer_pub=False)
    t_st, _ = wait(lambda: 'OFFER: public false at the start' in log(P2.out), 10)
    t_hn, _ = wait(lambda: 'is handed to no swarm (private)' in log(P2.out), 15)
    held2 = [held(P2.ctl) for _ in range(20) if time.sleep(1.0) is None]
    rl2 = P2.relay_line(); sa2 = stun_ask(P2.ip, P2.udp)
    time.sleep(20); dr = dht_relays()
    check('PV7', t_st is not None and t_hn is not None and not any(held2) and rl2.startswith('relay: OFF (private)') and sa2 == 0 and not any(a.startswith(P2.ip + ':') for a in dr) and any(a.startswith(M.ip + ':') for a in dr),
          'PRIVATE from its start: said after %s s, handed to no swarm after %s s; a core held in 20 s: %s; %r; STUN answer %d bytes; the DHT\'s relays: P2 %s, M %s' % (t_st, t_hn, any(held2), rl2[:40], sa2, any(a.startswith(P2.ip + ':') for a in dr), any(a.startswith(M.ip + ':') for a in dr)))
    P2.stop()
    # ---- PV2: M turns PRIVATE
    an0 = num(M.relay_line(), 'announces'); ev0 = len(evs(M.out)); t0 = time.time(); offer(M.offer, 2, False)
    t_p, _ = wait(lambda: num(M.offer_line(), 'public') == 0 and not held(M.ctl) and M.relay_line().startswith('relay: OFF (private)'), 1.5, 0.05)
    sa3 = stun_ask(M.ip, M.udp); time.sleep(1.0)
    ev_off = any(e.get('ev') == 'relay' and e.get('state') == 'off' for e in evs(M.out)[ev0:])
    said = 'OFFER: public false: the device leaves its public cards' in log(M.out)
    # ---- PV3: the friends' path (while M is private)
    t_up, _ = wait(lambda: 'SESSION lab ' in Fh.st() and ': up |' in sline(Fh.ctl, 'SESSION lab '), 20)
    wf = want(Fh); t_f, _ = wait(lambda: entry_of(Fh, M) and num(M.offer_line(), 'who_friends') >= 1, 20, 0.25)
    ech = echo_through('127.0.0.1', MAPP)
    check('PV3', t_up is not None and t_f is not None and ech, 'the friends\' path: F\'s session up after %s s; want %r; M\'s card an entry at F and who_friends >= 1 after %s s (%s); an echo through F\'s map: %s' % (t_up, wf, t_f, M.offer_line().strip(), ech))
    # ---- PV4: a stranger while M is private
    S2 = Node('S2', 4, '127.0.0.74', head=True); time.sleep(1.0); inv2 = invite(S2, [M]); w2 = want(S2)
    t_o, _ = wait(lambda: num(M.offer_line(), 'who_others') >= 1, 25, 0.25); time.sleep(3.0); ent2 = entry_of(S2, M)
    r_d = ctl(S2.ctl, 'dial %s %d' % (M.pub, ECHO), 25.0).strip(); ech2 = r_d.startswith('ok ') and echo_through(*r_d.split()[1].rsplit(':', 1))
    check('PV4', t_o is not None and not ent2 and ech2, 'a stranger while PRIVATE: invited %r, want %r; who_others >= 1 after %s s; M an entry at S2: %s; a dial by card %r, an echo %s' % (inv2, w2, t_o, ent2, r_d, ech2))
    an1 = num(M.relay_line(), 'announces'); time.sleep(max(0.0, 40 - (time.time() - t0))); an2 = num(M.relay_line(), 'announces')
    check('PV2', t_p is not None and sa3 == 0 and ev_off and said and an2 == an1 and an1 >= 0,
          'PRIVATE: public=0, no core held and relay OFF (private) after %s s; STUN answer %d bytes; EV1 relay off %s; said %s; relay announces %d at the flip, %d, %d 40 s after' % (t_p, sa3, ev_off, said, an0, an1, an2))
    # ---- PV5: M PUBLIC again
    sq0 = seq_of(M.pub); offer(M.offer, 3, True)
    t_b, _ = wait(lambda: num(M.offer_line(), 'public') == 1 and held(M.ctl) and not M.relay_line().startswith('relay: OFF'), 4, 0.05)
    sq1 = seq_of(M.pub); sa4 = stun_ask(M.ip, M.udp)
    S3 = Node('S3', 5, '127.0.0.76', head=True); time.sleep(1.0); inv3 = invite(S3, [M]); w3 = want(S3)
    t_e3, _ = wait(lambda: entry_of(S3, M), 25, 0.25)
    check('PV5', t_b is not None and sq1 > sq0 > 0 and sa4 == 32 and t_e3 is not None and 'OFFER: public: its cards go to their swarms again' in log(M.out),
          'PUBLIC again: public=1, a core held, the relay out of OFF after %s s; the published sequence %d -> %d; STUN answer %d bytes; S3 invited %r, want %r, M an entry at S3 after %s s' % (t_b, sq0, sq1, sa4, inv3, w3, t_e3))
    # ---- PVF: the edges, --passes times
    edges = []; seq = 10
    for k in range(A.passes):
        seq += 1; offer(M.offer, seq, False); tp, _ = wait(lambda: num(M.offer_line(), 'public') == 0 and not held(M.ctl) and M.relay_line().startswith('relay: OFF (private)'), 1.5, 0.05)
        seq += 1; offer(M.offer, seq, True); tb, _ = wait(lambda: num(M.offer_line(), 'public') == 1 and held(M.ctl) and not M.relay_line().startswith('relay: OFF'), 4, 0.05)
        edges.append((tp, tb)); time.sleep(0.5)
    check('PVF', all(a is not None and b is not None for a, b in edges), '%d passes: (private s, public s) %s' % (len(edges), edges))
    # ---- PV6: the reading rules
    seq += 1; offer(M.offer, seq, raw='{"v":1,"seq":%d,"public":0}' % seq)
    t6a, _ = wait(lambda: num(M.offer_line(), 'public') == 0 and num(M.offer_line(), 'bad') == 1, 2, 0.05)
    offer(M.offer, 0, raw='{not an offer'); time.sleep(1.2); l6b = M.offer_line()
    offer(M.offer, 0, raw='{"v":1,"seq":5,"public":true}'); time.sleep(1.2); l6c = M.offer_line()
    seq += 1; offer(M.offer, seq, True); t6d, _ = wait(lambda: num(M.offer_line(), 'public') == 1 and num(M.offer_line(), 'bad') == 0, 2, 0.05)
    lg = log(M.out)
    ok6 = t6a is not None and num(l6b, 'public') == 0 and num(l6b, 'bad') == 1 and num(l6c, 'public') == 0 and num(l6c, 'old') == 1 and t6d is not None \
        and lg.count('"public" is neither true nor false: read as false') == 1 and 'OFFER: the file is damaged: the last good offer kept' in lg and 'OFFER: an older offer was put back' in lg
    check('PV6', ok6, 'a number: private bad=1 after %s s; damaged: %r; an older seq: %r; public again bad=0 after %s s; "neither" said %d times' % (t6a, l6b.strip(), l6c.strip(), t6d, lg.count('"public" is neither true nor false: read as false')))
    # ---- PV8: no --offer
    lf = Fh.offer_line()
    check('PV8', num(lf, 'public') == 1 and 'file=off' in lf, 'F (no --offer): %r' % lf.strip())
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
