# mt-node v9.8a's PAKE run (docs\link-pake-spec.md sections 10 and 12.6; round 807): PK1-PK12 against nodes behind natbox homes.
#   PK1  one home network, no DHT: the right code: CONFIRM within 3 s of the enter, the name and system shown to the owner, the peers
#        files untouched before the approve (PK-I5); approve: done on both, each peers file holds the other's key, a transfer intact
#        (PK-I7); the EV1 `pake` states in order (12.3)
#   PK2  two homes (port-restricted, restricted), the fake DHT: the right code through the meeting point: done, a transfer intact
#   PK3  wrong codes: no CONFIRM; one run leaves 4 tries; five wrong runs: failed "5 wrong tries" (PK-I2, PK-R2)
#   PK4  an attacker's PKA and its silence after PKB: the try taken at once and still taken after 10 s; its repeat the same PKB, no try
#   PK5  a fake H on the LAN and one at the meeting point (announced in the DHT): N runs each, drops each at its tagB, never sends
#        either a PKC, its key or its name (PK-I4); the real H then pairs
#   PK6  the owner refuses: PKD 0, "not approved" on both, both peers files empty (PK-I5)
#   PK7  the code's life passes (MTL_PAKE_LIFE_S, 12.5): failed "expired"; a PKQ and a PKA after it unanswered; N alone: "not found"
#   PK8  after a first CONFIRM a second run of the right code (the test's own CPace) gets no PKB, a second node never finds H (PK-I3)
#   PK9  PK1's capture holds no value computable from the code and the public sid (the code as text and numbers, the generator
#        string, its hash, the field element, g); the test's CPace checked first against RFC 7748 5.2 and draft 21's B.1.1 and B.1.10
#   PK10 sizes: every PAKE answer in PK1's capture no larger than what caused it; an attacker's mix: never more bytes back (PK-I8)
#   PK11 PK1's node outputs and status answers: no code (nine digits, three groups, its last six), no private key, no PAKE line with
#        a hex run of 32 bytes or more (PK-I6)
#   PK12 a low-order Ya (u0, u3): no answer, a try counted each; its repeat nothing more; a sid not ending in H's nH: bad_sid, no try
#   PK13 (round 816, link-pake-spec 12.7; mt-node v9.8e) one home network, no DHT, both sides keys-only (NAME own-<8 hex>, no TAIL):
#        done on both, both keys written; each SESSION line said keys; each side ended it by itself within 10 s of its done (never
#        H at its PAIRED alone), its SESSION line gone; no EV1 partner or path event names it (KO-I4); tail=keys ko_ended=1 on both
#   PK14 PK13's two nodes restarted on their files: no session of that NAME on either (KO-I3), both peers files as before
#   PK15 H keys-only, N with PK1's map (both listen: never up): done on both, both keys written; H's session ended "60 s after its
#        pairing", 57 to 66 s after its done (KO-I2), N's session with its map stays (tail=forward ko_ended=0 there)
#   PK16 pake show ft lz4, pake show ft lan 5, pake enter ... ft zstd: err TAIL, no pairing begun; the control port's seek ... keys
#        and keys home lz4 refused, keys new taken (SESSION says keys), drop takes it
#   (round 872, link-pake-spec 12.8; mt-node v9.8j: an own pairing, its nodes with --device-key and --dir, H with --owner-key)
#   PK17 both sides own, the history given in CONFIRM: done on both; the peers files; N paired to H's owner (.owner two lines),
#        H's owner\devices holds N; N's `pake history` the bytes once; `pake key` on both; EV1 owner device_paired and paired once;
#        the pake states in order; own=yes ostep=done; H's session ended "its owner's step done", N's by the goodbye or its 10 s,
#        within 12 s; no line holds the history's, the OWNREC's or field 13's hex, nor a PAKE or owner line 32 hex bytes (OWS-I3)
#   PK18 the mixed forms: (a) H own, N without: N done, no .owner, o_bad; H failed "no owner step" within 25 s; (b) N own, H
#        without: H done (its `pake history` in confirm err), N failed "no owner step" within 25 s, no .owner
#   PK19 N paired to a second owner (mt-card's owner pair): N failed "another owner" with no OWNASK sent, H "no owner step";
#        H's devices without N; N's .owner unchanged byte for byte (OWS-I6, OWS-I7)
#   PK20 the refusals: own without --owner-key, own friend, own with a TAIL, enter own without --dir, pake key before any pairing;
#        in CONFIRM pake history odd hex, upper-case, 513 bytes; on N before done; after the approve: err; then done, history none
#   PK21 no history given: done on both; N's pake history says history none, then err
#   PK22 a keys-only pairing without own (H with --owner-key): N's dir owner pair-ask while its session is up: "bad: no link
#        partner is up" every time; no .owner (3b.8: the race of v9.8e-v9.8i closed)
#   PK23 PK17's two nodes restarted on their files (N's .owner read: paired=), a second own pairing (the knew path): done on
#        both, the new history delivered, N still the owner's, the peers files as before
#   python test_pake.py BIN [--parts 1,2,...,16 | 17,...,23] [--out FOLDER] [--cap 60] [--card tools\mt-dir\out\mt-card.exe]
#   (round 872: PK17-PK23 by --parts only; ports 38100-38139 and 38150-38189; about 3 minutes; run_list.py's `pake-own`)
# Ports 37101-37121, 37133-37180 (nodes' UDP), 37203-37250 (control), 37281-37282 (natbox homes 81 and 82); the PAKE's own 41797 on
# 127.81.0.x and 127.82.0.x only. Every key is this test's own throwaway, under its folder. About 4 minutes for PK1-PK12, 2 more for PK13-PK16 (PK15 waits 60 s).
import argparse, hashlib, json, os, re, socket, struct, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--parts', default='1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16')
ap.add_argument('--out', default=''); ap.add_argument('--cap', type=float, default=60.0)
ap.add_argument('--card', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))   # (round 872: PK17-PK23's key files)
A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
PARTS = set(int(x) for x in A.parts.split(',') if x.strip())
OUT = os.path.join(os.path.abspath(A.out) if A.out else (os.environ.get('LINKTEST_OUT') or HERE), 'pake-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
DHTP, STUNP, FAKEM, ECHO, MAPP = 37101, 37110, 37111, 37120, 37121
HL, HW = 81, 82   # the LAN home (restricted, its broadcast on) and the other (port-restricted, no broadcast)
NB = lambda h: 37200 + h
LANP, GROUP, CI = 41797, '239.255.77.80', b'DNPK1pair'
procs = []; RES = []
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail=''):
    RES.append((name, bool(ok))); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def clean_env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MT_BLOCK_'): e.pop(k)
    e.update(extra or {}); return e
def start(args, out, e=None):
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e or clean_env(), cwd=OUT); procs.append(p); return p
def kill(p):
    try: p.kill(); p.wait(5)
    except Exception: pass

# --- the test's own CPace (draft-irtf-cfrg-cpace-21's X25519 suite), for PK8 and PK9; checked before use
P = 2 ** 255 - 19
def x25519(k, u):   # RFC 7748 section 5
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64; k = int.from_bytes(k, 'little')
    x1 = (int.from_bytes(u, 'little') & ((1 << 255) - 1)) % P; x2, z2, x3, z3, sw = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1; sw ^= kt
        if sw: x2, x3, z2, z3 = x3, x2, z3, z2
        sw = kt
        a = (x2 + z2) % P; aa = a * a % P; b = (x2 - z2) % P; bb = b * b % P; e = (aa - bb) % P
        c = (x3 + z3) % P; d = (x3 - z3) % P; da = d * a % P; cb = c * b % P
        x3 = (da + cb) ** 2 % P; z3 = x1 * (da - cb) ** 2 % P; x2 = aa * bb % P; z2 = e * (aa + 121665 * e) % P
    if sw: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, 'little')
def is_sq(x): x %= P; return x == 0 or pow(x, (P - 1) // 2, P) == 1
def elligator2(r):   # RFC 9380 6.7.1, curve25519 (J 486662, K 1), Z = 2: the u coordinate
    J = 486662; tv = (1 + 2 * r * r) % P
    x1 = (-J * pow(tv, P - 2, P)) % P if tv else 0
    if x1 == 0: x1 = (-J) % P
    return (x1 if is_sq(x1 ** 3 + J * x1 * x1 + x1) else (-x1 - J) % P).to_bytes(32, 'little')
def leb(n):
    o = b''
    while True:
        b = n & 0x7f; n >>= 7
        if n: o += bytes([b | 0x80])
        else: return o + bytes([b])
def lv(*xs): return b''.join(leb(len(x)) + x for x in xs)
def gen_str(prs, ci, sid): return lv(b'CPace255', prs, b'\0' * max(0, 128 - 1 - len(lv(prs)) - len(lv(b'CPace255'))), ci, sid)
def generator(prs, ci, sid):   # (the generator string, its SHA-512, the decoded field element, g)
    gs = gen_str(prs, ci, sid); h = hashlib.sha512(gs).digest(); u = bytearray(h[:32]); u[31] &= 0x7f
    return gs, h, bytes(u), elligator2(int.from_bytes(u, 'little') % P)
def mp(grp, w): return hashlib.blake2b(b'DNPK-MEET1' + grp.encode() + struct.pack('<Q', w), digest_size=32).digest()[:20]
uh = bytes.fromhex
def own_checks():
    v = []
    v.append(x25519(uh('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'), uh('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')) == uh('c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552'))
    gs, h, u, g = generator(b'Password', uh('0b415f696e69746961746f720b425f726573706f6e646572'), uh('7e4b4791d6a8ef019b936c79fb7f2c57'))
    v.append(h[:32] == uh('03998087bdb1a2617bbe25ef5a7c18cd4f84f902328701790958755ee4aed1d3') and u == uh('03998087bdb1a2617bbe25ef5a7c18cd4f84f902328701790958755ee4aed153'))
    v.append(g == uh('d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f'))
    s = uh('af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff')
    v.append(x25519(s, uh('daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff')) == uh('d8e2c776bbacd510d09fd9278b7edcd25fc5ae9adfba3b6e040e8d3b71b21806'))
    v.append(x25519(s, U0) == b'\0' * 32 and x25519(s, U3) == b'\0' * 32)
    v.append(mp('428', 5896000).hex() == 'ec1645df4d9d482959aa14eb0e4d0bbcdab2004c' and mp('000', 0).hex() == '63162ad203e8a6ae23c489ddb59d4d648399e9df')
    return v
U0 = b'\0' * 32; U3 = uh('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800')
BASE = (9).to_bytes(32, 'little')

# --- the network: the fake DHT, a STUN, an echo, two homes
def benc(x):
    if isinstance(x, int): return b'i%de' % x
    if isinstance(x, bytes): return b'%d:%s' % (len(x), x)
    if isinstance(x, dict): return b'd' + b''.join(benc(k) + benc(v) for k, v in sorted(x.items())) + b'e'
    raise TypeError(x)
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
def transfer(port, seconds=2):
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False
    c.settimeout(20); sent = bytearray(); got = bytearray()
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = hashlib.sha256(str(k).encode()).digest() * 64; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.005)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < 20: time.sleep(0.1)
    c.close(); th.join(2)
    return bytes(got) == bytes(sent) and len(sent) > 50000

# --- a node: its own throwaway key and empty peers file; behind a home; MTL_FIXED_PORT
STATUS_LOG = {}
def ctl(nd, line):
    for _ in range(30):
        try:
            s = socket.create_connection(('127.0.0.1', nd['ctl']), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            s.close(); r = r.decode(errors='replace')
            if line in ('status', 'pake status'):
                with open(F('status-' + nd['tag'] + '.log'), 'a', encoding='utf-8') as f: f.write(r)
            return r
        except OSError: time.sleep(0.1)
    return ''
def node(tag, home, host, udp, ctlp, dht=False, env=None):
    k = F('k-' + tag); o = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True, cwd=OUT).stdout
    pub = re.search(r'public key ([0-9a-f]{64})', o).group(1); dev = re.search(r'device id ([0-9a-f]+)', o).group(1)
    open(F('p-' + tag), 'w').close()
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctlp, '--keys', k, '--peers', F('p-' + tag), '--bind', '127.%d.0.%d' % (home, host)]
    args += ['--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP] if dht else ['--stun', 'none', '--dht-boot', 'off']
    e = {'MTL_NATBOX': '127.0.0.1:%d' % NB(home), 'MTL_FIXED_PORT': '1'}; e.update(env or {})
    nd = dict(tag=tag, home=home, host=host, udp=udp, ctl=ctlp, pub=pub, role='d' + dev[:16], key=k, peers=F('p-' + tag), out=F(tag + '.out'))
    nd['p'] = start(args, nd['out'], clean_env(e))
    for _ in range(50):
        if ctl(nd, 'pake status').startswith('PAKE'): break
        time.sleep(0.1)
    return nd
def pstat(nd):
    for l in ctl(nd, 'pake status').splitlines():
        if l.startswith('PAKE '): return dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv)
    return {}
def wait_p(nd, pred, cap):
    t0 = time.time(); d = {}
    while time.time() - t0 < cap:
        d = pstat(nd)
        if d and pred(d): return round(time.time() - t0, 2), d
        time.sleep(0.1)
    return None, d
def sess(nd, name='ft'):
    for l in ctl(nd, 'status').splitlines():
        if l.startswith('SESSION %s ' % name): return l
    return ''
up = lambda l: ': up |' in l and 'sealed=yes' in l
def events(nd):
    out = []
    for l in open(nd['out'], errors='replace'):
        if l.startswith('EV1 '):
            try: o = json.loads(l[4:])
            except ValueError: continue
            if o.get('ev') == 'pake': out.append(o)
    return out
def in_order(seq, want):   # want a subsequence of seq
    i = 0
    for s in seq:
        if i < len(want) and s == want[i]: i += 1
    return i == len(want)
def ev_all(nd):   # (round 816) every EV1 event of a node
    out = []
    for l in open(nd['out'], errors='replace'):
        if l.startswith('EV1 '):
            try: out.append(json.loads(l[4:]))
            except ValueError: pass
    return out
def ko_whys(nd, name): return re.findall(r'KEYS-ONLY %s: ended \(([^;]+);' % re.escape(name), open(nd['out'], errors='replace').read())
def own_name(): return 'own-%08x' % int.from_bytes(os.urandom(4), 'big')
def show_keys(nd, name):   # (round 816) pake show NAME with no TAIL (12.7)
    r = ctl(nd, 'pake show ' + name).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    return (m.group(1), int(m.group(2))) if m else (None, r)
def watch_ko(pairs, name, cap):   # (round 816) each node's done, the words its SESSION line said, when its keys-only session ended
    seen = {tg: set() for tg, _ in pairs}; t_done = {}; t_end = {}; t_a = time.time()
    while time.time() - t_a < cap and (len(t_end) < len(pairs) or len(t_done) < len(pairs)):
        for tg, nd in pairs:
            if tg not in t_done and pstat(nd).get('state') in ('done', 'failed'): t_done[tg] = time.time()
            if tg in t_end: continue
            l = sess(nd, name)
            if l: seen[tg].add(l.split()[3] if len(l.split()) > 3 else '?')
            elif ko_whys(nd, name): t_end[tg] = time.time()
        time.sleep(0.1)
    return seen, t_done, t_end
def node_again(nd, tag, udp, ctlp):   # (round 816) the same key and peers file, a new process
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctlp, '--keys', nd['key'], '--peers', nd['peers'], '--bind', '127.%d.0.%d' % (nd['home'], nd['host']), '--stun', 'none', '--dht-boot', 'off']
    n2 = dict(nd, tag=tag, udp=udp, ctl=ctlp, out=F(tag + '.out')); n2['p'] = start(args, n2['out'], clean_env({'MTL_NATBOX': '127.0.0.1:%d' % NB(nd['home']), 'MTL_FIXED_PORT': '1'}))
    for _ in range(50):
        if ctl(n2, 'pake status').startswith('PAKE'): break
        time.sleep(0.1)
    return n2
def peers_lines(nd): return [l.split() for l in open(nd['peers']).read().splitlines() if l.strip() and not l.startswith('#')]
def show(nd, tail='allow %d' % ECHO):
    r = ctl(nd, 'pake show ft ' + tail).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    return (m.group(1), int(m.group(2))) if m else (None, r)
NAME_N = '%D9%84%D8%A7%D8%A8%D8%AA%D9%88%D8%A8'   # a device's name in Arabic letters, percent-encoded as the engine sends it
SYS_N = 'Windows%2011'
def enter(nd, code, name=NAME_N, system=SYS_N, tail='map 127.0.0.1:%d=%d' % (MAPP, ECHO)):
    return ctl(nd, 'pake enter %s %s %s ft %s' % (code, name, system, tail)).strip()
def other_code(code, k):
    while True:
        c = '%09d' % ((int(code) + k * 1000003) % 1000000000)
        if c != code: return c
        k += 1

# --- a test socket inside a home (natbox's "NB1" framing): the attacker, the fake H
class Inner:
    def __init__(s, home, host, port=0):
        s.home = home; s.sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sk.bind(('127.%d.0.%d' % (home, host), port)); s.sk.settimeout(0.1)
        s.sent_b = 0; s.got_b = 0; s.got = []
    def send(s, payload, dest, ttl=64):
        s.sk.sendto(b'NB1' + bytes([ttl]) + socket.inet_aton(dest[0]) + struct.pack('!H', dest[1]) + payload, ('127.0.0.1', NB(s.home))); s.sent_b += len(payload)
    def recv(s, cap, pred=lambda d: True):
        t0 = time.time(); out = []
        while time.time() - t0 < cap:
            try: d, _ = s.sk.recvfrom(65536)
            except (socket.timeout, OSError): continue
            if d[:3] != b'NB1' or len(d) < 9: continue
            src = (socket.inet_ntoa(d[3:7]), struct.unpack('!H', d[7:9])[0]); pl = d[9:]; s.got_b += len(pl); s.got.append((pl, src)); out.append((pl, src))
            if pred(pl): break
        return out
    def close(s): s.sk.close()
class FakeH:   # answers PKQ and PKP with a PKH of its own nH, a PKA with a PKB of random Yb and tag; counts what came
    def __init__(s, send, recv):
        s.nH = os.urandom(16); s.send = send; s.recv = recv; s.got = {}; s.bytes = b''; s.stop = False
        threading.Thread(target=s.run, daemon=True).start()
    def run(s):
        while not s.stop:
            for d, src in s.recv():
                if d[:5] != b'DNPK1' or len(d) < 6: continue
                ty = d[5:6].decode(errors='replace'); s.got[ty] = s.got.get(ty, 0) + 1; s.bytes += d
                if ty in 'QP' and len(d) == 38: s.send(b'DNPK1H' + d[6:22] + s.nH, src)
                elif ty == 'A' and len(d) == 134: s.send(b'DNPK1B' + d[6:38] + os.urandom(32) + os.urandom(16), src)
def plain_recv(sk):
    def r():
        out = []
        try: d, src = sk.recvfrom(65536); out.append((d, src))
        except (socket.timeout, OSError): pass
        return out
    return r
def dht_announce(sk, ih, port):   # BEP 5 from the fake H's own socket: get_peers for a token, then announce_peer (implied_port)
    ok = 0
    for dp in (DHTP, DHTP + 1, DHTP + 2):
        sk.sendto(benc({b't': b'g1', b'y': b'q', b'q': b'get_peers', b'a': {b'id': os.urandom(20), b'info_hash': ih}}), ('127.0.0.1', dp))
        tok = None; t0 = time.time()
        while time.time() - t0 < 2 and tok is None:
            try: d, _ = sk.recvfrom(65536)
            except (socket.timeout, OSError): continue
            m = re.search(rb'5:token(\d+):', d)
            if m: n = int(m.group(1)); i = m.end(); tok = d[i:i + n]
        if tok is None: continue
        sk.sendto(benc({b't': b'a1', b'y': b'q', b'q': b'announce_peer', b'a': {b'id': os.urandom(20), b'info_hash': ih, b'port': port, b'implied_port': 1, b'token': tok}}), ('127.0.0.1', dp))
        t0 = time.time()
        while time.time() - t0 < 2:
            try: d, _ = sk.recvfrom(65536)
            except (socket.timeout, OSError): continue
            if b'1:y1:r' in d: ok += 1; break
    return ok
def pkq(): return b'DNPK1Q' + os.urandom(16) + b'\0' * 16
def get_nh(att, tries=6):   # a PKQ to the home's broadcast: H's nH and its address
    for _ in range(tries):
        att.send(pkq(), ('255.255.255.255', LANP))
        for d, src in att.recv(1.0, lambda d: d[:6] == b'DNPK1H'):
            if d[:6] == b'DNPK1H' and len(d) == 38: return d[22:38], src
    return None, None
def pka(sid, Ya): return b'DNPK1A' + sid + Ya + b'\0' * 64

# --- the dump of the LAN home (natbox --dump): PK9, PK10
DUMP = F('home%d.dump' % HL)
def dump_slice(a, b):
    raw = open(DUMP, 'rb').read()[a:b]; out = []; i = 0
    while i + 2 <= len(raw):
        n = struct.unpack('!H', raw[i:i + 2])[0]; out.append(raw[i + 2:i + 2 + n]); i += 2 + n
    return out
def dump_size(): return os.path.getsize(DUMP) if os.path.exists(DUMP) else 0

print('the test\'s own CPace and MP: RFC 7748 5.2, B.1.1 hash and field, B.1.1 g, B.1.10 q6, u0 and u3 to zero, MP\'s vectors:', own_checks(), flush=True)
OWN_OK = all(own_checks())
echo_srv(ECHO)
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], F('dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP)], F('stun.out'))
for h, flt, bc, extra in ((HL, 'adf', 1, ['--hosts', '8', '--dump', DUMP]), (HW, 'apdf', 0, ['--hosts', '2'])):
    start([sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(h), '--inside', str(NB(h)), '--map', 'eim', '--filter', flt, '--hairpin', '1', '--life', '120',
           '--pp', '1', '--q133', '0', '--openers', '0', '--bcast', str(bc), '--log', F('natbox-%d.log' % h)] + extra, F('natbox-%d.out' % h))
time.sleep(1.0)
# --- (round 872, link-pake-spec 12.8) an own pairing's nodes: --device-key (key files mt-card makes) and --dir; H with --owner-key.
# The key files are this test's own throwaway ones, under its folder: never printed (CLAUDE.md's secrets rule)
CARD = os.path.abspath(A.card)
def U2(c, i): return 38100 + 5 * (c - 17) + i
def C2(c, i): return 38150 + 5 * (c - 17) + i
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT)
def dkeys(f):   # (device key, link key) of a device key file, by mt-node's own reading
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True, cwd=OUT).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def owner_keys(n):   # an owner key file and its .ownrec (mt-card's `owner new`); the owner key's hex
    k = F('owner%d.key' % n)
    if not os.path.exists(k): card('owner', 'new', k, F('owner%d-recovery.key' % n))
    return k, dkeys(k)[0]
def onode(tag, host, udp, ctlp, owner=None, key=None, peers=None, d=None, dir_=True):   # a node with its own key file, peers file and --dir
    k = key or F('dk-' + tag)
    if not os.path.exists(k): card('proof', k, 0)
    p = peers or F('p-' + tag)
    if not os.path.exists(p): open(p, 'w').close()
    d = d or F('d-' + tag)
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctlp, '--device-key', k, '--peers', p, '--bind', '127.%d.0.%d' % (HL, host), '--stun', 'none', '--dht-boot', 'off']
    args += ['--dir', d] if dir_ else []
    args += ['--owner-key', owner] if owner else []
    dv, lk = dkeys(k)
    nd = dict(tag=tag, home=HL, host=host, udp=udp, ctl=ctlp, pub=lk, dev=dv, key=k, peers=p, dir=d, out=F(tag + '.out'))
    nd['p'] = start(args, nd['out'], clean_env({'MTL_NATBOX': '127.0.0.1:%d' % NB(HL), 'MTL_FIXED_PORT': '1'}))
    for _ in range(50):
        if ctl(nd, 'pake status').startswith('PAKE'): break
        time.sleep(0.1)
    return nd
def ostat(nd):   # `dir owner status` as a dict
    for l in ctl(nd, 'dir owner status').splitlines():
        if l.startswith('OWNER '): return dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv)
    return {}
def owner_lines(nd): f = nd['key'] + '.owner'; return open(f).read().split() if os.path.exists(f) else []
def devices(nd): f = os.path.join(nd['dir'], 'owner', 'devices'); return open(f).read().split() if os.path.exists(f) else []
def own_pair(H, N, KN, hist=None, h_own=True, n_own=True, before_approve=None):   # the code shown and entered (each side own or not), the history given in CONFIRM, approved
    code, r = show_keys(H, KN + (' own' if h_own else ''))
    re_ = ctl(N, 'pake enter %s %s %s %s%s' % (code, NAME_N, SYS_N, KN, ' own' if n_own else '')).strip() if code else str(r)
    tc, _ = wait_p(H, lambda d: d.get('state') == 'confirm', 10)
    kh = ctl(H, 'pake key').strip(); hh = ctl(H, 'pake history ' + hist.hex()).strip() if hist is not None else ''
    extra = before_approve() if before_approve else None
    ra = ctl(H, 'pake approve yes').strip()
    return dict(code=code, show=('ok' if code else r), enter=re_, tc=tc, key=kh, hist=hh, approve=ra, extra=extra, t_a=time.time())
fin = lambda d: d.get('state') in ('done', 'failed')
def leaks(nds, secrets):   # OWS-I3, PK-I6: lines of the nodes' outputs and status logs holding a secret's hex; PAKE and owner lines with a hex run of 32 bytes or more
    hits, runs = [], []
    for nd in nds:
        for f in (nd['out'], F('status-' + nd['tag'] + '.log')):
            if not os.path.exists(f): continue
            for l in open(f, errors='replace'):
                for nm, h in secrets:
                    if h and h.lower() in l.lower(): hits.append((nd['tag'], nm))
                if ('PAKE' in l or '"ev":"owner"' in l or '"ev":"pake"' in l or "owner's step" in l or 'OWNSIG' in l) and re.search(r'[0-9a-fA-F]{64}', l): runs.append((nd['tag'], l[:50]))
    return hits, runs
def U(case, i): return 37130 + 3 * case + i
def C(case, i): return 37200 + 3 * case + i
CTX = {}
try:
    if PARTS & {1, 9, 10, 11}:
        print('PK1. one home network, no DHT: the right code', flush=True)
        H = node('pk1-H', HL, 2, U(1, 0), C(1, 0)); N = node('pk1-N', HL, 3, U(1, 1), C(1, 1))
        a0 = dump_size(); code, life = show(H)
        check('PK1 a code shown: nine digits, its life 300 s', code is not None and life == 300, '(%s)' % ('ok' if code else life))
        t_e = time.time(); r = enter(N, code)
        tc, dh = wait_p(H, lambda d: d.get('state') == 'confirm', 10)
        check('PK1 CONFIRM within 3 s of the enter', r == 'ok' and tc is not None and time.time() - t_e < 10 and tc <= 3.0, '(enter %s; %s s)' % (r, tc))
        st = ctl(H, 'pake status').strip()
        check('PK1 the owner is shown the new device\'s name and system (PK-R4)', st.endswith('name=%s system=%s' % (NAME_N, SYS_N)), '(%s)' % st[-80:])
        dn = pstat(N)
        check('PK1 N found, both peers files empty before the approve (PK-I5)', dn.get('state') == 'found' and peers_lines(H) == [] and peers_lines(N) == [], '(N %s)' % dn.get('state'))
        r = ctl(H, 'pake approve yes').strip()
        td, dh = wait_p(H, lambda d: d.get('state') in ('done', 'failed'), A.cap); tn, dn = wait_p(N, lambda d: d.get('state') in ('done', 'failed'), 30)
        a1 = dump_size()
        check('PK1 approved: done on both (link-pairing-spec 6 run on S)', r == 'ok' and dh.get('state') == 'done' and dn.get('state') == 'done', '(approve %s; H %s %s, N %s %s; %s s)' % (r, dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why'), td))
        ph_, pn_ = peers_lines(H), peers_lines(N)
        check('PK1 each peers file holds the other\'s key under its device name (12.1 (e))', ph_ == [[N['role'], N['pub']]] and pn_ == [[H['role'], H['pub']]], '(H %d line(s), N %d)' % (len(ph_), len(pn_)))
        t0 = time.time()
        while time.time() - t0 < 20 and not up(sess(N)): time.sleep(0.25)
        check('PK1 the session up and sealed, a transfer intact (PK-I7)', up(sess(H)) and up(sess(N)) and transfer(MAPP), '')
        eh = [o.get('state') for o in events(H)]; en = [o.get('state') for o in events(N)]
        check('PK1 EV1 pake: H showing, confirm, pairing, done; N looking, found, pairing, done', in_order(eh, ['showing', 'confirm', 'pairing', 'done']) and eh[-1:] == ['done'] and in_order(en, ['looking', 'found', 'pairing', 'done']) and en[-1:] == ['done'],
              '(H %s; N %s)' % (eh, en))
        ctl(H, 'status'); ctl(N, 'status')
        CTX = dict(code=code, H=H, N=N, a0=a0, a1=a1)
        time.sleep(0.5); kill(H['p']); kill(N['p'])
    if 9 in PARTS and CTX:
        print('PK9. PK1\'s capture against every value computable from the code and the public sid', flush=True)
        pk = dump_slice(CTX['a0'], CTX['a1']); blob = b''.join(pk); code = CTX['code']
        sids = sorted(set(d[6:38] for d in pk if d[:6] == b'DNPK1A' and len(d) == 134))
        vals = {'the code as text': code.encode(), 'its last six as text': code[3:].encode(), 'the code as u32 LE': struct.pack('<I', int(code)), 'the code as u32 BE': struct.pack('>I', int(code)),
                'its last six as u32 LE': struct.pack('<I', int(code[3:])), 'its last six as u32 BE': struct.pack('>I', int(code[3:]))}
        for i, sid in enumerate(sids):
            gs, h, u, g = generator(code.encode(), CI, sid)
            vals.update({'sid %d: the generator string' % i: gs, 'sid %d: its SHA-512' % i: h, 'sid %d: its first 32 bytes' % i: h[:32], 'sid %d: the field element' % i: u,
                         'sid %d: the element mod p' % i: (int.from_bytes(u, 'little') % P).to_bytes(32, 'little'), 'sid %d: g' % i: g})
        found = [k for k, v in vals.items() if v in blob]
        check('PK9 the test\'s CPace checked first (RFC 7748, B.1.1, B.1.10, MP)', OWN_OK)
        check('PK9 none of %d values (%d run(s)) in %d datagrams, %d bytes (PK-I1)' % (len(vals), len(sids), len(pk), len(blob)), OWN_OK and sids and not found, '(found: %s)' % found)
    if 10 in PARTS and CTX:
        print('PK10. sizes', flush=True)
        pk = [d for d in dump_slice(CTX['a0'], CTX['a1']) if d[:5] == b'DNPK1' and len(d) >= 6]
        by = {}
        for d in pk: by.setdefault(d[5:6].decode(errors='replace'), set()).add(len(d))
        ok = by.get('Q', {38}) == {38} and by.get('H') == {38} and by.get('A') == {134} and by.get('B') == {86} and 'C' in by and 'D' in by and max(by['D']) <= min(by['C'])
        check('PK10 PK1\'s run: PKQ 38, PKH 38, PKA 134, PKB 86, every PKD no larger than any PKC (PK-I8)', ok, '(%s)' % {k: sorted(v) for k, v in sorted(by.items())})
    if 10 in PARTS:
        H = node('pk10-H', HL, 4, U(10, 0), C(10, 0)); code, life = show(H)
        att = Inner(HL, 8); nh, ha = get_nh(att)
        mix = [(pkq(), ('255.255.255.255', LANP)), (pkq(), (GROUP, LANP)), (b'DNPK1P' + os.urandom(16) + b'\0' * 16, ha), (pka(os.urandom(16) + (nh or b''), x25519(os.urandom(32), BASE)), ha),
               (b'DNPK1A' + os.urandom(34), ha), (b'DNPK1X' + os.urandom(32), ha), (b'DNPK1C' + os.urandom(150), ha), (b'DNPK1Q' + os.urandom(31), ('255.255.255.255', LANP)), (b'DNPK1P' + os.urandom(40), ha)]
        worst = []; s0, g0 = att.sent_b, att.got_b
        for d, dest in mix:
            if dest is None: continue
            b0 = att.got_b; att.send(d, dest); att.recv(1.2); worst.append((d[5:6].decode(errors='replace'), len(d), att.got_b - b0))
        check('PK10 an attacker\'s mix: no answer larger than its datagram, never more bytes back than sent (PK-I8)', nh is not None and all(g <= n for _, n, g in worst) and att.got_b - g0 <= att.sent_b - s0 - 0,
              '(%s; %d bytes sent, %d back)' % (worst, att.sent_b - s0, att.got_b - g0))
        att.close(); ctl(H, 'pake cancel'); kill(H['p'])
    if 11 in PARTS and CTX:
        print('PK11. the logs and status answers of PK1', flush=True)
        code = CTX['code']; texts = []
        for nd in (CTX['H'], CTX['N']):
            texts.append(open(nd['out'], errors='replace').read())
            if os.path.exists(F('status-' + nd['tag'] + '.log')): texts.append(open(F('status-' + nd['tag'] + '.log'), encoding='utf-8', errors='replace').read())
        allt = '\n'.join(texts); keys = [open(nd['key']).read().strip() for nd in (CTX['H'], CTX['N'])]
        forms = [code, code[:3] + ' ' + code[3:6] + ' ' + code[6:], code[:3] + '-' + code[3:6] + '-' + code[6:], code[3:]]
        bad_forms = [i for i, f in enumerate(forms) if re.search(r'(?<![0-9])' + re.escape(f) + r'(?![0-9])', allt)]   # (a form standing alone, as a code would be written)
        bad_keys = [i for i, k in enumerate(keys) if len(k) == 64 and (k in allt or k.upper() in allt)]
        pl = [l for l in allt.splitlines() if 'PAKE' in l or '"pake"' in l]; hexl = [l[:60] for l in pl if re.search(r'[0-9a-fA-F]{64}', l)]
        check('PK11 no form of the code (%d forms), no private key, no PAKE line (%d) with a hex run of 32 bytes (PK-I6)' % (len(forms), len(pl)), not bad_forms and not bad_keys and not hexl and len(pl) > 5,
              '(forms found %s, keys found %s, hex lines %s)' % (bad_forms, bad_keys, hexl[:2]))
    if 2 in PARTS:
        print('PK2. two homes, the meeting point', flush=True)
        H = node('pk2-H', HW, 2, U(2, 0), C(2, 0), dht=True); N = node('pk2-N', HL, 5, U(2, 1), C(2, 1), dht=True)
        time.sleep(1.0); code, life = show(H); t_e = time.time(); r = enter(N, code)
        tc, dh = wait_p(H, lambda d: d.get('state') in ('confirm', 'failed'), A.cap)
        dn = pstat(N)
        check('PK2 CONFIRM through the meeting point (both announced, openers both ways)', r == 'ok' and dh.get('state') == 'confirm', '(%s s; H lan=%s dht=%s found=%s h_out=%s; N found=%s p_out=%s q_out=%s)' % (tc, dh.get('lan'), dh.get('dht'), dh.get('found'), dh.get('h_out'), dn.get('found'), dn.get('p_out'), dn.get('q_out')))
        r = ctl(H, 'pake approve yes').strip()
        td, dh = wait_p(H, lambda d: d.get('state') in ('done', 'failed'), A.cap); tn, dn = wait_p(N, lambda d: d.get('state') in ('done', 'failed'), 30)
        check('PK2 done on both', dh.get('state') == 'done' and dn.get('state') == 'done', '(H %s %s, N %s %s; %s s after the approve; %.1f s from the enter)' % (dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why'), td, time.time() - t_e))
        t0 = time.time()
        while time.time() - t0 < 20 and not up(sess(N)): time.sleep(0.25)
        check('PK2 the peers files hold each other\'s keys, a transfer intact', peers_lines(H) == [[N['role'], N['pub']]] and peers_lines(N) == [[H['role'], H['pub']]] and up(sess(N)) and transfer(MAPP))
        kill(H['p']); kill(N['p'])
    if 3 in PARTS:
        print('PK3. wrong codes', flush=True)
        H = node('pk3-H', HL, 2, U(3, 0), C(3, 0)); N = node('pk3-N', HL, 3, U(3, 1), C(3, 1))
        code, life = show(H); seen = set(); tl = []; drops = []
        for k in range(1, 6):
            t_k = time.time(); r = enter(N, other_code(code, k))
            t1, dn = wait_p(N, lambda d: d.get('dropped') == '1', 5); drops.append(t1 is not None)
            dh = pstat(H); seen.add(dh.get('state')); tl.append(dh.get('tries_left'))
            if k == 1: check('PK3 one wrong run: no CONFIRM, N dropped the H at its tagB, H has 4 tries left', t1 is not None and dh.get('state') == 'showing' and dh.get('tries_left') == '4', '(N %s; H %s %s)' % (dn.get('dropped'), dh.get('state'), dh.get('tries_left')))
            ctl(N, 'pake cancel')
            while time.time() - t_k < 3.0: time.sleep(0.1)
        td, dh = wait_p(H, lambda d: d.get('state') == 'failed', 20); seen.add(dh.get('state'))
        check('PK3 five wrong runs: failed "5 wrong tries", never confirm (PK-I2, PK-R2)', all(drops) and dh.get('state') == 'failed' and dh.get('why') == '5_wrong_tries' and dh.get('tries_left') == '0' and dh.get('wrong') == '5' and 'confirm' not in seen,
              '(tries left after each run %s; H %s %s wrong=%s after %s s)' % (tl, dh.get('state'), dh.get('why'), dh.get('wrong'), td))
        ev = [o for o in events(H) if o.get('state') == 'failed']
        check('PK3 EV1: H failed, why "5 wrong tries"', ev and ev[-1].get('why') == '5 wrong tries' and ev[-1].get('tries_left') == 0, '(%s)' % ev[-1:])
        kill(H['p']); kill(N['p'])
    if 4 in PARTS:
        print('PK4. an attacker\'s PKA, then silence', flush=True)
        H = node('pk4-H', HL, 2, U(4, 0), C(4, 0)); code, life = show(H)
        att = Inner(HL, 8); nh, ha = get_nh(att)
        sid = os.urandom(16) + (nh or b'\0' * 16); Ya = x25519(os.urandom(32), BASE)
        att.send(pka(sid, Ya), ha or ('127.0.0.1', 9)); got = att.recv(2.0, lambda d: d[:6] == b'DNPK1B'); t_b1 = time.time(); b1 = [d for d, _ in got if d[:6] == b'DNPK1B']
        d1 = pstat(H)
        check('PK4 the PKA answered with an 86-byte PKB, the try taken at once (PK-I2)', nh is not None and len(b1) == 1 and len(b1[0]) == 86 and d1.get('tries_left') == '4', '(%s; tries_left %s)' % ([len(x) for x in b1], d1.get('tries_left')))
        time.sleep(1.2); att.send(pka(sid, Ya), ha or ('127.0.0.1', 9)); got = att.recv(2.0, lambda d: d[:6] == b'DNPK1B'); b2 = [d for d, _ in got if d[:6] == b'DNPK1B']
        d2 = pstat(H)
        check('PK4 its repeat: the same PKB, no try more', b1 and b2 == b1 and d2.get('tries_left') == '4', '(tries_left %s)' % d2.get('tries_left'))
        while time.time() - t_b1 < 11.5: time.sleep(0.1)
        d3 = pstat(H)
        check('PK4 silence for 10 s: the try still taken, counted wrong, the code alive', d3.get('tries_left') == '4' and d3.get('wrong') == '1' and d3.get('state') == 'showing', '(%s)' % {k: d3.get(k) for k in ('state', 'tries_left', 'wrong')})
        att.close(); ctl(H, 'pake cancel'); kill(H['p'])
    if 5 in PARTS:
        print('PK5. a fake H on the LAN and at the meeting point', flush=True)
        H = node('pk5-H', HL, 2, U(5, 0), C(5, 0), dht=True); N = node('pk5-N', HL, 3, U(5, 1), C(5, 1), dht=True, env={'MTL_TEST': '1'})
        time.sleep(1.0)
        r0 = ctl(N, 'testdrop %d' % H['udp']).strip()   # N deaf to the real H (the test's switch) until both fakes are run
        code, life = show(H)
        fl = Inner(HL, 9, LANP); fakeL = FakeH(lambda d, a: fl.send(d, a), lambda: fl.recv(0.1))
        sm = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sm.bind(('127.0.0.1', FAKEM)); sm.settimeout(0.1)
        w = int(time.time() // 300); na = dht_announce(sm, mp(code[:3], w), FAKEM) + dht_announce(sm, mp(code[:3], w + 1), FAKEM)
        fakeM = FakeH(lambda d, a: sm.sendto(d, a), plain_recv(sm))
        r = enter(N, code)
        t1, dn = wait_p(N, lambda d: d.get('dropped') == '2', 30)
        check('PK5 N ran both fakes (LAN and meeting point) and dropped each at its tagB', r0 == 'OK' and na >= 2 and t1 is not None and fakeL.got.get('A', 0) >= 1 and fakeM.got.get('A', 0) >= 1,
              '(testdrop %s; announced %d; %s s; N %s; fake L %s; fake M %s)' % (r0, na, t1, {k: dn.get(k) for k in ('state', 'dropped', 'runs', 'found')}, fakeL.got, fakeM.got))
        ctl(N, 'testdrop 0')
        tc, dh = wait_p(H, lambda d: d.get('state') == 'confirm', 20)
        if tc is not None: ctl(H, 'pake approve yes')
        td, dh = wait_p(H, lambda d: d.get('state') in ('done', 'failed'), A.cap); tn, dn = wait_p(N, lambda d: d.get('state') in ('done', 'failed'), 30)
        check('PK5 the real H then pairs', dh.get('state') == 'done' and dn.get('state') == 'done', '(H %s, N %s)' % (dh.get('state'), dn.get('state')))
        fakeL.stop = fakeM.stop = True; time.sleep(0.3)
        name_b = bytes.fromhex(NAME_N.replace('%', '')); leak = [n for n, f in (('L', fakeL), ('M', fakeM)) if bytes.fromhex(N['pub']) in f.bytes or name_b in f.bytes or f.got.get('C', 0)]
        check('PK5 neither fake got a PKC, N\'s key or its name (PK-I4)', not leak, '(leaked to %s)' % leak)
        fl.close(); sm.close(); kill(H['p']); kill(N['p'])
    if 6 in PARTS:
        print('PK6. the owner refuses', flush=True)
        H = node('pk6-H', HL, 2, U(6, 0), C(6, 0)); N = node('pk6-N', HL, 3, U(6, 1), C(6, 1))
        code, life = show(H); enter(N, code); tc, dh = wait_p(H, lambda d: d.get('state') == 'confirm', 10)
        r = ctl(H, 'pake approve no').strip()
        tn, dn = wait_p(N, lambda d: d.get('state') == 'failed', 10); dh = pstat(H)
        check('PK6 PKD 0: failed "not approved" on both, both peers files empty (PK-I5)', tc is not None and r == 'ok' and dh.get('state') == 'failed' and dh.get('why') == 'not_approved' and dn.get('why') == 'not_approved' and peers_lines(H) == [] and peers_lines(N) == [],
              '(H %s %s, N %s %s)' % (dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why')))
        kill(H['p']); kill(N['p'])
    if 7 in PARTS:
        print('PK7. the code\'s life', flush=True)
        H = node('pk7-H', HL, 2, U(7, 0), C(7, 0), env={'MTL_TEST': '1', 'MTL_PAKE_LIFE_S': '6'}); code, life = show(H)
        att = Inner(HL, 8); nh, ha = get_nh(att)
        td, dh = wait_p(H, lambda d: d.get('state') == 'failed', 12)
        att.got = []; att.send(pkq(), ('255.255.255.255', LANP)); att.send(pka(os.urandom(16) + (nh or b'\0' * 16), x25519(os.urandom(32), BASE)), ha or ('127.0.0.1', 9)); late = att.recv(2.5)
        check('PK7 failed "expired" at the code\'s life (6 s here); a PKQ and a PKA after it unanswered', life == 6 and nh is not None and dh.get('why') == 'expired' and td is not None and not late, '(life %s; %s s; answers after: %d)' % (life, td, len(late)))
        att.close(); kill(H['p'])
        N = node('pk7-N', HL, 3, U(7, 1), C(7, 1), env={'MTL_TEST': '1', 'MTL_PAKE_LIFE_S': '6'}); r = enter(N, code)
        tn, dn = wait_p(N, lambda d: d.get('state') == 'failed', 12)
        check('PK7 N alone: failed "not found" at its own life (12.1 (g))', r == 'ok' and dn.get('why') == 'not_found' and tn is not None and tn >= 5.0, '(%s s, %s)' % (tn, dn.get('why')))
        kill(N['p'])
    if 8 in PARTS:
        print('PK8. a second N after a first CONFIRM', flush=True)
        H = node('pk8-H', HL, 2, U(8, 0), C(8, 0)); N1 = node('pk8-N1', HL, 3, U(8, 1), C(8, 1)); N2 = node('pk8-N2', HL, 4, U(8, 2), C(8, 2))
        code, life = show(H); att = Inner(HL, 8); nh, ha = get_nh(att)
        enter(N1, code); tc, dh = wait_p(H, lambda d: d.get('state') == 'confirm', 10); runs0 = dh.get('runs')
        bs = 0
        for _ in range(3):
            sid = os.urandom(16) + (nh or b'\0' * 16); gs, h, u, g = generator(code.encode(), CI, sid); att.send(pka(sid, x25519(os.urandom(32), g)), ha or ('127.0.0.1', 9))
            bs += len([d for d, _ in att.recv(1.5) if d[:6] == b'DNPK1B'])
        r2 = enter(N2, code); time.sleep(5); d2 = pstat(N2); dh = pstat(H); st = ctl(H, 'pake status').strip()
        check('PK8 the right code\'s second runs refused: no PKB, H still at its first CONFIRM; the second node never finds H (PK-I3)', OWN_OK and tc is not None and bs == 0 and dh.get('state') == 'confirm' and dh.get('runs') == runs0 and st.endswith('name=%s system=%s' % (NAME_N, SYS_N)) and r2 == 'ok' and d2.get('state') == 'looking' and d2.get('runs') == '0',
              '(PKBs %d; H %s runs %s->%s; N2 %s)' % (bs, dh.get('state'), runs0, dh.get('runs'), {k: d2.get(k) for k in ('state', 'runs', 'found', 'q_out')}))
        ctl(H, 'pake approve yes'); td, dh = wait_p(H, lambda d: d.get('state') in ('done', 'failed'), A.cap)
        check('PK8 the first N paired, H\'s peers file holds it alone', dh.get('state') == 'done' and peers_lines(H) == [[N1['role'], N1['pub']]], '(H %s, %d line(s))' % (dh.get('state'), len(peers_lines(H))))
        ctl(N2, 'pake cancel'); att.close(); kill(H['p']); kill(N1['p']); kill(N2['p'])
    if 12 in PARTS:
        print('PK12. low-order points and a foreign sid', flush=True)
        H = node('pk12-H', HL, 2, U(12, 0), C(12, 0)); code, life = show(H)
        att = Inner(HL, 8); nh, ha = get_nh(att); ans = []; tl = []
        s1 = os.urandom(16) + (nh or b'\0' * 16); s2 = os.urandom(16) + (nh or b'\0' * 16)
        for sid, Ya in ((s1, U0), (s2, U3), (s1, U0)):
            att.send(pka(sid, Ya), ha or ('127.0.0.1', 9)); ans += [d for d, _ in att.recv(1.5) if d[:6] == b'DNPK1B']; tl.append(pstat(H).get('tries_left'))
        att.send(pka(os.urandom(32), x25519(os.urandom(32), BASE)), ha or ('127.0.0.1', 9)); ans += [d for d, _ in att.recv(1.5) if d[:6] == b'DNPK1B']; dh = pstat(H)
        check('PK12 u0 and u3: no answer, a try counted each; u0\'s repeat nothing more (tries left 4, 3, 3)', nh is not None and not ans and tl == ['4', '3', '3'], '(tries left %s; answers %d)' % (tl, len(ans)))
        check('PK12 a sid not ending in H\'s nH: bad_sid, no answer, no try (12.1 (c))', dh.get('bad_sid') == '1' and dh.get('tries_left') == '3' and dh.get('state') == 'showing', '(%s)' % {k: dh.get(k) for k in ('state', 'tries_left', 'bad_sid', 'wrong')})
        att.close(); ctl(H, 'pake cancel'); kill(H['p'])
    CTX13 = {}
    if PARTS & {13, 14}:
        print('PK13. one home network, no DHT: a keys-only pairing (NAME own-<8 hex>, no TAIL; link-pake-spec 12.7)', flush=True)
        H = node('pk13-H', HL, 2, U(13, 0), C(13, 0)); N = node('pk13-N', HL, 3, U(13, 1), C(13, 1)); KN = own_name()
        code, r = show_keys(H, KN)
        re_ = ctl(N, 'pake enter %s %s %s %s' % (code, NAME_N, SYS_N, KN)).strip() if code else str(r)
        tc, dh = wait_p(H, lambda d: d.get('state') == 'confirm', 10); ra = ctl(H, 'pake approve yes').strip()
        seen, t_done, t_end = watch_ko((('H', H), ('N', N)), KN, A.cap + 20)
        dh, dn = pstat(H), pstat(N)
        check('PK13 a code with no TAIL shown and entered, approved: done on both', code is not None and re_ == 'ok' and tc is not None and ra == 'ok' and dh.get('state') == 'done' and dn.get('state') == 'done',
              '(show %s; enter %s; approve %s; H %s %s, N %s %s)' % ('ok' if code else r, re_, ra, dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why')))
        ph_, pn_ = peers_lines(H), peers_lines(N)
        check('PK13 each peers file holds the other\'s key under its device name (12.1 (e))', ph_ == [[N['role'], N['pub']]] and pn_ == [[H['role'], H['pub']]], '(H %d line(s), N %d)' % (len(ph_), len(pn_)))
        check('PK13 each side\'s SESSION line said keys while it lived (12.7 (5))', seen['H'] == {'keys'} and seen['N'] == {'keys'}, '(H %s, N %s)' % (sorted(seen['H']), sorted(seen['N'])))
        dl = {tg: (round(t_end[tg] - t_done[tg], 1) if tg in t_end and tg in t_done else None) for tg in ('H', 'N')}; wh, wn = ko_whys(H, KN), ko_whys(N, KN)
        check('PK13 each side ended it by itself within 10 s of its done, H never at its PAIRED alone; the SESSION lines gone (12.7 (3), KO-I2)',
              all(v is not None and v <= 10 for v in dl.values()) and len(wh) == 1 and len(wn) == 1 and not wh[0].startswith('60 s') and sess(H, KN) == '' and sess(N, KN) == '', '(after done: %s; H %s, N %s)' % (dl, wh, wn))
        bad_ev = [(tg, o.get('ev')) for tg, nd in (('H', H), ('N', N)) for o in ev_all(nd) if o.get('ev') in ('partner', 'path') and o.get('name') == KN]
        check('PK13 no EV1 partner or path event names it on either node (KO-I4)', not bad_ev, '(%s)' % bad_ev)
        dh, dn = pstat(H), pstat(N)
        check('PK13 pake status: tail=keys ko_ended=1 on both (12.7 (5))', (dh.get('tail'), dh.get('ko_ended'), dn.get('tail'), dn.get('ko_ended')) == ('keys', '1', 'keys', '1'),
              '(H %s %s, N %s %s)' % (dh.get('tail'), dh.get('ko_ended'), dn.get('tail'), dn.get('ko_ended')))
        eh = [o.get('state') for o in events(H)]; en = [o.get('state') for o in events(N)]
        check('PK13 EV1 pake: H showing, confirm, pairing, done; N looking, found, pairing, done', in_order(eh, ['showing', 'confirm', 'pairing', 'done']) and eh[-1:] == ['done'] and in_order(en, ['looking', 'found', 'pairing', 'done']) and en[-1:] == ['done'],
              '(H %s; N %s)' % (eh, en))
        ctl(H, 'status'); ctl(N, 'status')
        CTX13 = dict(H=H, N=N, KN=KN, ph=ph_, pn=pn_)
        if 14 not in PARTS: kill(H['p']); kill(N['p'])
    if 14 in PARTS and CTX13:
        print('PK14. PK13\'s two nodes restarted on their files', flush=True)
        H, N, KN = CTX13['H'], CTX13['N'], CTX13['KN']; kill(H['p']); kill(N['p'])
        H2 = node_again(H, 'pk14-H', U(14, 0), C(14, 0)); N2 = node_again(N, 'pk14-N', U(14, 1), C(14, 1)); time.sleep(3)
        l2 = [sess(H2, KN), sess(N2, KN)]; d2 = [pstat(H2).get('side'), pstat(N2).get('side')]; f2 = [peers_lines(H2), peers_lines(N2)]
        check('PK14 restarted: no session of that NAME on either, no pairing, both peers files as before (12.7 (4), KO-I3)', l2 == ['', ''] and d2 == ['none', 'none'] and f2 == [CTX13['ph'], CTX13['pn']],
              '(sessions %s; pake %s; files %s)' % ([bool(x) for x in l2], d2, [f == g for f, g in zip(f2, [CTX13['ph'], CTX13['pn']])]))
        ctl(H2, 'status'); ctl(N2, 'status'); kill(H2['p']); kill(N2['p'])
    if 15 in PARTS:
        print('PK15. H keys-only, N with PK1\'s map (both listen: never up): H ends 60 s after its pairing (KO-I2), N\'s session stays', flush=True)
        H = node('pk15-H', HL, 2, U(15, 0), C(15, 0)); N = node('pk15-N', HL, 3, U(15, 1), C(15, 1)); KN = own_name()
        code, r = show_keys(H, KN); re_ = enter(N, code) if code else str(r)
        tc, dh = wait_p(H, lambda d: d.get('state') == 'confirm', 10); ra = ctl(H, 'pake approve yes').strip()
        seen, t_done, t_end = watch_ko((('H', H),), KN, 90); tn, dn = wait_p(N, lambda d: d.get('state') in ('done', 'failed'), 10); dh = pstat(H)
        ph_, pn_ = peers_lines(H), peers_lines(N)
        check('PK15 done on both, both keys written', code is not None and re_ == 'ok' and ra == 'ok' and dh.get('state') == 'done' and dn.get('state') == 'done' and ph_ == [[N['role'], N['pub']]] and pn_ == [[H['role'], H['pub']]],
              '(enter %s; approve %s; H %s %s, N %s %s; H %d line(s), N %d)' % (re_, ra, dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why'), len(ph_), len(pn_)))
        dl = round(t_end['H'] - t_done['H'], 1) if 'H' in t_end and 'H' in t_done else None; wh = ko_whys(H, KN)
        check('PK15 H\'s SESSION said keys; it ended "60 s after its pairing", 57 to 66 s after its done (12.7 (3 iii), KO-I2)', seen['H'] == {'keys'} and wh == ['60 s after its pairing'] and dl is not None and 57 <= dl <= 66,
              '(H said %s; %s; %s s after done)' % (sorted(seen['H']), wh, dl))
        ln = sess(N, 'ft'); dn = pstat(N)
        check('PK15 N\'s session with its map stays (listen); N\'s PAKE line tail=forward ko_ended=0', ln != '' and len(ln.split()) > 3 and ln.split()[3] == 'listen' and dn.get('tail') == 'forward' and dn.get('ko_ended') == '0',
              '(N %s; tail=%s ko_ended=%s)' % (ln.split()[3] if len(ln.split()) > 3 else 'no session', dn.get('tail'), dn.get('ko_ended')))
        ctl(H, 'status'); ctl(N, 'status'); kill(H['p']); kill(N['p'])
    if 16 in PARTS:
        print('PK16. a packing or lan alone refused; the control port\'s keys-only seek word', flush=True)
        H = node('pk16-H', HL, 2, U(16, 0), C(16, 0))
        a = ctl(H, 'pake show ft lz4').strip(); b = ctl(H, 'pake show ft lan 5').strip(); c = ctl(H, 'pake enter 428913705 %s %s ft zstd' % (NAME_N, SYS_N)).strip(); d = pstat(H)
        check('PK16 pake show ft lz4, show ft lan 5, enter ... ft zstd: err TAIL, no pairing begun (12.7 (1))', all(x.startswith('err TAIL') for x in (a, b, c)) and d.get('side') == 'none', '(%s | %s | %s | side=%s)' % (a[:40], b[:40], c[:40], d.get('side')))
        s1 = ctl(H, 'seek k1 ra rb keys').strip(); s2 = ctl(H, 'seek k1 ra rb keys home lz4').strip(); s3 = ctl(H, 'seek k1 ra rb keys new').strip()
        w3 = sess(H, 'k1'); dr = ctl(H, 'drop k1').strip(); w4 = sess(H, 'k1')
        check('PK16 the control port: seek ... keys and keys home lz4 refused; keys new taken, its SESSION says keys, drop takes it (12.7 (2))',
              s1.startswith('bad seek arguments') and s2.startswith('bad seek arguments') and s3 == 'OK' and len(w3.split()) > 3 and w3.split()[3] == 'keys' and dr == 'OK' and w4 == '',
              '(%s | %s | %s | %s | drop %s, after %s)' % (s1[:40], s2[:40], s3, w3.split()[3] if len(w3.split()) > 3 else 'no session', dr, bool(w4)))
        kill(H['p'])
    CTX17 = {}
    if PARTS & {17, 23}:
        print('PK17. one home network, no DHT: an own pairing (link-pake-spec 12.8): the owner\'s signature and the history key', flush=True)
        OK1, O1 = owner_keys(1)
        H = onode('pk17-H', 2, U2(17, 0), C2(17, 0), owner=OK1); N = onode('pk17-N', 3, U2(17, 1), C2(17, 1)); KN = own_name()
        k0 = ctl(N, 'pake key').strip(); hist = os.urandom(85)
        pr = own_pair(H, N, KN, hist)
        seen, t_done, t_end = watch_ko((('H', H), ('N', N)), KN, A.cap + 40)
        dh, dn = pstat(H), pstat(N)
        check('PK17 an own code shown and entered, the history given in confirm, approved: done on both', pr['code'] is not None and pr['enter'] == 'ok' and pr['tc'] is not None and pr['hist'] == 'ok' and pr['approve'] == 'ok' and dh.get('state') == 'done' and dn.get('state') == 'done',
              '(show %s; enter %s; history %s; approve %s; H %s %s, N %s %s)' % (pr['show'], pr['enter'], pr['hist'], pr['approve'], dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why')))
        ph_, pn_ = peers_lines(H), peers_lines(N)
        check('PK17 each peers file holds the other\'s link key under a device name (12.1 (e))', [l[1:] for l in ph_] == [[N['pub']]] and [l[1:] for l in pn_] == [[H['pub']]] and all(re.match(r'^d[0-9a-f]{16}$', l[0]) for l in ph_ + pn_), '(H %d line(s), N %d)' % (len(ph_), len(pn_)))
        os_n, ol = ostat(N), owner_lines(N)
        check('PK17 N paired to H\'s owner: dir owner status paired=<its 8 hex>, its .owner two lines; H\'s owner\\devices holds N\'s device key (3b.2, OWS-I4)', os_n.get('paired') == O1[:16] and len(ol) == 2 and N['dev'] in devices(H),
              '(paired=%s; .owner %d line(s); in H\'s devices %s)' % ('the owner' if os_n.get('paired') == O1[:16] else os_n.get('paired'), len(ol), N['dev'] in devices(H)))
        h1 = ctl(N, 'pake history').strip(); h2 = ctl(N, 'pake history').strip()
        check('PK17 N\'s pake history gives the bytes H was given, once; a second read err (12.8 rule 8)', h1 == 'history ' + hist.hex() and h2 == 'err no history here', '(first %s; second %s)' % ('the bytes' if h1 == 'history ' + hist.hex() else h1[:30], h2))
        kn = ctl(N, 'pake key').strip()
        check('PK17 pake key: err before any pairing; H\'s in confirm N\'s link key, N\'s after PKD H\'s (12.8 rule 8)', k0 == 'err no key yet' and pr['key'] == 'key ' + N['pub'] and kn == 'key ' + H['pub'], '(before %s; H %s; N %s)' % (k0, pr['key'] == 'key ' + N['pub'], kn == 'key ' + H['pub']))
        eo_h = [o.get('what') for o in ev_all(H) if o.get('ev') == 'owner']; eo_n = [o.get('what') for o in ev_all(N) if o.get('ev') == 'owner']
        check('PK17 EV1 owner: device_paired on H once, paired on N once, no pair_refused (12.8 rule 9)', eo_h.count('device_paired') == 1 and eo_n.count('paired') == 1 and 'pair_refused' not in eo_n, '(H %s; N %s)' % (eo_h, eo_n))
        eh = [o.get('state') for o in events(H)]; en = [o.get('state') for o in events(N)]
        check('PK17 EV1 pake: H showing, confirm, pairing, done; N looking, found, pairing, done', in_order(eh, ['showing', 'confirm', 'pairing', 'done']) and eh[-1:] == ['done'] and in_order(en, ['looking', 'found', 'pairing', 'done']) and en[-1:] == ['done'],
              '(H %s; N %s)' % (eh, en))
        check('PK17 pake status own=yes ostep=done on both; H took an ask and the FIN (o_in>=2), N sent an ask and a FIN (o_out>=2); o_bad=0 on both',
              (dh.get('own'), dh.get('ostep'), dn.get('own'), dn.get('ostep')) == ('yes', 'done', 'yes', 'done') and int(dh.get('o_in', 0)) >= 2 and int(dn.get('o_out', 0)) >= 2 and dh.get('o_bad') == '0' and dn.get('o_bad') == '0',
              '(H own=%s ostep=%s o_in=%s o_bad=%s; N own=%s ostep=%s o_out=%s o_bad=%s)' % (dh.get('own'), dh.get('ostep'), dh.get('o_in'), dh.get('o_bad'), dn.get('own'), dn.get('ostep'), dn.get('o_out'), dn.get('o_bad')))
        wh, wn = ko_whys(H, KN), ko_whys(N, KN); dl = {tg: (round(t_end[tg] - t_done['N'], 1) if tg in t_end and 'N' in t_done else None) for tg in ('H', 'N')}
        check('PK17 H\'s session ended "its owner\'s step done", N\'s by H\'s goodbye or its 10 s, both within 12 s of N\'s done; each SESSION said keys (12.8 rule 6)',
              wh == ["its owner's step done"] and len(wn) == 1 and wn[0] in ("the partner's sealed goodbye", "10 s after its owner's step") and all(v is not None and v <= 12 for v in dl.values()) and seen['H'] == {'keys'} and seen['N'] == {'keys'},
              '(H %s; N %s; after N\'s done %s; said H %s N %s)' % (wh, wn, dl, sorted(seen['H']), sorted(seen['N'])))
        ctl(H, 'status'); ctl(N, 'status')
        rec = (open(OK1 + '.ownrec').read().split() or [''])[0]
        hits, runs = leaks((H, N), (('the history', hist.hex()), ('the OWNREC', rec), ('field 13', ol[0] if ol else '')))
        check('PK17 no output, status or event line holds the history\'s, the OWNREC\'s or field 13\'s hex; no PAKE or owner line a hex run of 32 bytes or more (OWS-I3, PK-I6)', not hits and not runs and rec != '' and len(ol) == 2,
              '(%s; %s)' % (sorted(set(hits)), runs[:3]))
        CTX17 = dict(H=H, N=N, O1=O1, OK1=OK1, ph=ph_, pn=pn_)
        if 23 not in PARTS: kill(H['p']); kill(N['p'])
    if 18 in PARTS:
        print('PK18. the mixed forms: (a) H own, N without; (b) N own, H without (12.8\'s failure cases)', flush=True)
        OK1, O1 = owner_keys(1)
        H = onode('pk18a-H', 2, U2(18, 0), C2(18, 0), owner=OK1); N = onode('pk18a-N', 3, U2(18, 1), C2(18, 1)); KN = own_name()
        pr = own_pair(H, N, KN, n_own=False)
        tn, dn = wait_p(N, fin, 40); th, dh = wait_p(H, fin, 40); ta = round(time.time() - pr['t_a'], 1); dn = pstat(N)
        check('PK18 (a) H own, N without: N done with no .owner (its session took no OWN frame: o_bad>=1); H failed "no owner step" within 25 s of its approve',
              pr['approve'] == 'ok' and dn.get('state') == 'done' and owner_lines(N) == [] and int(dn.get('o_bad', 0)) >= 1 and dh.get('state') == 'failed' and dh.get('why') == 'no_owner_step' and th is not None and ta <= 25,
              '(approve %s; N %s own=%s o_bad=%s .owner %d line(s); H %s %s by %s s)' % (pr['approve'], dn.get('state'), dn.get('own'), dn.get('o_bad'), len(owner_lines(N)), dh.get('state'), dh.get('why'), ta))
        ctl(H, 'status'); ctl(N, 'status'); kill(H['p']); kill(N['p'])
        H = onode('pk18b-H', 2, U2(24, 0), C2(24, 0), owner=OK1); N = onode('pk18b-N', 3, U2(24, 1), C2(24, 1)); KN = own_name()
        pr = own_pair(H, N, KN, h_own=False, before_approve=lambda: ctl(H, 'pake history 00').strip())
        tn, dn = wait_p(N, fin, 40); ta = round(time.time() - pr['t_a'], 1); th, dh = wait_p(H, fin, 30)
        check('PK18 (b) N own, H without (H with --owner-key): H done, its pake history in confirm err; N failed "no owner step" within 25 s of the approve, no .owner',
              pr['approve'] == 'ok' and (pr['extra'] or '').startswith('err') and dh.get('state') == 'done' and dn.get('state') == 'failed' and dn.get('why') == 'no_owner_step' and tn is not None and ta <= 25 and owner_lines(N) == [],
              '(approve %s; history %s; H %s %s; N %s %s by %s s; .owner %d line(s))' % (pr['approve'], (pr['extra'] or '')[:20], dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why'), ta, len(owner_lines(N))))
        ctl(H, 'status'); ctl(N, 'status'); kill(H['p']); kill(N['p'])
    if 19 in PARTS:
        print('PK19. N paired to another owner: it fails "another owner" before any OWNASK (OWS-I7)', flush=True)
        OK1, O1 = owner_keys(1); OK2, O2 = owner_keys(2); kN = F('dk-pk19-N')
        if not os.path.exists(kN): card('proof', kN, 0)
        card('owner', 'pair', OK2, dkeys(kN)[0], kN + '.owner'); b0 = open(kN + '.owner', 'rb').read() if os.path.exists(kN + '.owner') else b''
        H = onode('pk19-H', 2, U2(19, 0), C2(19, 0), owner=OK1); N = onode('pk19-N', 3, U2(19, 1), C2(19, 1), key=kN); KN = own_name()
        p0 = ostat(N).get('paired'); pr = own_pair(H, N, KN, os.urandom(85))
        tn, dn = wait_p(N, fin, 40); th, dh = wait_p(H, fin, 40)
        check('PK19 N (paired to a second owner) failed "another owner" having sent no OWNASK (o_out=0); H failed "no owner step"',
              b0 != b'' and p0 == O2[:16] and dn.get('state') == 'failed' and dn.get('why') == 'another_owner' and dn.get('o_out') == '0' and dh.get('state') == 'failed' and dh.get('why') == 'no_owner_step',
              '(N paired to the second owner at its start %s; N %s %s o_out=%s; H %s %s)' % (p0 == O2[:16], dn.get('state'), dn.get('why'), dn.get('o_out'), dh.get('state'), dh.get('why')))
        b1 = open(kN + '.owner', 'rb').read() if os.path.exists(kN + '.owner') else b''
        check('PK19 H\'s owner\\devices without N\'s key; N\'s .owner unchanged byte for byte, still the second owner\'s (OWS-I6, OWS-I7)', N['dev'] not in devices(H) and b1 == b0 and ostat(N).get('paired') == O2[:16],
              '(in H\'s devices %s; .owner the same %s)' % (N['dev'] in devices(H), b1 == b0))
        ctl(H, 'status'); ctl(N, 'status'); kill(H['p']); kill(N['p'])
    if 20 in PARTS:
        print('PK20. the refusals (12.8 rules 1 and 8)', flush=True)
        OK1, O1 = owner_keys(1)
        H = onode('pk20-H', 2, U2(20, 0), C2(20, 0), owner=OK1); N = onode('pk20-N', 3, U2(20, 1), C2(20, 1)); N0 = onode('pk20-N0', 4, U2(20, 2), C2(20, 2), dir_=False)
        a1 = ctl(N, 'pake show ft own').strip(); a2 = ctl(H, 'pake show ft own friend').strip(); a3 = ctl(H, 'pake show ft own allow 5').strip()
        a4 = ctl(N0, 'pake enter 428913705 %s %s ft own' % (NAME_N, SYS_N)).strip(); a5 = ctl(H, 'pake key').strip(); sides = [pstat(x).get('side') for x in (H, N, N0)]
        check('PK20 own without --owner-key, own friend, own with a TAIL, enter own without --dir: err, no pairing begun; pake key before any pairing: err',
              a1 == "err own needs --owner-key (the owner's home device)" and a2.startswith('err own is the last word') and a3.startswith('err own is the last word') and a4 == 'err own needs --dir and --device-key' and a5 == 'err no key yet' and sides == ['none'] * 3,
              '(%s | %s | %s | %s | %s | %s)' % (a1[:40], a2[:30], a3[:30], a4[:40], a5, sides))
        KN = own_name(); code, r = show_keys(H, KN + ' own'); re_ = ctl(N, 'pake enter %s %s %s %s own' % (code, NAME_N, SYS_N, KN)).strip() if code else str(r)
        tc, _ = wait_p(H, lambda d: d.get('state') == 'confirm', 10)
        b = [ctl(H, 'pake history ' + x).strip() for x in ('abc', 'ABCD', '00' * 513)]; bn = ctl(N, 'pake history').strip()
        ra = ctl(H, 'pake approve yes').strip(); ba = ctl(H, 'pake history 00').strip()
        tn, dn = wait_p(N, fin, 40); th, dh = wait_p(H, fin, 30); hn = ctl(N, 'pake history').strip()
        check('PK20 in confirm pake history with odd hex, upper-case hex, 513 bytes: err; on N before done: err; after the approve: err; the pairing then done on both, N reads history none',
              re_ == 'ok' and tc is not None and all(x.startswith('err') for x in b) and bn == 'err no history here' and ra == 'ok' and ba.startswith('err') and dh.get('state') == 'done' and dn.get('state') == 'done' and hn == 'history none',
              '(%s; N before done %s; after the approve %s; H %s %s, N %s %s; %s)' % ([x[:24] for x in b], bn, ba[:24], dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why'), hn))
        for x in (H, N, N0): ctl(x, 'status'); kill(x['p'])
    if 21 in PARTS:
        print('PK21. an own pairing with no history given (12.8 rule 8)', flush=True)
        OK1, O1 = owner_keys(1)
        H = onode('pk21-H', 2, U2(21, 0), C2(21, 0), owner=OK1); N = onode('pk21-N', 3, U2(21, 1), C2(21, 1)); KN = own_name()
        pr = own_pair(H, N, KN); tn, dn = wait_p(N, fin, 60); th, dh = wait_p(H, fin, 30)
        h1 = ctl(N, 'pake history').strip(); h2 = ctl(N, 'pake history').strip()
        check('PK21 no history given: done on both; N\'s pake history says history none, then err; N paired to the owner', dh.get('state') == 'done' and dn.get('state') == 'done' and h1 == 'history none' and h2 == 'err no history here' and ostat(N).get('paired') == O1[:16],
              '(H %s %s, N %s %s; %s; %s)' % (dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why'), h1, h2))
        ctl(H, 'status'); ctl(N, 'status'); kill(H['p']); kill(N['p'])
    if 22 in PARTS:
        print('PK22. the race closed: a keys-only pairing without own; N\'s dir owner pair-ask while its session is up (3b.8)', flush=True)
        OK1, O1 = owner_keys(1)
        H = onode('pk22-H', 2, U2(22, 0), C2(22, 0), owner=OK1); N = onode('pk22-N', 3, U2(22, 1), C2(22, 1)); KN = own_name()
        pr = own_pair(H, N, KN, h_own=False, n_own=False); answers = []; t0 = time.time()
        while time.time() - t0 < 40:
            l = sess(N, KN); a = ctl(N, 'dir owner pair-ask ' + O1).strip(); answers.append((up(l), a))
            if not l and ko_whys(N, KN): break
            time.sleep(0.05)
        time.sleep(2); tn, dn = wait_p(N, fin, 10)
        check('PK22 every pair-ask "bad: no link partner is up", one at least while N\'s keys-only session was up; N done; no .owner; H\'s devices without N (3b.8, OWS-I1)',
              answers != [] and all(a == 'bad: no link partner is up' for _, a in answers) and any(u for u, _ in answers) and dn.get('state') == 'done' and owner_lines(N) == [] and N['dev'] not in devices(H),
              '(%d asks, %d while up; answers %s; N %s)' % (len(answers), sum(1 for u, _ in answers if u), sorted(set(a for _, a in answers)), dn.get('state')))
        ctl(H, 'status'); ctl(N, 'status'); kill(H['p']); kill(N['p'])
    if 23 in PARTS and CTX17:
        print('PK23. PK17\'s two nodes restarted on their files: a second own pairing between them (the knew path)', flush=True)
        H, N = CTX17['H'], CTX17['N']; kill(H['p']); kill(N['p']); time.sleep(0.5)
        H2 = onode('pk23-H', 2, U2(23, 0), C2(23, 0), owner=CTX17['OK1'], key=H['key'], peers=H['peers'], d=H['dir']); N2 = onode('pk23-N', 3, U2(23, 1), C2(23, 1), key=N['key'], peers=N['peers'], d=N['dir'])
        O1 = CTX17['O1']; p0 = ostat(N2).get('paired'); KN = own_name(); hist = os.urandom(85)
        pr = own_pair(H2, N2, KN, hist); tn, dn = wait_p(N2, fin, 60); th, dh = wait_p(H2, fin, 30); h1 = ctl(N2, 'pake history').strip()
        check('PK23 restarted: N\'s .owner read at its start (paired=the owner); a second own pairing done on both, the new history delivered, N still the owner\'s, both peers files as before (12.8 rule 7)',
              p0 == O1[:16] and pr['approve'] == 'ok' and dh.get('state') == 'done' and dn.get('state') == 'done' and h1 == 'history ' + hist.hex() and ostat(N2).get('paired') == O1[:16] and len(owner_lines(N2)) == 2 and peers_lines(H2) == CTX17['ph'] and peers_lines(N2) == CTX17['pn'],
              '(paired at start %s; H %s %s, N %s %s; history %s; peers %s)' % (p0 == O1[:16], dh.get('state'), dh.get('why'), dn.get('state'), dn.get('why'), h1 == 'history ' + hist.hex(), [peers_lines(H2) == CTX17['ph'], peers_lines(N2) == CTX17['pn']]))
        ctl(H2, 'status'); ctl(N2, 'status'); kill(H2['p']); kill(N2['p'])
    if 24 in PARTS:   # round 965 (mt-node v9.8v; link-pake-spec 12.1 (b), E.20 (g)). WRITTEN, NOT RUN; by --parts 24 only
        print('PK24. an address found again gets a new burst of openers', flush=True)
        # A code shown by a home that then stops; a silent socket announced at the code's meeting point stands for a home whose
        # router was not open yet: it answers nothing and counts what N sends it. v9.8u: one burst of 20 s for the address, then
        # nothing more for the code's life. v9.8v: found again 40 s after the burst began, a new burst (again= on the PAKE line).
        H = node('pk24-H', HW, 2, U2(24, 0), C2(24, 0), dht=True); N = node('pk24-N', HL, 5, U2(24, 1), C2(24, 1), dht=True)
        time.sleep(1.0); code, life = show(H); kill(H['p'])
        sm = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sm.bind(('127.0.0.1', FAKEM)); sm.settimeout(0.1)
        w = int(time.time() // 300); na = (dht_announce(sm, mp(code[:3], w), FAKEM) + dht_announce(sm, mp(code[:3], w + 1), FAKEM)) if code else 0
        got = []; stop24 = [False]
        def count24():
            while not stop24[0]:
                try: d, _ = sm.recvfrom(65536)
                except (socket.timeout, OSError): continue
                if d[:5] == b'DNPK1': got.append(time.time())
        threading.Thread(target=count24, daemon=True).start()
        r = enter(N, code) if code else '-'; t_e = time.time()
        t1, _ = wait_p(N, lambda d: int(d.get('found') or 0) >= 1, 30); time.sleep(max(0.0, 35.0 - (time.time() - t_e))); a35 = pstat(N).get('again')
        time.sleep(max(0.0, 68.0 - (time.time() - t_e))); d68 = pstat(N); a68 = d68.get('again')
        first = [x for x in got if x - t_e < 24.0]; gap = [x for x in got if 26.0 <= x - t_e < 38.0]; later = [x for x in got if 40.0 <= x - t_e < 68.0]
        check('PK24 a second burst for the address found again', r == 'ok' and na >= 2 and t1 is not None and len(first) >= 3 and a35 == '0' and a68 is not None and int(a68) >= 1 and len(later) >= 3 and len(later) > 2 * len(gap),
              '(enter %s; announced %d; found after %s s; datagrams at the silent address: %d in the first 24 s, %d from 26 to 38 s, %d from 40 to 68 s; again= %s at 35 s, %s at 68 s; N %s)' % (
                  r, na, t1, len(first), len(gap), len(later), a35, a68, {k: d68.get(k) for k in ('state', 'found', 'p_out', 'q_out')}))
        time.sleep(max(0.0, 290.0 - (time.time() - t_e))); a_end = pstat(N).get('again')
        check('PK24 six bursts an address a code at most', a_end is not None and 1 <= int(a_end) <= 5, '(again= %s near the end of the code\'s 300 s: 5 at most after the first burst)' % a_end)
        stop24[0] = True; time.sleep(0.3); sm.close(); kill(N['p'])
finally:
    for p in procs: kill(p)
n_fail = sum(1 for _, ok in RES if not ok)
print('ALL PASS (%d checks)' % len(RES) if RES and n_fail == 0 else '%d of %d checks FAIL' % (n_fail, len(RES)), flush=True)
sys.exit(0 if RES and n_fail == 0 else 1)
