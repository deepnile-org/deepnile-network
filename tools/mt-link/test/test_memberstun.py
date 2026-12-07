# mt-node v9.6k (round 380; docs\link-path-spec.md 22b; the program's N-R2, decision 207): our public address from the
# members, the public STUN server only a fallback. Real mt-node processes on 127.x, natbox.py homes, and fakes in this
# file: the fallback (a STUN server that counts every request it gets; one that lies), a lying member (it answers the
# relay's key question as a relay does, then lies about the port in its STUN answers). Every member and node here uses
# MTL_TEST_NET4_BITS=32 (each address its own network) but MS6's pair, which keeps the default /16.
#   MS1 the answer: a 44-byte member request gets a 32-byte answer, the source as XOR-MAPPED-ADDRESS, the request's id,
#       nothing else; 32 bytes answered; 20 bytes not (`short`); another type and a stray answer not (`bad`); no answer
#       longer than its request (MS-I4)
#   MS2 the limits: 1,000 requests from one source get at most 8 + 4t answers; 600 from 60 sources at most 200 + 200t; a
#       fresh asker answered 2 s after (MS-I4)
#   MS3 members only: X (a full-cone home) and Y (a symmetric home) with two members on two networks and a counting
#       fallback: X's address the members' word (its natbox's), X easy, Y hard; no request reaches the fallback from
#       either home over 35 s (a slow beat included), `fallback=unused fb_sent=0`, no `fallback` event (MS-I1)
#   MS4 the fallback: Z knows one member, an old node (v9.6j: it answers the key question, drops STUN): mute after 3 s;
#       the fallback's first request 3 s after Z's start or later and within 8 (MS-I2), said once, one `fallback` "used";
#       Z's fb_sent as the fallback counted (MS-I3); then a member given (ctl `relay`): "unused" once, said, and no
#       request to the fallback in the next 30 s (MS-I1)
#   MS4c a lone node (no relay candidate, no hint, no session: nothing that could answer): the fallback at once (its
#       first request within 2 s of the start), said once ("nothing to wait for"), one `fallback` "used" (MS-I2's bound
#       waits only while something could answer; added after round 380's run 4: RO10's lone member reached TRIAL 3 s late)
#   MS5 a lying member and a lying fallback: W (a full-cone home) with two honest members and one that lies about W's
#       port: W's address the honest one, held 30 s, never the lie after the word; W easy; the lying fallback never asked
#   MS6 a fresh door's address from a member, no fallback at all (--stun none): port-restricted + r133 (link-path-spec
#       17's FD1), a v9.6k relay outside: both directions direct, the r133 side through its fresh door (its address said),
#       no "fallback" line; at most 3 runs until one comes by the door (INV-49's bound)
#   MS7 every EV1 line of every node of the run a known event of v9.6k's table (link-spec 12 with `fallback`), none with
#       an address, a port or a path (EV-I1, EV-I2); each node's `fallback` events alternate (EV-I3)
#   MS8 (round 520, link-path-spec 22d, MS-I9; mt-node v9.6x) every member silent: S (a full-cone home) with two members of its
#       own on two networks: the members' word, easy, no request at the fallback over the first 20 s; both members killed: the
#       fallback's first request from S's home within 3 to 36 s of the kill, said once ("short of members for 3 s"), one
#       `fallback` "used"; on a binary before v9.6x written down (a NOTE line, its cap 140 s)
#   python test_memberstun.py BIN [--old ..\out\mt-node-v96j.exe] [--runs N] [--only MS1,MS3] [--out DIR]
#   (--runs repeats MS3, MS4, MS5 and MS8, the timing parts, N times; MS1, MS2, MS6 and MS7 once)
# Ports 32200-32599 (no other test uses them). Keys: throwaway, in the output folder (results\r380\files by default).
import argparse, json, os, re, socket, struct, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'out', 'mt-node-v96j.exe'))
ap.add_argument('--runs', type=int, default=1); ap.add_argument('--only', default=''); ap.add_argument('--out', default=''); ap.add_argument('--delay', type=float, default=20.0)
A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
ROOT = os.path.normpath(os.path.join(HERE, '..', '..', '..'))
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 6, 'k'): print('SKIP: the members\' STUN needs mt-node v9.6k (this is %s)' % (BIN_V,)); sys.exit(0)
OUT = os.path.abspath(A.out or os.path.join(ROOT, 'results', 'r380', 'files', 'memberstun-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)   # (absolute: the nodes run inside it)
DHTP, FBP, FBLP = 32201, 32210, 32211
M1 = ('127.0.0.31', 32221, 32321); M2 = ('127.0.0.32', 32222, 32322); FL = ('127.0.0.33', 32223); MO = ('127.0.0.35', 32225, 32325)
MA8 = ('127.0.0.36', 32226, 32326); MB8 = ('127.0.0.37', 32227, 32327)   # (round 520) MS8's own members, killed by the case
NB0 = 32400   # natbox's inside port: NB0 + home - 200
TYPES = {
    'full-cone':       dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'symmetric':       dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'r133':            dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=0),
}
MAGIC = 0x2112A442
procs = []; RES = []; NODES = {}   # NODES: tag -> output file (MS7 reads them all)
def F(n): return os.path.join(OUT, n)
def env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MT_BLOCK_'): e.pop(k)
    e.update(extra or {}); return e
def start(args, out, e=None):
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e or env(), cwd=OUT); procs.append(p); return p
def kill(*ps):
    for p in ps:
        try: p.kill()
        except Exception: pass
def check(name, ok, detail): RES.append((name, bool(ok))); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0   # (round 432, open item G.27 (w)) a dead node's call ends after 10 s of refused connects, not 40 tries (about 82 s)
    for _ in range(40):
        if time.time() > t_end: break
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except OSError: return ''
        finally: s.close()
    return ''
def sline(port, head): return next((l for l in ctl(port, 'status').splitlines() if l.startswith(head)), '')
def fld(l, k):
    m = re.search(r'\b%s=(\S+)' % k, l); return m.group(1) if m else ''
def num(l, k):
    try: return int(fld(l, k))
    except ValueError: return -1
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def log(path):
    try: return open(path, encoding='utf-8', errors='replace').read()
    except OSError: return ''
def make_key(tag):
    k = F(tag + '.key'); r = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True, timeout=30, cwd=OUT)
    return k, r.stdout.split('public key ')[1].split()[0]
def peers(tag):   # a throwaway partner's key (a node needs one on file)
    _, pub = make_key(tag + '-px'); p = F(tag + '.peers'); open(p, 'w').write('x %s\n' % pub); return p
def evs(path):   # the EV1 lines (raw, parsed or None)
    raw = [l.rstrip('\n')[4:] for l in log(path).splitlines(True) if l.startswith('EV1 ')]; out = []
    for r in raw:
        try: out.append(json.loads(r))
        except ValueError: out.append(None)
    return raw, out
def fb_events(path): return [o.get('state') for o in evs(path)[1] if o and o.get('ev') == 'fallback']

# ---- STUN in the test: requests, answers, the fakes
def stun_req(tid, pad):   # pad: the PADDING attribute's length (0: none)
    attrs = struct.pack('!HH', 0x0026, pad) + b'\0' * pad if pad else b''
    return struct.pack('!HHI', 0x0001, len(attrs), MAGIC) + tid + attrs
def xor_mapped(b):   # (ip, port) of a success's XOR-MAPPED-ADDRESS (family 1), or None; and the attribute types seen
    if len(b) < 20 or struct.unpack('!H', b[:2])[0] != 0x0101: return None, []
    ml = struct.unpack('!H', b[2:4])[0]; o = 20; got = None; types = []
    while o + 4 <= 20 + ml:
        t, l = struct.unpack('!HH', b[o:o + 4]); types.append(t)
        if t == 0x0020 and l == 8 and b[o + 5] == 1:
            port = struct.unpack('!H', b[o + 6:o + 8])[0] ^ (MAGIC >> 16); a = struct.unpack('!I', b[o + 8:o + 12])[0] ^ MAGIC
            got = (socket.inet_ntoa(struct.pack('!I', a)), port)
        o += 4 + ((l + 3) & ~3)
    return got, types
def answer(b, ip, port):   # a 32-byte success naming (ip, port)
    attr = struct.pack('!HHBBHI', 0x0020, 8, 0, 1, port ^ (MAGIC >> 16), struct.unpack('!I', socket.inet_aton(ip))[0] ^ MAGIC)
    return struct.pack('!HHI', 0x0101, len(attr), MAGIC) + b[8:20] + attr
class FakeFallback:   # a public STUN server that answers every Binding request (any size: it is not a member) and counts it
    def __init__(s, ip, port, lie=None):
        s.log = []; s.lock = threading.Lock(); s.lie = lie
        s.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sock.bind((ip, port))
        threading.Thread(target=s.run, daemon=True).start()
    def run(s):
        while True:
            try: b, (ip, p) = s.sock.recvfrom(2048)
            except OSError: return
            if len(b) < 20 or struct.unpack('!H', b[:2])[0] != 0x0001 or struct.unpack('!I', b[4:8])[0] != MAGIC: continue
            with s.lock: s.log.append((time.time(), ip, p, len(b)))
            li, lp = s.lie if s.lie else (ip, p)
            try: s.sock.sendto(answer(b, li, lp), (ip, p))
            except OSError: pass
    def from_ip(s, ip, since=0.0):
        with s.lock: return [x for x in s.log if x[1] == ip and x[0] >= since]
class LyingMember:   # answers the relay's key question (MTR3K, padded or short) as a relay, and every member request with a false port
    def __init__(s, ip, port):
        s.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sock.bind((ip, port)); s.pk = os.urandom(32); s.n_lies = 0
        threading.Thread(target=s.run, daemon=True).start()
    def run(s):
        while True:
            try: b, (ip, p) = s.sock.recvfrom(4096)
            except OSError: return
            try:
                if b[:5] == b'MTR3K' and len(b) == 38: s.sock.sendto(b'MTR3k' + s.pk + b'\0', (ip, p))
                elif b[:5] == b'MTR3K' and len(b) == 5: s.sock.sendto(b'MTR3k' + s.pk, (ip, p))
                elif len(b) >= 32 and struct.unpack('!H', b[:2])[0] == 0x0001 and struct.unpack('!I', b[4:8])[0] == MAGIC:
                    s.sock.sendto(answer(b, ip, (p + 1) % 65536), (ip, p)); s.n_lies += 1
            except OSError: pass

def natbox(home, kind):
    args = [sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(home), '--inside', str(NB0 + home - 200), '--life', '120', '--log', F('natbox-%d.log' % home)]
    if kind in ('port-restricted', 'r133'): args += ['--delay', str(A.delay)]
    for k, v in TYPES[kind].items(): args += ['--' + k, str(v)]
    return start(args, F('natbox-%d.out' % home))
def member(tag, m, binp=None):   # an open member: keys, its offer (the default), no partner sought, no fallback
    k, _ = make_key(tag); out = F(tag + '.out'); NODES[tag] = out
    return start([binp or BIN, '--udp', str(m[1]), '--ctl', '127.0.0.1:%d' % m[2], '--bind', m[0], '--keys', k, '--peers', peers(tag), '--stun', 'none', '--dht-boot', 'off'],
                 out, env({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_TEST_NET4_BITS': '32'}))
def node(tag, udp, ctlp, home, relays, stun, stun2=None, extra=(), e=None, bindip=None):   # a node with its offer (so it starts with no partner), no DHT
    k, _ = make_key(tag); out = F(tag + '.out'); NODES[tag] = out
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctlp, '--bind', bindip or '127.%d.0.2' % home, '--keys', k, '--peers', peers(tag), '--stun', stun, '--dht-boot', 'off']
    if stun2: args += ['--stun2', stun2]
    for r in relays: args += ['--relay', '%s:%d' % (r[0], r[1])]
    ee = {'MTL_TEST_NET4_BITS': '32'}
    if home: ee['MTL_NATBOX'] = '127.0.0.1:%d' % (NB0 + home - 200)
    else: ee.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
    ee.update(e or {})
    return start(args + list(extra), out, env(ee)), out
def mapped_lines(out): return [l for l in log(out).splitlines() if ' MAPPED ' in l or l.startswith('MAPPED ')]
def first_port(c): return num(sline(c, 'PORTS '), 'first')
want = lambda c: not ONLY or c in ONLY

fbA = FakeFallback('127.0.0.1', FBP); fbB = FakeFallback('127.0.0.2', FBP); fbL = FakeFallback('127.0.0.3', FBLP, lie=('198.51.100.77', 4444)); liar = LyingMember(*FL)
FB = '127.0.0.1:%d' % FBP; FB2 = '127.0.0.2:%d' % FBP; FBL = '127.0.0.3:%d' % FBLP
pM1 = member('m1', M1); pM2 = member('m2', M2); time.sleep(1.0)
try:
    # ---- MS1: the answer
    if want('MS1'):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.61', 0)); s.settimeout(1.0); me = s.getsockname()
        def ask(b):
            s.sendto(b, (M1[0], M1[1]))
            try: return s.recvfrom(2048)[0]
            except socket.timeout: return None
        st0 = sline(M1[2], 'STUN ')
        t1 = os.urandom(12); a1 = ask(stun_req(t1, 20)); g1, ty1 = xor_mapped(a1 or b'')
        t2 = os.urandom(12); a2 = ask(stun_req(t2, 8))
        a3 = ask(stun_req(os.urandom(12), 0))   # 20 bytes: shorter than its answer
        bad_type = struct.pack('!HHI', 0x0011, 24, MAGIC) + os.urandom(12) + struct.pack('!HH', 0x0026, 20) + b'\0' * 20; a4 = ask(bad_type)   # an indication
        a5 = ask(answer(stun_req(os.urandom(12), 20), '1.2.3.4', 5))   # a stray answer (an id it never sent)
        wrong_cookie = bytearray(stun_req(os.urandom(12), 20)); wrong_cookie[4] ^= 1; a6 = ask(bytes(wrong_cookie))
        st1 = sline(M1[2], 'STUN '); s.close()
        sizes = [(44, len(a1 or b'')), (32, len(a2 or b''))]
        check('MS1', a1 is not None and len(a1) == 32 and a1[8:20] == t1 and g1 == (me[0], me[1]) and ty1 == [0x0020] and b'DeepNile' not in a1 and b'mt-node' not in a1
              and a2 is not None and len(a2) == 32 and a2[8:20] == t2 and a3 is None and a4 is None and a5 is None and a6 is None and all(b <= q for q, b in sizes)
              and num(st1, 'served') - num(st0, 'served') == 2 and num(st1, 'short') - num(st0, 'short') == 1 and num(st1, 'bad') - num(st0, 'bad') >= 2,
              '(44 bytes -> %s bytes naming %s, attributes %s; 32 -> %s; 20 -> %s; an indication -> %s; a stray answer -> %s; another cookie -> %s; M1 served +%d short +%d bad +%d)'
              % (len(a1 or b''), g1, ty1, len(a2 or b''), a3, a4, a5, a6, num(st1, 'served') - num(st0, 'served'), num(st1, 'short') - num(st0, 'short'), num(st1, 'bad') - num(st0, 'bad')))
    # ---- MS2: the limits
    if want('MS2'):
        time.sleep(2.5)   # (M1's buckets full again after MS1)
        got = []; lock = threading.Lock()
        def reader(sk):
            while True:
                try: b = sk.recv(2048)
                except OSError: return
                with lock: got.append((sk.getsockname()[0], len(b)))
        s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s1.bind(('127.0.0.62', 0)); threading.Thread(target=reader, args=(s1,), daemon=True).start()
        st0 = sline(M1[2], 'STUN '); t0 = time.time()
        for i in range(1000): s1.sendto(stun_req(os.urandom(12), 20), (M1[0], M1[1]))
        tf1 = time.time() - t0; time.sleep(1.0); n1 = len(got); st1 = sline(M1[2], 'STUN ')
        cap1 = 8 + 4 * (tf1 + 1.0) + 1
        time.sleep(2.5); got.clear()
        many = []
        for i in range(60):
            k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); k.bind(('127.0.0.%d' % (100 + i), 0)); many.append(k); threading.Thread(target=reader, args=(k,), daemon=True).start()
        t0 = time.time()
        for r in range(10):
            for k in many: k.sendto(stun_req(os.urandom(12), 20), (M1[0], M1[1]))
        tf2 = time.time() - t0; time.sleep(1.0); n2 = len(got); per = {}
        for ip, _ in got: per[ip] = per.get(ip, 0) + 1
        cap2 = 200 + 200 * (tf2 + 1.0) + 1
        time.sleep(2.0); s3 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s3.bind(('127.0.0.63', 0)); s3.settimeout(1.0); s3.sendto(stun_req(os.urandom(12), 20), (M1[0], M1[1]))
        try: a3 = s3.recvfrom(2048)[0]
        except socket.timeout: a3 = None
        st2 = sline(M1[2], 'STUN ')
        for k in [s1, s3] + many: k.close()
        check('MS2', n1 <= cap1 and n1 >= 8 and num(st1, 'limited') - num(st0, 'limited') >= 1000 - n1 - 2 and n2 <= cap2 and n2 >= 150 and max(per.values() or [0]) <= 8 and a3 is not None and len(a3) == 32 and num(st2, 'limited') > num(st1, 'limited'),
              '(one source: %d answers to 1,000 sent in %.2f s, at most %.0f allowed; limited +%d; 60 sources: %d answers to 600 sent in %.2f s, at most %.0f, the most to one source %d; a fresh asker after: %s bytes)'
              % (n1, tf1, cap1, num(st1, 'limited') - num(st0, 'limited'), n2, tf2, cap2, max(per.values() or [0]), len(a3) if a3 else None))
    # ---- MS3, MS4, MS5: the timing parts, --runs times
    for run in range(1, A.runs + 1):
        sfx = '' if A.runs == 1 else ' run %d' % run
        if want('MS3'):
            nX, nY = natbox(211, 'full-cone'), natbox(212, 'symmetric'); time.sleep(0.6); t_start = time.time()
            pX, oX = node('x%d' % run, 32231, 32331, 211, [M1, M2], FB, FB2); pY, oY = node('y%d' % run, 32232, 32332, 212, [M1, M2], FB, FB2)
            tw, ml = wait(lambda: [l for l in mapped_lines(oX) if "members' word" in l], 15)
            tk, _ = wait(lambda: 'keeps one outside address (easy)' in log(oX) and 'maps per destination (hard)' in log(oY), 15)
            time.sleep(max(0.0, t_start + 35 - time.time()))   # (a slow beat of 25 s included)
            sx, sy = sline(32331, 'STUN '), sline(32332, 'STUN '); fp = first_port(32331)
            last = mapped_lines(oX)[-1] if mapped_lines(oX) else ''; m = re.search(r'MAPPED (\S+)', last); got = m.group(1) if m else ''
            fbx, fby = fbA.from_ip('127.0.0.211', t_start) + fbB.from_ip('127.0.0.211', t_start), fbA.from_ip('127.0.0.212', t_start) + fbB.from_ip('127.0.0.212', t_start)
            ok = (tw is not None and got == '127.0.0.211:%d' % fp and tk is not None and fld(sx, 'kind') == 'easy' and fld(sy, 'kind') == 'hard' and not fbx and not fby
                  and fld(sx, 'fallback') == 'unused' and fld(sy, 'fallback') == 'unused' and num(sx, 'fb_sent') == 0 and num(sy, 'fb_sent') == 0 and not fb_events(oX) and not fb_events(oY))
            check('MS3' + sfx, ok, '(X: the word after %s s, MAPPED %s (its natbox 127.0.0.211:%d), %s; Y: %s; the kinds after %s s; requests at the fallback from the homes: %d, %d; events %s %s)'
                  % (tw, got, fp, ' '.join(x for x in sx.split() if x.startswith(('panel=', 'answered=', 'voices=', 'dests=', 'kind=', 'fallback=', 'fb_sent=')))[:160],
                     ' '.join(x for x in sy.split() if x.startswith(('voices=', 'dests=', 'kind=', 'fallback=', 'fb_sent='))), tk, len(fbx), len(fby), fb_events(oX), fb_events(oY)))
            open(F('status-x%d.txt' % run), 'w').write(ctl(32331, 'status')); open(F('status-y%d.txt' % run), 'w').write(ctl(32332, 'status'))
            kill(pX, pY, nX, nY); time.sleep(1.0)
        if want('MS4'):
            pO = member('mo%d' % run, MO, binp=OLD); time.sleep(1.0)
            t_start = time.time(); pZ, oZ = node('z%d' % run, 32233, 32333, 0, [MO], FB, FB2, bindip='127.0.0.41')
            t1, _ = wait(lambda: fbA.from_ip('127.0.0.41', t_start), 12, 0.05)
            first = fbA.from_ip('127.0.0.41', t_start); t_first = (first[0][0] - t_start) if first else None
            time.sleep(2.0); c0 = len(fbA.from_ip('127.0.0.41', t_start)) + len(fbB.from_ip('127.0.0.41', t_start)); sz = sline(32333, 'STUN '); c1 = len(fbA.from_ip('127.0.0.41', t_start)) + len(fbB.from_ip('127.0.0.41', t_start))
            lz = log(oZ); said = lz.count('asking the fallback'); used = fb_events(oZ); mute = '%s:%d answers no Binding request in 3 s' % (MO[0], MO[1]) in lz
            ok4a = t_first is not None and 3.0 <= t_first <= 8.0 and mute and said == 1 and used == ['used'] and c0 - 1 <= num(sz, 'fb_sent') <= c1 + 1 and fld(sz, 'fallback') == 'used'
            check('MS4a' + sfx, ok4a, '(the fallback\'s first request %.2f s after Z\'s start; the old member mute: %s; said %d; events %s; fb_sent %d against %d-%d counted at the fallback; %s)'
                  % (t_first if t_first is not None else -1, mute, said, used, num(sz, 'fb_sent'), c0, c1, fld(sz, 'fallback')))
            ctl(32333, 'relay %s:%d' % (M1[0], M1[1])); tu, _ = wait(lambda: fb_events(oZ) == ['used', 'unused'], 45)   # (15 s, and the 30 s a door's last request to the fallback holds "used": 22b's event)
            time.sleep(2.0); t_un = time.time(); time.sleep(30.0); after = fbA.from_ip('127.0.0.41', t_un) + fbB.from_ip('127.0.0.41', t_un); sz2 = sline(32333, 'STUN ')
            ok4b = tu is not None and 'the fallback is no longer asked' in log(oZ) and not after and fld(sz2, 'fallback') == 'unused' and num(sz2, 'answered') >= 1
            check('MS4b' + sfx, ok4b, '(a member given: "unused" after %s s; requests at the fallback in the 30 s after: %d; %s)' % (tu, len(after), ' '.join(x for x in sz2.split() if x.startswith(('panel=', 'answered=', 'mute=', 'voices=', 'kind=', 'fallback=', 'fb_sent=')))))
            open(F('status-z%d.txt' % run), 'w').write(ctl(32333, 'status'))
            kill(pZ, pO); time.sleep(1.0)
            # MS4c (after run 4's RO10, 26 Nov): a lone node, nothing that could answer (no relay candidate, no hint, no
            # session): nothing to wait for, the fallback at once (MS-I2's bound only while something could answer)
            t_start = time.time(); pZ0, oZ0 = node('l%d' % run, 32234, 32334, 0, [], FB, FB2, bindip='127.0.0.42')
            wait(lambda: fbA.from_ip('127.0.0.42', t_start), 8, 0.05)
            f0 = fbA.from_ip('127.0.0.42', t_start); t0f = (f0[0][0] - t_start) if f0 else None; time.sleep(1.5)
            l0 = log(oZ0); s0 = sline(32334, 'STUN ')
            check('MS4c' + sfx, t0f is not None and t0f < 2.0 and l0.count('nothing to wait for') == 1 and fb_events(oZ0) == ['used'] and fld(s0, 'fallback') == 'used' and 'MAPPED 127.0.0.42:32234' in l0,
                  '(the fallback\'s first request %.2f s after the lone node\'s start; said %d; events %s; %s)' % (t0f if t0f is not None else -1, l0.count('nothing to wait for'), fb_events(oZ0), fld(s0, 'fallback')))
            kill(pZ0); time.sleep(0.5)
        if want('MS5'):
            nW = natbox(215, 'full-cone'); time.sleep(0.6); t_start = time.time()
            pW, oW = node('w%d' % run, 32235, 32335, 215, [M1, M2, FL], FBL)
            tw, _ = wait(lambda: [l for l in mapped_lines(oW) if "members' word" in l], 15)
            time.sleep(max(0.0, t_start + 35 - time.time())); sw = sline(32335, 'STUN '); fp = first_port(32335)
            ml = mapped_lines(oW); honest = '127.0.0.215:%d' % fp; lie_port = '127.0.0.215:%d' % (fp + 1)
            i_word = next((i for i, l in enumerate(ml) if "members' word" in l), None)
            after = ml[i_word:] if i_word is not None else []
            last = re.search(r'MAPPED (\S+)', ml[-1]).group(1) if ml else ''
            ok = (tw is not None and last == honest and all(lie_port not in l and '198.51.100.77' not in l for l in after) and fld(sw, 'kind') == 'easy' and not fbL.from_ip('127.0.0.215', t_start)
                  and num(sw, 'fb_sent') == 0 and liar.n_lies > 0 and num(sw, 'panel') == 3)
            check('MS5' + sfx, ok, '(the word after %s s; the last MAPPED %s (honest %s); after the word: %s; the lying member answered %d times; the lying fallback asked %d times; %s)'
                  % (tw, last, honest, [re.search(r'MAPPED (\S+.*)', l).group(1)[:60] for l in after][:3], liar.n_lies, len(fbL.from_ip('127.0.0.215', t_start)),
                     ' '.join(x for x in sw.split() if x.startswith(('panel=', 'voices=', 'kind=', 'fallback=', 'fb_sent=')))))
            open(F('status-w%d.txt' % run), 'w').write(ctl(32335, 'status'))
            kill(pW, nW); time.sleep(1.0)
        if want('MS8'):   # (round 520, 22d, MS-I9) every member silent: the fallback within 30 + 3 s of the last answer, not 120 + 3
            nS = natbox(216, 'full-cone'); pA8 = member('ma%d' % run, MA8); pB8 = member('mb%d' % run, MB8); time.sleep(1.0); t_start = time.time()
            pS, oS = node('s%d' % run, 32236, 32336, 216, [MA8, MB8], FB, FB2)
            tw8, _ = wait(lambda: [l for l in mapped_lines(oS) if "members' word" in l], 15)
            time.sleep(max(0.0, t_start + 20 - time.time())); s80 = sline(32336, 'STUN ')
            pre8 = fbA.from_ip('127.0.0.216', t_start) + fbB.from_ip('127.0.0.216', t_start)
            kill(pA8, pB8); t_kill = time.time(); new8 = BIN_V >= (9, 6, 'x'); cap8 = 40 if new8 else 140
            wait(lambda: fbA.from_ip('127.0.0.216', t_kill) or fbB.from_ip('127.0.0.216', t_kill), cap8, 0.05)
            f8 = sorted(fbA.from_ip('127.0.0.216', t_kill) + fbB.from_ip('127.0.0.216', t_kill)); d8 = (f8[0][0] - t_kill) if f8 else None
            time.sleep(1.5); l8 = log(oS); s81 = sline(32336, 'STUN ')
            ok8 = (tw8 is not None and fld(s80, 'kind') == 'easy' and fld(s80, 'fallback') == 'unused' and not pre8 and d8 is not None and 3.0 <= d8 <= 36.0
                   and l8.count('short of members for 3 s') == 1 and fb_events(oS) == ['used'] and fld(s81, 'fallback') == 'used')
            det8 = ('(the word after %s s; before the kill %s; requests at the fallback before it %d; its first request %s s after the kill (cap %d s); said %d; events %s; after: %s)'
                    % (tw8, ' '.join(x for x in s80.split() if x.startswith(('voices=', 'dests=', 'kind=', 'fallback=', 'fb_sent='))), len(pre8), '%.2f' % d8 if d8 is not None else None, cap8,
                       l8.count('short of members for 3 s'), fb_events(oS), ' '.join(x for x in s81.split() if x.startswith(('voices=', 'dests=', 'fallback=', 'fb_sent=')))))
            if new8: check('MS8' + sfx, ok8, det8)
            else: print('NOTE MS8%s written down on a binary before v9.6x: %s' % (sfx, det8), flush=True)
            open(F('status-s%d.txt' % run), 'w').write(ctl(32336, 'status'))
            kill(pS, nS); time.sleep(1.0)
    # ---- MS6: a fresh door's address from a member, no fallback at all
    if want('MS6'):
        def echo_srv(port):
            srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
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
        echo_srv(32270)
        pD = start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], F('dht.out')); time.sleep(0.6)
        kr, _ = make_key('r6'); NODES['r6'] = F('r6.out')
        pR = start([BIN, '--udp', '32250', '--ctl', '127.0.0.1:32350', '--keys', kr, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], F('r6.out'), env({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'}))
        time.sleep(0.7); res = None
        for k in range(3):
            ka, pa = make_key('a6-%d' % k); kb, pb = make_key('b6-%d' % k)
            open(F('a6-%d.peers' % k), 'w').write('mac %s\n' % pb); open(F('b6-%d.peers' % k), 'w').write('pc %s\n' % pa)
            nA, nB = natbox(221, 'port-restricted'), natbox(222, 'r133'); time.sleep(0.6)
            common = ['--stun', 'none', '--dht-boot', '127.0.0.1:%d' % DHTP, '--relay', '127.0.0.1:32250']
            oB = F('b6-%d.out' % k); oA = F('a6-%d.out' % k); NODES['b6-%d' % k] = oB; NODES['a6-%d' % k] = oA
            pB = start([BIN, '--udp', '32262', '--ctl', '127.0.0.1:32362', '--bind', '127.222.0.3', '--keys', kb, '--peers', F('b6-%d.peers' % k), '--seek', 'lab mac pc allow 32270'] + common, oB, env({'MTL_NATBOX': '127.0.0.1:%d' % (NB0 + 22)}))
            time.sleep(0.5)
            pA = start([BIN, '--udp', '32261', '--ctl', '127.0.0.1:32361', '--bind', '127.221.0.2', '--keys', ka, '--peers', F('a6-%d.peers' % k), '--seek', 'lab pc mac map 127.0.0.1:32271=32270'] + common, oA, env({'MTL_NATBOX': '127.0.0.1:%d' % (NB0 + 21)}))
            sess = lambda c: next((l for l in ctl(c, 'status').splitlines() if l.startswith('SESSION lab ')), '')
            direct = lambda l: ': up |' in l and 'sealed=yes' in l and fld(l, 'nom').startswith(('first>', 'door2>', 'extra>')) and 'relay' not in fld(l, 'nom')
            tup, _ = wait(lambda: ': up |' in sess(32361), 45)
            ta, la = wait(lambda: (lambda l: l if direct(l) else '')(sess(32361)), 40) if tup is not None else (None, '')
            tb, lb = wait(lambda: (lambda l: l if direct(l) else '')(sess(32362)), 40) if tup is not None else (None, '')
            lgb = log(oB); door = re.search(r'FD lab: the fresh door is (\S+)', lgb); sb = sline(32362, 'STUN '); sa = sline(32361, 'STUN ')
            tries = len(re.findall(r'FD lab: our checks to', lgb))
            res = dict(up=tup, a=ta, b=tb, door=door.group(1) if door else None, tries=tries, fbline='asks the fallback' in lgb + log(oA), fb_b=num(sb, 'fb_sent'), fb_a=num(sa, 'fb_sent'), run=k + 1,
                       works='the fresh door works' in lgb)
            open(F('status-a6-%d.txt' % k), 'w').write(ctl(32361, 'status')); open(F('status-b6-%d.txt' % k), 'w').write(ctl(32362, 'status'))
            kill(pA, pB, nA, nB); time.sleep(1.0)
            if tries > 0: break
            print('note MS6 run %d: direct with no fresh door asked (no signature, D4): runs again' % (k + 1), flush=True)
        check('MS6', res and res['up'] is not None and res['a'] is not None and res['b'] is not None and res['door'] and res['works'] and not res['fbline'] and res['fb_a'] == 0 and res['fb_b'] == 0,
              '(%s)' % res)
        kill(pR, pD)
    # ---- MS7: the events of every node of the run
    if want('MS7'):
        time.sleep(0.5)
        KEYS = {'start': {'ev', 'version', 'schema'}, 'partner': ({'ev', 'name', 'partner', 'state', 'via'}, {'ev', 'name', 'partner', 'state', 'why'}), 'path': {'ev', 'name', 'partner', 'via'},
                'mapped': {'ev', 'known', 'moved'}, 'relay': {'ev', 'state', 'why'}, 'meter': {'ev', 'month', 'state', 'used_mb', 'ceiling_mb'},
                'owner': ({'ev', 'what', 'device'}, {'ev', 'what', 'owner'}, {'ev', 'what', 'why'}, {'ev', 'what', 'device', 'self'}), 'fallback': {'ev', 'state', 'why'}, 'stop': {'ev', 'why'}}
        def known(o):
            if not isinstance(o, dict) or o.get('ev') not in KEYS: return False
            k = KEYS[o['ev']]; return set(o) in (k if isinstance(k, tuple) else (k,))
        bad = []; n = 0; alt = []
        for tag, path in NODES.items():
            raw, objs = evs(path); n += len(raw)
            for r, o in zip(raw, objs):
                if not known(o): bad.append('%s: %s' % (tag, r[:80]))
                for v in (o or {}).values():
                    if isinstance(v, str) and (re.search(r'\d{1,3}(\.\d{1,3}){3}', v) or re.search(r':\d{2,5}', v) or '/' in v or '\\' in v): bad.append('%s: %s' % (tag, r[:80]))
            fe = [o.get('state') for o in objs if o and o.get('ev') == 'fallback']
            if any(fe[i] == fe[i + 1] for i in range(len(fe) - 1)) or (fe and fe[0] != 'used'): alt.append('%s: %s' % (tag, fe))
        check('MS7', n > 0 and not bad and not alt, '(%d EV1 lines of %d nodes; %s; %s)' % (n, len(NODES), '; '.join(bad[:3]) or 'every line a known event, no address', '; '.join(alt[:3]) or 'the fallback events alternate'))
finally:
    for tag, port in (('m1', M1[2]), ('m2', M2[2])): open(F('status-%s.txt' % tag), 'w').write(ctl(port, 'status'))
    kill(*procs)
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
