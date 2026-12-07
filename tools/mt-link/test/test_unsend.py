# Round 541 (28 Nov 2026; the mt-node lane's third helper): `unsend`'s cases DR1-DR11 (docs\link-spec.md 17.1 and its "As built"
# (8)), on loopback: two nodes by a shared secret (--secret-file, a copy each; --stun none, --dht-boot off, --timer-ms 1), the
# sender A mapping 127.0.0.1:MAP to the receiver B's sink port (the test's own sink, which keeps each connection's bytes), A's
# own emulated line `shape 2 0` (2 Mbit/s out, its queue 200 ms). A stream is told apart at the sink by its first 16 bytes.
#   DR1  4 MB of random bytes (zstd's stored blocks) written, `unsend` 0.5 s on, then 64 KB of new bytes: the sink's bytes exactly
#        [0, S) and the new ones (SHA-256), S + n = written, ten runs
#   DR2  the same once each with floats (zstd's split blocks) and text (zstd's plain blocks), and on a session without compression
#   DR3  `written` 1,000 above what was written: `bad short <read>` after 2 s, read = what was written, the stream ended
#   DR4  a session made with `lz4` alone (the ring): `bad ring`, nothing dropped, the stream whole
#   DR5  an unknown stream: `bad no such stream`; 17 specs: 17 `bad syntax`; a malformed one and an empty command: `bad syntax`
#   DR6  `unsend ?`: `unsend 1`; on a token's connection without MTL_TEST: `unsend ?`, `beacon newest` answered, `drop` `?`
#   DR7  (named: no packet capture here) a stream with an `unsend` and one without, written so that the same bytes are kept: the
#        sink's bytes equal, B's two closing lines' "bytes in" equal
#   DR8  two streams of one session, one named: the other's 1 MB whole, its progress at the sink never paused 1 s
#   DR9  (MTL_STREAM_WIN 1 MB) the sink not reading until B holds the whole window: `unsend` with the window closed, then the sink
#        reads: exact, the connection never closed by K4b; and DR1's frame with A's retx above 0 at the command: exact
#   DR10 DR1 ten times with `unsend-stall 5000`: every hash right, each answer 5-6 s after its command (DR1: the 0 half)
#   DR11 64-KB pieces written non-blocking for 0.5 s, the command at a half-accepted piece, ten runs: exact; then a blocking 1 MB
#        write in progress at the command (a stale count): the sink's bytes [0, S) then that write's, the other stream whole
#   python test_unsend.py BIN [--only DR1,...] [--out DIR] [--runs N]
# Ports: UDP 48600-48619, maps 48620-48639, sinks 48640-48659, control 48940-48959. About 8 minutes. Its folder: DIR\unsend-HHMMSS.
# Round 541's hold K (29 Nov): where nothing of the named stream had left the queue at the command (S 0: another stream's bytes
# ahead of it on the line, DR8 and DR11's stale count), the tag went with the dropped bytes and the sink filed the new bytes under
# another tag; each stream's 16-byte tag is now written first and waited for at the sink, its rules unchanged.
import argparse, hashlib, os, re, socket, struct, subprocess, sys, threading, time, random
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); ap.add_argument('--out', default=''); ap.add_argument('--runs', type=int, default=10); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'unsend-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=120).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 7, 'l'): print('NOTE: unsend needs mt-node v9.7l (this is %s): its cases are expected to FAIL as written' % (BIN_V,), flush=True)
UDP0, MAP0, SINK0, CTL0 = 48600, 48620, 48640, 48940
procs = []; RES = []; BY_CTL = {}
def clean_env(extra):
    e = {k: v for k, v in os.environ.items() if not k.startswith('MTL_')}; e.update(extra or {}); return e
def ctl(port, line, tmo=3.0, token=None):
    t_end = time.time() + 10.0
    while True:
        p = BY_CTL.get(port)
        if (p is not None and p.poll() is not None) or time.time() > t_end: return ''
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((('auth %s\n' % token) if token else '').encode() + (line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except OSError: return ''
        finally: s.close()
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def wait(pred, cap, step=0.05):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
class Sink:   # B's local server: each connection's bytes kept, by its 16-byte tag; a tag's reading may be paused
    def __init__(self, port):
        self.by = {}; self.paused = set(); self.lk = threading.Lock(); srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(16)
        threading.Thread(target=self.acc, args=(srv,), daemon=True).start()
    def acc(self, srv):
        while True:
            c, _ = srv.accept(); threading.Thread(target=self.rd, args=(c,), daemon=True).start()
    def rd(self, c):
        e = {'buf': bytearray(), 'closed': False, 'gaps': 0.0, 'last': None}; tag = None
        while True:
            if tag is not None and tag in self.paused: time.sleep(0.01); continue
            try: d = c.recv(65536)
            except OSError: d = b''
            t = time.perf_counter()
            if not d: e['closed'] = True; break
            if e['last'] is not None: e['gaps'] = max(e['gaps'], t - e['last'])
            e['last'] = t; e['buf'] += d
            if tag is None and len(e['buf']) >= 16:
                tag = bytes(e['buf'][:16])
                with self.lk: self.by[tag] = e
        c.close()
    def get(self, tag):
        with self.lk: return self.by.get(tag)
PAIRS = {}
def pair(key, k, flag, env=None):   # A (sender, map) and B (receiver, sink) by --seek on 127.0.0.1; A's line 2 Mbit/s out
    ua, ub = UDP0 + 2 * k, UDP0 + 2 * k + 1; mp, sp = MAP0 + k, SINK0 + k; ca, cb = CTL0 + 2 * k, CTL0 + 2 * k + 1
    sink = Sink(sp); ns = []
    for me, peer, port, ctlp, other, how in (('b', 'a', ub, cb, ua, 'allow %d' % sp), ('a', 'b', ua, ca, ub, 'map 127.0.0.1:%d=%d' % (mp, sp))):
        sf = os.path.join(OUT, 's_%s%s' % (key, me)); open(sf, 'w').write('unsend-lab-secret-0123456789\n')
        a = [BIN, '--udp', str(port), '--ctl', '127.0.0.1:%d' % ctlp, '--stun', 'none', '--secret-file', sf, '--dht-boot', 'off', '--timer-ms', '1', '--seek', 'u %s %s %s lan %d%s' % (me, peer, how, other, (' ' + flag) if flag else '')]
        e = {'MTL_TEST': '1'}; e.update(env or {})
        p = subprocess.Popen(a, stdout=open(os.path.join(OUT, '%s-%s.out' % (key, me)), 'w'), stderr=subprocess.STDOUT, env=clean_env(e), cwd=OUT); procs.append(p); BY_CTL[ctlp] = p; ns.append(p)
    t, _ = wait(lambda: ': up |' in ctl(ca, 'status'), 30, 0.2)
    ctl(ca, 'shape 2 0'); PAIRS[key] = dict(ca=ca, cb=cb, mp=mp, sink=sink, up=t, procs=ns); return PAIRS[key]
def sess(ca):
    l = next((x for x in ctl(ca, 'status').splitlines() if x.startswith('SESSION u ')), ''); return {k: v for k, v in re.findall(r'(\w+)=([^ ]+)', l)}
def payload(kind, n, rnd):
    if kind == 'random': return rnd.randbytes(n)
    if kind == 'floats': return struct.pack('<%df' % (n // 4), *[rnd.gauss(0, 1) for _ in range(n // 4)])
    words = [b'the', b'decoy', b'member', b'answer', b'network', b'block', b'stream', b'beacon']; out = bytearray()
    while len(out) < n: out += rnd.choice(words) + b' '
    return bytes(out[:n])
def tagged(i): return hashlib.sha256(b'unsend-tag-%d-%f' % (i, time.time())).digest()[:16]
SEQ = [0]
def unsend(P, c, written, tmo=3.0): src = c.getsockname()[1]; return ctl(P['ca'], 'unsend 127.0.0.1:%d/%d/%d' % (P['mp'], src, written), tmo=tmo).strip()
def drop_run(P, kind='random', size=4 << 20, t_cmd=0.5, tail=64 << 10, tmo=3.0, before=None):   # one DR1-shaped run: (ok, detail, S, n, answer seconds)
    SEQ[0] += 1; tg = tagged(SEQ[0]); rnd = random.Random(SEQ[0]); data = tg + payload(kind, size, rnd); T = rnd.randbytes(tail)
    c = socket.create_connection(('127.0.0.1', P['mp'])); c.sendall(tg); wait(lambda: P['sink'].get(tg) is not None, 30, 0.02)   # (round 541's hold K: the tag first, at the sink before the rest, so S >= 16 and the sink knows the stream)
    t0 = time.perf_counter(); c.sendall(data[16:]); written = len(data)
    time.sleep(max(0.0, t_cmd - (time.perf_counter() - t0)))
    extra = before(P) if before else None
    ta = time.perf_counter(); ans = unsend(P, c, written, tmo); dt = time.perf_counter() - ta
    m = re.match(r'dropped 127\.0\.0\.1:%d/%d (\d+) (\d+)$' % (P['mp'], c.getsockname()[1]), ans)
    if not m: c.close(); return False, '(answer %r)' % ans, None, None, dt, extra, b''
    S, n = int(m.group(1)), int(m.group(2)); c.sendall(T); want = data[:S] + T
    tw, _ = wait(lambda: (lambda e: e is not None and len(e['buf']) >= len(want))(P['sink'].get(tg)), 60, 0.05); time.sleep(0.3)
    e = P['sink'].get(tg); got = bytes(e['buf']) if e else b''; c.close()
    ok = S + n == written and S < written and hashlib.sha256(got).digest() == hashlib.sha256(want).digest()
    return ok, '(S %d, n %d, written %d; the sink %d of %d bytes%s; answered in %.2f s)' % (S, n, written, len(got), len(want), '' if got == want else ', NOT the bytes kept and the new ones', dt), S, n, dt, extra, got
def dr1():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); ok_n = 0; det = []
    for i in range(A.runs):
        ok, d, S, n, dt, _, _ = drop_run(P); ok_n += ok; det.append(d if not ok else 'S %d' % S)
    check('DR1 4 MB written, unsend at 0.5 s, 64 KB more: the sink\'s bytes exactly [0, S) then the new ones, %d runs' % A.runs, ok_n == A.runs, '(%d of %d; %s)' % (ok_n, A.runs, det))
def dr2():
    P = PAIRS.get('z') or pair('z', 0, 'zstd')
    for kind in ('floats', 'text'):
        ok, d, *_ = drop_run(P, kind=kind); check('DR2 zstd\'s %s blocks: exact' % ('split' if kind == 'floats' else 'plain'), ok, d)
    Q = PAIRS.get('p') or pair('p', 1, ''); ok, d, *_ = drop_run(Q); check('DR2 a session without compression: exact', ok, d)
    st = sess(P['ca']); check('DR2 the zstd session packed split, plain and stored blocks', all(int(x) > 0 for x in st.get('zblocks', '0/0/0').split('/')), '(zblocks %s)' % st.get('zblocks'))
def dr3():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); SEQ[0] += 1; tg = tagged(SEQ[0]); data = tg + os.urandom(1 << 20)
    c = socket.create_connection(('127.0.0.1', P['mp'])); c.sendall(data); time.sleep(0.3)
    ta = time.perf_counter(); ans = unsend(P, c, len(data) + 1000); dt = time.perf_counter() - ta
    tw, _ = wait(lambda: (lambda e: e is not None and e['closed'])(P['sink'].get(tg)), 10, 0.05)
    c.settimeout(5);
    try: c.recv(10); gone = True
    except OSError: gone = False
    check('DR3 written above what was written: bad short <read> after 2 s, the stream ended', ans == 'bad short %d' % len(data) and 1.9 <= dt <= 3.0 and tw is not None, '(%r after %.2f s; the sink closed after %s s; the program\'s end %s)' % (ans, dt, tw, gone))
    c.close()
def dr4():
    L = PAIRS.get('l') or pair('l', 2, 'lz4'); SEQ[0] += 1; tg = tagged(SEQ[0]); data = tg + payload('text', 1 << 20, random.Random(4))
    c = socket.create_connection(('127.0.0.1', L['mp'])); c.sendall(data); time.sleep(0.3); ans = unsend(L, c, len(data))
    tw, _ = wait(lambda: (lambda e: e is not None and len(e['buf']) >= len(data))(L['sink'].get(tg)), 60, 0.05); time.sleep(0.3); e = L['sink'].get(tg)
    check('DR4 a session packed with the LZ4 ring: bad ring, nothing dropped, the stream whole', ans == 'bad ring' and e is not None and bytes(e['buf']) == data, '(%r; the sink %d of %d bytes)' % (ans, len(e['buf']) if e else 0, len(data)))
    c.close()
def dr5():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); a1 = ctl(P['ca'], 'unsend 127.0.0.1:1/2/3').strip()
    a2 = ctl(P['ca'], 'unsend ' + ' '.join('127.0.0.1:%d/%d/5' % (P['mp'], 1000 + i) for i in range(17))).strip().splitlines()
    a3 = ctl(P['ca'], 'unsend 127.0.0.1:x/1/2').strip(); a4 = ctl(P['ca'], 'unsend').strip()
    check('DR5 an unknown stream, 17 specs, a malformed one, an empty command', a1 == 'bad no such stream' and a2 == ['bad syntax'] * 17 and a3 == 'bad syntax' and a4 == 'bad syntax', '(%r, %d lines %r, %r, %r)' % (a1, len(a2), sorted(set(a2)), a3, a4))
def dr6():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); a = ctl(P['ca'], 'unsend ?').strip()
    tok = os.path.join(OUT, 'dr6.token'); open(tok, 'w').write(os.urandom(32).hex() + '\n'); th = open(tok).read().strip()
    sf = os.path.join(OUT, 's_dr6'); open(sf, 'w').write('unsend-lab-secret-0123456789\n'); cp = CTL0 + 19
    p = subprocess.Popen([BIN, '--udp', str(UDP0 + 19), '--ctl', '127.0.0.1:%d' % cp, '--ctl-token', tok, '--stun', 'none', '--secret-file', sf, '--dht-boot', 'off'], stdout=open(os.path.join(OUT, 'dr6.out'), 'w'), stderr=subprocess.STDOUT, env=clean_env({}), cwd=OUT); procs.append(p); BY_CTL[cp] = p
    wait(lambda: ctl(cp, 'status', token=th) != '', 10, 0.2)
    r = [ctl(cp, x, token=th).strip() for x in ('unsend ?', 'beacon newest', 'drop u')]
    check('DR6 unsend ? answers its version; with a token and no MTL_TEST unsend and beacon answered, drop refused', a == 'unsend 1' and r == ['unsend 1', 'beacon none', '?'], '(%r; %r)' % (a, r))
    p.kill()
def closing_in(P, key):   # B's closing lines: "N bytes in"
    log = open(os.path.join(OUT, '%s-b.out' % key), errors='replace').read(); return [int(x) for x in re.findall(r'STREAM u #\d+ port \d+ closed after [0-9.]+ s: (\d+) bytes in', log)]
def dr7():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); n0 = len(closing_in(P, 'z'))
    ok, d, S, n, dt, _, got = drop_run(P, kind='text')
    if S is None: check('DR7 an unsend against none, the same bytes kept', False, d); return
    time.sleep(1.0); SEQ[0] += 1; tg = tagged(SEQ[0]); want = tg + got[16:]   # the same bytes without an unsend: what the first stream kept, written as it is
    c = socket.create_connection(('127.0.0.1', P['mp'])); c.sendall(want)
    wait(lambda: (lambda e: e is not None and len(e['buf']) >= len(want))(P['sink'].get(tg)), 60, 0.05); time.sleep(0.3); c.close(); time.sleep(1.0)
    e = P['sink'].get(tg); ins = closing_in(P, 'z')[n0:]
    check('DR7 an unsend against none: the bytes kept and their count at the receiver the same (DR-I4)', ok and e is not None and bytes(e['buf']) == want and len(ins) >= 2 and ins[-1] == ins[-2], '(with: %s; without: %d bytes; B\'s closing "bytes in" %s)' % (d, len(e['buf']) if e else 0, ins[-2:]))
def dr8():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); SEQ[0] += 1; tg = tagged(SEQ[0]); other = tg + os.urandom(1 << 20)
    c2 = socket.create_connection(('127.0.0.1', P['mp'])); th = threading.Thread(target=c2.sendall, args=(other,), daemon=True); th.start(); time.sleep(0.5)
    ok, d, *_ = drop_run(P)
    tw, _ = wait(lambda: (lambda e: e is not None and len(e['buf']) >= len(other))(P['sink'].get(tg)), 90, 0.1); time.sleep(0.3); e = P['sink'].get(tg); c2.close()
    check('DR8 two streams, one named: the named exact, the other whole and never paused 1 s', ok and e is not None and bytes(e['buf']) == other and e['gaps'] < 1.0, '(%s; the other %d of %d bytes, its longest pause %.2f s)' % (d, len(e['buf']) if e else 0, len(other), e['gaps'] if e else -1))
def dr9():
    W = PAIRS.get('w') or pair('w', 3, 'zstd', env={'MTL_STREAM_WIN': str(1 << 20)}); SEQ[0] += 1; tg = tagged(SEQ[0]); data = tg + os.urandom(3 << 20); T = os.urandom(64 << 10)
    W['sink'].paused.add(tg); c = socket.create_connection(('127.0.0.1', W['mp'])); c.setblocking(False); written = 0; t0 = time.time()
    while time.time() - t0 < 8.0:
        try: k = c.send(data[written:written + 65536]); written += k
        except BlockingIOError: time.sleep(0.01)
        if written >= len(data): break
    wait(lambda: int(sess(W['ca']).get('queued', '1')) == 0 and int(sess(W['ca']).get('inflight', '1')) == 0, 20, 0.2)   # the window held whole at B: nothing more A may send
    c.setblocking(True); ans = unsend(W, c, written); m = re.match(r'dropped \S+ (\d+) (\d+)$', ans)
    S = int(m.group(1)) if m else 0; c.sendall(T); W['sink'].paused.discard(tg); want = data[:S] + T
    wait(lambda: (lambda e: e is not None and len(e['buf']) >= len(want))(W['sink'].get(tg)), 60, 0.05); time.sleep(0.3); e = W['sink'].get(tg)
    check('DR9 unsend with the partner\'s window closed (K4): exact once the sink reads, never closed by K4b', m is not None and e is not None and bytes(e['buf']) == want and not e['closed'], '(%r; written %d; the sink %d of %d)' % (ans, written, len(e['buf']) if e else 0, len(want)))
    c.close()
    P = PAIRS.get('z') or pair('z', 0, 'zstd')
    ok, d, S, n, dt, rx, _ = drop_run(P, t_cmd=1.0, before=lambda Q: int(sess(Q['ca']).get('retx', '0')))
    check('DR9 unsend while lost packets wait for their resend (retx above 0): exact', ok and (rx or 0) > 0, '(%s; A\'s retx %s at the command)' % (d, rx))
def dr10():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); ctl(P['ca'], 'unsend-stall 5000'); ok_n = 0; dts = []
    for i in range(A.runs):
        ok, d, S, n, dt, _, _ = drop_run(P, tmo=10.0); ok_n += ok and 5.0 <= dt <= 6.0; dts.append(round(dt, 2))
    ctl(P['ca'], 'unsend-stall 0')
    check('DR10 unsend-stall 5000: every hash right, each answer 5-6 s after its command, %d runs' % A.runs, ok_n == A.runs, '(%d of %d; answers after %s s)' % (ok_n, A.runs, dts))
def dr11():
    P = PAIRS.get('z') or pair('z', 0, 'zstd'); ok_n = 0; det = []
    for i in range(A.runs):
        SEQ[0] += 1; tg = tagged(SEQ[0]); data = tg + os.urandom(6 << 20); T = os.urandom(64 << 10)
        c = socket.create_connection(('127.0.0.1', P['mp'])); c.setblocking(False); written = 0; half = False; t0 = time.time()
        while time.time() - t0 < 2.0:
            piece = data[written:written + 65536 - (written % 65536)]
            try: k = c.send(piece); written += k; half = 0 < k < len(piece)
            except BlockingIOError: half = written % 65536 != 0; time.sleep(0.001)
            if time.time() - t0 >= 0.5 and half: break
        c.setblocking(True); ans = unsend(P, c, written); m = re.match(r'dropped \S+ (\d+) (\d+)$', ans)
        S = int(m.group(1)) if m else 0; c.sendall(T); want = data[:S] + T
        wait(lambda: (lambda e: e is not None and len(e['buf']) >= len(want))(P['sink'].get(tg)), 60, 0.05); time.sleep(0.3); e = P['sink'].get(tg); c.close()
        ok = m is not None and S + int(m.group(2)) == written and e is not None and bytes(e['buf']) == want; ok_n += ok; det.append('%s%d/%d' % ('' if ok else 'BAD ', S, written))
    check('DR11 pieces of 64 KB non-blocking, the command at a half-accepted piece: exact, %d runs' % A.runs, ok_n == A.runs, '(%d of %d; S/written %s)' % (ok_n, A.runs, det))
    # a stale count: a blocking 1 MB write in progress at the command; the session's other stream untouched
    SEQ[0] += 1; to = tagged(SEQ[0]); other = to + os.urandom(256 << 10); c2 = socket.create_connection(('127.0.0.1', P['mp'])); c2.sendall(other)
    SEQ[0] += 1; tg = tagged(SEQ[0]); first = tg + os.urandom(6 << 20); big = os.urandom(1 << 20)
    c = socket.create_connection(('127.0.0.1', P['mp'])); c.sendall(tg); wait(lambda: P['sink'].get(tg) is not None, 30, 0.02)   # (the tag first, as in drop_run)
    c.setblocking(False); P0 = 16; t0 = last = time.time()
    while time.time() - t0 < 10.0 and P0 < len(first):   # until the node reads no more (its window or queue full) for 0.3 s
        try: P0 += c.send(first[P0:P0 + 65536]); last = time.time()
        except BlockingIOError:
            if time.time() - last > 0.3: break
            time.sleep(0.005)
    c.setblocking(True); th = threading.Thread(target=c.sendall, args=(big,), daemon=True); th.start(); time.sleep(0.2)
    ans = unsend(P, c, P0); m = re.match(r'dropped \S+ (\d+) (\d+)$', ans); S = int(m.group(1)) if m else 0
    want = first[:S] + big; th.join(60)
    wait(lambda: (lambda e: e is not None and len(e['buf']) >= len(want))(P['sink'].get(tg)), 90, 0.05); time.sleep(0.3)
    e = P['sink'].get(tg); eo = P['sink'].get(to); c.close(); c2.close()
    check('DR11 a stale count (a 1 MB write in progress): [0, S) then that write\'s bytes, the other stream whole', m is not None and e is not None and bytes(e['buf']) == want and eo is not None and bytes(eo['buf']) == other,
          '(%r; count %d; the sink %d of %d; the other %d of %d)' % (ans, P0, len(e['buf']) if e else 0, len(want), len(eo['buf']) if eo else 0, len(other)))
try:
    for name, fn in (('DR1', dr1), ('DR2', dr2), ('DR3', dr3), ('DR4', dr4), ('DR5', dr5), ('DR6', dr6), ('DR7', dr7), ('DR8', dr8), ('DR9', dr9), ('DR10', dr10), ('DR11', dr11)):
        if ONLY and name not in ONLY: continue
        try: fn()
        except Exception as e: check('%s ran to its end' % name, False, '(%s: %s)' % (type(e).__name__, e))
    for key, P in PAIRS.items():
        st = next((x for x in ctl(P['ca'], 'status').splitlines() if x.startswith('UNSEND ')), '-'); print('NOTE %s pair (%s): %s' % (key, {'z': 'zstd', 'p': 'no compression', 'l': 'lz4 alone', 'w': 'zstd, a 1 MB window'}[key], st.strip()), flush=True)
        if 'mismatch=' in st: check('DR the queue held what the records said (%s pair)' % key, ' mismatch=0' in st, '(%s)' % st.strip())
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
sys.exit(0 if RES and n == len(RES) else 1)
