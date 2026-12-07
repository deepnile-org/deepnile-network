# Round 540 (28 Nov 2026; the mt-node lane's third helper): the beacon keeper's cases BK1-BK10 (docs\link-spec.md 17.2 and its "As
# built" (16)), on loopback, with a test chain mt-node writes (--bcn-test-chain: the test scheme dnile-test-blake2b-48 of
# block-layer-spec 8n.1 since round 701, decision 261; round 540's test-ed25519-sha256 withdrawn; a named shortcut before HS3.7), the tests' relay beacon_relay.py, and the speed switch MTL_TEST_BCN_SPEED=k (every time of the keeper
# divided by k; the relay makes its rounds every 3 / k s). Nodes by a shared secret (--secret-file, a copy each), --stun none,
# --dht-boot off, --timer-ms 1, partners by --seek on 127.0.0.1.
#   BK1  (k 100) one node and its relay: 600 polls alone, then 600 while a local program asks `beacon round` and `beacon newest`
#        every 30 s (scaled): the intervals of its `latest` requests the same (two-sample KS under 0.1), each 15-20 s scaled (3 ms
#        of slack), the program's asks answered from memory
#   BK2  (k 10) X with a dead relay, its partner Y with the relay: Y pushes one round 100 times (13 frames): X's checks only for
#        rounds it newly kept, its duplicates at least 99
#   BK3  (k 10) Y pushes 4 frames of one forged round each to X: X's bad +3, cut +1, the 4th frame dropped (cut_drops), X's other
#        partner Z never given a failed round (its bad 0)
#   BK4  (k 10) X with 50 partners: X's push frames at most 3 a poll, its rounds pushed at most 3 a grid round newly kept (8 more at
#        the edges), every partner told mode 1
#   BK5  (k 10) X and Y with a relay whose chain is 3,000 rounds old: X's window full (237 of 241 or more); X restarted: full again
#        within 40 s, by a pull (pulls >= 1, rounds from partners) and the asks
#   BK6  (k 10) the test wall stepped +3 h, then -1 h (`beacon test-wall`): lag_s moved by the step, stale 0, the newest still
#        growing, nothing kept lost
#   BK7  (k 10) two relays, the first late, stale, garbage and nothing in turn (2 polls each), the second nothing meanwhile, then
#        both good: every failed poll's next request at the other relay, the intervals 15-20 s scaled throughout, a stale counted,
#        then one relay kept and relay_ok growing
#   BK8  (k 10) X's offer metered, then not and the meter FULL (`meter test-full on`): mode 2 (ceiling 1 in the second), told to Y,
#        no push, Y's test pull refused, the polls 60-80 s scaled, never stale; mode 1 again after each
#   BK9  (k 200) four nodes of mode 1, each the others' partner, one relay, a day (432 s): polls a node within 5% of 4,937, rounds
#        pushed within 5% of 8,640 (2,880 grid rounds to 3 partners), push frames at most 8,640 (+5%) and at most the rounds pushed
#        (17.2's cost as round 700 restated it: 8,640 frames was its upper bound), the asks, pulls and bytes reported
#   BK10 a file with k 0, one with k 1,001, the test scheme without MTL_TEST, quicknet's scheme: no keeper, said, mode 0; on a
#        token's connection without MTL_TEST `beacon newest` answered (a program word), `drop` answered `?` (16 (c))
#   python test_beacon.py BIN [--only BK1,...] [--out DIR]
# Ports: relays 48400-48419, nodes' UDP 48420-48599, control 48700-48899, maps 49001-49099. About 18 minutes. Its folder: DIR\beacon-HHMMSS.
# Round 540's hold J (29 Nov): every pair's two seeks said `allow`, so both sides exposed and no session came up (BK2-BK5, BK8,
# BK9 failed on the frame); one side of each pair now maps (sk), its rules unchanged.
import argparse, ctypes, hashlib, json, os, re, shutil, socket, subprocess, sys, threading, time, urllib.request
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); ap.add_argument('--out', default=''); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'beacon-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=120).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 7, 'k'): print('NOTE: the beacon keeper needs mt-node v9.7k (this is %s): every case is expected to FAIL as written' % (BIN_V,), flush=True)
RELAY0, UDP0, CTL0 = 48400, 48420, 48700
SCHEME = 'dnile-test-blake2b-48'   # (round 701: block-layer-spec 8n.1, decision 261; SEED is its test key K, the lab's files write the DST '-')
SEED = '11' * 32; DST = '-'; HASH = hashlib.sha256(b'deepnile test chain (round 540)').hexdigest()
QN_HASH = '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971'
QN_KEY = '83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a'
procs = []; RES = []; BY_CTL = {}
def clean_env(extra):
    e = {k: v for k, v in os.environ.items() if not k.startswith('MTL_')}; e.update(extra or {}); return e
def start(args, out, env=None):
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=clean_env(env), cwd=OUT); procs.append(p)
    if '--ctl' in args: BY_CTL[int(args[args.index('--ctl') + 1].rsplit(':', 1)[1])] = p
    return p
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
def bline(port):
    l = next((x for x in ctl(port, 'status').splitlines() if x.startswith('BEACON ')), '')
    return {k: v for k, v in re.findall(r'(\w+)=([^ ]+)', l)} if l else {}
def num(d, k, dflt=-1):
    try: return int(float(d[k]))
    except (KeyError, ValueError): return dflt
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def wait(pred, cap, step=0.1):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
def free_mb():
    class M(ctypes.Structure): _fields_ = [('l', ctypes.c_ulong), ('load', ctypes.c_ulong), ('tot', ctypes.c_ulonglong), ('avail', ctypes.c_ulonglong), ('a', ctypes.c_ulonglong), ('b', ctypes.c_ulonglong), ('c', ctypes.c_ulonglong), ('d', ctypes.c_ulonglong), ('e', ctypes.c_ulonglong)]
    m = M(); m.l = ctypes.sizeof(M)
    try: ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)); return m.avail // (1 << 20)
    except Exception: return 1 << 20
CHAIN = os.path.join(OUT, 'chain.txt'); KEY = ''
def make_chain():
    global KEY
    r = subprocess.run([BIN, '--bcn-test-chain', SEED, '1', '40000', CHAIN], capture_output=True, text=True, env=clean_env({'MTL_TEST': '1'}), timeout=300)   # (round 701: 8n.1's KEY_HEX FROM COUNT FILE)
    m = re.search(r'key ([0-9a-f]{192})', r.stdout or ''); KEY = m.group(1) if m and os.path.exists(CHAIN) else ''
    if KEY:   # (round 701, TC-I1 in Python: the tool's file is 8n.1's, its first rounds keyed BLAKE2b-48 as hashlib computes them)
        raw = open(CHAIN, 'rb').read(); ls = raw.decode('ascii', 'replace').split('\n'); K = bytes.fromhex(SEED)
        want = ['key ' + SEED + '0' * 128] + ['round %d %s' % (n, hashlib.blake2b(b'DNILE-TESTBCN1' + hashlib.sha256(n.to_bytes(8, 'big')).digest(), digest_size=48, key=K).hexdigest()) for n in (1, 2, 3)]
        check('BK0 the test chain is 8n.1\'s: its key line, then 40,000 round lines (LF) whose sig equals keyed BLAKE2b-48 computed here (TC-I1)', ls[:4] == want and len(ls) == 40002 and ls[-1] == '' and b'\r' not in raw and KEY == SEED + '0' * 128,
              '(%s; %r)' % (len(ls), ls[1][:48]))
    return bool(KEY)
def relay(i, r0, k, late=1.0):
    port = RELAY0 + i; log = os.path.join(OUT, 'relay-%d.jsonl' % i)
    start([sys.executable, os.path.join(HERE, 'beacon_relay.py'), '--port', str(port), '--chain', CHAIN, '--hash', HASH, '--period', str(3.0 / k), '--r0', str(r0), '--log', log, '--late', str(late)], os.path.join(OUT, 'relay-%d.out' % i))
    wait(lambda: rget(port, '/_ctl/round') is not None, 20)
    return port, log
def rget(port, path):
    try: return json.loads(urllib.request.urlopen('http://127.0.0.1:%d%s' % (port, path), timeout=3).read())
    except Exception: return None
def rlog(log):
    try: return [json.loads(l) for l in open(log, encoding='utf-8') if l.strip()]
    except OSError: return []
def polls_of(log, t_from=0.0):   # the `latest` requests: one a poll (a request within 0.1 s of the one before at the same relay is that poll's second try)
    v = []
    for e in rlog(log):
        if e['path'].endswith('/latest') and e['t'] >= t_from and not (v and e['t'] - v[-1] < 0.1): v.append(e['t'])
    return v
def bfile(name, relays, k=30, grid=10, period=3, scheme=SCHEME, key=None, hsh=None, genesis=None):   # (round 701: 8n.1's scheme)
    p = os.path.join(OUT, name + '.json')
    json.dump({'v': 2, 'chains': [{'name': 'test', 'hash': hsh or HASH, 'key': key or KEY, 'period': period, 'genesis': genesis if genesis is not None else int(time.time()), 'scheme': scheme, 'dst': DST, 'from_t': 0, 'until_t': 0}],
               'relays': relays, 'k': k, 'grid': grid, 'v_wide': 100, 'stall_s': 600, 'window_s': 7200}, open(p, 'w'))
    return p
DEAD = 'http://127.0.0.1:1'
def node(name, idx, seeks, beacon, k, env=None, args=()):
    sf = os.path.join(OUT, 's_' + name); open(sf, 'w').write('beacon-lab-secret-0123456789\n')
    a = [BIN, '--udp', str(UDP0 + idx), '--ctl', '127.0.0.1:%d' % (CTL0 + idx), '--stun', 'none', '--secret-file', sf, '--dht-boot', 'off', '--timer-ms', '1']
    for s in seeks: a += ['--seek', s]
    if beacon: a += ['--beacon', beacon]
    e = {'MTL_TEST': '1', 'MTL_TEST_BCN_SPEED': str(k)}; e.update(env or {})
    p = start(a + list(args), os.path.join(OUT, name + '.out'), e)
    wait(lambda: ctl(CTL0 + idx, 'status') != '', 15)
    return p, CTL0 + idx
MAPP = [49000]   # (round 540's hold J: a pair needs one side that maps and one that allows, else both expose and no session comes up)
def sk(name, me, peer, peer_idx):   # the side whose role sorts first maps a local port of its own (nothing listens there), the other allows it
    if me < peer: MAPP[0] += 1; return '%s %s %s map 127.0.0.1:%d=9 lan %d' % (name, me, peer, MAPP[0], UDP0 + peer_idx)
    return '%s %s %s allow 9 lan %d' % (name, me, peer, UDP0 + peer_idx)
def stop(*ps):
    for p in ps:
        try: p.kill(); p.wait(5)
        except Exception: pass
def ks(a, b):   # the two-sample Kolmogorov-Smirnov statistic
    a = sorted(a); b = sorted(b); i = j = 0; d = 0.0
    while i < len(a) and j < len(b):
        x = min(a[i], b[j])
        while i < len(a) and a[i] <= x: i += 1
        while j < len(b) and b[j] <= x: j += 1
        d = max(d, abs(i / len(a) - j / len(b)))
    return d
def diffs(v): return [round(v[i + 1] - v[i], 4) for i in range(len(v) - 1)]
def inside(xs, lo, hi, slack=0.003): return [x for x in xs if x < lo - slack or x > hi + slack]
# ---- the cases
def bk1():
    k = 100; rp, rl = relay(0, 3000, k); X, xc = node('bk1-x', 0, [], bfile('bk1', ['http://127.0.0.1:%d' % rp]), k)
    wait(lambda: len(polls_of(rl)) >= 601, 200, 0.5); t_mid = time.perf_counter(); n_mid = len(polls_of(rl))
    stop_ev = threading.Event(); asked = [0, 0]
    def asker():
        while not stop_ev.is_set():
            b = bline(xc); n = num(b, 'newest', 0); g = (n // 10 - 3) * 10
            r1 = ctl(xc, 'beacon round %d' % g); r2 = ctl(xc, 'beacon newest'); asked[0] += 2; asked[1] += (r1.startswith('beacon %d ' % g)) + (r2.startswith('beacon ') and not r2.startswith('beacon none'))
            stop_ev.wait(30.0 / k)
    th = threading.Thread(target=asker, daemon=True); th.start()
    wait(lambda: len(polls_of(rl)) >= n_mid + 601, 200, 0.5); stop_ev.set(); th.join(5)
    v = polls_of(rl); a = diffs([x for x in v if x < t_mid])[1:601]; b = diffs([x for x in v if x >= t_mid])[1:601]
    d = ks(a, b) if a and b else 1.0; out = inside(a + b, 15.0 / k, 20.0 / k)
    check('BK1 the relay\'s request intervals the same with a program asking (KS under 0.1)', len(a) >= 590 and len(b) >= 590 and d < 0.1, '(KS %.3f; %d and %d intervals; medians %.4f and %.4f s)' % (d, len(a), len(b), sorted(a)[len(a) // 2] if a else 0, sorted(b)[len(b) // 2] if b else 0))
    check('BK1 every interval within 15-20 s scaled (3 ms of slack)', not out and len(a) + len(b) >= 1180, '(%d outside: %s)' % (len(out), out[:6]))
    check('BK1 the program\'s asks answered from memory', asked[0] > 20 and asked[1] >= 0.9 * asked[0], '(%d of %d answered with a round)' % (asked[1], asked[0]))
    stop(X)
def bk2():
    k = 10; rp, rl = relay(1, 3000, k)
    Y, yc = node('bk2-y', 1, [sk('xy', 'y', 'x', 2)], bfile('bk2-y', ['http://127.0.0.1:%d' % rp]), k)
    X, xc = node('bk2-x', 2, [sk('xy', 'x', 'y', 1)], bfile('bk2-x', [DEAD]), k)
    t, _ = wait(lambda: num(bline(xc), 'newest', 0) > 0 and num(bline(yc), 'newest', 0) > num(bline(xc), 'newest', 0), 40, 0.2)
    if t is None: check('BK2 X takes Y\'s pushes', False, '(X %s, Y %s)' % (bline(xc), bline(yc))); stop(X, Y); return
    n = int(ctl(yc, 'beacon newest').split()[1]); b0 = bline(xc)
    r = ctl(yc, 'beacon test-push xy %d 100' % n); time.sleep(2.0); b1 = bline(xc)
    dd = {f: num(b1, f) - num(b0, f) for f in ('checks', 'dup', 'from_partners', 'from_relay', 'bad')}
    check('BK2 a round pushed 100 times: no check but of rounds newly kept, 99 duplicates or more', r.strip() == 'ok' and dd['checks'] == dd['from_partners'] + dd['from_relay'] and dd['dup'] >= 99 and dd['bad'] == 0 and ctl(xc, 'beacon round %d' % n).startswith('beacon %d ' % n), '(round %d; %s; the push %r)' % (n, dd, r.strip()))
    stop(X, Y)
def bk3():
    k = 10; rp, rl = relay(2, 3000, k)
    X, xc = node('bk3-x', 3, [sk('xy', 'x', 'y', 4), sk('xz', 'x', 'z', 5)], bfile('bk3-x', ['http://127.0.0.1:%d' % rp]), k)
    Y, yc = node('bk3-y', 4, [sk('xy', 'y', 'x', 3)], bfile('bk3-y', ['http://127.0.0.1:%d' % rp]), k)
    Z, zc = node('bk3-z', 5, [sk('xz', 'z', 'x', 3)], bfile('bk3-z', [DEAD]), k)
    t, _ = wait(lambda: bline(xc).get('partners') == '2/0' and num(bline(zc), 'newest', 0) > 0, 40, 0.2)
    b0 = bline(xc); r = ctl(yc, 'beacon test-forge xy 4'); time.sleep(2.0); b1 = bline(xc)
    dd = {f: num(b1, f) - num(b0, f) for f in ('bad', 'cut', 'cut_drops')}; said = 'cut from the beacon exchange' in open(os.path.join(OUT, 'bk3-x.out'), errors='replace').read()
    check('BK3 three forged rounds: cut, the fourth frame dropped unread', t is not None and r.strip() == 'ok' and dd['bad'] == 3 and dd['cut'] == 1 and dd['cut_drops'] >= 1 and said, '(%s; said %s)' % (dd, said))
    time.sleep(5.0); bz = bline(zc)
    check('BK3 the forged rounds never passed on (Z, X\'s other partner: bad 0, rounds from X)', num(bz, 'bad') == 0 and num(bz, 'from_partners', 0) > 0, '(Z: bad %s, from_partners %s)' % (bz.get('bad'), bz.get('from_partners')))
    stop(X, Y, Z)
def bk4():
    k = 10; NP = 50
    if free_mb() < 8000: check('BK4 run (free RAM at least 8 GB)', False, '(free %d MB)' % free_mb()); return
    rp, rl = relay(3, 3000, k); bf = bfile('bk4', ['http://127.0.0.1:%d' % rp])
    X, xc = node('bk4-x', 10, [sk('p%02d' % i, 'x', 'p%02d' % i, 11 + i) for i in range(NP)], bf, k)
    ps = [node('bk4-p%02d' % i, 11 + i, [sk('p%02d' % i, 'p%02d' % i, 'x', 10)], bf, k)[0] for i in range(NP)]
    t, _ = wait(lambda: bline(xc).get('partners') == '%d/0' % NP, 90, 0.5)
    b0 = bline(xc); time.sleep(40.0); b1 = bline(xc)
    dd = {f: num(b1, f) - num(b0, f) for f in ('polls', 'pushes', 'pushed', 'grid_new')}
    check('BK4 50 partners: push frames at most 3 a poll, rounds pushed at most 3 a grid round newly kept (8 more at the edges)', t is not None and dd['polls'] >= 15 and dd['pushes'] <= 3 * dd['polls'] and dd['pushed'] <= 3 * (dd['grid_new'] + 8) and dd['pushes'] > 0,
          '(up after %s s; %s; partners %s)' % (t, dd, b1.get('partners')))
    stop(X, *ps)
def bk5():
    k = 10; rp, rl = relay(4, 3000, k); bf = bfile('bk5', ['http://127.0.0.1:%d' % rp])
    Y, yc = node('bk5-y', 21, [sk('xy', 'y', 'x', 20)], bf, k)
    X, xc = node('bk5-x', 20, [sk('xy', 'x', 'y', 21)], bf, k)
    t0, _ = wait(lambda: num(bline(xc), 'rounds', 0) >= 237 and num(bline(yc), 'rounds', 0) >= 237, 90, 0.5)
    stop(X); X, xc = node('bk5-x2', 20, [sk('xy', 'x', 'y', 21)], bf, k)
    t1, b = wait(lambda: (lambda d: d if num(d, 'rounds', 0) >= 237 else None)(bline(xc)), 40, 0.25)
    b = b or bline(xc)
    check('BK5 restarted: the window full again within 40 s, by a pull and the asks', t0 is not None and t1 is not None and num(b, 'pulls', 0) >= 1 and num(b, 'from_partners', 0) >= 8 and num(b, 'asks', 0) >= 1,
          '(full first after %s s, again after %s s; rounds %s, pulls %s, from_partners %s, from_relay %s, asks %s)' % (t0, t1, b.get('rounds'), b.get('pulls'), b.get('from_partners'), b.get('from_relay'), b.get('asks')))
    stop(X, Y)
def bk6():
    k = 10; rp, rl = relay(5, 3000, k); X, xc = node('bk6-x', 25, [], bfile('bk6', ['http://127.0.0.1:%d' % rp]), k)
    wait(lambda: num(bline(xc), 'rounds', 0) > 20, 40, 0.2)
    s0 = bline(xc); ctl(xc, 'beacon test-wall 10800'); s1 = bline(xc); time.sleep(2.5); s2 = bline(xc)
    ctl(xc, 'beacon test-wall -3600'); s3 = bline(xc); time.sleep(2.5); s4 = bline(xc)
    l = [float(s.get('lag_s', 'nan')) for s in (s0, s1, s2, s3, s4)]
    ok_lag = abs(l[1] - l[0] - 10800) <= 3 and abs(l[3] - l[0] + 3600) <= 4
    ok_keep = all(num(s, 'stale') == 0 for s in (s0, s1, s2, s3, s4)) and num(s2, 'newest') > num(s1, 'newest') and num(s4, 'newest') > num(s3, 'newest') and num(s1, 'rounds') >= num(s0, 'rounds') and num(s4, 'rounds') >= num(s2, 'rounds') >= num(s1, 'rounds')
    check('BK6 the wall stepped +3 h and -1 h: lag_s moved, stale and what is kept unchanged', ok_lag and ok_keep, '(lag %s; newest %s; rounds %s; stale %s)' % (l, [s.get('newest') for s in (s0, s1, s2, s3, s4)], [s.get('rounds') for s in (s0, s1, s2, s3, s4)], [s.get('stale') for s in (s0, s1, s2, s3, s4)]))
    stop(X)
def bk7():
    k = 10; p1, l1 = relay(6, 3000, k, late=1.0); p2, l2 = relay(7, 3000, k)
    X, xc = node('bk7-x', 30, [], bfile('bk7', ['http://127.0.0.1:%d' % p1, 'http://127.0.0.1:%d' % p2]), k)
    wait(lambda: len(polls_of(l1)) >= 3 and num(bline(xc), 'newest', 0) > 0, 30, 0.2)
    b0 = bline(xc); t_bad = time.perf_counter(); rget(p2, '/_ctl/mode/nothing')
    for m in ('late', 'stale', 'garbage', 'nothing'):
        t_m = time.perf_counter(); rget(p1, '/_ctl/mode/' + m); wait(lambda: len(polls_of(l1, t_m)) >= 2, 30, 0.1)
    t_good = time.perf_counter(); rget(p1, '/_ctl/mode/good'); rget(p2, '/_ctl/mode/good'); b1 = bline(xc)
    wait(lambda: len(polls_of(l1, t_good)) + len(polls_of(l2, t_good)) >= 5, 30, 0.2); b2 = bline(xc)
    a = sorted([(t, 1) for t in polls_of(l1)] + [(t, 2) for t in polls_of(l2)])
    bad = [x for x in a if t_bad + 0.05 < x[0] < t_good]; alt = all(bad[i][1] != bad[i + 1][1] for i in range(len(bad) - 1))
    after = [x[1] for x in a if x[0] > t_good + 2.1]; out = inside(diffs([x[0] for x in a]), 15.0 / k, 20.0 / k)
    check('BK7 every failed poll\'s next request at the other relay', len(bad) >= 12 and alt, '(%d polls in the bad phase: %s)' % (len(bad), ''.join(str(x[1]) for x in bad)))
    check('BK7 the schedule unchanged by late, stale, garbage and nothing answers (15-20 s scaled)', not out and len(a) >= 18, '(%d intervals, %d outside: %s)' % (len(a) - 1, len(out), out[:6]))
    check('BK7 the failures and a stale round counted, then one relay kept', num(b1, 'relay_fail') - num(b0, 'relay_fail') >= len(bad) - 1 and num(b1, 'relay_stale') - num(b0, 'relay_stale') >= 1 and len(after) >= 3 and len(set(after)) == 1 and num(b2, 'relay_ok') - num(b1, 'relay_ok') >= 3,
          '(fail +%d, stale +%d, ok after +%d; the relays after: %s)' % (num(b1, 'relay_fail') - num(b0, 'relay_fail'), num(b1, 'relay_stale') - num(b0, 'relay_stale'), num(b2, 'relay_ok') - num(b1, 'relay_ok'), after))
    stop(X)
def bk8():
    k = 10; p1, l1 = relay(8, 3000, k); p2, l2 = relay(9, 3000, k); of = os.path.join(OUT, 'bk8-offer.json')
    def offer(seq, metered): open(of + '.tmp', 'w').write(json.dumps({'seq': seq, 'public': True, 'metered': metered, 'month_mb': 0})); os.replace(of + '.tmp', of)
    offer(1, False)
    X, xc = node('bk8-x', 35, [sk('xy', 'x', 'y', 36)], bfile('bk8-x', ['http://127.0.0.1:%d' % p1]), k, args=('--offer', of))
    Y, yc = node('bk8-y', 36, [sk('xy', 'y', 'x', 35)], bfile('bk8-y', ['http://127.0.0.1:%d' % p2]), k)
    wait(lambda: bline(xc).get('partners') == '1/0' and bline(yc).get('partners') == '1/0' and num(bline(yc), 'newest', 0) > 0, 40, 0.2)
    res = []
    for phase in ('metered', 'ceiling'):
        if phase == 'metered': offer(2, True)
        else: ctl(xc, 'meter test-full on')
        t2, _ = wait(lambda: bline(xc).get('mode') == '2' and bline(yc).get('partners') == '0/1', 6, 0.1)
        b0 = bline(xc); t_m = time.perf_counter(); n = num(bline(yc), 'newest', 0) // 10 * 10
        ctl(yc, 'beacon test-pull xy %d 8' % n); time.sleep(1.0); b1 = bline(xc)
        time.sleep(26.0); b2 = bline(xc); iv = diffs(polls_of(l1, t_m))[1:]; out = inside(iv, 60.0 / k, 80.0 / k)
        ok = t2 is not None and num(b2, 'pushes') == num(b0, 'pushes') and num(b1, 'refused') - num(b0, 'refused') == 1 and num(b1, 'answered') == num(b0, 'answered') and len(iv) >= 2 and not out and num(b2, 'stale') == 0 and (phase == 'metered' or b2.get('ceiling') == '1')
        check('BK8 %s: mode 2 told, no push, a pull refused, polls 60-80 s scaled, never stale' % ('the offer metered' if phase == 'metered' else 'the meter FULL'), ok,
              '(mode 2 after %s s; pushes %s -> %s; refused +%d, answered +%d; intervals %s; stale %s; ceiling %s)' % (t2, b0.get('pushes'), b2.get('pushes'), num(b1, 'refused') - num(b0, 'refused'), num(b1, 'answered') - num(b0, 'answered'), iv, b2.get('stale'), b2.get('ceiling')))
        if phase == 'metered': offer(3, False)
        else: ctl(xc, 'meter test-full off')
        t3, _ = wait(lambda: bline(xc).get('mode') == '1' and bline(yc).get('partners') == '1/0', 6, 0.1); res.append(t3)
    check('BK8 mode 1 again after each', all(x is not None for x in res), '(%s s)' % res)
    stop(X, Y)
def bk9():
    k = 200; rp, rl = relay(10, 3000, k); bf = bfile('bk9', ['http://127.0.0.1:%d' % rp]); ns = []
    for i in range(4): ns.append(node('bk9-n%d' % i, 40 + i, [sk('m%d%d' % (min(i, j), max(i, j)), 'n%d' % i, 'n%d' % j, 40 + j) for j in range(4) if j != i], bf, k))
    wait(lambda: all(bline(c).get('partners') == '3/0' for _, c in ns), 40, 0.2)
    b0 = [bline(c) for _, c in ns]; t0 = time.time(); time.sleep(86400.0 / k); b1 = [bline(c) for _, c in ns]; el = time.time() - t0
    f = ('polls', 'pushes', 'pushed', 'asks', 'pulls', 'answered', 'checks', 'dup', 'from_partners', 'from_relay', 'bytes_up', 'bytes_down', 'relay_up', 'relay_down', 'relay_fail', 'skipped')
    dd = [{x: num(a1, x) - num(a0, x) for x in f} for a0, a1 in zip(b0, b1)]
    for i, d in enumerate(dd): print('NOTE BK9 node %d over %.0f s (a day at k 200): %s' % (i, el, d), flush=True)
    sc = 86400.0 / k / el
    check('BK9 polls a node within 5%% of 4,937 a day', all(abs(d['polls'] * sc - 4937) <= 0.05 * 4937 for d in dd), '(%s)' % [d['polls'] for d in dd])
    check('BK9 rounds pushed a node within 5%% of 8,640 a day (2,880 grid rounds to 3 partners: 17.2\'s cost, round 700)', all(abs(d['pushed'] * sc - 8640) <= 0.05 * 8640 for d in dd), '(%s)' % [d['pushed'] for d in dd])
    check('BK9 push frames a node at most 8,640 a day (+5%%) and at most its rounds pushed (a frame carries every grid round newly kept)', all(0 < d['pushes'] <= d['pushed'] and d['pushes'] * sc <= 1.05 * 8640 for d in dd),
          '(%s; %s grid rounds a frame)' % ([d['pushes'] for d in dd], [round(d['pushed'] / d['pushes'], 2) if d['pushes'] else None for d in dd]))
    stop(*[p for p, _ in ns])
def bk10():
    k = 10; tok = os.path.join(OUT, 'bk10.token'); open(tok, 'w').write(os.urandom(32).hex() + '\n'); th = open(tok).read().strip()
    cases = [('k 0', bfile('bk10a', [DEAD], k=0), {}, 'a k of 0'), ('k 1,001', bfile('bk10b', [DEAD], k=1001), {}, 'a k of 0, above 1,000'),
             ('the test scheme without MTL_TEST', bfile('bk10c', [DEAD]), None, 'without MTL_TEST'), ('quicknet\'s scheme', bfile('bk10d', ['http://api.drand.sh'], scheme='bls-unchained-g1-rfc9380', key=QN_KEY, hsh=QN_HASH), {}, 'needs BLS')]
    for i, (what, bf, env, said) in enumerate(cases):
        e = {'MTL_TEST': '1'} if env is not None else {}
        sf = os.path.join(OUT, 's_bk10%d' % i); open(sf, 'w').write('beacon-lab-secret-0123456789\n')
        a = [BIN, '--udp', str(UDP0 + 50 + i), '--ctl', '127.0.0.1:%d' % (CTL0 + 50 + i), '--stun', 'none', '--secret-file', sf, '--dht-boot', 'off', '--beacon', bf] + (['--ctl-token', tok] if env is None else [])
        p = start(a, os.path.join(OUT, 'bk10-%d.out' % i), e); time.sleep(1.5)
        st = ctl(CTL0 + 50 + i, 'status', token=th if env is None else None); log = open(os.path.join(OUT, 'bk10-%d.out' % i), errors='replace').read()
        b = next((x for x in st.splitlines() if x.startswith('BEACON ')), '')
        check('BK10 %s: no keeper, said' % what, 'BEACON: no keeper' in log and said in log and ' mode=0 ' in b + ' ', '(%s; %s)' % (next((x for x in log.splitlines() if 'BEACON' in x), '-')[:160], b[:40]))
        if env is None:
            r1 = ctl(CTL0 + 50 + i, 'beacon newest', token=th).strip(); r2 = ctl(CTL0 + 50 + i, 'drop xy', token=th).strip()
            check('BK10 a token\'s connection without MTL_TEST: `beacon` answered, `drop` refused (16 (c))', r1 == 'beacon none' and r2 == '?', '(%r, %r)' % (r1, r2))
        stop(p)
try:
    if not make_chain(): check('BK0 the test chain written (--bcn-test-chain)', False, '(no key: the binary has no test chain tool)')
    else:
        print('NOTE: the test chain: 40,000 rounds, key %s..' % KEY[:16], flush=True)
        for name, fn in (('BK1', bk1), ('BK2', bk2), ('BK3', bk3), ('BK4', bk4), ('BK5', bk5), ('BK6', bk6), ('BK7', bk7), ('BK8', bk8), ('BK9', bk9), ('BK10', bk10)):
            if ONLY and name not in ONLY: continue
            try: fn()
            except Exception as e: check('%s ran to its end' % name, False, '(%s: %s)' % (type(e).__name__, e))
            stop(*procs)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
sys.exit(0 if RES and n == len(RES) else 1)
