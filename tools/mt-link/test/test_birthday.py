# v9.0 (docs\link-path-spec.md section 16): the birthday search in the emulation. Two sealed nodes (keys), each behind an
# emulated home router (natbox.py), a relay outside every home, and two STUN servers (127.0.0.1 and 127.0.0.2: each node
# learns whether its router maps per destination). For each pair: up, then the path once settled, the search's figures,
# a transfer through the path, and the extra sockets closed.
#   BS0 three pairs that settle direct without a search still do (and search nothing), both sides
#   BS1 the ten pairs of an easy side (one outside address) and a hard one (one a destination): both sides direct after the
#       search (round 276b: both read; round 276's easy side went direct while the hard one stayed on the relay)
#   BS2 the three pairs of two hard sides: no search, the relay
#   BS3 the budget: at most 256 openers and 2048 probes an attempt, at most one attempt a minute
#   BS4 the extra sockets: none left 6 s after but those in use (link-path-spec 16 step 5: each side's nominated path, at most two)
#   BS5 (round 521, open item G.27 (br); link-path-spec 16, round 364's case) with --bs5: BS1's ten pairs with MTL_TEST=1 and
#       MTL_TEST_BS_NEAR=128 in every node's environment (the easy side's first 128 probes the ports above the hard side's mapped
#       one: B5's race made likely), judged as BS1 (both sides direct, the transfer, the budget, the sockets closed)
#   LT3 (round 432; link-path-spec 21a's LOOP-T3, tests owed T127) with --lt3 N, alone: N passes, each two cells, port-restricted+
#       symmetric (the hard side's session nominated on its extra socket: `extra>`) and port-restricted+port-restricted (both on
#       the first socket: `first>`), each the round trip of one 64-byte message at a time through the pc's map (200 of them,
#       20 ms apart, at the default timer): the extra socket's median within 2 ms of the first socket's in every pass; a cell
#       whose nominated path is not the kind asked is run again (twice at most), not counted
#   python test_birthday.py BIN [--cells port-restricted+symmetric,adm+adm] [--lt3 10] [--bs5] [--json out.json]
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--cells', default=''); ap.add_argument('--json', default=''); ap.add_argument('--lt3', type=int, default=0); ap.add_argument('--out', default=''); ap.add_argument('--bs5', action='store_true'); A = ap.parse_args()   # (round 432: --lt3)
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, RELAYP = 30780, 47181, 3778, 48600
TYPES = {   # the router matrix's (test_matrix.py)
    'full-cone':          dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0),
    'restricted':         dict(map='eim', filter='adf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted':    dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted-nh': dict(map='eim', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'adm':                dict(map='adm', filter='apdf', hairpin=1, pp=0, q133=0, openers=0),
    'symmetric':          dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'r133':               dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=0),
    'r133-hairpin':       dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1),
    'r133-hairpin-nolan': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1, lan=0),
}
SEARCH = ['port-restricted+adm', 'port-restricted+symmetric', 'port-restricted-nh+adm', 'port-restricted-nh+symmetric', 'adm+r133', 'adm+r133-hairpin',
          'adm+r133-hairpin-nolan', 'symmetric+r133', 'symmetric+r133-hairpin', 'symmetric+r133-hairpin-nolan']
BOTH_HARD = ['adm+adm', 'adm+symmetric', 'symmetric+symmetric']
DIRECT = ['full-cone+symmetric', 'restricted+adm', 'port-restricted+port-restricted']
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'birthday-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 439: --out)
procs = []
def start(args, out, env=None):
    e = dict(os.environ); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=HERE); procs.append(p); return p
def ctl(port, line):
    for _ in range(30):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def sess(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('SESSION lab ')), '')
def field(l, k): m = re.search(r'\b%s=(\S+)' % k, l); return m.group(1) if m else ''
def num(l, k):
    v = field(l, k)
    try: return int(v)
    except ValueError: return -1
def wait(port, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = sess(port)
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.25)
    return None, sess(port)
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
def rtt_probe(port, n=200, size=64):   # (round 432, LOOP-T3) one small message at a time through the link, each echoed whole before the next: the ms of each
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return []
    c.settimeout(5); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); out = []; msg = b'x' * size
    try:
        for k in range(n):
            t0 = time.perf_counter(); c.sendall(msg); got = 0
            while got < size:
                d = c.recv(size - got)
                if not d: raise OSError('closed')
                got += len(d)
            out.append((time.perf_counter() - t0) * 1000.0); time.sleep(0.02)
    except OSError: pass
    c.close(); return out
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
def keys(tag):
    pub = {}
    for role in ('pc', 'mac'):
        k = 'bk_%s_%s' % (tag, role)
        for f in (k, k + '.%s.partners' % role, k + '.relays'):
            if os.path.exists(os.path.join(HERE, f)): os.remove(os.path.join(HERE, f))
        pub[role] = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True, cwd=HERE).stdout.split('public key ')[1].split()[0]
    open(os.path.join(HERE, 'bp_%s_pc' % tag), 'w').write('mac %s\n' % pub['mac'])
    open(os.path.join(HERE, 'bp_%s_mac' % tag), 'w').write('pc %s\n' % pub['pc'])
def cell(i, ta, tb):
    tag = 'c%d' % i; out = os.path.join(OUT, tag); os.makedirs(out, exist_ok=True); keys(tag)
    ha, hb = 111 + 2 * i, 112 + 2 * i; nbs = []
    for h, t in ((ha, ta), (hb, tb)):
        args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47400 + h), '--life', '120', '--log', os.path.join(out, 'natbox-%d.log' % h)]
        for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
        nbs.append(start(args, os.path.join(out, 'natbox-%d.out' % h)))
    time.sleep(0.5); lp = 31600 + i
    def node(role, h, n):
        seek = 'lab mac pc allow %d' % ECHO if role == 'mac' else 'lab pc mac map 127.0.0.1:%d=%d' % (lp, ECHO)
        udp = 42600 + 10 * i + n; c = 43600 + 10 * i + n
        args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--relay', '127.0.0.1:%d' % RELAYP, '--bind', '127.%d.0.%d' % (h, 2 + n), '--keys', 'bk_%s_%s' % (tag, role), '--peers', 'bp_%s_%s' % (tag, role), '--seek', seek]
        ee = {'MTL_NATBOX': '127.0.0.1:%d' % (47400 + h)}
        if A.bs5: ee.update({'MTL_TEST': '1', 'MTL_TEST_BS_NEAR': '128'})   # (round 521: BS5, the test switch of link-path-spec 16)
        return start(args, os.path.join(out, '%s-%d.out' % (role, n)), ee), c
    B, cb = node('mac', hb, 1); time.sleep(0.5); Aa, ca = node('pc', ha, 2)
    up = lambda l: ': up |' in l and 'sealed=yes' in l
    r = {'cell': tag, 'a': ta, 'b': tb}
    r['up_s'], l = wait(ca, up, 45)
    want_direct = '%s+%s' % (ta, tb) not in BOTH_HARD
    direct = lambda l: up(l) and field(l, 'nom').startswith(('first>', 'door2>', 'extra>')) and 'relay' not in field(l, 'nom')   # (extra>: the hard side's kept socket)
    r['direct_s'], la = wait(ca, direct, 30) if r['up_s'] is not None and want_direct else (None, sess(ca))
    r['direct_b_s'], lb = wait(cb, direct, 30) if r['up_s'] is not None and want_direct else (None, sess(cb))   # (round 276b: the other side too)
    if not want_direct: time.sleep(12); la, lb = sess(ca), sess(cb)   # time for a search that must not happen
    else: la = sess(ca)   # (the first side again, after the second's wait)
    r['nom_a'] = field(la, 'nom'); r['nom_b'] = field(lb, 'nom')
    r['bs_a'] = {k: num(la, k) for k in ('nat', 'peer', 'attempts', 'hits', 'probes', 'openers', 'extra', 'other')}
    r['bs_b'] = {k: num(lb, k) for k in ('nat', 'peer', 'attempts', 'hits', 'probes', 'openers', 'extra', 'other')}
    if A.lt3: r['rtt'] = rtt_probe(lp) if r['up_s'] is not None else []   # (round 432, LOOP-T3: before the transfer, on the settled path)
    r['transfer'] = transfer(lp) if r['up_s'] is not None else False
    time.sleep(6.5); la2, lb2 = sess(ca), sess(cb)
    r['extra_after'] = (num(la2, 'extra'), num(lb2, 'extra'))
    for nm, cp in (('pc', ca), ('mac', cb)): open(os.path.join(out, 'status-%s.txt' % nm), 'w').write(ctl(cp, 'status'))
    for p in (B, Aa, *nbs):
        try: p.kill()
        except Exception: pass
    return r

cells = [c.split('+') for c in A.cells.split(',')] if A.cells else [c.split('+') for c in DIRECT + SEARCH + BOTH_HARD]
if A.lt3: cells = []   # (round 432: LOOP-T3 alone)
if A.bs5 and not A.cells: cells = [c.split('+') for c in SEARCH]   # (round 521: BS5 is BS1's ten pairs)
echo_srv(ECHO)
dht = start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun1 = start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
stun2 = start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
kr = os.path.join(HERE, 'bk_relay')
if os.path.exists(kr): os.remove(kr)
subprocess.run([BIN, '--make-keys', kr], capture_output=True, cwd=HERE)
relay = start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 100), '--keys', kr, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], os.path.join(OUT, 'relay.out'),
              {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
time.sleep(0.7); R = []
try:
    for i, (ta, tb) in enumerate(cells):
        r = cell(i, ta, tb); R.append(r); pair = '%s+%s' % (ta, tb)
        att = max(r['bs_a']['attempts'], 0) + max(r['bs_b']['attempts'], 0)
        budget = all(x['openers'] <= 256 * max(1, x['attempts']) and x['probes'] <= 2048 * max(1, x['attempts']) for x in (r['bs_a'], r['bs_b']))
        closed = all(e <= 2 for e in r['extra_after'])   # (round 276b: the spec's step 5, each side's nominated path)
        if pair in BOTH_HARD: kind, ok = 'BS2', r['up_s'] is not None and 'relay' in r['nom_a'] and 'relay' in r['nom_b'] and att == 0 and r['transfer']
        elif pair in DIRECT: kind, ok = 'BS0', r['direct_s'] is not None and r['direct_b_s'] is not None and att == 0 and r['transfer']
        else: kind, ok = ('BS5' if A.bs5 else 'BS1'), r['direct_s'] is not None and r['direct_b_s'] is not None and r['transfer'] and budget and closed   # (round 521: BS5 judged as BS1)
        r['ok'] = ok; r['kind'] = kind
        print('%-4s %s %-34s up %-5s direct %-5s / %-5s nom %s / %s; a %s; b %s; extra after %s; transfer %s' % ('PASS' if ok else 'FAIL', kind, pair, r['up_s'], r['direct_s'], r['direct_b_s'], r['nom_a'][:28], r['nom_b'][:28],
              r['bs_a'], r['bs_b'], r['extra_after'], r['transfer']), flush=True)
    if A.lt3:   # (round 432, LOOP-T3)
        import statistics; LT = []; i = 0
        def med(v): return statistics.median(v) if v else None
        for k in range(A.lt3):
            got = {}
            for pair, want_nom, side in (('port-restricted+symmetric', 'extra>', 'nom_b'), ('port-restricted+port-restricted', 'first>', 'nom_a')):
                for tr in range(3):
                    ta, tb = pair.split('+'); r = cell(i, ta, tb); i += 1
                    if r[side].startswith(want_nom) and len(r.get('rtt', [])) >= 150: break
                    print('note LT3 pass %d %s try %d: the nominated path %r (not %s) or %d round trips: run again' % (k + 1, pair, tr + 1, r[side][:28], want_nom, len(r.get('rtt', []))), flush=True)
                got[want_nom] = (med(r.get('rtt', [])), r[side][:28], len(r.get('rtt', [])), r['nom_a'][:28], r['nom_b'][:28], r['transfer'])
            mx, mf = got['extra>'][0], got['first>'][0]
            ok = mx is not None and mf is not None and mx - mf <= 2.0
            LT.append(dict(pass_=k + 1, extra=got['extra>'], first=got['first>'], ok=ok)); R.append(dict(ok=ok, kind='LT3', lt3=LT[-1]))
            print('%-4s LT3 pass %d: the extra socket\'s median %s ms (%s, %d round trips; nom pc %s / mac %s), the first socket\'s %s ms (%s, %d), the difference %s ms' % (
                'PASS' if ok else 'FAIL', k + 1, '%.2f' % mx if mx is not None else '-', got['extra>'][1], got['extra>'][2], got['extra>'][3], got['extra>'][4],
                '%.2f' % mf if mf is not None else '-', got['first>'][1], got['first>'][2], '%.2f' % (mx - mf) if mx is not None and mf is not None else '-'), flush=True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith(('bk_c', 'bp_c', 'bk_relay')):
            try: os.remove(os.path.join(HERE, f))
            except OSError: pass
n = sum(1 for r in R if r['ok']); print('== %d of %d cells pass' % (n, len(R)))
if R and n == len(R): print('ALL PASS')
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
