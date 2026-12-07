# The router matrix (docs\link-path-spec.md section 9): two sealed nodes (v7 keys), each behind an emulated home router
# (natbox.py: real address translation), or both behind one (as the lab's PC and Mac); for every pair of router types:
# up and sealed, a transfer both ways intact, the "mac" side restarted, then the "pc" side restarted (open item B.20).
#   python test_matrix.py BIN [--cells port-restricted+port-restricted,same:r133-hairpin] [--cap 45] [--json out.json]
#   --stun2: a second STUN server (127.0.0.2) given to every node (v9.0: each learns whether its router maps per
#   destination, so the birthday search runs, as on a real node); --settle S: after the first transfer, wait up to S s
#   for a direct path on both sides and keep the paths the cell settled on (the summary's line "settled")
# Without --cells, every unordered pair of TYPES and every type with both nodes behind it ("same:TYPE").
import argparse, hashlib, json, os, socket, subprocess, sys, threading, time, itertools

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--cells', default='')
ap.add_argument('--cap', type=float, default=45.0)
ap.add_argument('--json', default='')
ap.add_argument('--slowdht', action='store_true')   # round 207: a DHT whose lookups take ~10 s, as the real one's 5-9 s
ap.add_argument('--relay', action='store_true')   # v8.1: a relay member outside every home (its own key), given to both nodes
ap.add_argument('--secret', action='store_true')   # the shared secret instead of keys (as the PC and the Mac ran on 14 Nov, B.20)
ap.add_argument('--stun2', action='store_true')   # v9.0 (round 276): the second STUN server, the birthday search on
ap.add_argument('--settle', type=float, default=0.0)
ap.add_argument('--delay', type=float, default=0.0)   # v9.1: ms on every packet a home router sends out (natbox --delay: real homes' trips)   # v9.0 (round 276): wait up to this for a direct path, keep the settled one
ap.add_argument('--base', type=int, default=0)   # a second run beside a first: every port and home moved (1: +5000 ports, +100 homes)
A = ap.parse_args()
BIN = A.bin
PB, HB = 5000 * A.base, 100 * A.base
ECHO, DHTP, STUNP = 30480 + PB, 46881 + PB, 3478 + PB
RELAYP = 48000 + PB
HERE = os.path.dirname(os.path.abspath(__file__))
TYPES = {   # realistic combinations of RFC 4787's behaviours (natbox.py's switches)
    'full-cone':          dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0),
    'restricted':         dict(map='eim', filter='adf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted':    dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted-nh': dict(map='eim', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'adm':                dict(map='adm', filter='apdf', hairpin=1, pp=0, q133=0, openers=0),
    'symmetric':          dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'r133':               dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=0),
    'r133-hairpin':       dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1),
    'r133-hairpin-nolan': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1, lan=0),   # the lab's home as seen on 15 Nov: no direct path inside it
}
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
def sess(port):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('SESSION lab '): return l
    return ''
def wait(port, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = sess(port)
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.25)
    return None, sess(port)
def transfer(port, seconds=2):
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False, 0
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
    return bytes(got) == bytes(sent) and len(sent) > 50000, len(sent)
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
        k = 'mk_%s_%s' % (tag, role)
        if os.path.exists(os.path.join(HERE, k)): os.remove(os.path.join(HERE, k))
        for ext in ('.%s.partners' % role, '.relays'):   # v8.7: the caches beside the key file (link-path-spec 14): every cell starts fresh
            if os.path.exists(os.path.join(HERE, k + ext)): os.remove(os.path.join(HERE, k + ext))
        out = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True, cwd=HERE).stdout
        pub[role] = out.split('public key ')[1].split()[0]
    open(os.path.join(HERE, 'mp_%s_pc' % tag), 'w').write('mac %s\n' % pub['mac'])
    open(os.path.join(HERE, 'mp_%s_mac' % tag), 'w').write('pc %s\n' % pub['pc'])

def cell(i, ta, tb, same):
    tag = 'b%dc%d' % (A.base, i); out = os.path.join(OUT, tag); os.makedirs(out, exist_ok=True)   # (key files per run and cell)
    ha, hb = HB + 11 + 2 * i, (HB + 11 + 2 * i if same else HB + 12 + 2 * i)
    nbs = {}
    for h, t in ((ha, ta), (hb, tb)):
        if h in nbs: continue
        args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47000 + PB + h), '--life', '120', '--log', os.path.join(out, 'natbox-%d.log' % h)] + (['--delay', str(A.delay)] if A.delay > 0 else [])
        for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
        nbs[h] = start(args, os.path.join(out, 'natbox-%d.out' % h))
    time.sleep(0.5); keys(tag)
    lp = 31000 + PB + i
    def node(role, h, n, extra_wait=0):
        seek = 'lab mac pc allow %d' % ECHO if role == 'mac' else 'lab pc mac map 127.0.0.1:%d=%d lz4' % (lp, ECHO)
        udp = 42000 + PB + 10 * i + n; c = 43000 + PB + 10 * i + n
        args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP] + (['--stun2', '127.0.0.2:%d' % STUNP] if A.stun2 else []) + ['--dht-boot', '127.0.0.1:%d' % DHTP] + (['--relay', '127.0.0.1:%d' % RELAYP] if A.relay else []) + [
                '--bind', '127.%d.0.%d' % (h, 2 + n)] + (['--secret-file', 's_matrix'] if A.secret else ['--keys', 'mk_%s_%s' % (tag, role), '--peers', 'mp_%s_%s' % (tag, role)]) + ['--seek', seek]
        p = start(args, os.path.join(out, '%s-%d.out' % (role, n)), {'MTL_NATBOX': '127.0.0.1:%d' % (47000 + PB + h)})
        return p, c
    r = {'cell': tag, 'a': ta, 'b': 'same' if same else tb, 'type_b': tb}
    B, cb = node('mac', hb, 1); time.sleep(0.7); Aa, ca = node('pc', ha, 2)
    up = lambda l: ': up |' in l and (A.secret or 'sealed=yes' in l)
    r['up_s'], l = wait(ca, up, A.cap)
    r['via'] = l[l.find('via='):].split()[0] if 'via=' in l else ''
    r['nom'] = l[l.find(' nom='):].split()[0] if ' nom=' in l else ''
    r['transfer'], r['bytes'] = transfer(lp) if r['up_s'] is not None else (False, 0)
    if A.settle > 0:   # (round 276) the path the cell settles on: direct (first>, door2>, extra>: the search's kept socket) or not
        nomv = lambda l: l[l.find(' nom=') + 5:].split()[0] if ' nom=' in l else ''
        direct = lambda l: up(l) and nomv(l).startswith(('first>', 'door2>', 'extra>')) and 'relay' not in nomv(l)
        r['direct_s'], ls = wait(ca, direct, A.settle) if r['up_s'] is not None else (None, '')
        r['direct_mac_s'], lm = wait(cb, direct, A.settle) if r['up_s'] is not None else (None, '')   # (round 276b: both sides)
        r['nom_settled'] = nomv(ls) + ' / ' + nomv(lm); r['settled'] = 'direct' if r['direct_s'] is not None and r['direct_mac_s'] is not None else 'not direct'
        r['bs_pc'] = ls[ls.find('| bs ') + 5:].split(' |')[0] if '| bs ' in ls else ''
    for nm, cp in (('pc', ca), ('mac', cb)): open(os.path.join(out, 'status-after-1-%s.txt' % nm), 'w').write(ctl(cp, 'status'))   # (both sides' counters, for a failure)
    B.kill(); time.sleep(1.5); B, cb = node('mac', hb, 3)
    r['mac_restart_s'], l = wait(ca, lambda l: up(l) and 'resets=0' not in l, A.cap)
    r['transfer_after_mac'] = transfer(lp)[0] if r['mac_restart_s'] is not None else False
    Aa.kill(); time.sleep(1.5); Aa, ca = node('pc', ha, 4)
    r['pc_restart_s'], l = wait(ca, up, A.cap)
    r['transfer_after_pc'] = transfer(lp)[0] if r['pc_restart_s'] is not None else False
    r['state_at_end'] = l[l.find(': ') + 2:l.find(' |')] if ': ' in l else ''
    for p in (B, Aa, *nbs.values()):
        try: p.kill()
        except Exception: pass
    return r

OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'matrix-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
if A.cells: cells = [c.split('+') if '+' in c else ['same', c.split(':')[1]] for c in A.cells.split(',')]
else: cells = [list(p) for p in itertools.combinations_with_replacement(TYPES, 2)] + [['same', t] for t in TYPES]
echo_srv(ECHO)
open(os.path.join(HERE, 's_matrix'), 'w').write('matrix-secret-0123456789\n')
dht = start([sys.executable, 'fake_dht_slow.py', str(DHTP)] if A.slowdht else [sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out')); stun = start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
if A.stun2: stun2 = start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))   # v9.0 (round 276)
if A.relay:   # the relay: outside every home (no natbox), its own key, no peers
    kr = os.path.join(HERE, 'mk_relay_b%d' % A.base)
    if os.path.exists(kr): os.remove(kr)
    subprocess.run([BIN, '--make-keys', kr], capture_output=True, cwd=HERE)
    relay = start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 100), '--keys', kr, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], os.path.join(OUT, 'relay.out'), {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
time.sleep(0.7)
R = []
try:
    for i, c in enumerate(cells):
        same = c[0] == 'same'; ta, tb = (c[1], c[1]) if same else (c[0], c[1])
        r = cell(i, ta, tb, same); R.append(r)
        ok = all(r[k] is not None for k in ('up_s', 'mac_restart_s', 'pc_restart_s')) and r['transfer'] and r['transfer_after_mac'] and r['transfer_after_pc']
        r['ok'] = ok
        print('%-4s %-20s %-20s up %-6s mac-restart %-6s pc-restart %-6s %s %s %s%s' % ('PASS' if ok else 'FAIL', ta, r['b'], r['up_s'], r['mac_restart_s'], r['pc_restart_s'], r['via'], r['nom'][:24],
              ('settled %s %s (%s / %s s; bs %s) ' % (r['settled'], r['nom_settled'][:60], r['direct_s'], r['direct_mac_s'], r['bs_pc'])) if A.settle > 0 else '',
              '' if ok else '(%s; transfers %s/%s/%s)' % (r['state_at_end'][:50], r['transfer'], r['transfer_after_mac'], r['transfer_after_pc'])), flush=True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
if A.settle > 0 and R:   # (round 276) the paths the cells settled on
    nd = [r for r in R if r.get('settled') != 'direct']
    print('== settled direct: %d of %d; not direct: %s' % (len(R) - len(nd), len(R), ', '.join('%s+%s' % (r['a'], r['b']) for r in nd) or 'none'))
n = sum(1 for r in R if r['ok']); print('== %d of %d cells pass' % (n, len(R)))
if R and n == len(R): print('ALL PASS')   # (round 247: for run_list's home entry)
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
