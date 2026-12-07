# Round 240: the friend's link on v8.1 with keys, in the arrangement it runs in (findings, round 240).
# Our home (natbox, the lab's router as seen: r133-hairpin-nolan) holds P1 (pc, the lab node, for the Mac), P2 (pc,
# this PC's friend node: the SAME key as P1, one device one key) and M (mac). The second home holds F (the partner, its first
# port kept: MTL_FIXED_PORT=1, as his start scripts set). Each pair has its own DHT names (by keys) and its own session.
#   1 both links up and sealed; a transfer through each intact
#   2 F restarted (its port kept) while data run on P1-M: P2-F up again with a transfer intact; P1-M's data intact, its
#     resets unchanged
#   3 P2 restarted (a fresh port) the same way
#   4 M restarted while data run on P2-F: P1-M up again; P2-F's data intact, its resets unchanged
#   python test_friend3.py BIN [--ftype restricted,port-restricted] [--us r133-hairpin-nolan] [--runs 1] [--cap 45] [--json out.json]
# (round 240: with --us r133-hairpin-nolan and no relay, M's restart never comes back, as the matrix's same-home cell
#  without a relay: a limit of that home model, not of this arrangement)
import argparse, hashlib, json, os, socket, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--ftype', default='restricted,port-restricted')
ap.add_argument('--runs', type=int, default=1)
ap.add_argument('--cap', type=float, default=45.0)
ap.add_argument('--json', default='')
ap.add_argument('--us', default='r133-hairpin-nolan')   # our home's router (round 240b: r133-hairpin, a path inside the home)
A = ap.parse_args()
BIN = os.path.abspath(A.bin)
HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP = 30490, 46891, 3488          # (apart from test_matrix's ports: both may sit in the same folder)
LP1, LP2 = 31101, 31102                           # P1's map to M's echo, P2's map to F's echo
HOME_US, HOME_F = 31, 32
TYPES = {   # natbox.py's switches (the same as test_matrix's)
    'restricted':         dict(map='eim', filter='adf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted':    dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'r133-hairpin-nolan': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1, lan=0),
    'r133-hairpin':       dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1),
}
procs = []
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None); e.update(env or {})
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
def sess(port, ring):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('SESSION %s ' % ring): return l
    return ''
def sessions(port): return [l for l in ctl(port, 'status').splitlines() if l.startswith('SESSION ')]
up = lambda l: ': up |' in l and 'sealed=yes' in l
def resets(l):
    try: return int(l.split('resets=')[1].split()[0])
    except Exception: return -1
def wait(port, ring, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = sess(port, ring)
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.25)
    return None, sess(port, ring)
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
class Bg:   # a transfer in the background while something else is restarted
    def __init__(s, port, seconds): s.r = None; s.t = threading.Thread(target=lambda: setattr(s, 'r', transfer(port, seconds))); s.t.start()
    def result(s): s.t.join(60); return bool(s.r and s.r[0])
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
def make_key(name):
    p = os.path.join(HERE, name)
    if os.path.exists(p): os.remove(p)
    out = subprocess.run([BIN, '--make-keys', name], capture_output=True, text=True, cwd=HERE).stdout
    return out.split('public key ')[1].split()[0]

def run(i, ftype, out):
    os.makedirs(out, exist_ok=True)
    pk = {r: make_key('f3k_%s' % r) for r in ('pc', 'mac', 'friend')}
    peers = {'p1': 'mac %s\n' % pk['mac'], 'p2': 'friend %s\n' % pk['friend'], 'm': 'pc %s\n' % pk['pc'], 'f': 'pc %s\n' % pk['pc']}
    for k, v in peers.items(): open(os.path.join(HERE, 'f3p_' + k), 'w').write(v)
    nbs = []
    for h, t in ((HOME_US, A.us), (HOME_F, ftype)):
        args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47100 + h), '--life', '120', '--log', os.path.join(out, 'natbox-%d.log' % h)]
        for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
        nbs.append(start(args, os.path.join(out, 'natbox-%d.out' % h)))
    time.sleep(0.5)
    SPEC = {   # name: (key, peers, home, host, ring, seek, fixed port)
        'm':  ('mac', 'm', HOME_US, 4, 'lab', 'lab mac pc allow %d' % ECHO, False),
        'p1': ('pc', 'p1', HOME_US, 2, 'lab', 'lab pc mac map 127.0.0.1:%d=%d lz4' % (LP1, ECHO), False),
        'f':  ('friend', 'f', HOME_F, 2, 'ft', 'ft friend pc allow %d' % ECHO, True),
        'p2': ('pc', 'p2', HOME_US, 3, 'ft', 'ft pc friend map 127.0.0.1:%d=%d lz4 zstd' % (LP2, ECHO), False),
    }
    CTL = {'m': 43104, 'p1': 43102, 'f': 43105, 'p2': 43103}
    UDP = {'m': 42104, 'p1': 42102, 'f': 42105, 'p2': 42103}
    P = {}; n = [0]
    def node(nm):
        key, prs, h, host, ring, seek, fixed = SPEC[nm]; n[0] += 1
        args = [BIN, '--udp', str(UDP[nm]), '--ctl', '127.0.0.1:%d' % CTL[nm], '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--bind', '127.%d.0.%d' % (h, host), '--keys', 'f3k_' + key, '--peers', 'f3p_' + prs, '--seek', seek]
        env = {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + h)}
        if fixed: env['MTL_FIXED_PORT'] = '1'
        P[nm] = start(args, os.path.join(out, '%s-%d.out' % (nm, n[0])), env)
    def restart(nm):
        P[nm].kill(); time.sleep(1.5); node(nm)
    r = {'run': i, 'ftype': ftype}; bad = []
    for nm in ('m', 'p1', 'f', 'p2'): node(nm); time.sleep(0.4)
    r['up_lab_s'], l1 = wait(CTL['p1'], 'lab', up, A.cap)
    r['up_ft_s'], l2 = wait(CTL['p2'], 'ft', up, A.cap)
    r['one_session_each'] = len(sessions(CTL['p1'])) == 1 and len(sessions(CTL['p2'])) == 1
    r['t1_lab'] = transfer(LP1)[0] if r['up_lab_s'] is not None else False
    r['t1_ft'] = transfer(LP2)[0] if r['up_ft_s'] is not None else False
    for nm in CTL: open(os.path.join(out, 'status-1-%s.txt' % nm), 'w').write(ctl(CTL[nm], 'status'))
    # 2, 3: F, then P2, restarted while data run on P1-M
    for step, who in ((2, 'f'), (3, 'p2')):
        r0 = resets(sess(CTL['p1'], 'lab')); bg = Bg(LP1, 6); time.sleep(1); restart(who)
        r['back_%s_s' % who], _ = wait(CTL['p2'], 'ft', lambda l: up(l) and (who == 'p2' or resets(l) > 0), A.cap)
        r['t%d_ft' % step] = transfer(LP2)[0] if r['back_%s_s' % who] is not None else False
        r['t%d_lab_during' % step] = bg.result()
        r['t%d_lab_resets_same' % step] = resets(sess(CTL['p1'], 'lab')) == r0
        for nm in CTL: open(os.path.join(out, 'status-%d-%s.txt' % (step, nm)), 'w').write(ctl(CTL[nm], 'status'))
    # 4: M restarted while data run on P2-F
    r0 = resets(sess(CTL['p2'], 'ft')); bg = Bg(LP2, 6); time.sleep(1); restart('m')
    r['back_m_s'], _ = wait(CTL['p1'], 'lab', lambda l: up(l) and resets(l) > 0, A.cap)
    r['t4_lab'] = transfer(LP1)[0] if r['back_m_s'] is not None else False
    r['t4_ft_during'] = bg.result()
    r['t4_ft_resets_same'] = resets(sess(CTL['p2'], 'ft')) == r0
    for nm in CTL: open(os.path.join(out, 'status-4-%s.txt' % nm), 'w').write(ctl(CTL[nm], 'status'))
    for p in list(P.values()) + nbs:
        try: p.kill()
        except Exception: pass
    time.sleep(1)
    r['ok'] = all(v is not None and v is not False for k, v in r.items() if k not in ('run', 'ftype'))
    return r

OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'friend3-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
echo_srv(ECHO)
dht = start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun = start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
time.sleep(0.7)
R = []
try:
    for i in range(A.runs):
        for ft in A.ftype.split(','):
            r = run(i + 1, ft, os.path.join(OUT, 'run%d-%s' % (i + 1, ft))); R.append(r)
            fails = [k for k, v in r.items() if k not in ('run', 'ftype', 'ok') and (v is None or v is False)]
            print('%-4s run %d friend=%-16s up lab %-5s ft %-5s | back F %-5s P2 %-5s M %-5s%s' % ('PASS' if r['ok'] else 'FAIL', r['run'], ft, r['up_lab_s'], r['up_ft_s'],
                  r.get('back_f_s'), r.get('back_p2_s'), r.get('back_m_s'), '' if r['ok'] else '  failed: ' + ', '.join(fails)), flush=True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('f3k_') or f.startswith('f3p_'): os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys)
n = sum(1 for r in R if r['ok']); print('== %d of %d runs pass (out: %s)' % (n, len(R), OUT))
if R and n == len(R): print('ALL PASS')
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
