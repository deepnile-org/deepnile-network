# B.22 (16 Nov; docs\link-path-spec.md 14, round 255): this PC's two link nodes made ONE, the design: one keyed node
# serving both partners. Our home (natbox, the lab's router as seen) holds P (pc: one node, two --seek: "lab" for
# the Mac by keys, "ft" for the friend, met the first time by pairing with the friend's invite, as his package does)
# and M (mac). The second home holds F (the partner, its first port kept, --pair pc:INVITE, as his start scripts).
#   1 both links up and sealed (ft by pairing: P's peers file then holds F's key); a transfer through each intact
#   2 F restarted while data run on lab: ft up again with a transfer intact; lab's data intact, its resets unchanged
#   3 M restarted while data run on ft: lab up again; ft's data intact, its resets unchanged
#   4 P (the one node) restarted: both up again (ft with keys now, the invite spent), transfers intact
#   python test_onenode.py BIN [--ftype restricted,port-restricted] [--us r133-hairpin] [--runs 1] [--cap 45]
import argparse, hashlib, json, os, socket, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--ftype', default='restricted,port-restricted')
ap.add_argument('--runs', type=int, default=1)
ap.add_argument('--cap', type=float, default=45.0)
ap.add_argument('--json', default='')
ap.add_argument('--us', default='r133-hairpin')   # our home's router (round 240b: r133-hairpin, a path inside the home)
A = ap.parse_args()
BIN = os.path.abspath(A.bin)
HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP = 30495, 46896, 3493          # (apart from test_matrix's ports: both may sit in the same folder)
LP1, LP2 = 31106, 31107                           # P's map to M's echo (lab), P's map to F's echo (ft)
HOME_US, HOME_F = 33, 34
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
    pk = {r: make_key('onk_%s' % r) for r in ('pc', 'mac', 'friend')}
    S = os.urandom(32).hex()
    files = {'onp_p': 'mac %s\n' % pk['mac'], 'onp_m': 'pc %s\n' % pk['pc'], 'onp_f': 'pc %s\n' % pk['pc'], 'oninv_p': S + '\n', 'oninv_f': S + '\n'}
    for k, v in files.items(): open(os.path.join(HERE, k), 'w').write(v)
    for f in os.listdir(HERE):
        if f.startswith('oninv_') and f.endswith('.spent'): os.remove(os.path.join(HERE, f))
    nbs = []
    for h, t in ((HOME_US, A.us), (HOME_F, ftype)):
        args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47100 + h), '--life', '120', '--log', os.path.join(out, 'natbox-%d.log' % h)]
        for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
        nbs.append(start(args, os.path.join(out, 'natbox-%d.out' % h)))
    time.sleep(0.5)
    SPEC = {   # name: (key, peers, home, host, seeks, pair, fixed port)
        'm': ('mac', 'm', HOME_US, 4, ['lab mac pc allow %d' % ECHO], None, False),
        'p': ('pc', 'p', HOME_US, 2, ['lab pc mac map 127.0.0.1:%d=%d lz4' % (LP1, ECHO), 'ft pc friend map 127.0.0.1:%d=%d lz4 zstd' % (LP2, ECHO)], 'friend:oninv_p', False),
        'f': ('friend', 'f', HOME_F, 2, ['ft friend pc allow %d' % ECHO], 'pc:oninv_f', True),
    }
    CTL = {'m': 43114, 'p': 43112, 'f': 43115}
    UDP = {'m': 42114, 'p': 42112, 'f': 42115}
    P = {}; n = [0]
    def node(nm):
        key, prs, h, host, seeks, pair, fixed = SPEC[nm]; n[0] += 1
        args = [BIN, '--udp', str(UDP[nm]), '--ctl', '127.0.0.1:%d' % CTL[nm], '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--bind', '127.%d.0.%d' % (h, host), '--keys', 'onk_' + key, '--peers', 'onp_' + prs]
        if pair and os.path.exists(os.path.join(HERE, pair.split(':', 1)[1])): args += ['--pair', pair]   # (as the package: the invite only while it is not spent)
        for s in seeks: args += ['--seek', s]
        env = {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + h)}
        if fixed: env['MTL_FIXED_PORT'] = '1'
        P[nm] = start(args, os.path.join(out, '%s-%d.out' % (nm, n[0])), env)
    def restart(nm):
        P[nm].kill(); time.sleep(1.5); node(nm)
    r = {'run': i, 'ftype': ftype}
    for nm in ('m', 'p', 'f'): node(nm); time.sleep(0.4)
    r['up_lab_s'], _ = wait(CTL['p'], 'lab', up, A.cap)
    r['up_ft_s'], _ = wait(CTL['p'], 'ft', up, A.cap)
    r['two_sessions_one_node'] = len(sessions(CTL['p'])) == 2
    r['paired'] = 'friend %s' % pk['friend'] in open(os.path.join(HERE, 'onp_p')).read()
    r['t1_lab'] = transfer(LP1)[0] if r['up_lab_s'] is not None else False
    r['t1_ft'] = transfer(LP2)[0] if r['up_ft_s'] is not None else False
    for nm in CTL: open(os.path.join(out, 'status-1-%s.txt' % nm), 'w').write(ctl(CTL[nm], 'status'))
    # 2: F restarted while data run on lab; 3: M restarted while data run on ft
    for step, who, ring, other, lp_other in ((2, 'f', 'ft', 'lab', LP1), (3, 'm', 'lab', 'ft', LP2)):
        r0 = resets(sess(CTL['p'], other)); bg = Bg(lp_other, 6); time.sleep(1); restart(who)
        r['back_%s_s' % who], _ = wait(CTL['p'], ring, lambda l: up(l) and resets(l) > 0, A.cap)
        r['t%d_%s' % (step, ring)] = transfer(LP2 if ring == 'ft' else LP1)[0] if r['back_%s_s' % who] is not None else False
        r['t%d_%s_during' % (step, other)] = bg.result()
        r['t%d_%s_resets_same' % (step, other)] = resets(sess(CTL['p'], other)) == r0
        for nm in CTL: open(os.path.join(out, 'status-%d-%s.txt' % (step, nm)), 'w').write(ctl(CTL[nm], 'status'))
    # 4: the one node restarted: both back, the friend's link by keys now
    restart('p')
    r['back_p_lab_s'], _ = wait(CTL['p'], 'lab', up, A.cap)
    r['back_p_ft_s'], _ = wait(CTL['p'], 'ft', up, A.cap)
    r['t4_lab'] = transfer(LP1)[0] if r['back_p_lab_s'] is not None else False
    r['t4_ft'] = transfer(LP2)[0] if r['back_p_ft_s'] is not None else False
    r['invites_spent'] = os.path.exists(os.path.join(HERE, 'oninv_p.spent')) and os.path.exists(os.path.join(HERE, 'oninv_f.spent'))
    for nm in CTL: open(os.path.join(out, 'status-4-%s.txt' % nm), 'w').write(ctl(CTL[nm], 'status'))
    for p in list(P.values()) + nbs:
        try: p.kill()
        except Exception: pass
    time.sleep(1)
    r['ok'] = all(v is not None and v is not False for k, v in r.items() if k not in ('run', 'ftype'))
    return r

OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'onenode-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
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
            print('%-4s run %d friend=%-16s up lab %-5s ft %-5s | back F %-5s M %-5s | P restarted: lab %-5s ft %-5s%s' % ('PASS' if r['ok'] else 'FAIL', r['run'], ft, r['up_lab_s'], r['up_ft_s'],
                  r.get('back_f_s'), r.get('back_m_s'), r.get('back_p_lab_s'), r.get('back_p_ft_s'), '' if r['ok'] else '  failed: ' + ', '.join(fails)), flush=True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith(('onk_', 'onp_', 'oninv_')):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys, peers and invites)
            except OSError: pass
n = sum(1 for r in R if r['ok']); print('== %d of %d runs pass (out: %s)' % (n, len(R), OUT))
if R and n == len(R): print('ALL PASS')
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
