# v9.1 (docs\link-path-spec.md section 17, open item B.32): the fresh door. Two sealed nodes behind emulated home routers
# (natbox.py, with a delay of their own: the crossing as between real homes), a relay outside every home, two STUN servers.
# For each pair: up, then both sides' paths once settled, the fresh doors' figures, a transfer, the extra sockets after.
#   FD1 the 6 pairs of a port-restricted side and an r133 side: both directions direct (the r133 side through a fresh door);
#       a run with no try on either side (its first packets came in the order that opens both routers: no signature,
#       D4) proves nothing of the door: the pair runs again, at most 3 runs, until one comes by the door (round 300b)
#   FD2 the pairs of two r133 sides (and symmetric+r133-hairpin), each --runs times: both directions direct each time
#   FD3 the r133 side new, its partner older (v9.0b, no F_FD): no try, the r133 side's direction on the relay as before
#   FD4 the fresh door's STUN never answers (MTL_TEST_FD_NOSTUN, a test switch): the try ends in 2 s, the relay as
#       before, no extra socket left
#   FD5 (round 431, v9.6s; link-path-spec 17's D5, open item G.27 (bs)) a hard side and an r133 side (symmetric+r133,
#       symmetric+r133-hairpin, adm+r133), each --runs times: both directions direct (section 16's search), no fresh door tried
#       by either side (tries=0 on both); the signatures left to the search said (hard=, information). On v9.6r the measure:
#       the tries a hard partner cost
#   FD6 (round 434, D5 in a real process) a hard side and an 'r133-eif' side (round 133's quirk on a router that lets anything
#       in: eim, eif, q133; symmetric+r133-eif, adm+r133-eif), each --runs times: both directions direct, no fresh door tried by
#       either side, the easy side's signature left to the search (its hard >= 1); on v9.6r the measure: its tries >= 1
#       (round 437, link-path-spec 16's B6, open item B.55: restated) in every run both directions direct within 30 s, no fresh
#       door tried by either side, the transfer whole, the extra sockets at most 2 after; the signature runs (the easy side's
#       hard >= 1) counted: shown only when at least 3 of FD6's runs had it ("FD6 not shown" otherwise); both nodes with
#       MTL_TEST=1, each side's `paths lab` kept (paths-pc.txt, paths-mac.txt) and the easy side's summed; --any-seen: both
#       nodes with MTL_TEST_BS_ANY_SEEN=1 (v9.6s's rule: the measure and its trace)
#   python test_freshdoor.py BIN [--old ..\out\mt-node-v90b.exe] [--delay 20] [--runs 1] [--only FD1,FD2] [--any-seen] [--json out.json]
# Its ports lie below 49152 (open item B.31: outside the range the system hands to other programs).
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'out', 'mt-node-v90b.exe'))
ap.add_argument('--delay', type=float, default=20.0); ap.add_argument('--runs', type=int, default=1); ap.add_argument('--only', default=''); ap.add_argument('--json', default='')
ap.add_argument('--any-seen', action='store_true')   # (round 437, B6: FD6 with v9.6s's rule, MTL_TEST_BS_ANY_SEEN=1)
ap.add_argument('--out', default=''); A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old); HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, RELAYP = 45780, 45181, 3878, 45600
TYPES = {   # the router matrix's (test_matrix.py)
    'port-restricted':    dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted-nh': dict(map='eim', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'symmetric':          dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'r133':               dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=0),
    'r133-hairpin':       dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1),
    'r133-hairpin-nolan': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1, lan=0),
    'adm':                dict(map='adm', filter='apdf', hairpin=1, pp=0, q133=0, openers=0),   # (round 431: the matrix's, for FD5)
    'r133-eif':           dict(map='eim', filter='eif', hairpin=1, pp=1, q133=1, openers=0),   # (round 434: the quirk with anything let in, for FD6)
}
FD1 = ['port-restricted+r133', 'port-restricted+r133-hairpin', 'port-restricted+r133-hairpin-nolan', 'port-restricted-nh+r133', 'port-restricted-nh+r133-hairpin', 'port-restricted-nh+r133-hairpin-nolan']
FD5 = ['symmetric+r133', 'symmetric+r133-hairpin', 'adm+r133']
FD6 = ['symmetric+r133-eif', 'adm+r133-eif']   # (round 434, D5 in a real process: the easy side shows the signature)   # (round 431, D5: a hard side, never a door)
FD2 = ['r133+r133', 'r133+r133-hairpin', 'r133+r133-hairpin-nolan', 'r133-hairpin+r133-hairpin', 'r133-hairpin+r133-hairpin-nolan', 'r133-hairpin-nolan+r133-hairpin-nolan', 'symmetric+r133-hairpin']
ONLY = set(x for x in A.only.split(',') if x)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'freshdoor-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 439: --out)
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
        except OSError: time.sleep(0.05)
    return ''
def sess(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('SESSION lab ')), '')
def field(l, k, part=''):
    if part and ('| %s ' % part) in l: l = l[l.index('| %s ' % part):]
    m = re.search(r'\b%s=(\S+)' % k, l); return m.group(1) if m else ''
def num(l, k, part=''):
    try: return int(field(l, k, part))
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
        k = 'fk_%s_%s' % (tag, role)
        for f in (k, k + '.%s.partners' % role, k + '.relays'):
            if os.path.exists(os.path.join(HERE, f)): os.remove(os.path.join(HERE, f))
        pub[role] = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True, cwd=HERE).stdout.split('public key ')[1].split()[0]
    open(os.path.join(HERE, 'fp_%s_pc' % tag), 'w').write('mac %s\n' % pub['mac'])
    open(os.path.join(HERE, 'fp_%s_mac' % tag), 'w').write('pc %s\n' % pub['pc'])
direct = lambda l: ': up |' in l and 'sealed=yes' in l and field(l, 'nom').startswith(('first>', 'door2>', 'extra>')) and 'relay' not in field(l, 'nom')
def paths_sum(txt, peer_ip):   # (round 437, B6) the easy side's paths from the partner's mapped IP: probed / not, valid
    s = dict(n=0, peer=0, probed=0, unprobed=0, valid_probed=0, valid_unprobed=0)
    for l in txt.splitlines():
        if not l.startswith('PATH8 '): continue
        s['n'] += 1; a = field(l, 'addr'); pr = field(l, 'probed'); v = field(l, 'valid') == '1'
        if not a.startswith(peer_ip + ':') or pr == '-': continue
        s['peer'] += 1
        if pr == '1': s['probed'] += 1; s['valid_probed'] += v
        else: s['unprobed'] += 1; s['valid_unprobed'] += v
    return s
def cell(i, ta, tb, pc_bin=None, mac_env=None, both_env=None):   # (round 437: both_env, FD6's)
    tag = 'c%d' % i; out = os.path.join(OUT, tag); os.makedirs(out, exist_ok=True); keys(tag)
    j = i % 50; ha, hb = 151 + 2 * j, 152 + 2 * j; nbs = []   # (homes and ports used again after 50 cells: 127.H.0.x needs H <= 255)
    for h, t in ((ha, ta), (hb, tb)):
        args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(46100 + h), '--life', '120', '--delay', str(A.delay), '--log', os.path.join(out, 'natbox-%d.log' % h)]
        for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
        nbs.append(start(args, os.path.join(out, 'natbox-%d.out' % h)))
    time.sleep(0.5); lp = 46700 + j
    def node(role, h, n, b, env):
        seek = 'lab mac pc allow %d' % ECHO if role == 'mac' else 'lab pc mac map 127.0.0.1:%d=%d' % (lp, ECHO)
        udp = 44000 + 10 * j + n; c = 44900 + 10 * j + n
        args = [b, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                '--relay', '127.0.0.1:%d' % RELAYP, '--bind', '127.%d.0.%d' % (h, 2 + n), '--keys', 'fk_%s_%s' % (tag, role), '--peers', 'fp_%s_%s' % (tag, role), '--seek', seek]
        e = {'MTL_NATBOX': '127.0.0.1:%d' % (46100 + h)}; e.update(both_env or {}); e.update(env or {})
        return start(args, os.path.join(out, '%s-%d.out' % (role, n)), e), c
    B, cb = node('mac', hb, 1, BIN, mac_env); time.sleep(0.5); Aa, ca = node('pc', ha, 2, pc_bin or BIN, None)
    up = lambda l: ': up |' in l and 'sealed=yes' in l
    r = {'cell': tag, 'a': ta, 'b': tb}
    r['up_s'], _ = wait(ca, up, 45)
    r['direct_a_s'], la = wait(ca, direct, 40) if r['up_s'] is not None else (None, sess(ca))
    r['direct_b_s'], lb = wait(cb, direct, 40) if r['up_s'] is not None else (None, sess(cb))
    la = sess(ca)
    r['nom_a'], r['nom_b'] = field(la, 'nom'), field(lb, 'nom')
    r['fd_a'] = {k: num(la, k, 'fd') for k in ('peer', 'tries', 'ok', 'in', 'hard')}   # (round 431: hard, -1 before v9.6s)
    r['fd_b'] = {k: num(lb, k, 'fd') for k in ('peer', 'tries', 'ok', 'in', 'hard')}
    r['transfer'] = transfer(lp) if r['up_s'] is not None else False
    time.sleep(6.5); la2, lb2 = sess(ca), sess(cb)
    r['extra_after'] = (num(la2, 'extra'), num(lb2, 'extra'))
    for nm, cp in (('pc', ca), ('mac', cb)): open(os.path.join(out, 'status-%s.txt' % nm), 'w').write(ctl(cp, 'status'))
    if both_env and both_env.get('MTL_TEST'):   # (round 437, B6) each side's paths, and the easy side's summed
        for nm, cp in (('pc', ca), ('mac', cb)): open(os.path.join(out, 'paths-%s.txt' % nm), 'w').write(ctl(cp, 'paths lab'))
        r['paths_mac'] = paths_sum(open(os.path.join(out, 'paths-mac.txt')).read(), '127.0.0.%d' % ha)   # (the pc's home is the hard side's: its public address 127.0.0.H, natbox's)
    for p in (B, Aa, *nbs):
        try: p.kill()
        except Exception: pass
    return r

echo_srv(ECHO)
dht = start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun1 = start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
stun2 = start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
kr = os.path.join(HERE, 'fk_relay')
if os.path.exists(kr): os.remove(kr)
subprocess.run([BIN, '--make-keys', kr], capture_output=True, cwd=HERE)
relay = start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 100), '--keys', kr, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], os.path.join(OUT, 'relay.out'),
              {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
time.sleep(0.7)
R = []; RES = []
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def show(r): return 'up %s, direct %s / %s, nom %s / %s, fd pc %s mac %s, extra after %s, transfer %s' % (r['up_s'], r['direct_a_s'], r['direct_b_s'], r['nom_a'][:26], r['nom_b'][:26], r['fd_a'], r['fd_b'], r['extra_after'], r['transfer'])
def both_direct(r): return r['up_s'] is not None and r['direct_a_s'] is not None and r['direct_b_s'] is not None and r['transfer']
# (17 Nov, round 295; round 295b: every FD2 pair, as link-path-spec 17's FD2 says) a pair with a symmetric side: its router maps per destination, so by link-path-spec 17 it makes no try,
# and the r133 side, which then shows no signature, makes none either (D4): both directions direct, with no door needed
def no_door_needed(r): return max(r['fd_a']['tries'], 0) <= 1 and max(r['fd_b']['tries'], 0) <= 1
def by_door(r): return max(r['fd_a']['ok'], 0) + max(r['fd_b']['ok'], 0) >= 1 and max(r['fd_a']['tries'], 0) <= 1 and max(r['fd_b']['tries'], 0) <= 1
def no_signature(r): return both_direct(r) and max(r['fd_a']['tries'], 0) == 0 and max(r['fd_b']['tries'], 0) == 0   # (round 300b) D4: no door asked
try:
    i = 0
    if not ONLY or 'FD1' in ONLY:
        for pair in FD1:
            ta, tb = pair.split('+')
            for k in range(3):   # (round 300b) a run with no signature (D4) proves nothing of the door: the pair runs again
                r = cell(i, ta, tb); i += 1; r['case'] = 'FD1'; r['run'] = k + 1; R.append(r)
                if not no_signature(r): break
                print('note FD1 %s run %d: direct both ways with no try on either side (no signature, D4): runs again' % (pair, k + 1), flush=True)
            check('FD1 ' + pair, both_direct(r) and by_door(r) and all(0 <= e <= 2 for e in r['extra_after']), show(r) + ('' if k == 0 else ' (run %d)' % (k + 1)))
    if not ONLY or 'FD2' in ONLY:
        for pair in FD2:
            for k in range(A.runs):
                ta, tb = pair.split('+'); r = cell(i, ta, tb); i += 1; r['case'] = 'FD2'; R.append(r)
                check('FD2 %s run %d' % (pair, k + 1), both_direct(r) and no_door_needed(r) and all(0 <= e <= 2 for e in r['extra_after']), show(r))
    if (not ONLY or 'FD2' in ONLY) and any(r.get('case') == 'FD2' for r in R):   # (round 295b) how many FD2 runs came by a door (information, not a rule)
        f2 = [r for r in R if r.get('case') == 'FD2']; print('FD2 by a door: %d of %d runs (the rest direct without one: no signature, D4)' % (sum(1 for r in f2 if by_door(r)), len(f2)), flush=True)
    if not ONLY or 'FD5' in ONLY:   # (round 431, D5) a hard partner: no door, the search opens the pair
        f5 = []
        for pair in FD5:
            for k in range(A.runs):
                ta, tb = pair.split('+'); r = cell(i, ta, tb); i += 1; r['case'] = 'FD5'; R.append(r); f5.append(r)
                check('FD5 %s run %d' % (pair, k + 1), both_direct(r) and max(r['fd_a']['tries'], 0) == 0 and max(r['fd_b']['tries'], 0) == 0 and all(0 <= e <= 2 for e in r['extra_after']), show(r))
        print('FD5 the tries a hard partner cost: %d of %d runs with a try (pc %s, mac %s); the signatures left to the search (hard=): pc %s, mac %s' % (
            sum(1 for r in f5 if max(r['fd_a']['tries'], 0) + max(r['fd_b']['tries'], 0) > 0), len(f5), [r['fd_a']['tries'] for r in f5], [r['fd_b']['tries'] for r in f5], [r['fd_a']['hard'] for r in f5], [r['fd_b']['hard'] for r in f5]), flush=True)
    if not ONLY or 'FD6' in ONLY:   # (round 434) the signature against a hard partner: left to the search (D5)
        f6 = []
        for pair in FD6:
            for k in range(A.runs):
                ta, tb = pair.split('+'); env6 = {'MTL_TEST': '1'}
                if A.any_seen: env6['MTL_TEST_BS_ANY_SEEN'] = '1'   # (round 437: v9.6s's rule, the measure)
                r = cell(i, ta, tb, both_env=env6); i += 1; r['case'] = 'FD6'; R.append(r); f6.append(r)
                ok6 = both_direct(r) and r['direct_a_s'] <= 30 and r['direct_b_s'] <= 30 and max(r['fd_a']['tries'], 0) == 0 and max(r['fd_b']['tries'], 0) == 0 and all(0 <= e <= 2 for e in r['extra_after'])   # (round 437: B6's rule, hard no longer asked)
                check('FD6 %s run %d' % (pair, k + 1), ok6, show(r) + ', signature %s, the easy side\'s paths %s' % ('yes' if r['fd_b']['hard'] >= 1 else 'no', r.get('paths_mac')))
        sig = sum(1 for r in f6 if r['fd_b']['hard'] >= 1)
        print('FD6 the easy side: tries %s; signatures left to the search (hard=) %s' % ([r['fd_b']['tries'] for r in f6], [r['fd_b']['hard'] for r in f6]), flush=True)
        print('FD6 %s: the signature in %d of %d runs%s' % ('shown' if sig >= 3 else 'not shown', sig, len(f6), ' (fewer than 3: run again)' if sig < 3 else ''), flush=True)   # (round 437)
    if not ONLY or 'FD3' in ONLY:   # the r133 side (mac) new, its partner (pc) v9.0b: no F_FD from it, no try
        r = cell(i, 'port-restricted', 'r133', pc_bin=OLD); i += 1; r['case'] = 'FD3'; R.append(r)
        check('FD3 an older partner', r['up_s'] is not None and r['transfer'] and max(r['fd_b']['tries'], 0) == 0 and r['direct_b_s'] is None and r['direct_a_s'] is not None, show(r))
    if not ONLY or 'FD4' in ONLY:   # the fresh door's STUN never answers: the try ends, the relay stays, the socket goes
        r = cell(i, 'port-restricted', 'r133', mac_env={'MTL_TEST_FD_NOSTUN': '1'}); i += 1; r['case'] = 'FD4'; R.append(r)
        log = open(os.path.join(OUT, r['cell'], 'mac-1.out'), encoding='utf-8', errors='replace').read()
        check('FD4 no STUN answer', r['up_s'] is not None and r['transfer'] and r['fd_b']['tries'] == 1 and r['fd_b']['ok'] == 0 and 'no STUN answer from the fresh door' in log and r['extra_after'][1] == 0, show(r))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith(('fk_c', 'fp_c', 'fk_relay')):
            try: os.remove(os.path.join(HERE, f))
            except OSError: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass' % (n, len(RES)))
if RES and n == len(RES): print('ALL PASS')
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
