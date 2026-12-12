# mt-node v9.6l (round 384; docs\link-spec.md 13 and 14, update-trust-spec.md 3d; the release profile's N1-N4 and N6): the start's
# exit codes and a held port, the ways to be reached, the test commands behind MTL_TEST, the switches removed, the release keys.
# Every node is a lone node on 127.0.0.1 (no DHT, no STUN), its own throwaway keys in the run's folder.
#   SR1 the first UDP socket's port held by another program (this test, bound): exit 4, "bind udp N failed: the port cannot be
#       had: another program is using it" (v9.6k: exit 1, "bind udp N failed")
#   SR2 the control port held by a program listening on it: exit 4, "control ... failed: the port cannot be had" (v9.6k: 1)
#   SR3 the control port held by a program that bound it with SO_REUSEADDR and listens (Windows): exit 4 (v9.6k: it starts,
#       two listeners on one port)
#   SR4 the control port held by a program bound only (not listening): exit 4
#   SR5 the control port held with SO_EXCLUSIVEADDRUSE (Windows): exit 4
#   SR6 --bind names an address this host does not have (192.0.2.1): exit 1 and exactly "bind udp N failed" (not a held port)
#   SR7 the same ports free again: the node starts, `status` answers, `quit` ends it with exit 0 and EV1 `stop` last
#   SR8 PORT-I4: a key file that cannot be read: exit 1; an unknown option: exit 2
#   SR9 the ways to be reached (D15): keys, no partner, the relay's offer off and --dir only: it starts (v9.6k: exit 1, "no peer
#       in"); the same without --dir: exit 1, its line names --dir
#   TC1 without MTL_TEST: `testdrop 1` and `rebind` answered "?", no TESTDROP or REBIND line in the log (v9.6k: "OK")
#   TC2 with MTL_TEST=1: both "OK", their lines in the log
#   (round 430, v9.6r; link-spec 16) SR10 the first UDP socket's port held: the last EV1 line {"ev":"stop","why":"port_held",
#       "which":"udp"}, after "start"; SR11 the control port held by a listener: the same with "control" (v9.6q: no stop at all)
#   TC3 a token, no MTL_TEST: `log 5`, `timer 2`, `shape 0 0`, `peerlog x`, `relay 127.0.0.1:9`, `srelays` answered "?" and
#       doing nothing (no TIMER, SHAPE line, no relay known), the CTL line's not_program=6; `status`, `meter`, `dials`, `dir
#       status` (a --dir node) answered (TEST-I2; v9.6q answers all six)
#   TC4 a token and MTL_TEST=1: `log 5` and `timer 2` answered, the TIMER line in the log
#   TC5 no token, no MTL_TEST: `log 5` and `timer 2` answered as v9.6q (the lab's)
#   TC6 MTL_DROP_FROM_PORTS without MTL_TEST: "MTL_DROP_FROM_PORTS without MTL_TEST: ignored" in the log; with MTL_TEST=1:
#       "TESTDROP 46699 (MTL_DROP_FROM_PORTS)" (v9.6q: neither line)
#   VR1 the status's VERSION line is "VERSION " and the START line's version (v9.6q: "VERSION v6.4")
#   X1  the binary holds none of MTL_NO_HC, MTL_NO_J, MTL_NO_HOME_KNOCK, MTL_DEBUG (v9.6k holds all four)
#   RK1 a copy of the binary with a release-keys.txt beside it (key A among two entries that are not keys), its statement file
#       signed by A: held; `minver-keys: 1 from the file (2 not a key)`; its log names the file
#   RK2 the same copy, a statement signed by B (not in the file): not held, bad 1
#   RK3 the switch first and alone: MTL_RELEASE_KEY=B beside the file of A: B's statement held; A's not
#   RK4 MTL_RELEASE_KEYS naming a file of B (the binary where it is, no file beside it): B's statement held
#   RK5 no switch, no file: `minver-keys: 0 from none`, key off, nothing held
#   RK6 a key rotated in the file while the node runs: ten copies at once, each with A beside it and B's statement; the file
#       rewritten with B 5 s after the start: B's statement held within 130 s (the keys read again once a minute, the statement's
#       file every 60 s); the timing part, ten passes count
#   python test_startrules.py BIN [--old ..\out\mt-node-v96k.exe] [--card-exe ..\..\mt-dir\out\mt-card.exe] [--only SR1,RK6] [--out DIR] [--json out.json]
# Ports 46600-46699 (no other test uses them). About 3 minutes (RK6 the most of it).
import argparse, json, os, re, shutil, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default='')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default=''); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
OUT = os.path.abspath(os.path.join(A.out or HERE, 'startrules-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)   # (absolute: the nodes run in it)
WIN = os.name == 'nt'; RES = []; R = {}; procs = []
def want(n): return not ONLY or n in ONLY
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); R[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_') or k == 'MT_BLOCK_RELEASE_KEY': e.pop(k)
    e.update({'MTL_NO_V6': '1'}); e.update(extra or {}); return e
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
def ctl_tok(port, tok, line, tmo=3.0):   # (round 430) a token's connection: its auth line, then the command
    t_end = time.time() + 10.0
    while time.time() < t_end:
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall(('auth %s\n%s\n' % (tok, line)).encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except socket.timeout: return 'TIMEOUT'
        except OSError: return ''
        finally: s.close()
    return ''
def evs(text): return [json.loads(l[4:]) for l in text.splitlines() if l.startswith('EV1 ')]
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def log(p): return open(p, encoding='utf-8', errors='replace').read()
def make_key(n, b=None): return subprocess.run([b or BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
PEER = None
def args_for(udp, ctlp, keyname, extra=(), b=None, peers=True):
    a = [b or BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctlp, '--keys', F(keyname), '--stun', 'none', '--dht-boot', 'off']
    if peers: a += ['--peers', PEER]
    return a + list(extra)
def run_once(a, e=None, cap=8.0):   # a start that is to end: (exit code or None, its output)
    out = F('run-%d.out' % (len(procs) + 1)); p = subprocess.Popen(a, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e or env(), cwd=OUT); procs.append(p)
    try: rc = p.wait(cap)
    except subprocess.TimeoutExpired: rc = None
    return rc, log(out), p
def stop(p):
    try: p.kill()
    except Exception: pass
def holder(kind, port):   # a socket of "another program" (this test) on the port
    if kind == 'udp': s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', port)); return s
    s = socket.socket()
    if kind == 'reuse': s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if kind == 'excl': s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.bind(('127.0.0.1', port))
    if kind in ('listen', 'reuse', 'excl'): s.listen(4)
    return s
def stmt(name, keyfile, seq):   # a statement (minimum 1, its deadline past) in hex in F(name), signed by keyfile; the release key's hex
    out = subprocess.run([CARD, 'minver', 'make', keyfile, F(name), str(seq), '1', '100'], capture_output=True, text=True).stdout
    return out.split('release key ')[1].split()[0]
def mvline(port): return sline(port, 'minver: ')

if not os.path.exists(BIN): sys.exit('test_startrules: %s missing' % BIN)
PEER = F('peers'); open(PEER, 'w').write('x %s\n' % make_key('peerx'))
make_key('node')
try:
    # ---- SR1-SR5: a held port
    if want('SR1'):
        h = holder('udp', 46601); rc, o, _ = run_once(args_for(46601, 46602, 'node')); h.close()
        check('SR1', rc == 4 and 'bind udp 46601 failed: the port cannot be had: another program is using it' in o, 'exit %s; %r' % (rc, o.strip().splitlines()[-1:] if o.strip() else ''))
    for name, kind in (('SR2', 'listen'), ('SR3', 'reuse'), ('SR4', 'bound'), ('SR5', 'excl')):
        if not want(name) or (kind in ('reuse', 'excl') and not WIN): continue
        h = holder(kind, 46604); rc, o, p = run_once(args_for(46603, 46604, 'node'), cap=6.0); alive = rc is None; stop(p); h.close(); time.sleep(0.3)
        check(name, rc == 4 and 'control 127.0.0.1:46604 failed: the port cannot be had' in o, 'holder %s: exit %s%s; %r' % (kind, rc, ' (still running: it shares the port)' if alive else '', o.strip().splitlines()[-1:] if o.strip() else ''))
    if want('SR6'):
        rc, o, _ = run_once(args_for(46605, 46606, 'node', ['--bind', '192.0.2.1']))
        last = o.strip().splitlines()[-1] if o.strip() else ''
        check('SR6', rc == 1 and last == 'bind udp 46605 failed', 'exit %s; %r' % (rc, last))
    if want('SR7'):
        out = F('sr7.out'); p = subprocess.Popen(args_for(46601, 46604, 'node'), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(), cwd=OUT); procs.append(p)
        t, _ = wait(lambda: 'PARTNERS' in ctl(46604, 'status'), 10)
        q = ctl(46604, 'quit').strip()
        try: rc = p.wait(15)
        except subprocess.TimeoutExpired: rc = None
        evl = [json.loads(l[4:]) for l in log(out).splitlines() if l.startswith('EV1 ')]
        check('SR7', t is not None and q == 'OK' and rc == 0 and evl and evl[-1].get('ev') == 'stop', 'status after %s s; quit %r; exit %s; last EV1 %s' % (t, q, rc, evl[-1] if evl else None))
    if want('SR8'):
        os.makedirs(F('notakey'), exist_ok=True)
        rc1, o1, _ = run_once([BIN, '--udp', '46607', '--ctl', '127.0.0.1:46608', '--keys', F('notakey'), '--peers', PEER, '--stun', 'none', '--dht-boot', 'off'])
        rc2, o2, _ = run_once([BIN, '--udp', '46607', '--ctl', '127.0.0.1:46608', '--no-such-option'])
        check('SR8', rc1 == 1 and rc2 == 2, 'an unreadable key file: exit %s; an unknown option: exit %s' % (rc1, rc2))
    if want('SR9'):
        out = F('sr9.out'); p = subprocess.Popen(args_for(46609, 46610, 'node', ['--relay-offer', 'off', '--dir', F('sr9-dir')], peers=False), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(), cwd=OUT); procs.append(p)
        t, _ = wait(lambda: 'PARTNERS' in ctl(46610, 'status'), 10); stop(p); time.sleep(0.3)
        rc, o, _ = run_once(args_for(46611, 46612, 'node', ['--relay-offer', 'off'], peers=False))
        check('SR9', t is not None and rc == 1 and '--dir' in o and 'no other way to reach or be reached' in o, '--dir only: answers after %s s; nothing: exit %s, %r' % (t, rc, o.strip().splitlines()[-1:] if o.strip() else ''))
    # ---- TC1, TC2: the tests' commands
    for name, e in (('TC1', {}), ('TC2', {'MTL_TEST': '1'})):
        if not want(name): continue
        out = F(name + '.out'); p = subprocess.Popen(args_for(46613, 46614, 'node'), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(e), cwd=OUT); procs.append(p)
        wait(lambda: 'PARTNERS' in ctl(46614, 'status'), 10)
        a1 = ctl(46614, 'testdrop 1').strip(); a2 = ctl(46614, 'rebind').strip(); a3 = ctl(46614, 'testdrop 0').strip(); time.sleep(0.5); stop(p); time.sleep(0.3); lg = log(out)
        if name == 'TC1': check(name, a1 == '?' and a2 == '?' and 'TESTDROP' not in lg and 'REBIND' not in lg, 'without MTL_TEST: testdrop %r, rebind %r; lines in the log: TESTDROP %s, REBIND %s' % (a1, a2, 'TESTDROP' in lg, 'REBIND' in lg))
        else: check(name, a1 == 'OK' and a2 == 'OK' and a3 == 'OK' and 'TESTDROP 1' in lg and 'REBIND: a new UDP port' in lg, 'with MTL_TEST=1: testdrop %r, rebind %r, testdrop 0 %r; lines %s %s' % (a1, a2, a3, 'TESTDROP 1' in lg, 'REBIND' in lg))
    # ---- (round 430, link-spec 16) SR10, SR11: exit 4's state line
    if want('SR10'):
        h = holder('udp', 46671); rc, o, _ = run_once(args_for(46671, 46672, 'node')); h.close(); ev = evs(o)
        check('SR10', rc == 4 and len(ev) >= 2 and ev[0].get('ev') == 'start' and ev[-1] == {'ev': 'stop', 'why': 'port_held', 'which': 'udp'}, 'exit %s; EV1 %s' % (rc, ev))
    if want('SR11'):
        h = holder('listen', 46674); rc, o, p = run_once(args_for(46673, 46674, 'node'), cap=6.0); stop(p); h.close(); time.sleep(0.3); ev = evs(o)
        check('SR11', rc == 4 and len(ev) >= 2 and ev[0].get('ev') == 'start' and ev[-1] == {'ev': 'stop', 'why': 'port_held', 'which': 'control'}, 'exit %s; EV1 %s' % (rc, ev))
    # ---- (round 430, link-spec 16 (c), TEST-I2) TC3-TC6: the program's commands with a token; MTL_DROP_FROM_PORTS
    TOK = os.urandom(32).hex(); open(F('ctl.token'), 'w').write(TOK + '\n')
    LABS = ['log 5', 'timer 2', 'shape 0 0', 'peerlog x', 'relay 127.0.0.1:9', 'srelays']
    if want('TC3'):
        out = F('TC3.out'); p = subprocess.Popen(args_for(46675, 46676, 'node', ['--ctl-token', F('ctl.token'), '--dir', F('tc3-dir')]), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(), cwd=OUT); procs.append(p)
        wait(lambda: 'PARTNERS' in ctl_tok(46676, TOK, 'status'), 10)
        labs = [ctl_tok(46676, TOK, x).strip() for x in LABS]
        st = ctl_tok(46676, TOK, 'status'); me = ctl_tok(46676, TOK, 'meter').strip(); di = ctl_tok(46676, TOK, 'dials').strip(); ds = ctl_tok(46676, TOK, 'dir status').strip()
        cl = next((l for l in st.splitlines() if l.startswith('CTL ')), ''); rl = next((l for l in st.splitlines() if l.startswith('RELAYS ')), '')
        time.sleep(0.3); stop(p); time.sleep(0.3); lg = log(out)
        check('TC3', all(a == '?' for a in labs) and 'not_program=6' in cl and 'TIMER 2 ms' not in lg and 'SHAPE out' not in lg and 'known=0' in rl
              and 'PARTNERS' in st and me not in ('', '?') and di not in ('', '?') and ds.startswith('DIR'),
              'a token, no MTL_TEST: the lab six answered %s; %s; %s; the program\'s: status %s, meter %r, dials %r, dir status %r' % (labs, cl.strip(), rl.strip()[:40], 'PARTNERS' in st, me[:30], di[:30], ds[:30]))
    if want('TC4'):
        out = F('TC4.out'); p = subprocess.Popen(args_for(46677, 46678, 'node', ['--ctl-token', F('ctl.token')]), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env({'MTL_TEST': '1'}), cwd=OUT); procs.append(p)
        wait(lambda: 'PARTNERS' in ctl_tok(46678, TOK, 'status'), 10)
        a1 = ctl_tok(46678, TOK, 'log 5').strip(); a2 = ctl_tok(46678, TOK, 'timer 2').strip(); time.sleep(0.3); stop(p); time.sleep(0.3); lg = log(out)
        check('TC4', a1 not in ('', '?') and a2 == 'OK' and 'TIMER 2 ms' in lg, 'a token and MTL_TEST=1: log %r, timer %r, TIMER line %s' % (a1[:40], a2, 'TIMER 2 ms' in lg))
    if want('TC5') or want('VR1'):
        out = F('TC5.out'); p = subprocess.Popen(args_for(46679, 46680, 'node'), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(), cwd=OUT); procs.append(p)
        wait(lambda: 'PARTNERS' in ctl(46680, 'status'), 10)
        a1 = ctl(46680, 'log 5').strip(); a2 = ctl(46680, 'timer 2').strip(); st = ctl(46680, 'status'); time.sleep(0.3); stop(p); time.sleep(0.3); lg = log(out)
        vl = next((l for l in st.splitlines() if l.startswith('VERSION ')), ''); m = re.search(r'START (mt-node v.*?)(?: \(sealed: MTL3\))?$', lg, re.M)   # P997m: the version string holds spaces since round 962 (v9.8u)
        if want('TC5'): check('TC5', a1 not in ('', '?') and a2 == 'OK' and 'TIMER 2 ms' in lg, 'no token, no MTL_TEST: log %r, timer %r (the lab\'s, as before)' % (a1[:40], a2))
        if want('VR1'): check('VR1', bool(m) and vl.strip() == 'VERSION ' + m.group(1), 'the status says %r; the START line %r' % (vl.strip(), m.group(1) if m else None))
    if want('TC6'):
        got = []
        for e in ({'MTL_DROP_FROM_PORTS': '46699'}, {'MTL_DROP_FROM_PORTS': '46699', 'MTL_TEST': '1'}):
            out = F('TC6-%d.out' % len(got)); p = subprocess.Popen(args_for(46681, 46682, 'node'), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(e), cwd=OUT); procs.append(p)
            wait(lambda: 'PARTNERS' in ctl(46682, 'status'), 10); time.sleep(0.3); stop(p); time.sleep(0.5); got.append(log(out))
        i0 = 'MTL_DROP_FROM_PORTS without MTL_TEST: ignored' in got[0] and 'TESTDROP 46699' not in got[0]
        i1 = 'TESTDROP 46699 (MTL_DROP_FROM_PORTS)' in got[1]
        check('TC6', i0 and i1, 'without MTL_TEST: ignored and said %s; with MTL_TEST=1: the TESTDROP line %s' % (i0, i1))
    if want('X1'):
        b = open(BIN, 'rb').read(); found = [n for n in (b'MTL_NO_HC', b'MTL_NO_J\0', b'MTL_NO_HOME_KNOCK', b'MTL_DEBUG') if n in b]
        check('X1', not found, 'names in the binary: %s' % [x.decode().strip('\0') for x in found])
    # ---- RK1-RK6: the release keys
    if any(want(x) for x in ('RK1', 'RK2', 'RK3', 'RK4', 'RK5', 'RK6')) and os.path.exists(CARD):
        ka, kb = F('relA.key'), F('relB.key')
        A_hex = stmt('stA', ka, 5); B_hex = stmt('stB', kb, 6)
        def copy_with(folder, keys_text):
            d = F(folder); os.makedirs(d, exist_ok=True); b = os.path.join(d, os.path.basename(BIN)); shutil.copyfile(BIN, b)
            if keys_text is not None: open(os.path.join(d, 'release-keys.txt'), 'w').write(keys_text)
            return b
        def rk_node(b, stmtname, udp, ctlp, e=None):
            mv = F('mv-%d' % udp); shutil.copyfile(F(stmtname), mv)
            out = F('rk-%d.out' % udp); p = subprocess.Popen(args_for(udp, ctlp, 'node', ['--minver', mv, '--seek', 'lab me x allow 46699'], b=b), stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(e), cwd=OUT); procs.append(p)
            wait(lambda: mvline(ctlp), 10); return p, out
        bA = copy_with('rkA', 'zz\n' + A_hex + '\n' + A_hex[:63] + '\n')
        if want('RK1'):
            p, out = rk_node(bA, 'stA', 46621, 46622); l = mvline(46622); kl = sline(46622, 'minver-keys: '); stop(p)
            check('RK1', l.startswith('minver: held seq=5') and kl.strip() == 'minver-keys: 1 from the file (2 not a key)' and 'MINVER release keys: 1 from ' in log(out) and 'release-keys.txt' in log(out), '%r | %r' % (l.strip(), kl.strip()))
        if want('RK2'):
            p, out = rk_node(bA, 'stB', 46623, 46624); l = mvline(46624); stop(p)
            check('RK2', l.startswith('minver: none') and 'bad 1' in l, '%r' % l.strip())
        if want('RK3'):
            p, out = rk_node(bA, 'stB', 46625, 46626, {'MTL_RELEASE_KEY': B_hex}); l = mvline(46626); kl = sline(46626, 'minver-keys: '); stop(p)
            p2, out2 = rk_node(bA, 'stA', 46627, 46628, {'MTL_RELEASE_KEY': B_hex}); l2 = mvline(46628); stop(p2)
            check('RK3', l.startswith('minver: held seq=6') and kl.startswith('minver-keys: 1 from the switch') and l2.startswith('minver: none') and 'bad 1' in l2, 'B by the switch: %r (%r); A beside the switch: %r' % (l.strip(), kl.strip(), l2.strip()))
        if want('RK4'):
            kf = F('keysB.txt'); open(kf, 'w').write(B_hex + '\n')
            p, out = rk_node(BIN, 'stB', 46629, 46630, {'MTL_RELEASE_KEYS': kf}); l = mvline(46630); kl = sline(46630, 'minver-keys: '); stop(p)
            check('RK4', l.startswith('minver: held seq=6') and kl.startswith('minver-keys: 1 from the file'), '%r | %r' % (l.strip(), kl.strip()))
        if want('RK5'):
            bN = copy_with('rkN', None)
            p, out = rk_node(bN, 'stA', 46631, 46632); l = mvline(46632); kl = sline(46632, 'minver-keys: '); stop(p)
            check('RK5', l.startswith('minver: none (pv 1, key off') and kl.strip() == 'minver-keys: 0 from none (0 not a key)', '%r | %r' % (l.strip(), kl.strip()))
        if want('RK6'):
            nodes = []
            for i in range(10):
                bi = copy_with('rk6-%d' % i, A_hex + '\n'); p, out = rk_node(bi, 'stB', 46641 + 2 * i, 46642 + 2 * i); nodes.append((i, bi, p, 46642 + 2 * i, time.time()))
            time.sleep(5.0)
            for i, bi, p, c, t0 in nodes: open(os.path.join(os.path.dirname(bi), 'release-keys.txt'), 'w').write(B_hex + '\n')
            got = {}
            t_end = time.time() + 130
            while time.time() < t_end and len(got) < len(nodes):
                for i, bi, p, c, t0 in nodes:
                    if i not in got and mvline(c).startswith('minver: held seq=6'): got[i] = round(time.time() - t0, 1)
                time.sleep(1.0)
            for i, bi, p, c, t0 in nodes: stop(p)
            check('RK6', len(got) == len(nodes) and max(got.values()) <= 130, 'a rotated key taken by %d of %d running nodes, seconds after each start: %s' % (len(got), len(nodes), [got.get(i) for i in range(len(nodes))]))
finally:
    for p in procs: stop(p)
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
