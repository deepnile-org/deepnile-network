# docs\link-security-spec.md 9g (round 993, mt-node v9.8zj): --sealed-only, OFF by default; docs\tests-owed.md row 374.
# SO1-SO6 on loopback in test_v7.py's frame (keys from --make-keys, peers files, --seek, the fake DHT, an echo server, the
# control port's status lines); SO3 (and SO6's capture of it) behind two natbox homes as test_relay3.py starts them, each
# with --dump: every datagram either home carried, both ways.
#   SO1  --sealed-only and no key: exit 2, 9g.3's line on stderr, no START on stdout, the UDP and control ports free right
#        after (bound by the test); again with --secret-file F: the same line
#   SO2  --sealed-only --keys K --intro-serve: exit 2, 9g.3's --intro-serve line, no START
#   SO3  two keyed nodes with the option, each behind a full-cone natbox home: the SEALED-ONLY line, then START; up and
#        sealed; 5 MB through the pair to the echo and back intact; the session line's v7 part ends
#        " sealed_only=on so_mtr1=0 so_frames=0" and then " | cookie" (both nodes)
#   SO4  a third keyed node C with MTL_TEST=1 MTL_TEST_SO_SEND_CARDS=1 (v6.4's F_CARDS and F_INTRO every 15 s over each of its
#        sealed seek sessions) linked to (a) an option-on node: its so_frames rises by 2 each 15 s, its status has no
#        "introducing its partners", its DHT line's bad_hellos 0, a stream intact; (b) an option-off node (v9.8zj without the
#        option): "introducing its partners: names=2 introductions=N>0" and bad_hellos > 0 (9g.1 (b)'s fault shown in a run);
#        C's own status says nothing new (no introducing line, bad_hellos 0)
#   SO5  20 datagrams "MTR1R", "MTR1S", "MTR1F" + 32 random bytes, 10 to an option-on node's first socket and 10 to its
#        second door: so_mtr1 = 20, no reply, hs_bad, mac1_bad, plain_refused unmoved; the same to an option-off keyed node:
#        nothing counted (no so_ words), no reply, the same three unmoved
#   SO6  SO6a test_v7.py and SO6b test_relay3.py once each with --sealed-only added to every keyed node (copies written under
#        this run's folder, the real files untouched): ALL PASS as without it; SO6c SO3's capture at both natboxes: every
#        datagram begins "MTL3", "MTR3", a DHT bencode 'd', or is STUN; v8's openers ("MTO1" and 4 zero bytes, TTL 2, from
#        the second door) are not in row 374's list: counted apart and named, never hidden
#   SO6d (named only) the whole emulation list once without the option on the final binary is run_list.py's own run
#        (decision 216), not this test's
#   python test_sealed_only.py BIN [--out DIR] [SO1 SO2 SO3 SO4 SO4a SO4b SO5 SO6 SO6a SO6b SO6c ...]   (no names: all)
# Its files go to DIR\sealedonly-HHMMSS (DIR: --out, else LINKTEST_OUT, else the current folder). Ports 43700-43799 (no other
# test uses them); SO6a and SO6b use test_v7's and test_relay3's own ports, after every node of this test is ended. About 12
# minutes (SO6a's part 6 carries 64 MB twice). The key and secret files are this test's own throwaway ones, never printed.
import argparse, hashlib, os, re, socket, struct, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('cases', nargs='*')
ap.add_argument('--out', default='')
ap.add_argument('--cap', type=float, default=90.0)   # the longest wait for a session up
A = ap.parse_intermixed_args()
BIN = os.path.abspath(A.bin)
ROOT = os.path.abspath(A.out or os.environ.get('LINKTEST_OUT') or os.getcwd())
OUT = os.path.join(ROOT, 'sealedonly-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
ALL = ['SO1', 'SO2', 'SO3', 'SO4a', 'SO4b', 'SO5', 'SO6a', 'SO6b', 'SO6c']
GROUPS = {'SO4': ['SO4a', 'SO4b'], 'SO6': ['SO6a', 'SO6b', 'SO6c']}
NAMES = {x.upper(): [x] for x in ALL}; NAMES.update({g.upper(): v for g, v in GROUPS.items()})
WANT = []
for c in (A.cases or ALL):
    if c.upper() not in NAMES: sys.exit('unknown case %s (cases: %s; groups: SO4, SO6)' % (c, ' '.join(ALL)))
    for x in NAMES[c.upper()]:
        if x not in WANT: WANT.append(x)

ECHO, DHTP, STUNP = 43700, 43701, 43705                   # the echo (TCP), the fake DHT (43701-43703), the STUN server
HOMES = {81: 43711, 82: 43712}                            # natbox homes (public 127.0.0.H, nodes at 127.H.0.2): inside ports
SENDER = 43760                                            # SO5's own socket
LINE_NOKEY = ('--sealed-only: this node has no key (give --device-key FILE or --keys FILE); a node with --sealed-only never '
              'starts in the clear nor on a shared secret (link-security-spec 9g)')
LINE_INTRO = ('--sealed-only: --intro-serve is v6.3\'s introducer, the shared secret\'s form; with keys a relay is '
              '--relay-serve (link-security-spec 9g)')
LINE_ON = ('SEALED-ONLY: this node speaks only sealed (MTL3, MTR3); v6.4\'s cards and introductions and v5\'s MTR1 are '
           'dropped and counted (link-security-spec 9g)')

procs = []; trees = []; RES = []
def check(name, ok, what):
    RES.append((name, bool(ok))); print('%s %s: %s' % (name, 'PASS' if ok else 'FAIL', what), flush=True)
def clean_env(more=None):
    e = {k: v for k, v in os.environ.items() if not (k.startswith('MTL_') or k.startswith('MTD_'))}   # nothing leaks in from the shell
    e.update(more or {}); return e
def start(name, args, env_more=None):
    p = subprocess.Popen(args, stdout=open(os.path.join(OUT, name + '.out'), 'w'), stderr=subprocess.STDOUT, env=clean_env(env_more), cwd=OUT)
    procs.append(p); return p
def kill_tree(p):
    if os.name == 'nt': subprocess.run(['taskkill', '/T', '/F', '/PID', str(p.pid)], capture_output=True)
    else:
        try: os.killpg(p.pid, 9)
        except Exception: pass
def stop(*ps):
    for p in ps:
        try: p.kill(); p.wait(10)
        except Exception: pass
def ctl(port, line):
    for _ in range(50):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=3); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def lines(port, prefix):
    return [l for l in ctl(port, 'status').splitlines() if l.startswith(prefix)]
def sess(port, name):
    l = lines(port, 'SESSION %s ' % name); return l[0] if l else ''
def field(l, k):
    i = l.find(' ' + k + '='); return l[i + len(k) + 2:].split()[0] if i >= 0 else ''
def num(l, k):
    try: return int(field(l, k))
    except ValueError: return -1
def wait_for(fn, cap, every=0.25):   # (a wait on a status field or a file, its own limit; never a time from a start)
    t0 = time.time(); v = fn()
    while not v and time.time() - t0 < cap: time.sleep(every); v = fn()
    return (round(time.time() - t0, 1) if v else None), v
def out_text(name):
    try: return open(os.path.join(OUT, name + '.out'), encoding='utf-8', errors='replace').read()
    except OSError: return ''
def make_keys(name):
    f = os.path.join(OUT, 'k_' + name)
    o = subprocess.run([BIN, '--make-keys', f], capture_output=True, text=True, timeout=30).stdout
    m = re.search(r'public key ([0-9a-f]{64})', o); return f, (m.group(1) if m else '')
def peers(name, pairs):
    f = os.path.join(OUT, 'p_' + name); open(f, 'w').write(''.join('%s %s\n' % rp for rp in pairs)); return f
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(16)
    def run():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    try: c.sendall(d)
                    except OSError: break
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
def stream(port, nbytes, cap=120.0):   # nbytes through the map port to the echo and back; closed only after every byte came back
    data = b''.join(hashlib.sha256(b'%d' % k).digest() for k in range(nbytes // 32 + 1))[:nbytes]
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError as e: return False, 'no connection to the map port %d (%s)' % (port, e)
    c.settimeout(cap); got = bytearray()
    def rd():
        while len(got) < nbytes:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd, daemon=True); th.start()
    try: c.sendall(data)
    except Exception: pass
    th.join(cap); c.close()
    return bytes(got) == data, '%d of %d bytes back%s' % (len(got), nbytes, '' if bytes(got) == data else ' (or changed)')
def port_free(port, kind):   # the port can be bound by the test (Windows: exclusive, so a wildcard holder makes it fail: NOT VERIFIED on every build)
    s = socket.socket(socket.AF_INET, kind)
    if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'): s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try: s.bind(('127.0.0.1', port)); return True
    except OSError: return False
    finally: s.close()
def udp_held(port):   # natbox's inside socket is up (the test cannot bind it)
    return not port_free(port, socket.SOCK_DGRAM)
def up(l): return ': up |' in l and 'sealed=yes' in l
def dht_line(port):
    l = lines(port, 'DHT '); return l[0] if l else ''
def relays_line(port):
    l = lines(port, 'RELAYS '); return l[0] if l else ''

# ---- the helpers every case shares (the fake DHT and the echo; SO3 adds STUN and the homes)
echo_srv(ECHO)
dht = start('dht', [sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)])
wait_for(lambda: 'fake DHT on' in out_text('dht'), 15)

def node(name, udp, ctlp, keys=None, prs=None, seeks=(), sealed=False, env=None, more=()):
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctlp, '--stun', 'none', '--dht-boot', '127.0.0.1:%d' % DHTP]
    if keys: args += ['--keys', keys, '--peers', prs]
    for s in seeks: args += ['--seek', s]
    if sealed: args += ['--sealed-only']
    return start(name, args + list(more), env)
V7ENV = {'MTL_ROUTER': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_TEST': '1'}   # test_v7.py's node() environment

try:
    # ---------------------------------------------------------------- SO1 (9g.3's first refusal; 9g.6 case 1; SO-I2: never without a key)
    if 'SO1' in WANT:
        sec = os.path.join(OUT, 's_plain'); open(sec, 'w').write('so1-throwaway-secret-0123456789\n')
        for tag, more, udp, cp in (('no key', [], 43721, 43722), ('no key, --secret-file', ['--secret-file', sec], 43723, 43724)):
            try: r = subprocess.run([BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % cp, '--stun', 'none', '--dht-boot', 'off'] + more + ['--sealed-only'],
                                    capture_output=True, text=True, timeout=20, env=clean_env())
            except subprocess.TimeoutExpired: check('SO1', False, '%s: still running after 20 s (it started)' % tag); continue
            fu, ft = port_free(udp, socket.SOCK_DGRAM), port_free(cp, socket.SOCK_STREAM)
            ok = r.returncode == 2 and LINE_NOKEY in r.stderr.splitlines() and 'START ' not in r.stdout and fu and ft
            check('SO1', ok, '%s: exit %s, the 9g.3 line on stderr %s, START on stdout %s, UDP %d free %s, control %d free %s'
                  % (tag, r.returncode, LINE_NOKEY in r.stderr.splitlines(), 'START ' in r.stdout, udp, fu, cp, ft))
    # ---------------------------------------------------------------- SO2 (9g.3's second refusal; 9g.6 case 2)
    if 'SO2' in WANT:
        k2, _ = make_keys('so2')
        try:
            r = subprocess.run([BIN, '--udp', '43725', '--ctl', '127.0.0.1:43726', '--stun', 'none', '--dht-boot', 'off', '--keys', k2, '--intro-serve', '--sealed-only'],
                               capture_output=True, text=True, timeout=20, env=clean_env())
            ok = r.returncode == 2 and LINE_INTRO in r.stderr.splitlines() and 'START ' not in r.stdout
            check('SO2', ok, 'exit %s, the --intro-serve line on stderr %s, START on stdout %s' % (r.returncode, LINE_INTRO in r.stderr.splitlines(), 'START ' in r.stdout))
        except subprocess.TimeoutExpired: check('SO2', False, 'still running after 20 s (it started)')
    # ---------------------------------------------------------------- SO3 (9g.3's accepted start, 9g.5's words) and SO6c (SO-I2 on the wire)
    if 'SO3' in WANT or 'SO6c' in WANT:
        stun = start('stun', [sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP)])
        nbs = []
        for h, ins in HOMES.items():
            nbs.append(start('natbox-%d' % h, [sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(h), '--inside', str(ins),
                                                '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--q133', '0', '--openers', '0',
                                                '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h), '--dump', os.path.join(OUT, 'dump-%d.bin' % h)]))
        nb_up = all(wait_for(lambda i=ins: udp_held(i), 15)[0] is not None for ins in HOMES.values())
        ka, pka = make_keys('so3a'); kb, pkb = make_keys('so3b')
        pa = peers('so3a', [('so3b', pkb)]); pb = peers('so3b', [('so3a', pka)])
        def home_node(name, h, udp, cp, keys, prs, seek):
            args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % cp, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                    '--bind', '127.%d.0.2' % h, '--keys', keys, '--peers', prs, '--seek', seek, '--sealed-only']
            return start(name, args, {'MTL_NATBOX': '127.0.0.1:%d' % HOMES[h]})
        B3 = home_node('so3b', 82, 43732, 43742, kb, pb, 'so3 so3b so3a allow %d' % ECHO)
        wait_for(lambda: 'START ' in out_text('so3b'), 15)
        A3 = home_node('so3a', 81, 43731, 43741, ka, pa, 'so3 so3a so3b map 127.0.0.1:43751=%d lz4' % ECHO)
        ta, la = wait_for(lambda: up(sess(43741, 'so3')) and sess(43741, 'so3'), A.cap)
        tb, lb = wait_for(lambda: up(sess(43742, 'so3')) and sess(43742, 'so3'), 30)
        s3 = stream(43751, 5 << 20) if ta is not None and tb is not None else None   # (run for SO6c too: the capture holds a stream's packets)
        if 'SO3' in WANT:
            for nm in ('so3a', 'so3b'):
                t = out_text(nm); i_on = t.find(LINE_ON); m = re.search(r'START (mt-node v\S+)', t)   # round 1001: mt-node prints START before its keys set v7, so " (sealed: MTL3)" never follows it (line ~19057, since v7.0); the spec (link-security-spec 9g.3) asks only the order; sealing is SO3's next checks
                check('SO3', i_on >= 0 and m is not None and i_on < m.start(),
                      '%s: the SEALED-ONLY line %s, START %s, the line before START %s' % (nm, i_on >= 0, m.group(1) if m else 'missing', bool(m) and i_on >= 0 and i_on < m.start()))
            check('SO3', ta is not None and tb is not None, 'up and sealed on both (natboxes up %s; A %s s, B %s s)' % (nb_up, ta, tb))
            if s3 is not None: check('SO3', s3[0], '5 MB through the pair and back: ' + s3[1])
            for nm, cp in (('so3a', 43741), ('so3b', 43742)):
                l = sess(cp, 'so3'); m = re.search(r' own_echo=\d+( sealed_only=on so_mtr1=\d+ so_frames=\d+)? \| cookie ', l)
                check('SO3', m is not None and m.group(1) == ' sealed_only=on so_mtr1=0 so_frames=0',
                      '%s: the v7 part ends %r' % (nm, (m.group(0) if m else l[l.find('own_echo='):][:90])))
        stop(A3, B3); time.sleep(0.5)   # (the dumps take nothing more once both nodes are gone)
        stop(*nbs); stop(stun)
        if 'SO6c' in WANT:
            kinds = {}; other = {}
            for h in HOMES:
                try: raw = open(os.path.join(OUT, 'dump-%d.bin' % h), 'rb').read()
                except OSError: raw = b''
                i = 0
                while i + 2 <= len(raw):
                    n = struct.unpack('!H', raw[i:i + 2])[0]; p = raw[i + 2:i + 2 + n]; i += 2 + n
                    if p[:4] == b'MTL3': k = 'MTL3'
                    elif p[:4] == b'MTR3': k = 'MTR3'
                    elif p[:1] == b'd': k = 'DHT'
                    elif len(p) >= 20 and p[4:8] == b'\x21\x12\xa4\x42' and (p[0] & 0xC0) == 0: k = 'STUN'
                    elif p == b'MTO1\x00\x00\x00\x00': k = 'opener'
                    else: k = 'other'; other[p[:6].hex()] = other.get(p[:6].hex(), 0) + 1
                    kinds[k] = kinds.get(k, 0) + 1
            total = sum(kinds.values())
            check('SO6c', total > 0 and kinds.get('MTL3', 0) > 0 and not other,
                  '%d datagrams at the two homes: MTL3 %d, MTR3 %d, DHT %d, STUN %d; openers (MTO1, not in row 374\'s list) %d; others %d%s'
                  % (total, kinds.get('MTL3', 0), kinds.get('MTR3', 0), kinds.get('DHT', 0), kinds.get('STUN', 0), kinds.get('opener', 0), kinds.get('other', 0),
                     (' (first bytes: %s)' % ', '.join('%s x%d' % kv for kv in sorted(other.items())[:6])) if other else ''))
    # ---------------------------------------------------------------- SO4 (9g.4's frames, 9g.6 case 3, SO-I3, SO-I4, SO-I5; 9g.1 (b))
    if 'SO4a' in WANT or 'SO4b' in WANT:
        kc, pkc = make_keys('so4c'); kn, pkn = make_keys('so4on'); kf, pkf = make_keys('so4off')
        pc = peers('so4c', [('so4on', pkn), ('so4off', pkf)]); pn = peers('so4on', [('so4c', pkc)]); pf = peers('so4off', [('so4c', pkc)])
        RN = node('so4on', 43733, 43743, kn, pn, ['s4on so4on so4c allow %d' % ECHO], sealed=True, env=V7ENV)
        RF = node('so4off', 43734, 43744, kf, pf, ['s4off so4off so4c allow %d' % ECHO], sealed=False, env=V7ENV)
        wait_for(lambda: 'START ' in out_text('so4on') and 'START ' in out_text('so4off'), 15)
        C = node('so4c', 43735, 43745, kc, pc, ['s4on so4c so4on map 127.0.0.1:43752=%d lz4' % ECHO, 's4off so4c so4off map 127.0.0.1:43753=%d lz4' % ECHO],
                 env=dict(V7ENV, MTL_TEST_SO_SEND_CARDS='1'))
        tn, _ = wait_for(lambda: up(sess(43743, 's4on')) and up(sess(43745, 's4on')), A.cap)
        tf, _ = wait_for(lambda: up(sess(43744, 's4off')) and up(sess(43745, 's4off')), A.cap)
        if 'SO4a' in WANT:
            check('SO4a', tn is not None, 'C and the option-on node up and sealed (%s s)' % tn)
            fr = lambda: num(sess(43743, 's4on'), 'so_frames')
            t1, _ = wait_for(lambda: fr() >= 2, 60)
            steps = []; last = fr(); t_last = None
            for _ in range(3):   # three changes seen: two spacings between them (never from a start)
                tc, nv = wait_for(lambda: fr() not in (last, -1), 30, every=0.2)
                if tc is None: steps.append(None); break
                tnow = time.time(); nv = fr(); steps.append((nv - last, None if t_last is None else round(tnow - t_last, 1))); last, t_last = nv, tnow
            good = len(steps) == 3 and all(s is not None and s[0] == 2 for s in steps) and all(12.0 <= s[1] <= 19.0 for s in steps[1:])
            check('SO4a', t1 is not None and good, 'so_frames rises by 2 each 15 s (timing: counts only after ten passes): steps (rise, seconds since the last) %s' % steps)
            st = ctl(43743, 'status'); rl = relays_line(43743); dl = dht_line(43743)
            check('SO4a', 'introducing its partners' not in st and num(dl, 'bad_hellos') == 0,
                  'the option-on node: "introducing its partners" %s, bad_hellos %d (SO-I3, SO-I4)' % ('introducing its partners' in st, num(dl, 'bad_hellos')))
            l = sess(43743, 's4on')
            check('SO4a', num(l, 'hs_bad') == 0 and num(l, 'mac1_bad') == 0 and num(l, 'plain_refused') == 0 and num(l, 'so_mtr1') == 0,
                  'the option-on node: hs_bad %d mac1_bad %d plain_refused %d so_mtr1 %d (SO-I4: only so_frames moved)' % (num(l, 'hs_bad'), num(l, 'mac1_bad'), num(l, 'plain_refused'), num(l, 'so_mtr1')))
            ok, what = stream(43752, 2 << 20); check('SO4a', ok, 'a stream C - option-on node intact: ' + what)
        if 'SO4b' in WANT:
            check('SO4b', tf is not None, 'C and the option-off node up and sealed (%s s)' % tf)
            ti, rl = wait_for(lambda: (lambda r: r if re.search(r'introducing its partners: names=2 introductions=([1-9]\d*)', r) else '')(relays_line(43744)), 60)
            m = re.search(r'introducing its partners: names=(\d+) introductions=(\d+)', rl or relays_line(43744))
            check('SO4b', ti is not None, 'the option-off node (9g.1 (b)): %s' % (m.group(0) if m else 'no "introducing its partners" in its status'))
            tb2, _ = wait_for(lambda: num(dht_line(43744), 'bad_hellos') > 0, 60)
            check('SO4b', tb2 is not None, 'the option-off node: the DHT line\'s bad_hellos %d (moved by an authenticated partner\'s F_INTRO)' % num(dht_line(43744), 'bad_hellos'))
            l = sess(43744, 's4off')
            check('SO4b', 'sealed_only' not in l and 'so_mtr1' not in l, 'the option-off node\'s session line holds no so_ words (9g.5)')
        st = ctl(43745, 'status'); dl = dht_line(43745)
        check('SO4b' if 'SO4b' in WANT else 'SO4a', 'introducing its partners' not in st and num(dl, 'bad_hellos') == 0,
              'C (the sender) says nothing new: "introducing its partners" %s, bad_hellos %d' % ('introducing its partners' in st, num(dl, 'bad_hellos')))
        stop(C, RN, RF)
    # ---------------------------------------------------------------- SO5 (9g.4's datagrams, 9g.6 case 5, SO-I4)
    if 'SO5' in WANT:
        kx, pkx = make_keys('so5x'); k5n, _ = make_keys('so5on'); k5f, _ = make_keys('so5off')
        p5 = peers('so5', [('so5x', pkx)])
        ENV5 = {'MTL_TEST_PUBLIC': '1', 'MTL_TEST': '1'}   # no router model: a stranger's datagrams reach the node (test_v7.py part 3)
        N5 = node('so5on', 43736, 43746, k5n, p5, ['s5on so5on so5x allow %d' % ECHO], sealed=True, env=ENV5)
        F5 = node('so5off', 43737, 43747, k5f, p5, ['s5off so5off so5x allow %d' % ECHO], sealed=False, env=ENV5)
        snd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); snd.bind(('127.0.0.1', SENDER)); snd.settimeout(0.2)
        def socks(nm):
            _, t = wait_for(lambda: (lambda x: x if re.search(r'first socket on UDP (\d+)', x) and re.search(r'DOOR2: a second socket on UDP (\d+)', x) else '')(out_text(nm)), 20)
            a = re.search(r'first socket on UDP (\d+)', t or ''); b = re.search(r'DOOR2: a second socket on UDP (\d+)', t or '')
            return (int(a.group(1)) if a else 0), (int(b.group(1)) if b else 0)
        def door2_in(cp):
            m = re.search(r'DOOR2 \S+ openers=\d+ in=(\d+)', ctl(cp, 'status')); return int(m.group(1)) if m else -1
        def replies(sec):
            got = []; t0 = time.time()
            while time.time() - t0 < sec:
                try: d, src = snd.recvfrom(4096); got.append((src, d[:8]))
                except socket.timeout: pass
                except OSError: pass
            return got
        def blast(first, door2):
            for i in range(20):
                p = (b'MTR1R', b'MTR1S', b'MTR1F')[i % 3] + os.urandom(32)
                snd.sendto(p, ('127.0.0.1', first if i < 10 else door2))
        for nm, cp, on in (('so5on', 43746, True), ('so5off', 43747, False)):
            first, door2 = socks(nm)
            l0 = sess(cp, 's5on' if on else 's5off'); d0 = door2_in(cp)
            if not first or not door2: check('SO5', False, '%s: its two sockets not named in its log (first %s, door2 %s)' % (nm, first, door2)); continue
            blast(first, door2)
            if on: tw, _ = wait_for(lambda: num(sess(cp, 's5on'), 'so_mtr1') >= 20, 10)
            else: tw, _ = wait_for(lambda: door2_in(cp) >= d0 + 10, 10)   # (the second door's ten seen: its count, the only one there is)
            rp = replies(2.0); l1 = sess(cp, 's5on' if on else 's5off')
            same = all(num(l1, k) == num(l0, k) for k in ('hs_bad', 'mac1_bad', 'plain_refused'))
            if on:
                check('SO5', num(l1, 'so_mtr1') == 20 and not rp and same,
                      'option on: so_mtr1 %d of 20 sent (the second door took %d), replies %d, hs_bad/mac1_bad/plain_refused unmoved %s'
                      % (num(l1, 'so_mtr1'), door2_in(cp) - d0, len(rp), same))
            else:
                check('SO5', tw is not None and 'so_mtr1' not in l1 and 'sealed_only' not in l1 and not rp and same,
                      'option off: the second door took %d, no so_ words %s, replies %d, hs_bad/mac1_bad/plain_refused unmoved %s (v7.0 as before)'
                      % (door2_in(cp) - d0, 'so_mtr1' not in l1, len(rp), same))
        snd.close(); stop(N5, F5)
    # ---------------------------------------------------------------- SO6a, SO6b (SO-I1's other half: the keyed tests with the option on)
    def rerun(tag, script, edits, cap):
        src = open(os.path.join(HERE, script), encoding='utf-8').read()
        for old, new in [('HERE = os.path.dirname(os.path.abspath(__file__))', 'HERE = %r' % HERE)] + edits:
            n = src.count(old)
            if n != 1: return None, '%s: its anchor %r found %d times (the test changed: SO6 to be brought up to it)' % (script, old[:70], n)
            src = src.replace(old, new, 1)
        d = os.path.join(OUT, 'so6-' + tag); os.makedirs(d, exist_ok=True)
        cp = os.path.join(d, 'so6_' + script); open(cp, 'w', encoding='utf-8').write(src)
        log = os.path.join(d, script.replace('.py', '.txt'))   # (its output to a file only: its "ALL PASS" never reaches this test's own output)
        with open(log, 'w') as fo:
            p = subprocess.Popen([sys.executable, '-u', cp, BIN], cwd=d, env=clean_env({'LINKTEST_OUT': d}), stdout=fo, stderr=subprocess.STDOUT,
                                 **({} if os.name == 'nt' else {'start_new_session': True}))
            trees.append(p)
            try: rc = p.wait(timeout=cap)
            except subprocess.TimeoutExpired: rc = 'timeout'; kill_tree(p)
        text = open(log, encoding='utf-8', errors='replace').read(); n_on = 0
        for r_, _, fs in os.walk(d):
            for f in fs:
                if f.endswith('.out'):
                    try: n_on += open(os.path.join(r_, f), encoding='utf-8', errors='replace').read().count(LINE_ON)
                    except OSError: pass
        return (rc, text, n_on), ''
    if 'SO6a' in WANT:
        res, why = rerun('v7', 'test_v7.py', [("sec = ['--keys', keys, '--peers', peers] if keys else", "sec = ['--keys', keys, '--peers', peers, '--sealed-only'] if keys else")], 1800)
        if res is None: check('SO6a', False, why)
        else:
            rc, text, n_on = res; fl = [l.strip() for l in text.splitlines() if l.startswith('FAIL')][:3]
            check('SO6a', 'ALL PASS' in text and n_on >= 2, 'test_v7.py with --sealed-only on every keyed node: exit %s, %s, %d SEALED-ONLY lines in its nodes\' logs%s'
                  % (rc, 'ALL PASS' if 'ALL PASS' in text else 'not ALL PASS', n_on, (': ' + ' | '.join(fl)) if fl else ''))
    if 'SO6b' in WANT:
        res, why = rerun('relay3', 'test_relay3.py', [("'--keys', kr, '--relay-serve',", "'--keys', kr, '--relay-serve', '--sealed-only',"),
                                                       ("'--keys', F(nm), '--peers', F('p' + nm)]", "'--keys', F(nm), '--peers', F('p' + nm), '--sealed-only']")], 1800)
        if res is None: check('SO6b', False, why)
        else:
            rc, text, n_on = res; fl = [l.strip() for l in text.splitlines() if l.startswith('FAIL')][:3]
            check('SO6b', 'ALL PASS' in text and n_on >= 4, 'test_relay3.py with --sealed-only on the relay and every node: exit %s, %s, %d SEALED-ONLY lines in its nodes\' logs%s'
                  % (rc, 'ALL PASS' if 'ALL PASS' in text else 'not ALL PASS', n_on, (': ' + ' | '.join(fl)) if fl else ''))
    print('SO6d NOT COVERED here: the whole emulation list once without the option is run_list.py\'s own run on v9.8zj (decision 216)', flush=True)
finally:
    for p in trees:
        if p.poll() is None: kill_tree(p)   # (a finished one's number may be another process's by now)
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok)
print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if RES and k == len(RES): print('ALL PASS', flush=True)
sys.exit(0 if RES and k == len(RES) else 1)
