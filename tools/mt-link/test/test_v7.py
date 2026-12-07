# mt-node v7's own tests (docs\link-security-spec.md section 8): two nodes with keys behind round 133's emulated home
# routers (MTL_ROUTER=1), with the fake DHT; A (pc7, map) and B (mac7, allow). MTL_TEST=1 turns on the attack hooks.
#   python test_v7.py [BIN] [--parts 123456]
#   1 up through the sealed channel (the DHT names per pair): both sealed, transfers both ways intact
#   2 attacks from A's side, each counted by B and nothing delivered: a sealed packet replayed; a byte changed (with a
#     counter not seen yet); a v6.5 hello in clear (S6); A's first message again (S3). A transfer after: intact
#   3 a stranger: C with its own key, not in B's peers, told B's address: B refuses its first message, no session
#   4 new keys every 5 s (MTL_REKEY_S) during a 25 s transfer: at least 3 rekeys, every byte in order, the longest gap
#     in what arrives under 100 ms after the first second
#   5 a control line with a name (hint): refused
#   6 the speed: 64 MB through v7 against the same through v6.5 (no keys): the time and the nodes' CPU
import socket, threading, time, os, subprocess, sys, hashlib, glob, re
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'v7-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
args = [a for i, a in enumerate(sys.argv[1:], 1) if not a.startswith('--') and sys.argv[i - 1] != '--parts']
BIN = args[0] if args else '../out/mt-node-v70.exe'
BIN_PLAIN = args[1] if len(args) > 1 else BIN
PARTS = sys.argv[sys.argv.index('--parts') + 1] if '--parts' in sys.argv else '123456'
procs = []
for f in glob.glob('k7_*') + glob.glob('p7_*') + glob.glob('s_v7*'): os.remove(f)
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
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
echo_srv(30791)
def make_keys(name):
    out = subprocess.run([BIN, '--make-keys', 'k7_' + name], capture_output=True, text=True).stdout
    m = re.search(r'public key ([0-9a-f]{64})', out); return m.group(1)
PK = {n: make_keys(n) for n in ('a', 'b', 'c')}
open('p7_a', 'w').write('mac7 %s\n' % PK['b'])
open('p7_b', 'w').write('pc7 %s\n' % PK['a'])
open('p7_c', 'w').write('mac7 %s\n' % PK['b'])   # C knows B's key; B does not know C's
open('s_v7plain', 'w').write('lab-secret-0123456789\n')
def node(name, binp, udp, ctl, seek, keys=None, peers=None, env_more=None, no_router=False):
    env = dict(os.environ); env.update({'MTL_ROUTER': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_TEST': '1'}); env.update(env_more or {}); env.pop('MTL_FIXED_PORT', None)
    if no_router: env.pop('MTL_ROUTER', None)
    sec = ['--keys', keys, '--peers', peers] if keys else ['--secret-file', 's_v7plain']
    p = subprocess.Popen([binp, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881'] + sec + ['--seek', seek],
                         stdout=open(name + '.out', 'w'), stderr=subprocess.STDOUT, env=env); procs.append(p); return p
def ctl(port, line):
    for i in range(50):
        try:
            s = socket.create_connection(('127.0.0.1', port)); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode().strip()
        except OSError: time.sleep(0.1)
    return ''
ok = True
def check(n, c, info=''):
    global ok; print(('PASS ' if c else 'FAIL ') + n, info, flush=True); ok = ok and c
def sess(port, name):
    for l in (ctl(port, 'status') or '').splitlines():
        if l.startswith('SESSION ' + name + ' '): return l
    return ''
def field(l, k):
    i = l.find(' ' + k + '='); return l[i + len(k) + 2:].split()[0] if i >= 0 else ''
def num(l, k):
    try: return int(field(l, k))
    except ValueError: return -1
def wait(port, name, pred, t=60):
    t0 = time.time()
    while time.time() - t0 < t:
        l = sess(port, name)
        if pred(l): return time.time() - t0, l
        time.sleep(0.2)
    return -1, sess(port, name)
def transfer(port, seconds, patience=20, gaps=False):
    c = socket.create_connection(('127.0.0.1', port)); c.settimeout(60)
    sent = bytearray(); got = bytearray(); arrivals = []
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d); arrivals.append(time.time())
    th = threading.Thread(target=rd); th.start()
    t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = hashlib.sha256(str(k).encode()).digest() * 128; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.005)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < patience: time.sleep(0.1)
    c.close(); th.join(2)
    gap = max([b - a for a, b in zip(arrivals, arrivals[1:]) if a > t0 + 1] or [0])
    return (sent, got, gap) if gaps else (sent, got)
def cpu_of(p):
    out = subprocess.run(['powershell', '-NoProfile', '-Command', '(Get-Process -Id %d).CPU' % p.pid], capture_output=True, text=True).stdout.strip()
    try: return float(out.replace(',', '.'))
    except ValueError: return -1.0
def pair(tag, ua, ub, ca, cb, mp, keyed=True, env_more=None):
    name = 'v7' + tag
    if keyed:
        B = node('V7B' + tag, BIN, ub, cb, '%s mac7 pc7 allow 30791' % name, 'k7_b', 'p7_b', env_more)
        time.sleep(0.7)
        A = node('V7A' + tag, BIN, ua, ca, '%s pc7 mac7 map 127.0.0.1:%d=30791 lz4' % (name, mp), 'k7_a', 'p7_a', env_more)
    else:
        B = node('V7B' + tag, BIN_PLAIN, ub, cb, '%s macp pcp allow 30791' % name)
        time.sleep(0.7)
        A = node('V7A' + tag, BIN_PLAIN, ua, ca, '%s pcp macp map 127.0.0.1:%d=30791 lz4' % (name, mp))
    dt, l = wait(ca, name, lambda l: ': up |' in l, 60)
    dt2, l2 = wait(cb, name, lambda l: ': up |' in l, 30)
    check('%s: both up%s' % (tag, ' and sealed' if keyed else ' (v6.5, no keys)'), dt >= 0 and dt2 >= 0 and (not keyed or ('sealed=yes' in l and 'sealed=yes' in l2)), '(%.1f s)' % dt)
    return A, B, name

open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    if '1' in PARTS:
        print('1. up through the sealed channel', flush=True)
        A, B, name = pair('1', 42101, 42102, 42201, 42202, 30811)
        sent, got = transfer(30811, 3); check('1: a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d of %d)' % (len(got), len(sent)))
        la = sess(42201, name); check('1: the status says v7, and nothing was dropped', 'v7=on' in la and num(la, 'sealed_drops') == 0, la[la.find('v7='):][:160])
        A.kill(); B.kill(); time.sleep(1)
    if '2' in PARTS:
        print('2. attacks from A\'s side on B', flush=True)
        A, B, name = pair('2', 42103, 42104, 42203, 42204, 30812)
        sent, got = transfer(30812, 2)
        lb0 = sess(42204, name)
        r1 = ctl(42203, 'debug v7 replay %s' % name); time.sleep(0.5); lb1 = sess(42204, name)
        check('2: a sealed packet replayed: dropped and counted', r1.startswith('OK') and num(lb1, 'replays') > num(lb0, 'replays'), '(replays %d -> %d)' % (num(lb0, 'replays'), num(lb1, 'replays')))
        r2 = ctl(42203, 'debug v7 flip %s' % name); time.sleep(0.5); lb2 = sess(42204, name)
        check('2: a byte changed: dropped and counted', r2.startswith('OK') and num(lb2, 'sealed_drops') > num(lb1, 'sealed_drops'), '(drops %d -> %d)' % (num(lb1, 'sealed_drops'), num(lb2, 'sealed_drops')))
        r3 = ctl(42203, 'debug v7 plain %s' % name); time.sleep(0.5); lb3 = sess(42204, name)
        check('2: a hello in clear: refused (S6)', r3.startswith('OK') and num(lb3, 'plain_refused') > num(lb2, 'plain_refused'), '(plain_refused %d -> %d)' % (num(lb2, 'plain_refused'), num(lb3, 'plain_refused')))
        # the first message the partner already accepted, sent again by whichever side began (round 194: a message never seen
        # before is not a replay, and taking it is right)
        att, vic = (42203, 42204) if ctl(42203, 'debug v7 reinit %s' % name).startswith('OK') else (42204, 42203)
        time.sleep(0.5); lv3 = sess(vic, name)
        r4 = ctl(att, 'debug v7 reinit %s' % name); time.sleep(0.5); lv4 = sess(vic, name)
        check('2: the accepted first message again: refused, no new keys (S3)', r4.startswith('OK') and num(lv4, 'replays') > num(lv3, 'replays') and num(lv4, 'rekeys') == num(lv3, 'rekeys'), '(from %s; %s; replays %d -> %d, rekeys %d -> %d)' % ('A' if att == 42203 else 'B', r4, num(lv3, 'replays'), num(lv4, 'replays'), num(lv3, 'rekeys'), num(lv4, 'rekeys')))
        sent, got = transfer(30812, 2); check('2: after the attacks a transfer arrives intact', bytes(sent) == bytes(got) and len(sent) > 50000, '(%d of %d)' % (len(got), len(sent)))
        A.kill(); B.kill(); time.sleep(1)
    if '3' in PARTS:
        print('3. a stranger (a key B does not list) told B\'s address', flush=True)
        # no emulated routers here: B's would drop C's packets before B saw them (a stranger B never wrote to), and what is
        # tested is that B refuses the KEY (round 194)
        B = node('V7B3', BIN, 42106, 42206, 'v73 mac7 pc7 allow 30791', 'k7_b', 'p7_b', no_router=True); time.sleep(1.5)
        C = node('V7C3', BIN, 42107, 42207, 'v73 pc7 mac7 map 127.0.0.1:30813=30791', 'k7_c', 'p7_c', no_router=True); time.sleep(1)
        # B's own socket: since v6 --udp is only the home network's hello port; the first socket is a free port (its log says)
        bp = re.search(r'first socket on UDP (\d+)', open('V7B3.out').read()); bport = bp.group(1) if bp else '42106'
        r = ctl(42207, 'hint v73 127.0.0.1:%s' % bport); time.sleep(8)
        lb = sess(42206, 'v73'); lc = sess(42207, 'v73')
        check('3: B refused the stranger: no session, its first messages counted bad', r.startswith('OK') and 'sealed=yes' not in lb and 'sealed=yes' not in lc and num(lb, 'hs_bad') > 0, '(hint %s; B: hs_bad=%d sealed=%s; C: sealed=%s)' % (r, num(lb, 'hs_bad'), field(lb, 'sealed'), field(lc, 'sealed')))
        B.kill(); C.kill(); time.sleep(1)
    if '4' in PARTS:
        print('4. new keys every 5 s during a 25 s transfer', flush=True)
        A, B, name = pair('4', 42108, 42109, 42208, 42209, 30814, env_more={'MTL_REKEY_S': '5'})
        k0 = num(sess(42208, name), 'rekeys')
        sent, got, gap = transfer(30814, 25, gaps=True)
        k1 = num(sess(42208, name), 'rekeys')
        check('4: at least 3 rekeys during it', k1 - k0 >= 3, '(%d -> %d)' % (k0, k1))
        check('4: every byte in order', bytes(sent) == bytes(got) and len(sent) > 1000000, '(%d of %d)' % (len(got), len(sent)))
        check('4: the longest gap under 100 ms', gap < 0.1, '(%.0f ms)' % (gap * 1000))
        A.kill(); B.kill(); time.sleep(1)
    if '5' in PARTS:
        print('5. a control line with a name', flush=True)
        S = node('V7S5', BIN, 42110, 42210, 'v75 pc7 mac7 map 127.0.0.1:30815=30791', 'k7_a', 'p7_a'); time.sleep(1)
        r = ctl(42210, 'hint v75 localhost:42102'); r2 = ctl(42210, 'hint v75 127.0.0.1:42102')
        check('5: a name refused, an address taken', 'bad address' in r and r2.startswith('OK'), '(%s / %s)' % (r, r2))
        S.kill(); time.sleep(0.5)
    if '6' in PARTS:
        print('6. the speed: 64 MB through v7 and through v6.5', flush=True)
        res = {}
        for keyed, tag, ports in ((True, '6k', (42111, 42112, 42211, 42212, 30816)), (False, '6p', (42113, 42114, 42213, 42214, 30817))):
            A, B, name = pair(tag, *ports, keyed=keyed)
            ca0, cb0 = cpu_of(A), cpu_of(B)
            blob = os.urandom(1 << 20); c = socket.create_connection(('127.0.0.1', ports[4])); c.settimeout(60); got = [0]
            def rd():
                while got[0] < 64 << 20:
                    try: d = c.recv(1 << 20)
                    except Exception: break
                    if not d: break
                    got[0] += len(d)
            th = threading.Thread(target=rd); th.start(); t0 = time.time()
            for i in range(64): c.sendall(blob)
            th.join(120); dt = time.time() - t0; c.close()
            res[tag] = (got[0], dt, cpu_of(A) - ca0 + cpu_of(B) - cb0)
            A.kill(); B.kill(); time.sleep(1)
        (gk, tk, ck), (gp, tp, cp) = res['6k'], res['6p']
        print('   v7: %.1f MB/s, CPU %.1f s; v6.5: %.1f MB/s, CPU %.1f s' % (gk / tk / 1e6, ck, gp / tp / 1e6, cp), flush=True)
        check('6: both carried all 64 MB both ways', gk == 64 << 20 and gp == 64 << 20)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
print('ALL PASS' if ok else 'SOME FAILED', flush=True)
