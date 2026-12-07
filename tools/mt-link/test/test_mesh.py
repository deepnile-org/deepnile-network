# v6.4: every node introduces its partners to each other by itself. Three nodes, one secret, each seeking the other
# two, each on its own address: P and M behind the home router of round 133 (MTL_ROUTER=1), F behind a lenient router
# (MTL_ROUTER=2: in from any port of an address it has sent to), keeping its first port (MTL_FIXED_PORT=1), as the
# friend's node does. The DHT is slow (lookups of ~10 s: fake_dht_slow.py), so what the DHT alone gives is ~15 s.
#  1. The three meet (DHT) and write where their partners are.
#  2. M is killed and started again (new ports): F answers its hello at once (M remembered where F was; F's router
#     lets it in), then F tells P and M where the other is: P and M are up again within 2 s. Nothing of P-M's data
#     ever passes through F.
#  3. P killed and started again: the same.
#  4. F killed and started again (its first port kept): P and M take its hello at once (their second doors are still
#     open for that address): up within 2 s.
#  5. M is stopped politely ("quit"): P and F know within 0.5 s (BYE), not after 3 s of silence. M starts: up within 2 s.
#  6. Two nodes that never met and have no DHT at all (A, B), each linked to C (open, found by a hint): C introduces
#     them, and A-B is up within 2 s of both links to C.
#  7. An old node (v6.3) and a new one still meet and carry data.
#  8. (with the argument "fresh") F started again on NEW ports: nobody can be told at once; they meet through the DHT.
# usage: python3 test_mesh.py [BINARY] [fresh]
import socket, threading, time, os, subprocess, sys, hashlib, glob
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'mesh-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
BIN = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1] == 'fresh' else './mt-node-v64-linux'
FRESH = 'fresh' in sys.argv
OLD = os.environ.get('MTL_OLD_BIN', './mt-node-v63-linux')   # MTL_OLD_BIN: the v6.3 build for this OS
os.environ.pop('MTL_FIXED_PORT', None)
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
                    try: c.sendall(d)
                    except OSError: break
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
echo_srv(30496)
for s in ('s_mesh', 's_mesh2', 's_mesh3'): open(s, 'w').write(s + '-secret-0123456789\n')
for f in glob.glob('s_mesh*.partners') + glob.glob('s_mesh*.relays'): os.remove(f)
procs = []
def node(name, ip, udp, ctl, secret, seeks, router, fixed=False, dht=True, binary=None):
    env = dict(os.environ); env['MTL_TEST_PUBLIC'] = '1'
    if router: env['MTL_ROUTER'] = str(router)
    if fixed: env['MTL_FIXED_PORT'] = '1'
    a = [binary or BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881' if dht else 'off', '--secret-file', secret]
    if (binary or BIN) != OLD: a += ['--bind', ip, '--relay-cache', 'off']
    for s in seeks: a += ['--seek', s]
    p = subprocess.Popen(a, stdout=open(name + '.out', 'w'), stderr=subprocess.STDOUT, env=env); procs.append(p); return p
def ctl(port, line):
    for i in range(50):
        try:
            s = socket.create_connection(('127.0.0.1', port)); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode().strip()
        except OSError: time.sleep(0.05)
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
def up(l): return ': up |' in l and 'via=split' in l
def peer_life(l): return field(l, 'life').split('/')[-1]
def wait(port, name, pred, t=60):
    t0 = time.time()
    while time.time() - t0 < t:
        l = sess(port, name)
        if pred(l): return time.time() - t0, l
        time.sleep(0.05)
    return -1, sess(port, name)
def transfer(port, seconds=2):
    c = socket.create_connection(('127.0.0.1', port)); c.settimeout(60)
    sent = bytearray(); got = bytearray()
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start()
    t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = hashlib.sha256(str(k).encode()).digest() * 128; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.01)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < 15: time.sleep(0.1)
    c.close(); th.join(2)
    return bytes(sent) == bytes(got) and len(sent) > 50000, len(sent)
def log_has(name, text): return text in open(name + '.out').read()
def bytes_of(port, names): return [(field(sess(port, n), 'out'), field(sess(port, n), 'in')) for n in names]
P_SEEKS = ['pm pc mac map 127.0.0.1:30621=30496 lz4', 'pf pc friend map 127.0.0.1:30622=30496 lz4']
M_SEEKS = ['pm mac pc allow 30496', 'mf mac friend map 127.0.0.1:30623=30496 lz4']
F_SEEKS = ['pf friend pc allow 30496', 'mf friend mac allow 30496']
def P_node(tag): return node('P' + tag, '127.0.0.2', 41691, 41791, 's_mesh', P_SEEKS, 1)
def M_node(tag): return node('M' + tag, '127.0.0.3', 41692, 41792, 's_mesh', M_SEEKS, 1)
def F_node(tag, fixed=True): return node('F' + tag, '127.0.0.4', 41693, 41793, 's_mesh', F_SEEKS, 2, fixed=fixed)
open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht_slow.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    print('1. three nodes meet (the slow DHT) and remember each other', flush=True)
    F = F_node('1'); M = M_node('1'); P = P_node('1')
    t0 = time.time()
    while time.time() - t0 < 90 and not (up(sess(41791, 'pm')) and up(sess(41791, 'pf')) and up(sess(41792, 'mf')) and up(sess(41792, 'pm')) and up(sess(41793, 'pf')) and up(sess(41793, 'mf'))): time.sleep(0.3)
    check('the three links are up, each to the other\'s second door', up(sess(41791, 'pm')) and up(sess(41791, 'pf')) and up(sess(41792, 'mf')), '(%.1f s)' % (time.time() - t0))
    r = [transfer(30621), transfer(30622), transfer(30623)]
    check('data passes on the three links', all(x[0] for x in r), '(%s bytes)' % ' '.join(str(x[1]) for x in r))
    time.sleep(7)
    cf = sorted(glob.glob('s_mesh.*.partners'))
    check('each wrote where its two partners are', len(cf) == 3 and all(len(open(f).read().splitlines()) == 2 for f in cf), '(%s)' % ' '.join(cf))
    fb0 = bytes_of(41793, ['pf', 'mf'])
    def restart(who, mk, tag, own_ctl, links):
        # links: (control port of the node that stayed, its session name, the restarted node's session name)
        old = {l: peer_life(sess(l[0], l[1])) for l in links}
        t0 = time.time(); p = mk(tag); res = []
        for l in links:
            dt, ln = wait(l[0], l[1], lambda x, l=l: up(x) and peer_life(x) != old[l], 40)
            dt2, _ = wait(own_ctl, l[2], up, 5)
            res.append(time.time() - t0 if dt >= 0 and dt2 >= 0 else -1)
        return p, res
    print('2. M is killed and started again on new ports', flush=True)
    M.kill(); time.sleep(0.3)
    M, res = restart('M', M_node, '2', 41792, [(41793, 'mf', 'mf'), (41791, 'pm', 'pm')])
    check('F and M are up again within 2 s (M remembered where F was)', 0 <= res[0] < 2, '(%.2f s)' % res[0])
    check('P and M are up again within 2 s (F introduced them)', 0 <= res[1] < 2, '(%.2f s)' % res[1])
    check('the logs say how', log_has('M2', 'CACHE mf') and log_has('P1', 'INTRO pm'), '')
    r = transfer(30621); check('data passes between P and M', r[0], '(%d bytes)' % r[1])
    fb1 = bytes_of(41793, ['pf', 'mf'])
    check('nothing of it passed through F', fb1 == fb0, '(F\'s own bytes before %s, after %s)' % (fb0, fb1))
    time.sleep(6)
    print('3. P is killed and started again on new ports', flush=True)
    P.kill(); time.sleep(0.3)
    P, res = restart('P', P_node, '3', 41791, [(41793, 'pf', 'pf'), (41792, 'pm', 'pm')])
    check('F and P are up again within 2 s', 0 <= res[0] < 2, '(%.2f s)' % res[0])
    check('M and P are up again within 2 s (F introduced them)', 0 <= res[1] < 2, '(%.2f s)' % res[1])
    r = transfer(30621); check('data passes between P and M', r[0], '(%d bytes)' % r[1])
    time.sleep(6)
    print('4. F is killed and started again (its first port kept, a new second door)', flush=True)
    F.kill(); time.sleep(0.3)
    F, res = restart('F', F_node, '4', 41793, [(41791, 'pf', 'pf'), (41792, 'mf', 'mf')])
    check('P and F are up again within 2 s', 0 <= res[0] < 2, '(%.2f s)' % res[0])
    check('M and F are up again within 2 s', 0 <= res[1] < 2, '(%.2f s)' % res[1])
    r = [transfer(30622), transfer(30623)]; check('data passes on both', all(x[0] for x in r), '')
    time.sleep(6)
    print('5. M is stopped politely', flush=True)
    t0 = time.time(); ctl(41792, 'quit')
    dt1, _ = wait(41791, 'pm', lambda x: ': up |' not in x, 5); dt2, _ = wait(41793, 'mf', lambda x: ': up |' not in x, 5)
    check('P and F know within 0.5 s', 0 <= dt1 < 0.5 and 0 <= dt2 < 0.5 and log_has('P3', 'BYE pm') and log_has('F4', 'BYE mf'), '(%.2f s, %.2f s)' % (dt1, dt2))
    time.sleep(1); check('M has stopped by itself', M.poll() is not None, '')
    M, res = restart('M', M_node, '5', 41792, [(41793, 'mf', 'mf'), (41791, 'pm', 'pm')])
    check('M starts: both links up within 2 s', 0 <= res[0] < 2 and 0 <= res[1] < 2, '(%.2f s, %.2f s)' % (res[0], res[1]))
    r = transfer(30621); check('data passes between P and M', r[0], '(%d bytes)' % r[1])
    if FRESH:
        time.sleep(6)
        print('8. F is killed and started again on NEW ports (no node can be told where it is at once)', flush=True)
        F.kill(); time.sleep(0.3)
        F, res = restart('F', lambda tag: F_node(tag, fixed=False), '8', 41793, [(41791, 'pf', 'pf'), (41792, 'mf', 'mf')])
        check('they still meet (through the DHT)', res[0] >= 0 and res[1] >= 0, '(%.1f s, %.1f s)' % (res[0], res[1]))
    for p in (P, M, F): p.kill()
    time.sleep(0.5)
    print('6. two nodes that never met, no DHT: a common partner introduces them', flush=True)
    C = node('C6', '127.0.0.7', 41696, 41796, 's_mesh2', ['ac c a allow 30496', 'bc c b allow 30496'], 0, fixed=True, dht=False)
    A = node('A6', '127.0.0.5', 41694, 41794, 's_mesh2', ['ab a b map 127.0.0.1:30624=30496 lz4', 'ac a c map 127.0.0.1:30625=30496 lz4'], 1, dht=False)
    B = node('B6', '127.0.0.6', 41695, 41795, 's_mesh2', ['ab b a allow 30496', 'bc b c map 127.0.0.1:30626=30496 lz4'], 1, dht=False)
    time.sleep(0.5); ctl(41794, 'hint ac 127.0.0.7:41696'); ctl(41795, 'hint bc 127.0.0.7:41696'); t0 = time.time()
    d1, _ = wait(41794, 'ac', up, 20); d2, _ = wait(41795, 'bc', up, 20); t_links = time.time() - t0
    check('A and B each reach C (told where it is)', d1 >= 0 and d2 >= 0, '(both after %.2f s)' % t_links)
    d3, l = wait(41794, 'ab', up, 20); t_ab = time.time() - t0
    check('A and B are up within 2 s of that, with no DHT and no address given', d3 >= 0 and t_ab - t_links < 2, '(%.2f s later)' % (t_ab - t_links))
    r = transfer(30624); check('data passes between A and B', r[0], '(%d bytes)' % r[1])
    check('nothing of it passed through C', field(sess(41796, 'ac'), 'out') == '0' and field(sess(41796, 'bc'), 'out') == '0', '(%s)' % ctl(41796, 'status').split('RELAYS')[1].splitlines()[0][:110])
    for p in (A, B, C): p.kill()
    time.sleep(0.5)
    if os.path.exists(OLD):
        print('7. an old node (v6.3) and a new one', flush=True)
        O = node('O7', '', 41697, 41797, 's_mesh3', ['on mac pc allow 30496'], 1, binary=OLD)
        N = node('N7', '127.0.0.1', 41698, 41798, 's_mesh3', ['on pc mac map 127.0.0.1:30627=30496 lz4'], 1)
        d, l = wait(41798, 'on', up, 60)
        check('they meet', d >= 0, '(%.1f s)' % d)
        r = transfer(30627); check('data passes', r[0], '(%d bytes)' % r[1])
        ctl(41798, 'quit'); time.sleep(1)
        check('the old one is still running after the new one\'s goodbye', O.poll() is None, '')
finally:
    for p in procs: p.kill()
print('ALL PASS' if ok else 'SOME FAILED')
