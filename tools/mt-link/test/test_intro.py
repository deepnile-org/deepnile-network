# v6.3: the introducer. Three nodes: I introduces and passes nothing (--intro-serve, no secret, behind no router: the
# friend's lenient one); A and B each behind the home router of round 133 (MTL_ROUTER=1), found otherwise only through
# a slow DHT (fake_dht_slow.py: lookups of ~10 s; with v6.2 a node that starts again is met after ~14 s here).
#  1. A and B meet, both learn the introducer (from the DHT) and keep it in their cache files.
#  2. B starts again on new ports: met again within 3 s (the introducer told A at once), data passes; I passed nothing.
#  3. A starts again: the same.
#  4. A card for A made with the secret but sent from another address: B does not use it, the link stays up.
#  5. The introducer is gone: A starts again and is still met (through the DHT, slower).
# usage: python3 test_intro.py [BINARY]
import socket, threading, time, os, subprocess, sys, hashlib, hmac
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'intro-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
import glob
for _f in glob.glob('s_*.partners'): os.remove(_f)   # v6.4: no partner remembered from an earlier run
BIN = sys.argv[1] if len(sys.argv) > 1 else './mt-node-v63-linux'
os.environ.pop('MTL_FIXED_PORT', None)
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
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
echo_srv(30495)
SECRET = 'lab-secret-0123456789'
open('s_lab', 'w').write(SECRET + '\n')
for f in ('cache_A', 'cache_B'):
    if os.path.exists(f): os.remove(f)
procs = []
def node(name, udp, ctl, args, router=True):
    env = dict(os.environ); env.update({'MTL_TEST_PUBLIC': '1'})
    if router: env['MTL_ROUTER'] = '1'
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881'] + args,
                         stdout=open(name + '.out', 'w'), stderr=subprocess.STDOUT, env=env); procs.append(p); return p
def A_node(tag): return node('A' + tag, 41681, 41781, ['--secret-file', 's_lab', '--relay-cache', 'cache_A', '--seek', 'lab pc mac map 127.0.0.1:30605=30495 lz4'])
def B_node(tag): return node('B' + tag, 41682, 41782, ['--secret-file', 's_lab', '--relay-cache', 'cache_B', '--seek', 'lab mac pc allow 30495'])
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
def sess(port, name='lab'):
    for l in (ctl(port, 'status') or '').splitlines():
        if l.startswith('SESSION ' + name + ' '): return l
    return ''
def line(port, word):
    for l in (ctl(port, 'status') or '').splitlines():
        if l.startswith(word): return l
    return ''
def field(l, k):
    i = l.find(' ' + k + '='); return l[i + len(k) + 2:].split()[0] if i >= 0 else ''
def wait(port, pred, t=60):
    t0 = time.time()
    while time.time() - t0 < t:
        l = sess(port)
        if pred(l): return time.time() - t0, l
        time.sleep(0.1)
    return -1, sess(port)
def transfer(port, seconds):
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
    return sent, got
def up_split(l): return ': up |' in l and 'via=split' in l
def log_lines(name, words):
    return [l for l in open(name + '.out').read().splitlines() if any(w in l for w in words) and not l.startswith(('SESSION', 'RELAYS', 'DHT known'))]
open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht_slow.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    I = node('I', 41680, 41780, ['--intro-serve'], router=False)
    time.sleep(2)
    print('1. A and B meet and learn the introducer (through the slow DHT)', flush=True)
    B = B_node('1'); time.sleep(0.7); A = A_node('1')
    dt, l = wait(41781, up_split, 60)
    check('up, each to the other\'s second door', dt >= 0, '(%.1f s)' % dt)
    t0 = time.time()
    while time.time() - t0 < 60 and not ('introduces' in line(41781, 'RELAYS') and 'introduces' in line(41782, 'RELAYS')): time.sleep(0.5)
    check('both know the introducer (it introduces only)', 'introduces' in line(41781, 'RELAYS') and 'introduces' in line(41782, 'RELAYS'), '(%.1f s more)' % (time.time() - t0))
    time.sleep(1)
    check('both keep it in their cache files', os.path.exists('cache_A') and os.path.exists('cache_B') and '127.0.0.1:41680' in open('cache_A').read() and '127.0.0.1:41680' in open('cache_B').read())
    sent, got = transfer(30605, 3)
    check('a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
    time.sleep(3)
    for k, (who, mk, port_self, port_other) in enumerate((('B', B_node, 41782, 41781), ('A', A_node, 41781, 41782))):
        print('%d. %s starts again on new ports (the introducer in its cache file)' % (k + 2, who), flush=True)
        if who == 'B': B.kill()
        else: A.kill()
        time.sleep(0.3)
        old = field(sess(port_other), 'life')
        t0 = time.time(); p = mk(str(k + 2))
        if who == 'B': B = p
        else: A = p
        dt, l = wait(41781, lambda l: up_split(l) and field(l, 'life') != old, 30)
        check('met again within 3 s of its start', 0 <= dt < 3, '(%.2f s)' % dt)
        sent, got = transfer(30605, 3)
        check('a transfer after that arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
        for nm in (who + str(k + 2), ('A' if who == 'B' else 'B') + '1'):
            for ln in log_lines(nm, ('INTRO', 'RELAY ', 'RESET', 'UP ', 'START'))[-6:]: print('   %s: %s' % (nm, ln[:160]))
        time.sleep(3)
    li = line(41780, 'RELAYS')
    check('the introducer passed no packet', ' passed=0 ' in li and 'introductions=' in li and field(li, 'introductions') not in ('', '0'), '(%s)' % li[li.find('serving'):][:110])
    print('4. a card for A, made with the secret, sent from another address', flush=True)
    def nid(role): return hmac.new(SECRET.encode(), ('MTR1 id|' + role).encode(), hashlib.sha256).digest()[:16]
    fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); fake.bind(('127.0.0.1', 0))
    first = socket.inet_aton('127.0.0.1') + (41999).to_bytes(2, 'big'); door2 = socket.inet_aton('127.0.0.1') + (41998).to_bytes(2, 'big')
    c = nid('pc') + nid('mac') + first + door2
    c += hmac.new(SECRET.encode(), b'MTR1 intro|' + c, hashlib.sha256).digest()[:16]
    before = len(log_lines('B2', ('INTRO',)))
    for i in range(3): fake.sendto(b'MTR1S' + bytes([1]) + c, ('127.0.0.1', 41680)); time.sleep(0.3)
    time.sleep(1)
    rej = [x for x in log_lines('B2', ('INTRO',))[before:] if 'not used' in x]
    l = sess(41782)
    check('B does not use it (the introducer saw it elsewhere)', len(rej) >= 1 and up_split(l) and 'door2=127.0.0.1:41998' not in l, '(%s)' % (rej[0][9:120] if rej else 'no line'))
    sent, got = transfer(30605, 2)
    check('the link is still up and carries data', bytes(sent) == bytes(got) and len(sent) > 50000, '(%d bytes)' % len(sent))
    time.sleep(16)   # A registers again (every 15 s), the introducer has its true card again
    print('5. the introducer is gone; A starts again', flush=True)
    I.kill(); time.sleep(0.5)
    A.kill(); time.sleep(0.3)
    old = field(sess(41782), 'life')
    A = A_node('5')
    dt, l = wait(41781, lambda l: up_split(l) and field(l, 'life') != old, 90)
    check('still met (through the DHT, slower)', dt >= 0, '(%.1f s)' % dt)
    if dt >= 0:
        sent, got = transfer(30605, 2)
        check('a transfer after that arrives intact', bytes(sent) == bytes(got) and len(sent) > 50000, '(%d bytes)' % len(sent))
finally:
    for p in procs: p.kill()
print('ALL PASS' if ok else 'SOME FAILED')
