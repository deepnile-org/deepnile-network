# v6.1: (1) a side that starts over by itself while the other does not (60 s of silence one way only): both must end on
# a clean link, and a transfer after it must arrive (before v6.1 the link came "up" with the old packet numbers on one
# side and new ones on the other: nothing sent ever arrived);
# (2) ten old addresses of each partner in the DHT beside the live one: the two must still meet (before v6.1 only 4
# addresses were tried, and a node that has just started cannot tell which one is alive).
# Each node behind the home router of round 133 (MTL_ROUTER=1).
# (4) v6.2: a node started again whose first announce reaches nobody (the DHT deaf for its first 2.2 s) is still met
# within 30 s (before: after 60-80 s, the partner asking for the first name only).
# usage: python3 test_life.py [BINARY] [parts: 123 (the default), or 4 (its own fake DHT)]
import socket, threading, time, os, subprocess, sys, hashlib, hmac
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'life-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
import glob
for _f in glob.glob('s_*.partners'): os.remove(_f)   # v6.4: no partner remembered from an earlier run
BIN = sys.argv[1] if len(sys.argv) > 1 else './mt-node-v61-linux'
PARTS = sys.argv[2] if len(sys.argv) > 2 else '123'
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
echo_srv(30490)
SECRET = 'lab-secret-0123456789'
open('s_lab', 'w').write(SECRET + '\n')
procs = []
def node(name, udp, ctl, seek, extra_env=None):
    env = dict(os.environ); env.update({'MTL_ROUTER': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_TEST': '1'}); env.update(extra_env or {})   # (MTL_TEST: its testdrop, v9.6l's link-spec 14)
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881', '--secret-file', 's_lab', '--seek', seek],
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
ok = True
def check(n, c, info=''):
    global ok; print(('PASS ' if c else 'FAIL ') + n, info, flush=True); ok = ok and c
def sess(port, name):
    for l in (ctl(port, 'status') or '').splitlines():
        if l.startswith('SESSION ' + name + ' '): return l
    return ''
def line(port, word):
    for l in (ctl(port, 'status') or '').splitlines():
        if l.startswith(word): return l
    return ''
def wait(port, name, pred, t=60):
    t0 = time.time()
    while time.time() - t0 < t:
        l = sess(port, name)
        if pred(l): return time.time() - t0, l
        time.sleep(0.2)
    return -1, sess(port, name)
def transfer(port, seconds, patience=15):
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
    while len(got) < len(sent) and time.time() - t1 < patience: time.sleep(0.1)
    c.close(); th.join(2)
    return sent, got
def field(l, k):
    i = l.find(' ' + k + '='); return l[i + len(k) + 2:].split()[0] if i >= 0 else ''
def log_has(name, text): return text in open(name + '.out').read()
# the fake DHT: old addresses stored under a role's three names, as a node that had started there before would have
def benc(x):
    if isinstance(x, int): return b'i%de' % x
    if isinstance(x, bytes): return b'%d:%s' % (len(x), x)
    if isinstance(x, dict): return b'd' + b''.join(benc(k) + benc(v) for k, v in sorted(x.items())) + b'e'
def stale(role, ports):
    names = [hmac.new(SECRET.encode(), ('dht|' + role + ('|%d' % i if i else '')).encode(), hashlib.sha256).digest()[:20] for i in range(3)]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(1); n = 0
    for dp in (46881, 46882, 46883):
        tok = (b'127.0.0.1|' + str(dp).encode())[:20]
        for nm in names:
            for p in ports:
                s.sendto(benc({b't': b'zz', b'y': b'q', b'q': b'announce_peer', b'a': {b'id': b'S' * 20, b'info_hash': nm, b'port': p, b'token': tok}}), ('127.0.0.1', dp))
                try: s.recvfrom(2000); n += 1
                except OSError: pass
    s.close(); return n
open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht_deaf.py') if PARTS == '4' else os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    if '1' in PARTS:
        print('1. one side starts over by itself (it hears nothing for 60 s; the other side hears it all along)', flush=True)
        B = node('LB', 41642, 41742, 'life mac pc allow 30490')
        time.sleep(0.7)
        A = node('LA', 41641, 41741, 'life pc mac map 127.0.0.1:30592=30490 lz4')
        dt, l = wait(41741, 'life', lambda l: ': up |' in l and 'via=split' in l, 60)
        check('up, each to the other\'s second door', dt >= 0, '(%.1f s)' % dt)
        sent, got = transfer(30592, 3)
        check('a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
        fa = line(41741, 'PORTS').split('first=')[1].split()[0]
        ctl(41742, 'testdrop ' + fa); t0 = time.time(); print('   B drops everything from A at', time.strftime('%H:%M:%S'), flush=True)
        dt, l = wait(41742, 'life', lambda l: 'resets=1' in l, 80)
        check('B starts over by itself after its 60 s of silence', dt >= 0, '(%.1f s after the cut)' % (time.time() - t0))
        time.sleep(4)
        la = sess(41741, 'life')
        # v6.5 (docs\link-spec.md K1): A hears B but nothing progresses (B drops A), so after 60 s it may start over by itself
        # at the same moment as B, instead of after seeing B's new life; either way once (round 190)
        check('A starts over too (it saw B\'s new life, or v6.5: its own 60 s without progress), with no restart anywhere', 'resets=1' in la and (log_has('LA', 'the partner started over') or log_has('LA', 'without progress')), '(A: resets=%s; %s)' % (field(la, 'resets'), 'it saw B\'s new life' if log_has('LA', 'the partner started over') else 'its own 60 s without progress' if log_has('LA', 'without progress') else 'NEITHER'))
        ctl(41742, 'testdrop 0'); t1 = time.time(); print('   B hears A again at', time.strftime('%H:%M:%S'), flush=True)
        dt, l = wait(41741, 'life', lambda l: ': up |' in l and 'via=split' in l, 40)
        lb = sess(41742, 'life')
        check('up again on both sides', dt >= 0 and ': up |' in lb, '(%.1f s; A resets=%s, B resets=%s)' % (dt, field(l, 'resets'), field(lb, 'resets')))
        sent, got = transfer(30592, 3)
        check('a transfer after that arrives intact (the two count packets from the same start)', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d of %d bytes)' % (len(got), len(sent)))
        for p in (A, B): p.kill()
        time.sleep(1)
    for part, ports, what in (('2', list(range(1001, 1011)), 'low ports: the live one sorts first'), ('3', list(range(32001, 32011)), 'high ports: the live one is among "the others"')):
        if part not in PARTS: continue
        role_a, role_b = 'pc' + part, 'mac' + part
        print('%s. ten old addresses of each partner in the DHT (%s)' % (part, what), flush=True)
        n = stale(role_a, ports) + stale(role_b, ports)
        check('the old addresses are in the DHT', n == 2 * 3 * 3 * len(ports), '(%d stored)' % n)
        base = 41650 + int(part) * 4
        A = node('S%sA' % part, base, base + 100, 'old%s %s %s map 127.0.0.1:%d=30490 lz4' % (part, role_a, role_b, 30600 + int(part)))
        time.sleep(4)   # A has announced; B starts and sees A's live address beside the ten old ones, all at once
        B = node('S%sB' % part, base + 1, base + 101, 'old%s %s %s allow 30490' % (part, role_b, role_a))
        dt, l = wait(base + 100, 'old' + part, lambda l: ': up |' in l and 'via=split' in l, 60)
        lb = sess(base + 101, 'old' + part)
        check('they meet', dt >= 0 and ': up |' in lb, '(%.1f s after B\'s start; A: found=%s more=%s, B: found=%s more=%s)' % (dt, field(l, 'found'), field(l, 'more'), field(lb, 'found'), field(lb, 'more')))
        if dt >= 0:
            sent, got = transfer(30600 + int(part), 3)
            check('a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
        for p in (A, B): p.kill()
        time.sleep(1)
    if PARTS == '4':
        print('4. a node that has just started finds the DHT deaf for its first 2.2 s (its first announce reaches nobody)', flush=True)
        B = node('DB', 41672, 41772, 'deaf mac4 pc4 allow 30490')
        time.sleep(0.7)
        A = node('DA', 41671, 41771, 'deaf pc4 mac4 map 127.0.0.1:30604=30490 lz4')
        dt, l = wait(41771, 'deaf', lambda l: ': up |' in l and 'via=split' in l, 90)
        check('they meet', dt >= 0, '(%.1f s)' % dt)
        sent, got = transfer(30604, 3)
        check('a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
        time.sleep(3)
        B.kill(); time.sleep(2)
        B = node('DB2', 41674, 41774, 'deaf mac4 pc4 allow 30490'); t0 = time.time()
        dt, l = wait(41771, 'deaf', lambda l: ': up |' in l and 'via=split' in l and 'resets=0' not in l, 100)
        check('B started again on new ports: met again within 30 s', 0 <= dt < 30, '(%.1f s after its start)' % dt)
        if dt >= 0:
            sent, got = transfer(30604, 3)
            check('a transfer after that arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
        for nm in ('DB2', 'DA'):
            for ln in open(nm + '.out').read().splitlines():
                if 'announce' in ln or 'FOUND' in ln or 'RESET' in ln or 'UP ' in ln or 'QUIET' in ln: print('   %s: %s' % (nm, ln[:150]))
        for p in (A, B): p.kill()
finally:
    for p in procs: p.kill()
print('ALL PASS' if ok else 'SOME FAILED')
