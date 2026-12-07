# v6: two nodes, each behind the home router of round 133 (MTL_ROUTER=1: the first packet of a pair decides; theirs
# first = our packets to them are lost), found through the (fake) DHT.
#   legacy: both with MTL_NO_SPLIT=1 (v5's way): the link must NOT come up (one side hears, the other is not heard);
#   split:  v6: up, a transfer both ways intact, each node's router ate nothing on the split pairs;
#   then one node restarts (new sockets), and they meet again.
# usage: python3 test_split.py [delay_ms] [slow|-] [keys]   (an emulated line of delay_ms each way on both nodes)
#   keys (v7, round 197b): every node with its own key and the other's public key (--keys/--peers), no shared secret;
#   the links must also be sealed. v7.0 failed it as the PC and the Mac did: message 2 went only to the first
#   message's source, which these routers do not bring back; v7.1 carries the second doors inside the handshake.
import socket, threading, time, os, subprocess, sys, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'split-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
import glob
for _f in glob.glob('s_*.partners'): os.remove(_f)   # v6.4: no partner remembered from an earlier run
BIN = os.environ.get('MTL_BIN', './mt-node-v6-linux')   # MTL_BIN: the build for this OS (13 Nov: Windows)
DELAY = float(sys.argv[1]) if len(sys.argv) > 1 else 0
SLOW = len(sys.argv) > 2 and sys.argv[2] == 'slow'   # a DHT whose lookups take ~10 s (longer than the pause between two)
KEYS = 'keys' in sys.argv[3:]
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
                    c.sendall(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
echo_srv(30480)
open('s_lab', 'w').write('lab-secret-0123456789\n')
if KEYS:   # v7: a key a role, made by the binary itself; each peers file holds the other's public key
    pub = {}
    for role in ('pc', 'mac'):
        for f in ('k_' + role, 'p_' + role):
            if os.path.exists(f): os.remove(f)
        out = subprocess.run([BIN, '--make-keys', 'k_' + role], capture_output=True, text=True).stdout
        pub[role] = out.split('public key ')[1].split()[0]
    open('p_pc', 'w').write('mac %s\n' % pub['mac']); open('p_mac', 'w').write('pc %s\n' % pub['pc'])
def auth(seek):   # the secret, or (keys) this role's key and peers file
    role = seek.split()[1]
    return ['--keys', 'k_' + role, '--peers', 'p_' + role] if KEYS else ['--secret-file', 's_lab']
procs = []
def node(name, udp, ctl, seek, extra_env=None, dht=True):
    env = dict(os.environ); env.update({'MTL_ROUTER': '1', 'MTL_TEST_PUBLIC': '1'}); env.update(extra_env or {})
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881' if dht else 'off'] + auth(seek) + ['--seek', seek],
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
    while len(got) < len(sent) and time.time() - t1 < 30: time.sleep(0.1)
    c.close(); th.join(2)
    return sent, got
def shape(port):
    if DELAY > 0: ctl(port, 'shape 0 %g 0 %g' % (DELAY, DELAY))
open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht_slow.py') if SLOW else os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    # 1. the old way behind such routers: one side knows the other first and knocks for 3 s before the other does
    def pair(tag, env, pa, pb, ca, cb, lp):
        B = node(tag + 'B', pb, cb, 'old mac pc allow 30480', env, dht=False)
        A = node(tag + 'A', pa, ca, 'old pc mac map 127.0.0.1:%d=30480 lz4' % lp, env, dht=False)
        shape(ca); shape(cb); time.sleep(0.5)
        fa = int(line(ca, 'PORTS').split('first=')[1].split()[0]); fb = int(line(cb, 'PORTS').split('first=')[1].split()[0])   # (the first sockets are on free ports)
        ctl(ca, 'hint old 127.0.0.1:%d' % fb); time.sleep(3); ctl(cb, 'hint old 127.0.0.1:%d' % fa)
        return A, B
    A, B = pair('L', {'MTL_NO_SPLIT': '1'}, 41621, 41622, 41721, 41722, 30581)
    dt, l = wait(41721, 'old', lambda l: ': up |' in l, 25)
    la = sess(41721, 'old'); lb = sess(41722, 'old')
    one_way = ('hear_them=yes' in la) != ('hear_them=yes' in lb)
    check('the old way does NOT come up behind these routers (as between the homes)', dt < 0, '(A: %s / B: %s; %s)' % (la.split('|')[1].strip()[:38], lb.split('|')[1].strip()[:38], 'one hears, the other is not heard' if one_way else 'not the one-way picture'))
    print('   ', line(41721, 'DOOR2')[:120]); print('   ', line(41722, 'DOOR2')[:120])
    for p in (A, B): p.kill()
    time.sleep(1)
    # 1b. the same order of events with v6
    A, B = pair('H', {}, 41631, 41632, 41731, 41732, 30591)
    dt, l = wait(41731, 'old', lambda l: ': up |' in l, 25)
    lb = sess(41732, 'old')
    if KEYS:   # (round 205b: the nominated paths may come a fraction of a second after v6's 'up': up to 5 s for both, as the data
               # flows by v6's way meanwhile; checking at the very instant was the test's own race, 4 of 11 runs)
        t1 = time.time()
        while time.time() - t1 < 5 and (' nom=none' in l or ' nom=none' in lb): time.sleep(0.2); l = sess(41731, 'old'); lb = sess(41732, 'old')
    if KEYS:   # v8 (round 205): with keys the nominated path carries the data, chosen by checks (on one machine the host path
               # to this PC's own LAN address wins, as P-I6 wants); v6's via label is no longer the data's path
        check('v8, the same order of events: up, sealed, a path nominated on both sides', dt >= 0 and 'sealed=yes' in l and ' nom=none' not in l and ' nom=none' not in lb, '(%.1f s after the first knock)' % (dt + 3.5))
    else: check('v6, the same order of events: up, both to the other\'s second door', dt >= 0 and 'via=split' in l and 'via=split' in lb, '(%.1f s after the first knock)' % (dt + 3.5))
    sent, got = transfer(30591, 4)
    check('a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
    print('   ', line(41731, 'DOOR2')[:120]); print('   ', line(41732, 'DOOR2')[:120])
    for p in (A, B): p.kill()
    time.sleep(1)
    # 2. v6, found through the DHT
    B = node('SB', 41624, 41724, 'lab mac pc allow 30480')
    time.sleep(0.7)
    A = node('SA', 41623, 41723, 'lab pc mac map 127.0.0.1:30582=30480 lz4')
    shape(41723); shape(41724)
    dt, l = wait(41723, 'lab', lambda l: ': up |' in l, 60)
    check('v6 comes up', dt >= 0, '(%.1f s) %s' % (dt, l[l.find('via='):l.find('via=') + 50] if 'via=' in l else l[:80]))
    if KEYS: check('v7: both sides sealed', 'sealed=yes' in l and 'sealed=yes' in sess(41724, 'lab'), '(%s)' % (l[l.find('v7='):l.find('v7=') + 80] if 'v7=' in l else ''))
    lb = sess(41724, 'lab')
    check('both send to the other\'s second door', 'via=split' in l and 'via=split' in lb)
    sent, got = transfer(30582, 6)
    check('a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
    print('   ', line(41723, 'DOOR2')[:120]); print('   ', line(41724, 'DOOR2')[:120])
    # 3. the expose side restarts (new sockets, a new second door)
    B.kill(); time.sleep(2)
    B = node('SB2', 41626, 41726, 'lab mac pc allow 30480'); shape(41726)
    t0 = time.time(); dt, l = wait(41723, 'lab', lambda l: ': up |' in l and 'resets=0' not in l, 120)
    check('after the partner restarted on new ports: up again', dt >= 0, '(%.1f s) %s' % (dt, l[l.find('via='):l.find('via=') + 50] if 'via=' in l else l[:80]))
    sent, got = transfer(30582, 4)
    check('a transfer after that arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
    # 4. the listen side restarts
    A.kill(); time.sleep(2)
    A = node('SA2', 41627, 41727, 'lab pc mac map 127.0.0.1:30583=30480 lz4'); shape(41727)
    dt, l = wait(41727, 'lab', lambda l: ': up |' in l, 120)
    check('after this side restarted on new ports: up again', dt >= 0, '(%.1f s) %s' % (dt, l[l.find('via='):l.find('via=') + 50] if 'via=' in l else l[:80]))
    sent, got = transfer(30583, 4)
    check('a transfer after that arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d bytes)' % len(sent))
    print('   ', line(41727, 'DOOR2')[:120]); print('   ', line(41726, 'DOOR2')[:120])
finally:
    for p in procs: p.kill()
print('ALL PASS' if ok else 'SOME FAILED')
