# v5: two nodes that cannot reach each other (each drops the other's packets) meet through a third node that relays,
# found on the (fake) DHT; then a pair that was up directly loses the direct path in the middle of a transfer and moves
# to the relay without losing the stream.
import os
os.environ['MTL_FIXED_PORT'] = '1'   # v6: these tests name the nodes' UDP ports
import socket, threading, time, os, subprocess, sys, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'relay-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
import glob
for _f in glob.glob('s_*.partners'): os.remove(_f)   # v6.4: no partner remembered from an earlier run
BIN = os.environ.get('MTL_BIN', './mt-node-v6-linux')   # MTL_BIN: the build for this OS (13 Nov: Windows)
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
    def run():
        while True:
            c, _ = srv.accept()
            def h(c):
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
echo_srv(30470)
open('s_lab', 'w').write('lab-secret-0123456789\n'); open('s_friend', 'w').write('friend-secret-987654321\n')
procs = []
def node(name, udp, ctl, args, env_extra=None):
    env = dict(os.environ); env['MTL_TEST'] = '1'; env.update(env_extra or {})   # (MTL_TEST: its testdrop, v9.6l's link-spec 14)
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881'] + args,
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
    st = ctl(port, 'status') or ''
    for l in st.splitlines():
        if l.startswith('SESSION ' + name + ' '): return l
    return ''
def wait(port, name, pred, t=60):
    t0 = time.time()
    while time.time() - t0 < t:
        l = sess(port, name)
        if pred(l): return time.time() - t0, l
        time.sleep(0.2)
    return -1, sess(port, name)
def transfer(port, seconds, stop_at=None, action=None):
    c = socket.create_connection(('127.0.0.1', port)); c.settimeout(60)
    sent = bytearray(); got = bytearray(); gaps = []; last = [time.time()]; done = [False]
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            tn = time.time()
            if tn - last[0] > 0.5: gaps.append(round(tn - last[0], 2))
            last[0] = tn; got.extend(d)
    th = threading.Thread(target=rd); th.start()
    t0 = time.time(); k = 0; acted = False
    while time.time() - t0 < seconds:
        if action and not acted and time.time() - t0 > stop_at: action(); acted = True
        b = hashlib.sha256(str(k).encode()).digest() * 128; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.01)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < 30: time.sleep(0.1)
    c.close(); th.join(2)
    return sent, got, gaps
open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    # R: the friend's node (its own secret, its own partner elsewhere), and a relay
    R = node('R', 41510, 41710, ['--secret-file', 's_friend', '--relay-serve', '--seek', 'ft friend pc allow 30300'])
    time.sleep(1)
    # 1. A and B cannot reach each other at all
    B = node('B', 41512, 41712, ['--secret-file', 's_lab', '--seek', 'lab mac pc allow 30470'], {'MTL_DROP_FROM_PORTS': '41511'})
    A = node('A', 41511, 41711, ['--secret-file', 's_lab', '--seek', 'lab pc mac map 127.0.0.1:30570=30470 lz4'], {'MTL_DROP_FROM_PORTS': '41512'})
    dt, l = wait(41711, 'lab', lambda l: ': up |' in l, 90)
    check('up through the relay (A and B cannot reach each other)', dt >= 0 and 'via=relay' in l, f'({dt:.1f} s) {l[:60]}')
    sent, got, gaps = transfer(30570, 5)
    check('a transfer through the relay arrives intact', bytes(sent) == bytes(got), f'({len(sent)} bytes, gaps {gaps})')
    print(ctl(41710, 'status').splitlines()[2][:200])
    for p in (A, B): p.kill()
    time.sleep(1)
    # 2. up directly, then the direct path breaks in the middle of a transfer
    B = node('B2', 41514, 41714, ['--secret-file', 's_lab', '--seek', 'lab2 mac pc allow 30470'])
    A = node('A2', 41513, 41713, ['--secret-file', 's_lab', '--seek', 'lab2 pc mac map 127.0.0.1:30571=30470 lz4'])
    dt, l = wait(41713, 'lab2', lambda l: ': up |' in l, 90)
    check('up', dt >= 0, f'({dt:.1f} s, {"via=relay" if "via=relay" in l else "via=direct"})')
    dt2, l = wait(41713, 'lab2', lambda l: 'via=direct' in l and ': up |' in l, 40)
    _, l2 = wait(41714, 'lab2', lambda l: 'via=direct' in l and ': up |' in l, 10)
    check('on the direct way when it is open (both sides)', dt2 >= 0 and 'via=direct' in l2, f'({dt2:.1f} s more)')
    # the relay must be known and live on both before the cut
    t0 = time.time()
    while time.time() - t0 < 40 and not ('(live)' in (ctl(41713, 'status') or '') and '(live)' in (ctl(41714, 'status') or '')): time.sleep(0.5)
    check('both know a live relay', '(live)' in ctl(41713, 'status') and '(live)' in ctl(41714, 'status'), f'({time.time() - t0:.1f} s)')
    def cut():
        ctl(41713, 'testdrop 41514'); ctl(41714, 'testdrop 41513'); print('   cut at', time.strftime('%H:%M:%S'), flush=True)
    sent, got, gaps = transfer(30571, 20, 5, cut)
    l = sess(41713, 'lab2')
    check('the stream survives the cut (intact, no reset)', bytes(sent) == bytes(got) and 'resets=0' in l, f'({len(sent)} bytes, gaps {gaps})')
    check('the session moved to the relay', 'via=relay' in l, l[:80])
    # 3. the direct way opens again: back to it, the stream still running
    def heal():
        ctl(41713, 'testdrop 0'); ctl(41714, 'testdrop 0'); print('   healed at', time.strftime('%H:%M:%S'), flush=True)
    t_h = [0]
    def heal2(): heal(); t_h[0] = time.time()
    sent, got, gaps = transfer(30571, 15, 2, heal2)
    l = sess(41713, 'lab2'); l2 = sess(41714, 'lab2')
    check('back to direct on both sides, the stream intact, no reset', 'via=direct' in l and 'via=direct' in l2 and bytes(sent) == bytes(got) and 'resets=0' in l, f'({len(sent)} bytes, gaps {gaps})')
finally:
    for p in procs: p.kill()
print('ALL PASS' if ok else 'SOME FAILED')
