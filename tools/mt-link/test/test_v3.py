# mt-node v3 on one machine: two nodes find each other through a stand-in DHT, prove the secret, carry two services;
# a third with the wrong secret announces under the same name and must be ignored; a stream to a port that is not
# allowed is refused; the "mac" restarts and the "pc" gets it back; then the LAN broadcast alone (no DHT).
import socket, threading, time, os, hashlib, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'v3-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
BIN = './mt-node-linux'
def echo_srv(port, tag=b''):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
    def run():
        while True:
            c, _ = srv.accept()
            def h(c):
                if tag: c.sendall(tag)
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
echo_srv(30070); echo_srv(30071, b'CTL ')
open('s_good', 'w').write('lab-secret-0123456789\n'); open('s_bad', 'w').write('another-secret-xyz\n')
procs = []
def node(name, udp, ctl, secret, seek, dht='127.0.0.1:46881'):
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--secret-file', secret, '--dht-boot', dht, '--seek', seek],
                         stdout=open(name + '.out', 'a'), stderr=subprocess.STDOUT)
    procs.append(p); return p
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
def wait_up(port, t=40):
    t0 = time.time()
    while time.time() - t0 < t:
        if ': up |' in (ctl(port, 'status') or ''): return round(time.time() - t0, 1)
        time.sleep(0.2)
    return -1
def bulk(port, N):
    c = socket.create_connection(('127.0.0.1', port)); c.settimeout(30)
    data = os.urandom(N); h = hashlib.sha256(data).hexdigest(); out = []
    def rd():
        got = 0; hh = hashlib.sha256()
        while got < N:
            d = c.recv(1 << 20)
            if not d: break
            hh.update(d); got += len(d)
        out.append(hh.hexdigest())
    th = threading.Thread(target=rd); th.start(); t0 = time.time(); c.sendall(data); th.join(60); dt = time.time() - t0; c.close()
    return f'{N / dt / 1e6:.1f} MB/s intact={bool(out) and out[0] == h}'
for f in ('A.out', 'B.out', 'C.out', 'D.out', 'E.out', 'fake_dht.log'): open(f, 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
ok = True
def check(name, cond, info=''):
    global ok
    print(('PASS ' if cond else 'FAIL ') + name, info); ok = ok and cond
try:
    # C: the wrong secret, same role names, starts first so its address is in the DHT too
    # (its DHT name differs, the name comes from the secret: so it says hello straight to A's port on the broadcast)
    C = node('C', 41203, 41797, 's_bad', 'link mac pc allow 30070 lan 41201', dht='off')
    B = node('B', 41202, 41798, 's_good', 'link mac pc allow 30070,30071')
    A = node('A', 41201, 41799, 's_good', 'link pc mac map 127.0.0.1:30160=30070 map 127.0.0.1:30161=30071 map 127.0.0.1:30162=30072 lz4')
    t_up = wait_up(41799)
    check('A and B find each other on the DHT and go up', t_up > 0, f'({t_up} s)')
    stA = ctl(41799, 'status'); print(stA)
    check('A located B, not C', 'located=yes' in stA and ':41202 listen' in stA)
    check('A refused C\'s hellos (bad proof)', 'bad_hellos=0' not in stA)
    check('bulk through the RPC service', 'intact=True' in bulk(30160, 20 << 20), '')
    c = socket.create_connection(('127.0.0.1', 30161)); c.settimeout(5); c.sendall(b'hello'); got = b''
    while len(got) < 9:
        d = c.recv(100)
        if not d: break
        got += d
    c.close()
    check('the second service (control) on the same session', got == b'CTL hello', repr(got))
    c = socket.create_connection(('127.0.0.1', 30162)); c.settimeout(5)
    try: d = c.recv(100)
    except Exception as e: d = b'?'
    c.close()
    time.sleep(0.3)
    check('a port the Mac does not allow is refused', d == b'' and 'REFUSED' in open('B.out').read())
    # the Mac side restarts: the PC must see it, reset, and come back up
    B.kill(); B.wait(); time.sleep(1)
    B = node('B', 41202, 41798, 's_good', 'link mac pc allow 30070,30071')
    t2 = -1; t0 = time.time()
    while time.time() - t0 < 40:
        st = ctl(41799, 'status')
        if ': up |' in st and 'resets=0' not in st: t2 = round(time.time() - t0, 1); break
        time.sleep(0.2)
    check('after the Mac restarted, up again', t2 > 0, f'({t2} s)')
    check('bulk after the restart', 'intact=True' in bulk(30160, 5 << 20))
    for p in (A, B, C): p.kill(); p.wait()
    # the LAN alone: no DHT; both say hello on the broadcast to the other's port
    E = node('E', 41302, 41796, 's_good', 'lan2 mac pc allow 30070 lan 41301', dht='off')
    D = node('D', 41301, 41795, 's_good', 'lan2 pc mac map 127.0.0.1:30170=30070 lan 41302', dht='off')
    t3 = wait_up(41795, 20)
    check('two nodes on one LAN find each other by broadcast (no DHT)', t3 > 0, f'({t3} s)')
    if t3 > 0: check('bulk over the LAN-found link', 'intact=True' in bulk(30170, 5 << 20))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
print('fake DHT queries:', sum(1 for _ in open('fake_dht.log')), '| ro flag on all:', all('ro=1' in l for l in open('fake_dht.log')))
print('ALL PASS' if ok else 'SOME FAILED')
