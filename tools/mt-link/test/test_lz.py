# compressible data through two v3 nodes with lz4 (the bulk test in test_v3 used random bytes: nothing to compress)
import socket, threading, time, os, hashlib, subprocess, sys, random, struct
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'lz-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
BIN = sys.argv[1] if len(sys.argv) > 1 else './mt-node-linux'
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
echo_srv(30270)
open('s_good', 'w').write('lab-secret-0123456789\n')
procs = []
def node(name, udp, ctl, seek):
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--secret-file', 's_good', '--dht-boot', 'off', '--seek', seek],
                         stdout=open(name + '.out', 'w'), stderr=subprocess.STDOUT); procs.append(p); return p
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
def make(N, seed):
    rnd = random.Random(seed); out = bytearray()
    base = [bytes(rnd.getrandbits(8) for _ in range(4096)) for _ in range(8)]
    while len(out) < N:
        k = rnd.random()
        if k < 0.3: out += bytes(rnd.randint(1, 20000))                      # zeros
        elif k < 0.6: b = bytearray(rnd.choice(base)); b[rnd.randrange(4096)] ^= 0xff; out += b   # near-repeats (cross-block matches)
        elif k < 0.8: out += struct.pack('<%df' % 1000, *[rnd.gauss(0, 1) for _ in range(1000)])  # floats
        else: out += os.urandom(rnd.randint(1, 30000))
    return bytes(out[:N])
def bulk(port, data, chunk_max):
    c = socket.create_connection(('127.0.0.1', port)); c.settimeout(60); N = len(data); got = bytearray()
    def rd():
        while len(got) < N:
            d = c.recv(1 << 20)
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); rnd = random.Random(7); o = 0
    while o < N:   # uneven writes, like an RPC client's
        k = rnd.randint(1, chunk_max); c.sendall(data[o:o + k]); o += k
    th.join(90); c.close()
    return len(got) == N and bytes(got) == data, len(got)
try:
    B = node('LB', 41402, 41898, 'lz mac pc allow 30270 lan 41401')
    A = node('LA', 41401, 41899, 'lz pc mac map 127.0.0.1:30370=30270 lan 41402 lz4')
    t0 = time.time()
    while time.time() - t0 < 20 and ': up |' not in (ctl(41899, 'status') or ''): time.sleep(0.2)
    print('up' if ': up |' in ctl(41899, 'status') else 'NOT UP')
    ok_all = True
    for i, (N, cm) in enumerate([(5 << 20, 200), (20 << 20, 70000), (40 << 20, 300000)]):
        d = make(N, i); ok, n = bulk(30370, d, cm); ok_all &= ok
        print(f'{N >> 20} MB, writes up to {cm}: intact={ok} ({n} bytes back)')
    st = ctl(41899, 'status'); print([x for x in st.split('|') if 'wire_out' in x or 'srtt' in x][:2])
    r1 = ctl(41899, 'peerlog lz'); time.sleep(1.0); r2 = ctl(41899, 'peerlog lz')
    print('peerlog first call:', r1.splitlines()[:2]); print('peerlog second call, lines:', len(r2.splitlines()), [l for l in r2.splitlines() if 'STREAM' in l][:3])
    print('own log:', [l for l in ctl(41899, 'log 50').splitlines() if 'STREAM' in l][:3])
    ok_all &= 'STREAM lz' in r2
    print('ALL PASS' if ok_all else 'SOME FAILED')
finally:
    for p in procs: p.kill()
