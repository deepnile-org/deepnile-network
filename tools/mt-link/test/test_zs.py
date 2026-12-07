# v4.8: zstd on the link, intact, smaller, and safe with a v4.7 partner (it falls back to LZ4); 'shape' sets a line
# usage: python test_zs.py NEW_BIN OLD_BIN
import socket, threading, time, os, hashlib, subprocess, sys, random, struct
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'zs-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
import numpy as np
NEW, OLD = sys.argv[1], sys.argv[2]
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
def node(binp, name, udp, ctl, seek):
    p = subprocess.Popen([binp, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--secret-file', 's_good', '--dht-boot', 'off', '--seek', seek],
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
def bf16(n, seed):   # activations: gaussian with a few large channels, as bf16
    r = np.random.default_rng(seed); x = (r.standard_normal(n // 2) * 0.3).astype(np.float32); x[::2048] *= 60
    return ((x.view(np.uint32) + 0x7fff + ((x.view(np.uint32) >> 16) & 1)) >> 16).astype('<u2').tobytes()
def mask(n):   # an attention mask in f16: 0 or -inf
    a = np.zeros(n // 2, dtype='<u2'); a[(np.arange(n // 2) % 3000) > 1500] = 0xFC00; return a.tobytes()
def make(N, seed):
    rnd = random.Random(seed); out = bytearray()
    while len(out) < N:
        k = rnd.random(); m = rnd.randint(1, 200000)
        if k < 0.5: out += bf16(m - m % 2 + 2, rnd.randint(0, 1 << 30))
        elif k < 0.7: out += mask(m - m % 2 + 2)
        elif k < 0.8: out += b'\x01' + struct.pack('<Q', m)   # a header-like odd shift
        else: out += os.urandom(m)
    return bytes(out[:N])
def bulk(port, data, chunk_max):
    c = socket.create_connection(('127.0.0.1', port)); c.settimeout(90); N = len(data); got = bytearray()
    def rd():
        while len(got) < N:
            d = c.recv(1 << 20)
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); rnd = random.Random(7); o = 0; t0 = time.time()
    while o < N:
        k = rnd.randint(1, chunk_max); c.sendall(data[o:o + k]); o += k
    th.join(120); c.close()
    return len(got) == N and bytes(got) == data, len(got), time.time() - t0
def field(st, k):
    import re
    m = re.search(r'\b' + k + r'=(\S+)', st); return m.group(1) if m else '?'
ok_all = True
def case(title, binA, binB, seekA, shape=None, sizes=((5 << 20, 200), (20 << 20, 70000))):
    global ok_all, procs
    print('==', title)
    B = node(binB, 'ZB', 41402, 41898, 'zs mac pc allow 30270 lan 41401')
    A = node(binA, 'ZA', 41401, 41899, 'zs pc mac map 127.0.0.1:30370=30270 lan 41402 ' + seekA)
    t0 = time.time()
    while time.time() - t0 < 20 and ': up |' not in (ctl(41899, 'status') or ''): time.sleep(0.2)
    time.sleep(0.5)
    if shape: print('  shape (A only, out and in):', ctl(41899, 'shape ' + shape))
    for i, (N, cm) in enumerate(sizes):
        d = make(N, i); ok, n, secs = bulk(30370, d, cm); ok_all &= ok
        print(f'  {N >> 20} MB, writes up to {cm}: intact={ok} ({n} back) {secs:.2f} s')
    sa, sb = ctl(41899, 'status'), ctl(41898, 'status')
    for nm, st in (('A', sa), ('B', sb)):
        o, wo = field(st, 'out'), field(st, 'wire_out')
        print(f'  {nm}: zstd={field(st, "zstd")} lz4={field(st, "lz4")} out={o} wire_out={wo} ({100 - 100 * int(wo) / max(1, int(o)):.1f}% saved) zblocks={field(st, "zblocks")} shape={field(st, "shape")} drops={field(st, "drops")} srtt={field(st, "srtt_ms")} retx={field(st, "retx")}')
    for p in procs: p.kill()
    for p in procs: p.wait()
    procs = []; time.sleep(2)
    return sa, sb
try:
    sa, sb = case('new <-> new, zstd', NEW, NEW, 'lz4 zstd')
    ok_all &= field(sa, 'zstd') == 'on' and field(sb, 'zstd') == 'on'
    sa, sb = case('new (zstd) <-> old: LZ4 as before', NEW, OLD, 'lz4 zstd')
    ok_all &= field(sa, 'zstd') == 'asked'
    case('old (lz4) <-> new', OLD, NEW, 'lz4')
    case('new <-> new, lz4 only', NEW, NEW, 'lz4')
    case('A shapes: out 25 Mbit/s 10 ms, in 20 Mbit/s 10 ms, lz4', NEW, NEW, 'lz4', '25 10 20 10', ((10 << 20, 70000),))
    case('A shapes: out 25 Mbit/s 10 ms, in 20 Mbit/s 10 ms, zstd', NEW, NEW, 'lz4 zstd', '25 10 20 10', ((10 << 20, 70000),))
    case('A shapes: in only, 5 Mbit/s 10 ms, zstd (the buffer drops)', NEW, NEW, 'lz4 zstd', '0 0 5 10', ((3 << 20, 70000),))
    print('ALL PASS' if ok_all else 'SOME FAILED')
finally:
    for p in procs: p.kill()
