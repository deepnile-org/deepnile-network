# a slow line with a shallow buffer (like a throttled line or a router that drops bursts): A <-> netem <-> B, one bulk
# transfer A -> B -> A (echo), how fast and how many packets had to go twice
import socket, threading, time, os, hashlib, subprocess, sys, re
BIN = sys.argv[1] if len(sys.argv) > 1 else './mt-node-linux'
LOSS, DELAY, BW, QMAX, N = (sys.argv[2:7] + ['0', '0.01', '250000', '0.01', str(2 << 20)][len(sys.argv[2:7]):])
N = int(N)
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
echo_srv(50071)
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
procs = []
ne = subprocess.Popen(['./netem', LOSS, DELAY, '0', BW, QMAX]); procs.append(ne); time.sleep(0.3)
A = subprocess.Popen([BIN, '--udp', '41101', '--ctl', '127.0.0.1:41799', '--stun', 'none'], stdout=open('PA.out', 'w'), stderr=subprocess.STDOUT); procs.append(A)
B = subprocess.Popen([BIN, '--udp', '41102', '--ctl', '127.0.0.1:41798', '--stun', 'none'], stdout=open('PB.out', 'w'), stderr=subprocess.STDOUT); procs.append(B)
try:
    ctl(41799, 'peer b 127.0.0.1:41201 listen 127.0.0.1:50061'); ctl(41798, 'peer a 127.0.0.1:41202 expose 127.0.0.1:50071')
    t0 = time.time()
    while time.time() - t0 < 10 and ': up |' not in (ctl(41799, 'status') or ''): time.sleep(0.1)
    c = socket.create_connection(('127.0.0.1', 50061)); c.settimeout(120)
    data = os.urandom(N); h = hashlib.sha256(data).hexdigest(); out = []
    def rd():
        got = 0; hh = hashlib.sha256()
        while got < N:
            d = c.recv(1 << 20)
            if not d: break
            hh.update(d); got += len(d)
        out.append(hh.hexdigest())
    th = threading.Thread(target=rd); th.start(); t1 = time.time(); c.sendall(data); th.join(180); dt = time.time() - t1
    st = ctl(41799, 'status'); sb = ctl(41798, 'status')
    def g(s, k): m = re.search(k + r'=([\d.]+)', s); return float(m.group(1)) if m else -1
    print(f"{N/dt/1e3:.0f} KB/s each way (line {float(BW)/1e3:.0f} KB/s), intact={bool(out) and out[0] == h}, "
          f"A sent={g(st,'sent'):.0f} retx={g(st,'retx'):.0f} rto={g(st,'rto'):.0f}, B sent={g(sb,'sent'):.0f} retx={g(sb,'retx'):.0f} rto={g(sb,'rto'):.0f}, srtt A {g(st,'srtt_ms'):.0f} ms")
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
