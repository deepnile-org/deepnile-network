# v4.3: the partner's public port changes in the middle of a transfer (a router's doing), and this side drops packets
# from an address it has not sent to (a strict router, MTL_STRICT_PORT=1). The session and the stream must survive:
# the transfer arrives intact, no reset, and the cut is short.
import os
os.environ['MTL_FIXED_PORT'] = '1'   # v6: these tests name the nodes' UDP ports
import socket, threading, time, os, hashlib, subprocess, sys, random
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'rebind-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
import glob
for _f in glob.glob('s_*.partners'): os.remove(_f)   # v6.4: no partner remembered from an earlier run
BIN = os.environ.get('MTL_BIN', './mt-node-v6-linux')   # MTL_BIN: the build for this OS (13 Nov: Windows)
SWAP = len(sys.argv) > 1 and sys.argv[1] == 'swap'   # the PC side's port changes and the Mac side is the strict one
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
open('s_good', 'w').write('lab-secret-0123456789\n')
procs = []
def node(name, udp, ctl, seek, strict=False):
    env = dict(os.environ); env['MTL_TEST'] = '1'   # (MTL_TEST: its rebind, v9.6l's link-spec 14)
    if strict: env['MTL_STRICT_PORT'] = '1'
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--secret-file', 's_good', '--dht-boot', '127.0.0.1:46881', '--seek', seek],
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
open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
ok = True
def check(n, c, info=''):
    global ok; print(('PASS ' if c else 'FAIL ') + n, info); ok = ok and c
try:
    B = node('RB', 41502, 41698, 'rb mac pc allow 30470', strict=SWAP)
    A = node('RA', 41501, 41699, 'rb pc mac map 127.0.0.1:30570=30470 lz4', strict=not SWAP)
    t0 = time.time()
    while time.time() - t0 < 40 and ': up |' not in (ctl(41699, 'status') or ''): time.sleep(0.2)
    check('up (A behind a strict router)', ': up |' in ctl(41699, 'status'), f'({time.time() - t0:.1f} s)')
    # a stream that keeps sending for 30 s; the echo comes back; B's port changes after 3 s
    c = socket.create_connection(('127.0.0.1', 30570)); c.settimeout(120)
    sent = bytearray(); got = bytearray(); gaps = []; last = [time.time()]
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            tn = time.time()
            if tn - last[0] > 1.0: gaps.append(round(tn - last[0], 1))
            last[0] = tn; got.extend(d)
    th = threading.Thread(target=rd); th.start()
    rnd = random.Random(1); ts = time.time(); rebound = False
    while time.time() - ts < 30:
        blk = bytes(rnd.getrandbits(8) for _ in range(2000)) * 10; sent += blk; c.sendall(blk); time.sleep(0.05)
        if not rebound and time.time() - ts > 3: print('rebind:', ctl(41699 if SWAP else 41698, 'rebind')); rebound = True
    t_end = time.time()
    while len(got) < len(sent) and time.time() - t_end < 60: time.sleep(0.2)
    c.shutdown(socket.SHUT_WR); th.join(10); c.close()
    check('the stream arrived intact across the port change', bytes(got) == bytes(sent), f'({len(got)} of {len(sent)} bytes)')
    stA = ctl(41699, 'status'); stB = ctl(41698, 'status')
    check('no reset on either side', 'resets=0' in stA and 'resets=0' in stB)
    check('the cut was short (< 20 s)', gaps and max(gaps) < 20, f'(gaps over 1 s: {gaps})')
    for l in open('RA.out').read().splitlines():
        if any(k in l for k in ('QUIET', 'BACK', 'FOUND', 'RESET')): print('   A:', l)
    for l in open('RB.out').read().splitlines():
        if any(k in l for k in ('QUIET', 'BACK', 'REBIND', 'RESET')): print('   B:', l)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
print('ALL PASS' if ok else 'SOME FAILED')
