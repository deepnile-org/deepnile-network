# Open item B.19 (14 Nov 10:32): a partner that comes back after a restart can leave both ends stuck. The Mac died in
# the middle of a big transfer (05:38), this PC's node reset after 60 s and kept looking for it for five hours; the
# Mac's node, started again on the same local port, met it ("UP"), and 4 s later nothing more came from it; the Mac's
# node never noticed. Here, behind the home routers of round 133 (MTL_ROUTER=1):
#   1. A (the PC: map) and B (the Mac: allow) up; a transfer A -> B -> A running; B killed in the middle of it (no
#      goodbye); A left alone for --wait seconds (its 60 s reset, then looking); B started again on the SAME local port.
#   2. B started again on a NEW local port (round 136's case, as a check that it still passes).
# Each: up again on both sides within 30 s, a transfer both ways arrives intact, and the link stays up for 60 s more
# (no QUIET/RESET after the meeting).
# usage: python test_comeback.py [BINARY] [--wait SECONDS (default 120)]
import socket, threading, time, os, subprocess, sys, hashlib, glob
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'comeback-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
for _f in glob.glob('s_*.partners'): os.remove(_f)
BIN = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('--') else './mt-node-v64-linux'
WAIT = int(sys.argv[sys.argv.index('--wait') + 1]) if '--wait' in sys.argv else 120
PARTS = sys.argv[sys.argv.index('--parts') + 1] if '--parts' in sys.argv else '12'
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
echo_srv(30491)
SECRET = 'lab-secret-0123456789'
open('s_back', 'w').write(SECRET + '\n')
procs = []
def node(name, udp, ctl, seek):
    env = dict(os.environ); env.update({'MTL_ROUTER': '1', 'MTL_TEST_PUBLIC': '1'})
    p = subprocess.Popen([BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881', '--secret-file', 's_back', '--seek', seek],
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
def events(name, since_text=None):
    out = []
    for ln in open(name + '.out').read().splitlines():
        if any(w in ln for w in (' UP ', ' DOWN ', ' QUIET ', ' RESET ', ' BACK ', ' LOCATED ', ' BLOCKED ', ' BYE ')): out.append(ln[:150])
    return out
def busy_transfer(port, stop):
    """a transfer that keeps data in flight until the partner dies (its errors are expected)"""
    try:
        c = socket.create_connection(('127.0.0.1', port)); c.settimeout(5)
        def rd():
            while not stop.is_set():
                try:
                    if not c.recv(1 << 20): break
                except Exception:
                    if stop.is_set(): break
        threading.Thread(target=rd, daemon=True).start()
        b = os.urandom(1 << 16)
        while not stop.is_set():
            try: c.sendall(b)
            except Exception: time.sleep(0.05)
        c.close()
    except Exception: pass
open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    for part, b2_udp, what in (('1', 41692, 'the SAME local port (the Mac, 14 Nov)'), ('2', 41693, 'a new local port')):
        if part not in PARTS: continue
        print('%s. B killed in the middle of a transfer; A alone for %d s; B started again on %s' % (part, WAIT, what), flush=True)
        name = 'back' + part; mp = 30610 + int(part)
        B = node('CB' + part, 41692, 41792, '%s mac%s pc%s allow 30491' % (name, part, part))
        time.sleep(0.7)
        A = node('CA' + part, 41691, 41791, '%s pc%s mac%s map 127.0.0.1:%d=30491 lz4' % (name, part, part, mp))
        dt, l = wait(41791, name, lambda l: ': up |' in l, 60)
        check('up', dt >= 0, '(%.1f s)' % dt)
        stop = threading.Event(); th = threading.Thread(target=busy_transfer, args=(mp, stop), daemon=True); th.start()
        time.sleep(3)
        B.kill(); t_kill = time.time(); print('   B killed at', time.strftime('%H:%M:%S'), '(a transfer in flight)', flush=True)
        time.sleep(WAIT); stop.set()
        la = sess(41791, name)
        print('   A after %d s alone: %s' % (WAIT, la[:160]), flush=True)
        B = node('CB%sb' % part, b2_udp, 41793, '%s mac%s pc%s allow 30491' % (name, part, part)); t0 = time.time()
        dtb, lb = wait(41793, name, lambda l: ': up |' in l, 60)
        dta, la = wait(41791, name, lambda l: ': up |' in l and field(l, 'resets') != '0', 60)
        check('both up again within 30 s of B\'s start', 0 <= dtb < 30 and dta >= 0 and time.time() - t0 < 60, '(B %.1f s, A at %.1f s)' % (dtb, time.time() - t0))
        sent, got = transfer(mp, 3)
        check('a transfer both ways arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d of %d bytes)' % (len(got), len(sent)))
        n_a = len(events('CA' + part)); n_b = len(events('CB%sb' % part))
        time.sleep(60)
        la, lb = sess(41791, name), sess(41793, name)
        new_a = events('CA' + part)[n_a:]; new_b = events('CB%sb' % part)[n_b:]
        stay = ': up |' in la and ': up |' in lb and not any((' QUIET ' in e or ' RESET ' in e or ' DOWN ' in e) for e in new_a + new_b)
        check('the link stays up for 60 s after (no QUIET, DOWN or RESET on either side)', stay, '(A: %s; B: %s)' % (' / '.join(new_a)[:200], ' / '.join(new_b)[:200]))
        sent, got = transfer(mp, 2)
        check('a transfer 60 s later arrives intact', bytes(sent) == bytes(got) and len(sent) > 50000, '(%d of %d bytes)' % (len(got), len(sent)))
        for e in events('CA' + part)[-8:]: print('   A: ' + e)
        for e in events('CB%sb' % part)[-5:]: print('   B: ' + e)
        for p in (A, B): p.kill()
        time.sleep(2)
finally:
    for p in procs: p.kill()
print('ALL PASS' if ok else 'SOME FAILED')
