# v8.7: half-close through the link (docs\link-path-spec.md section 13; open item B.7). Two nodes of one home (the
# LAN path), the "mac" side exposing a test server, the "pc" side mapping a local port to it.
#   HC1 a request, its end, then the whole answer (1 MB, sent only after the request's end was read)
#   HC2 the server ends first (512 KB), the client sends on (512 KB) and ends: both sides' bytes intact
#   HC3 8 MB each way with the end in the middle
#   HC4 both sides end at once: both read every byte and their end; the streams forgotten at both nodes (H4)
#   HC5 the "mac" side on v8.6d (no half-close): the v8.6 behaviour, the stream closes at the end, nothing hangs (H3)
#   HC6 the server aborts (a reset) after the client's end: the client sees it closed, nothing hangs
#   python test_halfclose.py BIN [--old out\mt-node-v86d.exe]
import argparse, hashlib, os, socket, struct, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'out', 'mt-node-v86d.exe')); A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old); HERE = os.path.dirname(os.path.abspath(__file__))
SRV, DHTP, STUNP, HOME, LANP, MAPP = 30530, 46931, 3528, 72, 42411, 31411
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'halfclose-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []; SEEN = {}
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=HERE); procs.append(p); return p
def ctl(port, line):
    for _ in range(30):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def sess(port):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('SESSION lab '): return l
    return ''
def streams(port):
    l = sess(port); i = l.find(' streams='); return int(l[i + 9:].split()[0]) if i >= 0 else -1
up = lambda l: ': up |' in l and 'sealed=yes' in l
def wait(port, pred, cap=30):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(sess(port)): return round(time.time() - t0, 1)
        time.sleep(0.25)
    return None
def blob(tag, n): return (hashlib.sha256(tag.encode()).digest() * (n // 32 + 1))[:n]
def read_all(c, cap=60):   # -> (bytes, how it ended: 'eof', 'reset', 'timeout')
    got = bytearray(); c.settimeout(cap)
    while True:
        try: d = c.recv(1 << 20)
        except socket.timeout: return bytes(got), 'timeout'
        except OSError: return bytes(got), 'reset'
        if not d: return bytes(got), 'eof'
        got.extend(d)
def server():   # the first byte names the case; what the server read is kept in SEEN for the checks
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', SRV)); srv.listen(16)
    def h(c):
        try:
            mode = c.recv(1).decode()
            if mode in ('1', '3', '5'):   # read the request to its end, then answer
                req, how = read_all(c); SEEN[mode] = (req, how)
                c.sendall(blob('answer' + mode, 1 << 20 if mode != '3' else 8 << 20)); c.close()
            elif mode == '2':             # the server ends first, then reads the client's bytes to their end
                c.sendall(blob('greet', 512 << 10)); c.shutdown(socket.SHUT_WR)
                SEEN['2'] = read_all(c); c.close()
            elif mode == '4':             # both end at once
                c.sendall(blob('srv4', 256 << 10)); c.shutdown(socket.SHUT_WR)
                SEEN['4'] = read_all(c); c.close()
            elif mode == '6':             # read the request to its end, then a reset
                SEEN['6'] = read_all(c); c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); c.close()
        except OSError as e: SEEN[mode + 'err'] = str(e)
    def run():
        while True:
            c, _ = srv.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
def F(n): return os.path.join(HERE, 'hc_' + n)
def make_key(n):
    if os.path.exists(F(n)): os.remove(F(n))
    return subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]
def check(name, ok, detail=''): RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
server()
start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
start([sys.executable, 'natbox.py', '--home', str(HOME), '--inside', str(47100 + HOME), '--map', 'eim', '--filter', 'apdf', '--hairpin', '1', '--pp', '1', '--bcast', '1', '--lan', '1',
       '--log', os.path.join(OUT, 'natbox.log')], os.path.join(OUT, 'natbox.out'))
pk = {r: make_key(r) for r in ('pc', 'mac')}
open(F('p_pc'), 'w').write('mac %s\n' % pk['mac']); open(F('p_mac'), 'w').write('pc %s\n' % pk['pc'])
n = [0]
def node(role, host, ctlp, binary=None):
    n[0] += 1
    seek = ('lab mac pc allow %d lan %d' % (SRV, LANP)) if role == 'mac' else ('lab pc mac map 127.0.0.1:%d=%d lan %d lz4' % (MAPP, SRV, LANP))
    args = [binary or BIN, '--udp', str(LANP), '--ctl', '127.0.0.1:%d' % ctlp, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--bind', '127.%d.0.%d' % (HOME, host), '--keys', F(role), '--peers', F('p_' + role), '--seek', seek]
    return start(args, os.path.join(OUT, '%s-%d.out' % (role, n[0])), {'MTL_NATBOX': '127.0.0.1:%d' % (47100 + HOME), 'MTL_NO_HOME': '1', 'MTL_NO_V6': '1'})
def client(mode, data, then_read=True, cap=60):   # -> (what came back, how it ended, seconds)
    t0 = time.time(); c = socket.create_connection(('127.0.0.1', MAPP), timeout=10)
    c.sendall(mode.encode() + data); c.shutdown(socket.SHUT_WR)
    got, how = read_all(c, cap) if then_read else (b'', 'none'); c.close(); return got, how, round(time.time() - t0, 1)
def settle(cond, cap=10):
    t0 = time.time()
    while time.time() - t0 < cap:
        if cond(): return True
        time.sleep(0.2)
    return cond()
time.sleep(0.8)
try:
    M = node('mac', 3, 43412); time.sleep(0.5); P = node('pc', 2, 43411)
    t1 = wait(43411, up); print('   up and sealed: %s s' % t1, flush=True)
    req = blob('req1', 100 << 10); got, how, secs = client('1', req)
    check('HC1 a request, its end, then the whole answer', settle(lambda: '1' in SEEN) and SEEN['1'][0] == req and got == blob('answer1', 1 << 20) and how == 'eof',
          '(the server read %s bytes, %s; the client got %d of %d, %s; %s s)' % (len(SEEN.get('1', (b'',))[0]), SEEN.get('1', (b'', '?'))[1], len(got), 1 << 20, how, secs))
    # HC2: the server ends first; the client reads to the end, then sends its own and ends
    c = socket.create_connection(('127.0.0.1', MAPP), timeout=10); c.sendall(b'2'); g2, h2 = read_all(c, 30)
    d2 = blob('cli2', 512 << 10)
    try: c.sendall(d2); c.shutdown(socket.SHUT_WR); late_ok = True
    except OSError: late_ok = False
    settle(lambda: '2' in SEEN); c.close()
    check('HC2 the server ends first, the client sends on: both sides intact', g2 == blob('greet', 512 << 10) and h2 == 'eof' and late_ok and SEEN.get('2', (b'', ''))[0] == d2,
          '(the client got %d, %s; the server got %d after its end)' % (len(g2), h2, len(SEEN.get('2', (b'',))[0])))
    big = blob('req3', 8 << 20); got, how, secs = client('3', big, cap=120)
    check('HC3 8 MB each way, the end in the middle', settle(lambda: '3' in SEEN) and SEEN['3'][0] == big and got == blob('answer3', 8 << 20), '(the server read %d, the client got %d; %s s)' % (len(SEEN.get('3', (b'',))[0]), len(got), secs))
    d4 = blob('cli4', 256 << 10); got, how, secs = client('4', d4)
    gone = settle(lambda: streams(43411) == 0 and streams(43412) == 0)
    check('HC4 both end at once: every byte both ways; the streams forgotten at both nodes', settle(lambda: '4' in SEEN) and SEEN['4'][0] == d4 and got == blob('srv4', 256 << 10) and gone,
          '(the client got %d, the server %d; streams now %d / %d)' % (len(got), len(SEEN.get('4', (b'',))[0]), streams(43411), streams(43412)))
    got, how, secs = client('6', blob('req6', 64 << 10), cap=20)
    check('HC6 the server resets after the client\'s end: the client sees it closed, nothing hangs', how in ('eof', 'reset') and secs < 15, '(%s after %s s, %d bytes)' % (how, secs, len(got)))
    # HC5: the mac side on v8.6d
    M.kill(); time.sleep(1.5); M = node('mac', 3, 43412, OLD)
    t5 = wait(43411, lambda l: up(l) and 'resets=0' not in l, 45)
    req = blob('req5', 100 << 10); got, how, secs = client('5', req, cap=20)
    check('HC5 with a v8.6d partner: the v8.6 behaviour (closed at the end, the answer not carried), nothing hangs', t5 is not None and how in ('eof', 'reset') and secs < 15 and len(got) < (1 << 20),
          '(up again in %s s; the client got %d bytes, %s, %s s)' % (t5, len(got), how, secs))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith('hc_'):
            try: os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys)
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
