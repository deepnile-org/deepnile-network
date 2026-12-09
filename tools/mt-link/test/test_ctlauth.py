# mt-node v9.6j (round 379; docs\link-spec.md 11, the program's N-R1): the control port, the engine's alone.
#   CA1 no token (the lab's): `status` answered (CTL token=off), `quit` stops the node
#   CA2 the token's line then `status`: answered (CTL token=on)
#   CA3 `status` alone with a token: closed, nothing answered, refused= 1
#   CA4 a wrong token then `quit`: closed, the node runs on (refused= 2)
#   CA5 sixteen connections that send nothing, opened again as each closes, for 10 s, while another client asks
#       `status` every 100 ms: every answer within 100 ms (CTL-I2), with the token and without; the same load on the
#       reference binary (--ref, v9.6i) is measured beside it, not judged. --runs N repeats CA5 (a timing case: ten)
#   CA6 an HTTP request whose body is `quit`, with a token and without: the node runs on, http= counted
#   CA7 a line of 5,000 bytes: closed, long= 1
#   CA8 the refusals at the start, each with --ctl-token: a damaged token file, a --ctl not on a loopback address,
#       --status-tcp: exit 2 and its line
#   CA9 the token's hex in none of the node's output, its files or its answers (CTL-I4)
#   python test_ctlauth.py BIN [--ref BIN_v96i] [--runs N]
# Ports 36800-36899 (no other test of this folder uses them). Every key and token is this test's own throwaway; none
# is printed. About 2 minutes, plus 25 s a CA5 run.
import argparse, os, re, socket, statistics, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--ref', default=''); ap.add_argument('--runs', type=int, default=1); ap.add_argument('--json', default='')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); REF = os.path.abspath(A.ref) if A.ref else ''; HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'ctlauth-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []; FIG = {}
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def env():
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MT_BLOCK_'): e.pop(k)
    e.update({'MTL_TEST_PUBLIC': '1'}); return e
def make_keys(n):
    r = subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True, timeout=30, cwd=OUT); return r.returncode == 0
TOKEN = os.urandom(32).hex(); open(F('ctl.token'), 'w').write(TOKEN + '\n')
def node(tag, udp, ctl, token=True, binp=None, extra=()):
    if not os.path.exists(F(tag + '.key')): make_keys(tag + '.key')
    args = [binp or BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctl, '--keys', F(tag + '.key'), '--open', '--stun', 'none', '--dht-boot', 'off', '--relay-offer', 'off'] + list(extra)
    if token: args += ['--ctl-token', F('ctl.token')]
    p = subprocess.Popen(args, stdout=open(F(tag + '.out'), 'w'), stderr=subprocess.STDOUT, env=env(), cwd=OUT); procs.append(p)
    t0 = time.time()
    while time.time() - t0 < 10 and p.poll() is None:
        try: socket.create_connection(('127.0.0.1', ctl), timeout=0.3).close(); time.sleep(0.3); return p
        except OSError: time.sleep(0.1)
    return p
def talk(port, payload, timeout=5.0, shut=False):   # the whole answer, and the time it took
    t0 = time.time()
    try: s = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    except OSError as e: return None, time.time() - t0
    try:
        s.sendall(payload)
        if shut: s.shutdown(socket.SHUT_WR)
        r = b''
        while True:
            d = s.recv(65536)
            if not d: break
            r += d
        return r.decode(errors='replace'), time.time() - t0
    except OSError: return '', time.time() - t0
    finally: s.close()
def auth(cmd): return ('auth %s\n%s\n' % (TOKEN, cmd)).encode()
def ctlnum(st, k):
    m = re.search(r'^CTL .*\b%s=(\d+)' % k, st or '', re.M); return int(m.group(1)) if m else -1
def alive(p): time.sleep(0.6); return p.poll() is None

def stall_run(port, token, seconds=10.0):   # CA5's load: 16 idle connections kept, and status every 100 ms
    stop = [False]; idle = []
    def keeper():
        while not stop[0]:
            idle[:] = [s for s in idle if s.fileno() != -1]
            while len(idle) < 16 and not stop[0]:
                try: idle.append(socket.create_connection(('127.0.0.1', port), timeout=1))
                except OSError: break
            for s in list(idle):   # one whose 2 s passed has been closed by the node: open another
                s.setblocking(False)
                try:
                    if s.recv(1) == b'': s.close(); idle.remove(s)
                except BlockingIOError: pass
                except OSError: s.close(); idle.remove(s)
            time.sleep(0.05)
    th = threading.Thread(target=keeper, daemon=True); th.start(); time.sleep(0.5)
    times = []; bad = 0; t0 = time.time()
    while time.time() - t0 < seconds:
        r, dt = talk(port, auth('status') if token else b'status\n', timeout=5)
        times.append(dt)
        if not r or 'CTL ' not in r and 'MAPPED' not in r: bad += 1
        time.sleep(0.1)
    stop[0] = True; th.join(2)
    for s in idle:
        try: s.close()
        except OSError: pass
    return times, bad

try:
    # CA1: no token
    p = node('n1', 36801, 36811, token=False)
    r, _ = talk(36811, b'status\n'); r2, _ = talk(36811, b'quit\n'); t0 = time.time()
    while time.time() - t0 < 8 and p.poll() is None: time.sleep(0.2)
    check('CA1', r is not None and 'CTL token=off' in r and r2 is not None and r2.startswith('OK') and p.poll() is not None,
          '(status %s; quit: %r; stopped: %s; the start says no token: %s)' % ('answered' if r and 'CTL token=off' in r else 'NOT', (r2 or '')[:10], p.poll() is not None, 'the control port has no token' in open(F('n1.out'), errors='replace').read()))
    # CA2-CA4, CA6, CA7: with a token
    p = node('n2', 36802, 36812)
    r, _ = talk(36812, auth('status'))
    check('CA2', r is not None and 'CTL token=on' in r, '(%s)' % ('answered, token=on' if r and 'CTL token=on' in r else repr((r or '')[:80])))
    r3, dt3 = talk(36812, b'status\n')
    st = talk(36812, auth('status'))[0]
    check('CA3', r3 == '' and ctlnum(st, 'refused') == 1, '(answer %r after %.1f s; refused=%d)' % ((r3 or '')[:40], dt3, ctlnum(st, 'refused')))
    r4, _ = talk(36812, ('auth %s\nquit\n' % ('0' * 64)).encode())
    st = talk(36812, auth('status'))[0]
    check('CA4', r4 == '' and alive(p) and ctlnum(st, 'refused') == 2, '(answer %r; running: %s; refused=%d)' % ((r4 or '')[:40], p.poll() is None, ctlnum(st, 'refused')))
    http = b'POST / HTTP/1.1\r\nHost: 127.0.0.1:36812\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nquit\n'
    r6, _ = talk(36812, http, shut=True); st = talk(36812, auth('status'))[0]
    ok6a = r6 == '' and alive(p) and ctlnum(st, 'http') == 1
    r7, _ = talk(36812, b'x' * 5000 + b'\n', shut=True); st = talk(36812, auth('status'))[0]
    check('CA7', r7 == '' and alive(p) and ctlnum(st, 'long') == 1, '(answer %r; long=%d)' % ((r7 or '')[:40], ctlnum(st, 'long')))
    p1 = node('n6', 36806, 36816, token=False)
    r6b, _ = talk(36816, http, shut=True); st6 = talk(36816, b'status\n')[0]
    check('CA6', ok6a and r6b == '' and alive(p1) and ctlnum(st6, 'http') == 1, '(with a token: %s; without: answer %r, running %s, http=%d)' % (ok6a, (r6b or '')[:30], p1.poll() is None, ctlnum(st6, 'http')))
    finals = {'n2': talk(36812, auth('status'))[0] or ''}
    talk(36812, auth('quit')); talk(36816, b'quit\n'); time.sleep(1)
    # CA8: refusals at the start
    open(F('bad.token'), 'w').write(TOKEN[:63] + '\n'); make_keys('n8.key')
    def start_rc(extra):
        r = subprocess.run([BIN, '--udp', '36808', '--keys', F('n8.key'), '--open', '--stun', 'none', '--dht-boot', 'off', '--relay-offer', 'off'] + extra, capture_output=True, text=True, timeout=20, env=env(), cwd=OUT)
        return r.returncode, (r.stdout + r.stderr)
    a8 = start_rc(['--ctl', '127.0.0.1:36818', '--ctl-token', F('bad.token')])
    b8 = start_rc(['--ctl', '0.0.0.0:36818', '--ctl-token', F('ctl.token')])
    c8 = start_rc(['--ctl', '127.0.0.1:36818', '--ctl-token', F('ctl.token'), '--status-tcp', '127.0.0.1:36828'])
    check('CA8', a8[0] == 2 and '64 lower-case hex expected' in a8[1] and b8[0] == 2 and 'a loopback address only' in b8[1] and c8[0] == 2 and '--status-tcp answers anyone' in c8[1],
          '(damaged: exit %d; 0.0.0.0: exit %d; --status-tcp: exit %d)' % (a8[0], b8[0], c8[0]))
    # CA5: the loop is never held (timing: --runs)
    for k in range(A.runs):
        for tok, tag, port, udp in ((True, 'n5t', 36815, 36805), (False, 'n5n', 36825, 36835)):
            p5 = node(tag, udp, port, token=tok)
            times, bad = stall_run(port, tok); st5 = talk(port, auth('status') if tok else b'status\n')[0]
            mx = max(times) if times else 99; FIG.setdefault('CA5', []).append(dict(token=tok, n=len(times), max_ms=round(mx * 1000, 1), p50_ms=round(statistics.median(times) * 1000, 1) if times else None, late=ctlnum(st5, 'late'), dropped=ctlnum(st5, 'dropped')))
            check('CA5', len(times) >= 40 and bad == 0 and mx <= 0.100, '(run %d, %s: %d answers, the slowest %.1f ms, median %.1f ms, wrong %d; late=%d dropped=%d)' % (k + 1, 'token' if tok else 'no token', len(times), mx * 1000, (statistics.median(times) * 1000) if times else -1, bad, ctlnum(st5, 'late'), ctlnum(st5, 'dropped')))
            finals[tag] = st5 or ''
            talk(port, auth('quit') if tok else b'quit\n'); time.sleep(0.8)
            if p5.poll() is None: p5.kill()
    if REF:   # the reference's figure under the same load (not judged): what CTL-I2 mends
        pr = node('ref', 36809, 36819, token=False, binp=REF)
        times, bad = stall_run(36819, False); mx = max(times) if times else 99
        FIG['ref'] = dict(n=len(times), max_ms=round(mx * 1000, 1), p50_ms=round(statistics.median(times) * 1000, 1) if times else None, failed=bad)
        print('INFO the reference %s under CA5\'s load: %d answers in 10 s, the slowest %.0f ms, median %.0f ms, %d not answered' % (os.path.basename(REF), len(times), mx * 1000, (statistics.median(times) * 1000) if times else -1, bad), flush=True)
        talk(36819, b'quit\n'); time.sleep(0.8)
        if pr.poll() is None: pr.kill()
    # CA10 (round 965; link-spec PORT-I5, open item B.52 (g)). WRITTEN, NOT RUN: while the node listens, no other socket is given its
    # control port on any system: a second bind from here, with SO_REUSEADDR as an ordinary server sets it and without, is refused
    p10 = node('n10', 36807, 36817, token=False); r10, _ = talk(36817, b'status\n'); got10 = []
    for reuse in (True, False):
        s10 = socket.socket()
        try:
            if reuse: s10.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s10.bind(('127.0.0.1', 36817)); s10.listen(1); got10.append('BOUND')
        except OSError as e: got10.append('refused')
        finally: s10.close()
    r10b, _ = talk(36817, b'status\n')
    check('CA10', r10 is not None and 'CTL ' in r10 and got10 == ['refused', 'refused'] and r10b is not None and 'CTL ' in r10b and alive(p10),
          '(the node answers %s; a second bind of its control port with SO_REUSEADDR and without: %s; it answers after %s and runs on %s)' % (bool(r10 and 'CTL ' in r10), got10, bool(r10b and 'CTL ' in r10b), p10.poll() is None))
    talk(36817, b'quit\n'); time.sleep(0.8)
    if p10.poll() is None: p10.kill()
    # CA9: the token nowhere
    hits = []
    for root, _, files in os.walk(OUT):
        for f in files:
            if f == 'ctl.token': continue
            try:
                if TOKEN.encode() in open(os.path.join(root, f), 'rb').read(): hits.append(f)
            except OSError: pass
    for k, v in finals.items():
        if TOKEN in v: hits.append('answer of ' + k)
    check('CA9', not hits, '(the token found in: %s)' % (', '.join(hits) or 'nothing'))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
if A.json:
    import json; json.dump(dict(checks=RES, figures=FIG), open(A.json, 'w'), indent=1)
sys.exit(0 if RES and n == len(RES) else 1)
