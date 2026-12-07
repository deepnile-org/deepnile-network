# mt-node v9.6s (round 431; docs\directory-spec.md 10.8 (2), DIR-I69; open item G.27 (x)): an invitation's hints given to the
# cores at once. Two members X and Y of one block (0-15 of a test model), each its own device key, its hand-over card (made by
# tools\mt-dir\out\mt-card.exe), --open; on 127.0.0.91 and 127.0.0.92+, outside every home (MTL_TEST_PUBLIC), no DHT (--dht-boot
# off: an invitation is the only way they can meet), two STUN fakes (127.0.0.1 and 127.0.0.2:47598) for their mapped address.
#   IV1 a fresh Y, its core held and its card published, invited 3 s later with X's published card (`dir invite`, "ok 1"): X in
#       Y's active view (DIRSWARM active >= 1) and Y in X's within --cap s (5) of the ok (v9.6r: at the 60-s tick, the measure)
#   IV2 (directory-spec 5a's m2 as built, open item G.26 (e)): Y's incarnation (DIRSWARM inc=) the same before its invitation and
#       after its JOIN, D\inc holding it; Y started again on its folder: inc one more, D\inc the same
#   IVF IV1 with a fresh Y each pass (--passes N, default 10): the timing part, ten passes count
#   IV3 (round 432, open item G.19 (d): the join gate's delay when a kind-2 proof must be checked first, directory-spec 5a.2)
#       X3 and Y3 both with --dir-kind 2 --dir-dmin 1 (each makes its own kind-2 proof, Argon2id, before its card): Y3 invited as
#       in IV1; the seconds from the ok to both active views said; the rule: within 15 s (5a.2: the first JOIN dropped while the
#       joiner's proof waits its check, the next one 5 s later takes it). A measure: --passes of it with --iv3-passes N (3)
#   python test_invite.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--passes 10] [--cap 5] [--only IV1,IV2,IVF,IV3]
#          [--iv3-passes 3] [--out DIR] [--json out.json]
# Ports 47570-47599 (no other test uses them). About 2-3 minutes (on v9.6r, the measure, up to 70 s a pass).
# The key files are the test's own throwaway keys in its folder: never printed.
import argparse, json, os, re, socket, subprocess, sys, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--passes', type=int, default=10); ap.add_argument('--cap', type=float, default=5.0); ap.add_argument('--only', default='')
ap.add_argument('--iv3-passes', type=int, default=3); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
KNOWN = {'IV1', 'IV2', 'IVF', 'IV3'}
if ONLY - KNOWN: sys.exit('test_invite: --only takes %s, not %s' % (','.join(sorted(KNOWN)), ','.join(sorted(ONLY - KNOWN))))
OUT = os.path.abspath(os.path.join(A.out or HERE, 'invite-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
STUNP, ECHO = 47598, 47599
MODEL = '6e' * 16
procs = []; RES = []; R = {}
def want(n): return not ONLY or n in ONLY
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); R[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32'}); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
BY_CTL = {}
def ctl(port, line, tmo=3.0):   # one control line; stops at once when that node's process ended, or after 10 s of refused connects (G.27 (w))
    t_end = time.time() + 10.0
    while time.time() < t_end:
        n = BY_CTL.get(port)
        if n is not None and n.p.poll() is not None: return ''
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except socket.timeout: return 'TIMEOUT'
        except OSError: return ''
        finally: s.close()
    return ''
def swarm(port):   # the block's DIRSWARM line
    return next((l for l in ctl(port, 'status').splitlines() if l.startswith('DIRSWARM ') and ' 0-15 ' in l), '')
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % k, l or ''); return int(m.group(1)) if m else -1
def wait(pred, cap, step=0.1):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True)
def fields(b):
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; n = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + n]; o += 3 + n
    return f
class Node:   # i 0-13: ports 47570-47597
    def __init__(s, tag, i, ip, fresh=True, kind2=False):
        s.tag, s.ip, s.udp, s.ctl = tag, ip, 47570 + 2 * i, 47571 + 2 * i
        s.key = F(tag + '.key'); s.d = F(tag + '-dir'); own = F(tag + '-own')
        if fresh:
            card('proof', s.key, 0); os.makedirs(own, exist_ok=True)
            # (round 435) a kind-2 member's hand-over card is of kind 2 (d 1): under --dir-kind 2 a kind-1 one is refused
            card('make', s.key, os.path.join(own, '0-15.card'), 1 if kind2 else 0, *(['pkind=2'] if kind2 else []), 'model=' + MODEL, 'split=0', 'last=15', 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % ECHO, 'version=95', 'ttl=3600', 'seq=%d' % int(time.time() * 1000))
        s.pub = os.path.join(s.d, 'pub', '0-15.card')
        args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--dir', s.d, '--bind', ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                '--dht-boot', 'off', '--dir-kind', '2' if kind2 else '1', '--dir-dmin', '1' if kind2 else '0', '--dir-own', own, '--open', '--open-ports', str(ECHO), '--relay-offer', 'off']
        s.out = F('%s-%d.out' % (tag, len(procs))); s.p = start(args, s.out); BY_CTL[s.ctl] = s
    def stop(s):
        try: s.p.kill()
        except Exception: pass
    def quit(s):
        ctl(s.ctl, 'quit')
        try: s.p.wait(10)
        except subprocess.TimeoutExpired: s.stop()
def pub_ready(n):
    try: b = open(n.pub, 'rb').read()
    except OSError: return False
    return 11 in fields(b)
def proof_kind(n):   # its published card's proof kind (field 3's tenth byte, 03.3: 1 or 2), -1 none
    try: f = fields(open(n.pub, 'rb').read()).get(3, b'')
    except OSError: return -1
    return f[9] if len(f) >= 10 else (1 if f else -1)
def held(n): return ' held=1 ' in swarm(n.ctl)
def invite(n, members):   # "DNIV1" | n | n x (length u16 LE | card)
    path = F(n.tag + '.inv'); cs = [open(m.pub, 'rb').read() for m in members]
    open(path, 'wb').write(b'DNIV1' + bytes([len(cs)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in cs)); return ctl(n.ctl, 'dir invite ' + path).strip()
def inc_file(n):
    try: return int(open(os.path.join(n.d, 'inc')).read().strip())
    except (OSError, ValueError): return -1
def one_pass(x, i, ip, y_tag, kind2=False):   # a fresh Y: held, published, 3 s, invited with x's card; the seconds to both active views
    Y = Node(y_tag, i, ip, kind2=kind2)
    t_h, _ = wait(lambda: held(Y) and pub_ready(Y), 30)
    time.sleep(3.0); inc0 = num(swarm(Y.ctl), 'inc')
    a0 = num(swarm(x.ctl), 'active')
    t0 = time.time(); ans = invite(Y, [x])
    tj, _ = wait(lambda: num(swarm(Y.ctl), 'active') >= 1 and num(swarm(x.ctl), 'active') > a0, max(A.cap, 70.0), 0.05)   # (waited past the cap: a miss says its time)
    dt = round(time.time() - t0, 2) if tj is not None else None
    inc1 = num(swarm(Y.ctl), 'inc')
    return Y, dict(held_s=t_h, answer=ans, join_s=dt, inc0=inc0, inc1=inc1, file=inc_file(Y), ya=num(swarm(Y.ctl), 'active'), xa=num(swarm(x.ctl), 'active'), kind=proof_kind(Y))

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_invite: %s or %s missing' % (BIN, CARD))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], F('stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], F('stun2.out'))
time.sleep(0.7)
try:
    if want('IV1') or want('IV2') or want('IVF'):
        X = Node('X', 0, '127.0.0.91')
        t_x, _ = wait(lambda: held(X) and pub_ready(X), 20)
        if t_x is None: print('note: X not held with a published card within 20 s: %r' % swarm(X.ctl))
    if want('IV1') or want('IV2'):
        Y, r = one_pass(X, 1, '127.0.0.92', 'Y0')
        if want('IV1'): check('IV1', r['answer'] == 'ok 1' and r['join_s'] is not None and r['join_s'] <= A.cap, 'Y held and published after %s s; invited: %r; both active views after %s s (the cap %.0f s); Y active=%d, X active=%d' % (r['held_s'], r['answer'], r['join_s'], A.cap, r['ya'], r['xa']))
        if want('IV2'):
            Y.quit(); time.sleep(0.5); f_before = inc_file(Y)
            Y2 = Node('Y0', 1, '127.0.0.92', fresh=False); wait(lambda: held(Y2), 20); time.sleep(1.0); inc2 = num(swarm(Y2.ctl), 'inc'); f2 = inc_file(Y2)
            check('IV2', r['inc0'] >= 1 and r['inc1'] == r['inc0'] and r['file'] == r['inc0'] and f_before == r['inc0'] and inc2 == r['inc0'] + 1 and f2 == inc2,
                  'inc before the invitation %d, after its JOIN %d, D\\inc %d (%d at its quit); started again: inc %d, D\\inc %d' % (r['inc0'], r['inc1'], r['file'], f_before, inc2, f2))
            Y2.quit()
        else: Y.quit()
    if want('IVF'):
        got = []
        for k in range(A.passes):
            Y, r = one_pass(X, 2 + k, '127.0.0.%d' % (93 + k), 'Yf%d' % k); got.append(r['join_s']); Y.quit()
        ok = [x for x in got if x is not None and x <= A.cap]
        check('IVF', len(ok) == A.passes, '%d of %d passes within %.0f s of the ok: %s' % (len(ok), A.passes, A.cap, got))
    if want('IVF') or want('IV1') or want('IV2'): X.quit()
    if want('IV3'):   # (round 432, G.19 (d)) the join gate's delay with kind-2 proofs on both sides
        X3 = Node('X3', 12, '127.0.0.110', kind2=True)
        t_x3, _ = wait(lambda: held(X3) and pub_ready(X3), 60)
        got = []; kinds = []
        for k in range(A.iv3_passes):
            Y, r = one_pass(X3, 13, '127.0.0.%d' % (111 + k), 'Y3%d' % k, kind2=True); got.append(r['join_s']); kinds.append((proof_kind(X3), r['kind'])); Y.quit(); time.sleep(1.0)
        ok3 = t_x3 is not None and all(x is not None and x <= 15 for x in got) and all(a == 2 and b == 2 for a, b in kinds)
        check('IV3', ok3, 'X3 held with its card after %s s; the published cards\' proof kinds (X3, Y3) %s; the seconds from the ok to both active views, kind 2 both sides: %s (the rule: within 15 s)' % (t_x3, kinds, got))
        X3.quit()
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
