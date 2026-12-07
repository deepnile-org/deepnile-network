# v9.3l (docs\link-path-spec.md section 20; plan 02's 02.9; open items E.6 and B.12): what a node counts, the month's
# ceiling, the uplink. Sealed nodes (keys and a peers file, a pair by --seek), a fake DHT, two STUN servers, homes behind
# natbox.py (which counts the bytes it carries: out_b, inb_b, payload and 28 bytes of headers).
#   MT1 a 50 MB push from A to B (two full-cone homes): A's line for B's id (out) within 2% of B's line for A's id (in);
#       the sum of A's lines within 2% of what natbox counted for A's home, out and in (MT-I1)
#   MT2 A stopped cleanly (quit) and started again: the month's line for B goes on from the file (not below it)
#   MT3 A started with MTL_TEST_MONTH=2026-12 (a test switch, named): its month is 2026-12 with lines of its own; the file
#       keeps the real month's lines beside them
#   MT4 a relay R with --meter-ceiling-mb 20 (and --relay-offer 16000) carries a pair behind two symmetric routers that
#       pushes 40 MB: R says FULL with 20 MB used (+/- 1), R's relay part OFF and its passed count still 10 s later
#       (MT-I2); a second relay R2, started once R is FULL, is found on the DHT and the push ends whole (MT-I3: the
#       pair's own session never cut by R's ceiling)
#       (v9.6h, round 375; link-path-spec 20, MT-I2 restated: FULL's figure is R's own METER FULL line's, the moment of FULL;
#       the control line's used read after it also holds what the pair still sent in, and is said, not judged)
#   MT5 A's line shaped to 8 Mbit/s out (`shape 8 0`), a 30 MB push: A's uplink_peak_kbit within 10% of 8000, and A's
#       relay offer (not given) becomes a quarter of it (2000 +/- 10%); a timing case: --runs 10 at the end
#       (round 357, decision 201: A with --timer-ms 1, link-path-spec 21. The node's own line, `shape`, sends what it
#       holds at the loop's passes; on Windows' default 15.6 ms timer a pass every ~16 ms and the pump's 4 ms burst of ~9
#       packets held A at ~5.4 Mbit/s, below the 8 shaped: the session was held by its pacing, never by its window, so no
#       5-s slot counted (inflight 9 of cwnd 35, queued ~3000, srtt 16 ms, round 357's D1). The rule unchanged)
#   (round 538, link-spec 17.3; v9.7i) MT5 also reads UN4 (uplink_net_kbit `-` before its push) and UN1 (within 10% of 8000 after it);
#   MT6 (UN3) the same push with MTL_TEST_UN_SLOT_S=0.05 (24 hours in 14.4 s): about 8000 after the push, `-` 15 s later
#   python test_meter.py BIN [--only MT1,MT4] [--runs N] [--json out.json]
# Its ports: 40000-40999 (below 49152, open item B.31; no other test of this folder uses them). About 8 minutes.
# Written 17 Nov, NOT RUN (the founder's order: every round's code first; the tests at the end).
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); ap.add_argument('--runs', type=int, default=1); ap.add_argument('--json', default='')
ap.add_argument('--out', default='')   # (round 538) the folder a run's folder goes in (default: beside this file, as before)
A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 3, 'l'): print('SKIP: the meter needs mt-node v9.3l or later (this is %s)' % (BIN_V,)); sys.exit(0)
DHTP, STUNP, SINK, NB, UDP0, CTL0, MAP0 = 40001, 40010, 40020, 40050, 40300, 40600, 40900
TYPES = {'full-cone': dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0), 'symmetric': dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0)}
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'meter-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
procs = []; RES = []; R = {}; LIVE = []
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)
    e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'a'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0   # (round 432, open item G.27 (w)) a dead node's call ends after 10 s of refused connects, not 40 tries (about 82 s)
    for _ in range(40):
        if time.time() > t_end: break
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except OSError: return ''
        finally: s.close()
    return ''
def line(port, start_): return next((l for l in ctl(port, 'status').splitlines() if l.startswith(start_)), '')
def fnum(l, k):
    m = re.search(r'\b%s=(-?[\d.]+)' % k, l); return float(m.group(1)) if m else -1.0
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def check(name, ok, detail): RES.append((name, ok)); R[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def meter(port):   # {who: (out, in)} of the node's current month, its month, and its "ceiling=... used=... state=..." line
    d, mo, tail = {}, '', ''
    for l in ctl(port, 'meter').splitlines():
        w = l.split()
        if len(w) == 4 and re.match(r'^\d{4}-\d{2}$', w[0]): d[w[1]] = (int(w[2]), int(w[3])); mo = w[0]
        elif l.startswith('ceiling='): tail = l
    return d, mo, tail
class Sink:   # one way: how much came and its hash in order
    def __init__(s, port):
        s.n = 0; s.h = hashlib.sha256(); s.lock = threading.Lock()
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
        def run():
            while True:
                c, _ = srv.accept(); threading.Thread(target=s.take, args=(c,), daemon=True).start()
        threading.Thread(target=run, daemon=True).start()
    def take(s, c):
        while True:
            try: d = c.recv(1 << 16)
            except OSError: break
            if not d: break
            with s.lock: s.n += len(d); s.h.update(d)
        c.close()
    def reset(s):
        with s.lock: s.n = 0; s.h = hashlib.sha256()
def push(port, total, cap=240):   # `total` bytes through the map, as fast as the link takes them; True when the sink has them all, in order
    h = hashlib.sha256(); sent = 0
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False, 0.0
    c.settimeout(cap); t0 = time.time(); k = 0
    try:
        while sent < total:
            b = (hashlib.sha256(str(k).encode()).digest() * 2048)[:min(65536, total - sent)]; k += 1
            c.sendall(b); h.update(b); sent += len(b)
    except OSError: pass
    t1 = time.time()
    while SINK_.n < sent and time.time() - t1 < cap: time.sleep(0.2)
    dt = time.time() - t0; c.close()
    return SINK_.n == total and SINK_.h.digest() == h.digest(), dt
def natbox(h, kind):
    t = TYPES[kind]; args = [sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
    for k, v in t.items(): args += ['--' + k, str(v)]
    p = start(args, os.path.join(OUT, 'natbox-%d.out' % h)); LIVE.append(p); return p
def nb_bytes(h):   # natbox's last status: out_b, inb_b
    p = os.path.join(OUT, 'natbox-%d.log' % h)
    if not os.path.exists(p): return -1, -1
    ls = [l for l in open(p, encoding='utf-8', errors='replace').read().splitlines() if ' out_b=' in l]
    if not ls: return -1, -1
    l = ls[-1]; return int(fnum(l, 'out_b')), int(fnum(l, 'inb_b'))
def make_key(tag):   # (its key file, its public key, its meter id: the first 16 hex characters of its device id)
    f = os.path.join(OUT, tag + '.x25519')
    if not os.path.exists(f):
        o = subprocess.run([BIN, '--make-keys', f], capture_output=True, text=True).stdout
        open(f + '.pub', 'w').write(o)
    o = open(f + '.pub').read(); return f, o.split('public key ')[1].split()[0], o.split('device id ')[1].split()[0][:16]
def node(tag, idx, home=None, ip=None, peer=None, seek='', extra=(), env=None):   # a node with keys; peer: (its role, its public key) in the peers file
    f, pub, mid = make_key(tag); pf = os.path.join(OUT, tag + '.peers')
    if peer: open(pf, 'w').write('%s %s\n' % peer)
    args = [BIN, '--udp', str(UDP0 + idx), '--ctl', '127.0.0.1:%d' % (CTL0 + idx), '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
            '--bind', ip if ip else '127.%d.0.2' % home, '--keys', f] + (['--peers', pf] if peer else []) + (['--seek', seek] if seek else []) + list(extra)
    e = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'} if ip else {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home)}
    e.update(env or {}); p = start(args, os.path.join(OUT, tag + '.out'), e); LIVE.append(p)
    return dict(p=p, ctl=CTL0 + idx, key=f, pub=pub, mid=mid, tag=tag)
def up(port, cap=40): return wait(lambda: (lambda l: ': up |' in l and 'sealed=yes' in l)(line(port, 'SESSION lab ')), cap)[0]
def stop_live():
    for p in LIVE:
        try: p.kill()
        except Exception: pass
    LIVE.clear(); time.sleep(0.5)
def pair(i, ha, hb, kind, a_extra=(), b_extra=(), a_env=None):   # A (maps 127.0.0.1:MAP0+i to B's SINK) and B (lets SINK in)
    _, pa, _ = make_key('a%d' % i); _, pb, _ = make_key('b%d' % i)
    natbox(ha, kind); natbox(hb, kind); time.sleep(0.4)
    b = node('b%d' % i, 2 * i + 1, home=hb, peer=('a', pa), seek='lab b a allow %d' % SINK, extra=['--relay-offer', 'off'] + list(b_extra))
    a = node('a%d' % i, 2 * i, home=ha, peer=('b', pb), seek='lab a b map 127.0.0.1:%d=%d' % (MAP0 + i, SINK), extra=list(a_extra), env=a_env)
    return a, b

SINK_ = Sink(SINK)
dht = start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
time.sleep(0.7)
want = lambda c: not ONLY or c in ONLY
try:
    if want('MT1') or want('MT2') or want('MT3'):
        a, b = pair(1, 231, 232, 'full-cone', a_extra=['--relay-offer', 'off'])
        t = up(a['ctl']); SINK_.reset(); ok_p, dt = push(MAP0 + 1, 50 << 20) if t is not None else (False, 0)
        time.sleep(6)   # (natbox writes its count every 5 s)
        ma, mo, _ = meter(a['ctl']); mb, _, _ = meter(b['ctl']); oa, ia = nb_bytes(231)
        ab = ma.get(b['mid'], (0, 0)); ba = mb.get(a['mid'], (0, 0)); sa_out = sum(v[0] for v in ma.values()); sa_in = sum(v[1] for v in ma.values())
        near = lambda x, y: y > 0 and abs(x - y) <= 0.02 * y
        if want('MT1'):
            check('MT1', ok_p and near(ab[0], ba[1]) and near(ba[0], ab[1]) and near(sa_out, oa) and near(sa_in, ia),
                  'push whole %s in %.1f s; A->B out %d / B in from A %d; B->A out %d / A in from B %d; A all out %d / natbox out %d; A all in %d / natbox in %d' % (ok_p, dt, ab[0], ba[1], ba[0], ab[1], sa_out, oa, sa_in, ia))
        if want('MT2'):
            before = ab; ctl(a['ctl'], 'quit'); time.sleep(2)
            a2 = node('a1', 2, home=231, peer=('b', b['pub']), seek='lab a b map 127.0.0.1:%d=%d' % (MAP0 + 1, SINK), extra=['--relay-offer', 'off'])
            time.sleep(3); m2, _, _ = meter(a2['ctl']); after = m2.get(b['mid'], (0, 0))
            check('MT2', after[0] >= before[0] and after[1] >= before[1] and before[0] > 0, 'B\'s line before the restart %s, after %s' % (before, after))
            a = a2
        if want('MT3'):
            ctl(a['ctl'], 'quit'); time.sleep(2)
            a3 = node('a1', 2, home=231, peer=('b', b['pub']), seek='lab a b map 127.0.0.1:%d=%d' % (MAP0 + 1, SINK), extra=['--relay-offer', 'off'], env={'MTL_TEST_MONTH': '2026-12'})
            t3 = up(a3['ctl']); time.sleep(2); m3, mo3, _ = meter(a3['ctl']); ctl(a3['ctl'], 'quit'); time.sleep(2)
            text = open(a3['key'] + '.meter').read() if os.path.exists(a3['key'] + '.meter') else ''
            check('MT3', mo3 == '2026-12' and len(m3) >= 1 and ('%s %s ' % (mo, b['mid'])) in text and ('2026-12 %s ' % b['mid']) in text,
                  'month %s with %d lines; the file holds the real month (%s) for B: %s, and 2026-12 for B: %s' % (mo3, len(m3), mo, ('%s %s ' % (mo, b['mid'])) in text, ('2026-12 %s ' % b['mid']) in text))
        stop_live()
    if want('MT4'):   # a relay's ceiling: FULL at 20 MB, nothing passed after; the pair moves to another relay
        r = node('r4', 40, ip='127.0.0.71', extra=['--relay-offer', '16000', '--meter-ceiling-mb', '20'], env={'MTL_TEST_RELAY_ANN_S': '20'})
        a, b = pair(4, 241, 242, 'symmetric', a_extra=['--relay', '127.0.0.71:%d' % (UDP0 + 40)], b_extra=['--relay', '127.0.0.71:%d' % (UDP0 + 40)])
        t = up(a['ctl'], 60); SINK_.reset(); res = {}
        th = threading.Thread(target=lambda: res.update(r=push(MAP0 + 4, 40 << 20, 400))); th.start()
        tf, ml = wait(lambda: (lambda l: l if 'state=FULL' in l else None)(line(r['ctl'], 'meter: ')), 300, 0.5)
        used = fnum(ctl(r['ctl'], 'meter').splitlines()[-1], 'used') if tf is not None else -1
        p0 = fnum(line(r['ctl'], 'relay: '), 'passed'); rs0 = line(r['ctl'], 'relay: ')
        r2 = node('r4b', 41, ip='127.0.0.72', extra=['--relay-offer', '16000'], env={'MTL_TEST_RELAY_ANN_S': '20'})
        time.sleep(10); p1 = fnum(line(r['ctl'], 'relay: '), 'passed')
        th.join(420); ok_p, dt = res.get('r', (False, 0))
        fl = re.search(r'METER FULL: ([0-9.]+) MB', open(os.path.join(OUT, 'r4.out'), errors='replace').read()) if tf is not None else None   # R's own METER FULL line (link-path-spec 20, MT-I2 restated)
        full_mb = float(fl.group(1)) if fl else -1.0
        check('MT4', tf is not None and 19 <= full_mb <= 21 and rs0.startswith('relay: OFF') and p1 == p0 and ok_p,
              "FULL said at %.1f MB in R's own line (the control line after it: %.2f MB used); after %s s; R then: %s; passed %d -> %d over 10 s; the push whole: %s (%.0f s)" % (full_mb, used, tf, rs0[:60], p0, p1, ok_p, dt))
        stop_live()
    if want('MT5'):   # the uplink, measured, and the relay's default offer from it
        for run in range(A.runs):
            a, b = pair(5, 251, 252, 'full-cone', a_extra=['--timer-ms', '1'])   # (A's offer not given: the default, then the uplink's quarter; round 357: its loop at 1 ms)
            t = up(a['ctl']); un0 = re.search(r'uplink_net_kbit=(\S+)', line(a['ctl'], 'meter: ')); ctl(a['ctl'], 'shape 8 0'); SINK_.reset(); ok_p, dt = push(MAP0 + 5, 30 << 20, 300) if t is not None else (False, 0)
            time.sleep(6); ml = line(a['ctl'], 'meter: '); pk = fnum(ml, 'uplink_peak_kbit'); offer = re.search(r'\(offer (\d+) kbit', line(a['ctl'], 'relay: '))
            un1 = re.search(r'uplink_net_kbit=(\S+)', ml)   # (round 538, 17.3: UN4 before the push, UN1 after it)
            if un0 or un1:
                u1 = float(un1.group(1)) if un1 and un1.group(1) != '-' else -1.0
                check('UN4 run %d' % (run + 1), un0 is not None and un0.group(1) == '-', 'uplink_net_kbit before any window-limited 5 s: %s' % (un0.group(1) if un0 else 'no field'))
                check('UN1 run %d' % (run + 1), 7200 <= u1 <= 8800, 'uplink_net_kbit after the push: %s (8000 shaped)' % (un1.group(1) if un1 else 'no field'))
            ofr = int(offer.group(1)) if offer else -1
            check('MT5 run %d' % (run + 1), ok_p and 7200 <= pk <= 8800 and abs(ofr - pk / 4) <= 0.1 * pk / 4,
                  'push whole %s in %.1f s; uplink_peak_kbit %.0f (8000 shaped); the relay offer %d (a quarter: %.0f)' % (ok_p, dt, pk, ofr, pk / 4))
            stop_live()
    if want('MT6'):   # (round 538, 17.3's UN3) 24 hours in 14.4 s: the figure gone once no window-limited 5 s came in its 288 buckets
        a, b = pair(6, 253, 254, 'full-cone', a_extra=['--timer-ms', '1'], a_env={'MTL_TEST': '1', 'MTL_TEST_UN_SLOT_S': '0.05'})
        t = up(a['ctl']); ctl(a['ctl'], 'shape 8 0'); SINK_.reset(); ok_p, dt = push(MAP0 + 6, 30 << 20, 300) if t is not None else (False, 0)
        time.sleep(1); m1 = re.search(r'uplink_net_kbit=(\S+)', line(a['ctl'], 'meter: ')); time.sleep(15); m2 = re.search(r'uplink_net_kbit=(\S+)', line(a['ctl'], 'meter: '))
        v1 = m1.group(1) if m1 else 'no field'; v2 = m2.group(1) if m2 else 'no field'
        check('MT6 (UN3)', ok_p and v1 != '-' and v1 != 'no field' and v2 == '-', 'push whole %s; uplink_net_kbit after it %s, 15 s later %s ("24 hours" of 0.05-s buckets)' % (ok_p, v1, v2))
        stop_live()
finally:
    stop_live()
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
