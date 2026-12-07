# mt-node v9.6j (round 379; docs\link-spec.md 12, the program's N-R4): the state lines "EV1 {json}" the engine reads.
#   EV1 `start` first in every node's output; every EV1 line one JSON object of a known event with its fields alone (EV-I1)
#   EV2 a pair up: `partner` up on both nodes, `name` the session's ("lab"), `partner` the peers file's, `via` direct
#   EV3 a partner quits: `partner` down on the other; the quitting node's `stop` its last event (EV-I4)
#   EV4 a member relay's start (an offer, no partner): `relay` "trial"
#   EV5 a ceiling of 10 MB on A and 12 MB carried through the pair, slowly: `meter` "near" then "full", each once (EV-I3)
#   EV6 `mapped` known, once, on each node of the pair
#   EV7 no address, port or path in any event of the run (EV-I2)
#   (EV8 is the selftest's EV line; EV9 the owner's events, in tools\mt-dir\test\test_owner.py's OW7)
#   python test_events.py BIN
# Ports 36900-36999 (no other test of this folder uses them). Every key is this test's own throwaway. About 1.5 minutes.
import argparse, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--json', default=''); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'events-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
DHTP, STUNP, UDPA, UDPB, UDPM, CTLA, CTLB, CTLM, ECHO, MAPP = 36901, 36910, 36920, 36921, 36922, 36930, 36931, 36932, 36940, 36950
procs = []; RES = []
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MT_BLOCK_'): e.pop(k)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'}); e.update(extra or {}); return e
def start(args, out, e=None):
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e or env(), cwd=OUT); procs.append(p); return p
def pub(n):
    r = subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True, timeout=30, cwd=OUT); return r.stdout.split('public key ')[1].split()[0]
def ctl(port, line):
    try:
        s = socket.create_connection(('127.0.0.1', port), timeout=3); s.sendall((line + '\n').encode()); r = b''
        while True:
            d = s.recv(65536)
            if not d: break
            r += d
        s.close(); return r.decode(errors='replace')
    except OSError: return ''
def events(tag):   # (raw lines, parsed objects or None) of a node's EV1 lines, in order
    raw = [l.rstrip('\n')[4:] for l in open(F(tag + '.out'), errors='replace') if l.startswith('EV1 ')]
    out = []
    for r in raw:
        try: out.append(json.loads(r))
        except ValueError: out.append(None)
    return raw, out
def wait_ev(tag, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if any(o is not None and pred(o) for o in events(tag)[1]): return time.time() - t0
        time.sleep(0.2)
    return None
KEYS = {'start': {'ev', 'version', 'schema'}, 'partner': ({'ev', 'name', 'partner', 'state', 'via'}, {'ev', 'name', 'partner', 'state', 'why'}), 'path': {'ev', 'name', 'partner', 'via'},
        'mapped': {'ev', 'known', 'moved'}, 'relay': {'ev', 'state', 'why'}, 'fallback': {'ev', 'state', 'why'}, 'meter': {'ev', 'month', 'state', 'used_mb', 'ceiling_mb'},
        'owner': ({'ev', 'what', 'device'}, {'ev', 'what', 'owner'}, {'ev', 'what', 'why'}, {'ev', 'what', 'device', 'self'}), 'stop': {'ev', 'why'}}
def known(o):
    if not isinstance(o, dict) or o.get('ev') not in KEYS: return False
    k = KEYS[o['ev']]; return set(o) in (k if isinstance(k, tuple) else (k,))

def echo_srv(port):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(('127.0.0.1', port)); ls.listen(4)
    def serve(c):
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                c.sendall(d)
        except OSError: pass
        finally: c.close()
    def run():
        while True:
            try: c, _ = ls.accept()
            except OSError: return
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()

try:
    echo_srv(ECHO)
    start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], F('dht.out'))
    start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], F('stun.out'))
    start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], F('stun2.out')); time.sleep(0.6)
    pa, pb = pub('a.key'), pub('b.key'); pub('m.key')
    open(F('a.peers'), 'w').write('b %s\n' % pb); open(F('b.peers'), 'w').write('a %s\n' % pa); open(F('m.peers'), 'w').write('')
    common = ['--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--relay-offer', 'off']
    start([BIN, '--udp', str(UDPA), '--ctl', '127.0.0.1:%d' % CTLA, '--bind', '127.0.0.91', '--keys', F('a.key'), '--peers', F('a.peers'), '--seek', 'lab a b map 127.0.0.1:%d=%d' % (MAPP, ECHO), '--meter-ceiling-mb', '10'] + common, F('a.out'))
    pB = start([BIN, '--udp', str(UDPB), '--ctl', '127.0.0.1:%d' % CTLB, '--bind', '127.0.0.92', '--keys', F('b.key'), '--peers', F('b.peers'), '--seek', 'lab b a allow %d' % ECHO] + common, F('b.out'))
    start([BIN, '--udp', str(UDPM), '--ctl', '127.0.0.1:%d' % CTLM, '--bind', '127.0.0.93', '--keys', F('m.key'), '--peers', F('m.peers'), '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--relay-offer', '4000'],
          F('m.out'), env({'MTL_TEST_RELAY_ANN_S': '3'}))
    ta = wait_ev('a', lambda o: o.get('ev') == 'partner' and o.get('state') == 'up', 40); tb = wait_ev('b', lambda o: o.get('ev') == 'partner' and o.get('state') == 'up', 10)
    ea, eb = events('a')[1], events('b')[1]
    ua = [o for o in ea if o and o.get('ev') == 'partner' and o.get('state') == 'up']; ub = [o for o in eb if o and o.get('ev') == 'partner' and o.get('state') == 'up']
    check('EV2', ta is not None and tb is not None and ua and ub and ua[0].get('name') == 'lab' and ua[0].get('partner') == 'b' and ub[0].get('partner') == 'a' and ua[0].get('via') == 'direct' and ub[0].get('via') == 'direct',
          '(a: %s after %s s; b: %s after %s s)' % (ua[:1], ta, ub[:1], tb))
    tm = wait_ev('m', lambda o: o.get('ev') == 'relay' and o.get('state') == 'trial', 30)
    check('EV4', tm is not None, '(the member relay\'s events: %s)' % [o for o in events('m')[1] if o and o.get('ev') == 'relay'])
    # EV5: 12 MB through the pair, slowly enough that the meter's once-a-second look sees 9-10 MB
    t5 = None
    if ta is not None:
        s = socket.create_connection(('127.0.0.1', MAPP), timeout=10); s.settimeout(10); chunk = os.urandom(32768); sent = got = 0; t0 = time.time()
        while sent < 6_000_000 and time.time() - t0 < 60:
            s.sendall(chunk); sent += len(chunk)
            while got < sent - 4 * len(chunk):
                d = s.recv(65536)
                if not d: break
                got += len(d)
            time.sleep(0.12)
            if any(o and o.get('ev') == 'meter' and o.get('state') == 'full' for o in events('a')[1]): break
        s.close(); t5 = time.time() - t0
        wait_ev('a', lambda o: o.get('ev') == 'meter' and o.get('state') == 'full', 5)
    ms = [o.get('state') for o in events('a')[1] if o and o.get('ev') == 'meter']
    check('EV5', ms == ['near', 'full'], '(the meter\'s events on a: %s; %s s of carrying)' % ([o for o in events('a')[1] if o and o.get('ev') == 'meter'], None if t5 is None else round(t5, 1)))
    # EV3: b quits
    ctl(CTLB, 'quit'); t0 = time.time()
    while time.time() - t0 < 10 and pB.poll() is None: time.sleep(0.2)
    td = wait_ev('a', lambda o: o.get('ev') == 'partner' and o.get('state') == 'down', 10)
    eb = events('b')[1]
    check('EV3', td is not None and eb and eb[-1] == {'ev': 'stop', 'why': 'quit'}, '(a\'s down after %s s: %s; b\'s last: %s)' % (td, [o for o in events('a')[1] if o and o.get('state') == 'down'][:1], eb[-1:] if eb else None))
    ctl(CTLA, 'quit'); ctl(CTLM, 'quit'); time.sleep(1.5)
    # EV6, EV1, EV7 over every node's output
    mp = {t: [o for o in events(t)[1] if o and o.get('ev') == 'mapped'] for t in ('a', 'b')}
    check('EV6', all(len(v) == 1 and v[0] == {'ev': 'mapped', 'known': True, 'moved': False} for v in mp.values()), '(%s)' % mp)
    bad1 = []; firsts = {}
    for t in ('a', 'b', 'm'):
        raw, objs = events(t); firsts[t] = objs[0] if objs else None
        if not objs or not (objs[0] or {}).get('ev') == 'start' or (objs[0] or {}).get('version', '').find('mt-node v9.6') != 0: bad1.append('%s: start not first' % t)
        for r, o in zip(raw, objs):
            if not known(o): bad1.append('%s: %s' % (t, r[:80]))
    check('EV1', not bad1, '(%s; starts: %s)' % ('; '.join(bad1[:4]) or 'every line known', {k: (v or {}).get('version') for k, v in firsts.items()}))
    bad7 = []
    for t in ('a', 'b', 'm'):   # every string value of every event: no IPv4 address, no ":port", no path
        for r, o in zip(*events(t)):
            for v in (o or {}).values():
                if isinstance(v, str) and (re.search(r'\d{1,3}(\.\d{1,3}){3}', v) or re.search(r':\d{2,5}', v) or '/' in v or '\\' in v):
                    bad7.append('%s: %s' % (t, r[:90]))
    n_ev = sum(len(events(t)[0]) for t in ('a', 'b', 'm'))
    check('EV7', not bad7, '(%d event lines read; %s)' % (n_ev, '; '.join(bad7[:3]) or 'no address, port or path'))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
if A.json: json.dump(dict(checks=RES), open(A.json, 'w'), indent=1)
sys.exit(0 if RES and n == len(RES) else 1)
