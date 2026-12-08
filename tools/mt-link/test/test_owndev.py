# mt-node v9.8m (round 955; docs\directory-spec.md 3b.9; link-pake-spec 12.8 rule 4): every computer of an owner knows the others.
# test_friends.py's frame (lone nodes on 127.0.0.81-100 outside every home, MTL_TEST_PUBLIC; fake_dht.py on 127.0.0.1:45801-45803,
# two STUN fakes on 127.0.0.1 and 127.0.0.2:45810) with test_pake.py's own pairing (`pake show NAME own`, `pake enter ... own`,
# `pake approve yes`), found through the fake DHT's meeting point. Every computer runs as the release's profile starts it: --dir,
# --card D\day.card, --friends, --peers, --open; the home alone --owner-key. The engine's part (program-spec 132: the friends file
# written from the records) is a thread of this test: each computer's file holds the keys of its `dir owner devices` lines that are
# not its own and not removed.
#   H the home (the owner key), N, C and D three computers paired to it one after the other
#   OD1  an own pairing: N lists two records, H's with home=1 and N's with the name and system N entered; H lists the same (each
#        key's seq, since, home, name and system: what `devs` covers and more); N's D\owner\devrecs holds two lines; the `devices`
#        event on both. ODV-I10: N's file not written for 12 s: no meeting (met=0, sum_out=0, gets=0)
#   OD2  C paired while N is off; N started: N lists C within 60 s of its control port answering; then H, N and C list the same
#        three records and have each seen the two others (ODV-I4) within 150 s
#   OD3  `dir owner name` on H for N: N and C show the new name (seq 2, the same since) within 90 s (the program looks: 30 s
#        meetings); on N the line is refused; an unknown key, 65 bytes of name and a control byte refused on H
#   OD12 OWN_STAT: 40 bytes set on N, read on H and C within 90 s; 513 bytes refused, 512 taken and read on H; a frame with seq 1
#        (lower) sent by N over its own session leaves H's unchanged and counts no o_bad
#   OD14 N stopped, one line of its D\owner\devrecs damaged, started: its log says the dropped line once; within 90 s it lists the
#        three records as H does and its file holds three lines
#   OD4  N stopped, then C 45 s later: on H C's up is 0 (the seconds from the stop said); a `devices` event on H while C's seen
#        crosses 90 s (H looks); C started again: its up 1 on H within 60 s of its control port answering
#   OD5  `dir owner revoke` C on H: H's line revoked=T at once; C says REVOKED and emits `owner` `revoked` self true, H holds its
#        GONE (gone=1) within 90 s; N's line revoked=T and gone=1 within 90 s more
#   OD7  the removed C, over the session that told it, sends OWN_SUM and OWND_ASK: H's o_bad rises by 2 at least, C's sum_in and
#        its records unchanged (it receives nothing)
#   OD6  D stopped, removed on H (N learns it), then H and N stopped and H, N and D started anew: D says REVOKED and H holds its
#        GONE within 90 s of D's control port answering, N within 90 s more. (Not "a day later by the test's clock": pass 1 of
#        round 955 showed MTD_TEST_CLOCK_OFFSET_S moves the directory's clock alone; a dial's card check reads the real clock, so
#        every dial was refused "issued in the future". The 30 days' end is the selftest's ODV case.)
#   OD8  HF (a home of another owner, a head that wants F's block) and F (a home of a third owner, a private member), each in the
#        other's friends file: FHELLO marks and FCARD as 10.11 (HF's hello_in and cards_in at least 1); every frame of 3b.9 sent
#        each way is dropped and counted (o_bad +5 each side), nothing taken (devrecs 1, sum_in 0, met 0 on both)
#   OD9  F out of HF's file (a stranger over its session): each frame twice, OWND with HF's own real DEVREC (a replay): HF's o_bad
#        +10, its PAKE line's o_bad +2 for the two OWN_DEV, F's counters unchanged (silence)
#   OD10 the home is v9.8l (--old-bin): N's step fails "owner unanswered"; N's .owner stays (rule 7)
#   OD11 a home whose D\owner\devices holds 31 keys: 32 records at its start; `pake show NAME own` answers `err own: 32 computers
#        already`; `dir owner revoke` of its own key and of an unknown key refused; one removed: a code is shown again
#   OD13 a home with no other computer of its owner (a public member that wants nothing, a friend of another owner in its file),
#        v9.8m beside v9.8l for 40 s: part=0, no put, no get, no FHELLO, no BEP 44 operation from either address, the same kinds
#        of DHT queries; v9.8m's met=0 and sum_out=0 (ODV-I11)
#   ODL  ODV-I6: no other computer's device key and no name of a record in any node's output or `status` (the PAKE confirm's
#        own event, which shows the owner what he approves, aside)
#   python test_owndev.py BIN [--old-bin ..\out\mt-node-v98l.exe] [--card-exe ..\..\mt-dir\out\mt-card.exe] [--only main,friend,old,max,lone] [--out DIR] [--json out.json]
# Ports 45800-45899 (no other test uses them). About 12 minutes. The key files are the test's own throwaway keys in its folder: never printed.
import argparse, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
HERE = os.path.dirname(os.path.abspath(__file__))
ap.add_argument('--old-bin', default=os.path.join(HERE, '..', 'out', 'mt-node-v98l.exe'))
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default='main,friend,old,max,lone'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
AR = ap.parse_args()
ONLY = set(w for w in AR.only.split(',') if w)
if ONLY - {'main', 'friend', 'old', 'max', 'lone'}: sys.exit('--only takes main, friend, old, max, lone: not %s' % AR.only)
BIN = os.path.abspath(AR.bin); OLD = os.path.abspath(AR.old_bin); CARD = os.path.abspath(AR.card_exe)
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'owndev-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
DHTP, STUNP, ECHO = 45801, 45810, 45820
MODEL, MODEL2 = '5f' * 16, '6a' * 16; HELLO_S = 6
NAME_N = '%D9%84%D8%A7%D8%A8%D8%AA%D9%88%D8%A8'; SYS_N = 'Windows%2011'   # a name in Arabic letters, percent-encoded as the engine sends it
NAME_C, SYS_C = 'zebra%20desk', 'Linux'; NAME_D, SYS_D = 'quokka', 'macOS%2015'; NAME_2, SYS_2 = 'okapi%20room', 'Windows%2012'
procs = []; RES = []; RJ = {}; LOCK = threading.Lock()
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail):
    with LOCK: RES.append((name, bool(ok))); RJ[name] = {'ok': bool(ok), 'detail': str(detail)}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None, test=True):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S)})
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0
    for _ in range(40):
        if time.time() > t_end: break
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
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % k, l); return int(m.group(1)) if m else -1
def wait(pred, cap, step=0.3):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT)
def keys(f):   # (device key, link key) by mt-node's own reading
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True, cwd=OUT).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def owner_key(n):   # an owner key file and its .ownrec (mt-card's `owner new`)
    k = Fp('owner%d.key' % n)
    if not os.path.exists(k): card('owner', 'new', k, Fp('owner%d-recovery.key' % n))
    return k
def friends(path, devs):   # the engine's friends file: one 64-hex key a line, written by a rename
    tmp = path + '.tmp'; open(tmp, 'w').write(''.join(d + '\n' for d in sorted(devs))); os.replace(tmp, path)
def offer(path, seq, pub):
    t = json.dumps({'v': 1, 'seq': seq, 'stop_now': False, 'places': 2, 'public': pub}); tmp = path + '.tmp'; open(tmp, 'w').write(t); os.replace(tmp, path)

class Node:
    def __init__(s, tag, i, owner=None, bin_=None, engine=True, member=None, priv=None, head=False, trust=None, env=None, go=True):
        s.tag, s.ip, s.udp, s.ctl, s.bin = tag, '127.0.0.%d' % (81 + i), 45830 + 2 * i, 45831 + 2 * i, bin_ or BIN
        s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.fr = Fp(tag + '.fr'); s.trust = set(trust or []); friends(s.fr, s.trust)
        s.owner, s.engine, s.env, s.outs, s.p, s.t_ctl = owner, engine, env, [], None, 0
        s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card')]
        s.args += ['--owner-key', owner] if owner else []
        if member:   # (model, first, last): a member's hand-over card, as test_friends.py makes it
            m, a, z = member; own = Fp(tag + '-own'); os.makedirs(own, exist_ok=True)
            card('make', s.key, os.path.join(own, '%d-%d.card' % (a, z)), 0, 'model=' + m, 'split=%d' % a, 'last=%d' % z, 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % ECHO, 'version=95', 'ttl=3600', 'seq=%d' % int(time.time() * 1000))
            s.args += ['--dir-own', own, '--open', '--open-ports', str(ECHO)]
        else: s.args += ['--relay-offer', 'off', '--open']
        if head: s.cards = Fp(tag + '-cards'); s.args += ['--dir-cards', s.cards]
        if priv is not None: s.offer = Fp(tag + '.offer'); offer(s.offer, 1, not priv); s.args += ['--offer', s.offer]
        if go: s.start()
    def start(s, env=None):
        s.outs.append(Fp('%s-%d.out' % (s.tag, len(s.outs) + 1))); e = dict(s.env or {}); e.update(env or {})
        s.p = start([s.bin] + s.args, s.outs[-1], e)
        for _ in range(100):
            if ctl(s.ctl, 'pake status', 1.0).startswith('PAKE'): break
            time.sleep(0.1)
        s.t_ctl = time.time(); return s
    def stop(s):
        p, s.p = s.p, None
        try: p.kill(); p.wait(5)
        except Exception: pass
    def on(s): return s.p is not None and s.p.poll() is None
    def line(s, pre, cmd='status'): return next((l for l in ctl(s.ctl, cmd).splitlines() if l.startswith(pre)), '')
    def ost(s): return s.line('OWNER ', 'dir owner status')
    def frl(s): return s.line('FRIENDS ')
    def pst(s):
        l = s.line('PAKE ', 'pake status'); d = dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv); m = re.search(r' why=(.*?) tries_left=', l); d['why'] = m.group(1) if m else ''; return d
    def devs(s):   # `dir owner devices`: (the REVOKED line's time or None, {device key: its fields}, the answer's last line)
        r = ctl(s.ctl, 'dir owner devices').splitlines(); rv = None; d = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'REVOKED': rv = num(l, 'from')
            elif w[0] == 'DEVICE' and len(w) > 2: d[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
        return rv, d, (r[-1] if r else '')
    def log(s): return ''.join(open(f, encoding='utf-8', errors='replace').read() for f in s.outs)
    def evs(s, what):   # its `owner` events of that kind, over every run
        out = []
        for l in s.log().splitlines():
            if l.startswith('EV1 '):
                try: e = json.loads(l[4:])
                except ValueError: continue
                if e.get('ev') == 'owner' and e.get('what') == what: out.append(e)
        return out
def static(d): return sorted((k, v.get('seq'), v.get('since'), v.get('home'), v.get('name'), v.get('system'), v.get('revoked') != '0', v.get('gone')) for k, v in d.items())
def of(n, m, f):   # computer n's line for computer m: field f
    return n.devs()[1].get(m.dev, {}).get(f)
def look(*ns):
    for n in ns:
        if n.on(): ctl(n.ctl, 'dir owner look')
ENG = []; ENG_STOP = False
def engine():   # the engine's part (program-spec 132): each computer's friends file from its own records
    while not ENG_STOP:
        for n in list(ENG):
            if not n.engine or not n.on(): continue
            _, d, last = n.devs()
            if not last.startswith('ok '): continue
            want = set(k for k, v in d.items() if v.get('self') == '0' and v.get('revoked') == '0') | n.trust
            try: have = set(open(n.fr).read().split())
            except OSError: have = set()
            if want != have: friends(n.fr, want)
        time.sleep(0.5)
def pair(H, N, name, system, cap=40):   # the code shown and entered, each side own; approved
    kn = 'own-%08x' % int.from_bytes(os.urandom(4), 'big'); r = ctl(H.ctl, 'pake show %s own' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    if not m: return dict(ok=False, show=r)
    e = ctl(N.ctl, 'pake enter %s %s %s %s own' % (m.group(1), name, system, kn)).strip()
    tc, _ = wait(lambda: H.pst().get('state') == 'confirm', cap); a = ctl(H.ctl, 'pake approve yes').strip(); t0 = time.time()
    td, _ = wait(lambda: N.pst().get('state') in ('done', 'failed') and H.pst().get('state') in ('done', 'failed'), 45)
    pn, ph = N.pst(), H.pst()
    return dict(ok=pn.get('state') == 'done' and ph.get('state') == 'done', show='ok', enter=e, confirm_s=tc, approve=a, end_s=round(time.time() - t0, 1), n=(pn.get('state'), pn.get('why')), h=(ph.get('state'), ph.get('why')))
def dht_q():   # the fake DHT's queries by source address: {ip: {query: count}} (its log: TIME PORT QUERY from IP:PORT ro=...)
    c = {}
    try:
        for l in open(Fp('fake_dht.log'), encoding='utf-8', errors='replace'):
            w = l.split()
            if len(w) >= 5 and w[3] == 'from': ip = w[4].rsplit(':', 1)[0]; c.setdefault(ip, {}); c[ip][w[2]] = c[ip].get(w[2], 0) + 1
    except OSError: pass
    return c
def frame(n, ty, body): return ctl(n.ctl, 'dir owner test-frame %02x %s' % (ty, body.hex() if body else '-')).strip()   # the test switch: over every session that is up
def sent(r): m = re.match(r'ok (\d+)$', r); return int(m.group(1)) if m else 0

def main_chain():
    O = owner_key(1)
    H = Node('H', 0, owner=O); N = Node('N', 1, engine=False); ENG.extend([H, N])
    # ---- OD1
    p1 = pair(H, N, NAME_N, SYS_N); time.sleep(1.0)
    _, dn, ln = N.devs(); _, dh, lh = H.devs()
    recs = [l for l in (open(os.path.join(N.d, 'owner', 'devrecs')).read().split() if os.path.exists(os.path.join(N.d, 'owner', 'devrecs')) else [])]
    ok = p1['ok'] and len(dn) == 2 and len(dh) == 2 and dn.get(H.dev, {}).get('home') == '1' and dn.get(H.dev, {}).get('self') == '0' and dn.get(N.dev, {}).get('home') == '0' and dn.get(N.dev, {}).get('self') == '1' \
        and dn.get(N.dev, {}).get('name') == NAME_N and dn.get(N.dev, {}).get('system') == SYS_N and static(dn) == static(dh) and ln == 'ok 2' and lh == 'ok 2' and len(recs) == 2 and len(N.evs('devices')) >= 1 and len(H.evs('devices')) >= 1
    check('OD1', ok, 'pairing %s; N lists %d (%s), H lists %d (%s); the same on both %s; N\'s name and system as entered %s; devrecs lines %d; devices events N %d H %d' % (
        {k: v for k, v in p1.items()}, len(dn), ln, len(dh), lh, static(dn) == static(dh), dn.get(N.dev, {}).get('name') == NAME_N and dn.get(N.dev, {}).get('system') == SYS_N, len(recs), len(N.evs('devices')), len(H.evs('devices'))))
    if not p1['ok']: return
    time.sleep(12); on_, fn = N.ost(), N.frl()
    check('OD1 I10', num(on_, 'met') == 0 and num(on_, 'sum_out') == 0 and num(fn, 'gets') == 0 and num(fn, 'keys') == 0, 'N\'s file names no key for 12 s: met=%d sum_out=%d gets=%d (H: %s)' % (num(on_, 'met'), num(on_, 'sum_out'), num(fn, 'gets'), H.frl()[:120]))
    N.engine = True; look(H, N)
    tm, _ = wait(lambda: (of(H, N, 'seen') or '-1') != '-1' and (of(N, H, 'seen') or '-1') != '-1', 120)
    check('OD1 meet', tm is not None, 'H and N have seen each other %s s after N\'s file was written (H: %s | N: %s)' % (tm, H.ost()[-70:], N.ost()[-70:]))
    # ---- OD2
    N.stop(); C = Node('C', 2); ENG.append(C)
    p2 = pair(H, C, NAME_C, SYS_C); D = Node('D', 3); ENG.append(D); p3 = pair(H, D, NAME_D, SYS_D) if p2['ok'] else dict(ok=False)
    D.stop()   # (D waits for OD6: off from here)
    N.start(); look(H, N, C); t0 = N.t_ctl
    t2, _ = wait(lambda: C.dev in N.devs()[1], 60); t2 = None if t2 is None else round(time.time() - t0, 1)
    check('OD2', p2['ok'] and p3['ok'] and t2 is not None, 'C paired while N was off (%s; D %s); N lists C %s s after its control port answered (60)' % (p2['ok'], p3['ok'], t2))
    def mesh(ns):
        ds = [n.devs()[1] for n in ns]
        return all(static(d) == static(ds[0]) for d in ds) and all((ds[i].get(ns[j].dev, {}).get('seen') or '-1') != '-1' for i in range(len(ns)) for j in range(len(ns)) if i != j)
    t2b, _ = wait(lambda: mesh([H, N, C]), 150, 1.0)
    check('OD2 I4', t2b is not None and len(H.devs()[1]) == 4, 'H, N and C list the same records (%d) and have each seen the two others, %s s' % (len(H.devs()[1]), t2b))
    # ---- OD3
    since0 = of(H, N, 'since'); look(H, N, C)
    r3 = ctl(H.ctl, 'dir owner name %s %s %s' % (N.dev, NAME_2, SYS_2)).strip(); r3n = ctl(N.ctl, 'dir owner name %s %s %s' % (N.dev, NAME_2, SYS_2)).strip()
    r3u = ctl(H.ctl, 'dir owner name %s x y' % ('ab' * 32)).strip(); r3l = ctl(H.ctl, 'dir owner name %s %s y' % (N.dev, 'a' * 65)).strip(); r3c = ctl(H.ctl, 'dir owner name %s a%%0Ab y' % N.dev).strip()
    t3, _ = wait(lambda: all(of(x, N, 'name') == NAME_2 and of(x, N, 'system') == SYS_2 and of(x, N, 'seq') == '2' and of(x, N, 'since') == since0 for x in (H, N, C)), 90)
    check('OD3', r3 == 'ok' and t3 is not None and r3n == 'bad: this node runs without --owner-key' and r3u == "bad: not one of this owner's computers" and r3l.startswith('bad: NAME') and r3c.startswith('bad: NAME'),
          'on H "%s"; N and C show the new name, seq 2, the same since after %s s (90); on N "%s"; an unknown key "%s"; 65 bytes "%s"; a control byte "%s"' % (r3, t3, r3n, r3u, r3l[:20], r3c[:20]))
    # ---- OD12
    look(H, N, C); v = os.urandom(40).hex(); r12 = ctl(N.ctl, 'dir owner stat ' + v).strip()
    t12, _ = wait(lambda: of(H, N, 'stat') == v and of(C, N, 'stat') == v, 90)
    r513 = ctl(N.ctl, 'dir owner stat ' + 'ab' * 513).strip(); v2 = os.urandom(512).hex(); r512 = ctl(N.ctl, 'dir owner stat ' + v2).strip()
    t12b, _ = wait(lambda: of(H, N, 'stat') == v2, 90, 0.2)
    ob0 = num(H.ost(), 'o_bad'); rl = frame(N, 0x66, (1).to_bytes(4, 'little') + b'\xaa' * 8); time.sleep(2.0)
    check('OD12', r12 == 'ok' and t12 is not None and r513 == 'bad: over 512 bytes' and r512 == 'ok' and t12b is not None and sent(rl) >= 1 and of(H, N, 'stat') == v2 and num(H.ost(), 'o_bad') == ob0 and of(N, N, 'stat') == v2,
          '40 bytes "%s", on H and C after %s s (90); 513 bytes "%s"; 512 bytes "%s", on H after %s s; a frame of seq 1 over %d session(s): H\'s unchanged %s, o_bad %d -> %d' % (r12, t12, r513, r512, t12b, sent(rl), of(H, N, 'stat') == v2, ob0, num(H.ost(), 'o_bad')))
    # ---- OD14
    N.stop(); f = os.path.join(N.d, 'owner', 'devrecs'); ls = open(f).read().split(); bad_i = next((i for i, l in enumerate(ls) if l[74:138] == C.dev), 0)
    ls[bad_i] = ls[bad_i][:200] + ('0' if ls[bad_i][200] != '0' else '1') + ls[bad_i][201:]; open(f, 'w').write(''.join(l + '\n' for l in ls))
    N.start(); look(H, N, C); n0 = len(N.devs()[1])
    t14, _ = wait(lambda: static(N.devs()[1]) == static(H.devs()[1]), 90)
    said = open(N.outs[-1], encoding='utf-8', errors='replace').read().count('do not check: dropped'); ls2 = open(f).read().split()
    check('OD14', said == 1 and t14 is not None and len(ls2) == len(ls), 'a damaged line of %d: said %d time(s); N listed %d at its start; as H\'s after %s s (90); the file\'s lines %d' % (len(ls), said, n0, t14, len(ls2)))
    # ---- OD4
    look(H); N.stop(); time.sleep(45); look(H); C.stop(); tc0 = time.time()
    tu, _ = wait(lambda: of(H, C, 'up') == '0', 40, 0.2)
    wait(lambda: int(of(H, C, 'seen') or -1) >= 84, 120, 0.5); e0 = len(H.evs('devices')); s0 = of(H, C, 'seen')
    wait(lambda: int(of(H, C, 'seen') or -1) >= 94, 30, 0.5); e1 = len(H.evs('devices')); s1 = of(H, C, 'seen')
    look(H); C.start(); look(C)
    t4, _ = wait(lambda: of(H, C, 'up') == '1', 60, 0.2); t4 = None if t4 is None else round(time.time() - C.t_ctl, 1)
    check('OD4', tu is not None and e1 - e0 >= 1 and t4 is not None, 'C stopped: on H up=0 after %s s; devices events %d -> %d while its seen went %s -> %s (the line 90 s while H looks); started again: up=1 %s s after its control port answered (60)' % (tu, e0, e1, s0, s1, t4))
    N.start(); look(H, N, C); wait(lambda: mesh([H, N, C]), 120, 1.0)
    # ---- OD5 and OD7
    look(H, N, C); nrv0 = len(C.evs('revoked')); r5 = ctl(H.ctl, 'dir owner revoke ' + C.dev).strip(); t50 = time.time(); rvh = of(H, C, 'revoked')
    t5, _ = wait(lambda: C.devs()[0] is not None and of(H, C, 'gone') == '1', 90, 0.2)
    ob0 = num(H.ost(), 'o_bad'); si0 = num(C.ost(), 'sum_in'); nc0 = len(C.devs()[1])
    f1 = frame(C, 0x62, os.urandom(32)); f2 = frame(C, 0x63, b''); time.sleep(2.0)
    ob1 = num(H.ost(), 'o_bad'); si1 = num(C.ost(), 'sum_in'); nc1 = len(C.devs()[1])
    evc = [e for e in C.evs('revoked') if e.get('self') is True]
    t5n, _ = wait(lambda: (of(N, C, 'revoked') or '0') != '0' and of(N, C, 'gone') == '1', 90)
    check('OD5', r5 == 'ok' and (rvh or '0') != '0' and t5 is not None and len(evc) >= 1 and t5n is not None and C.devs()[0] == int(rvh or 0),
          'revoke "%s", H\'s line revoked=%s at once; C says REVOKED and H holds its GONE after %s s (90); C\'s revoked events with self true %d (before %d); N\'s line revoked and gone=1 %s s later (90)' % (r5, 'T' if (rvh or '0') != '0' else rvh, t5, len(evc), nrv0, t5n))
    check('OD7', sent(f1) >= 1 and sent(f2) >= 1 and ob1 - ob0 >= 2 and si1 == si0 and nc1 == nc0 == 4, 'the removed C sent OWN_SUM and OWND_ASK over %d and %d session(s): H\'s o_bad %d -> %d; C\'s sum_in %d -> %d, its records %d -> %d' % (sent(f1), sent(f2), ob0, ob1, si0, si1, nc0, nc1))
    # ---- OD6
    C.stop(); look(H, N); r6 = ctl(H.ctl, 'dir owner revoke ' + D.dev).strip()
    t6n, _ = wait(lambda: (of(N, D, 'revoked') or '0') != '0', 90)
    H.stop(); N.stop(); H.start(); N.start(); D.start(); look(H, N, D)   # (every node anew: nothing of a memory helps)
    t6, _ = wait(lambda: D.devs()[0] is not None and of(H, D, 'gone') == '1', 90, 0.2); t6 = None if t6 is None else round(time.time() - D.t_ctl, 1)
    t6b, _ = wait(lambda: of(N, D, 'gone') == '1', 90)
    evd = [e for e in D.evs('revoked') if e.get('self') is True]
    check('OD6', r6 == 'ok' and t6n is not None and t6 is not None and t6b is not None and len(evd) >= 1, 'D off at its removal ("%s"; N knew after %s s); H, N and D started anew: D says REVOKED and H holds its GONE %s s after D\'s control port answered (90), self true %d; N holds it %s s later (90)' % (r6, t6n, t6, len(evd), t6b))
    # ---- ODL (ODV-I6)
    ns = [H, N, C, D]; hits = []
    names = [NAME_N, NAME_C, NAME_D, NAME_2, 'zebra desk', 'quokka', 'okapi room', bytes.fromhex('d984d8a7d8a8d8aad988d8a8').decode('utf-8')]
    for n in ns:
        text = n.log() + (ctl(n.ctl, 'status') + ctl(n.ctl, 'dir owner status') + ctl(n.ctl, 'pake status') if n.on() else '')
        for l in text.splitlines():
            if l.startswith('EV1 {"ev":"pake"'): continue   # (the confirm's event shows the owner the name he approves: link-pake-spec 12.2)
            for m in ns:
                if m is not n and m.dev in l: hits.append((n.tag, 'the key of ' + m.tag, l[:60]))
            for nm in names:
                if nm in l: hits.append((n.tag, 'a name', l[:60]))
    check('ODL', not hits, 'ODV-I6: lines of H, N, C and D (outputs and status) holding another computer\'s device key or a record\'s name: %d %s' % (len(hits), hits[:4]))

def friend_chain():   # OD8 and OD9
    HF = Node('HF', 5, owner=owner_key(2), engine=False, head=True, go=False); F = Node('F', 6, owner=owner_key(3), engine=False, member=(MODEL, 0, 15), priv=True, go=False)
    friends(HF.fr, [F.dev]); friends(F.fr, [HF.dev]); HF.start(); F.start(); ctl(HF.ctl, 'dir want %s 0 15' % MODEL)
    t8, _ = wait(lambda: num(HF.frl(), 'hello_in') >= 1 and num(HF.frl(), 'cards_in') >= 1 and num(F.frl(), 'hello_in') >= 1, 120, 0.5)
    rec = bytes.fromhex(open(os.path.join(HF.d, 'owner', 'devrecs')).read().split()[0])
    fr = [(0x62, os.urandom(32)), (0x63, b''), (0x64, bytes([1, len(rec)]) + rec), (0x65, os.urandom(205)), (0x66, (7).to_bytes(4, 'little') + b'\x55' * 8)]
    def st(n): o = n.ost(); return dict(o_bad=num(o, 'o_bad'), sum_in=num(o, 'sum_in'), met=num(o, 'met'), devrecs=num(o, 'devrecs'), gones=num(o, 'gones'))
    a0, b0 = st(HF), st(F)
    s1 = [sent(frame(F, ty, b)) for ty, b in fr]; time.sleep(1.5); a1, b1 = st(HF), st(F)
    s2 = [sent(frame(HF, ty, b)) for ty, b in fr]; time.sleep(1.5); a2, b2 = st(HF), st(F)
    ok = t8 is not None and min(s1) >= 1 and min(s2) >= 1 and a1['o_bad'] - a0['o_bad'] >= 5 and b1['o_bad'] == b0['o_bad'] and b2['o_bad'] - b1['o_bad'] >= 5 and a2['o_bad'] == a1['o_bad'] \
        and all(x['sum_in'] == 0 and x['met'] == 0 and x['devrecs'] == 1 and x['gones'] == 0 for x in (a2, b2)) and F.dev not in HF.devs()[1] and HF.dev not in F.devs()[1]
    check('OD8', ok, 'FHELLO marks and FCARD after %s s (HF: hello_in=%d cards_in=%d); F\'s five frames over %s session(s): HF\'s o_bad %d -> %d, F\'s %d -> %d; HF\'s five over %s: F\'s o_bad %d -> %d, HF\'s %d -> %d; at the end HF %s, F %s' % (
        t8, num(HF.frl(), 'hello_in'), num(HF.frl(), 'cards_in'), s1, a0['o_bad'], a1['o_bad'], b0['o_bad'], b1['o_bad'], s2, b1['o_bad'], b2['o_bad'], a1['o_bad'], a2['o_bad'], a2, b2))
    # OD9: F a stranger over its session
    friends(HF.fr, []); wait(lambda: num(HF.frl(), 'keys') == 0, 5, 0.1)
    ctl(HF.ctl, 'pake show x9 own')   # (a pairing's line: with none the PAKE line has no o_bad to read)
    a0, b0 = st(HF), st(F); p0 = int(HF.pst().get('o_bad', -1)); f0 = F.frl()
    s9 = [sent(frame(F, ty, b)) for ty, b in fr + fr]; sd = [sent(frame(F, 0x5F, bytes([2]) + rec)) for _ in range(2)]; time.sleep(2.0)
    a1, b1 = st(HF), st(F); p1 = int(HF.pst().get('o_bad', -1)); f1 = F.frl(); ctl(HF.ctl, 'pake cancel')
    check('OD9', min(s9 + sd) >= 1 and a1['o_bad'] - a0['o_bad'] >= 10 and p1 - p0 >= 2 and b1 == b0 and a1['devrecs'] == 1 and a1['sum_in'] == 0 and num(f1, 'cards_in') == num(f0, 'cards_in'),
          'a stranger\'s frames, each type twice (OWND with HF\'s own record) over %s session(s): HF\'s o_bad %d -> %d; two OWN_DEV: its PAKE line\'s o_bad %d -> %d; F\'s counters unchanged %s (silence), HF\'s devrecs %d' % (s9[:1], a0['o_bad'], a1['o_bad'], p0, p1, b1 == b0, a1['devrecs']))

def old_chain():   # OD10
    HL = Node('HL', 8, owner=owner_key(4), bin_=OLD, engine=False); NL = Node('NL', 9, engine=False)
    p = pair(HL, NL, NAME_N, SYS_N); own = NL.key + '.owner'; ol = open(own).read().split() if os.path.exists(own) else []
    n10 = p.get('n') or ('', '')
    check('OD10', (not p['ok']) and n10[0] == 'failed' and (n10[1] or '').replace('_', ' ') == 'owner unanswered' and len(ol) >= 1, 'the home v9.8l: N\'s step %s, %s s after the approval (H: %s); N\'s .owner holds %d line(s); N lists "%s"' % (p.get('n'), p.get('end_s'), p.get('h'), len(ol), NL.devs()[2]))

def max_chain():   # OD11
    H11 = Node('H11', 10, owner=owner_key(5), engine=False, go=False); os.makedirs(os.path.join(H11.d, 'owner'), exist_ok=True)
    seeded = [os.urandom(32).hex() for _ in range(31)]; open(os.path.join(H11.d, 'owner', 'devices'), 'w').write(''.join(k + '\n' for k in sorted(seeded)))
    H11.start(); n0 = H11.devs()[2]; r1 = ctl(H11.ctl, 'pake show x11 own').strip()
    r2 = ctl(H11.ctl, 'dir owner revoke ' + H11.dev).strip(); r3 = ctl(H11.ctl, 'dir owner revoke ' + 'cd' * 32).strip(); r4 = ctl(H11.ctl, 'dir owner revoke ' + seeded[0]).strip(); r5 = ctl(H11.ctl, 'pake show x11 own').strip()
    check('OD11', n0 == 'ok 32' and r1 == 'err own: 32 computers already' and r2 == "bad: the owner's computer cannot remove itself" and r3 == "bad: not one of this owner's computers" and r4 == 'ok' and re.match(r'code \d{9} life \d+$', r5) is not None,
          '31 keys in D\\owner\\devices: "%s"; pake show own "%s"; revoke of its own key "%s"; of an unknown key "%s"; of one of the 31 "%s"; pake show own then "%s"' % (n0, r1, r2, r3, r4, re.sub(r'\d{9}', '<code>', r5)))

def lone_chain():   # OD13
    stranger = os.urandom(32).hex()
    A = Node('QM', 11, owner=owner_key(6), engine=False, member=(MODEL2, 0, 15), priv=False, trust=[stranger]); B = Node('QL', 12, owner=owner_key(7), bin_=OLD, engine=False, member=(MODEL2, 16, 31), priv=False, trust=[stranger])
    time.sleep(40); fa, fb, oa = A.frl(), B.frl(), A.ost(); q = dht_q(); qa, qb = q.get(A.ip, {}), q.get(B.ip, {})
    same = all(num(fa, k) == num(fb, k) == 0 for k in ('part', 'puts', 'gets', 'hello_out', 'dials')) and num(fa, 'keys') == num(fb, 'keys') == 1
    check('OD13', same and not qa.get('get') and not qa.get('put') and not qb.get('get') and not qb.get('put') and set(qa) == set(qb) and num(oa, 'met') == 0 and num(oa, 'sum_out') == 0 and num(oa, 'devrecs') == 1,
          'a home with no other computer, 40 s: v9.8m part=%d puts=%d gets=%d hello_out=%d, v9.8l part=%d puts=%d gets=%d hello_out=%d; the DHT\'s queries v9.8m %s, v9.8l %s; v9.8m met=%d sum_out=%d devrecs=%d' % (
              num(fa, 'part'), num(fa, 'puts'), num(fa, 'gets'), num(fa, 'hello_out'), num(fb, 'part'), num(fb, 'puts'), num(fb, 'gets'), num(fb, 'hello_out'), sorted(qa.items()), sorted(qb.items()), num(oa, 'met'), num(oa, 'sum_out'), num(oa, 'devrecs')))

if not os.path.exists(BIN) or not os.path.exists(CARD) or not os.path.exists(OLD): sys.exit('test_owndev: %s, %s or %s missing' % (BIN, CARD, OLD))
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], Fp('dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], Fp('stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], Fp('stun2.out'))
time.sleep(0.7)
try:
    threading.Thread(target=engine, daemon=True).start()
    def guard(fn, name):
        def run():
            try: fn()
            except Exception as e: check(name, False, 'the test itself failed: %r' % (e,))
        return run
    side = [threading.Thread(target=guard(fn, nm), daemon=True) for key, fn, nm in (('friend', friend_chain, 'OD8-OD9'), ('old', old_chain, 'OD10'), ('max', max_chain, 'OD11'), ('lone', lone_chain, 'OD13')) if key in ONLY]
    for th in side: th.start(); time.sleep(0.5)
    if 'main' in ONLY: guard(main_chain, 'OD main')()
    for th in side: th.join(400)
except SystemExit: pass
finally:
    ENG_STOP = True
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if AR.json: json.dump(RJ, open(AR.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
