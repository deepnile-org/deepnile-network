# mt-node v9.8o (round 957; docs\directory-spec.md 3b.11): new recovery words on every computer of an owner.
# test_owndev.py's frame (lone nodes on 127.0.0.141-160 outside every home, MTL_TEST_PUBLIC; fake_dht.py on 127.0.0.1:44401-44403,
# two STUN fakes on 127.0.0.1 and 127.0.0.2:44410) with its own pairing. Every computer runs as the release's profile starts it:
# --dir, --card D\day.card, --friends, --peers, --open; the home alone --owner-key. The engine's part is a thread of this test: each
# computer's friends file from its `dir owner devices` lines, and `dir owner look` every 20 s (so the meetings are 30 s apart).
# The two days are WAIT seconds here (MTL_TEST_REC_WAIT_S, a test switch of the node under MTL_TEST: the 10 minutes between two
# writes of the time left and the hour between two unsigned ones by the same scale). The OWNRECs, RECNEWs, RECNOs and SUCCEEDs are
# made by this test from its own throwaway key files (tools\mt-block\suite\ed25519.py): never printed.
#   H the home (the owner key), N, C and D three computers paired to it
#   RC1  a signed RECNEW on H (`ok applied`): N, C and D hold the new OWNREC within 10 s, an `applied` event on each, N's .owner
#        file's second line the new OWNREC and its first unchanged; a signature that does not check and the line on N refused.
#        At the chain's end: on N a SUCCEED by the first recovery key refused, one by the newest taken, a RECNEW after it dropped;
#        H started again holds the newest OWNREC (from D\owner\recnew.last: this test's engine writes no file)
#   RC2  D off; an unsigned RECNEW on H (`ok waiting WAIT`): H (mine=1), N and C (mine=0) wait, the same hash, `left` falling;
#        none applied before WAIT - 1.5 s from when it was first seen waiting there, all by WAIT + 6 s; waiting then applied events
#   RC8  D started after RC2's wait: its own wait (left above WAIT - 6 when first seen, H none); its `dir owner recno`: D none
#        with its OLD OWNREC; H, N and C keep the new one and each holds the RECNO (REC-I2: nothing cancelled there)
#   RC3  unsigned, waiting on H, N and C; `dir owner recno` on N: all three none, the OWNREC unchanged, a `cancelled` event on each;
#        the same RECNEW again refused on H's line and dropped from an OWNR frame (o_bad unchanged)
#   RC4  the same with the no said on H
#   RC9  unsigned waits; H's line with a signed one: `err recnew: one waits`; the signed one in an OWNR frame from H (made by the
#        test): N and C apply it at once, H takes it back from them; the waiting one never applied
#   RC7  (mt-node v9.8q, round 958: the wait by the real date; D is off here and has a say, so rule (a) of REC-I7 cannot hold)
#        unsigned waits. N stopped 6 s in, started WAIT + 5 s after it first waited with a listening time of 8 s
#        (MTL_TEST_REC_HEAR_S): at its start waiting with left 0 and due=1, applied after the listening time and not before
#        (rule b). C stopped, started with the directory's clock 100,000 s forth and a listening time of 600 s: due at once
#        (a clock set forward ends the wait early: named in the spec), held by the return rule, its OWNREC unchanged 3 s later;
#        started with the clock 100,000 s back: not due, left what it still has to run of one whole wait, applied after that
#        much running (REC-I5); started on the true clock: it holds the new OWNREC
#   RC12 (the chain `date`: a home P and two computers Q and R, all on) unsigned waits on the three; Q stopped 5 s in; P and R
#        apply on the date; Q started WAIT + 5 s after it first waited with a listening time of 600 s: waiting with left 0 and
#        due=1, applied once P and R were heard (rule a), long before the 600 s
#   RC13 the same, and R says no while Q is off (P and R none, the OWNREC unchanged): Q started after the date is cancelled
#        with its OLD OWNREC, never applied, and holds the RECNO (REC-I7: the case that made v9.8o count running time)
#   Not emulated: a clock that changes while a node runs (MTD_TEST_CLOCK_OFFSET_S is read once at a start); a v9.8o or v9.8p
#   computer beside v9.8q ones; a lost frame of an OWNR answer of several frames
#   RC5  C removed on H; unsigned waits on H and N; a RECNO signed by C's key for it in OWNR frames over N's own sessions and over
#        C's: H and N still wait, H's o_bad up; `dir owner recno` on C refused. Cancelled by N
#   RC10 forged frames to H over N's own session: a RECNEW of another owner, one whose OWNREC does not check, a RECNO with a wrong
#        signature, one of an unknown device, an OWNR with flags 4 and one cut short: o_bad +1 each, nothing changed; a RECNO of N
#        for a hash that waits nowhere: kept, nothing changed, o_bad not up (as built); a RECNEW naming the held recovery key with
#        a wrong signature: unsigned (waits, never applied at once), cancelled by N; 0x6E, 0x6F and 0x70 each way over the session
#        of two homes of two owners in each other's friends file: o_bad +3 each side, rec_in 0, none
#   RC6  a home with no other computer: unsigned `ok applied` at once; a home whose one other computer was removed just now:
#        `ok waiting`; cancelled; WAIT + 3 s after the removal a new one: `ok applied`
#   RC11 REC-I6: no recovery public key, no RECNEW's hash (its 16 hex either), no signature in any node's output, `status`,
#        `dir owner status` or `pake status`; every `recnew` event holds ev and what alone
#   python test_recnew_node.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--only main,alone,friend,date] [--wait 20] [--out DIR] [--json out.json]
# Ports 44400-44499 (no other test uses them). About 8 minutes. Needs mt-node v9.8q (RC7, RC12 and RC13 read due= and the date).
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
HERE = os.path.dirname(os.path.abspath(__file__))
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default='main,alone,friend,date'); ap.add_argument('--wait', type=int, default=20); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
AR = ap.parse_args()
ONLY = set(w for w in AR.only.split(',') if w)
if ONLY - {'main', 'alone', 'friend', 'date'}: sys.exit('--only takes main, alone, friend, date: not %s' % AR.only)
sys.path.insert(0, os.path.join(HERE, '..', '..', 'mt-block', 'suite'))
import ed25519
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); WAIT = AR.wait
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'recnew-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
DHTP, STUNP, ECHO = 44401, 44410, 44420
MODEL = '5e' * 16; HELLO_S = 6
procs = []; RES = []; RJ = {}; LOCK = threading.Lock()
SECRET = set()   # hex strings that no log may hold (RC11): recovery public keys, RECNEW hashes, signatures
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail):
    with LOCK: RES.append((name, bool(ok))); RJ[name] = {'ok': bool(ok), 'detail': str(detail)}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S), 'MTL_TEST_REC_WAIT_S': str(WAIT)})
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
def wait(pred, cap, step=0.2):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT)
def keys(f):
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True, cwd=OUT).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def owner_key(n):
    k = Fp('owner%d.key' % n)
    if not os.path.exists(k): card('owner', 'new', k, Fp('owner%d-recovery.key' % n))
    return k
def friends(path, devs):
    tmp = path + '.tmp'; open(tmp, 'w').write(''.join(d + '\n' for d in sorted(devs))); os.replace(tmp, path)
def offer(path, seq, pub):
    t = json.dumps({'v': 1, 'seq': seq, 'stop_now': False, 'places': 2, 'public': pub}); tmp = path + '.tmp'; open(tmp, 'w').write(t); os.replace(tmp, path)

# ---- the messages of 3b.11 by this test's own hands (mt-card.h's bytes)
def seed_of(f): return bytes.fromhex(open(f).read().strip())   # (a key file: 64 hex of its seed; never printed)
def pk(seed): return ed25519.public_key(seed)
def u64(v): return int(v).to_bytes(8, 'little')
def ownrec(owner_seed, rec_pk, made): b = b'DNOK1' + pk(owner_seed) + rec_pk + u64(made); return b + ed25519.sign(owner_seed, b'DNILE-OWNREC1' + b)
def recnew(rec, old_pk, old_seed=None):   # signed by the old recovery key when its seed is given, else 64 zero bytes
    b = b'DNRN1' + rec + old_pk; n = b + (ed25519.sign(old_seed, b'DNILE-RECNEW1' + b) if old_seed else bytes(64))
    h = hashlib.blake2b(n, digest_size=32).digest(); SECRET.update([h.hex(), h[:8].hex(), rec[37:69].hex(), old_pk.hex(), rec[77:109].hex()] + ([n[-64:-32].hex()] if old_seed else [])); return n
def rhash(n): return hashlib.blake2b(n, digest_size=32).digest()
def recno(dev_seed, owner_pk, h, t): b = b'DNRX1' + owner_pk + h + pk(dev_seed) + u64(t); s = ed25519.sign(dev_seed, b'DNILE-RECNO1' + b); SECRET.add(s[:32].hex()); return b + s
def succeed(rec_seed, old_owner, new_owner, t): b = b'DNOS1' + old_owner + new_owner + u64(t); return b + ed25519.sign(rec_seed, b'DNILE-SUCCEED1' + b)
def ownr(last=b'', waiting=b'', nos=()): return bytes([(1 if last else 0) | (2 if waiting else 0)]) + last + waiting + bytes([len(nos)]) + b''.join(nos)
def rd(f):
    try: return open(f).read()
    except OSError: return ''
def made_of(rec): return int.from_bytes(rec[69:77], 'little')

class Node:
    def __init__(s, tag, i, owner=None, engine=True, member=None, priv=None, head=False, trust=None, env=None, go=True):
        s.tag, s.ip, s.udp, s.ctl, s.bin = tag, '127.0.0.%d' % (141 + i), 44430 + 2 * i, 44431 + 2 * i, BIN
        s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.fr = Fp(tag + '.fr'); s.trust = set(trust or []); friends(s.fr, s.trust)
        s.owner, s.engine, s.env, s.outs, s.p, s.t_ctl = owner, engine, env, [], None, 0
        s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card')]
        s.args += ['--owner-key', owner] if owner else []
        if member:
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
    def ob(s): return num(s.ost(), 'o_bad')
    def pst(s):
        l = s.line('PAKE ', 'pake status'); d = dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv); m = re.search(r' why=(.*?) tries_left=', l); d['why'] = m.group(1) if m else ''; return d
    def devs(s):
        r = ctl(s.ctl, 'dir owner devices').splitlines(); rv = None; d = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'REVOKED': rv = num(l, 'from')
            elif w[0] == 'DEVICE' and len(w) > 2: d[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
        return rv, d, (r[-1] if r else '')
    def rst(s):   # `dir owner recstat`: state, left, mine, hash, the OWNREC held (hex), the answer's last line
        r = ctl(s.ctl, 'dir owner recstat').splitlines(); d = {'state': '?', 'ownrec': '', 'last': r[-1] if r else ''}
        for l in r:
            if l.startswith('REC '): d.update(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv)
            elif l.startswith('OWNREC '): d['ownrec'] = l.split()[1]
        return d
    def held(s): return s.rst()['ownrec']
    def log(s): return ''.join(open(f, encoding='utf-8', errors='replace').read() for f in s.outs)
    def evs(s, what=None):   # its `recnew` events, over every run
        out = []
        for l in s.log().splitlines():
            if l.startswith('EV1 '):
                try: e = json.loads(l[4:])
                except ValueError: continue
                if e.get('ev') == 'recnew' and (what is None or e.get('what') == what): out.append(e)
        return out
    def nev(s): return tuple(len(s.evs(w)) for w in ('waiting', 'applied', 'cancelled'))
def of(n, m, f): return n.devs()[1].get(m.dev, {}).get(f)
def look(*ns):
    for n in ns:
        if n.on(): ctl(n.ctl, 'dir owner look')
ENG = []; ENG_STOP = False
def engine():   # the engine's part: each computer's friends file from its own records; it looks (30 s meetings)
    t_look = 0
    while not ENG_STOP:
        lk = time.time() - t_look >= 20
        if lk: t_look = time.time()
        for n in list(ENG):
            if not n.engine or not n.on(): continue
            if lk: ctl(n.ctl, 'dir owner look')
            _, d, last = n.devs()
            if not last.startswith('ok '): continue
            want = set(k for k, v in d.items() if v.get('self') == '0' and v.get('revoked') == '0') | n.trust
            try: have = set(open(n.fr).read().split())
            except OSError: have = set()
            if want != have: friends(n.fr, want)
        time.sleep(0.5)
def pair(H, N, name, system, cap=40):
    kn = 'own-%08x' % int.from_bytes(os.urandom(4), 'big'); r = ctl(H.ctl, 'pake show %s own' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    if not m: return dict(ok=False, show=r)
    e = ctl(N.ctl, 'pake enter %s %s %s %s own' % (m.group(1), name, system, kn)).strip()
    tc, _ = wait(lambda: H.pst().get('state') == 'confirm', cap); a = ctl(H.ctl, 'pake approve yes').strip(); t0 = time.time()
    wait(lambda: N.pst().get('state') in ('done', 'failed') and H.pst().get('state') in ('done', 'failed'), 45)
    pn, ph = N.pst(), H.pst()
    return dict(ok=pn.get('state') == 'done' and ph.get('state') == 'done', enter=e, confirm_s=tc, approve=a, end_s=round(time.time() - t0, 1), n=(pn.get('state'), pn.get('why')), h=(ph.get('state'), ph.get('why')))
def frame(n, ty, body): return ctl(n.ctl, 'dir owner test-frame %02x %s' % (ty, body.hex() if body else '-')).strip()   # the node's test switch: over every session that is up
def sent(r): m = re.match(r'ok (\d+)$', r); return int(m.group(1)) if m else 0
def line_new(H, rec, old_pk, sig=None): return ctl(H.ctl, 'dir owner recnew %s %s %s' % (rec.hex(), old_pk.hex(), sig.hex() if sig else '-')).strip()
def all_state(ns, st, cap=10): return wait(lambda: all(n.rst()['state'] == st for n in ns), cap)[0]
def all_held(ns, rec, cap=10): return wait(lambda: all(n.rst()['state'] == 'none' and n.held() == rec.hex() for n in ns), cap)[0]
def follow(ns, rec, cap, tw=None):   # each node: when it was first seen waiting, its first and lowest `left`, its mine and hash, when it was seen holding rec
    tw = dict(tw or {}); ta = {}; l0 = {}; lmin = {}; mine = {}; hs = {}; t_end = time.time() + cap
    while time.time() < t_end and len(ta) < len(ns):
        for n in ns:
            if n in ta: continue
            d = n.rst(); t = time.time()
            if d['state'] == 'waiting':
                tw.setdefault(n, t); l0.setdefault(n, int(d.get('left', -1))); lmin[n] = min(lmin.get(n, 10 ** 9), int(d.get('left', -1))); mine[n] = d.get('mine'); hs[n] = d.get('hash')
            elif d['state'] == 'none' and d['ownrec'] == rec.hex() and n in tw: ta[n] = t
        time.sleep(0.15)
    return tw, ta, l0, lmin, mine, hs
def fmt(ns, d): return ' '.join('%s %s' % (n.tag, ('%.1f' % d[n]) if isinstance(d.get(n), float) else d.get(n)) for n in ns)

def main_chain():
    O = owner_key(1); oseed = seed_of(O); OPK = pk(oseed); rk = [seed_of(Fp('owner1-recovery.key'))]   # (rk[i]: the recovery seeds, the first the one `owner new` made)
    rec0 = bytes.fromhex(open(O + '.ownrec').read().split()[0]); SECRET.update([rec0[37:69].hex(), rec0[77:109].hex()]); made = [made_of(rec0)]
    def new_rec():   # a new OWNREC by the owner key, naming a new recovery key, its made above every one before
        rk.append(os.urandom(32)); made.append(made[-1] + 7); return ownrec(oseed, pk(rk[-1]), made[-1])
    H = Node('H', 0, owner=O); N = Node('N', 1); C = Node('C', 2); D = Node('D', 3); ENG.extend([H, N, C, D])
    p = [pair(H, X, nm, 'Linux') for X, nm in ((N, 'zebra'), (C, 'quokka'), (D, 'okapi'))]
    if not all(x['ok'] for x in p): check('RC setup', False, 'the three pairings: %s' % p); return
    look(H, N, C, D)
    tm, _ = wait(lambda: all(of(H, X, 'up') == '1' and of(X, H, 'up') == '1' for X in (N, C, D)), 150, 0.5)
    check('RC setup', tm is not None and all(n.held() == rec0.hex() and n.rst()['state'] == 'none' for n in (H, N, C, D)), 'N, C and D paired; H has a session up with each after %s s (150); the four hold the first OWNREC, state none (%s)' % (tm, H.ost()[-80:]))
    if tm is None: return
    cur = rec0; ci = 0   # the OWNREC held by H now, and its recovery seed's place in rk

    # ---- RC1 (the signed part)
    own0 = open(N.key + '.owner').read().split(); ev0 = {n: n.nev() for n in (H, N, C, D)}
    rec = new_rec(); n1 = recnew(rec, pk(rk[ci]), rk[ci]); bad = bytearray(n1[-64:]); bad[5] ^= 1
    r_bad = line_new(H, rec, pk(rk[ci]), bytes(bad)); r_n = line_new(N, rec, pk(rk[ci]), n1[-64:]); r_short = ctl(H.ctl, 'dir owner recnew %s' % rec.hex()).strip()
    r1 = line_new(H, rec, pk(rk[ci]), n1[-64:]); t1 = all_held([H, N, C, D], rec); own1 = open(N.key + '.owner').read().split(); ev1 = {n: n.nev() for n in (H, N, C, D)}
    okev = all(ev1[n][1] - ev0[n][1] == 1 and ev1[n][0] == ev0[n][0] for n in (H, N, C, D))
    check('RC1', r1 == 'ok applied' and t1 is not None and okev and len(own1) == 2 and own1[0] == own0[0] and own1[1] == rec.hex() and r_bad == 'err recnew: the signature does not check' and r_n == 'err recnew: not the home' and r_short.startswith('err recnew:'),
          'signed on H: "%s"; H, N, C and D hold the new OWNREC after %s s (10); one applied event and no waiting event on each %s; N\'s .owner: field 13 unchanged %s, its second line the new OWNREC %s; a wrong signature "%s"; the line on N "%s"; three words "%s"' % (
              r1, t1, okev, len(own1) == 2 and own1[0] == own0[0], len(own1) == 2 and own1[1] == rec.hex(), r_bad, r_n, r_short[:40]))
    if t1 is None: return
    cur = rec; ci = len(rk) - 1; rec_d = cur   # (rec_d: what D holds when it is stopped)

    # ---- RC2
    D.stop(); ev0 = {n: n.nev() for n in (H, N, C)}
    rec = new_rec(); n2 = recnew(rec, pk(rk[ci])); r2 = line_new(H, rec, pk(rk[ci])); t_h = time.time()
    tw, ta, l0, lmin, mine, hs = follow([H, N, C], rec, WAIT + 15, {H: t_h}); ev1 = {n: n.nev() for n in (H, N, C)}
    span = {n: ta[n] - tw[n] for n in ta if n in tw}
    f_wait = os.path.join(N.d, 'owner', 'recnew'); f_last = os.path.join(N.d, 'owner', 'recnew.last'); last_n = rd(f_last).split()
    ok2 = r2 == 'ok waiting %d' % WAIT and len(ta) == 3 and all(WAIT - 1.5 <= span[n] <= WAIT + 6 for n in (H, N, C)) and all(lmin[n] < l0[n] <= WAIT for n in (H, N, C)) and mine.get(H) == '1' and mine.get(N) == '0' and mine.get(C) == '0' \
        and len(set(hs.values())) == 1 and hs.get(H) == rhash(n2)[:8].hex() and all(ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] - ev0[n][1] == 1 and ev1[n][2] == ev0[n][2] for n in (H, N, C)) and tw[N] - t_h <= 10 and tw[C] - t_h <= 10 \
        and len(last_n) == 1 and len(last_n[0]) == 484 and rd(f_wait).strip() == ''
    check('RC2', ok2, 'unsigned on H: "%s"; N and C waited %.1f and %.1f s after (10); from first seen waiting to applied: %s s (%.1f to %d); left first %s, lowest %s; mine %s; one hash on the three %s, the RECNEW\'s %s; one waiting and one applied event each %s; N\'s recnew file empty after and recnew.last one line %s' % (
        r2, tw.get(N, 0) - t_h, tw.get(C, 0) - t_h, fmt([H, N, C], span), WAIT - 1.5, WAIT + 6, fmt([H, N, C], l0), fmt([H, N, C], lmin), fmt([H, N, C], mine), len(set(hs.values())) == 1, hs.get(H) == rhash(n2)[:8].hex(),
        all(ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] - ev0[n][1] == 1 for n in (H, N, C)), len(last_n) == 1))
    if len(ta) != 3: return
    cur = rec; ci = len(rk) - 1

    # ---- RC8
    evh0 = {n: n.nev() for n in (H, N, C)}; D.start(); look(H, N, C, D)
    t8, _ = wait(lambda: D.rst()['state'] == 'waiting', 90, 0.2); d8 = D.rst(); h8 = H.rst()['state']
    r8 = ctl(D.ctl, 'dir owner recno').strip(); time.sleep(0.5); d8b = D.rst()
    t8n, _ = wait(lambda: all(num(n.ost(), 'recnos') == 1 for n in (H, N, C)), 60); time.sleep(3.0); d8c = D.rst()
    ok8 = t8 is not None and int(d8.get('left', -1)) > WAIT - 6 and d8.get('mine') == '0' and h8 == 'none' and r8 == 'ok' and d8b['state'] == 'none' and d8b['ownrec'] == rec_d.hex() and d8c['state'] == 'none' and d8c['ownrec'] == rec_d.hex() \
        and t8n is not None and all(n.held() == cur.hex() and n.rst()['state'] == 'none' and n.nev() == evh0[n] for n in (H, N, C)) and D.nev()[2] == 1 and D.nev()[1] == 1
    check('RC8', ok8, 'D started after the others applied: it waits %s s after its start (90), left %s of %d, H %s; its recno "%s": D %s with its old OWNREC %s, 3 s later still %s; H, N and C each hold 1 RECNO after %s s (60), keep the new OWNREC and emitted nothing %s; D\'s events (waiting, applied, cancelled) %s' % (
        t8, d8.get('left'), WAIT, h8, r8, d8b['state'], d8b['ownrec'] == rec_d.hex(), d8c['state'] == 'none' and d8c['ownrec'] == rec_d.hex(), t8n, all(n.nev() == evh0[n] for n in (H, N, C)), D.nev()))
    D.stop()

    # ---- RC3 and RC4
    for name, who in (('RC3', N), ('RC4', H)):
        ev0 = {n: n.nev() for n in (H, N, C)}; rec = new_rec(); nw = recnew(rec, pk(rk[ci])); r = line_new(H, rec, pk(rk[ci])); tws = all_state([H, N, C], 'waiting')
        rn = ctl(who.ctl, 'dir owner recno').strip(); tn = all_held([H, N, C], cur); ev1 = {n: n.nev() for n in (H, N, C)}
        again = line_new(H, rec, pk(rk[ci])); ob0 = (N.ob(), C.ob()); ri0 = num(N.ost(), 'rec_in'); fr = frame(H, 0x70, ownr(waiting=nw)); time.sleep(1.5)
        okev = all(ev1[n][2] - ev0[n][2] == 1 and ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] == ev0[n][1] for n in (H, N, C)); none_r = ctl(who.ctl, 'dir owner recno').strip()
        check(name, r == 'ok waiting %d' % WAIT and tws is not None and rn == 'ok' and tn is not None and okev and again == 'err recnew: not taken' and sent(fr) >= 1 and (N.ob(), C.ob()) == ob0 and num(N.ost(), 'rec_in') > ri0
              and all(n.rst()['state'] == 'none' and n.held() == cur.hex() for n in (H, N, C)) and none_r == 'err recno: none waits',
              'unsigned "%s", the three wait after %s s (10); recno on %s "%s": the three none with the OWNREC unchanged after %s s (10); one waiting and one cancelled event each, none applied %s; the same RECNEW again on H\'s line "%s"; in an OWNR frame over %d session(s): N and C none, o_bad %s -> %s, N\'s rec_in %d -> %d; a second recno "%s"' % (
                  r, tws, who.tag, rn, tn, okev, again, sent(fr), ob0, (N.ob(), C.ob()), ri0, num(N.ost(), 'rec_in'), none_r))
        if tn is None: return

    # ---- RC9
    ev0 = {n: n.nev() for n in (H, N, C)}; recw = new_rec(); r9w = line_new(H, recw, pk(rk[ci])); tws = all_state([H, N, C], 'waiting')
    rec = new_rec(); n9 = recnew(rec, pk(rk[ci]), rk[ci]); r9 = line_new(H, rec, pk(rk[ci]), n9[-64:]); f9 = frame(H, 0x70, ownr(last=n9)); t9 = all_held([H, N, C], rec); time.sleep(3.0)
    ev1 = {n: n.nev() for n in (H, N, C)}; okev = all(ev1[n][1] - ev0[n][1] == 1 and ev1[n][0] - ev0[n][0] == 1 for n in (H, N, C))
    check('RC9', r9w == 'ok waiting %d' % WAIT and tws is not None and r9 == 'err recnew: one waits' and sent(f9) >= 1 and t9 is not None and okev and all(n.rst()['state'] == 'none' and n.held() == rec.hex() for n in (H, N, C)),
          'unsigned waits on the three (%s s); a signed one on H\'s line "%s"; in an OWNR frame from H over %d session(s): H, N and C hold the signed one\'s OWNREC, none waiting, after %s s (10), the same 3 s later %s; one waiting and one applied event each %s' % (
              tws, r9, sent(f9), t9, all(n.held() == rec.hex() for n in (H, N, C)), okev))
    if t9 is None: return
    cur = rec; ci = len(rk) - 1

    # ---- RC7 (v9.8q, round 958: the wait by the real date. D is off and has a say, so rule (a) cannot hold on N or C: the
    # listening time, rule (b), is what applies; RC12 and RC13 hold rule (a))
    HEAR = 8
    rec = new_rec(); r7 = line_new(H, rec, pk(rk[ci])); t_h = time.time(); tws = all_state([H, N, C], 'waiting'); t_w = time.time()
    time.sleep(max(0.0, t_h + 6 - time.time())); ln = int(N.rst().get('left', -1)); N.stop(); lc = int(C.rst().get('left', -1)); C.stop()
    C.start({'MTD_TEST_CLOCK_OFFSET_S': '100000', 'MTL_TEST_REC_HEAR_S': '600'}); c1 = C.rst(); time.sleep(3.0); c1b = C.rst(); C.stop()   # the clock forth: due at once, held by the return rule
    C.start({'MTD_TEST_CLOCK_OFFSET_S': '-100000'}); c2 = C.rst(); t_c2 = time.time(); l2 = int(c2.get('left', -1))   # the clock back: what it still has to run
    t_nstart = t_w + WAIT + 5; h7 = n7 = {}; t_n = None; tc = tn = None; t_end = t_nstart + HEAR + 14
    while time.time() < t_end and (tc is None or tn is None):   # (both followed in one loop: each time is its own)
        if t_n is None and time.time() >= t_nstart: h7 = H.rst(); N.start({'MTL_TEST_REC_HEAR_S': str(HEAR)}); n7 = N.rst(); t_n = time.time(); look(H, N)
        if tc is None and C.rst()['state'] == 'none' and C.held() == rec.hex(): tc = round(time.time() - t_c2, 1)
        if t_n is not None and tn is None and N.rst()['state'] == 'none' and N.held() == rec.hex(): tn = round(time.time() - t_n, 1)
        time.sleep(0.15)
    C.stop(); C.start(); c3 = C.rst()   # on the true clock again for the cases that follow
    okn = n7.get('state') == 'waiting' and n7.get('left') == '0' and n7.get('due') == '1' and tn is not None and HEAR - 2 <= tn <= HEAR + 6 and h7.get('state') == 'none' and h7.get('ownrec') == rec.hex()
    okc = all(x['state'] == 'waiting' and x.get('left') == '0' and x.get('due') == '1' and x['ownrec'] == cur.hex() for x in (c1, c1b)) and c2['state'] == 'waiting' and c2.get('due') == '0' and lc - 9 <= l2 <= lc - 2 \
        and tc is not None and l2 - 2.5 <= tc <= l2 + 6 and c3['state'] == 'none' and c3['ownrec'] == rec.hex()
    check('RC7', r7 == 'ok waiting %d' % WAIT and tws is not None and okn and okc,
          'unsigned "%s". N stopped with left %d, started %.1f s after it first waited (H %s by then) with a listening time of %d s: %s left %s due %s hear %s, applied %s s after its start (%d to %d: rule b, D is off). C stopped with left %d; the clock 100,000 s forth: %s left %s due %s, 3 s later %s due %s with its OWNREC unchanged %s; 100,000 s back: %s left %s due %s (%d to %d: what it still had to run), applied %s s after that start (%.1f to %d); on the true clock again: %s with the new OWNREC %s' % (
              r7, ln, (t_n or 0) - t_w, h7.get('state'), HEAR, n7.get('state'), n7.get('left'), n7.get('due'), n7.get('hear'), tn, HEAR - 2, HEAR + 6, lc, c1['state'], c1.get('left'), c1.get('due'), c1b['state'], c1b.get('due'), c1b['ownrec'] == cur.hex(),
              c2['state'], c2.get('left'), c2.get('due'), lc - 9, lc - 2, tc, l2 - 2.5, l2 + 6, c3['state'], c3['ownrec'] == rec.hex()))
    if tn is None or tc is None: return
    cur = rec; ci = len(rk) - 1

    # ---- RC5 (round 957c: N was started again in RC7; its session with H is met as an own session again before the case begins)
    look(H, N); wait(lambda: of(H, N, 'up') == '1' and of(N, H, 'up') == '1', 120, 0.5)
    look(H, N, C); r5 = ctl(H.ctl, 'dir owner revoke ' + C.dev).strip(); t5, _ = wait(lambda: (of(N, C, 'revoked') or '0') != '0', 90)
    rec = new_rec(); n5 = recnew(rec, pk(rk[ci])); r5w = line_new(H, rec, pk(rk[ci])); tws = all_state([H, N], 'waiting', 45)
    no_c = recno(seed_of(C.key), OPK, rhash(n5), int(time.time())); ob0 = H.ob(); f5n = frame(N, 0x70, ownr(nos=[no_c])); time.sleep(1.5); ob1 = H.ob(); nob0 = N.ob()
    f5c = frame(C, 0x70, ownr(nos=[no_c])); time.sleep(1.5); ob2 = H.ob(); nob1 = N.ob(); s5 = (H.rst()['state'], N.rst()['state']); r5c = ctl(C.ctl, 'dir owner recno').strip(); c5 = C.rst()
    r5n = ctl(N.ctl, 'dir owner recno').strip(); t5n = all_held([H, N], cur)
    check('RC5', r5 == 'ok' and t5 is not None and r5w == 'ok waiting %d' % WAIT and tws is not None and sent(f5n) >= 1 and ob1 - ob0 >= 1 and (sent(f5c) == 0 or (ob2 - ob1) + (nob1 - nob0) >= 1) and s5 == ('waiting', 'waiting')
          and r5c.startswith('err recno:') and c5['state'] == 'none' and c5['ownrec'] == cur.hex() and r5n == 'ok' and t5n is not None,
          'C removed on H ("%s"; N knows after %s s); unsigned "%s", H and N wait after %s s (45: a meeting); C\'s RECNO for it over %d own session(s) of N: H\'s o_bad %d -> %d; over %d session(s) of C: H\'s %d -> %d, N\'s %d -> %d; H and N still %s; recno on C "%s", C %s; then N\'s recno "%s": H and N none after %s s' % (
              r5, t5, r5w, tws, sent(f5n), ob0, ob1, sent(f5c), ob1, ob2, nob0, nob1, s5, r5c, c5['state'], r5n, t5n))
    C.stop()
    if t5n is None: return

    # ---- RC10 (H and N alone are on)
    time.sleep(1.0); st0 = (H.rst()['state'], H.held(), num(H.ost(), 'recnos')); steps = []
    def shot(what, body, want_bad, want_nos=0):
        b0, n0 = H.ob(), num(H.ost(), 'recnos'); f = frame(N, 0x70, body); time.sleep(0.8); b1, n1_ = H.ob(), num(H.ost(), 'recnos'); h = H.rst()
        steps.append((what, sent(f) >= 1 and b1 - b0 == want_bad and n1_ - n0 == want_nos and h['state'] == 'none' and h['ownrec'] == cur.hex(), 'o_bad +%d recnos +%d' % (b1 - b0, n1_ - n0)))
    o9 = seed_of(owner_key(9)); other = ownrec(o9, pk(os.urandom(32)), made[-1] + 50); shot('a RECNEW of another owner', ownr(waiting=recnew(other, pk(rk[ci]))), 1)
    x = bytearray(recnew(new_rec(), pk(rk[ci]))); x[50] ^= 1; shot('a RECNEW whose OWNREC does not check', ownr(waiting=bytes(x)), 1)
    hh = os.urandom(32); x = bytearray(recno(seed_of(N.key), OPK, hh, int(time.time()))); x[-1] ^= 1; shot('a RECNO with a wrong signature', ownr(nos=[bytes(x)]), 1)
    shot('a RECNO of a device no record names', ownr(nos=[recno(os.urandom(32), OPK, hh, int(time.time()))]), 1)
    shot('an OWNR with flags 4', bytes([4, 0]), 1); shot('an OWNR cut short', bytes([2]) + os.urandom(100), 1)
    shot('a RECNO of N for a hash that waits nowhere (kept, as built)', ownr(nos=[recno(seed_of(N.key), OPK, os.urandom(32), int(time.time()))]), 0, 1)
    rec = new_rec(); nx = recnew(rec, pk(rk[ci]), os.urandom(32)); ev0 = H.nev(); b0 = H.ob(); fx = frame(N, 0x70, ownr(last=nx)); tx = all_state([H, N], 'waiting'); hx = H.rst(); bx = H.ob()
    rxn = ctl(N.ctl, 'dir owner recno').strip(); txn = all_held([H, N], cur); ev1 = H.nev()
    okx = sent(fx) >= 1 and tx is not None and hx['ownrec'] == cur.hex() and bx == b0 and rxn == 'ok' and txn is not None and ev1[1] == ev0[1] and ev1[0] - ev0[0] == 1 and ev1[2] - ev0[2] == 1
    check('RC10', all(s[1] for s in steps) and okx, 'over N\'s own session to H (H none and its OWNREC unchanged after each): %s; a RECNEW naming the held recovery key with a wrong signature: H and N wait after %s s (unsigned, not applied: %s, o_bad +%d), N\'s recno "%s", none after %s s, H\'s applied events +%d' % (
        '; '.join('%s: %s %s' % (w, 'ok' if ok else 'WRONG', d) for w, ok, d in steps), tx, hx['ownrec'] == cur.hex(), bx - b0, rxn, txn, ev1[1] - ev0[1]))

    # ---- RC1 (the end): SUCCEEDs on N, a RECNEW after one, the home started again
    newo = pk(os.urandom(32)); fo, fn_ = Fp('succeed-old.txt'), Fp('succeed-new.txt')
    open(fo, 'w').write(succeed(rk[0], OPK, newo, int(time.time())).hex() + '\n'); open(fn_, 'w').write(succeed(rk[ci], OPK, newo, int(time.time())).hex() + '\n')
    so = ctl(N.ctl, 'dir owner succeed ' + fo).strip(); sn = ctl(N.ctl, 'dir owner succeed ' + fn_).strip(); nos_n = num(N.ost(), 'recnos')
    rec = new_rec(); ns_ = recnew(rec, pk(rk[ci]), rk[ci]); nb0 = N.ob(); rs = line_new(H, rec, pk(rk[ci]), ns_[-64:]); time.sleep(3.0); ns2 = N.rst(); hs2 = H.rst(); nb1 = N.ob()
    H.stop(); H.start(); hr = H.rst()
    check('RC1 end', so.startswith('bad: not a SUCCEED') and sn == 'ok' and rs == 'ok applied' and hs2['ownrec'] == rec.hex() and ns2['state'] == 'none' and ns2['ownrec'] == cur.hex() and nb1 == nb0 and hr['ownrec'] == rec.hex() and hr['state'] == 'none',
          'on N a SUCCEED by the first recovery key "%s", by the newest "%s" (its RECNOs then %d); a signed RECNEW after it: H "%s", N 3 s later %s with the OWNREC it had %s, its o_bad %d -> %d; H started again holds the newest OWNREC %s' % (
              so[:40], sn, nos_n, rs, ns2['state'], ns2['ownrec'] == cur.hex(), nb0, nb1, hr['ownrec'] == rec.hex()))

    # ---- RC11 (REC-I6)
    time.sleep(0.5); hits = []; evbad = 0; ns = [H, N, C, D] + EXTRA; secrets = list(SECRET)
    for n in ns:
        text = n.log() + (ctl(n.ctl, 'status') + ctl(n.ctl, 'dir owner status') + ctl(n.ctl, 'pake status') if n.on() else '')
        for l in text.splitlines():
            for sx in secrets:
                if sx in l: hits.append((n.tag, l[:50]))
        evbad += sum(1 for e in n.evs() if set(e) != {'ev', 'what'})
    check('RC11', not hits and evbad == 0 and len(SECRET) > 40, 'REC-I6: lines of %d nodes (outputs and status) holding one of %d strings (recovery public keys, RECNEW hashes and their 16 hex, signatures\' halves): %d %s; recnew events with more than ev and what: %d' % (len(ns), len(SECRET), len(hits), hits[:3], evbad))

EXTRA = []
def alone_chain():   # RC6
    O6 = owner_key(6); s6 = seed_of(O6); r6 = bytes.fromhex(open(O6 + '.ownrec').read().split()[0]); k6 = seed_of(Fp('owner6-recovery.key'))
    A = Node('A', 5, owner=O6, engine=False); EXTRA.append(A)
    rec = ownrec(s6, pk(os.urandom(32)), made_of(r6) + 5); recnew(rec, pk(k6)); ra = line_new(A, rec, pk(k6)); a = A.rst()
    O7 = owner_key(7); s7 = seed_of(O7); r7 = bytes.fromhex(open(O7 + '.ownrec').read().split()[0]); k7 = seed_of(Fp('owner7-recovery.key'))
    B = Node('B', 6, owner=O7); B2 = Node('B2', 7); ENG.extend([B, B2]); EXTRA.extend([B, B2]); p = pair(B, B2, 'gnu', 'Linux')
    rv = ctl(B.ctl, 'dir owner revoke ' + B2.dev).strip(); t_rv = time.time()
    rec1 = ownrec(s7, pk(os.urandom(32)), made_of(r7) + 5); recnew(rec1, pk(k7)); rb1 = line_new(B, rec1, pk(k7)); b1 = B.rst(); rno = ctl(B.ctl, 'dir owner recno').strip(); b1n = B.rst()
    time.sleep(max(0.0, t_rv + WAIT + 3 - time.time()))
    rec2 = ownrec(s7, pk(os.urandom(32)), made_of(r7) + 9); recnew(rec2, pk(k7)); rb2 = line_new(B, rec2, pk(k7)); b2 = B.rst(); time.sleep(1.5); b2x = B2.rst()
    check('RC6', ra == 'ok applied' and a['state'] == 'none' and a['ownrec'] == rec.hex() and A.nev() == (0, 1, 0) and p.get('ok') and rv == 'ok' and rb1 == 'ok waiting %d' % WAIT and b1['state'] == 'waiting' and b1.get('mine') == '1' and rno == 'ok' and b1n['state'] == 'none' and b1n['ownrec'] == r7.hex()
          and rb2 == 'ok applied' and b2['state'] == 'none' and b2['ownrec'] == rec2.hex() and b2x['ownrec'] == r7.hex() and b2x['state'] == 'none',
          'a home alone, unsigned: "%s", its events (waiting, applied, cancelled) %s; a home whose one other computer was removed just now ("%s"): "%s", its own recno "%s"; %d s after the removal a new one: "%s"; the removed computer still holds the first OWNREC %s, state %s' % (
              ra, A.nev(), rv, rb1, rno, WAIT + 3, rb2, b2x['ownrec'] == r7.hex(), b2x['state']))

def date_chain():   # RC12 and RC13 (mt-node v9.8q, round 958; 3b.11 "The date", REC-I7): a computer off across the date, every other computer of its owner on
    O4 = owner_key(4); s4 = seed_of(O4); r0 = bytes.fromhex(open(O4 + '.ownrec').read().split()[0]); k4 = seed_of(Fp('owner4-recovery.key')); SECRET.update([r0[37:69].hex(), r0[77:109].hex()])
    P = Node('P', 10, owner=O4); Q = Node('Q', 11); R = Node('R', 12); ENG.extend([P, Q, R]); EXTRA.extend([P, Q, R])
    p = [pair(P, X, nm, 'Linux') for X, nm in ((Q, 'heron'), (R, 'ibis'))]
    if not all(x['ok'] for x in p): check('RC12', False, 'the two pairings: %s' % p); return
    def met(cap=150):   # each of the three says each other is up (Q and R meet through their friends files, which this test's engine writes)
        look(P, Q, R); return wait(lambda: all(of(a, b_, 'up') == '1' for a in (P, Q, R) for b_ in (P, Q, R) if a is not b_), cap, 0.5)[0]
    mk = [made_of(r0)]; cur = r0; HEAR = 600
    def new_rec(): mk.append(mk[-1] + 7); return ownrec(s4, pk(os.urandom(32)), mk[-1])
    tm = met()
    if tm is None: check('RC12', False, 'P, Q and R do not all say each other up after 150 s'); return
    # ---- RC12: no RECNO was said: applied at its start once the others were heard (rule a)
    rec = new_rec(); recnew(rec, pk(k4)); r12 = line_new(P, rec, pk(k4)); tws = all_state([P, Q, R], 'waiting'); t_w = time.time()
    time.sleep(5.0); lq = Q.rst().get('left'); Q.stop(); tpr = all_held([P, R], rec, WAIT + 10)
    time.sleep(max(0.0, t_w + WAIT + 5 - time.time())); ev0 = Q.nev(); Q.start({'MTL_TEST_REC_HEAR_S': str(HEAR)}); q0 = Q.rst(); t_q = time.time(); look(P, Q, R)
    tq, _ = wait(lambda: Q.rst()['state'] == 'none' and Q.held() == rec.hex(), 120); ev1 = Q.nev()
    check('RC12', r12 == 'ok waiting %d' % WAIT and tws is not None and tpr is not None and q0['state'] == 'waiting' and q0.get('left') == '0' and q0.get('due') == '1' and q0['ownrec'] == cur.hex() and tq is not None
          and ev1[1] - ev0[1] == 1 and ev1[2] == ev0[2],
          'the three met after %s s; unsigned "%s", the three wait after %s s; Q stopped with left %s; P and R hold the new OWNREC %s s after (the date; Q off: rule b); Q started %.1f s after it first waited with a listening time of %d s: %s left %s due %s hear %s; it holds the new OWNREC %s s after its start (120: P and R heard, rule a); its events (waiting, applied, cancelled) %s -> %s' % (
              tm, r12, tws, lq, tpr, t_q - t_w, HEAR, q0['state'], q0.get('left'), q0.get('due'), q0.get('hear'), tq, ev0, ev1))
    if tq is None: return
    cur = rec
    # ---- RC13: a RECNO was said while it was off: never applied
    tm2 = met()
    rec = new_rec(); recnew(rec, pk(k4)); r13 = line_new(P, rec, pk(k4)); tws = all_state([P, Q, R], 'waiting', 45); t_w = time.time()
    time.sleep(5.0); Q.stop(); rno = ctl(R.ctl, 'dir owner recno').strip(); tpr = all_held([P, R], cur)
    time.sleep(max(0.0, t_w + WAIT + 5 - time.time())); ev0 = Q.nev(); Q.start({'MTL_TEST_REC_HEAR_S': str(HEAR)}); q0 = Q.rst(); t_q = time.time(); look(P, Q, R)
    tq, _ = wait(lambda: Q.rst()['state'] == 'none', 120); time.sleep(3.0); q1 = Q.rst(); ev1 = Q.nev(); nq = num(Q.ost(), 'recnos')
    check('RC13', tm2 is not None and r13 == 'ok waiting %d' % WAIT and tws is not None and rno == 'ok' and tpr is not None and q0['state'] == 'waiting' and q0.get('left') == '0' and q0.get('due') == '1' and tq is not None
          and q1['state'] == 'none' and q1['ownrec'] == cur.hex() and ev1[1] == ev0[1] and ev1[2] - ev0[2] == 1 and nq == 1 and all(n.held() == cur.hex() for n in (P, R)),
          'the three met again after %s s; unsigned "%s", the three wait after %s s (45); Q stopped; R\'s recno "%s": P and R none with the OWNREC unchanged after %s s; Q started %.1f s after it first waited (the date past) with a listening time of %d s: %s left %s due %s; %s s after its start (120) it is %s with its OLD OWNREC %s, holding %d RECNO; its events (waiting, applied, cancelled) %s -> %s: never applied' % (
              tm2, r13, tws, rno, tpr, t_q - t_w, HEAR, q0['state'], q0.get('left'), q0.get('due'), tq, q1['state'], q1['ownrec'] == cur.hex(), nq, ev0, ev1))

def friend_chain():   # RC10's last part: the frames over a session of two owners' homes (REC-I3)
    HF = Node('HF', 8, owner=owner_key(2), engine=False, head=True, go=False); F = Node('F', 9, owner=owner_key(3), engine=False, member=(MODEL, 0, 15), priv=True, go=False); EXTRA.extend([HF, F])
    friends(HF.fr, [F.dev]); friends(F.fr, [HF.dev]); HF.start(); F.start(); ctl(HF.ctl, 'dir want %s 0 15' % MODEL)
    t8, _ = wait(lambda: num(HF.frl(), 'hello_in') >= 1 and num(HF.frl(), 'cards_in') >= 1 and num(F.frl(), 'hello_in') >= 1, 120, 0.5)
    def mk(o_file, r_file):   # a RECNEW of that owner, well formed and unsigned
        s = seed_of(o_file); r = bytes.fromhex(open(o_file + '.ownrec').read().split()[0]); return recnew(ownrec(s, pk(os.urandom(32)), made_of(r) + 5), pk(seed_of(r_file)))
    def st(n): o = n.ost(); r = n.rst(); return dict(o_bad=num(o, 'o_bad'), rec_in=num(o, 'rec_in'), recnos=num(o, 'recnos'), state=r['state'])
    held0 = (HF.held(), F.held()); a0, b0 = st(HF), st(F)
    s1 = [sent(frame(F, ty, b)) for ty, b in ((0x6E, os.urandom(16)), (0x6F, b''), (0x70, ownr(waiting=mk(owner_key(2), Fp('owner2-recovery.key')))))]; time.sleep(1.5); a1, b1 = st(HF), st(F)
    s2 = [sent(frame(HF, ty, b)) for ty, b in ((0x6E, os.urandom(16)), (0x6F, b''), (0x70, ownr(waiting=mk(owner_key(3), Fp('owner3-recovery.key')))))]; time.sleep(1.5); a2, b2 = st(HF), st(F)
    ok = t8 is not None and min(s1) >= 1 and min(s2) >= 1 and a1['o_bad'] - a0['o_bad'] >= sum(s1) and b1['o_bad'] == b0['o_bad'] and b2['o_bad'] - b1['o_bad'] >= sum(s2) and a2['o_bad'] == a1['o_bad'] \
        and all(x['rec_in'] == 0 and x['recnos'] == 0 and x['state'] == 'none' for x in (a2, b2)) and (HF.held(), F.held()) == held0
    check('RC10 friend', ok, 'two homes of two owners, each in the other\'s friends file (marks after %s s): F\'s 0x6E, 0x6F and 0x70 (a RECNEW of HF\'s own owner, well formed) over %s session(s): HF\'s o_bad %d -> %d, F\'s %d -> %d; HF\'s three over %s: F\'s o_bad %d -> %d, HF\'s %d -> %d; at the end HF %s, F %s; their OWNRECs unchanged %s' % (
        t8, s1, a0['o_bad'], a1['o_bad'], b0['o_bad'], b1['o_bad'], s2, b1['o_bad'], b2['o_bad'], a1['o_bad'], a2['o_bad'], a2, b2, (HF.held(), F.held()) == held0))

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_recnew_node: %s or %s missing' % (BIN, CARD))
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
    side = [threading.Thread(target=guard(fn, nm), daemon=True) for key, fn, nm in (('alone', alone_chain, 'RC6'), ('friend', friend_chain, 'RC10 friend'), ('date', date_chain, 'RC12 and RC13')) if key in ONLY]
    for th in side: th.start(); time.sleep(0.5)
    if 'main' in ONLY: guard(main_chain, 'RC main')()
    for th in side: th.join(600)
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
