# mt-node v9.8r (round 959; docs\directory-spec.md 3b.12): a friendship from an invite (the inviting home's link key and a secret;
# no code, no PAKE). WRITTEN IN ROUND 959 AND NOT RUN THERE (the owner's decision of 9 Dec 2026: every trial is gathered at the end).
# test_frcarry.py's frame, copied (lone nodes on 127.0.0.101-135 outside every home, MTL_TEST_PUBLIC; fake_dht.py on
# 127.0.0.1:44301-44303, two STUN fakes on 127.0.0.1 and 127.0.0.2:44310): never run beside test_frcarry.py or test_owndev.py.
# Every computer runs as the release's profile starts it: --dir, --card D\day.card, --friends, --peers, --open; a home alone
# --owner-key. The engine's part (the friends file written from the lists; `dir owner look` and `dir friend look` every 45 s) is a
# thread of this test. An invite's text is a secret: this test never prints one, nor the secret inside it (lengths and yes/no only).
#   main (A and B two homes of two owners; A2 a computer of A's owner; C a third owner's home)
#   FI2  the text `invite-new` answers: k and 120 characters of a-z and 2-7; given to `invite-take` with one character changed, cut
#        by one, as nine digits, with another form's byte (its check right): each `err the invite's text does not check`; a second
#        `invite-new` while the first lives: `busy invite`
#   FI1  B takes it written in upper case: both `done`; each lists the other `mutual` (A's two devices on B's list, B's one on
#        A's), the same made; A's `invite` events waiting, signing, done and B's looking, signing, done, the done one with the
#        other owner's key; a `friend` `made` on both; A's D\owner\invite gone; A's file there while it waited
#   FI4  C takes the same text after it: failed "used", C lists nothing, A's list unchanged; B takes it a second time: "used"
#   FI11 A2 lists B mutual with its device after an own session (as FC6)
#   FI12 FRI-I6: no invite's text (in either case), no secret, no owner key and no device key of the other owner's computers in any
#        output, status line or event of A, A2, B and C (the done event's "friend" field aside, which the spec gives to the engine)
#   own (P and Q two homes started with one owner key; J a computer with no owner key)
#   FI13 on J: `invite-new` and `invite-take` refused, `err invite needs --owner-key ...`; `invite-cancel` with none: `err no invite`;
#        `invite-status` with none: the two `state=none` lines; a wrong line: the usage
#   FI3  P's invite taken on P: `err your own invite`; on Q: both failed "your own invite", nothing kept, P's file gone
#   life (E and F two homes; MTL_TEST_INV_LIFE_S=20 on E: the 24 hours as 20 s)
#   FI5  nobody takes it: E failed "expired" at its time, the file gone; the dead text taken on F: `err the invite is over`
#   FI6  `invite-cancel made` on E: failed "cancelled", the file gone; F takes the cancelled text: `ok`, then failed "expired" at
#        the text's time and never paired; a new invite, F takes one of a stopped home and cancels: `invite-cancel taken` "cancelled"
#   slots (G a home with G2 a new computer; H, I and K three other owners' homes; M a home that is stopped)
#   FI7  on G at once: a pairing code shown, a friend's code shown, an invite made, an invite being taken (M's, M stopped: it
#        looks). A second `invite-new` and a second `invite-take`: `busy invite`. Then each ends by itself: G2 pairs with the
#        pairing code, H befriends by the friend's code, I takes G's invite, G cancels its take and takes K's: G lists H, I and K
#        mutual and G2 among its computers (FRI-I7)
#   restart (R and S; T and U; MTL_TEST_INV_LIFE_S=45 on T)
#   FI8  R stopped while its invite waits (its file there) and started: `waiting` again with less left; S takes it: both done
#   FI9  T stops right after PAIRED (the node's MTL_TEST_PAIR_DIE) and is started without the switch: no invite lives on T (its
#        start says a key was paired with it; the file gone); U ends failed, "expired" at the text's time (3b.12's named limit:
#        "used" is not told after a restart) or "no answer" when its session was sealed before T stopped; nothing mutual
#   cut (three fresh pairs of homes, MTL_TEST_FR_CUT 1, 2, 3 as FC4, the step in an invite's session)
#   FI10 1: both failed "no answer", one side lists the other unconfirmed, the other nothing; 2: L done and mutual, U failed, then
#        mutual at the meeting that confirms; 3: both mutual in the end
#   lan (NOT in the default list: natbox.py's homes, as test_pake.py's; --only lan)
#   FI14 two homes of two owners inside ONE natbox home that loops nothing back (hairpin 0, its broadcast on), the DHT off: the
#        taking side's query (q_out above 0) and the beacon pair them: both done
#   hard (NOT in the default list; --only hard)
#   FI15 two homes behind two routers with no direct path (each maps by address and port and filters by address and port), the
#        DHT on, MTL_TEST_INV_LIFE_S=40: both failed "expired", nothing kept. THE NAMED GAP of 3b.12 (no relay carries an invite's
#        first contact): the day a relay does, this case turns and its expectation with it
#   ROUND 974 (mt-node v9.8y; directory-spec 3b.12a: an invite for one owner key). WRITTEN, NOT RUN. `dir friend invite-new NAME for
#   OWNERKEY`: the binding is the inviting home's alone; the owner keys are read from the test's own .ownrec files and never printed.
#   bound (BA, BB and BC three owners' homes)
#   FI25 the line: a key of 63 and of 65 characters and one with a `g`: `err the owner key: 64 hex characters`; BA's own key: `err your
#        own owner key`; `... NAME to KEY` and `... NAME for`: the usage; the key in upper case: an invite; its status line ends
#        `bound=1`, its file's one line begins DNFI1B and has five words; an unbound invite's line has no `bound=` and its file DNFI1;
#        the named key in no output of BA (FRI-I16)
#   FI20 BA makes one for BB's key, BB takes it: both `done`, mutual; BA's line ended `bound=1` while it waited
#   FI21 BA makes one for BB's key, BC takes it: both failed "not the invited owner" (BC's f_said=other, its f_in 1 and f_bad 0: the
#        refusal and nothing else was read), BC lists nothing, BA's list unchanged, BA's invite.used one line more; BB then: "used"
#   boundrs (RA, RB, RC)
#   FI23 RA stopped while its bound invite waits and started: `waiting`, `bound=1`, the file still DNFI1B; RC (another key) takes it:
#        refused as FI21; a new one for RB's key, RA stopped and started, RB takes it: both done
#   boundold (NOT in the default list; needs --old-bin, a v9.8x binary; OA this binary, OB and OC the old one)
#   FI22 OA's invite for OB's key taken by OB: both done; one for OB's key taken by OC: OA "not the invited owner", OC "no answer"
#        with f_bad 2 or more (v9.8u-v9.8x count the reason they do not know)
#   boundback (NOT in the default list; needs --old-bin)
#   FI24 a DNFI1B line in D\owner\invite under the OLD binary: "its line does not read", the file removed, no invite lives
#   boundearly (NOT in the default list; EA with MTL_TEST_FR_EARLY=1: its step begins 1.5 s late, the taker's offer comes early)
#   FI26 the named key: both done, EA's f_early 1 or more; another key: refused as FI21 (the early offer is judged before EA says its own)
#   boundfull (NOT in the default list; a home of 256 friends, `dir friend test-fill 256`)
#   FI27 another key: "not the invited owner" on both, never "too many friends"; the named key: "too many friends" on both
#   boundlost (NOT in the default list; LA with MTL_TEST_FR_DROP_OFFER=1: what it says at the failure itself is lost)
#   FI28 another key: the refusal comes again at the taker's next offer: both "not the invited owner", the taker's f_in 1
#   WHAT NO CASE CAN KNOW BEFORE A RUN: the counts' exact values (f_in, f_out, f_bad are read from the code, never seen); that the
#   wrong taker's offer reaches the home before the home's ten seconds end on this PC; how long the refused taker waits (the home's
#   goodbye 2 s after the failure, or its own ten tries). FRI-I14 is shown by counts alone (the taker read one frame, a refusal):
#   the bytes on the wire are not captured here.
#   python test_frinvite.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--only main,own,life,slots,restart,cut,bound,boundrs,lan,hard,hardold,usedrs,takers,lines,boundold,boundback,boundearly,boundfull,boundlost] [--old-bin mt-node-v98x.exe] [--out DIR] [--json out.json]
# Ports 44300-44399 (test_frcarry.py's) and, for lan and hard, 44400-44420. About 12 minutes without lan and hard. The key files
# are the test's own throwaway keys in its folder: never printed.
import argparse, base64, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
HERE = os.path.dirname(os.path.abspath(__file__))
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default='main,own,life,slots,restart,cut,bound,boundrs'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
ap.add_argument('--old-bin', default='')   # round 974 (3b.12a): a v9.8x binary, for boundold and boundback
AR = ap.parse_args()
ONLY = set(w for w in AR.only.split(',') if w)
WORDS = ['main', 'own', 'life', 'slots', 'restart', 'cut', 'lan', 'hard', 'hardold', 'usedrs', 'takers', 'lines', 'bound', 'boundrs', 'boundold', 'boundback', 'boundearly', 'boundfull', 'boundlost']   # (round 962: hardold FI16; with lan and hard outside the default list)
if ONLY - set(WORDS): sys.exit('--only takes %s: not %s' % (', '.join(WORDS), AR.only))
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); OLD = os.path.abspath(AR.old_bin) if AR.old_bin else ''   # (round 974: OLD)
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'frinvite-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
DHTP, STUNP = 44301, 44310; HELLO_S = 6
NAME_2, SYS_2 = 'zebra%20desk', 'Linux'
procs = []; RES = []; RJ = {}; LOCK = threading.Lock()
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail):
    with LOCK: RES.append((name, bool(ok))); RJ[name] = {'ok': bool(ok), 'detail': str(detail)}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def clean(env=None, public=True):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    if public: e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S)})
    e.update(env or {}); return e
def start(args, out, env=None, public=True):
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=clean(env, public), cwd=OUT); procs.append(p); return p
def ctl(port, line, tmo=5.0):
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
def pstat(line):
    d = dict(kv.split('=', 1) for kv in line.split()[1:] if '=' in kv); m = re.search(r' why=(.*?) tries_left=', line); d['why'] = (m.group(1) if m else '').replace('_', ' '); return d
# ---- the invite's text, as directory-spec 3b.12 writes it (to make the wrong ones; the right ones come from the node)
def b32(b): return base64.b32encode(b).decode().lower().rstrip('=')
def unb32(t): return base64.b32decode(t.upper() + '=' * (-len(t) % 8))
def text_of(form, key, secret, end):
    b = bytes([form]) + key + secret + end.to_bytes(4, 'little'); return 'k' + b32(b + hashlib.blake2b(b'DNFI-CHECK1' + b, digest_size=32).digest()[:6])
def parts(text):   # (form, key, secret, end) of a text that checks
    b = unb32(text[1:]); return b[0], b[1:33], b[33:65], int.from_bytes(b[65:69], 'little')
def good_form(t): return bool(t) and re.match(r'k[a-z2-7]{120}$', t) is not None

class Node:
    def __init__(s, tag, i, owner=None, env=None, go=True, exe=None):   # (round 974: exe, another binary for this node)
        s.exe = exe or BIN
        s.tag, s.ip, s.udp, s.ctl = tag, '127.0.0.%d' % (101 + i), 44330 + 2 * i, 44331 + 2 * i
        s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.fr = Fp(tag + '.fr'); friends(s.fr, [])
        s.owner, s.env, s.outs, s.p, s.engine = owner, env, [], None, True
        s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card'), '--relay-offer', 'off', '--open']
        s.args += ['--owner-key', owner] if owner else []
        if go: s.start()
    def start(s, env=None):
        s.outs.append(Fp('%s-%d.out' % (s.tag, len(s.outs) + 1))); e = dict(s.env or {}); e.update(env or {})
        s.p = start([s.exe] + s.args, s.outs[-1], e)
        for _ in range(100):
            if ctl(s.ctl, 'pake status', 1.0).startswith('PAKE'): break
            time.sleep(0.1)
        return s
    def stop(s):
        p, s.p = s.p, None
        try: p.kill(); p.wait(5)
        except Exception: pass
    def on(s): return s.p is not None and s.p.poll() is None
    def line(s, pre, cmd='status'): return next((l for l in ctl(s.ctl, cmd).splitlines() if l.startswith(pre)), '')
    def pst(s): return pstat(s.line('PAKE ', 'pake status'))
    def fpst(s): return pstat(s.line('PAKE ', 'pake status friend'))
    def ist(s, side):   # the INVITE line of a side (made, taken): its fields; why with its spaces
        l = s.line('INVITE side=%s ' % side, 'dir friend invite-status'); d = dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv); d['why'] = d.get('why', '-').replace('_', ' '); return d
    def end(s, side): d = s.ist(side); return (d.get('state'), d.get('why'))
    def ifile(s): return os.path.exists(os.path.join(s.d, 'owner', 'invite'))
    def devs(s):
        r = ctl(s.ctl, 'dir owner devices').splitlines(); d = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'DEVICE' and len(w) > 2: d[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
        return d, (r[-1] if r else '')
    def fl(s):   # `dir friend list`: ({the other owner's key: its fields}, {that key: its devices}, the answer's last line)
        r = ctl(s.ctl, 'dir friend list').splitlines(); F = {}; D = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'FRIEND' and len(w) > 2: F[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
            elif w[0] == 'FDEV' and len(w) == 3: D.setdefault(w[1], set()).add(w[2])
        return F, D, (r[-1] if r else '')
    def one(s, f=None):
        F, D, _ = s.fl(); k = next(iter(F), None); x = (k, F.get(k, {}), D.get(k, set()))
        return x if f is None else x[1].get(f)
    def mutual(s): F, D, _ = s.fl(); return sorted(k for k, v in F.items() if v.get('state') == 'mutual')
    def log(s): return ''.join(open(f, encoding='utf-8', errors='replace').read() for f in s.outs)
    def evs(s, ev, **kw):
        out = []
        for l in s.log().splitlines():
            if l.startswith('EV1 '):
                try: e = json.loads(l[4:])
                except ValueError: continue
                if e.get('ev') == ev and all(e.get(k) == v for k, v in kw.items()): out.append(e)
        return out
ENG = []; ENG_STOP = False
def engine():   # the engine's part (program-spec 132 and 133): each computer's friends file from its own lists; the program looks
    t_look = 0
    while not ENG_STOP:
        lk = time.time() - t_look >= 45
        if lk: t_look = time.time()
        for n in list(ENG):
            if not n.engine or not n.on(): continue
            if lk: ctl(n.ctl, 'dir owner look'); ctl(n.ctl, 'dir friend look')
            d, last = n.devs(); F, D, lastf = n.fl()
            if not last.startswith('ok ') or not lastf.startswith('ok '): continue
            want = set(k for k, v in d.items() if v.get('self') == '0' and v.get('revoked') == '0')
            for k in D: want |= D[k]
            want.discard(n.dev)
            try: have = set(open(n.fr).read().split())
            except OSError: have = set()
            if want != have: friends(n.fr, want)
        time.sleep(0.5)
def look(*ns):
    for n in ns:
        if n.on(): ctl(n.ctl, 'dir owner look'); ctl(n.ctl, 'dir friend look')
def rnd(): return '%08x' % int.from_bytes(os.urandom(4), 'big')
def oshow(H):
    kn = 'own-' + rnd(); r = ctl(H.ctl, 'pake show %s own' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r); return (m.group(1) if m else None), kn, ('ok' if m else r)
def oenter(H, N, code, kn, name, system, cap=40):
    e = ctl(N.ctl, 'pake enter %s %s %s %s own' % (code, name, system, kn)).strip()
    tc, _ = wait(lambda: H.pst().get('state') == 'confirm', cap); a = ctl(H.ctl, 'pake approve yes').strip()
    wait(lambda: N.pst().get('state') in ('done', 'failed') and H.pst().get('state') in ('done', 'failed'), 45)
    pn, ph = N.pst(), H.pst()
    return dict(ok=pn.get('state') == 'done' and ph.get('state') == 'done', enter=e, confirm_s=tc, approve=a, n=(pn.get('state'), pn.get('why')), h=(ph.get('state'), ph.get('why')))
def pair(H, N, name, system):
    code, kn, r = oshow(H)
    return oenter(H, N, code, kn, name, system) if code else dict(ok=False, show=r)
def fshow(H):
    kn = 'fr-' + rnd(); r = ctl(H.ctl, 'pake show %s friend sign' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r); return (m.group(1) if m else None), kn, ('ok life %s' % m.group(2) if m else r)
def fenter(H, N, code, kn, cap=60):
    e = ctl(N.ctl, 'pake enter %s - - %s friend sign' % (code, kn)).strip()
    wait(lambda: N.fpst().get('state') in ('done', 'failed') and H.fpst().get('state') in ('done', 'failed'), cap, 0.1)
    pn, ph = N.fpst(), H.fpst(); return dict(ok=pn.get('state') == 'done' and ph.get('state') == 'done', enter=e, n=(pn.get('state'), pn.get('why')), h=(ph.get('state'), ph.get('why')))
# ---- the invite's lines. An answer is shown without its text: `invite <121 characters> life N` becomes 'ok life N'
def inew(H):
    kn = 'iv-' + rnd(); r = ctl(H.ctl, 'dir friend invite-new ' + kn).strip(); m = re.match(r'invite (\S+) life (\d+)$', r)
    return (m.group(1) if m else None), kn, ('ok life %s' % m.group(2) if m else r)
def itake(N, text): return ctl(N.ctl, 'dir friend invite-take %s it-%s' % (text, rnd())).strip()
def iends(H, N, cap=60):   # both sides' ends (state, why) and the seconds
    t0 = time.time(); wait(lambda: H.ist('made').get('state') in ('done', 'failed') and N.ist('taken').get('state') in ('done', 'failed'), cap, 0.1)
    h, n = H.end('made'), N.end('taken'); return dict(ok=h[0] == 'done' and n[0] == 'done', h=h, n=n, s=round(time.time() - t0, 1))
def ipair(H, N, cap=60):   # an invite made on H and taken on N
    text, kn, r = inew(H)
    if not text: return dict(ok=False, h=('-', r), n=('-', '-'), take='-', s=0)
    tk = itake(N, text); f = iends(H, N, cap) if tk == 'ok' else dict(ok=False, h=H.end('made'), n=('-', tk), s=0); f['take'] = tk; return f
def flines(n):
    try: return open(os.path.join(n.d, 'owner', 'friends')).read().split('\n')[:-1]
    except OSError: return []
def states(evs): return [e.get('state') for e in evs]

def main_chain():
    A = Node('A', 0, owner=owner_key(1)); B = Node('B', 1, owner=owner_key(2)); A2 = Node('A2', 2); C = Node('C', 3, owner=owner_key(3)); ENG.extend([A, B, A2, C])
    p1 = pair(A, A2, NAME_2, SYS_2)
    text, kn, r = inew(A); busy = ctl(A.ctl, 'dir friend invite-new x2').strip(); file0 = A.ifile(); st0 = A.ist('made')
    if not text: check('FI1', False, '`invite-new` on A: "%s"' % r); return
    # ---- FI2
    form, key, secret, end = parts(text) if good_form(text) else (0, b'', b'', 0)
    ch = text[:60] + ('a' if text[60] != 'a' else 'b') + text[61:]
    bad = [itake(B, ch), itake(B, text[:-1]), itake(B, '428913705'), itake(B, text_of(2, key, secret, end)) if key else '-', itake(B, text + 'a')]
    check('FI2', good_form(text) and len(text) == 121 and form == 1 and key.hex() == A.link and len(secret) == 32 and text_of(1, key, secret, end) == text and busy == 'busy invite'
          and all(x == "err the invite's text does not check" for x in bad) and B.ist('taken').get('state') == 'none',
          'the text: %d characters, of the form %s, its form byte %d, its key A\'s link key %s, made again from its parts the same %s; a second `invite-new` "%s"; one character changed, cut, nine digits, another form, one longer: %s; B\'s taking side then %s' % (
              len(text), good_form(text), form, key.hex() == A.link, bool(key) and text_of(1, key, secret, end) == text, busy, sorted(set(bad)), B.ist('taken').get('state')))
    # ---- FI1
    tk = itake(B, text.upper()); f1 = iends(A, B) if tk == 'ok' else dict(ok=False, h=A.end('made'), n=('-', tk), s=0); time.sleep(0.5)
    ka, fa1, da = B.one(); kb, fb1, db = A.one()   # (ka: A's owner key as B lists it; kb: B's as A lists it)
    eva = A.evs('invite', side='made'); evb = B.evs('invite', side='taken'); dna = [e for e in eva if e.get('state') == 'done']; dnb = [e for e in evb if e.get('state') == 'done']
    ok1 = f1['ok'] and fa1.get('state') == 'mutual' and fb1.get('state') == 'mutual' and da == {A.dev, A2.dev} and db == {B.dev} and fa1.get('made') == fb1.get('made') \
        and states(eva) == ['waiting', 'signing', 'done'] and states(evb) == ['looking', 'signing', 'done'] and len(dna) == 1 and len(dnb) == 1 and dna[0].get('friend') == kb and dnb[0].get('friend') == ka \
        and len(A.evs('friend', what='made')) == 1 and len(B.evs('friend', what='made')) == 1 and file0 and not A.ifile() and st0.get('state') == 'waiting' and p1['ok']
    check('FI1', ok1, 'A2 paired %s; the invite made (%s), A waiting %s with its file %s; taken on B in upper case "%s": A %s, B %s after %s s; B lists A %s with A and A2 %s, A lists B %s with B %s; the same made %s; A\'s invite events %s, B\'s %s; done with the other owner\'s key A %s B %s; made events A %d B %d; A\'s file after it %s' % (
        p1['ok'], r, st0.get('state'), file0, tk, f1['h'], f1['n'], f1.get('s'), fa1.get('state'), da == {A.dev, A2.dev}, fb1.get('state'), db == {B.dev}, fa1.get('made') == fb1.get('made'), states(eva), states(evb),
        len(dna) == 1 and dna[0].get('friend') == kb, len(dnb) == 1 and dnb[0].get('friend') == ka, len(A.evs('friend', what='made')), len(B.evs('friend', what='made')), A.ifile()))
    if not f1['ok']: return
    # ---- FI4
    la = sorted(A.fl()[0]); tkc = itake(C, text); tc, _ = wait(lambda: C.ist('taken').get('state') in ('done', 'failed'), 40, 0.2); ec = C.end('taken')
    tkb = itake(B, text); tb, _ = wait(lambda: B.ist('taken').get('state') in ('done', 'failed') and B.ist('taken').get('why') != '-', 40, 0.2); eb = B.end('taken')
    check('FI4', tkc == 'ok' and ec == ('failed', 'used') and tc is not None and C.fl()[2] == 'ok 0' and sorted(A.fl()[0]) == la and len(la) == 1 and tkb == 'ok' and eb == ('failed', 'used') and B.one('state') == 'mutual' and num(A.line('INVITE side=made', 'dir friend invite-status'), 'used_out') >= 2,
          'C takes the used text "%s": %s after %s s (40), its list "%s"; A\'s list unchanged %s; B takes it a second time "%s": %s after %s s, its friendship still %s; A said "used" %d times' % (
              tkc, ec, tc, C.fl()[2], sorted(A.fl()[0]) == la, tkb, eb, tb, B.one('state'), num(A.line('INVITE side=made', 'dir friend invite-status'), 'used_out')))
    # ---- FI11
    look(A, A2, B); t11, _ = wait(lambda: A2.one('state') == 'mutual' and A2.one()[2] == {B.dev}, 150, 0.5)
    check('FI11', t11 is not None, 'A2 lists B mutual with its device %s s after the look (150): %s with %s devices' % (t11, A2.one('state'), A2.one('ndev')))
    # ---- FI12 (FRI-I6)
    ns = [A, A2, B, C]; side = {A: 'a', A2: 'a', B: 'b', C: 'c'}; okey = {'a': ka, 'b': kb}; hits = []; sh = secret.hex()
    for n in ns:
        txt = n.log() + (ctl(n.ctl, 'status') + ctl(n.ctl, 'dir owner status') + ctl(n.ctl, 'pake status') + ctl(n.ctl, 'dir friend status') + ctl(n.ctl, 'dir friend invite-status') if n.on() else '')
        for l in txt.splitlines():
            if l.startswith('EV1 {"ev":"invite"'): l = re.sub(r',"friend":"[0-9a-f]{64}"', '', l)   # (the done event's field, which 3b.12 gives to the engine)
            if text in l or text.upper() in l or text[1:41] in l.lower(): hits.append((n.tag, 'the text', len(l)))
            if sh in l.lower(): hits.append((n.tag, 'the secret', len(l)))
            for s2 in ('a', 'b'):
                if okey[s2] and side[n] != s2 and okey[s2] in l: hits.append((n.tag, 'the owner key of side ' + s2, l[:40]))
            for m in ns:
                if side[m] != side[n] and m.dev in l: hits.append((n.tag, 'the device key of ' + m.tag, l[:40]))
    check('FI12', not hits and bool(ka) and bool(kb), 'FRI-I6: lines of A, A2, B and C (outputs, events and status) holding the invite\'s text, its secret, the other owner\'s key or a device key of the other owner\'s computers: %d %s' % (len(hits), [(h[0], h[1]) for h in hits[:4]]))

def own_chain():   # FI13, FI3
    P = Node('P', 4, owner=owner_key(20)); Q = Node('Q', 5, owner=owner_key(20)); J = Node('J', 6); ENG.extend([P, Q])
    made_up = text_of(1, os.urandom(32), os.urandom(32), int(time.time()) + 3600)
    rj = [ctl(J.ctl, 'dir friend invite-new xj').strip(), itake(J, made_up)]; none = [ctl(P.ctl, 'dir friend invite-cancel made').strip(), ctl(P.ctl, 'dir friend invite-cancel taken').strip()]
    st = ctl(P.ctl, 'dir friend invite-status'); use = [ctl(P.ctl, 'dir friend invite-new').strip(), ctl(P.ctl, 'dir friend invite-cancel all').strip(), ctl(P.ctl, 'dir friend invite-new a b').strip()]
    check('FI13', all(x.startswith('err invite needs --owner-key') for x in rj) and none == ['err no invite'] * 2 and st == 'INVITE side=made state=none\nINVITE side=taken state=none\n' and all(x.startswith('err dir friend invite-new NAME') for x in use),
          'a computer with no owner key: new "%s", take "%s"; cancel with none %s; status with none as written %s; wrong lines answer the usage %s' % (rj[0][:34], rj[1][:34], none, st == 'INVITE side=made state=none\nINVITE side=taken state=none\n', [x[:20] for x in use]))
    text, kn, r = inew(P)
    if not text: check('FI3', False, '`invite-new` on P: "%s"' % r); return
    own = itake(P, text); tk = itake(Q, text); f = iends(P, Q, 40) if tk == 'ok' else dict(h=P.end('made'), n=('-', tk), s=0); time.sleep(0.5)
    check('FI3', own == 'err your own invite' and f['h'] == ('failed', 'your own invite') and f['n'] == ('failed', 'your own invite') and P.fl()[2] == 'ok 0' and Q.fl()[2] == 'ok 0' and not flines(P) and not flines(Q) and not P.ifile(),
          'taken on the home that made it "%s"; on a second home of the same owner key "%s": %s and %s after %s s; their lists "%s" and "%s"; their files\' lines %d and %d; P\'s invite file left %s' % (own, tk, f['h'], f['n'], f.get('s'), P.fl()[2], Q.fl()[2], len(flines(P)), len(flines(Q)), P.ifile()))
    for n in (P, Q, J): n.stop()

def life_chain():   # FI5, FI6
    E = Node('E', 7, owner=owner_key(30), env={'MTL_TEST_INV_LIFE_S': '20'}); F = Node('F', 8, owner=owner_key(31)); G0 = Node('G0', 9, owner=owner_key(32), go=False); ENG.extend([E, F])
    text, kn, r = inew(E); t0 = time.time(); f0 = E.ifile(); left = num(E.line('INVITE side=made', 'dir friend invite-status'), 'left')
    t5, _ = wait(lambda: E.end('made')[0] == 'failed', 35, 0.2); e5 = E.end('made'); dead = itake(F, text) if text else '-'
    check('FI5', text is not None and r == 'ok life 20' and f0 and 0 < left <= 20 and t5 is not None and 17 <= time.time() - t0 and t5 <= 24 and e5 == ('failed', 'expired') and not E.ifile() and dead == 'err the invite is over'
          and states(E.evs('invite', side='made')) == ['waiting', 'failed'],
          'an invite of 20 s (%s), its file %s, left %d: nobody takes it: %s after %s s; the file then %s; the dead text taken on F: "%s"; E\'s events %s' % (r, f0, left, e5, t5, E.ifile(), dead, states(E.evs('invite', side='made'))))
    text, kn, r = inew(E); t0 = time.time(); rc = ctl(E.ctl, 'dir friend invite-cancel made').strip(); ec = E.end('made'); fc = E.ifile(); tk = itake(F, text) if text else '-'
    t6, _ = wait(lambda: F.end('taken')[0] == 'failed', 35, 0.2); e6 = F.end('taken'); paired = len(open(F.peers).read().split())
    text2, kn2, r2 = inew(E); rc2 = ctl(E.ctl, 'dir friend invite-cancel made').strip()
    gt = text_of(1, bytes.fromhex(G0.link), os.urandom(32), int(time.time()) + 3600)   # a home that is not on: F looks
    tk3 = itake(F, gt); time.sleep(1.0); s3 = F.ist('taken').get('state'); rc3 = ctl(F.ctl, 'dir friend invite-cancel taken').strip(); e3 = F.end('taken'); pl = len(open(F.peers).read().split())
    check('FI6', text is not None and rc == 'ok' and ec == ('failed', 'cancelled') and not fc and tk == 'ok' and e6 == ('failed', 'expired') and t6 is not None and E.fl()[2] == 'ok 0' and F.fl()[2] == 'ok 0' and paired == 0
          and text2 is not None and rc2 == 'ok' and tk3 == 'ok' and s3 == 'looking' and rc3 == 'ok' and e3 == ('failed', 'cancelled') and pl == 0,
          '`invite-cancel made` "%s": E %s, its file %s; F takes the cancelled text "%s": %s after %s s (the text\'s 20 s), lists "%s" and "%s", F\'s peers file words %d; a new invite on E (%s) cancelled "%s"; F takes one of a home that is off "%s": %s, `invite-cancel taken` "%s": %s, its peers file words %d' % (
              rc, ec, fc, tk, e6, t6, E.fl()[2], F.fl()[2], paired, r2, rc2, tk3, s3, rc3, e3, pl))
    for n in (E, F): n.stop()

def slots_chain():   # FI7
    G = Node('G', 10, owner=owner_key(40)); G2 = Node('G2', 11); H = Node('H', 12, owner=owner_key(41)); I = Node('I', 13, owner=owner_key(42)); K = Node('K', 14, owner=owner_key(43)); M = Node('M', 15, owner=owner_key(44)); ENG.extend([G, G2, H, I, K])
    mt, _, rm = inew(M); M.stop()   # M's invite, M off: its taker looks
    co, kno, ro = oshow(G); cf, knf, rf = fshow(G); ti, kni, ri = inew(G); tm = itake(G, mt) if mt else '-'; time.sleep(1.0)
    four = (G.pst().get('state'), G.fpst().get('state'), G.ist('made').get('state'), G.ist('taken').get('state'))
    busy = [ctl(G.ctl, 'dir friend invite-new again').strip(), itake(G, text_of(1, os.urandom(32), os.urandom(32), int(time.time()) + 3600)), ctl(G.ctl, 'pake show again friend sign').strip()]
    p = oenter(G, G2, co, kno, NAME_2, SYS_2) if co else dict(ok=False)
    mid1 = (G.fpst().get('state'), G.ist('made').get('state'), G.ist('taken').get('state'))
    f = fenter(G, H, cf, knf) if cf else dict(ok=False, n='-', h='-')
    mid2 = (G.ist('made').get('state'), G.ist('taken').get('state'))
    tki = itake(I, ti) if ti else '-'; fi = iends(G, I) if tki == 'ok' else dict(ok=False, h=G.end('made'), n=('-', tki))
    mid3 = G.ist('taken').get('state'); rc = ctl(G.ctl, 'dir friend invite-cancel taken').strip()
    tk, _, rk = inew(K); tkk = itake(G, tk) if tk else '-'; fk = iends(K, G) if tkk == 'ok' else dict(ok=False, h=K.end('made'), n=('-', tkk)); time.sleep(0.5)
    mu = G.mutual(); d, _ = G.devs()
    check('FI7', four == ('showing', 'showing', 'waiting', 'looking') and busy == ['busy invite', 'busy invite', 'busy friend'] and p.get('ok') and mid1 == ('showing', 'waiting', 'looking') and f.get('ok') and mid2 == ('waiting', 'looking')
          and fi.get('ok') and mid3 == 'looking' and rc == 'ok' and fk.get('ok') and len(mu) == 3 and G2.dev in d,
          'on G at once: the pairing code, the friend\'s code, the invite made, the invite being taken: %s; a second of each "%s"; G2 paired by the pairing code %s, the other three then %s; H by the friend\'s code %s, the two invites then %s; I took G\'s invite %s (%s, %s), G\'s take then %s; cancelled "%s" and K\'s taken %s (%s, %s); G lists %d mutual and G2 among its computers %s' % (
              four, busy, p.get('ok'), mid1, f.get('ok'), mid2, fi.get('ok'), fi.get('h'), fi.get('n'), mid3, rc, fk.get('ok'), fk.get('h'), fk.get('n'), len(mu), G2.dev in d))
    for n in (G, G2, H, I, K): n.stop()

def restart_chain():   # FI8, FI9
    R = Node('R', 16, owner=owner_key(50)); S = Node('S', 17, owner=owner_key(51)); ENG.extend([R, S])
    text, kn, r = inew(R); time.sleep(2.0); l0 = num(R.line('INVITE side=made', 'dir friend invite-status'), 'left'); R.stop(); f0 = R.ifile(); time.sleep(4.0); R.start(); time.sleep(1.5)
    s1 = R.ist('made'); l1 = num(R.line('INVITE side=made', 'dir friend invite-status'), 'left'); said = R.log().count('the invite made before this start waits again')
    tk = itake(S, text) if text else '-'; f = iends(R, S) if tk == 'ok' else dict(ok=False, h=R.end('made'), n=('-', tk), s=0); time.sleep(0.5)
    check('FI8', text is not None and f0 and s1.get('state') == 'waiting' and 0 < l1 <= l0 - 4 and said == 1 and f.get('ok') and R.one('state') == 'mutual' and S.one('state') == 'mutual' and not R.ifile(),
          'R stopped with its invite waiting (left %d, its file %s) and started 4 s later: %s with left %d, said once %d; S takes it "%s": %s and %s after %s s; the lists %s and %s; the file then %s' % (l0, f0, s1.get('state'), l1, said, tk, f.get('h'), f.get('n'), f.get('s'), R.one('state'), S.one('state'), R.ifile()))
    R.stop(); S.stop()
    T = Node('T', 18, owner=owner_key(52), env={'MTL_TEST_INV_LIFE_S': '45', 'MTL_TEST_PAIR_DIE': '1'}); U = Node('U', 19, owner=owner_key(53)); ENG.extend([T, U])
    text, kn, r = inew(T); t0 = time.time(); tk = itake(U, text) if text else '-'
    td, _ = wait(lambda: not T.on(), 40, 0.1); fd = T.ifile(); T.env = {'MTL_TEST_INV_LIFE_S': '45'}; T.start(); time.sleep(1.5)
    s9 = T.ist('made').get('state'); said = T.log().count('the invite on the disk was used before this start'); f9 = T.ifile()
    tu, _ = wait(lambda: U.end('taken')[0] == 'failed', 60, 0.3); eu = U.end('taken'); time.sleep(1.0); nu = ulines(T); il = ilines(T); uo = num(T.line('INVITE side=made', 'dir friend invite-status'), 'used_out')
    # round 965 (v9.8v; 3b.12, FRI-I11, FRI-I12): turned. The spent invite is kept as used: U is told "used" (or ends "no answer"
    # when its session was sealed before T stopped), never "expired"; T's invite.used holds one line; its peers file no line of the invite
    check('FI9', text is not None and tk == 'ok' and td is not None and fd and s9 == 'none' and said == 1 and not f9 and tu is not None and eu in (('failed', 'used'), ('failed', 'no answer')) and nu == 1 and il == 0 and (eu[1] != 'used' or uo >= 1 or (s9 == 'none' and uo == -1)) and not T.mutual() and not U.mutual(),   # P997m: a made side with no run since the start prints `state=none` and nothing after (directory-spec 3b.12's status line; mt-node's inv_status1), so used_out is not there to read: U's "used" (tagged with the invite's secret) is the proof that T said it
          'T stops right after PAIRED (%s s after the take "%s"; its file still there %s) and is started again: its made side %s, "used before this start" said %d, the file then %s; U %s after %s s (never "expired"); T\'s invite.used lines %d, its peers file\'s lines of an invite %d, used_out %d; mutual on T %d, on U %d' % (
              td, tk, fd, s9, said, f9, eu, tu, nu, il, uo, len(T.mutual()), len(U.mutual())))
    T.stop(); U.stop()

# ======== round 965 (mt-node v9.8v): written, not run. Neither file's lines are ever printed: counts alone
def ulines(n):   # the lines of its D\owner\invite.used
    try: return len([l for l in open(os.path.join(n.d, 'owner', 'invite.used')).read().split('\n') if l])
    except OSError: return 0
def tfile(n): return os.path.exists(os.path.join(n.d, 'owner', 'invite.take'))
def ilines(n):   # its peers file's lines under an invite's role (i and 16 hex)
    try: return len([l for l in open(n.peers).read().split('\n') if re.match(r'i[0-9a-f]{16}\s', l)])
    except OSError: return 0
def usedrs_chain():   # FI17 (3b.12 "Used after the inviting home's restart"): a third home takes a spent text after the home's restart
    A = Node('A7', 30, owner=owner_key(60)); B = Node('B7', 31, owner=owner_key(61)); C = Node('C7', 32, owner=owner_key(62)); ENG.extend([A, B, C])
    text, kn, r = inew(A); tk = itake(B, text) if text else '-'; f = iends(A, B) if tk == 'ok' else dict(ok=False, h=A.end('made'), n=('-', tk), s=0); time.sleep(1.5); n0 = ulines(A)
    A.stop(); time.sleep(2.0); A.start(); time.sleep(1.5); n1 = ulines(A); u0 = num(A.line('INVITE side=made', 'dir friend invite-status'), 'used_out')
    tkc = itake(C, text) if text else '-'; tc, _ = wait(lambda: C.ist('taken').get('state') in ('done', 'failed'), 40, 0.2); ec = C.end('taken'); u1 = num(A.line('INVITE side=made', 'dir friend invite-status'), 'used_out'); sa = A.ist('made').get('state')   # P997m: A's made side after its restart (`none`: its line has no used_out)
    check('FI17', f.get('ok') and n0 == 1 and n1 == 1 and tkc == 'ok' and ec == ('failed', 'used') and tc is not None and (u1 > u0 or (sa == 'none' and u0 == -1 and u1 == -1)) and C.fl()[2] == 'ok 0' and A.one('state') == 'mutual' and B.one('state') == 'mutual' and not tfile(C),   # P997m: as FI9's: a made side `none` prints no used_out (-1 both times); C's "used" is the proof
          'B took A\'s invite (%s, %s); A\'s invite.used lines %d; A stopped and started: lines %d; C takes the text "%s": %s after %s s (40), A said "used" %d -> %d; C\'s list "%s", A and B still %s and %s; C\'s invite.take then %s' % (
              f.get('h'), f.get('n'), n0, n1, tkc, ec, tc, u0, u1, C.fl()[2], A.one('state'), B.one('state'), tfile(C)))
    for n in (A, B, C): n.stop()
def takers_chain():   # FI18 (3b.12 "The taking side's run kept"): the taker stopped while looking, started again without a new take
    A = Node('A8', 33, owner=owner_key(63)); B = Node('B8', 34, owner=owner_key(64)); ENG.extend([A, B])
    text, kn, r = inew(A); A.stop()   # (A off: B looks)
    tk = itake(B, text) if text else '-'; time.sleep(1.5); s0 = B.ist('taken').get('state'); f0 = tfile(B); l0 = num(B.line('INVITE side=taken', 'dir friend invite-status'), 'left')
    B.stop(); time.sleep(3.0); A.start(); time.sleep(1.0); B.start(); time.sleep(1.0); s1 = B.ist('taken').get('state'); said = B.log().count('the invite being taken before this start is looked for again')
    l1 = num(B.line('INVITE side=taken', 'dir friend invite-status'), 'left'); f = iends(A, B, 90); time.sleep(1.5)
    check('FI18', text is not None and tk == 'ok' and s0 == 'looking' and f0 and s1 in ('looking', 'pairing', 'signing', 'done') and said == 1 and 0 < l1 <= l0 and f.get('ok') and A.one('state') == 'mutual' and B.one('state') == 'mutual' and not tfile(B),
          'B takes the invite of a home that is off "%s": %s, its invite.take %s (left %d); B stopped, A started, B started with no new take: %s (left %d), said once %d; the ends %s and %s after %s s; the lists %s and %s; B\'s invite.take then %s' % (
              tk, s0, f0, l0, s1, l1, said, f.get('h'), f.get('n'), f.get('s'), A.one('state'), B.one('state'), tfile(B)))
    # a file whose time is over is removed and nothing is taken up
    B.stop(); open(os.path.join(B.d, 'owner', 'invite.take'), 'w').write('DNFI1T %s %s %d it-old 0\n' % (A.link, os.urandom(32).hex(), int(time.time()) - 10)); B.start(); time.sleep(1.5)
    check('FI18 a dead file', not tfile(B) and B.ist('taken').get('state') in ('none', 'done', 'failed') and B.log().count('its time is over') == 1 and B.one('state') == 'mutual',
          'an invite.take whose time is over at B\'s start: the file then %s, its taken side %s, said %d; its friendship still %s' % (tfile(B), B.ist('taken').get('state'), B.log().count('its time is over'), B.one('state')))
    for n in (A, B): n.stop()
def lines_chain():   # FI19 (FRI-I11): a spent invite's peers line leaves on both sides; a line under another role stays
    A = Node('A9', 35, owner=owner_key(65)); A2 = Node('A29', 36); B = Node('B9', 37, owner=owner_key(66)); ENG.extend([A, A2, B])
    p = pair(A, A2, NAME_2, SYS_2); w0 = len([l for l in open(A.peers).read().split('\n') if l]); f = ipair(A, B)
    t, _ = wait(lambda: ilines(A) == 0 and ilines(B) == 0, 40, 0.5); w1 = len([l for l in open(A.peers).read().split('\n') if l]); time.sleep(8.0); look(A, B)
    sa = A.log().count('the peers file\'s line of a spent invite taken out'); sb = B.log().count('the peers file\'s line of a spent invite taken out'); d, _ = A.devs()
    check('FI19', p.get('ok') and f.get('ok') and t is not None and w0 >= 1 and w1 == w0 and sa == 1 and sb == 1 and A.one('state') == 'mutual' and B.one('state') == 'mutual' and A2.dev in d and ulines(A) == 1,
          'A2 paired with A by a code (%s; A\'s peers file\'s lines %d); B took A\'s invite (%s, %s): no line of an invite in either peers file %s s after the ends (40), A\'s lines then %d; said on A %d, on B %d; 8 s later the lists %s and %s, A2 among A\'s computers %s; A\'s invite.used lines %d' % (
              p.get('ok'), w0, f.get('h'), f.get('n'), t, w1, sa, sb, A.one('state'), B.one('state'), A2.dev in d, ulines(A)))
    for n in (A, A2, B): n.stop()

# ======== round 974 (mt-node v9.8y; directory-spec 3b.12a): an invite for one owner key. WRITTEN, NOT RUN. No owner key is printed
NOTINV = ('failed', 'not the invited owner')
def okey(n):   # owner n's public key as hex, read from its OWNREC ("DNOK1" | the owner key | ...), as test_frcarry.py's; never printed
    k = owner_key(n)
    try: l = open(k + '.ownrec').read().split()[0]
    except (OSError, IndexError): return ''
    return l[10:74] if len(l) >= 74 else ''
def inew_for(H, keyhex):   # `dir friend invite-new NAME for OWNERKEY`; the answer shown without its text
    kn = 'iv-' + rnd(); r = ctl(H.ctl, 'dir friend invite-new %s for %s' % (kn, keyhex)).strip(); m = re.match(r'invite (\S+) life (\d+)$', r)
    return (m.group(1) if m else None), kn, ('ok life %s' % m.group(2) if m else r)
def mline(H): return H.line('INVITE side=made', 'dir friend invite-status')
def tline(N): return N.line('INVITE side=taken', 'dir friend invite-status')
def ifirst(n):   # the living invite's file: (its first word, its words' count); nothing of it is printed
    try: w = open(os.path.join(n.d, 'owner', 'invite')).read().split()
    except OSError: return ('', 0)
    return (w[0] if w else '', len(w))
def btake(H, N, keyhex, cap=60):   # an invite made on H for keyhex and taken on N: the ends, with the text for a later take
    text, kn, r = inew_for(H, keyhex); bound = mline(H).rstrip().endswith(' bound=1')
    if not text: return dict(ok=False, h=('-', r), n=('-', '-'), take='-', s=0, text=None, bound=bound)
    tk = itake(N, text); f = iends(H, N, cap) if tk == 'ok' else dict(ok=False, h=H.end('made'), n=('-', tk), s=0); f['take'] = tk; f['text'] = text; f['bound'] = bound; return f
def refused(f, N):   # FI21's rule for the two ends and the taker's counts
    t = tline(N); return f.get('h') == NOTINV and f.get('n') == NOTINV and N.ist('taken').get('f_said') == 'other' and num(t, 'f_in') == 1 and num(t, 'f_bad') == 0

def bound_chain():   # FI25, FI20, FI21
    A = Node('BA', 56, owner=owner_key(80)); B = Node('BB', 57, owner=owner_key(81)); C = Node('BC', 58, owner=owner_key(82)); ENG.extend([A, B, C])
    ka, kb = okey(80), okey(81)
    # ---- FI25 (the line; FRI-I16). Cannot be known before a run: whether mt-card's .ownrec is read as this test reads it (kb's length says)
    bad = [ctl(A.ctl, 'dir friend invite-new x for ' + kb[1:]).strip(), ctl(A.ctl, 'dir friend invite-new x for ' + kb + 'a').strip(), ctl(A.ctl, 'dir friend invite-new x for ' + kb[:-1] + 'g').strip()]
    own = ctl(A.ctl, 'dir friend invite-new x for ' + ka).strip()
    use = [ctl(A.ctl, 'dir friend invite-new x to ' + kb).strip(), ctl(A.ctl, 'dir friend invite-new x for').strip()]
    none0 = A.ist('made').get('state')
    t1, _, r1 = inew_for(A, kb.upper()); l1 = mline(A); f1 = ifirst(A); c1 = ctl(A.ctl, 'dir friend invite-cancel made').strip()
    t2, _, r2 = inew(A); l2 = mline(A); f2 = ifirst(A); c2 = ctl(A.ctl, 'dir friend invite-cancel made').strip()
    lg = A.log() + ctl(A.ctl, 'status') + ctl(A.ctl, 'dir friend invite-status'); leak = len(kb) == 64 and (kb in lg or kb.upper() in lg)
    check('FI25', len(ka) == 64 and len(kb) == 64 and all(x == 'err the owner key: 64 hex characters' for x in bad) and own == 'err your own owner key' and all(x.startswith('err dir friend invite-new NAME') for x in use) and none0 == 'none'
          and t1 is not None and l1.rstrip().endswith(' bound=1') and f1 == ('DNFI1B', 5) and c1 == 'ok' and t2 is not None and 'bound=' not in l2 and f2 == ('DNFI1', 4) and c2 == 'ok' and not leak,
          'the owner keys read (%d and %d characters); a key of 63, of 65, with a g: %s; the home\'s own key "%s"; `to` and a cut line answer the usage %s, nothing made (%s); the key in upper case: %s, its line ends bound=1 %s, its file\'s first word and words %s; an unbound one: %s, bound= in its line %s, its file %s; the named key in an output of the home: %s' % (
              len(ka), len(kb), sorted(set(bad)), own, [x[:30] for x in use], none0, r1, l1.rstrip().endswith(' bound=1'), f1, r2, 'bound=' in l2, f2, leak))
    if len(kb) != 64: return
    # ---- FI20
    f = btake(A, B, kb); time.sleep(0.5); eva = A.evs('invite', side='made'); dna = [e for e in eva if e.get('state') == 'done']
    check('FI20', f.get('ok') and f.get('bound') and A.one('state') == 'mutual' and B.one('state') == 'mutual' and A.one()[2] == {B.dev} and B.one()[2] == {A.dev} and len(dna) == 1 and dna[0].get('friend') == kb and not A.ifile(),
          'an invite for B\'s owner key (its line ended bound=1 while it waited: %s), taken by B "%s": %s and %s after %s s; the lists %s and %s, each with the other\'s device %s; the done event with B\'s key %s; the file then %s' % (
              f.get('bound'), f.get('take'), f.get('h'), f.get('n'), f.get('s'), A.one('state'), B.one('state'), A.one()[2] == {B.dev} and B.one()[2] == {A.dev}, len(dna) == 1 and dna[0].get('friend') == kb, A.ifile()))
    if not f.get('ok'): return
    # ---- FI21. Cannot be known before a run: C's f_in exactly 1 (the first refusal read; its copy comes after the step's end)
    la = sorted(A.fl()[0]); made0 = A.one('made'); u0 = ulines(A); g = btake(A, C, kb, 40); time.sleep(1.0); ok21 = refused(g, C); t = tline(C)
    evc = C.evs('invite', side='taken'); fc = [e for e in evc if e.get('state') == 'failed']
    tkb = itake(B, g['text']) if g.get('text') else '-'; tb, _ = wait(lambda: B.ist('taken').get('state') in ('done', 'failed') and B.ist('taken').get('why') != '-', 40, 0.2); eb = B.end('taken')
    check('FI21', ok21 and g.get('bound') and C.fl()[2] == 'ok 0' and not flines(C) and sorted(A.fl()[0]) == la and len(la) == 1 and A.one('made') == made0 and A.ist('made').get('f_said') == '-' and ulines(A) == u0 + 1 and not tfile(C)
          and len(fc) >= 1 and fc[-1].get('why') == 'not the invited owner' and fc[-1].get('said') == 'other' and not C.evs('friend') and tkb == 'ok' and eb == ('failed', 'used'),
          'an invite for B\'s key taken by C (another owner) "%s": A %s, C %s after %s s; C\'s f_said %s, f_in %d, f_bad %d (one frame read: the refusal); C\'s list "%s", its friends file\'s lines %d, its friend events %d, its invite.take left %s; A\'s list unchanged %s, A\'s f_said %s, its invite.used lines %d -> %d; C\'s failed event why "%s" said "%s"; B takes the spent text "%s": %s after %s s' % (
              g.get('take'), g.get('h'), g.get('n'), g.get('s'), C.ist('taken').get('f_said'), num(t, 'f_in'), num(t, 'f_bad'), C.fl()[2], len(flines(C)), len(C.evs('friend')), tfile(C), sorted(A.fl()[0]) == la and A.one('made') == made0, A.ist('made').get('f_said'), u0, ulines(A),
              fc[-1].get('why') if fc else '-', fc[-1].get('said') if fc else '-', tkb, eb, tb))
    for n in (A, B, C): n.stop()

def boundrs_chain():   # FI23. Cannot be known before a run: that 1.5 s after its start the home has read its file (FI8's own wait)
    A = Node('RA', 59, owner=owner_key(83)); B = Node('RB', 60, owner=owner_key(84)); C = Node('RC', 61, owner=owner_key(85)); ENG.extend([A, B, C]); kb = okey(84)
    text, kn, r = inew_for(A, kb); time.sleep(1.5); A.stop(); f0 = ifirst(A); time.sleep(2.0); A.start(); time.sleep(1.5)
    s1 = A.ist('made').get('state'); b1 = mline(A).rstrip().endswith(' bound=1'); f1 = ifirst(A); said = A.log().count('the invite made before this start waits again')
    tk = itake(C, text) if text else '-'; g = iends(A, C, 40) if tk == 'ok' else dict(h=A.end('made'), n=('-', tk), s=0); time.sleep(1.0); okc = refused(g, C)
    text2, kn2, r2 = inew_for(A, kb); time.sleep(1.5); A.stop(); time.sleep(2.0); A.start(); time.sleep(1.5); b2 = mline(A).rstrip().endswith(' bound=1')
    tk2 = itake(B, text2) if text2 else '-'; f = iends(A, B) if tk2 == 'ok' else dict(ok=False, h=A.end('made'), n=('-', tk2), s=0); time.sleep(0.5)
    check('FI23', text is not None and f0 == ('DNFI1B', 5) and s1 == 'waiting' and b1 and f1 == ('DNFI1B', 5) and said >= 1 and tk == 'ok' and okc and C.fl()[2] == 'ok 0' and text2 is not None and b2 and f.get('ok') and A.one('state') == 'mutual' and B.one('state') == 'mutual',
          'a bound invite (%s), its home stopped (its file %s) and started: %s, bound=1 %s, the file %s, said %d; another key takes it "%s": %s and %s, its list "%s"; a second one (%s) over a stop and a start, bound=1 %s, taken by the named key "%s": %s and %s after %s s; the lists %s and %s' % (
              r, f0, s1, b1, f1, said, tk, g.get('h'), g.get('n'), C.fl()[2], r2, b2, tk2, f.get('h'), f.get('n'), f.get('s'), A.one('state'), B.one('state')))
    for n in (A, B, C): n.stop()

def boundold_chain():   # FI22 (--old-bin: a v9.8x taker). Cannot be known before a run: the old taker's f_bad (2 at the failure, more for the refusals to its later offers)
    if not OLD or not os.path.exists(OLD): check('FI22', False, 'needs --old-bin (a v9.8x binary): not given or not there'); return
    A = Node('OA', 62, owner=owner_key(86)); B = Node('OB', 63, owner=owner_key(87), exe=OLD); C = Node('OC', 64, owner=owner_key(88), exe=OLD); ENG.extend([A, B, C]); kb = okey(87)
    f = btake(A, B, kb); time.sleep(0.5); g = btake(A, C, kb, 40); time.sleep(1.0); t = tline(C)
    check('FI22', f.get('ok') and A.one('state') == 'mutual' and B.one('state') == 'mutual' and g.get('h') == NOTINV and g.get('n') == ('failed', 'no answer') and num(t, 'f_bad') >= 2 and C.ist('taken').get('f_said', '-') == '-' and C.fl()[2] == 'ok 0' and len(A.fl()[0]) == 1,
          'an older taker with the named key "%s": %s and %s after %s s, the lists %s and %s; an older taker with another key "%s": the home %s, the taker %s after %s s, its f_bad %d, its f_said %s, its list "%s"; the home lists %d' % (
              f.get('take'), f.get('h'), f.get('n'), f.get('s'), A.one('state'), B.one('state'), g.get('take'), g.get('h'), g.get('n'), g.get('s'), num(t, 'f_bad'), C.ist('taken').get('f_said', '-'), C.fl()[2], len(A.fl()[0])))
    for n in (A, B, C): n.stop()

def boundback_chain():   # FI24 (--old-bin). Cannot be known before a run: that the old node's folder may exist before its first start
    if not OLD or not os.path.exists(OLD): check('FI24', False, 'needs --old-bin (a v9.8x binary): not given or not there'); return
    X = Node('KA', 65, owner=owner_key(89), exe=OLD, go=False); od = os.path.join(X.d, 'owner'); os.makedirs(od, exist_ok=True)
    open(os.path.join(od, 'invite'), 'w').write('DNFI1B %s %d iv-back %s\n' % (os.urandom(32).hex(), int(time.time()) + 3600, os.urandom(32).hex()))   # (random bytes: no real invite, no real key)
    X.start(); time.sleep(2.0); said = X.log().count('its line does not read'); st = X.ist('made').get('state')
    check('FI24', said == 1 and not X.ifile() and st == 'none', 'a DNFI1B line under the older binary: "its line does not read" said %d, the file left %s, its made side %s' % (said, X.ifile(), st))
    X.stop()

def boundearly_chain():   # FI26. Cannot be known before a run: f_early's value (the taker's offers in the 1.5 s the home's step is held)
    A = Node('EA', 66, owner=owner_key(90), env={'MTL_TEST_FR_EARLY': '1'}); B = Node('EB', 67, owner=owner_key(91)); C = Node('EC', 68, owner=owner_key(92)); ENG.extend([A, B, C]); kb = okey(91)
    f = btake(A, B, kb); e1 = num(mline(A), 'f_early'); time.sleep(0.5); g = btake(A, C, kb, 40); time.sleep(1.0); e2 = num(mline(A), 'f_early'); okc = refused(g, C)
    check('FI26', f.get('ok') and e1 >= 1 and okc and e2 >= 1 and C.fl()[2] == 'ok 0' and A.one('state') == 'mutual',
          'the home\'s step held 1.5 s, the taker\'s offer early: the named key "%s": %s and %s after %s s, f_early %d; another key "%s": %s and %s after %s s, f_early %d, the taker\'s f_in %d; its list "%s"' % (
              f.get('take'), f.get('h'), f.get('n'), f.get('s'), e1, g.get('take'), g.get('h'), g.get('n'), g.get('s'), e2, num(tline(C), 'f_in'), C.fl()[2]))
    for n in (A, B, C): n.stop()

def boundfull_chain():   # FI27 (the judging's order). Cannot be known before a run: `test-fill`'s time on this PC (20 s allowed, as FC11)
    A = Node('UA', 69, owner=owner_key(93)); B = Node('UB', 70, owner=owner_key(94)); C = Node('UC', 71, owner=owner_key(95)); ENG.extend([A, B, C]); kb = okey(94)
    rf = ctl(A.ctl, 'dir friend test-fill 256', 20.0).strip(); g = btake(A, C, kb, 40); time.sleep(1.0); okc = refused(g, C)
    f = btake(A, B, kb, 40); time.sleep(0.5); full = ('failed', 'too many friends')
    check('FI27', rf == 'ok 256' and okc and f.get('h') == full and f.get('n') == full and B.ist('taken').get('f_said') == 'other' and A.fl()[2] == 'ok 256' and B.fl()[2] == 'ok 0' and C.fl()[2] == 'ok 0',
          'a home of 256 friends ("%s"): another key "%s": %s and %s (never "too many friends"); the named key "%s": %s and %s, the taker\'s f_said %s; the lists "%s", "%s" and "%s"' % (
              rf, g.get('take'), g.get('h'), g.get('n'), f.get('take'), f.get('h'), f.get('n'), B.ist('taken').get('f_said'), A.fl()[2], B.fl()[2], C.fl()[2]))
    for n in (A, B, C): n.stop()

def boundlost_chain():   # FI28 (FRC-I13 without the offer). Cannot be known before a run: how many of the taker's later offers arrive inside the home's 2 s
    A = Node('LA', 72, owner=owner_key(96), env={'MTL_TEST_FR_DROP_OFFER': '1'}); B = Node('LB', 73, owner=owner_key(97)); C = Node('LC', 74, owner=owner_key(98)); ENG.extend([A, B, C]); kb = okey(97)
    g = btake(A, C, kb, 40); time.sleep(1.0); okc = refused(g, C); fo = num(mline(A), 'f_out')
    check('FI28', okc and 1 <= fo <= 3 and C.fl()[2] == 'ok 0' and A.fl()[2] == 'ok 0',
          'the home says nothing at the failure itself (as if lost): another key "%s": %s and %s after %s s; the home\'s f_out %d (refusals to the taker\'s later offers, 1 to 3, never its own offer), the taker\'s f_in %d; the lists "%s" and "%s"' % (
              g.get('take'), g.get('h'), g.get('n'), g.get('s'), fo, num(tline(C), 'f_in'), A.fl()[2], C.fl()[2]))
    for n in (A, B, C): n.stop()

def cut_chain():   # FI10
    for c in (1, 2, 3):
        X = Node('X%d' % c, 20 + 2 * (c - 1), owner=owner_key(60 + 2 * c), env={'MTL_TEST_FR_CUT': str(c)}); Y = Node('Y%d' % c, 21 + 2 * (c - 1), owner=owner_key(61 + 2 * c), env={'MTL_TEST_FR_CUT': str(c)}); ENG.extend([X, Y])
        f = ipair(X, Y, 40); time.sleep(0.5); sx, sy = X.one(), Y.one(); ends = {X.tag: f['h'], Y.tag: f['n']}
        if c == 1:
            unc = [n for n, s in ((X, sx), (Y, sy)) if s[1].get('state') == 'unconfirmed']; none = [n for n in (X, Y) if n.fl()[2] == 'ok 0']
            check('FI10 cut 1', f['h'] == ('failed', 'no answer') and f['n'] == ('failed', 'no answer') and len(unc) == 1 and len(none) == 1 and not sx[2] and not sy[2] and not X.ifile(),
                  'U sends no FR_DONE: the ends %s after %s s; one side lists the other unconfirmed (%d), the other lists nothing (%d); FDEV lines %d; the invite\'s file left %s' % (ends, f.get('s'), len(unc), len(none), len(sx[2]) + len(sy[2]), X.ifile()))
        elif c == 2:
            L, U = (X, Y) if ends[X.tag][0] == 'done' else (Y, X); el, eu = ends[L.tag], ends[U.tag]; u0 = U.one(); look(X, Y)
            t, _ = wait(lambda: U.one('state') == 'mutual' and U.one()[2] == {L.dev}, 180, 0.5)
            check('FI10 cut 2', el[0] == 'done' and eu == ('failed', 'no answer') and L.one('state') == 'mutual' and u0[1].get('state') in ('unconfirmed', 'mutual') and t is not None and U.one('made') == L.one('made'),
                  'L sends no FR_DONE: L %s, U %s after %s s; the lists L %s, U %s; U mutual with L\'s device %s s later (180)' % (el, eu, f.get('s'), L.one('state'), u0[1].get('state'), t))
        else:
            look(X, Y); t, _ = wait(lambda: X.one('state') == 'mutual' and Y.one('state') == 'mutual' and X.one()[2] == {Y.dev} and Y.one()[2] == {X.dev}, 180, 0.5)
            check('FI10 cut 3', t is not None and 'done' in (f['h'][0], f['n'][0]), 'L ends its session at its FR_DONE: the ends %s after %s s; both mutual with each other\'s device %s s later (180)' % (ends, f.get('s'), t))
        X.stop(); Y.stop(); X.engine = Y.engine = False

# ---- lan and hard: nodes behind natbox.py's homes (test_pake.py's way: MTL_NATBOX, --bind 127.<home>.0.<host>)
NBP = lambda h: 44400 + (h - 90)
class Inner:   # a home (an owner's node) inside a natbox home; the lines it needs here
    def __init__(s, tag, home, host, i, owner, dht, env=None, more=()):   # (round 962: more, further arguments: a relay)
        s.tag, s.udp, s.ctl = tag, 44404 + 2 * i, 44405 + 2 * i; s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.out = Fp(tag + '.out')
        args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--owner-key', owner, '--bind', '127.%d.0.%d' % (home, host)]
        args += ['--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP] if dht else ['--stun', 'none', '--dht-boot', 'off']
        args += list(more)
        e = {'MTL_NATBOX': '127.0.0.1:%d' % NBP(home), 'MTL_FIXED_PORT': '1', 'MTL_TEST': '1'}; e.update(env or {}); s.p = start(args, s.out, e, public=False)
        for _ in range(60):
            if ctl(s.ctl, 'pake status', 1.0).startswith('PAKE'): break
            time.sleep(0.1)
    def line(s, pre, cmd): return next((l for l in ctl(s.ctl, cmd).splitlines() if l.startswith(pre)), '')
    def ist(s, side):
        l = s.line('INVITE side=%s ' % side, 'dir friend invite-status'); d = dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv); d['why'] = d.get('why', '-').replace('_', ' '); return d
    def end(s, side): d = s.ist(side); return (d.get('state'), d.get('why'))
    def fl(s): r = ctl(s.ctl, 'dir friend list').splitlines(); return [next((w for w in l.split(' ') if w.startswith('state=')), '') for l in r if l.startswith('FRIEND ')], (r[-1] if r else '')
    def stop(s):
        try: s.p.kill(); s.p.wait(5)
        except Exception: pass
def natbox(home, mapping, flt, hairpin, bcast):
    start([sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(home), '--inside', str(NBP(home)), '--map', mapping, '--filter', flt, '--hairpin', str(hairpin), '--life', '120',
           '--pp', '1', '--q133', '0', '--openers', '0', '--bcast', str(bcast), '--hosts', '4', '--log', Fp('natbox-%d.log' % home)], Fp('natbox-%d.out' % home), public=False)
def lan_chain():   # FI14
    natbox(90, 'eim', 'apdf', 0, 1); time.sleep(1.0)
    X = Inner('LX', 90, 2, 0, owner_key(70), False); Y = Inner('LY', 90, 3, 1, owner_key(71), False)
    text, kn, r = inew(X); tk = itake(Y, text) if text else '-'; f = iends(X, Y, 60) if tk == 'ok' else dict(ok=False, h=X.end('made'), n=('-', tk), s=0); time.sleep(0.5)
    qo = num(Y.line('INVITE side=taken', 'dir friend invite-status'), 'q_out'); qi = num(X.line('INVITE side=made', 'dir friend invite-status'), 'q_in'); bc = num(Y.line('INVITE side=taken', 'dir friend invite-status'), 'beacons')
    check('FI14', text is not None and tk == 'ok' and f.get('ok') and qo >= 2 and qi >= 1 and bc >= 1 and X.fl()[0] == ['state=mutual'] and Y.fl()[0] == ['state=mutual'],
          'two homes of two owners inside one natbox home (no hairpin, its broadcast on), no DHT: the invite made (%s), taken "%s": %s and %s after %s s; the queries sent %d, answered %d, beacons taken %d; the lists %s and %s' % (r, tk, f.get('h'), f.get('n'), f.get('s'), qo, qi, bc, X.fl()[0], Y.fl()[0]))
    X.stop(); Y.stop()
RELAYP = 44440; HARD = {'boxes': False, 'relay': None}
def hard_frame():   # the two routers and a relay both homes reach (a node of its own with a key, serving; it is nobody's partner)
    if not HARD['boxes']: natbox(91, 'apdm', 'apdf', 1, 0); natbox(92, 'apdm', 'apdf', 1, 0); HARD['boxes'] = True; time.sleep(1.0)
    if HARD['relay'] is None:
        rk = Fp('relay.key'); card('proof', rk, 0); HARD['relay'] = Fp('relay.out')
        start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 1), '--device-key', rk, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], HARD['relay'], {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'}, public=False)
        for _ in range(60):
            if ctl(RELAYP + 1, 'status', 1.0): break
            time.sleep(0.1)
def relay_line(): return next((l for l in ctl(RELAYP + 1, 'status').splitlines() if ' | serving' in l), '')
def hard_chain():   # FI15 (turned in round 962, mt-node v9.8u; 3b.12 "Through a relay", FRI-I10): no direct path, a relay both reach: the invite pairs through it by the meeting key
    hard_frame(); rl = ['--relay', '127.0.0.1:%d' % RELAYP]
    X = Inner('HX', 91, 2, 2, owner_key(72), True, env={'MTL_TEST_INV_LIFE_S': '90'}, more=rl); Y = Inner('HY', 92, 2, 3, owner_key(73), True, more=rl)
    text, kn, r = inew(X); tk = itake(Y, text) if text else '-'; f = iends(X, Y, 120) if tk == 'ok' else dict(ok=False, h=X.end('made'), n=('-', tk), s=0); time.sleep(0.5)
    rs = relay_line(); m = re.search(r'passed=(\d+)', rs); passed = int(m.group(1)) if m else -1
    try: rout = open(HARD['relay'], encoding='utf-8', errors='replace').read()
    except OSError: rout = ''
    outs = ''.join(open(n.out, encoding='utf-8', errors='replace').read() for n in (X, Y))
    check('FI15', text is not None and tk == 'ok' and f.get('ok') and X.fl()[0] == ['state=mutual'] and Y.fl()[0] == ['state=mutual'] and passed > 0 and Y.link not in rout and Y.link[:16] not in rout and text not in outs + rout,
          'two homes behind two routers with no direct path, the DHT on, a relay both reach, an invite of 90 s (%s), taken "%s": %s and %s after %s s; the lists %s and %s; the relay passed %d packets (`%s`); the invited side\'s link key in the relay\'s output: %s; the invite\'s text in any output: %s' % (
              r, tk, f.get('h'), f.get('n'), f.get('s'), X.fl()[0], Y.fl()[0], passed, rs.split(' | serving')[-1][:90], Y.link in rout or Y.link[:16] in rout, text is not None and text in outs + rout))
    X.stop(); Y.stop()
def hardold_chain():   # FI16 (round 962): the same frame, the inviting home with no meeting key (MTL_TEST_INV_NO_MEET, as v9.8r-v9.8t): both "expired", as before v9.8u
    hard_frame(); rl = ['--relay', '127.0.0.1:%d' % RELAYP]
    X = Inner('HP', 91, 3, 4, owner_key(74), True, env={'MTL_TEST_INV_LIFE_S': '40', 'MTL_TEST_INV_NO_MEET': '1'}, more=rl); Y = Inner('HQ', 92, 3, 5, owner_key(75), True, more=rl)
    text, kn, r = inew(X); tk = itake(Y, text) if text else '-'; f = iends(X, Y, 70) if tk == 'ok' else dict(ok=False, h=X.end('made'), n=('-', tk), s=0)
    check('FI16', text is not None and tk == 'ok' and f.get('h') == ('failed', 'expired') and f.get('n') == ('failed', 'expired') and X.fl()[1] == 'ok 0' and Y.fl()[1] == 'ok 0',
          'the same two routers and relay, the inviting home without the meeting key (as v9.8r-v9.8t), an invite of 40 s (%s), taken "%s": %s and %s after %s s; the lists "%s" and "%s"' % (r, tk, f.get('h'), f.get('n'), f.get('s'), X.fl()[1], Y.fl()[1]))
    X.stop(); Y.stop()

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_frinvite: %s or %s missing' % (BIN, CARD))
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
    def small():
        for key, fn, nm in (('own', own_chain, 'FI3'), ('life', life_chain, 'FI5-FI6'), ('slots', slots_chain, 'FI7'), ('restart', restart_chain, 'FI8-FI9'), ('lan', lan_chain, 'FI14'), ('hard', hard_chain, 'FI15'), ('hardold', hardold_chain, 'FI16'), ('usedrs', usedrs_chain, 'FI17'), ('takers', takers_chain, 'FI18'), ('lines', lines_chain, 'FI19'),
                             ('bound', bound_chain, 'FI20-FI21, FI25'), ('boundrs', boundrs_chain, 'FI23'), ('boundold', boundold_chain, 'FI22'), ('boundback', boundback_chain, 'FI24'), ('boundearly', boundearly_chain, 'FI26'),
                             ('boundfull', boundfull_chain, 'FI27'), ('boundlost', boundlost_chain, 'FI28')):   # (round 974, 3b.12a)
            if key in ONLY: guard(fn, nm)()
    side = [threading.Thread(target=small, daemon=True)] + ([threading.Thread(target=guard(cut_chain, 'FI10'), daemon=True)] if 'cut' in ONLY else [])
    for th in side: th.start(); time.sleep(0.5)
    if 'main' in ONLY: guard(main_chain, 'FI main')()
    for th in side: th.join(1200)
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
