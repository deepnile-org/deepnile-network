# mt-node v9.8n (round 956; docs\directory-spec.md 3b.10): a friendship carried by the network.
# test_owndev.py's frame (lone nodes on 127.0.0.101-125 outside every home, MTL_TEST_PUBLIC; fake_dht.py on 127.0.0.1:44301-44303,
# two STUN fakes on 127.0.0.1 and 127.0.0.2:44310). Every computer runs as the release's profile starts it: --dir, --card
# D\day.card, --friends, --peers, --open; a home alone --owner-key. The engine's part (program-spec 133: the friends file written
# from the lists) is a thread of this test: each computer's file holds its owner's other computers (`dir owner devices`) and its
# mutual friends' devices (`dir friend list`'s FDEV lines); the same thread says `dir owner look` and `dir friend look` every 45 s,
# so every bound below is a bound "while the program looks" (30 s meetings).
#   A and B two homes of two owners; A2 a computer of A's owner; B2 and B3 computers of B's
#   FC3  A shows a friend's code; a second `pake show ... friend sign` answers `busy friend`; while it lives A shows a pairing code
#        and A2 pairs with it; the friend's code still shows with its five tries. The other way: B shows a pairing code, enters
#        A's friend's code (FC1), and B2 then pairs with B's pairing code (FRC-I7)
#   FC1  both sides `done`, each `pake` event of the run with "kind":"friend", the done event with the other's owner key; each lists
#        the other `mutual`: A's two devices on B's list, B's one on A's; a `friend` `made` event on both
#   FC8  B2 and B3 paired: A and A2 list B with three devices; B3 removed on B (`dir owner revoke`): two, and no FDEV of B3
#   FC6  A2 lists B mutual with its devices; `dir friend name` on A: A2 shows the name; B's and B2's D\owner\friends hold no line of
#        kind 4 and their lists say name=- for A (an FRLAB never leaves its owner's computers)
#   FC7  A2's line of B says up >= 2 and B2's line of A up >= 2 (the second computers met through 10.11 once their files held the keys)
#   FC10 `dir friend name` and `dir friend end` on A2: `err not the home`; an unknown key on A: `err no such friend`
#   FC9  `dir friend end` on A: state=ended and no FDEV at once; on A2, B and B2 after their meetings; the old FRIEND sent again to
#        A (an FRMSG over A2's own session) leaves it ended; a new friend's code between A and B: mutual again, a newer made
#   FC13 A2 stopped, the line of the FRIEND in its D\owner\friends damaged, started: the drop said once; its list as A's again; the
#        file's lines as before
#   FC12 FRC-I6: no owner key and no device key of the other owner's computers, and no name of a friend, in any output, status line
#        or event of the five nodes (the done event's "friend" field aside, which the spec gives to the engine)
#   FC4  three fresh pairs of homes, the step cut by a test switch (MTL_TEST_FR_CUT): 1 after FR_SIGN (U sends no FR_DONE): both
#        failed "no answer", L lists nothing, U lists the other unconfirmed with no FDEV; 2 after U's FR_DONE (L sends none): L done
#        and mutual, U failed and unconfirmed, then mutual at the meeting that confirms; 3 after L's FR_DONE (L ends its session at
#        once): both mutual in the end
#   FC3 cancel  a home shows a pairing code and a friend's code; `pake cancel friend` ends the friend's alone (failed "cancelled",
#        its event with "kind":"friend"); the pairing code still shows; `pake cancel` then ends that one
#   FC2  the line on a computer with no owner key is refused; between two homes started with one owner key: both failed "your own
#        code", nothing kept
#   FC5  an offer made for another session's hash (MTL_TEST_FR_BADHASH: what a replayed offer is): its receiver failed "bad offer",
#        counted; the other "no answer"; nothing kept
#   FC11 a home filled to 256 friends (`dir friend test-fill`): a 257th step failed "too many friends" on it, its list still 256;
#        an FRDEV of 33 devices (`dir friend test-frdev`) sent to a friend: his list keeps the older devices, his `over` count up
#   FC mend  (mt-node v9.8o, round 957: the early offer kept, 3b.10 rule 1) FC1's step done on both sides and FC2's two homes both
#        failed "your own code", each side's step (first seen signing to its end, polled every 0.03 s) at most 0.8 s (v9.8n: a dropped
#        offer came again a second later, and once "no answer" on one home; the search for the code is not in this time); no
#        frame of either step counted bad (f_bad=0 on the four); f_early (the offers that came before the step began) printed
#   FC14 (mt-node v9.8p, round 957f: the node's test switch MTL_TEST_FR_EARLY=1 holds back the begin of one side's step by 1.5 s
#        after its link pairing is done, so the other side's first offers come before it: what round 956 saw by chance) two homes
#        of two owners, the entering one held back: its f_early at least 1, both done and mutual, f_bad=0 on both
#   FC15 two homes of one owner key, the showing one held back: its f_early at least 1, BOTH failed "your own code", nothing kept
#   FC16 the control (MTL_TEST_FR_EARLY=2: held back, and the early offer dropped and counted as v9.8n did): the held home fails
#        "no answer" where the other says "your own code": the wrong word of round 956, which FC15 shows gone
#        P997m: the held home too ends "your own code"; 1001's fifth addendum: not told by the other (FRC-I11 tells only
#        "too many friends", "old owner", "clocks apart"): it judges the other's re-sent offer itself (FRC-I13), f_said '-';
#        the control's marks are f_bad 1 or more, f_early 0
#   The cases below (mt-node v9.8r, round 959) are what rounds 956-957 left as code with no emulation case. Their nodes take the
#   places 25-34 (127.0.0.126-135), a pair at a time, one case after another, a place used again once its node was stopped.
#   FC17 (`--only clock`) "clocks apart": three fresh pairs of homes, the entering one's directory clock moved by a test switch
#        (MTD_TEST_CLOCK_OFFSET_S; the link pairing reads the real clock, so the pairing passes and the step is what fails):
#        +700 s and -700 s: exactly one side failed "clocks apart" and it is U (the holder of the higher owner key, whichever
#        home that is: with the moved clock on L the FRIEND's `made` is the moved one, with it on U the clock that judges is; the
#        two signs give both sides of the 600 s), the other "no answer", nothing kept on either; the control at 500 s: both
#        done and mutual with one `made`
#   FC18 (`--only old`) "old owner": a home whose D\owner\succeeds holds a SUCCEED of the other owner's key (made by mt-card's
#        `owner succeed` with his recovery key; written into the file while the home is stopped: `dir owner succeed` takes a
#        SUCCEED of the home's own owner alone, which the case shows first) refuses his offer, whichever of the two shows the
#        code: it failed "old owner", the other "no answer" (it read an offer with nothing wrong, so it has no word of its
#        own), nothing kept, no frame counted bad
#   FC19 (`--only flist`; not in the default list: minutes of own meetings) OWN_FLIST in more than one part: a home and a second
#        computer of its owner; 30 friends by `dir friend test-fill`: the second computer lists the 30 after an own session;
#        5 more: both now hold over 24 entries and their sums differ, so a list goes in two parts: the second computer lists
#        the 35 as the home does, `dir friend test-counts` says flist_parts 2 or more on both and the frames sent and taken
#   FC20 (`--only meet`; not in the default list: minutes, and a matter of timing: ten passes before it counts) the bound of the
#        friends' meetings at a time, lowered to 1 on one home by a test switch (MTL_TEST_FRC_MEET_MAX), the home with the
#        lowest device key of three (the one that dials first); two other owners' homes befriended while no engine writes a
#        friends file, then the three files written at once: the home held a due meeting back at least once (meet_held), never
#        had more than 1 meeting of its own dialling at a time, and met both in the end
#   FC21 (`--only unconf`) the 24 hours of a FRIEND not confirmed, as 40 s by a test switch (MTL_TEST_FR_UNCONF_S), the step cut
#        as FC4's first: U lists the other unconfirmed, still so after U is stopped and started (the time it was kept is in
#        the file), and nothing 40 s after the step at the earliest; its file's line of kind 5 gone. And a friend's code's own
#        life, 6 s by MTL_PAKE_LIFE_S: the slot failed "expired", its event with "kind":"friend", a new code can be shown
#   FC22 (`--only oldm`; needs mt-node-v98m.exe, --old-m; skipped with a line when it is not there) a v9.8m partner enters the
#        code a new home shows with `friend sign`: v9.8m has no `sign` word (its answer to that line is recorded; the line
#        without `sign` is then entered) and its PKQ and PKP carry no tag, so the friend's slot never answers: the v9.8m node
#        failed "not found" at its life's end, the new home's code showed all the while with its five tries and no run,
#        nothing kept, no link key written on either; another new home then enters the same code and the step is done
#   FC23 (`--only early2`) a step refused at an offer that came early (MTL_TEST_FR_EARLY=1 on the home that refuses): a home of
#        256 friends: it failed "too many friends" (f_early 1 or more, f_bad 0), the other "no answer", its list still 256;
#        a home holding a SUCCEED of the other owner's key: it failed "old owner" the same way; nothing kept
#   python test_frcarry.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--old-m mt-node-v98m.exe] [--only main,cut,own,replay,max,early,clock,old,unconf,oldm,early2,flist,meet] [--out DIR] [--json out.json]
# Ports 44300-44399 (no other test uses them). About 12 minutes (the cases of round 959 in the default list run beside the main chain).
# The key files are the test's own throwaway keys in its folder: never printed.
import argparse, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
HERE = os.path.dirname(os.path.abspath(__file__))
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default='main,cut,own,replay,max,early,clock,old,unconf,oldm,early2,unchk'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
ap.add_argument('--old-m', default='')   # (FC22) a v9.8m node; by default mt-node-v98m.exe beside BIN
ap.add_argument('--old-t', default='')   # (FC26, round 962) a v9.8t node; by default mt-node-v98t.exe beside BIN
AR = ap.parse_args()
ONLY = set(w for w in AR.only.split(',') if w)
WORDS = ['main', 'cut', 'own', 'replay', 'max', 'early', 'clock', 'old', 'flist', 'meet', 'unconf', 'oldm', 'early2', 'unchk', 'inmeet', 'oldt']   # (round 962: unchk FC24; inmeet FC25, a timing case, and oldt FC26, both outside the default list)
if ONLY - set(WORDS): sys.exit('--only takes %s: not %s' % (', '.join(WORDS), AR.only))
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe)
OLD_M = os.path.abspath(AR.old_m or os.path.join(os.path.dirname(BIN), 'mt-node-v98m.exe'))
OLD_T = os.path.abspath(AR.old_t or os.path.join(os.path.dirname(BIN), 'mt-node-v98t.exe'))
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'frcarry-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
DHTP, STUNP = 44301, 44310; HELLO_S = 6
NAME_F = 'gazelle%20friend'; NAME_2, SYS_2 = 'zebra%20desk', 'Linux'
procs = []; RES = []; RJ = {}; LOCK = threading.Lock(); MEND = {}
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail):
    with LOCK: RES.append((name, bool(ok))); RJ[name] = {'ok': bool(ok), 'detail': str(detail)}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S)})
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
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

class Node:
    def __init__(s, tag, i, owner=None, env=None, go=True):
        s.tag, s.ip, s.udp, s.ctl = tag, '127.0.0.%d' % (101 + i), 44330 + 2 * i, 44331 + 2 * i
        s.i, s.bin = i, BIN   # (round 959: its place, given back by give(); the binary it runs, another for FC22's v9.8m node)
        s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.fr = Fp(tag + '.fr'); friends(s.fr, [])
        s.owner, s.env, s.outs, s.p, s.t_ctl, s.engine = owner, env, [], None, 0, True
        s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card'), '--relay-offer', 'off', '--open']
        s.args += ['--owner-key', owner] if owner else []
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
    def pst(s): return pstat(s.line('PAKE ', 'pake status'))            # the pairing code's slot
    def fpst(s): return pstat(s.line('PAKE ', 'pake status friend'))    # the friend's code's slot
    def fst(s): return s.line('FRC ', 'dir friend status')
    def devs(s):   # `dir owner devices`: ({device key: its fields}, the answer's last line)
        r = ctl(s.ctl, 'dir owner devices').splitlines(); d = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'DEVICE' and len(w) > 2: d[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
        return d, (r[-1] if r else '')
    def fl(s):   # `dir friend list`: ({the friend's owner key: its fields}, {the friend's owner key: its devices}, the answer's last line)
        r = ctl(s.ctl, 'dir friend list').splitlines(); F = {}; D = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'FRIEND' and len(w) > 2: F[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
            elif w[0] == 'FDEV' and len(w) == 3: D.setdefault(w[1], set()).add(w[2])
        return F, D, (r[-1] if r else '')
    def one(s, f=None):   # its only friend: (owner key, fields, devices), or a field of it
        F, D, _ = s.fl(); k = next(iter(F), None); x = (k, F.get(k, {}), D.get(k, set()))
        return x if f is None else x[1].get(f)
    def log(s): return ''.join(open(f, encoding='utf-8', errors='replace').read() for f in s.outs)
    def evs(s, ev, **kw):   # its events of that kind (and those fields), over every run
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
def oshow(H):   # a pairing code of the owner's own computers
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
def fshow(H):   # a friend's code with its step
    kn = 'fr-' + rnd(); r = ctl(H.ctl, 'pake show %s friend sign' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r); return (m.group(1) if m else None), kn, ('ok life %s' % m.group(2) if m else r)
def fenter(H, N, code, kn, cap=60):   # entered on N; both sides' ends (state, why) and the seconds
    e = ctl(N.ctl, 'pake enter %s - - %s friend sign' % (code, kn)).strip(); t0 = time.time()
    sg = {}; en = {}   # (round 957e) each side: when it was first seen signing, when it was seen ended; polled every 0.03 s
    while time.time() - t0 < cap and len(en) < 2:
        for x in (N, H):
            if x in en: continue
            st = x.fpst().get('state'); t = time.time()
            if st == 'signing': sg.setdefault(x, t)
            elif st in ('done', 'failed'): en[x] = t
        time.sleep(0.03)
    pn, ph = N.fpst(), H.fpst(); step = [round(en[x] - sg.get(x, en[x]), 2) if x in en else None for x in (H, N)]
    return dict(ok=pn.get('state') == 'done' and ph.get('state') == 'done', enter=e, s=round(time.time() - t0, 1), step=step, n=(pn.get('state'), pn.get('why')), h=(ph.get('state'), ph.get('why')))
def fpair(H, N, cap=60):
    code, kn, r = fshow(H)
    return fenter(H, N, code, kn, cap) if code else dict(ok=False, show=r, n=('-', r), h=('-', r))
def frame(n, ty, body): return ctl(n.ctl, 'dir owner test-frame %02x %s' % (ty, body.hex() if body else '-')).strip()   # the test switch: over every session that is up
def sent(r): m = re.match(r'ok (\d+)$', r); return int(m.group(1)) if m else 0
def flines(n):   # its D\owner\friends: the lines
    try: return open(os.path.join(n.d, 'owner', 'friends')).read().split('\n')[:-1]
    except OSError: return []
def lst(n):   # its list, the parts every computer of one owner must agree on
    F, D, _ = n.fl(); return sorted((k, v.get('state'), v.get('made'), v.get('ended'), v.get('ndev'), v.get('name'), tuple(sorted(D.get(k, ())))) for k, v in F.items())

def main_chain():
    A = Node('A', 0, owner=owner_key(1)); B = Node('B', 1, owner=owner_key(2)); A2 = Node('A2', 2); B2 = Node('B2', 3); B3 = Node('B3', 4); ENG.extend([A, B, A2, B2, B3])
    # ---- FC3 (the first half) and FC1
    code, kn, r = fshow(A); busy = ctl(A.ctl, 'pake show x2 friend sign').strip()
    p1 = pair(A, A2, NAME_2, SYS_2); fa = A.fpst()
    codeb, knb, rb = oshow(B)
    f1 = fenter(A, B, code, kn) if code else dict(ok=False, n=('-', r), h=('-', r)); MEND['FC1'] = (f1.get('s'), f1['h'], f1['n'], A.fpst(), B.fpst(), f1.get('step') or [None]); time.sleep(0.5)
    ka, fa1, da = B.one(); kb, fb1, db = A.one()   # (ka: A's owner key as B lists it; kb: B's as A lists it)
    eva = A.evs('pake', kind='friend'); evb = B.evs('pake', kind='friend'); dna = [e for e in eva if e.get('state') == 'done']; dnb = [e for e in evb if e.get('state') == 'done']
    plain_a = [e for e in A.evs('pake') if e.get('kind') != 'friend']; sb = B.pst()
    p2 = oenter(B, B2, codeb, knb, 'quokka', 'macOS%2015') if codeb else dict(ok=False, show=rb)
    check('FC3', code is not None and busy == 'busy friend' and p1['ok'] and fa.get('state') == 'showing' and fa.get('tries_left') == '5' and codeb is not None and sb.get('state') == 'showing' and p2['ok'] and f1['ok'],
          'a friend\'s code shown on A (%s); a second: "%s"; A2 paired meanwhile %s, the friend\'s code then %s with %s tries; B showed a pairing code (%s), entered the friend\'s code (%s), its pairing code then %s; B2 paired with it %s (%s)' % (
              r, busy, p1['ok'], fa.get('state'), fa.get('tries_left'), rb, f1['ok'], sb.get('state'), p2['ok'], {k: v for k, v in p2.items() if k != 'ok'}))
    ok1 = f1['ok'] and fa1.get('state') == 'mutual' and fb1.get('state') == 'mutual' and da == {A.dev, A2.dev} and db == {B.dev} and fa1.get('ndev') == '2' and fb1.get('ndev') == '1' and fa1.get('made') == fb1.get('made') \
        and len(dna) == 1 and len(dnb) == 1 and dna[0].get('friend') == kb and dnb[0].get('friend') == ka and len(eva) >= 3 and len(evb) >= 3 and all('friend' not in e for e in plain_a) \
        and len(A.evs('friend', what='made')) == 1 and len(B.evs('friend', what='made')) == 1
    check('FC1', ok1, 'the step %s after %s s (B %s, A %s); B lists A %s with %s devices (A and A2: %s), A lists B %s with %s (B: %s); the same made %s; pake events of the run A %d B %d, done with the other\'s owner key A %s B %s; made events A %d B %d' % (
        f1['ok'], f1.get('s'), f1['n'], f1['h'], fa1.get('state'), fa1.get('ndev'), da == {A.dev, A2.dev}, fb1.get('state'), fb1.get('ndev'), db == {B.dev}, fa1.get('made') == fb1.get('made'), len(eva), len(evb),
        len(dna) == 1 and dna[0].get('friend') == kb, len(dnb) == 1 and dnb[0].get('friend') == ka, len(A.evs('friend', what='made')), len(B.evs('friend', what='made'))))
    if not f1['ok']: return
    t_fr = time.time()
    # ---- FC8 (added)
    p3 = pair(B, B3, 'okapi', 'Windows%2011'); t0 = time.time(); look(A, B, A2, B2, B3)
    t8, _ = wait(lambda: A.one()[2] == {B.dev, B2.dev, B3.dev} and A2.one()[2] == {B.dev, B2.dev, B3.dev}, 150, 0.5)
    check('FC8 added', p3['ok'] and t8 is not None, 'B3 paired %s; A and A2 list B with B, B2 and B3 %s s after it (150): A %s, A2 %s' % (p3['ok'], t8, A.one('ndev'), A2.one('ndev')))
    # ---- FC6
    t6, _ = wait(lambda: A2.one('state') == 'mutual' and len(A2.one()[2]) >= 1, 120, 0.5); t6 = None if t6 is None else round(time.time() - t_fr, 1)
    rn = ctl(A.ctl, 'dir friend name %s %s' % (kb, NAME_F)).strip(); na = A.one('name')
    t6n, _ = wait(lambda: A2.one('name') == NAME_F, 90, 0.5)
    k4 = [n.tag for n in (B, B2, B3) if any(l.startswith('4 ') for l in flines(n))]; nb = [n.one('name') for n in (B, B2)]
    check('FC6', t6 is not None and rn == 'ok' and na == NAME_F and t6n is not None and not k4 and len(A.evs('friend', what='name')) >= 1,
          'A2 lists B mutual with its devices %s s after the friendship (seen at this point; 120 from here); `name` on A "%s", A shows it %s; A2 after %s s (90); kind-4 lines on B\'s side %s; B and B2 say name=%s; a name event on A %d' % (t6, rn, na == NAME_F, t6n, k4 or 'none', nb, len(A.evs('friend', what='name'))))
    # ---- FC7
    t7, _ = wait(lambda: int(A2.one('up') or 0) >= 2 and int(B2.one('up') or 0) >= 2, 240, 1.0)
    check('FC7', t7 is not None, 'A2\'s line of B up=%s (ndev %s), B2\'s line of A up=%s (ndev %s) after %s s (240); A\'s line of B up=%s, B\'s of A up=%s' % (A2.one('up'), A2.one('ndev'), B2.one('up'), B2.one('ndev'), t7, A.one('up'), B.one('up')))
    # ---- FC10
    r10 = [ctl(A2.ctl, 'dir friend name %s x' % kb).strip(), ctl(A2.ctl, 'dir friend end %s' % kb).strip(), ctl(A.ctl, 'dir friend end %s' % ('ab' * 32)).strip(), ctl(A.ctl, 'dir friend name %s a%%0Ab' % kb).strip()]
    check('FC10', r10[0] == 'err not the home' and r10[1] == 'err not the home' and r10[2] == 'err no such friend' and r10[3].startswith('err NAME') and A2.one('state') == 'mutual' and A2.one('name') == NAME_F,
          'on A2: name "%s", end "%s"; on A an unknown key "%s", a control byte "%s"; A2\'s line unchanged %s' % (r10[0], r10[1], r10[2], r10[3][:12], A2.one('state')))
    # ---- FC8 (revoked)
    r8 = ctl(B.ctl, 'dir owner revoke ' + B3.dev).strip(); look(A, B, A2, B2)
    t8r, _ = wait(lambda: A.one()[2] == {B.dev, B2.dev} and A2.one()[2] == {B.dev, B2.dev}, 150, 0.5)
    check('FC8 revoked', r8 == 'ok' and t8r is not None, 'B3 removed on B "%s"; A and A2 list B with B and B2 alone %s s later (150): A %s, A2 %s' % (r8, t8r, A.one('ndev'), A2.one('ndev')))
    # ---- FC9
    old = next((bytes.fromhex(l[2:]) for l in flines(A2) if l.startswith('1 ')), b''); made0 = A.one('made')
    r9 = ctl(A.ctl, 'dir friend end ' + kb).strip(); k9, f9, d9 = A.one(); look(A, B, A2, B2)
    t9a, _ = wait(lambda: A2.one('state') == 'ended', 90, 0.5); t9b, _ = wait(lambda: B.one('state') == 'ended' and B2.one('state') == 'ended', 180, 0.5)
    nodev = [n.tag for n in (A, A2, B, B2) if n.one()[2]]
    look(A, A2); ts, rs = wait(lambda: sent(frame(A2, 0x6A, b'\x01' + old)) >= 1, 60, 2.0); time.sleep(2.0); st9 = A.one('state'), A2.one('state'), A.one('made')
    f9b = fpair(A, B); time.sleep(0.5); m9 = A.one('made'), B.one('made'); s9 = A.one('state'), B.one('state')
    t9c, _ = wait(lambda: A2.one('state') == 'mutual' and B2.one('state') == 'mutual' and A2.one()[2] == {B.dev, B2.dev} and B2.one()[2] == {A.dev, A2.dev}, 150, 0.5)
    check('FC9', r9 == 'ok' and f9.get('state') == 'ended' and not d9 and int(f9.get('ended') or 0) > int(made0 or 0) and t9a is not None and t9b is not None and not nodev and len(old) == 205 and ts is not None and st9 == ('ended', 'ended', made0)
          and f9b['ok'] and s9 == ('mutual', 'mutual') and m9[0] == m9[1] and int(m9[0] or 0) > int(f9.get('ended') or 0) and t9c is not None and len(A.evs('friend', what='ended')) >= 1 and len(B.evs('friend', what='ended')) >= 1,
          'end on A "%s": at once %s with %d FDEV, its time above the made %s; A2 ended after %s s (90); B and B2 after %s s (180); FDEV lines left on %s; the old FRIEND (%d bytes) sent again over A2\'s own session (%s s): A and A2 stay %s; a new code: %s (B %s, A %s), both %s with a made above the ending %s; A2 and B2 mutual with the devices %s s later (150); ended events A %d B %d' % (
              r9, f9.get('state'), len(d9), int(f9.get('ended') or 0) > int(made0 or 0), t9a, t9b, nodev or 'none', len(old), ts, st9[:2], f9b['ok'], f9b['n'], f9b['h'], s9, m9[0] == m9[1] and int(m9[0] or 0) > int(f9.get('ended') or 0), t9c,
              len(A.evs('friend', what='ended')), len(B.evs('friend', what='ended'))))
    # ---- FC13
    wait(lambda: lst(A2) == lst(A), 60, 0.5); A2.stop(); f = os.path.join(A2.d, 'owner', 'friends'); ls = flines(A2); i1 = next((i for i, l in enumerate(ls) if l.startswith('1 ')), 0)
    bad = list(ls); bad[i1] = bad[i1][:200] + ('0' if bad[i1][200] != '0' else '1') + bad[i1][201:]; open(f, 'w').write(''.join(l + '\n' for l in bad))
    A2.start(); look(A, A2); n0 = A2.fl()[2]
    t13, _ = wait(lambda: lst(A2) == lst(A) and len(lst(A)) == 1, 90, 0.5); time.sleep(1.0)
    said = open(A2.outs[-1], encoding='utf-8', errors='replace').read().count('do not check: dropped'); ls2 = flines(A2)
    check('FC13', said == 1 and n0 == 'ok 0' and t13 is not None and sorted(ls2) == sorted(ls), 'the FRIEND\'s line of %d damaged: said %d time(s); A2 listed "%s" at its start; as A\'s after %s s (90); the file\'s lines %d, the same as before %s' % (len(ls), said, n0, t13, len(ls2), sorted(ls2) == sorted(ls)))
    # ---- FC12 (FRC-I6)
    ns = [A, A2, B, B2, B3]; side = {A: 'a', A2: 'a', B: 'b', B2: 'b', B3: 'b'}; okey = {'a': ka, 'b': kb}; hits = []
    names = ['gazelle friend', NAME_F]
    for n in ns:
        text = n.log() + (ctl(n.ctl, 'status') + ctl(n.ctl, 'dir owner status') + ctl(n.ctl, 'pake status') + ctl(n.ctl, 'pake status friend') + ctl(n.ctl, 'dir friend status') if n.on() else '')
        for l in text.splitlines():
            if l.startswith('EV1 {"ev":"pake","kind":"friend"'): l = re.sub(r',"friend":"[0-9a-f]{64}"', '', l)   # (the done event's field, which 3b.10 gives to the engine)
            for s2 in ('a', 'b'):
                if okey[s2] and okey[s2] in l: hits.append((n.tag, 'the owner key of side ' + s2, l[:50]))
            for m in ns:
                if side[m] != side[n] and m.dev in l: hits.append((n.tag, 'the device key of ' + m.tag, l[:50]))
            for nm in names:
                if nm in l: hits.append((n.tag, 'a name', l[:50]))
    check('FC12', not hits and bool(ka) and bool(kb), 'FRC-I6: lines of A, A2, B, B2 and B3 (outputs, events and status) holding an owner key, a device key of the other owner\'s computers or a friend\'s name: %d %s' % (len(hits), hits[:4]))
    for n in ns:
        if n.on(): print('INFO %s %s' % (n.tag, n.fst()), flush=True)   # (round 956b: the counts, for the record; no check)

def cut_chain():   # FC4
    for c in (1, 2, 3):
        X = Node('X%d' % c, 5 + 2 * (c - 1), owner=owner_key(10 + 2 * c), env={'MTL_TEST_FR_CUT': str(c)}); Y = Node('Y%d' % c, 6 + 2 * (c - 1), owner=owner_key(11 + 2 * c), env={'MTL_TEST_FR_CUT': str(c)}); ENG.extend([X, Y])
        f = fpair(X, Y, 40); time.sleep(0.5); sx, sy = X.one(), Y.one(); stx, sty = sx[1].get('state'), sy[1].get('state'); ends = {X.tag: f['h'], Y.tag: f['n']}
        if c == 1:
            unc = [n for n, s in ((X, sx), (Y, sy)) if s[1].get('state') == 'unconfirmed']; none = [n for n in (X, Y) if n.fl()[2] == 'ok 0']
            check('FC4 cut 1', f['h'] == ('failed', 'no answer') and f['n'] == ('failed', 'no answer') and len(unc) == 1 and len(none) == 1 and not sx[2] and not sy[2],
                  'U sends no FR_DONE: the ends %s after %s s; one side lists the other unconfirmed (%d), the other lists nothing (%d); FDEV lines %d' % (ends, f.get('s'), len(unc), len(none), len(sx[2]) + len(sy[2])))
        elif c == 2:
            L, U = (X, Y) if ends[X.tag][0] == 'done' else (Y, X); el, eu = ends[L.tag], ends[U.tag]; u0 = U.one(); look(X, Y)   # (round 956c: L by its end)
            t, _ = wait(lambda: U.one('state') == 'mutual' and U.one()[2] == {L.dev}, 180, 0.5)
            evu = len(U.evs('friend', what='confirmed')) + len(U.evs('friend', what='made')); ust = u0[1].get('state')
            early = ust == 'mutual' and len(U.evs('friend', what='made')) == 1 and len(U.evs('friend', what='confirmed')) == 1   # (round 956c: confirmed before the list was read: its own events show the order)
            check('FC4 cut 2', el[0] == 'done' and eu == ('failed', 'no answer') and L.one('state') == 'mutual' and ((ust == 'unconfirmed' and not u0[2]) or early) and t is not None and evu >= 1 and U.one('made') == L.one('made'),
                  'L sends no FR_DONE: L %s, U %s after %s s; the lists L %s, U %s with %d FDEV (mutual here: confirmed before the reading); U mutual with L\'s device %s s later (180), its friend events made or confirmed %d; U: %s' % (el, eu, f.get('s'), L.one('state'), u0[1].get('state'), len(u0[2]), t, evu, U.fst()[:150]))
        else:
            look(X, Y); t, _ = wait(lambda: X.one('state') == 'mutual' and Y.one('state') == 'mutual' and X.one()[2] == {Y.dev} and Y.one()[2] == {X.dev}, 180, 0.5)
            check('FC4 cut 3', t is not None and 'done' in (f['h'][0], f['n'][0]), 'L ends its session at its FR_DONE: the ends %s after %s s (the lists then %s and %s); both mutual with each other\'s device %s s later (180)' % (ends, f.get('s'), stx, sty, t))
        X.stop(); Y.stop(); X.engine = Y.engine = False

def own_chain():   # FC2
    P = Node('P', 11, owner=owner_key(20)); Q = Node('Q', 12, owner=owner_key(20)); J = Node('J', 13); ENG.extend([P, Q])
    rj = ctl(J.ctl, 'pake enter 123456789 - - xj friend sign').strip(); rs = ctl(J.ctl, 'pake show xj friend sign').strip()
    co, kno, ro = oshow(P); c1, k1, r1 = fshow(P); rc = ctl(P.ctl, 'pake cancel friend').strip(); time.sleep(0.3); fp, sp = P.fpst(), P.pst()   # (round 956b: FC3 cancel)
    evc = P.evs('pake', kind='friend', state='failed'); rc2 = ctl(P.ctl, 'pake cancel friend').strip(); rc3 = ctl(P.ctl, 'pake cancel').strip(); sp2 = P.pst()
    check('FC3 cancel', co is not None and c1 is not None and rc == 'ok' and (fp.get('state'), fp.get('why')) == ('failed', 'cancelled') and len(evc) == 1 and evc[0].get('why') == 'cancelled' and sp.get('state') == 'showing' and sp.get('tries_left') == '5'
          and rc2 == 'err no pairing runs' and rc3 == 'ok' and (sp2.get('state'), sp2.get('why')) == ('failed', 'cancelled'),
          'a pairing code (%s) and a friend\'s code (%s) shown; `pake cancel friend` "%s": the friend\'s slot %s "%s", its failed events %d; the pairing code then %s with %s tries; a second "%s"; `pake cancel` "%s": the pairing code %s' % (
              ro, r1, rc, fp.get('state'), fp.get('why'), len(evc), sp.get('state'), sp.get('tries_left'), rc2, rc3, sp2.get('state')))
    f = fpair(P, Q, 40); MEND['FC2'] = (f.get('s'), f['h'], f['n'], P.fpst(), Q.fpst(), f.get('step') or [None]); time.sleep(0.5)
    check('FC2', rj.startswith('err friend sign needs --owner-key') and rs.startswith('err friend sign needs --owner-key') and f['h'] == ('failed', 'your own code') and f['n'] == ('failed', 'your own code') and P.fl()[2] == 'ok 0' and Q.fl()[2] == 'ok 0' and not flines(P) and not flines(Q),
          'a computer with no owner key: enter "%s", show "%s"; two homes of one owner key: %s and %s after %s s; their lists "%s" and "%s"; their files\' lines %d and %d' % (rj[:36], rs[:36], f['h'], f['n'], f.get('s'), P.fl()[2], Q.fl()[2], len(flines(P)), len(flines(Q))))
    for n in (P, Q, J): n.stop()

def early_chain():   # FC14-FC16 (round 957f; mt-node v9.8p's MTL_TEST_FR_EARLY)
    E1 = Node('E1', 19, owner=owner_key(30)); E2 = Node('E2', 20, owner=owner_key(31), env={'MTL_TEST_FR_EARLY': '1'}); ENG.extend([E1, E2])
    f = fpair(E1, E2, 40); time.sleep(0.5); a, b2 = E1.fpst(), E2.fpst(); s1, s2 = E1.one('state'), E2.one('state')
    check('FC14', f['ok'] and int(b2.get('f_early') or 0) >= 1 and a.get('f_bad') == '0' and b2.get('f_bad') == '0' and all(x is not None and x <= 3.0 for x in f['step']) and s1 == 'mutual' and s2 == 'mutual',
          'the entering home held back 1.5 s: the ends %s and %s, %s s after the entering; the step of each side in seconds (the showing one, the entering one; 3.0) %s; f_early on the held side %s, on the other %s; f_bad %s and %s; their lists %s and %s' % (
              f['h'], f['n'], f.get('s'), f['step'], b2.get('f_early'), a.get('f_early'), a.get('f_bad'), b2.get('f_bad'), s1, s2))
    E1.stop(); E2.stop(); E1.engine = E2.engine = False
    G1 = Node('G1', 21, owner=owner_key(32), env={'MTL_TEST_FR_EARLY': '1'}); G2 = Node('G2', 22, owner=owner_key(32)); ENG.extend([G1, G2])
    f = fpair(G1, G2, 40); time.sleep(0.5); a, b2 = G1.fpst(), G2.fpst()
    check('FC15', f['h'] == ('failed', 'your own code') and f['n'] == ('failed', 'your own code') and int(a.get('f_early') or 0) >= 1 and a.get('f_bad') == '0' and b2.get('f_bad') == '0' and G1.fl()[2] == 'ok 0' and G2.fl()[2] == 'ok 0' and not flines(G1) and not flines(G2),
          'two homes of one owner key, the showing one held back 1.5 s: %s and %s, %s s after the entering (the steps %s); f_early on the held side %s; f_bad %s and %s; their lists "%s" and "%s"' % (
              f['h'], f['n'], f.get('s'), f['step'], a.get('f_early'), a.get('f_bad'), b2.get('f_bad'), G1.fl()[2], G2.fl()[2]))
    G1.stop(); G2.stop(); G1.engine = G2.engine = False
    K1 = Node('K1', 23, owner=owner_key(33), env={'MTL_TEST_FR_EARLY': '2'}); K2 = Node('K2', 24, owner=owner_key(33)); ENG.extend([K1, K2])
    f = fpair(K1, K2, 40); time.sleep(0.5); a, b2 = K1.fpst(), K2.fpst()
    check('FC16', f['h'] == ('failed', 'your own code') and a.get('f_said') == '-' and f['n'] == ('failed', 'your own code') and int(a.get('f_bad') or 0) >= 1 and a.get('f_early') == '0' and K1.fl()[2] == 'ok 0' and K2.fl()[2] == 'ok 0',   # 1001's fifth addendum: "your own code" is not one of FRC-I11's told words (fs_no_code 0), so the held home judges the other's re-sent offer itself (FRC-I13), f_said '-' (P997m's 'other' was wrong); `pake status friend` prints f_said in the failed state (FC11, FC23 read it so)
          'the control, the early offer dropped as v9.8n did: the held home %s, the other %s, %s s after the entering; the held home\'s f_bad %s, f_early %s, f_said %s; their lists "%s" and "%s"' % (
              f['h'], f['n'], f.get('s'), a.get('f_bad'), a.get('f_early'), a.get('f_said'), K1.fl()[2], K2.fl()[2]))
    K1.stop(); K2.stop(); K1.engine = K2.engine = False

def replay_chain():   # FC5
    C = Node('C', 14, owner=owner_key(21), env={'MTL_TEST_FR_BADHASH': '1'}); D = Node('D', 15, owner=owner_key(22)); ENG.extend([C, D])
    b0 = num(D.fst(), 'bad'); f = fpair(C, D, 40); time.sleep(0.5); b1 = num(D.fst(), 'bad')
    check('FC5', f['n'] == ('failed', 'bad offer') and f['h'] == ('failed', 'no answer') and b1 > b0 and C.fl()[2] == 'ok 0' and D.fl()[2] == 'ok 0' and not flines(C) and not flines(D),
          'C\'s offer made for another session\'s hash: D %s, its bad count %d -> %d; C %s, after %s s; the lists "%s" and "%s"' % (f['n'], b0, b1, f['h'], f.get('s'), C.fl()[2], D.fl()[2]))
    C.stop(); D.stop()

def max_chain():   # FC11
    E = Node('E', 16, owner=owner_key(23)); F = Node('F', 17, owner=owner_key(24)); K = Node('K', 18, owner=owner_key(25)); ENG.extend([E, F, K])
    rf = ctl(E.ctl, 'dir friend test-fill 256', 20.0).strip(); o0 = num(E.fst(), 'over'); f = fpair(E, F, 40); time.sleep(0.5); le = E.fl()[2]; o1 = num(E.fst(), 'over'); sd = (E.fpst().get('f_said'), F.fpst().get('f_said'))
    ok_a = rf == 'ok 256' and f['h'] == ('failed', 'too many friends') and f['n'] == ('failed', 'too many friends') and sd == ('-', 'other') and le == 'ok 256' and F.fl()[2] == 'ok 0' and o1 > o0   # (round 962, FRC-I11: the other side says the same word, told; v9.8n-v9.8t: "no answer")
    da = 'a home of 256 friends ("%s"): the 257th step: it %s, the other %s after %s s (f_said %s and %s); its list "%s", the other\'s "%s"; its over count %d -> %d' % (rf, f['h'], f['n'], f.get('s'), sd[0], sd[1], le, F.fl()[2], o0, o1)
    E.stop(); E.engine = False
    g = fpair(K, F, 60); time.sleep(0.5); d0 = F.one()[2]; ov0 = num(F.fst(), 'over'); look(K, F)
    wait(lambda: int(F.one('up') or 0) >= 1 and int(K.one('up') or 0) >= 1, 120, 0.5)   # (the two have met once: the contacts are held)
    r33 = ctl(K.ctl, 'dir friend test-frdev 33').strip(); look(K, F)
    t, _ = wait(lambda: num(F.fst(), 'over') > ov0, 150, 0.5); d1 = F.one()[2]
    check('FC11', ok_a and g['ok'] and r33 == 'ok 33' and t is not None and d0 == {K.dev} and d1 == {K.dev} and F.one('ndev') == '1',
          da + '; then K and F friends %s; K\'s FRDEV of 33 devices ("%s"): F\'s over count up after %s s (150), F\'s list of K unchanged %s (ndev %s)' % (g['ok'], r33, t, d0 == {K.dev} and d1 == {K.dev}, F.one('ndev')))
    F.stop(); K.stop()

# ======== round 959 (mt-node v9.8r): the cases rounds 956-957 left as code alone. One case after another in the side thread
POOL = list(range(25, 35))   # their nodes' places, a place used again once its node was stopped
def take(): return POOL.pop(0)
def give(*ns):
    for n in ns: n.stop(); n.engine = False; POOL.append(n.i)
def okey(n):   # owner n's public key as hex, read from its OWNREC ("DNOK1" | the owner key | ...); never printed
    k = owner_key(n)
    try: l = open(k + '.ownrec').read().split()[0]
    except (OSError, IndexError): return ''
    return l[10:74] if len(l) >= 74 else ''
TC_KEYS = ('meets_max', 'meet_held', 'flist_out', 'flist_in', 'flist_parts', 'dial_max', 'meet_over')   # (round 962: meet_over, FRC-I10)
def tcount(n):   # `dir friend test-counts` (v9.8r, under MTL_TEST alone): a field the node does not say is -1
    l = n.line('TESTC ', 'dir friend test-counts'); return dict((k, num(l, k)) for k in TC_KEYS)
def succ_for(n_old, n_new, name):   # a SUCCEED of owner n_old's key by his recovery key, naming owner n_new's (mt-card's `owner succeed`): the file, or ''
    ko, kn2 = okey(n_old), okey(n_new); out = Fp(name)
    if not ko or not kn2: return ''
    r = card('owner', 'succeed', Fp('owner%d-recovery.key' % n_old), ko, kn2, out); return out if r.returncode == 0 and os.path.exists(out) else ''
def hold_succ(n, f, n_old=0):   # written as a stopped home's D\owner\succeeds (the file the node reads at its start); round 962 (3b.2): with owner n_old's OWNREC in D\owner\succrecs, which the start's check needs (0: the SUCCEED alone)
    os.makedirs(os.path.join(n.d, 'owner'), exist_ok=True); open(os.path.join(n.d, 'owner', 'succeeds'), 'w').write(open(f).read())
    if n_old: open(os.path.join(n.d, 'owner', 'succrecs'), 'w').write(open(owner_key(n_old) + '.ownrec').read().split()[0] + '\n')
def nsucc(n): return num(n.line('OWNER ', 'dir owner status'), 'succeeds')
def kept(*ns): return [n.tag for n in ns if n.fl()[2] != 'ok 0' or flines(n)]   # the homes that keep anything of a friend

def clock_chain():   # FC17
    for j, (off, nm) in enumerate(((700, 'ahead'), (-700, 'behind'), (500, 'control'))):
        X = Node('T%da' % j, take(), owner=owner_key(40 + 2 * j)); Y = Node('T%db' % j, take(), owner=owner_key(41 + 2 * j), env={'MTD_TEST_CLOCK_OFFSET_S': str(off)}); ENG.extend([X, Y])
        try:
            kx, ky = okey(40 + 2 * j), okey(41 + 2 * j); low = (X if kx < ky else Y) if kx and ky and kx != ky else None   # (L by the owner keys' order)
            f = fpair(X, Y, 40); time.sleep(0.5); ends = {X: f['h'], Y: f['n']}; fb = [n.fpst().get('f_bad') for n in (X, Y)]
            if nm != 'control':
                sd = dict((n, n.fpst().get('f_said')) for n in (X, Y)); apart = [n for n in (X, Y) if ends[n] == ('failed', 'clocks apart')]; mine = [n for n in apart if sd[n] == '-']   # (round 962, FRC-I11: both say the word; U found it, L was told)
                U = mine[0] if len(mine) == 1 else None; L = None if U is None else (Y if U is X else X); k = kept(X, Y)
                check('FC17 ' + nm, U is not None and ends[L] == ('failed', 'clocks apart') and sd[L] == 'other' and low is not None and L is low and not k and fb == ['0', '0'],
                      'the entering home\'s directory clock moved %+d s: the showing home %s, the entering one %s after %s s; "clocks apart" on %d side(s), on the holder of the higher owner key (U) %s; the moved clock was %s\'s; homes that keep anything: %s; f_bad %s' % (
                          off, f['h'], f['n'], f.get('s'), len(apart), low is not None and L is low, '-' if low is None else ('L' if low is Y else 'U'), k or 'none', fb))
            else:
                sx, sy = X.one(), Y.one()
                check('FC17 control', f['ok'] and sx[1].get('state') == 'mutual' and sy[1].get('state') == 'mutual' and sx[1].get('made') == sy[1].get('made') and bool(sx[1].get('made')) and fb == ['0', '0'],
                      'the entering home\'s directory clock moved %+d s (inside the 600): the step %s (the showing home %s, the entering one %s) after %s s; the lists %s and %s, one made %s; the moved clock was %s\'s; f_bad %s' % (
                          off, f['ok'], f['h'], f['n'], f.get('s'), sx[1].get('state'), sy[1].get('state'), sx[1].get('made') == sy[1].get('made'), '-' if low is None else ('L' if low is Y else 'U'), fb))
        finally: give(X, Y)

def old_chain():   # FC18
    R = Node('R', take(), owner=owner_key(50)); S = Node('S', take(), owner=owner_key(51)); ENG.extend([R, S])
    try:
        sf = succ_for(51, 52, 'old-succeed.hex'); n0 = nsucc(R)
        rc = ctl(R.ctl, 'dir owner succeed old-succeed.hex').strip() if sf else 'not made'; n0b = nsucc(R)   # (the control line takes a SUCCEED of the home's own owner alone)
        R.stop()
        if sf: hold_succ(R, sf, 51)
        R.start(); n1 = nsucc(R)
        f1 = fpair(R, S, 40); time.sleep(0.5); b1 = [n.fpst().get('f_bad') for n in (R, S)]; k1 = kept(R, S); s1 = [n.fpst().get('f_said') for n in (R, S)]
        f2 = fpair(S, R, 40); time.sleep(0.5); b2 = [n.fpst().get('f_bad') for n in (R, S)]; k2 = kept(R, S); s2 = [n.fpst().get('f_said') for n in (R, S)]
        check('FC18', bool(sf) and rc.startswith('bad: not a SUCCEED of this device\'s owner') and (n0, n0b, n1) == (0, 0, 1) and f1['h'] == ('failed', 'old owner') and f1['n'] == ('failed', 'old owner') and f2['n'] == ('failed', 'old owner') and f2['h'] == ('failed', 'old owner')
              and s1 == ['-', 'other'] and s2 == ['-', 'other']   # (round 962, FRC-I11: the other side is told and says the same word)
              and not k1 and not k2 and b1 == ['0', '0'] and b2 == ['0', '0'],
              'a SUCCEED of the other owner\'s key made %s; given by `dir owner succeed`: "%s" (held %d -> %d); in the stopped home\'s file: held %d; the home shows the code: it %s, the other %s after %s s; the other shows it: the home %s, the other %s after %s s; homes that keep anything %s and %s; f_bad %s and %s' % (
                  bool(sf), rc[:44], n0, n0b, n1, f1['h'], f1['n'], f1.get('s'), f2['n'], f2['h'], f2.get('s'), k1 or 'none', k2 or 'none', b1, b2))
    finally: give(R, S)

def flist_chain():   # FC19
    H = Node('H', take(), owner=owner_key(55)); H2 = Node('H2', take()); ENG.extend([H, H2])
    try:
        p = pair(H, H2, 'ibex', 'Linux'); r1 = ctl(H.ctl, 'dir friend test-fill 30', 20.0).strip(); look(H, H2)
        t1, _ = wait(lambda: H2.fl()[2] == 'ok 30', 180, 0.5); a0, b0 = tcount(H), tcount(H2)
        r2 = ctl(H.ctl, 'dir friend test-fill 5', 20.0).strip(); look(H, H2)   # (both hold over 24 entries now and their sums differ: a list in two parts)
        t2, _ = wait(lambda: H2.fl()[2] == 'ok 35' and lst(H2) == lst(H), 180, 0.5); a1, b1 = tcount(H), tcount(H2); same = lst(H2) == lst(H); n2 = H2.fl()[2]
        mut = sum(1 for v in H2.fl()[0].values() if v.get('state') == 'mutual')
        check('FC19', p['ok'] and r1 == 'ok 30' and t1 is not None and r2 == 'ok 5' and t2 is not None and same and n2 == 'ok 35' and mut == 35 and a1['flist_parts'] >= 2 and b1['flist_parts'] >= 2
              and a1['flist_out'] + b1['flist_out'] >= 2 and a1['flist_in'] + b1['flist_in'] >= 2,
              'the second computer paired %s; 30 friends on the home ("%s"): the second computer lists them %s s later (180; lists sent, taken and the largest parts then: the home %s/%s/%s, the second %s/%s/%s); 5 more ("%s"): it lists "%s", %d mutual, as the home does %s, %s s later (180); the home sent %s and took %s frames of lists, the largest parts %s; the second computer %s, %s, %s; bad counts %s and %s' % (
                  p['ok'], r1, t1, a0['flist_out'], a0['flist_in'], a0['flist_parts'], b0['flist_out'], b0['flist_in'], b0['flist_parts'], r2, n2, mut, same, t2,
                  a1['flist_out'], a1['flist_in'], a1['flist_parts'], b1['flist_out'], b1['flist_in'], b1['flist_parts'], num(H.fst(), 'bad'), num(H2.fst(), 'bad')))
    finally: give(H, H2)

def meet_chain():   # FC20
    W = [Node('W%d' % j, take(), owner=owner_key(60 + j), go=False) for j in range(3)]; W.sort(key=lambda n: n.dev); M, F1, F2 = W   # (M: the lowest device key, the side that dials at once)
    try:
        M.env = {'MTL_TEST_FRC_MEET_MAX': '1'}
        for n in W: n.engine = False; n.start()
        ENG.extend(W)
        a = fpair(M, F1, 60); b = fpair(M, F2, 60); time.sleep(0.5); nm = sum(1 for v in M.fl()[0].values() if v.get('state') == 'mutual'); c0 = tcount(M)
        for n in W: n.engine = True   # (the three friends files written at once: both meetings due together)
        def both():
            look(*W); F = M.fl()[0]
            return len(F) == 2 and all(int(v.get('seen') or -1) >= 0 for v in F.values()) and num(F1.fst(), 'met') >= 1 and num(F2.fst(), 'met') >= 1 and tcount(M)['meet_held'] >= 1
        t, _ = wait(both, 300, 2.0); c1 = tcount(M); seen = [v.get('seen') for v in M.fl()[0].values()]
        at_once = c1['dial_max'] if c1['dial_max'] >= 0 else c1['meets_max']   # (the bound is on what this home dials; a node that does not say dial_max is judged by every meeting it had at one time)
        check('FC20', a['ok'] and b['ok'] and nm == 2 and c0['meets_max'] >= 0 and t is not None and at_once == 1 and c1['meet_held'] >= 1,
              'a home of two friends, its bound of meetings at a time 1: the steps %s and %s, %d mutual; its counts before any meeting %s; both met and a due meeting held back %s s after the friends files were written (300): held %s times, the most meetings of its own dialling at one time %s (dial_max %s), the most of any kind %s; it last saw the two %s s ago; their met counts %s and %s, its own %s' % (
                  a['ok'], b['ok'], nm, c0, t, c1['meet_held'], at_once, c1['dial_max'], c1['meets_max'], seen, num(F1.fst(), 'met'), num(F2.fst(), 'met'), num(M.fst(), 'met')))
    finally: give(*W)

def unconf_chain():   # FC21
    N_S = 40; env = {'MTL_TEST_FR_CUT': '1', 'MTL_TEST_FR_UNCONF_S': str(N_S)}; five = lambda n: sum(1 for l in flines(n) if l.startswith('5 '))
    X = Node('V1', take(), owner=owner_key(76), env=env); Y = Node('V2', take(), owner=owner_key(77), env=env); ENG.extend([X, Y])
    try:
        t0 = time.time(); f = fpair(X, Y, 40); time.sleep(0.5)
        U = next((n for n in (X, Y) if n.one('state') == 'unconfirmed'), None)
        if U is None: check('FC21 unconfirmed', False, 'U sends no FR_DONE: the ends %s and %s after %s s, and neither home lists the other unconfirmed ("%s", "%s")' % (f['h'], f['n'], f.get('s'), X.fl()[2], Y.fl()[2]))
        else:
            L = Y if U is X else X; l5 = five(U); U.stop(); U.start(); time.sleep(0.5); st_r = U.one('state'); e_r = round(time.time() - t0, 1)   # (the time it was kept is in the file: a stop and a start do not begin the wait again)
            tg, _ = wait(lambda: U.fl()[2] == 'ok 0', N_S + 45, 0.5); el = round(time.time() - t0, 1)
            check('FC21 unconfirmed', f['h'] == ('failed', 'no answer') and f['n'] == ('failed', 'no answer') and l5 == 1 and st_r == 'unconfirmed' and tg is not None and el >= N_S - 1 and five(U) == 0 and L.fl()[2] == 'ok 0',
                  'a FRIEND not confirmed lives %d s here: the ends %s and %s; U\'s file held %d line(s) of kind 5; U stopped and started: it lists the other %s (%s s after the step began); it lists nothing %s s after the step began (not before %d), its lines of kind 5 then %d; L lists "%s"' % (
                      N_S, f['h'], f['n'], l5, st_r, e_r, el if tg is not None else None, N_S - 1, five(U), L.fl()[2]))
    finally: give(X, Y)
    Z = Node('V3', take(), owner=owner_key(78), env={'MTL_PAKE_LIFE_S': '6'}); ENG.append(Z)
    try:
        code, kn, r = fshow(Z); t0 = time.time(); busy = ctl(Z.ctl, 'pake show x2 friend sign').strip()
        t, _ = wait(lambda: Z.fpst().get('state') == 'failed', 30, 0.2); s1 = Z.fpst(); ev = Z.evs('pake', kind='friend', state='failed'); el = round(time.time() - t0, 1)
        code2, kn2, r2 = fshow(Z); s2 = Z.fpst()
        check('FC21 code life', code is not None and r == 'ok life 6' and busy == 'busy friend' and t is not None and el >= 5.0 and s1.get('why') == 'expired' and len(ev) == 1 and ev[0].get('why') == 'expired'
              and code2 is not None and code2 != code and s2.get('state') == 'showing' and s2.get('tries_left') == '5',
              'a friend\'s code of 6 s shown (%s); a second meanwhile "%s"; the slot %s "%s" %s s after the showing (not before 5), its failed events %d; a new code then (%s), another one %s: the slot %s with %s tries' % (
                  r, busy, s1.get('state'), s1.get('why'), el if t is not None else None, len(ev), r2, code2 is not None and code2 != code, s2.get('state'), s2.get('tries_left')))
    finally: give(Z)

def oldm_chain():   # FC22
    if not os.path.exists(OLD_M): print('SKIP FC22  no v9.8m node at %s (--old-m): the case of a v9.8m partner not run' % os.path.basename(OLD_M), flush=True); return
    H = Node('N1', take(), owner=owner_key(80)); O = Node('N2', take(), owner=owner_key(81), env={'MTL_PAKE_LIFE_S': '15'}, go=False); G = None
    try:
        O.bin = OLD_M; O.start(); up = O.on() and O.line('PAKE ', 'pake status').startswith('PAKE'); ENG.append(H)   # (the v9.8m node is not the engine's: it has no `dir friend list`)
        p0 = [open(n.peers).read() for n in (H, O)]; code, kn, r = fshow(H)
        e1 = ctl(O.ctl, 'pake enter %s - - %s friend sign' % (code, kn)).strip() if code else '-'   # (v9.8m has no `sign` word: what it answers is recorded)
        e2 = ctl(O.ctl, 'pake enter %s - - %s friend' % (code, kn)).strip() if code and e1 != 'ok' else '-'   # (the line v9.8m knows)
        seen = set(); t_end = time.time() + 45
        while time.time() < t_end:
            st = H.fpst().get('state')
            if st: seen.add(st)
            if O.pst().get('state') in ('done', 'failed'): break
            time.sleep(0.2)
        po, ph = O.pst(), H.fpst(); p1 = [open(n.peers).read() for n in (H, O)]; lh = H.fl()[2]; bad0 = H.pst().get('bad'); fh = len(flines(H))   # P997m: H's friends file read before N3 befriends it
        G = Node('N3', take(), owner=owner_key(82)); ENG.append(G)
        g = fenter(H, G, code, kn) if code else dict(ok=False, n=('-', r), h=('-', r)); time.sleep(0.5)
        check('FC22', up and code is not None and 'ok' in (e1, e2) and (po.get('state'), po.get('why')) == ('failed', 'not found') and seen == {'showing'} and ph.get('state') == 'showing' and ph.get('tries_left') == '5' and ph.get('wrong') == '0' and ph.get('runs') == '0'
              and lh == 'ok 0' and fh == 0 and p1 == p0 and g['ok'] and H.one('state') == 'mutual' and G.one('state') == 'mutual',   # P997m: fh (read before N3's step), not flines(H) after it
              'a v9.8m node started %s; a new home shows a friend\'s code (%s); v9.8m\'s answer to the line with `sign`: "%s", to the one without: "%s"; it ends %s "%s"; the new home\'s slot all the while %s, then %s with %s tries, wrong %s, runs %s (its pairing slot counted bad=%s); its list "%s", its file\'s lines %d; the peers files of the two as before %s; another new home enters the same code: %s (%s, %s), the lists %s and %s' % (
                  up, r, e1[:40], e2[:40], po.get('state'), po.get('why'), sorted(str(x) for x in seen), ph.get('state'), ph.get('tries_left'), ph.get('wrong'), ph.get('runs'), bad0, lh, fh, p1 == p0, g['ok'], g['n'], g['h'], H.one('state'), G.one('state')))   # P997m: fh
    finally: give(*([H, O] + ([G] if G else [])))

def early2_chain():   # FC23
    E = Node('E3', take(), owner=owner_key(70), env={'MTL_TEST_FR_EARLY': '1'}); F = Node('F3', take(), owner=owner_key(71)); ENG.extend([E, F])
    try:
        rf = ctl(E.ctl, 'dir friend test-fill 256', 20.0).strip(); o0 = num(E.fst(), 'over'); f = fpair(E, F, 40); time.sleep(0.5); a, b2 = E.fpst(), F.fpst(); o1 = num(E.fst(), 'over'); le = E.fl()[2]
        check('FC23 too many', rf == 'ok 256' and f['h'] == ('failed', 'too many friends') and f['n'] == ('failed', 'too many friends') and b2.get('f_said') == 'other' and a.get('f_said') == '-' and int(a.get('f_early') or 0) >= 1 and a.get('f_bad') == '0' and b2.get('f_bad') == '0' and le == 'ok 256' and not kept(F) and o1 > o0,
              'a home of 256 friends ("%s") held back 1.5 s, the other\'s offer early: it %s, the other %s after %s s; its f_early %s, f_bad %s and %s; its list "%s", its over count %d -> %d; the other keeps %s' % (
                  rf, f['h'], f['n'], f.get('s'), a.get('f_early'), a.get('f_bad'), b2.get('f_bad'), le, o0, o1, kept(F) or 'nothing'))
    finally: give(E, F)
    R = Node('R3', take(), owner=owner_key(72), env={'MTL_TEST_FR_EARLY': '1'}, go=False); S = Node('S3', take(), owner=owner_key(73)); ENG.extend([R, S])
    try:
        sf = succ_for(73, 74, 'old-succeed2.hex')
        if sf: hold_succ(R, sf, 73)
        R.start(); n1 = nsucc(R); f = fpair(R, S, 40); time.sleep(0.5); a, b2 = R.fpst(), S.fpst(); k = kept(R, S)
        check('FC23 old owner', bool(sf) and n1 == 1 and f['h'] == ('failed', 'old owner') and f['n'] == ('failed', 'old owner') and b2.get('f_said') == 'other' and a.get('f_said') == '-' and int(a.get('f_early') or 0) >= 1 and a.get('f_bad') == '0' and b2.get('f_bad') == '0' and not k,
              'a home holding a SUCCEED of the other owner\'s key (made %s, held %d) held back 1.5 s, the other\'s offer early: it %s, the other %s after %s s; its f_early %s, f_bad %s and %s; homes that keep anything: %s' % (
                  bool(sf), n1, f['h'], f['n'], f.get('s'), a.get('f_early'), a.get('f_bad'), b2.get('f_bad'), k or 'none'))
    finally: give(R, S)

# ======== round 962 (mt-node v9.8u): written, not run
def unchk_chain():   # FC24 (3b.2): a held SUCCEED line that checks against no OWNREC kept beside it is dropped at the start, said once, never trusted
    R = Node('R4', take(), owner=owner_key(84), go=False); S = Node('S4', take(), owner=owner_key(85)); ENG.extend([R, S])
    try:
        sf = succ_for(85, 86, 'old-succeed3.hex')
        if sf: hold_succ(R, sf)   # (the SUCCEED alone, as v9.8t's own file or anybody's writing: no OWNREC beside it)
        R.start(); n1 = nsucc(R); said = R.log().count('do not check against an OWNREC kept here')
        try: left = open(os.path.join(R.d, 'owner', 'succeeds')).read().strip()
        except OSError: left = '(no file)'
        f = fpair(R, S, 40); time.sleep(0.5)
        check('FC24', bool(sf) and n1 == 0 and said == 1 and left in ('', '(no file)') and f['ok'] and R.one('state') == 'mutual' and S.one('state') == 'mutual',
              'a home whose succeeds file holds a SUCCEED of the other owner\'s key (made %s) and no OWNREC beside it: held after its start %d, said %d time(s), the file\'s lines left "%s"; the two become friends all the same: %s (%s, %s)' % (
                  bool(sf), n1, said, left[:16], f['ok'], f['h'], f['n']))
    finally: give(R, S)

def inmeet_chain():   # FC25 (FRC-I10; a timing case: ten passes; not in the default list): the bound holds an incoming meeting back too
    W = [Node('V%d' % j, take(), owner=owner_key(88 + j), go=False) for j in range(3)]; W.sort(key=lambda n: n.dev); F1, F2, M = W   # (M: the highest device key, the side its two friends dial at once)
    try:
        M.env = {'MTL_TEST_FRC_MEET_MAX': '1'}
        for n in W: n.engine = False; n.start()
        ENG.extend(W)
        a = fpair(M, F1, 60); b = fpair(M, F2, 60); time.sleep(0.5); c0 = tcount(M)
        for n in W: n.engine = True   # (the three friends files written at once: both friends' meetings due together)
        def both():
            look(*W); F = M.fl()[0]
            return len(F) == 2 and all(int(v.get('seen') or -1) >= 0 for v in F.values()) and num(F1.fst(), 'met') >= 1 and num(F2.fst(), 'met') >= 1 and num(M.fst(), 'met') >= 2
        t, _ = wait(both, 400, 2.0); c1 = tcount(M); over = num(M.fst(), 'meet_over')
        check('FC25', a['ok'] and b['ok'] and c0['meet_over'] == 0 and t is not None and c1['meets_max'] == 1 and over >= 1 and c1['meet_over'] == over,
              'a home of two friends that both dial it, its bound of meetings at a time 1: the steps %s and %s; all three met %s s after the friends files were written (400); the most meetings in flight on it at one time %s; incoming FHELLOs not taken at the bound %s (the status line) and %s (the test counts); its met count %s, theirs %s and %s' % (
                  a['ok'], b['ok'], t, c1['meets_max'], over, c1['meet_over'], num(M.fst(), 'met'), num(F1.fst(), 'met'), num(F2.fst(), 'met')))
    finally: give(*W)

def oldt_chain():   # FC26 (FRC-I11 beside a v9.8t node; --old-t; not in the default list)
    if not os.path.exists(OLD_T): print('SKIP FC26  no v9.8t node at %s (--old-t): the case of a v9.8t partner not run' % os.path.basename(OLD_T), flush=True); return
    E = Node('E5', take(), owner=owner_key(92)); O = Node('O5', take(), owner=owner_key(93), go=False)
    try:
        O.bin = OLD_T; O.start(); ENG.extend([E, O])
        rf = ctl(E.ctl, 'dir friend test-fill 256', 20.0).strip(); f = fpair(E, O, 40); time.sleep(0.5); a, b2 = E.fpst(), O.fpst(); up = O.on(); k = kept(O)
        check('FC26 the newer refuses', rf == 'ok 256' and f['h'] == ('failed', 'too many friends') and f['n'] == ('failed', 'no answer') and a.get('f_said') == '-' and b2.get('f_bad') in ('0', '1', '2') and 'f_said' not in b2 and up and not k,
              'a v9.8u home of 256 friends ("%s") and a v9.8t home: it %s (f_said %s), the older %s after %s s; the older one\'s f_bad %s (the two copies of a kind it does not know: 0 to 2), it runs on %s and keeps %s' % (
                  rf, f['h'], a.get('f_said'), f['n'], f.get('s'), b2.get('f_bad'), up, k or 'nothing'))
    finally: give(E, O)
    E = Node('E6', take(), owner=owner_key(94), go=False); N = Node('N6', take(), owner=owner_key(95))
    try:
        E.bin = OLD_T; E.start(); ENG.extend([E, N])
        rf = ctl(E.ctl, 'dir friend test-fill 256', 20.0).strip(); f = fpair(E, N, 40); time.sleep(0.5); b2 = N.fpst(); k = kept(N)
        check('FC26 the older refuses', rf == 'ok 256' and f['h'] == ('failed', 'too many friends') and f['n'] == ('failed', 'no answer') and b2.get('f_said') == '-' and b2.get('f_bad') == '0' and not k,
              'a v9.8t home of 256 friends ("%s") and a v9.8u home: the older %s, the newer %s after %s s (it was told nothing: f_said %s, f_bad %s); the newer keeps %s' % (rf, f['h'], f['n'], f.get('s'), b2.get('f_said'), b2.get('f_bad'), k or 'nothing'))
    finally: give(E, N)

# ======== round 965 (mt-node v9.8v): written, not run
def lost_chain():   # FC27 (3b.10 "a lost datagram between the two offers", FRC-I13; `--only lost`; not in the default list)
    # A home of 256 friends fails at the other side's offer; MTL_TEST_FR_DROP_OFFER makes it send neither its own offer nor its
    # refusal at that moment, as if both were lost. The other side says its offer again; the failed side answers it (v9.8v), so
    # the other ends with the true word. The control: the same frame with a v9.8u node as the failing side cannot be had (the
    # switch is new); the count f_out of the failing side says the answer went out after its end.
    E = Node('E7', take(), owner=owner_key(96), env={'MTL_TEST_FR_DROP_OFFER': '1'}); F = Node('F7', take(), owner=owner_key(97)); ENG.extend([E, F])
    try:
        rf = ctl(E.ctl, 'dir friend test-fill 256', 20.0).strip(); f = fpair(E, F, 40); time.sleep(0.5); a, b2 = E.fpst(), F.fpst(); le = E.fl()[2]; k = kept(F)
        check('FC27', rf == 'ok 256' and f['h'] == ('failed', 'too many friends') and f['n'] == ('failed', 'too many friends') and b2.get('f_said') == 'other' and a.get('f_bad') == '0' and b2.get('f_bad') == '0' and le == 'ok 256' and not k,
              'a home of 256 friends ("%s") whose own offer and refusal are not sent at its failure: it %s, the other %s after %s s (told by the other side: f_said %s); f_bad %s and %s; its list "%s"; the other keeps %s' % (
                  rf, f['h'], f['n'], f.get('s'), b2.get('f_said'), a.get('f_bad'), b2.get('f_bad'), le, k or 'nothing'))
    finally: give(E, F)

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_frcarry: %s or %s missing' % (BIN, CARD))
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
        for key, fn, nm in (('own', own_chain, 'FC2'), ('replay', replay_chain, 'FC5'), ('max', max_chain, 'FC11'), ('early', early_chain, 'FC14-FC16'),
                             ('clock', clock_chain, 'FC17'), ('old', old_chain, 'FC18'), ('unconf', unconf_chain, 'FC21'), ('oldm', oldm_chain, 'FC22'), ('early2', early2_chain, 'FC23'), ('unchk', unchk_chain, 'FC24'), ('oldt', oldt_chain, 'FC26'), ('flist', flist_chain, 'FC19'), ('meet', meet_chain, 'FC20'), ('inmeet', inmeet_chain, 'FC25'), ('lost', lost_chain, 'FC27')):
            if key in ONLY: guard(fn, nm)()
    side = [threading.Thread(target=small, daemon=True)] + ([threading.Thread(target=guard(cut_chain, 'FC4'), daemon=True)] if 'cut' in ONLY else [])
    for th in side: th.start(); time.sleep(0.5)
    if 'main' in ONLY: guard(main_chain, 'FC main')()
    for th in side: th.join(1800 if ONLY & {'flist', 'meet', 'inmeet'} else 900)
    if 'FC1' in MEND and 'FC2' in MEND:   # round 957: the early offer's mend
        m1, m2 = MEND['FC1'], MEND['FC2']; fb = [x.get('f_bad') for x in (m1[3], m1[4], m2[3], m2[4])]; fe = [x.get('f_early') for x in (m1[3], m1[4], m2[3], m2[4])]
        sp = list(m1[5]) + list(m2[5])   # (round 957e: each side's step, first seen signing to its end)
        check('FC mend', all(x is not None and x <= 0.8 for x in sp) and m1[1][0] == 'done' and m1[2][0] == 'done' and m2[1] == ('failed', 'your own code') and m2[2] == ('failed', 'your own code') and fb == ['0'] * 4,
              'the step of FC1 %s and %s %s s after the entering; the homes of FC2 %s and %s %s s after; the step of each side in seconds (A, B, P, Q; 0.8) %s; f_bad on A, B, P, Q %s; f_early %s' % (m1[1], m1[2], m1[0], m2[1], m2[2], m2[0], sp, fb, fe))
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
