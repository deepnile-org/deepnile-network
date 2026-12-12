# test_pay2.py: the PAY lane's owed rows where mt-node v9.8zf to v9.8zj and the ledger of rounds L12 to L13F meet (docs/tests-owed.md
# rows 345, 346, 350, 355, 356, 357, 359, 361, 362, 368). WRITTEN, NOT RUN (11 Dec 2026, plan 12 step 6, the helpers' lane PAY).
# On test_pay.py's frame (copied, not imported: that file starts its processes when it is read): real nodes on loopback addresses, a
# fake DHT and STUN, the control port as the engine uses it, the lab ledger's intake on 127.0.0.1, its epochs made by `dn-ledger
# epoch`; two homes behind routers (natbox.py) and a relay that serves, as test_frinvite.py's hard frame; a head and two members of a
# block, as test_dirblock.py's folder half.
#
#   python test_pay2.py tools/mt-link/out/mt-node-v98zj.exe --out DIR [--ledger-exe tools/ledger/out/dn-ledger-l13b.exe] [GROUP ...]
#   (GROUP: suc, succeed2, kinds, ties, pages; or --only suc,pages; none named: all five)
#
# The clock (test_pay.py's way): an epoch is a day and a test cannot wait one. The intake is started again with --test-clock-add (a
# named test switch) a day further each time an epoch is made, and each node's pay clock follows by `dir pay test-clock N` (under
# MTL_TEST alone). Nothing else of the nodes' time is touched. Every rate and cap below is a TEST value (decision 297: none is the
# economy's); the rules file is written under --out by this test.
#
# suc (rows 345 and 361; directory-spec 3b.2 "Two SUCCEEDs of one old owner: the ledger's order", SUC-I1 to SUC-I6; economy-protocol-
#     spec 22.3). One intake, ledger.succeed_first on. An old owner O held by this test (its seeds: nobody's), registered. Home H1
#     (owner key N1) and home H2 (N2) each hold a SUCCEED of O; N2's is the EARLIER by its time (the devices' own rule picks it).
#   SUC-I5a  H1 first: its SUCCEED registered (BACK); D\owner\succown-O says "N1, 1"; "registered this owner key's SUCCEED first" once
#   SUC-I5b  H2 next: refusal 5 at the intake; succown says "N2, 2"; "this owner key lost" said once; after two more answers neither
#            its SUCCEED again nor a PAYREG (SUC-I4: the loser sends no PAYREG and says so)
#   SUC-I1a  a day on, H1's own answer proves its payee: D\owner\succledger-O.paya written and its line said (the winner's word)
#   SUC-I5c  H2 started again with a file of another form beside its succown: "1 answer(s) ... 1 file(s) of another form not used";
#            after its answers no SUCCEED and no PAYREG; the bad file stays
#   SUC-I2   device D3 paired to O, holding both SUCCEEDs, no word: H1's pairing refused, H2's taken (SUC-I6: the header's rule with
#            no code is the own rule, the earliest)
#   SUC-I1b  `dir owner succeed-ledger` of H1's word on D3: `ok O8 N18 EPOCH`; then H1's pairing taken (the yield, decision 292)
#   SUC-I1c  device D4 with the word FIRST: H2's pairing refused, H1's taken
#   SUC-W    `dir owner succeed-ledger` answers: a byte changed `does not check`; a payee born under its own key `not a recovery`;
#            a node with no --pay-signers `no ledger`
#   SUC-I3   D4 started again with another ledger's signers file: "0 word(s) ... 1 kept proof(s) that do not check not used"
# succeed2 (rows 350 and 359; economy-protocol-spec 22.3, 23.3, 23.7 LR5; L12-LQ3)
#   LR5-base ledger.succeed_first OFF: home Ha's SUCCEED of O2 wins; a day on, home Hc's SUCCEED of O2: refusal 4, and Hc then sends
#            a PAYREG (v9.8ze's flaw, the baseline that L13's code 5 removes)
#   LR5      the switch ON (rules and intake started again): home Hb's SUCCEED of O2: refusal 5 at the intake (23.3: the old key
#            retired before the switch, the SUCCEED signed by its payee's recovery key); succown "Nb, 2"; no PAYREG after two answers
#   LR5-y    device D6 paired to O2 holding the three SUCCEEDs and Ha's word: Hb's pairing refused, Ha's taken (succeed_follow12)
#   LQ3      TWO intakes of one ledger (two signers, threshold 1): home Qa through intake 1 and home Qb through intake 2 SUCCEED one old
#            key O3 the same day, Qb's the earlier by its time: both BACK at their intakes; the epoch made from both intakes' lines in
#            the order of registration names Qa's key as O3's payee's owner (`dn-ledger paya` and `check`); Qa registered=1
#   LQ3-b    Qb started again: its SUCCEED sent again, refusal 5 at intake 2, succown "Nb, 2", lost said, no PAYREG; home Qc through
#            intake 2 after the close: refusal 5 at once
#   LQ3-y    device D7 paired to O3 with Qa's and Qb's SUCCEEDs and Qa's word: Qb's pairing refused, Qa's taken
# kinds and ties (rows 346, 355, 356, 357, 368; directory-spec 3b.13e (C), WK-I33 to WK-I36; economy-protocol-spec 23.1, 23.2, 23.7
#     LR1 to LR3). One frame for both groups: a ledger with pool.ties, pool.asked_counts, a pool account (this test's payee, given the
#     lab's credits) and TEST rates and caps of kinds 2 and 4; a relay R (--relay-serve) that is a home of its own; homes H1 and H2
#     behind two routers that map by port and address ('apdm', no direct path) dialing through R; a head Hd and two members M1, M2
#     of one block (hand-over cards made by mt-card). Every one of them --pay-kinds --pay-work --pay-tickets (the tickets' requests
#     put its device in the ledger's book, 23.2).
#   WK-I33   the option's lines: `dir pay kinds asked` `err pay kinds: not on` without --pay-kinds, `... no work folder` without
#            --pay-work; the start line said once by R, H1, Hd
#   WK-K1    (kind 1, R) one KEYTIE of R's relay key in the work day, registered: ties-sent=1 ties-taken=1; the statement's kind 1, its
#            device R's, its key R's link key; three minutes on still one (once an epoch)
#   WK-K2    (kind 2, Hd) Hd's day key tied once its first count under it is signed: ties-taken=1; the statement's key the day key in
#            D\day.key
#   WK-I35   kind 2 counts at H1 and H2: relay-channels>=1, signed within the 60 s clock (and not before 50 s), a .wc file a channel
#   WK-I35d  kind 4 at Hd: its first signature 540 to 720 s after its first channel (the 600 s clock)
#   WK-I34   pushed bytes count nothing: Hd's directory-bytes is no more than the asked answers its cores received (KDIR ans-in)
#   WK-I36e  the day's end: the counts of the work day signed final after the epoch, kept, and carried by a bundle (state accepted)
#   LR1      (ledger side) R's tie put again by this test: a BACK of 0; this test's own kind 1 tie: BACK 1, again 0, another device's tie
#            of the same key: refused kind 1 code 4; another device's tie of Hd's day key (its seed read from Hd's folder): code 4; the
#            epoch's summary counts the ties taken as the day's KEYTIE lines
#   LR2      a day after the bundles: the summary pays the asker's counts from the pool; R's payee's credits being confirmed rose
#            (paid by its tie at the TEST rate), H1's (the asker's) did not
#   LR3      the same summary: M1's and M2's payees rose (the head's counts under its day key, the members' under their device keys)
# pages (row 362; directory-spec 3b.13c "The carrier of the pages", WK-I37 to WK-I40). A ledger with the denied list in pages: this
#     test as a payee requests 9 x 256 tickets of one head device, then removes that head (REVOKE): 2,304 denied ids, 3 pages, which
#     this test computes with the ledger's reference (econ_ref.py). Homes A, B, B2, N with --pay-answers10 --pay-work --pay-pages-carry
#     and C without the last.
#   PG-H     B waits for page 0 of epoch E1 and asks C (no answer: C lacks the option); a new head (E2) reaches B inside that question:
#            the question ends with no `late`, B asks again for E2 and that question is late (asked=2 late=1); C answers nothing and
#            writes nothing (WK-I39)
#   PG-S     A with E2's three page files: state ok, denied.txt of 2,304 ids (the server's list, WK-I38)
#   PG-N     B's next session N, waiting itself: "not held" (B none=1, N refused>=1)
#   PG-X     an answer of no open question sent to B (N's test frame 0x7B): stray=1, nothing written
#   PG-G     B's next session A: page 0 got; 0.pg and 0.proof are this test's own bytes; B's look: state ok, denied.txt of 2,304 ids
#            (WK-I37); A served=1
#   PG-P     B2 with no page file and A its only session: WK-I40 (one page an asker each 2 s): either two pages 2 s apart or more, or
#            the second answered busy, A set aside and nothing asked of it for 20 s
#   PG-I39   C's `dir pay denied carry`: `err pay denied carry: not on`; no carrier line in its output
# NOT COVERED here, each said again in experiments\t6-notes\pay.md: a count signed at 16 MiB (no way to push 16 MiB through the relay
# inside its 60 s clock: the relay's lab offer); a core whose day key left (`no-key`: the day key follows the real UTC day, which no test
# switch moves); a liar's changed page (no honest node serves one and no switch sends one under the asker's request id); two askers in
# one second (their questions cannot be lined up from outside: PG-P judges the pace by one asker).
import argparse, hashlib, json, os, re, shutil, socket, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('names', nargs='*')
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--ledger-exe', default=os.path.join(HERE, '..', '..', 'ledger', 'out', 'dn-ledger-l13b.exe'))
ap.add_argument('--only', default=''); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
AR = ap.parse_args()
WORDS = ['suc', 'succeed2', 'kinds', 'ties', 'pages']
ONLY = set(w for w in (AR.only.split(',') + AR.names) if w) or set(WORDS)
if ONLY - set(WORDS): sys.exit('test_pay2: the groups are %s: not %s' % (', '.join(WORDS), ', '.join(sorted(ONLY - set(WORDS)))))
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); LED = os.path.abspath(AR.ledger_exe)
for f in (BIN, CARD, LED):
    if not os.path.exists(f): sys.exit('test_pay2: %s is missing' % f)
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'pay2-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
sys.path.insert(0, os.path.join(os.path.dirname(LED), '..', 'ref')); sys.dont_write_bytecode = True
import econ_ref as R   # the ledger's Python reference: this test seals, signs and opens with it (no key of anybody: test seeds)
# ports (30000-48999; none of test_pay.py's 44401-44520): DHT 45401-45403, STUN 45410, intakes 45420-45428, public nodes 45450-45529,
# natbox insides 45535-45536, nodes behind them 45540-45547, the relay 45560-45561, the members' doors 45570-45571
DHTP, STUNP, LEDP = 45401, 45410, 45420; RELAYP = 45560; DOOR1, DOOR2 = 45570, 45571; HELLO_S = 6; DAY = 86400
def NBP(h): return 45530 + (h - 90)
procs = []; RES = []; RJ = {}; LOCK = threading.Lock()
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail):
    with LOCK: RES.append((name, bool(ok))); RJ[name] = {'ok': bool(ok), 'detail': str(detail)}; print('%s %s: %s' % (name, 'PASS' if ok else 'FAIL', detail), flush=True)
def skip(names, why): print('SKIP %s: %s' % (names, why), flush=True)
def start(args, out, env=None, public=True):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    if public: e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S), 'MTL_TEST_PAY_START_S': '3'})
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'a'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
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
    m = re.search(r'\b%s=(-?\d+)' % re.escape(k), l); return int(m.group(1)) if m else -1
def word(l, k):
    m = re.search(r'\b%s=(\S+)' % re.escape(k), l); return m.group(1) if m else ''
def wait(pred, cap, step=0.3):   # (every wait has its own limit; nothing counts from a process's start)
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT)
def led(*a): return subprocess.run([LED] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT)
def keys(f):
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True, cwd=OUT).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def owner_key(n):
    k = Fp('owner%d.key' % n)
    if not os.path.exists(k): card('owner', 'new', k, Fp('owner%d-recovery.key' % n))
    return k
def okey(n):   # owner n's public key as hex, read from its OWNREC ("DNOK1" | the owner key | ...); never printed whole
    b = bytes.fromhex(open(owner_key(n) + '.ownrec').read().split()[0]); return b[5:37].hex()
def friends(path, devs):
    tmp = path + '.tmp'; open(tmp, 'w').write(''.join(d + '\n' for d in sorted(devs))); os.replace(tmp, path)
def pstat(line):
    d = dict(kv.split('=', 1) for kv in line.split()[1:] if '=' in kv); m = re.search(r' why=(.*?) tries_left=', line); d['why'] = (m.group(1) if m else '').replace('_', ' '); return d
def rd(f):
    try: return open(f, encoding='utf-8', errors='replace').read()
    except OSError: return ''
def rdb(f):
    try: return open(f, 'rb').read()
    except OSError: return b''
def wfile(f, text):
    os.makedirs(os.path.dirname(f), exist_ok=True); tmp = f + '.tmp'; open(tmp, 'w', newline='\n').write(text); os.replace(tmp, f)
def wbin(f, b):
    os.makedirs(os.path.dirname(f), exist_ok=True); tmp = f + '.tmp'; open(tmp, 'wb').write(b); os.replace(tmp, f)

# ---- the lab's ledger: a folder, its key files, its rules (WITH the network's names: test_pay.py's line 150 has them inside a comment,
# and the tool refuses rules without them), the intake's process, its epochs
def deep_set(j, path, v):
    a = path.split('__'); o = j
    for k in a[:-1]: o = o.setdefault(k, {})
    o[a[-1]] = v
class Ledger:
    def __init__(s, tag, port, fmt=None, earn=False, **rules):   # rules: SECTION__NAME=value (TEST values: none is the economy's)
        s.tag, s.port, s.d, s.add, s.p, s.n_out = tag, port, Fp(tag), 0, None, 0
        s.ticket = Fp(tag + '-ticket.key') if earn else None; s.tkey = ((re.search(r'([0-9a-f]{64})', led('keygen', s.ticket).stdout) or [None, ''])[1]) if earn else ''
        os.makedirs(s.d, exist_ok=True); s.sign, s.open = Fp(tag + '-sign.key'), Fp(tag + '-open.key')
        k = re.search(r'([0-9a-f]{64})', led('keygen', s.sign).stdout); led('keygen', s.open); x = re.search(r'([0-9a-f]{64})', led('xpub', s.open).stdout)
        s.key, s.intake = (k.group(1) if k else ''), (x.group(1) if x else '')
        s.cluster, s.pool, s.dist = (hashlib.blake2b(('test_pay2 %s %s' % (tag, w)).encode(), digest_size=32).digest() for w in ('cluster', 'pool', 'dist'))
        s.net = R.Net(s.cluster, s.pool, s.dist); s.rules = os.path.join(s.d, 'rules.json'); s.addr = '127.0.0.1:%d' % port; s.states = {}
        j = {'format': 1, 'note': 'test_pay2.py: TEST values', 'network': {'cluster': s.cluster.hex(), 'pool': s.pool.hex(), 'dist': s.dist.hex()},
             'lab': {'credit': True}, 'signers': {'threshold': 1, 'list': [{'key': s.key, 'intake': s.intake, 'addresses': ''}]}, 'parameters_version': 0,
             'economy': {'stake': None, 'welcome_allowance': None, 'vesting': None, 'penalties': None, 'company_share': None, 'company_start_balance': None, 'transfer': None}}
        if fmt: deep_set(j, 'ledger__credits_leaf_format', fmt)
        if earn: j['tickets'] = {'limit_micro': 2000000, 'key': s.tkey}; j['work'] = {'confirm_days_test': 1, 'confirm_by_date_alone': True}
        for kk, v in rules.items(): deep_set(j, kk, v)
        s.j = j; s.write_rules()
    def write_rules(s): json.dump(s.j, open(s.rules, 'w'), indent=1)
    def rules_set(s, **kv):
        for kk, v in kv.items(): deep_set(s.j, kk, v)
        s.write_rules(); return s
    def signers(s, with_addr=False):
        f = Fp('%s-signers-%d.txt' % (s.tag, 1 if with_addr else 0))
        if not os.path.exists(f): open(f, 'w', newline='\n').write(led('signers', s.rules, *(['%s=%s' % (s.intake, s.addr)] if with_addr else [])).stdout)
        return f
    def direct(s): return ['--pay-signers', s.signers(False), '--pay-intake-direct', '%s,%s' % (s.addr, s.intake)]
    def clock(s): return int(time.time()) + s.add
    def epoch(s): return s.clock() // DAY
    def stfile(s, e=None): return os.path.join(s.d, str(e if e is not None else s.epoch()), 'statements.txt')
    def lines(s, kind=None, e=None): return [l for l in rd(s.stfile(e)).splitlines() if ' ' in l and not l.startswith('epoch') and (kind is None or l.split(' ')[1] == kind)]
    def start(s):
        s.n_out += 1; s.out = Fp('%s-intake-%d.out' % (s.tag, s.n_out))
        s.p = start([LED, 'intake', s.d, '--listen', s.addr, '--open', s.open, '--sign', s.sign, '--test-clock-add', str(s.add)] + (['--ticket', s.ticket] if s.ticket else []), s.out)
        wait(lambda: 'listening' in rd(s.out), 10, 0.1); return s
    def stop(s):
        p, s.p = s.p, None
        try: p.kill(); p.wait(5)
        except Exception: pass
    def log(s): return ''.join(rd(Fp('%s-intake-%d.out' % (s.tag, i))) for i in range(1, s.n_out + 1))
    def by_hand(s, items):   # lines this test writes itself into the epoch's file (the lab's credit line): the intake stopped, then started on them
        s.stop(); f = s.stfile(); os.makedirs(os.path.dirname(f), exist_ok=True); fresh = not os.path.exists(f)
        last = max([int(l.split(' ')[0]) for l in s.lines()] + [s.clock()])
        open(f, 'a', newline='\n').write(('epoch %d\n' % s.epoch() if fresh else '') + ''.join('%d %s %s\n' % (last, kind, hexs) for kind, hexs in items)); s.start()
    def make_epoch(s, e, ind):   # the epoch made from ind's statements; the state kept and installed
        shutil.copyfile(s.rules, os.path.join(ind, 'rules.json')); prev = os.path.join(s.d, 'state.bin')
        if os.path.exists(prev): shutil.copyfile(prev, os.path.join(ind, 'prev.state'))
        od = Fp('%s-epoch-%d' % (s.tag, e)); r = led('epoch', ind, od, '--sign', s.sign, *(['--open', s.open] if s.ticket else [])); st = os.path.join(od, 'state.bin')
        if r.returncode != 0 or not os.path.exists(st): raise RuntimeError('%s: the epoch %d was not made: %s' % (s.tag, e, (r.stderr or r.stdout)[-300:]))
        s.states[e] = st; tmp = os.path.join(s.d, 'state.tmp'); shutil.copyfile(st, tmp); os.replace(tmp, prev); return rd(os.path.join(od, 'summary.txt'))
    def next_day(s, nodes=()):   # today's epoch made from what the intake wrote; the state installed; the intake and the nodes a day on
        e = s.epoch(); s.stop(); ind = os.path.join(s.d, str(e)); os.makedirs(ind, exist_ok=True)
        if not os.path.exists(s.stfile(e)): open(s.stfile(e), 'w', newline='\n').write('epoch %d\n' % e)
        summ = s.make_epoch(e, ind); s.add += DAY; s.start()
        for n in nodes:
            if n.on(): ctl(n.ctl, 'dir pay test-clock %d' % s.add)
        return e, summ
    def put(s, plain, eph=None):   # this test as a device: a message sealed to the intake's key and put on its wire; (status, the opened answer or b'')
        eph = eph or os.urandom(32); sealed = R.seal(bytes.fromhex(s.intake), plain, eph)
        try:
            c = socket.create_connection(('127.0.0.1', s.port), timeout=10); c.sendall(b'DNIK1' + len(sealed).to_bytes(4, 'little') + sealed); b = b''
            while True:
                d = c.recv(65536)
                if not d: break
                b += d
            c.close()
        except OSError: return -1, b''
        if len(b) < 10 or b[:5] != b'DNIA1': return -2, b''
        st, body = b[5], b[10:]
        if st != 0: return st, b''
        return 0, (R.seal_open(eph, body) or b'')
def back_of(a):   # an opened answer to a statement: ('back', accepted, epoch) or ('no', kind, code)
    if len(a) != 117: return ('?', 0, 0)
    if a[:5] == b'DNBK1': return ('back', int.from_bytes(a[41:45], 'little'), int.from_bytes(a[5:9], 'little'))
    return ('no', a[37], a[38]) if a[:5] == b'DNNK1' else ('?', 0, 0)
def paya_hex(L, payee, state=None):   # the ledger's PAYA plain of a payee from its newest state (`dn-ledger paya`, nonce zeros), as hex; and its raw file
    f = Fp('paya-%s-%s.bin' % (L.tag, payee.hex()[:8])); r = led('paya', state or os.path.join(L.d, 'state.bin'), payee.hex(), f); b = rdb(f)
    if not b:
        m = re.search(r'\b([0-9a-f]{200,})\b', r.stdout); h = m.group(1) if m else ''
        if h: wbin(f, bytes.fromhex(h))
        return h, f
    try:
        t = b.decode('ascii').strip()
        if re.fullmatch(r'[0-9a-f]+', t): wbin(f, bytes.fromhex(t)); return t, f
    except UnicodeDecodeError: pass
    return b.hex(), f

# ---- a node: a public one on 127.0.0.(160+i) (test_pay.py's), one behind a natbox home (test_frinvite.py's Inner), or the relay
class Node:
    def __init__(s, tag, i, owner=None, pay=(), env=None, go=True, more=(), inner=None, relay=False, pre=None, dht=DHTP, offer=False):   # P997m: dht (the fake DHT's first port) and offer (the relay offer left at its default) for the plain nodes
        s.tag, s.inner, s.relay = tag, inner, relay; s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.fr = Fp(tag + '.fr'); friends(s.fr, [])
        s.owner, s.env, s.outs, s.p, s.engine = owner, dict(env or {}), [], None, True
        if relay:   # test_frinvite.py's relay (a node of its own, serving), here also a home with the pay options
            s.ip, s.udp, s.ctl = '127.0.0.1', RELAYP, RELAYP + 1
            s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--friends', s.fr, '--relay-serve', '--stun', 'none', '--dht-boot', 'off']
            s.env.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_TEST': '1', 'MTL_TEST_PAY_START_S': '3'})
        elif inner:
            home, host, j = inner; s.ip, s.udp, s.ctl = '127.%d.0.%d' % (home, host), 45540 + 2 * j, 45541 + 2 * j
            s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP,
                      '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card'), '--relay-offer', 'off', '--open']
            s.env.update({'MTL_NATBOX': '127.0.0.1:%d' % NBP(home), 'MTL_FIXED_PORT': '1', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S), 'MTL_TEST_PAY_START_S': '3'})
        else:
            s.ip, s.udp, s.ctl = '127.0.0.%d' % (160 + i), 45450 + 2 * i, 45451 + 2 * i
            s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                      '--dht-boot', '127.0.0.1:%d' % dht, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card')] + ([] if offer else ['--relay-offer', 'off']) + ['--open']   # P997m: a member's core announces only with its door proved (the relay offer's PROVED, dir-proto.h meet_tick; mt-node.cpp reach): offer=True keeps the offer at its default, as test_dirblock.py's members
        s.args += (['--owner-key', owner] if owner else []) + list(more) + list(pay)
        if pre: pre(s)
        if go: s.start()
    def start(s, env=None):
        s.outs.append(Fp('%s-%d.out' % (s.tag, len(s.outs) + 1))); e = dict(s.env); e.update(env or {})
        s.p = start([BIN] + s.args, s.outs[-1], e, public=not (s.inner or s.relay))
        for _ in range(100):
            r = ctl(s.ctl, 'pake status', 1.0)
            if r.startswith('PAKE') or (s.relay and r): break
            time.sleep(0.1)
        return s
    def stop(s):
        p, s.p = s.p, None
        try: p.kill(); p.wait(5)
        except Exception: pass
    def restart(s, clock_add=None):
        s.stop(); time.sleep(1.0); s.start()
        if clock_add is not None: ctl(s.ctl, 'dir pay test-clock %d' % clock_add)
    def on(s): return s.p is not None and s.p.poll() is None
    def line(s, pre, cmd='status'): return next((l for l in ctl(s.ctl, cmd).splitlines() if l.startswith(pre)), '')
    def pst(s): return pstat(s.line('PAKE ', 'pake status'))
    def fpst(s): return pstat(s.line('PAKE ', 'pake status friend'))
    def devs(s):
        r = ctl(s.ctl, 'dir owner devices').splitlines(); d = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'DEVICE' and len(w) > 2: d[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
        return d, (r[-1] if r else '')
    def fl(s):
        r = ctl(s.ctl, 'dir friend list').splitlines(); F = {}; D = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'FRIEND' and len(w) > 2: F[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
            elif w[0] == 'FDEV' and len(w) == 3: D.setdefault(w[1], set()).add(w[2])
        return F, D, (r[-1] if r else '')
    def ist(s, side):
        l = s.line('INVITE side=%s ' % side, 'dir friend invite-status'); d = dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv); d['why'] = d.get('why', '-').replace('_', ' '); return d
    def end(s, side): d = s.ist(side); return (d.get('state'), d.get('why'))
    def log(s): return ''.join(rd(f) for f in s.outs)
    def said(s, text): return s.log().count(text)
    # ---- the pay lines
    def pay(s, cmd): return ctl(s.ctl, 'dir pay ' + cmd)
    def ps(s): return s.line('PAY ', 'dir pay status')
    def counts(s): return s.line('PAYT ', 'dir pay test-counts')
    def ask(s, cap=60):   # a question now, and its answer taken or not within the cap
        a0 = num(s.counts(), 'a'); time.sleep(5.2); r = s.pay('ask').strip()
        t, _ = wait(lambda: num(s.counts(), 'a') > a0, cap); return r, t
    def payee(s): return (rd(os.path.join(s.d, 'pay', 'payee')).split() or [''])[0]
    def kasked(s): return s.line('KASKED ', 'dir pay kinds asked')
    def carry(s): return s.line('CARRY ', 'dir pay denied carry')
    def denied(s): return s.line('DENIED ', 'dir pay denied')
    def owner_file(s, name): return os.path.join(s.d, 'owner', name)
ENG = []; ENG_STOP = False
def engine():   # the engine's part: each computer's friends file from its own lists (program-spec 132 and 133)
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
def rnd(): return '%08x' % int.from_bytes(os.urandom(4), 'big')
def pair(H, N, name, cap=40):   # the owner's own pairing code, shown on H, entered on N, approved
    kn = 'own-' + rnd(); r = ctl(H.ctl, 'pake show %s own' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    if not m: return dict(ok=False, show=r)
    ctl(N.ctl, 'pake enter %s %s Linux %s own' % (m.group(1), name, kn)); wait(lambda: H.pst().get('state') in ('confirm', 'failed') or N.pst().get('state') == 'failed', cap); ctl(H.ctl, 'pake approve yes')
    wait(lambda: N.pst().get('state') in ('done', 'failed') and H.pst().get('state') in ('done', 'failed'), 45)
    return dict(ok=N.pst().get('state') == 'done' and H.pst().get('state') == 'done', n=N.pst().get('why'), h=H.pst().get('why'))
def fpair(H, N, cap=60):   # a friend's code with its step: the two homes friends
    kn = 'fr-' + rnd(); r = ctl(H.ctl, 'pake show %s friend sign' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    if not m: return dict(ok=False, show=r)
    ctl(N.ctl, 'pake enter %s - - %s friend sign' % (m.group(1), kn)); wait(lambda: N.fpst().get('state') in ('done', 'failed') and H.fpst().get('state') in ('done', 'failed'), cap)
    return dict(ok=N.fpst().get('state') == 'done' and H.fpst().get('state') == 'done', n=N.fpst().get('why'), h=H.fpst().get('why'))
def ipair(H, N, cap=120):   # test_frinvite.py's invite: made on H, taken on N (the way two homes behind routers meet through a relay, FI15)
    kn = 'iv-' + rnd(); r = ctl(H.ctl, 'dir friend invite-new ' + kn).strip(); m = re.match(r'invite (\S+) life (\d+)$', r)
    if not m: return dict(ok=False, made=r)
    tk = ctl(N.ctl, 'dir friend invite-take %s it-%s' % (m.group(1), rnd())).strip()
    if tk != 'ok': return dict(ok=False, take=tk)
    t0 = time.time(); wait(lambda: H.ist('made').get('state') in ('done', 'failed') and N.ist('taken').get('state') in ('done', 'failed'), cap, 0.2)
    h, n = H.end('made'), N.end('taken'); return dict(ok=h[0] == 'done' and n[0] == 'done', h=h, n=n, s=round(time.time() - t0, 1))
def natbox(home, mapping, flt, hairpin, bcast):   # test_frinvite.py's routers
    start([sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(home), '--inside', str(NBP(home)), '--map', mapping, '--filter', flt, '--hairpin', str(hairpin), '--life', '120',
           '--pp', '1', '--q133', '0', '--openers', '0', '--bcast', str(bcast), '--hosts', '4', '--log', Fp('natbox-%d.log' % home)], Fp('natbox-%d.out' % home), public=False)

# ---- an old owner held by this test (its seeds: nobody's), and what it signs
class Old:
    def __init__(s, L, tag):
        s.L = L; s.seed = hashlib.blake2b(('test_pay2 owner ' + tag).encode(), digest_size=32).digest(); s.rec = hashlib.blake2b(('test_pay2 recovery ' + tag).encode(), digest_size=32).digest()
        s.pub = R.ed_pub(s.seed); s.payee = os.urandom(32); s.orec = R.ownrec(s.seed, R.ed_pub(s.rec), L.clock() - 10)
    def register(s, L=None): L = L or s.L; t = L.clock(); return back_of(L.put(R.payreg_kind1(s.seed, L.net, s.payee, s.orec, t))[1])
    def succ(s, new_hex, ago, L=None): return R.succeed(s.rec, s.pub, bytes.fromhex(new_hex), (L or s.L).clock() - ago)
    def device(s, n):   # the device paired to this owner: <device key file>.owner, field 13 and the OWNREC (as mt-node reads it)
        wfile(n.key + '.owner', R.f13(s.seed, bytes.fromhex(n.dev)).hex() + '\n' + s.orec.hex() + '\n')
def hold_succ(succs):   # a home's D\owner\succeeds written before it starts (the SUCCEEDs naming its own key: kept for the ledger's path)
    return lambda n: wfile(os.path.join(n.d, 'owner', 'succeeds'), ''.join(x.hex() + '\n' for x in succs))
def succown(n, old):   # D\owner\succown-OLD: (the new key, the code) or None
    w = rd(n.owner_file('succown-' + old.pub.hex())).split(); return (w[0], w[1]) if len(w) == 2 else None
def keep_hex(n, name, b): f = Fp('%s-%s.hex' % (n.tag, name)); wfile(f, b.hex() + '\n'); return f
def own(n, cmd): return ctl(n.ctl, 'dir owner ' + cmd).strip()
LOST = 'PAY: this owner key lost: the ledger registered another SUCCEED of its replaced key; no registration is sent for it (directory-spec 3b.2)'
FIRST = "PAY: the ledger registered this owner key's SUCCEED first (directory-spec 3b.2)"
def regs(L, e=None): return len(L.lines('PAYREG', e)) + len(L.lines('SUCCEED', e))

# ==== suc: rows 345 and 361 ==========================================================================================================
def suc_chain():
    L = Ledger('lsuc', LEDP, ledger__succeed_first=True).start()   # (economy-protocol-spec 22.3: the switch on)
    O, Z = Old(L, 'suc O'), Old(L, 'suc Z'); ro, rz = O.register(), Z.register(); L.next_day()
    n1, n2 = okey(1), okey(2); s1, s2 = O.succ(n1, 100), O.succ(n2, 200)   # (N2's the earlier: the devices' own rule picks it, SUC-I6)
    H1 = Node('SH1', 0, owner=owner_key(1), pay=L.direct(), pre=hold_succ([s1])); ENG.append(H1)
    t1, _ = wait(lambda: succown(H1, O) is not None, 90)
    # ---- SUC-I5a: the first home's BACK kept, said once
    c1 = succown(H1, O)
    check('SUC-I5a', ro[:2] == ('back', 1) and t1 is not None and c1 == (n1, '1') and len(L.lines('SUCCEED')) == 1 and H1.said(FIRST) == 1 and not L.lines('PAYREG') and H1.on(),
          'O registered %s; H1\'s SUCCEED answered after %s s; succown says %s (N1, 1 wanted: %s); SUCCEED lines %d, PAYREG lines %d; "registered ... first" said %d time(s)' % (
              ro, t1, (c1[0][:8], c1[1]) if c1 else None, c1 == (n1, '1'), len(L.lines('SUCCEED')), len(L.lines('PAYREG')), H1.said(FIRST)))
    # ---- SUC-I5b / SUC-I4: the second's refusal 5 kept; neither its SUCCEED again nor a PAYREG
    H2 = Node('SH2', 1, owner=owner_key(2), pay=L.direct(), pre=hold_succ([s2])); ENG.append(H2)
    t2, _ = wait(lambda: succown(H2, O) is not None, 90); n_reg = regs(L); H2.ask(); H2.ask(); time.sleep(10.0); c2 = succown(H2, O)
    check('SUC-I5b', t2 is not None and c2 == (n2, '2') and 'refusal 5' in H2.log() and H2.said(LOST) == 1 and regs(L) == n_reg and len(L.lines('SUCCEED')) == 1 and 'SUCCEED refused 5' in L.log() and H2.on(),
          'H2\'s SUCCEED answered after %s s; succown says %s (N2, 2 wanted); its log names refusal 5 %s; the intake\'s says "SUCCEED refused 5" %s (NOT VERIFIED: the intake\'s words); lost said %d time(s); after two more answers the statements %d -> %d' % (
              t2, (c2[0][:8], c2[1]) if c2 else None, 'refusal 5' in H2.log(), 'SUCCEED refused 5' in L.log(), H2.said(LOST), n_reg, regs(L)))
    # ---- SUC-I1a: a day on, the winner's own answer is the ledger's word
    e1, _ = L.next_day([H1, H2]); H1.ask(); wf = H1.owner_file('succledger-%s.paya' % O.pub.hex()); tw, _ = wait(lambda: os.path.exists(wf), 30)
    wline = "DIR: the ledger's word on a replaced owner key: its SUCCEED to %s... was registered first, and this computer follows it (directory-spec 3b.2)" % n1[:8]
    check('SUC-I1a', word(H1.ps(), 'registered') == '1' and tw is not None and H1.said(wline) == 1,
          'a day on (epoch %d made), H1 `%s`; succledger-O.paya after %s s; its line said %d time(s)' % (e1, H1.ps()[:80], tw, H1.said(wline)))
    # ---- SUC-I5c: the loser started again, a file of another form beside its succown
    bad = H2.owner_file('succown-' + os.urandom(32).hex()); wfile(bad, 'zz\n'); H2.restart(L.add); n_reg = regs(L)
    tl, _ = wait(lambda: 'DIR: 1 answer(s) of the ledger on this home\'s own SUCCEEDs held; 1 file(s) of another form not used (directory-spec 3b.2)' in H2.log(), 20); H2.ask(); time.sleep(15.0)
    check('SUC-I5c', tl is not None and regs(L) == n_reg and succown(H2, O) == (n2, '2') and os.path.exists(bad) and word(H2.ps(), 'registered') == '0' and H2.on(),
          'started again: the start line after %s s; after its answers the statements of the day %d -> %d (none: no SUCCEED, no PAYREG); succown unchanged %s; the other file stays %s' % (tl, n_reg, regs(L), succown(H2, O) == (n2, '2'), os.path.exists(bad)))
    # ---- SUC-I2 and SUC-I6: a third device with both SUCCEEDs and no word: the earliest (N2) is followed
    f1, f2 = keep_hex(H1, 'succ', s1), keep_hex(H2, 'succ', s2)
    D3 = Node('SD3', 2, pay=['--pay-signers', L.signers(False)], pre=O.device); ENG.append(D3)
    h3 = [own(D3, 'succeed ' + f1), own(D3, 'succeed ' + f2)]; p31 = pair(H1, D3, 'sd3'); p32 = pair(H2, D3, 'sd3')
    check('SUC-I2', h3 == ['ok', 'ok'] and not p31.get('ok') and p32.get('ok'),
          'D3 holds both SUCCEEDs %s; with no word: H1\'s pairing %s, H2\'s %s (the own rule: the earliest, N2)' % (h3, p31, p32))
    # ---- SUC-I1b: the word on D3, then the yield
    w3 = own(D3, 'succeed-ledger ' + wf); p33 = pair(H1, D3, 'sd3')
    check('SUC-I1b', w3 == 'ok %s %s %d' % (O.pub.hex()[:8], n1[:8], e1) and p33.get('ok'),
          '`dir owner succeed-ledger` of H1\'s word: "%s" (wanted ok O8 N18 %d); then H1\'s pairing %s (D3 was paired to N2: the yield)' % (w3, e1, p33))
    # ---- SUC-I1c: a fourth device with the word first
    D4 = Node('SD4', 3, pay=['--pay-signers', L.signers(False)], pre=O.device); ENG.append(D4)
    h4 = [own(D4, 'succeed ' + f1), own(D4, 'succeed ' + f2), own(D4, 'succeed-ledger ' + wf)]; p42 = pair(H2, D4, 'sd4'); p41 = pair(H1, D4, 'sd4')
    check('SUC-I1c', h4[:2] == ['ok', 'ok'] and h4[2].startswith('ok ') and not p42.get('ok') and p41.get('ok'), 'D4 %s; H2\'s pairing %s, H1\'s %s' % (h4, p42, p41))
    # ---- SUC-W: the line's other answers
    flip = Fp('SH1-word-flipped.hex'); w = rd(wf).strip(); i = len(w) // 2; wfile(flip, w[:i] + ('0' if w[i] != '0' else '1') + w[i + 1:] + '\n')
    zh, _ = paya_hex(L, Z.payee); zf = Fp('Z-word.hex'); wfile(zf, zh + '\n')
    X = Node('SX', 4); rw = [own(D4, 'succeed-ledger ' + flip), own(D4, 'succeed-ledger ' + zf), own(X, 'succeed-ledger ' + wf)]; X.stop()
    check('SUC-W', rz[:2] == ('back', 1) and len(zh) > 100 and rw == ['err succeed-ledger: does not check', 'err succeed-ledger: not a recovery', 'err succeed-ledger: no ledger'],
          'a byte changed, a payee born under its own key (%d hex characters from `dn-ledger paya`), a node with no signers file: %s' % (len(zh), rw))
    # ---- SUC-I3: a kept word whose signers changed
    L2 = Ledger('lsuc2', LEDP + 1); D4.args[D4.args.index('--pay-signers') + 1] = L2.signers(False); D4.restart()
    t3, _ = wait(lambda: 'DIR: 0 word(s) of the ledger on replaced owner keys held; 1 kept proof(s) that do not check not used (directory-spec 3b.2)' in D4.log(), 20)
    check('SUC-I3', t3 is not None and D4.on(), 'D4 started again with another ledger\'s signers file: the start line after %s s; still running %s' % (t3, D4.on()))
    for n in (H1, H2, D3, D4): n.stop()

# ==== succeed2: rows 359 (LR5) and 350 (LQ3) =========================================================================================
def lr5_chain():
    L = Ledger('llr5', LEDP + 2, ledger__succeed_first=False).start()
    O = Old(L, 'lr5 O2'); O.register(); L.next_day(); na, nb, nc = okey(11), okey(12), okey(13)
    sa, sb, sc = O.succ(na, 100), O.succ(nb, 300), O.succ(nc, 200)   # (the winner Ha's is NOT the earliest by time: the yield shows)
    Ha = Node('LA', 10, owner=owner_key(11), pay=L.direct(), pre=hold_succ([sa])); ENG.append(Ha); ta, _ = wait(lambda: succown(Ha, O) is not None, 90)
    e, _ = L.next_day([Ha]); Ha.ask(); wfa = Ha.owner_file('succledger-%s.paya' % O.pub.hex()); wait(lambda: os.path.exists(wfa), 30)
    # ---- LR5-base: the switch off, a SUCCEED of the retired key: refusal 4, then a PAYREG (v9.8ze's flaw)
    Hc = Node('LC', 12, owner=owner_key(13), pay=L.direct(), pre=hold_succ([sc])); ENG.append(Hc)
    tc, _ = wait(lambda: 'refusal 4' in Hc.log(), 90); Hc.ask(); tp, _ = wait(lambda: len(L.lines('PAYREG')) >= 1, 60)
    check('LR5-base', ta is not None and word(Ha.ps(), 'registered') == '1' and tc is not None and tp is not None and succown(Hc, O) is None,
          'ledger.succeed_first off: Ha\'s SUCCEED kept after %s s, registered a day on; Hc\'s SUCCEED of the retired key refused 4 after %s s; Hc\'s PAYREG at the ledger after %s s (the baseline: a second payee begun); succown at Hc %s' % (ta, tc, tp, succown(Hc, O)))
    # ---- LR5: the switch on; the next SUCCEED of the retired key: refusal 5, kept, no PAYREG
    L.stop(); L.rules_set(ledger__succeed_first=True); L.start(); n_pr = len(L.lines('PAYREG'))
    Hb = Node('LB', 11, owner=owner_key(12), pay=L.direct(), pre=hold_succ([sb])); ENG.append(Hb)
    tb, _ = wait(lambda: succown(Hb, O) is not None, 90); Hb.ask(); Hb.ask(); time.sleep(10.0); cb = succown(Hb, O)
    check('LR5', tb is not None and cb == (nb, '2') and 'refusal 5' in Hb.log() and Hb.said(LOST) == 1 and len(L.lines('PAYREG')) == n_pr and not [l for l in L.lines('SUCCEED')] and Hb.on(),
          'the switch on (NOT VERIFIED: the tool takes the change between epochs): Hb\'s SUCCEED answered after %s s, its log names refusal 5 %s; succown %s; lost said %d; PAYREG lines %d -> %d; SUCCEED lines of the day %d' % (
              tb, 'refusal 5' in Hb.log(), (cb[0][:8], cb[1]) if cb else None, Hb.said(LOST), n_pr, len(L.lines('PAYREG')), len(L.lines('SUCCEED'))))
    # ---- LR5-y: a device follows the ledger's word, not the earliest time
    D6 = Node('LD6', 13, pay=['--pay-signers', L.signers(False)], pre=O.device); ENG.append(D6)
    h6 = [own(D6, 'succeed ' + keep_hex(Ha, 'succ', sa)), own(D6, 'succeed ' + keep_hex(Hb, 'succ', sb)), own(D6, 'succeed ' + keep_hex(Hc, 'succ', sc)), own(D6, 'succeed-ledger ' + wfa)]
    pb = pair(Hb, D6, 'ld6'); pa = pair(Ha, D6, 'ld6')
    check('LR5-y', h6[:3] == ['ok'] * 3 and h6[3].startswith('ok ') and not pb.get('ok') and pa.get('ok'), 'D6 %s; Hb\'s pairing (the earliest SUCCEED) %s; Ha\'s (the ledger\'s word) %s' % (h6, pb, pa))
    for n in (Ha, Hb, Hc, D6): n.stop()

class TwoIntakes:   # one ledger, two signers (threshold 1), two intakes in two folders; the epoch made from both intakes' lines
    def __init__(s, tag, p1, p2):   # NAMED SHORTCUT: the run of 19.6 over several intakes (the late path, `gather`) is not what is used: one
        # signer's `epoch` over both files' lines merged in the order of registration (time, then intake 1 before 2), the state put in both
        s.tag, s.add, s.ports = tag, 0, (p1, p2); s.d = [Fp(tag + '-1'), Fp(tag + '-2')]; s.p = [None, None]; s.n_out = 0; s.states = {}
        for d in s.d: os.makedirs(d, exist_ok=True)
        s.sign = [Fp(tag + '-sign-1.key'), Fp(tag + '-sign-2.key')]; s.open = [Fp(tag + '-open-1.key'), Fp(tag + '-open-2.key')]; s.key, s.intake = [], []
        for i in (0, 1):
            k = re.search(r'([0-9a-f]{64})', led('keygen', s.sign[i]).stdout); led('keygen', s.open[i]); x = re.search(r'([0-9a-f]{64})', led('xpub', s.open[i]).stdout)
            s.key.append(k.group(1) if k else ''); s.intake.append(x.group(1) if x else '')
        s.cluster, s.pool, s.dist = (hashlib.blake2b(('test_pay2 %s %s' % (tag, w)).encode(), digest_size=32).digest() for w in ('cluster', 'pool', 'dist'))
        s.net = R.Net(s.cluster, s.pool, s.dist); s.addr = ['127.0.0.1:%d' % p for p in s.ports]
        j = {'format': 1, 'note': 'test_pay2.py: TEST values, two intakes', 'network': {'cluster': s.cluster.hex(), 'pool': s.pool.hex(), 'dist': s.dist.hex()}, 'lab': {'credit': True}, 'ledger': {'succeed_first': True},
             'signers': {'threshold': 1, 'list': [{'key': s.key[i], 'intake': s.intake[i], 'addresses': ''} for i in (0, 1)]}, 'parameters_version': 0,
             'economy': {'stake': None, 'welcome_allowance': None, 'vesting': None, 'penalties': None, 'company_share': None, 'company_start_balance': None, 'transfer': None}}
        s.rules = os.path.join(s.d[0], 'rules.json')
        for d in s.d: json.dump(j, open(os.path.join(d, 'rules.json'), 'w'), indent=1)
        s.sfile = Fp(tag + '-signers.txt'); open(s.sfile, 'w', newline='\n').write(led('signers', s.rules).stdout)
    def direct(s, i): return ['--pay-signers', s.sfile, '--pay-intake-direct', '%s,%s' % (s.addr[i], s.intake[i])]
    def clock(s): return int(time.time()) + s.add
    def epoch(s): return s.clock() // DAY
    def lines(s, i, kind=None, e=None): return [l for l in rd(os.path.join(s.d[i], str(e if e is not None else s.epoch()), 'statements.txt')).splitlines() if ' ' in l and not l.startswith('epoch') and (kind is None or l.split(' ')[1] == kind)]
    def start(s):
        s.n_out += 1
        for i in (0, 1):
            out = Fp('%s-intake%d-%d.out' % (s.tag, i + 1, s.n_out)); s.p[i] = start([LED, 'intake', s.d[i], '--listen', s.addr[i], '--open', s.open[i], '--sign', s.sign[i], '--test-clock-add', str(s.add)], out)
            wait(lambda: 'listening' in rd(out), 10, 0.1)
        return s
    def stop(s):
        for i in (0, 1):
            try: s.p[i].kill(); s.p[i].wait(5)
            except Exception: pass
    def log(s, i): return ''.join(rd(Fp('%s-intake%d-%d.out' % (s.tag, i + 1, k))) for k in range(1, s.n_out + 1))
    def put(s, i, plain):
        eph = os.urandom(32); sealed = R.seal(bytes.fromhex(s.intake[i]), plain, eph)
        try:
            c = socket.create_connection(('127.0.0.1', s.ports[i]), timeout=10); c.sendall(b'DNIK1' + len(sealed).to_bytes(4, 'little') + sealed); b = b''
            while True:
                d = c.recv(65536)
                if not d: break
                b += d
            c.close()
        except OSError: return -1, b''
        if len(b) < 10 or b[:5] != b'DNIA1' or b[5] != 0: return -2, b''
        return 0, (R.seal_open(eph, b[10:]) or b'')
    def next_day(s, nodes=()):
        e = s.epoch(); s.stop(); ind = Fp('%s-merged-%d' % (s.tag, e)); os.makedirs(ind, exist_ok=True); m = []
        for i in (0, 1):
            for l in s.lines(i, None, e): m.append((int(l.split(' ')[0]), i, l))
        open(os.path.join(ind, 'statements.txt'), 'w', newline='\n').write('epoch %d\n' % e + ''.join(l + '\n' for _, _, l in sorted(m)))
        shutil.copyfile(s.rules, os.path.join(ind, 'rules.json')); prev = os.path.join(s.d[0], 'state.bin')
        if os.path.exists(prev): shutil.copyfile(prev, os.path.join(ind, 'prev.state'))
        od = Fp('%s-epoch-%d' % (s.tag, e)); r = led('epoch', ind, od, '--sign', s.sign[0]); st = os.path.join(od, 'state.bin')
        if r.returncode != 0 or not os.path.exists(st): raise RuntimeError('%s: the epoch %d was not made: %s' % (s.tag, e, (r.stderr or r.stdout)[-300:]))
        s.states[e] = st
        for d in s.d: tmp = os.path.join(d, 'state.tmp'); shutil.copyfile(st, tmp); os.replace(tmp, os.path.join(d, 'state.bin'))
        s.add += DAY; s.start()
        for n in nodes:
            if n.on(): ctl(n.ctl, 'dir pay test-clock %d' % s.add)
        return e, rd(os.path.join(od, 'summary.txt'))
def lq3_chain():
    T = TwoIntakes('llq3', LEDP + 3, LEDP + 4).start(); O = Old(T, 'lq3 O3'); ro = back_of(T.put(0, R.payreg_kind1(O.seed, T.net, O.payee, O.orec, T.clock()))[1]); T.next_day()
    na, nb, nc = okey(14), okey(15), okey(16); sa, sb, sc = O.succ(na, 100), O.succ(nb, 300), O.succ(nc, 50)
    Qa = Node('QA', 14, owner=owner_key(14), pay=T.direct(0), pre=hold_succ([sa])); ENG.append(Qa); ta, _ = wait(lambda: succown(Qa, O) is not None, 90)
    Qb = Node('QB', 15, owner=owner_key(15), pay=T.direct(1), pre=hold_succ([sb])); ENG.append(Qb); tb, _ = wait(lambda: succown(Qb, O) is not None, 90)
    la, lb = len(T.lines(0, 'SUCCEED')), len(T.lines(1, 'SUCCEED')); ca, cb0 = succown(Qa, O), succown(Qb, O)
    e, summ = T.next_day([Qa, Qb]); ph, pf = paya_hex(T, O.payee, T.states[e]); ck = led('check', T.rules, pf); m = re.search(r'owner key ([0-9a-f]{64})', ck.stdout + ck.stderr)
    Qa.ask(); sqa = Qa.ps()
    check('LQ3', ro[:2] == ('back', 1) and ta is not None and tb is not None and la == 1 and lb == 1 and ca == (na, '1') and cb0 == (nb, '1') and m is not None and m.group(1) == na and word(sqa, 'registered') == '1',
          'O3 registered %s; Qa\'s SUCCEED through intake 1 answered after %s s, Qb\'s (the earlier by its time) through intake 2 after %s s; SUCCEED lines %d and %d; both BACK (succown %s, %s); the epoch %d from the merged lines (NAMED SHORTCUT: one signer\'s run over both files); the root names as the payee\'s owner key %s (Qa\'s %s); Qa `%s`' % (
              ro, ta, tb, la, lb, ca and ca[1], cb0 and cb0[1], e, (m.group(1)[:8] if m else ck.stdout[-80:]), (m.group(1) == na) if m else False, sqa[:70]))
    # ---- LQ3-b: the loser asks again after the close (an hour's wait cut by a restart): refusal 5 at intake 2, no PAYREG; a third after the close
    n_pr = len(T.lines(1, 'PAYREG')) + len(T.lines(0, 'PAYREG')); Qb.restart(T.add); tl, _ = wait(lambda: succown(Qb, O) == (nb, '2'), 60); Qb.ask(); time.sleep(10.0)
    Qc = Node('QC', 16, owner=owner_key(16), pay=T.direct(1), pre=hold_succ([sc])); ENG.append(Qc); tq, _ = wait(lambda: succown(Qc, O) is not None, 90)
    n_pr2 = len(T.lines(1, 'PAYREG')) + len(T.lines(0, 'PAYREG'))
    check('LQ3-b', tl is not None and Qb.said(LOST) == 1 and tq is not None and succown(Qc, O) == (nc, '2') and n_pr2 == n_pr and not T.lines(1, 'SUCCEED') and 'refusal 5' in Qb.log() + Qc.log(),
          'Qb started again (its hour\'s gate cut): succown "Nb, 2" after %s s, lost said %d; Qc through intake 2 after the close: succown %s after %s s; PAYREG lines of the day %d -> %d; SUCCEED lines at intake 2 %d' % (
              tl, Qb.said(LOST), succown(Qc, O) and succown(Qc, O)[1], tq, n_pr, n_pr2, len(T.lines(1, 'SUCCEED'))))
    # ---- LQ3-y: the device follows the registration's order, not the earliest time
    wfa = Qa.owner_file('succledger-%s.paya' % O.pub.hex()); wait(lambda: os.path.exists(wfa), 20)
    D7 = Node('QD7', 17, pay=['--pay-signers', T.sfile], pre=O.device); ENG.append(D7)
    h7 = [own(D7, 'succeed ' + keep_hex(Qa, 'succ', sa)), own(D7, 'succeed ' + keep_hex(Qb, 'succ', sb)), own(D7, 'succeed-ledger ' + wfa)]; pb = pair(Qb, D7, 'qd7'); pa = pair(Qa, D7, 'qd7')
    check('LQ3-y', h7[:2] == ['ok', 'ok'] and h7[2].startswith('ok ') and not pb.get('ok') and pa.get('ok'), 'D7 %s; Qb\'s pairing (the earliest SUCCEED) %s; Qa\'s (registered first) %s' % (h7, pb, pa))
    for n in (Qa, Qb, Qc, D7): n.stop()

# ==== kinds and ties: rows 346, 355, 356, 357, 368 ===================================================================================
MODELK = 'c7' * 16
def door_srv(port):   # a member's door: accepts and closes (the swarm's cards and routes need no block server behind it)
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(('127.0.0.1', port)); ls.listen(4)
    def run():
        while True:
            try: c, _ = ls.accept()
            except OSError: return
            try: time.sleep(1.0)
            finally: c.close()
    threading.Thread(target=run, daemon=True).start(); return ls
def hand(door):   # a member's hand-over card made by mt-card (test_dirblock.py's): block 0-15 of this test's model, field 11 the door
    def mk(n):
        os.makedirs(Fp(n.tag + '-own'), exist_ok=True); out = os.path.join(Fp(n.tag + '-own'), '0-15.card'); tmp = out + '.tmp'
        f = {'model': MODELK, 'split': 0, 'last': 15, 'width': 4096, 'kind': 'cpu-test', 'free': 2, 'jd': 0, 'addr': '127.0.0.1:%d' % door, 'version': 95, 'ttl': 3600, 'seq': int(time.time() * 1000)}
        r = card('make', n.key, tmp, 0, *['%s=%s' % kv for kv in f.items()])
        if r.returncode == 0: os.replace(tmp, out)
    return mk
def ties_of(L, e=None):   # the epoch's KEYTIE lines: (kind, device hex, tied hex, epoch, the statement)
    v = []
    for l in L.lines('KEYTIE', e):
        try: b = bytes.fromhex(l.split(' ')[2])
        except ValueError: continue
        if len(b) == 210: v.append((b[5], b[6:38].hex(), b[38:70].hex(), int.from_bytes(b[70:74], 'little'), b))
    return v
def conf(n): s = n.ps(); return max(num(s, 'confirming'), 0) + max(num(s, 'credits'), 0)
def ccl(n, e): return next((l for l in n.pay('counts').splitlines() if l.startswith('COUNTS epoch=%d ' % e)), '')
def kt_chain():
    LK = Ledger('lkt', LEDP + 6, fmt=5, earn=True); POOL = Old(LK, 'kt pool')
    LK.rules_set(pool__ties=True, pool__asked_counts=True, pool__account=POOL.payee.hex(), pool__relay_micro_per_gb=4000000000, pool__relay_cap_micro=50000000,
                 pool__dir_micro_per_mb=4000000000, pool__dir_cap_micro=50000000).start()   # (TEST rates and caps: decision 297, none is the economy's)
    rp = POOL.register(); LK.by_hand([('LABCREDIT', R.labcredit(POOL.payee, 10 ** 12, 1).hex())]); LK.next_day()
    def kp(tag, work=True, kinds=True, tickets=True): return LK.direct() + (['--pay-work', Fp(tag + '-work')] if work else []) + (['--pay-kinds'] if kinds else []) + (['--pay-tickets', '1000000,2'] if tickets else [])
    natbox(95, 'apdm', 'apdf', 1, 0); natbox(96, 'apdm', 'apdf', 1, 0); time.sleep(1.0); door_srv(DOOR1); door_srv(DOOR2)
    DHTB = 45404; start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTB, DHTB + 1, DHTB + 2)], Fp('dht-block.out')); time.sleep(0.7)   # P997m: the block's own fake DHT (Hd, M1, M2): the members' relay offers are announced there alone, so H1 and H2 (on DHTP, `--relay` R) never find them as relays and their kind 2 counts stay R's
    Rl = Node('KR', 0, owner=owner_key(26), relay=True, pay=kp('KR'))
    rl = ['--relay', '127.0.0.1:%d' % RELAYP]
    H1 = Node('KH1', 0, owner=owner_key(27), inner=(95, 2, 0), more=rl, pay=kp('KH1')); H2 = Node('KH2', 0, owner=owner_key(28), inner=(96, 2, 1), more=rl, pay=kp('KH2'))
    M1 = Node('KM1', 20, owner=owner_key(20), more=['--dir-own', Fp('KM1-own'), '--open-ports', str(DOOR1)], pay=kp('KM1'), pre=hand(DOOR1), dht=DHTB, offer=True)   # P997m: the relay offer on (its PROVED is what lets the core announce), on the block's DHT
    M2 = Node('KM2', 21, owner=owner_key(21), more=['--dir-own', Fp('KM2-own'), '--open-ports', str(DOOR2)], pay=kp('KM2'), pre=hand(DOOR2), dht=DHTB, offer=True)   # P997m: as M1
    Hd = Node('KHD', 22, owner=owner_key(22), more=['--dir-cards', Fp('KHD-cards')], pay=kp('KHD'), dht=DHTB)   # P997m: the head on the block's DHT (its offer off, as test_dirblock.py's head)
    KX = Node('KX', 23, owner=owner_key(23), pay=['--pay-signers', LK.signers(False), '--pay-kinds']); KY = Node('KY', 24, owner=owner_key(24), pay=['--pay-signers', LK.signers(False)])   # P997m: owners, or every `dir pay` line is "this computer has no owner" (economy-protocol-spec 15.6); a signers file and no path to the intake, so neither registers (the six PAYREG lines stay ALL's)
    ALL = [Rl, H1, H2, M1, M2, Hd]; ENG.extend(ALL)
    # ---- WK-I33: the lines with the option's needs missing; the start line
    rx, ry = KX.pay('kinds asked').strip(), KY.pay('kinds asked').strip(); KX.stop(); KY.stop()
    START = 'PAY: --pay-kinds with --pay-work: this computer signs and keeps its own counts as the asker'
    tr, _ = wait(lambda: len(LK.lines('PAYREG')) >= 6, 240, 1.0)   # P997m: no epoch here (and its asks gone): the credits go in the PAYREGs' own epoch below, so the first root that proves each payee holds them; a TREQ before that is refused 9 (too few credits) and the node waits 3600 s (mt-node.cpp wk_treq_refused)
    LK.by_hand([('LABCREDIT', R.labcredit(bytes.fromhex(n.payee()), 50000000, 1).hex()) for n in ALL if len(n.payee()) == 64]); e_cr, _ = LK.next_day(ALL)
    for n in ALL: n.ask()
    tq, _ = wait(lambda: len(LK.lines('TREQ')) >= 6, 240, 1.0); e3 = LK.epoch()
    check('WK-I33', rp[:2] == ('back', 1) and rx == 'err pay kinds: no work folder' and ry == 'err pay kinds: not on' and all(n.said(START) == 1 for n in (Rl, H1, Hd)) and tr is not None,
          '`dir pay kinds asked` with --pay-kinds and no work folder "%s", with neither "%s"; the start line said by R, H1, Hd %s; six PAYREG lines after %s s; six TREQ lines (the book, 23.2) after %s s' % (
              rx, ry, [n.said(START) for n in (Rl, H1, Hd)], tr, tq))
    # ---- the work day (epoch e3): the two homes meet through the relay; the head wants the block
    f = ipair(H1, H2); wants = ctl(Hd.ctl, 'dir want %s 0 15' % MODELK).strip(); t_w0 = time.time()
    t_k2, _ = wait(lambda: num(H1.kasked(), 'relay-channels') >= 1, 240, 1.0); t_k2c = time.time()
    t_k2s, _ = wait(lambda: num(H1.kasked(), 'signed') >= 1, 120, 1.0); d_k2 = round(time.time() - t_k2c, 1)
    t_rt, _ = wait(lambda: num(Rl.kasked(), 'ties-taken') >= 1, 240, 1.0)
    t_d0, _ = wait(lambda: num(Hd.kasked(), 'directory-channels') >= 1, 240, 1.0); t_dc = time.time()
    t_d1, _ = wait(lambda: num(Hd.kasked(), 'signed') >= 1, 780, 2.0); d_k4 = round(time.time() - t_dc, 1)
    t_dt, _ = wait(lambda: num(Hd.kasked(), 'ties-taken') >= 1, 150, 1.0)
    time.sleep(60.0); kr, k1, k2, kd, km1, km2 = Rl.kasked(), H1.kasked(), H2.kasked(), Hd.kasked(), M1.kasked(), M2.kasked()
    kdl = [l for l in Hd.pay('kinds directory').splitlines() if l.startswith('KDIR ')]; ans_in = sum(max(num(l, 'ans-in'), 0) for l in kdl); push_in = sum(max(num(l, 'pushed-in'), 0) for l in kdl)
    ties = ties_of(LK, e3); trl = [t for t in ties if t[0] == 1 and t[1] == Rl.dev]; dseed = bytes.fromhex((rd(os.path.join(Hd.d, 'day.key')).split() or ['00' * 32])[0][:64]); dpub = R.ed_pub(dseed).hex()
    tdy = [t for t in ties if t[0] == 2 and t[1] == Hd.dev]; wc1 = os.listdir(os.path.join(Fp('KH1-work'), 'counts', str(e3))) if os.path.isdir(os.path.join(Fp('KH1-work'), 'counts', str(e3))) else []
    if 'kinds' in ONLY:
        check('WK-K1', f.get('ok') and t_rt is not None and num(kr, 'ties-sent') == 1 and num(kr, 'ties-taken') == 1 and len(trl) == 1 and trl[0][2] == Rl.link and trl[0][3] == e3,
              'the two homes through the relay %s; R\'s KEYTIE taken after %s s; `%s`; its statements of the day: kind 1, device R\'s, key R\'s link key %s, epoch %s; minutes later still one (once an epoch)' % (
                  f, t_rt, kr, len(trl) == 1 and trl[0][2] == Rl.link, trl[0][3] if trl else None))
        check('WK-K2', wants.startswith('ok') and t_dt is not None and num(kd, 'ties-sent') == 1 and len(tdy) == 1 and tdy[0][2] == dpub,
              '`dir want` "%s"; Hd\'s day key tied after %s s once a count under it was signed: `%s`; the statement names the key in D\\day.key %s' % (wants[:40], t_dt, kd, len(tdy) == 1 and tdy[0][2] == dpub))
        check('WK-I35', t_k2 is not None and t_k2s is not None and 50 <= d_k2 <= 90 and num(k1, 'kept') >= 1 and 1 <= len([x for x in wc1 if x.endswith('.wc')]) <= num(k1, 'relay-channels') and num(k2, 'relay-channels') >= 1,
              'H1\'s first relay channel after %s s, its first count signed %s s after the channel (the 60 s clock); H1 `%s`; .wc files of the epoch %d; H2 `%s`' % (t_k2, d_k2, k1, len(wc1), k2))
        check('WK-I35d', t_d0 is not None and t_d1 is not None and 540 <= d_k4 <= 720 and num(km1, 'directory-channels') >= 1 and num(km2, 'directory-channels') >= 1,
              'Hd\'s first directory channel after %s s, its first count signed %s s after it (the 600 s clock); M1 `%s`; M2 `%s`' % (t_d0, d_k4, km1, km2))
        check('WK-I34', len(kdl) >= 1 and 0 < num(kd, 'directory-bytes') <= ans_in and (push_in == 0 or num(kd, 'directory-bytes') < ans_in + push_in),
              'Hd\'s KDIR lines %d: asked answers received %d bytes, pushed %d; KASKED directory-bytes %d (the asked bytes alone; the sums run since the start, the channels since the epoch)' % (len(kdl), ans_in, push_in, num(kd, 'directory-bytes')))
    # ---- LR1, this test's half: the node's tie again, this test's own ties, another device's tie of the head's day key
    rr = back_of(LK.put(trl[0][4])[1]) if trl else None
    ta_s, tb_s, rsk = (hashlib.blake2b(b'test_pay2 tie device ' + w, digest_size=32).digest() for w in (b'a', b'b', b'relay'))
    k1a = R.keytie_relay13(ta_s, rsk, bytes.fromhex(LK.intake), LK.net, e3, LK.clock()); b1, b1r = back_of(LK.put(k1a)[1]), back_of(LK.put(k1a)[1])
    b1o = back_of(LK.put(R.keytie_relay13(tb_s, rsk, bytes.fromhex(LK.intake), LK.net, e3, LK.clock()))[1]); bdo = back_of(LK.put(R.keytie_day13(tb_s, dseed, LK.net, e3, LK.clock()))[1])
    n_kt = len(ties_of(LK, e3))
    # ---- the day's end: the counts of e3 signed final, carried by bundles; the run of e3 counts the ties
    s_before = {n.tag: num(n.kasked(), 'signed') for n in (H1, Hd)}; e3m, sum3 = LK.next_day(ALL); time.sleep(30.0)
    s_after = {n.tag: num(n.kasked(), 'signed') for n in (H1, Hd)}; base = {n.tag: conf(n) for n in (Rl, H1, M1, M2, Hd)}
    for n in (H1, H2, M1, M2, Hd): ctl(n.ctl, 'dir pay test-clock %d' % (LK.add + 22300))
    tbn, _ = wait(lambda: num(ccl(H1, e3), 'accepted') >= 1 and num(ccl(Hd, e3), 'accepted') >= 1, 300, 2.0); c1, cd = ccl(H1, e3), ccl(Hd, e3)
    for n in (H1, H2, M1, M2, Hd): ctl(n.ctl, 'dir pay test-clock %d' % LK.add)
    mt = re.search(r'ties \(section 23\.1\): (\d+) taken, (\d+) repeats, (\d+) refused', sum3)
    if 'kinds' in ONLY:
        check('WK-I36e', e3m == e3 and s_after['KH1'] >= s_before['KH1'] and s_after['KHD'] >= s_before['KHD'] and tbn is not None and word(c1, 'state') in ('done', 'accepted', 'sending', 'waiting'),
              'the epoch %d closed: signed at H1 %s -> %s, at Hd %s -> %s, unsigned left %d; with the clock past the wait the counts of the day accepted after %s s: H1 `%s`, Hd `%s`' % (
                  e3m, s_before['KH1'], s_after['KH1'], s_before['KHD'], s_after['KHD'], num(H1.kasked(), 'unsigned'), tbn, c1[-80:], cd[-80:]))
    if 'ties' in ONLY:
        check('LR1', rr == ('back', 0, e3) and b1 == ('back', 1, e3) and b1r == ('back', 0, e3) and b1o == ('no', 1, 4) and bdo == ('no', 1, 4) and mt is not None and int(mt.group(1)) == n_kt and n_kt >= 3,
              'R\'s tie put again %s; this test\'s kind 1 tie %s, again %s, another device\'s tie of the same key %s; another device\'s tie of Hd\'s day key %s; KEYTIE lines of the day %d; the summary "%s"' % (
                  rr, b1, b1r, b1o, bdo, n_kt, mt.group(0) if mt else sum3[:160]))
    # ---- LR2 and LR3: a day after the bundles, the run pays the asker's counts from the pool
    e4m, sum4 = LK.next_day(ALL)
    for n in (Rl, H1, M1, M2, Hd): n.ask()
    pay = re.search(r"the asker's counts \(section 23\.2\): (\d+) met, (\d+) paid (\d+) millionths from the pool, (\d+) waiting one close for a tie, (\d+) dropped", sum4)
    now = {n.tag: conf(n) for n in (Rl, H1, M1, M2, Hd)}
    if 'ties' in ONLY:
        check('LR2', pay is not None and int(pay.group(2)) >= 1 and now['KR'] > base['KR'] and now['KH1'] <= base['KH1'],
              'the run of epoch %d: "%s"; R\'s credits and credits being confirmed %d -> %d (paid by its kind 1 tie at the TEST rate); H1\'s (the asker\'s) %d -> %d' % (e4m, pay.group(0) if pay else sum4[:200], base['KR'], now['KR'], base['KH1'], now['KH1']))
        check('LR3', pay is not None and now['KM1'] > base['KM1'] and now['KM2'] > base['KM2'],
              'the same run: M1 %d -> %d, M2 %d -> %d (the head\'s counts under its day key and the members\' under their device keys, each worker found in the book); Hd %d -> %d (shown: a worker by its day tie when a member asked it)' % (
                  base['KM1'], now['KM1'], base['KM2'], now['KM2'], base['KHD'], now['KHD']))
    for n in ALL: n.stop()

# ==== pages: row 362 =================================================================================================================
def pages_chain():
    LP = Ledger('lpg', LEDP + 7, fmt=5, earn=True, ledger__answer_params=True, tickets__denied_list=True, tickets__denied_pages=True, ledger__meta_params=True).start()
    P = Old(LP, 'pages payee'); rp = P.register(); LP.by_hand([('LABCREDIT', R.labcredit(P.payee, 10000000, 1).hex())]); LP.next_day()
    def home(tag, i, carry=True): return Node(tag, i, owner=owner_key(i), pay=LP.direct() + ['--pay-work', Fp(tag + '-work'), '--pay-answers10'] + (['--pay-pages-carry'] if carry else []))
    A, B, C, N, B2 = home('PA', 30), home('PB', 31), home('PC', 32, False), home('PN', 33), home('PB2', 34); ALL = [A, B, C, N, B2]; ENG.extend(ALL)
    tr, _ = wait(lambda: len(LP.lines('PAYREG')) >= 5, 120, 1.0)
    hs = hashlib.blake2b(b'test_pay2 the head removed', digest_size=32).digest(); f13 = R.f13(P.seed, R.ed_pub(hs)); treqs = []; tb = []
    for k in range(9):
        q = R.treq(P.seed, hs, LP.net, P.payee, f13, 256, 1, R.x_pub(os.urandom(32)), LP.clock()); treqs.append(q); tb.append(LP.put(q)[0])
    rv = back_of(LP.put(R.revoke(P.seed, R.ed_pub(hs), LP.clock() - 60))[1]); nt, nr = len(LP.lines('TREQ')), len(LP.lines('REVOKE'))
    ids = sorted(R.ticket_id(LP.net, q, i) for q in treqs for i in range(256)); lst = [(x, 2) for x in ids]
    def pages_for(e): return R.denied_pages10(e, lst)
    def put_pages(n, e, which):
        for i in which: wbin(os.path.join(Fp(n.tag + '-work'), 'denied-pages', str(e), '%d.pg' % i), pages_for(e)[i])
    def dn_ids(n): return [l for l in rd(os.path.join(Fp(n.tag + '-work'), 'denied.txt')).splitlines() if l and not l.startswith('#')]
    e1, _ = LP.next_day(ALL)
    # ---- PG-H: B waits for page 0 of e1 and asks C (no answer); a new head inside that question
    put_pages(B, e1, (1, 2)); B.ask(); db1 = B.denied(); e2, _ = LP.next_day(ALL); put_pages(B, e2, (1, 2))
    fc = fpair(B, C); tq, _ = wait(lambda: num(B.carry(), 'asked') >= 1, 60, 0.2); B.pay('ask'); time.sleep(25.0); cb = B.carry(); db2 = B.denied()
    check('PG-H', word(db1, 'epoch') == str(e1) and num(db1, 'total') == len(ids) and num(db1, 'pages') == 3 and fc.get('ok') and tq is not None and num(cb, 'asked') == 2 and num(cb, 'late') == 1 and num(cb, 'got') == 0 and word(db2, 'epoch') == str(e2)
          and not os.path.exists(os.path.join(Fp('PC-work'), 'denied-pages', str(e2), '0.pg')),
          'TREQ lines %d (refusals at the intake %s), REVOKE %s (%d line); B held the head of epoch %d: `%s`; the friendship with C %s; B asked C after %s s; a new head (epoch %d) taken inside that question: 25 s on `%s`, `%s` (asked=2 late=1 wanted: the first question ended at the new head, the second late)' % (
              nt, [x for x in tb if x != 0], rv, nr, e1, db1, fc, tq, e2, cb, db2))
    # ---- PG-S: the server's list
    put_pages(A, e2, (0, 1, 2)); A.ask(); ts, _ = wait(lambda: word(A.denied(), 'state') == 'ok', 60, 1.0); da = A.denied()
    for n in (C, N, B2): n.ask()
    check('PG-S', ts is not None and num(da, 'total') == len(ids) and len(dn_ids(A)) == len(ids), 'A with the three page files of epoch %d: `%s` after %s s; denied.txt %d id line(s) of %d' % (e2, da, ts, len(dn_ids(A)), len(ids)))
    # ---- PG-N: not held
    fn = fpair(B, N); tn, _ = wait(lambda: num(B.carry(), 'none') >= 1, 40, 0.5); cbn, cn = B.carry(), N.carry()
    check('PG-N', fn.get('ok') and tn is not None and num(cbn, 'got') == 0 and num(cn, 'refused') >= 1, 'the friendship with N %s; B `%s` after %s s; N `%s`' % (fn, cbn, tn, cn))
    # ---- PG-X: an answer of no open question
    st0 = num(B.carry(), 'stray'); body = os.urandom(8) + (0).to_bytes(4, 'little') + bytes([1, 0, 0]); rx = ctl(N.ctl, 'dir owner test-frame 7b %s' % body.hex()).strip()
    tx, _ = wait(lambda: num(B.carry(), 'stray') > st0, 15, 0.5)
    check('PG-X', rx.startswith('ok ') and tx is not None and not os.path.exists(os.path.join(Fp('PB-work'), 'denied-pages', str(e2), '0.pg')), 'N\'s test frame 0x7B "%s"; B\'s stray %d -> %d after %s s; no page written' % (rx, st0, num(B.carry(), 'stray'), tx))
    # ---- PG-G: the page got from A, checked alone, written; the list whole
    fa = fpair(B, A); tg, _ = wait(lambda: word(B.denied(), 'state') == 'ok', 60, 0.5); bd = os.path.join(Fp('PB-work'), 'denied-pages', str(e2))
    proof = R.tree(pages_for(e2), 0)[1]; same = rdb(os.path.join(bd, '0.pg')) == pages_for(e2)[0] and rdb(os.path.join(bd, '0.proof')) == proof; cbg, cag = B.carry(), A.carry()
    check('PG-G', fa.get('ok') and tg is not None and num(cbg, 'got') == 1 and same and len(dn_ids(B)) == len(ids) and num(cag, 'served') >= 1,
          'the friendship with A %s; B whole after %s s: `%s`; 0.pg and 0.proof this test\'s own bytes %s; denied.txt %d id line(s); A `%s`' % (fa, tg, cbg, same, len(dn_ids(B)), cag))
    # ---- PG-P: the server's pace by one asker (WK-I40)
    fb = fpair(B2, A); b2d = os.path.join(Fp('PB2-work'), 'denied-pages', str(e2)); tp, _ = wait(lambda: num(B2.carry(), 'asked') >= 1, 90, 0.2); time.sleep(30.0); c2, ca2 = B2.carry(), A.carry(); got = num(c2, 'got')   # P997m: the 30 s from B2's first question, not from the pairing (the friend's session came up 31 s after it on 12 Dec: a friend is met every 30 s while the program looks)
    mt = sorted(os.path.getmtime(os.path.join(b2d, '%d.pg' % i)) for i in range(3) if os.path.exists(os.path.join(b2d, '%d.pg' % i)))
    gaps_ok = all(b - a >= 1.9 for a, b in zip(mt, mt[1:])); a20 = num(c2, 'asked'); time.sleep(20.0); a40 = num(B2.carry(), 'asked')
    paced = (got >= 2 and gaps_ok) or (got == 1 and num(c2, 'busy') == 1 and num(ca2, 'busied') >= 1 and a40 == a20)
    check('PG-P', fb.get('ok') and tp is not None and paced, 'B2 with A its only session, its first question after %s s, 30 s on: `%s`; A `%s`; the page files\' times %s apart; asked %d then %d 20 s later (one page an asker each 2 s; the asker\'s 1 s gap meets it: see pay.md)' % (   # P997m: the wait for the first question named and judged
        tp, c2, ca2, [round(b - a, 1) for a, b in zip(mt, mt[1:])], a20, a40))   # P997m: tp in the line
    # ---- PG-I39: without the option
    rc = C.pay('denied carry').strip(); cdir = os.path.join(Fp('PC-work'), 'denied-pages', str(e2)); cfiles = os.listdir(cdir) if os.path.isdir(cdir) else []
    check('PG-I39', rc == 'err pay denied carry: not on' and C.said('PAY: --pay-pages-carry') == 0 and not cfiles and word(C.denied(), 'state') == 'waiting',
          'C `dir pay denied carry` "%s"; its carrier line said %d; its page folder of epoch %d holds %s; `%s` (it reads the head, carries nothing: 0x7A and 0x7B unknown, PG-H\'s late)' % (rc, C.said('PAY: --pay-pages-carry'), e2, cfiles, C.denied()))
    for n in ALL: n.stop()

# ==== the run ========================================================================================================================
def ledger_round():
    m = re.search(r'-l(\d+)', os.path.basename(LED)); return int(m.group(1)) if m else 99
ST = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=300).stdout
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], Fp('dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], Fp('stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], Fp('stun2.out'))
time.sleep(0.7)
try:
    threading.Thread(target=engine, daemon=True).start()
    def guard(fn, name, *a):
        try: return fn(*a)
        except Exception as e: check(name, False, 'the test itself failed: %r' % (e,)); return None
    lr = ledger_round()
    if 'suc' in ONLY:
        if 'M986b' not in ST or lr < 12: skip('suc', 'the node names no M986b in its selftest, or the ledger %s is before round L12' % os.path.basename(LED))
        else: guard(suc_chain, 'SUC')
    if 'succeed2' in ONLY:
        if 'M986b' not in ST or lr < 13: skip('succeed2', 'the node names no M986b, or the ledger %s is before round L13 (refusal 5 made whole, 23.3)' % os.path.basename(LED))
        else: guard(lr5_chain, 'LR5'); guard(lq3_chain, 'LQ3')
    if ONLY & {'kinds', 'ties'}:
        if 'M986' not in ST or lr < 13: skip('kinds,ties', 'the node names no M986, or the ledger %s is before round L13' % os.path.basename(LED))
        else: guard(kt_chain, 'KINDS-TIES')
    if 'pages' in ONLY:
        if 'M986b' not in ST or lr < 10: skip('pages', 'the node names no M986b, or the ledger %s is before round L10' % os.path.basename(LED))
        else: guard(pages_chain, 'PAGES')
except SystemExit: pass
finally:
    ENG_STOP = True
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('out: %s' % OUT, flush=True)
if AR.json: json.dump(RJ, open(AR.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
else: print('== %d of %d pass' % (k, len(RES)))
sys.exit(0 if RES and k == len(RES) else 1)
