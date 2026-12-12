# test_pay.py: the path between a node and the ledger of credits (docs/economy-protocol-spec.md section 15; mt-node v9.8s
# and dn-ledger l3; round 960 / L3, 9 Dec 2026). WRITTEN, NOT RUN: the owner's word of 9 Dec is build now, every trial at
# the end. On test_frcarry.py's frame: real nodes on loopback addresses, a fake DHT and STUN, the control port as the
# engine uses it. The ledger is tools/ledger's lab intake on 127.0.0.1, its epochs made by `dn-ledger epoch`.
#
#   python test_pay.py OUT/mt-node-v98s.exe --ledger-exe ../../ledger/out/dn-ledger-l3.exe [--only main,stale,...]
#
# The clock: an epoch is a day, and a test cannot wait one. The intake is started again with --test-clock-add (a named
# test switch) a day further each time an epoch is made, and each node's pay clock follows by `dir pay test-clock N`
# (under MTL_TEST alone). Nothing else of the nodes' time is touched.
#
# main    PY1  a home reaches the intake through another home that forwards; its PAYREG is in the epoch's file; after
#              the epoch, `status` says registered, the epoch, its address (the tool's own for its owner key)
#         PY2  its paired computer shows the same payee by its device key and field 13, and registered nothing
#         PY5  the lab's credit line, `send`, the BACK (`registered`), the next epoch: `applied`, the receiver's credits,
#              `balance` on both
#         PY6  the history's pages from the newest down, each on its event; a page out of order refused unasked
# stale   PY3  the intake started again on the epoch before: `stale`, the figures and the epoch stay
# lie     PY4  a forwarder that changes a byte (MTL_TEST_PAY_FWD_FLIP): its answer opens nothing, the next partner is
#              asked, no `stale` is said and the answer is taken
# down    PY7  the intake down: `waiting`; back within the hour: `registered`. With the hour as 8 seconds
#              (MTL_TEST_PAY_LIFE_S): `dead`
# replay  PY8  the same sealed SEND put to the intake twice by this test (the reference's own seal): BACK, then the
#              refusal 8; one line in the epoch's file. (The second half, a recorded answer handed to a node twice, has no
#              switch to hand it in: the node's self check covers the nonce; owed as a trial.)
# direct  PY9  the lab's shortcut alone (--pay-intake-direct, no partner): path=direct, registered after the epoch; a node
#              with no option: `err pay: not on`
# held    PY10 a hold set by hand (`dn-ledger hold`: no rule makes one yet): `status` says held-from-sending=1 hold=held,
#              `send` answers `err pay send: held`; a SEND of a held payee put to the intake by this test: refusal 14;
#              the held payee still receives
# fwd     PY11 a forwarder asked for an intake it does not know: status 1 each time; for its own intake 20 at once: 5
#              carried, the rest status 3
# recnew  PY12 a signed RECNEW put to the intake by this test: BACK; the next epoch takes a SUCCEED signed by the new
#              recovery key and refuses one by the old. (The home's own sending of it after `dir owner recnew` is owed:
#              it needs test_recnew_node.py's keys.)
# ---- round 977 (mt-node v9.8z; directory-spec 3b.13b), each outside the default list and with a ledger of round L9 or later:
# answers9   PY24 a home with none of the new options beside a ledger that sends the parameters: its lines, files and folders are
#                 v9.8y's (no `answers9=`, `dir pay evidence` not on, no denied.txt, no params, active.txt's lines, an evidence
#                 file never touched)
#            PY25 the same ledger, a home with --pay-answers9: params=EPOCH, rules.txt's active lines and the limit the ledger's,
#                 denied=0 and a denied.txt of its comment line; the same after a restart before any question
#            PY26 a ledger that sends neither, a home with --pay-answers9: params=-, active.txt's lines, the option's limit
# evidence   PY27 --pay-evidence: a record the ledger's own check refuses is answered with the refusal 1, its file renamed
#                 .ev.done, its line in EPOCH.evdone; a file whose hash fails is never sent
# fwdlarge   PY28 --pay-fwd-large on a home and on its forwarder: three kept counts in fewer than three bundles; PY28b with a
#                 forwarder that lacks the option: the home falls back and the three are accepted one a bundle
# ---- round 980 (mt-node v9.8zb; directory-spec 3b.13c), each outside the default list; WRITTEN, NOT RUN:
# answers10  PY29 a home with no new option beside a ledger of round L10 with the newer record of the run: no `answers10=`, the
#                 three new lines say `not on`, a denied-pages folder the test made is never touched
#            PY30 the same ledger, a home with --pay-answers10: answers10=1 meta2=1 pages=-, the parameters taken, stale 0; a home
#                 with it beside a ledger with the older record: meta2=0
#            PY31 a page file with no head held: `dir pay denied` says state=none, denied.txt is the answer's whole list
# kinds      PY32 --pay-kinds on a seeder with a store door and on a downloader that dialed `CARD store`: a piece told by
#                 `dir pay seeded` is signed, answered and kept as the seeder's file of kind 3; one byte more is refused
#            PY33 a seeder without the option: three sends, no answer, no file
# ---- round 982 (mt-node v9.8zc; directory-spec 3b.13d), outside the default list; WRITTEN, NOT RUN:
# named      PY34 `dir pay denied own`: `not on` with --pay-work alone, `ok` and no row with --pay-answers9 and no denied ticket;
#                 `dir pay denied` and the usage line as v9.8zb's
# ---- round 983 (mt-node v9.8zd; directory-spec 3b.13e), with `--only kinds` after PY32 and PY33; WRITTEN, NOT RUN:
# kinds      PY35 `dir pay kinds relay` and `dir pay kinds directory`: `not on` without --pay-kinds; with it the rows' form
#                 and `ok`, no address in a line, no file of the counting; `dir pay kinds` as round 980's
# recnewhome PY12h (PY12's home half) a signed RECNEW on the main chain's home by `dir owner recnew`: the home sends it to the
#                 ledger by itself after its next answer, once
# NOT WRITTEN, and why: PY8's second half (a recorded answer handed to a node twice) has no way in from a test: an answer reaches
# a node only as the reply to its own question in flight, under that question's reply key; a switch that hands one in would be a
# new test door into the pay path, which this round does not add.
import argparse, hashlib, json, os, re, shutil, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
HERE = os.path.dirname(os.path.abspath(__file__))
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--ledger-exe', default=os.path.join(HERE, '..', '..', 'ledger', 'out', 'dn-ledger-l3.exe'))
ap.add_argument('--only', default='main,stale,lie,down,replay,direct,held,fwd,recnew,check'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
AR = ap.parse_args()
ONLY = set(w for w in AR.only.split(',') if w)
WORDS = ['main', 'stale', 'lie', 'down', 'replay', 'direct', 'held', 'fwd', 'recnew', 'check', 'revoke', 'removed', 'rows', 'workoff', 'earn', 'tsq', 'answers9', 'evidence', 'fwdlarge', 'recnewhome', 'answers10', 'kinds', 'named']   # (round 982: named PY34, outside the default list)   # (round 980: answers10 PY29 PY30 PY31, kinds PY32 PY33, outside the default list)   # (round 965: revoke, PY-R1, outside the default list; round 969: removed PY14, rows PY15, outside it too; round 971: workoff PY16, earn PY17 PY18 PY20 PY21 PY22, tsq PY19, outside it too)
if ONLY - set(WORDS): sys.exit('--only takes %s: not %s' % (', '.join(WORDS), AR.only))
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); LED = os.path.abspath(AR.ledger_exe)
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'pay-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
sys.path.insert(0, os.path.join(os.path.dirname(LED), '..', 'ref')); sys.dont_write_bytecode = True
import econ_ref as R   # the ledger's Python reference: this test seals, signs and opens with it (no key of anybody: test seeds)
DHTP, STUNP, LEDP = 44401, 44410, 44420; HELLO_S = 6; DAY = 86400
procs = []; RES = []; RJ = {}; LOCK = threading.Lock()
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail):
    with LOCK: RES.append((name, bool(ok))); RJ[name] = {'ok': bool(ok), 'detail': str(detail)}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S), 'MTL_TEST_PAY_START_S': '3'})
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
def wait(pred, cap, step=0.3):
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
def okey(n):   # owner n's public key as hex, read from its OWNREC ("DNOK1" | the owner key | ...); never printed
    b = bytes.fromhex(open(owner_key(n) + '.ownrec').read().split()[0]); return b[5:37].hex()
def friends(path, devs):
    tmp = path + '.tmp'; open(tmp, 'w').write(''.join(d + '\n' for d in sorted(devs))); os.replace(tmp, path)
def pstat(line):
    d = dict(kv.split('=', 1) for kv in line.split()[1:] if '=' in kv); m = re.search(r' why=(.*?) tries_left=', line); d['why'] = (m.group(1) if m else '').replace('_', ' '); return d
def rd(f):
    try: return open(f, encoding='utf-8', errors='replace').read()
    except OSError: return ''

# ---- the lab's ledger: a folder, its two key files, its rules, the intake's process, its epochs
class Ledger:
    def __init__(s, tag, port, lab=True, fmt=None, earn=False):   # (round 969: fmt, the rules' credits_leaf_format; None: the key is not written; round 971: earn, tickets and work on with TEST values, the lab's penalty line)
        s.tag, s.port, s.d, s.add, s.p, s.n_out = tag, port, Fp(tag), 0, None, 0
        s.ticket = Fp(tag + '-ticket.key') if earn else None; s.tkey = ((re.search(r'([0-9a-f]{64})', led('keygen', s.ticket).stdout) or [None, ''])[1]) if earn else ''
        os.makedirs(s.d, exist_ok=True); s.sign, s.open = Fp(tag + '-sign.key'), Fp(tag + '-open.key')
        k = re.search(r'([0-9a-f]{64})', led('keygen', s.sign).stdout); led('keygen', s.open); x = re.search(r'([0-9a-f]{64})', led('xpub', s.open).stdout)
        s.key, s.intake = (k.group(1) if k else ''), (x.group(1) if x else '')
        s.cluster, s.pool, s.dist = (hashlib.blake2b(('test_pay %s %s' % (tag, w)).encode(), digest_size=32).digest() for w in ('cluster', 'pool', 'dist'))
        s.net = R.Net(s.cluster, s.pool, s.dist); s.rules = os.path.join(s.d, 'rules.json')
        json.dump({'format': 1, 'note': 'test_pay.py: TEST values', 'lab': {'credit': bool(lab), **({'penalty': True} if earn else {})}, **({'ledger': {'credits_leaf_format': fmt}} if fmt else {}),
                   **({'tickets': {'limit_micro': 2000000, 'key': s.tkey}, 'work': {'confirm_days_test': 1, 'confirm_by_date_alone': True}} if earn else {}),   # (TEST values: none is the economy's)
                   'network': {'cluster': s.cluster.hex(), 'pool': s.pool.hex(), 'dist': s.dist.hex()},   # (t6, 11 Dec: was inside the comment above: every rules file lacked the network's names)
                   'signers': {'threshold': 1, 'list': [{'key': s.key, 'intake': s.intake, 'addresses': ''}]}, 'parameters_version': 0,
                   'economy': {'stake': None, 'welcome_allowance': None, 'vesting': None, 'penalties': None, 'company_share': None, 'company_start_balance': None, 'transfer': None}}, open(s.rules, 'w'), indent=1)
        s.addr = '127.0.0.1:%d' % port; s.states = {}   # epoch -> its state file, kept
    def rules_set(s, **kv):   # (round 977) keys of the rules file set before the intake starts: SECTION__NAME=value (TEST values: none is the economy's)
        j = json.load(open(s.rules))
        for k, v in kv.items(): a, b = k.split('__'); j.setdefault(a, {})[b] = v
        json.dump(j, open(s.rules, 'w'), indent=1); return s
    def signers(s, with_addr):   # a node's signers file: with the intake's address for one that forwards, without for one that only asks
        f = Fp('%s-signers-%d.txt' % (s.tag, 1 if with_addr else 0))
        if not os.path.exists(f): open(f, 'w', newline='\n').write(led('signers', s.rules, *(['%s=%s' % (s.intake, s.addr)] if with_addr else [])).stdout)
        return f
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
    def by_hand(s, kind, hexs):   # a line this test writes itself into the epoch's file (the lab's credit line): the intake stopped, then started on it
        s.stop(); f = s.stfile(); os.makedirs(os.path.dirname(f), exist_ok=True); fresh = not os.path.exists(f)
        last = max([int(l.split(' ')[0]) for l in s.lines()] + [s.clock()])
        open(f, 'a', newline='\n').write(('epoch %d\n' % s.epoch() if fresh else '') + '%d %s %s\n' % (last, kind, hexs)); s.start()
    def install(s, state):   # the newest state put where the intake reads it (a rename), and read by it
        tmp = os.path.join(s.d, 'state.tmp'); shutil.copyfile(state, tmp); os.replace(tmp, os.path.join(s.d, 'state.bin')); time.sleep(3.0)
    def next_day(s, nodes=()):   # today's epoch made from what the intake wrote; the state installed; the intake and the nodes a day on
        e = s.epoch(); s.stop(); ind = os.path.join(s.d, str(e)); os.makedirs(ind, exist_ok=True)
        if not os.path.exists(s.stfile(e)): open(s.stfile(e), 'w', newline='\n').write('epoch %d\n' % e)
        shutil.copyfile(s.rules, os.path.join(ind, 'rules.json')); prev = os.path.join(s.d, 'state.bin')
        if os.path.exists(prev): shutil.copyfile(prev, os.path.join(ind, 'prev.state'))
        od = Fp('%s-epoch-%d' % (s.tag, e)); r = led('epoch', ind, od, '--sign', s.sign, *(['--open', s.open] if s.ticket else [])); st = os.path.join(od, 'state.bin')
        if r.returncode != 0 or not os.path.exists(st): raise RuntimeError('the epoch %d was not made: %s' % (e, (r.stderr or r.stdout)[-300:]))
        s.states[e] = st; tmp = os.path.join(s.d, 'state.tmp'); shutil.copyfile(st, tmp); os.replace(tmp, prev)
        s.add += DAY; s.start()
        for n in nodes:
            if n.on(): ctl(n.ctl, 'dir pay test-clock %d' % s.add)
        return e, rd(os.path.join(od, 'summary.txt'))
    def put(s, plain, eph=None):   # this test as a device: a message sealed to the intake's key and put on its wire; (status, the opened answer or b'')
        eph = eph or os.urandom(32); sealed = R.seal(bytes.fromhex(s.intake), plain, eph); return s.put_sealed(sealed, eph)
    def put_sealed(s, sealed, eph):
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

class Node:
    def __init__(s, tag, i, owner=None, env=None, go=True, pay=()):
        s.tag, s.ip, s.udp, s.ctl = tag, '127.0.0.%d' % (121 + i), 44430 + 2 * i, 44431 + 2 * i
        s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.fr = Fp(tag + '.fr'); friends(s.fr, [])
        s.owner, s.env, s.outs, s.p, s.engine = owner, env, [], None, True
        s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card'), '--relay-offer', 'off', '--open']
        s.args += (['--owner-key', owner] if owner else []) + list(pay)
        if go: s.start()
    def start(s, env=None):
        s.outs.append(Fp('%s-%d.out' % (s.tag, len(s.outs) + 1))); e = dict(s.env or {}); e.update(env or {})
        s.p = start([BIN] + s.args, s.outs[-1], e)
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
    def log(s): return ''.join(rd(f) for f in s.outs)
    def evs(s, ev, **kw):
        out = []
        for l in s.log().splitlines():
            if l.startswith('EV1 '):
                try: e = json.loads(l[4:])
                except ValueError: continue
                if e.get('ev') == ev and all(e.get(k) == v for k, v in kw.items()): out.append(e)
        return out
    # ---- the pay lines
    def pay(s, cmd): return ctl(s.ctl, 'dir pay ' + cmd)
    def ps(s): return s.line('PAY ', 'dir pay status')
    def counts(s): return s.line('PAYT ', 'dir pay test-counts')
    def ask(s, cap=60):   # a question now, and its answer taken (proven-at moved) or not within the cap
        p0 = num(s.ps(), 'proven-at'); a0 = num(s.counts(), 'a'); time.sleep(5.2); r = s.pay('ask').strip()
        t, _ = wait(lambda: num(s.counts(), 'a') > a0, cap); return r, t, p0
    def sends(s): return [dict(kv.split('=', 1) for kv in l.split()[1:]) for l in s.pay('sends').splitlines() if l.startswith('SEND ')]
    def page(s, before, limit, cap=60):   # a page of the history as the engine reads it: asked, the event, then read
        n0 = len(s.evs('pay', what='history')); r = s.pay('history %d %d' % (before, limit))
        if r.strip() == 'ok asked': wait(lambda: len(s.evs('pay', what='history')) > n0, cap); r = s.pay('history %d %d' % (before, limit))
        ls = r.splitlines(); return (ls[0] if ls else ''), [dict(kv.split('=', 1) for kv in l.split()[1:]) for l in ls if l.startswith('E ')], (ls[-1] if ls else '')
    def payee(s): return (rd(os.path.join(s.d, 'pay', 'payee')).split() or [''])[0]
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
def pair(H, N, name, system, cap=40):   # the owner's own pairing code, shown on H, entered on N, approved
    kn = 'own-' + rnd(); r = ctl(H.ctl, 'pake show %s own' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    if not m: return dict(ok=False, show=r)
    ctl(N.ctl, 'pake enter %s %s %s %s own' % (m.group(1), name, system, kn)); wait(lambda: H.pst().get('state') == 'confirm', cap); ctl(H.ctl, 'pake approve yes')
    wait(lambda: N.pst().get('state') in ('done', 'failed') and H.pst().get('state') in ('done', 'failed'), 45)
    return dict(ok=N.pst().get('state') == 'done' and H.pst().get('state') == 'done', n=N.pst().get('why'), h=H.pst().get('why'))
def fpair(H, N, cap=60):   # a friend's code with its step: the two homes friends
    kn = 'fr-' + rnd(); r = ctl(H.ctl, 'pake show %s friend sign' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    if not m: return dict(ok=False, show=r)
    ctl(N.ctl, 'pake enter %s - - %s friend sign' % (m.group(1), kn)); wait(lambda: N.fpst().get('state') in ('done', 'failed') and H.fpst().get('state') in ('done', 'failed'), cap)
    return dict(ok=N.fpst().get('state') == 'done' and H.fpst().get('state') == 'done', n=N.fpst().get('why'), h=H.fpst().get('why'))
def addr_of(L, owner_hex): return (re.search(r'\b([0-9a-f]{40})\b', led('address', L.rules, owner_hex).stdout) or [None, ''])[1]

# ---- this test's own payee at the ledger (seeds it holds itself; nobody's): the statements a device would send, made by the reference
class Own:
    def __init__(s, L, tag):
        s.L, s.seed, s.rec, s.payee = L, hashlib.blake2b(('test_pay owner ' + tag).encode(), digest_size=32).digest(), hashlib.blake2b(('test_pay recovery ' + tag).encode(), digest_size=32).digest(), os.urandom(32)
        s.pub = R.ed_pub(s.seed); s.addr = R.address(L.net, s.pub)
    def register(s): t = s.L.clock(); return back_of(s.L.put(R.payreg_kind1(s.seed, s.L.net, s.payee, R.ownrec(s.seed, R.ed_pub(s.rec), t - 10), t))[1])
    def send(s, to, amount, t=None): return R.send(s.seed, s.L.net, to, amount, os.urandom(16), t or s.L.clock())

def main_chain(L):
    L.next_day()   # P997m: an empty first root before the nodes start: a PAYQ before the first epoch is answered status 3 (economy-protocol-spec 15.3) and a home registers only after a PAYA saying "no payee" (15.5)
    fwd = ['--pay-signers', L.signers(True), '--pay-forward']
    A = Node('A', 0, owner=owner_key(1), pay=fwd); B = Node('B', 1, owner=owner_key(2), pay=fwd); A2 = Node('A2', 2, pay=['--pay-signers', L.signers(False)]); ENG.extend([A, B, A2]); ALL = (A, B, A2)
    f = fpair(A, B); p = pair(A, A2, 'zebra%20desk', 'Linux')
    # ---- PY1: A and B register through each other
    t1, _ = wait(lambda: len(L.lines('PAYREG')) >= 2, 150); s0 = A.ps(); e0, sum0 = L.next_day(ALL)
    ra, ta, _ = A.ask(); rb, tb, _ = B.ask(); sa, sb = A.ps(), B.ps(); ad_a, ad_b = addr_of(L, okey(1)), addr_of(L, okey(2))
    check('PY1', f.get('ok') and t1 is not None and word(s0, 'registered') == '0' and ta is not None and tb is not None and word(sa, 'registered') == '1' and num(sa, 'epoch') == e0 and word(sa, 'address') == ad_a and len(ad_a) == 40
          and word(sb, 'address') == ad_b and word(sa, 'path') == 'forwarder' and word(sa, 'home') == '1' and num(sa, 'credits') == 0 and A.pay('address').strip() == 'ok ' + ad_a and 'PAYREG taken' in L.log() and len(A.evs('pay', what='balance')) >= 1,
          'the friendship %s; two PAYREG lines after %s s; before the epoch `%s`; after it A (asked %s, %s s) `%s`; B `%s`; the tool says A %s B %s' % (f, t1, s0, ra, ta, sa, sb, ad_a, ad_b))
    # ---- PY2: the paired computer
    r2, t2, _ = A2.ask(); s2 = A2.ps()
    check('PY2', p.get('ok') and t2 is not None and word(s2, 'registered') == '1' and word(s2, 'home') == '0' and word(s2, 'address') == ad_a and len(L.lines('PAYREG', e0)) == 2 and A2.pay('send %s 1' % ad_b).strip() == 'err pay send: not the home' and not os.path.exists(os.path.join(A2.d, 'pay', 'payee')),
          'the pairing %s; A2 (asked %s, %s s) `%s`; PAYREG lines in the epoch %d' % (p, r2, t2, s2, len(L.lines('PAYREG', e0))))
    # ---- PY5: credits from the lab's line, a transfer, its fate
    L.by_hand('LABCREDIT', (bytes.fromhex(A.payee()) + (5000000).to_bytes(8, 'little') + b'\x01').hex()); e1, _ = L.next_day(ALL); A.ask(); s5 = A.ps()
    bad_ad = ad_b[:-1] + ('0' if ad_b[-1] != '0' else '1'); r_bad = [A.pay('send %s 5' % bad_ad).strip(), A.pay('send %s 0' % ad_b).strip(), A.pay('send %s 5' % ad_a).strip(), A.pay('send %s' % ad_b).strip()]
    r5 = A.pay('send %s 1500000' % ad_b).strip(); tid = r5[3:] if r5.startswith('ok ') else ''
    tr, _ = wait(lambda: any(x.get('id') == tid and x.get('state') == 'registered' for x in A.sends()), 90); n_send = len(L.lines('SEND'))
    e2, _ = L.next_day(ALL); A.ask(); B.ask(); tap, _ = wait(lambda: any(x.get('id') == tid and x.get('state') == 'applied' for x in A.sends()), 60); sa5, sb5 = A.ps(), B.ps()
    ev = [(e.get('state'), e.get('code')) for e in A.evs('pay', what='send', id=tid[:16])]
    check('PY5', num(s5, 'credits') == 5000000 and num(s5, 'sendable') == 5000000 and r_bad == ['err pay send: the address does not check', 'err pay send: the amount is millionths, 1 or more', 'err pay send: your own address', 'err pay send: dir pay send ADDRESS AMOUNT']
          and len(tid) == 64 and tr is not None and n_send == 1 and tap is not None and num(sa5, 'credits') == 3500000 and num(sb5, 'credits') == 1500000 and ('registered', 0) in ev and ('applied', 0) in ev and len(B.evs('pay', what='balance')) >= 2,
          'with the lab\'s credits `%s`; the wrong lines %s; send `%s`; registered after %s s (%d SEND line); applied after %s s; A `%s`; B `%s`; A\'s send events %s' % (s5, r_bad, r5[:20], tr, n_send, tap, sa5, sb5, ev))
    # ---- PY6: the pages
    h1, e1s, l1 = A.page(0, 1); r_gap = A.pay('history 9 1').strip(); h2, e2s, l2 = A.page(num(h1, 'next'), 1); r_lim = A.pay('history 0 65').strip(); hb, ebs, _ = B.page(0, 8)
    check('PY6', l1 == 'ok' and num(h1, 'first') == 2 and num(h1, 'count') == 1 and num(h1, 'total') == 2 and num(h1, 'next') == 2 and len(e1s) == 1 and e1s[0].get('kind') == 'sent' and e1s[0].get('id') == tid and e1s[0].get('other') == ad_b and e1s[0].get('after') == '3500000'
          and r_gap == 'err pay history: ask the page above it first' and l2 == 'ok' and num(h2, 'first') == 1 and num(h2, 'next') == 0 and len(e2s) == 1 and e2s[0].get('kind') == 'lab' and r_lim == 'err pay history: BEFORE LIMIT, LIMIT 1 to 64'
          and len(ebs) == 1 and ebs[0].get('kind') == 'received' and ebs[0].get('other') == ad_a and ebs[0].get('id') == tid,
          'A\'s newest page `%s` %s; a page out of order `%s`; the page below `%s` %s; B\'s `%s` %s' % (h1, e1s, r_gap, h2, e2s, hb, ebs))
    return A, B, A2, e0, e1, e2, ad_a, ad_b

def stale_chain(L, A, e_old):   # PY3: the intake on an older state
    s0 = A.ps(); n0 = len(A.evs('pay', what='stale')); newest = os.path.join(L.d, 'state.bin'); keep = Fp('state-newest.bin'); shutil.copyfile(newest, keep)
    L.install(L.states[e_old]); r, t, _ = A.ask(); s1 = A.ps(); n1 = len(A.evs('pay', what='stale')); L.install(keep); r2, t2, _ = A.ask(); s2 = A.ps()
    check('PY3', t is not None and n1 == n0 + 1 and num(s1, 'epoch') == num(s0, 'epoch') and num(s1, 'credits') == num(s0, 'credits') and num(s1, 'proven-at') == num(s0, 'proven-at') and 'an older root' in A.log() and t2 is not None and num(s2, 'proven-at') >= num(s0, 'proven-at') and len(A.evs('pay', what='stale')) == n1,
          'before `%s`; the intake on epoch %d: asked %s, %s s, stale events %d to %d, `%s`; back on the newest: `%s`' % (s0, e_old, r, t, n0, n1, s1, s2))

def lie_chain(L, A, B, A2):   # PY4: B changes a byte of what it carries; A2 forwards too, and tells the truth
    A2.stop(); A2.args += ['--pay-forward']; A2.args[A2.args.index('--pay-signers') + 1] = L.signers(True); A2.start(); B.stop(); B.start({'MTL_TEST_PAY_FWD_FLIP': '1'})
    wait(lambda: num(B.counts(), 'q') >= 0 and num(A2.counts(), 'q') >= 0, 20); time.sleep(3 * HELLO_S); n0 = len(A.evs('pay', what='stale')); got = []
    for _ in range(4):   # (which partner A asks first is its own choice: four questions, so that the lying one is met at least once in most runs)
        r, t, p0 = A.ask(40); got.append(t is not None)
    cb, c2 = B.counts(), A2.counts(); B.stop(); B.start()
    check('PY4', all(got) and len(A.evs('pay', what='stale')) == n0 and num(cb, 'fwd') + num(c2, 'fwd') >= 4 and num(c2, 'fwd') >= 1,
          'four questions answered %s with B lying (B `%s`, A2 `%s`); stale events %d (a changed answer opens nothing: it is never judged)' % (got, cb, c2, len(A.evs('pay', what='stale')) - n0))

def down_chain(L, A, ad_b):   # PY7
    L.stop(); r = A.pay('send %s 1000' % ad_b).strip(); tid = r[3:] if r.startswith('ok ') else ''; time.sleep(25); w0 = [x.get('state') for x in A.sends() if x.get('id') == tid]
    L.start(); tr, _ = wait(lambda: any(x.get('id') == tid and x.get('state') == 'registered' for x in A.sends()), 400, 1.0)
    A.stop(); A.start({'MTL_TEST_PAY_LIFE_S': '8'}); ctl(A.ctl, 'dir pay test-clock %d' % L.add); time.sleep(3 * HELLO_S); L.stop(); r2 = A.pay('send %s 1000' % ad_b).strip(); tid2 = r2[3:] if r2.startswith('ok ') else ''
    td, _ = wait(lambda: any(x.get('id') == tid2 and x.get('state') == 'dead' for x in A.sends()), 60); L.start()
    check('PY7', w0 == ['waiting'] and tr is not None and td is not None and any(e.get('state') == 'dead' for e in A.evs('pay', what='send', id=tid2[:16])),
          'the intake down: `%s`, %s after 25 s; registered %s s after it came back; with the hour as 8 s: `%s` dead after %s s' % (r[:12], w0, tr, r2[:12], td))

def replay_chain(L, nodes=()):   # PY8 (its first half): this test as two devices' statements
    Z, Y = Own(L, 'Z'), Own(L, 'Y'); rz, ry = Z.register(), Y.register(); L.by_hand('LABCREDIT', (Z.payee + (900).to_bytes(8, 'little') + b'\x01').hex()); L.next_day(nodes)   # (the credits are in a root before they are sent)
    s = Z.send(Y.addr, 400); eph = os.urandom(32); sealed = R.seal(bytes.fromhex(L.intake), s, eph); n0 = len(L.lines('SEND'))
    a1 = back_of(L.put_sealed(sealed, eph)[1]); a2 = back_of(L.put_sealed(sealed, eph)[1]); a3 = back_of(L.put(s)[1]); n1 = len(L.lines('SEND')); rr = Z.register()   # (a PAYREG of the same payee with another time: other bytes, so no repeat)
    check('PY8', rz[:2] == ('back', 1) and ry[:2] == ('back', 1) and a1[:2] == ('back', 1) and a2 == ('no', 3, 8) and a3 == ('no', 3, 8) and n1 == n0 + 1 and rr == ('no', 1, 4),
          'registered %s %s; the SEND %s; the same sealed bytes again %s; the same SEND sealed anew %s; SEND lines %d to %d; a second PAYREG of the same payee %s' % (rz, ry, a1, a2, a3, n0, n1, rr))
    return Z, Y

def direct_chain(L2):   # PY9: the lab's shortcut alone, on a ledger of its own
    L2.next_day()   # P997m: an empty first root before D starts (as main_chain: no PAYA before the first epoch, so no PAYREG)
    D = Node('D', 6, owner=owner_key(6), pay=['--pay-signers', L2.signers(False), '--pay-intake-direct', '%s,%s' % (L2.addr, L2.intake)]); N = Node('N', 7, owner=owner_key(7))
    t1, _ = wait(lambda: len(L2.lines('PAYREG')) >= 1, 60); e, _ = L2.next_day([D]); r, t, _ = D.ask(); s = D.ps(); off = [N.pay(c).strip() for c in ('status', 'ask', 'address', 'send x 1', 'history 0 1')]
    bad = subprocess.run([BIN, '--pay-intake-direct', '%s,%s' % (L2.addr, '00' * 32), '--pay-signers', L2.signers(False), '--dir', Fp('X-dir'), '--device-key', D.key, '--udp', '44499'], capture_output=True, text=True, cwd=OUT, timeout=20)
    check('PY9', t1 is not None and t is not None and word(s, 'registered') == '1' and word(s, 'path') == 'direct' and num(s, 'epoch') == e and off == ['err pay: not on'] * 5 and 'THE LAB SHORTCUT' in D.log() and bad.returncode != 0 and 'no intake' in (bad.stderr + bad.stdout),
          'a PAYREG line after %s s; asked %s, %s s: `%s`; a node with no option %s; a key that is no intake\'s: exit %d' % (t1, r, t, s, off, bad.returncode))
    D.stop(); N.stop()

def held_chain(L, A, B, Z, Y, ad_a):   # PY10: holds set by hand (no rule makes one yet)
    e, _ = L.next_day((A, B)); cur = os.path.join(L.d, 'state.bin'); h1 = Fp('state-held-1.bin'); h2 = Fp('state-held-2.bin')
    r1 = led('hold', cur, h1, A.payee(), 'penalty', '--sign', L.sign); r2 = led('hold', h1, h2, Z.payee.hex(), 'withheld', '--sign', L.sign); L.install(h2); L.stop(); L.start()
    ra, ta, _ = A.ask(); s = A.ps(); ad_b = word(B.ps(), 'address'); r_send = A.pay('send %s 5' % ad_b).strip(); n0 = len(L.lines('SEND'))
    az = back_of(L.put(Z.send(Y.addr, 1))[1]); ay = back_of(L.put(Y.send(Z.addr, 1))[1]); n1 = len(L.lines('SEND'))
    check('PY10', r1.returncode == 0 and r2.returncode == 0 and ta is not None and word(s, 'held-from-sending') == '1' and word(s, 'hold') == 'held' and num(s, 'sendable') == 0 and r_send == 'err pay send: held' and az == ('no', 3, 14) and ay[:2] == ('back', 1) and n1 == n0 + 1,
          'the holds made (%d, %d); A `%s`; its send `%s`; a held payee\'s SEND put to the intake %s; a SEND to the held payee %s; SEND lines %d to %d' % (r1.returncode, r2.returncode, s, r_send, az, ay, n0, n1))

def fwd_chain(L, A, A2):   # PY11: A as a forwarder, asked by its own paired computer's test frames
    def frame(body): return ctl(A2.ctl, 'dir owner test-frame 71 %s' % body.hex()).strip()
    time.sleep(12); c0 = A.counts(); junk = os.urandom(8) + os.urandom(32) + os.urandom(100); r1 = [frame(junk) for _ in range(3)]; time.sleep(2); c1 = A.counts()
    known = [frame(os.urandom(8) + bytes.fromhex(L.intake) + os.urandom(100)) for _ in range(20)]; time.sleep(15); c2 = A.counts(); short = frame(os.urandom(8) + bytes.fromhex(L.intake) + os.urandom(10)); time.sleep(1); c3 = A.counts()
    check('PY11', all(x.startswith('ok ') for x in r1 + known) and num(c1, 'fwd') == num(c0, 'fwd') and num(c1, 'fwd_no') == num(c0, 'fwd_no') + 3 and num(c2, 'fwd') == num(c1, 'fwd') + 5 and num(c2, 'fwd_no') >= num(c1, 'fwd_no') + 15 and c3 == c2 and 'not taken' in L.log(),
          'an unknown intake three times: `%s` to `%s`; its own intake 20 at once: `%s` (5 carried; the rest busy, and each carried one answered `not taken` by the intake); a body too short dropped `%s`' % (c0, c1, c2, c3))

def check_chain(L, A, A2, ad_a, ad_b):   # PY13 (round 962, mt-node v9.8u; economy-protocol-spec 15.6): `dir pay check` judges an address and signs, sends and keeps nothing; the status line's key word
    bad_ad = ad_b[:-1] + ('0' if ad_b[-1] != '0' else '1'); n0 = len(L.lines('SEND')); s0 = len(A.sends())
    r = [A.pay('check %s' % ad_b).strip(), A.pay('check %s' % bad_ad).strip(), A.pay('check %s' % ad_a).strip(), A.pay('check').strip(), A.pay('check %s x' % ad_b).strip(), A2.pay('check %s' % ad_b).strip(), A2.pay('check %s' % ad_a).strip()]
    time.sleep(3.0); n1 = len(L.lines('SEND')); s1 = len(A.sends()); sa, s2 = A.ps(), A2.ps()
    check('PY13', r == ['ok', 'err pay check: the address does not check', 'err pay check: your own address', 'err pay check: dir pay check ADDRESS', 'err pay check: dir pay check ADDRESS', 'ok', 'err pay check: your own address']
          and n1 == n0 and s1 == s0 and word(sa, 'key') == 'ok' and word(s2, 'key') == 'ok',
          'on the home: another payee\'s address, one character changed, its own, no address, a word too many: %s; on its paired computer: the other\'s and its owner\'s own: %s; the ledger\'s SEND lines %d -> %d, the home\'s transfers %d -> %d; the status lines\' key word `%s` and `%s`' % (
              r[:5], r[5:], n0, n1, s0, s1, word(sa, 'key'), word(s2, 'key')))

def revoke_chain(L, A, A2):   # PY-R1 (round 965, mt-node v9.8v; directory-spec 3b.9 "A removal told to the ledger", ODV-I13; economy-protocol-spec 16.2). WRITTEN, NOT RUN
    # The home removes its paired computer: the REVOKE it holds goes to the ledger as a statement, once; told again neither after
    # an hour's look nor after a restart (D\pay\revoked). The ledger must be of round L5 (--ledger-exe): an older intake knows no REVOKE.
    if re.search(r'-l[1-4]\b', os.path.basename(LED)): print('SKIP PY-R1  the ledger %s knows no REVOKE statement (round L5 on: --ledger-exe)' % os.path.basename(LED), flush=True); return
    rf = os.path.join(A.d, 'pay', 'revoked'); nl = lambda: len([l for l in rd(rf).split('\n') if l]); n0 = len(L.lines('REVOKE')); f0 = nl()
    r = ctl(A.ctl, 'dir owner revoke ' + A2.dev).strip(); t1, _ = wait(lambda: len(L.lines('REVOKE')) > n0, 200, 0.5); tf, _ = wait(lambda: nl() == f0 + 1, 30, 0.3); n1 = len(L.lines('REVOKE'))
    A.stop(); time.sleep(1.0); A.start(); ctl(A.ctl, 'dir pay test-clock %d' % L.add); ra, ta, _ = A.ask(); time.sleep(20.0); n2 = len(L.lines('REVOKE')); f2 = nl(); took = L.log().count('REVOKE')
    check('PY-R1', not r.startswith('bad') and t1 is not None and n1 == n0 + 1 and tf is not None and ta is not None and n2 == n1 and f2 == f0 + 1 and A.on(),
          'the home removes its paired computer "%s": a REVOKE line at the ledger after %s s (200), %d -> %d; the home\'s file of told removals %d -> %d line(s) after %s s; the home started again and asked (%s, %s s): 20 s later the ledger\'s REVOKE lines %d (none more), the file %d; the word in the intake\'s output %d time(s)' % (
              r[:24], t1, n0, n1, f0, f0 + 1 if tf is not None else nl(), tf, ra, ta, n2, f2, took))

def removed_chain(L, A, A2):   # PY14 (round 969, mt-node v9.8w; directory-spec 3b.9 "The ledger's answers at the node", PAYR-I1, PAYR-I2; economy-protocol-spec 16.2). WRITTEN, NOT RUN
    # The home removes its paired computer (PY-R1's step, made here when that chain did not run); a day on, the ledger's answer to
    # that computer is status 3 with the REVOKE: it says removed=1, gives the event once, refuses `ask` and asks no more.
    # NOT KNOWN BEFORE A RUN, and the first thing this case will show: whether a removed computer's question still reaches the
    # ledger (its home is the forwarder, and the removal also arrives by the directory). If it does not, the case fails at
    # "removed=1" with q unchanged, and that is its finding, not a fault of the test.
    if re.search(r'-l[1-4]\b', os.path.basename(LED)): print('SKIP PY14  the ledger %s knows no REVOKE statement (round L5 on: --ledger-exe)' % os.path.basename(LED), flush=True); return
    if not L.lines('REVOKE'):
        n0 = len(L.lines('REVOKE')); ctl(A.ctl, 'dir owner revoke ' + A2.dev); wait(lambda: len(L.lines('REVOKE')) > n0, 200, 0.5)
    took = len(L.lines('REVOKE')); L.next_day([A, A2]); ev0 = len(A2.evs('pay', what='removed'))
    def said():
        if word(A2.ps(), 'removed') != '1': A2.pay('ask')
        return word(A2.ps(), 'removed') == '1'
    t, _ = wait(said, 200, 6.0); s = A2.ps(); r_ask = A2.pay('ask').strip(); r_hist = A2.pay('history 0 4').strip(); q1 = num(A2.counts(), 'q'); time.sleep(20.0); q2 = num(A2.counts(), 'q')
    ev = len(A2.evs('pay', what='removed')) - ev0; stf = (rd(os.path.join(A2.d, 'pay', 'state')).split() + [''] * 5)[:5]; sa = A.ps()
    A2.stop(); time.sleep(1.0); A2.start(); ctl(A2.ctl, 'dir pay test-clock %d' % L.add); time.sleep(3.0); s2 = A2.ps(); r2 = A2.pay('ask').strip()
    check('PY14', took >= 1 and t is not None and word(s, 'registered') == '0' and r_ask == 'err pay ask: removed' and r_hist == 'err pay history: removed' and q2 == q1 and ev == 1 and stf[4] == '3'
          and word(sa, 'removed') == '0' and word(sa, 'registered') == '1' and word(s2, 'removed') == '1' and r2 == 'err pay ask: removed' and A2.on() and A.on(),
          'REVOKE lines at the ledger %d; a day on, the removed computer says removed=1 after %s s (200): `%s`; ask "%s", history "%s"; its questions %d -> %d in 20 s; the event removed %d time(s); its state line\'s fifth word "%s"; the home: `%s`; started again: removed=%s, ask "%s"' % (
              took, t, s[-90:], r_ask, r_hist, q1, q2, ev, stf[4], sa[-70:], word(s2, 'removed'), r2))
def rows_chain(L3):   # PY15 (round 969, mt-node v9.8w; 3b.9 "The rows and the reservation"; economy-protocol-spec 16.4). WRITTEN, NOT RUN
    # A ledger of its own whose rules say credits_leaf_format 3; the lab's dated line gives a payee two amounts being confirmed,
    # of two days: `dir pay confirming` lists both, the PAY line says conf-rows=2, and the event `balance` came for the rows.
    if re.search(r'-l[1-4]\b', os.path.basename(LED)): print('SKIP PY15  the ledger %s knows no dated rows (round L5 on: --ledger-exe)' % os.path.basename(LED), flush=True); return
    D = Node('R', 8, owner=owner_key(8), pay=['--pay-signers', L3.signers(False), '--pay-intake-direct', '%s,%s' % (L3.addr, L3.intake)])
    t1, _ = wait(lambda: len(L3.lines('PAYREG')) >= 1, 60); L3.next_day([D]); D.ask(); s0 = D.ps(); c0 = D.pay('confirming').strip(); b0 = len(D.evs('pay', what='balance'))
    d1, d2 = L3.epoch() + 3, L3.epoch() + 5; pid = bytes.fromhex(D.payee())
    for amount, day in ((700, d1), (900, d2)): L3.by_hand('LABCREDIT', (pid + amount.to_bytes(8, 'little') + b'\x02' + day.to_bytes(4, 'little')).hex())
    L3.next_day([D]); r, t, _ = D.ask(); s = D.ps(); c = D.pay('confirming').splitlines(); b1 = len(D.evs('pay', what='balance'))
    want = ['CONF day=%d until=%d amount=700' % (d1, d1 * DAY), 'CONF day=%d until=%d amount=900' % (d2, d2 * DAY), 'ok']
    check('PY15', t1 is not None and t is not None and word(s0, 'conf-rows') == '0' and c0 == 'ok' and c == want and word(s, 'conf-rows') == '2' and num(s, 'confirming') == 1600 and word(s, 'reserved') == '0' and word(s, 'record') in ('birth', 'current') and b1 > b0,
          'before: `%s`, confirming "%s"; two dated lines of the lab, a day on, asked (%s, %s s): `%s`; `dir pay confirming` %s (wanted %s); the event balance %d -> %d' % (s0[-60:], c0, r, t, s[-80:], c, want, b0, b1))
    D.stop()
def wline(n): return n.line('WORK ', 'dir pay work')
def workoff_chain(L, A):   # PY16 (round 971, mt-node v9.8x; directory-spec 3b.13, WK-I1). WRITTEN, NOT RUN
    # A home with no --pay-work (the main chain's A): the new lines answer "not on", nothing of earning is on its disk, and the
    # PAY line still ends with the two new words. A node started with --pay-work and no signers file starts all the same (WK-I2).
    r1, r2 = A.pay('work').strip(), A.pay('counts').strip(); s = A.ps(); wd = os.path.join(A.d, 'pay', 'work'); pn = A.pay('penalties').strip()
    X = Node('X', 9, pay=['--pay-work', Fp('x-work'), '--pay-tickets', '5,2']); xon = X.on(); xl = 'earning is off' in X.log(); xw = os.path.exists(Fp('x-work')); X.stop()
    check('PY16', r1 == 'err pay work: not on' and r2 == 'err pay work: not on' and not os.path.exists(wd) and s.split()[-1].startswith('penalties=') and s.split()[-2].startswith('kept-out=') and pn == 'ok' and xon and xl and not xw,
          'without --pay-work: `dir pay work` "%s", `dir pay counts` "%s", D/pay/work there: %s, the PAY line ends `%s`, penalties "%s"; --pay-work with no signers file: the node runs %s, said %s, the folder made %s' % (r1, r2, os.path.exists(wd), ' '.join(s.split()[-2:]), pn, xon, xl, xw))
def earn_chain(L4):   # PY17, PY18, PY20, PY21, PY22 (round 971, mt-node v9.8x; directory-spec 3b.13). WRITTEN, NOT RUN
    # A ledger of its own with tickets and work on (TEST values) and the lab's penalty line; one home W that dials the intake itself
    # (THE LAB'S SHORTCUT), with --pay-work and --pay-tickets. NOT KNOWN BEFORE A RUN: whether the tool's `keygen` prints the ticket
    # key's public half as the rules want it; whether an epoch made by the tool names its ticket keys in META (PY17's tkey lines).
    if re.search(r'-l[1-6]\b', os.path.basename(LED)): print('SKIP PY17-PY22  the ledger %s is before round L7 (--ledger-exe)' % os.path.basename(LED), flush=True); return
    wd = Fp('w-work'); W = Node('W', 10, owner=owner_key(10), pay=['--pay-signers', L4.signers(False), '--pay-intake-direct', '%s,%s' % (L4.addr, L4.intake), '--pay-work', wd, '--pay-tickets', '1000000,4'])
    rules = lambda: rd(os.path.join(wd, 'rules.txt')); tix = lambda: [l for l in rd(os.path.join(wd, 'tickets.txt')).split('\n') if len(l) == 230]
    t0, _ = wait(lambda: len(L4.lines('PAYREG')) >= 1, 60); r0 = rules(); L4.next_day([W]); W.ask()
    L4.by_hand('LABCREDIT', (bytes.fromhex(W.payee()) + (50000000).to_bytes(8, 'little') + b'\x01').hex()); e1, _ = L4.next_day([W]); W.ask(); time.sleep(35.0); r1 = rules(); w1 = wline(W)
    nets = [l for l in r1.split('\n') if l.startswith('net ')]; tks = [l for l in r1.split('\n') if l.startswith('tkey ')]; ins = [l for l in r1.split('\n') if l.startswith('intake ')]; xks = [l for l in r1.split('\n') if l.startswith('xkey ')]
    check('PY17', t0 is not None and nets == ['net %s %s' % (L4.cluster.hex(), L4.pool.hex())] and ins == ['intake ' + L4.intake] and len(xks) == 1 and len(xks[0]) == 69 and 1 <= len(tks) <= 16 and all(l.split()[2] == L4.tkey for l in tks) and 'tkey 0 ' not in r1 and 'active ' not in r1
          and r0.startswith('#') and 'tkey' not in r0 and word(w1, 'folder') == 'ok' and num(w1, 'tkeys') == len(tks),
          'rules.txt before any proven answer: %d bytes, no tkey line %s; after two epochs: net %s, intake %s, xkey %d, tkey lines %d (each the ledger\'s ticket key: %s); `%s`' % (len(r0), 'tkey' not in r0, nets == ['net %s %s' % (L4.cluster.hex(), L4.pool.hex())], ins == ['intake ' + L4.intake], len(xks), len(tks), all(l.split()[2] == L4.tkey for l in tks), w1[:150]))
    # ---- PY18: the stock fills; a ticket shown (used\ID made by hand, as a head does) leaves it; below half it fills again
    tt, _ = wait(lambda: len(tix()) == 4, 120, 1.0); n1 = len(L4.lines('TREQ')); ev1 = len(W.evs('pay', what='tickets')); t4 = tix(); ids = [bytes.fromhex(l)[9:25].hex() for l in t4]
    os.makedirs(os.path.join(wd, 'used'), exist_ok=True)
    for i in ids[:3]: os.makedirs(os.path.join(wd, 'used', i), exist_ok=True)
    tl, _ = wait(lambda: len(tix()) == 1, 60, 1.0); ctl(W.ctl, 'dir pay test-clock %d' % (L4.add + 660)); tr, _ = wait(lambda: len(tix()) == 4, 200, 1.0); ctl(W.ctl, 'dir pay test-clock %d' % L4.add); n2 = len(L4.lines('TREQ')); L4.next_day([W]); W.ask(); s18 = W.ps(); w18 = wline(W)
    check('PY18', tt is not None and n1 == 1 and ev1 >= 1 and len(set(ids)) == 4 and tl is not None and tr is not None and n2 == 2 and num(s18, 'reserved') == 7000000 and word(w18, 'treq') == 'none' and num(w18, 'shown') == 3 and num(w18, 'unchecked') == 0,
          'tickets.txt holds 4 after %s s (TREQ lines %d, the event %d); three shown by hand: 1 left after %s s; filled again to 4 after %s s (TREQ lines %d; NOT KNOWN BEFORE A RUN: the second request waits its 10 minutes by the node\'s own clock, which the pay clock does not move: if so this fails at "filled again" and names it); a day on: reserved=%s (7 tickets of 1,000,000); `%s`' % (tt, n1, ev1, tl, tr, n2, word(s18, 'reserved'), w18[:200]))
    # ---- PY20: a kept count's file, as the block layer writes one (this test as a head: its own seed, a ticket signed by a TEST key:
    # the intake's BACK counts the entry by its form, its worker, its epoch and the head's signature; the epoch's close would drop
    # it as unbacked, which is the ledger's and not checked here)
    e = L4.epoch(); head = hashlib.blake2b(b'test_pay head', digest_size=32).digest(); chan = os.urandom(16); tid = os.urandom(16); now_s = L4.clock()
    pt = R.pticket(hashlib.blake2b(b'test_pay ticket', digest_size=32).digest(), L4.net, e, tid, R.head_hash(R.ed_pub(head)), 1000000)
    wc = R.wcount(head, L4.net, 1, e, chan, 3, bytes.fromhex(W.dev), tid, b'm' * 16, 0, 2, 3000000, 500, 1, 3, now_s)
    sealed = R.seal(bytes.fromhex(L4.intake), R.centry(wc, pt, 500), os.urandom(32))
    kc = b'DNKC1' + e.to_bytes(4, 'little') + chan + bytes([1]) + (3).to_bytes(4, 'little') + (500).to_bytes(8, 'little') + (3000000).to_bytes(8, 'little') + (0).to_bytes(8, 'little') + bytes([0]) + len(sealed).to_bytes(2, 'little') + sealed
    kc += hashlib.blake2b(kc, digest_size=32).digest(); cd = os.path.join(wd, 'counts', str(e)); os.makedirs(cd, exist_ok=True); open(os.path.join(cd, chan.hex() + '.wc.tmp'), 'wb').write(kc); os.replace(os.path.join(cd, chan.hex() + '.wc.tmp'), os.path.join(cd, chan.hex() + '.wc'))
    cl = lambda: next((l for l in W.pay('counts').splitlines() if l.startswith('COUNTS epoch=%d ' % e)), ''); tk, _ = wait(lambda: num(cl(), 'channels') == 1, 60, 1.0); c_open = cl(); nb0 = len(L4.lines('BUNDLE'))
    L4.next_day([W]); c_wait = cl(); ctl(W.ctl, 'dir pay test-clock %d' % (L4.add + 22300)); ta, _ = wait(lambda: num(cl(), 'accepted') == 1, 120, 1.0); ctl(W.ctl, 'dir pay test-clock %d' % L4.add); c_done = cl()
    done = rd(os.path.join(W.d, 'pay', 'work', '%d.done' % e)).split('\n'); al = [l for l in done if l.startswith('a ' + chan.hex() + ' 3 ')]; evw = W.evs('pay', what='work')
    check('PY20', tk is not None and word(c_open, 'state') == 'open' and word(c_wait, 'state') in ('waiting', 'sending') and ta is not None and word(c_done, 'state') == 'done' and num(c_done, 'refused') == 0 and len(al) == 1 and len(al[0].split()[3]) == 234 and done[0] == 'intake ' + L4.intake
          and len(L4.lines('BUNDLE')) == nb0 + 1 and len(evw) >= 1 and os.path.exists(os.path.join(cd, chan.hex() + '.wc')),
          'the count\'s file read after %s s: `%s`; a day on `%s`; with the clock past its wait, accepted after %s s: `%s`; the record\'s lines %d (its first "%s", the BACK kept %s); BUNDLE lines at the ledger %d -> %d; the event work %d; the .wc still there %s' % (
              tk, c_open[-70:], c_wait[-40:], ta, c_done[-70:], len(done), done[0][:14], len(al) == 1, nb0, len(L4.lines('BUNDLE')), len(evw), os.path.exists(os.path.join(cd, chan.hex() + '.wc'))))
    # ---- PY23 (round 974, mt-node v9.8y; directory-spec 3b.13a) `dir pay counts EPOCH`, a channel a line, after PY20's accepted count; the
    # WORK line's three new words. WRITTEN, NOT RUN. OWED: the move of an old epoch's folders (the slow look is 600 s and has no test switch),
    # a `not-home` answer between two real computers of one owner.
    ce = W.pay('counts %d' % e).splitlines(); chl = [l for l in ce if l.startswith('CH ')]; r23a = W.pay('counts 1').strip(); r23b = W.pay('counts x').strip(); r23c = W.pay('counts %d 1' % e).strip()
    wl = next((l for l in W.pay('work').splitlines() if l.startswith('WORK ')), '')
    check('PY23', len(chl) == 1 and len(ce) == 2 and ce[-1] == 'ok 1' and word(chl[0], 'channel') == chan.hex() and num(chl[0], 'epoch') == e and num(chl[0], 'kind') == 1 and num(chl[0], 'seq') == 3 and num(chl[0], 'amount') == 500 and num(chl[0], 'wu') == 3000000
          and word(chl[0], 'state') == 'accepted' and r23a == 'err pay counts: no such epoch' and r23b == 'err pay counts: EPOCH is a number' and r23c.startswith('err ') and wl.endswith(' not-home=0 moved=0 old-kept=0')
          and os.path.isdir(cd) and not os.path.exists(os.path.join(wd, 'old')),
          'the epoch\'s channels: %r; epoch 1: "%s"; a word: "%s"; five words: "%s"; the WORK line\'s end "%s"; the epoch\'s counts folder still there %s, old\\ made %s' % (
              [l[:130] for l in ce], r23a, r23b, r23c[:50], wl[-40:], os.path.isdir(cd), os.path.exists(os.path.join(wd, 'old'))))
    # ---- PY21: a penalty made by the lab's line: the PAY line, the PEN line, the event; released: the state's word changes
    until = L4.epoch() + 5; evp0 = len(W.evs('pay', what='penalty')); L4.by_hand('LABPENALTY', R.labpen_hold(bytes.fromhex(W.payee()), bytes.fromhex(W.dev), 3, until, 0, []).hex()); L4.next_day([W]); W.ask(); s21 = W.ps(); p21 = W.pay('penalties').splitlines(); evp1 = len(W.evs('pay', what='penalty'))
    want = 'PEN device=%s level=3 state=held withheld=0 until=%d ' % (W.dev, until * DAY); kept = os.path.getsize(os.path.join(W.d, 'pay', 'pens')) if os.path.exists(os.path.join(W.d, 'pay', 'pens')) else 0
    W.stop(); time.sleep(1.0); W.start(); ctl(W.ctl, 'dir pay test-clock %d' % L4.add); time.sleep(2.0); s21b = W.ps(); p21b = W.pay('penalties').splitlines()
    check('PY21', num(s21, 'penalties') == 1 and num(s21, 'kept-out') == until and len(p21) == 2 and p21[0].startswith(want) and p21[1] == 'ok' and evp1 == evp0 + 1 and kept > 100 and num(s21b, 'penalties') == 1 and num(s21b, 'kept-out') == until and p21b == p21 and W.on(),
          'the lab\'s line, a day on: `%s`; `dir pay penalties` %s; the event penalty %d -> %d; D/pay/pens %d bytes; started again with no question: `%s`, the same lines %s (kept-out is SAID: the node refuses nothing by it, WK-I8)' % (' '.join(s21.split()[-2:]), p21, evp0, evp1, kept, ' '.join(s21b.split()[-2:]), p21b == p21))
    # ---- PY22: the history's floor across a restart (the file written by hand for this owner: no rule of this ledger prunes)
    q0 = num(W.counts(), 'q'); W.stop(); own = (rd(os.path.join(W.d, 'pay', 'state')).split() + ['', ''])[1]; open(os.path.join(W.d, 'pay', 'floor'), 'w', newline='\n').write('%s 5\n' % own); W.start(); ctl(W.ctl, 'dir pay test-clock %d' % L4.add); time.sleep(1.0)
    r22 = W.pay('history 3 2').strip(); q1 = num(W.counts(), 'q'); W.stop(); open(os.path.join(W.d, 'pay', 'floor'), 'w', newline='\n').write('%s 5\n' % ('0' * 64)); W.start(); time.sleep(1.0); r22b = W.pay('history 3 2').strip()
    check('PY22', len(own) == 64 and r22 == 'err pay history: older activity is no longer kept' and q1 == 0 and r22b != r22 and W.on(),
          'D/pay/floor says entry 5 for this owner: after a start, a page below it "%s" with %d question(s) sent (before the stop %d); the same file under another owner key: "%s"' % (r22, q1, q0, r22b))
    W.stop()
def tsq_chain(L5):   # PY19 (round 971, mt-node v9.8x; directory-spec 3b.13 "On a paired computer: the home signs", TS-I1, WK-I4). WRITTEN, NOT RUN
    # A home H that forwards, with --pay-work and --pay-tickets 1000000,4, and its paired computer P with the same options: P's request
    # is signed by H over their own session, carried through H to the ledger, and P's tickets.txt fills. Then a second pair whose
    # home has no --pay-tickets: its computer says treq=refused code=23.
    if re.search(r'-l[1-6]\b', os.path.basename(LED)): print('SKIP PY19  the ledger %s is before round L7 (--ledger-exe)' % os.path.basename(LED), flush=True); return
    hw, pw, gw, qw = Fp('h-work'), Fp('p-work'), Fp('g-work'), Fp('q-work')
    H = Node('H', 11, owner=owner_key(11), pay=['--pay-signers', L5.signers(True), '--pay-forward', '--pay-work', hw, '--pay-tickets', '1000000,4']); P = Node('P', 12, pay=['--pay-signers', L5.signers(False), '--pay-work', pw, '--pay-tickets', '1000000,2']); ENG.extend([H, P])
    p = pair(H, P, 'tsq%20desk', 'Linux'); t0, _ = wait(lambda: len(L5.lines('PAYREG')) >= 1, 150); L5.next_day([H, P]); H.ask()
    L5.by_hand('LABCREDIT', (bytes.fromhex(H.payee()) + (50000000).to_bytes(8, 'little') + b'\x01').hex()); L5.next_day([H, P]); H.ask(); P.ask()
    tix = lambda d: [l for l in rd(os.path.join(d, 'tickets.txt')).split('\n') if len(l) == 230]; tp, _ = wait(lambda: len(tix(pw)) == 2, 200, 1.0); th, _ = wait(lambda: len(tix(hw)) == 4, 120, 1.0); wp, wh = wline(P), wline(H)
    heads = set(bytes.fromhex(l)[25:41] for l in tix(pw)); mine = R.head_hash(bytes.fromhex(P.dev)); sg = [l for l in rd(os.path.join(H.d, 'pay', 'work', 'signed')).split('\n') if l]
    check('PY19', p.get('ok') and t0 is not None and tp is not None and th is not None and heads == {mine} and num(wh, 'signed') >= 1 and len(sg) == 1 and sg[0].split()[1] == P.dev and word(wp, 'treq') == 'none' and not os.path.exists(os.path.join(P.d, 'owner.key')),
          'the pairing %s; the paired computer\'s tickets.txt holds 2 after %s s, each this computer\'s as a head: %s; the home\'s own 4 after %s s; the home signed %s request(s), its file of signed requests %d line(s) for that device; `%s`' % (p, tp, heads == {mine}, th, word(wh, 'signed'), len(sg), wp[:160]))
    G = Node('G', 13, owner=owner_key(13), pay=['--pay-signers', L5.signers(True), '--pay-forward', '--pay-work', gw]); Q = Node('Q', 14, pay=['--pay-signers', L5.signers(False), '--pay-work', qw, '--pay-tickets', '1000000,2']); ENG.extend([G, Q])
    p2 = pair(G, Q, 'tsq%20two', 'Linux'); wait(lambda: len(L5.lines('PAYREG')) >= 2, 150); L5.next_day([H, P, G, Q]); G.ask(); Q.ask(); tq, _ = wait(lambda: word(wline(Q), 'treq') == 'refused', 200, 1.0); wq = wline(Q); evq = Q.evs('pay', what='tickets')
    check('PY19b', p2.get('ok') and tq is not None and num(wq, 'code') == 23 and not tix(qw) and len(evq) >= 1 and G.on() and Q.on(), 'a home with no --pay-tickets: its paired computer says `%s` after %s s; tickets %d; the event tickets %d' % (wq[-150:], tq, len(tix(qw)), len(evq)))
    for n in (H, P, G, Q): n.stop()
# ---- round 977 (mt-node v9.8z; directory-spec 3b.13b). WRITTEN, NOT RUN
def l9_or_skip(names):
    if re.search(r'-l[1-8]\b', os.path.basename(LED)): print('SKIP %s  the ledger %s is before round L9 (--ledger-exe)' % (names, os.path.basename(LED)), flush=True); return False
    return True
def ev_file(folder, epoch, rec, flip=False):   # an evidence file as the block layer would write one (3b.13b): its name; flip: a byte changed after the hash
    b = b'DNXV1' + epoch.to_bytes(4, 'little') + b'\x00' + len(rec).to_bytes(2, 'little') + rec; b += hashlib.blake2b(b, digest_size=32).digest(); nm = hashlib.sha256(rec).digest()[:16].hex()
    if flip: b = b[:40] + bytes([b[40] ^ 1]) + b[41:]
    d = os.path.join(folder, 'evidence', str(epoch)); os.makedirs(d, exist_ok=True); f = os.path.join(d, nm + '.ev'); open(f + '.tmp', 'wb').write(b); os.replace(f + '.tmp', f); return nm, f
def kc_file(wd, L, e, dev_hex, i):   # a kept count's file as PY20 makes one (this test as a head: its own seed, a ticket signed by a TEST key); its channel
    head = hashlib.blake2b(b'test_pay head 977 %d' % i, digest_size=32).digest(); chan = os.urandom(16); tid = os.urandom(16)
    pt = R.pticket(hashlib.blake2b(b'test_pay ticket', digest_size=32).digest(), L.net, e, tid, R.head_hash(R.ed_pub(head)), 1000000)
    wc = R.wcount(head, L.net, 1, e, chan, 3, bytes.fromhex(dev_hex), tid, b'm' * 16, 0, 2, 3000000, 500, 1, 3, L.clock())
    sealed = R.seal(bytes.fromhex(L.intake), R.centry(wc, pt, 500), os.urandom(32))
    kc = b'DNKC1' + e.to_bytes(4, 'little') + chan + bytes([1]) + (3).to_bytes(4, 'little') + (500).to_bytes(8, 'little') + (3000000).to_bytes(8, 'little') + (0).to_bytes(8, 'little') + bytes([0]) + len(sealed).to_bytes(2, 'little') + sealed
    kc += hashlib.blake2b(kc, digest_size=32).digest(); cd = os.path.join(wd, 'counts', str(e)); os.makedirs(cd, exist_ok=True); f = os.path.join(cd, chan.hex() + '.wc'); open(f + '.tmp', 'wb').write(kc); os.replace(f + '.tmp', f); return chan, len(sealed)
def answers9_chain(L6, L7):   # PY24, PY25, PY26
    # L6: a ledger whose rules turn the parameters and the denied list on, with an active table of its own; L7: one that turns neither on.
    # Three homes that dial their intake themselves (THE LAB'S SHORTCUT): V with no new option and U with --pay-answers9 on L6, U2 with
    # --pay-answers9 on L7. Each has an active.txt of ANOTHER model in its work folder. NOT KNOWN BEFORE A RUN: whether the tool takes
    # the three rules' keys in this spelling; whether its intake answers a question with round L9's parts.
    if not l9_or_skip('PY24-PY26'): return
    MF, ML = '1f' * 16, '2e' * 16; vd, ud, u2d = Fp('v-work'), Fp('u-work'), Fp('u2-work')
    for d in (vd, ud, u2d): os.makedirs(d, exist_ok=True); open(os.path.join(d, 'active.txt'), 'w', newline='\n').write('active %s 1 2 3\n' % MF)
    def home(tag, i, L, wd, more): return Node(tag, i, owner=owner_key(i), pay=['--pay-signers', L.signers(False), '--pay-intake-direct', '%s,%s' % (L.addr, L.intake), '--pay-work', wd, '--pay-tickets', '1000000,2'] + more)
    V = home('V', 15, L6, vd, []); U = home('U', 16, L6, ud, ['--pay-answers9']); U2 = home('U2', 17, L7, u2d, ['--pay-answers9'])
    t6, _ = wait(lambda: len(L6.lines('PAYREG')) >= 2, 90); t7, _ = wait(lambda: len(L7.lines('PAYREG')) >= 1, 60)
    evn, evf = ev_file(vd, L6.epoch(), b'DNEX4' + os.urandom(200)); e6, _ = L6.next_day([V, U]); e7, _ = L7.next_day([U2]); V.ask(); U.ask(); U2.ask(); time.sleep(35.0)
    rules = lambda d: [l for l in rd(os.path.join(d, 'rules.txt')).split('\n') if l.startswith('active ')]; par = lambda n: rd(os.path.join(n.d, 'pay', 'work', 'params'))
    wv, wu, w2 = wline(V), wline(U), wline(U2); rv = V.pay('evidence').strip()
    check('PY24', t6 is not None and wv.startswith('WORK ') and 'answers9=' not in wv and 'fwd-large=' not in wv and wv.split()[-1].startswith('old-kept=') and word(wv, 'limit') == '1000000' and rv == 'err pay evidence: not on' and rules(vd) == ['active %s 1 2 3' % MF]
          and not os.path.exists(os.path.join(vd, 'denied.txt')) and not os.path.exists(os.path.join(V.d, 'pay', 'work', 'params')) and os.path.exists(evf) and not os.path.exists(evf + '.done') and not os.path.exists(os.path.join(V.d, 'pay', 'work', '%d.evdone' % (e6,)))
          and not V.evs('pay', what='params') and not V.evs('pay', what='denied') and num(V.counts(), 'stale') == 0,
          'no new option, beside a ledger that sends its parameters: the WORK line ends `%s`, limit=%s; `dir pay evidence` "%s"; rules.txt\'s active lines %s; denied.txt there %s, params there %s; the evidence file untouched %s; the events params %d, denied %d; stale %d' % (
              ' '.join(wv.split()[-3:]), word(wv, 'limit'), rv, rules(vd), os.path.exists(os.path.join(vd, 'denied.txt')), os.path.exists(os.path.join(V.d, 'pay', 'work', 'params')), os.path.exists(evf), len(V.evs('pay', what='params')), len(V.evs('pay', what='denied')), num(V.counts(), 'stale')))
    dn = rd(os.path.join(ud, 'denied.txt')).split('\n'); pu = par(U).split(); ru = rules(ud)
    U.stop(); time.sleep(1.0); U.start(); ctl(U.ctl, 'dir pay test-clock %d' % L6.add); wub = wline(U); rub = rules(ud)   # (read before the first question of this start: MTL_TEST_PAY_START_S is 3)
    check('PY25', word(wu, 'answers9') == '1' and num(wu, 'params') == e6 and word(wu, 'limit') == '2000000' and word(wu, 'denied') == '0' and num(wu, 'denied-own') == 0 and ru == ['active %s 5 6 7 8' % ML] and len(dn) == 2 and dn[0].startswith('#') and dn[1] == ''
          and len(pu) == 2 and pu[0] == str(e6) and len(U.evs('pay', what='params')) >= 1 and len(U.evs('pay', what='denied')) >= 1 and num(wub, 'params') == e6 and word(wub, 'limit') == '2000000' and rub == ru and U.on(),
          '--pay-answers9 beside that ledger (its root of epoch %d): `%s`; rules.txt\'s active lines %s (active.txt names another model); denied.txt %d line(s), its first a comment %s; D/pay/work/params names epoch %s; the events params %d, denied %d; started again, before any question: params=%s limit=%s, the same active lines %s' % (
              e6, ' '.join(wu.split()[-5:]), ru, len(dn) - 1, dn[0].startswith('#'), (pu + ['-'])[0], len(U.evs('pay', what='params')), len(U.evs('pay', what='denied')), word(wub, 'params'), word(wub, 'limit'), rub == ru))
    d2 = rd(os.path.join(u2d, 'denied.txt')).split('\n')
    check('PY26', t7 is not None and word(w2, 'answers9') == '1' and word(w2, 'params') == '-' and word(w2, 'limit') == '1000000' and word(w2, 'denied') == '0' and rules(u2d) == ['active %s 1 2 3' % MF] and par(U2).strip() == '' and len(d2) == 2 and d2[0].startswith('#') and not U2.evs('pay', what='params') and num(U2.counts(), 'stale') == 0,
          '--pay-answers9 beside a ledger that sends neither part: `%s`; rules.txt\'s active lines %s (active.txt\'s); the option\'s limit %s; params held "%s"; denied.txt %d line(s) (META names none: the comment line alone); stale %d' % (' '.join(w2.split()[-5:]), rules(u2d), word(w2, 'limit'), par(U2).strip()[:20], len(d2) - 1, num(U2.counts(), 'stale')))
    for n in (V, U, U2): n.stop()
def evidence_chain(L8):   # PY27
    # A ledger whose rules take evidence; a home with --pay-work and --pay-evidence that dials its intake itself. The record is NOT a real
    # DNEX4 (mt-block writes none yet): the ledger's own check refuses it, which is the refusal 1 and a final answer. NOT KNOWN BEFORE A
    # RUN: whether the tool's intake takes the rules' key `exams.take_evidence` alone and answers a DNEX4 by round L9's decision.
    if not l9_or_skip('PY27'): return
    wd = Fp('y-work'); Y9 = Node('Y9', 18, owner=owner_key(18), pay=['--pay-signers', L8.signers(False), '--pay-intake-direct', '%s,%s' % (L8.addr, L8.intake), '--pay-work', wd, '--pay-evidence'])
    t0, _ = wait(lambda: len(L8.lines('PAYREG')) >= 1, 60); e = L8.epoch(); nm, f = ev_file(wd, e, b'DNEX4' + os.urandom(200)); nm2, f2 = ev_file(wd, e, b'DNEX4' + os.urandom(200), flip=True)
    el = lambda: Y9.line('EVID ', 'dir pay evidence'); tr, _ = wait(lambda: num(el(), 'refused') == 1, 120, 1.0); time.sleep(3.0); l = el(); done = [x for x in rd(os.path.join(Y9.d, 'pay', 'work', '%d.evdone' % e)).split('\n') if x]
    check('PY27', t0 is not None and tr is not None and num(l, 'files') == 1 and num(l, 'waiting') == 0 and num(l, 'answered') == 0 and num(l, 'sent') == 1 and done == ['vr %s 1' % nm] and os.path.exists(f + '.done') and not os.path.exists(f)
          and os.path.exists(f2) and not os.path.exists(f2 + '.done') and not L8.lines('EXEV') and 'answers9=' not in wline(Y9) and Y9.on(),
          'a record the ledger\'s check refuses: refused after %s s, `%s`; EPOCH.evdone %d line(s), the refusal 1 named %s; the file renamed .ev.done %s; a file whose hash fails still .ev %s; EXEV lines at the ledger %d' % (
              tr, l[:120], len(done), done == ['vr %s 1' % nm], os.path.exists(f + '.done') and not os.path.exists(f), os.path.exists(f2) and not os.path.exists(f2 + '.done'), len(L8.lines('EXEV'))))
    Y9.stop()
def fwdlarge_chain(L9):   # PY28, PY28b
    # Two pairs of friends on one ledger with work on (TEST values). K forwards with --pay-fwd-large and its friend M has the option too;
    # K2 forwards WITHOUT it and its friend M2 has it. Each of M and M2 holds three kept counts of one epoch. NOT KNOWN BEFORE A RUN: the
    # size of one sealed entry (the case says it): if three fit a bundle of 976 bytes, `large-out` stays 0 and PY28 says so.
    if not l9_or_skip('PY28'): return
    fw = ['--pay-signers', L9.signers(True), '--pay-forward']; ask = ['--pay-signers', L9.signers(False)]; kd, md, k2d, m2d = Fp('k-work'), Fp('m-work'), Fp('k2-work'), Fp('m2-work')
    K = Node('K', 19, owner=owner_key(19), pay=fw + ['--pay-work', kd, '--pay-fwd-large']); M = Node('M', 20, owner=owner_key(20), pay=ask + ['--pay-work', md, '--pay-fwd-large'])
    K2 = Node('K2', 21, owner=owner_key(21), pay=fw + ['--pay-work', k2d]); M2 = Node('M2', 22, owner=owner_key(22), pay=ask + ['--pay-work', m2d, '--pay-fwd-large']); ALL = [K, M, K2, M2]; ENG.extend(ALL)
    f1 = fpair(K, M); f2 = fpair(K2, M2); t0, _ = wait(lambda: len(L9.lines('PAYREG')) >= 4, 200); L9.next_day(ALL)
    for n in ALL: n.ask()
    e = L9.epoch(); szs = [kc_file(md, L9, e, M.dev, i)[1] for i in range(3)] + [kc_file(m2d, L9, e, M2.dev, 10 + i)[1] for i in range(3)]
    cl = lambda n: next((l for l in n.pay('counts').splitlines() if l.startswith('COUNTS epoch=%d ' % e)), ''); tk, _ = wait(lambda: num(cl(M), 'channels') == 3 and num(cl(M2), 'channels') == 3, 90, 1.0); nb0 = len(L9.lines('BUNDLE'))
    L9.next_day(ALL)
    for n in (M, M2): ctl(n.ctl, 'dir pay test-clock %d' % (L9.add + 22300))
    ta, _ = wait(lambda: num(cl(M), 'accepted') == 3, 150, 1.0); wm, wk = wline(M), wline(K); tb, _ = wait(lambda: num(cl(M2), 'accepted') == 3, 300, 1.0); wm2, wk2 = wline(M2), wline(K2)
    check('PY28', f1.get('ok') and t0 is not None and tk is not None and ta is not None and word(wm, 'fwd-large') == '1' and num(wm, 'large-out') >= 1 and word(wm, 'large-back') == '0' and num(wm, 'bundles') < 3 and num(wk, 'large-in') >= 2 and num(wk, 'large-whole') >= 1 and word(M.ps(), 'path') == 'forwarder',
          'the friendship %s; three kept counts (sealed entries of %s bytes) read after %s s; accepted after %s s; the home `%s`, bundles=%s; its forwarder `%s`' % (f1, szs[:3], tk, ta, ' '.join(wm.split()[-5:]), word(wm, 'bundles'), ' '.join(wk.split()[-5:])))
    check('PY28b', f2.get('ok') and tb is not None and num(wm2, 'large-out') >= 1 and word(wm2, 'large-back') == '1' and num(wm2, 'bundles') >= 4 and 'fwd-large=' not in wk2 and 'by the smaller form for an hour' in M2.log() and len(L9.lines('BUNDLE')) >= nb0 + 4 and K2.on() and M2.on(),
          'the friendship %s; a forwarder without --pay-fwd-large: the three accepted after %s s; the home `%s`, bundles=%s (one large try, then one a bundle); it said the smaller form %s; its forwarder\'s WORK line has no new word %s; BUNDLE lines at the ledger %d -> %d' % (
              f2, tb, ' '.join(wm2.split()[-5:]), word(wm2, 'bundles'), 'by the smaller form for an hour' in M2.log(), 'fwd-large=' not in wk2, nb0, len(L9.lines('BUNDLE'))))
    for n in ALL: n.stop()
def recnewhome_chain(L, A):   # PY12h (PY12's home half; mt-node v9.8s' rule of economy-protocol-spec 15.8, never tried from a node)
    # The main chain's home A, registered under owner 1. A new OWNREC by its owner key naming a new recovery key, signed as a RECNEW by
    # the recovery key the ledger's leaf still names; `dir owner recnew` on A applies it; at A's next answer the leaf names the key
    # before, so A sends the RECNEW to the ledger by itself; a day on the leaf names the new key and nothing more is sent. The seeds are
    # read from this test's own throwaway key files and never printed.
    seed = lambda f: bytes.fromhex(open(f).read().strip()); oseed, rseed = seed(owner_key(1)), seed(Fp('owner1-recovery.key')); new_rec = hashlib.blake2b(b'test_pay home recovery ' + os.urandom(8), digest_size=32).digest()
    orec = R.ownrec(oseed, R.ed_pub(new_rec), int(time.time())); signed = R.recnew(rseed, orec); n0 = len(L.lines('RECNEW'))
    r = ctl(A.ctl, 'dir owner recnew %s %s %s' % (orec.hex(), R.ed_pub(rseed).hex(), signed[-64:].hex())).strip(); ra, ta, _ = A.ask(); ts, _ = wait(lambda: len(L.lines('RECNEW')) == n0 + 1, 90, 1.0)
    e, summ = L.next_day([A]); A.ask(); time.sleep(30.0); n2 = len(L.lines('RECNEW')); s = A.ps()
    check('PY12h', r == 'ok applied' and ta is not None and ts is not None and 'RECNEW' in summ and n2 == 0 and word(s, 'registered') == '1' and num(A.counts(), 'stale') == 0 and A.on(),
          '`dir owner recnew` on the home "%s"; its next answer after %s s; a RECNEW line at the ledger after %s s (%d before); the epoch took it %s; a day on and an answer later, RECNEW lines of the new day %d (none: the leaf names the new key); `%s`' % (r, ta, ts, n0, 'RECNEW' in summ, n2, s[:90]))
def recnew_chain(L, Z):   # PY12 (its ledger half)
    new_rec = hashlib.blake2b(b'test_pay new recovery', digest_size=32).digest(); t = L.clock(); orec = R.ownrec(Z.seed, R.ed_pub(new_rec), t)
    signed = R.recnew(Z.rec, orec); rn = signed[:178]
    a0 = back_of(L.put(rn + bytes(64))[1]); a1 = back_of(L.put(signed)[1]); a2 = back_of(L.put(signed)[1]); n = len(L.lines('RECNEW')); e, summ = L.next_day(); t = L.clock()
    k_old, k_new = hashlib.blake2b(b'test_pay key by old words', digest_size=32).digest(), hashlib.blake2b(b'test_pay key by new words', digest_size=32).digest()
    s_old = back_of(L.put(R.succeed(Z.rec, Z.pub, R.ed_pub(k_old), t))[1]); s_new = back_of(L.put(R.succeed(new_rec, Z.pub, R.ed_pub(k_new), t))[1])
    check('PY12', a0 == ('no', 4, 1) and a1[:2] == ('back', 1) and a2 == ('no', 4, 4) and n == 1 and '1 RECNEW' in summ and s_old == ('no', 2, 1) and s_new[:2] == ('back', 1),
          'not signed %s; signed %s; again %s; RECNEW lines %d; after the epoch a SUCCEED by the old words %s, by the new %s' % (a0, a1, a2, n, s_old, s_new))

# ---- round 980 (mt-node v9.8zb; directory-spec 3b.13c). WRITTEN, NOT RUN
def l10_or_skip(names):
    if re.search(r'-l[1-9]\b', os.path.basename(LED)): print('SKIP %s  the ledger %s is before round L10 (--ledger-exe)' % (names, os.path.basename(LED)), flush=True); return False
    return True
def answers10_chain(LA, LB):   # PY29, PY30, PY31
    # LA: a ledger whose rules turn on the parameters, the denied list, the newer record of the run and the list by pages; LB: one with
    # the parameters and the list and the OLDER record of the run. Three homes that dial their intake themselves (THE LAB'S SHORTCUT):
    # V with no new option and U with --pay-answers10 on LA, U2 with --pay-answers10 on LB. NOT KNOWN BEFORE A RUN: whether the tool's
    # intake answers a question by round L10's decision under these keys; no ledger of a test holds 2,049 denied tickets, so no head
    # comes and the pages' own path is the selftest's M980 (OWED with a real list: 3b.13c).
    if not l10_or_skip('PY29-PY31'): return
    vd, ud, u2d = Fp('v10-work'), Fp('u10-work'), Fp('u10b-work')
    def home(tag, i, L, wd, more): return Node(tag, i, owner=owner_key(i), pay=['--pay-signers', L.signers(False), '--pay-intake-direct', '%s,%s' % (L.addr, L.intake), '--pay-work', wd, '--pay-tickets', '1000000,2'] + more)
    V = home('V10', 23, LA, vd, []); U = home('U10', 24, LA, ud, ['--pay-answers10']); U2 = home('U10b', 25, LB, u2d, ['--pay-answers10'])
    ta, _ = wait(lambda: len(LA.lines('PAYREG')) >= 2, 90); tb, _ = wait(lambda: len(LB.lines('PAYREG')) >= 1, 60); ea, _ = LA.next_day([V, U]); eb, _ = LB.next_day([U2])
    page = b'DNDG1' + os.urandom(60); pf = {}
    for d in (vd, ud):
        pd = os.path.join(d, 'denied-pages', str(ea)); os.makedirs(pd, exist_ok=True); pf[d] = os.path.join(pd, '0.pg'); open(pf[d], 'wb').write(page)
    V.ask(); U.ask(); U2.ask(); time.sleep(35.0); wv, wu, w2 = wline(V), wline(U), wline(U2)
    same = lambda d: open(pf[d], 'rb').read() == page and sorted(os.listdir(os.path.dirname(pf[d]))) == ['0.pg']
    rv = [V.pay(x).strip() for x in ('denied', 'kinds', 'seeded %s %s 1 1' % ('ab' * 32, 'cd' * 16))]
    check('PY29', ta is not None and wv.startswith('WORK ') and 'answers10=' not in wv and 'answers9=' not in wv and rv == ['err pay denied: not on', 'err pay kinds: not on', 'err pay seeded: not on'] and same(vd)
          and not os.path.exists(os.path.join(vd, 'denied.txt')) and not os.path.exists(os.path.join(vd, 'old')) and num(V.counts(), 'stale') == 0 and num(V.ps(), 'proven-at') == ea and V.on(),
          'no new option, beside a ledger with the newer record of the run: the WORK line ends `%s`; the three lines %s; the page file the test put is untouched %s; denied.txt there %s; stale %d; proven-at %d (the root of epoch %d)' % (
              ' '.join(wv.split()[-3:]), rv, same(vd), os.path.exists(os.path.join(vd, 'denied.txt')), num(V.counts(), 'stale'), num(V.ps(), 'proven-at'), ea))
    du = U.pay('denied').strip().split('\n'); dn = rd(os.path.join(ud, 'denied.txt')).split('\n')
    check('PY30', word(wu, 'answers10') == '1' and word(wu, 'meta2') == '1' and word(wu, 'pages') == '-' and word(wu, 'answers9') == '1' and num(wu, 'params') == ea and word(wu, 'limit') == '2000000' and num(U.counts(), 'stale') == 0 and num(U.ps(), 'proven-at') == ea
          and tb is not None and word(w2, 'answers10') == '1' and word(w2, 'meta2') == '0' and word(w2, 'pages') == '-' and num(w2, 'params') == eb and num(U2.counts(), 'stale') == 0 and '--pay-answers9 is on with it' in U.log() and U.on() and U2.on(),
          '--pay-answers10 beside the newer record of the run: `%s`, stale %d, proven-at %d; beside the older record: `%s`, stale %d' % (' '.join(wu.split()[-8:]), num(U.counts(), 'stale'), num(U.ps(), 'proven-at'), ' '.join(w2.split()[-8:]), num(U2.counts(), 'stale')))
    check('PY31', du[:1] == ['DENIED epoch=0 total=0 pages=0 held=0 bad=0 state=none'] and du[-1:] == ['ok'] and same(ud) and len(dn) == 2 and dn[0].startswith('#') and dn[1] == '' and word(wu, 'denied') == '0',
          'a page file with no head held: `%s`; the file untouched %s; denied.txt %d line(s) (the whole list of the answer: none denied); denied=%s' % (du[0] if du else '', same(ud), len(dn) - 1, word(wu, 'denied')))
    for n in (V, U, U2): n.stop()
def named_chain(LN):   # PY34 (round 982, mt-node v9.8zc; directory-spec 3b.13d (B), WK-I25). WRITTEN, NOT RUN
    # LN: a ledger whose rules turn the parameters and the denied list on (PY24's). Two homes that dial their intake themselves (THE
    # LAB'S SHORTCUT): V with --pay-work alone, U with --pay-answers9 too. No ticket is denied here (no rule of a test makes a debt or
    # removes a head's computer): a row from a real denied ticket, and its file across a restart, are OWED (the selftest's M982 holds
    # the rows in memory). NOT KNOWN BEFORE A RUN: nothing beyond PY24's own unknowns.
    if not l9_or_skip('PY34'): return
    st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True).stdout
    if 'M982' not in st: print('SKIP PY34  the node is before round 982 (its selftest names no M982)', flush=True); return
    vd, ud = Fp('v82-work'), Fp('u82-work')
    def home(tag, i, wd, more): return Node(tag, i, owner=owner_key(i), pay=['--pay-signers', LN.signers(False), '--pay-intake-direct', '%s,%s' % (LN.addr, LN.intake), '--pay-work', wd, '--pay-tickets', '1000000,2'] + more)
    V = home('V82', 29, vd, []); U = home('U82', 30, ud, ['--pay-answers9'])
    tn, _ = wait(lambda: len(LN.lines('PAYREG')) >= 2, 90); en, _ = LN.next_day([V, U]); V.ask(); U.ask(); time.sleep(8.0)
    rv = [V.pay(x) for x in ('denied own', 'denied', 'denied x', 'denied own x')]; ru = [U.pay(x) for x in ('denied own', 'denied', 'denied x')]
    usage = lambda x: x.startswith('err dir pay status | ask | address')
    fu = os.path.join(U.d, 'pay', 'work', 'denied-own')
    check('PY34', tn is not None and rv[0] == 'err pay denied own: not on\n' and rv[1] == 'err pay denied: not on\n' and usage(rv[2]) and usage(rv[3])
          and ru[0] == 'ok\n' and ru[1] == 'err pay denied: not on\n' and usage(ru[2]) and not os.path.exists(fu) and word(wline(U), 'denied-own') == '0' and V.on() and U.on(),
          'with --pay-work alone: `denied own` %r, `denied` %r, `denied x` and `denied own x` the usage line %s; with --pay-answers9 too: `denied own` %r, `denied` %r; the rows\' file there %s; denied-own=%s' % (
              rv[0].strip(), rv[1].strip(), usage(rv[2]) and usage(rv[3]), ru[0].strip(), ru[1].strip(), os.path.exists(fu), word(wline(U), 'denied-own')))
    for n in (V, U): n.stop()
def store_srv(port, blob):   # the program's store behind the door, as this test plays it: every connection gets the blob
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(('127.0.0.1', port)); ls.listen(4)
    def run():
        while True:
            try: c, _ = ls.accept()
            except OSError: return
            try: c.sendall(blob); time.sleep(3.0)
            except OSError: pass
            finally: c.close()
    threading.Thread(target=run, daemon=True).start(); return ls
def fetch(ips, port, n, cap=40.0):   # the bytes a local connection to a dialed map reads (the sending half is never closed first)
    for ip in ips:
        try: s = socket.create_connection((ip, port), timeout=3.0)
        except OSError: continue
        got = 0; s.settimeout(2.0); t_end = time.time() + cap
        try:
            while got < n and time.time() < t_end:
                try: d = s.recv(65536)
                except socket.timeout: continue
                if not d: break
                got += len(d)
        except OSError: pass
        finally: s.close()
        return got
    return -1
def sums_chain(LS):   # PY35 (round 983, mt-node v9.8zd; directory-spec 3b.13e, WK-I28, WK-I31, WK-I32). WRITTEN, NOT RUN
    # Two homes that dial their intake themselves (THE LAB'S SHORTCUT): V without --pay-kinds, U with it. Nothing is relayed and no
    # swarm is joined here, so every sum is zero: what is checked is the two lines' words on and off, that round 980's `dir pay
    # kinds` answers as it did, and that the counting leaves no file. OWED: sums that move (two homes through an emulated relay; a
    # head and a member). NOT KNOWN BEFORE A RUN: whether a home alone meets a neighbour of the directory in the wait (then the
    # KDIRSUM line's neighbours= is above 0: the check takes any number there and reads the words' form).
    if not l9_or_skip('PY35'): return
    st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True).stdout
    if 'M983' not in st: print('SKIP PY35  the node is before round 983 (its selftest names no M983)', flush=True); return
    vd, ud = Fp('v83-work'), Fp('u83-work')
    def home(tag, i, wd, more): return Node(tag, i, owner=owner_key(i), pay=['--pay-signers', LS.signers(False), '--pay-intake-direct', '%s,%s' % (LS.addr, LS.intake), '--pay-work', wd] + more)
    V = home('V83', 31, vd, []); U = home('U83', 32, ud, ['--pay-kinds'])
    tn, _ = wait(lambda: len(LS.lines('PAYREG')) >= 2, 90); time.sleep(5.0)
    rv = [V.pay(x) for x in ('kinds relay', 'kinds directory', 'kinds')]; ru = [U.pay(x) for x in ('kinds relay', 'kinds directory', 'kinds', 'kinds x', 'kinds relay x')]
    usage = lambda x: x.startswith('err dir pay status | ask | address')
    ds = ru[1].splitlines(); form = re.compile(r'^(KDIRSUM neighbours=\d+|KDIR key=[0-9a-f]{8}) asked-in=\d+ ans-out=\d+ ans-out-n=\d+ pushed-out=\d+ asked-out=\d+ ans-in=\d+ ans-in-n=\d+ pushed-in=\d+$')
    rl = ru[0].splitlines(); rform = re.compile(r'^KRELAY side=(endpoint relay=([0-9a-f]{8}|-) in=\d+ in-n=\d+ out=\d+ out-n=\d+|relay pair=[0-9a-f]{8}-[0-9a-f]{8} to-second=\d+ to-second-n=\d+ to-first=\d+ to-first-n=\d+)$')
    files = sorted(f for f in (os.listdir(ud) if os.path.isdir(ud) else []) if 'relay' in f or 'kdir' in f)
    check('PY35', tn is not None and rv[0] == 'err pay kinds: not on\n' and rv[1] == 'err pay kinds: not on\n' and rv[2].startswith('KINDS ')
          and rl[-1:] == ['ok'] and all(rform.match(l) for l in rl[:-1]) and len(ds) >= 2 and ds[-1] == 'ok' and ds[0].startswith('KDIRSUM ') and all(form.match(l) for l in ds[:-1])
          and ru[2].startswith('KINDS ') and usage(ru[3]) and usage(ru[4]) and not files and not re.search(r'\b\d+\.\d+\.\d+\.\d+\b', ru[0] + ru[1]) and V.on() and U.on(),
          'without --pay-kinds: `kinds relay` %r, `kinds directory` %r, `kinds` %s; with it: `kinds relay` %s, `kinds directory` %s, `kinds` %s, a fourth word unknown or a fifth word: the usage line %s; files of the counting %s' % (
              rv[0].strip(), rv[1].strip(), rv[2].strip()[:40], rl, ds[:3], ru[2].strip()[:40], usage(ru[3]) and usage(ru[4]), files))
    for n in (V, U): n.stop()
def kinds_chain(LK):   # PY32, PY33
    # A seeder S with --pay-kinds and --pay-work whose program (this test) holds a store door on a listener; a seeder S2 with a door and
    # WITHOUT the option; a downloader Dn with --pay-kinds and no work folder. Dn dials each seeder's own published card with the word
    # `store`, reads the blob through the map and tells its node the bytes as one piece. NOT KNOWN BEFORE A RUN, and what this case shows
    # first: whether a published card carries field 21 while the door is held (link-spec 15b's owed case), whether the dial through the
    # door reaches the listener (15a's owed case), where the map listens, and whether a directory datagram crosses a session by card
    # between two strangers. Each step is said in the detail so that the first one that fails is seen.
    SP, SP2 = 44511, 44512; blob = os.urandom(300000); model = '3c' * 16; sd, s2d = Fp('s-work'), Fp('s2-work')
    def kp(wd, more): return ['--pay-signers', LK.signers(False), '--pay-intake-direct', '%s,%s' % (LK.addr, LK.intake)] + (['--pay-work', wd] if wd else []) + more
    S = Node('S', 26, owner=owner_key(26), pay=kp(sd, ['--pay-kinds'])); S2 = Node('S2', 27, owner=owner_key(27), pay=kp(s2d, [])); Dn = Node('Dn', 28, owner=owner_key(28), pay=kp(None, ['--pay-kinds']))
    store_srv(SP, blob); store_srv(SP2, blob); kl = lambda: Dn.line('KINDS ', 'dir pay kinds'); ks = lambda: S.line('KINDS ', 'dir pay kinds')
    def dial_store(to, port, cap=150.0):   # the door is said again at each try (its life is 180 s); the card is the one the seeder's node publishes
        t_end = time.time() + cap; r = ''
        while time.time() < t_end:
            ctl(to.ctl, 'store-port %d' % port); r = ctl(Dn.ctl, 'dial %s store' % os.path.join(to.d, 'day.card'), 30.0).strip()
            if r.startswith('ok '): return r
            time.sleep(5.0)
        return r
    r1 = dial_store(S, SP); mp = int(r1.split()[1]) if r1.startswith('ok ') and len(r1.split()) > 1 and r1.split()[1].isdigit() else 0
    got = fetch((Dn.ip, '127.0.0.1'), mp, len(blob)) if mp else -1; time.sleep(1.5); k0 = kl()
    bads = [Dn.pay(x).strip() for x in ('seeded %s %s 5' % (S.dev, model), 'seeded %s %s 5 1' % (Dn.dev, model), 'seeded %s %s 5 1' % ('ab' * 32, model), 'seeded %s %s 70000 1' % (S.dev, model))]
    rs = Dn.pay('seeded %s %s 5 %d' % (S.dev, model, len(blob))).strip(); tk, _ = wait(lambda: num(kl(), 'seed-answered') >= 1, 20, 0.5)
    more = Dn.pay('seeded %s %s 5 1' % (S.dev, model)).strip(); e = LK.epoch(); cdir = os.path.join(sd, 'counts', str(e)); wcs = [f for f in os.listdir(cdir) if f.endswith('.wc')] if os.path.isdir(cdir) else []
    tc, _ = wait(lambda: 'kind=3' in S.pay('counts %d' % e), 40, 1.0); cl = next((l for l in S.pay('counts %d' % e).splitlines() if 'kind=3' in l), ''); k1, k1s = kl(), ks()
    check('PY32', r1.startswith('ok ') and got == len(blob) and bads == ['err pay seeded: DEVICE MODEL UNIT BYTES', 'err pay seeded: own', 'err pay seeded: no session', 'err pay seeded: DEVICE MODEL UNIT BYTES'] and rs == 'ok 1 %d' % len(blob) and tk is not None
          and more == 'err pay seeded: more than came' and len(wcs) == 1 and tc is not None and num(cl, 'seq') == 1 and num(cl, 'amount') == len(blob) and num(cl, 'wu') == 0 and num(k1, 'seed-signed') == 1 and num(k1, 'seed-channels') == 1
          and num(k1s, 'seed-in') >= 1 and num(k1s, 'seed-kept') == 1 and num(k1s, 'seed-receivers') == 1 and S.on() and Dn.on(),
          '`dial CARD store` %r; %d of %d bytes through the map; four lines of a wrong kind %s; the piece told: %r, answered after %s s; one byte more: %r; the seeder\'s folder holds %d file(s) of the epoch, `%s`; the downloader `%s`; the seeder `%s`' % (
              r1[:60], got, len(blob), bads, rs, tk, more, len(wcs), cl.strip()[:110], k1[:140], k1s[-90:]))
    r2 = dial_store(S2, SP2); mp2 = int(r2.split()[1]) if r2.startswith('ok ') and len(r2.split()) > 1 and r2.split()[1].isdigit() else 0
    got2 = fetch((Dn.ip, '127.0.0.1'), mp2, len(blob)) if mp2 else -1; time.sleep(1.5); s0 = num(kl(), 'seed-sent'); a0 = num(kl(), 'seed-answered'); rs2 = Dn.pay('seeded %s %s 5 %d' % (S2.dev, model, len(blob))).strip(); time.sleep(19.0); k2 = kl()
    check('PY33', r2.startswith('ok ') and got2 == len(blob) and rs2 == 'ok 1 %d' % len(blob) and num(k2, 'seed-sent') == s0 + 3 and num(k2, 'seed-answered') == a0 and not os.path.isdir(os.path.join(s2d, 'counts')) and S2.pay('kinds').strip() == 'err pay kinds: not on' and S2.on() and Dn.on(),
          'a seeder without --pay-kinds: `dial CARD store` %r, %d bytes; the piece told %r; 19 s on: sent %d -> %s (three sends: at once, after 5 s, after 10 s more), answered %d -> %s; a counts folder at the seeder %s' % (
              r2[:60], got2, rs2, s0, word(k2, 'seed-sent'), a0, word(k2, 'seed-answered'), os.path.isdir(os.path.join(s2d, 'counts'))))
    for n in (S, S2, Dn): n.stop()

start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], Fp('dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], Fp('stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], Fp('stun2.out'))
time.sleep(0.7)
try:
    threading.Thread(target=engine, daemon=True).start()
    def guard(fn, name, *a):
        try: return fn(*a)
        except Exception as e: check(name, False, 'the test itself failed: %r' % (e,)); return None
    L = Ledger('ledger', LEDP).start(); M = None; Z = Y = None
    if ONLY & {'main', 'stale', 'lie', 'down', 'held', 'fwd', 'check', 'revoke', 'removed', 'workoff', 'recnewhome'}: M = guard(main_chain, 'PY main', L)   # (the chains below stand on the main one's two homes)
    if M:
        A, B, A2, e0, e1, e2, ad_a, ad_b = M
        if 'workoff' in ONLY: guard(workoff_chain, 'PY16', L, A)   # (round 971)
        if 'stale' in ONLY: guard(stale_chain, 'PY3', L, A, e1)
        if 'check' in ONLY: guard(check_chain, 'PY13', L, A, A2, ad_a, ad_b)   # (round 962)
        if 'fwd' in ONLY: guard(fwd_chain, 'PY11', L, A, A2)
        if 'lie' in ONLY: guard(lie_chain, 'PY4', L, A, B, A2)
        if 'down' in ONLY: guard(down_chain, 'PY7', L, A, ad_b)
    if ONLY & {'replay', 'held', 'recnew'}:
        zy = guard(replay_chain, 'PY8', L, M[:3] if M else ())
        if zy: Z, Y = zy
    if 'held' in ONLY and M and Z: guard(held_chain, 'PY10', L, M[0], M[1], Z, Y, M[6])
    if 'revoke' in ONLY and M: guard(revoke_chain, 'PY-R1', L, M[0], M[2])   # (round 965; last of the chains on the main one's homes: the paired computer is removed)
    if 'removed' in ONLY and M: guard(removed_chain, 'PY14', L, M[0], M[2])   # (round 969; after PY-R1 when both are asked: a day on, the removed computer's own answer)
    if 'recnew' in ONLY and Z: guard(recnew_chain, 'PY12', L, Y)   # (Y: Z may be held by now)
    if 'rows' in ONLY: guard(rows_chain, 'PY15', Ledger('ledger3', LEDP + 2, fmt=3).start())   # (round 969)
    if 'earn' in ONLY: guard(earn_chain, 'PY17-PY22', Ledger('ledger4', LEDP + 3, fmt=5, earn=True).start())   # (round 971)
    if 'tsq' in ONLY: guard(tsq_chain, 'PY19', Ledger('ledger5', LEDP + 4, fmt=5, earn=True).start())   # (round 971)
    if 'direct' in ONLY: guard(direct_chain, 'PY9', Ledger('ledger2', LEDP + 1).start())
    if 'recnewhome' in ONLY and M: guard(recnewhome_chain, 'PY12h', L, M[0])   # (round 977; last on the main chain's home: its recovery key changes)
    if 'answers9' in ONLY: guard(answers9_chain, 'PY24-PY26', Ledger('ledger6', LEDP + 5, fmt=5, earn=True).rules_set(ledger__answer_params=True, tickets__denied_list=True, work__active={'2e' * 16: [5, 6, 7, 8]}).start(), Ledger('ledger7', LEDP + 6, fmt=5, earn=True).start())   # (round 977)
    if 'evidence' in ONLY: guard(evidence_chain, 'PY27', Ledger('ledger8', LEDP + 7, fmt=5, earn=True).rules_set(exams__take_evidence=True).start())   # (round 977)
    if 'fwdlarge' in ONLY: guard(fwdlarge_chain, 'PY28', Ledger('ledger9', LEDP + 8, fmt=5, earn=True).start())   # (round 977)
    if 'answers10' in ONLY: guard(answers10_chain, 'PY29-PY31', Ledger('ledger10', LEDP + 80, fmt=5, earn=True).rules_set(ledger__answer_params=True, tickets__denied_list=True, tickets__denied_pages=True, ledger__meta_params=True).start(),
                                  Ledger('ledger11', LEDP + 81, fmt=5, earn=True).rules_set(ledger__answer_params=True, tickets__denied_list=True).start())   # (round 980)
    if 'kinds' in ONLY: guard(kinds_chain, 'PY32-PY33', Ledger('ledger12', LEDP + 82, fmt=5, earn=True).start())   # (round 980)
    if 'kinds' in ONLY: guard(sums_chain, 'PY35', Ledger('ledger14', LEDP + 84, fmt=5, earn=True).start())   # (round 983)
    if 'named' in ONLY: guard(named_chain, 'PY34', Ledger('ledger13', LEDP + 83, fmt=5, earn=True).rules_set(ledger__answer_params=True, tickets__denied_list=True).start())   # (round 982)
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
