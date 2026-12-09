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
import argparse, hashlib, json, os, re, shutil, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
HERE = os.path.dirname(os.path.abspath(__file__))
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--ledger-exe', default=os.path.join(HERE, '..', '..', 'ledger', 'out', 'dn-ledger-l3.exe'))
ap.add_argument('--only', default='main,stale,lie,down,replay,direct,held,fwd,recnew,check'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
AR = ap.parse_args()
ONLY = set(w for w in AR.only.split(',') if w)
WORDS = ['main', 'stale', 'lie', 'down', 'replay', 'direct', 'held', 'fwd', 'recnew', 'check', 'revoke', 'removed', 'rows', 'workoff', 'earn', 'tsq']   # (round 965: revoke, PY-R1, outside the default list; round 969: removed PY14, rows PY15, outside it too; round 971: workoff PY16, earn PY17 PY18 PY20 PY21 PY22, tsq PY19, outside it too)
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
                   **({'tickets': {'limit_micro': 2000000, 'key': s.tkey}, 'work': {'confirm_days_test': 1, 'confirm_by_date_alone': True}} if earn else {}),   # (TEST values: none is the economy's) 'network': {'cluster': s.cluster.hex(), 'pool': s.pool.hex(), 'dist': s.dist.hex()},
                   'signers': {'threshold': 1, 'list': [{'key': s.key, 'intake': s.intake, 'addresses': ''}]}, 'parameters_version': 0,
                   'economy': {'stake': None, 'welcome_allowance': None, 'vesting': None, 'penalties': None, 'company_share': None, 'company_start_balance': None, 'transfer': None}}, open(s.rules, 'w'), indent=1)
        s.addr = '127.0.0.1:%d' % port; s.states = {}   # epoch -> its state file, kept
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
def recnew_chain(L, Z):   # PY12 (its ledger half)
    new_rec = hashlib.blake2b(b'test_pay new recovery', digest_size=32).digest(); t = L.clock(); orec = R.ownrec(Z.seed, R.ed_pub(new_rec), t)
    signed = R.recnew(Z.rec, orec); rn = signed[:178]
    a0 = back_of(L.put(rn + bytes(64))[1]); a1 = back_of(L.put(signed)[1]); a2 = back_of(L.put(signed)[1]); n = len(L.lines('RECNEW')); e, summ = L.next_day(); t = L.clock()
    k_old, k_new = hashlib.blake2b(b'test_pay key by old words', digest_size=32).digest(), hashlib.blake2b(b'test_pay key by new words', digest_size=32).digest()
    s_old = back_of(L.put(R.succeed(Z.rec, Z.pub, R.ed_pub(k_old), t))[1]); s_new = back_of(L.put(R.succeed(new_rec, Z.pub, R.ed_pub(k_new), t))[1])
    check('PY12', a0 == ('no', 4, 1) and a1[:2] == ('back', 1) and a2 == ('no', 4, 4) and n == 1 and '1 RECNEW' in summ and s_old == ('no', 2, 1) and s_new[:2] == ('back', 1),
          'not signed %s; signed %s; again %s; RECNEW lines %d; after the epoch a SUCCEED by the old words %s, by the new %s' % (a0, a1, a2, n, s_old, s_new))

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
    if ONLY & {'main', 'stale', 'lie', 'down', 'held', 'fwd', 'check', 'revoke', 'removed', 'workoff'}: M = guard(main_chain, 'PY main', L)   # (the chains below stand on the main one's two homes)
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
