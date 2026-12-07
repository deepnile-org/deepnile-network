# Round 389: mt-block v2.145, docs\member-offer-spec.md 19 (the device's own head always has a place; program-spec 56's LA-R2), with
# members of the mini's layers 25 on (fake ones, chain-spec 15, for W1, W4, W7 and W8; real ones on the CPU for W2, W3, W5 and W6,
# which act on an offer read after the start) and its head on the CPU (CUDA_VISIBLE_DEVICES=-1 on
# every process, MT_BLOCK_HEAD_NGL=0); every model process under memguard.py's guard. "Its own head" is a head run with the member's
# own key file (MT_BLOCK_KEY_FILE: the same device's head and member share it).
#   W1 the offer's places 0: its own head's raw join served (the OWN line says "places 0"), a stranger's refused `every session of this
#      member is in use`; the probes: its own free 1 and no jd, the stranger's free 0
#   W2 stop now from the start: its own head (a real head) served, its text the reference's; a stranger's raw join refused "its owner
#      stopped it (stop now)"
#   W3 stop now mid-answer at A (places 2): a stranger's head on A and B told goodbye at A, its text the reference's; its own head's on A
#      not told, its text the reference's; A's stop line names 1 kept
#   W4 A's one place held by a stranger's head (on A and B): its own head joins A, A's OWN preempted line, the stranger's head saw
#      PREEMPTED and goes on with B, both texts the reference's
#   W5 a lowering to 0 mid-answer at A (places 2) with its own head's and a stranger's sessions: the stranger's head given notice (one
#      told), its own not, both texts the reference's
#   W6 its own head parked between two turns, stop now in the gap: its UNPARK at A, both turns the reference's
#   W7 a forged own key (the member's key, signed by another): ERROR "no identity" (I23)
#   W8 LA-R1 (release-profile-spec 4.2's {card_out}): a member with MT_BLOCK_CARD_OUT empty says no CARD line and writes no card; the
#      control, a member with a path (MT_BLOCK_CARD_D=8, a test switch), writes its card
#   W9 round 393: a real member metered (its offer's month_mb 1000): its own head's answer leaves its line's day at 0.00 MB (its
#      LINE session line: bytes served, 0.00 MB in 24 h), a stranger's head's answer after it raises it; with --old-exe (v2.145) the
#      own head's answer counted (the measure)
#   python tools\mt-block\suite\test_own.py [--exe ...\mt-block-r389.exe] [--only W1,W3] [--passes 10] [--guard-ok]
# W3, W4, W5 and W6 depend on where the change falls in an answer: they run --passes times. Never beside the towers' training guard
# unless --guard-ok (the manager's word: its guard counts only processes on the card, and every process here is kept off the card).
# Round 760: a hand-made join carries hsig2 (MTB2-HD2), required since round 496 (round 696: W1 and W2 refused "no identity").
# Round 696: with --card a fake member is made without MT_BLOCK_NGL (round 692: --card's members' NGL made every fake member refuse to start).
import argparse, json, os, re, socket, struct, subprocess, sys, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r389.exe'))
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--old-exe', default='')   # round 393: W9 on this binary too (the measure: v2.145 counts its own head's bytes)
ap.add_argument('--only', default='')
ap.add_argument('--passes', type=int, default=1)
ap.add_argument('--out', default=os.path.join(os.path.join(TREE, r'results\r389'), 'own-' + time.strftime('%H%M%S')))
ap.add_argument('--guard-ok', action='store_true')
ap.add_argument('--card', action='store_true', help='round 679 (G.42 (f)): the card visible, members at --ngl, heads at --head-ngl; memguard\'s card mode')
ap.add_argument('--ngl', type=int, default=99); ap.add_argument('--head-ngl', type=int, default=0)
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.out = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.out)
os.makedirs(ARGS.out, exist_ok=True)
if ARGS.card: os.environ['LAB_MEM_CARD'] = '1'; os.environ.pop('CUDA_VISIBLE_DEVICES', None)   # round 679: memguard's card mode (round 677) before its import
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb
import ed25519
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []; PROCS = []
import atexit
def _kill_all():
    for p in PROCS:
        try: p.kill()
        except Exception: pass
atexit.register(_kill_all)
def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    with open(os.path.join(ARGS.out, 'own.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-6s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(n): return os.path.join(ARGS.out, n)
def guards_running():
    if os.name != 'nt': return []
    try:
        out = subprocess.run(['powershell', '-NoProfile', '-Command', "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'M3[0-9]+-guard' } | ForEach-Object { $_.ProcessId }"], capture_output=True, text=True, timeout=60).stdout
        return [x for x in out.split() if x.strip().isdigit()]
    except Exception: return ['?']

BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
if ARGS.card: BASE_ENV.pop('CUDA_VISIBLE_DEVICES'); BASE_ENV.update({'MT_BLOCK_NGL': str(ARGS.ngl), 'MT_BLOCK_HEAD_NGL': str(ARGS.head_ngl)})   # round 679 (G.42 (f)): the card visible
def clean_env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MT_BLOCK_') or k.startswith('MTL_'): e.pop(k)
    e.update(BASE_ENV); e.update(extra or {}); return e
P = [43900 + (os.getpid() % 150) * 10]
def port():
    while True:
        P[0] += 1
        if P[0] > 49999: P[0] = 43900
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()
def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''

class Key:   # a seed's 64 hex is a key file mt-id.h reads; its public key from the suite's ed25519.py
    def __init__(self, tag):
        self.seed = os.urandom(32); self.pk = ed25519.public_key(self.seed); self.hex = self.pk.hex(); self.file = F(tag + '.key')
        open(self.file, 'w', newline='\n').write(self.seed.hex() + '\n')
class Forged:   # the member's own public key, a stranger's secret: its signature cannot be the key's
    def __init__(self, own, other): self.seed, self.pk, self.hex = other.seed, own.pk, own.hex
SEQ = [10]
def write_offer(path, **kw):   # a temporary file and a rename, seq raised (as the engine writes it)
    SEQ[0] += 1; o = {'v': 1, 'seq': SEQ[0], 'stop_now': False}; o.update(kw)
    open(path + '.tmp', 'w', newline='\n').write(json.dumps(o)); os.replace(path + '.tmp', path)

class Member:   # a fake member (chain-spec 15) of the mini's layers 25 on; real=True: a real one (the model's layers on the CPU), since a
    # fake member acts on no offer read after its start (mt-block.cpp's offer watch: "a fake member: nothing more", plan 04.2)
    def __init__(self, tag, env=None, key=None, offer=None, real=False):
        self.port, self.tag = port(), tag
        e = clean_env({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1'})
        if not real: e['MT_BLOCK_FAKE'] = '1'; e.pop('MT_BLOCK_NGL', None)   # round 696: a fake member without MT_BLOCK_NGL (--card's BASE_ENV carries it; chain-spec 15 refuses a fake member with it)
        if key: e['MT_BLOCK_KEY_FILE'] = key.file
        if offer: e['MT_BLOCK_OFFER'] = offer
        e.update(env or {})
        guard(3.0 if real else 0.05, 'member ' + tag)
        self.out = F(tag + '.txt')
        self.p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, '25', str(self.port)], stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < (300 if real else 120):
            if 'MEMBER ready' in self.text() or self.p.poll() is not None: break
            time.sleep(0.2)
        self.ready = 'MEMBER ready' in self.text()
    def text(self): return rd(self.out)
    def lines(self, w): return [l for l in self.text().splitlines() if w in l]
    def kill(self):
        try: self.p.kill()
        except Exception: pass
def stop(*ms):
    for m in ms: m.kill()
    time.sleep(0.5)

def head_bg(tag, ports, n_gen, env=None, key=None):   # a plain `mt-block head` on the CPU -> (Popen, out file)
    e = clean_env(env); out = F(tag + '.out.txt')
    if key: e['MT_BLOCK_KEY_FILE'] = key.file
    guard(5.0, 'head ' + tag)
    p = subprocess.Popen([ARGS.exe, 'head', ARGS.model, '25', str(n_gen), out, ','.join(str(x) for x in ports)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e)
    PROCS.append(p); return p, out
def head(tag, ports, n_gen, env=None, key=None, timeout=600):
    p, out = head_bg(tag, ports, n_gen, env, key)
    try: p.wait(timeout)
    except subprocess.TimeoutExpired: p.kill()
    return p.returncode, out
def wait_p(p, t=600):
    try: p.wait(t)
    except subprocess.TimeoutExpired: p.kill()
def text_of(out):
    try: s = open(out, 'rb').read().replace(b'\r\n', b'\n')
    except OSError: return None
    i = s.find(b'\nTEXT ')
    if i < 0: return None
    t = s[i + 6:]; t = t[:-1] if t.endswith(b'\n') else t
    return t.decode('utf-8', 'replace')
def all_of(out): return rd(out) + rd(out + '.stdout') + rd(out + '.err')
REFS = {}
def ref(n_gen, turns=None, real=False):   # the public reference's text: one public member (fake, or real), a head of no key file
    k = (n_gen, tuple(turns or ()), real)
    if k not in REFS:
        m = Member('ref-%d-%d-m' % (n_gen, len(REFS)), env={'MT_BLOCK_DELAY_MS': '0'}, real=real)
        e = {}
        if turns:
            tf = F('ref-%d-turns.txt' % len(REFS)); open(tf, 'w', encoding='utf-8', newline='\n').write(''.join(json.dumps(t) + '\n' for t in turns)); e['MT_BLOCK_TURNS_FILE'] = tf
        rc, o = head('ref-%d-%d' % (n_gen, len(REFS)), [m.port], n_gen, env=e); REFS[k] = text_of(o); stop(m)
    return REFS[k]

# ---- a raw MTB2 head (the suite's way): HELLO with idv 3 signed by a key, or idv 2 (unnamed); the reply's raw bytes
def hdr2(t, mid=0, pos0=0, n=0, nb=0): return b'MTB2' + struct.pack('<HHIiII', 2, t, mid, pos0, n, nb)
def recv_n(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise ConnectionError('closed')
        b += c
    return b
SHAPE = {}
def shape(m):   # its block's identity, from an unnamed probe
    if m.port not in SHAPE:
        s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5)
        js = json.dumps({'v': 2, 'model': 'x', 'split': 25, 'last': 0, 'n_embd': 0, 'inst': 'probe', 'intent': 'probe', 'idv': 2, 'eph': os.urandom(32).hex()}).encode()
        s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js); h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace'); s_.close()
        j = json.loads(body) if t == 2 else {}
        if t != 2:
            mm = re.search(r'layers (\d+)-(\d+) of model (\S+), width (\d+)', body)
            j = {'model': mm.group(3), 'split': int(mm.group(1)), 'last': int(mm.group(2)), 'n_embd': int(mm.group(4)), 'pv': 0} if mm else {}
        SHAPE[m.port] = j
    return SHAPE[m.port]
def hello(m, intent, key=None, keep=False):   # -> (type, code, json or text, socket if kept)
    sh = shape(m); eph = os.urandom(32); inst = 'raw-' + os.urandom(4).hex()
    j = {'v': 2, 'model': sh['model'], 'split': sh['split'], 'last': sh['last'], 'n_embd': sh['n_embd'], 'inst': inst, 'intent': intent, 'version': 'test_own', 'pv': sh.get('pv', 0), 'eph': eph.hex(), 'notice': 1}
    if intent == 'join': j['conv'] = os.urandom(8).hex()
    if key:
        g = ed25519.head_greeting(eph, key.pk, sh['model'], sh['split'], sh['last'], sh['n_embd'], inst, intent)
        j.update({'idv': 3, 'hkey': key.hex, 'hsig': ed25519.sign(key.seed, g).hex()})
        if intent == 'join': j['hsig2'] = ed25519.sign(key.seed, ed25519.head_join_fields(g, j['conv'], 0, 1, '0', '0', j['pv'])).hex()   # round 760: hsig2 in a join (MTB2-HD2, KEY-I5: required since round 496; vs, est_kb and open_n absent, read as 0)
    else: j['idv'] = 2
    js = json.dumps(j).encode(); s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5)
    s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js); h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); raw = recv_n(s_, nb)
    body = raw.decode(errors='replace'); jj = json.loads(body) if t == 2 else body
    if keep: return t, n, jj, s_
    s_.close(); return t, n, jj, None
def close(*ss):
    for s_ in ss:
        try:
            if s_: s_.close()
        except Exception: pass
def wait_for(pred, limit, step=0.1):
    t0 = time.time()
    while time.time() - t0 < limit:
        if pred(): return True
        time.sleep(step)
    return pred()
def fr(j, k): return j.get(k) if isinstance(j, dict) else None

# ======================================================================== the cases
def w1():
    own, st = Key('W1-own'), Key('W1-stranger'); off = F('W1.offer'); write_offer(off, places=0)
    A = Member('W1-A', key=own, offer=off)
    try:
        _, _, po, _ = hello(A, 'probe', key=own); _, _, ps, _ = hello(A, 'probe', key=st)
        to, _, jo, ko = hello(A, 'join', key=own, keep=True); time.sleep(0.3)
        ts, cs, bs, _ = hello(A, 'join', key=st)
        own_line = A.lines('OWN: session'); close(ko)
        ok = (A.ready and fr(po, 'free') == 1 and isinstance(po, dict) and 'jd' not in po and fr(ps, 'free') == 0 and to == 2 and ts == 5
              and 'every session of this member is in use' in str(bs) and len(own_line) == 1 and 'places 0' in own_line[0])
        result('W1', ok, 'places 0: its own probe free %s (jd %s), a stranger\'s free %s; its own join %s, its OWN line %r; a stranger\'s join type %s code %s %r'
               % (fr(po, 'free'), 'none' if isinstance(po, dict) and 'jd' not in po else fr(po, 'jd'), fr(ps, 'free'), to, own_line[:1], ts, cs, str(bs)[:70]))
    finally: stop(A)

def w2():
    own, st = Key('W2-own'), Key('W2-stranger'); off = F('W2.offer'); write_offer(off, stop_now=True, places=2)
    r = ref(32, real=True); A = Member('W2-A', key=own, offer=off, real=True)
    try:
        stopped = wait_for(lambda: len(A.lines('OFFER: stop now')) >= 1, 10)
        ts, cs, bs, _ = hello(A, 'join', key=st)
        rc, o = head('W2-own', [A.port], 32, key=own); t1 = text_of(o)
        ok = stopped and bool(r) and t1 == r and ts == 5 and 'its owner stopped it (stop now)' in str(bs) and len(A.lines('JOIN session')) == 1
        result('W2', ok, 'stop now said %s; a stranger\'s join type %s %r; its own head exit %s, its text %s; JOIN lines %d; OWN %r'
               % (stopped, ts, str(bs)[:60], rc, 'the reference' if t1 == r else 'DIFFERS: %r' % (t1 or '')[:60], len(A.lines('JOIN session')), A.lines('OWN: session')[:1]))
    finally: stop(A)

def w3(tag):
    own, st = Key(tag + '-own'), Key(tag + '-stranger'); off = F(tag + '.offer'); write_offer(off, places=2)
    r = ref(96, real=True); slow = {'MT_BLOCK_DELAY_MS': '120'}
    A = Member(tag + '-A', env=slow, key=own, offer=off, real=True); B = Member(tag + '-B', env=slow, real=True)
    try:
        po, oo = head_bg(tag + '-ho', [A.port], 96, key=own); ps, os_ = head_bg(tag + '-hs', [A.port, B.port], 96, key=st)
        joined = wait_for(lambda: len(A.lines('JOIN session')) >= 2, 120); time.sleep(2.0)
        write_offer(off, places=2, stop_now=True)
        for p in (po, ps): wait_p(p)
        to_, ts = text_of(oo), text_of(os_); lo, ls = all_of(oo), all_of(os_)
        bye_s = ('port %d) said goodbye' % A.port) in ls; bye_o = ('port %d) said goodbye' % A.port) in lo
        stop_l = A.lines('OFFER: stop now')
        ok = joined and bool(r) and to_ == r and ts == r and bye_s and not bye_o and len(stop_l) == 1 and '1 of its own device\'s head kept' in stop_l[0]
        result(tag, ok, 'both joined %s; the stranger\'s head saw A\'s goodbye %s, its text %s; its own head\'s goodbye from A %s, its text %s; A\'s stop line %r'
               % (joined, bye_s, 'the reference' if ts == r else 'DIFFERS', bye_o, 'the reference' if to_ == r else 'DIFFERS: %r' % (to_ or '')[:60], stop_l[:1]))
    finally: stop(A, B)

def w4(tag):
    own, st = Key(tag + '-own'), Key(tag + '-stranger'); off = F(tag + '.offer'); write_offer(off, places=1)
    r = ref(96); slow = {'MT_BLOCK_DELAY_MS': '120'}
    A = Member(tag + '-A', env=slow, key=own, offer=off); B = Member(tag + '-B', env=slow)
    try:
        ps, os_ = head_bg(tag + '-hs', [A.port, B.port], 96, key=st)
        joined = wait_for(lambda: len(A.lines('JOIN session')) >= 1, 120); time.sleep(2.0)
        po, oo = head_bg(tag + '-ho', [A.port], 96, key=own)
        for p in (po, ps): wait_p(p)
        to_, ts = text_of(oo), text_of(os_); ls = all_of(os_)
        pre = A.lines('of another head preempted for its own device\'s head')
        ok = joined and bool(r) and to_ == r and ts == r and len(pre) == 1 and 'PREEMPTED' in ls and len(A.lines('JOIN session')) == 2
        result(tag, ok, 'the stranger joined A %s; A\'s OWN preempted lines %d; the stranger\'s head saw PREEMPTED %s, its text %s; its own head\'s text %s; JOIN lines at A %d'
               % (joined, len(pre), 'PREEMPTED' in ls, 'the reference' if ts == r else 'DIFFERS', 'the reference' if to_ == r else 'DIFFERS: %r' % (to_ or '')[:60], len(A.lines('JOIN session'))))
    finally: stop(A, B)

def w5(tag):
    own, st = Key(tag + '-own'), Key(tag + '-stranger'); off = F(tag + '.offer'); write_offer(off, places=2)
    r = ref(96, real=True); slow = {'MT_BLOCK_DELAY_MS': '120', 'MT_BLOCK_TEST_NOTICE_S': '20'}
    A = Member(tag + '-A', env=slow, key=own, offer=off, real=True); B = Member(tag + '-B', env=slow, real=True)
    try:
        po, oo = head_bg(tag + '-ho', [A.port], 96, key=own); ps, os_ = head_bg(tag + '-hs', [A.port, B.port], 96, key=st)
        joined = wait_for(lambda: len(A.lines('JOIN session')) >= 2, 120); time.sleep(2.0)
        write_offer(off, places=0)
        for p in (po, ps): wait_p(p)
        to_, ts = text_of(oo), text_of(os_); lo, ls = all_of(oo), all_of(os_)
        low = A.lines('OFFER: lowered to 0 places')
        ok = joined and bool(r) and to_ == r and ts == r and 'gives notice' in ls and 'gives notice' not in lo and len(low) >= 1 and '1 sessions above it, 1 told by notice' in low[0]
        result(tag, ok, 'both joined %s; A\'s lowering line %r; the stranger\'s head given notice %s, its text %s; its own head given notice %s, its text %s'
               % (joined, low[:1], 'gives notice' in ls, 'the reference' if ts == r else 'DIFFERS', 'gives notice' in lo, 'the reference' if to_ == r else 'DIFFERS: %r' % (to_ or '')[:60]))
    finally: stop(A, B)

def w6(tag):
    own = Key(tag + '-own'); off = F(tag + '.offer'); write_offer(off, places=2); turns = ['Now say it again in one short sentence.']
    r = ref(48, turns, real=True); A = Member(tag + '-A', key=own, offer=off, real=True)
    try:
        tf = F(tag + '-turns.txt'); open(tf, 'w', encoding='utf-8', newline='\n').write(''.join(json.dumps(t) + '\n' for t in turns))
        ph, oh = head_bg(tag + '-h', [A.port], 48, key=own, env={'MT_BLOCK_TURNS_FILE': tf, 'MT_BLOCK_TURN_GAP_MS': '8000', 'MT_BLOCK_PARK_S': '60'})
        parked = wait_for(lambda: len(A.lines('PARK session')) >= 1, 240)
        write_offer(off, places=2, stop_now=True)
        stopped = wait_for(lambda: len(A.lines('OFFER: stop now')) >= 1, 5)
        wait_p(ph); th = text_of(oh)
        rel = [l for l in A.lines('PARK session') if 'released' in l]
        ok = parked and stopped and not rel and len(A.lines('UNPARK session')) >= 1 and bool(r) and th == r
        result(tag, ok, 'parked %s; stop now said %s; released %d; UNPARK at A %d; the text of both turns %s'
               % (parked, stopped, len(rel), len(A.lines('UNPARK session')), 'the reference' if th == r else 'DIFFERS: %r' % (th or '')[:60]))
    finally: stop(A)

def w7():
    own, other = Key('W7-own'), Key('W7-other'); off = F('W7.offer'); write_offer(off, places=0)
    A = Member('W7-A', key=own, offer=off)
    try:
        t, c, b, _ = hello(A, 'join', key=Forged(own, other))
        ok = t == 5 and 'no identity' in str(b) and not A.lines('JOIN session') and not A.lines('OWN: session')
        result('W7', ok, 'a forged own key: type %s code %s %r; JOIN lines %d, OWN lines %d' % (t, c, str(b)[:60], len(A.lines('JOIN session')), len(A.lines('OWN: session'))))
    finally: stop(A)

def w8():   # LA-R1 (release-profile-spec 4.2's {card_out}): an empty MT_BLOCK_CARD_OUT writes no card; a path writes one (the control)
    cf = F('W8-B.card'); A = Member('W8-A', env={'MT_BLOCK_CARD_OUT': '', 'MT_BLOCK_CARD_D': '8'}); B = Member('W8-B', env={'MT_BLOCK_CARD_OUT': cf, 'MT_BLOCK_CARD_D': '8'})
    try:
        made = wait_for(lambda: os.path.exists(cf) and os.path.getsize(cf) > 0, 40); time.sleep(2.0)
        cards_a = [f for f in os.listdir(ARGS.out) if f.startswith('W8-A') and f.endswith('.card')]
        ok = A.ready and B.ready and made and not A.lines('CARD:') and not cards_a and len(B.lines('CARD:')) >= 1
        result('W8', ok, 'an empty MT_BLOCK_CARD_OUT: CARD lines %d, card files %d; the control with a path: its card written %s (%d bytes), CARD lines %d'
               % (len(A.lines('CARD:')), len(cards_a), made, os.path.getsize(cf) if os.path.exists(cf) else -1, len(B.lines('CARD:'))))
    finally: stop(A, B)

LINE_RE = re.compile(r'LINE session (\d+): (\d+) bytes served \(([\d.]+) MB in 24 h')
def w9_on(tag, exe):   # -> (own session's (bytes, MB in 24 h), stranger's after it), from the member's LINE session lines
    own, st = Key(tag + '-own'), Key(tag + '-stranger'); off = F(tag + '.offer'); write_offer(off, places=2, month_mb=1000)
    keep = ARGS.exe; ARGS.exe = exe
    try:
        A = Member(tag + '-A', key=own, offer=off, real=True)
        try:
            rc1, o1 = head(tag + '-ho', [A.port], 32, key=own); l1 = wait_for(lambda: len(LINE_RE.findall(A.text())) >= 1, 10)
            rc2, o2 = head(tag + '-hs', [A.port], 32, key=st); l2 = wait_for(lambda: len(LINE_RE.findall(A.text())) >= 2, 10)
            ls = LINE_RE.findall(A.text())
            return A.ready, [(int(b), float(m)) for (_, b, m) in ls], text_of(o1), text_of(o2)
        finally: stop(A)
    finally: ARGS.exe = keep
def w9():
    r = ref(32, real=True)
    ok_ready, ls, t1, t2 = w9_on('W9', ARGS.exe)
    ok = ok_ready and len(ls) == 2 and ls[0][0] > 0 and ls[0][1] == 0.0 and ls[1][0] > 0 and ls[1][1] > 0.0 and bool(r) and t1 == r and t2 == r
    result('W9', ok, 'a metered member: its own head\'s session %s (bytes served, MB in 24 h), a stranger\'s after it %s; both texts %s'
           % (ls[0] if ls else None, ls[1] if len(ls) > 1 else None, 'the reference' if (t1 == r and t2 == r) else 'DIFFER'))
    if ARGS.old_exe:
        okr, lo, _, _ = w9_on('W9old', os.path.abspath(ARGS.old_exe))
        result('W9old', okr and len(lo) >= 1 and lo[0][1] > 0.0, 'the measure on %s: its own head\'s session %s (counted on the line: the fault)' % (os.path.basename(ARGS.old_exe), lo[0] if lo else None))

def main():
    gs = guards_running()
    if gs and not ARGS.guard_ok: log('STOP: a towers guard runs (%s): not started (--guard-ok only on the manager\'s word)' % ','.join(gs)); return 2
    log('test_own: %s; the mini %s; out %s; %.1f GB free; guards %s' % (ARGS.exe, ARGS.model, ARGS.out, avail_gb(), gs or 'none'))
    if want('W1'): w1()
    if want('W2'): w2()
    if want('W7'): w7()
    if want('W8'): w8()
    if want('W9'): w9()   # round 393
    for k in range(ARGS.passes):
        sfx = '' if ARGS.passes == 1 else '-%d' % (k + 1)
        if want('W3'): w3('W3' + sfx)
        if want('W4'): w4('W4' + sfx)
        if want('W5'): w5('W5' + sfx)
        if want('W6'): w6('W6' + sfx)
    n_ok = sum(1 for _, ok in RESULTS if ok)
    log('SUMMARY %d of %d passed%s' % (n_ok, len(RESULTS), '' if n_ok == len(RESULTS) else ': failed ' + ', '.join(n for n, ok in RESULTS if not ok)))
    return 0 if n_ok == len(RESULTS) else 1

if __name__ == '__main__': sys.exit(main())
