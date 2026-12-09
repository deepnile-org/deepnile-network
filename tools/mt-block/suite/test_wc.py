# Round 968 (docs/block-layer-spec.md 8l): the work count in a block session, mt-block v2.237. WRITTEN IN ROUND 968 AND NOT RUN YET
# (every trial is gathered at the end): the first run of each case is its own trial, and a case that fails then may be the
# case's fault. Fake members (chain-spec 15) of the mini's layers 25 on and a plain `mt-block head` on the CPU
# (CUDA_VISIBLE_DEVICES=-1 on every process, MT_BLOCK_HEAD_NGL=0), every model process under memguard.py's guard; the harness is
# test_own.py's. The lab's tickets come from the binary's own one-shot `wc-ticket` (a test one-shot), so this file signs nothing
# of the ledger's; the head's part of a raw join (MTB2-HD1, MTB2-HD2, MTB2-HD3) is signed here with the suite's ed25519.py.
#   WC1  a stranger's head with a valid ticket, 64 steps: the member counts the session, every count kept, no STEP held, the final
#        count covers every row it served, one kept count's file (its plain fields read here); the text is the uncounted run's
#   WC2  the head stops counting after its 40th answered step (MT_BLOCK_TEST_NO_COUNT): the member holds a STEP at 1,024 rows
#        ahead and ends "no count"; the head goes on with its own member; the text is the uncounted run's
#   WC3  every count's signature wrong (MT_BLOCK_TEST_BAD_COUNT): three dropped, "bad counts", no file; the text the same
#   WC4  a raw join with the ticket of another head: under MT_BLOCK_ECONOMY_REQUIRE=1 ERROR COUNT "the ticket" and no place
#        taken (WC4r); without it served, its HELLO_OK without "wc" (WC4)
#   WC5  a ticket of 900 millionths (300 rows at these units' A): the head says once that it holds no other ticket, the member
#        ends "the ticket is spent"; the text the same
#   WC6  the head runs with the member's own key: no ticket read, no count, no bound over 1,100 steps
#   WC7  a raw join without a ticket: refused "no ticket" under REQUIRE (WC7r), served uncounted without (WC7)
#   WC8  the switch unset on both sides: no COUNT line, no file, the text the reference's (WC8); set at the head alone (WC8h)
#        and at the member alone (WC8m): served uncounted, said, the text the same. (The A-cases of run_suite.py against
#        v2.236's bytes are the regression proper and are owed beside this.)
#   WC9  a raw join counted, then a second with the same channel id: refused "the ticket" under REQUIRE (WC9r), uncounted
#        without (WC9)
#   python tools/mt-block/suite/test_wc.py [--exe .../mt-block-r968.exe] [--only WC1,WC4r] [--guard-ok]
# A case that runs across midnight UTC is void (a ticket's epoch): run it again.
import argparse, json, os, re, socket, struct, subprocess, sys, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, 'llama.cpp-mt-r952', 'mt-block-r968.exe'))
ap.add_argument('--model', default=os.path.join(TREE, 'models', 'r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--only', default='')
ap.add_argument('--out', default=os.path.join(TREE, 'results', 'r968', 'wc-' + time.strftime('%H%M%S')))
ap.add_argument('--guard-ok', action='store_true')
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.out = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.out)
os.makedirs(ARGS.out, exist_ok=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard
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
    with open(os.path.join(ARGS.out, 'wc.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-6s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(n): return os.path.join(ARGS.out, n)
def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''

MH = 'c9' * 16                      # a made-up model hash for the units template
UNITS = F('units.txt'); open(UNITS, 'w', newline='\n').write('%s 5 25 40\n' % MH)   # units of 5 layers from 25 to 39: a member of layers 25 on holds units 0 to 2
UENV = {'MT_BLOCK_UNITS_FILE': UNITS, 'MT_BLOCK_UNITS_MODEL': MH}
A_UNIT = 1000000                    # each unit's active parameters in rules.txt: a row of the three units costs 3 millionths of a work unit
CLUSTER, POOL = '11' * 32, '22' * 32
TSEED = os.urandom(32).hex()        # the lab's ticket key, of this run
BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
def clean_env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MT_BLOCK_') or k.startswith('MTL_'): e.pop(k)
    e.update(BASE_ENV); e.update(UENV); e.update(extra or {}); return e
P = [30200 + (os.getpid() % 150) * 10]   # the lab's test ports (30000-48999)
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 30200
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()
class Key:   # a seed's 64 hex is a key file mt-id.h reads; its public key from the suite's ed25519.py
    def __init__(self, tag):
        self.seed = os.urandom(32); self.pk = ed25519.public_key(self.seed); self.hex = self.pk.hex(); self.file = F(tag + '.key')
        open(self.file, 'w', newline='\n').write(self.seed.hex() + '\n')
def epoch(): return int(time.time()) // 86400
def ticket(head_hex, limit, ep=None):   # -> (the ticket's 230 hex, the ticket key's public half): the binary's test one-shot
    r = subprocess.run([ARGS.exe, 'wc-ticket', TSEED, CLUSTER, POOL, str(epoch() if ep is None else ep), os.urandom(16).hex(), head_hex, str(limit)], capture_output=True, text=True, timeout=60, env=clean_env())
    w = r.stdout.split()
    if r.returncode != 0 or len(w) != 2 or len(w[0]) != 230: raise RuntimeError('wc-ticket: exit %s: %s %s' % (r.returncode, r.stdout[:200], r.stderr[:200]))
    return w[0], w[1]
TPUB = [None]
def folder(tag, tickets=(), intake=True):   # a folder as a node would write it (block-layer-spec 8l.7) -> its path
    if TPUB[0] is None: TPUB[0] = ticket('00' * 32, 1)[1]
    d = F(tag + '-econ'); os.makedirs(d, exist_ok=True)
    lines = ['# written by test_wc.py', 'net %s %s' % (CLUSTER, POOL), 'tkey 0 %s' % TPUB[0], 'active %s %d %d %d' % (MH, A_UNIT, A_UNIT, A_UNIT)]
    if intake: lines.append('intake %s' % os.urandom(32).hex())
    open(os.path.join(d, 'rules.txt'), 'w', newline='\n').write('\n'.join(lines) + '\n')
    open(os.path.join(d, 'tickets.txt'), 'w', newline='\n').write(''.join(t + '\n' for t in tickets))
    return d
def econ(d, **kw): e = {'MT_BLOCK_ECONOMY': '1', 'MT_BLOCK_ECONOMY_DIR': d}; e.update(kw); return e
def kept(d):   # the kept counts' files of a folder -> [their plain fields]
    out = []
    for root, _, fs in os.walk(os.path.join(d, 'counts')):
        for f in fs:
            b = open(os.path.join(root, f), 'rb').read()
            if not f.endswith('.wc') or len(b) < 57 + 32 or b[:5] != b'DNKC1': out.append({'bad': f}); continue
            ep, = struct.unpack('<I', b[5:9]); kind = b[25]; seq, amount, a, micro = struct.unpack('<IQQQ', b[26:54]); flags = b[54]; ln, = struct.unpack('<H', b[55:57])
            out.append({'file': f, 'epoch': ep, 'channel': b[9:25].hex(), 'kind': kind, 'seq': seq, 'amount': amount, 'A': a, 'micro': micro, 'flags': flags, 'whole': len(b) == 57 + ln + 32, 'dir': os.path.basename(root)})
    return out

class Member:   # a fake member (chain-spec 15) of the mini's layers 25 on
    def __init__(self, tag, env=None, key=None):
        self.port, self.tag = port(), tag
        e = clean_env({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1', 'MT_BLOCK_FAKE': '1', 'MT_BLOCK_DELAY_MS': '0'})
        if key: e['MT_BLOCK_KEY_FILE'] = key.file
        e.update(env or {})
        guard(0.05, 'member ' + tag)
        self.out = F(tag + '.txt')
        self.p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, '25', str(self.port)], stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < 120:
            if 'MEMBER ready' in self.text() or self.p.poll() is not None: break
            time.sleep(0.2)
        self.ready = 'MEMBER ready' in self.text()
    def text(self): return rd(self.out)
    def err(self): return rd(self.out + '.err')
    def lines(self, w): return [l for l in (self.text() + self.err()).splitlines() if w in l]
    def kill(self):
        try: self.p.kill()
        except Exception: pass
def stop(*ms):
    for m in ms: m.kill()
    time.sleep(0.5)
def head(tag, ports, n_gen, env=None, key=None, timeout=1800):   # a plain `mt-block head` on the CPU -> (exit, out file)
    e = clean_env(env); out = F(tag + '.out.txt')
    if key: e['MT_BLOCK_KEY_FILE'] = key.file
    guard(5.0, 'head ' + tag)
    p = subprocess.Popen([ARGS.exe, 'head', ARGS.model, '25', str(n_gen), out, ','.join(str(x) for x in ports)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e)
    PROCS.append(p)
    try: p.wait(timeout)
    except subprocess.TimeoutExpired: p.kill()
    return p.returncode, out
def text_of(out):
    try: s = open(out, 'rb').read().replace(b'\r\n', b'\n')
    except OSError: return None
    i = s.find(b'\nTEXT ')
    if i < 0: return None
    t = s[i + 6:]; t = t[:-1] if t.endswith(b'\n') else t
    return t.decode('utf-8', 'replace')
def all_of(out): return rd(out) + rd(out + '.stdout') + rd(out + '.err')
REFS = {}
def ref(n_gen):   # the uncounted run's text: one member, a head of no key file, the switch unset on both
    if n_gen not in REFS:
        m = Member('ref-%d-m' % n_gen); rc, o = head('ref-%d' % n_gen, [m.port], n_gen); REFS[n_gen] = text_of(o); stop(m)
    return REFS[n_gen]
def same(o, n): r = ref(n); t = text_of(o); return r is not None and t == r

# ---- a raw MTB2 head: a join (idv 3) signed by a key, with a ticket and a channel when given (MTB2-HD3)
def hdr2(t, mid=0, pos0=0, n=0, nb=0): return b'MTB2' + struct.pack('<HHIiII', 2, t, mid, pos0, n, nb)
def recv_n(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise ConnectionError('closed')
        b += c
    return b
def lp(b): return struct.pack('<I', len(b)) + b
SHAPE = {}
def shape(m):   # its block's identity and its free places, from an unnamed probe
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5)
    js = json.dumps({'v': 2, 'model': 'x', 'split': 25, 'last': 0, 'n_embd': 0, 'inst': 'probe', 'intent': 'probe', 'idv': 2, 'eph': os.urandom(32).hex()}).encode()
    s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js); h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace'); s_.close()
    j = json.loads(body) if t == 2 else {}
    if t != 2:
        mm = re.search(r'layers (\d+)-(\d+) of model (\S+), width (\d+)', body)
        j = {'model': mm.group(3).rstrip(',;'), 'split': int(mm.group(1)), 'last': int(mm.group(2)), 'n_embd': int(mm.group(4)), 'pv': 0} if mm else {}
    if m.port not in SHAPE: SHAPE[m.port] = j
    return SHAPE[m.port]
def free(m):   # its free places now (a probe in its own shape)
    sh = shape(m); js = json.dumps({'v': 2, 'model': sh['model'], 'split': sh['split'], 'last': sh['last'], 'n_embd': sh['n_embd'], 'inst': 'probe', 'intent': 'probe', 'idv': 2, 'eph': os.urandom(32).hex()}).encode()
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5)
    s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js); h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace'); s_.close()
    return json.loads(body).get('free') if t == 2 else None
def join(m, key, ptk=None, chn=None):   # -> (type, code, json or text, the socket kept open)
    sh = shape(m); eph = os.urandom(32); inst = 'raw-' + os.urandom(4).hex()
    j = {'v': 2, 'model': sh['model'], 'split': sh['split'], 'last': sh['last'], 'n_embd': sh['n_embd'], 'inst': inst, 'intent': 'join', 'version': 'test_wc', 'pv': sh.get('pv', 0), 'eph': eph.hex(), 'notice': 1, 'conv': os.urandom(8).hex()}
    g = ed25519.head_greeting(eph, key.pk, sh['model'], sh['split'], sh['last'], sh['n_embd'], inst, 'join')
    j.update({'idv': 3, 'hkey': key.hex, 'hsig': ed25519.sign(key.seed, g).hex(), 'hsig2': ed25519.sign(key.seed, ed25519.head_join_fields(g, j['conv'], 0, 1, '0', '0', j['pv'])).hex()})
    if ptk is not None: j.update({'ptk': ptk, 'chn': chn, 'hsig3': ed25519.sign(key.seed, b'MTB2-HD3' + lp(g) + lp(ptk.encode()) + lp(chn.encode())).hex()})
    js = json.dumps(j).encode(); s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5)
    s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js); h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); raw = recv_n(s_, nb)
    return t, n, (json.loads(raw.decode(errors='replace')) if t == 2 else raw.decode(errors='replace')), s_
E_COUNT = 11

# ================================================================ the cases
def served_counted(m):   # its "COUNT session N ended: S rows served, C counted" lines -> [(S, C)]
    return [(int(a), int(b)) for a, b in re.findall(r'COUNT session \d+ ended: (\d+) rows served, (\d+) counted', m.text())]

if want('WC1'):
    hk = Key('WC1-head'); dh = folder('WC1-h', [ticket(hk.hex, 1 << 40)[0]]); dm = folder('WC1-m')
    a = Member('WC1-A', env=econ(dm)); rc, o = head('WC1', [a.port], 64, env=econ(dh), key=hk); time.sleep(1.0); t = all_of(o); sc = served_counted(a); k = kept(dm)
    sent = len(re.findall(r'COUNT sent', t)); fin = len(re.findall(r'COUNT final', t))
    ok = a.ready and rc == 0 and len(a.lines('COUNT join: its head\'s ticket and channel check')) == 1 and not a.lines('a STEP held') and not a.lines('dropped:') and not a.lines('not stored') \
         and len(sc) == 1 and sc[0][0] >= 64 and sc[0][0] == sc[0][1] and sent >= 4 and fin == 1 and 'COUNT on' in t \
         and len(k) == 1 and not k[0].get('bad') and k[0]['whole'] and k[0]['kind'] == 1 and k[0]['flags'] == 1 and k[0]['amount'] == sc[0][0] and k[0]['A'] == 3 * A_UNIT and k[0]['micro'] == 3 * k[0]['amount'] and k[0]['seq'] == sent + 1 \
         and k[0]['dir'] == str(k[0]['epoch']) and os.path.isdir(os.path.join(dh, 'used')) and len(os.listdir(os.path.join(dh, 'used'))) == 1 and same(o, 64)
    result('WC1', ok, 'ready %s; head exit %s; served and counted %s; counts sent %d, final %d; kept files %s; text %s' % (a.ready, rc, sc, sent, fin, k, 'the same' if same(o, 64) else 'DIFFERS')); stop(a)

def two(case, n_gen, head_env, limit=1 << 40):   # a counted stranger A and the head's own member B (its key the head's) -> (A, B, exit, out, A's folder)
    hk = Key(case + '-head'); dh = folder(case + '-h', [ticket(hk.hex, limit)[0]]); dm = folder(case + '-m')
    a = Member(case + '-A', env=econ(dm)); b = Member(case + '-B', env=econ(folder(case + '-b')), key=hk)
    e = econ(dh); e.update(head_env); rc, o = head(case, [a.port, b.port], n_gen, env=e, key=hk); time.sleep(1.0)
    return a, b, rc, o, dm

if want('WC2'):
    a, b, rc, o, dm = two('WC2', 1200, {'MT_BLOCK_TEST_NO_COUNT': '40'})
    held = re.findall(r'a STEP held: (\d+) rows served, (\d+) counted', a.text()); endl = a.lines('its work count: no count')
    ok = a.ready and b.ready and rc == 0 and len(held) == 1 and int(held[0][0]) - int(held[0][1]) >= 1024 and int(held[0][0]) - int(held[0][1]) < 1024 + 512 and len(endl) == 1 \
         and not b.lines('a STEP held') and len(b.lines('its head is this device\'s own or a friend\'s')) == 1 and same(o, 1200)
    result('WC2', ok, 'ready %s %s; head exit %s; A held at %s, ended %s; its own member never held %s; text %s' % (a.ready, b.ready, rc, held, [l[-90:] for l in endl], not b.lines('a STEP held'), 'the same' if same(o, 1200) else 'DIFFERS')); stop(a, b)

if want('WC3'):
    a, b, rc, o, dm = two('WC3', 300, {'MT_BLOCK_TEST_BAD_COUNT': '1'})
    dr = a.lines('dropped:'); endl = a.lines('its work count: bad counts')
    ok = a.ready and b.ready and rc == 0 and len(dr) == 3 and all('signature' in l for l in dr) and len(endl) == 1 and not kept(dm) and same(o, 300)
    result('WC3', ok, 'ready %s %s; head exit %s; dropped %d; ended %s; kept files %d; text %s' % (a.ready, b.ready, rc, len(dr), [l[-90:] for l in endl], len(kept(dm)), 'the same' if same(o, 300) else 'DIFFERS')); stop(a, b)

def raw_case(case, require, what):   # WC4, WC7, WC9 by a raw join; require: MT_BLOCK_ECONOMY_REQUIRE=1 at the member
    hk = Key(case + '-head'); other = Key(case + '-other'); dm = folder(case + '-m')
    a = Member(case + '-A', env=econ(dm, **({'MT_BLOCK_ECONOMY_REQUIRE': '1'} if require else {}))); f0 = free(a)
    if what == 'other': t, code, body, s_ = join(a, hk, ticket(other.hex, 1 << 40)[0], os.urandom(16).hex()); word, said = 'the ticket', 'another head'
    elif what == 'none': t, code, body, s_ = join(a, hk); word, said = 'no ticket', 'no ticket shown'
    else:
        ch = os.urandom(16).hex(); t1, c1, b1, s1 = join(a, hk, ticket(hk.hex, 1 << 40)[0], ch); first = t1 == 2 and b1.get('wc') == 1; s1.close(); time.sleep(1.0)
        t, code, body, s_ = join(a, hk, ticket(hk.hex, 1 << 40)[0], ch); word, said = 'the ticket', 'already holds'
    time.sleep(0.5); f1 = free(a) if require else None
    if require: ok = a.ready and t == 5 and code == E_COUNT and body == word and f1 == f0 and len(a.lines('COUNT join refused (%s)' % word)) == 1 and (what != 'twice' or first)
    else: ok = a.ready and t == 2 and 'wc' not in body and len([l for l in a.lines('COUNT join: not counted (') if said in l]) == 1 and (what != 'twice' or first)
    result(case, ok, 'ready %s; the reply type %s code %s %s; free places before %s, after %s; its line %s' % (a.ready, t, code, repr(body)[:120], f0, f1, [l[:160] for l in a.lines('COUNT join')][-1:]))
    s_.close(); stop(a)
if want('WC4r'): raw_case('WC4r', True, 'other')
if want('WC4'): raw_case('WC4', False, 'other')
if want('WC7r'): raw_case('WC7r', True, 'none')
if want('WC7'): raw_case('WC7', False, 'none')
if want('WC9r'): raw_case('WC9r', True, 'twice')
if want('WC9'): raw_case('WC9', False, 'twice')

if want('WC5'):
    a, b, rc, o, dm = two('WC5', 400, {}, limit=900); t = all_of(o); endl = a.lines('its work count: the ticket is spent'); k = kept(dm)
    ok = a.ready and b.ready and rc == 0 and len(endl) == 1 and len(re.findall(r'half of its ticket\'s limit is used and no other ticket is held', t)) == 1 and len(k) == 1 and k[0]['micro'] >= 900 and k[0]['amount'] >= 300 and same(o, 400)
    result('WC5', ok, 'ready %s %s; head exit %s; ended %s; kept %s; text %s' % (a.ready, b.ready, rc, [l[-90:] for l in endl], k, 'the same' if same(o, 400) else 'DIFFERS')); stop(a, b)

if want('WC6'):
    hk = Key('WC6-head'); dh = folder('WC6-h', [ticket(hk.hex, 1 << 40)[0]]); dm = folder('WC6-m')
    a = Member('WC6-A', env=econ(dm), key=hk); rc, o = head('WC6', [a.port], 1100, env=econ(dh), key=hk); time.sleep(1.0); t = all_of(o)
    ok = a.ready and rc == 0 and len(a.lines('its head is this device\'s own or a friend\'s')) == 1 and not a.lines('a STEP held') and not a.lines('COUNT session') and not kept(dm) and 'COUNT none: its HELLO_OK says no' in t and 'COUNT sent' not in t and same(o, 1100)
    result('WC6', ok, 'ready %s; head exit %s; its lines %s; kept files %d; text %s' % (a.ready, rc, [l[:120] for l in a.lines('COUNT')], len(kept(dm)), 'the same' if same(o, 1100) else 'DIFFERS')); stop(a)

def wc8(case, at_head, at_member):
    hk = Key(case + '-head'); dh = folder(case + '-h', [ticket(hk.hex, 1 << 40)[0]]); dm = folder(case + '-m')
    a = Member(case + '-A', env=econ(dm) if at_member else None); rc, o = head(case, [a.port], 64, env=econ(dh) if at_head else None, key=hk); time.sleep(1.0); t = all_of(o)
    quiet = 'COUNT' not in t and not a.lines('COUNT') and not os.path.exists(os.path.join(dh, 'used')) and not os.path.exists(os.path.join(dm, 'counts'))
    if at_head: ok = 'COUNT none: its HELLO_OK says no' in t and not a.lines('COUNT')
    elif at_member: ok = 'COUNT' not in t and len([l for l in a.lines('COUNT join: not counted (') if 'no ticket shown' in l]) == 1
    else: ok = quiet
    ok = ok and a.ready and rc == 0 and not kept(dm) and same(o, 64)
    result(case, ok, 'ready %s; head exit %s; the head\'s COUNT lines %d, the member\'s %d; kept files %d; text %s' % (a.ready, rc, len(re.findall('COUNT', t)), len(a.lines('COUNT')), len(kept(dm)), 'the same' if same(o, 64) else 'DIFFERS')); stop(a)
if want('WC8'): wc8('WC8', False, False)
if want('WC8h'): wc8('WC8h', True, False)
if want('WC8m'): wc8('WC8m', False, True)

bad = [n for n, ok in RESULTS if not ok]
log('%d cases, %d passed%s' % (len(RESULTS), len(RESULTS) - len(bad), (', failed: ' + ' '.join(bad)) if bad else ''))
sys.exit(1 if bad else 0)
