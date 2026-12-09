# Round 383: mt-block v2.143's three items of release-profile-spec 5 (the child contract), with fake members (the suite's
# LAB_SUITE_FAKE kind: no model in a member), raw MTB2 heads (the suite's greeting, no model) and head-serve runs that end
# before any model is loaded. Every process has CUDA_VISIBLE_DEVICES=-1.
#   docs\block-layer-spec.md 8j (N5, the member's state lines, MT_BLOCK_EVENTS=1): EV1-EV8 (EVM-I1 to EVM-I5)
#     EV1 the lines' schema; start first with the binary's version; ready after MEMBER ready with its figures
#     EV2 a session joined, parked, unparked and left; then two at once; each line's counts
#     EV3 the offer's public false, 0 and true: one public line each within 1.5 s, none repeated
#     EV4 the stops: the break signal (a: "break", when this process can send it), MT_BLOCK_TEST_SHUTDOWN (b: "test"),
#         MT_BLOCK_CHEAT bye:1 (c: "test"): exit 0, stop the last line
#     EV5 no address, port, path, key, head's instance or conversation id in any state line of the run
#     EV6 the switch unset, 0, 2, yes: no state line; the error stream's line for 2 and yes
#     EV7 one scenario's lines for people the same on v2.142, on v2.143 without the switch and with it (its EV1 lines aside)
#     EV8 MT_BLOCK_PLACES=2: ready's places 2
#     BP1 (round 963, mt-block v2.234; block-layer-spec 8q) a head's BYE to a parked session: the member's "BYE session" line, once
#   docs\block-layer-spec.md 8i (N2, D5: a door's port held by another program): PH1-PH5 (PORT-I1, PORT-I2)
#   docs\block-layer-spec.md 7z's tail (N8, D11; HS17): TL1-TL7, and the baseline on v2.142 (TL1b, TL4, TL5, TL6, TL7)
#   python tools\mt-block\suite\test_child_contract.py [--exe ...\mt-block-r383.exe] [--old-exe ...\mt-block-r382b.exe]
#          [--only EV1,PH1] [--passes 10] [--out DIR] [--guard-ok]
# EV2, EV3 and EV4 run --passes times (their lines come from threads and a 0.5 s watch). Prints one line a case and a summary;
# every process's output under --out (results\r383\cc-HHMMSS). Never beside the towers' training guard unless --guard-ok.
import argparse, json, os, re, signal, socket, struct, subprocess, sys, threading, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r383.exe'))
ap.add_argument('--old-exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r382b.exe'))
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--only', default='')
ap.add_argument('--passes', type=int, default=1)
ap.add_argument('--out', default=os.path.join(os.path.join(TREE, r'results\r383'), 'cc-' + time.strftime('%H%M%S')))
ap.add_argument('--guard-ok', action='store_true')
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.old_exe, ARGS.out, ARGS.model = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.old_exe), os.path.abspath(ARGS.out), os.path.abspath(ARGS.model)
os.makedirs(ARGS.out, exist_ok=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []; PROCS = []; ALL_EV = []   # every state line of every member of the run (EV5)
import atexit
def _kill_all():
    for p in PROCS:
        try: p.kill()
        except Exception: pass
atexit.register(_kill_all)
def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    with open(os.path.join(ARGS.out, 'cc.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-6s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(n): return os.path.join(ARGS.out, n)
def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''
def exe_version(p):
    try:
        m = re.search(rb'mt-block v[0-9]+\.[0-9]+ \([^\x00]*?\)(?=\x00)', open(p, 'rb').read())
        return m.group(0).decode('ascii', 'replace') if m else ''
    except OSError: return ''
VERSION, OLD_VERSION = exe_version(ARGS.exe), exe_version(ARGS.old_exe)
def guards_running():
    if os.name != 'nt': return []
    try:
        out = subprocess.run(['powershell', '-NoProfile', '-Command', "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'M3[0-9]+-guard' } | ForEach-Object { $_.ProcessId }"], capture_output=True, text=True, timeout=60).stdout
        return [x for x in out.split() if x.strip().isdigit()]
    except Exception: return ['?']

BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
def clean_env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MT_BLOCK_') or k.startswith('MTL_'): e.pop(k)
    e.update(BASE_ENV); e.update(extra or {}); return e
P = [43400 + (os.getpid() % 150) * 10]
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 43400
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()
SEQ = [10]
def write_offer(path, **kw):   # a temporary file and a rename, seq raised (as the engine writes it)
    SEQ[0] += 1; o = {'v': 1, 'seq': SEQ[0], 'stop_now': False}; o.update(kw)
    open(path + '.tmp', 'w', newline='\n').write(json.dumps(o)); os.replace(path + '.tmp', path)
def write_offer_raw(path, text): open(path + '.tmp', 'w', newline='\n').write(text); os.replace(path + '.tmp', path)
NEW_GROUP = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)

class Member:   # a fake member (chain-spec 15) of the mini's layers 25 on; its output in files
    def __init__(self, tag, env=None, exe=None, at=None, wait=True):
        self.port, self.tag = at or port(), tag
        e = clean_env({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_FAKE': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1'})
        e.update(env or {})
        guard(0.05, 'member ' + tag)
        self.out = F(tag + '.txt'); self.errp = self.out + '.err'
        self.p = subprocess.Popen([exe or ARGS.exe, 'member', ARGS.model, '25', str(self.port)], stdout=open(self.out, 'w'), stderr=open(self.errp, 'w'), env=e, creationflags=NEW_GROUP)
        PROCS.append(self.p); t0 = time.time()
        if wait:
            while time.time() - t0 < 60:
                if 'MEMBER ready' in self.text() or self.p.poll() is not None: break
                time.sleep(0.1)
        self.ready = 'MEMBER ready' in self.text()
    def text(self): return rd(self.out)
    def err(self): return rd(self.errp)
    def ev(self):   # its state lines: (index among its stdout lines, the object or None, the raw line)
        r = []
        for i, l in enumerate(self.text().splitlines()):
            if l.startswith('EV1 '):
                try: j = json.loads(l[4:])
                except Exception: j = None
                r.append((i, j, l))
        return r
    def evs(self, **kw): return [j for _, j, _ in self.ev() if j and all(j.get(k) == v for k, v in kw.items())]
    def wait_ev(self, limit, **kw):
        t0 = time.time()
        while time.time() - t0 < limit:
            if self.evs(**kw): return time.time() - t0
            time.sleep(0.05)
        return None
    def wait_text(self, s, limit, n=1):
        t0 = time.time()
        while time.time() - t0 < limit:
            if self.text().count(s) >= n: return time.time() - t0
            time.sleep(0.05)
        return None
    def done(self, limit=15):
        try: return self.p.wait(limit)
        except subprocess.TimeoutExpired: return None
    def kill(self):
        try: self.p.kill()
        except Exception: pass
        try: self.p.wait(5)
        except Exception: pass
    def keep(self):   # every state line into ALL_EV (EV5) once its run is over
        ALL_EV.extend((self.tag, l) for _, _, l in self.ev())

# ---- a raw MTB2 head (no identity asked: an untagged session), the suite's way
def hdr2(t, mid=0, pos0=0, n=0, nb=0): return b'MTB2' + struct.pack('<HHIiII', 2, t, mid, pos0, n, nb)
def recv_n(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise ConnectionError('closed')
        b += c
    return b
def recv_msg(s):
    h = recv_n(s, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s, nb) if nb else b''
    return t, mid, pos0, n, body
SHAPE = {}
def shape(m):   # its block's identity: a probe for another model is answered with the member's own block in its words
    if m.port not in SHAPE:
        s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5)
        js = json.dumps({'v': 2, 'model': 'x', 'split': 25, 'last': 0, 'n_embd': 0, 'inst': 'probe', 'intent': 'probe'}).encode()
        s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js); t, _, _, _, body = recv_msg(s_); s_.close(); body = body.decode(errors='replace')
        mm = re.search(r'layers (\d+)-(\d+) of model (\S+), width (\d+)', body)
        SHAPE[m.port] = {'model': mm.group(3).rstrip(','), 'split': int(mm.group(1)), 'last': int(mm.group(2)), 'n_embd': int(mm.group(4))} if mm else {}
    return SHAPE[m.port]
class Raw:   # one session of a raw head: join, park, step, bye
    def __init__(self, m):
        sh = shape(m); self.m = m; self.inst = 'cc-' + os.urandom(4).hex(); self.conv = os.urandom(8).hex(); self.w = sh['n_embd']
        j = {'v': 2, 'model': sh['model'], 'split': sh['split'], 'last': sh['last'], 'n_embd': sh['n_embd'], 'inst': self.inst, 'intent': 'join', 'version': 'test_child_contract', 'pv': 0, 'conv': self.conv}
        js = json.dumps(j).encode(); self.s = socket.create_connection(('127.0.0.1', m.port), timeout=10); self.s.settimeout(10)
        self.s.sendall(hdr2(1, 1, 0, 0, len(js)) + js); self.t, _, _, _, self.body = recv_msg(self.s); self.k = 1
    def park(self, upto=0): self.s.sendall(hdr2(26, 0, upto, 0, 0))
    def step(self, pos0=0, n=1):
        self.k += 1; rows = b'\x00\x00\x80\x3f' * (n * self.w); self.s.sendall(hdr2(3, self.k, pos0, n, len(rows)) + rows)
        t, mid, p0, nn, body = recv_msg(self.s); return t == 4 and mid == self.k and nn == n
    def bye(self):
        try: self.s.sendall(hdr2(6, 0, 0, 0, 0))
        except OSError: pass
    def close(self):
        try: self.s.close()
        except OSError: pass

# ---- the state lines' schema (8j): each event's fields and their types; "?" a field that only some states carry
KW = {'on', 'waiting', 'failed', 'off'}; KWW = {'cpu', 'switch', 'rpc', 'no_card', 'no_helper', 'fake'}
SCHEMA = {'start': {'version': str, 'schema': int, 'role': str},
          'ready': {'first': int, 'last': int, 'places': int, 'public': bool, 'keep_warm': str, 'keep_warm_why?': str},
          'places': {'offered': int, 'state': str}, 'session': {'state': str, 'sessions': int, 'used': int},
          'paging': {'state': str, 'cap?': int}, 'give_way': {'state': str, 'bye': bool}, 'keep_warm': {'state': str, 'why?': str},
          'public': {'public': bool, 'bad': bool}, 'stop_now': {'on': bool}, 'stop': {'why': str}}
VALUES = {('start', 'role'): {'member'}, ('start', 'schema'): {1}, ('ready', 'keep_warm'): KW, ('ready', 'keep_warm_why'): KWW,
          ('places', 'state'): {'committed', 'lowering', 'offered'}, ('session', 'state'): {'joined', 'parked', 'unparked', 'left'},
          ('paging', 'state'): {'ok', 'paging', 'low'}, ('give_way', 'state'): {'off', 'ram', 'card'}, ('keep_warm', 'state'): KW,
          ('keep_warm', 'why'): KWW, ('stop', 'why'): {'break', 'system', 'test'}}
def schema_bad(j, version):   # '' when the object is one event of 8j with exactly its fields (EVM-I1), else why not
    if not isinstance(j, dict) or j.get('ev') not in SCHEMA: return 'not a known event: %r' % (j,)
    ev = j['ev']; want_f = SCHEMA[ev]; have = set(j) - {'ev'}
    need = {k for k in want_f if not k.endswith('?')}; opt = {k[:-1] for k in want_f if k.endswith('?')}
    if not need <= have or not have <= need | opt: return '%s: fields %s' % (ev, sorted(have))
    for k in have:
        t = want_f.get(k, want_f.get(k + '?'))
        if type(j[k]) is not t: return '%s.%s of type %s' % (ev, k, type(j[k]).__name__)
        if (ev, k) in VALUES and j[k] not in VALUES[(ev, k)]: return '%s.%s %r not a listed value' % (ev, k, j[k])
    if ev == 'start' and j['version'] != version: return 'start.version %r' % j['version']
    if ev == 'ready' and (('keep_warm_why' in j) != (j['keep_warm'] == 'off')): return 'ready: keep_warm_why with %s' % j['keep_warm']
    if ev == 'keep_warm' and (('why' in j) != (j['state'] == 'off')): return 'keep_warm: why with %s' % j['state']
    if ev == 'paging' and (('cap' in j) != (j['state'] != 'ok')): return 'paging: cap with %s' % j['state']
    return ''
def order_bad(evl):   # EVM-I4: start first, ready at most once after it, the others after ready, stop last
    kinds = [j.get('ev') if j else '?' for _, j, _ in evl]
    if not kinds: return 'no line'
    if kinds[0] != 'start' or kinds.count('start') != 1: return 'start not first or not once: %s' % kinds[:3]
    if kinds.count('ready') > 1: return 'ready twice'
    if kinds.count('stop') > 1 or ('stop' in kinds and kinds[-1] != 'stop'): return 'stop not last'
    ri = kinds.index('ready') if 'ready' in kinds else None
    for i, k in enumerate(kinds[1:], 1):
        if k in ('ready', 'stop'): continue
        if ri is None or i < ri: return '%s before ready' % k
    return ''
def repeat_bad(evl):   # EVM-I3: no state line repeats the values last said for it (by ready, or its own kind)
    last = {}
    for _, j, _ in evl:
        if not j: continue
        ev = j['ev']
        if ev == 'ready':
            last = {'places': (j['places'], 'committed'), 'public': (j['public'], False), 'keep_warm': (j['keep_warm'], j.get('keep_warm_why')),
                    'paging': ('ok', None), 'give_way': ('off', False), 'stop_now': (False,)}
            continue
        key = {'places': lambda: (j['offered'], j['state']), 'public': lambda: (j['public'], j['bad']), 'keep_warm': lambda: (j['state'], j.get('why')),
               'paging': lambda: (j['state'], j.get('cap')), 'give_way': lambda: (j['state'], j['bye']), 'stop_now': lambda: (j['on'],)}.get(ev)
        if not key: continue
        v = key()
        if last.get(ev) == v: return '%s repeats %r' % (ev, v)
        last[ev] = v
    return ''
def lines_ok(m, version=None):   # EVM-I1, EVM-I3, EVM-I4 over a member's whole run: '' or why not
    evl = m.ev()
    for _, j, l in evl:
        w = schema_bad(j, version or VERSION)
        if w: return w + ' in ' + l[:160]
    return order_bad(evl) or repeat_bad(evl)

# ======================================================================== EV: the member's state lines (8j)
def ev1():
    m = Member('EV1-m', env={'MT_BLOCK_EVENTS': '1'})
    try:
        m.wait_ev(5, ev='ready')   # the manager's review of round 383: the state line's ready follows MEMBER ready by a few lines; read only once it is there (or 5 s)
        lines = m.text().splitlines(); evl = m.ev()
        first = evl[0][1] if evl else None
        ri = next((i for i, j, _ in evl if j and j['ev'] == 'ready'), None); mi = next((i for i, l in enumerate(lines) if l.startswith('MEMBER ready')), None)
        r = m.evs(ev='ready'); r = r[0] if r else {}
        ok = (m.ready and bool(first) and first.get('ev') == 'start' and first.get('version') == VERSION and evl[0][0] < 3 and ri is not None and mi is not None and ri > mi
              and r.get('first') == 25 and r.get('last') == 39 and r.get('places') == 4 and r.get('public') is True and r.get('keep_warm') == 'off' and r.get('keep_warm_why') == 'fake' and lines_ok(m) == '')
        result('EV1', ok, 'start %s at stdout line %s (version %s); ready at line %s, after MEMBER ready at %s: %s; the lines\' check: %s'
               % (first and first.get('ev'), evl[0][0] if evl else '-', 'the binary\'s' if first and first.get('version') == VERSION else repr(first and first.get('version')), ri, mi, json.dumps(r), lines_ok(m) or 'ok'))
    finally: m.kill(); m.keep()

def ev2(tag):
    m = Member(tag + '-m', env={'MT_BLOCK_EVENTS': '1'})
    try:
        a = Raw(m); j1 = m.wait_ev(5, ev='session', state='joined')
        a.park(); p1 = m.wait_ev(5, ev='session', state='parked')
        st = a.step(); u1 = m.wait_ev(5, ev='session', state='unparked')
        a.bye(); l1 = m.wait_ev(5, ev='session', state='left'); a.close()
        b = Raw(m); m.wait_text('JOIN session', 5, 2); c = Raw(m); m.wait_text('JOIN session', 5, 3)
        b.bye(); t0 = time.time()
        while time.time() - t0 < 5 and len(m.evs(ev='session', state='left')) < 2: time.sleep(0.05)
        c.bye()
        while time.time() - t0 < 10 and len(m.evs(ev='session', state='left')) < 3: time.sleep(0.05)
        b.close(); c.close(); time.sleep(0.3)
        ss = [(j['state'], j['sessions'], j['used']) for j in m.evs(ev='session')]
        want = [('joined', 1, 1), ('parked', 1, 0), ('unparked', 1, 1), ('left', 0, 0), ('joined', 1, 1), ('joined', 2, 2), ('left', 1, 1), ('left', 0, 0)]
        ok = m.ready and a.t == 2 and st and ss == want and lines_ok(m) == ''
        result(tag, ok, 'HELLO_OK %s, the step answered %s; the session lines %s; the lines\' check: %s' % (a.t, st, ss, lines_ok(m) or 'ok'))
    finally: m.kill(); m.keep()

def ev3(tag):
    off = F(tag + '.offer'); write_offer(off, public=True)
    m = Member(tag + '-m', env={'MT_BLOCK_EVENTS': '1', 'MT_BLOCK_OFFER': off})
    try:
        time.sleep(1.0)
        write_offer(off, public=False); t1 = m.wait_ev(3, ev='public', public=False, bad=False)
        write_offer_raw(off, json.dumps({'v': 1, 'seq': SEQ[0] + 1, 'stop_now': False, 'public': 0})); SEQ[0] += 1; t2 = m.wait_ev(3, ev='public', public=False, bad=True)
        write_offer(off, public=True); t3 = m.wait_ev(3, ev='public', public=True, bad=False)
        time.sleep(1.2)
        pubs = [(j['public'], j['bad']) for j in m.evs(ev='public')]; r = m.evs(ev='ready')
        ok = (m.ready and r and r[0]['public'] is True and pubs == [(False, False), (False, True), (True, False)] and all(t is not None and t <= 1.5 for t in (t1, t2, t3)) and lines_ok(m) == '')
        result(tag, ok, 'ready public %s; the public lines %s, each after %s s; the lines\' check: %s' % (r and r[0]['public'], pubs, ['%.2f' % t if t is not None else None for t in (t1, t2, t3)], lines_ok(m) or 'ok'))
    finally: m.kill(); m.keep()

BREAK = {'ok': None, 'why': ''}
def send_break(m):   # the break signal to the member's own process group (CTRL_BREAK on Windows, SIGTERM elsewhere): True when sent
    try:
        if os.name == 'nt': os.kill(m.p.pid, signal.CTRL_BREAK_EVENT)
        else: m.p.send_signal(signal.SIGTERM)
        return True
    except OSError as e:
        BREAK['why'] = str(e); return False

def ev4(tag):
    res = []
    # (a) the break signal
    m = Member(tag + 'a-m', env={'MT_BLOCK_EVENTS': '1'})
    try:
        sent = send_break(m); rc = m.done(10) if sent else None
        if not sent or rc is None:
            res.append(('a', None, 'the break signal could not be sent from this process (%s): not run' % (BREAK['why'] or 'no exit within 10 s')))
        else:
            evl = m.ev(); last = evl[-1][1] if evl else None
            res.append(('a', rc == 0 and last == {'ev': 'stop', 'why': 'break'} and 'MEMBER closing' in m.text() and lines_ok(m) == '', 'exit %s, the last line %s, %s' % (rc, evl[-1][2] if evl else '-', lines_ok(m) or 'ok')))
    finally: m.kill(); m.keep()
    # (b) MT_BLOCK_TEST_SHUTDOWN=1: the system's notice by a test switch after the first answer
    m = Member(tag + 'b-m', env={'MT_BLOCK_EVENTS': '1', 'MT_BLOCK_TEST_SHUTDOWN': '1'})
    try:
        a = Raw(m)
        try: a.step()
        except Exception: pass
        rc = m.done(10); evl = m.ev(); last = evl[-1][1] if evl else None; a.close()
        res.append(('b', rc == 0 and last == {'ev': 'stop', 'why': 'test'} and lines_ok(m) == '', 'exit %s, the last line %s, %s' % (rc, evl[-1][2] if evl else '-', lines_ok(m) or 'ok')))
    finally: m.kill(); m.keep()
    # (c) MT_BLOCK_CHEAT bye:1: the test switch's goodbye after the first step
    m = Member(tag + 'c-m', env={'MT_BLOCK_EVENTS': '1', 'MT_BLOCK_CHEAT': 'bye:1'})
    try:
        a = Raw(m)
        try: a.step()
        except Exception: pass
        rc = m.done(10); evl = m.ev(); last = evl[-1][1] if evl else None; a.close()
        res.append(('c', rc == 0 and last == {'ev': 'stop', 'why': 'test'} and lines_ok(m) == '', 'exit %s, the last line %s, %s' % (rc, evl[-1][2] if evl else '-', lines_ok(m) or 'ok')))
    finally: m.kill(); m.keep()
    ran = [r for r in res if r[1] is not None]
    result(tag, bool(ran) and all(r[1] for r in ran), '; '.join('(%s) %s' % (r[0], r[2]) for r in res))

def ev5():   # over every state line the run wrote
    bad = []
    for tag, l in ALL_EV:
        if re.search(r'127\.0\.0\.1|\\|/|[A-Za-z]:\\|\b4[2-8]\d\d\d\b|cc-[0-9a-f]{8}|[0-9a-f]{16}', l): bad.append((tag, l[:120]))
    result('EV5', bool(ALL_EV) and not bad, '%d state lines of %d members read: %s' % (len(ALL_EV), len(set(t for t, _ in ALL_EV)), 'no address, port, path, instance or 16-hex id' if not bad else 'FOUND %r' % bad[:3]))

def ev6():
    res = []
    for v in (None, '0', '2', 'yes'):
        env = {} if v is None else {'MT_BLOCK_EVENTS': v}
        m = Member('EV6-%s-m' % (v or 'unset'), env=env)
        try:
            n_ev = len(m.ev()); said = m.err().count('MT_BLOCK_EVENTS: 1 or 0 expected: the state lines are off (block-layer-spec 8j)')
            res.append((v, m.ready and n_ev == 0 and said == (1 if v in ('2', 'yes') else 0), 'ready %s, %d state lines, the error stream\'s line %d' % (m.ready, n_ev, said)))
        finally: m.kill()
    result('EV6', all(r[1] for r in res), '; '.join('%s: %s' % (r[0] if r[0] is not None else 'unset', r[2]) for r in res))

# round 963 (G.36 (ab)): two lines that a newer binary and v2.142 do not share, named and set aside before EV7 compares: the WIT line
# (block-layer-spec 8p, since v2.187; v2.142 has none) and the "TEST NOWIPE_OK: its backends cannot wipe" line (written only beside a
# llama.dll without the zero calls: v2.142 on r278b's; not on round 913's or later). Each run's count of them is in EV7's result
EV7_ASIDE = ('WIT: ', 'TEST NOWIPE_OK: ')
def aside_n(s): return sum(1 for l in s.splitlines() if l.startswith(EV7_ASIDE))
def norm(s, out):   # a run's lines for people (its EV1 lines set aside first), its varying figures set aside
    s = s.replace(out, 'OUT')
    for v in (VERSION, OLD_VERSION): s = s.replace(v, 'VERSION') if v else s
    return [re.sub(r'\d+', '#', re.sub(r'[0-9a-f]{8,}', 'H', l)) for l in s.splitlines() if not l.startswith('EV1 ') and not l.startswith(EV7_ASIDE)]
def scenario(tag, exe, events):
    off = F('EV7.offer'); write_offer(off, public=True)   # one name for the three runs (its path is in a line for people)
    env = {'MT_BLOCK_OFFER': off, 'MT_BLOCK_TEST_SHUTDOWN': '2'}
    if events: env['MT_BLOCK_EVENTS'] = '1'
    m = Member(tag + '-m', env=env, exe=exe)
    try:
        a = Raw(m); m.wait_text('JOIN session', 5)
        a.park(); m.wait_text('PARK session', 5); a.step(); m.wait_text('UNPARK session', 5)
        a.bye(); m.wait_text('BYTES session', 5); a.close()
        write_offer(off, public=False); m.wait_text('OFFER: public false', 5)
        write_offer(off, public=True); m.wait_text('OFFER: public: every head', 5)
        b = Raw(m); m.wait_text('JOIN session', 5, 2); b.step(); b.step(pos0=1); rc = m.done(10); b.close()   # MT_BLOCK_TEST_SHUTDOWN=2: the polite exit after b's second answer
        return m, rc
    finally: m.kill()
def ev7():
    runs = [('EV7-old', ARGS.old_exe, False), ('EV7-off', ARGS.exe, False), ('EV7-on', ARGS.exe, True)]
    got = []
    for tag, exe, events in runs:
        m, rc = scenario(tag, exe, events); got.append((tag, rc, norm(m.text(), ARGS.out), norm(m.err(), ARGS.out), len(m.ev()), m))
        if events: m.keep()
    same_out = got[0][2] == got[1][2] == got[2][2]; same_err = got[0][3] == got[1][3] == got[2][3]
    diff = ''
    if not same_out:
        for i, (x, y, z) in enumerate(zip(got[0][2], got[1][2], got[2][2])):
            if not (x == y == z): diff = 'line %d: %r / %r / %r' % (i, x[:80], y[:80], z[:80]); break
        if not diff: diff = 'lengths %d %d %d' % (len(got[0][2]), len(got[1][2]), len(got[2][2]))
    ok = same_out and same_err and all(g[1] == 0 for g in got) and got[0][4] == 0 and got[1][4] == 0 and got[2][4] > 0 and lines_ok(got[2][5]) == ''
    result('EV7', ok, 'exits %s; lines for people %d, %d, %d (the WIT and TEST NOWIPE_OK lines set aside: %s): %s; the error stream %s; state lines %d, %d, %d (%s)%s'
           % ([g[1] for g in got], len(got[0][2]), len(got[1][2]), len(got[2][2]), [aside_n(g[5].text()) for g in got], 'the same' if same_out else 'DIFFER', 'the same' if same_err else 'DIFFERS', got[0][4], got[1][4], got[2][4], lines_ok(got[2][5]) or 'ok', (': ' + diff) if diff else ''))

def bp1():   # round 963 (G.36 (p); block-layer-spec 8q): a head's BYE to a session parked in RAM: the member's own line, once; a BYE to a session not parked writes none
    m = Member('BP1-m', env={})
    try:
        a = Raw(m); j = m.wait_text('JOIN session', 5); a.park(); p = m.wait_text('PARK session', 5); a.bye(); b = m.wait_text('BYE session', 5); a.close()
        d = Raw(m); m.wait_text('JOIN session', 5, 2); d.step(); d.bye(); m.wait_text('BYTES session', 5, 2); d.close(); time.sleep(0.5)
        ln = [l for l in m.text().splitlines() if l.startswith('BYE session')]
        result('BP1', j is not None and p is not None and b is not None and len(ln) == 1 and 'while it was parked in RAM' in ln[0],
               'joined %s, parked %s; its line after the BYE %s; BYE lines %d (1 wanted: none for the second session, not parked): %s' % (j is not None, p is not None, b is not None, len(ln), (ln or ['NONE'])[0][:110]))
    finally: m.kill()

def ev8():
    m = Member('EV8-m', env={'MT_BLOCK_EVENTS': '1', 'MT_BLOCK_PLACES': '2'})
    try:
        r = m.evs(ev='ready'); result('EV8', m.ready and r and r[0]['places'] == 2 and lines_ok(m) == '', 'ready %s; %s' % (json.dumps(r[0]) if r else '-', lines_ok(m) or 'ok'))
    finally: m.kill(); m.keep()

# ======================================================================== PH: a door's port held (8i)
def holder(p, listen=True, exclusive=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if exclusive: s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.bind(('127.0.0.1', p))
    if listen: s.listen(4)
    return s
def held_run(tag, exe, env=None, **hk):
    p = port(); h = holder(p, **hk)
    try:
        m = Member(tag + '-m', env=env, exe=exe, at=p, wait=False); rc = m.done(60)
        return p, m, rc
    finally: h.close()
def ph():
    p0, m0, rc0 = held_run('PH1-old', ARGS.old_exe)
    p1, m1, rc1 = held_run('PH1', ARGS.exe)
    l1 = 'MEMBER: port %d cannot be had: another program is using it (the system\'s error' % p1
    result('PH1', rc0 == 1 and ('listen %d failed' % p0) in m0.err() and rc1 == 4 and l1 in m1.err() and 'MEMBER ready' not in m1.text(),
           'v2.142: exit %s, "listen N failed" %s; v2.143: exit %s, its line %s' % (rc0, ('listen %d failed' % p0) in m0.err(), rc1, [l for l in m1.err().splitlines() if 'cannot be had' in l][:1]))
    p2, m2, rc2 = held_run('PH2', ARGS.exe, listen=False)
    result('PH2', rc2 == 4 and 'cannot be had' in m2.err(), 'bound, not listening: exit %s, %s' % (rc2, [l for l in m2.err().splitlines() if 'cannot be had' in l][:1]))
    if os.name == 'nt':
        p3, m3, rc3 = held_run('PH3', ARGS.exe, exclusive=True)
        result('PH3', rc3 == 4 and 'cannot be had' in m3.err(), 'SO_EXCLUSIVEADDRUSE: exit %s, %s' % (rc3, [l for l in m3.err().splitlines() if 'cannot be had' in l][:1]))
    p4, m4, rc4 = held_run('PH4', ARGS.exe, env={'MT_BLOCK_EVENTS': '1'})
    ev4l = [j for _, j, _ in m4.ev()]
    result('PH4', rc4 == 4 and len(ev4l) == 1 and ev4l[0] and ev4l[0].get('ev') == 'start' and schema_bad(ev4l[0], VERSION) == '', 'exit %s, its state lines %s' % (rc4, [l for _, _, l in m4.ev()]))
    m4.keep()
    m5 = Member('PH5-m', at=p1)
    try: result('PH5', m5.ready, 'port %s once its holder has gone: ready %s' % ('of PH1', m5.ready))
    finally: m5.kill()

# ======================================================================== TL: head-serve's open carries the tail (7z, N8)
class Head:   # head-serve as the engine drives it: its standard input and output pipes; its events as they come
    def __init__(self, tag, env=None, exe=None):
        self.tag = tag; self.log = F(tag + '.head.txt'); self.errp = F(tag + '.head.err')
        e = clean_env(env); guard(0.2, 'head-serve ' + tag)
        self.p = subprocess.Popen([exe or ARGS.exe, 'head-serve', self.log], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(self.errp, 'wb'), env=e, bufsize=0)
        PROCS.append(self.p); self.ev = []; self.cv = threading.Condition(); self.eof = False
        threading.Thread(target=self._read, daemon=True).start()
    def _read(self):
        while True:
            l = self.p.stdout.readline()
            if not l: break
            with self.cv:
                try: j = json.loads(l.decode('utf-8'))
                except Exception: j = {'ev': '?bad line?', 'raw': l[:200].decode('utf-8', 'replace')}
                self.ev.append(j); self.cv.notify_all()
        with self.cv: self.eof = True; self.cv.notify_all()
    def send(self, x):
        try: self.p.stdin.write((json.dumps(x) + '\n').encode('utf-8')); self.p.stdin.flush()
        except OSError: pass
    def wait(self, pred, limit, start=0):
        t0 = time.time()
        with self.cv:
            while True:
                for i in range(start, len(self.ev)):
                    if pred(self.ev[i]): return i, self.ev[i]
                if self.eof or time.time() - t0 > limit: return None, None
                self.cv.wait(0.1)
    def err(self):
        try: return open(self.errp, 'rb').read().decode('utf-8', 'replace')
        except OSError: return ''
    def done(self, limit=15):
        try: self.p.wait(limit); return self.p.returncode
        except subprocess.TimeoutExpired: self.p.kill(); return None
def open_msg(**kw):
    m = {'op': 'open', 'model': ARGS.model, 'split': 25, 'layout': None, 'cuts': None, 'reach': 'mine', 'tier': None, 'members': ['127.0.0.1:1'], 'choose': False}
    m.update(kw); return m
LOADED = re.compile(r'llama_model_load|load_tensors|llm_load|model loaded', re.I)
def end_start(h):   # the head's last event: end failed start
    i, e = h.wait(lambda e: e.get('ev') == 'end', 20); return e is not None and e.get('reason') == 'failed' and e.get('code') == 'start'
def tl_case(tag, exe, env, tail=None, has_tail=True, chain=False):
    h = Head(tag, env=env, exe=exe)
    kw = {}
    if has_tail: kw['tail'] = tail
    if chain: kw.update({'cuts': [30], 'members': [['127.0.0.1:1'], ['127.0.0.1:2']]})
    h.send(open_msg(**kw)); es = end_start(h); rc = h.done(20); er = h.err()
    return h, es, rc, er
def tl():
    # TL1: each refused tail, one head
    h = Head('TL1'); bad = ['x', 30.5, True, [30], 25, 0, -3, 4096]; got = []
    for v in bad:
        n0 = len(h.ev); h.send(open_msg(tail=v)); i, e = h.wait(lambda e: e.get('ev') in ('refused', 'end', 'ready'), 10, n0)
        got.append(e is not None and e.get('ev') == 'refused' and e.get('op') == 'open' and e.get('code') == 'bad_field' and e.get('field') == 'tail')
    n0 = len(h.ev); h.send(open_msg(cuts=[30], members=[['127.0.0.1:1'], ['127.0.0.1:2']], tail=30)); i, e = h.wait(lambda e: e.get('ev') in ('refused', 'end', 'ready'), 10, n0)
    got.append(e is not None and e.get('ev') == 'refused' and e.get('field') == 'tail')
    t0 = time.time(); h.send({'op': 'close'}); rc = h.done(10); dt = time.time() - t0; er = h.err()
    result('TL1', all(got) and rc == 0 and dt <= 2.0 and not LOADED.search(er), '%d of %d opens refused bad_field tail; close: exit %s in %.2f s; a model load in its error stream: %s' % (sum(got), len(got), rc, dt, bool(LOADED.search(er))))
    # TL2: a tail outside the model's layers
    h, es, rc, er = tl_case('TL2', ARGS.exe, None, tail=999)
    result('TL2', es and rc == 1 and 'HEAD-SERVE: the open\'s tail: 999 (MT_BLOCK_TAIL set from it' in er and 'MT_BLOCK_TAIL 999: outside layers' in er and not LOADED.search(er),
           'end failed start %s, exit %s; its lines: %s' % (es, rc, [l for l in er.splitlines() if 'tail' in l.lower()][:2]))
    # TL3: the open's tail reaches run_head (MT_BLOCK_CMP refuses a tail)
    h, es, rc, er = tl_case('TL3', ARGS.exe, {'MT_BLOCK_CMP': '1'}, tail=30)
    result('TL3', es and rc == 1 and 'MT_BLOCK_CMP with MT_BLOCK_TAIL' in er and not LOADED.search(er), 'end failed start %s, exit %s; %s' % (es, rc, [l for l in er.splitlines() if 'MT_BLOCK_CMP' in l][:1]))
    # TL4 (and v2.142): no tail in the open: the environment's
    for tag, exe in (('TL4-old', ARGS.old_exe), ('TL4', ARGS.exe)):
        h, es, rc, er = tl_case(tag, exe, {'MT_BLOCK_TAIL': 'x'}, has_tail=False)
        result(tag, es and rc == 1 and 'MT_BLOCK_TAIL x: not a layer\'s number' in er and 'the open\'s tail' not in er, 'end failed start %s, exit %s; %s' % (es, rc, [l for l in er.splitlines() if 'MT_BLOCK_TAIL' in l][:1]))
    # TL5: the open's "none" over the environment's x (a chain refused for MT_BLOCK_LOCAL after the tail's reading); v2.142: x refused
    h, es, rc, er = tl_case('TL5', ARGS.exe, {'MT_BLOCK_TAIL': 'x', 'MT_BLOCK_LOCAL': '1'}, tail='none', chain=True)
    result('TL5', es and rc == 1 and 'MT_BLOCK_LOCAL' in er and 'in a chain of 2 blocks' in er and 'MT_BLOCK_TAIL x' not in er and 'the open\'s tail: none' in er and not LOADED.search(er),
           'end failed start %s, exit %s; %s' % (es, rc, [l for l in er.splitlines() if 'MT_BLOCK_LOCAL' in l or 'tail' in l.lower()][:2]))
    h, es, rc, er = tl_case('TL5-old', ARGS.old_exe, {'MT_BLOCK_TAIL': 'x', 'MT_BLOCK_LOCAL': '1'}, tail='none', chain=True)
    result('TL5-old', es and rc == 1 and 'MT_BLOCK_TAIL x: not a layer\'s number' in er, 'v2.142: end failed start %s, exit %s; %s' % (es, rc, [l for l in er.splitlines() if 'MT_BLOCK_TAIL' in l][:1]))
    # TL6: null is as absent
    for tag, exe in (('TL6-old', ARGS.old_exe), ('TL6', ARGS.exe)):
        h, es, rc, er = tl_case(tag, exe, {'MT_BLOCK_TAIL': 'x'}, tail=None)
        result(tag, es and rc == 1 and 'MT_BLOCK_TAIL x: not a layer\'s number' in er and 'the open\'s tail' not in er, 'end failed start %s, exit %s; %s' % (es, rc, [l for l in er.splitlines() if 'MT_BLOCK_TAIL' in l][:1]))
    # TL7: the open's 30 over the environment's 999; v2.142: 999 refused
    h, es, rc, er = tl_case('TL7', ARGS.exe, {'MT_BLOCK_TAIL': '999', 'MT_BLOCK_CMP': '1'}, tail=30)
    result('TL7', es and rc == 1 and 'MT_BLOCK_CMP with MT_BLOCK_TAIL' in er and 'MT_BLOCK_TAIL 999' not in er and not LOADED.search(er), 'end failed start %s, exit %s; %s' % (es, rc, [l for l in er.splitlines() if 'MT_BLOCK_CMP' in l or 'MT_BLOCK_TAIL 999' in l][:1]))
    h, es, rc, er = tl_case('TL7-old', ARGS.old_exe, {'MT_BLOCK_TAIL': '999', 'MT_BLOCK_CMP': '1'}, tail=30)
    result('TL7-old', es and rc == 1 and 'MT_BLOCK_TAIL 999: outside layers' in er, 'v2.142: end failed start %s, exit %s; %s' % (es, rc, [l for l in er.splitlines() if 'MT_BLOCK_TAIL' in l][:1]))
    # TL1b (v2.142): an open with a bad tail is not refused for it (the field is unknown there): run_head's x refusal instead
    h, es, rc, er = tl_case('TL1b-old', ARGS.old_exe, {'MT_BLOCK_TAIL': 'x'}, tail='x')
    result('TL1b-old', es and rc == 1 and 'MT_BLOCK_TAIL x: not a layer\'s number' in er, 'v2.142: no refusal of the field; end failed start %s, exit %s' % (es, rc))

def main():
    g = guards_running()
    if g and not ARGS.guard_ok: log('STOP: a towers guard is running (%s); --guard-ok to run beside it' % g); sys.exit(2)
    log('test_child_contract (round 383): exe %s (%s), old %s (%s), out %s, passes %d' % (ARGS.exe, VERSION, ARGS.old_exe, OLD_VERSION, ARGS.out, ARGS.passes))
    if want('EV1'): ev1()
    for k in range(ARGS.passes):
        sfx = '' if ARGS.passes == 1 else '.%d' % (k + 1)
        if want('EV2'): ev2('EV2' + sfx)
        if want('EV3'): ev3('EV3' + sfx)
        if want('EV4'): ev4('EV4' + sfx)
    if want('EV6'): ev6()
    if want('EV7'): ev7()
    if want('BP1'): bp1()   # round 963
    if want('EV8'): ev8()
    if want('PH1') or want('PH'): ph()
    if want('EV5'): ev5()
    if want('TL1') or want('TL'): tl()
    n_ok = sum(1 for _, ok in RESULTS if ok)
    log('SUMMARY: %d of %d PASS%s' % (n_ok, len(RESULTS), '' if n_ok == len(RESULTS) else ' (FAIL: %s)' % ', '.join(n for n, ok in RESULTS if not ok)))
    sys.exit(0 if n_ok == len(RESULTS) else 1)

if __name__ == '__main__': main()
