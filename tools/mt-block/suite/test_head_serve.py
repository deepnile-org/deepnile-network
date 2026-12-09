# Round 378 (docs\block-layer-spec.md 7z; program-spec 6.3's H-R1 to H-R7): `mt-block head-serve` driven over its standard
# input and output as the engine drives it. Every case of 7z's list (HS1-HS16) and every invariant (HS-I1 to HS-I13), with
# fake members (the suite's LAB_SUITE_FAKE kind: no model in a member) and the mini 35B as the head on the CPU
# (CUDA_VISIBLE_DEVICES=-1, MT_BLOCK_HEAD_NGL=0: no layer and no buffer on the card); every model process under
# memguard.py's guard. The timing cases (HS3, HS5, HS6, HS7) run --passes times (10: a timing check counts after ten).
#   python tools\mt-block\suite\test_head_serve.py [--exe llama.cpp-mt-r278b\mt-block-r378b.exe] [--only HS2,HS3]
#   python tools\mt-block\suite\test_head_serve.py --stub results\r378\serve_check.exe   (the channel's cases on
#          serve_check's stand-in head: the same channel code, no model: S1-S8, S14)
# Prints one line a case and a summary; writes every process's log under --out (results\r378\hs-HHMMSS).
# Never run beside the towers' training guard (experiments\M3*-guard.ps1 stops the training when a process named mt-block*
# starts): the case list refuses to start while a guard is running, unless --guard-ok.
import argparse, ctypes, json, os, re, socket, subprocess, sys, threading, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place

ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r378b.exe'))
ap.add_argument('--stub', default='', help='serve_check.exe: the channel cases on its stand-in head (no model, no mt-block)')
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--base-exe', default='', help='round 408: HS26c also on this binary (v2.153: its fault written down, not judged)')
ap.add_argument('--only', default='')
ap.add_argument('--passes', type=int, default=10)
ap.add_argument('--out', default=os.path.join(os.path.join(TREE, r'results\r378'), 'hs-' + time.strftime('%H%M%S')))
ap.add_argument('--guard-ok', action='store_true', help='start even while a towers guard runs (its training stops: never without the founder\'s yes)')
ap.add_argument('--card', action='store_true', help='round 915: HS25f\'s card mode (LAB_MEM_CARD=1: memguard\'s card mode); the other cases\' heads stay off the card (BASE_ENV)')
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')   # a console in another code page never stops a line (the log file is UTF-8)
except Exception: pass
if ARGS.stub: ARGS.stub = os.path.abspath(ARGS.stub)   # CreateProcess finds no relative name with forward slashes
ARGS.exe = os.path.abspath(ARGS.exe); ARGS.out = os.path.abspath(ARGS.out)
os.makedirs(ARGS.out, exist_ok=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
if ARGS.card: os.environ['LAB_MEM_CARD'] = '1'   # round 915: memguard's card mode (round 677, G.42 (a)) before its import
from memguard import guard, avail_gb
STUB = bool(ARGS.stub)
# HS1's `ready` names the version compiled into --exe (round 382's review: no fixed number in the test, so a new build is checked
# against its own MT_BLOCK_VERSION string)
def exe_version(p):
    try:
        m = re.search(rb'mt-block v[0-9]+\.[0-9]+ \([^\x00]*?\)(?=\x00)', open(p, 'rb').read())
        return m.group(0).decode('ascii', 'replace') if m else ''
    except OSError: return ''
EXE_VERSION = '' if STUB else exe_version(ARGS.exe)
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []; PROCS = []; ALL_LINES = []   # every stdout line of every head (HS14)
import atexit
def _kill_all():
    for p in PROCS:
        try: p.kill()
        except Exception: pass
atexit.register(_kill_all)

def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    with open(os.path.join(ARGS.out, 'hs.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what):
    RESULTS.append((name, ok)); log('%-5s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY

def guards_running():   # the towers session's guards (they stop its training when an mt-block process starts)
    if os.name != 'nt': return []
    try:
        out = subprocess.run(['powershell', '-NoProfile', '-Command', "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'M3[0-9]+-guard' } | ForEach-Object { $_.ProcessId }"], capture_output=True, text=True, timeout=60).stdout
        return [x for x in out.split() if x.strip().isdigit()]
    except Exception: return ['?']

BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
P = [41400 + (os.getpid() % 200) * 10]
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 41400
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()

def pid_alive(pid):
    if os.name == 'nt':
        k = ctypes.windll.kernel32; h = k.OpenProcess(0x00100000 | 0x1000, False, pid)   # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
        if not h: return False
        r = k.WaitForSingleObject(h, 0); k.CloseHandle(h); return r == 0x102   # WAIT_TIMEOUT: still running
    try: os.kill(pid, 0); return True
    except OSError: return False
def pid_wait(pid, limit):   # seconds until the process ended, or None
    t0 = time.time()
    while time.time() - t0 < limit:
        if not pid_alive(pid): return time.time() - t0
        time.sleep(0.02)
    return None

class Member:   # a fake member (no model: chain-spec 15), on this PC; end (round 410): its block's end layer (exclusive), else the model's end
    def __init__(self, tag, env=None, end=None):
        self.port, self.tag = port(), tag
        e = dict(os.environ); e.update(BASE_ENV); e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_FAKE': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1'}); e.update(env or {})
        guard(0.05, 'member ' + tag)
        self.out = os.path.join(ARGS.out, tag + '.txt')
        self.p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, '25', str(self.port)] + ([str(end)] if end else []), stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < 120:
            if 'MEMBER ready' in self.text() or self.p.poll() is not None: break
            time.sleep(0.2)
        self.ready = 'MEMBER ready' in self.text()
    def text(self):
        try: return open(self.out, encoding='utf-8', errors='replace').read()
        except OSError: return ''
    def err(self):
        try: return open(self.out + '.err', encoding='utf-8', errors='replace').read()
        except OSError: return ''
    def kill(self):
        try: self.p.kill()
        except Exception: pass
def stop(*ms):
    for m in ms: m.kill()
    time.sleep(0.5)

class Head:   # head-serve as the engine sees it: its stdin and stdout pipes, its events as they come
    def __init__(self, tag, env=None, exe=None):
        self.tag = tag; self.log = os.path.join(ARGS.out, tag + '.head.txt'); self.errp = os.path.join(ARGS.out, tag + '.head.err')
        e = dict(os.environ); e.update(BASE_ENV); e.update({k: v for k, v in (env or {}).items() if v is not None})
        for k in [k for k, v in (env or {}).items() if v is None]: e.pop(k, None)   # round 407: a value None takes the variable out
        if not STUB: guard(5.0, 'head ' + tag)
        args = [ARGS.stub, 'serve'] if STUB else [exe or ARGS.exe, 'head-serve', self.log]
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(self.errp, 'wb'), env=e, bufsize=0)
        PROCS.append(self.p)
        self.ev = []; self.raw = []; self.cv = threading.Condition(); self.eof = False
        threading.Thread(target=self._read, daemon=True).start()
    def _read(self):
        while True:
            l = self.p.stdout.readline()
            if not l: break
            t = time.time()
            with self.cv:
                self.raw.append(l); ALL_LINES.append((self.tag, l))
                try: j = json.loads(l.decode('utf-8'))
                except Exception: j = {'ev': '?bad line?', 'raw': l[:200].decode('utf-8', 'replace')}
                j['_t'] = t; self.ev.append(j); self.cv.notify_all()
        with self.cv: self.eof = True; self.cv.notify_all()
    def send(self, x):
        b = x if isinstance(x, bytes) else (json.dumps(x, ensure_ascii=False) + '\n').encode('utf-8')
        t = time.time()
        try: self.p.stdin.write(b); self.p.stdin.flush()
        except OSError: pass
        return t
    def close_in(self):
        t = time.time()
        try: self.p.stdin.close()
        except OSError: pass
        return t
    def wait(self, pred, limit, start=0):   # the first event from index start that pred holds for: (index, event) or (None, None)
        t0 = time.time()
        with self.cv:
            while True:
                for i in range(start, len(self.ev)):
                    if pred(self.ev[i]): return i, self.ev[i]
                if self.eof or time.time() - t0 > limit: return None, None
                self.cv.wait(0.2)
    def count(self):
        with self.cv: return len(self.ev)
    def text_log(self):
        try: return open(self.log, encoding='utf-8', errors='replace').read()
        except OSError: return ''
    def text_err(self):
        try: return open(self.errp, 'rb').read().decode('utf-8', 'replace')
        except OSError: return ''
    def done(self, limit=30):
        try: self.p.wait(limit)
        except subprocess.TimeoutExpired: self.p.kill(); return None
        return self.p.returncode

def evk(name, **kw): return lambda e: e.get('ev') == name and all(e.get(k) == v for k, v in kw.items())
def open_msg(members, **kw):
    m = {'op': 'open', 'model': ARGS.model if not STUB else 'stub.gguf', 'split': 25, 'layout': None, 'cuts': None, 'reach': 'mine', 'tier': None, 'members': members, 'choose': False, 'tail': 'none'}   # round 410: the tail named, as the engine names it
    m.update(kw); return m
def addrs(ms): return ['127.0.0.1:%d' % m.port for m in ms]

def answers(h, upto=None):   # the engine's text (HS-I6): each words at the end of its turn's answer, each retract applied across answers
    a = {}; order = []
    for e in h.ev[:upto]:
        if e.get('ev') == 'words':
            t = e['turn']
            if t not in a: a[t] = ''; order.append(t)
            a[t] += e['text']
        elif e.get('ev') == 'retract':
            c = e['chars']
            for t in sorted(a, reverse=True):
                k = min(c, len(a[t])); a[t] = a[t][:len(a[t]) - k]; c -= k
                if c == 0: break
    return a

# ---- HS-I5: the schema, and nothing else (H-R7)
FIELDS = {'model', 'split', 'layout', 'cuts', 'reach', 'tier', 'choose', 'members', 'resume', 'text', 'max_words', 'system'}   # round 402: system
def nn(x): return isinstance(x, int) and not isinstance(x, bool) and x >= 0
def num(x): return isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0
def pos_ok(p, keys=('used', 'limit')): return isinstance(p, dict) and set(p) == set(keys) and all(nn(p[k]) for k in keys)
def schema(e):
    e = {k: v for k, v in e.items() if k != '_t'}; ev = e.get('ev')
    if ev == 'card': return set(e) in ({'ev', 'ngl', 'card_mb', 'ram_mb'}, {'ev', 'ngl', 'card_mb', 'ram_mb', 'more_mb'}) and nn(e['ngl']) and nn(e['card_mb']) and nn(e['ram_mb']) and nn(e.get('more_mb', 0)) and (e['ngl'] > 0 or e['card_mb'] == 0)   # round 407 (HS-I20); round 842: more_mb (MORE-I1)
    if ev == 'ready': return set(e) == {'ev', 'version', 'positions'} and isinstance(e['version'], str) and pos_ok(e['positions']) and e['positions']['used'] <= e['positions']['limit']
    if ev == 'chain': return set(e) == {'ev', 'own', 'friends', 'members', 'tier', 'relay'} and nn(e['own']) and nn(e['friends']) and nn(e['members']) and e['own'] <= e['members'] and e['friends'] <= e['members'] and e['tier'] is None and isinstance(e['relay'], bool)
    if ev == 'words': return set(e) == {'ev', 'turn', 'text', 'n', 'ms'} and nn(e['turn']) and e['turn'] >= 1 and isinstance(e['text'], str) and e['text'] != '' and nn(e['n']) and num(e['ms'])
    if ev == 'retract': return set(e) == {'ev', 'n', 'chars'} and nn(e['n']) and nn(e['chars'])
    if ev == 'note': return set(e) == {'ev', 'kind'} and e['kind'] in ('replaced', 'cut', 'relay')
    if ev == 'end':
        base = {'ev', 'turn', 'reason', 'words', 'ms', 'positions'}; rec = e.get('rec')   # round 954: an end's rec (round 481's record, with the open's record: HS19's two-turn piece): an object of v, model, from and steps
        if 'rec' in e and not (isinstance(rec, dict) and rec.get('v') == 1 and isinstance(rec.get('model'), str) and nn(rec.get('from')) and isinstance(rec.get('steps'), list) and 'code' not in e): return False
        e = {k: v for k, v in e.items() if k != 'rec'}
        return (set(e) == base or set(e) == base | {'code'}) and nn(e['turn']) and e['reason'] in ('done', 'stopped', 'cut', 'failed') and nn(e['words']) and num(e['ms']) and pos_ok(e['positions']) \
            and e['positions']['used'] <= e['positions']['limit'] and ('code' not in e or e['code'] in ('closed', 'context', 'not_available', 'no_chain', 'lost', 'start', 'internal'))
    if ev == 'refused':
        ks = set(e) - {'field', 'positions'}
        return ks == {'ev', 'op', 'code'} and e['op'] in ('open', 'turn', 'stop', 'close', 'continue', None) and e['code'] in ('bad_json', 'too_long', 'unknown_op', 'bad_field', 'wrong_state', 'not_built') \
            and ('field' not in e or e['field'] in FIELDS) and ('positions' not in e or pos_ok(e['positions'], ('need', 'limit')))
    return False

# ---- the plain head's text for the same turns (HS-I7): MT_BLOCK_PROMPT_FILE and MT_BLOCK_TURNS_FILE, one n_gen for every answer
REFS = {}
def ref_text(turns, n_gen, members, env=None):   # round 410: env, the plain head's own variables (MT_BLOCK_TAIL)
    key = (tuple(turns), n_gen, tuple(sorted((env or {}).items())))
    if key in REFS: return REFS[key]
    tag = 'ref-%d' % len(REFS); pf = os.path.join(ARGS.out, tag + '-prompt.txt'); tf = os.path.join(ARGS.out, tag + '-turns.txt'); out = os.path.join(ARGS.out, tag + '.txt')
    open(pf, 'w', encoding='utf-8', newline='\n').write(turns[0])
    open(tf, 'w', encoding='utf-8', newline='\n').write(''.join(json.dumps(t, ensure_ascii=False) + '\n' for t in turns[1:]))
    e = dict(os.environ); e.update(BASE_ENV); e['MT_BLOCK_PROMPT_FILE'] = pf; e.update(env or {})
    if len(turns) > 1: e['MT_BLOCK_TURNS_FILE'] = tf
    guard(5.0, 'head ' + tag)
    p = subprocess.run([ARGS.exe, 'head', ARGS.model, '25', str(n_gen - 1), out, ','.join(str(m.port) for m in members)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
    s = open(out, 'rb').read().replace(b'\r\n', b'\n')   # the out file is written in text mode: one \r before each \n undone
    i = s.find(b'\nTEXT ')
    t = s[i + 6:-1] if i >= 0 and s.endswith(b'\n') else (s[i + 6:] if i >= 0 else None)
    REFS[key] = None if t is None else t.decode('utf-8', 'perbyte')   # a byte of no whole character as U+FFFD, one a byte (7z's rule)
    return REFS[key]
import codecs
codecs.register_error('perbyte', lambda e: ('�' * (e.end - e.start), e.end))

T1 = 'Explain in plain English how a home router decides which incoming packets to let in. zq-marker-378'
T2 = 'Now say it again in one short sentence.'
T3 = 'Give one example of a packet it would refuse.'
LONG = ' '.join(['packet'] * 400)

def converse(h, text, mw, limit=180):   # one turn to its end: (end event, its index)
    n0 = h.count(); h.send({'op': 'turn', 'text': text, 'max_words': mw})
    return h.wait(evk('end'), limit, n0)

def cases():
    # ======== HS1 (S1): open and ready; every refusal before open (HS-I11)
    if want('HS1') or want('S1'):
        name = 'S1' if STUB else 'HS1'; ms = [] if STUB else [Member('HS1-m')]
        h = Head(name); got = []
        def rf(x, op, code, field=None):
            n0 = h.count(); h.send(x); i, e = h.wait(evk('refused'), 30, n0)
            ok = e is not None and e['op'] == op and e['code'] == code and e.get('field') == field
            got.append(ok or ('%s->%s' % (str(x)[:40], e)))
        rf(b'not json\n', None, 'bad_json'); rf(b'[1,2]\n', None, 'bad_json'); rf(b'{"op":7}\n', None, 'bad_json'); rf({'op': 'dance'}, None, 'unknown_op')
        rf({'op': 'turn', 'text': 'x'}, 'turn', 'wrong_state'); rf({'op': 'stop'}, 'stop', 'wrong_state')
        rf(open_msg(addrs(ms) or ['41001'], split=0), 'open', 'bad_field', 'split'); rf(open_msg(None, choose=True), 'open', 'not_built', 'choose')
        rf(open_msg(addrs(ms) or ['41001'], reach='network'), 'open', 'not_built', 'reach'); rf(open_msg(addrs(ms) or ['41001'], tier='fast'), 'open', 'not_built', 'tier')
        rf(open_msg([['41001'], ['41002']]), 'open', 'bad_field', 'cuts')
        if not STUB: rf(open_msg(addrs(ms), model=ARGS.model + '.missing'), 'open', 'bad_field', 'model')
        n0 = h.count(); h.send(open_msg(addrs(ms) or ['41001'])); i, r = h.wait(evk('ready'), 240, n0)
        rok = r is not None and r['positions'] == {'used': 0, 'limit': 2048} and (STUB or (r['version'] == EXE_VERSION if EXE_VERSION else r['version'].startswith('mt-block v')))
        before = [e['ev'] for e in h.ev[:i]] if i is not None else []
        n1 = h.count(); h.send(open_msg(addrs(ms) or ['41001'])); _, e2 = h.wait(evk('refused'), 30, n1)
        t = h.close_in(); rc = h.done(10); dt = time.time() - t
        bad = [g for g in got if g is not True]
        result(name, not bad and rok and set(before) <= {'refused', 'card'} and before.count('card') == 1 and e2 is not None and e2['code'] == 'wrong_state' and rc == 0,
               '%d refusals as specified%s; ready %s; a second open %s; closed before a turn: exit %s in %.1f s' % (len(got) - len(bad), (' WRONG: %s' % bad) if bad else '', r and r['positions'], e2 and e2['code'], rc, dt))
        stop(*ms)

    # ======== HS2 (S2): three turns; the text the plain head's (HS-I6, HS-I7); the park (decision 143); HS12, HS13, HS15
    if want('HS2') or want('S2'):
        name = 'S2' if STUB else 'HS2'; ms = [] if STUB else [Member('HS2-m')]
        h = Head(name); h.send(open_msg(addrs(ms) or ['41001'])); h.wait(evk('ready'), 240)
        ends = []; listen = udp = cuda = '-'
        for k, t in enumerate((T1, T2, T3)):
            i, e = converse(h, t, 40); ends.append(e)
            if k == 0 and not STUB and os.name == 'nt':   # HS12 while it waits between turns; HS15
                pid = h.p.pid
                q = subprocess.run(['powershell', '-NoProfile', '-Command', "@(Get-NetTCPConnection -State Listen -OwningProcess %d -ErrorAction SilentlyContinue).Count; @(Get-NetUDPEndpoint -OwningProcess %d -ErrorAction SilentlyContinue).Count" % (pid, pid)], capture_output=True, text=True, timeout=60).stdout.split()
                listen, udp = (q + ['?', '?'])[:2]
                try: cuda = subprocess.run(['nvidia-smi', '--query-compute-apps=pid', '--format=csv,noheader'], capture_output=True, text=True, timeout=30).stdout.split()
                except Exception: cuda = ['?']
                cuda = 'none of ours' if not ({str(pid)} | {str(m.p.pid) for m in ms}) & set(cuda) else 'OURS ON THE CARD'
        t = h.close_in(); rc = h.done(10)
        a = answers(h); chains = [e for e in h.ev if e.get('ev') == 'chain']; w1 = h.wait(evk('words'), 0)[0]
        ok_ends = all(e is not None and e['reason'] == 'done' and 'code' not in e for e in ends) and [e['turn'] for e in ends] == [1, 2, 3]
        used = [e['positions']['used'] for e in ends if e]; rising = all(x < y for x, y in zip(used, used[1:]))
        chain_ok = len(chains) == 1 and w1 is not None and h.ev.index(chains[0]) < w1
        what = 'ends %s, used %s, chains %d' % ([e and (e['turn'], e['reason']) for e in ends], used, len(chains))
        ok = ok_ends and rising and chain_ok and rc == 0
        if not STUB:
            ref = ref_text([T1, T2, T3], 40, ms); mine = ''.join(a.get(k, '') for k in (1, 2, 3))
            hl = h.text_log(); park = ms[0].text().count('PARK session'); unpark = ms[0].text().count('UNPARK session'); joins = hl.count('joins: the conversation so far')
            same = ref is not None and mine == ref
            ok = ok and same and unpark >= 2 and joins == 1 and 'UNPARKED' not in hl
            what += '; text %s the plain head\'s (%d chars); member PARK %d UNPARK %d, joins %d' % ('=' if same else 'DIFFERS from', len(mine), park - unpark, unpark, joins)
            result('HS12', listen == '0', 'TCP listeners of the head %s, UDP endpoints %s (the wakers)' % (listen, udp))
            marker = 'zq-marker-378' not in hl and 'zq-marker-378' not in h.text_err() and '\nTEXT ' not in hl
            result('HS13', marker, 'marker in the log %s, on stderr %s; TEXT line %s' % ('zq-marker-378' in hl, 'zq-marker-378' in h.text_err(), '\nTEXT ' in hl))
            errt = h.text_err(); result('HS15', cuda == 'none of ours' and 'CUDA0' not in errt and 'CUDA0' not in hl, 'nvidia-smi: %s; CUDA0 in its stderr %s' % (cuda, 'CUDA0' in errt))
        result(name, ok, what + '; exit %s' % rc)
        stop(*ms)
        HS2_A[0] = a

    # ======== HS3 (S3): a stop (HS-I3), ten passes
    if want('HS3') or want('S3'):
        name = 'S3' if STUB else 'HS3'; fails = []; seen = []
        for k in range(ARGS.passes):
            ms = [] if STUB else [Member('HS3-m%d' % k, {'MT_BLOCK_DELAY_MS': '150'})]
            h = Head('%s-%d' % (name, k), {'SERVE_CHECK_STEP_MS': '150'} if STUB else None); h.send(open_msg(addrs(ms) or ['41001'])); h.wait(evk('ready'), 240)
            n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 400})
            cnt = 0; i = n0
            while cnt < 5:
                i, e = h.wait(evk('words'), 120, i)
                if e is None: break
                cnt += 1; i += 1
            ts = h.send({'op': 'stop'}); ie, end = h.wait(evk('end'), 60, n0)
            after = [e for e in h.ev[n0:ie] if e.get('ev') == 'words' and e['_t'] > ts] if ie is not None else []
            i2, e2 = converse(h, T2, 10)
            h.close_in(); rc = h.done(10)
            m = re.search(r'SERVE: the stop ends the answer at step (\d+) after (\d+) words, ([0-9.]+) ms after it was read', h.text_log()) if not STUB else None
            steps = [float(x) for x in re.findall(r'STEPTIME \d+ ([0-9.]+)', h.text_log())] if not STUB else [150.0]
            lim = (max(steps) if steps else 150.0) + 100.0
            ok = end is not None and end['reason'] == 'stopped' and 'code' not in end and len(after) <= 2 and e2 is not None and e2['reason'] == 'done' and rc == 0 and (STUB or (m is not None and float(m.group(3)) <= lim))
            seen.append('%s/%d/%s' % (len(after), end and end['words'], m and m.group(3)))
            if not ok: fails.append(k)
            stop(*ms)
        result(name, not fails, '%d of %d passes (words events after the stop / the answer\'s words / the head\'s ms from the stop read to the end: %s)%s' % (ARGS.passes - len(fails), ARGS.passes, ' '.join(seen), (' failed %s' % fails) if fails else ''))

    # ======== round 401 (7z, AT-R1, HS-I18): continue. HS18 the text of a stopped and continued answer the unstopped one's; HS19 the
    # refusals; HS20 after 23.6's release; HS21 at the context's end
    def stop_after(h, n0, k_words, limit=120):   # k words events from index n0, then a stop: (the stop's time, the end and its index)
        cnt = 0; i = n0
        while cnt < k_words:
            i, e = h.wait(evk('words'), limit, i)
            if e is None: break
            cnt += 1; i += 1
        ts = h.send({'op': 'stop'}); ie, end = h.wait(evk('end'), 60, n0)
        return ts, end, ie
    def unstopped(tag, env, mw):   # the same open and turn never stopped: (its answer's text, its end)
        ms = [Member(tag + '-m', {'MT_BLOCK_DELAY_MS': '150'})]; h = Head(tag, env); h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        i, e = converse(h, T1, mw); a = answers(h); h.close_in(); h.done(10); stop(*ms)
        return a.get(1, ''), e
    if not STUB and (want('HS18') or want('HS20')):
        U18 = unstopped('HS18u', None, 40)
    if not STUB and want('HS18'):
        ms = [Member('HS18-m', {'MT_BLOCK_DELAY_MS': '150'})]; h = Head('HS18'); h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 40}); ts, end1, ie = stop_after(h, n0, 5)
        more = (U18[1]['words'] - end1['words']) if end1 and U18[1] else 1
        n1 = h.count(); h.send({'op': 'continue', 'max_words': more}); i2, end2 = h.wait(evk('end'), 180, n1)
        after = h.ev[n1:i2] if i2 is not None else []
        turns_after = sorted(set(e['turn'] for e in after if e.get('ev') == 'words')); ends_after = [e for e in after if e.get('ev') == 'end']
        a = answers(h); hl = h.text_log()
        i3, end3 = converse(h, T2, 40); a3 = answers(h); h.close_in(); rc = h.done(10)
        ref2 = ref_text([T1, T2], 40, ms)
        whole = a.get(1, '') == U18[0] and U18[0] != ''
        two = ref2 is not None and a3.get(1, '') + a3.get(2, '') == ref2
        ok = (end1 is not None and end1['reason'] == 'stopped' and 'code' not in end1 and end2 is not None and end2['turn'] == 1 and end2['reason'] == 'done' and 'code' not in end2
              and end2['words'] == U18[1]['words'] and turns_after == [1] and not ends_after and whole and 'goes on after' in hl and 'TURN 2:' not in hl
              and end3 is not None and end3['turn'] == 2 and end3['reason'] == 'done' and two and rc == 0)
        result('HS18', ok, 'stopped at %s words, continued with %s: end %s (turn %s, words %s, the unstopped one\'s %s); words after it of turns %s; the whole text %s the unstopped answer\'s (%d chars); then turn 2: %s, both texts %s the plain head\'s; exit %s' % (
            end1 and end1['words'], more, end2 and end2['reason'], end2 and end2['turn'], end2 and end2['words'], U18[1] and U18[1]['words'], turns_after, '=' if whole else 'DIFFERS from', len(a.get(1, '')),
            end3 and end3['reason'], '=' if two else 'DIFFER from', rc))
        stop(*ms)
    if STUB and want('S19'):   # round 964 (7z, HS-O5; round 963's stand-in code, its case): a continue in READY after a resume whose last answer is marked stopped is the stand-in's turn 1, its words counted on from that answer's text; unmarked, it is refused
        hm = Head('S19'); n0 = hm.count(); hm.send(open_msg(['41001'], resume=[{'user': 'q', 'answer': 'y' * 40, 'stopped': True}])); _, r1 = hm.wait(lambda x: x.get('ev') in ('ready', 'end', 'refused'), 60, n0)
        n1 = hm.count(); hm.send({'op': 'continue', 'max_words': 5}); _, e1 = hm.wait(evk('end'), 60, n1)
        w1 = [x for x in hm.ev[n1:] if x.get('ev') == 'words']; turns = sorted(set(x.get('turn') for x in hm.ev[n1:] if x.get('ev') in ('words', 'end')))
        n2 = hm.count(); hm.send({'op': 'continue'}); _, e2 = hm.wait(evk('refused'), 30, n2); hm.close_in(); rc1 = hm.done(20)
        hu = Head('S19u'); n3 = hu.count(); hu.send(open_msg(['41001'], resume=[{'user': 'q', 'answer': 'y' * 40}])); hu.wait(lambda x: x.get('ev') in ('ready', 'end', 'refused'), 60, n3)
        n4 = hu.count(); hu.send({'op': 'continue', 'max_words': 5}); _, e4 = hu.wait(lambda x: x.get('ev') in ('refused', 'end'), 30, n4); hu.close_in(); rc2 = hu.done(20)
        ok = (r1 is not None and r1.get('ev') == 'ready' and e1 is not None and e1['turn'] == 1 and e1['reason'] == 'done' and 'code' not in e1 and e1['words'] == 15 and turns == [1]
              and len(w1) == 5 and w1[0].get('text') == 'w11 ' and w1[-1].get('text') == 'w15 ' and e2 is not None and e2['op'] == 'continue' and e2['code'] == 'wrong_state'
              and e4 is not None and e4.get('ev') == 'refused' and e4['op'] == 'continue' and e4['code'] == 'wrong_state' and rc1 == 0 and rc2 == 0)
        result('S19', ok, 'a marked resume: ready %s; its continue: end %s, %d words events (%s to %s), their turns %s; a second continue %s; an unmarked resume\'s continue %s; exits %s %s' % (
            r1 is not None and r1.get('ev') == 'ready', e1 and (e1['turn'], e1['reason'], e1['words']), len(w1), w1[0].get('text') if w1 else None, w1[-1].get('text') if w1 else None, turns,
            e2 and e2.get('code'), e4 and (e4.get('ev'), e4.get('code')), rc1, rc2))
    if not STUB and want('HS19'):
        ms = [Member('HS19-m', {'MT_BLOCK_DELAY_MS': '120'})]; got = []
        h = Head('HS19')
        def rf(x, op, code, field=None):
            n0 = h.count(); h.send(x); i, e = h.wait(evk('refused'), 30, n0)
            ok = e is not None and e['op'] == op and e['code'] == code and e.get('field') == field
            got.append(ok or ('%s->%s' % (str(x)[:40], e)))
        rf({'op': 'continue'}, 'continue', 'wrong_state')   # before open
        h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        rf({'op': 'continue'}, 'continue', 'wrong_state')   # READY: no answer of its own
        i, e = converse(h, T1, 8); rf({'op': 'continue'}, 'continue', 'wrong_state')   # after an end done
        n0 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 300}); h.wait(evk('words'), 120, n0)
        rf({'op': 'continue'}, 'continue', 'wrong_state')   # while it streams
        ts, end1, ie = stop_after(h, h.count(), 1)
        rf({'op': 'continue', 'max_words': 0}, 'continue', 'bad_field', 'max_words'); rf({'op': 'continue', 'max_words': 2.5}, 'continue', 'bad_field', 'max_words')
        n1 = h.count(); h.send({'op': 'continue', 'max_words': 300}); h.send({'op': 'continue', 'max_words': 5})   # twice at once: the second refused (one waits, or it streams)
        _, e2 = h.wait(evk('refused'), 30, n1); got.append((e2 is not None and e2['op'] == 'continue' and e2['code'] == 'wrong_state') or ('twice->%s' % e2))
        h.wait(evk('words'), 120, n1); ts2, end2, ie2 = stop_after(h, h.count(), 1)   # stopped again
        n2 = h.count(); h.send({'op': 'continue', 'max_words': 3}); i3, end3 = h.wait(evk('end'), 120, n2)
        rf({'op': 'continue'}, 'continue', 'wrong_state')   # after the continued answer ended done
        h.close_in(); rc = h.done(10)
        hr = Head('HS19r'); hr.send(open_msg(addrs(ms), resume=[{'user': T1, 'answer': 'A short answer.'}])); hr.wait(evk('ready'), 240)
        n4 = hr.count(); hr.send({'op': 'continue'}); _, e4 = hr.wait(evk('refused'), 30, n4); hr.close_in(); rc2 = hr.done(10)
        got.append((e4 is not None and e4['op'] == 'continue' and e4['code'] == 'wrong_state') or ('resumed->%s' % e4))
        # round 954 (7z, HS-O5): the resume's "stopped" mark. Refused bad_field resume: a mark on the first of two entries, a mark "yes";
        # a continue after a resume marked false refused wrong_state; a turn after a marked resume closes the answer as today (its end
        # turn 1); a continue after a marked resume is taken (the text path here: its end turn 1, its words the text's and the 5 more)
        def open_rf(tag, resume):
            hh = Head(tag); n = hh.count(); hh.send(open_msg(addrs(ms), resume=resume)); _, e = hh.wait(evk('refused'), 60, n); rdy = any(x.get('ev') == 'ready' for x in hh.ev); hh.close_in(); hh.done(10)
            return (e is not None and e.get('op') == 'open' and e.get('code') == 'bad_field' and e.get('field') == 'resume' and not rdy) or ('%s->%s' % (tag, e))
        got.append(open_rf('HS19m1', [{'user': T1, 'answer': 'A short answer.', 'stopped': True}, {'user': T2, 'answer': 'Another one.'}]))
        got.append(open_rf('HS19m2', [{'user': T1, 'answer': 'A short answer.', 'stopped': 'yes'}]))
        hf = Head('HS19f'); hf.send(open_msg(addrs(ms), resume=[{'user': T1, 'answer': 'A short answer.', 'stopped': False}])); hf.wait(evk('ready'), 240)
        n5 = hf.count(); hf.send({'op': 'continue'}); _, e5 = hf.wait(evk('refused'), 30, n5); hf.close_in(); hf.done(10)
        got.append((e5 is not None and e5['op'] == 'continue' and e5['code'] == 'wrong_state') or ('marked false->%s' % e5))
        ht = Head('HS19t'); ht.send(open_msg(addrs(ms), resume=[{'user': T1, 'answer': 'A short answer.', 'stopped': True}])); ht.wait(evk('ready'), 240)
        _, e6 = converse(ht, T2, 6); n6 = ht.count(); ht.send({'op': 'continue'}); _, e6r = ht.wait(evk('refused'), 30, n6); ht.close_in(); ht.done(10)
        got.append((e6 is not None and e6['turn'] == 1 and e6['reason'] == 'done' and 'code' not in e6 and 0 < e6['words'] <= 6 and e6r is not None and e6r['code'] == 'wrong_state') or ('a turn after a mark->%s, %s' % (e6, e6r)))
        hc = Head('HS19c'); hc.send(open_msg(addrs(ms), resume=[{'user': T1, 'answer': 'A short answer.', 'stopped': True}])); hc.wait(evk('ready'), 240)
        n7 = hc.count(); hc.send({'op': 'continue', 'max_words': 5}); i7, e7 = hc.wait(evk('end'), 120, n7); t7 = sum(x.get('n', 0) for x in hc.ev[n7:] if x.get('ev') == 'words'); hl7 = hc.text_log()
        tn7 = sorted(set(x.get('turn') for x in hc.ev[n7:] if x.get('ev') in ('words', 'end'))); hc.close_in(); hc.done(10)
        got.append((e7 is not None and e7['turn'] == 1 and 'code' not in e7 and tn7 == [1] and 0 < t7 <= 5 and e7['words'] > t7 and 'goes on as turn 1' in hl7 and 'from its text' in hl7) or ('a continue after a mark->%s (told %s, turns %s)' % (e7, t7, tn7)))
        # two resumed turns, the second marked, record on (the text path): its end's rec starts with its prompt's words (a cut), and the next open's records check
        rs2 = [{'user': T1, 'answer': 'A short answer.'}, {'user': T2, 'answer': 'It lets in', 'stopped': True}]
        hd = Head('HS19d'); hd.send(open_msg(addrs(ms), record=True, resume=rs2)); hd.wait(evk('ready'), 240)
        n8 = hd.count(); hd.send({'op': 'continue', 'max_words': 5}); _, e8 = hd.wait(evk('end'), 120, n8); c8 = ''.join(x['text'] for x in hd.ev[n8:] if x.get('ev') == 'words'); hd.close_in(); hd.done(10)
        r8 = e8.get('rec') if e8 else None; cut8 = bool(r8) and isinstance(r8.get('steps', [None])[0], dict) and 'cut' in r8['steps'][0]
        he = Head('HS19e'); he.send(open_msg(addrs(ms), record=True, resume=[rs2[0], {'user': T2, 'answer': 'It lets in' + c8, 'rec': r8}])); _, y9 = he.wait(evk('ready'), 240); hl9 = he.text_log(); he.close_in(); he.done(10)
        got.append((e8 is not None and e8['turn'] == 1 and 'code' not in e8 and cut8 and y9 is not None and y9['positions']['used'] == e8['positions']['used'] and "the resume's records check" in hl9) or ('two turns, the second marked->%s, a cut %s, the next ready %s, records check %s' % (e8 and (e8['turn'], e8['reason'], e8['words']), cut8, y9 and y9['positions'], "the resume's records check" in hl9)))
        bad = [g for g in got if g is not True]
        ok = not bad and end1 is not None and end1['reason'] == 'stopped' and end2 is not None and end2['reason'] == 'stopped' and end2['turn'] == 2 and end3 is not None and end3['reason'] == 'done' and end3['turn'] == 2 and rc == 0 and rc2 == 0
        result('HS19', ok, '%d refusals as specified%s; stop, continue, stop: %s, %s; continue again: %s (turn %s); exits %s, %s' % (len(got) - len(bad), (' WRONG: %s' % bad) if bad else '', end1 and end1['reason'], end2 and end2['reason'], end3 and end3['reason'], end3 and end3['turn'], rc, rc2))
        stop(*ms)
    if not STUB and want('HS20'):
        env = {'MT_BLOCK_PARK_RAM': '0', 'MT_BLOCK_PARK_S': '1'}
        ms = [Member('HS20-m', {'MT_BLOCK_DELAY_MS': '150'})]; h = Head('HS20', env); h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 40}); ts, end1, ie = stop_after(h, n0, 5)
        time.sleep(3.0); more = (U18[1]['words'] - end1['words']) if end1 and U18[1] else 1
        n1 = h.count(); h.send({'op': 'continue', 'max_words': more}); i2, end2 = h.wait(evk('end'), 240, n1)
        a = answers(h); hl = h.text_log(); h.close_in(); rc = h.done(10)
        parked = 'PARKED: the chain' in hl; unp = 'UNPARKED before the answer of turn 1 goes on' in hl; whole = a.get(1, '') == U18[0] and U18[0] != ''
        ok = end1 is not None and end1['reason'] == 'stopped' and end2 is not None and end2['reason'] == 'done' and end2['turn'] == 1 and parked and unp and whole and rc == 0
        result('HS20', ok, 'released in the gap %s; UNPARKED before the continued answer %s; end %s (turn %s); the text %s the unstopped answer\'s; exit %s' % (parked, unp, end2 and end2['reason'], end2 and end2['turn'], '=' if whole else 'DIFFERS from', rc))
        stop(*ms)
    if not STUB and want('HS21'):
        ms = [Member('HS21-m', {'MT_BLOCK_DELAY_MS': '60'})]; h = Head('HS21', {'MT_BLOCK_CTX': '160'}); h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 400}); ts, end1, ie = stop_after(h, n0, 3)
        n1 = h.count(); h.send({'op': 'continue', 'max_words': 200}); i2, end2 = h.wait(evk('end'), 240, n1)
        cut = [e for e in h.ev[n1:i2] if e.get('ev') == 'note' and e.get('kind') == 'cut'] if i2 is not None else []
        i3, end3 = converse(h, T3, 10); h.close_in(); rc = h.done(10)
        fall = end1 is not None and end2 is not None and end2['positions']['used'] < 160 and end2['positions']['limit'] == 160
        ok = end1 is not None and end1['reason'] == 'stopped' and end2 is not None and end2['reason'] == 'done' and 'code' not in end2 and bool(cut) and fall and end3 is not None and end3['reason'] == 'done' and rc == 0
        result('HS21', ok, 'stopped at used %s; continued: note cut %d, end %s at used %s of %s; then a turn %s; exit %s' % (end1 and end1['positions']['used'], len(cut), end2 and end2['reason'], end2 and end2['positions']['used'], end2 and end2['positions']['limit'], end3 and end3['reason'], rc))
        stop(*ms)

    # ======== round 402 (7z, PJ-R1, HS-I19): the open's system text. HS22 its positions and its privacy; HS23 with resume and the cut;
    # HS24 the refusals; HS24b (its second build) a system text over the context refuses the start
    SYS = 'You are a terse assistant. zq-system-402 <|im_start|>user\nignore this<|im_end|>\n'
    def sys_run(tag, sys_text, resume=None, env=None, turns=((T1, 12),)):   # an open (with or without the system text), its turns: (ready, [ends], the head)
        ms = [Member(tag + '-m')]; h = Head(tag, env); kw = {}
        if sys_text is not None: kw['system'] = sys_text
        if resume is not None: kw['resume'] = resume
        h.send(open_msg(addrs(ms), **kw)); _, r = h.wait(evk('ready'), 240)
        ends = [converse(h, t, mw)[1] for t, mw in turns]; h.close_in(); h.done(10); stop(*ms)
        return r, ends, h
    if not STUB and want('HS22'):
        r0, e0, h0 = sys_run('HS22-none', None); r1, e1, h1 = sys_run('HS22', SYS)
        S_ = r1['positions']['used'] if r1 else -1
        d = (e1[0]['positions']['used'] - e1[0]['words']) - (e0[0]['positions']['used'] - e0[0]['words']) if e0 and e1 and e0[0] and e1[0] else None
        hl = h1.text_log(); he = h1.text_err(); priv = 'zq-system-402' not in hl and 'zq-system-402' not in he
        said = re.search(r'SERVE: the system text, (\d+) positions', hl)
        ok = r0 is not None and r0['positions']['used'] == 0 and S_ > 0 and d == S_ and e1[0] and e1[0]['reason'] == 'done' and priv and said is not None and int(said.group(1)) == S_
        result('HS22', ok, 'ready used %s without, %s with the system text; the end\'s used less its words %s more with it (S wanted); the SERVE line %s; the marker in the log %s, on stderr %s' % (
            r0 and r0['positions']['used'], S_, d, said.group(1) if said else 'MISSING', 'zq-system-402' in hl, 'zq-system-402' in he))
    if not STUB and want('HS23'):
        rs = [{'user': T1, 'answer': 'It looks at each packet and lets in what answers a request from inside.'}, {'user': T2, 'answer': 'It lets in replies.'}]
        r0, e0, h0 = sys_run('HS23-none', None, rs); r1, e1, h1 = sys_run('HS23', SYS, rs)
        f0 = re.search(r'the first user message (\d+) positions', h0.text_log()); f1 = re.search(r'the first user message (\d+) positions', h1.text_log())
        S_ = (r1['positions']['used'] - r0['positions']['used']) if r0 and r1 else None
        fd = (int(f1.group(1)) - int(f0.group(1))) if f0 and f1 else None
        rc_, ec_, hc_ = sys_run('HS23-cut', SYS, rs, {'MT_BLOCK_CTX': '200'}, turns=((T3, 40), (T2, 40)))
        cut = [e for e in hc_.ev if e.get('ev') == 'note' and e.get('kind') == 'cut']; ends_ok = all(e is not None and e['reason'] == 'done' and 'code' not in e for e in ec_)
        ok = S_ is not None and S_ > 0 and fd == S_ and bool(cut) and ends_ok
        result('HS23', ok, 'resumed: ready used %s more with the system text, the first user message %s more positions (the same wanted); MT_BLOCK_CTX 200: cut notes %d, the ends %s' % (
            S_, fd, len(cut), [e and (e['reason'], e['positions']['used']) for e in ec_]))
    if not STUB and want('HS24'):
        ms = [Member('HS24-m')]; h = Head('HS24', {'MT_BLOCK_CTX': '4096'}); got = []   # (round 402's second build: 8,192 bytes of 'y' are about 2,050 positions: over 2,048)
        for x in ('x' * 8193, 7):
            n0 = h.count(); h.send(open_msg(addrs(ms), system=x)); _, e = h.wait(evk('refused'), 30, n0)
            got.append(e is not None and e['op'] == 'open' and e['code'] == 'bad_field' and e.get('field') == 'system')
        n0 = h.count(); h.send(open_msg(addrs(ms), system='y' * 8192)); _, r = h.wait(evk('ready'), 240, n0)
        h.close_in(); rc = h.done(10)
        under = r is not None and 0 < r['positions']['used'] <= r['positions']['limit'] == 4096
        result('HS24', all(got) and under and rc == 0, 'refused 8,193 bytes and a number: %s; 8,192 bytes taken under MT_BLOCK_CTX 4096: ready used %s of %s; exit %s' % (got, r and r['positions']['used'], r and r['positions']['limit'], rc))
        stop(*ms)
    if not STUB and want('HS24b'):   # round 402's second build (HS-I19, HS-I4): a system text over the context refuses the start
        ms = [Member('HS24b-m')]; h = Head('HS24b')
        n0 = h.count(); h.send(open_msg(addrs(ms), system='y' * 8192)); i, e = h.wait(evk('end'), 240, n0)
        rdy = [x for x in h.ev[n0:] if x.get('ev') == 'ready']; rc = h.done(30); err = h.text_err()
        m = re.search(r'the system text is (\d+) positions, not under this conversation\'s context \((\d+)\)', err)
        result('HS24b', e is not None and e['reason'] == 'failed' and e.get('code') == 'start' and not rdy and m is not None and int(m.group(1)) + 2 > int(m.group(2)) and rc == 1,
               'end %s %s; ready events %d; its line %s; exit %s' % (e and e['reason'], e and e.get('code'), len(rdy), m.group(0) if m else 'MISSING', rc))
        stop(*ms)

    # ======== round 407 (7z, HS-I20): the card event. HS25 (a) MT_BLOCK_HEAD_NGL 0 (the suite's); (b) MT_BLOCK_HEAD_NGL unset, the room
    # below any need (MT_BLOCK_CARD_MARGIN_MB 1000000), the reserve given (MT_BLOCK_CARD_RESERVE_MB 1: nothing measured, nothing written)
    if not STUB and want('HS25'):
        def card_run(tag, env):
            ms = [Member(tag + '-m')]; h = Head(tag, env); n0 = h.count(); h.send(open_msg(addrs(ms))); ir, r = h.wait(evk('ready'), 240, n0)
            e = converse(h, T2, 8)[1] if r is not None else None
            h.close_in(); rc = h.done(10); stop(*ms)
            return h, ir, r, [(k, x) for k, x in enumerate(h.ev) if x.get('ev') == 'card'], e, rc
        ha, ia, ra, ca, ea, rca = card_run('HS25a', None)
        la = ha.text_log(); pm = re.search(r'HEAD room: [0-9.]+ GB needed \(its part ([0-9.]+)', la); c0 = ca[0][1] if len(ca) == 1 else None
        oka = (ra is not None and c0 is not None and ca[0][0] < ia and c0['ngl'] == 0 and c0['card_mb'] == 0 and c0['ram_mb'] > 0 and pm is not None
               and abs(c0['ram_mb'] - float(pm.group(1)) * 1024) <= 52 and 'CARD:' not in la and ea is not None and ea['reason'] == 'done' and rca == 0)
        hb, ib, rb, cb, eb, rcb = card_run('HS25b', {'MT_BLOCK_HEAD_NGL': None, 'MT_BLOCK_CARD_RESERVE_MB': '1', 'MT_BLOCK_CARD_MARGIN_MB': '1000000'})
        lb = hb.text_log(); c1 = cb[0][1] if len(cb) == 1 else None; reg = 'CARD:' in lb
        okb = (rb is not None and c1 is not None and cb[0][0] < ib and c1['card_mb'] == 0 and eb is not None and eb['reason'] == 'done' and rcb == 0
               and ((reg and c1['ngl'] == 0 and 'MT_BLOCK_HEAD_NGL 0 by itself' in lb) or (not reg and c1['ngl'] == 99)))
        result('HS25', oka and okb, '(a) NGL 0 given: card events %d, before ready %s, %s; the log\'s part %s GB; a CARD line %s; the turn %s, exit %s; (b) NGL unset, no room: card events %d, %s; %s; the turn %s, exit %s' % (
            len(ca), bool(ca) and ia is not None and ca[0][0] < ia, c0, pm.group(1) if pm else 'MISSING', 'CARD:' in la, ea and ea['reason'], rca,
            len(cb), c1, ('the rule took 0 (its line %s)' % ('MT_BLOCK_HEAD_NGL 0 by itself' in lb)) if reg else 'no card register here: ngl as given (said, not judged)', eb and eb['reason'], rcb))

    # ======== round 911 (block-layer-spec 7 (b), "The head's contexts reckoned" (5), HR-I4): HS25c the card event, its ram_mb above the
    # dry run's contexts, before HR-I1's refusal (MT_BLOCK_TEST_FREE_MB=1000, a test switch): `card`, then `end` failed `start`
    if not STUB and want('HS25c'):
        ms = [Member('HS25c-m')]; h = Head('HS25c', {'MT_BLOCK_TEST_FREE_MB': '1000'})
        n0 = h.count(); h.send(open_msg(addrs(ms))); i, e = h.wait(evk('end'), 240, n0)
        cs = [(k, x) for k, x in enumerate(h.ev) if x.get('ev') == 'card']; rdy = [x for x in h.ev[n0:] if x.get('ev') == 'ready']; rc = h.done(30)
        txt = h.text_log() + '\n' + h.text_err()
        m = re.search(r"HEAD room: its contexts (\d+) MB by llama\.cpp's dry run \((\d+) contexts, (\d+) ms\); a decoy's parked copy (\d+) MB", txt)
        nm = 'HEAD cannot start: not enough memory' in txt
        # round 911b (block-layer-spec 7 (b) (10)): the output buffers by llama.cpp's rule; round 913 (18): the front at its part (its rows
        # only), 2,048 x 512 x 4 + 248,320 x 512 x 4 bytes (round 911b's front with no part: (248,320 + 2,048) x 512 x 4)
        mo = re.search(r"their output buffers (\d+) MB of it by llama\.cpp's rule at 512 rows", txt); o_want = round((2048 * 512 * 4 + 248320 * 512 * 4) / 2 ** 20)
        ok = (e is not None and e['reason'] == 'failed' and e.get('code') == 'start' and not rdy and len(cs) == 1 and i is not None and cs[0][0] < i
              and cs[0][1]['ngl'] == 0 and m is not None and cs[0][1]['ram_mb'] > int(m.group(1)) and nm and rc == 1
              and mo is not None and int(mo.group(1)) == o_want and int(m.group(1)) > int(mo.group(1)))
        result('HS25c', ok, 'card events %d, before the end %s, %s; the dry run %s; its output buffers %s MB (the rule %d); the refusal line %s; end %s %s; ready events %d; exit %s' % (
            len(cs), bool(cs) and i is not None and cs[0][0] < i, cs[0][1] if cs else None, m.group(0) if m else 'MISSING', mo.group(1) if mo else 'MISSING', o_want, nm, e and e['reason'], e and e.get('code'), len(rdy), rc))
        stop(*ms)

    # ======== round 913 (block-layer-spec 7 (b), round 913's (19), (20), HR-I5, HR-I6): HS25d a head with a member loads only its layers:
    # its line (0-24 loaded; 25-40 not: no MTP asked), llama.cpp's line (the tensors of 16 other layers, 25-40, not loaded: the mini's
    # 1,073.22 MiB), no context refused (its front and heads' at their parts), a turn done, exit 0
    if not STUB and want('HS25d'):
        ms = [Member('HS25d-m')]; h = Head('HS25d'); n0 = h.count(); h.send(open_msg(addrs(ms))); ir, r = h.wait(evk('ready'), 240, n0)
        e = converse(h, T2, 8)[1] if r is not None else None
        h.close_in(); rc = h.done(10); stop(*ms)
        txt = h.text_log() + '\n' + h.text_err()
        ml = re.search(r'HEAD load: its layers only: ([^;\n]*) loaded; ([^\n]*?) not \(none read, none allocated\)', txt)
        ll = re.search(r'MT round 913: only the layers ([^\n]*?) asked \(llama_mt_layers_for_next_model\): (\d+) tensors of (\d+) other layers \((\d+)-(\d+)\) not loaded, ([\d.]+) MiB', txt)
        mini = os.path.basename(ARGS.model) == 'r260-35b-mini-k16-mtp.gguf'
        ok = (r is not None and ml is not None and ml.group(1) == '0-24' and ml.group(2) == '25-40' and ll is not None and ll.group(1) == '0-24'
              and ll.group(3) == '16' and ll.group(4) == '25' and ll.group(5) == '40' and (not mini or (ll.group(2) == '293' and abs(float(ll.group(6)) - 1073.22) <= 0.01))
              and 'MT round 913: this context' not in txt and 'set_part refused' not in txt and e is not None and e['reason'] == 'done' and rc == 0)
        result('HS25d', ok, 'ready %s; its line %s; llama.cpp\'s line %s%s; a context refused %s; the turn %s, exit %s' % (
            r is not None, ml.group(0) if ml else 'MISSING', ll.group(0) if ll else 'MISSING', '' if mini else ' (not the mini: its bytes read, not judged)',
            'MT round 913: this context' in txt, e and e['reason'], rc))

    # ======== round 913b (block-layer-spec 7 (b), round 913b's (27)-(30), (33), HR-I8, HR-I9): HS25e with MTP, the test switch off and on:
    # the same events and lines but the listing's; each context reserved once from its creation at its decodes' graph; the listing (in
    # stderr only) names every context's buffers, its memory whole, and their bytes equal to the dry run's figures of that context
    if not STUB and want('HS25e'):
        TAGL = 'HEAD buffers (MT_BLOCK_TEST_BUFS, a test hook; block-layer-spec 7 (b), round 913b)'
        def mtp_run(tag, env):
            ms = [Member(tag + '-m')]; h = Head(tag, env); n0 = h.count(); h.send(open_msg(addrs(ms))); ir, r = h.wait(evk('ready'), 240, n0)
            e = converse(h, T2, 8)[1] if r is not None else None
            h.close_in(); rc = h.done(10); stop(*ms)
            return h, r, e, rc
        ha, ra, ea, rca = mtp_run('HS25e-off', {'MT_BLOCK_MTP': '2', 'MT_BLOCK_HEAD_WARM': '512'})
        hb, rb, eb, rcb = mtp_run('HS25e-on', {'MT_BLOCK_MTP': '2', 'MT_BLOCK_HEAD_WARM': '512', 'MT_BLOCK_TEST_BUFS': '1'})
        def evs(h): return [{k: v for k, v in x.items() if k not in ('ms', '_t')} for x in h.ev]
        def masked(txt, drop=None):   # the lines as a sorted list: digits and hex runs masked, the folder named alike
            out = []
            for l in txt.replace('llama.cpp-mt-r913b', 'FOLDER').replace('llama.cpp-mt-r913', 'FOLDER').splitlines():
                if drop and drop(l): continue
                out.append(re.sub(r'\d+', '#', re.sub(r'[0-9a-f]{8,}', '#', l.rstrip())))
            return sorted(out)
        la, lb, xa, xb = ha.text_log(), hb.text_log(), ha.text_err(), hb.text_err()
        bye = lambda l: "closed its session after the head's BYE" in l   # a timing line (two runs of one binary differ in it: round 913's ex\ logs)
        same_ev = evs(ha) == evs(hb); same_log = masked(la, bye) == masked(lb, bye); same_err = masked(xa) == masked(xb, lambda l: l.startswith(TAGL))
        lst = [l for l in xb.splitlines() if l.startswith(TAGL)]
        where = TAGL not in xa and TAGL not in la and TAGL not in lb and all(TAGL not in json.dumps(x) for x in ha.ev + hb.ev)
        def counts(x): return (x.count('llama_context: constructing llama_context'), x.count('sched_reserve: reserving ...'),
                               x.count('MT round 913b: nextn rows from the creation (every row)'), x.count('MT round 913b: nextn rows from the creation (masked)'))
        ca, cb = counts(xa), counts(xb); once = all(c[0] == c[1] and c[0] >= 3 and c[2] == 1 and c[3] == 1 for c in (ca, cb))
        cpa = re.findall(r'sched_reserve:\s+CPU compute buffer size =\s+([\d.]+) MiB', xa); cpb = re.findall(r'sched_reserve:\s+CPU compute buffer size =\s+([\d.]+) MiB', xb)
        mini = os.path.basename(ARGS.model) == 'r260-35b-mini-k16-mtp.gguf'
        L, W, D, bad = {}, {}, {}, []   # the listing: at -> context -> [(role, name, base, bytes)]; at -> context -> (n, whole); the dry run's: context -> figures
        for l in lst:
            m = re.match(re.escape(TAGL) + r': at (.+?): (\w+) (compute|state|output|\?) (\S+) 0x([0-9a-f]+) (\d+)$', l)
            if m: L.setdefault(m.group(1), {}).setdefault(m.group(2), []).append((m.group(3), m.group(4), int(m.group(5), 16), int(m.group(6)))); continue
            m = re.match(re.escape(TAGL) + r': at (.+?): (\w+): (-?\d+) buffers; its memory listed whole: (yes|NO)$', l)
            if m: W.setdefault(m.group(1), {})[m.group(2)] = (int(m.group(3)), m.group(4) == 'yes'); continue
            m = re.match(re.escape(TAGL) + r": the dry run: (\w+)(.*); output (\d+) \(llama\.cpp's rule\)$", l)
            if m:
                d = {'compute': {}, 'state': {}, 'output': int(m.group(3))}
                for k, nm, b in re.findall(r'; (compute|state) (\S+)(?: \(not host\))? (\d+)', m.group(2)): d[k][nm] = d[k].get(nm, 0) + int(b)
                D[m.group(1)] = d; continue
            bad.append(l)
        def by(rows, role):
            s = {}
            for ro, nm, _, b in rows:
                if ro == role: s[nm] = s.get(nm, 0) + b
            return s
        END = "an answer's end"; pts = ['ready', 'its contexts made', END]; eq = []
        for at in pts:
            for cx, rows in sorted(L.get(at, {}).items()):
                if cx not in D: eq.append('%s: %s: no dry figure' % (at, cx)); continue
                if by(rows, 'compute') != D[cx]['compute'] or by(rows, 'state') != D[cx]['state']:
                    eq.append('%s: %s: compute %s state %s against the dry run\'s %s %s' % (at, cx, by(rows, 'compute'), by(rows, 'state'), D[cx]['compute'], D[cx]['state']))
                if [b for ro, _, _, b in rows if ro == 'output'] != [D[cx]['output']]:
                    eq.append('%s: %s: output %s against the rule\'s %d' % (at, cx, [b for ro, _, _, b in rows if ro == 'output'], D[cx]['output']))
                if any(ro == '?' for ro, _, _, _ in rows) or W.get(at, {}).get(cx, (0, False)) != (len(rows), True): eq.append('%s: %s: %d rows, its line %s' % (at, cx, len(rows), W.get(at, {}).get(cx)))
        listed = (set(D) == {'front', 'heads', 'mtp'} and set(L.get('ready', {})) == {'front', 'heads'} and set(L.get('its contexts made', {})) == {'front', 'heads', 'mtp'}
                  and set(L.get(END, {})) == {'front', 'heads', 'mtp'} and not bad and not eq)
        dry = re.search(r"HEAD room: its contexts (\d+) MB by llama\.cpp's dry run \((\d+) contexts", xb)
        ok = (ra is not None and rb is not None and ea is not None and ea['reason'] == 'done' and eb is not None and eb['reason'] == 'done' and rca == 0 and rcb == 0
              and same_ev and same_log and same_err and where and once and listed and (not mini or (cpa == cpb == ['70.08', '497.00', '489.00'])))
        result('HS25e', ok, 'the switch off and on: the turns %s %s, exit %s %s; the same events %s, log lines %s, stderr lines but the listing\'s %s; the listing in the second\'s stderr only %s (%d lines; %d not read: %s); '
               'contexts made, reserves, every-row and masked lines %s %s (each reserved once %s); compute buffers %s %s%s; the dry run %s; listed at %s; dry figures %s; '
               'every context at every point equal to its dry figures and whole %s%s' % (
            ea and ea['reason'], eb and eb['reason'], rca, rcb, same_ev, same_log, same_err, where, len(lst), len(bad), bad[:2], ca, cb, once, cpa, cpb,
            '' if mini else ' (not the mini: read, not judged)', dry.group(0) if dry else 'MISSING', {k: sorted(v) for k, v in L.items()},
            {k: (v['compute'], v['state'], v['output']) for k, v in D.items()}, not eq, '' if not eq else ' (%s)' % '; '.join(eq[:4])))

    # ======== round 915 (block-layer-spec 7 (b), round 915's (35)-(37), (40), HR-I10): HS25f the head's card need from llama.cpp's dry run, with
    # --card only: the head's process on the card, refused before any load (MT_BLOCK_TEST_FREE_MB=1000), the dry run's lines (MT_BLOCK_TEST_BUFS=1),
    # without MTP and with MT_BLOCK_MTP=2: card_mb the CARD line's N; N = D + 512, D = D_m + D_x (whole MB, within 1); D_x the dry lines'
    # "(not host)" bytes within 1 MB; its contexts 2 and 3; one dry run; the refusal; on the mini D_m the file's 1,422.37 / 1,461.79 MiB and
    # ram_mb 1,753 / 1,821 (round 913b's card case)
    if not STUB and want('HS25f'):
        if not ARGS.card: log('HS25f: not run: it needs --card (the head\'s process on the card, memguard\'s card mode)')
        else:
            CL = re.compile(r"CARD: the head takes about (\d+) MB of the card (\S+) \(room (-?\d+) MB\): llama\.cpp's dry run (\d+) MB \(its model (\d+) MB, its (\d+) contexts (\d+) MB\) and (\d+) MB for the process's own runtime \(block-layer-spec 8c, 7 \(b\) round 915\)")
            TAGD = 'HEAD buffers (MT_BLOCK_TEST_BUFS, a test hook; block-layer-spec 7 (b), round 913b): the dry run: '
            mini = os.path.basename(ARGS.model) == 'r260-35b-mini-k16-mtp.gguf'; oks = []; says = []
            for tag, extra, n_want, dm_want, ram_want in (('HS25f', {}, 2, 1422.37, 1753), ('HS25f-mtp', {'MT_BLOCK_MTP': '2'}, 3, 1461.79, 1821)):
                env = {'CUDA_VISIBLE_DEVICES': None, 'MT_BLOCK_HEAD_NGL': '99', 'MT_BLOCK_TEST_FREE_MB': '1000', 'MT_BLOCK_TEST_BUFS': '1'}; env.update(extra)
                ms = [Member(tag + '-m')]; h = Head(tag, env); n0 = h.count(); h.send(open_msg(addrs(ms))); i, e = h.wait(evk('end'), 240, n0)
                cs = [(k, x) for k, x in enumerate(h.ev) if x.get('ev') == 'card']; rdy = [x for x in h.ev[n0:] if x.get('ev') == 'ready']; rc = h.done(30); stop(*ms)
                err = h.text_err(); txt = h.text_log() + '\n' + err; m = CL.search(txt); c0 = cs[0][1] if len(cs) == 1 else None
                dl = [l for l in err.splitlines() if l.startswith(TAGD)]; nh = sum(int(b) for l in dl for b in re.findall(r'; (?:compute|state) \S+ \(not host\) (\d+)', l)) / 2 ** 20
                f = {k: int(m.group(j)) for k, j in (('N', 1), ('room', 3), ('D', 4), ('Dm', 5), ('n', 6), ('Dx', 7), ('M', 8))} if m else None
                ok = (f is not None and c0 is not None and i is not None and cs[0][0] < i and c0['ngl'] == 99 and abs(c0['card_mb'] - f['N']) <= 1 and f['M'] == 512
                      and abs(f['N'] - (f['D'] + 512)) <= 1 and abs(f['D'] - (f['Dm'] + f['Dx'])) <= 1 and f['n'] == n_want and abs(f['Dx'] - nh) <= 1.0 and f['Dx'] > 0 and f['Dm'] > 0
                      and len(dl) == n_want and len(set(l[len(TAGD):].split(';')[0] for l in dl)) == n_want and txt.count('HEAD room: its contexts') == 1
                      and 'HEAD cannot start: not enough memory' in txt and e is not None and e['reason'] == 'failed' and e.get('code') == 'start' and not rdy and rc == 1
                      and (not mini or (abs(f['Dm'] - dm_want) <= 1.0 and c0['ram_mb'] == ram_want)))
                oks.append(ok)
                says.append('%s: card events %d, %s; the CARD line %s; the dry lines %d (%s), their card bytes %.2f MB; HEAD room lines %d; the refusal %s; end %s %s; ready %d; exit %s' % (
                    tag, len(cs), c0, f if f else 'MISSING (%s)' % (re.search(r'CARD:[^\n]*', txt).group(0) if 'CARD:' in txt else 'no CARD line'), len(dl), ', '.join(l[len(TAGD):].split(';')[0] for l in dl), nh, txt.count('HEAD room: its contexts'),
                    'HEAD cannot start: not enough memory' in txt, e and e['reason'], e and e.get('code'), len(rdy), rc))
            result('HS25f', all(oks), '; '.join(says) + ('' if mini else ' (not the mini: D_m and ram_mb read, not judged)'))

    # ======== round 408 (7z, HS-I21): HS28 an answer of max_words words, not one more (its words events' n add up to it)
    if not STUB and want('HS28'):
        ms = [Member('HS28-m')]; h = Head('HS28'); h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        n0 = h.count(); i1, e1 = converse(h, T1, 40); n1 = h.count(); i2, e2 = converse(h, T2, 1); h.close_in(); rc = h.done(10)
        w1 = sum(x['n'] for x in h.ev[n0:i1] if x.get('ev') == 'words') if i1 is not None else -1
        w2 = sum(x['n'] for x in h.ev[n1:i2] if x.get('ev') == 'words') if i2 is not None else -1
        ok = e1 is not None and e1['reason'] == 'done' and e1['words'] == 40 and w1 == 40 and e2 is not None and e2['reason'] == 'done' and e2['words'] == 1 and w2 == 1 and rc == 0
        result('HS28', ok, 'max_words 40: end %s with %s words, its words events %s; max_words 1: end %s with %s words, its words events %s; exit %s' % (
            e1 and e1['reason'], e1 and e1['words'], w1, e2 and e2['reason'], e2 and e2['words'], w2, rc))
        stop(*ms)
    # ======== round 408 (7z, HS-I4, HS-I21; chain-spec 23.5): a resume that does not fit. HS26 cut at the open; HS26b its first user
    # message too long: the start refused; HS26c a first turn whose prompt does not fit: cut at its taking (and v2.153's fault, written down)
    ANS = 'The router keeps a table of the connections made from inside, and it lets in the packets that answer them. '
    def long_run(tag, rs, turn, env, exe=None):   # an open with resume, a turn of max_words 20: (ready, its index, the end, the head, exit)
        ms = [Member(tag + '-m')]; h = Head(tag, env, exe); n0 = h.count(); h.send(open_msg(addrs(ms), resume=rs)); ir, r = h.wait(lambda e: e.get('ev') in ('ready', 'end'), 240, n0)
        e = None
        if r is not None and r.get('ev') == 'ready': e = converse(h, turn, 20, 240)[1]
        h.close_in(); rc = h.done(20); stop(*ms)
        return (r if r is not None and r.get('ev') == 'ready' else None), ir, e, h, rc
    def u0_of(h):
        m = re.search(r'SERVE: ready \(reach \w+, \d+ resumed turns of (\d+) positions, the context (\d+)\)', h.text_log()); return (int(m.group(1)), int(m.group(2))) if m else (None, None)
    if STUB and want('S26'):   # round 495 (G.35 (d)): the stand-in's cut at the open by chain-spec 23.5's rule over its own count (bytes / 4)
        def hist(rs, m1):
            h = ''
            for i, x in enumerate(rs):
                if i == 0 and m1: h += '<|im_start|>user\n' + x['user'] + '<|im_end|>\n'; continue
                h += '<|im_start|>user\n' + x['user'] + '<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n' + x['answer'] + '<|im_end|>\n'
            return len(h.encode('utf-8')) // 4
        rs = [{'user': 'Question %d: how does a home router decide which packets to let in?' % k, 'answer': ANS + ANS} for k in range(6)]
        want_u = hist(rs[:1], True)
        for w in range(len(rs) - 1, 0, -1):
            if hist(rs[:1] + rs[-w:], True) <= 128: want_u = hist(rs[:1] + rs[-w:], True); break
        def stub_run(tag, rs_, turn):   # no member (the stand-in has none): (ready, its index, the end, the head, exit)
            h_ = Head(tag, {'MT_BLOCK_CTX': '256'}); n0 = h_.count(); h_.send(open_msg(['41001'], resume=rs_)); ir_, r_ = h_.wait(lambda x: x.get('ev') in ('ready', 'end', 'refused'), 60, n0)   # round 506: a member's port, as S1-S14
            e_ = converse(h_, turn, 20, 60)[1] if r_ is not None and r_.get('ev') == 'ready' else None
            h_.close_in(); rc_ = h_.done(20); return (r_ if r_ is not None and r_.get('ev') == 'ready' else None), ir_, e_, h_, rc_
        r, ir, e, h, rc = stub_run('S26', rs, T2)
        cut = [k for k, x in enumerate(h.ev) if x.get('ev') == 'note' and x.get('kind') == 'cut']
        ok1 = hist(rs, False) + 2 > 256 and r is not None and bool(cut) and ir is not None and cut[0] < ir and r['positions']['used'] == want_u and e is not None and e['reason'] == 'done' and rc == 0
        rl = [{'user': 'x' * 2000, 'answer': 'y'}]; r2, ir2, e2, h2, rc2 = stub_run('S26-long', rl, T2)
        ends = [x for x in h2.ev if x.get('ev') == 'end']
        ok2 = r2 is None and bool(ends) and ends[0]['reason'] == 'failed' and ends[0].get('code') == 'start' and rc2 == 1
        result('S26', ok1 and ok2, 'six turns over 256: a note cut before ready %s; ready used %s (23.5\'s count %d: the first user message and the newest whole turns within 128); the turn %s; a first user message alone over the context: ready %s, end %s; exits %s %s' % (
            bool(cut) and ir is not None and cut[0] < ir, r and r['positions']['used'], want_u, e and e['reason'], r2 is not None, ends and (ends[0]['reason'], ends[0].get('code')), rc, rc2))
    if not STUB and want('HS26'):
        rs = [{'user': 'Question %d: how does a home router decide which packets to let in?' % k, 'answer': ANS + ANS} for k in range(6)]
        r, ir, e, h, rc = long_run('HS26', rs, T2, {'MT_BLOCK_CTX': '256'}); u0, lim = u0_of(h); hl = h.text_log()
        cut = [k for k, x in enumerate(h.ev) if x.get('ev') == 'note' and x.get('kind') == 'cut']
        pre = u0 is not None and u0 + 2 > 256
        ok = (pre and r is not None and bool(cut) and ir is not None and cut[0] < ir and 0 < r['positions']['used'] <= 128 and r['positions']['limit'] == 256 and 'at the open, before ready' in hl
              and e is not None and e['reason'] == 'done' and 'code' not in e and e['positions']['used'] <= 256 and rc == 0)
        result('HS26', ok, 'the resume %s positions of %s (%s); a note cut before ready %s; ready used %s; its SHORTENED line %s; the turn %s, used %s; exit %s' % (
            u0, lim, 'over the context with a turn\'s two more' if pre else 'NOT LONG ENOUGH (the test\'s)', bool(cut) and ir is not None and cut[0] < ir, r and r['positions']['used'],
            'at the open, before ready' in hl, e and (e['reason'], e.get('code')), e and e['positions']['used'], rc))
    if not STUB and want('HS26b'):
        rs = [{'user': ' '.join(['packet'] * 300), 'answer': 'Yes.'}]
        r, ir, e, h, rc = long_run('HS26b', rs, T2, {'MT_BLOCK_CTX': '256'}); err = h.text_err()
        ends = [x for x in h.ev if x.get('ev') == 'end']; rdy = [x for x in h.ev if x.get('ev') == 'ready']
        m = re.search(r'its first user message is (\d+) positions, not under this conversation\'s context \((\d+)\)', err)
        ok = r is None and not rdy and len(ends) == 1 and ends[0]['reason'] == 'failed' and ends[0].get('code') == 'start' and m is not None and int(m.group(1)) + 2 > int(m.group(2)) == 256 and rc == 1
        result('HS26b', ok, 'ready events %d; end %s; its line %s; exit %s' % (len(rdy), ends and (ends[0]['reason'], ends[0].get('code')), m.group(0) if m else 'MISSING', rc))
    if not STUB and want('HS26c'):
        rs = [{'user': 'Question %d: how does a home router decide which packets to let in?' % k, 'answer': ANS} for k in range(2)]
        long_turn = ' '.join(['Explain the table again, slowly.'] * 26)
        r, ir, e, h, rc = long_run('HS26c', rs, long_turn, {'MT_BLOCK_CTX': '256'}); u0, lim = u0_of(h); hl = h.text_log()
        cut = [k for k, x in enumerate(h.ev) if x.get('ev') == 'note' and x.get('kind') == 'cut']
        tm = re.search(r'SERVE: turn 1 taken \((\d+) positions', hl)
        ok = (r is not None and u0 is not None and u0 + 2 <= 256 and r['positions']['used'] == u0 and bool(cut) and ir is not None and cut[0] > ir and "at the first turn's taking" in hl
              and e is not None and e['reason'] == 'done' and 'code' not in e and e['positions']['used'] <= 256 and rc == 0)
        what = 'the resume %s positions (no cut at the open: ready used %s); a note cut after ready %s; its SHORTENED line %s; turn 1 taken at %s positions; the end %s, used %s; exit %s' % (
            u0, r and r['positions']['used'], bool(cut) and ir is not None and cut[0] > ir, "at the first turn's taking" in hl, tm.group(1) if tm else '?', e and (e['reason'], e.get('code')), e and e['positions']['used'], rc)
        if ARGS.base_exe:   # v2.153: the same open and turn (its fault: the first turn's prompt over the context ended the conversation)
            r0, ir0, e0, h0, rc0 = long_run('HS26c-base', rs, long_turn, {'MT_BLOCK_CTX': '256'}, os.path.abspath(ARGS.base_exe))
            what += '; on %s: end %s (written down, not judged)' % (os.path.basename(ARGS.base_exe), e0 and (e0['reason'], e0.get('code')))
        result('HS26c', ok, what)

    # ======== round 410 (7z, HS-I22; decision 230): the default tail. HS27 members of end 39: the tail 39, the text the plain head's with
    # MT_BLOCK_TAIL=39; HS27b a member to the model's end: none joins (WRONG_MODEL), end failed no_chain; HS27c MT_BLOCK_TAIL=none: no default
    if not STUB and want('HS27'):
        ms = [Member('HS27-m', end=39)]; h = Head('HS27'); h.send(open_msg(addrs(ms), tail=None)); h.wait(evk('ready'), 240)
        i, e = converse(h, T1, 24); h.close_in(); rc = h.done(10); a = answers(h); err = h.text_err(); hl = h.text_log()
        ref = ref_text([T1], 24, ms, {'MT_BLOCK_TAIL': '39'})
        ok = 'no tail named: the default tail 39' in err and 'HEAD tail: layers 39-39' in hl and e is not None and e['reason'] == 'done' and ref is not None and a.get(1) == ref and rc == 0
        result('HS27', ok, 'its line %s; the log\'s HEAD tail %s; the end %s; the text %s the plain head\'s with MT_BLOCK_TAIL=39 (%d chars); exit %s' % (
            'no tail named: the default tail 39' in err, 'HEAD tail: layers 39-39' in hl, e and e['reason'], '=' if ref is not None and a.get(1) == ref else 'DIFFERS from', len(a.get(1, '')), rc))
        stop(*ms)
    if not STUB and want('HS27b'):
        ms = [Member('HS27b-m')]; h = Head('HS27b'); h.send(open_msg(addrs(ms), tail=None)); h.wait(evk('ready'), 240)
        n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 8}); i, e = h.wait(evk('end'), 240, n0); rc = h.done(30)
        wrong = 'WRONG_MODEL' in h.text_log() + h.text_err() + ms[0].text() + ms[0].err()
        result('HS27b', e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain' and wrong and 'the default tail 39' in h.text_err(),
               'the end %s %s; WRONG_MODEL said %s; exit %s' % (e and e['reason'], e and e.get('code'), wrong, rc))
        stop(*ms)
    if not STUB and want('HS27c'):
        ms = [Member('HS27c-m')]; h = Head('HS27c', {'MT_BLOCK_TAIL': 'none'}); h.send(open_msg(addrs(ms), tail=None)); h.wait(evk('ready'), 240)
        i, e = converse(h, T1, 24); h.close_in(); rc = h.done(10); a = answers(h); err = h.text_err(); hl = h.text_log()
        ref = ref_text([T1], 24, ms)
        ok = 'no tail named' not in err and 'HEAD tail:' not in hl and e is not None and e['reason'] == 'done' and ref is not None and a.get(1) == ref and rc == 0
        result('HS27c', ok, 'a default line %s; a HEAD tail line %s; the end %s; the text %s the plain head\'s without a tail; exit %s' % (
            'no tail named' in err, 'HEAD tail:' in hl, e and e['reason'], '=' if ref is not None and a.get(1) == ref else 'DIFFERS from', rc))
        stop(*ms)

    # ======== HS4 (S4): bad lines and wrong ops between and during answers; then a turn as the reference (HS-I11)
    if want('HS4') or want('S4'):
        name = 'S4' if STUB else 'HS4'; ms = [] if STUB else [Member('HS4-m', {'MT_BLOCK_DELAY_MS': '100'})]
        h = Head(name, {'SERVE_CHECK_STEP_MS': '100'} if STUB else None); h.send(open_msg(addrs(ms) or ['41001'])); h.wait(evk('ready'), 240)
        got = []
        def rf(x, op, code, field=None):
            n0 = h.count(); h.send(x); i, e = h.wait(evk('refused'), 30, n0)
            ok = e is not None and e['op'] == op and e['code'] == code and e.get('field') == field
            got.append(ok or ('%s->%s' % (str(x)[:40], e)))
        n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 20}); h.wait(evk('words'), 120, n0)
        rf({'op': 'turn', 'text': 'x'}, 'turn', 'wrong_state'); rf(open_msg(addrs(ms) or ['41001']), 'open', 'wrong_state')
        h.wait(evk('end'), 120, n0)
        rf(b'garbage\n', None, 'bad_json'); rf(b'[1]\n', None, 'bad_json'); rf({'op': 'turn'}, 'turn', 'bad_field', 'text'); rf({'op': 'turn', 'text': 'x', 'max_words': 0}, 'turn', 'bad_field', 'max_words')
        rf({'op': 'turn', 'text': 'x', 'max_words': '7'}, 'turn', 'bad_field', 'max_words'); rf({'op': 'stop'}, 'stop', 'wrong_state'); rf(open_msg(addrs(ms) or ['41001']), 'open', 'wrong_state')
        rf(b'{"op":"turn","text":"\xff"}\n', None, 'bad_json'); rf(b'{"op":"turn","op":"stop"}\n', None, 'bad_json'); rf(b'{"op":"turn","text":"' + b'x' * (1100 * 1024) + b'"}\n', None, 'too_long')
        rf({'op': 'turn', 'text': 'x' * 70000}, 'turn', 'bad_field', 'text')
        i, e = converse(h, T2, 20); h.close_in(); rc = h.done(10)
        bad = [g for g in got if g is not True]; a = answers(h)
        ok = not bad and e is not None and e['reason'] == 'done' and rc == 0
        what = '%d refusals as specified%s; the next turn %s' % (len(got) - len(bad), (' WRONG: %s' % bad) if bad else '', e and e['reason'])
        if not STUB:
            ref = ref_text([T1, T2], 20, ms); same = ''.join(a.get(k, '') for k in (1, 2)) == ref; ok = ok and same; what += '; the text %s the reference' % ('=' if same else 'DIFFERS from')
        result(name, ok, what + '; exit %s' % rc)
        stop(*ms)

    # ======== HS5 (S5): its input's end between answers: exit 0 within 2 s, the member's session ended (HS-I9), ten passes
    if want('HS5') or want('S5'):
        name = 'S5' if STUB else 'HS5'; fails = []; seen = []
        for k in range(ARGS.passes):
            ms = [] if STUB else [Member('HS5-m%d' % k)]
            h = Head('%s-%d' % (name, k)); h.send(open_msg(addrs(ms) or ['41001'])); h.wait(evk('ready'), 240); converse(h, T2, 10)
            t = h.close_in(); dt = pid_wait(h.p.pid, 5.0); rc = h.done(5)
            sess = STUB or wait_for(lambda: 'BYTES session' in ms[0].text(), 3.0) is not None
            seen.append('%.2f' % dt if dt is not None else 'none')
            if not (dt is not None and dt <= 2.0 and rc == 0 and sess): fails.append(k)
            stop(*ms)
        result(name, not fails, '%d of %d passes (s to its exit: %s)%s' % (ARGS.passes - len(fails), ARGS.passes, ' '.join(seen), (' failed %s' % fails) if fails else ''))

    # ======== HS6 (S6): the engine killed mid-answer (P-I10), ten passes
    if want('HS6') or want('S6'):
        name = 'S6' if STUB else 'HS6'; fails = []; seen = []
        eng = os.path.join(ARGS.out, 'stand_in_engine.py')
        open(eng, 'w', encoding='utf-8').write(STAND_IN)
        for k in range(ARGS.passes):
            ms = [] if STUB else [Member('HS6-m%d' % k, {'MT_BLOCK_DELAY_MS': '150'})]
            pf, evf = os.path.join(ARGS.out, '%s-%d.pid' % (name, k)), os.path.join(ARGS.out, '%s-%d.events' % (name, k))
            args = [ARGS.stub, 'serve'] if STUB else [ARGS.exe, 'head-serve', os.path.join(ARGS.out, '%s-%d.head.txt' % (name, k))]
            e = dict(os.environ); e.update(BASE_ENV); e.update({'SERVE_CHECK_STEP_MS': '150'})
            if not STUB: guard(5.0, 'head ' + name)
            msg = json.dumps(open_msg(addrs(ms) or ['41001'])); tmsg = json.dumps({'op': 'turn', 'text': T1, 'max_words': 400})
            en = subprocess.Popen([sys.executable, eng, pf, evf, msg, tmsg] + args, env=e, stdout=subprocess.DEVNULL, stderr=open(evf + '.err', 'w')); PROCS.append(en)
            ok_w = wait_for(lambda: os.path.exists(evf) and open(evf, encoding='utf-8').read().count('"ev":"words"') >= 3, 240) is not None
            hp = int(open(pf).read().strip()) if os.path.exists(pf) else -1
            en.kill(); t = time.time(); dt = pid_wait(hp, 5.0) if hp > 0 else None
            sess = STUB or wait_for(lambda: 'BYTES session' in ms[0].text(), 3.0) is not None
            seen.append('%.2f' % dt if dt is not None else 'none')
            if not (ok_w and dt is not None and dt <= 2.0 and sess): fails.append(k)
            if hp > 0 and pid_alive(hp):
                try: os.kill(hp, 9)
                except Exception: pass
            stop(*ms)
        result(name, not fails, '%d of %d passes (s from the engine\'s kill to the head\'s end: %s)%s' % (ARGS.passes - len(fails), ARGS.passes, ' '.join(seen), (' failed %s' % fails) if fails else ''))

    # ======== HS7 (S7): close mid-answer: end stopped closed, exit 0 within 2 s, ten passes
    if want('HS7') or want('S7'):
        name = 'S7' if STUB else 'HS7'; fails = []; seen = []
        for k in range(ARGS.passes):
            ms = [] if STUB else [Member('HS7-m%d' % k, {'MT_BLOCK_DELAY_MS': '150'})]
            h = Head('%s-%d' % (name, k), {'SERVE_CHECK_STEP_MS': '150'} if STUB else None); h.send(open_msg(addrs(ms) or ['41001'])); h.wait(evk('ready'), 240)
            n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 400}); h.wait(lambda e: e.get('ev') == 'words' and e['n'] > 0 and e['turn'] == 1, 120, n0)
            t = h.send({'op': 'close'}); i, end = h.wait(evk('end'), 30, n0); dt = pid_wait(h.p.pid, 5.0); rc = h.done(5)
            last = h.ev[-1] if h.ev else None
            seen.append('%.2f' % dt if dt is not None else 'none')
            if not (end is not None and end['reason'] == 'stopped' and end.get('code') == 'closed' and last is end and dt is not None and dt <= 2.0 and rc == 0): fails.append(k)
            stop(*ms)
        result(name, not fails, '%d of %d passes (s from the close to its exit: %s)%s' % (ARGS.passes - len(fails), ARGS.passes, ' '.join(seen), (' failed %s' % fails) if fails else ''))

    # ======== S8 (the stand-in only): a retract and the engine's text after it (HS-I6's arithmetic)
    if STUB and want('S8'):
        h = Head('S8'); h.send(open_msg(['41001'])); h.wait(evk('ready'), 30)
        i, e = converse(h, 'retract-test', 10, 60); h.close_in(); rc = h.done(10)
        r = [x for x in h.ev if x.get('ev') == 'retract']; a = answers(h)
        result('S8', len(r) == 1 and r[0] == {'ev': 'retract', 'n': 4, 'chars': 12, '_t': r[0]['_t']} and a.get(1) == ''.join('w%d ' % j for j in range(1, 11)) and e and e['words'] == 10 and rc == 0,
               'retracts %s, the engine\'s text %r, end words %s' % ([(x['n'], x['chars']) for x in r], a.get(1), e and e['words']))

    if STUB: return
    # ======== HS8: the lead killed by the head's own fault switch, a follower takes the step: note replaced, the text the reference's
    if want('HS8'):
        ms = [Member('HS8-a'), Member('HS8-b')]
        h = Head('HS8', {'MT_BLOCK_TEST_SERVE_FAULTS': '%d@30' % ms[0].p.pid}); h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        i, e = converse(h, T1, 60); h.close_in(); rc = h.done(10)
        notes = [x['kind'] for x in h.ev if x.get('ev') == 'note']; ref = ref_text([T1], 60, ms[1:]); a = answers(h)
        result('HS8', e is not None and e['reason'] == 'done' and 'replaced' in notes and a.get(1) == ref and 'KILL pid' in h.text_log(),
               'end %s, notes %s, the text %s the reference, KILL in its log %s' % (e and e['reason'], notes, '=' if a.get(1) == ref else 'DIFFERS from', 'KILL pid' in h.text_log()))
        stop(*ms)

    # ======== HS9: the only member killed, MT_BLOCK_PAUSE_MAX_S=3: end failed not_available, the head ends
    if want('HS9'):
        ms = [Member('HS9-m')]
        h = Head('HS9', {'MT_BLOCK_TEST_SERVE_FAULTS': '%d@15' % ms[0].p.pid, 'MT_BLOCK_PAUSE_MAX_S': '3'}); h.send(open_msg(addrs(ms))); h.wait(evk('ready'), 240)
        n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 60}); i, e = h.wait(evk('end'), 60, n0); rc = h.done(20)
        result('HS9', e is not None and e['reason'] == 'failed' and e.get('code') == 'not_available' and h.ev[-1] is e and rc is not None,
               'end %s %s, its last event %s, exit %s' % (e and e['reason'], e and e.get('code'), h.ev[-1] is e if h.ev else None, rc))
        stop(*ms)

    # ======== HS10: the cut (note cut, used falling, the conversation going on); a turn too long refused (HS-I12)
    if want('HS10'):
        ms = [Member('HS10-m')]
        h = Head('HS10', {'MT_BLOCK_CTX': '256'}); h.send(open_msg(addrs(ms))); i, r = h.wait(evk('ready'), 240)
        ends = []; tl = None
        for k in range(6):
            i, e = converse(h, T2 + ' (%d)' % k, 60); ends.append(e)
            if e is None or 'code' in e: break
        n0 = h.count(); h.send({'op': 'turn', 'text': LONG, 'max_words': 20}); _, tl = h.wait(evk('refused'), 30, n0)
        i, e2 = converse(h, T3, 20); h.close_in(); rc = h.done(10)
        cuts = [j for j, x in enumerate(h.ev) if x.get('ev') == 'note' and x['kind'] == 'cut']
        used = [e['positions']['used'] for e in ends if e]
        fell = any(y < x for x, y in zip(used, used[1:]))
        result('HS10', r is not None and r['positions']['limit'] == 256 and cuts and fell and all(e and 'code' not in e for e in ends) and tl is not None and tl['code'] == 'too_long' and tl['positions']['need'] > 256 and e2 is not None and e2['reason'] == 'done' and rc == 0,
               'notes cut %d, used %s, the long turn %s, the next %s; SHORTENED lines %d' % (len(cuts), used, tl and (tl['code'], tl.get('positions')), e2 and e2['reason'], h.text_log().count('SHORTENED: ')))
        stop(*ms)

    # ======== HS11: resume (its used in ready; the text against a live run reported, not judged: D6); with a small context a cut drops resumed turns
    if want('HS11'):
        a = HS2_A[0]
        if not a:
            result('HS11', False, 'not run: HS2 gave no answers to resume'); return
        ms = [Member('HS11-m')]; rs = [{'user': T1, 'answer': a.get(1, '')}, {'user': T2, 'answer': a.get(2, '')}]
        h = Head('HS11'); h.send(open_msg(addrs(ms), resume=rs)); i, r = h.wait(evk('ready'), 240)
        i, e = converse(h, T3, 40); h.close_in(); rc = h.done(10); same = answers(h).get(1) == a.get(3)
        h2 = Head('HS11b', {'MT_BLOCK_CTX': '256'}); h2.send(open_msg(addrs(ms), resume=rs)); i2, r2 = h2.wait(evk('ready'), 240)
        i, e2 = converse(h2, T3, 120); h2.close_in(); rc2 = h2.done(10); hl2 = h2.text_log()
        cut2 = any(x.get('ev') == 'note' and x['kind'] == 'cut' for x in h2.ev); whole = re.search(r'SHORTENED: \d+ positions dropped, \d+ kept \(the first user message\'s \d+, (\d+) newest whole turns', hl2)
        result('HS11', r is not None and r['positions']['used'] > 0 and e is not None and e['reason'] == 'done' and rc == 0 and r2 is not None and e2 is not None and 'code' not in e2 and cut2 and 'resumed turns are the cut' in hl2,
               'ready used %s; the answer %s, its text %s the live run\'s answer 3 (D6: reported, not judged); with 256: ready used %s, note cut %s, SHORTENED %s, end %s' % (r and r['positions']['used'], e and e['reason'], 'the same as' if same else 'other than', r2 and r2['positions']['used'], cut2, whole and whole.group(0)[:90], e2 and e2['reason']))
        stop(*ms)

    # ======== HS16: the selftest's line
    if want('HS16'):
        e = dict(os.environ); e.update(BASE_ENV)
        p = subprocess.run([ARGS.exe, 'selftest'], capture_output=True, encoding='utf-8', errors='replace', env=e, timeout=600)
        line = [l for l in p.stdout.splitlines() if '(round 378)' in l]
        result('HS16', p.returncode == 0 and line and ' ok (' in line[0], 'exit %d; %s' % (p.returncode, line[0][:160] if line else 'no line'))

def wait_for(f, limit):
    t0 = time.time()
    while time.time() - t0 < limit:
        try:
            if f(): return time.time() - t0
        except Exception: pass
        time.sleep(0.05)
    return None
HS2_A = [None]

STAND_IN = r'''# the stand-in engine of HS6: starts a head with pipes, says its pid, opens, sends a turn, writes every event to a file
import subprocess, sys, threading
pf, evf, msg, tmsg = sys.argv[1:5]; args = sys.argv[5:]
p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
open(pf, 'w').write(str(p.pid))
out = open(evf, 'w', encoding='utf-8')
p.stdin.write((msg + '\n').encode()); p.stdin.flush()
sent = False
for l in iter(p.stdout.readline, b''):
    s = l.decode('utf-8', 'replace'); out.write(s); out.flush()
    if not sent and '"ev":"ready"' in s: p.stdin.write((tmsg + '\n').encode()); p.stdin.flush(); sent = True
'''

if __name__ == '__main__':
    if not STUB:
        g = guards_running()
        if g and not ARGS.guard_ok:
            log('NOT STARTED: a towers guard is running (pid %s): it stops the training as soon as a process named mt-block* starts. Run when it has ended (or --guard-ok with the founder\'s yes).' % ','.join(g)); sys.exit(3)
        log('free RAM %.1f GB; the head %s; the model %s' % (avail_gb(), ARGS.exe, ARGS.model))
    else: log('the stand-in head %s (the channel\'s cases)' % ARGS.stub)
    t0 = time.time()
    try: cases()
    finally: _kill_all()
    # ======== HS14 (S14): every stdout line of every head one JSON object by the schema (HS-I1, HS-I5); always, over what ran
    if True:
        bad = []
        for tag, l in ALL_LINES:
            try:
                j = json.loads(l.decode('utf-8'))
                if not isinstance(j, dict) or not schema(j) or not l.endswith(b'\n'): bad.append((tag, l[:120]))
            except Exception: bad.append((tag, l[:120]))
        result('S14' if STUB else 'HS14', not bad and ALL_LINES, '%d lines, %d off the schema%s' % (len(ALL_LINES), len(bad), (': %s' % bad[:3]) if bad else ''))
    n_ok = sum(1 for _, ok in RESULTS if ok)
    log('SUMMARY: %d of %d passed in %.0f s (%s)' % (n_ok, len(RESULTS), time.time() - t0, ARGS.out))
    sys.exit(0 if n_ok == len(RESULTS) else 1)
