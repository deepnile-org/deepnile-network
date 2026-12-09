# The block layer's automatic suite (docs\block-layer-spec.md v2, section 11): every case that runs on this PC, each
# checked against the invariants it names, from the head's and the members' own output. One command after every change:
#   python run_suite.py [--exe llama.cpp-mt\mt-block-r190b.exe] [--only M1,J5] [--out results\suite]
# Members are CPU members of the 35B's layers 25-39 on this PC; faults are injected by the head's own fault spec, by
# the members' test switches (MT_BLOCK_CHEAT, MT_BLOCK_DELAY_MS) or from here (a v2 client, a forwarder, idle sockets).
# The drive guard (open item A.14): a case that fails while this PC's NVMe drive reset is VOID, not FAIL.
# Prints one line a case and a summary.
import argparse, json, os, re, socket, struct, subprocess, sys, threading, time, random, statistics
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place

ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt\mt-block-r190b.exe'))
ap.add_argument('--only', default='')
ap.add_argument('--out', default=os.path.join(TREE, r'results\suite'))
ARGS = ap.parse_args()   # (17 Nov) not 'a': the cases' module-level 'a = Member(...)' (V10 on) took that name and the next Member failed
MODEL = os.environ.get('LAB_SUITE_MODEL', os.path.join(TREE, r'models\Qwen3.6-35B-A3B-UD-Q4_K_XL-MTP.gguf'))
PART = os.environ.get('LAB_SUITE_PART', os.path.join(TREE, r'models\Qwen3.6-35B-A3B-part25-40.gguf'))
PART_LAYERS = os.environ.get('LAB_SUITE_PART_LAYERS', '25:40')   # '' when PART is a whole model file (the mini 35B)
# 16 Nov (this PC's crash: 35B processes filled the memory and Windows paged to the SSD): every model process is
# started under the memory guard, members share their weights, a watchdog kills everything under 3 GB free, and an
# SSD reset during a case stops the suite after it
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb, MemoryGuard
MEMBER_GB = float(os.environ.get('LAB_SUITE_MEMBER_GB', '9')); HEAD_GB = float(os.environ.get('LAB_SUITE_HEAD_GB', '18'))   # round 399 (G.10 (b)): 18, above 07.15's room check of the 35B's head (its ~13-14 GB and 3 GB kept); 15 before
SHARE = os.environ.get('LAB_SUITE_SHARE', '1')
FAKE_ALL = os.environ.get('LAB_SUITE_FAKE', '') == '1'   # plan 04.2 (chain-spec 15): every Member a fake member (no model), every head MT_BLOCK_TEST_FAKE_OK=1 and on the CPU
OUT = os.path.join(ARGS.out, time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
ONLY = set(x for x in ARGS.only.split(',') if x)
procs = []
RESULTS = []
LIVE = []   # the members started (the guard counts the shared weights once)
STOPNOW = [False]   # set by an SSD reset in a case, or by the watchdog: no case starts after it
import atexit
def _kill_all():
    for p in procs:
        try: p.kill()
        except Exception: pass
atexit.register(_kill_all)   # a guard's stop or any error: no model process is left holding memory
def _watchdog():   # every process killed at once if the free memory falls under 3 GB (no paging under a model)
    while True:
        a = avail_gb()
        if a < 3.0:
            STOPNOW[0] = True; _kill_all()
            open(os.path.join(OUT, 'suite.log'), 'a', encoding='utf-8').write('WATCHDOG: %.1f GB free: every process killed, the suite stops\n' % a)
            return
        time.sleep(0.5)
threading.Thread(target=_watchdog, daemon=True).start()
CASE = {'name': None, 't0': time.time()}

def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    open(os.path.join(OUT, 'suite.log'), 'a', encoding='utf-8').write(line + '\n')

def drive_resets_since(t0):   # this PC's NVMe resets (stornvme 129) since t0 (open item A.14)
    if os.name != 'nt': return 0
    secs = int(time.time() - t0) + 2
    cmd = "(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='stornvme'; Id=129; StartTime=(Get-Date).AddSeconds(-%d)} -ErrorAction SilentlyContinue | Measure-Object).Count" % secs
    try: return int(subprocess.run(['powershell', '-NoProfile', '-Command', cmd], capture_output=True, text=True, timeout=60).stdout.strip() or 0)
    except Exception: return -1

def nowipe_env(exe):   # decision 131 (zero-backends-design 10c): a member of a binary outside the 278c folders serves only with the test switch (the release's backends cannot wipe)
    return {} if 'r278c' in os.path.basename(os.path.dirname(os.path.abspath(exe))) else {'MT_BLOCK_TEST_NOWIPE_OK': '1'}
class Member:
    def __init__(self, port, tag, env=None, split=25, exe=None, fake=False, end=None, need=None):   # round 340 (decision 180 (28)): need, its real GB for the guard when the default (MEMBER_GB, then 1 GB with shared weights) is not   # plan 04.3: end, the block's end layer (exclusive; None: to the model's last)   # exe: another binary (round 308's K12: an older version); plan 04.2: fake, a fake member (no model)
        self.port, self.tag = port, tag; self.fake = fake or FAKE_ALL
        e = dict(os.environ); e.update({'LLAMA_MT_PART': '4:%d' % split if end is None else '4:%d:%d' % (split, end), 'MT_BLOCK_SHARE_WEIGHTS': SHARE}); e.update({'MT_BLOCK_FAKE': '1'} if self.fake else {}); e.update(nowipe_env(exe or ARGS.exe)); e.update(env or {})
        if PART_LAYERS: e['LLAMA_MT_PART_LAYERS'] = PART_LAYERS
        guard(need if need is not None else 0.05 if self.fake else MEMBER_GB if not any(isinstance(x, Member) and not getattr(x, 'fake', False) and x.alive() for x in LIVE) or SHARE != '1' else 1.0, 'member ' + tag)
        LIVE.append(self)
        self.out = os.path.join(OUT, tag + '.txt')
        self.p = subprocess.Popen([exe or ARGS.exe, 'member', PART, str(split), str(port)] + ([str(end)] if end is not None else []), stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        procs.append(self.p)
        t0 = time.time()
        while time.time() - t0 < 240:
            if 'MEMBER ready' in open(self.out).read() or self.p.poll() is not None: break
            time.sleep(0.5)
        s = open(self.out).read()
        self.ready = 'MEMBER ready' in s
        m = re.search(r'block ([0-9a-f]{32})', s); self.block = m.group(1) if m else ''
        m = re.search(r'layers (\d+)-(\d+), width (\d+)', s)
        self.split, self.last, self.width = (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (split, 39, 0)
        m = re.search(r'MEMBER key: ([0-9a-f]{64})', s); self.key = m.group(1) if m else ''   # round 285 (I23)
        self.name = self.key or '127.0.0.1:%d' % port   # its name in a head's trust file and evidence
    def kill(self):
        try: self.p.kill()
        except Exception: pass
    def alive(self): return self.p.poll() is None

def stop(*ms):
    for m in ms:
        if m: m.kill()
    time.sleep(1.5)

def head(tag, members, n_gen=128, env=None, faults=None, timeout=900, wait=True, exe=None):   # exe: as Member's
    e = dict(os.environ); e.setdefault('MT_BLOCK_PAUSE_MAX_S', '10'); e.update({'MT_BLOCK_FLUSH': '1'}); e.update({'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_HEAD_NGL': '0'} if FAKE_ALL else {}); e.update(env or {})
    guard(HEAD_GB, 'head ' + tag)
    out = os.path.join(OUT, tag + '.txt')
    args = [exe or ARGS.exe, 'head', MODEL, '25', str(n_gen), out, ','.join(str(m) for m in members)] + ([faults] if faults else [])
    p = subprocess.Popen(args, stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p)
    if not wait: return p, out
    try: p.wait(timeout)
    except subprocess.TimeoutExpired: p.kill(); return None, out
    return p.returncode, out

def parse(out):
    r = {'steps': {}, 'events': [], 'text': None, 'words': None}
    if not os.path.exists(out): return r
    s = open(out, encoding='utf-8', errors='replace').read()
    i = s.find('\nTEXT '); r['text'] = s[i + 6:] if i >= 0 else None
    for ln in s[:i if i >= 0 else len(s)].splitlines():
        if ln.startswith('STEPTIME '):
            try: f = ln.split(); k = int(f[1]); r['steps'].setdefault(k, []).append((float(f[2]), int(f[3].split('=')[1]), int(f[4].split('=')[1])))
            except (IndexError, ValueError): r['bad_lines'] = r.get('bad_lines', 0) + 1; print('PARSE: a malformed STEPTIME line in %s: %s' % (out, ln[:120]), flush=True)   # round 338: one case's broken line never stops the whole suite (named in its output)
        elif ln.startswith('WORDS '): r['words'] = int(ln.split()[1])
        elif ln.startswith('step ') or ln.startswith(('PROMOTE', 'RELEASE', 'TIMED', 'KILL', 'FREEZE', 'END', 'RESUME', 'CHECKED', 'RETRACT', 'REDO', 'CHECK ', 'PENALTY', 'CLEAN', 'LATE OUTVOTE', 'UNCHECKED', 'EXAM', 'CARD')): r['events'].append(ln)
    return r

def ev_steps(r, *words):
    out = set()
    for e in r['events']:
        if any(w in e for w in words) and e.startswith('step '):
            try: out.add(int(e.split()[1].rstrip(':')))
            except ValueError: pass
    return out

def ev_time(e):   # the "(t 123.4 s)" a v2 event carries
    m = re.search(r'\(t ([0-9.]+) s\)\s*$', e); return float(m.group(1)) if m else None

def check_I1(r):   # every step once, 0..last
    ks = sorted(r['steps'])
    if not ks: return False, 'no steps'
    dup = [k for k, v in r['steps'].items() if len(v) > 1]; gap = [k for k in range(ks[0], ks[-1] + 1) if k not in r['steps']]
    return (not dup and not gap), ('dup %s gap %s' % (dup[:5], gap[:5]) if dup or gap else '%d steps' % len(ks))

def check_I3(r, allowed=()):   # step times, except declared events (spec I3: an EMERGENCY is logged with its cost)
    allowed = set(allowed) | ev_steps(r, 'EMERGENCY')
    t = [v[0][0] for k, v in r['steps'].items() if k > 0]
    if len(t) < 8: return True, 'few steps'
    med = statistics.median(t); lim = max(2 * med, med + 250)
    bad = [(k, round(v[0][0])) for k, v in sorted(r['steps'].items()) if k > 1 and v[0][0] > lim and k not in allowed]
    return not bad, 'median %.0f ms, limit %.0f; over: %s' % (med, lim, bad[:6])

def check_I3_by_lead(r, cut):   # round 267 (B.27's J6): I3 on each lead's own steps: before the takeover at step `cut` and after it
    allowed = ev_steps(r, 'EMERGENCY'); bad = []; meds = []
    for lo, hi in ((1, cut), (cut + 1, 10 ** 9)):
        t = [v[0][0] for k, v in r['steps'].items() if lo <= k < hi]
        if len(t) < 8: continue
        med = statistics.median(t); lim = max(2 * med, med + 250); meds.append('%.0f/%.0f' % (med, lim))
        bad += [(k, round(v[0][0])) for k, v in sorted(r['steps'].items()) if lo <= k < hi and k > 1 and k != cut and v[0][0] > lim and k not in allowed]
    return not bad, 'medians/limits %s; over: %s' % (' then '.join(meds), bad[:6])

# --- a v2 client (spec section 5), for the cases that act as a head or a prober from here
def hdr2(t, mid=0, pos0=0, n=0, nb=0): return b'MTB2' + struct.pack('<HHIiII', 2, t, mid, pos0, n, nb)
def recv_n(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise ConnectionError('closed')
        b += c
    return b
def hello(m, intent='probe', inst='suite0000', src=None):   # -> (socket, reply type, reply json or text, seconds); src: the source address (plan 05.1's P3)
    t0 = time.time()
    s = socket.create_connection(('127.0.0.1', m.port), timeout=5, source_address=(src, 0) if src else None); s.settimeout(5)
    js = json.dumps({'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': intent}).encode()
    s.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
    h = recv_n(s, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s, nb).decode(errors='replace')
    return s, t, (json.loads(body) if t == 2 else body), time.time() - t0
def who_free(m):   # a v2 probe: the member's free sessions (a probe takes no slot, I20)
    try:
        s, t, j, _ = hello(m); s.close()
        return j.get('free', -2) if t == 2 else None
    except Exception: return None

class Holder:   # holds up to n places at a member (v2 joins from here, one instance each: I17), a PING every 20 s keeps them
    def __init__(self, m, n, tag):
        self.socks, self.run = [], True
        for i in range(n):
            try:
                s, t, j, _ = hello(m, 'join', '%s%02d' % (tag, i))
                if t == 2: self.socks.append(s)
                else: s.close()
            except Exception: pass
        self.th = threading.Thread(target=self.ping, daemon=True); self.th.start()
    def ping(self):
        k = 0
        while self.run:
            time.sleep(1); k += 1
            if k % 20: continue
            for s in self.socks:
                try: s.sendall(hdr2(7, 900 + k)); recv_n(s, 24)
                except Exception: pass
    def close(self):
        self.run = False; self.th.join(3)
        for s in self.socks:
            try: s.sendall(hdr2(6)); s.close()
            except Exception: pass

def wait_for(f, limit):   # -> seconds until f() held, or None
    t0 = time.time()
    while time.time() - t0 < limit:
        if f(): return time.time() - t0
        time.sleep(0.25)
    return None

VOID_WHY = {}   # a VOID's cause by case: 'the drive' (A.14), 'a member gave way' (G.13 (j)), or both
def result(case, ok, detail, void_why=None):   # void_why (open item G.13 (j)): a cause outside the case (a member gave way to its owner's need): VOID, never PASS or FAIL
    resets = drive_resets_since(CASE['t0']) if CASE['name'] == case else 0
    if resets > 0: STOPNOW[0] = True   # the drive first: the suite stops after this case
    verdict = 'VOID' if void_why else 'PASS' if ok else ('VOID' if resets > 0 else 'FAIL')
    if void_why: detail += ' [VOID: %s; its checks alone: %s]' % (void_why, 'PASS' if ok else 'FAIL')
    if resets > 0: detail += ' [the drive reset %d times during it]' % resets
    if verdict == 'VOID': VOID_WHY[case] = ' and '.join(([] if not void_why else ['a member gave way']) + ([] if resets <= 0 or (ok and not void_why) else ['the drive']))
    RESULTS.append((case, verdict, detail)); log('%-4s %s  %s' % (case, verdict, detail))

def gave_way(*ms):   # plan 07.13's giving way (block-layer-spec 8c; open item G.13 (j)): the first such line of these members' logs, or ''
    for m in ms:
        try: lines = open(m.out, encoding='utf-8', errors='replace').read().splitlines()
        except Exception: continue
        for ln in lines:
            if ln.startswith('GIVE WAY: ') and (ln.endswith(': no new session') or ln.startswith('GIVE WAY: 30 s of it')): return ln
    return ''

def want(case):
    if STOPNOW[0]: return False
    if ONLY and case not in ONLY: return False
    CASE['name'], CASE['t0'] = case, time.time(); return True

P = 37700   # (round 278, open item B.31: out of Windows' dynamic range 49152-65535, where another program can hold a port)
def port():
    global P; P += 1; return P

def same(r, ref): return 'same' if r['text'] == ref else 'DIFFERS'

# --- the selftest, then the reference texts: one member alone (64 and 128 words)
log('== the block layer suite, exe %s, out %s' % (ARGS.exe, OUT))
st = subprocess.run([ARGS.exe, 'selftest'], capture_output=True, text=True); log(st.stdout.strip())
if st.returncode != 0: log('== the selftest failed: nothing else runs'); sys.exit(1)
m0 = Member(port(), 'ref-member'); head('warm', [m0.port], 32)
_, o = head('ref-128', [m0.port], 128); REF128 = parse(o)['text']
_, o = head('ref-64', [m0.port], 64); REF64 = parse(o)['text']
log('references: 128 words %d chars, 64 words %d chars; the member: block %s, layers %d-%d, width %d' % (len(REF128 or ''), len(REF64 or ''), m0.block, m0.split, m0.last, m0.width))
LONG = os.path.join(OUT, 'long-prompt.txt')   # a prompt of more than 512 positions (I16): round 179's text, three times
open(LONG, 'w', encoding='utf-8').write('\n\n'.join([open(os.path.join(TREE, r'results\r179\long-prompt.txt'), encoding='utf-8').read()] * 3))

if want('M1'):   # the lead killed: a follower takes the same step
    a1 = Member(port(), 'M1-a'); b1 = Member(port(), 'M1-b')
    rc, o = head('M1', [a1.port, b1.port], 128, faults='%d@40' % a1.p.pid, env={'MT_BLOCK_LAG': '1000'}); r = parse(o)
    i1 = check_I1(r); took = r['steps'].get(40, [(0, -1, 0)])[0][1] == 1
    result('M1', rc == 0 and i1[0] and took and r['text'] == REF128, 'exit %s, %s, step 40 by member %s (%.0f ms), text %s' % (rc, i1[1], r['steps'].get(40, [(0, -1, 0)])[0][1], r['steps'].get(40, [(0, 0, 0)])[0][0], same(r, REF128)))
    stop(a1, b1)

if want('M2'):   # the lead frozen: dropped at the deadline, a follower takes it
    a2 = Member(port(), 'M2-a'); b2 = Member(port(), 'M2-b')
    rc, o = head('M2', [a2.port, b2.port], 128, faults='%d@40:freeze' % a2.p.pid, env={'MT_BLOCK_LAG': '1000'}); r = parse(o)
    i1 = check_I1(r); t40 = r['steps'].get(40, [(0, -1, 0)])[0]
    result('M2', rc == 0 and i1[0] and t40[1] == 1 and t40[0] < 1500 and r['text'] == REF128, 'exit %s, %s, step 40 by member %s in %.0f ms, text %s' % (rc, i1[1], t40[1], t40[0], same(r, REF128)))
    stop(a2, b2)

if want('M3'):   # a slow follower is dropped (backlog > 4), the answer goes on undisturbed
    a3 = Member(port(), 'M3-a'); b3 = Member(port(), 'M3-b', {'MT_BLOCK_DELAY_MS': '150'})
    rc, o = head('M3', [a3.port, b3.port], 128); r = parse(o)
    dropped = any('behind: dropped' in e for e in r['events']); i3 = check_I3(r)
    result('M3', rc == 0 and dropped and i3[0] and r['text'] == REF128, 'exit %s, dropped %s, %s, text %s' % (rc, dropped, i3[1], same(r, REF128)))
    stop(a3, b3)

if want('M4'):   # the lead answers NaN: dropped at once, the follower goes on
    a4 = Member(port(), 'M4-a', {'MT_BLOCK_CHEAT': 'nan:30'}); b4 = Member(port(), 'M4-b')
    rc, o = head('M4', [a4.port, b4.port], 128, env={'MT_BLOCK_LAG': '1000'}); r = parse(o)
    caught = any('not numbers' in e for e in r['events'])
    result('M4', rc == 0 and caught and check_I1(r)[0] and r['text'] == REF128, 'exit %s, caught %s, text %s' % (rc, caught, same(r, REF128)))
    stop(a4, b4)

if want('M5'):   # a follower answers finite garbage: outvoted by the two others of its kind, dropped; the text unchanged (I15)
    a5m = Member(port(), 'M5-a'); b5m = Member(port(), 'M5-b'); c5m = Member(port(), 'M5-c', {'MT_BLOCK_CHEAT': 'garbage:20'})
    rc, o = head('M5', [a5m.port, b5m.port, c5m.port], 128, env={'MT_BLOCK_WANT': '3', 'MT_BLOCK_LAG': '1000'}); r = parse(o)
    out_c = [e for e in r['events'] if 'port %d' % c5m.port in e and 'outvoted' in e]
    ended = [e for e in r['events'] if e.startswith('END')]
    result('M5', rc == 0 and bool(out_c) and not ended and r['text'] == REF128, 'exit %s, the cheat outvoted: %s, text %s' % (rc, out_c[0][:110] if out_c else 'NO', same(r, REF128)))
    stop(a5m, b5m, c5m)

if want('M5b'):   # the lead answers finite garbage: the two others outvote the answer used: its words are taken back and written
                  # again from that step (round 270, the founder's decision 16 Nov: "a word shows and is taken back"); the text the honest one
    a5n = Member(port(), 'M5b-a', {'MT_BLOCK_CHEAT': 'garbage:20'}); b5n = Member(port(), 'M5b-b'); c5n = Member(port(), 'M5b-c')
    jf5 = os.path.join(OUT, 'M5b-journal.txt')
    rc, o = head('M5b', [a5n.port, b5n.port, c5n.port], 128, env={'MT_BLOCK_WANT': '3', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_JOURNAL': jf5}); r = parse(o)
    disp = [e for e in r['events'] if 'DISPUTE' in e and 'outvoted' in e]; ended = [e for e in r['events'] if e.startswith('END') and 'outvoted' in e]
    ret = [e for e in r['events'] if e.startswith('RETRACT')]; out_a = [e for e in r['events'] if 'port %d' % a5n.port in e and 'outvoted step' in e]
    result('M5b', rc == 0 and bool(disp) and bool(ret) and bool(out_a) and not ended and r['text'] == REF128,
           'exit %s, %s; %s; the cheat %s; text %s' % (rc, disp[0][:80] if disp else 'no dispute', ret[0] if ret else 'no RETRACT', 'dropped' if out_a else 'NOT dropped', same(r, REF128)))
    # M5c: the journal it left holds the honest words only: a resume from it with the two honest members gives the same text
    rc2, o2 = head('M5c', [b5n.port, c5n.port], 128, env={'MT_BLOCK_JOURNAL': jf5, 'MT_BLOCK_RESUME': '1', 'MT_BLOCK_LAG': '1000'}); r2 = parse(o2)
    left = [e for e in r2['events'] if 'left its journal' in e]; res2 = [e for e in r2['events'] if e.startswith('RESUME')]
    result('M5c', rc2 == 0 and bool(res2) and not left and r2['text'] == REF128, 'exit %s, %s, left the journal %d times, text %s' % (rc2, res2[-1][:60] if res2 else 'no resume', len(left), same(r2, REF128)))
    stop(a5n, b5n, c5n)

# round 275 (I21, docs\integrity-spec.md): checked by sampling. A candidates file gives each member a network ("port@net")
def cands_file(tag, pairs):
    f = os.path.join(OUT, tag + '-cand.txt'); open(f, 'w').write(''.join('%d@%s\n' % (m.port, n) for m, n in pairs)); return f
def evs(r, s): return [e for e in r['events'] if s in e]

if want('V1'):   # T1: a lone lead that cheats a little (1% noise in every row: no garbage, inside any cross-kind tolerance), in a
                 # checked conversation: a checker of its kind from another network catches it, a third of the kind settles it,
                 # the lead's words are taken back and written again: the reference's text
    ld = Member(port(), 'V1-lead', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'V1-c'); t3 = Member(port(), 'V1-t')
    cf = cands_file('V1', [(ld, 'n1'), (c, 'n2'), (t3, 'n3')])
    rc, o = head('V1', [ld.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000'}); r = parse(o)
    chk = evs(r, 'a checker (I21)'); drawn = [e for e in r['events'] if e.startswith('CHECK ')]; out_a = [e for e in evs(r, 'outvoted step') if 'port %d' % ld.port in e]; ret = [e for e in r['events'] if e.startswith('RETRACT')]
    result('V1', rc == 0 and bool(chk) and bool(out_a) and bool(ret) and r['text'] == REF128,
           'exit %s; %s; the checker %s; %s; the cheat %s; text %s' % (rc, drawn[0][:60] if drawn else 'no draw', 'joined' if chk else 'NOT joined', ret[0] if ret else 'no RETRACT', 'dropped' if out_a else 'NOT dropped', same(r, REF128)))
    stop(ld, c, t3)

if want('V2'):   # the draw: "never" joins no checker; "always" with an honest lead: a checker joins, no dispute, the text unchanged
    ld = Member(port(), 'V2-a'); c = Member(port(), 'V2-c'); cf = cands_file('V2', [(ld, 'n1'), (c, 'n2')])
    env = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK_SEED': '1'}
    rc1, o1 = head('V2-never', [ld.port], 64, env=dict(env, MT_BLOCK_CHECK='never')); r1 = parse(o1)
    rc2, o2 = head('V2-always', [ld.port], 64, env=dict(env, MT_BLOCK_CHECK='always')); r2 = parse(o2)
    result('V2', rc1 == 0 and rc2 == 0 and not evs(r1, 'a checker (I21)') and bool(evs(r2, 'a checker (I21)')) and not evs(r2, 'DISPUTE') and r1['text'] == REF64 and r2['text'] == REF64,
           'never: %d checkers, text %s; always: %d checkers, %d disputes, text %s' % (len(evs(r1, 'a checker (I21)')), same(r1, REF64), len(evs(r2, 'a checker (I21)')), len(evs(r2, 'DISPUTE')), same(r2, REF64)))
    stop(ld, c)

if want('V3'):   # the checker never from the lead's network: two candidates of the lead's kind, one on its network, one not
    ld = Member(port(), 'V3-a'); b = Member(port(), 'V3-b'); c = Member(port(), 'V3-c'); cf = cands_file('V3', [(ld, 'n1'), (b, 'n1'), (c, 'n2')])
    rc, o = head('V3', [ld.port], 64, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1'}); r = parse(o)
    chk = evs(r, 'a checker (I21)')
    result('V3', rc == 0 and len(chk) >= 1 and all('port %d' % c.port in e for e in chk) and r['text'] == REF64, 'exit %s, the checkers: %s' % (rc, [e[:60] for e in chk]))
    stop(ld, b, c)

if want('V4'):   # T4: one member saying it refused a join (a lie) does not change the chance of a check; two networks saying it do
    ld = Member(port(), 'V4-a'); l1 = Member(port(), 'V4-liar1', {'MT_BLOCK_TEST_SAYS_REFUSED': '1'}); l2 = Member(port(), 'V4-liar2', {'MT_BLOCK_TEST_SAYS_REFUSED': '1'}); c = Member(port(), 'V4-c')
    env = {'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK_SEED': '1'}
    rc1, o1 = head('V4-one', [ld.port], 32, env=dict(env, MT_BLOCK_CANDIDATES=cands_file('V4a', [(ld, 'n1'), (l1, 'n2'), (c, 'n3')]))); r1 = parse(o1)
    rc2, o2 = head('V4-two', [ld.port], 32, env=dict(env, MT_BLOCK_CANDIDATES=cands_file('V4b', [(ld, 'n1'), (l1, 'n2'), (l2, 'n4'), (c, 'n3')]))); r2 = parse(o2)
    d1 = [e for e in r1['events'] if e.startswith('CHECK ')]; d2 = [e for e in r2['events'] if e.startswith('CHECK ')]
    result('V4', rc1 == 0 and rc2 == 0 and bool(d1) and 'its chance 1.00' in d1[0] and 'one network only' in d1[0] and bool(d2) and 'its chance 0.25' in d2[0] and 'two networks' in d2[0],
           'one liar: %s | two networks: %s' % (d1[0][:110] if d1 else 'no draw', d2[0][:110] if d2 else 'no draw'))
    stop(ld, l1, l2, c)

if want('V5'):   # the lead dies in a checked conversation and only the checker is left: it takes the step and stops being the checker
    ld = Member(port(), 'V5-a'); c = Member(port(), 'V5-c'); cf = cands_file('V5', [(ld, 'n1'), (c, 'n2')])
    rc, o = head('V5', [ld.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000'}, faults='%d@40' % ld.p.pid); r = parse(o)
    took = evs(r, 'it is the checker no more')
    result('V5', rc == 0 and bool(took) and r['text'] == REF128, 'exit %s, %s, text %s' % (rc, took[0][:90] if took else 'the checker never took a step', same(r, REF128)))
    stop(ld, c)

if want('V13'):   # round 300c (C.14; I21): a follower of the lead's kind from another network, given at the start, IS the
                  # checker: it takes the role (an event), is never released though WANT is 1, no other checker is drawn,
                  # the conversation never goes unchecked, the text the reference's
    ld = Member(port(), 'V13-a'); f = Member(port(), 'V13-f'); cf = cands_file('V13', [(ld, 'n1'), (f, 'n2')])
    rc, o = head('V13', [ld.port, f.port], 64, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1'}); r = parse(o)
    role = [e for e in evs(r, 'is the checker (I21)') if 'port %d' % f.port in e]
    rel = [e for e in r['events'] if e.startswith('RELEASE') and 'port %d' % f.port in e]
    drawn = evs(r, 'a checker (I21)'); unchk = [e for e in r['events'] if 'not checked' in e]
    result('V13', rc == 0 and bool(role) and not rel and not drawn and not unchk and r['text'] == REF64,
           'exit %s; %s; released %d; drawn %d; unchecked %d; text %s' % (rc, role[0][:90] if role else 'NO role taken', len(rel), len(drawn), len(unchk), same(r, REF64)))
    stop(ld, f)

# round 277 (I22, decision 91): the head's memory of members, its own file (a fresh one a case)
def kr_tag(m):   # plan 06.3 (KIND-I5): the trust line's sixth field for m's kind now (the first 16 hex of SHA-256 of the whole kind)
    import hashlib
    try:
        s, t, j, _ = hello(m); s.close(); kd = j.get('kind', '') if t == 2 else ''
    except Exception: kd = ''
    return hashlib.sha256(kd.encode('utf-8')).hexdigest()[:16]
def trust_file(tag, lines=''):
    f = os.path.join(OUT, tag + '-trust.txt'); open(f, 'w').write(lines)
    for x in (f + '.evidence.jsonl',):
        if os.path.exists(x): os.remove(x)
    return f

if want('V6'):   # an outvoted lead: the evidence written (the message, both hashes, the voters, the steps it served), kept out
                 # 24 h in the head's file; the next conversation of this head does not take it, the text the reference's
    ld = Member(port(), 'V6-lead', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'V6-c'); t3 = Member(port(), 'V6-t')
    cf = cands_file('V6', [(ld, 'n1'), (c, 'n2'), (t3, 'n3')]); tf = trust_file('V6')
    env = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_TRUST': tf}
    rc1, o1 = head('V6-first', [ld.port], 128, env=env); r1 = parse(o1)
    pen = [e for e in r1['events'] if e.startswith('PENALTY') and 'port %d' % ld.port in e]
    ev_lines = open(tf + '.evidence.jsonl').read().splitlines() if os.path.exists(tf + '.evidence.jsonl') else []
    rec = json.loads(ev_lines[0]) if ev_lines else {}
    tl = [l.split() for l in open(tf).read().splitlines()] if os.path.exists(tf) else []
    banned = [x for x in tl if x[0] == ld.name and int(x[2]) == 1 and float(x[3]) > time.time() * 1000 + 23 * 3600 * 1000]
    rc2, o2 = head('V6-next', [ld.port, c.port], 64, env=dict(env, MT_BLOCK_CHECK='never')); r2 = parse(o2)
    kept_out = [e for e in r2['events'] if 'kept out by this head' in e and ('port %d' % ld.port in e or ':%d' % ld.port in e)]
    ok = (rc1 == 0 and bool(pen) and r1['text'] == REF128 and rec.get('member', '') == ld.name and rec.get('its_hash') and rec.get('majority_hash') and rec.get('its_hash') != rec.get('majority_hash')
          and len(rec.get('voters', [])) >= 2 and rec.get('taken_as') == 'a fault' and bool(banned) and rc2 == 0 and bool(kept_out) and r2['text'] == REF64)
    result('V6', ok, 'first: %s; evidence: message %s, its %s against %s, %d voters, %s steps served, %s; banned %s; next: %s, text %s'
           % (pen[0][:70] if pen else 'NO PENALTY', rec.get('message'), str(rec.get('its_hash'))[:8], str(rec.get('majority_hash'))[:8], len(rec.get('voters', [])), rec.get('steps_served'),
              rec.get('taken_as'), bool(banned), kept_out[0][:60] if kept_out else 'TAKEN', same(r2, REF64)))
    stop(ld, c, t3)

if want('V7'):   # a new lead (fewer than 50 clean checks with this head) is checked whatever the draw ("never" here); its clean
                 # check is counted at the end
    ld = Member(port(), 'V7-a'); c = Member(port(), 'V7-c'); cf = cands_file('V7', [(ld, 'n1'), (c, 'n2')]); tf = trust_file('V7')
    rc, o = head('V7', [ld.port], 64, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_TRUST': tf}); r = parse(o)
    new = [e for e in r['events'] if e.startswith('CHECK') and 'clean checks of 50' in e]; chk = evs(r, 'a checker (I21)')
    tl = {l.split()[0]: l.split() for l in open(tf).read().splitlines()} if os.path.exists(tf) else {}
    clean_a = int(tl.get(ld.name, ['', '0'])[1])
    result('V7', rc == 0 and bool(new) and bool(chk) and clean_a == 1 and r['text'] == REF64, 'exit %s; %s; checker %s; the lead\'s clean checks now %d' % (rc, new[0][:80] if new else 'not forced', 'joined' if chk else 'NOT joined', clean_a))
    stop(ld, c)

if want('V8'):   # a lead with 50 clean checks with this head: the draw decides ("never": no checker)
    ld = Member(port(), 'V8-a'); c = Member(port(), 'V8-c'); cf = cands_file('V8', [(ld, 'n1'), (c, 'n2')])
    tf = trust_file('V8', '%s 50 0 0 0 %s\n' % (ld.name, kr_tag(ld)))   # (plan 06.3: 50 clean checks of its kind, KIND-I5)
    rc, o = head('V8', [ld.port], 32, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_TRUST': tf}); r = parse(o)
    result('V8', rc == 0 and not evs(r, 'a checker (I21)') and not [e for e in r['events'] if 'clean checks of 50' in e], 'exit %s, checkers %d' % (rc, len(evs(r, 'a checker (I21)'))))
    stop(ld, c)

if want('V9'):   # a late outvote (the followers' votes on the last steps after the answer's last step): a redo (round 286, C.8):
                 # the words taken back and written again with no message, the text the reference's start, the cheater penalized
    ld = Member(port(), 'V9-lead', {'MT_BLOCK_CHEAT': 'garbage:13'}); b = Member(port(), 'V9-b', {'MT_BLOCK_DELAY_MS': '60'}); c = Member(port(), 'V9-c', {'MT_BLOCK_DELAY_MS': '60'})   # (round 277c: 300 ms put the vote ~4 s after the end, past the 2 s wait; 60 ms puts it ~0.5 s after)
    tf = trust_file('V9')
    rc, o = head('V9', [ld.port, b.port, c.port], 14, env={'MT_BLOCK_WANT': '3', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_TRUST': tf, 'MT_BLOCK_PROMOTE': '0'}); r = parse(o)
    late = [e for e in r['events'] if e.startswith('LATE OUTVOTE')]; redo = [e for e in r['events'] if e.startswith('REDO')]
    pen = [e for e in r['events'] if e.startswith('PENALTY') and 'port %d' % ld.port in e]
    ret = [e for e in r['events'] if e.startswith('RETRACT')]; tx = (r['text'] or '').rstrip('\n'); right = bool(tx) and (REF64 or '').startswith(tx)
    result('V9', rc == 0 and bool(late) and bool(pen) and bool(redo) and bool(ret) and right and not evs(r, 'END: the answer used at a step was outvoted'),
           'exit %s; %s; redo %d, words taken back %s; %s; the text %s' % (rc, late[0][:90] if late else 'no late outvote', len(redo), 'yes' if ret else 'NO', 'penalized' if pen else 'NOT penalized',
                                                                    'the reference\'s start' if right else 'NOT the reference\'s'))
    stop(ld, b, c)

def c10_env(cf, tf, **kw):
    e = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '2', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_TRUST': tf}; e.update(kw); return e

if want('V10'):   # round 280 (C.10, I22): a new lead that no member of its kind from another network can check: the established member leads
    a = Member(port(), 'V10-new'); b = Member(port(), 'V10-est')
    cf = cands_file('V10', [(a, 'n1'), (b, 'n1')]); tf = trust_file('V10', '%s 50 0 0 0 %s\n' % (b.name, kr_tag(b)))   # (plan 06.3: of its kind)
    rc, o = head('V10', [a.port, b.port], 64, env=c10_env(cf, tf, MT_BLOCK_PROMOTE='0')); r = parse(o)
    sw = [e for e in r['events'] if 'the established member on port %d leads' % b.port in e]
    result('V10', rc == 0 and bool(sw) and not evs(r, 'UNCHECKED') and r['text'] == REF64, 'exit %s; %s; text %s' % (rc, sw[0][:110] if sw else 'NOT switched', same(r, REF64)))
    stop(a, b)

if want('V11'):   # round 280 (C.10, I22): no established member either: "UNCHECKED" said, the conversation goes on
    a = Member(port(), 'V11-a'); b = Member(port(), 'V11-b')
    cf = cands_file('V11', [(a, 'n1'), (b, 'n1')]); tf = trust_file('V11')
    rc, o = head('V11', [a.port, b.port], 64, env=c10_env(cf, tf, MT_BLOCK_PROMOTE='0')); r = parse(o)
    un = evs(r, 'UNCHECKED')
    result('V11', rc == 0 and len(un) == 1 and r['text'] == REF64, 'exit %s; %s; text %s' % (rc, un[0][:110] if un else 'NOT said', same(r, REF64)))
    stop(a, b)

if want('V12'):   # round 280 (C.10, I22, I7): a faster new follower with no checker of its kind is not promoted
    a = Member(port(), 'V12-est', {'MT_BLOCK_DELAY_MS': '150'}); b = Member(port(), 'V12-new')
    cf = cands_file('V12', [(a, 'n1'), (b, 'n1')]); tf = trust_file('V12', '%s 50 0 0 0 %s\n' % (a.name, kr_tag(a)))   # (plan 06.3: of its kind)
    rc, o = head('V12', [a.port, b.port], 128, env=c10_env(cf, tf, MT_BLOCK_LAG='1000')); r = parse(o)
    prom = [e for e in r['events'] if e.startswith('PROMOTE') and 'port %d' % b.port in e]; held = evs(r, 'not promoted, I22')
    result('V12', rc == 0 and not prom and bool(held) and r['text'] == REF128, 'exit %s; promoted %d; %s; text %s' % (rc, len(prom), held[0][:110] if held else 'never held back', same(r, REF128)))
    stop(a, b)

SEEDF = os.path.join(TREE, r'tools\integrity\decoy-seed.txt')
def exam_env(cf, tf, seed, **kw):
    e = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_TRUST': tf,
         'MT_BLOCK_EXAM': '1', 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': str(seed)}
    if cf is None: e.pop('MT_BLOCK_CANDIDATES')
    if tf is None: e.pop('MT_BLOCK_TRUST')
    e.update(kw); return e
def exams_col(tf, m):
    for l in (open(tf).read().splitlines() if os.path.exists(tf) else []):
        x = l.split()
        if x and x[0] == m.name: return int(x[4]) if len(x) > 4 else 0
    return 0
def ex(r, verdict, m=None): return [e for e in r['events'] if e.startswith('EXAM ' + verdict) and (m is None or 'port %d)' % m.port in e)]

if want('X1'):   # round 282: a habitual cheater examined: FAIL; its twin and the third PASS; the penalty and its evidence
    ld = Member(port(), 'X1-lead', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'X1-c'); t3 = Member(port(), 'X1-t')
    cf = cands_file('X1', [(ld, 'n1'), (c, 'n2'), (t3, 'n3')]); tf = trust_file('X1')
    rc, o = head('X1', [ld.port], 64, env=exam_env(cf, tf, 1)); r = parse(o)
    pen = [e for e in r['events'] if e.startswith('PENALTY') and 'port %d' % ld.port in e]
    evl = open(tf + '.evidence.jsonl').read().splitlines() if os.path.exists(tf + '.evidence.jsonl') else []
    ok = rc == 0 and bool(ex(r, 'FAIL', ld)) and len(ex(r, 'PASS')) >= 1 and not ex(r, 'FAIL', c) and bool(pen) and 'taken as a fault' in pen[0] and bool(evl)
    result('X1', ok, 'exit %s; %s; passes %d; %s; evidence lines %d' % (rc, (ex(r, 'FAIL', ld) or ['NO FAIL'])[0][:90], len(ex(r, 'PASS')), (pen or ['NO PENALTY'])[0][:70], len(evl)))
    stop(ld, c, t3)

if want('X2'):   # round 282: an honest examinee and twin: PASS for both, counted; the decoy's text the same through one member alone
    a = Member(port(), 'X2-a'); c = Member(port(), 'X2-c'); cf = cands_file('X2', [(a, 'n1'), (c, 'n2')]); tf = trust_file('X2')
    rc, o = head('X2', [a.port], 64, env=exam_env(cf, tf, 2)); r = parse(o)
    rc2, o2 = head('X2-alone', [a.port], 64, env=exam_env(None, None, 2)); r2 = parse(o2)
    ok = rc == 0 and len(ex(r, 'PASS')) == 2 and exams_col(tf, a) == 1 and exams_col(tf, c) == 1 and bool(r['text']) and r['text'] == r2['text'] and rc2 == 0
    result('X2', ok, 'exit %s; passes %d; exams counted %d and %d; alone %s, text %s' % (rc, len(ex(r, 'PASS')), exams_col(tf, a), exams_col(tf, c), (ex(r2, 'VOID') or ['no verdict'])[0][:60],
           'the same' if r['text'] == r2['text'] else 'DIFFERS'))
    stop(a, c)

if want('X3'):   # round 282: the only other member is another kind: VOID, never judged by another kind (E4), no penalty
    a = Member(port(), 'X3-a'); k = Member(port(), 'X3-other', {'MT_BLOCK_CHUNK': '0'}); cf = cands_file('X3', [(a, 'n1'), (k, 'n2')]); tf = trust_file('X3')
    rc, o = head('X3', [a.port], 64, env=exam_env(cf, tf, 3)); r = parse(o)
    v = [e for e in ex(r, 'VOID', a) if 'no member of its kind' in e]
    result('X3', rc == 0 and bool(v) and not ex(r, 'FAIL') and not evs(r, 'PENALTY'), 'exit %s; %s; fails %d; penalties %d' % (rc, (v or ['NO VOID'])[0][:90], len(ex(r, 'FAIL')), len(evs(r, 'PENALTY'))))
    stop(a, k)

if want('X6'):   # round 282: an honest examinee, a cheating twin, no third: one against one: VOID for both (E6)
    a = Member(port(), 'X6-a'); c = Member(port(), 'X6-c', {'MT_BLOCK_CHEAT': 'noise:0.01'}); cf = cands_file('X6', [(a, 'n1'), (c, 'n2')]); tf = trust_file('X6')
    rc, o = head('X6', [a.port], 64, env=exam_env(cf, tf, 6)); r = parse(o)
    result('X6', rc == 0 and len(ex(r, 'VOID')) >= 2 and not ex(r, 'FAIL') and not evs(r, 'PENALTY'), 'exit %s; voids %d; fails %d; penalties %d' % (rc, len(ex(r, 'VOID')), len(ex(r, 'FAIL')), len(evs(r, 'PENALTY'))))
    stop(a, c)

if want('X7'):   # round 282: a member with one outvote already cheats in an exam: FAIL, taken as cheating (decision 91's ladder)
    ld = Member(port(), 'X7-lead', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'X7-c'); t3 = Member(port(), 'X7-t')
    cf = cands_file('X7', [(ld, 'n1'), (c, 'n2'), (t3, 'n3')]); tf = trust_file('X7', '%s 0 1 0\n' % ld.name)
    rc, o = head('X7', [ld.port], 64, env=exam_env(cf, tf, 7)); r = parse(o)
    pen = [e for e in r['events'] if e.startswith('PENALTY') and 'port %d' % ld.port in e]
    result('X7', rc == 0 and bool(ex(r, 'FAIL', ld)) and bool(pen) and 'cheating' in pen[0], 'exit %s; %s; %s' % (rc, (ex(r, 'FAIL', ld) or ['NO FAIL'])[0][:80], (pen or ['NO PENALTY'])[0][:90]))
    stop(ld, c, t3)

if want('X8a'):   # round 283 (T2): two cheaters of one network count as one vote; a third from a third network settles it
    a = Member(port(), 'X8a-a', {'MT_BLOCK_CHEAT': 'noise:0.01'}); b = Member(port(), 'X8a-b', {'MT_BLOCK_CHEAT': 'noise:0.01'})   # (round 296c: noise again; the 3 words were the decoy's, seed 8)
    c = Member(port(), 'X8a-c'); d = Member(port(), 'X8a-d')
    cf = cands_file('X8a', [(a, 'n1'), (b, 'n1'), (c, 'n2'), (d, 'n3')]); tf = trust_file('X8a')
    rc, o = head('X8a', [a.port, b.port], 64, env=exam_env(cf, tf, 1, MT_BLOCK_WANT='2', MT_BLOCK_PROMOTE='0')); r = parse(o)   # round 296c: seed 1 (seed 8's decoy is answered in 3 words)
    ok = rc == 0 and bool(ex(r, 'FAIL', a)) and not ex(r, 'FAIL', c) and not ex(r, 'FAIL', d) and not [e for e in evs(r, 'PENALTY') if 'port %d' % c.port in e]
    result('X8a', ok, 'exit %s; a %s; b %s; c %s; d %s' % (rc, (ex(r, 'FAIL', a) or ex(r, 'VOID', a) or ex(r, 'PASS', a) or ['none'])[0][5:40], (ex(r, 'FAIL', b) or ex(r, 'VOID', b) or ex(r, 'PASS', b) or ['none'])[0][5:40],
           (ex(r, 'PASS', c) or ex(r, 'VOID', c) or ex(r, 'FAIL', c) or ['none'])[0][5:40], (ex(r, 'PASS', d) or ex(r, 'VOID', d) or ex(r, 'FAIL', d) or ['none'])[0][5:40]))
    stop(a, b, c, d)

if want('X8b'):   # round 283 (T2): no third network: the dispute stays open, the honest twin is never failed
    a = Member(port(), 'X8b-a', {'MT_BLOCK_CHEAT': 'noise:0.01'}); b = Member(port(), 'X8b-b', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'X8b-c')
    cf = cands_file('X8b', [(a, 'n1'), (b, 'n1'), (c, 'n2')]); tf = trust_file('X8b')
    rc, o = head('X8b', [a.port, b.port], 64, env=exam_env(cf, tf, 9, MT_BLOCK_WANT='2', MT_BLOCK_PROMOTE='0')); r = parse(o)
    pen_c = [e for e in evs(r, 'PENALTY') if 'port %d' % c.port in e]; opened = evs(r, 'the dispute stays open')
    result('X8b', rc == 0 and not ex(r, 'FAIL', c) and not pen_c and bool(opened), 'exit %s; c %s; penalties on c %d; %s' % (rc, (ex(r, 'VOID', c) or ex(r, 'PASS', c) or ex(r, 'FAIL', c) or ['none'])[0][5:50], len(pen_c), (opened or ['NOT said'])[0][:70]))
    stop(a, b, c)

if want('M6'):   # the lead sends half an answer and goes silent
    a6 = Member(port(), 'M6-a', {'MT_BLOCK_CHEAT': 'half:30'}); b6 = Member(port(), 'M6-b')
    t0 = time.time(); rc, o = head('M6', [a6.port, b6.port], 128, env={'MT_BLOCK_LAG': '1000'}, timeout=300); r = parse(o)
    result('M6', rc == 0 and check_I1(r)[0] and r['text'] == REF128, 'exit %s in %.0f s, text %s, %s' % (rc, time.time() - t0, same(r, REF128), [e[:80] for e in r['events'] if 'step 3' in e][:2]))
    stop(a6, b6)

if want('M10'):   # a fresh follower beside a warm lead is not dropped (warm-up)
    a10 = Member(port(), 'M10-a'); head('M10-warm', [a10.port], 32)
    b10 = Member(port(), 'M10-b')
    rc, o = head('M10', [a10.port, b10.port], 128); r = parse(o)
    dropped = any('behind: dropped' in e for e in r['events'])
    result('M10', rc == 0 and not dropped and r['text'] == REF128, 'exit %s, fresh follower dropped: %s' % (rc, dropped))
    stop(a10, b10)

if want('M13'):   # a second head's long prompt (several 512-row messages) does not make the first lose its only member
    a13 = Member(port(), 'M13-a'); head('M13-warm', [a13.port], 32)
    p1, o1 = head('M13-h1', [a13.port], 128, wait=False); time.sleep(3)
    head('M13-h2', [a13.port], 16, env={'MT_BLOCK_PROMPT_FILE': LONG}); p1.wait(600); r = parse(o1)
    local = sum(1 for v in r['steps'].values() if v[0][1] == -2); ended = [e for e in r['events'] if e.startswith('END')]
    result('M13', local == 0 and not ended and r['text'] == REF128, 'steps computed alone %d, ended %s, longest %.0f ms, text %s' % (local, bool(ended), max([v[0][0] for k, v in r['steps'].items() if k > 0] or [0]), same(r, REF128)))
    stop(a13)

if want('M14'):   # the lead leaves on purpose (BYE): replaced at once, no deadline waited for
    a14 = Member(port(), 'M14-a', {'MT_BLOCK_CHEAT': 'bye:30'}); b14 = Member(port(), 'M14-b')
    rc, o = head('M14', [a14.port, b14.port], 128, env={'MT_BLOCK_LAG': '1000'}); r = parse(o)
    bye = [e for e in r['events'] if 'goodbye' in e]; k_bye = min(ev_steps(r, 'goodbye') or {-1}); t_k = r['steps'].get(k_bye, [(0, -1, 0)])[0]
    result('M14', rc == 0 and bool(bye) and t_k[1] == 1 and t_k[0] < 1000 and r['text'] == REF128, 'exit %s, goodbye at step %d, that step by member %s in %.0f ms, text %s' % (rc, k_bye, t_k[1], t_k[0], same(r, REF128)))
    stop(a14, b14)

if want('M15'):   # the lead trickles its answer (a byte every 50 ms): its absolute deadline drops it (I14)
    a15 = Member(port(), 'M15-a', {'MT_BLOCK_CHEAT': 'trickle:30'}); b15 = Member(port(), 'M15-b')
    rc, o = head('M15', [a15.port, b15.port], 128, env={'MT_BLOCK_LAG': '1000'}); r = parse(o)
    ks = sorted(ev_steps(r, 'no answer within')); k15 = ks[0] if ks else -1; t_k = r['steps'].get(k15, [(0, -1, 0)])[0]
    result('M15', rc == 0 and k15 >= 0 and t_k[1] == 1 and t_k[0] < 1500 and r['text'] == REF128, 'exit %s, dropped at step %d, that step by member %s in %.0f ms, text %s' % (rc, k15, t_k[1], t_k[0], same(r, REF128)))
    stop(a15, b15)

if want('M16'):   # a member of another block answers: refused at its greeting, never used (I17)
    a16 = Member(port(), 'M16-a'); w16 = Member(port(), 'M16-w', split=26)
    rc, o = head('M16', [a16.port, w16.port], 64); r = parse(o)
    wrong = [e for e in r['events'] if 'port %d' % w16.port in e and ('WRONG_MODEL' in e or 'another model or block' in e)]
    used_w = any(v[0][1] == 1 for v in r['steps'].values())
    result('M16', rc == 0 and bool(wrong) and not used_w and r['text'] == REF64, 'exit %s, refused: %s, used: %s, text %s' % (rc, wrong[0][:100] if wrong else 'NO', used_w, same(r, REF64)))
    stop(a16, w16)

if want('M17'):   # one member at two addresses (a forwarder): it holds one place only (I17)
    a17 = Member(port(), 'M17-a'); fport = port()
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(('127.0.0.1', fport)); ls.listen(4)
    def pipe(x, y):
        try:
            while True:
                d = x.recv(65536)
                if not d: break
                y.sendall(d)
        except Exception: pass
        for z in (x, y):
            try: z.close()
            except Exception: pass
    def fwd():
        while True:
            try: c, _ = ls.accept()
            except Exception: return
            u = socket.create_connection(('127.0.0.1', a17.port))
            threading.Thread(target=pipe, args=(c, u), daemon=True).start(); threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    threading.Thread(target=fwd, daemon=True).start()
    rc, o = head('M17', [a17.port, fport], 64); r = parse(o)
    caught = sum(1 for e in r['events'] if 'has caught up' in e); gone = [e[:90] for e in r['events'] if 'same instance' in e or 'is gone' in e]
    result('M17', rc == 0 and (caught < 2 or bool(gone)) and r['text'] == REF64, 'exit %s, caught up %d, %s, text %s' % (rc, caught, gone[:2], same(r, REF64)))
    ls.close(); stop(a17)

if want('J1'):   # a faster member joins at step 40 and takes the lead; the text unchanged
    s1 = Member(port(), 'J1-slow', {'MT_BLOCK_DELAY_MS': '70'}); f1 = Member(port(), 'J1-fast')
    rc, o = head('J1', [s1.port], 128, env={'MT_BLOCK_JOIN': '%d@40' % f1.port, 'MT_BLOCK_PROMOTE': '1'}); r = parse(o)
    prom = [e for e in r['events'] if e.startswith('PROMOTE')]
    result('J1', rc == 0 and bool(prom) and check_I1(r)[0] and r['text'] == REF128, 'exit %s, %s, text %s' % (rc, prom[0][:60] if prom else 'no promotion', same(r, REF128)))
    stop(s1, f1)

if want('J5'):   # a candidate whose port is dead must not hold the step loop (I5)
    a5 = Member(port(), 'J5-a'); b5 = Member(port(), 'J5-b'); dead = port()
    cf = os.path.join(OUT, 'J5-cand.txt'); open(cf, 'w').write('%d\n%d\n%d\n' % (a5.port, b5.port, dead))
    rc, o = head('J5', [a5.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '3', 'MT_BLOCK_MAX': '3'}); r = parse(o)
    i3 = check_I3(r)
    result('J5', rc == 0 and i3[0] and r['text'] == REF128, 'exit %s, %s' % (rc, i3[1]))
    stop(a5, b5)

if want('J6'):   # the lead dies while its follower still owes the log it was fed: no step beyond the bound (I3, I8)
    a6_ = Member(port(), 'J6-a'); s6 = Member(port(), 'J6-slow', {'MT_BLOCK_DELAY_MS': os.environ.get('LAB_J6_DELAY_MS', '40')})   # round 269b: a slower joiner by the harness's switch
    rc, o = head('J6', [a6_.port], 128, env={'MT_BLOCK_JOIN': '%d@60' % s6.port}, faults='%d@64' % a6_.p.pid); r = parse(o)
    i3 = check_I3_by_lead(r, 64); em = [e for e in r['events'] if 'EMERGENCY' in e or 'no member left' in e]
    result('J6', rc == 0 and i3[0] and r['text'] == REF128, 'exit %s, %s; %s' % (rc, i3[1], em[0][:90] if em else ''))
    stop(a6_, s6)

if want('J7'):   # no churn (I7, I19): no member taken again within 60 s of its release unless to replace a lost one, and
                 # none taken again before its exclusion ends
    a7 = Member(port(), 'J7-a', {'MT_BLOCK_DELAY_MS': '60'}); b7 = Member(port(), 'J7-b'); c7 = Member(port(), 'J7-c')
    cf = os.path.join(OUT, 'J7-cand.txt'); open(cf, 'w').write('%d\n%d\n%d\n' % (a7.port, b7.port, c7.port))
    rc, o = head('J7', [a7.port], 200, env={'MT_BLOCK_CANDIDATES': cf}); r = parse(o)
    released, excluded, bad, joins = {}, {}, [], {}
    for e in r['events']:
        mp = re.search(r'\(port (\d+)\)', e); t = ev_time(e)
        if not mp or t is None: continue
        p_ = mp.group(1)
        if e.startswith('RELEASE'): released[p_] = t
        elif ' joins: ' in e:
            joins[p_] = joins.get(p_, 0) + 1
            if p_ in released and t - released[p_] < 60 and 'replace' not in e: bad.append('port %s taken again %.1f s after its release' % (p_, t - released[p_]))
            if p_ in excluded and t < excluded[p_]: bad.append('port %s taken again %.1f s before its exclusion ended' % (p_, excluded[p_] - t))
        else:
            mx = re.search(r'not taken again for (\d+) s', e)
            if mx: excluded[p_] = t + float(mx.group(1))
    result('J7', rc == 0 and not bad and r['text'] is not None, 'exit %s, joins %s, %s' % (rc, joins, bad[:3] or 'no churn'))
    stop(a7, b7, c7)

if want('J9'):   # a joiner frozen after it joined: dropped (catch-up deadline or lag), the steps undisturbed (I11, I13)
    a9j = Member(port(), 'J9-a', {'MT_BLOCK_DELAY_MS': '70'}); b9j = Member(port(), 'J9-b')   # round 267: the lead slowed (J1's)
    rc, o = head('J9', [a9j.port], 400, env={'MT_BLOCK_JOIN': '%d@20' % b9j.port}, faults='%d@22:freeze' % b9j.p.pid); r = parse(o)   # round 267: 400 words, so the answer outlasts the 10 s catch-up deadline on a fast model too
    i3 = check_I3(r); dr = [e for e in r['events'] if 'port %d' % b9j.port in e and ('catch up' in e or 'behind' in e or 'no answer' in e)]
    result('J9', rc == 0 and bool(dr) and i3[0] and (r['text'] or '').startswith((REF128 or '?').rstrip('\n')), 'exit %s, %s; %s, the first 128 words %s' % (rc, dr[0][:90] if dr else 'NOT dropped', i3[1], 'same' if (r['text'] or '').startswith((REF128 or '?').rstrip('\n')) else 'DIFFER'))
    stop(a9j, b9j)

if want('J10'):   # the follower lost, then the lead, before a replacement is there: one is joined in the step (I8, I18)
    a10j = Member(port(), 'J10-a'); b10j = Member(port(), 'J10-b'); c10j = Member(port(), 'J10-c')
    cf = os.path.join(OUT, 'J10-cand.txt'); open(cf, 'w').write('%d\n' % c10j.port)
    rc, o = head('J10', [a10j.port, b10j.port], 128, env={'MT_BLOCK_CANDIDATES': cf}, faults='%d@30,%d@30+20' % (b10j.p.pid, a10j.p.pid)); r = parse(o)
    ended = [e for e in r['events'] if e.startswith('END')]; em = [e for e in r['events'] if 'EMERGENCY' in e]
    result('J10', rc == 0 and not ended and bool(em) and r['text'] == REF128, 'exit %s, ended %s, %s, text %s' % (rc, bool(ended), em[0][:100] if em else 'no emergency', same(r, REF128)))
    stop(a10j, b10j, c10j)

if want('H1'):   # the head killed mid-answer: the member's sessions are all free again within 1 s (I6)
    a8 = Member(port(), 'H1-a'); head('H1-warm', [a8.port], 32); worst = 0; never = 0
    for k in range(3):
        p, o = head('H1-%d' % k, [a8.port], 200, wait=False)
        t0 = time.time()
        while time.time() - t0 < 120 and '\nSTEPTIME 40 ' not in (open(o).read() if os.path.exists(o) else ''): time.sleep(0.1)
        p.kill(); tk = time.time()
        while time.time() - tk < 10 and who_free(a8) != 4: time.sleep(0.05)
        dt = time.time() - tk; worst = max(worst, dt); never += who_free(a8) != 4
    result('H1', never == 0 and worst < 1.0, 'free again after at most %.2f s (3 kills), never %d' % (worst, never))
    stop(a8)

if want('H4'):   # the head comes back on its own device: its journal replayed, the text the whole answer's (spec 9, I2)
    a9 = Member(port(), 'H4-a'); jf = os.path.join(OUT, 'H4-journal.txt')
    rc1, o1 = head('H4-first', [a9.port], 40, env={'MT_BLOCK_JOURNAL': jf})
    rc, o = head('H4', [a9.port], 128, env={'MT_BLOCK_JOURNAL': jf, 'MT_BLOCK_RESUME': '1'}); r = parse(o)
    res = [e for e in r['events'] if e.startswith('RESUME')]; left = [e for e in r['events'] if 'left its journal' in e]
    result('H4', rc1 == 0 and rc == 0 and bool(res) and 'holds' in res[0] and not left and r['text'] == REF128, 'exit %s/%s, %s, left the journal %d times, text %s' % (rc1, rc, res[0][:60] if res else 'no resume', len(left), same(r, REF128)))
    stop(a9)

if want('H4b'):   # the head comes back from the text alone (decision D6): it goes on; how far it equals the whole answer is noted
    a9b = Member(port(), 'H4b-a')
    words = REF128.split(' '); pre = ' '.join(words[:40]); pf = os.path.join(OUT, 'H4b-prefix.txt'); open(pf, 'w', encoding='utf-8', newline='').write(pre)
    rc, o = head('H4b', [a9b.port], 128 - 40, env={'MT_BLOCK_PREFIX_FILE': pf}); r = parse(o)
    both = pre + (r['text'] or ''); n = 0
    while n < min(len(both), len(REF128)) and both[n] == REF128[n]: n += 1
    result('H4b', rc == 0 and bool(r['text']), 'went on from %d chars of text; the same as the whole answer up to %d of %d (D6: not required)' % (len(pre), n, len(REF128)))
    stop(a9b)

if want('H5'):   # plan 04.10 (chain-spec 23.5; block-layer-spec I16, case H5 changed): past the members' positions the conversation is shortened, not ended
    a10_ = Member(port(), 'H5-a')
    rc, o = head('H5', [a10_.port], 300, env={'MT_BLOCK_CTX': '120'}); r = parse(o)
    h5_ended = [e for e in r['events'] if e.startswith('END')]
    h5_sh = [ln for ln in open(o, encoding='utf-8', errors='replace').read().splitlines() if ln.startswith('SHORTENED: ') and 'positions dropped' in ln]
    rc2, o2 = head('H5-after', [a10_.port], 64); r2 = parse(o2)
    result('H5', rc == 0 and bool(h5_sh) and not h5_ended and r2['text'] == REF64, 'exit %s, %d SHORTENED lines (%s), END lines %s, words %s; the member after it: %s' % (rc, len(h5_sh), (h5_sh or ['NONE'])[0][:90], h5_ended[:1], r['words'], 'same text' if r2['text'] == REF64 else 'DIFFERS'))
    stop(a10_)
if want('H5b'):   # MT_BLOCK_SHORTEN=0 (a lab switch): today's END at the members' positions
    a10b_ = Member(port(), 'H5b-a')
    rc, o = head('H5b', [a10b_.port], 300, env={'MT_BLOCK_CTX': '120', 'MT_BLOCK_SHORTEN': '0'}); r = parse(o)
    h5b_ended = [e for e in r['events'] if e.startswith('END: the conversation reached')]
    h5b_sh = [ln for ln in open(o, encoding='utf-8', errors='replace').read().splitlines() if ln.startswith('SHORTENED: ')]
    result('H5b', rc == 0 and bool(h5b_ended) and not h5b_sh, 'exit %s, %s, SHORTENED lines %d' % (rc, (h5b_ended or ['NO END LINE'])[0][:80], len(h5b_sh)))
    stop(a10b_)

if want('H6'):   # a prompt over 512 positions: sent in 512-row messages; the same text through a takeover (I16, I2)
    a6h = Member(port(), 'H6-a'); b6h = Member(port(), 'H6-b')
    rc1, o1 = head('H6-alone', [a6h.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG}); r1 = parse(o1)
    rows0 = re.search(r'\nSTEPTIME 0 \S+ member=\S+ rows=(\d+)', open(o1, encoding='utf-8', errors='replace').read()) if os.path.exists(o1) else None
    rc, o = head('H6', [a6h.port, b6h.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG, 'MT_BLOCK_LAG': '1000'}, faults='%d@10' % a6h.p.pid); r = parse(o)
    t10 = r['steps'].get(10, [(0, -1, 0)])[0]; nrows = int(rows0.group(1)) if rows0 else 0
    result('H6', rc1 == 0 and rc == 0 and nrows > 512 and bool(r1['text']) and r['text'] == r1['text'] and t10[1] == 1, 'exit %s/%s, step 0 of %d rows, step 10 by member %s, text through the takeover %s' % (rc1, rc, nrows, t10[1], 'same' if r['text'] == r1['text'] else 'DIFFERS'))
    stop(a6h, b6h)

if want('H7'):   # a prompt longer than the context: refused plainly at the head, before any member is used (I16)
    a7h = Member(port(), 'H7-a')
    rc, o = head('H7', [a7h.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG, 'MT_BLOCK_CTX': '300'}); r = parse(o)
    ended = [e for e in r['events'] if e.startswith('END') and 'longer than' in e]
    result('H7', rc == 0 and bool(ended) and not r['steps'], 'exit %s, %s, steps %d' % (rc, ended[0][:90] if ended else 'NOT refused', len(r['steps'])))
    stop(a7h)

if want('H8'):   # a head that stops reading: the member's send deadline ends that session and frees its slot (I6, I14)
    a8h = Member(port(), 'H8-a', {'MT_BLOCK_MSG_FLOOR_S': '3', 'MT_BLOCK_MIN_RATE_KBS': '100000'})
    s, t, j, _ = hello(a8h, 'join', 'suiteH8'); s.settimeout(2)
    rows = struct.pack('<%df' % (512 * a8h.width), *([0.01] * (512 * a8h.width)))
    t0 = time.time(); sent = 0
    for i in range(4):
        try: s.sendall(hdr2(3, i + 2, i * 512, 512, len(rows)) + rows); sent += 1
        except Exception: break
    while time.time() - t0 < 20 and who_free(a8h) != 4: time.sleep(0.2)
    dt = time.time() - t0; freed = who_free(a8h) == 4
    result('H8', t == 2 and freed and dt < 15, 'joined %s, %d steps sent unread, the slot free again after %.1f s' % (t == 2, sent, dt))
    s.close(); stop(a8h)

if want('D1'):   # the member's door during another head's long prompt: a greeting is answered at once (I20)
    a1d = Member(port(), 'D1-a'); head('D1-warm', [a1d.port], 16)
    p, o = head('D1-h', [a1d.port], 16, env={'MT_BLOCK_PROMPT_FILE': LONG}, wait=False); worst = 0; n = 0
    while p.poll() is None:
        try: s, t, j, dt = hello(a1d); s.close(); worst = max(worst, dt); n += 1
        except Exception: worst = 99
        time.sleep(0.1)
    result('D1', n > 5 and worst < 1.0, '%d greetings during the long prompt, the slowest answered in %.0f ms' % (n, worst * 1000))
    stop(a1d)

if want('D2'):   # 20 connections that never say anything: at most 16 wait, each closed within 5 s; a head still joins (I20)
    a2d = Member(port(), 'D2-a'); idle = []
    for i in range(20):
        try: idle.append(socket.create_connection(('127.0.0.1', a2d.port), timeout=3))
        except Exception: pass
    rc, o = head('D2', [a2d.port], 64); r = parse(o)
    time.sleep(6); closed = 0
    for c in idle:
        c.settimeout(1)
        try: closed += c.recv(1) == b''
        except Exception as ex: closed += not isinstance(ex, socket.timeout)
        c.close()
    result('D2', rc == 0 and r['text'] == REF64 and closed == len(idle), 'the head %s, text %s; %d of %d idle connections closed by the member' % ('joined' if rc == 0 else 'FAILED', same(r, REF64), closed, len(idle)))
    stop(a2d)

# --- D1 (the founder's decision, 14 Nov): followers only while the swarm has room (spec section 7, ROOM)
def follower_joins(r): return [e for e in r['events'] if ' joins: ' in e and 'given at the start' not in e]   # a follower, a spare or a third
def d1_releases(r): return [e for e in r['events'] if e.startswith('RELEASE') and '(D1)' in e]

if want('F1'):   # room in the swarm: a follower is taken and kept; the text unchanged
    af = Member(port(), 'F1-a'); bf = Member(port(), 'F1-b')
    cf = os.path.join(OUT, 'F1-cand.txt'); open(cf, 'w').write('%d\n%d\n' % (af.port, bf.port))
    rc, o = head('F1', [af.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_PROMOTE': '0'}); r = parse(o)
    took, rel = follower_joins(r), d1_releases(r)
    result('F1', rc == 0 and bool(took) and not rel and check_I1(r)[0] and r['text'] == REF128, 'exit %s, %s, D1 releases %d, text %s' % (rc, 'a follower taken' if took else 'NO follower', len(rel), same(r, REF128)))
    stop(af, bf)

if want('F2'):   # no room (every other place of the swarm held): no follower, the lead alone, the text unchanged
    af = Member(port(), 'F2-a', {'MT_BLOCK_STEP_IDLE_S': '3600', 'MT_BLOCK_FULL_IDLE_S': '3600'}); bf = Member(port(), 'F2-b', {'MT_BLOCK_STEP_IDLE_S': '3600', 'MT_BLOCK_FULL_IDLE_S': '3600'})   # plan 05.1: PING-only holders keep their places
    ha, hb = Holder(af, 3, 'F2a'), Holder(bf, 4, 'F2b'); held = len(ha.socks) + len(hb.socks)
    cf = os.path.join(OUT, 'F2-cand.txt'); open(cf, 'w').write('%d\n%d\n' % (af.port, bf.port))
    rc, o = head('F2', [af.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_PROMOTE': '0'}); r = parse(o)
    others = [e for e in r['events'] if ' joins: ' in e and 'given at the start' not in e]
    ha.close(); hb.close()
    result('F2', rc == 0 and held == 7 and not others and r['text'] == REF128, 'exit %s, %d places held from here, other joins %d%s, text %s' % (rc, held, len(others), (': ' + others[0][:80]) if others else '', same(r, REF128)))
    stop(af, bf)

if want('F3'):   # the room goes (every place held), then comes back: released after ROOM 0 for the limit; not taken again
                 # while ROOM < 2 (its own place gives 1); taken again once places are free (the test switches: 5 s and 8 s)
    dl = {'MT_BLOCK_DELAY_MS': '700', 'MT_BLOCK_STEP_IDLE_S': '3600', 'MT_BLOCK_FULL_IDLE_S': '3600'}   # plan 05.1: PING-only holders keep their places   # the answer must outlast the holds (round 195: at 250 ms the model ended its answer at 179 words, too soon)
    af = Member(port(), 'F3-a', dl); bf = Member(port(), 'F3-b', dl); cf_ = Member(port(), 'F3-c', dl)
    cf = os.path.join(OUT, 'F3-cand.txt'); open(cf, 'w').write('%d\n%d\n%d\n' % (af.port, bf.port, cf_.port))
    p, o = head('F3', [af.port], 300, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_PROMOTE': '0', 'MT_BLOCK_MAX': '2', 'MT_BLOCK_REPROBE_S': '5', 'MT_BLOCK_NOROOM_S': '8', 'MT_BLOCK_PRESSURE_S': '20'}, wait=False)   # MAX 2: no spare (round 195: one joined, a place less to hold); PRESSURE 20 s (round 201c: the head's own refused join puts the swarm under pressure, 60 s by default, longer than the 40 s window)
    t_join = wait_for(lambda: bool(follower_joins(parse(o))), 120)
    hs = [Holder(af, 4, 'F3a'), Holder(bf, 4, 'F3b'), Holder(cf_, 4, 'F3c')]; held = sum(len(h.socks) for h in hs)
    t_rel = wait_for(lambda: bool(d1_releases(parse(o))), 40)
    n1 = len(follower_joins(parse(o))); time.sleep(20); during = len(follower_joins(parse(o))) - n1
    for h in hs: h.close()
    t_back = wait_for(lambda: len(follower_joins(parse(o))) > n1 + during, 40)
    try: p.wait(600)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); rc = p.returncode
    ref = (REF128 or '?').rstrip('\n'); first = (r['text'] or '').startswith(ref)   # the reference file ends with its newline (round 195)
    ok = rc == 0 and t_join is not None and held == 10 and t_rel is not None and t_rel < 30 and during == 0 and t_back is not None and check_I1(r)[0] and first
    result('F3', ok, 'exit %s, a follower %s, %d places held, released %s, joins while held %d, taken again %s, %s, the first 128 words %s' % (
        rc, 'taken' if t_join is not None else 'NOT taken', held, ('%.1f s after' % t_rel) if t_rel is not None else 'NOT', during,
        ('%.1f s after the places were freed' % t_back) if t_back is not None else 'NOT', check_I1(r)[1], 'same' if first else 'DIFFER'))
    stop(af, bf, cf_)

# --- D4 (the founder's decision, 14 Nov): fixed chunks of 64 rows, part of the member's kind (spec section 8)
if want('F4'):   # a long prompt through two members of the chunked kind: the kind says it, the same text as one alone, no mismatch
    af = Member(port(), 'F4-a'); bf = Member(port(), 'F4-b')
    s, t, j, _ = hello(af); s.close(); kind = j.get('kind', '') if t == 2 else 'its greeting refused: %s' % j
    rc1, o1 = head('F4-alone', [af.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG}); r1 = parse(o1)
    rc, o = head('F4', [af.port, bf.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG, 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_PROMOTE': '0'}); r = parse(o)
    ch = [e for e in r['events'] if e.startswith('CHECKED')]
    mt = sum(int(re.search(r': (\d+) same-kind', e).group(1)) for e in ch); mm = sum(int(re.search(r'(\d+) mismatches', e).group(1)) for e in ch)
    result('F4', 'chunks 64' in kind and rc1 == 0 and rc == 0 and bool(r1['text']) and r['text'] == r1['text'] and mt > 0 and mm == 0,
           'kind "%s", exit %s/%s, text %s, same-kind matches %d, mismatches %d' % (kind[-40:], rc1, rc, 'same' if r['text'] == r1['text'] else 'DIFFERS', mt, mm))
    stop(af, bf)

# --- D1's PRESSURE (r201, from the capacity simulator's round 196): joins refused in the swarm, though it still has room
if want('F5'):   # the follower released after the limit; none taken while refusals go on; one again once they stop
    dl = {'MT_BLOCK_DELAY_MS': '700', 'MT_BLOCK_STEP_IDLE_S': '3600', 'MT_BLOCK_FULL_IDLE_S': '3600'}   # plan 05.1: PING-only holders keep their places
    af = Member(port(), 'F5-a', dl); bf = Member(port(), 'F5-b', dl); cf_ = Member(port(), 'F5-c', dl)
    cf = os.path.join(OUT, 'F5-cand.txt'); open(cf, 'w').write('%d\n%d\n%d\n' % (af.port, bf.port, cf_.port))
    p, o = head('F5', [af.port], 300, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_PROMOTE': '0', 'MT_BLOCK_MAX': '2', 'MT_BLOCK_REPROBE_S': '5',
                                         'MT_BLOCK_NOROOM_S': '8', 'MT_BLOCK_PRESSURE_S': '20'}, wait=False)
    t_join = wait_for(lambda: bool(follower_joins(parse(o))), 120)
    used = set(re.search(r'\(port (\d+)\)', e).group(1) for e in follower_joins(parse(o)))
    x = cf_ if str(bf.port) in used else bf   # the candidate not in use: every place of it held, then joins refused there
    hx = Holder(x, 4, 'F5x'); refusals = [0]; go = [True]
    def refuser():
        i = 0
        while go[0]:
            try:
                s_, t_, j_, _ = hello(x, 'join', 'F5ref%02d' % i); s_.close(); refusals[0] += t_ == 5
            except Exception: pass
            i += 1; time.sleep(4)
    th = threading.Thread(target=refuser, daemon=True); th.start()
    t_rel = wait_for(lambda: any('joins refused' in e for e in d1_releases(parse(o))), 45)
    n1 = len(follower_joins(parse(o))); time.sleep(20); during = len(follower_joins(parse(o))) - n1
    go[0] = False; th.join(6); hx.close()
    t_back = wait_for(lambda: len(follower_joins(parse(o))) > n1 + during, 60)
    try: p.wait(600)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); rc = p.returncode
    ref = (REF128 or '?').rstrip('\n'); first = (r['text'] or '').startswith(ref)
    ok = rc == 0 and t_join is not None and len(hx.socks) == 4 and refusals[0] >= 3 and t_rel is not None and during == 0 and t_back is not None and check_I1(r)[0] and first
    result('F5', ok, 'exit %s, a follower %s, %d places held at the other candidate, %d joins refused there, released %s, joins while refused %d, taken again %s, %s, the first 128 words %s' % (
        rc, 'taken' if t_join is not None else 'NOT taken', len(hx.socks), refusals[0], ('%.1f s after' % t_rel) if t_rel is not None else 'NOT', during,
        ('%.1f s after the refusals stopped' % t_back) if t_back is not None else 'NOT', check_I1(r)[1], 'same' if first else 'DIFFER'))
    stop(af, bf, cf_)

if not STOPNOW[0] and (not ONLY or set(ONLY) & {'G1', 'G2', 'G3'}):   # round 284: the member gives way to its owner's programs (one scenario)
    CASE['name'], CASE['t0'] = 'G1', time.time()
    sqf = os.path.join(OUT, 'G-squeeze.flag')
    if os.path.exists(sqf): os.remove(sqf)
    dl = {'MT_BLOCK_DELAY_MS': '500'}   # 128 steps last about 70 s: the squeeze's 30 s fit inside
    ga = Member(port(), 'G-a', dict(dl, MT_BLOCK_TEST_SQUEEZE=sqf)); gb = Member(port(), 'G-b', dl)
    def ga_log(): return open(ga.out, encoding='utf-8', errors='replace').read()
    free0 = who_free(ga)
    p, o = head('G', [ga.port, gb.port], 128, env={'MT_BLOCK_LAG': '1000'}, wait=False)
    t_run = wait_for(lambda: len(parse(o)['steps']) >= 4, 120)
    open(sqf, 'w').write('squeezed'); t_sq = time.time()
    t_gw = wait_for(lambda: 'GIVE WAY: Windows moved' in ga_log(), 15); T_gw = time.time()
    n_gw = len(parse(o)['steps'])
    try: sj, tj, jj, _ = hello(ga, 'join', 'suiteG1join'); sj.close()
    except Exception as ex: tj, jj = -1, str(ex)
    try: sp_, tp, jp, _ = hello(ga); sp_.close()
    except Exception as ex: tp, jp = -1, {}
    time.sleep(10); r10 = parse(o); by_a = [k for k in r10['steps'] if k >= n_gw and r10['steps'][k][0][1] == 0]
    jd = jp if isinstance(jp, dict) else {}
    g1 = (free0 is not None and free0 > 0 and t_run is not None and t_gw is not None and tj == 5 and 'giving way' in str(jj) and tp == 2 and jd.get('free') == 0 and
          jd.get('giving_way') == 1 and len(by_a) >= 5 and not [e for e in r10['events'] if 'goodbye' in e])
    result('G1', g1, 'free before %s; "GIVE WAY" %s after the squeeze; a join answered type %s (%s); a probe: free %s, giving_way %s; %d steps answered by it in the next 10 s, no goodbye yet' % (
        free0, ('%.1f s' % t_gw) if t_gw is not None else 'NOT', tj, str(jj)[:60], jd.get('free', '?'), jd.get('giving_way', '?'), len(by_a)))
    CASE['name'], CASE['t0'] = 'G2', time.time()
    t_bye = wait_for(lambda: 'GIVE WAY: 30 s of it' in ga_log(), 45); dt_bye = (time.time() - T_gw) if t_bye is not None else None
    try: p.wait(300)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); rc = p.returncode; time.sleep(1.5); lg = ga_log()
    bye = [e for e in r['events'] if 'goodbye' in e]; k_bye = min(ev_steps(r, 'goodbye') or {-1}); t_k = r['steps'].get(k_bye, [(0, -1, 0)])[0]
    after = lg.split('GIVE WAY: 30 s of it', 1)[1] if 'GIVE WAY: 30 s of it' in lg else ''
    ended = '(its end)' in after
    g2 = (rc == 0 and dt_bye is not None and 27 <= dt_bye <= 36 and bool(bye) and t_k[1] == 1 and t_k[0] < 2500 and ended and 'ZERO FAULT' not in lg and r['text'] == REF128 and
          check_I1(r)[0] and who_free(ga) == 0)
    result('G2', g2, 'exit %s; the goodbye %s after "GIVE WAY" (30 s the rule), at the head\'s step %d, that step by member %s in %.0f ms; the member\'s session %s after it; %s; text %s' % (
        rc, ('%.1f s' % dt_bye) if dt_bye is not None else 'NOT', k_bye, t_k[1], t_k[0], 'ended and zeroed' if ended else 'NOT ended', check_I1(r)[1], same(r, REF128)))
    CASE['name'], CASE['t0'] = 'G3', time.time()
    os.remove(sqf); t_rm = time.time()
    time.sleep(45); free45 = who_free(ga)
    t_back = wait_for(lambda: (who_free(ga) or 0) > 0, 40)
    back_line = 'BACK: 60 s whole' in ga_log()
    try: sj, tj3, jj3, _ = hello(ga, 'join', 'suiteG3join'); sj.sendall(hdr2(6)); sj.close()
    except Exception as ex: tj3, jj3 = -1, str(ex)
    g3 = free45 == 0 and t_back is not None and 45 + t_back >= 56 and back_line and tj3 == 2
    result('G3', g3, 'the squeeze over: free %s after 45 s; free again %s after it ended (60 s whole the rule); "BACK" %s; a join then answered type %s' % (
        free45, ('%.1f s' % (45 + t_back)) if t_back is not None else 'NOT', 'said' if back_line else 'NOT said', tj3))
    stop(ga, gb)

# ---- round 285 (I23, I24): a member is named by its key
import ed25519
def hello_id(m, intent='probe', inst='suiteid00', eph=None):   # a HELLO that asks for the key -> (socket, type, json or text, the head's eph)
    eph = eph or os.urandom(32)
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5)
    js = json.dumps({'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': intent, 'idv': 2, 'eph': eph.hex()}).encode()
    s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
    h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); raw_body = recv_n(s_, nb); body = raw_body.decode(errors='replace')
    return s_, t, (json.loads(body) if t == 2 else body), eph, raw_body
def id_ok(j, eph, intent='probe', inst='suiteid00', **chg):   # the signature of a HELLO_OK checked here, a field changed if asked
    try:
        f = dict(head_eph=eph, mem_eph=bytes.fromhex(j['eph']), key=bytes.fromhex(j['key']), model=j['model'], split=j['split'], last=j['last'], n_embd=j['n_embd'],
                 kind=j['kind'], mem_inst=j['inst'], head_inst=inst, intent=intent, pv=j.get('pv', 0)); f.update(chg)
        return ed25519.verify(bytes.fromhex(j['key']), ed25519.greeting(**f), bytes.fromhex(j['sig']))
    except Exception as ex_: log('id_ok: %r' % ex_); return False
def key_file(tag):
    f = os.path.join(OUT, tag + '.key')
    if os.path.exists(f): os.remove(f)
    return f

if want('K1'):   # the greeting verifies with the member's key and fails on any changed field; a head does not use a wrong signature
    ks = ed25519.selftest()
    a = Member(port(), 'K1-a'); bad = Member(port(), 'K1-bad', {'MT_BLOCK_TEST_ID': 'badsig'})
    sk, t, j, eph, _ = hello_id(a); sk.close()
    good = t == 2 and j.get('key') == a.key and id_ok(j, eph)
    changed = [n for n, v in (('head_eph', os.urandom(32)), ('kind', 'another kind'), ('intent', 'join'), ('head_inst', 'someone'), ('model', 'ab12'), ('split', 24), ('mem_inst', 'x'), ('pv', 7)) if t == 2 and id_ok(j, eph, **{n: v})]
    sk, t0, j0, _ = hello(a); sk.close()   # a head of before (no "idv"): today's HELLO_OK, no key in it
    rc, o = head('K1', [bad.port, a.port], 64); r = parse(o)
    refused = [e for e in r['events'] if 'port %d' % bad.port in e and 'its signature is wrong (I23' in e]; by_bad = [k for k in r['steps'] if r['steps'][k][0][1] == 0]
    result('K1', ks and good and not changed and t0 == 2 and 'key' not in j0 and rc == 0 and bool(refused) and not by_bad and r['text'] == REF64,
           'RFC 8032 here %s; the greeting %s; a changed field still verified: %s; an old head got %s; the head: %s, steps by it %d, text %s' % (
               'ok' if ks else 'WRONG', 'verified with its key' if good else 'NOT verified', changed or 'none', 'no key' if t0 == 2 and 'key' not in j0 else 'a key?',
               refused[0][:80] if refused else 'the wrong signature USED', len(by_bad), same(r, REF64)))
    stop(a, bad)

if want('K2'):   # a recorded greeting played again (another challenge) is not used by a head
    a = Member(port(), 'K2-a'); b = Member(port(), 'K2-b'); fp = port(); seen = []
    def replayer():   # answers every HELLO with the HELLO_OK the real member a gave to another HELLO
        ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(('127.0.0.1', fp)); ls.listen(8); ls.settimeout(1)
        while go[0]:
            try: c_, _ = ls.accept()
            except socket.timeout: continue
            try:
                c_.settimeout(5); h = recv_n(c_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); js_ = json.loads(recv_n(c_, nb).decode())
                sk_, t_, j_, eph_, raw_ = hello_id(a, js_.get('intent', 'probe'), js_.get('inst', '')); sk_.close()
                c_.sendall(hdr2(2, mid, 0, 0, len(raw_)) + raw_); seen.append(js_.get('intent')); time.sleep(1.0)
            except Exception as ex_: log('K2 replayer: %r' % ex_)
            finally: c_.close()
        ls.close()
    go = [True]; th = threading.Thread(target=replayer, daemon=True); th.start()
    rc, o = head('K2', ['%d' % fp, b.port], 64); r = parse(o); go[0] = False; th.join(3)
    refused = [e for e in r['events'] if 'port %d' % fp in e and 'its signature is wrong (I23' in e]
    result('K2', rc == 0 and bool(seen) and bool(refused) and r['text'] == REF64, 'exit %s; %d greetings played again; the head: %s; text %s' % (rc, len(seen), refused[0][:80] if refused else 'the replay USED', same(r, REF64)))
    stop(a, b)

if want('K3'):   # a key file: the same key after a restart; none: another key each run; a damaged file: the member does not start
    kf = key_file('K3'); a = Member(port(), 'K3-a', {'MT_BLOCK_KEY_FILE': kf}); k1 = a.key; stop(a)
    a2 = Member(port(), 'K3-a2', {'MT_BLOCK_KEY_FILE': kf}); k2 = a2.key; stop(a2)
    n1 = Member(port(), 'K3-n1'); kn1 = n1.key; said = 'for this run only' in open(n1.out).read(); stop(n1)
    n2 = Member(port(), 'K3-n2'); kn2 = n2.key; stop(n2)
    open(kf, 'w').write('not a key\n'); d = Member(port(), 'K3-bad', {'MT_BLOCK_KEY_FILE': kf}); dl = open(d.out).read(); stop(d)
    result('K3', len(k1) == 64 and k1 == k2 and len(kn1) == 64 and kn1 != kn2 and kn1 != k1 and said and not d.ready and 'cannot start' in dl and 'damaged' in dl,
           'with a file: %s then %s; without: %s then %s (%s); a damaged file: %s' % (k1[:8], k2[:8], kn1[:8], kn2[:8], 'said' if said else 'NOT said', 'it did not start' if not d.ready else 'IT STARTED'))

if want('K4'):   # the trust goes with the key: an established member on a new port stays established; a new member at its old port is new
    kf = key_file('K4'); a = Member(port(), 'K4-a', {'MT_BLOCK_KEY_FILE': kf}); old_port, ka = a.port, a.key; stop(a)
    a2 = Member(port(), 'K4-a2', {'MT_BLOCK_KEY_FILE': kf}); c = Member(port(), 'K4-c')
    tf = trust_file('K4', '%s 50 0 0 0 %s\n127.0.0.1:%d 50 0 0\n' % (ka, kr_tag(a2), c.port))   # (the address line: not read; plan 06.3: the key's line of its kind)
    cf = cands_file('K4', [(a2, 'n1'), (c, 'n2')])
    e4 = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_TRUST': tf}
    rc1, o1 = head('K4-moved', [a2.port], 32, env=e4); r1 = parse(o1)
    forced1 = [e for e in r1['events'] if 'clean checks of 50' in e]; skipped = 'named by an address' in open(o1, encoding='utf-8', errors='replace').read()
    stop(a2); n = Member(old_port, 'K4-new-m'); cf2 = cands_file('K4b', [(n, 'n1'), (c, 'n2')])
    rc2, o2 = head('K4-new', [n.port], 32, env=dict(e4, MT_BLOCK_CANDIDATES=cf2)); r2 = parse(o2)
    forced2 = [e for e in r2['events'] if 'clean checks of 50' in e]
    result('K4', a2.key == ka and rc1 == 0 and not forced1 and skipped and rc2 == 0 and bool(forced2) and n.key != ka,
           'the established key on a new port: %s; the address line %s; another device at its old port: %s' % (
               'the draw decides (established)' if not forced1 else 'CHECKED AS NEW', 'not read, said' if skipped else 'READ', forced2[0][:70] if forced2 else 'TAKEN AS ESTABLISHED'))
    stop(n, c)

if want('K5'):   # a ban goes with the key: a member kept out is kept out on a new port too
    kf = key_file('K5'); a = Member(port(), 'K5-a', {'MT_BLOCK_KEY_FILE': kf}); ka = a.key; stop(a)
    a2 = Member(port(), 'K5-a2', {'MT_BLOCK_KEY_FILE': kf}); b = Member(port(), 'K5-b')
    tf = trust_file('K5', '%s 0 2 %.0f\n' % (ka, (time.time() + 20 * 3600) * 1000))   # round 340 (decision 180 (1)): bad 2, a cheater's ban (bad 1 is a first outvote's bench, lifted by a fresh own test: decision 91)
    rc, o = head('K5', [a2.port, b.port], 64, env={'MT_BLOCK_TRUST': tf, 'MT_BLOCK_CHECK': 'never'}); r = parse(o)
    kept = [e for e in r['events'] if 'port %d' % a2.port in e and 'kept out by this head' in e]; by_a = [k for k in r['steps'] if r['steps'][k][0][1] == 0]
    result('K5', rc == 0 and bool(kept) and not by_a and r['text'] == REF64, 'exit %s; %s; steps by it %d; text %s' % (rc, kept[0][:90] if kept else 'TAKEN', len(by_a), same(r, REF64)))
    stop(a2, b)

if want('K6'):   # one key at two addresses holds one place
    kf = key_file('K6'); a = Member(port(), 'K6-a', {'MT_BLOCK_KEY_FILE': kf}); a2 = Member(port(), 'K6-a2', {'MT_BLOCK_KEY_FILE': kf}); c = Member(port(), 'K6-c')
    rc, o = head('K6', [a.port, a2.port, c.port], 64, env={'MT_BLOCK_WANT': '3'}); r = parse(o)
    same_dev = [e for e in r['events'] if 'is the same device as member' in e]
    result('K6', a.key == a2.key and rc == 0 and len(same_dev) == 1 and r['text'] == REF64, 'one key at two ports: %s; text %s' % (same_dev[0][:90] if same_dev else 'BOTH TAKEN', same(r, REF64)))
    stop(a, a2, c)

if want('K7'):   # an old member (no key): not used; used by its address only with MT_BLOCK_ID=0 (the lab's shortcut, named)
    old = Member(port(), 'K7-old', {'MT_BLOCK_TEST_ID': 'nokey'}); b = Member(port(), 'K7-b')
    rc1, o1 = head('K7-on', [old.port, b.port], 64); r1 = parse(o1)
    no_key = [e for e in r1['events'] if 'port %d' % old.port in e and 'shows no key (I23' in e]; by_old = [k for k in r1['steps'] if r1['steps'][k][0][1] == 0]
    rc2, o2 = head('K7-off', [old.port, b.port], 64, env={'MT_BLOCK_ID': '0'}); r2 = parse(o2)
    by_old2 = [k for k in r2['steps'] if r2['steps'][k][0][1] == 0]
    result('K7', rc1 == 0 and bool(no_key) and not by_old and r1['text'] == REF64 and rc2 == 0 and len(by_old2) > 0 and r2['text'] == REF64,
           'asked: %s, steps by it %d, text %s; MT_BLOCK_ID=0: steps by it %d, text %s' % (no_key[0][:70] if no_key else 'USED WITH NO KEY', len(by_old), same(r1, REF64), len(by_old2), same(r2, REF64)))
    stop(old, b)

if want('K8'):   # I24: a head shows each member another instance id; one member cannot take the head's place at another
    dl = {'MT_BLOCK_DELAY_MS': '150'}; a = Member(port(), 'K8-a', dl); b = Member(port(), 'K8-b', dl)
    p, o = head('K8', [a.port, b.port], 128, env={'MT_BLOCK_LAG': '1000'}, wait=False)
    def shown(m): return re.findall(r'JOIN session \d+: its head shows the instance id (\S+)', open(m.out, encoding='utf-8', errors='replace').read())
    t_j = wait_for(lambda: bool(shown(a)) and bool(shown(b)) and len(parse(o)['steps']) >= 8, 120)
    ia, ib = (shown(a) or ['?'])[0], (shown(b) or ['?'])[0]
    try: sk, tk, jk, _ = hello(b, 'join', ia); time.sleep(2.0); sk.sendall(hdr2(6)); sk.close()   # member a's owner tries the id it saw at member b
    except Exception as ex_: tk = -1
    try: p.wait(300)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); rejoin = [e for e in follower_joins(r) if 'port %d' % b.port in e]; lost = [e for e in r['events'] if 'port %d' % b.port in e and 'not taken again' in e]
    result('K8', t_j is not None and ia != ib and len(ia) == 16 and tk == 2 and p.returncode == 0 and not rejoin and not lost and r['text'] == REF128,
           'the head showed member a %s and member b %s; a join at b with a\'s id answered type %s (its own place); the head\'s session at b: %s; text %s' % (
               ia, ib, tk, 'went on' if not lost and not rejoin else 'CUT (%s)' % (lost or rejoin)[0][:60], same(r, REF128)))
    stop(a, b)

# ---- round 285b (I23): a box in the middle of a tagged session
class Box:   # mode: 'answer' | 'step' | 'older'; at: which message of that kind (from 0) is changed, once
    def __init__(self, m, mode, at=3):
        self.m, self.mode, self.at, self.port, self.done, self.tagged, self.run = m, mode, at, port(), [], False, True
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); self.ls.bind(('127.0.0.1', self.port)); self.ls.listen(8); self.ls.settimeout(1)
        threading.Thread(target=self.accept, daemon=True).start()
    def accept(self):
        while self.run:
            try: c, _ = self.ls.accept()
            except socket.timeout: continue
            except Exception: return
            try: u = socket.create_connection(('127.0.0.1', self.m.port), timeout=5)
            except Exception: c.close(); continue
            st = {'tagged': False, 'n': 0, 'last': None}
            threading.Thread(target=self.pipe, args=(c, u, 'step', st), daemon=True).start(); threading.Thread(target=self.pipe, args=(u, c, 'answer', st), daemon=True).start()
    def pipe(self, x, y, kind, st):   # one direction, message by message
        try:
            x.settimeout(600)
            while True:
                h = recv_n(x, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = bytearray(recv_n(x, nb)) if nb else bytearray()
                tag = recv_n(x, 16) if st['tagged'] and t != 2 else b''
                if t == 2 and b'"sig"' in body: st['tagged'] = True   # the greeting passed: every later message carries a tag
                want = 3 if kind == 'step' else 4   # STEP head -> member, ANSWER member -> head
                if t == want and nb > 200:
                    k = st['n'] if kind == 'answer' else st.setdefault('ns', 0)
                    if not self.done and ((self.mode == 'answer' and kind == 'answer') or (self.mode == 'step' and kind == 'step')) and k == self.at:
                        body[100] ^= 1; self.done.append('%s %d: one byte changed' % (kind, k))
                    elif not self.done and self.mode == 'older' and kind == 'answer' and k == self.at and st['last'] is not None and len(st['last']) == len(body):
                        body = bytearray(st['last']); self.done.append('answer %d: the rows of answer %d put under its header' % (k, k - 1))
                    if kind == 'answer': st['last'] = bytes(body); st['n'] += 1
                    else: st['ns'] = k + 1
                y.sendall(h + bytes(body) + tag)
        except Exception: pass
        for z in (x, y):
            try: z.close()
            except Exception: pass
    def close(self):
        self.run = False
        try: self.ls.close()
        except Exception: pass

def box_case(case, mode, expect):   # the head's lead is reached through the box; an honest member beside it
    a = Member(port(), case + '-a'); b = Member(port(), case + '-b'); bx = Box(a, mode)
    rc, o = head(case, ['%d' % bx.port, b.port], 64, env={'MT_BLOCK_LAG': '1000'}); r = parse(o)
    seen = [e for e in r['events'] if 'port %d' % bx.port in e and any(w in e for w in expect)]
    al = open(a.out, encoding='utf-8', errors='replace').read()
    result(case, rc == 0 and bool(bx.done) and bool(seen) and r['text'] == REF64 and check_I1(r)[0] and 'ZERO FAULT' not in al,
           'exit %s; the box: %s; the head: %s; %s; text %s' % (rc, bx.done[0] if bx.done else 'CHANGED NOTHING', seen[0][:110] if seen else 'USED IT', check_I1(r)[1], same(r, REF64)))
    bx.close(); stop(a, b)

if want('K9'):   # one byte of an answer changed on the way: its tag is wrong, the member's path dropped, the text the reference's
    box_case('K9', 'answer', ["a message's tag is wrong (I23)"])
if want('K10'):   # one byte of a step changed on the way: the member ends the session ("a wrong tag"), the head replaces it
    box_case('K10', 'step', ['a wrong tag (I23)'])
if want('K11'):   # an older answer's rows under a new answer's header (right sizes, right id): its tag is wrong
    box_case('K11', 'older', ["a message's tag is wrong (I23)"])

# ---- round 288 (decision 93): the network's mandatory minimum protocol version
CARD = os.environ.get('LAB_SUITE_CARD', os.path.join(TREE, r'tools\mt-dir\out\mt-card-v95p.exe'))   # (19 Nov) the final mt-card (field 20 for DK1b; mt-card.exe is an older build)
def mv_make(tag, seq, mn, deadline, keyf):   # a statement signed by keyf's key -> (its file, its hex, the release key's hex)
    f = os.path.join(OUT, tag + '.mv')
    pr = subprocess.run([CARD, 'minver', 'make', keyf, f, str(seq), str(mn), str(int(deadline))], capture_output=True, text=True, timeout=60)
    m_ = re.search(r'release key ([0-9a-f]{64})', pr.stdout)
    return f, open(f).read().strip(), (m_.group(1) if m_ else '')
def mv_file(tag, content=None):   # a device's own statement file (absent, or holding one)
    f = os.path.join(OUT, tag + '.held.mv')
    if os.path.exists(f): os.remove(f)
    if content: open(f, 'w').write(content + '\n')
    return f
def mv_read(f): return open(f).read().strip() if os.path.exists(f) else ''
def hello_mv(m, minver=None, pv=None, intent='probe', inst='suitemv00'):   # the plain client with the two new fields
    d = {'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': intent}
    if minver is not None: d['minver'] = minver
    if pv is not None: d['pv'] = pv
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=5); s_.settimeout(5); js = json.dumps(d).encode(); s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
    h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace')
    if t == 2 and intent == 'join':
        try: s_.sendall(hdr2(6))
        except Exception: pass
    s_.close(); return t, (json.loads(body) if t == 2 else body)
def m_err(m): return open(m.out + '.err', encoding='utf-8', errors='replace').read()
def m_log(m): return open(m.out, encoding='utf-8', errors='replace').read()
N_ANY = not STOPNOW[0] and (not ONLY or set(ONLY) & {'N1', 'N2', 'N3', 'N4', 'N5', 'N6'})
if N_ANY:
    RK = key_file('N-release'); OK_ = key_file('N-other'); T0 = time.time()
    S1F, S1, REL = mv_make('N-s1', 1, 1, T0 + 86400, RK)
    def mv_env(tag, held=None, pv=None):
        e = {'MT_BLOCK_RELEASE_KEY': REL, 'MT_BLOCK_MINVER': mv_file(tag, held)}
        if pv is not None: e['MT_BLOCK_TEST_PV'] = str(pv)
        return e

if want('N1'):   # a statement goes from a member to a head, and with that head's next greeting to another member (MV-I5); each keeps it
    ea, eb, eh = mv_env('N1-a', S1), mv_env('N1-b'), mv_env('N1-head')
    a = Member(port(), 'N1-a', ea); b = Member(port(), 'N1-b', eb)
    rc1, o1 = head('N1-first', [a.port], 64, env=eh); r1 = parse(o1); h_after = mv_read(eh['MT_BLOCK_MINVER'])
    rc2, o2 = head('N1-next', [b.port], 64, env=eh); r2 = parse(o2); b_after = mv_read(eb['MT_BLOCK_MINVER'])
    result('N1', rc1 == 0 and rc2 == 0 and h_after == S1 and b_after == S1 and 'a newer statement' in m_log(b) and 'holds the network' in m_log(a) and r1['text'] == REF64 and r2['text'] == REF64,
           'the head after the first member: %s; the second member after that head: %s; texts %s, %s' % ('holds it' if h_after == S1 else 'NOT', 'holds it' if b_after == S1 else 'NOT', same(r1, REF64), same(r2, REF64)))
    stop(a, b)

if want('N2'):   # a statement another key signed, a cut one, one that is not hex: ignored (MV-I1); the right one then: kept
    e = mv_env('N2-m'); m2 = Member(port(), 'N2-m', e); f2 = e['MT_BLOCK_MINVER']
    _, BAD, _ = mv_make('N2-other', 9, 9, T0 - 10, OK_)
    seen = []
    for x in (BAD, S1[:100], 'zz' * 96):
        t, j = hello_mv(m2, x); seen.append((t, mv_read(f2)))
    ign = m_err(m2).count('was ignored (MV-I1)')
    t, j = hello_mv(m2, S1); kept = mv_read(f2) == S1; carried = isinstance(j, dict) and j.get('pv') == 1
    rc, o = head('N2', [m2.port], 64, env=mv_env('N2-head')); r = parse(o)
    result('N2', all(t_ == 2 and h_ == '' for t_, h_ in seen) and ign == 3 and kept and carried and rc == 0 and r['text'] == REF64,
           'three false statements: answered %s, kept %s, said ignored %d times; the right one then: %s; its greeting says pv %s; text %s' % (
               [t_ for t_, _ in seen], [bool(h_) for _, h_ in seen], ign, 'kept' if kept else 'NOT kept', j.get('pv') if isinstance(j, dict) else '?', same(r, REF64)))
    stop(m2)

if want('N3'):   # from the deadline on (MV-I3): a member below the minimum is not used; a head below it is refused and learns why
    _, S2, _ = mv_make('N3-s2', 2, 2, T0 - 10, RK)
    eo, eg = mv_env('N3-old'), mv_env('N3-good', pv=2)
    old = Member(port(), 'N3-old', eo); good = Member(port(), 'N3-good', eg)
    rc, o = head('N3', [old.port, good.port], 64, env=mv_env('N3-head', S2, pv=2)); r = parse(o)
    below = [e for e in r['events'] if 'port %d' % old.port in e and "below the network's minimum protocol version" in e]; by_old = [k for k in r['steps'] if r['steps'][k][0][1] == 0]
    t5, j5 = hello_mv(good, None, pv=1, intent='join'); t2, j2 = hello_mv(good, None, pv=1, intent='probe')
    plain = Member(port(), 'N3-plain', {'MT_BLOCK_TEST_PV': '2'}); eh2 = mv_env('N3-oldhead')   # a member with no release key takes anyone (and speaks 2: the old head, once it holds the statement, refuses members below it too)
    rc2, o2 = head('N3-oldhead', [good.port, plain.port], 64, env=eh2); r2 = parse(o2)
    refused = [e for e in r2['events'] if 'port %d' % good.port in e and 'said ERROR' in e and 'minimum protocol version' in e]
    result('N3', rc == 0 and bool(below) and not by_old and r['text'] == REF64 and mv_read(eg['MT_BLOCK_MINVER']) == S2 and 'the others refuse it' in m_log(old) and
           t5 == 5 and 'minimum protocol version' in str(j5) and ('minver ' + S2) in str(j5) and t2 == 2 and isinstance(j2, dict) and j2.get('minver') == S2 and
           rc2 == 0 and bool(refused) and mv_read(eh2['MT_BLOCK_MINVER']) == S2 and r2['text'] == REF64,
           'the old member: %s, steps by it %d, text %s; a join below the minimum answered type %s, a probe type %s with the statement; the old head: %s, holds the statement after: %s, text %s' % (
               below[0][:80] if below else 'USED', len(by_old), same(r, REF64), t5, t2, refused[0][:60] if refused else 'NOT refused', mv_read(eh2['MT_BLOCK_MINVER']) == S2, same(r2, REF64)))
    stop(old, good, plain)

if want('N4'):   # before the deadline nothing is refused (MV-I4); the device below the coming minimum says "update before"
    _, S3, _ = mv_make('N4-s3', 3, 2, T0 + 3600, RK)
    old = Member(port(), 'N4-old', mv_env('N4-old'))
    rc, o = head('N4', [old.port], 64, env=mv_env('N4-head', S3, pv=2)); r = parse(o)
    by_old = [k for k in r['steps'] if r['steps'][k][0][1] == 0]
    result('N4', rc == 0 and len(by_old) > 0 and r['text'] == REF64 and 'update before' in m_log(old), 'steps by the member below the coming minimum: %d; text %s; its log: %s' % (
        len(by_old), same(r, REF64), 'says "update before"' if 'update before' in m_log(old) else 'SAYS NOTHING'))
    stop(old)

if want('N5'):   # the minimum never goes down (MV-I2): a higher sequence with a lower minimum is refused; a higher minimum is taken
    _, S5, _ = mv_make('N5-s5', 5, 2, T0 + 86400, RK); _, S6, _ = mv_make('N5-s6', 6, 1, T0 + 86400, RK); _, S7, _ = mv_make('N5-s7', 7, 3, T0 + 86400, RK)
    e = mv_env('N5-m', S5, pv=3); m5 = Member(port(), 'N5-m', e); f5 = e['MT_BLOCK_MINVER']
    hello_mv(m5, S6); after6 = mv_read(f5); low = 'lower minimum' in m_err(m5)
    hello_mv(m5, S5); hello_mv(m5, S7); after7 = mv_read(f5)
    result('N5', after6 == S5 and low and after7 == S7, 'after a higher sequence with a lower minimum: %s (%s); after a higher minimum: %s' % (
        'the held one stays' if after6 == S5 else 'REPLACED', 'said' if low else 'not said', 'taken' if after7 == S7 else 'NOT taken'))
    stop(m5)

if want('N6'):   # the tool: a statement made, shown, a changed byte and another key refused
    f6, S, _ = mv_make('N6-s', 4, 2, T0 + 100, RK)
    def show(fn, key): pr = subprocess.run([CARD, 'minver', 'show', fn, key], capture_output=True, text=True, timeout=60); return pr.returncode, pr.stdout.strip()
    rc_ok, o_ok = show(f6, REL)
    x = S[:20] + ('0' if S[20] != '0' else '1') + S[21:]; fx = os.path.join(OUT, 'N6-changed.mv'); open(fx, 'w').write(x + '\n'); rc_x, o_x = show(fx, REL)
    _, _, other_rel = mv_make('N6-o', 1, 1, T0, OK_); rc_k, o_k = show(f6, other_rel)
    result('N6', rc_ok == 0 and 'sequence 4 minimum 2' in o_ok and rc_x == 1 and rc_k == 1, 'shown: %s; a changed byte: %s; another key: %s' % (o_ok[:60], o_x[:40], o_k[:40]))

# ---- round 289 (directory-spec 4a): the head's candidates from the members' own cards
def cards_dir(tag):
    d = os.path.join(OUT, tag + '-cards'); os.makedirs(d, exist_ok=True)
    for n in os.listdir(d): os.remove(os.path.join(d, n))
    return d
def card_env(d, tag, **kw): e = {'MT_BLOCK_CARD_OUT': os.path.join(d, tag + '.card'), 'MT_BLOCK_CARD_D': '8'}; e.update(kw); return e
def card_head_env(d, **kw): e = {'MT_BLOCK_CARDS': d, 'MT_BLOCK_CARD_DMIN': '8', 'MT_BLOCK_WANT': '2', 'MT_BLOCK_LAG': '1000'}; e.update(kw); return e
def card_tool(keyf, out, d, m, **kw):   # a card made by hand for member m's block and address
    f = {'seq': int(time.time() * 1000), 'issued': int(time.time()), 'ttl': 300, 'model': m.block, 'split': m.split, 'last': m.last, 'width': m.width, 'addr': '127.0.0.1:%d' % m.port, 'kind': 'made by hand'}
    f.update(kw)
    return subprocess.run([CARD, 'make', keyf, out, str(d)] + ['%s=%s' % kv for kv in f.items()], capture_output=True, text=True, timeout=60).returncode

if want('DC1'):   # two members write their own cards; the head, given one, takes the other from its card; the texts the reference's
    d = cards_dir('DC1'); a = Member(port(), 'DC1-a', card_env(d, 'a')); b = Member(port(), 'DC1-b', card_env(d, 'b'))
    t_c = wait_for(lambda: len([n for n in os.listdir(d) if n.endswith('.card')]) == 2, 30)
    chk = [subprocess.run([CARD, 'check', os.path.join(d, n), '8'], capture_output=True, text=True, timeout=60).stdout.strip() for n in ('a.card', 'b.card')] if t_c is not None else []
    rc, o = head('DC1', [a.port], 128, env=card_head_env(d)); r = parse(o)
    seen = [e for e in r['events'] if e.startswith('CARD: the member ' + b.key[:16])]; joined = [e for e in follower_joins(r) if 'port %d' % b.port in e]
    result('DC1', t_c is not None and all(x.startswith('OK key ') for x in chk) and chk[0].split()[2] == a.key and chk[1].split()[2] == b.key and rc == 0 and bool(seen) and bool(joined) and r['text'] == REF128,
           'both cards written in %s and right by the tool: %s; the head: %s; the carded member %s; text %s' % (('%.1f s' % t_c) if t_c is not None else 'NOT', [x[:6] for x in chk], seen[0][:70] if seen else 'NO CARD SEEN', 'joined' if joined else 'NOT joined', same(r, REF128)))
    stop(a, b)

if want('DC2'):   # a card that names a member's address under another key: the member shows another key than its card's: never used
    d = cards_dir('DC2'); a = Member(port(), 'DC2-a', card_env(d, 'a')); b = Member(port(), 'DC2-b')
    made = card_tool(key_file('DC2-other'), os.path.join(d, 'false.card'), 8, b)
    wait_for(lambda: os.path.exists(os.path.join(d, 'a.card')), 30)
    rc, o = head('DC2', [a.port], 128, env=card_head_env(d)); r = parse(o)
    other = [e for e in r['events'] if 'port %d' % b.port in e and "shows another key than its card's" in e]; by_b = [e for e in follower_joins(r) if 'port %d' % b.port in e]
    result('DC2', made == 0 and rc == 0 and bool(other) and not by_b and r['text'] == REF128, 'the head: %s; it joined: %s; text %s' % (other[0][:90] if other else 'NOT refused', bool(by_b), same(r, REF128)))
    stop(a, b)

if want('DC3'):   # cards that fail a check are not candidates: an expired one, a proof too weak, a file that is no card; each said once
    d = cards_dir('DC3'); a = Member(port(), 'DC3-a', card_env(d, 'a')); b = Member(port(), 'DC3-b'); kf = key_file('DC3-k')
    card_tool(kf, os.path.join(d, 'expired.card'), 8, b, issued=int(time.time()) - 400)
    card_tool(key_file('DC3-k2'), os.path.join(d, 'weak.card'), 4, b)
    open(os.path.join(d, 'junk.card'), 'wb').write(b'this is not a card' * 8)
    wait_for(lambda: os.path.exists(os.path.join(d, 'a.card')), 30)
    rc, o = head('DC3', [a.port], 128, env=card_head_env(d)); r = parse(o)
    ref = [e for e in r['events'] if e.startswith('CARD refused')]; why = ' | '.join(sorted(e.split('): ', 1)[1][:40] for e in ref))
    touched = [e for e in r['events'] if 'port %d' % b.port in e]
    result('DC3', rc == 0 and len(ref) == 3 and 'expired' in why and 'weaker' in why and not touched and r['text'] == REF128, 'refused %d: %s; the member behind them was touched: %s; text %s' % (len(ref), why, bool(touched), same(r, REF128)))
    stop(a, b)

if want('DC4'):   # a key that signed two cards with one sequence number: both dropped, its member not taken
    d = cards_dir('DC4'); kf = key_file('DC4-b'); a = Member(port(), 'DC4-a', card_env(d, 'a')); b = Member(port(), 'DC4-b', {'MT_BLOCK_KEY_FILE': kf})
    sq = int(time.time() * 1000)
    card_tool(kf, os.path.join(d, 'one.card'), 8, b, seq=sq, kind='one'); card_tool(kf, os.path.join(d, 'two.card'), 8, b, seq=sq, kind='two')
    wait_for(lambda: os.path.exists(os.path.join(d, 'a.card')), 30)
    rc, o = head('DC4', [a.port], 128, env=card_head_env(d)); r = parse(o)
    two = [e for e in r['events'] if 'signed two cards with one sequence number' in e]; by_b = [e for e in follower_joins(r) if 'port %d' % b.port in e]
    result('DC4', rc == 0 and bool(two) and not by_b and r['text'] == REF128, 'the head: %s; its member joined: %s; text %s' % (two[0][:80] if two else 'SAID NOTHING', bool(by_b), same(r, REF128)))
    stop(a, b)

# ---- plan 03.3, mt-block's half (directory-spec 3a.10): the TWICE written as evidence; a kind-2 card from its node's proof
if want('DC7'):   # DC4 with MT_BLOCK_EVIDENCE (no trust file): one {"twice": hex} line, checkable by anyone (mt-card twice-check)
    d = cards_dir('DC7'); kf = key_file('DC7-b'); a = Member(port(), 'DC7-a', card_env(d, 'a')); b = Member(port(), 'DC7-b', {'MT_BLOCK_KEY_FILE': kf})
    sq = int(time.time() * 1000)
    card_tool(kf, os.path.join(d, 'one.card'), 8, b, seq=sq, kind='one'); card_tool(kf, os.path.join(d, 'two.card'), 8, b, seq=sq, kind='two')
    wait_for(lambda: os.path.exists(os.path.join(d, 'a.card')), 30)
    ef = os.path.join(OUT, 'DC7-evidence.jsonl')
    rc, o = head('DC7', [a.port], 128, env=card_head_env(d, MT_BLOCK_EVIDENCE=ef)); r = parse(o)
    lines = []
    for x in (open(ef, encoding='utf-8').read().splitlines() if os.path.exists(ef) else []):
        if not x.strip(): continue
        try: lines.append(json.loads(x))
        except ValueError: lines.append({'bad': x[:60]})
    tw = [x['twice'] for x in lines if 'twice' in x]; chk = ''
    if len(tw) == 1:
        tf = os.path.join(OUT, 'DC7.twice'); open(tf, 'wb').write(bytes.fromhex(tw[0]))
        chk = subprocess.run([CARD, 'twice-check', tf, '8', '1'], capture_output=True, text=True, timeout=60).stdout.strip()
    said = [e for e in r['events'] if 'TWICE of the key' in e and 'written to the evidence' in e]; by_b = [e for e in follower_joins(r) if 'port %d' % b.port in e]
    result('DC7', rc == 0 and len(lines) == 1 and len(tw) == 1 and chk == 'OK key ' + b.key and bool(said) and not by_b and r['text'] == REF128,
           'evidence lines %d (twice %d); twice-check: %s; said: %s; its member joined: %s; text %s' % (len(lines), len(tw), chk[:30] or 'NOT RUN', bool(said), bool(by_b), same(r, REF128)))
    stop(a, b)

if want('DC8'):   # a member at kind 2 waits for its node's proof (never makes it); its card then taken by a head of kind 2 at d 3
    d = cards_dir('DC8'); kf = key_file('DC8-b'); a = Member(port(), 'DC8-a')
    b = Member(port(), 'DC8-b', card_env(d, 'b', MT_BLOCK_CARD_D='3', MT_BLOCK_CARD_KIND='2', MT_BLOCK_KEY_FILE=kf))
    t_w = wait_for(lambda: 'waits for this key' in open(b.out).read(), 30); no_card = not os.path.exists(os.path.join(d, 'b.card'))
    pr = subprocess.run([CARD, 'proof2', kf, '3'], capture_output=True, text=True, timeout=600).stdout
    m = re.search(r'nonce ([0-9a-f]{16}) d (\d+) kind 2', pr)
    if m: open(kf + '.proof2', 'w').write('%s %s 2\n' % (m.group(1), m.group(2)))
    t_c = wait_for(lambda: os.path.exists(os.path.join(d, 'b.card')), 60)
    card_tool(key_file('DC8-k1'), os.path.join(d, 'kind1.card'), 8, a)   # kind 1 at d 8: under the head's kind
    rc, o = head('DC8', [a.port], 128, env=card_head_env(d, MT_BLOCK_CARD_DMIN='3', MT_BLOCK_CARD_KIND='2')); r = parse(o)
    waits = open(b.out).read().count('waits for this key'); read_ok = 'kind-2 proof of 3 bits read from' in open(b.out).read()
    seen = [e for e in r['events'] if e.startswith('CARD: the member ' + b.key[:16])]; joined = [e for e in follower_joins(r) if 'port %d' % b.port in e]
    k1 = [e for e in r['events'] if e.startswith('CARD refused') and 'a kind the network no longer takes' in e]
    result('DC8', t_w is not None and no_card and waits == 1 and bool(m) and read_ok and t_c is not None and rc == 0 and bool(seen) and bool(joined) and len(k1) == 1 and r['text'] == REF128,
           'waited %s (said %d time(s), no card before: %s); proof2 %s; its card in %s; the head: %s; joined %s; kind 1 refused %d; text %s' % (
               ('%.1f s' % t_w) if t_w is not None else 'NOT SAID', waits, no_card, 'made' if m else 'NOT MADE', ('%.1f s' % t_c) if t_c is not None else 'NOT WRITTEN',
               seen[0][:60] if seen else 'NO CARD SEEN', bool(joined), len(k1), same(r, REF128)))
    stop(a, b)

# ---- round 308 (plan 08.3, CR-I1): one crypto folder for the three programs (tools\crypto\dn-sign.h)
OLD_BLOCK = os.environ.get('LAB_SUITE_OLD_EXE', os.path.join(TREE, r'llama.cpp-mt-r278\mt-block-r300c.exe'))   # mt-block v2.28: its own copy of the code
OLD_CARD = os.environ.get('LAB_SUITE_OLD_CARD', os.path.join(TREE, r'tools\mt-dir\out\mt-card-r288.exe'))   # mt-card before round 308
def k12_greeting(j, eph):   # what a member signed in its HELLO_OK to hello_id(m, eph=eph): the fields as id_ok takes them
    return ed25519.greeting(head_eph=eph, mem_eph=bytes.fromhex(j['eph']), key=bytes.fromhex(j['key']), model=j['model'], split=j['split'], last=j['last'],
                            n_embd=j['n_embd'], kind=j['kind'], mem_inst=j['inst'], head_inst='suiteid00', intent='probe', pv=j.get('pv', 0))
def k12_rfc(j, eph, seed):   # the member's signature is, byte for byte, RFC 8032's for that seed and that greeting
    try: return bytes.fromhex(j['sig']) == ed25519.sign(seed, k12_greeting(j, eph))
    except Exception as ex_: log('K12: %r' % ex_); return False
def k12_hello(m, eph):   # -> (reply type, json): a HELLO asking for the key, with the head challenge given
    try:
        s_, t_, j_, _, _ = hello_id(m, eph=eph); s_.close(); return t_, (j_ if t_ == 2 else {})
    except Exception as ex_: log('K12 hello: %r' % ex_); return -1, {}
def k12_ver(m): mm = re.search(r'mt-block (v[0-9.]+)', m_log(m)); return mm.group(1) if mm else '?'
def k12_used(r): return len([k for k in r['steps'] if r['steps'][k][0][1] == 0]), len(r['steps']), [e for e in r['events'] if 'is wrong (I23' in e]

if want('K12'):   # CR-I1: a key file made by mt-block v2.28 is the same key here, both versions sign to RFC 8032's bytes for it,
                  # a head of each version uses the other's member, mt-card before and after sign one statement to the same bytes
    kf = key_file('K12'); e12 = os.urandom(32)
    missing = [f for f in (OLD_BLOCK, OLD_CARD) if not os.path.exists(f)]
    if missing: result('K12', False, 'the older binaries are not there: %s' % missing)
    else:
        mo = Member(port(), 'K12-old', {'MT_BLOCK_KEY_FILE': kf}, exe=OLD_BLOCK); v_o = k12_ver(mo)
        t_o, j_o = k12_hello(mo, e12)
        rc1, o1 = head('K12-newhead', [mo.port], 64); r1 = parse(o1); u1 = k12_used(r1)
        stop(mo)
        mn = Member(port(), 'K12-new', {'MT_BLOCK_KEY_FILE': kf}); v_n = k12_ver(mn)
        t_n, j_n = k12_hello(mn, e12)
        rc2, o2 = head('K12-oldhead', [mn.port], 64, exe=OLD_BLOCK); r2 = parse(o2); u2 = k12_used(r2)
        stop(mn)
        try: seed12 = bytes.fromhex(open(kf).read().strip()); pk12 = ed25519.public_key(seed12).hex()   # (a test key this suite made in its own folder)
        except Exception as ex_: seed12, pk12 = b'', 'NO KEY FILE (%r)' % ex_
        sig_o, sig_n = t_o == 2 and k12_rfc(j_o, e12, seed12), t_n == 2 and k12_rfc(j_n, e12, seed12)
        mv_o, mv_n = os.path.join(OUT, 'K12-old.mv'), os.path.join(OUT, 'K12-new.mv'); mvargs = ['minver', 'make', kf]
        p_o = subprocess.run([OLD_CARD] + mvargs + [mv_o, '7', '3', '1900000000', '1800000000'], capture_output=True, text=True, timeout=60)
        p_n = subprocess.run([CARD] + mvargs + [mv_n, '7', '3', '1900000000', '1800000000'], capture_output=True, text=True, timeout=60)
        st_o, st_n = mv_read(mv_o), mv_read(mv_n)
        try: st_rfc = len(st_n) == 192 and ed25519.sign(seed12, b'DNILE-MINVER1' + bytes.fromhex(st_n)[:32]) == bytes.fromhex(st_n)[32:]
        except Exception: st_rfc = False
        card_same = p_o.returncode == 0 and p_n.returncode == 0 and st_o == st_n and st_rfc and ('release key ' + pk12) in p_n.stdout
        ok12 = (len(mo.key) == 64 and mo.key == mn.key == pk12 and v_o != v_n and sig_o and sig_n and card_same and
                rc1 == 0 and u1[0] > 0 and not u1[2] and r1['text'] == REF64 and rc2 == 0 and u2[0] > 0 and not u2[2] and r2['text'] == REF64)
        result('K12', ok12, 'the key file of %s: %s, here (%s) %s, RFC 8032 from its seed %s; the greetings\' signatures RFC 8032\'s bytes: %s %s, %s %s; '
               'the %s head used the %s member in %d of %d steps (%s, text %s), the %s head the %s member in %d of %d (%s, text %s); '
               'mt-card\'s statement, old and new: %s' % (
                   v_o, mo.key[:16], v_n, mn.key[:16], pk12[:16], v_o, 'yes' if sig_o else 'NO', v_n, 'yes' if sig_n else 'NO',
                   v_n, v_o, u1[0], u1[1], u1[2][0][:60] if u1[2] else 'nothing refused', same(r1, REF64),
                   v_o, v_n, u2[0], u2[1], u2[2][0][:60] if u2[2] else 'nothing refused', same(r2, REF64),
                   'the same %d bytes, RFC 8032\'s' % (len(st_n) // 2) if card_same else 'DIFFER or refused (%s | %s)' % ((p_o.stdout + p_o.stderr).strip()[:60], (p_n.stdout + p_n.stderr).strip()[:60])))

# --- plan 06.2 (docs\integrity-spec.md section 10): the member's own test on public vectors, twice; the kind measured
def own_vec_py(block_id, r0, n, width):   # 10.2's vectors, the Python reference (hashlib, struct): OWN-I1
    import hashlib
    out = []
    for r in range(r0, r0 + n):
        for e in range(width):
            h = hashlib.sha256(b'DNILE-VEC1' + block_id.encode('ascii') + struct.pack('<II', r, e // 8)).digest()
            u = struct.unpack('<I', h[4 * (e % 8):4 * (e % 8) + 4])[0]
            out.append(((u >> 8) - (1 << 23)) * 2.0 ** -21)
    return out
def own_log(m): return open(m.out, encoding='utf-8', errors='replace').read()
def own_lines(m): return [ln for ln in own_log(m).splitlines() if ln.startswith('MEMBER own test:') or ln.startswith('MEMBER own test failed')]
def own_d16(ln): mm = re.search(r': ([0-9a-f]{16}), both runs the same', ln or ''); return mm.group(1) if mm else None
def own_sched_done(m): return re.search(r'MEMBER own test \(scheduled\): [0-9a-f]{16}, both runs the same', own_log(m)) is not None
def own_hello(m):   # its HELLO_OK as a probe ({} if refused)
    try:
        s, t, j, _ = hello(m); s.close(); return j if t == 2 else {}
    except Exception: return {}
OWN_SUF = ' | chunks 64' + (' | shared weights' if SHARE == '1' else '')   # the suite's members: chunked (D4), their weights shared (round 259)
OWN_OLD_EXE = os.environ.get('LAB_SUITE_OLD_EXE', os.path.join(TREE, r'llama.cpp-mt-r278\mt-block-r300c.exe'))   # mt-block v2.28, from its own folder (round 278's DLLs)

def own_case_ot0():   # OWN-I1: the selftest's vectors are the Python reference's (integrity-spec 10.12: e99e200d95ded2bb)
    import hashlib
    v = own_vec_py('0123456789abcdef0123456789abcdef', 0, 3, 16); ref = hashlib.sha256(struct.pack('<%df' % len(v), *v)).hexdigest()[:16]
    p = subprocess.run([ARGS.exe, 'selftest'], capture_output=True, text=True); mm = re.search(r'own vectors ([0-9a-f]{16}) ok', p.stdout)
    result('OT0', p.returncode == 0 and mm is not None and mm.group(1) == ref and ref == 'e99e200d95ded2bb',
           'the selftest says %s, the Python reference %s (the spec\'s known answer e99e200d95ded2bb)' % (mm.group(1) if mm else 'NOTHING', ref))

def own_case_x13():   # KIND-I2, OWN-I2, E13: a member whose two runs differ: a kind nobody shares, own_t 0, named by the head, examined VOID, never penalized
    a = Member(port(), 'X13-a', {'MT_BLOCK_TEST_NONDET': '1'}); c = Member(port(), 'X13-c')
    cf = cands_file('X13', [(a, 'n1'), (c, 'n2')]); tf = trust_file('X13')
    ja, jc = own_hello(a), own_hello(c)
    rc, o = head('X13', [a.port], 64, env=exam_env(cf, tf, 3)); r = parse(o)
    raw = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
    rc2, o2 = head('X13-alone', [c.port], 64, env=exam_env(None, None, 3)); r2 = parse(o2)   # the same decoy through an honest member alone
    differ = [ln for ln in own_log(a).splitlines() if ln.startswith('MEMBER own test: the two runs differ')]
    kl = [ln for ln in raw.splitlines() if ln.startswith('KIND member') and 'port %d)' % a.port in ln and 'nondeterministic' in ln]
    v = [e for e in ex(r, 'VOID', a) if 'no member of its kind' in e]
    ok = (bool(differ) and ja.get('kind', '').startswith('nondeterministic ') and ja.get('own_t', -1) == 0 and jc.get('own_t', 0) > 0 and len(kl) == 1 and bool(v)
          and not ex(r, 'FAIL') and not evs(r, 'PENALTY') and rc == 0 and rc2 == 0 and bool(r['text']) and r['text'] == r2['text'])
    result('X13', ok, '%s; its kind "%s", own_t %s (the honest one\'s %s); the head: %s; %s; fails %d, penalties %d; the text %s' % (
        differ[0][16:90] if differ else 'NO "differ" line', ja.get('kind', '')[:40], ja.get('own_t'), jc.get('own_t'), kl[0][:60] if kl else 'NO KIND line',
        (v or ['NO VOID'])[0][:70], len(ex(r, 'FAIL')), len(evs(r, 'PENALTY')), 'the same as the honest member alone' if r['text'] and r['text'] == r2['text'] else 'DIFFERS'))
    stop(a, c)

def own_case_ot1():   # KIND-I1, OWN-I2: two CPU members, each started twice: one D16, every kind "own <D16> | chunks 64" (and shared weights)
    d16s, kinds, devs, owns = [], [], [], []
    for k in range(2):
        t0 = time.time(); x = Member(port(), 'OT1-a%d' % k); y = Member(port(), 'OT1-b%d' % k); t1 = time.time()
        for m in (x, y):
            d16s += [own_d16(ln) for ln in own_lines(m)]
            j = own_hello(m); kinds.append(j.get('kind', '')); devs.append(j.get('dev', '')); owns.append(t0 - 1 <= j.get('own_t', 0) <= t1 + 1)
        if k == 0: stop(x, y)
    rc, o = head('OT1', [x.port, y.port], 64, env={'MT_BLOCK_LAG': '1000', 'MT_BLOCK_PROMOTE': '0'}); r = parse(o)
    ch = [e for e in r['events'] if e.startswith('CHECKED')]
    mt = sum(int(re.search(r': (\d+) same-kind', e).group(1)) for e in ch); mm = sum(int(re.search(r'(\d+) mismatches', e).group(1)) for e in ch)
    one = len(d16s) == 4 and None not in d16s and len(set(d16s)) == 1
    ok = one and all(re.fullmatch(r'own %s%s( \| n\d+)?' % (d16s[0], re.escape(OWN_SUF)), kd) for kd in kinds) and all(dv.startswith('CPU') for dv in devs) and all(owns) and rc == 0 and mt > 0 and mm == 0 and r['text'] == REF64
    result('OT1', ok, 'D16 %s; kinds %s; devs %s; own_t inside the start %s; exit %s, same-kind matches %d, mismatches %d, text %s' % (
        d16s, sorted(set(kinds)), sorted(set(dv[:24] for dv in devs)), owns, rc, mt, mm, same(r, REF64)))
    stop(x, y)

def own_case_ot2():   # KIND-I1 (C.11): a CPU member and a card member: two D16, each the same twice
    cpu = Member(port(), 'OT2-cpu'); card = Member(port(), 'OT2-card', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99'})
    a = [own_d16(ln) for ln in own_lines(cpu)]; b = [own_d16(ln) for ln in own_lines(card)]
    result('OT2', len(a) == 1 and len(b) == 1 and None not in a + b and a[0] != b[0], 'the CPU member %s, the card member %s' % (a, b))
    stop(cpu, card)

def own_case_ot3():   # BENCH-I1 (10.7, decision 91): a first fault benched until its own test passes after it; the control; the next outvote is cheating
    kf = key_file('OT3'); tf = trust_file('OT3')
    def plain(cf): return {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_TRUST': tf}
    def line(name):
        for l in (open(tf).read().splitlines() if os.path.exists(tf) else []):
            x = l.split()
            if x and x[0] == name: return x
        return []
    ld = Member(port(), 'OT3-lead', {'MT_BLOCK_CHEAT': 'noise:0.01', 'MT_BLOCK_KEY_FILE': kf}); c = Member(port(), 'OT3-c'); t3 = Member(port(), 'OT3-t')
    rc1, o1 = head('OT3-first', [ld.port], 64, env=exam_env(cands_file('OT3a', [(ld, 'n1'), (c, 'n2'), (t3, 'n3')]), tf, 1)); r1 = parse(o1)   # X1's setup
    pen1 = [e for e in evs(r1, 'PENALTY') if 'port %d' % ld.port in e and 'taken as a fault' in e]
    rc2, o2 = head('OT3-control', [ld.port, c.port], 64, env=plain(cands_file('OT3b', [(ld, 'n1'), (c, 'n2')]))); r2 = parse(o2)   # not started again: own_t before the ban
    raw2 = open(o2, encoding='utf-8', errors='replace').read() if os.path.exists(o2) else ''
    kept = [e for e in r2['events'] if 'kept out by this head' in e and 'port %d' % ld.port in e]; lift2 = 'BENCH lifted' in raw2
    stop(ld)
    l2 = Member(port(), 'OT3-lead2', {'MT_BLOCK_KEY_FILE': kf}); t_lift = time.time() * 1000   # started again (honest), the same key: its own test after the ban began
    rc3, o3 = head('OT3-lift', [l2.port, c.port], 64, env=plain(cands_file('OT3c', [(l2, 'n1'), (c, 'n2')]))); r3 = parse(o3)
    raw3 = open(o3, encoding='utf-8', errors='replace').read() if os.path.exists(o3) else ''
    lift = [ln for ln in raw3.splitlines() if ln.startswith('BENCH lifted') and 'port %d ' % l2.port in ln]
    x = line(l2.key); rec_ok = len(x) >= 4 and int(x[2]) == 1 and t_lift - 1000 <= float(x[3]) <= time.time() * 1000
    taken = not [e for e in r3['events'] if 'kept out by this head' in e and 'port %d' % l2.port in e]
    stop(l2)
    l3 = Member(port(), 'OT3-lead3', {'MT_BLOCK_CHEAT': 'noise:0.01', 'MT_BLOCK_KEY_FILE': kf})   # a cheater again, the same key
    rc4, o4 = head('OT3-second', [l3.port], 64, env=exam_env(cands_file('OT3d', [(l3, 'n1'), (c, 'n2'), (t3, 'n3')]), tf, 1)); r4 = parse(o4)
    pen2 = [e for e in evs(r4, 'PENALTY') if 'port %d' % l3.port in e and 'cheating' in e and 'for 48 hours' in e]
    x2 = line(l3.key)
    ok = (bool(pen1) and bool(kept) and not lift2 and r2['text'] == REF64 and ld.key == l2.key == l3.key and bool(lift) and rec_ok and taken and r3['text'] == REF64
          and bool(pen2) and len(x2) >= 4 and int(x2[2]) == 2)
    result('OT3', ok, 'first: %s; control: %s, lifted %s, text %s; restarted: %s, the record %s, taken %s, text %s; second: %s' % (
        (pen1 or ['NO PENALTY'])[0][:60], 'kept out' if kept else 'NOT kept out', lift2, same(r2, REF64), (lift or ['NO LIFT'])[0][:60], x[1:4] if x else 'none',
        taken, same(r3, REF64), (pen2 or ['NO cheating penalty'])[0][:90]))
    stop(c, t3)

def own_case_ot4():   # OWN-I4: on the mini (CPU) the start at most 6 s longer than mt-block v2.28's (round 340, decision 180 (3): the 2 s of 17 Nov an estimate; round 338 measured 4.5 s, the own test 3.5 s and plan 07.11's rows table 1.3 s); t1 within 10% of v2.28's warm-up figure
    st, t1 = {'old': [], 'new': []}, {'old': [], 'new': []}
    for k in range(2):
        for which, exe in (('old', OWN_OLD_EXE), ('new', None)):
            t0 = time.time(); m = Member(port(), 'OT4-%s%d' % (which, k), exe=exe); dt = time.time() - t0
            j = own_hello(m); st[which].append(dt if m.ready else 1e9); t1[which].append(float(j.get('t1', 0) or 0))
            stop(m)
    so, sn = min(st['old']), min(st['new']); to, tn = statistics.median(t1['old']), statistics.median(t1['new'])
    result('OT4', os.path.exists(OWN_OLD_EXE) and sn <= so + 6.0 and to > 0 and abs(tn - to) <= 0.10 * to,
           'the start: v2.28 %s s, this %s s (at most 6 s more: decision 180 (3)); t1: v2.28 %s ms, this %s ms (within 10%%)' % (
               [round(v, 1) for v in st['old']], [round(v, 1) for v in st['new']], t1['old'], t1['new']))

def own_case_ot5():   # KIND-I4, KIND-I3: a scheduled own test held; a session opens: it stops and changes nothing; once quiet it runs again
    hold = os.path.join(OUT, 'OT5-hold'); open(hold, 'w').write('a test switch: the scheduled own test waits while this file exists\n')
    m = Member(port(), 'OT5-m', {'MT_BLOCK_OWN_EVERY_H': '0.01', 'MT_BLOCK_TEST_OWN_HOLD': hold})
    d0 = [own_d16(ln) for ln in own_lines(m)]; k0 = own_hello(m).get('kind', '')
    held = wait_for(lambda: 'MEMBER own test (scheduled): held' in own_log(m), 240)
    p, o = head('OT5', [m.port], 64, wait=False)
    joined = wait_for(lambda: 'JOIN session' in own_log(m), 120)
    os.replace(hold, hold + '.gone')   # moved aside, never deleted: the member sees no file
    try: p.wait(600)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o)
    again = wait_for(lambda: own_sched_done(m), 300)
    lines = own_log(m).splitlines()
    i_join = next((i for i, ln in enumerate(lines) if ln.startswith('JOIN session')), -1)
    i_end = next((i for i, ln in enumerate(lines) if i > i_join >= 0 and ln.startswith('ZERO session') and '(its end)' in ln), -1)
    between = [ln for ln in lines[i_join:i_end] if ln.startswith('MEMBER own test (scheduled)') and ('both runs' in ln or 'differ' in ln or 'failed' in ln)] if 0 <= i_join < i_end else ['NO JOIN OR NO END']
    left = [ln for ln in lines[i_join:i_end] if ln == 'MEMBER own test (scheduled): a session opened: left for later'] if 0 <= i_join < i_end else []
    res = [i for i, ln in enumerate(lines) if re.search(r'MEMBER own test \(scheduled\): [0-9a-f]{16}, both runs the same', ln)]
    zero_after = [ln for ln in lines[i_end:res[0]] if ln.startswith('ZERO session') and '(the own test)' in ln] if res and i_end >= 0 else []
    k1 = own_hello(m).get('kind', ''); i3 = check_I3(r)
    changed = [ln for ln in lines if ln.startswith('MEMBER kind:') and 'changed it' in ln]
    ok = (held is not None and joined is not None and bool(left) and not between and r['text'] == REF64 and i3[0] and again is not None and bool(res)
          and own_d16(lines[res[0]]) == (d0[0] if d0 else 'none') and k1 == k0 and bool(zero_after) and not changed)
    result('OT5', ok, 'held %s, joined %s; %s; between the join and its end %d result lines; text %s, I3 %s; after: %s, D16 %s (the start\'s %s), ZERO lines %d, kind %s' % (
        held is not None, joined is not None, 'left for later' if left else 'NOT stopped', len(between), same(r, REF64), i3[1][:50],
        'ran again' if res else 'NOT again', own_d16(lines[res[0]]) if res else None, d0, len(zero_after), 'unchanged' if k1 == k0 and not changed else 'CHANGED'))
    stop(m)

def own_case_ot6():   # KIND-I3: a scheduled test changes the kind (the card changed under it: MT_BLOCK_TEST_NONDET=2); a later conversation names the new one
    m = Member(port(), 'OT6-m', {'MT_BLOCK_TEST_NONDET': '2', 'MT_BLOCK_OWN_EVERY_H': '0.01'}); w = Member(port(), 'OT6-other')
    ka = own_hello(m).get('kind', '')
    done = wait_for(lambda: own_sched_done(m), 300)
    kb = own_hello(m).get('kind', '')
    changed = [ln for ln in own_log(m).splitlines() if ln.startswith('MEMBER kind:') and '(its own test changed it)' in ln]
    rc, o = head('OT6', [w.port, m.port], 64, env={'MT_BLOCK_LAG': '1000', 'MT_BLOCK_PROMOTE': '0'}); r = parse(o)   # it follows: its answers checked (another kind than the lead's)
    ch = [e for e in r['events'] if e.startswith('CHECKED') and 'port %d)' % m.port in e]
    ok = done is not None and ka.startswith('own ') and kb.startswith('own ') and ka != kb and bool(changed) and kb in changed[0] and bool(ch) and ch[0].endswith('kind ' + kb) and rc == 0 and r['text'] == REF64
    result('OT6', ok, 'kinds "%s" then "%s"; %s; %s; text %s' % (ka[:24], kb[:24], (changed or ['NO change line'])[0][:60], (ch or ['NO CHECKED line'])[0][-60:], same(r, REF64)))
    stop(m, w)

def own_case_ot7():   # OWN-I3: a failed own test: at the start the member does not start; scheduled, it takes no new session until one passes
    a = Member(port(), 'OT7-a', {'MT_BLOCK_TEST_OWN_FAIL': '1'})
    s1 = own_log(a); ec = a.p.poll(); ok1 = 'MEMBER own test failed' in s1 and not a.ready and ec == 1
    stop(a)
    b = Member(port(), 'OT7-b', {'MT_BLOCK_TEST_OWN_FAIL': '2', 'MT_BLOCK_OWN_EVERY_H': '0.01'})
    failed = wait_for(lambda: 'MEMBER own test (scheduled) failed' in own_log(b), 300)
    free0 = own_hello(b).get('free', -1); refused = False; taken = False
    try:
        s, t, body, _ = hello(b, 'join', 'suiteot7a'); s.close(); refused = t == 5 and 'its own test failed' in str(body)
    except Exception: pass
    passed = wait_for(lambda: own_sched_done(b), 300)
    try:
        s, t, body, _ = hello(b, 'join', 'suiteot7b'); taken = t == 2
        if taken: s.sendall(hdr2(6)); time.sleep(0.5)
        s.close()
    except Exception: pass
    ok2 = failed is not None and free0 == 0 and refused and passed is not None and taken
    result('OT7', ok1 and ok2, 'at the start: %s, exit %s, ready %s; scheduled: failed %s, then free %s, a join %s; passed %s, then a join %s' % (
        'failed' if 'MEMBER own test failed' in s1 else 'NOT failed', ec, a.ready, failed is not None, free0, 'refused' if refused else 'NOT refused',
        passed is not None, 'taken' if taken else 'NOT taken'))
    stop(b)

if want('OT0'): own_case_ot0()
if want('X13'): own_case_x13()
if want('OT1'): own_case_ot1()
if want('OT2'): own_case_ot2()
if want('OT3'): own_case_ot3()
if want('OT4'): own_case_ot4()
if want('OT5'): own_case_ot5()
if want('OT6'): own_case_ot6()
if want('OT7'): own_case_ot7()

# --- plan 06.3 (docs\integrity-spec.md 10.15): the record by kind (KIND-I5); RC1 and RC2 are release_check.py's own runs
def kr_line(tf, name):
    for l in (open(tf).read().splitlines() if os.path.exists(tf) else []):
        x = l.split()
        if x and x[0] == name: return x
    return []

def kr_case_kr1():   # KIND-I5: a member established with one kind, started again as another (MT_BLOCK_CHUNK=0): it does not lead unchecked; its record kept
    kf = key_file('KR1')
    b0 = Member(port(), 'KR1-est0', {'MT_BLOCK_KEY_FILE': kf}); tag0 = kr_tag(b0); kb = b0.key; stop(b0)
    a = Member(port(), 'KR1-new'); b = Member(port(), 'KR1-est', {'MT_BLOCK_KEY_FILE': kf, 'MT_BLOCK_CHUNK': '0'}); tag1 = kr_tag(b)
    old_ban = '%.0f' % ((time.time() - 3600) * 1000)   # an outvote of before, its ban over
    cf = cands_file('KR1', [(a, 'n1'), (b, 'n1')]); tf = trust_file('KR1', '%s 50 1 %s 0 %s\n' % (kb, old_ban, tag0))
    rc, o = head('KR1', [a.port, b.port], 64, env=c10_env(cf, tf, MT_BLOCK_PROMOTE='0')); r = parse(o)
    sw = [e for e in r['events'] if 'the established member on port %d leads' % b.port in e]
    x = kr_line(tf, kb)
    ok = b.key == kb and tag0 != tag1 and rc == 0 and not sw and len(x) >= 4 and x[2] == '1' and x[3] == old_ban and r['text'] == REF64
    result('KR1', ok, 'the same key %s; its kinds\' tags %s then %s; %s; its record after: %s; text %s' % (
        b.key == kb, tag0, tag1, sw[0][:80] if sw else 'it did not lead as established', x[1:6] if x else 'NONE', same(r, REF64)))
    stop(a, b)

def kr_case_kr2():   # KIND-I5: round 300c's trust file (five fields): read, every line of an unknown kind; six fields after a save (eight from plan 06.9, twelve from plan 03.9: round 340); nothing lost
    a = Member(port(), 'KR2-a'); k1, k2 = '1' * 64, '2' * 64; ban = '%.0f' % ((time.time() + 20 * 3600) * 1000)
    tf = trust_file('KR2', '%s 50 0 0 3\n%s 7 1 %s 2\n%s 50 0 0 0\n' % (k1, k2, ban, a.name))
    rc, o = head('KR2', [a.port], 64, env={'MT_BLOCK_TRUST': tf, 'MT_BLOCK_CHECK': 'never'}); r = parse(o)
    raw = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
    said = [ln for ln in raw.splitlines() if ln.startswith('TRUST: 3 members') and 'unknown kind' in ln]
    forced = [e for e in r['events'] if 'clean checks of 50' in e]   # its 50 clean checks are of no known kind: checked whatever the draw
    y1, y2, ya = kr_line(tf, k1), kr_line(tf, k2), kr_line(tf, a.name)
    lines = open(tf).read().splitlines() if os.path.exists(tf) else []
    ok = (rc == 0 and bool(said) and bool(forced) and y1[:6] == [k1, '50', '0', '0', '3', 'unknown'] and len(y1) == 12 and y2[:6] == [k2, '7', '1', ban, '2', 'unknown'] and len(ya) == 12
          and len(lines) == 3 and all(len(l.split()) == 12 for l in lines) and r['text'] == REF64)   # round 340 (decision 180 (4)): twelve fields (plan 03.9's flaps)
    result('KR2', ok, '%s; %s; after the save: %s | %s | %s; text %s' % ((said or ['NOT said'])[0][:70], (forced or ['NOT checked as new'])[0][:60],
           ' '.join(y1)[60:], ' '.join(y2)[60:], ' '.join(ya)[60:], same(r, REF64)))
    stop(a)

if want('KR1'): kr_case_kr1()
if want('KR2'): kr_case_kr2()

# --- plan 06.4 (docs\block-layer-spec.md I23 "the head's name", KEY-I2, KEY-I3, "the shortcuts"): HK1-HK5 (HK6 is mt-node's)
def hk_head_key(o):   # the head's own key, from its log's "HEAD key: <64 hex>"
    s = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
    mm = re.search(r'^HEAD key: ([0-9a-f]{64})', s, re.M); return mm.group(1) if mm else ''
def hk_names(m):   # the heads a member's JOIN lines name: 8 hex each, '' for "an unnamed head"
    return re.findall(r'JOIN session \d+: its head shows the instance id \S+ \((?:head ([0-9a-f]{8})|an unnamed head[^)]*)\)', m_log(m))
def hk_files_hold(m, x):   # any file the member wrote (its log, its errors) holds x
    return any(x in (open(f, encoding='utf-8', errors='replace').read() if os.path.exists(f) else '') for f in (m.out, m.out + '.err'))

class HKRec:   # a forwarder that keeps the first HELLO (join, idv 3) a head sends through it, byte for byte
    def __init__(self, m):
        self.m, self.port, self.hello, self.run = m, port(), None, True
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); self.ls.bind(('127.0.0.1', self.port)); self.ls.listen(8); self.ls.settimeout(1)
        threading.Thread(target=self.accept, daemon=True).start()
    def accept(self):
        while self.run:
            try: c, _ = self.ls.accept()
            except socket.timeout: continue
            except Exception: return
            try: u = socket.create_connection(('127.0.0.1', self.m.port), timeout=5)
            except Exception: c.close(); continue
            threading.Thread(target=self.pipe, args=(c, u, True), daemon=True).start(); threading.Thread(target=self.pipe, args=(u, c, False), daemon=True).start()
    def pipe(self, x, y, head_side):
        try:
            x.settimeout(600)
            if head_side:   # the head's first message: its HELLO
                h = recv_n(x, 24); nb = struct.unpack('<I', h[20:24])[0]; body = recv_n(x, nb) if nb else b''
                try: j = json.loads(body.decode()) if struct.unpack('<H', h[6:8])[0] == 1 else {}
                except Exception: j = {}
                if self.hello is None and j.get('intent') == 'join' and j.get('idv', 0) >= 3: self.hello = h + body
                y.sendall(h + body)
            while True:
                b = x.recv(1 << 16)
                if not b: break
                y.sendall(b)
        except Exception: pass
        for z in (x, y):
            try: z.close()
            except Exception: pass
    def close(self):
        self.run = False
        try: self.ls.close()
        except Exception: pass

def hk_hello(m, hseed, wrong=False, intent='join', inst='suitehk00', eph=None):   # a HELLO that names its head (idv 3), its hsig by hseed's key (wrong: by another key) -> (socket, type, json or text, eph, the header's n)
    eph = eph or os.urandom(32); hk = ed25519.public_key(hseed)
    hsig = ed25519.sign(os.urandom(32) if wrong else hseed, ed25519.head_greeting(eph, hk, m.block, m.split, m.last, m.width, inst, intent))
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=10); s_.settimeout(10)
    js = json.dumps({'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': intent, 'idv': 3, 'eph': eph.hex(), 'hkey': hk.hex(), 'hsig': hsig.hex()}).encode()
    s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
    h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace')
    return s_, t, (json.loads(body) if t == 2 else body), eph, n

def hk_v1(m):   # an MTB1 head's "who are you" (cmd 3) -> ('v1', json) served, ('v2', type, code, text) answered in MTB2, or ('none', why)
    try:
        s_ = socket.create_connection(('127.0.0.1', m.port), timeout=10); s_.settimeout(10); s_.sendall(b'MTB1' + struct.pack('<IiI', 3, 0, 0))
        h = recv_n(s_, 4)
        if h == b'MTB1':
            st_, n_ = struct.unpack('<II', recv_n(s_, 8)); body = recv_n(s_, n_).decode(errors='replace'); s_.close(); return ('v1', json.loads(body))
        if h == b'MTB2':
            _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', recv_n(s_, 20)); body = recv_n(s_, nb).decode(errors='replace'); s_.close(); return ('v2', t, n, body)
        s_.close(); return ('none', 'answered %r' % h)
    except Exception as ex_: return ('none', repr(ex_))

HK_KEEP = {}   # HK1's member and recorded HELLO, for HK3

def hk_case_hk1(keep):   # KEY-I3: a head with a key file, two members: each member's log names it by 8 hex, the two differ, neither holds its 64 hex
    hkf = key_file('HK1-head'); a = Member(port(), 'HK1-a'); b = Member(port(), 'HK1-b'); rec = HKRec(a)
    rc, o = head('HK1', ['%d' % rec.port, b.port], 64, env={'MT_BLOCK_KEY_FILE': hkf, 'MT_BLOCK_LAG': '1000'}); r = parse(o)
    hk = hk_head_key(o); na, nb = hk_names(a), hk_names(b)
    leak = [m.tag for m in (a, b) if hk and hk_files_hold(m, hk)]
    one_a, one_b = len(na) >= 1 and len(set(na)) == 1 and na[0] != '', len(nb) >= 1 and len(set(nb)) == 1 and nb[0] != ''
    ok = rc == 0 and len(hk) == 64 and os.path.exists(hkf) and one_a and one_b and na[0] != nb[0] and not leak and rec.hello is not None and r['text'] == REF64
    result('HK1', ok, 'exit %s; the head\'s key %s (its file %s); member a names it %s, member b %s; its 64 hex in a member\'s files: %s; a HELLO recorded: %s; text %s' % (
        rc, hk[:16] or 'NONE', 'made' if os.path.exists(hkf) else 'NOT MADE', na[:2], nb[:2], leak or 'none', rec.hello is not None, same(r, REF64)))
    rec.close()
    if keep: HK_KEEP.update(a=a, hello=rec.hello); stop(b)
    else: stop(a, b)

def hk_case_hk2():   # I23 (06.4): idv 3 with a head's signature by another key: ERROR "no identity", no place taken; the right one: served, its greeting MTB2-ID3
    a = Member(port(), 'HK2-a'); hseed = os.urandom(32); hk = ed25519.public_key(hseed)
    f0 = who_free(a)
    try: s1, t1, j1, _, c1 = hk_hello(a, hseed, wrong=True); s1.close()
    except Exception as ex_: t1, j1, c1 = -1, repr(ex_), -1
    time.sleep(0.5); f1 = who_free(a); t2, id3, f2 = -1, False, None
    try:
        s2, t2, j2, e2, _ = hk_hello(a, hseed, inst='suitehk01')
        if t2 == 2:
            id3 = ed25519.verify(bytes.fromhex(j2['key']), ed25519.greeting(e2, bytes.fromhex(j2['eph']), bytes.fromhex(j2['key']), j2['model'], j2['split'], j2['last'], j2['n_embd'],
                                                                             j2['kind'], j2['inst'], 'suitehk01', 'join', j2.get('pv', 0), hkey=hk), bytes.fromhex(j2['sig']))
        f2 = who_free(a); s2.close()
    except Exception as ex_: log('HK2: %r' % ex_)
    said = 'head\'s signature is wrong or missing' in m_err(a)
    ok = t1 == 5 and 'no identity' in str(j1) and f0 is not None and f0 >= 1 and f1 == f0 and t2 == 2 and id3 and f2 == f0 - 1 and said
    result('HK2', ok, 'another key\'s signature: type %s code %s "%s" (its log %s); free places %s, after it %s; the right one: type %s, its greeting as MTB2-ID3 %s, free then %s' % (
        t1, c1, str(j1)[:60], 'said' if said else 'SAID NOTHING', f0, f1, t2, 'verified' if id3 else 'NOT verified', f2))
    stop(a)

def hk_case_hk3():   # KEY-I2: HK1's HELLO played again byte for byte by another device: served, its first STEP's tag cannot be made: the member ends the session
    a, hb = HK_KEEP.get('a'), HK_KEEP.get('hello')
    if a is None or not hb:   # HK1 did not run before it: a head of its own through the recorder first
        a = Member(port(), 'HK3-a'); rec = HKRec(a)
        head('HK3-rec', ['%d' % rec.port], 16, env={'MT_BLOCK_KEY_FILE': key_file('HK3-head')}); hb = rec.hello; rec.close()
    t, t2, body2, why = -1, -1, '', ''
    try:
        s_ = socket.create_connection(('127.0.0.1', a.port), timeout=10); s_.settimeout(10); s_.sendall(hb or b'')
        h = recv_n(s_, 24); t = struct.unpack('<H', h[6:8])[0]; recv_n(s_, struct.unpack('<I', h[20:24])[0])
        if t == 2:
            s_.sendall(hdr2(3, 2, 0, 1, a.width * 4) + bytes(a.width * 4) + os.urandom(16))   # one row of zeros, a tag it cannot make (it has no eph secret of that head)
            h2 = recv_n(s_, 24); t2 = struct.unpack('<H', h2[6:8])[0]; body2 = recv_n(s_, struct.unpack('<I', h2[20:24])[0]).decode(errors='replace')
        s_.close()
    except Exception as ex_: why = repr(ex_)
    time.sleep(1.0); ended = "a step's tag was wrong (I23)" in m_err(a)
    ok = bool(hb) and t == 2 and t2 == 5 and 'a wrong tag' in body2 and ended
    result('HK3', ok, 'the HELLO played again (%d bytes): answered type %s; its STEP: type %s "%s"; the member\'s log: %s%s' % (
        len(hb or b''), t, t2, body2[:40], 'the session ended (a wrong tag)' if ended else 'NOT ENDED', (' (' + why + ')') if why else ''))
    HK_KEEP.clear(); stop(a)

def hk_case_hk4():   # 06.4's old side: a head of round 300c (v2.28, idv 2) with this round's members: served, "an unnamed head", the reference text
    if not os.path.exists(OLD_BLOCK): result('HK4', False, 'the older head is not there: %s' % OLD_BLOCK); return
    a = Member(port(), 'HK4-a'); b = Member(port(), 'HK4-b')
    rc, o = head('HK4', [a.port, b.port], 64, exe=OLD_BLOCK); r = parse(o)
    un = [m.tag for m in (a, b) if hk_names(m) and all(x == '' for x in hk_names(m))]
    refused = [e for e in r['events'] if 'is wrong (I23' in e or 'no identity' in e or 'shows no key' in e]
    ok = rc == 0 and len(un) == 2 and not refused and r['text'] == REF64
    result('HK4', ok, 'exit %s; members that logged "an unnamed head": %s; refused: %s; text %s' % (rc, un, refused[0][:80] if refused else 'none', same(r, REF64)))
    stop(a, b)

def hk_case_hk5():   # "the shortcuts": MTB1 refused by default (ERROR VERSION), served with MT_BLOCK_V1=1 (a test switch)
    a = Member(port(), 'HK5-off'); x = hk_v1(a); said = 'an MTB1 connection refused' in m_err(a); stop(a)
    b = Member(port(), 'HK5-on', {'MT_BLOCK_V1': '1'}); y = hk_v1(b); stop(b)
    ok = x[0] == 'v2' and x[1] == 5 and x[2] == 7 and 'speaks MTB2' in x[3] and 'MTB1' not in x[3] and said and y[0] == 'v1' and y[1].get('kind') == 'mt-block member'
    result('HK5', ok, 'without MT_BLOCK_V1: %s (its log %s); with it: %s' % (str(x)[:90], 'said' if said else 'SAID NOTHING', str(y)[:90]))

hk3_next = not ONLY or 'HK3' in ONLY
if want('HK1'): hk_case_hk1(hk3_next)
if want('HK2'): hk_case_hk2()
if want('HK3'): hk_case_hk3()
if want('HK4'): hk_case_hk4()
if want('HK5'): hk_case_hk5()

# --- plan 06.5 (docs\integrity-spec.md 9.5, 9.11): the exams' schedule (X12, X12b), the third's wait (X6b), three in one decoy of four (X14), the draw (X15)
class DecoyProc:   # a decoy's head: a process the suite did not start, killed with the rest
    def __init__(self, pid): self.pid = pid
    def kill(self):
        try: subprocess.run(['taskkill', '/F', '/PID', str(self.pid)], capture_output=True, timeout=30)
        except Exception: pass
def dec_wait(o, limit=900):   # -> (the decoy's log, whether it ended): its process registered for the kill, waited for until its TEXT line
    dec, pid = o + '.decoy.txt', None
    try:
        mm = re.search(r"the decoy's process (\d+)", open(o + '.stdout', encoding='utf-8', errors='replace').read()); pid = int(mm.group(1)) if mm else None
    except OSError: pass
    if pid: procs.append(DecoyProc(pid))
    done = wait_for(lambda: os.path.exists(dec) and '\nTEXT ' in open(dec, encoding='utf-8', errors='replace').read(), limit)
    if done is None and pid: DecoyProc(pid).kill()
    return dec, done is not None
def dec_examinee(dec):   # -> (the examinee's port in a decoy's log: its verdict line without "(the twin)", or None; the verdict lines)
    r = parse(dec); xs = [e for e in r['events'] if re.match(r'EXAM (PASS|FAIL|VOID) member \d+ \(port \d+\)', e)]
    ps = [int(mm.group(1)) for mm in (re.match(r'EXAM \w+ member \d+ \(port (\d+)\):', e) for e in xs) if mm]
    return (ps[0] if ps else None), xs

def x12_run(tag, menv):   # one answer with the chance 0.999 and seed 7, members of n1 (given at the start) and n2 -> (exit, parsed, drawn lines, decoy ended, the examinee's role, verdict lines)
    a = Member(port(), tag + '-a', menv); c = Member(port(), tag + '-c', menv)
    cf = cands_file(tag, [(a, 'n1'), (c, 'n2')]); tf = trust_file(tag)
    env = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_TRUST': tf,
           'MT_BLOCK_EXAM': '0.999', 'MT_BLOCK_EXAM_SEED': '7', 'MT_BLOCK_EXAM_SEED_FILE': SEEDF}
    rc, o = head(tag, [a.port], 64, env=env); r = parse(o)
    drawn = [e for e in r['events'] if e.startswith('EXAM DRAWN')]
    dec, fin = dec_wait(o)
    ep, xs = dec_examinee(dec) if fin else (None, [])
    role = 'a (given at the start)' if ep == a.port else 'c' if ep == c.port else None
    stop(a, c)
    return rc, r, drawn, fin, role, xs

def x12_case():   # E11: whether a decoy follows, and its examinee, the same with members that say they refused joins
    A = x12_run('X12-p', {}); B = x12_run('X12-r', {'MT_BLOCK_TEST_SAYS_REFUSED': '1'})   # round 340 (decision 180 (5)): 'X12B' was X12b's file on Windows
    ok = all(x[0] == 0 and x[2] and x[3] for x in (A, B)) and A[4] is not None and A[4] == B[4] and A[1]['text'] == REF64 and B[1]['text'] == REF64
    result('X12', ok, 'plain: exit %s, %s, the decoy %s, its examinee %s; members saying refused: exit %s, %s, the decoy %s, its examinee %s; texts %s, %s' % (
        A[0], (A[2] or ['NOT DRAWN'])[0][:40], 'ended' if A[3] else 'DID NOT END', A[4], B[0], (B[2] or ['NOT DRAWN'])[0][:40], 'ended' if B[3] else 'DID NOT END', B[4],
        same(A[1], REF64), same(B[1], REF64)))

def x12b_case():   # E11: a chance of 0.0001 with seed 7: no decoy
    a = Member(port(), 'X12b-a')
    rc, o = head('X12b', [a.port], 64, env={'MT_BLOCK_EXAM': '0.0001', 'MT_BLOCK_EXAM_SEED': '7', 'MT_BLOCK_EXAM_SEED_FILE': SEEDF}); r = parse(o)
    time.sleep(2.0); drawn = [e for e in r['events'] if e.startswith('EXAM')]; dec = os.path.exists(o + '.decoy.txt')
    result('X12b', rc == 0 and not drawn and not dec and r['text'] == REF64, 'exit %s; EXAM lines %s; a decoy file %s; text %s' % (rc, drawn[:1] or 'none', dec, same(r, REF64)))
    stop(a)

def x6b_case():   # E6: one against one, no third within MT_BLOCK_EXAM_THIRD_S: the decoy ends, VOID for both, nobody penalized
    a = Member(port(), 'X6b-a'); c = Member(port(), 'X6b-c', {'MT_BLOCK_CHEAT': 'noise:0.01'}); cf = cands_file('X6b', [(a, 'n1'), (c, 'n2')]); tf = trust_file('X6b')
    rc, o = head('X6b', [a.port], 128, env=exam_env(cf, tf, 6, MT_BLOCK_EXAM_THIRD_S='5')); r = parse(o)
    end = [e for e in r['events'] if e.startswith('END: EXAM one against one')]
    mm = re.search(r'since t ([0-9.]+) s', end[0]) if end else None; t_end = ev_time(end[0]) if end else None
    took = (t_end - float(mm.group(1))) if (mm and t_end is not None) else None
    voids = [e for e in ex(r, 'VOID') if 'no third within 5 s' in e]
    ok = rc == 0 and len(voids) >= 2 and not ex(r, 'FAIL') and not evs(r, 'PENALTY') and took is not None and took <= 20
    result('X6b', ok, 'exit %s; %s; the end %s s after the dispute; voids "no third within 5 s" %d; fails %d; penalties %d' % (
        rc, (end or ['NO END BY THE WAIT'])[0][:70], '%.1f' % took if took is not None else '?', len(voids), len(ex(r, 'FAIL')), len(evs(r, 'PENALTY'))))
    stop(a, c)

def x14_case():   # T2 (06.5) with decision 111 (06.9): n1 and n2 cheat alike, n3 honest, three in one decoy. At the decoy one vote a network outvotes n3 (level 2 at that head); its EXEV, computed again by n4 and n5, is false: a reader with the decoy head's key and trust outvotes n1 and n2 ("lied") and lifts n3's outvote and ban
    ed = os.path.join(OUT, 'X14-evdir'); os.makedirs(ed, exist_ok=True); kd = key_file('X14-head')
    ld = Member(port(), 'X14-n1', {'MT_BLOCK_CHEAT': 'noise:0.01'}); tw = Member(port(), 'X14-n2', {'MT_BLOCK_CHEAT': 'noise:0.01'}); t3 = Member(port(), 'X14-n3')
    cf = cands_file('X14', [(ld, 'n1'), (tw, 'n2'), (t3, 'n3')]); tf = trust_file('X14')
    rc, o = head('X14', [ld.port], 64, env=exam_env(cf, tf, 1, MT_BLOCK_EXAM_THREE='1', MT_BLOCK_MAX='4', MT_BLOCK_KEY_FILE=kd, MT_BLOCK_EVIDENCE_DIR=ed)); r = parse(o); hkey = hk_head_key(o)
    j3 = [e for e in r['events'] if ' joins: ' in e and 'port %d' % t3.port in e]; fail3 = ex(r, 'FAIL', t3); pen3 = [e for e in evs(r, 'PENALTY') if 'port %d' % t3.port in e]
    xf = ''; fx = {}
    for f in os.listdir(ed):
        if f.endswith('.exev'):
            g = exev_py(open(os.path.join(ed, f), 'rb').read())
            if g['examinee'].hex() == t3.key: xf, fx = os.path.join(ed, f), g
    k1, k2 = ld.key, tw.key; stop(ld, tw)
    rc4 = rc5 = -9; v4 = v5 = ''
    if xf:
        rwf = find_exrw([tf + '.evidence.jsonl.rows'], fx['rows_hash'].hex())
        rc4, o4 = verify(xf, rwf, sign=key_file('X14-v4')); rc5, o5 = verify(xf, rwf, sign=key_file('X14-v5')); v4, v5 = signed_by(o4), signed_by(o5)
    nf = nets_file('X14', {hkey: 'n0', k1: 'n1', k2: 'n2', t3.key: 'n3', v4: 'n4', v5: 'n5'})
    rc2, o2 = head('X14-reader', [t3.port], 64, env={'MT_BLOCK_EVIDENCE_DIR': ed, 'MT_BLOCK_NETS': nf, 'MT_BLOCK_TRUST': tf, 'MT_BLOCK_KEY_FILE': kd, 'MT_BLOCK_CHECK': 'never'}); r2 = parse(o2)
    lifted = log_lines(o2, 'LIFTED member ' + t3.key[:16]); lied = [k_ for k_ in (k1, k2) if [l for l in log_lines(o2, 'PENALTY member ' + k_[:16]) if 'lied in an exam' in l]]
    y3, y1, y2 = kr_line(tf, t3.key), kr_line(tf, k1), kr_line(tf, k2)
    fa = log_lines(o2, 'FALSE ACCUSATION ' + hkey[:16]) if hkey else ['?']; nsig = sum(1 for v in fx.get('votes', []) if v[2] and v[2] != b'\0' * 64)   # plan 06.9b (6c): the deceived head signed no vote: no false accuser
    ok = (rc == 0 and bool(j3) and bool(fail3) and bool(pen3) and bool(xf) and rc4 == 2 and rc5 == 2 and rc2 == 0 and bool(lifted) and len(lied) == 2 and not fa and nsig == 3
          and len(y3) >= 3 and y3[2] == '0' and len(y1) >= 3 and y1[2] == '1' and len(y2) >= 3 and y2[2] == '1' and r2['text'] == REF64)
    result('X14', ok, 'networks by tag: the decoy exit %s, n3 joined %s, n3 %s (the networks\' majority at the decoy), penalized %d; its EXEV %s (%d votes signed), verified %s and %s; the reader: exit %s, %s, "lied" %d of 2, FALSE ACCUSATION %s, trust bad: n3 %s, n1 %s, n2 %s; text %s' % (
        rc, bool(j3), (fail3 or ['NOT FAILED'])[0][5:40], len(pen3), 'found' if xf else 'NONE', nsig, rc4, rc5, rc2, (lifted or ['NOT LIFTED'])[0][:60], len(lied), 'SAID' if fa else 'none',
        y3[2] if len(y3) > 2 else '?', y1[2] if len(y1) > 2 else '?', y2[2] if len(y2) > 2 else '?', same(r2, REF64)))
    stop(t3)

def x14b_case():   # 6c's gap: X14 with old colluders (MT_BLOCK_TEST_NO_VOTE_SIG: members before v2.40): their votes are the accuser's word. n3 lifted; nobody "lied"; no false accuser
    ed = os.path.join(OUT, 'X14b-evdir'); os.makedirs(ed, exist_ok=True); kd = key_file('X14b-head'); old = {'MT_BLOCK_CHEAT': 'noise:0.01', 'MT_BLOCK_TEST_NO_VOTE_SIG': '1'}
    ld = Member(port(), 'X14b-n1', old); tw = Member(port(), 'X14b-n2', old); t3 = Member(port(), 'X14b-n3')
    cf = cands_file('X14b', [(ld, 'n1'), (tw, 'n2'), (t3, 'n3')]); tf = trust_file('X14b')
    rc, o = head('X14b', [ld.port], 64, env=exam_env(cf, tf, 1, MT_BLOCK_EXAM_THREE='1', MT_BLOCK_MAX='4', MT_BLOCK_KEY_FILE=kd, MT_BLOCK_EVIDENCE_DIR=ed)); r = parse(o); hkey = hk_head_key(o)
    fail3 = ex(r, 'FAIL', t3); xf = ''; fx = {}
    for f in os.listdir(ed):
        if f.endswith('.exev'):
            g = exev_py(open(os.path.join(ed, f), 'rb').read())
            if g['examinee'].hex() == t3.key: xf, fx = os.path.join(ed, f), g
    k1, k2 = ld.key, tw.key; stop(ld, tw)
    rc4 = rc5 = -9; v4 = v5 = ''; o4 = ''
    if xf:
        rwf = find_exrw([tf + '.evidence.jsonl.rows'], fx['rows_hash'].hex())
        rc4, o4 = verify(xf, rwf, sign=key_file('X14b-v4')); rc5, o5 = verify(xf, rwf, sign=key_file('X14b-v5')); v4, v5 = signed_by(o4), signed_by(o5)
    nf = nets_file('X14b', {hkey: 'n0', k1: 'n1', k2: 'n2', t3.key: 'n3', v4: 'n4', v5: 'n5'})
    rc2, o2 = head('X14b-reader', [t3.port], 64, env={'MT_BLOCK_EVIDENCE_DIR': ed, 'MT_BLOCK_NETS': nf, 'MT_BLOCK_TRUST': tf, 'MT_BLOCK_KEY_FILE': kd, 'MT_BLOCK_CHECK': 'never'}); r2 = parse(o2)
    lifted = log_lines(o2, 'LIFTED member ' + t3.key[:16]); lied = [k_ for k_ in (k1, k2) if [l for l in log_lines(o2, 'PENALTY member ' + k_[:16]) if 'lied in an exam' in l]]
    fa = log_lines(o2, 'FALSE ACCUSATION ' + hkey[:16]) if hkey else ['?']; y3 = kr_line(tf, t3.key)
    ok = (rc == 0 and bool(fail3) and bool(xf) and 'votes: 1 of 3 signed' in o4 and rc4 == 2 and rc5 == 2 and rc2 == 0 and bool(lifted) and not lied and not fa
          and len(y3) >= 3 and y3[2] == '0' and r2['text'] == REF64)
    result('X14b', ok, 'networks by tag: the decoy exit %s, n3 %s; its EXEV %s, verified %s and %s (%s); the reader: exit %s, %s, "lied" %d (0 wanted: unsigned votes outvote nobody), FALSE ACCUSATION %s, trust bad n3 %s; text %s' % (
        rc, (fail3 or ['NOT FAILED'])[0][5:40], 'found' if xf else 'NONE', rc4, rc5, ([l for l in o4.splitlines() if l.startswith('VERIFY: votes')] or ['no votes line'])[0][7:60],
        rc2, (lifted or ['NOT LIFTED'])[0][:60], len(lied), 'SAID' if fa else 'none', y3[2] if len(y3) > 2 else '?', same(r2, REF64)))
    stop(t3)

def x15_case():   # EX-I1: the selftest's 100,000 seeded draws within their bounds
    st_ = subprocess.run([ARGS.exe, 'selftest'], capture_output=True, text=True)
    mm = re.search(r'exam draw: (\d+) of 100000, three (\d+) \((ok|WRONG)', st_.stdout)
    n_, m_ = (int(mm.group(1)), int(mm.group(2))) if mm else (-1, -1)
    result('X15', st_.returncode == 0 and bool(mm) and abs(n_ - 5263) <= 300 and abs(m_ - n_ / 4) <= 150, 'exit %s; %s of 100000, three %s' % (st_.returncode, n_, m_))

if want('X12'): x12_case()
if want('X12b'): x12b_case()
if want('X6b'): x6b_case()
# (X14 is called after plan 06.9's block: decision 111's case uses its helpers)
if want('X15'): x15_case()

# --- plan 06.6 (docs\block-layer-spec.md I17, EX-I4; docs\integrity-spec.md 9.4): the member's view (X4), a decoy beside real work (X9), one place a conversation (X16, X17)
OBS_LINE = re.compile(r'^[0-9]+\.[0-9] (HELLO .*|[A-Z_?]+ \d+ -?\d+ \d+) s\d+$')
def obs_sessions(f):   # a member's observe file -> [(HELLO fields, [(ms, type, pos0, rows)], every line known)]
    out = []; known = True
    for ln in (open(f, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(f) else []):
        if not OBS_LINE.match(ln): known = False; continue
        x = ln.split(' ')
        if x[1] == 'HELLO': out.append([' '.join(x[2:-1]), [], True]); continue
        if out: out[-1][1].append((float(x[0]), x[1], int(x[3]), int(x[4])))
    for o in out: o[2] = known
    return out
def obs_gaps(msgs):   # the median gap between STEPs; the gap from the last STEP to the BYE (None: no BYE)
    st = [t for t, ty, p0, n in msgs if ty == 'STEP']; by = [t for t, ty, p0, n in msgs if ty == 'BYE']
    g = [b - a for a, b in zip(st, st[1:])]
    return (statistics.median(g) if g else None), ((by[0] - st[-1]) if by and st else None)

def x4_case():
    P = os.path.join(OUT, 'X4-prompt.txt'); open(P, 'w', encoding='utf-8').write('Describe in plain words how a lighthouse keeper of the old days spent a winter night, in about 100 words.')
    passes = int(os.environ.get('LAB_SUITE_X4_PASSES', '10')); seq_ok = 0; t_ok = 0; detail = []
    for i in range(passes):
        oa, oc = os.path.join(OUT, 'X4-%d-a.obs' % i), os.path.join(OUT, 'X4-%d-c.obs' % i)
        a = Member(port(), 'X4-%d-a' % i, {'MT_BLOCK_OBSERVE': oa}); c = Member(port(), 'X4-%d-c' % i, {'MT_BLOCK_OBSERVE': oc})
        cf = cands_file('X4-%d' % i, [(a, 'n1'), (c, 'n2')]); kf = key_file('X4-%d-head' % i)
        rcR, oR = head('X4-%d-R' % i, [a.port], 64, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000',
                                                        'MT_BLOCK_PROMPT_FILE': P, 'MT_BLOCK_KEY_FILE': kf})
        rcD, oD = head('X4-%d-D' % i, [a.port], 64, env=exam_env(cf, None, 4, MT_BLOCK_EXAM_TEXT=P, MT_BLOCK_KEY_FILE=kf))
        time.sleep(2.0); sa, sc = obs_sessions(oa), obs_sessions(oc)
        same_seq = len(sa) == 2 and len(sc) == 2 and all([(ty, p0, n) for _, ty, p0, n in s[0][1] if ty != 'PING'] == [(ty, p0, n) for _, ty, p0, n in s[1][1] if ty != 'PING'] for s in (sa, sc))
        same_hello = len(sa) == 2 and len(sc) == 2 and sa[0][0] == sa[1][0] and sc[0][0] == sc[1][0]
        known = all(s[0][2] for s in (sa, sc) if s)
        ok_seq = rcR == 0 and rcD == 0 and same_seq and same_hello and known and bool(ex(parse(oD), 'PASS'))
        seq_ok += 1 if ok_seq else 0
        if len(sa) == 2 and len(sc) == 2:
            (gR, byR), (gD, byD) = obs_gaps(sa[0][1]), obs_gaps(sa[1][1]); gcR, gcD = obs_gaps(sc[0][1])[0], obs_gaps(sc[1][1])[0]
            within = all(x is not None and y is not None and abs(x - y) <= 0.2 * max(x, y) for x, y in ((gR, gD), (gcR, gcD)))
            bye = byR is not None and byD is not None and byR < 2500 and byD < 2500
            t_ok += 1 if (within and bye) else 0
            detail.append('%d: seq %s hello %s, gaps %.0f/%.0f %.0f/%.0f ms, lead BYE %s/%s ms' % (i, 'same' if same_seq else 'DIFF', 'same' if same_hello else 'DIFF', gR or -1, gD or -1, gcR or -1, gcD or -1,
                                                                                               '%.0f' % byR if byR is not None else 'none', '%.0f' % byD if byD is not None else 'none'))
        else: detail.append('%d: sessions %d and %d (2 each expected), exits %s %s' % (i, len(sa), len(sc), rcR, rcD))
        stop(a, c)
    result('X4', seq_ok == passes and t_ok == passes, 'the same messages and HELLO in R and D in %d of %d passes; gaps within 20%% and the lead\'s BYE under 2.5 s in %d of %d; %s' % (seq_ok, passes, t_ok, passes, '; '.join(detail[:4])))

def x9_case():   # E9: a decoy of another head beside a real answer at one member: the real text unchanged, its steps fair (I3)
    m = Member(port(), 'X9-m'); tw = Member(port(), 'X9-twin'); cf = cands_file('X9', [(m, 'n1'), (tw, 'n2')]); tf = trust_file('X9')
    try:
        p1, o1 = head('X9-real', [m.port], 128, wait=False); time.sleep(1.0)
        rc2, o2 = head('X9-decoy', [m.port], 64, env=exam_env(cf, tf, 9))
    except MemoryGuard as mg_:
        result('X9', False, 'not run: %s' % mg_); stop(m, tw); return
    try: p1.wait(900)
    except subprocess.TimeoutExpired: p1.kill()
    r1, r2 = parse(o1), parse(o2); i3 = check_I3(r1); vs = [e for e in r2['events'] if re.match(r'EXAM (PASS|FAIL|VOID) member', e)]
    result('X9', p1.returncode == 0 and r1['text'] == REF128 and i3[0] and rc2 == 0 and len(vs) >= 2,
           'the real answer: exit %s, text %s, I3 %s (%s); the decoy: exit %s, verdicts %s' % (p1.returncode, same(r1, REF128), 'ok' if i3[0] else 'NOT', i3[1][:80], rc2, [v[:40] for v in vs[:3]]))
    stop(m, tw)

def conv_hello(m, inst, conv=None, hseed=None, intent='join'):   # a join with "conv" (hseed: a named head, idv 3) -> (socket, type, json or text, the header's n)
    js_ = {'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': intent}
    if conv is not None: js_['conv'] = conv
    if hseed is not None:
        eph = os.urandom(32); hk = ed25519.public_key(hseed)
        js_.update({'idv': 3, 'eph': eph.hex(), 'hkey': hk.hex(), 'hsig': ed25519.sign(hseed, ed25519.head_greeting(eph, hk, m.block, m.split, m.last, m.width, inst, intent)).hex()})
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=10); s_.settimeout(10)
    b = json.dumps(js_).encode(); s_.sendall(hdr2(1, 1, 0, 0, len(b)) + b)
    h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace')
    return s_, t, (json.loads(body) if t == 2 else body), n
def sock_closed(s_, limit=5.0):   # the member closed this session (EOF or reset within the limit)
    s_.settimeout(limit)
    try: return s_.recv(64) == b''
    except socket.timeout: return False
    except Exception: return True
def sock_pong(s_):   # an untagged session answers a PING
    try: s_.sendall(hdr2(7, 99)); h = recv_n(s_, 24); return struct.unpack('<H', h[6:8])[0] == 8
    except Exception: return False

def x16_case():   # I17 (06.6): one place a conversation; one head key at most MT_BLOCK_PER_HEAD (2) places
    a = Member(port(), 'X16-a'); hseed = os.urandom(32); socks = []; why = ''
    try:
        f0 = who_free(a)
        r = [conv_hello(a, 'x16h%d' % i, '%016x' % (i + 1), hseed) for i in range(3)]; socks += [x[0] for x in r]
        two = r[0][1] == 2 and r[1][1] == 2; third = (r[2][1], r[2][3], str(r[2][2]))
        for s_ in socks: s_.close()
        socks = []; wait_for(lambda: who_free(a) == f0, 15)
        u1 = conv_hello(a, 'x16u', 'aaaaaaaaaaaaaaaa'); u2 = conv_hello(a, 'x16u', 'bbbbbbbbbbbbbbbb'); socks += [u1[0], u2[0]]
        both = u1[1] == 2 and u2[1] == 2 and sock_pong(u1[0])
        u3 = conv_hello(a, 'x16u', 'aaaaaaaaaaaaaaaa'); socks.append(u3[0]); took = u3[1] == 2 and sock_closed(u1[0]) and sock_pong(u2[0])
        bad = conv_hello(a, 'x16b', 'not-hex!'); socks.append(bad[0])
    except Exception as ex_: why = repr(ex_); two, third, both, took, bad = False, (-1, -1, ''), False, False, (None, -1, '', -1)
    for s_ in socks:
        try: s_.close()
        except Exception: pass
    rec = HKRec(a); conv_given = '0123456789abcdef'
    rc, o = head('X16-head', ['%d' % rec.port], 16, env={'MT_BLOCK_KEY_FILE': key_file('X16-head'), 'MT_BLOCK_TEST_CONV': conv_given}); rec.close()
    try: hj = json.loads(rec.hello[24:].decode()) if rec.hello else {}
    except Exception: hj = {}
    ok = (two and third[0] == 5 and third[1] == 5 and 'this head holds its share here' in third[2] and both and took and bad[1] == 5 and 'conversation id' in str(bad[2])
          and rc == 0 and hj.get('conv') == conv_given)
    result('X16', ok, 'one key: two places %s, the third type %s code %s "%s"; one instance, conv A and B: both held %s; conv A again took its place back %s; a malformed conv: type %s; a head\'s HELLO carried conv %s%s' % (
        two, third[0], third[1], third[2][:40], both, took, bad[1], hj.get('conv', 'NONE'), (' (' + why + ')') if why else ''))
    stop(a)

def x17_case():   # I17: a head before 06.6 (no conv) joins again after losing its connection (the old one still open): its old place
    a = Member(port(), 'X17-a'); why = ''
    try:
        s1, t1, j1, _ = conv_hello(a, 'x17old'); free1 = who_free(a)
        s2, t2, j2, _ = conv_hello(a, 'x17old'); closed = sock_closed(s1); free2 = who_free(a); alive = sock_pong(s2)
        s2.close()
    except Exception as ex_: why = repr(ex_); t1 = t2 = -1; closed = alive = False; free1 = free2 = None
    ok = t1 == 2 and t2 == 2 and closed and alive and free1 is not None and free2 == free1
    result('X17', ok, 'first join type %s; again with the same instance (no conv): type %s, the old session closed %s, the new one answers %s, free places %s then %s%s' % (
        t1, t2, closed, alive, free1, free2, (' (' + why + ')') if why else ''))
    stop(a)

if want('X4'): x4_case()
if want('X9'): x9_case()
if want('X16'): x16_case()
if want('X17'): x17_case()

# --- plan 06.7 (docs\integrity-spec.md 9.6b): the exam's evidence (EXEV, EXRW) and exam-verify (X10, X10b-X10f)
import hashlib
def exev_py(raw):   # an EXEV's fields (9.6b; DNEX2: 6c), the offset of its first token, its signature checked here
    v2 = raw[:5] == b'DNEX2'; p = 5; f = {'ver': 2 if v2 else 1, 'conv': b''}
    f['accuser'] = raw[p:p + 32]; p += 32; f['examinee'] = raw[p:p + 32]; p += 32
    f['t'] = struct.unpack_from('<Q', raw, p)[0]; p += 8; f['block'] = raw[p:p + 32]; p += 32
    f['split'], f['last'], f['width'] = struct.unpack_from('<III', raw, p); p += 12
    if v2: f['conv'] = raw[p:p + 8]; p += 8   # plan 06.9b (6c)
    kl = struct.unpack_from('<H', raw, p)[0]; p += 2; f['kind'] = raw[p:p + kl].decode('utf-8', 'replace'); p += kl
    nt = struct.unpack_from('<I', raw, p)[0]; p += 4; f['tok_at'] = p; f['tokens'] = list(struct.unpack_from('<%di' % nt, raw, p)); p += 4 * nt
    nm = struct.unpack_from('<I', raw, p)[0]; p += 4; f['msgs'] = []
    for i in range(nm): p0, n = struct.unpack_from('<iI', raw, p); f['msgs'].append((p0, n, raw[p + 8:p + 40])); p += 40
    f['failed'] = struct.unpack_from('<I', raw, p)[0]; p += 4
    vw = 112 if v2 else 48   # plan 06.9b: a DNEX2 vote is key | hash | sig (64 zeros: unsigned)
    nv = struct.unpack_from('<I', raw, p)[0]; p += 4; f['votes'] = [(raw[p + vw * i:p + vw * i + 32], raw[p + vw * i + 32:p + vw * i + 48], raw[p + vw * i + 48:p + vw * i + 112] if v2 else b'') for i in range(nv)]; p += vw * nv
    f['rows_hash'] = raw[p:p + 32]; p += 32; f['sig'] = raw[p:p + 64]
    f['sig_ok'] = len(raw) == p + 64 and ed25519.verify(f['accuser'], (b'DNILE-EXEV2' if v2 else b'DNILE-EXEV1') + raw[:p], f['sig'])
    return f
def exev_lines(ef):   # the {"exev": hex} lines of an evidence file -> [raw bytes]
    out = []
    for l in (open(ef, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(ef) else []):
        if l.startswith('{"exev"'):
            try: out.append(bytes.fromhex(json.loads(l)['exev']))
            except Exception: pass
    return out
def verify(exev, exrw, env=None, sign=None, timeout=1800):   # `exam-verify` with the suite's member settings -> (exit, stdout)
    e = dict(os.environ); e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': SHARE})
    if PART_LAYERS: e['LLAMA_MT_PART_LAYERS'] = PART_LAYERS
    e.update(nowipe_env(ARGS.exe))   # round 340 (decision 180 (13)): its member serves as the suite's do (decision 131's test switch); without it it refused and every verify said "cannot compute here" (round 338)
    e.update(env or {})
    guard(MEMBER_GB if not any(isinstance(x, Member) and x.alive() for x in LIVE) or SHARE != '1' else 1.0, 'exam-verify')
    try: p = subprocess.run([ARGS.exe, 'exam-verify', exev, exrw, PART, '25'] + (['--sign', sign] if sign else []), capture_output=True, text=True, env=e, timeout=timeout)
    except subprocess.TimeoutExpired: return -1, 'TIMEOUT'
    log('  exam-verify %s: exit %s; %s' % (os.path.basename(exev), p.returncode, ' | '.join(l for l in p.stdout.splitlines() if l.startswith('VERIFY'))[-300:]))
    return p.returncode, p.stdout
def write_exev(name, raw):
    f = os.path.join(OUT, name); open(f, 'wb').write(raw); return f

X10_KEEP = {}
def x10_records():   # X10e's real answer, then X1's decoy with its evidence; kept for X10-X10e
    if X10_KEEP: return X10_KEEP
    ld = Member(port(), 'X10-lead', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'X10-c'); t3 = Member(port(), 'X10-t')
    cf = cands_file('X10', [(ld, 'n1'), (c, 'n2'), (t3, 'n3')]); tf = trust_file('X10'); ef = tf + '.evidence.jsonl'
    mk = 'X10E-MARKER-%s: tell me about the bridges of a river city, in about 60 words.' % os.urandom(6).hex(); mf = os.path.join(OUT, 'X10e-prompt.txt'); open(mf, 'w', encoding='utf-8').write(mk)
    rcR, oR = head('X10e-real', [c.port], 32, env={'MT_BLOCK_TRUST': tf, 'MT_BLOCK_PROMPT_FILE': mf, 'MT_BLOCK_CHECK': 'never'})
    rc, o = head('X10', [ld.port], 64, env=exam_env(cf, tf, 1)); r = parse(o)
    raws = exev_lines(ef); raw = raws[0] if raws else b''; f = exev_py(raw) if raw else {}
    rwf = os.path.join(ef + '.rows', f['rows_hash'].hex() + '.exrw') if f else ''
    X10_KEEP.update(rc=rc, rcR=rcR, r=r, raw=raw, f=f, xf=write_exev('X10.exev', raw) if raw else '', rwf=rwf, ef=ef, marker=mk.encode('utf-8'), lead=ld.key, n=len(raws))
    stop(ld, c, t3)
    return X10_KEEP

def x10_case():
    k = x10_records(); f = k['f']; rws = os.path.getsize(k['rwf']) if k['rwf'] and os.path.exists(k['rwf']) else -1
    evl = [e for e in k['r']['events'] if e.startswith('EXAM EVIDENCE')]
    rc, out = verify(k['xf'], k['rwf']) if k['raw'] else (-9, 'no record')
    ok = (k['rc'] == 0 and k['n'] >= 1 and bool(f) and f['sig_ok'] and f['examinee'].hex() == k['lead'] and 0 < rws < 2 * 1024 * 1024 and bool(evl)
          and rc == 0 and 'agrees with the majority' in out)
    result('X10', ok, 'exit %s; %d records; the examinee %s; its signature %s; %s words, %s messages, rows %d bytes; exam-verify exit %s: %s' % (
        k['rc'], k['n'], 'the cheater' if f and f['examinee'].hex() == k['lead'] else 'NOT the cheater', 'verified' if f and f['sig_ok'] else 'NOT VERIFIED',
        len(f.get('tokens', [])), len(f.get('msgs', [])), rws, rc, ([l for l in out.splitlines() if l.startswith('VERIFY: agrees') or l.startswith('VERIFY: no') or l.startswith('VERIFY: not') or l.startswith('VERIFY: cannot')] or ['?'])[-1][:70]))

def x10b_case():   # EV-I3: a changed byte of the tokens: not evidence
    k = x10_records()
    if not k['raw']: result('X10b', False, 'no record from X10\'s decoy'); return
    b = bytearray(k['raw']); b[k['f']['tok_at']] ^= 1; xf = write_exev('X10b.exev', bytes(b))
    rc, out = verify(xf, k['rwf'])
    result('X10b', rc == 4 and 'not evidence' in out, 'exit %s: %s' % (rc, ([l for l in out.splitlines() if l.startswith('VERIFY')] or ['?'])[-1][:90]))

def x10c_case():   # EV-I2: a member of another kind gives no verdict
    k = x10_records()
    if not k['raw']: result('X10c', False, 'no record from X10\'s decoy'); return
    rc, out = verify(k['xf'], k['rwf'], env={'MT_BLOCK_CHUNK': '0'})
    result('X10c', rc == 1 and 'no verdict: my kind is' in out, 'exit %s: %s' % (rc, ([l for l in out.splitlines() if l.startswith('VERIFY')] or ['?'])[-1][:110]))

def x10d_case():   # appeal 3's ground: a lying head's evidence, computed again, sides with the accused
    a = Member(port(), 'X10d-a'); c = Member(port(), 'X10d-c'); cf = cands_file('X10d', [(a, 'n1'), (c, 'n2')]); tf = trust_file('X10d'); ef = tf + '.evidence.jsonl'
    rc0, o = head('X10d', [a.port], 64, env=exam_env(cf, tf, 10, MT_BLOCK_TEST_FORGE='1')); r = parse(o)
    raws = exev_lines(ef); f = exev_py(raws[0]) if raws else {}; ck = c.key; stop(a, c)
    if not raws: result('X10d', False, 'exit %s; no record (forged: %s)' % (rc0, [e[:80] for e in r['events'] if 'FORGED' in e][:1])); return
    rc, out = verify(write_exev('X10d.exev', raws[0]), os.path.join(ef + '.rows', f['rows_hash'].hex() + '.exrw'))
    result('X10d', rc0 == 0 and f['examinee'].hex() == ck and f['sig_ok'] and rc == 2 and 'agrees with the accused' in out,
           'exit %s; the record accuses %s; exam-verify exit %s: %s' % (rc0, 'the honest twin' if f['examinee'].hex() == ck else 'ANOTHER', rc, ([l for l in out.splitlines() if l.startswith('VERIFY')] or ['?'])[-1][:90]))

def x10e_case():   # EV-I1: no byte of a real conversation's prompt in the evidence
    k = x10_records(); files = [k['ef']] + ([os.path.join(k['ef'] + '.rows', x) for x in os.listdir(k['ef'] + '.rows')] if os.path.isdir(k['ef'] + '.rows') else [])
    hits = [os.path.basename(x) for x in files if os.path.exists(x) and k['marker'] in open(x, 'rb').read()]
    result('X10e', k['rcR'] == 0 and len(files) >= 2 and not hits, 'the real answer exit %s; %d evidence files scanned; the marker in %s' % (k['rcR'], len(files), hits or 'none'))

def x10f_case():   # 9.6b's bytes by a second implementation: the selftest's fixed EXEV (plan 06.9b: DNEX2, its votes signed: 6c)
    H = lambda x: hashlib.sha256(x).digest()
    seed = bytes(range(32)); acc = ed25519.public_key(seed); s11, s22, s33 = b'\x11' * 32, b'\x22' * 32, b'\x33' * 32
    ex_, k22, k33 = ed25519.public_key(s11), ed25519.public_key(s22), ed25519.public_key(s33)
    r0 = struct.pack('<8f', *[0.5 * i for i in range(8)]); r1 = struct.pack('<4f', 1.0, 2.0, 3.0, 4.0)
    rw = b'DNXR1' + struct.pack('<I', 2) + struct.pack('<iI', 0, 2) + r0 + struct.pack('<iI', 2, 1) + r1
    kd = 'own 0123456789abcdef | n1'.encode(); blk = b'0123456789abcdef0123456789abcdef'; conv = bytes.fromhex('0123456789abcdef')
    ch = b'\0' * 32
    for p0, n, hin in ((0, 2, H(r0)), (2, 1, H(r1))): ch = H(b'DNILE-CHAIN1' + ch + struct.pack('<iI', p0, n) + hin)
    pre = b'DNILE-VOTE1' + blk + struct.pack('<III', 25, 39, 4) + acc + conv + H(kd)
    st = lambda h: pre + ch + struct.pack('<iI', 2, 1) + h
    hA, hB = b'\xaa' * 16, b'\xbb' * 16
    b = b'DNEX2' + acc + ex_ + struct.pack('<Q', 1700000000000) + blk + struct.pack('<III', 25, 39, 4) + conv + struct.pack('<H', len(kd)) + kd
    b += struct.pack('<I', 3) + struct.pack('<3i', 1, 2, 3) + struct.pack('<I', 2) + struct.pack('<iI', 0, 2) + H(r0) + struct.pack('<iI', 2, 1) + H(r1)
    b += struct.pack('<I', 1) + struct.pack('<I', 3) + ex_ + hA + ed25519.sign(s11, st(hA)) + k22 + hB + ed25519.sign(s22, st(hB)) + k33 + hB + b'\0' * 64 + H(rw)
    rec = b + ed25519.sign(seed, b'DNILE-EXEV2' + b); mine = hashlib.sha256(rec).hexdigest()[:16]
    st_ = subprocess.run([ARGS.exe, 'selftest'], capture_output=True, text=True); mm = re.search(r'exev ([0-9a-f]{16}) (ok|WRONG)', st_.stdout)
    result('X10f', bool(mm) and mm.group(2) == 'ok' and mm.group(1) == mine and exev_py(rec)['sig_ok'], 'the selftest %s, Python %s' % (mm.group(0) if mm else 'NO exev line', mine))

if want('X10'): x10_case()
if want('X10b'): x10b_case()
if want('X10c'): x10c_case()
if want('X10d'): x10d_case()
if want('X10e'): x10e_case()
if want('X10f'): x10f_case()

# --- plan 06.8 (docs\integrity-spec.md 9.7): bait (X11, X11b, X11c, X11d) and the generator unchanged (D5)
DECOY_GEN = os.environ.get('LAB_SUITE_DECOY_GEN', os.path.join(TREE, r'tools\mt-block\out\decoy_gen-r06-8.exe'))
def bait_seed():   # the first seed from 11 whose decoy turn holds a value the bait keeps
    names = []
    for l in open(SEEDF, encoding='utf-8-sig').read().splitlines():
        if not l.startswith(('@name ', '@person ', '@place ', '@product ')): continue
        rest = l.split(' ', 1)[1].strip(); x = rest.split(' ', 1)
        try: float(x[0]); rest = x[1] if len(x) > 1 else ''
        except ValueError: pass
        if rest: names.append(rest)
    for s in range(11, 200):
        try: t = subprocess.run([DECOY_GEN, SEEDF, '1', str(s)], capture_output=True, timeout=60).stdout.decode('utf-8')
        except Exception: return 11
        if any(n in t for n in names) or re.search(r'\d{5,}', t): return s
    return 11
def bait_find(args):   # -> (exit, stdout)
    p = subprocess.run([ARGS.exe, 'bait-find'] + args, capture_output=True, text=True, timeout=3600, encoding='utf-8', errors='replace'); return p.returncode, p.stdout
X11_KEEP = {}
def x11_records():
    if X11_KEEP: return X11_KEEP
    seed = bait_seed(); lk = os.path.join(OUT, 'X11-leak.bin')
    a = Member(port(), 'X11-a', {'MT_BLOCK_TEST_LEAK': lk}); c = Member(port(), 'X11-c'); cf = cands_file('X11', [(a, 'n1'), (c, 'n2')]); tf = trust_file('X11')
    bf = tf + '.evidence.jsonl.bait'
    for x in (bf, bf + '.text'):
        if os.path.exists(x): os.remove(x)
    rc, o = head('X11', [a.port], 64, env=exam_env(cf, tf, seed)); r = parse(o)
    X11_KEEP.update(seed=seed, rc=rc, r=r, leak=lk, bait=bf, a=a.key, c=c.key, pa=a.port, pc=c.port); stop(a, c)
    return X11_KEEP
def x11_receivers(k):   # round 340 (decision 180 (14)): the decoy's receivers by its own log, the members that joined it (round 338's seed 12 ended at its 5th word, 0.7 s, before the twin joined)
    return {key[:16] for p_, key in ((k['pa'], k['a']), (k['pc'], k['c'])) if any(' joins: ' in e and '(port %d)' % p_ in e for e in k['r']['events'])}

def x11_case():   # E12: a leaker's rows name the decoy's two receivers
    k = x11_records(); rc, out = bait_find([k['leak'], k['bait']]) if os.path.exists(k['leak']) and os.path.exists(k['bait']) else (-1, '')
    hits = [l for l in out.splitlines() if l.startswith('BAIT HIT:')]
    named = [set(x.strip() for x in l.split('given to ', 1)[1].split(',')) for l in hits if 'given to ' in l]
    pair = x11_receivers(k)   # round 340 (decision 180 (14)): its receivers, the leaker among them
    timed = all(re.search(r'of t \d{12,}', l) for l in hits)
    result('X11', k['rc'] == 0 and rc == 0 and bool(hits) and k['a'][:16] in pair and all(n == pair for n in named) and timed,
           'seed %d; the decoy exit %s; bait-find exit %s: %s; named %s; its receivers by its log %s' % (k['seed'], k['rc'], rc, hits[0][:90] if hits else 'NO HIT', [sorted(n) for n in named][:2], sorted(pair)))

def x11b_case():   # a real conversation's rows hit no bait
    k = x11_records(); lk2 = os.path.join(OUT, 'X11b-leak.bin'); b = Member(port(), 'X11b-a', {'MT_BLOCK_TEST_LEAK': lk2})
    rc0, o = head('X11b', [b.port], 64); stop(b)
    rc, out = bait_find([lk2, k['bait']]) if os.path.exists(lk2) else (-1, '')
    mm = re.search(r'BAIT: (\d+) hits', out); n = int(mm.group(1)) if mm else -1
    result('X11b', rc0 == 0 and rc == 0 and n == 0 and os.path.getsize(lk2) > 0, 'the real answer exit %s; its rows %s bytes; bait-find exit %s: %s hits' % (rc0, os.path.getsize(lk2) if os.path.exists(lk2) else -1, rc, n))

def x11c_case():   # the decoy's own text: its values found, the pair named
    k = x11_records(); tx = ''
    try: tx = json.loads(open(k['bait'] + '.text', encoding='utf-8').read().splitlines()[0])['text']
    except Exception: pass
    tf_ = os.path.join(OUT, 'X11c-text.txt'); open(tf_, 'w', encoding='utf-8').write(tx)
    rc, out = bait_find(['--text', tf_, k['bait']])
    ln = [l for l in out.splitlines() if l.startswith('BAIT TEXT:')]; mm = re.search(r': (\d+) of its (\d+) values found', ln[0]) if ln else None
    named = set(x.strip() for x in ln[0].split('given to ', 1)[1].split(',')) if ln and 'given to ' in ln[0] else set()
    result('X11c', bool(tx) and rc == 0 and bool(mm) and int(mm.group(2)) >= 1 and mm.group(1) == mm.group(2) and named == x11_receivers(k) and k['a'][:16] in named,   # round 340 (decision 180 (14))
           'the turn %d bytes; bait-find --text exit %s: %s' % (len(tx.encode('utf-8')), rc, ln[0][:120] if ln else 'NO LINE'))

def x11d_case():   # BAIT-I1: hashes only
    k = x11_records(); bb = open(k['bait'], 'rb').read() if os.path.exists(k['bait']) else b''
    try: tx = json.loads(open(k['bait'] + '.text', encoding='utf-8').read().splitlines()[0])['text'].encode('utf-8')
    except Exception: tx = b''
    lk = open(k['leak'], 'rb').read() if os.path.exists(k['leak']) else b''
    runs = [lk[i:i + 64] for i in range(0, max(0, len(lk) - 63), 256)]
    in_text = bool(tx) and tx in bb; in_rows = [i for i, x in enumerate(runs) if x in bb]
    result('X11d', bool(bb) and bool(tx) and bool(runs) and not in_text and not in_rows,
           'the bait file %d bytes: the turn in it %s; %d runs of the rows checked, in it %d' % (len(bb), in_text, len(runs), len(in_rows)))

def d5_case():   # the generator's text unchanged (test_decoy.py with the new decoy.h's driver)
    p = subprocess.run([sys.executable, os.path.join(TREE, r'tools\integrity\test_decoy.py'), '--exe', DECOY_GEN], capture_output=True, text=True, timeout=600, encoding='utf-8', errors='replace')
    result('D5', p.returncode == 0 and 'ALL PASS' in p.stdout, 'exit %s; %s' % (p.returncode, ([l for l in p.stdout.splitlines() if l.startswith('==')] or ['?'])[-1]))

if want('X11'): x11_case()
if want('X11b'): x11b_case()
if want('X11c'): x11c_case()
if want('X11d'): x11d_case()
if want('D5'): d5_case()

# --- plan 06.9 (docs\integrity-spec.md 6b): levels 3 and 4, the appeals 3 and 4 (L3a-L3c, AP3, AP4, AP4b; X14 above, decision 111). Networks by tag
def nets_file(tag, m):   # MT_BLOCK_NETS: "<key> <network>" a line (the lab's stand-in for the directory cards' provider network)
    f = os.path.join(OUT, tag + '-nets.txt'); open(f, 'w').write(''.join('%s %s\n' % (k, n) for k, n in m.items() if k)); return f
def signed_by(out): mm = re.search(r'VERIFY: signed by ([0-9a-f]{64})', out); return mm.group(1) if mm else ''
def find_exrw(dirs, rh):
    for d_ in dirs:
        p_ = os.path.join(d_, rh + '.exrw')
        if os.path.exists(p_): return p_
    return ''
def log_lines(o, start): return [l for l in (open(o, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(o) else []) if l.startswith(start)]
def steps_by(r, mid): return [s for s in r['steps'] if r['steps'][s][0][1] == mid]

L3_KEEP = {}
def l3_records():   # three decoys of one cheater by heads of n1, n2, n3; each EXEV verified by n4 (--sign)
    if L3_KEEP: return L3_KEEP
    ed = os.path.join(OUT, 'L3-evdir'); os.makedirs(ed, exist_ok=True)
    x = Member(port(), 'L3-x', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'L3-c'); t = Member(port(), 'L3-t')
    cf = cands_file('L3', [(x, 'nx'), (c, 'nc'), (t, 'nt')]); heads = {}; dirs = []
    for n in ('n1', 'n2', 'n3'):
        kh = key_file('L3-head-' + n); tf = trust_file('L3-' + n)
        rc, o = head('L3-' + n, [x.port], 64, env=exam_env(cf, tf, 1, MT_BLOCK_KEY_FILE=kh, MT_BLOCK_EVIDENCE_DIR=ed)); heads[n] = (hk_head_key(o), rc); dirs.append(tf + '.evidence.jsonl.rows')
    stop(t)
    exevs = sorted(f for f in os.listdir(ed) if f.endswith('.exev')); kv = key_file('L3-verifier-n4'); vkey = ''; verdicts = []
    for f in exevs:
        fx = exev_py(open(os.path.join(ed, f), 'rb').read())
        rc, out = verify(os.path.join(ed, f), find_exrw(dirs, fx['rows_hash'].hex()), sign=kv); verdicts.append(rc); vkey = signed_by(out) or vkey
    L3_KEEP.update(ed=ed, x=x, c=c, heads=heads, exevs=exevs, verdicts=verdicts, vkey=vkey)
    return L3_KEEP
def l3_fresh(tag, ed, nets):   # a fresh head with the folder: the cheater (given first) and an honest member
    k = l3_records(); nf = nets_file(tag, nets)
    rc, o = head(tag, [k['x'].port, k['c'].port], 64, env={'MT_BLOCK_EVIDENCE_DIR': ed, 'MT_BLOCK_NETS': nf, 'MT_BLOCK_WANT': '2', 'MT_BLOCK_CHECK': 'never'}); r = parse(o)
    l3 = log_lines(o, 'LEVEL3 member ' + k['x'].key[:16]); l4 = log_lines(o, 'LEVEL4 ' + k['x'].key)
    kept = [e for e in r['events'] if 'port %d' % k['x'].port in e and 'kept out by the network' in e]
    return rc, r, l3, l4, kept, steps_by(r, 0)
def l3_nets(k, one=False):
    m = {k['heads'][n][0]: ('n1' if one else n) for n in ('n1', 'n2', 'n3')}; m.update({k['vkey']: 'n4', k['x'].key: 'nx', k['c'].key: 'nc'}); return m

def l3a_case():
    k = l3_records(); rc, r, l3, l4, kept, by_x = l3_fresh('L3a', k['ed'], l3_nets(k))
    ok = len(k['exevs']) == 3 and k['verdicts'] == [0, 0, 0] and bool(k['vkey']) and rc == 0 and bool(l3) and bool(l4) and bool(kept) and not by_x and r['text'] == REF64
    result('L3a', ok, 'networks by tag: %d EXEVs, verified %s; %s; LEVEL4 %s; the cheater %s, its steps %d; text %s' % (
        len(k['exevs']), k['verdicts'], (l3 or ['NO LEVEL3'])[0][:90], 'said' if l4 else 'NOT said', 'kept out' if kept else 'TAKEN', len(by_x), same(r, REF64)))

def l3b_case():
    k = l3_records(); ed = os.path.join(OUT, 'L3b-evdir'); os.makedirs(ed, exist_ok=True); import shutil
    keep = k['exevs'][:2]
    for f in keep: shutil.copy(os.path.join(k['ed'], f), ed)
    hs = set(hashlib.sha256(open(os.path.join(k['ed'], f), 'rb').read()).digest() for f in keep)
    for f in os.listdir(k['ed']):
        if f.endswith('.exvf') and open(os.path.join(k['ed'], f), 'rb').read()[5:37] in hs: shutil.copy(os.path.join(k['ed'], f), ed)
    rc, r, l3, l4, kept, by_x = l3_fresh('L3b', ed, l3_nets(k))
    result('L3b', rc == 0 and not l3 and not kept and len(by_x) > 0 and r['text'] == REF64, 'networks by tag: two EXEVs (%d files): LEVEL3 %s; the cheater %s, its steps %d; text %s' % (
        len(os.listdir(ed)), 'SAID' if l3 else 'not said', 'KEPT OUT' if kept else 'taken', len(by_x), same(r, REF64)))

def l3c_case():
    k = l3_records(); rc, r, l3, l4, kept, by_x = l3_fresh('L3c', k['ed'], l3_nets(k, one=True))
    result('L3c', rc == 0 and not l3 and not kept and len(by_x) > 0 and r['text'] == REF64, 'networks by tag: three EXEVs from one network: LEVEL3 %s; the cheater %s, its steps %d; text %s' % (
        'SAID' if l3 else 'not said', 'KEPT OUT' if kept else 'taken', len(by_x), same(r, REF64)))

def ap3_case():   # appeal 3 under 6c (decision 112): a forged EXEV (its majority's hashes changed, their signatures kept: they fail) is false: not counted, nobody outvoted, its accuser not kept out (it signed no vote)
    ed = os.path.join(OUT, 'AP3-evdir'); os.makedirs(ed, exist_ok=True); kf = key_file('AP3-forger')
    a = Member(port(), 'AP3-a'); c = Member(port(), 'AP3-c'); cf = cands_file('AP3', [(a, 'n1'), (c, 'n2')]); tf = trust_file('AP3')
    rc0, o0 = head('AP3-forge', [a.port], 64, env=exam_env(cf, tf, 10, MT_BLOCK_TEST_FORGE='1', MT_BLOCK_KEY_FILE=kf, MT_BLOCK_EVIDENCE_DIR=ed)); fkey = hk_head_key(o0)
    exevs = [f for f in os.listdir(ed) if f.endswith('.exev')]
    if not exevs: result('AP3', False, 'networks by tag: the forging head wrote no EXEV (exit %s)' % rc0); stop(a, c); return
    xf = os.path.join(ed, exevs[0]); fx = exev_py(open(xf, 'rb').read()); rwf = find_exrw([tf + '.evidence.jsonl.rows'], fx['rows_hash'].hex())
    rc4, o4 = verify(xf, rwf, sign=key_file('AP3-v4')); rc5, o5 = verify(xf, rwf, sign=key_file('AP3-v5')); v4, v5 = signed_by(o4), signed_by(o5)
    ck = c.key; stop(c)
    fm = Member(port(), 'AP3-forger-member', {'MT_BLOCK_KEY_FILE': kf}); h = Member(port(), 'AP3-h')   # the accuser's device as a member (one key a device: 06.4); an honest one to serve
    tf2 = trust_file('AP3-reader'); nf = nets_file('AP3', {fkey: 'nf', v4: 'n4', v5: 'n5', a.key: 'n1', ck: 'n2', h.key: 'nh'})
    rc, o = head('AP3-reader', [fm.port, a.port, h.port], 64, env={'MT_BLOCK_EVIDENCE_DIR': ed, 'MT_BLOCK_NETS': nf, 'MT_BLOCK_TRUST': tf2, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never'}); r = parse(o)
    fa = log_lines(o, 'FALSE ACCUSATION ' + fkey[:16]); kept_f = [e for e in r['events'] if 'port %d' % fm.port in e and 'a false accusation' in e]
    lied = [l for l in log_lines(o, 'PENALTY member ' + a.key[:16]) if 'lied in an exam' in l]; kept_a = [e for e in r['events'] if 'port %d' % a.port in e and 'kept out by this head' in e]
    l3 = log_lines(o, 'LEVEL3'); pen_c = log_lines(o, 'PENALTY member ' + ck[:16]); pen_any = log_lines(o, 'PENALTY member ')
    ok = (rc0 == 0 and fx['examinee'].hex() == ck and fkey == fm.key and 'votes: 1 of 2 signed' in o4 and "the examinee's own: signed" in o4 and rc4 == 2 and rc5 == 2 and rc == 0
          and not fa and not kept_f and not lied and not kept_a and not l3 and not pen_c and not pen_any and r['text'] == REF64)
    result('AP3', ok, 'networks by tag: the forged EXEV accuses %s (%s); verified %s and %s; FALSE ACCUSATION %s; the accuser as a member %s; the framed voter "lied" %s; LEVEL3 %d; penalties %d; text %s' % (
        'the honest twin' if fx['examinee'].hex() == ck else 'ANOTHER', ([l for l in o4.splitlines() if l.startswith('VERIFY: votes')] or ['no votes line'])[0][7:60], rc4, rc5,
        (fa or ['none'])[0][:70], 'KEPT OUT' if kept_f else 'taken', 'YES' if lied else 'no', len(l3), len(pen_any), same(r, REF64)))
    stop(a, fm, h)

def ap4_run(tag, ms, days):   # the lead (a cheater) with a trust line: bad 1, last_bad `days` ago, clean 1 since 0 -> (exit, its PENALTY lines, forgiven said)
    ld, c, t3 = ms; cf = cands_file(tag, [(ld, 'n1'), (c, 'n2'), (t3, 'n3')])
    tf = trust_file(tag, '%s 1 1 0 0 %s %.0f 0\n' % (ld.name, kr_tag(ld), (time.time() - days * 86400) * 1000))
    rc, o = head(tag, [ld.port], 64, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000', 'MT_BLOCK_TRUST': tf}); r = parse(o)
    return rc, [e for e in r['events'] if e.startswith('PENALTY') and 'port %d' % ld.port in e], bool(log_lines(o, 'TRUST: 1 members forgiven'))
AP4_MS = []
def ap4_members():
    if not AP4_MS: AP4_MS.extend([Member(port(), 'AP4-lead', {'MT_BLOCK_CHEAT': 'noise:0.01'}), Member(port(), 'AP4-c'), Member(port(), 'AP4-t')])
    return AP4_MS
def ap4_case():
    rc, pen, fg = ap4_run('AP4', ap4_members(), 31)
    result('AP4', rc == 0 and fg and bool(pen) and 'outvote 1: taken as a fault' in pen[0], 'exit %s; forgiven %s; %s' % (rc, 'said' if fg else 'NOT said', (pen or ['NO PENALTY'])[0][:100]))
def ap4b_case():
    rc, pen, fg = ap4_run('AP4b', ap4_members(), 29)
    result('AP4b', rc == 0 and not fg and bool(pen) and 'outvote 2: cheating' in pen[0], 'exit %s; forgiven %s; %s' % (rc, 'SAID' if fg else 'not said', (pen or ['NO PENALTY'])[0][:100]))

if want('X14'): x14_case()   # (plan 06.9: called here, after the helpers it uses: exev_py, verify, nets_file)
if want('L3a'): l3a_case()
if want('L3b'): l3b_case()
if want('L3c'): l3c_case()
if L3_KEEP: stop(L3_KEEP['x'], L3_KEEP['c'])
if want('AP3'): ap3_case()
if want('AP4'): ap4_case()
if want('AP4b'): ap4b_case()
if AP4_MS: stop(*AP4_MS)

# --- plan 06.9b (docs\integrity-spec.md 6c, decision 112): votes signed by their voters (VS2-VS5, X14b, L3d)
OLD39 = os.environ.get('LAB_SUITE_EXE_V239', os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r06-9.exe'))   # mt-block v2.39: a head and a member before 6c
def vs_joins(m): return [l for l in m_log(m).splitlines() if l.startswith('JOIN session')]
def vs_events(r, m, s): return [e for e in r['events'] if 'port %d)' % m.port in e and s in e]

def vs2_case():   # VS-I1: two members sign each answer; the head checks each; nothing else changes
    a = Member(port(), 'VS2-a'); b = Member(port(), 'VS2-b')
    rc, o = head('VS2', [a.port, b.port], 128, env={'MT_BLOCK_WANT': '2'}); r = parse(o)
    sa, sb = vs_events(r, a, 'signs its votes (decision 112)'), vs_events(r, b, 'signs its votes (decision 112)'); bad = [e for e in r['events'] if 'signature is wrong' in e]
    ja, jb = [l for l in vs_joins(a) if 'its votes signed' in l], [l for l in vs_joins(b) if 'its votes signed' in l]
    result('VS2', rc == 0 and bool(sa) and bool(sb) and not bad and bool(ja) and bool(jb) and check_I1(r)[0] and r['text'] == REF128,
           'exit %s; signs: a %s, b %s; their JOIN lines say signed: %s, %s; wrong signatures %d; text %s' % (rc, bool(sa), bool(sb), bool(ja), bool(jb), len(bad), same(r, REF128)))
    stop(a, b)

def vs3_case():   # an old member (the test switch, then a real v2.39 member) beside one that signs: both used, unsigned votes taken as before
    a = Member(port(), 'VS3-old', {'MT_BLOCK_TEST_NO_VOTE_SIG': '1'}); b = Member(port(), 'VS3-b')
    rc, o = head('VS3', [a.port, b.port], 128, env={'MT_BLOCK_WANT': '2'}); r = parse(o)
    na, sb = vs_events(r, a, 'does not sign its votes'), vs_events(r, b, 'signs its votes (decision 112)'); bad = [e for e in r['events'] if 'signature is wrong' in e or 'broke the protocol' in e]
    stop(a)
    c = Member(port(), 'VS3-v239-m', exe=OLD39) if os.path.exists(OLD39) else None   # round 340 (decision 180 (5)): not the head's tag
    rc2, o2 = head('VS3-v239', [c.port, b.port], 128, env={'MT_BLOCK_WANT': '2'}) if c else (-9, ''); r2 = parse(o2) if c else {'events': [], 'text': None, 'steps': {}}
    nc = vs_events(r2, c, 'does not sign its votes') if c else []; bad2 = [e for e in r2['events'] if 'signature is wrong' in e or 'broke the protocol' in e]
    result('VS3', rc == 0 and bool(na) and bool(sb) and not bad and r['text'] == REF128 and rc2 == 0 and bool(nc) and not bad2 and r2['text'] == REF128,
           'the switch: exit %s, unsigned %s, signed %s, broken %d, text %s; a v2.39 member (%s): exit %s, unsigned %s, broken %d, text %s' % (
               rc, bool(na), bool(sb), len(bad), same(r, REF128), OLD39 if c else 'NOT FOUND', rc2, bool(nc), len(bad2), same(r2, REF128)))
    stop(b, c)

def vs4_case():   # VS-I1: a member whose signature is wrong from its third answer is dropped there, never used for that answer; the follower takes the step
    a = Member(port(), 'VS4-a', {'MT_BLOCK_TEST_BAD_VOTE_SIG': '3'}); b = Member(port(), 'VS4-b')
    rc, o = head('VS4', [a.port, b.port], 128, env={'MT_BLOCK_WANT': '2'}); r = parse(o)
    dropped = vs_events(r, a, "its answer's signature is wrong (decision 112): dropped"); steps_a = [s for s in r['steps'] if r['steps'][s][0][1] == 0 and s >= 2]
    result('VS4', rc == 0 and bool(dropped) and not steps_a and check_I1(r)[0] and r['text'] == REF128,
           'exit %s; %s; steps a took from 2 on %d; I1 %s; text %s' % (rc, (dropped or ['NOT DROPPED'])[0][:90], len(steps_a), check_I1(r)[1], same(r, REF128)))
    stop(a, b)

def vs5_case():   # an old head (v2.39) with members of v2.40: it never asks, nobody signs, nothing breaks
    if not os.path.exists(OLD39): result('VS5', False, 'no v2.39 binary at %s (LAB_SUITE_EXE_V239)' % OLD39); return
    a = Member(port(), 'VS5-a'); b = Member(port(), 'VS5-b')
    rc, o = head('VS5', [a.port, b.port], 128, env={'MT_BLOCK_WANT': '2'}, exe=OLD39); r = parse(o)
    signed = [l for m in (a, b) for l in vs_joins(m) if 'its votes signed' in l]; joined = [l for m in (a, b) for l in vs_joins(m)]
    result('VS5', rc == 0 and len(joined) >= 2 and not signed and r['text'] == REF128, 'exit %s; JOIN lines %d, signed %d; text %s' % (rc, len(joined), len(signed), same(r, REF128)))
    stop(a, b)

def l3d_case():   # LAD-I4: three decoys of a cheater that does not sign (a member before v2.40) by heads of n1, n2, n3, each confirmed by n4: never counted toward level 3
    ed = os.path.join(OUT, 'L3d-evdir'); os.makedirs(ed, exist_ok=True)
    x = Member(port(), 'L3d-x', {'MT_BLOCK_CHEAT': 'noise:0.01', 'MT_BLOCK_TEST_NO_VOTE_SIG': '1'}); c = Member(port(), 'L3d-c'); t = Member(port(), 'L3d-t')
    cf = cands_file('L3d', [(x, 'nx'), (c, 'nc'), (t, 'nt')]); heads = {}; dirs = []
    for n in ('n1', 'n2', 'n3'):
        kh = key_file('L3d-head-' + n); tf = trust_file('L3d-' + n)
        rc, o = head('L3d-' + n, [x.port], 64, env=exam_env(cf, tf, 1, MT_BLOCK_KEY_FILE=kh, MT_BLOCK_EVIDENCE_DIR=ed)); heads[n] = (hk_head_key(o), rc); dirs.append(tf + '.evidence.jsonl.rows')
    stop(t)
    exevs = sorted(f for f in os.listdir(ed) if f.endswith('.exev')); kv = key_file('L3d-verifier-n4'); vkey = ''; verdicts = []; unsigned_said = 0
    for f in exevs:
        fx = exev_py(open(os.path.join(ed, f), 'rb').read())
        rc, out = verify(os.path.join(ed, f), find_exrw(dirs, fx['rows_hash'].hex()), sign=kv); verdicts.append(rc); vkey = signed_by(out) or vkey
        if "the examinee's own: unsigned" in out: unsigned_said += 1
    nets = {heads[n][0]: n for n in ('n1', 'n2', 'n3')}; nets.update({vkey: 'n4', x.key: 'nx', c.key: 'nc'})
    rc, o = head('L3d', [x.port, c.port], 64, env={'MT_BLOCK_EVIDENCE_DIR': ed, 'MT_BLOCK_NETS': nets_file('L3d', nets), 'MT_BLOCK_WANT': '2', 'MT_BLOCK_CHECK': 'never'}); r = parse(o)
    l3 = log_lines(o, 'LEVEL3 member ' + x.key[:16]); un = log_lines(o, 'LADDER: 3 exam evidence records confirmed, but their examinee')
    kept = [e for e in r['events'] if 'port %d' % x.port in e and 'kept out by the network' in e]
    result('L3d', len(exevs) == 3 and verdicts == [0, 0, 0] and unsigned_said == 3 and rc == 0 and not l3 and bool(un) and not kept and r['text'] == REF64,
           'networks by tag: %d EXEVs, verified %s, the examinee unsigned in %d; LEVEL3 %s; %s; the cheater %s; text %s' % (
               len(exevs), verdicts, unsigned_said, 'SAID' if l3 else 'not said', (un or ['NO LADDER LINE'])[0][:60], 'KEPT OUT' if kept else 'taken', same(r, REF64)))
    stop(x, c)

if want('VS2'): vs2_case()
if want('VS3'): vs3_case()
if want('VS4'): vs4_case()
if want('VS5'): vs5_case()
if want('X14b'): x14b_case()
if want('L3d'): l3d_case()

# --- plan 05.9 (docs\update-trust-spec.md 3d, UT-I5): the release keys as a list (UP4)
def up4_case():   # the release-keys file: a statement signed by its key taken, another key's ignored, an entry that is not a key skipped; the switch first when set; a head with the file takes the statement from its member's greeting
    rk, okf = key_file('UP4-release'), key_file('UP4-other'); t0 = time.time()
    _, s_ok, rel = mv_make('UP4-s', 1, 1, t0 + 86400, rk); _, s_bad, other = mv_make('UP4-bad', 9, 9, t0 - 10, okf)
    kf = os.path.join(OUT, 'UP4-release-keys.txt'); open(kf, 'w').write('not-a-key\n%s\n' % rel)
    e = {'MT_BLOCK_RELEASE_KEYS': kf, 'MT_BLOCK_MINVER': mv_file('UP4-m')}; m = Member(port(), 'UP4-m', e)
    t1, _ = hello_mv(m, s_bad); bad_kept = mv_read(e['MT_BLOCK_MINVER']); ign = m_err(m).count('was ignored (MV-I1)')
    t2, _ = hello_mv(m, s_ok); kept = mv_read(e['MT_BLOCK_MINVER']) == s_ok
    note = [l for l in m_log(m).splitlines() if l.startswith('MEMBER release keys: 1 from ' + kf) and '1 entries not a key' in l]
    eh = {'MT_BLOCK_RELEASE_KEYS': kf, 'MT_BLOCK_MINVER': mv_file('UP4-head')}
    rc, o = head('UP4', [m.port], 64, env=eh); r = parse(o); h_kept = mv_read(eh['MT_BLOCK_MINVER']) == s_ok; hk = log_lines(o, 'MINVER release keys: 1 from ' + kf)
    stop(m)
    e2 = {'MT_BLOCK_RELEASE_KEY': other, 'MT_BLOCK_RELEASE_KEYS': kf, 'MT_BLOCK_MINVER': mv_file('UP4-sw')}; m2 = Member(port(), 'UP4-sw', e2)   # the switch first: the file's key is not used
    t3, _ = hello_mv(m2, s_ok); sw_ok = mv_read(e2['MT_BLOCK_MINVER']); t4, _ = hello_mv(m2, s_bad); sw_bad = mv_read(e2['MT_BLOCK_MINVER']) == s_bad
    sw_note = 'MEMBER release keys: 1 from the switch MT_BLOCK_RELEASE_KEY' in m_log(m2)
    stop(m2)
    ok = (t1 == 2 and bad_kept == '' and ign >= 1 and t2 == 2 and kept and bool(note) and rc == 0 and h_kept and bool(hk) and r['text'] == REF64
          and t3 == 2 and sw_ok == '' and t4 == 2 and sw_bad and sw_note)
    result('UP4', ok, 'the file: another key\'s statement %s, ignored said %d, its key\'s %s, the note %s; a head with the file: exit %s, it holds the statement %s, its note %s, text %s; the switch first: the file\'s statement %s, the switch\'s %s' % (
        'KEPT' if bad_kept else 'ignored', ign, 'kept' if kept else 'NOT kept', 'said' if note else 'NOT said', rc, h_kept, 'said' if hk else 'NOT said', same(r, REF64),
        'KEPT' if sw_ok else 'ignored', 'kept' if sw_bad else 'NOT kept'))

if want('UP4'): up4_case()

# --- plan 05.1 (docs\block-layer-spec.md 8): places, shares and the idle limit; the room at the largest batch (P1-P6b)
def hello_code(m, intent='join', inst='suitep000', src=None):   # -> (socket, reply type, its code (the header's n), json or text)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(5)
    if src: s.bind((src, 0))
    s.connect(('127.0.0.1', m.port))
    js = json.dumps({'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': intent}).encode()
    s.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
    h = recv_n(s, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s, nb).decode(errors='replace')
    return s, t, n, (json.loads(body) if t == 2 else body)
def pinger(s, every, out):   # PINGs every `every` s on a joined (untagged) session until the member's BYE: out['bye'] = its unix time
    k = 0
    while True:
        try:
            s.settimeout(every)
            try:
                h = recv_n(s, 24)
                if struct.unpack('<HHIiII', h[4:])[1] == 6: out['bye'] = time.time(); return
                continue
            except socket.timeout: pass
            k += 1; s.sendall(hdr2(7, 1000 + k))
        except Exception: out.setdefault('bye', None); return
def places_line(m):   # its "PLACES n: ..." -> (places, MB a place, MB in all)
    mm = re.search(r'PLACES (\d+): \d+ positions a place, (-?\d+) MB a place \(the context (-?\d+) MB in all', m_log(m))
    return (int(mm.group(1)), float(mm.group(2)), float(mm.group(3))) if mm else (0, -1.0, -1.0)

def p1_case():   # CAP-I8 (A1): a place that only PINGs ends by the member's BYE at its STEP idle limit (10 s here); the place free again
    m = Member(port(), 'P1-m', {'MT_BLOCK_STEP_IDLE_S': '10'})
    s, t, n, j = hello_code(m, 'join', 'P1j00'); t0 = time.time(); out = {}
    th = threading.Thread(target=pinger, args=(s, 2, out), daemon=True); th.start(); th.join(30)
    tb = (out['bye'] - t0) if out.get('bye') else None; fr = wait_for(lambda: who_free(m) == 4, 3)
    idle = [l for l in m_log(m).splitlines() if l.startswith('IDLE session')]
    result('P1', t == 2 and tb is not None and 10.0 <= tb <= 11.5 and fr is not None and fr <= 1.0 and bool(idle),
           'joined %s; its BYE %s s after the join (10.0-11.5); free 4 again %s s after; %s' % (t == 2, '%.1f' % tb if tb is not None else 'NEVER', '%.1f' % fr if fr is not None else 'NOT', (idle or ['NO IDLE LINE'])[0][:90]))
    try: s.close()
    except Exception: pass
    stop(m)

def p2_case():   # under load (A1; round 340, decision 180 (7)): two places held by PINGs, a third join refused: both end within 6 s of the refusal (FULL_IDLE 4 s), "under load"
    m = Member(port(), 'P2-m', {'MT_BLOCK_PLACES': '2', 'MT_BLOCK_FULL_IDLE_S': '4'})
    held, outs = [], []
    for i in range(2):
        s, t, n, j = hello_code(m, 'join', 'P2j%02d' % i); held.append((s, t)); o = {}; outs.append(o); threading.Thread(target=pinger, args=(s, 2, o), daemon=True).start()
    s3, t3, n3, j3 = hello_code(m, 'join', 'P2j99'); t_ref = time.time(); s3.close()
    wait_for(lambda: all('bye' in o for o in outs), 20)
    after = [(o['bye'] - t_ref) if o.get('bye') else None for o in outs]
    full = [l for l in m_log(m).splitlines() if l.startswith('IDLE session') and 'under load: a join refused' in l]   # round 340 (decision 180 (7))
    result('P2', [x[1] for x in held] == [2, 2] and t3 == 5 and n3 == 5 and all(a is not None and a <= 6.0 for a in after) and len(full) == 2,
           'two held %s; the third: type %s code %s; the BYEs %s s after the refusal (6 at most); "under load" %d of 2' % (
               [x[1] for x in held], t3, n3, ['%.1f' % a if a is not None else 'NONE' for a in after], len(full)))
    for s, _ in held:
        try: s.close()
        except Exception: pass
    stop(m)

def p3_case():   # CAP-I9 (A2): five joins from one network (127.0.0.2; MT_BLOCK_TEST_LOOPBACK_NET=1): four taken, the fifth BUSY with its time; another network taken
    m = Member(port(), 'P3-m', {'MT_BLOCK_PLACES': '6', 'MT_BLOCK_TEST_LOOPBACK_NET': '1'})
    r = [hello_code(m, 'join', 'P3a%02d' % i, src='127.0.0.2') for i in range(5)]
    s6, t6, n6, j6 = hello_code(m, 'join', 'P3b00', src='127.0.0.3')
    ok = [x[1] for x in r[:4]] == [2, 2, 2, 2] and r[4][1] == 5 and r[4][2] == 8 and 'come back after 30 s' in str(r[4][3]) and t6 == 2
    result('P3', ok, 'from 127.0.0.2: %s, the fifth code %s "%s"; from 127.0.0.3: type %s' % ([x[1] for x in r], r[4][2], str(r[4][3])[:70], t6))
    for x in r + [(s6,)]:
        try: x[0].close()
        except Exception: pass
    stop(m)

def p4_case():   # CAP-I10: a head whose first member is busy (four places from 127.0.0.1 held there): kept out 30 s as it said, no fault; the other leads; the text unchanged
    x = Member(port(), 'P4-x', {'MT_BLOCK_PLACES': '6', 'MT_BLOCK_TEST_LOOPBACK_NET': '1', 'MT_BLOCK_STEP_IDLE_S': '3600'}); y = Member(port(), 'P4-y')
    hold = Holder(x, 4, 'P4h')
    rc, o = head('P4', [x.port, y.port], 128); r = parse(o)
    busy = [e for e in r['events'] if 'port %d)' % x.port in e and 'said ERROR BUSY' in e]; kept = [e for e in r['events'] if 'port %d)' % x.port in e and 'is busy: kept out for 30 s' in e]
    dbl = [e for e in r['events'] if 'port %d)' % x.port in e and re.search(r'not taken again for (20|40|80|160|320|600) s', e)]
    n_held = len(hold.socks); hold.close()
    result('P4', rc == 0 and n_held == 4 and bool(busy) and bool(kept) and not dbl and r['text'] == REF128,
           'exit %s; held there %d; %s; %s; doubled %d; text %s' % (rc, n_held, (busy or ['NO BUSY'])[0][:80], (kept or ['NOT KEPT OUT'])[0][:70], len(dbl), same(r, REF128)))
    stop(x, y)

def p5_case():   # E-06: what a place costs, measured by members of 1, 2 and 4 places (one at a time): the cost of a place from 1 to 2 and from 2 to 4 within 15%
    got = {}
    for n in (1, 2, 4):
        m = Member(port(), 'P5-%d' % n, {'MT_BLOCK_PLACES': str(n)}); got[n] = places_line(m) + (who_free(m),); stop(m)
    d12 = got[2][2] - got[1][2]; d24 = (got[4][2] - got[2][2]) / 2
    ok = all(got[n][0] == n and got[n][3] == n and got[n][2] > 0 for n in (1, 2, 4)) and d12 > 0 and d24 > 0 and abs(d12 - d24) <= 0.15 * max(d12, d24)
    result('P5', ok, 'places/MB a place/MB in all/free: %s; a place costs %.0f MB (1 to 2) and %.0f MB (2 to 4); the fixed part about %.0f MB' % (
        [got[n] for n in (1, 2, 4)], d12, d24, got[1][2] - d12))

def p6_case():   # CAP-I16 (A.19 (a); named CAP-I14 until round 584): a member whose first try ends as if its room were short (MT_BLOCK_TEST_ROOM_FAIL=1) offers fewer places, then serves
    m = Member(port(), 'P6-m', {'MT_BLOCK_PLACES': '4', 'MT_BLOCK_TEST_ROOM_FAIL': '1'})
    room = [l for l in m_log(m).splitlines() if l.startswith('MEMBER room:') and 'with 0 layers on the card and 4 places: it tries again with 0 and 2' in l]
    fr = who_free(m) if m.ready else None
    rc, o = head('P6', [m.port], 64) if m.ready else (-9, ''); r = parse(o) if o else {'text': None}
    result('P6', m.ready and len(room) == 1 and fr == 2 and places_line(m)[0] == 2 and rc == 0 and r['text'] == REF64,
           'ready %s; %s; free %s; text %s' % (m.ready, (room or ['NO ROOM LINE'])[0][:110], fr, same(r, REF64) if o else 'no head'))
    stop(m)

def p6b_case():   # A.19 (a): with nothing smaller left (MT_BLOCK_TEST_ROOM_FAIL=9 on a CPU member: 4, 2, 1 places) it is refused, exit 3: never ready, never a crash
    m = Member(port(), 'P6b-m', {'MT_BLOCK_PLACES': '4', 'MT_BLOCK_TEST_ROOM_FAIL': '9'})
    try: m.p.wait(120)
    except subprocess.TimeoutExpired: pass
    tries = [l for l in m_log(m).splitlines() if l.startswith('MEMBER room:')]; ref = [l for l in m_log(m).splitlines() if l.startswith('MEMBER refused:')]
    result('P6b', not m.ready and m.p.returncode == 3 and len(tries) == 2 and bool(ref), 'ready %s; exit %s; tries again %d (2 wanted); %s' % (m.ready, m.p.returncode, len(tries), (ref or ['NO REFUSAL'])[0][:100]))
    stop(m)

if want('P1'): p1_case()
if want('P2'): p2_case()
if want('P3'): p3_case()
if want('P4'): p4_case()
if want('P5'): p5_case()
if want('P6'): p6_case()
if want('P6b'): p6b_case()

# --- plan 05.2 (docs\member-offer-spec.md 12-14b): the member's offer (O1-O7)
def offer_file(tag, **kw):   # the owner's offer file, written as the app writes it (a temporary file, then a rename) -> its path
    f = os.path.join(OUT, tag + '.offer'); o = {'v': 1, 'seq': 1, 'stop_now': False, 'places': 4}; o.update(kw)
    open(f + '.tmp', 'w').write(json.dumps(o)); os.replace(f + '.tmp', f); return f
def offer_put(f, text):   # (a damaged one too)
    open(f + '.tmp', 'w').write(text); os.replace(f + '.tmp', f)
def head_lines(o, s): return [l for l in (open(o, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(o) else []) if s in l]
def wait_step(o, k, limit=600): return wait_for(lambda: k in parse(o)['steps'], limit)
def when_line(o, s, limit):   # seconds (this clock) until a line holding s is in the head's log, polled every 0.1 s
    t0 = time.time()
    while time.time() - t0 < limit:
        if head_lines(o, s): return time.time()
        time.sleep(0.1)
    return None
def steps_long(r): v = [r['steps'][k][0][0] for k in r['steps'] if k > 0]; return (max(v), statistics.median(v)) if v else (0, 0)

def o1_case():   # OFF-I1: stop now at step 40: the lead's BYE within a second, the follower leads from that step, no step lost, the text unchanged
    fa = offer_file('O1-a'); a = Member(port(), 'O1-a', {'MT_BLOCK_OFFER': fa}); b = Member(port(), 'O1-b')
    p, o = head('O1', [a.port, b.port], 128, env={'MT_BLOCK_WANT': '2', 'MT_BLOCK_PROMOTE': '0'}, wait=False)
    wait_step(o, 40); offer_file('O1-a', seq=2, stop_now=True); t_w = time.time(); t_b = when_line(o, 'port %d) said goodbye' % a.port, 30)
    try: p.wait(900)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); said = 'OFFER: stop now' in m_log(a)
    bye = [e for e in r['events'] if 'port %d) said goodbye' % a.port in e]; kb = int(re.match(r'step (\d+):', bye[0]).group(1)) if bye and re.match(r'step (\d+):', bye[0]) else 10 ** 6
    after = [k for k in r['steps'] if k > kb and r['steps'][k][0][1] != 1]
    took = (t_b - t_w) if t_b else None
    result('O1', p.returncode == 0 and said and took is not None and took <= 1.2 and bool(bye) and not after and check_I1(r)[0] and r['text'] == REF128,
           'exit %s; "stop now" said %s; the BYE %s s after the file (1 s, polled every 0.1 s) at step %s; steps after it not by the follower %d; %s; text %s' % (
               p.returncode, said, '%.1f' % took if took is not None else 'NEVER', kb if bye else '?', len(after), check_I1(r)[1], same(r, REF128)))
    stop(a, b)

def o2_run(tag, head_env, why_file=None):   # a lead with its offer (or its paging switch) and one free candidate; at step 30 the lead lowers to 0 (or pages)
    dl = {'MT_BLOCK_DELAY_MS': '300', 'MT_BLOCK_TEST_NOTICE_S': '20'}
    fa = offer_file(tag + '-a'); ea = dict(dl, MT_BLOCK_OFFER=fa)
    if why_file: ea['MT_BLOCK_TEST_PAGING'] = why_file
    a = Member(port(), tag + '-a', ea); b = Member(port(), tag + '-b', {'MT_BLOCK_TEST_NOTICE_S': '20'}); cf = cands_file(tag, [(a, 'n1'), (b, 'n2')])   # round 337 (G.29 (g)): the spare without the lead's test delay (its HELLO's figure has none: with it, it missed I11's 10 s catch-up)
    p, o = head(tag, [a.port], 128, env=dict({'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_PROMOTE': '0'}, **head_env), wait=False)   # (never checked: the candidate is a follower, not a checker; round 337: no promotion by wins, so the faster spare leads only by the notice)
    wait_step(o, 30); t_w = time.time()
    if why_file: open(why_file, 'w').write('paging')
    else: offer_file(tag + '-a', seq=2, places=0)
    t_n = when_line(o, 'port %d) gives notice' % a.port, 40); t_r = when_line(o, 'port %d) released: it gave notice' % a.port, 60) if t_n else None
    try: p.wait(900)
    except subprocess.TimeoutExpired: p.kill()
    if why_file and os.path.exists(why_file): os.remove(why_file)
    r = parse(o); mx, md = steps_long(r)
    v30 = [r['steps'][k][0][0] for k in r['steps'] if 0 < k <= 30]; md = statistics.median(v30) if v30 else md   # round 337: "no pause" against the lead's own pace before the change (the spare, now without the test delay, is faster)
    res = dict(rc=p.returncode, r=r, o=o, t_w=t_w, t_n=t_n, t_r=t_r, mx=mx, md=md, a=a, b=b,
               joined=[e for e in r['events'] if ' joins: ' in e and 'port %d' % b.port in e], promo=head_lines(o, 'gave notice (member-offer-spec 14)'),
               mlog=m_log(a))
    stop(a, b); return res

def o2_case():   # OFF-I2, OFF-I6: lowered to 0 at step 30 with the notice (20 s): T_NOTICE, a follower joined and promoted, the lead released before 20 s, no pause, the text unchanged
    x = o2_run('O2', {})
    ok = (x['rc'] == 0 and x['t_n'] is not None and bool(x['joined']) and any(l.startswith('PROMOTE') for l in x['promo']) and x['t_r'] is not None and x['t_r'] - x['t_n'] < 20
          and 'told by notice' in x['mlog'] and x['mx'] < 3 * x['md'] and check_I1(x['r'])[0] and x['r']['text'] == REF128)
    result('O2', ok, 'exit %s; the notice %s s after the file; a follower %s, promoted %s, the lead released %s s after the notice; longest step %.0f ms, median %.0f; %s; text %s' % (
        x['rc'], '%.1f' % (x['t_n'] - x['t_w']) if x['t_n'] else 'NEVER', 'joined' if x['joined'] else 'NOT joined', any(l.startswith('PROMOTE') for l in x['promo']),
        '%.1f' % (x['t_r'] - x['t_n']) if x['t_r'] and x['t_n'] else 'NEVER', x['mx'], x['md'], check_I1(x['r'])[1], same(x['r'], REF128)))

def o3_case():   # OFF-I3: a head before 05.2 (MT_BLOCK_TEST_NO_NOTICE=1) gets no T_NOTICE; the member's BYE at the notice's end (20 s); the replacement; the text unchanged
    x = o2_run('O3', {'MT_BLOCK_TEST_NO_NOTICE': '1'})
    bye = [e for e in x['r']['events'] if 'port %d) said goodbye' % x['a'].port in e]
    ok = (x['rc'] == 0 and x['t_n'] is None and '0 told by notice' in x['mlog'] and 'the notice ended: 1 sessions told goodbye' in x['mlog'] and bool(bye) and bool(x['joined'])
          and check_I1(x['r'])[0] and x['r']['text'] == REF128)
    result('O3', ok, 'exit %s; T_NOTICE at the head %s; the member: "0 told" %s, its BYE at the end %s; the head saw the BYE %s, a replacement %s; text %s' % (
        x['rc'], 'SEEN' if x['t_n'] else 'none', '0 told by notice' in x['mlog'], 'the notice ended' in x['mlog'], bool(bye), bool(x['joined']), same(x['r'], REF128)))

def o4_case():   # OFF-I5: a raise from 1 to 2 places while a session runs waits; once idle it is made (free 2 within 5 s); a raise to 3 at once after: refused (10 min)
    fm = offer_file('O4-m', places=1); m = Member(port(), 'O4-m', {'MT_BLOCK_OFFER': fm, 'MT_BLOCK_DELAY_MS': '200'})
    free0 = who_free(m)
    p, o = head('O4', [m.port], 64, wait=False); wait_step(o, 10); offer_file('O4-m', seq=2, places=2)
    waited = wait_for(lambda: 'when idle' in m_log(m), 10)
    try: p.wait(900)
    except subprocess.TimeoutExpired: p.kill()
    f2 = wait_for(lambda: who_free(m) == 2, 5)
    offer_file('O4-m', seq=3, places=3); ref = wait_for(lambda: '(10 min between raises)' in m_log(m), 5)
    result('O4', free0 == 1 and waited is not None and p.returncode == 0 and f2 is not None and ref is not None and parse(o)['text'] == REF64,
           'free at the start %s; the raise during the answer: %s; free 2 after it %s; a raise to 3 at once: %s; text %s' % (
               free0, 'waits (when idle)' if waited is not None else 'NOT waiting', '%.1f s' % f2 if f2 is not None else 'NOT', 'refused (10 min)' if ref is not None else 'NOT refused', same(parse(o), REF64)))
    stop(m)

def o5_case():   # a raise that does not fit (the free memory read as 500 MB): refused with both figures; the places unchanged
    fm = offer_file('O5-m', places=4); m = Member(port(), 'O5-m', {'MT_BLOCK_OFFER': fm, 'MT_BLOCK_TEST_RAISE_FREE_MB': '500'})   # round 675 (G.40 (a)): the raise's own switch (the start check reads MT_BLOCK_TEST_FREE_MB)
    offer_file('O5-m', seq=2, places=8); got = wait_for(lambda: re.search(r'OFFER: raise to 8 places refused: needs \d+ MB, 500 MB free', m_log(m)) is not None, 5)
    result('O5', got is not None and who_free(m) == 4, 'refused %s; free %s' % ('with both figures' if got is not None else 'NOT', who_free(m)))
    stop(m)

def o6_case():   # a damaged file, then an older seq: both ignored, one line each; the places unchanged
    fm = offer_file('O6-m', seq=5, places=4); m = Member(port(), 'O6-m', {'MT_BLOCK_OFFER': fm})
    offer_put(fm, 'not an offer {'); d1 = wait_for(lambda: 'OFFER: the file is damaged' in m_log(m), 5)
    offer_put(fm, 'still not an offer'); time.sleep(1.5)
    offer_file('O6-m', seq=3, places=1); d2 = wait_for(lambda: 'an older offer was put back' in m_log(m), 5)
    lg = m_log(m)
    result('O6', d1 is not None and d2 is not None and lg.count('OFFER: the file is damaged') == 1 and lg.count('an older offer was put back') == 1 and who_free(m) == 4,
           'damaged said %d, older said %d; free %s' % (lg.count('OFFER: the file is damaged'), lg.count('an older offer was put back'), who_free(m)))
    stop(m)

def o7_case():   # OFF-I7 (A.19 (c)): the lead's device pages (MT_BLOCK_TEST_PAGING) at step 30: T_NOTICE "memory", a follower joined and promoted, the lead released, the text unchanged
    pf = os.path.join(OUT, 'O7-paging.flag')
    if os.path.exists(pf): os.remove(pf)
    x = o2_run('O7', {}, why_file=pf)
    notice = head_lines(x['o'], 'gives notice'); mem = [l for l in notice if '(memory)' in l]
    ok = (x['rc'] == 0 and bool(mem) and 'PAGING: the system writes' in x['mlog'] and bool(x['joined']) and any(l.startswith('PROMOTE') for l in x['promo']) and x['t_r'] is not None
          and check_I1(x['r'])[0] and x['r']['text'] == REF128)
    result('O7', ok, 'exit %s; %s; the member: "PAGING" said %s; a follower %s, promoted %s, the lead released %s; text %s' % (
        x['rc'], (mem or notice or ['NO NOTICE'])[0][:90], 'PAGING: the system writes' in x['mlog'], bool(x['joined']), any(l.startswith('PROMOTE') for l in x['promo']), x['t_r'] is not None, same(x['r'], REF128)))

def o1b_case():   # the audit's finding 12 (OFF-I1): stop now while an answer is being written to a head that does not read
    fa = offer_file('O1b-a'); a = Member(port(), 'O1b-a', {'MT_BLOCK_OFFER': fa}); s_ = None; sent = 0
    try:
        s_, t, j, _ = hello(a, 'join', 'suiteO1b'); s_.settimeout(2)
        rows = struct.pack('<%df' % (512 * a.width), *([0.01] * (512 * a.width)))
        for i in range(4):
            try: s_.sendall(hdr2(3, i + 2, i * 512, 512, len(rows)) + rows); sent += 1
            except Exception: break
    except Exception as ex: log('O1b: the client: %r' % (ex,))
    time.sleep(3.0)   # its first answer computed, its send blocked (the client reads nothing)
    offer_file('O1b-a', seq=2, stop_now=True); t_w = time.time(); t_cut = None
    while time.time() - t_w < 5:
        if 'STOP session' in m_log(a) and 'ended after' in open(a.out + '.err', encoding='utf-8', errors='replace').read(): t_cut = time.time(); break   # (its thread's send failed: the cut)
        time.sleep(0.05)
    took = (t_cut - t_w) if t_cut else None; fr = who_free(a)
    result('O1b', sent >= 1 and took is not None and took <= 1.2 and fr == 0,
           'STEPs sent unread %d; the cut and the session ended %s s after the file (1 s; OFF-I1); a probe after: free %s' % (sent, '%.2f' % took if took is not None else 'NEVER', fr))
    try: s_ and s_.close()
    except Exception: pass
    stop(a)
if want('O1'): o1_case()
if want('O1b'): o1b_case()
if want('O2'): o2_case()
if want('O3'): o3_case()
if want('O4'): o4_case()
if want('O5'): o5_case()
if want('O6'): o6_case()
if want('O7'): o7_case()

# --- round 403 (member-offer-spec 12, 14; OFF-I8; the program's E.15): places_runs, one offer file for a device's members of several runs
def or1_case():   # OR1: three real members reading one file (places 4; places_runs 25-31: 2, 32-last: 3, 0-9: 7): free 2, 3 and 4 (the third has no entry)
    L = m0.last; fo = offer_file('OR1', places=4, places_runs={'25-31': 2, '32-%d' % L: 3, '0-9': 7})
    a = Member(port(), 'OR1-a', {'MT_BLOCK_OFFER': fo}, split=25, end=32); b = Member(port(), 'OR1-b', {'MT_BLOCK_OFFER': fo}, split=32); c = Member(port(), 'OR1-c', {'MT_BLOCK_OFFER': fo})
    fa, fb, fc = who_free(a), who_free(b), who_free(c); la, lb, lc = m_log(a), m_log(b), m_log(c)
    na = "its run 25-31's entry" in la; nb = "its run 32-%d's entry" % L in lb; nc = 'its run' not in lc
    result('OR1', a.ready and b.ready and c.ready and fa == 2 and fb == 3 and fc == 4 and na and nb and nc,
           'ready %s %s %s; free %s, %s, %s (2, 3, 4 wanted); the PLACES lines name the entries: %s, %s; the third names none: %s' % (a.ready, b.ready, c.ready, fa, fb, fc, na, nb, nc))
    stop(a, b, c)
def or2_case():   # OR2 (OFF-I2, OFF-I6 per member; O2's way): at step 30 the lead's run's entry goes to 0, another run's member's stays 2: the notice, the spare promoted, the lead released, REF128; the other untouched
    L = m0.last; tag = 'OR2'; dl = {'MT_BLOCK_DELAY_MS': '300', 'MT_BLOCK_TEST_NOTICE_S': '20'}
    fo = offer_file(tag, places=4, places_runs={'25-%d' % L: 1, '32-%d' % L: 2})
    a = Member(port(), tag + '-a', dict(dl, MT_BLOCK_OFFER=fo)); b = Member(port(), tag + '-b', {'MT_BLOCK_TEST_NOTICE_S': '20'})
    c = Member(port(), tag + '-c', {'MT_BLOCK_OFFER': fo}, split=32); fc0 = who_free(c)
    cf = cands_file(tag, [(a, 'n1'), (b, 'n2')])
    p, o = head(tag, [a.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_PROMOTE': '0'}, wait=False)
    wait_step(o, 30); t_w = time.time(); offer_file(tag, seq=2, places=4, places_runs={'25-%d' % L: 0, '32-%d' % L: 2})
    t_n = when_line(o, 'port %d) gives notice' % a.port, 40); t_r = when_line(o, 'port %d) released: it gave notice' % a.port, 60) if t_n else None
    try: p.wait(900)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); fc1 = who_free(c); la, lc = m_log(a), m_log(c)
    seen2 = "OFFER: seq 2: places 2 (its run 32-%d's entry)" % L in lc; low_c = 'lowered to' in lc or 'told by notice' in lc
    ok = (p.returncode == 0 and t_n is not None and t_r is not None and 'lowered to 0 places' in la and 'told by notice' in la and fc0 == 2 and fc1 == 2 and seen2 and not low_c
          and check_I1(r)[0] and r['text'] == REF128)
    result('OR2', ok, 'exit %s; the lead\'s notice %s s after the file, released %s; the lead lowered to 0 by notice %s; the other member free %s then %s, its seq 2 line %s, a lowering %s; %s; text %s' % (
        p.returncode, '%.1f' % (t_n - t_w) if t_n else 'NEVER', '%.1f s after it' % (t_r - t_n) if t_r and t_n else 'NEVER', 'lowered to 0 places' in la and 'told by notice' in la,
        fc0, fc1, seen2, 'SAID' if low_c else 'none', check_I1(r)[1], same(r, REF128)))
    stop(a, b, c)
if want('OR1'): or1_case()
if want('OR2'): or2_case()

# --- plan 05.3 (docs\member-offer-spec.md 16): a metered line (L1-L4)
class relay_count:   # relay_count(port_in, port_out): a TCP forwarder on port_in to the member on port_out that counts every byte both ways
    def __init__(self, port_in, port_out):
        self.port, self.out, self.n, self.lock, self.run = port_in, port_out, 0, threading.Lock(), True
        self.ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.ls.bind(('127.0.0.1', port_in)); self.ls.listen(16)
        threading.Thread(target=self.accept, daemon=True).start()
    def accept(self):
        while self.run:
            try: c, _ = self.ls.accept()
            except Exception: return
            try: m = socket.create_connection(('127.0.0.1', self.out), timeout=5); m.settimeout(None)
            except Exception: c.close(); continue
            for a_, b_ in ((c, m), (m, c)): threading.Thread(target=self.pipe, args=(a_, b_), daemon=True).start()
    def pipe(self, a_, b_):
        try:
            while True:
                x = a_.recv(1 << 16)
                if not x: break
                with self.lock: self.n += len(x)
                b_.sendall(x)
        except Exception: pass
        for s_ in (a_, b_):
            try: s_.shutdown(socket.SHUT_RDWR)
            except Exception: pass
    def close(self):
        self.run = False
        try: self.ls.close()
        except Exception: pass
def card_fields(path):   # a card's fields (directory-spec 4a: a 6-byte header, then type u8 | length u16 | value, the signature's 64 bytes last)
    w = open(path, 'rb').read() if os.path.exists(path) else b''; f = {}; o = 6; end = len(w) - 64
    while o + 3 <= end: t = w[o]; n = struct.unpack_from('<H', w, o + 1)[0]; f[t] = w[o + 3:o + 3 + n]; o += 3 + n
    return f
def line16(path): x = card_fields(path).get(16); return (x[0], struct.unpack_from('<I', x, 1)[0]) if x and len(x) == 5 else None
def served_lines(m): return [int(mm.group(1)) for mm in re.finditer(r'LINE session \d+: (\d+) bytes served', m_log(m))]

def l1_case():   # LINE-I2: a metered member (200 MB a month, 1 day left) behind the counting relay: field 16 says 128 (190 rounded down to a power of two: 03.8); what it served within 1% of the relay's count; E within 10%
    cd = cards_dir('L1'); fo = offer_file('L1-a', month_mb=200, metered=True)
    a = Member(port(), 'L1-a', card_env(cd, 'L1-a', MT_BLOCK_OFFER=fo, MT_BLOCK_TEST_DAYS_LEFT='1'))
    cardf = os.path.join(cd, 'L1-a.card'); got16 = wait_for(lambda: line16(cardf) == (1, 128), 45)
    rl = relay_count(port(), a.port)
    rc, o = head('L1', [rl.port], 128); r = parse(o); time.sleep(1.0); rl.close()
    sv = served_lines(a); mine = sv[-1] if sv else -1
    P = r['steps'][0][0][2] if 0 in r['steps'] else 0; W = r['words'] or 0; E = 1.05 * 8 * a.width * (P + W) + 72 * (W + 1)
    ok = got16 is not None and rc == 0 and mine > 0 and rl.n > 0 and abs(mine - rl.n) <= 0.01 * rl.n and abs(E - rl.n) <= 0.10 * rl.n and r['text'] == REF128
    result('L1', ok, 'field 16 %s; the member served %d bytes, the relay counted %d (%.2f%%); E for P %d, W %d: %.0f (%.1f%% of the count: the 1.05 measured as %.3f); text %s' % (
        line16(cardf), mine, rl.n, 100.0 * (mine - rl.n) / max(1, rl.n), P, W, E, 100.0 * E / max(1, rl.n), 1.05 * rl.n / max(1.0, E) if E else 0, same(r, REF128)))
    stop(a)

def l2_case():   # LINE-I2: 199 of 200 MB used (1 day left): C = 0; field 16 says 0; a join refused for the line; another member serves; the text unchanged
    cd = cards_dir('L2'); fo = offer_file('L2-a', month_mb=200, metered=True)
    a = Member(port(), 'L2-a', card_env(cd, 'L2-a', MT_BLOCK_OFFER=fo, MT_BLOCK_TEST_DAYS_LEFT='1', MT_BLOCK_TEST_SERVED_MB='199')); b = Member(port(), 'L2-b')
    cardf = os.path.join(cd, 'L2-a.card'); got16 = wait_for(lambda: line16(cardf) == (1, 0), 45)
    rc, o = head('L2', [a.port, b.port], 128); r = parse(o)
    refused = [e for e in r['events'] if 'port %d)' % a.port in e and "the line's commitment for today is used" in e]; by_a = [k for k in r['steps'] if r['steps'][k][0][1] == 0]
    result('L2', got16 is not None and rc == 0 and bool(refused) and not by_a and r['text'] == REF128,
           'field 16 %s; %s; steps by it %d; text %s' % (line16(cardf), (refused or ['NOT REFUSED'])[0][:100], len(by_a), same(r, REF128)))
    stop(a, b)

def l3_case():   # LINE-I3: C of 2 MB (93 of 100 MB used), the join checked with 1 KB (a test switch): the 24 h's bytes pass C mid-answer: T_NOTICE "line", handed over, the text unchanged
    dl = {'MT_BLOCK_DELAY_MS': '300', 'MT_BLOCK_TEST_NOTICE_S': '20'}
    fo = offer_file('L3-a', month_mb=100, metered=True)
    a = Member(port(), 'L3-a', dict(dl, MT_BLOCK_OFFER=fo, MT_BLOCK_TEST_DAYS_LEFT='1', MT_BLOCK_TEST_SERVED_MB='93', MT_BLOCK_TEST_LINE_JOIN_KB='1', MT_BLOCK_TEST_NO_LINE='1')); b = Member(port(), 'L3-b', {'MT_BLOCK_TEST_NOTICE_S': '20'})   # round 337 (G.29 (g)): the spare without the lead's test delay; plan 04.8 (chain-spec 21.4): no "line", so its own guard acts (the head's (1b) would release it first)
    cf = cands_file('L3', [(a, 'n1'), (b, 'n2')]); time.sleep(3.0)   # (the member's first commitment: 2 s after its start)
    rc, o = head('L3', [a.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_PROMOTE': '0'}); r = parse(o)   # round 337: no promotion by wins (the notice's own PROMOTE stays: block_notice)
    notice = [l for l in head_lines(o, 'gives notice') if '(line)' in l]; promo = [l for l in head_lines(o, 'gave notice (member-offer-spec 14)') if l.startswith('PROMOTE')]
    passed = 'passed the day\'s commitment of 2 MB' in m_log(a)
    result('L3', rc == 0 and passed and bool(notice) and bool(promo) and check_I1(r)[0] and r['text'] == REF128,
           'exit %s; the member passed its 2 MB %s; %s; promoted %s; %s; text %s' % (rc, passed, (notice or ['NO NOTICE (line)'])[0][:80], bool(promo), check_I1(r)[1], same(r, REF128)))
    stop(a, b)

def l4_case():   # an unmetered offer: no field 16 in the card, nothing refused, no line counted aloud
    cd = cards_dir('L4'); fo = offer_file('L4-a', month_mb=0, metered=False)
    a = Member(port(), 'L4-a', card_env(cd, 'L4-a', MT_BLOCK_OFFER=fo))
    cardf = os.path.join(cd, 'L4-a.card'); wait_for(lambda: os.path.exists(cardf), 30); time.sleep(3.0)
    rc, o = head('L4', [a.port], 128); r = parse(o)
    result('L4', rc == 0 and os.path.exists(cardf) and 16 not in card_fields(cardf) and not served_lines(a) and 'JOIN refused (the line)' not in m_log(a) and r['text'] == REF128,
           'exit %s; the card %s, field 16 %s; line lines %d; text %s' % (rc, 'written' if os.path.exists(cardf) else 'NOT written', 'PRESENT' if 16 in card_fields(cardf) else 'absent', len(served_lines(a)), same(r, REF128)))
    stop(a)

if want('L1'): l1_case()
if want('L2'): l2_case()
if want('L3'): l3_case()
if want('L4'): l4_case()
class MeterNode:   # round 964 (member-offer-spec 16; open item E.6): a stand-in for the member's node's control port: `meter` answered in mt-node's form (a partner's line, then "ceiling=<MB> used=<MB> state=OK"), the suite's own; any other line "bad"
    def __init__(self, used_mb, ceiling_mb=50):
        self.ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.ls.bind(('127.0.0.1', port())); self.ls.listen(16); self.port = self.ls.getsockname()[1]
        self.used, self.ceiling, self.asks, self.run = used_mb, ceiling_mb, 0, True; threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        while self.run:
            try: c, _ = self.ls.accept()
            except Exception: return
            try:
                c.settimeout(3); b = b''
                while b'\n' not in b:
                    x = c.recv(1024)
                    if not x: break
                    b += x
                ln = b.decode(errors='replace').strip()
                if ln == 'meter': self.asks += 1; c.sendall(('2026-12 0123456789abcdef %d %d\nceiling=%d used=%.3f state=OK\n' % (int(self.used * 6e5), int(self.used * 4e5), self.ceiling, self.used)).encode())
                else: c.sendall(b'bad: not a meter line\n')
            except Exception: pass
            try: c.close()
            except Exception: pass
    def close(self):
        self.run = False
        try: self.ls.close()
        except Exception: pass
def l5s_case():   # round 964 (member-offer-spec 16, LINE-I2; E.6): the month's use is its node's `meter` answer: 20 of 50 MB used at the node, 1 day left: C = floor(0.95 x 50 - 20) = 27; field 16 says 16 (rounded down to a power of two: 03.8); the member's line names the node's figure. A stand-in node: L5 itself (a real node's count against the member's after a transfer through it) is the link harness's
    cd = cards_dir('L5s'); fo = offer_file('L5s-a', month_mb=50, metered=True); nd = MeterNode(20.0)
    a = Member(port(), 'L5s-a', card_env(cd, 'L5s-a', MT_BLOCK_OFFER=fo, MT_BLOCK_TEST_DAYS_LEFT='1', MT_BLOCK_NODE_CTL='127.0.0.1:%d' % nd.port))
    cardf = os.path.join(cd, 'L5s-a.card'); got16 = wait_for(lambda: line16(cardf) == (1, 16), 45); ml = m_log(a)
    said = 'the day\'s commitment 27 MB (the month 50 MB, used 20.0 MB, 1 days left)' in ml
    result('L5s', got16 is not None and said and nd.asks >= 1 and 'does not answer `meter`' not in ml, 'field 16 %s (1, 16 wanted); its line with the node\'s 20.0 MB %s; the stand-in node asked %d times' % (line16(cardf), 'said' if said else 'NOT SAID', nd.asks))
    stop(a); nd.close()
if want('L5s'): l5s_case()

# --- plan 05.4 (docs\capacity-spec.md 3b): under load (U1-U5)
HOLD_ENV = {'MT_BLOCK_STEP_IDLE_S': '3600', 'MT_BLOCK_FULL_IDLE_S': '3600'}
def u1_case():   # CAP-I11 (A5): jd 12 (a test switch): a join without a proof refused (BUSY, its bits and key); the head makes the proof and joins; the text unchanged
    m = Member(port(), 'U1-m', {'MT_BLOCK_TEST_JD': '12'}); time.sleep(2.5)   # (the watch sets it within 2 s)
    s, t, n, j = hello_code(m, 'join', 'U1j00'); s.close()
    rc, o = head('U1', [m.port], 128); r = parse(o); made = [e for e in r['events'] if 'asks a join proof of 12 bits: made in' in e]
    mm = re.search(r'made in ([0-9.]+) ms', made[0]) if made else None
    result('U1', t == 5 and n == 8 and 'a join needs a proof of 12 bits for key ' + m.key in str(j) and rc == 0 and bool(made) and r['text'] == REF128,
           'the plain join: type %s code %s "%s"; the head\'s proof %s ms; text %s' % (t, n, str(j)[:60], mm.group(1) if mm else 'NOT MADE', same(r, REF128)))
    stop(m)

def u2_case():   # A5: every place held and joins refused (15 a minute, more than its 4 places): jd up by 2 a minute to 4; the refusals stopped: back to 0
    m = Member(port(), 'U2-m', HOLD_ENV); hx = Holder(m, 4, 'U2h'); go = [True]
    def refuser():
        i = 0
        while go[0]:
            try: s_, t_, j_, _ = hello(m, 'join', 'U2ref%02d' % (i % 100)); s_.close()
            except Exception: pass
            i += 1; time.sleep(4)
    th = threading.Thread(target=refuser, daemon=True); th.start()
    up4 = wait_for(lambda: 'difficulty 4 bits' in m_log(m), 240)
    go[0] = False; th.join(6); hx.close()
    down0 = wait_for(lambda: 'difficulty 0 bits' in m_log(m), 200)
    lines = [l for l in m_log(m).splitlines() if l.startswith('LOAD:')]
    result('U2', len(hx.socks) == 4 and up4 is not None and down0 is not None and [re.search(r'difficulty (\d+)', l).group(1) for l in lines][:4] == ['2', '4', '2', '0'],
           'held %d; up to 4 bits %s; back to 0 %s; %s' % (len(hx.socks), '%.0f s' % up4 if up4 else 'NOT', '%.0f s' % down0 if down0 else 'NOT', [l[6:60] for l in lines][:5]))
    stop(m)

def u3_run(tag, days):   # four held, a fifth refused (NO_ROOM: under load), three let go, then a second key: -> (held types, the fifth's type and code, the second's type, code, text, the member, its key file)
    kf = key_file(tag)
    m = Member(port(), tag, dict(HOLD_ENV, MT_BLOCK_KEY_FILE=kf, MT_BLOCK_NEWCOMERS='1', MT_BLOCK_TEST_SEEN_DAYS=days))
    held = [hk_hello(m, bytes([0x60 + i]) * 32, inst='U3h%02d' % i) for i in range(4)]
    s5, t5, j5, _, n5 = hk_hello(m, bytes([0x70]) * 32, inst='U3x00'); s5.close()   # a fifth: NO_ROOM: under load from now on
    for x in held[1:]: x[0].close()
    time.sleep(2.0)
    sn, tn, jn, _, nn = hk_hello(m, bytes([0x71]) * 32, inst='U3n00')
    for x in (held[0], (sn,)):
        try: x[0].close()
        except Exception: pass
    return [x[1] for x in held], t5, n5, tn, nn, str(jn), m, kf
def u3_case():   # CAP-I12 (A9, MT_BLOCK_NEWCOMERS=1): under load the keys younger than 7 days hold a quarter (1 of 4); a second new key refused while one holds; keys 8 days old (the test switch) taken; the audit's finding 21 (KEY-I3): no head's key in any file of the member
    h1, t5, n5, tn, nn, jn, m1, kf1 = u3_run('U3-m', '0'); stop(m1)
    h2, t5b, n5b, to, no, jo, m2, kf2 = u3_run('U3-o', '8'); stop(m2)
    keys_hex = [ed25519.public_key(bytes([b]) * 32).hex() for b in list(range(0x60, 0x64)) + [0x70, 0x71]]
    files = [os.path.join(OUT, f) for f in os.listdir(OUT) if f.startswith('U3-m') or f.startswith('U3-o')]
    leak = [os.path.basename(f) for f in files if os.path.isfile(f) and any(k in open(f, encoding='utf-8', errors='replace').read() for k in keys_hex)]
    seen = [f for f in (kf1 + '.seen', kf2 + '.seen') if os.path.exists(f)]
    result('U3', h1 == [2, 2, 2, 2] and t5 == 5 and n5 == 5 and tn == 5 and nn == 8 and 'newcomers' in jn and h2 == [2, 2, 2, 2] and t5b == 5 and to == 2 and not leak and not seen,
           'new keys: four held %s; the fifth: type %s code %s; a second newcomer: type %s code %s "%s"; keys 8 days old: held %s, the fifth type %s, the second: type %s; files holding a head key %s; .seen files %s' % (
               h1, t5, n5, tn, nn, jn[:60], h2, t5b, to, leak or 'none', seen or 'none'))

def u4_case():   # CAP-I13 (A8, MT_BLOCK_PREEMPT=1): one place, held idle 12 s, full; a key of a higher score (.served-by written by the test) joins: PREEMPTED to the idle one, the newcomer taken; a head then answers unchanged
    kf = key_file('U4-m'); hi = bytes([0x66]) * 32
    open(kf + '.served-by', 'w').write('%d %s 5000\n' % (int(time.time()) - 60, ed25519.public_key(hi).hex()))
    m = Member(port(), 'U4-m', dict(HOLD_ENV, MT_BLOCK_KEY_FILE=kf, MT_BLOCK_PREEMPT='1', MT_BLOCK_PLACES='1'))
    sh, th, jh, _, nh = hk_hello(m, bytes([0x61]) * 32, inst='U4h00')   # the low score holds the place
    sr, tr, jr, _, nr = hk_hello(m, bytes([0x62]) * 32, inst='U4r00'); sr.close()   # refused (no higher score): FULL
    time.sleep(12.0)
    sk, tk, jk, _, nk = hk_hello(m, hi, inst='U4k00')
    got = None
    try: sh.settimeout(5); hh = recv_n(sh, 24); got = struct.unpack('<HHIiII', hh[4:]); body = recv_n(sh, got[5]).decode(errors='replace')
    except Exception: body = ''
    pre = [l for l in m_log(m).splitlines() if l.startswith('PREEMPTED session')]
    for x in (sh, sk):
        try: x.close()
        except Exception: pass
    time.sleep(1.0); rc, o = head('U4', [m.port], 64); r = parse(o)
    result('U4', th == 2 and tr == 5 and tk == 2 and got is not None and got[1] == 5 and got[4] == 10 and 'come back after 60 s' in body and bool(pre) and rc == 0 and r['text'] == REF64,
           'held %s; refused %s; the higher score %s; the idle one got %s "%s"; %s; a head then: exit %s, text %s' % (th, tr, tk, got[1:5] if got else 'NOTHING', body[:50], (pre or ['NO PREEMPT LINE'])[0][:70], rc, same(r, REF64)))
    stop(m)

def u5_case():   # A3: the only member has no free place: the head waits ("WAIT: ..." with growing waits), the place frees after 12 s (round 340: 8 before), it joins; the text unchanged
    m = Member(port(), 'U5-m', HOLD_ENV); hx = Holder(m, 4, 'U5h')
    p, o = head('U5', [m.port], 64, env={'MT_BLOCK_WAIT_S': '40'}, wait=False)
    time.sleep(12.0); n_held = len(hx.socks); hx.close()   # round 340 (decision 180 (10)): the waits 2, 4 and 8 s before the join, whatever the head's start takes
    try: p.wait(600)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); waits = [float(x) for x in re.findall(r'WAIT: no member has a free place: waiting for one, again in ([0-9.]+) s', open(o, encoding='utf-8', errors='replace').read())]
    result('U5', n_held == 4 and len(waits) >= 2 and all(b >= a for a, b in zip(waits, waits[1:])) and 1.4 <= waits[0] <= 2.6 and p.returncode == 0 and r['text'] == REF64,
           'held %d; the waits %s s; exit %s; text %s' % (n_held, waits, p.returncode, same(r, REF64)))
    stop(m)

if want('U1'): u1_case()
if want('U2'): u2_case()
def hk_hello_x(m, hseed, extra, intent='join', inst='suitehk00'):   # hk_hello with extra fields in the HELLO ("pow", "jch") -> (socket, type, json or text, the header's n)
    import hashlib  # (noqa: the suite's own)
    eph = os.urandom(32); hk = ed25519.public_key(hseed)
    hsig = ed25519.sign(hseed, ed25519.head_greeting(eph, hk, m.block, m.split, m.last, m.width, inst, intent))
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=10); s_.settimeout(10)
    d = {'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': intent, 'idv': 3, 'eph': eph.hex(), 'hkey': hk.hex(), 'hsig': hsig.hex()}; d.update(extra)
    js = json.dumps(d).encode(); s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
    h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace')
    return s_, t, (json.loads(body) if t == 2 else body), n
def zero_bits_py(h):
    n = 0
    for b in h:
        if b == 0: n += 8; continue
        for k in range(7, -1, -1):
            if (b >> k) & 1: return n
            n += 1
    return n
def pow2_py(mkey, hk, ch, jd):   # the member's join proof of the audit's finding 9 (capacity-spec 3b A5)
    import hashlib
    for i in range(1 << 26):
        nn = struct.pack('<Q', i)
        if zero_bits_py(hashlib.blake2b(b'DNILE-JOIN2' + mkey + hk + ch + nn, digest_size=32).digest()) >= jd: return nn.hex()
def u1b_case():   # the audit's finding 9 (C-I6, CAP-I14): a join proof bound to the head and the member's challenge, taken once
    m = Member(port(), 'U1b-m', dict(HOLD_ENV, MT_BLOCK_TEST_JD='12')); time.sleep(2.5)   # (the watch sets it within 2 s)
    ha, hb = bytes([0x91]) * 32, bytes([0x92]) * 32; mk = bytes.fromhex(m.key); pka = ed25519.public_key(ha); socks = []
    s0, t0_, j0, n0 = hk_hello_x(m, ha, {}, intent='probe', inst='U1bp0'); socks.append(s0)
    s1, t1, j1, n1 = hk_hello_x(m, ha, {}, inst='U1b00'); socks.append(s1)
    mq = re.search(r'challenge ([0-9a-f]{32})', str(j1)); ch = bytes.fromhex(mq.group(1)) if mq else b''
    pw = pow2_py(mk, pka, ch, 12) if ch else ''
    s2, t2, j2, n2 = hk_hello_x(m, ha, {'pow': pw, 'jch': ch.hex()}, inst='U1b01'); socks.append(s2)   # taken
    s3, t3, j3, n3 = hk_hello_x(m, ha, {'pow': pw, 'jch': ch.hex()}, inst='U1b02'); socks.append(s3)   # the same proof again: used once
    s4, t4, j4, n4 = hk_hello_x(m, hb, {'pow': pw, 'jch': ch.hex()}, inst='U1b03'); socks.append(s4)   # another head with A's proof
    probe_ok = t0_ == 2 and isinstance(j0, dict) and j0.get('jd') == 12 and len(str(j0.get('jch', ''))) == 32
    result('U1b', probe_ok and t1 == 5 and n1 == 8 and bool(ch) and t2 == 2 and t3 == 5 and n3 == 8 and 'used once' in str(j3) and t4 == 5 and n4 == 8,
           'a probe: jd %s jch %s; no proof: type %s code %s (a challenge %s); the proof: type %s; again: type %s "%s"; head B with it: type %s "%s"' % (
               j0.get('jd') if isinstance(j0, dict) else '?', 'given' if probe_ok else 'MISSING', t1, n1, 'given' if ch else 'NONE', t2, t3, str(j3)[:70], t4, str(j4)[:60]))
    for x in socks:
        try: x.close()
        except Exception: pass
    stop(m)
if want('U1b'): u1b_case()
if want('U3'): u3_case()
if want('U4'): u4_case()
if want('U5'): u5_case()

# --- plan 05.5 (docs\tiers-fairness-spec.md 7-9): the tiers in the head (T1-T3)
def tier_table(tag):   # the test's tiers: max 40, fast 4, slow 1 words a second (the mini model's members meet fast; one that says 400 ms a row meets only slow)
    f = os.path.join(OUT, tag + '-tiers.json'); open(f, 'w').write(json.dumps({'model': 'mini', 'tiers': [{'name': 'max', 'bar_wps': 40, 'len_max': 1}, {'name': 'fast', 'bar_wps': 4, 'len_max': 2}, {'name': 'slow', 'bar_wps': 1, 'len_max': 0}]})); return f
SLOW = {'MT_BLOCK_TEST_T1_MS': '400', 'MT_BLOCK_DELAY_MS': '400'}
def joined_ports(r): return [int(re.search(r'\(port (\d+)\)', e).group(1)) for e in r['events'] if ' joins: ' in e and 'given at the start' not in e and re.search(r'\(port (\d+)\)', e)]

def t1_case():   # TIER-I8 (R5): a fast request: the slow candidate never joined in 5 conversations; with the fast candidate's places held, "no member of tier fast can serve", still no slow one; the texts unchanged
    tf = tier_table('T1'); L = Member(port(), 'T1-L'); F = Member(port(), 'T1-F', HOLD_ENV); Sl = Member(port(), 'T1-S', SLOW)
    cf = cands_file('T1', [(F, 'n1'), (Sl, 'n2')]); env = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '2', 'MT_BLOCK_TIER': 'fast', 'MT_BLOCK_TIERS': tf, 'MT_BLOCK_CHECK': 'never'}
    slow_in, texts = 0, []
    for i in range(5):
        rc, o = head('T1-%d' % i, [L.port], 64, env=env); r = parse(o); slow_in += joined_ports(r).count(Sl.port); texts.append(r['text'] == REF64)
    hx = Holder(F, 4, 'T1h'); rc, o = head('T1-full', [L.port], 64, env=env); r = parse(o); hx.close()
    none = [e for e in r['events'] if 'no member of tier fast can serve' in e]; slow_full = joined_ports(r).count(Sl.port)
    result('T1', slow_in == 0 and all(texts) and bool(none) and slow_full == 0 and rc == 0, 'the slow one joined %d times in 5; texts %s; F held full: %s, the slow one joined %d' % (
        slow_in, texts, (none or ['NOT SAID'])[0][:70], slow_full))
    stop(L, F, Sl)

def t2_case():   # R1: a slow request, four equal candidates with equal room: 24 conversations, each candidate chosen 1-13 times as the follower (round 340, decision 180 (11): a fair draw fails it about 0.6% of the time, the exact multinomial; v2.132's tie by speed never chose the slowest)
    tf = tier_table('T2'); L = Member(port(), 'T2-L'); C = [Member(port(), 'T2-c%d' % i) for i in range(4)]
    cf = cands_file('T2', [(c, 'n%d' % i) for i, c in enumerate(C)]); env = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '2', 'MT_BLOCK_TIER': 'slow', 'MT_BLOCK_TIERS': tf, 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_PROMOTE': '0'}
    got = {c.port: 0 for c in C}; bad = 0
    for i in range(24):
        rc, o = head('T2-%d' % i, [L.port], 16, env=env); r = parse(o); js = [p for p in joined_ports(r) if p in got]
        if js: got[js[0]] += 1
        if rc != 0: bad += 1
    result('T2', bad == 0 and all(1 <= v <= 13 for v in got.values()), 'chosen first %s (1-13 each; 24 conversations), by port %s; failed runs %d' % (sorted(got.values()), got, bad))
    stop(L, *C)

def t3_case():   # R4, R0, R6: a slow request: the fast candidate never joined while a slow one has room; both slow ones held full and refusing and the lead lost (round 340, decision 180 (12): under pressure D1 takes no follower whatever its tier, so the request must wait for a member): the fast one replaces it, no slow one tried; the receipt says tier=slow
    tf = tier_table('T3'); L = Member(port(), 'T3-L', SLOW); S1 = Member(port(), 'T3-s1', dict(SLOW, **HOLD_ENV)); S2 = Member(port(), 'T3-s2', dict(SLOW, **HOLD_ENV)); F = Member(port(), 'T3-F')
    cf = cands_file('T3', [(S1, 'n1'), (S2, 'n2'), (F, 'n3')]); env = {'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '2', 'MT_BLOCK_TIER': 'slow', 'MT_BLOCK_TIERS': tf, 'MT_BLOCK_CHECK': 'never', 'MT_BLOCK_PROMOTE': '0'}
    fast_in = 0
    for i in range(3):
        rc, o = head('T3-%d' % i, [L.port], 16, env=env); fast_in += joined_ports(parse(o)).count(F.port)
    free4 = wait_for(lambda: who_free(S1) == 4 and who_free(S2) == 4, 20)   # round 340: the last conversation's places free first (round 338's holder got 3 of 4)
    h1, h2 = Holder(S1, 4, 'T3a'), Holder(S2, 4, 'T3b'); ref = []
    for S_ in (S1, S2):   # full and refusing: one join refused at each (pressure, R4)
        try: s_, t_, j_, _ = hello(S_, 'join', 'T3x%d' % S_.port); s_.close(); ref.append(t_)
        except Exception: ref.append(-1)
    rc, o = head('T3-full', [L.port], 16, env=dict(env, MT_BLOCK_WANT='1'), faults='%d@4' % L.p.pid); r = parse(o); h1.close(); h2.close()
    rec = head_lines(o, 'RECEIPT tier=slow'); jp = joined_ports(r); fast_full = jp.count(F.port); slow_full = jp.count(S1.port) + jp.count(S2.port)
    result('T3', fast_in == 0 and free4 is not None and len(h1.socks) == 4 and len(h2.socks) == 4 and ref == [5, 5] and fast_full >= 1 and slow_full == 0 and bool(rec) and rc == 0,
           'the fast one joined %d times while a slow one had room; both slow ones full (held %d and %d, a join refused: types %s) and the lead killed at step 4: the fast one joined %d, a slow one %d; %s; exit %s' % (
               fast_in, len(h1.socks), len(h2.socks), ref, fast_full, slow_full, (rec or ['NO RECEIPT LINE'])[0], rc))
    stop(L, S1, S2, F)

if want('T1'): t1_case()
if want('T2'): t2_case()
if want('T3'): t3_case()

# --- plan 05.11 (docs\block-layer-spec.md 8b): entries of repeated beginnings (PF1-PF3)
def pf_openings(tag, n=128, cut=None):   # the first n (or cut) tokens of the long prompt, from a head's PROMPT_TOKENS line -> (the openings file, the prompt's length)
    m = Member(port(), tag + '-tm'); rc, o = head(tag + '-tok', [m.port], 4, env={'MT_BLOCK_PROMPT_FILE': LONG, 'MT_BLOCK_TOKENS': '1'}); stop(m)
    lines = head_lines(o, 'PROMPT_TOKENS'); toks = [int(x) for x in lines[0].split()[1:]] if lines else []
    f = os.path.join(OUT, tag + '-openings.json'); open(f, 'w').write(json.dumps([toks[:cut or n]])); return f, len(toks)

def pf1_case():   # PFX-I1: conversation 1 makes the entry, 2 uses it, 3 has none (MT_BLOCK_OPENINGS=0): the three texts the same, byte for byte
    of, P = pf_openings('PF1'); env = {'MT_BLOCK_PROMPT_FILE': LONG, 'MT_BLOCK_OPENINGS_FILE': of}
    m = Member(port(), 'PF1-m', {'MT_BLOCK_OPENINGS': '2'})
    rc1, o1 = head('PF1-1', [m.port], 32, env=env); rc2, o2 = head('PF1-2', [m.port], 32, env=env); lg = m_log(m); stop(m)
    m3 = Member(port(), 'PF1-m3'); rc3, o3 = head('PF1-3', [m3.port], 32, env=env); stop(m3)   # round 338: the member was named 'PF1-3' like the head, both writing PF1-3.txt
    r1, r2, r3 = parse(o1), parse(o2), parse(o3)
    said = head_lines(o1, 'OPENINGS: the prompt begins with a listed opening of 128 positions')
    t1 = r1['steps'][0][0][0] if 0 in r1['steps'] else 0; t2 = r2['steps'][0][0][0] if 0 in r2['steps'] else 0; want = 0.8 * t1 * 128 / max(1, P)
    same3 = bool(r1['text']) and r1['text'] == r2['text'] == r3['text']
    result('PF1', P > 128 and bool(said) and 'OPENING made n=128' in lg and 'OPENING used n=128' in lg and rc1 == rc2 == rc3 == 0 and same3,
           'the prompt %d tokens; %s; made %s, used %s; the three texts %s (the quality rule: a difference stops the work); the first step %.0f ms, then %.0f ms with the entry (%.0f ms earlier; 80%% of the opening\'s share is %.0f: a timing check, ten passes)' % (
               P, 'said' if said else 'NOT said', 'OPENING made n=128' in lg, 'OPENING used n=128' in lg, 'THE SAME' if same3 else 'DIFFER', t1, t2, t1 - t2, want))

def pf2_case():   # PFX-I2: a hostile client says open_n 128 and sends other rows: its entry is under its own rows' name; an honest head after it makes its own; its text as without entries
    of, P = pf_openings('PF2'); m = Member(port(), 'PF2-m', {'MT_BLOCK_OPENINGS': '2'})
    s = socket.create_connection(('127.0.0.1', m.port), timeout=10); s.settimeout(60)
    js = json.dumps({'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': 'PF2bad', 'intent': 'join', 'open_n': 128}).encode()
    s.sendall(hdr2(1, 1, 0, 0, len(js)) + js); h = struct.unpack('<HHIiII', recv_n(s, 24)[4:]); recv_n(s, h[5])
    rows = struct.pack('<%df' % (128 * m.width), *[random.uniform(-1.0, 1.0) for _ in range(128 * m.width)])
    s.sendall(hdr2(3, 2, 0, 128, len(rows)) + rows); a = struct.unpack('<HHIiII', recv_n(s, 24)[4:]); recv_n(s, a[5])
    try: s.sendall(hdr2(6)); s.close()
    except Exception: pass
    time.sleep(1.0)
    rc, o = head('PF2', [m.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG, 'MT_BLOCK_OPENINGS_FILE': of}); r = parse(o); lg = m_log(m); stop(m)
    m3 = Member(port(), 'PF2-ref-m'); rc3, o3 = head('PF2-ref', [m3.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG}); r3 = parse(o3); stop(m3)
    result('PF2', h[1] == 2 and a[1] == 4 and lg.count('OPENING made n=128') == 2 and 'OPENING used' not in lg and rc == 0 and rc3 == 0 and r['text'] == r3['text'],
           'the hostile join %s, its answer %s; made %d (2 wanted), used %s; text %s the one without entries' % (h[1], a[1], lg.count('OPENING made n=128'), 'OPENING used' in lg, 'the same as' if r['text'] == r3['text'] else 'DIFFERS FROM'))

def pf3_case():   # PFX-I1's guard: an opening of 100 tokens (not a multiple of 64) refused by the head's loader, with its reason; the answer as without it
    of, P = pf_openings('PF3', cut=100); m = Member(port(), 'PF3-m', {'MT_BLOCK_OPENINGS': '2'})
    rc, o = head('PF3', [m.port], 32, env={'MT_BLOCK_PROMPT_FILE': LONG, 'MT_BLOCK_OPENINGS_FILE': of}); lg = m_log(m); stop(m)
    ref = head_lines(o, 'OPENINGS: an opening of 100 tokens refused: not a multiple of 64')
    result('PF3', bool(ref) and 'OPENING' not in lg.replace('OPENINGS:', '') and rc == 0, '%s; the member made or used %s' % ((ref or ['NOT REFUSED'])[0][:90], 'NOTHING' if 'OPENING' not in lg.replace('OPENINGS:', '') else 'AN ENTRY'))

if want('PF1'): pf1_case()
if want('PF2'): pf2_case()
if want('PF3'): pf3_case()

# --- plan 07.10 A (block-layer-spec 7, HD-I1): the head's clean exit (HX1, HX2)
def hx1_case():   # HD-I1: a head given only a port where nothing listens: its END line and exit 1, not an abort (Windows' abort: 3 or 0xC0000409)
    rc, o = head('HX1', [port()], 16); r = parse(o); end = [e for e in r['events'] if e.startswith('END: no member could be joined at the start')]
    result('HX1', rc == 1 and bool(end), 'exit %s (1 wanted); %s' % (rc, (end or ['NO END LINE'])[0][:60]))
def hx2_case():   # M251's debug command removed: `mt-block debugrows` gives the usage line, exit 2
    p = subprocess.run([ARGS.exe, 'debugrows', 'a', '1', '2'], capture_output=True, text=True, timeout=60)
    result('HX2', p.returncode == 2 and 'usage: mt-block' in p.stderr, 'exit %s; %s' % (p.returncode, (p.stderr.strip().splitlines() or ['?'])[-1][:80]))
if want('HX1'): hx1_case()
if want('HX2'): hx2_case()

# --- plan 03.2, the mt-block half (directory-spec 10.3): the route beside a card, and a card that leaves (DC5, DC6)
def dc5_case():
    d = cards_dir('DC5'); kf = key_file('DC5-b'); a = Member(port(), 'DC5-a'); b = Member(port(), 'DC5-b', {'MT_BLOCK_KEY_FILE': kf}); dead = port()
    made = card_tool(kf, os.path.join(d, 'b.card'), 8, b, addr='127.0.0.1:%d' % dead)
    open(os.path.join(d, 'b.route'), 'w', newline='\n').write('127.0.0.1 %d 10.77 0\n' % b.port)
    rc, o = head('DC5', [a.port], 128, env=card_head_env(d)); r = parse(o)
    seen = [e for e in r['events'] if e.startswith('CARD: the member ' + b.key[:16]) and ':%d ' % b.port in e]
    net_ok = bool(seen) and 'network 10.77, own 0' in seen[0] and '127.0' not in seen[0].split('network', 1)[1]
    joined = [e for e in follower_joins(r) if 'port %d)' % b.port in e]; dead_touched = [e for e in r['events'] if 'port %d)' % dead in e or ':%d ' % dead in e]
    result('DC5', made == 0 and rc == 0 and net_ok and bool(joined) and not dead_touched and r['text'] == REF128,
           'the CARD line: %s; joined at the route\'s port: %s; the dead port touched: %s; text %s' % (seen[0][:110] if seen else 'NONE AT THE ROUTE\'S PORT', bool(joined), bool(dead_touched), same(r, REF128)))
    stop(a, b)
def dc6_case():
    d = cards_dir('DC6'); kb = key_file('DC6-b'); kc = key_file('DC6-c')
    a = Member(port(), 'DC6-a', {'MT_BLOCK_DELAY_MS': '60'}); b = Member(port(), 'DC6-b', {'MT_BLOCK_KEY_FILE': kb}); c = Member(port(), 'DC6-c', {'MT_BLOCK_KEY_FILE': kc, 'MT_BLOCK_TEST_T1_MS': '500'})
    made = card_tool(kb, os.path.join(d, 'b.card'), 8, b) == 0 and card_tool(kc, os.path.join(d, 'c.card'), 8, c) == 0
    p, o = head('DC6', [a.port], 128, env=card_head_env(d, MT_BLOCK_WANT='1', MT_BLOCK_MAX='1'), faults='%d@60' % a.p.pid, wait=False)
    def log_has(x): return os.path.exists(o) and x in open(o, encoding='utf-8', errors='replace').read()
    t_left = None; renamed = False
    if wait_for(lambda: log_has('STEPTIME 10 '), 300) is not None:
        os.rename(os.path.join(d, 'b.card'), os.path.join(d, 'b.card.gone')); renamed = True
        t_left = wait_for(lambda: log_has('CARD: the member ' + b.key[:16] + ' left the folder'), 10)
    try: p.wait(900); rc = p.returncode
    except subprocess.TimeoutExpired: p.kill(); rc = None
    r = parse(o)
    by_b = [e for e in r['events'] if ' joins: ' in e and 'port %d)' % b.port in e]; by_c = [e for e in r['events'] if ' joins: ' in e and 'port %d)' % c.port in e]
    result('DC6', made and renamed and rc == 0 and t_left is not None and t_left <= 2.5 and not by_b and bool(by_c) and r['text'] == REF128,
           'b\'s card left the head\'s view %s after its rename; b joined: %s; c joined: %s; text %s' % (('%.1f s' % t_left) if t_left is not None else 'NEVER', bool(by_b), bool(by_c), same(r, REF128)))
    stop(a, b, c)
if want('DC5'): dc5_case()
if want('DC6'): dc6_case()
def route_put(d, name, port, net, relay):   # a .route as mt-node writes it (a temporary file, then a rename): four tokens, or five with "relay"
    f = os.path.join(d, name + '.route'); open(f + '.tmp', 'w', newline='\n').write('127.0.0.1 %d %s 0%s\n' % (port, net, ' relay' if relay else '')); os.replace(f + '.tmp', f)
def dc7_case():   # I25: a lead whose route gains the relay mark gives its place to a direct follower at the next step; the mark gone: direct again
    # (round 332: its files are DC7L's: the evidence half's finished DC7.txt held "STEPTIME 30 " before this head made its own; its result is DC7's;
    # unchecked: c, of b's kind on another network, would be I21's checker, and a checker never leads)
    d = cards_dir('DC7L'); kb = key_file('DC7L-b'); kc = key_file('DC7L-c')
    b = Member(port(), 'DC7L-b', {'MT_BLOCK_KEY_FILE': kb}); c = Member(port(), 'DC7L-c', {'MT_BLOCK_KEY_FILE': kc})
    made = card_tool(kb, os.path.join(d, 'b.card'), 8, b) == 0 and card_tool(kc, os.path.join(d, 'c.card'), 8, c) == 0
    route_put(d, 'b', b.port, '10.77', False); route_put(d, 'c', c.port, '10.78', False)
    p, o = head('DC7L', [b.port, c.port], 128, env=card_head_env(d, MT_BLOCK_WANT='2', MT_BLOCK_CHECK='never'), wait=False)
    def log_has(x): return os.path.exists(o) and x in open(o, encoding='utf-8', errors='replace').read()
    on = off = None
    if wait_for(lambda: log_has('STEPTIME 30 '), 300) is not None:
        route_put(d, 'b', b.port, '10.77', True); on = wait_for(lambda: log_has('ROUTE: the member ' + b.key[:16]) and log_has('through a relay now'), 10)
    if wait_for(lambda: log_has('STEPTIME 70 '), 300) is not None:
        route_put(d, 'b', b.port, '10.77', False); off = wait_for(lambda: log_has('is reached directly again'), 10)
    try: p.wait(900); rc = p.returncode
    except subprocess.TimeoutExpired: p.kill(); rc = None
    r = parse(o); lg = open(o, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(o) else []   # (round 332: parse() keeps no LEAD line: read from the file)
    lead = [e for e in lg if e.startswith('LEAD b1') and 'port %d) leads' % c.port in e and 'through a relay' in e]
    result('DC7', made and rc == 0 and on is not None and off is not None and bool(lead) and r['text'] == REF128,
           'the mark seen %s; %s; the mark gone seen %s; text %s' % (('%.1f s' % on) if on is not None else 'NEVER', (lead or ['NO LEAD LINE'])[0][:120], ('%.1f s' % off) if off is not None else 'NEVER', same(r, REF128)))
    stop(b, c)
def dc8_case():   # I25: a relayed member with no direct one serves the hop, said once
    # (round 399, G.29 (f): its files are DC8R's: the kind-2 card's DC8 above used the same cards folder, key file, member and head files; its result is DC8's)
    d = cards_dir('DC8R'); kb = key_file('DC8R-b'); b = Member(port(), 'DC8R-b', {'MT_BLOCK_KEY_FILE': kb})
    made = card_tool(kb, os.path.join(d, 'b.card'), 8, b) == 0; route_put(d, 'b', b.port, '10.77', True)
    rc, o = head('DC8R', [b.port], 128, env=card_head_env(d, MT_BLOCK_WANT='1')); r = parse(o)
    lg = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
    result('DC8', made and rc == 0 and lg.count('ROUTE relayed b1') == 1 and 'through a relay now' in lg and r['text'] == REF128,
           'exit %s; ROUTE relayed lines %d (1 wanted); the mark seen %s; text %s' % (rc, lg.count('ROUTE relayed b1'), 'through a relay now' in lg, same(r, REF128)))
    stop(b)
if want('DC7'): dc7_case()
if want('DC8'): dc8_case()

# --- plan 04.2 (chain-spec 15): the fake member (FK1, FK3, FK4, FK5; FK2 is LAB_SUITE_FAKE=1 on M1, M2, J1, J6, V5)
def fk_env(**kw): e = {'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_HEAD_NGL': '0'}; e.update(kw); return e
REF_FAKE = {}
def ref_fake128():   # one fake member's 128 words (the mini's head on the CPU), once a suite run
    if 128 not in REF_FAKE:
        f = Member(port(), 'FK-ref-m', fake=True); _, o = head('FK-ref', [f.port], 128, env=fk_env()); REF_FAKE[128] = parse(o)['text']; stop(f)
    return REF_FAKE[128]
def fk1_case():
    f = Member(port(), 'FK1-f', fake=True); fake_said = 'MEMBER (fake' in open(f.out).read()
    rc1, o1 = head('FK1-a', [f.port], 128, env=fk_env()); rc2, o2 = head('FK1-b', [f.port], 128, env=fk_env()); t1, t2 = parse(o1)['text'], parse(o2)['text']
    if t1: REF_FAKE[128] = t1
    result('FK1', f.ready and fake_said and rc1 == 0 and rc2 == 0 and bool(t1) and t1 == t2, 'the member ready %s (fake: %s); exits %s, %s; the two texts %s (%d chars)' % (f.ready, fake_said, rc1, rc2, 'the same' if t1 == t2 else 'DIFFER', len(t1 or '')))
    stop(f)
def fk3_case():
    import psutil
    guard(200 * 0.05, 'FK3: 200 fake members'); outd = os.path.join(OUT, 'FK3'); os.makedirs(outd, exist_ok=True)
    ports = list(range(31000, 31200)); ps = []; t0 = time.time()
    for i in range(0, 200, 10):   # 10 at a time (the plan's trap: block_identity reads the same pages)
        batch = []
        for pp in ports[i:i + 10]:
            e = dict(os.environ); e.update({'MT_BLOCK_FAKE': '1', 'MT_BLOCK_FAKE_MS': '5,50' if pp < 31003 else '%d,400' % (40 + (pp - 31000) % 20)})
            if PART_LAYERS: e['LLAMA_MT_PART_LAYERS'] = PART_LAYERS
            e.update(nowipe_env(ARGS.exe))   # decision 131
            out = os.path.join(outd, 'm%d.txt' % pp)
            p = subprocess.Popen([ARGS.exe, 'member', PART, '25', str(pp)], stdout=open(out, 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p); batch.append((p, out))
        for p, out in batch: wait_for(lambda p=p, out=out: p.poll() is not None or 'MEMBER ready' in open(out).read(), 60)
        ps += batch
    t_all = time.time() - t0
    ready = [out for p, out in ps if 'MEMBER ready' in open(out).read()]
    priv = []
    for p, out in ps:
        try: priv.append(psutil.Process(p.pid).memory_info().private / 2 ** 20)
        except Exception: priv.append(-1.0)
    over = [round(x, 1) for x in priv if x < 0 or x >= 30]
    rc, o = head('FK3', [31000], 64, env=fk_env(MT_BLOCK_PROBE=','.join(str(x) for x in reversed(ports[1:])), MT_BLOCK_WANT='3', MT_BLOCK_MAX='3')); r = parse(o)
    joined = set(int(m.group(1)) for e in follower_joins(r) for m in [re.search(r'\(port (\d+)\) joins', e)] if m)
    result('FK3', len(ready) == 200 and t_all < 60 and not over and rc == 0 and joined == {31001, 31002},
           '%d of 200 ready in %.1f s; private memory %.1f-%.1f MB (over 30 or unread: %s); the head joined %s (31001 and 31002 wanted)' % (len(ready), t_all, min(priv), max(priv), over[:5], sorted(joined)))
    for p, out in ps:
        try: p.kill()
        except Exception: pass
    time.sleep(1.5)
def fk4_case():
    ref = ref_fake128(); a = Member(port(), 'FK4-a', fake=True); b = Member(port(), 'FK4-b', {'MT_BLOCK_CHEAT': 'skip:20'}, fake=True)
    rc, o = head('FK4', [a.port, b.port], 128, env=fk_env()); r = parse(o)
    disp = [e for e in r['events'] if 'DISPUTE at message' in e]; at = [int(m.group(1)) for e in disp for m in [re.search(r'\(step (\d+)\)', e)] if m]
    result('FK4', rc == 0 and bool(at) and min(at) in (20, 21) and r['text'] == ref, 'the first DISPUTE at step %s (20 or 21 wanted); text %s' % (min(at) if at else 'NONE', same(r, ref)))
    stop(a, b)
def fk5_case():
    f = Member(port(), 'FK5-f', fake=True)
    rc, o = head('FK5', [f.port], 16, env={'MT_BLOCK_TEST_FAKE_OK': '0', 'MT_BLOCK_HEAD_NGL': '0'}); r = parse(o)
    refused = [e for e in r['events'] if 'is a fake member' in e]; end = [e for e in r['events'] if e.startswith('END: no member could be joined at the start for layers 25-')]
    result('FK5', rc == 1 and bool(refused) and bool(end) and not r['steps'], 'exit %s; %s; %s' % (rc, (refused or ['NOT REFUSED'])[0][:90], (end or ['NO END LINE WITH ITS LAYERS'])[0][:80]))
    stop(f)
if want('FK1'): fk1_case()
if want('FK3'): fk3_case()
if want('FK4'): fk4_case()
if want('FK5'): fk5_case()

# --- plan 07.9 (write-correct-spec 10.12): the journal, the redo and CMP with steps in flight (PJ1-PJ5)
PJ_MEM = {'MT_BLOCK_INFLIGHT': '2', 'MT_BLOCK_RS': '5', 'MT_BLOCK_PLACES': '2'}   # round 340 (decision 180 (28)): 2 places (a context of 5.9 GB with 4)
PJ_NEED = 3.5   # GB a PJ member: 2 places of 1.47 GB (MT_BLOCK_INFLIGHT 2: each place 3 sequences) and the process
PJ_HEAD = {'MT_BLOCK_MTP': '3', 'MT_BLOCK_PIPE': '2', 'MT_BLOCK_RS': '5', 'MT_BLOCK_TOKENS': '1'}
def pj_lines(o):
    s = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''; i = s.find('\nTEXT ')
    return s[:i if i >= 0 else len(s)].splitlines()
def pj_tokens(o):
    for ln in pj_lines(o):
        if ln.startswith('TOKENS '): return [int(x) for x in ln.split()[1:]]
    return []
def pj_gaps(o):   # round 342 (decision 191 (3)): a run's own GAP lines (MT_BLOCK_GAPS=1), the last one a word (a replayed word's is the replay's)
    g = {}
    for ln in pj_lines(o):
        f = ln.split()
        if ln.startswith('GAP ') and len(f) >= 6: g[int(f[2])] = (float(f[3]), int(f[4]), int(f[5]))
    return g
PJ_NEAR = 0.10   # the line (write-correct-spec 5): decision 100's 0.10, one rule for every setting (decision 103), by the word's own distance below the plain run's top, any rank (decision 199). The judge's, not the head's
PJ_DIGIT = 0.00011   # the last digit of the head's four printed decimals (the gap and the distance are each rounded once)
def pj_fdist(o):   # round 355 (decision 199): a forced run's FORCED lines, the last one a position (as pj_gaps): position -> (top1, the forced word, its distance below top1; None from a head before v2.139)
    d = {}
    for ln in pj_lines(o):
        f = ln.split()
        if ln.startswith('FORCED ') and len(f) >= 5:
            try: d[int(f[2])] = (int(f[3]), int(f[4]), float(f[5]) if len(f) >= 6 else None)
            except ValueError: pass   # a line that does not read is no line: pj_judge says "no FORCED line"
    return d
def pj_judge(P, g2, fd):   # round 355 (decision 199; write-correct-spec 5). Pure. P: the run's words; g2: the forced run's GAP lines (pj_gaps: every position of P); fd: its FORCED lines (pj_fdist)
    # -> (ch, faults). ch: a tuple a changed word (P[i] is not the plain choice): (i, P[i], d, top1, top2, gap, allowed, note); d the word's own distance below top1 (None: not known); allowed iff d < PJ_NEAR, whatever its rank
    # faults: where the forced run's own lines disagree (PL-I9): the check's fault, never read as a word inside or outside the line
    ch, faults = [], []
    for i in range(len(P)):
        g, t1, t2 = g2[i]; w = P[i]; ln = fd.get(i)
        if w == t1:
            if ln is not None: faults.append('word %d: a FORCED line (top1 %d, the word %d) where P took the plain choice %d' % (i, ln[0], ln[1], t1))
            continue
        d, note = None, ''
        if ln is None: faults.append('word %d: P took %d, the plain choice %d: no FORCED line' % (i, w, t1))
        elif ln[0] != t1 or ln[1] != w: faults.append('word %d: its FORCED line names top1 %d and the word %d; GAP\'s top1 %d, P\'s word %d' % (i, ln[0], ln[1], t1, w))
        elif ln[2] is None:   # a head before v2.139: no distance. The second word's is the gap (a definition); another rank's is not known there
            if w == t2: d, note = g, ' (the gap: a head before v2.139 says no distance)'
            else: note = ' (a head before v2.139 says no distance, and the word is not the second)'
        else:
            d = ln[2]
            if w == t2 and abs(d - g) > PJ_DIGIT: faults.append('word %d: the second word\'s distance %.4f is not the gap %.4f' % (i, d, g))
            elif d < g - PJ_DIGIT: faults.append('word %d: its distance %.4f is under the top two\'s gap %.4f' % (i, d, g))
        ch.append((i, w, d, t1, t2, g, d is not None and d < PJ_NEAR, note))
    return ch, faults
def pj_forced(tag, o, member_port, extra=None):   # plan 07.1's forced check (write-correct-spec 5): every word of o's TOKENS under the line (decision 100's, one rule for every setting: 103; round 355, decision 199: any word less than 0.10 below the plain run's top, by its own distance); round 342: extra, the run's own switches the forced run needs too (NT2's prefix)
    P = pj_tokens(o)
    if not P: return False, 'no words (MT_BLOCK_TOKENS)'
    rc, fo = head(tag, [member_port], max(128, len(P)), env=dict({'MT_BLOCK_GAPS': '1', 'MT_BLOCK_FORCE': o, 'MT_BLOCK_TOKENS': '1'}, **(extra or {})))
    g2 = pj_gaps(fo)
    if rc != 0 or any(i not in g2 for i in range(len(P))): return False, 'the forced run failed or has no top two (exit %s)' % rc
    ch, faults = pj_judge(P, g2, pj_fdist(fo))
    bad = [c for c in ch if not c[6]]
    g1 = pj_gaps(o)   # round 342: the run's own top two (with MT_BLOCK_GAPS on its head), evidence only
    for c in ch: log('     %s: changed word %d: P took %d, %s below the plain run\'s top %d%s; the plain run\'s top two %.4f apart (top1 %d, top2 %d): %s%s' % (tag, c[0], c[1], '%.4f' % c[2] if c[2] is not None else 'no distance', c[3], c[7], c[5], c[3], c[4], 'allowed' if c[6] else 'NOT ALLOWED',
                     '; the run\'s own top two %.4f apart (top1 %d, top2 %d)' % g1[c[0]] if c[0] in g1 else ''))
    for f in faults: log('     %s: the forced run\'s own lines disagree (PL-I9): %s' % (tag, f))
    same = sorted((abs(g1[i][0] - g2[i][0]), i) for i in range(len(P)) if i in g1 and g1[i][1] == g2[i][1])
    if same: log('     %s: the run\'s own gap against the plain run\'s where both took the same top word: %d words, the largest difference %.4f (word %d), the median %.4f' % (tag, len(same), same[-1][0], same[-1][1], same[len(same) // 2][0]))
    known = [c[2] for c in ch if c[2] is not None]
    return not bad and not faults, '%d changed words, %d not allowed%s%s%s' % (len(ch), len(bad), ' (the furthest %.4f below the plain run\'s top; the line 0.10, any rank)' % max(known) if known else '',
                                   '; THE FORCED RUN\'S OWN LINES DISAGREE %d times (PL-I9; the first: %s)' % (len(faults), faults[0][:100]) if faults else '',
                                   '; its own gaps beside the plain run\'s: %d words, at most %.4f apart' % (len(same), same[-1][0]) if same else '')
def pj_cmp(o):   # CMP <k> <a>-<b> rows=.. rel_mean=.. rel_max=.. maxabs=.. kl=.. same_top=.. gap=.. msg=..
    out = []
    for ln in pj_lines(o):
        if not ln.startswith('CMP '): continue
        f = ln.split(); kv = dict(x.split('=', 1) for x in f[3:] if '=' in x)
        out.append({'k': int(f[1]), 'rel_max': float(kv.get('rel_max', 'nan')), 'same_top': int(kv.get('same_top', -1)), 'msg': int(kv.get('msg', -1))})
    return out

def fd0_case():   # round 355 (decision 199; write-correct-spec 5, PL-I9): the forced check's reader and judge on made lines. Pure: no model, no process of its own
    fo = os.path.join(OUT, 'FD0-forced.txt')
    open(fo, 'w', encoding='utf-8', newline='').write('HEAD x\nGAP 3 2 0.0403 836 1141\nFORCED 3 2 836 279 0.0431\nFORCED 4 3 10 11\nFORCED 5 4 7 8 x\nFORCED 9 2 836 279 0.0612\nTOKENS 5 9 279\nTEXT FORCED 9 9 1 2 0.5\n')
    rd = pj_fdist(fo) == {2: (836, 279, 0.0612), 3: (10, 11, None)}   # the last line a position; a head before v2.139's line (no distance); a distance that is no number: no line; nothing read after TEXT
    def one(w, g, t1, t2, ln):   # one word -> (allowed, or None where P took the plain choice; its distance; how many disagreements)
        ch, fl = pj_judge([w], {0: (g, t1, t2)}, {0: ln} if ln else {})
        return (ch[0][6] if ch else None, ch[0][2] if ch else None, len(fl))
    rank = (one(279, 0.0403, 836, 1141, (836, 279, 0.0431)) == (True, 0.0431, 0) and      # a third word 0.0431 below the top (the shape of PJ2's word 19): allowed by its own distance (refused before decision 199)
            one(7539, 0.0344, 17587, 7539, (17587, 7539, 0.0344)) == (True, 0.0344, 0) and  # the second word: its distance is the gap
            one(11, 0.0, 10, 12, (10, 11, 0.0)) == (True, 0.0, 0))                          # a word that ties the top
    line = (one(7, 0.12, 5, 7, (5, 7, 0.12)) == (False, 0.12, 0) and                        # a far second: outside
            one(8, 0.05, 5, 7, (5, 8, 0.1000)) == (False, 0.1, 0) and one(8, 0.05, 5, 7, (5, 8, 0.0999)) == (True, 0.0999, 0))   # the line itself: 0.1000 outside, 0.0999 inside
    plain = one(5, 0.3, 5, 7, None) == (None, None, 0)                                      # P took the plain choice: no changed word
    old = (one(7, 0.05, 5, 7, (5, 7, None)) == (True, 0.05, 0) and one(7, 0.15, 5, 7, (5, 7, None)) == (False, 0.15, 0) and   # a head before v2.139: the second word by the gap
           one(8, 0.05, 5, 7, (5, 8, None)) == (False, None, 0))                            # ... another rank has no distance: not allowed
    fault = (one(8, 0.05, 5, 7, None)[2] == 1 and one(8, 0.05, 5, 7, None)[0] is False and  # PL-I9: a changed word with no FORCED line
             one(8, 0.05, 5, 7, (6, 8, 0.06))[2] == 1 and one(8, 0.05, 5, 7, (5, 9, 0.06))[2] == 1 and   # another top1; another word
             one(7, 0.0344, 5, 7, (5, 7, 0.05))[2] == 1 and                                 # the second word's distance not the gap
             one(8, 0.0403, 5, 7, (5, 8, 0.01))[2] == 1 and                                 # a distance under the gap
             one(5, 0.3, 5, 7, (5, 8, 0.01))[2] == 1)                                       # a FORCED line where P took the plain choice
    ch3, fl3 = pj_judge([5, 8, 6], {0: (0.5, 5, 7), 1: (0.02, 9, 4), 2: (0.9, 6, 1)}, {1: (9, 8, 0.07)})
    three = len(ch3) == 1 and ch3[0][:7] == (1, 8, 0.07, 9, 4, 0.02, True) and not fl3
    result('FD0', rd and rank and line and plain and old and fault and three, 'the FORCED lines read %s; any rank by its own distance %s; the line (0.1000 outside, 0.0999 inside, a far second outside) %s; the plain choice no changed word %s; a head before v2.139 (the second word by the gap, another rank not allowed) %s; PL-I9\'s six disagreements each said %s; one changed word of three %s' % tuple(
           'ok' if x else 'WRONG' for x in (rd, rank, line, plain, old, fault, three)))
if want('FD0'): fd0_case()

if want('PJ1'):   # PL-J1: the journal with steps in flight, the head killed and resumed
    a = Member(port(), 'PJ1-a', PJ_MEM, need=PJ_NEED); jf = os.path.join(OUT, 'PJ1-journal.txt')
    rc0, o0 = head('PJ1-ref', [a.port], 128, env=PJ_HEAD); r0 = parse(o0)
    p, o1 = head('PJ1-first', [a.port], 128, env=dict(PJ_HEAD, MT_BLOCK_JOURNAL=jf), wait=False)
    t0 = time.time()
    while time.time() - t0 < 600 and p.poll() is None and (open(o1, encoding='utf-8', errors='replace').read().count('\nSTEPTIME ') if os.path.exists(o1) else 0) < 31: time.sleep(0.1)
    p.kill(); time.sleep(1.5)
    rl = sum(1 for ln in open(jf) if ln.startswith('R ')) if os.path.exists(jf) else 0
    rc2, o2 = head('PJ1', [a.port], 128, env=dict(PJ_HEAD, MT_BLOCK_JOURNAL=jf, MT_BLOCK_RESUME='1')); r2 = parse(o2)
    res = [e for e in r2['events'] if e.startswith('RESUME')]; left = [e for e in r2['events'] if 'left its journal' in e]
    result('PJ1', rc0 == 0 and rc2 == 0 and rl > 0 and bool(res) and 'holds' in res[0] and r0['text'] and r2['text'] == r0['text'],
           'exit %s/%s, %d R lines, %s, left the journal %d times, text %s' % (rc0, rc2, rl, res[0][:60] if res else 'no resume', len(left), 'same' if r2['text'] == r0['text'] else 'DIFFERS'))
    stop(a)

if want('PJ2'):   # C.9, PL-J2: the redo with steps in flight
    a = Member(port(), 'PJ2-a', dict(PJ_MEM, MT_BLOCK_CHEAT='garbage:20'), need=PJ_NEED); b = Member(port(), 'PJ2-b', PJ_MEM, need=PJ_NEED); c = Member(port(), 'PJ2-c', PJ_MEM, need=PJ_NEED)
    rc, o = head('PJ2', [a.port, b.port, c.port], 128, env=dict(PJ_HEAD, MT_BLOCK_WANT='3', MT_BLOCK_LAG='1000', MT_BLOCK_GAPS='1')); r = parse(o)   # round 342: GAPS, the evidence (no number changes)
    redo = [e for e in r['events'] if e.startswith('REDO step')]; ended = [e for e in r['events'] if e.startswith('END') and 'outvoted' in e]
    fok, fwhy = pj_forced('PJ2-forced', o, b.port) if rc == 0 else (False, 'not run')
    fb = [e for e in r['events'] if e.startswith('REDO: the steps in flight end here')]   # round 340, phase 3 (decision 188): which path ran (the detail only)
    result('PJ2', rc == 0 and bool(redo) and not ended and bool(r['words']) and fok, 'exit %s, %s; the forced check: %s; %s' % (rc, redo[0][:110] if redo else 'no REDO', fwhy, 'the fallback (D = 1 after the redo)' if fb else 'the steps in flight after the redo'))
    stop(a, b, c)

if want('PJ2i'):   # round 340, phase 3 (decisions 188, 189; PL-J4): PJ2 with the steps in flight kept after the redo (MT_BLOCK_REDO_INFLIGHT=1)
    a = Member(port(), 'PJ2i-a', dict(PJ_MEM, MT_BLOCK_CHEAT='garbage:20'), need=PJ_NEED); b = Member(port(), 'PJ2i-b', PJ_MEM, need=PJ_NEED); c = Member(port(), 'PJ2i-c', PJ_MEM, need=PJ_NEED)
    rc, o = head('PJ2i', [a.port, b.port, c.port], 128, env=dict(PJ_HEAD, MT_BLOCK_WANT='3', MT_BLOCK_LAG='1000', MT_BLOCK_REDO_INFLIGHT='1', MT_BLOCK_GAPS='1')); r = parse(o)   # round 342: GAPS, the evidence (no number changes)
    redo = [e for e in r['events'] if e.startswith('REDO step')]; ended = [e for e in r['events'] if e.startswith('END') and 'outvoted' in e]
    fb = [e for e in r['events'] if e.startswith('REDO: the steps in flight end here')]
    fok, fwhy = pj_forced('PJ2i-forced', o, b.port) if rc == 0 else (False, 'not run')
    nc = [ln for ln in pj_lines(o) if ln.startswith('PIPE D ')]; nc1 = [ln for ln in pj_lines(o) if ln.startswith('PIPE step ') and 'no copy' in ln]   # round 342 (10.6.4): the steps that had no copy (the detail only)
    result('PJ2i', rc == 0 and bool(redo) and not ended and not fb and bool(r['words']) and fok, 'exit %s, %s; the forced check: %s%s; %s%s' % (rc, redo[0][:110] if redo else 'no REDO', fwhy, '; THE FALLBACK RAN (the switch not read)' if fb else '',
           re.search(r'nocopy \d+', nc[0]).group(0) if nc and re.search(r'nocopy \d+', nc[0]) else 'no nocopy count', ' (' + nc1[0][:40] + ')' if nc1 else ''))
    stop(a, b, c)

if ONLY and 'PJ2r' in ONLY and want('PJ2r'):   # round 342 (decision 191 (3); a diagnostic, only when named): CH-I92 by a fresh recomputation: PJ2i with its journal, then a resume of that journal in a new process with the two honest members (new sessions, no redo). The resume reads every recorded step again in the same rows and shapes, so where the redo's run went on from the record's state it chooses the same words (no "left its journal") with the same top two at every step that run sent alone after its replay
    a = Member(port(), 'PJ2r-a', dict(PJ_MEM, MT_BLOCK_CHEAT='garbage:20'), need=PJ_NEED); b = Member(port(), 'PJ2r-b', PJ_MEM, need=PJ_NEED); c = Member(port(), 'PJ2r-c', PJ_MEM, need=PJ_NEED)
    jf = os.path.join(OUT, 'PJ2r-journal.txt')
    rc, o = head('PJ2r', [a.port, b.port, c.port], 128, env=dict(PJ_HEAD, MT_BLOCK_WANT='3', MT_BLOCK_LAG='1000', MT_BLOCK_REDO_INFLIGHT='1', MT_BLOCK_GAPS='1', MT_BLOCK_JOURNAL=jf)); r = parse(o)
    redo = [e for e in r['events'] if e.startswith('REDO step')]
    stop(a)
    rc2, o2 = head('PJ2r-resume', [b.port, c.port], 128, env=dict(PJ_HEAD, MT_BLOCK_WANT='2', MT_BLOCK_LAG='1000', MT_BLOCK_GAPS='1', MT_BLOCK_JOURNAL=jf, MT_BLOCK_RESUME='1')); r2 = parse(o2)
    res = [e for e in r2['events'] if e.startswith('RESUME')]
    win, g1, after = [], {}, False   # the steps the redo's run sent alone after its replay (STEPTIME ... inflight=1, until the first in flight beside another), their GAP lines
    for ln in pj_lines(o):
        if ln.startswith('RESUMED:'): after = True; continue
        if not after: continue
        f = ln.split()
        if ln.startswith('GAP ') and len(f) >= 6: g1[int(f[1])] = (int(f[2]), float(f[3]), int(f[4]), int(f[5]))
        elif ln.startswith('STEPTIME ') and 'inflight=' in ln:
            if 'inflight=1 ' not in ln + ' ': break
            win.append(int(f[1]))
    g2 = {}
    for ln in pj_lines(o2):
        f = ln.split()
        if ln.startswith('GAP ') and len(f) >= 6: g2[int(f[1])] = (int(f[2]), float(f[3]), int(f[4]), int(f[5]))
    left = [e for e in r2['events'] if any(e.startswith('step %d: the replay left its journal' % k) for k in win)]
    diff = [(abs(g1[k][1] - g2[k][1]), k) for k in win if k in g1 and k in g2 and g1[k][0] == g2[k][0] and g1[k][2:] == g2[k][2:]]
    odd = [k for k in win if k not in g1 or k not in g2 or g1[k][0] != g2[k][0] or g1[k][2:] != g2[k][2:]]
    for k in win: log('     PJ2r: step %d: the redo\'s run %s; the fresh resume %s' % (k, 'word %d, top two %.4f apart (%d, %d)' % g1[k] if k in g1 else 'no GAP', 'word %d, top two %.4f apart (%d, %d)' % g2[k] if k in g2 else 'no GAP'))
    mx = max(diff)[0] if diff else -1.0
    result('PJ2r', rc == 0 and bool(redo) and rc2 == 0 and bool(res) and bool(win) and not left and not odd and mx <= 0.002,
           'exits %s/%s; %s; %s; the steps sent alone after the replay: %s; the resume left its journal there %d times%s; the top two the same at %d of %d, the gaps at most %.4f apart' % (
           rc, rc2, redo[0][:60] if redo else 'NO REDO', res[0][:50] if res else 'NO RESUME', '%d-%d' % (win[0], win[-1]) if win else 'none', len(left), ' (' + left[0][:90] + ')' if left else '', len(diff), len(win), mx))
    stop(b, c)

if ONLY and 'NT2' in ONLY and want('NT2'):   # round 342 (decision 191 (3); a diagnostic, only when named): the D = 1 and D = 2 MTP paths with no redo on PJ2's own text, each by the forced check: a word outside decision 103's line (as decision 199 widened it: any word less than 0.10 below the plain run's top) here is the path's own, never a redo's
    a = Member(port(), 'NT2-a', PJ_MEM, need=PJ_NEED)
    pf = os.path.join(OUT, 'NT2-prefix.txt'); open(pf, 'w', encoding='utf-8', newline='').write('A home router acts like a smart gatekeeper. It decides incoming packets by letting them based on')   # PJ2's words 0-18 (round 340's PJ2 and PJ2i)
    px = {'MT_BLOCK_PREFIX_FILE': pf}
    rc1, o1 = head('NT2-d1', [a.port], 64, env=dict(px, MT_BLOCK_MTP='3', MT_BLOCK_RS='5', MT_BLOCK_TOKENS='1', MT_BLOCK_GAPS='1'))
    f1 = pj_forced('NT2-d1-forced', o1, a.port, px) if rc1 == 0 else (False, 'not run')
    rc2, o2 = head('NT2-d2', [a.port], 64, env=dict(PJ_HEAD, MT_BLOCK_GAPS='1', **px))
    f2 = pj_forced('NT2-d2-forced', o2, a.port, px) if rc2 == 0 else (False, 'not run')
    result('NT2', rc1 == 0 and rc2 == 0 and f1[0] and f2[0], 'exits %s/%s; the D = 1 MTP path: %s; the D = 2 MTP path: %s' % (rc1, rc2, f1[1], f2[1]))
    stop(a)

if want('PJ3'):   # PL-J3: CMP with steps in flight, two honest members
    a = Member(port(), 'PJ3-a', PJ_MEM, need=PJ_NEED); b = Member(port(), 'PJ3-b', PJ_MEM, need=PJ_NEED)
    rc, o = head('PJ3', [a.port, b.port], 128, env=dict(PJ_HEAD, MT_BLOCK_CMP='1', MT_BLOCK_WANT='2', MT_BLOCK_LAG='1000')); r = parse(o)
    cm = pj_cmp(o); bad = [x for x in cm if x['rel_max'] != 0 or x['same_top'] != 1]; nomsg = [x for x in cm if x['msg'] < 0]
    missing = sorted(set(r['steps']) - set(x['k'] for x in cm))
    result('PJ3', rc == 0 and bool(cm) and not bad and not nomsg and not missing, 'exit %s, %d CMP lines (%d steps resolved), %d above 0 or another top word, %d without msg, steps without a CMP line %s' % (rc, len(cm), len(r['steps']), len(bad), len(nomsg), missing[:5]))
    stop(a, b)

if want('PJ4'):   # PJ3 with the follower's garbage from its 20th message
    a = Member(port(), 'PJ4-a', PJ_MEM, need=PJ_NEED); b = Member(port(), 'PJ4-b', dict(PJ_MEM, MT_BLOCK_CHEAT='garbage:20'), need=PJ_NEED)
    rc, o = head('PJ4', [a.port, b.port], 128, env=dict(PJ_HEAD, MT_BLOCK_CMP='1', MT_BLOCK_WANT='2', MT_BLOCK_LAG='1000')); r = parse(o)
    cm = pj_cmp(o); first = next((x for x in cm if x['rel_max'] > 0), None)
    result('PJ4', rc == 0 and first is not None and abs(first['msg'] - 19) <= 3, 'exit %s, the first CMP line above 0: %s' % (rc, ('step %d, message %d, rel_max %.3e' % (first['k'], first['msg'], first['rel_max'])) if first else 'none'))
    stop(a, b)

if want('PJ5'):   # LOCAL with D >= 2: refused, naming 04.10
    rc, o = head('PJ5', [port()], 8, env=dict(PJ_HEAD, MT_BLOCK_LOCAL='1'))
    err = open(o + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(o + '.err') else ''
    result('PJ5', rc == 1 and '04.10' in err, 'exit %s, %s' % (rc, 'its line names 04.10' if '04.10' in err else 'no 04.10 in its line'))

# --- plan 07.11 (block-layer-spec 5 and 7, D.11): the rows table and the guess count chosen at the start (GK1-GK4)
GK_P = os.environ.get('LAB_SUITE_MTP_P', '0.85,0.75,0.65,0.55,0.45,0.35,0.3,0.25')   # a placeholder until 07.4's G3 writes p_1..p_8 (named)
def gk_wps(o):   # words a second of a head's run: its words over its steps' time (the prompt step left out)
    r = parse(o); t = sum(v[0][0] for k, v in r['steps'].items() if k > 0) / 1000.0
    return (r['words'] or 0) / t if t > 0 else 0.0
def gk_auto_line(o): return next((ln for ln in pj_lines(o) if ln.startswith('MTP auto: k ')), '')

if want('GK1') or want('GK4'):
    gk = Member(port(), 'GK1-a', {'MT_BLOCK_RS': '8'})
    if want('GK1'):
        j = own_hello(gk); rm = j.get('rows_ms') or []
        tl = next((ln for ln in open(gk.out, encoding='utf-8', errors='replace').read().splitlines() if ln.startswith('MEMBER rows table:')), '')
        nums = [float(x) for x in re.findall(r'(\d+\.\d+)', tl.split('ms for')[0])] if tl else []
        rising = len(rm) == 8 and rm[7] > rm[0] and all(rm[i + 1] >= 0.9 * rm[i] for i in range(7))
        result('GK1', rising and j.get('rs') == 8 and len(nums) == 8 and all(abs(a - b) < 0.01 for a, b in zip(nums, rm)), 'rows_ms %s, rs %s, its log %s' % (rm, j.get('rs'), 'the same' if nums == [round(x, 2) for x in rm] else tl[:80]))
    if want('GK4'):
        rc, o = head('GK4', [gk.port], 128, env={'MT_BLOCK_MTP': 'auto', 'MT_BLOCK_MTP_P': GK_P, 'MT_BLOCK_TOKENS': '1'})
        fok, fwhy = pj_forced('GK4-forced', o, gk.port) if rc == 0 else (False, 'not run')
        result('GK4', rc == 0 and bool(gk_auto_line(o)) and fok, 'exit %s, %s; the forced check: %s' % (rc, gk_auto_line(o)[:90] or 'no MTP auto line', fwhy))
    stop(gk)

def gk_line_best(ln):   # round 348 (decision 194 (4)): the k an MTP auto line's own E_k/T_k figures make best, read back (choose_k's argmax) -> (that k, {k: E_k/T_k}); -1 when the line has none
    fig = {int(k_): float(e_) / float(t_) for k_, e_, t_ in re.findall(r'(\d+):([0-9.]+)/([0-9.]+)', ln.split('E_k/T_k ms:', 1)[1]) if float(t_) > 0} if 'E_k/T_k ms:' in ln else {}
    return (max(fig, key=lambda x: fig[x]) if fig else -1), fig
def gk_texts(tx):   # round 348: the sweep's k grouped by their text: "1=3 2 4=5" (k joined by = gave one text)
    grp = {}
    for k_ in sorted(tx): grp.setdefault(tx[k_], []).append(str(k_))
    return ' '.join('='.join(g_) for g_ in sorted(grp.values(), key=lambda g_: int(g_[0])))
if want('GK2'):   # a timing case: alone, ten passes. Round 348 (decision 194 (4)): each k gives its own text (GC-I1), so the sweep compares k on different texts: no verdict across k; auto's k read back from its own line, its words a second against the sweep's run at its own k (one text), its text by the forced check
    g2 = Member(port(), 'GK2-a', {'MT_BLOCK_RS': '8'}); w = {}; tx = {}
    for k in range(1, 6):
        rc, o = head('GK2-k%d' % k, [g2.port], 128, env={'MT_BLOCK_MTP': str(k), 'MT_BLOCK_RS': '8'}); w[k] = gk_wps(o) if rc == 0 else 0.0; tx[k] = (parse(o)['text'] or '') if rc == 0 else ''
    rc, o = head('GK2-auto', [g2.port], 128, env={'MT_BLOCK_MTP': 'auto', 'MT_BLOCK_MTP_P': GK_P, 'MT_BLOCK_TOKENS': '1'}); wa = gk_wps(o) if rc == 0 else 0.0
    m = re.search(r'MTP auto: k (\d+)', gk_auto_line(o)); ka = int(m.group(1)) if m else -1
    kl, kfig = gk_line_best(gk_auto_line(o)); kb = max(w, key=lambda x: w[x])
    chose = ka >= 1 and kl >= 1 and ka in kfig and kfig[ka] >= 0.995 * kfig[kl]   # choose_k's own argmax, within the line's rounding
    ta = (parse(o)['text'] or '') if rc == 0 else ''; own = ka in w and w[ka] > 0 and tx.get(ka) == ta and abs(wa - w[ka]) <= 0.05 * w[ka]   # one text: auto at its k against the fixed run at that k
    fok, fwhy = pj_forced('GK2-forced', o, g2.port) if rc == 0 else (False, 'not run')   # GC-I1: auto's text by 07.1's forced check, as GK4
    result('GK2', rc == 0 and chose and own and fok, 'auto k %d (its line\'s best k %d) at %.2f words/s, the sweep\'s k %d at %.2f on %s text (within 5%% wanted); the forced check: %s; the sweep %s, its texts %s (k joined by = gave one text), the fastest k %d (evidence only: other texts); %s' % (
        ka, kl, wa, ka, w.get(ka, 0.0), 'the same' if tx.get(ka) == ta else 'ANOTHER', fwhy, ' '.join('%d:%.2f' % (k, w[k]) for k in sorted(w)), gk_texts(tx), kb, gk_auto_line(o)[:200]))
    stop(g2)

if want('GK5'):   # round 964 (block-layer-spec 7, D.11; G.29 (q)): every k on one text. A plain run's words forced at k 1 to 5 (MT_BLOCK_FORCE, a test switch, with MT_BLOCK_MTP at D = 1: a guess stays when it is the forced word): each run writes the plain run's words, says so in its FORCE line, and its words a second are compared on that one text. A timing case: alone, ten passes
    g5 = Member(port(), 'GK5-a', {'MT_BLOCK_RS': '8'}); w5 = {}; t5 = {}; f5 = {}
    rc0, o0 = head('GK5-plain', [g5.port], 128, env={'MT_BLOCK_TOKENS': '1', 'MT_BLOCK_RS': '8'}); T0 = pj_tokens(o0) if rc0 == 0 else []; w0 = gk_wps(o0) if rc0 == 0 else 0.0
    for k in range(1, 6):
        rc, o = head('GK5-k%d' % k, [g5.port], 128, env={'MT_BLOCK_MTP': str(k), 'MT_BLOCK_RS': '8', 'MT_BLOCK_FORCE': o0, 'MT_BLOCK_TOKENS': '1'})
        w5[k] = gk_wps(o) if rc == 0 else 0.0; t5[k] = pj_tokens(o) if rc == 0 else []
        f5[k] = any(ln.find('FORCE: ') >= 0 and ln.find('a forced run with MTP\'s guesses (%d a step)' % k) >= 0 for ln in pj_lines(o))
    one = bool(T0) and all(len(t5[k]) >= len(T0) - 1 and t5[k] == T0[:len(t5[k])] for k in t5)   # a forced run stops one word before its file's end (n_stop)
    kb5 = max(w5, key=lambda x: w5[x]) if w5 else -1
    result('GK5', rc0 == 0 and one and all(f5.values()) and all(v > 0 for v in w5.values()), 'the plain run %d words at %.2f words/s; forced at k 1-5: one text %s; each FORCE line names its guesses %s; words/s %s; the fastest k %d on this one text' % (
        len(T0), w0, 'yes' if one else 'NO (%s)' % ' '.join('%d:%d' % (k, len(t5[k])) for k in sorted(t5)), 'yes' if all(f5.values()) else 'NO', ' '.join('%d:%.2f' % (k, w5[k]) for k in sorted(w5)), kb5))
    stop(g5)

if want('GK3'):   # a member before v2.55 (no rows_ms) and an auto head
    g3 = Member(port(), 'GK3-old', {'MT_BLOCK_RS': '8'}, exe=OWN_OLD_EXE) if os.path.exists(OWN_OLD_EXE) else None
    if g3 is None or not g3.ready: result('GK3', False, 'the old binary %s: %s' % (OWN_OLD_EXE, 'missing' if g3 is None else 'not ready'))
    else:
        rc, o = head('GK3', [g3.port], 64, env={'MT_BLOCK_MTP': 'auto', 'MT_BLOCK_MTP_P': GK_P}); al = gk_auto_line(o)
        result('GK3', rc == 0 and 't1/t512 line' in al, 'exit %s, %s' % (rc, al[:120] or 'no MTP auto line'))
    if g3: stop(g3)

# --- plan 07.13 (block-layer-spec 8c): the card's register (CB3) and a CPU member without a card backend (CB4)
def cb_list():   # the live entries' pids by `mt-block card-list`
    try: out = subprocess.run([ARGS.exe, 'card-list'], capture_output=True, text=True, timeout=30).stdout
    except Exception: return None
    return [int(m) for m in re.findall(r'^ENTRY \d+ pid (\d+)', out, re.M)]
def cb_modules(pid):   # the module names of a process (tasklist /m), lower-case
    try: out = subprocess.run(['tasklist', '/m', '/fi', 'PID eq %d' % pid, '/fo', 'csv', '/nh'], capture_output=True, text=True, timeout=30).stdout
    except Exception: return None
    return out.lower()

if want('CB3'):
    hs = [subprocess.Popen([ARGS.exe, 'card-hold', '2', '100'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) for _ in range(3)]; procs.extend(hs)
    time.sleep(3); l0 = cb_list() or []
    seen = all(h.pid in l0 for h in hs)
    hs[0].kill(); t0 = time.time(); gone = None
    while time.time() - t0 < 15:
        l1 = cb_list() or []
        if hs[0].pid not in l1: gone = time.time() - t0; break
        time.sleep(0.5)
    l2 = cb_list() or []; kept = all(h.pid in l2 for h in hs[1:])
    for h in hs:
        try: h.kill()
        except Exception: pass
    result('CB3', seen and gone is not None and gone <= 10 and kept, 'the three listed %s; the killed one gone after %s s; the two others %s' % (seen, '%.1f' % gone if gone is not None else 'NEVER', 'kept' if kept else 'NOT kept'))

if want('CB4'):
    co = Member(port(), 'CB4-cpuonly', {'MT_BLOCK_NGL': '0', 'MT_BLOCK_CPU_ONLY': '1'})
    mods = cb_modules(co.p.pid) or ''
    s = open(co.out, encoding='utf-8', errors='replace').read()
    m = re.search(r'kind: (.*)', s); kind_co = m.group(1) if m else '?'
    stop(co)
    dm = Member(port(), 'CB4-default', {'MT_BLOCK_NGL': '0'})
    mods_d = cb_modules(dm.p.pid) or ''
    s2 = open(dm.out, encoding='utf-8', errors='replace').read()
    m2 = re.search(r'kind: (.*)', s2); kind_d = m2.group(1) if m2 else '?'
    stop(dm)
    log('     CB4: a default CPU member (MT_BLOCK_NGL 0) %s nvcuda.dll; its kind %s, the CPU-only one\'s %s (%s) (the founder\'s numerics question: block-layer-spec 8c)' % ('HAS' if 'nvcuda.dll' in mods_d else 'has no', kind_d, kind_co, 'the same' if kind_d == kind_co else 'THEY DIFFER'))
    result('CB4', co.ready and bool(mods) and 'nvcuda.dll' not in mods and 'ggml-cuda.dll' not in mods, 'the CPU-only member: ready %s, nvcuda.dll %s, ggml-cuda.dll %s' % (co.ready, 'loaded' if 'nvcuda.dll' in mods else 'not loaded', 'loaded' if 'ggml-cuda.dll' in mods else 'not loaded'))

# --- plan 07.15 (block-layer-spec 7, "The asking device's own room"): HR1, HR2, HW1, HW2
HR_WRITER = os.environ.get('LAB_SUITE_WRITER', os.path.join(TREE, r'models\Qwen3.5-0.8B-Q8_0.gguf'))
def hr_room(o):   # (need, part, writer, keep) in GB from the head's "HEAD room: ..." line, or None
    for ln in pj_lines(o):
        m = re.match(r'HEAD room: ([0-9.]+) GB needed \(its part ([0-9.]+), the writer ([0-9.]+), the keep ([0-9.]+)\)', ln)
        if m: return tuple(float(x) for x in m.groups())
    return None
def hw_ratio(o):   # the median ms of steps 1-60 over steps 61-128's (one word a step: no guesses)
    r = parse(o); a = [v[0][0] for k, v in r['steps'].items() if 1 <= k <= 60]; b = [v[0][0] for k, v in r['steps'].items() if 61 <= k <= 128]
    return statistics.median(a) / statistics.median(b) if a and b else -1.0

if want('HR2'):
    rc, o = head('HR2', [port()], 8, env={'MT_BLOCK_TEST_FREE_MB': '1000'})
    err = open(o + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(o + '.err') else ''
    result('HR2', rc == 1 and 'HEAD cannot start: not enough memory' in err, 'exit %s, %s' % (rc, next((ln for ln in err.splitlines() if 'not enough memory' in ln), 'no refusal line')[:120]))

if want('HR1') or want('HW2') or want('HW1'):
    hm = Member(port(), 'HR-a', {'MT_BLOCK_RS': '5'})
    if want('HR1'):
        rc0, o0 = head('HR1-figure', [hm.port], 8, env={'MT_BLOCK_TEST_FREE_MB': '1000000'}); fig = hr_room(o0)
        if not fig: result('HR1', False, 'no "HEAD room" line (exit %s)' % rc0)
        else:
            fm = int((fig[1] + fig[3] + 0.3) * 1024)
            rc, o = head('HR1', [hm.port], 64, env={'MT_BLOCK_TEST_FREE_MB': str(fm), 'MT_BLOCK_WRITER': HR_WRITER}); r = parse(o)
            left = any('the writer left out' in ln for ln in pj_lines(o)); g = re.search(r'GUESSED (\d+)', '\n'.join(pj_lines(o)))
            result('HR1', rc == 0 and left and g is not None and int(g.group(1)) > 0, 'exit %s, its part %.1f GB, free given %d MB, the writer left out %s, guessed %s' % (rc, fig[1], fm, left, g.group(1) if g else '?'))
    if want('HW2'):
        rc1, o1 = head('HW2-cold', [hm.port], 128, env={'MT_BLOCK_HEAD_WARM': '0'}); r1 = parse(o1)
        rc2, o2 = head('HW2-warm', [hm.port], 128); r2 = parse(o2)
        warmed = any(ln.startswith('HEAD warmed') for ln in open(o2 + '.err', encoding='utf-8', errors='replace').read().splitlines()) if os.path.exists(o2 + '.err') else False
        result('HW2', rc1 == 0 and rc2 == 0 and warmed and r1['text'] and r1['text'] == r2['text'], 'exit %s/%s, warmed %s, the texts %s' % (rc1, rc2, warmed, 'equal' if r1['text'] == r2['text'] else 'DIFFER'))
    if want('HW1'):   # a timing case: alone, ten passes
        rc1, o1 = head('HW1-cold', [hm.port], 128, env={'MT_BLOCK_HEAD_WARM': '0'}); rc2, o2 = head('HW1-warm', [hm.port], 128)
        q1, q2 = hw_ratio(o1), hw_ratio(o2)
        result('HW1', rc1 == 0 and rc2 == 0 and 0 < q2 <= 1.10, 'steps 1-60 against 61-128: %.2fx with the warm-up, %.2fx without (B.18: 1.3-1.5x expected without)' % (q2, q1))
    stop(hm)

# --- plan 07.16 (E-08, block-layer-spec I16): a long prompt holds another session's step one message at most
def e8_steptimes(o, seen):   # the new STEPTIME lines of o since the last call, each with the time it was seen (seen: {k: (t, ms)})
    if not os.path.exists(o): return
    for ln in pj_lines(o):
        m = re.match(r'STEPTIME (\d+) ([0-9.]+)', ln)
        if m and int(m.group(1)) not in seen: seen[int(m.group(1))] = (time.time(), float(m.group(2)))

if want('E8'):
    e8m = Member(port(), 'E8-m', {'MT_BLOCK_PLACES': '4'})   # round 340 (decision 180 (5)): 'E8-a' was the head 'E8-A''s file on Windows
    mt = re.search(r'512 rows in ([0-9.]+) ms', open(e8m.out, encoding='utf-8', errors='replace').read()); t512 = float(mt.group(1)) if mt else -1.0
    lp = os.path.join(OUT, 'E8-prompt.txt'); lc = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'long-context.txt'), encoding='utf-8').read()
    open(lp, 'w', encoding='utf-8', newline='').write(lc + '\n\nSummarize the text above in five points.')   # round 340 (decision 180 (30)): once (twice: 2,782 positions, over a place's 2,048: refused)
    pb, ob = head('E8-B', [e8m.port], 128, wait=False); sb = {}; sa = {}
    t0 = time.time()
    while time.time() - t0 < 600 and pb.poll() is None and len(sb) < 20: e8_steptimes(ob, sb); time.sleep(0.05)
    tA = time.time(); pa, oa = head('E8-A', [e8m.port], 8, env={'MT_BLOCK_PROMPT_FILE': lp, 'MT_BLOCK_TEST_FREE_MB': '1000000'}, wait=False); tA1 = None   # (MT_BLOCK_TEST_FREE_MB: the second head on one PC: 07.15's own check would count B's mapped pages of the same file again; the suite's guard stands)
    while time.time() - tA < 900 and (pb.poll() is None or pa.poll() is None):
        e8_steptimes(ob, sb); e8_steptimes(oa, sa)
        if tA1 is None and 0 in sa: tA1 = sa[0][0]
        time.sleep(0.05)
    e8_steptimes(ob, sb); e8_steptimes(oa, sa)
    if tA1 is None and 0 in sa: tA1 = sa[0][0]
    rows0 = next((int(m.group(1)) for m in [re.search(r'STEPTIME 0 [0-9.]+ member=\S+ rows=(\d+)', '\n'.join(pj_lines(oa)))] if m), 0)
    bt = [v[1] for k, v in sb.items() if k > 0]; med = statistics.median(bt) if bt else -1.0
    during = [(k, v[1]) for k, v in sorted(sb.items()) if k > 0 and tA1 is not None and tA <= v[0] <= tA1 + 0.1]
    worst = max((ms for _, ms in during), default=-1.0)
    ok = pb.returncode == 0 and pa.returncode == 0 and t512 > 0 and rows0 > 1024 and len(during) >= 1 and worst <= med + t512
    result('E8', ok, 'the prompt %d rows; B\'s median %.1f ms, the member\'s t512 %.1f ms; %d of B\'s steps during A\'s prompt, the worst %.1f ms (at most %.1f)' % (rows0, med, t512, len(during), worst, med + t512))
    stop(e8m)

# --- plan 04.3 (chain-spec 2 and 16): a head of several blocks, in the star (CH1-CH8b). Fake members (chain-spec 15) in
# blocks [25,30), [30,35), [35,40) of the mini; CH7 and CH8 the real mini in [25,33) and [33,40). The lines of blocks 2..N
# begin "b<k> " in the head's log; block 1's and the chain's own lines as before
CH_CUTS = '30,35'
CH_BLOCKS = ((25, 30), (30, 35), (35, None))
REF_FAKE_C3 = {}
def cparse(out):   # parse() for a chain: r['bev'][k] block k's lines (the prefix stripped), its step lines among r['events'] too
    r = {'steps': {}, 'events': [], 'text': None, 'words': None, 'bev': {}}
    if not os.path.exists(out): return r
    s = open(out, encoding='utf-8', errors='replace').read(); i = s.find('\nTEXT '); r['text'] = s[i + 6:] if i >= 0 else None
    for ln in s[:i if i >= 0 else len(s)].splitlines():
        m = re.match(r'b(\d+) (.*)$', ln); b = 1
        if m: b, ln = int(m.group(1)), m.group(2)
        r['bev'].setdefault(b, []).append(ln)
        if ln.startswith('STEPTIME ') and not m:
            f = ln.split(); k = int(f[1]); r['steps'].setdefault(k, []).append((float(f[2]), int(f[3].split('=')[1]), int(f[4].split('=')[1])))
        elif ln.startswith('WORDS '): r['words'] = int(ln.split()[1])
        elif ln.startswith('step ') or ln.startswith(('PROMOTE', 'RELEASE', 'TIMED', 'KILL', 'FREEZE', 'END', 'RESUME', 'CHECKED', 'RETRACT', 'REDO', 'CHECK ', 'PENALTY', 'CLEAN', 'LATE OUTVOTE', 'UNCHECKED', 'EXAM', 'CARD', 'HEAD chain')): r['events'].append(ln)
    return r
def chain_head(tag, groups, cuts=CH_CUTS, n_gen=128, env=None, faults=None, timeout=900):   # groups: one list of ports a block
    e = dict(os.environ); e.setdefault('MT_BLOCK_PAUSE_MAX_S', '10'); e.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_CUTS': cuts}); e.update(env or {})
    guard(HEAD_GB, 'head ' + tag)
    out = os.path.join(OUT, tag + '.txt')
    args = [ARGS.exe, 'head', MODEL, '25', str(n_gen), out, '/'.join(','.join(str(x) for x in g) for g in groups)] + ([faults] if faults else [])
    p = subprocess.Popen(args, stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p)
    try: p.wait(timeout)
    except subprocess.TimeoutExpired: p.kill(); return None, out
    return p.returncode, out
def ch_members(tag, per=1, envs=None):   # per fake members a block of CH_BLOCKS; envs[(block, i)]: a member's own switches
    ms = []
    for b, (lo, hi) in enumerate(CH_BLOCKS):
        ms.append([Member(port(), '%s-b%d-%d' % (tag, b + 1, i), dict((envs or {}).get((b, i), {})), split=lo, end=hi, fake=True) for i in range(per)])
    return ms
def ch_ref():   # the three blocks' text, one fake member a block (CH1's), once a suite run
    if 128 not in REF_FAKE_C3:
        ms = ch_members('CH-ref'); _, o = chain_head('CH-ref', [[m.port for m in g] for g in ms], env=fk_env()); REF_FAKE_C3[128] = cparse(o)['text']; stop(*[m for g in ms for m in g])
    return REF_FAKE_C3[128]
def ch_lines(r, b, word): return [e for e in r['bev'].get(b, []) if word in e]
def ch1_case():
    ms = ch_members('CH1'); ports = [[m.port for m in g] for g in ms]
    ready = all(m.ready for g in ms for m in g); lasts = [m.last for g in ms for m in g]
    rc1, o1 = chain_head('CH1-a', ports, env=fk_env()); rc2, o2 = chain_head('CH1-b', ports, env=fk_env()); r1, r2 = cparse(o1), cparse(o2)
    if r1['text']: REF_FAKE_C3[128] = r1['text']
    i1 = check_I1(r1); said = [e for e in r1['events'] if e.startswith('HEAD chain: 3 blocks')]
    result('CH1', ready and lasts == [29, 34, 39] and rc1 == 0 and rc2 == 0 and bool(r1['text']) and r1['text'] == r2['text'] and i1[0] and bool(said),
           'members ready %s, their last layers %s ([29, 34, 39] wanted); exits %s, %s; the two texts %s (%d chars); I1 %s; %s' % (ready, lasts, rc1, rc2, 'the same' if r1['text'] == r2['text'] else 'DIFFER', len(r1['text'] or ''), i1[1], (said or ['NO "HEAD chain" LINE'])[0][:80]))
    stop(*[m for g in ms for m in g])
def ch2_case():
    ref = ch_ref(); ms = ch_members('CH2', 2)
    rc, o = chain_head('CH2', [[m.port for m in g] for g in ms], env=fk_env()); r = cparse(o); i1 = check_I1(r)
    result('CH2', rc == 0 and r['text'] == ref and i1[0], 'exit %s; text %s; I1 %s' % (rc, same(r, ref), i1[1]))
    stop(*[m for g in ms for m in g])
def ch3_case():
    ref = ch_ref(); ms = ch_members('CH3', 2)
    rc, o = chain_head('CH3', [[m.port for m in g] for g in ms], env=fk_env(), faults='%d@30' % ms[1][0].p.pid); r = cparse(o); i1 = check_I1(r)
    gone = [e for e in ch_lines(r, 2, 'is gone') if '(port %d)' % ms[1][0].port in e]; ends = [e for e in r['events'] if e.startswith('END')]
    result('CH3', rc == 0 and r['text'] == ref and i1[0] and 30 in r['steps'] and bool(gone) and not ends,
           'exit %s; text %s; I1 %s; block 2\'s lead: %s; END lines %s' % (rc, same(r, ref), i1[1], (gone or ['NOT SEEN GONE'])[0][:90], ends[:1]))
    stop(*[m for g in ms for m in g])
def ch4_case():
    ref = ch_ref(); ms = ch_members('CH4', 2)
    rc, o = chain_head('CH4', [[m.port for m in g] for g in ms], env=fk_env(), faults='%d@30:freeze' % ms[2][0].p.pid); r = cparse(o); i3 = check_I3(r)
    dropped = [e for e in ch_lines(r, 3, 'gave no answer within') if '(port %d)' % ms[2][0].port in e]
    result('CH4', rc == 0 and r['text'] == ref and i3[0] and bool(dropped), 'exit %s; text %s; I3 %s; block 3\'s lead: %s' % (rc, same(r, ref), i3[1], (dropped or ['NOT DROPPED'])[0][:100]))
    stop(*[m for g in ms for m in g])
def ch5_case():
    ref = ch_ref(); ms = ch_members('CH5'); j = Member(port(), 'CH5-join', {'MT_BLOCK_FAKE_MS': '10,100'}, split=25, end=30, fake=True)
    rc, o = chain_head('CH5', [[m.port for m in g] for g in ms], env=fk_env(MT_BLOCK_JOIN='b1:%d@20' % j.port)); r = cparse(o)
    pro = [int(m.group(1)) for e in ch_lines(r, 1, 'PROMOTE step') if 'port %d leads' % j.port in e for m in [re.search(r'PROMOTE step (\d+)', e)] if m]
    result('CH5', rc == 0 and r['text'] == ref and bool(pro) and min(pro) <= 64, 'exit %s; text %s; the joiner promoted at step %s (by 64 wanted)' % (rc, same(r, ref), min(pro) if pro else 'NEVER'))
    stop(*[m for g in ms for m in g], j)
def ch6_case():
    ref = ch_ref(); tf = os.path.join(OUT, 'CH6.trust')
    for x in (tf, tf + '.evidence.jsonl'):
        if os.path.exists(x): os.replace(x, x + '.old')
    b2 = [Member(port(), 'CH6-b2-%d' % i, {'MT_BLOCK_CHEAT': 'skip:20'} if i == 0 else {}, split=30, end=35, fake=True) for i in range(3)]   # its lead skips message 20 (the fake's switch: its rows differ from there on)
    ms = [[Member(port(), 'CH6-b1-0', split=25, end=30, fake=True)], b2, [Member(port(), 'CH6-b3-0', split=35, fake=True)]]
    rc, o = chain_head('CH6', [[m.port for m in g] for g in ms], env=fk_env(MT_BLOCK_TRUST=tf, MT_BLOCK_WANT='3', MT_BLOCK_MAX='3')); r = cparse(o)
    pen = ch_lines(r, 2, 'PENALTY'); retr = [e for e in r['bev'].get(1, []) if e.startswith('RETRACT')]; redo = [e for e in r['bev'].get(1, []) if e.startswith('REDO step')]
    ev = open(tf + '.evidence.jsonl', encoding='utf-8', errors='replace').read() if os.path.exists(tf + '.evidence.jsonl') else ''
    result('CH6', rc == 0 and r['text'] == ref and bool(pen) and bool(retr) and bool(redo) and b2[0].name in ev,
           'exit %s; text %s; block 2\'s PENALTY %s; RETRACT %s; REDO %s; the evidence names block 2\'s lead (its key) %s' % (rc, same(r, ref), (pen or ['NONE'])[0][:70], len(retr), len(redo), b2[0].name in ev))
    stop(*[m for g in ms for m in g])
def ch7_run(tag, faults_from=None):
    a = Member(port(), tag + '-b1', split=25, end=33); bs = [Member(port(), '%s-b2-%d' % (tag, i), split=33) for i in range(2 if faults_from else 1)]
    rc, o = chain_head(tag, [[a.port], [m.port for m in bs]], cuts='33', n_gen=64, faults=('%d@29' % bs[0].p.pid) if faults_from else None); r = cparse(o)
    stop(a, *bs); return rc, r, a.last
def ch7_case():
    rc, r, la = ch7_run('CH7')
    result('CH7', rc == 0 and la == 32 and r['text'] == REF64, 'exit %s; block 1\'s member ends at layer %s (32 wanted); text %s REF64 (the parts against the whole: any difference is a quality change, the founder\'s)' % (rc, la, same(r, REF64)))
def ch8_case():
    rc, r, _ = ch7_run('CH8', faults_from=29)
    result('CH8', rc == 0 and r['text'] == REF64 and check_I1(r)[0], 'exit %s; text %s REF64; I1 %s' % (rc, same(r, REF64), check_I1(r)[1]))
def ch8b_case():
    ref = ch_ref(); st = subprocess.run([ARGS.exe, 'selftest'], capture_output=True, text=True).stdout
    m = re.search(r"CH8b's seed (\d+)", st); seed = m.group(1) if m else '8'
    ms = ch_members('CH8b', 2)
    rc, o = chain_head('CH8b', [[m.port for m in g] for g in ms], env=fk_env(MT_BLOCK_CHECK='0.5', MT_BLOCK_CHECK_SEED=seed)); r = cparse(o)
    c1 = [e for e in r['bev'].get(1, []) if e.startswith('CHECK b1 step') and 'this block is checked' in e]
    c2 = [e for e in r['bev'].get(2, []) if e.startswith('CHECK b2 step') and 'this block is not checked' in e]
    told = [mm.tag for g in ms for mm in g if 'check' in open(mm.out, encoding='utf-8', errors='replace').read().lower()]
    result('CH8b', rc == 0 and r['text'] == ref and bool(c1) and bool(c2) and not told,
           'exit %s; text %s; seed %s; %s; %s; members whose log holds "check": %s' % (rc, same(r, ref), seed, (c1 or ['NO "CHECK b1 ... checked"'])[0][:70], (c2 or ['NO "CHECK b2 ... not checked"'])[0][:70], told or 'none'))
    stop(*[m for g in ms for m in g])
if want('CH1'): ch1_case()
if want('CH2'): ch2_case()
if want('CH3'): ch3_case()
if want('CH4'): ch4_case()
if want('CH5'): ch5_case()
if want('CH6'): ch6_case()
if want('CH7'): ch7_case()
if want('CH8'): ch8_case()
if want('CH8b'): ch8b_case()

# --- plan 04.4 steps 3-5 (chain-spec 17.9a, 17.9b (A)): the chained star (MT_BLOCK_RING=1): every hop via head, the protocol on it
def ring_env(**kw): e = fk_env(MT_BLOCK_RING='1'); e.update(kw); return e
def ring_checks(r):   # (n, faults) of the head's "CHAIN CHECKS n ...; f faults found", or (-1, -1)
    for e in r['bev'].get(1, []):
        mm = re.match(r'CHAIN CHECKS (\d+) .*; (\d+) faults found', e)
        if mm: return int(mm.group(1)), int(mm.group(2))
    return -1, -1
def mlog(m): return open(m.out, encoding='utf-8', errors='replace').read() if os.path.exists(m.out) else ''
def all_lines(r, word): return [e for b in r['bev'] for e in r['bev'][b] if word in e]
def ring_dropped(r, port, word=''): return [e for e in all_lines(r, '(port %d)' % port) if word in e and ('dropped' in e or 'excluded' in e or 'not taken again' in e)]
def ch9a_case():
    ref = ch_ref(); ms = ch_members('CH9a')
    rc, o = chain_head('CH9a', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o); n, f = ring_checks(r)
    chained = [m.tag for g in ms for m in g if 'its first CHAIN: chained' in mlog(m)]
    result('CH9a', rc == 0 and r['text'] == ref and bool(ch_lines(r, 1, 'RING: chained')) and len(chained) == 3 and n >= 256 and f == 0,
           'exit %s; text %s; members chained %d of 3; CHAIN CHECKS %d (>= 256 wanted), faults %d' % (rc, same(r, ref), len(chained), n, f))
    stop(*[m for g in ms for m in g])
def ch10_run(tag):
    ms = ch_members(tag, 2, envs={(b, i): {'MT_BLOCK_TEST_LOG_CHAIN': '1'} for b in range(3) for i in range(2)})
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_CHECK='always')); return ms, rc, cparse(o)
def ch10_case():
    ref = ch_ref(); ms, rc, r = ch10_run('CH10'); n, f = ring_checks(r)
    roles = re.findall(r'"role":"([a-z]+)"', ''.join(mlog(m) for g in ms for m in g))
    disp = [e for e in all_lines(r, 'DISPUTE') if not e.startswith('RING XDISPUTE:')]   # round 340 (decision 180 (26)): not the chain's summary line
    if want('CH10'): result('CH10', rc == 0 and r['text'] == ref and not disp and n >= 256 and f == 0 and bool(roles) and set(roles) <= {'lead', 'hold'} and 'hold' in roles,
           'exit %s; text %s; disputes %d; CHAIN CHECKS %d, faults %d; the roles members were told %s' % (rc, same(r, ref), len(disp), n, f, sorted(set(roles))))
    told = [m.tag for g in ms for m in g if 'check' in mlog(m).lower()]
    cl = [b for b in (1, 2, 3) if [e for e in r['bev'].get(b, []) if e.startswith('CHECK b%d' % b)]]
    if want('CH39'):
        result('CH39', rc == 0 and r['text'] == ref and not told and cl == [1, 2, 3],
               'exit %s; text %s; members whose log holds "check": %s; blocks with their CHECK line %s ([1, 2, 3] wanted) (CH-I24)' % (rc, same(r, ref), told or 'none', cl))
    stop(*[m for g in ms for m in g])
def ch13_case():
    ref = ch_ref(); tf = trust_file('CH13'); ef = os.path.join(OUT, 'CH13-evidence.jsonl')
    ms = ch_members('CH13', 2, envs={(0, 0): {'MT_BLOCK_CHEAT': 'lieout:20'}}); ld = ms[0][0]
    rc, o = chain_head('CH13', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_TRUST=tf, MT_BLOCK_EVIDENCE=ef)); r = cparse(o)
    two = [e for e in all_lines(r, 'signed two versions of message 20') if '(port %d)' % ld.port in e]; pen = [e for e in all_lines(r, 'PENALTY') if '(port %d)' % ld.port in e]
    ev = []
    for x in (open(ef, encoding='utf-8').read().splitlines() if os.path.exists(ef) else []):
        try: j = json.loads(x)
        except ValueError: continue
        if 'two' in j: ev.append(j['two'])
    evok = len(ev) == 1 and ev[0].get('key') == ld.key and ev[0].get('msg') == 20 and ev[0]['a']['h'] != ev[0]['b']['h'] and len(ev[0]['a']['sig']) == 128 and len(ev[0]['b']['sig']) == 128
    result('CH13', rc == 0 and r['text'] == ref and bool(two) and bool(pen) and evok,
           'exit %s; text %s; %s; %s; the evidence: %s' % (rc, same(r, ref), (two or ['NO TWO VERSIONS'])[0][:80], (pen or ['NO PENALTY'])[0][:60], 'a "two" line with both signatures' if evok else 'MISSING or wrong (%d lines)' % len(ev)))
    stop(*[m for g in ms for m in g])
def lie_in_case(case, b, i, envs=None):   # a member of block b + 1 says another h_in than it received, its signature kept
    ref = ch_ref(); e = dict(envs or {}); e[(b, i)] = dict(e.get((b, i), {}), MT_BLOCK_CHEAT='lie_in:20')
    ms = ch_members(case, 2, envs=e); liar = ms[b][i]
    rc, o = chain_head(case, [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o)
    ex = [e2 for e2 in all_lines(r, "its RECV's signature is not its lead's") if '(port %d)' % liar.port in e2]
    pen = all_lines(r, 'PENALTY'); prev_lead = ms[b - 1][0]; lead_hit = ring_dropped(r, prev_lead.port)
    return ms, rc, r, ref, ex, pen, lead_hit
def ch15_case():
    ms, rc, r, ref, ex, pen, lh = lie_in_case('CH15', 1, 1)
    result('CH15', rc == 0 and r['text'] == ref and bool(ex) and not pen and not lh, 'exit %s; text %s; the liar: %s; PENALTY lines %d; block 1\'s lead dropped: %s' % (rc, same(r, ref), (ex or ['NOT EXCLUDED'])[0][:70], len(pen), bool(lh)))
    stop(*[m for g in ms for m in g])
def ch26_case():
    ms, rc, r, ref, ex, pen, lh = lie_in_case('CH26', 1, 0); leads = [e for e in all_lines(r, 'leads this block') + all_lines(r, 'leads after') if '(port %d)' % ms[1][1].port in e]   # plan 04.4 step 4b (17.9d): on a direct hop its TAKE line
    result('CH26', rc == 0 and r['text'] == ref and bool(ex) and not pen and not lh and bool(leads), 'exit %s; text %s; the lying lead: %s; its follower leads: %s; PENALTY lines %d; block 1\'s lead dropped: %s' % (
        rc, same(r, ref), (ex or ['NOT EXCLUDED'])[0][:70], bool(leads), len(pen), bool(lh)))
    stop(*[m for g in ms for m in g])
def ch29_case():
    ms, rc, r, ref, ex, pen, lh = lie_in_case('CH29', 1, 1, envs={(1, 1): {'MT_BLOCK_FAKE_KIND': 'other', 'MT_BLOCK_FAKE_NOISE': '0.02'}})
    result('CH29', rc == 0 and r['text'] == ref and bool(ex) and not pen and not lh, 'exit %s; text %s; the other kind\'s liar: %s; PENALTY lines %d; block 1\'s lead dropped: %s' % (rc, same(r, ref), (ex or ['NOT EXCLUDED'])[0][:70], len(pen), bool(lh)))
    stop(*[m for g in ms for m in g])
def ch20_case():
    a = Member(port(), 'CH20-b1', split=25, end=33); b = Member(port(), 'CH20-b2', split=33)
    rc, o = chain_head('CH20', [[a.port], [b.port]], cuts='33', n_gen=64, env={'MT_BLOCK_RING': '1'}); r = cparse(o); n, f = ring_checks(r)
    result('CH20', rc == 0 and r['text'] == REF64 and n >= 64 and f == 0, 'exit %s; text %s REF64 (CH7\'s; any difference is a quality change, the founder\'s); CHAIN CHECKS %d, faults %d' % (rc, same(r, REF64), n, f))
    stop(a, b)
def ch44_case():
    ref = ch_ref(); ms = ch_members('CH44', 1, envs={(1, 0): {'MT_BLOCK_TEST_STALE_SEND': '2'}}); ports = [[m.port for m in g] for g in ms]
    rc1, o1 = chain_head('CH44-1', ports, env=ring_env())
    t = wait_for(lambda: 'rows of a ch not told' in mlog(ms[2][0]), 15)
    rc2, o2 = chain_head('CH44-2', ports, env=ring_env()); r2 = cparse(o2)
    result('CH44', rc1 == 0 and t is not None and rc2 == 0 and r2['text'] == ref, 'exits %s, %s; the old ch dialled again and closed after 1 s: %s; the second text %s' % (rc1, rc2, ('%.1f s after the first run' % t) if t is not None else 'NOT SEEN', same(r2, ref)))
    stop(*[m for g in ms for m in g])
def ch45_case():
    ref = ch_ref(); ms = ch_members('CH45', 2, envs={(1, 1): {'MT_BLOCK_TEST_LOG_BOUND_MB': '1'}}); f2 = ms[1][1]
    rc, o = chain_head('CH45', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o)
    rel = [e for e in all_lines(r, "its logs' bound") if '(port %d)' % f2.port in e and 'NO_ROOM' in e]; fault = [e for e in rel if 'dropped' in e]
    result('CH45', rc == 0 and r['text'] == ref and bool(rel) and not fault, 'exit %s; text %s; the follower at its bound: %s' % (rc, same(r, ref), (rel or ['NOT RELEASED'])[0][:90]))
    stop(*[m for g in ms for m in g])
if want('CH9a'): ch9a_case()
if want('CH10') or want('CH39'): ch10_case()
if want('CH13'): ch13_case()
if want('CH15'): ch15_case()
if want('CH20'): ch20_case()
if want('CH26'): ch26_case()
if want('CH29'): ch29_case()
if want('CH44'): ch44_case()
if want('CH45'): ch45_case()

# --- plan 04.4 step 4b (chain-spec 17.9c): the direct hops
def hop_steps(r, a, b, word='direct at step'):   # the steps of "HOP a->b direct at step k" lines
    out = []
    for e in all_lines(r, 'HOP %d->%d %s' % (a, b, word)):
        mm = re.search(r'at step (\d+)', e)
        if mm: out.append(int(mm.group(1)))
    return out
def ended_early(ms): return [m.tag for g in ms for m in g if re.search(r'session \d+ ended after \d+ steps: (nothing from its head|idle)', open(m.out + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(m.out + '.err') else '')]
def ch9_case():
    ref = ch_ref(); ms = ch_members('CH9')
    rc, o = chain_head('CH9', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o); n, f = ring_checks(r)
    h12, h23 = hop_steps(r, 1, 2), hop_steps(r, 2, 3); early = ended_early(ms)
    result('CH9', rc == 0 and r['text'] == ref and bool(h12) and min(h12) <= 3 and bool(h23) and min(h23) <= 3 and n >= 200 and f == 0 and not early,
           'exit %s; text %s; HOP 1->2 direct at %s, 2->3 at %s (<= 3 wanted); CHAIN CHECKS %d, faults %d; sessions ended early %s' % (rc, same(r, ref), h12 or 'NEVER', h23 or 'NEVER', n, f, early or 'none'))
    stop(*[m for g in ms for m in g])
def ch19_case():
    ref = ch_ref(); ms = ch_members('CH19')
    rc, o = chain_head('CH19', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_RING_WAIT='1')); r = cparse(o)
    form = all_lines(r, 'RING: FORMING every link UP'); h12 = [e for e in all_lines(r, 'HOP 1->2 direct at step 0 (FORMING')]; h23 = [e for e in all_lines(r, 'HOP 2->3 direct at step 0 (FORMING')]
    result('CH19', rc == 0 and r['text'] == ref and bool(form) and bool(h12) and bool(h23), 'exit %s; text %s; %s; both hops direct before step 0: %s' % (rc, same(r, ref), (form or ['NOT FORMED'])[0][:60], bool(h12) and bool(h23)))
    stop(*[m for g in ms for m in g])
def ch35_case():
    ref = ch_ref(); ms = ch_members('CH35', 1, envs={(1, 0): {'MT_BLOCK_TEST_DIAL_DELAY_S': '8'}})
    rc, o = chain_head('CH35', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o); h12, h23 = hop_steps(r, 1, 2), hop_steps(r, 2, 3)
    result('CH35', rc == 0 and r['text'] == ref and bool(h12) and bool(h23) and min(h23) > 0 and min(h23) > min(h12), 'exit %s; text %s; HOP 1->2 direct at %s, 2->3 at %s (later, > 0 wanted)' % (rc, same(r, ref), h12 or 'NEVER', h23 or 'NEVER'))
    stop(*[m for g in ms for m in g])
def ch36_case():
    ref = ch_ref(); e = {'MT_BLOCK_IDLE_S': '10', 'MT_BLOCK_FAKE_MS': '150,1500'}
    ms = ch_members('CH36', 1, envs={(b, 0): dict(e) for b in range(3)})
    rc, o = chain_head('CH36', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o); early = ended_early(ms)
    result('CH36', rc == 0 and r['text'] == ref and not early and bool(hop_steps(r, 1, 2)) and bool(hop_steps(r, 2, 3)), 'exit %s; text %s; sessions ended by an idle limit: %s; hops direct: %s, %s' % (rc, same(r, ref), early or 'none', hop_steps(r, 1, 2) or 'NEVER', hop_steps(r, 2, 3) or 'NEVER'))
    stop(*[m for g in ms for m in g])
def ch37_case():
    ref = ch_ref(); ms = [[Member(port(), 'CH37-b1-0', split=25, end=30, fake=True)], [Member(port(), 'CH37-b2-%d' % i, split=30, end=35, fake=True) for i in range(3)], [Member(port(), 'CH37-b3-0', split=35, fake=True)]]
    rc, o = chain_head('CH37', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_TEST_UPLINK_KBIT='1:100', MT_BLOCK_WANT='3')); r = cparse(o)
    nf = all_lines(r, 'HOP 1->2: 3 receivers do not fit the uplink (100 kbit/s): via head'); lag = [e for e in all_lines(r, 'steps behind: dropped')]
    result('CH37', rc == 0 and r['text'] == ref and bool(nf) and not hop_steps(r, 1, 2) and bool(hop_steps(r, 2, 3)) and not lag, 'exit %s; text %s; %s; hop 1->2 direct: %s (never wanted); 2->3 direct: %s; lag drops %d' % (
        rc, same(r, ref), (nf or ['NOT SAID'])[0][:70], hop_steps(r, 1, 2) or 'never', hop_steps(r, 2, 3) or 'NEVER', len(lag)))
    stop(*[m for g in ms for m in g])
if want('CH9'): ch9_case()
if want('CH19'): ch19_case()
if want('CH35'): ch35_case()
if want('CH36'): ch36_case()
if want('CH37'): ch37_case()

# --- plan 04.4 step 4b's later pieces (chain-spec 17.9d-17.9i): the message in flight, the TAKE, REWIND, C4, XDISPUTE, the warm member
RELAY = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'supervisor', 'relay.py')
SKETCH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'sketch_spread.py')
class Relay:   # tools\supervisor\relay.py (round 124's fault injector) to a member's port; its control port takes "delay MS", "pause", ...
    def __init__(self, to_port, tag, fine=False):   # round 348 (decision 194 (3)): fine, the relay's 1 ms timer (relay.py --fine-timer): "delay MS" is MS, not the system's tick
        self.port, self.ctl = port(), port(); self.log = os.path.join(OUT, tag + '-relay.log')
        self.p = subprocess.Popen([sys.executable, RELAY, '--listen', '127.0.0.1:%d' % self.port, '--to', '127.0.0.1:%d' % to_port, '--ctl', '127.0.0.1:%d' % self.ctl, '--log', self.log] + (['--fine-timer'] if fine else []),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); procs.append(self.p)
        wait_for(lambda: self.cmd('stat').startswith('ok'), 15)
    def cmd(self, line):
        try:
            s_ = socket.create_connection(('127.0.0.1', self.ctl), timeout=5); s_.sendall((line + '\n').encode()); a_ = s_.recv(256).decode('ascii', 'replace').strip(); s_.close(); return a_
        except OSError as oe_: return 'ERROR %s' % oe_   # (not x: lint_names.py reads an except's name as a global)
    def kill(self):
        try: self.p.kill()
        except Exception: pass
def chain_head_bg(tag, groups, cuts=CH_CUTS, n_gen=128, env=None, faults=None):   # chain_head's process, not waited for -> (process, log)
    e = dict(os.environ); e.setdefault('MT_BLOCK_PAUSE_MAX_S', '10'); e.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_CUTS': cuts}); e.update(env or {})
    guard(HEAD_GB, 'head ' + tag); out = os.path.join(OUT, tag + '.txt')
    args = [ARGS.exe, 'head', MODEL, '25', str(n_gen), out, '/'.join(','.join(str(x) for x in g) for g in groups)] + ([faults] if faults else [])
    p_ = subprocess.Popen(args, stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p_); return p_, out
def bg_wait(p_, timeout=900):
    if p_ is None: return None
    try: p_.wait(timeout)
    except subprocess.TimeoutExpired: p_.kill(); return None
    return p_.returncode
def resume_pid(pid):   # a process the head froze (":freeze": NtSuspendProcess) going on again
    if os.name != 'nt':
        try: os.kill(pid, 18); return True   # SIGCONT
        except OSError: return False
    import ctypes
    k = ctypes.windll.kernel32; h_ = k.OpenProcess(0x0800, False, pid)   # PROCESS_SUSPEND_RESUME
    if not h_: return False
    rc = ctypes.windll.ntdll.NtResumeProcess(h_); k.CloseHandle(h_); return rc == 0
def routes_path(tag): f = os.path.join(OUT, tag + '-routes.txt'); open(f, 'w').write(''); return f   # MT_BLOCK_ROUTES (17.9d: before the CHAIN's route), filled once the keys are known
def routes_put(f, pairs): open(f, 'w').write(''.join('%s 127.0.0.1:%d\n' % (k, p_) for k, p_ in pairs))
def jlines(f):
    out = []
    for x in (open(f, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(f) else []):
        try: out.append(json.loads(x))
        except ValueError: pass
    return out
def faulted(r, prt): return [e for e in all_lines(r, '(port %d)' % prt) if ('dropped' in e or 'excluded' in e) and 'released' not in e]
def take_lines(r, b): return all_lines(r, 'TAKE b%d start' % b)
def dump_ids(f, width):   # MT_BLOCK_TEST_DUMP_ROWS's records (u32 msg_id, u32 n, n x width f32) -> the msg_ids in order
    ids = []
    if not os.path.exists(f) or width <= 0: return ids
    b_ = open(f, 'rb').read(); q = 0
    while q + 8 <= len(b_):
        i_, n_ = struct.unpack_from('<II', b_, q); q += 8 + n_ * width * 4; ids.append(i_)
    return ids
def once_each(ids): return ids == sorted(set(ids))
def fresh(*fs):
    for x in fs:
        if os.path.exists(x): os.replace(x, x + '.old')
def first_diff(a_, b_):
    if a_ is None or b_ is None: return -1
    for i_, (x, y) in enumerate(zip(a_, b_)):
        if x != y: return i_
    return -1 if len(a_) == len(b_) else min(len(a_), len(b_))
def ch11_case():
    ref = ch_ref(); rf = routes_path('CH11')
    ms = ch_members('CH11', 2, envs={(1, 0): {'MT_BLOCK_ROUTES': rf}, (1, 1): {'MT_BLOCK_ROUTES': rf}}); b3 = ms[2][0]
    rl = Relay(b3.port, 'CH11', fine=True); routes_put(rf, [(b3.key, b3.port)]); a_ = rl.cmd('delay 50')   # the head through the relay; block 2's links straight to block 3's lead; round 418 (G.29 (r)): the fine timer (its delay the delay, not the Windows tick)
    rc, o = chain_head('CH11', [[m.port for m in ms[0]], [m.port for m in ms[1]], [rl.port, ms[2][1].port]], env=ring_env(), faults='%d@30' % ms[1][0].p.pid); r = cparse(o); i3 = check_I3(r)
    tk = take_lines(r, 2); t31 = [e for e in tk if 'TAKE b2 start 31 epoch' in e]; have = [e for e in r['bev'].get(3, []) if ' HAVE ' in e]
    result('CH11', rc == 0 and r['text'] == ref and bool(t31) and bool(have) and i3[0],
           'exit %s; text %s; relay "%s"; %s; block 3 HAVE lines %d; I3 %s' % (rc, same(r, ref), a_[:24], (tk or ['NO TAKE b2'])[0][:90], len(have), i3[1]))
    rl.kill(); stop(*[m for g in ms for m in g])
def ch12_case():
    ref = ch_ref(); ms = ch_members('CH12', 2, envs={(1, 0): {'MT_BLOCK_TEST_STALE_SEND': '1'}}); ld = ms[1][0]
    p_, o = chain_head_bg('CH12', [[m.port for m in g] for g in ms], env=ring_env(), faults='%d@30:freeze' % ld.p.pid)
    t = when_line(o, 'TAKE b2 start', 300); resumed = False
    if t is not None: time.sleep(3.0); resumed = resume_pid(ld.p.pid)   # (STALE_SEND's 2 s without an event must pass first)
    rc = bg_wait(p_); r = cparse(o); time.sleep(2.0)
    late = [ln for ln in mlog(ms[2][0]).splitlines() if "a former lead's late rows" in ln or 'old epoch: dropped' in ln]
    stale = 'stale rows of message' in mlog(ld)
    closed = [e for e in all_lines(r, 'LINK_DOWN') if '(port %d)' % ms[2][0].port in e and ('wrong key' in e or 'closed' in e)]
    result('CH12', rc == 0 and r['text'] == ref and t is not None and resumed and stale and bool(late) and not closed,
           'exit %s; text %s; TAKE %s; resumed %s; the stale copy sent %s; block 3\'s lead: %s; links it closed %d' % (rc, same(r, ref), 'seen' if t is not None else 'NOT SEEN', resumed, stale, (late or ['NOT DROPPED AS OLD'])[0][:80], len(closed)))
    stop(*[m for g in ms for m in g])
def ch14_case():
    ref = ch_ref(); tf = trust_file('CH14'); ef = os.path.join(OUT, 'CH14-evidence.jsonl'); fresh(ef)
    ms = ch_members('CH14', 2, envs={(0, 0): {'MT_BLOCK_CHEAT': 'twoface:20'}}); ld, f2 = ms[0][0], ms[1][1]
    rc, o = chain_head('CH14', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_TRUST=tf, MT_BLOCK_EVIDENCE=ef)); r = cparse(o)
    pen = [e for e in all_lines(r, 'PENALTY') if '(port %d)' % ld.port in e]
    ev = [j['two'] for j in jlines(ef) if 'two' in j]; evok = len(ev) == 1 and ev[0].get('key') == ld.key and ev[0].get('msg') == 20
    rel = [e for e in all_lines(r, 'that does not stand') if '(port %d)' % f2.port in e and 'released' in e]
    result('CH14', rc == 0 and r['text'] == ref and bool(pen) and evok and bool(rel) and not faulted(r, f2.port),
           'exit %s; text %s; %s; the evidence %s; block 2\'s follower: %s' % (rc, same(r, ref), (pen or ['NO PENALTY'])[0][:60], 'one "two" line' if evok else 'MISSING or wrong (%d)' % len(ev), (rel or ['NOT RELEASED'])[0][:90]))
    stop(*[m for g in ms for m in g])
def ch16_case():
    ref = ch_ref(); cf = os.path.join(OUT, 'CH16-cand.txt')
    b2 = [Member(port(), 'CH16-b2-lead', {'MT_BLOCK_FAKE_KIND': 'other', 'MT_BLOCK_FAKE_NOISE': '0.4'}, split=30, end=35, fake=True),
          Member(port(), 'CH16-b2-honest', split=30, end=35, fake=True),
          Member(port(), 'CH16-b2-third', {'MT_BLOCK_FAKE_KIND': 'third', 'MT_BLOCK_FAKE_NOISE': '0.02'}, split=30, end=35, fake=True)]
    open(cf, 'w').write(''.join('127.0.0.1:%d@%s b=30\n' % (m.port, n) for m, n in zip(b2, ('n1', 'n2', 'n3'))))
    ms = [[Member(port(), 'CH16-b1', split=25, end=30, fake=True)], b2, [Member(port(), 'CH16-b3', split=35, fake=True)]]
    rc, o = chain_head('CH16', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='3', MT_BLOCK_MAX='3', MT_BLOCK_CHECK_SEED='7')); r = cparse(o)
    xd = all_lines(r, 'XDISPUTE b2'); out = [e for e in all_lines(r, 'over the tolerance against two other members') if '(port %d)' % b2[0].port in e]
    retr = [e for e in r['bev'].get(1, []) if e.startswith('RETRACT')]; rew = [e for e in r['bev'].get(1, []) if e.startswith('REWIND step')]
    others = faulted(r, b2[1].port) + faulted(r, b2[2].port)
    result('CH16', rc == 0 and bool(xd) and bool(out) and bool(retr) and bool(rew) and not others,
           'exit %s; %s; the lead: %s; RETRACT %d, REWIND %d; others dropped %d; the text %s (reported: the honest member\'s continuation)' % (rc, (xd or ['NO XDISPUTE'])[0][:80], (out or ['NOT DROPPED'])[0][:60], len(retr), len(rew), len(others), same(r, ref)))
    stop(*[m for g in ms for m in g])
def ch17_case():
    ref = ch_ref(); rf = routes_path('CH17')
    ms = ch_members('CH17', 1, envs={(0, 0): {'MT_BLOCK_ROUTES': rf}}); b2 = ms[1][0]; rl = Relay(b2.port, 'CH17'); routes_put(rf, [(b2.key, rl.port)])   # block 1's lead to block 2's through the relay; the head straight
    p_, o = chain_head_bg('CH17', [[m.port for m in g] for g in ms], env=ring_env())
    t = wait_step(o, 29, 300); a_ = rl.cmd('pause') if t is not None else 'not paused'
    rc = bg_wait(p_); r = cparse(o)
    via = hop_steps(r, 1, 2, 'via head'); flap = all_lines(r, 'FLAP'); drop = [e for g in ms for m in g for e in faulted(r, m.port)]; fed = all_lines(r, 'fed via head')
    result('CH17', rc == 0 and r['text'] == ref and bool(via) and min(via) >= 29 and not flap and not drop,
           'exit %s; text %s; relay "%s"; HOP 1->2 via head at %s (>= 29 wanted); fed via head %d; FLAP %d; dropped %d' % (rc, same(r, ref), a_[:24], via or 'NEVER', len(fed), len(flap), len(drop)))
    rl.kill(); stop(*[m for g in ms for m in g])
def ch18_case():
    ref = ch_ref(); rf = routes_path('CH18')
    ms = ch_members('CH18', 1, envs={(0, 0): {'MT_BLOCK_ROUTES': rf}}); routes_put(rf, [(ms[1][0].key, ms[2][0].port)])   # block 2's key routed to block 3's member
    rc, o = chain_head('CH18', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o)
    wk = [e for e in all_lines(r, 'LINK_DOWN') if 'wrong key' in e and '(port %d)' % ms[0][0].port in e]
    result('CH18', rc == 0 and r['text'] == ref and bool(wk) and not hop_steps(r, 1, 2),
           'exit %s; text %s; block 1\'s LINK_DOWN "wrong key" %d; hop 1->2 direct %s (never wanted)' % (rc, same(r, ref), len(wk), hop_steps(r, 1, 2) or 'never'))
    stop(*[m for g in ms for m in g])
def ch27_case():
    ref = ch_ref(); tf = trust_file('CH27'); cf = os.path.join(OUT, 'CH27-cand.txt')
    ms = ch_members('CH27', 2, envs={(0, 0): {'MT_BLOCK_CHEAT': 'twoface:20'}}); ld, chk = ms[0][0], ms[1][1]
    open(cf, 'w').write('127.0.0.1:%d@netA b=30\n127.0.0.1:%d@netB b=30\n' % (ms[1][0].port, chk.port))
    rc, o = chain_head('CH27', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_TRUST=tf, MT_BLOCK_CHECK='always', MT_BLOCK_CANDIDATES=cf)); r = cparse(o)
    pen = [e for e in all_lines(r, 'PENALTY') if '(port %d)' % ld.port in e]; is_chk = [e for e in all_lines(r, 'is the checker') if '(port %d)' % chk.port in e]
    result('CH27', rc == 0 and r['text'] == ref and bool(pen) and not faulted(r, chk.port),
           'exit %s; text %s; %s; the checker %s, dropped %d' % (rc, same(r, ref), (pen or ['NO PENALTY'])[0][:60], 'named' if is_chk else 'NOT NAMED', len(faulted(r, chk.port))))
    stop(*[m for g in ms for m in g])
def ch28_case():
    ref = ch_ref(); tf = trust_file('CH28'); ef = os.path.join(OUT, 'CH28-evidence.jsonl'); fresh(ef)
    ms = ch_members('CH28', 2, envs={(0, 1): {'MT_BLOCK_CHEAT': 'pushfirst:20'}}); ld, w = ms[0][0], ms[0][1]
    rc, o = chain_head('CH28', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_TRUST=tf, MT_BLOCK_EVIDENCE=ef)); r = cparse(o)
    nl = [e for e in all_lines(r, 'LINK_DOWN') if 'not the lead' in e]; first = [e for e in all_lines(r, 'in which it had no TAKE') if '(port %d)' % w.port in e]
    pen = [e for e in all_lines(r, 'PENALTY') if '(port %d)' % w.port in e]; ev = [j['first'] for j in jlines(ef) if 'first' in j]
    evok = len(ev) == 1 and ev[0].get('key') == w.key and ev[0].get('msg') == 20
    result('CH28', rc == 0 and r['text'] == ref and bool(nl) and bool(first) and bool(pen) and evok and not faulted(r, ld.port),
           'exit %s; text %s; "not the lead" %d; %s; %s; the evidence %s; the lead dropped %d' % (rc, same(r, ref), len(nl), (first or ['NOT BLAMED'])[0][:70], (pen or ['NO PENALTY'])[0][:50], 'one "first" line' if evok else 'MISSING or wrong (%d)' % len(ev), len(faulted(r, ld.port))))
    stop(*[m for g in ms for m in g])
def ch30_case():
    ref = ch_ref(); d = [os.path.join(OUT, 'CH30-b3-%d.rows' % i) for i in range(2)]; fresh(*d)
    b2 = [Member(port(), 'CH30-b2-0', {'MT_BLOCK_CHEAT': 'die_after_report:30'}, split=30, end=35, fake=True), Member(port(), 'CH30-b2-1', split=30, end=35, fake=True)]
    b3 = [Member(port(), 'CH30-b3-%d' % i, {'MT_BLOCK_TEST_DUMP_ROWS': d[i]}, split=35, fake=True) for i in range(2)]
    ms = [[Member(port(), 'CH30-b1', split=25, end=30, fake=True)], b2, b3]
    rc, o = chain_head('CH30', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o)
    tk = take_lines(r, 2); ids = [dump_ids(x, b3[0].width) for x in d]; ok30 = all(i.count(30) == 1 and once_each(i) for i in ids)
    gap = [e for e in all_lines(r, 'LINK_DOWN') if 'gap' in e]; early = ended_early(ms)
    result('CH30', rc == 0 and r['text'] == ref and bool(tk) and ok30 and not gap and not early,
           'exit %s; text %s; %s; block 3 computed message 30 %s times, every message once: %s; "gap" LINK_DOWNs %d; sessions ended early %s' % (rc, same(r, ref), (tk or ['NO TAKE b2'])[0][:70], [i.count(30) for i in ids], [once_each(i) for i in ids], len(gap), early or 'none'))
    stop(*[m for g in ms for m in g])
def ch31_case():
    ref = ch_ref(); d = [os.path.join(OUT, 'CH31-%s.rows' % x) for x in ('b2-0', 'b2-1', 'b3')]; fresh(*d)
    b1 = [Member(port(), 'CH31-b1-0', {'MT_BLOCK_CHEAT': 'die_after_first_receiver:30'}, split=25, end=30, fake=True),
          Member(port(), 'CH31-b1-1', {'MT_BLOCK_FAKE_KIND': 'other', 'MT_BLOCK_FAKE_NOISE': '0.02'}, split=25, end=30, fake=True)]
    b2 = [Member(port(), 'CH31-b2-%d' % i, {'MT_BLOCK_TEST_DUMP_ROWS': d[i]}, split=30, end=35, fake=True) for i in range(2)]
    b3 = [Member(port(), 'CH31-b3', {'MT_BLOCK_TEST_DUMP_ROWS': d[2]}, split=35, fake=True)]
    ms = [b1, b2, b3]
    rc, o = chain_head('CH31', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o); i1 = check_I1(r)
    mism = [e for e in all_lines(r, 'DISPUTE') if not e.startswith('RING XDISPUTE:')] + all_lines(r, 'differs from the one used'); fed = [e for e in all_lines(r, 'fed via head') if 'a gap' in e]
    twice = [os.path.basename(x) for x in d if not once_each(dump_ids(x, b2[0].width))]; tk = take_lines(r, 1)
    result('CH31', rc == 0 and bool(tk) and not mism and bool(fed) and not twice and i1[0],
           'exit %s; %s; disputes %d; %s; computed twice in %s; I1 %s; the text %s (reported, Q1: the other kind\'s after step 30; the first difference at character %d)' % (
               rc, (tk or ['NO TAKE b1'])[0][:70], len(mism), (fed or ['NO GAP FED'])[0][:80], twice or 'none', i1[1], same(r, ref), first_diff(r['text'], ref)))
    stop(*[m for g in ms for m in g])
def ch32_case():
    ref = ch_ref()
    b2 = [Member(port(), 'CH32-b2-lead', {'MT_BLOCK_FAKE_MS': '200,2000'}, split=30, end=35, fake=True),
          Member(port(), 'CH32-b2-lazy', {'MT_BLOCK_CHEAT': 'lazy', 'MT_BLOCK_FAKE_MS': '10,100'}, split=30, end=35, fake=True),
          Member(port(), 'CH32-b2-honest', split=30, end=35, fake=True)]
    ms = [[Member(port(), 'CH32-b1', split=25, end=30, fake=True)], b2, [Member(port(), 'CH32-b3', split=35, fake=True)]]
    rc, o = chain_head('CH32', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_WANT='3', MT_BLOCK_MAX='3', MT_BLOCK_PROMOTE='0'), faults='%d@40+120' % b2[0].p.pid); r = cparse(o)
    lz = [e for e in all_lines(r, 'its audit rows are not what it reported') if '(port %d)' % b2[1].port in e]
    tk = take_lines(r, 2); hon = [e for e in tk if re.search(r'leads after member \d+ \(port %d\)' % b2[1].port, e)]   # round 342 (chain-spec 22.4 (a), 17.9d): the TAKE again after the lazy one's exclusion (I8's pick: the former lead when the slow rule made the lazy one lead, the honest one when the lead was lost first)
    st = sorted(r['steps'][k][0][0] for k in r['steps'] if 0 < k < 40); med = st[len(st) // 2] if st else 0; s40 = r['steps'].get(40, [(0,)])[0][0]
    result('CH32', rc == 0 and r['text'] == ref and bool(lz) and bool(hon),
           'exit %s; text %s; the lazy one: %s; %s; step 40 %.0f ms against a median of %.0f ms (reported: within max(2 x median, median + 250) + the hop deadline wanted)' % (
               rc, same(r, ref), (lz or ['NOT EXCLUDED'])[0][:70], (hon or ['NO TAKE AFTER THE LAZY ONE'])[0][:70], s40, med))
    stop(*[m for g in ms for m in g])
def ch33_members(tag, places=False):   # block 1: three fast members (its lead skip:20); blocks 2 and 3 one each (one place for CH34); block 3 behind a relay for the head only
    fast = {'MT_BLOCK_FAKE_MS': '5,50'}; pl = {'MT_BLOCK_PLACES': '1'} if places else {}; rf = routes_path(tag)
    b1 = [Member(port(), '%s-b1-%d' % (tag, i), dict(fast, **({'MT_BLOCK_CHEAT': 'skip:20'} if i == 0 else {})), split=25, end=30, fake=True) for i in range(3)]
    b2 = [Member(port(), tag + '-b2', dict(fast, MT_BLOCK_ROUTES=rf, **pl), split=30, end=35, fake=True)]
    b3 = [Member(port(), tag + '-b3', dict(fast, **pl), split=35, fake=True)]
    rl = Relay(b3[0].port, tag, fine=True); routes_put(rf, [(b3[0].key, b3[0].port)]); a_ = rl.cmd('delay 400')   # round 418 (G.29 (r)): the fine timer (its delay the delay, not the Windows tick)
    return b1, b2, b3, rl, [[m.port for m in b1], [b2[0].port], [rl.port]], a_
def ch33_case():
    ref = ch_ref(); tf = trust_file('CH33'); b1, b2, b3, rl, groups, a_ = ch33_members('CH33'); ms = b1 + b2 + b3
    rc, o = chain_head('CH33', groups, env=ring_env(MT_BLOCK_TRUST=tf, MT_BLOCK_WANT='3', MT_BLOCK_MAX='3')); r = cparse(o)
    pen = [e for e in all_lines(r, 'PENALTY') if '(port %d)' % b1[0].port in e]; retr = [e for e in r['bev'].get(1, []) if e.startswith('RETRACT')]
    rew = [e for e in r['bev'].get(1, []) if e.startswith('REWIND step')]; redo = [e for e in r['bev'].get(1, []) if e.startswith('REDO')]
    norew = [m.tag for m in ms if m is not b1[0] and 'REWIND to message' not in mlog(m)]; joins = [m.tag for m in ms if len(vs_joins(m)) != 1]
    held = 'before its CHAIN' in mlog(b3[0])
    result('CH33', rc == 0 and r['text'] == ref and bool(pen) and bool(retr) and bool(rew) and not redo and not norew and not joins and held,
           'exit %s; text %s; relay "%s"; %s; RETRACT %d, REWIND %d, REDO %d; members not rewound %s; members joined other than once %s; block 3 held rows before its REWIND %s' % (
               rc, same(r, ref), a_[:24], (pen or ['NO PENALTY'])[0][:50], len(retr), len(rew), len(redo), norew or 'none', joins or 'none', held))
    rl.kill(); stop(*ms)
def ch34_case():
    ref = ch_ref(); tf = trust_file('CH34'); b1, b2, b3, rl, groups, a_ = ch33_members('CH34', places=True)
    x1 = Member(port(), 'CH34-second-b1', split=25, end=30, fake=True)   # the second head's own block 1 member
    p_, o = chain_head_bg('CH34', groups, env=ring_env(MT_BLOCK_TRUST=tf, MT_BLOCK_WANT='3', MT_BLOCK_MAX='3'))
    t = wait_step(o, 5, 300)
    p2, o2 = chain_head_bg('CH34-second', [[x1.port], [b2[0].port], [b3[0].port]], env=ring_env(MT_BLOCK_WAIT_S='120')) if t is not None else (None, None)
    rc = bg_wait(p_); rc2 = bg_wait(p2); r = cparse(o)
    lost = [e for prt in (b2[0].port, rl.port) for e in all_lines(r, '(port %d)' % prt) if 'starts a new session' in e or 'is gone' in e or 'dropped' in e]
    rew = [e for e in r['bev'].get(1, []) if e.startswith('REWIND step')]
    r2t = cparse(o2)['text'] if o2 else None
    result('CH34', rc == 0 and r['text'] == ref and bool(rew) and not lost,
           'exit %s; text %s; REWIND %d; blocks 2 and 3 lost their member %d times; the second head: exit %s, its text %s (reported)' % (rc, same(r, ref), len(rew), len(lost), rc2, ('the same' if r2t == ref else 'DIFFERS or none') if o2 else 'not started'))
    rl.kill(); stop(*(b1 + b2 + b3), x1)
def ch38_case():
    ref = ch_ref(); ms = ch_members('CH38', 2, envs={(0, 0): {'MT_BLOCK_CHEAT': 'nan:20'}}); ld = ms[0][0]
    rc, o = chain_head('CH38', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o)
    nn = [e for e in all_lines(r, 'LINK_DOWN') if 'not numbers' in e and '(port %d)' % ms[1][0].port in e]
    dr = [e for e in all_lines(r, 'its signed rows are not numbers') if '(port %d)' % ld.port in e]; tk = take_lines(r, 1)
    result('CH38', rc == 0 and r['text'] == ref and bool(nn) and bool(dr) and bool(tk),
           'exit %s; text %s; block 2\'s "not numbers" %d; block 1\'s lead: %s; %s' % (rc, same(r, ref), len(nn), (dr or ['NOT DROPPED'])[0][:70], (tk or ['NO TAKE b1'])[0][:60]))
    stop(*[m for g in ms for m in g])
def ch43_run(case, cheat):
    ref = ch_ref()
    b2 = [Member(port(), case + '-b2-lead', split=30, end=35, fake=True),
          Member(port(), case + '-b2-other', {'MT_BLOCK_FAKE_KIND': 'other', 'MT_BLOCK_FAKE_NOISE': '0.02', 'MT_BLOCK_CHEAT': cheat}, split=30, end=35, fake=True)]
    ms = [[Member(port(), case + '-b1', split=25, end=30, fake=True)], b2, [Member(port(), case + '-b3', split=35, fake=True)]]
    rc, o = chain_head(case, [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_TEST_C4_P='0.25', MT_BLOCK_CHECK_SEED='7')); r = cparse(o)
    c4 = all_lines(r, 'RING C4:')
    return ref, ms, b2, rc, r, (c4 or ['NO C4 LINE'])[0][:110]
def ch43_case():
    ref, ms, b2, rc, r, c4 = ch43_run('CH43', 'badaudit:1')
    dr = [e for e in all_lines(r, 'its audit rows are not what it reported') if '(port %d)' % b2[1].port in e]
    result('CH43', rc == 0 and r['text'] == ref and bool(dr) and not faulted(r, b2[0].port), 'exit %s; text %s; the other kind: %s; the lead dropped %d; %s' % (rc, same(r, ref), (dr or ['NOT DROPPED'])[0][:70], len(faulted(r, b2[0].port)), c4))
    stop(*[m for g in ms for m in g])
def ch43b_case():
    ref, ms, b2, rc, r, c4 = ch43_run('CH43b', 'noaudit')
    dr = [e for e in all_lines(r, 'gave no AUDIT_ROWS within') if '(port %d)' % b2[1].port in e]
    result('CH43b', rc == 0 and r['text'] == ref and bool(dr) and not faulted(r, b2[0].port), 'exit %s; text %s; the other kind: %s; the lead dropped %d; %s' % (rc, same(r, ref), (dr or ['NOT DROPPED'])[0][:70], len(faulted(r, b2[0].port)), c4))
    stop(*[m for g in ms for m in g])
def sk1_case():   # a measure (registered on its own): real members; the dump switch is a chained session's (17.9a), so a two-block ring with block 2 [30,40)
    if FAKE_ALL: result('SK1', False, 'not run: SK1 needs real members (LAB_SUITE_FAKE=1)'); return
    da, db = os.path.join(OUT, 'SK1-cpu.rows'), os.path.join(OUT, 'SK1-card.rows'); fresh(da, db)
    a1 = Member(port(), 'SK1-b1', split=25, end=30)
    bc = Member(port(), 'SK1-cpu', {'MT_BLOCK_TEST_DUMP_ROWS': da}, split=30); bg = Member(port(), 'SK1-card', {'MT_BLOCK_TEST_DUMP_ROWS': db, 'MT_BLOCK_NGL': '99'}, split=30)
    rc, o = chain_head('SK1', [[a1.port], [bc.port, bg.port]], cuts='30', n_gen=64, env={'MT_BLOCK_RING': '1'}); r = cparse(o)
    sp = subprocess.run([sys.executable, SKETCH, da, db, '--width', str(bc.width or 2048), '--json', os.path.join(OUT, 'SK1.json')], capture_output=True, text=True)
    result('SK1', rc == 0 and sp.returncode == 0, 'exit %s; text %s REF64 (reported); %s' % (rc, same(r, REF64), (sp.stdout.strip() or sp.stderr.strip())[-320:]))
    stop(a1, bc, bg)
if want('CH11'): ch11_case()
if want('CH12'): ch12_case()
if want('CH14'): ch14_case()
if want('CH16'): ch16_case()
if want('CH17'): ch17_case()
if want('CH18'): ch18_case()
if want('CH27'): ch27_case()
if want('CH28'): ch28_case()
if want('CH30'): ch30_case()
if want('CH31'): ch31_case()
if want('CH32'): ch32_case()
if want('CH33'): ch33_case()
if want('CH34'): ch34_case()
if want('CH38'): ch38_case()
if want('CH43'): ch43_case()
if want('CH43b'): ch43b_case()
if 'SK1' in ONLY and want('SK1'): sk1_case()   # a measure with real members: only when named (registered on its own)

# --- plan 04.5 (chain-spec 18): the journal per block and the replacement per block. Its first piece (18.2): MTBJ2
def jfirst(f): return open(f, encoding='utf-8', errors='replace').readline().strip() if os.path.exists(f) else ''
def jcount(f, pre): return sum(1 for ln in open(f, encoding='utf-8', errors='replace') if ln.startswith(pre)) if os.path.exists(f) else 0
def steptimes(o): return open(o, encoding='utf-8', errors='replace').read().count('\nSTEPTIME ') if os.path.exists(o) else 0
def ch25_case():   # F-07: the head killed after step 40 of a ring chain with its journal; a new head resumes it on the same members
    ref = ch_ref(); ms = ch_members('CH25'); ports = [[m.port for m in g] for g in ms]; jf = os.path.join(OUT, 'CH25-journal.txt')
    p_, o1 = chain_head_bg('CH25-first', ports, env=ring_env(MT_BLOCK_JOURNAL=jf)); t0 = time.time()
    while time.time() - t0 < 600 and p_.poll() is None and steptimes(o1) < 41: time.sleep(0.1)
    killed = p_.poll() is None; p_.kill(); time.sleep(1.5)
    first, ncl, nsl = jfirst(jf), jcount(jf, 'C '), jcount(jf, 'S ')
    rc, o = chain_head('CH25', ports, env=ring_env(MT_BLOCK_JOURNAL=jf, MT_BLOCK_RESUME='1')); r = cparse(o)
    res = [e for e in r['events'] if e.startswith('RESUMED')]; mm = re.search(r'RESUMED: (\d+) steps', res[0]) if res else None; n = int(mm.group(1)) if mm else -1
    last = [e for e in r['events'] if e.startswith("RESUME: the journal's last chain")]
    ok = killed and rc == 0 and first.startswith('MTBJ2 ') and first.endswith(' 25,30,35') and ncl >= 1 and n >= 38 and bool(last) and r['text'] == ref
    result('CH25', ok, 'the first head killed after 41 steps %s; its journal: "%s.." with %d C and %d S lines; exit %s; %s; %s; text %s' % (
        killed, first[:12], ncl, nsl, rc, (res or ['NO RESUMED LINE'])[0][:50], (last or ['NO LAST CHAIN LINE'])[0][:70], same(r, ref)))
    stop(*[m for g in ms for m in g])
def ch25b_case():   # CH-I37: a three-block ring chain's journal resumed by a one-block head: refused, it starts from the beginning
    ms = ch_members('CH25b'); jf = os.path.join(OUT, 'CH25b-journal.txt')
    rc1, _ = chain_head('CH25b-first', [[m.port for m in g] for g in ms], n_gen=16, env=ring_env(MT_BLOCK_JOURNAL=jf)); stop(*[m for g in ms for m in g])
    first1 = jfirst(jf); a = Member(port(), 'CH25b-m', split=25, fake=True)
    rc, o = chain_head('CH25b', [[a.port]], cuts='', n_gen=16, env=fk_env(MT_BLOCK_JOURNAL=jf, MT_BLOCK_RESUME='1')); r = cparse(o)
    ref_ = [e for e in r['events'] if e.startswith("RESUME: the journal's chain has other blocks (its cuts 25,30,35, this head's 25)")]; res = [e for e in r['events'] if e.startswith('RESUMED')]
    first2 = jfirst(jf)
    ok = rc1 == 0 and first1.endswith(' 25,30,35') and rc == 0 and bool(ref_) and not res and bool(r['text']) and first2.startswith('MTBJ2 ') and first2.endswith(' 25')
    result('CH25b', ok, 'exits %s, %s; the journal first "..%s", then "..%s"; %s; RESUMED lines %d; text %d chars' % (rc1, rc, first1[-9:], first2[-9:], (ref_ or ['NO REFUSAL LINE'])[0][:80], len(res), len(r['text'] or '')))
    stop(a)
if want('CH25'): ch25_case()
if want('CH25b'): ch25b_case()

# --- plan 04.5 (chain-spec 18.4-18.8): the feed, the chain replay, the polite exit, the dispute's fed third
def st_ms(r, k): v = r['steps'].get(k); return v[0][0] if v else None
def med_of(v): v = sorted(x for x in v if x is not None); return v[len(v) // 2] if v else 0.0
def after_join_ms(r):   # the joiner's catch-up: "goes live (... N ms after joining)" (18.4) or the star's "has caught up (N ms after joining)"
    v = [float(m_.group(1)) for e in all_lines(r, 'after joining') for m_ in [re.search(r'(\d+) ms after joining', e)] if m_]; return max(v) if v else 0.0
def ch21_run(tag, b1_env=None, b1_two=False):   # three blocks, one member each (block 1 two with b1_two); block 2's killed at step 40; a free candidate of block 2
    cf = os.path.join(OUT, tag + '-cand.txt')
    b1 = [Member(port(), tag + '-b1-0', dict(b1_env or {}), split=25, end=30, fake=True)] + ([Member(port(), tag + '-b1-1', split=25, end=30, fake=True)] if b1_two else [])
    b2 = Member(port(), tag + '-b2', split=30, end=35, fake=True); free = Member(port(), tag + '-b2-free', split=30, end=35, fake=True); b3 = Member(port(), tag + '-b3', split=35, fake=True)
    open(cf, 'w').write('127.0.0.1:%d@n1 b=30\n127.0.0.1:%d@n2 b=30\n' % (b2.port, free.port))
    ms = [b1, [b2], [b3]]
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], faults='%d@40' % b2.p.pid, env=ring_env(MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='1', MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never'))
    return rc, cparse(o), ms + [[free]], b1, free
def ch21_case():   # the cold replacement fed (18.4): DIGESTS, FEED from block 1's lead, live within step 40; its pause under 2 s + the feed's
    ref = ch_ref(); rc, r, ms, b1, free = ch21_run('CH21')
    feed = all_lines(r, 'FEED b2: member'); live = all_lines(r, 'goes live'); cu = after_join_ms(r)
    s40 = st_ms(r, 40); med = med_of([st_ms(r, k) for k in range(20, 40)])
    ok = rc == 0 and r['text'] == ref and bool(feed) and bool(live) and s40 is not None and s40 <= med + 2000 + cu
    result('CH21', ok, 'exit %s; text %s; %s; %s; step 40 %.0f ms (the median %.0f + 2000 + the feed %.0f)' % (rc, same(r, ref), (feed or ['NO FEED'])[0][:90], (live or ['NOT LIVE'])[0][:80], s40 or -1, med, cu))
    stop(*[m for g in ms for m in g])
def ch22_case():   # CH21 with block 1's lead badfeed:5: FEED_BAD proven, that lead dropped, block 1's follower TAKEs, fed again from it
    ref = ch_ref(); rc, r, ms, b1, free = ch21_run('CH22', {'MT_BLOCK_CHEAT': 'badfeed:5'}, True)
    bad = [e for e in all_lines(r, 'FEED_BAD b2') if 'signed rows of message' in e]; drop = faulted(r, b1[0].port); tk = take_lines(r, 1); live = all_lines(r, 'goes live')
    ok = rc == 0 and r['text'] == ref and bool(bad) and bool(drop) and bool(tk) and bool(live) and not faulted(r, b1[1].port)
    result('CH22', ok, 'exit %s; text %s; %s; the lead %s; %s; %s' % (rc, same(r, ref), (bad or ['NO PROVEN FEED_BAD'])[0][:90], (drop or ['NOT DROPPED'])[0][:60], (tk or ['NO TAKE b1'])[0][:60], (live or ['NOT LIVE'])[0][:60]))
    stop(*[m for g in ms for m in g])
def ch23_run(tag, n_gen, kill2):   # block 1: its lead and a follower of another kind; the lead killed at step 20; with kill2 block 2's lone member killed at 40
    cf = os.path.join(OUT, tag + '-cand.txt')
    b1 = [Member(port(), tag + '-b1-0', split=25, end=30, fake=True), Member(port(), tag + '-b1-other', {'MT_BLOCK_FAKE_KIND': 'other', 'MT_BLOCK_FAKE_NOISE': '0.02'}, split=25, end=30, fake=True)]   # round 340 (decision 180 (29)): its rows another kind's (noise 0: the same rows)
    b2 = Member(port(), tag + '-b2', split=30, end=35, fake=True); free = Member(port(), tag + '-b2-free', split=30, end=35, fake=True); b3 = Member(port(), tag + '-b3', split=35, fake=True)
    open(cf, 'w').write('127.0.0.1:%d@n1 b=30\n127.0.0.1:%d@n2 b=30\n' % (b2.port, free.port))
    ms = [b1, [b2], [b3], [free]]; fl = '%d@20' % b1[0].p.pid + (',%d@40' % b2.p.pid if kill2 else '')
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms[:3]], n_gen=n_gen, faults=fl, env=ring_env(MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='1', MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never'))
    r = cparse(o); stop(*[m for g in ms for m in g]); return rc, r
def ch23_case():   # no source holds messages 1-19 as their digests say: the chain replay (18.5); the text to step 39 is CH23R's (the same run without the second kill)
    rc0, r0 = ch23_run('CH23R', 39, False); rc, r = ch23_run('CH23', 128, True)
    rp = [e for e in r['bev'].get(1, []) if e.startswith('REPLAY step')]; ns = all_lines(r, 'no source holds message'); tk = take_lines(r, 1); retr = [e for e in r['events'] if e.startswith('RETRACT')]   # round 342: cparse's events hold no REPLAY line (block 1's lines do)
    pre = r0['text'] or ''; pre = pre[:-1] if pre.endswith('\n') else pre; t = r['text'] or ''; k = 0   # round 342: the TEXT line's own end ("TEXT %s\n") is no character of CH23R's text
    while k < min(len(pre), len(t)) and pre[k] == t[k]: k += 1
    ok = rc0 == 0 and rc == 0 and bool(rp) and bool(ns) and bool(tk) and not retr and bool(pre) and t.startswith(pre)
    result('CH23', ok, 'exits %s, %s; %s; %s; %s; RETRACT %d; CH23R\'s text to step 39 (%d chars) %s (common %d chars; after step 39 another kind\'s history: reported, Q1)' % (
        rc0, rc, (rp or ['NO REPLAY'])[0][:80], (ns or ['NO "no source" LINE'])[0][:60], (tk or ['NO TAKE b1'])[0][:50], len(retr), len(pre), 'kept' if t.startswith(pre) else 'NOT KEPT', k))
def ch24_case():   # F-04 (18.6): block 2's lead bye:30 between two steps: no step from 28 to 32 over 1.5 x the median around it
    ref = ch_ref()
    b2 = [Member(port(), 'CH24-b2-lead', {'MT_BLOCK_CHEAT': 'bye:30'}, split=30, end=35, fake=True), Member(port(), 'CH24-b2-1', split=30, end=35, fake=True)]
    ms = [[Member(port(), 'CH24-b1', split=25, end=30, fake=True)], b2, [Member(port(), 'CH24-b3', split=35, fake=True)]]
    rc, o = chain_head('CH24', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never')); r = cparse(o)
    bye = [e for e in all_lines(r, 'said goodbye between two steps') if '(port %d)' % b2[0].port in e]; tk = take_lines(r, 2) + all_lines(r, 'leads this block')
    around = [st_ms(r, k) for k in list(range(18, 28)) + list(range(33, 43))]; med = med_of(around); win = [st_ms(r, k) for k in range(28, 33)]; worst = max([x for x in win if x is not None] or [0])
    ok = rc == 0 and r['text'] == ref and bool(bye) and bool(tk) and worst <= 1.5 * med and not faulted(r, b2[1].port)
    result('CH24', ok, 'exit %s; text %s; %s; %s; steps 28-32 worst %.0f ms against 1.5 x %.0f (CH-I12)' % (rc, same(r, ref), (bye or ['NO POLITE BYE LINE'])[0][:80], (tk or ['NO TAKE b2'])[0][:60], worst, med))
    stop(*[m for g in ms for m in g])
def ch40_run(tag, third, extra_env):   # CH16 without the third hold member: block 2's lead another kind's garbage, an honest member; a free third candidate of a third network or none
    cf = os.path.join(OUT, tag + '-cand.txt')
    b2 = [Member(port(), tag + '-b2-lead', {'MT_BLOCK_FAKE_KIND': 'other', 'MT_BLOCK_FAKE_NOISE': '0.4'}, split=30, end=35, fake=True), Member(port(), tag + '-b2-honest', split=30, end=35, fake=True)]
    th = [Member(port(), tag + '-b2-third', {'MT_BLOCK_FAKE_KIND': 'third', 'MT_BLOCK_FAKE_NOISE': '0.02'}, split=30, end=35, fake=True)] if third else []
    open(cf, 'w').write(''.join('127.0.0.1:%d@%s b=30\n' % (m.port, n) for m, n in zip(b2 + th, ('n1', 'n2', 'n3'))))
    ms = [[Member(port(), tag + '-b1', split=25, end=30, fake=True)], b2, [Member(port(), tag + '-b3', split=35, fake=True)]]
    env = ring_env(MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='2', MT_BLOCK_MAX='3', MT_BLOCK_CHECK='never', MT_BLOCK_CHECK_SEED='7'); env.update(extra_env)
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], env=env); r = cparse(o)
    return rc, r, ms + [th], b2, th
def ch40_case():   # M3 (18.7): no third member in the block: the free candidate of a third network joined, fed, audited; the garbage lead dropped, REWIND, RETRACT
    ref = ch_ref(); rc, r, ms, b2, th = ch40_run('CH40', True, {'MT_BLOCK_TEST_C4_P': '1'})
    jn = all_lines(r, 'is joined as its third'); out = [e for e in all_lines(r, 'over the tolerance against two other members') if '(port %d)' % b2[0].port in e]
    retr = [e for e in r['bev'].get(1, []) if e.startswith('RETRACT')]; rew = [e for e in r['bev'].get(1, []) if e.startswith('REWIND step')]; hon = faulted(r, b2[1].port)
    ok = rc == 0 and bool(jn) and bool(out) and bool(retr) and bool(rew) and not hon
    result('CH40', ok, 'exit %s; %s; the lead: %s; RETRACT %d, REWIND %d; the honest member dropped %d; the text %s (reported: the honest member\'s continuation)' % (rc, (jn or ['NO THIRD JOINED'])[0][:80], (out or ['NOT DROPPED'])[0][:60], len(retr), len(rew), len(hon), same(r, ref)))
    stop(*[m for g in ms for m in g])
def ch40b_case():   # no candidate at all: "XDISPUTE ... no third" after 60 s, nobody dropped, the answer complete (each STEP 600 ms apart: the answer outlasts 60 s)
    rc, r, ms, b2, th = ch40_run('CH40b', False, {'MT_BLOCK_TEST_C4_P': '0.2', 'MT_BLOCK_TEST_STEP_GAP_MS': '600'})
    nt = all_lines(r, 'no third (nobody dropped'); xd = all_lines(r, 'XDISPUTE b2'); drop = faulted(r, b2[0].port) + faulted(r, b2[1].port)
    ok = rc == 0 and bool(xd) and bool(nt) and not drop and (r['words'] or 0) > 100
    result('CH40b', ok, 'exit %s; XDISPUTE lines %d; %s; dropped %d; words %s' % (rc, len(xd), (nt or ['NO "no third" LINE'])[0][:70], len(drop), r['words']))
    stop(*[m for g in ms for m in g])
def ch41_case():   # m2: Z2's rule on the ring: after CH9's chain ends no file a member wrote holds a 64-byte run of the session's rows; every chained session's logs zeroed
    ref = ch_ref(); t0 = time.time() - 1; dumps = {}
    def env_of(b, i): f = os.path.join(OUT, 'CH41-dump-b%d.rows' % (b + 1)); dumps[f] = True; return {'MT_BLOCK_TEST_DUMP_ROWS': f}
    for f in [os.path.join(OUT, 'CH41-dump-b%d.rows' % (b + 1)) for b in range(3)]: fresh(f)
    ms = ch_members('CH41', 1, envs={(b, 0): env_of(b, 0) for b in range(3)})
    rc, o = chain_head('CH41', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o); stop(*[m for g in ms for m in g]); time.sleep(1.5)
    sigs = []
    for f in dumps:
        try: data = open(f, 'rb').read()
        except OSError: continue
        k = 0
        while k + 8 < len(data) and len(sigs) < 64:
            n_ = struct.unpack('<I', data[k + 4:k + 8])[0]; w = ms[0][0].width; body = data[k + 8:k + 8 + 4 * n_ * w]
            if len(body) >= 64: sigs.append(body[:64])
            k += 8 + 4 * n_ * w
    files = [m.out for g in ms for m in g] + [m.out + '.err' for g in ms for m in g]
    for dp, dns, fs in os.walk(os.getcwd()):
        dns[:] = [d_ for d_ in dns if d_ not in ('models', '.git', 'downloads', 'llama.cpp', 'build-mt', 'build-mt-srv')]
        for f in fs:
            fp = os.path.join(dp, f)
            try:
                if os.path.getmtime(fp) >= t0 and fp not in dumps and os.path.abspath(fp) not in [os.path.abspath(x) for x in dumps]: files.append(fp)
            except OSError: pass
    hits = []
    for f in sorted(set(files)):
        try: data = open(f, 'rb').read()
        except OSError: continue
        if any(sg in data for sg in sigs): hits.append(f)
    zeroed = [m.tag for g in ms for m in g if 'its logs zeroed' in mlog(m)]; ends = [m.tag for g in ms for m in g if any(ln.startswith('ZERO') and '(its end)' in ln and 'audit 0 ' in ln for ln in mlog(m).splitlines())]
    laud = [m.tag for g in ms for m in g if re.search(r'its logs zeroed \(\d+ floats\) and unlocked; audit 0 nonzero bytes', mlog(m))]   # round 964 (chain-spec 18.8, CH-I108): the logs' own audit count
    ok = rc == 0 and r['text'] == ref and len(sigs) >= 8 and not hits and len(zeroed) == 3 and len(ends) == 3 and len(laud) == 3
    result('CH41', ok, 'exit %s; text %s; %d signatures of the rows; %d files hold them %s; logs zeroed %d of 3, their own audit 0 in %d of 3 (CH-I108); "(its end) ... audit 0" %d of 3' % (rc, same(r, ref), len(sigs), len(hits), hits[:3], len(zeroed), len(laud), len(ends)))
def ch42_run(tag, ms_late, both=False):   # block 3's lead slow:30:MS (each answer MS later from message 30), a follower beside it (both: as slow; round 340, decision 180 (27))
    b3 = [Member(port(), tag + '-b3-lead', {'MT_BLOCK_CHEAT': 'slow:30:%d' % ms_late}, split=35, fake=True), Member(port(), tag + '-b3-1', {'MT_BLOCK_CHEAT': 'slow:30:%d' % ms_late} if both else {}, split=35, fake=True)]
    ms = [[Member(port(), tag + '-b1', split=25, end=30, fake=True)], [Member(port(), tag + '-b2', split=30, end=35, fake=True)], b3]
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never')); r = cparse(o); stop(*[m for g in ms for m in g])
    return rc, r, b3
def ch42_case():   # M5: under its deadline (150 ms) not dropped and no hop via head; over it (400 ms) dropped by I4 from its RECV, still no hop via head
    ref = ch_ref(); rc1, r1, b31 = ch42_run('CH42a', 150, both=True); rc2, r2, b32 = ch42_run('CH42b', 400)
    hop1, hop2 = all_lines(r1, 'HOP 2->3 via head'), all_lines(r2, 'HOP 2->3 via head'); d1, d2 = faulted(r1, b31[0].port), faulted(r2, b32[0].port)
    ok = rc1 == 0 and rc2 == 0 and r1['text'] == ref and r2['text'] == ref and not hop1 and not hop2 and not d1 and bool(d2)
    result('CH42', ok, 'exits %s, %s; texts %s, %s; HOP 2->3 via head %d, %d; the slow lead dropped: 150 ms %s, 400 ms %s' % (rc1, rc2, same(r1, ref), same(r2, ref), len(hop1), len(hop2), (d1 or ['no'])[0][:50], (d2 or ['NO'])[0][:60]))
if want('CH21'): ch21_case()
if want('CH22'): ch22_case()
if want('CH23'): ch23_case()
if want('CH24'): ch24_case()
if want('CH40'): ch40_case()
if want('CH40b'): ch40b_case()
if want('CH41'): ch41_case()
if want('CH42'): ch42_case()
if ONLY and ('FM' in ONLY or any(x.startswith('FM-') for x in ONLY)) and not STOPNOW[0]:   # FM only when named (as SK1): 135 cells, its table fault-matrix.json
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import fault_matrix
    CASE['name'], CASE['t0'] = 'FM', time.time(); fault_matrix.run(globals(), ONLY)

# --- plan 04.6 (chain-spec 19.6): choosing the chain. CS1 the chooser against chainsim's graphs; CS2-CS8 the head's choice
# (MT_BLOCK_CHOOSE=1), its re-plan between turns (CS3), the budget, a key twice, the networks, the prompt's transfer
def cs_fast(ports): return ','.join(['head:10000000'] + ['@%d:10000000' % x for x in ports])
def cs_env(ports, **kw): e = fk_env(MT_BLOCK_CHOOSE='1', MT_BLOCK_CHOOSE_BAND='0', MT_BLOCK_TEST_UPLINK_KBIT=cs_fast(ports)); e.update(kw); return e
def cs_choose(r):   # the head's CHOOSE line -> (the line, each block's lead port, the predicted step in ms)
    ln = next((e for e in r['bev'].get(1, []) if e.startswith('CHOOSE: step')), '')
    mm = re.search(r'CHOOSE: step ([0-9.]+) ms predicted', ln)
    return ln, [int(x) for x in re.findall(r'b\d+:\S+ \(port (\d+)\)', ln)], float(mm.group(1)) if mm else -1.0
def cs_member(tag, b, i, env=None): lo, hi = CH_BLOCKS[b]; return Member(port(), '%s-b%d-%d' % (tag, b + 1, i), dict(env or {}), split=lo, end=hi, fake=True)
def cs_cands(tag, rows):   # rows: (member, its tag, its block's index): the lab's networks (and "own") by the candidates file
    f = os.path.join(OUT, tag + '-cand.txt'); open(f, 'w').write(''.join('127.0.0.1:%d@%s b=%d\n' % (m.port, n, CH_BLOCKS[b][0]) for m, n, b in rows)); return f
def cs1_case():   # 19.2: chainsim's graphs (model r148, its expected chain each); mt-block choose says EXPECT ok on every one
    cs = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'chain-sim', 'chainsim.py')
    n_, bad = 0, []
    for seed in (1, 2, 3):
        d = os.path.join(OUT, 'CS1-graphs', 's%d' % seed); os.makedirs(d, exist_ok=True)
        subprocess.run([sys.executable, cs, '--dump-graphs', d, '--graphs', '20', '--members', '200', '--seed', str(seed)], capture_output=True, text=True, timeout=1800)
        for fn in sorted(x for x in os.listdir(d) if x.startswith('cs1-') and x.endswith('.json')):
            cp = subprocess.run([ARGS.exe, 'choose', os.path.join(d, fn)], capture_output=True, text=True, timeout=120); n_ += 1
            if cp.returncode != 0 or 'EXPECT ok' not in cp.stdout: bad.append('s%d/%s' % (seed, fn))
    result('CS1', n_ >= 60 and not bad, '%d graphs (60 wanted), EXPECT ok in %d; %s' % (n_, n_ - len(bad), ('WRONG: ' + ', '.join(bad[:6])) if bad else 'none wrong'))
def cs2_case():   # 19.6: each block's first given member behind a relay (delay 20): the second leads; the measure within 20% of the prediction
    ref = ch_ref(); slow = {'MT_BLOCK_FAKE_MS': '400,400'}
    ms = [[cs_member('CS2', b, i, slow) for i in range(2)] for b in range(3)]
    rl = [Relay(g[0].port, 'CS2-b%d' % (b + 1), fine=True) for b, g in enumerate(ms)]; said = [x.cmd('delay 20') for x in rl]   # round 418 (G.29 (r)): the fine timer (its delay the delay, not the Windows tick)
    groups = [[rl[b].port, g[1].port] for b, g in enumerate(ms)]
    rc, o = chain_head('CS2', groups, n_gen=32, env=cs_env([x for g in groups for x in g] + [m.port for g in ms for m in g], MT_BLOCK_WANT='2')); r = cparse(o)
    ln, lp, pred = cs_choose(r); meas = med_of([st_ms(r, k) for k in r['steps'] if k >= 1]); want_p = [g[1].port for g in ms]
    pref = bool(r['text']) and ref.startswith(r['text'].rstrip('\n'))   # round 348 (decision 194 (1)): the TEXT line's own end left out, as zero_case's prefix
    carried = [re.search(r'conns=(\d+) up=(\d+) down=(\d+)', x.cmd('stat')) for x in rl]   # round 348: each relay's bytes after the run (its line at the delay comes before any member connects)
    went = len(carried) == 3 and all(c_ and int(c_.group(2)) > 0 and int(c_.group(3)) > 0 for c_ in carried)
    result('CS2', rc == 0 and lp == want_p and pred > 0 and abs(meas - pred) <= 0.2 * pred and pref and went,
           'exit %s; relays %s at the delay, after the run (conns, up, down) %s (bytes both ways wanted); leads %s (%s wanted); predicted %.1f ms, measured median %.1f ms (within 20%% wanted); text %s' % (
               rc, [x_[:26] for x_ in said], [tuple(int(v) for v in c_.groups()) if c_ else None for c_ in carried], lp, want_p, pred, meas, 'a prefix of REF_FAKE_C3' if pref else 'DIFFERS'))
    for x in rl: x.kill()
    stop(*[m for g in ms for m in g])
def cs3_run(tag, delay):   # 19.6: block 2's lead behind a relay; at step 5 of turn 1 its delay; the re-plan before turn 2
    ms = [[cs_member(tag, 0, 0)], [cs_member(tag, 1, 0), cs_member(tag, 1, 1, {'MT_BLOCK_FAKE_MS': '45,450'})], [cs_member(tag, 2, 0)]]
    rl = Relay(ms[1][0].port, tag + '-b2', fine=True); rl.cmd('delay 0')   # round 418 (G.29 (r)): the fine timer (its delay the delay, not the Windows tick)
    tf = os.path.join(OUT, tag + '-turns.txt'); open(tf, 'w', encoding='utf-8', newline='\n').write('"Now say it again in one short sentence."\n')
    groups = [[ms[0][0].port], [rl.port, ms[1][1].port], [ms[2][0].port]]
    p_, o = chain_head_bg(tag, groups, n_gen=32, env=cs_env([x for g in groups for x in g] + [m.port for g in ms for m in g], MT_BLOCK_TURNS_FILE=tf, MT_BLOCK_PROMOTE='0', MT_BLOCK_WANT='2'))
    wait_step(o, 5, 300); said = rl.cmd('delay %d' % delay); rc = bg_wait(p_)
    r = cparse(o); rp = ch_lines(r, 1, 'REPLAN before turn'); tl = ch_lines(r, 1, 'TURN 2'); p2 = ms[1][1].port
    rl.kill(); stop(*[m for g in ms for m in g])
    return rc, rp, tl, said, p2
def cs3_case():
    rc, rp, tl, said, p2 = cs3_run('CS3', 60); mv = [e for e in rp if 'moved' in e and '(port %d)' % p2 in e]
    result('CS3', rc == 0 and bool(tl) and bool(mv), 'exit %s; relay %s; %s; %s' % (rc, said, (tl or ['NO TURN 2 LINE'])[0][:70], (rp or ['NO REPLAN LINE'])[0][-170:]))
def cs3b_case():
    rc, rp, tl, said, p2 = cs3_run('CS3b', 5)
    result('CS3b', rc == 0 and bool(tl) and bool(rp) and not any('moved' in e for e in rp), 'exit %s; relay %s; %s' % (rc, said, (rp or ['NO REPLAN LINE'])[0][-170:]))
def cs4_case():   # 19.6: every hop 50 ms: NO CHAIN within the budget, the best runs, the answer complete
    ms = [[cs_member('CS4', b, 0)] for b in range(3)]; rl = [Relay(g[0].port, 'CS4-b%d' % (b + 1), fine=True) for b, g in enumerate(ms)]; said = [x.cmd('delay 50') for x in rl]   # round 418 (G.29 (r)): the fine timer (its delay the delay, not the Windows tick)
    rc, o = chain_head('CS4', [[x.port] for x in rl], env=cs_env([x.port for x in rl] + [g[0].port for g in ms])); r = cparse(o)
    nc = ch_lines(r, 1, 'NO CHAIN within the budget'); ln, lp, pred = cs_choose(r); ends = [e for e in r['events'] if e.startswith('END')]
    result('CS4', rc == 0 and bool(nc) and 'SLOW' in ln and bool(r['text']) and not ends, 'exit %s; relays %s; %s; %s; END lines %s' % (rc, said, (nc or ['NO "NO CHAIN" LINE'])[0][:90], ln[:120] or 'NO CHOOSE LINE', ends[:1]))
    for x in rl: x.kill()
    stop(*[g[0] for g in ms])
def cs5_case():   # 19.6: one key in blocks 1 and 2 (one key file): block 2's other member leads (a key twice avoided)
    ref = ch_ref(); kf = key_file('CS5')
    a = cs_member('CS5', 0, 0, {'MT_BLOCK_KEY_FILE': kf}); b0 = cs_member('CS5', 1, 0, {'MT_BLOCK_KEY_FILE': kf}); b1 = cs_member('CS5', 1, 1); c = cs_member('CS5', 2, 0)
    ms = [[a], [b0, b1], [c]]
    rc, o = chain_head('CS5', [[m.port for m in g] for g in ms], env=cs_env([m.port for g in ms for m in g], MT_BLOCK_WANT='2')); r = cparse(o); ln, lp, pred = cs_choose(r)
    result('CS5', rc == 0 and a.key == b0.key and len(lp) == 3 and lp[1] == b1.port and r['text'] == ref, 'exit %s; one key in blocks 1 and 2 %s; leads %s (block 2: %d wanted); text %s' % (rc, a.key == b0.key, lp, b1.port, same(r, ref)))
    stop(a, b0, b1, c)
def cs6_run(tag, t_b, own=False):   # 19.6: block 1's member and block 2's first of one network (or own), block 2's second of another at t_b ms
    a = cs_member(tag, 0, 0); b0 = cs_member(tag, 1, 0); b1 = cs_member(tag, 1, 1, {'MT_BLOCK_FAKE_MS': '%d,%d' % (t_b, 10 * t_b)}); c = cs_member(tag, 2, 0)
    pair = 'own' if own else 'netA'; cf = cs_cands(tag, [(a, pair, 0), (b0, pair, 1), (b1, 'netB', 1), (c, 'netC', 2)])
    ms = [[a], [b0, b1], [c]]
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], n_gen=16, env=cs_env([m.port for g in ms for m in g], MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='2')); r = cparse(o)
    ln, lp, pred = cs_choose(r); adj = ch_lines(r, 1, 'ADJACENT b1-b2')
    stop(a, b0, b1, c); return rc, lp, adj, b0.port, b1.port
def cs6_case():
    rc, lp, adj, p0, p1 = cs6_run('CS6', 44)
    result('CS6', rc == 0 and len(lp) == 3 and lp[1] == p1 and not adj, 'exit %s; leads %s (block 2: the @netB one %d wanted); ADJACENT %s' % (rc, lp, p1, adj[:1] or 'none'))
def cs6b_case():
    rc, lp, adj, p0, p1 = cs6_run('CS6b', 70)
    result('CS6b', rc == 0 and len(lp) == 3 and lp[1] == p0 and bool(adj), 'exit %s; leads %s (block 2: the @netA one %d wanted); %s' % (rc, lp, p0, (adj or ['NO ADJACENT LINE'])[0][:80]))
def cs6c_case():
    rc, lp, adj, p0, p1 = cs6_run('CS6c', 70, own=True)
    result('CS6c', rc == 0 and len(lp) == 3 and lp[1] == p0 and not adj, 'exit %s; leads %s (block 2: the own one %d wanted); ADJACENT %s' % (rc, lp, p0, adj[:1] or 'none'))
def cs7_run(tag, t2):   # 19.6: every block's first member @netA; blocks 2 and 3 a second, @netB and @netC, at t2 ms
    sl = {'MT_BLOCK_FAKE_MS': '%d,%d' % (t2, 10 * t2)}
    m = [[cs_member(tag, 0, 0)], [cs_member(tag, 1, 0), cs_member(tag, 1, 1, sl)], [cs_member(tag, 2, 0), cs_member(tag, 2, 1, sl)]]
    cf = cs_cands(tag, [(m[0][0], 'netA', 0), (m[1][0], 'netA', 1), (m[1][1], 'netB', 1), (m[2][0], 'netA', 2), (m[2][1], 'netC', 2)])
    rc, o = chain_head(tag, [[x.port for x in g] for g in m], n_gen=16, env=cs_env([x.port for g in m for x in g], MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='2')); r = cparse(o)
    ln, lp, pred = cs_choose(r); adj = ch_lines(r, 1, 'ADJACENT')
    stop(*[x for g in m for x in g]); return rc, ln, lp, adj, [[x.port for x in g] for g in m]
def cs7_case():
    rc, ln, lp, adj, pp = cs7_run('CS7', 42)
    result('CS7', rc == 0 and lp == [pp[0][0], pp[1][1], pp[2][1]] and 'networks 3' in ln and not adj, 'exit %s; leads %s (%s wanted); %s; ADJACENT %s' % (rc, lp, [pp[0][0], pp[1][1], pp[2][1]], ln[-40:] or 'NO CHOOSE LINE', adj[:1] or 'none'))
def cs7b_case():
    rc, ln, lp, adj, pp = cs7_run('CS7b', 100)
    ab = sorted(e[:15] for e in adj)
    result('CS7b', rc == 0 and lp == [pp[0][0], pp[1][0], pp[2][0]] and any('b1-b2' in e for e in adj) and any('b2-b3' in e for e in adj), 'exit %s; leads %s (the three @netA %s wanted); ADJACENT lines %s' % (rc, lp, [g[0] for g in pp], ab or 'none'))
def cs8_run(tag, sentences):   # 19.6: block 1's two members of one time at 2,000 and 20,000 kbit/s; a prompt of `sentences` sentences
    a1 = cs_member(tag, 0, 0); a2 = cs_member(tag, 0, 1); b = cs_member(tag, 1, 0); c = cs_member(tag, 2, 0)
    pf = os.path.join(OUT, tag + '-prompt.txt'); open(pf, 'w', encoding='utf-8', newline='\n').write(' '.join(['The quick brown fox jumps over the lazy dog.'] * sentences))
    up = 'head:10000000,@%d:2000,@%d:20000,@%d:10000000,@%d:10000000' % (a1.port, a2.port, b.port, c.port)
    rc, o = chain_head(tag, [[a1.port, a2.port], [b.port], [c.port]], n_gen=16, env=fk_env(MT_BLOCK_CHOOSE='1', MT_BLOCK_CHOOSE_BAND='0', MT_BLOCK_TEST_UPLINK_KBIT=up, MT_BLOCK_PROMPT_FILE=pf, MT_BLOCK_WANT='2')); r = cparse(o)
    ln, lp, pred = cs_choose(r); stop(a1, a2, b, c); return rc, ln, lp, a1.port, a2.port
def cs8_case():
    rc, ln, lp, p1, p2 = cs8_run('CS8', 60)
    result('CS8', rc == 0 and len(lp) == 3 and lp[0] == p2 and 'the prompt' in ln, 'exit %s; leads %s (block 1: the 20,000 kbit/s one %d wanted); %s' % (rc, lp, p2, (re.findall(r'the prompt \d+', ln) or ['NO CHOOSE LINE'])[0]))
def cs8b_case():
    rc, ln, lp, p1, p2 = cs8_run('CS8b', 1)
    result('CS8b', rc == 0 and len(lp) == 3, 'exit %s; leads %s; block 1 led by the %s one (either passes: reported)' % (rc, lp, '20,000 kbit/s' if lp and lp[0] == p2 else '2,000 kbit/s' if lp and lp[0] == p1 else 'unknown'))
if want('CS1'): cs1_case()
if want('CS2'): cs2_case()
if want('CS3'): cs3_case()
if want('CS3b'): cs3b_case()
if want('CS4'): cs4_case()
if want('CS5'): cs5_case()
if want('CS6'): cs6_case()
if want('CS6b'): cs6b_case()
if want('CS6c'): cs6c_case()
if want('CS7'): cs7_case()
if want('CS7b'): cs7b_case()
if want('CS8'): cs8_case()
if want('CS8b'): cs8b_case()

# --- plan 04.7 (chain-spec 20.4): the asking device's part (the tail, the layout, the head's own part file). Each case only when
# named: the mini's head file and layout first (experiments\r04-7-files.ps1). The heads on the CPU (MT_BLOCK_HEAD_NGL=0)
TL_HEAD = os.environ.get('LAB_SUITE_TAIL_HEAD', os.path.join(TREE, r'models\r04-7-mini-head.gguf'))
TL_LAYOUT = os.environ.get('LAB_SUITE_TAIL_LAYOUT', os.path.join(TREE, r'models\r04-7-mini.layout'))
def tl_head(tag, model, members, n_gen, env=None, wait=True):   # head() with the head's own file (its part file)
    e = dict(os.environ); e.setdefault('MT_BLOCK_PAUSE_MAX_S', '10'); e.update({'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_HEAD_NGL': '0'}); e.update(env or {})
    guard(HEAD_GB, 'head ' + tag)
    out = os.path.join(OUT, tag + '.txt')
    pr = subprocess.Popen([ARGS.exe, 'head', model, '25', str(n_gen), out, ','.join(str(m) for m in members)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(pr)
    if not wait: return pr, out
    try: pr.wait(900)
    except subprocess.TimeoutExpired: pr.kill(); return None, out
    return pr.returncode, out
def tl_err(o): return open(o + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(o + '.err') else ''
def tl_log(o): return open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
def tl_files(case):   # the mini's head file and layout, or the case's FAIL naming the script
    miss = [f for f in (TL_HEAD, TL_LAYOUT) if not os.path.exists(f)]
    if miss: result(case, False, 'missing %s: experiments\\r04-7-files.ps1 first' % ', '.join(miss))
    return not miss
def tl_env(**kw): e = {'MT_BLOCK_LAYOUT': TL_LAYOUT}; e.update(kw); return e
def tl_words(o):   # the WORDS line: (words, steps, guessed, kept)
    mm = re.search(r'^WORDS (\d+) STEPS (\d+) GUESSED (\d+) KEPT (\d+)', tl_log(o), re.M); return tuple(int(x) for x in mm.groups()) if mm else None
def tl_first_diff(x, y):   # the first character where two texts differ, -1 the same
    if x is None or y is None: return 0
    n = min(len(x), len(y)); return next((i for i in range(n) if x[i] != y[i]), n if len(x) != len(y) else -1)
def tl0_case():   # the four contexts of a part file in one process (the review's M9): the warm through the tail, MTP's warm, its lines
    m = Member(port(), 'TL0-m', {'MT_BLOCK_RS': '3'}, end=39)
    rc, o = tl_head('TL0', TL_HEAD, [m.port], 8, env=tl_env(MT_BLOCK_MTP='2', MT_BLOCK_RS='3')); e, lg = tl_err(o), tl_log(o)
    warm = 'its tail and its heads' in e; wmtp = 'HEAD warmed: its MTP layer fed the same rows' in e
    tline = 'HEAD tail: layers 39-39' in lg; lline = 'HEAD layout:' in lg
    result('TL0', rc == 0 and warm and wmtp and tline and lline and bool(parse(o)['text']),
           'exit %s; warmed through its tail %s, its MTP layer %s; the HEAD tail line %s, the HEAD layout line %s (the fork\'s reserve logs not read: named)' % (rc, warm, wmtp, tline, lline))
    stop(m)
def tl1_case():   # TL1: the tail against its own reference (the star, the head on the CPU: REF64's head is on the card); TL2: its peak
    mf = Member(port(), 'TL1-full') if 'TL1' in ONLY else None; mt = Member(port(), 'TL1-m', end=39)
    rc, o = tl_head('TL1', TL_HEAD, [mt.port], 64, env=tl_env(MT_BLOCK_GAPS='1')); t = parse(o)['text']
    if 'TL1' in ONLY:
        rr, orf = head('TL1-ref', [mf.port], 64, env={'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_GAPS': '1'}); ref = parse(orf)['text']
        d = tl_first_diff(t, ref)
        result('TL1', rr == 0 and rc == 0 and bool(t) and d == -1, 'exit %s (its reference %s); text %s; against the suite\'s REF64 (its head on the card): %s' % (
            rc, rr, 'the same as its reference' if d == -1 else 'DIFFERS at character %d: the quality rule (stop; the founder is told each moved word and its gap: the GAP lines of TL1.txt and TL1-ref.txt)' % d, 'same' if t == REF64 else 'differs'))
    if 'TL2' in ONLY:
        mm = re.search(r'HEAD peak: working set (-?\d+) MB, private (-?\d+) MB; its file (-?\d+) MB', tl_log(o)); ws = int(mm.group(1)) if mm else -1
        fmb = os.path.getsize(TL_HEAD) / 2 ** 20; whole = os.path.getsize(MODEL) / 2 ** 20
        result('TL2', rc == 0 and 0 < ws < fmb + 1024 and ws < whole, 'exit %s; its peak working set %d MB (private %s MB) against its part file %.0f MB + 1024 and the whole file %.0f MB' % (rc, ws, mm.group(2) if mm else '?', fmb, whole))
    stop(mf, mt)
def tl3_case():   # the tail with MTP 2 against the star with MTP 2 (the same guesses and kernels); its guesses kept >= 50%
    g = {'MT_BLOCK_MTP': '2', 'MT_BLOCK_RS': '3'}
    mf = Member(port(), 'TL3-full', {'MT_BLOCK_RS': '3'}); mt = Member(port(), 'TL3-m', {'MT_BLOCK_RS': '3'}, end=39)
    rr, orf = head('TL3-ref', [mf.port], 64, env=dict(g, MT_BLOCK_HEAD_NGL='0')); ref = parse(orf)['text']
    rc, o = tl_head('TL3', TL_HEAD, [mt.port], 64, env=tl_env(**g)); t = parse(o)['text']; w = tl_words(o)
    kept = (w[3] / w[2]) if w and w[2] > 0 else 0.0; d = tl_first_diff(t, ref)
    result('TL3', rr == 0 and rc == 0 and bool(t) and d == -1 and kept >= 0.5, 'exit %s (its reference %s); text %s; guesses kept %s' % (
        rc, rr, 'the same as the star\'s with MTP 2' if d == -1 else 'DIFFERS at character %d (the quality rule)' % d, ('%d of %d (%.0f%%)' % (w[3], w[2], 100 * kept)) if w else 'no WORDS line'))
    stop(mf, mt)
def tl4_case():   # refused at the start, each with its line, no member joined: (a) no layout, (b) a changed line, (c) another model's front
    import hashlib
    m = Member(port(), 'TL4-m', end=39)
    rc_a, oa = tl_head('TL4-a', TL_HEAD, [m.port], 8)
    lay = open(TL_LAYOUT, encoding='utf-8').read().splitlines()
    fb = os.path.join(OUT, 'TL4-changed.layout'); x = list(lay); x[1] = x[1][:-1] + ('0' if x[1][-1] != '0' else '1')
    open(fb, 'w', encoding='utf-8', newline='\n').write('\n'.join(x) + '\n')
    rc_b, ob = tl_head('TL4-b', TL_HEAD, [m.port], 8, env={'MT_BLOCK_LAYOUT': fb})
    fc = os.path.join(OUT, 'TL4-other.layout'); y = list(lay[:-1]); y[0] = y[0][:-1] + ('0' if y[0][-1] != '0' else '1'); body = ''.join(ln + '\n' for ln in y)
    open(fc, 'w', encoding='utf-8', newline='\n').write(body + 'layout ' + hashlib.sha256(body.encode()).hexdigest()[:32] + '\n')
    rc_c, oc = tl_head('TL4-c', TL_HEAD, [m.port], 8, env={'MT_BLOCK_LAYOUT': fc})
    rc_d, od = tl_head('TL4-d', TL_HEAD, [m.port], 8, env=tl_env(MT_BLOCK_LOCAL='1'))   # chain-spec 20.5 (piece d)
    ea, eb, ec, ed = tl_err(oa), tl_err(ob), tl_err(oc), tl_err(od); joined = 'JOIN session' in mlog(m)
    a_ok = rc_a == 1 and 'holds no tensor of layer 25' in ea; b_ok = rc_b == 1 and 'MT_BLOCK_LAYOUT' in eb and 'its hash line does not match' in eb; c_ok = rc_c == 1 and 'the wrong file' in ec
    d_ok = rc_d == 1 and 'MT_BLOCK_LOCAL with MT_BLOCK_LAYOUT' in ed
    result('TL4', a_ok and b_ok and c_ok and d_ok and not joined, 'no layout: exit %s %s; a changed line: exit %s %s; another model\'s front: exit %s %s; MT_BLOCK_LOCAL with the layout: exit %s %s; a member joined %s' % (
        rc_a, 'refused' if a_ok else 'NOT ITS LINE', rc_b, 'refused' if b_ok else 'NOT ITS LINE', rc_c, 'refused' if c_ok else 'NOT ITS LINE', rc_d, 'refused' if d_ok else 'NOT ITS LINE', joined))
    stop(m)
if ONLY and 'TL0' in ONLY and want('TL0') and tl_files('TL0'): tl0_case()
if ONLY and ('TL1' in ONLY or 'TL2' in ONLY) and want('TL1' if 'TL1' in ONLY else 'TL2') and tl_files('TL1' if 'TL1' in ONLY else 'TL2'): tl1_case()
if ONLY and 'TL3' in ONLY and want('TL3') and tl_files('TL3'): tl3_case()
if ONLY and 'TL4' in ONLY and want('TL4') and tl_files('TL4'): tl4_case()

# --- plan 04.8 (chain-spec 10, 21): the bytes on a member's line. The head's BYTES lines (one a greeted member session, at the
# conversation's end, in its block's events) and the member's own BYTES session line (at each session's end)
BYTES_RE = r'BYTES member (\d+) \(port (\d+), key (\S+)\): out (\d+) in (\d+), this conversation \(its control session: to the head (\d+), from the head (\d+) in (\d+) STEPs of (\d+) rows; its row links by its REPORTs: out (\d+), in (\d+)\)'
BY_KEYS = ('id', 'port', 'key', 'out', 'in', 'to_head', 'from_head', 'steps', 'rows', 'link_out', 'link_in')
def bytes_of(lines):   # the BYTES lines -> {port: {field: value}}
    d = {}
    for e in lines:
        mm = re.search(BYTES_RE, e)
        if mm: d[int(mm.group(2))] = dict((k, v if k == 'key' else int(v)) for k, v in zip(BY_KEYS, mm.groups()))
    return d
def member_bytes(m):   # the member's own BYTES session line (its last) -> (out, in), or None
    x = re.findall(r'BYTES session \d+: out (\d+) in (\d+)', mlog(m)); return (int(x[-1][0]), int(x[-1][1])) if x else None
def by1_case():   # every member's BYTES line; each within 1% of its own count; block 1's lead's out within 1% of its prediction
    ref = ch_ref(); ms = ch_members('BY1', 2); allm = [m for g in ms for m in g]
    rc, o = chain_head('BY1', [[m.port for m in g] for g in ms], env=ring_env()); r = cparse(o); time.sleep(1.0)
    bl = bytes_of(all_lines(r, 'BYTES member ')); bad = []; worst = 0.0
    for m in allm:
        h = bl.get(m.port); own = member_bytes(m)
        if not h or not own: bad.append('%s: %s' % (m.tag, 'NO HEAD LINE' if not h else 'NO OWN LINE')); continue
        th, tm = h['out'] + h['in'], own[0] + own[1]; d = abs(th - tm) / max(1, tm); worst = max(worst, d)
        if d > 0.01: bad.append('%s: the head %d, its own %d (%.2f%%)' % (m.tag, th, tm, 100 * d))
    W = ms[0][0].width or 2048; h12 = hop_steps(r, 1, 2); hd = min(h12) if h12 else 10 ** 9; pred = 0
    for k in sorted(r['steps']):   # a step's rows: its copies (1 to the head before the hop is direct, 2 receivers after), its REPORT 160 and RECV 124 a message
        n = r['steps'][k][0][2]; msgs = (n + 511) // 512
        pred += (2 * (n * W * 4 + 108 * msgs) if k >= hd else n * W * 4 + 116 * msgs) + 284 * msgs
    lo = bl.get(ms[0][0].port, {}).get('out', 0); dp = abs(lo - pred) / max(1, lo) if lo else 1.0
    result('BY1', rc == 0 and r['text'] == ref and len(bl) >= 6 and not bad and dp <= 0.01,
           'exit %s; text %s; BYTES lines %d of 6; the head against each member\'s own count: worst %.2f%%%s; block 1\'s lead out %d against %d predicted (%.2f%%; its hop direct from step %s)' % (
               rc, same(r, ref), len(bl), 100 * worst, ('; ' + '; '.join(bad[:3])) if bad else '', lo, pred, 100 * dp, hd if h12 else 'NEVER'))
    stop(*allm)
if want('BY1'): by1_case()
def tl5_case():   # 04.7's TL5 (CH-I15): TL1's head and member, 128 words: what the head sent it is its rows and 40 bytes a STEP (header, tag), control within 1%
    m = Member(port(), 'TL5-m', end=39)
    rc, o = tl_head('TL5', TL_HEAD, [m.port], 128, env=tl_env()); r = parse(o)
    h = bytes_of(tl_log(o).splitlines()).get(m.port); W = m.width or 2048
    fh, pred = (h['from_head'], h['rows'] * W * 4 + 40 * h['steps']) if h else (0, 0); d = abs(fh - pred) / max(1, fh) if h else 1.0
    result('TL5', rc == 0 and h is not None and d <= 0.01 and bool(r['text']), 'exit %s; %s' % (
        rc, ('the head sent %d bytes in %d STEPs of %d rows: rows and headers %d (%.2f%% other: the greeting, CHAIN, PING, BYE)' % (fh, h['steps'], h['rows'], pred, 100 * d)) if h else 'NO BYTES LINE for its member'))
    stop(m)
if ONLY and 'TL5' in ONLY and want('TL5') and tl_files('TL5'): tl5_case()

def by_cands(tag, rows):   # plan 04.8: a candidates file of chain members, (member, network, its block's first layer) a line
    f = os.path.join(OUT, tag + '-cand.txt'); open(f, 'w').write(''.join('127.0.0.1:%d@%s b=%d\n' % (m.port, n, b) for m, n, b in rows)); return f
def by2_run(tag, mb):   # the ring; block 2 given two members: the first fast and metered (MT_BLOCK_LINE_MB=mb), the second unmetered
    b1 = Member(port(), tag + '-b1', split=25, end=30, fake=True)
    m1 = Member(port(), tag + '-b2-met', {'MT_BLOCK_LINE_MB': mb, 'MT_BLOCK_FAKE_MS': '10,100'}, split=30, end=35, fake=True); m2 = Member(port(), tag + '-b2-un', split=30, end=35, fake=True)
    b3 = Member(port(), tag + '-b3', split=35, fake=True); ms = [[b1], [m1, m2], [b3]]
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_LINE_LEAD='1')); return rc, cparse(o), ms, m1, m2   # (chain-spec 21.7: the line's lead rule, a lab switch)
def by2_case():   # 2.5 MB: a hold role fits (about 1.5 MB with the prompt's 37 rows), an inner lead does not (about 2.9 MB)
    ref = ch_ref(); rc, r, ms, m1, m2 = by2_run('BY2', '2.5')
    moved = [e for e in all_lines(r, 'LINE b2 step') if 'leads, member' in e and '(port %d) holds' % m1.port in e]
    rel = [e for e in all_lines(r, "released: its line's figure") if '(port %d)' % m1.port in e]
    h1 = bytes_of(all_lines(r, 'BYTES member ')).get(m1.port, {})
    result('BY2', rc == 0 and r['text'] == ref and bool(moved) and not rel and h1.get('to_head', 0) > 0,
           'exit %s; text %s; %s; the metered member released %s; its BYTES to the head %s (it holds and REPORTs)' % (rc, same(r, ref), (moved or ['NO LINE b2 MOVE'])[0][:110], bool(rel), h1.get('to_head', 'NO LINE')))
    stop(*[m for g in ms for m in g])
def by2b_case():   # 1 MB: no role fits: released at its join, never a step of it
    ref = ch_ref(); rc, r, ms, m1, m2 = by2_run('BY2b', '1')
    rel = [e for e in all_lines(r, "released: its line's figure") if '(port %d)' % m1.port in e]
    h1 = bytes_of(all_lines(r, 'BYTES member ')).get(m1.port, {})
    result('BY2b', rc == 0 and r['text'] == ref and bool(rel) and h1.get('rows', 0) == 0,
           'exit %s; text %s; %s; rows the head sent it %s' % (rc, same(r, ref), (rel or ['NOT RELEASED'])[0][:110], h1.get('rows', 'NO LINE')))
    stop(*[m for g in ms for m in g])
def by5_case():   # MT_BLOCK_CHECK=always; block 2's given member and its candidate metered (2.5 MB), two networks, one kind: the checker as with unmetered ones
    ref = ch_ref(); le = {'MT_BLOCK_LINE_MB': '2.5'}
    b1 = Member(port(), 'BY5-b1', split=25, end=30, fake=True); g2 = Member(port(), 'BY5-b2', dict(le), split=30, end=35, fake=True)
    c2 = Member(port(), 'BY5-b2-c', dict(le), split=30, end=35, fake=True); b3 = Member(port(), 'BY5-b3', split=35, fake=True)
    cf = by_cands('BY5', [(g2, 'n1', 30), (c2, 'n2', 30)])
    rc, o = chain_head('BY5', [[b1.port], [g2.port], [b3.port]], env=ring_env(MT_BLOCK_CANDIDATES=cf, MT_BLOCK_CHECK='always', MT_BLOCK_LINE_LEAD='1')); r = cparse(o)
    chk = [e for e in r['bev'].get(2, []) if e.startswith('CHECK b2 step')]
    ck = [e for e in all_lines(r, 'a checker (I21)') + all_lines(r, 'is the checker (I21)') if '(port %d)' % c2.port in e]
    result('BY5', rc == 0 and r['text'] == ref and bool(chk) and not any('line' in e for e in chk) and bool(ck),
           'exit %s; text %s; %s; block 2\'s checker: %s' % (rc, same(r, ref), (chk or ['NO CHECK b2 LINE'])[0][:100], (ck or ['NONE'])[0][:100]))
    stop(b1, g2, c2, b3)
if want('BY2'): by2_case()
if want('BY2b'): by2b_case()
if want('BY5'): by5_case()

def by_lone(tag, env2):   # three blocks of one fake member (MT_BLOCK_WANT=1, no checker), block 2's with env2, a free unmetered candidate of block 2
    b1 = Member(port(), tag + '-b1', split=25, end=30, fake=True); b2 = Member(port(), tag + '-b2', dict(env2), split=30, end=35, fake=True)
    fr = Member(port(), tag + '-b2-free', split=30, end=35, fake=True); b3 = Member(port(), tag + '-b3', split=35, fake=True)
    cf = by_cands(tag, [(b2, 'n1', 30), (fr, 'n2', 30)])
    rc, o = chain_head(tag, [[b1.port], [b2.port], [b3.port]], env=ring_env(MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='1', MT_BLOCK_CHECK='never')); return rc, cparse(o), [b1, b2, fr, b3], b2, fr
def over_want_rel(r, prt): return [e for e in all_lines(r, '(port %d) released (' % prt) if ' live, ' in e]   # round 334 (chain-spec 21.5, CH-I91): its over-WANT releases
def by3_case():   # MT_BLOCK_LINE_MB=2 on block 2's lone lead: the replacement at 75% (about 1.5 MB), the lead moved to it, no FLAP, I3, the text
    ref = ch_ref(); rc, r, ms, ld, fr = by_lone('BY3', {'MT_BLOCK_LINE_MB': '2'})
    r75 = [e for e in all_lines(r, 'replacement at 75%') if '(port %d)' % ld.port in e]; mb = [float(x) for e in r75 for x in re.findall(r'has carried ([0-9.]+) MB', e)]
    joined = [e for e in all_lines(r, "a replacement for the lead's line") if '(port %d)' % fr.port in e]
    moved = [e for e in all_lines(r, 'LINE b2 step') if '(port %d) leads' % fr.port in e] + [e for e in all_lines(r, 'PROMOTE step') if 'port %d leads' % fr.port in e and '90%' in e]
    flap = all_lines(r, 'FLAP'); i3 = check_I3(r); ow = over_want_rel(r, fr.port)   # round 334 (CH-I91): none
    result('BY3', rc == 0 and r['text'] == ref and bool(r75) and mb and 1.3 <= mb[0] <= 1.7 and bool(joined) and bool(moved) and not flap and i3[0] and not ow,
           'exit %s; text %s; %s; the replacement joined %s; the lead moved: %s; FLAP lines %d; I3 %s; the replacement released over WANT: %s' % (rc, same(r, ref), (r75 or ['NO 75% LINE'])[0][:100], bool(joined), (moved or ['NOT MOVED'])[0][:100], len(flap), i3[1], (ow or ['never'])[0][:90]))
    stop(*ms)
def by4_case():   # block 2's lone member's own guard (05.3: C of 1 MB, round 332; no "line": the head knows no figure): T_NOTICE "line", handed over before the notice ends.
    # Real members (the mini, CH7's two blocks [25,33) and [33,40), the ring): a fake member runs no offer watch (chain-spec 15), so no C and no notice (named)
    fo = offer_file('BY4-b2', month_mb=100, metered=True)
    a = Member(port(), 'BY4-b1', split=25, end=33)
    ld = Member(port(), 'BY4-b2', {'MT_BLOCK_OFFER': fo, 'MT_BLOCK_TEST_DAYS_LEFT': '1', 'MT_BLOCK_TEST_SERVED_MB': '93.5', 'MT_BLOCK_TEST_LINE_JOIN_KB': '1', 'MT_BLOCK_TEST_NO_LINE': '1', 'MT_BLOCK_TEST_NOTICE_S': '20', 'MT_BLOCK_DELAY_MS': '300'}, split=33)
    fr = Member(port(), 'BY4-b2-free', split=33); time.sleep(3.0)   # (the member's first commitment: 2 s after its start, as L3)
    cf = by_cands('BY4', [(ld, 'n1', 33), (fr, 'n2', 33)])
    rc, o = chain_head('BY4', [[a.port], [ld.port]], cuts='33', n_gen=128, env={'MT_BLOCK_RING': '1', 'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '1', 'MT_BLOCK_CHECK': 'never'}); r = cparse(o)
    notice = [e for e in all_lines(r, 'gives notice') if '(port %d)' % ld.port in e and '(line)' in e]
    promo = [e for e in all_lines(r, 'PROMOTE step') if 'port %d leads' % fr.port in e and 'gave notice' in e]
    ended = 'the notice ended' in mlog(ld); ow = over_want_rel(r, fr.port)   # round 334 (chain-spec 21.5, CH-I91): none
    sv = [int(x) for x in re.findall(r'LINE session \d+: (\d+) bytes served', mlog(ld))]; bt = [int(a_) + int(b_) for a_, b_ in re.findall(r'BYTES session \d+: out (\d+) in (\d+)', mlog(ld))]   # round 334 (21.2)
    sv_ok = bool(sv) and bool(bt) and sv[-1] == bt[-1] and sv[-1] > 0
    result('BY4', rc == 0 and r['text'] == REF128 and bool(notice) and bool(promo) and not ended and not ow and sv_ok,
           'exit %s; text %s REF128 (CH7\'s parts; a difference is the quality rule\'s); %s; %s; its own BYE at the notice\'s end %s; the replacement released over WANT: %s; its LINE session %s bytes, its BYTES out + in %s' % (rc, same(r, REF128), (notice or ['NO NOTICE (line)'])[0][:90], (promo or ['NOT HANDED OVER'])[0][:90], 'SEEN' if ended else 'not seen',
           (ow or ['never'])[0][:90], sv[-1] if sv else 'NO LINE', bt[-1] if bt else 'NO LINE'))
    stop(a, ld, fr)
if want('BY3'): by3_case()
if want('BY4'): by4_case()

# --- plan 04.9 (chain-spec 11, 22): a chain over hours
def lf_join_steps(r, prt): return [int(mm.group(1)) for e in all_lines(r, '(port %d) joins' % prt) for mm in [re.search(r'step (\d+):', e)] if mm]
def lf_promote_steps(r, prt): return [int(mm.group(1)) for e in all_lines(r, 'PROMOTE step') if 'port %d leads' % prt in e for mm in [re.search(r'PROMOTE step (\d+)', e)] if mm]
def lf_lead_steps(r, prt):   # round 348 (decision 194 (2)): the steps at which port prt was made its block's lead, by I7's PROMOTE or slow_rule's SLOW line -> [(step, 'PROMOTE' | 'SLOW')], in order
    sl = [(int(mm.group(1)), 'SLOW') for e in all_lines(r, 'SLOW b') if '(port %d) leads' % prt in e for mm in [re.search(r'SLOW b\d+ step (\d+)', e)] if mm]
    return sorted([(k_, 'PROMOTE') for k_ in lf_promote_steps(r, prt)] + sl)
def lf1_case():   # C.4: block 2's lead killed at step 20 and started again at once under its key: back as a follower after its 10 s, promoted within 32 steps
    ref = ch_ref(); kf = os.path.join(OUT, 'LF1-b2-lead.key')
    if os.path.exists(kf): os.replace(kf, kf + '.old')
    le = {'MT_BLOCK_KEY_FILE': kf, 'MT_BLOCK_FAKE_MS': '10,100'}
    b1 = Member(port(), 'LF1-b1', split=25, end=30, fake=True); ld = Member(port(), 'LF1-b2-lead', dict(le), split=30, end=35, fake=True)
    fo = Member(port(), 'LF1-b2-f', {'MT_BLOCK_FAKE_MS': '40,400'}, split=30, end=35, fake=True); b3 = Member(port(), 'LF1-b3', split=35, fake=True)
    cf = by_cands('LF1', [(ld, 'n1', 30), (fo, 'n2', 30)])
    p_, o = chain_head_bg('LF1', [[b1.port], [ld.port, fo.port], [b3.port]], env=ring_env(MT_BLOCK_CANDIDATES=cf, MT_BLOCK_REPROBE_S='5', MT_BLOCK_CHECK='never', MT_BLOCK_TEST_STEP_GAP_MS='150'), faults='%d@20' % ld.p.pid)
    back = Member(ld.port, 'LF1-b2-again', dict(le), split=30, end=35, fake=True) if wait_for(lambda: not ld.alive(), 120) is not None else None   # started again at once on its port, its key file
    rc = bg_wait(p_); r = cparse(o)
    tk = take_lines(r, 2) + all_lines(r, 'leads this block'); js = [k for k in lf_join_steps(r, ld.port) if k >= 20]; ps = [x_ for x_ in lf_lead_steps(r, ld.port) if js and x_[0] >= js[0]]   # round 348: I7's PROMOTE or slow_rule (a)'s SLOW
    result('LF1', rc == 0 and r['text'] == ref and back is not None and back.ready and bool(tk) and bool(js) and bool(ps) and ps[0][0] - js[0] <= 32,
           'exit %s; text %s; started again %s; the follower led %s; joined again at step %s; leads again at step %s by %s (within 32 steps of its join wanted: a PROMOTE or a SLOW line)' % (
               rc, same(r, ref), bool(back and back.ready), bool(tk), js[0] if js else 'NEVER', ps[0][0] if ps else 'NEVER', ps[0][1] if ps else 'neither'))
    stop(b1, ld, fo, b3, back)
def lf2_run(tag, delay):   # the ring; block 2 two members, block 1's lead's link to block 2's lead through a Relay (MT_BLOCK_ROUTES) delayed from step 30
    rf = routes_path(tag)
    b1 = Member(port(), tag + '-b1', {'MT_BLOCK_ROUTES': rf}, split=25, end=30, fake=True)
    b2 = [Member(port(), '%s-b2-%d' % (tag, i), split=30, end=35, fake=True) for i in range(2)]; b3 = Member(port(), tag + '-b3', split=35, fake=True)
    rl = Relay(b2[0].port, tag, fine=True); routes_put(rf, [(b2[0].key, rl.port)])   # round 348 (decision 194 (3)): the relay's 1 ms timer (its delay the delay, not the Windows tick)
    p_, o = chain_head_bg(tag, [[b1.port], [m.port for m in b2], [b3.port]], env=ring_env(MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never'))
    t = wait_step(o, 30, 300); a_ = rl.cmd('delay %d' % delay) if t is not None else 'not delayed'
    rc = bg_wait(p_); r = cparse(o); r['relay_after'] = rl.cmd('stat'); rl.kill(); stop(b1, *b2, b3)   # round 348: the relay's bytes after the run (evidence)
    return rc, r, b2, a_
def lf2_case():   # C.5: 80 ms on the hop into block 2's lead: slow_rule (a) makes its follower lead by step 62; LF2b: 2 ms (round 348; 5 ms before), no move
    ref = ch_ref()
    if want('LF2'):
        rc, r, b2, a_ = lf2_run('LF2', 80)
        sl = [int(mm.group(1)) for e in all_lines(r, 'SLOW b2 step') if '(port %d) leads' % b2[1].port in e for mm in [re.search(r'SLOW b2 step (\d+)', e)] if mm]
        result('LF2', rc == 0 and r['text'] == ref and bool(sl) and sl[0] <= 62, 'exit %s; text %s; relay "%s"; block 2\'s follower leads at step %s (by 62 wanted; the plan predicted 46-62)' % (rc, same(r, ref), a_[:24], sl[0] if sl else 'NEVER'))
    if want('LF2b'):
        rc, r, b2, a_ = lf2_run('LF2b', 2)   # round 348 (decision 194 (3)): 2 ms on the relay's fine timer (its 5 ms on the Windows tick was ~16 ms: a move by the rule)
        sl = all_lines(r, 'SLOW b'); vs = all_lines(r, 'via head (slow')
        result('LF2b', rc == 0 and r['text'] == ref and not sl and not vs, 'exit %s; text %s; the relay at step 30 "%s", after the run "%s"; SLOW lines %d, slow hops via head %d (none wanted)' % (rc, same(r, ref), a_[3:64], r.get('relay_after', '')[3:64], len(sl), len(vs)))
def lf3_case():   # C.7 (a): block 2's lead's system notice (MT_BLOCK_TEST_SHUTDOWN=30) with a follower: its closing line, the head's goodbye line, no step from 28 to 32 over 1.5 x the median around (CH-I12)
    ref = ch_ref()
    b2 = [Member(port(), 'LF3-b2-lead', {'MT_BLOCK_TEST_SHUTDOWN': '30'}, split=30, end=35, fake=True), Member(port(), 'LF3-b2-1', split=30, end=35, fake=True)]
    ms = [[Member(port(), 'LF3-b1', split=25, end=30, fake=True)], b2, [Member(port(), 'LF3-b3', split=35, fake=True)]]
    rc, o = chain_head('LF3', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never')); r = cparse(o)
    closing = "MEMBER closing: the system's shutdown" in mlog(b2[0]); bye = [e for e in all_lines(r, 'said goodbye') if '(port %d)' % b2[0].port in e]
    around = [st_ms(r, k) for k in list(range(18, 28)) + list(range(33, 43))]; med = med_of(around); win = [st_ms(r, k) for k in range(28, 33)]; worst = max([x for x in win if x is not None] or [0])
    result('LF3', rc == 0 and r['text'] == ref and closing and bool(bye) and worst <= 1.5 * med and not faulted(r, b2[1].port),
           'exit %s; text %s; its closing line %s; %s; steps 28-32 worst %.0f ms against 1.5 x %.0f (CH-I12)' % (rc, same(r, ref), closing, (bye or ['NO GOODBYE LINE'])[0][:80], worst, med))
    stop(*[m for g in ms for m in g])
def lf4_case():   # C.7 (d): block 1's first member with a pending restart: the second leads from step 0
    ref = ch_ref()
    b1 = [Member(port(), 'LF4-b1-0', {'MT_BLOCK_TEST_RESTART_PENDING': '1'}, split=25, end=30, fake=True), Member(port(), 'LF4-b1-1', split=25, end=30, fake=True)]
    ms = [b1, [Member(port(), 'LF4-b2', split=30, end=35, fake=True)], [Member(port(), 'LF4-b3', split=35, fake=True)]]
    rc, o = chain_head('LF4', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_CHECK='never')); r = cparse(o)
    dem = [e for e in all_lines(r, 'LEAD b1 step 0') if '(port %d) leads' % b1[1].port in e and 'a restart is pending' in e]
    result('LF4', rc == 0 and r['text'] == ref and bool(dem), 'exit %s; text %s; %s' % (rc, same(r, ref), (dem or ['NO LEAD b1 LINE'])[0][:110]))
    stop(*[m for g in ms for m in g])
def lf5_case():   # B.15: block 2's first member with a flap 3 days old, let in: it follows; a relay "drop" on block 1's lead's link to block 2's lead: no FLAP, the hop via head
    ref = ch_ref(); rf = routes_path('LF5')
    b1 = Member(port(), 'LF5-b1', {'MT_BLOCK_ROUTES': rf}, split=25, end=30, fake=True)
    b2 = [Member(port(), 'LF5-b2-%d' % i, split=30, end=35, fake=True) for i in range(2)]; b3 = Member(port(), 'LF5-b3', split=35, fake=True)
    now, day = time.time() * 1000.0, 86400000.0
    tf = trust_file('LF5', '%s 0 0 0 0 unknown 0 0 1 %.0f %.0f 1\n' % (b2[0].key, now - 2 * day, now - 3 * day))   # flaps 1, flap_until 2 days ago (let in), last_flap 3 days ago
    rl = Relay(b2[1].port, 'LF5'); routes_put(rf, [(b2[1].key, rl.port)])   # the follower that leads after the demotion: its link through the relay
    p_, o = chain_head_bg('LF5', [[b1.port], [m.port for m in b2], [b3.port]], env=ring_env(MT_BLOCK_TRUST=tf, MT_BLOCK_CHECK='never'))
    t = wait_step(o, 30, 300); a_ = rl.cmd('drop') if t is not None else 'not dropped'
    rc = bg_wait(p_); r = cparse(o)
    dem = [e for e in all_lines(r, 'LEAD b2 step') if '(port %d) follows' % b2[0].port in e and 'came and went' in e]
    via = hop_steps(r, 1, 2, 'via head'); flap = all_lines(r, 'FLAP')
    result('LF5', rc == 0 and r['text'] == ref and bool(dem) and bool(via) and min(via) >= 30 and not flap,
           'exit %s; text %s; %s; relay "%s"; HOP 1->2 via head at %s (>= 30 wanted); FLAP lines %d' % (rc, same(r, ref), (dem or ['NOT DEMOTED'])[0][:100], a_[:24], via or 'NEVER', len(flap)))
    rl.kill(); stop(b1, *b2, b3)
def lf6_case():   # B.13: a faster member's card written into MT_BLOCK_CARDS at step 30: it joins block 1 as a spare (no MT_BLOCK_JOIN) and is promoted by step 64
    ref = ch_ref(); cd = cards_dir('LF6')
    ms = [[Member(port(), 'LF6-b1', split=25, end=30, fake=True)], [Member(port(), 'LF6-b2', split=30, end=35, fake=True)], [Member(port(), 'LF6-b3', split=35, fake=True)]]
    p_, o = chain_head_bg('LF6', [[m.port for m in g] for g in ms], env=ring_env(**card_head_env(cd, MT_BLOCK_WANT='1', MT_BLOCK_REPROBE_S='5', MT_BLOCK_CHECK='never', MT_BLOCK_TEST_STEP_GAP_MS='100')))
    nw = Member(port(), 'LF6-new', card_env(cd, 'LF6-new', MT_BLOCK_FAKE_MS='10,100'), split=25, end=30, fake=True) if wait_step(o, 30, 300) is not None else None
    rc = bg_wait(p_); r = cparse(o)
    js = lf_join_steps(r, nw.port) if nw else []; ps = lf_lead_steps(r, nw.port) if nw else []; forced = all_lines(r, 'forced by the test (MT_BLOCK_JOIN)')
    ow = over_want_rel(r, nw.port) if nw else []   # round 348 (chain-spec 22.5, CH-I94): a spare on its way to lead is never released above WANT
    result('LF6', rc == 0 and r['text'] == ref and bool(js) and bool(ps) and ps[0][0] <= 64 and not forced and not ow,
           'exit %s; text %s; the new member joined at step %s, leads at step %s by %s (by 64 wanted); released above WANT: %s (never wanted, CH-I94); MT_BLOCK_JOIN lines %d' % (
               rc, same(r, ref), js[0] if js else 'NEVER', ps[0][0] if ps else 'NEVER', ps[0][1] if ps else 'neither', (ow or ['never'])[0][:70], len(forced)))
    stop(*[m for g in ms for m in g], nw)
if want('LF1'): lf1_case()
if (not ONLY) or 'LF2' in ONLY or 'LF2b' in ONLY: lf2_case()
if want('LF3'): lf3_case()
if want('LF4'): lf4_case()
if want('LF5'): lf5_case()
if want('LF6'): lf6_case()

def na_status(path, rows, age_s=0):   # plan 04.10 (chain-spec 23.2): a models.status of (block identity, state) lines, as mt-node writes it (12.4); its time set back age_s
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        for mid, st in rows: f.write(json.dumps({'model': mid, 'state': st, 'since': int(time.time()) - 30, 'last_available': int(time.time()) - 60, 'blocks': []}) + '\n')
    if age_s: t = time.time() - age_s; os.utime(path, (t, t))
def na3_case():   # 23.2: NOT_AVAILABLE refused before any member is joined (exit 6, CH-I61); a stale file tried (AV-I4)
    ref = ch_ref(); ms = ch_members('NA3'); ids = [g[0].block for g in ms]
    sf = os.path.join(OUT, 'NA3-models.status'); na_status(sf, [(ids[0], 'AVAILABLE'), (ids[1], 'NOT_AVAILABLE'), (ids[2], 'AVAILABLE')])
    t0 = time.time(); rc, o = chain_head('NA3', [[m.port for m in g] for g in ms], env=fk_env(MT_BLOCK_MODELS_STATUS=sf)); took = time.time() - t0; r = cparse(o)
    end = [e for e in r['events'] if e.startswith('END: the model is not available now')]
    joins = [m.tag for g in ms for m in g if 'JOIN session' in open(m.out, encoding='utf-8', errors='replace').read()]
    result('NA3', rc == 6 and bool(end) and not joins and not r['steps'] and all(ids), 'exit %s (6 wanted) in %.1f s; %s; members with a JOIN: %s; steps %d' % (rc, took, (end or ['NO END LINE'])[0][:120], joins or 'none', len(r['steps'])))
    na_status(sf, [(ids[0], 'AVAILABLE'), (ids[1], 'NOT_AVAILABLE'), (ids[2], 'AVAILABLE')], age_s=70)
    rc2, o2 = chain_head('NA3b', [[m.port for m in g] for g in ms], env=fk_env(MT_BLOCK_MODELS_STATUS=sf)); r2 = cparse(o2)
    mod = [e for e in r2['bev'].get(1, []) if e.startswith('MODELS:') and 'UNKNOWN' in e]
    result('NA3b', rc2 == 0 and bool(mod) and r2['text'] == ref, 'exit %s; %s; text %s' % (rc2, (mod or ['NO MODELS LINE WITH UNKNOWN'])[0][:110], same(r2, ref)))
    stop(*[m for g in ms for m in g])
if not STOPNOW[0] and ((not ONLY) or 'NA3' in ONLY or 'NA3b' in ONLY): CASE['name'], CASE['t0'] = 'NA3', time.time(); na3_case()

def na_members(tag, cd):   # plan 04.10 (chain-spec 23.7): three blocks of fake members with their cards in cd, block 2 two members
    b1 = Member(port(), tag + '-b1', card_env(cd, tag + '-b1'), split=25, end=30, fake=True)
    b2 = [Member(port(), '%s-b2-%d' % (tag, i), card_env(cd, '%s-b2-%d' % (tag, i)), split=30, end=35, fake=True) for i in range(2)]
    b3 = Member(port(), tag + '-b3', card_env(cd, tag + '-b3'), split=35, fake=True)
    return b1, b2, b3
def na_new(tag, cd):   # a new member of block 2 with its card -> (the member, the time its card was in the folder)
    nw = Member(port(), tag + '-b2-new', card_env(cd, tag + '-b2-new'), split=30, end=35, fake=True)
    cf = os.path.join(cd, tag + '-b2-new.card'); wait_for(lambda: os.path.exists(cf), 30)
    return nw, time.time()
def na1_case(tag, ring):   # 23.3: block 2's two members killed at step 40, no candidate: PAUSED; 20 s later a member of block 2 with its card: RESUMED within 5 s of its card, every step once, REF_FAKE_C3
    ref = ch_ref(); cd = cards_dir(tag); b1, b2, b3 = na_members(tag, cd)
    hv = card_head_env(cd, MT_BLOCK_CHECK='never', MT_BLOCK_PAUSE_MAX_S='120')
    p_, o = chain_head_bg(tag, [[b1.port], [m.port for m in b2], [b3.port]], env=ring_env(**hv) if ring else fk_env(**hv), faults='%d@40,%d@40' % (b2[0].p.pid, b2[1].p.pid))
    t_seen = wait_for(lambda: bool(head_lines(o, 'PAUSED: no member for layers 30-34')), 300); nw, t_card = None, None
    if t_seen is not None: t_seen = time.time(); time.sleep(20); nw, t_card = na_new(tag, cd)
    rc = bg_wait(p_); r = cparse(o); i1 = check_I1(r)
    paused = all_lines(r, 'PAUSED: no member for layers 30-34'); res = all_lines(r, 'RESUMED after PAUSED')
    joined = [e for e in all_lines(r, 'a holder of layers 30-34 is joined') if nw and '(port %d)' % nw.port in e]
    after = [float(mm.group(1)) for e in res for mm in [re.search(r'after PAUSED: ([0-9.]+) s', e)] if mm]
    delay = after[0] - (t_card - t_seen) if after and t_card else None
    result(tag, rc == 0 and bool(paused) and 'step 40 waits' in (paused or [''])[0] and bool(joined) and delay is not None and -0.5 <= delay <= 5.0 and i1[0] and r['text'] == ref,
           'exit %s; text %s; I1 %s; %s; %s; RESUMED %.1f s after its card (5 s at most) %s' % (rc, same(r, ref), i1[1], (paused or ['NO PAUSED LINE'])[0][:100], (joined or ['THE NEW MEMBER NOT JOINED'])[0][:90],
           delay if delay is not None else -1, (res or ['NO RESUMED LINE'])[0][:80]))
    stop(b1, *b2, b3, nw)
def na2_case():   # 23.3: NA1 with MT_BLOCK_PAUSE_MAX_S=10 and the journal, no member started: the END 10-11 s after PAUSED; MT_BLOCK_RESUME=1 with a new member of block 2: REF_FAKE_C3
    ref = ch_ref(); cd = cards_dir('NA2'); b1, b2, b3 = na_members('NA2', cd); jf = os.path.join(OUT, 'NA2.journal')
    if os.path.exists(jf): os.replace(jf, jf + '.old')
    rc, o = chain_head('NA2', [[b1.port], [m.port for m in b2], [b3.port]], env=fk_env(**card_head_env(cd, MT_BLOCK_CHECK='never', MT_BLOCK_PAUSE_MAX_S='10', MT_BLOCK_JOURNAL=jf)), faults='%d@40,%d@40' % (b2[0].p.pid, b2[1].p.pid)); r = cparse(o)
    paused = all_lines(r, 'PAUSED: no member for layers 30-34'); end = [e for e in r['events'] if e.startswith('END: the model is not available (C.13)')]
    secs = [float(mm.group(1)) for e in end for mm in [re.search(r'for ([0-9.]+) s \(MT_BLOCK_PAUSE_MAX_S\)', e)] if mm]
    nw, _ = na_new('NA2', cd)
    rc2, o2 = chain_head('NA2-resume', [[b1.port], [nw.port], [b3.port]], env=fk_env(MT_BLOCK_JOURNAL=jf, MT_BLOCK_RESUME='1', MT_BLOCK_CHECK='never')); r2 = cparse(o2)
    rs = [e for e in r2['events'] if e.startswith('RESUME: the journal holds')]
    result('NA2', rc == 0 and bool(paused) and bool(end) and bool(secs) and 10.0 <= secs[0] <= 11.0 and rc2 == 0 and bool(rs) and r2['text'] == ref,
           'exit %s; %s; %s; the resume: exit %s, %s, text %s' % (rc, (paused or ['NO PAUSED LINE'])[0][:90], (end or ['NO END LINE'])[0][:110], rc2, (rs or ['NO RESUME LINE'])[0][:60], same(r2, ref)))
    stop(b1, *b2, b3, nw)
if want('NA1'): na1_case('NA1', False)
if want('NA1r'): na1_case('NA1r', True)
if want('NA2'): na2_case()
def pw_case(tag, back):   # round 354 (23.3's last resort, CH-I95; block-layer-spec I19c): block 2's only member behind a relay that drops every connection at step 40
    # back: new connections taken again at once: one waived join, RESUMED within 5 s of PAUSED, no END, I1, REF_FAKE_C3; else the relay kept down: one waived join, no second, the END 10-11 s after PAUSED (CH-I90)
    ref = ch_ref(); b1 = Member(port(), tag + '-b1', split=25, end=30, fake=True); b2 = Member(port(), tag + '-b2', split=30, end=35, fake=True); b3 = Member(port(), tag + '-b3', split=35, fake=True)
    rl = Relay(b2.port, tag)
    p_, o = chain_head_bg(tag, [[b1.port], [rl.port], [b3.port]], env=fk_env(MT_BLOCK_CHECK='never'))
    t = wait_step(o, 40, 300); a_ = rl.cmd('drop') if t is not None else 'not dropped'
    u_ = (rl.cmd('up') if t is not None else 'not dropped') if back else 'kept down'
    rc = bg_wait(p_); r = cparse(o); i1 = check_I1(r)
    paused = all_lines(r, 'PAUSED: no member for layers 30-34'); waived = [e for e in all_lines(r, 'its bar for a loss') if e.startswith('PAUSED: a holder')]   # (its join line names the same reason)
    res = all_lines(r, 'RESUMED after PAUSED'); end = [e for e in r['events'] if e.startswith('END: the model is not available (C.13)')]
    after = [float(mm.group(1)) for e in res for mm in [re.search(r'after PAUSED: ([0-9.]+) s', e)] if mm]
    secs = [float(mm.group(1)) for e in end for mm in [re.search(r'for ([0-9.]+) s \(MT_BLOCK_PAUSE_MAX_S\)', e)] if mm]
    one = len(waived) == 1 and '(port %d)' % rl.port in waived[0]
    if back: ok = rc == 0 and bool(paused) and one and bool(after) and after[0] <= 5.0 and not end and i1[0] and r['text'] == ref
    else: ok = rc == 0 and bool(paused) and one and not res and bool(secs) and 10.0 <= secs[0] <= 11.0
    result(tag, ok, 'exit %s; relay "%s", then "%s"; %s; waived joins %d: %s; %s; END %s; I1 %s; text %s' % (
        rc, a_[:24], u_[:24], (paused or ['NO PAUSED LINE'])[0][:80], len(waived), (waived or ['none'])[0][:150], (res or ['no RESUMED line'])[0][:60], (end or ['none'])[0][:100], i1[1], same(r, ref)))
    rl.kill(); stop(b1, b2, b3)
if want('PW1'): pw_case('PW1', True)
if want('PW2'): pw_case('PW2', False)
def pw3_case():   # round 963 (chain-spec 23.3, CH-I95's "a key's other addresses", round 499; open item G.29 (v), tests owed 203): WRITTEN, NOT RUN
    # One key behind two addresses: block 2's only member reached through relay A (the address the head starts with) and through relay B
    # (a candidate of block 2, never used while A serves: MT_BLOCK_WANT 1). A drops every connection at step 40 and stays down: the key is
    # barred for its loss, and B shows the same key. Wanted on v2.179 and later: the pause's last resort joins B once, its bar for a loss
    # waived; RESUMED within 5 s of PAUSED, no END, every step once, REF_FAKE_C3. Before v2.179 B carried the bar and no loss's end: the END
    # at MAX_S. Read in the code, not seen: whether the head knows B's key before the loss (its probe) or learns it at a first, refused,
    # greeting inside the pause; either way one waived join names B's port. Both addresses are lab relays (relay.py), not a link's relay.
    ref = ch_ref(); b1 = Member(port(), 'PW3-b1', split=25, end=30, fake=True); b2 = Member(port(), 'PW3-b2', split=30, end=35, fake=True); b3 = Member(port(), 'PW3-b3', split=35, fake=True)
    ra = Relay(b2.port, 'PW3-a'); rb = Relay(b2.port, 'PW3-b'); cf = os.path.join(OUT, 'PW3-cand.txt'); open(cf, 'w').write('127.0.0.1:%d b=30\n' % rb.port)
    p_, o = chain_head_bg('PW3', [[b1.port], [ra.port], [b3.port]], env=fk_env(MT_BLOCK_CHECK='never', MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='1'))
    t = wait_step(o, 40, 300); a_ = ra.cmd('drop') if t is not None else 'not dropped'
    rc = bg_wait(p_); r = cparse(o); i1 = check_I1(r)
    paused = all_lines(r, 'PAUSED: no member for layers 30-34'); waived = [e for e in all_lines(r, 'its bar for a loss') if e.startswith('PAUSED: a holder')]
    res = all_lines(r, 'RESUMED after PAUSED'); end = [e for e in r['events'] if e.startswith('END: the model is not available (C.13)')]
    after = [float(mm.group(1)) for e in res for mm in [re.search(r'after PAUSED: ([0-9.]+) s', e)] if mm]
    early = [e for e in all_lines(r, '(port %d)' % rb.port) if 'joins' in e or 'joined' in e]   # written down: every line of B's joins (a join before the loss would be a second session of one key)
    one = len(waived) == 1 and '(port %d)' % rb.port in waived[0]
    result('PW3', rc == 0 and bool(paused) and one and bool(after) and after[0] <= 5.0 and not end and i1[0] and r['text'] == ref,
           'exit %s; relay A "%s"; %s; waived joins %d (one wanted, the other address\'s, port %d): %s; %s; END %s; I1 %s; text %s; the other address\'s join lines %d: %s' % (
               rc, a_[:24], (paused or ['NO PAUSED LINE'])[0][:80], len(waived), rb.port, (waived or ['none'])[0][:150], (res or ['no RESUMED line'])[0][:60], (end or ['none'])[0][:100], i1[1], same(r, ref), len(early), (early or ['none'])[0][:110]))
    ra.kill(); rb.kill(); stop(b1, b2, b3)
if want('PW3'): pw3_case()

def tr_turns(tag):   # plan 04.10 (chain-spec 23.7): a turns file of one turn
    tf = os.path.join(OUT, tag + '-turns.txt'); open(tf, 'w', encoding='utf-8', newline='\n').write('"Now say it again in one short sentence."\n'); return tf
TR_REF = {}
def tr_ref(ring):   # the two turns' text, one fake member a block, n_gen 48 an answer, once a suite run and mode (star, ring)
    if ring not in TR_REF:
        tag = 'TR-ref' + ('r' if ring else ''); ms = ch_members(tag)
        _, o = chain_head(tag, [[m.port for m in g] for g in ms], n_gen=48, env=(ring_env if ring else fk_env)(MT_BLOCK_TURNS_FILE=tr_turns(tag))); TR_REF[ring] = cparse(o)['text']
        stop(*[m for g in ms for m in g])
    return TR_REF[ring]
def tr_case(tag, ring):   # 23.4: block 2's lead (of three, one kind) computes the session's message 60 (the second answer's) from zero rows: outvoted after the turn: REDO (star) or REWIND (ring), the text the reference's
    ref = tr_ref(ring)
    b2 = [Member(port(), '%s-b2-%d' % (tag, i), {'MT_BLOCK_CHEAT': 'skip:60'} if i == 0 else {}, split=30, end=35, fake=True) for i in range(3)]
    ms = [[Member(port(), tag + '-b1', split=25, end=30, fake=True)], b2, [Member(port(), tag + '-b3', split=35, fake=True)]]
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], n_gen=48, env=(ring_env if ring else fk_env)(MT_BLOCK_TURNS_FILE=tr_turns(tag), MT_BLOCK_WANT='3', MT_BLOCK_MAX='3')); r = cparse(o)
    lines = r['bev'].get(1, []); i_turn = next((i for i, e in enumerate(lines) if e.startswith('TURN 2')), -1)
    word = 'REWIND step' if ring else 'REDO step'; i_redo = next((i for i, e in enumerate(lines) if e.startswith(word) and i_turn >= 0 and i > i_turn), -1)
    ends = [e for e in r['events'] if e.startswith('END')]; rt = [e for e in lines if e.startswith('REPLAYED TURN')]
    result(tag, rc == 0 and i_turn >= 0 and i_redo > i_turn and not ends and bool(ref) and r['text'] == ref and (ring or bool(rt)),
           'exit %s; text %s; %s; %s after it; %s; END lines %s' % (rc, same(r, ref), lines[i_turn][:60] if i_turn >= 0 else 'NO TURN 2 LINE', lines[i_redo][:90] if i_redo >= 0 else 'NO ' + word, (rt or ['no REPLAYED TURN line'])[0][:60], ends[:1]))
    stop(*[m for g in ms for m in g])
if want('TR1'): tr_case('TR1', False)
if want('TR2'): tr_case('TR2', True)

def sh_lines(o, word): return [ln for ln in (open(o, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(o) else []) if ln.startswith(word)]   # plan 04.10 (chain-spec 23.7)
def sh1_case():   # 23.5: six turns (the prompt and 5 more), n_gen 150 an answer, MT_BLOCK_CTX=512: a cut or more, every turn made, no END, every cut's K beginning with the first user message
    ms = ch_members('SH1'); tf = os.path.join(OUT, 'SH1-turns.txt')
    open(tf, 'w', encoding='utf-8', newline='\n').write(''.join('"%s"\n' % t for t in ('Now say it again in one short sentence.', 'Give one example.', 'Why does that matter?', 'Say it for a child.', 'Sum it up in five words.')))
    rc, o = chain_head('SH1', [[m.port for m in g] for g in ms], n_gen=150, env=fk_env(MT_BLOCK_TURNS_FILE=tf, MT_BLOCK_CTX='512', MT_BLOCK_TOKENS='1')); r = cparse(o)
    sh = [e for e in sh_lines(o, 'SHORTENED: ') if 'positions dropped' in e]; tl = sh_lines(o, 'TURN '); ends = [e for e in r['events'] if e.startswith('END')]
    pt = [int(x) for x in (sh_lines(o, 'PROMPT_TOKENS') or ['PROMPT_TOKENS'])[0].split()[1:]]; kt = [[int(x) for x in ln.split()[1:]] for ln in sh_lines(o, 'SHORTENED_TOKENS')]
    fs = [int(mm.group(1)) for e in sh for mm in [re.search(r"the first user message's (\d+)", e)] if mm]
    starts = bool(kt) and bool(fs) and len(kt) == len(sh) and all(k[:fs[0]] == pt[:fs[0]] for k in kt)
    result('SH1', rc == 0 and bool(sh) and len(tl) == 5 and not ends and starts,
           'exit %s; %d cuts (%s); TURN lines %d (5 wanted); END lines %s; every K begins with the first user message\'s %s words: %s' % (rc, len(sh), (sh or ['NONE'])[0][:90], len(tl), ends[:1], fs[0] if fs else '?', starts))
    stop(*[m for g in ms for m in g])
SH_TEXT = {}
def sh2_case():   # 23.5: one answer of 700 words, MT_BLOCK_CTX=512, the journal: a cut inside the answer (cut from its start), 700 words, no END, a K line
    ms = ch_members('SH2'); jf = os.path.join(OUT, 'SH2.journal')
    if os.path.exists(jf): os.replace(jf, jf + '.old')
    rc, o = chain_head('SH2', [[m.port for m in g] for g in ms], n_gen=700, env=fk_env(MT_BLOCK_CTX='512', MT_BLOCK_JOURNAL=jf)); r = cparse(o)
    sh = [e for e in sh_lines(o, 'SHORTENED: ') if 'positions dropped' in e and 'cut from its start' in e]; ends = [e for e in r['events'] if e.startswith('END')]
    kl = [ln for ln in (open(jf, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(jf) else []) if ln.startswith('K ')]
    if rc == 0 and r['text']: SH_TEXT['SH2'] = r['text']
    result('SH2', rc == 0 and bool(sh) and (r['words'] or 0) >= 700 and not ends and bool(kl),
           'exit %s; %d cuts (%s); words %s (700 wanted); END lines %s; K lines in the journal %d' % (rc, len(sh), (sh or ['NONE'])[0][:90], r['words'], ends[:1], len(kl)))
    stop(*[m for g in ms for m in g])
def sh2b_case():   # 23.5: SH2's head killed once its journal holds a K line and 20 S lines after it; MT_BLOCK_RESUME=1 on that journal: SH2's text
    if 'SH2' not in SH_TEXT: sh2_case()
    ref = SH_TEXT.get('SH2'); ms = ch_members('SH2b'); jf = os.path.join(OUT, 'SH2b.journal')
    if os.path.exists(jf): os.replace(jf, jf + '.old')
    groups = [[m.port for m in g] for g in ms]; env = fk_env(MT_BLOCK_CTX='512', MT_BLOCK_JOURNAL=jf)
    p_, o = chain_head_bg('SH2b-a', groups, n_gen=700, env=env)
    def after_k():
        ls = open(jf, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(jf) else []
        ik = max([i for i, ln in enumerate(ls) if ln.startswith('K ')] or [-1]); return ik >= 0 and sum(1 for ln in ls[ik + 1:] if ln.startswith('S ')) >= 20
    took = wait_for(after_k, 600)
    try: p_.kill()
    except Exception: pass
    bg_wait(p_, 30); time.sleep(2)
    rc, o2 = chain_head('SH2b', groups, n_gen=700, env=fk_env(MT_BLOCK_CTX='512', MT_BLOCK_JOURNAL=jf, MT_BLOCK_RESUME='1')); r = cparse(o2)
    cuts = [e for e in r['events'] if e.startswith('RESUME: the journal holds') and 'cuts (K lines)' in e]
    result('SH2b', took is not None and rc == 0 and bool(cuts) and bool(ref) and r['text'] == ref,
           'the first head killed after its K line and 20 S lines: %s; the resume: exit %s, %s; text %s' % ('yes' if took is not None else 'NEVER', rc, (cuts or ['NO RESUME LINE WITH CUTS'])[0][:100], 'the same as SH2\'s' if ref and r['text'] == ref else 'DIFFERS (or no SH2 text)'))
    stop(*[m for g in ms for m in g])
if want('SH1'): sh1_case()
if want('SH2'): sh2_case()
if want('SH2b'): sh2b_case()

def pk_case(tag, ring, gap_ms):   # 23.6: a gap over MT_BLOCK_PARK_S (5 s) parks the chain and the next turn's text is the unparked run's; a shorter one parks nothing
    ref = tr_ref(ring); ms = ch_members(tag)
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], n_gen=48, env=(ring_env if ring else fk_env)(MT_BLOCK_TURNS_FILE=tr_turns(tag), MT_BLOCK_TURN_GAP_MS=str(gap_ms), MT_BLOCK_PARK_S='5', MT_BLOCK_PARK_RAM='0')); r = cparse(o)   # decision 143: the BYE park alone
    pk = sh_lines(o, 'PARKED: '); up = sh_lines(o, 'UNPARKED '); tl = sh_lines(o, 'TURN 2')
    joins = [open(m.out, encoding='utf-8', errors='replace').read().count('JOIN session') for g in ms for m in g]
    if gap_ms > 5000: ok = rc == 0 and bool(pk) and bool(up) and len(tl) == 1 and min(joins or [0]) >= 2 and bool(ref) and r['text'] == ref
    else: ok = rc == 0 and not pk and not up and len(tl) == 1 and bool(ref) and r['text'] == ref
    result(tag, ok, 'exit %s; text %s; %s; %s; TURN 2 lines %d; JOINs a member %s' % (rc, same(r, ref), (pk or ['no PARKED line'])[0][:90], (up or ['no UNPARKED line'])[0][:100], len(tl), joins))
    stop(*[m for g in ms for m in g])
def pr_case(tag, ram_s):   # chain-spec 25: the RAM park (ram_s None: the members' default 600 s; else their MT_BLOCK_PARK_RAM_S)
    ref = tr_ref(False); envs = {(b, 0): {'MT_BLOCK_PARK_RAM_S': str(ram_s)} for b in range(len(CH_BLOCKS))} if ram_s is not None else None
    ms = ch_members(tag, envs=envs)
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], n_gen=48, env=fk_env(MT_BLOCK_TURNS_FILE=tr_turns(tag), MT_BLOCK_TURN_GAP_MS='15000')); r = cparse(o)
    told = sh_lines(o, 'PARK: '); pk = sh_lines(o, 'PARKED: ')
    logs = [open(m.out, encoding='utf-8', errors='replace').read() for g in ms for m in g]
    parks = [len([l for l in lg.splitlines() if l.startswith('PARK session') and 'refused' not in l and 'released' not in l and 'a reset' not in l]) for lg in logs]
    unparks = [len([l for l in lg.splitlines() if l.startswith('UNPARK session') and 'refused' not in l]) for lg in logs]
    rel = [lg.count('released after') for lg in logs]; joins = [lg.count('JOIN session') for lg in logs]
    if ram_s is None: ok = rc == 0 and bool(told) and not pk and min(unparks or [0]) >= 1 and max(joins or [0]) == 1 and bool(ref) and r['text'] == ref
    else: ok = rc == 0 and bool(told) and bool(pk) and 'said goodbye' in pk[0] and min(rel or [0]) >= 1 and min(joins or [0]) >= 2 and bool(ref) and r['text'] == ref
    result(tag, ok, 'exit %s; %s; %s; PARK lines a member %s, UNPARK %s, released %s, JOINs %s; text %s' % (rc, (told or ['no PARK line'])[0][:80], (pk or ['no PARKED line'])[0][:90], parks, unparks, rel, joins, same(r, ref)))
    stop(*[m for g in ms for m in g])
if want('PR1'): pr_case('PR1', None)
if want('PR2'): pr_case('PR2', 5)
if want('PR3'):   # CH-I69 on a real state: the real model, one member, the same two turns with and without a 15 s gap
    m = Member(port(), 'PR3-m')
    rc0, o0 = head('PR3-ref', [m.port], 48, env={'MT_BLOCK_TURNS_FILE': tr_turns('PR3-ref')}); r0 = parse(o0)
    rc1, o1 = head('PR3', [m.port], 48, env={'MT_BLOCK_TURNS_FILE': tr_turns('PR3'), 'MT_BLOCK_TURN_GAP_MS': '15000'}); r1 = parse(o1)
    lg = m_log(m); stop(m)
    pk3 = any(l.startswith('PARK session') and 'refused' not in l for l in lg.splitlines()); up3 = any(l.startswith('UNPARK session') and 'refused' not in l for l in lg.splitlines())
    result('PR3', rc0 == 0 and rc1 == 0 and pk3 and up3 and bool(r0['text']) and r1['text'] == r0['text'],
           'exit %s/%s; the member parked %s, came back %s; text %s the gap-less run' % (rc0, rc1, pk3, up3, 'the same as' if r1['text'] == r0['text'] else 'DIFFERS FROM'))
if want('PK1'): pk_case('PK1', False, 15000)
if want('PK1r'): pk_case('PK1r', True, 15000)
if want('PK2'): pk_case('PK2', False, 3000)

def ms_status(path):   # plan 05.7 (block-layer-spec 9b): the status file's lines, each a dict
    out = []
    for ln in (open(path, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(path) else []):
        try: out.append(json.loads(ln))
        except Exception: out.append({'state': 'NOT JSON: ' + ln[:40]})
    return out
def ms_fresh(path):   # a status file not yet written
    if os.path.exists(path): os.replace(path, path + '.old')
    return path
def ms1_case():   # 9b (05.7's S1): NOT_AVAILABLE and fresh: refused before the load and any join, exit 6, one REFUSED line; 70 s old: tried, REF128
    m = Member(port(), 'MS1-a'); sf = os.path.join(OUT, 'MS1-models.status'); so = ms_fresh(os.path.join(OUT, 'MS1-status.jsonl'))
    na_status(sf, [(m.block, 'NOT_AVAILABLE')])
    t0 = time.time(); rc, o = head('MS1', [m.port], 128, env={'MT_BLOCK_MODELS_STATUS': sf, 'MT_BLOCK_STATUS_OUT': so}); took = time.time() - t0
    st = ms_status(so); joined = 'JOIN session' in open(m.out, encoding='utf-8', errors='replace').read()
    so2 = ms_fresh(os.path.join(OUT, 'MS1b-status.jsonl')); na_status(sf, [(m.block, 'NOT_AVAILABLE')], age_s=70)
    rc2, o2 = head('MS1b', [m.port], 128, env={'MT_BLOCK_MODELS_STATUS': sf, 'MT_BLOCK_STATUS_OUT': so2}); r2 = parse(o2); st2 = ms_status(so2)
    ok1 = rc == 6 and took < 1.0 and [x.get('state') for x in st] == ['REFUSED'] and not joined
    ok2 = rc2 == 0 and r2['text'] == REF128 and len(st2) >= 2 and st2[0].get('state') == 'WRITING' and st2[-1].get('state') == 'ENDED' and all(x.get('model_state') == 'UNKNOWN' for x in st2)
    result('MS1', ok1 and ok2, 'refused: exit %s (6 wanted) in %.2f s (1 s at most), its lines %s, a JOIN at the member %s; 70 s old: exit %s, text %s, its lines %s' % (rc, took, [x.get('state') for x in st], joined, rc2, same(r2, REF128), [(x.get('state'), x.get('model_state')) for x in st2]))
    stop(m)
def ms2_case():   # 9b (05.7's S2): one member, no candidate, killed at step 40: PAUSED within 2 s with words 40 +/- 1; a member 20 s later: RESUMED, REF128
    m = Member(port(), 'MS2-a'); cf = os.path.join(OUT, 'MS2-cand.txt'); open(cf, 'w').write(''); so = ms_fresh(os.path.join(OUT, 'MS2-status.jsonl'))
    p_, o = head('MS2', [m.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_STATUS_OUT': so, 'MT_BLOCK_PAUSE_MAX_S': '120'}, faults='%d@40' % m.p.pid, wait=False)
    t_k = wait_for(lambda: bool(head_lines(o, 'KILL pid')), 600); t_p, m2 = None, None
    if t_k is not None:
        t_k = time.time(); t_p = wait_for(lambda: any(x.get('state') == 'PAUSED' for x in ms_status(so)), 60)
        time.sleep(20); m2 = Member(port(), 'MS2-b'); open(cf, 'w').write('%d\n' % m2.port)
    try: p_.wait(900); rc = p_.returncode
    except subprocess.TimeoutExpired: p_.kill(); rc = None
    r = parse(o); st = ms_status(so); pz = [x for x in st if x.get('state') == 'PAUSED']; rs = [x for x in st if x.get('state') == 'RESUMED']
    result('MS2', rc == 0 and t_p is not None and t_p <= 2.0 and bool(pz) and abs(pz[0].get('words', -9) - 40) <= 1 and bool(rs) and r['text'] == REF128,
           'exit %s; PAUSED %s s after the KILL line (2 s at most), its words %s (40 +/- 1), why %s; RESUMED %s; text %s' % (rc, '%.1f' % t_p if t_p is not None else 'NEVER', pz[0].get('words') if pz else '-', pz[0].get('why') if pz else '-', bool(rs), same(r, REF128)))
    stop(m, m2)
if want('MS1'): ms1_case()
if want('MS2'): ms2_case()

def ct_read(path):   # plan 05.8 (latency-observability-spec B4.3): the counters file, a dict ({} none or not JSON)
    try: return json.load(open(path, encoding='utf-8'))
    except Exception: return {}
def ct1_case():   # B4.3: three conversations: conv 3 and the histograms' sums; a takeover in CH3's shape: takeovers one more
    cf = os.path.join(OUT, 'CT1-counters.json')
    if os.path.exists(cf): os.replace(cf, cf + '.old')
    ms = ch_members('CT1'); groups = [[m.port for m in g] for g in ms]; rcs = []
    for i in range(3): rc_i, _ = chain_head('CT1-%d' % i, groups, n_gen=32, env=fk_env(MT_BLOCK_COUNTERS=cf)); rcs.append(rc_i)
    stop(*[m for g in ms for m in g])
    d = ct_read(cf); e = list(d.values())[0] if len(d) == 1 else {}
    ok3 = rcs == [0, 0, 0] and len(d) == 1 and e.get('conv') == 3 and sum(e.get('step_hist', [])) == e.get('steps', -1) > 0 and sum(e.get('first_word_hist', [])) == 3
    tk0 = e.get('takeovers', 0)
    ms2 = ch_members('CT1-t', 2)
    rc4, o4 = chain_head('CT1-t', [[m.port for m in g] for g in ms2], env=fk_env(MT_BLOCK_COUNTERS=cf), faults='%d@30' % ms2[1][0].p.pid)
    d2 = ct_read(cf); e2 = list(d2.values())[0] if len(d2) == 1 else {}
    ok4 = rc4 == 0 and e2.get('conv') == 4 and e2.get('takeovers', -1) == tk0 + 1
    result('CT1', ok3 and ok4, 'three conversations: exits %s, entries %d, conv %s, steps %s (step_hist %s), first words %s; CH3\'s shape: exit %s, conv %s, takeovers %s (%d + 1 wanted)' % (
           rcs, len(d), e.get('conv'), e.get('steps'), sum(e.get('step_hist', [])), sum(e.get('first_word_hist', [])), rc4, e2.get('conv'), e2.get('takeovers'), tk0))
    stop(*[m for g in ms2 for m in g])
if want('CT1'): ct1_case()

def ids_of(r, port):   # the head's member ids of a port (its events name "member N (port P)")
    out = set()
    for e in r['events']:
        m = re.search(r'member (\d+) \(port %d\)' % port, e)
        if m: out.add(int(m.group(1)))
    return out
if want('KX1'):   # the audit's finding 11 (I19b, I23 (d)): a member outvoted is not joined again at another address by its key
    kf = key_file('KX1'); ld = Member(port(), 'KX1-lead', {'MT_BLOCK_KEY_FILE': kf, 'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), 'KX1-c'); t3 = Member(port(), 'KX1-t')
    ld2 = Member(port(), 'KX1-lead2', {'MT_BLOCK_KEY_FILE': kf})   # the same key at another address, honest
    cf = cands_file('KX1', [(ld, 'n1'), (c, 'n2'), (t3, 'n3'), (ld2, 'n4')])
    rc, o = head('KX1', [ld.port], 128, env={'MT_BLOCK_CANDIDATES': cf, 'MT_BLOCK_WANT': '3', 'MT_BLOCK_CHECK': 'always', 'MT_BLOCK_CHECK_SEED': '1', 'MT_BLOCK_LAG': '1000'}); r = parse(o)
    out_a = [e for e in evs(r, 'outvoted step') if 'port %d' % ld.port in e]
    by_key = [e for e in r['events'] if 'port %d' % ld2.port in e and 'is excluded by its key' in e]
    samedev = [e for e in r['events'] if 'port %d' % ld2.port in e and 'is the same device as member' in e]
    i2 = ids_of(r, ld2.port); served2 = [k for k in r['steps'] if any(x[1] in i2 for x in r['steps'][k])]
    result('KX1', ld.key == ld2.key and rc == 0 and bool(out_a) and (bool(by_key) or bool(samedev)) and not served2 and r['text'] == REF128,
           'exit %s; the cheat %s; its key at port %d: %s; steps served there %d; text %s' % (rc, 'dropped' if out_a else 'NOT dropped', ld2.port,
           by_key[0][:110] if by_key else samedev[0][:90] if samedev else 'NEVER GREETED', len(served2), same(r, REF128)))
    stop(ld, c, t3, ld2)

def step_once(s_, mid, pos0, rows_b, n):   # one STEP of the suite's v2 client; -> (reply type, its rows' bytes)
    s_.sendall(hdr2(3, mid, pos0, n, len(rows_b)) + rows_b)
    h = recv_n(s_, 24); _, t, _, _, _, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb)
    return t, body[8:] if t == 4 else body
if want('RP1'):   # the audit's finding 22 (REP-I1): a repeated last step is answered with the answer computed, never computed twice
    a = Member(port(), 'RP1-a'); w = a.width; res = None; t0_ = None
    try:
        s_, t0_, j, _ = hello(a, 'join', 'suiteRP1'); s_.settimeout(60)
        rnd = random.Random(22); R = struct.pack('<%df' % (4 * w), *[rnd.uniform(-1, 1) for _ in range(4 * w)]); R2 = struct.pack('<%df' % (4 * w), *[rnd.uniform(-1, 1) for _ in range(4 * w)])
        res = [step_once(s_, 2, 0, R, 4), step_once(s_, 3, 0, R, 4), step_once(s_, 4, 0, R2, 4), step_once(s_, 5, 0, R, 4), step_once(s_, 6, 0, R, 4)]
        s_.sendall(hdr2(6)); s_.close()
    except Exception as ex: res = res or []; log('RP1: the client: %r' % (ex,))
    time.sleep(1.5); lg = open(a.out, encoding='utf-8', errors='replace').read(); reps = lg.count('REPEAT session')
    ok = t0_ == 2 and len(res) == 5 and all(x[0] == 4 for x in res) and res[0][1] == res[1][1] == res[3][1] == res[4][1] and res[2][1] != res[0][1] and reps == 2
    result('RP1', ok, 'answers %s; R: first = repeat %s, = again after R2 %s, = its repeat %s; R2 other %s; REPEAT lines %d (2 expected)' % (
        [x[0] for x in res], len(res) == 5 and res[0][1] == res[1][1], len(res) == 5 and res[0][1] == res[3][1], len(res) == 5 and res[3][1] == res[4][1], len(res) == 5 and res[2][1] != res[0][1], reps))
    stop(a)

def own_head(tag, model, n_gen, env=None, gb=None):   # decision 142: a head given "-" (no member wanted) -> (exit code, its out file)
    e = dict(os.environ); e.setdefault('MT_BLOCK_PAUSE_MAX_S', '10'); e.update({'MT_BLOCK_FLUSH': '1'}); e.update(env or {})
    guard(gb if gb is not None else HEAD_GB, 'head ' + tag)
    out = os.path.join(OUT, tag + '.txt')
    pr = subprocess.Popen([ARGS.exe, 'head', model, '25', str(n_gen), out, '-'], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(pr)
    try: pr.wait(1800)
    except subprocess.TimeoutExpired: pr.kill(); return None, out
    return pr.returncode, out
def own_err(o): return open(o + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(o + '.err') else ''
if want('OW1'):   # decision 142 (chain-spec 24, CH-I67): the model held whole answers its own user alone; the text is the chain's (REF128)
    rc, o = own_head('OW1', MODEL, 128, gb=os.path.getsize(MODEL) / 2 ** 30 + 4); r = parse(o); lg = open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
    room = 'HEAD cannot start: not enough memory' in own_err(o)
    result('OW1', rc == 0 and 'OWN: this device holds the model whole' in lg and 'this device computes layers' in lg and not re.search(r'member \d+ \(port', lg) and r['text'] == REF128,
           'exit %s; OWN line %s; the step-0 line %s; text %s' % (rc, 'OWN: this device holds' in lg, 'this device computes layers' in lg, same(r, REF128)), void_why='the head had no room for the whole model (HR-I1)' if room else None)
if want('OW2'):   # CH-I68: a part file with "-": refused before any load, its line names a layer
    rc, o = own_head('OW2', TL_HEAD, 8); er = own_err(o)
    result('OW2', rc == 1 and 'holds no tensor of layer' in er and 'chain-spec 24' in er and not os.path.exists(o), 'exit %s; %s' % (rc, (er.strip().splitlines() or ['no line'])[-1][:140]))
if want('OW3'):   # "-" with MT_BLOCK_CUTS: refused at the start
    rc, o = own_head('OW3', MODEL, 8, env={'MT_BLOCK_CUTS': '32'}); er = own_err(o)
    result('OW3', rc == 1 and 'MT_BLOCK_CUTS' in er and 'chain-spec 24' in er, 'exit %s; %s' % (rc, (er.strip().splitlines() or ['no line'])[-1][:140]))

class RegionNode:   # open item B.48 (a): a stand-in for the head's node's control port (directory-spec 5.1b's lines), the suite's own
    def __init__(self):
        self.ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.ls.bind(('127.0.0.1', port())); self.ls.listen(16); self.port = self.ls.getsockname()[1]
        self.lines, self.polls, self.run = [], {}, True; threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        while self.run:
            try: c, _ = self.ls.accept()
            except Exception: return
            try:
                c.settimeout(3); b = b''
                while b'\n' not in b:
                    x = c.recv(1024)
                    if not x: break
                    b += x
                ln = b.decode(errors='replace').strip(); self.lines.append(ln)
                if ln.startswith('dir region next '): ans = 'ok step 1 regions 3,5'
                elif ln.startswith('dir region status '):
                    k = ln[len('dir region status '):]; n = self.polls.get(k, 0) + 1; self.polls[k] = n
                    ans = 'REGION step=1 regions=3,5 state=%s points=16/16 lookups=16 qs=10 answers=4 unopened=0 silent=0 refused=0 found=3 elsewhere=0 viewed=0 capped=0 taken=%d cards=2 evicted=0 lapsed=0 age=%d' % ('done' if n >= 3 else 'searching', 2 if n >= 3 else 0, n)
                else: ans = 'bad: not a region line'
                c.sendall((ans + '\n').encode())
            except Exception: pass
            try: c.close()
            except Exception: pass
    def stop(self):
        self.run = False
        try: self.ls.close()
        except Exception: pass
if want('RG1'):   # chain-spec 19.3b: a hop over MT_BLOCK_REGION_MS asks the node for each block at its ends, polled until done, never in the step's path
    ref = ch_ref(); ms = ch_members('RG1'); node = RegionNode(); d = cards_dir('RG1')
    rc, o = chain_head('RG1', [[m.port for m in g] for g in ms], env=fk_env(MT_BLOCK_NODE_CTL='127.0.0.1:%d' % node.port, MT_BLOCK_REGION_MS='0', MT_BLOCK_CARDS=d)); r = cparse(o)
    time.sleep(1.0); node.stop()
    nexts = [l for l in node.lines if l.startswith('dir region next ')]; stats = [l for l in node.lines if l.startswith('dir region status ')]
    asked = sh_lines(o, 'REGION b'); done = [l for l in asked if ' done: 2 taken' in l]; asked = [l for l in asked if 'the node is asked' in l]
    result('RG1', rc == 0 and len(nexts) == 3 and len(set(nexts)) == 3 and len(stats) >= 9 and len(asked) == 3 and len(done) == 3 and bool(ref) and r['text'] == ref,
           'exit %s; the node got %d next lines (%d distinct), %d status lines; REGION asked %d, done %d; text %s' % (rc, len(nexts), len(set(nexts)), len(stats), len(asked), len(done), same(r, ref)))
    stop(*[m for g in ms for m in g])

def ul_layout(tag):   # plan 09.1 (chain-spec 20.6): the binary's units layout of the suite's model, U 4 from 25, no tail -> (exit, path, its output)
    out = os.path.join(OUT, tag + '.layout')
    r = subprocess.run([ARGS.exe, 'layout', MODEL, '25', 'units:4', 'none', out], capture_output=True, text=True, timeout=1800)
    return r.returncode, out, r.stdout + r.stderr
if want('UL1') or want('UL1b'):   # chain-spec 20.6: a head of a units layout, each block's identity its units' (CH-I73); off the edges refused
    rcl, lay, lo_ = ul_layout('UL1')
    if want('UL1'):
        m1 = Member(port(), 'UL1-b1', split=25, end=33, fake=True); m2 = Member(port(), 'UL1-b2', split=33, fake=True)
        rc0, o0 = chain_head('UL1-ref', [[m1.port], [m2.port]], cuts='33', env=fk_env())
        rc1, o1 = chain_head('UL1', [[m1.port], [m2.port]], cuts='33', env=fk_env(MT_BLOCK_LAYOUT=lay)); r0, r1 = cparse(o0), cparse(o1)
        lu = [l for l in tl_log(o1).splitlines() if l.startswith('HEAD layout of units: 4 units of 4 layers')]
        result('UL1', rcl == 0 and 'units 4 4 4' in lo_ and rc0 == 0 and rc1 == 0 and len(lu) == 1 and r0['text'] is not None and r1['text'] == r0['text'],
               'layout exit %d; heads exit %s and %s; its units line %d; text %s' % (rcl, rc0, rc1, len(lu), 'same' if r1['text'] == r0['text'] and r0['text'] else 'DIFFERS'))
        stop(m1, m2)
    if want('UL1b'):
        m1 = Member(port(), 'UL1b-b1', split=25, end=31, fake=True); m2 = Member(port(), 'UL1b-b2', split=31, fake=True)
        rc2, o2 = chain_head('UL1b', [[m1.port], [m2.port]], cuts='31', env=fk_env(MT_BLOCK_LAYOUT=lay)); e2 = tl_err(o2)
        joined = [l for l in m_log(m1).splitlines() + m_log(m2).splitlines() if l.startswith('JOIN session')]
        result('UL1b', rcl == 0 and rc2 == 1 and 'is not 1 to 4 units of the layout' in e2 and not joined,
               'layout exit %d; head exit %s; its refusal %s; joins %d' % (rcl, rc2, 'said' if 'is not 1 to 4 units' in e2 else 'MISSING', len(joined)))
        stop(m1, m2)

def un_join(m, model, split, last, layers=None, inst='suiteun00'):   # plan 09.3: a join (an unnamed head: no key, no tags) -> (socket, reply type, json or text)
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=10); s_.settimeout(10)
    d = {'v': 2, 'model': model, 'split': split, 'last': last, 'n_embd': m.width, 'inst': inst, 'intent': 'join', 'conv': os.urandom(8).hex()}
    if layers: d['layers'] = list(layers)
    js = json.dumps(d).encode(); s_.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
    h = recv_n(s_, 24); _, t, _, _, _, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace')
    return s_, t, (json.loads(body) if t == 2 else body)
def un_step(s_, rows, width, mid=2, pos0=0):   # one STEP of the rows -> the ANSWER's rows (bytes), None on anything else
    n = len(rows) // width; pay = struct.pack('<%df' % len(rows), *rows)
    s_.sendall(hdr2(3, mid, pos0, n, len(pay)) + pay)
    h = recv_n(s_, 24); _, t, _, _, _, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb)
    return body[8:] if t == 4 else None
def un2_case(case, fake):   # block-layer-spec 8d: the run 25-36's slice 29-32 against a member of 29-32 alone (SL-I1, SL-I3)
    m1 = Member(port(), case + '-run', {'MT_BLOCK_UNIT_LAYERS': '4'}, split=25, end=37, fake=fake); m2 = Member(port(), case + '-unit', split=29, end=33, fake=fake)
    W = m1.width; rows = [((i * 7) % 13 - 6) / 8.0 for i in range(3 * W)] if W else []
    ready = m1.ready and m2.ready and W > 0 and m2.width == W; socks = []; a1 = a2 = a3 = None; t1 = t4 = t5 = t6 = -1; j1, j4, j5, j6 = {}, '', '', ''
    try:
        if ready:
            s1, t1, j1 = un_join(m1, m2.block, 29, 32, (29, 33)); socks.append(s1); a1 = un_step(s1, rows, W) if t1 == 2 else None
            s2, t2, _ = un_join(m2, m2.block, 29, 32); socks.append(s2); a2 = un_step(s2, rows, W) if t2 == 2 else None
            s3, t3, _ = un_join(m1, m1.block, 25, 36); socks.append(s3); a3 = un_step(s3, rows, W) if t3 == 2 else None
            s4, t4, j4 = un_join(m1, m2.block, 21, 24, (21, 25)); s5, t5, j5 = un_join(m1, m2.block, 30, 32, (30, 33)); s6, t6, j6 = un_join(m1, m1.block, 29, 32, (29, 33)); socks += [s4, s5, s6]
    except Exception as x: j6 = 'the client: %r' % x
    for x in socks:
        try: x.close()
        except Exception: pass
    ok1 = isinstance(j1, dict) and j1.get('model') == m2.block and j1.get('split') == 29 and j1.get('last') == 32
    result(case, ready and t1 == 2 and ok1 and a1 is not None and a1 == a2 and a3 is not None and a3 != a1 and t4 == 5 and 'outside my run' in str(j4)
           and t5 == 5 and 'off the unit edges' in str(j5) and t6 == 5 and 'the slice 29-32 is model' in str(j6),
           'ready %s; the slice\'s HELLO_OK %s; its answer %s the unit member\'s; the run\'s %s; outside %s, off the edges %s, the run\'s identity %s'
           % (ready, 'ok' if ok1 else repr(j1)[:80], 'the same as' if a1 is not None and a1 == a2 else 'NOT', 'differs' if a3 is not None and a3 != a1 else 'SAME OR NONE',
              'refused' if t4 == 5 and 'outside my run' in str(j4) else repr(j4)[:60], 'refused' if t5 == 5 and 'off the unit edges' in str(j5) else repr(j5)[:60],
              'refused' if t6 == 5 and 'the slice 29-32 is model' in str(j6) else repr(j6)[:60]))
    stop(m1, m2)
if want('UN2'): un2_case('UN2', True)
if ONLY and 'UN2r' in ONLY and want('UN2r'): un2_case('UN2r', False)   # two real members of the suite's part file (only when named)

def un1_case():   # chain-spec 26.10: chainsim's graphs with runs (model r148, units; its best_chain each); mt-block choose says EXPECT ok on every one
    cs = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'chain-sim', 'chainsim.py')
    n_, bad = 0, []
    for seed in (1, 2, 3):
        d = os.path.join(OUT, 'UN1-graphs', 's%d' % seed); os.makedirs(d, exist_ok=True)
        subprocess.run([sys.executable, cs, '--dump-graphs', d, '--runs', '--graphs', '20', '--members', '200', '--seed', str(seed)], capture_output=True, text=True, timeout=1800)
        for fn in sorted(x for x in os.listdir(d) if x.startswith('un1-') and x.endswith('.json')):
            cp = subprocess.run([ARGS.exe, 'choose', os.path.join(d, fn)], capture_output=True, text=True, timeout=600); n_ += 1
            if cp.returncode != 0 or 'EXPECT ok' not in cp.stdout: bad.append('s%d/%s' % (seed, fn))
    result('UN1', n_ >= 60 and not bad, '%d graphs (60 wanted), EXPECT ok in %d; %s' % (n_, n_ - len(bad), ('WRONG: ' + ', '.join(bad[:6])) if bad else 'none wrong'))
def un3_case(case, fake, n_gen):   # chain-spec 26.6: given cuts on the units' edges over members of larger runs (block-layer-spec 8d's slice)
    ue = {'MT_BLOCK_UNIT_LAYERS': '5'}; menv = dict(ue)
    a = Member(port(), case + '-A', menv, split=25, end=35, fake=fake); b = Member(port(), case + '-B', menv, split=30, fake=fake)
    ready = a.ready and b.ready and a.last == 34 and b.split == 30
    if case == 'UN3c':
        rc, o = chain_head(case, [[a.port], [b.port]], cuts='33', n_gen=n_gen, env=fk_env(**ue) if fake else dict(ue)); e = tl_err(o)
        joined = [l for l in m_log(a).splitlines() + m_log(b).splitlines() if l.startswith('JOIN session')]
        result(case, ready and rc == 1 and 'is not on the unit edges' in e and not joined, 'ready %s; head exit %s; its refusal %s; joins %d' % (ready, rc, 'said' if 'is not on the unit edges' in e else 'MISSING', len(joined)))
        stop(a, b); return
    rc, o = chain_head(case, [[a.port], [b.port]], cuts='35', n_gen=n_gen, env=fk_env(**ue) if fake else dict(ue)); r = cparse(o)
    ja, jb = [l for l in m_log(a).splitlines() if l.startswith('JOIN session')], [l for l in m_log(b).splitlines() if l.startswith('JOIN session')]
    stop(a, b)
    if fake:   # the reference: a fake chain of members of exactly 25-34 and 35-39
        r1 = Member(port(), case + '-ref1', split=25, end=35, fake=True); r2 = Member(port(), case + '-ref2', split=35, fake=True)
        _, o0 = chain_head(case + '-ref', [[r1.port], [r2.port]], cuts='35', n_gen=n_gen, env=fk_env()); ref = cparse(o0)['text']; stop(r1, r2)
    else: ref = REF64
    result(case, ready and rc == 0 and len(ja) >= 1 and len(jb) >= 1 and ref is not None and r['text'] == ref,
           'ready %s; head exit %s; joins A %d B %d; text %s' % (ready, rc, len(ja), len(jb), 'the same' if ref is not None and r['text'] == ref else 'DIFFERS (the quality rule: stop and tell the founder)' if not fake else 'DIFFERS'))
if want('UN1'): un1_case()
if want('UN3'): un3_case('UN3', True, 64)
if want('UN3c'): un3_case('UN3c', True, 64)
if ONLY and 'UN3r' in ONLY and want('UN3r'): un3_case('UN3r', False, 64)   # two real members (only when named)

def un3b_case(case, b_card):   # chain-spec 26.7: the head chooses its own slices at the start from the cards' runs (fake members)
    d = cards_dir(case); ue = {'MT_BLOCK_UNIT_LAYERS': '5'}
    a = Member(port(), case + '-A', card_env(d, case + '-A', MT_BLOCK_FAKE_MS='40,40', **ue), split=25, end=35, fake=True)
    benv = dict(ue, MT_BLOCK_FAKE_MS='60,60'); benv.update(card_env(d, case + '-B') if b_card else {})
    b = Member(port(), case + '-B', benv, split=30, fake=True)
    n_cards = 2 if b_card else 1
    waited = wait_for(lambda: len([n for n in os.listdir(d) if n.endswith('.card')]) >= n_cards, 60) is not None
    env = fk_env(**card_head_env(d, MT_BLOCK_CHOOSE='1', MT_BLOCK_CHOOSE_BAND='0', **ue))
    rc, o = chain_head(case, [[a.port, b.port]], cuts='', n_gen=64, env=env); r = cparse(o); e = tl_err(o); lg = tl_log(o)
    joined = [l for l in m_log(a).splitlines() + m_log(b).splitlines() if l.startswith('JOIN session')]
    stop(a, b)
    ready = a.ready and b.ready and waited
    if not b_card:
        result(case, ready and rc == 1 and ':%d has no card' % b.port in e and 'no chain' in e and not joined,
               'ready %s; head exit %s; B said without a card %s; no chain %s; joins %d' % (ready, rc, ':%d has no card' % b.port in e, 'no chain' in e, len(joined)))
        return
    cu = [l for l in lg.splitlines() if l.startswith('CHOOSE units:')]
    ok_cu = len(cu) == 1 and 'slices 0-2 (layers 25-34)' in cu[0] and ':%d (+' % a.port in cu[0] and ',2-3 (layers 35-39)' in cu[0] and ':%d (+' % b.port in cu[0]
    hc = [l for l in lg.splitlines() if l.startswith('HEAD chain:')]
    ok_hc = len(hc) == 1 and 'layers 25-34 (block' in hc[0] and ', 35-39 (block' in hc[0]
    r1 = Member(port(), case + '-ref1', split=25, end=35, fake=True); r2 = Member(port(), case + '-ref2', split=35, fake=True)
    _, o0 = chain_head(case + '-ref', [[r1.port], [r2.port]], cuts='35', n_gen=64, env=fk_env()); ref = cparse(o0)['text']; stop(r1, r2)
    result(case, ready and rc == 0 and ok_cu and ok_hc and ref is not None and r['text'] == ref,
           'ready %s; head exit %s; its CHOOSE units line %s; its HEAD chain line %s; text %s' % (ready, rc, 'ok' if ok_cu else repr(cu[:1])[:160], 'ok' if ok_hc else repr(hc[:1])[:120], 'the same' if ref is not None and r['text'] == ref else 'DIFFERS'))
if want('UN3b'): un3b_case('UN3b', True)
if want('UN3bn'): un3b_case('UN3bn', False)

def uf1_case(case, cut):   # units-spec 8d: the template from the units file; MT_BLOCK_UNIT_LAYERS a differing override (the file's)
    uf = os.path.join(OUT, case + '-units.txt'); mh = 'ab' * 16
    open(uf, 'w').write('# the program\'s units.txt (the suite\'s)\n%s 5 25 40\nnot a line\n' % mh)
    ue = {'MT_BLOCK_UNITS_FILE': uf, 'MT_BLOCK_UNITS_MODEL': mh, 'MT_BLOCK_UNIT_LAYERS': '4'}
    a = Member(port(), case + '-A', dict(ue), split=25, end=35, fake=True); b = Member(port(), case + '-B', dict(ue), split=35, fake=True)
    rc, o = chain_head(case, [[a.port], [b.port]], cuts=cut, n_gen=64, env=fk_env(**ue)); r = cparse(o); e = tl_err(o)
    differs = all('MT_BLOCK_UNIT_LAYERS 4 differs' in x for x in (e, m_err(a), m_err(b))) and 'units of 5 layers from 25 to 39' in e
    stop(a, b)
    if cut == '33':
        result(case, rc == 1 and 'not on the unit edges (units of 5 layers from 25)' in e and differs, 'head exit %s; its refusal %s; the override said %s' % (rc, 'said' if 'not on the unit edges (units of 5 layers from 25)' in e else 'MISSING', differs))
        return
    r1 = Member(port(), case + '-ref1', split=25, end=35, fake=True); r2 = Member(port(), case + '-ref2', split=35, fake=True)
    _, o0 = chain_head(case + '-ref', [[r1.port], [r2.port]], cuts='35', n_gen=64, env=fk_env()); ref = cparse(o0)['text']; stop(r1, r2)
    result(case, rc == 0 and differs and ref is not None and r['text'] == ref, 'head exit %s; the override said (head and members) %s; text %s' % (rc, differs, 'the same' if ref is not None and r['text'] == ref else 'DIFFERS'))
if want('UF1'): uf1_case('UF1', '35')
if want('UF1b'): uf1_case('UF1b', '33')

class LoadAskNode:   # the audit's finding 10: a stand-in for the head's node's control port (directory-spec 15.2's line), the suite's own
    def __init__(self):
        self.ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.ls.bind(('127.0.0.1', port())); self.ls.listen(16); self.port = self.ls.getsockname()[1]
        self.lines, self.run = [], True; threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        while self.run:
            try: c, _ = self.ls.accept()
            except Exception: return
            try:
                c.settimeout(3); b = b''
                while b'\n' not in b:
                    x = c.recv(1024)
                    if not x: break
                    b += x
                ln = b.decode(errors='replace').strip(); self.lines.append((time.time(), ln))
                c.sendall((('ok asked 1 0123456789abcdef' if ln.startswith('dir load-ask ') else 'bad: not a load-ask line') + '\n').encode())
            except Exception: pass
            try: c.close()
            except Exception: pass
    def stop(self):
        self.run = False
        try: self.ls.close()
        except Exception: pass
def dk1_case():   # chain-spec 23.3b: the pause's load-ask, at its start and every 60 s, never in the step's path
    ref = ch_ref(); cd = cards_dir('DK1'); b1, b2, b3 = na_members('DK1', cd); node = LoadAskNode()
    hv = card_head_env(cd, MT_BLOCK_CHECK='never', MT_BLOCK_PAUSE_MAX_S='300', MT_BLOCK_NODE_CTL='127.0.0.1:%d' % node.port)
    p_, o = chain_head_bg('DK1', [[b1.port], [m.port for m in b2], [b3.port]], env=fk_env(**hv), faults='%d@40,%d@40' % (b2[0].p.pid, b2[1].p.pid))
    t_seen = wait_for(lambda: bool(head_lines(o, 'PAUSED: no member for layers 30-34')), 300); nw = None
    if t_seen is not None:
        wait_for(lambda: len([l for _, l in node.lines if l.startswith('dir load-ask ')]) >= 2, 150); nw, _ = na_new('DK1', cd)
    rc = bg_wait(p_); r = cparse(o); node.stop()
    asks = [(t, l) for t, l in node.lines if l.startswith('dir load-ask ')]
    ok_asks = len(asks) >= 2 and all(l == 'dir load-ask %s 30 34' % b2[0].block for _, l in asks[:2]) and 55 <= asks[1][0] - asks[0][0] <= 75
    la = head_lines(o, 'LOADASK b2: ok asked 1'); res = all_lines(r, 'RESUMED after PAUSED')
    result('DK1', rc == 0 and t_seen is not None and ok_asks and len(la) >= 2 and bool(res) and r['text'] == ref,
           'exit %s; PAUSED %s; the stand-in got %d load-asks (%s; %.1f s apart); LOADASK lines %d; RESUMED %s; text %s'
           % (rc, t_seen is not None, len(asks), asks[0][1][:80] if asks else 'none', (asks[1][0] - asks[0][0]) if len(asks) >= 2 else -1, len(la), bool(res), same(r, ref)))
    stop(b1, *b2, b3, nw)
def dk_part(path):   # a made-up part (never a model): arch "dk", 4 layers by its block_count, layers 1-2 present, width 8, alignment 32
    def kv(k, t, v):
        kb = k.encode(); o_ = struct.pack('<Q', len(kb)) + kb + struct.pack('<I', t)
        if t == 4: return o_ + struct.pack('<I', v)
        vb = v.encode(); return o_ + struct.pack('<Q', len(vb)) + vb
    kvs = [kv('general.architecture', 8, 'dk'), kv('dk.block_count', 4, 4), kv('dk.embedding_length', 4, 8)]
    ts = [('token_embd.weight', [8, 4]), ('blk.1.attn_norm.weight', [8]), ('blk.2.attn_norm.weight', [8])]
    ti = b''; off = 0; data = b''
    for k_, (nm, dims) in enumerate(ts):
        n_ = 1
        for d_ in dims: n_ *= d_
        sz = 4 * n_; nb = nm.encode(); ti += struct.pack('<Q', len(nb)) + nb + struct.pack('<I', len(dims)) + b''.join(struct.pack('<Q', d_) for d_ in dims) + struct.pack('<IQ', 0, off)
        blob = bytes((k_ * 31 + i) % 251 for i in range(sz)); data += blob + b'\0' * ((sz + 31) // 32 * 32 - sz); off += (sz + 31) // 32 * 32
    head_ = b'GGUF' + struct.pack('<IQQ', 3, len(ts), len(kvs)) + b''.join(kvs) + ti
    open(path, 'wb').write(head_ + b'\0' * ((len(head_) + 31) // 32 * 32 - len(head_)) + data)
def dk1b_case():   # block-layer-spec 8e: field 20 with the owner's load_on_ask 1; none with 0 (DSK-I4)
    dd = os.path.join(OUT, 'DK1b-disk'); os.makedirs(dd, exist_ok=True); dk_part(os.path.join(dd, 'part-a.gguf')); cd = cards_dir('DK1b')
    fa = offer_file('DK1b-a', load_on_ask=1); fb = offer_file('DK1b-b', load_on_ask=0)
    a = Member(port(), 'DK1b-a', card_env(cd, 'DK1b-a', MT_BLOCK_DISK_PARTS=dd, MT_BLOCK_OFFER=fa), split=30, end=35, fake=True)
    b = Member(port(), 'DK1b-b', card_env(cd, 'DK1b-b', MT_BLOCK_DISK_PARTS=dd, MT_BLOCK_OFFER=fb), split=30, end=35, fake=True)
    ca, cb = os.path.join(cd, 'DK1b-a.card'), os.path.join(cd, 'DK1b-b.card')
    cards = wait_for(lambda: os.path.exists(ca) and os.path.exists(cb), 60) is not None
    sa = subprocess.run([CARD, 'show', ca], capture_output=True, text=True, timeout=60).stdout if cards else ''
    sb = subprocess.run([CARD, 'show', cb], capture_output=True, text=True, timeout=60).stdout if cards else ''
    listed = 'part-a.gguf: layers 1-2' in m_log(a)
    stop(a, b)
    result('DK1b', cards and listed and ' 20 on disk model ' in sa and 'layers 1-2 width 8 load 65535 s' in sa and ' 20 on disk' not in sb,
           'cards %s; listed %s; field 20 with load_on_ask 1 %s; without (0) %s' % (cards, listed, ' 20 on disk model ' in sa, ' 20 on disk' not in sb))
if want('DK1'): dk1_case()
if want('DK1b'): dk1b_case()

def un5_lie(path):   # a made-up file of "another model" (never a model): arch qwen35moe, width 2048, 40 layers by its block_count, small tensors of layers 30-39
    def kv(k, t, v):
        kb = k.encode(); o_ = struct.pack('<Q', len(kb)) + kb + struct.pack('<I', t)
        if t == 4: return o_ + struct.pack('<I', v)
        vb = v.encode(); return o_ + struct.pack('<Q', len(vb)) + vb
    kvs = [kv('general.architecture', 8, 'qwen35moe'), kv('qwen35moe.block_count', 4, 40), kv('qwen35moe.embedding_length', 4, 2048)]
    ts = [('blk.%d.attn_norm.weight' % L, [8]) for L in range(30, 40)]
    ti = b''; off = 0; data = b''
    for k_, (nm, dims) in enumerate(ts):
        sz = 4 * dims[0]; nb = nm.encode(); ti += struct.pack('<Q', len(nb)) + nb + struct.pack('<I', 1) + struct.pack('<Q', dims[0]) + struct.pack('<IQ', 0, off)
        blob = bytes((k_ * 17 + i + 5) % 251 for i in range(sz)); data += blob + b'\0' * ((sz + 31) // 32 * 32 - sz); off += (sz + 31) // 32 * 32
    head_ = b'GGUF' + struct.pack('<IQQ', 3, len(ts), len(kvs)) + b''.join(kvs) + ti
    open(path, 'wb').write(head_ + b'\0' * ((len(head_) + 31) // 32 * 32 - len(head_)) + data)
class FileMember:   # decision 147's lying card: a fake member started on another file than the suite's part (its own model)
    def __init__(self, tag, path, split, end, env):
        self.port, self.tag, self.fake = port(), tag, True; self.out = os.path.join(OUT, tag + '.txt')
        e = dict(os.environ); e.update({'MT_BLOCK_FAKE': '1'}); e.update(nowipe_env(ARGS.exe)); e.update(env)
        self.p = subprocess.Popen([ARGS.exe, 'member', path, str(split), str(self.port), str(end)], stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e); procs.append(self.p)
        t0 = time.time()
        while time.time() - t0 < 120 and 'MEMBER ready' not in open(self.out).read() and self.p.poll() is None: time.sleep(0.5)
        self.ready = 'MEMBER ready' in open(self.out).read()
    def kill(self):
        try: self.p.kill()
        except Exception: pass
    def alive(self): return self.p.poll() is None
def un5_case(case, lie):   # chain-spec 26.12: under a template a card names the model; a slice's member found by (model hash, a run that holds it); a lying card refused at the greeting
    d = cards_dir(case); uf = os.path.join(OUT, case + '-units.txt'); mh = 'cd' * 16
    open(uf, 'w').write('%s 5 25 40\n' % mh)
    ue = {'MT_BLOCK_UNITS_FILE': uf, 'MT_BLOCK_UNITS_MODEL': mh}
    a = Member(port(), case + '-A', card_env(d, case + '-A', **ue), split=25, end=35, fake=True)
    dm = Member(port(), case + '-D', card_env(d, case + '-D', **ue), split=35, fake=True)
    if lie:
        lf = os.path.join(OUT, case + '-another-model.gguf'); un5_lie(lf); c = FileMember(case + '-X', lf, 30, 40, card_env(d, case + '-X', **ue))
    else: c = Member(port(), case + '-C', card_env(d, case + '-C', **ue), split=30, fake=True)
    cards = wait_for(lambda: len([n for n in os.listdir(d) if n.endswith('.card')]) >= 3, 60) is not None
    rc, o = chain_head(case, [[a.port], [dm.port]], cuts='35', n_gen=128, env=fk_env(**card_head_env(d, **ue))); r = cparse(o); lg = tl_log(o) + tl_err(o)
    took = [l for l in r['bev'].get(2, []) if l.startswith('CARD: the member') and ':%d ' % c.port in l]
    joins = [l for l in m_log(c).splitlines() if l.startswith('JOIN session')]
    stop(a, dm, c)
    r1 = Member(port(), case + '-ref1', split=25, end=35, fake=True); r2 = Member(port(), case + '-ref2', split=35, fake=True)
    _, o0 = chain_head(case + '-ref', [[r1.port], [r2.port]], cuts='35', n_gen=128, env=fk_env()); ref = cparse(o0)['text']; stop(r1, r2)
    same_t = ref is not None and r['text'] == ref
    if lie:
        refused = 'the slice 35-39 is model' in lg
        result(case, cards and c.ready and rc == 0 and bool(took) and refused and not joins and same_t,
               'cards %s; the liar ready %s; head exit %s; its card taken by block 2 %s; refused at the greeting %s; joined %d; text %s' % (cards, c.ready, rc, bool(took), refused, len(joins), 'the same' if same_t else 'DIFFERS'))
    else:
        result(case, cards and rc == 0 and bool(took) and len(joins) >= 1 and same_t,
               'cards %s; head exit %s; C\'s card taken by block 2 %s; C joined %d; text %s' % (cards, rc, bool(took), len(joins), 'the same' if same_t else 'DIFFERS'))
if want('UN5b'): un5_case('UN5b', False)
if want('UN5c'): un5_case('UN5c', True)

def d148_units(case):   # decision 148's cases: a units file of U 5 from 25 to 40 for a made-up MODELHEX -> (its switches, MODELHEX)
    uf = os.path.join(OUT, case + '-units.txt'); mh = 'ef' * 16; open(uf, 'w').write('%s 5 25 40\n' % mh)
    return {'MT_BLOCK_UNITS_FILE': uf, 'MT_BLOCK_UNITS_MODEL': mh}, mh
def un5d_case():   # chain-spec 26.13 (1): a run that holds three blocks of one head joins one only
    ref = ch_ref(); ue, mh = d148_units('UN5d'); d = cards_dir('UN5d')
    ms = [Member(port(), 'UN5d-b%d' % (b + 1), dict(ue), split=lo, end=hi, fake=True) for b, (lo, hi) in enumerate(CH_BLOCKS)]
    c = Member(port(), 'UN5d-C', card_env(d, 'UN5d-C', **ue), split=25, fake=True)
    cards = wait_for(lambda: os.path.exists(os.path.join(d, 'UN5d-C.card')), 60) is not None
    rc, o = chain_head('UN5d', [[m.port] for m in ms], env=fk_env(**card_head_env(d, **ue))); r = cparse(o)
    joins = [l for l in m_log(c).splitlines() if l.startswith('JOIN session')]; said = head_lines(o, "is block")
    said = [l for l in said if ':%d is block' % c.port in l and 'one member in one block of a head' in l]
    stop(c, *ms)
    result('UN5d', cards and rc == 0 and len(joins) == 1 and len(said) >= 1 and r['text'] == ref,
           'card %s; exit %s; C joined %d times; said by other blocks %d; text %s' % (cards, rc, len(joins), len(said), same(r, ref)))
def msu1_case():   # chain-spec 26.13 (2): models.status by MODELHEX and the units; NOT_AVAILABLE named on the block with a unit none reached
    ue, mh = d148_units('MSU1'); sf = os.path.join(OUT, 'MSU1-models.status')
    open(sf, 'w').write(json.dumps({'model': 'ab' * 16, 'state': 'AVAILABLE', 'blocks': []}) + '\n' + json.dumps({'model': mh, 'state': 'NOT_AVAILABLE', 'since': int(time.time()) - 30, 'last_available': int(time.time()) - 600,
                        'blocks': [[25, 29, 3, 2, 2, 2, 0], [30, 34, 2, 1, 1, 1, 0], [35, 39, 1, 0, 0, 0, 0]]}) + '\n')
    a = Member(port(), 'MSU1-A', dict(ue), split=25, end=35, fake=True); dm = Member(port(), 'MSU1-D', dict(ue), split=35, fake=True)
    rc, o = chain_head('MSU1', [[a.port], [dm.port]], cuts='35', n_gen=32, env=fk_env(MT_BLOCK_MODELS_STATUS=sf, **ue)); lg = tl_log(o)
    joins = [l for l in m_log(a).splitlines() + m_log(dm).splitlines() if l.startswith('JOIN session')]
    stop(a, dm)
    ok_end = 'models.status says NOT_AVAILABLE for layers 35-39' in lg
    result('MSU1', rc == 6 and ok_end and not joins, 'exit %s (6 wanted); its END line names layers 35-39 %s; joins %d' % (rc, ok_end, len(joins)))
def rg1u_case():   # chain-spec 26.13 (3): a region step names one unit at each end of the hop under a template
    ue, mh = d148_units('RG1u'); d = cards_dir('RG1u'); node = RegionNode()
    a = Member(port(), 'RG1u-A', dict(ue), split=25, end=35, fake=True); dm = Member(port(), 'RG1u-D', dict(ue), split=35, fake=True)
    rc, o = chain_head('RG1u', [[a.port], [dm.port]], cuts='35', n_gen=64, env=fk_env(MT_BLOCK_NODE_CTL='127.0.0.1:%d' % node.port, MT_BLOCK_REGION_MS='0', MT_BLOCK_CARDS=d, **ue))
    time.sleep(1.0); node.stop(); stop(a, dm)
    nexts = [l for l in node.lines if l.startswith('dir region next ')]
    ok = ('dir region next %s 30 34' % mh) in nexts and ('dir region next %s 35 39' % mh) in nexts and not any(l.endswith(' 25 34') for l in node.lines)
    result('RG1u', rc == 0 and ok, 'exit %s; the node got %s' % (rc, sorted(set(nexts))[:4]))
if want('UN5d'): un5d_case()
if want('MSU1'): msu1_case()
if want('RG1u'): rg1u_case()

def msu2_case():   # round 414 (block-layer-spec 9b; open item G.24 (b)): under a template the status's "model" is the MODELHEX
    ue, mh = d148_units('MSU2'); sf = os.path.join(OUT, 'MSU2-models.status'); so = os.path.join(OUT, 'MSU2.status')
    if os.path.exists(so): os.replace(so, so + '.old')
    open(sf, 'w').write(json.dumps({'model': mh, 'state': 'AVAILABLE', 'since': int(time.time()) - 30, 'last_available': int(time.time()),
                        'blocks': [[25, 29, 3, 2, 2, 2, 0], [30, 34, 2, 1, 1, 1, 0], [35, 39, 2, 1, 1, 1, 0]]}) + '\n')
    a = Member(port(), 'MSU2-A', dict(ue), split=25, end=35, fake=True); dm = Member(port(), 'MSU2-D', dict(ue), split=35, fake=True)
    rc, o = chain_head('MSU2', [[a.port], [dm.port]], cuts='35', n_gen=32, env=fk_env(MT_BLOCK_MODELS_STATUS=sf, MT_BLOCK_STATUS_OUT=so, **ue))
    stop(a, dm)
    ls = []
    for ln in (open(so, encoding='utf-8').read().splitlines() if os.path.exists(so) else []):
        try: ls.append(json.loads(ln))
        except ValueError: ls.append({'bad': ln[:80]})
    sts = [x.get('state') for x in ls]; mods = sorted(set(x.get('model', '?') for x in ls)); mst = sorted(set(x.get('model_state', '?') for x in ls))
    result('MSU2', rc == 0 and bool(ls) and mods == [mh] and mst == ['AVAILABLE'] and 'WRITING' in sts and 'ENDED' in sts,
           'exit %s; %d status lines, states %s; their models %s (%s wanted); their model_state %s' % (rc, len(ls), sts, [m_[:12] for m_ in mods], mh[:12], mst))
if want('MSU2'): msu2_case()

def un3d_case():   # round 415 (chain-spec 26.7, CH-I98; open item G.23 (d)): a member chosen by a card of another key: never used
    d = cards_dir('UN3d'); ue = {'MT_BLOCK_UNIT_LAYERS': '5'}
    a = Member(port(), 'UN3d-A', card_env(d, 'UN3d-A', MT_BLOCK_FAKE_MS='40,40', **ue), split=25, end=35, fake=True)
    b = Member(port(), 'UN3d-B', dict(ue, MT_BLOCK_FAKE_MS='60,60'), split=30, fake=True)
    waited = wait_for(lambda: os.path.exists(os.path.join(d, 'UN3d-A.card')), 60) is not None
    made = card_tool(key_file('UN3d-liar'), os.path.join(d, 'UN3d-liar.card'), 8, b) if b.ready else 1
    env = fk_env(**card_head_env(d, MT_BLOCK_CHOOSE='1', MT_BLOCK_CHOOSE_BAND='0', MT_BLOCK_PAUSE_MAX_S='5', **ue))
    rc, o = chain_head('UN3d', [[a.port, b.port]], cuts='', n_gen=64, env=env); r = cparse(o); lg = tl_log(o)
    steps_b = [l for l in m_log(b).splitlines() if 'STEP' in l and 'session' in l]
    stop(a, b)
    cu = [l for l in lg.splitlines() if l.startswith('CHOOSE units:')]
    ok_cu = len(cu) == 1 and ',2-3 (layers 35-39)' in cu[0] and ':%d (+' % b.port in cu[0]
    liar = [e for e in all_lines(r, 'shows another key than the card the start chose it by') if '(port %d)' % b.port in e]
    result('UN3d', waited and made == 0 and ok_cu and bool(liar),
           'A\'s card %s; the liar\'s card made %s; its CHOOSE units line %s; B refused at its join: %s; B\'s log lines naming a step %d; exit %s; text %d chars' % (
               waited, made == 0, 'names B for 35-39' if ok_cu else repr(cu[:1])[:160], (liar or ['NOT REFUSED'])[0][:120], len(steps_b), rc, len(r['text'] or '')))
if want('UN3d'): un3d_case()

HK7_OLD = os.environ.get('LAB_SUITE_HK7_OLD', os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r410.exe'))   # round 416: a member before v2.160 (no hsig2)
def hk7_hello(m, hseed, conv, mode, inst='suitehk70'):   # round 416: a join with conv; mode: 'right', 'wrong' (another key), 'none' (no hsig2), 'moved' (the right one for another conv) -> (type, json or text)
    eph = os.urandom(32); hk = ed25519.public_key(hseed); hd1 = ed25519.head_greeting(eph, hk, m.block, m.split, m.last, m.width, inst, 'join')
    js_ = {'v': 2, 'model': m.block, 'split': m.split, 'last': m.last, 'n_embd': m.width, 'inst': inst, 'intent': 'join', 'idv': 3, 'eph': eph.hex(), 'hkey': hk.hex(),
           'hsig': ed25519.sign(hseed, hd1).hex(), 'pv': 1, 'conv': conv, 'vs': 1, 'notice': 1, 'est_kb': 512}
    if mode != 'none':
        sc = 'f' * 16 if mode == 'moved' else conv
        js_['hsig2'] = ed25519.sign(os.urandom(32) if mode == 'wrong' else hseed, ed25519.head_join_fields(hd1, sc, 1, 1, '512', '0', 1)).hex()
    s_ = socket.create_connection(('127.0.0.1', m.port), timeout=10); s_.settimeout(10); b_ = json.dumps(js_).encode()
    s_.sendall(hdr2(1, 1, 0, 0, len(b_)) + b_)
    h = recv_n(s_, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s_, nb).decode(errors='replace'); s_.close()
    return t, (json.loads(body) if t == 2 else body)
def hk7_case():   # round 416 (KEY-I5; open item G.8 (e)): the join's fields signed (MTB2-HD2 beside MTB2-HD1)
    a = Member(port(), 'HK7-a', fake=True); hseed = os.urandom(32); seen = {}
    f0 = who_free(a)
    for mode, cv in (('wrong', '0123456789abcdef'), ('moved', '1123456789abcdef')):
        try: seen[mode] = hk7_hello(a, hseed, cv, mode)
        except Exception as ex_: seen[mode] = (-1, repr(ex_))
    time.sleep(0.5); f1 = who_free(a)
    for mode, cv in (('right', '2123456789abcdef'), ('none', '3123456789abcdef')):
        try: seen[mode] = hk7_hello(a, hseed, cv, mode, inst='suitehk7' + mode[0])
        except Exception as ex_: seen[mode] = (-1, repr(ex_))
    said = "join's fields' signature (MTB2-HD2) is wrong" in m_err(a)
    nm = 'no identity (the head\'s signature of its join\'s fields)'
    said_none = 'a join that names its conversation without hsig2 (MTB2-HD2): refused' in m_err(a)   # round 496 (KEY-I5; G.8 (e)): required now
    ok_abcd = seen['wrong'][0] == 5 and nm in str(seen['wrong'][1]) and seen['moved'][0] == 5 and nm in str(seen['moved'][1]) and f0 is not None and f1 == f0 and seen['right'][0] == 2 and seen['none'][0] == 5 and nm in str(seen['none'][1]) and said and said_none
    stop(a)
    o_ = Member(port(), 'HK7-old', exe=HK7_OLD, fake=True) if os.path.exists(HK7_OLD) else None; n_ = Member(port(), 'HK7-new', fake=True)
    rc1, out1 = head('HK7e', [o_.port], 16, env=fk_env()) if o_ else (None, None); rc2, out2 = head('HK7e-ref', [n_.port], 16, env=fk_env())
    t1, t2 = (parse(out1)['text'] if out1 else None), parse(out2)['text']
    ok_e = o_ is not None and rc1 == 0 and rc2 == 0 and t1 is not None and t1 == t2 and bool(t2)
    stop(*[x for x in (o_, n_) if x])
    result('HK7', ok_abcd and ok_e, '(a) a wrong hsig2: type %s "%s"; (d) the right one for another conv: type %s; free places %s, after them %s; its log %s; (b) the right one: type %s; (c) none: type %s (refused since round 496); (e) a member of %s: exit %s, the text %s' % (
        seen['wrong'][0], str(seen['wrong'][1])[:70], seen['moved'][0], f0, f1, 'said' if said else 'SAID NOTHING', seen['right'][0], seen['none'][0], os.path.basename(HK7_OLD), rc1,
        'the new member\'s' if ok_e else 'DIFFERS or none'))
if want('HK7'): hk7_case()

def by6_case():   # round 417 (chain-spec 21 "The warm TAKE's pick", CH-I99; open item G.15 (g)): a warm TAKE takes the member the line lets lead
    ref = ch_ref()
    b1 = Member(port(), 'BY6-b1', split=25, end=30, fake=True)
    ld = Member(port(), 'BY6-b2-lead', {'MT_BLOCK_FAKE_MS': '5,50'}, split=30, end=35, fake=True)
    mt = Member(port(), 'BY6-b2-met', {'MT_BLOCK_LINE_MB': '2.5', 'MT_BLOCK_FAKE_MS': '10,100'}, split=30, end=35, fake=True)
    un = Member(port(), 'BY6-b2-un', split=30, end=35, fake=True)
    b3 = Member(port(), 'BY6-b3', split=35, fake=True); ms = [[b1], [ld, mt, un], [b3]]
    rc, o = chain_head('BY6', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_LINE_LEAD='1', MT_BLOCK_WANT='3'), faults='%d@30' % ld.p.pid); r = cparse(o); i3 = check_I3(r)   # round 422: WANT 3 (2 released the third at step 16); round 424: the line's end back
    tk = take_lines(r, 2); t_un = [e for e in tk if '(port %d) leads after' % un.port in e]; t_mt = [e for e in tk if '(port %d) leads after' % mt.port in e]
    moved = [e for e in all_lines(r, 'LINE b2 step') if 'leads, member' in e and '(port %d) holds' % mt.port in e]
    result('BY6', rc == 0 and r['text'] == ref and len(tk) == 1 and bool(t_un) and not t_mt and i3[0],   # round 424: (1c)'s line agreeing with the TAKE is written down, not judged
           'exit %s; text %s; TAKE lines of block 2 %d (one TAKE line of block 2 wanted): to the unmetered third %s, to the metered follower %s; (1c)\'s line naming the metered follower as holding: %s; I3 %s' % (
               rc, same(r, ref), len(tk), (t_un or ['NONE'])[0][:110], (t_mt or ['none'])[0][:110], (moved or ['none'])[0][:110], i3[1]))
    stop(*[m for g in ms for m in g])
def na4_case():   # round 417 (chain-spec 23.3, CH-I90; open item G.29 (i)); round 422: NA4 (NA3 was round 05.7's): a pause's end inside the ring's wait for rows over a direct hop
    cd = cards_dir('NA4'); b1, b2, b3 = na_members('NA4', cd)
    hv = card_head_env(cd, MT_BLOCK_CHECK='never', MT_BLOCK_PAUSE_MAX_S='10')
    p_, o = chain_head_bg('NA4', [[b1.port], [m.port for m in b2], [b3.port]], env=ring_env(**hv), faults='%d@40,%d@40' % (b2[0].p.pid, b2[1].p.pid))
    t_seen = wait_for(lambda: bool(head_lines(o, 'PAUSED: no member for layers 30-34')), 300); nw = None
    if t_seen is not None: nw = Member(port(), 'NA4-b2-slow', card_env(cd, 'NA4-b2-slow', MT_BLOCK_FAKE_MS='400,400'), split=30, end=35, fake=True)
    rc = bg_wait(p_); r = cparse(o)
    paused = all_lines(r, 'PAUSED: no member for layers 30-34'); end = [e for e in r['events'] if e.startswith('END: the model is not available (C.13)')]
    secs = [float(mm.group(1)) for e in end for mm in [re.search(r'for ([0-9.]+) s \(MT_BLOCK_PAUSE_MAX_S\)', e)] if mm]
    inwait = all_lines(r, 'a pause ended inside the wait for its rows over hop'); joined = [e for e in all_lines(r, 'a holder of layers 30-34 is joined') if nw and '(port %d)' % nw.port in e]
    replay = all_lines(r, 'the chain replay (chain-spec 18.5)'); rows_end = [e for e in r['events'] if e.startswith('END: the rows of step')]
    result('NA4', rc == 0 and bool(paused) and bool(end) and bool(secs) and 10.0 <= secs[0] <= 11.0 and len(inwait) == 1 and not replay and not rows_end,
           'exit %s; %s; the slow holder joined %s; %s; the line in the wait %d (%s); chain replays %d; rows END lines %d' % (
               rc, (paused or ['NO PAUSED LINE'])[0][:80], bool(joined), (end or ['NO END LINE'])[0][:110], len(inwait), (inwait or ['none'])[0][:110], len(replay), len(rows_end)))
    stop(b1, *b2, b3, *([nw] if nw else []))
if want('BY6'): by6_case()
def by7_case():   # round 963 (chain-spec 21, CH-I99's second path, ring_lead_check; open item G.15 (g)): WRITTEN, NOT RUN
    # BY6 kills block 2's lead, so its TAKE may come from the lost lead's path (chain_take) before ring_lead_check is asked. Here the lead
    # lives: BY6's three members of block 2 (a fast unmetered lead, a metered follower of 2.5 MB, an unmetered third), and LF2's delay
    # (80 ms on the hop into block 2's lead from step 30), so slow_rule moves the block's lead while the old one is still in the ring;
    # the step's used answer is then another member's than the CHAIN's lead, which is ring_lead_check's case. Wanted: the text the
    # reference's, a lead's move after step 30 (a SLOW line or a TAKE), and no TAKE and no "leads
    # this block" line naming the metered follower (the line does not let it lead: take_to_of's pick). Read in the code and in LF2
    # and BY6, not seen: that the move's first used answer comes before the TAKE of the slow rule's own; which member the pick names
    # (the unmetered third, or none while the old lead is the pick) is written down, not judged.
    ref = ch_ref(); rf = routes_path('BY7')
    b1 = Member(port(), 'BY7-b1', {'MT_BLOCK_ROUTES': rf}, split=25, end=30, fake=True)
    ld = Member(port(), 'BY7-b2-lead', {'MT_BLOCK_FAKE_MS': '5,50'}, split=30, end=35, fake=True)
    mt = Member(port(), 'BY7-b2-met', {'MT_BLOCK_LINE_MB': '2.5', 'MT_BLOCK_FAKE_MS': '10,100'}, split=30, end=35, fake=True)
    un = Member(port(), 'BY7-b2-un', split=30, end=35, fake=True)
    b3 = Member(port(), 'BY7-b3', split=35, fake=True); ms = [[b1], [ld, mt, un], [b3]]
    rl = Relay(ld.port, 'BY7', fine=True); routes_put(rf, [(ld.key, rl.port)])
    p_, o = chain_head_bg('BY7', [[m.port for m in g] for g in ms], env=ring_env(MT_BLOCK_LINE_LEAD='1', MT_BLOCK_WANT='3', MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never'))
    t = wait_step(o, 30, 300); a_ = rl.cmd('delay 80') if t is not None else 'not delayed'
    rc = bg_wait(p_); r = cparse(o)
    tk = take_lines(r, 2); rg = [e for e in all_lines(r, 'leads this block') if e.startswith('RING step')]; sl = all_lines(r, 'SLOW b2 step')
    to_mt = [e for e in tk + rg if '(port %d) leads' % mt.port in e]; to_un = [e for e in tk + rg if '(port %d) leads' % un.port in e]
    result('BY7', rc == 0 and r['text'] == ref and bool(sl or tk) and not to_mt,
           'exit %s; text %s; relay "%s"; SLOW lines of block 2 %d: %s; TAKE lines %d, RING lead lines %d; to the metered follower %d (none wanted): %s; to the unmetered third %d: %s' % (
               rc, same(r, ref), a_[:24], len(sl), (sl or ['none'])[0][:110], len(tk), len(rg), len(to_mt), (to_mt or ['none'])[0][:110], len(to_un), (to_un or ['none'])[0][:110]))
    rl.kill(); stop(*[m for g in ms for m in g])
if want('BY7'): by7_case()
if want('NA4'): na4_case()

# ---- round 514 (mt-block v2.181)
def sp1_case():   # G.33 (c), directory-spec 10.14: speeds.txt in the cards folder: a line a member measured, by its card's key
    d = cards_dir('SP1'); a = Member(port(), 'SP1-a', card_env(d, 'a'), fake=True); b = Member(port(), 'SP1-b', card_env(d, 'b'), fake=True)
    t_c = wait_for(lambda: len([n for n in os.listdir(d) if n.endswith('.card')]) == 2, 30)
    rc, o = head('SP1', [a.port], 256, env=fk_env(MT_BLOCK_TEST_SPEEDS_MS='500', **card_head_env(d)))
    sp = os.path.join(d, 'speeds.txt'); txt = open(sp, encoding='utf-8').read() if os.path.exists(sp) else ''
    ls = [l.split() for l in txt.splitlines() if l and not l.startswith('#')]; now = time.time()
    good = {l[0] for l in ls if len(l) == 6 and l[1] == a.block and int(l[2]) == a.split and int(l[3]) == a.last and 0 < float(l[4]) < 60000 and abs(int(l[5]) - now) < 900}
    stop(a, b)
    result('SP1', t_c is not None and rc == 0 and a.key in good and b.key in good and len(ls) == 2 and not os.path.exists(sp + '.tmp'),
           'cards %s; exit %s; speeds.txt %d lines, the two members\' keys with their block and a time %s; a .tmp left %s' % (t_c is not None, rc, len(ls), sorted(k[:8] for k in good), os.path.exists(sp + '.tmp')))
def msu3_case():   # B.56 (c), directory-spec 12.4: a block takes the worst of its units' own states, not the line's
    ue, mh = d148_units('MSU3'); sf = os.path.join(OUT, 'MSU3-models.status'); now = int(time.time())
    open(sf, 'w').write(json.dumps({'model': mh, 'state': 'NOT_AVAILABLE', 'since': now - 30, 'last_available': now - 600,
                                    'blocks': [[25, 29, 3, 2, 2, 2, 0], [30, 34, 2, 1, 1, 1, 0], [35, 39, 2, 1, 1, 1, 0], [40, 44, 1, 0, 0, 0, 0]],
                                    'states': ['AVAILABLE', 'AVAILABLE', 'SLOW', 'NOT_AVAILABLE']}) + '\n')
    a = Member(port(), 'MSU3-A', dict(ue), split=25, end=35, fake=True); dm = Member(port(), 'MSU3-D', dict(ue), split=35, fake=True)
    rc, o = chain_head('MSU3', [[a.port], [dm.port]], cuts='35', n_gen=32, env=fk_env(MT_BLOCK_MODELS_STATUS=sf, **ue)); lg = tl_log(o)
    stop(a, dm)
    line = [l for l in lg.splitlines() if l.startswith('MODELS: models.status says')]
    ok = bool(line) and 'says SLOW' in line[0] and 'layers 25-34 AVAILABLE' in line[0] and 'layers 35-39 SLOW' in line[0]
    result('MSU3', rc == 0 and ok, 'exit %s (0 wanted; v2.180: 6); its MODELS line %s' % (rc, line[0][:120] if line else 'NONE'))
def ch6e_case():   # chain-spec 28 (3), CH-I106: CH6's outvote evidence names the block, its layers and the member's key
    tf = os.path.join(OUT, 'CH6e.trust')
    for x in (tf, tf + '.evidence.jsonl'):
        if os.path.exists(x): os.replace(x, x + '.old')
    b2 = [Member(port(), 'CH6e-b2-%d' % i, {'MT_BLOCK_CHEAT': 'skip:20'} if i == 0 else {}, split=30, end=35, fake=True) for i in range(3)]
    ms = [[Member(port(), 'CH6e-b1-0', split=25, end=30, fake=True)], b2, [Member(port(), 'CH6e-b3-0', split=35, fake=True)]]
    rc, o = chain_head('CH6e', [[m.port for m in g] for g in ms], env=fk_env(MT_BLOCK_TRUST=tf, MT_BLOCK_WANT='3', MT_BLOCK_MAX='3'))
    lines = []
    if os.path.exists(tf + '.evidence.jsonl'):
        for l in open(tf + '.evidence.jsonl', encoding='utf-8', errors='replace'):
            try: lines.append(json.loads(l))
            except Exception: pass
    mine = [e for e in lines if e.get('key') == b2[0].key]
    ok = bool(mine) and mine[0].get('block') == b2[0].block and mine[0].get('first') == 30 and mine[0].get('last') == 34 and len(mine[0].get('block', '')) == 32
    stop(*[m for g in ms for m in g])
    result('CH6e', rc == 0 and ok, 'exit %s; evidence lines %d; the lead\'s: block %s first %s last %s key %s' % (rc, len(lines), (mine[0].get('block', '')[:8] if mine else '-'), mine[0].get('first') if mine else '-', mine[0].get('last') if mine else '-', bool(mine)))
def un5e_case():   # chain-spec 26.13 restated (round 513), CH-I107: a device's two members (one key file) serve two blocks of one head
    ref = ch_ref(); ue, mh = d148_units('UN5e'); d = cards_dir('UN5e'); kf = key_file('UN5e-dev')
    ms = [Member(port(), 'UN5e-b%d' % (b + 1), dict(ue), split=lo, end=hi, fake=True) for b, (lo, hi) in enumerate(CH_BLOCKS)]
    c1 = Member(port(), 'UN5e-C1', card_env(d, 'UN5e-C1', MT_BLOCK_KEY_FILE=kf, **ue), split=25, end=30, fake=True)
    c2 = Member(port(), 'UN5e-C2', card_env(d, 'UN5e-C2', MT_BLOCK_KEY_FILE=kf, **ue), split=30, fake=True)
    cards = wait_for(lambda: all(os.path.exists(os.path.join(d, 'UN5e-C%d.card' % i)) for i in (1, 2)), 60) is not None
    rc, o = chain_head('UN5e', [[m.port] for m in ms], env=fk_env(**card_head_env(d, **ue))); r = cparse(o)
    j1 = len([l for l in m_log(c1).splitlines() if l.startswith('JOIN session')]); j2 = len([l for l in m_log(c2).splitlines() if l.startswith('JOIN session')])
    refused = [l for l in head_lines(o, 'is block') if ':%d is block' % c2.port in l and 'one member in one block of a head' in l]
    stop(c1, c2, *ms)
    result('UN5e', cards and c1.key == c2.key and c1.key != '' and rc == 0 and j1 == 1 and j2 == 1 and r['text'] == ref,
           'cards %s; one key %s; exit %s; C1 joined %d, C2 joined %d (v2.180: 0, refused %d lines); text %s' % (cards, c1.key == c2.key, rc, j1, j2, len(refused), same(r, ref)))
if want('SP1'): sp1_case()
if want('MSU3'): msu3_case()
if want('CH6e'): ch6e_case()
if want('UN5e'): un5e_case()

# ---- round 516 (mt-block v2.182): the offer's dials (member-offer-spec 20.2-20.4)
def dial_wp(m, ram):   # its OFFER line's weights and place for a RAM dial (MB, as said) -> (w, p) or None
    mm = re.search(r'OFFER: RAM %d MB: \d+ places \(its weights (\d+) MB, a place (\d+) MB\)' % ram, m_log(m))
    return (int(mm.group(1)), int(mm.group(2))) if mm else None
def dial_start_wp(m):   # round 516's mend: its weights' RAM share and its MB a place from its start lines (MB) -> (w, p) or None
    lg = m_log(m); a = re.search(r'MEMBER memory \(RAM\): its share ([0-9.]+) GB', lg); b = re.search(r'PLACES \d+: \d+ positions a place, (\d+) MB a place', lg)
    return (float(a.group(1)) * 1024.0, float(b.group(1))) if a and b else None
def o8_case():   # 20.2, OFF-I9: ram_mb at W + 2.5 p: 2 places
    fm = offer_file('O8-m', places=4); m = Member(port(), 'O8-m', {'MT_BLOCK_OFFER': fm}); wp = dial_start_wp(m)
    ram = int(wp[0] + 2.5 * wp[1]) if wp and wp[1] > 0 else 0
    if ram: offer_file('O8-m', seq=3, places=4, ram_mb=ram)
    two = wait_for(lambda: ('OFFER: RAM %d MB: 2 places' % ram) in m_log(m), 8) if ram else None
    time.sleep(1.0); fr = who_free(m)
    rc, o = head('O8', [m.port], 64); r = parse(o)
    stop(m)
    result('O8', wp is not None and two is not None and fr == 2 and rc == 0 and r['text'] == REF64,
           'its weights and place %s; ram_mb %d: 2 places said %s; free %s; exit %s; text %s' % (wp, ram, two is not None, fr, rc, same(r, REF64)))
def o10_case():   # 20.2: ram_mb under W + p: no place, the member up
    fm = offer_file('O10-m', places=4); m = Member(port(), 'O10-m', {'MT_BLOCK_OFFER': fm}); wp = dial_start_wp(m)
    ram = int(wp[0] + 0.5 * wp[1]) if wp and wp[1] > 0 else 0
    if ram: offer_file('O10-m', seq=3, places=4, ram_mb=ram)
    none = wait_for(lambda: ('OFFER: RAM %d MB holds no place' % ram) in m_log(m), 8) if ram else None
    time.sleep(1.0); fr = who_free(m); up = m.p.poll() is None
    stop(m)
    result('O10', wp is not None and none is not None and fr == 0 and up, 'ram_mb %d: no place said %s; free %s; still up %s' % (ram, none is not None, fr, up))
def o11_case():   # 20.3, OFF-I11: roles without block: no place
    fm = offer_file('O11-m', places=4); m = Member(port(), 'O11-m', {'MT_BLOCK_OFFER': fm})
    offer_file('O11-m', seq=2, places=4, roles='relay,verifier')
    said = wait_for(lambda: 'OFFER: roles relay,verifier: no block role: no place' in m_log(m), 8)
    time.sleep(1.0); fr = who_free(m)
    stop(m)
    result('O11', said is not None and fr == 0, 'said %s; free %s' % (said is not None, fr))
def o12_case():   # 20.4: threads 1, then 2, live; each answer REF64; the median steps written down
    fm = offer_file('O12-m', places=4); m = Member(port(), 'O12-m', {'MT_BLOCK_OFFER': fm})
    offer_file('O12-m', seq=2, places=4, threads=1); t1 = wait_for(lambda: 'OFFER: threads 1 (member-offer-spec 20.4)' in m_log(m), 8)
    rc1, o1 = head('O12-1', [m.port], 64); r1 = parse(o1)
    offer_file('O12-m', seq=3, places=4, threads=2); t2 = wait_for(lambda: 'OFFER: threads 2 (member-offer-spec 20.4)' in m_log(m), 8)
    rc2, o2 = head('O12-2', [m.port], 64); r2 = parse(o2)
    stop(m)
    result('O12', t1 is not None and t2 is not None and rc1 == 0 and rc2 == 0 and r1['text'] == REF64 and r2['text'] == REF64,
           'threads 1 said %s, median step %.1f ms; threads 2 said %s, median step %.1f ms (written down); texts %s, %s' % (t1 is not None, steps_long(r1)[1], t2 is not None, steps_long(r2)[1], same(r1, REF64), same(r2, REF64)))
if want('O8'): o8_case()
if want('O10'): o10_case()
if want('O11'): o11_case()
if want('O12'): o12_case()

# ---- round 517 (mt-block v2.183): long conversations, stage 1 (chain-spec 27.3-27.5)
LN_TURNS = ('Now say it again in one short sentence.', 'Give one example.', 'Why does that matter?', 'Say it for a child.', 'Sum it up in five words.')
def ln_run(tag, ctx_head, place='4096', n_gen=600, envs=None):
    ms = ch_members(tag, envs=envs if envs is not None else {(b, 0): {'MT_BLOCK_PLACE_CTX': place} for b in range(len(CH_BLOCKS))}); tf = os.path.join(OUT, tag + '-turns.txt')
    open(tf, 'w', encoding='utf-8', newline='\n').write(''.join('"%s"\n' % t for t in LN_TURNS))
    rc, o = chain_head(tag, [[m.port for m in g] for g in ms], n_gen=n_gen, env=fk_env(MT_BLOCK_TURNS_FILE=tf, MT_BLOCK_CTX=ctx_head)); r = cparse(o)
    return ms, rc, o, r
def ln1_case(tag='LN1', ctx_head='4096'):
    ms, rc, o, r = ln_run(tag, ctx_head)
    sh = [e for e in sh_lines(o, 'SHORTENED: ') if 'positions dropped' in e]; tl = sh_lines(o, 'TURN '); ends = [e for e in r['events'] if e.startswith('END')]
    places = [re.search(r'PLACES \d+: (\d+) positions a place', m_log(m)) for g in ms for m in g]; pp = sorted({int(x.group(1)) for x in places if x})
    stop(*[m for g in ms for m in g])
    if tag == 'LN1': result('LN1', rc == 0 and not sh and len(tl) == 5 and not ends and pp == [4096], 'exit %s; cuts %d (none wanted); TURN lines %d; END %s; the members\' places %s' % (rc, len(sh), len(tl), ends[:1], pp))
    else: result('LN1b', rc == 0 and bool(sh) and len(tl) == 5 and not ends, 'exit %s; cuts %d (some wanted at 2,048); TURN lines %d; END %s' % (rc, len(sh), len(tl), ends[:1]))
def ln2_case():
    envs = {(0, 0): {'MT_BLOCK_PLACE_CTX': '4096'}, (1, 0): {}, (2, 0): {'MT_BLOCK_PLACE_CTX': '4096'}}   # block 2's member: 2,048 a place
    ms, rc, o, r = ln_run('LN2', '4096', n_gen=32, envs=envs)
    b2 = ms[1][0]; lg = m_log(b2)
    refused = 'JOIN refused: the conversation\'s 4096 positions over this member\'s 2048 a place' in lg; joins = [l for l in lg.splitlines() if l.startswith('JOIN session')]
    ends = [e for e in r['events'] if e.startswith('END')] + [l for l in tl_log(o).splitlines() if l.startswith('END')]
    stop(*[m for g in ms for m in g])
    result('LN2', refused and not joins and bool(ends), 'block 2\'s member refused the join by its positions %s; its JOIN lines %d; the head\'s END %s' % (refused, len(joins), (ends or ['NONE'])[0][:80]))
def ln4_case():
    ms = ch_members('LN4'); outs = []
    for tag, env in (('LN4-a', {'MT_BLOCK_CTX': '4100'}), ('LN4-b', {'MT_BLOCK_CTX': '4096', 'MT_BLOCK_RING': '1'}), ('LN4-c', {'MT_BLOCK_CTX': '2000'})):
        rc, o = chain_head(tag, [[m.port for m in g] for g in ms], n_gen=16, env=fk_env(**env)); err = open(o + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(o + '.err') else ''
        outs.append((rc, err))
    stop(*[m for g in ms for m in g])
    ok = outs[0][0] == 1 and 'CTX: 4100 positions: not a multiple of 256' in outs[0][1] and outs[1][0] == 1 and 'in the ring' in outs[1][1] and outs[2][0] == 0
    result('LN4', ok, '4,100: exit %s %s; 4,096 in the ring: exit %s %s; 2,000: exit %s' % (outs[0][0], 'CTX line' if 'CTX: 4100' in outs[0][1] else 'NO LINE', outs[1][0], 'CTX line' if 'in the ring' in outs[1][1] else 'NO LINE', outs[2][0]))
def ln4m_case():
    m = Member(port(), 'LN4m', {'MT_BLOCK_PLACE_CTX': '1000'}, split=25, end=30, fake=True); time.sleep(1.0)
    err = open(m.out + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(m.out + '.err') else ''; up = m.p.poll() is None
    stop(m)
    result('LN4m', not up and not m.ready and 'positions a place: a multiple of 256 from 2,048' in err, 'started %s; ready %s; its line %s' % (up, m.ready, 'said' if 'a multiple of 256 from 2,048' in err else 'NOT said'))
if want('LN1'): ln1_case()
if want('LN1b'): ln1_case('LN1b', '2048')
if want('LN2'): ln2_case()
if want('LN4'): ln4_case()
if want('LN4m'): ln4m_case()

# round 970 (chain-spec 27.7; open item G.31): written, NOT RUN. SH2's run (700 words at MT_BLOCK_CTX=512, the journal): after each cut's last
# SHORTENED line one "REPLAY: P positions through B blocks, M MB a hop (chain-spec 27.7)" with P that line's kept positions and B the
# chain's blocks; the text SH2's (the line moves nothing); then a resume on the finished journal says the line once more. Premises read
# in the code, not seen: a finished journal with cuts resumes to the same text (SH2b resumes a killed one), and the fake members' width
# gives a whole number of MB
def ln13_case():
    if 'SH2' not in SH_TEXT: sh2_case()
    ref = SH_TEXT.get('SH2'); ms = ch_members('LN13'); jf = os.path.join(OUT, 'LN13.journal')
    if os.path.exists(jf): os.replace(jf, jf + '.old')
    groups = [[m.port for m in g] for g in ms]
    rc, o = chain_head('LN13', groups, n_gen=700, env=fk_env(MT_BLOCK_CTX='512', MT_BLOCK_JOURNAL=jf)); r = cparse(o)
    pat = re.compile(r'REPLAY: (\d+) positions through (\d+) blocks, (\d+) MB a hop \(chain-spec 27\.7\)')
    cuts = [e for e in sh_lines(o, 'SHORTENED: ') if 'members in new sessions' in e]
    kept = [int(x.group(1)) for x in (re.search(r'is its (\d+) positions', e) for e in cuts) if x]
    rl = [pat.search(e) for e in sh_lines(o, 'REPLAY: ') if '(chain-spec 27.7)' in e]
    shaped = bool(rl) and all(rl) and all(int(x.group(2)) == len(ms) for x in rl) and [int(x.group(1)) for x in rl] == kept
    rc2, o2 = chain_head('LN13-r', groups, n_gen=700, env=fk_env(MT_BLOCK_CTX='512', MT_BLOCK_JOURNAL=jf, MT_BLOCK_RESUME='1')); r2 = cparse(o2)
    rl2 = [e for e in sh_lines(o2, 'REPLAY: ') if pat.search(e)]
    result('LN13', rc == 0 and bool(cuts) and shaped and bool(ref) and r['text'] == ref and rc2 == 0 and bool(rl2) and r2['text'] == ref,
           'exit %s; %d cuts, %d REPLAY lines (%s), their positions the cuts\' kept ones and their blocks %d: %s; text %s; the resume: exit %s, %s, text %s' % (
               rc, len(cuts), len(rl), (sh_lines(o, 'REPLAY: ') or ['NONE'])[0][:80], len(ms), shaped, 'SH2\'s' if ref and r['text'] == ref else 'DIFFERS (or no SH2 text)',
               rc2, (rl2 or ['NO REPLAY LINE'])[0][:80], 'SH2\'s' if ref and r2['text'] == ref else 'DIFFERS'))
    stop(*[m for g in ms for m in g])
if want('LN13'): ln13_case()

# round 970 (capacity-spec 3b A9; directory-spec 10.16; open item G.20 (a)): written, NOT RUN. U3's two runs with the node's file of
# the keys' ages in place of the test switch: a file with its first line alone (every key new: the second newcomer refused BUSY,
# "newcomers"), then the six head keys first seen eight days ago (the second taken). The member says its A9 line once. No head key in
# any file the member wrote (KEY-I3: the ages file is the test's, standing for the node's). Premise read, not seen: hk_hello's head
# key is ed25519.public_key(its seed), as U3's leak check takes it
def nc3_run(tag, body):   # as u3_run, the ages from a file -> (held types, the fifth's type, the second's type, code, text, the member's log)
    kf = key_file(tag); af = os.path.join(OUT, tag + '.ages'); open(af, 'w', newline='\n').write(body)
    m = Member(port(), tag, dict(HOLD_ENV, MT_BLOCK_KEY_FILE=kf, MT_BLOCK_NEWCOMERS='1', MT_BLOCK_KEY_AGES=af))
    held = [hk_hello(m, bytes([0x60 + i]) * 32, inst='NC3h%02d' % i) for i in range(4)]
    s5, t5, j5, _, n5 = hk_hello(m, bytes([0x70]) * 32, inst='NC3x00'); s5.close()   # a fifth: NO_ROOM: under load from now on
    for x in held[1:]: x[0].close()
    time.sleep(2.0)
    sn, tn, jn, _, nn = hk_hello(m, bytes([0x71]) * 32, inst='NC3n00')
    for x in (held[0], (sn,)):
        try: x[0].close()
        except Exception: pass
    lg = m_log(m); stop(m)
    return [x[1] for x in held], t5, tn, nn, str(jn), lg
def nc3_case():
    today = int(time.time() // 86400); keys_hex = [ed25519.public_key(bytes([b]) * 32).hex() for b in list(range(0x60, 0x64)) + [0x70, 0x71]]
    h1, t5, tn, nn, jn, lg1 = nc3_run('NC3-new', 'DNAG1 %d\n' % today)
    h2, t5b, to, no, jo, lg2 = nc3_run('NC3-old', 'DNAG1 %d\n' % today + ''.join('%s %d %d 9\n' % (k, today - 8, today) for k in sorted(keys_hex)))
    h3, t5c, tb, nb3, jb, lg3 = nc3_run('NC3-bad', ''.join('%s %d %d 9\n' % (k, today - 8, today) for k in sorted(keys_hex)))   # no DNAG1 line: nothing taken, every key new
    said = [("A9: a key's age is read from the directory's record" in lg1 and '0 keys' in lg1), ('6 keys' in lg2), ('does not begin with DNAG1' in lg3)]
    result('NC3', h1 == [2, 2, 2, 2] and t5 == 5 and tn == 5 and nn == 8 and 'newcomers' in jn and h2 == [2, 2, 2, 2] and t5b == 5 and to == 2 and tb == 5 and all(said),
           'a file with no key: four held %s, the fifth type %s, a second newcomer: type %s code %s "%s"; the keys eight days old: held %s, the second: type %s; a file with no first line: the second type %s; the A9 lines %s' % (
               h1, t5, tn, nn, jn[:60], h2, to, tb, said))
if want('NC3'): nc3_case()

# round 970 (directory-spec 3a.10; open item B.46 (b)): written, NOT RUN. DC8's member at kind 2, d 3, and two heads one after the
# other with MT_BLOCK_PROVEN_FILE: the first finds no file, checks the proof and leaves one line "KEYHEX 2 3"; the second reads one
# key and leaves the file as it was; both join the member and write the reference text. Premises read, not seen: the head's
# PROVEN line goes to its stderr file (the log's name + '.err'), and a member's .key is its key's 64 hex
if want('PV1'):
    d = cards_dir('PV1'); kf = key_file('PV1-b'); pf = os.path.join(OUT, 'PV1.proven'); a = Member(port(), 'PV1-a')
    if os.path.exists(pf): os.replace(pf, pf + '.old')
    b = Member(port(), 'PV1-b', card_env(d, 'b', MT_BLOCK_CARD_D='3', MT_BLOCK_CARD_KIND='2', MT_BLOCK_KEY_FILE=kf))
    wait_for(lambda: 'waits for this key' in open(b.out).read(), 30)
    pr = subprocess.run([CARD, 'proof2', kf, '3'], capture_output=True, text=True, timeout=600).stdout
    m = re.search(r'nonce ([0-9a-f]{16}) d (\d+) kind 2', pr)
    if m: open(kf + '.proof2', 'w').write('%s %s 2\n' % (m.group(1), m.group(2)))
    t_c = wait_for(lambda: os.path.exists(os.path.join(d, 'b.card')), 60)
    env = card_head_env(d, MT_BLOCK_CARD_DMIN='3', MT_BLOCK_CARD_KIND='2', MT_BLOCK_PROVEN_FILE=pf)
    def pv_lines(): return open(pf, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(pf) else []
    def pv_err(o): return open(o + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(o + '.err') else ''
    rc1, o1 = head('PV1-1', [a.port], 128, env=env); r1 = parse(o1); l1 = pv_lines()
    rc2, o2 = head('PV1-2', [a.port], 128, env=env); r2 = parse(o2); l2 = pv_lines()
    j1 = [e for e in follower_joins(r1) if 'port %d' % b.port in e]; j2 = [e for e in follower_joins(r2) if 'port %d' % b.port in e]
    e1 = pv_err(o1); e2 = pv_err(o2)
    result('PV1', bool(m) and t_c is not None and rc1 == 0 and rc2 == 0 and l1 == ['%s 2 3' % b.key] and l2 == l1 and '0 keys read (no file yet)' in e1 and '1 keys read,' in e2 and bool(j1) and bool(j2)
           and r1['text'] == REF128 and r2['text'] == REF128,
           'proof2 %s; its card %s; the first head: exit %s, the file %s, said "%s", joined %s, text %s; the second: exit %s, the file %s, said "%s", joined %s, text %s' % (
               'made' if m else 'NOT MADE', 'written' if t_c is not None else 'NOT WRITTEN', rc1, [x[:20] + '..' + x[64:] for x in l1] or 'EMPTY', ([x for x in e1.splitlines() if x.startswith('PROVEN')] or ['NO PROVEN LINE'])[0][:70], bool(j1), same(r1, REF128),
               rc2, 'the same' if l2 == l1 else 'CHANGED (%d lines)' % len(l2), ([x for x in e2.splitlines() if x.startswith('PROVEN')] or ['NO PROVEN LINE'])[0][:70], bool(j2), same(r2, REF128)))
    stop(a, b)

# --- round 975 (WRITTEN, NOT RUN YET): T4 and LN15
def t4_case():   # R8, TIER-I10 (tiers-fairness-spec 8 (4b); round 498's rule): a fast request, two candidates known by their cards alone, equal but for one's route through a relay.
    # 6 conversations: the direct one alone is joined. Then the direct one's four places held: the relayed one is joined (a hop's last resort; R0: one with no free place comes after
    # every one with room). Premises read in the code and not seen in a run: a candidate known only by its card has a measure before the order (R5 drops one whose measure is unknown:
    # the line "no member of tier fast can serve" would then say so, and the case fails on its premise, not on R8); the cards outlive seven short conversations (ttl 300 s)
    tf = tier_table('T4'); d = cards_dir('T4'); ka = key_file('T4-a'); kb = key_file('T4-b')
    L = Member(port(), 'T4-L'); a = Member(port(), 'T4-a', dict(HOLD_ENV, MT_BLOCK_KEY_FILE=ka)); b = Member(port(), 'T4-b', {'MT_BLOCK_KEY_FILE': kb})
    made = card_tool(ka, os.path.join(d, 'a.card'), 8, a) == 0 and card_tool(kb, os.path.join(d, 'b.card'), 8, b) == 0
    route_put(d, 'a', a.port, '10.77', False); route_put(d, 'b', b.port, '10.78', True)
    env = card_head_env(d, MT_BLOCK_WANT='2', MT_BLOCK_TIER='fast', MT_BLOCK_TIERS=tf, MT_BLOCK_CHECK='never', MT_BLOCK_PROMOTE='0')
    da = db = bad = 0; none = []
    for i in range(6):
        rc, o = head('T4-%d' % i, [L.port], 16, env=env); r = parse(o); jp = joined_ports(r); da += jp.count(a.port); db += jp.count(b.port); bad += 1 if rc != 0 else 0
        none += [e for e in r['events'] if 'no member of tier fast can serve' in e]
    free4 = wait_for(lambda: who_free(a) == 4, 20); hx = Holder(a, 4, 'T4h')
    rc, o = head('T4-full', [L.port], 16, env=env); r = parse(o); held = len(hx.socks); hx.close(); jp = joined_ports(r)
    result('T4', made and bad == 0 and da == 6 and db == 0 and not none and free4 is not None and held == 4 and jp.count(b.port) >= 1 and jp.count(a.port) == 0 and rc == 0,
           'cards made %s; in 6 conversations the direct one joined %d times (6 wanted), the relayed one %d (0 wanted), failed runs %d, "no member of tier" lines %d; the direct one held full (%d of 4 places): the relayed one joined %d (1 or more wanted), the direct one %d; exit %s' % (
               made, da, db, bad, len(none), held, jp.count(b.port), jp.count(a.port), rc))
    stop(L, a, b)
if want('T4'): t4_case()

def ln15_case():   # chain-spec 27.10, LN-I15: three blocks, the kept input spilled (a share of a few hundred bytes a block, a folder); past step 20 every byte the spill file holds is
    # changed; block 2's two members killed at step 40: PAUSED; a new member of block 2 is joined and cannot be fed ("does not read from the spill"); the pause then lets the other
    # blocks' sessions go AT ONCE (never the line "let go after ... MT_BLOCK_PAUSE_KEEP_S"); a second new member starts the chain replay; the text is the chain's reference.
    # Premises read and not seen: the head's first read of the file comes after the change (it only wrote before); a member released for the unread input may be barred a while,
    # which is why a second new member is started; the text after a chain replay is the reference's (NA1's own premise without a let-go). VOID, not failed, when the file was not
    # changed before step 40 or the first new member was fed all the same
    tag = 'LN15'; ref = ch_ref(); cd = cards_dir(tag); b1, b2, b3 = na_members(tag, cd); sd = os.path.join(OUT, tag + '-spill'); os.makedirs(sd, exist_ok=True)
    for n in os.listdir(sd): os.replace(os.path.join(sd, n), os.path.join(OUT, tag + '-old-' + n))
    hv = card_head_env(cd, MT_BLOCK_CHECK='never', MT_BLOCK_PAUSE_MAX_S='180', MT_BLOCK_INLOG_MB='0.001', MT_BLOCK_INLOG_DIR=sd)
    p_, o = chain_head_bg(tag, [[b1.port], [m.port for m in b2], [b3.port]], env=fk_env(**hv), faults='%d@40,%d@40' % (b2[0].p.pid, b2[1].p.pid))
    st = {'done': False, 'n': 0}
    def spoil():
        if wait_for(lambda: bool(head_lines(o, 'STEPTIME 20 ')), 300) is None: return
        for f in [x for x in os.listdir(sd) if x.startswith('inlog-') and x.endswith('.sp')]:
            try:
                with open(os.path.join(sd, f), 'r+b') as fh:
                    bts = fh.read(); fh.seek(0); fh.write(bytes(x ^ 0x55 for x in bts)); st['n'] += len(bts)
                st['done'] = True
            except OSError: pass
    th = threading.Thread(target=spoil, daemon=True); th.start()
    nw1 = nw2 = None; t_unread = t_let = None
    if wait_for(lambda: bool(head_lines(o, 'PAUSED: no member for layers 30-34')), 300) is not None:
        nw1, _ = na_new(tag, cd)
        t_unread = wait_for(lambda: bool(head_lines(o, 'does not read from the spill')), 60)
        t_let = wait_for(lambda: bool(head_lines(o, 'sessions let go at once')), 30)
        if t_let is not None: nw2, _ = na_new(tag + '2', cd)
    rc = bg_wait(p_); r = cparse(o)
    late = head_lines(o, 'sessions let go after'); rp = head_lines(o, 'REPLAY step'); fed = [e for e in head_lines(o, 'has caught up') if nw1 and '(port %d)' % nw1.port in e]
    if not st['done'] or (t_unread is None and fed):
        log('LN15   VOID  the spill file was not changed before the joiner was fed (changed %s, %d bytes; the first new member caught up: %s): run it again' % (st['done'], st['n'], bool(fed)))
    else:
        into = [float(mm.group(1)) for e in head_lines(o, 'sessions let go at once') for mm in [re.search(r'at once \(([0-9.]+) s into the pause\)', e)] if mm]
        result('LN15', rc == 0 and t_unread is not None and t_let is not None and not late and bool(rp) and r['text'] == ref,
               'exit %s; the file changed (%d bytes); "does not read" %s; the let-go at once %s (%s s into the pause), a let-go at KEEP_S %d (none wanted); REPLAY lines %d; text %s' % (
                   rc, st['n'], 'seen' if t_unread is not None else 'NEVER', 'seen' if t_let is not None else 'NEVER', into[:1], len(late), len(rp), same(r, ref)))
    stop(b1, *b2, b3, nw1, nw2)
if want('LN15'): ln15_case()

# --- round 981 (block-layer-spec 8l.14; directory-spec 3b.13b): the evidence file this device's node carries (X10v; WRITTEN, NOT RUN).
# For the form with the pay path: in the other form MT_BLOCK_ECONOMY is never on and the case fails by its first run, saying so
def ev_files(d):   # the files under a work folder's evidence/ -> [(its epoch folder's name, its name, its bytes)]
    out = []
    for root, _, fs in os.walk(os.path.join(d, 'evidence')):
        for f in sorted(fs): out.append((os.path.basename(root), f, open(os.path.join(root, f), 'rb').read()))
    return out
def ev_file_py(ep, name, b):   # 8l.14's table, read here: "DNXV1" | epoch u32 | form u8 0 | len u16 | the DNEX4 | BLAKE2b-256 -> (the record or None, what)
    if len(b) < 12 + 5 + 32 or b[:5] != b'DNXV1': return None, 'not a DNXV1'
    if hashlib.blake2b(b[:-32], digest_size=32).digest() != b[-32:]: return None, 'its hash does not hold'
    e, = struct.unpack_from('<I', b, 5); ln, = struct.unpack_from('<H', b, 10); rec = b[12:12 + ln]
    if str(e) != ep: return None, 'epoch %d in a folder named %s' % (e, ep)
    if b[9] != 0 or len(b) != 12 + ln + 32 or rec[:5] != b'DNEX4': return None, 'its form, its length or its record\'s name'
    if name != hashlib.sha256(rec).digest()[:16].hex() + '.ev': return None, 'its name is not its record\'s'
    return rec, 'read'
def x10v_run(tag, econ, rules=True):   # X10's decoy (a noisy lead, two honest candidates), the three keys' networks in MT_BLOCK_NETS, a work folder
    ld = Member(port(), tag + '-lead', {'MT_BLOCK_CHEAT': 'noise:0.01'}); c = Member(port(), tag + '-c'); t3 = Member(port(), tag + '-t')
    cf = cands_file(tag, [(ld, 'n1'), (c, 'n2'), (t3, 'n3')]); tf = trust_file(tag); ef = tf + '.evidence.jsonl'
    d = os.path.join(OUT, tag + '-econ'); os.makedirs(d, exist_ok=True)
    if rules: open(os.path.join(d, 'rules.txt'), 'w', newline='\n').write('# written by run_suite.py (X10v)\nnet %s %s\n' % ('11' * 32, '22' * 32))
    kw = {'MT_BLOCK_NETS': nets_file(tag, {ld.key: 'n1', c.key: 'n2', t3.key: 'n3'})}
    if econ: kw.update({'MT_BLOCK_ECONOMY': '1', 'MT_BLOCK_ECONOMY_DIR': d})
    rc, o = head(tag, [ld.port], 64, env=exam_env(cf, tf, 1, **kw)); r = parse(o); stop(ld, c, t3)
    return {'rc': rc, 'raws': exev_lines(ef), 'files': ev_files(d), 'dir': d, 'lead': ld.key,
            'l2': [e for e in r['events'] if e.startswith('EXAM EVIDENCE') and 'its DNEX4 for this device\'s node' not in e], 'l4': [e for e in r['events'] if 'its DNEX4 for this device\'s node' in e]}
def x10v_case():
    k = x10v_run('X10v', True); u = x10v_run('X10v-unset', False); n = x10v_run('X10v-norules', True, rules=False)
    evs = [f for f in k['files'] if f[1].endswith('.ev')]; rec, what = ev_file_py(*evs[0]) if len(evs) == 1 else (None, '%d .ev files' % len(evs)); raw = k['raws'][0] if k['raws'] else b''
    f2 = exev_py(raw) if raw else {}; nv = len(f2.get('votes', []))
    # a DNEX4's end: ... | rows hash 32 | source 1 | the accuser's network 8 | the examinee's network 8 | signature 64 (8l.10)
    src = rec[-81] if rec else None; acc = rec[-80:-72] if rec else b''; exm = rec[-72:-64] if rec else b''
    ok = (k['rc'] == 0 and len(k['raws']) >= 1 and rec is not None and rec[5:37] == f2.get('accuser') and rec[37:69].hex() == k['lead'] and len(rec) == len(raw) + 8 * nv + 17 and len(rec) <= 65535
          and src == 3 and exm[:1] == b'\x01' and acc[:1] == b'\x00' and evs[0][0] == str(int(time.time()) // 86400) and not [f for f in k['files'] if f[1].endswith('.tmp')]
          and len(k['l4']) == 1 and 'its DNEX4 for this device\'s node: written: ' in k['l4'][0] and bool(k['l2'])
          and u['rc'] == 0 and len(u['raws']) >= 1 and not u['files'] and not os.path.isdir(os.path.join(u['dir'], 'evidence')) and not u['l4'] and bool(u['l2'])
          and n['rc'] == 0 and len(n['raws']) >= 1 and not n['files'] and len(n['l4']) == 1 and 'its DNEX4 for this device\'s node: not written: ' in n['l4'][0] and bool(n['l2']))
    result('X10v', ok, 'the economy on: exit %s, %d DNEX2, %d files under evidence/ (%s), its file %s; its record %s bytes against the DNEX2\'s %d and %d votes, its source %s, its examinee %s, the examinee\'s network\'s form %s, the accuser\'s %s; its line: %s; '
                       'the economy unset: exit %s, %d DNEX2, %d files, its DNEX4 lines %d; no rules.txt: exit %s, %d DNEX2, %d files, its line: %s' % (
        k['rc'], len(k['raws']), len(k['files']), [f[0] + '/' + f[1] for f in k['files']][:3], what, len(rec) if rec else None, len(raw), nv, src, 'the cheater' if rec and rec[37:69].hex() == k['lead'] else 'NOT the cheater',
        exm[:1].hex(), acc[:1].hex(), (k['l4'] or ['none (the form without the pay path never writes it)'])[0][:260], u['rc'], len(u['raws']), len(u['files']), len(u['l4']), n['rc'], len(n['raws']), len(n['files']), (n['l4'] or ['none'])[0][:200]))
if want('X10v'): x10v_case()

def zero_lines(m): return [ln for ln in open(m.out, encoding='utf-8', errors='replace').read().splitlines() if ln.startswith('ZERO')]
def zero_audit(ln): mm = re.search(r'audit (-?\d+) nonzero', ln); return int(mm.group(1)) if mm else None
def zero_cells(ln): mm = re.search(r': (\d+) cells zeroed', ln); return int(mm.group(1)) if mm else None
HEAD_CPU = {'MT_BLOCK_HEAD_NGL': '0', 'CUDA_VISIBLE_DEVICES': '-1'}   # round 296b: the heads' own layers on the CPU (a lab switch), the card the member's alone; round 348 (decision 194 (6)): and no card at all (at NGL 0 llama.cpp's op offload still reserved 2 x 1008 MiB of the card a head: two heads beside the card member filled it, the member gave way)
def zero_case(case, env, card=False):   # round 278 (privacy-spec 5.6): A 64 words and B 128 words at one member; A ends while B goes on
    z = Member(port(), case + '-m', dict(env, MT_BLOCK_ZERO_AUDIT='1'))
    ref64, ref128, n0 = REF64, REF128, 0
    if card:   # round 278's result (16 Nov): a card member is another kind than the reference's CPU member (its text differs, C.11): its own
        # reference first, 128 words alone at this member; A's 64 words are that text's start. And B first: on the card A's 64 words ended before B joined.
        head(case + '-r', [z.port], 128, env=HEAD_CPU); ref128 = parse(os.path.join(OUT, case + '-r.txt'))['text']; ref64 = None
        time.sleep(1.0); n0 = len([ln for ln in zero_lines(z) if '(its end)' in ln])
        pb, ob = head(case + '-b', [z.port], 128, wait=False, env=HEAD_CPU); time.sleep(0.5)
        pa, oa = head(case + '-a', [z.port], 64, wait=False, env=HEAD_CPU)
    else:
        pa, oa = head(case + '-a', [z.port], 64, wait=False); time.sleep(2)
        pb, ob = head(case + '-b', [z.port], 128, wait=False)
    pa.wait(600); time.sleep(1.0); at_a = zero_lines(z)
    pb.wait(900); time.sleep(1.0); at_b = zero_lines(z)
    ra, rb = parse(oa), parse(ob)
    faults = [ln for ln in at_b if 'FAULT' in ln]
    ends = [ln for ln in at_b if '(its end)' in ln][n0:]
    a_end = [ln for ln in at_a if '(its end)' in ln][n0:]
    a_same = (ra['text'] == ref64) if ref64 is not None else bool(ra['text'] and ref128 and ref128.startswith(ra['text'].rstrip('\n')))
    b_same = bool(ref128) and rb['text'] == ref128
    ok = (len(a_end) == 1 and zero_audit(a_end[0]) == 0 and (zero_cells(a_end[0]) or 0) > 0 and len(ends) == 2 and zero_audit(ends[1]) == 0 and
          '(no session open)' in ends[1] and not faults and a_same and b_same and (not card or '(no session open)' not in a_end[0]))
    gw = gave_way(z)   # G.13 (j): the member gave way to its owner (07.13): the run is void, its line the cause
    result(case, ok, 'A\'s end: %s; B\'s end: %s; faults %d; A %s, B %s (Z-I3%s)' % (a_end[0][8:] if a_end else 'NONE', ends[1][8:] if len(ends) > 1 else 'NONE', len(faults),
           'same' if a_same else 'DIFFERS', 'same' if b_same else 'DIFFERS', '; the reference this card member\'s own, alone' if card else ''), void_why=('the member gave way: "%s"' % gw) if gw else None)
    stop(z)

if want('Z1'):   # the member on the card (its caches in the card's memory)
    zero_case('Z1', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99'}, card=True)
if want('Z1c'):   # the member on the CPU (its caches in RAM)
    zero_case('Z1c', {})
if want('Z1p'):   # the member keeps a copy before each step (the pipeline, M250): the copies' cells and the rollbacks' too
    zero_case('Z1p', {'MT_BLOCK_INFLIGHT': '2'})

def zero_compute(ln):
    mm = re.search(r'compute (-?\d+) nonzero of (\d+) bytes', ln); return (int(mm.group(1)), int(mm.group(2))) if mm else None
def zero_backends(ln):   # round 278c: "ZERO backends before|after session N (why): card X nonzero of Y bytes; CPU X nonzero of Y bytes; L limited" -> (X, Y, X, Y, L)
    mm = re.search(r'card (-?\d+) nonzero of (\d+) bytes; CPU (-?\d+) nonzero of (\d+) bytes; (\d+) limited', ln)
    return tuple(int(x) for x in mm.groups()) if mm else None
def zero_w_check(w, z, zl, n0, card):   # round 278c (Z-I5): 'ours': the card's (card) or the CPU's scratch holds rows before each end (the control) and no byte after, nothing limited; 'release': the named limit, said once, no fault
    bef = [zero_backends(ln) for ln in zl if ln.startswith('ZERO backends before') and '(its end)' in ln][n0:]
    aft = [zero_backends(ln) for ln in zl if ln.startswith('ZERO backends after') and '(its end)' in ln][n0:]
    said = [ln for ln in open(z.out, encoding='utf-8', errors='replace').read().splitlines() if ln.startswith('LIMIT backends')]
    if w == 'release':
        ok = len(bef) == 2 and len(aft) == 2 and all(b and b[4] >= 1 for b in bef + aft) and len(said) == 1
        return ok, 'the release\'s libraries: %s limited, the limit said %d time(s) (1 wanted); ' % ([b[4] if b else None for b in bef + aft], len(said))
    i = 0 if card else 2
    ok = (len(bef) == 2 and len(aft) == 2 and all(b and b[i] > 0 and b[i + 1] > 0 and b[4] == 0 for b in bef) and
          all(a and a[0] == 0 and a[2] == 0 and a[i + 1] > 0 and a[4] == 0 for a in aft) and not said)
    return ok, 'the %s\'s scratch before the ends %s, after %s (nonzero, bytes); limited %s; ' % ('card' if card else 'CPU', [b[i:i + 2] if b else None for b in bef], [a[i:i + 2] if a else None for a in aft], [b[4] if b else None for b in bef + aft])
def zero_case_k(case, env, card=False, w=None):   # round 278b: zero_case's two sessions, and the compute buffers: rows in them before each end (the control), none after; round 278c (w): the backends' own scratch too
    z = Member(port(), case + '-m', dict(env, MT_BLOCK_ZERO_AUDIT='2'))
    ref64, ref128, n0 = REF64, REF128, 0
    if card:   # (plan 06.1's correction 2) a card member is another kind than the reference's CPU member (C.11, round 278's Z1): its own
        # 128-word reference first, heads on the CPU (HEAD_CPU, round 296b); then B first and A 0.5 s after, as zero_case does
        head(case + '-r', [z.port], 128, env=HEAD_CPU); ref128 = parse(os.path.join(OUT, case + '-r.txt'))['text']; ref64 = None
        time.sleep(1.0); n0 = len([ln for ln in zero_lines(z) if ln.startswith('ZERO session') and '(its end)' in ln])
        pb, ob = head(case + '-b', [z.port], 128, wait=False, env=HEAD_CPU); time.sleep(0.5)
        pa, oa = head(case + '-a', [z.port], 64, wait=False, env=HEAD_CPU)
    else:
        pa, oa = head(case + '-a', [z.port], 64, wait=False); time.sleep(2)
        pb, ob = head(case + '-b', [z.port], 128, wait=False)
    pa.wait(600); time.sleep(1.0); at_a = zero_lines(z)
    pb.wait(900); time.sleep(1.0); zl = zero_lines(z)
    ra, rb = parse(oa), parse(ob)
    ends = [ln for ln in zl if ln.startswith('ZERO session') and '(its end)' in ln][n0:]
    a_end = [ln for ln in at_a if ln.startswith('ZERO session') and '(its end)' in ln][n0:]
    bef = [zero_compute(ln) for ln in zl if ln.startswith('ZERO before') and '(its end)' in ln][n0:]   # one before and one after at every end
    aft = [zero_compute(ln) for ln in zl if ln.startswith('ZERO after') and '(its end)' in ln][n0:]
    faults = [ln for ln in zl if 'FAULT' in ln]
    a_same = (ra['text'] == ref64) if ref64 is not None else bool(ra['text'] and ref128 and ref128.startswith(ra['text'].rstrip('\n')))
    b_same = bool(ref128) and rb['text'] == ref128
    ok = (len(bef) == 2 and all(b and b[0] > 0 and b[1] > 0 for b in bef) and len(aft) == 2 and all(a and a[0] == 0 and a[1] > 0 for a in aft) and
          len(a_end) == 1 and (zero_cells(a_end[0]) or 0) > 0 and len(ends) == 2 and all(zero_audit(e) == 0 for e in ends) and
          '(no session open)' in ends[1] and not faults and a_same and b_same and (not card or '(no session open)' not in a_end[0]))
    wk, wmsg = zero_w_check(w, z, zl, n0, card) if w else (True, '')
    ok = ok and wk
    gw = gave_way(z)   # G.13 (j): the member gave way to its owner (07.13): the run is void, its line the cause
    result(case, ok, wmsg + 'compute before the ends %s, after %s (nonzero, bytes); audits %s; A\'s end %s; faults %d; A %s, B %s (Z-I3%s)' % (
        bef, aft, [zero_audit(e) for e in ends], 'while B open' if a_end and '(no session open)' not in a_end[0] else 'LAST or NONE', len(faults),
        'same' if a_same else 'DIFFERS', 'same' if b_same else 'DIFFERS', '; the reference this card member\'s own, alone' if card else ''), void_why=('the member gave way: "%s"' % gw) if gw else None)
    stop(z)

if want('Z1k'):    # round 278b: the member on the card (its compute buffers in the card's memory)
    zero_case_k('Z1k', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99'}, card=True)
if ONLY and 'Z1q' in ONLY and want('Z1q'):   # round 348 (decision 194 (6); a diagnostic, only when named): Z1's card member; its reference in Z1's old frame (heads at NGL 0, the card's op offload) and in its new one (HEAD_CPU), each by 07.1's forced check in the other frame
    zq = Member(port(), 'Z1q-m', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99'}); zq_old = {'MT_BLOCK_HEAD_NGL': '0'}
    zq_rn, zq_on = head('Z1q-new', [zq.port], 128, env=dict(HEAD_CPU, MT_BLOCK_TOKENS='1'))
    zq_ro, zq_oo = head('Z1q-old', [zq.port], 128, env=dict(zq_old, MT_BLOCK_TOKENS='1'))
    zq_tn, zq_to = pj_tokens(zq_on), pj_tokens(zq_oo)
    zq_d = next((i for i, (x, y) in enumerate(zip(zq_tn, zq_to)) if x != y), -1 if len(zq_tn) == len(zq_to) else min(len(zq_tn), len(zq_to)))
    zq_f1, zq_w1 = pj_forced('Z1q-new-in-old', zq_on, zq.port, extra=zq_old) if zq_rn == 0 else (False, 'not run')
    zq_f2, zq_w2 = pj_forced('Z1q-old-in-new', zq_oo, zq.port, extra=HEAD_CPU) if zq_ro == 0 else (False, 'not run')
    zq_gw = gave_way(zq)
    result('Z1q', zq_rn == 0 and zq_ro == 0 and zq_f1 and zq_f2, 'exits %s, %s; words %d and %d, the first different word %s; the new frame\'s text in the old frame: %s; the old frame\'s in the new: %s (a diagnostic)' % (
        zq_rn, zq_ro, len(zq_tn), len(zq_to), zq_d if zq_d >= 0 else 'none', zq_w1, zq_w2), void_why=('the member gave way: "%s"' % zq_gw) if zq_gw else None)
    stop(zq)
if want('Z1kc'):   # the member on the CPU (its compute buffers in RAM)
    zero_case_k('Z1kc', {})
if want('Z1kp'):   # the pipeline's copies (M250)
    zero_case_k('Z1kp', {'MT_BLOCK_INFLIGHT': '2'})
# round 278c (docs\zero-backends-design.md): each depends on the run folder's libraries, so each runs only when named:
# Z1w and Z1wc in the folder with DeepNile's ggml-cuda and ggml-cpu, Z1wl in a folder with the release's
if ONLY and 'Z1w' in ONLY and want('Z1w'):     # the member on the card: its pools and cuBLAS workspaces
    zero_case_k('Z1w', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99'}, card=True, w='ours')
if ONLY and 'Z1wc' in ONLY and want('Z1wc'):   # the member on the CPU: its work buffer
    zero_case_k('Z1wc', {}, w='ours')
if ONLY and 'Z1wl' in ONLY and want('Z1wl'):   # the control folder (the release's libraries). Decision 131 (10c): without the test switch its member exits 7 with its line and takes no session; with it, the old named limit
    zr = Member(port(), 'Z1wl-refuse', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99', 'MT_BLOCK_TEST_NOWIPE_OK': '0'})
    try: zr.p.wait(120)
    except Exception as zx_: log('Z1wl: %s' % zx_)
    zs_ = mlog(zr); zl_ = [ln for ln in zs_.splitlines() if ln.startswith('MEMBER refuses to serve: its backends cannot wipe (') and 'decision 131' in ln]
    result('Z1wl', zr.p.poll() == 7 and bool(zl_) and not zr.ready and 'JOIN session' not in zs_, 'exit %s; %s; ready %s; sessions %d' % (zr.p.poll(), (zl_ or ['NO REFUSAL LINE'])[0][:120], zr.ready, zs_.count('JOIN session')))
    stop(zr)
    zero_case_k('Z1wl-limit', {'MT_BLOCK_EXPERTS_CPU': '0', 'MT_BLOCK_NGL': '99', 'MT_BLOCK_TEST_NOWIPE_OK': '1'}, card=True, w='release')   # the switch: the named limit, said once; no fault; the texts as before

if want('Z2'):   # a session's rows are a known pattern: after its end no file the member wrote holds a 64-byte run of them
    z2 = Member(port(), 'Z2-m'); t0 = time.time() - 1
    rows = struct.pack('<%df' % (4 * z2.width), *[0.0123 + 1e-6 * ((i * 7919) % 100003) for i in range(4 * z2.width)])   # 4 rows, finite, none alike
    ok_step = False
    try:
        sk, t, j, _ = hello(z2, intent='join', inst='suitez200000000')
        if t == 2:
            sk.sendall(hdr2(3, 2, 0, 4, len(rows)) + rows)
            h = recv_n(sk, 24); _, ty, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); recv_n(sk, nb); ok_step = ty == 4
            sk.sendall(hdr2(6, 3)); time.sleep(1.0)
        sk.close()
    except Exception as ex: log('Z2: %s' % ex)
    time.sleep(1.5)
    sigs = [rows[k:k + 64] for k in range(0, len(rows) - 64, 4096)]
    scanned, hits = 0, []
    def changed_since(root, t):   # the files written under the member's working folder during the case (the models, git and downloads skipped)
        out = []
        for dp, dns, fs in os.walk(root):
            dns[:] = [d for d in dns if d not in ('models', '.git', 'downloads', 'llama.cpp', 'build-mt', 'build-mt-srv')]
            for f in fs:
                try:
                    if os.path.getmtime(os.path.join(dp, f)) >= t: out.append(os.path.join(dp, f))
                except OSError: pass
        return out
    files = [z2.out, z2.out + '.err'] + changed_since(os.getcwd(), t0)
    for f in sorted(set(files)):
        try: data = open(f, 'rb').read()
        except OSError: continue
        scanned += 1
        if any(sg in data for sg in sigs): hits.append(f)
    zl = zero_lines(z2)
    result('Z2', ok_step and not hits and scanned >= 2 and any('(its end)' in ln and 'audit 0 ' in ln for ln in zl),
           'the step answered %s; %d files scanned, %d hold the rows %s; %s' % (ok_step, scanned, len(hits), hits[:3], zl[-1][8:] if zl else 'no ZERO line'))
    stop(z2)

# --- plan 06.11 (docs\privacy-spec.md 5.2b, 5.4; Z-I6, Z-I7): the head zeroes its copies, a member locks its session vectors
def zh_raw(o): return open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''
def zh_audit(o):   # the head's "ZERO head (its end): audit N nonzero bytes" -> N (None: no such line)
    mm = re.search(r'^ZERO head \(its end\): audit (-?\d+) nonzero bytes', zh_raw(o), re.M); return int(mm.group(1)) if mm else None
def lk_lines(m): return [ln for ln in m_log(m).splitlines() if ln.startswith('LOCK session')]
def lk_locked(m): return [ln for ln in lk_lines(m) if 'locked in RAM' in ln and 'not locked' not in ln]

def zh_case(case, henv, own_ref):   # Z-I6: a head with the audit switch: 0 nonzero bytes in its contexts at its end; its text the reference's
    a = Member(port(), case + '-m'); ref, note = REF64, ''
    if own_ref:   # REF64 is a card head's: this head setting's own reference first (without the audit switch)
        head(case + '-r', [a.port], 64, env=henv); ref = parse(os.path.join(OUT, case + '-r.txt'))['text']
        note = '; its own reference %s REF64' % ('equals' if ref == REF64 else 'differs from')
    rc, o = head(case, [a.port], 64, env=dict(henv, MT_BLOCK_ZERO_AUDIT='1')); r = parse(o)
    nz, raw = zh_audit(o), zh_raw(o); faults = [ln for ln in raw.splitlines() if ln.startswith('ZERO head FAULT')]
    line = re.search(r'^ZERO head \(its end\): .*$', raw, re.M)
    ok = rc == 0 and nz == 0 and not faults and bool(ref) and r['text'] == ref
    result(case, ok, 'exit %s; %s; faults %s; text %s%s' % (rc, line.group(0)[21:] if line else 'NO ZERO head LINE', faults[:1] or 'none', 'same' if r['text'] == ref else 'DIFFERS', note))
    stop(a)

def lk_case_lk1():   # Z-I7: two sessions of 512-row prompts at one member: "locked" for both, no "not locked"
    a = Member(port(), 'LK1-m')
    rc1, o1 = head('LK1-1', [a.port], 16, env={'MT_BLOCK_PROMPT_FILE': LONG})
    rc2, o2 = head('LK1-2', [a.port], 16, env={'MT_BLOCK_PROMPT_FILE': LONG})
    lk, refused = lk_locked(a), [ln for ln in lk_lines(a) if 'not locked' in ln]
    big = [s_ for s_ in (parse(o1), parse(o2)) if s_['words']]
    ok = rc1 == 0 and rc2 == 0 and len(lk) >= 2 and not refused and len(big) == 2
    result('LK1', ok, 'exits %s %s; LOCK lines: %d locked, %d refused%s; %s' % (rc1, rc2, len(lk), len(refused), (' (' + refused[0][:90] + ')') if refused else '', lk[0][13:] if lk else 'NONE'))
    stop(a)

def z2b_case():   # Z2 again with this round's member (06.11): its session's vectors locked; after its end no file it wrote holds a 64-byte run of the rows
    z2 = Member(port(), 'Z2b-m'); t0 = time.time() - 1
    rows = struct.pack('<%df' % (4 * z2.width), *[0.0123 + 1e-6 * ((i * 7919) % 100003) for i in range(4 * z2.width)])   # 4 rows, finite, none alike (Z2's)
    ok_step = False
    try:
        sk, t, j, _ = hello(z2, intent='join', inst='suitez2b0000000')
        if t == 2:
            sk.sendall(hdr2(3, 2, 0, 4, len(rows)) + rows)
            h = recv_n(sk, 24); _, ty, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); recv_n(sk, nb); ok_step = ty == 4
            sk.sendall(hdr2(6, 3)); time.sleep(1.0)
        sk.close()
    except Exception as ex_: log('Z2b: %s' % ex_)
    time.sleep(1.5)
    sigs = [rows[k:k + 64] for k in range(0, len(rows) - 64, 4096)]
    scanned, hits = 0, []
    def changed_since(root, t):   # the files written under the member's working folder during the case (the models, git and downloads skipped)
        out = []
        for dp, dns, fs in os.walk(root):
            dns[:] = [d_ for d_ in dns if d_ not in ('models', '.git', 'downloads', 'llama.cpp', 'build-mt', 'build-mt-srv')]
            for f in fs:
                try:
                    if os.path.getmtime(os.path.join(dp, f)) >= t: out.append(os.path.join(dp, f))
                except OSError: pass
        return out
    for f in sorted(set([z2.out, z2.out + '.err'] + changed_since(os.getcwd(), t0))):
        try: data = open(f, 'rb').read()
        except OSError: continue
        scanned += 1
        if any(sg in data for sg in sigs): hits.append(f)
    zl = zero_lines(z2); lk = lk_locked(z2)
    result('Z2b', ok_step and not hits and scanned >= 2 and any('(its end)' in ln and 'audit 0 ' in ln for ln in zl) and bool(lk),
           'the step answered %s; its vectors %s; %d files scanned, %d hold the rows %s; %s' % (ok_step, 'locked' if lk else 'NOT LOCKED (%s)' % (lk_lines(z2)[:1] or 'no LOCK line'), scanned, len(hits), hits[:3], zl[-1][8:] if zl else 'no ZERO line'))
    stop(z2)

if want('Z1h'): zh_case('Z1h', {'MT_BLOCK_HEAD_NGL': '0'}, True)    # the head's own layers on the CPU (its caches in RAM)
if want('Z1hc'): zh_case('Z1hc', {'MT_BLOCK_HEAD_NGL': '99'}, False)  # the head's own layers on the card (the reference's setting)
if want('LK1'): lk_case_lk1()
if want('Z2b'): z2b_case()

# ---- plan 03.9, mt-block's half (block-layer-spec I22 "A member that keeps coming and going", B.15): the head's flaps
FL_ENV = {'MT_BLOCK_TEST_FLAP_S': '30', 'MT_BLOCK_WANT': '3', 'MT_BLOCK_LAG': '1000'}
def fl_trust_line(tf, key):   # a key's line in a trust file, split (or [])
    for l in (open(tf).read().splitlines() if os.path.exists(tf) else []):
        x = l.split()
        if x and x[0] == key: return x
    return []
def fl_flaps(o, prt): return [l for l in head_lines(o, 'FLAP') if 'port %d)' % prt in l]

if want('FL1'):   # lost mid-answer in two conversations: 30 s, then 60 s; a third conversation inside the 60 s does not take it
    tf = trust_file('FL1'); kc = key_file('FL1-c'); pc = port(); env = dict(FL_ENV, MT_BLOCK_TRUST=tf)
    a = Member(port(), 'FL1-a'); b = Member(port(), 'FL1-b'); c = Member(pc, 'FL1-c1', {'MT_BLOCK_KEY_FILE': kc}); ck = c.key
    rc1, o1 = head('FL1-1', [a.port, b.port, pc], 128, env=env, faults='%d@40' % c.p.pid); r1 = parse(o1); f1 = fl_flaps(o1, pc)
    x1 = fl_trust_line(tf, ck); fu1 = float(x1[9]) if len(x1) == 12 else 0.0
    time.sleep(1.5); c2 = Member(pc, 'FL1-c2', {'MT_BLOCK_KEY_FILE': kc})
    while time.time() * 1000 < fu1 + 1000 and time.time() * 1000 < fu1 + 120000: time.sleep(0.5)   # its first flap's time over
    rc2, o2 = head('FL1-2', [a.port, b.port, pc], 128, env=env, faults='%d@40' % c2.p.pid); r2 = parse(o2); f2 = fl_flaps(o2, pc)
    x2 = fl_trust_line(tf, ck); fu2 = float(x2[9]) if len(x2) == 12 else 0.0
    time.sleep(1.5); c3 = Member(pc, 'FL1-c3', {'MT_BLOCK_KEY_FILE': kc}); inside = time.time() * 1000 < fu2 - 5000
    rc3, o3 = head('FL1-3', [a.port, b.port, pc], 64, env=env); r3 = parse(o3)
    kept = [e for e in r3['events'] if 'port %d)' % pc in e and 'kept out by this head' in e and 'B.15' in e]; by_c3 = [e for e in follower_joins(r3) if 'port %d' % pc in e]
    ok1 = rc1 == 0 and len(f1) == 1 and 'for 30 s (flap 1, from 1 conversations)' in f1[0] and r1['text'] == REF128 and len(x1) == 12
    ok2 = rc2 == 0 and len(f2) == 1 and 'for 60 s (flap 2, from 2 conversations)' in f2[0] and r2['text'] == REF128 and len(x2) == 12 and x2[8] == '2' and x2[11] == '2'
    ok3 = inside and rc3 == 0 and bool(kept) and not by_c3 and r3['text'] == REF64
    result('FL1', ok1 and ok2 and ok3, 'first: %s, text %s; second: %s, text %s; third %s its flap time: %s, joined %s, text %s' % (
        f1[0][:90] if f1 else 'NO FLAP LINE', same(r1, REF128), f2[0][:90] if f2 else 'NO FLAP LINE', same(r2, REF128), 'inside' if inside else 'NOT INSIDE (VOID: started late)',
        kept[0][:90] if kept else 'NOT KEPT OUT', bool(by_c3), same(r3, REF64)))
    stop(a, b, c, c2, c3)

if want('FL2'):   # a give-way goodbye mid-answer (round 284's G2 way): no flap, counted or not
    tf = trust_file('FL2'); sqf = os.path.join(OUT, 'FL2-squeeze.flag')
    if os.path.exists(sqf): os.remove(sqf)
    dl = {'MT_BLOCK_DELAY_MS': '500'}   # 128 steps about 70 s: the squeeze's 30 s fit inside
    ga = Member(port(), 'FL2-a', dict(dl, MT_BLOCK_TEST_SQUEEZE=sqf)); gb = Member(port(), 'FL2-b', dl)
    p, o = head('FL2', [ga.port, gb.port], 128, env={'MT_BLOCK_LAG': '1000', 'MT_BLOCK_TRUST': tf, 'MT_BLOCK_TEST_FLAP_S': '30'}, wait=False)
    wait_for(lambda: len(parse(o)['steps']) >= 4, 120); open(sqf, 'w').write('squeezed')
    t_bye = wait_for(lambda: 'GIVE WAY: 30 s of it' in open(ga.out, encoding='utf-8', errors='replace').read(), 60)
    try: p.wait(300)
    except subprocess.TimeoutExpired: p.kill()
    r = parse(o); rc = p.returncode; fl = head_lines(o, 'FLAP'); bye = [e for e in r['events'] if 'goodbye' in e and 'port %d' % ga.port in e]
    xa = fl_trust_line(tf, ga.name)
    result('FL2', rc == 0 and t_bye is not None and bool(bye) and not fl and (not xa or xa[8] == '0') and r['text'] == REF128,
           'the goodbye %s; FLAP lines %d; its trust line %s; text %s' % ('said' if bye else 'NOT SAID', len(fl), ' '.join(xa[8:]) if xa else 'none', same(r, REF128)))
    os.remove(sqf) if os.path.exists(sqf) else None
    stop(ga, gb)

if want('FL3'):   # an old trust file: a 5-field line's ban kept, an 8-field line read; saved with 12 fields a line
    a = Member(port(), 'FL3-a', {'MT_BLOCK_KEY_FILE': key_file('FL3-a')}); b = Member(port(), 'FL3-b', {'MT_BLOCK_KEY_FILE': key_file('FL3-b')}); c = Member(port(), 'FL3-c', {'MT_BLOCK_KEY_FILE': key_file('FL3-c')})
    bu = int(time.time() * 1000) + 24 * 3600 * 1000
    tf = trust_file('FL3', '%s 3 1 %d 0\n%s 60 0 0 2 unknown 0 0\n' % (b.key, bu, c.key))
    rc, o = head('FL3', [a.port, b.port, c.port], 128, env={'MT_BLOCK_TRUST': tf, 'MT_BLOCK_WANT': '3', 'MT_BLOCK_LAG': '1000'}); r = parse(o)
    kept = [e for e in r['events'] if 'port %d)' % b.port in e and 'kept out by this head' in e and 'I22' in e]
    tl = [l.split() for l in open(tf).read().splitlines() if l.strip()] if os.path.exists(tf) else []
    lb = fl_trust_line(tf, b.key); lc = fl_trust_line(tf, c.key)
    ok = (rc == 0 and bool(kept) and tl and all(len(x) == 12 for x in tl) and len(lb) == 12 and lb[2] == '1' and abs(float(lb[3]) - bu) < 1 and lb[8] == '0'
          and len(lc) == 12 and lc[4] == '2' and r['text'] == REF128)
    result('FL3', ok, 'kept out: %s; lines %s fields; the banned one: %s; the 8-field one: %s; text %s' % (
        kept[0][:80] if kept else 'NOT KEPT OUT', sorted(set(len(x) for x in tl)), ' '.join(lb[1:5]) if lb else 'MISSING', ' '.join(lc[1:6]) if lc else 'MISSING', same(r, REF128)))
    stop(a, b, c)

if want('FL4'):   # two members lost 0.5 s apart mid-answer (the head's own outage as it looks): nobody's flap
    tf = trust_file('FL4'); a = Member(port(), 'FL4-a'); b = Member(port(), 'FL4-b'); c = Member(port(), 'FL4-c')
    rc, o = head('FL4', [a.port, b.port, c.port], 128, env=dict(FL_ENV, MT_BLOCK_TRUST=tf), faults='%d@40,%d@40+500' % (b.p.pid, c.p.pid)); r = parse(o)
    nc = [l for l in head_lines(o, 'FLAP-NOT-COUNTED') if 'fell together' in l]; fl = [l for l in head_lines(o, 'FLAP member')]
    ports = set(int(re.search(r'\(port (\d+)\)', l).group(1)) for l in nc if re.search(r'\(port (\d+)\)', l))
    result('FL4', rc == 0 and ports == {b.port, c.port} and not fl and r['text'] == REF128,
           'not counted for ports %s (the two killed: %d, %d); FLAP lines %d; text %s' % (sorted(ports), b.port, c.port, len(fl), same(r, REF128)))
    stop(a, b, c)

stop(m0)
for p in procs:
    try: p.kill()
    except Exception: pass
ok = sum(1 for c in RESULTS if c[1] == 'PASS'); void = [c[0] for c in RESULTS if c[1] == 'VOID']
whys = []   # G.13 (j): each void under its cause, the drive's first as before
for c in void:
    if VOID_WHY.get(c, 'the drive') not in whys: whys.append(VOID_WHY.get(c, 'the drive'))
whys.sort(key=lambda w: w != 'the drive')
log('== %d of %d cases pass%s; fail: %s' % (ok, len(RESULTS), ''.join(', void (%s): %s' % (w, ', '.join(c for c in void if VOID_WHY.get(c, 'the drive') == w)) for w in whys), ', '.join(c[0] for c in RESULTS if c[1] == 'FAIL') or 'none'))
json.dump([{'case': c, 'verdict': v, 'detail': d} for c, v, d in RESULTS], open(os.path.join(OUT, 'results.json'), 'w'), indent=1)
