# Round 460 (docs\block-layer-spec.md 7z's "A park across a restart", HS-O2, HS-I27 to HS-I29): a served conversation whose member's
# process restarts between two turns, and one whose head restarts, driven over head-serve's standard input and output as the engine
# drives it. The mini 35B's head on the CPU (CUDA_VISIBLE_DEVICES=-1, MT_BLOCK_HEAD_NGL=0); HP4 and HP6 with real members of the mini
# on the CPU (MT_BLOCK_NGL 0, the file shared: MT_BLOCK_SHARE_WEIGHTS=1), the rest with fake members (chain-spec 15); every model
# process under memguard's guard. A member restarts as the program restarts it: the same key file, the same port.
#   HP1  the only member killed in the gap (it had parked in its RAM) and started again at its port: the next turn served, the text the
#        uninterrupted run's (HS-I27)
#   HP2  HP1 with the RAM park off (MT_BLOCK_PARK_RAM=0: the member keeps its session on its card in the gap)
#   HP3  two members of one block; the lead killed in the gap and not started again: the follower serves the next turn from its own
#        park, nothing replayed to it (HS-I28), the text the uninterrupted run's
#   HP4  HP1 on real members: the text the uninterrupted run's on real states
#   HP5  the only member killed in the gap and not started again: the next turn pauses and ends failed not_available (HS-I29)
#   HP6  the head's own restart (written down, not judged: block-layer-spec 7z's (2), D6): the head closed after turn 1, a new head
#        opened with resume and turn 2 on the same real members; the second answer against the uninterrupted head's, the old head's
#        parked state released at its connection's end
#   HP11 (round 467; only with --only HP11) a chain of two blocks; block 2's only member restarted in the gap: block 1 keeps its park, block
#        2's member alone given the rows; the answers the uninterrupted chain's
#   HP7-HP10, HP7b, HP12 (round 481, HS-O2 (2a); only with --only naming them) the record kept with the history: a head closed after turn N
#        and a new one opened with the records gives the uninterrupted head's next answer and record (HP7), the text path said for a record
#        that does not check (HP8), across a cut (HP9), no event of a replayed answer (HP10), the bound (HP7b), the figures (HP12)
#   HP15, HP15b, HP15c, HP15old (round 490, HS-I35; only with --only naming them) the guesses' count of a resumed head: under MT_BLOCK_MTP
#        auto it takes the newest record's k (HP15: answer 2 and its record the uninterrupted head's though its own choice would differ);
#        a fixed count stays, said (HP15b); a record with no k chosen again, said (HP15c); the binary before (HP15old, --old-exe)
#   HP16 (round 494, G.37 (b), HS-I38; only with --only naming it) the open's rec_max: the bound the record is sent under, its refusals
#   HP17, HP17m, HP17b, HP18 (round 954, HS-O5, HS-I39; only with --only naming them) a resumed conversation's stopped answer continued:
#        an uninterrupted head's turn stopped after its first 12 words and continued 40 more, against a head opened with that turn marked
#        "stopped": true and sent a continue. HP17 with its record (the continue's words, its end's words count and its rec the
#        uninterrupted one's; the rec but for its p); HP17m with three guesses a step (HP17f: the same on a fake member); HP17b with a
#        whole turn before the stopped one;
#        HP18 without a record (the text path: the plain head's words given the text by MT_BLOCK_PREFIX_FILE), and its own record
#        checked by the next open. The refusals are test_head_serve.py's HS19
#   python tools\mt-block\suite\test_restart.py [--exe llama.cpp-mt-r278b\mt-block-r453.exe] [--only HP1,HP2] [--out DIR]
# Prints one line a case and a summary; writes every process's log under --out.
import argparse, json, os, re, socket, subprocess, sys, threading, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place

ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r453.exe'))
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--only', default='')
ap.add_argument('--old-exe', default='')   # round 482: HP13's park on the binary before the mend too (written down)
ap.add_argument('--out', default=os.path.join(os.path.join(TREE, r'results\r460-r479\r460'), 'hp-' + time.strftime('%H%M%S')))
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe = os.path.abspath(ARGS.exe); ARGS.out = os.path.abspath(ARGS.out); os.makedirs(ARGS.out, exist_ok=True)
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
    with open(os.path.join(ARGS.out, 'hp.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-5s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def written(name, what): log('%-5s WRITTEN DOWN  %s' % (name, what))
def want(name): return not ONLY or name in ONLY
def F(name): return os.path.join(ARGS.out, name)
def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''

BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
P = [43900 + (os.getpid() % 100) * 10]
def port_free(p):
    s = socket.socket()
    try: s.bind(('127.0.0.1', p)); s.close(); return True
    except OSError: s.close(); return False
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 43900
        if port_free(P[0]): return P[0]

class Key:   # a seed's 64 hex is a key file mt-id.h reads
    def __init__(self, tag):
        self.seed = os.urandom(32); self.hex = ed25519.public_key(self.seed).hex(); self.file = F(tag + '.key')
        open(self.file, 'w', newline='\n').write(self.seed.hex() + '\n')

class Member:   # a member of the mini's layers 25.. on this PC (fake unless real), its own key file; at_port: started again at that port
    def __init__(self, tag, key, env=None, real=False, at_port=None, split=25, end=None):   # round 467: split, end (a block of a chain)
        self.tag, self.key = tag, key
        if at_port:   # a restart: the same port, once the old process let it go
            t0 = time.time()
            while not port_free(at_port) and time.time() - t0 < 20: time.sleep(0.2)
            self.port = at_port
        else: self.port = port()
        e = dict(os.environ); e.update(BASE_ENV)
        e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1', 'MT_BLOCK_KEY_FILE': key.file})
        if real: e['MT_BLOCK_NGL'] = '0'
        else: e['MT_BLOCK_FAKE'] = '1'
        e.update(env or {})
        guard(2.5 if real else 0.05, 'member ' + tag)
        self.out = F(tag + '.txt')
        self.p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, str(split), str(self.port)] + ([str(end)] if end else []), stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < 300:
            if 'MEMBER ready' in self.text() or self.p.poll() is not None: break
            time.sleep(0.2)
        self.ready = 'MEMBER ready' in self.text()
    def text(self): return rd(self.out)
    def kill(self):
        try: self.p.kill(); self.p.wait(10)
        except Exception: pass
def stop(*ms):
    for m in ms: m.kill()
    time.sleep(0.5)

class Head:   # head-serve as the engine sees it
    def __init__(self, tag, env=None, exe=None):   # round 482: exe, another binary
        self.tag = tag; self.log = F(tag + '.head.txt'); self.errp = F(tag + '.head.err')
        e = dict(os.environ); e.update(BASE_ENV); e.update({k: v for k, v in (env or {}).items() if v is not None})
        guard(5.0, 'head ' + tag)
        self.p = subprocess.Popen([exe or ARGS.exe, 'head-serve', self.log], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(self.errp, 'wb'), env=e, bufsize=0)
        PROCS.append(self.p); self.ev = []; self.cv = threading.Condition(); self.eof = False
        threading.Thread(target=self._read, daemon=True).start()
    def _read(self):
        while True:
            l = self.p.stdout.readline()
            if not l: break
            with self.cv:
                try: j = json.loads(l.decode('utf-8'))
                except Exception: j = {'ev': '?bad line?'}
                j['_t'] = time.time(); self.ev.append(j); self.cv.notify_all()
        with self.cv: self.eof = True; self.cv.notify_all()
    def send(self, x):
        try: self.p.stdin.write((json.dumps(x, ensure_ascii=False) + '\n').encode('utf-8')); self.p.stdin.flush()
        except OSError: pass
        return time.time()
    def close_in(self):
        try: self.p.stdin.close()
        except OSError: pass
    def wait(self, pred, limit, start=0):
        t0 = time.time()
        with self.cv:
            while True:
                for i in range(start, len(self.ev)):
                    if pred(self.ev[i]): return i, self.ev[i]
                if self.eof or time.time() - t0 > limit: return None, None
                self.cv.wait(0.2)
    def count(self):
        with self.cv: return len(self.ev)
    def text_log(self): return rd(self.log)
    def text_err(self):   # round 482: the head's error stream (its HEAD-SERVE lines)
        try: return open(self.errp, 'rb').read().decode('utf-8', 'replace')
        except OSError: return ''
    def done(self, limit=30):
        try: self.p.wait(limit)
        except subprocess.TimeoutExpired: self.p.kill(); return None
        try:
            with open(F(self.tag + '.events.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
                for e in self.ev: f.write(json.dumps(e, ensure_ascii=False) + '\n')
        except OSError: pass
        return self.p.returncode

def evk(name, **kw): return lambda e: e.get('ev') == name and all(e.get(k) == v for k, v in kw.items())
def open_msg(members, **kw):
    m = {'op': 'open', 'model': ARGS.model, 'split': 25, 'layout': None, 'cuts': None, 'tail': 'none', 'reach': 'mine', 'tier': None, 'members': members, 'choose': False}
    m.update(kw); return m
def addrs(ms): return ['127.0.0.1:%d' % m.port for m in ms]
def answers(h):   # the engine's text: each words at the end of its turn's answer, each retract applied across answers
    a = {}
    for e in h.ev:
        if e.get('ev') == 'words': a[e['turn']] = a.get(e['turn'], '') + e['text']
        elif e.get('ev') == 'retract':
            c = e['chars']
            for t in sorted(a, reverse=True):
                k = min(c, len(a[t])); a[t] = a[t][:len(a[t]) - k]; c -= k
                if c == 0: break
    return a
def converse(h, text, mw, limit=240):
    n0 = h.count(); h.send({'op': 'turn', 'text': text, 'max_words': mw})
    return h.wait(evk('end'), limit, n0)

import codecs
codecs.register_error('perbyte', lambda e: ('\ufffd' * (e.end - e.start), e.end))
REFS = {}
def ref_text(turns, n_gen, members, tag):   # the plain head's text for these turns (a turns file), these members given (HS-I7: max_words N is n_gen N - 1)
    if tag in REFS: return REFS[tag]
    pf, tf, out = F(tag + '-prompt.txt'), F(tag + '-turns.txt'), F(tag + '.txt')
    open(pf, 'w', encoding='utf-8', newline='\n').write(turns[0])
    open(tf, 'w', encoding='utf-8', newline='\n').write(''.join(json.dumps(t, ensure_ascii=False) + '\n' for t in turns[1:]))
    e = dict(os.environ); e.update(BASE_ENV); e['MT_BLOCK_PROMPT_FILE'] = pf; e['MT_BLOCK_TAIL'] = 'none'
    if len(turns) > 1: e['MT_BLOCK_TURNS_FILE'] = tf
    guard(5.0, 'head ' + tag)
    subprocess.run([ARGS.exe, 'head', ARGS.model, '25', str(n_gen - 1), out, ','.join(str(m.port) for m in members)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
    s = open(out, 'rb').read().replace(b'\r\n', b'\n'); i = s.find(b'\nTEXT ')
    t = (s[i + 6:-1] if s.endswith(b'\n') else s[i + 6:]) if i >= 0 else None
    REFS[tag] = None if t is None else t.decode('utf-8', 'perbyte'); return REFS[tag]

T1 = 'Explain in plain English how a home router decides which incoming packets to let in. zq-marker-460'
T2 = 'Now say it again in one short sentence.'

def restart_case(name, real, env_h, env_m=None):   # HP1, HP2, HP4: the only member killed in the gap and started again at its port
    k = Key(name + '-a'); a = Member(name + '-a', k, env_m, real=real)
    ref = ref_text([T1, T2], 40, [a], name + '-ref')
    h = Head(name, env_h); h.send(open_msg(addrs([a]))); h.wait(evk('ready'), 300)
    _, e1 = converse(h, T1, 40); time.sleep(1.5)   # the gap: the head's PARK (or none) sent and taken
    parked = a.text().count('PARK session') - a.text().count('UNPARK session')
    pa = a.port; a.kill(); a2 = Member(name + '-a2', k, env_m, real=real, at_port=pa)
    _, e2 = converse(h, T2, 40); h.close_in(); rc = h.done(30); hl = h.text_log()
    an = answers(h); mine = an.get(1, '') + an.get(2, ''); same = ref is not None and mine == ref
    j2 = a2.text().count('JOIN session'); feed = re.search(r'joins: the conversation so far \((\d+) rows, (\d+) messages\)', hl)
    path = 'UNPARKED' if 'UNPARKED' in hl else 'PAUSED' if 'PAUSED' in hl else 'replaced' if feed else '?'
    notes = [x['kind'] for x in h.ev if x.get('ev') == 'note']
    ok = a2.ready and e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'done' and 'code' not in e2 and j2 >= 1 and same and rc == 0
    result(name, ok, 'member parked in its RAM %d; restarted ready %s; turn 2: end %s, the restarted member joined %d times, the path %s (feed %s), notes %s; the two answers %s the uninterrupted run\'s (%d chars); exit %s' % (
        parked, a2.ready, e2 and (e2['reason'], e2.get('code')), j2, path, feed and feed.group(0), notes, '=' if same else 'DIFFER from', len(mine), rc))
    stop(a2)

def cases():
    if want('HP1'): restart_case('HP1', False, {})
    if want('HP2'): restart_case('HP2', False, {'MT_BLOCK_PARK_RAM': '0'})
    # ======== HP3: two members of one block; the lead killed in the gap, not started again
    if want('HP3'):
        ka, kb = Key('HP3-a'), Key('HP3-b'); a = Member('HP3-a', ka); b = Member('HP3-b', kb)
        ref = ref_text([T1, T2], 40, [a], 'HP3-ref')
        h = Head('HP3', {'MT_BLOCK_WANT': '2'}); h.send(open_msg(addrs([a, b]))); h.wait(evk('ready'), 300)
        _, e1 = converse(h, T1, 40); time.sleep(1.5)
        jb0 = b.text().count('JOIN session'); a.kill()
        _, e2 = converse(h, T2, 40); h.close_in(); rc = h.done(30); hl = h.text_log()
        an = answers(h); mine = an.get(1, '') + an.get(2, ''); same = ref is not None and mine == ref
        jb = b.text().count('JOIN session') - jb0; ub = b.text().count('UNPARK session')
        ok = e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'done' and 'code' not in e2 and jb == 0 and ub >= 1 and 'UNPARKED' not in hl and same and rc == 0
        result('HP3', ok, 'turn 2: end %s; the follower B joined again %d times, its UNPARK lines %d; UNPARKED in the head %s; the two answers %s the uninterrupted run\'s; exit %s' % (
            e2 and (e2['reason'], e2.get('code')), jb, ub, 'UNPARKED' in hl, '=' if same else 'DIFFER from', rc))
        stop(b)
    if want('HP4'): restart_case('HP4', True, {})
    # ======== HP5: the only member killed in the gap, not started again: the pause, then failed not_available
    if want('HP5'):
        k = Key('HP5-a'); a = Member('HP5-a', k)
        h = Head('HP5', {'MT_BLOCK_PAUSE_MAX_S': '3'}); h.send(open_msg(addrs([a]))); h.wait(evk('ready'), 300)
        _, e1 = converse(h, T1, 40); time.sleep(1.5); a.kill()
        t0 = time.time(); _, e2 = converse(h, T2, 40, 90); dt = (e2['_t'] - t0) if e2 else -1; rc = h.done(30); hl = h.text_log()
        ok = e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'failed' and e2.get('code') == 'not_available' and h.ev and h.ev[-1] is e2 and rc == 0   # run 1's mend: run_head's own exit after an answer's END (7z), 0
        result('HP5', ok, 'turn 2: end %s %s after %.1f s; its last event %s; the END line %s; exit %s' % (e2 and e2['reason'], e2 and e2.get('code'), dt, bool(h.ev) and h.ev[-1] is e2, (re.search(r'END: [^\n]*', hl) or [''])[0][:160], rc))
    # ======== HP6: the head's own restart (written down): the uninterrupted head against a head closed after turn 1 and a new one with resume
    if want('HP6'):
        k = Key('HP6-a'); a = Member('HP6-a', k, real=True)
        h0 = Head('HP6-whole'); h0.send(open_msg(addrs([a]))); h0.wait(evk('ready'), 300)
        converse(h0, T1, 40); converse(h0, T2, 40); h0.close_in(); h0.done(30); w = answers(h0)
        h1 = Head('HP6-first'); h1.send(open_msg(addrs([a]))); h1.wait(evk('ready'), 300)
        _, e1 = converse(h1, T1, 40); time.sleep(1.5); np0 = a.text().count('PARK session') - a.text().count('UNPARK session')
        h1.close_in(); rc1 = h1.done(30); time.sleep(1.0); an1 = answers(h1).get(1, '')
        rel = len(re.findall(r'PARK session \d+: released|the head gone while parked|zeroed', a.text()))
        h2 = Head('HP6-resumed'); h2.send(open_msg(addrs([a]), resume=[{'user': T1, 'answer': an1}])); _, r2 = h2.wait(evk('ready'), 300)
        _, e2 = converse(h2, T2, 40); h2.close_in(); rc2 = h2.done(30); an2 = answers(h2).get(1, '')
        def first_diff(x, y):
            for i in range(min(len(x), len(y))):
                if x[i] != y[i]: return i
            return -1 if len(x) == len(y) else min(len(x), len(y))
        written('HP6', 'answer 1 %s the uninterrupted head\'s; the member parked %d and its lines of a release at the old head\'s end %d; the resumed head\'s ready used %s; answer 2 %s the uninterrupted head\'s answer 2 (%d and %d chars, the first difference at character %d); exits %s, %s' % (
            '=' if an1 == w.get(1) else 'DIFFERS from', np0, rel, r2 and r2['positions'], '=' if an2 == w.get(2) else 'DIFFERS from', len(an2), len(w.get(2, '')), first_diff(an2, w.get(2, '')), rc1, rc2))
        stop(a)

def ref_chain(turns, n_gen, groups, cuts, tag):   # round 467: the plain head's text for these turns on a chain (groups of members, MT_BLOCK_CUTS)
    if tag in REFS: return REFS[tag]
    pf, tf, out = F(tag + '-prompt.txt'), F(tag + '-turns.txt'), F(tag + '.txt')
    open(pf, 'w', encoding='utf-8', newline='\n').write(turns[0])
    open(tf, 'w', encoding='utf-8', newline='\n').write(''.join(json.dumps(t, ensure_ascii=False) + '\n' for t in turns[1:]))
    e = dict(os.environ); e.update(BASE_ENV); e.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_TAIL': 'none', 'MT_BLOCK_CUTS': cuts, 'MT_BLOCK_TURNS_FILE': tf})
    guard(5.0, 'head ' + tag)
    subprocess.run([ARGS.exe, 'head', ARGS.model, '25', str(n_gen - 1), out, '/'.join(','.join(str(m.port) for m in g) for g in groups)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
    s = open(out, 'rb').read().replace(b'\r\n', b'\n'); i = s.find(b'\nTEXT ')
    t = (s[i + 6:-1] if s.endswith(b'\n') else s[i + 6:]) if i >= 0 else None
    REFS[tag] = None if t is None else t.decode('utf-8', 'perbyte'); return REFS[tag]
def cases_467():
    # ======== HP11 (round 467): a chain of two blocks (25-31, 32-39); block 2's only member killed in the gap and started again at its door:
    # block 1's member keeps its park (no second join), block 2's alone is given the rows; the answers the uninterrupted run's (HS-I27, HS-I28)
    if 'HP11' in ONLY:
        k1, k2 = Key('HP11-a'), Key('HP11-b'); a = Member('HP11-a', k1, end=32); b = Member('HP11-b', k2, split=32)
        ref = ref_chain([T1, T2], 40, [[a], [b]], '32', 'HP11-ref')
        h = Head('HP11'); h.send(open_msg([['127.0.0.1:%d' % a.port], ['127.0.0.1:%d' % b.port]], cuts=[32])); h.wait(evk('ready'), 300)
        _, e1 = converse(h, T1, 40); time.sleep(1.5)
        ja0 = a.text().count('JOIN session'); pb = b.port; b.kill(); b2 = Member('HP11-b2', k2, split=32, at_port=pb)
        _, e2 = converse(h, T2, 40); h.close_in(); rc = h.done(30); hl = h.text_log()
        an = answers(h); mine = an.get(1, '') + an.get(2, ''); same = ref is not None and mine == ref
        ja = a.text().count('JOIN session') - ja0; ua = a.text().count('UNPARK session'); jb = b2.text().count('JOIN session')
        fed = re.findall(r'step \d+: member \d+ \(port %d\) joins: the conversation so far \((\d+) rows, (\d+) messages\)' % pb, hl)
        ok = b2.ready and e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'done' and 'code' not in e2 and ja == 0 and ua >= 1 and jb >= 1 and same and rc == 0
        result('HP11', ok, 'block 1\'s member: joined again %d times, UNPARK lines %d; block 2\'s restarted member joined %d times (%s); the path %s; the two answers %s the uninterrupted chain\'s (%d chars); exit %s' % (
            ja, ua, jb, fed[-1:] and 'its join: %s rows, %s messages' % fed[-1], 'PAUSED' if 'PAUSED' in hl else 'replaced', '=' if same else 'DIFFER from', len(mine), rc))
        stop(a, b2)
T3 = 'And what does a firewall add to that?'
T4 = 'Give one example.'
T5 = 'Thank you.'
def quiet(h):   # HP10 (HS-I32): after ready, only the first turn's events: words of turn 1, one end (turn 1), nothing of a replayed answer
    i = next((n for n, e in enumerate(h.ev) if e.get('ev') == 'ready'), None)
    if i is None: return False, 'no ready'
    after = h.ev[i + 1:]; bad = [e.get('ev') + ':' + str(e.get('turn')) for e in after if e.get('ev') not in ('chain', 'words', 'note', 'end', 'retract') or (e.get('ev') in ('words', 'end') and e.get('turn') != 1)]
    nend = sum(1 for e in h.ev if e.get('ev') == 'end'); nw = sum(1 for e in after if e.get('ev') == 'words')
    return not bad and nend == 1 and nw > 0, 'events after ready %d (words %d, ends %d), others %s' % (len(after), nw, nend, bad[:5])
def rec_cut(r): return bool(r) and isinstance(r.get('steps', [None])[0], dict) and 'cut' in r['steps'][0]
def rec_nop(r): return {k: v for k, v in r.items() if k != 'p'} if isinstance(r, dict) else r   # round 963 (G.32 (10)): a record but for its process index (round 786: 1 the first head, 2 the resumed one), as HP17 compares
def cases_481():
    names = [x for x in ('HP7', 'HP8', 'HP9', 'HP10', 'HP7b', 'HP12') if x in ONLY]
    if not names: return
    import copy
    q10 = []
    # ======== HP7 (and HP8 on its records): a head closed after turn 1 (and after turn 2), a new one opened with the records
    if 'HP7' in names or 'HP8' in names or 'HP10' in names:
        k = Key('HP7-a'); a = Member('HP7-a', k, real=True)
        h0 = Head('HP7-whole'); h0.send(open_msg(addrs([a]), record=True)); h0.wait(evk('ready'), 300)
        e1 = converse(h0, T1, 40)[1]; e2 = converse(h0, T2, 40)[1]; e3 = converse(h0, T3, 40)[1]; h0.close_in(); rc0 = h0.done(30); w = answers(h0)
        recs = [x.get('rec') if x else None for x in (e1, e2, e3)]
        log('HP7: the uninterrupted head: ends %s; its records %s; used %s; exit %s' % ([x and x['reason'] for x in (e1, e2, e3)], [len(json.dumps(r)) if r else None for r in recs], [x and x['positions']['used'] for x in (e1, e2, e3)], rc0))
        if 'HP7' in names or 'HP10' in names:
            r1e = {'user': T1, 'answer': w.get(1, ''), 'rec': recs[0]}; r2e = {'user': T2, 'answer': w.get(2, ''), 'rec': recs[1]}
            h1 = Head('HP7-r1'); h1.send(open_msg(addrs([a]), record=True, resume=[r1e])); _, y1 = h1.wait(evk('ready'), 300)
            f2 = converse(h1, T2, 40)[1]; h1.close_in(); rc1 = h1.done(30); an1 = answers(h1)
            h2 = Head('HP7-r2'); h2.send(open_msg(addrs([a]), record=True, resume=[r1e, r2e])); _, y2 = h2.wait(evk('ready'), 300)
            f3 = converse(h2, T3, 40)[1]; h2.close_in(); rc2 = h2.done(30); an2 = answers(h2)
            q10 += [('HP7-r1', quiet(h1)), ('HP7-r2', quiet(h2))]
            ok = (all(recs) and y1 is not None and y1['positions']['used'] == e1['positions']['used'] and an1.get(1) == w.get(2) and f2 is not None and rec_nop(f2.get('rec')) == rec_nop(recs[1])
                  and y2 is not None and y2['positions']['used'] == e2['positions']['used'] and an2.get(1) == w.get(3) and f3 is not None and rec_nop(f3.get('rec')) == rec_nop(recs[2])
                  and 'the resume\'s records check' in h1.text_log() and 'the resume\'s records check' in h2.text_log() and 'does not check' not in h1.text_err() + h2.text_err() and rc0 == 0 and rc1 == 0 and rc2 == 0)
            if 'HP7' in names: result('HP7', ok, 'the records of answers 1-3 given %s; resumed after turn 1: ready used %s (turn 1\'s end %s), answer 2 %s the uninterrupted head\'s (%d chars), its record %s; resumed after turn 2: ready used %s (%s), answer 3 %s (%d chars), its record %s; exits %s %s %s' % (
                all(recs), y1 and y1['positions']['used'], e1 and e1['positions']['used'], '=' if an1.get(1) == w.get(2) else 'DIFFERS from', len(w.get(2, '')), '=' if f2 and f2.get('rec') == recs[1] else 'DIFFERS',
                y2 and y2['positions']['used'], e2 and e2['positions']['used'], '=' if an2.get(1) == w.get(3) else 'DIFFERS from', len(w.get(3, '')), '=' if f3 and f3.get('rec') == recs[2] else 'DIFFERS', rc0, rc1, rc2))
        if 'HP8' in names and recs[0] and recs[1]:
            def bad_open(tag, resume):   # a head opened with this resume: ready (the text path), then closed
                h = Head(tag); h.send(open_msg(addrs([a]), record=True, resume=resume)); _, r = h.wait(evk('ready'), 300); h.close_in(); rc = h.done(30)
                return r, h.text_err(), h.text_log(), rc
            base1 = {'user': T1, 'answer': w.get(1, ''), 'rec': recs[0]}
            rm = copy.deepcopy(recs[0]); rm['model'] = '0' * 32
            rf = copy.deepcopy(recs[1]); rf['from'] += 1
            rw = copy.deepcopy(recs[0]); rw['steps'][1][1] = (rw['steps'][1][1] + 1) if rw['steps'][1][1] != 220 else 221   # one word changed
            rb = copy.deepcopy(recs[0]); rb['steps'][1] = 'x'
            ro = copy.deepcopy(recs[0]); ro['steps'] += [[0, 0, []]] * 8000   # over 64 KiB of steps
            cases8 = [('model', [dict(base1, rec=rm)], 1, 'another model'), ('from', [base1, {'user': T2, 'answer': w.get(2, ''), 'rec': rf}], 2, 'its from ('),
                      ('words', [dict(base1, rec=rw)], 1, "its words are not the answer's text"), ('broken', [dict(base1, rec=rb)], 1, 'its shapes'), ('big', [dict(base1, rec=ro)], 1, 'over 64 KiB')]
            got = []
            for tag, rs, turn, why in cases8:
                r, err, hl, rc = bad_open('HP8-' + tag, rs)
                line = re.search(r"HEAD-SERVE: the resume's record of turn (\d+) does not check \(([^\n]*)\): its text read again \(D6\)", err)
                got.append((tag, r is not None and line is not None and int(line.group(1)) == turn and line.group(2).startswith(why) and 'records check' not in hl and rc == 0, line and line.group(0)[:150]))
            h = Head('HP8-string'); h.send(open_msg(addrs([a]), record=True, resume=[dict(base1, rec='x')])); _, ev = h.wait(evk('refused'), 60); h.close_in(); rc = h.done(30)
            got.append(('string', ev is not None and ev.get('op') == 'open' and ev.get('code') == 'bad_field' and ev.get('field') == 'resume' and not any(x.get('ev') == 'ready' for x in h.ev), ev and (ev.get('code'), ev.get('field'))))
            result('HP8', all(g[1] for g in got), '; '.join('%s %s (%s)' % (g[0], 'ok' if g[1] else 'MISS', g[2]) for g in got))
        stop(a)
    # ======== HP9: a record across a cut (MT_BLOCK_CTX 160, five turns): resumed up to the first record that starts with a cut
    if 'HP9' in names or 'HP10' in names:
        k = Key('HP9-a'); a = Member('HP9-a', k, real=True); env9 = {'MT_BLOCK_CTX': '160'}; TT = (T1, T2, T3, T4, T5)
        h0 = Head('HP9-whole', env9); h0.send(open_msg(addrs([a]), record=True)); h0.wait(evk('ready'), 300)
        es = [converse(h0, t, 40)[1] for t in TT]; h0.close_in(); rc0 = h0.done(30); w = answers(h0); hl0 = h0.text_log()
        recs = [x.get('rec') if x else None for x in es]; cuts = [i for i, r in enumerate(recs) if rec_cut(r)]
        log('HP9: the uninterrupted head: ends %s; used %s; SHORTENED lines %d; records starting with a cut %s; exit %s' % ([x and x['reason'] for x in es], [x and x['positions']['used'] for x in es], hl0.count('SHORTENED: '), [i + 1 for i in cuts], rc0))
        c0 = next((i for i in cuts if i <= 3), None)
        if c0 is None: result('HP9', False, 'no record of turns 1-4 starts with a cut (MT_BLOCK_CTX 160 did not cut inside them): the case did not run as written')
        else:
            n = c0 + 1   # turns 1..n resumed, turn n + 1 asked
            h1 = Head('HP9-r', env9); h1.send(open_msg(addrs([a]), record=True, resume=[{'user': TT[i], 'answer': w.get(i + 1, ''), 'rec': recs[i]} for i in range(n)])); _, y1 = h1.wait(evk('ready'), 300)
            f = converse(h1, TT[n], 40)[1]; h1.close_in(); rc1 = h1.done(30); an = answers(h1); hl1 = h1.text_log()
            q10.append(('HP9-r', quiet(h1)))
            m = re.search(r"SERVE: the resume's records check: (\d+) resumed turns, replayed from turn (\d+)", hl1)
            ok = (m is not None and int(m.group(2)) == c0 + 1 and y1 is not None and y1['positions']['used'] == es[c0]['positions']['used'] and an.get(1) == w.get(n + 1) and f is not None and f.get('rec') == recs[n] and rc0 == 0 and rc1 == 0)
            result('HP9', ok, 'turn %d\'s record starts with the cut (%d words kept); resumed with turns 1-%d: %s; ready used %s (turn %d\'s end %s); answer %d %s the uninterrupted head\'s (%d chars), its record %s; exits %s %s' % (
                c0 + 1, len(recs[c0]['steps'][0]['cut']), n, m and m.group(0), y1 and y1['positions']['used'], n, es[c0] and es[c0]['positions']['used'], n + 1, '=' if an.get(1) == w.get(n + 1) else 'DIFFERS from', len(w.get(n + 1, '')), '=' if f and f.get('rec') == recs[n] else 'DIFFERS', rc0, rc1))
        stop(a)
    if 'HP10' in names: result('HP10', bool(q10) and all(x[1][0] for x in q10), '; '.join('%s: %s' % (t, x[1]) for t, x in q10))
    # ======== HP7b: the bound (MT_BLOCK_TEST_REC_MAX 100): no rec, said; and an open without record: no rec, no record line
    if 'HP7b' in names:
        k = Key('HP7b-a'); a = Member('HP7b-a', k)
        h = Head('HP7b', {'MT_BLOCK_TEST_REC_MAX': '100'}); h.send(open_msg(addrs([a]), record=True)); h.wait(evk('ready'), 300)
        e = converse(h, T1, 40)[1]; h.close_in(); rc = h.done(30); hl = h.text_log()
        line = re.search(r"SERVE: the answer of turn 1's record is (\d+) bytes of steps, over its bound \(100\): no rec", hl)
        hn = Head('HP7b-none'); hn.send(open_msg(addrs([a]))); hn.wait(evk('ready'), 300)
        en = converse(hn, T1, 40)[1]; hn.close_in(); rcn = hn.done(30); hln = hn.text_log()
        ok = e is not None and e['reason'] == 'done' and 'rec' not in e and line is not None and rc == 0 and en is not None and en['reason'] == 'done' and 'rec' not in en and "'s record" not in hln and rcn == 0
        result('HP7b', ok, 'with the bound 100: end %s, rec %s, the line %s; without record: end %s, rec %s, a record line %s; exits %s %s' % (
            e and e['reason'], e is not None and 'rec' in e, line and line.group(0)[:120], en and en['reason'], en is not None and 'rec' in en, "'s record" in hln, rc, rcn))
        stop(a)
    # ======== HP12 (written down): the records' figures for a conversation near 2,048 positions, with and without guesses (fake members)
    if 'HP12' in names:
        TL = ('Write a long story about a lighthouse keeper and a storm.', 'Go on with the story.', 'Tell what happened the next morning.', 'End the story.')
        for tag, henv in (('HP12-mtp3', {'MT_BLOCK_MTP': '3', 'MT_BLOCK_RS': '8'}), ('HP12-none', {})):
            k = Key(tag + '-a'); a = Member(tag + '-a', k, {'MT_BLOCK_RS': '8'})
            h = Head(tag, henv); h.send(open_msg(addrs([a]), record=True)); h.wait(evk('ready'), 300)
            es = [converse(h, t, 480, 900)[1] for t in TL]; h.close_in(); rc = h.done(60); an = answers(h)
            rows = []
            for i, e in enumerate(es):
                r = e and e.get('rec'); sj = len(json.dumps(r['steps'], separators=(',', ':'))) if r else 0; ns = len(r['steps']) if r else 0
                rows.append('answer %d: %s words, used %s, %d steps, %d bytes of steps (%.1f a step)%s' % (i + 1, e and e['words'], e and e['positions']['used'], ns, sj, sj / ns if ns else 0, ', starts with a cut of %d words' % len(r['steps'][0]['cut']) if rec_cut(r) else ''))
            tot = sum(len(json.dumps(e['rec'], separators=(',', ':'))) for e in es if e and e.get('rec'))
            op = {'op': 'open', 'model': ARGS.model, 'split': 25, 'reach': 'mine', 'members': addrs([a]), 'record': True, 'resume': [{'user': TL[i], 'answer': an.get(i + 1, ''), 'rec': es[i].get('rec')} for i in range(len(TL)) if es[i]]}
            written(tag, '%s; the four records %d bytes in all; a resume of the four as one open line %d bytes; exit %s' % ('; '.join(rows), tot, len(json.dumps(op, ensure_ascii=False, separators=(',', ':'))), rc))
            stop(a)

def cases_482():
    names = [x for x in ('HP13', 'HP14') if x in ONLY]
    if not names: return
    MTP = {'MT_BLOCK_MTP': '3', 'MT_BLOCK_RS': '8'}
    def last_cut(r): st = (r or {}).get('steps', []); return bool(st) and isinstance(st[-1], list) and len(st[-1]) == 4
    def n_cut(r): return sum(1 for x in (r or {}).get('steps', []) if isinstance(x, list) and len(x) == 4)
    # ======== HP13: a park's replay after an answer cut at its limit (chain-spec 23.4, round 481's two faults), guesses on a real member
    if 'HP13' in names:
        k = Key('HP13-a'); a = Member('HP13-a', k, {'MT_BLOCK_RS': '8'}, real=True)
        mw = None; tried = []
        for m in range(40, 52):
            y = Head('HP13-y%d' % m, MTP); y.send(open_msg(addrs([a]), record=True)); y.wait(evk('ready'), 300)
            e1 = converse(y, T1, m)[1]; e2 = converse(y, T2, 40)[1]; y.close_in(); y.done(30); wy = answers(y)
            tried.append((m, last_cut(e1 and e1.get('rec'))))
            if last_cut(e1 and e1.get('rec')): mw = m; break
        if mw is None: result('HP13', False, 'no word limit of 40-51 cut answer 1\'s last step (%s): the case did not run as written' % tried)
        else:
            def parked(tag, exe=None):
                x = Head(tag, dict(MTP, MT_BLOCK_PARK_RAM='0', MT_BLOCK_PARK_S='1'), exe); x.send(open_msg(addrs([a]), record=True)); x.wait(evk('ready'), 300)
                converse(x, T1, mw); time.sleep(2.5); converse(x, T2, 40); x.close_in(); rc = x.done(30); return x, answers(x), x.text_log(), rc
            x, wx, hx, rcx = parked('HP13-x')
            ok = 'PARKED: the chain' in hx and 'UNPARKED before turn 2' in hx and wx.get(1) == wy.get(1) and wx.get(2) == wy.get(2) and rcx == 0
            result('HP13', ok, 'answer 1 at %d words with its last step cut at the limit (%s); parked in the gap: PARKED %s, UNPARKED %s; the two answers %s the uninterrupted head\'s (%d and %d chars); exit %s' % (
                mw, (e1 or {}).get('rec', {}).get('steps', [None])[-1], 'PARKED: the chain' in hx, 'UNPARKED before turn 2' in hx, '=' if (wx.get(1), wx.get(2)) == (wy.get(1), wy.get(2)) else 'DIFFER from', len(wy.get(1, '')), len(wy.get(2, '')), rcx))
            if ARGS.old_exe:
                yo = Head('HP13-yold', MTP, ARGS.old_exe); yo.send(open_msg(addrs([a]))); yo.wait(evk('ready'), 300); converse(yo, T1, mw); converse(yo, T2, 40); yo.close_in(); yo.done(30); wyo = answers(yo)
                xo, wxo, hxo, rco = parked('HP13-xold', ARGS.old_exe)
                def fd(p, q):
                    for i in range(min(len(p), len(q))):
                        if p[i] != q[i]: return i
                    return -1 if len(p) == len(q) else min(len(p), len(q))
                written('HP13old', 'on %s: the uninterrupted answers %s v2.173\'s; parked: UNPARKED %s, answer 2 %s the uninterrupted (the first difference at character %d)' % (
                    os.path.basename(ARGS.old_exe), '=' if (wyo.get(1), wyo.get(2)) == (wy.get(1), wy.get(2)) else 'DIFFER from', 'UNPARKED before turn 2' in hxo, '=' if wxo.get(2) == wyo.get(2) else 'DIFFERS from', fd(wxo.get(2, ''), wyo.get(2, ''))))
        stop(a)
    # ======== HP14: HS-O2 (2a) with guesses: a head opened with turns 1-2 and their records gives answer 3 and its record
    if 'HP14' in names:
        k = Key('HP14-a'); a = Member('HP14-a', k, {'MT_BLOCK_RS': '8'}, real=True)
        h0 = Head('HP14-whole', MTP); h0.send(open_msg(addrs([a]), record=True)); h0.wait(evk('ready'), 300)
        es = [converse(h0, t, m)[1] for t, m in ((T1, 45), (T2, 40), (T3, 40))]; h0.close_in(); h0.done(30); w = answers(h0); recs = [e and e.get('rec') for e in es]
        h2 = Head('HP14-r2', MTP); h2.send(open_msg(addrs([a]), record=True, resume=[{'user': T1, 'answer': w.get(1, ''), 'rec': recs[0]}, {'user': T2, 'answer': w.get(2, ''), 'rec': recs[1]}])); _, y2 = h2.wait(evk('ready'), 300)
        f3 = converse(h2, T3, 40)[1]; h2.close_in(); rc = h2.done(30); an = answers(h2)
        g = sum(len(x[2]) for r in recs[:2] if r for x in r['steps'] if isinstance(x, list)); kept = sum(x[0] for r in recs[:2] if r for x in r['steps'] if isinstance(x, list))
        ok = all(recs) and y2 is not None and y2['positions']['used'] == es[1]['positions']['used'] and an.get(1) == w.get(3) and f3 is not None and rec_nop(f3.get('rec')) == rec_nop(recs[2]) and 'records check' in h2.text_log() and rc == 0
        result('HP14', ok, 'the records of answers 1-2: %d guesses, %d kept, steps cut at their limit %d and %d; resumed after turn 2: ready used %s (%s), answer 3 %s the uninterrupted head\'s (%d chars), its record %s; exit %s' % (
            g, kept, n_cut(recs[0]), n_cut(recs[1]), y2 and y2['positions']['used'], es[1] and es[1]['positions']['used'], '=' if an.get(1) == w.get(3) else 'DIFFERS from', len(w.get(3, '')), '=' if f3 and f3.get('rec') == recs[2] else 'DIFFERS', rc))
        stop(a)

def cases_490():   # round 490 (block-layer-spec 7z's "Its count", HS-I35; G.37 (a))
    names = [x for x in ('HP15', 'HP15b', 'HP15c', 'HP15old') if x in ONLY]
    if not names: return
    import copy
    AUTO = {'MT_BLOCK_MTP': 'auto', 'MT_BLOCK_RS': '8'}
    def kline(h):   # its "MTP auto: k N ..." line: (N, the rest of the line)
        m = re.search(r'MTP auto: k (\d+)([^\n]*)', h.text_log()); return (int(m.group(1)), m.group(2).strip()) if m else (None, '')
    def fd(p, q):
        for i in range(min(len(p), len(q))):
            if p[i] != q[i]: return i
        return -1 if len(p) == len(q) else min(len(p), len(q))
    def guesses(r): return sorted(set(len(x[2]) for x in (r or {}).get('steps', []) if isinstance(x, list)))
    k = Key('HP15-a'); a = Member('HP15-a', k, {'MT_BLOCK_RS': '8'}, real=True)
    h0 = Head('HP15-whole', AUTO); h0.send(open_msg(addrs([a]), record=True)); h0.wait(evk('ready'), 300)
    e1 = converse(h0, T1, 45)[1]; e2 = converse(h0, T2, 40)[1]; h0.close_in(); rc0 = h0.done(30); w = answers(h0); k0 = kline(h0)
    recs = [e and e.get('rec') for e in (e1, e2)]
    log('HP15: the uninterrupted head: MTP auto k %s (%s); ends %s; its records\' k %s, guesses a step %s; exit %s' % (
        k0[0], k0[1][:90], [e and e['reason'] for e in (e1, e2)], [r and r.get('k') for r in recs], [guesses(r) for r in recs], rc0))
    r1e = {'user': T1, 'answer': w.get(1, '')}
    def resumed(tag, env, rec1, exe=None):   # a head opened with turn 1 and this record, asked turn 2
        h = Head(tag, env, exe); h.send(open_msg(addrs([a]), record=True, resume=[dict(r1e, rec=rec1)])); _, y = h.wait(evk('ready'), 300)
        f = converse(h, T2, 40)[1]; h.close_in(); rc = h.done(30); return h, y, f, answers(h), rc
    if 'HP15' in names:
        h1, y1, f1, an1, rc1 = resumed('HP15-r', dict(AUTO, MT_BLOCK_MTP_P='0.01'), recs[0]); k1 = kline(h1)
        ok = (all(recs) and k0[0] == 2 and recs[0].get('k') == 2 and recs[1].get('k') == 2 and k1[0] == 2 and k1[1].startswith(", the resume's newest record's count")
              and 'records check' in h1.text_log() and y1 is not None and an1.get(1) == w.get(2) and f1 is not None and f1.get('rec') == recs[1] and rc0 == 0 and rc1 == 0)
        result('HP15', ok, 'the uninterrupted head k %s, its records\' k %s; resumed after turn 1 under auto with p 0.01: k %s (%s), %s; answer 2 %s the uninterrupted head\'s (%d chars), its record %s (k %s); exits %s %s' % (
            k0[0], [r and r.get('k') for r in recs], k1[0], k1[1][:80], 'the records check' if 'records check' in h1.text_log() else 'NOT the records path',
            '=' if an1.get(1) == w.get(2) else 'DIFFERS from (at character %d)' % fd(an1.get(1, ''), w.get(2, '')), len(w.get(2, '')), '=' if f1 and f1.get('rec') == recs[1] else 'DIFFERS', f1 and (f1.get('rec') or {}).get('k'), rc0, rc1))
    if 'HP15b' in names and recs[0]:
        hb, yb, fb, anb, rcb = resumed('HP15b', {'MT_BLOCK_MTP': '3', 'MT_BLOCK_RS': '8'}, recs[0])
        line = re.search(r"SERVE: the resume's newest record was written with (\d+) guesses a step, this head takes (\d+)", hb.text_log())
        written('HP15b', 'resumed under a fixed MT_BLOCK_MTP 3: the line %s; no MTP auto line %s; answer 2 %s the uninterrupted head\'s; its record\'s k %s, guesses a step %s; exit %s' % (
            line and line.group(0), kline(hb)[0] is None, '=' if anb.get(1) == w.get(2) else 'DIFFERS from (at character %d)' % fd(anb.get(1, ''), w.get(2, '')), fb and (fb.get('rec') or {}).get('k'), guesses(fb and fb.get('rec')), rcb))
    if 'HP15c' in names and recs[0]:
        r0 = copy.deepcopy(recs[0]); r0.pop('k', None)
        hc, yc, fc, anc, rcc = resumed('HP15c', dict(AUTO, MT_BLOCK_MTP_P='0.01'), r0); kc = kline(hc)
        written('HP15c', 'turn 1\'s record with its k taken out, under auto with p 0.01: %s; k %s (%s); answer 2 %s the uninterrupted head\'s; its record\'s k %s, guesses a step %s; exit %s' % (
            'the records check' if 'records check' in hc.text_log() else 'NOT the records path', kc[0], kc[1][-80:], '=' if anc.get(1) == w.get(2) else 'DIFFERS from (at character %d)' % fd(anc.get(1, ''), w.get(2, '')),
            fc and (fc.get('rec') or {}).get('k'), guesses(fc and fc.get('rec')), rcc))
    if 'HP15old' in names and ARGS.old_exe and recs[0]:
        ho, yo, fo, ano, rco = resumed('HP15old', dict(AUTO, MT_BLOCK_MTP_P='0.01'), recs[0], ARGS.old_exe); ko = kline(ho)
        written('HP15old', 'HP15\'s resumed head on %s: %s; k %s; answer 2 %s the uninterrupted head\'s; its record\'s steps %s the uninterrupted one\'s (guesses a step %s); exit %s' % (
            os.path.basename(ARGS.old_exe), 'the records check' if 'records check' in ho.text_log() else 'NOT the records path', ko[0], '=' if ano.get(1) == w.get(2) else 'DIFFERS from (at character %d)' % fd(ano.get(1, ''), w.get(2, '')),
            '=' if fo and (fo.get('rec') or {}).get('steps') == recs[1].get('steps') else 'DIFFER from', guesses(fo and fo.get('rec')), rco))
    stop(a)

def cases_494():   # round 494 (block-layer-spec 7z's rec_max, G.37 (b), HS-I38)
    if 'HP16' not in ONLY: return
    k = Key('HP16-a'); a = Member('HP16-a', k)
    h1 = Head('HP16-200', {'MT_BLOCK_TEST_REC_MAX': '200'}); h1.send(open_msg(addrs([a]), record=True, rec_max=65536)); h1.wait(evk('ready'), 300)
    e1 = converse(h1, T1, 40)[1]; h1.close_in(); rc1 = h1.done(30); l1 = re.search(r"SERVE: the answer of turn 1's record is (\d+) bytes of steps, over its bound \(200\): no rec", h1.text_log())
    h2 = Head('HP16-128k'); h2.send(open_msg(addrs([a]), record=True, rec_max=131072)); h2.wait(evk('ready'), 300)
    e2 = converse(h2, T1, 40)[1]; h2.close_in(); rc2 = h2.done(30)
    h3 = Head('HP16-bad'); got = []
    for bad in (65535, 917505, 'x', 1.5):
        n0 = h3.count(); h3.send(open_msg(addrs([a]), record=True, rec_max=bad)); _, ev = h3.wait(evk('refused'), 30, n0); got.append(ev and (ev.get('op'), ev.get('code'), ev.get('field')))
    h3.close_in(); rc3 = h3.done(30)
    ok = (e1 is not None and e1['reason'] == 'done' and 'rec' not in e1 and l1 is not None and int(l1.group(1)) > 200 and rc1 == 0 and e2 is not None and e2['reason'] == 'done' and isinstance(e2.get('rec'), dict)
          and rc2 == 0 and got == [('open', 'bad_field', 'rec_max')] * 4 and not any(x.get('ev') == 'ready' for x in h3.ev))
    result('HP16', ok, 'with the test switch 200 and rec_max 65,536: end %s, rec %s, the line %s; with rec_max 131,072: end %s, rec %s (%s bytes); four opens refused %s; exits %s %s %s' % (
        e1 and e1['reason'], e1 is not None and 'rec' in e1, l1 and l1.group(0)[:100], e2 and e2['reason'], e2 is not None and 'rec' in e2, e2 and e2.get('rec') and len(json.dumps(e2['rec'])), got, rc1, rc2, rc3))
    stop(a)

def cases_954():   # round 954 (block-layer-spec 7z, HS-O5, HS-I39): a resumed conversation's stopped answer continued
    names = [x for x in ('HP17', 'HP17m', 'HP17f', 'HP17b', 'HP18') if x in ONLY]
    if not names: return
    MTP = {'MT_BLOCK_MTP': '3', 'MT_BLOCK_RS': '8'}
    def stop_after(h, n0, k_words, limit=240):   # the words events from n0 until k_words words were told, then a stop: its end
        cnt = 0; i = n0
        while cnt < k_words:
            i, e = h.wait(evk('words'), limit, i)
            if e is None: break
            cnt += e.get('n', 1); i += 1
        h.send({'op': 'stop'}); return h.wait(evk('end'), 120, n0)[1]
    def cont(h, mw, limit=300):   # a continue: (the events' count before it, its end)
        n0 = h.count(); h.send({'op': 'continue', 'max_words': mw}); return n0, h.wait(evk('end'), limit, n0)[1]
    def nop(r): return {k: v for k, v in r.items() if k != 'p'} if r else None   # a record but for its process index (round 786: 1 the first head, 2 the resumed one)
    def told(h, n0): return sum(e.get('n', 0) for e in h.ev[n0:] if e.get('ev') == 'words') - sum(e.get('n', 0) for e in h.ev[n0:] if e.get('ev') == 'retract')
    def whole(tag, a, env, pre, last, record=True):   # the uninterrupted head: the turns before to their ends, `last` stopped after 12 words and continued 40 more, then T3
        h = Head(tag, env); h.send(open_msg(addrs([a]), record=record)); h.wait(evk('ready'), 300)
        es = [converse(h, t, 40)[1] for t in pre]; j = len(pre) + 1
        n0 = h.count(); h.send({'op': 'turn', 'text': last, 'max_words': 120}); e1 = stop_after(h, n0, 12); wa = answers(h); t1 = wa.get(j, '')
        _, e2 = cont(h, 40); t2 = answers(h).get(j, '')
        e3 = converse(h, T3, 30)[1]; t3 = answers(h).get(j + 1, ''); h.close_in(); rc = h.done(30)
        return {'h': h, 'es': es, 'pre': wa, 'e1': e1, 't1': t1, 'e2': e2, 't2': t2, 'e3': e3, 't3': t3, 'rc': rc}
    def resumed(tag, a, env, W, pre, last, record=True, with_rec=True, follow=True):   # a head opened with those turns, the last marked stopped; a continue (40 more), then T3
        rs = []
        for i, u in enumerate(pre):
            x = {'user': u, 'answer': W['pre'].get(i + 1, '')}
            if with_rec: x['rec'] = W['es'][i].get('rec')
            rs.append(x)
        x = {'user': last, 'answer': W['t1'], 'stopped': True}
        if with_rec: x['rec'] = W['e1'].get('rec')
        h = Head(tag, env); h.send(open_msg(addrs([a]), record=record, resume=rs + [x])); iy, y = h.wait(evk('ready'), 300)
        n0, f2 = cont(h, 40); c = answers(h).get(1, ''); n1 = h.count(); hl2 = h.text_log()
        turns2 = sorted(set(e.get('turn') for e in h.ev[(iy or 0):n1] if e.get('ev') in ('words', 'end'))); n_told = told(h, n0)
        f3 = converse(h, T3, 30)[1] if follow else None; c3 = answers(h).get(2, ''); h.close_in(); rc = h.done(30)
        return {'h': h, 'y': y, 'f2': f2, 'c': c, 'f3': f3, 'c3': c3, 'rc': rc, 'hl2': hl2, 'turns2': turns2, 'told': n_told}
    NOPG = {'MT_BLOCK_PAGING_PAGES': '0'}   # a lab switch, named: the member's own paging rule off (A.19 (c): this PC's other programs' page writes lowered its offer to 0 in the first run, and the turn after the continue found no place)
    def rec_case(name, env, env_m, pre, last, real=True):
        k = Key(name + '-a'); a = Member(name + '-a', k, dict(NOPG, **(env_m or {})), real=real)
        W = whole(name + '-whole', a, env, pre, last); e1, e2, e3 = W['e1'], W['e2'], W['e3']
        if not (e1 and e1['reason'] == 'stopped' and 'code' not in e1 and e1.get('rec') and e2 and e3 and all(x and x.get('rec') for x in W['es'])):
            result(name, False, 'the uninterrupted head did not run as written: the stopped end %s, its continue\'s end %s, the turn after %s; exit %s' % (e1 and (e1['reason'], e1.get('code'), e1['words'], 'rec' in e1), e2 and e2['reason'], e3 and e3['reason'], W['rc']))
            stop(a); return
        R = resumed(name + '-r', a, env, W, pre, last); y, f2, f3 = R['y'], R['f2'], R['f3']; more = W['t2'][len(W['t1']):]; hl = R['h'].text_log()
        same = R['c'] == more and more != ''; rec2 = f2 is not None and bool(f2.get('rec')) and nop(f2.get('rec')) == nop(e2.get('rec'))
        same3 = R['c3'] == W['t3'] and W['t3'] != ''; rec3 = f3 is not None and bool(f3.get('rec')) and nop(f3.get('rec')) == nop(e3.get('rec'))
        no_turn = not re.search(r'(?m)^TURN ', R['hl2'])
        ok = (y is not None and y['positions']['used'] == e1['positions']['used'] and f2 is not None and f2['turn'] == 1 and 'code' not in f2 and same and R['turns2'] == [1]
              and f2['reason'] == e2['reason'] and f2['words'] == e2['words'] and f2['positions']['used'] == e2['positions']['used'] and rec2
              and 'the resume\'s records check' in hl and 'goes on as turn 1' in hl and 'its record replayed' in hl and no_turn and 'does not check' not in R['h'].text_err()
              and f3 is not None and f3['turn'] == 2 and f3['reason'] == e3['reason'] and same3 and rec3 and W['rc'] == 0 and R['rc'] == 0)
        g = sum(len(x[2]) for x in e2['rec']['steps'] if isinstance(x, list)); kept = sum(x[0] for x in e2['rec']['steps'] if isinstance(x, list))
        result(name, ok, 'stopped at %s words (used %s), continued to %s (%s; %d guesses in its record, %d kept); resumed with %d turns, the last marked: ready used %s; its continue: turn %s, end %s at %s words (used %s), its words %s the uninterrupted continue\'s (%d chars), its rec %s but for p (%s against %s; from %s against %s), events of turns %s, no TURN line %s; the turn after: %s, its text %s, its rec %s; exits %s %s' % (
            e1['words'], e1['positions']['used'], e2['words'], e2['reason'], g, kept, len(pre) + 1, y and y['positions']['used'], f2 and f2['turn'], f2 and f2['reason'], f2 and f2['words'], f2 and f2['positions']['used'],
            '=' if same else 'DIFFER from', len(more), '=' if rec2 else 'DIFFERS', f2 and (f2.get('rec') or {}).get('p'), e2['rec'].get('p'), f2 and (f2.get('rec') or {}).get('from'), e2['rec'].get('from'), R['turns2'], no_turn,
            f3 and f3['reason'], '=' if same3 else 'DIFFERS', '=' if rec3 else 'DIFFERS', W['rc'], R['rc']))
        stop(a)
    if 'HP17' in names: rec_case('HP17', {}, None, [], T1)
    if 'HP17m' in names: rec_case('HP17m', MTP, {'MT_BLOCK_RS': '8'}, [], T1)
    if 'HP17f' in names: rec_case('HP17f', MTP, {'MT_BLOCK_RS': '8', 'MT_BLOCK_DELAY_MS': '100'}, [], T1, real=False)   # HP17m on a fake member (the head with its guesser and a real member did not fit this PC's free memory on 8 Dec)
    if 'HP17b' in names: rec_case('HP17b', {}, None, [T1], T2)
    # ======== HP18: no record: the text path (D6). Its reference the plain head given the stopped answer's text (MT_BLOCK_PREFIX_FILE)
    if 'HP18' in names:
        k = Key('HP18-a'); a = Member('HP18-a', k, NOPG, real=True)
        W = whole('HP18-whole', a, {}, [], T1, record=False); e1, e2 = W['e1'], W['e2']
        if not (e1 and e1['reason'] == 'stopped' and 'code' not in e1 and e2):
            result('HP18', False, 'the uninterrupted head did not run as written: the stopped end %s, its continue\'s end %s; exit %s' % (e1 and (e1['reason'], e1.get('code'), e1['words']), e2 and e2['reason'], W['rc']))
            stop(a); return
        R = resumed('HP18-r', a, {}, W, [], T1, record=False, with_rec=False, follow=False); y, f2 = R['y'], R['f2']; hl = R['h'].text_log()
        pf, xf, out = F('HP18-ref-prompt.txt'), F('HP18-ref-prefix.txt'), F('HP18-ref.txt')
        open(pf, 'w', encoding='utf-8', newline='\n').write(T1); open(xf, 'wb').write(W['t1'].encode('utf-8'))
        e = dict(os.environ); e.update(BASE_ENV); e.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_TAIL': 'none', 'MT_BLOCK_PREFIX_FILE': xf})
        guard(5.0, 'head HP18-ref')
        subprocess.run([ARGS.exe, 'head', ARGS.model, '25', '39', out, str(a.port)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
        s = open(out, 'rb').read().replace(b'\r\n', b'\n') if os.path.exists(out) else b''; i = s.find(b'\nTEXT ')
        ref = ((s[i + 6:-1] if s.endswith(b'\n') else s[i + 6:]).decode('utf-8', 'perbyte')) if i >= 0 else None
        if ref is not None and ref.startswith(W['t1']) and ref != R['c']: ref = ref[len(W['t1']):]   # a TEXT that holds the prefix too
        same = ref is not None and R['c'] == ref and ref != ''; as_whole = R['c'] == W['t2'][len(W['t1']):]
        count = f2 is not None and f2['words'] == e1['words'] + R['told']
        quiet_ = 'records check' not in hl and 'does not check' not in R['h'].text_err() and 'goes on as turn 1' in hl and 'from its text' in hl
        # with record on: its rec starts with its prompt's words (a cut); the next open's records check
        R2 = resumed('HP18-rrec', a, {}, W, [], T1, record=True, with_rec=False, follow=False); g2 = R2['f2']; rc_ = g2.get('rec') if g2 else None
        h3 = Head('HP18-next'); h3.send(open_msg(addrs([a]), record=True, resume=[{'user': T1, 'answer': W['t1'] + R2['c'], 'rec': rc_}])); _, y3 = h3.wait(evk('ready'), 300); h3.close_in(); rc3 = h3.done(30)
        next_ok = rec_cut(rc_) and R2['c'] == R['c'] and y3 is not None and g2 is not None   # its rec starts with its prompt's words; what the next open says of it is written down (one turn's cut is no resumed prompt's shape: hs::units)
        l3 = re.search(r"HEAD-SERVE: the resume's record of turn \d+ does not check \(([^\n]*)\)", h3.text_err()); said3 = 'its records check' if "the resume's records check" in h3.text_log() else ('does not check (%s): its text read again' % l3.group(1)) if l3 else '?'
        ok = (y is not None and f2 is not None and f2['turn'] == 1 and 'code' not in f2 and 'rec' not in f2 and R['turns2'] == [1] and same and count and quiet_ and next_ok and said3 == 'its records check' and W['rc'] == 0 and R['rc'] == 0 and R2['rc'] == 0 and rc3 == 0)   # round 963: judged (v2.234's units1: one turn's cut record has its units)
        result('HP18', ok, 'stopped at %s words; resumed with its text marked, no record: ready used %s; its continue: turn %s, end %s at %s words (the stopped end\'s %s and %s told: %s), its words %s the plain head\'s given the text (%d chars; %s the uninterrupted continue\'s), events of turns %s, its lines %s; with record on: its rec starts with a cut %s, its words the first run\'s %s; the next open: %s (ready used %s, that end\'s %s); exits %s %s %s %s' % (
            e1['words'], y and y['positions']['used'], f2 and f2['turn'], f2 and f2['reason'], f2 and f2['words'], e1['words'], R['told'], 'the count holds' if count else 'ANOTHER COUNT', '=' if same else 'DIFFER from', len(ref or ''),
            '=' if as_whole else 'not', R['turns2'], quiet_, rec_cut(rc_), R2['c'] == R['c'], said3, y3 and y3['positions']['used'], g2 and g2['positions']['used'], W['rc'], R['rc'], R2['rc'], rc3))
        stop(a)

if __name__ == '__main__':
    log('round 460 test_restart on %s (the model %s), free RAM %.1f GB, out results\\%s, %s' % (os.path.basename(ARGS.exe), os.path.basename(ARGS.model), avail_gb(), os.path.relpath(ARGS.out, os.path.join(TREE, r'results')), time.strftime('%H:%M:%S')))
    t0 = time.time()
    try: cases(); cases_467(); cases_481(); cases_482(); cases_490(); cases_494(); cases_954()
    finally: _kill_all()
    n_ok = sum(1 for _, ok in RESULTS if ok)
    log('SUMMARY: %d of %d passed in %.0f s' % (n_ok, len(RESULTS), time.time() - t0))
    sys.exit(0 if n_ok == len(RESULTS) else 1)
