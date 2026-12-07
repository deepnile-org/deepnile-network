# Round 450 (docs\block-layer-spec.md 7z's `choose`, HS-O1, HS-I23 to HS-I26; chain-spec 19.3c): head-serve finding its members by their
# cards within the conversation's reach, driven over its standard input and output as the engine drives it. The mini 35B's head on the
# CPU (CUDA_VISIBLE_DEVICES=-1, MT_BLOCK_HEAD_NGL=0); HC1 with real members of the mini on the CPU (MT_BLOCK_NGL 0, the file shared:
# MT_BLOCK_SHARE_WEIGHTS=1), the other cases with fake members (chain-spec 15); every model process under memguard's guard.
# Each member writes its own card (MT_BLOCK_CARD_OUT, MT_BLOCK_CARD_D 8) into the head's folder (MT_BLOCK_CARDS, MT_BLOCK_CARD_DMIN 8), the
# lab's stand-in for its node's view; an own device's `.route` (OWN 1) is written beside its card; a card whose member must never be
# touched (a stranger's; a friend's under mine) carries a `.route` to the case's counting listener, so a probe or a join would be counted.
#   HC1  the cards alone, real members: this device's (the head's own key file) and own (its route's OWN 1); reach mine
#   HC2  reach mine: this device's taken, a friend's and a stranger's not candidates (never touched)
#   HC3  reach friends: this device's and a friend's taken, a stranger's never touched
#   HC4  a failing candidate replaced: a friend's private member that names no one refuses; the next joined at once
#   HC5  no card within the reach (a stranger's only): end failed no_chain, the stranger never touched
#   HC6  the card comes 2 s after the turn: taken, end done
#   HC7  a half-filled chain (two blocks, the second only a stranger's): end failed no_chain, the first block's member told goodbye
#   HC8  the lead lost mid-answer: replaced from the cards within the reach, the stranger never touched, the text the reference's
#   HC9  a friend taken out of the head's friends file mid-answer: REACH, released as under notice, another serving (HS-I25)
#   HC10 the measure on the binary before (choose refused not_built), and an open without choose reads no card (HS-I24)
#   HC11 HC9 with the friend's card leaving the folder at the same moment (the node's FR-I2): released all the same
#   HC12 a card whose member is gone (own by its route): tried, its join fails, this device's member serves
#   HC17 (round 480, E.17 (a); only with --only and --units) the units template: a block of 30-34 takes a card of the run 25-34 by the
#        open's modelhex, real members; HC18 the same open without modelhex: not taken; HC17b a modelhex of another model; HC17c refusals
#   HC23-HC27 (round 492, E.17 (b); only with --only and --units) the open's "cuts":"choose": the slices chosen at the first turn over the
#        cards within the reach (HC23), a stranger's run never a node (HC24), a resumed conversation's own slices from its record (HC25), the
#        refusals (HC26), a record's cuts off the template (HC27)
#   python tools\mt-block\suite\test_choose.py [--units <units.txt>] [--exe llama.cpp-mt-r278b\mt-block-r452.exe] [--old-exe ...\mt-block-r422b.exe] [--only HC1,HC2]
# Prints one line a case and a summary; writes every process's log under --out.
import argparse, json, os, re, shutil, socket, subprocess, sys, threading, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place

ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r452.exe'))
ap.add_argument('--old-exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r422b.exe'))
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--only', default='')
ap.add_argument('--units', default='')   # round 480: a real template's units.txt (experiments\r480-units.py) for HC17-HC18
ap.add_argument('--out', default=os.path.join(os.path.join(TREE, r'results\r450-r459\r450'), 'hc-' + time.strftime('%H%M%S')))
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
    with open(os.path.join(ARGS.out, 'hc.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-5s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(name): return os.path.join(ARGS.out, name)
def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''

BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
P = [42400 + (os.getpid() % 150) * 10]
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 42400
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()

class Key:   # a seed's 64 hex is a key file mt-id.h reads; its public key from the suite's ed25519.py
    def __init__(self, tag):
        self.seed = os.urandom(32); self.hex = ed25519.public_key(self.seed).hex(); self.file = F(tag + '.key')
        open(self.file, 'w', newline='\n').write(self.seed.hex() + '\n')
SEQ = [10]
def write_offer(path, **kw):
    SEQ[0] += 1; o = {'v': 1, 'seq': SEQ[0], 'stop_now': False}; o.update(kw)
    open(path + '.tmp', 'w', newline='\n').write(json.dumps(o)); os.replace(path + '.tmp', path)
def write_friends(path, keys): open(path + '.tmp', 'w', newline='\n').write(''.join(k + '\n' for k in keys)); os.replace(path + '.tmp', path)
def write_route(card_path, port_, own, net):   # directory-spec 10.3's route line beside the card: host port net own
    rp = card_path[:-5] + '.route'; open(rp + '.tmp', 'w', newline='\n').write('127.0.0.1 %d %s %d\n' % (port_, net, 1 if own else 0)); os.replace(rp + '.tmp', rp)

class Counter:   # a listener that only counts connections: a card's route to it says whether the head ever touched that card
    def __init__(self):
        self.s = socket.socket(); self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); self.port = port(); self.s.bind(('127.0.0.1', self.port)); self.s.listen(16); self.n = 0
        threading.Thread(target=self._run, daemon=True).start()
    def _run(self):
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            self.n += 1
            try: c.close()
            except OSError: pass

class Member:   # a member of the mini's layers split.. on this PC (fake unless real), with its own key, its card into a folder
    def __init__(self, tag, key, card_dir=None, env=None, real=False, split=25, end=None, wait_card=True):
        self.port, self.tag, self.key = port(), tag, key
        e = dict(os.environ); e.update(BASE_ENV)
        e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1', 'MT_BLOCK_KEY_FILE': key.file})
        if real: e['MT_BLOCK_NGL'] = '0'
        else: e['MT_BLOCK_FAKE'] = '1'
        self.card = os.path.join(card_dir, tag + '.card') if card_dir else None
        if self.card: e.update({'MT_BLOCK_CARD_OUT': self.card, 'MT_BLOCK_CARD_D': '8'})
        e.update(env or {})
        guard(2.5 if real else 0.05, 'member ' + tag)
        self.out = F(tag + '.txt')
        self.p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, str(split), str(self.port)] + ([str(end)] if end else []), stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < 300:
            if 'MEMBER ready' in self.text() or self.p.poll() is not None: break
            time.sleep(0.2)
        self.ready = 'MEMBER ready' in self.text()
        if self.card and wait_card:
            while time.time() - t0 < 120 and not os.path.exists(self.card): time.sleep(0.2)
    def text(self): return rd(self.out)
    def kill(self):
        try: self.p.kill()
        except Exception: pass
def stop(*ms):
    for m in ms: m.kill()
    time.sleep(0.5)

class Head:   # head-serve as the engine sees it
    def __init__(self, tag, env=None, exe=None):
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
        try: self.p.stdin.write((json.dumps(x) + '\n').encode('utf-8')); self.p.stdin.flush()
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
    def text_err(self):
        try: return open(self.errp, 'rb').read().decode('utf-8', 'replace')
        except OSError: return ''
    def done(self, limit=30):
        try: self.p.wait(limit)
        except subprocess.TimeoutExpired: self.p.kill(); return None
        try:   # run 3's addition: every event kept beside the head's log, for a reading after the run
            with open(F(self.tag + '.events.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
                for e in self.ev: f.write(json.dumps(e, ensure_ascii=False) + '\n')
        except OSError: pass
        return self.p.returncode

def evk(name, **kw): return lambda e: e.get('ev') == name and all(e.get(k) == v for k, v in kw.items())
def open_msg(**kw):
    m = {'op': 'open', 'model': ARGS.model, 'split': 25, 'layout': None, 'cuts': None, 'reach': 'mine', 'tier': None, 'choose': True, 'tail': 'none'}
    m.update(kw); return m
def answer(h):
    a = ''
    for e in h.ev:
        if e.get('ev') == 'words' and e.get('turn') == 1: a += e['text']
        elif e.get('ev') == 'retract': a = a[:len(a) - e['chars']]
    return a
def head_env(cards, key, friends=None, **kw):
    e = {'MT_BLOCK_CARDS': cards, 'MT_BLOCK_CARD_DMIN': '8', 'MT_BLOCK_WANT': '2', 'MT_BLOCK_KEY_FILE': key.file, 'MT_BLOCK_CARDS_POLL_MS': '200'}
    if friends: e['MT_BLOCK_FRIENDS'] = friends
    e.update(kw); return e

T1 = 'Explain in plain English how a home router decides which incoming packets to let in. zq-marker-450'
REFS = {}
def ref_text(n_words, members, tag):   # the plain head's text with these members given (HS-I7: max_words N is n_gen N - 1)
    if tag in REFS: return REFS[tag]
    pf, out = F(tag + '-prompt.txt'), F(tag + '.txt')
    open(pf, 'w', encoding='utf-8', newline='\n').write(T1)
    e = dict(os.environ); e.update(BASE_ENV); e['MT_BLOCK_PROMPT_FILE'] = pf; e['MT_BLOCK_TAIL'] = 'none'
    guard(5.0, 'head ' + tag)
    subprocess.run([ARGS.exe, 'head', ARGS.model, '25', str(n_words - 1), out, ','.join(str(m.port) for m in members)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
    s = open(out, 'rb').read().replace(b'\r\n', b'\n'); i = s.find(b'\nTEXT ')
    t = (s[i + 6:-1] if s.endswith(b'\n') else s[i + 6:]) if i >= 0 else None
    REFS[tag] = None if t is None else t.decode('utf-8', 'perbyte'); return REFS[tag]   # run 2's mend: a byte of no whole character as U+FFFD, one a byte (7z's rule, test_head_serve's)
import codecs
codecs.register_error('perbyte', lambda e: ('�' * (e.end - e.start), e.end))

T2 = 'Now say it again in one short sentence.'   # round 461: a second turn (HC14, HC16)
def ref_turns(turns, n_words, members, tag):   # round 461: the plain head's text for these turns (a turns file), these members given
    if tag in REFS: return REFS[tag]
    pf, tf, out = F(tag + '-prompt.txt'), F(tag + '-turns.txt'), F(tag + '.txt')
    open(pf, 'w', encoding='utf-8', newline='\n').write(turns[0])
    open(tf, 'w', encoding='utf-8', newline='\n').write(''.join(json.dumps(t, ensure_ascii=False) + '\n' for t in turns[1:]))
    e = dict(os.environ); e.update(BASE_ENV); e['MT_BLOCK_PROMPT_FILE'] = pf; e['MT_BLOCK_TURNS_FILE'] = tf; e['MT_BLOCK_TAIL'] = 'none'
    guard(5.0, 'head ' + tag)
    subprocess.run([ARGS.exe, 'head', ARGS.model, '25', str(n_words - 1), out, ','.join(str(m.port) for m in members)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
    s = open(out, 'rb').read().replace(b'\r\n', b'\n'); i = s.find(b'\nTEXT ')
    t = (s[i + 6:-1] if s.endswith(b'\n') else s[i + 6:]) if i >= 0 else None
    REFS[tag] = None if t is None else t.decode('utf-8', 'perbyte'); return REFS[tag]
def answers_all(h):   # round 461: every answer's words, in order, each retract applied across answers
    a = {}
    for e in h.ev:
        if e.get('ev') == 'words': a[e['turn']] = a.get(e['turn'], '') + e['text']
        elif e.get('ev') == 'retract':
            c = e['chars']
            for t in sorted(a, reverse=True):
                k = min(c, len(a[t])); a[t] = a[t][:len(a[t]) - k]; c -= k
                if c == 0: break
    return ''.join(a[t] for t in sorted(a))
def steps_of(hl, port_):   # round 461: the STEPs the head's BYTES line counts for the member at that port (-1: no line)
    m = re.search(r'BYTES member \d+ \(port %d,[^\n]*? in (\d+) STEPs' % port_, hl); return int(m.group(1)) if m else -1

def cards_dir(tag):
    d = F(tag + '-cards'); os.makedirs(d, exist_ok=True); return d
def joins_of(h): return re.findall(r'chosen at the start from its card \(its reach: ([^;]+);', h.text_log())   # the joins that succeeded (only they write the reason)
def tried_of(h): return sorted(set(int(x) for x in re.findall(r'^step 0: member (\d+) \(port', h.text_log(), re.M)))   # run 3's mend: every member the start tried

def run_turn(h, mw=40, limit=240):   # open sent before; ready, then one turn to its end
    i, r = h.wait(evk('ready'), 300)
    if r is None: return None, None
    n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': mw})
    return r, h.wait(evk('end'), limit, n0)[1]

def cases():
    # ======== HC1: real members, the cards alone (this device's and own), reach mine
    if want('HC1'):
        d = cards_dir('HC1'); ka, kb = Key('HC1-a'), Key('HC1-b')
        a = Member('HC1-a', ka, d, real=True); b = Member('HC1-b', kb, d, real=True)
        write_route(b.card, b.port, True, '10.98')
        ref = ref_text(40, [a], 'HC1-ref')
        h = Head('HC1', head_env(d, ka)); h.send(open_msg(reach='mine'))
        r, e = run_turn(h); h.close_in(); rc = h.done(30)
        kinds = [x['ev'] for x in h.ev]; wi = kinds.index('want') if 'want' in kinds else -1; ci = kinds.index('card') if 'card' in kinds else -1
        wev = h.ev[wi] if wi >= 0 else {}; hl = h.text_log(); m = re.search(r'^HEAD .*?, block ([0-9a-f]{32}) \(layers 25-39\)', hl, re.M)
        want_ok = wi >= 0 and ci > wi and kinds.count('want') == 1 and wev.get('blocks') and len(wev['blocks']) == 1 and wev['blocks'][0]['first'] == 25 and wev['blocks'][0]['last'] == 39 and m is not None and wev['blocks'][0]['model'] == m.group(1)
        ch = [x for x in h.ev if x.get('ev') == 'chain']; c0 = ch[0] if ch else {}
        txt = answer(h); same = ref is not None and txt == ref
        ok = a.ready and b.ready and want_ok and c0.get('own') == 2 and c0.get('friends') == 0 and c0.get('members') == 2 and e is not None and e['reason'] == 'done' and 'code' not in e and same and sorted(joins_of(h)) == ["own", "this device's"] and rc == 0
        result('HC1', ok, 'members ready %s/%s; want %s (before card: %s; the head\'s block %s); chain %s; end %s; joins %s; the text %s the plain head\'s with A given (%d chars); exit %s' % (
            a.ready, b.ready, wev.get('blocks'), ci > wi >= 0, m and m.group(1)[:8], {k: c0.get(k) for k in ('own', 'friends', 'members')}, e and (e['reason'], e.get('code')), joins_of(h), '=' if same else 'DIFFERS from', len(txt), rc))
        stop(a, b)

    # the fake set of HC2, HC3, HC10: A this device's, F a friend's, S a stranger's (its route to a counter)
    FAKE = {}
    def fake_set():
        if FAKE: return FAKE
        d = cards_dir('HC2'); ka, kf, ks = Key('HC2-a'), Key('HC2-f'), Key('HC2-s')
        a = Member('HC2-a', ka, d); f = Member('HC2-f', kf, d); s = Member('HC2-s', ks, d); cnt = Counter(); write_route(s.card, cnt.port, False, '10.97')
        ff = F('HC2.friends'); write_friends(ff, [ka.hex, kf.hex])
        FAKE.update(d=d, ka=ka, kf=kf, ks=ks, a=a, f=f, s=s, cnt=cnt, ff=ff, ref=ref_text(40, [a], 'HC2-ref'))
        return FAKE
    # ======== HC2: reach mine: A taken, F and S not candidates
    if want('HC2'):
        S = fake_set(); cnt0 = S['cnt'].n; fj0 = S['f'].text().count('JOIN session')
        h = Head('HC2', head_env(S['d'], S['ka'], S['ff'])); h.send(open_msg(reach='mine'))
        r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log()
        ch = [x for x in h.ev if x.get('ev') == 'chain']; c0 = ch[0] if ch else {}
        nf = ("a friend's (reach mine): not a candidate" in hl); ns = ("a stranger's (reach mine): not a candidate" in hl)
        same = S['ref'] is not None and answer(h) == S['ref']; fj = S['f'].text().count('JOIN session') - fj0; sc = S['cnt'].n - cnt0
        fl = [l for l in hl.splitlines() if (':%d ' % S['f'].port) in l or ('port %d)' % S['f'].port) in l or ('port %d,' % S['f'].port) in l]
        ok = e is not None and e['reason'] == 'done' and c0.get('own') == 1 and c0.get('friends') == 0 and c0.get('members') == 1 and nf and ns and fj == 0 and sc == 0 and joins_of(h) == ["this device's"] and same and rc == 0 \
             and fl and all('not a candidate' in l for l in fl)
        result('HC2', ok, 'chain %s; F said %s, S said %s; F joined %d times, its port in %d head lines (each the refusal: %s); S\'s listener %d connections; joins %s; end %s; the text %s the reference; exit %s' % (
            {k: c0.get(k) for k in ('own', 'friends', 'members')}, nf, ns, fj, len(fl), all('not a candidate' in l for l in fl), sc, joins_of(h), e and e['reason'], '=' if same else 'DIFFERS from', rc))
    # ======== HC3: reach friends: A and F taken, S never touched
    if want('HC3'):
        S = fake_set(); cnt0 = S['cnt'].n
        h = Head('HC3', head_env(S['d'], S['ka'], S['ff'])); h.send(open_msg(reach='friends'))
        r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log()
        ch = [x for x in h.ev if x.get('ev') == 'chain']; c0 = ch[0] if ch else {}
        same = S['ref'] is not None and answer(h) == S['ref']; sc = S['cnt'].n - cnt0
        ok = e is not None and e['reason'] == 'done' and c0.get('own') == 1 and c0.get('friends') == 1 and c0.get('members') == 2 and "a stranger's (reach friends): not a candidate" in hl and sc == 0 and sorted(joins_of(h)) == ["a friend's", "this device's"] and same and rc == 0
        result('HC3', ok, 'chain %s; S\'s listener %d connections; joins %s; end %s; the text %s the reference; exit %s' % ({k: c0.get(k) for k in ('own', 'friends', 'members')}, sc, joins_of(h), e and e['reason'], '=' if same else 'DIFFERS from', rc))
    # ======== HC10: (a) the binary before refuses choose; (b) an open without choose reads no card (HS-I24)
    if want('HC10'):
        S = fake_set(); cnt0 = S['cnt'].n
        ho = Head('HC10-old', head_env(S['d'], S['ka'], S['ff']), exe=ARGS.old_exe); ho.send(open_msg(reach='mine')); _, ro = ho.wait(evk('refused'), 30); ho.close_in(); rco = ho.done(15)
        h = Head('HC10-plain', head_env(S['d'], S['ka'], S['ff'])); h.send(open_msg(reach='friends', choose=False, members=['127.0.0.1:%d' % S['a'].port]))
        r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log()
        ch = [x for x in h.ev if x.get('ev') == 'chain']; c0 = ch[0] if ch else {}
        same = S['ref'] is not None and answer(h) == S['ref']
        ok_b = e is not None and e['reason'] == 'done' and 'CARD: ' not in hl and 'SERVE: choose' not in hl and c0.get('members') == 1 and not any(x.get('ev') == 'want' for x in h.ev) and S['cnt'].n == cnt0 and same and rc == 0
        result('HC10', ok_b, '(a) the binary before (written down): %s, exit %s; (b) no choose with MT_BLOCK_CARDS set: CARD lines %d, want events %d, chain members %s, end %s, the text %s the reference, exit %s' % (
            ro and (ro.get('code'), ro.get('field')), rco, hl.count('CARD: '), sum(1 for x in h.ev if x.get('ev') == 'want'), c0.get('members'), e and e['reason'], '=' if same else 'DIFFERS from', rc))
    # ======== HC4: a failing candidate replaced: X (a friend's key in the head's file) is private and names no one: it refuses this head
    if want('HC4'):
        S = fake_set(); d = cards_dir('HC4'); kx = Key('HC4-x'); off = F('HC4-x.offer'); write_offer(off, public=False); xf = F('HC4-x.friends'); write_friends(xf, [])
        x = Member('HC4-x', kx, d, {'MT_BLOCK_OFFER': off, 'MT_BLOCK_FRIENDS': xf, 'MT_BLOCK_FAKE_MS': '5,5'})
        for m in (S['a'], S['f']): shutil.copy(m.card, os.path.join(d, os.path.basename(m.card)))
        ff = F('HC4.friends'); write_friends(ff, [S['ka'].hex, S['kf'].hex, kx.hex])
        h = Head('HC4', head_env(d, S['ka'], ff)); h.send(open_msg(reach='friends'))
        r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log()
        ch = [z for z in h.ev if z.get('ev') == 'chain']; c0 = ch[0] if ch else {}
        xg = re.search(r'member \d+ \(port %d\) said ERROR [^\n]*every session of this member is in use' % x.port, hl); jn = joins_of(h); tr = tried_of(h)
        same = S['ref'] is not None and answer(h) == S['ref']
        ok = x.ready and xg is not None and len(tr) == 3 and len(jn) == 2 and c0.get('members') == 2 and e is not None and e['reason'] == 'done' and same and rc == 0
        result('HC4', ok, 'X refused the head: %s; members tried at the start %s; joins %d %s; chain %s; end %s; the text %s the reference; exit %s' % (bool(xg), tr, len(jn), jn, {k: c0.get(k) for k in ('own', 'friends', 'members')}, e and e['reason'], '=' if same else 'DIFFERS from', rc))
        stop(x)
    # ======== HC5: no card within the reach (a stranger's only): end failed no_chain
    if want('HC5'):
        S = fake_set(); d = cards_dir('HC5'); shutil.copy(S['s'].card, os.path.join(d, 'HC2-s.card')); shutil.copy(S['s'].card[:-5] + '.route', os.path.join(d, 'HC2-s.route')); cnt0 = S['cnt'].n
        h = Head('HC5', head_env(d, S['ka'], S['ff'], MT_BLOCK_WAIT_S='3')); h.send(open_msg(reach='mine'))
        i, r = h.wait(evk('ready'), 300); n0 = h.count(); t0 = h.send({'op': 'turn', 'text': T1, 'max_words': 40}); _, e = h.wait(evk('end'), 60, n0); dt = (e['_t'] - t0) if e else -1; rc = h.done(30); hl = h.text_log()
        ok = e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain' and h.ev[-1] is e and "a stranger's (reach mine): not a candidate" in hl and 'no card within this conversation' in hl and 'chain-spec 19.3c: 0 candidates within the reach mine' in hl and S['cnt'].n == cnt0 and rc == 1
        result('HC5', ok, 'end %s %s after %.1f s; its last event %s; S\'s listener %d; the END line %s; exit %s' % (e and e['reason'], e and e.get('code'), dt, h.ev[-1] is e if h.ev else None, S['cnt'].n - cnt0, (re.search(r'END: no member[^\n]*', hl) or [''])[0][:140], rc))
    # ======== HC6: the folder empty at the turn; A's card copied into it 2 s later
    if want('HC6'):
        S = fake_set(); d = cards_dir('HC6')
        h = Head('HC6', head_env(d, S['ka'], S['ff'])); h.send(open_msg(reach='mine'))
        i, r = h.wait(evk('ready'), 300); n0 = h.count(); t0 = h.send({'op': 'turn', 'text': T1, 'max_words': 40}); time.sleep(2.0)
        shutil.copy(S['a'].card, os.path.join(d, 'HC2-a.card')); t1 = time.time()
        _, w = h.wait(evk('words'), 60, n0); _, e = h.wait(evk('end'), 120, n0); h.close_in(); rc = h.done(30); hl = h.text_log()
        same = S['ref'] is not None and answer(h) == S['ref']
        ok = e is not None and e['reason'] == 'done' and w is not None and w['_t'] > t1 and 'no card within this conversation' in hl and joins_of(h) == ["this device's"] and same and rc == 0
        result('HC6', ok, 'the first words %.1f s after the card came; joins %s; end %s; the text %s the reference; exit %s' % ((w['_t'] - t1) if w else -1, joins_of(h), e and e['reason'], '=' if same else 'DIFFERS from', rc))
    # ======== HC7: a half-filled chain: block 1 (25-31) A1 this device's, block 2 (32-39) only a stranger's
    if want('HC7'):
        S = fake_set(); d = cards_dir('HC7'); cnt = Counter()
        a1 = Member('HC7-a1', S['ka'], d, end=32); s2 = Member('HC7-s2', S['ks'], d, split=32); write_route(s2.card, cnt.port, False, '10.96')
        h = Head('HC7', head_env(d, S['ka'], S['ff'], MT_BLOCK_WAIT_S='3')); h.send(open_msg(reach='mine', cuts=[32]))
        i, r = h.wait(evk('ready'), 300); n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 40}); _, e = h.wait(evk('end'), 90, n0); rc = h.done(30); hl = h.text_log()
        wv = [z for z in h.ev if z.get('ev') == 'want']; time.sleep(1.0); a1s = a1.text().count('BYTES session')
        ok = e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain' and len(wv) == 1 and [(b['first'], b['last']) for b in wv[0]['blocks']] == [(25, 31), (32, 39)] and 'b2 ' in hl and 'for layers 32-39 (chain-spec 19.3c' in hl and a1s >= 1 and cnt.n == 0 and rc == 1
        result('HC7', ok, 'want %s; end %s %s; block 2\'s END %s; A1\'s sessions ended %d; S2\'s listener %d; exit %s' % (wv and [(b['first'], b['last']) for b in wv[0]['blocks']], e and e['reason'], e and e.get('code'), 'for layers 32-39 (chain-spec 19.3c' in hl, a1s, cnt.n, rc))
        stop(a1, s2)
    # ======== HC8: the lead lost mid-answer: replaced from the cards within the reach; S never touched
    if want('HC8'):
        S = fake_set(); d = cards_dir('HC8'); kb = Key('HC8-b'); kf2 = Key('HC8-f2')
        f2 = Member('HC8-f2', kf2, d, {'MT_BLOCK_FAKE_MS': '20,20'}); b = Member('HC8-b', kb, d); write_route(b.card, b.port, True, '10.95')
        for m in (S['a'], S['s']): shutil.copy(m.card, os.path.join(d, os.path.basename(m.card)))
        shutil.copy(S['s'].card[:-5] + '.route', os.path.join(d, 'HC2-s.route')); cnt0 = S['cnt'].n
        ff = F('HC8.friends'); write_friends(ff, [S['ka'].hex, kf2.hex])
        h = Head('HC8', head_env(d, S['ka'], ff, MT_BLOCK_TEST_SERVE_FAULTS='%d@12' % f2.p.pid)); h.send(open_msg(reach='friends'))
        r, e = run_turn(h, 60); h.close_in(); rc = h.done(30); hl = h.text_log()
        notes = [z['kind'] for z in h.ev if z.get('ev') == 'note']; same = S['ref60'] == answer(h) if 'ref60' in S else None
        if same is None: S['ref60'] = ref_text(60, [S['a']], 'HC8-ref'); same = S['ref60'] is not None and answer(h) == S['ref60']
        later = [l for l in hl.splitlines() if re.search(r'port (%d|%d)\)' % (S['a'].port, b.port), l) and ('joined' in l or 'joins' in l)]
        ok = f2.ready and b.ready and 'KILL pid %d' % f2.p.pid in hl and 'replaced' in notes and e is not None and e['reason'] == 'done' and S['cnt'].n == cnt0 and same and rc == 0
        result('HC8', ok, 'KILL %s; notes %s; joins at the start %s; S\'s listener %d; end %s; the text %s the reference (60 words); exit %s' % ('KILL pid %d' % f2.p.pid in hl, notes, joins_of(h), S['cnt'].n - cnt0, e and e['reason'], '=' if same else 'DIFFERS from', rc))
        stop(f2, b)
    # ======== HC9: a friend taken out of the head's friends file mid-answer (HS-I25)
    if want('HC9'):
        S = fake_set(); d = cards_dir('HC9'); kb = Key('HC9-b'); kf3 = Key('HC9-f3')
        f3 = Member('HC9-f3', kf3, d, {'MT_BLOCK_FAKE_MS': '20,20', 'MT_BLOCK_DELAY_MS': '60'}); b = Member('HC9-b', kb, d, {'MT_BLOCK_DELAY_MS': '60'}); write_route(b.card, b.port, True, '10.94')
        ff = F('HC9.friends'); write_friends(ff, [S['ka'].hex, kf3.hex])
        h = Head('HC9', head_env(d, S['ka'], ff)); h.send(open_msg(reach='friends'))
        i, r = h.wait(evk('ready'), 300); n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 80})
        k = 0; j = n0
        while k < 10:
            j, w = h.wait(evk('words'), 120, j)
            if w is None: break
            k += 1; j += 1
        write_friends(ff, [S['ka'].hex]); t_rm = time.time()
        _, e = h.wait(evk('end'), 240, n0); h.close_in(); rc = h.done(30); hl = h.text_log()
        if 'ref80' not in S: S['ref80'] = ref_text(80, [S['a']], 'HC9-ref')
        same = S['ref80'] is not None and answer(h) == S['ref80']
        reach = re.search(r'REACH: member \d+ \(port %d\)[^\n]*' % f3.port, hl); rel = re.search(r'RELEASE step \d+: member \d+ \(port %d\) released: (it gave notice|its key is outside)' % f3.port, hl)
        third = re.search(r'member \d+ \(port %d\)[^\n]*(joined|joins)' % b.port, hl) or ('port %d' % b.port in hl and 'a follower' in hl)
        nj = len(re.findall(r'member \d+ \(port %d\) joins: ' % f3.port, hl)); nr = len(re.findall(r'REACH: member \d+ \(port %d\)' % f3.port, hl))   # round 452: never joined again
        ok = f3.ready and b.ready and reach is not None and rel is not None and nj == 1 and nr == 1 and e is not None and e['reason'] == 'done' and same and rc == 0
        result('HC9', ok, 'joins at the start %s; REACH %s (%d lines); RELEASE %s; the departed member\'s joins %d; the own member B in the log %s; end %s; the text %s the reference (80 words); exit %s' % (joins_of(h), bool(reach), nr, bool(rel), nj, bool(third), e and e['reason'], '=' if same else 'DIFFERS from', rc))
        stop(f3, b)
    # ======== HC11: HC9 with the friend's card leaving the folder at the same moment (renamed .card.gone, as the node takes a friends' entry out)
    if want('HC11'):
        S = fake_set(); d = cards_dir('HC11'); side = cards_dir('HC11-side'); kb = Key('HC11-b'); kf4 = Key('HC11-f4')
        f4 = Member('HC11-f4', kf4, side, {'MT_BLOCK_FAKE_MS': '20,20', 'MT_BLOCK_DELAY_MS': '60'}); b = Member('HC11-b', kb, d, {'MT_BLOCK_DELAY_MS': '60'}); write_route(b.card, b.port, True, '10.93')
        fc = os.path.join(d, 'HC11-f4.card'); shutil.copy(f4.card, fc)   # the head's copy: its member writes only its side folder
        ff = F('HC11.friends'); write_friends(ff, [S['ka'].hex, kf4.hex])
        h = Head('HC11', head_env(d, S['ka'], ff)); h.send(open_msg(reach='friends'))
        i, r = h.wait(evk('ready'), 300); n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 80})
        k = 0; j = n0
        while k < 10:
            j, w = h.wait(evk('words'), 120, j)
            if w is None: break
            k += 1; j += 1
        write_friends(ff, [S['ka'].hex]); os.replace(fc, fc + '.gone')
        _, e = h.wait(evk('end'), 240, n0); h.close_in(); rc = h.done(30); hl = h.text_log()
        if 'ref80' not in S: S['ref80'] = ref_text(80, [S['a']], 'HC9-ref')
        same = S['ref80'] is not None and answer(h) == S['ref80']
        reach = re.search(r'REACH: member \d+ \(port %d\)[^\n]*' % f4.port, hl); rel = re.search(r'RELEASE step \d+: member \d+ \(port %d\) released: (it gave notice|its key is outside)' % f4.port, hl)
        nj = len(re.findall(r'member \d+ \(port %d\) joins: ' % f4.port, hl)); nr = len(re.findall(r'REACH: member \d+ \(port %d\)' % f4.port, hl))   # round 452: never joined again
        ok = f4.ready and b.ready and 'chosen at the start from its card (its reach: a friend' in hl and reach is not None and rel is not None and nj == 1 and nr == 1 and e is not None and e['reason'] == 'done' and same and rc == 0
        result('HC11', ok, 'joins at the start %s; REACH %s (%d lines); RELEASE %s; the departed member\'s joins %d; end %s; the text %s the reference (80 words); exit %s' % (joins_of(h), reach and reach.group(0)[:110], nr, bool(rel), nj, e and e['reason'], '=' if same else 'DIFFERS from', rc))
        stop(f4, b)
    # ======== HC12: a card whose member is gone (killed after its card was written; own by its route): tried, fails, A serves
    if want('HC12'):
        S = fake_set(); d = cards_dir('HC12'); kd = Key('HC12-d')
        dm = Member('HC12-d', kd, d); write_route(dm.card, dm.port, True, '10.92'); dport = dm.port; stop(dm)
        shutil.copy(S['a'].card, os.path.join(d, os.path.basename(S['a'].card)))
        h = Head('HC12', head_env(d, S['ka'], S['ff'])); h.send(open_msg(reach='mine'))
        r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log()
        ch = [z for z in h.ev if z.get('ev') == 'chain']; c0 = ch[0] if ch else {}; jn = joins_of(h); tr = tried_of(h)
        dead = re.search(r'member \d+ \(port %d\) could not connect' % dport, hl)
        same = S['ref'] is not None and answer(h) == S['ref']
        ok = e is not None and e['reason'] == 'done' and c0.get('own') == 1 and c0.get('members') == 1 and jn == ["this device's"] and len(tr) == 2 and dead is not None and same and rc == 0
        result('HC12', ok, 'members tried %s; joins %s; the gone member\'s join %s; chain %s; end %s; the text %s the reference; exit %s' % (tr, jn, dead and dead.group(0), {k: c0.get(k) for k in ('own', 'friends', 'members')}, e and e['reason'], '=' if same else 'DIFFERS from', rc))
    # ======== HC13 (round 461, E.17 (e)): a REVOKE under mine: an own device's route rewritten with OWN 0 mid-answer
    if want('HC13'):
        S = fake_set(); d = cards_dir('HC13'); kb = Key('HC13-b')
        b = Member('HC13-b', kb, d, {'MT_BLOCK_FAKE_MS': '20,20', 'MT_BLOCK_DELAY_MS': '60'}); write_route(b.card, b.port, True, '10.91')
        shutil.copy(S['a'].card, os.path.join(d, os.path.basename(S['a'].card)))
        h = Head('HC13', head_env(d, S['ka'], S['ff'])); h.send(open_msg(reach='mine'))
        i, r = h.wait(evk('ready'), 300); n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 80})
        k = 0; j = n0
        while k < 10:
            j, w = h.wait(evk('words'), 120, j)
            if w is None: break
            k += 1; j += 1
        write_route(b.card, b.port, False, '10.91')   # the node's dir own revoke: the route's OWN token 0
        _, e = h.wait(evk('end'), 240, n0); h.close_in(); rc = h.done(30); hl = h.text_log()
        if 'ref80' not in S: S['ref80'] = ref_text(80, [S['a']], 'HC9-ref')
        same = S['ref80'] is not None and answer(h) == S['ref80']
        reach = re.search(r'REACH: member \d+ \(port %d\)[^\n]*' % b.port, hl); rel = re.search(r'RELEASE step \d+: member \d+ \(port %d\) released: its key is outside' % b.port, hl)
        nj = len(re.findall(r'member \d+ \(port %d\) joins: ' % b.port, hl)); nr = len(re.findall(r'REACH: member \d+ \(port %d\)' % b.port, hl))
        ok = b.ready and "chosen at the start from its card (its reach: own" in hl and reach is not None and rel is not None and nj == 1 and nr == 1 and e is not None and e['reason'] == 'done' and same and rc == 0
        result('HC13', ok, 'joins at the start %s; REACH %s (%d lines); RELEASE %s; the revoked member\'s joins %d; end %s; the text %s the reference (80 words); exit %s' % (joins_of(h), reach and reach.group(0)[:120], nr, bool(rel), nj, e and e['reason'], '=' if same else 'DIFFERS from', rc))
        stop(b)
    # ======== HC14 (round 461, E.17 (g)): two turns under choose: 19.5's re-plan before turn 2
    if want('HC14'):
        S = fake_set(); d = cards_dir('HC14'); kb = Key('HC14-b')
        b = Member('HC14-b', kb, d, {'MT_BLOCK_FAKE_MS': '60,60'}); write_route(b.card, b.port, True, '10.90')
        shutil.copy(S['a'].card, os.path.join(d, os.path.basename(S['a'].card)))
        ref = ref_turns([T1, T2], 40, [S['a']], 'HC14-ref')
        h = Head('HC14', head_env(d, S['ka'], S['ff'])); h.send(open_msg(reach='mine'))
        r, e1 = run_turn(h); n1 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 40}); _, e2 = h.wait(evk('end'), 240, n1)
        h.close_in(); rc = h.done(30); hl = h.text_log()
        rp = re.search(r'REPLAN before turn 2: [^\n]*', hl); same = ref is not None and answers_all(h) == ref
        ok = b.ready and rp is not None and e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'done' and same and rc == 0
        result('HC14', ok, 'joins %s; %s; ends %s, %s; the two answers %s the plain head\'s with a turns file; exit %s' % (joins_of(h), rp and rp.group(0)[:200], e1 and e1['reason'], e2 and e2['reason'], '=' if same else 'DIFFER from', rc))
        stop(b)
    # ======== HC15 (round 461, E.17 (f)): the only member, a friend's, leaves the reach mid-answer; this device's card comes 1.5 s later
    if want('HC15'):
        S = fake_set(); d = cards_dir('HC15'); kf5 = Key('HC15-f5')
        f5 = Member('HC15-f5', kf5, d, {'MT_BLOCK_FAKE_MS': '20,20', 'MT_BLOCK_DELAY_MS': '60'})
        ff = F('HC15.friends'); write_friends(ff, [S['ka'].hex, kf5.hex])
        h = Head('HC15', head_env(d, S['ka'], ff)); h.send(open_msg(reach='friends'))
        i, r = h.wait(evk('ready'), 300); n0 = h.count(); h.send({'op': 'turn', 'text': T1, 'max_words': 80})
        k = 0; j = n0
        while k < 10:
            j, w = h.wait(evk('words'), 120, j)
            if w is None: break
            k += 1; j += 1
        write_friends(ff, [S['ka'].hex]); time.sleep(1.5); shutil.copy(S['a'].card, os.path.join(d, os.path.basename(S['a'].card)))
        _, e = h.wait(evk('end'), 240, n0); h.close_in(); rc = h.done(30); hl = h.text_log()
        if 'ref80' not in S: S['ref80'] = ref_text(80, [S['a']], 'HC9-ref')
        same = S['ref80'] is not None and answer(h) == S['ref80']
        reach = re.search(r'REACH: member \d+ \(port %d\)' % f5.port, hl); rel = re.search(r'RELEASE step \d+: member \d+ \(port %d\) released: its key is outside[^\n]*its block\'s last' % f5.port, hl)
        nj = len(re.findall(r'member \d+ \(port %d\) joins: ' % f5.port, hl)); aj = re.search(r'member \d+ \(port %d\)[^\n]*(joins|joined)' % S['a'].port, hl)
        ok = f5.ready and reach is not None and rel is not None and nj == 1 and 'PAUSED' in hl and 'RESUMED' in hl and aj is not None and e is not None and e['reason'] == 'done' and same and rc == 0
        result('HC15', ok, 'REACH %s; RELEASE as its block\'s last %s; the departed member\'s joins %d; PAUSED %s, RESUMED %s; this device\'s member joined %s; end %s; the text %s the reference (80 words); exit %s' % (
            bool(reach), bool(rel), nj, 'PAUSED' in hl, 'RESUMED' in hl, bool(aj), e and e['reason'], '=' if same else 'DIFFERS from', rc))
        stop(f5)
    # ======== HC16 (round 461, E.17 (f)): a friend taken out of the friends file between two turns: released before turn 2's step
    if want('HC16'):
        S = fake_set(); d = cards_dir('HC16'); kf6 = Key('HC16-f6')
        f6 = Member('HC16-f6', kf6, d, {'MT_BLOCK_FAKE_MS': '20,20'})
        shutil.copy(S['a'].card, os.path.join(d, os.path.basename(S['a'].card)))
        ff = F('HC16.friends'); write_friends(ff, [S['ka'].hex, kf6.hex])
        ref = ref_turns([T1, T2], 40, [S['a']], 'HC14-ref')
        h = Head('HC16', head_env(d, S['ka'], ff)); h.send(open_msg(reach='friends'))
        r, e1 = run_turn(h); time.sleep(1.0); write_friends(ff, [S['ka'].hex]); time.sleep(1.0)
        n1 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 40}); _, e2 = h.wait(evk('end'), 240, n1)
        h.close_in(); rc = h.done(30); hl = h.text_log()
        same = ref is not None and answers_all(h) == ref
        before = re.search(r'RELEASE before turn 2: member \d+ \(port %d\) released' % f6.port, hl); atstep = re.search(r'RELEASE step \d+: member \d+ \(port %d\)' % f6.port, hl)
        sf, sa = steps_of(hl, f6.port), steps_of(hl, S['a'].port)
        ok = f6.ready and "its reach: a friend's" in hl and before is not None and atstep is None and 0 < sf < sa and e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'done' and same and rc == 0
        result('HC16', ok, 'joins %s; RELEASE before turn 2 %s, at a step %s; the friend\'s STEPs %d, this device\'s %d; ends %s, %s; the two answers %s the plain head\'s with a turns file; exit %s' % (
            joins_of(h), bool(before), bool(atstep), sf, sa, e1 and e1['reason'], e2 and e2['reason'], '=' if same else 'DIFFER from', rc))
        stop(f6)
    # ======== HC21, HC22 (round 462, chain-spec 19.3d): the demotion read by the chooser; the head's own step in its lines
    if want('HC21') or want('HC22'):
        S = fake_set(); d = cards_dir('HC21'); kb = Key('HC21-b')
        a2 = Member('HC21-a', S['ka'], d, {'MT_BLOCK_TEST_RESTART_PENDING': '1', 'MT_BLOCK_FAKE_MS': '20,20'})   # this device's key, fast, a restart pending
        b = Member('HC21-b', kb, d); write_route(b.card, b.port, True, '10.89')   # own by its route, slower
        ref = ref_turns([T1, T2], 40, [S['a']], 'HC14-ref')
        h = Head('HC21', head_env(d, S['ka'], S['ff'])); h.send(open_msg(reach='mine'))
        r, e1 = run_turn(h); n1 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 40}); _, e2 = h.wait(evk('end'), 240, n1)
        h.close_in(); rc = h.done(30); hl = h.text_log()
        cl = re.search(r'^CHOOSE: step [^\n]*', hl, re.M); cl = cl.group(0) if cl else ''
        lead_b = ('(port %d)' % b.port) in (re.search(r'leads ([^;]*);', cl).group(1) if re.search(r'leads ([^;]*);', cl) else '')
        dem0 = re.search(r'LEAD b1 step 0: member \d+ \(port %d\) leads, member \d+ \(port %d\) follows: a restart is pending' % (b.port, a2.port), hl)
        same = ref is not None and answers_all(h) == ref
        if want('HC21'):
            ok = a2.ready and b.ready and lead_b and dem0 is None and e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'done' and same and rc == 0
            result('HC21', ok, 'the CHOOSE line\'s leads name B %s (%s); a step-0 LEAD line of the demotion %s; ends %s, %s; the two answers %s the reference; exit %s' % (lead_b, cl[:220], bool(dem0), e1 and e1['reason'], e2 and e2['reason'], '=' if same else 'DIFFER from', rc))
        if want('HC22'):
            o1 = re.search(r"the head's own ([0-9.]+) ms a step", cl); rp = re.search(r"REPLAN before turn 2: [^\n]*the head's own ([0-9.]+) ms a step", hl)
            ok = o1 is not None and float(o1.group(1)) > 0 and rp is not None and float(rp.group(1)) > 0 and e2 is not None and e2['reason'] == 'done' and rc == 0
            result('HC22', ok, 'the head\'s own step in CHOOSE %s ms, in REPLAN before turn 2 %s ms; end %s; exit %s' % (o1 and o1.group(1), rp and rp.group(1), e2 and e2['reason'], rc))
        stop(a2, b)
    if FAKE: stop(FAKE['a'], FAKE['f'], FAKE['s'])

def cases_480():
    # ======== HC17, HC17b, HC17c, HC18 (round 480, block-layer-spec 7z's modelhex, E.17 (a), HS-I30): the units template in the release
    names = [x for x in ('HC17', 'HC17b', 'HC17c', 'HC18', 'HC17x') if x in ONLY]
    if not names: return
    if not ARGS.units: log('HC17-HC18: no --units given: not run'); return
    ut = open(ARGS.units, encoding='utf-8').read(); ls = re.findall(r'^([0-9a-f]{32}) 5 25 40$', ut, re.M)
    if len(ls) < 2: log('HC17-HC18: %s holds no two lines "MODELHEX 5 25 40"' % ARGS.units); return
    MH, OTHER = ls[0], ls[1]
    tenv = {'MT_BLOCK_UNITS_FILE': ARGS.units, 'MT_BLOCK_UNITS_MODEL': MH}
    d = cards_dir('HC17'); k = Key('HC17-k')   # this device's key: the head's and its three members' (reach mine)
    a = Member('HC17-a', k, None, dict(tenv, LLAMA_MT_PART='4:25:30'), real=True, split=25, end=30)
    kc = Key('HC17-ck')   # run 2's mend: another of the owner's devices (its own key, its route OWN 1): 26.13 keeps one key in one block of a head
    cm = Member('HC17-c', kc, d, dict(tenv, LLAMA_MT_PART='4:25:35'), real=True, split=25, end=35)
    if cm.card and os.path.exists(cm.card): write_route(cm.card, cm.port, True, '10.97')
    dd = Member('HC17-d', k, None, dict(tenv, LLAMA_MT_PART='4:35:40'), real=True, split=35)
    log('HC17: members A (25-29) ready %s, C (25-34) ready %s with its card %s, D (35-39) ready %s; MODELHEX %s' % (a.ready, cm.ready, cm.card and os.path.exists(cm.card), dd.ready, MH[:8]))
    henv = {'MT_BLOCK_CARDS': d, 'MT_BLOCK_CARD_DMIN': '8', 'MT_BLOCK_WANT': '1', 'MT_BLOCK_KEY_FILE': k.file, 'MT_BLOCK_CARDS_POLL_MS': '200', 'MT_BLOCK_UNITS_FILE': ARGS.units, 'MT_BLOCK_WAIT_S': '3'}
    def hopen(**kw):
        m = open_msg(cuts=[30, 35], members=[['127.0.0.1:%d' % a.port], [], ['127.0.0.1:%d' % dd.port]], reach='mine'); m.update(kw); return m
    def wants(h):
        w = next((x for x in h.ev if x.get('ev') == 'want'), None); return [(b['model'], b['first'], b['last']) for b in (w or {}).get('blocks', [])]
    def c_joins(): return cm.text().count('JOIN session')
    if 'HC17c' in names:   # the refusals: nothing loaded; then a cut off the unit edges: end failed start
        h = Head('HC17c', henv); got = []
        for bad in ('0123456789ABCDEF0123456789abcdef', MH[:31], 7):
            n0 = h.count(); h.send(hopen(modelhex=bad)); _, ev = h.wait(evk('refused'), 30, n0); got.append(ev and (ev.get('op'), ev.get('code'), ev.get('field')))
        n0 = h.count(); h.send(hopen(modelhex=MH, cuts=[32, 35])); _, e = h.wait(evk('end'), 300, n0); h.close_in(); rc = h.done(30); err = h.text_err()
        edges = re.search(r'HEAD: MT_BLOCK_UNIT_LAYERS 5: block 2 \(layers 32-34\) is not on the unit edges[^\n]*', err)
        ok = got == [('open', 'bad_field', 'modelhex')] * 3 and e is not None and e['reason'] == 'failed' and e.get('code') == 'start' and not any(x.get('ev') == 'ready' for x in h.ev) and edges is not None and rc == 1
        result('HC17c', ok, 'three opens refused %s; then cuts 32,35 with the modelhex: end %s %s, ready %s, its line %s; exit %s' % (
            got, e and e['reason'], e and e.get('code'), any(x.get('ev') == 'ready' for x in h.ev), edges and edges.group(0)[:160], rc))
    REFS480 = {}
    def ref_units():   # the plain head on the same members with both variables (MT_BLOCK_CUTS 30,35): the greetings' layers, C's slice 30-34
        if 'r' in REFS480: return REFS480['r']
        pf, out = F('HC17-ref-prompt.txt'), F('HC17-ref.txt'); open(pf, 'w', encoding='utf-8', newline='\n').write(T1)
        e = dict(os.environ); e.update(BASE_ENV); e.update(tenv); e.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_TAIL': 'none', 'MT_BLOCK_CUTS': '30,35', 'MT_BLOCK_WANT': '1', 'MT_BLOCK_KEY_FILE': k.file})
        guard(5.0, 'head HC17-ref')
        subprocess.run([ARGS.exe, 'head', ARGS.model, '25', '39', out, '%d/%d/%d' % (a.port, cm.port, dd.port)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
        s2 = open(out, 'rb').read().replace(b'\r\n', b'\n'); i = s2.find(b'\nTEXT ')
        t = (s2[i + 6:-1] if s2.endswith(b'\n') else s2[i + 6:]) if i >= 0 else None
        REFS480['r'] = None if t is None else t.decode('utf-8', 'perbyte'); return REFS480['r']
    if 'HC17' in names:
        ref = ref_units(); j0 = c_joins()
        h = Head('HC17', henv); h.send(hopen(modelhex=MH)); r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log(); err = h.text_err()
        wb = wants(h); card = re.search(r'CARD: the member %s at 127\.0\.0\.1:%d' % (kc.hex[:16], cm.port), hl)
        jn = re.search(r'b2 step 0: member \d+ \(port %d\) joins: [^\n]*chosen at the start from its card \(its reach: own' % cm.port, hl)
        same = ref is not None and answer(h) == ref
        ok = (("HEAD-SERVE: the open's modelhex: %s.." % MH[:8]) in err and ('UNITS: model %s: units of 5 layers from 25 to 39' % MH[:8]) in err and wb == [(MH, 25, 29), (MH, 30, 34), (MH, 35, 39)]
              and card is not None and jn is not None and c_joins() > j0 and e is not None and e['reason'] == 'done' and same and rc == 0)
        result('HC17', ok, 'the modelhex and UNITS lines %s, %s; want %s; the card of the run 25-34 taken %s, joined for block 2 %s; end %s; the text %s the plain head\'s with both variables (%s chars); exit %s' % (
            ("the open's modelhex: %s.." % MH[:8]) in err, ('UNITS: model %s' % MH[:8]) in err, [(m[:8], f, l) for m, f, l in wb], card is not None, jn is not None, e and e['reason'], '=' if same else 'DIFFERS from', len(ref or ''), rc))
    if 'HC17x' in names:   # written down: the same chain with no template and an exact member B of 30-34 (no slice anywhere)
        b = Member('HC17-b', k, None, {'LLAMA_MT_PART': '4:30:35'}, real=True, split=30, end=35)
        pf, out = F('HC17x-ref-prompt.txt'), F('HC17x-ref.txt'); open(pf, 'w', encoding='utf-8', newline='\n').write(T1)
        e = dict(os.environ); e.update(BASE_ENV); e.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_TAIL': 'none', 'MT_BLOCK_CUTS': '30,35', 'MT_BLOCK_WANT': '1', 'MT_BLOCK_KEY_FILE': k.file})
        guard(5.0, 'head HC17x-ref')
        subprocess.run([ARGS.exe, 'head', ARGS.model, '25', '39', out, '%d/%d/%d' % (a.port, b.port, dd.port)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
        s2 = open(out, 'rb').read().replace(b'\r\n', b'\n'); i = s2.find(b'\nTEXT ')
        tx = ((s2[i + 6:-1] if s2.endswith(b'\n') else s2[i + 6:]) if i >= 0 else b'').decode('utf-8', 'perbyte')
        r0 = ref_units()
        def fd(x, y):
            for q in range(min(len(x), len(y))):
                if x[q] != y[q]: return q
            return -1 if len(x) == len(y) else min(len(x), len(y))
        log('HC17x WRITTEN DOWN  the chain with no template and an exact member of 30-34: B ready %s; its text %s the template chain\'s (C\'s slice 30-34 of its run 25-34) (%d and %d chars, the first difference at character %d)' % (
            b.ready, '=' if r0 is not None and tx == r0 else 'DIFFERS from', len(tx), len(r0 or ''), fd(tx, r0 or '')))
        stop(b)
    if 'HC18' in names:   # no modelhex (and none in the environment): no template, the same card not taken
        j0 = c_joins(); h = Head('HC18', henv); h.send(hopen()); r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log(); err = h.text_err()
        wb = wants(h); card = re.search(r'CARD: the member %s at 127\.0\.0\.1:%d' % (kc.hex[:16], cm.port), hl)
        nl = re.search(r'UNITS: [^\n]*MT_BLOCK_UNITS_MODEL is not 32 lower-case hex[^\n]*no template from it', err)
        ok = nl is not None and "the open's modelhex" not in err and len(wb) == 3 and all(m != MH and re.fullmatch(r'[0-9a-f]{32}', m) for m, f, l in wb) and card is None and c_joins() == j0 and e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain'
        result('HC18', ok, 'its UNITS line %s; want by identities %s; the card taken %s, C joined again %d times; end %s %s; exit %s' % (
            nl is not None, [(m[:8], f, l) for m, f, l in wb], card is not None, c_joins() - j0, e and e['reason'], e and e.get('code'), rc))
    if 'HC17b' in names:   # a modelhex of another model whose line units.txt holds: the template engaged with it, no card of this model taken
        j0 = c_joins(); h = Head('HC17b', henv); h.send(hopen(modelhex=OTHER)); r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log(); err = h.text_err()
        wb = wants(h); card = re.search(r'CARD: the member %s at 127\.0\.0\.1:%d' % (kc.hex[:16], cm.port), hl)
        ok = ('UNITS: model %s: units of 5 layers from 25 to 39' % OTHER[:8]) in err and wb == [(OTHER, 25, 29), (OTHER, 30, 34), (OTHER, 35, 39)] and card is None and c_joins() == j0 and e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain'
        result('HC17b', ok, 'the other model\'s UNITS line %s; want %s; the card taken %s, C joined again %d times; end %s %s; exit %s' % (
            ('UNITS: model %s' % OTHER[:8]) in err, [(m[:8], f, l) for m, f, l in wb], card is not None, c_joins() - j0, e and e['reason'], e and e.get('code'), rc))
    stop(a, cm, dd)

def cases_492():   # round 492 (block-layer-spec 7z, E.17 (b), HS-I36, HS-I37): head-serve cutting its own slices
    names = [x for x in ('HC23', 'HC24', 'HC25', 'HC26', 'HC27') if x in ONLY]
    if not names: return
    if not ARGS.units: log('HC23-HC27: no --units given: not run'); return
    ut = open(ARGS.units, encoding='utf-8').read(); ls = re.findall(r'^([0-9a-f]{32}) 5 25 40$', ut, re.M)
    if not ls: log('HC23-HC27: %s holds no line "MODELHEX 5 25 40"' % ARGS.units); return
    MH = ls[0]; tenv = {'MT_BLOCK_UNITS_FILE': ARGS.units, 'MT_BLOCK_UNITS_MODEL': MH}
    k = Key('HC23-k')   # this device's key: the head's and A's
    def henv(d, **kw):
        e = {'MT_BLOCK_CARDS': d, 'MT_BLOCK_CARD_DMIN': '8', 'MT_BLOCK_WANT': '1', 'MT_BLOCK_KEY_FILE': k.file, 'MT_BLOCK_CARDS_POLL_MS': '200', 'MT_BLOCK_UNITS_FILE': ARGS.units, 'MT_BLOCK_WAIT_S': '3'}
        e.update(kw); return e
    def copen(**kw):
        m = open_msg(cuts='choose', reach='mine', modelhex=MH, record=True); m.update(kw); return m
    def wants(h):
        w = next((x for x in h.ev if x.get('ev') == 'want'), None); return [(b['model'], b['first'], b['last']) for b in (w or {}).get('blocks', [])]
    def converse(h, text, mw=40, limit=240):
        n0 = h.count(); h.send({'op': 'turn', 'text': text, 'max_words': mw}); return h.wait(evk('end'), limit, n0)[1]
    def per_turn(h):   # each answer's words, each retract applied across answers
        a = {}
        for e in h.ev:
            if e.get('ev') == 'words': a[e['turn']] = a.get(e['turn'], '') + e['text']
            elif e.get('ev') == 'retract':
                c = e['chars']
                for t in sorted(a, reverse=True):
                    q = min(c, len(a[t])); a[t] = a[t][:len(a[t]) - q]; c -= q
                    if c == 0: break
        return a
    REF = {}
    def ref_cut(a, b, cut=35):   # the plain head on A and B with MT_BLOCK_CUTS cut and both variables, the two turns T1, T2 (round 505: cut)
        if cut in REF: return REF[cut]
        pf, tf, out = F('HC23-ref-prompt.txt'), F('HC23-ref-turns.txt'), F('HC23-ref.txt')
        open(pf, 'w', encoding='utf-8', newline='\n').write(T1); open(tf, 'w', encoding='utf-8', newline='\n').write(json.dumps(T2) + '\n')
        e = dict(os.environ); e.update(BASE_ENV); e.update(tenv); e.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_TURNS_FILE': tf, 'MT_BLOCK_TAIL': 'none', 'MT_BLOCK_CUTS': str(cut), 'MT_BLOCK_WANT': '1', 'MT_BLOCK_KEY_FILE': k.file})
        guard(5.0, 'head HC23-ref')
        subprocess.run([ARGS.exe, 'head', ARGS.model, '25', '39', out, '%d/%d' % (a.port, b.port)], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e, timeout=900)
        s2 = open(out, 'rb').read().replace(b'\r\n', b'\n'); i = s2.find(b'\nTEXT ')
        t = (s2[i + 6:-1] if s2.endswith(b'\n') else s2[i + 6:]) if i >= 0 else None
        REF[cut] = None if t is None else t.decode('utf-8', 'perbyte'); return REF[cut]
    need_ab = any(x in names for x in ('HC23', 'HC25', 'HC27'))
    if need_ab:
        d = cards_dir('HC23'); kb = Key('HC23-b')
        a = Member('HC23-a', k, d, dict(tenv, LLAMA_MT_PART='4:25:35', MT_BLOCK_FAKE_MS='40,400'), split=25, end=35)
        b = Member('HC23-b', kb, d, dict(tenv, LLAMA_MT_PART='4:30:40', MT_BLOCK_FAKE_MS='60,600'), split=30)
        if b.card and os.path.exists(b.card): write_route(b.card, b.port, True, '10.97')
        log('HC23: A (25-34) ready %s with its card %s, B (30-39) ready %s with its card %s; MODELHEX %s' % (a.ready, a.card and os.path.exists(a.card), b.ready, b.card and os.path.exists(b.card), MH[:8]))
        h0 = Head('HC23', henv(d)); h0.send(copen()); _, y0 = h0.wait(evk('ready'), 300)
        e1 = converse(h0, T1); e2 = converse(h0, T2); h0.close_in(); rc0 = h0.done(30); hl0 = h0.text_log(); w0 = per_turn(h0)
        recs = [e and e.get('rec') for e in (e1, e2)]
        if 'HC23' in names:   # round 505: the chosen cut read from the CHOOSE units line, the choice judged by its rules (either tiling within the band is the chooser's)
            ch = re.search(r'CHOOSE units: 3 units of 5 layers from 25, 2 nodes; slices \d+-\d+ \(layers 25-(\d+)\) %s at 127\.0\.0\.1:%d \(\+0 followers\),\d+-3 \(layers (\d+)-39\) %s at 127\.0\.0\.1:%d' % (k.hex[:16], a.port, kb.hex[:16], b.port), hl0)
            cut = int(ch.group(2)) if ch and int(ch.group(1)) + 1 == int(ch.group(2)) and 30 <= int(ch.group(2)) <= 35 else None   # A's inside 25-34, B's inside 30-39
            ref = ref_cut(a, b, cut) if cut else None
            sv = cut is not None and ('SERVE: cuts choose: 2 slices chosen at the first turn (layers 25-%d, %d-39)' % (cut - 1, cut)) in hl0
            hc = cut is not None and re.search(r'HEAD chain: 2 blocks in the star, layers 25-%d \(block [0-9a-f]+\), %d-39 \(block [0-9a-f]+\)' % (cut - 1, cut), hl0)
            same = ref is not None and (w0.get(1, '') + w0.get(2, '')) == ref
            ok = (a.ready and b.ready and wants(h0) == [(MH, 25, 29), (MH, 30, 34), (MH, 35, 39)] and cut is not None and sv and bool(hc) and y0 is not None
                  and e1 is not None and e1['reason'] == 'done' and e2 is not None and e2['reason'] == 'done' and same and all(r and r.get('cuts') == [cut] for r in recs) and rc0 == 0)
            result('HC23', ok, 'want %s; the CHOOSE units line\'s cut %s; the SERVE line %s; HEAD chain %s; ends %s %s; the two answers %s the plain head\'s with MT_BLOCK_CUTS at that cut (%d chars); the records\' cuts %s; exit %s' % (
                [(m[:8], f, l) for m, f, l in wants(h0)], cut, sv, bool(hc), e1 and e1['reason'], e2 and e2['reason'], '=' if same else 'DIFFER from', len(ref or ''), [r and r.get('cuts') for r in recs], rc0))
        if 'HC25' in names and recs[0]:
            h1 = Head('HC25', henv(d)); h1.send(copen(resume=[{'user': T1, 'answer': w0.get(1, ''), 'rec': recs[0]}])); _, y1 = h1.wait(evk('ready'), 300)
            f2 = converse(h1, T2); h1.close_in(); rc1 = h1.done(30); hl1 = h1.text_log(); w1 = per_turn(h1)
            rc_ = (recs[0].get('cuts') or [None])[0] if recs[0].get('cuts') else None   # round 505: the slices of HC23's record, whatever the chooser took
            sl = rc_ is not None and ('SERVE: cuts choose: the conversation\'s slices from its newest record: layers 25-%d, %d-39 (0 given addresses taken by their cards only)' % (rc_ - 1, rc_)) in hl1
            ok = (sl and 'the resume\'s records check' in hl1 and 'CHOOSE units: 3 units' not in hl1 and y1 is not None and y1['positions']['used'] == e1['positions']['used']
                  and w1.get(1) == w0.get(2) and f2 is not None and f2.get('rec') == recs[1] and 'does not check' not in h1.text_err() and rc1 == 0)
            result('HC25', ok, 'the slices from the record %s; the records check %s; no choice %s; ready used %s (turn 1\'s end %s); answer 2 %s HC23\'s (%d chars), its record %s; exit %s' % (
                sl, 'the resume\'s records check' in hl1, 'CHOOSE units: 3 units' not in hl1, y1 and y1['positions']['used'], e1 and e1['positions']['used'], '=' if w1.get(1) == w0.get(2) else 'DIFFERS from', len(w0.get(2, '')), '=' if f2 and f2.get('rec') == recs[1] else 'DIFFERS', rc1))
        if 'HC27' in names and recs[0]:
            import copy
            r33 = copy.deepcopy(recs[0]); r33['cuts'] = [33]
            h2 = Head('HC27', henv(d)); h2.send(copen(resume=[{'user': T1, 'answer': w0.get(1, ''), 'rec': r33}])); _, y2 = h2.wait(evk('ready'), 300)
            g2 = converse(h2, T2); h2.close_in(); rc2 = h2.done(30); hl2 = h2.text_log(); err2 = h2.text_err()
            nt = re.search(r"HEAD-SERVE: cuts choose: the slices chosen at the first turn \(3 units of 5 layers from 25; the newest record's cuts not taken: [^\n]*not on the unit edges", err2)
            dc = "HEAD-SERVE: the resume's record of turn 1 does not check (its cuts): its text read again (D6)" in err2
            ok = nt is not None and dc and 'CHOOSE units: 3 units of 5 layers from 25' in hl2 and g2 is not None and g2['reason'] == 'done' and rc2 == 0
            result('HC27', ok, 'the record\'s cuts [33] not taken %s; its record does not check (its cuts) %s; the first turn\'s choice %s; end %s; exit %s' % (
                nt is not None, dc, 'CHOOSE units: 3 units of 5 layers from 25' in hl2, g2 and g2['reason'], rc2))
        stop(a, b)
    if 'HC24' in names:
        d = cards_dir('HC24'); ks = Key('HC24-s'); cnt = Counter()
        a = Member('HC24-a', k, d, dict(tenv, LLAMA_MT_PART='4:25:35', MT_BLOCK_FAKE_MS='40,400'), split=25, end=35)
        st = Member('HC24-s', ks, d, dict(tenv, LLAMA_MT_PART='4:30:40', MT_BLOCK_FAKE_MS='60,600'), split=30)
        if st.card and os.path.exists(st.card): write_route(st.card, cnt.port, False, '10.98')
        h = Head('HC24', henv(d)); h.send(copen()); _, y = h.wait(evk('ready'), 300)
        e = converse(h, T1, 40, 120); h.close_in(); rc = h.done(30); hl = h.text_log()
        sline = re.search(r'CHOOSE units: the card HC24-s\.card: its key %s\.\. is a stranger\'s \(reach mine\): not a node' % ks.hex[:16], hl)
        nc = 'END: no member could be joined at the start: the chooser over slices found no chain within the reach mine' in hl
        ok = a.ready and st.ready and y is not None and sline is not None and nc and e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain' and cnt.n == 0 and rc == 1
        result('HC24', ok, 'the stranger\'s card no node %s; the END line %s; end %s %s; the counter touched %d times; exit %s' % (sline is not None, nc, e and e['reason'], e and e.get('code'), cnt.n, rc))
        stop(a, st)
    if 'HC26' in names:
        d = cards_dir('HC26'); h = Head('HC26', henv(d)); got = []
        for bad in (copen(choose=False, members=['127.0.0.1:41001']), copen(members=[['127.0.0.1:41001'], ['127.0.0.1:41002']])):
            n0 = h.count(); h.send(bad); _, ev = h.wait(evk('refused'), 30, n0); got.append(ev and (ev.get('op'), ev.get('code'), ev.get('field')))
        n0 = h.count(); h.send(copen(modelhex=None)); _, e = h.wait(evk('end'), 300, n0); h.close_in(); rc = h.done(30); err = h.text_err()
        line = 'HEAD-SERVE: cuts choose needs a units template (MT_BLOCK_UNITS_FILE and the open\'s modelhex): refused at the start (block-layer-spec 7z, E.17 (b))' in err
        ok = got == [('open', 'bad_field', 'cuts')] * 2 and e is not None and e['reason'] == 'failed' and e.get('code') == 'start' and not any(x.get('ev') == 'ready' for x in h.ev) and line and rc == 1
        result('HC26', ok, 'two opens refused %s; with no template: end %s %s, ready %s, its line %s; exit %s' % (got, e and e['reason'], e and e.get('code'), any(x.get('ev') == 'ready' for x in h.ev), line, rc))

def cases_681():   # round 681 (block-layer-spec 8m, decision 260): the local card (LCD1-LCD5)
    def local_member(tag, key, ldir, **kw):
        env = {'MT_BLOCK_CARD_D': '8'}
        if ldir: env['MT_BLOCK_LOCAL_CARDS'] = ldir
        env.update(kw); m = Member(tag, key, None, env)
        f = os.path.join(ldir or F(tag + '-nolocal'), 'local-25-39.card'); t0 = time.time()
        while ldir and time.time() - t0 < 60 and not os.path.exists(f): time.sleep(0.2)
        return m, f
    def cards_in(d): return [x for x in os.listdir(d) if '.card' in x]   # round 684: the head writes its speeds.txt into its cards folder (directory-spec 10.14)
    def lc_head(tag, view, key, ldir, **kw):
        e = head_env(view, key, **kw)
        if ldir: e['MT_BLOCK_LOCAL_CARDS'] = ldir
        return Head(tag, e)
    if want('LCD1'):
        k = Key('LCD1'); view = cards_dir('LCD1-view'); ld = cards_dir('LCD1-local'); m, f = local_member('LCD1-m', k, ld)
        h = lc_head('LCD1', view, k, ld); h.send(open_msg(reach='mine')); r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log()
        ok = m.ready and os.path.exists(f) and not cards_in(view) and 'its local card written to' in m.text() and e is not None and e['reason'] == 'done' and m.text().count('JOIN session') >= 1 and joins_of(h) == ["this device's"] and rc == 0
        result('LCD1', ok, 'the member\'s local card %s, the view %s; joins %s; end %s; exit %s' % (os.path.exists(f), sorted(os.listdir(view)), joins_of(h), e and (e['reason'], e.get('code')), rc))
        stop(m)
    if want('LCD2'):
        k = Key('LCD2'); k2 = Key('LCD2-other'); view = cards_dir('LCD2-view'); ld = cards_dir('LCD2-local'); m, f = local_member('LCD2-m', k2, ld)
        h = lc_head('LCD2', view, k, ld); h.send(open_msg(reach='mine')); r, e = run_turn(h, limit=120); h.close_in(); rc = h.done(30); hl = h.text_log()
        ok = os.path.exists(f) and "a stranger's (reach mine): not a candidate" in hl and m.text().count('JOIN session') == 0 and e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain'
        result('LCD2', ok, 'another key\'s local card: refused by the reach %s; its joins %d; end %s' % ("a stranger's (reach mine): not a candidate" in hl, m.text().count('JOIN session'), e and (e['reason'], e.get('code'))))
        stop(m)
    if want('LCD3'):
        k = Key('LCD3'); view = cards_dir('LCD3-view'); ld = cards_dir('LCD3-local'); m, f = local_member('LCD3-m', k, ld, MT_BLOCK_TEST_SHUTDOWN='1')
        h = lc_head('LCD3a', view, k, ld); h.send(open_msg(reach='mine')); r, e = run_turn(h, limit=120); h.close_in(); h.done(30)
        t0 = time.time()
        while time.time() - t0 < 20 and m.p.poll() is None: time.sleep(0.2)
        gone = os.path.exists(f + '.gone') and not os.path.exists(f)
        h2 = lc_head('LCD3b', view, k, ld); h2.send(open_msg(reach='mine')); r2, e2 = run_turn(h2, limit=120); h2.close_in(); rc2 = h2.done(30)
        ok = gone and 'moved to .card.gone' in m.text() and e2 is not None and e2['reason'] == 'failed' and e2.get('code') == 'no_chain'
        result('LCD3', ok, 'its clean end: .card.gone %s (the member ended %s); the next open\'s end %s' % (gone, m.p.poll() is not None, e2 and (e2['reason'], e2.get('code'))))
        stop(m)
    if want('LCD4'):
        k = Key('LCD4'); view = cards_dir('LCD4-view'); ld = cards_dir('LCD4-local'); m, f = local_member('LCD4-m', k, None); time.sleep(3)
        h = lc_head('LCD4', view, k, ld); h.send(open_msg(reach='mine')); r, e = run_turn(h, limit=120); h.close_in(); rc = h.done(30)
        ok = not cards_in(ld) and not cards_in(view) and 'its local card' not in m.text() and e is not None and e['reason'] == 'failed' and e.get('code') == 'no_chain'
        result('LCD4', ok, 'MT_BLOCK_LOCAL_CARDS unset at the member: files %s %s, a local card line %s; end %s' % (os.listdir(ld), os.listdir(view), 'its local card' in m.text(), e and (e['reason'], e.get('code'))))
        stop(m)
    if want('LCD5'):
        k = Key('LCD5'); view = cards_dir('LCD5-view'); ld = cards_dir('LCD5-local'); open(os.path.join(ld, 'local-0-0.card'), 'wb').write(b'not a card at all \x00\x01')
        m, f = local_member('LCD5-m', k, ld)
        h = lc_head('LCD5', view, k, ld); h.send(open_msg(reach='mine')); r, e = run_turn(h); h.close_in(); rc = h.done(30); hl = h.text_log()
        n_ref = hl.count('CARD refused (local-0-0.card)')
        ok = n_ref == 1 and e is not None and e['reason'] == 'done' and rc == 0
        result('LCD5', ok, 'the damaged file refused %d time(s); end %s; exit %s' % (n_ref, e and (e['reason'], e.get('code')), rc))
        stop(m)

if __name__ == '__main__':
    log('round 450 test_choose on %s (the model %s), free RAM %.1f GB, out results\\%s, %s' % (os.path.basename(ARGS.exe), os.path.basename(ARGS.model), avail_gb(), os.path.relpath(ARGS.out, os.path.join(TREE, r'results')), time.strftime('%H:%M:%S')))
    t0 = time.time()
    try: cases(); cases_480(); cases_492(); cases_681()   # round 681: the local card
    finally: _kill_all()
    n_ok = sum(1 for _, ok in RESULTS if ok)
    log('SUMMARY: %d of %d passed in %.0f s' % (n_ok, len(RESULTS), time.time() - t0))
    sys.exit(0 if n_ok == len(RESULTS) else 1)
