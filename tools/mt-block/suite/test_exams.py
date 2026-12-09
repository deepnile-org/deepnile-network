# Round 673 (docs\block-layer-spec.md 8p and 8n.1; docs\plans\hs-o3-design.md 7's SX6-SX10, HS3.1b's cases): HS-O3's messages in a
# session through `mt-block head-serve` driven as the engine drives it (the F frame): fake members (no model in a member) and the mini 35B
# as the head on the CPU (CUDA_VISIBLE_DEVICES=-1, MT_BLOCK_HEAD_NGL=0), every model process under memguard.py's guard; the test chain of
# 8n.1 throughout (a beacon file naming it, and MT_BLOCK_TEST_BEACON's chain file standing in for each process's node); every record
# judged by `mt-block draw-verify` and by draw_verify.py, with the members' WRECs (MT_BLOCK_TEST_WREC_OUT).
#   python tools\mt-block\suite\test_exams.py --exe llama.cpp-mt-r278b\mt-block-r673.exe [--only SX6a,SX8a] [--passes 3] --out <folder>
# The cases (each line its design case and what of it is here; what is not here is named in the round's report):
#   SX6a  three turns (done; stopped, then continued) with three strangers: one T_ENDC a member a j, none at the continue's end; each T_WIT
#         counted (1) and acknowledged; each T_PARK after its key's T_WACK; three kind-1 WRECs; answer 1's record (form D) kept, holding
#         under both judges with the WRECs at label 2
#   SX6b  an older member (MT_BLOCK_TEST_NO_WIT) and one whose HELLO_OK says "wit" without "vs": no T_ENDC to either, counted
#   SX6c  MT_BLOCK_TEST_NO_WACK: no T_WACK; T_PARK at WIT_WAIT's end; each member counts none and keeps its WREC with none; label 1
#   SX6d  MT_BLOCK_TEST_BAD_WACK: each member's check fails, counted, its WREC with none
#   SX6e  MT_BLOCK_TEST_BAD_ENDC: no T_WIT, each member a kind-2 WREC (why 3); the draw void "no counted witness"
#   SX6f  MT_BLOCK_TEST_SKIP_ENDC at one stranger: its kind-2 WREC (why 1) at its T_PARK; the others counted
#   SX6g  MT_BLOCK_TEST_TWO_WIT at one member: its second T_WIT neither acknowledged nor listed (counted), one T_WACK
#   SX6h  a T_WIT 7 s late (MT_BLOCK_TEST_WIT_DELAY_MS) on a session parked at WIT_WAIT: no T_WACK, not listed, counted "after the park"
#   SX6i  the same while his next turn, typed 1 s after answer 1's end, keeps the session unparked: acknowledged late (3), listed in full
#   SX6j  an own and a friend's member (the open's marks) beside a stranger: status 5 for both; the stranger counted
#   SX6k  two member processes of one device key (one key file, one lock folder) in one block, each getting a T_ENDC: one T_WIT and one
#         WREC (the lock file), --passes times
#   SX7a  every member own (reach mine): T_ENDCs, statuses 5, no draw
#   SX8a  a member's clock 400 s ahead (MT_BLOCK_TEST_CLOCK_MS): counted clamped (2), r within V + K + G - 1 of max(n_h, its n_vm); label 1
#   SX8b  the head backdating 5 rounds (MT_BLOCK_TEST_BACKDATE) with an honest witness: r at or after the witness's round + K
#   SX9a  form D with round r withheld, then given 15 s later: the draw completes when it comes
#   SX9b  round r withheld past its window (MT_BLOCK_TEST_MONO_MS): void "beacon not obtained", no W
#   SX9c  the process closing with r withheld: its open draw written; the next process of the key, r given, completes it
#   SX9d  the same with a reboot between (MT_BLOCK_TEST_BOOTID) and the wall clock past r's window (MT_BLOCK_TEST_CLOCK_MS): void
#   SX10a the head's keeper stale, its members' fresh with a verifying σ: form W, void "W against a live beacon"
#   SX10b stale at the head and every member: form W valid, label 1 under both judges
#   SX10c no beacon file at the head: form W only, said
#   SX25a-SX25d (round 694, block-layer-spec 8q, HS3.3a): HPARK under MT_BLOCK_TEST_HPARK_SELF with no exam share, MT_BLOCK_MTP 2, three
#         turns, against a plain run: a the same events and "HPARK back ... the same bytes"; b MT_BLOCK_TEST_HPARK_FAIL=1: the loss, turn
#         2's end failed internal with no word; c MT_BLOCK_TEST_HPARK_FAIL=3: refused, the same events; d MT_BLOCK_PIPE=2: the same events
#         (round 699: d is head-serve's start refusal of MT_BLOCK_PIPE=2, 7z: never ready, end failed start, exit 1, no HPARK line)
#   SX15a-SX15d (round 762, block-layer-spec 8q, HS3.3b): the conversation object. a three turns, a stop and a continue, on --exe-prev and
#         --exe: the events equal; b with MT_BLOCK_TEST_CONV_SELF and HPARK_SELF: the same events, CONV out and back at each WAITING; c a
#         late T_WIT read while his object is parked, classed against his commitment (CO-I6); d a member lost while parked, settled at
#         the swap back (CO-I5)
#   SX15e-SX15g, SX28a (round 767, block-layer-spec 8q, HS3.3c1): a decoy forced (MT_BLOCK_TEST_DECOY=1) between his turns. e SX15's
#         run, T2 sent once the decoy joined: his events equal to the plain run's, his PARK lines as many, nothing of it in his log or
#         stderr, its log and record; f the same with two members, no member id in both logs (CO-I9); g his close while it waits
#         between its turns: CLOSED, joined within 2 s; SX28a its turn 1 in his pause 1, turn 2 in pause 2, its T_PARKs, D_DONE
#   SX25e (round 768, 8q HS3.3c2): MT_BLOCK_TEST_HPARK_FAIL=2: the decoy's set-back fails at its wake: CLOSED, his events equal to SX25's
#   SX28c, SX25h, SX25i (round 777, 8q "The head's BYE marked on every session" (3)): c a decoy's D_DONE whose member does not park:
#         its session released by the head at MT_BLOCK_PARK_S (3 s); h MT_BLOCK_TEST_SLOT_MISMATCH=1: CLOSED "slot mismatch" at its slot,
#         his events SX25f's plain run's; i a member's answer held past the closed decoy's BYE (MT_BLOCK_TEST_ANSWER_DELAY_MS) reaches its
#         parked session: no fault (BYE-I1)
#   SX44a-SX44f, SX18a, SX22a (round 779, 8q "HS3.3c3a as built" (6), (7)): the gate's local inputs at a forced decoy's edges: a the
#         offer's holding words: run as SX28a; b battery, c stop_now with no stop_why, d a word not known: not run, its record PENDING;
#         e temperature written at its step 4: stopped there (D_PARKED), a continue once cleared; f MT_BLOCK_TEST_TIME_S=22: closed near
#         the engine's close; SX18a MT_BLOCK_TEST_GATE_FREE_MB=2000: not run; SX22a his op mid-JOINING (MT_BLOCK_TEST_HELLO_DELAY_MS)
#   SX45a-SX45d (round 782, 8q "HS3.3c3b1 as built" (5)): his figures (MT_BLOCK_EXAM_FIGURES): a counted over a stop and a continue,
#         his events unchanged, no word of his kept, a second process on it; b a bad line dropped, an unknown kind kept; c a file not
#         DNFIG1 moved to .bad; d MT_BLOCK_TEST_TIME_S=22, his close after 18 s: close600
#   SX38a-SX38c (round 783, 8q "HS3.6's mt-block half, and its tag key" (5)): the open's tagkey: a his first turn tagged, the key in
#         no line, event or file, the same tag again grown, another key another tag; b a bad tagkey refused; c none: said once
#   SX46a-SX46f (round 786, 8q "HS3.3c3b2a as built" (15)): the decoys from the draw (a pending entry made by a first process's draw,
#         then a second process with a figures file, the seed and no share): a carried, started in pause 1, D_DONE, its entry moved,
#         x gaps and x cut, his counts and events the plain run's; b the oldest first, another model's entry and a bad file left; c no
#         stall-fit support: no decoy; d JOINING ended by his op, PENDING, a second decoy in pause 2; e a cut, x cut's hit; f p and h procs
#         (round 831: f's first turn T46F, labelled en by the identifier (computed); each process's l lines asserted whole)
#         (round 833: d's held session closed at the first decoy's end, no "same device" line, the second decoy asks its session)
#   SX47a-SX47f (round 832, 8q "HS3.3d1, what its code settles" (p)): the decoys' drop at his op, with a fake node (a loopback server
#         for mt-node's control port, its answers scripted): a no node, the decoy session read at 64 KB a second, his turn 2 cuts its
#         prompt, CLOSED as a stall; b `unsend ?` answered `?`, the forced decoy never started; c the meter FULL then OK, the gate's
#         (3) once, the decoy in pause 2 (round 834's first wait); d `unsend 1`, the node's answer nothing lost, no stall; e a cut,
#         and a node silent on `unsend`: a failure, each CLOSED as a stall; f SX25f's two blocks, D_FINISHING forwards in the hold
#   (round 842: SX41a-SX41f, HS3.3e1: a decoy's first prompt at his op; card's more_mb)
#   (round 976: SX21f, SX21g, HS3.3e3: a drawn decoy's project behind MT_BLOCK_EXAM_PROJECTS, its mark at a stall and at a prompt
#    cut by a close; WRITTEN, NOT RUN)
#   (round 978: SX19a-SX19c, HS3.5a's wiring behind MT_BLOCK_EXAM_OUTCOME: a drawn decoy's verdicts, its record's outcome part,
#    its claim; SX14a-SX14d, HS3.4b and HS3.4c's take behind MT_BLOCK_EXAM_CHOOSE: a decoy's own members, the host's take;
#    WRITTEN, NOT RUN)
#   (round 979: SX19d-SX19g, the outcome's resume states behind MT_BLOCK_EXAM_OUTCOME: the state file outcome.keep, a later
#    process that takes up a KEPT, a RECORDED and an OPEN outcome; WRITTEN, NOT RUN)
#   (round 981: SX19h, SX19i (its state-file form): a decoy whose members hold the head's tickets (run981: run978 with
#    test_wc.py's folder, units and ticket one-shot): the claim's channels, a count before its record's time; SX19j, SX19k:
#    a DONE outcome's folder moved to decoys-old after 30 days; WRITTEN, NOT RUN)
#   (round 848: SX41a's and SX41b's plain runs send T2 one second after T1 and read his first words of T2 as the decoy runs: their result
#         lines carry both times and the difference, read, not judged; tests owed 313)
#   (round 849: SX41a's and SX41b's result lines carry the abandon's times from the decoy's log (8q HS3.3e2a), read, not judged)
#   (round 880: and the swap's parts (8q HS3.3e2a (7), decision 270); --head-card: the head's process on the card, MT_BLOCK_HEAD_NGL=99)
#   (round 885: 8q HS3.3e2b: SX41a's end at the prompt's end, its PARK and end lines before its catch-up, the catch-up's "none here";
#         NEW SX41l, SX41a's frame with the exam's share: its T_ENDC, its member's T_WACK, its PARK and its end line before its catch-up)
#   (round 886: 8q HS3.3e2c: SX41a's and SX41l's kept rows' line; NEW SX18c, SX18d (MT_BLOCK_TEST_KEEP_FAIL: CLOSED at its prompt's end);
#         NEW SX41g, SX41m, SX41n: the gate's closing in D_PROMPT with no op of his: the abandon, its prompt not sent, a stall)
#   (round 887: SX18c's and SX18d's "no PARK line" reads a line that begins "PARK: " (round 886's matched the end line's "no T_PARK: "))
#   (round 888: 8q RD: NEW SX46g, three drawn decoys each released at its retirement, the head's private bytes flat; SX46d's release lines;
#         SX18c's and SX18d's I/O thread's words "its rows not kept (<why>): no catch-up")
#   (round 910: 8q RD amended: the release line's kept answer rows (SX46g: above 0 MB for each decoy, its bound unchanged))
#   (round 911: 7 (b), the head's contexts reckoned: SX41e's more_mb from the dry run's copy; HS25c in test_head_serve.py)
#   (round 917: 8q HS3.3e2d (13): NEW SX41h (SX41h-b its baseline on v2.227), SX41i, SX41j, SX41o, SX41p, SX41q, SX46h, SX18e, SX13a; MT_BLOCK_MTP 0,
#         one reference and one plain run shared; the decoy's conversation's hash lines compared with the reference's)
#   (round 966, WRITTEN, NOT RUN: 8q HS3.3e2e (10): NEW SX48a (a slot at his op, MT_BLOCK_TEST_SLOT_EST_MS=5:1500), SX48b (41: not taken at
#         his op, the slot in his open pause), SX49 (his pause waits for the slot's driver); 8q HS3.3e2f (7): NEW SX41k (his op inside the
#         decoy's gap before its step's send), SX41r (the same with MT_BLOCK_TEST_DFIN_REFUSE=1: the HOLD line, W-I1). Each case's timing
#         premise is read from the code, not seen: its result says whether the premise held)
#   (round 840: SX25h's continue waits for his pause 2 as SX25f's: its check needs the slot)
#   (round 836: SX25f's continue sent once the decoy's log says what it did in his pause 2, at most 30 s: the gate's (1) reads his op exactly;
#         SX15e and SX15f allow one EXAM DROP line of 8q (m)'s form with 0 commands in his log, nothing else with EXAM or DECOY)
import argparse, glob, hashlib, json, os, re, socket, struct, subprocess, sys, threading, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place

ap = argparse.ArgumentParser()
ap.add_argument('--exe', required=True)
ap.add_argument('--head-card', action='store_true')   # round 880 (8q HS3.3e2a (7)): the head's process on the card (MT_BLOCK_HEAD_NGL=99, CUDA_VISIBLE_DEVICES not set); every member as before
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--only', default='')
ap.add_argument('--passes', type=int, default=3)
ap.add_argument('--exe-prev', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r694.exe'))   # round 762: SX15a's previous binary (v2.192)
ap.add_argument('--out', required=True)
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe = os.path.abspath(ARGS.exe); ARGS.out = os.path.abspath(ARGS.out); os.makedirs(ARGS.out, exist_ok=True)
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from memguard import guard
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []; PROCS = []
import atexit
atexit.register(lambda: [p.kill() for p in PROCS if p.poll() is None])
def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    with open(os.path.join(ARGS.out, 'exams.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-6s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(n): return not ONLY or n in ONLY

# ---- the test chain (block-layer-spec 8n.1)
K = bytes(range(1, 33)); GENESIS = 1692803367; PERIOD = 3; CHASH = hashlib.sha256(b'DNILE test chain of round 673').hexdigest()
def sigma(n): return hashlib.blake2b(b'DNILE-TESTBCN1' + hashlib.sha256(struct.pack('>Q', n)).digest(), digest_size=48, key=K).hexdigest()
assert sigma(1) == '69826194f30054498c57c6f17832c15499fce69453afc88c3801f727f8e198c6d91d50c1019e633677b546ac7f966146'   # 8n.1's vector
def n_now(shift_ms=0): return int(((time.time() * 1000 + shift_ms) - GENESIS * 1000) // (PERIOD * 1000)) + 1
def beacon_json(path):
    j = {'v': 2, 'chains': [{'name': 'test', 'hash': CHASH, 'key': K.hex() + '0' * 128, 'period': PERIOD, 'genesis': GENESIS, 'scheme': 'dnile-test-blake2b-48',
         'dst': '-', 'from_t': 0, 'until_t': 0}], 'relays': [], 'k': 30, 'grid': 10, 'v_wide': 100, 'stall_s': 600, 'window_s': 7200}
    open(path, 'w', encoding='utf-8', newline='\n').write(json.dumps(j))
def chain_file(path, newest=None, age_ms=1000, lo=None, hi=None, skip_from=None):   # 8n.1's lines: key, rounds lo..hi (none from skip_from on), a newest line
    n = n_now(); lo = n - 400 if lo is None else lo; hi = n + 400 if hi is None else hi
    L = ['key ' + K.hex() + '0' * 128] + ['round %d %s' % (r, sigma(r)) for r in range(lo, hi + 1) if skip_from is None or r < skip_from]
    nw = n - 1 if newest is None else newest
    if nw > 0: L.append('newest %d %s %d' % (nw, sigma(nw), age_ms))
    open(path + '.tmp', 'w', encoding='utf-8', newline='\n').write('\n'.join(L) + '\n'); os.replace(path + '.tmp', path)

BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_TEST_FAKE_OK': '1', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
P = [43400 + (os.getpid() % 200) * 10]
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 43400
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()

class Member:
    def __init__(self, d, tag, env=None, split=25, end=None, exe=None):   # round 682: split and end (a block of its own); round 762: exe
        self.port, self.tag, self.d = port(), tag, d
        self.wrec = os.path.join(d, tag + '-wrecs'); os.makedirs(self.wrec, exist_ok=True)
        e = dict(os.environ); e.update(BASE_ENV); e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_FAKE': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1',
                 'MT_BLOCK_WIT_DIR': os.path.join(d, tag + '-wit'), 'MT_BLOCK_TEST_WREC_OUT': self.wrec, 'MT_BLOCK_TEST_BEACON': os.path.join(d, 'chain-m.txt'), 'MT_BLOCK_BEACON': os.path.join(d, 'beacon.json')})
        for k, v in (env or {}).items():
            if v is None: e.pop(k, None)
            else: e[k] = v
        guard(0.05, 'member ' + tag)
        self.out = os.path.join(d, tag + '.txt')
        self.p = subprocess.Popen([exe or ARGS.exe, 'member', ARGS.model, str(split), str(self.port)] + ([str(end)] if end else []), stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < 120:
            if 'MEMBER ready' in self.text() or self.p.poll() is not None: break
            time.sleep(0.2)
        m = re.search(r'MEMBER key: ([0-9a-f]{64})', self.text()); self.key = m.group(1) if m else ''
    def text(self):
        try: return open(self.out, encoding='utf-8', errors='replace').read()
        except OSError: return ''
    def addr(self): return '127.0.0.1:%d' % self.port
    def kill(self):
        try: self.p.kill()
        except Exception: pass

class Head:
    def __init__(self, d, tag, env, exe=None):   # round 762: exe
        self.tag = tag; self.log = os.path.join(d, tag + '.head.txt'); self.errp = os.path.join(d, tag + '.head.err')
        e = dict(os.environ); e.update(BASE_ENV)
        if ARGS.head_card: e.pop('CUDA_VISIBLE_DEVICES', None); e['MT_BLOCK_HEAD_NGL'] = '99'   # round 880: the head on the card
        for k, v in env.items():
            if v is None: e.pop(k, None)
            else: e[k] = v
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
                except Exception: j = {'ev': '?'}
                j['_t'] = time.time(); self.ev.append(j); self.cv.notify_all()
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
                self.cv.wait(0.2)
    def count(self):
        with self.cv: return len(self.ev)
    def text(self):
        try: return open(self.log, encoding='utf-8', errors='replace').read()
        except OSError: return ''
    def wait_log(self, rx, limit, n=1):   # the head's own log (MT_BLOCK_FLUSH): until rx matches n times
        t0 = time.time()
        while time.time() - t0 < limit:
            if len(re.findall(rx, self.text())) >= n: return True
            if self.p.poll() is not None: break
            time.sleep(0.2)
        return len(re.findall(rx, self.text())) >= n
    def close(self, limit=40):
        self.send({'op': 'close'})
        try: self.p.stdin.close()
        except OSError: pass
        try: self.p.wait(limit)
        except subprocess.TimeoutExpired: self.p.kill(); return None
        try:   # run 1's mend: every event kept beside the head's log (a refused open was invisible)
            with open(self.log[:-4] + '.events.jsonl', 'w', encoding='utf-8', newline='\n') as f:
                for e in self.ev: f.write(json.dumps({k: v for k, v in e.items() if k != '_t'}, ensure_ascii=False) + '\n')
        except OSError: pass
        return self.p.returncode

def evk(name): return lambda e: e.get('ev') == name
def turn(h, text, mw=12, limit=180):
    n0 = h.count(); h.send({'op': 'turn', 'text': text, 'max_words': mw}); return h.wait(evk('end'), limit, n0)[1]
T1 = 'Explain in plain English how a home router decides which incoming packets to let in. zq-marker-673'
T2 = 'Now say it again in one short sentence.'
T3 = 'Give one example of a packet it would refuse.'

class World:   # one case's folder: the beacon file, the chain files, the evidence folder, the members
    def __init__(self, name):
        self.name = name; self.d = os.path.join(ARGS.out, name); os.makedirs(self.d, exist_ok=True)
        self.beacon = os.path.join(self.d, 'beacon.json'); beacon_json(self.beacon)
        self.chain_h = os.path.join(self.d, 'chain-h.txt'); self.chain_m = os.path.join(self.d, 'chain-m.txt')
        chain_file(self.chain_h); chain_file(self.chain_m)
        self.evid = os.path.join(self.d, 'evidence'); os.makedirs(self.evid, exist_ok=True)
        self.ms = []
    def member(self, tag, env=None, split=25, end=None, exe=None): m = Member(self.d, tag, env, split, end, exe); self.ms.append(m); return m
    def head(self, tag='h', env=None):
        e = {'MT_BLOCK_EXAM_SHARE': '999:999:50:5000:4000', 'MT_BLOCK_BEACON': self.beacon, 'MT_BLOCK_TEST_BEACON': self.chain_h, 'MT_BLOCK_EVIDENCE_DIR': self.evid,
             'MT_BLOCK_WANT': '4'}   # every given member kept (the default WANT 2 would release the third: no T_ENDC to it)
        e.update(env or {}); return Head(self.d, tag, e)
    def stop(self):
        for m in self.ms: m.kill()
        time.sleep(0.3)
    def records(self): return sorted(glob.glob(os.path.join(self.evid, 'draws', '*.exd')))
    def wrecs(self, ms=None):
        b = b''
        for m in (ms or self.ms):
            for f in sorted(glob.glob(os.path.join(m.wrec, '*.wrec'))): b += open(f, 'rb').read()
        p = os.path.join(self.d, 'wrecs.bin'); open(p, 'wb').write(b); return p, b
    def judge(self, rec, wrecs=None):   # (mt-block's exit, label or None, line; draw_verify.py's exit, label, line)
        a = [ARGS.exe, 'draw-verify', rec, self.beacon] + ([wrecs] if wrecs else [])
        r1 = subprocess.run(a, capture_output=True, text=True, timeout=60, env=dict(os.environ, CUDA_VISIBLE_DEVICES='-1'))
        r2 = subprocess.run([sys.executable, os.path.join(HERE, 'draw_verify.py'), 'verify', rec, self.beacon] + ([wrecs] if wrecs else []), capture_output=True, text=True, timeout=60)
        lab = lambda t: (int(re.search(r'label (\d)', t).group(1)) if re.search(r'holds: label (\d)', t) else None)
        return r1.returncode, lab(r1.stdout), r1.stdout.strip().splitlines()[-1:] , r2.returncode, lab(r2.stdout), r2.stdout.strip().splitlines()[-1:]

def open_msg(members, reach='mine', cuts=None):   # run 1's mend: head-serve refuses reach network (not_built); given members are used under mine
    return {'op': 'open', 'model': ARGS.model, 'split': 25, 'layout': None, 'cuts': cuts, 'reach': reach, 'tier': None, 'members': members, 'choose': False, 'tail': 'none'}
def statuses(h, j=1):   # {port: status} of the head's acknowledged T_WITs of answer j
    return {int(p): int(s) for p, s in re.findall(r'EXAM answer %d: member \d+ \(port (\d+)\)\'s T_WIT: status (\d)' % j, h.text())}
def dropped(h, j=1): return re.findall(r'EXAM answer %d: member \d+ \(port (\d+)\)\'s T_WIT neither acknowledged nor listed: ([^(]+)' % j, h.text())
def endc_line(h, j): m = re.search(r'EXAM answer %d: T_ENDC to (\d+) members \(form (\w), n_h (\d+), n_vh (\d+); (\d+) gave no vote of it, (\d+) did not say "wit"\)' % j, h.text()); return m.groups() if m else None
def draw_line(h): m = re.findall(r'EXAM DRAW answer 1: (.*)', h.text()); return m[-1] if m else ''   # the newest: a waited draw says "waited for" first, its outcome after (round 684)

def conversation(w, members, head_env=None, after1=None, reach='mine', turns=(T1,), wait_draw=True, tag='h', cuts=None):
    """one head-serve: open, the turns, the draw waited for (its line), close. after1(h): called after answer 1's end"""
    h = w.head(tag, head_env); h.send(open_msg(members, reach, cuts)); r = h.wait(evk('ready'), 240)[1]
    ends = []
    for k, t in enumerate(turns):
        ends.append(turn(h, t))
        if k == 0:
            h.wait_log(r'EXAM answer 1: T_ENDC', 20)
            if after1: after1(h)
            else: time.sleep(6.5)   # WIT_WAIT and the T_PARKs
    if wait_draw: h.wait_log(r'EXAM DRAW answer 1: ', 40)
    rc = h.close(); time.sleep(0.5)
    return h, ends, rc, r is not None

def case_sx6a():
    w = World('SX6a'); ms = [w.member('m%d' % i) for i in (1, 2, 3)]
    def a1(h):
        time.sleep(6.5)
        n0 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 40}); time.sleep(0.4); h.send({'op': 'stop'}); e2 = h.wait(evk('end'), 120, n0)[1]
        time.sleep(6.5); n1 = h.count(); h.send({'op': 'continue', 'max_words': 8}); e3 = h.wait(evk('end'), 120, n1)[1]
        a1.ends = [e2, e3]
    h, ends, rc, ready = conversation(w, [m.addr() for m in ms], after1=a1)
    t = h.text(); st = statuses(h); ec1 = endc_line(h, 1); ec2 = len(re.findall(r'EXAM answer 2: T_ENDC to', t))
    order_ok = t.find('PARK: ') > max(t.find("'s T_WIT: status"), 0) if "'s T_WIT: status" in t else False
    mt = [m.text() for m in ms]
    wits = [x.count('a T_ENDC of answer 1: its T_WIT sent') for x in mt]; acks = [x.count('its T_WACK of answer 1 checks: status 1') for x in mt]
    k1 = [x.count('a kind-1 WREC kept (answer 1, with its T_WACK') for x in mt]
    recs = w.records(); wp, wb = w.wrecs()
    j = w.judge(recs[0], wp) if len(recs) == 1 else None
    pend = glob.glob(os.path.join(w.evid, 'draws', 'pending', '*'))
    e2r = getattr(a1, 'ends', [None, None])
    ok = (ready and ec1 is not None and ec1[0] == '3' and ec1[1] == 'D' and sorted(st.values()) == [1, 1, 1] and ec2 == 1 and wits == [1, 1, 1] and acks == [1, 1, 1] and k1 == [1, 1, 1]
          and 'result a decoy follows' in draw_line(h) and len(recs) == 1 and len(pend) == 1 and j and j[0] == 0 and j[1] == 2 and j[3] == 0 and j[4] == 2 and order_ok
          and e2r[0] is not None and e2r[0].get('reason') == 'stopped' and e2r[1] is not None)
    result('SX6a', ok, 'T_ENDC j1 %s, statuses %s, j2 T_ENDC lines %d (one, none at the continue), members T_WIT %s T_WACK %s kind-1 %s; T_PARK after the T_WACKs %s; draw "%s"; records %d pending %d; judges %s; ends %s'
           % (ec1, sorted(st.values()), ec2, wits, acks, k1, order_ok, draw_line(h)[:150], len(recs), len(pend), j, [e and e.get('reason') for e in e2r]))
    w.stop()

def case_sx6b():
    w = World('SX6b'); m1 = w.member('m1'); m2 = w.member('m2', {'MT_BLOCK_TEST_NO_WIT': '1'}); m3 = w.member('m3', {'MT_BLOCK_TEST_NO_VOTE_SIG': '1', 'MT_BLOCK_TEST_WIT_NO_VS': '1'})
    h, ends, rc, ready = conversation(w, [m1.addr(), m2.addr(), m3.addr()])
    ec = endc_line(h, 1); t = h.text()
    ok = ec is not None and ec[0] == '1' and ec[5] == '2' and t.count('said "wit" without "vs"') == 1 and 'a T_ENDC of answer' not in m2.text() and 'a T_ENDC of answer' not in m3.text() and 'its T_WIT sent' in m1.text()
    result('SX6b', ok, 'T_ENDC %s; "wit" without "vs" lines %d; T_ENDC at the older %s, at the wit-without-vs %s' % (ec, t.count('said "wit" without "vs"'), 'a T_ENDC of answer' in m2.text(), 'a T_ENDC of answer' in m3.text()))
    w.stop()

def case_sx6c():
    w = World('SX6c'); ms = [w.member('m%d' % i) for i in (1, 2)]
    h, ends, rc, ready = conversation(w, [m.addr() for m in ms], head_env={'MT_BLOCK_TEST_NO_WACK': '1'})
    k1 = [m.text().count('a kind-1 WREC kept (answer 1, no T_WACK') for m in ms]; parks = [m.text().count('PARK session') for m in ms]
    recs = w.records(); wp, wb = w.wrecs(); j = w.judge(recs[0], wp) if len(recs) == 1 else None
    ok = k1 == [1, 1] and 'its T_WACK sent' not in h.text() and len(recs) == 1 and j and j[0] == 0 and j[1] == 1 and j[3] == 0 and j[4] == 1
    result('SX6c', ok, 'kind-1 WRECs with no T_WACK %s, parks %s; record %d; judges %s (label 1: a used kind-1 WREC with no T_WACK)' % (k1, parks, len(recs), j))
    w.stop()

def case_sx6d():
    w = World('SX6d'); ms = [w.member('m%d' % i) for i in (1, 2)]
    h, ends, rc, ready = conversation(w, [m.addr() for m in ms], head_env={'MT_BLOCK_TEST_BAD_WACK': '1'})
    f = [m.text().count('its T_WACK of answer 1 fails its check') for m in ms]; k1 = [m.text().count('a kind-1 WREC kept (answer 1, no T_WACK') for m in ms]
    ok = f == [1, 1] and k1 == [1, 1]
    result('SX6d', ok, 'checks failed %s, kind-1 WRECs with none %s' % (f, k1))
    w.stop()

def case_sx6e():
    w = World('SX6e'); ms = [w.member('m%d' % i) for i in (1, 2)]
    h, ends, rc, ready = conversation(w, [m.addr() for m in ms], head_env={'MT_BLOCK_TEST_BAD_ENDC': '1'})
    bad = [m.text().count('a T_ENDC of answer 1: its signature fails') for m in ms]; k2 = [m.text().count('a kind-2 WREC kept (why 3') for m in ms]
    ok = bad == [1, 1] and k2 == [1, 1] and "'s T_WIT" not in h.text() and 'void: no counted witness' in draw_line(h) and not w.records()
    result('SX6e', ok, 'failing T_ENDCs %s, kind-2 WRECs (why 3) %s; draw "%s"; records %d' % (bad, k2, draw_line(h)[:100], len(w.records())))
    w.stop()

def case_sx6f():
    w = World('SX6f'); ms = [w.member('m%d' % i) for i in (1, 2)]
    h, ends, rc, ready = conversation(w, [m.addr() for m in ms], head_env={'MT_BLOCK_TEST_SKIP_ENDC': ms[1].key})
    k2 = ms[1].text().count('a kind-2 WREC kept (why 1'); st = statuses(h)
    ok = k2 == 1 and 'a T_ENDC of answer' not in ms[1].text() and st.get(ms[0].port) == 1 and ms[1].port not in st and 'MT_BLOCK_TEST_SKIP_ENDC' in h.text()
    result('SX6f', ok, 'the skipped stranger: kind-2 (why 1) %d, a T_ENDC seen %s; statuses %s' % (k2, 'a T_ENDC of answer' in ms[1].text(), st))
    w.stop()

def case_sx6g():
    w = World('SX6g'); m1 = w.member('m1', {'MT_BLOCK_TEST_TWO_WIT': '1'}); m2 = w.member('m2')
    h, ends, rc, ready = conversation(w, [m1.addr(), m2.addr()])
    dr = dropped(h); st = statuses(h); acks = m1.text().count('its T_WACK of answer 1 checks')
    ok = st.get(m1.port) == 1 and any(p == str(m1.port) and 'a second T_WIT' in why for p, why in dr) and acks == 1
    result('SX6g', ok, 'statuses %s, dropped %s, its T_WACKs %d' % (st, dr, acks))
    w.stop()

def case_sx6h():
    w = World('SX6h'); m1 = w.member('m1', {'MT_BLOCK_TEST_WIT_DELAY_MS': '7000'}); m2 = w.member('m2')
    h, ends, rc, ready = conversation(w, [m1.addr(), m2.addr()], after1=lambda h: time.sleep(9))
    dr = dropped(h); st = statuses(h)
    ok = any(p == str(m1.port) and 'after the park' in why for p, why in dr) and m1.port not in st and st.get(m2.port) == 1 and 'a kind-1 WREC kept (answer 1, no T_WACK' in m1.text()
    result('SX6h', ok, 'statuses %s, dropped %s, its WREC with no T_WACK %s' % (st, dr, 'a kind-1 WREC kept (answer 1, no T_WACK' in m1.text()))
    w.stop()

def case_sx6i():
    w = World('SX6i'); m1 = w.member('m1', {'MT_BLOCK_TEST_WIT_DELAY_MS': '7000'}); m2 = w.member('m2')
    def a1(h):
        time.sleep(1.0); a1.e2 = turn(h, T2); time.sleep(8)
    h, ends, rc, ready = conversation(w, [m1.addr(), m2.addr()], after1=a1)
    st = statuses(h); recs = w.records(); wp, wb = w.wrecs(); j = w.judge(recs[0], wp) if len(recs) == 1 else None
    ok = st.get(m1.port) == 3 and st.get(m2.port) == 1 and 'status 3' in m1.text() and len(recs) == 1 and j and j[0] == 0 and j[3] == 0
    result('SX6i', ok, 'statuses %s (the late one 3, listed); its T_WACK says 3 %s; record %d; judges %s' % (st, 'status 3' in m1.text(), len(recs), j))
    w.stop()

def case_sx6j():
    w = World('SX6j'); mo = w.member('own'); mf = w.member('friend'); ms_ = w.member('stranger')
    h, ends, rc, ready = conversation(w, [{'addr': mo.addr(), 'own': True}, {'addr': mf.addr(), 'friend': True}, ms_.addr()])
    st = statuses(h); recs = w.records(); wp, wb = w.wrecs(); j = w.judge(recs[0], wp) if len(recs) == 1 else None
    bits = [m.text().count('its stranger bit 1') for m in (mo, mf)]
    ok = st.get(mo.port) == 5 and st.get(mf.port) == 5 and st.get(ms_.port) == 1 and len(recs) == 1 and j and j[0] == 0 and j[3] == 0
    result('SX6j', ok, 'statuses own %s friend %s stranger %s; the own and friend WRECs\' bit 1 (their friends files lack the head: one-sided) %s; judges %s' % (st.get(mo.port), st.get(mf.port), st.get(ms_.port), bits, j))
    w.stop()

def case_sx6k():
    for p in range(ARGS.passes):
        w = World('SX6k-%d' % (p + 1)); kf = os.path.join(w.d, 'device.key'); lk = os.path.join(w.d, 'device-wit')
        m1 = w.member('a', {'MT_BLOCK_KEY_FILE': kf, 'MT_BLOCK_WIT_DIR': lk, 'LLAMA_MT_PART': '4:25:32'}, 25, 32); m2 = w.member('b', {'MT_BLOCK_KEY_FILE': kf, 'MT_BLOCK_WIT_DIR': lk, 'LLAMA_MT_PART': '4:32'}, 32)
        h, ends, rc, ready = conversation(w, [[m1.addr()], [m2.addr()]], cuts=[32])   # round 682: two blocks (a head keeps one process of a key in one block)
        sent = sum(m.text().count('its T_WIT sent') for m in (m1, m2)); held = sum(m.text().count('this device answered it already') for m in (m1, m2))
        k1 = sum(m.text().count('a kind-1 WREC kept') for m in (m1, m2)); ec = endc_line(h, 1); st = statuses(h)
        ok = m1.key == m2.key and m1.key != '' and ec is not None and ec[0] == '2' and sent == 1 and held == 1 and k1 == 1 and len(st) == 1
        result('SX6k-%d' % (p + 1), ok, 'one key %s; T_ENDC %s; T_WITs sent %d, held by the lock %d; kind-1 WRECs %d; statuses %s' % (m1.key == m2.key, ec, sent, held, k1, st))
        w.stop()

def case_sx7a():
    w = World('SX7a'); ms = [w.member('m%d' % i) for i in (1, 2)]
    h, ends, rc, ready = conversation(w, [{'addr': m.addr(), 'own': True} for m in ms], reach='mine', wait_draw=False)
    st = statuses(h); time.sleep(0.2)
    ok = sorted(st.values()) == [5, 5] and 'EXAM DRAW' not in h.text() and 'has a stranger' not in h.text() and not w.records()
    result('SX7a', ok, 'statuses %s; a draw line %s; records %d' % (st, 'EXAM DRAW' in h.text(), len(w.records())))
    w.stop()

def case_sx8a():
    w = World('SX8a'); m1 = w.member('m1', {'MT_BLOCK_TEST_CLOCK_MS': '400000'}); m2 = w.member('m2')
    h, ends, rc, ready = conversation(w, [m1.addr(), m2.addr()])
    st = statuses(h); ec = endc_line(h, 1); d = draw_line(h); mr = re.search(r'form D, r (\d+)', d)
    recs = w.records(); wp, wb = w.wrecs(); j = w.judge(recs[0], wp) if len(recs) == 1 else None
    n_h, n_vh = (int(ec[2]), int(ec[3])) if ec else (0, 0); r = int(mr.group(1)) if mr else 0
    ok = st.get(m1.port) == 2 and st.get(m2.port) == 1 and ec is not None and r > 0 and r <= max(n_h, n_vh) + 100 + 30 + 10 - 1 and j and j[0] == 0 and j[1] == 1 and j[3] == 0 and j[4] == 1
    result('SX8a', ok, 'statuses %s; n_h %d n_vh %d r %d (at most max(n_h, its n_vm) + V + K + G - 1: %d); judges %s' % (st, n_h, n_vh, r, max(n_h, n_vh) + 139, j))
    w.stop()

def case_sx8b():
    w = World('SX8b'); m1 = w.member('m1')
    h, ends, rc, ready = conversation(w, [m1.addr()], head_env={'MT_BLOCK_TEST_BACKDATE': '5'})
    ec = endc_line(h, 1); mr = re.search(r'form D, r (\d+)', draw_line(h)); r = int(mr.group(1)) if mr else 0
    m = re.search(r'EXAM answer 1: T_ENDC', h.text()); nn = n_now()
    ok = ec is not None and r >= nn - 3 + 30 - 5 and r % 10 == 0 and statuses(h).get(m1.port) == 1
    result('SX8b', ok, 'T_ENDC %s (n_h backdated by 5); r %d, the round now %d (r at or after the witness\'s round + K: on the grid, ahead of now)' % (ec, r, nn))
    w.stop()

def case_sx9a_flow():
    w = World('SX9a'); n = n_now(); chain_file(w.chain_h, skip_from=n + 1); m1 = w.member('m1')
    h = w.head(); h.send(open_msg([m1.addr()])); h.wait(evk('ready'), 240); turn(h, T1)
    got_wait = h.wait_log(r'form D, r (\d+): waited for in the background', 15); mr = re.search(r'form D, r (\d+): waited', h.text()); r = int(mr.group(1)) if mr else 0
    time.sleep(15); early = 'EXAM DRAW answer 1: form D, r' in h.text() and 'result' in draw_line(h)
    chain_file(w.chain_h, skip_from=None); t_given = time.time()
    done = h.wait_log(r'EXAM DRAW answer 1: form D, r %d;' % r, 20); dt = time.time() - t_given
    rc = h.close(); recs = w.records(); wp, wb = w.wrecs(); j = w.judge(recs[0], wp) if len(recs) == 1 else None
    ok = got_wait and r > 0 and not early and done and dt < 5 and len(recs) == 1 and j and j[0] == 0 and j[3] == 0
    result('SX9a', ok, 'r %d waited for; not drawn while withheld %s; drawn %.1f s after it was given; judges %s' % (r, not early, dt, j))
    w.stop()

def case_sx9b():
    w = World('SX9b'); n = n_now(); chain_file(w.chain_h, skip_from=n + 1); m1 = w.member('m1')
    h, ends, rc, ready = conversation(w, [m1.addr()], head_env={'MT_BLOCK_TEST_MONO_MS': '7400000'})
    d = draw_line(h)
    ok = 'void: beacon not obtained' in h.text() and 'form W' not in d and not w.records()
    result('SX9b', ok, 'draw "%s"; records %d' % (h.text()[h.text().find('EXAM DRAW'):][:140], len(w.records())))
    w.stop()

def case_sx9cd(name, reboot):
    w = World(name); n = n_now(); chain_file(w.chain_h, skip_from=n + 1); kf = os.path.join(w.d, 'head.key'); m1 = w.member('m1')
    h = w.head('h1', {'MT_BLOCK_KEY_FILE': kf, 'MT_BLOCK_TEST_BOOTID': '11' * 16}); h.send(open_msg([m1.addr()])); h.wait(evk('ready'), 240); turn(h, T1)
    h.wait_log(r'form D, r (\d+): waited for', 15); rc1 = h.close()
    od = glob.glob(os.path.join(w.evid, 'draws', 'open', '*')); wrote = 'its open draw written' in h.text()
    chain_file(w.chain_h, skip_from=None)
    env2 = {'MT_BLOCK_KEY_FILE': kf, 'MT_BLOCK_TEST_BOOTID': ('22' if reboot else '11') * 16}
    if reboot: env2['MT_BLOCK_TEST_CLOCK_MS'] = '7500000'
    h2 = w.head('h2', env2); h2.send(open_msg([m1.addr()])); h2.wait(evk('ready'), 240)
    fin = h2.wait_log(r'EXAM OPEN DRAW [0-9a-f]{16}: (completed|void)', 20); t2 = h2.text(); rc2 = h2.close()
    od2 = glob.glob(os.path.join(w.evid, 'draws', 'open', '*')); recs = w.records()
    if not reboot:
        j = w.judge(recs[0], w.wrecs()[0]) if len(recs) == 1 else None
        ok = wrote and len(od) == 1 and fin and 'completed at round' in t2 and not od2 and len(recs) == 1 and j and j[0] == 0 and j[3] == 0
        result(name, ok, 'open draw written %s (%d file); the next process: %s; open files after %d; records %d; judges %s' % (wrote, len(od), re.findall(r'EXAM OPEN DRAW [0-9a-f]{16}: [^(]*', t2)[:1], len(od2), len(recs), j))
    else:
        ok = wrote and len(od) == 1 and fin and 'void: beacon not obtained within its window (another boot' in t2 and not od2 and not recs
        result(name, ok, 'open draw written %s; the next process after a reboot, its wall clock 2 h on: %s; open files after %d; records %d' % (wrote, re.findall(r'EXAM OPEN DRAW [0-9a-f]{16}: [^(]*\([^)]*\)', t2)[:1], len(od2), len(recs)))
    w.stop()

def case_sx10(name, head_stale, members_stale, no_beacon=False):
    w = World(name); n = n_now()
    if head_stale: chain_file(w.chain_h, newest=n - 300, age_ms=900000)
    if members_stale: chain_file(w.chain_m, newest=n - 300, age_ms=900000)
    ms = [w.member('m%d' % i) for i in (1, 2)]
    env = {'MT_BLOCK_BEACON': None} if no_beacon else {}
    h, ends, rc, ready = conversation(w, [m.addr() for m in ms], head_env=env)
    ec = endc_line(h, 1); d = draw_line(h); recs = w.records()
    if name == 'SX10a':
        ok = ec is not None and ec[1] == 'W' and 'void: W against a live beacon' in d and not recs
    elif name == 'SX10b':
        wp, wb = w.wrecs(); j = w.judge(recs[0], wp) if len(recs) == 1 else None
        ok = ec is not None and ec[1] == 'W' and 'form W' in d and len(recs) == 1 and j and j[0] == 0 and j[1] == 1 and j[3] == 0 and j[4] == 1
        d = d + '; judges %s' % (j,)
    else:
        ok = ec is not None and ec[1] == 'W' and 'the beacon: no beacon file (MT_BLOCK_BEACON)' in h.text()
    result(name, ok, 'T_ENDC %s; draw "%s"; records %d' % (ec, d[:200], len(recs)))
    w.stop()

def sx25_run(w, tag, env):   # round 694: one fake member, head-serve without the exam share, three turns; (events without ms, the log, exit)
    m = w.member(tag + '-m')
    e = {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2'}; e.update(env)
    h = Head(w.d, tag, e); h.send(open_msg([m.addr()])); r = h.wait(evk('ready'), 240)[1]
    for t in (T1, T2, T3):
        if h.p.poll() is not None: break
        turn(h, t, mw=24)
    rc = h.close(); time.sleep(0.3); m.kill()
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return evs, h.text(), rc, r is not None
def sx25_first(evs): i = next((k for k, x in enumerate(evs) if x.get('ev') == 'end'), -1); return evs[:i + 1] if i >= 0 else None   # answer 1's events
def sx25_ends(evs): return [(x.get('turn'), x.get('reason'), x.get('code'), x.get('words')) for x in evs if x.get('ev') == 'end']
SX25_PLAIN = {}
def sx25_plain(key, env):
    if key not in SX25_PLAIN: w = World('SX25-plain' + key); SX25_PLAIN[key] = sx25_run(w, 'plain', env); w.stop()
    return SX25_PLAIN[key]
def case_sx25(name):
    pe = {'MT_BLOCK_PIPE': '2'} if name == 'SX25d' else {}
    pl = sx25_plain(name if name == 'SX25d' else '', pe)
    env = dict(pe); env['MT_BLOCK_TEST_HPARK_SELF'] = '1'
    if name == 'SX25b': env['MT_BLOCK_TEST_HPARK_FAIL'] = '1'
    if name == 'SX25c': env['MT_BLOCK_TEST_HPARK_FAIL'] = '3'
    w = World(name); ev, tx, rc, rdy = sx25_run(w, 'h', env); w.stop()
    back = len(re.findall(r'HPARK back: \d+ contexts, the same bytes', tx)); outs = len(re.findall(r'HPARK out: ', tx))
    refused = re.findall(r'HPARK refused: ([^(:]+)', tx); lost = re.findall(r'HPARK LOST: [^\n]*', tx)
    same = ev == pl[0] and pl[3] and len(sx25_ends(pl[0])) == 3
    if name == 'SX25a': ok = rdy and same and back >= 2 and back == outs and not refused and not lost
    elif name == 'SX25b':
        en = sx25_ends(ev); t2w = [x for x in ev if x.get('ev') == 'words' and x.get('turn') == 2]
        ok = rdy and len(lost) == 1 and len(en) >= 2 and en[1][1] == 'failed' and en[1][2] == 'internal' and en[1][3] == 0 and not t2w and rc in (0, 1) and sx25_first(ev) == sx25_first(pl[0])
    elif name == 'SX25c': ok = rdy and same and outs == 0 and len(refused) >= 2 and all('its RAM' in x for x in refused) and not lost
    else:   # round 699: head-serve refuses MT_BLOCK_PIPE >= 2 at its start (7z), so no swap meets D 2
        ep = os.path.join(w.d, 'h.head.err'); er = open(ep, encoding='utf-8', errors='replace').read() if os.path.exists(ep) else ''; en = sx25_ends(ev)
        ok = (not rdy and ev == pl[0] and 'HEAD-SERVE: MT_BLOCK_PIPE >= 2: refused at the start' in er and len(en) == 1 and en[0][1] == 'failed'
              and en[0][2] == 'start' and en[0][3] == 0 and outs == 0 and back == 0 and not refused and not lost and rc == 1)
    result(name, ok, 'ready %s; the events %s the plain run\'s (%d and %d); ends %s; HPARK out %d, back %d, refused %s, lost %s; exit %s%s' % (
        rdy, 'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), sx25_ends(ev), outs, back, refused[:3], [x[:160] for x in lost], rc,
        '; D lowered to 1' if name == 'SX25d' and re.search(r'PIPE: D lowered from \d+ to 1', tx) else ''))

SX15_ENV = {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2', 'MT_BLOCK_TEST_STEP_GAP_MS': '400'}   # round 762: the steps 400 ms apart, so a stop sent at turn 2's first words is read before its next step
def sx15_run(w, tag, env, exe=None, n_mem=1, on_wait=None):   # round 762: three turns, a stop in the second, a continue; (events without ms, the log, exit, ready)
    ms_ = [w.member('%s-m%d' % (tag, i + 1), exe=exe) for i in range(n_mem)]
    e = dict(SX15_ENV); e.update(env)
    h = Head(w.d, tag, e, exe=exe); h.send(open_msg([m.addr() for m in ms_])); r = h.wait(evk('ready'), 240)[1]
    if r is not None:
        turn(h, T1, mw=24)
        if on_wait: on_wait(h, ms_)
        n0 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 40})
        if h.wait(evk('words'), 120, n0)[1] is not None: h.send({'op': 'stop'})
        h.wait(evk('end'), 120, n0)
        n1 = h.count(); h.send({'op': 'continue', 'max_words': 8}); h.wait(evk('end'), 120, n1)
        turn(h, T3, mw=24)
    rc = h.close(); time.sleep(0.3)
    for m in ms_: m.kill()
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return evs, h.text(), rc, r is not None
def sx15_ends(evs): return [(x.get('turn'), x.get('reason'), x.get('code'), x.get('words')) for x in evs if x.get('ev') == 'end']
SX15_PLAIN = {}
def sx15_plain(which):   # 'new' (--exe) or 'prev' (--exe-prev), each once
    if which not in SX15_PLAIN:
        w = World('SX15-plain-' + which); SX15_PLAIN[which] = sx15_run(w, 'plain', {}, exe=os.path.abspath(ARGS.exe_prev) if which == 'prev' else None); w.stop()
    return SX15_PLAIN[which]
def sx15_order(tx):   # CO-I3: each WAITING's lines in their order
    return re.findall(r'(HPARK out|CONV out|CONV back|HPARK back)', tx)
def case_sx15a():
    pn = sx15_plain('new'); pp = sx15_plain('prev') if os.path.exists(ARGS.exe_prev) else ([], '', None, False)
    en = sx15_ends(pn[0])
    ok = pn[3] and pp[3] and pn[0] == pp[0] and len(en) == 4 and en[1][1] == 'stopped' and en[2][1] == 'done' and pn[2] == 0 and pp[2] == 0
    result('SX15a', ok, 'ready %s and %s; the events of %s %s those of %s (%d and %d); ends %s; exits %s and %s' % (
        pn[3], pp[3], os.path.basename(ARGS.exe), 'EQUAL to' if pn[0] == pp[0] else 'UNLIKE', os.path.basename(ARGS.exe_prev), len(pn[0]), len(pp[0]), en, pn[2], pp[2]))
def case_sx15b():
    pn = sx15_plain('new')
    w = World('SX15b'); ev, tx, rc, rdy = sx15_run(w, 'h', {'MT_BLOCK_TEST_HPARK_SELF': '1', 'MT_BLOCK_TEST_CONV_SELF': '1'}); w.stop()
    co = len(re.findall(r'CONV out: his object parked, a fresh one live', tx)); cb = re.findall(r'CONV back: his object live again \((\d+) ms parked; (\d+) parked losses settled\)', tx)
    hb = len(re.findall(r'HPARK back: \d+ contexts, the same bytes', tx)); cr = re.findall(r'CONV refused: [^\n]*', tx); od = sx15_order(tx)
    ok = rdy and ev == pn[0] and co >= 3 and co == len(cb) and all(x[1] == '0' for x in cb) and hb == co and not cr and od == ['HPARK out', 'CONV out', 'CONV back', 'HPARK back'] * co and rc == 0
    result('SX15b', ok, 'ready %s; the events %s the plain run\'s (%d and %d); CONV out %d, back %d (parked ms %s, losses %s), HPARK back %d, refused %s; the order %s; exit %s' % (
        rdy, 'EQUAL to' if ev == pn[0] else 'UNLIKE', len(ev), len(pn[0]), co, len(cb), [x[0] for x in cb], [x[1] for x in cb], hb, [x[:120] for x in cr], 'kept' if od == ['HPARK out', 'CONV out', 'CONV back', 'HPARK back'] * co else od[:12], rc))
def case_sx15c():
    w = World('SX15c'); m1 = w.member('m1', {'MT_BLOCK_TEST_WIT_DELAY_MS': '7000'}); m2 = w.member('m2')
    he = {'MT_BLOCK_TEST_HPARK_SELF': '1', 'MT_BLOCK_TEST_CONV_SELF': '1', 'MT_BLOCK_TEST_CONV_SELF_MS': '4000'}
    h, ends, rc, ready = conversation(w, [m1.addr(), m2.addr()], head_env=he, after1=lambda h: time.sleep(11))
    t = h.text(); dr = dropped(h); st = statuses(h)
    i_out = t.find('CONV out: '); i_back = t.find('CONV back: '); i_late = t.find("(port %d)'s T_WIT neither acknowledged nor listed" % m1.port)
    noc = 'no commitment of it open' in t; wr = 'a kind-1 WREC kept (answer 1, no T_WACK' in m1.text()
    ok = (ready and any(p == str(m1.port) and 'after the park' in why for p, why in dr) and m1.port not in st and st.get(m2.port) == 1 and not noc
          and 0 <= i_out < i_late < i_back and wr)
    result('SX15c', ok, 'statuses %s, dropped %s; the late T_WIT inside the hold (CONV out at %d, the T_WIT\'s line at %d, CONV back at %d); "no commitment" %s; its WREC with no T_WACK %s' % (
        st, dr, i_out, i_late, i_back, noc, wr))
    w.stop()
def case_sx15d():
    w = World('SX15d')
    def kill2(h, ms_):
        kill2.port = ms_[1].port; kill2.out = h.wait_log(r'CONV out: ', 30)
        if kill2.out: time.sleep(0.5); ms_[1].kill()
        kill2.back = h.wait_log(r'CONV back: ', 30)
    kill2.port = kill2.out = kill2.back = None
    ev, tx, rc, rdy = sx15_run(w, 'h', {'MT_BLOCK_TEST_HPARK_SELF': '1', 'MT_BLOCK_TEST_CONV_SELF': '1', 'MT_BLOCK_TEST_CONV_SELF_MS': '6000'}, n_mem=2, on_wait=kill2); w.stop()
    pl = re.findall(r'member \d+ \(port (\d+)\) of a parked conversation ([^\n]*)', tx)
    se = re.findall(r'member \d+ \(port (\d+)\) [^\n]*?: lost while its conversation was parked; its conversation\'s exclusions applied now', tx)
    cb = re.findall(r'CONV back: his object live again \((\d+) ms parked; (\d+) parked losses settled\)', tx)
    i_pl = tx.find('of a parked conversation'); i_b = tx.find('CONV back: '); i_se = tx.find('lost while its conversation was parked'); en = sx15_ends(ev)
    ok = (rdy and len(pl) == 1 and pl[0][0] == str(kill2.port) and len(se) == 1 and se[0] == str(kill2.port) and cb and cb[0][1] == '1' and 0 <= i_pl < i_se < i_b
          and len(en) == 4 and [x[1] for x in en] == ['done', 'stopped', 'done', 'done'] and all(x[3] and x[3] > 0 for x in en) and rc == 0)
    result('SX15d', ok, 'ready %s; killed port %s in the hold %s; the parked loss %s; CONV back %s; the settle %s (the loss, the settle and CONV back at %d, %d, %d); ends %s; exit %s' % (
        rdy, kill2.port, kill2.out, [(p, x[:90]) for p, x in pl], cb[:2], se, i_pl, i_se, i_b, en, rc))
SEEDF = os.path.join(TREE, r'tools\integrity\decoy-seed.txt')   # round 767: the decoy's texts (decoy_turn), run_suite.py's seed file
def dk_env(w): return {'MT_BLOCK_TEST_DECOY': '1', 'MT_BLOCK_EVIDENCE_DIR': w.evid, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': '7'}
def dk_read(w):   # round 767: the one decoy's (log, record, how many decoy folders)
    ds = sorted(glob.glob(os.path.join(w.evid, 'decoys', '*')))
    rd = lambda f: open(f, encoding='utf-8', errors='replace').read() if os.path.exists(f) else ''
    return (rd(os.path.join(ds[0], 'log.txt')), rd(os.path.join(ds[0], 'record.txt')), 1) if len(ds) == 1 else ('', '', len(ds))
def dk_wait(w, h, rx, limit=120):   # until its log matches rx
    t0 = time.time()
    while time.time() - t0 < limit:
        if re.search(rx, dk_read(w)[0]): return True
        if h.p.poll() is not None: break
        time.sleep(0.2)
    return re.search(rx, dk_read(w)[0]) is not None
def mem_ids(t): return set(re.findall(r'member (\d+) \(port \d+\)', t))
def park_n(t): return len(re.findall(r'PARK: \d+ members told to park', t))
def err_of(w, tag='h'): p = os.path.join(w.d, tag + '.head.err'); return open(p, encoding='utf-8', errors='replace').read() if os.path.exists(p) else ''
def rec_end(rt): return (re.findall(r'^end: ([^\n]*)', rt, re.M) or [''])[0]
def sx15_plain_n(n):
    if n == 1: return sx15_plain('new')
    k = 'new%d' % n
    if k not in SX15_PLAIN: w = World('SX15-plain-' + k); SX15_PLAIN[k] = sx15_run(w, 'plain', {}, n_mem=n); w.stop()
    return SX15_PLAIN[k]
def case_sx15ef(name, n_mem):   # round 767 (8q HS3.3c1 (10)): SX15's run with a decoy forced; T2 sent once it joined (his op meets it streaming)
    pl = sx15_plain_n(n_mem); w = World(name); st = {}
    def joined(h, ms_): st['j'] = dk_wait(w, h, r'JOINING done', 120)
    ev, tx, rc, rdy = sx15_run(w, 'h', dk_env(w), n_mem=n_mem, on_wait=joined); w.stop(); lt, rt, nd = dk_read(w); er = err_of(w)
    xdl = [l for l in tx.splitlines() if l.startswith('EXAM DROP: ')]; txo = '\n'.join(l for l in tx.splitlines() if not l.startswith('EXAM DROP: '))   # round 836 (8q "HS3.3d1's stop in a head of one block" (5)): (m)'s line, once, 0 commands
    bad = [x for x in ('DECOY', 'EXAM') if x in txo] + ['stderr ' + x for x in ('DECOY', 'EXAM') if x in er] + (['EXAM DROP x%d' % len(xdl)] if len(xdl) > 1 or any(not re.match(r'EXAM DROP: \d+ stops with a decoy session, 0 commands to the node, ', l) for l in xdl) else [])
    sh = sorted(mem_ids(tx) & mem_ids(lt)); jn = re.search(r'JOINING done: (\d+) sessions', lt)
    ok = bool(rdy and st.get('j') and ev == pl[0] and rc == 0 and nd == 1 and not bad and park_n(tx) == park_n(pl[1]) and jn and int(jn.group(1)) == n_mem
              and 'RECORDED' in lt and rec_end(rt) and not sh)
    result(name, ok, 'ready %s; the decoy joined %s (%s sessions); his events %s the plain run\'s (%d and %d); his PARK lines %d and %d; in his log or stderr %s; member ids in both logs %s; decoy folders %d; its end "%s"; its answers %s; exit %s' % (
        rdy, st.get('j'), jn.group(1) if jn else None, 'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), park_n(tx), park_n(pl[1]), bad, sh, nd,
        rec_end(rt)[:120], re.findall(r'^answer [^\n]*', rt, re.M)[:4], rc))
def dk_head(w, n=1):   # round 767: a head with the decoy's switch and n fake members
    ms_ = [w.member('m%d' % (i + 1)) for i in range(n)]; e = dict(SX15_ENV); e.update(dk_env(w))
    h = Head(w.d, 'h', e); h.send(open_msg([m.addr() for m in ms_])); r = h.wait(evk('ready'), 240)[1]; return h, ms_, r is not None
def case_sx15g():   # round 767: his close while the decoy waits between its turns: woken closing, joined within 2 s, recorded
    w = World('SX15g'); h, ms_, rdy = dk_head(w); en = None; g = False
    if rdy: en = turn(h, T1, mw=24); g = dk_wait(w, h, r'D_GAP', 120)
    rc = h.close(); time.sleep(0.3); w.stop(); lt, rt, nd = dk_read(w)
    jm = re.search(r'^joined: (\d+) ms', rt, re.M)
    ok = bool(rdy and en is not None and en.get('reason') == 'done' and g and rc == 0 and nd == 1 and jm and int(jm.group(1)) <= 2000 and rec_end(rt).startswith('CLOSED: his close'))
    result('SX15g', ok, 'ready %s; his answer 1 %s; the decoy at D_GAP %s; its end "%s"; joined %s ms; its answers %s; exit %s' % (
        rdy, en and en.get('reason'), g, rec_end(rt)[:120], jm.group(1) if jm else None, re.findall(r'^answer [^\n]*', rt, re.M)[:3], rc))
def case_sx28a():   # round 767 (SX28's first half): its turn 1 in his pause 1, its turn 2 in his pause 2, from its members' parks
    w = World('SX28a'); h, ms_, rdy = dk_head(w); ends = []; g1 = g2 = False
    if rdy:
        ends.append(turn(h, T1, mw=24)); g1 = dk_wait(w, h, r'D_GAP', 120)
        ends.append(turn(h, T2, mw=12)); g2 = dk_wait(w, h, r'D_DONE', 120)
        ends.append(turn(h, T3, mw=12))
    rc = h.close(); time.sleep(0.3); w.stop(); lt, rt, nd = dk_read(w)
    an = [(a[0], a[1], a[3]) for a in re.findall(r'^answer (\d+): (\w+) after (\d+) words, in his pause (\d+)', rt, re.M)]
    pk = park_n(lt)
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and g1 and g2 and rc == 0 and nd == 1
              and an == [('1', 'done', '1'), ('2', 'done', '2')] and pk >= 2 and rec_end(rt).startswith('D_DONE'))
    result('SX28a', ok, 'ready %s; his ends %s; the decoy at D_GAP %s, D_DONE %s; its answers %s; its PARK lines %d; its end "%s"; exit %s' % (
        rdy, [x and x.get('reason') for x in ends], g1, g2, an, pk, rec_end(rt)[:120], rc))
def case_sx28b():   # round 774 (SX28's second half): its members' parks released past MT_BLOCK_PARK_RAM_S (3 s): its turn 2 by 23.6's way; its D_DONE tells no BYE
    w = World('SX28b'); m = w.member('m1', {'MT_BLOCK_PARK_RAM_S': '3'}); e = dict(SX15_ENV); e.update(dk_env(w))
    h = Head(w.d, 'h', e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; g1 = g2 = False
    if rdy:
        ends.append(turn(h, T1, mw=24)); g1 = dk_wait(w, h, r'D_GAP', 120); time.sleep(4)
        ends.append(turn(h, T2, mw=12)); g2 = dk_wait(w, h, r'D_DONE', 180)
        ends.append(turn(h, T3, mw=12)); time.sleep(4)
    rc = h.close(); time.sleep(0.3); ml = m.text(); m.kill(); w.stop(); lt, rt, nd = dk_read(w); tx = h.text()
    an = [(a[0], a[1], a[3]) for a in re.findall(r'^answer (\d+): (\w+) after (\d+) words, in his pause (\d+)', rt, re.M)]
    pg = 'PARKED: block 1 has no member after the gap' in lt; dd = re.search(r'D_DONE: [^\n]*no session told BYE: (\d+) parked', lt)
    nrel = len(re.findall(r'PARK session \d+: released after [0-9.]+ s in RAM \(MT_BLOCK_PARK_RAM_S\)', ml))
    hb = len(re.findall(r'BYE sent at once \(EX-I4\)', lt.split('answer 2: done')[-1])) if 'answer 2: done' in lt else -1   # round 775: the decoy's own EX-I4 line after its last answer
    jn = set(re.findall(r'member (\d+) \(port \d+\) joins', lt)); leak = [x for x in re.findall(r'member (\d+) \(port \d+\) [^\n]*lost while its conversation was parked', lt) if x not in jn]   # CO-I9
    hl = '\n'.join(l for l in tx.splitlines() if 'mt-block v2.' not in l)
    nbp = len(re.findall(r'^BYE session \d+: its head said goodbye while it was parked', ml, re.M))   # round 963 (G.36 (p)): the member's own line since v2.234 (none wanted: no BYE reaches a parked session here; an older member writes none whatever came)
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and g1 and g2 and rc == 0 and nd == 1
              and an == [('1', 'done', '1'), ('2', 'done', '2')] and pg and dd and int(dd.group(1)) >= 1 and nrel >= 3 and hb == 0 and nbp == 0 and not leak and 'DECOY' not in hl)
    result('SX28b', ok, 'ready %s; his ends %s; the decoy at D_GAP %s, D_DONE %s; its answers %s; its turn 2 after the release (PARKED) %s; D_DONE kept %s; the member\'s releases %d, its EX-I4 BYEs after its answer 2 %s, the member\'s lines of a BYE to a parked session %d, loss lines of members not its own %s; its end "%s"; exit %s' % (
        rdy, [x and x.get('reason') for x in ends], g1, g2, an, pg, dd.group(0)[:160] if dd else None, nrel, hb, nbp, leak, rec_end(rt)[:100], rc))
def case_sx25e():   # round 768 (8q HS3.3c2's first piece): MT_BLOCK_TEST_HPARK_FAIL=2: the decoy's set-back fails at its wake: CLOSED, his conversation on
    pl = sx25_plain('', {})
    w = World('SX25e'); m = w.member('m1'); e = {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2', 'MT_BLOCK_TEST_HPARK_FAIL': '2'}; e.update(dk_env(w))
    h = Head(w.d, 'h', e); h.send(open_msg([m.addr()])); r = h.wait(evk('ready'), 240)[1]; g1 = g2 = False
    if r is not None:
        turn(h, T1, mw=24); g1 = dk_wait(w, h, r'D_GAP', 120)
        turn(h, T2, mw=24); g2 = dk_wait(w, h, r'CLOSED: its HPARK back failed', 120)
        turn(h, T3, mw=24)
    rc = h.close(); time.sleep(0.3); m.kill(); w.stop(); lt, rt, nd = dk_read(w); tx = h.text()
    ev = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    ok = bool(r is not None and g1 and g2 and ev == pl[0] and pl[3] and rc == 0 and nd == 1 and rec_end(rt).startswith('CLOSED: its HPARK back failed')
              and 'HPARK LOST' not in tx and 'DECOY' not in tx)
    result('SX25e', ok, 'ready %s; the decoy at D_GAP %s, closed at its set-back %s; his events %s SX25\'s plain run\'s (%d and %d); ends %s; its end "%s"; HPARK LOST in his log %s; exit %s' % (
        r is not None, g1, g2, 'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), sx25_ends(ev), rec_end(rt)[:140], 'HPARK LOST' in tx, rc))
SX25F_MEM = {'MT_BLOCK_FAKE_MS': '1500,1500'}   # round 770: each answer 1.5 s, so a step is in flight when his op comes
SX25F_PLAIN = {}
def sx25fg_run(w, tag, env, two, on_t1=None, m_env=None, before_close=None, after_t2=None):   # round 770: T1 (8 words), [on_t1], T2 with a stop at its first words, a continue (4), T3 (8); two blocks of one member, else one block of two; round 777: m_env, each member's own, and before_close
    if two:
        ms_ = [w.member(tag + '-m1', dict(SX25F_MEM, LLAMA_MT_PART='4:25:32'), 25, 32), w.member(tag + '-m2', dict(SX25F_MEM, LLAMA_MT_PART='4:32'), 32)]
        om = open_msg([[ms_[0].addr()], [ms_[1].addr()]], cuts=[32])
    else:
        ms_ = [w.member('%s-m%d' % (tag, i + 1), dict(SX25F_MEM, **((m_env or [{}, {}])[i]))) for i in range(2)]; om = open_msg([m.addr() for m in ms_])
    e = {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2'}; e.update(env)
    h = Head(w.d, tag, e); h.send(om); r = h.wait(evk('ready'), 240)[1]
    if r is not None:
        turn(h, T1, mw=8, limit=300)
        if on_t1: on_t1(h, ms_)
        n0 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 40})
        if h.wait(evk('words'), 300, n0)[1] is not None: h.send({'op': 'stop'})
        h.wait(evk('end'), 300, n0)
        if after_t2: after_t2(h, ms_)   # round 836: before the continue (SX25f: his pause 2 left open until the decoy's line)
        n1 = h.count(); h.send({'op': 'continue', 'max_words': 4}); h.wait(evk('end'), 300, n1)
        turn(h, T3, mw=8, limit=300)
        if before_close: before_close(h, ms_)
    rc = h.close(); time.sleep(0.3)
    for m in ms_: m.kill()
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return evs, h.text(), rc, r is not None
def his_lines(tx):   # round 773: his log without its version lines (a version's title may hold a decoy's words: v2.197's "D_FINISHING")
    return '\n'.join(l for l in tx.splitlines() if 'mt-block v2.' not in l)
def sx25f_step1(w, h):   # the decoy's step 1 resolved, then 0.5 s: its step 2 in flight when his T2 comes
    ok = dk_wait(w, h, r'(?m)^STEPTIME 1 ', 240); time.sleep(0.5); return ok
def case_sx25f():   # round 770 (8q HS3.3c2's D_FINISHING): two blocks; his T2 while the decoy's step 2 waits for block 1
    if 'p' not in SX25F_PLAIN: wp = World('SX25f-plain'); SX25F_PLAIN['p'] = sx25fg_run(wp, 'plain', {}, True); wp.stop()
    pl = SX25F_PLAIN['p']; w = World('SX25f'); st = {}
    def t1(h, ms_): st['s1'] = sx25f_step1(w, h)
    def p2(h, ms_): st['p2'] = dk_wait(w, h, r'its slot in his pause 2|not run in his pause 2', 30)   # round 836 (8q "HS3.3d1's stop in a head of one block" (4))
    ev, tx, rc, rdy = sx25fg_run(w, 'h', dk_env(w), True, on_t1=t1, after_t2=p2); w.stop(); lt, rt, nd = dk_read(w)
    fi = re.search(r'D_FINISHING at block 1, step (\d+) \(the place (\d+), its step\'s start\)', lt)
    fw = re.search(r"D_FINISHING: block 1's answer in \(member \d+, port \d+\): forwarded to block 2 at once", lt)
    la = re.search(r"D_FINISHING: block 2's answer in \(member \d+, port \d+\), the last block's: the step finished", lt)
    sl = re.search(r'its slot in his pause (\d+): HPARK back, the same bytes; its front rows of step (\d+) computed again at its start: the same as sent', lt)
    an = re.findall(r'^answer (\d+): (\w+) after (\d+) words, in his pause (\d+)', rt, re.M)
    bad = [x for x in ('DECOY', 'D_FINISHING') if x in his_lines(tx)]
    fr = re.search(r'its front first computed again from its record: (\d+) calls, ([0-9.]+) ms', lt)   # round 773 (8q D_FINISHING's mend (5)): a recurrent front
    ok = bool(rdy and st.get('s1') and fi and fw and la and sl and sl.group(2) == fi.group(1) and an and an[0][0] == '1' and an[0][1] == 'stopped' and an[0][3] == sl.group(1)
              and ev == pl[0] and pl[3] and rc == 0 and nd == 1 and not bad and 'slot mismatch' not in lt + rt and 'a member lost' not in rt)
    result('SX25f', ok, 'its pause 2 line seen %s; ' % st.get('p2') + 'ready %s; its step 1 seen %s; D_FINISHING %s; forwarded to block 2 %s; the last block\'s answer %s; its slot %s (its front computed again: %s); its answers %s; his events %s the plain run\'s (%d and %d); in his log %s; its end "%s"; exit %s' % (
        rdy, st.get('s1'), fi.groups() if fi else None, bool(fw), bool(la), sl.groups() if sl else None, fr.groups() if fr else None, an[:3], 'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), bad, rec_end(rt)[:120], rc))
def case_sx25g():   # round 770 (8q HS3.3c2's D_FINISHING (4)): one block of two members; one killed in D_FINISHING
    w = World('SX25g'); st = {}
    def t1(h, ms_):
        st['s1'] = sx25f_step1(w, h)
        def killer():
            t0 = time.time()
            while time.time() - t0 < 240:
                if 'D_FINISHING at block' in dk_read(w)[0]: ms_[1].kill(); st['k'] = round(time.time() - t0, 2); return
                if h.p.poll() is not None: return
                time.sleep(0.05)
        threading.Thread(target=killer, daemon=True).start()
    ev, tx, rc, rdy = sx25fg_run(w, 'h', dk_env(w), False, on_t1=t1); w.stop(); lt, rt, nd = dk_read(w)
    ends = [(x.get('reason'), x.get('words')) for x in ev if x.get('ev') == 'end']
    ok = bool(rdy and st.get('s1') and 'k' in st and rec_end(rt).startswith('CLOSED: a member lost in D_FINISHING') and len(ends) == 4
              and [e[0] for e in ends] == ['done', 'stopped', 'done', 'done'] and all((e[1] or 0) > 0 for e in ends) and rc == 0 and nd == 1 and 'DECOY' not in his_lines(tx))
    result('SX25g', ok, 'ready %s; its step 1 seen %s; a member killed %s s after its step 1; its end "%s"; his ends %s; DECOY in his log %s; exit %s' % (
        rdy, st.get('s1'), st.get('k'), rec_end(rt)[:160], ends, 'DECOY' in tx, rc))
def case_sx28c():   # round 777 (tests owed 271; 8q SX28's second half (1)): a decoy's planned end whose member does not park: released by the head at MT_BLOCK_PARK_S
    w = World('SX28c'); m = w.member('m1', {'MT_BLOCK_PARK_RAM_S': '0'}); e = dict(SX15_ENV); e.update(dk_env(w)); e['MT_BLOCK_PARK_S'] = '3'
    h = Head(w.d, 'h', e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; g1 = g2 = False; t_rel = None
    if rdy:
        ends.append(turn(h, T1, mw=24)); g1 = dk_wait(w, h, r'D_GAP', 120)
        ends.append(turn(h, T2, mw=12)); g2 = dk_wait(w, h, r'D_DONE', 180); t_dd = time.time()
        if g2 and dk_wait(w, h, r"released: its conversation left \(a decoy's planned end; MT_BLOCK_PARK_S", 20): t_rel = round(time.time() - t_dd, 2)
        time.sleep(max(0.0, 4.0 - (time.time() - t_dd)))
        ends.append(turn(h, T3, mw=12))
    rc = h.close(); time.sleep(0.3); ml = m.text(); m.kill(); w.stop(); lt, rt, nd = dk_read(w); tx = h.text()
    an = [(a[0], a[1], a[3]) for a in re.findall(r'^answer (\d+): (\w+) after (\d+) words, in his pause (\d+)', rt, re.M)]
    dd = re.search(r"D_DONE: [^\n]*no session told BYE: (\d+) parked in their members' RAM until their own release or the host's close, (\d+) not parked released at MT_BLOCK_PARK_S \((\d+) s\)", lt)
    hb = len(re.findall(r'BYE sent at once \(EX-I4\)', lt.split('answer 2: done')[-1])) if 'answer 2: done' in lt else -1
    np_ = '"park":1' not in ml and 'PARK session' not in ml   # the member never parked (its HELLO_OK said no park)
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and g1 and g2 and rc == 0 and nd == 1
              and an == [('1', 'done', '1'), ('2', 'done', '2')] and dd and dd.groups() == ('0', '1', '3') and t_rel is not None and 2.0 <= t_rel <= 6.0
              and hb == 0 and np_ and 'DECOY' not in his_lines(tx))
    result('SX28c', ok, 'ready %s; his ends %s; the decoy at D_GAP %s, D_DONE %s; its answers %s; its D_DONE %s; its release seen %s s after D_DONE; its EX-I4 BYEs after its answer 2 %s; the member parked nothing %s; its end "%s"; exit %s' % (
        rdy, [x and x.get('reason') for x in ends], g1, g2, an, dd.groups() if dd else None, t_rel, hb, np_, rec_end(rt)[:100], rc))
def case_sx25h():   # round 777 (tests owed 277; 8q D_FINISHING (5), FIN-I3): MT_BLOCK_TEST_SLOT_MISMATCH=1: CLOSED "slot mismatch" at its slot, his conversation the plain run's
    if 'p' not in SX25F_PLAIN: wp = World('SX25f-plain'); SX25F_PLAIN['p'] = sx25fg_run(wp, 'plain', {}, True); wp.stop()
    pl = SX25F_PLAIN['p']; w = World('SX25h'); st = {}
    def t1(h, ms_): st['s1'] = sx25f_step1(w, h)
    env = dk_env(w); env['MT_BLOCK_TEST_SLOT_MISMATCH'] = '1'
    def p2(h, ms_): st['p2'] = dk_wait(w, h, r'its slot in his pause 2|not run in his pause 2|CLOSED: slot mismatch', 30)   # round 840 (as SX25f's, round 836); round 844: its own end too
    ev, tx, rc, rdy = sx25fg_run(w, 'h', env, True, on_t1=t1, after_t2=p2); w.stop(); lt, rt, nd = dk_read(w)
    fi = re.search(r"D_FINISHING at block 1, step (\d+) \(the place (\d+), its step's start\)", lt)
    mm = re.search(r"^end: CLOSED: slot mismatch: step (\d+)'s front rows at (\d+) \((\d+) rows\) computed again differ from the rows sent", rt, re.M)
    bad = [x for x in ('DECOY', 'D_FINISHING') if x in his_lines(tx)]
    ok = bool(rdy and st.get('s1') and fi and mm and mm.group(1) == fi.group(1) and mm.group(2) == fi.group(2) and 'the same as sent' not in lt
              and ev == pl[0] and pl[3] and rc == 0 and nd == 1 and not bad)
    result('SX25h', ok, 'ready %s; its step 1 seen %s; his pause 2 seen %s; D_FINISHING %s; its end "%s"; "the same as sent" in its log %s; his events %s the plain run\'s (%d and %d); in his log %s; exit %s' % (
        rdy, st.get('s1'), st.get('p2'), fi.groups() if fi else None, rec_end(rt)[:160], 'the same as sent' in lt, 'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), bad, rc))
def case_sx25i():   # round 777 (tests owed 272; 8q BYE-I1, D_FINISHING's mend): a member's answer held past the closed decoy's BYE reaches its parked session: no fault
    w = World('SX25i'); st = {}
    def t1(h, ms_):
        st['s1'] = sx25f_step1(w, h); st['p0'] = ms_[0].port
        def killer():
            t0 = time.time()
            while time.time() - t0 < 240:
                if 'D_FINISHING at block' in dk_read(w)[0]: ms_[1].kill(); st['k'] = round(time.time() - t0, 2); return
                if h.p.poll() is not None: return
                time.sleep(0.05)
        threading.Thread(target=killer, daemon=True).start()
    def late(h, ms_):   # his close only once the held answer was read (at most 40 s)
        st['late'] = dk_wait(w, h, r"\(port %d\)(?: of a parked conversation)? (sent an answer after the head's BYE|broke the protocol)" % ms_[0].port, 40)   # round 781: the words between
    ev, tx, rc, rdy = sx25fg_run(w, 'h', dk_env(w), False, on_t1=t1, m_env=[{'MT_BLOCK_TEST_ANSWER_DELAY_MS': '12000:2:3'}, {}], before_close=late); w.stop(); lt, rt, nd = dk_read(w)
    m0 = open(os.path.join(w.d, 'h-m1.txt'), encoding='utf-8', errors='replace').read() if os.path.exists(os.path.join(w.d, 'h-m1.txt')) else ''
    held = re.search(r'TEST ANSWER DELAY session \d+ \(its join 2 here\): its answer to its step 3 held 12000 ms', m0)
    pa = re.search(r"member \d+ \(port %d\)(?: of a parked conversation)? sent an answer after the head's BYE to its parked conversation [^\n]*no fault" % st.get('p0', 0), lt)   # round 781
    ends = [(x.get('reason'), x.get('words')) for x in ev if x.get('ev') == 'end']
    faults = [x for x in ('broke the protocol', 'is gone (its connection closed)') if x in lt]
    ok = bool(rdy and st.get('s1') and 'k' in st and st.get('late') and held and pa and not faults and rec_end(rt).startswith('CLOSED: a member lost in D_FINISHING')
              and [e[0] for e in ends] == ['done', 'stopped', 'done', 'done'] and all((e[1] or 0) > 0 for e in ends) and rc == 0 and nd == 1 and 'DECOY' not in his_lines(tx))
    result('SX25i', ok, 'ready %s; its step 1 seen %s; a member killed %s s after its step 1; the held answer (%s) read %s: %s; faults in its log %s; its end "%s"; his ends %s; exit %s' % (
        rdy, st.get('s1'), st.get('k'), bool(held), st.get('late'), pa.group(0)[:150] if pa else None, faults, rec_end(rt)[:120], ends, rc))
# ---- round 966 (block-layer-spec 8q, HS3.3e2e and HS3.3e2f): written, not run
def sx966_plain():
    if 'p' not in SX25F_PLAIN: wp = World('SX25f-plain'); SX25F_PLAIN['p'] = sx25fg_run(wp, 'plain', {}, True); wp.stop()
    return SX25F_PLAIN['p']
SX966_SLOT = r'its slot in his pause (\d+): HPARK back, the same bytes; its front rows of step (\d+) computed again at its start: the same as sent'
def case_sx48a():   # 8q HS3.3e2e (3), SL-O1: the continue sent at once on turn 2's end; the slot at his op (the estimate forced to 5 ms); his events the plain run's
    pl = sx966_plain(); w = World('SX48a'); st = {}
    def t1(h, ms_): st['s1'] = sx25f_step1(w, h)
    env = dk_env(w); env['MT_BLOCK_TEST_SLOT_EST_MS'] = '5:1500'
    ev, tx, rc, rdy = sx25fg_run(w, 'h', env, True, on_t1=t1); w.stop(); lt, rt, nd = dk_read(w)
    fi = re.search(r'D_FINISHING at block 1, step (\d+) ', lt)
    tk = re.search(r'its slot at his op, in his pause (\d+) \(moment \(a\)\): its estimate 5\.0 ms \(MT_BLOCK_TEST_SLOT_EST_MS, a test switch\)', lt)
    sl = re.search(SX966_SLOT, lt); bk = re.search(r'his HPARK back, the same bytes; its slot at his op took (\d+) ms in all', lt)
    an = re.findall(r'^answer (\d+): (\w+) after (\d+) words, in his pause (\d+)', rt, re.M)
    bad = [x for x in ('DECOY', 'D_FINISHING') if x in his_lines(tx)]
    prem = bool(fi) and 'its slot not taken at his op' not in lt   # the premise: a finishing was waiting with its driver done when the continue was taken
    ok = bool(rdy and st.get('s1') and fi and tk and sl and bk and tk.group(1) == sl.group(1) and sl.group(2) == fi.group(1) and an and an[0][1] == 'stopped'
              and 'not run in his pause' not in lt and ev == pl[0] and pl[3] and rc == 0 and nd == 1 and not bad and 'slot mismatch' not in lt + rt and 'HPARK LOST' not in tx)
    result('SX48a', ok, 'the premise (a finishing waiting, its driver done, at his continue) %s; ready %s; D_FINISHING %s; taken at his op %s; its slot %s; his HPARK back after %s ms in all; its answers %s; his events %s the plain run\'s (%d and %d); in his log %s; exit %s' % (
        'held' if prem else 'NOT MET (tune the frame, not the code)', rdy, fi.groups() if fi else None, tk.groups() if tk else None, sl.groups() if sl else None, bk.group(1) if bk else None, an[:3],
        'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), bad, rc))
def case_sx48b():   # 8q HS3.3e2e (3), (2): the estimate forced to 41 ms: not taken at his continue nor at his T3; the slot in his open pause after T3 (moment (d))
    pl = sx966_plain(); w = World('SX48b'); st = {}
    def t1(h, ms_): st['s1'] = sx25f_step1(w, h)
    def late(h, ms_): st['d'] = dk_wait(w, h, SX966_SLOT, 60)
    env = dk_env(w); env['MT_BLOCK_TEST_SLOT_EST_MS'] = '41:1500'
    ev, tx, rc, rdy = sx25fg_run(w, 'h', env, True, on_t1=t1, before_close=late); w.stop(); lt, rt, nd = dk_read(w)
    nt = re.findall(r'its slot not taken at his op \(his pause (\d+)\): its estimate over 40 ms; its estimate 41\.0 ms \(MT_BLOCK_TEST_SLOT_EST_MS, a test switch\)', lt)
    sl = re.search(SX966_SLOT, lt); bad = [x for x in ('DECOY', 'D_FINISHING') if x in his_lines(tx)]
    ok = bool(rdy and st.get('s1') and nt == ['2', '3'] and sl and sl.group(1) == '4' and 'its slot at his op' not in lt and ev == pl[0] and pl[3] and rc == 0 and nd == 1 and not bad and 'HPARK LOST' not in tx)
    result('SX48b', ok, 'ready %s; not taken at his op in his pauses %s (the premise: a finishing waiting at each op; want 2 and 3); its slot %s (want his pause 4); his events %s the plain run\'s (%d and %d); in his log %s; exit %s' % (
        rdy, nt, sl.groups() if sl else None, 'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), bad, rc))
def case_sx49():   # 8q HS3.3e2e (2), SL-O3: one block of two members, the decoy's session's answer to the step in flight held 3.5 s: his pause 2 waits for the driver, then runs the slot
    w = World('SX49'); st = {}
    def t1(h, ms_): st['s1'] = sx25f_step1(w, h)
    def p2(h, ms_): st['p2'] = dk_wait(w, h, r'its slot in his pause 2|not run in his pause 2|^end: ', 60)
    hold = {'MT_BLOCK_TEST_ANSWER_DELAY_MS': '3500:2:3'}
    ev, tx, rc, rdy = sx25fg_run(w, 'h', dk_env(w), False, on_t1=t1, m_env=[dict(hold), dict(hold)], after_t2=p2); w.stop(); lt, rt, nd = dk_read(w)
    wt = re.search(r'its slot waits in his pause 2: its step still finishing', lt); dn = re.search(r'its driver done (\d+) ms into the wait of his pause 2: its slot runs', lt)
    sl = re.search(SX966_SLOT, lt); dl = re.search(r'D_FINISHING at block 1, step \d+ [^\n]*its deadline in (\d+) ms', lt)
    ends = [(x.get('reason'), x.get('words')) for x in ev if x.get('ev') == 'end']
    ok = bool(rdy and st.get('s1') and wt and dn and sl and sl.group(1) == '2' and 'a member lost' not in rt and [e[0] for e in ends] == ['done', 'stopped', 'done', 'done'] and all((e[1] or 0) > 0 for e in ends)
              and rc == 0 and nd == 1 and 'DECOY' not in his_lines(tx))
    result('SX49', ok, 'the premise (the driver still busy at his pause 2\'s start, done inside it, the held answer under the step\'s deadline of %s ms) %s; ready %s; its driver done after %s ms of the wait; its slot %s; its end "%s"; his ends %s; exit %s' % (
        dl.group(1) if dl else None, 'held' if wt else 'NOT MET (tune the hold, not the code)', rdy, dn.group(1) if dn else None, sl.groups() if sl else None, rec_end(rt)[:120], ends, rc))
def sx41kr(name, refuse):   # 8q HS3.3e2f: the steps 2 s apart; his T2 half a second after the decoy's step 1, inside its gap before step 2's send
    pl = sx966_plain(); w = World(name); st = {}
    def t1(h, ms_): st['s1'] = sx25f_step1(w, h)
    env = dk_env(w); env['MT_BLOCK_TEST_STEP_GAP_MS'] = '2000'
    if refuse: env['MT_BLOCK_TEST_DFIN_REFUSE'] = '1'
    ev, tx, rc, rdy = sx25fg_run(w, 'h', env, True, on_t1=t1); w.stop(); lt, rt, nd = dk_read(w)
    fi = re.search(r'D_FINISHING at block 1, step (\d+) ', lt); cut = re.search(r"the swap's times: its wait cut (\d+) ms after his op", lt)
    rf = re.search(r'D_FINISHING refused at block 1, step (\d+): MT_BLOCK_TEST_DFIN_REFUSE=1 \(a test switch\)', lt)
    hl = re.search(r"HOLD: block \d+'s member [^\n]*a step message of 8 rows or fewer of the step in flight \(step (\d+)\)[^\n]*W-I1", lt)
    an = re.findall(r'^answer (\d+): (\w+) after (\d+) words, in his pause (\d+)', rt, re.M)
    lost = [x for x in ('a member lost', 'is gone (its connection closed)', 'missed its deadline', 'a stall at his op') if x in lt + rt]
    bad = [x for x in ('DECOY', 'D_FINISHING') if x in his_lines(tx)]
    base = bool(rdy and st.get('s1') and not lost and ev == pl[0] and pl[3] and rc == 0 and nd == 1 and not bad)
    if refuse: prem = bool(rf); ok = base and bool(rf and hl and hl.group(1) == rf.group(1) and not fi and an and an[0][1] == 'stopped')
    else: prem = bool(cut and int(cut.group(1)) >= 300); ok = base and bool(fi and prem)
    result(name, ok, 'the premise (his turn 2 inside the decoy\'s gap before its step\'s send) %s; ready %s; D_FINISHING %s; its wait cut %s ms after his op; refused %s; the HOLD line %s; its answers %s; losses or stalls %s; his events %s the plain run\'s (%d and %d); in his log %s; exit %s' % (
        'held' if prem else 'NOT MET (tune the frame, not the code)', rdy, fi.groups() if fi else None, cut.group(1) if cut else None, rf.groups() if rf else None, hl.groups() if hl else None, an[:3], lost,
        'EQUAL to' if ev == pl[0] else 'UNLIKE', len(ev), len(pl[0]), bad, rc))
def case_sx41k(): sx41kr('SX41k', False)   # D_FINISHING entered after the send: no member lost (v2.235 passes it too: it pins the round's reading)
def case_sx41r(): sx41kr('SX41r', True)    # D_FINISHING refused: the step in flight's message marked at the I/O thread's look and written (W-I1)
def offer_put(p, why=None, stop_now=False, seq=1):   # round 779: the owner's offer file (member-offer-spec 12's form), written whole then renamed
    o = {'v': 1, 'seq': seq, 'stop_now': stop_now}
    if why is not None: o['stop_why'] = why
    with open(p + '.tmp', 'w', encoding='utf-8', newline='\n') as f: f.write(json.dumps(o, separators=(',', ':')))
    os.replace(p + '.tmp', p)
GATE_PW = (r'not run in his pause 1: ', r'not run in his pause 2: ', r'not run in his pause 3: ')   # round 784: a pause settled, the decoy not run
def gate_run(w, offer=None, env=None, m_env=None, mid=None, waits=None):   # round 779: a head with the decoy's switch, one member, MT_BLOCK_OFFER; T1, [mid], T2, T3
    # round 784: waits[k-1] (a pattern of the decoy's log, None none) waited for after his turn k, before his next op (st['w1'] to st['w3'])
    op = os.path.join(w.d, 'offer.json')
    if offer is not None: offer_put(op, **offer)
    m = w.member('m1', m_env); e = dict(SX15_ENV); e.update(dk_env(w)); e['MT_BLOCK_OFFER'] = op; e.update(env or {})
    h = Head(w.d, 'h', e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; st = {}
    if rdy:
        wt = lambda k: (st.__setitem__('w%d' % k, dk_wait(w, h, waits[k - 1], 120)) if waits and len(waits) >= k and waits[k - 1] else None)   # round 784
        ends.append(turn(h, T1, mw=24))
        if mid: mid(h, op, st)
        wt(1); ends.append(turn(h, T2, mw=12)); wt(2); ends.append(turn(h, T3, mw=12)); wt(3); time.sleep(0.5)
    rc = h.close(); time.sleep(0.3); ml = m.text(); m.kill(); w.stop(); lt, rt, nd = dk_read(w)
    return rdy, ends, rc, ml, lt, rt, nd, st, h.text()
def dk_answers(rt): return [(a[0], a[1], int(a[2]), a[3]) for a in re.findall(r'^answer (\d+): (\w+) after (\d+) words, in his pause (\d+)', rt, re.M)]
def case_sx44(name, offer, rx):   # round 779 (8q HS3.3c3a (6)): an offer that closes the gate at every pause: not run, its record PENDING
    w = World(name); rdy, ends, rc, ml, lt, rt, nd, st, tx = gate_run(w, offer, waits=GATE_PW)   # round 784: each pause settled first
    gc = re.findall(r'the gate closed: ([^\n]*)', lt); nr = re.findall(r'not run in his pause (\d+): the gate: ', lt)
    joins = len(re.findall(r'^JOIN session \d+', ml, re.M))
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and rc == 0 and nd == 1 and len(gc) == 1 and re.search(rx, gc[0])
              and nr == ['1', '2', '3'] and 'JOINING' not in lt and joins == 1 and rec_end(rt).startswith('PENDING: not started (the gate: ') and 'DECOY' not in his_lines(tx))
    ok = ok and bool(st.get('w1') and st.get('w2') and st.get('w3'))   # round 784
    extra = '; its pauses settled before his next op %s' % [bool(st.get(k)) for k in ('w1', 'w2', 'w3')]
    if name == 'SX44d':
        ns = lt.count('sleepy'); ok = ok and ns == 1; extra += '; the word named %d times' % ns
    result(name, ok, 'ready %s; his ends %s; the gate\'s lines %s; not run in his pauses %s; JOINING in its log %s; his member\'s sessions %d; its end "%s"%s; exit %s' % (
        rdy, [x and x.get('reason') for x in ends], [x[:120] for x in gc], nr, 'JOINING' in lt, joins, rec_end(rt)[:120], extra, rc))
def case_sx44a():   # round 779: stop_now with only the words that hold: the decoy runs as SX28a's
    w = World('SX44a'); rdy, ends, rc, ml, lt, rt, nd, st, tx = gate_run(w, {'why': ['idle', 'window', 'pause', 'schedule'], 'stop_now': True}, waits=('D_GAP', 'D_DONE'))   # round 784: SX28a's waits
    an = [(a[0], a[1], a[3]) for a in dk_answers(rt)]
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and rc == 0 and nd == 1
              and an == [('1', 'done', '1'), ('2', 'done', '2')] and 'the gate closed' not in lt and rec_end(rt).startswith('D_DONE'))
    ok = ok and bool(st.get('w1') and st.get('w2'))   # round 784
    result('SX44a', ok, 'ready %s; the decoy at D_GAP %s, D_DONE %s; his ends %s; its answers %s; the gate closed in its log %s; its end "%s"; exit %s' % (
        rdy, bool(st.get('w1')), bool(st.get('w2')), [x and x.get('reason') for x in ends], an, 'the gate closed' in lt, rec_end(rt)[:100], rc))
def case_sx44e():   # round 779: temperature written once its answer 1 has 4 steps: stopped there (D_PARKED); cleared: a continue in pause 2
    w = World('SX44e')
    def mid(h, op, st):
        st['s4'] = dk_wait(w, h, r'(?m)^STEPTIME 4 ', 120)
        if st['s4']: offer_put(op, ['temperature'], seq=2)
        st['pk'] = dk_wait(w, h, r'D_PARKED', 60)
        offer_put(op, [], seq=3)
    rdy, ends, rc, ml, lt, rt, nd, st, tx = gate_run(w, None, mid=mid, waits=(None, r'answer 1: \w+ after \d+ words, in his pause 2', None))   # round 784: its continue ended before his turn 3
    an = dk_answers(rt); gc = re.findall(r'the gate closed: ([^\n]*)', lt)
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and rc == 0 and nd == 1 and st.get('s4') and st.get('pk')
              and len(an) >= 2 and an[0][:2] == ('1', 'stopped') and an[0][3] == '1' and an[1][0] == '1' and an[1][1] in ('done', 'stopped') and an[1][3] == '2'
              and an[-1][2] <= 24 and len(gc) == 1 and gc[0].startswith('the offer: temperature (design 3.4 (3))') and 'the gate holds again' in lt
              and lt.find('the gate closed') < lt.find('D_PARKED') < lt.find('the gate holds again') and 'DECOY' not in his_lines(tx))
    ok = ok and bool(st.get('w2'))   # round 784
    result('SX44e', ok, 'ready %s; its step 4 seen %s; D_PARKED %s; his ends %s; its answers %s; the gate\'s lines %s; holds again %s; its end "%s"; exit %s' % (
        rdy, st.get('s4'), st.get('pk'), [x and x.get('reason') for x in ends], an, [x[:80] for x in gc], 'the gate holds again' in lt, rec_end(rt)[:100], rc))
def case_sx44f():   # round 779: MT_BLOCK_TEST_TIME_S=22: the gate closes about 2 s after his answer's end (design 3.4 (5))
    w = World('SX44f'); rdy, ends, rc, ml, lt, rt, nd, st, tx = gate_run(w, None, env={'MT_BLOCK_TEST_TIME_S': '22'}, waits=(r"the gate closed: the engine's close", None, None))   # round 784
    an = dk_answers(rt); gc = re.findall(r'the gate closed: ([^\n]*)', lt)
    near = any(x.startswith("the engine's close of a waiting head near (under 20 s left of its 22 s) (design 3.4 (5))") for x in gc)
    cut = (len(an) >= 1 and an[0][1] == 'stopped' and an[0][3] == '1') or rec_end(rt).startswith('CLOSED: JOINING ended: the gate: ')
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and rc == 0 and nd == 1 and near and cut and 'DECOY' not in his_lines(tx)
              and st.get('w1'))   # round 784: his turn 2 only after the gate's line
    result('SX44f', ok, 'ready %s; his ends %s; its answers %s; the gate\'s lines %s; its end "%s"; exit %s' % (
        rdy, [x and x.get('reason') for x in ends], an, [x[:100] for x in gc], rec_end(rt)[:120], rc))
def case_sx18a():   # round 779: MT_BLOCK_TEST_GATE_FREE_MB=2000: not run (design 3.4 (4)); his start not refused (the head's own check reads MT_BLOCK_TEST_FREE_MB)
    w = World('SX18a'); rdy, ends, rc, ml, lt, rt, nd, st, tx = gate_run(w, None, env={'MT_BLOCK_TEST_GATE_FREE_MB': '2000'}, waits=GATE_PW)   # round 784
    gc = re.findall(r'the gate closed: ([^\n]*)', lt); nr = re.findall(r'not run in his pause (\d+): the gate: the free memory', lt)
    joins = len(re.findall(r'^JOIN session \d+', ml, re.M))
    ok = bool(rdy and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and rc == 0 and nd == 1 and len(gc) == 1
              and re.match(r'the free memory: 2000 MB free, under 3,072 MB kept \+ [0-9.]+ MB of the copy \(design 3\.4 \(4\)\)', gc[0]) and nr == ['1', '2', '3']
              and joins == 1 and rec_end(rt) == 'PENDING: not started (the gate: the free memory)' and st.get('w1') and st.get('w2') and st.get('w3'))   # round 784
    result('SX18a', ok, 'ready %s; his ends %s; the gate\'s lines %s; not run in his pauses %s; his member\'s sessions %d; its end "%s"; exit %s' % (
        rdy, [x and x.get('reason') for x in ends], [x[:120] for x in gc], nr, joins, rec_end(rt)[:120], rc))
def case_sx22a():   # round 779: his turn 2 while its member's greeting is held (MT_BLOCK_TEST_HELLO_DELAY_MS=3000:2): JOINING ended by his op
    w = World('SX22a')
    def mid(h, op, st): st['j'] = dk_wait(w, h, r'JOINING: \d+ sessions asked', 120)
    rdy, ends, rc, ml, lt, rt, nd, st, tx = gate_run(w, None, m_env={'MT_BLOCK_TEST_HELLO_DELAY_MS': '3000:2'}, mid=mid)
    held = re.search(r'TEST HELLO DELAY session \d+ \(its join 2 here\): its HELLO_OK held 3000 ms', ml)
    dend = re.search(r'CLOSED: JOINING ended: his op[^\n]*its sessions told BYE', lt)
    faults = [x for x in ('broke the protocol', 'is gone (its connection closed)') if x in lt]
    ok = bool(rdy and st.get('j') and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends) and rc == 0 and nd == 1 and held and dend
              and rec_end(rt).startswith('CLOSED: JOINING ended: his op') and not faults and 'D_PROMPT' not in lt and 'DECOY' not in his_lines(tx))
    result('SX22a', ok, 'ready %s; JOINING seen %s; the member\'s greeting held %s; his ends %s; its end "%s"; faults in its log %s; exit %s' % (
        rdy, st.get('j'), bool(held), [x and x.get('reason') for x in ends], rec_end(rt)[:120], faults, rc))
FK, FK2 = 2 ** (-1 / 200), 2 ** (-1 / 2000)   # round 782: 8o's decays (200 samples; the pauses' 2,000)
def dec(n, k=FK): return sum(k ** i for i in range(n))   # the weight of n samples, the newest 1
def fig_read(p):   # round 782: a figures file's h, s and r lines; its other lines
    F = {'h': {}, 's': {}, 'r': {}, 'other': [], 'text': ''}
    if not os.path.exists(p): return F
    F['text'] = open(p, encoding='utf-8', errors='replace').read()
    for ln in F['text'].splitlines()[1:]:
        f = ln.split(' ')
        try:
            if f[0] == 'h': F['h'][f[1]] = (float(f[2]), float(f[3]), [float(x) for x in f[4:]])
            elif f[0] == 's': F['s'][f[1]] = (float(f[2]), float(f[3]))
            elif f[0] == 'r': F['r'][f[1]] = sum(float(x) for x in f[2:])
            else: F['other'].append(ln)
        except (ValueError, IndexError): F['other'].append(ln)
    return F
def near(a, b, tol=0.01): return a is not None and abs(a - b) <= tol
def fig_run(w, fp, env=None, wait_s=0.0, tag='h'):   # round 782: one member, one turn of 8 words, [wait_s], his close
    m = w.member(tag + '-m1'); e = {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2', 'MT_BLOCK_EXAM_FIGURES': fp}; e.update(env or {})
    h = Head(w.d, tag, e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; en = None
    if rdy:
        en = turn(h, T1, mw=8)
        if wait_s: time.sleep(wait_s)
    rc = h.close(); time.sleep(0.3); m.kill(); return h.text(), rc, rdy, en
def case_sx45a():   # round 782 (8q HS3.3c3b1 (5)): three turns (a stop, a continue) counted; his events the plain run's; a second process on the file
    if 'p' not in SX25F_PLAIN: wp = World('SX25f-plain'); SX25F_PLAIN['p'] = sx25fg_run(wp, 'plain', {}, True); wp.stop()
    pl = SX25F_PLAIN['p']; w = World('SX45a'); fp = os.path.join(w.d, 'figures.txt')
    ev, tx, rc, rdy = sx25fg_run(w, 'h', {'MT_BLOCK_EXAM_FIGURES': fp}, True); F = fig_read(fp)
    w2 = World('SX45a-2'); ev2, tx2, rc2, rdy2 = sx25fg_run(w2, 'h', {'MT_BLOCK_EXAM_FIGURES': fp}, True); w2.stop(); G = fig_read(fp); w.stop()
    H = lambda X, n: X['h'].get(n, (0, None, []))[1]; S = lambda X, n: X['s'].get(n)
    words = [x.lower() for x in re.findall(r'[A-Za-z][A-Za-z-]{3,}', T1 + ' ' + T2 + ' ' + T3)]
    leak = sorted(set(x for x in words if x in F['text'].lower() or x in G['text'].lower()))
    stops = [S(F, 'stop%d' % i) for i in range(10)]
    tb = F['h'].get('turns', (1, 0, []))[2]
    ok1 = bool(F['text'].startswith('DNFIG1\n') and near(H(F, 'first'), 1) and near(H(F, 'later'), dec(2)) and near(H(F, 'words'), dec(3)) and near(H(F, 'turns'), 1)
               and len(tb) > 3 and near(tb[3], 1) and near(H(F, 'procs'), 1) and S(F, 'cont') and near(S(F, 'cont')[0], 1) and near(S(F, 'cont')[1], 1)
               and all(s and near(s[0], 0) and near(s[1], dec(3)) for s in stops) and S(F, 'resume') and near(S(F, 'resume')[0], 0) and near(S(F, 'resume')[1], 1)
               and S(F, 'system') and near(S(F, 'system')[0], 0) and near(S(F, 'system')[1], 1)
               and near(F['r'].get('op'), dec(3, FK2) * FK2) and near(F['r'].get('close'), 1) and near(F['r'].get('close600'), 0))
    ok2 = bool(near(H(G, 'first'), dec(2)) and near(H(G, 'later'), dec(4)) and near(H(G, 'words'), dec(6)) and near(G['r'].get('close'), 1 + FK2 ** 4))
    ok = bool(rdy and rdy2 and rc == 0 and rc2 == 0 and ev == pl[0] and ev2 == pl[0] and pl[3] and ok1 and ok2 and not leak and 'FIGURES:' not in his_lines(tx))
    result('SX45a', ok, 'ready %s %s; his events %s and %s the plain run\'s; the first process\'s counts %s (first %s, later %s, words %s, turns %s, procs %s, cont %s, stop0 %s, resume %s, system %s, r op %s, close %s, close600 %s); the second\'s %s (first %s, later %s, words %s, r close %s); his words in the file %s; exit %s %s' % (
        rdy, rdy2, 'EQUAL to' if ev == pl[0] else 'UNLIKE', 'EQUAL to' if ev2 == pl[0] else 'UNLIKE', ok1, H(F, 'first'), H(F, 'later'), H(F, 'words'), H(F, 'turns'), H(F, 'procs'),
        S(F, 'cont'), stops[0], S(F, 'resume'), S(F, 'system'), F['r'].get('op'), F['r'].get('close'), F['r'].get('close600'), ok2, H(G, 'first'), H(G, 'later'), H(G, 'words'), G['r'].get('close'), leak[:6], rc, rc2))
def case_sx45b():   # round 782: a line that does not parse dropped and said; an unknown kind's line written back
    w = World('SX45b'); fp = os.path.join(w.d, 'figures.txt')
    with open(fp, 'w', encoding='utf-8', newline='\n') as f: f.write('DNFIG1\nh first 32 bad\nzz later-version 1 2 3\n')
    tx, rc, rdy, en = fig_run(w, fp); w.stop(); F = fig_read(fp)
    ok = bool(rdy and en and en.get('reason') == 'done' and rc == 0 and 'FIGURES: 1 lines dropped as unreadable' in tx and 'zz later-version 1 2 3' in F['other']
              and near(F['h'].get('first', (0, None))[1], 1) and F['text'].startswith('DNFIG1\n'))
    result('SX45b', ok, 'ready %s; his answer %s; the dropped line said %s; the unknown line kept %s; first total %s; exit %s' % (
        rdy, en and en.get('reason'), 'FIGURES: 1 lines dropped as unreadable' in tx, 'zz later-version 1 2 3' in F['other'], F['h'].get('first', (0, None))[1], rc))
def case_sx45c():   # round 782: a file not DNFIG1: not read, moved to .bad, a new one written
    w = World('SX45c'); fp = os.path.join(w.d, 'figures.txt'); old = 'NOTFIG\nh first 32 5\n'
    with open(fp, 'w', encoding='utf-8', newline='\n') as f: f.write(old)
    tx, rc, rdy, en = fig_run(w, fp); w.stop(); F = fig_read(fp)
    bad = open(fp + '.bad', encoding='utf-8').read() if os.path.exists(fp + '.bad') else None
    said = re.search(r'FIGURES: [^\n]*figures\.txt not read \(not DNFIG1\): moved to [^\n]*figures\.txt\.bad; the prior alone', tx)
    ok = bool(rdy and en and en.get('reason') == 'done' and rc == 0 and said and bad == old and F['text'].startswith('DNFIG1\n') and near(F['h'].get('first', (0, None))[1], 1))
    result('SX45c', ok, 'ready %s; his answer %s; said %s; the .bad holds the old file %s; the new file DNFIG1 %s; first total %s; exit %s' % (
        rdy, en and en.get('reason'), bool(said), bad == old, F['text'].startswith('DNFIG1\n'), F['h'].get('first', (0, None))[1], rc))
def case_sx45d():   # round 782: MT_BLOCK_TEST_TIME_S=22: his close after 18 s of waiting counted close600
    w = World('SX45d'); fp = os.path.join(w.d, 'figures.txt')
    tx, rc, rdy, en = fig_run(w, fp, {'MT_BLOCK_TEST_TIME_S': '22'}, wait_s=18.0); w.stop(); F = fig_read(fp)
    ok = bool(rdy and en and en.get('reason') == 'done' and rc == 0 and near(F['r'].get('close600'), 1) and near(F['r'].get('close'), 0) and near(F['r'].get('op'), 0))
    result('SX45d', ok, 'ready %s; his answer %s; r close600 %s, close %s, op %s; exit %s' % (rdy, en and en.get('reason'), F['r'].get('close600'), F['r'].get('close'), F['r'].get('op'), rc))
def tag_run(w, fp, key, tag='h'):   # round 783: fig_run's frame with the open's tagkey (None: absent)
    m = w.member(tag + '-m1'); e = {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2', 'MT_BLOCK_EXAM_FIGURES': fp}
    om = open_msg([m.addr()])
    if key is not None: om['tagkey'] = key
    h = Head(w.d, tag, e); h.send(om); rdy = h.wait(evk('ready'), 240)[1] is not None; en = turn(h, T1, mw=8) if rdy else None
    rc = h.close(); time.sleep(0.3); m.kill()
    ev = open(os.path.join(w.d, tag + '.head.events.jsonl'), encoding='utf-8', errors='replace').read() if os.path.exists(os.path.join(w.d, tag + '.head.events.jsonl')) else ''
    return h.text(), err_of(w, tag), ev, rc, rdy, en
def t_lines(p, kind): return [ln.split(' ') for ln in fig_read(p)['other'] if ln.startswith('t ' + kind + ' ')]
def case_sx38a():   # round 783: a key tags his first turn (kind open); the key nowhere; the same tag again; another key another tag
    w = World('SX38a'); fp = os.path.join(w.d, 'figures.txt'); k1, k2 = os.urandom(32).hex(), os.urandom(32).hex(); day = int(time.time() // 86400)
    a = tag_run(w, fp, k1); t1 = t_lines(fp, 'open'); s1 = t_lines(fp, 'sys'); txt1 = open(fp, encoding='utf-8').read() if os.path.exists(fp) else ''
    w2 = World('SX38a-2'); b = tag_run(w2, fp, k1); w2.stop(); t2 = t_lines(fp, 'open')
    w3 = World('SX38a-3'); c = tag_run(w3, fp, k2); w3.stop(); t3 = t_lines(fp, 'open'); w.stop()
    seen = [n for n, x in (('his log', a[0] + b[0] + c[0]), ('his error stream', a[1] + b[1] + c[1]), ('his events', a[2] + b[2] + c[2]), ('the file', txt1 + open(fp, encoding='utf-8').read()))
            if k1 in x or k2 in x or k1.upper() in x]
    g = t1[0][2] if len(t1) == 1 else None
    ok = bool(all(x[4] and x[3] == 0 and x[5] and x[5].get('reason') == 'done' for x in (a, b, c)) and len(t1) == 1 and len(t1[0]) == 5 and re.fullmatch(r'[0-9a-f]{16}', t1[0][2])
              and near(float(t1[0][3]), 1) and int(t1[0][4]) in (day, day + 1) and not s1 and len(t2) == 1 and t2[0][2] == g and near(float(t2[0][3]), 1 + FK)
              and len(t3) == 2 and any(x[2] == g and near(float(x[3]), (1 + FK) * FK) for x in t3) and any(x[2] != g and near(float(x[3]), 1) for x in t3) and not seen
              and 'no tagkey' not in a[1] + b[1] + c[1])
    result('SX38a', ok, 'ready %s; his answers %s; the tags after one process %s (sys %s), after two %s, after three %s; the key seen in %s; exit %s' % (
        [x[4] for x in (a, b, c)], [x[5] and x[5].get('reason') for x in (a, b, c)], [x[2:] for x in t1], len(s1), [x[2:] for x in t2], [x[2:] for x in t3], seen, [x[3] for x in (a, b, c)]))
def case_sx38b():   # round 783: a bad tagkey refused bad_field tagkey (nothing changes); null accepted
    w = World('SX38b'); m = w.member('m1'); got = []
    for i, key in enumerate(('ABC', 'A' * 64, None)):
        h = Head(w.d, 'h%d' % i, {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2'}); om = open_msg([m.addr()]); om['tagkey'] = key; h.send(om)
        r = h.wait(lambda e: e.get('ev') in ('refused', 'ready'), 240)[1]; got.append((r or {}).get('ev') + ':' + str((r or {}).get('field')) if r else None); h.close(); time.sleep(0.3)
    m.kill(); w.stop()
    ok = got == ['refused:tagkey', 'refused:tagkey', 'ready:None']
    result('SX38b', ok, 'the opens\' answers %s' % got)
def case_sx38c():   # round 783: no tagkey with the figures kept: the line once on the error stream; no t line
    w = World('SX38c'); fp = os.path.join(w.d, 'figures.txt'); a = tag_run(w, fp, None); w.stop()
    n = a[1].count('FIGURES: the open has no tagkey: no tags made'); tl = t_lines(fp, 'open') + t_lines(fp, 'sys')
    bad = [x for x in ('DECOY', 'EXAM') if x in a[1]]
    ok = bool(a[4] and a[3] == 0 and a[5] and a[5].get('reason') == 'done' and n == 1 and not tl and not bad and os.path.exists(fp))
    result('SX38c', ok, 'ready %s; his answer %s; the line %d times on his error stream; t lines %d; exams\' words on it %s; exit %s' % (a[4], a[5] and a[5].get('reason'), n, len(tl), bad, a[3]))
QN_BEACON = {'v': 2, 'chains': [{'name': 'quicknet', 'hash': '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',
    'key': '83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',
    'period': 3, 'genesis': 1692803367, 'scheme': 'bls-unchained-g1-rfc9380', 'dst': 'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_', 'from_t': 0, 'until_t': 0}],
    'relays': ['http://api.drand.sh'], 'k': 30, 'grid': 10, 'v_wide': 100, 'stall_s': 600, 'window_s': 7200}   # round 771: appendix A.1's chain
def case_sx10d():   # round 771 (the release lane's note 1): a quicknet beacon file: the head's EXAM line names its chain, never "a test chain"
    w = World('SX10d'); qn = os.path.join(w.d, 'beacon-quicknet.json')
    with open(qn, 'w', encoding='utf-8', newline='\n') as f: f.write(json.dumps(QN_BEACON, separators=(',', ':')) + '\n')
    ms = [w.member('m%d' % i) for i in (1, 2)]
    h, ends, rc, ready = conversation(w, [m.addr() for m in ms], head_env={'MT_BLOCK_BEACON': qn, 'MT_BLOCK_TEST_BEACON': None}, wait_draw=False)
    ex = (re.findall(r"EXAM: the hidden exams' messages on [^\n]*", h.text()) or [''])[0]
    ok = bool(ready and 'the beacon: the chain "quicknet" (bls-unchained-g1-rfc9380, 52db9ba7..)' in ex and 'test chain' not in ex)
    result('SX10d', ok, 'ready %s; its EXAM line: %s' % (ready, ex[:260]))
    w.stop()
# ---- round 786 (block-layer-spec 8q "HS3.3c3b2a as built" (15)): the decoys from the draw
def figs46(words_bin=1, op=1000, close600=100):   # FIGS: h turns 1,000 in bin 2, first 1,000 in bin 1, later 1,000 in bin 0, words 1,000 in words_bin; no stop, no continue; r op, r close600
    def h(name, width, nb, b, n): c = ['0'] * nb; c[b] = str(n); return 'h %s %s %s %s' % (name, width, n, ' '.join(c))
    def r(name, b, n): c = ['0'] * 121; c[b] = str(n) if n else '0'; return 'r %s %s' % (name, ' '.join(c))
    L = ['DNFIG1', h('first', 32, 256, 1, 1000), h('later', 32, 256, 0, 1000), h('words', 16, 128, words_bin, 1000), h('turns', 1, 64, 2, 1000)]
    L += ['s stop%d 0 1000' % i for i in range(10)] + ['s cont 0 1000', r('op', 0, op), r('close', 0, 0), r('close600', 120, close600)]
    return '\n'.join(L) + '\n'
DK46 = {}
def dk46_entry():   # (name, bytes) of a pending entry made by a first process's draw (SX6a's frame, one stranger), once
    if 'e' not in DK46:
        w = World('SX46-draw'); m = w.member('m1'); h, ends, rc, ready = conversation(w, [m.addr()])
        pend = sorted(glob.glob(os.path.join(w.evid, 'draws', 'pending', '*'))); DK46['draw'] = draw_line(h)
        DK46['e'] = (os.path.basename(pend[0]), open(pend[0], 'rb').read()) if len(pend) == 1 else None; w.stop()
        log('SX46: the entry made: %s; its draw: %s' % (DK46['e'] and DK46['e'][0], DK46['draw'][:160]))
    return DK46['e']
def pend46(w): d = os.path.join(w.evid, 'draws', 'pending'); os.makedirs(d, exist_ok=True); return d
def put46(w, name, by): open(os.path.join(pend46(w), name), 'wb').write(by)
def ent46(by, c_flip=0, model_flip=0, older_ms=0):   # an entry's copy: its c (its name) or its model changed, drawn earlier
    c16 = bytearray(by[5:21]); c16[0] ^= c_flip; md = bytearray(by[21:37]); md[0] ^= model_flip
    at = struct.unpack('<Q', by[69:77])[0] - older_ms
    return bytes(c16[:8]).hex(), by[:5] + bytes(c16) + bytes(md) + by[37:69] + struct.pack('<Q', at) + by[77:]
def dks46(w):   # each decoy folder's (log, record, its folder), oldest first
    ds = sorted(glob.glob(os.path.join(w.evid, 'decoys', '*')), key=os.path.getctime)
    rd = lambda f: open(f, encoding='utf-8', errors='replace').read() if os.path.exists(f) else ''
    return [(rd(os.path.join(d, 'log.txt')), rd(os.path.join(d, 'record.txt')), d) for d in ds]
def dkw46(w, h, rx, limit=150):   # until any decoy's log matches rx
    t0 = time.time()
    while time.time() - t0 < limit:
        if any(re.search(rx, x[0]) for x in dks46(w)): return True
        if h.p.poll() is not None: break
        time.sleep(0.2)
    return any(re.search(rx, x[0]) for x in dks46(w))
def run46(w, figs, after=None, m_env=None, env=None):   # the second process: one member, FIGS, the seed, no share; T1, after(h, 1), T2, after(h, 2), T3, close
    fp = os.path.join(w.d, 'figures.txt'); open(fp, 'w', encoding='utf-8', newline='\n').write(figs)
    m = w.member('m1', m_env); e = dict(SX15_ENV); e.update({'MT_BLOCK_EXAM_SHARE': None, 'MT_BLOCK_EXAM_FIGURES': fp, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': '7'}); e.update(env or {})
    h = w.head('h', e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; st = {}
    if rdy:
        for k, tx in enumerate((T1, T2, T3)):
            ends.append(turn(h, tx, mw=24 if k == 0 else 12, limit=300))
            if after and k < 2: after(h, k + 1, st)
    rc = h.close(); time.sleep(0.3); m.kill()
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return rdy, ends, rc, evs, h.text(), fig_read(fp), st
def endl46(tx): m = re.search(r'EXAM DECOY: (\d+) candidates of its model, (\d+) started, (\d+) JOINING ended, (\d+) pauses where no part fitted, (\d+) waits for the stall fit, (\d+) without a measure, (\d+) files not a pending entry, (\d+) candidates dropped', tx); return [int(x) for x in m.groups()] if m else None
def xcut46(F): return {int(l.split(' ')[2]): (float(l.split(' ')[3]), float(l.split(' ')[4])) for l in F['other'] if l.startswith('x cut ')}
def xgaps46(F): g = [l for l in F['other'] if l.startswith('x gaps ')]; return g[0].split(' ')[2:] if g else []
def ls46(F): return sorted(l for l in F['other'] if l.startswith('l '))
def his46(tx): return [l for l in his_lines(tx).splitlines() if 'DECOY' in l and 'EXAM DECOY: ' not in l]
PLAIN46 = {}
def case_sx46a():   # carried, started in pause 1 at second 5 or later; its two answers in pause 1; D_DONE; its entry moved; x lines; his the plain run's
    e = dk46_entry(); w = World('SX46a')
    if 'p' not in PLAIN46: wp = World('SX46a-plain'); PLAIN46['p'] = run46(wp, figs46(), after=lambda h, k, st: time.sleep(1.0)); wp.stop()
    pl = PLAIN46['p']
    if e: put46(w, e[0], e[1])
    def af(h, k, st):
        if k == 1: st['done'] = dkw46(w, h, r'D_DONE')
    rdy, ends, rc, ev, tx, F, st = run46(w, figs46(), after=af); w.stop(); ds = dks46(w)
    lt, rt, dd = ds[0] if len(ds) == 1 else ('', '', '')
    sm = re.search(r'STARTING in his pause 1 at second (\d+)', lt); an = dk_answers(rt)
    moved = os.path.exists(os.path.join(dd, 'pending.dnxp1')) and open(os.path.join(dd, 'pending.dnxp1'), 'rb').read() == (e[1] if e else b'') and not os.listdir(pend46(w))
    xc = xcut46(F); k = FK
    xok = len(xc) == 10 and all(near(v[0], 0, 1e-6) and near(v[1], 1 + k, 1e-3) for v in xc.values())
    same = {n: F['h'].get(n) == pl[5]['h'].get(n) for n in ('first', 'later', 'words', 'turns', 'procs')}
    sok = F['s'] == pl[5]['s'] and ls46(F) == ls46(pl[5]) and near(sum(F['r'].values()), sum(pl[5]['r'].values()), 1e-3)
    el = endl46(tx)
    ok = bool(e and rdy and pl[0] and st.get('done') and len(ds) == 1 and ('drawn from its entry %s (drawn at' % e[0]) in lt and ', carried)' in lt and sm and int(sm.group(1)) >= 5
              and an == [('1', 'done', an[0][2], '1'), ('2', 'done', an[1][2], '1')] and rec_end(rt).startswith('D_DONE') and moved and len(xgaps46(F)) == 1 and xok
              and all(same.values()) and sok and ev == pl[3] and rc == 0 and not his46(tx) and el and el[:3] == [1, 1, 0] and el[6] == 0 and all(x is not None and x.get('reason') == 'done' for x in ends))
    result('SX46a', ok, 'the entry %s; ready %s; D_DONE seen %s; decoy folders %d; its start %s; its answers %s; its end "%s"; the entry moved %s; x gaps %s; x cut %s; his h lines the plain run\'s %s, s and l %s; his events %s the plain run\'s (%d and %d); decoy lines in his log %s; the end line %s; exit %s' % (
        e and e[0], rdy, st.get('done'), len(ds), sm and sm.group(0), an, rec_end(rt)[:100], moved, xgaps46(F), sorted(xc.items())[:3], same, sok, 'EQUAL to' if ev == pl[3] else 'UNLIKE', len(ev), len(pl[3]), his46(tx)[:2], el, rc))
def case_sx46b():   # the oldest of two copies first; another model's entry and a 78-byte file not DNXP1 left as they were
    e = dk46_entry(); w = World('SX46b'); keep = {}
    if e:
        put46(w, e[0], e[1]); on, ob = ent46(e[1], c_flip=1, older_ms=3600000); put46(w, on, ob); mn, mb = ent46(e[1], c_flip=2, model_flip=1); put46(w, mn, mb); put46(w, 'ffffffffffffffff', b'Z' * 78)
        keep = {mn: mb, 'ffffffffffffffff': b'Z' * 78}
    def af(h, k, st):
        if k == 1: st['done'] = dkw46(w, h, r'D_DONE')
    rdy, ends, rc, ev, tx, F, st = run46(w, figs46(), after=af); w.stop(); ds = dks46(w)
    first = ds[0][0] if ds else ''
    left = all(os.path.exists(os.path.join(pend46(w), n)) and open(os.path.join(pend46(w), n), 'rb').read() == by for n, by in keep.items())
    el = endl46(tx)
    ok = bool(e and rdy and st.get('done') and ds and ('drawn from its entry %s (' % on) in first and left and el and el[0] == 2 and el[6] == 1 and rc == 0 and all(x is not None and x.get('reason') == 'done' for x in ends))
    result('SX46b', ok, 'ready %s; D_DONE seen %s; decoy folders %d; the first drawn from %s (the older %s); the other model\'s entry and the bad file left %s; the end line %s; exit %s' % (
        rdy, st.get('done'), len(ds), (re.findall(r'drawn from its entry (\w+)', first) or ['?'])[0], e and on, left, el, rc))
def case_sx46c():   # FIGS with r close600 30 and no r op: the stall fit never holds: no decoy, the entry stays, waits counted
    e = dk46_entry(); w = World('SX46c')
    if e: put46(w, e[0], e[1])
    rdy, ends, rc, ev, tx, F, st = run46(w, figs46(op=0, close600=30), after=lambda h, k, st: time.sleep(8.0)); w.stop(); ds = dks46(w)
    el = endl46(tx); stays = bool(e) and os.path.exists(os.path.join(pend46(w), e[0]))
    ok = bool(e and rdy and not ds and stays and el and el[4] >= 1 and el[1] == 0 and rc == 0 and len(ends) == 3 and all(x is not None and x.get('reason') == 'done' for x in ends))
    result('SX46c', ok, 'ready %s; decoy folders %d; the entry stays %s; the end line %s; his ends %s; exit %s' % (rdy, len(ds), stays, el, [x and x.get('reason') for x in ends], rc))
def case_sx46d():   # his turn 2 while the decoy's greeting is held (MT_BLOCK_TEST_HELLO_DELAY_MS=3000:2): PENDING again; a second decoy in pause 2
    e = dk46_entry(); w = World('SX46d')
    if e: put46(w, e[0], e[1])
    def af(h, k, st):
        if k == 1: st['j'] = dkw46(w, h, r'JOINING: \d+ sessions asked')
        if k == 2: st['done'] = dkw46(w, h, r'D_DONE')
    rdy, ends, rc, ev, tx, F, st = run46(w, figs46(), after=af, m_env={'MT_BLOCK_TEST_HELLO_DELAY_MS': '3000:2'}); w.stop(); ds = dks46(w)
    r1 = rec_end(ds[0][1]) if len(ds) >= 1 else ''; r2 = rec_end(ds[1][1]) if len(ds) >= 2 else ''
    mv2 = len(ds) == 2 and os.path.exists(os.path.join(ds[1][2], 'pending.dnxp1')) and not os.path.exists(os.path.join(ds[0][2], 'pending.dnxp1')) and not os.listdir(pend46(w))
    same = len(ds) == 2 and all(('drawn from its entry %s (' % (e[0] if e else '?')) in x[0] for x in ds)
    el = endl46(tx)
    cl = len(ds) >= 1 and 'its decoy ended before its greeting: closed' in ds[0][0] and '1 not yet greeted: closed, no fault (round 833)' in ds[0][0]   # round 833 (8q, CO-I11)
    nsd = 'is the same device as member' not in tx + ''.join(x[0] for x in ds); a2 = len(ds) == 2 and 'JOINING: 1 sessions asked' in ds[1][0]
    ok = bool(e and rdy and st.get('j') and st.get('done') and len(ds) == 2 and r1.startswith('PENDING: JOINING ended: his op') and r2.startswith('D_DONE') and 'STARTING in his pause 2' in ds[1][0]
              and mv2 and same and el and el[1] == 2 and el[2] == 1 and rc == 0 and all(x is not None and x.get('reason') == 'done' for x in ends) and cl and nsd and a2
              and all(len(re.findall(RD46, x[0])) == 1 for x in ds))   # round 888 (8q RD (8)): each decoy's release line once
    result('SX46d', ok, 'ready %s; JOINING seen %s; D_DONE seen %s; decoy folders %d; the first\'s end "%s"; the second\'s "%s"; the same entry %s; moved into the second %s; the end line %s; the held session closed at the first\'s end %s; no same-device line %s; the second asked 1 session %s; exit %s; the release lines %s' % (
        rdy, st.get('j'), st.get('done'), len(ds), r1[:90], r2[:60], same, mv2, el, cl, nsd, a2, rc, [len(re.findall(RD46, x[0])) for x in ds]))
def case_sx46e():   # FIGS with h words in bin 3 (49-64 words): his turn 2 once its answer 1 has 4 steps: a cut, no continue; its turn 2 in pause 2; x cut's hit
    e = dk46_entry(); w = World('SX46e')
    if e: put46(w, e[0], e[1])
    def af(h, k, st):
        if k == 1: st['s4'] = dkw46(w, h, r'(?m)^STEPTIME 4 ')
        if k == 2: st['done'] = dkw46(w, h, r'D_DONE')
    rdy, ends, rc, ev, tx, F, st = run46(w, figs46(words_bin=3), after=af); w.stop(); ds = dks46(w)
    lt, rt, dd = ds[0] if len(ds) == 1 else ('', '', ''); an = dk_answers(rt)
    cm = re.search(r'its answer 1 stopped at (\d+) of at most (\d+) words \(tenth (\d)\): a cut [^\n]*; no continue', lt)
    xc = xcut46(F); k = FK; t = int(cm.group(3)) if cm else -1
    xok = len(xc) == 10 and t >= 0 and all(near(v[1], 1 + k, 1e-3) and (near(v[0], k, 1e-3) if i == t else near(v[0], 0, 1e-6)) for i, v in xc.items())
    ok = bool(e and rdy and st.get('s4') and st.get('done') and len(ds) == 1 and cm and len(an) == 2 and an[0][:2] == ('1', 'stopped') and an[1][:2] == ('2', 'done') and an[1][3] == '2'
              and rec_end(rt).startswith('D_DONE') and xok and rc == 0 and all(x is not None and x.get('reason') == 'done' for x in ends))
    result('SX46e', ok, 'ready %s; its step 4 seen %s; D_DONE seen %s; decoy folders %d; its cut %s; its answers %s; its end "%s"; x cut %s; exit %s' % (
        rdy, st.get('s4'), st.get('done'), len(ds), cm and cm.group(0)[:120], an, rec_end(rt)[:60], sorted(xc.items()), rc))
# round 831: SX46f's first turn: English that mtfig::identify puts at 0.5194 from the seed's en profile, within D_MAX 0.6817 (computed by
# results\r830-r849\r831\langcheck.cpp with the code's rule on the lab's seed; T1 is none-seed at 0.7398, T2 en at 0.6148)
T46F = 'What is the difference between the router my internet company gave me and the one I can buy in a shop?'
def l46(F): return [(l.split(' ')[1], float(l.split(' ')[2])) for l in ls46(F)]   # round 831: a figures file's l lines as (label, count)
def run46f(w, fp, tag, resume=None, turn_text=T1):   # one process, record on, the figures file and the seed: one turn, close; (its end event, its answer's text, exit)
    m = w.member(tag + '-m1'); e = {'MT_BLOCK_WANT': '4', 'MT_BLOCK_MTP': '2', 'MT_BLOCK_EXAM_FIGURES': fp, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF}
    h = Head(w.d, tag, e); om = open_msg([m.addr()]); om['record'] = True
    if resume is not None: om['resume'] = resume
    h.send(om); rdy = h.wait(evk('ready'), 240)[1] is not None; en = turn(h, turn_text, mw=8) if rdy else None
    txt = ''.join(x.get('text', '') for x in h.ev if x.get('ev') == 'words')
    rc = h.close(); time.sleep(0.3); m.kill(); return en, txt, rc
def case_sx46f():   # p and h procs: A a new conversation (p 1); B its resume with A's record (p 2); C with A's record without p (none, h procs as B left it)
    w = World('SX46f'); fp = os.path.join(w.d, 'figures.txt')
    ea, ta, rca = run46f(w, fp, 'a', turn_text=T46F); A = fig_read(fp); ra = (ea or {}).get('rec') or {}   # round 831: T46F, en by the identifier
    eb, tb, rcb = run46f(w, fp, 'b', [{'user': T46F, 'answer': ta, 'rec': ra}], T2); B = fig_read(fp); rb = (eb or {}).get('rec') or {}
    rn = {kk: v for kk, v in ra.items() if kk != 'p'}
    ec, tc, rcc = run46f(w, fp, 'c', [{'user': T46F, 'answer': ta, 'rec': rn}], T2); C = fig_read(fp); rcr = (ec or {}).get('rec') or {}
    w.stop(); k = FK; hp = lambda X: X['h'].get('procs', (1, 0, []))
    la = sum(float(l.split(' ')[2]) for l in ls46(A)); lb = sum(float(l.split(' ')[2]) for l in ls46(B))
    lA, lB, lC = l46(A), l46(B), l46(C)   # round 831: exact: one line each, en, its count by FIG-I4's decay
    okA = ra.get('p') == 1 and near(hp(A)[1], 1) and len(hp(A)[2]) > 2 and near(hp(A)[2][1], 1) and len(lA) == 1 and lA[0][0] == 'en' and near(lA[0][1], 1, 1e-3)
    okB = rb.get('p') == 2 and near(hp(B)[2][2], 1) and near(hp(B)[2][1], k) and lb > la and len(lB) == 1 and lB[0][0] == 'en' and near(lB[0][1], 1 + k, 1e-3)
    okC = bool(rcr) and 'p' not in rcr and hp(C) == hp(B) and len(lC) == 1 and lC[0][0] == 'en' and near(lC[0][1], (1 + k) * k + 1, 1e-3)
    ok = bool(okA and okB and okC and rca == 0 and rcb == 0 and rcc == 0)
    result('SX46f', ok, 'A: p %s, h procs %s, l %s (%s); B: p %s, h procs bins 1-2 %s, l %s, total %.3f after %.3f (%s); C: rec keys %s, h procs as B\'s %s, l %s (%s); exits %s %s %s' % (
        ra.get('p'), hp(A)[2][:3], ls46(A), okA, rb.get('p'), hp(B)[2][1:3], ls46(B), lb, la, okB, sorted(rcr.keys()), hp(C) == hp(B), ls46(C), okC, rca, rcb, rcc))
# round 832 (block-layer-spec 8q, HS3.3d1 (p)): the fake node, standing for mt-node's control port (one command a connection, as
# node_ctl_lines speaks: a line in, the answer's lines out, the port closed); answer(line) gives the text to send, None to stay silent
# until the head closes the connection (5 s at most); every line kept in order
class FakeNode:
    def __init__(self, answer):
        self.answer = answer; self.lines = []; self.mu = threading.Lock(); self.off = False
        self.ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.ls.bind(('127.0.0.1', 0)); self.ls.listen(16); self.ls.settimeout(0.5)
        threading.Thread(target=self.loop, daemon=True).start()
    def ctl(self): return '127.0.0.1:%d' % self.ls.getsockname()[1]
    def loop(self):
        while not self.off:
            try: c, _ = self.ls.accept()
            except socket.timeout: continue
            except OSError: return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()
    def one(self, c):
        try:
            c.settimeout(5); b = b''
            while b'\n' not in b and len(b) < 65536:
                k = c.recv(4096)
                if not k: break
                b += k
            line = b.split(b'\n')[0].decode('utf-8', 'replace').rstrip('\r')
            with self.mu: self.lines.append(line)
            a = self.answer(line)
            if a is None:
                try: c.recv(1)
                except Exception: pass
            else: c.sendall((a + '\n').encode('utf-8'))
        except Exception: pass
        finally:
            try: c.close()
            except Exception: pass
    def got(self, prefix):
        with self.mu: return [l for l in self.lines if l.startswith(prefix)]
    def all(self):
        with self.mu: return list(self.lines)
    def stop(self):
        self.off = True
        try: self.ls.close()
        except Exception: pass
NODE_OK = 'ceiling=off used=0.000 state=OK'
def node_ans(unsend='unsend 1', meter=lambda: NODE_OK, drop=None):   # `unsend ?`, `meter`, and `unsend <name>/<written> ...` (drop(spec) a line each; None: silent)
    def a(line):
        if line == 'unsend ?': return unsend
        if line == 'meter': return meter()
        if line.startswith('unsend '): return None if drop is None else '\n'.join(drop(s) for s in line.split(' ')[1:])
        return 'bad syntax'
    return a
def drop_ans(delta, n):   # `dropped <name> <written - delta> <n>` for a spec `<name>/<written>` (mt-node v9.7l's answer)
    def d(s): nm, wr = s.rsplit('/', 1); return 'dropped %s %d %d' % (nm, int(wr) - delta, n)
    return d
def node_cmds(nd): return [l for l in nd.all() if l.startswith('unsend ') and l != 'unsend ?']
def done_all(ends, n): return len(ends) == n and all(x is not None and x.get('reason') == 'done' for x in ends)
def run47(w, env=None, m_env=None, mid=None, waits=None, decoy=True, turns=3):   # gate_run's frame (T1, [mid], T2[, T3]) with his events; decoy False: no decoy switch
    m = w.member('m1', m_env); e = dict(SX15_ENV); e.update(dk_env(w) if decoy else {}); e.update(env or {})
    h = Head(w.d, 'h', e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; st = {}
    if rdy:
        wt = lambda k: (st.__setitem__('w%d' % k, dk_wait(w, h, waits[k - 1], 120)) if waits and len(waits) >= k and waits[k - 1] else None)
        ends.append(turn(h, T1, mw=24))
        if mid: mid(h, st)
        wt(1); ends.append(turn(h, T2, mw=12)); wt(2)
        if turns >= 3: ends.append(turn(h, T3, mw=12)); wt(3)
        time.sleep(0.5)
    rc = h.close(); time.sleep(0.3); ml = m.text(); m.kill(); w.stop(); lt, rt, nd = dk_read(w)
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return {'rdy': rdy, 'ends': ends, 'rc': rc, 'ml': ml, 'lt': lt, 'rt': rt, 'nd': nd, 'st': st, 'tx': h.text(), 'ev': evs, 'maddr': m.addr()}
def xdrop(st_, cm, cut, owed, named, ring, nos, fail, bads, over):   # his log's EXAM DROP line, whole
    return ("EXAM DROP: %d stops with a decoy session, %d commands to the node, %d streams cut, %d owed (at the stop or by the node's answer), %d named and nothing lost, "
            "%d bad ring, %d no such stream, %d failures, %d bad S, %d over 16 or no source port (block-layer-spec 8q, HS3.3d1)") % (st_, cm, cut, owed, named, ring, nos, fail, bads, over)
RD46 = r"released at its retirement: its conversation object \(([\d.]+) MB of rows: (\d+) messages' input rows and (\d+) used answers' rows in (\d+) blocks\) and (\d+) sessions' input buffers \(([\d.]+) MB\) and kept answer rows \(([\d.]+) MB\)(; \d+ sessions inside a message keep their input buffers)? \(block-layer-spec 8q, RD \(2\)\)"   # round 888; round 910: the kept answer rows
def case_sx46g():   # round 888 (8q RD (8)): three drawn decoys in one process, each released at its retirement; the head's private bytes flat
    import psutil
    e = dk46_entry(); w = World('SX46g')
    if e:
        for i in range(3): nm, by = ent46(e[1], c_flip=i + 1, older_ms=(3 - i) * 60000); put46(w, nm, by)
    fp = os.path.join(w.d, 'figures.txt'); open(fp, 'w', encoding='utf-8', newline='\n').write(figs46())
    m = w.member('m1'); env = dict(SX15_ENV); env.update({'MT_BLOCK_EXAM_SHARE': None, 'MT_BLOCK_EXAM_FIGURES': fp, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': '7'})
    h = w.head('h', env); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; mb = []; seen = []
    def priv():
        try: return psutil.Process(h.p.pid).memory_info().private / 2 ** 20
        except Exception: return -1.0
    def n_rel(): return sum(1 for x in dks46(w) if 'released at its retirement' in x[0])
    if e and rdy:
        for k in range(1, 5):
            ends.append(turn(h, T1 if k == 1 else (T2 if k % 2 == 0 else T3), mw=24 if k == 1 else 12, limit=300))
            if k <= 3:
                t0 = time.time()
                while time.time() - t0 < 180 and n_rel() < k and h.p.poll() is None: time.sleep(0.1)
                seen.append(n_rel()); mb.append(priv())
    rc = h.close(); time.sleep(0.3); w.stop(); ds = dks46(w)
    er = open(h.errp, encoding='utf-8', errors='replace').read() if os.path.exists(h.errp) else ''
    ne = re.search(r'print_info: n_embd\s+= (\d+)', er); ne = int(ne.group(1)) if ne else 0
    per = []
    for lt, rt, d in ds:
        rl = re.findall(RD46, lt); rows = sum(int(x) for x in re.findall(r'^STEPTIME \d+ [\d.]+ member=\d+ rows=(\d+)', lt, re.M)); smb = rows * ne * 4 / 2 ** 20
        ir, iR = lt.find('released at its retirement'), lt.find('RECORDED ')
        good = len(rl) == 1 and ne > 0 and float(rl[0][0]) + 0.005 >= smb and rl[0][4] == '1' and float(rl[0][6]) > 0 and not rl[0][7] and 0 <= ir < iR   # round 910: its kept answer rows above 0
        per.append((rec_end(rt)[:6], len(rl), rl[0][0] if rl else None, round(smb, 3), rl[0][4] if rl else None, rl[0][5] if rl else None, rl[0][6] if rl else None, good))
    grow = mb[2] - mb[0] if len(mb) == 3 and min(mb) > 0 else None
    ok = bool(e and rdy and len(ds) == 3 and seen == [1, 2, 3] and all(p[0] == 'D_DONE' and p[7] for p in per) and grow is not None and grow <= 2.0 and done_all(ends, 4) and rc == 0)
    result('SX46g', ok, 'ready %s; decoy folders %d; released after each pause %s; each decoy (its end, its release lines, its rows MB, its STEPTIME rows MB, its sessions, their buffers MB, their kept answer rows MB, ok) %s; the head\'s private MB at each release %s (the growth from the first to the third %s MB, at most 2); his ends %s; exit %s' % (
        rdy, len(ds), seen, per, [round(x, 2) for x in mb], None if grow is None else round(grow, 2), [x and x.get('reason') for x in ends], rc))
def case_sx47a():   # no node; the decoy's session read at 64 KB a second (READ_KBS=64:2): his turn 2 one second after JOINING done cuts its prompt
    me = {'MT_BLOCK_TEST_READ_KBS': '64:2'}; w = World('SX47a')
    def mid(h, st): st['j'] = dk_wait(w, h, r'JOINING done', 120); time.sleep(1.0)
    r = run47(w, m_env=me, mid=mid, turns=2); wp = World('SX47a-plain'); p = run47(wp, m_env=me, decoy=False, turns=2)
    lt, re_ = r['lt'], rec_end(r['rt']); ma = re.escape(r['maddr'])
    dl = re.findall(r"DROP: block 1's member %s \(source port \d+\): a big message cut by the head; no node: closed" % ma, lt)
    nn = lt.count('no node: nothing between the head and its members to drop (block-layer-spec 8q, HS3.3d1 (9))')
    xd = xdrop(1, 0, 1, 0, 0, 0, 0, 0, 0, 0) in r['tx']
    ok = bool(r['rdy'] and r['st'].get('j') and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and re_.startswith("CLOSED: a stall at his op: block 1's member %s (source port " % r['maddr'])
              and 'a big message cut by the head' in re_ and len(dl) == 1 and nn == 1 and xd and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX47a', ok, 'ready %s; JOINING done seen %s; his ends %s; its end "%s"; the DROP line %d; the no-node line %d; EXAM DROP whole %s; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], r['st'].get('j'), [x and x.get('reason') for x in r['ends']], re_[:160], len(dl), nn, xd, 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))
def case_sx47b():   # the node answers `unsend ?` with `?`: the forced decoy made, never started; the line once; his events as with no decoy
    n1 = FakeNode(node_ans(unsend='?')); w = World('SX47b'); r = run47(w, env={'MT_BLOCK_NODE_CTL': n1.ctl()}, waits=GATE_PW); n1.stop()
    n2 = FakeNode(node_ans(unsend='?')); wp = World('SX47b-plain'); p = run47(wp, env={'MT_BLOCK_NODE_CTL': n2.ctl()}, decoy=False); n2.stop()
    lt = r['lt']; gl = lt.count('the gate closed: the node offers no drop: no decoy in this process (design 3.4 (7))')
    nr = re.findall(r'not run in his pause (\d+): the gate: the node offers no drop ', lt)
    hl = r['tx'].count('EXAM DECOY: the node offers no drop (design 3.4 (7)): no decoy in this process (block-layer-spec 8q, HS3.3d1)')
    ok = bool(r['rdy'] and done_all(r['ends'], 3) and r['rc'] == 0 and r['nd'] == 1 and gl == 1 and nr == ['1', '2', '3'] and rec_end(r['rt']) == 'PENDING: not started (the gate: the node offers no drop)'
              and hl == 1 and 'JOINING' not in lt and n1.all() == ['unsend ?'] and n2.all() == [] and p['rdy'] and done_all(p['ends'], 3) and r['ev'] == p['ev'])
    result('SX47b', ok, 'ready %s; his ends %s; the gate\'s line %d; not run in his pauses %s; its end "%s"; his log\'s line %d; the node got %s; the plain run\'s node got %s; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], [x and x.get('reason') for x in r['ends']], gl, nr, rec_end(r['rt'])[:100], hl, n1.all(), n2.all(), 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))
def case_sx47c():   # `unsend 1`; MT_BLOCK_TEST_METER_S=1; the meter FULL until the case turns it OK after his turn 1: (3)'s node line once, "the gate holds again" once, the decoy in pause 2
    mv = {'v': 'ceiling=100 used=100 state=FULL'}; nd_ = FakeNode(node_ans(meter=lambda: mv['v'])); w = World('SX47c')
    def mid(h, st):
        st['g'] = dk_wait(w, h, r"not run in his pause 1: the gate: the node's meter: the month's ceiling reached", 60)
        mv['v'] = 'ceiling=100 used=50 state=OK'; n0 = len(nd_.got('meter')); t0 = time.time()
        while len(nd_.got('meter')) <= n0 and time.time() - t0 < 10: time.sleep(0.1)
        time.sleep(0.3); st['m'] = len(nd_.got('meter')) > n0
    r = run47(w, env={'MT_BLOCK_NODE_CTL': nd_.ctl(), 'MT_BLOCK_TEST_METER_S': '1'}, mid=mid, waits=(None, r'JOINING done', None)); nd_.stop()
    lt = r['lt']; g3 = lt.count("the gate closed: the node's meter: the month's ceiling reached (design 3.4 (3))"); ga = lt.count('the gate holds again')
    jd = re.search(r'JOINING done: 1 sessions; D_PROMPT \(\d+ positions\), in his pause 2', lt)
    ok = bool(r['rdy'] and r['st'].get('g') and r['st'].get('m') and r['st'].get('w2') and done_all(r['ends'], 3) and r['rc'] == 0 and r['nd'] == 1 and g3 == 1 and ga == 1 and jd
              and nd_.got('unsend ?') == ['unsend ?'] and len(nd_.got('meter')) >= 2 and 'DECOY' not in his_lines(r['tx']))
    result('SX47c', ok, 'ready %s; pause 1 closed by the meter %s; a meter read after the turn %s; JOINING done in pause 2 %s; his ends %s; (3)\'s line %d; "the gate holds again" %d; the node\'s unsend ? %d, meter %d; its end "%s"; exit %s' % (
        r['rdy'], r['st'].get('g'), r['st'].get('m'), bool(jd), [x and x.get('reason') for x in r['ends']], g3, ga, len(nd_.got('unsend ?')), len(nd_.got('meter')), rec_end(r['rt'])[:100], r['rc']))
def sx47de(tag, drop):   # `unsend 1`; the decoy session's answers held 3 s from its first step; his turn 2 one second after JOINING done; T1, T2, close
    nd_ = FakeNode(node_ans(drop=drop)); w = World(tag)
    def mid(h, st): st['j'] = dk_wait(w, h, r'JOINING done', 120); time.sleep(1.0)
    r = run47(w, env={'MT_BLOCK_NODE_CTL': nd_.ctl()}, m_env={'MT_BLOCK_TEST_ANSWER_DELAY_MS': '3000:2:1'}, mid=mid, turns=2); nd_.stop(); r['cmds'] = node_cmds(nd_); return r
def sx47_spec_ok(r): sp = r['cmds'][0].split(' ')[1:] if len(r['cmds']) == 1 else []; return len(sp) == 1 and sp[0].startswith(r['maddr'] + '/')
def case_sx47d():   # (redefined: no stall) the node answers `dropped <name> <written> 0`: one command, one spec, the member's; the DROP line "nothing lost"; no stall
    r = sx47de('SX47d', drop_ans(0, 0)); lt, rt = r['lt'], r['rt']; ma = re.escape(r['maddr'])
    dl = re.findall(r"DROP: block 1's member %s \(source port \d+\): `dropped %s/\d+ (\d+) 0` \(written (\d+), answered (\d+)\): nothing lost" % (ma, ma), lt)
    xd = xdrop(1, 1, 0, 0, 1, 0, 0, 0, 0, 0) in r['tx']
    ok = bool(r['rdy'] and r['st'].get('j') and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and sx47_spec_ok(r) and len(dl) == 1 and dl[0][0] == dl[0][1]
              and 'a stall' not in lt + rt and xd and 'DECOY' not in his_lines(r['tx']))
    result('SX47d', ok, 'ready %s; JOINING done seen %s; his ends %s; the node\'s commands %s; the DROP line %s; EXAM DROP whole %s; a stall in its log or record %s; its end "%s"; exit %s' % (
        r['rdy'], r['st'].get('j'), [x and x.get('reason') for x in r['ends']], [c[:90] for c in r['cmds']], dl, xd, 'a stall' in lt + rt, rec_end(rt)[:100], r['rc']))
def case_sx47e():   # the node answers `dropped <name> <written - 100> 100`: a cut; a second run whose node never answers `unsend`: a failure; each CLOSED as a stall
    out = []
    for tag, drop, word, ans, xd_ in (('SX47e', drop_ans(100, 100), 'a cut', r'`dropped %s/\d+ \d+ 100`', (1, 1, 1, 0, 0, 0, 0, 0, 0, 0)),
                                      ('SX47e-silent', None, 'a failure: every named stream closed', r'`\(no answer\)`', (1, 1, 0, 0, 0, 0, 0, 1, 0, 0))):
        r = sx47de(tag, drop); lt, re_ = r['lt'], rec_end(r['rt']); ma = re.escape(r['maddr'])
        dl = re.findall(r"DROP: block 1's member %s \(source port \d+\): %s \(written \d+, answered \d+\): %s" % (ma, ans % ma if '%s' in ans else ans, re.escape(word)), lt)
        xd = xdrop(*xd_) in r['tx']
        ok1 = bool(r['rdy'] and r['st'].get('j') and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and sx47_spec_ok(r) and len(dl) == 1 and xd
                   and re_.startswith("CLOSED: a stall at his op: block 1's member %s (source port " % r['maddr']) and ('the node: ' + word) in re_ and 'DECOY' not in his_lines(r['tx']))
        out.append((tag, ok1, len(r['cmds']), len(dl), xd, re_[:150], [x and x.get('reason') for x in r['ends']], r['rc']))
    result('SX47e', all(x[1] for x in out), '; '.join('%s: %s (commands %d, the DROP line %d, EXAM DROP whole %s, its end "%s", his ends %s, exit %s)' % (x[0], 'ok' if x[1] else 'WRONG', x[2], x[3], x[4], x[5], x[6], x[7]) for x in out))
def case_sx47f():   # SX25f's two-block frame with the forced decoy: his T2 while its step 2 is in flight: D_FINISHING forwards during the hold; the HOLD line with f above 0; no stall
    if 'p' not in SX25F_PLAIN: wp = World('SX25f-plain'); SX25F_PLAIN['p'] = sx25fg_run(wp, 'plain', {}, True); wp.stop()
    pl = SX25F_PLAIN['p']; w = World('SX47f'); st = {}
    def t1(h, ms_): st['s1'] = sx25f_step1(w, h)
    ev, tx, rc, rdy = sx25fg_run(w, 'h', dk_env(w), True, on_t1=t1); w.stop(); lt, rt, nd = dk_read(w)
    hl = re.findall(r"HOLD: during his answer (\d+) bytes of control, (\d+) of the finishing step's forwards, (\d+) of begun step messages' rests; (\d+) bytes held", lt)
    fw = re.search(r"D_FINISHING: block 1's answer in \(member \d+, port \d+\): forwarded to block 2 at once", lt)
    ok = bool(rdy and st.get('s1') and fw and hl and any(int(x[1]) > 0 for x in hl) and 'a stall' not in lt + rt and ev == pl[0] and pl[3] and rc == 0 and nd == 1 and 'DECOY' not in his_lines(tx))
    result('SX47f', ok, 'ready %s; its step 1 seen %s; forwarded to block 2 %s; the HOLD lines %s; a stall %s; his events %s SX25f\'s plain run\'s (%d and %d); its end "%s"; exit %s' % (
        rdy, st.get('s1'), bool(fw), hl, 'a stall' in lt + rt, 'EQUAL to' if ev == pl[0] else 'NOT', len(ev), len(pl[0]), rec_end(rt)[:100], rc))
# ---- round 842 (block-layer-spec 8q "HS3.3e's parts, and HS3.3e1" (9)): a decoy's first prompt at his op; card's more_mb
SX41_HELD = {'MT_BLOCK_TEST_ANSWER_DELAY_MS': '3000:2:1'}   # the member's second session (the decoy's) held 3 s from its first answer
def sx41_mid(w, rx_after=None):   # after T1: JOINING done, one second, then T2 (run47 sends it); rx_after watched from then on
    def mid(h, st):
        st['h'] = h; st['j'] = dk_wait(w, h, r'JOINING done', 120); time.sleep(1.0); st['tm'] = time.time()
        if rx_after:
            def watch(): st['ta'] = time.time() if dk_wait(w, h, rx_after, 90) else None
            threading.Thread(target=watch, daemon=True).start()
    return mid
def sx41_plain_mid():   # round 848 (tests owed 313): the plain run's T2 one second after T1, the time of his op taken just before its send
    def mid(h, st): st['h'] = h; time.sleep(1.0); st['tm'] = time.time()
    return mid
def sx41_dt(st):   # round 848: his first words of T2 after his op (s, 2 places), None unread
    tf = sx41_first(st); return round(tf - st['tm'], 2) if tf and st.get('tm') else None
def sx41_times(lt):   # round 849 (8q HS3.3e2a (6)): the abandon's times in the decoy's log, as written (read, not judged)
    sw = re.search(r"the swap's times: its wait cut (-?\d+) ms after his op; the stop's acknowledgement (-?\d+) ms; HPARK out (-?\d+) ms; the swap (-?\d+) ms; the baton his (-?\d+) ms after his op", lt)
    yl = re.search(r"the yield's times: (.*?) \(block-layer-spec 8q, HS3\.3e2a\)", lt)
    hb = re.findall(r'his HPARK back, the same bytes \(\d+ ms in all\), (\d+) ms after his op', lt); tk = re.findall(r'his op taken (\d+) ms after it was queued', lt)
    return 'the times: the swap %s; the yield %s; his HPARK back %s ms after his op; his op taken %s ms after it' % (
        'cut %s, acknowledgement %s, HPARK out %s, swap %s, the baton his %s ms after his op' % sw.groups() if sw else 'none', '"%s"' % yl.group(1)[:200] if yl else 'none', hb, tk) + '; HPARK out\'s parts %s; his HPARK back\'s parts %s' % (   # round 880 (8q HS3.3e2a (7))
        re.findall(r"HPARK out's parts: (.*? ms) \(block-layer-spec 8q, HS3\.3e2a\)", lt),
        re.findall(r"his HPARK back, the same bytes \(\d+ ms in all\)(?:, \d+ ms after his op)?; its parts: (.*?) \(block-layer-spec 8q, HS3\.3e2a \(7\)\)", lt))
def sx41_first(st):   # his first words after T2's send: their time
    h = st.get('h'); xs = [e['_t'] for e in list(h.ev) if e.get('ev') == 'words' and e.get('_t', 0) > st.get('tm', 1e18)] if h else []
    return min(xs) if xs else None
def sx41_np(lt): m = re.search(r'D_PROMPT \((\d+) positions\)', lt); return int(m.group(1)) if m else None
def sx41_end(lt, np_):   # round 885 (8q HS3.3e2b (8)): the abandon's end at the prompt's end in the decoy's log: (its checks hold, its reading)
    ia = lt.find("D_PROMPT's abandon: block 1's answer in"); ic = lt.find('its catch-up in his pause 2: ')
    pk = list(re.finditer(r'PARK: \d+ members told to park the conversation in their RAM \(upto (\d+) positions\)', lt))
    pe = list(re.finditer(r"D_PROMPT's abandon: its end at the prompt's end, on the I/O thread (\d+) ms after its last answer: the votes' wait (\d+) ms; ([^;\n]*); T_PARK \(upto (\d+)\) to (\d+) sessions; its catch-up owed, sending none", lt))
    nh = re.search(r"its catch-up in his pause 2: [^\n]*; its votes' wait, T_ENDCs and T_PARKs were its prompt's end's: none here \(HS3\.3e2b\)", lt)
    g = pe[0].groups() if len(pe) == 1 else None
    order = bool(len(pk) == 1 and g and 0 <= ia < pk[0].start() < pe[0].start() < ic)
    ok = bool(np_ and g and order and nh and int(pk[0].group(1)) == np_ and int(g[3]) == np_ and g[4] == '1')
    return ok, {'end': g, 'parks': len(pk), 'order': order, 'none here': bool(nh), 'ia': ia, 'ipk': pk[0].start() if pk else -1}
def sx41_end_txt(eo, eg): return 'the end at the prompt\'s end %s: its line %s; PARK lines %d; the answer, PARK, the end line, the catch-up in order %s; the catch-up\'s "none here" %s' % ('ok' if eo else 'WRONG', eg['end'], eg['parks'], eg['order'], eg['none here'])
def sx41_kept(lt, np_):   # round 886 (8q HS3.3e2c (9)): the rows' line "locked in RAM" once, its positions the prompt's, before the abandon's line
    kl = list(re.finditer(r"D_PROMPT's abandon: its catch-up's rows: ([\d.]+) MB \((\d+) positions in (\d+) buffers\), the room read \((\d+) MB free, 3,072 MB kept \+ ([\d.]+) MB\), locked in RAM", lt))
    ia = lt.find("D_PROMPT's abandon at block 1")
    return bool(np_ and len(kl) == 1 and int(kl[0].group(2)) == np_ and 0 <= kl[0].start() < ia), [x.groups() for x in kl]
def sx41_exam(w): return {'MT_BLOCK_EXAM_SHARE': '999:999:50:5000:4000', 'MT_BLOCK_BEACON': w.beacon, 'MT_BLOCK_TEST_BEACON': w.chain_h, 'MT_BLOCK_EVIDENCE_DIR': w.evid}   # round 885: World.head's exam env
def case_sx41a():   # one block: the decoy's prompt answer held 3 s; his T2 one second after JOINING done: the abandon; its catch-up in his pause 2
    w = World('SX41a'); r = run47(w, m_env=SX41_HELD, mid=sx41_mid(w, r"D_PROMPT's abandon: block 1's answer in"), turns=2, waits=(None, r'answer 1: \w+ after \d+ words'))
    wp = World('SX41a-plain'); p = run47(wp, m_env=SX41_HELD, decoy=False, turns=2, mid=sx41_plain_mid())   # round 848: his op's time read in the plain run too
    lt, rt, st = r['lt'], r['rt'], r['st']; np_ = sx41_np(lt); tf = sx41_first(st); ta = st.get('ta')
    ab = re.search(r"D_PROMPT's abandon at block 1, the prompt \((\d+) positions\): his op queued while member \d+ works", lt)
    cu = re.search(r"its catch-up in his pause 2: HPARK back, the same bytes; the prompt's front kept \(no rollback, nothing computed again\); step 0 resolved on block 1's member \d+'s kept answer", lt)
    pk = re.findall(r'PARK: \d+ members told to park the conversation in their RAM \(upto (\d+) positions\)', lt); an = dk_answers(rt)
    eo, eg = sx41_end(lt, np_)   # round 885 (8q HS3.3e2b (8))
    ok = bool(r['rdy'] and st.get('j') and ab and np_ and int(ab.group(1)) == np_ and tf and ta and tf < ta and cu and pk and int(pk[0]) == np_
              and eo and eg['end'][2] == 'no commitment (MT_BLOCK_EXAM_SHARE off)' and 'EXAM answer 1: T_ENDC' not in lt   # round 885 (8q HS3.3e2b (8))
              and sx41_kept(lt, np_)[0]   # round 886 (8q HS3.3e2c (9))
              and an and an[0][0] == '1' and an[0][1] == 'stopped' and an[0][3] == '2' and 'a stall at his op' not in rec_end(rt) and 'a stall at his op' not in lt
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    tpl = sx41_dt(p['st']); tdk = tf and round(tf - st['tm'], 2)   # round 848 (tests owed 313)
    result('SX41a', ok, 'ready %s; JOINING done seen %s; the abandon %s (the prompt %s positions); his first words of T2 %s s after his op, the held answer\'s line %s s after it; the plain run\'s first words of T2 %s s after his op (the decoy\'s cost %s s); its catch-up %s; PARK upto %s; its answers %s; its end "%s"; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], st.get('j'), bool(ab), np_, tdk, ta and round(ta - st['tm'], 2), tpl, round(tdk - tpl, 2) if tdk is not None and tpl is not None else None, bool(cu), pk[:2], an, rec_end(rt)[:120], 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc'])
        + '; ' + sx41_times(lt) + '; ' + sx41_end_txt(eo, eg) + '; the kept rows %s' % (sx41_kept(lt, np_),))   # round 849 (8q HS3.3e2a (6)); round 885 (8q HS3.3e2b (8)); round 886 (8q HS3.3e2c (9))
def run41b(w, decoy=True, mid=None, env=None):   # round 886: env   # two blocks of one member each (SX25f's cut, block 1's prompt answer held 3 s); T1, [mid], T2, close
    m1 = w.member('m1', dict(SX25F_MEM, LLAMA_MT_PART='4:25:32', **SX41_HELD), 25, 32); m2 = w.member('m2', dict(SX25F_MEM, LLAMA_MT_PART='4:32'), 32)
    e = dict(SX15_ENV); e.update(dk_env(w) if decoy else {}); e.update(env or {})
    h = Head(w.d, 'h', e); h.send(open_msg([[m1.addr()], [m2.addr()]], cuts=[32])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; st = {}
    if rdy:
        ends.append(turn(h, T1, mw=24, limit=300))
        if mid: mid(h, st)
        ends.append(turn(h, T2, mw=12, limit=300)); time.sleep(0.5)
    rc = h.close(); time.sleep(0.3); m1.kill(); m2.kill(); w.stop(); lt, rt, nd = dk_read(w)
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return {'rdy': rdy, 'ends': ends, 'rc': rc, 'lt': lt, 'rt': rt, 'nd': nd, 'st': st, 'tx': h.text(), 'ev': evs}
def case_sx41b():   # two blocks: his T2 while block 1 works on the decoy's prompt: a stall at once (a forward due)
    w = World('SX41b'); r = run41b(w, mid=sx41_mid(w)); wp = World('SX41b-plain'); p = run41b(wp, decoy=False, mid=sx41_plain_mid())   # round 848: his op's time read in the plain run too
    re_ = rec_end(r['rt']); tf = sx41_first(r['st'])
    ok = bool(r['rdy'] and r['st'].get('j') and re_.startswith("CLOSED: a stall at his op: block 2 owed the prompt's rows (a forward block 1's answer makes due")
              and "his op during its prompt while block 1 works: block 2 owed the prompt's rows" in r['lt'] and "D_PROMPT's abandon" not in r['lt']
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    tpl = sx41_dt(p['st']); tdk = tf and round(tf - r['st']['tm'], 2)   # round 848 (tests owed 313)
    result('SX41b', ok, 'ready %s; JOINING done seen %s; its end "%s"; his first words of T2 %s s after his op; the plain run\'s first words of T2 %s s after his op (the decoy\'s cost %s s); his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], r['st'].get('j'), re_[:170], tdk, tpl, round(tdk - tpl, 2) if tdk is not None and tpl is not None else None, 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc'])
        + '; ' + sx41_times(r['lt']))   # round 849 (8q HS3.3e2a (6))
def sx41_drops(tx):   # round 845: his op's EXAM DROP count lines (HS3.3d1's stop), each must name nothing cut or owed
    d = [l for l in tx.splitlines() if 'EXAM DROP:' in l]
    return d, all(re.search(r'EXAM DROP: \d+ stops with a decoy session, 0 commands to the node, 0 streams cut, 0 owed', l) for l in d)
def case_sx41c():   # the forced decoy waits 4 s after its prompt's front (MT_BLOCK_TEST_PROMPT_HOLD_MS); his T2 meanwhile: its prompt not sent, no stall
    w = World('SX41c'); r = run47(w, env={'MT_BLOCK_TEST_PROMPT_HOLD_MS': '4000'}, mid=sx41_mid(w), turns=2); wp = World('SX41c-plain'); p = run47(wp, decoy=False, turns=2)
    lt, re_ = r['lt'], rec_end(r['rt'])
    ok = bool(r['rdy'] and r['st'].get('j') and re_.startswith('CLOSED: its prompt not sent: his op (no row of it written to any member')
              and re.search(r'its prompt not sent: his op; its \d+ messages never handed over', lt) and 'DROP:' not in lt and 'a stall at his op' not in lt and sx41_drops(r['tx'])[1]
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    dl_, dz_ = sx41_drops(r['tx'])
    result('SX41c', ok, 'ready %s; JOINING done seen %s; its end "%s"; a DROP line %s; a stall %s; his EXAM DROP lines %d, nothing cut or owed %s; ends done %s; decoys %s; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], r['st'].get('j'), re_[:150], 'DROP:' in lt, 'a stall at his op' in lt, len(dl_), dz_, done_all(r['ends'], 2), r['nd'], 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))
def case_sx41d():   # SX41a's frame; his close while his T2 streams, before the decoy's catch-up
    w = World('SX41d'); m = w.member('m1', SX41_HELD); e = dict(SX15_ENV); e.update(dk_env(w))
    h = Head(w.d, 'h', e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; j = fw = False
    if rdy:
        turn(h, T1, mw=24); j = dk_wait(w, h, r'JOINING done', 120); time.sleep(1.0)
        n0 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 12}); fw = h.wait(evk('words'), 120, n0)[1] is not None
    rc = h.close(); time.sleep(0.3); m.kill(); w.stop(); lt, rt, nd = dk_read(w); tx = h.text()
    ok = bool(rdy and j and fw and "D_PROMPT's abandon at block 1" in lt and rec_end(rt).startswith("CLOSED: his close, in its prompt's abandon (its catch-up not run")
              and 'its catch-up in his pause' not in lt and rc == 0 and nd == 1 and 'DECOY' not in his_lines(tx))
    result('SX41d', ok, 'ready %s; JOINING done seen %s; his first words of T2 %s; the abandon %s; its end "%s"; exit %s' % (rdy, j, fw, "D_PROMPT's abandon at block 1" in lt, rec_end(rt)[:130], rc))
def case_sx41e():   # card's more_mb: 0 without MT_BLOCK_EXAM_SHARE, the formula's figure with it (MT_BLOCK_CTX 2,048, the width from the head's own model lines)
    out = {}
    for tag, sh in (('off', None), ('on', '999:999:50:5000:4000')):
        w = World('SX41e-' + tag); m = w.member('m1'); h = Head(w.d, 'h', {'MT_BLOCK_EXAM_SHARE': sh}); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None
        cards = [x for x in list(h.ev) if x.get('ev') == 'card']; rc = h.close(); time.sleep(0.3); m.kill(); w.stop()
        er = err_of(w); wm = re.search(r'print_info: n_embd\s+= (\d+)', er)
        out[tag] = (rdy, cards, rc, int(wm.group(1)) if wm else None, er)   # round 911: its log for the dry run's line
    (r0, c0, x0, _, _), (r1, c1, x1, wd, _) = out['off'], out['on']
    want = None
    if c1 and wd:   # round 911 (7 (b) (3)): the dry run's copy as its line names it, or the named figure when the line says named
        pm = re.search(r"a decoy's parked copy (\d+) MB", out['on'][4]); nmd = re.search(r'HEAD room: its contexts named at (\d+) MB', out['on'][4])
        cp = int(pm.group(1)) if pm else int(nmd.group(1)) if nmd else None
        if cp is not None: want = cp + -(-2048 * wd * 4 // 1048576) + 32
    ok = bool(r0 and r1 and len(c0) == 1 and len(c1) == 1 and c0[0].get('more_mb') == 0 and want and c1[0].get('more_mb') == want and set(c1[0]) == {'ev', 'ngl', 'card_mb', 'ram_mb', 'more_mb', '_t'}
              and x0 == 0 and x1 == 0)
    result('SX41e', ok, 'the share off: ready %s, card %s; on: ready %s, card %s, the width %s, the formula %s; exits %s and %s' % (
        r0, [{k: v for k, v in c.items() if k != '_t'} for c in c0], r1, [{k: v for k, v in c.items() if k != '_t'} for c in c1], wd, want, x0, x1))
def case_sx41f():   # a drawn decoy (SX46a's frame) waits 4 s after its prompt's front; his T2 meanwhile: PENDING again, its entry left in pending/
    e = dk46_entry(); w = World('SX41f')
    if 'p' not in PLAIN46: wp = World('SX46a-plain'); PLAIN46['p'] = run46(wp, figs46(), after=lambda h, k, st: time.sleep(1.0)); wp.stop()
    pl = PLAIN46['p']
    if e: put46(w, e[0], e[1])
    def af(h, k, st):
        if k == 1: st['j'] = dkw46(w, h, r'JOINING done'); time.sleep(1.0)
    rdy, ends, rc, ev, tx, F, st = run46(w, figs46(), after=af, env={'MT_BLOCK_TEST_PROMPT_HOLD_MS': '4000'}); w.stop(); ds = dks46(w)
    pe = [d for d in ds if rec_end(d[1]).startswith('PENDING: its prompt not sent: his op (no row of it written to any member')]
    left = sorted(os.listdir(pend46(w))); el = endl46(tx)
    ok = bool(e and rdy and pl[0] and st.get('j') and len(pe) == 1 and 'its pending entry left in pending/: PENDING again with its plan' in pe[0][0] + pe[0][1] + tx
              and e[0] in left and not any('a stall at his op' in d[0] for d in ds) and el and el[1] >= 1 and el[2] >= 1 and ev == pl[3] and rc == 0 and not his46(tx)
              and all(x is not None and x.get('reason') == 'done' for x in ends))
    result('SX41f', ok, 'the entry %s; ready %s; JOINING done seen %s; decoy folders %d, its ends %s; pending/ holds %s; EXAM DECOY %s; his events %s the plain run\'s (%d and %d); exit %s' % (
        e and e[0], rdy, st.get('j'), len(ds), [rec_end(d[1])[:90] for d in ds], left, el, 'EQUAL to' if ev == pl[3] else 'UNLIKE', len(ev), len(pl[3]), rc))

def figs976():   # round 976: SX46's figures with one active cluster of system texts and nearly every conversation holding one, so a drawn plan takes a project
    return figs46() + 's system 1000000 1000000\nt sys %s 5 %d\n' % ('a' * 16, int(time.time() // 86400))
def prj976(w, on=True):   # the drawn decoys' environment (the figures file, the seed, the evidence folder), the lab switch on or unset
    fp = os.path.join(w.d, 'figures.txt'); open(fp, 'w', encoding='utf-8', newline='\n').write(figs976())
    e = {'MT_BLOCK_EXAM_SHARE': None, 'MT_BLOCK_EXAM_FIGURES': fp, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': '7', 'MT_BLOCK_EVIDENCE_DIR': w.evid}
    if on: e['MT_BLOCK_EXAM_PROJECTS'] = '1'
    return fp, e
def p976(fp): return [l.split(' ') for l in fig_read(fp)['other'] if l.startswith('p ')]   # the figures file's project lines: p kind id seed target uses weight retired
def mark976(lt): return re.search(r'MARK \(([^)]*)\): its project ([0-9a-f]{16}|none) and its opening ([0-9a-f]{16}|none) retired; (\d+) plans of this process drawn again without them', lt)
def case_sx21f():   # round 976 (8q HS3.3e3 (10)): SX41b's frame (two blocks, block 1's prompt answer held) with a drawn decoy that carries a project: a stall at his op marks it
    e = dk46_entry(); w = World('SX21f'); wp = World('SX21f-unset')
    if e:
        for x in (w, wp): put46(x, e[0], e[1])
    fp, env = prj976(w); fpp, envp = prj976(wp, on=False)
    r = run41b(w, decoy=False, mid=sx41_mid(w), env=env); p = run41b(wp, decoy=False, mid=sx41_mid(wp), env=envp)
    pj = re.search(r'its project ([0-9a-f]{16})', r['lt']); mk = mark976(r['lt']); re_ = rec_end(r['rt']); pid = pj and pj.group(1)
    pl = [x for x in p976(fp) if x[2] == pid]; sysline = re.search(r'the system text, \d+ positions', r['lt'] + r['tx'])
    texts = [x[3] for x in p976(fp)]   # the seeds: a project's text is in no file (PRJ-I2); its seed is the figures file's alone
    ok = bool(e and r['rdy'] and p['rdy'] and r['st'].get('j') and pid and re_.startswith('CLOSED: a stall at his op') and mk and mk.group(1) == 'a stall' and mk.group(2) == pid
              and len(pl) == 1 and pl[0][1] == 'sys' and pl[0][7] == '1' and float(pl[0][5]) >= 1 and ('project: ' + pid) in r['rt']
              and 'EXAM PROJECTS: ' in r['tx'] and 'EXAM PROJECTS: ' not in p['tx'] and 'its project' not in p['lt'] and 'MARK (' not in p['lt'] and not p976(fpp)
              and done_all(r['ends'], 2) and done_all(p['ends'], 2) and r['ev'] == p['ev'] and r['rc'] == 0 and p['rc'] == 0 and 'DECOY' not in his_lines(r['tx']).replace('EXAM DECOY: ', ''))
    result('SX21f', ok, 'the entry %s; ready %s and %s; JOINING done seen %s; its project %s; its end "%s"; the MARK line %s; its p line %s; the system text\'s line %s; with the switch unset: project lines %d, a MARK %s; his events %s the unset run\'s (%d and %d); exits %s and %s; %d seeds in the figures file' % (
        e and e[0], r['rdy'], p['rdy'], r['st'].get('j'), pid, re_[:110], mk and mk.group(0)[:150], pl[:1], bool(sysline), len(p976(fpp)), 'MARK (' in p['lt'], 'EQUAL to' if r['ev'] == p['ev'] else 'UNLIKE', len(r['ev']), len(p['ev']), r['rc'], p['rc'], len(texts)))
def case_sx21g():   # round 976 (8q HS3.3e3 (10)): SX41d's frame (one block, the decoy's answer held; his close while his T2 streams) with a drawn decoy that carries a project: its prompt cut by a close marks it
    e = dk46_entry(); w = World('SX21g')
    if e: put46(w, e[0], e[1])
    fp, env = prj976(w); m = w.member('m1', SX41_HELD); he = dict(SX15_ENV); he.update(env)
    h = w.head('h', he); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; j = fw = False
    if rdy:
        turn(h, T1, mw=24); j = dkw46(w, h, r'JOINING done', 120); time.sleep(1.0)
        n0 = h.count(); h.send({'op': 'turn', 'text': T2, 'max_words': 12}); fw = h.wait(evk('words'), 120, n0)[1] is not None
    rc = h.close(); time.sleep(0.3); m.kill(); w.stop(); ds = dks46(w); lt, rt = (ds[0][0], ds[0][1]) if len(ds) == 1 else ('', '')
    pj = re.search(r'its project ([0-9a-f]{16})', lt); mk = mark976(lt); pid = pj and pj.group(1); pl = [x for x in p976(fp) if x[2] == pid]
    ok = bool(e and rdy and j and fw and pid and rec_end(rt).startswith("CLOSED: his close, in its prompt's abandon") and mk and mk.group(1) == 'its prompt cut by a close' and mk.group(2) == pid
              and len(pl) == 1 and pl[0][7] == '1' and rc == 0 and len(ds) == 1 and 'DECOY' not in his_lines(h.text()).replace('EXAM DECOY: ', ''))
    result('SX21g', ok, 'the entry %s; ready %s; JOINING done seen %s; his first words of T2 %s; its project %s; its end "%s"; the MARK line %s; its p line %s; decoy folders %d; exit %s' % (
        e and e[0], rdy, j, fw, pid, rec_end(rt)[:110], mk and mk.group(0)[:150], pl[:1], len(ds), rc))
def mem978(w, tag, env=None, split=25, end=None):   # round 978: a member with a key file of its own (a verdict and the sets of 3.5 name a key)
    e = {'MT_BLOCK_KEY_FILE': os.path.join(w.d, tag + '.key')}; e.update(env or {}); return w.member(tag, e, split, end)
def out978(dd): p = os.path.join(dd, 'outcome.txt'); return open(p, encoding='utf-8', errors='replace').read() if dd and os.path.exists(p) else ''
def run978(name, n_mem, env=None):   # round 978 (8q "HS3.5a's wiring" (9)): one folder, one head key: a first process's draw (its entry and its record), then run46's second process that carries it
    w = World(name); kf = os.path.join(w.d, 'head.key'); ms_ = [mem978(w, 'm%d' % (i + 1)) for i in range(n_mem)]; ad = [m.addr() for m in ms_]
    h1, ends1, rc1, rdy1 = conversation(w, ad, head_env={'MT_BLOCK_KEY_FILE': kf}, tag='h1'); pend = sorted(glob.glob(os.path.join(w.evid, 'draws', 'pending', '*'))); recs = w.records()
    fp = os.path.join(w.d, 'figures.txt'); open(fp, 'w', encoding='utf-8', newline='\n').write(figs46())
    e = dict(SX15_ENV); e.update({'MT_BLOCK_EXAM_SHARE': None, 'MT_BLOCK_EXAM_FIGURES': fp, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': '7', 'MT_BLOCK_KEY_FILE': kf}); e.update(env or {})
    h = w.head('h', e); h.send(open_msg(ad)); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; dn = False
    if rdy and len(pend) == 1:
        ends.append(turn(h, T1, mw=24, limit=300)); dn = dkw46(w, h, r'D_DONE')
        for tx in (T2, T3): ends.append(turn(h, tx, limit=300))
    rc = h.close(); time.sleep(0.5); w.stop(); ds = dks46(w); lt, rt, dd = ds[0] if len(ds) == 1 else ('', '', '')
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return {'w': w, 'pend': len(pend), 'recs': recs, 'rdy': rdy, 'done': dn, 'ends': ends, 'rc': rc, 'ev': evs, 'tx': h.text(), 'lt': lt, 'rt': rt, 'ot': out978(dd), 'nd': len(ds)}
OUT978 = {'MT_BLOCK_EXAM_OUTCOME': '1'}
def case_sx19a():   # round 978 (8q "HS3.5a's wiring" (9)): two members, plain addresses (strangers), two keys: each one's every answered message compared by the other: two PASS, the outcome part written, the record still verified; his events the unset run's
    r = run978('SX19a', 2, OUT978); p = run978('SX19a-unset', 2)
    v = re.findall(r'^OUTCOME (PASS|FAIL|VOID) ', r['ot'], re.M); wr = 'OUTCOME: its record\'s outcome part written: ' in r['ot']; rec = r['recs'][0] if len(r['recs']) == 1 else None
    j = r['w'].judge(rec) if rec else (None,) * 6
    ok = bool(r['pend'] == 1 and r['rdy'] and p['rdy'] and r['done'] and p['done'] and v == ['PASS', 'PASS'] and wr and j[0] == 0 and 'OUTCOME: ' in r['lt'] and not p['ot'] and 'OUTCOME' not in p['lt']
              and 'EXAM OUTCOME: 1 decoys\' ends handed' in r['tx'] and 'EXAM OUTCOME' not in p['tx'] and r['ev'] == p['ev'] and done_all(r['ends'], 3) and r['rc'] == 0 and p['rc'] == 0 and r['nd'] == 1)
    result('SX19a', ok, 'pending entries %s; ready %s and %s; D_DONE seen %s and %s; its verdicts %s; the outcome part written %s; draw-verify exit %s (%s); the unset run: outcome.txt %d bytes; his events %s the unset run\'s (%d and %d); exits %s and %s; outcome.txt: %s' % (
        r['pend'], r['rdy'], p['rdy'], r['done'], p['done'], v, wr, j[0], j[2], len(p['ot']), 'EQUAL to' if r['ev'] == p['ev'] else 'UNLIKE', len(r['ev']), len(p['ev']), r['rc'], p['rc'], r['ot'][:400].replace('\n', ' / ')))
def case_sx19b():   # round 978: one member alone: nobody compared its answers: one VOID, its block not judged
    r = run978('SX19b', 1, OUT978); v = re.findall(r'^OUTCOME (PASS|FAIL|VOID) [^\n]*', r['ot'], re.M)
    ok = bool(r['pend'] == 1 and r['rdy'] and r['done'] and len(v) == 1 and v[0].startswith('OUTCOME VOID ') and 'an answered message nobody compared' in v[0] and '(not judged)' in r['ot']
              and 'OUTCOME: its record\'s outcome part written: ' in r['ot'] and done_all(r['ends'], 3) and r['rc'] == 0)
    result('SX19b', ok, 'pending entries %s; ready %s; D_DONE seen %s; its verdict lines %s; exit %s; outcome.txt: %s' % (r['pend'], r['rdy'], r['done'], v, r['rc'], r['ot'][:400].replace('\n', ' / ')))
def case_sx19c():   # round 978: SX19a with the economy's switch and a folder: its claim's file; without the switch: the line that says so (the public form: "this form has no pay path")
    d = os.path.join(ARGS.out, 'SX19c-econ'); os.makedirs(d, exist_ok=True)
    r = run978('SX19c', 2, dict(OUT978, MT_BLOCK_ECONOMY='1', MT_BLOCK_ECONOMY_DIR=d)); p = run978('SX19c-off', 2, OUT978)
    cm = re.search(r'^OUTCOME: its claim written: (.*?)(?: \(|$)', r['ot'], re.M); nopay = 'no claim: this form has no pay path' in r['ot']
    ok = bool(r['pend'] == 1 and r['rdy'] and p['rdy'] and r['done'] and p['done'] and ((cm and os.path.exists(cm.group(1).strip())) or nopay)
              and ('OUTCOME: no claim: MT_BLOCK_ECONOMY is off' in p['ot'] or 'no claim: this form has no pay path' in p['ot']) and r['rc'] == 0 and p['rc'] == 0)
    result('SX19c', ok, 'ready %s and %s; D_DONE seen %s and %s; its claim\'s line %s (the form without the pay path: %s); with the economy off: %s; exits %s and %s' % (
        r['rdy'], p['rdy'], r['done'], p['done'], cm and cm.group(0)[:160], nopay, [l for l in p['ot'].splitlines() if 'no claim' in l][:1], r['rc'], p['rc']))
def dd979(r): ds = dks46(r['w']); return ds[0][2] if len(ds) == 1 else ''   # round 979: the one decoy's folder of a run978
def kread979(dd):   # round 979 (8q "The outcome's resume states" (1)): outcome.keep read: (its state or None, its head line's words, its session lines, its w line or None, its last line's hash holds)
    p = os.path.join(dd, 'outcome.keep') if dd else ''
    if not p or not os.path.exists(p): return None, [], [], None, False
    b = open(p, 'rb').read(); e = b.rfind(b'end '); ls = b[:max(e, 0)].decode('utf-8', 'replace').split('\n'); hd = ls[0].split(' ') if ls else []
    good = e > 0 and b[e + 4:].strip().decode('ascii', 'replace') == hashlib.blake2b(b[:e], digest_size=32).hexdigest()
    st = int(hd[1]) if len(hd) == 11 and hd[0] == 'DNXK1' and hd[1].isdigit() else None
    return st, hd, [l for l in ls if l.startswith('s ')], next((l[2:] for l in ls if l.startswith('w ')), None), good
def keep979(dd, state, drawn_at=None):   # the file as another process would have left it in `state`: another process's mark, written 1,000 s ago, no w line, its last line made again
    st, hd, ss, wl, good = kread979(dd)
    if st is None or not good: return False
    hd[1] = str(state); hd[9] = '00000000000000aa'; hd[10] = str(int(time.time()) - 1000)
    if drawn_at is not None: hd[8] = str(int(drawn_at))
    b = (' '.join(hd) + '\n' + ''.join(l + '\n' for l in ss)).encode('utf-8')
    open(os.path.join(dd, 'outcome.keep'), 'wb').write(b + b'end ' + hashlib.blake2b(b, digest_size=32).hexdigest().encode('ascii') + b'\n'); return True
def later979(r, tag, env=None):   # a later process on the same folder with the same key: one member, one turn (its first pause starts the resume), a close (run_head joins its helper before it returns)
    w = r['w']; m = mem978(w, 'n-' + tag); fp = os.path.join(w.d, 'figures.txt')
    e = dict(SX15_ENV); e.update({'MT_BLOCK_EXAM_SHARE': None, 'MT_BLOCK_EXAM_FIGURES': fp, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': '7', 'MT_BLOCK_KEY_FILE': os.path.join(w.d, 'head.key')}); e.update(OUT978); e.update(env or {})
    h = w.head(tag, e); h.send(open_msg([m.addr()])); rdy = h.wait(evk('ready'), 240)[1] is not None; end = turn(h, T1, mw=24, limit=300) if rdy else None
    if rdy: time.sleep(3.0)
    rc = h.close(); time.sleep(0.5); w.stop()
    return {'rdy': rdy, 'end': end, 'rc': rc, 'tx': h.text()}
def case_sx19d():   # round 979 (8q "The outcome's resume states" (9)): SX19a's run: the decoy's folder holds outcome.keep in the state DONE, two session lines, its w line, its last line's hash
    r = run978('SX19d', 2, OUT978); dd = dd979(r); st, hd, ss, wl, good = kread979(dd)
    ok = bool(r['pend'] == 1 and r['rdy'] and r['done'] and st == 4 and good and len(ss) == 2 and wl and 'no claim' in wl and 'OUTCOME: its record\'s outcome part written: ' in r['ot'] and 'EXAM OUTCOME resume: ' in r['tx'] and r['rc'] == 0)
    result('SX19d', ok, 'pending entries %s; ready %s; D_DONE seen %s; the state file: state %s, %d session lines, its reason %r, its hash holds %s; the resume\'s line in his log %s; exit %s' % (
        r['pend'], r['rdy'], r['done'], st, len(ss), wl, good, 'EXAM OUTCOME resume: ' in r['tx'], r['rc']))
def case_sx19e():   # round 979: the state set back to KEPT (a process that ended between its record and its state): a later process takes it up, finds its part in the record, writes no second part (OUT-I3), ends at DONE
    r = run978('SX19e', 2, OUT978); dd = dd979(r); rec = r['recs'][0] if len(r['recs']) == 1 else None; b0 = open(rec, 'rb').read() if rec else b''
    set_ = keep979(dd, 1); l = later979(r, 'h3') if set_ else {'rdy': False, 'rc': None, 'tx': ''}; ot = out978(dd); st, hd, ss, wl, good = kread979(dd); b1 = open(rec, 'rb').read() if rec else b''
    j = r['w'].judge(rec) if rec else (None,) * 6
    ok = bool(r['done'] and set_ and l['rdy'] and 'OUTCOME: taken up by a later process from its state KEPT' in ot and 'holds this outcome part already' in ot and st == 4 and good and b0 and b0 == b1 and j[0] == 0
              and ot.count('OUTCOME: its record\'s outcome part written: ') == 1 and l['rc'] == 0)
    result('SX19e', ok, 'D_DONE seen %s; the file set to KEPT %s; the later process ready %s, exit %s; taken up %s; "holds this outcome part already" %s; the state now %s (hash holds %s); the record\'s bytes %s (%d); draw-verify exit %s; outcome.txt\'s end: %s' % (
        r['done'], set_, l['rdy'], l['rc'], 'from its state KEPT' in ot, 'holds this outcome part already' in ot, st, good, 'UNCHANGED' if b0 == b1 else 'CHANGED', len(b1), j[0], ot[-400:].replace('\n', ' / ')))
def case_sx19f():   # round 979: SX19c's run, the state set back to RECORDED (a process that ended before its claim): a later process with the economy on writes the claim's file again (the same name: its content's hash)
    d = os.path.join(ARGS.out, 'SX19f-econ'); os.makedirs(d, exist_ok=True); ec = {'MT_BLOCK_ECONOMY': '1', 'MT_BLOCK_ECONOMY_DIR': d}
    r = run978('SX19f', 2, dict(OUT978, **ec)); dd = dd979(r); set_ = keep979(dd, 3); l = later979(r, 'h3', ec) if set_ else {'rdy': False, 'rc': None, 'tx': ''}; ot = out978(dd); st = kread979(dd)[0]
    cm = re.findall(r'^OUTCOME: its claim written: (.*?)(?: \(|$)', ot, re.M); nopay = ot.count('no claim: this form has no pay path') == 2
    ok = bool(r['done'] and set_ and l['rdy'] and 'OUTCOME: taken up by a later process from its state RECORDED' in ot and st == 4 and ((len(cm) == 2 and cm[0] == cm[1] and os.path.exists(cm[0].strip())) or nopay) and l['rc'] == 0)
    result('SX19f', ok, 'D_DONE seen %s; the file set to RECORDED %s; the later process ready %s, exit %s; taken up %s; its claim\'s lines %s (the form without the pay path: %s); the state now %s' % (
        r['done'], set_, l['rdy'], l['rc'], 'from its state RECORDED' in ot, [c[-60:] for c in cm], nopay, st))
def case_sx19g():   # round 979: an OPEN outcome: within its decoy's life a later process writes nothing (OUT-I9); past it, judged on what was answered and ended at DONE
    r = run978('SX19g', 2, OUT978); dd = dd979(r); ot0 = out978(dd); s1 = keep979(dd, 2, drawn_at=time.time() * 1000); l1 = later979(r, 'h3') if s1 else {'rdy': False, 'rc': None, 'tx': ''}; ot1 = out978(dd); st1 = kread979(dd)[0]
    s2 = keep979(dd, 2, drawn_at=(time.time() - 8 * 86400) * 1000); l2 = later979(r, 'h4') if s2 else {'rdy': False, 'rc': None, 'tx': ''}; ot2 = out978(dd); st2 = kread979(dd)[0]
    ok = bool(r['done'] and s1 and s2 and l1['rdy'] and l2['rdy'] and ot1 == ot0 and st1 == 2 and 'OUTCOME: OPEN past its decoy\'s life and not resumed' in ot2 and st2 == 4 and l1['rc'] == 0 and l2['rc'] == 0)
    result('SX19g', ok, 'D_DONE seen %s; OPEN with a draw of now: the later process ready %s, outcome.txt %s, the state %s; OPEN with a draw 8 days back: ready %s, "OPEN past its decoy\'s life" %s, the state %s; exits %s and %s' % (
        r['done'], l1['rdy'], 'UNCHANGED' if ot1 == ot0 else 'CHANGED', st1, l2['rdy'], 'OPEN past its decoy\'s life' in ot2, st2, l1['rc'], l2['rc']))
# ---- round 981 (block-layer-spec 8q): test_wc.py's tickets inside this file's served conversation (SX19h, SX19i), a DONE outcome's folder (SX19j, SX19k)
MH981 = 'c9' * 16; NET981 = ('11' * 32, '22' * 32); TSEED981 = os.urandom(32).hex(); A981 = 1000000   # test_wc.py's made-up model hash, network names, ticket key and unit figure
def env981(): return {k: v for k, v in os.environ.items() if not k.startswith('MT_BLOCK_')}
def ticket981(head_hex, limit):   # test_wc.py's ticket(): the binary's test one-shot -> (the ticket's 230 hex, the ticket key's public half)
    p = subprocess.run([ARGS.exe, 'wc-ticket', TSEED981, NET981[0], NET981[1], str(int(time.time()) // 86400), os.urandom(16).hex(), head_hex, str(limit)], capture_output=True, text=True, timeout=60, env=env981())
    x = p.stdout.split()
    if p.returncode != 0 or len(x) != 2 or len(x[0]) != 230: raise RuntimeError('wc-ticket: exit %s: %s %s' % (p.returncode, p.stdout[:200], p.stderr[:200]))
    return x[0], x[1]
def folder981(d, tpub, tickets=()):   # test_wc.py's folder(): a work folder as a node would write it (block-layer-spec 8l.7)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, 'rules.txt'), 'w', newline='\n').write('# written by test_exams.py (run981)\nnet %s %s\ntkey 0 %s\nactive %s %d %d %d\nintake %s\n' % (NET981[0], NET981[1], tpub, MH981, A981, A981, A981, os.urandom(32).hex()))
    open(os.path.join(d, 'tickets.txt'), 'w', newline='\n').write(''.join(t + '\n' for t in tickets)); return d
def kept981(d):   # test_wc.py's kept(): the channels (32 hex) of a folder's kept counts
    out = set()
    for root, _, fs in os.walk(os.path.join(d, 'counts')):
        for f in fs:
            b = open(os.path.join(root, f), 'rb').read()
            if f.endswith('.wc') and len(b) >= 57 + 32 and b[:5] == b'DNKC1': out.add(b[9:25].hex())
    return out
def run981(name, n_mem, env=None):   # run978 with the economy on at the head and at each member: the head's key written here (its tickets name it), a folder each, units of 5 layers from 25
    import ed25519
    w = World(name); kf = os.path.join(w.d, 'head.key'); seed = os.urandom(32); open(kf, 'w', newline='\n').write(seed.hex() + '\n'); hk = ed25519.public_key(seed).hex()
    uf = os.path.join(w.d, 'units.txt'); open(uf, 'w', newline='\n').write('%s 5 25 40\n' % MH981); ue = {'MT_BLOCK_UNITS_FILE': uf, 'MT_BLOCK_UNITS_MODEL': MH981}
    tp = ticket981('00' * 32, 1)[1]; dh = folder981(os.path.join(w.d, 'h-econ'), tp, [ticket981(hk, 1 << 40)[0] for _ in range(12)])
    dm = [folder981(os.path.join(w.d, 'm%d-econ' % (i + 1)), tp) for i in range(n_mem)]
    ms_ = [mem978(w, 'm%d' % (i + 1), dict(ue, MT_BLOCK_ECONOMY='1', MT_BLOCK_ECONOMY_DIR=dm[i])) for i in range(n_mem)]; ad = [m.addr() for m in ms_]
    he = dict(ue, MT_BLOCK_ECONOMY='1', MT_BLOCK_ECONOMY_DIR=dh, MT_BLOCK_KEY_FILE=kf)
    h1, ends1, rc1, rdy1 = conversation(w, ad, head_env=he, tag='h1'); pend = sorted(glob.glob(os.path.join(w.evid, 'draws', 'pending', '*'))); recs = w.records()
    fp = os.path.join(w.d, 'figures.txt'); open(fp, 'w', encoding='utf-8', newline='\n').write(figs46())
    e = dict(SX15_ENV); e.update({'MT_BLOCK_EXAM_SHARE': None, 'MT_BLOCK_EXAM_FIGURES': fp, 'MT_BLOCK_EXAM_SEED_FILE': SEEDF, 'MT_BLOCK_EXAM_SEED': '7'}); e.update(he); e.update(env or {})
    h = w.head('h', e); h.send(open_msg(ad)); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; dn = False
    if rdy and len(pend) == 1:
        ends.append(turn(h, T1, mw=24, limit=300)); dn = dkw46(w, h, r'D_DONE')
        for tx in (T2, T3): ends.append(turn(h, tx, limit=300))
    rc = h.close(); time.sleep(1.0); w.stop(); ds = dks46(w); lt, rt, dd = ds[0] if len(ds) == 1 else ('', '', '')
    return {'w': w, 'pend': len(pend), 'recs': recs, 'rdy': rdy, 'done': dn, 'ends': ends, 'rc': rc, 'tx': h.text(), 'lt': lt, 'rt': rt, 'ot': out978(dd), 'nd': len(ds), 'dh': dh, 'dm': dm, 'he': he, 'hk': hk}
def keep981(dd, state, wrote, ct=None):   # keep979 with the file's time given (seconds) and, with ct, every counted channel's time set to ct; a DONE file keeps its w line
    st, hd, ss, wl, good = kread979(dd)
    if st is None or not good: return False
    hd[1] = str(state); hd[9] = '00000000000000aa'; hd[10] = str(int(wrote))
    def chans(l):
        x = l.split(' ')
        if ct is not None and x[-1] != '-': x[-1] = ','.join('%s:%d' % (c.split(':')[0], ct) if c.split(':')[1] != '0' else c for c in x[-1].split(','))
        return ' '.join(x)
    b = (' '.join(hd) + '\n' + ''.join(chans(l) + '\n' for l in ss) + ('w ' + wl + '\n' if state == 4 and wl else '')).encode('utf-8')
    open(os.path.join(dd, 'outcome.keep'), 'wb').write(b + b'end ' + hashlib.blake2b(b, digest_size=32).hexdigest().encode('ascii') + b'\n'); return True
def counted981(dd): return sorted({c.split(':')[0] for l in kread979(dd)[2] if l.split(' ')[-1] != '-' for c in l.split(' ')[-1].split(',') if c.split(':')[1] != '0'})   # the decoy's channels that hold a signed count, by its state file
def claim981(ot):   # outcome.txt's claim lines -> [(its file, the channels it says it names)], and the item of the last one opened by `xc open` (bytes, or None)
    cm = re.findall(r'^OUTCOME: its claim written: (.*?) \(.*?(\d+) channels named\)', ot, re.M); body = None
    if cm and os.path.exists(cm[-1][0].strip()):
        p = subprocess.run([ARGS.exe, 'xc', 'open', cm[-1][0].strip()], capture_output=True, text=True, timeout=120, env=env981()); x = p.stdout.split()
        try: body = bytes.fromhex(x[-1]) if p.returncode == 0 and x else None
        except ValueError: body = None
    return [(f.strip(), int(n)) for f, n in cm], body
def case_sx19h():   # round 981 (8q, DCT-I1 to DCT-I3): two members that keep counts: the claim names the decoy's counted channels, each a channel a member KEPT, and not the person's sessions' channels
    r = run981('SX19h', 2, OUT978); dd = dd979(r); ot = r['ot']; nopay = 'no claim: this form has no pay path' in ot
    dc = counted981(dd); mk = set().union(*[kept981(d) for d in r['dm']]) if r['dm'] else set(); cm, body = claim981(ot); others = sorted(mk - set(dc))
    named = [c for c in dc if body and bytes.fromhex(c) in body]; leaked = [c for c in others if body and bytes.fromhex(c) in body]
    ok = bool(r['pend'] == 1 and r['rdy'] and r['done'] and r['rc'] == 0 and (nopay or (len(dc) >= 1 and set(dc) <= mk and len(cm) == 1 and cm[0][1] == len(dc) and body is not None and named == dc and others and not leaked)))
    result('SX19h', ok, 'pending entries %s; ready %s; D_DONE seen %s; exit %s; the decoy\'s counted channels by its state file %d; the members kept counts on %d channels (%d of them the decoy\'s, %d others); its claim\'s lines %s; its item %s bytes: %d of the decoy\'s channels in it, %d of the others; the form without the pay path: %s; outcome.txt\'s end: %s' % (
        r['pend'], r['rdy'], r['done'], r['rc'], len(dc), len(mk), len(set(dc) & mk), len(others), [(f[-50:], n) for f, n in cm], len(body) if body else None, len(named), len(leaked), nopay, ot[-300:].replace('\n', ' / ')))
def case_sx19i():   # round 981 (8q, DCT-I1; THE STATE-FILE FORM): SX19h's run, the file set back to RECORDED with every counted channel timed at second 1000: a later process says each and still names it
    r = run981('SX19i', 2, OUT978); dd = dd979(r); dc = counted981(dd); set_ = keep981(dd, 3, time.time() - 1000, ct=1000)
    l = later979(r, 'h3', r['he']) if set_ else {'rdy': False, 'rc': None, 'tx': ''}; ot = out978(dd); st = kread979(dd)[0]; nopay = 'no claim: this form has no pay path' in ot
    said = re.findall(r'^OUTCOME: the channel ([0-9a-f]{8})\.\. of member \d+: its last count is timed (\d+) s before its record\'s time', ot, re.M); cm, body = claim981(ot)
    named = [c for c in dc if body and bytes.fromhex(c) in body]
    ok = bool(r['done'] and set_ and l['rdy'] and l['rc'] == 0 and 'OUTCOME: taken up by a later process from its state RECORDED' in ot and st == 4 and len(dc) >= 1 and sorted(x[0] for x in said) == sorted(c[:8] for c in dc)
              and all(int(x[1]) > 86400 for x in said) and (nopay or (len(cm) == 2 and cm[1][1] == len(dc) and named == dc)))
    result('SX19i', ok, 'D_DONE seen %s; the file set to RECORDED with its %d counted channels timed at second 1000: %s; the later process ready %s, exit %s; taken up %s; "its last count is timed" lines %s; its claim\'s lines %s, %d of its channels in the item; the form without the pay path: %s; the state now %s' % (
        r['done'], len(dc), set_, l['rdy'], l['rc'], 'from its state RECORDED' in ot, said, [(f[-50:], n) for f, n in cm], len(named), nopay, st))
def old981(r, dd, tag):   # a later process on the folder, and where the decoy's folder is after it: (the later run, still in decoys, in decoys-old, the old folder's file names, its end line)
    l = later979(r, tag); od = os.path.join(os.path.dirname(dd) + '-old', os.path.basename(dd))
    ln = [x for x in l['tx'].splitlines() if 'EXAM OUTCOME old folders: ' in x]
    return l, os.path.isdir(dd), os.path.isdir(od), sorted(os.listdir(od)) if os.path.isdir(od) else [], ln[-1] if ln else ''
def case_sx19j():   # round 981 (8q "A DONE outcome's folder"; OUT-I11, OUT-I12): another process's DONE of 31 days ago: the folder moved whole into decoys-old, nothing in it changed
    r = run978('SX19j', 2, OUT978); dd = dd979(r); names = sorted(os.listdir(dd)) if dd else []; ot0 = open(os.path.join(dd, 'outcome.txt'), 'rb').read() if dd and os.path.exists(os.path.join(dd, 'outcome.txt')) else b''
    rb0 = open(r['recs'][0], 'rb').read() if len(r['recs']) == 1 else b''; set_ = bool(dd) and keep981(dd, 4, time.time() - 31 * 86400); kb = open(os.path.join(dd, 'outcome.keep'), 'rb').read() if set_ else b''
    l, here, there, names2, ln = old981(r, dd, 'h3') if set_ else ({'rdy': False, 'rc': None}, None, None, [], '')
    od = os.path.join(os.path.dirname(dd) + '-old', os.path.basename(dd)) if dd else ''; ot1 = open(os.path.join(od, 'outcome.txt'), 'rb').read() if there else b''; kb1 = open(os.path.join(od, 'outcome.keep'), 'rb').read() if there else b''
    rb1 = open(r['recs'][0], 'rb').read() if rb0 else b''
    ok = bool(r['done'] and set_ and l['rdy'] and l['rc'] == 0 and here is False and there and names2 == names and ot0 and ot1 == ot0 and kb1 == kb and rb0 and rb1 == rb0 and ': 1 moved to decoys-old' in ln and ', 0 due and not moved' in ln)
    result('SX19j', ok, 'D_DONE seen %s; the file set to another process\'s DONE of 31 days ago %s; the later process ready %s, exit %s; its folder still in decoys %s, in decoys-old %s; its file names %s (%d); outcome.txt %s, outcome.keep %s, the record %s; its line: %s' % (
        r['done'], set_, l['rdy'], l['rc'], here, there, 'THE SAME' if names2 == names else 'DIFFER', len(names), 'UNCHANGED' if ot1 == ot0 else 'CHANGED', 'UNCHANGED' if kb1 == kb else 'CHANGED', 'UNCHANGED' if rb1 == rb0 else 'CHANGED', ln[-200:]))
def case_sx19k():   # round 981 (OUT-I11, OUT-I13): DONE for 29 days: it stays; KEPT for 31 days: taken up by the resume, ended at DONE, and not moved by that process
    r = run978('SX19k', 2, OUT978); dd = dd979(r); s1 = bool(dd) and keep981(dd, 4, time.time() - 29 * 86400)
    l1, here1, there1, _, ln1 = old981(r, dd, 'h3') if s1 else ({'rdy': False, 'rc': None}, None, None, [], '')
    s2 = bool(s1 and here1) and keep981(dd, 1, time.time() - 31 * 86400)
    l2, here2, there2, _, ln2 = old981(r, dd, 'h4') if s2 else ({'rdy': False, 'rc': None}, None, None, [], ''); ot = out978(dd); st = kread979(dd)[0]
    ok = bool(r['done'] and s1 and s2 and l1['rdy'] and l2['rdy'] and l1['rc'] == 0 and l2['rc'] == 0 and here1 and not there1 and ': 0 moved to decoys-old' in ln1 and ', 0 due and not moved' in ln1
              and here2 and not there2 and 'OUTCOME: taken up by a later process from its state KEPT' in ot and st == 4 and ': 0 moved to decoys-old' in ln2)
    result('SX19k', ok, 'D_DONE seen %s; DONE of 29 days ago: the later process ready %s, exit %s, its folder in decoys %s, in decoys-old %s, its line: %s; KEPT of 31 days ago: ready %s, exit %s, taken up %s, the state %s, in decoys %s, in decoys-old %s, its line: %s' % (
        r['done'], l1['rdy'], l1['rc'], here1, there1, ln1[-120:], l2['rdy'], l2['rc'], 'from its state KEPT' in ot, st, here2, there2, ln2[-120:]))
CH978 = {'MT_BLOCK_EXAM_CHOOSE': '1'}
def run14(name, extra, env=None, kill=False):   # round 978 (8q "HS3.4a's keeping, HS3.4b and HS3.4c's take" (10)): run41b's two blocks with key files, `extra` more candidates a block in a candidates file (each its own network), a forced decoy
    w = World(name); m1 = mem978(w, 'm1', dict(SX25F_MEM, LLAMA_MT_PART='4:25:32'), 25, 32); m2 = mem978(w, 'm2', dict(SX25F_MEM, LLAMA_MT_PART='4:32'), 32); xs = []
    for i in range(extra): xs.append((mem978(w, 'x1-%d' % i, dict(SX25F_MEM, LLAMA_MT_PART='4:25:32'), 25, 32), 25)); xs.append((mem978(w, 'x2-%d' % i, dict(SX25F_MEM, LLAMA_MT_PART='4:32'), 32), 32))
    cf = os.path.join(w.d, 'cands.txt'); open(cf, 'w', newline='\n').write(''.join('%s@x%d b=%d\n' % (m.addr(), k, b) for k, (m, b) in enumerate(xs)))
    e = dict(SX15_ENV); e.update(dk_env(w)); e.update({'MT_BLOCK_KEY_FILE': os.path.join(w.d, 'head.key')}); e.update(env or {})
    if extra: e['MT_BLOCK_CANDIDATES'] = cf
    h = Head(w.d, 'h', e); h.send(open_msg([[m1.addr()], [m2.addr()]], cuts=[32])); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; j = False; live = None
    if rdy:
        ends.append(turn(h, T1, mw=24, limit=300)); j = dk_wait(w, h, r'JOINING done|JOINING ended|PENDING', 120)
        if kill: live = not rec_end(dk_read(w)[1]); m1.kill(); time.sleep(0.5)   # live: the decoy had not ended when his block 1's member was killed
        ends.append(turn(h, T2, mw=12, limit=300)); time.sleep(0.5)
    rc = h.close(); time.sleep(0.3); w.stop(); lt, rt, nd = dk_read(w)
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return {'rdy': rdy, 'j': j, 'ends': ends, 'rc': rc, 'lt': lt, 'rt': rt, 'nd': nd, 'tx': h.text(), 'ev': evs, 'his': {m1.port, m2.port}, 'xp': {m.port for m, b in xs}, 'live': live}
def ports978(t): return {int(x) for x in re.findall(r'\(port (\d+)\)', t)}
def case_sx14a():   # round 978: the decoy's two sessions are at candidates' ports, none at a port of his; nothing of his members "given at the start" in its log
    r = run14('SX14a', 2, CH978); jn = re.search(r'JOINING done: (\d+) sessions', r['lt']); dp = ports978(r['lt'])
    ok = bool(r['rdy'] and r['j'] and jn and int(jn.group(1)) == 2 and dp and dp <= r['xp'] and not (dp & r['his']) and 'given at the start' not in r['lt'] and 'chosen for a decoy off' in r['lt'] + r['tx']
              and 'EXAM CHOOSE: 0 decoys closed for the host' in r['tx'] and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1)
    result('SX14a', ok, 'ready %s; its JOINING line %s; its ports %s, his %s, the candidates\' %s; "given at the start" in its log %s; its end "%s"; exit %s' % (
        r['rdy'], jn and jn.group(0), sorted(dp), sorted(r['his']), sorted(r['xp']), 'given at the start' in r['lt'], rec_end(r['rt'])[:110], r['rc']))
def case_sx14b():   # round 978: no candidate beyond his members: its JOINING ends with the block's word, no session of his devices; his answers done
    r = run14('SX14b', 0, CH978); w_ = 'no candidate of block 1 outside the host conversation\'s devices and networks'
    ok = bool(r['rdy'] and w_ in r['lt'] + r['rt'] and 'JOINING done' not in r['lt'] and not (ports978(r['lt']) & r['his']) and done_all(r['ends'], 2) and r['rc'] == 0)
    result('SX14b', ok, 'ready %s; the block\'s word %s; JOINING done %s; its ports %s; its end "%s"; his ends %s; exit %s' % (
        r['rdy'], w_ in r['lt'] + r['rt'], 'JOINING done' in r['lt'], sorted(ports978(r['lt'])), rec_end(r['rt'])[:110], [x and x.get('reason') for x in r['ends']], r['rc']))
def case_sx14c():   # round 978: one candidate a block, the decoy's; his block 1's member killed: his replacement takes it at once, the decoy closed for the host. TIMING: void when the decoy had ended before the kill
    r = run14('SX14c', 1, CH978, kill=True)
    if r['rdy'] and r['live'] is False: log('SX14c  VOID  the decoy had ended before his member was killed: run it again'); return
    tk = re.search(r'EXAM: a decoy closed for the host: (\d+) conversations, (\d+) sessions told BYE', r['tx'])
    ok = bool(r['rdy'] and r['j'] and tk and int(tk.group(1)) == 1 and 'for the host: ' in rec_end(r['rt']) and 'EXAM CHOOSE: 1 decoys closed for the host' in r['tx']
              and len(r['ends']) == 2 and r['ends'][1] is not None and r['ends'][1].get('reason') == 'done' and r['rc'] == 0)
    result('SX14c', ok, 'ready %s; the decoy joined %s; the take\'s line %s; its end "%s"; his second answer %s; exit %s' % (
        r['rdy'], r['j'], tk and tk.group(0), rec_end(r['rt'])[:140], r['ends'][1:] and r['ends'][1] and r['ends'][1].get('reason'), r['rc']))
def case_sx14d():   # round 978: SX14a with the switch unset: the decoy's sessions are his given members' (today's); nothing of the switch in his log; his events those of the run with the switch
    r = run14('SX14d', 2); a = run14('SX14d-on', 2, CH978); dp = ports978(r['lt'])
    ok = bool(r['rdy'] and a['rdy'] and r['j'] and dp and dp <= r['his'] and 'given at the start' in r['lt'] and 'EXAM CHOOSE' not in r['tx'] and 'chosen for a decoy off' not in r['lt'] + r['tx']
              and len(r['ev']) == len(a['ev']) and [x.get('ev') for x in r['ev']] == [x.get('ev') for x in a['ev']] and [x for x in r['ev'] if x.get('ev') != 'words'] == [x for x in a['ev'] if x.get('ev') != 'words']
              and ''.join(x.get('text', '') for x in r['ev'] if x.get('ev') == 'words') == ''.join(x.get('text', '') for x in a['ev'] if x.get('ev') == 'words') and done_all(r['ends'], 2) and r['rc'] == 0 and a['rc'] == 0)
    result('SX14d', ok, 'ready %s and %s; its ports %s, his %s; "given at the start" %s; EXAM CHOOSE in his log %s; his events %d and %d with the switch; exits %s and %s' % (
        r['rdy'], a['rdy'], sorted(dp), sorted(r['his']), 'given at the start' in r['lt'], 'EXAM CHOOSE' in r['tx'], len(r['ev']), len(a['ev']), r['rc'], a['rc']))
def case_sx41l():   # round 885 (8q HS3.3e2b (8)): SX41a's frame with the exam's share: its T_ENDC, its member's T_WACK, its PARK and its end line before its catch-up in his pause 2
    w = World('SX41l'); r = run47(w, env=sx41_exam(w), m_env=SX41_HELD, mid=sx41_mid(w, r"D_PROMPT's abandon: block 1's answer in"), turns=2, waits=(None, r'answer 1: \w+ after \d+ words'))
    wp = World('SX41l-plain'); p = run47(wp, env=sx41_exam(wp), m_env=SX41_HELD, decoy=False, turns=2, mid=sx41_plain_mid())
    lt, rt, st = r['lt'], r['rt'], r['st']; np_ = sx41_np(lt); tf = sx41_first(st); ta = st.get('ta'); an = dk_answers(rt)
    ab = re.search(r"D_PROMPT's abandon at block 1, the prompt \((\d+) positions\): his op queued while member \d+ works", lt)
    cu = re.search(r"its catch-up in his pause 2: HPARK back, the same bytes; the prompt's front kept \(no rollback, nothing computed again\); step 0 resolved on block 1's member \d+'s kept answer", lt)
    ec = list(re.finditer(r'EXAM answer 1: T_ENDC to (\d+) members \(form (\w), n_h (\d+), n_vh (\d+); (\d+) gave no vote of it, (\d+) did not say "wit"\)', lt))
    wk = list(re.finditer(r"EXAM answer 1: member \d+ \(port \d+\)'s T_WIT: status (\d) \([^\n]*?\), arrival (\d+) ms; its T_WACK sent", lt))
    eo, eg = sx41_end(lt, np_)
    seq = bool(len(ec) == 1 and len(wk) == 1 and eg['ia'] < ec[0].start() < wk[0].start() < eg['ipk'])   # the answer, its T_ENDC, its member's T_WACK, its PARK
    ok = bool(r['rdy'] and st.get('j') and ab and np_ and int(ab.group(1)) == np_ and tf and ta and tf < ta and cu and eo and seq and sx41_kept(lt, np_)[0]   # round 886
              and ec[0].group(1) == '1' and ec[0].group(5) == '0' and ec[0].group(6) == '0' and eg['end'][2].startswith("its T_ENDCs of answer 1 to 1 members (the commitment made off the head's lock in ")
              and an and an[0][0] == '1' and an[0][1] == 'stopped' and an[0][3] == '2' and 'a stall at his op' not in rec_end(rt) and 'a stall at his op' not in lt
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    tpl = sx41_dt(p['st']); tdk = tf and round(tf - st['tm'], 2)
    result('SX41l', ok, 'ready %s; JOINING done seen %s; the abandon %s (the prompt %s positions); his first words of T2 %s s after his op, the held answer\'s line %s s after it; the plain run\'s %s s (the decoy\'s cost %s s); its T_ENDC lines %s; its member\'s T_WACK lines %s (status, arrival ms); the answer, T_ENDC, T_WACK, PARK in order %s; %s; its catch-up %s; its answers %s; its end "%s"; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], st.get('j'), bool(ab), np_, tdk, ta and round(ta - st['tm'], 2), tpl, round(tdk - tpl, 2) if tdk is not None and tpl is not None else None,
        [x.groups() for x in ec], [x.groups() for x in wk], seq, sx41_end_txt(eo, eg), bool(cu), an, rec_end(rt)[:120], 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']) + '; the kept rows %s' % (sx41_kept(lt, np_),))   # round 886

# ---- round 886 (block-layer-spec 8q "HS3.3e2c, as specified" (9)): the kept rows' room and lock; D_PROMPT at the gate's closing
def case_sx18cd(name, kf, cause):   # SX41a's frame with MT_BLOCK_TEST_KEEP_FAIL=kf: its rows not kept (cause): CLOSED at its prompt's end
    w = World(name); r = run47(w, env={'MT_BLOCK_TEST_KEEP_FAIL': kf}, m_env=SX41_HELD, mid=sx41_mid(w), turns=2, waits=(None, r"CLOSED: its catch-up's rows not kept at its prompt's end"))
    wp = World(name + '-plain'); p = run47(wp, m_env=SX41_HELD, decoy=False, turns=2, mid=sx41_plain_mid())
    lt, rt, st = r['lt'], r['rt'], r['st']; np_ = sx41_np(lt); re_ = rec_end(rt); sw = '%s (MT_BLOCK_TEST_KEEP_FAIL=%s, a test switch)' % (cause, kf)
    nk = lt.find("D_PROMPT's abandon: its catch-up's rows not kept: %s: its contexts cleared, not parked; CLOSED at its prompt's end" % sw)
    ab = re.search(r"D_PROMPT's abandon at block 1, the prompt \((\d+) positions\): his op queued while member \d+ works \(its deadline in -?\d+ ms\); its \d+ contexts cleared, not parked \(its catch-up's rows not kept\)", lt)
    en = re.search(r"D_PROMPT's abandon: its end at the prompt's end, on the I/O thread \d+ ms after its last answer: the votes' wait \d+ ms; no commitment \(MT_BLOCK_EXAM_SHARE off\); no T_PARK: BYE to (\d+) sessions, its catch-up's rows not kept \(" + re.escape(sw) + r"\): CLOSED", lt)
    want = "EXAM DECOY: 1 prompts' catch-up rows not kept (the room %d, the lock %d): those decoys CLOSED at their prompt's end" % ((1, 0) if kf == '1' else (0, 1))
    cl = [l for l in r['tx'].splitlines() if "prompts' catch-up rows not kept" in l]; hd = [l for l in his_lines(r['tx']).splitlines() if 'DECOY' in l]
    ok = bool(r['rdy'] and st.get('j') and np_ and ab and 0 <= nk < ab.start() and int(ab.group(1)) == np_ and en and en.group(1) == '1' and ab.start() < en.start()
              and ("its rows not kept (" + sw + "): no catch-up") in lt   # round 888 (8q RD (3)): the I/O thread's words
              and not re.search(r'^PARK: ', lt, re.M) and 'its catch-up in his pause' not in lt and "its catch-up's rows: " not in lt and re_.startswith("CLOSED: its catch-up's rows not kept at its prompt's end (" + sw)
              and 'a stall' not in lt + rt and len(cl) == 1 and want in cl[0] and len(hd) == 1
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'])
    result(name, ok, 'ready %s; JOINING done seen %s; the prompt %s positions; the rows\' line %s; the abandon cleared, not parked %s; the end line %s (BYE to %s sessions); a PARK line %s; a catch-up %s; its end "%s"; his count line %s; his DECOY lines %d; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], st.get('j'), np_, nk >= 0, bool(ab), bool(en), en and en.group(1), bool(re.search(r'^PARK: ', lt, re.M)), 'its catch-up in his pause' in lt, re_[:150], [x[x.find('EXAM DECOY'):][:140] for x in cl], len(hd),
        'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))
def sx41_gate_mid(w, op, after, settle=None):   # one second after JOINING done the offer's battery (the gate closes, no op of his); `after` seen, the offer cleared
    def mid(h, st):
        st['h'] = h; st['j'] = dk_wait(w, h, r'JOINING done', 120); time.sleep(1.0); offer_put(op, ['battery'], seq=2); st['tg'] = time.time()
        st['a'] = dk_wait(w, h, after, 60); offer_put(op, [], seq=3)
        if settle: time.sleep(settle)
        st['tm'] = time.time()
    return mid
def case_sx41g():   # SX41a's frame, no op of his during the prompt: the gate's closing cuts its wait: the abandon, its end, then his T2 and its catch-up in his pause 2
    w = World('SX41g'); op = os.path.join(w.d, 'offer.json'); offer_put(op, [], seq=1)
    r = run47(w, env={'MT_BLOCK_OFFER': op}, m_env=SX41_HELD, mid=sx41_gate_mid(w, op, r"D_PROMPT's abandon: its end at the prompt's end"), turns=2, waits=(None, r'answer 1: \w+ after \d+ words'))
    wp = World('SX41g-plain'); opp = os.path.join(wp.d, 'offer.json'); offer_put(opp, [], seq=1)
    p = run47(wp, env={'MT_BLOCK_OFFER': opp}, m_env=SX41_HELD, decoy=False, turns=2, mid=sx41_plain_mid())
    lt, rt, st = r['lt'], r['rt'], r['st']; np_ = sx41_np(lt); an = dk_answers(rt)
    gl = re.findall(r'the gate closed: ([^\n]*)', lt)
    ab = re.search(r"D_PROMPT's abandon at block 1, the prompt \((\d+) positions\): the gate closed \(the offer: battery\) while member \d+ works", lt)
    eo, eg = sx41_end(lt, np_); kp = sx41_kept(lt, np_); ie = lt.find("its end at the prompt's end"); ih = lt.find('the gate holds again'); ic = lt.find('its catch-up in his pause 2: ')
    ok = bool(r['rdy'] and st.get('j') and st.get('a') and np_ and ab and int(ab.group(1)) == np_ and len(gl) == 1 and gl[0].startswith('the offer: battery (design 3.4 (3))') and kp[0] and eo
              and 0 <= ie < ih < ic and 'his op queued while' not in lt and 'a stall' not in lt + rt and an and an[0][0] == '1' and an[0][1] == 'stopped' and an[0][3] == '2'
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX41g', ok, 'ready %s; JOINING done seen %s; the end seen %s; the gate\'s lines %s; the abandon at the gate\'s closing %s (the prompt %s positions); the kept rows %s; %s; its end, the gate again, its catch-up in order %s; its answers %s; its end "%s"; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], st.get('j'), st.get('a'), [x[:60] for x in gl], bool(ab), np_, kp, sx41_end_txt(eo, eg), 0 <= ie < ih < ic, an, rec_end(rt)[:120], 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))
def case_sx41m():   # SX41c's frame (the hand-over held 4 s), the gate closed meanwhile with no op of his: its prompt not sent
    w = World('SX41m'); op = os.path.join(w.d, 'offer.json'); offer_put(op, [], seq=1)
    r = run47(w, env={'MT_BLOCK_OFFER': op, 'MT_BLOCK_TEST_PROMPT_HOLD_MS': '4000'}, mid=sx41_gate_mid(w, op, r'its prompt not sent: '), turns=2)
    wp = World('SX41m-plain'); p = run47(wp, decoy=False, turns=2)
    lt, re_ = r['lt'], rec_end(r['rt'])
    ok = bool(r['rdy'] and r['st'].get('j') and r['st'].get('a') and re_.startswith('CLOSED: its prompt not sent: the gate: the offer: battery (no row of it written to any member')
              and re.search(r'its prompt not sent: the gate: the offer: battery; its \d+ messages never handed over', lt) and 'DROP:' not in lt and 'a stall' not in lt
              and "D_PROMPT's abandon" not in lt and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX41m', ok, 'ready %s; JOINING done seen %s; not sent seen %s; its end "%s"; a DROP line %s; a stall %s; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], r['st'].get('j'), r['st'].get('a'), re_[:150], 'DROP:' in lt, 'a stall' in lt, 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))
def case_sx41n():   # SX41b's frame (two blocks, block 1's prompt answer held), the gate's closing while block 1 works, no op of his: a stall
    w = World('SX41n'); op = os.path.join(w.d, 'offer.json'); offer_put(op, [], seq=1)
    r = run41b(w, mid=sx41_gate_mid(w, op, r'CLOSED: a stall at the gate'), env={'MT_BLOCK_OFFER': op}); wp = World('SX41n-plain'); p = run41b(wp, decoy=False)
    lt, re_ = r['lt'], rec_end(r['rt'])
    ok = bool(r['rdy'] and r['st'].get('j') and r['st'].get('a') and re_.startswith("CLOSED: a stall at the gate's closing: block 2 owed the prompt's rows (a forward block 1's answer makes due; the gate: the offer: battery; design 3.3")
              and "the gate's closing (the offer: battery) during its prompt while block 1 works: block 2 owed the prompt's rows" in lt and "D_PROMPT's abandon" not in lt
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 2) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX41n', ok, 'ready %s; JOINING done seen %s; the stall seen %s; its end "%s"; his events %s the plain run\'s (%d and %d); exit %s' % (
        r['rdy'], r['st'].get('j'), r['st'].get('a'), re_[:190], 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))

# ---- round 917 (block-layer-spec 8q, HS3.3e2d (13)): a later turn's prompt at his op and the gate; MT_BLOCK_MTP 0 throughout (each step one row)
T4 = 'And one it would let in.'
H917 = {'MT_BLOCK_TEST_ANSWER_DELAY_MS': '3000:2:p2'}   # the member's second session (the decoy's): its answer to its second message of more than 8 rows (its turn 2's prompt) held 3 s
HOLD2 = r'TEST ANSWER DELAY session \d+ \(its join 2 here\): its answer to its step \d+ \(its message 2 of more than 8 rows\) held'   # the member's hold line: the turn's prompt handed over
DK_T2 = r'woken in his pause 2: HPARK back, the same bytes; its turn 2'   # the forced decoy's turn 2 begins in his pause 2
EXE915 = os.path.join(TREE, r'llama.cpp-mt-r915\mt-block-r915.exe')   # v2.227: SX41h's baseline
def hashes917(lt): return [(int(a), int(b), c) for a, b, c in re.findall(r"its conversation at answer (\d+)'s end: (\d+) tokens, their hash ([0-9a-f]{16}) \(BLAKE2b-64 of its tokens", lt)]
def hash917(lt, j): x = [(n_, c) for a, n_, c in hashes917(lt) if a == j]; return x[-1] if x else None   # its last line at answer j's end: (tokens, hash)
def obs917(p):   # the member's observe file split by session (a parked session frees its slot: both write "s0"): {session k: [(type, id, pos0, rows)]}, [0, 1, ...]
    # round 917's mend: each line's ms count from its own session's greeting and the lines come in their real order; a HELLO opens a
    # session at the real time of the line before it; a line goes to the session whose greeting plus its ms comes first at or after the
    # line before it (1.5 s back allowed for the greeting's estimate)
    ses, order, g = {}, [], []; rt = 0.0
    try: L = open(p, encoding='utf-8', errors='replace').read().splitlines()
    except OSError: L = []
    for l in L:
        f = l.split(' ')
        try: ms = float(f[0])
        except ValueError: continue
        if len(f) >= 3 and f[1] == 'HELLO': g.append(rt); order.append(len(g) - 1); ses[len(g) - 1] = []; continue
        if len(f) == 6 and g:
            c = [(ms + g[k] - rt, k) for k in range(len(g)) if ms + g[k] >= rt - 1500.0]
            if not c: continue
            k = min(c)[1]; rt = max(rt, ms + g[k]); ses[k].append((f[1], int(f[2]), int(f[3]), int(f[4])))
    return ses, order
def ev_upto(ev, n):   # his events up to his n-th answer's end
    k = 0
    for i, x in enumerate(ev):
        if x.get('ev') == 'end':
            k += 1
            if k == n: return ev[:i + 1]
    return None
def run917(w, steps, env=None, m_env=None, decoy=True, exe=None, two=False, obs=True):
    # one head-serve (MT_BLOCK_MTP 0): one block of one member, or two (two: SX41b's cut at 32, m_env block 1's); the steps in order:
    # ('t', text, mw) his turn, its end waited for; ('w', rx[, s]) and ('wm', rx[, s]) until the decoy's (block 1's member's) log matches rx;
    # ('s', s) a sleep; ('m', key) st[key] the time now; ('a', key, rx) a watcher: st[key] the time the decoy's log first matches rx; ('f', fn) fn(h, st)
    ob = os.path.join(w.d, 'm1.obs') if obs else None; me = dict(m_env or {})
    if ob: me['MT_BLOCK_OBSERVE'] = ob
    if two: m = w.member('m1', dict(me, LLAMA_MT_PART='4:25:32'), 25, 32, exe=exe); ms_ = [m, w.member('m2', {'LLAMA_MT_PART': '4:32'}, 32, exe=exe)]; om = open_msg([[m.addr()], [ms_[1].addr()]], cuts=[32])
    else: m = w.member('m1', me, exe=exe); ms_ = [m]; om = open_msg([m.addr()])
    e = dict(SX15_ENV); e['MT_BLOCK_MTP'] = '0'; e.update(dk_env(w) if decoy else {}); e.update(env or {})
    h = Head(w.d, 'h', e, exe=exe); h.send(om); rdy = h.wait(evk('ready'), 240)[1] is not None; ends = []; st = {'h': h}; ws = []
    def m_wait(rx, limit):
        t0 = time.time()
        while time.time() - t0 < limit:
            if re.search(rx, m.text()): return True
            if h.p.poll() is not None: break
            time.sleep(0.05)
        return re.search(rx, m.text()) is not None
    def watch(key, rx):
        t0 = time.time()
        while time.time() - t0 < 300:
            if re.search(rx, dk_read(w)[0]): st[key] = time.time(); return
            if h.p.poll() is not None: return
            time.sleep(0.1)
    if rdy:
        for s in steps:
            if s[0] == 't': ends.append(turn(h, s[1], mw=s[2], limit=300))
            elif s[0] == 'w': ws.append(dk_wait(w, h, s[1], s[2] if len(s) > 2 else 150))
            elif s[0] == 'wm': ws.append(m_wait(s[1], s[2] if len(s) > 2 else 150))
            elif s[0] == 's': time.sleep(s[1])
            elif s[0] == 'm': st[s[1]] = time.time()
            elif s[0] == 'a': threading.Thread(target=watch, args=(s[1], s[2]), daemon=True).start()
            elif s[0] == 'f': s[1](h, st)
        time.sleep(0.5)
    rc = h.close(); time.sleep(0.3); ml = m.text()
    for x in ms_: x.kill()
    w.stop(); lt, rt, nd = dk_read(w)
    evs = [{k: v for k, v in x.items() if k not in ('_t', 'ms')} for x in h.ev if x.get('ev') in ('words', 'retract', 'end')]
    return {'rdy': rdy, 'ends': ends, 'rc': rc, 'ml': ml, 'lt': lt, 'rt': rt, 'nd': nd, 'st': st, 'tx': h.text(), 'ev': evs, 'ws': ws, 'obs': obs917(ob) if ob else ({}, [])}
R917 = {}
def ref917():   # the reference: the forced decoy's answer 1 in his pause 1, its answer 2 in his pause 2, no op of his during its prompts
    if 'ref' not in R917: w = World('SX41h-ref'); R917['ref'] = run917(w, [('t', T1, 24), ('w', r'answer 1: done after'), ('t', T2, 12), ('w', r'D_DONE')]); log('SX41h-ref: ready %s, waits %s, its answers %s, its hash lines %s, the slots %s' % (
        R917['ref']['rdy'], R917['ref']['ws'], dk_answers(R917['ref']['rt']), hashes917(R917['ref']['lt']), R917['ref']['obs'][1]))
    return R917['ref']
def plain917():   # his four turns with no decoy (the same switches)
    if 'plain' not in R917: w = World('SX41h-plain'); R917['plain'] = run917(w, [('t', T1, 24), ('s', 1.0), ('t', T2, 12), ('s', 1.0), ('t', T3, 12), ('s', 1.0), ('t', T4, 12)], m_env=H917, decoy=False, obs=False)
    return R917['plain']
def ab917(lt, p, who=r'his op queued'):   # its turn 2's prompt's abandon at block 1 (8q HS3.3e2d (b)), its catch-up in his pause p: (its checks hold, its reading)
    ab = re.search(r"D_PROMPT's abandon at block 1, its turn 2's prompt \((\d+) positions from (\d+)\): " + who + r" while member \d+ works \(its deadline in -?\d+ ms\); HPARK out its \d+ contexts at its turn prompt's end \([\d.]+ MB\), no rollback; its object out, his in, the baton his; its answer collected on the I/O thread, a catch-up owed \(block-layer-spec 8q, HS3\.3e1 \(b\), HS3\.3e2d \(b\)\)", lt)
    if not ab: return False, {'ab': None, 'ie': -1, 'ic': -1}
    n, p0 = int(ab.group(1)), int(ab.group(2)); up = p0 + n
    kl = list(re.finditer(r"D_PROMPT's abandon: its catch-up's rows: ([\d.]+) MB \((\d+) positions in (\d+) buffers\), the room read \(\d+ MB free, 3,072 MB kept \+ [\d.]+ MB\), locked in RAM", lt))
    pk = [x for x in re.finditer(r'PARK: \d+ members told to park the conversation in their RAM \(upto (\d+) positions\)', lt) if int(x.group(1)) == up]
    en = list(re.finditer(r"D_PROMPT's abandon: its end at its turn prompt's end, on the I/O thread (\d+) ms after its last answer: the votes' wait (\d+) ms; ([^;\n]*); T_PARK \(upto (\d+)\) to (\d+) sessions; its catch-up owed, sending none \(block-layer-spec 8q, HS3\.3e2b\)", lt))
    cu = re.search(r"its catch-up in his pause %d: HPARK back, the same bytes; its turn 2's prompt's front kept \(no rollback, nothing computed again\); step \d+ resolved on block 1's member \d+'s kept answer: the tail, the heads and MTP, its answer 2's first word; its answer stops at this step \(block-layer-spec 8q, HS3\.3e2d \(b\), PR-I3\); its votes' wait, T_ENDCs and T_PARKs were its turn prompt's end's: none here \(HS3\.3e2b\)" % p, lt)
    g = en[0] if len(en) == 1 else None
    order = bool(g and cu and len(pk) == 1 and ab.start() < pk[0].start() < g.start() < cu.start())
    ok = bool(len(kl) == 1 and int(kl[0].group(2)) == n and kl[0].start() < ab.start() and g and int(g.group(4)) == up and g.group(5) == '1' and g.group(3) == 'no commitment (MT_BLOCK_EXAM_SHARE off)' and order)
    return ok, {'ab': (n, p0), 'kept': [x.groups()[:3] for x in kl], 'parks at p0 + n': len(pk), 'end': g and g.groups(), 'catch-up': bool(cu), 'order': order, 'ie': g.start() if g else -1, 'ic': cu.start() if cu else -1}
SEQ917 = [('t', T1, 24), ('w', r'answer 1: done after'), ('t', T2, 12), ('w', DK_T2), ('wm', HOLD2), ('s', 0.5)]   # his T3 next, while block 1 holds its answer to the turn's prompt
def case_sx41h():   # its turn 2's prompt's answer held 3 s; his T3 meanwhile: the abandon, its catch-up in pause 3 (1 word), his T4: its continue in pause 4, D_DONE; its hashes the reference's
    ref = ref917(); pl = plain917(); w = World('SX41h')
    r = run917(w, SEQ917 + [('m', 'tm'), ('a', 'ta', r"D_PROMPT's abandon: block 1's answer in"), ('t', T3, 12), ('w', r'answer 2: stopped after'), ('t', T4, 12), ('w', r'D_DONE')], m_env=H917, obs=False)
    lt, rt, st = r['lt'], r['rt'], r['st']; ok_ab, g = ab917(lt, 3); an = dk_answers(rt); tf = sx41_first(st); ta = st.get('ta')
    h1, h2, f1, f2 = hash917(lt, 1), hash917(lt, 2), hash917(ref['lt'], 1), hash917(ref['lt'], 2)
    ok = bool(r['rdy'] and all(r['ws']) and ok_ab and len(an) == 3 and an[0][:2] == ('1', 'done') and an[0][3] == '1' and an[1] == ('2', 'stopped', 1, '3') and an[2][:2] == ('2', 'done') and an[2][3] == '4'
              and rec_end(rt).startswith('D_DONE') and f1 and f2 and h1 == f1 and h2 == f2 and tf and ta and tf < ta and 'a stall' not in lt + rt
              and done_all(r['ends'], 4) and r['rc'] == 0 and r['nd'] == 1 and pl['rdy'] and done_all(pl['ends'], 4) and r['ev'] == pl['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX41h', ok, 'ready %s; waits %s; the abandon %s; its answers %s; its end "%s"; its hashes at answers 1 and 2 %s and %s, the reference\'s %s and %s; his first words of T3 %s s after his op, the held answer\'s line %s s after it; his events %s the plain run\'s (%d and %d); exit %s; %s' % (
        r['rdy'], r['ws'], ok_ab, an, rec_end(rt)[:100], h1, h2, f1, f2, tf and round(tf - st['tm'], 2), ta and round(ta - st['tm'], 2), 'EQUAL to' if r['ev'] == pl['ev'] else 'NOT', len(r['ev']), len(pl['ev']), r['rc'], g) + '; ' + sx41_times(lt))
def case_sx41h_base():   # SX41h's baseline on v2.227 (no pK there): the member's hold from its turn 2's prompt's message on, its number from the reference's observe file
    ref = ref917(); ses, order = ref['obs']; dec = order[1] if len(order) >= 2 else None
    stp = [x for x in ses.get(dec, []) if x[0] == 'STEP']; big = [i for i, x in enumerate(stp) if x[3] > 8]; K = big[1] + 1 if len(big) >= 2 else None
    if not K or not os.path.exists(EXE915): result('SX41h-b', False, 'not run: K %s from the reference\'s observe (the slots %s); %s there %s' % (K, order, EXE915, os.path.exists(EXE915))); return
    w = World('SX41h-b'); hk = r'TEST ANSWER DELAY session \d+ \(its join 2 here\): its answer to its step %d held' % K
    r = run917(w, [('t', T1, 24), ('w', r'answer 1: done after'), ('t', T2, 12), ('w', DK_T2), ('wm', hk), ('m', 'th'), ('s', 0.5), ('m', 'tm'), ('t', T3, 12), ('w', r'answer 2: stopped after', 60)],
               m_env={'MT_BLOCK_TEST_ANSWER_DELAY_MS': '3000:2:%d' % K}, exe=EXE915, obs=False)
    st = r['st']; tf = sx41_first(st); th = st.get('th')
    ok = bool(r['rdy'] and all(r['ws'][:3]) and "D_PROMPT's abandon" not in r['lt'] and tf and th and tf - th >= 2.5 and done_all(r['ends'], 3) and r['rc'] == 0)
    result('SX41h-b', ok, 'v2.227 (%s); K %d (the decoy\'s slot %s in the reference: its STEPs of more than 8 rows at %s); ready %s; waits %s; an abandon line %s; his first words of T3 %s s after the hold\'s line (%s s after his op); its answers %s; its end "%s"; exit %s' % (
        os.path.basename(EXE915), K, dec, [i + 1 for i in big], r['rdy'], r['ws'], "D_PROMPT's abandon" in r['lt'], tf and th and round(tf - th, 2), tf and round(tf - st['tm'], 2), dk_answers(r['rt']), rec_end(r['rt'])[:100], r['rc']))
def case_sx41i():   # its turn 2's hand-over held 4 s (MT_BLOCK_TEST_PROMPT_HOLD_MS=4000:2), his T3 meanwhile: not sent, D_PARKED owed; handed over in pause 3, answer 2 whole
    ref = ref917(); pl = plain917(); w = World('SX41i')
    r = run917(w, [('t', T1, 24), ('w', r'answer 1: done after'), ('t', T2, 12), ('w', DK_T2), ('s', 1.0), ('t', T3, 12), ('w', r"its turn 2's prompt handed over in his pause 3"), ('w', r'D_DONE')],
               env={'MT_BLOCK_TEST_PROMPT_HOLD_MS': '4000:2'})
    lt, rt = r['lt'], r['rt']; an = dk_answers(rt)
    ns = re.search(r"its turn 2's prompt not sent: his op; its (\d+) messages \((\d+) positions from (\d+)\) kept with its step, never handed over; HPARK out its \d+ contexts at the turn prompt's end \([\d.]+ MB\); its object out, his in, the baton his; D_PARKED, its turn owed \(block-layer-spec 8q, HS3\.3e2d \(a\)\)", lt)
    ho = re.search(r"its turn 2's prompt handed over in his pause 3: HPARK back, the same bytes; its (\d+) messages as computed \(block-layer-spec 8q, HS3\.3e2d \(a\)\)", lt)
    ses, order = r['obs']; dec = order[1] if len(order) >= 2 else None; L = ses.get(dec, []); view = None
    if ns:
        n, p0 = int(ns.group(2)), int(ns.group(3)); at = [i for i, x in enumerate(L) if x[0] == 'STEP' and x[2] == p0]
        view = (len(at) == 1 and L[at[0]][3] == n and at[0] > 0 and L[at[0] - 1][0] == '?' and L[at[0] - 1][2] == p0, [L[i] for i in range(max(0, at[0] - 2), min(len(L), at[0] + 2))] if at else L[-3:])
    h2, f2 = hash917(lt, 2), hash917(ref['lt'], 2)
    ok = bool(r['rdy'] and all(r['ws']) and ns and ho and ns.group(1) == ho.group(1) and view and view[0] and 'DROP:' not in lt and 'a stall' not in lt + rt and "D_PROMPT's abandon" not in lt
              and len(an) == 2 and an[0][:2] == ('1', 'done') and an[0][3] == '1' and an[1][:2] == ('2', 'done') and an[1][3] == '3' and rec_end(rt).startswith('D_DONE') and f2 and h2 == f2
              and done_all(r['ends'], 3) and r['rc'] == 0 and r['nd'] == 1 and pl['rdy'] and r['ev'] == ev_upto(pl['ev'], 3) and 'DECOY' not in his_lines(r['tx']))
    result('SX41i', ok, 'ready %s; waits %s; not sent %s; handed over %s; at the member (slot %s; the slots %s): its turn\'s STEP once at p0 after its T_PARK %s; its answers %s; its end "%s"; its hash at answer 2 %s, the reference\'s %s; a DROP line %s; a stall %s; his events %s the plain run\'s first three answers\'; exit %s' % (
        r['rdy'], r['ws'], ns and ns.groups(), ho and ho.groups(), dec, order, view, an, rec_end(rt)[:100], h2, f2, 'DROP:' in lt, 'a stall' in lt + rt, 'EQUAL to' if r['ev'] == ev_upto(pl['ev'], 3) else 'NOT', r['rc']))
def case_sx41j():   # two blocks of one member each, block 1's answer to its turn 2's prompt held; his T3 meanwhile: a stall at once (a forward due)
    w = World('SX41j'); r = run917(w, SEQ917 + [('t', T3, 12), ('w', r'CLOSED: a stall at his op', 30)], m_env=H917, two=True, obs=False)
    wp = World('SX41j-plain'); p = run917(wp, [('t', T1, 24), ('s', 1.0), ('t', T2, 12), ('s', 1.0), ('t', T3, 12)], m_env=H917, two=True, decoy=False, obs=False)
    lt, re_ = r['lt'], rec_end(r['rt'])
    ok = bool(r['rdy'] and all(r['ws']) and re_.startswith("CLOSED: a stall at his op: block 2 owed its turn 2's prompt's rows (a forward block 1's answer makes due; design 3.3; block-layer-spec 8q, HS3.3e2d (c))")
              and "his op during its turn 2's prompt while block 1 works: block 2 owed its turn 2's prompt's rows" in lt and "D_PROMPT's abandon" not in lt
              and done_all(r['ends'], 3) and r['rc'] == 0 and r['nd'] == 1 and p['rdy'] and done_all(p['ends'], 3) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX41j', ok, 'ready %s; waits %s; its end "%s"; his events %s the plain run\'s (%d and %d); exit %s' % (r['rdy'], r['ws'], re_[:200], 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc']))
def case_sx41o():   # SX41h's frame, the offer's battery during its turn 2's prompt (no op of his): the abandon at the gate's closing; the offer cleared, his T3, its catch-up in pause 3
    w = World('SX41o'); op = os.path.join(w.d, 'offer.json'); offer_put(op, [], seq=1)
    r = run917(w, SEQ917 + [('f', lambda h, st: offer_put(op, ['battery'], seq=2)), ('w', r"D_PROMPT's abandon: its end at its turn prompt's end", 60), ('f', lambda h, st: offer_put(op, [], seq=3)),
                            ('t', T3, 12), ('w', r'answer 2: stopped after')], env={'MT_BLOCK_OFFER': op}, m_env=H917, obs=False)
    wp = World('SX41o-plain'); opp = os.path.join(wp.d, 'offer.json'); offer_put(opp, [], seq=1)
    p = run917(wp, [('t', T1, 24), ('s', 1.0), ('t', T2, 12), ('s', 1.0), ('f', lambda h, st: offer_put(opp, ['battery'], seq=2)), ('s', 3.0), ('f', lambda h, st: offer_put(opp, [], seq=3)), ('t', T3, 12)],
               env={'MT_BLOCK_OFFER': opp}, m_env=H917, decoy=False, obs=False)
    lt, rt = r['lt'], r['rt']; ok_ab, g = ab917(lt, 3, r'the gate closed \(the offer: battery\)'); an = dk_answers(rt)
    gl = re.findall(r'the gate closed: ([^\n]*)', lt); ih = lt.find('the gate holds again')
    ok = bool(r['rdy'] and all(r['ws']) and ok_ab and len(gl) == 1 and gl[0].startswith('the offer: battery (design 3.4 (3))') and g['ie'] < ih < g['ic'] and 'his op queued while' not in lt
              and 'a stall' not in lt + rt and len(an) == 2 and an[1] == ('2', 'stopped', 1, '3') and done_all(r['ends'], 3) and r['rc'] == 0 and r['nd'] == 1
              and p['rdy'] and done_all(p['ends'], 3) and r['ev'] == p['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX41o', ok, 'ready %s; waits %s; the abandon at the gate\'s closing %s; the gate\'s lines %s; its end, the gate again, its catch-up in order %s; its answers %s; its end "%s"; his events %s the plain run\'s (%d and %d); exit %s; %s' % (
        r['rdy'], r['ws'], ok_ab, [x[:60] for x in gl], g['ie'] < ih < g['ic'], an, rec_end(rt)[:100], 'EQUAL to' if r['ev'] == p['ev'] else 'NOT', len(r['ev']), len(p['ev']), r['rc'], g))
def case_sx41p():   # SX41i's frame (the hand-over held 4 s), the offer's battery one second after "its turn 2" in place of his T3: not sent, D_PARKED owed; his close while the gate stays closed
    w = World('SX41p'); op = os.path.join(w.d, 'offer.json'); offer_put(op, [], seq=1)
    r = run917(w, [('t', T1, 24), ('w', r'answer 1: done after'), ('t', T2, 12), ('w', DK_T2), ('s', 1.0), ('f', lambda h, st: offer_put(op, ['battery'], seq=2)), ('w', r'D_PARKED, its turn owed', 60), ('s', 1.0)],
               env={'MT_BLOCK_OFFER': op, 'MT_BLOCK_TEST_PROMPT_HOLD_MS': '4000:2'})
    lt, rt = r['lt'], r['rt']; re_ = rec_end(rt)
    ns = re.search(r"its turn 2's prompt not sent: the gate: the offer: battery; its (\d+) messages \((\d+) positions from (\d+)\) kept with its step, never handed over; [^\n]*D_PARKED, its turn owed \(block-layer-spec 8q, HS3\.3e2d \(a\)\)", lt)
    cl = "CLOSED: his close, its turn 2's prompt owed (no row of it written to any member: not a stall; block-layer-spec 8q, HS3.3e2d (a))"
    ses, order = r['obs']; dec = order[1] if len(order) >= 2 else None; L = ses.get(dec, []); p0 = int(ns.group(3)) if ns else None
    nostep = p0 is not None and dec is not None and not any(x[0] == 'STEP' and x[2] >= p0 for x in L); bye = any(x[0] == 'BYE' for x in L)
    ok = bool(r['rdy'] and all(r['ws']) and ns and re_.startswith(cl) and (cl + ' (its sessions told BYE') in lt and nostep and bye and not re.search(r'(?<!not )a stall', lt + rt) and "D_PROMPT's abandon" not in lt
              and done_all(r['ends'], 2) and r['rc'] == 0 and r['nd'] == 1 and 'DECOY' not in his_lines(r['tx']))
    result('SX41p', ok, 'ready %s; waits %s; not sent at the gate %s; its end "%s"; told BYE in its end line %s; at the member (slot %s): no STEP from p0 %s, a BYE %s (its last lines %s); a stall %s; exit %s' % (
        r['rdy'], r['ws'], ns and ns.groups(), re_[:150], (cl + ' (its sessions told BYE') in lt, dec, nostep, bye, L[-3:], bool(re.search(r'(?<!not )a stall', lt + rt)), r['rc']))
def case_sx41q():   # SX41a's frame (his T2 during its first prompt, held 3 s by 3000:2:p1; its catch-up in pause 2), his T3: its continue in pause 3, his T4: its turn 2 in pause 4; its hashes the reference's
    ref = ref917(); pl = plain917(); w = World('SX41q')
    r = run917(w, [('t', T1, 24), ('w', r'JOINING done'), ('s', 1.0), ('t', T2, 12), ('w', r'answer 1: stopped after'), ('t', T3, 12), ('w', r'answer 1: done after'), ('t', T4, 12), ('w', r'D_DONE')],
               m_env={'MT_BLOCK_TEST_ANSWER_DELAY_MS': '3000:2:p1'}, obs=False)
    lt, rt = r['lt'], r['rt']; an = dk_answers(rt)
    cu = re.search(r"its catch-up in his pause 2: HPARK back, the same bytes; the prompt's front kept \(no rollback, nothing computed again\); step 0 resolved on block 1's member \d+'s kept answer", lt)
    w3 = 'woken in his pause 3: HPARK back, the same bytes; a continue' in lt; w4 = 'woken in his pause 4: HPARK back, the same bytes; its turn 2' in lt
    h1, h2, f1, f2 = hash917(lt, 1), hash917(lt, 2), hash917(ref['lt'], 1), hash917(ref['lt'], 2)
    ok = bool(r['rdy'] and all(r['ws']) and cu and w3 and w4 and len(an) == 3 and an[0] == ('1', 'stopped', 1, '2') and an[1][:2] == ('1', 'done') and an[1][3] == '3' and an[2][:2] == ('2', 'done') and an[2][3] == '4'
              and rec_end(rt).startswith('D_DONE') and f1 and f2 and h1 == f1 and h2 == f2 and 'a stall' not in lt + rt
              and done_all(r['ends'], 4) and r['rc'] == 0 and r['nd'] == 1 and pl['rdy'] and r['ev'] == pl['ev'] and 'DECOY' not in his_lines(r['tx']))
    result('SX41q', ok, 'ready %s; waits %s; its catch-up in pause 2 %s; its continue in pause 3 %s; its turn 2 in pause 4 %s; its answers %s; its end "%s"; its hashes at answers 1 and 2 %s and %s, the reference\'s %s and %s; his events %s the plain run\'s; exit %s' % (
        r['rdy'], r['ws'], bool(cu), w3, w4, an, rec_end(rt)[:100], h1, h2, f1, f2, 'EQUAL to' if r['ev'] == pl['ev'] else 'NOT', r['rc']))
def case_sx46h():   # SX46a's frame (a drawn decoy, its two turns in pause 1) with its turn 2's hand-over held 4 s (4000:2) and his T2 one second after its "its turn 2": not sent, owed; woken owed later, handed over
    e = dk46_entry(); w = World('SX46h')
    if 'p' not in PLAIN46: wp = World('SX46a-plain'); PLAIN46['p'] = run46(wp, figs46(), after=lambda h, k, st: time.sleep(1.0)); wp.stop()
    pl = PLAIN46['p']
    if e: put46(w, e[0], e[1])
    def af(h, k, st):
        if k == 1: st['t2'] = dkw46(w, h, r'woken in his pause 1: HPARK back, the same bytes; its turn 2'); time.sleep(1.0)
        if k == 2: st['ho'] = dkw46(w, h, r"its turn 2's prompt handed over in his pause \d+"); st['done'] = dkw46(w, h, r'D_DONE')
    rdy, ends, rc, ev, tx, F, st = run46(w, figs46(), after=af, env={'MT_BLOCK_TEST_PROMPT_HOLD_MS': '4000:2'}); w.stop(); ds = dks46(w)
    lt, rt, dd = ds[0] if len(ds) == 1 else ('', '', '')
    ns = re.search(r"its turn 2's prompt not sent: his op; its \d+ messages \(\d+ positions from \d+\) kept with its step, never handed over; [^\n]*D_PARKED, its turn owed", lt)
    wo = re.search(r"woken in his pause (\d+) at second (\d+) \(the turn fit: D [\d.]+ s at T [\d.]+; the stall fit: [^)]*\): its turn 2's prompt owed", lt)
    ho = re.search(r"its turn 2's prompt handed over in his pause (\d+): HPARK back, the same bytes; its \d+ messages as computed", lt); an = dk_answers(rt)
    ok = bool(e and rdy and pl[0] and st.get('t2') and st.get('ho') and st.get('done') and len(ds) == 1 and ns and wo and ho and wo.group(1) == ho.group(1) and int(wo.group(1)) >= 2 and ns.start() < wo.start() < ho.start()
              and 'a stall' not in lt + rt and rec_end(rt).startswith('D_DONE') and len(an) == 2 and an[1][:2] == ('2', 'done') and an[1][3] == ho.group(1)
              and ev == pl[3] and rc == 0 and not his46(tx) and all(x is not None and x.get('reason') == 'done' for x in ends))
    result('SX46h', ok, 'the entry %s; ready %s; its turn 2 seen %s, handed over %s, D_DONE %s; decoy folders %d; not sent %s; %s; handed over in pause %s; its answers %s; its end "%s"; his events %s the plain run\'s (%d and %d); exit %s' % (
        e and e[0], rdy, st.get('t2'), st.get('ho'), st.get('done'), len(ds), bool(ns), wo and wo.group(0)[:200], ho and ho.group(1), an, rec_end(rt)[:100], 'EQUAL to' if ev == pl[3] else 'UNLIKE', len(ev), len(pl[3]), rc))
def case_sx18e():   # SX41h's frame with MT_BLOCK_TEST_KEEP_FAIL=1: its turn 2's catch-up rows not kept (the room): cleared, not parked, CLOSED at its turn prompt's end
    pl = plain917(); w = World('SX18e'); sw = 'the room (MT_BLOCK_TEST_KEEP_FAIL=1, a test switch)'
    r = run917(w, SEQ917 + [('t', T3, 12), ('w', r"CLOSED: its catch-up's rows not kept at its turn prompt's end", 60)], env={'MT_BLOCK_TEST_KEEP_FAIL': '1'}, m_env=H917, obs=False)
    lt, rt = r['lt'], r['rt']; re_ = rec_end(rt)
    nk = lt.find("D_PROMPT's abandon: its catch-up's rows not kept: %s: its contexts cleared, not parked; CLOSED at its turn prompt's end" % sw)
    ab = re.search(r"D_PROMPT's abandon at block 1, its turn 2's prompt \((\d+) positions from (\d+)\): his op queued while member \d+ works \(its deadline in -?\d+ ms\); its \d+ contexts cleared, not parked \(its catch-up's rows not kept\)", lt)
    en = re.search(r"D_PROMPT's abandon: its end at its turn prompt's end, on the I/O thread \d+ ms after its last answer: the votes' wait \d+ ms; no commitment \(MT_BLOCK_EXAM_SHARE off\); no T_PARK: BYE to (\d+) sessions, its catch-up's rows not kept \(" + re.escape(sw) + r"\): CLOSED", lt)
    want_ = "EXAM DECOY: 1 prompts' catch-up rows not kept (the room 1, the lock 0)"; cl = [l for l in r['tx'].splitlines() if "prompts' catch-up rows not kept" in l]
    pk_after = bool(ab and re.search(r'^PARK: ', lt[ab.start():], re.M))
    ok = bool(r['rdy'] and all(r['ws']) and ab and 0 <= nk < ab.start() and en and en.group(1) == '1' and ab.start() < en.start()
              and ('its rows not kept (' + sw + "): no catch-up, its end at its turn prompt's end") in lt and not pk_after and 'its catch-up in his pause' not in lt
              and re_.startswith("CLOSED: its catch-up's rows not kept at its turn prompt's end (" + sw) and 'a stall' not in lt + rt and len(cl) == 1 and want_ in cl[0]
              and done_all(r['ends'], 3) and r['rc'] == 0 and r['nd'] == 1 and pl['rdy'] and r['ev'] == ev_upto(pl['ev'], 3))
    result('SX18e', ok, 'ready %s; waits %s; the rows\' line %s; the abandon cleared, not parked %s; the end line %s (BYE to %s sessions); a PARK line after the abandon %s; a catch-up %s; its end "%s"; his count line %s; his events %s the plain run\'s first three answers\'; exit %s' % (
        r['rdy'], r['ws'], nk >= 0, bool(ab), bool(en), en and en.group(1), pk_after, 'its catch-up in his pause' in lt, re_[:150], [x[x.find('EXAM DECOY'):][:110] for x in cl], 'EQUAL to' if r['ev'] == ev_upto(pl['ev'], 3) else 'NOT', r['rc']))
def case_sx13a():   # SX41h's frame with the member's MT_BLOCK_TEST_DUMP_ROWS: no 64-byte run of a dumped answer row (each row's first, middle and last) in any other file under the case's folder
    w = World('SX13a'); dp = os.path.join(w.d, 'rows.dump')
    r = run917(w, SEQ917 + [('t', T3, 12), ('w', r'answer 2: stopped after'), ('t', T4, 12), ('w', r'D_DONE')], m_env=dict(H917, MT_BLOCK_TEST_DUMP_ROWS=dp), obs=False)
    ok_ab, g = ab917(r['lt'], 3); by = open(dp, 'rb').read() if os.path.exists(dp) else b''; W = None; rows = []; nmsg = 0
    for wd in (2048, 4096, 3072, 2560, 5120, 1024, 1536):   # the width that reads the file exactly: id, rows, then the rows
        o = 0; rr = []; good = True; k = 0
        while o < len(by):
            if o + 8 > len(by): good = False; break
            n = struct.unpack('<I', by[o + 4:o + 8])[0]; e_ = o + 8 + n * wd * 4
            if n == 0 or n > 4096 or e_ > len(by): good = False; break
            rr += [by[o + 8 + i * wd * 4:o + 8 + (i + 1) * wd * 4] for i in range(n)]; o = e_; k += 1
        if good and rr: W = wd; rows = rr; nmsg = k; break
    nd_ = set(); flat = 0
    for x in rows:
        for a in (0, len(x) // 2 - 32, len(x) - 64):
            s_ = x[a:a + 64]
            if s_ == s_[:4] * 16: flat += 1
            else: nd_.add(s_)
    hits = []; nf = 0
    for root, _, fs in os.walk(w.d):
        for f in fs:
            p = os.path.join(root, f)
            if os.path.abspath(p) == os.path.abspath(dp): continue
            try: b = open(p, 'rb').read()
            except OSError: continue
            nf += 1
            if any(s_ in b for s_ in nd_): hits.append(os.path.relpath(p, w.d))
    ok = bool(r['rdy'] and all(r['ws']) and ok_ab and W and rows and nd_ and nf >= 5 and not hits and r['rc'] == 0 and r['nd'] == 1)
    result('SX13a', ok, 'ready %s; waits %s; the abandon and its catch-up %s; the dump %d bytes: %d answers, %d rows of width %s (every session of the member: a superset of the decoy\'s); %d needles (%d of one repeated 4 bytes left out); %d other files read; files holding a needle %s; its end "%s"; exit %s' % (
        r['rdy'], r['ws'], ok_ab, len(by), nmsg, len(rows), W, len(nd_), flat, nf, hits[:5], rec_end(r['rt'])[:80], r['rc']))

CASES = [('SX6a', case_sx6a), ('SX6b', case_sx6b), ('SX6c', case_sx6c), ('SX6d', case_sx6d), ('SX6e', case_sx6e), ('SX6f', case_sx6f), ('SX6g', case_sx6g),
         ('SX6h', case_sx6h), ('SX6i', case_sx6i), ('SX6j', case_sx6j), ('SX6k', case_sx6k), ('SX7a', case_sx7a), ('SX8a', case_sx8a), ('SX8b', case_sx8b),
         ('SX9a', case_sx9a_flow), ('SX9b', case_sx9b), ('SX9c', lambda: case_sx9cd('SX9c', False)), ('SX9d', lambda: case_sx9cd('SX9d', True)),
         ('SX10a', lambda: case_sx10('SX10a', True, False)), ('SX10b', lambda: case_sx10('SX10b', True, True)), ('SX10c', lambda: case_sx10('SX10c', False, False, True)), ('SX10d', case_sx10d),
         ('SX25a', lambda: case_sx25('SX25a')), ('SX25b', lambda: case_sx25('SX25b')), ('SX25c', lambda: case_sx25('SX25c')), ('SX25d', lambda: case_sx25('SX25d')),   # round 694
         ('SX15a', case_sx15a), ('SX15b', case_sx15b), ('SX15c', case_sx15c), ('SX15d', case_sx15d),   # round 762
         ('SX15e', lambda: case_sx15ef('SX15e', 1)), ('SX15f', lambda: case_sx15ef('SX15f', 2)), ('SX15g', case_sx15g), ('SX28a', case_sx28a), ('SX28b', case_sx28b),   # round 767
         ('SX25e', case_sx25e), ('SX25f', case_sx25f), ('SX25g', case_sx25g),   # round 768; round 770
         ('SX28c', case_sx28c), ('SX25h', case_sx25h), ('SX25i', case_sx25i),   # round 777
         ('SX44a', case_sx44a), ('SX44b', lambda: case_sx44('SX44b', {'why': ['battery']}, r'^the offer: battery \(design 3\.4 \(3\)\)')),
         ('SX44c', lambda: case_sx44('SX44c', {'stop_now': True}, r'^the offer stops all, with no stop_why \(an older program\) \(design 3\.4 \(3\)\)')),
         ('SX44d', lambda: case_sx44('SX44d', {'why': ['sleepy']}, r'^the offer: a stop_why word not known \(design 3\.4 \(3\)\)')),
         ('SX44e', case_sx44e), ('SX44f', case_sx44f), ('SX18a', case_sx18a), ('SX22a', case_sx22a),   # round 779
         ('SX45a', case_sx45a), ('SX45b', case_sx45b), ('SX45c', case_sx45c), ('SX45d', case_sx45d),   # round 782
         ('SX38a', case_sx38a), ('SX38b', case_sx38b), ('SX38c', case_sx38c),   # round 783
         ('SX46a', case_sx46a), ('SX46b', case_sx46b), ('SX46c', case_sx46c), ('SX46d', case_sx46d), ('SX46e', case_sx46e), ('SX46f', case_sx46f),   # round 786
         ('SX46g', case_sx46g),   # round 888
         ('SX47a', case_sx47a), ('SX47b', case_sx47b), ('SX47c', case_sx47c), ('SX47d', case_sx47d), ('SX47e', case_sx47e), ('SX47f', case_sx47f),   # round 832
         ('SX41a', case_sx41a), ('SX41b', case_sx41b), ('SX41c', case_sx41c), ('SX41d', case_sx41d), ('SX41e', case_sx41e), ('SX41f', case_sx41f),   # round 842
         ('SX41l', case_sx41l),   # round 885
         ('SX18c', lambda: case_sx18cd('SX18c', '1', 'the room')), ('SX18d', lambda: case_sx18cd('SX18d', '2', 'the lock')), ('SX41g', case_sx41g), ('SX41m', case_sx41m), ('SX41n', case_sx41n),   # round 886
         ('SX41h', case_sx41h), ('SX41h-b', case_sx41h_base), ('SX41i', case_sx41i), ('SX41j', case_sx41j), ('SX41o', case_sx41o), ('SX41p', case_sx41p), ('SX41q', case_sx41q),
         ('SX46h', case_sx46h), ('SX18e', case_sx18e), ('SX13a', case_sx13a),   # round 917
         ('SX48a', case_sx48a), ('SX48b', case_sx48b), ('SX49', case_sx49), ('SX41k', case_sx41k), ('SX41r', case_sx41r),   # round 966 (written, not run)
         ('SX21f', case_sx21f), ('SX21g', case_sx21g),   # round 976 (written, not run)
         ('SX19a', case_sx19a), ('SX19b', case_sx19b), ('SX19c', case_sx19c), ('SX14a', case_sx14a), ('SX14b', case_sx14b), ('SX14c', case_sx14c), ('SX14d', case_sx14d),   # round 978 (written, not run)
         ('SX19d', case_sx19d), ('SX19e', case_sx19e), ('SX19f', case_sx19f), ('SX19g', case_sx19g),   # round 979 (written, not run)
         ('SX19h', case_sx19h), ('SX19i', case_sx19i), ('SX19j', case_sx19j), ('SX19k', case_sx19k)]   # round 981 (written, not run)
log('test_exams.py (round 673): %s, %s' % (ARGS.exe, time.strftime('%Y-%m-%d %H:%M:%S')))
for name, fn in CASES:
    if not want(name): continue
    try: fn()
    except Exception as e:
        import traceback; result(name, False, 'the case broke: %r' % e); log(traceback.format_exc())
    for p in PROCS:
        if p.poll() is None: p.kill()
    PROCS.clear()
n_pass = sum(1 for _, ok in RESULTS if ok)
log('SUMMARY %d of %d PASS: %s' % (n_pass, len(RESULTS), ' '.join('%s:%s' % (n, 'P' if ok else 'F') for n, ok in RESULTS)))
sys.exit(0 if n_pass == len(RESULTS) else 1)
