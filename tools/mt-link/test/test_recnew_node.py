# mt-node v9.8o (round 957; docs\directory-spec.md 3b.11): new recovery words on every computer of an owner.
# test_owndev.py's frame (lone nodes on 127.0.0.141-160 outside every home, MTL_TEST_PUBLIC; fake_dht.py on 127.0.0.1:44401-44403,
# two STUN fakes on 127.0.0.1 and 127.0.0.2:44410) with its own pairing. Every computer runs as the release's profile starts it:
# --dir, --card D\day.card, --friends, --peers, --open; the home alone --owner-key. The engine's part is a thread of this test: each
# computer's friends file from its `dir owner devices` lines, and `dir owner look` every 20 s (so the meetings are 30 s apart).
# The two days are WAIT seconds here (MTL_TEST_REC_WAIT_S, a test switch of the node under MTL_TEST: the 10 minutes between two
# writes of the time left and the hour between two unsigned ones by the same scale). The OWNRECs, RECNEWs, RECNOs and SUCCEEDs are
# made by this test from its own throwaway key files (tools\mt-block\suite\ed25519.py): never printed.
#   H the home (the owner key), N, C and D three computers paired to it
#   RC1  a signed RECNEW on H (`ok applied`): N, C and D hold the new OWNREC within 10 s, an `applied` event on each, N's .owner
#        file's second line the new OWNREC and its first unchanged; a signature that does not check and the line on N refused.
#        At the chain's end: on N a SUCCEED by the first recovery key refused, one by the newest taken, a RECNEW after it dropped;
#        H started again holds the newest OWNREC (from D\owner\recnew.last: this test's engine writes no file)
#   RC2  D off; an unsigned RECNEW on H (`ok waiting WAIT`): H (mine=1), N and C (mine=0) wait, the same hash, `left` falling;
#        none applied before WAIT - 1.5 s from when it was first seen waiting there, all by WAIT + 6 s; waiting then applied events
#   RC8  D started after RC2's wait: its own wait (left above WAIT - 6 when first seen, H none); its `dir owner recno`: D none
#        with its OLD OWNREC; H, N and C keep the new one and each holds the RECNO (REC-I2: nothing cancelled there)
#   RC3  unsigned, waiting on H, N and C; `dir owner recno` on N: all three none, the OWNREC unchanged, a `cancelled` event on each;
#        the same RECNEW again refused on H's line and dropped from an OWNR frame (o_bad unchanged)
#   RC4  the same with the no said on H
#   RC9  unsigned waits; H's line with a signed one: `err recnew: one waits`; the signed one in an OWNR frame from H (made by the
#        test): N and C apply it at once, H takes it back from them; the waiting one never applied
#   RC7  (mt-node v9.8q, round 958: the wait by the real date; D is off here and has a say, so rule (a) of REC-I7 cannot hold)
#        unsigned waits. N stopped 6 s in, started WAIT + 5 s after it first waited with a listening time of 8 s
#        (MTL_TEST_REC_HEAR_S): at its start waiting with left 0 and due=1, applied after the listening time and not before
#        (rule b). C stopped, started with the directory's clock 100,000 s forth and a listening time of 600 s: due at once
#        (a clock set forward ends the wait early: named in the spec), held by the return rule, its OWNREC unchanged 3 s later;
#        started with the clock 100,000 s back: not due, left what it still has to run of one whole wait, applied after that
#        much running (REC-I5); started on the true clock: it holds the new OWNREC
#   RC12 (the chain `date`: a home P and two computers Q and R, all on) unsigned waits on the three; Q stopped 5 s in; P and R
#        apply on the date; Q started WAIT + 5 s after it first waited with a listening time of 600 s: waiting with left 0 and
#        due=1, applied once P and R were heard (rule a), long before the 600 s
#   RC13 the same, and R says no while Q is off (P and R none, the OWNREC unchanged): Q started after the date is cancelled
#        with its OLD OWNREC, never applied, and holds the RECNO (REC-I7: the case that made v9.8o count running time)
#   Not emulated: a clock that changes while a node runs (MTD_TEST_CLOCK_OFFSET_S is read once at a start); a lost frame of an
#   OWNR answer of several frames (a v9.8p computer beside newer ones: RC17, round 959)
#   RC5  C removed on H; unsigned waits on H and N; a RECNO signed by C's key for it in OWNR frames over N's own sessions and over
#        C's: H and N still wait, H's o_bad up; `dir owner recno` on C refused. Cancelled by N
#   RC10 forged frames to H over N's own session: a RECNEW of another owner, one whose OWNREC does not check, a RECNO with a wrong
#        signature, one of an unknown device, an OWNR with flags 4 and one cut short: o_bad +1 each, nothing changed; a RECNO of N
#        for a hash that waits nowhere: kept, nothing changed, o_bad not up (as built); a RECNEW naming the held recovery key with
#        a wrong signature: unsigned (waits, never applied at once), cancelled by N; 0x6E, 0x6F and 0x70 each way over the session
#        of two homes of two owners in each other's friends file: o_bad +3 each side, rec_in 0, none
#   RC6  a home with no other computer: unsigned `ok applied` at once; a home whose one other computer was removed just now:
#        `ok waiting`; cancelled; WAIT + 3 s after the removal a new one: `ok applied`
#   RC11 REC-I6: no recovery public key, no RECNEW's hash (its 16 hex either), no signature in any node's output, `status`,
#        `dir owner status` or `pake status`; every `recnew` event holds ev and what alone, a `cancelled` one also `why`
#        with one of the five words of directory-spec 3b.11 (round 962, v9.8u): stop, stop-here, removed, recovery, owner   # P997m: why= allowed
# Round 959: the cases rounds 957 and 958 left as "code with no emulation case". Each is a chain of its own nodes (127.0.0.154-163)
# under its own word of --only (`all` is every word); a chain whose older binary is not there is skipped and says so.
#   RC14 (`oldn`; an older node in an own session) a home P5 and Y5 on BIN, and X5 on mt-node v9.8n (--old-n), all paired and
#        met. A signed RECNEW on P5: P5 and Y5 hold the new OWNREC; then an unsigned one: `dir owner recno` on X5 is not `ok`
#        (v9.8n has no such word), P5 and Y5 wait and apply on the date (X5 is never heard and is not in touch: rule b), the
#        same OWNREC on both; then one more that Y5 stops: both none, unchanged. Through it all X5 runs on, its .owner file is
#        byte for byte what its pairing wrote (it drops 0x6E-0x70 as unknown), P5's and Y5's o_bad do not move (X5's is shown,
#        not judged: what v9.8n counts is its own), and at the end a rename signed by P5 still reaches X5 and Y5 (3b.9 whole)
#   RC15 (`again`; "an unsigned RECNEW with a higher `made` replaces a waiting one, one an hour at most") a home G6 and K6 with
#        MTL_TEST_REC_WAIT_S=480, so the hour between two unsigned ones is 10 s (3,600 s by the wait's scale). Unsigned on G6;
#        a second one with a higher made in an OWNR frame from G6 at once: K6 counts it bad and waits for the first (the hash);
#        past the hour one whose made is below the waiting one's: bad, unchanged; then the second again: K6 waits for it (its
#        hash, `left` back at the whole wait, a second waiting event) and G6 takes it from K6; a third with a still higher made
#        at once after: bad, K6 keeps the second (one an hour at most); K6's recno: both none with the first OWNREC
#   RC16 (`nos`; the cap of 8 RECNOs) a home G7 and K7. Ten RECNOs of K7's device key for ten hashes that wait nowhere, their
#        times one second apart, in OWNR frames over K7's session: after eight G7 holds eight (D\owner\recnos); the ninth (the
#        newest): still eight, the oldest gone; one older than all eight: not kept, the eight unchanged; none counted bad; K7
#        comes level through G7. Then an unsigned RECNEW waits on both and a RECNO for it by K7's key with a time older than
#        every RECNO held comes in a frame: G7 none and unchanged, eight held, the RECNO that stopped it among them and the
#        next oldest gone; the same RECNEW again on G7's line `err recnew: not taken`; K7 none with the same eight
#   RC17 (`oldp`; a v9.8p computer in the same home) a home P8 and Y8 on BIN, X8 on mt-node v9.8p (--old-p). Unsigned waits on
#        the three; X8 and Y8 stopped 5 s in and started 5 s after the date, Y8 with a listening time of 600 s. X8 (running
#        time): waiting with the `left` it had when stopped and no due= word, applied after that much running. Y8 (the date):
#        left 0 and due=1, applied once P8 and X8 were heard (rule a: X8 judged by the `recs` of its meeting), long before the
#        600 s. Then, the three met again: an unsigned one stopped by X8's recno, and one more stopped by Y8's: each time the
#        three are none with the OWNREC unchanged and one cancelled event each
# Round 961 (mt-node v9.8t; 3b.11 "Which record each computer holds"; WRITTEN, NOT RUN): the DEVICE line's two last fields,
# rec=<the made time of the OWNREC that computer said it holds, 0 not known> rec-heard=<seconds ago, -1 never>. Chains of their
# own nodes (127.0.0.164-169).
#   RC18 (`held`) a home H9 and two computers N9 and C9, all met: every line on every computer shows the first record's made
#        time, a computer's own line with rec-heard=0. C9 stopped; a signed RECNEW on H9: H9's own line the new made time at
#        once, N9's line on H9 and H9's on N9 the new one (N9 took the change and said so); C9's line on H9 and on N9 keeps the
#        OLD made time with rec-heard growing and never turns while C9 is off. C9 started: its lines of the others begin as
#        rec=0 rec-heard=-1 (memory only), its own line is at every look the made time of the OWNREC its recstat holds (old,
#        then new), and its line on H9 and N9 turns to the new one. H9 started again: N9's and C9's lines on it rec=0
#        rec-heard=-1, its own the new made time, then the new one for both after a meeting. Forged 0x73 from N9 over its own
#        sessions: 7 bytes, 65 bytes and a made time of 0: H9's o_bad +1 each and N9's line unchanged; 16 bytes: taken by its
#        first 8. No node's output holds the word rec-heard or the made times as a rec= word
#   RC19 (`helds`; --old-s; not in the default list) a home P10 and Y10 on BIN, X10 on mt-node v9.8s. X10's own `dir owner
#        devices` has no rec= word; its line on P10 and Y10 is rec=0 rec-heard=-1, before and after a signed RECNEW that all
#        three take (X10 by the frames it knows); P10 and Y10 show each other's new made time; X10 runs on, P10's and Y10's
#        o_bad do not move (X10's is shown, not judged)
#   python test_recnew_node.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--old-n ..\out\mt-node-v98n.exe] [--old-p ..\out\mt-node-v98p.exe] [--old-s ..\out\mt-node-v98s.exe] [--only main,alone,friend,date,again,nos,held,oldn,oldp,helds | all] [--wait 20] [--out DIR] [--json out.json]
# The default is main,alone,friend,date,again,nos,held; `oldn` (about 3 minutes), `oldp` (about 5) and `helds` (about 3) run when
# named. --old-n, --old-p and --old-s default to the files of those names beside BIN.
# Ports 44400-44499 (no other test uses them). About 8 minutes. Needs mt-node v9.8t (RC18 reads rec= and rec-heard=; RC7, RC12
# and RC13 need v9.8q); on an older binary name the words without `held`.
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
HERE = os.path.dirname(os.path.abspath(__file__))
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--only', default='main,alone,friend,date,again,nos,held'); ap.add_argument('--wait', type=int, default=20); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
ap.add_argument('--old-n', default=''); ap.add_argument('--old-p', default='')   # mt-node v9.8n (RC14) and v9.8p (RC17): by default the files beside BIN
ap.add_argument('--old-s', default='')   # mt-node v9.8s (RC19, round 961): by default the file beside BIN
ap.add_argument('--old-u', default='')   # mt-node v9.8u (RC22's last part, round 965): by default the file beside BIN
AR = ap.parse_args()
WORDS = ['main', 'alone', 'friend', 'date', 'again', 'nos', 'held', 'oldn', 'oldp', 'helds', 'kept', 'told']   # (round 965: RC21, RC22)
ONLY = set(w for w in AR.only.split(',') if w)
if 'all' in ONLY: ONLY = set(WORDS)
if ONLY - set(WORDS): sys.exit('--only takes %s, or all: not %s' % (', '.join(WORDS), AR.only))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'mt-block', 'suite'))
import ed25519
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); WAIT = AR.wait
EXE = os.path.splitext(BIN)[1]   # (.exe on Windows, nothing on Linux)
OLDN = os.path.abspath(AR.old_n or os.path.join(os.path.dirname(BIN), 'mt-node-v98n' + EXE)); OLDP = os.path.abspath(AR.old_p or os.path.join(os.path.dirname(BIN), 'mt-node-v98p' + EXE))
OLDS = os.path.abspath(AR.old_s or os.path.join(os.path.dirname(BIN), 'mt-node-v98s' + EXE))
OLDU = os.path.abspath(AR.old_u or os.path.join(os.path.dirname(BIN), 'mt-node-v98u' + EXE))
AG_WAIT = 480; AGAIN = 3600.0 * AG_WAIT / 172800   # RC15's own wait, and the hour between two unsigned RECNEWs by its scale: 10 s
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'recnew-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
DHTP, STUNP, ECHO = 44401, 44410, 44420
MODEL = '5e' * 16; HELLO_S = 6
procs = []; RES = []; RJ = {}; LOCK = threading.Lock()
SECRET = set()   # hex strings that no log may hold (RC11): recovery public keys, RECNEW hashes, signatures
WHY5 = ('stop', 'stop-here', 'removed', 'recovery', 'owner')   # P997m: a cancelled recnew event's why, directory-spec 3b.11 (round 962, v9.8u)
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail):
    with LOCK: RES.append((name, bool(ok))); RJ[name] = {'ok': bool(ok), 'detail': str(detail)}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
SKIPS = []
def skip(name, why):   # a case that cannot run here (its older binary is not there): said, never counted as a pass or a fail
    with LOCK: SKIPS.append(name); RJ[name] = {'skipped': True, 'detail': str(why)}; print('SKIP %s  %s' % (name, why), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S), 'MTL_TEST_REC_WAIT_S': str(WAIT)})
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line, tmo=3.0):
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
    m = re.search(r'\b%s=(-?\d+)' % k, l); return int(m.group(1)) if m else -1
def wait(pred, cap, step=0.2):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT)
def keys(f):
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True, cwd=OUT).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def owner_key(n):
    k = Fp('owner%d.key' % n)
    if not os.path.exists(k): card('owner', 'new', k, Fp('owner%d-recovery.key' % n))
    return k
def friends(path, devs):
    tmp = path + '.tmp'; open(tmp, 'w').write(''.join(d + '\n' for d in sorted(devs))); os.replace(tmp, path)
def offer(path, seq, pub):
    t = json.dumps({'v': 1, 'seq': seq, 'stop_now': False, 'places': 2, 'public': pub}); tmp = path + '.tmp'; open(tmp, 'w').write(t); os.replace(tmp, path)

# ---- the messages of 3b.11 by this test's own hands (mt-card.h's bytes)
def seed_of(f): return bytes.fromhex(open(f).read().strip())   # (a key file: 64 hex of its seed; never printed)
def pk(seed): return ed25519.public_key(seed)
def u64(v): return int(v).to_bytes(8, 'little')
def ownrec(owner_seed, rec_pk, made): b = b'DNOK1' + pk(owner_seed) + rec_pk + u64(made); return b + ed25519.sign(owner_seed, b'DNILE-OWNREC1' + b)
def recnew(rec, old_pk, old_seed=None):   # signed by the old recovery key when its seed is given, else 64 zero bytes
    b = b'DNRN1' + rec + old_pk; n = b + (ed25519.sign(old_seed, b'DNILE-RECNEW1' + b) if old_seed else bytes(64))
    h = hashlib.blake2b(n, digest_size=32).digest(); SECRET.update([h.hex(), h[:8].hex(), rec[37:69].hex(), old_pk.hex(), rec[77:109].hex()] + ([n[-64:-32].hex()] if old_seed else [])); return n
def rhash(n): return hashlib.blake2b(n, digest_size=32).digest()
def recno(dev_seed, owner_pk, h, t): b = b'DNRX1' + owner_pk + h + pk(dev_seed) + u64(t); s = ed25519.sign(dev_seed, b'DNILE-RECNO1' + b); SECRET.add(s[:32].hex()); return b + s
def succeed(rec_seed, old_owner, new_owner, t): b = b'DNOS1' + old_owner + new_owner + u64(t); return b + ed25519.sign(rec_seed, b'DNILE-SUCCEED1' + b)
def ownr(last=b'', waiting=b'', nos=()): return bytes([(1 if last else 0) | (2 if waiting else 0)]) + last + waiting + bytes([len(nos)]) + b''.join(nos)
def rd(f):
    try: return open(f).read()
    except OSError: return ''
def made_of(rec): return int.from_bytes(rec[69:77], 'little')

class Node:
    def __init__(s, tag, i, owner=None, engine=True, member=None, priv=None, head=False, trust=None, env=None, go=True, bin_=None):
        s.tag, s.ip, s.udp, s.ctl, s.bin = tag, '127.0.0.%d' % (141 + i), 44430 + 2 * i, 44431 + 2 * i, bin_ or BIN
        s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); s.peers = Fp(tag + '.peers'); open(s.peers, 'w').close(); s.fr = Fp(tag + '.fr'); s.trust = set(trust or []); friends(s.fr, s.trust)
        s.owner, s.engine, s.env, s.outs, s.p, s.t_ctl = owner, engine, env, [], None, 0
        s.args = ['--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--peers', s.peers, '--dir', s.d, '--bind', s.ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0', '--friends', s.fr, '--card', os.path.join(s.d, 'day.card')]
        s.args += ['--owner-key', owner] if owner else []
        if member:
            m, a, z = member; own = Fp(tag + '-own'); os.makedirs(own, exist_ok=True)
            card('make', s.key, os.path.join(own, '%d-%d.card' % (a, z)), 0, 'model=' + m, 'split=%d' % a, 'last=%d' % z, 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % ECHO, 'version=95', 'ttl=3600', 'seq=%d' % int(time.time() * 1000))
            s.args += ['--dir-own', own, '--open', '--open-ports', str(ECHO)]
        else: s.args += ['--relay-offer', 'off', '--open']
        if head: s.cards = Fp(tag + '-cards'); s.args += ['--dir-cards', s.cards]
        if priv is not None: s.offer = Fp(tag + '.offer'); offer(s.offer, 1, not priv); s.args += ['--offer', s.offer]
        if go: s.start()
    def start(s, env=None):
        s.outs.append(Fp('%s-%d.out' % (s.tag, len(s.outs) + 1))); e = dict(s.env or {}); e.update(env or {})
        s.p = start([s.bin] + s.args, s.outs[-1], e)
        for _ in range(100):
            if ctl(s.ctl, 'pake status', 1.0).startswith('PAKE'): break
            time.sleep(0.1)
        s.t_ctl = time.time(); return s
    def stop(s):
        p, s.p = s.p, None
        try: p.kill(); p.wait(5)
        except Exception: pass
    def on(s): return s.p is not None and s.p.poll() is None
    def line(s, pre, cmd='status'): return next((l for l in ctl(s.ctl, cmd).splitlines() if l.startswith(pre)), '')
    def ost(s): return s.line('OWNER ', 'dir owner status')
    def frl(s): return s.line('FRIENDS ')
    def ob(s): return num(s.ost(), 'o_bad')
    def pst(s):
        l = s.line('PAKE ', 'pake status'); d = dict(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv); m = re.search(r' why=(.*?) tries_left=', l); d['why'] = m.group(1) if m else ''; return d
    def devs(s):
        r = ctl(s.ctl, 'dir owner devices').splitlines(); rv = None; d = {}
        for l in r:
            w = l.split(' ')
            if w[0] == 'REVOKED': rv = num(l, 'from')
            elif w[0] == 'DEVICE' and len(w) > 2: d[w[1]] = dict(kv.split('=', 1) for kv in w[2:] if '=' in kv)
        return rv, d, (r[-1] if r else '')
    def rst(s):   # `dir owner recstat`: state, left, mine, hash, the OWNREC held (hex), the answer's last line
        r = ctl(s.ctl, 'dir owner recstat').splitlines(); d = {'state': '?', 'ownrec': '', 'last': r[-1] if r else ''}
        for l in r:
            if l.startswith('REC '): d.update(kv.split('=', 1) for kv in l.split()[1:] if '=' in kv)
            elif l.startswith('OWNREC '): d['ownrec'] = l.split()[1]
        return d
    def held(s): return s.rst()['ownrec']
    def log(s): return ''.join(open(f, encoding='utf-8', errors='replace').read() for f in s.outs)
    def evs(s, what=None):   # its `recnew` events, over every run
        out = []
        for l in s.log().splitlines():
            if l.startswith('EV1 '):
                try: e = json.loads(l[4:])
                except ValueError: continue
                if e.get('ev') == 'recnew' and (what is None or e.get('what') == what): out.append(e)
        return out
    def nev(s): return tuple(len(s.evs(w)) for w in ('waiting', 'applied', 'cancelled'))
def of(n, m, f): return n.devs()[1].get(m.dev, {}).get(f)
def look(*ns):
    for n in ns:
        if n.on(): ctl(n.ctl, 'dir owner look')
ENG = []; ENG_STOP = False
def engine():   # the engine's part: each computer's friends file from its own records; it looks (30 s meetings)
    t_look = 0
    while not ENG_STOP:
        lk = time.time() - t_look >= 20
        if lk: t_look = time.time()
        for n in list(ENG):
            if not n.engine or not n.on(): continue
            if lk: ctl(n.ctl, 'dir owner look')
            _, d, last = n.devs()
            if not last.startswith('ok '): continue
            want = set(k for k, v in d.items() if v.get('self') == '0' and v.get('revoked') == '0') | n.trust
            try: have = set(open(n.fr).read().split())
            except OSError: have = set()
            if want != have: friends(n.fr, want)
        time.sleep(0.5)
def pair(H, N, name, system, cap=40):
    kn = 'own-%08x' % int.from_bytes(os.urandom(4), 'big'); r = ctl(H.ctl, 'pake show %s own' % kn).strip(); m = re.match(r'code (\d{9}) life (\d+)$', r)
    if not m: return dict(ok=False, show=r)
    e = ctl(N.ctl, 'pake enter %s %s %s %s own' % (m.group(1), name, system, kn)).strip()
    tc, _ = wait(lambda: H.pst().get('state') == 'confirm', cap); a = ctl(H.ctl, 'pake approve yes').strip(); t0 = time.time()
    wait(lambda: N.pst().get('state') in ('done', 'failed') and H.pst().get('state') in ('done', 'failed'), 45)
    pn, ph = N.pst(), H.pst()
    return dict(ok=pn.get('state') == 'done' and ph.get('state') == 'done', enter=e, confirm_s=tc, approve=a, end_s=round(time.time() - t0, 1), n=(pn.get('state'), pn.get('why')), h=(ph.get('state'), ph.get('why')))
def frame(n, ty, body): return ctl(n.ctl, 'dir owner test-frame %02x %s' % (ty, body.hex() if body else '-')).strip()   # the node's test switch: over every session that is up
def sent(r): m = re.match(r'ok (\d+)$', r); return int(m.group(1)) if m else 0
def line_new(H, rec, old_pk, sig=None): return ctl(H.ctl, 'dir owner recnew %s %s %s' % (rec.hex(), old_pk.hex(), sig.hex() if sig else '-')).strip()
def all_state(ns, st, cap=10): return wait(lambda: all(n.rst()['state'] == st for n in ns), cap)[0]
def all_held(ns, rec, cap=10): return wait(lambda: all(n.rst()['state'] == 'none' and n.held() == rec.hex() for n in ns), cap)[0]
def follow(ns, rec, cap, tw=None):   # each node: when it was first seen waiting, its first and lowest `left`, its mine and hash, when it was seen holding rec
    tw = dict(tw or {}); ta = {}; l0 = {}; lmin = {}; mine = {}; hs = {}; t_end = time.time() + cap
    while time.time() < t_end and len(ta) < len(ns):
        for n in ns:
            if n in ta: continue
            d = n.rst(); t = time.time()
            if d['state'] == 'waiting':
                tw.setdefault(n, t); l0.setdefault(n, int(d.get('left', -1))); lmin[n] = min(lmin.get(n, 10 ** 9), int(d.get('left', -1))); mine[n] = d.get('mine'); hs[n] = d.get('hash')
            elif d['state'] == 'none' and d['ownrec'] == rec.hex() and n in tw: ta[n] = t
        time.sleep(0.15)
    return tw, ta, l0, lmin, mine, hs
def fmt(ns, d): return ' '.join('%s %s' % (n.tag, ('%.1f' % d[n]) if isinstance(d.get(n), float) else d.get(n)) for n in ns)

def main_chain():
    O = owner_key(1); oseed = seed_of(O); OPK = pk(oseed); rk = [seed_of(Fp('owner1-recovery.key'))]   # (rk[i]: the recovery seeds, the first the one `owner new` made)
    rec0 = bytes.fromhex(open(O + '.ownrec').read().split()[0]); SECRET.update([rec0[37:69].hex(), rec0[77:109].hex()]); made = [made_of(rec0)]
    def new_rec():   # a new OWNREC by the owner key, naming a new recovery key, its made above every one before
        rk.append(os.urandom(32)); made.append(made[-1] + 7); return ownrec(oseed, pk(rk[-1]), made[-1])
    H = Node('H', 0, owner=O); N = Node('N', 1); C = Node('C', 2); D = Node('D', 3); ENG.extend([H, N, C, D])
    p = [pair(H, X, nm, 'Linux') for X, nm in ((N, 'zebra'), (C, 'quokka'), (D, 'okapi'))]
    if not all(x['ok'] for x in p): check('RC setup', False, 'the three pairings: %s' % p); return
    look(H, N, C, D)
    tm, _ = wait(lambda: all(of(H, X, 'up') == '1' and of(X, H, 'up') == '1' for X in (N, C, D)), 150, 0.5)
    check('RC setup', tm is not None and all(n.held() == rec0.hex() and n.rst()['state'] == 'none' for n in (H, N, C, D)), 'N, C and D paired; H has a session up with each after %s s (150); the four hold the first OWNREC, state none (%s)' % (tm, H.ost()[-80:]))
    if tm is None: return
    cur = rec0; ci = 0   # the OWNREC held by H now, and its recovery seed's place in rk

    # ---- RC1 (the signed part)
    own0 = open(N.key + '.owner').read().split(); ev0 = {n: n.nev() for n in (H, N, C, D)}
    rec = new_rec(); n1 = recnew(rec, pk(rk[ci]), rk[ci]); bad = bytearray(n1[-64:]); bad[5] ^= 1
    r_bad = line_new(H, rec, pk(rk[ci]), bytes(bad)); r_n = line_new(N, rec, pk(rk[ci]), n1[-64:]); r_short = ctl(H.ctl, 'dir owner recnew %s' % rec.hex()).strip()
    r1 = line_new(H, rec, pk(rk[ci]), n1[-64:]); t1 = all_held([H, N, C, D], rec); own1 = open(N.key + '.owner').read().split(); ev1 = {n: n.nev() for n in (H, N, C, D)}
    okev = all(ev1[n][1] - ev0[n][1] == 1 and ev1[n][0] == ev0[n][0] for n in (H, N, C, D))
    check('RC1', r1 == 'ok applied' and t1 is not None and okev and len(own1) == 2 and own1[0] == own0[0] and own1[1] == rec.hex() and r_bad == 'err recnew: the signature does not check' and r_n == 'err recnew: not the home' and r_short.startswith('err recnew:'),
          'signed on H: "%s"; H, N, C and D hold the new OWNREC after %s s (10); one applied event and no waiting event on each %s; N\'s .owner: field 13 unchanged %s, its second line the new OWNREC %s; a wrong signature "%s"; the line on N "%s"; three words "%s"' % (
              r1, t1, okev, len(own1) == 2 and own1[0] == own0[0], len(own1) == 2 and own1[1] == rec.hex(), r_bad, r_n, r_short[:40]))
    if t1 is None: return
    cur = rec; ci = len(rk) - 1; rec_d = cur   # (rec_d: what D holds when it is stopped)

    # ---- RC2
    D.stop(); ev0 = {n: n.nev() for n in (H, N, C)}
    rec = new_rec(); n2 = recnew(rec, pk(rk[ci])); r2 = line_new(H, rec, pk(rk[ci])); t_h = time.time()
    tw, ta, l0, lmin, mine, hs = follow([H, N, C], rec, WAIT + 15, {H: t_h}); ev1 = {n: n.nev() for n in (H, N, C)}
    span = {n: ta[n] - tw[n] for n in ta if n in tw}
    f_wait = os.path.join(N.d, 'owner', 'recnew'); f_last = os.path.join(N.d, 'owner', 'recnew.last'); last_n = rd(f_last).split()
    ok2 = r2 == 'ok waiting %d' % WAIT and len(ta) == 3 and all(WAIT - 1.5 <= span[n] <= WAIT + 6 for n in (H, N, C)) and all(lmin[n] < l0[n] <= WAIT for n in (H, N, C)) and mine.get(H) == '1' and mine.get(N) == '0' and mine.get(C) == '0' \
        and len(set(hs.values())) == 1 and hs.get(H) == rhash(n2)[:8].hex() and all(ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] - ev0[n][1] == 1 and ev1[n][2] == ev0[n][2] for n in (H, N, C)) and tw[N] - t_h <= 10 and tw[C] - t_h <= 10 \
        and len(last_n) == 1 and len(last_n[0]) == 484 and rd(f_wait).strip() == ''
    check('RC2', ok2, 'unsigned on H: "%s"; N and C waited %.1f and %.1f s after (10); from first seen waiting to applied: %s s (%.1f to %d); left first %s, lowest %s; mine %s; one hash on the three %s, the RECNEW\'s %s; one waiting and one applied event each %s; N\'s recnew file empty after and recnew.last one line %s' % (
        r2, tw.get(N, 0) - t_h, tw.get(C, 0) - t_h, fmt([H, N, C], span), WAIT - 1.5, WAIT + 6, fmt([H, N, C], l0), fmt([H, N, C], lmin), fmt([H, N, C], mine), len(set(hs.values())) == 1, hs.get(H) == rhash(n2)[:8].hex(),
        all(ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] - ev0[n][1] == 1 for n in (H, N, C)), len(last_n) == 1))
    if len(ta) != 3: return
    cur = rec; ci = len(rk) - 1

    # ---- RC8
    evh0 = {n: n.nev() for n in (H, N, C)}; D.start(); look(H, N, C, D)
    t8, _ = wait(lambda: D.rst()['state'] == 'waiting', 90, 0.2); d8 = D.rst(); h8 = H.rst()['state']
    r8 = ctl(D.ctl, 'dir owner recno').strip(); time.sleep(0.5); d8b = D.rst()
    t8n, _ = wait(lambda: all(num(n.ost(), 'recnos') == 1 for n in (H, N, C)), 60); time.sleep(3.0); d8c = D.rst()
    ok8 = t8 is not None and int(d8.get('left', -1)) > WAIT - 6 and d8.get('mine') == '0' and h8 == 'none' and r8 == 'ok' and d8b['state'] == 'none' and d8b['ownrec'] == rec_d.hex() and d8c['state'] == 'none' and d8c['ownrec'] == rec_d.hex() \
        and t8n is not None and all(n.held() == cur.hex() and n.rst()['state'] == 'none' and n.nev() == evh0[n] for n in (H, N, C)) and D.nev()[2] == 1 and D.nev()[1] == 1
    check('RC8', ok8, 'D started after the others applied: it waits %s s after its start (90), left %s of %d, H %s; its recno "%s": D %s with its old OWNREC %s, 3 s later still %s; H, N and C each hold 1 RECNO after %s s (60), keep the new OWNREC and emitted nothing %s; D\'s events (waiting, applied, cancelled) %s' % (
        t8, d8.get('left'), WAIT, h8, r8, d8b['state'], d8b['ownrec'] == rec_d.hex(), d8c['state'] == 'none' and d8c['ownrec'] == rec_d.hex(), t8n, all(n.nev() == evh0[n] for n in (H, N, C)), D.nev()))
    D.stop()

    # ---- RC3 and RC4
    for name, who in (('RC3', N), ('RC4', H)):
        ev0 = {n: n.nev() for n in (H, N, C)}; rec = new_rec(); nw = recnew(rec, pk(rk[ci])); r = line_new(H, rec, pk(rk[ci])); tws = all_state([H, N, C], 'waiting')
        rn = ctl(who.ctl, 'dir owner recno').strip(); tn = all_held([H, N, C], cur); ev1 = {n: n.nev() for n in (H, N, C)}
        again = line_new(H, rec, pk(rk[ci])); ob0 = (N.ob(), C.ob()); ri0 = num(N.ost(), 'rec_in'); fr = frame(H, 0x70, ownr(waiting=nw)); time.sleep(1.5)
        okev = all(ev1[n][2] - ev0[n][2] == 1 and ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] == ev0[n][1] for n in (H, N, C)); none_r = ctl(who.ctl, 'dir owner recno').strip()
        check(name, r == 'ok waiting %d' % WAIT and tws is not None and rn == 'ok' and tn is not None and okev and again == 'err recnew: not taken' and sent(fr) >= 1 and (N.ob(), C.ob()) == ob0 and num(N.ost(), 'rec_in') > ri0
              and all(n.rst()['state'] == 'none' and n.held() == cur.hex() for n in (H, N, C)) and none_r == 'err recno: none waits',
              'unsigned "%s", the three wait after %s s (10); recno on %s "%s": the three none with the OWNREC unchanged after %s s (10); one waiting and one cancelled event each, none applied %s; the same RECNEW again on H\'s line "%s"; in an OWNR frame over %d session(s): N and C none, o_bad %s -> %s, N\'s rec_in %d -> %d; a second recno "%s"' % (
                  r, tws, who.tag, rn, tn, okev, again, sent(fr), ob0, (N.ob(), C.ob()), ri0, num(N.ost(), 'rec_in'), none_r))
        if tn is None: return

    # ---- RC9
    ev0 = {n: n.nev() for n in (H, N, C)}; recw = new_rec(); r9w = line_new(H, recw, pk(rk[ci])); tws = all_state([H, N, C], 'waiting')
    rec = new_rec(); n9 = recnew(rec, pk(rk[ci]), rk[ci]); r9 = line_new(H, rec, pk(rk[ci]), n9[-64:]); f9 = frame(H, 0x70, ownr(last=n9)); t9 = all_held([H, N, C], rec); time.sleep(3.0)
    ev1 = {n: n.nev() for n in (H, N, C)}; okev = all(ev1[n][1] - ev0[n][1] == 1 and ev1[n][0] - ev0[n][0] == 1 for n in (H, N, C))
    check('RC9', r9w == 'ok waiting %d' % WAIT and tws is not None and r9 == 'err recnew: one waits' and sent(f9) >= 1 and t9 is not None and okev and all(n.rst()['state'] == 'none' and n.held() == rec.hex() for n in (H, N, C)),
          'unsigned waits on the three (%s s); a signed one on H\'s line "%s"; in an OWNR frame from H over %d session(s): H, N and C hold the signed one\'s OWNREC, none waiting, after %s s (10), the same 3 s later %s; one waiting and one applied event each %s' % (
              tws, r9, sent(f9), t9, all(n.held() == rec.hex() for n in (H, N, C)), okev))
    if t9 is None: return
    cur = rec; ci = len(rk) - 1

    # ---- RC7 (v9.8q, round 958: the wait by the real date. D is off and has a say, so rule (a) cannot hold on N or C: the
    # listening time, rule (b), is what applies; RC12 and RC13 hold rule (a))
    HEAR = 8
    rec = new_rec(); r7 = line_new(H, rec, pk(rk[ci])); t_h = time.time(); tws = all_state([H, N, C], 'waiting'); t_w = time.time()
    time.sleep(max(0.0, t_h + 6 - time.time())); ln = int(N.rst().get('left', -1)); N.stop(); lc = int(C.rst().get('left', -1)); C.stop()
    C.start({'MTD_TEST_CLOCK_OFFSET_S': '100000', 'MTL_TEST_REC_HEAR_S': '600'}); c1 = C.rst(); time.sleep(3.0); c1b = C.rst(); C.stop()   # the clock forth: due at once, held by the return rule
    C.start({'MTD_TEST_CLOCK_OFFSET_S': '-100000'}); c2 = C.rst(); t_c2 = time.time(); l2 = int(c2.get('left', -1))   # the clock back: what it still has to run
    t_nstart = t_w + WAIT + 5; h7 = n7 = {}; t_n = None; tc = tn = None; t_end = t_nstart + HEAR + 14
    while time.time() < t_end and (tc is None or tn is None):   # (both followed in one loop: each time is its own)
        if t_n is None and time.time() >= t_nstart: h7 = H.rst(); N.start({'MTL_TEST_REC_HEAR_S': str(HEAR)}); n7 = N.rst(); t_n = time.time(); look(H, N)
        if tc is None and C.rst()['state'] == 'none' and C.held() == rec.hex(): tc = round(time.time() - t_c2, 1)
        if t_n is not None and tn is None and N.rst()['state'] == 'none' and N.held() == rec.hex(): tn = round(time.time() - t_n, 1)
        time.sleep(0.15)
    C.stop(); C.start(); c3 = C.rst()   # on the true clock again for the cases that follow
    okn = n7.get('state') == 'waiting' and n7.get('left') == '0' and n7.get('due') == '1' and tn is not None and HEAR - 2 <= tn <= HEAR + 6 and h7.get('state') == 'none' and h7.get('ownrec') == rec.hex()
    okc = all(x['state'] == 'waiting' and x.get('left') == '0' and x.get('due') == '1' and x['ownrec'] == cur.hex() for x in (c1, c1b)) and c2['state'] == 'waiting' and c2.get('due') == '0' and lc - 9 <= l2 <= lc - 2 \
        and tc is not None and l2 - 2.5 <= tc <= l2 + 6 and c3['state'] == 'none' and c3['ownrec'] == rec.hex()
    check('RC7', r7 == 'ok waiting %d' % WAIT and tws is not None and okn and okc,
          'unsigned "%s". N stopped with left %d, started %.1f s after it first waited (H %s by then) with a listening time of %d s: %s left %s due %s hear %s, applied %s s after its start (%d to %d: rule b, D is off). C stopped with left %d; the clock 100,000 s forth: %s left %s due %s, 3 s later %s due %s with its OWNREC unchanged %s; 100,000 s back: %s left %s due %s (%d to %d: what it still had to run), applied %s s after that start (%.1f to %d); on the true clock again: %s with the new OWNREC %s' % (
              r7, ln, (t_n or 0) - t_w, h7.get('state'), HEAR, n7.get('state'), n7.get('left'), n7.get('due'), n7.get('hear'), tn, HEAR - 2, HEAR + 6, lc, c1['state'], c1.get('left'), c1.get('due'), c1b['state'], c1b.get('due'), c1b['ownrec'] == cur.hex(),
              c2['state'], c2.get('left'), c2.get('due'), lc - 9, lc - 2, tc, l2 - 2.5, l2 + 6, c3['state'], c3['ownrec'] == rec.hex()))
    if tn is None or tc is None: return
    cur = rec; ci = len(rk) - 1

    # ---- RC5 (round 957c: N was started again in RC7; its session with H is met as an own session again before the case begins)
    look(H, N); wait(lambda: of(H, N, 'up') == '1' and of(N, H, 'up') == '1', 120, 0.5)
    look(H, N, C); r5 = ctl(H.ctl, 'dir owner revoke ' + C.dev).strip(); t5, _ = wait(lambda: (of(N, C, 'revoked') or '0') != '0', 90)
    rec = new_rec(); n5 = recnew(rec, pk(rk[ci])); r5w = line_new(H, rec, pk(rk[ci])); tws = all_state([H, N], 'waiting', 45)
    no_c = recno(seed_of(C.key), OPK, rhash(n5), int(time.time())); ob0 = H.ob(); f5n = frame(N, 0x70, ownr(nos=[no_c])); time.sleep(1.5); ob1 = H.ob(); nob0 = N.ob()
    f5c = frame(C, 0x70, ownr(nos=[no_c])); time.sleep(1.5); ob2 = H.ob(); nob1 = N.ob(); s5 = (H.rst()['state'], N.rst()['state']); r5c = ctl(C.ctl, 'dir owner recno').strip(); c5 = C.rst()
    r5n = ctl(N.ctl, 'dir owner recno').strip(); t5n = all_held([H, N], cur)
    check('RC5', r5 == 'ok' and t5 is not None and r5w == 'ok waiting %d' % WAIT and tws is not None and sent(f5n) >= 1 and ob1 - ob0 >= 1 and (sent(f5c) == 0 or (ob2 - ob1) + (nob1 - nob0) >= 1) and s5 == ('waiting', 'waiting')
          and r5c.startswith('err recno:') and c5['state'] == 'none' and c5['ownrec'] == cur.hex() and r5n == 'ok' and t5n is not None,
          'C removed on H ("%s"; N knows after %s s); unsigned "%s", H and N wait after %s s (45: a meeting); C\'s RECNO for it over %d own session(s) of N: H\'s o_bad %d -> %d; over %d session(s) of C: H\'s %d -> %d, N\'s %d -> %d; H and N still %s; recno on C "%s", C %s; then N\'s recno "%s": H and N none after %s s' % (
              r5, t5, r5w, tws, sent(f5n), ob0, ob1, sent(f5c), ob1, ob2, nob0, nob1, s5, r5c, c5['state'], r5n, t5n))
    C.stop()
    if t5n is None: return

    # ---- RC10 (H and N alone are on)
    time.sleep(1.0); st0 = (H.rst()['state'], H.held(), num(H.ost(), 'recnos')); steps = []
    def shot(what, body, want_bad, want_nos=0):
        b0, n0 = H.ob(), num(H.ost(), 'recnos'); f = frame(N, 0x70, body); time.sleep(0.8); b1, n1_ = H.ob(), num(H.ost(), 'recnos'); h = H.rst()
        steps.append((what, sent(f) >= 1 and b1 - b0 == want_bad and n1_ - n0 == want_nos and h['state'] == 'none' and h['ownrec'] == cur.hex(), 'o_bad +%d recnos +%d' % (b1 - b0, n1_ - n0)))
    o9 = seed_of(owner_key(9)); other = ownrec(o9, pk(os.urandom(32)), made[-1] + 50); shot('a RECNEW of another owner', ownr(waiting=recnew(other, pk(rk[ci]))), 1)
    x = bytearray(recnew(new_rec(), pk(rk[ci]))); x[50] ^= 1; shot('a RECNEW whose OWNREC does not check', ownr(waiting=bytes(x)), 1)
    hh = os.urandom(32); x = bytearray(recno(seed_of(N.key), OPK, hh, int(time.time()))); x[-1] ^= 1; shot('a RECNO with a wrong signature', ownr(nos=[bytes(x)]), 1)
    shot('a RECNO of a device no record names', ownr(nos=[recno(os.urandom(32), OPK, hh, int(time.time()))]), 1)
    shot('an OWNR with flags 4', bytes([4, 0]), 1); shot('an OWNR cut short', bytes([2]) + os.urandom(100), 1)
    shot('a RECNO of N for a hash that waits nowhere (kept, as built)', ownr(nos=[recno(seed_of(N.key), OPK, os.urandom(32), int(time.time()))]), 0, 1)
    rec = new_rec(); nx = recnew(rec, pk(rk[ci]), os.urandom(32)); ev0 = H.nev(); b0 = H.ob(); fx = frame(N, 0x70, ownr(last=nx)); tx = all_state([H, N], 'waiting'); hx = H.rst(); bx = H.ob()
    rxn = ctl(N.ctl, 'dir owner recno').strip(); txn = all_held([H, N], cur); ev1 = H.nev()
    okx = sent(fx) >= 1 and tx is not None and hx['ownrec'] == cur.hex() and bx == b0 and rxn == 'ok' and txn is not None and ev1[1] == ev0[1] and ev1[0] - ev0[0] == 1 and ev1[2] - ev0[2] == 1
    check('RC10', all(s[1] for s in steps) and okx, 'over N\'s own session to H (H none and its OWNREC unchanged after each): %s; a RECNEW naming the held recovery key with a wrong signature: H and N wait after %s s (unsigned, not applied: %s, o_bad +%d), N\'s recno "%s", none after %s s, H\'s applied events +%d' % (
        '; '.join('%s: %s %s' % (w, 'ok' if ok else 'WRONG', d) for w, ok, d in steps), tx, hx['ownrec'] == cur.hex(), bx - b0, rxn, txn, ev1[1] - ev0[1]))

    # ---- RC1 (the end): SUCCEEDs on N, a RECNEW after one, the home started again
    newo = pk(os.urandom(32)); fo, fn_ = Fp('succeed-old.txt'), Fp('succeed-new.txt')
    open(fo, 'w').write(succeed(rk[0], OPK, newo, int(time.time())).hex() + '\n'); open(fn_, 'w').write(succeed(rk[ci], OPK, newo, int(time.time())).hex() + '\n')
    so = ctl(N.ctl, 'dir owner succeed ' + fo).strip(); sn = ctl(N.ctl, 'dir owner succeed ' + fn_).strip(); nos_n = num(N.ost(), 'recnos')
    rec = new_rec(); ns_ = recnew(rec, pk(rk[ci]), rk[ci]); nb0 = N.ob(); rs = line_new(H, rec, pk(rk[ci]), ns_[-64:]); time.sleep(3.0); ns2 = N.rst(); hs2 = H.rst(); nb1 = N.ob()
    H.stop(); H.start(); hr = H.rst()
    check('RC1 end', so.startswith('bad: not a SUCCEED') and sn == 'ok' and rs == 'ok applied' and hs2['ownrec'] == rec.hex() and ns2['state'] == 'none' and ns2['ownrec'] == cur.hex() and nb1 >= nb0 and hr['ownrec'] == rec.hex() and hr['state'] == 'none',   # P997m: nb1 >= nb0 (H's frames to N are dropped and counted bad since v9.8u, ODV-I12)
          'on N a SUCCEED by the first recovery key "%s", by the newest "%s" (its RECNOs then %d); a signed RECNEW after it: H "%s", N 3 s later %s with the OWNREC it had %s, its o_bad %d -> %d (counted bad, ODV-I12); H started again holds the newest OWNREC %s' % (
              so[:40], sn, nos_n, rs, ns2['state'], ns2['ownrec'] == cur.hex(), nb0, nb1, hr['ownrec'] == rec.hex()))

    # ---- RC11 (REC-I6)
    time.sleep(0.5); hits = []; evbad = 0; ns = [H, N, C, D] + EXTRA; secrets = list(SECRET)
    for n in ns:
        text = n.log() + (ctl(n.ctl, 'status') + ctl(n.ctl, 'dir owner status') + ctl(n.ctl, 'pake status') if n.on() else '')
        for l in text.splitlines():
            for sx in secrets:
                if sx in l: hits.append((n.tag, l[:50]))
        evbad += sum(1 for e in n.evs() if not (set(e) == {'ev', 'what'} or (set(e) == {'ev', 'what', 'why'} and e.get('what') == 'cancelled' and e.get('why') in WHY5)))   # P997m: a cancelled's why (directory-spec 3b.11, v9.8u) is not more
    check('RC11', not hits and evbad == 0 and len(SECRET) > 40, 'REC-I6: lines of %d nodes (outputs and status) holding one of %d strings (recovery public keys, RECNEW hashes and their 16 hex, signatures\' halves): %d %s; recnew events with more than ev and what (a cancelled\'s why of the five words aside): %d' % (len(ns), len(SECRET), len(hits), hits[:3], evbad))   # P997m: the detail names the why

EXTRA = []
def alone_chain():   # RC6
    O6 = owner_key(6); s6 = seed_of(O6); r6 = bytes.fromhex(open(O6 + '.ownrec').read().split()[0]); k6 = seed_of(Fp('owner6-recovery.key'))
    A = Node('A', 5, owner=O6, engine=False); EXTRA.append(A)
    rec = ownrec(s6, pk(os.urandom(32)), made_of(r6) + 5); recnew(rec, pk(k6)); ra = line_new(A, rec, pk(k6)); a = A.rst()
    O7 = owner_key(7); s7 = seed_of(O7); r7 = bytes.fromhex(open(O7 + '.ownrec').read().split()[0]); k7 = seed_of(Fp('owner7-recovery.key'))
    B = Node('B', 6, owner=O7); B2 = Node('B2', 7); ENG.extend([B, B2]); EXTRA.extend([B, B2]); p = pair(B, B2, 'gnu', 'Linux')
    rv = ctl(B.ctl, 'dir owner revoke ' + B2.dev).strip(); t_rv = time.time()
    rec1 = ownrec(s7, pk(os.urandom(32)), made_of(r7) + 5); recnew(rec1, pk(k7)); rb1 = line_new(B, rec1, pk(k7)); b1 = B.rst(); rno = ctl(B.ctl, 'dir owner recno').strip(); b1n = B.rst()
    time.sleep(max(0.0, t_rv + WAIT + 3 - time.time()))
    rec2 = ownrec(s7, pk(os.urandom(32)), made_of(r7) + 9); recnew(rec2, pk(k7)); rb2 = line_new(B, rec2, pk(k7)); b2 = B.rst(); time.sleep(1.5); b2x = B2.rst()
    check('RC6', ra == 'ok applied' and a['state'] == 'none' and a['ownrec'] == rec.hex() and A.nev() == (0, 1, 0) and p.get('ok') and rv == 'ok' and rb1 == 'ok waiting %d' % WAIT and b1['state'] == 'waiting' and b1.get('mine') == '1' and rno == 'ok' and b1n['state'] == 'none' and b1n['ownrec'] == r7.hex()
          and rb2 == 'ok applied' and b2['state'] == 'none' and b2['ownrec'] == rec2.hex() and b2x['ownrec'] == r7.hex() and b2x['state'] == 'none',
          'a home alone, unsigned: "%s", its events (waiting, applied, cancelled) %s; a home whose one other computer was removed just now ("%s"): "%s", its own recno "%s"; %d s after the removal a new one: "%s"; the removed computer still holds the first OWNREC %s, state %s' % (
              ra, A.nev(), rv, rb1, rno, WAIT + 3, rb2, b2x['ownrec'] == r7.hex(), b2x['state']))

def date_chain():   # RC12 and RC13 (mt-node v9.8q, round 958; 3b.11 "The date", REC-I7): a computer off across the date, every other computer of its owner on
    O4 = owner_key(4); s4 = seed_of(O4); r0 = bytes.fromhex(open(O4 + '.ownrec').read().split()[0]); k4 = seed_of(Fp('owner4-recovery.key')); SECRET.update([r0[37:69].hex(), r0[77:109].hex()])
    P = Node('P', 10, owner=O4); Q = Node('Q', 11); R = Node('R', 12); ENG.extend([P, Q, R]); EXTRA.extend([P, Q, R])
    p = [pair(P, X, nm, 'Linux') for X, nm in ((Q, 'heron'), (R, 'ibis'))]
    if not all(x['ok'] for x in p): check('RC12', False, 'the two pairings: %s' % p); return
    def met(cap=150):   # each of the three says each other is up (Q and R meet through their friends files, which this test's engine writes)
        look(P, Q, R); return wait(lambda: all(of(a, b_, 'up') == '1' for a in (P, Q, R) for b_ in (P, Q, R) if a is not b_), cap, 0.5)[0]
    mk = [made_of(r0)]; cur = r0; HEAR = 600
    def new_rec(): mk.append(mk[-1] + 7); return ownrec(s4, pk(os.urandom(32)), mk[-1])
    tm = met()
    if tm is None: check('RC12', False, 'P, Q and R do not all say each other up after 150 s'); return
    # ---- RC12: no RECNO was said: applied at its start once the others were heard (rule a)
    rec = new_rec(); recnew(rec, pk(k4)); r12 = line_new(P, rec, pk(k4)); tws = all_state([P, Q, R], 'waiting'); t_w = time.time()
    time.sleep(5.0); lq = Q.rst().get('left'); Q.stop(); tpr = all_held([P, R], rec, WAIT + 10)
    time.sleep(max(0.0, t_w + WAIT + 5 - time.time())); ev0 = Q.nev(); Q.start({'MTL_TEST_REC_HEAR_S': str(HEAR)}); q0 = Q.rst(); t_q = time.time(); look(P, Q, R)
    tq, _ = wait(lambda: Q.rst()['state'] == 'none' and Q.held() == rec.hex(), 120); ev1 = Q.nev()
    check('RC12', r12 == 'ok waiting %d' % WAIT and tws is not None and tpr is not None and q0['state'] == 'waiting' and q0.get('left') == '0' and q0.get('due') == '1' and q0['ownrec'] == cur.hex() and tq is not None
          and ev1[1] - ev0[1] == 1 and ev1[2] == ev0[2],
          'the three met after %s s; unsigned "%s", the three wait after %s s; Q stopped with left %s; P and R hold the new OWNREC %s s after (the date; Q off: rule b); Q started %.1f s after it first waited with a listening time of %d s: %s left %s due %s hear %s; it holds the new OWNREC %s s after its start (120: P and R heard, rule a); its events (waiting, applied, cancelled) %s -> %s' % (
              tm, r12, tws, lq, tpr, t_q - t_w, HEAR, q0['state'], q0.get('left'), q0.get('due'), q0.get('hear'), tq, ev0, ev1))
    if tq is None: return
    cur = rec
    # ---- RC13: a RECNO was said while it was off: never applied
    tm2 = met()
    rec = new_rec(); recnew(rec, pk(k4)); r13 = line_new(P, rec, pk(k4)); tws = all_state([P, Q, R], 'waiting', 45); t_w = time.time()
    time.sleep(5.0); Q.stop(); rno = ctl(R.ctl, 'dir owner recno').strip(); tpr = all_held([P, R], cur)
    time.sleep(max(0.0, t_w + WAIT + 5 - time.time())); ev0 = Q.nev(); Q.start({'MTL_TEST_REC_HEAR_S': str(HEAR)}); q0 = Q.rst(); t_q = time.time(); look(P, Q, R)
    tq, _ = wait(lambda: Q.rst()['state'] == 'none', 120); time.sleep(3.0); q1 = Q.rst(); ev1 = Q.nev(); nq = num(Q.ost(), 'recnos')
    check('RC13', tm2 is not None and r13 == 'ok waiting %d' % WAIT and tws is not None and rno == 'ok' and tpr is not None and q0['state'] == 'waiting' and q0.get('left') == '0' and q0.get('due') == '1' and tq is not None
          and q1['state'] == 'none' and q1['ownrec'] == cur.hex() and ev1[1] == ev0[1] and ev1[2] - ev0[2] == 1 and nq == 1 and all(n.held() == cur.hex() for n in (P, R)),
          'the three met again after %s s; unsigned "%s", the three wait after %s s (45); Q stopped; R\'s recno "%s": P and R none with the OWNREC unchanged after %s s; Q started %.1f s after it first waited (the date past) with a listening time of %d s: %s left %s due %s; %s s after its start (120) it is %s with its OLD OWNREC %s, holding %d RECNO; its events (waiting, applied, cancelled) %s -> %s: never applied' % (
              tm2, r13, tws, rno, tpr, t_q - t_w, HEAR, q0['state'], q0.get('left'), q0.get('due'), tq, q1['state'], q1['ownrec'] == cur.hex(), nq, ev0, ev1))

def friend_chain():   # RC10's last part: the frames over a session of two owners' homes (REC-I3)
    HF = Node('HF', 8, owner=owner_key(2), engine=False, head=True, go=False); F = Node('F', 9, owner=owner_key(3), engine=False, member=(MODEL, 0, 15), priv=True, go=False); EXTRA.extend([HF, F])
    friends(HF.fr, [F.dev]); friends(F.fr, [HF.dev]); HF.start(); F.start(); ctl(HF.ctl, 'dir want %s 0 15' % MODEL)
    t8, _ = wait(lambda: num(HF.frl(), 'hello_in') >= 1 and num(HF.frl(), 'cards_in') >= 1 and num(F.frl(), 'hello_in') >= 1, 120, 0.5)
    def mk(o_file, r_file):   # a RECNEW of that owner, well formed and unsigned
        s = seed_of(o_file); r = bytes.fromhex(open(o_file + '.ownrec').read().split()[0]); return recnew(ownrec(s, pk(os.urandom(32)), made_of(r) + 5), pk(seed_of(r_file)))
    def st(n): o = n.ost(); r = n.rst(); return dict(o_bad=num(o, 'o_bad'), rec_in=num(o, 'rec_in'), recnos=num(o, 'recnos'), state=r['state'])
    held0 = (HF.held(), F.held()); a0, b0 = st(HF), st(F)
    s1 = [sent(frame(F, ty, b)) for ty, b in ((0x6E, os.urandom(16)), (0x6F, b''), (0x70, ownr(waiting=mk(owner_key(2), Fp('owner2-recovery.key')))))]; time.sleep(1.5); a1, b1 = st(HF), st(F)
    s2 = [sent(frame(HF, ty, b)) for ty, b in ((0x6E, os.urandom(16)), (0x6F, b''), (0x70, ownr(waiting=mk(owner_key(3), Fp('owner3-recovery.key')))))]; time.sleep(1.5); a2, b2 = st(HF), st(F)
    ok = t8 is not None and min(s1) >= 1 and min(s2) >= 1 and a1['o_bad'] - a0['o_bad'] >= sum(s1) and b1['o_bad'] == b0['o_bad'] and b2['o_bad'] - b1['o_bad'] >= sum(s2) and a2['o_bad'] == a1['o_bad'] \
        and all(x['rec_in'] == 0 and x['recnos'] == 0 and x['state'] == 'none' for x in (a2, b2)) and (HF.held(), F.held()) == held0
    check('RC10 friend', ok, 'two homes of two owners, each in the other\'s friends file (marks after %s s): F\'s 0x6E, 0x6F and 0x70 (a RECNEW of HF\'s own owner, well formed) over %s session(s): HF\'s o_bad %d -> %d, F\'s %d -> %d; HF\'s three over %s: F\'s o_bad %d -> %d, HF\'s %d -> %d; at the end HF %s, F %s; their OWNRECs unchanged %s' % (
        t8, s1, a0['o_bad'], a1['o_bad'], b0['o_bad'], b1['o_bad'], s2, b1['o_bad'], b2['o_bad'], a1['o_bad'], a2['o_bad'], a2, b2, (HF.held(), F.held()) == held0))

# ---- round 959: the cases rounds 957 and 958 left with no emulation
def met_all(ns, cap=150):   # each of them says each other is up
    look(*ns); return wait(lambda: all(of(a, b_, 'up') == '1' for a in ns for b_ in ns if a is not b_), cap, 0.5)[0]
def chain_owner(n):   # an owner of this test: its key file, its seed, its first OWNREC and its recovery seed (never printed)
    O = owner_key(n); r0 = bytes.fromhex(open(O + '.ownrec').read().split()[0]); SECRET.update([r0[37:69].hex(), r0[77:109].hex()]); return O, seed_of(O), r0, seed_of(Fp('owner%d-recovery.key' % n))
def nos_of(n): return set(rd(os.path.join(n.d, 'owner', 'recnos')).split())   # the RECNOs a node holds, as its file's hex lines
def owner_file(n): return rd(n.key + '.owner').split()   # a joined computer's .owner: field 13, then its OWNREC

def oldn_chain():   # RC14: mt-node v9.8n as one computer of the owner, in own sessions with two computers on BIN
    if not os.path.exists(OLDN): skip('RC14', 'no %s beside the binary under test (--old-n): the case of an older node in an own session did not run' % os.path.basename(OLDN)); return
    O, s, r0, k0 = chain_owner(13); P = Node('P5', 13, owner=O); X = Node('X5', 14, bin_=OLDN); Y = Node('Y5', 15); ENG.extend([P, X, Y]); EXTRA.extend([P, Y])
    p = [pair(P, n, nm, 'Linux') for n, nm in ((X, 'walrus'), (Y, 'osprey'))]
    if not all(x['ok'] for x in p): check('RC14', False, 'the two pairings (X5 is v9.8n): %s' % p); return
    def up_py(cap=60): look(P, Y); return wait(lambda: of(P, Y, 'up') == '1' and of(Y, P, 'up') == '1', cap, 0.3)[0]
    tm = met_all([P, X, Y]); xo0 = owner_file(X); xb0 = X.ob(); pb0, yb0 = P.ob(), Y.ob(); mk = made_of(r0)
    # a signed one: at once on the two that know the frames
    k1 = os.urandom(32); rec1 = ownrec(s, pk(k1), mk + 7); n1 = recnew(rec1, pk(k0), k0); r1 = line_new(P, rec1, pk(k0), n1[-64:]); t1 = all_held([P, Y], rec1, 45)
    # an unsigned one: X5 has a say and can say nothing; P5 and Y5 apply on the date (rule b)
    up_py(); k2 = os.urandom(32); rec2 = ownrec(s, pk(k2), mk + 14); recnew(rec2, pk(k1)); r2 = line_new(P, rec2, pk(k1)); t_h = time.time()
    ty, _ = wait(lambda: Y.rst()['state'] == 'waiting', 45, 0.1); t_y = time.time(); rx = ctl(X.ctl, 'dir owner recno').strip()
    tw, ta, l0, lmin, mine, hs = follow([P, Y], rec2, WAIT + 15, {P: t_h, Y: t_y}); span = {n: ta[n] - tw[n] for n in ta if n in tw}; xo1 = owner_file(X)
    agree = len(ta) == 2 and P.held() == rec2.hex() and Y.held() == rec2.hex()
    # one more, stopped by Y5: the two still agree
    up_py(); ev0 = {n: n.nev() for n in (P, Y)}; rec3 = ownrec(s, pk(os.urandom(32)), mk + 21); recnew(rec3, pk(k2)); r3 = line_new(P, rec3, pk(k2)); tws = all_state([P, Y], 'waiting', 45)
    rn = ctl(Y.ctl, 'dir owner recno').strip(); tn = all_held([P, Y], rec2, 45); ev1 = {n: n.nev() for n in (P, Y)}
    okev = all(ev1[n][2] - ev0[n][2] == 1 and ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] == ev0[n][1] for n in (P, Y))
    # 3b.9 still whole with the older node: a rename signed by the home reaches it
    look(P, X, Y); rnm = ctl(P.ctl, 'dir owner name %s narwhal Linux' % X.dev).strip(); t9, _ = wait(lambda: of(X, X, 'name') == 'narwhal' and of(Y, X, 'name') == 'narwhal', 120, 0.5)
    xo2 = owner_file(X); xb1 = X.ob(); pb1, yb1 = P.ob(), Y.ob()
    same = len(xo0) == 2 and xo0[1] == r0.hex() and xo1 == xo0 and xo2 == xo0
    check('RC14', tm is not None and r1 == 'ok applied' and t1 is not None and r2 == 'ok waiting %d' % WAIT and ty is not None and not rx.startswith('ok') and agree and all(WAIT - 1.5 <= span.get(n, -1) <= WAIT + 6 for n in (P, Y))
          and r3 == 'ok waiting %d' % WAIT and tws is not None and rn == 'ok' and tn is not None and okev and rnm == 'ok' and t9 is not None and same and X.on() and P.on() and Y.on() and (pb1, yb1) == (pb0, yb0),
          'P5 and Y5 on the binary under test, X5 on v9.8n, the three met after %s s; signed "%s": P5 and Y5 hold it after %s s (45); unsigned "%s": Y5 waits after %s s, X5\'s recno "%s" (not ok); from first seen waiting to applied %s s (%.1f to %d), the same OWNREC on both %s; '
          'one more "%s" stopped by Y5\'s recno "%s": both none and unchanged after %s s, one waiting and one cancelled event each %s; a rename by P5 "%s" shown by X5 and Y5 after %s s (120); X5\'s .owner unchanged through it all %s, X5 still runs %s; o_bad P5 %d -> %d, Y5 %d -> %d (unchanged), X5 %d -> %d (shown)' % (
              tm, r1, t1, r2, ty, rx[:40], fmt([P, Y], span), WAIT - 1.5, WAIT + 6, agree, r3, rn, tn, okev, rnm, t9, same, X.on(), pb0, pb1, yb0, yb1, xb0, xb1))

def again_chain():   # RC15: an unsigned RECNEW with a higher made replaces a waiting one, one an hour at most (the hour AGAIN s here)
    O, s, r0, k0 = chain_owner(14); env = {'MTL_TEST_REC_WAIT_S': str(AG_WAIT)}
    G = Node('G6', 16, owner=O, env=env); K = Node('K6', 17, env=env); ENG.extend([G, K]); EXTRA.extend([G, K])
    p = pair(G, K, 'tapir', 'Linux')
    if not p['ok']: check('RC15', False, 'the pairing: %s' % p); return
    look(G, K); tm, _ = wait(lambda: of(G, K, 'up') == '1' and of(K, G, 'up') == '1', 150, 0.3)
    mk = made_of(r0); recs = [ownrec(s, pk(os.urandom(32)), mk + 7 * (j + 1)) for j in range(3)]; nw = [recnew(r, pk(k0)) for r in recs]; hh = [rhash(n)[:8].hex() for n in nw]
    nlow = recnew(ownrec(s, pk(os.urandom(32)), mk + 3), pk(k0))   # above the OWNREC held, below the one that waits
    def shot(body):   # an OWNR frame from G6 over its session with K6: (the sessions it went over, K6's o_bad before and after, K6's state after)
        b0 = K.ob(); f = frame(G, 0x70, body); time.sleep(0.8); return sent(f), b0, K.ob(), K.rst()
    ev0 = K.nev(); r1 = line_new(G, recs[0], pk(k0)); tk, _ = wait(lambda: K.rst()['state'] == 'waiting', 45, 0.1); t_k = time.time()
    e1 = shot(ownr(waiting=nw[1])); dt1 = time.time() - t_k   # within the hour of K6's first sight: refused
    time.sleep(max(0.0, t_k + AGAIN + 1.5 - time.time()))
    e2 = shot(ownr(waiting=nlow))   # past the hour, a lower made: refused
    l3 = int(K.rst().get('left', -1)); f3 = sent(frame(G, 0x70, ownr(waiting=nw[1]))); t3, _ = wait(lambda: K.rst().get('hash') == hh[1], 5, 0.1); k3 = K.rst()   # past the hour, a higher made: it replaces
    e4 = shot(ownr(waiting=nw[2]))   # at once after: a still higher made refused (one an hour at most)
    tg, _ = wait(lambda: G.rst().get('hash') == hh[1], 45); ev1 = K.nev()
    rn = ctl(K.ctl, 'dir owner recno').strip(); tn = all_held([G, K], r0, 45); ev2 = K.nev()
    def refused(e, h): return e[0] >= 1 and e[2] == e[1] and e[3]['state'] == 'waiting' and e[3].get('hash') == h   # (round 962, mt-node v9.8u: not taken and NOT counted bad; v9.8o-v9.8t: o_bad rose by one a session)
    def soon(e): return int(e[3].get('soon') or 0)
    wk, wg = (K.evs('cancelled') or [{}])[-1].get('why'), (G.evs('cancelled') or [{}])[-1].get('why')   # RC20 (round 962): the event says why: this computer's own no, another computer's
    check('RC20', rn == 'ok' and tn is not None and wk == 'stop-here' and wg == 'stop', 'K6\'s own recno: its cancelled event says why "%s" (stop-here), G6\'s "%s" (stop)' % (wk, wg))
    check('RC15', tm is not None and r1 == 'ok waiting %d' % AG_WAIT and tk is not None and dt1 < AGAIN - 1 and refused(e1, hh[0]) and refused(e2, hh[0]) and soon(e1) >= 1 and soon(e2) == soon(e1) and soon(e4) > int(k3.get('soon') or 0) and f3 >= 1 and t3 is not None and int(k3.get('left', -1)) >= AG_WAIT - 3 and int(k3.get('left', -1)) > l3 >= 0
          and refused(e4, hh[1]) and tg is not None and ev1[0] - ev0[0] == 2 and ev1[1] == ev0[1] and ev1[2] == ev0[2] and rn == 'ok' and tn is not None and ev2[2] - ev0[2] == 1 and ev2[1] == ev0[1],
          'the wait %d s, so the hour between two unsigned ones %.0f s; unsigned on G6 "%s", K6 waits after %s s; a higher made in an OWNR frame %.1f s after K6 first waited: over %d session(s), K6\'s o_bad %d -> %d, it waits for the first %s; '
          'past the hour a made below the waiting one\'s: o_bad %d -> %d, the first still %s; the higher made again: K6 waits for it after %s s (5), left %s (was %d; the whole wait again); a still higher made at once after: o_bad %d -> %d, K6 keeps the second %s; '
          'G6 took the second from K6 after %s s (45); K6\'s waiting events +%d (2), applied +%d (0); K6\'s recno "%s": both none with the first OWNREC after %s s (45), cancelled +%d' % (
              AG_WAIT, AGAIN, r1, tk, dt1, e1[0], e1[1], e1[2], e1[3].get('hash') == hh[0], e2[1], e2[2], e2[3].get('hash') == hh[0], t3, k3.get('left'), l3, e4[1], e4[2], e4[3].get('hash') == hh[1], tg, ev1[0] - ev0[0], ev1[1] - ev0[1], rn, tn, ev2[2] - ev0[2]))

def nos_chain():   # RC16: 8 RECNOs held at most, the oldest goes; never the one that stopped the RECNEW waiting here
    O, s, r0, k0 = chain_owner(15); G = Node('G7', 18, owner=O); K = Node('K7', 19); ENG.extend([G, K]); EXTRA.extend([G, K])
    p = pair(G, K, 'ocelot', 'Linux')
    if not p['ok']: check('RC16', False, 'the pairing: %s' % p); return
    def up(cap=150): look(G, K); return wait(lambda: of(G, K, 'up') == '1' and of(K, G, 'up') == '1', cap, 0.3)[0]
    tm = up(); OPK = pk(s); ks = seed_of(K.key); T0 = int(time.time()) - 1000
    no = [recno(ks, OPK, os.urandom(32), T0 + j) for j in range(10)]; hx = [x.hex() for x in no]   # ten of K7's key for hashes that wait nowhere: no[0] the oldest, no[9] the newest
    gb0 = G.ob(); f8 = [sent(frame(K, 0x70, ownr(nos=[no[j], no[j + 1]]))) for j in (1, 3, 5, 7)]
    t8, _ = wait(lambda: nos_of(G) == set(hx[1:9]), 10); n8 = num(G.ost(), 'recnos')
    f9 = sent(frame(K, 0x70, ownr(nos=[no[9]]))); t9, _ = wait(lambda: nos_of(G) == set(hx[2:10]), 10); n9 = num(G.ost(), 'recnos')   # the ninth, the newest: the oldest goes
    f0 = sent(frame(K, 0x70, ownr(nos=[no[0]]))); time.sleep(1.5); s0 = nos_of(G); n0 = num(G.ost(), 'recnos'); gb1 = G.ob(); g0 = G.rst()   # one older than all eight: it is the oldest, not kept
    tk, _ = wait(lambda: nos_of(K) == set(hx[2:10]), 45)   # K7 holds what G7 holds (it sent them by the test's switch and took them from G7)
    check('RC16 cap', tm is not None and min(f8) >= 1 and t8 is not None and n8 == 8 and f9 >= 1 and t9 is not None and n9 == 8 and f0 >= 1 and s0 == set(hx[2:10]) and n0 == 8 and gb1 == gb0 and g0['state'] == 'none' and g0['ownrec'] == r0.hex() and tk is not None,
          'eight RECNOs of K7\'s key in four OWNR frames (over %s session(s)): G7\'s file holds those eight after %s s (10), recnos=%d; the ninth, the newest: the eight newest held after %s s (10), the oldest gone, recnos=%d; one older than all: the file unchanged %s, recnos=%d; '
          'G7\'s o_bad %d -> %d (none counted bad), its state %s with the first OWNREC %s; K7 holds the same eight after %s s (45)' % (f8, t8, n8, t9, n9, s0 == set(hx[2:10]), n0, gb0, gb1, g0['state'], g0['ownrec'] == r0.hex(), tk))
    if t9 is None or tk is None: return
    # the one that stops the RECNEW waiting here stays, whatever its time
    up(60); rec = ownrec(s, pk(os.urandom(32)), made_of(r0) + 7); nwx = recnew(rec, pk(k0)); ev0 = {n: n.nev() for n in (G, K)}; r = line_new(G, rec, pk(k0)); tws = all_state([G, K], 'waiting', 45)
    stop = recno(ks, OPK, rhash(nwx), T0 - 5); want = set([stop.hex()] + hx[3:10])   # older than every RECNO held: by its time it would be the one to go
    fs = sent(frame(K, 0x70, ownr(nos=[stop]))); tg, _ = wait(lambda: G.rst()['state'] == 'none', 10); g = G.rst(); sg = nos_of(G); ng = num(G.ost(), 'recnos')
    again = line_new(G, rec, pk(k0)); tkk, _ = wait(lambda: K.rst()['state'] == 'none' and nos_of(K) == want, 45); kk = K.rst(); ev1 = {n: n.nev() for n in (G, K)}; gb2 = G.ob()
    okev = all(ev1[n][0] - ev0[n][0] == 1 and ev1[n][2] - ev0[n][2] == 1 and ev1[n][1] == ev0[n][1] for n in (G, K))
    check('RC16 stop', r == 'ok waiting %d' % WAIT and tws is not None and fs >= 1 and tg is not None and g['ownrec'] == r0.hex() and sg == want and ng == 8 and again == 'err recnew: not taken' and tkk is not None and kk['ownrec'] == r0.hex() and okev and gb2 == gb0,
          'unsigned "%s", both wait after %s s (45); a RECNO for it by K7\'s key, its time older than the eight held, over %d session(s): G7 none after %s s (10) with the first OWNREC %s; its file holds that RECNO and the seven newest, the next oldest gone %s, recnos=%d; '
          'the same RECNEW again on G7\'s line "%s"; K7 none with the same eight after %s s (45), its OWNREC unchanged %s; one waiting and one cancelled event each, none applied %s; G7\'s o_bad %d -> %d' % (
              r, tws, fs, tg, g['ownrec'] == r0.hex(), sg == want, ng, again, tkk, kk['ownrec'] == r0.hex(), okev, gb0, gb2))

def oldp_chain():   # RC17: mt-node v9.8p (the wait as running time) in the same home as computers on BIN (the wait by the date)
    if not os.path.exists(OLDP): skip('RC17', 'no %s beside the binary under test (--old-p): the case of a v9.8p computer in the same home did not run' % os.path.basename(OLDP)); return
    O, s, r0, k0 = chain_owner(16); P = Node('P8', 20, owner=O); X = Node('X8', 21, bin_=OLDP); Y = Node('Y8', 22); ENG.extend([P, X, Y]); EXTRA.extend([P, X, Y])
    p = [pair(P, n, nm, 'Linux') for n, nm in ((X, 'marten'), (Y, 'plover'))]
    if not all(x['ok'] for x in p): check('RC17 date', False, 'the two pairings (X8 is v9.8p): %s' % p); return
    mk = [made_of(r0)]; cur = r0; HEAR = 600
    def new_rec(): mk.append(mk[-1] + 7); return ownrec(s, pk(os.urandom(32)), mk[-1])
    tm = met_all([P, X, Y])
    if tm is None: check('RC17 date', False, 'P8, X8 and Y8 do not all say each other up after 150 s'); return
    # ---- each by its own rule across the date
    rec = new_rec(); recnew(rec, pk(k0)); r = line_new(P, rec, pk(k0)); tws = all_state([P, X, Y], 'waiting', 45); t_w = time.time()
    time.sleep(5.0); lx = int(X.rst().get('left', -1)); ly = int(Y.rst().get('left', -1)); X.stop(); Y.stop(); tp = all_held([P], rec, WAIT + 10)
    time.sleep(max(0.0, t_w + WAIT + 5 - time.time()))
    X.start(); x0 = X.rst(); Y.start({'MTL_TEST_REC_HEAR_S': str(HEAR)}); y0 = Y.rst(); look(P, X, Y); tx = ty = None; t_end = time.time() + 150
    while time.time() < t_end and (tx is None or ty is None):   # (both followed in one loop: each time is its own, from when its control port answered)
        if tx is None and X.rst()['state'] == 'none' and X.held() == rec.hex(): tx = round(time.time() - X.t_ctl, 1)
        if ty is None and Y.rst()['state'] == 'none' and Y.held() == rec.hex(): ty = round(time.time() - Y.t_ctl, 1)
        time.sleep(0.15)
    xl = int(x0.get('left', -1))
    okx = x0['state'] == 'waiting' and 'due' not in x0 and x0['ownrec'] == cur.hex() and xl >= 1 and lx - 3 <= xl <= lx + 1 and tx is not None and xl - 3 <= tx <= xl + 6
    oky = y0['state'] == 'waiting' and y0.get('left') == '0' and y0.get('due') == '1' and y0['ownrec'] == cur.hex() and ty is not None
    check('RC17 date', r == 'ok waiting %d' % WAIT and tws is not None and tp is not None and okx and oky,
          'P8 and Y8 on the binary under test, X8 on v9.8p, met after %s s; unsigned "%s", the three wait after %s s (45); X8 and Y8 stopped with left %d and %d; P8 holds the new OWNREC %s s after (the date); both started %d s after the date, Y8 with a listening time of %d s. '
          'X8 (running time): %s left %s (%d to %d: what it had), a due= word %s, applied %s s after its start (%d to %d). Y8 (the date): %s left %s due %s hear %s, applied %s s after its start (150: P8 and X8 heard, rule a)' % (
              tm, r, tws, lx, ly, tp, 5, HEAR, x0['state'], x0.get('left'), lx - 3, lx + 1, 'due' in x0, tx, xl - 3, xl + 6, y0['state'], y0.get('left'), y0.get('due'), y0.get('hear'), ty))
    if tx is None or ty is None: return
    cur = rec
    # ---- a no from either stops the three
    res = []
    for who in (X, Y):
        tm2 = met_all([P, X, Y]); ev0 = {n: n.nev() for n in (P, X, Y)}; rec = new_rec(); recnew(rec, pk(k0)); r = line_new(P, rec, pk(k0)); tws = all_state([P, X, Y], 'waiting', 45)
        rn = ctl(who.ctl, 'dir owner recno').strip(); tn = all_held([P, X, Y], cur, 45); ev1 = {n: n.nev() for n in (P, X, Y)}
        okev = all(ev1[n][2] - ev0[n][2] == 1 and ev1[n][0] - ev0[n][0] == 1 and ev1[n][1] == ev0[n][1] for n in (P, X, Y))
        res.append((tm2 is not None and r == 'ok waiting %d' % WAIT and tws is not None and rn == 'ok' and tn is not None and okev,
                    'met again after %s s, unsigned "%s", the three wait after %s s (45); %s\'s recno "%s": the three none with the OWNREC unchanged after %s s (45), one waiting and one cancelled event each and none applied %s' % (tm2, r, tws, who.tag, rn, tn, okev)))
        if not res[-1][0]: break
    check('RC17 no', len(res) == 2 and all(x[0] for x in res), 'a no said on the v9.8p computer, then one said on the newer one: %s' % ' | '.join(x[1] for x in res))

# ---- round 961 (mt-node v9.8t; 3b.11 "Which record each computer holds"): the DEVICE line's rec= and rec-heard=. WRITTEN, NOT RUN
def recf(a, b):   # a's DEVICE line of b: (rec, rec-heard); None where the line has no such fields (an older node's, or no line)
    d = a.devs()[1].get(b.dev, {})
    try: return (int(d['rec']), int(d['rec-heard']))
    except (KeyError, ValueError): return None
def shows(a, b, m): x = recf(a, b); return x is not None and x[0] == m and x[1] >= 0   # a says b holds the record made at m, heard some time ago
def all_show(ns, m, cap): return wait(lambda: all(shows(a, b, m) for a in ns for b in ns), cap, 0.5)[0]
UNKNOWN = (0, -1)
def heldf(n): return {w[0]: int(w[1]) for w in (l.split() for l in rd(os.path.join(n.d, 'owner', 'held')).splitlines()) if len(w) == 4 and w[1].isdigit()}   # P997m: D\owner\held (KEYHEX MADE UNIX HOW): device key -> made

def held_chain():   # RC18: each computer's line shows the old record until that computer takes the new one, then the new
    O, s, r0, k0 = chain_owner(17); H = Node('H9', 23, owner=O); N = Node('N9', 24); C = Node('C9', 25); ENG.extend([H, N, C]); EXTRA.extend([H, N, C]); ns = [H, N, C]
    p = [pair(H, n, nm, 'Linux') for n, nm in ((N, 'heron'), (C, 'stoat'))]
    if not all(x['ok'] for x in p): check('RC18', False, 'the two pairings: %s' % p); return
    tm = met_all(ns); m0 = made_of(r0); m1 = m0 + 7
    if tm is None: check('RC18', False, 'H9, N9 and C9 do not all say each other up after 150 s'); return
    # (1) before any change: the first record everywhere, a computer's own line heard 0 s ago
    t0 = all_show(ns, m0, 60); own0 = [recf(a, a) for a in ns]; ok1 = t0 is not None and all(x == (m0, 0) for x in own0)
    # (2) C9 off; a signed change on H9: the lines of the computers that took it turn, C9's keeps the old record and its age grows
    c_h0 = recf(H, C); C.stop(); time.sleep(1.0)
    k1 = os.urandom(32); rec1 = ownrec(s, pk(k1), m1); n1 = recnew(rec1, pk(k0), k0); r1 = line_new(H, rec1, pk(k0), n1[-64:]); own_h = recf(H, H)
    th = all_held([H, N], rec1, 45); look(H, N); tn, _ = wait(lambda: shows(H, N, m1) and shows(N, H, m1), 60, 0.3)
    seen = []; t_end = time.time() + 8
    while time.time() < t_end: seen.append((recf(H, C), recf(N, C))); time.sleep(1.0)
    old_kept = all(x is not None and y is not None and x[0] == m0 and y[0] == m0 for x, y in seen)
    grows = old_kept and seen[-1][0][1] >= seen[0][0][1] + 5 and seen[-1][1][1] >= seen[0][1][1] + 5
    ok2 = r1 == 'ok applied' and own_h == (m1, 0) and th is not None and tn is not None and old_kept and grows and recf(N, N) == (m1, 0)
    # (3) C9 started: what it knew of the others is gone (memory only); its own line follows the record it holds; the others' lines of it turn
    C.start(); c_first = (recf(C, H), recf(C, N)); c_own0 = recf(C, C); agree = True; saw_old = False; tc = None; t_end = time.time() + 120; look(H, N, C)
    while time.time() < t_end:
        a = C.held(); o = recf(C, C); b = C.held()
        if a == b and a in (r0.hex(), rec1.hex()):   # (the record did not change around this look: the own line must say its made time)
            want = m0 if a == r0.hex() else m1; saw_old = saw_old or want == m0
            if o != (want, 0): agree = False
            if want == m1: tc = round(time.time() - C.t_ctl, 1); break
        time.sleep(0.15)
    tt, _ = wait(lambda: shows(H, C, m1) and shows(N, C, m1) and shows(C, H, m1) and shows(C, N, m1), 90, 0.5)
    ok3 = all(x is not None and x[0] in (m0, m1) and x[1] >= 0 for x in c_first) and c_own0 in ((m0, 0), (m1, 0)) and agree and tc is not None and tt is not None   # (round 965, v9.8v: turned: the lines are the kept ones, D\owner\held; before: not known)
    # (4) H9 started again: every other computer not known until it is heard; its own line from the record it holds (recnew.last)
    tw, _ = wait(lambda: heldf(H).get(N.dev) == m1 and heldf(H).get(C.dev) == m1, 5, 0.2)   # P997m: H9's D\owner\held written (its 0.5 s tick) before the kill
    H.stop(); time.sleep(0.5); H.start(); h_first = (recf(H, N), recf(H, C)); h_own = recf(H, H); look(H, N, C); tr = all_show(ns, m1, 120)
    ok4 = tw is not None and all(x is not None and x[0] == m1 and x[1] >= 0 for x in h_first) and h_own == (m1, 0) and tr is not None   # (round 965: turned, as (3))   # P997m: and tw
    # (5) forged frames from N9 over its own sessions: a bad form is counted and changes nothing; a longer body is taken by its first 8 bytes
    look(H, N); wait(lambda: of(N, H, 'up') == '1' and of(H, N, 'up') == '1', 60, 0.3); b0 = H.ob(); fr = []
    for body in (u64(m1)[:7], u64(m1) + bytes(57), u64(0)):
        fr.append(sent(frame(N, 0x73, body))); time.sleep(1.2)
    tb, _ = wait(lambda: H.ob() == b0 + 3, 5, 0.2); b1 = H.ob(); after_bad = recf(H, N)
    f16 = sent(frame(N, 0x73, u64(m1 + 99) + bytes(8))); tl, _ = wait(lambda: shows(H, N, m1 + 99), 5, 0.2); b2 = H.ob()
    ok5 = all(x >= 1 for x in fr) and tb is not None and after_bad is not None and after_bad[0] == m1 and f16 >= 1 and tl is not None and b2 == b1
    # (6) REC-I6, ODV-I6: the made times are in no node's output
    logs = ''.join(n.log() for n in ns); quiet = 'rec-heard' not in logs and all((' rec=%d' % m) not in logs for m in (m0, m1, m1 + 99))
    check('RC18', ok1 and ok2 and ok3 and ok4 and ok5 and quiet,
          'met after %s s; (1) every line the first record after %s s (60), the own lines %s (each the made time and 0). (2) C9 stopped (H9 said %s of it); signed "%s", H9\'s own line %s at once; H9 and N9 hold it after %s s (45) and show each other\'s new record after %s s (60); '
          'C9\'s line on H9 and N9 over 8 s kept the OLD record %s, rec-heard from %s to %s (grew by 5 or more: %s). (3) C9 started: its lines of H9 and N9 first %s (kept from before its stop, or heard already), its own first %s, its own line agreed with its recstat at every look %s (the old record seen first %s), '
          'the new one %s s after its start (120); all four lines between C9 and the others the new record after %s s (90). (4) H9\'s held file names both with the new record after %s s (5); H9 started again: N9 and C9 first %s (the new record, kept), its own %s; every line the new record after %s s (120). '   # P997m: the held file's wait said
          '(5) from N9, 0x73 of 7 bytes, of 65 and with a made time of 0 sent over %s sessions: H9\'s o_bad %d -> %d after %s s (+3), N9\'s line then %s (unchanged); one of 16 bytes over %d: taken by its first 8 after %s s, o_bad %d. (6) no made time and no rec-heard in any output %s' % (
              tm, t0, own0, c_h0, r1, own_h, th, tn, old_kept, seen[0] if seen else None, seen[-1] if seen else None, grows, c_first, c_own0, agree, saw_old, tc, tt, tw, h_first, h_own, tr, fr, b0, b1, tb, after_bad, f16, tl, b2, quiet))   # P997m: tw

def helds_chain():   # RC19: mt-node v9.8s as one computer of the owner: it says nothing of its record and its own lines lack the fields
    if not os.path.exists(OLDS): skip('RC19', 'no %s beside the binary under test (--old-s): the case of a v9.8s computer beside newer ones did not run' % os.path.basename(OLDS)); return
    O, s, r0, k0 = chain_owner(18); P = Node('P10', 26, owner=O); X = Node('X10', 27, bin_=OLDS); Y = Node('Y10', 28); ENG.extend([P, X, Y]); EXTRA.extend([P, X, Y])
    p = [pair(P, n, nm, 'Linux') for n, nm in ((X, 'gannet'), (Y, 'weasel'))]
    if not all(x['ok'] for x in p): check('RC19', False, 'the two pairings (X10 is v9.8s): %s' % p); return
    tm = met_all([P, X, Y]); m0 = made_of(r0); m1 = m0 + 7
    if tm is None: check('RC19', False, 'P10, X10 and Y10 do not all say each other up after 150 s'); return
    t0 = all_show([P, Y], m0, 60); xraw = ctl(X.ctl, 'dir owner devices'); x_lines = xraw.count('DEVICE '); x_plain = x_lines == 3 and 'rec=' not in xraw and 'rec-heard' not in xraw
    unk0 = (recf(P, X), recf(Y, X)); pb0, yb0, xb0 = P.ob(), Y.ob(), X.ob()
    k1 = os.urandom(32); rec1 = ownrec(s, pk(k1), m1); n1 = recnew(rec1, pk(k0), k0); r1 = line_new(P, rec1, pk(k0), n1[-64:]); th = all_held([P, X, Y], rec1, 60)
    look(P, X, Y); tn, _ = wait(lambda: shows(P, Y, m1) and shows(Y, P, m1), 60, 0.3)
    seen = []; t_end = time.time() + 35   # (past one meeting of the looking computers: 30 s)
    while time.time() < t_end: seen.append((recf(P, X), recf(Y, X))); time.sleep(1.0)
    unk = all(x == (UNKNOWN, UNKNOWN) for x in seen); xraw1 = ctl(X.ctl, 'dir owner devices'); pb1, yb1, xb1 = P.ob(), Y.ob(), X.ob()
    check('RC19', t0 is not None and x_plain and unk0 == (UNKNOWN, UNKNOWN) and r1 == 'ok applied' and th is not None and tn is not None and unk and 'rec=' not in xraw1 and X.on() and P.on() and Y.on() and (pb1, yb1) == (pb0, yb0),
          'P10 and Y10 on the binary under test, X10 on v9.8s, met after %s s; P10 and Y10 show each other\'s first record after %s s (60); X10\'s own list: %d DEVICE lines with no rec= word %s; X10\'s line on P10 and Y10 %s (not known); signed "%s": the three hold it after %s s (60: X10 by the frames it knows); '
          'P10 and Y10 show each other\'s new record after %s s (60); X10\'s line on both stayed not known over 35 s %s, its own list still without the word %s; X10 still runs %s; o_bad P10 %d -> %d, Y10 %d -> %d (unchanged), X10 %d -> %d (shown)' % (
              tm, t0, x_lines, x_plain, unk0, r1, th, tn, unk, 'rec=' not in xraw1, X.on(), pb0, pb1, yb0, yb1, xb0, xb1))

# ---- round 965 (mt-node v9.8v; 3b.11 "kept across a restart, and told on"; REC-I8 as rewritten, REC-I11). WRITTEN, NOT RUN
def recby(a, b): return a.devs()[1].get(b.dev, {}).get('rec-by')   # a's DEVICE line of b: own, kept, told, - (None: no such field)
def heldn(n):   # the lines of its D\owner\held (their count alone: the made times are never printed)
    try: return len([l for l in open(os.path.join(n.d, 'owner', 'held')).read().split('\n') if l])
    except OSError: return -1
def kept_chain():   # RC21 `kept`: what each computer said it holds is on the disk and is shown after a restart, with its age and its source
    O, s, r0, k0 = chain_owner(19); H = Node('H11', 29, owner=O); N = Node('N11', 30); C = Node('C11', 31); ENG.extend([H, N, C]); EXTRA.extend([H, N, C]); ns = [H, N, C]
    p = [pair(H, n, nm, 'Linux') for n, nm in ((N, 'plover'), (C, 'marten'))]
    if not all(x['ok'] for x in p): check('RC21', False, 'the two pairings: %s' % p); return
    tm = met_all(ns); m0 = made_of(r0)
    if tm is None: check('RC21', False, 'H11, N11 and C11 do not all say each other up after 150 s'); return
    t0 = all_show(ns, m0, 60); by0 = [recby(a, b) for a in ns for b in ns]; tf, _ = wait(lambda: heldn(H) == 2 and heldn(N) == 2 and heldn(C) == 2, 20, 0.5)
    ok1 = t0 is not None and all(x == 'own' for x in by0) and tf is not None
    # C11 off, then H11 stopped 6 s and started: its line of C11 is the kept one, its age at least the stop's length and growing; N11's turns to own when heard again
    C.stop(); time.sleep(1.0); a0 = recf(H, C); H.stop(); time.sleep(6.0); H.start(); c1 = recf(H, C); b1 = recby(H, C); n1 = (recf(H, N), recby(H, N)); own = (recf(H, H), recby(H, H))
    time.sleep(5.0); c2 = recf(H, C); b2 = recby(H, C); look(H, N); tn, _ = wait(lambda: recby(H, N) == 'own' and shows(H, N, m0), 90, 0.5)
    ok2 = a0 is not None and c1 is not None and c1[0] == m0 and c1[1] >= a0[1] + 6 and b1 == 'kept' and c2 is not None and c2[1] >= c1[1] + 4 and b2 == 'kept' and n1[0] is not None and n1[0][0] == m0 and n1[1] in ('kept', 'own') and own == ((m0, 0), 'own') and tn is not None
    # a damaged file: lines that do not read are passed by, the others taken; a line of a key no DEVREC names is passed by
    H.stop(); hp = os.path.join(H.d, 'owner', 'held'); good = [l for l in open(hp).read().split('\n') if l]
    open(hp, 'w').write('\n'.join(['zz 1 2 1', '%s 5 5 1' % os.urandom(32).hex()] + good + ['%s 0 9 1' % C.dev]) + '\n'); H.start(); c3 = recf(H, C); b3 = recby(H, C); nd = len(H.devs()[1])
    ok3 = len(good) == 2 and c3 is not None and c3[0] == m0 and b3 == 'kept' and nd == 3 and H.on()
    # C11 started: its own word wins over the kept one
    C.start(); look(H, N, C); tc, _ = wait(lambda: recby(H, C) == 'own' and shows(H, C, m0), 120, 0.5)
    logs = ''.join(n.log() for n in ns); quiet = 'rec-by' not in logs and (' rec=%d' % m0) not in logs
    check('RC21', ok1 and ok2 and ok3 and tc is not None and quiet,
          'met after %s s; every line the first record after %s s (60), rec-by on the nine lines %s, the three held files 2 lines each after %s s (20). C11 stopped (H11 said %s of it); H11 stopped 6 s and started: C11\'s line %s rec-by %s (the record kept, its age 6 s more or over), 5 s later %s %s (grown by 4 or more); N11\'s line first %s; its own %s; N11 heard again and own after %s s (90). '
          'The file with two lines that do not read, a line of an unknown key and a line with a made time of 0 for C11: C11\'s line %s %s, DEVICE lines %d, it runs %s. C11 started: own again after %s s (120). No rec-by and no made time in any output %s' % (
              tm, t0, sorted(set(by0)), tf, a0, c1, b1, c2, b2, n1, own, tn, c3, b3, nd, H.on(), tc, quiet))

def told_chain():   # RC22 `told`: a computer that did not hear another itself shows what a third heard from it, marked told, with the age; never over an own word
    O, s, r0, k0 = chain_owner(20); H = Node('H12', 32, owner=O); N = Node('N12', 33); C = Node('C12', 34); ENG.extend([H, N, C]); EXTRA.extend([H, N, C]); ns = [H, N, C]
    p = [pair(H, n, nm, 'Linux') for n, nm in ((N, 'curlew'), (C, 'ermine'))]
    if not all(x['ok'] for x in p): check('RC22', False, 'the two pairings: %s' % p); return
    tm = met_all(ns); m0 = made_of(r0); m1 = m0 + 7
    if tm is None: check('RC22', False, 'H12, N12 and C12 do not all say each other up after 150 s'); return
    t0 = all_show(ns, m0, 60)
    # N12 off; a signed change on H12, taken by C12; C12 off; N12 started: it never heard C12's new record itself: H12 tells it
    N.stop(); time.sleep(1.0); k1 = os.urandom(32); rec1 = ownrec(s, pk(k1), m1); n1 = recnew(rec1, pk(k0), k0); r1 = line_new(H, rec1, pk(k0), n1[-64:])
    th = all_held([H, C], rec1, 45); look(H, C); tn, _ = wait(lambda: shows(H, C, m1) and recby(H, C) == 'own', 60, 0.3)
    C.stop(); time.sleep(1.0); hc = recf(H, C); N.start(); first = (recf(N, C), recby(N, C)); look(H, N)
    tt, _ = wait(lambda: shows(N, C, m1) and recby(N, C) == 'told', 120, 0.5); told = recf(N, C); hc2 = recf(H, C)
    age_ok = told is not None and hc2 is not None and abs(told[1] - hc2[1]) <= 3   # (the age N12 shows is H12's, a second or two of the way apart)
    selfs = (recby(N, N), recby(H, H), recby(N, H)); time.sleep(6.0); told2 = recf(N, C)
    grows = told is not None and told2 is not None and told2[1] >= told[1] + 4
    ok1 = t0 is not None and r1 == 'ok applied' and th is not None and tn is not None and first[0] is not None and first[0][0] in (m0, m1) and first[1] in ('kept', 'told') and tt is not None and age_ok and grows and selfs[0] == 'own' and selfs[1] == 'own'
    # H12's own line of C12 stays its own hearing (a told word never replaces an own one of this run): N12 tells nothing it was told
    stay = recby(H, C) == 'own' and recf(H, C) is not None and recf(H, C)[0] == m1
    # forged OWN_HEARD (0x74) from N12 over its sessions: out of form counted and nothing changed; about H12 itself and about N12: passed by
    b0 = H.ob(); ent = lambda key, made, age: bytes.fromhex(key) + u64(made) + int(age).to_bytes(4, 'little'); fr = []
    for body in (b'', bytes([1]) + ent(C.dev, m1 + 50, 0)[:43], bytes([9]) + ent(C.dev, m1 + 50, 0) * 9, bytes([2]) + ent(C.dev, m1 + 50, 0)):
        fr.append(sent(frame(N, 0x74, body))); time.sleep(1.2)
    tb, _ = wait(lambda: H.ob() >= b0 + 3, 5, 0.2); b1 = H.ob(); after_bad = recf(H, C)
    g = sent(frame(N, 0x74, bytes([3]) + ent(H.dev, m1 + 60, 0) + ent(N.dev, m1 + 61, 0) + ent(os.urandom(32).hex(), m1 + 62, 0))); time.sleep(1.5); b2 = H.ob()
    after = (recf(H, H), recf(H, N), recf(H, C), len(H.devs()[1]))
    ok2 = stay and tb is not None and after_bad is not None and after_bad[0] == m1 and g >= 1 and b2 == b1 and after[0] == (m1, 0) and after[1] is not None and after[1][0] == m1 and after[2] is not None and after[2][0] == m1 and after[3] == 3
    logs = ''.join(n.log() for n in ns); quiet = 'rec-by' not in logs and all((' rec=%d' % m) not in logs for m in (m0, m1, m1 + 50, m1 + 60))
    check('RC22', ok1 and ok2 and quiet,
          'met after %s s, the first record everywhere after %s s (60). N12 stopped; signed "%s": H12 and C12 hold it after %s s (45), H12 heard C12\'s new record itself after %s s (60); C12 stopped (H12\'s line of it %s); N12 started: its line of C12 first %s; '
          'the new record, told, after %s s (120): %s beside H12\'s own %s (ages 3 s apart or less: %s); 6 s later %s (grown: %s); rec-by of N12\'s own, H12\'s own, N12\'s of H12: %s. H12\'s line of C12 stays its own hearing %s. '
          'From N12, 0x74 empty, cut short, with a count of 9 and with a count that does not fit, over %s sessions: H12\'s o_bad %d -> %d after %s s (3 or more), C12\'s line then %s; one about H12 itself, about N12 and about an unknown key over %d: o_bad %d, the lines own, N12, C12 and their count %s. No rec-by and no made time in any output %s' % (
              tm, t0, r1, th, tn, hc, first, tt, told, hc2, age_ok, told2, grows, selfs, stay, fr, b0, b1, tb, after_bad, g, b2, after, quiet))
    # a v9.8u computer of the same owner: it is sent OWN_HEARD, which it does not know: it runs on, and its own lines have no rec-by
    if not os.path.exists(OLDU): skip('RC22 old', 'no %s beside the binary under test (--old-u): the case of a v9.8u computer beside newer ones did not run' % os.path.basename(OLDU)); return
    X = Node('X12', 35, bin_=OLDU); ENG.append(X); EXTRA.append(X); px = pair(H, X, 'osprey', 'Linux')
    if not px['ok']: check('RC22 old', False, 'the pairing of the v9.8u computer: %s' % px); return
    look(H, N, X); tx, _ = wait(lambda: shows(H, X, m1) and recby(H, X) == 'own' and of(X, H, 'up') == '1', 150, 0.5); xb0 = X.ob(); time.sleep(35.0); look(H, N, X); time.sleep(3.0)
    xraw = ctl(X.ctl, 'dir owner devices'); xs = recf(X, H)
    check('RC22 old', tx is not None and X.on() and H.on() and 'rec-by' not in xraw and xs is not None and xs[0] == m1,
          'a v9.8u computer paired into the home: H12 shows its record by its own word after %s s (150); over 35 s and a meeting it runs on %s, its o_bad %d -> %d (shown: a frame it does not know), its own list has no rec-by %s and shows H12\'s record %s' % (tx, X.on(), xb0, X.ob(), 'rec-by' not in xraw, xs))

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_recnew_node: %s or %s missing' % (BIN, CARD))
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], Fp('dht.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], Fp('stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], Fp('stun2.out'))
time.sleep(0.7)
try:
    threading.Thread(target=engine, daemon=True).start()
    def guard(fn, name):
        def run():
            try: fn()
            except Exception as e: check(name, False, 'the test itself failed: %r' % (e,))
        return run
    side = [threading.Thread(target=guard(fn, nm), daemon=True) for key, fn, nm in (('alone', alone_chain, 'RC6'), ('friend', friend_chain, 'RC10 friend'), ('date', date_chain, 'RC12 and RC13'),
                                                                                              ('again', again_chain, 'RC15'), ('nos', nos_chain, 'RC16'), ('oldn', oldn_chain, 'RC14'), ('oldp', oldp_chain, 'RC17'),
                                                                                              ('held', held_chain, 'RC18'), ('helds', helds_chain, 'RC19'), ('kept', kept_chain, 'RC21'), ('told', told_chain, 'RC22')) if key in ONLY]
    for th in side: th.start(); time.sleep(0.5)
    if 'main' in ONLY: guard(main_chain, 'RC main')()
    for th in side: th.join(900)
except SystemExit: pass
finally:
    ENG_STOP = True
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass%s (out: %s)' % (k, len(RES), (', %d skipped: %s' % (len(SKIPS), ', '.join(SKIPS))) if SKIPS else '', OUT), flush=True)
if AR.json: json.dump(RJ, open(AR.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if (RES or SKIPS) and k == len(RES) else 1)
