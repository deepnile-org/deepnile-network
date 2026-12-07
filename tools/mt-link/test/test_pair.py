# mt-node v8.2's pairing (docs\link-pairing-spec.md section 10): every case and invariant, automatic.
#   T1  inviter (our home: the lab's router as seen) and joiner (another home, its port kept), found by the DHT under
#       the invite's names: paired and sealed; the inviter's peers file holds the joiner's key; both .spent; a transfer
#   T2  after T1: the inviter restarted WITHOUT --pair (its peers file alone), then the joiner with its invite file gone
#       (only .spent left): up with keys each time, transfers intact (PA7)
#   T3  a joiner with a wrong secret (told the address): no session, pair bad > 0, the peers file unchanged (PA1)
#   T4  a pair made by an address alone (no DHT); then a stranger (its own key) with the right secret: refused, pair
#       taken > 0, the peers file unchanged, the first pair untouched (PA2, PA3)
#   T5  the inviter stops right after writing the key (MTL_TEST_PAIR_DIE): the key is on disk; after its restart up with
#       keys, the joiner's .spent written (PA4)
#   T6  the inviter's peers file read-only: refused, pair nowrite > 0, nothing kept, no .spent
#   T7  an expired invite: refused, pair expired > 0
#   T8  beacons: one with a wrong MAC is dropped (beacon_bad > 0, no answer); a right one brings the joiner's first
#       message to its source (beacons in > 0)
#   python test_pair.py BIN [--ftype restricted] [--parts 12345678] [--cap 60]
import argparse, hashlib, hmac, os, re, socket, stat, struct, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--ftype', default='restricted')
ap.add_argument('--parts', default='12345678')
ap.add_argument('--cap', type=float, default=60.0)
A = ap.parse_args()
BIN = os.path.abspath(A.bin)
HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP = 30495, 46896, 3493
HOME_US, HOME_F = 41, 42
TYPES = {
    'restricted':         dict(map='eim', filter='adf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted':    dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'r133-hairpin-nolan': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1, lan=0),
}
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'pair-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []
def start(args, out, env=None):
    e = dict(os.environ); e.pop('MTL_FIXED_PORT', None); e.pop('MTL_TEST_PAIR_DIE', None); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=HERE); procs.append(p); return p
def ctl(port, line):
    for _ in range(30):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def sess(port):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('SESSION ft '): return l
    return ''
up = lambda l: ': up |' in l and 'sealed=yes' in l
def pair_field(l, k):
    m = re.search(r' \| pair=(\w+)(.*)', l)
    if not m: return None
    if k == 'state': return m.group(1)
    m2 = re.search(r' %s=(\d+)' % k, m.group(2)); return int(m2.group(1)) if m2 else None
def beacons_in(l):
    m = re.search(r' beacons=(\d+)/(\d+)', l); return int(m.group(1)) if m else -1
def wait(port, pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        l = sess(port)
        if pred(l): return round(time.time() - t0, 1), l
        time.sleep(0.25)
    return None, sess(port)
def transfer(port, seconds=2):
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False
    c.settimeout(20); sent = bytearray(); got = bytearray()
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = hashlib.sha256(str(k).encode()).digest() * 64; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.005)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < 20: time.sleep(0.1)
    c.close(); th.join(2)
    return bytes(got) == bytes(sent) and len(sent) > 50000
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(16)
    def run():
        while True:
            c, _ = srv.accept()
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    c.sendall(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
def F(n): return os.path.join(HERE, 'pt_' + n)
def make_key(n):
    if os.path.exists(F(n)): os.remove(F(n))
    out = subprocess.run([BIN, '--make-keys', F(n)], capture_output=True, text=True).stdout
    return out.split('public key ')[1].split()[0]
def write(n, text): open(F(n), 'w').write(text)
def secret(): return os.urandom(32).hex()
def check(name, ok, detail=''):
    RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def first_port(out):
    for _ in range(40):
        try:
            m = re.search(r'first socket on UDP (\d+)', open(out).read())
            if m: return int(m.group(1))
        except OSError: pass
        time.sleep(0.1)
    return 0
def node(tag, key, peers, seek, udp, ctlp, pair=None, home=None, host=2, fixed=False, env=None):
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % ctlp, '--keys', F(key), '--peers', F(peers)]
    e = dict(env or {})
    if home: args += ['--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--bind', '127.%d.0.%d' % (home, host)]; e['MTL_NATBOX'] = '127.0.0.1:%d' % (47100 + home)
    else: args += ['--stun', 'none', '--dht-boot', 'off']
    if pair: args += ['--pair', pair]
    if fixed: e['MTL_FIXED_PORT'] = '1'
    args += ['--seek', seek]
    out = os.path.join(OUT, tag + '.out')
    return start(args, out, e), out
def kill(p):
    try: p.kill(); p.wait(5)
    except Exception: pass
SEEK_I = lambda lp: 'ft pc friend map 127.0.0.1:%d=%d lz4 zstd' % (lp, ECHO)
SEEK_J = 'ft friend pc allow %d' % ECHO

for f in os.listdir(HERE):   # (round 246b: a run stopped half-way leaves its .spent files: the next run's invites looked spent)
    if f.startswith('pt_'):
        try: os.chmod(os.path.join(HERE, f), stat.S_IREAD | stat.S_IWRITE); os.remove(os.path.join(HERE, f))   # (the test's own throwaway files)
        except OSError: pass
echo_srv(ECHO)
dht = start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun = start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
nbs = []
for h, t in ((HOME_US, 'r133-hairpin-nolan'), (HOME_F, A.ftype)):
    args = [sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47100 + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
    for k, v in TYPES[t].items(): args += ['--' + k, str(v)]
    nbs.append(start(args, os.path.join(OUT, 'natbox-%d.out' % h)))
time.sleep(0.8)
try:
    if '1' in A.parts or '2' in A.parts:
        print('T1. pairing through the DHT, behind two homes (the friend: %s)' % A.ftype, flush=True)
        pI = make_key('kI'); pJ = make_key('kJ'); S = secret()
        write('pI', ''); write('pJ', 'pc %s\n' % pI); write('invI', S + '\n'); write('invJ', S + '\n')
        J, jo = node('T1-J', 'kJ', 'pJ', SEEK_J, 42142, 43142, pair='pc:' + F('invJ'), home=HOME_F, fixed=True); time.sleep(0.5)
        I, io = node('T1-I', 'kI', 'pI', SEEK_I(31141), 42141, 43141, pair='friend:' + F('invI'), home=HOME_US)
        t_up, l = wait(43141, up, A.cap)
        check('T1 paired and sealed', t_up is not None, '(%s s)' % t_up)
        check('T1 the inviter\'s peers file holds the joiner\'s key (PA4)', ('friend %s' % pJ) in open(F('pI')).read())
        check('T1 both invites spent', os.path.exists(F('invI.spent')) and os.path.exists(F('invJ.spent')))
        lj = sess(43142); check('T1 both say pair=done', pair_field(l, 'state') == 'done' and pair_field(lj, 'state') == 'done', '(%s / %s)' % (pair_field(l, 'state'), pair_field(lj, 'state')))
        check('T1 a transfer intact', t_up is not None and transfer(31141))
        if '2' in A.parts:
            print('T2. restarts after the pairing: the invite unused', flush=True)
            kill(I); time.sleep(1.5)
            I, io = node('T2-I', 'kI', 'pI', SEEK_I(31141), 42141, 43141, home=HOME_US)   # no --pair: the peers file alone
            t2, l = wait(43141, up, A.cap); check('T2 the inviter restarted without --pair: up with keys (PA7)', t2 is not None, '(%s s)' % t2)
            check('T2 a transfer intact after it', t2 is not None and transfer(31141))
            kill(J); time.sleep(1.5); os.replace(F('invJ'), F('invJ.moved'))   # only its .spent is left
            J, jo = node('T2-J', 'kJ', 'pJ', SEEK_J, 42142, 43142, pair='pc:' + F('invJ'), home=HOME_F, fixed=True)
            t3, l = wait(43141, lambda l: up(l) and 'resets=0' not in l, A.cap)
            lj = sess(43142)
            check('T2 the joiner restarted, its invite gone (only .spent): up with keys, pair=done', t3 is not None and pair_field(lj, 'state') == 'done', '(%s s, %s)' % (t3, pair_field(lj, 'state')))
            check('T2 a transfer intact after it', t3 is not None and transfer(31141))
        kill(I); kill(J); time.sleep(1)
    if '5' in A.parts:
        print('T5. the inviter stops right after writing the key', flush=True)
        pI = make_key('kI5'); pJ = make_key('kJ5'); S = secret()
        write('pI5', ''); write('pJ5', 'pc %s\n' % pI); write('invI5', S + '\n'); write('invJ5', S + '\n')
        J, jo = node('T5-J', 'kJ5', 'pJ5', SEEK_J, 42152, 43152, pair='pc:' + F('invJ5'), home=HOME_F, fixed=True); time.sleep(0.5)
        I, io = node('T5-I', 'kI5', 'pI5', SEEK_I(31151), 42151, 43151, pair='friend:' + F('invI5'), home=HOME_US, env={'MTL_TEST_PAIR_DIE': '1'})
        t0 = time.time(); rc = None
        while time.time() - t0 < A.cap and rc is None: rc = I.poll(); time.sleep(0.25)
        check('T5 the inviter stopped after the pairing (the test hook)', rc == 9, '(exit %s)' % rc)
        check('T5 the key was on disk before any answer (PA4)', ('friend %s' % pJ) in open(F('pI5')).read())
        check('T5 the joiner has not spent its invite yet', not os.path.exists(F('invJ5.spent')))
        I, io = node('T5-I2', 'kI5', 'pI5', SEEK_I(31151), 42151, 43151, pair='friend:' + F('invI5'), home=HOME_US)
        t5, l = wait(43151, up, A.cap)
        check('T5 after its restart: up with keys', t5 is not None, '(%s s)' % t5)
        t0 = time.time()
        while time.time() - t0 < 5 and not os.path.exists(F('invJ5.spent')): time.sleep(0.2)
        check('T5 the joiner spent its invite on the answer', os.path.exists(F('invJ5.spent')))
        check('T5 a transfer intact', t5 is not None and transfer(31151))
        kill(I); kill(J); time.sleep(1)
    # the refusals: no routers, no DHT; the joiner is told the inviter's address (what is tested is the inviter's rule)
    def lone_pair(tag, base, inv_i_text, inv_j_text, peers_i=''):
        pI = make_key('k%sI' % tag); pJ = make_key('k%sJ' % tag)
        write('p%sI' % tag, peers_i); write('p%sJ' % tag, 'pc %s\n' % pI); write('inv%sI' % tag, inv_i_text); write('inv%sJ' % tag, inv_j_text)
        I, io = node('%s-I' % tag, 'k%sI' % tag, 'p%sI' % tag, SEEK_I(31100 + base), 42100 + base, 43100 + base, pair='friend:' + F('inv%sI' % tag))
        J, jo = node('%s-J' % tag, 'k%sJ' % tag, 'p%sJ' % tag, SEEK_J, 42101 + base, 43101 + base, pair='pc:' + F('inv%sJ' % tag))
        ip = first_port(io); r = ctl(43101 + base, 'hint ft 127.0.0.1:%d' % ip)
        return I, J, pI, pJ, r
    if '3' in A.parts:
        print('T3. a wrong secret', flush=True)
        I, J, pI, pJ, r = lone_pair('T3', 60, secret() + '\n', secret() + '\n'); time.sleep(8)
        l = sess(43160)
        check('T3 no session, the proof counted bad, nothing written (PA1)', r.startswith('OK') and 'sealed=yes' not in l and (pair_field(l, 'bad') or 0) > 0 and open(F('pT3I')).read() == '' and not os.path.exists(F('invT3I.spent')),
              '(hint %s; bad=%s)' % (r.strip(), pair_field(l, 'bad')))
        kill(I); kill(J)
    if '4' in A.parts:
        print('T4. a pair by an address alone, then a stranger with the right secret', flush=True)
        S = secret()
        I, J, pI, pJ, r = lone_pair('T4', 70, S + '\n', S + '\n')
        t4, l = wait(43170, up, 20); check('T4 paired by the address alone (no DHT)', t4 is not None, '(%s s)' % t4)
        pS = make_key('kT4S'); write('pT4S', 'pc %s\n' % pI); write('invT4S', S + '\n')
        St, so = node('T4-S', 'kT4S', 'pT4S', SEEK_J, 42172, 43172, pair='pc:' + F('invT4S'))
        r2 = ctl(43172, 'hint ft 127.0.0.1:%d' % first_port(os.path.join(OUT, 'T4-I.out'))); time.sleep(8)
        l = sess(43170); ls = sess(43172)
        check('T4 the stranger refused: pair taken > 0, the peers file holds only the first key (PA2, PA3)', r2.startswith('OK') and (pair_field(l, 'taken') or 0) > 0 and open(F('pT4I')).read() == 'friend %s\n' % pJ and 'sealed=yes' not in ls,
              '(taken=%s)' % pair_field(l, 'taken'))
        check('T4 the first pair untouched: still up, a transfer intact', up(l) and transfer(31170))
        kill(I); kill(J); kill(St)
    if '6' in A.parts:
        print('T6. the peers file cannot be written', flush=True)
        S = secret(); write('pT6I', ''); os.chmod(F('pT6I'), stat.S_IREAD)
        try:
            pI = make_key('kT6I'); pJ = make_key('kT6J'); write('pT6J', 'pc %s\n' % pI); write('invT6I', S + '\n'); write('invT6J', S + '\n')
            I, io = node('T6-I', 'kT6I', 'pT6I', SEEK_I(31180), 42180, 43180, pair='friend:' + F('invT6I'))
            J, jo = node('T6-J', 'kT6J', 'pT6J', SEEK_J, 42181, 43181, pair='pc:' + F('invT6J'))
            r = ctl(43181, 'hint ft 127.0.0.1:%d' % first_port(io)); time.sleep(8)
            l = sess(43180); kill(I); kill(J)   # (round 241: stopped before the files are read: the inviter tries again at every first message, and a check could fall between its .new and its removal)
            c6 = {'no session': 'sealed=yes' not in l, 'nowrite': (pair_field(l, 'nowrite') or 0) > 0, 'peers unchanged': open(F('pT6I')).read() == '',
                  'no .spent': not os.path.exists(F('invT6I.spent')), 'no .new left': not os.path.exists(F('pT6I.new'))}
            check('T6 refused, pair nowrite > 0, nothing kept, no .spent', all(c6.values()), '(nowrite=%s; %s)' % (pair_field(l, 'nowrite'), ', '.join('%s=%s' % kv for kv in c6.items())))
        finally: os.chmod(F('pT6I'), stat.S_IREAD | stat.S_IWRITE)
    if '7' in A.parts:
        print('T7. an expired invite', flush=True)
        S = secret()
        I, J, pI, pJ, r = lone_pair('T7', 90, S + '\nexpires 1000\n', S + '\n'); time.sleep(8)
        l = sess(43190)
        check('T7 refused, pair expired > 0', 'sealed=yes' not in l and (pair_field(l, 'expired') or 0) > 0 and open(F('pT7I')).read() == '', '(expired=%s)' % pair_field(l, 'expired'))
        kill(I); kill(J)
    if '8' in A.parts:
        print('T8. beacons', flush=True)
        S = secret(); fake_pk = make_key('kT8X'); pJ = make_key('kT8J')
        write('pT8J', 'pc %s\n' % fake_pk); write('invT8J', S + '\n')
        J, jo = node('T8-J', 'kT8J', 'pT8J', SEEK_J, 42195, 43195, pair='pc:' + F('invT8J'))
        jp = first_port(jo)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('127.0.0.1', 0)); u.settimeout(0.3)
        def beacon(good):
            t = struct.pack('<Q', int(time.time() * 1000)); pk = bytes.fromhex(fake_pk)
            mac = hmac.new(S.encode(), b'MTL3 pair beacon|' + t + pk, hashlib.sha256).digest()[:16] if good else os.urandom(16)
            return b'MTL3B' + t + pk + mac
        def got_first(seconds):
            t0 = time.time()
            while time.time() - t0 < seconds:
                try: d, _ = u.recvfrom(4096)
                except OSError: continue
                if d[:5] in (b'MTL3I', b'MTL3J'): return True   # (v8.8: a first message is a 'J' first)
            return False
        for _ in range(3): u.sendto(beacon(False), ('127.0.0.1', jp)); time.sleep(0.2)
        bad_answer = got_first(2); l = sess(43195)
        check('T8 a beacon with a wrong MAC: dropped, no answer', not bad_answer and (pair_field(l, 'beacon_bad') or 0) > 0, '(beacon_bad=%s)' % pair_field(l, 'beacon_bad'))
        u.sendto(beacon(True), ('127.0.0.1', jp)); good_answer = got_first(3); l = sess(43195)
        check('T8 a right beacon: the joiner\'s first message comes to its source', good_answer and beacons_in(l) > 0, '(beacons_in=%s)' % beacons_in(l))
        kill(J)
finally:
    for p in procs: kill(p)
    for f in os.listdir(HERE):
        if f.startswith('pt_'):
            try: os.chmod(os.path.join(HERE, f), stat.S_IREAD | stat.S_IWRITE); os.remove(os.path.join(HERE, f))   # (the test's own throwaway keys and invites)
            except OSError: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
sys.exit(0 if n == len(RES) else 1)
