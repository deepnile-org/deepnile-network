# mt-node v9.5o (docs\link-path-spec.md 22, PW-I1; the audit of 19 Nov 2026, finding 8): our public address from the
# partners' word. Sealed nodes (keys), a fake DHT, X behind a full-cone natbox (home 241: outside 127.0.0.241), three
# partners outside every home on three networks (MTL_TEST_NET4_BITS=32: 127.0.0.51, .52, .53), partners by --peers.
#   PW1 X with --stun none: its MAPPED line names, within 60 s of the partners' sessions up, the address the partners see
#       for it (P1's SESSION line), "the partners' word" in the line; X's PORTS line pw=on
#   PW2 X with a STUN fake that answers a false address (stun_fake.py's `lie=`): the partners' word kept (X's mapped
#       address the partners' one), the disagreement said once in X's log
#   PW3 (round 387, link-path-spec 22c: LV-I4, LV-I5) X with --stun none, its three partners, and a lying member (it answers the
#       relay's key question as a relay does, so it is on X's panel and asked at every beat, and names X's port plus one), held
#       until 135 s after the partners' word (past their first echoes' 120 s) and 150 s after the start at least: the lie in no
#       MAPPED line after the word, the last MAPPED the address P1 sees; the liar answered 4 times at least, once in the last
#       50 s (still on the panel); on v9.6o also every partner's v8 echoes grown since the word (the nominated path checked again once its last echo is 90 s old) and the STUN
#       line's counting= at least 3. Before the word the liar alone may set the address (22b's "alone and first"). v9.6n's
#       measure: the partners' echoes age 120 s after the word and the lie is taken
#   PW3b (round 387, after PW3's run 4b) PW3 with partners that have no second door (MTL_NO_SPLIT=1): in PW3's frame each
#       partner's second door, open outside every home, gives X a standby path to the partner's network, checked every 15 s,
#       whose echo renews the partner's voice on any version; with no second door the nominated path is the only one, as behind
#       a router that drops what comes unasked to a second door. The same checks, and on v9.6o counting= at least 4 (the three
#       partners and the liar). v9.6n's measure: no echo after the word, the partners' voices age, the lie taken
#   python test_partnerword.py BIN [--only PW1,PW2,PW3,PW3b] [--hold S]
# Its ports: 41500-41799 (natbox's inside port: NB + home). About 3 minutes. Written 19 Nov, NOT RUN (code first, tests
# at the end). NEEDS v9.5o (SKIP before).
# Round 357 (23 Nov), the frame only, PW1's and PW2's check lines unchanged: every --seek names its side (X maps a local
# port to the partners' MAP_TO, each partner allows it: mt-node refuses a seek with neither since v3, so in round 356 every
# node ended at its start); a ctl call to a node that ended returns at once (it waited 40 refused connects a call).
# Round 380 (26 Nov, the manager): PW2 on v9.6k and later (link-path-spec 22b, MS-I1): the lying fallback is asked only
# while X is short of members, so once the partners' word holds it is not asked again and "kept" may be said 0 times; the
# check is then the address the partners', the lie in no MAPPED line after the word, the first socket's fallback requests
# (fb_sent less fb_door) the same 30 s later, its state unused. Before v9.6k, PW2's check as it was.
import argparse, os, re, socket, struct, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); ap.add_argument('--hold', type=float, default=150.0); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__)); ONLY = set(x for x in A.only.split(',') if x)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 5, 'o'): print('SKIP: the partners\' word needs mt-node v9.5o (this is %s)' % (BIN_V,)); sys.exit(0)
DHTP, STUNP, NB, UDP0, CTL0 = 41501, 41510, 41520, 41600, 41700
MAP0, MAP_TO = 41540, 41539   # (round 357) X's local map ports (MAP0 + idx0 + i) and the port each partner allows (nothing listens there)
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'partnerword-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []; BY_CTL = {}
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)
    e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p)
    if '--ctl' in args: BY_CTL[int(args[args.index('--ctl') + 1].rsplit(':', 1)[1])] = p
    return p
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0
    for _ in range(40):
        p = BY_CTL.get(port)
        if (p is not None and p.poll() is not None) or time.time() > t_end: return ''   # (round 357) its process ended, or 10 s of refused connects
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except OSError: return ''
        finally: s.close()
    return ''
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, pred()
def key(tag):
    k = os.path.join(OUT, tag + '.x25519'); pub = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True).stdout.split('public key ')[1].split()[0]; return k, pub
def sess_line(port, name): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('SESSION ' + name + ' ')), '')
def stun_line(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('STUN servers=')), '')   # v9.6k (22b)
def fb_first(st):   # the first socket's requests to the fallback: fb_sent less fb_door (v9.6k's status line)
    a, b = re.search(r' fb_sent=(\d+)', st), re.search(r' fb_door=(\d+)', st)
    return int(a.group(1)) - int(b.group(1)) if a and b else None
LIARP = 41590   # (round 387: PW3's lying member, 127.0.0.71)
MAGIC = 0x2112A442
def stun_answer(b, ip, port):   # a 32-byte success naming (ip, port) (test_memberstun.py's)
    attr = struct.pack('!HHBBHI', 0x0020, 8, 0, 1, port ^ (MAGIC >> 16), struct.unpack('!I', socket.inet_aton(ip))[0] ^ MAGIC)
    return struct.pack('!HHI', 0x0101, len(attr), MAGIC) + b[8:20] + attr
class LyingMember:   # (round 387, test_memberstun.py's) it answers the relay's key question (MTR3K) as a relay, and every member request with the asker's port + 1
    def __init__(s, ip, port):
        s.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sock.bind((ip, port)); s.pk = os.urandom(32); s.n_lies = 0; s.times = []
        threading.Thread(target=s.run, daemon=True).start()
    def run(s):
        while True:
            try: b, (ip, p) = s.sock.recvfrom(4096)
            except OSError: return
            try:
                if b[:5] == b'MTR3K' and len(b) == 38: s.sock.sendto(b'MTR3k' + s.pk + b'\0', (ip, p))
                elif b[:5] == b'MTR3K' and len(b) == 5: s.sock.sendto(b'MTR3k' + s.pk, (ip, p))
                elif len(b) >= 32 and struct.unpack('!H', b[:2])[0] == 0x0001 and struct.unpack('!I', b[4:8])[0] == MAGIC:
                    s.sock.sendto(stun_answer(b, ip, (p + 1) % 65536), (ip, p)); s.n_lies += 1; s.times.append(time.time())
            except OSError: pass
def v8_echoes(port, names):   # each session's v8 echoes (the second `echoes=` of its line: the first is v6.5's KEEPs')
    st = ctl(port, 'status').splitlines(); out = {}
    for nm in names:
        l = next((x for x in st if x.startswith('SESSION ' + nm + ' ')), '')
        m = re.search(r'\bechoes=(\d+)', l.split(' v8 ', 1)[1]) if ' v8 ' in l else None
        if m: out[nm] = int(m.group(1))
    return out
def fnum(l, k):
    m = re.search(r'\b%s=(-?\d+)' % k, l); return int(m.group(1)) if m else -1
def mapped_lines(out):
    try: return [l for l in open(out, errors='replace').read().splitlines() if ' MAPPED ' in l or l.startswith('MAPPED ')]
    except OSError: return []

def run_case(tag, x_stun, idx0, home, x_extra=(), p_env=None):
    start([sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(home), '--inside', str(NB + home - 240), '--life', '120', '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--q133', '0', '--openers', '0',
           '--log', os.path.join(OUT, '%s-natbox.log' % tag)], os.path.join(OUT, '%s-natbox.out' % tag))
    kx, px = key(tag + 'x'); P = []
    for i in range(3):
        kp, pp = key('%sp%d' % (tag, i)); ip = '127.0.0.%d' % (51 + i)
        open(os.path.join(OUT, '%sp%d.peers' % (tag, i)), 'w').write('x %s\n' % px)
        P.append(dict(k=kp, pub=pp, ip=ip, ctl=CTL0 + idx0 + 1 + i, udp=UDP0 + idx0 + 1 + i, name='%s%d' % (tag, i)))
    open(os.path.join(OUT, tag + 'x.peers'), 'w').write(''.join('p%d %s\n' % (i, p['pub']) for i, p in enumerate(P)))
    for i, p in enumerate(P):
        start([BIN, '--udp', str(p['udp']), '--ctl', '127.0.0.1:%d' % p['ctl'], '--bind', p['ip'], '--keys', p['k'], '--peers', os.path.join(OUT, '%sp%d.peers' % (tag, i)), '--relay-offer', 'off',
               '--stun', 'none', '--dht-boot', '127.0.0.1:%d' % DHTP, '--seek', '%s p%d x allow %d' % (p['name'], i, MAP_TO)], os.path.join(OUT, '%sp%d.out' % (tag, i)),
              dict({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_TEST_NET4_BITS': '32'}, **(p_env or {})))   # (round 387: PW3b's MTL_NO_SPLIT)
    args = [BIN, '--udp', str(UDP0 + idx0), '--ctl', '127.0.0.1:%d' % (CTL0 + idx0), '--bind', '127.%d.0.2' % home, '--keys', kx, '--peers', os.path.join(OUT, tag + 'x.peers'), '--relay-offer', 'off',
            '--stun', x_stun, '--dht-boot', '127.0.0.1:%d' % DHTP]
    for i, p in enumerate(P): args += ['--seek', '%s x p%d map 127.0.0.1:%d=%d' % (p['name'], i, MAP0 + idx0 + i, MAP_TO)]
    args += list(x_extra)   # (round 387: PW3's --relay)
    xout = os.path.join(OUT, tag + 'x.out'); start(args, xout, {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home - 240), 'MTL_TEST_NET4_BITS': '32'})
    t_up, _ = wait(lambda: all(': up |' in sess_line(CTL0 + idx0, p['name']) for p in P), 60)
    seen = ''
    if t_up is not None:
        l1 = sess_line(P[0]['ctl'], P[0]['name']); m = re.search(r'SESSION \S+ (\S+)', l1); seen = m.group(1) if m else ''
    t_pw, ml = wait(lambda: [l for l in mapped_lines(xout) if "partners' word" in l], 60)
    return t_up, seen, t_pw, ml, xout

start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
time.sleep(0.7)
want = lambda c: not ONLY or c in ONLY
try:
    if want('PW1'):
        t_up, seen, t_pw, ml, xout = run_case('w1', 'none', 0, 241)
        said = ml[-1] if ml else ''; m = re.search(r'MAPPED (\S+)', said); got = m.group(1) if m else ''
        ports = next((l for l in ctl(CTL0, 'status').splitlines() if l.startswith('PORTS ')), '')
        check('PW1', t_up is not None and t_pw is not None and got == seen and ' pw=on' in ports,
              'up after %s s; the partners\' word after %s s: %s (P1 sees %s); %s' % (t_up, t_pw, got, seen, ports.strip()))
        for p in procs[1:]:
            try: p.kill()
            except Exception: pass
        procs[1:] = []; time.sleep(1.0)
    if want('PW2'):
        start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1', 'lie=198.51.100.77:4444'], os.path.join(OUT, 'stun.out'))
        t_up, seen, t_pw, ml, xout = run_case('w2', '127.0.0.1:%d' % STUNP, 10, 242)
        st0 = stun_line(CTL0 + 10)   # v9.6k (link-path-spec 22b): the fallback's requests when the word is there
        time.sleep(30.0)   # (STUN asked again every 25 s: its false answer meets the partners' word; v9.6k: the fallback no longer asked)
        lg = open(xout, errors='replace').read(); kept = lg.count("the partners' word kept")
        ml = mapped_lines(xout); last = ml[-1] if ml else ''; m = re.search(r'MAPPED (\S+)', last); got = m.group(1) if m else ''
        if BIN_V >= (9, 6, 'k'):   # round 380 (the manager, 26 Nov): MS-I1: once the partners' word holds, X is not short of members: the first
            # socket asks the fallback no more (fb_sent less fb_door: the second door, which no partner answers, may still ask it), its state
            # unused, the lie in no MAPPED line after the word, the disagreement said at most once
            st1 = stun_line(CTL0 + 10); f0, f1 = fb_first(st0), fb_first(st1)
            i_w = next((i for i, l in enumerate(ml) if "partners' word" in l), None)
            lie_after = i_w is not None and any('198.51.100.77' in l for l in ml[i_w:])
            check('PW2', t_pw is not None and got == seen and not lie_after and kept <= 1 and f0 is not None and f0 == f1 and ' fallback=unused ' in st1,
                  'the partners\' word after %s s; the last MAPPED %s (P1 sees %s); the lie after the word %s; "kept" said %d times (at most once); '
                  'the first socket\'s fallback requests %s then %s 30 s later (the same); %s' % (t_pw, got, seen, lie_after, kept, f0, f1, st1.strip()))
        else:
            check('PW2', t_pw is not None and got == seen and kept == 1,
                  'the partners\' word after %s s; the last MAPPED %s (P1 sees %s); "kept" said %d times (once)' % (t_pw, got, seen, kept))
    def pw3_case(name, tag, idx0, home, lip, lport, p_env=None, counting=3):   # round 387 (link-path-spec 22c, LV-I4, LV-I5): a lying member while the partners stay healthy, past their first echoes' 120 s
        for p in procs[1:]:
            try: p.kill()
            except Exception: pass
        procs[1:] = []; time.sleep(1.0)
        liar = LyingMember(lip, lport); t0 = time.time()
        t_up, seen, t_pw, ml, xout = run_case(tag, 'none', idx0, home, x_extra=['--relay', '%s:%d' % (lip, lport)], p_env=p_env)
        names = ['%s%d' % (tag, i) for i in range(3)]; t_word = time.time(); e0 = v8_echoes(CTL0 + idx0, names)
        t_end = max(t0 + A.hold, t_word + 135.0); time.sleep(max(0.0, t_end - time.time()))
        e1 = v8_echoes(CTL0 + idx0, names); st = stun_line(CTL0 + idx0)
        ml = mapped_lines(xout); last = ml[-1] if ml else ''; m = re.search(r'MAPPED (\S+)', last); got = m.group(1) if m else ''
        lie = '%s:%d' % (seen.rsplit(':', 1)[0], int(seen.rsplit(':', 1)[1]) + 1) if ':' in seen else '?'
        i_w = next((i for i, l in enumerate(ml) if "partners' word" in l or "members' word" in l), None)
        lie_after = i_w is None or any(lie in l for l in ml[i_w:])
        grew = len(e0) == 3 and all(e1.get(k, -1) > v for k, v in e0.items())
        late = sum(1 for x in liar.times if x >= t_end - 50.0)   # (the liar still on X's panel at the end: asked every 25 s)
        ok = t_up is not None and t_pw is not None and got == seen and not lie_after and liar.n_lies >= 4 and late >= 1
        if BIN_V >= (9, 6, 'o'): ok = ok and grew and fnum(st, 'counting') >= counting
        check(name, ok, 'up after %s s, the partners\' word after %s s; held %.0f s after the word; the last MAPPED %s (P1 sees %s; the lie %s); the lie after the word %s; '
              'the liar answered %d times (%d in the last 50 s); the partners\' v8 echoes %s then %s (grown: %s); %s' % (t_up, t_pw, t_end - t_word, got, seen, lie, lie_after, liar.n_lies, late, e0, e1, grew,
              ' '.join(x for x in st.split() if x.startswith(('panel=', 'answered=', 'voices=', 'kind=', 'fallback=', 'counting=', 'withdrawn=', 'lv_moves=')))))
    if want('PW3'): pw3_case('PW3', 'w3', 20, 243, '127.0.0.71', LIARP)
    if want('PW3b'): pw3_case('PW3b', 'w4', 30, 244, '127.0.0.72', LIARP + 1, {'MTL_NO_SPLIT': '1'}, 4)   # (after run 4b: partners with no second door)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
