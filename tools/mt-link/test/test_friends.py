# mt-node v9.6m (round 385; docs\directory-spec.md 10.11; open item B.52 (a)): the friends' path. Lone nodes on 127.0.0.81-100,
# outside every home (MTL_TEST_PUBLIC), fake_dht.py (127.0.0.1:45301-45303) run with a dump of what it stores (its own code, its
# last idle line replaced by the dump), two STUN fakes (127.0.0.1 and 127.0.0.2:45310), an echo server (127.0.0.1:45320). Every
# member's hand-over card names 127.0.0.1:45320 as its door (--open-ports 45320), so a route's map reaches the echo server.
#   P  a private member of block 0-15 (its offer public false from its start), trusting H and H2 (--friends P.fr)
#   H  a head that wants 0-15, trusting P; H2 another head trusting P; X a head whose file names P (P's does not name X), holding
#      P's published card as a hint (`dir invite`); Q a public member of 0-15 that wants nothing, trusting H; Z a head with no
#      --friends that wants 0-15; A and B two private members (model 2: A holds 0-15 and wants 16-31, B the other way), each
#      trusting the other; P1-P10 fresh private members for FDF. Every head's --card is its day card (the profile's way)
#   FD1 the bound: within 60 s of both up (P's card published, H answering) H's --dir-cards holds P's .card and a .route, an echo
#       through the route's map whole; P's hello_in and cards_out, H's found and cards_in at least 1
#   FD2 PRV-I1 extended: what the fake DHT stores holds no device key, link key, card or address of P in clear (its items and its
#       announces' peers); every item 736 bytes; P put records
#   FD3 a stranger: X holds P's published card as a hint (`dir invite` "ok 1") and reaches P as a stranger (P's who_others), yet
#       in 40 s it finds no record, sends no FHELLO and holds no P card in its folder
#   FD4 two private devices: within 60 s of both up, A's folder holds B's card and route and B's A's, an echo through each
#   FD5 a key removed: P's file without H2: within 1.5 s P keys=1, handled=1; H2's next FHELLO refused (hello_refused rises), H2
#       gets no FCARD (its cards_in unchanged over 20 s) and P's card leaves H2's folder (.card.gone) within 3 periods + 5 s
#   FD6 FR-I7: Q (public, wants nothing, a friend): part=0, puts=0, gets=0 over the run, its core held; Z (no --friends): FRIENDS
#       file=off, no P card in its folder
#   FD7 PRIVATE -> PUBLIC -> PRIVATE: while public P sends no FCARD (H's cards_in unchanged for 15 s); private again: H's
#       cards_in rises within 10 s
#   FD8 a private member D8 whose DHT answers nothing for its first 15 s (MTL_DROP_FROM_PORTS, the DHT's ports; then `testdrop 0`):
#       its puts reached no node, and once the DHT answers H's folder holds its card and route within 60 s (a put that reached
#       no node is tried again 5 and then 10 s apart; run 1, 26 Nov: the third build waited for its next contact card or 10 min)
#   FDF the bound ten times (--passes N): Pi starts private trusting H, H's file adds Pi first; H's folder holds Pi's card and
#       route within 60 s; then H's file drops Pi and Pi's .card.gone within 3 s (FR-I2 on the head's side)
#   FDM round 390 (10.12a (m)): HM (a head on 127.0.0.97) trusting PM (a private member): the fake DHT answers HM's gets on its second
#       and third ports 1.5 s late (FAKE_DHT_SLOW), so the first valid copy comes from the first port at once: HM's log says the
#       record was taken before its lookup's end, its early= at least 1, PM's card and route in HM's folder within 60 s
#   FDP round 390 (10.12a (l), FR-I10): HP (a head, MTL_TEST_FR_LIFE_SCALE=60: the ages 15 s and 60 s) trusting PP: PP's card in
#       HP's view; PP stopped: once HP's session with it ends, HP's gets of its key (its gets=) come 5, 10 and 20 s apart, then 120 s
#       (its age over a scaled 15 minutes), then 300 s (over a scaled hour), each within 4 s; slow=1; PP started again (the same key
#       and folder): its card and route in HP's folder within 300 + 40 s of its start, slow=0 after
#   round 392 (directory-spec 10.13, mt-node v9.6q): the go-between. FG1, FG2, FGF and FG3 on block 0-15 of a third model whose three
#   public members G1-G3 are relays (MTD_TEST_REACHABLE: field 14 in this lone frame), HG a head that wants it and PG a private
#   member of it (invited with G1-G3's cards: its only ones), both with MTL_TEST_GB_AGE_S=600 (their go-betweens chosen young about
#   3.6 s after their cards are held) and their friends files written only once their lists hold three (so no friends' operation
#   of theirs precedes a go-between). In this frame every BEP 44 get and put is a friends' record (no link partner by key).
#   FG1 the bound through the go-betweens: HG's and PG's lists hold 3 within 60 s, PG's card and route in HG's folder within 60 s
#       of their files, an echo through it; the fake DHT's log holds no get or put from HG's or PG's address, at least one from
#       a go-between's; HG's and PG's direct=0, ops at least 1
#   FG2 HG's primary (its used=) stopped: a fresh private member P2 (invited with the other two) trusted by HG: HG's used= another
#       key within 35 s (30 s unanswered, then the next), P2's card in HG's folder within 60 s (the bound kept); the primary started
#       again (its key and folder): with a trusted key that has no device added to HG's file (so that it gets), HG's used= the
#       primary's within 150 s
#   FGF FG1's bound ten times (--passes N): PFi, a fresh private member invited with G1-G3, its list 3, then the files: its card
#       and route in HG's folder within 60 s, its direct=0 and no get or put from its address; out of HG's file: .gone within 3 s
#   FG3 G1-G3 stopped; P3, a fresh private member (an empty list: at once by itself) trusted by HG: HG's direct= rises 55-75 s
#       after P3's key is in its file (no answer within 60 s of the get's start), the direct line said, P3's card in HG's folder
#       within 130 s, P3's direct at least 1
#   FG4 (its own block, MTL_TEST_GB_AGE_S=1008: a day 144 s, the 10 minutes 1 s) W1 a withholding relay member (MTL_TEST_GB_WITHHOLD) first, H4's list
#       holds it alone; then W2 and W3 (honest), the list 3; then W4 once the list is full; P4 private, trusted by H4 (an empty
#       list: its records by itself): H4's log gives W1 a W1 strike and a W2 strike and replaces it (caught withholding) within
#       240 s; guards.txt's first line is then W4 (the new one from the rule), W1 left
#   FG5 (its own block) G5 a relay member with MTL_TEST_GB_SESS_MAX=2 (the 32 sessions as 2: 45300-45399 holds 35 nodes); C1-C3
#       private members invited with G5's card alone, each trusting a key with no device (so that they get): G5 serves at most 2
#       sessions for 40 s, refuses one client 2 (served_refused, that client's refused), whose operations are then made by itself
#       (direct, GB-I4: 60 s after their start); `gb test-gop short|target|sig` on a served client: three answers of 3
#   round 974 (open item B.52 (j); 10.13's six reasons, GB-I1): the reasons (1), (2), (3), (5) and (6) a go-between leaves a list
#   for, each in a process, read from the client's log as gb_why writes them (`GOBETWEEN: KEY8 replaced (WHY)`) and from its
#   guards.txt. By their words alone (--only FG6, FG7, FG8, FGE, FGY, or FGL for the five): not part of the whole run.
#   WRITTEN, NOT RUN. Each on its own block, its relay members with MTD_TEST_REACHABLE, its client a head with
#   MTL_TEST_GB_AGE_S=A (the 7 days A s, a day A/7, the 30 days 30A/7). In FG6, FG7, FG8 and FGE the client's seen.txt is
#   written by the test before its start (the relay members' keys first seen A + 120 s ago: a device that has known them for
#   over 7 days), so its go-betweens are chosen at once and not young, and reason (6) stays out of them; FGY takes the young way.
#   FG6 reason (1), A=42 (30 days 180 s): the client trusts a key with no device (so that it gets); its primary (guards.txt's
#       first line, its ANSWERED second written) is stopped: `replaced (it answered nothing for 30 days)` between its last
#       ANSWERED + 180 - 3 s and the stop + 180 + 12 s, its key out of the list and on a `left` line; the first spare (used
#       within 100 s of the stop) is not replaced. SHOWN, not judged: the live go-betweens replaced for the same reason (the
#       second spare is never asked, so by the code it too "answered nothing")
#   FG7 reason (2), A=70: the second spare (never asked: reason (3) cannot come first) is started again with --relay-offer off
#       (its key and folder): its published card loses field 14, the client's guards.txt gains its NORELAY second N:
#       `replaced (its card offered no relay for 7 days)` between N + 70 - 3 and N + 70 + 12 s; the two others keep their order
#   FG8 reason (3), A=140 (a day 20 s): GF a relay member with MTL_TEST_GB_SESS_MAX=1 whose one session a private member B8
#       holds (invited with GF's card, trusting a key with no device); the client's list holds GF first (GF alone at first, then
#       two more): its operations are refused 2 by GF: `replaced (it refused this client (full) on 3 days in a row)` between
#       20 - 2 and 60 + 12 s after its first refusal, at least 3 refusals, GF on a `left` line, the two others in their order
#   FGE reason (5), A=600: four relay members; the client has --dir-trust FILE (mt-block's trust file, read every 60 s): the
#       test writes its primary's key there with one outvote: `replaced (its key's evidence is held: a TWICE or an outvote)`
#       within 80 s, its place taken by the fourth, the two others in their order. Then a second client that starts with a
#       guards.txt naming three of them and a D\weights holding a kept TWICE mark of the first: the same line within 20 s
#       of its start. (A TWICE arriving from a swarm is not provoked here: no member of the frame signs twice.)
#   FGY reason (6), A=84: four relay members, a client with no seen.txt: three go-betweens chosen young (guards.txt's YOUNG 1);
#       `replaced (chosen young: a candidate of 7 days now exists)` three times, not before A + 4 s after the client's start and
#       within A + 15 s of its full list; after it three entries, none young, no `left` line, and no fourth such line in 10 s
#       (once). Then GB-I2: the client stopped and started: the same three in the same order, no `chosen` nor `replaced` line
# --old: the binary is v9.6l: the same nodes without --friends (and the test switch); FD1, FD2 and FD4 only (the measure).
# --only FD8: FD8 alone after the frame's start (the measure of its fault on a build before its mend).
#   python test_friends.py BIN [--card-exe ..\..\mt-dir\out\mt-card.exe] [--passes 10] [--old] [--only FD8] [--out DIR] [--json out.json]
# Ports 45300-45399 (no other test uses them). About 38 minutes (round 392's FG cases about 16 of them). The key files are the test's own throwaway keys in its folder:
# never printed (the first 8 bytes' hex of a public key at most).
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin')
ap.add_argument('--card-exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--passes', type=int, default=10); ap.add_argument('--old', action='store_true'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
ap.add_argument('--only', default='')   # FD8 alone (after the frame's start): the measure of its fault on a build before it was mended; round 390: FDM, FDP, or FDM,FDP alone; round 392: FG (FG1-FG5 and FGF), FG4, FG5
AR = ap.parse_args()
if AR.only and AR.only != 'FD8' and [w for w in AR.only.split(',') if w not in ('FDM', 'FDP', 'FG', 'FG4', 'FG5', 'FG9', 'FGR', 'FGL', 'FG6', 'FG7', 'FG8', 'FGE', 'FGY')]:   # (round 965: FG9, by its word alone)   # the manager's review of
    # round 392: a name it does not know was skipped silently (FG1 asked, FG5 alone run): refused before anything starts
    sys.exit('--only takes FD8 alone, or FDM, FDP, FG (FG1-FG3 and FGF, then FG4 and FG5), FG4, FG5, FG9, FGR, FGL (FG6, FG7, FG8, FGE and FGY: the list\'s reasons, round 974), FG6, FG7, FG8, FGE, FGY: not %s' % AR.only)
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'friends-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)   # (absolute: the nodes run in it)
DHTP, STUNP, ECHO = 45301, 45310, 45320
MODEL, MODEL2 = '5f' * 16, '6a' * 16; HELLO_S = 6
MODEL6, MODEL7, MODEL8, MODEL9, MODEL10 = '8a' * 16, '8b' * 16, '8c' * 16, '8d' * 16, '8e' * 16   # round 974: FG6, FG7, FG8, FGE, FGY
MODEL3, MODEL4, MODEL5 = '7b' * 16, '7c' * 16, '7d' * 16   # round 392: the go-betweens' blocks (FG1-FG3 and FGF; FG4; FG5)
DIRECT_LINE = "FRIENDS: no go-between answers: the friends' records made from this device's own address (directory-spec 10.13)"
procs = []; RES = []; RJ = {}
def Fp(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); RJ[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
    e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32'})
    if not AR.old: e.update({'MTL_TEST': '1', 'MTL_TEST_FR_HELLO_S': str(HELLO_S)})   # (the FHELLO period: a test switch, named in 10.11)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0   # (round 432, open item G.27 (w)) a dead node's call ends after 10 s of refused connects, not 40 tries (about 82 s)
    for _ in range(40):
        if time.time() > t_end: break
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except socket.timeout: return 'TIMEOUT'
        except OSError: return ''
        finally: s.close()
    return ''
def sline(port, pre): return next((l for l in ctl(port, 'status').splitlines() if l.startswith(pre)), '')
def num(l, k):
    m = re.search(r'\b%s=(-?\d+)' % k, l); return int(m.group(1)) if m else -1
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
def log(path): return open(path, encoding='utf-8', errors='replace').read()
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True)
def keys(f):   # (device key, link key) by mt-node's own reading
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(64)
    def run():
        while True:
            c, _ = srv.accept()
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    try: c.sendall(d)
                    except OSError: break
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
def echo_through(host, port, n=100000):
    try: c = socket.create_connection((host, int(port)), timeout=10)
    except OSError: return False
    c.settimeout(15); data = b''.join(hashlib.sha256(str(i).encode()).digest() for i in range(n // 32)); got = bytearray()
    def rd():
        while len(got) < len(data):
            try: d = c.recv(1 << 16)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start()
    try: c.sendall(data)
    except OSError: pass
    th.join(20); c.close(); return bytes(got) == data
def offer(path, seq, pub):   # the engine's way: a temporary file and a rename
    t = json.dumps({'v': 1, 'seq': seq, 'stop_now': False, 'places': 2, 'public': pub}); tmp = path + '.tmp'; open(tmp, 'w').write(t); os.replace(tmp, path)
def friends(path, devs):   # the engine's friends file: one 64-hex key a line, written by a rename
    tmp = path + '.tmp'; open(tmp, 'w').write(''.join(d + '\n' for d in devs)); os.replace(tmp, path)
DUMPER = r'''
import sys, json, os
src = open(sys.argv[3], encoding='utf-8').read(); tail = 'while True: time.sleep(3600)'
assert src.count(tail) == 1
src = src.replace(tail, """import json
while True:
    time.sleep(0.5)
    try:
        d = {'items': [[p, it['k'].hex(), it['seq'], it['v'].hex() if isinstance(it['v'], bytes) else ''] for p in PORTS for it in list(items[p].values())],
             'peers': [[p, ih.hex(), a.hex()] for p in PORTS for ih, m in list(store[p].items()) for a in list(m.keys())]}
        open(DUMPF + '.tmp', 'w').write(json.dumps(d)); os.replace(DUMPF + '.tmp', DUMPF)
    except Exception: pass
""")
DUMPF = sys.argv[2]; sys.argv = [sys.argv[3], sys.argv[1]]
exec(compile(src, sys.argv[0], 'exec'), {'__name__': '__main__', 'DUMPF': DUMPF})
'''
def dump():
    try: return json.load(open(Fp('dht-dump.json')))
    except (OSError, ValueError): return {'items': [], 'peers': []}

class Node:
    def __init__(s, tag, i, ip, member=None, priv=None, trust=None, head=False, wants=None, env=None, extra=()):
        s.tag, s.ip, s.udp, s.ctl = tag, ip, 45330 + 2 * i, 45331 + 2 * i
        s.key = Fp(tag + '.key'); card('proof', s.key, 0); s.dev, s.link = keys(s.key)
        s.d = Fp(tag + '-dir'); args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--dir', s.d, '--bind', ip,
                                        '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', '0']
        s.pub = ''; s.cards = ''
        if member:   # (model, first, last)
            m, a, z = member; own = Fp(tag + '-own'); os.makedirs(own, exist_ok=True)
            card('make', s.key, os.path.join(own, '%d-%d.card' % (a, z)), 0, 'model=' + m, 'split=%d' % a, 'last=%d' % z, 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % ECHO, 'version=95', 'ttl=3600', 'seq=%d' % int(time.time() * 1000))
            args += ['--dir-own', own, '--open', '--open-ports', str(ECHO)]; s.pub = os.path.join(s.d, 'pub', '%d-%d.card' % (a, z))
        else: args += ['--relay-offer', 'off']
        if head:
            s.cards = Fp(tag + '-cards'); args += ['--dir-cards', s.cards, '--card', os.path.join(s.d, 'day.card')]
        s.offer = ''
        if priv is not None: s.offer = Fp(tag + '.offer'); offer(s.offer, 1, not priv); args += ['--offer', s.offer]
        s.fr = ''
        if trust is not None:
            s.fr = Fp(tag + '.fr'); friends(s.fr, trust)
            if not AR.old: args += ['--friends', s.fr]
        s.wants = wants or []; s.out = Fp(tag + '.out'); s.args, s.env, s.runs = args + list(extra), env, 1; s.p = start(s.args, s.out, env)
    def again(s):   # round 965 (FG9): the same node started again, its output in a file of its own
        s.runs += 1; s.out = Fp('%s-%d.out' % (s.tag, s.runs)); s.p = start(s.args, s.out, s.env)
        for _ in range(100):
            if ctl(s.ctl, 'status', 1.0): break
            time.sleep(0.1)
    def frl(s): return sline(s.ctl, 'FRIENDS ')
    def want(s):
        for (m, a, z) in s.wants: ctl(s.ctl, 'dir want %s %d %d' % (m, a, z))
    def stop(s):
        try: s.p.kill()
        except Exception: pass
def fields(b):
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; k = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + k]; o += 3 + k
    return f
def pub_ready(n):   # its published card names its field-11 address (test_private's rule: run 1d's X took a card without one, `ok 0`)
    try: return 11 in fields(open(n.pub, 'rb').read())
    except OSError: return False
def held(port): return any(l.startswith('DIRSWARM ') and ' held=1 ' in l for l in ctl(port, 'status').splitlines())
def cfile(head, m, a, z, ext): return os.path.join(head.cards, '%s-%d-%d.%s' % (m.dev, a, z, ext))
def route_of(head, m, a, z):   # its .route's first two tokens, or None
    try: w = open(cfile(head, m, a, z, 'route')).read().split()
    except OSError: return None
    return (w[0], w[1]) if len(w) >= 4 else None
def in_view(head, m, a, z): return os.path.exists(cfile(head, m, a, z, 'card')) and route_of(head, m, a, z) is not None
def invite(head, members):   # "DNIV1" | n | n x (length u16 LE | card)
    path = Fp(head.tag + '.inv'); cs = [open(m.pub, 'rb').read() for m in members]
    open(path, 'wb').write(b'DNIV1' + bytes([len(cs)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in cs)); return ctl(head.ctl, 'dir invite ' + path).strip()

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_friends: %s or %s missing' % (BIN, CARD))
echo_srv(ECHO)
start([sys.executable, '-c', DUMPER, '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2), Fp('dht-dump.json'), os.path.join(HERE, 'fake_dht.py')], Fp('dht.out'), env={'FAKE_DHT_SLOW': '127.0.0.97:%d,%d:1.5' % (DHTP + 1, DHTP + 2)})   # round 390: FDM's head alone answered late
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], Fp('stun1.out'))
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], Fp('stun2.out'))
time.sleep(0.7)
try:
    # the keys first: every file names the others' device keys
    tags = ['P', 'H', 'H2', 'X', 'Q', 'Z', 'A', 'B']; DK = {}
    for tg in tags: k = Fp(tg + '.key'); card('proof', k, 0); DK[tg] = keys(k)[0]
    t_start = time.time()
    P = Node('P', 0, '127.0.0.82', member=(MODEL, 0, 15), priv=True, trust=[DK['H'], DK['H2'], DK['P']])   # (its own key in its file, as the engine writes it today)
    H = Node('H', 1, '127.0.0.81', head=True, trust=[DK['P']], wants=[(MODEL, 0, 15)])
    H2 = Node('H2', 2, '127.0.0.83', head=True, trust=[DK['P']], wants=[(MODEL, 0, 15)])
    A = Node('A', 6, '127.0.0.87', member=(MODEL2, 0, 15), priv=True, head=True, trust=[DK['B']], wants=[(MODEL2, 16, 31)])
    B = Node('B', 7, '127.0.0.88', member=(MODEL2, 16, 31), priv=True, head=True, trust=[DK['A']], wants=[(MODEL2, 0, 15)])
    if not AR.old:
        X = Node('X', 3, '127.0.0.84', head=True, trust=[DK['P']], wants=[(MODEL, 0, 15)])
        Q = Node('Q', 4, '127.0.0.85', member=(MODEL, 0, 15), priv=False, trust=[DK['H']], extra=['--relay-offer', 'off'])   # (no relay in the frame: a member's ways never change by a relay found late, so FD8 measures the put's retry alone)
        Z = Node('Z', 5, '127.0.0.86', head=True, wants=[(MODEL, 0, 15)])
    time.sleep(1.0)
    for n in ([H, H2, A, B] + ([Z] if not AR.old else [])): n.want()   # (X wants after its invitation: a core reads its hints when made and then once a minute; run 1e)
    wait(lambda: pub_ready(P) and pub_ready(A) and pub_ready(B), 20)
    t_up = time.time(); print('# up after %.1f s' % (t_up - t_start), flush=True)
    if not AR.old: inv = invite(X, [P]); X.want()   # (as test_private's heads: the invitation first, then the want)
    def fd8():   # ---- FD8: a member whose DHT answers nothing at first (its puts reach no node): its record within 60 s once the DHT answers
        kf = Fp('D8.key'); card('proof', kf, 0); dv = keys(kf)[0]; friends(H.fr, [DK['P'], dv]); time.sleep(0.6)
        n = Node('D8', 9, '127.0.0.90', member=(MODEL, 0, 15), priv=True, trust=[DK['H']], env={'MTL_DROP_FROM_PORTS': '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)})   # (a test switch: the DHT's answers dropped)
        wait(lambda: pub_ready(n), 20); time.sleep(15)
        lg = log(n.out); failed = len(re.findall(r'DHT friend put: \d+ asked, 0 answered', lg)); early = in_view(H, n, 0, 15)
        r = ctl(n.ctl, 'testdrop 0').strip()
        t8, _ = wait(lambda: in_view(H, n, 0, 15), 60); ok_put = re.search(r'DHT friend put: \d+ asked, [1-9]\d* answered', log(n.out)) is not None
        friends(H.fr, [DK['P']]); n.stop()
        check('FD8', failed >= 1 and not early and r == 'OK' and t8 is not None and ok_put, 'D8\'s puts that reached no node while its DHT answered nothing: %d; in H\'s view before the DHT answered: %s; testdrop 0 %r; in H\'s view %s s after the DHT answered (bound 60 s); a put that reached nodes after: %s' % (failed, early, r, t8, ok_put))
    if AR.only == 'FD8': fd8(); raise SystemExit
    def fdm():   # ---- FDM (round 390, 10.12a (m)): the first valid copy taken before the lookup's end
        km, kp = Fp('HM.key'), Fp('PM.key'); card('proof', km, 0); card('proof', kp, 0); dm, dp = keys(km)[0], keys(kp)[0]
        pm = Node('PM', 21, '127.0.0.98', member=(MODEL, 0, 15), priv=True, trust=[dm])
        hm = Node('HM', 22, '127.0.0.97', head=True, trust=[dp], wants=[(MODEL, 0, 15)]); time.sleep(1.0); hm.want()
        wait(lambda: pub_ready(pm), 20); tm, _ = wait(lambda: in_view(hm, pm, 0, 15), 60)
        hl = hm.frl(); early = 'record taken (a contact to dial) before its lookup\'s end' in log(hm.out)
        check('FDM', tm is not None and early and num(hl, 'early') >= 1, 'PM in HM\'s view after %s s (bound 60 s); HM\'s log: a record taken before its lookup\'s end %s; HM %r' % (tm, early, hl.strip()))
        hm.stop(); pm.stop()
    def fdp():   # ---- FDP (round 390, 10.12a (l), FR-I10): the gets' period by the key's last sign of life
        kh, kp = Fp('HP.key'), Fp('PP.key'); card('proof', kh, 0); card('proof', kp, 0); dh, dp = keys(kh)[0], keys(kp)[0]
        pp = Node('PP', 23, '127.0.0.99', member=(MODEL, 0, 15), priv=True, trust=[dh])
        hp = Node('HP', 24, '127.0.0.96', head=True, trust=[dp], wants=[(MODEL, 0, 15)], env={'MTL_TEST_FR_LIFE_SCALE': '60'}); time.sleep(1.0); hp.want()
        wait(lambda: pub_ready(pp), 20); tv, _ = wait(lambda: in_view(hp, pp, 0, 15), 60)
        pp.stop(); t_stop = time.time(); g0 = num(hp.frl(), 'gets'); times = []; last = g0; t_end = time.time() + 600
        while time.time() < t_end and len(times) < 7:   # HP's gets of PP's key, by its counter (HP trusts PP alone)
            g = num(hp.frl(), 'gets')
            if g > last: times.append(round(time.time() - t_stop, 1)); last = g
            time.sleep(0.25)
        gaps = [round(b - a, 1) for a, b in zip(times, times[1:])]; slow1 = num(hp.frl(), 'slow')
        want = [5, 10, 20, 120, 300]; ok_g = len(gaps) >= 5 and all(abs(g - w) <= 4 for g, w in zip(gaps[:5], want))
        pp2 = Node('PP', 23, '127.0.0.99', member=(MODEL, 0, 15), priv=True, trust=[dh]); wait(lambda: pub_ready(pp2), 20); tb = time.time()
        gone = wait(lambda: not in_view(hp, pp2, 0, 15), 30)[0]
        tr, _ = wait(lambda: in_view(hp, pp2, 0, 15), 340); slow2 = num(hp.frl(), 'slow')
        check('FDP', tv is not None and ok_g and slow1 == 1 and tr is not None and slow2 == 0,
              'PP in HP\'s view after %s s; PP stopped: HP\'s gets at %s s after the stop, the gaps %s (wanted 5, 10, 20, 120, 300 s, each within 4 s); slow=%d then; PP again: its entry had left %s; in HP\'s view %s s after its start (bound 340 s); slow=%d after'
              % (tv, times, gaps, slow1, gone, tr, slow2))
        hp.stop(); pp2.stop()
    # ---- round 392 (directory-spec 10.13): the go-between
    REACH, AGE = {'MTD_TEST_REACHABLE': '1'}, {'MTL_TEST_GB_AGE_S': '600'}
    def gbl(n): return sline(n.ctl, 'GOBETWEEN ')
    def used_of(n): m = re.search(r'\bused=([0-9a-f]{8}|-)', gbl(n)); return m.group(1) if m else ''
    def guards(n):
        try: return [l.split()[0] for l in open(os.path.join(n.d, 'guards.txt')) if len(l.split()) == 9]
        except OSError: return []
    def relay_ready(n):
        try: return 14 in fields(open(n.pub, 'rb').read())
        except OSError: return False
    def dht_ops():   # the fake DHT's BEP 44 gets and puts by the source address (its log: TIME PORT QUERY from IP:PORT ro=...)
        c = {}
        try:
            for l in open(Fp('fake_dht.log'), encoding='utf-8', errors='replace'):
                w = l.split()
                if len(w) >= 5 and w[2] in ('get', 'put') and w[3] == 'from': ip = w[4].rsplit(':', 1)[0]; c[ip] = c.get(ip, 0) + 1
        except OSError: pass
        return c
    def gone(h, m): return os.path.exists(cfile(h, m, 0, 15, 'card.gone')) and not os.path.exists(cfile(h, m, 0, 15, 'card'))
    def dummy(tag): kf = Fp(tag + '.key'); card('proof', kf, 0); return keys(kf)[0]
    def halt(ns):
        for n in ns:
            n.stop()
            try: n.p.wait(5)
            except Exception: pass
    def fg_a():   # ---- FG1, FG2, FGF, FG3
        G = [Node('G%d' % (j + 1), 25 + j, '127.0.0.%d' % (101 + j), member=(MODEL3, 0, 15), env=REACH) for j in range(3)]
        HG = Node('HG', 28, '127.0.0.104', head=True, trust=[], wants=[(MODEL3, 0, 15)], env=AGE)
        PG = Node('PG', 29, '127.0.0.105', member=(MODEL3, 0, 15), priv=True, trust=[], env=AGE); time.sleep(1.0); HG.want()
        tr, _ = wait(lambda: all(relay_ready(g) for g in G) and pub_ready(PG), 40)
        inv = invite(PG, G); tl, _ = wait(lambda: num(gbl(HG), 'list') == 3 and num(gbl(PG), 'list') == 3, 60)
        friends(HG.fr, [PG.dev]); friends(PG.fr, [HG.dev])
        tb, _ = wait(lambda: in_view(HG, PG, 0, 15), 60); r1 = route_of(HG, PG, 0, 15); e1 = bool(r1) and echo_through(*r1)
        hl, pl, ops = gbl(HG), gbl(PG), dht_ops(); home = ops.get(HG.ip, 0) + ops.get(PG.ip, 0); viag = sum(ops.get(g.ip, 0) for g in G)
        check('FG1', tr is not None and tl is not None and tb is not None and e1 and home == 0 and viag >= 1 and num(hl, 'direct') == 0 and num(pl, 'direct') == 0 and num(hl, 'ops') >= 1 and num(pl, 'ops') >= 1,
              'field 14 in G1-G3 after %s s; PG invited %r; both lists 3 after %s s; PG in HG\'s view after %s s of their files (bound 60 s), an echo %s; the fake DHT\'s gets and puts from HG and PG %d, from G1-G3 %d; HG %r; PG %r' % (tr, inv, tl, tb, e1, home, viag, hl.strip(), pl.strip()))
        # ---- FG2: the primary stopped, then back
        gq = guards(HG); u0 = gq[0][:8] if gq else ''; ub = used_of(HG); gi = next((j for j, g in enumerate(G) if gq and g.dev == gq[0]), None); tsw = tb2 = tback = None; inv2 = ''; ur = ''   # (the primary: guards.txt's first line, its used= before the stop)
        if gi is not None:
            halt([G[gi]]); rest = [g for j, g in enumerate(G) if j != gi]
            P2 = Node('P2', 30, '127.0.0.106', member=(MODEL3, 0, 15), priv=True, trust=[], env=AGE); wait(lambda: pub_ready(P2), 20)
            inv2 = invite(P2, rest); wait(lambda: num(gbl(P2), 'list') >= 1, 30)
            friends(HG.fr, [PG.dev, P2.dev]); friends(P2.fr, [HG.dev]); t2 = time.time()
            tsw, _ = wait(lambda: used_of(HG) not in ('', '-', u0), 40)
            tb2, _ = wait(lambda: in_view(HG, P2, 0, 15), max(1.0, 60 - (time.time() - t2))); tb2 = round(time.time() - t2, 2) if tb2 is not None else None
            ur = used_of(HG); G[gi] = Node(G[gi].tag, 25 + gi, G[gi].ip, member=(MODEL3, 0, 15), env=REACH)
            friends(HG.fr, [PG.dev, P2.dev, dummy('DM1')]); tback, _ = wait(lambda: used_of(HG) == u0, 150); friends(HG.fr, [PG.dev, P2.dev])
            wait(lambda: relay_ready(G[gi]), 20)
        else: P2 = None
        check('FG2', gi is not None and ub == u0 and tsw is not None and tsw <= 35 and tb2 is not None and ur not in ('', '-', u0) and tback is not None,
              'HG\'s primary %s (G%s, its used= %s before) stopped; P2 invited %r; HG\'s used= another key %s s after P2\'s files (bound 35 s), P2 in HG\'s view %s s after them (bound 60 s); the primary started again while used=%s: used again after %s s (bound 150 s); HG %r' % (u0, (gi + 1) if gi is not None else '?', ub, inv2, tsw, tb2, ur, tback, gbl(HG).strip()))
        base = [PG.dev] + ([P2.dev] if P2 else [])
        # ---- FGF: FG1's bound, --passes times
        res = []
        for k in range(AR.passes):
            PF = Node('PF%d' % (k + 1), 31, '127.0.0.%d' % (110 + k), member=(MODEL3, 0, 15), priv=True, trust=[], env=AGE); wait(lambda: pub_ready(PF), 20)
            invite(PF, G); tli, _ = wait(lambda: num(gbl(PF), 'list') == 3, 30)
            friends(HG.fr, base + [PF.dev]); friends(PF.fr, [HG.dev])
            tk, _ = wait(lambda: in_view(HG, PF, 0, 15), 60); dr = num(gbl(PF), 'direct'); own = dht_ops().get(PF.ip, 0)
            friends(HG.fr, base); tg, _ = wait(lambda: gone(HG, PF), 3)
            res.append((tli, tk, dr, own, tg)); halt([PF]); print('#   PF%d: its list 3 after %s s, in HG\'s view after %s s, direct=%d, its own gets and puts %d, .gone %s s after its key left' % (k + 1, tli, tk, dr, own, tg), flush=True)
        check('FGF', len(res) == AR.passes and all(a is not None and b is not None and dr == 0 and o == 0 and g is not None for a, b, dr, o, g in res), '%d passes: (list 3 s, in the view s, direct, own gets and puts, .gone s) %s' % (len(res), res))
        # ---- FG3: no go-between answers
        halt(G); P3 = Node('P3', 32, '127.0.0.107', member=(MODEL3, 0, 15), priv=True, trust=[HG.dev], env=AGE); wait(lambda: pub_ready(P3), 20)
        d0 = num(gbl(HG), 'direct'); s0 = log(HG.out).count(DIRECT_LINE); friends(HG.fr, base + [P3.dev]); t3 = time.time()
        td, _ = wait(lambda: num(gbl(HG), 'direct') > d0, 90); said = log(HG.out).count(DIRECT_LINE) > s0
        tv3, _ = wait(lambda: in_view(HG, P3, 0, 15), max(1.0, 130 - (time.time() - t3))); tv3 = round(time.time() - t3, 2) if tv3 is not None else None; p3 = gbl(P3)
        check('FG3', td is not None and 55 <= td <= 75 and said and tv3 is not None and num(p3, 'direct') >= 1,
              'G1-G3 stopped; HG\'s direct= rose %s s after P3\'s key was in its file (bound 55-75 s), the direct line said %s; P3 in HG\'s view %s s after (bound 130 s); HG %r; P3 %r' % (td, said, tv3, gbl(HG).strip(), p3.strip()))
        halt([HG, PG, P3] + ([P2] if P2 else []))
    def fg4():   # ---- FG4: a go-between that withholds, found by W1 and W2 and replaced
        A4 = {'MTL_TEST_GB_AGE_S': '1008'}   # (a day 144 s; the 10 minutes 1 s, two looks: W2's day comes before W1's second, as on the network)
        W1 = Node('W1', 25, '127.0.0.121', member=(MODEL4, 0, 15), env=dict(REACH, MTL_TEST_GB_WITHHOLD='1'))
        H4 = Node('H4', 28, '127.0.0.125', head=True, trust=[], wants=[(MODEL4, 0, 15)], env=A4); time.sleep(1.0); H4.want()
        wait(lambda: relay_ready(W1), 40); t1, _ = wait(lambda: num(gbl(H4), 'list') == 1, 40)
        W2 = Node('W2', 26, '127.0.0.122', member=(MODEL4, 0, 15), env=REACH); W3 = Node('W3', 27, '127.0.0.123', member=(MODEL4, 0, 15), env=REACH)
        t3, _ = wait(lambda: num(gbl(H4), 'list') == 3, 40); g0 = guards(H4)
        W4 = Node('W4', 8, '127.0.0.124', member=(MODEL4, 0, 15), env=REACH); t4, _ = wait(lambda: relay_ready(W4) and os.path.exists(cfile(H4, W4, 0, 15, 'card')), 40); time.sleep(2.0)
        P4 = Node('P4', 29, '127.0.0.126', member=(MODEL4, 0, 15), priv=True, trust=[H4.dev]); wait(lambda: pub_ready(P4), 20)
        friends(H4.fr, [P4.dev]); t0 = time.time()
        rx = 'GOBETWEEN: %s replaced (caught withholding' % W1.dev[:8]
        trep, _ = wait(lambda: rx in log(H4.out), 240); lg = log(H4.out)
        s1 = 'GOBETWEEN: %s a strike (W1:' % W1.dev[:8] in lg; s2 = 'GOBETWEEN: %s a strike (W2:' % W1.dev[:8] in lg
        time.sleep(1.0); g1 = guards(H4); hl = gbl(H4); seen4 = in_view(H4, P4, 0, 15)
        try: left = any(l.split()[:2] == [W1.dev, 'left'] for l in open(os.path.join(H4.d, 'guards.txt')))
        except OSError: left = False
        check('FG4', t1 is not None and t3 is not None and g0[:1] == [W1.dev] and t4 is not None and trep is not None and s1 and s2 and num(hl, 'strikes') >= 2 and g1[:1] == [W4.dev] and W1.dev not in g1 and left,
              'H4\'s list: W1 alone after %s s, 3 after %s s (W1 first: %s); W4 in its view after %s s; W1 replaced %s s after P4\'s key was in H4\'s file (bound 240 s), its W1 strike %s, its W2 strike %s; the list after: W4 first %s, W1 out %s, left %s; P4 in H4\'s view (taken through the spare\'s check) %s; H4 %r'
              % (t1, t3, g0[:1] == [W1.dev], t4, trep, s1, s2, g1[:1] == [W4.dev], W1.dev not in g1, left, seen4, hl.strip()))
        halt([W1, W2, W3, W4, H4, P4])
    def fg5():   # ---- FG5: the bounds (as 2 sessions) and the shape's refusal
        G5 = Node('G5', 25, '127.0.0.131', member=(MODEL5, 0, 15), env=dict(REACH, MTL_TEST_GB_SESS_MAX='2')); tr, _ = wait(lambda: relay_ready(G5), 40)
        C = [Node('C%d' % (j + 1), 26 + j, '127.0.0.%d' % (132 + j), member=(MODEL5, 0, 15), priv=True, trust=[], env=AGE) for j in range(3)]
        wait(lambda: all(pub_ready(x) for x in C), 20); invs = [invite(x, [G5]) for x in C]
        tl, _ = wait(lambda: all(num(gbl(x), 'list') == 1 for x in C), 30)
        for j, x in enumerate(C): friends(x.fr, [dummy('DC%d' % (j + 1))])
        t0 = time.time(); mx = 0
        while time.time() - t0 < 40: mx = max(mx, num(gbl(G5), 'serving')); time.sleep(0.5)
        gl = gbl(G5); refd = [num(gbl(x), 'refused') for x in C]
        tdir, _ = wait(lambda: any(num(gbl(x), 'direct') >= 1 for x in C), max(1.0, 75 - (time.time() - t0))); tdir = round(time.time() - t0, 2) if tdir is not None else None
        sc = next((x for x, r in zip(C, refd) if r == 0), None); outs = []; t3 = None
        if sc:
            outs = [ctl(sc.ctl, 'gb test-gop %s' % kd).strip() for kd in ('short', 'target', 'sig')]
            t3, _ = wait(lambda: log(sc.out).count('answered a test GOP: 3') >= 3, 10)
        check('FG5', tr is not None and tl is not None and mx == 2 and num(gl, 'served_refused') >= 1 and sorted(1 if r > 0 else 0 for r in refd) == [0, 0, 1] and tdir is not None and sc is not None and all(o.startswith('ok') for o in outs) and t3 is not None,
              'G5 field 14 after %s s; C1-C3 invited %r, lists 1 after %s s; G5\'s sessions at most %d over 40 s (cap 2); G5 %r; the clients\' refused %s; a refused one\'s operation made by itself %s s after the files; the test GOPs on a served client %r, three answers of 3 after %s s'
              % (tr, invs, tl, mx, gl.strip(), refd, tdir, outs, t3))
        halt([G5] + C)
    def fg9():   # ---- FG9 (round 965, mt-node v9.8v; 10.13 "W1's and W2's clocks kept across a restart", GB-I8). WRITTEN, NOT RUN
        # FG4's frame. H9 is stopped right after its W1 strike and started again: v9.8u asked W1 of the same key anew as soon as a
        # put through the primary was 10 minutes (1 s here) old, a second W1 strike within seconds; v9.8v keeps the clock: no W1 of
        # that key before the day (144 s) is over, while the withholding go-between is still found by W2 and replaced.
        A4 = {'MTL_TEST_GB_AGE_S': '1008'}
        W1 = Node('W1k', 25, '127.0.0.121', member=(MODEL4, 0, 15), env=dict(REACH, MTL_TEST_GB_WITHHOLD='1'))
        H9 = Node('H9k', 28, '127.0.0.125', head=True, trust=[], wants=[(MODEL4, 0, 15)], env=A4); time.sleep(1.0); H9.want()
        wait(lambda: relay_ready(W1), 40); t1, _ = wait(lambda: num(gbl(H9), 'list') == 1, 40)
        W2 = Node('W2k', 26, '127.0.0.122', member=(MODEL4, 0, 15), env=REACH); W3 = Node('W3k', 27, '127.0.0.123', member=(MODEL4, 0, 15), env=REACH)
        t3, _ = wait(lambda: num(gbl(H9), 'list') == 3, 40); g0 = guards(H9)
        W4 = Node('W4k', 8, '127.0.0.124', member=(MODEL4, 0, 15), env=REACH); wait(lambda: relay_ready(W4) and os.path.exists(cfile(H9, W4, 0, 15, 'card')), 40); time.sleep(2.0)
        P9 = Node('P9k', 29, '127.0.0.126', member=(MODEL4, 0, 15), priv=True, trust=[H9.dev]); wait(lambda: pub_ready(P9), 20)
        friends(H9.fr, [P9.dev]); t0 = time.time(); sw1 = 'GOBETWEEN: %s a strike (W1:' % W1.dev[:8]; out1 = H9.out
        ts, _ = wait(lambda: sw1 in log(out1), 120, 0.2); chk = os.path.join(H9.d, 'gbchecks.txt')
        tf, _ = wait(lambda: os.path.exists(chk) and any(l.split()[:1] == [P9.dev] and len(l.split()) == 5 and l.split()[1] != '0' for l in open(chk)), 5, 0.2)
        n1 = log(out1).count(sw1); t_w1 = time.time(); H9.stop()
        try: H9.p.wait(5)
        except Exception: pass
        time.sleep(2.0); H9.again(); H9.want(); t_up = time.time(); kept = os.path.exists(chk)
        quiet_s = max(10.0, min(60.0, 144.0 - (time.time() - t_w1) - 20.0))   # (well inside the day of the first W1)
        time.sleep(quiet_s); early = log(H9.out).count(sw1); ops = num(gbl(H9), 'ops')
        rx = 'GOBETWEEN: %s replaced (caught withholding' % W1.dev[:8]
        trep, _ = wait(lambda: rx in log(H9.out), 400); g1 = guards(H9)
        check('FG9', t1 is not None and t3 is not None and g0[:1] == [W1.dev] and ts is not None and tf is not None and n1 == 1 and kept and early == 0 and ops >= 1 and trep is not None and W1.dev not in g1,
              'H9\'s list 1 after %s s, 3 after %s s (the withholding one first: %s); its W1 strike %s s after the key was in its file (120), the key\'s line in gbchecks.txt %s s later (5), W1 strikes then %d; stopped and started 2 s later (the file there %s): '
              'W1 strikes in the %.0f s after the start %d (0: the day of the first W1 is not over; v9.8u asked again within seconds), its operations meanwhile %d; the go-between replaced %s s after that (400), out of the list %s; H9 %r'
              % (t1, t3, g0[:1] == [W1.dev], ts, tf, n1, kept, quiet_s, early, ops, trep, W1.dev not in g1, gbl(H9).strip()))
        halt([W1, W2, W3, W4, H9, P9])
    def fgr():   # ---- FGR (round 965, mt-node v9.8v; directory-spec 13.2 "The link's use of the list", DIR-I116). WRITTEN, NOT RUN
        # Three open members of one block, each offering to relay and reachable (field 14 in its card); no DHT name gives any of
        # them a relay. Each needs two held relays (an open member's rule) and, since v9.8v, hands the addresses of the cards its
        # `dir relays` lists to the link: relay_dir= on its DIR line counts them, and its `status` shows relays it did not have.
        R = [Node('R%dk' % (j + 1), 25 + j, '127.0.0.%d' % (121 + j), member=(MODEL4, 0, 15), env=REACH) for j in range(3)]
        tr, _ = wait(lambda: all(relay_ready(x) for x in R), 60)
        def dirl(n): return next((l for c in ('dir status', 'status') for l in ctl(n.ctl, c).splitlines() if l.startswith('DIR own=')), '')
        def listed(n): return len([l for l in ctl(n.ctl, 'dir relays').splitlines() if re.match(r'[0-9a-f]{64} ', l)])
        tl, _ = wait(lambda: all(listed(x) >= 1 for x in R), 90, 0.5); td, _ = wait(lambda: all(num(dirl(x), 'relay_dir') >= 1 for x in R), 90, 0.5)
        nums = [(listed(x), num(dirl(x), 'relay_dir')) for x in R]; said = [log(x.out).count('(from the directory)') for x in R]
        sus = [num(dirl(x), 'suspends') for x in R]
        check('FGR', tr is not None and tl is not None and td is not None and all(a >= 1 and b >= 1 for a, b in nums) and sus == [0, 0, 0],
              'three open members with field 14 after %s s (60); each one\'s `dir relays` lists another after %s s (90); relay_dir= 1 or more on each after %s s (90): (listed, handed to the link) %s; the phrase in their outputs %s (shown); suspends= %s'
              % (tr, tl, td, nums, said, sus))
        halt(R)
    # ---- round 974 (directory-spec 10.13, GB-I1; open item B.52 (j)): the list's reasons (1), (2), (3), (5) and (6), each in a process. WRITTEN, NOT RUN
    R1, R2, R3 = 'it answered nothing for 30 days', 'its card offered no relay for 7 days', 'it refused this client (full) on 3 days in a row'
    R5, R6 = "its key's evidence is held: a TWICE or an outvote", 'chosen young: a candidate of 7 days now exists'   # (gb_why's words, as the node writes them)
    def gfile(n):   # guards.txt whole: its entries' nine fields in the list's order (KEY CHOSEN YOUNG ANSWERED NORELAY FULLDAY FULLRUN STRIKE1 STRIKE2), and the keys that left
        ents, left = [], []
        try:
            for l in open(os.path.join(n.d, 'guards.txt')):
                w = l.split()
                if len(w) == 9: ents.append(w)
                elif len(w) == 3 and w[1] == 'left': left.append(w[0])
        except OSError: pass
        return ents, left
    def gfield(n, dev, i):   # one number of a key's entry (0: no such entry)
        for w in gfile(n)[0]:
            if w[0] == dev:
                try: return int(w[i])
                except ValueError: return 0
        return 0
    def preseen(tag, devs, a_s):   # the client's seen.txt before its start (KEYHEX FIRST LAST): these keys first seen over the scaled 7 days ago. A file made by hand in the spec's form, no switch
        d = Fp(tag + '-dir'); os.makedirs(d, exist_ok=True); u = int(time.time())
        open(os.path.join(d, 'seen.txt'), 'w', newline='\n').write(''.join('%s %d %d\n' % (k, u - int(a_s) - 120, u - 1) for k in devs))
    def rline(dev, why): return 'GOBETWEEN: %s replaced (%s)' % (dev[:8], why)
    def repl_all(lg): return re.findall(r'GOBETWEEN: ([0-9a-f]{8}) replaced \((.*)\)[ \t\r]*$', lg, re.M)   # every replacement said: (KEY8, why)
    def answered1(n): e = gfile(n)[0]; return len(e) >= 1 and e[0][3].isdigit() and int(e[0][3]) > 0   # the primary's ANSWERED second written
    def fg6():   # ---- FG6: reason (1). It cannot know before its first run: whether the checks W1 and W2, due every 6 s at this scale, give the stopped primary two
        # strikes first (it would then leave as "caught withholding" and the case fails, saying so); how many live go-betweens leave for silence beside it
        A = 42; D30 = 30.0 * A / 7
        G = [Node('G%dm' % (j + 1), 25 + j, '127.0.0.%d' % (141 + j), member=(MODEL6, 0, 15), env=REACH) for j in range(3)]
        preseen('H6m', [g.dev for g in G], A)
        H6 = Node('H6m', 28, '127.0.0.145', head=True, trust=[], wants=[(MODEL6, 0, 15)], env={'MTL_TEST_GB_AGE_S': str(A)}); time.sleep(1.0); H6.want()
        tr, _ = wait(lambda: all(relay_ready(g) for g in G), 40); tl, _ = wait(lambda: num(gbl(H6), 'list') == 3, 60)
        e0, _ = gfile(H6); old = len(e0) == 3 and all(w[2] == '0' for w in e0)
        friends(H6.fr, [dummy('D6m')]); ta, _ = wait(lambda: answered1(H6), 60)
        e1, _ = gfile(H6); k = [w[0] for w in e1] + ['', '', '']; ans0 = int(e1[0][3]) if e1 and e1[0][3].isdigit() else 0
        gi = next((j for j, g in enumerate(G) if g.dev == k[0]), None); td = tsw = None; u_stop = u_rep = 0.0
        if gi is not None and ta is not None:
            halt([G[gi]]); u_stop = time.time()
            tsw, _ = wait(lambda: used_of(H6) == k[1][:8], 100)
            td, _ = wait(lambda: rline(k[0], R1) in log(H6.out), max(1.0, D30 + 60 - (time.time() - u_stop)), 0.5); u_rep = time.time()
        time.sleep(1.5); lg = log(H6.out); e2, left2 = gfile(H6); k2 = [w[0] for w in e2]; allr = repl_all(lg)
        in_time = td is not None and ans0 + D30 - 3 <= u_rep <= u_stop + D30 + 12
        spare_kept = bool(k[1]) and k[1] in k2 and not any(a == k[1][:8] for a, _ in allr)
        live_silent = [a for a, w in allr if w == R1 and a != k[0][:8]]; other_why = [(a, w) for a, w in allr if w != R1]
        check('FG6', tr is not None and tl is not None and old and ta is not None and gi is not None and tsw is not None and in_time and k[0] not in k2 and k[0] in left2 and spare_kept and not other_why,
              "field 14 in the three after %s s; the client's list 3 after %s s, none young %s; its primary's ANSWERED written after %s s of its file; the primary (G%s) stopped: the first spare used after %s s (100); "
              "replaced for reason (1) %s s after the stop, %.1f s after its last written answer (wanted: the 30 days as %.0f s, -3 after that answer to +12 after the stop: %s); out of the list %s, on a left line %s; the first spare kept and never replaced %s; "
              "replacements for another reason %s (none wanted). SHOWN, not judged: live go-betweens replaced for silence %s (the second spare is never asked); H6 %r"
              % (tr, tl, old, ta, (gi + 1) if gi is not None else '?', tsw, td, (u_rep - ans0) if td is not None else -1.0, D30, in_time, k[0] not in k2, k[0] in left2, spare_kept, other_why, live_silent, gbl(H6).strip()))
        halt(G + [H6])
    def fg7():   # ---- FG7: reason (2). It cannot know before its first run: how soon the client's view takes the card without field 14 (60 s allowed)
        A = 70
        G = [Node('G%dn' % (j + 1), 25 + j, '127.0.0.%d' % (151 + j), member=(MODEL7, 0, 15), env=REACH) for j in range(3)]
        preseen('H7n', [g.dev for g in G], A)
        H7 = Node('H7n', 28, '127.0.0.155', head=True, trust=[], wants=[(MODEL7, 0, 15)], env={'MTL_TEST_GB_AGE_S': str(A)}); time.sleep(1.0); H7.want()
        tr, _ = wait(lambda: all(relay_ready(g) for g in G), 40); tl, _ = wait(lambda: num(gbl(H7), 'list') == 3, 60)
        e0, _ = gfile(H7); old = len(e0) == 3 and all(w[2] == '0' for w in e0)
        friends(H7.fr, [dummy('D7n')]); ta, _ = wait(lambda: answered1(H7), 60)
        e1, _ = gfile(H7); k = [w[0] for w in e1] + ['', '', '']
        vi = next((j for j, g in enumerate(G) if g.dev == k[2]), None); tp = tn = td = None; n0 = 0; u_rep = 0.0
        if vi is not None:
            v = G[vi]; halt([v]); v.args = v.args + ['--relay-offer', 'off']; v.again()   # (its key and folder; its owner's yes to carrying withdrawn: 8d)
            tp, _ = wait(lambda: pub_ready(v) and not relay_ready(v), 40)
            tn, _ = wait(lambda: gfield(H7, k[2], 4) > 0, 60, 0.5); n0 = gfield(H7, k[2], 4)
            td, _ = wait(lambda: rline(k[2], R2) in log(H7.out), A + 40, 0.5); u_rep = time.time()
        time.sleep(1.5); lg = log(H7.out); e2, left2 = gfile(H7); k2 = [w[0] for w in e2]; allr = repl_all(lg)
        in_time = td is not None and n0 > 0 and n0 + A - 3 <= u_rep <= n0 + A + 12
        check('FG7', tr is not None and tl is not None and old and ta is not None and vi is not None and tp is not None and tn is not None and in_time and k2 == k[:2] and k[2] in left2 and allr == [(k[2][:8], R2)],
              "field 14 in the three after %s s; the client's list 3 after %s s, none young %s; its primary answered after %s s; the second spare (G%s) started again with --relay-offer off: its published card without field 14 after %s s, "
              "its NORELAY second in the client's guards.txt after %s s; replaced for reason (2) %.1f s after that second (wanted: the 7 days as %d s, -3 to +12: %s); the list after: the two others in their order %s, the key on a left line %s; every replacement said %s; H7 %r"
              % (tr, tl, old, ta, (vi + 1) if vi is not None else '?', tp, tn, (u_rep - n0) if td is not None and n0 else -1.0, A, in_time, k2 == k[:2], k[2] in left2, allr, gbl(H7).strip()))
        halt(G + [H7])
    def fg8():   # ---- FG8: reason (3). It cannot know before its first run: whether B8 keeps GF's one session through the whole case (shown: GF's serving and B8's refused at the end);
        # how many of the client's operations are made by itself meanwhile (each refused one waits its 60 s: open item B.52 (j)'s last line; shown)
        A = 140; DAY = A / 7.0
        GF = Node('GFp', 25, '127.0.0.161', member=(MODEL8, 0, 15), env=dict(REACH, MTL_TEST_GB_SESS_MAX='1')); d2, d3 = dummy('G2p'), dummy('G3p')
        tr, _ = wait(lambda: relay_ready(GF), 40)
        B8 = Node('B8p', 29, '127.0.0.165', member=(MODEL8, 0, 15), priv=True, trust=[], env=AGE); wait(lambda: pub_ready(B8), 20)
        inv = invite(B8, [GF]); wait(lambda: num(gbl(B8), 'list') == 1, 30); friends(B8.fr, [dummy('D8b')])
        ts, _ = wait(lambda: num(gbl(GF), 'serving') == 1, 60)
        preseen('H8p', [GF.dev, d2, d3], A)
        H8 = Node('H8p', 28, '127.0.0.164', head=True, trust=[], wants=[(MODEL8, 0, 15)], env={'MTL_TEST_GB_AGE_S': str(A)}); time.sleep(1.0); H8.want()
        t1, _ = wait(lambda: num(gbl(H8), 'list') == 1, 40)
        G2 = Node('G2p', 26, '127.0.0.162', member=(MODEL8, 0, 15), env=REACH); G3 = Node('G3p', 27, '127.0.0.163', member=(MODEL8, 0, 15), env=REACH)
        t3, _ = wait(lambda: num(gbl(H8), 'list') == 3, 60); e0, _ = gfile(H8); k = [w[0] for w in e0] + ['', '', '']; old = len(e0) == 3 and all(w[2] == '0' for w in e0)
        friends(H8.fr, [dummy('D8h')])
        tf, _ = wait(lambda: num(gbl(H8), 'refused') >= 1, 60, 0.2); u1 = time.time()
        td, _ = wait(lambda: rline(GF.dev, R3) in log(H8.out), 3 * DAY + 30, 0.5)
        time.sleep(1.5); lg = log(H8.out); e2, left2 = gfile(H8); k2 = [w[0] for w in e2]; allr = repl_all(lg); hl, gl, bl = gbl(H8), gbl(GF), gbl(B8)
        in_time = tf is not None and td is not None and DAY - 2 <= td <= 3 * DAY + 12
        check('FG8', tr is not None and ts is not None and t1 is not None and t3 is not None and k[0] == GF.dev and old and in_time and num(hl, 'refused') >= 3 and num(gl, 'served_refused') >= 3
              and k2 == k[1:3] and GF.dev in left2 and allr == [(GF.dev[:8], R3)],
              "GF's field 14 after %s s; B8 invited %r, GF serving it after %s s (its one session); the client's list: GF alone after %s s, 3 after %s s (GF first %s, none young %s); its first refusal %s s after its file; "
              "GF replaced for reason (3) %s s after that refusal (wanted: a day is %.0f s; from %.0f to %.0f s: %s); the client's refused %d, GF's served_refused %d (3 or more each); the list after: the two others in their order %s, GF on a left line %s; "
              "every replacement said %s. SHOWN: the client's direct=%d (a refused operation waits its 60 s), GF's serving=%d and B8's refused=%d at the end; H8 %r"
              % (tr, inv, ts, t1, t3, k[0] == GF.dev, old, tf, td, DAY, DAY - 2, 3 * DAY + 12, in_time, num(hl, 'refused'), num(gl, 'served_refused'), k2 == k[1:3], GF.dev in left2, allr, num(hl, 'direct'), num(gl, 'serving'), num(bl, 'refused'), hl.strip()))
        halt([GF, G2, G3, B8, H8])
    def fge():   # ---- FGE: reason (5). It cannot know before its first run: whether the client's weights hold its go-betweens' keys when the trust file is read (an outvote of a key the
        # weights do not know is dropped by mtw::Weights::trust: a head's cores see every member card's key, so they should); whether a head's node with a trust file ranks its view otherwise
        G = [Node('G%de' % (j + 1), (25, 26, 27, 8)[j], '127.0.0.%d' % (171 + j), member=(MODEL9, 0, 15), env=REACH) for j in range(4)]
        preseen('HEe', [g.dev for g in G], 600); tfile = Fp('HEe.trust'); other = dummy('DEt')
        open(tfile, 'w', newline='\n').write('%s 60 0 0 0\n' % other)   # (mt-block's trust file by key: KEYHEX clean bad ...; a key of no device, so that the file reads)
        HE = Node('HEe', 28, '127.0.0.175', head=True, trust=[], wants=[(MODEL9, 0, 15)], env=AGE, extra=['--dir-trust', tfile]); time.sleep(1.0); HE.want()
        tr, _ = wait(lambda: all(relay_ready(g) for g in G), 40); tl, _ = wait(lambda: num(gbl(HE), 'list') == 3, 60)
        e0, _ = gfile(HE); old = len(e0) == 3 and all(w[2] == '0' for w in e0)
        friends(HE.fr, [dummy('DEh')]); ta, _ = wait(lambda: answered1(HE), 60)
        e1, _ = gfile(HE); k = [w[0] for w in e1] + ['', '', '']; fourth = next((g.dev for g in G if g.dev not in k), '')
        idl = next((l for l in ctl(HE.ctl, 'dir status').splitlines() + ctl(HE.ctl, 'status').splitlines() if l.startswith('DIRID')), '')
        open(tfile + '.tmp', 'w', newline='\n').write('%s 60 0 0 0\n%s 60 1 0 0\n' % (other, k[0])); os.replace(tfile + '.tmp', tfile)   # one outvote of the primary's key (integrity-spec's bans reach mt-node as outvotes)
        td, _ = wait(lambda: rline(k[0], R5) in log(HE.out), 80, 0.5)
        time.sleep(1.5); lg = log(HE.out); e2, left2 = gfile(HE); k2 = [w[0] for w in e2]; allr = repl_all(lg)
        ok_a = (tr is not None and tl is not None and old and ta is not None and bool(k[0]) and bool(fourth) and 'trust=read' in idl and td is not None and k2 == [fourth, k[1], k[2]] and k[0] in left2
                and allr == [(k[0][:8], R5)] and 'GOBETWEEN: chosen (%s) (directory-spec 10.13)' % fourth[:8] in lg)
        # the other half: a kept TWICE mark (D\weights), in a client that starts with that key first in its guards.txt (the files made by hand in their specs' forms)
        u = int(time.time()); dT = Fp('HTe-dir'); os.makedirs(dT, exist_ok=True); preseen('HTe', [g.dev for g in G], 600)
        open(os.path.join(dT, 'guards.txt'), 'w', newline='\n').write(''.join('%s %d 0 0 0 -1 0 0 0\n' % (g.dev, u - 50) for g in G[:3]))
        open(os.path.join(dT, 'weights'), 'w', newline='\n').write('DNWT1 %d\n%s %d %015x %d 0 0\n' % (u // 86400, G[0].dev, u - 20 * 86400, 1, u - 100))
        HT = Node('HTe', 29, '127.0.0.176', head=True, trust=[], wants=[(MODEL9, 0, 15)], env=AGE); u_t = time.time(); time.sleep(1.0); HT.want()
        tt, _ = wait(lambda: rline(G[0].dev, R5) in log(HT.out), 20, 0.5); tfill, _ = wait(lambda: num(gbl(HT), 'list') == 3, 30)
        lt = log(HT.out); e3, left3 = gfile(HT); k3 = [w[0] for w in e3]; allt = repl_all(lt)
        ok_b = tt is not None and tfill is not None and sorted(k3) == sorted(g.dev for g in G[1:]) and G[0].dev in left3 and allt == [(G[0].dev[:8], R5)] and 'no guards.txt' not in lt
        check('FGE', ok_a and ok_b,
              "an outvote: field 14 in the four after %s s; the client's list 3 after %s s, none young %s; its primary answered after %s s; %r; the primary's key written into the trust file with one outvote: replaced for reason (5) %s s after (80: the file is read once a minute); "
              "the list after: the fourth in its place and the two others in their order %s, the key on a left line %s; every replacement said %s. A kept TWICE mark: a client started with guards.txt naming G1-G3 and a weights file marking G1: replaced for reason (5) %s s after its start (20), "
              "its list 3 again after %s s more: G2-G4 %s (their order shown: %s), G1 on a left line %s; every replacement said %s; HE %r; HT %r"
              % (tr, tl, old, ta, idl.strip()[:70], td, k2 == [fourth, k[1], k[2]], k[0] in left2, allr, tt, tfill, sorted(k3) == sorted(g.dev for g in G[1:]), [x[:8] for x in k3], G[0].dev in left3, allt, gbl(HE).strip(), gbl(HT).strip()))
        halt(G + [HE, HT])
    def fgy():   # ---- FGY: reason (6), and GB-I2 over a restart. It cannot know before its first run: whether the four cards are first seen at one look (the bounds allow 15 s)
        A = 84
        G = [Node('G%dy' % (j + 1), (25, 26, 27, 8)[j], '127.0.0.%d' % (181 + j), member=(MODEL10, 0, 15), env=REACH) for j in range(4)]
        tr, _ = wait(lambda: all(relay_ready(g) for g in G), 40)
        HY = Node('HYy', 28, '127.0.0.185', head=True, trust=[], wants=[(MODEL10, 0, 15)], env={'MTL_TEST_GB_AGE_S': str(A)}); u_s = time.time(); time.sleep(1.0); HY.want()
        tl, _ = wait(lambda: num(gbl(HY), 'list') == 3, 60); u_l = time.time(); e0, left0 = gfile(HY); young0 = len(e0) == 3 and all(w[2] == '1' for w in e0)
        n6 = lambda: sum(1 for _, w in repl_all(log(HY.out)) if w == R6)
        t1, _ = wait(lambda: n6() >= 1, A + 40, 0.25); u_1 = time.time(); t3, _ = wait(lambda: n6() >= 3, 20, 0.25); u_3 = time.time()
        time.sleep(10.0); lg = log(HY.out); allr = repl_all(lg); e1, left1 = gfile(HY); k1 = [w[0] for w in e1]; devs = [g.dev for g in G]
        in_time = t1 is not None and t3 is not None and u_1 - u_s >= A + 4 and u_3 - u_l <= A + 15
        ok_a = (tr is not None and tl is not None and young0 and in_time and len(allr) == 3 and all(w == R6 for _, w in allr) and sorted(a for a, _ in allr) == sorted(w[0][:8] for w in e0)
                and len(e1) == 3 and all(w[2] == '0' for w in e1) and all(x in devs for x in k1) and len(set(k1)) == 3 and not left0 and not left1)
        halt([HY]); time.sleep(2.0); HY.again(); HY.want(); time.sleep(9.0)   # (its first look comes 5 s after its start)
        l2 = log(HY.out); e2, left2 = gfile(HY); k2 = [w[0] for w in e2]
        ok_b = k2 == k1 and not left2 and 'GOBETWEEN: chosen (' not in l2 and not repl_all(l2) and 'no guards.txt' not in l2 and num(gbl(HY), 'list') == 3
        check('FGY', ok_a and ok_b,
              "field 14 in the four after %s s; the client's list 3 after %s s, all three young %s; the first replacement for reason (6) %.1f s after the client's start (not before %d + 4 s), the third %.1f s after its full list (within %d + 15 s): %s; "
              "every replacement said in the 10 s after %s (three, the three young ones, once each); the list after: three of the four, none young %s, no left line %s. GB-I2: stopped and started: the same three in the same order %s, "
              "no chosen nor replaced line in its new output %s; HY %r"
              % (tr, tl, young0, (u_1 - u_s) if t1 is not None else -1.0, A, (u_3 - u_l) if t3 is not None else -1.0, A, in_time, allr, len(e1) == 3 and all(w[2] == '0' for w in e1), not left0 and not left1, k2 == k1,
                 'GOBETWEEN: chosen (' not in l2 and not repl_all(l2), gbl(HY).strip()))
        halt(G + [HY])
    def fgl():
        fg6(); fg7(); fg8(); fge(); fgy()
    def fg():
        fg_a(); fg4(); fg5()
    if AR.only:
        for w in AR.only.split(','):
            if w == 'FDM': fdm()
            elif w == 'FDP': fdp()
            elif w == 'FG': fg()
            elif w == 'FG4': fg4()
            elif w == 'FG5': fg5()
            elif w == 'FG9': fg9()
            elif w == 'FGR': fgr()
            elif w == 'FGL': fgl()   # round 974
            elif w == 'FG6': fg6()
            elif w == 'FG7': fg7()
            elif w == 'FG8': fg8()
            elif w == 'FGE': fge()
            elif w == 'FGY': fgy()
        raise SystemExit
    # ---- FD1: the friends' path and its bound
    t1, _ = wait(lambda: in_view(H, P, 0, 15), 60)
    r1 = route_of(H, P, 0, 15); e1 = bool(r1) and echo_through(*r1)
    pl, hl = P.frl(), H.frl()
    check('FD1', t1 is not None and e1 and (AR.old or (num(pl, 'hello_in') >= 1 and num(pl, 'cards_out') >= 1 and num(hl, 'found') >= 1 and num(hl, 'cards_in') >= 1)),
          'H\'s folder holds P\'s card and a .route after %s s of both up (bound 60 s); an echo through the route %s; P %r; H %r' % (t1, e1, pl.strip(), hl.strip()))
    # ---- FD4: two private devices
    t4, _ = wait(lambda: in_view(A, B, 16, 31) and in_view(B, A, 0, 15), max(1.0, 60 - (time.time() - t_up)))
    ra, rb = route_of(A, B, 16, 31), route_of(B, A, 0, 15); ea = bool(ra) and echo_through(*ra); eb = bool(rb) and echo_through(*rb)
    check('FD4', t4 is not None and ea and eb, 'A holds B\'s card and route and B A\'s after %.1f s of both up (bound 60 s); echoes %s %s; A %r; B %r' % ((time.time() - t_up) if t4 is not None else -1, ea, eb, A.frl().strip(), B.frl().strip()))
    # ---- FD2: nothing of P in clear on the DHT
    time.sleep(1.0); dd = dump(); pa = socket.inet_aton(P.ip); pubb = open(P.pub, 'rb').read() if pub_ready(P) else b''
    needles = [bytes.fromhex(P.dev), bytes.fromhex(P.link), pa + P.udp.to_bytes(2, 'big'), pa + P.udp.to_bytes(2, 'little')] + ([pubb[6:70]] if pubb else [])
    vals = [bytes.fromhex(v) for (_, _, _, v) in dd['items']]; leak = [i for i, v in enumerate(vals) if any(nd in v for nd in needles)]
    peer_p = [x for x in dd['peers'] if bytes.fromhex(x[2]) == pa + P.udp.to_bytes(2, 'big')]
    sizes = sorted(set(len(v) for v in vals)); puts = num(P.frl(), 'puts')
    check('FD2', not leak and not peer_p and (AR.old or (sizes == [736] and puts >= 1)), '%d items stored (sizes %s), %d holding P\'s key, link key, address or card in clear; P\'s address among the announces\' peers %d times; P\'s puts %d' % (len(vals), sizes, len(leak), len(peer_p), puts))
    if AR.old: raise SystemExit
    # ---- FD3: a stranger whose file names P
    time.sleep(max(0.0, 40 - (time.time() - t_up))); xl = X.frl(); pl = P.frl(); po = sline(P.ctl, 'OFFER ')
    check('FD3', inv == 'ok 1' and num(po, 'who_others') >= 1 and num(xl, 'found') == 0 and num(xl, 'hello_out') == 0 and not os.path.exists(cfile(X, P, 0, 15, 'card')) and num(xl, 'cards_in') == 0,
          'X after %.0f s: %r; a P card in X\'s folder: %s; X invited %r (P\'s card as its hint), P\'s %r (X reached it as a stranger); P %r' % (time.time() - t_up, xl.strip(), os.path.exists(cfile(X, P, 0, 15, 'card')), inv, po.strip(), pl.strip()))
    # ---- FD6: a public member that wants nothing, and a node without --friends
    ql, zl = Q.frl(), Z.frl()
    check('FD6', num(ql, 'part') == 0 and num(ql, 'puts') == 0 and num(ql, 'gets') == 0 and num(ql, 'hello_out') == 0 and held(Q.ctl) and 'file=off' in zl and num(zl, 'found') == 0 and not os.path.exists(cfile(Z, P, 0, 15, 'card')),
          'Q %r, its core held %s; Z %r, a P card in Z\'s folder %s' % (ql.strip(), held(Q.ctl), zl.strip(), os.path.exists(cfile(Z, P, 0, 15, 'card'))))
    # ---- FD5: a key removed (H2 out of P's file)
    w2, _ = wait(lambda: in_view(H2, P, 0, 15), 30)
    ref0 = num(P.frl(), 'hello_refused'); ci0 = num(H2.frl(), 'cards_in'); t0 = time.time(); friends(P.fr, [DK['H'], DK['P']])
    t5a, _ = wait(lambda: (lambda l: num(l, 'keys') == 1 and num(l, 'handled') == 1)(P.frl()), 1.5, 0.05)
    t5b, _ = wait(lambda: num(P.frl(), 'hello_refused') > ref0, HELLO_S + 3)
    t5c, _ = wait(lambda: os.path.exists(cfile(H2, P, 0, 15, 'card.gone')) and not os.path.exists(cfile(H2, P, 0, 15, 'card')), 3 * HELLO_S + 8)
    ci1 = num(H2.frl(), 'cards_in')
    check('FD5', w2 is not None and t5a is not None and t5b is not None and t5c is not None and ci1 == ci0,
          'H2 held P after %s s; P\'s file without H2: keys=1 handled=1 after %s s, H2\'s FHELLO refused after %s s, P\'s card .gone at H2 after %s s; H2\'s cards_in %d -> %d; P %r' % (w2, t5a, t5b, t5c, ci0, ci1, P.frl().strip()))
    # ---- FD7: PRIVATE -> PUBLIC -> PRIVATE
    c0 = num(H.frl(), 'cards_in'); offer(P.offer, 2, True); time.sleep(1.5); c1 = num(H.frl(), 'cards_in'); time.sleep(15); c2 = num(H.frl(), 'cards_in')
    offer(P.offer, 3, False); t7, _ = wait(lambda: num(H.frl(), 'cards_in') > c2, 10)
    t7f, _ = wait(lambda: in_view(H, P, 0, 15), 5)   # (its files within 2 s, DIR-I8's pace, and its route's dial again when the entry had left while public; run 1b read the folder at once, before the next write)
    check('FD7', c2 == c1 and t7 is not None and t7f is not None,
          'H\'s cards_in %d at the flip, %d 1.5 s after, %d 15 s after (no FCARD while public); private again: H\'s cards_in rose after %s s; P\'s card and route in H\'s folder %s s after' % (c0, c1, c2, t7, t7f))
    fd8()
    # ---- FDF: the bound, --passes times
    res = []; trusted = [DK['P']]
    for k in range(AR.passes):
        tg = 'P%d' % (k + 1); kf = Fp(tg + '.key'); card('proof', kf, 0); dv = keys(kf)[0]
        friends(H.fr, trusted + [dv]); time.sleep(0.6)
        n = Node(tg, 10 + k, '127.0.0.%d' % (91 + k), member=(MODEL, 0, 15), priv=True, trust=[DK['H']])
        wait(lambda: pub_ready(n), 20); tb = time.time()
        tk, _ = wait(lambda: in_view(H, n, 0, 15), 60)
        friends(H.fr, trusted); tg2, _ = wait(lambda: os.path.exists(cfile(H, n, 0, 15, 'card.gone')) and not os.path.exists(cfile(H, n, 0, 15, 'card')), 3)
        res.append((tk, tg2)); n.stop(); print('#   %s: in the view after %s s, .gone %s s after its key left H\'s file' % (tg, tk, tg2), flush=True)
    check('FDF', len(res) == AR.passes and all(a is not None and b is not None for a, b in res), '%d passes: (in the view s, .gone s) %s' % (len(res), res))
    fdm(); fdp()   # round 390
    fg()   # round 392
except SystemExit: pass
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if AR.json: json.dump(RJ, open(AR.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
