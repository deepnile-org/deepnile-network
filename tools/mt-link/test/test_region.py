# The region step's real-process test (docs\directory-spec.md 5.1b; owed by plan 04.6, chain-spec 19.3): mt-node v9.5n's
# `dir region next|status|drop MODELHEX FIRST LAST`. Seven mt-node processes on 127.0.0.1, each behind its own full-cone
# natbox.py home; the fake DHT of 64 nodes (tools\mt-dir\test\fake_dht_many.py); two fake STUN servers; each node's region
# set by the test switch MTD_TEST_REGION (one PC has one time zone).
#   H1-H6  holders of the block (model abab.., layers 0-9) in regions 13, 13, 14, 14, 16, 16: each publishes its card from a
#          hand-over card made by mt-card.exe (--dir-own); its door (the MAPPED address its natbox gives) is announced BY
#          THIS TEST at its region's 8 meeting points of yesterday, today and tomorrow (UTC) on every fake DHT node: the
#          stand-in for the holder's own announces, which wait for a dial-back's verdict (directory-spec 5.1, 13; named)
#   HEAD   region 13, --dir-cards, `dir want` of the block; it holds nothing
#   RG3a   before any step: `dir region status` -> `REGION step=0 ...`; `bad` for a cut line, an upper-case model and a
#          block not wanted (another model)
#   RG1    `dir region next` -> `ok step 1 regions 12,14`; state=done <= 45 s; the keys of the head's log's "found (step 1)"
#          lines are exactly H3's and H4's; each has a .card in the head's folder <= 3 s after
#   RG3b   a second `next` sent right after RG1's ok -> `busy: step 1 of this block is still searching`
#   RG2    `next` -> `ok step 2 regions 11,15`, done <= 45 s, nothing found; `next` -> `ok step 3 regions 10,16`, done <= 45 s,
#          found exactly H5 and H6, their .card <= 3 s; `next` -> `ok step 4 regions 9,17`, done <= 45 s; a fifth `next` ->
#          `none: every step searched (4)`
#   RG4    `dir region drop` -> `ok N kept K`, N the keys the log says were taken (no card lapses nor is evicted in this
#          test); N - K of them .gone (no .card) <= 2 s, K of them still .card; then `dir region status` -> `REGION step=0`
#   python tools\mt-link\test\test_region.py BIN [--runs 1] [--card-exe ...\mt-card.exe]
# WAITS FOR v9.5n: on a binary without `dir region` it says NOT READY and exits 3 (run_list's NEEDS skips it too). Not a
# timing test: its bounds are loose (a 16-point step takes ~17 s on the fake DHT: one new lookup a second). Ports
# 38700-38846 (the guide's 30000-48999; no other test uses 387xx-388xx). A run's folders are kept (moved, never deleted).
# Written 19 Nov, NOT RUN. NOT VERIFIED: that a holder's sealed answer comes back through the full-cone homes as
# test_dirnet's frames do; that the head's own search (its region 13 and region 0) has settled within 60 s, so its lookups
# do not slow the steps' (the test waits for DIRSWARM's search=idle|entered|backoff, 60 s at most, before RG1).
# (round 346, 20 Nov 2026: G.27 (w), the frame only, every case's check as it was) Every node, the holders and the head, runs
# --open: without a peer, an offer, --open or --card mt-node exits at its start ("no peer in"). The head's own way in is the
# region step this test drives (its Qs answered by the holders), so it needs no invitation. A ctl call to a node whose
# process has ended returns '' at once (a refused connect costs about 2 s here: 40 tries were 82 s).
import argparse, hashlib, os, re, shutil, socket, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); DIRT = os.path.join(HERE, '..', '..', 'mt-dir', 'test')
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--runs', type=int, default=1)
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
A = ap.parse_args(); BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe)
if b'dir region next' not in open(BIN, 'rb').read(): print('NOT READY: RG1-RG4 need mt-node v9.5n (`dir region`); %s has none' % BIN); sys.exit(3)
DHT0, NDHT, STUNP, NB, UDP0, CTL0 = 38700, 64, 38780, 38800, 38820, 38840
MODEL, OTHER = 'ab' * 16, 'cd' * 16
FULL_CONE = dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0)   # natbox.py's switches (test_matrix.py's names)
PLAN = [13, 13, 14, 14, 16, 16]   # the holders' regions; the head (node 6) is region 13
HEAD_REGION = 13
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'region-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []

# ---- 5.1's meeting point (BLAKE2b-256 of "DNILE-MEET1" | model | first | last | region | day | i, its first 20 bytes)
def meet_key(model16, first, last, region, day, i):
    return hashlib.blake2b(b'DNILE-MEET1' + model16 + struct.pack('<HHHIB', first, last, region, day, i), digest_size=32).digest()[:20]
if meet_key(b'M' * 16, 0, 15, 14, 20775, 3).hex() != 'df8de09fd72ca83f08833fecbfb3ca9123b08138':   # mt-node's selftest DM constant
    print('FAIL  the test\'s meet key is not mt-node\'s (selftest DM constant)'); sys.exit(1)

# ---- BEP 5 by hand: get_peers for the token, then announce_peer of the holder's door (implied_port 0: its natbox's port)
def benc(x):
    if isinstance(x, int): return b'i%de' % x
    if isinstance(x, bytes): return b'%d:%s' % (len(x), x)
    if isinstance(x, list): return b'l' + b''.join(benc(i) for i in x) + b'e'
    if isinstance(x, dict): return b'd' + b''.join(benc(k) + benc(v) for k, v in sorted(x.items())) + b'e'
    raise TypeError(x)
def token_of(reply):   # the 'token' of a bencoded reply (enough of bdecode for fake_dht_many's answers)
    i = reply.find(b'5:token')
    if i < 0: return None
    j = i + 7; c = reply.index(b':', j); n = int(reply[j:c]); return reply[c + 1:c + 1 + n]
def announce(pub_ip, pub_port, region):   # the stand-in for the holder's own announces (5.1): its region's 8 points, three days
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((pub_ip, 0)); s.settimeout(0.5); n = 0
    try:
        day = int(time.time() // 86400)
        for d in (day - 1, day, day + 1):
            for i in range(1, 9):
                ih = meet_key(bytes.fromhex(MODEL), 0, 9, region, d, i)
                for p in range(DHT0, DHT0 + NDHT):
                    s.sendto(benc({b't': b'gp', b'y': b'q', b'q': b'get_peers', b'a': {b'id': b'\x11' * 20, b'info_hash': ih}}), ('127.0.0.1', p))
                    try: r, _ = s.recvfrom(65536)
                    except socket.timeout: continue
                    tok = token_of(r)
                    if not tok: continue
                    s.sendto(benc({b't': b'ap', b'y': b'q', b'q': b'announce_peer', b'a': {b'id': b'\x11' * 20, b'info_hash': ih, b'port': pub_port, b'implied_port': 0, b'token': tok}}), ('127.0.0.1', p))
                    try: s.recvfrom(65536); n += 1
                    except socket.timeout: pass
    finally: s.close()
    return n

def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
BY_CTL = {}   # (round 346) a ctl port -> its Node
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0
    for _ in range(40):
        n = BY_CTL.get(port)
        if (n is not None and n.p.poll() is not None) or time.time() > t_end: return ''   # (round 346) its process ended, or 10 s of refused connects
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''; t0 = time.time()
            while time.time() - t0 < tmo:
                try: d = s.recv(65536)
                except socket.timeout: break
                if not d: break
                r += d
            return r.decode(errors='replace')
        finally: s.close()
    return ''
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def wait(pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(): return round(time.time() - t0, 2)
        time.sleep(0.2)
    return None

class Node:
    def __init__(s, i, region, holder):
        s.i, s.region, s.home = i, region, 221 + i; s.d = os.path.join(OUT, 'n%d' % i); s.own = os.path.join(s.d, 'own'); s.cards = os.path.join(s.d, 'cards')
        for x in (s.d, s.own, s.cards): os.makedirs(x, exist_ok=True)
        s.key = os.path.join(s.d, 'device.key'); s.ctl = CTL0 + i; s.log = os.path.join(OUT, 'n%d.out' % i)
        card = os.path.join(s.own if holder else s.d, '0-9.card')   # (the head's card is made only for its device key: never handed over)
        r = subprocess.run([CARD, 'make', s.key, card, '8', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=1800',
                            'model=' + MODEL, 'split=0', 'last=9', 'width=4096'], capture_output=True, text=True)
        m = re.search(r'key ([0-9a-f]{64})', r.stdout); s.dev = m.group(1) if m else ''
        args = [BIN, '--udp', str(UDP0 + i), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                '--dht-boot', '127.0.0.1:%d' % DHT0, '--bind', '127.%d.0.2' % s.home, '--device-key', s.key, '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8', '--dir', s.d, '--open']   # (round 346: --open, the header)
        args += ['--dir-own', s.own] if holder else ['--dir-cards', s.cards]
        s.p = start(args, s.log, {'MTL_NATBOX': '127.0.0.1:%d' % (NB + i), 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1', 'MTD_TEST_REGION': str(region)}); BY_CTL[s.ctl] = s
    def mapped(s):
        m = re.search(r'^MAPPED (\d+\.\d+\.\d+\.\d+):(\d+)', ctl(s.ctl, 'status'), re.M); return (m.group(1), int(m.group(2))) if m else None
    def published(s): return re.search(r'^DIR own=\d+ published=1 ', ctl(s.ctl, 'dir status'), re.M) is not None
    def search(s):
        m = re.search(r'^DIRSWARM \S+ 0-9 .* search=(\w+)', ctl(s.ctl, 'dir status'), re.M); return m.group(1) if m else ''
    def has(s, key): return os.path.exists(os.path.join(s.cards, '%s-0-9.card' % key))
    def gone(s, key): return os.path.exists(os.path.join(s.cards, '%s-0-9.card.gone' % key)) and not s.has(key)
    def found(s, step):   # {key16: what} from the log's "DIR: region R: KEY16.. found (step S): what"
        out = {}
        for l in open(s.log, encoding='utf-8', errors='replace'):
            m = re.search(r'DIR: region (\d+): ([0-9a-f]{16})\.\. found \(step (\d+)\): (.+)$', l.rstrip())
            if m and int(m.group(3)) == step: out[m.group(2)] = m.group(4)
        return out
    def taken(s):
        keys = set()
        for l in open(s.log, encoding='utf-8', errors='replace'):
            m = re.search(r'DIR: region \d+: ([0-9a-f]{16})\.\. found \(step \d+\): taken$', l.rstrip())
            if m: keys.add(m.group(1))
        return keys

def one_run(run):
    global procs
    procs = []
    for x in os.listdir(OUT):
        if x.startswith('n') and os.path.isdir(os.path.join(OUT, x)): shutil.move(os.path.join(OUT, x), os.path.join(OUT, 'run%d-%s' % (run - 1, x)))   # (kept, never deleted)
    start([sys.executable, os.path.join(DIRT, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))
    start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
    start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
    for i in range(len(PLAN) + 1):
        h = 221 + i; args = [sys.executable, os.path.join(HERE, 'natbox.py'), '--home', str(h), '--inside', str(NB + i), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
        for a, v in FULL_CONE.items(): args += ['--' + a, str(v)]
        start(args, os.path.join(OUT, 'natbox-%d.out' % h))
    time.sleep(1.0)
    holders = [Node(i, r, True) for i, r in enumerate(PLAN)]; head = Node(len(PLAN), HEAD_REGION, False); time.sleep(1.0)
    k16 = lambda n: n.dev[:16]
    rq = lambda op, model=MODEL: ctl(head.ctl, 'dir region %s %s 0 9' % (op, model)).strip()
    try:
        t = wait(lambda: all(n.mapped() and n.published() for n in holders), 60)
        check('RG0 six holders mapped and published <= 60 s', t is not None, '(after %s s)' % t)
        if t is None: return
        n_ann = sum(announce(n.mapped()[0], n.mapped()[1], n.region) for n in holders)
        print('       (the stand-in announced %d doors at their regions\' points)' % n_ann, flush=True)
        print('       head: dir want -> %s' % ctl(head.ctl, 'dir want %s 0 9' % MODEL).strip(), flush=True)
        ts = wait(lambda: head.search() in ('idle', 'entered', 'backoff'), 60)
        print('       (the head\'s own search: %s after %s s)' % (head.search() or '?', ts), flush=True)
        # RG3a: before any step
        st0 = rq('status'); cut = ctl(head.ctl, 'dir region next %s 0' % MODEL).strip(); up = rq('next', MODEL.upper()); nw = rq('next', OTHER)
        check('RG3a status before a step; bad for a cut line, an upper-case model, a block not wanted', st0.startswith('REGION step=0 regions=- state=idle')
              and cut.startswith('bad:') and up.startswith('bad:') and nw == 'bad: the block is not wanted (dir want first)', '(%s | %s | %s | %s)' % (st0[:40], cut, up, nw))
        # RG1 and RG3b
        a1 = rq('next'); a1b = rq('next')
        check('RG3b a second next while step 1 searches: busy', a1b == 'busy: step 1 of this block is still searching', '(%s)' % a1b)
        t1 = wait(lambda: ' state=done ' in rq('status'), 45) if a1 == 'ok step 1 regions 12,14' else None
        f1 = head.found(1); want1 = {k16(holders[2]), k16(holders[3])}
        c1 = wait(lambda: all(head.has(holders[j].dev) for j in (2, 3)), 3) if t1 is not None else None
        check('RG1 step 1 (12,14): done <= 45 s, found exactly H3 and H4, both .card <= 3 s', a1 == 'ok step 1 regions 12,14' and t1 is not None and set(f1) == want1 and c1 is not None,
              '(%s; done after %s s; found %s; status %s)' % (a1, t1, f1, rq('status')[:200]))
        # RG2
        a2 = rq('next'); t2 = wait(lambda: ' state=done ' in rq('status'), 45) if a2 == 'ok step 2 regions 11,15' else None; f2 = head.found(2)
        a3 = rq('next'); t3 = wait(lambda: ' state=done ' in rq('status'), 45) if a3 == 'ok step 3 regions 10,16' else None; f3 = head.found(3); want3 = {k16(holders[4]), k16(holders[5])}
        c3 = wait(lambda: all(head.has(holders[j].dev) for j in (4, 5)), 3) if t3 is not None else None
        a4 = rq('next'); t4 = wait(lambda: ' state=done ' in rq('status'), 45) if a4 == 'ok step 4 regions 9,17' else None
        a5 = rq('next')
        check('RG2 steps 2 (11,15: none found), 3 (10,16: H5 and H6, their .card), 4 (9,17); a fifth: none', t2 is not None and not f2 and t3 is not None and set(f3) == want3 and c3 is not None
              and t4 is not None and a5 == 'none: every step searched (4)', '(%s after %s s, found %s / %s after %s s, found %s / %s after %s s / %s)' % (a2, t2, f2, a3, t3, f3, a4, t4, a5))
        # RG4
        taken = head.taken(); full = {n.dev[:16]: n.dev for n in holders}; tk = [full[k] for k in taken if k in full]
        a6 = rq('drop'); m = re.match(r'^ok (\d+) kept (\d+)$', a6); N, K = (int(m.group(1)), int(m.group(2))) if m else (-1, -1)
        tg = wait(lambda: sum(1 for k in tk if head.gone(k)) == N - K and sum(1 for k in tk if head.has(k)) == K, 2) if m else None
        st1 = rq('status')
        check('RG4 drop: ok N kept K, N the taken keys, N - K .gone <= 2 s, K kept; then step 0', m is not None and N == len(tk) and tg is not None and st1.startswith('REGION step=0'),
              '(%s; taken %d; gone after %s s; %s)' % (a6, len(tk), tg, st1[:60]))
    finally:
        for p in procs:
            try: p.kill()
            except Exception: pass
        time.sleep(1.0)

for run in range(1, A.runs + 1):
    print('== run %d of %d' % (run, A.runs), flush=True); one_run(run)
k = sum(RES); print('== %d of %d checks pass (%s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
