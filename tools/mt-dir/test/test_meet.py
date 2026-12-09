# Finding a swarm through the DHT with real mt-node processes (docs\directory-spec.md 5 and 5.1; plan 03's round 03.5; tests owed
# T50, written 27 Nov 2026 in round 441 by the mt-node lane's helper; NOT the emulator's: the real code, the real wire).
# The frame: fake_dht_many.py with 200 honest nodes and 30 'near' ids ground onto meeting point 1 of the block (round 198's
# attack: they answer every lookup with themselves, hide every stored peer and drop announcements); a holder H of block 0-9 of
# model 7e.. (an open node on 127.0.0.1, MTL_TEST_PUBLIC; reachable by the test switch MTD_TEST_REACHABLE with MTL_TEST, so it
# announces: 5.1's announce rule), its hand-over card made by mt-card; a head G behind its own full-cone home (natbox.py, home 230,
# with --dump: every packet it carries, both ways, kept for M4), no cache, no invitation, no link partner, `dir want` 0-9.
#   M1 H's card reaches G through the DHT and the sealed Q: G's --dir-cards holds H's .card <= 15 s after the want
#   M2 a 600-byte packet shaped as a Q (a one-time key's first byte, the rest random) sent to H's first socket gets no answer
#      within 3 s (5.1: a Q is exactly 1,200 bytes)
#   M3 the 'near' ids are never asked by G: the fake DHT's log has no get_peers from G's public address to a hostile port
#      after G's first query to any of them (they come to G in other nodes' answers: the density check must keep G from asking)
#      (round 443: only queries for the block's eight meeting points of the day count, by the log's ih=; the near ids sit on
#      point 1, so a get_peers of point 1 to them is the miss) (round 444: point 1's alone is counted: at the other points the near
#      ids sit no closer than honest ones and are asked as any node)
#   M4 nothing G's home carried (natbox's dump, both ways, the whole run) holds the model's 16 bytes nor any 16 bytes of H's
#      published card (the Q and its answer sealed: DIR-I14's privacy; the meeting points are BLAKE2b of the block, not it)
#      (round 443: the Q and its answer, as the plan's M4 says: the dump's 1,200-byte packets and those of 32 + the card + 16
#      bytes; H's relay key answer, MTR3k | its link key, carries the card's field 2 by design, 8d: counted, information)
#      (round 444: every packet but those relay key answers: an answer carries the card of its moment, so a size does not find it)
#   M5 a second holder K behind a port-restricted home (natbox, home 231, apdf), not reachable (no test switch), never
#      announces: no announce_peer from K's public address in the fake DHT's log over the run (round 443: of a meeting point:
#      its relay name's announce in its TRIAL, 8d, is another name)
#   M6 WHO to a link partner (5.1, WH1's real-process twin): a head W and a holder P as link partners (keys, --peers, --seek as
#      test_owner's OW0), no DHT for them: W's `dir want` 0-9 gets P's card (W's DIRSWARM who= cards above 0) <= 1 s
#   M7   (round 531, directory-spec 10.15, DIR-I81, DIR-I82; mt-node v9.7d) M6's frame, P's seek allowing its card's port 45462 where
#        an echo listens, W listening (its own map 45464=45463): P's card in W's view and its .route through W's partner session
#        (four tokens) <= 3 s, no dial (W's log has no view dial of P's card: no `DIAL ..: device <P>, .., with maps` and no
#        `DIR: the dial of <P's card>:`; the swarm core's own short contact, refused for a partner, is not the view's: tests owed
#        239), an echo through the route whole; `drop lab` on W:
#        the .route renamed .route.gone <= 2 s
#   M7b  (round 531) W's seek exposes instead (allow 45465; P listens with a map): P's card in W's view, no .route in 10 s, W's
#        log saying "only exposes" once (a NOTE on a binary before v9.7d: its routes are none in both)
#   python tools\mt-dir\test\test_meet.py BIN [--card ...\mt-card.exe] [--out DIR] [--passes 1] [--only M1,M6,M7]
# M1 and M6 are timing cases: --passes 10 counts. Ports: the fake DHT 47600-47829 (honest 47600-47799, near 47800-47829),
# the nodes 45400-45599, natbox inside 45480-45481 (no other test uses them, 27 Nov). The key files are the test's own throwaway
# keys in its folder: never printed (sizes only).
import argparse, hashlib, os, re, socket, struct, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE))); LINK = os.path.join(ROOT, 'tools', 'mt-link', 'test')
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--card', default=os.path.join(ROOT, 'tools', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--out', default=''); ap.add_argument('--passes', type=int, default=1); ap.add_argument('--only', default='')
A = ap.parse_args(); BIN, CARD = os.path.abspath(A.bin), os.path.abspath(A.card); ONLY = set(x for x in A.only.split(',') if x)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'meet-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
MODEL = '7e' * 16; DHT0, NDHT, NNEAR = 47600, 200, 30; UDP0, CTL0 = 45400, 45500; NB = 45480
RES = []; procs = []
def want(c): return not ONLY or c in ONLY
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, log, env=None, cwd=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(log, 'w'), stderr=subprocess.STDOUT, env=e, cwd=cwd or OUT); procs.append(p); return p
def ctl(port, line):
    t_end = time.time() + 10.0
    while time.time() < t_end:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def wait(pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(): return round(time.time() - t0, 2)
        time.sleep(0.05)
    return None
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True)
def keys(f):
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def region():   # mt-node's 03.5 rule: 13 + floor(the standard UTC offset in minutes / 60)
    return 13 + (-time.timezone // 60) // 60
def meet_key(day, i):   # dir-meet.h's meet_key: BLAKE2b-256("DNILE-MEET1" | model | first | last | region | day | i)[:20]
    m = b'DNILE-MEET1' + bytes.fromhex(MODEL) + struct.pack('<HHHI', 0, 9, region(), day) + bytes([i]); return hashlib.blake2b(m, digest_size=32).digest()[:20]
def holder_card(tag, keyfile, own, port):
    card('make', keyfile, os.path.join(own, '0-9.card'), 0, 'model=' + MODEL, 'split=0', 'last=9', 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % port, 'version=95', 'seq=%d' % int(time.time() * 1000))
BASE = ['--stun', 'none', '--dir-kind', '1', '--dir-dmin', '0']
ENV0 = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'}

def dht_lines():
    try: return open(os.path.join(OUT, 'dht.log'), encoding='utf-8', errors='replace').read().splitlines()
    except OSError: return []
def frame(run):   # M1-M5 in one world
    sub = os.path.join(OUT, 'p%d' % run); os.makedirs(sub, exist_ok=True)
    day = int(time.time() // 86400); near = meet_key(day, 1).hex()
    start([sys.executable, os.path.join(HERE, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--near', '%s:%d' % (near, NNEAR), '--seed', str(run), '--log', os.path.join(OUT, 'dht.log')], os.path.join(sub, 'dht.out'))
    dump = os.path.join(sub, 'home230.dump')
    start([sys.executable, os.path.join(LINK, 'natbox.py'), '--home', '230', '--inside', str(NB), '--life', '120', '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--q133', '0', '--openers', '0', '--dump', dump, '--log', os.path.join(sub, 'natbox-230.log')], os.path.join(sub, 'natbox-230.out'))
    start([sys.executable, os.path.join(LINK, 'natbox.py'), '--home', '231', '--inside', str(NB + 1), '--life', '120', '--map', 'eim', '--filter', 'apdf', '--hairpin', '1', '--pp', '1', '--q133', '0', '--openers', '0', '--log', os.path.join(sub, 'natbox-231.log')], os.path.join(sub, 'natbox-231.out'))
    time.sleep(1.5)
    boot = ['--dht-boot', '127.0.0.1:%d' % DHT0]
    # H: the reachable holder
    hk, hown, hd = os.path.join(sub, 'h.key'), os.path.join(sub, 'h-own'), os.path.join(sub, 'h-dir'); os.makedirs(hown, exist_ok=True); card('proof', hk, 0)
    holder_card('h', hk, hown, 45450)
    start([BIN, '--udp', str(UDP0), '--ctl', '127.0.0.1:%d' % CTL0, '--device-key', hk, '--dir', hd, '--dir-own', hown, '--open'] + BASE + boot, os.path.join(sub, 'h.out'), dict(ENV0, MTL_TEST='1', MTD_TEST_REACHABLE='1'))
    # K: an unreachable holder behind a port-restricted home
    kk, kown, kd = os.path.join(sub, 'k.key'), os.path.join(sub, 'k-own'), os.path.join(sub, 'k-dir'); os.makedirs(kown, exist_ok=True); card('proof', kk, 0)
    holder_card('k', kk, kown, 45451)
    start([BIN, '--udp', str(UDP0 + 1), '--ctl', '127.0.0.1:%d' % (CTL0 + 1), '--device-key', kk, '--dir', kd, '--dir-own', kown, '--open', '--bind', '127.231.0.2'] + BASE + boot, os.path.join(sub, 'k.out'),
          {'MTL_NATBOX': '127.0.0.1:%d' % (NB + 1), 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'})
    hdev = keys(hk)[0]; pub = os.path.join(hd, 'pub', '0-9.card')
    t_pub = wait(lambda: os.path.exists(pub), 20)
    t_ann = wait(lambda: any(' announce_peer from 127.0.0.1:%d' % UDP0 in l for l in dht_lines()), 40)   # (the holder announced: 5.1's rule with the switch)
    print('       (pass %d: H published after %s s, announced after %s s more; the near point %s..)' % (run, t_pub, t_ann, near[:8]), flush=True)
    # G: the head behind home 230
    gk = os.path.join(sub, 'g.key'); card('proof', gk, 0); gc = os.path.join(sub, 'g.card'); card('make', gk, gc, 0, 'link=' + keys(gk)[1])
    gd, gcards = os.path.join(sub, 'g-dir'), os.path.join(sub, 'g-cards')
    start([BIN, '--udp', str(UDP0 + 2), '--ctl', '127.0.0.1:%d' % (CTL0 + 2), '--device-key', gk, '--dir', gd, '--dir-cards', gcards, '--card', gc, '--bind', '127.230.0.2'] + BASE + boot, os.path.join(sub, 'g.out'),
          {'MTL_NATBOX': '127.0.0.1:%d' % NB, 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'})
    time.sleep(1.0); t_w = time.time(); r = ctl(CTL0 + 2, 'dir want %s 0 9' % MODEL)
    hc = os.path.join(gcards, '%s-0-9.card' % hdev)
    t1 = wait(lambda: os.path.exists(hc), 15) if t_pub is not None else None
    if want('M1'): check('M1 pass %d: H\'s card reaches G through the DHT and the sealed Q: G\'s --dir-cards holds it <= 15 s after the want' % run, t1 is not None, '(want %s; after %s s; H announced %s)' % (r.strip(), t1, t_ann is not None))
    if want('M2'):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(3.0)
        q = bytes([0x41]) + os.urandom(599); s.sendto(q, ('127.0.0.1', UDP0)); got = None
        try: got, _ = s.recvfrom(4096)
        except socket.timeout: pass
        s.close(); check('M2 pass %d: a 600-byte Q gets no answer within 3 s' % run, got is None, '(%s)' % ('none' if got is None else '%d bytes back' % len(got)))
    time.sleep(3.0)
    L = dht_lines(); hostile = set(DHT0 + NDHT + j for j in range(NNEAR))
    gpub = '127.0.0.230:'; kpub = '127.0.0.231:'
    pts = set(meet_key(d, i).hex() for d in (day - 1, day, day + 1) for i in range(1, 9))   # (round 443: the block's meeting points, around midnight too)
    pt1 = set(meet_key(d, 1).hex() for d in (day - 1, day, day + 1))   # (round 444: the point the near ids are ground onto)
    def parse(l):
        m = re.match(r'^([0-9.]+) (\d+) (\S+) from ([0-9.]+):(\d+)', l); ih = re.search(r' ih=([0-9a-f]*)$', l)
        return (float(m.group(1)), int(m.group(2)), m.group(3), m.group(4) + ':' + m.group(5), ih.group(1) if ih else '') if m else None
    P = [x for x in (parse(l) for l in L) if x]
    g_hostile = [x for x in P if x[3].startswith(gpub) and x[1] in hostile and x[2] == 'get_peers' and x[4] in pt1]   # (round 443: of a meeting point; round 444: of point 1, the attacked one)
    g_other = [x for x in P if x[3].startswith(gpub) and x[1] in hostile and x[2] == 'get_peers' and x[4] in pts and x[4] not in pt1]
    g_all = [x for x in P if x[3].startswith(gpub)]
    g_pts = [x for x in g_all if x[2] == 'get_peers' and x[4] in pts]
    if want('M3'): check('M3 pass %d: the near ids never asked by G for the point they are ground onto (point 1)' % run, bool(g_pts) and not g_hostile, '(%d queries from G, %d get_peers of the meeting points, %d of point 1 to the %d near ids; %d of the other points to them, information)' % (len(g_all), len(g_pts), len(g_hostile), NNEAR, len(g_other)))
    if want('M4'):
        try: blob = open(dump, 'rb').read()
        except OSError: blob = b''
        pk = open(pub, 'rb').read() if os.path.exists(pub) else b''
        wins = set(pk[i:i + 16] for i in range(0, max(0, len(pk) - 15)))
        pkts = []; o = 0   # (round 443: the dump's packets, each after its 2-byte length)
        while o + 2 <= len(blob): n = struct.unpack_from('!H', blob, o)[0]; pkts.append(blob[o + 2:o + 2 + n]); o += 2 + n
        qa = [x for x in pkts if x[:5] != b'MTR3k']; mtr = sum(1 for x in pkts if x[:5] == b'MTR3k')   # (round 444: every packet but the relay key answers)
        leak_model = any(bytes.fromhex(MODEL) in x for x in qa)
        leak_card = [j for j, x in enumerate(qa) if any(x[i:i + 16] in wins for i in range(0, max(0, len(x) - 15)))][:3]
        check('M4 pass %d: nothing G\'s home carried but H\'s relay key answers holds the model\'s 16 bytes or any 16 bytes of H\'s card' % run, bool(blob) and bool(pk) and bool(qa) and not leak_model and not leak_card and any(len(x) == 1200 for x in qa),
              '(%d packets carried, %d read, %d Qs among them; the model %s; card windows in %s; H\'s relay key answers %d, by design)' % (len(pkts), len(qa), sum(1 for x in qa if len(x) == 1200), 'found' if leak_model else 'absent', leak_card or 'none', mtr))
    if want('M5'):
        k_ann = [x for x in P if x[3].startswith(kpub) and x[2] == 'announce_peer' and x[4] in pts]; k_any = [x for x in P if x[3].startswith(kpub)]   # (round 443: of a meeting point)
        k_other = [x for x in P if x[3].startswith(kpub) and x[2] == 'announce_peer' and x[4] not in pts]
        check('M5 pass %d: K (port-restricted, not reachable) never announces at a meeting point' % run, bool(k_any) and not k_ann, '(%d queries from K, %d announce_peer at a meeting point, %d of other names)' % (len(k_any), len(k_ann), len(k_other)))
    for p in procs:
        try: p.kill()
        except Exception: pass
    for p in procs:
        try: p.wait(5)
        except Exception: pass
    procs.clear(); time.sleep(1.0)
    try: os.replace(os.path.join(OUT, 'dht.log'), os.path.join(sub, 'dht.log'))
    except OSError: pass

def m6(run):   # WHO to a link partner (no DHT)
    sub = os.path.join(OUT, 'w%d' % run); os.makedirs(sub, exist_ok=True)
    pk_, wk = os.path.join(sub, 'p.key'), os.path.join(sub, 'w.key'); card('proof', pk_, 0); card('proof', wk, 0)
    pown, pd, wd, wcards = os.path.join(sub, 'p-own'), os.path.join(sub, 'p-dir'), os.path.join(sub, 'w-dir'), os.path.join(sub, 'w-cards'); os.makedirs(pown, exist_ok=True)
    holder_card('p', pk_, pown, 45452)
    _, lp = keys(pk_); _, lw = keys(wk)
    open(os.path.join(sub, 'peers-p'), 'w').write('w %s\n' % lw); open(os.path.join(sub, 'peers-w'), 'w').write('p %s\n' % lp)
    start([BIN, '--udp', str(UDP0 + 10), '--ctl', '127.0.0.1:%d' % (CTL0 + 10), '--device-key', pk_, '--peers', os.path.join(sub, 'peers-p'), '--seek', 'lab p w allow 45453', '--dir', pd, '--dir-own', pown, '--open', '--dht-boot', 'off'] + BASE,
          os.path.join(sub, 'p.out'), ENV0)
    start([BIN, '--udp', str(UDP0 + 11), '--ctl', '127.0.0.1:%d' % (CTL0 + 11), '--device-key', wk, '--peers', os.path.join(sub, 'peers-w'), '--seek', 'lab w p map 127.0.0.1:45454=45453', '--dir', wd, '--dir-cards', wcards, '--dht-boot', 'off'] + BASE,
          os.path.join(sub, 'w.out'), ENV0)
    time.sleep(1.0); ctl(CTL0 + 10, 'hint lab 127.0.0.1:%d' % (UDP0 + 11)); ctl(CTL0 + 11, 'hint lab 127.0.0.1:%d' % (UDP0 + 10))
    upw = lambda: any(l.startswith('SESSION lab ') and ': up |' in l for l in ctl(CTL0 + 11, 'status').splitlines())
    t_up = wait(upw, 20); pub_ok = wait(lambda: os.path.exists(os.path.join(pd, 'pub', '0-9.card')), 15)
    def who_cards():
        m = re.search(r'^DIRSWARM .*\bwho=(\d+)/(\d+)/(\d+)', ctl(CTL0 + 11, 'dir status'), re.M); return int(m.group(2)) if m else 0
    t6 = None
    if t_up is not None and pub_ok is not None:
        time.sleep(1.0); ctl(CTL0 + 11, 'dir want %s 0 9' % MODEL); t6 = wait(lambda: who_cards() > 0, 1.0)
        if t6 is None: t6l = wait(lambda: who_cards() > 0, 9.0); print('       (M6 pass %d: who cards after %s s more)' % (run, t6l), flush=True)
    check('M6 pass %d: WHO to a link partner returns a card of the block <= 1 s after the want' % run, t6 is not None, '(partners up after %s s; P published after %s s; W\'s who cards after %s s)' % (t_up, pub_ok, t6))
    for p in procs:
        try: p.kill()
        except Exception: pass
    for p in procs:
        try: p.wait(5)
        except Exception: pass
    procs.clear(); time.sleep(1.0)

def echo_srv(port):   # (round 531) an echo standing for P's block server
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
    def run():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    c.sendall(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start(); return srv
def echo_via(ip, port):
    try:
        c = socket.create_connection((ip, port), timeout=10); want_b = b'meet-partner-route' * 100; c.sendall(want_b); got = b''; c.settimeout(10)
        while len(got) < len(want_b):
            d = c.recv(65536)
            if not d: break
            got += d
        c.close(); return got == want_b
    except Exception: return False
def m7(run, expose):   # (round 531) a link partner's route through its partner session (10.15); expose: W's side only exposes (M7b)
    tag = 'M7b' if expose else 'M7'; sub = os.path.join(OUT, '%s-%d' % (tag.lower(), run)); os.makedirs(sub, exist_ok=True)
    pk_, wk = os.path.join(sub, 'p.key'), os.path.join(sub, 'w.key'); card('proof', pk_, 0); card('proof', wk, 0)
    pown, pd, wd, wcards = os.path.join(sub, 'p-own'), os.path.join(sub, 'p-dir'), os.path.join(sub, 'w-dir'), os.path.join(sub, 'w-cards'); os.makedirs(pown, exist_ok=True)
    cport = 45467 if expose else 45462; holder_card('p', pk_, pown, cport)
    dp, lp = keys(pk_); _, lw = keys(wk)
    open(os.path.join(sub, 'peers-p'), 'w').write('w %s\n' % lw); open(os.path.join(sub, 'peers-w'), 'w').write('p %s\n' % lp)
    pseek = 'lab p w map 127.0.0.1:45466=45465' if expose else 'lab p w allow %d' % cport
    wseek = 'lab w p allow 45465' if expose else 'lab w p map 127.0.0.1:45464=45463'
    srv = echo_srv(cport)
    start([BIN, '--udp', str(UDP0 + 12), '--ctl', '127.0.0.1:%d' % (CTL0 + 12), '--device-key', pk_, '--peers', os.path.join(sub, 'peers-p'), '--seek', pseek, '--dir', pd, '--dir-own', pown, '--open', '--dht-boot', 'off'] + BASE,
          os.path.join(sub, 'p.out'), ENV0)
    start([BIN, '--udp', str(UDP0 + 13), '--ctl', '127.0.0.1:%d' % (CTL0 + 13), '--device-key', wk, '--peers', os.path.join(sub, 'peers-w'), '--seek', wseek, '--dir', wd, '--dir-cards', wcards, '--dht-boot', 'off'] + BASE,
          os.path.join(sub, 'w.out'), dict(ENV0, MTL_TEST='1'))   # (r531-tests2: MTL_TEST for `dir feed`, 10.3's test switch)
    time.sleep(1.0); ctl(CTL0 + 12, 'hint lab 127.0.0.1:%d' % (UDP0 + 13)); ctl(CTL0 + 13, 'hint lab 127.0.0.1:%d' % (UDP0 + 12))
    upw = lambda: any(l.startswith('SESSION lab ') and ': up |' in l for l in ctl(CTL0 + 13, 'status').splitlines())
    t_up = wait(upw, 20); pub_ok = wait(lambda: os.path.exists(os.path.join(pd, 'pub', '0-9.card')), 15)
    name = '%s-0-9' % dp; cf, rf = os.path.join(wcards, name + '.card'), os.path.join(wcards, name + '.route')
    def wlog():
        try: return open(os.path.join(sub, 'w.out'), encoding='utf-8', errors='replace').read()
        except OSError: return ''
    def route():
        try: return open(rf).read().split()
        except OSError: return []
    if t_up is None or pub_ok is None: check('%s pass %d: setup (partners up <= 20 s, P published <= 15 s)' % (tag, run), False, '(up after %s s, published after %s s)' % (t_up, pub_ok))
    else:
        time.sleep(1.0); ctl(CTL0 + 13, 'dir want %s 0 9' % MODEL); fed = ctl(CTL0 + 13, 'dir feed %s' % os.path.join(pd, 'pub', '0-9.card')).strip()   # (r531-tests2: the card into W's view by 10.3's test switch)
        t_card = wait(lambda: os.path.exists(cf), 10)
        if t_card is None: print('       (%s pass %d: dir feed answered %r)' % (tag, run, fed), flush=True)
        old = b'a link partner\'s route PR' not in open(BIN, 'rb').read()
        if not expose:
            t_r = wait(lambda: len(route()) == 4, 3.0) if t_card is not None else None; r = route()
            ech = len(r) == 4 and echo_via(r[0], int(r[1]))
            if old: print('NOTE M7 pass %d: %s is before v9.7d (10.15): the card %s, no route expected (got %s)' % (run, os.path.basename(BIN), 'in' if t_card is not None else 'not in', r), flush=True)
            # (tests owed 239: hold B2 read "a partner already" anywhere in W's log, and the swarm core's own short contact to P says it;
            # the view's dial alone counts: its start `DIAL <session>: device <P's 8 bytes>, link key .., with maps` or its answer
            # `DIR: the dial of <P's card>:`, mt-node's dc_dial_go and dir_dial_done)
            dials = [l for l in wlog().splitlines() if re.search(r'DIAL \S+: device %s, link key [0-9a-f]+, with maps' % dp[:16], l) or ('DIR: the dial of %s:' % name) in l]
            check('M7 pass %d: a partner\'s card gets a .route through the partner session <= 3 s, no dial, an echo through it' % run, t_card is not None and t_r is not None and ech and not dials,
                  '(card after %s s; route %s after %s s more; echo %s; the view\'s dial lines %d%s)' % (t_card, r, t_r, ech, len(dials), (': ' + dials[0][:160]) if dials else ''))
            if b'E.17 (d)' in open(BIN, 'rb').read():   # M7c (round 962, mt-node v9.8u; open item E.17 (d)): the swarm core's own datagrams to the link partner go over its session; before, each was dialled as a short contact and refused
                time.sleep(8.0); sc = [l for l in wlog().splitlines() if ('DIR: a short contact to %s' % dp[:16]) in l]
                check('M7c pass %d: no short contact to the link partner is dialled or refused in 8 s (its datagrams go over the partner session)' % run, t_card is not None and not sc, '(lines %d%s)' % (len(sc), (': ' + sc[0][:160]) if sc else ''))
            else: print('NOTE M7c pass %d: %s is before v9.8u: the short contact to a partner is expected there, not judged' % (run, os.path.basename(BIN)), flush=True)
            dr = ctl(CTL0 + 13, 'drop lab').strip(); t_g = wait(lambda: os.path.exists(rf + '.gone') and not os.path.exists(rf), 2.0) if t_r is not None else None
            check('M7 pass %d: the partner dropped: its .route renamed .route.gone <= 2 s (DIR-I82)' % run, t_g is not None, '(drop: %s; after %s s)' % (dr, t_g))
        else:
            t_r = wait(lambda: os.path.exists(rf), 10.0); n_said = wlog().count('only exposes here')
            if old: print('NOTE M7b pass %d: %s is before v9.7d (10.15): no route, nothing said expected' % (run, os.path.basename(BIN)), flush=True)
            check('M7b pass %d: W only exposes: the card in its view, no .route in 10 s, "only exposes" said once' % run, t_card is not None and t_r is None and (n_said == 1 or old),
                  '(card after %s s; a .route %s; said %d times)' % (t_card, 'none' if t_r is None else 'after %s s' % t_r, n_said))
    try: srv.close()
    except Exception: pass
    for p in procs:
        try: p.kill()
        except Exception: pass
    for p in procs:
        try: p.wait(5)
        except Exception: pass
    procs.clear(); time.sleep(1.0)

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_meet: %s or %s missing' % (BIN, CARD))
try:
    for run in range(1, A.passes + 1):
        if any(want(c) for c in ('M1', 'M2', 'M3', 'M4', 'M5')): frame(run)
        if want('M6'): m6(run)
        if want('M7'): m7(run, False)   # (round 531)
        if want('M7b'): m7(run, True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(RES); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
