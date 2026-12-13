# The dial-back's real-process test (docs\directory-spec.md 13; plan 03's round 03.10): eight mt-node processes on 127.0.0.1,
# each behind its own natbox.py home, a swarm of one block formed by invitations (03.2's `dir invite`: the first way in;
# no node announces on the DHT before it is proved), every node's dial-back every 30 s (MTD_TEST_DIALBACK_S, a test switch).
#   DB1  a node behind a full-cone router (eif), its relay offer on: DIRDB verdict reachable <= 120 s, and field 14 in its
#        published card <= 10 s after that verdict
#   DB2  a node behind a port-restricted router (apdf), its offer on: verdict "not" <= 120 s; no field 14 in its card
#   DB3  a node behind a full-cone router that becomes port-restricted (its natbox restarted with apdf): reachable first
#        (<= 120 s), then field 14 gone from its published card <= 40 s after the change
#   DB4  a node whose requests name another port (MTD_TEST_DIALBACK_PORT, a test switch) where a third process listens on
#        127.0.0.1: that process gets nothing in 120 s, while 'B's are sent for that node (DIR-I24: only the asker's IP)
#   DB5  a node behind an address-restricted router (adf, mapping eim): verdict "not" <= 120 s; no field 14
#   DB6  (v9.5o, link-path-spec 20's "FULL takes the card's relay offer off too", MT-I4) DB1's node, reachable with field 14:
#        `meter test-full on` (a test switch, MTL_TEST): field 14 gone from its published card <= 15 s; `meter test-full
#        off`: back <= 15 s (NEEDS v9.5o: SKIP before; written 19 Nov, NOT RUN)
#   DB7  (round 530, directory-spec 13.7, --wit: its own frame) a lone asker n0 behind a full-cone home, its offer on, no swarm
#        neighbour (no round can ask), two open members of two networks outside every home and a port-restricted asker n1, each
#        looking relays up on one DHT and welcoming or registering with n0: DIRDB reach=yes by=strangers wit>=2 <= 60 s of the
#        members' start, field 14 in n0's published card <= 10 s after (NEEDS v9.7c: a NOTE before)
#   DB8  (round 530, --wit) n1 behind a port-restricted home, its offer on, the same members: wit=0 reach=no at DB7's moment and
#        20 s later, no field 14
#   python tools\mt-dir\test\test_dialback.py BIN [--runs 10] [--only DB1,DB3] [--card-exe ...\mt-card.exe] [--wit]
# Timing cases: DB1-DB3 ten passes count (--runs 10), never beside another timing test. A run's folders are kept (moved,
# never deleted), and since round 1005c each run's logs too (runN-files). Ports 44100-44899 (the guide's 30000-48999; no other test uses them: 36xxx and 37xxx are test_relayoffer's and the suite's).
# NOT VERIFIED: a full-cone node's 'B' must come from a member it never sent to; in a swarm of eight the members it has
# contacted grow with time (shuffles, passive checks, the self-check), and a round whose voters found no such member says
# nothing (directory-spec 13.2): DB1 then waits for a later round. The registration says so.
# (round 346, 20 Nov 2026: G.27 (w), the frame only, every case's check as it was) Every node runs --open: the four with their
# offer off exited at their start without it ("no peer in": no peer, no offer, no --open, no --card), and a member answers
# the others' dials by card only when open (link-path-spec 19), the four with an offer too. The invitations wait until every
# published card holds its field-11 address (a node's first card has none, so an invitation of it took no hint: "ok 0");
# mt-node takes 4 hints at most from one /16 (every address here is 127.0.0.H), so each node's second invitation takes none.
# An invitation's hints become contacts at the next 60 s know tick (G.27 (x)): part of DB1-DB5's 120 s. A ctl call to a node
# whose process has ended returns '' at once (a refused connect costs about 2 s here: 40 tries were 82 s).
# (round 347, 20 Nov 2026: G.27 (aa), the frame only, every case's check line as it was) Round 346's eight all held each other's
# hints and met in one mesh: every member had sent to every other, so every M refused (mt-dialback.h: M refuses an asker whose
# IP it ever sent to) and no round said anything. Now 24 voters join the eight: open members outside every home (127.0.0.11-34,
# MTL_TEST_PUBLIC, their offer off), the swarm's bulk, with the asker n0-n3 kept apart: the way in is one way (voter j invited
# with the cards of the four voters before it, n4-n7 with four voters' each, asker n0-n3 with four voters of its own, spread:
# n0 v0 v4 v8 v12 ...), no node holds a hint of a node that holds its own, and an asker's neighbours' neighbours are voters it
# never exchanged a packet with when the swarm forms. Found by reading this round, a second frame fault: on one machine a 'B'
# leaves M's unbound socket from 127.0.0.1 (the loopback's first address, whatever M's --bind), and every asker had sent to
# 127.0.0.1 (the STUN servers and the fake DHT lived there), so every 'B' would have been a void vote; the STUN servers and the
# DHT now live at 127.0.0.3, 127.0.0.4 and 127.0.0.5 (fake_dht_many.py's --host), so 127.0.0.1 is an address no asker sends
# to. The hand-over cards live 3,600 s (they lived 300 s and expired mid-run, the published card GONE). `nodes` holds the eight
# first, then the voters (DB4's 'B's counted over the whole swarm, as before over its eight). About 32 processes of mt-node.
# Found by round 347's first run of this frame (results\r347\dialback-094534, DB1 and DB2 FAIL, n0-n3 b_in 0 while 26 other
# members got 'B's): the four askers under test, their offer on, enter link-path-spec 8d's TRIAL at once and announce
# themselves as relays on the DHT; every --open member looks relays up there for its welcome (19a) and asks each one's key
# within a second of its start (v5's log: "RELAY 127.0.0.201:44400: its key" at 09:45:35), so every member had sent to every
# asker and every M refused them. The voters now look relays up on a DHT of their own (a second fake DHT at 127.0.0.6, where
# no asker announces): a world of many relays, in which these askers are not theirs. The eight keep the first DHT.
import argparse, os, re, shutil, socket, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); LINK = os.path.join(HERE, '..', '..', 'mt-link', 'test')
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--runs', type=int, default=1); ap.add_argument('--only', default='')
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', 'out', 'mt-card.exe'))
ap.add_argument('--wit', action='store_true')   # (round 530) DB7 and DB8 in their own frame instead of the swarm's
ap.add_argument('--out', default='')   # (round 530) the folder a run's folder goes in (default: beside this file, as before)
A = ap.parse_args(); BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); ONLY = set(x for x in A.only.split(',') if x)
if b'DIALBACK' not in open(BIN, 'rb').read() and b'dial-back DB' not in open(BIN, 'rb').read(): print('NOT READY: DB1-DB5 need 03.10\'s mt-node (v9.5i); %s has no dial-back' % BIN); sys.exit(3)
DHT0, NDHT, STUNP, NB, UDP0, CTL0, LISTEN = 44100, 32, 44200, 44250, 44400, 44600, 44800
HOSTS = ('127.0.0.3', '127.0.0.4', '127.0.0.5', '127.0.0.6'); VOTERS = 24; DHT1 = 44150   # (round 347, the header) the two STUN servers, the DHT and the voters' own DHT, never 127.0.0.1; the voters kept apart
KINDS = {   # natbox.py's switches (test_matrix.py's names)
    'full-cone':       dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0),
    'restricted':      dict(map='eim', filter='adf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0)}
# node: (its router, its relay offer, extra env)
PLAN = [('full-cone', '2000', {'MTL_TEST': '1'}), ('port-restricted', '2000', {}), ('full-cone', '2000', {}), ('restricted', '2000', {}),
        ('full-cone', 'off', {'MTD_TEST_DIALBACK_PORT': str(LISTEN)}), ('full-cone', 'off', {}), ('full-cone', 'off', {}), ('full-cone', 'off', {})]
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'dialback-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
procs = []; RES = []; MODEL = 'cd' * 16; BY_CTL = {}   # (round 346) a ctl port -> its Node
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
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
        time.sleep(0.25)
    return None
def fields(b):   # a card's fields (type -> bytes); {} when it is not one
    if len(b) < 70 or b[:4] != b'DNC1': return {}
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; n = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + n]; o += 3 + n
    return f
def natbox(home, kind):
    args = [sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(home), '--inside', str(NB + home - 200), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % home)]
    for a, v in KINDS[kind].items(): args += ['--' + a, str(v)]
    return start(args, os.path.join(OUT, 'natbox-%d-%s.out' % (home, kind)))

class Node:
    def __init__(s, i, home, offer, env, ip=None, tag='n', dht=None, model=None, drop=()):   # (round 347) ip: a voter's own address outside every home (MTL_TEST_PUBLIC), its folder v<j>; (round 530) dht, model, env names dropped
        s.i, s.home = i, home; s.d = os.path.join(OUT, '%s%d' % (tag, i if tag == 'n' else i - 8)); s.own = os.path.join(s.d, 'own')
        for x in (s.d, s.own): os.makedirs(x, exist_ok=True)
        s.key = os.path.join(s.d, 'device.key'); s.ctl = CTL0 + i
        r = subprocess.run([CARD, 'make', s.key, os.path.join(s.own, '0-9.card'), '8', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=3600',   # (round 347: 300 s expired mid-run)
                            'model=' + (model or MODEL), 'split=0', 'last=9', 'width=4096', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % (44850 + i)], capture_output=True, text=True)
        m = re.search(r'key ([0-9a-f]{64})', r.stdout); s.dev = m.group(1) if m else ''
        args = [BIN, '--udp', str(UDP0 + i), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '%s:%d' % (HOSTS[0], STUNP), '--stun2', '%s:%d' % (HOSTS[1], STUNP),   # (round 347: off 127.0.0.1)
                '--dht-boot', '%s:%d' % (dht if dht else (HOSTS[3], DHT1) if ip else (HOSTS[2], DHT0)), '--bind', ip if ip else '127.%d.0.2' % home, '--device-key', s.key, '--relay-offer', offer, '--dir-kind', '1', '--dir-dmin', '8',
                '--dir', s.d, '--dir-own', s.own, '--open']   # (round 346: --open, the header)
        e = {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home - 200), 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1', 'MTD_TEST_DIALBACK_S': '30'}; e.update(env)
        if ip: e.pop('MTL_NATBOX'); e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})   # (round 347) a voter: an open device outside every home
        for x in drop: e.pop(x, None)   # (round 530)
        s.p = start(args, os.path.join(OUT, '%s.out' % os.path.basename(s.d)), e); BY_CTL[s.ctl] = s
    def pub(s):
        try: return open(os.path.join(s.d, 'pub', '0-9.card'), 'rb').read()
        except OSError: return b''
    def f14(s): return 14 in fields(s.pub())
    def db(s):   # the DIRDB line's verdict
        m = re.search(r'DIRDB asker=\S+ verdict=(\S+)', ctl(s.ctl, 'dir status')); return m.group(1) if m else ''
    def b_out(s):
        m = re.search(r'b_out=(\d+)', ctl(s.ctl, 'dir status')); return int(m.group(1)) if m else 0

def invite_all(nodes):   # each node gets the others' published cards (4 an invitation): the swarm's first way in (03.2, 5.1)
    cards = [(n, n.pub()) for n in nodes]; replies = []   # (round 346: the answers kept, for the run's own line)
    for n in nodes:
        others = [c for m, c in cards if m is not n and c]
        for k in range(0, len(others), 4):
            part = others[k:k + 4]; f = os.path.join(n.d, 'invite-%d.bin' % k)
            open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); replies.append(ctl(n.ctl, 'dir invite ' + f).strip())
    return replies

def invite_apart(eight, voters):   # (round 347) one way, the askers n0-n3 kept apart (the header): voter j the four voters before it, n4-n7 and n0-n3 four voters each
    replies = []
    def inv(n, part, tag):
        f = os.path.join(n.d, 'invite-%s.bin' % tag); open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); replies.append(ctl(n.ctl, 'dir invite ' + f).strip())
    vc = [v.pub() for v in voters]
    for j in range(1, len(voters)): inv(voters[j], vc[max(0, j - 4):j], 'v')
    for k, n in enumerate(eight[4:8]): inv(n, vc[4 * k:4 * k + 4], 'n')
    for k, n in enumerate(eight[:4]): inv(n, [vc[k + 4 * q] for q in range(4)], 'a')
    return replies

def one_run(run):
    global procs
    procs = []
    for x in os.listdir(OUT):
        if x[:1] in ('n', 'v') and os.path.isdir(os.path.join(OUT, x)): shutil.move(os.path.join(OUT, x), os.path.join(OUT, 'run%d-%s' % (run - 1, x)))   # (kept, never deleted)
    if run > 1:   # (round 1005c) the run before's logs too (every node's, the boxes', the DHT's): before, the next run wrote over them
        fd = os.path.join(OUT, 'run%d-files' % (run - 1)); os.makedirs(fd, exist_ok=True)
        for x in os.listdir(OUT):
            if not x.startswith('run') and os.path.isfile(os.path.join(OUT, x)):
                try: shutil.move(os.path.join(OUT, x), os.path.join(fd, x))
                except OSError: pass
    start([sys.executable, os.path.join(HERE, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--host', HOSTS[2], '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))   # (round 347: off 127.0.0.1)
    start([sys.executable, os.path.join(HERE, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT1), '--host', HOSTS[3], '--log', os.path.join(OUT, 'dht-voters.log')], os.path.join(OUT, 'dht-voters.out'))   # (round 347: the voters' own DHT, the header)
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), HOSTS[0]], os.path.join(OUT, 'stun1.out'))
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), HOSTS[1]], os.path.join(OUT, 'stun2.out'))
    boxes = {}
    for i, (kind, offer, env) in enumerate(PLAN): boxes[i] = natbox(201 + i, kind)
    lis = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lis.bind(('127.0.0.1', LISTEN)); lis.settimeout(0.05); got_third = [0]
    time.sleep(1.0)
    nodes = [Node(i, 201 + i, offer, env) for i, (kind, offer, env) in enumerate(PLAN)]
    nodes += [Node(8 + j, 0, 'off', {}, ip='127.0.0.%d' % (11 + j), tag='v') for j in range(VOTERS)]   # (round 347) the voters, after the eight (the header)
    try:
        if wait(lambda: all(n.pub() for n in nodes), 20) is None: check('setup: every node published its card <= 20 s', False); return
        t11 = wait(lambda: all(11 in fields(n.pub()) for n in nodes), 30)   # (round 346) a node's first card has no field 11: an invitation of it takes no hint
        if t11 is None: check('setup: every node\'s published card holds its address (field 11) <= 30 s', False, '(with it: %s)' % [n.i for n in nodes if 11 in fields(n.pub())]); return
        print('       (round 346: every card with its address after %s s more; invitations, round 347 kept apart: %s)' % (t11, invite_apart(nodes[:8], nodes[8:])), flush=True)
        want = lambda c: not ONLY or c in ONLY
        def drain():
            while True:
                try: lis.recvfrom(2048); got_third[0] += 1
                except (socket.timeout, OSError): return
        t_db1 = t_db3 = None
        def poll(pred):   # (the third process's socket read while we wait)
            def p(): drain(); return pred()
            return p
        if want('DB1'):
            t = wait(poll(lambda: nodes[0].db() == 'reachable'), 120)
            t2 = wait(lambda: nodes[0].f14(), 10) if t is not None else None
            check('DB1 full-cone, offer on: reachable <= 120 s, field 14 <= 10 s after', t is not None and t2 is not None, '(verdict after %s s, field 14 %s s after)' % (t, t2))
        if want('DB2'):
            t = wait(poll(lambda: nodes[1].db() == 'not'), 120)
            check('DB2 port-restricted: not reachable <= 120 s, no field 14', t is not None and not nodes[1].f14(), '(after %s s; field 14 %s)' % (t, nodes[1].f14()))
        if want('DB5'):
            t = wait(poll(lambda: nodes[3].db() == 'not'), 120)
            check('DB5 address-restricted (adf, eim): not reachable <= 120 s, no field 14', t is not None and not nodes[3].f14(), '(after %s s; field 14 %s)' % (t, nodes[3].f14()))
        if want('DB4'):
            wait(poll(lambda: False), 30 if (want('DB1') or want('DB2') or want('DB5')) else 120)
            sent = sum(n.b_out() for n in nodes)
            check('DB4 a request naming another port: the third process got nothing, while B packets were sent', got_third[0] == 0 and sent > 0, '(third process got %d; B sent %d)' % (got_third[0], sent))
        if want('DB6') and b'FULL and field 14 MF' not in open(BIN, 'rb').read(): print('SKIP DB6: needs mt-node v9.5o (the FULL rule of field 14)')
        elif want('DB6'):   # v9.5o (MT-I4)
            t = wait(poll(lambda: nodes[0].db() == 'reachable' and nodes[0].f14()), 120)
            if t is None: check('DB6 FULL takes field 14 off, OK puts it back (MT-I4)', False, '(never reachable with field 14 first)')
            else:
                r1 = ctl(nodes[0].ctl, 'meter test-full on'); t1 = wait(poll(lambda: not nodes[0].f14()), 15)
                r2 = ctl(nodes[0].ctl, 'meter test-full off'); t2 = wait(poll(lambda: nodes[0].f14()), 15)
                check('DB6 FULL takes field 14 off <= 15 s, OK puts it back <= 15 s (MT-I4)', r1.startswith('ok') and r2.startswith('ok') and t1 is not None and t2 is not None, '(%s, gone after %s s; %s, back after %s s)' % (r1.strip(), t1, r2.strip(), t2))
        if want('DB3'):
            t = wait(poll(lambda: nodes[2].db() == 'reachable' and nodes[2].f14()), 120)
            if t is None: check('DB3 full-cone then port-restricted: field 14 gone <= 40 s after the change', False, '(never reachable first)')
            else:
                boxes[2].kill(); time.sleep(0.5); boxes[2] = natbox(203, 'port-restricted'); t0 = time.time()
                t2 = wait(poll(lambda: not nodes[2].f14()), 40)
                check('DB3 full-cone then port-restricted: field 14 gone <= 40 s after the change', t2 is not None, '(reachable after %s s; field 14 gone %s s after the change)' % (t, t2))
    finally:
        lis.close()
        for p in procs:
            try: p.kill()
            except Exception: pass
        time.sleep(1.0)

def wit_line(n):   # (round 530) the DIRDB line's 13.7 fields
    m = re.search(r'DIRDB asker=\S+ verdict=(\S+).* wit=(\d+) wit_n=(\d+) reach=(\S+) by=(\S+)', ctl(n.ctl, 'dir status'))
    return dict(verdict=m.group(1), wit=int(m.group(2)), wit_n=int(m.group(3)), reach=m.group(4), by=m.group(5)) if m else {}
def wit_run(run):   # (round 530) DB7 and DB8: two askers, no swarm, open members registering with the relays they find (the header)
    global procs
    procs = []
    for x in os.listdir(OUT):
        if x[:1] in ('n', 'v') and os.path.isdir(os.path.join(OUT, x)): shutil.move(os.path.join(OUT, x), os.path.join(OUT, 'run%d-%s' % (run - 1, x)))   # (kept, never deleted)
    if run > 1:   # (round 1005c) the run before's logs too (every node's, the boxes', the DHT's): before, the next run wrote over them
        fd = os.path.join(OUT, 'run%d-files' % (run - 1)); os.makedirs(fd, exist_ok=True)
        for x in os.listdir(OUT):
            if not x.startswith('run') and os.path.isfile(os.path.join(OUT, x)):
                try: shutil.move(os.path.join(OUT, x), os.path.join(fd, x))
                except OSError: pass
    start([sys.executable, os.path.join(HERE, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--host', HOSTS[2], '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), HOSTS[0]], os.path.join(OUT, 'stun1.out'))
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), HOSTS[1]], os.path.join(OUT, 'stun2.out'))
    natbox(201, 'full-cone'); natbox(202, 'port-restricted'); time.sleep(1.0)
    drop = ('MTD_TEST_DIALBACK_S',)   # 13.7's 30 minutes as in the release: no round can ask here, and a witness lives its full life
    a0 = Node(0, 201, '2000', {'MTL_TEST': '1'}, drop=drop); a1 = Node(1, 202, '2000', {'MTL_TEST': '1'}, drop=drop)
    try:
        if wait(lambda: a0.pub() and a1.pub(), 20) is None: check('setup: both askers published their cards <= 20 s', False); return
        if b'a stranger\'s \'J\' as a witness WJ' not in open(BIN, 'rb').read():
            print('NOTE DB7, DB8: %s is before v9.7c (no witnesses, directory-spec 13.7): the members still start, the lines are read as they are' % os.path.basename(BIN), flush=True)
        time.sleep(12.0)   # the askers' relay trial: their second STUN answer first (link-path-spec 8d, at most 10 s), then the announce
        members = [Node(8 + j, 0, 'off', {}, ip='127.0.0.%d' % (11 + j), tag='v', dht=(HOSTS[2], DHT0), model='ef' * 16, drop=drop) for j in range(2)]
        t7 = wait(lambda: (lambda w: w.get('reach') == 'yes' and w.get('by') == 'strangers' and w.get('wit', 0) >= 2)(wit_line(a0)), 60)
        w0 = wit_line(a0); t14 = wait(lambda: a0.f14(), 10) if t7 is not None else None
        check('DB7 a lone full-cone asker: reach=yes by=strangers wit>=2 <= 60 s of the members\' start, field 14 <= 10 s after', t7 is not None and t14 is not None,
              '(after %s s: %s; field 14 %s s after; the round\'s own verdict %s)' % (t7, w0, t14, w0.get('verdict')))
        w1 = wit_line(a1); wait(lambda: False, 20); w1b = wit_line(a1)
        check('DB8 a port-restricted asker: wit=0 reach=no then and 20 s later, no field 14', w1.get('wit') == 0 and w1.get('reach') == 'no' and w1b.get('wit') == 0 and w1b.get('reach') == 'no' and not a1.f14(),
              '(%s; 20 s later %s; field 14 %s)' % (w1, w1b, a1.f14()))
    finally:
        for p in procs:
            try: p.kill()
            except Exception: pass
        time.sleep(1.0)

for run in range(1, A.runs + 1):
    print('== run %d of %d' % (run, A.runs), flush=True); (wit_run if A.wit else one_run)(run)
k = sum(RES); print('== %d of %d checks pass (%s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
