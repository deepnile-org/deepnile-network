# The directory's real-process test (docs\directory-spec.md 11.4; plan 03's 03.4): the glue and the wire that the
# emulator (dir-emu.exe) does not cover. Eight mt-node processes on 127.0.0.1, two behind each of natbox.py's four kinds
# of router, the fake DHT of many nodes (fake_dht_many.py), the mt-block-free parts only: each node's own card is fed as
# a file (03.2's --dir-own), and each node is also a head of the block (03.2's --dir-cards and `dir want`).
#   N1  all eight form one swarm: every node's --dir-cards folder holds the seven others' .card and .route <= 20 s
#   N2  one node killed: its two files renamed .gone at every other node <= 30 s
#   N3  a goodbye by `quit`: .gone <= 2 s
#   N3q (round 969; directory-spec 13.8, DQ-I1, DQ-I3; mt-node v9.8w or newer; only by --only N3q; WRITTEN, NOT RUN) node 6 of
#       N1-N3's frame runs with --dir-quiet: quiet=1 on its DIR line and on no other, an active view of 1 or 2 over ten seconds,
#       its card and route at every other node and the seven others' at it <= 120 s. Round 974 made the case judge "no
#       announce" (DQ-I3) in two more check lines of the same --only N3q:
#   N3q-a (round 974) in N1-N3's frame the quiet node announced at no meeting point: its DIRSWARM line says announced=0 and
#       thin=0, and the fake DHT's log holds no announce_peer of one of block 0-9's meeting points (its region's 8 and region
#       0's 8, of the day before, the day and the day after) from its home's public address, while its home did ask the DHT
#       something. Nobody is reachable in that frame, so none of the eight announces there: alone this half proves little, and
#       its line says how many announces of the other seven it saw.
#   N3q-b (round 974) a frame of its own, after N1-N3's nodes are gone: two open holders of block 0-9 of model e9.. on 127.0.0.1
#       (as test_meet.py's H: MTL_TEST_PUBLIC, MTL_FIXED_PORT, reachable by the test switch MTD_TEST_REACHABLE with MTL_TEST;
#       --relay-offer off), F a full member and Q with --dir-quiet, started together. F announces at a meeting point <= 60 s
#       (the control: this frame lets a reachable holder announce). From the start until 30 s after F's first announce Q sends
#       no announce_peer of a meeting point (the fake DHT's log, by its port), its DIRSWARM line says announced=0 thin=0, its
#       DIR line quiet=1 and F's quiet=0, while Q published its card and asked the DHT something. NOT JUDGED, named: a quiet
#       member whose dial-back verdict says REACHABLE (13.2). The core has a second way to announce there (dir-proto.h's
#       meet_tick: a dial-back that says reachable) which the test switch does not take; judging it needs a third device that
#       dials back (test_dialback.py's frame). Neither half judges the announces a relay makes under the relays' name (8d):
#       another name, and a quiet node holds no offer (DQ-I4). Ports: 34380-34381, ctl 34680-34681; hand-over doors
#       34182-34183 (never bound).
# (round 345, 20 Nov 2026: directory-spec 10.8 and DIR-I56, DIR-I59, mt-node v9.5y; G.27 (p); tests owed 110) dir.cache
# across a restart, in a frame of its own run after N1-N3: seven nodes m0-m6 of another block (model c4..), each behind its
# own full-cone home, a member only (no `dir want`); their way in an invitation each (10.3's `dir invite`, as
# test_dialback.py: none of them is reachable, so none announces on the DHT, M1). m0 is the member under test (X); every
# hint's address is 127.0.0.H, one /16, so its cache holds 4 lines at most. m1-m6 start first; X 30 s later, with no
# invitation and no cache; once every card holds its field-11 address (the STUN-mapped one: a node's first card has none,
# so an invitation of it takes no hint), m1-m6 are invited with X's card first and three others'. A node gives its hints
# as contacts at its 60 s `know` tick, so the swarm forms at m1-m6's (about 60 s), X's writer 30 s later (about 90 s).
#   N4  the writer: X's dir.cache made 57-66 s after its first held core, exactly the first four of its six in the order of
#       BLAKE2b("DNILE-CACHE1" | X | key) (the fifth and sixth out by the 4-a-network cap), every line 10.8's (a member's
#       key, its hint card in D\hints\ of block 0-9, the card's first field-11 address, its field 14 as the flag, reachable
#       ones first, 4 a network); after the member first in X's order (Q) said goodbye, X's `quit` writes exactly the next
#       four in the order of BLAKE2b("DNILE-CACHE1" | X | key): Q (LEFT) out, the sixth out by the 4-a-network cap (DIR-I56);
#       then X restarted on that folder: its core's first lone fan holds the four as contacts at once (carded=1: three JOINs,
#       its card to the fourth) before any search (who=0/0/0, lookups=0, entries=0), its first neighbour one of them (DIR-I59)
#   N4b a damaged cache: six lines that do not read, a good one ending in CRLF, a hint whose card is of another block, one
#       whose card is 31 days old and 60 good ones with no card (66 good in all): restarted, the log says once "8 line(s)
#       that do not read skipped, 64 hint(s) kept", dir.cache.bad holds the damaged bytes (over an older one), dir.cache the
#       64 kept written back; the contacts are the four of its block with a fresh card only (carded=1), no search; at the
#       next `quit` the swarm's four first, then the older hints in their order, 64 lines at most
#   N4c a missing cache (moved aside): restarted, no contact (no carded), the search at once (lookups > 0), no cache said
#   N5  (round 438, directory-spec 5a.17's real-process case; open item G.34 (n); mt-node v9.6u) a frame of its own (n5_frame, as
#       N4's): six members s0-s5 of block 0-9 of model d5.., each behind its own full-cone home (homes 221-226), invited one way
#       (s j with the cards of s0..s(j-1), four at most), no head; s0 with MTL_TEST and MTD_TEST_ACK_DELAY_MS=2000 (its swarm ACKs
#       2 s late inside the node), the others with MTL_TEST; once each member's view holds the five others (<= 90 s), for 180 s:
#       no member's dead= rises, at least one of s1-s5 says ans_taught= > 0, s0's acks_delayed= > 0; the probers' suspects=, s0's
#       inc= and refuted= written down. --no-answer-time: every member with MTD_TEST_ANSWER_CAP_S=0 too (5a.17 off: the measure)
#   N6  (round 441, directory-spec 5a.14 and 5a.15, DIR-I63 and DIR-I64 in real processes; open item G.27 (bn), tests owed T118,
#       T119) a frame of its own (n6_frame): six members s0-s5 of block 0-9 of model d6.. (homes 221-226, invited one way); once
#       each view holds the five others, s5 killed; once every other member took it (dead= risen, or its view at 4; <= 60 s), s5
#       started again on its folder; within 30 s every view holds the five others again, and for 60 s after none falls below 5;
#       the members' old_life=, beaten=, beaten_seen=, unbeaten= summed, written down
#   N6b (round 443) N6 with u4's home cut (natbox --cut-file) from just after every member took u5 until 20 s after u5 started
#       again, so u4 comes back holding only the earlier life's death; every view whole again <= 60 s, none below 5 for 60 s after
#   python tools\mt-dir\test\test_dirnet.py BIN [--runs 10] [--only N1,N3] [--card-exe ...\mt-card.exe] [--out DIR] [--no-answer-time]
# WAITS FOR 03.2: it needs the mt-node that holds the directory (--dir, --dir-own, --dir-cards, --device-key, `dir
# want`). On an older binary it says NOT READY and exits 3; N4-N4c need v9.5y's cache writer (SKIP before). Timing cases:
# ten passes count (--runs 10), never beside another timing test. Ports 33000-34999 (the guide's 30000-48999; no other
# test uses 33xxx-34xxx): N4's homes 34261-34267, its nodes 34320-34326 and 34620-34626; N4b's hints of no card name
# 127.100-159.0.1:33999 (loopback, never dialled: a hint with no card is a known device only). --out DIR: the run's
# folder goes there (default: beside this file). Every node runs --open (round 345: without it every node exited at its
# start, "no peer in"). N1-N3's frame has no way in that this test gives: no node is reachable, so none announces on the
# DHT (M1), and they hold no invitation and no cache (named, round 345).
# (round 346, 20 Nov 2026: G.27 (w), the frame only, every case's check as it was) N1-N3's way in: the eight start, and once
# every published card holds its field-11 address node j (1-7) is invited with the first four cards of nodes 0..j-1 (an
# invitation comes one way, from those already in; four: the 4-a-network cap, every address is 127.0.0.H, one /16; node 0
# none), all quit and start again on the cache their invitation wrote (10.8, DIR-I59: a held block's hints are its contacts
# at once; an invitation's hints wait for the 60 s know tick, G.27 (x)); N1's 20 s counts from that second start, as it
# counted from the first when the nodes met on the DHT. (Round 346's first run gave every node four others both ways: two
# nodes that held each other's hint dialled each other at the same moment and both dials failed, "not reached in 20 s",
# named.) A head's .route needs a card to dial with (--card: its own published card, the one its swarm dials with) and the
# member's door (field 18, from the hand-over's field 11): N1's hand-over cards name 127.0.0.1:34100-34107 (never bound: no
# block server here). A ctl call to a node whose process has ended returns '' at once (a refused connect costs about 2 s
# here: 40 tries were 82 s). NAMED (round 346): a node that holds block 0-9 and wants it has one core, a member's, and a
# member core's head view is empty (5c: a head observes, never as a member), so every --dir-cards stays empty and N1-N3
# cannot pass as written: an mt-node change (a held and wanted block's view from its member core) or N1-N3's own rule (heads
# apart from the holders), not this frame's.
# (round 349, 20 Nov 2026: G.27 (ab), the frame only, every case's rule and check line as they were; mt-node v9.5z built 5c.9's
# view, decision 193) Three frame faults found by round 347's run (results\r347\dirnet-093811). (1) N1's line waited for the
# seven .card files only, then opened every .route at once: a .route not yet written raised FileNotFoundError and the run
# stopped. N1's rule names both files within its 20 s, so its wait now covers the seven others' .card and .route; a file not
# yet there (or not readable at that instant: mt-node renames NAME.tmp over it) reads as "not yet", never a crash; a route line
# counts in directory-spec 10.7's two forms, `127.0.1.x PORT NET OWN` (four tokens) or the same and a fifth token exactly
# `relay` (a member the link reaches through a relay: v9.5o, DIR-I40; mt-block's route_parse takes both). (2) gone() stripped
# ".gone" from "KEY-0-9.card.gone" and compared "KEY-0-9.card" with "KEY-0-9": N2 and N3 could never pass. mt-node renames
# KEY-0-9.card to .card.gone, and KEY-0-9.route to .route.gone when it wrote one (10.3, DIR-I8), so N2's and N3's waits now ask
# for both renames at every other node (N2's "its two files renamed .gone"; a node that never had the .route cannot pass, and
# the line says so). (3) A dial by card to a symmetric home (and some pairs with one) needs a relay (link-path-spec 19a: two
# hard routers are carried by the member's pair relay); this frame had none: every node's offer is off. Now the network's relay
# as the spec has members find it: one open device outside every home (127.0.0.240:34340, its ctl 34640; MTL_TEST_PUBLIC and
# MTL_FIXED_PORT as test_strangers' and test_dialback's open nodes; --relay-offer 4000, the default; no --dir, so it holds no
# card of block 0-9 and the seven-others counts are unchanged), started first; once it has announced under the relays' daily
# name on the fake DHT (8d's TRIAL) the eight start, and each --open member finds it by its own lookup there (19a as built: an
# open member looks relays up with no partner too), gives it its welcome ('W') and names it in its published card's field 17
# (directory-spec 10.2); a dialer asks it to introduce (19a) and, where no direct path exists, both register the pair there. The
# invitations now wait for every published card to hold field 11 and field 17 (<= 60 s). The relay ends with N1-N3's nodes,
# before N4's frame; its log is relay.out. Also: a run's top-level files (every node's log, the natboxes', the DHT's) move to
# run<N>-files\ before the next run, as its folders do (kept, never deleted: --runs 10 keeps every node's log); N1's line also
# gives the time from the eight's second start; after an N1 that fails, the frame watches 60 s more for N1's state and says when
# it came, or what was missing (a note, not a check), before N2.
# (round 351, 20 Nov 2026: mt-node v9.6a, decision 196; N1's rule, wait and check line as they were) Two checks of its own, each
# run with N1, after N1's verdict (and its 60 s note):
#   N1b the first way in (directory-spec 10.9, DIR-I61, 3a.5's S-04 restated): after the eight's second start every node's
#       published card of that start (its field 5's issue time not before the start) holds fields 11 and 17 <= 5 s after the
#       node's start (its first card, at its first look, may hold neither: the change that adds them goes at the next look, not
#       after m5's 10 s), every node's --dir-cards holds every other node's .card with fields 11 and 17 <= 6 s after the latest
#       start (every receiver takes such a card inside S-04's 10 s: round 351's first build re-issued it and every receiver
#       dropped it, results\r351\dirnet-110851), and no node's log of that start shows a dial from a card with 0 addresses and 0
#       strangers' relays. The published cards are read beside N1's own wait (every 0.1 s), and up to 6 s after the latest start.
#   N1c the members a relay carries kept (directory-spec 5c.10, DIR-I62): in a calm 20 s after N1, no .card.gone at any node (a
#       new name, or a newer one over an older one) and every node holds the seven others' .card throughout; the routes marked
#       relay at each node are said (round 349: at the two symmetric heads the third member reached through the one relay left
#       the view, its network the relay's).
import argparse, hashlib, os, re, shutil, socket, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); LINK = os.path.join(HERE, '..', '..', 'mt-link', 'test')
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--runs', type=int, default=1); ap.add_argument('--only', default='')
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', 'out', 'mt-card.exe')); ap.add_argument('--out', default=HERE)
ap.add_argument('--no-answer-time', action='store_true')   # (round 438: N5 with 5a.17 off, the measure)
A = ap.parse_args(); BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); ONLY = set(x for x in A.only.split(',') if x)
if b'--dir-own' not in open(BIN, 'rb').read(): print('NOT READY: N1-N3 need 03.2\'s mt-node (--dir-own, --dir-cards); %s has none' % BIN); sys.exit(3)
CACHE_OK = b'renamed dir.cache.bad' in open(BIN, 'rb').read()   # (round 345) v9.5y's cache writer and reader (directory-spec 10.8)
DHT0, NDHT, STUNP, NB, UDP0, CTL0 = 33000, 64, 34010, 34050, 34300, 34600
RELAY_IP, RELAY_UDP, RELAY_CTL = '127.0.0.240', 34340, 34640   # (round 349) N1-N3's relay: an open device outside every home (the header)
KINDS = {   # natbox.py's switches (test_matrix.py's names)
    'full-cone':       dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0),
    'restricted':      dict(map='eim', filter='adf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'symmetric':       dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0)}
OUT = os.path.join(os.path.abspath(A.out), 'dirnet-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
procs = []; RES = []; BY_CTL = {}   # (round 346) a ctl port -> its Node
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)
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
        time.sleep(0.1)
    return None

class Node:
    def __init__(s, i, home, tag='n', off=0, model='ab' * 16, ttl=300, door=0, env=None):   # (round 438: env, N5's switches)   # (round 345: N4's nodes are m0-m6, their ports 20 on, their block and card life their own)
        s.i, s.home = i, home; s.d = os.path.join(OUT, '%s%d' % (tag, i)); s.own = os.path.join(s.d, 'own'); s.cards = os.path.join(s.d, 'cards')
        for x in (s.d, s.own, s.cards): os.makedirs(x, exist_ok=True)
        s.key = os.path.join(s.d, 'device.key'); s.ctl = CTL0 + off + i; s.tag = tag; s.model = model; s.runs = 0
        r = subprocess.run([CARD, 'make', s.key, os.path.join(s.own, '0-9.card'), '8', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=%d' % ttl,
                            'model=' + model, 'split=0', 'last=9', 'width=4096'] + (['addr=127.0.0.1:%d' % door] if door else []), capture_output=True, text=True)   # (round 346: N1's door, field 18 of its published card)
        m = re.search(r'key ([0-9a-f]{64})', r.stdout); s.dev = m.group(1) if m else ''
        s.args = [BIN, '--udp', str(UDP0 + off + i), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHT0, '--bind', '127.%d.0.2' % home, '--device-key', s.key, '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8',
                  '--dir', s.d, '--dir-own', s.own, '--dir-cards', s.cards, '--open']   # (round 345: --open, as tests owed 51 named: without it, a peer, an offer or --card mt-node exits at its start, "no peer in"; and a member answers the others' dials by card only when open, link-path-spec 19)
        if door: s.args += ['--card', os.path.join(s.d, 'pub', '0-9.card')]   # (round 346) a head writes a view card's .route only when it has a card to dial with (--card); its own published one, read at each dial
        s.env = {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home), 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'}   # (v9.5g: eight new keys are all young: views of 2 without it)
        s.env.update(env or {})   # (round 438)
        if 'N3s' in ONLY: s.env['MTL_TEST'] = '1'   # (round 965: N3s asks the node's test word `dir test-suspend`)
        if 'N3q' in ONLY and tag == 'n' and i == 6: s.args += ['--dir-quiet']   # (round 969, N3q: node 6 of N1-N3's frame is the quiet one)
        s.log = os.path.join(OUT, '%s%d.out' % (tag, i)); s.t0 = time.time(); s.p = start(s.args, s.log, s.env); BY_CTL[s.ctl] = s
    def held(s): return set(f[:-5] for f in os.listdir(s.cards) if f.endswith('.card'))
    def gone(s, base):   # (round 349, the header's (2)) KEY-0-9's two renames: (.card renamed .card.gone, .route renamed .route.gone)
        fs = set(os.listdir(s.cards)); return (base + '.card.gone' in fs and base + '.card' not in fs, base + '.route.gone' in fs and base + '.route' not in fs)
    def want(s): return ctl(s.ctl, 'dir want %s 0 9' % s.model).strip()
    def restart(s):   # (round 345) the same folder, key, hand-over card and ports; each start's log a file of its own
        s.runs += 1; s.log = os.path.join(OUT, '%s%d-r%d.out' % (s.tag, s.i, s.runs)); s.t0 = time.time(); s.p = start(s.args, s.log, s.env); return s.log

class Relay:   # (round 349, the header's (3)) N1-N3's relay: an open device outside every home, its offer on, no --dir (no card of block 0-9)
    def __init__(s):
        s.d = os.path.join(OUT, 'relay'); os.makedirs(s.d, exist_ok=True); s.key = os.path.join(s.d, 'device.key'); s.ctl = RELAY_CTL   # (mt-node makes the key file)
        s.args = [BIN, '--udp', str(RELAY_UDP), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHT0, '--bind', RELAY_IP, '--device-key', s.key, '--relay-offer', '4000']
        s.env = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_TEST_NET4_BITS': '32'}   # (as the nodes' /32: every home its own network at the relay's rates, 19a)
        s.log = os.path.join(OUT, 'relay.out'); s.t0 = time.time(); s.p = start(s.args, s.log, s.env); BY_CTL[s.ctl] = s
    def line(s): return next((l for l in ctl(s.ctl, 'status').splitlines() if l.startswith('relay: ')), '')
    def anns(s):
        m = re.search(r'\bannounces=(\d+)', s.line()); return int(m.group(1)) if m else 0

def route_form(t):   # (round 349, the header's (1)) directory-spec 10.7's forms: four tokens ('direct'), or five whose fifth is exactly 'relay' ('relay'); else None
    w = (t or '').split()
    return 'direct' if len(w) == 4 else 'relay' if len(w) == 5 and w[4] == 'relay' else None
def n1_state(ns, read=True):   # (round 349) at each node, the others whose .card or .route is not there yet, and route lines in no 10.7 form; never raises
    out = {}
    for n in ns:
        try: fs = set(os.listdir(n.cards))
        except OSError: fs = set()
        mc, mr, bad, forms = [], [], [], {}
        for m in ns:
            if m is n: continue
            b = '%s-0-9' % m.dev
            if b + '.card' not in fs: mc.append(m.i)
            if b + '.route' not in fs: mr.append(m.i); continue
            if not read: continue
            t = rd(os.path.join(n.cards, b + '.route'))   # (None: not readable at that instant, "not yet")
            if t is None: mr.append(m.i); continue
            f = route_form(t.decode('ascii', 'replace'))
            if f is None: bad.append((m.i, t.decode('ascii', 'replace')))
            else: forms[m.i] = f
        out[n.i] = (mc, mr, bad, forms)
    return out
def n1_done(ns):   # every node holds the seven others' .card and .route, each route in a 10.7 form (the routes read only once every name is there)
    if any(mc or mr for mc, mr, bad, forms in n1_state(ns, False).values()): return False
    return all(not (mc or mr or bad) for mc, mr, bad, forms in n1_state(ns, True).values())
def n1_why(ns):   # what N1's state lacks, node by node
    st = n1_state(ns); w = []
    for i, (mc, mr, bad, forms) in sorted(st.items()):
        if mc or mr or bad: w.append('n%d: no .card of %s, no .route of %s%s' % (i, mc or '-', mr or '-', ', route lines in no 10.7 form %s' % bad if bad else ''))
    return '; '.join(w) or 'nothing missing'
def n1b_note(ns, seen):   # (round 351, N1b) the first time after its latest start each node's published card holds fields 11 and 17 (s from that start)
    for n in ns:
        if n.i in seen: continue
        f = fields(rd(os.path.join(n.d, 'pub', '0-9.card'))); t5 = f.get(5, b'')
        if 11 in f and 17 in f and len(t5) >= 8 and int.from_bytes(t5[:8], 'little') >= int(n.t0): seen[n.i] = round(time.time() - n.t0, 2)
def n1b_held(ns):   # (round 351, N1b) at each node, the others whose .card in its --dir-cards lacks field 11 or 17 (or is not there)
    out = {}
    for n in ns:
        miss = [m.i for m in ns if m is not n and not (lambda f: 11 in f and 17 in f)(fields(rd(os.path.join(n.cards, '%s-0-9.card' % m.dev))))]
        if miss: out[n.i] = miss
    return out
def gone_snap(ns):   # (round 351, N1c) each node's .card.gone files and their times
    out = {}
    for n in ns:
        g = {}
        try:
            for x in os.listdir(n.cards):
                if x.endswith('.card.gone'):
                    try: g[x] = os.path.getmtime(os.path.join(n.cards, x))
                    except OSError: pass
        except OSError: pass
        out[n.i] = g
    return out
def n1_dump(ns, tag):   # (round 349) every node's .route lines, for the run's folder
    with open(os.path.join(OUT, 'n1-routes.txt'), 'a', newline='\n') as f:
        f.write('== %s (%s)\n' % (tag, time.strftime('%H:%M:%S')))
        for n in ns:
            for m in ns:
                if m is n: continue
                t = rd(os.path.join(n.cards, '%s-0-9.route' % m.dev))
                f.write('n%d -> n%d (%s..): %s\n' % (n.i, m.i, m.dev[:16], 'no .route' if t is None else t.decode('ascii', 'replace').strip()))

# ---- (round 345) N4-N4c's helpers: a card's fields, the cache's lines, the core's DIRSWARM line
MODEL4 = 'c4' * 16
LINE = re.compile(r'^([0-9a-f]{64}) (\S+) (\d+) (-?\d+) (-?\d+) ([01])$')   # KEYHEX ADDRESS PORT days_seen clean reachable (10.8 (1))
def fields(b):   # a card's fields (type -> bytes); {} when it is not one
    if not b or len(b) < 70 or b[:4] != b'DNC1': return {}
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; n = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + n]; o += 3 + n
    return f
def addr11(f):   # a card's first field-11 address (10.3's hint)
    a = f.get(11, b'')
    return ('%d.%d.%d.%d' % tuple(a[1:5]), int.from_bytes(a[5:7], 'little')) if len(a) >= 7 and a[0] == 4 else None
def net16(ip): return '.'.join(ip.split('.')[:2])
def ordk(x, k): return hashlib.blake2b(b'DNILE-CACHE1' + bytes.fromhex(x) + bytes.fromhex(k), digest_size=16).digest()
def rd(p):
    try: return open(p, 'rb').read()
    except OSError: return None
def cache_lines(b): return [l for l in (b or b'').decode('ascii', 'replace').split('\n') if l]
def stat(n):   # its one core's DIRSWARM line (`dir status`), its numbers read
    m = re.search(r'^DIRSWARM .*$', ctl(n.ctl, 'dir status'), re.M)
    if not m: return None
    l = m.group(0); d = {'line': l}
    for k in ('view', 'active', 'passive', 'entries', 'joined', 'lookups', 'carded'): v = re.search(r'\b%s=(\d+)' % k, l); d[k] = int(v.group(1)) if v else 0
    w = re.search(r'\bwho=(\d+)/(\d+)/(\d+)', l); d['who'] = tuple(int(x) for x in w.groups()) if w else (0, 0, 0)
    return d
def first_act(polls):   # the first poll at which the core did anything: a contact's card, a neighbour, a lookup, a WHO
    for t, st in polls:
        if st['carded'] or st['joined'] or st['active'] or st['lookups'] or st['who'][0]: return t, st
    return None, None
def pwait(n, cap=15):
    try: return n.p.wait(cap)
    except subprocess.TimeoutExpired: n.p.kill(); return 'killed after %d s' % cap

# ---- (round 974) N3q's "no announce" (directory-spec 13.8, DQ-I3): the meeting points, the fake DHT's log, the node's own counts
MODELQ = 'e9' * 16; QUDP, QCTL = 34380, 34680
def meet_points(model, first=0, last=9):   # dir-meet.h's meet_key, BLAKE2b-256("DNILE-MEET1" | model | first | last | region | day | i)[:20], for the node's region and region 0 (dir-proto.h's announce_block), three days, i 1..8
    reg = 13 + (-time.timezone // 60) // 60; day = int(time.time() // 86400); pts = set()   # (mt-node's 03.5 rule for the region, as test_meet.py's)
    for d in (day - 1, day, day + 1):
        for r in (reg, 0):
            for i in range(1, 9):
                m = b'DNILE-MEET1' + bytes.fromhex(model) + first.to_bytes(2, 'little') + last.to_bytes(2, 'little') + r.to_bytes(2, 'little') + d.to_bytes(4, 'little') + bytes([i])
                pts.add(hashlib.blake2b(m, digest_size=32).digest()[:20].hex())
    return pts
def dht_parsed():   # the fake DHT's log (fake_dht_many.py --log): (time, its port, the query, 'IP:PORT' it came from, the info-hash's hex or '')
    try: L = open(os.path.join(OUT, 'dht.log'), encoding='utf-8', errors='replace').read().splitlines()
    except OSError: L = []
    out = []
    for l in L:
        m = re.match(r'^([0-9.]+) (\d+) (\S+) from ([0-9.]+):(\d+)', l); ih = re.search(r' ih=([0-9a-f]*)$', l)
        if m: out.append((float(m.group(1)), int(m.group(2)), m.group(3), m.group(4) + ':' + m.group(5), ih.group(1) if ih else ''))
    return out
def ann_counts(port):   # a node's DIRSWARM lines' announced= and thin= (the core's own counts of its announces), summed over its cores; None when a line does not say them
    ls = [l for l in ctl(port, 'dir status').splitlines() if l.startswith('DIRSWARM ')]; a = [re.search(r'\bannounced=(\d+) thin=(\d+)', l) for l in ls]
    return (sum(int(m.group(1)) for m in a), sum(int(m.group(2)) for m in a)) if ls and all(a) else None
def dir_line(port): return next((l for c in ('dir status', 'status') for l in ctl(port, c).splitlines() if l.startswith('DIR own=')), '')
def quiet_word(l): return (re.search(r'\bquiet=(\d)', l) or [None, '-'])[1]
def n3q_frame():   # the header's N3q-b. WRITTEN, NOT RUN
    sub = os.path.join(OUT, 'n3q'); os.makedirs(sub, exist_ok=True)
    env = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1', 'MTL_TEST': '1', 'MTD_TEST_REACHABLE': '1'}
    def mk(tag, j, extra):
        d = os.path.join(sub, tag); own = os.path.join(d, 'own'); os.makedirs(own, exist_ok=True); key = os.path.join(d, 'device.key')
        subprocess.run([CARD, 'make', key, os.path.join(own, '0-9.card'), '8', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=900', 'model=' + MODELQ, 'split=0', 'last=9', 'width=4096',
                        'addr=127.0.0.1:%d' % (34182 + j)], capture_output=True, text=True)
        args = [BIN, '--udp', str(QUDP + j), '--ctl', '127.0.0.1:%d' % (QCTL + j), '--stun', 'none', '--dht-boot', '127.0.0.1:%d' % DHT0, '--device-key', key, '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8',
                '--dir', d, '--dir-own', own, '--open'] + extra
        return d, start(args, os.path.join(OUT, 'n3q-%s.out' % tag), env)
    fd, fp = mk('f', 0, []); qd, qp = mk('q', 1, ['--dir-quiet'])
    pts = meet_points(MODELQ); fsrc, qsrc = '127.0.0.1:%d' % QUDP, '127.0.0.1:%d' % (QUDP + 1)
    ann = lambda src: [x for x in dht_parsed() if x[3] == src and x[2] == 'announce_peer' and x[4] in pts]
    t_pub = wait(lambda: os.path.exists(os.path.join(fd, 'pub', '0-9.card')) and os.path.exists(os.path.join(qd, 'pub', '0-9.card')), 30)
    t_f = wait(lambda: bool(ann(fsrc)), 60)
    time.sleep(30.0)   # (Q had F's start and F's switch: 30 s past the control's first announce, or past its 60 s)
    P = dht_parsed(); q_ann = ann(qsrc); q_any = [x for x in P if x[3] == qsrc]; q_other = [x for x in q_any if x[2] == 'announce_peer' and x[4] not in pts]
    aq, af = ann_counts(QCTL + 1), ann_counts(QCTL); wq, wf = quiet_word(dir_line(QCTL + 1)), quiet_word(dir_line(QCTL)); alive = qp.poll() is None and fp.poll() is None
    check('N3q-b a quiet member that would announce does not (DQ-I3): beside a full holder that announces at a meeting point <= 60 s, the quiet one, as reachable by the same switch, sends no announce_peer of a meeting point until 30 s after, says announced=0 thin=0 and quiet=1, and asked the DHT something',
          t_pub is not None and t_f is not None and af is not None and af[0] > 0 and aq == (0, 0) and not q_ann and bool(q_any) and wq == '1' and wf == '0' and alive,
          '(both cards published after %s s; the full holder\'s first announce after %s s more%s, its DIRSWARM announced/thin %s, quiet=%s; the quiet one: announced/thin %s, quiet=%s, %d DHT queries, %d announce_peer at a meeting point, %d of other names; both run on %s)'
          % (t_pub, t_f, '' if t_f is not None else ' (the control never announced: the frame\'s fault, nothing is known of the quiet one)', af, wf, aq, wq, len(q_any), len(q_ann), len(q_other), alive))
    for p in (fp, qp):
        try: p.kill()
        except Exception: pass
def lines_ok(n, lines, own):   # 10.8 (1)'s form of the swarm's lines, each against its hint card: (True, '') or (False, why)
    per = {}; flags = []
    if len(lines) > 64: return False, '%d lines' % len(lines)
    for l in lines:
        m = LINE.match(l)
        if not m: return False, 'a line that does not read: %r' % l
        k, ip, port, reach = m.group(1), m.group(2), int(m.group(3)), int(m.group(6)); flags.append(reach)
        if k == own: return False, 'our own key'
        per[net16(ip)] = per.get(net16(ip), 0) + 1
        if per[net16(ip)] > 4: return False, 'a fifth line of the network %s' % net16(ip)
        f = fields(rd(os.path.join(n.d, 'hints', k + '.card')))
        if not f: return False, 'no hint card %s.card' % k[:16]
        b6, t5 = f.get(6, b''), f.get(5, b'')
        if f.get(1, b'').hex() != k: return False, 'the hint card %s.. of another key' % k[:16]
        if len(b6) < 24 or b6[:16].hex() != MODEL4 or int.from_bytes(b6[16:18], 'little') != 0 or int.from_bytes(b6[18:20], 'little') != 9: return False, 'the hint card %s.. not of block 0-9' % k[:16]
        if addr11(f) != (ip, port): return False, 'line %s.. says %s:%d, its card %s' % (k[:16], ip, port, addr11(f))
        if reach != (1 if 14 in f else 0): return False, 'line %s.. flag %d, its card %s field 14' % (k[:16], reach, 'with' if 14 in f else 'without')
        if len(t5) < 12 or time.time() - int.from_bytes(t5[:8], 'little') > 30 * 86400: return False, 'the hint card %s.. older than 30 days' % k[:16]
    if flags != sorted(flags, reverse=True): return False, 'a hint that is not reachable before one that is'
    return True, ''

def n4_frame(want):   # (round 345) directory-spec 10.8 and DIR-I59 across a restart: the header's N4-N4c
    if not CACHE_OK: print('SKIP  N4-N4c: %s has no dir.cache writer (directory-spec 10.8, mt-node v9.5y)' % BIN, flush=True); return
    T0 = time.time(); evf = open(os.path.join(OUT, 'n4-evidence.txt'), 'w', newline='\n')
    def say(s): evf.write('%7.2f %s\n' % (time.time() - T0, s)); evf.flush()
    for j in range(7):
        h = 211 + j; args = [sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
        for a, v in KINDS['full-cone'].items(): args += ['--' + a, str(v)]
        start(args, os.path.join(OUT, 'natbox-%d.out' % h))
    time.sleep(1.0)
    others = [Node(j, 211 + j, 'm', 20, MODEL4, 900) for j in range(1, 7)]; t_o = time.time()
    pubp = lambda n: os.path.join(n.d, 'pub', '0-9.card')
    has11 = lambda n: 11 in fields(rd(pubp(n)))   # (a node's first card has no address: the STUN-mapped one comes in its next)
    time.sleep(max(0.0, t_o + 30 - time.time()))
    X = Node(0, 211, 'm', 20, MODEL4, 900); ms = [X] + others; cachep = os.path.join(X.d, 'dir.cache')
    tx = wait(lambda: rd(pubp(X)) is not None, 30); t_x = time.time()
    if tx is None or wait(lambda: all(n.p.poll() is None and has11(n) for n in ms), 30) is None or not all(n.dev for n in ms):
        check('N4 setup: the seven nodes run and publish a card with its address <= 30 s', False, '(X\'s first card after %s s; running %s; with an address %s)' % (tx, [n.i for n in ms if n.p.poll() is None], [n.i for n in ms if has11(n)])); evf.close(); return
    say('m1-m6 started; X = m0 %s.. started %.2f s after them, published its first card %.2f s after its start (its first held core: the writer\'s 60 s start here)' % (X.dev[:16], X.t0 - t_o, t_x - X.t0))
    rank = sorted(others, key=lambda n: ordk(X.dev, n.dev)); Q = rank[0]; rk = dict((n.dev, j + 1) for j, n in enumerate(rank))
    for j, n in enumerate(rank): say('X\'s order %d: m%d %s.. BLAKE2b %s' % (j + 1, n.i, n.dev[:16], ordk(X.dev, n.dev).hex()))
    cards = dict((n.i, rd(pubp(n))) for n in ms)
    def invite(n, peers):
        f = os.path.join(n.d, 'invite.bin'); part = [cards[p.i] for p in peers]
        open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); return ctl(n.ctl, 'dir invite ' + f).strip()
    replies = []
    for j, n in enumerate(others):   # X's card first (their lone fan JOINs it), then the next three of m1-m6
        peers = [X] + [others[(j + d) % 6] for d in (1, 2, 3)]; r = invite(n, peers); replies.append(r); say('m%d invited with m%s: %s (%.2f s after m1-m6 started)' % (n.i, ','.join(str(p.i) for p in peers), r, time.time() - t_o))
    if any(r != 'ok 4' for r in replies): check('N4 setup: every invitation takes its four cards as hints', False, '(%s)' % replies); evf.close(); return
    # ---- N4, the writer: X's dir.cache made 60 s after its first held core; the swarm forms first (m1-m6's hints are contacts at their 60 s `know` tick)
    seen = [(time.time(), rd(cachep))]; t_six = None; t_next = 0
    say('X\'s dir.cache before its writer: %s' % ('none' if seen[0][1] is None else seen[0][1].decode()))
    while time.time() - t_x < 100:
        b = rd(cachep)
        if b != seen[-1][1]: seen.append((time.time(), b)); say('X\'s dir.cache changed %.2f s after its card (ranks %s):\n%s' % (time.time() - t_x, [rk.get(l.split()[0], '?') for l in cache_lines(b)], (b or b'').decode()))
        if time.time() >= t_next:
            t_next = time.time() + 1.0; st = stat(X)
            if st and st['view'] >= 6 and t_six is None: t_six = round(time.time() - t_x, 2); say('X holds the six others\' cards %.2f s after its card: %s' % (t_six, st['line']))
        if t_six is not None and len(seen) > 1: break
        time.sleep(0.1)
    w60 = seen[1] if len(seen) > 1 else None; l60 = cache_lines(w60[1]) if w60 else []; f60 = lines_ok(X, l60, X.dev) if w60 else (False, 'no write in 100 s')
    dt = round(w60[0] - t_x, 2) if w60 else None; ok = seen[0][1] is None and dt is not None and 57 <= dt <= 66 and f60[0] and [l.split()[0] for l in l60] == [n.dev for n in rank[:4]]
    check('N4 the writer: X\'s dir.cache made 57-66 s after its first held core, exactly the first four of its six in BLAKE2b order (the 4-a-network cap), every line 10.8\'s (a member, its hint card of block 0-9, its address and field 14)', ok,
          '(after %s s; ranks %s, owed 1-4; %s; X held the six others %s s after its card)' % (dt, [rk.get(l.split()[0], '?') for l in l60], f60[1] or 'every line its card\'s', t_six))
    # ---- N4, X's quit after Q's goodbye: exactly ranks 2-5
    ctl(Q.ctl, 'quit'); qe = pwait(Q); tq = wait(lambda: (stat(X) or {}).get('view', 99) <= 5, 15)
    say('Q = m%d quit (exit %s); X held five cards %s s after' % (Q.i, qe, tq))
    ctl(X.ctl, 'quit'); xe = pwait(X); c_q = rd(cachep); lq = cache_lines(c_q); kq = [l.split()[0] for l in lq]; exp = [n.dev for n in rank[1:5]]
    fq = lines_ok(X, lq, X.dev); pub_ok = kq == exp and all(addr11(fields(rd(pubp(n)))) == (l.split()[1], int(l.split()[2])) for n, l in zip(rank[1:5], lq))
    say('X quit (exit %s); its dir.cache (ranks %s):\n%s' % (xe, [rk.get(k, '?') for k in kq], (c_q or b'').decode()))
    say('X\'s D\\hints\\: %s' % sorted((f[:16] + '.. rank %s' % rk.get(f[:64], '?')) for f in os.listdir(os.path.join(X.d, 'hints'))))
    check('N4 at quit: exactly the next four in X\'s BLAKE2b order (Q, LEFT, out; the sixth out by the 4-a-network cap), each line its hint card\'s and its member\'s published address', kq == exp and fq[0] and pub_ok,
          '(ranks %s, owed 2-5; %s)' % ([rk.get(k, '?') for k in kq], fq[1] or ('every line its card\'s and its member\'s address' if pub_ok else 'an address that is not its member\'s published one')))
    def restart_poll(cap, stop):   # X started again; its DIRSWARM line every 0.2 s
        lg = X.restart(); t_r = time.time(); polls = []
        while time.time() - t_r < cap:
            st = stat(X)
            if st: polls.append((round(time.time() - t_r, 2), st))
            if st and stop(st): break
            time.sleep(0.2)
        say('X started again (%s); its DIRSWARM lines:' % os.path.basename(lg))
        for t, st in polls: say('  +%.2f %s' % (t, st['line']))
        return lg, polls
    def contacts_check(name, polls, lg, keys, n_contacts, more=''):   # DIR-I59: the cache's contacts at once, before any search; its first neighbour one of them
        ta, fa = first_act(polls); tj = next(((t, st) for t, st in polls if st['joined']), (None, None)); exp_c = max(0, min(n_contacts, 8) - min(n_contacts, 3))
        jl = re.search(r'joined \(its first answer from ([0-9a-f]{16})\)', open(lg, errors='replace').read())
        ok = fa is not None and ta <= 10 and fa['carded'] == exp_c and fa['who'] == (0, 0, 0) and fa['lookups'] == 0 and fa['entries'] == 0
        ok = ok and tj[1] is not None and tj[1]['lookups'] == 0 and tj[1]['who'][0] == 0 and jl is not None and any(k.startswith(jl.group(1)) for k in keys)
        check(name, ok, '(first act at +%s s: carded=%s who=%s lookups=%s entries=%s; joined at +%s s from %s, %s; lookups then %s%s)' % (ta, fa and fa['carded'], fa and '/'.join(map(str, fa['who'])), fa and fa['lookups'], fa and fa['entries'],
              tj[0], jl.group(1) if jl else None, 'a cache hint' if jl and any(k.startswith(jl.group(1)) for k in keys) else 'NOT a cache hint', tj[1] and tj[1]['lookups'], more))
    lg, polls = restart_poll(20, lambda st: st['joined'] == 1)
    said = [l for l in open(lg, errors='replace').read().splitlines() if 'do not read skipped' in l]
    contacts_check('N4 restarted on that cache: its core takes the four as contacts at once (carded=1: three JOINs, its card to the fourth) before any search, its first neighbour one of them (DIR-I59)', polls, lg, kq, len(lq),
                   '; %d cache line(s) said' % len(said))
    if not (want('N4b') or want('N4c')): evf.close(); return
    # ---- N4b, a damaged cache
    tv = wait(lambda: (stat(X) or {}).get('view', 0) >= 5, 30); ctl(X.ctl, 'quit'); xe = pwait(X); c_q2 = rd(cachep); real = cache_lines(c_q2)
    say('X held five cards (waited %s s); quit (exit %s); its dir.cache (ranks %s), %s the first quit\'s' % (tv, xe, [rk.get(l.split()[0], '?') for l in real], 'the same as' if c_q2 == c_q else 'NOT'))
    now_s = int(time.time()); fk = []
    for nm, net, extra in (('other-block', 9, ['split=10', 'last=19', 'issued=%d' % now_s]), ('31-days-old', 10, ['split=0', 'last=9', 'issued=%d' % (now_s - 31 * 86400)])):
        kf, cf = os.path.join(OUT, 'n4b-%s.key' % nm), os.path.join(OUT, 'n4b-%s.card' % nm)
        r = subprocess.run([CARD, 'make', kf, cf, '8', 'seq=1', 'ttl=300', 'model=' + MODEL4, 'width=4096', 'addr=127.%d.0.1:33998' % net] + extra, capture_output=True, text=True)
        m = re.search(r'key ([0-9a-f]{64})', r.stdout)
        if not m: check('N4b setup: mt-card makes the hint cards of another block and of 31 days', False, r.stdout + r.stderr); evf.close(); return
        shutil.copyfile(cf, os.path.join(X.d, 'hints', m.group(1) + '.card')); fk.append('%s 127.%d.0.1 33998 1 0 0' % (m.group(1), net))
    synth = ['%s 127.%d.0.1 33999 1 0 0' % (hashlib.blake2b(b'round 345 N4b %d' % j, digest_size=32).hexdigest(), 100 + j) for j in range(60)]
    E = 'e5' * 32; bad = ['not a cache line', E[:63] + ' 127.0.0.1 34000 1 0 0', E + ' 127.0.0.1 0 1 0 0', E + ' 127.0.0.1 65536 1 0 0', E + ' 127.0.0.1 34000 1 0', 'g' + E[1:] + ' 127.0.0.1 34000 1 0 0']
    goods = real + fk; body = []
    for j in range(max(len(goods), len(bad))):
        if j < len(goods): body.append(goods[j] + ('\r' if j == 1 else ''))
        if j < len(bad): body.append(bad[j])
    body += synth; dmg = ('\n'.join(body) + '\n').encode(); kept = (goods + synth)[:64]; skipped = len(bad) + max(0, len(goods) + len(synth) - 64)
    exp_back = ''.join(l + '\n' for l in kept).encode()
    open(os.path.join(X.d, 'dir.cache.bad'), 'wb').write(b'an older damaged cache (round 345)\n'); open(cachep, 'wb').write(dmg); open(os.path.join(OUT, 'n4b-damaged.txt'), 'wb').write(dmg)
    say('X\'s dir.cache damaged: %d lines (%d good, %d that do not read), an older dir.cache.bad beside it' % (len(body), len(goods) + len(synth), len(bad)))
    lg2, polls2 = restart_poll(20, lambda st: st['joined'] == 1)
    said = [l for l in open(lg2, errors='replace').read().splitlines() if 'do not read skipped' in l]; bad_now = rd(os.path.join(X.d, 'dir.cache.bad')); back = rd(cachep)
    want_said = '%d line(s) that do not read skipped, %d hint(s) kept' % (skipped, len(kept))
    say('X\'s log said: %s' % said); say('dir.cache.bad %s the damaged bytes; dir.cache %s the %d kept, written back' % ('holds' if bad_now == dmg else 'does NOT hold', 'holds' if back == exp_back else 'does NOT hold', len(kept)))
    if back != exp_back: open(os.path.join(OUT, 'n4b-back.txt'), 'wb').write(back or b'')
    if want('N4b'):
        check('N4b a damaged cache (6 lines that do not read, 66 good): said once ("%s"), renamed dir.cache.bad over an older one, the %d kept written back' % (want_said, len(kept)),
              len(said) == 1 and want_said in said[0] and 'renamed dir.cache.bad, the kept hints written back' in said[0] and bad_now == dmg and back == exp_back,
              '(%d line(s) said; .bad %s; dir.cache %s)' % (len(said), 'the damaged bytes' if bad_now == dmg else 'NOT the damaged bytes', 'the kept hints' if back == exp_back else 'NOT the kept hints (n4b-back.txt)'))
        contacts_check('N4b its contacts: only the %d hints of its block with a fresh card (not the other block\'s, the 31-day-old one or the 58 with no card), at once, before any search' % len(real), polls2, lg2, [l.split()[0] for l in real], len(real))
    tv = wait(lambda: (stat(X) or {}).get('view', 0) >= 5, 30); ctl(X.ctl, 'quit'); xe = pwait(X); c_q3 = rd(cachep); l3 = cache_lines(c_q3)
    def choose(sw, old):   # 10.8 (1)'s merge as the spec writes it: the swarm's lines, then the older hints in their order; 4 a network, 64, a key once, never our own
        v, inn, per = [], set(), {}
        for l in sw + old:
            k, n16 = l.split()[0], net16(l.split()[1])
            if len(v) >= 64 or k == X.dev or k in inn or per.get(n16, 0) >= 4: continue
            per[n16] = per.get(n16, 0) + 1; inn.add(k); v.append(l)
        return v
    sw3 = l3[:4]; f3 = lines_ok(X, sw3, X.dev); exp3 = choose(sw3, kept)
    say('X held five cards (waited %s s); quit (exit %s); its dir.cache: %d lines, the first four ranks %s' % (tv, xe, len(l3), [rk.get(l.split()[0], '?') for l in sw3]))
    open(os.path.join(OUT, 'n4b-quit.txt'), 'wb').write(c_q3 or b'')
    if want('N4b'):
        check('N4b at its next quit: the swarm\'s four first in X\'s BLAKE2b order, then the older hints in their order while room is left, 64 lines at most', [l.split()[0] for l in sw3] == exp and f3[0] and l3 == exp3 and len(l3) <= 64,
              '(%d lines, owed %d; the first four ranks %s; %s)' % (len(l3), len(exp3), [rk.get(l.split()[0], '?') for l in sw3], f3[1] or ('the older hints as owed' if l3 == exp3 else 'the older hints NOT as owed (n4b-quit.txt)')))
    if not want('N4c'): evf.close(); return
    # ---- N4c, a missing cache: moved aside, never deleted
    shutil.move(cachep, cachep + '.n4c-aside'); lg3, polls3 = restart_poll(12, lambda st: False)
    ta, fa = first_act(polls3); said = [l for l in open(lg3, errors='replace').read().splitlines() if 'do not read skipped' in l]
    ctl(X.ctl, 'quit'); xe = pwait(X); say('X quit (exit %s); dir.cache %s at its quit' % (xe, 'made' if rd(cachep) is not None else 'not made (nothing to write: alone)'))
    check('N4c a missing cache (moved aside): no contact (carded never), the search at once (lookups > 0, no WHO: no known device), no cache said', fa is not None and ta <= 10 and fa['lookups'] > 0 and fa['who'][0] == 0
          and all(st['carded'] == 0 for t, st in polls3) and not said, '(first act at +%s s: lookups=%s who=%s carded=%s; at +%s s: joined=%s lookups=%s entries=%s; %d cache line(s) said)' % (ta, fa and fa['lookups'],
          fa and '/'.join(map(str, fa['who'])), fa and fa['carded'], polls3[-1][0] if polls3 else None, polls3[-1][1]['joined'] if polls3 else None, polls3[-1][1]['lookups'] if polls3 else None, polls3[-1][1]['entries'] if polls3 else None, len(said)))
    evf.close()

def invited_restart(ns, cap=60):   # (round 346) N1-N3's way in (the header): every card with its address, each node invited with the first four cards of the nodes before it (node 0 none), quit, started again on the cache its invitation wrote
    pubp = lambda n: os.path.join(n.d, 'pub', '0-9.card')
    t11 = wait(lambda: all(n.p.poll() is None and 11 in fields(rd(pubp(n))) and 17 in fields(rd(pubp(n))) for n in ns), cap)   # (round 349: and its relays, field 17)
    if t11 is None or not all(n.dev for n in ns):
        return False, '(cards with an address and relays after %s s; running %s; with an address %s; with relays %s)' % (t11, [n.i for n in ns if n.p.poll() is None], [n.i for n in ns if 11 in fields(rd(pubp(n)))], [n.i for n in ns if 17 in fields(rd(pubp(n)))])
    cards = dict((n.i, rd(pubp(n))) for n in ns); replies = []
    for j, n in enumerate(ns[1:], 1):
        part = [cards[m.i] for m in ns[:j]][:4]; f = os.path.join(n.d, 'invite.bin')
        open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); replies.append(ctl(n.ctl, 'dir invite ' + f).strip())
    for n in ns: ctl(n.ctl, 'quit')
    exits = [pwait(n) for n in ns]; cached = [len(cache_lines(rd(os.path.join(n.d, 'dir.cache')))) for n in ns]
    for n in ns: n.restart()
    return replies == ['ok %d' % min(j, 4) for j in range(1, len(ns))] and cached == [min(j, 4) for j in range(len(ns))], '(addresses and relays after %s s; invitations of nodes 1-%d %s; quit exits %s; dir.cache lines %s)' % (t11, len(ns) - 1, replies, exits, cached)

MODEL5 = 'd5' * 16
def n5_frame():   # (round 438, directory-spec 5a.17's real-process case; open item G.34 (n)) the header's N5
    T0 = time.time(); evf = open(os.path.join(OUT, 'n5-evidence.txt'), 'w', newline='\n')
    def say(s): evf.write('%7.2f %s\n' % (time.time() - T0, s)); evf.flush()
    for j in range(6):
        h = 221 + j; args = [sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
        for a, v in KINDS['full-cone'].items(): args += ['--' + a, str(v)]
        start(args, os.path.join(OUT, 'natbox-%d.out' % h))
    time.sleep(1.0)
    base = {'MTL_TEST': '1'}
    if A.no_answer_time: base['MTD_TEST_ANSWER_CAP_S'] = '0'
    ms = [Node(j, 221 + j, 's', 50, MODEL5, 900, env=dict(base, **({'MTD_TEST_ACK_DELAY_MS': '2000'} if j == 0 else {}))) for j in range(6)]
    pubp = lambda n: os.path.join(n.d, 'pub', '0-9.card'); has11 = lambda n: 11 in fields(rd(pubp(n)))
    if wait(lambda: all(n.p.poll() is None and has11(n) for n in ms), 30) is None or not all(n.dev for n in ms):
        check('N5 setup: the six members run and publish a card with its address <= 30 s', False, '(running %s; with an address %s)' % ([n.i for n in ms if n.p.poll() is None], [n.i for n in ms if has11(n)])); evf.close(); return
    cards = dict((n.i, rd(pubp(n))) for n in ms); replies = []
    for n in ms[1:]:
        part = [cards[m.i] for m in ms[max(0, n.i - 4):n.i]]; f = os.path.join(n.d, 'invite.bin')
        open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); replies.append(ctl(n.ctl, 'dir invite ' + f).strip())
    say('invitations of s1-s5: %s%s' % (replies, ' (5a.17 off: MTD_TEST_ANSWER_CAP_S=0 at every member)' if A.no_answer_time else ''))
    def line(n):
        m = re.search(r'^DIRSWARM .*$', ctl(n.ctl, 'dir status'), re.M); return m.group(0) if m else ''
    def num(l, k):
        m = re.search(r'\b%s=(\d+)' % k, l); return int(m.group(1)) if m else 0
    def acks(n):
        m = re.search(r'\backs_delayed=(\d+)', ctl(n.ctl, 'dir status')); return int(m.group(1)) if m else 0
    tv = wait(lambda: all(num(line(n), 'view') >= 5 for n in ms), 90)
    if tv is None:
        check('N5 setup: every member\'s view holds the five others <= 90 s', False, '(views %s)' % [num(line(n), 'view') for n in ms]); evf.close(); return
    l0 = dict((n.i, line(n)) for n in ms); t_w = time.time()
    for n in ms: say('start of the 180 s, s%d: %s' % (n.i, l0[n.i]))
    while time.time() - t_w < 180: time.sleep(2.0)
    l1 = dict((n.i, line(n)) for n in ms)
    for n in ms: say('end of the 180 s, s%d: %s' % (n.i, l1[n.i]))
    dd = dict((i, num(l1[i], 'dead') - num(l0[i], 'dead')) for i in l0); sus = dict((i, num(l1[i], 'suspects') - num(l0[i], 'suspects')) for i in l0)
    taught = dict((i, num(l1[i], 'ans_taught')) for i in l1 if i != 0); a0 = acks(ms[0])
    ok = all(v == 0 for v in dd.values()) and any(v > 0 for v in taught.values()) and a0 > 0
    check('N5 a slow member (its ACKs 2 s late inside the node; 5a.17%s): in 180 s no member takes anyone DEAD, a prober\'s ans_taught > 0, s0\'s acks_delayed > 0' % (' OFF: the measure' if A.no_answer_time else ''), ok,
          '(views after %s s; dead= rises %s; suspects= rises %s; ans_taught %s; s0 inc %d -> %d, refuted %d -> %d, acks_delayed %d)' % (tv, dd, sus, taught, num(l0[0], 'inc'), num(l1[0], 'inc'), num(l0[0], 'refuted'), num(l1[0], 'refuted'), a0))
    evf.close()
    for n in ms:
        try: n.p.kill()
        except Exception: pass

MODEL6 = 'd6' * 16
def n6_frame(cut=False):   # (round 441, DIR-I63 and DIR-I64 in real processes; G.27 (bn)) the header's N6; (round 443) cut: N6b
    # (round 1005, the frame's mend) the NAT boxes an earlier frame left alive on these homes (their life is 120 s) are stopped
    # first: N6b, started right after N6, found all six inside ports taken (WinError 10048) and ran on N6's boxes
    for p in procs:
        if p.poll() is None and 'natbox.py' in ' '.join(str(a) for a in (p.args if isinstance(p.args, (list, tuple)) else [p.args])):
            try: p.kill(); p.wait(10)
            except Exception: pass
    time.sleep(0.5)
    T0 = time.time(); evf = open(os.path.join(OUT, 'n6-evidence.txt'), 'w', newline='\n')
    def say(s): evf.write('%7.2f %s\n' % (time.time() - T0, s)); evf.flush()
    for j in range(6):
        h = 221 + j; args = [sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--log', os.path.join(OUT, 'n6-natbox-%d.log' % h)]
        if cut and j == 4: args += ['--cut-file', os.path.join(OUT, 'n6b-cut-u4')]   # (round 443: u4's home, cut on demand)
        for a, v in KINDS['full-cone'].items(): args += ['--' + a, str(v)]
        start(args, os.path.join(OUT, 'n6-natbox-%d.out' % h))
    time.sleep(1.0)
    ms = [Node(j, 221 + j, 'u', 60, MODEL6, 900) for j in range(6)]
    pubp = lambda n: os.path.join(n.d, 'pub', '0-9.card'); has11 = lambda n: 11 in fields(rd(pubp(n)))
    if wait(lambda: all(n.p.poll() is None and has11(n) for n in ms), 30) is None or not all(n.dev for n in ms):
        check('N6 setup: the six members run and publish a card with its address <= 30 s', False, '(running %s)' % [n.i for n in ms if n.p.poll() is None]); evf.close(); return
    cards = dict((n.i, rd(pubp(n))) for n in ms); replies = []
    for n in ms[1:]:
        part = [cards[m.i] for m in ms[max(0, n.i - 4):n.i]]; f = os.path.join(n.d, 'invite.bin')
        open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); replies.append(ctl(n.ctl, 'dir invite ' + f).strip())
    say('invitations of u1-u5: %s' % replies)
    def line(n):
        m = re.search(r'^DIRSWARM .*$', ctl(n.ctl, 'dir status'), re.M); return m.group(0) if m else ''
    def num(l, k):
        m = re.search(r'\b%s=(\d+)' % k, l); return int(m.group(1)) if m else 0
    tv = wait(lambda: all(num(line(n), 'view') >= 5 for n in ms), 90)
    if tv is None:
        check('N6 setup: every member\'s view holds the five others <= 90 s', False, '(views %s)' % [num(line(n), 'view') for n in ms]); evf.close(); return
    X = ms[5]; others = ms[:5]; d0 = dict((n.i, num(line(n), 'dead')) for n in others)
    X.p.kill(); X.p.wait(10); t_k = time.time(); say('u5 killed (views at %s s)' % tv)
    td = wait(lambda: all(num(line(n), 'dead') > d0[n.i] or num(line(n), 'view') <= 4 for n in others), 60)
    for n in others: say('after the kill, u%d: %s' % (n.i, line(n)))
    if td is None:
        check('N6 setup: every other member takes the killed one (dead= or its view at 4) <= 60 s', False, '(%s)' % [(num(line(n), 'dead'), num(line(n), 'view')) for n in others]); evf.close(); return
    CUTF = os.path.join(OUT, 'n6b-cut-u4')
    if cut: open(CUTF, 'w').write('cut\n'); say('u4\'s home cut (it holds u5 taken, of its earlier life)')   # (round 443, N6b)
    X.restart(); t_r = time.time(); say('u5 started again %.1f s after the kill' % (t_r - t_k))
    if cut:   # (round 443) u4 kept away while the others take u5's new life; then back
        time.sleep(20.0); os.replace(CUTF, CUTF + '.lifted'); say('u4\'s home open again, 20 s after u5\'s start')
    tb = wait(lambda: X.p.poll() is None and all(num(line(n), 'view') >= 5 for n in ms), 60 if cut else 30)
    low = []; t_w = time.time()
    while tb is not None and time.time() - t_w < 60:
        for n in ms:
            v = num(line(n), 'view')
            if v < 5: low.append((round(time.time() - t_w, 1), n.i, v))
        time.sleep(1.0)
    L = dict((n.i, line(n)) for n in ms)
    for n in ms: say('the end, u%d: %s' % (n.i, L[n.i]))
    sums = dict((k, sum(num(L[i], k) for i in L)) for k in ('old_life', 'beaten', 'beaten_seen', 'unbeaten'))
    check('N6%s a restarted member\'s earlier life (5a.14, 5a.15; DIR-I63, DIR-I64): every view whole again <= %d s, and none below 5 for 60 s after' % ('b (u4 cut away meanwhile)' if cut else '', 60 if cut else 30), tb is not None and not low,
          '(taken after %s s; back after %s s; falls %s; old_life %d beaten %d beaten_seen %d unbeaten %d; u5 inc %d)' % (td, tb, low[:6], sums['old_life'], sums['beaten'], sums['beaten_seen'], sums['unbeaten'], num(L[5], 'inc')))
    evf.close()
    for n in ms:
        try: n.p.kill()
        except Exception: pass

def one_run(run):
    global procs
    procs = []
    for x in os.listdir(OUT):
        if (x[:1] in ('n', 'm', 's', 'u') or x == 'relay') and os.path.isdir(os.path.join(OUT, x)) and not x.startswith('run'): shutil.move(os.path.join(OUT, x), os.path.join(OUT, 'run%d-%s' % (run - 1, x)))   # (kept, never deleted; round 438: N5's s0-s5 too)
    if run > 1:   # (round 349) the last run's top-level files (every node's log) kept beside its folders
        fd = os.path.join(OUT, 'run%d-files' % (run - 1)); os.makedirs(fd, exist_ok=True)
        for x in os.listdir(OUT):
            if os.path.isfile(os.path.join(OUT, x)):
                try: shutil.move(os.path.join(OUT, x), os.path.join(fd, x))
                except OSError as e: print('       (could not move %s aside: %s)' % (x, e), flush=True)
    start([sys.executable, os.path.join(HERE, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
    want = lambda c: not ONLY or c in ONLY
    homes = []; nodes = []; way_ok, way_why = True, ''; relay = None
    if want('N1') or want('N2') or want('N3') or 'N3s' in ONLY or 'N3q' in ONLY:   # (round 345: N1-N3's frame only when one of them runs)
        for k, (kind, sw) in enumerate(KINDS.items()):
            for j in range(2):
                h = 201 + 2 * k + j; homes.append(h)
                args = [sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--log', os.path.join(OUT, 'natbox-%d.log' % h)]
                for a, v in sw.items(): args += ['--' + a, str(v)]
                start(args, os.path.join(OUT, 'natbox-%d.out' % h))
        time.sleep(1.0)
        relay = Relay(); t_ann = wait(lambda: relay.anns() >= 1, 40)   # (round 349, the header's (3)) the network's relay, announced before the eight start
        print('       (N1-N3\'s relay, round 349: announced after %s s: %s)' % (t_ann, relay.line().strip()[:120]), flush=True)
        if t_ann is None: way_ok, way_why = False, '(the relay at %s:%d did not announce in 40 s: %s)' % (RELAY_IP, RELAY_UDP, relay.line().strip())
        else:
            nodes = [Node(i, h, door=34100 + i) for i, h in enumerate(homes)]
            way_ok, way_why = invited_restart(nodes); print('       (N1-N3\'s way in, round 346: %s)' % way_why, flush=True)   # (the header: N1's 20 s from this second start)
            time.sleep(1.0)
            for n in nodes: n.want()
    keys = lambda ns: set('%s-0-9' % n.dev for n in ns)
    try:
        if (want('N1') or want('N2') or want('N3') or 'N3s' in ONLY or 'N3q' in ONLY) and not way_ok:
            check('N1-N3 setup: the relay announced <= 40 s, the eight run, publish a card with its address and its relays (fields 11, 17) <= 60 s, nodes 1-7 take an invitation of the nodes before them (4 at most) and all start again on that dir.cache', False, way_why)
        if (want('N1') or want('N2') or want('N3') or 'N3s' in ONLY or 'N3q' in ONLY) and way_ok:
            t2 = min(n.t0 for n in nodes); way11 = {}; t = wait(lambda: (n1b_note(nodes, way11), n1_done(nodes))[1], 20)   # (round 349, the header's (1)) both files, a file not there yet "not yet"; (round 351) N1b's note read beside it
            st = n1_state(nodes); nrel = sum(1 for mc, mr, bad, forms in st.values() for f in forms.values() if f == 'relay'); n1_dump(nodes, 'N1 at its verdict')
            check('N1 eight nodes behind four kinds of router: every --dir-cards holds the seven others (.card and .route) <= 20 s', t is not None,
                  '(after %s s, %.2f s from the eight\'s second start; %d of 56 routes marked relay%s)' % (t, time.time() - t2, nrel, '' if t is not None else '; ' + n1_why(nodes)))
            if t is None:   # (round 349) a note, not a check: when N1's state came, if it came
                tl = wait(lambda: n1_done(nodes), 60); n1_dump(nodes, 'N1 after the 60 s watch')
                print('       (N1\'s state after its 20 s, round 349, a note: %s; %.2f s from the eight\'s second start)' % ('whole %s s later' % tl if tl is not None else 'still not whole after 60 s more: ' + n1_why(nodes), time.time() - t2), flush=True)
            if want('N1') or want('N1b'):   # (round 351) N1b, the header
                t_end = max(n.t0 for n in nodes) + 6
                while time.time() < t_end and len(way11) < len(nodes): n1b_note(nodes, way11); time.sleep(0.1)
                zero = dict((n.i, len(re.findall(r"0 addresses and 0 strangers' relays", open(n.log, errors='replace').read()))) for n in nodes)
                while time.time() < t_end: time.sleep(0.1)
                held = n1b_held(nodes); late = sorted(i for i, x in way11.items() if x > 5)
                check('N1b the first way in (directory-spec 10.9, DIR-I61, S-04 restated): after the eight\'s second start every published card holds fields 11 and 17 <= 5 s after its node\'s start, every --dir-cards holds that card of every other node <= 6 s after the latest start, and no node dialled a card with 0 addresses and 0 relays',
                      len(way11) == len(nodes) and not late and not held and not any(zero.values()), '(fields 11 and 17 at s from each start %s; never %s; late %s; .card without them at 6 s, by node %s; dials from a card with no way in, by node %s)' % (dict(sorted(way11.items())), sorted(n.i for n in nodes if n.i not in way11), late, held, zero))
            if want('N1') or want('N1c'):   # (round 351) N1c, the header
                g0 = gone_snap(nodes); t_c = time.time(); lost = {}
                while time.time() - t_c < 20:
                    for i, (mc, mr, bad, forms) in n1_state(nodes, False).items():
                        if mc: lost.setdefault(i, set()).update(mc)
                    time.sleep(0.5)
                g1 = gone_snap(nodes); new_gone = dict((i, sorted(x for x, tm in g1[i].items() if g0[i].get(x) != tm)) for i in g1 if any(g0[i].get(x) != tm for x, tm in g1[i].items()))
                st = n1_state(nodes); rel = dict((n.i, sorted(m for m, f in st[n.i][3].items() if f == 'relay')) for n in nodes)
                check('N1c the members a relay carries kept (directory-spec 5c.10, DIR-I62): in a calm 20 s after N1 no .card.gone at any node and every node holds the seven others\' .card throughout', not new_gone and not lost,
                      '(.card lost at %s; new .card.gone at %s; routes marked relay at each node %s)' % (dict((i, sorted(v)) for i, v in lost.items()), dict((i, [x[:16] for x in v]) for i, v in new_gone.items()), rel))
        def gone_had(v, others):   # (round 349, the header's (2)) the leaver's file name, and which nodes hold its .route before it leaves
            b = '%s-0-9' % v.dev; return b, dict((n.i, os.path.exists(os.path.join(n.cards, b + '.route'))) for n in others)
        def gone_why(b, had, others):   # what each node lacked of the two renames
            w = []
            for n in others:
                c, r = n.gone(b)
                if not (c and r): w.append('n%d: .card.gone %s, .route.gone %s%s' % (n.i, 'yes' if c else 'no', 'yes' if r else 'no', '' if had[n.i] else ' (no .route there at the start)'))
            return '; '.join(w)
        if want('N2') and way_ok:
            v = nodes[7]; others = nodes[:7]; b, had = gone_had(v, others); v.p.kill()
            t = wait(lambda: all(all(n.gone(b)) for n in others), 30)
            check('N2 one node killed: its files .gone at every other node <= 30 s', t is not None, '(after %s s%s)' % (t, '' if t is not None else '; ' + gone_why(b, had, others)))
        if want('N3') and way_ok:
            v = nodes[6]; others = nodes[:6]; b, had = gone_had(v, others); ctl(v.ctl, 'quit')
            t = wait(lambda: all(all(n.gone(b)) for n in others), 2)
            check('N3 a goodbye by quit: .gone at every other node <= 2 s', t is not None, '(after %s s%s)' % (t, '' if t is not None else '; ' + gone_why(b, had, others)))
        if 'N3q' in ONLY and way_ok:   # round 969 (mt-node v9.8w; directory-spec 13.8, DQ-I1, DQ-I3). WRITTEN, NOT RUN; by --only N3q (with or without N1-N3)
            # Node 6 runs with --dir-quiet: it says so, its active view is 2 at the most, and it is found as any member: within
            # 120 s every other node holds its card and its route, and it holds the seven others'. What this does NOT judge: the
            # bytes it saves (the model's SS5) and the time to DEAD of a quiet member that crashes (dir-emu).
            q = nodes[6]; others = [n for n in nodes if n is not q]; b = '%s-0-9' % q.dev
            dq = lambda n: next((l for c in ('dir status', 'status') for l in ctl(n.ctl, c).splitlines() if l.startswith('DIR own=')), '')
            qw = lambda l: (re.search(r'\bquiet=(\d)', l) or [None, '-'])[1]
            tq = wait(lambda: all(os.path.exists(os.path.join(n.cards, b + '.card')) and os.path.exists(os.path.join(n.cards, b + '.route')) for n in others) and keys(others) <= q.held(), 120)
            acts = []
            for _ in range(10): sq = stat(q); acts.append(sq['active'] if sq else -1); time.sleep(1.0)
            so = [(stat(n) or {}).get('active', -1) for n in others]; lq = dq(q); lo = [qw(dq(n)) for n in others]
            check('N3q a quiet member: quiet=1 on its DIR line and on no other, an active view of 2 at the most over 10 s, its card and route at every other node and the seven others\' at it <= 120 s',
                  qw(lq) == '1' and lo == ['0'] * len(others) and tq is not None and max(acts) <= 2 and min(acts) >= 1 and q.p.poll() is None,
                  '(after %s s; its active view %s; the others\' %s; quiet= at the others %s; it lacks %s)' % (tq, acts, so, lo, sorted(x[:8] for x in keys(others) - q.held())))
            # round 974 (the header's N3q-a; directory-spec 13.8, DQ-I3): what the quiet node must NOT send. WRITTEN, NOT RUN
            an = ann_counts(q.ctl); pts = meet_points(q.model); P = dht_parsed(); qpub = '127.0.0.%d:' % q.home
            q_any = [x for x in P if x[3].startswith(qpub)]; q_ann = [x for x in q_any if x[2] == 'announce_peer' and x[4] in pts]
            o_ann = [x for x in P if x[2] == 'announce_peer' and x[4] in pts and not x[3].startswith(qpub)]
            check('N3q-a the quiet member announced at no meeting point (DQ-I3): announced=0 and thin=0 on its DIRSWARM line, no announce_peer of a meeting point of its block from its home in the fake DHT\'s log',
                  an == (0, 0) and bool(q_any) and not q_ann,
                  '(its DIRSWARM announced/thin %s; %d DHT queries from its home, %d of them an announce at a meeting point; the other nodes\' announces at a meeting point: %d (nobody is reachable in this frame, so 0 there proves little: N3q-b is the control))' % (an, len(q_any), len(q_ann), len(o_ann)))
        if 'N3s' in ONLY and way_ok:   # round 965 (mt-node v9.8v; directory-spec 5a "LEAVE at the suspend notice", DIR-I115). WRITTEN, NOT RUN; by --only N3s (with or without N1-N3)
            # The node is told what the system's suspend notice tells it (the test word): its LEAVE reaches the others as a quit's
            # does (2 s); it does not stop: after the 6 s its cores tick again as after a wake, and the others hold its card again.
            v = nodes[5]; others = nodes[:5]; b, had = gone_had(v, others); r = ctl(v.ctl, 'dir test-suspend').strip()
            t = wait(lambda: all(all(n.gone(b)) for n in others), 2)
            dl = lambda: next((l for c in ('dir status', 'status') for l in ctl(v.ctl, c).splitlines() if l.startswith('DIR own=')), '')
            m = re.search(r'\bsuspends=(\d+)', dl()); ns = int(m.group(1)) if m else -1
            check('N3s a goodbye at the suspend notice: .gone at every other node <= 2 s', r == 'ok' and t is not None and ns == 1, '(the test word "%s"; after %s s%s; suspends=%d)' % (r, t, '' if t is not None else '; ' + gone_why(b, had, others), ns))
            tb = wait(lambda: all(os.path.exists(os.path.join(n.cards, b + '.card')) and os.path.exists(os.path.join(n.cards, b + '.route')) for n in others), 120)
            said = open(v.log, encoding='utf-8', errors='replace').read().count('the system\'s suspend notice: the goodbye from')
            check('N3s the node is taken back after its wake: its .card and .route at every other node <= 120 s', tb is not None and v.p.poll() is None and said == 1,
                  '(after %s s; it runs on %s; said %d time(s); holding it now: %s)' % (tb, v.p.poll() is None, said, [n.i for n in others if os.path.exists(os.path.join(n.cards, b + '.card'))]))
        for n in nodes + ([relay] if relay else []):   # (round 345) N4's frame runs after N1-N3's nodes are gone; (round 349) and their relay
            try: n.p.kill()
            except Exception: pass
        if 'N3q' in ONLY: n3q_frame()   # (round 974) N3q-b: its own two nodes, after N1-N3's are gone (whatever N1-N3's way in gave)
        if want('N4') or want('N4b') or want('N4c'): n4_frame(want)
        if want('N5'): n5_frame()   # (round 438)
        if want('N6'): n6_frame()   # (round 441)
        if want('N6b'):   # (round 443) the members' folders of N6 moved aside first (kept)
            for x in os.listdir(OUT):
                if x[:1] == 'u' and os.path.isdir(os.path.join(OUT, x)) and want('N6'): shutil.move(os.path.join(OUT, x), os.path.join(OUT, 'n6-' + x))
            n6_frame(cut=True)
    finally:
        for p in procs:
            try: p.kill()
            except Exception: pass
        time.sleep(1.0)

for run in range(1, A.runs + 1):
    print('== run %d of %d' % (run, A.runs), flush=True); one_run(run)
k = sum(RES); print('== %d of %d checks pass (%s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
