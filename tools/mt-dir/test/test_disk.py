# Parts on disk, and a holder asked to load (docs\directory-spec.md 15; member-offer-spec 17; the audit's finding 10).
# Written 19 Nov 2026 with mt-node v9.5p, NOT RUN (gathered for the end). test_dirnet.py's frame: four nodes on 127.0.0.1,
# each behind its own full-cone home (natbox.py), the fake DHT of many nodes, one block 0-9 held and wanted by each; a part
# 10-19 on disk (D\disk.txt) at nodes 1 and 2 with the owner's load_on_ask 1, at node 3 with 0.
#   DK2 node 0's --dir-cards: the cards of nodes 1 and 2 carry field 20 naming 10-19, node 3's none, node 0's own none
#   DK3 `dir load-ask MODEL 10 19` at node 0: `ok asked 2` naming nodes 1 and 2; within 10 s their advice.json holds an
#       "asked" entry of 10-19 (load_on_ask 1), node 3's none; at once again: `busy`
#   DK4 node 0 wants 10-19: within 120 s its models.status line says "on_disk": [[10, 19, 2]]
#   DK5 (round 438, directory-spec 12.4; open item G.24 (a); mt-node v9.6u) that line's "states": one a block, 10-19's NOT_AVAILABLE
#       and 0-9's not, while its "state" is NOT_AVAILABLE (<= 120 s)
#   DK6 (round 438, 10.14, DIR-I71; open item G.33 (c); v9.6u) node 0 started again with MTL_TEST and MTD_TEST_VIEW_CAP=2 (its cards
#       folder's files of the run before moved aside to cards\prev-r438\: a run renames only the files it wrote): its view of 0-9
#       two of the three holders (<= 60 s, then 3 s unchanged); speeds.txt in its cards folder naming those two at 800 ms and the
#       third at 5 ms: within 10 s the third's .card there and two .card in all, its DIRSPEEDS line used=3
#   DK7 (round 522, 12.4's search flag, DIR-I74; mt-node v9.6y) node 0 drops 10-19 and wants it again: within 3 s its models.status
#       line's word for 10-19 "running" and "searching": true, 0-9's "no"; within 120 s 10-19's "none", "searching": false and its
#       states entry NOT_AVAILABLE; on a binary before v9.6y a NOTE line
#   python tools\mt-dir\test\test_disk.py BIN [--only DK2,DK3] [--card-exe ...\mt-card.exe]
# Ports 37800-38050 (the guide's 30000-48999; no other test uses them on 19 Nov). SKIP (exit 3) before v9.5p.
# (round 346, 20 Nov 2026: G.27 (w), the frame only, every case's check as it was) Every node runs --open (without a peer, an
# offer, --open or --card mt-node exits at its start, "no peer in"; and a member answers the others' dials by card only when
# open). The way in (none is reachable, so none announces on the DHT, M1): once every published card holds its field-11
# address node j (1-3) is invited with the cards of nodes 0..j-1 (an invitation comes one way, from those already in; node
# 0 none), all quit and start again on the cache their invitation wrote (10.8, DIR-I59: a held block's hints are its
# contacts at once; an invitation's hints wait for the 60 s know tick, G.27 (x)); the wants and DK2's 30 s come after that
# second start. (Round 346's first run invited each with the three others: every pair dialled each other at the same moment,
# both dials failed, "not reached in 20 s", again at each retry, and no swarm formed: named.) A ctl call to a node whose
# process has ended returns '' at once (a refused connect costs about 2 s here: 40 tries were 82 s). NAMED (round 346):
# node 0 holds 0-9 and wants it, so its one core is a member's, whose head view is empty (5c): its --dir-cards stays empty
# and DK2 cannot pass as written (an mt-node change, or DK2's own rule); DK3 and DK4 read the cores' views and pass.
import argparse, json, os, re, socket, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); LINK = os.path.join(HERE, '..', '..', 'mt-link', 'test')
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default='')
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', 'out', 'mt-card.exe'))
ap.add_argument('--out', default=''); A = ap.parse_args(); BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); ONLY = set(x for x in A.only.split(',') if x)
st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=120).stdout
if not re.search(r'parts on disk [A-Z]+ ok', st): print('SKIP: %s has no parts on disk (v9.5p)' % BIN); sys.exit(3)   # (round 725: the label PD since mt-node v9.7v, DK before; G.27 (bz))
DHT0, NDHT, STUNP, NB, UDP0, CTL0 = 37900, 64, 37980, 37800, 38020, 38040
MODEL = 'ef' * 16
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'disk-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 439: --out)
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
def want(c): return not ONLY or c in ONLY
def wait(pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(): return round(time.time() - t0, 2)
        time.sleep(0.25)
    return None
def fields(path):   # a card's fields (mt-card.h's wire: "DNC1" | length u16 | type u8 | length u16 | value ... | signature 64)
    try: w = open(path, 'rb').read()
    except OSError: return {}
    if len(w) < 70 or w[:4] != b'DNC1': return {}
    f = {}; o = 6; end = len(w) - 64
    while o + 3 <= end: t = w[o]; n = struct.unpack_from('<H', w, o + 1)[0]; f[t] = w[o + 3:o + 3 + n]; o += 3 + n
    return f
def disk_parts(path):
    v = fields(path).get(20, b''); return [(v[i:i + 16].hex(), struct.unpack_from('<H', v, i + 16)[0], struct.unpack_from('<H', v, i + 18)[0]) for i in range(0, len(v) - len(v) % 26, 26)]

class Node:
    def __init__(s, i, disk, ask):
        home = 201 + i; s.i = i; s.d = os.path.join(OUT, 'n%d' % i); s.own = os.path.join(s.d, 'own'); s.cards = os.path.join(s.d, 'cards')
        for x in (s.d, s.own, s.cards): os.makedirs(x, exist_ok=True)
        s.key = os.path.join(s.d, 'device.key'); s.ctl = CTL0 + i
        r = subprocess.run([CARD, 'make', s.key, os.path.join(s.own, '0-9.card'), '8', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=300',
                            'model=' + MODEL, 'split=0', 'last=9', 'width=4096', 'free=2', 'jd=0'], capture_output=True, text=True)
        m = re.search(r'key ([0-9a-f]{64})', r.stdout); s.dev = m.group(1) if m else ''
        if disk: open(os.path.join(s.d, 'disk.txt'), 'w').write('%s 10 19 4096 5\n' % MODEL)
        offer = os.path.join(s.d, 'offer.json'); open(offer, 'w').write('{"places": 2, "share_mb": 0, "load_on_ask": %d}\n' % (1 if ask else 0))
        s.args = [BIN, '--udp', str(UDP0 + i), '--ctl', '127.0.0.1:%d' % s.ctl, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                  '--dht-boot', '127.0.0.1:%d' % DHT0, '--bind', '127.%d.0.2' % home, '--device-key', s.key, '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8',
                  '--dir', s.d, '--dir-own', s.own, '--dir-cards', s.cards, '--offer', offer, '--open']   # (round 346: --open, the header)
        s.env = {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home), 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'}
        s.p = start(s.args, os.path.join(OUT, 'n%d.out' % i), s.env); BY_CTL[s.ctl] = s
    def restart(s): s.p = start(s.args, os.path.join(OUT, 'n%d-r1.out' % s.i), s.env)   # (round 346) the same folder, key, cards and ports; its own log
    def pub(s):
        try: return open(os.path.join(s.d, 'pub', '0-9.card'), 'rb').read()
        except OSError: return b''
    def card_of(s, other): return os.path.join(s.cards, '%s-0-9.card' % other.dev)
    def advice(s):
        try: return json.load(open(os.path.join(s.d, 'advice.json')))
        except (OSError, ValueError): return {}

try:
    start([sys.executable, os.path.join(HERE, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
    start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
    for h in (201, 202, 203, 204):
        start([sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--q133', '0', '--openers', '0',
               '--log', os.path.join(OUT, 'natbox-%d.log' % h)], os.path.join(OUT, 'natbox-%d.out' % h))
    time.sleep(1.0)
    nodes = [Node(0, False, False), Node(1, True, True), Node(2, True, True), Node(3, True, False)]; time.sleep(1.0)
    # (round 346) the way in (the header): every card with its address, node j invited with the cards of nodes 0..j-1, quit, started again
    t11 = wait(lambda: all(n.p.poll() is None and 11 in fields(os.path.join(n.d, 'pub', '0-9.card')) for n in nodes), 30); replies = []; exits = []
    if t11 is not None and all(n.dev for n in nodes):
        cards = dict((n.i, n.pub()) for n in nodes)
        for n in nodes[1:]:
            part = [cards[m.i] for m in nodes[:n.i]]; f = os.path.join(n.d, 'invite.bin')
            open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part)); replies.append(ctl(n.ctl, 'dir invite ' + f).strip())
        for n in nodes: ctl(n.ctl, 'quit')
        for n in nodes:
            try: exits.append(n.p.wait(15))
            except subprocess.TimeoutExpired: n.p.kill(); exits.append('killed after 15 s')
        for n in nodes: n.restart()
        time.sleep(1.0)
    print('       (the way in, round 346: addresses after %s s; invitations of nodes 1-3 %s; quit exits %s)' % (t11, replies, exits), flush=True)
    ready = t11 is not None and replies == ['ok 1', 'ok 2', 'ok 3']
    if not ready: check('DK setup: the four run, publish a card with its address <= 30 s, nodes 1-3 take an invitation of the nodes before them and all start again', False, '(running %s)' % [n.i for n in nodes if n.p.poll() is None])
    else:
        for n in nodes: ctl(n.ctl, 'dir want %s 0 9' % MODEL)
    n0 = nodes[0]
    t = wait(lambda: all(os.path.exists(n0.card_of(n)) for n in nodes[1:]), 30) if ready else None
    if ready and want('DK2'):
        parts = {n.i: disk_parts(n0.card_of(n)) for n in nodes[1:]}
        ok = t is not None and all(parts[i] == [(MODEL, 10, 19)] for i in (1, 2)) and parts[3] == [] and disk_parts(os.path.join(n0.d, 'pub', '0-9.card')) == []
        check('DK2 field 20: nodes 1 and 2 name 10-19 (load_on_ask 1), node 3 none (0), node 0 none', ok, '(cards after %s s: %s)' % (t, parts))
    if ready and want('DK3'):
        a = ctl(n0.ctl, 'dir load-ask %s 10 19' % MODEL).strip()
        names = set(a.split()[3].split(',')) if a.startswith('ok asked 2 ') and len(a.split()) == 4 else set()
        ok1 = names == {nodes[1].dev[:16], nodes[2].dev[:16]}
        def asked(n): return any(x.get('first') == 10 and x.get('last') == 19 and x.get('load_on_ask') == 1 and x.get('asked', 0) >= 1 for x in n.advice().get('asked', []))
        t3 = wait(lambda: asked(nodes[1]) and asked(nodes[2]), 10)
        none3 = not nodes[3].advice().get('asked')
        b = ctl(n0.ctl, 'dir load-ask %s 10 19' % MODEL).strip()
        check('DK3 load-ask: ok asked 2 (nodes 1 and 2); their advice.json asked entries <= 10 s, node 3 none; again at once: busy', ok1 and t3 is not None and none3 and b.startswith('busy'), '(%s | after %s s | %s)' % (a, t3, b))
    if ready and want('DK4'):
        ctl(n0.ctl, 'dir want %s 10 19' % MODEL)
        def od():
            try:
                for l in open(os.path.join(n0.d, 'models.status')):
                    if MODEL in l and '"on_disk": [[10, 19, 2]]' in l: return True
            except OSError: pass
            return False
        t4 = wait(od, 120)
        check('DK4 models.status of a block no holder loaded, two hold it on disk: "on_disk": [[10, 19, 2]] <= 120 s', t4 is not None, '(after %s s)' % t4)
    if ready and want('DK5'):   # (round 438, 12.4) each block's own state
        if not want('DK4'): ctl(n0.ctl, 'dir want %s 10 19' % MODEL)
        def st5():
            try:
                for l in open(os.path.join(n0.d, 'models.status')):
                    if MODEL not in l: continue
                    d = json.loads(l); bl = d.get('blocks', []); ss = d.get('states', [])
                    if not bl or len(ss) != len(bl): return None
                    by = dict(((b[0], b[1]), x) for b, x in zip(bl, ss))
                    if by.get((10, 19)) == 'NOT_AVAILABLE' and by.get((0, 9)) not in (None, 'NOT_AVAILABLE') and d.get('state') == 'NOT_AVAILABLE': return (d.get('state'), sorted(by.items()))
            except (OSError, ValueError): pass
            return None
        t5 = wait(lambda: st5() is not None, 120); r5 = st5()
        last5 = ''
        try: last5 = [l.strip() for l in open(os.path.join(n0.d, 'models.status')) if MODEL in l][-1][:300]
        except (OSError, IndexError): pass
        check('DK5 models.status\'s states: one a block, 10-19 NOT_AVAILABLE and 0-9 not, the line NOT_AVAILABLE (directory-spec 12.4) <= 120 s', t5 is not None, '(after %s s: %s; the line %s)' % (t5, r5, last5))
    if ready and want('DK7'):   # (round 522, 12.4's search flag, DIR-I74)
        new7 = 'the search flag SF ok' in st
        def line7():
            try:
                for l in open(os.path.join(n0.d, 'models.status')):
                    if MODEL in l: return json.loads(l)
            except (OSError, ValueError): pass
            return None
        def w7(d, blk, key='search'):
            if not d: return None
            for b, w in zip(d.get('blocks', []), d.get(key, [])):
                if (b[0], b[1]) == blk: return w
            return None
        ctl(n0.ctl, 'dir drop %s 10 19' % MODEL); time.sleep(3.0); ctl(n0.ctl, 'dir want %s 10 19' % MODEL)
        ta7 = wait(lambda: (lambda d: w7(d, (10, 19)) == 'running' and d.get('searching') is True and w7(d, (0, 9)) == 'no')(line7()), 3)
        tb7 = wait(lambda: (lambda d: w7(d, (10, 19)) == 'none' and d.get('searching') is False and w7(d, (0, 9)) == 'no' and w7(d, (10, 19), 'states') == 'NOT_AVAILABLE')(line7()), 120)
        d7 = line7() or {}; det7 = '(running and searching after %s s; none after %s s; the line now: search %s, searching %s, states %s)' % (ta7, tb7, d7.get('search'), d7.get('searching'), d7.get('states'))
        if new7: check('DK7 the search flag: 10-19 "running" and searching <= 3 s after its want, "none", searching false and NOT_AVAILABLE <= 120 s, 0-9 "no" (DIR-I74)', ta7 is not None and tb7 is not None, det7)
        else: print('NOTE DK7 written down on a binary before v9.6y: %s' % det7, flush=True)
    if ready and want('DK6'):   # (round 438, 10.14) the block layer's step times in the view's order
        ctl(n0.ctl, 'quit')
        try: n0.p.wait(15)
        except subprocess.TimeoutExpired: n0.p.kill()
        prev = os.path.join(n0.cards, 'prev-r438'); os.makedirs(prev, exist_ok=True)
        for f in os.listdir(n0.cards):
            if os.path.isfile(os.path.join(n0.cards, f)): os.replace(os.path.join(n0.cards, f), os.path.join(prev, f))   # (moved, never deleted)
        n0.env = dict(n0.env, MTL_TEST='1', MTD_TEST_VIEW_CAP='2'); n0.p = start(n0.args, os.path.join(OUT, 'n0-r2.out'), n0.env); BY_CTL[n0.ctl] = n0
        time.sleep(1.0); ctl(n0.ctl, 'dir want %s 0 9' % MODEL)
        hold = lambda: set(n.i for n in nodes[1:] if os.path.exists(n0.card_of(n)))
        t6a = wait(lambda: len(hold()) == 2, 60); time.sleep(3.0); h1 = hold()
        t6 = None; sp = ''; fast = None
        if t6a is not None and len(h1) == 2:
            fast = [n for n in nodes[1:] if n.i not in h1][0]; now6 = int(time.time())
            lines = ['%s %s 0 9 800 %d' % (nodes[i].dev, MODEL, now6) for i in sorted(h1)] + ['%s %s 0 9 5 %d' % (fast.dev, MODEL, now6)]
            tmp = os.path.join(n0.cards, 'speeds.txt.tmp'); open(tmp, 'w', newline='\n').write('\n'.join(lines) + '\n'); os.replace(tmp, os.path.join(n0.cards, 'speeds.txt'))
            t6 = wait(lambda: fast.i in hold() and len(hold()) == 2, 10)
            sp = next((l for l in ctl(n0.ctl, 'dir status').splitlines() if l.startswith('DIRSPEEDS')), '')
        check('DK6 the step times in the view\'s order (10.14, DIR-I71): capped at 2, the third holder given 5 ms against the two at 800 ms takes a place <= 10 s, DIRSPEEDS used=3',
              t6 is not None and 'used=3' in sp, '(the capped view after %s s: nodes %s; the third (node %s) in after %s s; now %s; %s)' % (t6a, sorted(h1), fast.i if fast else None, t6, sorted(hold()), sp.strip()))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    time.sleep(1.0)
k = sum(RES); print('== %d of %d checks pass (%s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
