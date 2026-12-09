# Round 974 (open item B.45; docs\plans\03-directory.md 03.8's TESTS; docs\directory-spec.md 10.2-10.4; docs\block-layer-spec.md
# "the route beside a card"): DC1-DC6 with mt-node writing the folder. WRITTEN, NOT RUN.
# The block suite's DC1-DC6 (tools\mt-block\suite\run_suite.py) give mt-block a folder made by hand: cards written by the members
# or by mt-card, a .route written by the test. Here real mt-node processes make it: each member's node publishes the member's
# hand-over card (--dir-own), the head's node (--dir-cards, `dir want`) takes the cards from the swarm, dials each one's door and
# writes KEY-FIRST-LAST.card and .route; mt-block's head reads that folder (MT_BLOCK_CARDS).
# Lone nodes on 127.0.0.201-229, outside every home (MTL_TEST_PUBLIC), fake_dht.py, two STUN fakes, as test_friends.py starts them.
#
# The folder half (always run; no model, no mt-block): the members' "block servers" are echo servers at their door ports and
# their hand-over cards are made by mt-card, on a block of a model hash of the test's own.
#   DC1f two members' nodes publish their cards; the head's node wants the block: within 60 s its folder holds each key's .card
#        and a .route of four tokens (IP PORT NET OWN) with NET 127.0 and OWN 0; `mt-card check` says OK with the member's key
#        for each file; an echo through each route whole (the route's map reaches the member's door)
#   DC2f DIR-I9: a hand-over card signed by another key in a member's --dir-own: its node says it is refused ("another key"),
#        publishes nothing for it, and nothing of that key reaches the head's folder (the block is wanted) in 8 s
#   DC3f hand-over cards that fail a check in a member's --dir-own (one expired, one whose proof is under --dir-dmin, one file
#        that is no card): each refused and said once by its node, none published, none in the head's folder; `dir feed` (the
#        test switch) of the expired and the weak card at the head's node: `bad`, no file. (With --dmin under 5 the weak card
#        is left out and said.)
#   DC4f two cards of one key, one block, one sequence and other bytes fed to the head's node (`dir feed`, the test switch: no
#        member of this frame signs twice): the first is written as a .card; the second is answered TWICE, the node says both
#        are dropped, the .card is renamed .card.gone within 2.5 s and no .card of that key is left
#   DC5f the route, not field 11: a folder card's field 11 never names the member's door (it names its node's link address,
#        where no block server listens), its field 18 is the door's port, and the .route's address is a map of the head's node
#        (127.0.1.x) that is not the door's own address
#   DC6f a member's hand-over file is moved aside (the test's own file): its node says GONE; at the head's folder its .card and
#        .route are renamed .card.gone and .route.gone within 90 s (the seconds are what the run shows), the other member's stay
# The model half (--block EXE --model FILE; without them each is reported SKIPPED, never PASS): real mt-block members behind
# the nodes (their key file is their node's --device-key; their door is their own port), a reference text first (a head with
# one member given, no cards), then heads that read the folder the head's node wrote. Every model process starts under the
# lab's memory guard (tools\mt-block\suite\memguard.py: its cap and its poll) and a watchdog ends everything under 3 GB free.
#   DC1  a (given at the start; carded too) and b (carded alone): the head takes b from its card: a CARD line of b's key, b
#        joins at the route's address, exit 0, the text the reference's
#   DC5  (the same run) b's CARD line names the .route's IP:PORT and "network NET, own 0" with the .route's NET; b joined at
#        that port
#   DC2  a card by another key (made by mt-card with a node's key) whose door is member c's port: the folder holds it with a
#        route; the head says c "shows another key than its card's" at that route and never joins it; the text the reference's
#   DC6  a slow lead given at the start and killed at step 100; while the head runs (after step 10) b's hand-over file is moved
#        aside: its .card.gone at the head's folder, then the head's "left the folder" line within 2.5 s of it; b never joins
#        after; the replacement is a (carded, slower by its card: MT_BLOCK_TEST_T1_MS, a test switch); the text the reference's
#   DC3 and DC4 have no model half here: with a node writing the folder the refused cards never reach it (DC3f, DC4f); what
#   mt-block does with a bad card in its folder stays the suite's DC3, DC4 and DC7 (a folder made by hand).
# What no case can know before its first run is said in each case's comment.
#   python test_dirblock.py NODE_EXE [--card-exe ..\..\mt-dir\out\mt-card.exe] [--block MT_BLOCK_EXE --model FILE [--part FILE] [--part-layers A:B]]
#          [--only DC1f,DC6] [--dmin 8] [--port0 33400] [--out DIR] [--json out.json]
# Ports 33400-33499 (no other test of the lab names them). The key files are the test's own throwaway keys in its folder: never
# printed (the first 16 hex of a public key at most).
import argparse, hashlib, json, os, re, shutil, socket, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument('bin')
ap.add_argument('--card-exe', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--block', default=''); ap.add_argument('--model', default='')   # the model half: mt-block's binary and the head's model file (no default: a path is given, never assumed)
ap.add_argument('--part', default=''); ap.add_argument('--part-layers', default='')   # the members' file (default: the model itself) and its layers 'A:B' when it is a part file (the suite's LAB_SUITE_PART_LAYERS)
ap.add_argument('--split', type=int, default=25); ap.add_argument('--member-gb', type=float, default=9.0); ap.add_argument('--head-gb', type=float, default=18.0)
ap.add_argument('--only', default=''); ap.add_argument('--dmin', type=int, default=8); ap.add_argument('--port0', type=int, default=33400)
ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
AR = ap.parse_args()
FOLDER = ['DC1f', 'DC2f', 'DC3f', 'DC4f', 'DC5f', 'DC6f']; MODELC = ['DC1', 'DC5', 'DC2', 'DC6']
ONLY = [w for w in AR.only.split(',') if w]
if [w for w in ONLY if w not in FOLDER + MODELC]: sys.exit('--only takes %s: not %s' % (', '.join(FOLDER + MODELC), AR.only))
if not 30000 <= AR.port0 <= 48900: sys.exit('--port0: the test ports are 30000-48999')
BIN = os.path.abspath(AR.bin); CARD = os.path.abspath(AR.card_exe); D = AR.dmin
OUT = os.path.abspath(os.path.join(AR.out or HERE, 'dirblock-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
P0 = AR.port0; DHTP, STUNP = P0 + 1, P0 + 10
MODELF = 'd1' * 16   # the folder half's model hash (the test's own)
procs = []; RES = []; RJ = {}
def Fp(n): return os.path.join(OUT, n)
def want(c): return not ONLY or c in ONLY
def check(name, ok, detail): RES.append((name, 'PASS' if ok else 'FAIL')); RJ[name] = {'ok': bool(ok), 'detail': detail}; print('%-7s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def skipped(name, why): RES.append((name, 'SKIPPED')); RJ[name] = {'ok': None, 'skipped': why}; print('%-7s %s  %s' % ('SKIPPED', name, why), flush=True)
def start(args, out, env=None, clean=True):
    e = dict(os.environ)
    if clean:
        for k in list(e):
            if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)   # (each node gets only the switches named here)
        e.update({'MTL_TEST': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTL_TEST_NET4_BITS': '32'})   # (test switches, each named in mt-node's list)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line, tmo=3.0):
    t_end = time.time() + 10.0
    while time.time() < t_end:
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
def wait(pred, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
def log(path):
    try: return open(path, encoding='utf-8', errors='replace').read()
    except OSError: return ''
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, timeout=120)
def keys(f):   # (device key, link key) by mt-node's own reading
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True, timeout=60).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def newkey(tag): kf = Fp(tag + '.key'); card('proof', kf, D); return kf, keys(kf)[0]   # mt-card makes the key file when absent (the format mt-node's --device-key and mt-block's MT_BLOCK_KEY_FILE read)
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
def fields(b):   # a card's fields (directory-spec 4a: a 6-byte header, then type u8 | length u16 | value, the signature's 64 bytes last)
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; k = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + k]; o += 3 + k
    return f
def hand(keyf, out, d, model, a, z, door, width=4096, **kw):   # a member's hand-over card made by mt-card: its field 11 names the block server's own address (the door)
    f = {'model': model, 'split': a, 'last': z, 'width': width, 'kind': 'cpu-test', 'free': 2, 'jd': 0, 'addr': '127.0.0.1:%d' % door, 'version': 95, 'ttl': 3600, 'seq': int(time.time() * 1000)}
    f.update(kw); tmp = out + '.tmp'; r = card('make', keyf, tmp, d, *['%s=%s' % kv for kv in f.items()])
    if r.returncode == 0: os.replace(tmp, out)
    return r.returncode == 0

class Node:   # one mt-node: a member's (its --dir-own folder, its door) or a head's (--dir-cards, its day card)
    def __init__(s, tag, i, ip, keyf, door=None, head=False):
        s.tag, s.ip, s.udp, s.ctl = tag, ip, P0 + 30 + 2 * i, P0 + 31 + 2 * i
        s.key = keyf; s.dev, s.link = keys(keyf); s.d = Fp(tag + '-dir'); s.own = ''; s.cards = ''
        args = [BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.key, '--dir', s.d, '--bind', ip, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                '--dht-boot', '127.0.0.1:%d' % DHTP, '--dir-kind', '1', '--dir-dmin', str(D)]
        if door is not None: s.own = Fp(tag + '-own'); os.makedirs(s.own, exist_ok=True); args += ['--dir-own', s.own, '--open', '--open-ports', str(door)]
        else: args += ['--relay-offer', 'off']   # (as test_friends' nodes: a member's offer is the default, a head's is off)
        if head: s.cards = Fp(tag + '-cards'); args += ['--dir-cards', s.cards, '--card', os.path.join(s.d, 'day.card')]
        s.out = Fp(tag + '.out'); s.p = start(args, s.out)
    def pub(s, name): return os.path.join(s.d, 'pub', name)
    def stop(s):
        try: s.p.kill(); s.p.wait(5)
        except Exception: pass
def pub_ready(n, name):   # its published card names its field-11 address
    try: return 11 in fields(open(n.pub(name), 'rb').read())
    except OSError: return False
def stem_of(head, dev, gone=False):   # the folder's file of a key (the node names it KEY-FIRST-LAST; found by its bytes, whatever its name): its path without .card
    ext = '.card.gone' if gone else '.card'
    try: names = sorted(os.listdir(head.cards))
    except OSError: return ''
    for nm in names:
        if not nm.endswith(ext): continue
        try: b = open(os.path.join(head.cards, nm), 'rb').read()
        except OSError: continue
        if bytes.fromhex(dev) in b: return os.path.join(head.cards, nm[:-len(ext)])
    return ''
def cards_of(head, dev):   # how many .card files of the folder hold that key
    n = 0
    try: names = os.listdir(head.cards)
    except OSError: return 0
    for nm in names:
        if not nm.endswith('.card'): continue
        try: n += 1 if bytes.fromhex(dev) in open(os.path.join(head.cards, nm), 'rb').read() else 0
        except OSError: pass
    return n
def route_at(stem):   # a .route's tokens (IP PORT NET OWN, a fifth `relay`), or None
    try: w = open(stem + '.route').read().split()
    except OSError: return None
    return w if len(w) in (4, 5) else None
def in_view(head, dev): st = stem_of(head, dev); return bool(st) and route_at(st) is not None
def said(n, text): return log(n.out).count(text)

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_dirblock: the node or mt-card is missing (NODE_EXE, --card-exe)')
MODEL_ON = bool(AR.block and AR.model)
if (AR.block or AR.model) and not MODEL_ON: sys.exit('test_dirblock: the model half takes both --block and --model')
if MODEL_ON and (not os.path.exists(AR.block) or not os.path.exists(AR.model) or (AR.part and not os.path.exists(AR.part))): sys.exit('test_dirblock: --block, --model or --part names no file')
start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], Fp('dht.out'), clean=False)
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], Fp('stun1.out'), clean=False)
start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.2'], Fp('stun2.out'), clean=False)
time.sleep(0.7)

def folder_half():
    # It cannot know before its first run: whether a node started with --dir-dmin 8 (the lab's other tests give 0) makes its day card and takes the cards as with 0
    # (--dmin 0 is the way back; DC3f's weak card is then left out); how long the swarm takes to bring two cards to a head (60 s allowed, test_friends' bound).
    EA, EB = P0 + 20, P0 + 21; echo_srv(EA); echo_srv(EB)
    kA, dA = newkey('fA'); kB, dB = newkey('fB'); kH, dH = newkey('fH'); kX, dX = newkey('fX'); k4, d4 = newkey('f4')
    NA = Node('fNA', 0, '127.0.0.201', kA, door=EA); NB = Node('fNB', 1, '127.0.0.202', kB, door=EB)
    okA = hand(kA, os.path.join(NA.own, '0-15.card'), D, MODELF, 0, 15, EA); okB = hand(kB, os.path.join(NB.own, '0-15.card'), D, MODELF, 0, 15, EB)
    NH = Node('fNH', 2, '127.0.0.203', kH, head=True); time.sleep(1.0)
    wants = [ctl(NH.ctl, 'dir want %s %d %d' % (MODELF, a, z)).strip() for a, z in ((0, 15), (16, 31), (32, 47), (48, 63))]
    tp, _ = wait(lambda: pub_ready(NA, '0-15.card') and pub_ready(NB, '0-15.card'), 30)
    tv, _ = wait(lambda: in_view(NH, dA) and in_view(NH, dB), 60)
    sA, sB = stem_of(NH, dA), stem_of(NH, dB); rA, rB = (route_at(sA) if sA else None), (route_at(sB) if sB else None)
    if want('DC1f'):
        chk = [card('check', s + '.card', D).stdout.strip() if s else 'NO FILE' for s in (sA, sB)]
        eA = bool(rA) and echo_through(rA[0], rA[1]); eB = bool(rB) and echo_through(rB[0], rB[1])
        names = [os.path.basename(s) for s in (sA, sB)]; named = names == ['%s-0-15' % dA, '%s-0-15' % dB]
        check('DC1f', okA and okB and all(w.startswith('ok') for w in wants) and tp is not None and tv is not None and chk[0].startswith('OK key ' + dA) and chk[1].startswith('OK key ' + dB)
              and bool(rA) and bool(rB) and len(rA) == 4 and len(rB) == 4 and rA[2] == '127.0' and rB[2] == '127.0' and rA[3] == '0' and rB[3] == '0' and eA and eB,
              'the hand-over cards made %s %s; dir want %s; both published with field 11 after %s s; both keys\' .card and .route in the head\'s folder after %s s (60); named KEY-0-15 %s (shown, not judged: mt-block reads every .card, whatever its name); mt-card check: %s; '
              'the routes %s %s (NET 127.0, OWN 0, four tokens wanted); an echo through each %s %s' % (okA, okB, wants, tp, tv, named, [c[:14] for c in chk], rA, rB, eA, eB))
    if want('DC5f'):
        det = []; ok5 = bool(sA) and bool(sB) and bool(rA) and bool(rB)
        for s, r, door in ((sA, rA, EA), (sB, rB, EB)):
            if not s or not r: det.append('no file'); continue
            f = fields(open(s + '.card', 'rb').read()); a11 = f.get(11, b''); ents = [a11[o + 5:o + 7] for o in range(0, len(a11) - 6, 7) if a11[o] == 4]
            door11 = any(int.from_bytes(e, 'little') == door or int.from_bytes(e, 'big') == door for e in ents)
            f18 = f.get(18, b''); door18 = len(f18) == 2 and door in (int.from_bytes(f18, 'little'), int.from_bytes(f18, 'big'))
            mapped = r[0].startswith('127.0.1.') and (r[0], int(r[1])) != ('127.0.0.1', door)
            ok5 = ok5 and bool(ents) and not door11 and door18 and mapped
            det.append('field 11 holds %d IPv4 entries, the door\'s port among them %s; field 18 is the door\'s port %s; the route %s:%s a map of the node %s' % (len(ents), door11, door18, r[0], r[1], mapped))
        check('DC5f', ok5, '; '.join(det))
    if want('DC2f'):   # It cannot know before its first run: nothing (the refusal's words are dir_handover_why's)
        okx = hand(kX, os.path.join(NA.own, '16-31.card'), D, MODELF, 16, 31, EA); time.sleep(8.0)
        ref = said(NA, 'DIR: the hand-over card 16-31.card is refused: it is by another key than --device-key\'s (DIR-I9)')
        check('DC2f', okx and ref == 1 and not os.path.exists(NA.pub('16-31.card')) and not stem_of(NH, dX),
              'a card by another key in the member\'s --dir-own (made %s): its node said the refusal %d time(s) (1), published it %s, a card of that key in the head\'s folder after 8 s %s'
              % (okx, ref, os.path.exists(NA.pub('16-31.card')), bool(stem_of(NH, dX))))
    if want('DC3f'):   # It cannot know before its first run: the words of each refusal (shown, not judged: mt-card's check gives them); whether `dir feed` reads a path with this folder's letters
        now = int(time.time()); ex = os.path.join(NB.own, '16-31.card'); wk = os.path.join(NB.own, '32-47.card'); jk = os.path.join(NB.own, '48-63.card')
        ok_e = hand(kB, ex, D, MODELF, 16, 31, EB, issued=now - 400, ttl=300); weak = D >= 5; ok_w = hand(kB, wk, D - 4, MODELF, 32, 47, EB) if weak else True
        open(jk + '.tmp', 'wb').write(b'this is not a card' * 8); os.replace(jk + '.tmp', jk); time.sleep(8.0)
        lg = log(NB.out); why = {nm: re.findall(r'DIR: the hand-over card %s is refused: (.*)' % re.escape(nm), lg) for nm in ['16-31.card', '48-63.card'] + (['32-47.card'] if weak else [])}
        pubs = [nm for nm in why if os.path.exists(NB.pub(nm))]
        f1 = ctl(NH.ctl, 'dir feed %s' % ex).strip(); f2 = ctl(NH.ctl, 'dir feed %s' % wk).strip() if weak else 'bad (left out)'
        time.sleep(2.5); n_b = cards_of(NH, dB)
        check('DC3f', ok_e and ok_w and all(len(v) == 1 for v in why.values()) and not pubs and f1.startswith('bad') and f2.startswith('bad') and n_b == 1,
              'an expired card, %s and a file that is no card in the member\'s --dir-own: each refused once by its node %s; published %s; `dir feed` of the expired one %r, of the weak one %r; '
              'the cards of that key in the head\'s folder %d (1: its good one alone)' % ('one of proof %d under the minimum %d' % (D - 4, D) if weak else 'no weak one (--dmin under 5: left out)', {k: [x[:50] for x in v] for k, v in why.items()}, pubs, f1[:60], f2[:60], n_b))
    if want('DC4f'):   # It cannot know before its first run: whether a card made by mt-card alone (a loopback field 11, a link key of no node) passes the head node's five steps when fed;
        # the case FAILS at its first feed with the node's answer if not
        sq = int(time.time() * 1000); one, two = Fp('f4-one.card'), Fp('f4-two.card'); lk = os.urandom(32).hex()
        m1 = hand(k4, one, D, MODELF, 0, 15, P0 + 22, seq=sq, kind='one', link=lk); m2 = hand(k4, two, D, MODELF, 0, 15, P0 + 22, seq=sq, kind='two', link=lk)
        a1 = ctl(NH.ctl, 'dir feed %s' % one).strip(); t1, _ = wait(lambda: bool(stem_of(NH, d4)), 2.5, 0.1)
        a2 = ctl(NH.ctl, 'dir feed %s' % two).strip(); t2, _ = wait(lambda: bool(stem_of(NH, d4, gone=True)) and not stem_of(NH, d4), 2.5, 0.1)
        tw = said(NH, 'DIR: a key signed two cards with one sequence (TWICE): both dropped')
        check('DC4f', m1 and m2 and a1.startswith('ok') and t1 is not None and 'TWICE' in a2 and t2 is not None and tw == 1,
              'two cards of one key, one block, one sequence (made %s %s): the first fed %r, its .card in the folder after %s s (2.5); the second fed %r, its .card.gone and no .card after %s s (2.5); the node said TWICE %d time(s) (1)'
              % (m1, m2, a1[:40], t1, a2[:40], t2, tw))
    if want('DC6f'):   # It cannot know before its first run: how long the swarm takes to take a card out of a head's view once its member's node stops answering for it
        # (the node's own GONE is within its 2 s look; LEAVE and SWIM decide the rest: 90 s allowed, the seconds shown)
        own = os.path.join(NB.own, '0-15.card'); stB = stem_of(NH, dB); os.replace(own, own + '.aside'); t0 = time.time()
        tg, _ = wait(lambda: said(NB, 'DIR: the published card 0-15.card is GONE') >= 1, 6)
        th, _ = wait(lambda: bool(stB) and os.path.exists(stB + '.card.gone') and not os.path.exists(stB + '.card'), 90)
        time.sleep(1.0); rg = bool(stB) and os.path.exists(stB + '.route.gone') and not os.path.exists(stB + '.route')
        check('DC6f', bool(stB) and tg is not None and th is not None and rg and in_view(NH, dA),
              'the member\'s hand-over file moved aside: its node said GONE after %s s (6); at the head\'s folder its .card.gone and no .card after %s s (90; DIR-I8\'s 2 s count from the view), its .route.gone and no .route %s; the other member\'s card and route still there %s'
              % (tg, th, rg, in_view(NH, dA)))
    for n in (NA, NB, NH): n.stop()

# ---- the model half: the suite's own ways (run_suite.py's Member, head and parse), kept small
def model_half():
    sys.path.insert(0, os.path.join(HERE, '..', '..', 'mt-block', 'suite'))
    from memguard import guard, avail_gb   # (its import puts this process and every process started after under the lab's memory cap)
    stopnow = [False]
    def watchdog():   # every process ended at once if the free memory falls under 3 GB (no paging under a model)
        while not stopnow[0]:
            if avail_gb() < 3.0:
                stopnow[0] = True
                for p in procs:
                    try: p.kill()
                    except Exception: pass
                print('WATCHDOG: under 3 GB free: every process ended, the model half stops', flush=True); return
            time.sleep(0.5)
    threading.Thread(target=watchdog, daemon=True).start()
    EXE = os.path.abspath(AR.block); MODEL = os.path.abspath(AR.model); PART = os.path.abspath(AR.part) if AR.part else MODEL
    nowipe = {} if 'r278c' in os.path.basename(os.path.dirname(EXE)) else {'MT_BLOCK_TEST_NOWIPE_OK': '1'}   # decision 131: a member of a binary outside the release folders serves only with the test switch
    live = []
    class Member:
        def __init__(s, port, tag, env=None):
            s.port, s.tag = port, tag; e = {'LLAMA_MT_PART': '4:%d' % AR.split, 'MT_BLOCK_SHARE_WEIGHTS': '1'}; e.update(nowipe); e.update(env or {})
            if AR.part_layers: e['LLAMA_MT_PART_LAYERS'] = AR.part_layers
            guard(AR.member_gb if not any(m.alive() for m in live) else 1.0, 'member ' + tag); live.append(s)
            s.out = Fp(tag + '.txt'); ee = dict(os.environ); ee.update(e)
            s.p = subprocess.Popen([EXE, 'member', PART, str(AR.split), str(port)], stdout=open(s.out, 'w'), stderr=open(s.out + '.err', 'w'), env=ee); procs.append(s.p)
            wait(lambda: 'MEMBER ready' in log(s.out) or s.p.poll() is not None, 240, 0.5); t = log(s.out); s.ready = 'MEMBER ready' in t
            m = re.search(r'block ([0-9a-f]{32})', t); s.block = m.group(1) if m else ''
            m = re.search(r'layers (\d+)-(\d+), width (\d+)', t); s.split, s.last, s.width = (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (AR.split, 0, 0)
            m = re.search(r'MEMBER key: ([0-9a-f]{64})', t); s.key = m.group(1) if m else ''
        def alive(s): return s.p.poll() is None
        def kill(s):
            try: s.p.kill()
            except Exception: pass
    def head(tag, ports, n_gen=128, env=None, faults=None, wait_end=True):
        e = dict(os.environ); e.setdefault('MT_BLOCK_PAUSE_MAX_S', '10'); e.update({'MT_BLOCK_FLUSH': '1'}); e.update(env or {})
        guard(AR.head_gb, 'head ' + tag); out = Fp(tag + '.txt')
        p = subprocess.Popen([EXE, 'head', MODEL, str(AR.split), str(n_gen), out, ','.join(str(x) for x in ports)] + ([faults] if faults else []), stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=e); procs.append(p)
        if not wait_end: return p, out
        try: p.wait(900)
        except subprocess.TimeoutExpired: p.kill(); return None, out
        return p.returncode, out
    def parse(out):
        t = log(out); i = t.find('\nTEXT '); text = t[i + 6:] if i >= 0 else None
        ev = [ln for ln in t[:i if i >= 0 else len(t)].splitlines() if ln.startswith('step ') or ln.startswith(('PROMOTE', 'RELEASE', 'TIMED', 'KILL', 'FREEZE', 'END', 'RESUME', 'CHECKED', 'RETRACT', 'REDO', 'CHECK ', 'PENALTY', 'CLEAN', 'LATE OUTVOTE', 'UNCHECKED', 'EXAM', 'CARD', 'ROUTE'))]   # (run_suite.py's events, and ROUTE)
        return text, ev
    def joins_at(ev, port): return [x for x in ev if ' joins: ' in x and 'port %d)' % port in x and 'given at the start' not in x]
    def cenv(folder, **kw): e = {'MT_BLOCK_CARDS': folder, 'MT_BLOCK_CARD_DMIN': str(D), 'MT_BLOCK_WANT': '2', 'MT_BLOCK_LAG': '1000'}; e.update(kw); return e
    # It cannot know before its first run: whether mt-block reads a key file made by mt-card (the suite goes the other way: mt-block makes it, mt-card reads it);
    # whether a node publishes a hand-over file named m.card (the lab's others are named FIRST-LAST.card; nothing in dir_own_tick reads the name);
    # whether mt-block's own card (MT_BLOCK_CARD_OUT, its field 11 its own port) passes its node's hand-over checks and gives field 18 the door;
    # whether a head given a member at the start and holding the same key's card at a route keeps one candidate of it (DC1's a).
    PA, PB, PC, PL = P0 + 70, P0 + 71, P0 + 72, P0 + 73
    kA, dA = newkey('mA'); kB, dB = newkey('mB'); kC, dC = newkey('mC'); kH, dH = newkey('mH'); kN, dN = newkey('mN')
    NA = Node('mNA', 10, '127.0.0.211', kA, door=PA); NB = Node('mNB', 11, '127.0.0.212', kB, door=PB); NH = Node('mNH', 12, '127.0.0.213', kH, head=True)
    stage = Fp('mB-staged.card'); ownB = os.path.join(NB.own, 'm.card'); handing = [True]
    def hand_over():   # b's own card reaches its node's folder by this copy (b writes its card again every 20 s: written straight into the folder, a file moved aside would come back);
        # a stand-in of the test for the member writing there, named; stopped at DC6's leave
        while handing[0]:
            try:
                if os.path.exists(stage): shutil.copyfile(stage, ownB + '.tmp'); os.replace(ownB + '.tmp', ownB)
            except OSError: pass
            time.sleep(3.0)
    a = Member(PA, 'm-a', {'MT_BLOCK_KEY_FILE': kA, 'MT_BLOCK_CARD_OUT': os.path.join(NA.own, 'm.card'), 'MT_BLOCK_CARD_D': str(D), 'MT_BLOCK_TEST_T1_MS': '500'})   # (a test switch: its card says it is slow, so DC6's replacement would be b if b's card had not left)
    b = Member(PB, 'm-b', {'MT_BLOCK_KEY_FILE': kB, 'MT_BLOCK_CARD_OUT': stage, 'MT_BLOCK_CARD_D': str(D)})
    threading.Thread(target=hand_over, daemon=True).start()
    ready = a.ready and b.ready and a.key == dA and b.key == dB and bool(a.block) and a.last > 0
    w0 = ctl(NH.ctl, 'dir want %s %d %d' % (a.block, a.split, a.last)).strip() if ready else 'not asked'
    tv, _ = wait(lambda: in_view(NH, dA) and in_view(NH, dB), 90) if ready else (None, False)
    rc0, o0 = head('ref-128', [a.port], 128) if ready else (None, ''); REF, _ = parse(o0) if ready else (None, [])
    base = 'the members ready with their nodes\' keys %s; dir want %r; both cards and routes in the head\'s folder after %s s (90); the reference: exit %s, %d chars' % (ready, w0[:20], tv, rc0, len(REF or ''))
    front = ready and w0.startswith('ok') and tv is not None and rc0 == 0 and bool(REF)
    def same(t): return 'same' if t == REF else 'DIFFERS'
    if want('DC1') or want('DC5'):
        sB = stem_of(NH, dB); rB = route_at(sB) if sB else None
        rc, o = head('DC1', [a.port], 128, env=cenv(NH.cards)) if front else (None, ''); text, ev = parse(o) if front else (None, [])
        seen = [x for x in ev if x.startswith('CARD: the member ' + dB[:16] + ' at ')]; jb = joins_at(ev, int(rB[1])) if rB else []
        if want('DC1'): check('DC1', front and rc == 0 and bool(seen) and bool(jb) and text == REF, '%s; the head: exit %s; b\'s CARD line %s; b joined at its route\'s port %s; text %s' % (base, rc, seen[0][:80] if seen else 'NONE', bool(jb), same(text)))
        if want('DC5'):
            at = bool(seen) and bool(rB) and (' at %s:%s ' % (rB[0], rB[1])) in seen[0]; net = bool(seen) and bool(rB) and ('network %s, own %s' % (rB[2], rB[3])) in seen[0]
            check('DC5', front and rc == 0 and at and net and bool(jb) and bool(rB) and (rB[0], int(rB[1])) != ('127.0.0.1', PB),
                  '(DC1\'s run) the .route %s; b\'s CARD line names its IP:PORT %s and "network NET, own OWN" %s: %s; b joined at that port %s; the route is not the member\'s own address %s'
                  % (rB, at, net, seen[0][:140] if seen else 'NONE', bool(jb), bool(rB) and (rB[0], int(rB[1])) != ('127.0.0.1', PB)))
    if want('DC2'):   # It cannot know before its first run: the port mt-block names in its "shows another key" line for a carded candidate (the route's, as its joins': judged so)
        c = Member(PC, 'm-c', {'MT_BLOCK_KEY_FILE': kC}) if front else None
        NX = Node('mNX', 13, '127.0.0.214', kN, door=PC)
        okc = bool(c) and c.ready and hand(kN, os.path.join(NX.own, 'm.card'), D, a.block, a.split, a.last, PC, width=a.width)
        tx, _ = wait(lambda: in_view(NH, dN), 90) if okc else (None, False); sN = stem_of(NH, dN); rN = route_at(sN) if sN else None
        rc, o = head('DC2', [a.port], 128, env=cenv(NH.cards)) if okc and rN else (None, ''); text, ev = parse(o) if okc and rN else (None, [])
        other = [x for x in ev if "shows another key than its card's" in x and rN and 'port %s' % rN[1] in x]; jc = joins_at(ev, int(rN[1])) if rN else []
        check('DC2', front and okc and tx is not None and rc == 0 and bool(other) and not jc and text == REF,
              '%s; member c ready and a card of another key naming its door made %s; that card and its route in the folder after %s s (90): %s; the head: exit %s; %s; joined at that route %s; text %s'
              % (base, okc, tx, rN, rc, other[0][:100] if other else 'NOT refused for its key', bool(jc), same(text)))
        if c: c.kill()
        NX.stop()
    if want('DC6'):   # It cannot know before its first run: whether the card leaves the head's view before the lead's kill at step 100 (the lead is slowed 300 ms a step for it: about 27 s from step 10;
        # DC6f measures the same seconds without a model): if it does not, the case FAILS and says so, it is never read as a pass
        lead = Member(PL, 'm-lead', {'MT_BLOCK_DELAY_MS': '300'}) if front else None
        sA, sB = stem_of(NH, dA), stem_of(NH, dB); rA, rB = (route_at(sA) if sA else None), (route_at(sB) if sB else None); go = bool(lead) and lead.ready and bool(rA) and bool(rB)
        p, o = head('DC6', [lead.port], 128, env=cenv(NH.cards, MT_BLOCK_WANT='1', MT_BLOCK_MAX='1'), faults='%d@100' % lead.p.pid, wait_end=False) if go else (None, '')
        t10 = t_gone = t_left = None; late = False
        if go:
            t10, _ = wait(lambda: 'STEPTIME 10 ' in log(o), 300)
        if t10 is not None:
            handing[0] = False; time.sleep(0.2)
            try: os.replace(ownB, ownB + '.aside')
            except OSError: pass
            t_gone, _ = wait(lambda: os.path.exists(sB + '.card.gone') and not os.path.exists(sB + '.card'), 90); late = 'STEPTIME 100 ' in log(o)
            t_left, _ = wait(lambda: ('CARD: the member ' + dB[:16] + ' left the folder') in log(o), 10) if t_gone is not None else (None, False)
        rc = None
        if p:
            try: p.wait(900); rc = p.returncode
            except subprocess.TimeoutExpired: p.kill()
        text, ev = parse(o) if go else (None, []); jb = joins_at(ev, int(rB[1])) if rB else []; ja = joins_at(ev, int(rA[1])) if rA else []
        check('DC6', front and go and rc == 0 and t10 is not None and t_gone is not None and not late and t_left is not None and t_left <= 2.5 and not jb and bool(ja) and text == REF,
              '%s; the slow lead ready and both routes read %s; step 10 after %s s; b\'s hand-over file moved aside: its .card.gone at the head\'s folder after %s s (90), the head past step 100 by then %s (False wanted: the kill must come after); '
              'the head\'s "left the folder" line %s s after the .gone (2.5); b joined %s; a joined as the replacement %s; exit %s; text %s'
              % (base, go, t10, t_gone, late, t_left, bool(jb), bool(ja), rc, same(text)))
        if lead: lead.kill()
    handing[0] = False; stopnow[0] = True
    for m in live: m.kill()
    for n in (NA, NB, NH): n.stop()

try:
    if any(want(c) for c in FOLDER): folder_half()
    if any(want(c) for c in MODELC):
        if MODEL_ON: model_half()
        else:
            for c in MODELC:
                if want(c): skipped(c, 'the model half: no --block and --model given (a model run under the memory guard); the folder half says nothing of what mt-block does with the folder')
except SystemExit: pass
except Exception as e:   # (the memory guard's refusal, a missing file: said, and counted as a failure of the run, never a pass)
    check('RUN', False, 'stopped: %s: %s' % (type(e).__name__, e))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
np_ = sum(1 for _, v in RES if v == 'PASS'); nf = sum(1 for _, v in RES if v == 'FAIL'); ns = sum(1 for _, v in RES if v == 'SKIPPED')
print('== %d pass, %d fail, %d skipped (out: %s)' % (np_, nf, ns, OUT), flush=True)
if AR.json: json.dump(RJ, open(AR.json, 'w'), indent=1)
if RES and nf == 0 and ns == 0: print('ALL PASS')
elif RES and nf == 0 and np_ > 0: print('NO FAIL, %d SKIPPED (the skipped cases are owed: not a whole pass)' % ns)
sys.exit(0 if RES and nf == 0 and np_ > 0 else 1)
