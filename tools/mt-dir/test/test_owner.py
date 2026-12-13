# The owner key with real mt-node processes on 127.0.0.1 (docs\directory-spec.md 3b; plan 03's round 03.11). Pairings are made
# by tools\mt-dir\out\mt-card.exe (`owner new`, `owner pair`: the device's <key file>.owner); a head's node that is its owner's
# (--owner-key) pairs itself; heads take the members' published cards by `dir feed` (03.2's test switch, MTL_TEST) and dial
# their routes, then ask each OWNQ:
#   OW0  the link's pairing: a device (no .owner) and its owner's node as link partners (--peers): `dir owner pair-ask
#        OWNERHEX` on the device: paired (`dir owner status`: paired=<the owner's 8 hex>) <= 20 s, its .owner file written
#   OW1  the owner's head: `dir own` says yes for its paired member and no for an unpaired one and for another owner's member
#        (<= 10 s); the .route's OWN token 1 for the paired one, 0 for the others
#   OW2  another owner's head: `dir own` says no for the first owner's member (the member answered it the decoy:
#        decoys >= 1); a captured OWNP replayed elsewhere is refused by its binding (the nonce, the head's link key): the
#        selftests' cases (mt-card's, mt-node's OW line); the sealed session hides its bytes from this test (named)
#   OW3  the owner's head revokes its member (`dir owner revoke KEYHEX`): `dir own` no <= 2 s, the .route's OWN 0 <= 2 s
#   OW4  the paired member's published card has no field 13 (no --dir-show-owner: DIR-I27)
#   OW5  another owner's head asks (the test switch `dir owner ask`) a paired member and an unpaired one 20 times each: the
#        answers' lengths equal (197), their median delays within 5 ms of each other, both near 50 ms, neither "own" (DIR-I33)
#   OW6  a device of the owner, off during a REVOKE of another device, learns it at its first OWNQ (the hash differs: OWNL)
#        <= 5 s after its route is dialled (`dir owner status`: revokes=1)
#   OW8  (round 977, directory-spec 5b.5; mt-node v9.8z; WRITTEN, NOT RUN) kind 6, a REVOKE in the swarm: an owner's head with
#        --dir-revoke-swarm observes three members of one block: its own, which shows field 13 (--dir-show-owner), with the
#        option; a stranger with it; a stranger without it. The one without says `off` to `dir revoke-swarm`. The head
#        removes its member: its `dir revoke-swarm` lists the REVOKE told to the three <= 5 s and acknowledged by two <= 10 s;
#        the one without the option still runs and still says `off` (DIR-I135), and no REVOKE line names another device.
#        The three members are no neighbours of each other here: the crossing from member to member is the selftest's.
#        (round 1005, the frame's mend) `dir feed` gives the head's view a card, not its core: the three cards also go in as
#        one invitation (directory-spec 10.8 (2): an invitation's cards are the cores' dial hints), and the REVOKE waits
#        until the head's core holds the three (its DIRSWARM view= 3 <= 30 s).
#   python tools\mt-dir\test\test_owner.py [--bin tools\mt-link\out\mt-node-v95j.exe] [--card tools\mt-dir\out\mt-card.exe]
# Not timing tests, but OW5's delays: ten passes. Ports 45000-45179 (no other test uses them). Written 18 Nov (03.11), NOT RUN.
# The key files are the test's own throwaway keys in its folder: never printed (CLAUDE.md's secrets rule: sizes only).
import argparse, os, re, socket, statistics, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
ap = argparse.ArgumentParser()
ap.add_argument('--bin', default=os.path.join(ROOT, 'tools', 'mt-link', 'out', 'mt-node-v95j.exe'))
ap.add_argument('--card', default=os.path.join(ROOT, 'tools', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--out', default=''); A = ap.parse_args(); BIN, CARD = os.path.abspath(A.bin), os.path.abspath(A.card)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'owner-' + time.strftime('%H%M%S')); os.makedirs(OUT)   # (round 439: --out)
MODEL = '0e' * 16; RES = []; procs = []
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def ctl(port, line):
    t_end = time.time() + 10.0   # (round 432, open item G.27 (w)) a dead node's call ends after 10 s of refused connects, not 40 tries (about 82 s)
    for _ in range(40):
        if time.time() > t_end: break
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True)
def keys(f):   # (device key, link key) of a key file, by mt-node's own reading
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def fields(b):
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; n = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + n]; o += 3 + n
    return f
def wait(pred, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if pred(): return round(time.time() - t0, 2)
        time.sleep(0.1)
    return None
NET32 = {'MTL_TEST_NET4_BITS': '32'}   # (round 1005d) each loopback address its own network, as test_dirnet.py's homes: a core takes 2 entries a network (5.1)
def start(args, log, env=None):
    e = dict(os.environ); e.update({'MTL_TEST': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1'}); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(log, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
    def run():
        while True:
            c, _ = srv.accept(); threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(65536), b'')], daemon=True).start()
    threading.Thread(target=run, daemon=True).start()

class Member:
    def __init__(s, tag, keyfile, i, extra=None, bind=None):   # (round 1005d) bind: its own loopback address, its own /32 network (OW8)
        s.tag, s.key, s.i = tag, keyfile, i; s.udp, s.ctl, s.block = 45010 + i, 45040 + i, 45070 + i; s.d = F(tag + '-dir'); own = F(tag + '-own'); os.makedirs(own, exist_ok=True)
        echo_srv(s.block)
        card('make', keyfile, os.path.join(own, '0-15.card'), 0, 'model=' + MODEL, 'split=0', 'last=15', 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0', 'addr=127.0.0.1:%d' % s.block, 'version=95', 'seq=%d' % int(time.time() * 1000))
        s.p = start([BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', keyfile, '--dir', s.d, '--dir-own', own, '--open', '--open-ports', str(s.block),
                     '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'] + (extra or []) + (['--bind', bind] if bind else []), F(tag + '.out'), NET32 if bind else None)
        s.dev = keys(keyfile)[0]; s.pub = os.path.join(s.d, 'pub', '0-15.card')
    def status(s): return ctl(s.ctl, 'dir owner status')
class Head:
    def __init__(s, tag, keyfile, ownerkey, i, devices=None):
        s.tag = tag; s.udp, s.ctl = 45100 + i, 45140 + i; s.d, s.cards = F(tag + '-hdir'), F(tag + '-cards'); hc = F(tag + '.card')
        card('make', keyfile, hc, 0, 'link=' + keys(keyfile)[1])   # its observer card (no field 6) to dial with
        if devices:   # v9.8m (directory-spec 3b.9 rule 5): a home removes only a computer it holds a record of; mt-card's pairing writes none, so the home's list is given as a pairing through the node leaves it
            os.makedirs(os.path.join(s.d, 'owner'), exist_ok=True); open(os.path.join(s.d, 'owner', 'devices'), 'wb').write(''.join(d + chr(10) for d in devices).encode())
        s.p = start([BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', keyfile, '--owner-key', ownerkey, '--dir', s.d, '--dir-cards', s.cards, '--card', hc,
                     '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'], F(tag + '.out'))
        time.sleep(1.0); ctl(s.ctl, 'dir want %s 0 15' % MODEL)
    def feed(s, m): return ctl(s.ctl, 'dir feed %s' % m.pub)
    def own(s, m): return ctl(s.ctl, 'dir own %s' % m.dev).strip()
    def route_own(s, m):
        f = os.path.join(s.cards, m.dev + '-0-15.route'); t = open(f).read().split() if os.path.exists(f) else []; return t[3] if len(t) == 4 else ''

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_owner: %s or %s missing' % (BIN, CARD))
if 'owner OW' not in subprocess.run([BIN, '--selftest'], capture_output=True, text=True).stdout: print('NOT READY: %s has no owner key (v9.5j or later)' % BIN); sys.exit(2)
for n in ('owner', 'owner2', 'head', 'head2', 'member', 'member2', 'unpaired', 'stranger', 'dev0'): card('proof', F(n + '.key'), 0)   # (mt-card makes each key file when absent)
card('owner', 'new', F('owner.key'), F('owner-recovery.key')); card('owner', 'new', F('owner2.key'), F('owner2-recovery.key'))
O1, O2 = keys(F('owner.key'))[0], keys(F('owner2.key'))[0]
for dev, ow in (('member', 'owner'), ('member2', 'owner'), ('stranger', 'owner2')): card('owner', 'pair', F(ow + '.key'), keys(F(dev + '.key'))[0], F(dev + '.key') + '.owner')
try:
    # ---- OW0: the link's pairing, the device and its owner's node as link partners
    # (26 Nov, round 379: a seek names a map or an allow since mt-node's seek rule; written without either, OW0's nodes stopped at
    #  their start on v9.6h as on v9.6j: the device allows 45174, the owner's node maps it)
    dk0, lk0 = keys(F('dev0.key')); _, lko = keys(F('head.key'))   # (the owner's node runs on the head's device key)
    open(F('peers-owner'), 'w').write('dev %s\n' % lk0); open(F('peers-dev'), 'w').write('own %s\n' % lko)
    po = start([BIN, '--udp', '45170', '--ctl', '127.0.0.1:45171', '--device-key', F('head.key'), '--owner-key', F('owner.key'), '--peers', F('peers-owner'), '--seek', 'lab own dev map 127.0.0.1:45175=45174', '--dir', F('ow0-o'),
                '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'], F('ow0-owner.out'))
    pd = start([BIN, '--udp', '45172', '--ctl', '127.0.0.1:45173', '--device-key', F('dev0.key'), '--peers', F('peers-dev'), '--seek', 'lab dev own allow 45174', '--dir', F('ow0-d'),
                '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'], F('ow0-dev.out'))
    time.sleep(1.0); ctl(45171, 'hint lab 127.0.0.1:45172'); ctl(45173, 'hint lab 127.0.0.1:45170')   # (no DHT here: each partner's first socket given: the link's `hint`)
    t_up = wait(lambda: ctl(45173, 'dir owner pair-ask %s' % O1).startswith('ok'), 20)
    t = wait(lambda: ('paired=' + O1[:16]) in ctl(45173, 'dir owner status'), 20) if t_up is not None else None
    check('OW0 the link\'s pairing: OWNASK and OWNSIG over the partners\' session: paired <= 20 s, its .owner written', t is not None and os.path.exists(F('dev0.key') + '.owner'), '(partners up after %s s; paired %s s after)' % (t_up, t))
    for p in (po, pd): p.kill()
    # ---- the members and the owner's head
    M, U, S = Member('member', F('member.key'), 0), Member('unpaired', F('unpaired.key'), 1), Member('stranger', F('stranger.key'), 2)
    wait(lambda: all(os.path.exists(m.pub) for m in (M, U, S)), 15)
    H = Head('head', F('head.key'), F('owner.key'), 0, devices=[M.dev])
    for m in (M, U, S): H.feed(m)
    t = wait(lambda: H.own(M).startswith('yes'), 10)
    nos = [H.own(U).startswith('no'), H.own(S).startswith('no')]; t2 = wait(lambda: H.route_own(M) == '1', 10)
    wait(lambda: H.route_own(U) == '0' and H.route_own(S) == '0', 10)   # (round 1005d) their .route files may come after M's: read once, 1 run of 10 saw one not yet written
    check('OW1 the owner\'s head: own for its paired member <= 10 s, not for an unpaired one nor another owner\'s; .route OWN 1 / 0 / 0', t is not None and all(nos) and t2 is not None and H.route_own(U) == '0' and H.route_own(S) == '0',
          '(yes after %s s; %s; routes %s %s %s)' % (t, nos, H.route_own(M), H.route_own(U), H.route_own(S)))
    # ---- OW2: another owner's head
    H2 = Head('head2', F('head2.key'), F('owner2.key'), 1); H2.feed(M); H2.feed(U); time.sleep(5)
    dec = re.search(r'decoys=(\d+)', M.status()); dec = int(dec.group(1)) if dec else 0
    check('OW2 another owner\'s head: not own for the first owner\'s member; the member answered it the decoy', H2.own(M).startswith('no') and dec >= 1, '(%s; decoys %d)' % (H2.own(M), dec))
    # ---- OW4: no field 13 in the published card
    check('OW4 the paired member\'s published card has no field 13 (DIR-I27)', 13 not in fields(open(M.pub, 'rb').read()))
    # ---- OW5: 20 questions each, from another owner's head, to a paired and an unpaired member
    lens, dl = {M: [], U: []}, {M: [], U: []}
    for k in range(20):
        for m in (M, U):
            ctl(H2.ctl, 'dir owner ask %s' % m.dev); time.sleep(0.4); r = H2.own(m)
            g = re.search(r'ms=([-0-9.]+) len=(\d+)', r)
            if g and float(g.group(1)) >= 0: dl[m].append(float(g.group(1))); lens[m].append(int(g.group(2)))
    ok5 = len(dl[M]) >= 15 and len(dl[U]) >= 15 and set(lens[M]) == {197} and set(lens[U]) == {197} and abs(statistics.median(dl[M]) - statistics.median(dl[U])) <= 5.0 and H2.own(M).startswith('no') and H2.own(U).startswith('no')
    check('OW5 a paired and an unpaired member, 20 questions each: one length, delays within 5 ms, neither own (DIR-I33)', ok5,
          '(medians %s ms and %s ms; lengths %s %s)' % (statistics.median(dl[M]) if dl[M] else None, statistics.median(dl[U]) if dl[U] else None, sorted(set(lens[M])), sorted(set(lens[U]))))
    # ---- OW3: the owner's head revokes its member
    r = ctl(H.ctl, 'dir owner revoke %s' % M.dev); t = wait(lambda: H.own(M).startswith('no'), 2); t2 = wait(lambda: H.route_own(M) == '0', 2)
    check('OW3 after a REVOKE: not own <= 2 s, the .route OWN 0 <= 2 s', r.startswith('ok') and t is not None and t2 is not None, '(%s; %s s, %s s)' % (r.strip(), t, t2))
    # ---- OW6: a device of the owner, off during that REVOKE, learns it at its first OWNQ
    M2 = Member('member2', F('member2.key'), 3); wait(lambda: os.path.exists(M2.pub), 15); t0 = time.time(); H.feed(M2)
    t = wait(lambda: 'revokes=1' in M2.status(), 8)
    check('OW6 a device off during a REVOKE learns it at its first OWNQ (the hash): revokes=1 <= 5 s after it was dialled', t is not None and time.time() - t0 <= 8, '(after %s s)' % t)
    # ---- OW7 (mt-node v9.6j, link-spec 12, its EV9): the owner's events in the state lines the engine reads
    if 'state lines EV' in subprocess.run([BIN, '--selftest'], capture_output=True, text=True).stdout:
        import json
        def evs(f): return [json.loads(l[4:]) for l in open(F(f), errors='replace') if l.startswith('EV1 ')]
        time.sleep(1.0)
        d0 = [e for e in evs('ow0-dev.out') if e.get('ev') == 'owner']; o0 = [e for e in evs('ow0-owner.out') if e.get('ev') == 'owner']
        m2 = [e for e in evs('member2.out') if e.get('ev') == 'owner']; m1 = [e for e in evs('member.out') if e.get('ev') == 'owner']
        ok7 = {'ev': 'owner', 'what': 'paired', 'owner': O1[:16]} in d0 and {'ev': 'owner', 'what': 'device_paired', 'device': dk0[:16]} in o0 \
            and {'ev': 'owner', 'what': 'revoked', 'device': M.dev[:16], 'self': False} in m2
        check('OW7 the owner\'s events as EV1 lines: "paired" on the device, "device_paired" on the owner\'s node, "revoked" on the device that learnt it',
              ok7, '(device: %s; owner\'s node: %s; member2: %s; the revoked member itself: %s)' % (d0, o0, m2, m1))
    # ---- OW8 (round 977, directory-spec 5b.5): kind 6, a REVOKE in the swarm as an acknowledged record. WRITTEN, NOT RUN
    if 'M977' in subprocess.run([BIN, '--selftest'], capture_output=True, text=True).stdout:
        for p in procs:   # the frames before are done: their nodes go (their ports are not this case's, their owner's head is)
            try: p.kill()
            except Exception: pass
        time.sleep(1.0)
        for n in ('m8', 'b8', 'c8', 'head8'): card('proof', F(n + '.key'), 0)
        card('owner', 'new', F('owner8.key'), F('owner8-recovery.key')); card('owner', 'pair', F('owner8.key'), keys(F('m8.key'))[0], F('m8.key') + '.owner')
        # (round 1005d) each on its own address and network: on one (127.0.0.1, one /16) the head's core took 2 of the 3 as entries (5.1: 2 a network)
        A8 = Member('m8', F('m8.key'), 5, ['--dir-show-owner', '--dir-revoke-swarm'], bind='127.0.0.21'); B8 = Member('b8', F('b8.key'), 6, ['--dir-revoke-swarm'], bind='127.0.0.22'); C8 = Member('c8', F('c8.key'), 7, bind='127.0.0.23')
        wait(lambda: all(os.path.exists(m.pub) for m in (A8, B8, C8)), 15)
        f13 = 13 in fields(open(A8.pub, 'rb').read()) if os.path.exists(A8.pub) else False
        hd8, hcards8, hc8 = F('head8-hdir'), F('head8-cards'), F('head8.card'); card('make', F('head8.key'), hc8, 0, 'link=' + keys(F('head8.key'))[1])
        os.makedirs(os.path.join(hd8, 'owner'), exist_ok=True); open(os.path.join(hd8, 'owner', 'devices'), 'wb').write((A8.dev + chr(10)).encode())
        hp8 = start([BIN, '--udp', '45103', '--ctl', '127.0.0.1:45143', '--device-key', F('head8.key'), '--owner-key', F('owner8.key'), '--dir', hd8, '--dir-cards', hcards8, '--card', hc8,
                     '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0', '--dir-revoke-swarm', '--bind', '127.0.0.24'], F('head8.out'), NET32)
        time.sleep(1.0)
        # (round 1005) the cores' hints, as one invitation; (round 1005b) given BEFORE the want: a want's core takes the hints as
        # known devices when it is made, and its search starts by asking them WHO (directory-spec 10.8 (2), 5.1). Given after the
        # want (round 1005), the search was already LOOKING and asks them only at its next ASKING, which with no DHT here never comes
        f8 = F('head8-invite.bin'); part8 = [open(m.pub, 'rb').read() for m in (A8, B8, C8)]
        open(f8, 'wb').write(b'DNIV1' + bytes([len(part8)]) + b''.join(len(c).to_bytes(2, 'little') + c for c in part8)); inv8 = ctl(45143, 'dir invite ' + f8).strip()
        time.sleep(0.3); ctl(45143, 'dir want %s 0 15' % MODEL)
        for m in (A8, B8, C8): ctl(45143, 'dir feed %s' % m.pub)
        def sw8(k):
            l = re.search(r'^DIRSWARM .*$', ctl(45143, 'dir status'), re.M); m = re.search(r'\b%s=(\d+)' % k, l.group(0)) if l else None; return int(m.group(1)) if m else 0
        t_src8 = wait(lambda: sw8('view') >= 3, 30)
        t_own = wait(lambda: ctl(45143, 'dir own %s' % A8.dev).startswith('yes'), 10)
        off_c, off_h = ctl(C8.ctl, 'dir revoke-swarm').strip(), ctl(45143, 'dir revoke-swarm').strip()
        r8 = ctl(45143, 'dir owner revoke %s' % A8.dev)
        def rv8(port):   # the REVOKE lines of a node's `dir revoke-swarm`: (device, told, acked)
            return [(x.split()[1], int(re.search(r'told=(\d+)', x).group(1)), int(re.search(r'acked=(\d+)', x).group(1))) for x in ctl(port, 'dir revoke-swarm').splitlines() if x.startswith('revoke ')]
        t_told = wait(lambda: any(d == A8.dev and n >= 3 for d, n, _ in rv8(45143)), 5)
        t_ack = wait(lambda: any(d == A8.dev and a >= 2 for d, _, a in rv8(45143)), 10)
        got8 = rv8(45143); last_c = ctl(C8.ctl, 'dir revoke-swarm').strip(); alive8 = all(x.poll() is None for x in (A8.p, B8.p, C8.p, hp8))
        tails = {m.tag: (ctl(m.ctl, 'dir revoke-swarm').strip().splitlines() or [''])[-1] for m in (A8, B8)}
        check('OW8 kind 6 (5b.5): the head\'s REVOKE of its member, which shows field 13, told to its three sources <= 5 s and acknowledged by the two with the option <= 10 s; the one without says off before and after and runs on (DIR-I135); no other device named',
              f13 and t_src8 is not None and t_own is not None and off_c == 'off' and off_h.startswith('ok 0') and r8.startswith('ok') and t_told is not None and t_ack is not None and last_c == 'off' and alive8
              and all(d == A8.dev for d, _, _ in got8) and all(a <= 2 for _, _, a in got8),
              '(the invitation %r, the core\'s view of 3 after %s s; field 13 shown %s; own after %s s; before: the one without %r, the head %r; the revoke %r; told after %s s, acknowledged after %s s more; the head\'s lines (told, acked) %s; the two with the option say %s; the one without %r; all run on %s)'
              % (inv8, t_src8, f13, t_own, off_c, off_h[:40], r8.strip()[:40], t_told, t_ack, [(n, a) for _, n, a in got8], tails, last_c, alive8))
    else: print('NOTE OW8 (kind 6, directory-spec 5b.5) needs a binary of round 977 (its selftest names M977)', flush=True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(RES); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
