# The release log's tree heads through the directory (docs\update-trust-spec.md 4d, mt-node's side; the audit's finding 4;
# UT-I11). Written 19 Nov 2026 with mt-node v9.5p, NOT RUN (gathered for the end).
#   HT1 the release tool's own root and timestamp (tools\release\dn_release.py, test keys in a temporary folder OUTSIDE
#       the repository, UT-I6) with a public log of 3 leaves: `mt-node --check-head M FILE` says HEAD 3 and the log's root
#   HT2 a byte of the signed part changed, a timestamp signed by a key outside the root, one with no log: each REFUSED (exit 1)
#   HT3 four nodes (test_dirnet.py's frame: each behind its own full-cone home, the fake DHT, one block held and wanted
#       by each), each with --update-dir holding the same root: three with a timestamp of log A (size 3), one with log B
#       (size 3, another root): within 90 s every node's heads-heard.txt holds both size-3 lines and its DIRHEADS forks=1
#   python tools\mt-link\test\test_heads.py BIN [--only HT1,HT2] [--card-exe ...\mt-card.exe]
# The release tool needs python-tuf (tools\release\.venv): run by that Python, or this script runs itself again with it.
# Ports 37500-37760 (the guide's 30000-48999; no other test uses them on 19 Nov). SKIP (exit 3) before v9.5p.
# (round 346, 20 Nov 2026: G.27 (w), HT3's frame only, its check as it was) HT3's nodes run --open (without a peer, an offer,
# --open or --card mt-node exits at its start, "no peer in"; and a member answers the others' dials by card only when open).
# The way in (none is reachable, so none announces on the DHT, M1): once every published card holds its field-11 address
# node j (1-3) is invited with the cards of nodes 0..j-1 (an invitation comes one way, from those already in; node 0 none;
# test_disk's first run in round 346 showed that hints held both ways make two nodes dial each other at the same moment,
# both dials failing), all quit and start again on the cache their invitation wrote (10.8, DIR-I59: a held block's hints
# are its contacts at once; an invitation's hints wait for the 60 s know tick, G.27 (x)); the wants and HT3's 90 s come
# after that second start. A ctl call to a node whose process has ended returns '' at once (a refused connect costs about 2
# s here: 40 tries were 82 s).
# (round 347, 20 Nov 2026: HT2's input only, its check line as it was) HT2's changed byte is the signed part's own "version" digit
# (1 to 2), found whatever the JSON's spacing: the release tool writes compact JSON ('"version":1'), so the search for
# '"version": 1' found nothing and its fallback put a space after the JSON, outside the signed part (HEAD 3 came back). A file
# with no version in its signed part has a hex digit of its log root changed instead.
import argparse, os, re, shutil, socket, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
VENV = os.path.join(REPO, 'tools', 'release', '.venv', 'Scripts', 'python.exe')
try: import tuf   # noqa: F401 (python-tuf: the release tool's)
except ImportError:
    if os.path.exists(VENV) and os.path.abspath(sys.executable).lower() != os.path.abspath(VENV).lower():
        sys.exit(subprocess.run([VENV, '-u', os.path.abspath(__file__)] + sys.argv[1:]).returncode)
    print('SKIP: python-tuf is not here (tools\\release\\.venv)'); sys.exit(3)
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default='')
ap.add_argument('--card-exe', default=os.path.join(REPO, 'tools', 'mt-dir', 'out', 'mt-card.exe'))
A = ap.parse_args(); BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card_exe); ONLY = set(x for x in A.only.split(',') if x)
st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=120).stdout
if 'tree heads TH ok' not in st: print('SKIP: %s has no tree heads (v9.5p)' % BIN); sys.exit(3)
REL = os.path.join(REPO, 'tools', 'release', 'dn_release.py'); LINK = HERE; DIRT = os.path.join(REPO, 'tools', 'mt-dir', 'test')
T = tempfile.mkdtemp(prefix='dn-heads-'); K = os.path.join(T, 'keys')
ENV = dict(os.environ); ENV['DN_RELEASE_PASS'] = 'a test passphrase, never a real one'
RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def want(c): return not ONLY or c in ONLY
def rel(*a):
    r = subprocess.run([sys.executable, REL] + list(a), capture_output=True, text=True, env=ENV)
    if r.returncode != 0: print('dn_release %s: exit %d: %s' % (a[0], r.returncode, (r.stdout + r.stderr)[-300:]), flush=True)
    return r.returncode, r.stdout + r.stderr
def kp(n): return os.path.join(K, n + '.key')
def pp(n): return os.path.join(K, n + '.pub.json')
def head_of(m, f):
    r = subprocess.run([BIN, '--check-head', m, f], capture_output=True, text=True, timeout=30); return r.returncode, r.stdout.strip()

# ---- the release: a root (2 of 3 root keys; one key each other role), two logs of 3 leaves, a timestamp of each
for n in ('root1', 'root2', 'root3', 'targets', 'snapshot', 'timestamp', 'other'): rel('keygen', '--out', K, '--name', n)
M = os.path.join(T, 'meta'); os.makedirs(M)
root = os.path.join(M, 'root.json')
rel('root-new', '--root', ','.join(pp(n) for n in ('root1', 'root2', 'root3')), '--targets', pp('targets'), '--snapshot', pp('snapshot'), '--timestamp', pp('timestamp'), '--out', root)
rel('sign', '--file', root, '--key', kp('root1')); rel('sign', '--file', root, '--key', kp('root2'), '--append')
payload = os.path.join(T, 'payload.bin'); open(payload, 'wb').write(b'a test payload, not a program' * 50)
tj = os.path.join(T, 'targets.json'); rel('targets', '--files', 'payload.bin=' + payload, '--version', '9.5.16', '--pv', '1', '--stage', '1.0', '--out', tj); rel('sign', '--file', tj, '--key', kp('targets'))
sj = os.path.join(T, 'snapshot.json'); rel('snapshot', '--targets', tj, '--out', sj); rel('sign', '--file', sj, '--key', kp('snapshot'))
def log_of(name, tag):
    lg = os.path.join(T, name + '.json')
    for i in range(3):
        leaf = os.path.join(T, '%s-leaf%d.json' % (name, i)); open(leaf, 'w').write('{"leaf": "%s-%d"}' % (tag, i)); rel('log-append', '--log', lg, '--targets', leaf)
    return lg
def stamp(name, log, key='timestamp'):
    f = os.path.join(T, name); a = ['timestamp', '--snapshot', sj, '--out', f]
    if log: a += ['--log', log]
    rel(*a); rel('sign', '--file', f, '--key', kp(key)); return f
LA, LB = log_of('logA', 'a'), log_of('logB', 'b')
TA, TB = stamp('timestamp-a.json', LA), stamp('timestamp-b.json', LB)
TO, TN = stamp('timestamp-other.json', LA, 'other'), stamp('timestamp-nolog.json', None)
import json
ra = None
try: ra = json.load(open(TA))['signed']['custom']['deepnile']['log']['root']
except Exception as x: print('the timestamp has no log head: %s' % x)

if want('HT1'):
    rc, o = head_of(M, TA)
    check('HT1 the release tool\'s own root and timestamp (a log of 3): --check-head says HEAD 3 and its root', rc == 0 and ra is not None and o == 'HEAD 3 %s' % ra, '(exit %d: %s)' % (rc, o))
if want('HT2'):
    bad = os.path.join(T, 'timestamp-changed.json'); b = open(TA, 'rb').read(); sg = max(0, b.find(b'"signed"'))   # (round 347) a byte inside the signed part, whatever the spacing
    vs = [m for m in re.finditer(rb'"version"\s*:\s*(1)\b', b) if m.start() > sg]
    if vs: i = vs[-1].start(1); b = b[:i] + b'2' + b[i + 1:]
    else: m = re.search(rb'"root"\s*:\s*"([0-9a-f])', b[sg:]); i = sg + m.start(1); b = b[:i] + (b'1' if b[i:i + 1] == b'0' else b'0') + b[i + 1:]
    open(bad, 'wb').write(b)
    r1, o1 = head_of(M, bad); r2, o2 = head_of(M, TO); r3, o3 = head_of(M, TN)
    check('HT2 a changed byte, a key outside the root, no log: each REFUSED', r1 == 1 and r2 == 1 and r3 == 1 and all(o.startswith('REFUSED') for o in (o1, o2, o3)), '(%s | %s | %s)' % (o1, o2, o3))

if want('HT3'):
    if not os.path.exists(CARD): check('HT3 four nodes: both size-3 heads in every heads-heard.txt <= 90 s', False, '(no %s)' % CARD)
    else:
        DHT0, NDHT, STUNP, NB, UDP0, CTL0 = 37600, 64, 37680, 37500, 37720, 37740
        OUT = os.path.join(T, 'net'); os.makedirs(OUT); procs = []; by_ctl = {}   # (round 346) a ctl port -> its node's process
        def start(args, out, env=None):
            e = dict(os.environ)
            for k in list(e):
                if k.startswith('MTL_'): e.pop(k)
            e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
        def ctl(port, line, tmo=3.0):
            t_end = time.time() + 10.0
            for _ in range(40):
                p = by_ctl.get(port)
                if (p is not None and p.poll() is not None) or time.time() > t_end: return ''   # (round 346) its process ended, or 10 s of refused connects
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
        try:
            start([sys.executable, os.path.join(DIRT, 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))
            start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), '127.0.0.1'], os.path.join(OUT, 'stun1.out'))
            start([sys.executable, os.path.join(LINK, 'stun_fake.py'), str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out'))
            for h in (201, 202, 203, 204):
                start([sys.executable, os.path.join(LINK, 'natbox.py'), '--home', str(h), '--inside', str(NB + h), '--life', '120', '--map', 'eim', '--filter', 'eif', '--hairpin', '1', '--pp', '1', '--q133', '0', '--openers', '0',
                       '--log', os.path.join(OUT, 'natbox-%d.log' % h)], os.path.join(OUT, 'natbox-%d.out' % h))
            time.sleep(1.0); nodes = []; runs = []   # runs: (round 346) each node's folder, arguments and environment, for its second start
            for i in range(4):
                home = 201 + i; nd =os.path.join(OUT, 'n%d' % i); own = os.path.join(nd, 'own'); cards = os.path.join(nd, 'cards'); upd = os.path.join(nd, 'update')
                for x in (nd, own, cards, upd): os.makedirs(x, exist_ok=True)
                shutil.copyfile(root, os.path.join(upd, 'root.json')); shutil.copyfile(TB if i == 3 else TA, os.path.join(upd, 'timestamp.json'))
                key = os.path.join(nd, 'device.key')
                subprocess.run([CARD, 'make', key, os.path.join(own, '0-9.card'), '8', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=300',
                                'model=' + 'cd' * 16, 'split=0', 'last=9', 'width=4096'], capture_output=True, text=True)
                args = [BIN, '--udp', str(UDP0 + i), '--ctl', '127.0.0.1:%d' % (CTL0 + i), '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP,
                        '--dht-boot', '127.0.0.1:%d' % DHT0, '--bind', '127.%d.0.2' % home, '--device-key', key, '--relay-offer', 'off', '--dir-kind', '1', '--dir-dmin', '8',
                        '--dir', nd, '--dir-own', own, '--dir-cards', cards, '--update-dir', upd, '--open']   # (round 346: --open, the header)
                env = {'MTL_NATBOX': '127.0.0.1:%d' % (NB + home), 'MTL_TEST_NET4_BITS': '32', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'}
                by_ctl[CTL0 + i] = start(args, os.path.join(OUT, 'n%d.out' % i), env)
                nodes.append((CTL0 + i, upd)); runs.append((nd, args, env))
            time.sleep(1.0)
            # (round 346) the way in (the header): every card with its address, node j invited with the cards of nodes 0..j-1, quit, started again
            def pubc(nd):
                try: return open(os.path.join(nd, 'pub', '0-9.card'), 'rb').read()
                except OSError: return b''
            def has11(b):   # a card's field 11 (mt-card.h's wire: "DNC1" | length u16 | type u8 | length u16 | value ... | signature 64)
                if len(b) < 70 or b[:4] != b'DNC1': return False
                o = 6; end = len(b) - 64
                while o + 3 <= end:
                    if b[o] == 11: return True
                    o += 3 + int.from_bytes(b[o + 1:o + 3], 'little')
                return False
            t11 = None; t0 = time.time(); replies = []; exits = []
            while time.time() - t0 < 30:
                if all(by_ctl[c].poll() is None and has11(pubc(r[0])) for (c, _), r in zip(nodes, runs)): t11 = round(time.time() - t0, 1); break
                time.sleep(0.25)
            if t11 is not None:
                cs = [pubc(r[0]) for r in runs]
                for i, (c, _) in list(enumerate(nodes))[1:]:
                    part = cs[:i]; f = os.path.join(runs[i][0], 'invite.bin')
                    open(f, 'wb').write(b'DNIV1' + bytes([len(part)]) + b''.join(len(x).to_bytes(2, 'little') + x for x in part)); replies.append(ctl(c, 'dir invite ' + f).strip())
                for c, _ in nodes: ctl(c, 'quit')
                for c, _ in nodes:
                    try: exits.append(by_ctl[c].wait(15))
                    except subprocess.TimeoutExpired: by_ctl[c].kill(); exits.append('killed after 15 s')
                for i, (c, _) in enumerate(nodes): by_ctl[c] = start(runs[i][1], os.path.join(OUT, 'n%d-r1.out' % i), runs[i][2])
                time.sleep(1.0)
            print('       (HT3\'s way in, round 346: addresses after %s s; invitations of nodes 1-3 %s; quit exits %s)' % (t11, replies, exits), flush=True)
            if t11 is None or replies != ['ok 1', 'ok 2', 'ok 3']: check('HT3 setup: the four run, publish a card with its address <= 30 s, nodes 1-3 take an invitation of the nodes before them and all start again', False, '(running %s)' % [i for i, (c, _) in enumerate(nodes) if by_ctl[c].poll() is None])
            else:
                for c, _ in nodes: ctl(c, 'dir want %s 0 9' % ('cd' * 16))
                rb = json.load(open(TB))['signed']['custom']['deepnile']['log']['root']; wantl = {'3 %s' % ra, '3 %s' % rb}
                def lines(u):
                    try: return set(l.strip() for l in open(os.path.join(u, 'heads-heard.txt')) if l.strip())
                    except OSError: return set()
                t0 = time.time(); got = None
                while time.time() - t0 < 90:
                    if all(wantl <= lines(u) for _, u in nodes): got = round(time.time() - t0, 1); break
                    time.sleep(0.5)
                forks = [re.search(r'DIRHEADS [^\n]*forks=(\d+)', ctl(c, 'dir status')) for c, _ in nodes]
                fk = all(m is not None and m.group(1) == '1' for m in forks)
                check('HT3 four nodes, three with log A and one with log B (size 3 each): both lines in every heads-heard.txt <= 90 s, DIRHEADS forks=1', got is not None and fk, '(after %s s; forks %s)' % (got, [m.group(1) if m else '-' for m in forks]))
        finally:
            for p in procs:
                try: p.kill()
                except Exception: pass
            time.sleep(1.0)

k = sum(RES); print('== %d of %d checks pass (the temporary folder %s, kept)' % (k, len(RES), T))
if RES and k == len(RES): print('ALL PASS')
