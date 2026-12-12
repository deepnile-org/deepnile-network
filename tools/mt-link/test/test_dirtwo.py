# docs\directory-spec.md 5c.23 as built (round 986c, mt-node v9.8zh; DIR-I146-I148, DIR-I158-I161): --dir-two-halves, OFF by
# default; docs\tests-owed.md row 366. Real mt-node processes, test_meet.py's frame (tools\mt-dir\test): open nodes on 127.0.0.1
# (MTL_TEST_PUBLIC), fake_dht_many.py, holders of block 0-9 whose hand-over cards mt-card makes, reachable by MTD_TEST_REACHABLE
# (with MTL_TEST) so they announce; a head (no block of its own, --card, --dir-cards) that asks `dir want MODEL 0 9`. Every node
# with --dir-two-halves (the older head of DT7 without it: v9.8zg knows no such option).
# No test switch shortens 5c.23's times (mt-node sets only c.vw.two_halves; ViewConf's near_first_s 60, walk_first_s 120,
# mp_contact_s 15 are fixed): the real waits are kept, each with its own limit. The hour (rule (4): the kept view, then WATCH) is
# brought near by MTD_TEST_CLOCK_OFFSET_S, the same on every node (their cards agree; every hand-over and observer card issued on
# that clock): the directory's hour turns --hour-in seconds (420) after the start, or up to 1140 s later (round 1001: the clock is
# never moved more than 60 s ahead, the link's card check reads the real one).
#   DT1  every node took the option (its start line) and `dir status` has its DIRTWO line: "member ..." for the holders, "head
#        ..." for the head (5c.23; the line only with the option)
#   DT2  the members' own exchange (rule (2), DIR-I147): each member near >= 1 (the other, measured by its own MPINGs), nearq_out
#        >= 1, nearq_in >= 1, neara_out >= 1 (60 s after its start, then every 10 minutes)
#   DT3  the head's walk (rule (3), DIR-I161): walks=1 between 115 and 135 s after its first finished measure (`measured=` >= 1:
#        a timing check, it counts only after ten passes); nearq=2 (both members asked), neara=2, drop=0, named >= 1 (each member
#        names the other); each member's nearq_in >= 2 (the other member's and the head's)
#   DT4  B in DIRTWO (rule (1), DIR-I146): the head's b= is read and is 0 with two members (both are in P: B is "the named keys
#        measured, NOT in A"); B > 0 needs more members than the TOPs hold: NOT COVERED here (dir-emu's HN1, row 365)
#   DT5  WATCH (rule (5), DIR-I148, DIR-I160): after the directory's hour turned, the head's kept >= 1 and watch >= 1; the
#        members' watch_in >= 1 in all, watch_drop 0
#   DT6  (--big) MPONG's busy byte (rule (6), DIR-I159): a member T and a second member, 28 heads with the option started at
#        once: T's mp_busy >= 1 and a head's mp_busy_in >= 1. Round 1004: T answers busy past 8 measuring contacts (the test
#        switch MTD_TEST_MP_CONTACTS, mt-node v9.8zm, DIR-I163): a member's serving-strangers rate (8 a minute) spreads 28
#        strangers' first measures over 17-22 s (round 1003), so the release's 24 is never met by strangers started at once;
#        the 24 itself is the selftest's (HN, M1004). The spread of the heads' first measures is said, not checked.
#   DT7  (--big) an older head (v9.8zg, --old) among DT6's heads, measuring T while T is at its cap: it stays up, T in its view,
#        measured >= 1. "A lost MPING, never a wrong trip" is NOT VERIFIED: no command of v9.8zg lists a head's measured trips,
#        and T counts its busy answers, not to whom
#   DT8  (named only) a head feeding mt-block's folder, a B member chosen by mt-block's own ranking: NOT COVERED (it needs a
#        model and mt-block; round 986c: no mt-block code changed)
#   python test_dirtwo.py BIN [--out DIR] [--card ...\mt-card-r984.exe] [--old ...\mt-node-v98zg.exe] [--big] [--heads 28]
#                         [--hour-in 420] [DT1 ... DT7]   (no names: DT1-DT5, and DT6-DT7 with --big)
# Its files go to DIR\dirtwo-HHMMSS (DIR: --out, else LINKTEST_OUT, else the current folder). Ports 42700-42999 (no other test
# uses them): the fake DHT 42900-42963, the nodes 42701-42740 (control 42801-42840). About 8 minutes; --big about 4 more. The
# key files are the test's own throwaway ones in its folder: never printed. --big checks the free memory first (the drive's
# rule: no test fills the RAM): below 3 GB free it says SKIP.
import argparse, os, re, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
EXE = '.exe' if os.name == 'nt' else ''
ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('cases', nargs='*')
ap.add_argument('--out', default='')
ap.add_argument('--card', default=os.path.join(ROOT, 'tools', 'mt-dir', 'out', 'mt-card-r984' + EXE))
ap.add_argument('--old', default=os.path.join(ROOT, 'tools', 'mt-link', 'out', 'mt-node-v98zg' + EXE))
ap.add_argument('--big', action='store_true')
ap.add_argument('--heads', type=int, default=28)
ap.add_argument('--hour-in', type=float, default=420.0)
A = ap.parse_intermixed_args()
BIN, CARD, OLD = os.path.abspath(A.bin), os.path.abspath(A.card), os.path.abspath(A.old)
OUTROOT = os.path.abspath(A.out or os.environ.get('LINKTEST_OUT') or os.getcwd())
OUT = os.path.join(OUTROOT, 'dirtwo-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
SMALL, BIG = ['DT1', 'DT2', 'DT3', 'DT4', 'DT5'], ['DT6', 'DT7']
WANT = [c.upper() for c in A.cases] or (SMALL + (BIG if A.big else []))
for c in WANT:
    if c not in SMALL + BIG: sys.exit('unknown case %s (cases: %s)' % (c, ' '.join(SMALL + BIG)))
if not 1 <= A.heads <= 30: sys.exit('--heads 1..30 (its ports 42710-42740)')

MODEL = '2d' * 16; DHT0, NDHT = 42900, 64
BASE = ['--stun', 'none', '--dir-kind', '1', '--dir-dmin', '0', '--dht-boot', '127.0.0.1:%d' % DHT0]
ENV0 = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1'}   # test_meet.py's
ENV0['MTL_TEST_NET4_BITS'] = '32'   # round 1001: a network is a whole address (test_dial's switch); --big's heads sit on 127.0.0.10+ each, else T saw 29 heads as one network (4 new a minute, 8 at once: DT6 could never reach 25)
TWO_LINE = 'DIR: the head\'s view in two halves, the near lists, WATCH and MPONG\'s busy byte (directory-spec 5c.23; --dir-two-halves; off by default)'
T0 = time.time(); LEAD = A.hour_in
# round 1001: the link's own check of a stranger's card reads the REAL clock (mt-node's dc_card_retry; mt-card's SKEW_S 120 s; test_frcarry's
# FC17 rests on it), the directory's the moved one: a card issued on a clock more than 120 s ahead was refused ("issued in the future")
# and no session came up (round 997's night: OFF +1269 and +690). Only DT5 needs the hour; the clock goes back at most 2400 s (the cards,
# an hour to live, stay valid >= 1200 s of real time) or forward at most 60 s; else the wait is longer (at most 1140 s more) and real.
if 'DT5' in WANT:
    _s = (T0 + LEAD) % 3600   # the seconds past the hour when the hour is to turn
    if _s <= 2400: OFF = -int(round(_s))
    elif _s >= 3540: OFF = int(round(3600 - _s))
    else: LEAD += 3540 - _s; OFF = 60
else: OFF = 0
T_HOUR = T0 + LEAD
def dnow(): return int(time.time()) + OFF   # (the directory's clock of every node: the cards' issue time)
ENV0['MTD_TEST_CLOCK_OFFSET_S'] = str(OFF)

procs = []; RES = []
def check(name, ok, what):
    RES.append((name, bool(ok))); print('%s %s: %s' % (name, 'PASS' if ok else 'FAIL', what), flush=True)
def start(args, log, env=None):
    e = {k: v for k, v in os.environ.items() if not (k.startswith('MTL_') or k.startswith('MTD_'))}; e.update(env or {})
    p = subprocess.Popen(args, stdout=open(log, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line):
    t_end = time.time() + 10.0
    while time.time() < t_end:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=3); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def wait_for(fn, cap, every=1.0):   # (a wait on a status field or a file, its own limit; never a time from a start)
    t0 = time.time(); v = fn()
    while not v and time.time() - t0 < cap: time.sleep(every); v = fn()
    return (round(time.time() - t0, 1) if v else None), v
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT, timeout=60)
def keys(f):
    o = subprocess.run([BIN, '--device-key', f, '--show-keys'], capture_output=True, text=True, timeout=30).stdout
    d = re.search(r'device key ([0-9a-f]{64})', o); l = re.search(r'link key ([0-9a-f]{64})', o); return (d.group(1) if d else '', l.group(1) if l else '')
def kv(line):
    return {k: v for k, v in re.findall(r'(\w+)=(\S+)', line)}
def two(port):   # the DIRTWO line of the block's core: ('member' | 'head' | '', its fields)
    for l in ctl(port, 'dir status').splitlines():
        if l.startswith('DIRTWO '):
            m = re.match(r'DIRTWO \S+ (member|head) (.*)$', l); return (m.group(1), kv(m.group(2))) if m else ('', {})
    return '', {}
def swarm(port):   # the DIRSWARM line's fields
    for l in ctl(port, 'dir status').splitlines():
        if l.startswith('DIRSWARM '): return kv(l)
    return {}
def n(d, k):
    try: return int(d.get(k, '-1'))
    except ValueError: return -1
def dht_log():
    try: return open(os.path.join(OUT, 'dht.log'), encoding='utf-8', errors='replace').read()
    except OSError: return ''
def free_mb():   # the computer's free physical memory, MB (-1 unknown)
    try:
        if os.name == 'nt':
            import ctypes
            class MS(ctypes.Structure): _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong), ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                                                    ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong), ('ullTotalVirtual', ctypes.c_ulonglong),
                                                    ('ullAvailVirtual', ctypes.c_ulonglong), ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]
            m = MS(); m.dwLength = ctypes.sizeof(MS); ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)); return m.ullAvailPhys // (1 << 20)
        for l in open('/proc/meminfo'):
            if l.startswith('MemAvailable:'): return int(l.split()[1]) // 1024
    except Exception: pass
    return -1

class Holder:   # test_meet.py's H: an open holder of block 0-9, announced by the test switch
    def __init__(s, tag, i, two_=True, obs=0, mp=0):   # obs (round 1003): the observers a swarm it serves (MTD_TEST_OBS_CAP, v9.8zl), 0 the release's 6; mp (round 1004): its measuring contacts before busy (MTD_TEST_MP_CONTACTS, v9.8zm), 0 the release's 24
        s.tag, s.udp, s.ctl = tag, 42700 + i, 42800 + i
        s.k = os.path.join(OUT, tag + '.key'); s.own = os.path.join(OUT, tag + '-own'); s.d = os.path.join(OUT, tag + '-dir'); os.makedirs(s.own, exist_ok=True)
        card('proof', s.k, 0)
        card('make', s.k, os.path.join(s.own, '0-9.card'), 0, 'model=' + MODEL, 'split=0', 'last=9', 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0',
             'addr=127.0.0.1:%d' % (42750 + i), 'version=95', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % dnow(), 'ttl=3600')
        s.dev = keys(s.k)[0]; s.log = os.path.join(OUT, tag + '.out')
        s.p = start([BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.k, '--dir', s.d, '--dir-own', s.own, '--open'] + BASE + (['--dir-two-halves'] if two_ else []),
                    s.log, dict(ENV0, MTL_TEST='1', MTD_TEST_REACHABLE='1', **({'MTD_TEST_OBS_CAP': str(obs)} if obs else {}), **({'MTD_TEST_MP_CONTACTS': str(mp)} if mp else {})))
    def published(s): return os.path.exists(os.path.join(s.d, 'pub', '0-9.card'))
    def announced(s): return (' announce_peer from 127.0.0.1:%d' % s.udp) in dht_log()
class Head:   # test_meet.py's G: no block of its own, an observer card, `dir want`
    def __init__(s, tag, i, binp=None, two_=True, ip=None):   # ip: its own address (--big; round 1001)
        s.tag, s.udp, s.ctl = tag, 42700 + i, 42800 + i
        s.k = os.path.join(OUT, tag + '.key'); card('proof', s.k, 0); s.d = os.path.join(OUT, tag + '-dir')
        if binp: s.c = os.path.join(OUT, tag + '.card'); card('make', s.k, s.c, 0, 'link=' + keys(s.k)[1], 'issued=%d' % dnow(), 'ttl=3600')   # the older head (DT7): an observer card, as before
        else: s.c = os.path.join(s.d, 'day.card')   # round 1003: its own day card (release-profile-spec 4.2, as test_private.py): one identity for its core's short contacts and its dials (round 384's fault)
        s.d = os.path.join(OUT, tag + '-dir'); s.cards = os.path.join(OUT, tag + '-cards'); s.log = os.path.join(OUT, tag + '.out')
        s.p = start([binp or BIN, '--udp', str(s.udp), '--ctl', '127.0.0.1:%d' % s.ctl, '--device-key', s.k, '--dir', s.d, '--dir-cards', s.cards, '--card', s.c] + BASE + (['--dir-two-halves'] if two_ else []) + (['--bind', ip] if ip else []),
                    s.log, ENV0)
    def want(s): return ctl(s.ctl, 'dir want %s 0 9' % MODEL).strip()
def text(path):
    try: return open(path, encoding='utf-8', errors='replace').read()
    except OSError: return ''
def stop_all():
    for p in procs:
        try: p.kill(); p.wait(10)
        except Exception: pass
    del procs[:]

try:
    print('(the directory clock of every node moved by %d s: its hour turns about %.0f s after the start; real time is never changed)' % (OFF, LEAD), flush=True)
    if any(c in WANT for c in SMALL):
        start([sys.executable, os.path.join(ROOT, 'tools', 'mt-dir', 'test', 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))
        time.sleep(1.5)   # (the fake DHT prints nothing at its start; its first query in dht.log is a node's)
        M = [Holder('m1', 1), Holder('m2', 2)]
        tp, _ = wait_for(lambda: all(m.published() for m in M), 30)
        ta, _ = wait_for(lambda: all(m.announced() for m in M), 60)
        print('   (both members published after %s s, announced after %s s more)' % (tp, ta), flush=True)
        G = Head('g', 3); wait_for(lambda: 'START ' in text(G.log), 15); r = G.want()
        # 1001's fifth addendum: the first finished measure is seen from the want on (every 0.2 s), in the same loop that
        # waits for the view; round 1001's run looked for it only after the view's 35.6 s, so its DT3 clock started late
        t_meas = None; tv = None; t0w = time.time()
        while time.time() - t0w < 120 and (tv is None or t_meas is None):
            sw = swarm(G.ctl)
            if t_meas is None and n(sw, 'measured') >= 1: t_meas = time.time()
            if tv is None and n(sw, 'view') >= 2: tv = round(time.time() - t0w, 1)
            time.sleep(0.2)
        print('   (the head: want %s; both members in its view after %s s)' % (r, tv), flush=True)
        if 'DT1' in WANT:
            for x in M + [G]:
                kind, f = two(x.ctl); exp = 'head' if x is G else 'member'
                check('DT1', TWO_LINE in text(x.log) and kind == exp, '%s: the option\'s start line %s, DIRTWO %s (%d fields)' % (x.tag, TWO_LINE in text(x.log), kind or 'missing', len(f)))
        # ---- the head's first finished measure, then its walk 120 s after (rule (3)); the members' exchange runs meanwhile (rule (2))
        # (t_meas: read above, from the want on)
        tw, _ = wait_for(lambda: n(two(G.ctl)[1], 'walks') >= 1, 200, 0.2)
        t_walk = time.time() if tw is not None else None
        wait_for(lambda: (lambda f: n(f, 'nearq') >= 2 and n(f, 'neara') + n(f, 'drop') >= n(f, 'nearq'))(two(G.ctl)[1]), 10)   # (each NEARQ answered or dropped: 2 s a key)
        if 'DT2' in WANT:
            for m in M:
                tx, _ = wait_for(lambda m=m: (lambda f: n(f, 'near') >= 1 and n(f, 'nearq_out') >= 1 and n(f, 'nearq_in') >= 1 and n(f, 'neara_out') >= 1)(two(m.ctl)[1]), 60)
                f = two(m.ctl)[1]
                check('DT2', tx is not None, '%s: near=%s nearq_out=%s nearq_in=%s neara_out=%s named=%s meas=%s drop=%s' % (m.tag, f.get('near'), f.get('nearq_out'), f.get('nearq_in'), f.get('neara_out'), f.get('named'), f.get('meas'), f.get('drop')))
        if 'DT3' in WANT:
            gap = round(t_walk - t_meas, 1) if t_meas and t_walk else None
            check('DT3', gap is not None and 115.0 <= gap <= 135.0, 'walks=1 %s s after the first finished measure (120 s; timing: ten passes count)' % gap)
            f = two(G.ctl)[1]
            check('DT3', n(f, 'walks') == 1 and n(f, 'nearq') == 2 and n(f, 'neara') == 2 and n(f, 'drop') == 0 and n(f, 'named') >= 1,
                  'the head: walks=%s nearq=%s neara=%s busy=%s drop=%s named=%s over=%s strikes=%s' % tuple(f.get(k) for k in ('walks', 'nearq', 'neara', 'busy', 'drop', 'named', 'over', 'strikes')))
            for m in M:
                fm = two(m.ctl)[1]; check('DT3', n(fm, 'nearq_in') >= 2, '%s: nearq_in=%s (the other member\'s and the head\'s)' % (m.tag, fm.get('nearq_in')))
        if 'DT4' in WANT:
            f = two(G.ctl)[1]
            check('DT4', 'b' in f and n(f, 'b') == 0, 'the head\'s DIRTWO b=%s with two members (both in P: none can be in B)' % f.get('b', 'missing'))
            print('DT4 NOT COVERED here: B > 0 (the walk\'s named keys measured and not in P nor kept) needs more members than the TOPs hold: dir-emu HN1 (row 365)', flush=True)
        if 'DT5' in WANT:
            left = T_HOUR - time.time()
            tk, _ = wait_for(lambda: (lambda f: n(f, 'kept') >= 1 and n(f, 'watch') >= 1)(two(G.ctl)[1]), max(left, 0) + 90)
            f = two(G.ctl)[1]
            check('DT5', tk is not None, 'after the directory\'s hour (it turned %.0f s after this wait began): the head kept=%s watch=%s kept_out=%s' % (left, f.get('kept'), f.get('watch'), f.get('kept_out')))
            ti, _ = wait_for(lambda: sum(max(n(two(m.ctl)[1], 'watch_in'), 0) for m in M) >= 1, 30)
            fs = [two(m.ctl)[1] for m in M]
            check('DT5', ti is not None and all(n(x, 'watch_drop') == 0 for x in fs), 'the members: watch_in %s, watch_drop %s' % ([x.get('watch_in') for x in fs], [x.get('watch_drop') for x in fs]))
        open(os.path.join(OUT, 'status-small.txt'), 'w').write(''.join('== %s\n%s\n' % (x.tag, ctl(x.ctl, 'dir status')) for x in M + [G]))
        stop_all()
    print('DT8 NOT COVERED: a head feeding mt-block\'s folder, a B member chosen by mt-block\'s own ranking: it needs a model and mt-block (row 366\'s mt-block half)', flush=True)
    if any(c in WANT for c in BIG):
        nodes = A.heads + 3; fm = free_mb()
        if fm >= 0 and fm < 3072 + 80 * nodes:
            for c in BIG:
                if c in WANT: print('%s SKIP: %d MB free, the big frame wants %d MB (the drive\'s rule; not counted)' % (c, fm, 3072 + 80 * nodes), flush=True)
        else:
            start([sys.executable, os.path.join(ROOT, 'tools', 'mt-dir', 'test', 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht-big.out'))
            time.sleep(1.5)
            T = Holder('t', 4, obs=32, mp=8); M2 = Holder('t2', 5, obs=32)   # round 1003: 32 observers a swarm each (v9.8zl's switch): every head may measure T; round 1004: T busy past 8 measuring contacts (v9.8zm's switch)
            wait_for(lambda: T.published() and M2.published(), 30); wait_for(lambda: T.announced() and M2.announced(), 60)
            old_ok = os.path.isfile(OLD) and 'DT7' in WANT
            HS = [Head('h%02d' % i, 10 + i, ip='127.0.0.%d' % (10 + i)) for i in range(A.heads)]   # (round 1001: each head its own network)
            OH = Head('hold', 10 + A.heads, binp=OLD, two_=False, ip='127.0.0.%d' % (10 + A.heads)) if old_ok else None
            for h in HS + ([OH] if OH else []): wait_for(lambda h=h: 'START ' in text(h.log), 15, every=0.2)
            for h in HS + ([OH] if OH else []): h.want()   # (all at once: their first measures of T as close together as the frame allows)
            t_want = time.time(); firsts = {}; tb = None   # round 1003: T's busy byte, and each head's first measure (its swarm line, polled)
            while time.time() - t_want < 120 and (tb is None or len(firsts) < len(HS)):
                for h in HS:
                    if h.tag not in firsts and n(swarm(h.ctl), 'measured') >= 1: firsts[h.tag] = time.time() - t_want
                if tb is None and n(two(T.ctl)[1], 'mp_busy') >= 1: tb = round(time.time() - t_want, 1)
                time.sleep(0.5)
            fl = sorted(firsts.values()); spread = '%.1f s over %d heads (first %.1f s after the wants)' % (fl[-1] - fl[0], len(fl), fl[0]) if len(fl) >= 2 else 'not read (%d heads measured)' % len(fl)
            ft = two(T.ctl)[1]; busy_in = [h.tag for h in HS if n(two(h.ctl)[1], 'mp_busy_in') >= 1]
            if 'DT6' in WANT:
                check('DT6', tb is not None and busy_in, 'T past its 8 measuring contacts (round 1004\'s switch): mp_busy=%s (after %s s); heads that read a busy MPONG: %d of %d; the heads\' first measures spread %s' % (ft.get('mp_busy'), tb, len(busy_in), len(HS), spread))
            if 'DT7' in WANT:
                if not OH: print('DT7 SKIP: no older head binary at %s (not counted)' % OLD, flush=True)
                else:
                    tv, _ = wait_for(lambda: n(swarm(OH.ctl), 'view') >= 1 and n(swarm(OH.ctl), 'measured') >= 1, 60)
                    s = swarm(OH.ctl)
                    check('DT7', OH.p.poll() is None and tv is not None and n(two(T.ctl)[1], 'mp_busy') >= 1, 'the v9.8zg head: up %s, view=%s measured=%s (T at its cap: mp_busy=%s); "a lost MPING, never a wrong trip" NOT VERIFIED (no read-out of its trips)'
                          % (OH.p.poll() is None, s.get('view'), s.get('measured'), two(T.ctl)[1].get('mp_busy')))
            open(os.path.join(OUT, 'status-big.txt'), 'w').write(''.join('== %s\n%s\n' % (x.tag, ctl(x.ctl, 'dir status')) for x in [T, M2] + HS + ([OH] if OH else [])))
            stop_all()
    elif not A.big:
        print('DT6, DT7 not run (no --big): run_list.py\'s dirtwo-big runs them', flush=True)
finally:
    stop_all()
k = sum(1 for _, ok in RES if ok)
print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if RES and k == len(RES): print('ALL PASS', flush=True)
sys.exit(0 if RES and k == len(RES) else 1)
