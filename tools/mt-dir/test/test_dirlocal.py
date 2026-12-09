# The directory's local hand-over (docs\directory-spec.md 10; plan 03's 03.2, its mt-node half), with real mt-node
# processes on 127.0.0.1 and hand-over cards made by tools\mt-dir\out\mt-card.exe make (no network beyond this PC):
#   L1 a member's node with --dir-own on one hand-over card: its published card (D\pub\0-15.card) checks, is signed by
#      the same key, and differs from the hand-over only in fields 2, 4, 5, 9 (free places rounded: 5 -> 2), 10, 11, 12,
#      14, 17 and 18 (18 = the door port, the hand-over's field 11 port)
#   L2 a hand-over card by another key than --device-key's: refused (the log says so), nothing published
#   L3 a head's node: `dir want` the block, `dir feed` the member's published card (the test switch, MTL_TEST): within 2 s
#      KEY-0-15.card (the published bytes, unchanged) and KEY-0-15.route (four tokens: 127.0.1.x, a port, NET, OWN 0)
#      appear in --dir-cards, and an echo through the route works; `dir unfeed`: within 2 s both renamed .card.gone and
#      .route.gone (DIR-I8)
#   L4 two hand-over cards of one key for two blocks: two published cards with two sequences, both kept at a head under
#      two names; the member restarted with MTD_TEST_CLOCK_OFFSET_S=-10 (its clock 10 s back): its new sequences above
#      every earlier one (M5, DIR-I9)
#   L5 (round 520, directory-spec 10.14's Built, DIR-I72; mt-node v9.6x) a head started on a cards folder holding an earlier
#      run's KEY-0-15.card, KEY-0-15.route and KEY2-16-31.card beside speeds.txt, day.card, notes.txt and KEY2-0-15.card.gone:
#      within 2 s the three renamed .gone (their bytes), the four others unchanged, the line "2 card(s) and 1 route(s) of an
#      earlier run"; `dir want` and `dir feed` of L3's published card: KEY-0-15.card written again within 2 s (its bytes);
#      on a binary before v9.6x written down (a NOTE line)
#   L6 (round 522, directory-spec 3a.3, DIR-I73; mt-node v9.6y) a head whose D\weights holds a key seen on 3 UTC days and one seen
#      on 1: DIRID young_caps=on young=1; a head with no weights file: young_caps=off young=0; before v9.6y a NOTE line
#   L7 (round 523, directory-spec 5c.9; mt-node v9.6z) a member with a hand-over card of 0-15 that also wants 0-15; the card moved
#      aside: within 6 s its log's "a block no longer held: its core made again under the head's key"; before v9.6z a NOTE line
#   L8 (round 808, KC2 of tests owed 267; directory-spec 3a.5b, DIR-I87; mt-node v9.7w, (c) v9.8b) a member with nine hand-over
#      cards of one key, nine blocks: nine published, eight held (DIRSWARM held=1), the ninth handed to no swarm and said once (the
#      log's key_cap line, DIRUNITS key_cap=1); restarted on the same folders: the same; one held run's card moved aside: the
#      ninth held within 6 s, eight in all, said no second time
#   L9 (round 813, directory-spec 3a.4's housekeeping, DIR-I102; mt-node v9.8d) a head whose D\evidence holds the TWICE files of
#      a key whose mark is kept, of one whose mark is 91 days old, of one with no weights line, and notes.txt: 1.5 s after the
#      start the two go, the two others stay, DIRID twice_out=2 twice_failed=0
#   L11 (round 969, directory-spec 10.16, AGE-I1; mt-node v9.8w; WRITTEN, NOT RUN) a head whose D\weights is of yesterday (a key
#      of three days, a key of one): within 75 s D\ages is there: `DNAG1 TODAY`, the first key `FIRST YESTERDAY 3`, the second
#      `YESTERDAY YESTERDAY 1`, rising by key, no other line
#   L10 (round 815, directory-spec 3a.4's marks' cap, DIR-I103; mt-node v9.8f) a head whose D\weights holds 1,002 kept TWICE marks
#      of 1,002 keys and whose D\evidence holds the files of the three oldest keys and of the newest: 1.5 s after the start DIRID
#      twice_capped=2 twice_out=2, the two oldest keys' files gone, the two others left; without twice_capped= a NOTE line
#   L12 (round 977, directory-spec 5a.31, DIR-I31; mt-node v9.8z; WRITTEN, NOT RUN) a member whose D\units.txt cuts its model into
#      units of 4 layers and whose hand-over card is 0-5, off the edges: without --dir-layout-strict one core as today (a
#      DIRSWARM line, `dir layout` strict=0 off_layout=0); started again with it: no DIRSWARM line, `dir layout` strict=1
#      off_layout=1, the log's "handed to no swarm (off_layout)" line once; a card 0-7, on the edges, with the option: its two
#      units' cores
#   L14 (round 983, directory-spec 10.17.5, DIR-I151 to DIR-I155; mt-node v9.8zd; WRITTEN, NOT RUN) the look: a head without
#      --dir-look refuses `dir holders MODELHEX FIRST LAST` ("the look is not on"); with it two looks start, a third is refused,
#      nothing of a look is a want (`dir status` wanted=0, no card file, the model in no state), a want of the block ends its look
#      and answers `wanted`. No swarm is found here: a look that finds a holder is owed in test_dirnet's frame
# Not timing tests (each wait is a bound). Ports 35100-35199.
#   python tools\mt-dir\test\test_dirlocal.py [--bin tools\mt-link\out\mt-node-v95a.exe] [--card tools\mt-dir\out\mt-card.exe]
# Written 18 Nov (plan 03's 03.2), NOT RUN.
import argparse, os, re, shutil, socket, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
ap = argparse.ArgumentParser()
ap.add_argument('--bin', default=os.path.join(ROOT, 'tools', 'mt-link', 'out', 'mt-node-v95a.exe'))
ap.add_argument('--card', default=os.path.join(ROOT, 'tools', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--out', default=''); A = ap.parse_args()
BIN, CARD = os.path.abspath(A.bin), os.path.abspath(A.card)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'dirlocal-' + time.strftime('%H%M%S')); os.makedirs(OUT)   # (round 439: --out)
MODEL = '4d' * 16; BLOCKP, ECHO = 35150, 35150   # the member's block port: an echo here stands for its mt-block
P = dict(m_udp=35101, m_ctl=35111, h_udp=35102, h_ctl=35112)
RES = []; procs = []

def check(name, ok, detail=''):
    RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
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
def fields(b):   # the card's fields by type (the structure only; mt-card check judges the rest)
    f = {}; o = 6; end = len(b) - 64
    while o + 3 <= end: t = b[o]; n = int.from_bytes(b[o + 1:o + 3], 'little'); f[t] = b[o + 3:o + 3 + n]; o += 3 + n
    return f
def seq_of(b): return int.from_bytes(fields(b)[4], 'little')
def wait_file(path, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        if os.path.exists(path): return round(time.time() - t0, 2)
        time.sleep(0.1)
    return None
def mk_card(keyfile, out, extra):
    r = subprocess.run([CARD, 'make', keyfile, out, '0'] + extra, capture_output=True, text=True); return r.returncode == 0
def link_key(keyfile):
    r = subprocess.run([BIN, '--device-key', keyfile, '--show-keys'], capture_output=True, text=True).stdout
    m = re.search(r'link key ([0-9a-f]{64})', r); return m.group(1) if m else ''
def dev_key(keyfile):
    r = subprocess.run([BIN, '--device-key', keyfile, '--show-keys'], capture_output=True, text=True).stdout
    m = re.search(r'device key ([0-9a-f]{64})', r); return m.group(1) if m else ''
def start(args, log, env=None):
    e = dict(os.environ); e.update({'MTL_TEST': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1'}); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(log, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def stop(p, port):
    ctl(port, 'quit')
    try: p.wait(10)
    except Exception: p.kill()
def member(tag, keyfile, own, env=None):
    D = os.path.join(OUT, tag + '-dir'); log = os.path.join(OUT, tag + '-member.out')
    p = start([BIN, '--udp', str(P['m_udp']), '--ctl', '127.0.0.1:%d' % P['m_ctl'], '--device-key', keyfile, '--dir', D, '--dir-own', own, '--open', '--open-ports', str(BLOCKP),
               '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'], log, env)
    return p, D, log
def head(tag, keyfile, mycard):
    D = os.path.join(OUT, tag + '-hdir'); C = os.path.join(OUT, tag + '-cards'); log = os.path.join(OUT, tag + '-head.out')
    p = start([BIN, '--udp', str(P['h_udp']), '--ctl', '127.0.0.1:%d' % P['h_ctl'], '--device-key', keyfile, '--dir', D, '--dir-cards', C, '--card', mycard,
               '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'], log)
    return p, D, C
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(8)
    def run():
        while True:
            c, _ = srv.accept()
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    c.sendall(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
def echo_via(ip, port):
    try:
        c = socket.create_connection((ip, port), timeout=10); want = b'dirlocal-echo' * 100; c.sendall(want); got = b''; c.settimeout(10)
        while len(got) < len(want):
            d = c.recv(65536)
            if not d: break
            got += d
        c.close(); return got == want
    except Exception: return False

if not os.path.exists(BIN) or not os.path.exists(CARD): sys.exit('test_dirlocal: %s or %s missing' % (BIN, CARD))
st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True).stdout
if 'directory DL' not in st: print('NOT READY: %s has no directory (its selftest has no DL line: v9.5a or later)' % BIN); sys.exit(2)
echo_srv(ECHO)
KM, KX, KH = (os.path.join(OUT, n + '.key') for n in ('member', 'other', 'head'))
for k in (KM, KX, KH): subprocess.run([CARD, 'proof', k, '0'], capture_output=True)   # mt-card makes the key file (06.4's format, the one mt-node's --device-key reads) when absent
try:
    hand = ['model=' + MODEL, 'width=4096', 'kind=cpu-test', 't1=9.5', 't512=120', 'uplink=20000', 'free=5', 'jd=3', 'addr=127.0.0.1:%d' % BLOCKP, 'version=95']
    # ---- L1
    O1 = os.path.join(OUT, 'L1-own'); os.makedirs(O1)
    check('L1 a hand-over card made', mk_card(KM, os.path.join(O1, '0-15.card'), hand + ['split=0', 'last=15', 'seq=%d' % int(time.time() * 1000)]))
    pm, D1, log1 = member('L1', KM, O1); pub = os.path.join(D1, 'pub', '0-15.card')
    t = wait_file(pub, 15); check('L1 the node published its card for 0-15', t is not None, '(%s s)' % t)
    if t is not None:
        time.sleep(0.3); hb, pb = open(os.path.join(O1, '0-15.card'), 'rb').read(), open(pub, 'rb').read(); fh, fp = fields(hb), fields(pb)
        ck = subprocess.run([CARD, 'check', pub, '0'], capture_output=True, text=True).stdout
        differ = sorted(t2 for t2 in set(fh) | set(fp) if fh.get(t2) != fp.get(t2))
        check('L1 it checks (mt-card check)', ck.startswith('OK'), ck.strip()[:120])
        check('L1 the same key and proof (fields 1 and 3)', fh[1] == fp[1] and fh[3] == fp[3])
        check('L1 it differs only in 2, 4, 5, 9, 10, 11, 12, 14, 17, 18', set(differ) <= {2, 4, 5, 9, 10, 11, 12, 14, 17, 18}, str(differ))
        check('L1 field 2 is the node\'s link key, 9 rounded (5 -> 2), 18 the door port', fp.get(2, b'').hex() == link_key(KM) and fp.get(9, b'\xff')[:1] == b'\x02' and int.from_bytes(fp.get(18, b'\0\0'), 'little') == BLOCKP)
    stop(pm, P['m_ctl'])
    # ---- L2
    O2 = os.path.join(OUT, 'L2-own'); os.makedirs(O2)
    mk_card(KX, os.path.join(O2, '0-15.card'), hand + ['split=0', 'last=15'])
    pm, D2, log2 = member('L2', KM, O2); time.sleep(6)
    lg = open(log2, encoding='utf-8', errors='replace').read(); pubs = os.listdir(os.path.join(D2, 'pub')) if os.path.isdir(os.path.join(D2, 'pub')) else []
    check('L2 a hand-over card by another key: refused, nothing published (DIR-I9)', 'another key' in lg and not [x for x in pubs if x.endswith('.card')], str(pubs))
    stop(pm, P['m_ctl'])
    # ---- L3
    O3 = os.path.join(OUT, 'L3-own'); os.makedirs(O3)
    mk_card(KM, os.path.join(O3, '0-15.card'), hand + ['split=0', 'last=15'])
    hcard = os.path.join(OUT, 'head.card'); mk_card(KH, hcard, ['link=' + link_key(KH)])   # an observer card (no field 6)
    pm, D3, _ = member('L3', KM, O3); pub = os.path.join(D3, 'pub', '0-15.card'); wait_file(pub, 15)
    ph, DH, CH = head('L3', KH, hcard); time.sleep(1.0)
    r1 = ctl(P['h_ctl'], 'dir want %s 0 15' % MODEL); t0 = time.time(); r2 = ctl(P['h_ctl'], 'dir feed %s' % pub)
    name = os.path.join(CH, dev_key(KM) + '-0-15')
    tc, tr = wait_file(name + '.card', 2.0), wait_file(name + '.route', max(0.1, 2.0 - (time.time() - t0)))
    check('L3 dir want and dir feed answered ok', r1.startswith('ok') and r2.startswith('ok'), (r1 + ' | ' + r2).strip())
    check('L3 the .card within 2 s, the published bytes unchanged', tc is not None and open(name + '.card', 'rb').read() == open(pub, 'rb').read(), '(%s s)' % tc)
    rt = open(name + '.route').read().split() if tr is not None else []
    check('L3 the .route within 2 s: 127.0.1.x PORT NET OWN 0', tr is not None and len(rt) == 4 and rt[0].startswith('127.0.1.') and rt[1].isdigit() and rt[3] == '0', ' '.join(rt))
    check('L3 an echo through the route reaches the member\'s block port', len(rt) == 4 and echo_via(rt[0], int(rt[1])))
    r3 = ctl(P['h_ctl'], 'dir unfeed %s 0 15' % dev_key(KM)); tg = wait_file(name + '.card.gone', 2.0)
    if tg is not None: wait_file(name + '.route.gone', max(0.0, 2.0 - tg))   # (round 435) both within 2 s: the node renames the two in one pass, the card first
    check('L3 dir unfeed: .card.gone and .route.gone within 2 s, the .card and .route gone (DIR-I8)', r3.startswith('ok') and tg is not None and os.path.exists(name + '.route.gone') and not os.path.exists(name + '.card') and not os.path.exists(name + '.route'), '(%s s)' % tg)
    stop(ph, P['h_ctl']); stop(pm, P['m_ctl'])
    # ---- L4
    O4 = os.path.join(OUT, 'L4-own'); os.makedirs(O4)
    mk_card(KM, os.path.join(O4, '0-15.card'), hand + ['split=0', 'last=15']); mk_card(KM, os.path.join(O4, '16-31.card'), hand + ['split=16', 'last=31'])
    pm, D4, _ = member('L4', KM, O4); a, b = os.path.join(D4, 'pub', '0-15.card'), os.path.join(D4, 'pub', '16-31.card')
    ok2 = wait_file(a, 15) is not None and wait_file(b, 15) is not None; s_a, s_b = (seq_of(open(a, 'rb').read()), seq_of(open(b, 'rb').read())) if ok2 else (0, 0)
    check('L4 two published cards, two sequences of one key', ok2 and s_a != s_b, '(%d, %d)' % (s_a, s_b))
    ph, DH4, CH4 = head('L4', KH, hcard); time.sleep(1.0)
    for blk in ('0 15', '16 31'): ctl(P['h_ctl'], 'dir want %s %s' % (MODEL, blk))
    ctl(P['h_ctl'], 'dir feed %s' % a); ctl(P['h_ctl'], 'dir feed %s' % b); time.sleep(2.0)
    names = sorted(x for x in os.listdir(CH4) if x.endswith('.card'))
    check('L4 both kept at the head under two names', len(names) == 2 and names[0].endswith('-0-15.card') and names[1].endswith('-16-31.card'), str(names))
    stop(ph, P['h_ctl']); stop(pm, P['m_ctl']); top = max(s_a, s_b)
    seqf = open(os.path.join(D4, 'seq')).read().strip() if os.path.exists(os.path.join(D4, 'seq')) else '0'
    for f in (a, b): os.replace(f, f + '.before-restart')   # (the test's own files: moved aside, so the new ones are seen)
    pm, _, _ = member('L4', KM, O4, {'MTD_TEST_CLOCK_OFFSET_S': '-10'})
    ok3 = wait_file(a, 15) is not None and wait_file(b, 15) is not None; n_a, n_b = (seq_of(open(a, 'rb').read()), seq_of(open(b, 'rb').read())) if ok3 else (0, 0)
    check('L4 restarted with its clock 10 s back: every new sequence above every earlier one (M5)', ok3 and min(n_a, n_b) > max(top, int(seqf or 0)) and n_a != n_b, '(before %d, file %s; after %d, %d)' % (top, seqf, n_a, n_b))
    stop(pm, P['m_ctl'])
    # ---- L5 (round 520, 10.14's Built, DIR-I72): an earlier run's view files renamed .gone at the start, nothing else touched
    C5 = os.path.join(OUT, 'L5-cards'); os.makedirs(C5); k5, k6 = dev_key(KM), dev_key(KX); pub3 = os.path.join(D3, 'pub', '0-15.card')
    prev5 = {k5 + '-0-15.card': b'DNC1 an earlier run\'s card', k5 + '-0-15.route': b'127.0.1.9 40000 10.97 0\n', k6 + '-16-31.card': b'DNC1 another earlier card'}
    keep5 = {'speeds.txt': b'# mt-block\'s file\n', 'day.card': b'DNC1 the day card', 'notes.txt': b'notes\n', k6 + '-0-15.card.gone': b'DNC1 an older .gone'}
    for n5, b5 in list(prev5.items()) + list(keep5.items()): open(os.path.join(C5, n5), 'wb').write(b5)
    new5 = 'an earlier run\'s view ER ok' in st; ph5, _, _ = head('L5', KH, hcard); t5 = time.time()
    def gone5(): return all(os.path.exists(os.path.join(C5, n + '.gone')) and not os.path.exists(os.path.join(C5, n)) for n in prev5)
    while time.time() - t5 < 2.0 and not gone5(): time.sleep(0.05)
    tg5 = time.time() - t5 if gone5() else None; time.sleep(0.3)
    def rd5(n):
        try: return open(os.path.join(C5, n), 'rb').read()
        except OSError: return None
    bytes5 = all(rd5(n + '.gone') == b for n, b in prev5.items()); kept5 = all(rd5(n) == b for n, b in keep5.items())
    lg5 = open(os.path.join(OUT, 'L5-head.out'), encoding='utf-8', errors='replace').read(); said5 = '2 card(s) and 1 route(s) of an earlier run' in lg5
    ctl(P['h_ctl'], 'dir want %s 0 15' % MODEL); t5b = time.time(); r5 = ctl(P['h_ctl'], 'dir feed %s' % pub3)
    nm5 = os.path.join(C5, k5 + '-0-15.card'); tc5 = None
    while time.time() - t5b < 2.0:
        if rd5(k5 + '-0-15.card') == open(pub3, 'rb').read(): tc5 = time.time() - t5b; break
        time.sleep(0.05)
    det5 = ('(renamed .gone after %s s, their bytes %s; the four others unchanged %s; said %s; fed again: %s, the card written after %s s)'
            % ('%.2f' % tg5 if tg5 is not None else None, bytes5, kept5, said5, r5.strip(), '%.2f' % tc5 if tc5 is not None else None))
    if new5: check('L5 an earlier run\'s view files renamed .gone at the start, nothing else touched, a fed card written afresh (DIR-I72)', tg5 is not None and bytes5 and kept5 and said5 and r5.startswith('ok') and tc5 is not None, det5)
    else: print('NOTE L5 written down on a binary before v9.6x: %s' % det5, flush=True)
    stop(ph5, P['h_ctl'])
    # ---- L6 (round 522, 3a.3, DIR-I73): the young caps only on a record of 3 days
    new6 = 'young caps on a record YC ok' in st; got6 = []
    for tag6, rec6 in (('L6a', True), ('L6b', False)):
        D6 = os.path.join(OUT, tag6 + '-hdir'); os.makedirs(D6)
        if rec6:
            now6 = int(time.time()); day6 = now6 // 86400
            open(os.path.join(D6, 'weights'), 'w', newline='\n').write('DNWT1 %d\n%s %d %015x 0 0 0\n%s %d %015x 0 0 0\n' % (day6, 'ab' * 32, now6 - 3 * 86400, 7, 'cd' * 32, now6, 1))
        p6, _, _ = head(tag6, KH, hcard); time.sleep(1.5)
        l6 = next((x for x in ctl(P['h_ctl'], 'dir status').splitlines() if x.startswith('DIRID')), '')
        got6.append(' '.join(x for x in l6.split() if x.startswith(('weights=', 'young=', 'young_caps='))))
        stop(p6, P['h_ctl'])
    ok6 = got6 == ['weights=2 young=1 young_caps=on', 'weights=0 young=0 young_caps=off']
    if new6: check('L6 the young caps only on a record of 3 days: DIRID young_caps=on young=1 with it, off and 0 without (DIR-I73)', ok6, str(got6))
    else: print('NOTE L6 written down on a binary before v9.6y: %s' % got6, flush=True)
    # ---- L7 (round 523, 5c.9): a block no longer held, observed under the head's key at once
    new7 = 'a late TWICE and the caps a kind LK ok' in st
    O7 = os.path.join(OUT, 'L7-own'); os.makedirs(O7)
    mk_card(KM, os.path.join(O7, '0-15.card'), hand + ['split=0', 'last=15'])
    pm7, D7, log7 = member('L7', KM, O7); t7p = wait_file(os.path.join(D7, 'pub', '0-15.card'), 15)
    r7 = ctl(P['m_ctl'], 'dir want %s 0 15' % MODEL); time.sleep(1.0)
    os.replace(os.path.join(O7, '0-15.card'), os.path.join(O7, '0-15.card.aside')); t7 = time.time(); said7 = None   # (the test's own file: moved aside)
    while time.time() - t7 < 6.0:
        lg7 = open(log7, encoding='utf-8', errors='replace').read()
        if 'a block no longer held: its core made again under the head' in lg7: said7 = round(time.time() - t7, 2); break
        time.sleep(0.1)
    det7 = '(published after %s s; want %s; the hand-over card moved aside: said after %s s)' % (t7p, r7.strip(), said7)
    if new7: check('L7 a block no longer held: its core made again under the head\'s key at once (5c.9)', t7p is not None and said7 is not None, det7)
    else: print('NOTE L7 written down on a binary before v9.6z: %s' % det7, flush=True)
    stop(pm7, P['m_ctl'])
    # ---- L8 (round 808, KC2 of tests owed 267; 3a.5b, DIR-I87): the hand-over's ninth run, across a restart, and once a slot frees
    new8 = 'selftest: 8 blocks a key KC ok' in st; vm8 = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', st)
    new8c = bool(vm8) and (int(vm8.group(1)), int(vm8.group(2)), vm8.group(3)) >= (9, 8, 'b')
    O8 = os.path.join(OUT, 'L8-own'); os.makedirs(O8); runs8 = [(16 * i, 16 * i + 15) for i in range(9)]
    for a8, b8 in runs8: mk_card(KM, os.path.join(O8, '%d-%d.card' % (a8, b8)), hand + ['split=%d' % a8, 'last=%d' % b8])
    def st8():
        hd, un = {}, ''
        for x in ctl(P['m_ctl'], 'dir status').splitlines():
            m8 = re.match(r'DIRSWARM \S+ (\d+)-(\d+) held=(\d)', x)
            if m8: hd[(int(m8.group(1)), int(m8.group(2)))] = int(m8.group(3))
            if x.startswith('DIRUNITS'): un = x.strip()
        return hd, un
    def wait8(D8, cap, want_pub=9):
        t08 = time.time(); pubs, hd, un = [], {}, ''
        while time.time() - t08 < cap:
            pubs = sorted(f for f in os.listdir(os.path.join(D8, 'pub')) if f.endswith('.card')) if os.path.isdir(os.path.join(D8, 'pub')) else []
            hd, un = st8()
            if len(pubs) == want_pub and sum(hd.values()) == 8: return round(time.time() - t08, 1), pubs, hd, un
            time.sleep(0.3)
        return None, pubs, hd, un
    def said8(log8): return open(log8, encoding='utf-8', errors='replace').read().count('is handed to no swarm (key_cap)')
    pm8, D8, log8 = member('L8', KM, O8); t8, pubs8, hd8, un8 = wait8(D8, 60); time.sleep(2.5); hd8, un8 = st8(); n8 = said8(log8)
    out8 = [r for r in runs8 if hd8.get(r) != 1]
    det8 = '(%s s; published %d; held %d; not held %s; said %d; %s)' % (t8, len(pubs8), sum(hd8.values()), out8, n8, un8)
    if new8: check('L8 nine runs of one key: nine published, eight held, the ninth handed to no swarm, said once, DIRUNITS key_cap=1 (KC2, DIR-I87)', t8 is not None and len(out8) == 1 and n8 == 1 and un8.endswith('key_cap=1'), det8)
    else: print('NOTE L8 written down on a binary before v9.7w: %s' % det8, flush=True)
    stop(pm8, P['m_ctl']); shutil.copyfile(log8, log8 + '.first-start')   # (the first start's log kept beside the restart's)
    for f8 in pubs8: os.replace(os.path.join(D8, 'pub', f8), os.path.join(D8, 'pub', f8 + '.before-restart'))   # (the test's own files: moved aside, so the new ones are seen)
    pm8, D8, log8 = member('L8', KM, O8); t8b, pubs8b, hd8b, un8b = wait8(D8, 60); time.sleep(2.5); hd8b, un8b = st8(); n8b = said8(log8)
    out8b = [r for r in runs8 if hd8b.get(r) != 1]
    det8b = '(%s s; published %d; held %d; not held %s; said %d; %s)' % (t8b, len(pubs8b), sum(hd8b.values()), out8b, n8b, un8b)
    if new8: check('L8 restarted on the same folders: the same again (nothing kept on disk), the same ninth (the files\' order)', t8b is not None and out8b == out8 and n8b == 1 and un8b.endswith('key_cap=1'), det8b)
    else: print('NOTE L8 (restart) written down on a binary before v9.7w: %s' % det8b, flush=True)
    gone8 = next((r for r in runs8 if r not in out8b), None); t8c = None; hd8c = {}
    if gone8 is not None and len(out8b) == 1:
        os.replace(os.path.join(O8, '%d-%d.card' % gone8), os.path.join(O8, '%d-%d.card.aside' % gone8)); t08 = time.time()   # (the test's own file: moved aside)
        while time.time() - t08 < 6.0:
            hd8c, _ = st8()
            if hd8c.get(out8b[0]) == 1 and hd8c.get(gone8) != 1: t8c = round(time.time() - t08, 1); break
            time.sleep(0.3)
        time.sleep(2.5); hd8c, un8c = st8()
    lg8 = open(log8, encoding='utf-8', errors='replace').read(); n8c = said8(log8)
    det8c = '(moved aside %s; the ninth %s held after %s s; held %d; GONE said %s; key_cap said %d)' % (gone8, out8b[:1], t8c, sum(hd8c.values()), 'is GONE' in lg8, n8c)
    if new8c: check('L8 one held run\'s card moved aside: the ninth held within 6 s, eight in all, key_cap said no second time (v9.8b)', t8c is not None and sum(hd8c.values()) == 8 and hd8c.get(gone8) != 1 and n8c == 1 and 'is GONE' in lg8, det8c)
    else: print('NOTE L8 (a slot freed) written down on a binary before v9.8b: %s' % det8c, flush=True)
    stop(pm8, P['m_ctl'])
    # ---- L9 (round 813, 3a.4's housekeeping, DIR-I102): a TWICE file whose key's mark is over or absent leaves at the start
    new9 = 'housekeeping TK ok' in st
    D9 = os.path.join(OUT, 'L9-hdir'); E9 = os.path.join(D9, 'evidence'); os.makedirs(E9)
    now9 = int(time.time()); day9 = now9 // 86400
    open(os.path.join(D9, 'weights'), 'w', newline='\n').write('DNWT1 %d\n%s %d %015x %d 0 0\n%s %d %015x %d 0 0\n' % (day9, 'ab' * 32, now9 - 200 * 86400, 1, now9 - 100, 'cd' * 32, now9 - 200 * 86400, 1, now9 - 91 * 86400))
    names9 = ['ab' * 32 + '.twice', 'cd' * 32 + '.twice', 'ef' * 32 + '.twice', 'notes.txt']
    for n9 in names9: open(os.path.join(E9, n9), 'wb').write(b'x')
    p9, _, _ = head('L9', KH, hcard); time.sleep(1.5)
    l9 = next((x for x in ctl(P['h_ctl'], 'dir status').splitlines() if x.startswith('DIRID')), '')
    left9 = sorted(os.listdir(E9)); stop(p9, P['h_ctl'])
    got9 = ' '.join(x for x in l9.split() if x.startswith(('twice_out=', 'twice_failed=')))
    ok9 = left9 == sorted([names9[0], names9[3]]) and got9 == 'twice_out=2 twice_failed=0'
    det9 = '(left %s; %s)' % (left9, got9)
    if new9: check('L9 at the start the TWICE files of a key whose mark is over or absent taken away, the kept one and another name left (3a.4, DIR-I102)', ok9, det9)
    else: print('NOTE L9 written down on a binary before v9.8d: %s' % det9, flush=True)
    # ---- L10 (round 815, 3a.4's marks' cap, DIR-I103): a weights file of 1,002 kept marks keeps the newest 1,000 at the load
    D10 = os.path.join(OUT, 'L10-hdir'); E10 = os.path.join(D10, 'evidence'); os.makedirs(E10)
    now10 = int(time.time()); day10 = now10 // 86400
    w10 = ['DNWT1 %d' % day10] + ['%064x %d %015x %d 0 0' % (i + 1, now10 - 200 * 86400, 1, now10 - 3000 + i) for i in range(1002)]
    open(os.path.join(D10, 'weights'), 'w', newline='\n').write('\n'.join(w10) + '\n')
    names10 = ['%064x.twice' % k for k in (1, 2, 3, 1002)]
    for n10 in names10: open(os.path.join(E10, n10), 'wb').write(b'x')
    p10, _, _ = head('L10', KH, hcard); time.sleep(1.5)
    l10 = next((x for x in ctl(P['h_ctl'], 'dir status').splitlines() if x.startswith('DIRID')), '')
    left10 = sorted(os.listdir(E10)); stop(p10, P['h_ctl'])
    got10 = ' '.join(x for x in l10.split() if x.startswith(('twice_out=', 'twice_capped=')))
    ok10 = left10 == sorted([names10[2], names10[3]]) and got10 == 'twice_out=2 twice_capped=2'
    det10 = '(left %d files: %s; %s)' % (len(left10), [n[-12:] for n in left10], got10)
    if 'twice_capped=' in l10: check('L10 a weights file of 1,002 kept TWICE marks: the newest 1,000 kept, the two oldest cleared and their files taken away at the first sweep (3a.4, DIR-I103)', ok10, det10)
    else: print('NOTE L10 written down on a binary without twice_capped= (before v9.8f): %s' % det10, flush=True)
    # ---- L11 (round 969, 10.16, AGE-I1): the ages' file beside the weights. WRITTEN, NOT RUN
    new11 = "round 969's pieces M969 ok" in st
    D11 = os.path.join(OUT, 'L11-hdir'); os.makedirs(D11); now11 = int(time.time()); day11 = now11 // 86400; A11 = os.path.join(D11, 'ages')
    open(os.path.join(D11, 'weights'), 'w', newline='\n').write('DNWT1 %d\n%s %d %015x 0 0 0\n%s %d %015x 0 0 0\n' % (day11 - 1, 'ab' * 32, (day11 - 3) * 86400 + 60, 7, 'cd' * 32, (day11 - 1) * 86400 + 60, 1))
    p11, _, _ = head('L11', KH, hcard); t11 = wait_file(A11, 75); time.sleep(0.5)
    got11 = open(A11, encoding='ascii', errors='replace').read().split('\n') if t11 is not None else []; stop(p11, P['h_ctl'])
    want11 = ['DNAG1 %d' % day11, '%s %d %d 3' % ('ab' * 32, day11 - 3, day11 - 1), '%s %d %d 1' % ('cd' * 32, day11 - 1, day11 - 1), '']
    det11 = '(after %s s; %s; wanted %s)' % (t11, [x[:6] + '..' + x[64:] if len(x) > 64 else x for x in got11], [x[:6] + '..' + x[64:] if len(x) > 64 else x for x in want11])
    if new11: check('L11 D\\ages beside D\\weights within 75 s: its day, each key\'s first and last day seen and its days of the last 60 (10.16, AGE-I1)', t11 is not None and got11 == want11, det11)
    else: print('NOTE L11 written down on a binary before v9.8w: %s' % det11, flush=True)
    # ---- L12 (round 977, 5a.31, DIR-I31): a published range off the units' template gets no swarm with --dir-layout-strict. WRITTEN, NOT RUN
    if 'M977' in st:
        def run12(tag, last, strict):
            O12 = os.path.join(OUT, tag + '-own'); D12 = os.path.join(OUT, tag + '-dir'); log12 = os.path.join(OUT, tag + '-member.out'); os.makedirs(O12); os.makedirs(D12)
            open(os.path.join(D12, 'units.txt'), 'w', newline='\n').write('%s 4 0 16\n' % MODEL)
            mk_card(KM, os.path.join(O12, '0-%d.card' % last), hand + ['split=0', 'last=%d' % last, 'seq=%d' % int(time.time() * 1000)])
            p12 = start([BIN, '--udp', str(P['m_udp']), '--ctl', '127.0.0.1:%d' % P['m_ctl'], '--device-key', KM, '--dir', D12, '--dir-own', O12, '--open', '--open-ports', str(BLOCKP),
                         '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'] + (['--dir-layout-strict'] if strict else []), log12)
            t12 = wait_file(os.path.join(D12, 'pub', '0-%d.card' % last), 15); time.sleep(3.0)   # (the templates are read at the start; the cores follow the published card within a turn)
            stt = ctl(P['m_ctl'], 'dir status'); lay = ctl(P['m_ctl'], 'dir layout').strip(); stop(p12, P['m_ctl'])
            return t12, sum(1 for x in stt.splitlines() if x.startswith('DIRSWARM ')), lay, open(log12, encoding='utf-8', errors='replace').read().count('is handed to no swarm (off_layout)')
        a12, b12, c12 = run12('L12a', 5, False), run12('L12b', 5, True), run12('L12c', 7, True)
        check('L12 a range off the units\' edges: one core without --dir-layout-strict, none with it and said once (off_layout=1); a range on the edges with it: its two units\' cores (5a.31, DIR-I31)',
              all(x[0] is not None for x in (a12, b12, c12)) and a12[1:] == (1, 'ok strict=0 off_layout=0 models=1', 0) and b12[1:] == (0, 'ok strict=1 off_layout=1 models=1', 1) and c12[1:] == (2, 'ok strict=1 off_layout=0 models=1', 0),
              '(published after, cores, `dir layout`, the log\'s lines: off the edges without the option %s; with it %s; on the edges with it %s)' % (a12, b12, c12))
    else: print('NOTE L12 (5a.31, DIR-I31) needs a binary of round 977 (its selftest names M977)', flush=True)
    # ---- L13 (round 982, mt-node v9.8zc; directory-spec 10.17.1, DIR-I149, DIR-I150): `dir holders MODELHEX`. WRITTEN, NOT RUN. A head
    # of its own that wants two blocks of the model and is fed three cards made by the card tool under three keys: one with a store
    # door (0-15), one with none (0-15), one with a door for the second block (16-31). NOT VERIFIED BEFORE A RUN: that a card the
    # tool made alone (no node published it) passes the view's check with `store=` (mt-card r974's word for field 21) and `link=`;
    # if it does not, the cards must come from three members that hold a `store-port` (OP10's way).
    if 'M982' in st:
        stop(ph, P['h_ctl']) if ph.poll() is None else None
        K13 = [os.path.join(OUT, 'L13-%d.key' % i) for i in range(3)]
        for k in K13: subprocess.run([CARD, 'proof', k, '0'], capture_output=True)
        ph, DH13, CH13 = head('L13', KH, hcard); time.sleep(1.0)
        w13 = [ctl(P['h_ctl'], 'dir want %s 0 15' % MODEL), ctl(P['h_ctl'], 'dir want %s 16 31' % MODEL)]
        spec13 = (('door', K13[0], ['split=0', 'last=15', 'store=40123']), ('none', K13[1], ['split=0', 'last=15']), ('next', K13[2], ['split=16', 'last=31', 'store=40124']))
        f13 = []
        for tag, k, more in spec13:
            cp = os.path.join(OUT, 'L13-%s.card' % tag); mk_card(k, cp, hand + more + ['link=' + link_key(k), 'seq=%d' % int(time.time() * 1000)]); f13.append(ctl(P['h_ctl'], 'dir feed %s' % cp))
        time.sleep(1.5); st13a = ctl(P['h_ctl'], 'dir status'); files13a = sorted(os.listdir(CH13))
        h13 = ctl(P['h_ctl'], 'dir holders %s' % MODEL).splitlines(); o13 = ctl(P['h_ctl'], 'dir holders %s' % ('5a' * 16))
        bad13 = [ctl(P['h_ctl'], 'dir holders'), ctl(P['h_ctl'], 'dir holders %s 0 15' % MODEL), ctl(P['h_ctl'], 'dir holders %s' % MODEL.upper()), ctl(P['h_ctl'], 'dir holders %s' % MODEL[:31])]
        st13b = ctl(P['h_ctl'], 'dir status'); files13b = sorted(os.listdir(CH13))
        rows13 = [dict(x.split('=', 1) for x in l.split()[1:]) for l in h13 if l.startswith('HOLDER ')]
        want13 = {dev_key(K13[0]): ('0-15', '40123'), dev_key(K13[2]): ('16-31', '40124')}
        ok13 = (all(x.startswith('ok') for x in w13 + f13) and h13[-1:] == ['ok 2'] and len(rows13) == 2 and all(r.get('key') in want13 and (r.get('block'), r.get('door')) == want13[r['key']] and r.get('disk') == '-'
                    and r.get('card') == '%s-%s.card' % (r['key'], r['block']) and os.path.exists(os.path.join(CH13, r['card'])) for r in rows13)
                and o13 == 'ok 0\n' and bad13[0] == 'bad: dir holders MODELHEX\n' and bad13[1] == ('bad: the look is not on (--dir-look)\n' if 'M983' in st else 'bad: dir holders MODELHEX\n') and bad13[2:] == ['bad: the model hash is 32 lower-case hex characters\n'] * 2
                and files13a == files13b and [l for l in st13a.splitlines() if l.startswith('DIR ')] == [l for l in st13b.splitlines() if l.startswith('DIR ')])
        check('L13 dir holders: the two fed cards with a store door named with their files, the one without it not; another model none; the refusals; the view, its files and `dir status` unchanged by the line (10.17.1, DIR-I149, DIR-I150)', ok13,
              '(want %s, feed %s; the line %s; another model %r; refusals %s; files %d -> %d)' % ([x.strip() for x in w13], [x.strip() for x in f13], h13, o13.strip(), [x.strip()[:40] for x in bad13], len(files13a), len(files13b)))
        stop(ph, P['h_ctl'])
    else: print('NOTE L13 (10.17.1) needs a binary of round 982 (its selftest names M982)', flush=True)
    # ---- L14 (round 983, mt-node v9.8zd; directory-spec 10.17.5, DIR-I151 to DIR-I155): the look, `dir holders MODELHEX FIRST LAST`
    # behind --dir-look. WRITTEN, NOT RUN. One head without the option (the refusal) and one with it. No swarm is here to find (the
    # DHT is off), so no HOLDER row comes from a look: what is checked is the line's words, the bound of two looks, that a look is
    # no want (`dir status` wanted=0, no file in --dir-cards, the model not in models.status), and that a want of the block ends
    # its look. NOT KNOWN BEFORE A RUN: whether a block with no template in D\units.txt has a core (L13's wants say it has);
    # whether a look with the DHT off says `looking` or `none` at its second asking (both are taken).
    if 'M983' in st:
        def head14(tag, look):
            D = os.path.join(OUT, tag + '-hdir'); C = os.path.join(OUT, tag + '-cards'); log = os.path.join(OUT, tag + '-head.out')
            p = start([BIN, '--udp', str(P['h_udp']), '--ctl', '127.0.0.1:%d' % P['h_ctl'], '--device-key', KH, '--dir', D, '--dir-cards', C, '--card', hcard,
                       '--stun', 'none', '--dht-boot', 'off', '--dir-kind', '1', '--dir-dmin', '0'] + (['--dir-look'] if look else []), log)
            return p, D, C, log
        q14 = lambda a, z, m=MODEL: ctl(P['h_ctl'], 'dir holders %s %s %s' % (m, a, z))
        p14, D14, C14, log14 = head14('L14a', False); time.sleep(1.0); off14 = q14(0, 15); stop(p14, P['h_ctl'])
        p14, D14, C14, log14 = head14('L14b', True); time.sleep(1.0)
        bad14 = [q14(15, 0), q14(0, 70000), q14('00', 15), q14(0, 15, MODEL.upper())]
        a14 = [q14(0, 15), q14(0, 15), q14(16, 31), q14(32, 47), q14(16, 31)]; time.sleep(2.0)
        st14 = next((l for l in ctl(P['h_ctl'], 'dir status').splitlines() if l.startswith('DIR ')), '')
        ms14 = open(os.path.join(D14, 'models.status'), encoding='utf-8', errors='replace').read() if os.path.exists(os.path.join(D14, 'models.status')) else ''
        cards14 = [f for f in (os.listdir(C14) if os.path.isdir(C14) else []) if f.endswith('.card')]
        hold14 = [f for f in (os.listdir(os.path.join(D14, 'holders')) if os.path.isdir(os.path.join(D14, 'holders')) else []) if f.endswith('.card')]
        w14 = ctl(P['h_ctl'], 'dir want %s 0 15' % MODEL); time.sleep(1.0); b14 = [q14(0, 15), q14(32, 47), q14(48, 63)]
        stop(p14, P['h_ctl']); lg14 = open(log14, encoding='utf-8', errors='replace').read()
        FL14, HX14, TWO14, GO14 = 'bad: FIRST LAST, 0 <= FIRST <= LAST <= 65535\n', 'bad: the model hash is 32 lower-case hex characters\n', 'bad: 2 blocks are looked at already\n', ('ok 0 looking\n', 'ok 0 none\n')
        ok14 = (off14 == 'bad: the look is not on (--dir-look)\n' and bad14 == [FL14, FL14, FL14, HX14]
                and a14[0] == 'ok 0 looking\n' and a14[1] in GO14 and a14[2] == 'ok 0 looking\n' and a14[3] == TWO14 and a14[4] in GO14
                and ' wanted=0 ' in st14 and MODEL not in ms14 and not cards14 and not hold14
                and w14.startswith('ok') and b14[0] == 'ok 0 wanted\n' and b14[1] == 'ok 0 looking\n' and b14[2] == TWO14
                and lg14.count('ended (its block is wanted now)') == 1 and lg14.count(': a look at ') == 3)
        check('L14 the look: refused without --dir-look; with it two looks start, a third is refused, a look is no want (wanted=0, no card file, no model state); a want of the block ends its look and answers `wanted`, and a look\'s place is free again (10.17.5, DIR-I151 to DIR-I155)', ok14,
              '(off %r; out of form %s; asked %s; %s; models.status names the model %s; card files %d, holders files %d; want %r; after it %s; the log: started %d, ended by the want %d)' % (
                  off14.strip(), [x.strip()[:28] for x in bad14], [x.strip() for x in a14], st14[:90], MODEL in ms14, len(cards14), len(hold14), w14.strip(), [x.strip() for x in b14], lg14.count(': a look at '), lg14.count('ended (its block is wanted now)')))
    else: print('NOTE L14 (10.17.5) needs a binary of round 983 (its selftest names M983)', flush=True)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
