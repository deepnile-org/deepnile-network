# mt-node v6.5's own tests (docs\link-spec.md section 6), behind round 133's emulated home routers (MTL_ROUTER=1), with
# the fake DHT. A is the busy side (map), B the quiet side (allow).
#   9 L-K10 (round 534, link-path-spec 21b; v9.7g): two nodes over a 20-ms emulated line each way (`shape 50 20`, --timer-ms 1),
#     the window held at 8 (MTL_TEST_CWND_MAX), a 12 KB message every 150 ms echoed 40 times: every echo whole; its round trips
#     (median, p90) said (a measure: v9.7g against v9.7f, the registration's)
#   python test_v65.py BIN_A [BIN_B] [--parts 1234567]
#   1 L-K1: the way back from B dead (A drops B's packets): the QUIET side too finds out within 5 s; back: a transfer
#   2 L-K3: B put out of step (debug skew): both ends reset within 8 s, come up again, a transfer arrives intact
#   3 L-K4 + L-K7: a stream whose far program stops reading for 20 s: B holds at most the window; another stream goes
#     on; every byte arrives in order; cwnd never above 1024
#   4 L-K9: B suspended 10 s: STALL logged, no DOWN or RESET, up again within 5 s, a transfer intact
#   5 L-K6: a status port given as a bare port answers on 127.0.0.1 only
#   6 L-K8: a control line with a name is refused
#   7 mixed versions (BIN_B another version): up, transfers both ways intact, no window frame to a v6.4 side
#   8 L-K4b (v9.5o, link-spec 9): A with MTL_TEST_IGNORE_WINDOW=1 writes 64 MB into a stream whose reader on B stops: B's
#     held_max never above 4 MB + 64 KiB + one frame, B closes that stream within 30 s, its line saying K4b once,
#     win_over=1; a second stream of the session echoes meanwhile (NEEDS v9.5o; written 19 Nov, NOT RUN)
#     (round 357: the held bound read from B's close line too, "N bytes in", every byte B took for the stream: the status
#     line's held_max is the moment's largest queue, and a stream closed 0.01 s after it opened is never seen by a look)
#     (round 368: N counts what B gave its program's socket too, taken by the system while the program does not read: round
#     360's FAIL on 1,900,544 bytes in. From v9.6f the line says "G given to the local program": held at the close is N - G;
#     an older binary's line has no G, and N alone is read, as before)
# The v6.5 checks assume BIN_A (and, unless part 7, BIN_B) speak v6.5; with v6.4 binaries the parts report what happens.
import socket, threading, time, os, subprocess, sys, hashlib, glob, ctypes, re
HERE = os.path.dirname(os.path.abspath(__file__))   # (round 720, tests owed 260) its own folder: the helpers it starts
if os.environ.get('LINKTEST_OUT'):   # (round 720, tests owed 260) run by run_list.py: its files in a NAME-HHMMSS folder under the list's folder, never beside itself
    sys.argv = [sys.argv[0]] + [os.path.abspath(a) if os.path.isfile(a) else a for a in sys.argv[1:]]   # (a binary named relative to the old folder)
    for _v in ('MTL_BIN', 'MTL_OLD_BIN'):
        if os.path.isfile(os.environ.get(_v, '')): os.environ[_v] = os.path.abspath(os.environ[_v])
    _OUT = os.path.join(os.environ['LINKTEST_OUT'], 'v65-' + time.strftime('%H%M%S')); os.makedirs(_OUT, exist_ok=True); os.chdir(_OUT)
for _f in glob.glob('s_v65*.partners'): os.remove(_f)
args = [a for i, a in enumerate(sys.argv[1:], 1) if not a.startswith('--') and sys.argv[i - 1] != '--parts']   # (the value after --parts is not a binary)
BIN_A = args[0] if args else '../out/mt-node-v65.exe'
BIN_B = args[1] if len(args) > 1 else BIN_A
PARTS = sys.argv[sys.argv.index('--parts') + 1] if '--parts' in sys.argv else '1234567'
WIN = 1 << 20   # the stream window in these tests (MTL_STREAM_WIN): 1 MB, so a stall fills it fast
procs = []
def echo_srv(port):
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
                    try: c.sendall(d)
                    except OSError: break
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
SINK = {'paused': False, 'got': bytearray()}
def sink_srv(port):   # reads what comes, except while paused; keeps it to compare
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(4)
    def run():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            def h(c):
                while True:
                    if SINK['paused']: time.sleep(0.05); continue
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    SINK['got'].extend(d)
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
echo_srv(30591); sink_srv(30592)
SECRET = 'lab-secret-0123456789'
open('s_v65', 'w').write(SECRET + '\n')
def node(name, binp, udp, ctl, seek, extra=None, env_x=None):
    env = dict(os.environ); env.update({'MTL_ROUTER': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_TEST': '1', 'MTL_STREAM_WIN': str(WIN)}); env.pop('MTL_FIXED_PORT', None); env.update(env_x or {})   # (v9.5o: env_x, part 8's test switch)
    p = subprocess.Popen([binp, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', '127.0.0.1:46881', '--secret-file', 's_v65', '--seek', seek] + (extra or []),
                         stdout=open(name + '.out', 'w'), stderr=subprocess.STDOUT, env=env); procs.append(p); return p
def ctl(port, line):
    for i in range(50):
        try:
            s = socket.create_connection(('127.0.0.1', port)); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode().strip()
        except OSError: time.sleep(0.1)
    return ''
ok = True
def check(n, c, info=''):
    global ok; print(('PASS ' if c else 'FAIL ') + n, info, flush=True); ok = ok and c
def note(n, info=''): print('NOTE ' + n, info, flush=True)
def sess(port, name):
    for l in (ctl(port, 'status') or '').splitlines():
        if l.startswith('SESSION ' + name + ' '): return l
    return ''
def wait(port, name, pred, t=60):
    t0 = time.time()
    while time.time() - t0 < t:
        l = sess(port, name)
        if pred(l): return time.time() - t0, l
        time.sleep(0.2)
    return -1, sess(port, name)
def field(l, k):
    i = l.find(' ' + k + '='); return l[i + len(k) + 2:].split()[0] if i >= 0 else ''
def transfer(port, seconds, patience=15):
    c = socket.create_connection(('127.0.0.1', port)); c.settimeout(60)
    sent = bytearray(); got = bytearray()
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start()
    t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = hashlib.sha256(str(k).encode()).digest() * 128; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.01)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < patience: time.sleep(0.1)
    c.close(); th.join(2)
    return sent, got
def lines(name, *words, width=170):   # (round 368: width, part 8 reads its close line whole)
    try: return [ln[:width] for ln in open(name + '.out', errors='replace').read().splitlines() if any(w in ln for w in words)]
    except OSError: return []
def pair(tag, ua, ub, ca, cb, mp, sp=None, bin_b=None, extra_a=None, env_a=None):
    """B (allow: echo, sink) then A (map: echo on mp, sink on sp); waits until both are up"""
    name = 'v65' + tag
    B = node('VB' + tag, bin_b or BIN_B, ub, cb, '%s macv%s pcv%s allow 30591,30592' % (name, tag, tag))
    time.sleep(0.7)
    maps = 'map 127.0.0.1:%d=30591' % mp + (' map 127.0.0.1:%d=30592' % sp if sp else '')
    A = node('VA' + tag, BIN_A, ua, ca, '%s pcv%s macv%s %s lz4' % (name, tag, tag, maps), extra_a, env_a)
    dt, l = wait(ca, name, lambda l: ': up |' in l, 60)
    dt2, l2 = wait(cb, name, lambda l: ': up |' in l, 30)
    check('%s: both up' % tag, dt >= 0 and dt2 >= 0, '(%.1f s)' % dt)
    return A, B, name
def suspend(p, on):
    k = ctypes.windll.kernel32; nt = ctypes.windll.ntdll
    h = k.OpenProcess(0x0800, False, p.pid)   # PROCESS_SUSPEND_RESUME
    (nt.NtSuspendProcess if on else nt.NtResumeProcess)(h); k.CloseHandle(h)

open('fake_dht.log', 'w').close()
dht = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht.py')], stdout=open('dht.out', 'w'), stderr=subprocess.STDOUT); procs.append(dht); time.sleep(0.5)
try:
    if '9' in PARTS:   # (round 534) L-K10: messages after an idle spell
        print('9. L-K10 (link-path-spec 21b): 12 KB messages every 150 ms over a 20-ms line each way, the window held at 8', flush=True)
        ex = {'MTL_TEST_CWND_MAX': '8'}
        B9 = node('VB9', BIN_B, 41906, 42006, 'v659 macv9 pcv9 allow 30591', ['--timer-ms', '1'], ex); time.sleep(0.7)
        A9 = node('VA9', BIN_A, 41905, 42005, 'v659 pcv9 macv9 map 127.0.0.1:30720=30591', ['--timer-ms', '1'], ex)
        dt, _ = wait(42005, 'v659', lambda l: ': up |' in l, 60); check('9: both up', dt >= 0, '(%.1f s)' % dt)
        ctl(42005, 'shape 50 20'); ctl(42006, 'shape 50 20'); time.sleep(1.0)
        c = socket.create_connection(('127.0.0.1', 30720)); c.settimeout(10); rtts = []; whole = 0
        for k in range(40):
            m = hashlib.sha256(b'm%d' % k).digest() * 384; t0 = time.time(); c.sendall(m); got = b''
            try:
                while len(got) < len(m):
                    d = c.recv(65536)
                    if not d: break
                    got += d
            except Exception: pass
            rtts.append(time.time() - t0); whole += got == m; time.sleep(0.15)
        c.close(); rs = sorted(rtts)
        check('9: every echo whole (40 of 40)', whole == 40, '(%d of 40)' % whole)
        note('9: the round trips of a 12 KB message after 150 ms idle', '(median %.1f ms, p90 %.1f ms, min %.1f ms; v9.7g against v9.7f: the registration\'s)' % (rs[20] * 1000, rs[36] * 1000, rs[0] * 1000))
        for p in (A9, B9):
            try: p.kill()
            except Exception: pass
    if '1' in PARTS:
        print('1. L-K1: the way back from B dead (A drops what comes from B\'s port): does B, the quiet side, find out?', flush=True)
        A, B, name = pair('1', 41891, 41892, 41991, 41992, 30711)
        sent, got = transfer(30711, 2); check('1: a transfer before', bytes(sent) == bytes(got) and len(sent) > 50000)
        time.sleep(4)
        # B's packets come to A from the port A sees (the emulated router's, not B's own 41892: round 190's first run)
        bport = sess(41991, name).split()[2].rsplit(':', 1)[1]
        t0 = time.time(); ctl(41991, 'testdrop %s' % bport)
        db, lb = wait(41992, name, lambda l: 'repairing' in l or ' QUIET ' in '\n'.join(lines('VB1', ' QUIET ')), 20)
        qa = lines('VA1', ' QUIET '); qb = lines('VB1', ' QUIET ')
        # the bound by design: 1 s (the last echo) + 3 s without progress + 1 s QUIET's confirmation = 5 s; + 0.5 s this test's polling
        check('1: B (the quiet side) goes QUIET within 5 s (+0.5 s polling)', bool(qb) and 0 <= db < 5.5, '(B after %.1f s: %s; A: %s)' % (db, qb[-1][-90:] if qb else 'never', qa[-1][-80:] if qa else 'never'))
        ctl(41991, 'testdrop 0')
        dta, la = wait(41991, name, lambda l: ': up |' in l and 'repairing' not in l, 30)
        time.sleep(3)
        sent, got = transfer(30711, 2); check('1: back, and a transfer arrives intact', bytes(sent) == bytes(got) and len(sent) > 50000, '(%d of %d)' % (len(got), len(sent)))
        A.kill(); B.kill(); time.sleep(1)
    if '2' in PARTS:
        print('2. L-K3: B put out of step (its rcv_next moved by 1000): both ends find out and start over', flush=True)
        A, B, name = pair('2', 41893, 41894, 41993, 41994, 30712)
        sent, got = transfer(30712, 2); check('2: a transfer before', bytes(sent) == bytes(got) and len(sent) > 50000)
        t0 = time.time(); r = ctl(41994, 'debug skew %s 1000' % name); check('2: the test hook took it', r.startswith('OK'), r)
        # data now: with v6.4 it is acknowledged and lost (B's ack covers it); with v6.5 the reset comes within seconds
        def resets(tag): return lines('V%s2' % tag, ' RESET ')
        ra0, rb0 = len(resets('A')), len(resets('B'))
        t_end = time.time() + 10
        while time.time() < t_end and not (len(resets('A')) > ra0 and len(resets('B')) > rb0): time.sleep(0.2)
        dt = time.time() - t0; ra = resets('A')[ra0:]; rb = resets('B')[rb0:]
        check('2: both ends reset within 8 s, saying why', ra and rb and dt < 8 and any('out of step' in x for x in ra + rb), '(%.1f s; A: %s; B: %s)' % (dt, ra[-1][-110:] if ra else 'none', rb[-1][-110:] if rb else 'none'))
        dta, la = wait(41993, name, lambda l: ': up |' in l, 30)
        time.sleep(2)
        sent, got = transfer(30712, 2); check('2: up again, and a transfer arrives intact', bytes(sent) == bytes(got) and len(sent) > 50000, '(%d of %d)' % (len(got), len(sent)))
        A.kill(); B.kill(); time.sleep(1)
    if '3' in PARTS:
        print('3. L-K4 + L-K7: the far program stops reading for 20 s; B holds at most the window (%d bytes)' % WIN, flush=True)
        A, B, name = pair('3', 41895, 41896, 41995, 41996, 30713, sp=30714)
        SINK['got'] = bytearray(); SINK['paused'] = True
        total = 48 << 20; blob = hashlib.sha256(b'v65').digest() * 2048   # 64 KB a piece
        held_max = [0]; cwnd_max = [0.0]; stop = threading.Event()
        def watch():
            while not stop.is_set():
                lb = sess(41996, name); la = sess(41995, name)
                try: held_max[0] = max(held_max[0], int(field(lb, 'held') or 0))
                except ValueError: pass
                try: cwnd_max[0] = max(cwnd_max[0], float(field(la, 'cwnd') or 0))
                except ValueError: pass
                time.sleep(0.2)
        threading.Thread(target=watch, daemon=True).start()
        c = socket.create_connection(('127.0.0.1', 30714)); c.settimeout(120); sent_n = [0]
        def writer():
            while sent_n[0] < total:
                try: c.sendall(blob); sent_n[0] += len(blob)
                except Exception: break
            try: c.shutdown(socket.SHUT_WR)
            except Exception: pass
        wt = threading.Thread(target=writer, daemon=True); wt.start()
        time.sleep(8)
        s2, g2 = transfer(30713, 2)   # another stream of the same session, meanwhile
        check('3: another stream goes on while one is held up', bytes(s2) == bytes(g2) and len(s2) > 50000, '(%d of %d)' % (len(g2), len(s2)))
        time.sleep(12); hm_stalled = held_max[0]
        SINK['paused'] = False
        t1 = time.time()
        while len(SINK['got']) < total and time.time() - t1 < 120: time.sleep(0.2)
        stop.set(); c.close()
        whole = bytes(SINK['got']) == (blob * (total // len(blob)))[:len(SINK['got'])] and len(SINK['got']) == total
        check('3: every byte arrives, in order', whole, '(%d of %d)' % (len(SINK['got']), total))
        check('3: B held at most the window while the program did not read (K4)', 0 < held_max[0] <= WIN + 65536, '(the most held: %d bytes, during the stall %d)' % (held_max[0], hm_stalled))
        check('3: cwnd never above 1024 (K7)', 0 < cwnd_max[0] <= 1024, '(%.0f)' % cwnd_max[0])
        A.kill(); B.kill(); time.sleep(1)
    if '4' in PARTS:
        print('4. L-K9: B suspended for 10 s, then resumed', flush=True)
        A, B, name = pair('4', 41897, 41898, 41997, 41998, 30715)
        n_a, n_b = len(lines('VA4', ' DOWN ', ' RESET ')), len(lines('VB4', ' DOWN ', ' RESET '))
        suspend(B, True); time.sleep(10); suspend(B, False); t0 = time.time()
        db, lb = wait(41998, name, lambda l: ': up |' in l and 'repairing' not in l, 15)
        da, la = wait(41997, name, lambda l: ': up |' in l and 'repairing' not in l, 15)
        st = lines('VB4', ' STALL ')
        check('4: B says STALL', bool(st), st[-1][-80:] if st else '')
        check('4: no DOWN or RESET on either side', len(lines('VA4', ' DOWN ', ' RESET ')) == n_a and len(lines('VB4', ' DOWN ', ' RESET ')) == n_b)
        check('4: both up and healthy within 5 s of the resume', 0 <= db < 5 and 0 <= da < 5, '(B %.1f s, A %.1f s)' % (db, da))
        sent, got = transfer(30715, 2); check('4: a transfer arrives intact', bytes(sent) == bytes(got) and len(sent) > 50000)
        A.kill(); B.kill(); time.sleep(1)
    if '5' in PARTS:
        print('5. L-K6: --status-tcp with a bare port', flush=True)
        S = node('VS5', BIN_A, 41899, 41999, 'v65s pcs macs allow 30591', ['--status-tcp', '30999']); time.sleep(1.5)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(('192.0.2.1', 9)); lan = u.getsockname()[0]; u.close()   # (no packet is sent)
        def can(h):
            try: socket.create_connection((h, 30999), timeout=2).close(); return True
            except OSError: return False
        local, other = can('127.0.0.1'), (can(lan) if lan != '127.0.0.1' else False)
        check('5: it answers on 127.0.0.1 and not on this PC\'s other address', local and not other, '(127.0.0.1: %s, the other address: %s)' % (local, other))
        S.kill(); time.sleep(0.5)
    if '6' in PARTS:
        print('6. L-K8: a control line with a name', flush=True)
        S = node('VS6', BIN_A, 41900, 42000, 'v65t pct mact allow 30591'); time.sleep(1)
        r = ctl(42000, 'relay example.invalid:1234'); r2 = ctl(42000, 'relay 127.0.0.1:1234')
        check('6: a name is refused, an address is taken', 'not a name' in r and r2.startswith('OK'), '(%s / %s)' % (r, r2))
        S.kill(); time.sleep(0.5)
    if '7' in PARTS and BIN_B != BIN_A:
        print('7. mixed versions: A %s, B %s' % (os.path.basename(BIN_A), os.path.basename(BIN_B)), flush=True)
        A, B, name = pair('7', 41901, 41902, 42001, 42002, 30716, sp=30717)
        sent, got = transfer(30716, 3); check('7: a transfer arrives intact', bytes(sent) == bytes(got) and len(sent) > 100000, '(%d of %d)' % (len(got), len(sent)))
        la = sess(42001, name); lb = sess(42002, name)
        check('7: A sends no window frame to the other version (windows=0 or no such field)', field(la, 'windows') in ('', '0') and field(lb, 'windows') in ('', '0'), '(A: v65=%s windows=%s; B: v65=%s windows=%s)' % (field(la, 'v65'), field(la, 'windows'), field(lb, 'v65'), field(lb, 'windows')))
        A.kill(); B.kill(); time.sleep(1)
    if '8' in PARTS:
        print('8. L-K4b (v9.5o): A ignores the window (MTL_TEST_IGNORE_WINDOW); B\'s program stops reading: B closes that stream, its held bytes bounded', flush=True)
        A, B, name = pair('8', 41903, 41904, 42003, 42004, 30718, sp=30719, env_a={'MTL_TEST_IGNORE_WINDOW': '1'})
        SINK['got'] = bytearray(); SINK['paused'] = True
        total = 64 << 20; blob = hashlib.sha256(b'k4b').digest() * 2048   # 64 KB a piece
        held_max = [0]; stop = threading.Event()
        def watch8():
            while not stop.is_set():
                try: held_max[0] = max(held_max[0], int(field(sess(42004, name), 'held_max') or 0))
                except ValueError: pass
                time.sleep(0.1)
        threading.Thread(target=watch8, daemon=True).start()
        c = socket.create_connection(('127.0.0.1', 30719)); c.settimeout(60); sent_n = [0]
        def writer8():
            while sent_n[0] < total:
                try: c.sendall(blob); sent_n[0] += len(blob)
                except Exception: break
        threading.Thread(target=writer8, daemon=True).start()
        t0 = time.time(); closed = []
        while time.time() - t0 < 30 and not closed: closed = lines('VB8', 'K4b'); time.sleep(0.2)
        dt = time.time() - t0
        s2, g2 = transfer(30718, 2)   # the session's other stream, after the close
        check('8: the session\'s other stream echoes after the close', bytes(s2) == bytes(g2) and len(s2) > 50000, '(%d of %d)' % (len(g2), len(s2)))
        time.sleep(2); stop.set(); lb = sess(42004, name); said = lines('VB8', 'K4b', width=400)
        check('8: B closed the stream past its window within 30 s, saying K4b once', len(said) == 1 and dt < 30, '(%.1f s: %s)' % (dt, said[-1][-120:] if said else 'never'))
        # (round 357) the SESSION line's held_max is the moment's largest queue, not a peak, and B closed the stream 0.01 s
        # after it opened in round 356 (no 0.1 s look saw it); B's own close line says every byte it took for that stream
        # ("N bytes in"), more than it ever held at once: the most held is the larger of the two
        # (round 368) N counts what B gave its program's socket too (the system takes it while the program does not read): round
        # 360's FAIL, 1,900,544 bytes in. From v9.6f the line says "G given to the local program": held at the close is N - G
        m_in = re.search(r'(\d+) bytes in, (\d+) out', said[-1]) if said else None
        m_g = re.search(r'\d+ bytes in, \d+ out, (\d+) given to the local program', said[-1]) if said else None
        took = int(m_in.group(1)) if m_in else 0; given = int(m_g.group(1)) if m_g else 0; at_close = took - given
        m_p = re.search(r'given to the local program, (\d+) held at most', said[-1]) if said else None   # (round 430, v9.6r: P, the stream's peak)
        peak = int(m_p.group(1)) if m_p else 0
        most = max(held_max[0], at_close, peak)
        if m_p: check('8: B\'s closing line says P, the most it held (v9.6r), within the bound and at least its status\'s held_max', 0 < peak <= WIN + 65536 + 1172 and peak >= held_max[0], '(P %d; the status\'s held_max at most %d)' % (peak, held_max[0]))
        check('8: B held at most the window, one block and one frame (K4b)', 0 < most <= WIN + 65536 + 1172, '(the most held: %d bytes; the most seen in its status %d; its close line: %d bytes in, %s, so %d held at its close)' % (most, held_max[0], took, ('%d given to the program' % given) if m_g else 'no G (before v9.6f: N alone)', at_close))
        check('8: B counts it: win_over=1', field(lb, 'win_over') == '1', '(win_over=%s over_drop=%s)' % (field(lb, 'win_over'), field(lb, 'over_drop')))
        SINK['paused'] = False; c.close(); A.kill(); B.kill(); time.sleep(1)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
print('ALL PASS' if ok else 'SOME FAILED', flush=True)
