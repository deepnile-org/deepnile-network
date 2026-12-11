# docs\runner-spec.md section 10: the device's runner against stand-in servers (dummy_server.py), on this PC; RN8 and RN9
# (section 11, plan 04's 04.11): a refusal (exit_ok) and an mt-block fake member under the runner. R1a, R1b (section 12, plan
# 05.8): the flight recorder's bounds (24 files a server, 20 MB in all), with an hour of a few seconds (MT_RUN_TEST_HOUR_S).
# RN12, RN12b (section 11c, the audit's finding 10): a part on disk loaded on an ask, only under the owner's load_on_ask 1.
# MC1-MC4 (section 13, open item A.18): a memory cap a server (MC1, MC2 on Windows), the hold, and nothing without an entry.
#   python test_run.py      (RN9 needs DN_RUN_TEST_MTBLOCK=<an mt-block with 04.2's fake engine> and DN_RUN_TEST_MODEL=<the
#                           mini's GGUF>; without them it says SKIP)
import json, os, re, shutil, socket, subprocess, sys, tempfile, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); PY = sys.executable; RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
T = tempfile.mkdtemp(prefix='dn-run-')
ENV = dict(os.environ); ENV.update({'DN_RUN_TEST_SCALE': '0.2', 'DN_RUN_TEST_PAUSE_S': '4'})
def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
if os.name == 'nt':
    import ctypes, ctypes.wintypes as wt
    k32 = ctypes.WinDLL('kernel32'); k32.OpenProcess.restype = wt.HANDLE; k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]; k32.CloseHandle.argtypes = [wt.HANDLE]
    def alive(pid):
        h = k32.OpenProcess(0x1000, False, int(pid))   # PROCESS_QUERY_LIMITED_INFORMATION
        if not h: return False
        code = wt.DWORD(); k32.GetExitCodeProcess(h, ctypes.byref(code)); k32.CloseHandle(h); return code.value == 259   # STILL_ACTIVE
else:
    def alive(pid):
        try: os.kill(int(pid), 0); return True
        except OSError: return False
def server(name, port, mode, arg='', check='http', stop=True, start_s=1):
    c = {'name': name, 'cmd': [PY, os.path.join(HERE, 'dummy_server.py'), str(port), mode] + ([arg] if arg else []), 'start_s': start_s,
         'check': ('http http://127.0.0.1:%d/health' % port) if check == 'http' else ('tcp 127.0.0.1:%d' % port) if check == 'tcp' else 'none'}
    if stop: c['stop'] = 'tcp 127.0.0.1:%d stop' % port
    return c
def runner(tag, servers, extra=None):
    d = os.path.join(T, tag); os.makedirs(d, exist_ok=True); cfg = os.path.join(d, 'cfg.json'); json.dump(dict({'servers': servers}, **(extra or {})), open(cfg, 'w'))
    ctl = free_port(); logf = os.path.join(d, 'log.txt')
    p = subprocess.Popen([PY, os.path.join(HERE, 'dn_run.py'), cfg, '--ctl', str(ctl), '--lock', os.path.join(d, 'lock'), '--log', logf], env=ENV,
                         stdout=subprocess.DEVNULL, stderr=open(os.path.join(d, 'err.txt'), 'w'))
    return p, ctl, logf, cfg, d
def ctl(port, line='status'):
    for _ in range(40):
        try:
            c = socket.create_connection(('127.0.0.1', port), timeout=2); c.sendall(line.encode() + b'\n'); r = b''
            while True:
                d = c.recv(4000)
                if not d: break
                r += d
            c.close(); return r.decode()
        except OSError: time.sleep(0.1)
    return ''
def pids(port): return {m.group(1): int(m.group(2)) for m in re.finditer(r'^(\S+) up pid=(\d+)', ctl(port), re.M)}
def logtxt(f): return open(f, encoding='utf-8').read() if os.path.exists(f) else ''
def door_at(port):   # (RN12) a port that answers
    try: c = socket.create_connection(('127.0.0.1', port), timeout=1); c.close(); return True
    except OSError: return False
def until(fn, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = fn()
        if v: return v
        time.sleep(0.1)
    return fn()
procs = []
try:
    # RN1 the runner killed hard: its servers and a server's own child gone within 2 s
    a, b = free_port(), free_port(); cf = os.path.join(T, 'child.pid')
    p, cp, lf, cfg, d1 = runner('rn1', [server('s1', a, 'normal'), server('s2', b, 'child', cf)]); procs.append(p)
    ps = until(lambda: (lambda x: x if len(x) == 2 else None)(pids(cp)), 10) or {}
    child = int(until(lambda: open(cf).read().strip() if os.path.exists(cf) and open(cf).read().strip() else None, 10) or 0)
    p.kill(); t0 = time.time()
    gone = until(lambda: not any(alive(x) for x in list(ps.values()) + [child]), 2.0); dt = time.time() - t0
    check('RN1 the runner killed hard: its servers and a server\'s child gone within 2 s', bool(ps) and child > 0 and gone, '(%.2f s; %s, child %d)' % (dt, ps, child))
    # RN7 a second runner on the same lock: refused (a fresh first one holds it)
    p, cp, lf, cfg, d7 = runner('rn7', [server('s', free_port(), 'normal')]); procs.append(p); until(lambda: pids(cp), 10)
    r2 = subprocess.run([PY, os.path.join(HERE, 'dn_run.py'), cfg, '--lock', os.path.join(d7, 'lock')], env=ENV, capture_output=True, text=True, timeout=30)
    check('RN7 a second runner on the device: refused', r2.returncode == 2 and 'REFUSED' in r2.stdout, r2.stdout.strip()[:80])
    ctl(cp, 'stop'); p.wait(30)
    # RN2 a server that exits: started again after ~1 s (x 0.2)
    p, cp, lf, cfg, _ = runner('rn2', [server('s', free_port(), 'exit', '1.5')]); procs.append(p)
    ok2 = until(lambda: logtxt(lf).count('START s') >= 2, 10); L = logtxt(lf)
    check('RN2 a server that exits: started again after its backoff', bool(ok2) and 'EXIT s code 3' in L and 'AGAIN s in 0.2 s' in L)
    ctl(cp, 'stop'); p.wait(30)
    # RN3 a hung server (its port open, nothing answered): started again within 20 s of its first failed check
    p, cp, lf, cfg, _ = runner('rn3', [server('s', free_port(), 'hang', '2')]); procs.append(p); t0 = time.time()
    ok3 = until(lambda: logtxt(lf).count('START s') >= 2, 25); L = logtxt(lf)
    first_fail = re.search(r'^(\d\d:\d\d:\d\d) UNHEALTHY s \(1 in a row\)', L, re.M); again = [m.group(1) for m in re.finditer(r'^(\d\d:\d\d:\d\d) START s', L, re.M)]
    def secs(h): x = [int(v) for v in h.split(':')]; return x[0] * 3600 + x[1] * 60 + x[2]
    gap = secs(again[1]) - secs(first_fail.group(1)) if first_fail and len(again) >= 2 else -1
    check('RN3 a hung server: three failed checks, stopped, started again within 20 s', bool(ok3) and 'HUNG s' in L and 0 <= gap <= 20, '(%d s from the first failed check)' % gap)
    ctl(cp, 'stop'); p.wait(30)
    # RN4 a crash loop: 5 starts, then stopped for the pause (4 s here) and said so, then tried again
    p, cp, lf, cfg, _ = runner('rn4', [server('s', free_port(), 'exit', '0.1', check='none')]); procs.append(p)
    ok4 = until(lambda: 'CRASH LOOP s' in logtxt(lf), 20); n_at = logtxt(lf).count('START s'); time.sleep(2.5); n_mid = logtxt(lf).count('START s')
    after = until(lambda: logtxt(lf).count('START s') > n_mid, 6)
    check('RN4 a crash loop: 5 starts, a pause said and kept, then tried again', bool(ok4) and n_at == 5 and n_mid == 5 and bool(after), '(starts %d, during the pause %d)' % (n_at, n_mid))
    ctl(cp, 'stop'); p.wait(30)
    # RN5 stop: each server asked; one that ignores it killed after the grace (10 s x 0.2)
    a, b = free_port(), free_port()
    p, cp, lf, cfg, _ = runner('rn5', [server('s1', a, 'normal'), server('s2', b, 'ignore')]); procs.append(p)
    ps = until(lambda: (lambda x: x if len(x) == 2 else None)(pids(cp)), 10) or {}
    ctl(cp, 'stop'); rc = p.wait(30); L = logtxt(lf)
    check('RN5 stop: the one that listens stops when asked; the one that ignores it is killed after the grace; the runner ends',
          rc == 0 and 'STOPPED s1' in L and 'KILL s2' in L and not any(alive(x) for x in ps.values()), '(%s)' % ps)
    # RN6 a port held by another program: reported, nothing killed
    hold = socket.socket(); hold.bind(('127.0.0.1', 0)); hold.listen(4); hp = hold.getsockname()[1]
    p, cp, lf, cfg, _ = runner('rn6', [server('s', hp, 'normal', check='tcp')]); procs.append(p)
    ok6 = until(lambda: 'HELD s' in logtxt(lf), 10); c = socket.create_connection(('127.0.0.1', hp), timeout=2); c.close()
    check('RN6 a port held by another program: reported, not started, that program untouched', bool(ok6) and 'START s' not in logtxt(lf))
    ctl(cp, 'stop'); p.wait(30); hold.close()
    # RN8 a server that exits 3 with "exit_ok": [3] (an mt-block member refusing a share that does not fit): started again
    # after 60 s x 0.2 = 12 s, never a crash loop (five such exits in a row would be one)
    c8 = server('s', free_port(), 'exit', '0.3', check='none'); c8['exit_ok'] = [3]
    p, cp, lf, cfg, _ = runner('rn8', [c8]); procs.append(p)
    ok8 = until(lambda: logtxt(lf).count('START s') >= 2, 20); L = logtxt(lf)
    ex = re.search(r'^(\d\d:\d\d:\d\d) EXIT s code 3', L, re.M); st = [m.group(1) for m in re.finditer(r'^(\d\d:\d\d:\d\d) START s', L, re.M)]
    gap8 = secs(st[1]) - secs(ex.group(1)) if ex and len(st) >= 2 else -1
    check('RN8 exit 3 listed in exit_ok: started again after 12 s (60 s x 0.2), REFUSED said, no AGAIN, no crash loop',
          bool(ok8) and 'REFUSED s' in L and 'AGAIN s' not in L and 'CRASH LOOP' not in L and 11 <= gap8 <= 14, '(%d s)' % gap8)
    ctl(cp, 'stop'); p.wait(30)
    # RN10 (runner-spec 11b, decision 131) a member whose backends cannot wipe exits 7: the repair runs once (its own process,
    # a marker file written, exit 4), the server started again at once; its second exit 7 within 10 minutes (x 0.2): NOWIPE,
    # never started a third time. RN10b: a repair that exits 2: NOWIPE at once, one start only.
    for tag, rc in (('rn10', 4), ('rn10b', 2)):
        mk = os.path.join(T, tag + '.marker')
        c10 = server('s', free_port(), 'refuse7', check='none')
        c10['repair'] = [PY, '-c', 'import sys; open(%r, "a").write("x"); print("CHECK: a test repair"); sys.exit(%d)' % (mk, rc)]
        p, cp, lf, cfg, _ = runner(tag, [c10]); procs.append(p)
        until(lambda: 'NOWIPE s' in logtxt(lf), 30); time.sleep(3); L = logtxt(lf)
        n_rep = len(open(mk).read()) if os.path.exists(mk) else 0; n_st = L.count('START s')
        if rc == 4:
            check('RN10 exit 7: the repair once, started again at once, a second exit 7 within 10 minutes NOWIPE, no third start',
                  'REFUSED s' in L and 'REPAIR s exit 4' in L and 'NOWIPE s' in L and n_rep == 1 and n_st == 2 and 'CRASH LOOP' not in L, '(repairs %d, starts %d)' % (n_rep, n_st))
        else:
            check('RN10b a repair that exits 2: NOWIPE at once, one start only', 'REPAIR s exit 2' in L and 'NOWIPE s' in L and n_rep == 1 and n_st == 1, '(repairs %d, starts %d)' % (n_rep, n_st))
        ctl(cp, 'stop'); p.wait(30)
    # RN11 (runner-spec 11b, decision 131's layer 1) the install check at the runner's start: exit 2: the server with a
    # "repair" entry never starts (NOWIPE), the other starts; RN11b: exit 4 (repaired): both start, REPAIRED said
    for tag, rc in (('rn11', 2), ('rn11b', 4)):
        cs = server('s', free_port(), 'normal', check='none'); cs['repair'] = [PY, '-c', 'import sys; sys.exit(4)']
        ct = server('t', free_port(), 'normal', check='none')
        ic = [PY, '-c', 'import sys; print("CHECK: a test install check"); sys.exit(%d)' % rc]
        p, cp, lf, cfg, _ = runner(tag, [cs, ct], {'install_check': ic}); procs.append(p)
        until(lambda: 'START t' in logtxt(lf), 20); time.sleep(3); L = logtxt(lf)
        if rc == 2:
            check('RN11 the install check at the start exits 2: the repair-entry server never starts (NOWIPE), the other starts',
                  'INSTALL the start: exit 2' in L and 'NOWIPE s' in L and 'START s' not in L and 'START t' in L, '(starts s %d, t %d)' % (L.count('START s'), L.count('START t')))
        else:
            check('RN11b the install check repairs (exit 4): both start, REPAIRED said', '(REPAIRED)' in L and 'START s' in L and 'START t' in L and 'NOWIPE' not in L)
        ctl(cp, 'stop'); p.wait(30)
    # RN12 (runner-spec 11c, the audit's finding 10; written 19 Nov) a part loaded on an ask: the owner's load_on_ask 0: nothing
    # and its line; 1: the listed part's member started, its port answers; a part not on the list never, its line; back to 0:
    # stopped. RN12b "max" 1 and two listed parts asked: one member, the "max" line
    for tag, mx in (('rn12', 2), ('rn12b', 1)):
        dr = os.path.join(T, tag + '-data'); os.makedirs(dr, exist_ok=True)
        A, B, C = 'aa' * 16, 'bb' * 16, 'cc' * 16
        fa, fc = os.path.join(dr, 'a.gguf'), os.path.join(dr, 'c.gguf'); open(fa, 'wb').write(b'GGUF a test part'); open(fc, 'wb').write(b'GGUF a test part')
        adv, off = os.path.join(dr, 'advice.json'), os.path.join(dr, 'offer.json')
        e = lambda m, f, l: {'model': m, 'layers': '%d:%d' % (f, l + 1), 'first': f, 'last': l, 'width': 2048, 'load_s': 5, 'asked': 2, 'since': int(time.time()), 'until': int(time.time()) + 120, 'load_on_ask': 1, 'size_mb': 1, 'manifest': ''}
        json.dump({'t': int(time.time()), 'entries': [], 'asked': [e(A, 10, 19), e(B if tag == 'rn12' else C, 20, 29)]}, open(adv, 'w'))
        json.dump({'places': 2, 'load_on_ask': 0}, open(off, 'w'))
        pb = free_port()
        cfg_a = {'advice': adv, 'offer': off, 'parts': [{'model': A, 'first': 10, 'last': 19, 'file': fa}, {'model': C, 'first': 20, 'last': 29, 'file': fc}],
                 'member': {'cmd': [PY, os.path.join(HERE, 'dummy_server.py'), '{port}', 'normal'], 'port_base': pb, 'max': mx, 'start_s': 1, 'stop': 'tcp 127.0.0.1:{port} stop'}}
        p, cp, lf, cfg, _ = runner(tag, [], {'asked': cfg_a}); procs.append(p)
        if tag == 'rn12':
            time.sleep(3.5); L0 = logtxt(lf)
            json.dump({'places': 2, 'load_on_ask': 1}, open(off, 'w'))
            up = until(lambda: 'START asked-aaaaaaaa-10-19' in logtxt(lf) and door_at(pb), 8); L1 = logtxt(lf)
            json.dump({'places': 2, 'load_on_ask': 0}, open(off, 'w'))
            down = until(lambda: 'STOPPED asked-aaaaaaaa-10-19' in logtxt(lf), 8); time.sleep(0.5); L2 = logtxt(lf)
            check('RN12 a part on an ask: nothing under the owner\'s 0, started under 1 (its port answers), a part not listed never, stopped back at 0',
                  'ASKED asked-' not in L0 and 'says load_on_ask 0' in L0 and bool(up) and "bbbbbbbb 20-29 is not on this device's list" in L1 and 'asked-bbbbbbbb' not in L2
                  and bool(down) and not door_at(pb), '(starts %d, stopped %s)' % (L2.count('START asked-'), bool(down)))
        else:
            json.dump({'places': 2, 'load_on_ask': 1}, open(off, 'w'))
            until(lambda: 'its max' in logtxt(lf), 8); time.sleep(1.5); L = logtxt(lf)
            check('RN12b max 1 and two listed parts asked: one member, the max line', L.count('ASKED asked-') == 1 and 'its max' in L, '(asked members %d)' % L.count('ASKED asked-'))
        ctl(cp, 'stop'); p.wait(30)
    # R1 (plan 05.8; latency-observability-spec B4.1, O-I3) the flight recorder: R1a an hour of 2 s, 10 kB a second for 60 s:
    # 24 files of the server kept, its first removed; R1b an hour of 10 s, 1 MB a second for 45 s: never above 20 MB, its first
    # removed; the runner's own log in the recorder too (MT_RUN_TEST_HOUR_S, a test switch)
    for tag, hour, rate, secs_ in (('r1a', '2', 10000, 60), ('r1b', '10', 1000000, 45)):
        dr = os.path.join(T, tag); os.makedirs(dr, exist_ok=True); fl = os.path.join(dr, 'flight'); cp = free_port()
        cfgf = os.path.join(dr, 'cfg.json'); json.dump({'flight': {'dir': fl}, 'servers': [server('s', free_port(), 'print', str(rate), check='none')]}, open(cfgf, 'w'))
        e1 = dict(ENV); e1['MT_RUN_TEST_HOUR_S'] = hour
        p = subprocess.Popen([PY, os.path.join(HERE, 'dn_run.py'), cfgf, '--ctl', str(cp), '--lock', os.path.join(dr, 'lock'), '--log', os.path.join(dr, 'log.txt')], env=e1,
                             stdout=subprocess.DEVNULL, stderr=open(os.path.join(dr, 'err.txt'), 'w')); procs.append(p)
        mine = lambda: sorted(n for n in os.listdir(fl) if re.match(r'^s-\d{10}\.log$', n)) if os.path.isdir(fl) else []
        most_n = most_b = 0; first = None; t0 = time.time()
        while time.time() - t0 < secs_:
            fs = mine()
            if fs and first is None: first = fs[0]
            most_n = max(most_n, len(fs))
            try: most_b = max(most_b, sum(os.path.getsize(os.path.join(fl, n)) for n in os.listdir(fl)))
            except OSError: pass
            time.sleep(0.5)
        fs = mine(); own = [n for n in os.listdir(fl) if n.startswith('runner-')] if os.path.isdir(fl) else []
        ctl(cp, 'stop'); p.wait(30)
        if tag == 'r1a': check('R1a the recorder keeps 24 files a server, the oldest removed', 0 < most_n <= 24 and len(fs) == 24 and first is not None and first not in fs and bool(own), '(%d at most, %d at the end; the first %s; the runner\'s %d)' % (most_n, len(fs), first, len(own)))
        else: check('R1b the recorder never holds more than 20 MB, the oldest removed', 0 < most_b <= (20 << 20) + (128 << 10) and first is not None and first not in fs and bool(own), '(%.2f MB at most; the first %s gone: %s)' % (most_b / 2 ** 20, first, first not in fs))
    # RN9 an mt-block fake member under the runner (plan 04.2's MT_BLOCK_FAKE; runner-spec 11's entry): killed hard, back
    # within 2 s (x 0.2 of its backoff), its door answers a probe. Needs --mt-block EXE and --model GGUF (the mini); skipped
    # without them, or when the build says "fake: absent" (04.2 not yet in it)
    mb = os.environ.get('DN_RUN_TEST_MTBLOCK', ''); mm = os.environ.get('DN_RUN_TEST_MODEL', '')
    st9 = subprocess.run([mb, 'selftest'], capture_output=True, text=True, timeout=120).stdout if mb and os.path.exists(mb) else ''
    if not (mb and mm and os.path.exists(mm)) or 'fake: absent' in st9 or not st9:
        print('SKIP  RN9 (set DN_RUN_TEST_MTBLOCK to an mt-block with 04.2\'s fake engine and DN_RUN_TEST_MODEL to the mini\'s GGUF)', flush=True)
    else:
        port9 = free_port()
        c9 = {'name': 'member-25-30', 'cmd': [mb, 'member', mm, '25', str(port9), '30'], 'check': 'tcp 127.0.0.1:%d' % port9, 'start_s': 120,
              'stop': 'ctrl-break', 'exit_ok': [3], 'env': {'MT_BLOCK_FAKE': '1'}}
        p, cp, lf, cfg, _ = runner('rn9', [c9]); procs.append(p)
        def door():
            try: c = socket.create_connection(('127.0.0.1', port9), timeout=1); c.close(); return True
            except OSError: return False
        first = until(lambda: pids(cp).get('member-25-30'), 20); until(door, 20)
        if first:
            if os.name == 'nt': subprocess.run(['taskkill', '/F', '/PID', str(first)], capture_output=True)
            else: os.kill(first, 9)
        t0 = time.time(); back = until(lambda: (lambda x: x if x and x != first else None)(pids(cp).get('member-25-30')), 5); dt = time.time() - t0; up = until(door, 5)
        check('RN9 an mt-block fake member killed hard: started again within 2 s, its door answers', bool(first) and bool(back) and dt <= 2.0 and bool(up), '(started again after %.2f s)' % dt)
        ctl(cp, 'stop'); p.wait(30)
    # MC1-MC4 (runner-spec 13; open item A.18; round 967: written, not run): a memory cap a server. The stand-in's "alloc MB"
    # takes and touches that many MB before it listens. MC1 and MC2 are Windows' (the job's limit); MC3 and MC4 every system's.
    if os.name == 'nt':
        a = free_port(); c1 = server('s', a, 'alloc', '512'); c1['mem_cap_mb'] = 256
        p, cp, lf, cfg, d = runner('mc1', [c1]); procs.append(p)
        until(lambda: logtxt(lf).count('START s') >= 2, 20); L = logtxt(lf); ctl(cp, 'stop'); p.wait(30)
        mm = re.search(r'MEM s : its job\'s peak (-?\d+) MB of its cap 256 MB', L)
        # (T6, 11 Dec: the peak is a fact, not a bound: Windows counts the refused commit in PeakJobMemoryUsed. Seen alone on
        # this PC: a job capped at 256 MB, its child's bytearray(512 MB) raised MemoryError, the job's peak read 518 MB. The cap
        # is shown by the exit and the start again; the MEM line must be there with a number, runner-spec 13's "a fact")
        check('MC1 a server capped at 256 MB that takes 512 MB: it exits, the MEM line, started again', 'CAP s : 256 MB' in L and bool(mm) and int(mm.group(1)) >= 0 and L.count('START s') >= 2,
              '(starts %d, %s)' % (L.count('START s'), mm.group(0) if mm else 'no MEM line'))
        a = free_port(); c2 = server('s', a, 'alloc', '64'); c2['mem_cap_mb'] = 256
        p, cp, lf, cfg, d = runner('mc2', [c2]); procs.append(p)
        up = until(lambda: pids(cp).get('s') and door_at(a), 15); time.sleep(2.0); L = logtxt(lf)
        check('MC2 the same cap, 64 MB taken: it stays up', bool(up) and 'CAP s : 256 MB' in L and L.count('START s') == 1 and 'EXIT s' not in L, '(starts %d)' % L.count('START s'))
        ctl(cp, 'stop'); p.wait(30)
    a = free_port(); af = os.path.join(T, 'avail.txt'); open(af, 'w').write('8000'); c3 = server('s', a, 'normal'); c3['mem_need_mb'] = 4000
    ENV['DN_RUN_TEST_AVAIL_MB'] = '@' + af
    try: p, cp, lf, cfg, d = runner('mc3', [c3]); procs.append(p)
    finally: del ENV['DN_RUN_TEST_AVAIL_MB']
    until(lambda: 'HELD s' in logtxt(lf), 10); time.sleep(8.0); L1 = logtxt(lf)   # (over one 30 s x 0.2 wait: a second look, still held, said once)
    open(af, 'w').write('20000'); up = until(lambda: pids(cp).get('s'), 15); L2 = logtxt(lf)
    check('MC3 a need over what is available less the margin: HELD once, no start; started when there is room', L1.count('HELD s : memory') == 1 and 'START s' not in L1 and bool(up) and L2.count('START s') == 1
          and 'CRASH LOOP' not in L2, '(held lines %d, starts before %d, after %d)' % (L1.count('HELD s'), L1.count('START s'), L2.count('START s')))
    ctl(cp, 'stop'); p.wait(30)
    a = free_port(); p, cp, lf, cfg, d = runner('mc4', [server('s', a, 'exit', '1')]); procs.append(p)
    until(lambda: logtxt(lf).count('START s') >= 2, 15); L = logtxt(lf); ctl(cp, 'stop'); p.wait(30)
    check('MC4 a config with no memory entry: no CAP, MEM, HELD or NOTE line (R-M2)', L.count('START s') >= 2 and not re.search(r'^\S+ (CAP|MEM|HELD|NOTE) ', L, re.M), '(starts %d)' % L.count('START s'))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    time.sleep(0.5); shutil.rmtree(T, ignore_errors=True)
print('== %d of %d checks pass' % (sum(RES), len(RES)))
if RES and all(RES): print('ALL PASS')
sys.exit(0 if RES and all(RES) else 1)   # (round 314: it said 9 of 10 with exit 0; a failure is an exit code too)
