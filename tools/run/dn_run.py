# DeepNile's runner (docs\runner-spec.md; open item C.6): the device's servers tied to its own life, watched,
# started again when they die or hang, stopped on request. The standard library only.
#   python dn_run.py CONFIG.json [--ctl PORT] [--lock FILE] [--log FILE]
#   python dn_run.py --watch PPID -- CMD ...      (macOS and Linux: the watcher under each server, section 3)
# CONFIG: {"servers": [{"name": "rpc", "cmd": ["..."], "cwd": "...", "env": {...}, "out": "file",
#          "check": "tcp HOST:PORT" | "http URL" | "none", "start_s": 60, "stop": "tcp HOST:PORT LINE" | "signal",
#          "exit_ok": [3], "off": false}]}
# ("signal": CTRL_BREAK on Windows, SIGTERM to its group elsewhere; any word but "tcp", e.g. runner-spec 11's "ctrl-break",
# means it. "exit_ok": exit codes that are a refusal, not a crash (runner-spec 11: an mt-block member whose share does not
# fit exits 3): started again after 60 s, never counted in the crash loop.)
# Test switches (named): DN_RUN_TEST_SCALE (every wait times this), DN_RUN_TEST_PAUSE_S (a crash loop's pause),
# DN_RUN_TEST_MINUTE_S (the length of a minute for the update's crash count and its hour of trial).
# The update's states (docs\update-trust-spec.md 4; plan 05's 05.10): CONFIG's optional "release": {"dir": D, "server":
# NAME, "offer": OFFERFILE, "selftest": ["{release}\\mt-node.exe", "--selftest"]}; a server's cmd and cwd name its
# release folder as "{release}" (D\releases\<version>). The updater stages a release by writing D\staged.json
# ({"version": V}) after its files are in D\releases\V; a halt by D\halt.json ({"version": V}). The state: D\update.state.
# The flight recorder and the means' input (docs\latency-observability-spec.md B4.1; plan 05's 05.8): CONFIG's optional
# "flight": {"dir": F} records every server's output (a pipe, a thread a server) and the runner's own log into
# F\<name>-YYYYMMDDHH.log (the UTC hour), 24 files a server and 20 MB in all, the oldest removed first (its own files only),
# nothing under 2 GB free; a server with "flight": false is not recorded. "agg": {"out": D\agg.in, "counters": mt-block's
# MT_BLOCK_COUNTERS file, "release": "MAJOR.MINOR.PATCH"} writes mt-node's D\agg.in every minute: "RELEASE COUNTER VALUE"
# lines over the trailing hour. Test switch (named): MT_RUN_TEST_HOUR_S (an hour of that many seconds).
# A part loaded on an ask (runner-spec 11c; member-offer-spec 17): CONFIG's optional "asked": {"advice": D\advice.json,
# "offer": OFFERFILE, "parts": [{"model", "first", "last", "file"}], "member": {"cmd": [... "{file}" "{first}" "{port}"
# "{end}" ...], "port_base", "max", ...}}: an "asked" entry of mt-node's advice starts a member only while the owner's offer
# says "load_on_ask": 1 and the part is on this device's own list (RA-I1-RA-I3).
# A memory cap a server (runner-spec 13; open item A.18; round 967): CONFIG's optional "mem_cap": {"margin_mb": 6144,
# "min_mb": 1024} caps every server at the MB available at its start less the margin; a server's own "mem_cap_mb": N | 0 |
# "avail" and "mem_need_mb": N (the hold before a start). On Windows the cap is the server's job's committed memory in all
# (JOB_OBJECT_LIMIT_JOB_MEMORY); elsewhere the hold alone (named). With none of these entries nothing changes.
# Test switch (named): DN_RUN_TEST_AVAIL_MB (the MB available: a number, or @FILE read at each start).
#   python dn_run.py --selftest      (the cap's pure parts: no process, no job made)
import json, os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request
from collections import deque

IS_WIN = os.name == 'nt'
SCALE = float(os.environ.get('DN_RUN_TEST_SCALE', '1'))
CHECK_EVERY, FAILS, LOOP_N, LOOP_WIN, STOP_GRACE, UP_RESET = 5.0 * SCALE, 3, 5, 600.0 * SCALE, 10.0 * SCALE, 600.0 * SCALE
PAUSE = float(os.environ.get('DN_RUN_TEST_PAUSE_S', '1800'))
MINUTE = float(os.environ.get('DN_RUN_TEST_MINUTE_S', '60'))
HOUR = float(os.environ.get('MT_RUN_TEST_HOUR_S', '3600'))   # (a test switch, named: the recorder's hour and the means' window)
LOGF = [None]
FLIGHT = [None]   # the recorder, when the config asks for one

def log(*a):
    line = time.strftime('%H:%M:%S ') + ' '.join(str(x) for x in a)
    print(line, flush=True)
    if LOGF[0]:
        with open(LOGF[0], 'a', encoding='utf-8') as f: f.write(line + '\n')
    if FLIGHT[0]: FLIGHT[0].write('runner', (line + '\n').encode('utf-8', 'replace'))

class Flight:
    """The flight recorder (latency-observability-spec B4.1, O-I3): each server's output and the runner's own log into
    D\\<name>-<hour>.log; at most 24 files a name and 20 MB in all, the oldest removed first, and only files of its own
    form in its own folder; under 2 GB free on that disk it stops writing and says so once. It never leaves the device."""
    FILE_RE = re.compile(r'^([A-Za-z0-9._-]+)-(\d{10})\.log$')
    def __init__(f, d, max_files=24, max_bytes=20 << 20, min_free=2 << 30):
        f.d = os.path.abspath(d); os.makedirs(f.d, exist_ok=True); f.lock = threading.Lock(); f.max_files, f.max_bytes, f.min_free = max_files, max_bytes, min_free
        f.stopped = False; f.t_free = 0.0; f.dropped = 0; f.sizes = {}
        for n in os.listdir(f.d):
            if f.FILE_RE.match(n): f.sizes[n] = os.path.getsize(os.path.join(f.d, n))
    def label(f, t=None):   # the UTC hour, YYYYMMDDHH; with the test's short hour, its count as 10 digits
        t = time.time() if t is None else t
        return time.strftime('%Y%m%d%H', time.gmtime(t)) if HOUR == 3600 else '%010d' % int(t // HOUR)
    def write(f, name, data):
        name = re.sub(r'[^A-Za-z0-9._-]', '_', name)
        with f.lock:
            if f.stopped: f.dropped += len(data); return
            now = time.time()
            if now - f.t_free > 10:
                f.t_free = now
                try: free = shutil.disk_usage(f.d).free
                except OSError: free = 0
                if free < f.min_free:
                    f.stopped = True; f.dropped += len(data)
                    print(time.strftime('%H:%M:%S ') + 'FLIGHT under %.1f GB free on its disk: the recorder stops writing' % (f.min_free / 2 ** 30), flush=True); return
            n = '%s-%s.log' % (name, f.label(now)); new = n not in f.sizes
            try:
                with open(os.path.join(f.d, n), 'ab') as o: o.write(data)
            except OSError: f.dropped += len(data); return
            f.sizes[n] = f.sizes.get(n, 0) + len(data)
            if new or sum(f.sizes.values()) > f.max_bytes: f.bound(n)
    def bound(f, keep):   # the oldest first: 24 a name, then 20 MB in all (the file being written is the last to go)
        def drop(n):
            try: os.remove(os.path.join(f.d, n))
            except OSError: pass
            f.sizes.pop(n, None)
        by = {}
        for n in f.sizes: m = f.FILE_RE.match(n); by.setdefault(m.group(1), []).append((m.group(2), n))
        for lst in by.values():
            lst.sort()
            while len(lst) > f.max_files: drop(lst.pop(0)[1])
        # the servers' files the oldest first, the runner's own last (runner-spec 12, round 314: a chatty server never erases
        # the runner's record of its starts and crashes)
        allf = sorted((f.FILE_RE.match(n).group(1) == 'runner', f.FILE_RE.match(n).group(2), n) for n in f.sizes)
        while sum(f.sizes.values()) > f.max_bytes and allf:
            own, lab, n = allf.pop(0)
            if n != keep: drop(n)   # (the file being written goes last)
        if f.sizes.get(keep, 0) > f.max_bytes:   # one hour's file alone above the whole bound: started again (its first part lost: O-I3 holds)
            drop(keep)
    def pump(f, name, pipe, out_path=None):   # a server's output, read by its own thread: a server never blocks on it
        out = open(out_path, 'ab') if out_path else None
        try:
            while True:
                b = pipe.read1(65536) if hasattr(pipe, 'read1') else pipe.read(65536)
                if not b: break
                f.write(name, b)
                if out: out.write(b); out.flush()
        except (OSError, ValueError): pass
        finally:
            if out: out.close()

class Means:
    """mt-node's D\\agg.in (latency-observability-spec B4.1): every minute, the trailing hour's values a release: 1 crashes a
    device-hour (exits the runner did not ask for), 2 failed answers a 1,000 and 3 mismatches a 1,000 steps from mt-block's
    counters file, 4-19 the step histogram's buckets as fractions, 20 the device (1). The counters file is cumulative: the
    hour's figures are the differences against the snapshot of an hour ago."""
    def __init__(m, cfg, rel):
        m.out = cfg['out']; m.counters = cfg.get('counters', ''); m.rel_cfg = cfg.get('release', ''); m.rel = rel
        m.crashes = deque(); m.snaps = deque(); m.t_next = 0.0
    @staticmethod
    def release_no(v):   # MAJOR x 1,000,000 + MINOR x 1,000 + PATCH (B4.1: no lookup)
        p = re.match(r'^v?(\d+)\.(\d+)\.(\d+)', str(v or ''))
        return int(p.group(1)) * 1000000 + int(p.group(2)) * 1000 + int(p.group(3)) if p and int(p.group(1)) < 4294 else 0
    def crash(m, now, name): m.crashes.append(now)
    def totals(m):   # mt-block's counters summed over its blocks: conv, steps, failed, mismatches, the step histogram
        c = jread(m.counters, {}) if m.counters else {}
        t = {'conv': 0, 'steps': 0, 'failed': 0, 'mismatches': 0, 'hist': [0] * 16}
        for v in (c or {}).values():
            if not isinstance(v, dict): continue
            for k in ('conv', 'steps', 'failed', 'mismatches'): t[k] += int(v.get(k, 0) or 0)
            for i, x in enumerate((v.get('step_hist') or [])[:16]): t['hist'][i] += int(x or 0)
        return t
    def tick(m, now):
        if now < m.t_next: return
        m.t_next = now + min(60.0, HOUR / 60.0)
        while m.crashes and now - m.crashes[0] > HOUR: m.crashes.popleft()
        cur = m.totals(); m.snaps.append((now, cur))
        while len(m.snaps) > 1 and now - m.snaps[1][0] >= HOUR: m.snaps.popleft()
        old = m.snaps[0][1]; d = {k: cur[k] - old[k] for k in ('conv', 'steps', 'failed', 'mismatches')}
        rel = m.release_no(m.rel_cfg or (m.rel.st['current'] if m.rel else ''))
        lines = ['# RELEASE COUNTER VALUE (the trailing hour; dn_run.py %s)' % time.strftime('%H:%M:%S'), '%d 1 %.6g' % (rel, min(60.0, float(len(m.crashes))))]
        if d['conv'] > 0: lines.append('%d 2 %.6g' % (rel, min(1000.0, 1000.0 * d['failed'] / d['conv'])))
        if d['steps'] > 0:
            lines.append('%d 3 %.6g' % (rel, min(1000.0, 1000.0 * d['mismatches'] / d['steps'])))
            hs = [cur['hist'][i] - old['hist'][i] for i in range(16)]; tot = float(sum(hs))
            if tot > 0: lines += ['%d %d %.6g' % (rel, 4 + i, max(0.0, hs[i] / tot)) for i in range(16)]
        lines.append('%d 20 1' % rel)
        try:
            tmp = m.out + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f: f.write('\n'.join(lines) + '\n')
            os.replace(tmp, m.out)
        except OSError as x: log('NOTE', 'agg.in could not be written (%s)' % x)
MEANS = [None]

# ---- a memory cap a server (runner-spec 13; open item A.18; round 967). The pure parts first.
MEMCAP = [None]   # the config's top-level "mem_cap" (a dict), or None: no cap unless a server names its own
MEM_MARGIN_MB, MEM_MIN_MB = 6144, 1024
def _mem_num(v): return isinstance(v, (int, float)) and not isinstance(v, bool)
def mem_cfg_error(cfg):   # pure: the first bad value of a config's memory entries as a sentence, or '' (the runner refuses the config)
    top = cfg.get('mem_cap')
    if top is not None:
        if not isinstance(top, dict): return '"mem_cap" is not an object'
        for k in ('margin_mb', 'min_mb'):
            if k in top and (not _mem_num(top[k]) or top[k] < 0): return '"mem_cap": its %s is not a number of 0 or more' % k
    for c in cfg.get('servers', []):
        v = c.get('mem_cap_mb')
        if v is not None and v != 'avail' and (not _mem_num(v) or v < 0): return 'the server %s: its mem_cap_mb is not a number of 0 or more, nor "avail"' % c.get('name')
        n = c.get('mem_need_mb')
        if n is not None and (not _mem_num(n) or n < 0): return 'the server %s: its mem_need_mb is not a number of 0 or more' % c.get('name')
    return ''
def mem_plan(c, top, avail):   # pure: a server's entry, the top-level entry (or None), the MB available -> ('none', 0, '') | ('cap', MB, way) | ('hold', 0, why)
    margin = (top or {}).get('margin_mb', MEM_MARGIN_MB); least = (top or {}).get('min_mb', MEM_MIN_MB)
    need = c.get('mem_need_mb') or 0; own = c.get('mem_cap_mb')
    if need > 0 and avail - need < margin:
        return ('hold', 0, '%d MB available, it needs %d MB and the margin is %d MB' % (avail, need, margin))
    if own == 0 or (own is None and top is None): return ('none', 0, '')
    if own == 'avail' or own is None:
        cap = int(avail - margin)
        if cap < least: return ('hold', 0, '%d MB available less the margin of %d MB is under %d MB' % (avail, margin, least))
        return ('cap', cap, '%d MB available less the margin of %d MB' % (avail, margin))
    return ('cap', int(own), 'its own mem_cap_mb')
def job_flags(limit_mb):   # pure: the job's limit flags: the tie (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE), and with a cap JOB_OBJECT_LIMIT_JOB_MEMORY
    return 0x2000 | (0x200 if limit_mb and limit_mb > 0 else 0)
def avail_mb():   # the MB of physical memory available now (-1 unread: then no hold and no "avail" cap can be reckoned: a hold, said)
    t = os.environ.get('DN_RUN_TEST_AVAIL_MB', '')   # a test switch (named)
    if t:
        try: return int(float(open(t[1:]).read().strip() if t.startswith('@') else t))
        except (OSError, ValueError): return -1
    try:
        if IS_WIN:
            class MS(ctypes.Structure):
                _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in (
                    'ullTotalPhys', 'ullAvailPhys', 'ullTotalPageFile', 'ullAvailPageFile', 'ullTotalVirtual', 'ullAvailVirtual', 'ullAvailExtendedVirtual')]
            m = MS(); m.dwLength = ctypes.sizeof(MS)
            return int(m.ullAvailPhys >> 20) if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)) else -1
        if sys.platform == 'darwin':
            o = subprocess.run(['vm_stat'], capture_output=True, text=True, timeout=5).stdout
            ps = int(re.search(r'page size of (\d+)', o).group(1)); f = sum(int(re.search(r'%s:\s+(\d+)' % k, o).group(1)) for k in ('Pages free', 'Pages inactive'))
            return int(f * ps >> 20)
        for line in open('/proc/meminfo'):
            if line.startswith('MemAvailable:'): return int(line.split()[1]) >> 10
    except Exception: pass
    return -1

# ---- the tie (section 3)
if IS_WIN:
    import ctypes, ctypes.wintypes as wt
    k32 = ctypes.WinDLL('kernel32', use_last_error=True); ntdll = ctypes.WinDLL('ntdll')
    class _IO(ctypes.Structure): _fields_ = [(n, ctypes.c_ulonglong) for n in ('a', 'b', 'c', 'd', 'e', 'f')]
    class _BASIC(ctypes.Structure):
        _fields_ = [('PerProcessUserTimeLimit', ctypes.c_int64), ('PerJobUserTimeLimit', ctypes.c_int64), ('LimitFlags', wt.DWORD),
                    ('MinimumWorkingSetSize', ctypes.c_size_t), ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', wt.DWORD),
                    ('Affinity', ctypes.c_size_t), ('PriorityClass', wt.DWORD), ('SchedulingClass', wt.DWORD)]
    class _EXT(ctypes.Structure):
        _fields_ = [('Basic', _BASIC), ('Io', _IO), ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                    ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]
    k32.CreateJobObjectW.restype = wt.HANDLE; k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    k32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    ntdll.NtResumeProcess.argtypes = [wt.HANDLE]
    k32.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p]
    def new_job(limit_mb=0):   # a job whose processes all end when its last handle closes (the runner's end, however it ends); runner-spec 13: and whose committed memory in all may not pass limit_mb
        j = k32.CreateJobObjectW(None, None)
        if not j: raise OSError('CreateJobObject failed: %d' % ctypes.get_last_error())
        info = _EXT(); info.Basic.LimitFlags = job_flags(limit_mb)   # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, and JOB_OBJECT_LIMIT_JOB_MEMORY with a cap
        if limit_mb and limit_mb > 0: info.JobMemoryLimit = int(limit_mb) << 20
        if not k32.SetInformationJobObject(j, 9, ctypes.byref(info), ctypes.sizeof(info)):
            e = ctypes.get_last_error(); k32.CloseHandle(j); raise OSError('SetInformationJobObject failed: %d' % e)
        return j
    def job_peak_mb(j):   # the job's peak committed memory in MB (-1 unread)
        info = _EXT()
        return int(info.PeakJobMemoryUsed >> 20) if k32.QueryInformationJobObject(j, 9, ctypes.byref(info), ctypes.sizeof(info), None) else -1

def watch(ppid, cmd):   # macOS and Linux: a server under its watcher, ended when the runner is gone (section 3)
    if sys.platform.startswith('linux'):
        try: import ctypes; ctypes.CDLL('libc.so.6').prctl(1, signal.SIGTERM)   # PR_SET_PDEATHSIG
        except Exception: pass
    c = subprocess.Popen(cmd)
    def end(sig=signal.SIGTERM):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try: os.killpg(os.getpgid(0), sig)
        except OSError: pass
    signal.signal(signal.SIGTERM, lambda s, f: (c.send_signal(signal.SIGTERM)))
    while True:
        r = c.poll()
        if r is not None: sys.exit(r)
        if os.getppid() != ppid:
            end(); time.sleep(2)
            if c.poll() is None: end(signal.SIGKILL)
            sys.exit(1)
        time.sleep(0.5)

# ---- the servers
def port_open(host, port, t=1.0):
    try: socket.create_connection((host, port), timeout=t).close(); return True
    except OSError: return False

class Server:
    def __init__(s, c):
        s.c = c; s.name = c['name']; s.p = None; s.job = None; s.t_start = 0; s.fails = 0; s.backoff = 1.0
        s.starts = deque(); s.next_start = 0; s.paused_until = 0; s.t_check = 0; s.n_starts = 0; s.why_held = False
        s.t_nowipe = None; s.repair_p = None; s.t_repair = 0   # runner-spec 11b (decision 131): exit 7, its repair
        s.cap_mb = 0; s.why_mem = False; s.mem_noted = False   # runner-spec 13: this start's cap (0: none), a hold said, the "no cap on this system" note said
        s.mem_asked = MEMCAP[0] is not None or c.get('mem_cap_mb') is not None or c.get('mem_need_mb') is not None   # (R-M2: no entry, nothing of 13 acts)
    def nowipe(s, why):   # 11b: stopped until the runner's next start (the program tells its owner)
        s.paused_until = float('inf'); log('NOWIPE', s.name, ': %s: stopped until the runner starts again (decision 131)' % why)
    def repair_tick(s, now):   # 11b: the repair command running apart (the runner never blocks on it); True while it runs
        if s.repair_p is None: return False
        r = s.repair_p.poll()
        if r is None:
            if now - s.t_repair > 300 * SCALE: s.repair_p.kill(); s.repair_p.wait(10); s.repair_p = None; s.repair_out.close(); s.nowipe('its repair ran over 300 s')
            return True
        s.repair_out.seek(0); out = (s.repair_out.read() or b'').decode('utf-8', 'replace').strip().splitlines(); s.repair_out.close(); s.repair_p = None
        log('REPAIR', s.name, 'exit %d: %s' % (r, out[-1][:200] if out else '(no output)'))
        if r in (0, 4): s.next_start = now   # the install the release's: started again at once
        else: s.nowipe('its repair could not repair (exit %d)' % r)
        return False
    def check_kind(s):
        ck = s.c.get('check', 'none').split(); return ck[0], (ck[1] if len(ck) > 1 else '')
    def healthy(s):
        k, a = s.check_kind()
        if k == 'tcp': h, p = a.rsplit(':', 1); return port_open(h, int(p), 2.0)
        if k == 'http':
            try:
                with urllib.request.urlopen(a, timeout=2) as r: return r.status == 200
            except Exception: return False
        return True
    def held_by_another(s):   # R3: a port someone else holds is reported, never "fixed"
        k, a = s.check_kind()
        if k == 'tcp': h, p = a.rsplit(':', 1); return port_open(h, int(p), 0.5)
        if k == 'http':
            u = urllib.parse.urlparse(a); return port_open(u.hostname, u.port or 80, 0.5)
        return False
    def start(s, now):
        if s.held_by_another():
            if not s.why_held: log('HELD', s.name, ': its port is held by another program: not started (checked again in 30 s)')
            s.why_held = True; s.next_start = now + 30 * SCALE; return
        s.why_held = False
        s.cap_mb = 0
        if s.mem_asked:   # runner-spec 13: the hold before a start, and this start's cap
            kind, mb, why = mem_plan(s.c, MEMCAP[0], avail_mb())
            if kind == 'hold':   # R-M3: nothing started, nothing killed; never a crash
                if not s.why_mem: log('HELD', s.name, ': memory: %s: not started (checked again in 30 s)' % why)
                s.why_mem = True; s.next_start = now + 30 * SCALE; return
            s.why_mem = False
            if kind == 'cap':
                if IS_WIN: s.cap_mb = mb; log('CAP', s.name, ': %d MB committed in all (%s)' % (mb, why))
                elif not s.mem_noted: s.mem_noted = True; log('NOTE', s.name, ': no memory cap on this system: the hold alone')   # a shortcut, named (13)
        rec = FLIGHT[0] is not None and s.c.get('flight', True)   # (B4.1: the recorder reads its output through a pipe; 'out' kept beside it)
        out = subprocess.PIPE if rec else (open(s.c['out'], 'ab') if s.c.get('out') else subprocess.DEVNULL)
        env = dict(os.environ); env.update(s.c.get('env', {}))
        cmd = [x.replace('{release}', s.c.get('release_dir', '')) for x in s.c['cmd']]
        if IS_WIN:
            if s.cap_mb:   # R-M1: a cap asked for is never silently dropped: no job with the limit, no start
                try: s.job = new_job(s.cap_mb)
                except OSError as x:
                    log('ERROR', s.name, ': its job could not take the memory cap (%s): not started' % x); s.job = None; s.cap_mb = 0; s.next_start = now + 60 * SCALE
                    if out not in (subprocess.PIPE, subprocess.DEVNULL): out.close()
                    return
            else: s.job = new_job()
            s.p = subprocess.Popen(cmd, cwd=(s.c.get('cwd') or '').replace('{release}', s.c.get('release_dir', '')) or None, env=env, stdout=out, stderr=subprocess.STDOUT, creationflags=0x4 | 0x200)   # suspended, its own group
            if not k32.AssignProcessToJobObject(s.job, int(s.p._handle)):
                log('ERROR', s.name, ': could not tie it to the runner (%d): stopped' % ctypes.get_last_error()); s.p.kill(); k32.CloseHandle(s.job); s.job = None; s.p = None
                s.next_start = now + 60 * SCALE; return
            ntdll.NtResumeProcess(int(s.p._handle))
        else:
            s.p = subprocess.Popen([sys.executable, os.path.abspath(__file__), '--watch', str(os.getpid()), '--'] + cmd, cwd=(s.c.get('cwd') or '').replace('{release}', s.c.get('release_dir', '')) or None, env=env,
                                   stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        s.t_start = now; s.t_check = now + s.c.get('start_s', 60) * SCALE; s.fails = 0; s.n_starts += 1; s.starts.append(now)
        if rec: threading.Thread(target=FLIGHT[0].pump, args=(s.name, s.p.stdout, s.c.get('out')), daemon=True).start()
        log('START', s.name, 'pid', s.p.pid, '(start %d)' % s.n_starts)
    def ask_stop(s):
        st = s.c.get('stop', 'signal').split(' ', 2)
        try:
            if st[0] == 'tcp':
                h, p = st[1].rsplit(':', 1); c = socket.create_connection((h, int(p)), timeout=2); c.sendall((st[2] if len(st) > 2 else 'stop').encode() + b'\n'); c.close()
            elif IS_WIN: os.kill(s.p.pid, signal.CTRL_BREAK_EVENT)
            else: os.killpg(s.p.pid, signal.SIGTERM)
        except Exception as x: log('NOTE', s.name, ': the stop could not be asked (%s)' % x)
    def kill(s):   # the server and every process it started
        if IS_WIN and s.job: k32.TerminateJobObject(s.job, 1)
        elif not IS_WIN:
            try: os.killpg(s.p.pid, signal.SIGKILL)
            except OSError: pass
        try: s.p.kill()
        except Exception: pass
    def stop(s, why):
        if s.p is None: return
        s.ask_stop(); t0 = time.time()
        while time.time() - t0 < STOP_GRACE and s.p.poll() is None: time.sleep(0.05)
        if s.p.poll() is None: log('KILL', s.name, ': no stop within %.0f s (%s)' % (STOP_GRACE, why)); s.kill()
        else: log('STOPPED', s.name, '(%s), code %s' % (why, s.p.returncode))
        s.reap()
    def reap(s):
        try: s.p.wait(5)
        except Exception: pass
        if IS_WIN and s.job: k32.TerminateJobObject(s.job, 1); k32.CloseHandle(s.job); s.job = None   # its own children too
        s.p = None
    def again(s, now):   # section 5: started again after the backoff, or a crash loop's pause
        while s.starts and now - s.starts[0] > LOOP_WIN: s.starts.popleft()
        if len(s.starts) >= LOOP_N:
            log('CRASH LOOP', s.name, ': %d starts within %.0f s: stopped for %.0f s' % (len(s.starts), LOOP_WIN, PAUSE)); s.paused_until = now + PAUSE; s.starts.clear(); s.backoff = 1.0; return
        s.next_start = now + s.backoff * SCALE; log('AGAIN', s.name, 'in %.1f s' % (s.backoff * SCALE)); s.backoff = min(60.0, s.backoff * 2)
    def tick(s, now):
        if s.p is None:
            if s.repair_tick(now): return
            if now >= s.next_start and now >= s.paused_until: s.start(now)
            return
        r = s.p.poll()
        if r is not None:
            log('EXIT', s.name, 'code', r, 'after %.1f s' % (now - s.t_start))
            if IS_WIN and s.job and s.cap_mb: log('MEM', s.name, ': its job\'s peak %d MB of its cap %d MB' % (job_peak_mb(s.job), s.cap_mb))   # runner-spec 13: a fact, no verdict
            s.reap()
            if r == 7:   # runner-spec 11b (decision 131): a member whose backends cannot wipe: a refusal, never a crash
                if s.starts: s.starts.pop()
                rep = s.c.get('repair')
                if not rep: s.nowipe('exit 7 and no "repair" entry'); return
                if s.t_nowipe is not None and now - s.t_nowipe < 600 * SCALE: s.nowipe('a second exit 7 within 10 minutes'); return
                s.t_nowipe = now; s.t_repair = now; s.repair_out = tempfile.TemporaryFile()   # (a file, not a pipe: a long output never blocks it)
                try: s.repair_p = subprocess.Popen(rep, stdout=s.repair_out, stderr=subprocess.STDOUT)
                except OSError as x: s.repair_p = None; s.nowipe('its repair could not start (%s)' % x); return
                log('REFUSED', s.name, ': exit 7, its backends cannot wipe: the repair runs (%s)' % ' '.join(rep)[:160]); return   # (repair_tick holds the start)
            if r in s.c.get('exit_ok', []):   # runner-spec 11: a refusal (an mt-block member whose share does not fit: 3) is not a crash
                if s.starts: s.starts.pop()   # not counted in the crash loop, nor in an update's trial
                s.next_start = now + 60 * SCALE; log('REFUSED', s.name, ': code %d is one of its exit_ok: started again in %.0f s, not counted as a crash' % (r, 60 * SCALE)); return
            if MEANS[0]: MEANS[0].crash(now, s.name)   # (B4.1's counter 1: an exit the runner did not ask for)
            s.again(now); return
        if now - s.t_start > UP_RESET: s.backoff = 1.0
        if now >= s.t_check:
            s.t_check = now + CHECK_EVERY
            if s.healthy(): s.fails = 0
            else:
                s.fails += 1; log('UNHEALTHY', s.name, '(%d in a row)' % s.fails)
                if s.fails >= FAILS: log('HUNG', s.name, ': started again'); s.stop('hung'); s.again(time.time())

def jread(path, default=None):
    try:
        with open(path, encoding='utf-8') as f: return json.load(f)
    except (OSError, ValueError): return default
def jwrite(path, obj):   # a temporary file and a rename: a power cut leaves the old state or the new, never half
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f: json.dump(obj, f)
    os.replace(tmp, path)

class Release:
    """update-trust-spec 4: CURRENT(N) -> STAGED -> DRAINING -> TRYING(N+1) -> CURRENT(N+1), or ROLLED_BACK(N)."""
    def __init__(r, cfg, servers, install_cmd=None):
        r.install_cmd = install_cmd   # runner-spec 11b: the config's "install_check" (decision 131)
        r.d = cfg['dir']; r.srv = next(x for x in servers if x.name == cfg['server']); r.offer = cfg.get('offer', '')
        r.selftest = cfg.get('selftest'); r.sp = os.path.join(r.d, 'update.state')
        r.st = jread(r.sp) or {'state': 'CURRENT', 'current': cfg.get('version', ''), 'next': '', 'since': time.time(), 'why': ''}
        if r.st['state'] in ('STAGED', 'DRAINING', 'TRYING') and not r.st.get('selftest_ok'):   # a power cut before N+1 proved itself: N
            log('UPDATE', 'the last update was cut in %s: %s runs' % (r.st['state'], r.st['current'])); r.st.update(state='CURRENT', next='', why='cut')
        r.use(r.st['state'] == 'TRYING' and r.st['next'] or r.st['current']); r.save()
    def save(r): jwrite(r.sp, r.st)
    def use(r, v): r.srv.c['release_dir'] = os.path.join(r.d, 'releases', v) if v else ''
    def offer_places(r, n):   # DRAINING through the offer file (05.2: T_NOTICE hands every session over)
        if not r.offer: return None
        o = jread(r.offer, {}) or {}; old = o.get('places'); o['places'] = n; o['seq'] = int(o.get('seq', 0)) + 1; jwrite(r.offer, o); return old
    def tick(r, now):
        st = r.st['state']
        halt = jread(os.path.join(r.d, 'halt.json'))
        if halt and halt.get('version') in (r.st['current'], r.st.get('next')) and st != 'ROLLED_BACK':
            prev = r.st.get('previous', '')
            if halt['version'] == r.st.get('next') and st in ('STAGED', 'DRAINING', 'TRYING'): r.back('a halt names %s' % halt['version'])
            elif prev and os.path.isdir(os.path.join(r.d, 'releases', prev)):
                log('UPDATE', 'halt: %s back to %s' % (r.st['current'], prev)); r.srv.stop('a halt'); r.st.update(current=prev, previous='', why='halt'); r.use(prev); r.save()
                if r.install_cmd and r.srv.c.get('repair') and install_check(r.install_cmd, os.path.join(r.d, 'releases', prev), 'the halt back to %s' % prev) not in (0, 4):
                    r.srv.nowipe('the install check of the earlier release did not pass')   # runner-spec 11b, R-I9 (the audit's finding 17)
            elif r.srv.paused_until != float('inf'): log('UPDATE', 'halt of %s with no earlier release kept: serving stops (its owner reinstalls)' % halt['version']); r.srv.stop('a halt, nothing earlier kept'); r.srv.paused_until = float('inf')
            return
        if st in ('CURRENT', 'ROLLED_BACK'):
            sg = jread(os.path.join(r.d, 'staged.json'))
            if not sg or sg.get('version') in ('', r.st['current']) or sg.get('version') == r.st.get('failed'): return
            if halt and sg.get('version') == halt.get('version'): return   # a halted release is never taken again
            if older(sg['version'], r.st['current']):   # UT-I2 (the audit's finding 6): never a step back
                if r.st.get('refused_old') != sg['version']: r.st['refused_old'] = sg['version']; r.save(); log('UPDATE', 'refused: %s is older than the current %s (UT-I2)' % (sg['version'], r.st['current']))
                return
            o = jread(r.offer, {}) if r.offer else {}
            wp = os.path.join(r.d, 'update-waiting.json')
            if (o or {}).get('updates', 'auto') == 'ask':   # UT-I9: stops at STAGED until the program's yes, for THIS version (finding 7)
                w = jread(wp, {}) or {}
                if not (w.get('yes') and w.get('version') == sg['version']):
                    if w.get('version') != sg['version'] or w.get('yes'): jwrite(wp, {'version': sg['version'], 'yes': False}); log('UPDATE', '%s staged: waiting for the owner\'s yes' % sg['version'])
                    return
                jwrite(wp, {'version': sg['version'], 'yes': False, 'used': True})   # a yes is used once
            r.st.update(state='DRAINING', next=sg['version'], since=now, why='', selftest_ok=False)
            r.st['places_before'] = r.offer_places(0); r.save(); log('UPDATE', 'DRAINING for %s (the offer\'s places 0: sessions handed over)' % sg['version'])
        elif st == 'DRAINING' and now - r.st['since'] >= 120 * SCALE:   # at most 120 s (05.2's notice)
            nxt = r.st['next']
            if r.selftest:
                cmd = [x.replace('{release}', os.path.join(r.d, 'releases', nxt)) for x in r.selftest]
                try: ok = subprocess.run(cmd, capture_output=True, timeout=120).returncode == 0
                except Exception: ok = False
                if not ok: r.back('its selftest failed'); return
            if r.install_cmd:   # runner-spec 11b: the new release's install checked before it runs (decision 131)
                rc = install_check(r.install_cmd, os.path.join(r.d, 'releases', nxt), 'the update to %s' % nxt)
                if rc not in (0, 4): r.back('its install check failed (exit %d)' % rc); return
            r.srv.stop('the update to %s' % nxt); r.use(nxt); r.srv.starts.clear(); r.srv.next_start = 0
            r.st.update(state='TRYING', since=now, selftest_ok=True); r.st['n0'] = r.srv.n_starts; r.save(); log('UPDATE', 'TRYING %s' % nxt)
        elif st == 'TRYING':
            crashes = [t for t in r.srv.starts if now - t <= 10 * MINUTE][1:]   # (the first start is the update's own)
            if len(crashes) >= 3: r.back('3 crashes within 10 minutes'); return
            if now - r.st['since'] >= 60 * MINUTE:
                prev = r.st['current']; r.st.update(state='CURRENT', current=r.st['next'], next='', previous=prev, why='')
                if r.offer and r.st.get('places_before') is not None: r.offer_places(r.st['places_before'])
                r.save(); log('UPDATE', 'CURRENT %s (an hour with fewer than 3 crashes); %s kept as the earlier release' % (r.st['current'], prev))
    def back(r, why):
        log('UPDATE', 'ROLLED_BACK to %s: %s' % (r.st['current'], why))
        r.srv.stop('rolled back'); r.use(r.st['current']); r.srv.starts.clear(); r.srv.next_start = 0; r.srv.backoff = 1.0
        r.st.update(state='ROLLED_BACK', failed=r.st.get('next'), next='', why=why, rolled_back=int(r.st.get('rolled_back', 0)) + 1)   # 05.8's counter 1
        if r.offer and r.st.get('places_before') is not None: r.offer_places(r.st['places_before'])
        r.save()

def vkey(v):   # MAJOR.MINOR.PATCH -> a tuple (a part that is not a number counts 0: such a version never wins a comparison)
    out = []
    for p in str(v).split('.')[:3]:
        try: out.append(int(p))
        except ValueError: out.append(0)
    return tuple(out + [0] * (3 - len(out)))
def older(a, b): return bool(a) and bool(b) and vkey(a) < vkey(b)   # UT-I2: is a older than b

def install_check(cmd, folder, when):   # runner-spec 11b (decision 131's layer 1): -> its exit, 2 for a timeout or a failed start
    if not cmd: return 0
    argv = [x.replace('{release}', folder) for x in cmd]
    try: p = subprocess.run(argv, capture_output=True, timeout=300); rc = p.returncode; out = (p.stdout + p.stderr).decode('utf-8', 'replace').strip().splitlines()
    except subprocess.TimeoutExpired: rc, out = 2, ['over 300 s']
    except OSError as x: rc, out = 2, ['could not start (%s)' % x]
    log('INSTALL', '%s: exit %d%s: %s' % (when, rc, ' (REPAIRED)' if rc == 4 else '', out[-1][:200] if out else '(no output)'))
    return rc if rc in (0, 4) else 2

def take_lock(path):   # one runner a device: an OS lock held for the runner's life (released by its end, however it ends)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    f = open(path, 'a+')
    try:
        if IS_WIN:
            import msvcrt; f.seek(0); msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl; fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: return None
    return f

class Asked:   # runner-spec 11c (the audit's finding 10, the runner's half; member-offer-spec 17): a part on disk loaded on an ask
    def __init__(a, cfg, servers):
        a.c = cfg; a.servers = servers; a.mine = {}; a.t = 0.0; a.said = {}
        a.parts = {(str(p['model']).lower(), int(p['first']), int(p['last'])): p['file'] for p in cfg.get('parts', [])}
    def say(a, key, msg, every=None):   # a line once an hour a key (once ever with every=inf)
        now = time.time(); e = HOUR if every is None else every
        if key not in a.said or now - a.said[key] >= e: a.said[key] = now; log(msg)
    def tick(a, now):
        if now < a.t: return
        a.t = now + CHECK_EVERY
        o = (jread(a.c['offer'], None) if a.c.get('offer') else None) or {}
        yes = o.get('load_on_ask') == 1   # the owner's word, read by the runner itself (RA-I1; an unreadable offer: 0)
        if not yes:
            for k, s in list(a.mine.items()):
                s.stop('the owner\'s offer no longer allows a load on an ask'); a.servers.remove(s); del a.mine[k]
        adv = jread(a.c['advice'], None)
        if not isinstance(adv, dict): a.say('noadvice', 'ASKED: %s missing or unreadable: nothing' % a.c['advice'], every=float('inf')); return
        asks = [e for e in (adv.get('asked') or []) if isinstance(e, dict) and isinstance(e.get('asked'), int) and e['asked'] >= 1]
        if not asks: return
        if not yes: a.say('owner0', 'ASKED: %d asks, the owner\'s offer says load_on_ask 0: nothing loaded' % len(asks)); return
        if o.get('places') == 0: a.say('noroom', 'ASKED: %d asks, the offer\'s places 0: nothing started' % len(asks)); return
        m = a.c.get('member', {}); mx = int(m.get('max', 2))
        for e in asks:
            try: k = (str(e['model']).lower(), int(e['first']), int(e['last']))
            except (KeyError, ValueError, TypeError): continue
            if k in a.mine or e.get('load_on_ask') != 1: continue   # (mt-node's own mark of the offer: directory-spec 15.3)
            f = a.parts.get(k)
            if f is None: a.say(('nolist',) + k, 'ASKED: %s %d-%d is not on this device\'s list' % (k[0][:8], k[1], k[2])); continue   # RA-I2
            if not os.path.isfile(f): a.say(('nofile', f), 'ASKED: %s missing' % f); continue
            if len(a.mine) >= mx: a.say('max', 'ASKED: %d asked members run already (its max): %s %d-%d not started' % (mx, k[0][:8], k[1], k[2])); continue   # RA-I3
            used = {s.slot for s in a.mine.values()}; slot = next(i for i in range(mx) if i not in used); port = int(m.get('port_base', 47100)) + slot
            sub = (('{file}', f), ('{first}', str(k[1])), ('{last}', str(k[2])), ('{end}', str(k[2] + 1)), ('{port}', str(port)))
            def fill(x):
                for p, v in sub: x = x.replace(p, v)
                return x
            c = {'name': 'asked-%s-%d-%d' % (k[0][:8], k[1], k[2]), 'cmd': [fill(x) for x in m.get('cmd', [])], 'cwd': m.get('cwd', ''), 'env': m.get('env', {}),
                 'check': 'tcp 127.0.0.1:%d' % port, 'start_s': m.get('start_s', 120), 'stop': fill(m.get('stop', 'ctrl-break')), 'exit_ok': m.get('exit_ok', [3])}
            s = Server(c); s.slot = slot; a.mine[k] = s; a.servers.append(s)
            log('ASKED', c['name'], ': started for %d askers (member-offer-spec 17)' % e['asked'])

def selftest():   # runner-spec 13's pure parts (round 967): no process started, no job made, nothing written
    bad = []
    def chk(name, ok):
        if not ok: bad.append(name)
    T = {'margin_mb': 6144, 'min_mb': 1024}
    chk('no entry: none', mem_plan({}, None, 500) == ('none', 0, ''))
    chk('the top entry: available less the margin', mem_plan({}, T, 20000)[:2] == ('cap', 13856))
    chk('the top entry with defaults', mem_plan({}, {}, 20000)[:2] == ('cap', 20000 - MEM_MARGIN_MB))
    chk('under the minimum: a hold', mem_plan({}, T, 7000)[0] == 'hold' and mem_plan({}, T, 7168)[:2] == ('cap', 1024))
    chk('its own number, whatever is available', mem_plan({'mem_cap_mb': 256}, None, 100)[:2] == ('cap', 256) and mem_plan({'mem_cap_mb': 256}, T, 100)[:2] == ('cap', 256))
    chk('its own 0 under a top entry: none', mem_plan({'mem_cap_mb': 0}, T, 20000) == ('none', 0, ''))
    chk('its own "avail" with no top entry', mem_plan({'mem_cap_mb': 'avail'}, None, 10000)[:2] == ('cap', 10000 - MEM_MARGIN_MB))
    chk('the need: a hold before any cap', mem_plan({'mem_need_mb': 15000, 'mem_cap_mb': 256}, None, 20000)[0] == 'hold' and mem_plan({'mem_need_mb': 13856}, None, 20000) == ('none', 0, ''))
    chk('the need at the margin exactly: started', mem_plan({'mem_need_mb': 13856}, T, 20000)[0] == 'cap' and mem_plan({'mem_need_mb': 13857}, T, 20000)[0] == 'hold')
    chk('memory unread: a hold where it is needed, none where it is not', mem_plan({}, T, -1)[0] == 'hold' and mem_plan({'mem_need_mb': 1}, None, -1)[0] == 'hold' and mem_plan({'mem_cap_mb': 256}, None, -1)[:2] == ('cap', 256))
    ok_cfg = {'mem_cap': {'margin_mb': 0}, 'servers': [{'name': 'a', 'mem_cap_mb': 'avail', 'mem_need_mb': 10}, {'name': 'b', 'mem_cap_mb': 0}, {'name': 'c'}]}
    chk('a good config', mem_cfg_error(ok_cfg) == '' and mem_cfg_error({'servers': [{'name': 'a'}]}) == '')
    for name, cfg in (('the top entry a number', {'mem_cap': 5, 'servers': []}), ('a margin under 0', {'mem_cap': {'margin_mb': -1}, 'servers': []}),
                      ('a minimum that is a word', {'mem_cap': {'min_mb': 'x'}, 'servers': []}), ('a cap under 0', {'servers': [{'name': 'a', 'mem_cap_mb': -5}]}),
                      ('a cap that is another word', {'servers': [{'name': 'a', 'mem_cap_mb': 'all'}]}), ('a cap that is true', {'servers': [{'name': 'a', 'mem_cap_mb': True}]}),
                      ('a need that is a word', {'servers': [{'name': 'a', 'mem_need_mb': '10'}]})):
        chk('refused: ' + name, mem_cfg_error(cfg) != '')
    chk('the job\'s flags', job_flags(0) == 0x2000 and job_flags(None) == 0x2000 and job_flags(256) == 0x2200)
    if IS_WIN and ctypes.sizeof(ctypes.c_void_p) == 8: chk('the limit structure\'s size', ctypes.sizeof(_EXT) == 144 and ctypes.sizeof(_BASIC) == 64)
    old = os.environ.get('DN_RUN_TEST_AVAIL_MB')
    try:
        os.environ['DN_RUN_TEST_AVAIL_MB'] = '12345'; chk('the test switch read', avail_mb() == 12345)
        os.environ['DN_RUN_TEST_AVAIL_MB'] = '@' + os.path.join(os.path.dirname(os.path.abspath(__file__)), 'no-such-file'); chk('the test switch\'s missing file: unread', avail_mb() == -1)
        del os.environ['DN_RUN_TEST_AVAIL_MB']; chk('the system\'s figure read', avail_mb() > 0)
    finally:
        if old is not None: os.environ['DN_RUN_TEST_AVAIL_MB'] = old
    print('selftest (round 967): a memory cap a server (runner-spec 13: the plan from the two entries and the MB available, the config\'s bad values, the job\'s flags, the limit structure, the MB available): %s%s' % (
        'ok' if not bad else 'WRONG', ''.join('; ' + b for b in bad)))
    return 0 if not bad else 1

def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--selftest': return selftest()
    if len(sys.argv) > 2 and sys.argv[1] == '--watch':
        i = sys.argv.index('--'); watch(int(sys.argv[2]), sys.argv[i + 1:]); return 0
    import argparse
    ap = argparse.ArgumentParser(); ap.add_argument('config'); ap.add_argument('--ctl', type=int, default=0); ap.add_argument('--lock', default='')
    ap.add_argument('--log', default=''); A = ap.parse_args()
    LOGF[0] = A.log or None
    lock = take_lock(A.lock or os.path.join(os.path.dirname(os.path.abspath(A.config)), 'dn-run.lock'))
    if lock is None: log('REFUSED: another runner holds this device\'s lock'); return 2
    cfg = json.load(open(A.config))
    if any(c.get('name') == 'runner' for c in cfg['servers']): log('REFUSED: a server may not be named "runner" (the flight recorder\'s own log; runner-spec 12)'); return 2
    me = mem_cfg_error(cfg)   # runner-spec 13 (open item A.18): the memory entries, before any server starts
    if me: log('REFUSED: %s (runner-spec 13)' % me); return 2
    MEMCAP[0] = cfg.get('mem_cap')
    if cfg.get('flight', {}).get('dir'): FLIGHT[0] = Flight(cfg['flight']['dir'])   # B4.1: the flight recorder
    servers = [Server(c) for c in cfg['servers'] if not c.get('off')]   # "off": true keeps an entry written but not run (lab-mac.json's member)
    rel = Release(cfg['release'], servers, cfg.get('install_check')) if cfg.get('release') else None
    if cfg.get('install_check'):   # runner-spec 11b (decision 131): the install checked before any server starts
        folder = (rel.srv.c.get('release_dir', '') if rel else '') or ''
        if install_check(cfg['install_check'], folder, 'the start') not in (0, 4):
            for s in servers:
                if s.c.get('repair'): s.nowipe('the install check at the start did not pass')
    if cfg.get('agg', {}).get('out'): MEANS[0] = Means(cfg['agg'], rel)   # B4.1: mt-node's D\agg.in
    ask = Asked(cfg['asked'], servers) if cfg.get('asked', {}).get('advice') else None   # runner-spec 11c: a part loaded on an ask
    stop = threading.Event()
    def on_sig(sig, frm): stop.set()
    signal.signal(signal.SIGINT, on_sig)
    if IS_WIN: signal.signal(signal.SIGBREAK, on_sig)
    else: signal.signal(signal.SIGTERM, on_sig)
    if A.ctl:   # a local control port: "status", "stop"
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', A.ctl)); srv.listen(4)
        def ctl():
            while not stop.is_set():
                try: c, _ = srv.accept()
                except OSError: return
                try:
                    line = c.recv(200).decode(errors='replace').strip()
                    if line == 'stop': c.sendall(b'OK\n'); stop.set()
                    else: c.sendall(''.join('%s %s pid=%s starts=%d\n' % (s.name, 'up' if s.p else 'down', s.p.pid if s.p else '-', s.n_starts) for s in servers).encode())
                finally: c.close()
        threading.Thread(target=ctl, daemon=True).start()
    log('RUNNER up: %d servers' % len(servers))
    while not stop.is_set():
        now = time.time()
        for s in servers: s.tick(now)
        if rel: rel.tick(now)
        if MEANS[0]: MEANS[0].tick(now)
        if ask: ask.tick(now)
        stop.wait(0.2)
    log('RUNNER stopping')
    for s in servers: s.stop('the runner stops')
    log('RUNNER stopped'); return 0

if __name__ == '__main__': sys.exit(main())
