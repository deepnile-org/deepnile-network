# The lab's memory guard (16 Nov, after this PC's crash: bugcheck 0x154; several 35B processes filled the memory,
# Windows paged to the SSD, its controller was reset 317 times in a week). Before a test starts a model process it asks
# guard(need_gb): the free physical memory, less what the process will take, must stay above MARGIN_GB, or the process
# is not started (MemoryGuard is raised and the test stops: never a page file under a model). And after a heavy step,
# drive_resets_since(t0): the SSD's resets (stornvme 129) since then; any is a reason to stop.
# Round 497 (open item A.18): and a hard cap, not a poll: at import, cap_all() puts this process (and every process it starts after: they
# inherit its job) into a Windows job object whose committed memory in all may not pass what was available at that moment less MARGIN_GB.
# LAB_MEM_CAP=0 turns it off (a lab switch, named). `python memguard.py --selftest` checks it on a small job of its own.
# Round 677 (open item G.42 (a)): LAB_MEM_CARD=1 (a lab switch, named) for a run whose model processes use the card: WDDM charges their
# card allocations to their commit, so the commit cap would count memory that never pages; the job then has no memory limit and a
# watcher (every 0.5 s: free physical memory under MARGIN_GB / 2, or the page file's writes over 2,000 a second three times in a row or
# over 20,000 once) ends every process of the job but the suite itself.
# Round 882 (decision 271 (5)): that counter is the whole system's, so at a trigger, after the job's processes are ended as before, one
# line names the processes whose memory moved (a thread of the watcher's own reads every process's memory once a second; NAMED keeps the
# lines). Only naming: the watcher's checks and its action unchanged.
# Round 949 (after round 947d's six resets of the system SSD with the watcher never acting): the watcher also reads the drive's resets
# (stornvme 129) every 2 s, in this process (_resets_reader: wevtapi.dll), and acts on a new one as on its other triggers.
import collections, ctypes, os, subprocess, sys, threading, time
MARGIN_GB = float(os.environ.get('LAB_MEM_MARGIN_GB', '6'))

class MemoryGuard(Exception):
    pass

def avail_gb():
    if os.name == 'nt':
        class MS(ctypes.Structure):
            _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong), ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                        ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong), ('ullTotalVirtual', ctypes.c_ulonglong),
                        ('ullAvailVirtual', ctypes.c_ulonglong), ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]
        m = MS(); m.dwLength = ctypes.sizeof(MS); ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
        return m.ullAvailPhys / 2 ** 30
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'): return int(line.split()[1]) / 2 ** 20
    return 0.0

def guard(need_gb, what=''):
    a = avail_gb()
    t_end = time.time() + float(os.environ.get('LAB_MEM_WAIT_S', '90'))   # round 338c: after the watchdog's kill the memory comes back within seconds; wait for it before refusing
    while a - need_gb < MARGIN_GB and time.time() < t_end:
        time.sleep(3); a = avail_gb()
    if a - need_gb < MARGIN_GB:
        raise MemoryGuard('not started%s: %.1f GB free, it needs ~%.1f GB, the margin is %.1f GB (the memory guard: no paging under a model)' % (' (' + what + ')' if what else '', a, need_gb, MARGIN_GB))
    return a

_JOB = []   # the job's handle, kept open for the process's life
def _job_struct():
    class BASIC(ctypes.Structure):
        _fields_ = [('PerProcessUserTimeLimit', ctypes.c_int64), ('PerJobUserTimeLimit', ctypes.c_int64), ('LimitFlags', ctypes.c_uint32), ('MinimumWorkingSetSize', ctypes.c_size_t),
                    ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', ctypes.c_uint32), ('Affinity', ctypes.c_size_t), ('PriorityClass', ctypes.c_uint32), ('SchedulingClass', ctypes.c_uint32)]
    class IO(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint64) for n in ('ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount', 'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]
    class EXT(ctypes.Structure):
        _fields_ = [('BasicLimitInformation', BASIC), ('IoInfo', IO), ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t), ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]
    return EXT
def make_job(limit_bytes):   # a job whose committed memory in all may not pass limit_bytes (JOB_OBJECT_LIMIT_JOB_MEMORY); None when it cannot be made
    if os.name != 'nt': return None
    k = ctypes.windll.kernel32; k.CreateJobObjectW.restype = ctypes.c_void_p; k.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    h = k.CreateJobObjectW(None, None)
    if not h: return None
    EXT = _job_struct(); e = EXT(); e.BasicLimitInformation.LimitFlags = 0x200; e.JobMemoryLimit = int(limit_bytes)
    if not k.SetInformationJobObject(h, 9, ctypes.byref(e), ctypes.sizeof(e)): k.CloseHandle(ctypes.c_void_p(h)); return None   # 9: JobObjectExtendedLimitInformation
    return h
def job_assign(h, proc_handle):   # true when the process is now in the job
    k = ctypes.windll.kernel32; k.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    return bool(k.AssignProcessToJobObject(h, proc_handle))
def job_peak_mb(h):   # the job's peak committed memory in MB (-1 unread)
    k = ctypes.windll.kernel32; k.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    EXT = _job_struct(); e = EXT()
    return e.PeakJobMemoryUsed / 2 ** 20 if k.QueryInformationJobObject(h, 9, ctypes.byref(e), ctypes.sizeof(e), None) else -1
# ---- round 677 (G.42 (a)): the card mode's watcher
BREACHES = []   # each breach the watcher acted on: (time, why, the processes ended)
def _pdh_pages_output():   # a function giving Windows' page-file writes a second (PDH's English counter name), or None
    try:
        pdh = ctypes.windll.pdh; q = ctypes.c_void_p(); c = ctypes.c_void_p()
        if pdh.PdhOpenQueryW(None, None, ctypes.byref(q)) != 0: return None
        if pdh.PdhAddEnglishCounterW(q, '\\Memory\\Pages Output/sec', None, ctypes.byref(c)) != 0: return None
        pdh.PdhCollectQueryData(q)
        class V(ctypes.Structure): _fields_ = [('status', ctypes.c_uint32), ('pad', ctypes.c_uint32), ('value', ctypes.c_double)]
        def read():
            v = V(); pdh.PdhCollectQueryData(q)
            return v.value if pdh.PdhGetFormattedCounterValue(c, 0x200, None, ctypes.byref(v)) == 0 else None   # PDH_FMT_DOUBLE
        return read
    except Exception: return None
def job_pids(h):   # the processes of a job (JobObjectBasicProcessIdList)
    class L(ctypes.Structure): _fields_ = [('n_assigned', ctypes.c_uint32), ('n_list', ctypes.c_uint32), ('ids', ctypes.c_size_t * 1024)]
    k = ctypes.windll.kernel32; k.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    l = L(); return [int(l.ids[i]) for i in range(l.n_list)] if k.QueryInformationJobObject(h, 3, ctypes.byref(l), ctypes.sizeof(l), None) else []
def end_job_children(h, why):   # every process of the job but this one ended; the breach kept
    k = ctypes.windll.kernel32; k.OpenProcess.restype = ctypes.c_void_p; k.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]; k.CloseHandle.argtypes = [ctypes.c_void_p]
    me = os.getpid(); n = 0
    for pid in job_pids(h):
        if pid == me: continue
        ph = k.OpenProcess(0x0001, False, pid)   # PROCESS_TERMINATE
        if ph: n += 1 if k.TerminateProcess(ph, 9) else 0; k.CloseHandle(ph)
    BREACHES.append((time.time(), why, n)); print('memguard: card mode: %s: %d process(es) of the job ended (round 677)' % (why, n), flush=True)
# ---- round 882 (decision 271 (5)): naming, at a trigger, the processes whose memory moved (the page file's counter is the whole system's)
NAMED = []   # each naming line said at a trigger: (time, the line)
def proc_snapshot():   # {pid: (name, working set bytes, private bytes, hard faults)} of every process (no process opened), or None
    if os.name != 'nt' or ctypes.sizeof(ctypes.c_void_p) != 8: return None
    try:
        nt = ctypes.windll.ntdll; nt.NtQuerySystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        nt.NtQuerySystemInformation.restype = ctypes.c_long; n = 1 << 20
        for _ in range(6):
            buf = ctypes.create_string_buffer(n); got = ctypes.c_ulong(0); st = nt.NtQuerySystemInformation(5, buf, n, ctypes.byref(got))   # 5: SystemProcessInformation
            if st == 0: break
            if (st & 0xffffffff) != 0xC0000004: return None   # not STATUS_INFO_LENGTH_MISMATCH
            n = max(n * 2, got.value + 65536)
        else: return None
        raw = buf.raw; out = {}; off = 0
        u32 = lambda o: int.from_bytes(raw[o:o + 4], 'little'); u64 = lambda o: int.from_bytes(raw[o:o + 8], 'little')
        while off + 192 <= len(raw):   # SYSTEM_PROCESS_INFORMATION (x64): hard faults at 16, the image name at 56, the pid at 80, the working set at 144, the private bytes at 184
            ln = int.from_bytes(raw[off + 56:off + 58], 'little'); p = u64(off + 64)
            out[u64(off + 80)] = (ctypes.wstring_at(p, ln // 2) if p and ln else 'Idle', u64(off + 144), u64(off + 184), u32(off + 16))
            if not u32(off): break
            off += u32(off)
        return out
    except Exception: return None
def _commit_gb():   # the system's commit charge and its limit, in GB
    if os.name != 'nt': return (0.0, 0.0)
    class MS(ctypes.Structure):
        _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong), ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                    ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong), ('ullTotalVirtual', ctypes.c_ulonglong),
                    ('ullAvailVirtual', ctypes.c_ulonglong), ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]
    m = MS(); m.dwLength = ctypes.sizeof(MS); ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return ((m.ullTotalPageFile - m.ullAvailPageFile) / 2 ** 30, m.ullTotalPageFile / 2 ** 30)
def _snaps(h, stop, every=1.0, keep=16):   # the reads' ring: (time, every process's memory, the job's processes, free GB, the commit charge), a thread of its own
    ring = collections.deque(maxlen=keep)
    def run():
        while stop is None or not stop.is_set():
            try:
                s = proc_snapshot()
                if s is not None: ring.append((time.time(), s, set(job_pids(h)), avail_gb(), _commit_gb()))
            except Exception: pass
            time.sleep(every)
    threading.Thread(target=run, daemon=True).start(); return ring
def name_movers(h, ring, why, window=10.0, top=8, min_mb=32):   # one line: the processes whose memory moved most up to a trigger (at most one line in 10 s)
    try:
        t = time.time()
        if NAMED and t - NAMED[-1][0] < 10: return
        now = proc_snapshot(); reads = list(ring)
        if not reads or now is None: line = 'memguard: card mode: at the stop (%s) the processes could not be read (round 882)' % why
        else:
            base = next((r for r in reads if r[0] >= t - window), reads[-1]); last = reads[-1]; job = last[2] | base[2]; rows = []
            for pid in set(base[1]) | set(last[1]) | set(now):
                n = now.get(pid) if pid in now else last[1].get(pid) if pid in job else None   # a job's process ended: its last read
                if n is None: continue
                b = base[1].get(pid, (n[0], 0, 0, 0)); dws = n[1] - b[1]; dpv = n[2] - b[2]; mv = max(abs(dws), abs(dpv))
                if pid in job or mv >= min_mb << 20: rows.append((pid in job, mv, '%s %d%s: working set %d -> %d MB (%+d), private %d -> %d MB (%+d), hard faults %+d' % (
                    n[0], pid, ' [the job]' if pid in job else '', b[1] >> 20, n[1] >> 20, dws // 2 ** 20, b[2] >> 20, n[2] >> 20, dpv // 2 ** 20, n[3] - b[3])))
            rows.sort(key=lambda r: -r[1]); shown = [r for r in rows if r[0]] + [r for r in rows if not r[0]][:top]; shown.sort(key=lambda r: -r[1]); c1 = _commit_gb()
            line = ('memguard: card mode: who moved, from %.1f s before the stop (%s) to it (round 882; the last read before it %.1f s old; the job\'s processes at their last read): %s; the system: free %.1f -> %.1f GB, the commit charge %.1f -> %.1f GB of %.1f' % (
                t - base[0], why, t - last[0], '; '.join(r[2] for r in shown) or 'none moved %d MB' % min_mb, base[3], avail_gb(), base[4][0], c1[0], c1[1]))
        NAMED.append((t, line)); print(line, flush=True)
    except Exception as e: print('memguard: card mode: the movers not named (%s) (round 882)' % e, flush=True)
def _resets_reader():   # round 949: a function counting the System log's stornvme 129 events since t0 (unix time), -1 on a failed read; None where it cannot be made
    if os.name != 'nt': return None
    try:
        w = ctypes.WinDLL('wevtapi.dll')
        w.EvtQuery.restype = ctypes.c_void_p; w.EvtQuery.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
        w.EvtNext.restype = ctypes.c_bool; w.EvtNext.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        w.EvtClose.restype = ctypes.c_bool; w.EvtClose.argtypes = [ctypes.c_void_p]
    except Exception: return None
    def count(t0):
        q = "*[System[Provider[@Name='stornvme'] and (EventID=129) and TimeCreated[timediff(@SystemTime) <= %d]]]" % (int((time.time() - t0) * 1000) + 2000)
        hq = w.EvtQuery(None, 'System', q, 0x1)   # EvtQueryChannelPath
        if not hq: return -1
        n = 0; arr = (ctypes.c_void_p * 64)(); got = ctypes.c_ulong(0)
        try:
            while w.EvtNext(hq, 64, arr, 1000, 0, ctypes.byref(got)):
                for i in range(got.value): w.EvtClose(arr[i])
                n += got.value
        finally: w.EvtClose(hq)
        return n
    return count
def watch_job(h, min_free_gb, period=0.5, stop=None, resets='auto'):   # the card mode's watcher (its own thread): free memory, the page file's writes and (round 949) the drive's resets
    po = _pdh_pages_output(); hot = 0; ring = _snaps(h, stop)   # round 882: the reads that name the movers at a trigger
    rr = _resets_reader() if resets == 'auto' else resets; t_w = time.time(); seen = 0; every = max(1, int(round(2.0 / period))); i = 0   # round 949
    while stop is None or not stop.is_set():
        time.sleep(period); i += 1
        w = po() if po else None; f = avail_gb()
        if w is not None and w > 2000: hot += 1
        else: hot = 0
        if w is not None and (hot >= 3 or w > 20000): end_job_children(h, 'the page file written at %.0f a second (%d samples)' % (w, hot)); hot = 0; name_movers(h, ring, 'the page file written at %.0f a second' % w)
        elif f < min_free_gb: end_job_children(h, 'free memory %.1f GB, under %.1f GB' % (f, min_free_gb)); name_movers(h, ring, 'free memory %.1f GB' % f)
        if rr and i % every == 0:   # round 949: the drive's own signal
            n = rr(t_w)
            if n > seen: seen = n; end_job_children(h, 'the system drive reset (stornvme 129): %d since the watch began' % n); name_movers(h, ring, 'the drive reset')
def card_job(say=True):   # round 677: the job without a memory limit, the suite in it, the watcher started
    k = ctypes.windll.kernel32; k.CreateJobObjectW.restype = ctypes.c_void_p; k.GetCurrentProcess.restype = ctypes.c_void_p
    h = k.CreateJobObjectW(None, None)
    if not h or not job_assign(h, k.GetCurrentProcess()):
        if say: print('memguard: card mode: no job (error %d): the guard\'s poll alone' % k.GetLastError(), flush=True)
        return None
    _JOB.append(h); mf = MARGIN_GB / 2
    threading.Thread(target=watch_job, args=(h, mf), daemon=True).start()
    if say: print('memguard: card mode (LAB_MEM_CARD=1; round 677, G.42 (a)): no commit cap (WDDM charges the card\'s allocations to a process\'s commit); every process of the suite\'s job ended if free memory falls under %.1f GB, the page file is written (over 2,000 a second three times in a row, or 20,000 once) or the system drive resets (round 949)' % mf, flush=True)
    return h
def cap_all(say=True):   # round 497 (A.18): the suite and every process it starts after under one cap: available now less MARGIN_GB (at least 1 GB)
    if os.name != 'nt' or os.environ.get('LAB_MEM_CAP', '1') == '0' or _JOB: return None
    if os.environ.get('LAB_MEM_CARD', '0') == '1': card_job(say); return None   # round 677 (G.42 (a)): the card mode
    cap_gb = max(1.0, avail_gb() - MARGIN_GB); h = make_job(cap_gb * 2 ** 30)
    k = ctypes.windll.kernel32; k.GetCurrentProcess.restype = ctypes.c_void_p
    if h and job_assign(h, k.GetCurrentProcess()):
        _JOB.append(h)
        if say: print('memguard: this suite and every process it starts capped at %.1f GB committed in all (a job object; round 497, A.18)' % cap_gb, flush=True)
        return cap_gb
    if say: print('memguard: no job cap (the job could not be made or joined: error %d); the guard\'s poll alone' % k.GetLastError(), flush=True)
    return None

def wait_settled(seconds=3):   # a started process's memory is taken over its first seconds
    time.sleep(seconds)

def drive_resets_since(t0):   # this PC's NVMe resets (stornvme 129) since t0 (unix time); -1 when it cannot be read
    if os.name != 'nt': return 0
    secs = int(time.time() - t0) + 2
    cmd = "(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='stornvme'; Id=129; StartTime=(Get-Date).AddSeconds(-%d)} -ErrorAction SilentlyContinue | Measure-Object).Count" % secs
    try: return int(subprocess.run(['powershell', '-NoProfile', '-Command', cmd], capture_output=True, text=True, timeout=60).stdout.strip() or 0)
    except Exception: return -1

def _selftest():   # round 497: a child in a 256 MB job allocating 512 MB fails; one allocating 64 MB passes
    if os.name != 'nt': print('memguard selftest: not Windows: nothing to check'); return 0
    os.environ['LAB_MEM_CAP'] = '0'
    child = 'import sys; sys.stdin.readline(); b = bytearray(int(sys.argv[1]) * 2 ** 20); b[::4096] = b"x" * len(b[::4096]); print("allocated", len(b) >> 20)'
    got = []
    for mb in (512, 64):
        h = make_job(256 * 2 ** 20)
        p = subprocess.Popen([sys.executable, '-c', child, str(mb)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ok_a = h is not None and job_assign(h, int(p._handle))
        out, err = p.communicate(b'go\n', timeout=60)
        got.append((mb, ok_a, p.returncode, job_peak_mb(h) if h else -1))
    ok = got[0][1] and got[0][2] != 0 and got[1][1] and got[1][2] == 0 and 64 <= got[1][3] < 256
    print('memguard selftest (round 497): a child of 512 MB in a 256 MB job: assigned %s, exit %s; of 64 MB: assigned %s, exit %s, the job\'s peak %.0f MB: %s' % (
        got[0][1], got[0][2], got[1][1], got[1][2], got[1][3], 'ok' if ok else 'WRONG'))
    # round 677 (G.42 (a)): the card mode's watcher: a child in a job with no memory limit, the watcher told that 10^6 GB must stay free (a
    # forced breach): the child ended within 3 s, this process alive, the breach kept; the page-file counter read
    k = ctypes.windll.kernel32; k.CreateJobObjectW.restype = ctypes.c_void_p; h2 = k.CreateJobObjectW(None, None)
    p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); a2 = bool(h2) and job_assign(h2, int(p._handle))
    ev = threading.Event(); t0 = time.time(); n0 = len(BREACHES); th = threading.Thread(target=watch_job, args=(h2, 1e6, 0.2, ev), daemon=True); th.start()
    try: p.wait(5); ended = time.time() - t0
    except subprocess.TimeoutExpired: ended = None; p.kill()
    ev.set(); po = _pdh_pages_output(); w = po() if po else None
    ok2 = a2 and ended is not None and ended < 3 and len(BREACHES) > n0 and w is not None
    print('memguard selftest (round 677): the card mode\'s watcher: a child in a watched job ended %s on a forced breach, the suite alive, the breach kept %s; the page file\'s writes read (%s a second): %s' % (
        'after %.1f s' % ended if ended is not None else 'NOT', len(BREACHES) > n0, w, 'ok' if ok2 else 'WRONG'))
    # round 882 (decision 271 (5)): that breach named once, its child as the job's; this process's own read (NtQuerySystemInformation's
    # list) agreeing with psapi's (its layout read right)
    th.join(5)   # the watcher's last pass (its naming line after the kill) ended
    class PMC(ctypes.Structure):
        _fields_ = [('cb', ctypes.c_ulong), ('PageFaultCount', ctypes.c_ulong)] + [(x, ctypes.c_size_t) for x in ('PeakWorkingSetSize', 'WorkingSetSize', 'QuotaPeakPagedPoolUsage',
                    'QuotaPagedPoolUsage', 'QuotaPeakNonPagedPoolUsage', 'QuotaNonPagedPoolUsage', 'PagefileUsage', 'PeakPagefileUsage', 'PrivateUsage')]
    nm = [x for x in NAMED if x[0] >= t0]; mi = (proc_snapshot() or {}).get(os.getpid()); m = PMC(); m.cb = ctypes.sizeof(m); k.GetCurrentProcess.restype = ctypes.c_void_p
    okm = bool(ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(k.GetCurrentProcess()), ctypes.byref(m), m.cb)); near = lambda a, b: abs(a - b) <= max(8 << 20, b // 4)
    ok3 = len(nm) == 1 and ('%d [the job]' % p.pid) in nm[0][1] and mi is not None and okm and near(mi[1], m.WorkingSetSize) and near(mi[2], m.PrivateUsage)
    print('memguard selftest (round 882): that breach named %d time(s), its child named as the job\'s %s; this process read at %s (psapi: a working set of %d MB, private %d MB): %s' % (
        len(nm), bool(nm) and ('%d [the job]' % p.pid) in nm[0][1], 'a working set of %d MB, private %d MB' % (mi[1] >> 20, mi[2] >> 20) if mi else 'nothing', m.WorkingSetSize >> 20, m.PrivateUsage >> 20, 'ok' if ok3 else 'WRONG'))
    # round 949: the drive's resets read in this process, as PowerShell reads them from one moment; a child in a watched job ended when
    # the watcher's reader says one reset
    a = sys.argv[sys.argv.index('--resets-since') + 1] if '--resets-since' in sys.argv else ''
    t9 = time.mktime(time.strptime(a, '%Y-%m-%d %H:%M')) if a else time.time() - 7 * 86400
    rr = _resets_reader(); c1 = rr(t9) if rr else None; c2 = drive_resets_since(t9)
    h3 = k.CreateJobObjectW(None, None); p3 = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); a3 = bool(h3) and job_assign(h3, int(p3._handle))
    ev3 = threading.Event(); t3 = time.time(); n3 = len(BREACHES); th3 = threading.Thread(target=watch_job, args=(h3, 0.0, 0.2, ev3, lambda t: 1), daemon=True); th3.start()
    try: p3.wait(5); e3 = time.time() - t3
    except subprocess.TimeoutExpired: e3 = None; p3.kill()
    ev3.set(); th3.join(5)
    ok4 = rr is not None and c1 is not None and c1 >= 0 and c1 == c2 and a3 and e3 is not None and e3 < 3 and len(BREACHES) > n3 and 'drive reset' in BREACHES[-1][1]
    print('memguard selftest (round 949): the drive\'s resets (stornvme 129) since %s read in this process %s, by PowerShell %s; a child in a watched job ended %s when the watcher\'s reader said one reset, the suite alive, the breach kept %s: %s' % (
        time.strftime('%Y-%m-%d %H:%M', time.localtime(t9)), c1, c2, 'after %.1f s' % e3 if e3 is not None else 'NOT', len(BREACHES) > n3, 'ok' if ok4 else 'WRONG'))
    ok = ok and ok2 and ok3 and ok4
    return 0 if ok else 1

if __name__ == '__main__' and '--selftest' in sys.argv: sys.exit(_selftest())
if __name__ != '__main__': cap_all()
