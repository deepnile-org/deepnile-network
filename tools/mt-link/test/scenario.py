# scenario.py: the link's scenario runner (docs\link-emulation-spec.md sections 4-10; plan 02's round 02.12, INV-1).
# It reads a scenario (JSON lines: a header, then events), starts netsim.py's homes, the fake DHT, STUN, a relay and the
# nodes, runs the events at their times on its own clock, keeps every node's log, and writes the timeline report with
# each rule checked (R0-R9; VOID when the tool itself was late). Every process it starts is in one Windows job object and
# ends with the run. The memory guard refuses a run under 8 GB free and stops one under 4 GB (the drive rule).
#   python scenario.py FILE --bin BIN [--old OLD] [--out DIR] [--end S] [--seed N] [--base P]
#   (--old, round 1002: the nodes marked "old": true run OLD, a pair across two versions; the relay is always BIN's)
#   python scenario.py FILE --check                  (parse and validate; nothing is started)
# Exit: 0 every rule PASS; 1 a rule FAIL; 2 refused (the file, the memory guard, the binary's selftest); 3 the tool's own
# failure, or no FAIL but a VOID.
import argparse, ctypes, json, math, os, re, socket, struct, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netsim   # (its KINDS, its checks of a home and a line, its timer)

NOW = time.perf_counter   # the system's performance counter (netsim stamps with the same clock)
IS_WIN = os.name == 'nt'
LIVE = {41799, 41850, 41460}   # the founder's live nodes' ports: never used
VERBS = ('start', 'kill', 'quit', 'freeze', 'resume', 'move', 'cut', 'heal', 'shape', 'probe', 'check')
RULES = {'up': 'R1', 'first': 'R2', 'back': 'R3', 'probe-back': 'R4', 'bye': 'R5', 'quiet': 'R6', 'wake': 'R7', 'kind': 'R8', 'noreset': 'R9'}
LIMIT_DEF = {'up': 10.0, 'back': 3.0, 'probe-back': 1.0, 'bye': 0.1, 'quiet': 0.7, 'wake': 15.0, 'kind': 20.0}
GB = 1 << 30

class FileFault(Exception):
    def __init__(s, line, why): Exception.__init__(s, why); s.line, s.why = line, why

# ======== the file (section 4)
EXPR = re.compile(r'\{([0-9i+\-*/%(). ]+)(?::([0-9a-z.<>=^+\- ]*))?\}')
def tmpl(v, i):
    if isinstance(v, str):
        def sub(m):
            val = eval(m.group(1), {'__builtins__': {}}, {'i': i})   # (only digits, i, '.', operators and brackets can reach here)
            return format(val, m.group(2)) if m.group(2) else str(val)
        return EXPR.sub(sub, v)
    if isinstance(v, list): return tmpl(v[i % len(v)], i) if v else v   # a list in a template takes its element [i % len]
    if isinstance(v, dict): return {k: tmpl(x, i) for k, x in v.items()}
    return v
def expand(obj, ln):
    if isinstance(obj, dict) and 'each' in obj:
        e = obj['each']
        if not (isinstance(e, list) and len(e) == 2 and all(isinstance(x, int) for x in e) and 0 <= e[0] <= e[1] and e[1] - e[0] < 20000):
            raise FileFault(ln, '"each" must be [lo, hi], integers, lo <= hi')
        try: return [{k: tmpl(v, i) for k, v in obj.items() if k != 'each'} for i in range(e[0], e[1] + 1)]
        except Exception as x: raise FileFault(ln, 'a template that does not evaluate: %s' % x)
    return [obj]
def names_of(v, ln, what):   # a check's "pairs" or "nodes": a list of names, one name, or {"each": [lo, hi], "name": FMT}
    if isinstance(v, str): return [v]
    if isinstance(v, dict) and 'each' in v: return [o.get('name') for o in expand(v, ln)]
    if isinstance(v, list) and all(isinstance(x, str) for x in v): return list(v)
    raise FileFault(ln, '%s: a name, a list of names or {"each": [lo, hi], "name": ...}' % what)
NAME_RE = re.compile(r'^[A-Za-z0-9_-]{1,16}$')

class Scen:
    pass

def load(path, end=None, base=None, seed=None):
    sc = Scen(); sc.path = path; rows = []
    try: text = open(path, encoding='utf-8').read()
    except OSError as e: raise FileFault(0, 'cannot read the file: %s' % e)
    for ln, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith('#'): continue
        try: o = json.loads(s)
        except ValueError as e: raise FileFault(ln, 'not JSON: %s' % e)
        if not isinstance(o, dict): raise FileFault(ln, 'a line must be a JSON object')
        rows.append((ln, o))
    if not rows: raise FileFault(0, 'empty')
    ln0, H = rows[0]
    if not isinstance(H.get('scenario'), str) or H.get('v') != 1: raise FileFault(ln0, 'line 1 must be the header: {"scenario": NAME, "v": 1, ...}')
    sc.name = H['scenario']; sc.why = H.get('why', ''); sc.dht = H.get('dht', 'fast'); sc.stun2 = bool(H.get('stun2', False)); sc.relay = bool(H.get('relay', False))
    if sc.dht not in ('fast', 'slow'): raise FileFault(ln0, 'dht must be fast or slow')
    sc.base = int(base if base is not None else H.get('base', 32000))
    # -- homes
    sc.homes = {}; order = []
    for h in H.get('homes', []):
        for o in expand(h, ln0):
            n = o.get('name')
            if not isinstance(n, str) or not n: raise FileFault(ln0, 'a home without a name')
            if n in sc.homes: raise FileFault(ln0, 'home %s twice' % n)
            Hn = 10 + len(order)
            if Hn > 255: raise FileFault(ln0, 'more than 246 homes (127.H.x.x, H 10-255)')
            spec = {k: v for k, v in o.items() if k != 'name'}; spec['h'] = Hn; spec['inside'] = sc.base + 100 + Hn
            if seed is not None: spec.setdefault('line', {}); spec['line'] = dict(spec['line'], seed=seed)
            try: full = netsim.home_spec(spec)
            except (ValueError, KeyError, TypeError) as e: raise FileFault(ln0, 'home %s: %s' % (n, e))
            sc.homes[n] = dict(spec=spec, full=full, H=Hn, nodes=[]); order.append(n)
    if not sc.homes: raise FileFault(ln0, 'no home')
    # -- nodes
    sc.nodes = {}
    for nd in H.get('nodes', []):
        for o in expand(nd, ln0):
            n = o.get('name')
            if not isinstance(n, str) or not NAME_RE.match(n): raise FileFault(ln0, 'a node name must be 1-16 letters, digits, - or _: %r' % n)
            if n in sc.nodes: raise FileFault(ln0, 'node %s twice' % n)
            hm = sc.homes.get(o.get('home'))
            if hm is None: raise FileFault(ln0, 'node %s: no home %r' % (n, o.get('home')))
            env = o.get('env', {})
            if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()): raise FileFault(ln0, 'node %s: env must map names to texts' % n)
            if len(hm['nodes']) >= 250: raise FileFault(ln0, 'home %s: more than 250 nodes' % o.get('home'))
            idx = len(sc.nodes)
            sc.nodes[n] = dict(name=n, home=o['home'], H=hm['H'], ip='127.%d.0.%d' % (hm['H'], 2 + len(hm['nodes'])), idx=idx, relay=bool(o.get('relay', sc.relay)),
                               fixed=bool(o.get('fixed_port', False)), env=env, sess=[], old=bool(o.get('old', False)))   # (round 1002: "old" runs --old's binary)
            hm['nodes'].append(n)
    if not sc.nodes: raise FileFault(ln0, 'no node')
    # -- pairs
    sc.pairs = {}
    for pr in H.get('pairs', []):
        for o in expand(pr, ln0):
            n = o.get('name')
            if not isinstance(n, str) or not NAME_RE.match(n): raise FileFault(ln0, 'a pair name (the session\'s) must be 1-16 letters, digits, - or _: %r' % n)
            if n in sc.pairs: raise FileFault(ln0, 'pair %s twice' % n)
            a, b = o.get('a'), o.get('b')
            if a not in sc.nodes or b not in sc.nodes or a == b: raise FileFault(ln0, 'pair %s: a and b must be two nodes of the file (%r, %r)' % (n, a, b))
            k = len(sc.pairs); sc.pairs[n] = dict(name=n, a=a, b=b, k=k)
            sc.nodes[a]['sess'].append((n, 'a', b)); sc.nodes[b]['sess'].append((n, 'b', a))
    for nd in sc.nodes.values():
        if not nd['sess']: raise FileFault(ln0, 'node %s is in no pair (mt-node with keys refuses to start without a partner)' % nd['name'])
        partners = [x[2] for x in nd['sess']]
        if len(set(partners)) != len(partners): raise FileFault(ln0, 'node %s has two pairs with one partner (one session a partner)' % nd['name'])
    # -- ports (4.1)
    B = sc.base
    sc.port = dict(netsim=B, dht=[B + 1, B + 2, B + 3], stun=B + 10, relay=B + 20, relay_ctl=B + 21, echo=B + 30)
    allp = [B, B + 1, B + 2, B + 3, B + 10, B + 20, B + 21, B + 30] + [B + 100 + h['H'] for h in sc.homes.values()]
    for nd in sc.nodes.values(): nd['udp'] = B + 1000 + nd['idx']; nd['ctl'] = B + 2000 + nd['idx']; allp += [nd['udp'], nd['ctl']]
    if len(sc.nodes) > 1000: raise FileFault(ln0, 'more than 1,000 nodes')
    for p in sc.pairs.values(): p['lp'] = B + 3000 + p['k']; allp.append(p['lp'])
    bad = [p for p in allp if not 30000 <= p <= 48999 or p in LIVE]
    if bad: raise FileFault(ln0, 'ports outside 30000-48999 or a live node\'s: %s (base %d)' % (sorted(set(bad))[:6], B))
    if len(set(allp)) != len(allp): raise FileFault(ln0, 'two uses of one port (base %d)' % B)
    sc.ports = (min(allp), max(allp))
    # -- events (4.2)
    ev = []
    for ln, o in rows[1:]:
        for k, x in enumerate(expand(o, ln)):
            try: t = float(x.get('t'))
            except (TypeError, ValueError): raise FileFault(ln, 'an event needs "t" in seconds')
            if not 0 <= t <= 7 * 86400 or math.isnan(t): raise FileFault(ln, 't out of range')
            if x.get('do') not in VERBS: raise FileFault(ln, 'unknown verb %r (one of %s)' % (x.get('do'), ', '.join(VERBS)))
            x['t'] = t; x['_ln'] = ln; ev.append((t, ln, k, x))
    ev.sort(key=lambda r: (r[0], r[1], r[2])); sc.events = [r[3] for r in ev]
    for i, e in enumerate(sc.events): e['_i'] = i + 1
    # the file's own order of states: what runs, what is frozen, the probes, each check's anchor
    running, frozen, probes, anchor = set(), set(), {}, None; sc.n_rules = 0
    def home_of(e, ln):
        if 'home' in e:
            if e['home'] not in sc.homes: raise FileFault(ln, 'no home %r' % e['home'])
            return e['home']
        if e.get('node') in sc.nodes: return sc.nodes[e['node']]['home']
        raise FileFault(ln, '%s needs "home" or "node"' % e['do'])
    for e in sc.events:
        v, ln = e['do'], e['_ln']; nd = e.get('node')
        if v in ('start', 'kill', 'quit', 'freeze', 'resume'):
            if nd not in sc.nodes: raise FileFault(ln, '%s: no node %r' % (v, nd))
            if v == 'start':
                if nd in running: raise FileFault(ln, 'start of %s: it runs already' % nd)
                running.add(nd); frozen.discard(nd)
            elif nd not in running: raise FileFault(ln, '%s of %s: it does not run' % (v, nd))
            elif v == 'quit' and nd in frozen: raise FileFault(ln, 'quit of %s: it is frozen (its control port cannot answer)' % nd)
            elif v == 'freeze':
                if nd in frozen: raise FileFault(ln, 'freeze of %s: frozen already' % nd)
                frozen.add(nd)
            elif v == 'resume':
                if nd not in frozen: raise FileFault(ln, 'resume of %s: it is not frozen' % nd)
                frozen.discard(nd)
            else: running.discard(nd); frozen.discard(nd)   # (a probe goes on: it reconnects when its side comes back)
        elif v in ('move', 'cut', 'heal'): e['home'] = home_of(e, ln)
        elif v == 'shape':
            e['home'] = home_of(e, ln)
            try: netsim.line_spec(e.get('line', {}), dict(netsim.LINE_DEF))
            except (ValueError, TypeError, AttributeError) as x: raise FileFault(ln, 'shape: %s' % x)
        elif v == 'probe':
            if e.get('pair') not in sc.pairs: raise FileFault(ln, 'probe: no pair %r' % e.get('pair'))
            p = sc.pairs[e['pair']]
            if p['a'] not in running or p['b'] not in running: raise FileFault(ln, 'probe of %s: both its nodes must run' % e['pair'])
            if e['pair'] in probes: raise FileFault(ln, 'probe of %s twice' % e['pair'])
            ems = e.get('every_ms', 20)
            if not isinstance(ems, (int, float)) or not 5 <= ems <= 1000: raise FileFault(ln, 'probe every_ms 5-1000')
            probes[e['pair']] = e['t']
        if v != 'check': anchor = e; continue
        # -- a check (section 7)
        r = e.get('rule')
        if r not in RULES: raise FileFault(ln, 'unknown rule %r (one of %s)' % (r, ', '.join(RULES)))
        sc.n_rules += 1; e['_anchor'] = anchor['_i'] if anchor else 0
        for k in ('within', 'median', 'stall_within', 'cause_s'):
            if k in e and (not isinstance(e[k], (int, float)) or not 0 < e[k] <= 86400): raise FileFault(ln, '%s must be a number of seconds above 0' % k)
        if r in ('up', 'first', 'back'):
            e['_pairs'] = names_of(e.get('pairs', e.get('pair')), ln, 'pairs') if ('pairs' in e or 'pair' in e) else None
            if not e['_pairs']: raise FileFault(ln, '%s needs "pairs"' % r)
            for pn in e['_pairs']:
                if pn not in sc.pairs: raise FileFault(ln, '%s: no pair %r' % (r, pn))
                p = sc.pairs[pn]
                if p['a'] not in running or p['b'] not in running: raise FileFault(ln, '%s of %s: both its nodes must run at the check' % (r, pn))
        elif r == 'probe-back':
            if e.get('pair') not in probes: raise FileFault(ln, 'probe-back of %r: no probe on that pair before it' % e.get('pair'))
        elif r in ('bye', 'quiet', 'wake'):
            want = {'bye': 'quit', 'quiet': 'freeze', 'wake': 'resume'}[r]
            if 'node' not in e:
                if not anchor or anchor['do'] != want: raise FileFault(ln, '%s: its anchor is not a %s; name "node"' % (r, want))
                e['node'] = anchor['node']
            if e['node'] not in sc.nodes: raise FileFault(ln, '%s: no node %r' % (r, e['node']))
        elif r in ('kind', 'noreset'):
            e['_nodes'] = names_of(e['nodes'], ln, 'nodes') if 'nodes' in e else list(sc.nodes)
            for n in e['_nodes']:
                if n not in sc.nodes: raise FileFault(ln, '%s: no node %r' % (r, n))
            if r == 'kind' and not sc.stun2: raise FileFault(ln, 'kind needs "stun2": true (a node tells its router\'s kind from two STUN servers)')
    last = sc.events[-1]['t'] if sc.events else 0.0
    sc.end = float(end if end is not None else H.get('end', last))
    if sc.end < last: raise FileFault(ln0, 'end (%.1f) before the last event (%.1f)' % (sc.end, last))
    if not any(e['do'] == 'start' for e in sc.events): raise FileFault(ln0, 'no node is ever started')
    return sc

def check_summary(sc):
    return 'CHECK ok: %s, %d homes, %d nodes, %d pairs, %d events, %d rules, ports %d-%d, end %.0f s' % (
        sc.name, len(sc.homes), len(sc.nodes), len(sc.pairs), len(sc.events), sc.n_rules, sc.ports[0], sc.ports[1], sc.end)

# ======== the machine (Windows: the job object, suspend, memory)
if IS_WIN:
    import ctypes.wintypes as wt
    k32 = ctypes.WinDLL('kernel32', use_last_error=True); ntdll = ctypes.WinDLL('ntdll'); psapi = ctypes.WinDLL('psapi')
    class _IO(ctypes.Structure): _fields_ = [(n, ctypes.c_ulonglong) for n in ('a', 'b', 'c', 'd', 'e', 'f')]
    class _BASIC(ctypes.Structure):
        _fields_ = [('PerProcessUserTimeLimit', ctypes.c_int64), ('PerJobUserTimeLimit', ctypes.c_int64), ('LimitFlags', wt.DWORD),
                    ('MinimumWorkingSetSize', ctypes.c_size_t), ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', wt.DWORD),
                    ('Affinity', ctypes.c_size_t), ('PriorityClass', wt.DWORD), ('SchedulingClass', wt.DWORD)]
    class _EXT(ctypes.Structure):
        _fields_ = [('Basic', _BASIC), ('Io', _IO), ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                    ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]
    class _MEM(ctypes.Structure):
        _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in ('TotalPhys', 'AvailPhys', 'TotalPageFile', 'AvailPageFile', 'TotalVirtual', 'AvailVirtual', 'AvailExtendedVirtual')]
    class _PMC(ctypes.Structure):
        _fields_ = [('cb', ctypes.c_ulong), ('PageFaultCount', ctypes.c_ulong)] + [(n, ctypes.c_size_t) for n in ('PeakWorkingSetSize', 'WorkingSetSize', 'QuotaPeakPagedPoolUsage', 'QuotaPagedPoolUsage', 'QuotaPeakNonPagedPoolUsage', 'QuotaNonPagedPoolUsage', 'PagefileUsage', 'PeakPagefileUsage')]
    k32.CreateJobObjectW.restype = wt.HANDLE; k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]; k32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]; k32.CloseHandle.argtypes = [wt.HANDLE]
    ntdll.NtResumeProcess.argtypes = [wt.HANDLE]; ntdll.NtSuspendProcess.argtypes = [wt.HANDLE]
    psapi.GetProcessMemoryInfo.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD]
    def new_job():   # every process in it ends when its last handle closes (EM-I1)
        j = k32.CreateJobObjectW(None, None)
        if not j: raise OSError('CreateJobObject failed: %d' % ctypes.get_last_error())
        info = _EXT(); info.Basic.LimitFlags = 0x2000   # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(j, 9, ctypes.byref(info), ctypes.sizeof(info)): raise OSError('SetInformationJobObject failed: %d' % ctypes.get_last_error())
        return j
    def free_bytes():
        m = _MEM(); m.dwLength = ctypes.sizeof(m); k32.GlobalMemoryStatusEx(ctypes.byref(m)); return m.AvailPhys
    def proc_bytes(p):
        c = _PMC(); c.cb = ctypes.sizeof(c)
        if not psapi.GetProcessMemoryInfo(int(p._handle), ctypes.byref(c), c.cb): return 0
        return max(c.WorkingSetSize, c.PagefileUsage)
else:
    def new_job(): return None
    def free_bytes():
        try:
            for l in open('/proc/meminfo'):
                if l.startswith('MemAvailable:'): return int(l.split()[1]) * 1024
        except OSError: pass
        return 64 * GB
    def proc_bytes(p): return 0

class Proc:
    def __init__(s, name, kind, start_no=0): s.name, s.kind, s.start_no = name, kind, start_no; s.p = None; s.t_start = None; s.ended_by = None; s.t_end = None; s.code = None; s.reader = None

class Run:
    def __init__(R, sc, binp, out):
        R.sc, R.bin, R.out = sc, binp, out
        R.lock = threading.Lock(); R.lines = []; R.events = []; R.exits = []; R.procs = []; R.nodes = {}; R.probes = {}
        R.stop = threading.Event(); R.stop_why = ''; R.tool_fail = ''; R.T0 = None; R.job = None
        R.ns_lag = {}; R.run_lag = {}; R.ns_offset = 0.0; R.ns_ready = threading.Event(); R.ns_refused = ''; R.keys = {}
        R.first_node_t = None; R.mem_checked = False; R.old = ''; R.old_version = ''
    def t(R): return NOW() - R.T0 if R.T0 is not None else 0.0
    # -- processes
    def spawn(R, pr, cmd, env=None, cwd=None, logname=None, capture=False):
        flags = 0x4 if IS_WIN else 0   # CREATE_SUSPENDED: put in the job before it runs a single instruction
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, cwd=cwd or R.out, creationflags=flags)
        if IS_WIN:
            if not k32.AssignProcessToJobObject(R.job, int(p._handle)):
                p.kill(); raise OSError('a process would not join the job (%d)' % ctypes.get_last_error())
            ntdll.NtResumeProcess(int(p._handle))
        if capture: return p
        pr.p = p; pr.t_start = R.t(); R.procs.append(pr)
        pr.reader = threading.Thread(target=R.read, args=(pr, logname), daemon=True); pr.reader.start()
        return p
    def read(R, pr, logname):
        f = open(os.path.join(R.out, logname), 'w', encoding='utf-8', errors='replace') if logname else None
        for raw in iter(pr.p.stdout.readline, b''):
            t = R.t(); line = raw.decode('utf-8', 'replace').rstrip('\r\n')
            if f: f.write('%.4f %s\n' % (t, line)); f.flush()
            if pr.kind == 'node': R.note_line(pr, t, line)
            elif pr.kind == 'netsim':
                if line.startswith('NETSIM ready'): R.ns_ready.set()
                elif line.startswith('NETSIM refused'): R.ns_refused = line; R.ns_ready.set()
        if f: f.close()
    LRE = re.compile(r'^\d\d:\d\d:\d\d (START|UP|QUIET|BACK|DOWN|RESET|BYE|STALL|NAT|QUIT)\b:?\s*(.*)$')
    def note_line(R, pr, t, line):
        m = R.LRE.match(line)
        if not m: return
        kind, rest = m.group(1), m.group(2); sess = ''
        if kind in ('UP', 'QUIET', 'BACK', 'DOWN', 'RESET', 'BYE'): sess = rest.split()[0].rstrip(':') if rest.split() else ''
        if kind == 'NAT': rest = 'hard' if '(hard)' in rest else 'easy' if '(easy)' in rest else rest
        with R.lock: R.lines.append(dict(t=round(t, 4), node=pr.name, start=pr.start_no, kind=kind, session=sess, text=rest[:200]))
    def ctl(R, port, line, timeout=2.0):
        try:
            c = socket.create_connection(('127.0.0.1', port), timeout=timeout); c.sendall((line + '\n').encode()); r = b''
            while True:
                d = c.recv(65536)
                if not d: break
                r += d
                if line.startswith('{') and r.endswith(b'\n'): break
            c.close(); return r.decode('utf-8', 'replace')
        except OSError: return ''
    def ns(R, q):
        a = R.ctl(R.sc.port['netsim'], json.dumps(q), 5.0)
        try: return json.loads(a)
        except ValueError: return {'ok': False, 'why': 'no answer from netsim'}
    def env_node(R, nd):
        e = dict(os.environ)
        for k in ('MTL_FIXED_PORT', 'MTL_NATBOX', 'MTL_TEST_PUBLIC', 'MTL_FW6', 'MTL_TEST_V6'): e.pop(k, None)
        e['MTL_NATBOX'] = '127.0.0.1:%d' % (R.sc.base + 100 + nd['H']); e['MTL_NO_V6'] = '1'   # EM-I6: no socket outside loopback
        if nd['fixed']: e['MTL_FIXED_PORT'] = '1'
        e.update(nd['env']); return e
    def start_node(R, name):
        sc = R.sc; nd = sc.nodes[name]; P = sc.port
        k = 1 + sum(1 for x in R.procs if x.kind == 'node' and x.name == name)
        cmd = [R.old if nd.get('old') else R.bin, '--udp', str(nd['udp']), '--ctl', '127.0.0.1:%d' % nd['ctl'], '--stun', '127.0.0.1:%d' % P['stun']]   # (round 1002: an "old" node, --old's)
        if sc.stun2: cmd += ['--stun2', '127.0.0.2:%d' % P['stun']]
        cmd += ['--dht-boot', '127.0.0.1:%d' % P['dht'][0]]
        if nd['relay']: cmd += ['--relay', '127.0.0.1:%d' % P['relay']]
        cmd += ['--bind', nd['ip'], '--keys', os.path.join(R.out, 'keys', name), '--peers', os.path.join(R.out, 'keys', name + '.peers'), '--dht6-boot', 'off', '--stun6', 'none']
        for pn, side, partner in nd['sess']:
            lp = sc.pairs[pn]['lp']
            cmd += ['--seek', '%s %s %s %s' % (pn, name, partner, ('map 127.0.0.1:%d=%d' % (lp, P['echo'])) if side == 'a' else ('allow %d' % P['echo']))]
        pr = Proc(name, 'node', k); R.spawn(pr, cmd, env=R.env_node(nd), logname=os.path.join('nodes', '%s-%d.log' % (name, k))); R.nodes[name] = pr
        if R.first_node_t is None: R.first_node_t = NOW()
        return pr
    def make_keys(R):
        os.makedirs(os.path.join(R.out, 'keys'), exist_ok=True)
        for name in list(R.sc.nodes) + (['relay'] if any(n['relay'] for n in R.sc.nodes.values()) else []):
            f = os.path.join(R.out, 'keys', name)
            p = R.spawn(None, [R.bin, '--make-keys', f], capture=True); o = p.communicate(timeout=30)[0].decode('utf-8', 'replace')
            m = re.search(r'public key ([0-9a-f]{64})', o)
            if not m: raise OSError('--make-keys %s: %s' % (name, o.strip()[:200]))
            R.keys[name] = m.group(1)
        for name, nd in R.sc.nodes.items():
            with open(os.path.join(R.out, 'keys', name + '.peers'), 'w') as f:
                for _, _, partner in nd['sess']: f.write('%s %s\n' % (partner, R.keys[partner]))
    # -- the echo server and the probes (4.2's probe)
    def echo_server(R):
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', R.sc.port['echo'])); srv.listen(64)
        def run():
            while not R.stop.is_set():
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
        threading.Thread(target=run, daemon=True).start(); R.echo_srv = srv
    def start_probe(R, pair, every_ms):
        pb = dict(pair=pair, every=every_ms / 1000.0, rec=[], sent=0, conns=0); R.probes[pair] = pb; port = R.sc.pairs[pair]['lp']
        def run():
            seq = 0
            while not R.stop.is_set():
                try: c = socket.create_connection(('127.0.0.1', port), timeout=1.0)
                except OSError: time.sleep(0.2); continue
                pb['conns'] += 1; c.settimeout(None); alive = [True]
                def rd():
                    buf = b''
                    while True:
                        try: d = c.recv(65536)
                        except OSError: break
                        if not d: break
                        buf += d
                        while len(buf) >= 16:
                            q, ts = struct.unpack('!Qd', buf[:16]); buf = buf[16:]
                            with R.lock: pb['rec'].append((q, ts, R.t()))
                    alive[0] = False
                th = threading.Thread(target=rd, daemon=True); th.start()
                nxt = NOW()
                while alive[0] and not R.stop.is_set():
                    seq += 1
                    try: c.sendall(struct.pack('!Qd', seq, R.t())); pb['sent'] += 1
                    except OSError: break
                    nxt += pb['every']; time.sleep(max(0.0, nxt - NOW()))
                try: c.close()
                except OSError: pass
                time.sleep(0.1)
        threading.Thread(target=run, daemon=True).start()
    # -- the watchers (5.2)
    def watch(R):
        t_ns = t_mem = 0.0
        while not R.stop.is_set():
            tn = NOW()
            if tn - t_ns >= 2.0:
                t_ns = tn; b0 = NOW(); st = R.ns({'cmd': 'stats'}); b1 = NOW()
                if st.get('ok'):
                    with R.lock:
                        for sec, mx, p99, n in st.get('lag', []): R.ns_lag[sec] = max(R.ns_lag.get(sec, 0.0), mx)
                        for sec, mx in st.get('tick', []): R.ns_lag[sec] = max(R.ns_lag.get(sec, 0.0), mx)
            if tn - t_mem >= 5.0:
                t_mem = tn; fb = free_bytes()
                if fb < 4 * GB: R.stop_why = 'STOPPED by the memory guard: %.1f GB free (4 GB at least while it runs)' % (fb / GB); R.stop.set(); break
            if not R.mem_checked and R.first_node_t and tn - R.first_node_t >= 1.0:
                R.mem_checked = True; first = next((x for x in R.procs if x.kind == 'node'), None)
                if first and first.p:
                    one = proc_bytes(first.p); need = len(R.sc.nodes) * one * 1.5 + 0.3 * GB; fb = free_bytes()
                    with R.lock: R.mem_note = 'one node %.1f MB; %d nodes x 1.5 + 0.3 GB = %.2f GB; %.1f GB free' % (one / 2 ** 20, len(R.sc.nodes), need / GB, fb / GB)
                    if fb - need < 6 * GB: R.stop_why = 'STOPPED by the memory guard: %s would leave under 6 GB free' % R.mem_note; R.stop.set(); break
            for pr in list(R.procs):
                if pr.p is not None and pr.code is None and pr.p.poll() is not None:
                    pr.code = pr.p.returncode; pr.t_end = R.t()
                    if pr.kind == 'netsim' and not R.stop.is_set(): R.tool_fail = 'netsim ended at %.1f s (exit %s)' % (pr.t_end, pr.code); R.stop.set()
                    elif pr.kind == 'node' and pr.ended_by is None:
                        with R.lock: R.exits.append(dict(t=round(pr.t_end, 3), node=pr.name, start=pr.start_no, code=pr.code))
            R.stop.wait(0.25)
    def ticker(R):   # the runner's own lateness (a 10 ms sleep's oversleep), by the second of the run
        while not R.stop.is_set():
            t0 = NOW(); time.sleep(0.010); t1 = NOW(); late = max(0.0, (t1 - t0 - 0.010) * 1000.0); sec = int(t1)
            if late > R.run_lag.get(sec, 0.0): R.run_lag[sec] = late
    # -- the events (4.2)
    def do(R, e):
        v = e['do']; sc = R.sc; rec = dict(i=e['_i'], plan=e['t'], do=v)
        for k in ('node', 'home', 'pair', 'rule', 'line', 'every_ms'):
            if k in e: rec[k] = e[k]
        t = R.t(); rec['t'] = round(t, 4); why = ''
        if v == 'start': R.start_node(e['node'])
        elif v == 'kill':
            pr = R.nodes[e['node']]; pr.ended_by = 'kill'
            try: pr.p.kill()
            except Exception: pass
        elif v == 'quit':
            pr = R.nodes[e['node']]; pr.ended_by = 'quit'; a = R.ctl(sc.nodes[e['node']]['ctl'], 'quit')
            if 'OK' not in a: why = 'its control port did not answer OK (%r)' % a[:60]
        elif v in ('freeze', 'resume'):
            pr = R.nodes[e['node']]
            if IS_WIN: (ntdll.NtSuspendProcess if v == 'freeze' else ntdll.NtResumeProcess)(int(pr.p._handle))
            else:
                import signal; os.kill(pr.p.pid, signal.SIGSTOP if v == 'freeze' else signal.SIGCONT)
        elif v in ('move', 'cut', 'heal', 'shape'):
            q = {'cmd': v, 'h': sc.homes[e['home']]['H']}
            if v == 'shape': q['line'] = e.get('line', {})
            a = R.ns(q)
            if not a.get('ok'): why = 'netsim: %s' % a.get('why')
            if a.get('pub'): rec['pub'] = a['pub']
        elif v == 'probe': R.start_probe(e['pair'], e.get('every_ms', 20))
        if why: rec['why'] = why
        with R.lock: R.events.append(rec)
        return rec
    def go(R):
        sc = R.sc; os.makedirs(os.path.join(R.out, 'nodes'), exist_ok=True)
        R.job = new_job()
        homes = [h['spec'] for h in sc.homes.values()]
        json.dump(homes, open(os.path.join(R.out, 'homes.json'), 'w'), indent=1)
        R.T0 = NOW()   # (the setup's own times are before 0)
        ns = Proc('netsim', 'netsim'); R.spawn(ns, [sys.executable, '-u', os.path.join(HERE, 'netsim.py'), '--homes', os.path.join(R.out, 'homes.json'), '--ctl', str(sc.port['netsim']), '--log', os.path.join(R.out, 'netsim.log')], logname='netsim.out')
        if not R.ns_ready.wait(30) or R.ns_refused: R.tool_fail = 'netsim did not start: %s' % (R.ns_refused or 'no "ready" within 30 s'); return
        b0 = NOW(); st = R.ns({'cmd': 'stats'}); b1 = NOW()
        if st.get('ok'): R.ns_offset = st['now'] - (b0 + b1) / 2.0
        if abs(R.ns_offset) > 0.05: R.ns_note = 'netsim\'s clock differs from the runner\'s by %.3f s: its seconds are moved by it' % R.ns_offset
        dht = Proc('dht', 'dht'); R.spawn(dht, [sys.executable, '-u', os.path.join(HERE, 'fake_dht_slow.py' if sc.dht == 'slow' else 'fake_dht.py')] + ([str(sc.port['dht'][0])] if sc.dht == 'slow' else [','.join(str(x) for x in sc.port['dht'])]), logname='dht.out')
        s1 = Proc('stun1', 'stun'); R.spawn(s1, [sys.executable, '-u', os.path.join(HERE, 'stun_fake.py'), str(sc.port['stun']), '127.0.0.1'], logname='stun1.out')
        if sc.stun2: s2 = Proc('stun2', 'stun'); R.spawn(s2, [sys.executable, '-u', os.path.join(HERE, 'stun_fake.py'), str(sc.port['stun']), '127.0.0.2'], logname='stun2.out')
        R.make_keys()
        if 'relay' in R.keys:
            e = dict(os.environ); e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1'}); e.pop('MTL_NATBOX', None)
            rl = Proc('relay', 'relay'); R.spawn(rl, [R.bin, '--udp', str(sc.port['relay']), '--ctl', '127.0.0.1:%d' % sc.port['relay_ctl'], '--keys', os.path.join(R.out, 'keys', 'relay'),
                                                      '--relay-serve', '--stun', 'none', '--dht-boot', 'off', '--bind', '127.0.0.1', '--dht6-boot', 'off', '--stun6', 'none'], env=e, logname='relay.out')
        R.echo_server(); time.sleep(0.7)
        threading.Thread(target=R.watch, daemon=True).start(); threading.Thread(target=R.ticker, daemon=True).start()
        R.T0 = NOW(); R.t_wall = time.strftime('%d %b %Y %H:%M:%S')   # the run's 0
        for e in sc.events:
            while not R.stop.is_set():
                d = e['t'] - R.t()
                if d <= 0: break
                time.sleep(min(d, 0.05))
            if R.stop.is_set(): break
            if e['do'] == 'check':
                with R.lock: R.events.append(dict(i=e['_i'], plan=e['t'], t=round(R.t(), 4), do='check', rule=e['rule']))
                continue
            try: R.do(e)
            except Exception as x: R.tool_fail = 'event %d (%s) could not be done: %s' % (e['_i'], e['do'], x); R.stop.set(); break
        while not R.stop.is_set() and R.t() < sc.end: time.sleep(0.05)
    def end_all(R):
        R.t_end = R.t(); R.stop.set()
        for pr in R.procs:
            if pr.kind == 'node' and pr.ended_by is None and pr.code is None: pr.ended_by = 'end'
        if IS_WIN and R.job: k32.TerminateJobObject(R.job, 1)
        for pr in R.procs:
            try: pr.p.kill()
            except Exception: pass
        for pr in R.procs:
            if pr.reader: pr.reader.join(5)
        if IS_WIN and R.job: k32.CloseHandle(R.job); R.job = None
        try: R.echo_srv.close()
        except Exception: pass

# ======== the rules (section 7)
class Eval:
    def __init__(E, R):
        E.R = R; E.sc = R.sc; E.ev = {e['i']: e for e in R.events}
        E.inc = {}   # node -> [(t_start, t_end, start_no)]: when each of its processes was alive
        for e in sorted(R.events, key=lambda x: x['t']):
            n = e.get('node')
            if e['do'] == 'start': E.inc.setdefault(n, []).append([e['t'], float('inf'), len(E.inc.get(n, [])) + 1])
            elif e['do'] in ('kill', 'quit') and E.inc.get(n): E.inc[n][-1][1] = e['t']
        for x in R.exits:
            for iv in E.inc.get(x['node'], []):
                if iv[2] == x['start'] and x['t'] < iv[1]: iv[1] = x['t']
        E.sl = {}   # (node, session) -> [(t, kind, start_no, text)]
        E.byn = {}  # node -> [line dicts]
        for l in sorted(R.lines, key=lambda x: x['t']):
            E.byn.setdefault(l['node'], []).append(l)
            if l['session']: E.sl.setdefault((l['node'], l['session']), []).append((l['t'], l['kind'], l['start'], l['text']))
        E.t_end = R.t_end
    def alive(E, n, t):
        for a, b, k in E.inc.get(n, []):
            if a <= t < b: return k
        return None
    def state(E, n, s, t):
        k = E.alive(n, t)
        if k is None: return 'dead'
        st = 'none'
        for lt, kind, sn, _ in E.sl.get((n, s), []):
            if lt > t: break
            if sn != k: continue
            st = 'up' if kind in ('UP', 'BACK') else 'quiet' if kind == 'QUIET' else 'down'
        return st
    def last_start(E, n, t):
        ss = [a for a, b, k in E.inc.get(n, []) if a <= t + 1e-9]
        return ss[-1] if ss else None
    def both_up(E, p, ref, W):   # the first time in [ref, ref + W] at which both sides' state is up
        a, b = p['a'], p['b']; cand = [ref] + sorted(lt for n in (a, b) for lt, _, _, _ in E.sl.get((n, p['name']), []) if ref < lt <= ref + W)
        for tau in cand:
            if E.state(a, p['name'], tau) == 'up' and E.state(b, p['name'], tau) == 'up': return tau
        return None
    def lag_in(E, t0, t1):   # the tool's lateness (ms) in the seconds of [t0, t1] of the run: netsim's and the runner's
        R = E.R; s0, s1 = int(R.T0 + t0 + R.ns_offset), int(R.T0 + t1 + R.ns_offset) + 1
        ns = max([v for k, v in R.ns_lag.items() if s0 <= k <= s1] or [0.0])
        r0, r1 = int(R.T0 + t0), int(R.T0 + t1) + 1
        rn = max([v for k, v in R.run_lag.items() if r0 <= k <= r1] or [0.0])
        return ns, rn
    def void(E, ref, upto, limit):
        ns, rn = E.lag_in(ref, upto); margin = max(10.0, limit * 1000.0 / 4.0)
        if ns > margin: return 'VOID: netsim was late by %.0f ms in the rule\'s window; its margin is %.0f ms' % (ns, margin)
        if rn > margin: return 'VOID: the runner was late by %.0f ms in the rule\'s window; its margin is %.0f ms' % (rn, margin)
        return ''
    def run(E):
        out = []
        for e in E.sc.events:
            if e['do'] != 'check': continue
            rec = next((x for x in E.R.events if x['i'] == e['_i']), None)
            if rec is None: out.append(dict(n=e['_i'], rule=RULES[e['rule']] + ' ' + e['rule'], verdict='VOID', words='VOID: the run ended before this check (%s)' % (E.R.stop_why or E.R.tool_fail or 'stopped'))); continue
            anc = E.ev.get(e['_anchor']); ref = anc['t'] if anc else 0.0
            out.append(getattr(E, 'r_' + e['rule'].replace('-', '_'))(e, rec['t'], ref))
        out.insert(0, E.r0())
        return out
    def fmt(E, n, rid, verdict, words, measured=None, limit=None, ref=None, items=None):
        return dict(n=n, rule=rid, verdict=verdict, words=words, measured=measured, limit=limit, ref=ref, items=items or [])
    def agg(E, e, rid, ref, limit, items):   # a rule over several pairs: FAIL if one failed, VOID if none failed but one is void
        fails = [x for x in items if x['v'] == 'FAIL']; voids = [x for x in items if x['v'] == 'VOID']
        v = 'FAIL' if fails else 'VOID' if voids else 'PASS'
        ms = [x['m'] for x in items if x.get('m') is not None]
        words = '; '.join(x['w'] for x in (fails or voids)[:5]) + (' (and %d more)' % (len(fails or voids) - 5) if len(fails or voids) > 5 else '') if v != 'PASS' else \
            '%d of %d within %.2f s (the most %.2f s)' % (len(items), len(items), limit, max(ms) if ms else 0)
        return E.fmt(e['_i'], rid, v, words, max(ms) if ms else None, limit, ref, items)
    # R0: the processes
    def r0(E):
        bad = []
        for x in E.R.exits: bad.append('R0 %s: its process ended by itself at %.1f s (exit %s)' % (x['node'], x['t'], x['code']))
        for n, ivs in E.inc.items():
            for a, b, k in ivs:
                if min(b, E.t_end) - a < 5.0: continue   # (killed, or the run ended, within 5 s: its START may not have come)
                if not any(l['kind'] == 'START' and l['start'] == k and a <= l['t'] <= a + 5.0 for l in E.byn.get(n, [])):
                    bad.append('R0 %s: no START line within 5 s of its start at %.1f s (nothing seen)' % (n, a))
        return E.fmt(0, 'R0 processes', 'FAIL' if bad else 'PASS', '; '.join(bad[:6]) if bad else 'every process lived as the file says')
    def pair_up(E, e, rid, ref_check, limit, restart):
        items = []
        for pn in e['_pairs']:
            p = E.sc.pairs[pn]; sa, sb = E.last_start(p['a'], ref_check), E.last_start(p['b'], ref_check)
            if sa is None or sb is None: items.append(dict(pair=pn, v='FAIL', w='%s %s: a node never started before this check' % (rid, pn))); continue
            ref = max(sa, sb); who = p['a'] if sa >= sb else p['b']
            if restart and len([1 for a, b, k in E.inc.get(who, []) if a < ref]) == 0:
                items.append(dict(pair=pn, v='FAIL', w='%s %s: no restart before this check' % (rid, pn))); continue
            tau = E.both_up(p, ref, limit)
            if tau is not None:
                vw = E.void(ref, tau + 0.5, limit)
                items.append(dict(pair=pn, v='VOID' if vw else 'PASS', m=round(tau - ref, 3), w=vw, ref=ref)); continue
            later = E.both_up(p, ref, max(0.0, E.t_end - ref))
            missing = [n for n in (p['a'], p['b']) if not any(ref <= lt <= ref + limit and kind in ('UP', 'BACK') for lt, kind, _, _ in E.sl.get((n, pn), []))]
            if later is not None: w = '%s %s: up on both sides only after %.2f s (rule %.2f s)' % (rid, pn, later - ref, limit)
            elif missing: w = '%s %s: no UP line from %s for %s within %.1f s of %s (nothing seen)' % (rid, pn, ' and '.join(missing), pn, limit, ("%s's restart" % who) if restart else "the pair's start")
            else: w = '%s %s: not up on both sides within %.1f s (%s: %s, %s: %s)' % (rid, pn, limit, p['a'], E.state(p['a'], pn, ref + limit), p['b'], E.state(p['b'], pn, ref + limit))
            vw = E.void(ref, ref + limit, limit)
            items.append(dict(pair=pn, v='VOID' if vw else 'FAIL', m=None, w=vw or w, ref=ref))
        return items
    def r_up(E, e, tc, ref):
        lim = float(e.get('within', LIMIT_DEF['up'])); return E.agg(e, 'R1 up', ref, lim, E.pair_up(e, 'R1', tc, lim, False))
    def r_back(E, e, tc, ref):
        lim = float(e.get('within', LIMIT_DEF['back'])); return E.agg(e, 'R3 back', ref, lim, E.pair_up(e, 'R3', tc, lim, True))
    def r_first(E, e, tc, ref):
        lim = float(e.get('median', 0.5)); easy_only = e.get('easy_only', True)
        prs = [pn for pn in e['_pairs'] if not easy_only or all(E.sc.homes[E.sc.nodes[E.sc.pairs[pn][s]]['home']]['full']['map'] == 'eim' for s in ('a', 'b'))]
        if not prs: return E.fmt(e['_i'], 'R2 first', 'FAIL', 'R2: no pair to measure (no pair whose two homes are easy)', None, lim, ref)
        sub = dict(e, _pairs=prs); items = E.pair_up(sub, 'R2', tc, 10.0, False)
        vals = sorted((x['m'] if x.get('m') is not None and x['v'] != 'VOID' else float('inf')) for x in items if x['v'] != 'VOID')
        if not vals: return E.fmt(e['_i'], 'R2 first', 'VOID', 'R2: every pair void (the tool late)', None, lim, ref, items)
        med = vals[(len(vals) - 1) // 2] if len(vals) % 2 else (vals[len(vals) // 2 - 1] + vals[len(vals) // 2]) / 2.0
        ok = med <= lim
        return E.fmt(e['_i'], 'R2 first', 'PASS' if ok else 'FAIL', 'R2: the median first contact %s over %d easy pairs (rule %.2f s)' % ('%.3f s' % med if med != float('inf') else 'never (most pairs never up)', len(vals), lim), None if med == float('inf') else round(med, 3), lim, ref, items)
    def r_probe_back(E, e, tc, ref):
        lim = float(e.get('within', LIMIT_DEF['probe-back'])); pn = e['pair']; pb = E.R.probes.get(pn)
        if pb is None: return E.fmt(e['_i'], 'R4 probe-back', 'FAIL', 'R4 %s: no probe on the pair' % pn, None, lim, ref)
        after = [r for r in pb['rec'] if r[1] >= ref]
        if not after:
            vw = E.void(ref, ref + lim, lim)
            return E.fmt(e['_i'], 'R4 probe-back', 'VOID' if vw else 'FAIL', vw or 'R4 %s: no probe echo after the anchor at %.2f s (nothing seen after it; %d sent, %d connections)' % (pn, ref, pb['sent'], pb['conns']), None, lim, ref)
        back = min(r[2] for r in after) - ref; vw = E.void(ref, ref + min(back, lim) + 0.5, lim)
        if vw: return E.fmt(e['_i'], 'R4 probe-back', 'VOID', vw, round(back, 3), lim, ref)
        return E.fmt(e['_i'], 'R4 probe-back', 'PASS' if back <= lim else 'FAIL', 'R4 %s: back %.3f s after the anchor (rule %.2f s)' % (pn, back, lim), round(back, 3), lim, ref)
    def partner_line(E, e, tc, ref, kind, rid, limit, look):
        n = e['node']; items = []
        for pn, side, partner in E.sc.nodes[n]['sess']:
            hits = [lt for lt, k, _, _ in E.sl.get((partner, pn), []) if k == kind and lt >= ref]
            if not hits or hits[0] - ref > look:
                vw = E.void(ref, ref + limit, limit)
                items.append(dict(pair=pn, v='VOID' if vw else 'FAIL', m=None, w=vw or '%s %s: %s wrote no %s line within %.0f s of %s\'s %s (nothing seen)' % (rid, pn, partner, kind, look, n, e['do_'] if 'do_' in e else 'anchor')))
                continue
            d = hits[0] - ref; vw = E.void(ref, ref + min(d, limit) + 0.5, limit)
            items.append(dict(pair=pn, v='VOID' if vw else ('PASS' if d <= limit else 'FAIL'), m=round(d, 3), w=vw or ('' if d <= limit else '%s %s: %s\'s %s after %.3f s (rule %.2f s)' % (rid, pn, partner, kind, d, limit))))
        return items
    def r_bye(E, e, tc, ref):
        lim = float(e.get('within', LIMIT_DEF['bye'])); return E.agg(e, 'R5 bye', ref, lim, E.partner_line(dict(e, do_='quit'), tc, ref, 'BYE', 'R5', lim, 5.0))
    def r_quiet(E, e, tc, ref):
        lim = float(e.get('within', LIMIT_DEF['quiet'])); return E.agg(e, 'R6 quiet', ref, lim, E.partner_line(dict(e, do_='freeze'), tc, ref, 'QUIET', 'R6', lim, 10.0))
    def r_wake(E, e, tc, ref):
        lim = float(e.get('within', LIMIT_DEF['wake'])); sw = float(e.get('stall_within', 5.0)); n = e['node']; items = []
        if not any(l['kind'] == 'STALL' and ref <= l['t'] <= ref + sw for l in E.byn.get(n, [])):
            items.append(dict(pair='-', v='FAIL', m=None, w='R7 %s: no STALL line within %.0f s of its resume (nothing seen)' % (n, sw)))
        for pn, side, partner in E.sc.nodes[n]['sess']:
            p = E.sc.pairs[pn]; tau = E.both_up(p, ref, lim)
            if tau is None:
                vw = E.void(ref, ref + lim, lim)
                items.append(dict(pair=pn, v='VOID' if vw else 'FAIL', m=None, w=vw or 'R7 %s: not up on both sides within %.0f s of %s\'s resume (%s: %s, %s: %s)' % (pn, lim, n, p['a'], E.state(p['a'], pn, ref + lim), p['b'], E.state(p['b'], pn, ref + lim))))
            else: items.append(dict(pair=pn, v='PASS', m=round(tau - ref, 3), w=''))
        return E.agg(e, 'R7 wake', ref, lim, items)
    def r_kind(E, e, tc, ref):
        lim = float(e.get('within', LIMIT_DEF['kind'])); items = []
        for n in e['_nodes']:
            want = 'easy' if E.sc.homes[E.sc.nodes[n]['home']]['full']['map'] == 'eim' else 'hard'
            for a, b, k in E.inc.get(n, []):
                nat = [l for l in E.byn.get(n, []) if l['kind'] == 'NAT' and l['start'] == k and a <= l['t'] <= a + lim]
                if not nat:
                    if min(b, E.t_end) - a < lim: continue   # (it did not live long enough to tell)
                    items.append(dict(pair=n, v='FAIL', m=None, w='R8 %s: no NAT line within %.0f s of its start at %.1f s (nothing seen: is --stun2 on?)' % (n, lim, a))); continue
                said = nat[0]['text']
                items.append(dict(pair=n, v='PASS' if said == want else 'FAIL', m=round(nat[0]['t'] - a, 3), w='' if said == want else 'R8 %s: said %s, its home maps %s (%s)' % (n, said, E.sc.homes[E.sc.nodes[n]['home']]['full']['map'], want)))
        if not items: return E.fmt(e['_i'], 'R8 kind', 'FAIL', 'R8: no node lived %.0f s to tell its kind (nothing seen)' % lim, None, lim, ref)
        return E.agg(e, 'R8 kind', ref, lim, items)
    SILENT = ('kill', 'freeze', 'cut', 'move', 'shape')   # a cause through silence: the partner's DOWN comes 60 s later (cause_s, 70)
    PROMPT = ('start', 'resume', 'quit', 'heal')          # a cause at once: a restart's, a wake's, a goodbye's reset follows within prompt_s (10)
    def r_noreset(E, e, tc, ref):
        cs = float(e.get('cause_s', 70.0)); ps = float(e.get('prompt_s', 10.0)); items = []
        for n in e['_nodes']:
            ls = E.byn.get(n, [])
            if not ls: items.append(dict(pair=n, v='FAIL', m=None, w='R9 %s: no line at all from it (nothing seen: did it start?)' % n)); continue
            for l in ls:
                if l['kind'] != 'RESET': continue
                t = l['t']; pn = l['session']; partner = next((x[2] for x in E.sc.nodes[n]['sess'] if x[0] == pn), None)
                who = {n, partner} if partner else {n}; homes = {E.sc.nodes[x]['home'] for x in who if x}
                def near(x): return t - (cs if x['do'] in E.SILENT else ps) <= x['t'] <= t
                cause = [x for x in E.R.events if near(x) and ((x['do'] in ('start', 'kill', 'quit', 'freeze', 'resume') and x.get('node') in who) or (x['do'] in ('move', 'cut', 'heal', 'shape') and x.get('home') in homes))]
                cause += [x for x in ls if x['kind'] == 'STALL' and t - ps <= x['t'] <= t]
                if not cause: items.append(dict(pair=n, v='FAIL', m=None, w='R9 %s: RESET of %s at %.1f s (%r) with no cause before it (a silence in the %.0f s before, a start, resume, quit, heal or STALL in the %.0f s before)' % (n, pn, t, l['text'][:80], cs, ps)))
            if not any(x.get('pair') == n for x in items): items.append(dict(pair=n, v='PASS', m=None, w=''))
        fails = [x for x in items if x['v'] == 'FAIL']
        return E.fmt(e['_i'], 'R9 noreset', 'FAIL' if fails else 'PASS', '; '.join(x['w'] for x in fails[:5]) if fails else 'every RESET of %d nodes had its cause' % len(e['_nodes']), None, cs, ref, items)

# ======== the report (section 6)
def report(R, rules, out):
    sc = R.sc; ver = getattr(R, 'version', '?')
    lag_ns = max(R.ns_lag.values() or [0.0]); lag_run = max(R.run_lag.values() or [0.0])
    js = dict(scenario=sc.name, why=sc.why, bin=R.bin, version=ver, old_bin=getattr(R, 'old', ''), old_version=getattr(R, 'old_version', ''), started=getattr(R, 't_wall', ''), end=getattr(R, 't_end', None), stopped=R.stop_why, tool_fail=R.tool_fail,
              memory=getattr(R, 'mem_note', ''), homes={n: dict(H=h['H'], spec=h['spec']) for n, h in sc.homes.items()},
              nodes={n: dict(home=d['home'], sessions=[x[0] for x in d['sess']]) for n, d in sc.nodes.items()},
              events=R.events, lines=sorted(R.lines, key=lambda x: x['t']), exits=R.exits,
              lag=dict(netsim_max_ms=round(lag_ns, 2), runner_max_ms=round(lag_run, 2), ns_offset_s=round(R.ns_offset, 4)),
              probes={k: dict(sent=v['sent'], echoed=len(v['rec']), conns=v['conns']) for k, v in R.probes.items()}, rules=rules)
    with open(os.path.join(out, 'timeline.json'), 'w', encoding='utf-8') as f: json.dump(js, f, indent=1)
    T = ['scenario %s (%s), started %s local; %d homes, %d nodes, %d pairs; every address of the run is 127.x' % (sc.name, ver, js['started'], len(sc.homes), len(sc.nodes), len(sc.pairs))]
    if js['old_bin']: T.append('the nodes marked "old": %s (%s)' % (js['old_version'], js['old_bin']))
    if js['memory']: T.append('memory: ' + js['memory'])
    if getattr(R, 'ns_note', ''): T.append(R.ns_note)
    rows = [(e['t'], 'event %3d %s %s%s (planned %.3f)%s' % (e['i'], e['do'], e.get('node') or e.get('home') or e.get('pair') or '', (' ' + e['rule']) if e['do'] == 'check' else '', e['plan'], (' ' + e['why']) if e.get('why') else '')) for e in R.events]
    rows += [(l['t'], 'line  %-8s %s %s %s' % (l['node'], l['kind'], l['session'], l['text'][:90])) for l in R.lines]
    rows += [(x['t'], 'exit  %-8s by itself, code %s' % (x['node'], x['code'])) for x in R.exits]
    for t, s in sorted(rows, key=lambda r: r[0]): T.append('%10.3f %s' % (t, s))
    for r in rules: T.append('rule %3d %s: %s %s' % (r['n'], r['rule'], r['verdict'], r['words']))
    T.append('lateness: netsim %.1f ms at most, the runner %.1f ms at most' % (lag_ns, lag_run))
    if R.stop_why: T.append(R.stop_why)
    if R.tool_fail: T.append('the tool failed: ' + R.tool_fail)
    P = sum(1 for r in rules if r['verdict'] == 'PASS'); V = sum(1 for r in rules if r['verdict'] == 'VOID'); F = sum(1 for r in rules if r['verdict'] == 'FAIL')
    T.append('== %d of %d rules pass (%d void, %d fail)' % (P, len(rules), V, F))
    if P == len(rules) and not R.stop_why and not R.tool_fail: T.append('ALL PASS')
    with open(os.path.join(out, 'timeline.txt'), 'w', encoding='utf-8') as f: f.write('\n'.join(T) + '\n')
    for r in rules: print('rule %3d %s: %s %s' % (r['n'], r['rule'], r['verdict'], r['words'][:300]), flush=True)
    print(T[-2] if T[-1] == 'ALL PASS' else T[-1], flush=True)
    if T[-1] == 'ALL PASS': print('ALL PASS', flush=True)
    return F, V

# ======== --selfcheck: the rules on a made-up timeline of m2-numbers.jsonl (nothing started): every rule passes on a good
# one; on a faulty one each rule fails in its own words, and a late tool makes a timing rule VOID (EM-I2, EM-I3)
def selfcheck():
    sc = load(os.path.join(HERE, 'scenarios', 'm2-numbers.jsonl')); res = []
    def ok(name, cond, what): res.append(bool(cond)); print('SELFCHECK %s %s %s' % (name, 'ok' if cond else 'WRONG', what), flush=True)
    def fake(drop=(), extra=(), ns_late=None, quiet_at=32.5):
        R = Run(sc, 'BIN', HERE); R.T0 = 1000.0; R.t_end = 60.0
        for e in sc.events:
            rec = dict(i=e['_i'], plan=e['t'], t=e['t'], do=e['do'])
            for k in ('node', 'home', 'pair', 'rule'):
                if k in e: rec[k] = e[k]
            R.events.append(rec)
        def L(t, node, kind, sess='', text=''):
            if (node, kind, sess) not in drop: R.lines.append(dict(t=t, node=node, start=1, kind=kind, session=sess, text=text))
        for e in sc.events:
            if e['do'] == 'start':
                n = e['node']; L(e['t'] + 0.05, n, 'START', '', 'mt-node v9.5k')
                L(e['t'] + 1.0, n, 'NAT', '', 'easy' if sc.homes[sc.nodes[n]['home']]['full']['map'] == 'eim' else 'hard')
        L(0.8, 'a1', 'UP', 'pA'); L(0.8, 'a2', 'UP', 'pA'); L(3.0, 'b1', 'UP', 'pB'); L(3.0, 'b2', 'UP', 'pB')
        for p in ('pC', 'pD', 'pE', 'pF'): L(3.0, sc.pairs[p]['a'], 'UP', p); L(3.0, sc.pairs[p]['b'], 'UP', p)
        L(30.05, 'e2', 'BYE', 'pE'); L(30.06, 'e2', 'RESET', 'pE', 'the partner said goodbye')
        L(quiet_at, 'f2', 'QUIET', 'pF'); L(40.02, 'f1', 'STALL', '', '8.0 s'); L(40.5, 'f2', 'BACK', 'pF')
        for x in extra: L(*x)
        R.probes = {'pC': dict(rec=[(1, 19.98, 20.0), (2, 20.02, 20.5)], sent=2, conns=1), 'pD': dict(rec=[(1, 22.02, 25.0)], sent=1, conns=1)}
        if ns_late: R.ns_lag[int(1000 + ns_late[0])] = ns_late[1]
        rules = Eval(R).run(); return {r['rule'].split()[0] + ('' if r['rule'].split()[0] not in ('R1',) else ':%s' % r['n']): r for r in rules}, rules
    good, allr = fake()
    ok('E1', all(r['verdict'] == 'PASS' for r in allr), 'a good timeline: %s' % ', '.join('%s %s' % (r['rule'].split()[0], r['verdict']) for r in allr))
    r4 = [r for r in allr if r['rule'].startswith('R4')]
    ok('E2', good['R2']['measured'] == 0.3 and [r['measured'] for r in r4] == [0.5, 3.0], 'R2 the first contact %s s (0.3), R4 back %s s from the move (pC 0.5, pD 3.0)' % (good['R2']['measured'], [r['measured'] for r in r4]))
    _, rb = fake(drop=[('e2', 'BYE', 'pE')])
    r5 = next(r for r in rb if r['rule'].startswith('R5'))
    ok('E3', r5['verdict'] == 'FAIL' and 'wrote no BYE line' in r5['words'] and 'nothing seen' in r5['words'], 'no BYE: %s %s' % (r5['verdict'], r5['words'][:90]))
    _, rq = fake(quiet_at=35.2)
    r6 = next(r for r in rq if r['rule'].startswith('R6'))
    ok('E4', r6['verdict'] == 'FAIL' and 'after 3.200 s' in r6['words'], 'a QUIET after 3.2 s: %s %s' % (r6['verdict'], r6['words'][:90]))
    _, rv = fake(quiet_at=35.2, ns_late=(32.3, 300.0))
    r6v = next(r for r in rv if r['rule'].startswith('R6'))
    ok('E5', r6v['verdict'] == 'VOID' and 'netsim was late' in r6v['words'], 'netsim late 300 ms in the window: %s %s' % (r6v['verdict'], r6v['words'][:90]))
    _, rr = fake(extra=[(45.0, 'a1', 'RESET', 'pA', 'out of the blue')])
    r9 = next(r for r in rr if r['rule'].startswith('R9'))
    ok('E6', r9['verdict'] == 'FAIL' and 'no cause' in r9['words'], 'a RESET with no cause: %s %s' % (r9['verdict'], r9['words'][:90]))
    _, ru = fake(drop=[('b1', 'UP', 'pB'), ('b2', 'UP', 'pB')])
    r1 = [r for r in ru if r['rule'].startswith('R1') and r['verdict'] != 'PASS']
    ok('E7', len(r1) == 1 and 'no UP line from b1 and b2' in r1[0]['words'] and 'nothing seen' in r1[0]['words'], 'pB never up: %s' % (r1[0]['words'][:100] if r1 else 'no FAIL'))
    _, rk = fake(drop=[('e1', 'NAT', '')])
    r8 = next(r for r in rk if r['rule'].startswith('R8'))
    ok('E8', r8['verdict'] == 'FAIL' and 'no NAT line' in r8['words'], 'no NAT line from e1: %s %s' % (r8['verdict'], r8['words'][:90]))
    _, rw = fake(drop=[('f1', 'STALL', '')])
    r7 = next(r for r in rw if r['rule'].startswith('R7'))
    ok('E9', r7['verdict'] == 'FAIL' and 'no STALL line' in r7['words'], 'no STALL: %s %s' % (r7['verdict'], r7['words'][:90]))
    n = sum(res); print('SELFCHECK: %d of %d ok' % (n, len(res)), flush=True)
    return 0 if n == len(res) else 1

def main():
    if '--selfcheck' in sys.argv: return selfcheck()
    ap = argparse.ArgumentParser(); ap.add_argument('file'); ap.add_argument('--bin', default=''); ap.add_argument('--out', default=''); ap.add_argument('--check', action='store_true')
    ap.add_argument('--end', type=float, default=None); ap.add_argument('--seed', type=int, default=None); ap.add_argument('--base', type=int, default=None)
    ap.add_argument('--old', default='')   # (round 1002) the binary of the nodes marked "old"
    A = ap.parse_args()
    try: sc = load(A.file, A.end, A.base, A.seed)
    except FileFault as f: print('CHECK FAIL line %d: %s' % (f.line, f.why), flush=True); return 2
    if A.check: print(check_summary(sc), flush=True); return 0
    if not A.bin or not os.path.exists(A.bin): print('REFUSED: --bin BIN (an mt-node binary) is needed', flush=True); return 2
    fb = free_bytes()
    if fb < 8 * GB: print('REFUSED: %.1f GB free; the run needs 8 GB free (the drive rule)' % (fb / GB), flush=True); return 2
    binp = os.path.abspath(A.bin)
    try: st = subprocess.run([binp, '--selftest'], capture_output=True, text=True, timeout=120)
    except Exception as e: print('REFUSED: the binary\'s selftest could not run: %s' % e, flush=True); return 2
    m = re.search(r'\((mt-node v[^)]+)\)', st.stdout)
    if st.returncode != 0 or not m: print('REFUSED: the binary\'s selftest failed (exit %s)' % st.returncode, flush=True); return 2
    oldp, old_v = '', ''
    if any(nd.get('old') for nd in sc.nodes.values()):   # (round 1002) a node marked "old": --old's binary, its selftest read the same way
        if not A.old or not os.path.exists(A.old): print('REFUSED: a node is marked "old": --old OLD (an mt-node binary) is needed', flush=True); return 2
        oldp = os.path.abspath(A.old)
        try: so = subprocess.run([oldp, '--selftest'], capture_output=True, text=True, timeout=120)
        except Exception as e: print('REFUSED: the old binary\'s selftest could not run: %s' % e, flush=True); return 2
        mo = re.search(r'\((mt-node v[^)]+)\)', so.stdout)
        if so.returncode != 0 or not mo: print('REFUSED: the old binary\'s selftest failed (exit %s)' % so.returncode, flush=True); return 2
        old_v = mo.group(1)
    out = os.path.abspath(A.out or os.path.join(HERE, 'scen-%s-%s' % (sc.name, time.strftime('%H%M%S')))); os.makedirs(out, exist_ok=True)
    netsim.fine_timer(); sys.setswitchinterval(0.001)
    R = Run(sc, binp, out); R.version = m.group(1); R.t_end = 0.0; R.old, R.old_version = oldp, old_v
    print(check_summary(sc).replace('CHECK ok', 'RUN'), '->', out, flush=True)
    try: R.go()
    except Exception as e: R.tool_fail = 'the run stopped: %s' % e
    finally: R.end_all()
    rules = Eval(R).run()
    F, V = report(R, rules, out)
    if F: return 1
    if R.tool_fail or R.stop_why or V: return 3
    return 0

if __name__ == '__main__':
    sys.exit(main())
