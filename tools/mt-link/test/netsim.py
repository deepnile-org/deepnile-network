# netsim: every emulated home in one process (docs\link-emulation-spec.md section 3; plan 02's round 02.12).
# natbox.py's router (RFC 4787: mapping, filtering, hairpin, round 133's quirk, the openers, the broadcast, the home's LAN)
# as methods of class Home, and a line a home (delay, jitter, loss, reorder, rate each way, seeded: class Pipe). One event
# loop (asyncio on Windows' completion ports: Python's select stops at 512 sockets). The nodes speak to it exactly as to
# natbox: MTL_NATBOX=127.0.0.1:INSIDE, frames "NB1" | ttl | dest IPv4 | dest port | packet in, "NB1" | src IPv4 | src port |
# packet out. natbox.py stays as it is: every existing test uses it.
#   python netsim.py --homes HOMES.json --ctl PORT [--log FILE]       (a home: {"h": 11, "inside": 32111, "map": "eim", ...})
#   python netsim.py --selfcheck [--base 47800]                       (starts no mt-node: section 3.9's S1-S14)
# The control port (TCP 127.0.0.1:CTL): one JSON line in, one out: add, move, cut, heal, shape, stats, quit (section 3.6).
# Not carried (named, section 3.3): the router's port mapping (pmp), forged sources, the router's restart: natbox.py's.
import argparse, asyncio, ctypes, heapq, json, os, random, socket, struct, sys, threading, time

IS_WIN = os.name == 'nt'
NOW = time.perf_counter   # the system's performance counter: one clock for every process here (the runner reads it too)
KINDS = {   # test_matrix.py's TYPES (the named kinds); the first eight are "the eight kinds"
    'full-cone':          dict(map='eim', filter='eif', hairpin=1, pp=1, q133=0, openers=0),
    'restricted':         dict(map='eim', filter='adf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted':    dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=0, openers=0),
    'port-restricted-nh': dict(map='eim', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'adm':                dict(map='adm', filter='apdf', hairpin=1, pp=0, q133=0, openers=0),
    'symmetric':          dict(map='apdm', filter='apdf', hairpin=0, pp=0, q133=0, openers=0),
    'r133':               dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=0),
    'r133-hairpin':       dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1),
    'r133-hairpin-nolan': dict(map='eim', filter='apdf', hairpin=1, pp=1, q133=1, openers=1, lan=0),
}
ROUTER_DEF = dict(map='eim', filter='apdf', hairpin=1, life=120.0, pp=1, q133=0, openers=0, bcast=0, bcast_echo=0, lan=1)
LINE_DEF = dict(delay=0.0, delay_in=0.0, jitter=0.0, loss=0.0, reorder=0.0, reorder_ms=0.0, rate_up=0.0, rate_down=0.0, queue_ms=200.0, seed=1)
LINE_MAX = dict(delay=5000, delay_in=5000, jitter=1000, loss=100, reorder=100, reorder_ms=5000, rate_up=1e7, rate_down=1e7, queue_ms=10000, seed=2 ** 31)

def home_spec(h):   # a home's settings, checked; raises ValueError with the reason
    s = dict(ROUTER_DEF)
    if 'kind' in h:
        if h['kind'] not in KINDS: raise ValueError('unknown kind %r' % h['kind'])
        s.update(KINDS[h['kind']])
    for k in ROUTER_DEF:
        if k in h: s[k] = h[k]
    if s['map'] not in ('eim', 'adm', 'apdm'): raise ValueError('map must be eim, adm or apdm')
    if s['filter'] not in ('eif', 'adf', 'apdf'): raise ValueError('filter must be eif, adf or apdf')
    for k in ('hairpin', 'pp', 'q133', 'openers', 'bcast', 'bcast_echo', 'lan'):
        if s[k] not in (0, 1, True, False): raise ValueError('%s must be 0 or 1' % k)
        s[k] = int(s[k])
    s['life'] = float(s['life'])
    if not 1 <= s['life'] <= 86400: raise ValueError('life must be 1-86400 s')
    s['line'] = line_spec(h.get('line', {}), dict(LINE_DEF))
    H = int(h['h']); P = int(h['inside'])
    if not 10 <= H <= 255: raise ValueError('h must be 10-255 (127.H.x.x is the home)')
    if not 1024 <= P <= 65535: raise ValueError('inside port out of range')
    s['h'], s['inside'] = H, P
    return s

def line_spec(given, base):
    for k, v in given.items():
        if k not in LINE_DEF: raise ValueError('unknown line key %r' % k)
        v = float(v)
        if not 0 <= v <= LINE_MAX[k]: raise ValueError('line %s out of 0-%s' % (k, LINE_MAX[k]))
        base[k] = v
    return base

# ---- Windows: no "connection reset" from an ICMP error (it would stop a socket's reading), a 1 ms timer
if IS_WIN:
    _ws2 = ctypes.WinDLL('ws2_32')
    _ws2.WSAIoctl.argtypes = [ctypes.c_size_t, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_void_p]
    def quiet_udp(sock):
        off = ctypes.c_ulong(0); ret = ctypes.c_ulong(0)
        for code in (0x9800000C, 0x9800000F):   # SIO_UDP_CONNRESET, SIO_UDP_NETRESET (as mt-node: _WSAIOW(IOC_VENDOR, 12 and 15))
            _ws2.WSAIoctl(sock.fileno(), code, ctypes.byref(off), 4, None, 0, ctypes.byref(ret), None, None)
    class _PPT(ctypes.Structure): _fields_ = [('Version', ctypes.c_ulong), ('ControlMask', ctypes.c_ulong), ('StateMask', ctypes.c_ulong)]
    def fine_timer():   # a 1 ms timer for this process; Windows 11 ignores it for a process with no visible window unless the process opts out
        try:
            k = ctypes.WinDLL('kernel32'); st = _PPT(1, 0x1 | 0x4, 0)   # PROCESS_POWER_THROTTLING: EXECUTION_SPEED and IGNORE_TIMER_RESOLUTION, both off
            k.SetProcessInformation(ctypes.c_void_p(-1), 4, ctypes.byref(st), ctypes.sizeof(st))   # ProcessPowerThrottling, this process only
        except Exception: pass
        try: ctypes.WinDLL('winmm').timeBeginPeriod(1)
        except Exception: pass
else:
    def quiet_udp(sock): pass
    def fine_timer(): pass

def udp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setblocking(False)
    try: s.bind((ip, port))
    except OSError: s.close(); raise
    quiet_udp(s); return s

class Rx(asyncio.DatagramProtocol):   # a socket's reading: every datagram to its owner's handler
    def __init__(s, sim, fn): s.sim, s.fn, s.tr = sim, fn, None
    def connection_made(s, tr): s.tr = tr
    def datagram_received(s, data, addr): s.fn(data, addr)
    def error_received(s, exc):   # (Python 3.11's Proactor stops a datagram socket's reading after an error: read again, named)
        tr = s.tr
        if tr is not None and getattr(tr, '_read_fut', 1) is None and not tr.is_closing() and not getattr(tr, '_conn_lost', 0):
            s.sim.counts['rearm'] += 1
            try: s.sim.loop.call_soon(tr._loop_reading)
            except Exception: pass

class Lag:   # the loop's lateness by the second (section 3.7): the most and the 99th percentile, the last 600 s
    def __init__(s): s.sec = {}
    def add(s, t, ms):
        k = int(t); b = s.sec.get(k)
        if b is None:
            b = s.sec[k] = [0.0, []]
            if len(s.sec) > 600:
                for old in sorted(s.sec)[:len(s.sec) - 600]: del s.sec[old]
        if ms > b[0]: b[0] = ms
        if len(b[1]) < 4000: b[1].append(ms)
    def rows(s, since):
        out = []
        for k in sorted(s.sec):
            if k < since: continue
            v = sorted(s.sec[k][1]); p99 = v[min(len(v) - 1, int(0.99 * len(v)))] if v else 0.0
            out.append([k, round(s.sec[k][0], 3), round(p99, 3), len(v)])
        return out

class Pipe:   # one direction of a home's line (section 3.4): its own random source; the queue of its rate
    def __init__(s, seed): s.rng = random.Random(seed); s.free = 0.0; s.pending = 0
    def fate(s, n, now, line, up):   # -> (due, why): due None when the packet is lost
        L = line
        if L['loss'] > 0 and s.rng.random() * 100.0 < L['loss']: return None, 'loss'
        rate = L['rate_up'] if up else L['rate_down']
        t = now
        if rate > 0:
            start = max(now, s.free)
            if start - now > L['queue_ms'] / 1000.0: return None, 'queue'
            s.free = start + (n + 28) * 8.0 / (rate * 1000.0); t = s.free
        due = t + (L['delay'] if up else L['delay_in']) / 1000.0
        if L['jitter'] > 0: due += s.rng.random() * L['jitter'] / 1000.0
        why = ''
        if L['reorder'] > 0 and s.rng.random() * 100.0 < L['reorder']:
            due += (L['reorder_ms'] or max(2 * L['jitter'], 10.0)) / 1000.0; why = 'reordered'
        return due, why

class Mapping:
    def __init__(m, home, inner, key, sock):
        m.home, m.inner, m.key, m.sock = home, inner, key, sock
        m.t_out = NOW(); m.sent_ips, m.sent_eps, m.pairs = set(), set(), {}
        m.ext = sock.getsockname(); m.closed = False; m.tr = None
    def close(m):
        if m.closed: return
        m.closed = True
        try:
            if m.tr is not None: m.tr.close()
            else: m.sock.close()
        except Exception: pass

C_KEYS = ('out', 'out_b', 'inb', 'inb_b', 'lan', 'lan_lost', 'bcast', 'bcast_lost', 'hairpin', 'hairpin_lost', 'filtered', 'eaten', 'opener_died',
          'expired', 'other_home', 'bad_dest', 'bad_frame', 'pmp_asked', 'ssdp_asked', 'ann', 'loss_out', 'loss_in', 'queue_out', 'queue_in',
          'reordered', 'cut_drop', 'lost_closed', 'moved', 'maps')

class Home:   # one home: its router (natbox.py's functions as methods) and its line
    def __init__(h, sim, spec):
        h.sim, h.s = sim, spec; h.H = spec['h']; h.line = spec['line']
        h.moves = 0; h.pub = '127.0.0.%d' % h.H; h.gw = '127.%d.0.254' % h.H; h.cut = False
        seed = int(h.line.get('seed', 1)); h.pipe_out = Pipe(seed * 1000003 + h.H * 2); h.pipe_in = Pipe(seed * 1000003 + h.H * 2 + 1)
        h.maps, h.by_ext, h.known = {}, {}, set(); h.C = dict.fromkeys(C_KEYS, 0); h.said_bad = set()
        h.inside = udp('127.0.0.1', spec['inside'])   # (raises OSError: the home refused)
    async def open(h):
        await h.sim.attach(h.inside, h.from_node)
    def mine(h, ip): p = ip.split('.'); return p[0] == '127' and int(p[1]) == h.H
    def mkey(h, dest): return None if h.s['map'] == 'eim' else (dest[0] if h.s['map'] == 'adm' else dest)
    def mapping(h, inner, dest, tn):
        k = (inner, h.mkey(dest)); m = h.maps.get(k)
        if m and tn - m.t_out > h.s['life']:
            h.C['expired'] += 1; h.by_ext.pop(m.ext, None); m.close(); del h.maps[k]; m = None
        if not m:
            port = inner[1] if h.s['pp'] else 0
            try: sk = udp(h.pub, port)
            except OSError: sk = udp(h.pub, 0)
            m = Mapping(h, inner, k, sk); h.maps[k] = m; h.by_ext[m.ext] = m; h.C['maps'] = len(h.maps)
            h.sim.attach_soon(m, lambda data, src, m=m: h.from_outside(m, data, src))
        return m
    def q_state(h, m, ep, tn):
        st = m.pairs.get(ep)
        if st and st[0] != 'ours' and tn - st[1] > (5 if st[0] == 'theirs' else 120): del m.pairs[ep]; st = None
        return st
    def to_inner(h, inner, src, payload):
        try: h.inside.sendto(b'NB1' + socket.inet_aton(src[0]) + struct.pack('!H', src[1]) + payload, inner)
        except OSError: h.C['bad_dest'] += 1
    def allowed_in(h, m, src, tn):
        if tn - m.t_out > h.s['life']: return False
        if h.s['filter'] == 'adf' and src[0] not in m.sent_ips: return False
        if h.s['filter'] == 'apdf' and src not in m.sent_eps: return False
        return True
    def note_in(h, m, src, tn):
        if not h.s['q133']: return
        st = h.q_state(m, src, tn)
        if st is None: m.pairs[src] = ['theirs', tn]
        else: st[1] = tn
    # -- a frame from one of the home's nodes
    def from_node(h, b, inner):
        if len(b) < 10 or b[:3] != b'NB1' or not h.mine(inner[0]): h.C['bad_frame'] += 1; return
        ttl = b[3]; dest = (socket.inet_ntoa(b[4:8]), struct.unpack('!H', b[8:10])[0])
        h.outbound(inner, ttl, dest, b[10:], NOW())
    def outbound(h, inner, ttl, dest, payload, tn):
        h.known.add(inner[0])
        if dest == ('224.0.0.1', 5350): h.C['ann'] += 1; return                                   # (where a node listens for the router's announcements: counted)
        if dest == (h.gw, 5351): h.C['pmp_asked'] += 1; return                                    # (the router itself: never answered, natbox's --pmp none)
        if dest == ('239.255.255.250', 1900): h.C['ssdp_asked'] += 1; return
        if dest[0] == '255.255.255.255':
            if not h.s['bcast']: h.C['bcast_lost'] += 1; return
            for ip in list(h.known):
                if ip != inner[0] or h.s['bcast_echo']: h.to_inner((ip, dest[1]), inner, payload); h.C['bcast'] += 1
            return
        if h.mine(dest[0]):   # the home network: no router in the way (unless it is closed: lan 0)
            if not h.s['lan']: h.C['lan_lost'] += 1; return
            h.to_inner(dest, inner, payload); h.C['lan'] += 1; return
        p = dest[0].split('.')
        if p[0] == '127' and int(p[1]) >= 10: h.C['other_home'] += 1; return                     # another home's private address: unroutable
        m = h.mapping(inner, dest, tn)
        m.t_out = tn; m.sent_ips.add(dest[0]); m.sent_eps.add(dest)                                # the attempt opens the filter, eaten or not (natbox's)
        if h.s['q133']:
            st = h.q_state(m, dest, tn)
            if st and st[0] in ('theirs', 'tried'): st[0] = 'tried'; st[1] = tn; h.C['eaten'] += 1; return
            m.pairs[dest] = ['ours', tn]
        if dest in h.by_ext:   # our own public address: a hairpin (no line)
            if not h.s['hairpin'] or (0 < ttl <= 2 and not h.s['openers']): h.C['hairpin_lost'] += 1; return
            m2 = h.by_ext[dest]
            h.note_in(m2, m.ext, tn)
            if not h.allowed_in(m2, m.ext, tn): h.C['filtered'] += 1; return
            h.to_inner(m2.inner, m.ext, payload); h.C['hairpin'] += 1; return
        if 0 < ttl <= 2: h.C['opener_died'] += 1; return   # it opened our door, and dies at the next router
        if h.cut: h.C['cut_drop'] += 1; return
        due, why = h.pipe_out.fate(len(payload), tn, h.line, True)
        if due is None: h.C['loss_out' if why == 'loss' else 'queue_out'] += 1; return
        if why: h.C['reordered'] += 1
        h.C['out'] += 1; h.C['out_b'] += len(payload) + 28
        if due <= tn and h.pipe_out.pending == 0: h.send_out(m, payload, dest)
        else: h.pipe_out.pending += 1; h.sim.at(due, h.due_out, m, payload, dest)
    def due_out(h, m, payload, dest): h.pipe_out.pending -= 1; h.send_out(m, payload, dest)
    def send_out(h, m, payload, dest):
        if m.closed: h.C['lost_closed'] += 1; return
        try: m.sock.sendto(payload, dest)
        except OSError as e:
            h.C['bad_dest'] += 1
            if dest not in h.said_bad and len(h.said_bad) < 64: h.said_bad.add(dest); h.sim.log('home %d: BAD DEST %s:%d (%s)' % (h.H, dest[0], dest[1], e))
    # -- a packet from outside, on a mapping's public socket: the line first, then the router
    def from_outside(h, m, b, src):
        if h.cut: h.C['cut_drop'] += 1; return
        tn = NOW(); due, why = h.pipe_in.fate(len(b), tn, h.line, False)
        if due is None: h.C['loss_in' if why == 'loss' else 'queue_in'] += 1; return
        if why: h.C['reordered'] += 1
        if due <= tn and h.pipe_in.pending == 0: h.deliver_in(m, b, src)
        else: h.pipe_in.pending += 1; h.sim.at(due, h.due_in, m, b, src)
    def due_in(h, m, b, src): h.pipe_in.pending -= 1; h.deliver_in(m, b, src)
    def deliver_in(h, m, b, src):
        if m.closed: h.C['lost_closed'] += 1; return
        tn = NOW(); h.note_in(m, src, tn)   # (the quirk marks first, filtered or not)
        if not h.allowed_in(m, src, tn): h.C['filtered'] += 1; return
        h.to_inner(m.inner, src, b); h.C['inb'] += 1; h.C['inb_b'] += len(b) + 28
    # -- the states (section 3.5)
    def move(h):
        for m in list(h.maps.values()): m.close()
        h.maps.clear(); h.by_ext.clear(); h.moves += 1; h.pub = '127.0.%d.%d' % (100 + h.moves, h.H); h.C['moved'] += 1; h.C['maps'] = 0
        return h.pub
    def sweep(h, tn):   # mappings whose life passed 5 s ago: closed (sockets bounded; nothing a node sees changes)
        for k, m in list(h.maps.items()):
            if tn - m.t_out > h.s['life'] + 5: h.by_ext.pop(m.ext, None); m.close(); del h.maps[k]; h.C['expired'] += 1
        h.C['maps'] = len(h.maps)
    def close(h):
        for m in list(h.maps.values()): m.close()
        try: h.inside.close()
        except Exception: pass

class Sim:   # the one loop: the homes, the timers of the lines, the control port, the lateness
    def __init__(s, log=''):
        s.homes = {}; s.logf = log; s.lag = Lag(); s.tick = Lag(); s.counts = {'rearm': 0}
        s.heap = []; s.seq = 0; s.timer = None; s.loop = None; s.quit_ev = None
    def log(s, line):
        if s.logf:
            try:
                with open(s.logf, 'a', encoding='utf-8') as f: f.write('%.3f %s\n' % (NOW(), line))
            except OSError: pass
    async def attach(s, sock, fn):
        tr, _ = await s.loop.create_datagram_endpoint(lambda: Rx(s, fn), sock=sock); return tr
    def attach_soon(s, m, fn):   # a mapping's reading attached on the loop's next turn (its socket sends at once: plain sendto)
        async def go():
            if m.closed: return
            try:
                m.tr = await s.attach(m.sock, fn)
                if m.closed: m.tr.close()
            except Exception as e: s.log('home %d: a mapping could not be read (%s)' % (m.home.H, e))
        s.loop.create_task(go())
    def at(s, due, fn, *a):   # one timer for the earliest due packet; the lateness measured as each leaves
        s.seq += 1; heapq.heappush(s.heap, (due, s.seq, fn, a))
        if s.timer is None or due < s.timer[0]:
            if s.timer is not None: s.timer[1].cancel()
            s.timer = (due, s.loop.call_at(due, s.flush))
    def flush(s):
        s.timer = None; tn = NOW()
        while s.heap and s.heap[0][0] <= tn:
            due, _, fn, a = heapq.heappop(s.heap)
            s.lag.add(tn, (tn - due) * 1000.0); fn(*a); tn = NOW()
        if s.heap: s.timer = (s.heap[0][0], s.loop.call_at(s.heap[0][0], s.flush))
    async def ticker(s):   # a 10 ms ticker's oversleep: the loop's own lateness even when no packet waits
        while True:
            t0 = NOW(); await asyncio.sleep(0.010); t1 = NOW(); s.tick.add(t1, max(0.0, (t1 - t0 - 0.010) * 1000.0))
    async def every5(s):   # the sweep and the LAG line every 5 s; a line a home whose counters moved, every 60 s (a long run's log stays small)
        k = 0; said = {}
        while True:
            await asyncio.sleep(5.0); tn = NOW(); k += 1
            for h in s.homes.values(): h.sweep(tn)
            if s.logf:
                rows = s.lag.rows(int(tn) - 5); tr = s.tick.rows(int(tn) - 5)
                s.log('LAG max_ms=%.1f p99_ms=%.1f tick_max_ms=%.1f rearm=%d' % (max([r[1] for r in rows] or [0]), max([r[2] for r in rows] or [0]), max([r[1] for r in tr] or [0]), s.counts['rearm']))
                if k % 12 == 0:
                    for h in s.homes.values():
                        line = '%s cut=%d %s' % (h.pub, int(h.cut), ' '.join('%s=%d' % kv for kv in h.C.items() if kv[1]))
                        if said.get(h.H) != line: said[h.H] = line; s.log('home %d pub=%s' % (h.H, line))
    async def add(s, spec):
        sp = home_spec(spec)
        if sp['h'] in s.homes: raise ValueError('home %d exists' % sp['h'])
        h = Home(s, sp); await h.open(); s.homes[sp['h']] = h; return h
    def command(s, q):
        c = q.get('cmd')
        if c == 'stats':
            since = int(NOW()) - 120
            return {'ok': True, 'now': NOW(), 'homes': {str(H): dict(h.C, pub=h.pub, cut=int(h.cut)) for H, h in s.homes.items()},
                    'lag': s.lag.rows(since), 'tick': [[r[0], r[1]] for r in s.tick.rows(since)], 'rearm': s.counts['rearm']}
        if c == 'quit': s.quit_ev.set(); return {'ok': True}
        if c in ('move', 'cut', 'heal', 'shape'):
            h = s.homes.get(int(q.get('h', -1)))
            if h is None: return {'ok': False, 'why': 'no home %r' % q.get('h')}
            if c == 'move': pub = h.move(); s.log('home %d: moved to %s' % (h.H, pub)); return {'ok': True, 'pub': pub}
            if c == 'cut': h.cut = True; s.log('home %d: cut' % h.H); return {'ok': True}
            if c == 'heal': h.cut = False; s.log('home %d: healed' % h.H); return {'ok': True}
            try: line_spec(q.get('line', {}), h.line)
            except (ValueError, TypeError) as e: return {'ok': False, 'why': str(e)}
            s.log('home %d: shaped %s' % (h.H, json.dumps(q.get('line', {})))); return {'ok': True}
        return {'ok': False, 'why': 'unknown command %r' % c}
    async def on_ctl(s, rd, wr):
        try:
            line = await asyncio.wait_for(rd.readline(), 5.0)
            try:
                q = json.loads(line.decode('utf-8', 'replace'))
                if not isinstance(q, dict): raise ValueError('not an object')
                if q.get('cmd') == 'add':
                    try: h = await s.add(q.get('home', {})); ans = {'ok': True, 'h': h.H}
                    except (ValueError, KeyError, TypeError, OSError) as e: ans = {'ok': False, 'why': str(e)}
                else: ans = s.command(q)
            except (ValueError, TypeError) as e: ans = {'ok': False, 'why': 'a line that is not a JSON command: %s' % e}
            wr.write((json.dumps(ans) + '\n').encode()); await wr.drain()
        except Exception: pass
        finally:
            try: wr.close()
            except Exception: pass
    async def main(s, specs, ctl):
        s.loop = asyncio.get_running_loop(); s.quit_ev = asyncio.Event()
        for sp in specs:
            try: await s.add(sp)
            except (ValueError, KeyError, TypeError, OSError) as e:
                print('NETSIM refused: home %s inside port %s: %s' % (sp.get('h'), sp.get('inside'), e), flush=True); return 2
        srv = await asyncio.start_server(s.on_ctl, '127.0.0.1', ctl) if ctl else None
        tasks = [s.loop.create_task(s.ticker()), s.loop.create_task(s.every5())]
        print('NETSIM ready %d homes, control %s, now %.6f' % (len(s.homes), ctl or '-', NOW()), flush=True); s.log('ready %d homes' % len(s.homes))
        await s.quit_ev.wait()
        for t in tasks: t.cancel()
        if srv: srv.close()
        for h in s.homes.values(): h.close()
        return 0

class PerfLoop(asyncio.ProactorEventLoop if IS_WIN else asyncio.SelectorEventLoop):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self._clock_resolution = 0.0002   # (asyncio runs a timer up to its clock's resolution early: 15.6 ms with its own clock)
    def time(self): return NOW()   # (asyncio's own clock is 15.6 ms here: GetTickCount64)

def run(coro_fn):
    fine_timer(); loop = PerfLoop(); asyncio.set_event_loop(loop)
    try: return loop.run_until_complete(coro_fn())
    finally: loop.close()

# ======== --selfcheck (section 3.9): its own homes and plain sockets as nodes; no mt-node
def selfcheck(base):
    sys.setswitchinterval(0.0005)   # (the check's plain-socket nodes are a thread of this process: the loop must not wait 5 ms for the GIL behind them)
    res = []
    def ok(name, cond, what): res.append(bool(cond)); print('SELFCHECK %s %s %s' % (name, 'ok' if cond else 'WRONG', what), flush=True)
    sim = Sim(); started = threading.Event(); box = {}
    HOMES = {   # h: settings (each check its own homes)
        11: dict(map='eim', filter='eif', pp=1), 12: dict(map='apdm', filter='apdf', pp=0), 13: dict(map='adm', filter='apdf', pp=0),
        14: dict(map='eim', filter='adf'), 15: dict(map='eim', filter='apdf'), 16: dict(map='eim', filter='eif', hairpin=1), 17: dict(map='eim', filter='eif', hairpin=0, lan=0),
        18: dict(line={'delay': 50}), 19: dict(line={'loss': 30, 'seed': 7}), 20: dict(line={'jitter': 20, 'seed': 3}), 21: dict(),
        22: dict(line={'rate_up': 800, 'queue_ms': 1000}), 23: dict(line={'rate_up': 800, 'queue_ms': 200}), 24: dict(filter='eif'), 25: dict(filter='eif'), 26: dict(q133=1, filter='eif'),
    }
    specs = [dict(h=H, inside=base + H, **kw) for H, kw in HOMES.items()]
    ctl = base + 99
    def bg():
        async def go():
            box['sim'] = sim; t = asyncio.get_running_loop().create_task(sim.main(specs, ctl)); await asyncio.sleep(0.3); started.set(); return await t
        box['rc'] = run(go)
    th = threading.Thread(target=bg, daemon=True); th.start()
    if not started.wait(10): print('SELFCHECK: netsim did not start'); return 1
    if not th.is_alive() or len(sim.homes) != len(specs): print('SELFCHECK: netsim refused its homes (a port taken? --base)'); return 1
    def node(H, k=2, port=0):   # a plain socket as a node of home H
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.%d.0.%d' % (H, k), port)); s.settimeout(0.5); return s
    def send(nd, H, dest, payload, ttl=64):
        nd.sendto(b'NB1' + bytes([ttl]) + socket.inet_aton(dest[0]) + struct.pack('!H', dest[1]) + payload, ('127.0.0.1', base + H))
    def recv_node(nd, t=0.5):
        nd.settimeout(t)
        try:
            b, _ = nd.recvfrom(65536)
            if b[:3] != b'NB1': return None
            return (socket.inet_ntoa(b[3:7]), struct.unpack('!H', b[7:9])[0]), b[9:]
        except OSError: return None
    def server(ip, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, port)); s.settimeout(0.5); return s
    def got(sv, t=0.5):
        sv.settimeout(t)
        try: return sv.recvfrom(65536)
        except OSError: return None
    def ctl_cmd(q):
        c = socket.create_connection(('127.0.0.1', ctl), timeout=3); c.sendall((json.dumps(q) + '\n').encode()); r = b''
        while not r.endswith(b'\n'):
            d = c.recv(4096)
            if not d: break
            r += d
        c.close(); return json.loads(r.decode())
    A1, A2, A3 = server('127.0.0.1', base + 101), server('127.0.0.2', base + 102), server('127.0.0.1', base + 104)
    def drain():   # (each check starts with its servers empty: a packet of the check before must not be read as this one's)
        time.sleep(0.05)
        for sv in (A1, A2, A3):
            while got(sv, 0.02): pass
    try:
        # S1 eim with pp: one source for two destinations, its port the node's own
        n = node(11); send(n, 11, ('127.0.0.1', base + 101), b'x'); send(n, 11, ('127.0.0.2', base + 102), b'y'); r1, r2 = got(A1), got(A2)
        ok('S1', r1 and r2 and r1[1] == r2[1] and r1[1] == ('127.0.0.11', n.getsockname()[1]), 'eim, pp: %s and %s, the node on %d' % (r1 and r1[1], r2 and r2[1], n.getsockname()[1]))
        # S4 filtering, eif: a stranger reaches the node
        st = server('127.0.0.3', base + 103); st.sendto(b'in', r1[1] if r1 else ('127.0.0.11', 1)); g = recv_node(n)
        eif_ok = g is not None and g[1] == b'in'
        # S2 apdm: two sources
        drain(); n2 = node(12); send(n2, 12, ('127.0.0.1', base + 101), b'x'); send(n2, 12, ('127.0.0.1', base + 104), b'y'); r1b, r3 = got(A1), got(A3)
        ok('S2', r1b and r3 and r1b[1] != r3[1], 'apdm: %s and %s' % (r1b and r1b[1], r3 and r3[1]))
        # S3 adm: one port for one IP's two ports, another for a second IP
        drain(); n3 = node(13); send(n3, 13, ('127.0.0.1', base + 101), b'a'); send(n3, 13, ('127.0.0.1', base + 104), b'b'); send(n3, 13, ('127.0.0.2', base + 102), b'c')
        ra, rb, rc = got(A1), got(A3), got(A2)
        ok('S3', ra and rb and rc and ra[1] == rb[1] and ra[1] != rc[1], 'adm: %s, %s; %s' % (ra and ra[1], rb and rb[1], rc and rc[1]))
        # S4 filtering: adf lets in the same IP's other port only; apdf only the endpoint sent to
        drain(); n4 = node(14); send(n4, 14, ('127.0.0.1', base + 101), b'a'); r4 = got(A1); A3.sendto(b'same-ip', r4[1]); st.sendto(b'other-ip', r4[1]); g4 = [recv_node(n4), recv_node(n4)]
        adf_ok = [x[1] for x in g4 if x] == [b'same-ip']
        n5 = node(15); send(n5, 15, ('127.0.0.1', base + 101), b'a'); r5 = got(A1); A3.sendto(b'same-ip', r5[1]); A1.sendto(b'sent-to', r5[1]); g5 = [recv_node(n5), recv_node(n5)]
        apdf_ok = [x[1] for x in g5 if x] == [b'sent-to']
        ok('S4', eif_ok and adf_ok and apdf_ok, 'eif a stranger in %s; adf %s; apdf %s' % (eif_ok, [x[1] for x in g4 if x], [x[1] for x in g5 if x]))
        # S5 hairpin: two nodes of home 16 meet through its public address; home 17 (hairpin 0) loses it
        drain(); h1, h2 = node(16, 2), node(16, 3); send(h2, 16, ('127.0.0.1', base + 101), b'open'); rh = got(A1); send(h1, 16, rh[1], b'hp'); gh = recv_node(h2)
        j1, j2 = node(17, 2), node(17, 3); send(j2, 17, ('127.0.0.1', base + 101), b'open'); rj = got(A1); send(j1, 17, rj[1], b'hp'); gj = recv_node(j2, 0.3)
        ok('S5', gh is not None and gh[1] == b'hp' and gj is None, 'hairpin 1: %s, hairpin 0: %s' % (gh and gh[1], gj))
        # S6 the home network: lan 1 arrives directly, lan 0 lost
        send(h1, 16, h2.getsockname(), b'lan'); gl = recv_node(h2); send(j1, 17, j2.getsockname(), b'lan'); gl0 = recv_node(j2, 0.3)
        ok('S6', gl is not None and gl[1] == b'lan' and gl0 is None, 'lan 1: %s, lan 0: %s' % (gl and gl[1], gl0))
        # S7 delay 50 ms out
        drain(); nd = node(18); t0 = NOW(); send(nd, 18, ('127.0.0.1', base + 101), b'd'); rd = got(A1, 1.0); dt = (NOW() - t0) * 1000
        ok('S7', rd and 50 <= dt < 80, 'delay 50 ms: arrived after %.1f ms' % dt)
        # S8 loss 30 % of 400, and the same seed's fates twice (EM-I5)
        drain(); nl = node(19)
        for i in range(400): send(nl, 19, ('127.0.0.1', base + 101), b'%d' % i)
        n_ok = 0
        while got(A1, 0.3): n_ok += 1
        def fates(seed):
            p = Pipe(seed); L = dict(LINE_DEF, loss=30, jitter=5); return [p.fate(100, 0.0, L, True)[0] is None for _ in range(400)]
        same = fates(19 * 1000003) == fates(19 * 1000003) and fates(1) != fates(2)
        ok('S8', 0.63 * 400 <= n_ok <= 0.77 * 400 and same, 'loss 30%%: %d of 400 delivered; the same seed the same fates: %s' % (n_ok, same))
        # S9 jitter 20 ms reorders some of 100; jitter 0 none
        def order(H):
            drain(); nj = node(H)
            for i in range(100): send(nj, H, ('127.0.0.1', base + 101), struct.pack('!I', i)); time.sleep(0.001)
            seq = []
            while True:
                g9 = got(A1, 0.4)
                if not g9: break
                seq.append(struct.unpack('!I', g9[0][:4])[0])
            return seq
        sj, s0 = order(20), order(21)
        inv_j = sum(1 for a, b in zip(sj, sj[1:]) if b < a); inv_0 = sum(1 for a, b in zip(s0, s0[1:]) if b < a)
        ok('S9', inv_j >= 1 and inv_0 == 0 and len(s0) == 100, 'jitter 20 ms: %d out of order of %d; jitter 0: %d of %d' % (inv_j, len(sj), inv_0, len(s0)))
        # S10 rate 800 kbit/s: 50 packets of 1,000 bytes about 0.51 s; with queue_ms 200 a burst loses its tail
        def burst(H):
            drain(); nr = node(H); t0 = NOW()
            for i in range(50): send(nr, H, ('127.0.0.1', base + 101), b'r' * 1000)
            k = 0; t_last = t0
            while True:
                g10 = got(A1, 0.6)
                if not g10: break
                k += 1; t_last = NOW()
            return k, t_last - t0
        k_all, dur = burst(22); k_q, _ = burst(23); qo = sim.homes[23].C['queue_out']
        ok('S10', k_all == 50 and 0.45 <= dur <= 0.75 and k_q < 30 and qo >= 20, 'rate 800 kbit/s: %d of 50 in %.2f s; queue 200 ms: %d arrived, queue_out %d' % (k_all, dur, k_q, qo))
        # S11 move: a new source address
        drain(); nm = node(24); send(nm, 24, ('127.0.0.1', base + 101), b'm1'); before = got(A1); mv = ctl_cmd({'cmd': 'move', 'h': 24}); send(nm, 24, ('127.0.0.1', base + 101), b'm2'); after = got(A1)
        ok('S11', before and after and before[1][0] == '127.0.0.24' and after[1][0] == '127.0.101.24' and mv.get('pub') == '127.0.101.24', 'move: %s then %s' % (before and before[1], after and after[1]))
        # S12 cut: nothing either way; heal: it passes
        drain(); nc = node(25); send(nc, 25, ('127.0.0.1', base + 101), b'c0'); g0 = got(A1); ctl_cmd({'cmd': 'cut', 'h': 25}); send(nc, 25, ('127.0.0.1', base + 101), b'c1'); g1 = got(A1, 0.3)
        A1.sendto(b'in-cut', g0[1]); gi = recv_node(nc, 0.3); ctl_cmd({'cmd': 'heal', 'h': 25}); send(nc, 25, ('127.0.0.1', base + 101), b'c2'); g2 = got(A1)
        ok('S12', g0 and g1 is None and gi is None and g2 and g2[0] == b'c2', 'cut: out %s, in %s; healed: %s' % (g1, gi, g2 and g2[0]))
        # S13 round 133's quirk: their packet first, then ours is eaten
        drain(); nq = node(26); send(nq, 26, ('127.0.0.1', base + 101), b'open'); gq = got(A1); A3.sendto(b'theirs', gq[1]); recv_node(nq)
        send(nq, 26, ('127.0.0.1', base + 104), b'ours'); eaten = got(A3, 0.3)
        ok('S13', eaten is None and sim.homes[26].C['eaten'] >= 1, 'q133: ours %s, eaten %d' % (eaten, sim.homes[26].C['eaten']))
        # S14 the control port: its verbs and a bad line; the loop's lateness
        sh = ctl_cmd({'cmd': 'shape', 'h': 21, 'line': {'delay': 5}}); bad = ctl_cmd({'cmd': 'shape', 'h': 21, 'line': {'nonsense': 1}}); nh = ctl_cmd({'cmd': 'move', 'h': 99})
        stt = ctl_cmd({'cmd': 'stats'}); uk = ctl_cmd({'cmd': 'fly'})
        lagmax = max([r[1] for r in stt.get('lag', [])] or [0]); tickmax = max([r[1] for r in stt.get('tick', [])] or [0])
        print('SELFCHECK lateness by the second (max, p99, n): %s' % ', '.join('%.1f/%.1f/%d' % (r[1], r[2], r[3]) for r in stt.get('lag', [])), flush=True)
        ok('S14', sh.get('ok') and not bad.get('ok') and not nh.get('ok') and stt.get('ok') and '11' in stt.get('homes', {}) and not uk.get('ok'),
           'shape ok, a bad key refused, no such home refused, stats ok, an unknown command refused; the lateness: packets %.1f ms at most, the ticker %.1f ms' % (lagmax, tickmax))
    except Exception as e:
        import traceback; traceback.print_exc(); res.append(False); print('SELFCHECK stopped by an error: %s' % e)
    finally:
        try: ctl_cmd({'cmd': 'quit'})
        except Exception: pass
        th.join(5)
    n_ok = sum(1 for x in res if x); print('SELFCHECK: %d of %d ok' % (n_ok, 14), flush=True)
    return 0 if n_ok == 14 and len(res) == 14 else 1

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--homes', default=''); ap.add_argument('--ctl', type=int, default=0); ap.add_argument('--log', default='')
    ap.add_argument('--selfcheck', action='store_true'); ap.add_argument('--base', type=int, default=47800)
    A = ap.parse_args()
    if A.selfcheck:
        if not (30000 <= A.base and A.base + 200 <= 48999): print('--base: the test ports are 30000-48999'); return 2
        return selfcheck(A.base)
    specs = json.load(open(A.homes, encoding='utf-8')) if A.homes else []
    if A.ctl and not 30000 <= A.ctl <= 48999: print('--ctl: the test ports are 30000-48999'); return 2
    sim = Sim(A.log)
    return run(lambda: sim.main(specs, A.ctl))

if __name__ == '__main__':
    sys.exit(main())
