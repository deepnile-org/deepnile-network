# v8.9 (docs\link-path-spec.md section 15; the work order's item 13): the router opens a port, with the owner's yes.
# In the emulation only (natbox's --pmp): the founder's own router is never asked (P6).
#   python test_portmap.py BIN [--only PM1,PM4]
# PM1 PCP: home a (symmetric, its router answers PCP, a's node with --portmap on) and home b (symmetric): b's path is a's
#     opened port, direct; the same pair without the owner's yes goes through the relay (the baseline)
# PM2 NAT-PMP (after PCP's version error); PM3 UPnP IGD; PM4 no protocol: none, no retry; PM5 the renewal at half the
# lease; PM6 the router restarts: mapped again; PM7 a clean stop deletes it (PCP and UPnP); PM8 without the owner's yes
# not one packet to 5351 or 1900; PM9 behind another router: no candidate, the mapping deleted; PM10 a router that maps
# only without an end: no mapping
# PM11-PM13 (v9.3f, B.34): a member relay behind a router that mapped a port announces the mapped port (link-path-spec 8d
# with section 15): PM11 port-restricted, PM12 a hard router, PM13 the router restarts
# PM14-PM17 (v9.3m, B.39: link-path-spec 15, "The router's restart, seen at once"), the default lease (3600 s): PM14 a PCP
# router restarts 20 s after its start and announces it (natbox --pmp-announce 1): the node asks again, the port opened
# again within 6 s of the restart (natbox's "PMP GRANT" against its "ROUTER RESTART"), its log says why; PM15 the same
# with NAT-PMP; PM16 a PCP router that announces nothing but forgets its whole table (--reset-maps 1, no port kept):
# the node's STUN answer moves, the port opened again within 32 s; PM17 a forged announcement from another address of
# the home (--pmp-announce-spoof 1): counted ann_bad, nothing asked (no renewal at natbox). PM8 also: without the
# owner's yes no node listens for announcements (natbox's ann_members 0). Written 17 Nov, NOT RUN; run once on v9.3l
# first (the test of the test, --only PM14,PM15,PM16,PM17: PM14-PM16 must fail there)
import argparse, hashlib, os, re, socket, subprocess, sys, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
ECHO, DHTP, STUNP, RELAYP = 30680, 46981, 3578, 48200
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'portmap-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []
def want(n): return not A.only or n in A.only.split(',')
def check(name, ok, detail=''): RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def start(args, out, env=None):
    e = dict(os.environ); e.update(env or {})
    p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=HERE); procs.append(p); return p
def ctl(port, line):
    for _ in range(30):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def pm_line(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('PORTMAP ')), '')
def field(l, k):
    if k == 'why': return l.split(' why=', 1)[1] if ' why=' in l else ''   # (the reason has spaces: the rest of the line)
    m = re.search(r'\b%s=(\S+)' % k, l); return m.group(1) if m else ''
def wait(fn, cap, step=0.25):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = fn()
        if v: return round(time.time() - t0, 1), v
        time.sleep(step)
    return None, fn()
def box_counts(log):   # natbox's last status line's counters
    try: last = [l for l in open(log).read().splitlines() if 'maps=' in l][-1]
    except (OSError, IndexError): return {}
    return {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', last)}
def transfer(port, seconds=2):
    try: c = socket.create_connection(('127.0.0.1', port), timeout=10)
    except OSError: return False
    c.settimeout(20); sent = bytearray(); got = bytearray()
    def rd():
        while True:
            try: d = c.recv(1 << 20)
            except Exception: break
            if not d: break
            got.extend(d)
    th = threading.Thread(target=rd); th.start(); t0 = time.time(); k = 0
    while time.time() - t0 < seconds:
        b = hashlib.sha256(str(k).encode()).digest() * 64; k += 1
        try: c.sendall(b)
        except Exception: break
        sent.extend(b); time.sleep(0.005)
    t1 = time.time()
    while len(got) < len(sent) and time.time() - t1 < 20: time.sleep(0.1)
    c.close(); th.join(2)
    return bytes(got) == bytes(sent) and len(sent) > 50000
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(16)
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
def keys(tag):
    pub = {}
    for role in ('pc', 'mac'):
        k = 'pk_%s_%s' % (tag, role)
        for f in (k, k + '.%s.partners' % role, k + '.relays'):
            if os.path.exists(os.path.join(HERE, f)): os.remove(os.path.join(HERE, f))
        pub[role] = subprocess.run([BIN, '--make-keys', k], capture_output=True, text=True, cwd=HERE).stdout.split('public key ')[1].split()[0]
    open(os.path.join(HERE, 'pp_%s_pc' % tag), 'w').write('mac %s\n' % pub['mac'])
    open(os.path.join(HERE, 'pp_%s_mac' % tag), 'w').write('pc %s\n' % pub['pc'])
def home(h, pmp, *extra):
    log = os.path.join(OUT, 'natbox-%d.log' % h)
    p = start([sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47300 + h), '--map', 'apdm', '--filter', 'apdf', '--hairpin', '0', '--pp', '0',
               '--life', '120', '--pmp', pmp, '--log', log] + list(extra), os.path.join(OUT, 'natbox-%d.out' % h))
    return p, log
def node(tag, role, h, n, lp, portmap, env=None):
    seek = 'lab mac pc allow %d' % ECHO if role == 'mac' else 'lab pc mac map 127.0.0.1:%d=%d' % (lp, ECHO)
    udp = 42300 + 10 * n; c = 43300 + 10 * n
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--relay', '127.0.0.1:%d' % RELAYP,
            '--bind', '127.%d.0.%d' % (h, 2 + n % 200), '--keys', 'pk_%s_%s' % (tag, role), '--peers', 'pp_%s_%s' % (tag, role), '--seek', seek] + (['--portmap', 'on'] if portmap else [])
    e = {'MTL_NATBOX': '127.0.0.1:%d' % (47300 + h)}; e.update(env or {})
    p = start(args, os.path.join(OUT, '%s-%s-%d.out' % (tag, role, n)), e); return p, c
def sess(port): return next((l for l in ctl(port, 'status').splitlines() if l.startswith('SESSION lab ')), '')
up = lambda l: ': up |' in l and 'sealed=yes' in l
def kill(*ps):
    for p in ps:
        try: p.kill()
        except Exception: pass

echo_srv(ECHO)
dht = start([sys.executable, 'fake_dht.py', '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], os.path.join(OUT, 'dht.out'))
stun = start([sys.executable, 'stun_fake.py', str(STUNP)], os.path.join(OUT, 'stun.out'))
kr = os.path.join(HERE, 'pk_relay')
if os.path.exists(kr): os.remove(kr)
subprocess.run([BIN, '--make-keys', kr], capture_output=True, cwd=HERE)
relay = start([BIN, '--udp', str(RELAYP), '--ctl', '127.0.0.1:%d' % (RELAYP + 100), '--keys', kr, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], os.path.join(OUT, 'relay.out'),
              {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
time.sleep(0.7)
case_n = [0]
def pair(name, pmp, portmap, extra=()):   # a (pmp, portmap) and b (symmetric, no pmp): up, the path, a transfer
    case_n[0] += 1; i = case_n[0]; tag = 'c%d' % i; keys(tag); ha, hb = 70 + 2 * i, 71 + 2 * i
    na, la = home(ha, pmp, *extra); nb_, lb = home(hb, 'none'); time.sleep(0.6); lp = 31300 + i
    B, cb = node(tag, 'mac', hb, 10 * i + 1, lp, False); time.sleep(0.5)
    Aa, ca = node(tag, 'pc', ha, 10 * i + 2, lp, portmap)
    t_up, l = wait(lambda: (lambda x: x if up(x) else '')(sess(cb)), 45)
    # (round 271's first run: UPnP comes after PCP's and NAT-PMP's tries, ~8 s: the mapping is waited for, then b's path to it)
    t_pm, pl = wait(lambda: (lambda x: x if field(x, 'state') in ('mapped', 'none') or not portmap else '')(pm_line(ca)), 20)
    ext = field(pl, 'ext')
    t_nom, lb_ = wait(lambda: (lambda x: x if (ext not in ('', '-') and field(x, 'nom').endswith(ext)) or not portmap else '')(sess(cb)), 20)
    time.sleep(1); lb_ = sess(cb)
    nom = field(lb_, 'nom'); via = field(lb_, 'via'); tr = transfer(lp) if t_up is not None else False
    r = dict(up=t_up, pm=pl, ext=ext, nom=nom, via=via, transfer=tr, box=box_counts(la), ca=ca, A=Aa, B=B, boxes=(na, nb_), la=la)
    print('   %s: up %s, mapped %s, b on it %s; a: %s; b: nom=%s via=%s; transfer %s' % (name, t_up, t_pm, t_nom, pl[:140], nom, via, tr), flush=True)
    return r
try:
    if want('PM1'):
        base = pair('PM1 baseline (no owner\'s yes)', 'pcp', False); kill(base['A'], base['B'], *base['boxes'])
        r = pair('PM1', 'pcp', True)
        direct = r['ext'] != '-' and r['ext'] != '' and r['nom'].endswith(r['ext']) and r['via'] != 'relay'   # (round 271's first run: "split" is the session's two doors, direct too)
        check('PM1 PCP: a mapped, b\'s path is a\'s opened port (direct), a transfer intact; without the yes: %s' % (base['via'] or 'not up'),
              field(r['pm'], 'state') == 'mapped' and field(r['pm'], 'proto') == 'PCP' and r['up'] is not None and direct and r['transfer'], '(nom %s, ext %s)' % (r['nom'], r['ext']))
        kill(r['A'], r['B'], *r['boxes'])
    if want('PM2'):
        r = pair('PM2', 'natpmp', True)
        check('PM2 NAT-PMP after PCP\'s version error: mapped, up, b\'s path a\'s opened port', field(r['pm'], 'state') == 'mapped' and field(r['pm'], 'proto') == 'NAT-PMP' and r['up'] is not None and r['nom'].endswith(r['ext']) and r['transfer'])
        kill(r['A'], r['B'], *r['boxes'])
    if want('PM3'):
        r = pair('PM3', 'upnp', True)
        check('PM3 UPnP IGD: mapped, up, b\'s path a\'s opened port', field(r['pm'], 'state') == 'mapped' and field(r['pm'], 'proto') == 'UPnP' and r['up'] is not None and r['nom'].endswith(r['ext']) and r['transfer'])
        # PM7 (UPnP): a clean stop deletes it
        ctl(r['ca'], 'quit'); time.sleep(6.5); bc = box_counts(r['la'])
        check('PM7 UPnP: a clean stop deletes the mapping', bc.get('pmp_deleted', 0) >= 1 and 'deleted (a clean stop)' in open(os.path.join(OUT, 'c%d-pc-%d.out' % (case_n[0], 10 * case_n[0] + 2))).read(), '(%s)' % bc.get('pmp_deleted'))
        kill(r['A'], r['B'], *r['boxes'])
    def single(name, pmp, portmap, extra=(), env=None, settle=14):   # one node alone in its home
        case_n[0] += 1; i = case_n[0]; tag = 'c%d' % i; keys(tag); h = 70 + 2 * i
        nb1, log = home(h, pmp, *extra); time.sleep(0.6)
        p, c = node(tag, 'pc', h, 10 * i + 2, 31300 + i, portmap, env)
        return p, c, nb1, log, os.path.join(OUT, 'c%d-pc-%d.out' % (i, 10 * i + 2))
    if want('PM4'):
        p, c, nb1, log, out = single('PM4', 'none', True)
        t, l = wait(lambda: (lambda x: x if field(x, 'state') == 'none' else '')(pm_line(c)), 20)
        time.sleep(5.5); n1 = box_counts(log).get('pmp_asked', -1) + box_counts(log).get('ssdp_asked', 0); time.sleep(10.5); n2 = box_counts(log).get('pmp_asked', -1) + box_counts(log).get('ssdp_asked', 0)
        check('PM4 no protocol answers: none (after PCP, NAT-PMP and UPnP), nothing more asked', t is not None and t <= 12 and n1 == n2 and n1 > 0, '(none after %s s: %s; asked %d, then %d)' % (t, field(l, 'why'), n1, n2))
        kill(p, nb1)
    if want('PM5'):
        p, c, nb1, log, out = single('PM5', 'pcp', True, env={'MTL_PORTMAP_LEASE': '20'})
        t, l = wait(lambda: (lambda x: x if field(x, 'state') == 'mapped' else '')(pm_line(c)), 10)
        time.sleep(28); l2 = pm_line(c); bc = box_counts(log)
        check('PM5 the renewal at half the lease (20 s): still mapped after 28 s, renewed', t is not None and field(l2, 'state') == 'mapped' and bc.get('pmp_renewed', 0) >= 2, '(renewed %s times; %s)' % (bc.get('pmp_renewed'), l2[:90]))
        # PM7 (PCP): a clean stop deletes it
        ctl(c, 'quit'); time.sleep(5.5); bc = box_counts(log)
        check('PM7 PCP: a clean stop deletes the mapping', bc.get('pmp_deleted', 0) >= 1 and 'deleted (a clean stop)' in open(out).read(), '(%s)' % bc.get('pmp_deleted'))
        kill(p, nb1)
    if want('PM6'):
        p, c, nb1, log, out = single('PM6', 'pcp', True, extra=('--pmp-reset', '5'), env={'MTL_PORTMAP_LEASE': '20'})
        t, l = wait(lambda: (lambda x: x if field(x, 'state') == 'mapped' else '')(pm_line(c)), 10)
        time.sleep(14); l2 = pm_line(c); o = open(out).read()
        check('PM6 the router restarts (its epoch from 0): seen at the renewal, mapped again', t is not None and 'the router restarted' in o and field(l2, 'state') == 'mapped', '(%s)' % l2[:90])
        kill(p, nb1)
    if want('PM8'):
        p, c, nb1, log, out = single('PM8', 'pcp', False)
        time.sleep(15); bc = box_counts(log)
        check('PM8 without the owner\'s yes: not one packet to 5351 or 1900, no listener for announcements (P7)', bc.get('pmp_asked', -1) == 0 and bc.get('ssdp_asked', -1) == 0 and pm_line(c) == '' and bc.get('ann_members', 0) == 0,
              '(%s, %s, listeners %s)' % (bc.get('pmp_asked'), bc.get('ssdp_asked'), bc.get('ann_members')))
        kill(p, nb1)
    if want('PM9'):
        p, c, nb1, log, out = single('PM9', 'pcp', True, extra=('--pmp-cgnat', '1'))
        t, l = wait(lambda: (lambda x: x if field(x, 'state') == 'none' else '')(pm_line(c)), 10); time.sleep(5.5); bc = box_counts(log)
        check('PM9 behind another router: no candidate, the mapping deleted', t is not None and 'behind another' in l and field(l, 'ext') == '-' and bc.get('pmp_deleted', 0) >= 1, '(%s)' % l[:120])
        kill(p, nb1)
    if want('PM10'):
        p, c, nb1, log, out = single('PM10', 'upnp', True, extra=('--pmp-perm-only', '1'))
        t, l = wait(lambda: (lambda x: x if field(x, 'state') == 'none' else '')(pm_line(c)), 20); time.sleep(5.5); bc = box_counts(log)
        check('PM10 a router that maps only without an end: no mapping', t is not None and '725' in l and bc.get('pmp_permanent', -1) == 0 and bc.get('pmp_granted', -1) == 0, '(%s)' % l[:120])
        kill(p, nb1)
    # v9.3f (plan 02's 02.3, B.34): a member relay behind a router that mapped a port. Run on v9.3f and later, or when
    # named in --only (the test of the test on an older binary)
    _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
    _ml = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); V93F = bool(_ml) and (int(_ml.group(1)), int(_ml.group(2)), _ml.group(3)) >= (9, 3, 'f')
    def want_ra(n): return (n in A.only.split(',')) if A.only else V93F
    def relay_name(): return hashlib.sha256(b'COMMON relay v1').digest()[:20]
    def dht_peers(ih):   # get_peers at each fake DHT node: the addresses stored for ih
        got = set()
        for pt in (DHTP, DHTP + 1, DHTP + 2):
            q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); q.settimeout(1.0)
            try:
                q.sendto(b'd1:ad2:id20:' + b'T' * 20 + b'9:info_hash20:' + ih + b'e1:q9:get_peers1:t2:pq1:y1:qe', ('127.0.0.1', pt))
                d, _ = q.recvfrom(65536); i = d.find(b'6:valuesl')
                if i >= 0:
                    j = i + 9
                    while d[j:j + 1] != b'e':
                        c_ = d.index(b':', j); n_ = int(d[j:c_]); v = d[c_ + 1:c_ + 1 + n_]; j = c_ + 1 + n_
                        if len(v) == 6: got.add((socket.inet_ntoa(v[:4]), int.from_bytes(v[4:], 'big')))
            except (OSError, ValueError): pass
            q.close()
        return got
    def rline(c): return next((l for l in ctl(c, 'status').splitlines() if l.startswith('relay: ')), '')
    if want_ra('PM11') or want_ra('PM12') or want_ra('PM13'):   # a second STUN at 127.0.0.2: a hard router is told by two answers
        start([sys.executable, 'stun_fake.py', str(STUNP), '127.0.0.2'], os.path.join(OUT, 'stun2.out')); time.sleep(0.4)
    RENV = {'MTL_TEST_RELAY_TRIAL_S': '40', 'MTL_TEST_RELAY_ANN_S': '3', 'MTL_TEST_RELAY_PROOF_S': '300', 'MTL_TEST_RELAY_RETRY_S': '600'}
    def relay_member(mp, pmp='pcp', extra=(), env=None):   # a member relay alone in its home (the default offer, its router's mapping asked)
        case_n[0] += 1; i = case_n[0]; h = 70 + 2 * i; tag = 'r%d' % i
        k = 'pk_%s_m' % tag; kx = 'pk_%s_x' % tag
        for f in (k, kx, k + '.relays', kx + '.relays'):
            if os.path.exists(os.path.join(HERE, f)): os.remove(os.path.join(HERE, f))
        subprocess.run([BIN, '--make-keys', k], capture_output=True, cwd=HERE)
        px = subprocess.run([BIN, '--make-keys', kx], capture_output=True, text=True, cwd=HERE).stdout.split('public key ')[1].split()[0]
        open(os.path.join(HERE, 'pp_%s_m' % tag), 'w').write('x %s\n' % px)
        log = os.path.join(OUT, 'natbox-%d.log' % h)
        nb = start([sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47300 + h), '--map', mp, '--filter', 'apdf', '--hairpin', '0', '--pp', '0',
                    '--life', '120', '--pmp', pmp, '--log', log] + list(extra), os.path.join(OUT, 'natbox-%d.out' % h))
        time.sleep(0.6); udp = 42300 + 10 * i; c = 43300 + 10 * i
        e = {'MTL_NATBOX': '127.0.0.1:%d' % (47300 + h)}; e.update(RENV); e.update(env or {})
        pm = start([BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP, '--stun2', '127.0.0.2:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP,
                    '--bind', '127.%d.0.2' % h, '--keys', k, '--peers', 'pp_%s_m' % tag] + (['--portmap', 'on'] if pmp != 'none' else []), os.path.join(OUT, '%s-m.out' % tag), e)
        return pm, c, nb, h, i
    def stranger(i):   # a node in a port-restricted home that looks for a partner who is not there: it registers with every relay the DHT names
        h = 71 + 2 * i; tag = 's%d' % i; k = 'pk_%s_s' % tag; kx = 'pk_%s_sx' % tag
        for f in (k, kx, k + '.relays', kx + '.relays'):
            if os.path.exists(os.path.join(HERE, f)): os.remove(os.path.join(HERE, f))
        subprocess.run([BIN, '--make-keys', k], capture_output=True, cwd=HERE)
        px = subprocess.run([BIN, '--make-keys', kx], capture_output=True, text=True, cwd=HERE).stdout.split('public key ')[1].split()[0]
        open(os.path.join(HERE, 'pp_%s_s' % tag), 'w').write('d %s\n' % px)
        log = os.path.join(OUT, 'natbox-%d.log' % h)
        nb = start([sys.executable, 'natbox.py', '--home', str(h), '--inside', str(47300 + h), '--map', 'eim', '--filter', 'apdf', '--hairpin', '1', '--life', '120', '--log', log], os.path.join(OUT, 'natbox-%d.out' % h))
        time.sleep(0.6); udp = 42300 + 10 * i + 5; c = 43300 + 10 * i + 5
        ps = start([BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % c, '--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--bind', '127.%d.0.2' % h,
                    '--keys', k, '--peers', 'pp_%s_s' % tag, '--seek', 'lab s d allow %d' % ECHO], os.path.join(OUT, '%s-s.out' % tag), {'MTL_NATBOX': '127.0.0.1:%d' % (47300 + h)})
        return ps, nb
    if want_ra('PM11'):
        pm, c, nb, h, i = relay_member('eim', extra=('--pmp-inbound-only', '1'))   # B.34's router: the opened port lets the world in, the node's own packets go out by the ordinary mapping
        t_pm, pl = wait(lambda: (lambda x: x if field(x, 'state') == 'mapped' else '')(pm_line(c)), 20); ext = field(pl, 'ext')
        ps, snb = stranger(i)
        t, rl = wait(lambda: (lambda x: x if x.startswith('relay: PROVED') else '')(rline(c)), 60)
        port = int(ext.rsplit(':', 1)[1]) if ':' in ext else -1; peers = dht_peers(relay_name())
        mine = sorted(pt for ip, pt in peers if ip == '127.0.0.%d' % h); rl = rline(c)
        check('PM11 a member relay behind a port-restricted router that mapped a port: PROVED, the DHT holds the mapped port (RA-I1)',
              t is not None and port in mine and (' announced=' not in rl or field(rl, 'announced').endswith(':%d' % port)), '(mapped %s; PROVED after %s s; the DHT holds %s for it; %s)' % (ext, t, mine, rl[:60]))
        kill(pm, nb, ps, snb)
    if want_ra('PM12'):
        pm, c, nb, h, i = relay_member('apdm', extra=('--pmp-inbound-only', '1'))
        t_pm, pl = wait(lambda: (lambda x: x if field(x, 'state') == 'mapped' else '')(pm_line(c)), 20)
        ps, snb = stranger(i)
        t, rl = wait(lambda: (lambda x: x if x.startswith('relay: PROVED') else '')(rline(c)), 60)
        kill(pm, nb, ps, snb)
        pm2, c2, nb2, h2, i2 = relay_member('apdm', pmp='none')
        t2, rl2 = wait(lambda: (lambda x: x if x.startswith('relay: NO') and 'another public port for every destination' in x else '')(rline(c2)), 30)   # (the why of a hard router: section 16's words)
        check('PM12 a hard router with a live mapping: PROVED; the same router without a mapping: NO, hard', t is not None and t2 is not None,
              '(mapped %s; PROVED after %s s | without: %s)' % (field(pl, 'ext'), t, (rl2 or rline(c2))[:70]))
        kill(pm2, nb2)
    if want_ra('PM13'):
        pm, c, nb, h, i = relay_member('eim', extra=('--pmp-reset', '30', '--pmp-inbound-only', '1'), env={'MTL_PORTMAP_LEASE': '20'})   # (a short lease: the restart is seen at the renewal; round 305: 3600 s saw nothing in 40 s)
        t_pm, pl = wait(lambda: (lambda x: x if field(x, 'state') == 'mapped' else '')(pm_line(c)), 20); ext0 = field(pl, 'ext'); tr0 = field(rline(c), 'trials')
        time.sleep(30 - min(30, t_pm or 0) + 2)
        t, l = wait(lambda: (lambda x: x if 'the router restarted' in open(os.path.join(OUT, 'r%d-m.out' % i), errors='replace').read() and field(x, 'state') == 'mapped' else '')(pm_line(c)), 40)
        time.sleep(1.5); ext1 = field(pm_line(c), 'ext'); rl = rline(c); tr1 = field(rl, 'trials')
        moved_ok = (ext1 == ext0) or (tr1 != tr0)
        check('PM13 the router restarts: mapped again after the renewal, the relay announced at the mapping (RA-I1), a new trial if the port moved (RA-I2)',
              t is not None and field(rl, 'announced') == ext1 and moved_ok, '(before %s, after %s; announced %s; trials %s -> %s)' % (ext0, ext1, field(rl, 'announced'), tr0, tr1))
        kill(pm, nb)
    # v9.3m (B.39): the router's restart seen at once, with the default lease (no MTL_PORTMAP_LEASE). Run on v9.3m and
    # later, or when named in --only (the test of the test on an older binary: PM14-PM16 fail there)
    V93M = bool(_ml) and (int(_ml.group(1)), int(_ml.group(2)), _ml.group(3)) >= (9, 3, 'm')
    def want_an(n): return (n in A.only.split(',')) if A.only else V93M
    def box_times(log, what):   # the times of natbox's log lines of one kind ("ROUTER RESTART", "PMP GRANT")
        try: return [float(l.split()[0]) for l in open(log).read().splitlines() if what in l]
        except (OSError, ValueError): return []
    def restart_seen(name, pmp, extra, cap, reason):   # the router restarts 20 s after natbox's start: its port opened again within cap s
        p, c, nb1, log, out = single(name, pmp, True, extra=extra)
        t, l = wait(lambda: (lambda x: x if field(x, 'state') == 'mapped' else '')(pm_line(c)), 15)
        wait(lambda: box_times(log, 'ROUTER RESTART'), 40)
        rs = box_times(log, 'ROUTER RESTART')
        wait(lambda: [x for x in box_times(log, 'PMP GRANT') if rs and x > rs[0]], cap + 3)
        gs = [x for x in box_times(log, 'PMP GRANT') if rs and x > rs[0]]; dt = round(gs[0] - rs[0], 1) if gs and rs else None
        time.sleep(1.0); o = open(out, errors='replace').read(); l2 = pm_line(c)
        ok = t is not None and field(l, 'listen') == '5350' and dt is not None and dt <= cap and reason in o and field(l2, 'state') == 'mapped'
        kill(p, nb1)
        return ok, '(mapped %s s after the start; opened again %s s after the restart (at most %s); the log says why: %s; %s)' % (t, dt, cap, reason in o, l2[:150])
    if want_an('PM14'):
        ok, det = restart_seen('PM14', 'pcp', ('--pmp-reset', '20', '--pmp-announce', '1'), 6.0, 'the router restarted (its announcement')
        check('PM14 PCP: the router announces its restart: asked again at once, not at the renewal (30 minutes)', ok, det)
    if want_an('PM15'):
        ok, det = restart_seen('PM15', 'natpmp', ('--pmp-reset', '20', '--pmp-announce', '1'), 6.0, 'the router restarted (its announcement')
        check('PM15 NAT-PMP: the router announces its restart: asked again at once', ok, det)
    if want_an('PM16'):
        ok, det = restart_seen('PM16', 'pcp', ('--pmp-reset', '20', '--reset-maps', '1'), 32.0, 'our outside address moved (STUN)')
        check('PM16 a router that announces nothing but forgets its table: our STUN answer moves, asked again', ok, det)
    if want_an('PM17'):
        p, c, nb1, log, out = single('PM17', 'pcp', True, extra=('--pmp-announce-spoof', '1'))
        t, l = wait(lambda: (lambda x: x if field(x, 'state') == 'mapped' else '')(pm_line(c)), 8)
        time.sleep(max(0.0, 16.5 - (t or 0) - 0.6)); bc = box_counts(log); l2 = pm_line(c); o = open(out, errors='replace').read()
        ok = t is not None and int(field(l2, 'ann_bad') or -1) >= 1 and field(l2, 'ann_acted') == '0' and 'asked again' not in o and bc.get('ann_sent', 0) >= 1 and bc.get('pmp_granted', -1) == 1 and bc.get('pmp_renewed', -1) == 0
        check('PM17 a forged announcement (another address of the home): ignored, counted, nothing asked (P8)', ok,
              '(ann_bad %s, ann_acted %s; natbox sent %s, granted %s, renewed %s)' % (field(l2, 'ann_bad'), field(l2, 'ann_acted'), bc.get('ann_sent'), bc.get('pmp_granted'), bc.get('pmp_renewed')))
        kill(p, nb1)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    for f in os.listdir(HERE):
        if f.startswith(('pk_c', 'pp_c', 'pk_r', 'pp_r', 'pk_s', 'pp_s')) or f.startswith('pk_relay'):
            try: os.remove(os.path.join(HERE, f))
            except OSError: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
