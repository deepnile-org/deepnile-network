# natbox: one emulated home router with real address translation (docs\link-path-spec.md section 9; RFC 4787).
# The home's nodes (mt-node with MTL_NATBOX=127.0.0.1:INSIDE and --bind 127.H.0.x) send every packet to INSIDE framed as
# "NB1" | ttl | dest IPv4 | dest port | packet, and take every packet from INSIDE framed as "NB1" | src IPv4 | src port |
# packet. Outside, the home is the public address 127.0.0.H: each mapping is a real UDP socket bound there.
#   mapping  eim (one public port a socket), adm (one a destination IP), apdm (one a destination IP and port: "symmetric")
#   filter   eif (anything in), adf (in from an IP the mapping sent to), apdf (from an IP and port it sent to)
#   hairpin  1: a packet to the home's own public address comes back in, translated; 0: it is lost
#   life     seconds a mapping lives after its last packet out
#   pp       1: the public port is the inside port when free (port preservation)
#   q133     1: round 133's quirk: a pair whose first packet came from outside eats every packet of ours on it (until it
#            has been quiet 5 s, or 120 s once we tried)
#   openers  1: packets of TTL 2 or less arrive when the path is short (a hairpin); 0: they die at the next router
#   bcast    1: the home's broadcast reaches its other nodes; 0: it is lost (as between the lab's PC and Mac)
#   bcast-echo 1: the sender's own broadcast comes back to it too, as a real stack loops it back (mt-node v9.3l's
#            own_echo, link-security-spec 8b); 0 (the default): it does not
#   pmp      the router opens a port on request (link-path-spec section 15): none (no answer, as most homes), pcp
#            (RFC 6887), natpmp (RFC 6886: it answers PCP with "unsupported version"), upnp (IGD: SSDP, then HTTP/SOAP at
#            127.H.0.254:49000+H); the router is 127.H.0.254 (port 5351); every request is counted, answered or not
#   pmp-cgnat 1: the router is behind another one: the external address it gives is 100.64.H.1 and nothing comes in
#   pmp-perm-only 1: (upnp) it maps only without an end (error 725 for a lease)
#   pmp-reset S: the router restarts once, S seconds after the start: its opened ports gone, its epoch from 0
#   pmp-announce 1: (v9.3m, link-path-spec 15) the restart is told to every node listening on 224.0.0.1:5350 (a node's
#            "NB1" to that address says where it listens): PCP's ANNOUNCE (or NAT-PMP's public-address response with
#            --pmp natpmp), five times over 4 s, from 127.H.0.254:5351
#   reset-maps 1: (v9.3m) the restart also forgets every ordinary mapping (a real router loses its whole table)
#   pmp-announce-spoof 1: (v9.3m) one announcement with epoch 0 from another address of the home (127.H.0.99:5351), 10 s
#            after the start: a node must ignore it
#   spoof-src IP: (v9.3m, test_forgedj.py) every packet out leaves from IP (a forged source: a victim's address); what
#            comes back to IP is counted (spoof_in, spoof_in_b, spoof_c: cookie replies "MTL3C", spoof_c_burst: the
#            most of them to one port from one sender within 0.9 s, spoof_other) and never delivered inside
#   delay MS: every packet it sends out waits MS first (the internet's trip; order kept; the LAN and a hairpin not delayed)
#   dump PATH: (round 441, test_meet's M4) every packet the home carries, both ways, its payload appended to PATH after a 2-byte
#            length (big-endian): what an observer of the home's line sees
#   open-file PATH: (round 432, open item G.19 (c)) once PATH exists the router opens: it maps once a socket (eim) and lets
#            anything in (eif), its quirks off (q133 0); the mappings it holds stay, a new packet out makes an eim one; said once
#            in --log ("ROUTER OPENED")
# Every packet's fate is counted; a status line is written to --log every 5 s. out_b and inb_b: the bytes that crossed
# the router out and in (each packet's payload and 28 bytes of headers, as mt-node v9.3l's meter counts them).
#   python natbox.py --home 11 --inside 47011 --map eim --filter apdf --hairpin 1 --life 120 --pp 1 --q133 0 --openers 0 --bcast 0
import argparse, selectors, socket, struct, time, threading, queue, re, http.server, heapq, itertools
import os   # (round 432: --open-file)

ap = argparse.ArgumentParser()
ap.add_argument('--home', type=int, required=True)
ap.add_argument('--inside', type=int, required=True)
ap.add_argument('--map', default='eim', choices=['eim', 'adm', 'apdm'])
ap.add_argument('--filter', default='apdf', choices=['eif', 'adf', 'apdf'])
ap.add_argument('--hairpin', type=int, default=1)
ap.add_argument('--life', type=float, default=120)
ap.add_argument('--pp', type=int, default=1)
ap.add_argument('--q133', type=int, default=0)
ap.add_argument('--openers', type=int, default=0)
ap.add_argument('--bcast', type=int, default=0)
ap.add_argument('--bcast-echo', type=int, default=0)   # (v9.3l) the sender's own broadcast back to it
ap.add_argument('--lan', type=int, default=1)   # 0: the home's nodes cannot reach each other directly (a firewall, AP isolation: the lab's PC and Mac)
ap.add_argument('--log', default='')
ap.add_argument('--pmp', default='none', choices=['none', 'pcp', 'natpmp', 'upnp'])
ap.add_argument('--pmp-cgnat', type=int, default=0)
ap.add_argument('--pmp-perm-only', type=int, default=0)
ap.add_argument('--pmp-reset', type=float, default=0)
ap.add_argument('--pmp-announce', type=int, default=0)        # (v9.3m) the restart announced to the listeners on 224.0.0.1:5350
ap.add_argument('--reset-maps', type=int, default=0)          # (v9.3m) the restart forgets the ordinary mappings too
ap.add_argument('--pmp-announce-spoof', type=int, default=0)  # (v9.3m) one forged announcement from 127.H.0.99:5351 at 10 s
ap.add_argument('--spoof-src', default='')                    # (v9.3m) every packet out from this address; what comes back is counted, never delivered
ap.add_argument('--pmp-inbound-only', type=int, default=0)   # 17 Nov (open item B.34's case): an opened port lets the world in, but the inner port still goes OUT by its ordinary mapping (a UPnP port forward with the router's own SNAT), except the answers to a flow that came in by the opened port (the router's connection tracking: round 305b); 0: out by the opened port too (PCP's MAP)
ap.add_argument('--open-file', default='')   # (round 432) the router opens once this file exists
ap.add_argument('--dump', default='')   # (round 441) every packet carried, both ways, appended here
ap.add_argument('--cut-file', default='')   # (round 443) while this file exists nothing crosses the home, either way (counted: cut)
ap.add_argument('--hosts', type=int, default=0)   # (round 806) the home's first N node addresses known from the start (the broadcast reaches them)
ap.add_argument('--delay', type=float, default=0.0)   # v9.1 (round 276b): ms on every packet sent out to the internet (as between real homes)
A = ap.parse_args()
PUB = '127.0.0.%d' % A.home
def mine(ip): p = ip.split('.'); return p[0] == '127' and int(p[1]) == A.home
def any_home(ip): p = ip.split('.'); return p[0] == '127' and int(p[1]) >= 10
sel = selectors.DefaultSelector()
inside = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); inside.bind(('127.0.0.1', A.inside)); inside.setblocking(False)
sel.register(inside, selectors.EVENT_READ, None)
C = dict(out=0, out_b=0, inb_b=0, lan=0, bcast=0, bcast_lost=0, hairpin=0, hairpin_lost=0, filtered=0, eaten=0, opener_died=0, inb=0, expired=0, other_home=0,
         pmp_asked=0, ssdp_asked=0, upnp_asked=0, pmp_granted=0, pmp_renewed=0, pmp_deleted=0, pmp_expired=0, pmp_permanent=0, pmp_refused=0, ann_members=0, ann_sent=0)
if A.spoof_src: C.update(spoof_in=0, spoof_in_b=0, spoof_c=0, spoof_c_burst=0, spoof_other=0)
SRC = A.spoof_src or PUB   # (v9.3m) where the mappings' sockets are bound: the home's public address, or a forged one
ann_listeners = {}         # (v9.3m) the home's nodes listening for the router's announcements: inner -> when it said so
known = set()   # the home's node IPs seen from inside (for the broadcast)
for _i in range(A.hosts): known.add('127.%d.0.%d' % (A.home, 2 + _i))   # (round 806: --hosts)

class Mapping:
    def __init__(s, inner, key):
        s.inner, s.key, s.t_out = inner, key, time.time()
        s.sent_ips, s.sent_eps, s.pairs = set(), set(), {}   # pairs: ep -> [state, t_touch] (q133: 'ours', 'theirs', 'tried')
        s.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        port = inner[1] if A.pp else 0
        try: s.sock.bind((SRC, port))
        except OSError: s.sock.bind((SRC, 0))
        s.sock.setblocking(False); s.ext = s.sock.getsockname()
        sel.register(s.sock, selectors.EVENT_READ, s)
    def close(s):
        try: sel.unregister(s.sock)
        except Exception: pass
        s.sock.close()
maps, by_ext = {}, {}

def mkey(dest):
    return None if A.map == 'eim' else (dest[0] if A.map == 'adm' else dest)

def mapping(inner, dest, tn):
    k = (inner, mkey(dest)); m = maps.get(k)
    if m and tn - m.t_out > A.life:
        C['expired'] += 1; by_ext.pop(m.ext, None); m.close(); del maps[k]; m = None
    if not m:
        m = Mapping(inner, k); maps[k] = m; by_ext[m.ext] = m
    return m

def q_state(m, ep, tn):
    st = m.pairs.get(ep)
    if st and st[0] != 'ours' and tn - st[1] > (5 if st[0] == 'theirs' else 120): del m.pairs[ep]; st = None
    return st

DUMP = [None]   # (round 441, --dump)
def dump(payload):
    if not A.dump: return
    if DUMP[0] is None: DUMP[0] = open(A.dump, 'ab')
    DUMP[0].write(struct.pack('!H', len(payload) & 0xffff) + payload); DUMP[0].flush()
def cut_now():   # (round 443, --cut-file)
    if A.cut_file and os.path.exists(A.cut_file): C['cut'] = C.get('cut', 0) + 1; return True
    return False
def to_inner(inner, src, payload):
    if cut_now(): return   # (round 443)
    dump(payload)   # (round 441)
    inside.sendto(b'NB1' + socket.inet_aton(src[0]) + struct.pack('!H', src[1]) + payload, inner)

def allowed_in(m, src, tn):
    if getattr(m, 'pm', False): return tn < m.t_end   # a port opened on request: anything comes in while it lives
    if tn - m.t_out > A.life: return False
    if A.filter == 'adf' and src[0] not in m.sent_ips: return False
    if A.filter == 'apdf' and src not in m.sent_eps: return False
    return True

def note_in(m, src, tn):
    if not A.q133 or getattr(m, 'pm', False): return
    st = q_state(m, src, tn)
    if st is None: m.pairs[src] = ['theirs', tn]
    else: st[1] = tn

def outbound(inner, ttl, dest, payload, tn):
    if cut_now(): return   # (round 443: the home cut, its packets out lost too)
    dump(payload)   # (round 441: what leaves the home, before any rule)
    known.add(inner[0])
    if dest == ('224.0.0.1', 5350): ann_listeners[inner] = tn; C['ann_members'] = len(ann_listeners); return   # (v9.3m) where a node listens for the router's announcements
    if dest == (GW, 5351) or dest == ('239.255.255.250', 1900): pm_request(inner, dest, payload, tn); return   # to the router itself
    if dest[0] == '255.255.255.255' or dest[0] == '239.255.77.80':   # (round 806: the PAKE's group, link-pake-spec 12.1 (a), carried as the broadcast)
        if not A.bcast: C['bcast_lost'] += 1; return
        for ip in known:
            if ip != inner[0] or A.bcast_echo: to_inner((ip, dest[1]), inner, payload); C['bcast'] += 1
        return
    if mine(dest[0]):   # the home network: no router in the way (unless it is closed: --lan 0)
        if not A.lan: C['lan_lost'] = C.get('lan_lost', 0) + 1; return
        to_inner(dest, inner, payload); C['lan'] += 1; return
    if any_home(dest[0]): C['other_home'] += 1; return                        # another home's private address: unroutable
    pmm = pm.get(inner)
    m = pmm if pmm is not None and not isinstance(pmm, Fake) and tn < pmm.t_end and (not A.pmp_inbound_only or tn - pmm.flows.get(dest, -1e9) < A.life) else mapping(inner, dest, tn)   # an opened port: the inner port goes out by it too (PCP's MAP); inbound only: just the answers to what came in by it
    m.t_out = tn; m.sent_ips.add(dest[0]); m.sent_eps.add(dest)   # the attempt opens the filter, eaten or not (as the old in-node model)
    if A.q133:
        st = q_state(m, dest, tn)
        if st and st[0] in ('theirs', 'tried'): st[0] = 'tried'; st[1] = tn; C['eaten'] += 1; return
        m.pairs[dest] = ['ours', tn]
    if dest in by_ext:   # our own public address: a hairpin
        if not A.hairpin or (0 < ttl <= 2 and not A.openers): C['hairpin_lost'] += 1; return
        m2 = by_ext[dest]
        note_in(m2, m.ext, tn)   # round 133's quirk marks the pair even when the filter drops the packet (as the old in-node model did)
        if not allowed_in(m2, m.ext, tn): C['filtered'] += 1; return
        to_inner(m2.inner, m.ext, payload); C['hairpin'] += 1; return
    if 0 < ttl <= 2: C['opener_died'] += 1; return   # it opened our door, and dies at the next router
    if A.delay > 0: heapq.heappush(DQ, (time.time() + A.delay / 1000.0, next(DQN), m.sock, payload, dest)); C['out'] += 1; C['out_b'] += len(payload) + 28; return   # (sent by dq_flush when due)
    try: m.sock.sendto(payload, dest); C['out'] += 1; C['out_b'] += len(payload) + 28
    except OSError as e:   # a real router drops a packet it cannot send; the bad address is logged (it is the node's fault)
        C['bad_dest'] = C.get('bad_dest', 0) + 1
        if A.log:
            with open(A.log, 'a') as f: f.write('%.1f BAD DEST %s:%d from %s:%d (%s)\n' % (tn, dest[0], dest[1], inner[0], inner[1], e))

# --- the delay out (--delay)
DQ = []; DQN = itertools.count()
def dq_flush():
    tn = time.time()
    while DQ and DQ[0][0] <= tn:
        _, _, sk, pl, ds = heapq.heappop(DQ)
        try: sk.sendto(pl, ds)
        except OSError: C['bad_dest'] = C.get('bad_dest', 0) + 1

# --- the router opens a port on request (docs\link-path-spec.md section 15)
GW = '127.%d.0.254' % A.home
HTTP_PORT = 49000 + A.home
T_START = time.time(); T0 = [T_START]   # the router's epoch starts here (--pmp-reset starts it again once)
EXT = ('100.64.%d.1' % A.home) if A.pmp_cgnat else PUB
pm = {}                                 # (inner ip, inner port) -> PMap
pm_q = queue.Queue()                    # UPnP's HTTP thread asks the main loop (only the main loop touches the selector)

class PMap(Mapping):
    pm = True
    def __init__(s, inner, ext_port, exact):
        s.inner, s.key, s.t_out, s.t_end = inner, ('pm', inner), time.time(), 0
        s.sent_ips, s.sent_eps, s.pairs = set(), set(), {}
        s.flows = {}   # --pmp-inbound-only: (a remote address) -> when it last came in by this opened port (the router's connection tracking)
        s.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: s.sock.bind((PUB, ext_port))
        except OSError:
            if exact: s.sock.close(); raise
            s.sock.bind((PUB, 0))
        s.sock.setblocking(False); s.ext = s.sock.getsockname()
        sel.register(s.sock, selectors.EVENT_READ, s)

class Fake:   # behind another router (--pmp-cgnat): this router opens its port, the outer one lets nothing in
    def __init__(s, port): s.ext = (EXT, port or 40000 + A.home); s.t_end = 0

def pm_drop(m):
    pm.pop(m.inner, None)
    if not isinstance(m, Fake): by_ext.pop(m.ext, None); m.close()

def pm_grant(inner, sport, lease, tn, exact=False):   # None: refused (the port is taken: UPnP's 718)
    m = pm.get(inner)
    if lease <= 0 and not (A.pmp == 'upnp' and exact):   # PCP/NAT-PMP: lease 0 deletes
        if m: pm_drop(m); C['pmp_deleted'] += 1
        return None
    if m is not None and exact and m.ext[1] != sport: pm_drop(m); m = None
    if m is None:
        if A.pmp_cgnat: m = Fake(sport)
        else:
            try: m = PMap(inner, sport, exact)
            except OSError: C['pmp_refused'] += 1; return None
            by_ext[m.ext] = m
        m.inner = inner; pm[inner] = m; C['pmp_granted'] += 1
        if A.log:
            with open(A.log, 'a') as f: f.write('%.1f PMP GRANT %s:%d for %s:%d\n' % (tn, m.ext[0], m.ext[1], inner[0], inner[1]))   # (v9.3m: test_portmap's PM14-PM16 time it)
    else: C['pmp_renewed'] += 1
    if lease <= 0: m.t_end = float('inf'); C['pmp_permanent'] += 1   # UPnP's lease 0: no end (never asked by a node: P2)
    else: m.t_end = tn + min(lease, 7200)
    return m

def pcp_hdr(op, result, life, epoch): return struct.pack('!BBBBII', 2, 0x80 | op, 0, result, life, epoch) + b'\0' * 12
def v4m(ip): return b'\0' * 10 + b'\xff\xff' + socket.inet_aton(ip)

def pm_request(inner, dest, b, tn):
    if dest[1] == 1900:
        C['ssdp_asked'] += 1
        if A.pmp == 'upnp' and b[:8] == b'M-SEARCH':
            r = ('HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nEXT:\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n'
                 'USN: uuid:natbox-%d::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nSERVER: natbox UPnP/1.1\r\n'
                 'LOCATION: http://%s:%d/rootDesc.xml\r\n\r\n' % (A.home, GW, HTTP_PORT))
            to_inner(inner, (GW, 1900), r.encode())
        return
    C['pmp_asked'] += 1
    if A.pmp in ('none', 'upnp') or len(b) < 2: return   # no answer on 5351
    epoch = int(tn - T0[0]); src = (GW, 5351)
    if b[0] == 2 and A.pmp == 'natpmp':   # RFC 6887 section 9: a NAT-PMP router answers PCP in its own form, "unsupported version"
        to_inner(inner, src, struct.pack('!BBHI', 0, 128 + (b[1] & 0x7f), 1, epoch)); return
    if b[0] == 0 and A.pmp == 'pcp':      # a PCP router answers NAT-PMP with "unsupported version", in PCP's form
        to_inner(inner, src, pcp_hdr(b[1] & 0x7f, 1, 0, epoch)); return
    if b[0] == 0:                         # NAT-PMP (RFC 6886)
        op = b[1]
        if op == 0: to_inner(inner, src, struct.pack('!BBHI', 0, 128, 0, epoch) + socket.inet_aton(EXT)); return
        if op not in (1, 2) or len(b) < 12: to_inner(inner, src, struct.pack('!BBHI', 0, 128 + op, 5, epoch)); return
        iport, sport, lease = struct.unpack('!HHI', b[4:12])
        if op == 2: to_inner(inner, src, struct.pack('!BBHIHHI', 0, 130, 5, epoch, iport, 0, 0)); return   # TCP: not ours
        m = pm_grant((inner[0], iport), sport, lease, tn)
        to_inner(inner, src, struct.pack('!BBHIHHI', 0, 129, 0, epoch, iport, m.ext[1] if m else 0, min(lease, 7200) if m else 0)); return
    if b[0] == 2:                         # PCP (RFC 6887): MAP only
        op = b[1] & 0x7f
        if op != 1 or len(b) < 60: to_inner(inner, src, pcp_hdr(op, 4 if op != 1 else 3, 0, epoch)); return
        lease = struct.unpack('!I', b[4:8])[0]; nonce = b[24:36]; proto = b[36]; iport, sport = struct.unpack('!HH', b[40:44])
        if b[8:24] != v4m(inner[0]): to_inner(inner, src, pcp_hdr(1, 12, 0, epoch) + nonce + b[36:60]); return   # ADDRESS_MISMATCH
        if proto != 17: to_inner(inner, src, pcp_hdr(1, 9, 0, epoch) + nonce + b[36:60]); return             # UNSUPP_PROTOCOL
        m = pm_grant((inner[0], iport), sport, lease, tn)
        life = min(lease, 7200) if m else 0
        to_inner(inner, src, pcp_hdr(1, 0, life, epoch) + nonce + bytes([17, 0, 0, 0]) + struct.pack('!HH', iport, m.ext[1] if m else 0) + v4m(EXT)); return

def pm_delete_port(ep):   # UPnP's DeletePortMapping: True when one was there
    hit = [m for m in list(pm.values()) if m.ext[1] == ep]
    for m in hit: pm_drop(m); C['pmp_deleted'] += 1
    return bool(hit)

def tag(body, name):
    r = re.search(r'<%s>([^<]*)</%s>' % (name, name), body); return r.group(1) if r else ''

DESC = ('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>'
        '<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>natbox</friendlyName><deviceList>'
        '<device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><deviceList><device>'
        '<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><serviceList><service>'
        '<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>'
        '<controlURL>/ctl/IPConn</controlURL><eventSubURL>/evt/IPConn</eventSubURL><SCPDURL>/WANIPCn.xml</SCPDURL>'
        '</service></serviceList></device></deviceList></device></deviceList></device></root>')

class Upnp(http.server.BaseHTTPRequestHandler):
    def log_message(s, *a): pass
    def reply(s, code, body):
        b = body.encode(); s.send_response(code); s.send_header('Content-Type', 'text/xml; charset="utf-8"'); s.send_header('Content-Length', str(len(b))); s.end_headers(); s.wfile.write(b)
    def soap(s, inner):
        return ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                '<s:Body>%s</s:Body></s:Envelope>' % inner)
    def fault(s, code, desc):
        s.reply(500, s.soap('<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
                            '<errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail></s:Fault>' % (code, desc)))
    def do_GET(s):
        C['upnp_asked'] += 1
        if s.path == '/rootDesc.xml': s.reply(200, DESC)
        else: s.reply(404, '')
    def do_POST(s):
        C['upnp_asked'] += 1
        body = s.rfile.read(int(s.headers.get('Content-Length', '0') or 0)).decode(errors='replace')
        act = (s.headers.get('SOAPAction', '') or '').strip('"').split('#')[-1]
        ns = 'urn:schemas-upnp-org:service:WANIPConnection:1'
        if s.path != '/ctl/IPConn': s.reply(404, ''); return
        if act == 'GetExternalIPAddress':
            s.reply(200, s.soap('<u:GetExternalIPAddressResponse xmlns:u="%s"><NewExternalIPAddress>%s</NewExternalIPAddress></u:GetExternalIPAddressResponse>' % (ns, EXT))); return
        if act in ('AddPortMapping', 'DeletePortMapping'):
            try: ep = int(tag(body, 'NewExternalPort'))
            except ValueError: s.fault(402, 'Invalid Args'); return
            if tag(body, 'NewProtocol').upper() != 'UDP': s.fault(402, 'Invalid Args'); return
            if act == 'DeletePortMapping':
                r = ask(lambda tn: pm_delete_port(ep))
                if r: s.reply(200, s.soap('<u:DeletePortMappingResponse xmlns:u="%s"></u:DeletePortMappingResponse>' % ns))
                else: s.fault(714, 'NoSuchEntryInArray')
                return
            try: ip_ = tag(body, 'NewInternalClient'); iport = int(tag(body, 'NewInternalPort')); lease = int(tag(body, 'NewLeaseDuration') or '0')
            except ValueError: s.fault(402, 'Invalid Args'); return
            if ip_ != s.client_address[0]: s.fault(606, 'Action not authorized'); return   # a client maps only itself
            if A.pmp_perm_only and lease != 0: s.fault(725, 'OnlyPermanentLeasesSupported'); return
            m = ask(lambda tn: pm_grant((ip_, iport), ep, lease, tn, exact=True))
            if m is None: s.fault(718, 'ConflictInMappingEntry'); return
            s.reply(200, s.soap('<u:AddPortMappingResponse xmlns:u="%s"></u:AddPortMappingResponse>' % ns)); return
        s.fault(401, 'Invalid Action')

def ask(fn):   # from UPnP's thread: the main loop runs fn (it alone touches the selector), within 2 s
    box = {}; ev = threading.Event(); pm_q.put((fn, box, ev)); ev.wait(2.0); return box.get('r')

if A.pmp == 'upnp':
    srv = http.server.ThreadingHTTPServer((GW, HTTP_PORT), Upnp); srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
pm_reset_done = [False]
OPENED = [False]   # (round 432, --open-file)
ANN_Q = []   # (v9.3m) the announcements to send: (when, the source or None for the router's own, the epoch or None for the router's clock)
if A.pmp_announce_spoof: ANN_Q.append((T_START + 10, ('127.%d.0.99' % A.home, 5351), 0))
def pm_announce_all(tn, src=None, epoch=None):   # PCP's ANNOUNCE (RFC 6887 14.1.3) or NAT-PMP's public-address response (RFC 6886 3.2.1)
    ep = int(tn - T0[0]) if epoch is None else epoch
    if A.pmp == 'natpmp': b = struct.pack('!BBHI', 0, 128, 0, ep) + socket.inet_aton(EXT)
    else: b = struct.pack('!BBBBII', 2, 0x80, 0, 0, 0, ep) + b'\0' * 12
    for inner in list(ann_listeners): to_inner(inner, src or (GW, 5351), b); C['ann_sent'] += 1
def pm_tick(tn):
    while True:
        try: fn, box, ev = pm_q.get_nowait()
        except queue.Empty: break
        try: box['r'] = fn(tn)
        finally: ev.set()
    for m in list(pm.values()):
        if tn >= m.t_end: pm_drop(m); C['pmp_expired'] += 1
    if A.pmp_reset and not pm_reset_done[0] and tn - T_START >= A.pmp_reset:   # the router restarts: its opened ports gone, its epoch from 0
        pm_reset_done[0] = True; T0[0] = tn
        for m in list(pm.values()): pm_drop(m)
        if A.reset_maps:   # (v9.3m) the whole table gone: the next packet out makes a new mapping
            for m in list(maps.values()): by_ext.pop(m.ext, None); m.close()
            maps.clear()
        if A.pmp_announce: ANN_Q.extend((tn + dt, None, None) for dt in (0.0, 0.25, 0.75, 1.75, 3.75))
        if A.log:
            with open(A.log, 'a') as f: f.write('%.1f ROUTER RESTART: opened ports gone, epoch from 0\n' % tn)
    if A.open_file and not OPENED[0] and os.path.exists(A.open_file):   # (round 432) the router opens mid-run
        OPENED[0] = True; A.map = 'eim'; A.filter = 'eif'; A.q133 = 0
        if A.log:
            with open(A.log, 'a') as f: f.write('%.1f ROUTER OPENED: eim, eif from now on\n' % tn)
    while ANN_Q and min(x[0] for x in ANN_Q) <= tn:   # (v9.3m)
        it = min(ANN_Q, key=lambda x: x[0]); ANN_Q.remove(it); pm_announce_all(tn, it[1], it[2])

SPOOF_T = {}   # (v9.3m) (the forged port, the sender) -> the times of its cookie replies within the last 0.9 s
def spoof_in(m, src, b, tn):   # what comes back to a forged source: counted, never delivered (the attacker never sees it)
    C['spoof_in'] += 1; C['spoof_in_b'] += len(b) + 28
    if b[:5] == b'MTL3C':
        C['spoof_c'] += 1; q = SPOOF_T.setdefault((m.ext[1], src), [])
        q.append(tn); q[:] = [x for x in q if tn - x < 0.9]; C['spoof_c_burst'] = max(C['spoof_c_burst'], len(q))
    else:
        C['spoof_other'] += 1
        if A.log:
            with open(A.log, 'a') as f: f.write('%.1f SPOOF OTHER from %s:%d %r (%d bytes)\n' % (tn, src[0], src[1], b[:5], len(b)))
t_log = 0
while True:
    pm_tick(time.time())
    dq_flush()
    base = 0.1 if A.pmp != 'none' else 0.5
    for key, _ in sel.select(timeout=min(base, max(0.0, DQ[0][0] - time.time())) if DQ else base):
        tn = time.time()
        if key.data is None:   # from a node of the home
            while True:
                try: b, inner = inside.recvfrom(65536)
                except (BlockingIOError, OSError): break
                if len(b) < 10 or b[:3] != b'NB1' or not mine(inner[0]): continue
                ttl = b[3]; dest = (socket.inet_ntoa(b[4:8]), struct.unpack('!H', b[8:10])[0])
                outbound(inner, ttl, dest, b[10:], tn)
        else:                  # from outside, on a mapping's public socket
            m = key.data
            while True:
                try: b, src = m.sock.recvfrom(65536)
                except (BlockingIOError, OSError): break
                if A.spoof_src: spoof_in(m, src, b, tn); continue   # (v9.3m)
                note_in(m, src, tn)   # (the quirk marks first, filtered or not)
                if not allowed_in(m, src, tn): C['filtered'] += 1; continue
                if getattr(m, 'pm', False): m.flows[src] = tn   # (a flow in by the opened port: its answers leave by it)
                to_inner(m.inner, src, b); C['inb'] += 1; C['inb_b'] += len(b) + 28
    if A.log and time.time() - t_log > 5:
        t_log = time.time()
        with open(A.log, 'a') as f: f.write('%.1f maps=%d %s\n' % (t_log, len(maps), ' '.join('%s=%d' % kv for kv in C.items())))
