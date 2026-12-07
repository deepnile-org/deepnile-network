# fake_dht6: the emulation's DHT over IPv6 (BEP 32; docs\link-path-spec.md 18a), for mt-node v9.4a and later: three
# DHT nodes on fw6net.py's IPv6 network (each an IPv4 socket on 127.0.0.1 standing for [ADDR]:PORT6 there).
#   python fake_dht6.py --fw6 127.0.0.1:47320 --ports 47321,47322,47323 --addrs fd00:99::1,fd00:99::2,fd00:99::3
#                       [--port6 6881] [--both-nodes 1] [--log fake_dht6.log]
# Each node sends one frame at its start (to an address nobody has: fw6net learns where the node is, as it learns a
# node's) and again every 20 s; then it answers NB6-framed queries, as fake_dht.py does on IPv4:
#   get_peers: id, token, nodes6 (the two other nodes, 38 bytes each), values (18 bytes each: the addresses announced
#              for that hash); with --both-nodes 1 also "nodes" (26-byte IPv4 entries) and a 6-byte value, which
#              mt-node must ignore in an IPv6 answer (18a)
#   announce_peer: the token checked; the source as fw6net delivered it (implied_port) or the given port, stored
#   get / put (BEP 44): kept as given (fake_dht.py checks the signatures on the IPv4 DHT; here they are only stored)
# Logs every query: "<time> <port> <q> from [<ipv6>]:<port> want=<list>" (the test reads it).
# Written 18 Nov (plan 02's 02.6), NOT RUN.
import argparse, ipaddress, os, socket, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('--fw6', required=True)
ap.add_argument('--ports', default='47321,47322,47323')
ap.add_argument('--addrs', default='fd00:99::1,fd00:99::2,fd00:99::3')
ap.add_argument('--port6', type=int, default=6881)
ap.add_argument('--both-nodes', type=int, default=0)
ap.add_argument('--log', default='fake_dht6.log')
ap.add_argument('--stun', type=int, default=0)            # (v9.4, 18b) one more node answering STUN: 127.0.0.1:PORT standing for [--stun-addr]:3478
ap.add_argument('--stun-addr', default='fd00:99::5')
A = ap.parse_args()
FW = (A.fw6.split(':')[0], int(A.fw6.split(':')[1]))
PORTS = [int(p) for p in A.ports.split(',')]
ADDRS = {p: ipaddress.IPv6Address(a).packed for p, a in zip(PORTS, A.addrs.split(','))}
P6 = A.port6.to_bytes(2, 'big')
IDS = {p: os.urandom(20) for p in PORTS}
store = {p: {} for p in PORTS}; items = {p: {} for p in PORTS}
log = open(A.log, 'a'); lock = threading.Lock()

def benc(x):
    if isinstance(x, int): return b'i%de' % x
    if isinstance(x, bytes): return b'%d:%s' % (len(x), x)
    if isinstance(x, str): return benc(x.encode())
    if isinstance(x, list): return b'l' + b''.join(benc(i) for i in x) + b'e'
    if isinstance(x, dict): return b'd' + b''.join(benc(k) + benc(v) for k, v in sorted((k.encode() if isinstance(k, str) else k, v) for k, v in x.items())) + b'e'
    raise TypeError(x)

def bdec(b, i=0):
    c = b[i:i+1]
    if c == b'i':
        j = b.index(b'e', i); return int(b[i+1:j]), j + 1
    if c == b'l':
        i += 1; out = []
        while b[i:i+1] != b'e': v, i = bdec(b, i); out.append(v)
        return out, i + 1
    if c == b'd':
        i += 1; out = {}
        while b[i:i+1] != b'e': k, i = bdec(b, i); v, i = bdec(b, i); out[k] = v
        return out, i + 1
    j = b.index(b':', i); n = int(b[i:j]); return b[j+1:j+1+n], j + 1 + n

def node6(p): return IDS[p] + ADDRS[p] + P6
def say(line):
    with lock: log.write(line + '\n'); log.flush()

def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port)); s.settimeout(1.0)
    me = ADDRS[port] + P6
    def out(dst, payload): s.sendto(b'NB6' + me + dst + payload, FW)
    nowhere = ipaddress.IPv6Address('fd00:99::ffff:9').packed + (9).to_bytes(2, 'big'); t_hello = 0
    while True:
        if time.time() - t_hello > 20: out(nowhere, b'hello'); t_hello = time.time()
        try: data, frm = s.recvfrom(70000)
        except socket.timeout: continue
        except ConnectionResetError: continue
        if frm != FW or len(data) < 21 or data[:3] != b'NB6': continue
        src = data[3:21]; pkt = data[21:]
        try: m, _ = bdec(pkt)
        except Exception: continue
        if not isinstance(m, dict) or m.get(b'y') != b'q': continue
        q = m.get(b'q', b''); a = m.get(b'a', {}); t = m.get(b't', b'')
        sip = str(ipaddress.IPv6Address(src[:16])); sport = int.from_bytes(src[16:18], 'big')
        tok = (src + port.to_bytes(2, 'big'))[:20]
        say('%.2f %d %s from [%s]:%d want=%s' % (time.time(), port, q.decode(errors='replace'), sip, sport, b','.join(a.get(b'want', [])).decode(errors='replace') if isinstance(a.get(b'want'), list) else '-'))
        others = b''.join(node6(p) for p in PORTS if p != port)
        if q == b'get_peers':
            r = {b'id': IDS[port], b'token': tok, b'nodes6': others}
            vals = list(store[port].get(a.get(b'info_hash', b''), {}).keys())
            if A.both_nodes: r[b'nodes'] = os.urandom(20) + socket.inet_aton('10.0.0.9') + (7777).to_bytes(2, 'big'); vals = vals + [socket.inet_aton('10.0.0.9') + (7777).to_bytes(2, 'big')]
            if vals: r[b'values'] = vals
            out(src, benc({b't': t, b'y': b'r', b'r': r}))
        elif q == b'announce_peer':
            if a.get(b'token') != tok: out(src, benc({b't': t, b'y': b'e', b'e': [203, b'bad token']})); continue
            pt = sport if a.get(b'implied_port') == 1 else a.get(b'port', 0)
            store[port].setdefault(a.get(b'info_hash', b''), {})[src[:16] + int(pt).to_bytes(2, 'big')] = time.time()
            out(src, benc({b't': t, b'y': b'r', b'r': {b'id': IDS[port]}}))
        elif q == b'get':
            r = {b'id': IDS[port], b'token': tok, b'nodes6': others}
            it = items[port].get(a.get(b'target', b''))
            if it: r.update(it)
            out(src, benc({b't': t, b'y': b'r', b'r': r}))
        elif q == b'put':
            if a.get(b'token') != tok: out(src, benc({b't': t, b'y': b'e', b'e': [203, b'bad token']})); continue
            import hashlib
            tg = hashlib.sha1(a.get(b'k', b'') + a.get(b'salt', b'')).digest(); old = items[port].get(tg)
            if old and a.get(b'seq', -1) <= old[b'seq']: out(src, benc({b't': t, b'y': b'e', b'e': [302, b'sequence number less than current']})); continue
            items[port][tg] = {b'k': a.get(b'k', b''), b'seq': a.get(b'seq', 0), b'sig': a.get(b'sig', b''), b'v': a.get(b'v', b'')}
            out(src, benc({b't': t, b'y': b'r', b'r': {b'id': IDS[port]}}))
        elif q in (b'ping', b'find_node'):
            out(src, benc({b't': t, b'y': b'r', b'r': {b'id': IDS[port], b'nodes6': others}}))

def serve_stun(port):   # (v9.4) RFC 8489's Binding success, XOR-MAPPED-ADDRESS family 0x02 of the source fw6net delivered
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port)); s.settimeout(1.0)
    me = ipaddress.IPv6Address(A.stun_addr).packed + (3478).to_bytes(2, 'big'); nowhere = ipaddress.IPv6Address('fd00:99::ffff:9').packed + (9).to_bytes(2, 'big'); t_hello = 0
    while True:
        if time.time() - t_hello > 20: s.sendto(b'NB6' + me + nowhere + b'hello', FW); t_hello = time.time()
        try: data, frm = s.recvfrom(70000)
        except socket.timeout: continue
        except ConnectionResetError: continue
        if frm != FW or len(data) < 21 or data[:3] != b'NB6': continue
        src = data[3:21]; pkt = data[21:]
        if len(pkt) < 20 or pkt[0:2] != b'\x00\x01' or pkt[4:8] != b'\x21\x12\xa4\x42': continue
        tid = pkt[8:20]; x = b'\x21\x12\xa4\x42' + tid
        port6 = int.from_bytes(src[16:18], 'big') ^ 0x2112; addr = bytes(a ^ b for a, b in zip(src[:16], x))
        attr = b'\x00\x20\x00\x14' + b'\x00\x02' + port6.to_bytes(2, 'big') + addr
        say('%.2f %d stun from [%s]:%d' % (time.time(), port, ipaddress.IPv6Address(src[:16]), int.from_bytes(src[16:18], 'big')))
        s.sendto(b'NB6' + me + src + b'\x01\x01' + len(attr).to_bytes(2, 'big') + b'\x21\x12\xa4\x42' + tid + attr, FW)

for p in PORTS: threading.Thread(target=serve, args=(p,), daemon=True).start()
if A.stun: threading.Thread(target=serve_stun, args=(A.stun,), daemon=True).start()
print('fake DHT6 on', ', '.join('[%s]:%d (127.0.0.1:%d)' % (ipaddress.IPv6Address(ADDRS[p]), A.port6, p) for p in PORTS), flush=True)
while True: time.sleep(3600)
