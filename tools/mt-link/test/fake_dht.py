# a tiny stand-in for the BitTorrent DHT on 127.0.0.1 (three nodes), enough to test mt-node v3's lookups:
# get_peers answers with a token, the other nodes, and the peers stored for that hash; announce_peer checks the token
# and stores the address it sees (implied_port) or the given port. Logs every query to fake_dht.log.
import socket, threading, os, sys, time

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

# v8.6 (round 246): BEP 44's mutable items (get / put), each put's signature checked as a real BEP 44 node does, by an
# Ed25519 of its own (RFC 8032 section 6's reference algorithm): so mt-node's signing is checked by a second implementation
import hashlib
_p = 2 ** 255 - 19; _L = 2 ** 252 + 27742317777372353535851937790883648493
def _inv(x): return pow(x, _p - 2, _p)
_d = -121665 * _inv(121666) % _p
def _add(P, Q):
    x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
    A = (y1 - x1) * (y2 - x2) % _p; B = (y1 + x1) * (y2 + x2) % _p; C = t1 * 2 * _d * t2 % _p; D = z1 * 2 * z2 % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)
def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = _add(Q, P)
        P = _add(P, P); s >>= 1
    return Q
def _recover_x(y, sign):
    if y >= _p: return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1) % _p
    if x2 == 0: return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0: x = x * pow(2, (_p - 1) // 4, _p) % _p
    if (x * x - x2) % _p != 0: return None
    if (x & 1) != sign: x = _p - x
    return x
_gy = 4 * _inv(5) % _p; _gx = _recover_x(_gy, 0); _G = (_gx, _gy, 1, _gx * _gy % _p)
def _decomp(s):
    y = int.from_bytes(s, 'little'); sign = y >> 255; y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)
def _eq(P, Q): return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0
def ed25519_ok(pk, msg, sig):
    if len(pk) != 32 or len(sig) != 64: return False
    A = _decomp(pk); R = _decomp(sig[:32]); s = int.from_bytes(sig[32:], 'little')
    if A is None or R is None or s >= _L: return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), 'little') % _L
    return _eq(_mul(s, _G), _add(R, _mul(h, A)))

PORTS = [int(p) for p in (sys.argv[1] if len(sys.argv) > 1 else '46881,46882,46883').split(',')]
IDS = {p: os.urandom(20) for p in PORTS}
store = {p: {} for p in PORTS}
items = {p: {} for p in PORTS}   # v8.6: target -> {k, salt, seq, sig, v}
log = open('fake_dht.log', 'a')
# round 390 (a test switch of the fake, named): FAKE_DHT_SLOW="IP:PORT,PORT:SECONDS": a BEP 44 get from IP to one of those ports is
# answered SECONDS late (test_friends' FDM: its first valid copy comes from the other port at once)
SLOW = None
if os.environ.get('FAKE_DHT_SLOW'):
    _ip, _ps, _sec = os.environ['FAKE_DHT_SLOW'].split(':'); SLOW = (_ip, set(int(x) for x in _ps.split(',')), float(_sec))

def compact_node(p): return IDS[p] + socket.inet_aton('127.0.0.1') + p.to_bytes(2, 'big')

def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port))
    while True:
        try: data, frm = s.recvfrom(65536)
        except ConnectionResetError: continue   # Windows: a reply that met a closed port comes back as this error (13 Nov)
        try: m, _ = bdec(data)
        except Exception: continue
        if m.get(b'y') != b'q': continue
        q = m.get(b'q'); a = m.get(b'a', {}); t = m.get(b't', b'')
        tok = (str(frm[0]).encode() + b'|' + str(port).encode())[:20]
        log.write('%.2f %d %s from %s:%d ro=%s\n' % (time.time(), port, q.decode(), frm[0], frm[1], m.get(b'ro'))); log.flush()
        if q == b'get_peers':
            ih = a[b'info_hash']
            r = {b'id': IDS[port], b'token': tok, b'nodes': b''.join(compact_node(p) for p in PORTS if p != port)}
            vals = list(store[port].get(ih, {}).keys())
            if vals: r[b'values'] = vals
            s.sendto(benc({b't': t, b'y': b'r', b'r': r}), frm)
        elif q == b'announce_peer':
            if a.get(b'token') != tok:
                s.sendto(benc({b't': t, b'y': b'e', b'e': [203, b'bad token']}), frm); continue
            pt = frm[1] if a.get(b'implied_port') == 1 else a[b'port']
            store[port].setdefault(a[b'info_hash'], {})[socket.inet_aton(frm[0]) + pt.to_bytes(2, 'big')] = time.time()
            s.sendto(benc({b't': t, b'y': b'r', b'r': {b'id': IDS[port]}}), frm)
        elif q == b'get':   # v8.6: BEP 44
            r = {b'id': IDS[port], b'token': tok, b'nodes': b''.join(compact_node(p) for p in PORTS if p != port)}
            it = items[port].get(a.get(b'target', b''))
            if it: r.update({b'k': it['k'], b'seq': it['seq'], b'sig': it['sig'], b'v': it['v']})
            if SLOW and frm[0] == SLOW[0] and port in SLOW[1]:   # round 390: FAKE_DHT_SLOW
                threading.Timer(SLOW[2], lambda m=benc({b't': t, b'y': b'r', b'r': r}), f=frm, sk=s: sk.sendto(m, f)).start(); continue
            s.sendto(benc({b't': t, b'y': b'r', b'r': r}), frm)
        elif q == b'put':   # v8.6: BEP 44's mutable item: the token, the signature over salt | seq | v, a newer seq
            k, salt, seq, sig, v = a.get(b'k', b''), a.get(b'salt', b''), a.get(b'seq', -1), a.get(b'sig', b''), a.get(b'v')
            if a.get(b'token') != tok: s.sendto(benc({b't': t, b'y': b'e', b'e': [203, b'bad token']}), frm); continue
            if v is None or len(benc(v)) > 1000 or len(salt) > 64: s.sendto(benc({b't': t, b'y': b'e', b'e': [205, b'too big']}), frm); continue
            signed = (benc(b'salt') + benc(salt) if salt else b'') + b'3:seqi%de1:v' % seq + benc(v)
            if not ed25519_ok(k, signed, sig): log.write('%.2f %d put: BAD SIGNATURE\n' % (time.time(), port)); log.flush(); s.sendto(benc({b't': t, b'y': b'e', b'e': [206, b'invalid signature']}), frm); continue
            tg = hashlib.sha1(k + salt).digest(); old = items[port].get(tg)
            if old and seq <= old['seq']: s.sendto(benc({b't': t, b'y': b'e', b'e': [302, b'sequence number less than current']}), frm); continue
            items[port][tg] = {'k': k, 'salt': salt, 'seq': seq, 'sig': sig, 'v': v}
            s.sendto(benc({b't': t, b'y': b'r', b'r': {b'id': IDS[port]}}), frm)
        elif q in (b'ping', b'find_node'):
            s.sendto(benc({b't': t, b'y': b'r', b'r': {b'id': IDS[port], b'nodes': b''.join(compact_node(p) for p in PORTS if p != port)}}), frm)

for p in PORTS: threading.Thread(target=serve, args=(p,), daemon=True).start()
print('fake DHT on', PORTS, flush=True)
while True: time.sleep(3600)
