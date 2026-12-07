# M fake BitTorrent DHT nodes in one process, for the directory's real-process test (test_dirnet.py; docs\directory-spec.md
# 11.4; plan 03's 03.4). Written after tools\mt-link\test\fake_dht.py (its bencode, its get_peers and announce_peer
# answers), with what that one lacks for the directory: many nodes, each knowing all the others and answering with the
# 8 closest to the target (BEP 5's compact "nodes"), BEP 5's storage (at most 100 peers a key a node, kept 30 minutes,
# a full list: one replaced at random), and hostile nodes.
#   python fake_dht_many.py --nodes M [--port0 33000] [--seed S] [--near KEYHEX:N] [--log FILE] [--host IP]
# --host IP (round 347): the address every node binds and names in its answers (127.0.0.1 by default, as before).
# --near KEYHEX:N: N more nodes whose ids are ground close to the 20-byte key (its first 4 bytes kept, the rest random:
# closer than any honest id of a small M); they answer every lookup with themselves and hide every stored peer, and drop
# announcements ('near' of tools\chain-sim\dirsim.py). Ports port0 .. port0 + M + N - 1 (33000-33999 by default: 31000
# is taken by other tests). One thread: a selector over every socket.
import argparse, os, random, selectors, socket, sys, time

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

ap = argparse.ArgumentParser(); ap.add_argument('--nodes', type=int, default=64); ap.add_argument('--port0', type=int, default=33000)
ap.add_argument('--seed', type=int, default=1); ap.add_argument('--near', default=''); ap.add_argument('--log', default=''); ap.add_argument('--host', default='127.0.0.1')
A = ap.parse_args()
if not (30000 <= A.port0 and A.port0 + A.nodes + 64 <= 49000): sys.exit('fake_dht_many: ports must stay in 30000-48999 (the guide)')
rng = random.Random(A.seed)
STORE_MAX, KEEP_S, K_ANS = 100, 1800, 8
ids, bad = {}, set()
for i in range(A.nodes): ids[A.port0 + i] = bytes(rng.getrandbits(8) for _ in range(20))
if A.near:
    key, n = A.near.split(':'); key = bytes.fromhex(key); n = int(n)
    for j in range(n):
        p = A.port0 + A.nodes + j; ids[p] = key[:4] + bytes(rng.getrandbits(8) for _ in range(16)); bad.add(p)
store = {p: {} for p in ids}   # port -> info_hash -> {compact peer: time}
log = open(A.log, 'a') if A.log else None
def dist(a, b): return int.from_bytes(bytes(x ^ y for x, y in zip(a, b)), 'big')
def compact_node(p): return ids[p] + socket.inet_aton(A.host) + p.to_bytes(2, 'big')
def closest(target, n, among): return sorted(among, key=lambda p: dist(ids[p], target))[:n]
def answer_nodes(port, target):
    return b''.join(compact_node(p) for p in (closest(target, K_ANS, bad) if port in bad else closest(target, K_ANS, [q for q in ids if q != port])))
def peers_of(port, ih):
    now = time.time(); d = store[port].get(ih, {})
    for k in [k for k, t in d.items() if now - t > KEEP_S]: d.pop(k)
    return list(d.keys())

sel = selectors.DefaultSelector()
for p in ids:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((A.host, p)); s.setblocking(False); sel.register(s, selectors.EVENT_READ, p)
print('fake DHT of %d nodes (%d hostile) on %d-%d' % (len(ids), len(bad), min(ids), max(ids)), flush=True)
while True:
    for k, _ in sel.select(timeout=1.0):
        s, port = k.fileobj, k.data
        try: data, frm = s.recvfrom(65536)
        except (ConnectionResetError, BlockingIOError): continue   # Windows: a reply that met a closed port comes back as this error
        try: m, _ = bdec(data)
        except Exception: continue
        if not isinstance(m, dict) or m.get(b'y') != b'q': continue
        q = m.get(b'q'); a = m.get(b'a', {}); t = m.get(b't', b'')
        tok = (str(frm[0]).encode() + b'|' + str(port).encode())[:20]
        ihx = (' ih=' + a.get(b'info_hash', b'').hex()) if q in (b'get_peers', b'announce_peer') and isinstance(a, dict) else ''   # (round 443: test_meet's M3, M5)
        if log: log.write('%.3f %d %s from %s:%d%s%s\n' % (time.time(), port, q.decode(errors='replace'), frm[0], frm[1], ' (hostile)' if port in bad else '', ihx)); log.flush()
        if q == b'get_peers':
            ih = a.get(b'info_hash', b'')
            r = {b'id': ids[port], b'token': tok, b'nodes': answer_nodes(port, ih)}
            if port not in bad:
                vals = peers_of(port, ih)
                if vals: r[b'values'] = vals[:50]
            s.sendto(benc({b't': t, b'y': b'r', b'r': r}), frm)
        elif q == b'announce_peer':
            if a.get(b'token') != tok: s.sendto(benc({b't': t, b'y': b'e', b'e': [203, b'bad token']}), frm); continue
            if port not in bad:
                pt = frm[1] if a.get(b'implied_port') == 1 else a.get(b'port', 0)
                d = store[port].setdefault(a.get(b'info_hash', b''), {}); peers_of(port, a.get(b'info_hash', b''))
                c = socket.inet_aton(frm[0]) + int(pt).to_bytes(2, 'big')
                if c not in d and len(d) >= STORE_MAX: d.pop(rng.choice(list(d.keys())))
                d[c] = time.time()
            s.sendto(benc({b't': t, b'y': b'r', b'r': {b'id': ids[port]}}), frm)
        elif q in (b'ping', b'find_node'):
            r = {b'id': ids[port]}
            if q == b'find_node': r[b'nodes'] = answer_nodes(port, a.get(b'target', ids[port]))
            s.sendto(benc({b't': t, b'y': b'r', b'r': r}), frm)
