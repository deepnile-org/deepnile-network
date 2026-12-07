# fake_dht.py, but deaf to every new asker for its first DEAF seconds (a node that has just started and finds the
# DHT's first nodes slow: its first lookups and its first announce reach nobody). v6.2's test.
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

PORTS = [int(p) for p in (sys.argv[1] if len(sys.argv) > 1 else '46881,46882,46883').split(',')]
IDS = {p: os.urandom(20) for p in PORTS}
store = {p: {} for p in PORTS}
DEAF = float(os.environ.get('FAKE_DHT_DEAF', '2.2')); first_seen = {}
log = open('fake_dht.log', 'a')

def compact_node(p): return IDS[p] + socket.inet_aton('127.0.0.1') + p.to_bytes(2, 'big')

def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port))
    while True:
        try: data, frm = s.recvfrom(65536)
        except ConnectionResetError: continue   # Windows: a reply that met a closed port comes back as this error (13 Nov)
        try: m, _ = bdec(data)
        except Exception: continue
        if m.get(b'y') != b'q': continue
        if time.time() - first_seen.setdefault(frm, time.time()) < DEAF: continue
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
        elif q in (b'ping', b'find_node'):
            s.sendto(benc({b't': t, b'y': b'r', b'r': {b'id': IDS[port], b'nodes': b''.join(compact_node(p) for p in PORTS if p != port)}}), frm)

for p in PORTS: threading.Thread(target=serve, args=(p,), daemon=True).start()
print('fake DHT on', PORTS, flush=True)
while True: time.sleep(3600)
