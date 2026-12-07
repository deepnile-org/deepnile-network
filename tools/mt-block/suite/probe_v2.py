# Asks an mt-block member who it is, in MTB2 (a probe: it takes no slot), and prints the answer.
#   python probe_v2.py HOST:PORT [--wait SECONDS]
# With no block identity known, the member answers ERROR WRONG_MODEL with its own figures: that is enough to see that
# a v2 member is there and what it holds. Every read has a timeout; a closed connection is reported, never waited on.
import json, socket, struct, sys, time
hp = sys.argv[1]; host, port = hp.rsplit(':', 1); port = int(port)
wait = float(sys.argv[sys.argv.index('--wait') + 1]) if '--wait' in sys.argv else 0
def recv_n(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise ConnectionError('closed after %d bytes' % len(b))
        b += c
    return b
def ask():
    s = socket.create_connection((host, port), timeout=5); s.settimeout(10)
    js = json.dumps({'v': 2, 'model': '?', 'split': 25, 'last': 39, 'n_embd': 0, 'inst': 'probe', 'intent': 'probe'}).encode()
    s.sendall(b'MTB2' + struct.pack('<HHIiII', 2, 1, 1, 0, 0, len(js)) + js)
    h = recv_n(s, 24)
    if h[:4] != b'MTB2': return 'not MTB2: %r' % h[:8]
    _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s, nb).decode(errors='replace'); s.close()
    return {2: 'HELLO_OK ', 5: 'ERROR %d ' % n}.get(t, 'type %d ' % t) + body
t0 = time.time()
while True:
    try: print('%.0f s: %s' % (time.time() - t0, ask())); break
    except Exception as e:
        if time.time() - t0 >= wait: print('%.0f s: no v2 member: %s' % (time.time() - t0, e)); sys.exit(1)
        time.sleep(5)
