# The row tap (plan 06's round 06.12; privacy-spec 4's Z3): a stand-in MTB2 member that answers a head's HELLO with the
# head's own block echoed back, takes its STEPs, keeps their rows (the hidden state a member starting at that layer would
# receive) and answers zeros. No model is loaded. The head runs with MT_BLOCK_ID=0 (the tap has no key: a test switch).
#   python row_tap.py PORT OUTPREFIX         (one process, serves until a line "stop" or Ctrl+C)
#   or, from exposure_measure.py: RowTap(port, prefix).start() ... .stop()
# Files: OUTPREFIX-s<k>.rows (float32, one row of n_embd values after another) and OUTPREFIX-s<k>.idx (a line "pos0 n"
# for each STEP), one pair a joined session k; OUTPREFIX-sessions.txt: a line a session ("k inst conv intent").
# The header as tools\mt-block\suite\probe_v2.py writes it: "MTB2" | u16 version | u16 type | u32 id | i32 pos0 | u32 n |
# u32 payload bytes (block-layer-spec 5).
import json, os, secrets, socket, struct, sys, threading

T_HELLO, T_HELLO_OK, T_STEP, T_ANSWER, T_ERROR, T_BYE, T_PING, T_PONG, T_RESET = 1, 2, 3, 4, 5, 6, 7, 8, 9
CTL_MAX = 4096

def recv_n(c, n):
    b = bytearray()
    while len(b) < n:
        d = c.recv(min(1 << 20, n - len(b)))
        if not d: raise ConnectionError('closed after %d of %d bytes' % (len(b), n))
        b += d
    return bytes(b)

def hdr(t, mid, pos0, n, nb): return b'MTB2' + struct.pack('<HHIiII', 2, t, mid, pos0, n, nb)

class RowTap:
    def __init__(s, port, prefix, host='127.0.0.1'):
        s.port, s.prefix, s.host = port, prefix, host; s.sock = None; s.th = None; s.n_sessions = 0; s.lock = threading.Lock(); s.alive = True
        s.inst = secrets.token_hex(8); s.errors = []
    def start(s):
        s.sock = socket.socket(); s.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.sock.bind((s.host, s.port)); s.sock.listen(8); s.sock.settimeout(0.5)
        s.th = threading.Thread(target=s.serve, daemon=True); s.th.start(); return s
    def stop(s):
        s.alive = False
        try: s.sock.close()
        except OSError: pass
        if s.th: s.th.join(5)
    def serve(s):
        while s.alive:
            try: c, _ = s.sock.accept()
            except (socket.timeout, OSError): continue
            threading.Thread(target=s.session, args=(c,), daemon=True).start()
    def session(s, c):
        c.settimeout(600); f_rows = f_idx = None; k = -1
        try:
            h = recv_n(c, 24)
            if h[:4] != b'MTB2': return
            _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:])
            if t != T_HELLO or nb > CTL_MAX: return
            js = json.loads(recv_n(c, nb).decode('utf-8', 'replace') or '{}')
            width = int(js.get('n_embd', 0))
            ok = {'v': 2, 'model': js.get('model', ''), 'split': js.get('split', 0), 'last': js.get('last', 0), 'n_embd': width,
                  'kind': 'row tap', 'inst': s.inst, 'free': 1, 't1': 1, 't512': 100, 'dev': 'row tap'}
            body = json.dumps(ok).encode()
            c.sendall(hdr(T_HELLO_OK, mid, 0, 0, len(body)) + body)
            if js.get('intent') != 'join' or width <= 0:
                c.settimeout(30)
                try: recv_n(c, 24)   # a probe: the head closes it
                except Exception: pass
                return
            with s.lock: k = s.n_sessions; s.n_sessions += 1
            with open(s.prefix + '-sessions.txt', 'a') as fs: fs.write('%d %s %s %s\n' % (k, js.get('inst', ''), js.get('conv', ''), js.get('intent', '')))
            f_rows = open('%s-s%d.rows' % (s.prefix, k), 'ab'); f_idx = open('%s-s%d.idx' % (s.prefix, k), 'a')
            while True:
                h = recv_n(c, 24)
                if h[:4] != b'MTB2': s.errors.append('not an MTB2 header'); return
                _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:])
                if t == T_STEP:
                    if nb != n * width * 4: s.errors.append('a STEP of %d bytes for %d rows' % (nb, n)); return
                    rows = recv_n(c, nb); f_rows.write(rows); f_idx.write('%d %d\n' % (pos0, n)); f_rows.flush(); f_idx.flush()
                    c.sendall(hdr(T_ANSWER, mid, pos0, n, 8 + nb) + struct.pack('<fI', 0.5, 0) + bytes(nb))
                elif t == T_PING: c.sendall(hdr(T_PONG, mid, 0, 0, 0))
                elif t == T_BYE: return
                else:
                    if nb: recv_n(c, nb)   # RESET and anything else: read and go on (the rows kept say what was sent)
        except (ConnectionError, OSError, ValueError) as x:
            if k >= 0: s.errors.append('session %d: %s' % (k, x))
        finally:
            for f in (f_rows, f_idx):
                if f: f.close()
            try: c.close()
            except OSError: pass

if __name__ == '__main__':
    if len(sys.argv) < 3: sys.exit('usage: row_tap.py PORT OUTPREFIX')
    port = int(sys.argv[1])
    if not 30000 <= port <= 48999: sys.exit('row_tap: the port must be in 30000-48999 (the guide)')
    tap = RowTap(port, sys.argv[2]).start(); print('row tap on 127.0.0.1:%d, rows to %s-s<k>.rows' % (port, sys.argv[2]), flush=True)
    try:
        for line in sys.stdin:
            if line.strip() == 'stop': break
    except KeyboardInterrupt: pass
    tap.stop(); print('row tap: %d sessions; %s' % (tap.n_sessions, '; '.join(tap.errors) or 'no error'))
