# Round 540 (28 Nov 2026; the mt-node lane's third helper): the tests' drand relay for test_beacon.py (link-spec 17.2's "As built"
# (16)): plain HTTP/1.1 with keep-alive, `GET /{hash}/public/latest` and `GET /{hash}/public/{n}` answered with drand's JSON
# ({"round", "randomness", "signature"}) from a test chain mt-node wrote (--bcn-test-chain: "key <hex>", then "n <sig hex>" lines;
# (round 701) block-layer-spec 8n.1's file: "key <192 hex>", then "round <n> <96 hex>" lines).
# Its rounds are made every PERIOD seconds of its own clock from round R0 at its start (only rounds made are answered; a later one
# is 404). Every request is logged at its arrival, one JSON line (time.perf_counter, the same clock in every process on Windows, the path, the asker's port, the mode, the answer), to LOG.
# Modes, set by `GET /_ctl/mode/<m>` (never asked by a node): good; late (the answer after LATE seconds); stale (latest answered
# 1,000 rounds old); garbage (bytes that are no HTTP answer, then the connection closed); nothing (the connection closed with no
# answer). `GET /_ctl/round` answers the current round.
#   python beacon_relay.py --port P --chain FILE --hash HEX --period S --r0 N --log FILE [--late S]
import argparse, hashlib, json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ap = argparse.ArgumentParser(); ap.add_argument('--port', type=int, required=True); ap.add_argument('--chain', required=True); ap.add_argument('--hash', required=True)
ap.add_argument('--period', type=float, required=True); ap.add_argument('--r0', type=int, default=1); ap.add_argument('--log', required=True); ap.add_argument('--late', type=float, default=1.0)
A = ap.parse_args()
SIG = {}
for ln in open(A.chain, encoding='ascii'):
    w = ln.split()
    if len(w) == 3 and w[0] == 'round': SIG[int(w[1])] = w[2]   # (round 701: 8n.1's chain file)
    elif len(w) == 2 and w[0] != 'key': SIG[int(w[0])] = w[1]   # (round 540's file, still read)
T0 = time.perf_counter(); MODE = ['good']; LK = threading.Lock(); LOGF = open(A.log, 'a', encoding='utf-8')
def current(): return min(max(SIG), A.r0 + int((time.perf_counter() - T0) / A.period))
def note(path, port, ans, t):
    with LK: LOGF.write(json.dumps({'t': round(t, 4), 'path': path, 'port': port, 'mode': MODE[0], 'ans': ans}) + '\n'); LOGF.flush()
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def send_json(self, code, obj):
        b = json.dumps(obj, separators=(',', ':')).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        t = time.perf_counter(); p = self.path; port = self.client_address[1]
        if p.startswith('/_ctl/mode/'): MODE[0] = p.rsplit('/', 1)[1]; self.send_json(200, {'mode': MODE[0]}); return
        if p == '/_ctl/round': self.send_json(200, {'round': current()}); return
        pre = '/' + A.hash + '/public/'
        if not p.startswith(pre): note(p, port, 404, t); self.send_json(404, {'error': 'no such chain'}); return
        m = MODE[0]; what = p[len(pre):]
        if m == 'nothing': note(p, port, 'nothing', t); self.close_connection = True; return
        if m == 'garbage': note(p, port, 'garbage', t); self.wfile.write(b'garbage, not an answer\r\n\r\n'); self.close_connection = True; return
        if m == 'late': time.sleep(A.late)
        cur = current()
        if what == 'latest': n = cur - 1000 if m == 'stale' and cur > 1001 else cur
        else:
            try: n = int(what)
            except ValueError: note(p, port, 400, t); self.send_json(400, {'error': 'bad round'}); return
            if n > cur or n not in SIG: note(p, port, 404, t); self.send_json(404, {'error': 'not made'}); return
        s = SIG[n]; note(p, port, n, t)
        try: self.send_json(200, {'round': n, 'randomness': hashlib.sha256(bytes.fromhex(s)).hexdigest(), 'signature': s})
        except OSError: pass
class S(ThreadingHTTPServer): daemon_threads = True; allow_reuse_address = True
S(('127.0.0.1', A.port), H).serve_forever()
