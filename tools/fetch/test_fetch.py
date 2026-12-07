# docs\fetch-spec.md section 9: the reference downloader against a local HTTP server (no download from the internet).
#   python test_fetch.py                                 FT1-FT11, then test_share.py's FT12-FT14 (05.6)
#   python test_fetch.py --only FT15 --model PATH        test_share.py's real-file case (fetch-spec 6b)
import hashlib, http.server, json, os, shutil, subprocess, sys, tempfile, threading, time
HERE = os.path.dirname(os.path.abspath(__file__)); PY = sys.executable
if '--only' in sys.argv or '--model' in sys.argv:   # (the part file's cases live in test_share.py)
    sys.exit(subprocess.call([PY, os.path.join(HERE, 'test_share.py')] + sys.argv[1:]))
RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)

FILES = {}                      # name -> bytes the server gives
S = dict(ranges=True, corrupt=None, corrupt_left=0, drop_every=0, n_req=0, served=0, delay=0.0, redirect=None)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def log_message(s, *a): pass
    def do_GET(s):
        S['n_req'] += 1
        if S['redirect'] and s.path.startswith('/r/'):
            s.send_response(302); s.send_header('Location', S['redirect'] + s.path[2:]); s.end_headers(); return
        name = s.path.split('/')[-1]
        if name not in FILES: s.send_response(404); s.end_headers(); return
        b = FILES[name]; rng = s.headers.get('Range'); a, z = 0, len(b) - 1; code = 200
        if rng and S['ranges']:
            p = rng.split('=')[1].split('-'); a = int(p[0]); z = min(int(p[1]), len(b) - 1); code = 206
        body = bytearray(b[a:z + 1])
        if S['corrupt'] is not None and S['corrupt_left'] > 0 and a <= S['corrupt'] < z + 1:   # one byte wrong, once
            body[S['corrupt'] - a] ^= 0xFF; S['corrupt_left'] -= 1
        s.send_response(code); s.send_header('Content-Length', str(len(body))); s.send_header('ETag', '"%s"' % hashlib.sha256(b).hexdigest()[:16])
        if code == 206: s.send_header('Content-Range', 'bytes %d-%d/%d' % (a, z, len(b)))
        s.end_headers()
        cut = len(body) // 2 if S['drop_every'] and S['n_req'] % S['drop_every'] == 0 else len(body)
        for o in range(0, cut, 65536):
            piece = bytes(body[o:min(o + 65536, cut)])
            try: s.wfile.write(piece)
            except OSError: return
            S['served'] += len(piece)
            if S['delay']: time.sleep(S['delay'])
class Srv(http.server.ThreadingHTTPServer):
    def handle_error(s, request, client_address): pass   # a client killed in the middle (FT2, FT6) is the test, not an error
servers = []
for host in ('127.0.0.1', '127.0.0.2'):
    srv = Srv((host, 0), H); srv.daemon_threads = True; servers.append(srv)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
PORT1, PORT2 = servers[0].server_address[1], servers[1].server_address[1]
BASE = 'http://127.0.0.1:%d/f/' % PORT1
T = tempfile.mkdtemp(prefix='dn-fetch-')
def rnd(n, seed): return b''.join(hashlib.sha256(b'%d-%d' % (seed, i)).digest() for i in range((n + 31) // 32))[:n]
def manifest(name, local, url, ranges='', version='0.1.0', chunk=1 << 20):
    m = os.path.join(T, name + '.json'); args = [PY, os.path.join(HERE, 'make_manifest.py'), version, m, 'models/%s=%s=%s' % (name, local, url), '--chunk', str(chunk)]
    if ranges: args += ['--ranges', ranges]
    subprocess.run(args, check=True, capture_output=True); return m
def fetch(m, store, inst, env=None, cmd='fetch'):
    e = dict(os.environ); e['DN_FETCH_TEST_FAST'] = '1'; e.update(env or {})
    r = subprocess.run([PY, os.path.join(HERE, 'dn_fetch.py'), cmd, m, '--store', store, '--install', inst], capture_output=True, text=True, env=e, timeout=300)
    return r.returncode, r.stdout
def sha_file(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def reset(**k): S.update(dict(ranges=True, corrupt=None, corrupt_left=0, drop_every=0, n_req=0, served=0, delay=0.0, redirect=None)); S.update(k)
def put(name, data):
    FILES[name] = data; p = os.path.join(T, 'src-' + name); open(p, 'wb').write(data); return p
try:
    # FT1 a whole file
    d1 = rnd(10 * (1 << 20) + 12345, 1); p1 = put('a.bin', d1); m1 = manifest('a.bin', p1, BASE + 'a.bin')
    st1, in1 = os.path.join(T, 'store1'), os.path.join(T, 'inst1'); reset()
    rc, out = fetch(m1, st1, in1)
    check('FT1 a whole file: verified and installed', rc == 0 and sha_file(os.path.join(in1, 'models', 'a.bin')) == hashlib.sha256(d1).hexdigest() and S['served'] == len(d1), '(%d bytes served for %d)' % (S['served'], len(d1)))
    # FT3 the program's folder deleted: installed again from the store, nothing asked
    shutil.rmtree(in1); reset(); rc, out = fetch(m1, st1, in1)
    check('FT3 the program\'s folder deleted: from the store, nothing asked', rc == 0 and S['served'] == 0 and 'already in the store' in out and os.path.exists(os.path.join(in1, 'models', 'a.bin')))
    # FT10 (E.1) an installed file that is not its version's: named, taken again from the store
    pa = os.path.join(in1, 'models', 'a.bin'); b = bytearray(open(pa, 'rb').read()); b[5000] ^= 1; os.remove(pa); open(pa, 'wb').write(bytes(b)); reset()
    rc, out = fetch(m1, st1, in1, cmd='check')
    check('FT10 (E.1) a changed installed file: named and taken again from the store', rc == 0 and 'WRONG models/a.bin' in out and sha_file(pa) == hashlib.sha256(d1).hexdigest() and S['served'] == 0, out.strip().splitlines()[-1][:80])
    # FT2 killed at ~40%, resumed: only the missing chunks asked
    st2, in2 = os.path.join(T, 'store2'), os.path.join(T, 'inst2'); reset(delay=0.004)
    e = dict(os.environ); e['DN_FETCH_TEST_FAST'] = '1'
    p = subprocess.Popen([PY, os.path.join(HERE, 'dn_fetch.py'), 'fetch', m1, '--store', st2, '--install', in2], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e)
    h1 = json.load(open(m1))['files'][0]['sha256']; stp = os.path.join(st2, h1[:2], h1 + '.state'); t0 = time.time(); done = 0
    while time.time() - t0 < 60:
        try: done = json.load(open(stp))['done']
        except (OSError, ValueError): done = 0
        if done >= 4: break
        time.sleep(0.05)
    p.kill(); p.wait(); time.sleep(0.3)
    try: done = json.load(open(stp))['done']
    except (OSError, ValueError): pass
    first = S['served']; reset(); rc, out = fetch(m1, st2, in2)
    expect = len(d1) - done * (1 << 20)
    check('FT2 killed at ~40%, resumed: only the missing chunks asked', rc == 0 and 'RESUME' in out and abs(S['served'] - expect) <= (1 << 20) and sha_file(os.path.join(in2, 'models', 'a.bin')) == h1,
          '(%d chunks kept; %d bytes asked again for %d missing)' % (done, S['served'], expect))
    # FT4 a server without ranges
    st4, in4 = os.path.join(T, 'store4'), os.path.join(T, 'inst4'); reset(ranges=False); rc, out = fetch(m1, st4, in4)
    check('FT4 a server without ranges: from the start, verified', rc == 0 and sha_file(os.path.join(in4, 'models', 'a.bin')) == h1)
    # FT5 one chunk wrong once: only that chunk again
    st5, in5 = os.path.join(T, 'store5'), os.path.join(T, 'inst5'); reset(corrupt=3 * (1 << 20) + 77, corrupt_left=1); rc, out = fetch(m1, st5, in5)
    check('FT5 one chunk served wrong once: only that chunk asked again', rc == 0 and out.count('RETRY') == 1 and S['served'] == len(d1) + (1 << 20) and sha_file(os.path.join(in5, 'models', 'a.bin')) == h1,
          '(%d served, %d retries)' % (S['served'], out.count('RETRY')))
    # FT6 the source replaced by other bytes: given up, the verified chunks kept, nothing wrong kept
    st6, in6 = os.path.join(T, 'store6'), os.path.join(T, 'inst6'); reset(delay=0.004)
    p = subprocess.Popen([PY, os.path.join(HERE, 'dn_fetch.py'), 'fetch', m1, '--store', st6, '--install', in6], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e)
    stp6 = os.path.join(st6, h1[:2], h1 + '.state'); t0 = time.time()
    while time.time() - t0 < 60:
        try:
            if json.load(open(stp6))['done'] >= 3: break
        except (OSError, ValueError): pass
        time.sleep(0.05)
    p.kill(); p.wait(); kept = json.load(open(stp6))['done']
    FILES['a.bin'] = rnd(len(d1), 99); reset(); rc, out = fetch(m1, st6, in6)
    part = os.path.join(st6, h1[:2], h1 + '.part'); pd = open(part, 'rb').read() if os.path.exists(part) else b''
    check('FT6 the source replaced: refused, its verified chunks kept, nothing wrong kept', rc == 2 and 'REFUSED' in out and not os.path.exists(os.path.join(st6, h1[:2], h1)) and pd == d1[:len(pd)] and len(pd) == kept * (1 << 20) and kept >= 3,
          '(%d chunks kept)' % kept)
    FILES['a.bin'] = d1
    # FT7 too little disk: refused before any byte
    st7, in7 = os.path.join(T, 'store7'), os.path.join(T, 'inst7'); reset(); rc, out = fetch(m1, st7, in7, env={'DN_FETCH_TEST_FREE': str((2 << 30) + (5 << 20))})
    check('FT7 too little disk (2 GB + 5 MB free for 10 MB, 2 GB kept): refused before any byte, with the figures', rc == 2 and S['served'] == 0 and 'GB free' in out, out.strip()[:100])
    # FT8 a share of two byte ranges
    d8 = rnd(6 * (1 << 20), 8); p8 = put('big.gguf', d8); rg = '100000:2000000,3500000:1500000'
    m8 = manifest('part.bin', p8, BASE + 'big.gguf', ranges=rg); want8 = d8[100000:2100000] + d8[3500000:5000000]
    st8, in8 = os.path.join(T, 'store8'), os.path.join(T, 'inst8'); reset(); rc, out = fetch(m8, st8, in8)
    check('FT8 a share of two byte ranges: assembled, verified, only its bytes asked', rc == 0 and open(os.path.join(in8, 'models', 'part.bin'), 'rb').read() == want8 and S['served'] == len(want8), '(%d served)' % S['served'])
    # FT9 the connection dropped in the middle again and again
    st9, in9 = os.path.join(T, 'store9'), os.path.join(T, 'inst9'); reset(drop_every=3); rc, out = fetch(m1, st9, in9)
    check('FT9 every third answer cut in half: it finishes, verified', rc == 0 and sha_file(os.path.join(in9, 'models', 'a.bin')) == h1, '(%d retries)' % out.count('RETRY'))
    # FT11 a redirect to another host: refused; to a host the manifest allows: taken
    mr = manifest('a.bin', p1, 'http://127.0.0.1:%d/r/a.bin' % PORT1)
    st11, in11 = os.path.join(T, 'store11'), os.path.join(T, 'inst11'); reset(redirect='http://127.0.0.2:%d/f' % PORT2); rc, out = fetch(mr, st11, in11)
    ok1 = rc == 2 and 'elsewhere' in out and S['served'] == 0
    ma = manifest('a.bin', p1, 'http://127.0.0.1:%d/r/a.bin;allow=127.0.0.2' % PORT1); reset(redirect='http://127.0.0.2:%d/f' % PORT2); rc, out = fetch(ma, st11, in11)
    check('FT11 a redirect to a host the manifest does not name: refused; to one it allows: taken', ok1 and rc == 0 and sha_file(os.path.join(in11, 'models', 'a.bin')) == h1)
finally:
    for s in servers: s.shutdown()
    shutil.rmtree(T, ignore_errors=True)
r = subprocess.run([PY, os.path.join(HERE, 'test_share.py')], capture_output=True, text=True, timeout=900)   # FT12-FT14 (05.6)
for l in r.stdout.splitlines():
    if l.startswith(('PASS', 'FAIL')): print(l, flush=True); RES.append(l.startswith('PASS'))
print('== %d of %d checks pass' % (sum(RES), len(RES)))
if RES and all(RES): print('ALL PASS')
