# docs\fetch-spec.md 6b and 6c (plan 05's round 05.6): a part file from a published GGUF, and members as a source.
# Against a local HTTP server (nothing from the internet). test_fetch.py runs FT12-FT14 at its end.
#   python test_share.py                          FT12-FT14 (seconds)
#   python test_share.py --only FT15 --model PATH the real file: the suite's mini model served from this PC (~15 min;
#                                                 the disk's free space read first: three times the part + 2 GB)
import hashlib, http.server, json, os, shutil, struct, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); PY = sys.executable
sys.path.insert(0, HERE)
import dn_share
ONLY = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else ['FT12', 'FT13', 'FT14']
MODEL = sys.argv[sys.argv.index('--model') + 1] if '--model' in sys.argv else ''
RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)

FILES = {}            # name -> bytes, or a path on disk (FT15)
S = dict(served=0)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def log_message(s, *a): pass
    def do_GET(s):
        name = s.path.split('/')[-1]
        if name not in FILES: s.send_response(404); s.end_headers(); return
        src = FILES[name]; size = len(src) if isinstance(src, (bytes, bytearray)) else os.path.getsize(src)
        rng = s.headers.get('Range'); a, z, code = 0, size - 1, 200
        if rng: lo, hi = rng.split('=')[1].split('-'); a = int(lo); z = min(int(hi), size - 1); code = 206
        s.send_response(code); s.send_header('Content-Length', str(z - a + 1))
        if code == 206: s.send_header('Content-Range', 'bytes %d-%d/%d' % (a, z, size))
        s.end_headers()
        if isinstance(src, (bytes, bytearray)):
            body = bytes(src[a:z + 1])
            try: s.wfile.write(body)
            except OSError: return
            S['served'] += len(body); return
        with open(src, 'rb') as f:
            f.seek(a); left = z - a + 1
            while left > 0:
                b = f.read(min(left, 1 << 20))
                if not b: return
                try: s.wfile.write(b)
                except OSError: return
                S['served'] += len(b); left -= len(b)
class Srv(http.server.ThreadingHTTPServer):
    def handle_error(s, request, client_address): pass
srv = Srv(('127.0.0.1', 0), H); srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()
PORT = srv.server_address[1]; BASE = 'http://127.0.0.1:%d/f/' % PORT
T = tempfile.mkdtemp(prefix='dn-share-')

def kv_pack(key, t, val):   # one GGUF key: the types the test uses (4 u32, 8 string, 9 array of strings)
    kb = key.encode(); out = struct.pack('<Q', len(kb)) + kb + struct.pack('<I', t)
    if t == 4: return out + struct.pack('<I', val)
    if t == 8: vb = val.encode(); return out + struct.pack('<Q', len(vb)) + vb
    if t == 9:
        out += struct.pack('<IQ', 8, len(val))
        for v in val: vb = v.encode(); out += struct.pack('<Q', len(vb)) + vb
        return out
    raise ValueError(t)
def make_gguf(seed, layers=4, align=32):   # 4 layers, 3 tensors a layer, random bytes, the alignment 32
    def rnd(n, k): return b''.join(hashlib.sha256(b'%d-%d-%d' % (seed, k, i)).digest() for i in range((n + 31) // 32))[:n]
    kvs = [kv_pack('general.architecture', 8, 'testarch'), kv_pack('test.block_count', 4, layers),
           kv_pack('tokenizer.ggml.tokens', 9, ['tok%d' % i for i in range(300)])]
    ts = [('token_embd.weight', 0, [8, 16]), ('output_norm.weight', 0, [8])]
    for L in range(layers): ts += [('blk.%d.attn.weight' % L, 0, [8, 8]), ('blk.%d.ffn.weight' % L, 1, [8, 8]), ('blk.%d.norm.weight' % L, 0, [8])]
    ts.append(('output.weight', 1, [8, 16]))
    ti = bytearray(); off = 0; datas = []
    for k, (nm, ty, dims) in enumerate(ts):
        n = 1
        for d in dims: n *= d
        size = n * (4 if ty == 0 else 2); datas.append(rnd(size, k))
        nb = nm.encode(); ti += struct.pack('<Q', len(nb)) + nb + struct.pack('<I', len(dims))
        for d in dims: ti += struct.pack('<Q', d)
        ti += struct.pack('<IQ', ty, off); off += (size + align - 1) // align * align
    head = b'GGUF' + struct.pack('<IQQ', 3, len(ts), len(kvs)) + b''.join(kvs) + bytes(ti)
    out = bytearray(head + b'\0' * ((len(head) + align - 1) // align * align - len(head)))
    for d in datas: out += d + b'\0' * ((len(d) + align - 1) // align * align - len(d))
    return bytes(out)
def run(args, env=None):
    e = dict(os.environ); e['DN_FETCH_TEST_FAST'] = '1'; e.update(env or {})
    r = subprocess.run([PY] + args, capture_output=True, text=True, env=e, timeout=1800)
    return r.returncode, r.stdout + r.stderr
def tensors_of(path):
    h = dn_share.read_header(dn_share.local_get(path), os.path.getsize(path)); f = open(path, 'rb'); out = {}
    for t in h['tensors']: f.seek(h['data_start'] + t['offset']); out[t['name']] = f.read(t['size'])
    f.close(); return h, out

try:
    if 'FT12' in ONLY or 'FT13' in ONLY:
        src = make_gguf(12); FILES['src.gguf'] = src; local = os.path.join(T, 'src.gguf'); open(local, 'wb').write(src)
        man = os.path.join(T, 'part.json'); st = os.path.join(T, 'store12'); out = os.path.join(T, 'part12.gguf')
        rc, o = run([os.path.join(HERE, 'dn_share.py'), 'plan', local, BASE + 'src.gguf', '1:3', man, '--chunk', '4096'])
        m = json.load(open(man)); e = m['files'][0]; rg_sum = sum(n for _, n in e['sources'][0]['ranges']); kv_len = e['part']['kv'][1]
    if 'FT12' in ONLY:
        S['served'] = 0
        rc1, o1 = run([os.path.join(HERE, 'dn_fetch.py'), 'fetch', man, '--store', st])
        fetched = S['served']
        rc2, o2 = run([os.path.join(HERE, 'dn_share.py'), 'assemble', man, st, out])
        total = S['served']
        hs, src_t = tensors_of(local); ho, out_t = tensors_of(out) if os.path.exists(out) else ({'n_kv': -1, 'kv': [0, 0]}, {})
        want = ['token_embd.weight', 'output_norm.weight'] + ['blk.%d.%s.weight' % (L, k) for L in (1, 2) for k in ('attn', 'ffn', 'norm')]
        same = sorted(out_t) == sorted(want) and all(out_t[n] == src_t[n] for n in want)
        kv_same = os.path.exists(out) and open(out, 'rb').read()[ho['kv'][0]:ho['kv'][0] + ho['kv'][1]] == src[hs['kv'][0]:hs['kv'][0] + hs['kv'][1]]
        check('FT12 a part of layers 1:3: planned, fetched, assembled; every kept tensor the source\'s bytes; only the ranges and the key section asked (SH-I1, SH-I2)',
              rc == 0 and rc1 == 0 and rc2 == 0 and same and kv_same and fetched == rg_sum and total == rg_sum + kv_len,
              '(%d tensors; asked %d = ranges %d + keys %d; plan %d, fetch %d, assemble %d)' % (len(out_t), total, rg_sum, kv_len, rc, rc1, rc2))
    if 'FT13' in ONLY:
        st13 = os.path.join(T, 'store13'); out13 = os.path.join(T, 'part13.gguf')
        k = next(t for t in dn_share.read_header(dn_share.local_get(local), len(src))['tensors'] if t['name'] == 'blk.1.attn.weight')
        h0 = dn_share.read_header(dn_share.local_get(local), len(src))
        bad = bytearray(src); bad[h0['data_start'] + k['offset'] + 5] ^= 1; FILES['src.gguf'] = bytes(bad)
        rc1, o1 = run([os.path.join(HERE, 'dn_fetch.py'), 'fetch', man, '--store', st13])
        sha = e['sha256']; none_kept = not os.path.exists(os.path.join(st13, sha[:2], sha))
        FILES['src.gguf'] = src; rc2, _ = run([os.path.join(HERE, 'dn_fetch.py'), 'fetch', man, '--store', st13])
        badk = bytearray(src); badk[h0['kv'][0] + 30] ^= 1; FILES['src.gguf'] = bytes(badk)
        rc3, o3 = run([os.path.join(HERE, 'dn_share.py'), 'assemble', man, st13, out13])
        FILES['src.gguf'] = src
        check('FT13 the source changed after the plan: a tensor byte refused by its chunk\'s hash, a key byte by keys_sha256; nothing installed',
              rc1 == 2 and none_kept and rc2 == 0 and rc3 == 2 and 'not this release' in o3 and not os.path.exists(out13),
              '(fetch with a changed tensor: exit %d; assemble with a changed key: exit %d)' % (rc1, rc3))
    if 'FT14' in ONLY:
        src = make_gguf(14); FILES['s14.gguf'] = src; local = os.path.join(T, 's14.gguf'); open(local, 'wb').write(src)
        man = os.path.join(T, 'p14.json'); stA = os.path.join(T, 'store14a')
        run([os.path.join(HERE, 'dn_share.py'), 'plan', local, BASE + 's14.gguf', '0:4', man, '--chunk', '4096'])
        rc0, _ = run([os.path.join(HERE, 'dn_fetch.py'), 'fetch', man, '--store', stA])   # a holder's store, filled
        e = json.load(open(man))['files'][0]; sha = e['sha256']
        p = subprocess.Popen([PY, os.path.join(HERE, 'dn_fetch.py'), 'serve', '--store', stA, '--port', '0'], stdout=subprocess.PIPE, text=True)
        line = p.stdout.readline(); sport = int(line.strip().rsplit(':', 1)[1])
        def get(path, rng=None):
            rq = urllib.request.Request('http://127.0.0.1:%d/%s' % (sport, path), headers={'Range': 'bytes=%d-%d' % rng} if rng else {})
            try: r = urllib.request.urlopen(rq, timeout=10); return r.status, r.read()
            except urllib.error.HTTPError as x: return x.code, b''
        whole = open(os.path.join(stA, sha[:2], sha), 'rb').read()
        sa = get(sha, (100, 299)); sb = get('0' * 64); sc = get('..%2f..%2fsecret'); sd = get(sha[:2] + '/' + sha)
        serve_ok = sa == (206, whole[100:300]) and sb[0] == 404 and sc[0] == 404 and sd[0] == 404
        # the publisher down (a port nothing listens on), the holder as the second source
        dead = Srv(('127.0.0.1', 0), H); dport = dead.server_address[1]; dead.server_close()
        m2 = json.load(open(man)); m2['files'][0]['sources'] = [{'url': 'http://127.0.0.1:%d/f/s14.gguf' % dport, 'ranges': m2['files'][0]['sources'][0]['ranges']},
                                                                {'url': 'http://127.0.0.1:%d/%s' % (sport, sha), 'peer': 'ab' * 32}]
        man2 = os.path.join(T, 'p14peer.json'); json.dump(m2, open(man2, 'w'))
        stB, stC = os.path.join(T, 'store14b'), os.path.join(T, 'store14c')
        rcn, on = run([os.path.join(HERE, 'dn_fetch.py'), 'fetch', man2, '--store', stC])                 # no yes: refused
        rcy, oy = run([os.path.join(HERE, 'dn_fetch.py'), 'fetch', man2, '--store', stB, '--yes-mb', '1'])   # within the yes
        p.kill(); p.wait()
        got = os.path.join(stB, sha[:2], sha)
        check('FT14 a holder serves its store by hash (ranges; nothing but a stored hash); the publisher down: the holder used only within the owner\'s yes (SH-I3)',
              rc0 == 0 and serve_ok and rcn == 2 and 'needs your yes' in on and not os.path.exists(os.path.join(stC, sha[:2], sha)) and rcy == 0 and 'PEER' in oy and os.path.exists(got) and open(got, 'rb').read() == whole,
              '(serve: %s %s %s %s; without a yes exit %d; with it exit %d)' % (sa[0], sb[0], sc[0], sd[0], rcn, rcy))
    if 'FT15' in ONLY:
        if not MODEL or not os.path.exists(MODEL): check('FT15 the real file', False, '(--model PATH is needed)')
        else:
            h = dn_share.read_header(dn_share.local_get(MODEL), os.path.getsize(MODEL)); ts = dn_share.kept(h, [(25, 40)])
            part = sum(t['size'] for t in ts); free = shutil.disk_usage(T).free
            if free < 3 * part + (2 << 30): check('FT15 the real file', False, '(%.1f GB free, %.1f GB needed: not run)' % (free / 2**30, (3 * part + (2 << 30)) / 2**30))
            else:
                FILES['mini.gguf'] = MODEL; man = os.path.join(T, 'p15.json'); st = os.path.join(T, 'store15'); out = os.path.join(T, 'mini-25-40.gguf')
                rc, o = run([os.path.join(HERE, 'dn_share.py'), 'plan', MODEL, BASE + 'mini.gguf', '25:40', man])
                S['served'] = 0
                rc1, o1 = run([os.path.join(HERE, 'dn_fetch.py'), 'fetch', man, '--store', st])
                rc2, o2 = run([os.path.join(HERE, 'dn_share.py'), 'assemble', man, st, out])
                ref = os.path.join(T, 'ref-25-40.gguf')
                rc3, o3 = run([os.path.join(HERE, '..', 'mt-block', 'gguf_part.py'), MODEL, '25', '40', ref])
                same = rc3 == 0 and os.path.exists(out) and os.path.getsize(out) == os.path.getsize(ref) and dn_share.chunk_hashes(out, [(0, os.path.getsize(out))], 1 << 26)[0] == dn_share.chunk_hashes(ref, [(0, os.path.getsize(ref))], 1 << 26)[0]
                check('FT15 the mini model\'s layers 25:40 by ranges: the assembled file byte for byte gguf_part.py\'s of the same layers (so the same block identity and text)',
                      rc == 0 and rc1 == 0 and rc2 == 0 and same, '(%.2f GB asked; plan %d fetch %d assemble %d gguf_part %d%s)' % (S['served'] / 1e9, rc, rc1, rc2, rc3, '' if rc3 == 0 else ': ' + o3.strip()[-120:]))
finally:
    srv.shutdown(); shutil.rmtree(T, ignore_errors=True)   # (this test's own temporary folder, outside the source tree)
print('== %d of %d checks pass' % (sum(RES), len(RES)))
if RES and all(RES): print('ALL PASS')
