# Plan 09.1's rest (docs\units-spec.md 8c, docs\fetch-spec.md 6d): a model's parts by unit, by range requests, against a local
# HTTP server (nothing from the internet), made-up GGUF files only (never a model), in a temporary folder outside the repository.
#   python tools\fetch\test_units_share.py
# US1 a 10-layer file, U 4 from s0 1 (dn_units.py cut's template): plan-units makes the common part and 3 units; select 0:2;
#     fetch; assemble --run 0:2: every kept tensor the source's, the same bytes as gguf_part.py's `1 9` file, as its `--run 0:2`
#     file and as 6b's part of layers 1:9; only the run's ranges and the key section asked (SH-I2, UN-I5)
# US2 without a template nothing changes: plan's entry has 6b's fields only; FT12-FT14 pass again (test_share.py); assemble of a
#     manifest of units without --run refused (UN-I6)
# US3 refused: a run of 9 units (select, gguf_part.py --run), a unit missing from the manifest, a template of another file, units
#     that overlap (plan-units, gguf_part.py --run), a run past K, --run with --head, s0 0
# US4 the head's entry (units-spec 8c, the program's AS-R1): a 12-layer file with one MTP layer, U 4 from s0 1 to 9: plan-units
#     --head --layout; select head; fetch; assemble --head the same bytes as gguf_part.py 0 1 --also 9:11 --head (UN-I7)
# US6 (round 573, units-spec 8c's ask_mb) plan-units --head of a units.json cut with --ask-mb 3072: the head entry's ask_mb 3072,
#     every other entry and the rest of the head entry as US4's; --ask-mb 3072 with U:s0:L the same; none: no field; --ask-mb
#     without --head, and --ask-mb 5 against the units.json's 3072, refused, nothing written
# US5 the head's refusals: a layout's wrong hash, another s0, no tail line, a tail where none, another U; --head without --layout
#     and the reverse; assemble --head without a head entry, with two, of another template, with --run; nothing written
import hashlib, http.server, json, os, shutil, struct, subprocess, sys, tempfile, threading
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.path.join(HERE, '..', '..')); PY = sys.executable
sys.path.insert(0, HERE)
import dn_share
SHARE = os.path.join(HERE, 'dn_share.py'); FETCH = os.path.join(HERE, 'dn_fetch.py'); UNITS = os.path.join(ROOT, 'tools', 'release', 'dn_units.py')
PART = os.path.join(ROOT, 'tools', 'mt-block', 'gguf_part.py')
RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)

FILES = {}; S = dict(served=0)
class H(http.server.BaseHTTPRequestHandler):   # test_share.py's server: Range answered with 206, the bytes counted
    protocol_version = 'HTTP/1.0'
    def log_message(s, *a): pass
    def do_GET(s):
        name = s.path.split('/')[-1]
        if name not in FILES: s.send_response(404); s.end_headers(); return
        src = FILES[name]; size = len(src)
        rng = s.headers.get('Range'); a, z, code = 0, size - 1, 200
        if rng: lo, hi = rng.split('=')[1].split('-'); a = int(lo); z = min(int(hi), size - 1); code = 206
        s.send_response(code); s.send_header('Content-Length', str(z - a + 1))
        if code == 206: s.send_header('Content-Range', 'bytes %d-%d/%d' % (a, z, size))
        s.end_headers(); body = bytes(src[a:z + 1])
        try: s.wfile.write(body)
        except OSError: return
        S['served'] += len(body)
class Srv(http.server.ThreadingHTTPServer):
    def handle_error(s, request, client_address): pass
srv = Srv(('127.0.0.1', 0), H); srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = 'http://127.0.0.1:%d/f/' % srv.server_address[1]
T = tempfile.mkdtemp(prefix='dn-units-share-')
assert not os.path.abspath(T).lower().startswith(ROOT.lower())

def kv_pack(key, t, val):   # one GGUF key: 4 u32, 8 string
    kb = key.encode(); out = struct.pack('<Q', len(kb)) + kb + struct.pack('<I', t)
    if t == 4: return out + struct.pack('<I', val)
    vb = val.encode(); return out + struct.pack('<Q', len(vb)) + vb
def make_gguf(seed, layers=10, align=32, nextn=0):   # 3 tensors a layer (f32, f16, f32), random bytes, the alignment 32
    def rnd(n, k): return b''.join(hashlib.sha256(b'%d-%d-%d' % (seed, k, i)).digest() for i in range((n + 31) // 32))[:n]
    kvs = [kv_pack('general.architecture', 8, 'testarch'), kv_pack('testarch.block_count', 4, layers), kv_pack('testarch.embedding_length', 4, 8)]
    if nextn: kvs.append(kv_pack('testarch.nextn_predict_layers', 4, nextn))   # units-spec 8c's head: an MTP layer past the last ordinary one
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
def run(args):
    e = dict(os.environ); e['DN_FETCH_TEST_FAST'] = '1'
    r = subprocess.run([PY] + args, capture_output=True, text=True, env=e, timeout=600)
    return r.returncode, r.stdout + r.stderr
def tensors_of(path):
    h = dn_share.read_header(dn_share.local_get(path), os.path.getsize(path)); out = {}
    with open(path, 'rb') as f:
        for t in h['tensors']: f.seek(h['data_start'] + t['offset']); out[t['name']] = f.read(t['size'])
    return out
def rb(p): return open(p, 'rb').read() if os.path.exists(p) else None
def want_of(lo, hi): return ['token_embd.weight', 'output_norm.weight'] + ['blk.%d.%s.weight' % (L, k) for L in range(lo, hi) for k in ('attn', 'ffn', 'norm')]

try:
    src = make_gguf(9); FILES['src.gguf'] = src; local = os.path.join(T, 'src.gguf'); open(local, 'wb').write(src)
    udir = os.path.join(T, 'units'); rcu, ou = run([UNITS, 'cut', local, '4', '1', udir]); uj = os.path.join(udir, 'units.json')
    # US1
    man = os.path.join(T, 'units-man.json'); rc0, o0 = run([SHARE, 'plan-units', local, BASE + 'src.gguf', uj, man, '--chunk', '4096'])
    m = json.load(open(man)) if rc0 == 0 else {'files': []}; fs = m['files']
    shape = len(fs) == 4 and fs[0]['part'].get('common') == 1 and [t[0] for t in fs[0]['part']['tensors']] == ['token_embd.weight', 'output_norm.weight']
    for k, (lo, hi) in enumerate([(1, 5), (5, 9), (9, 10)]):
        shape = shape and len(fs) == 4 and fs[k + 1]['part'].get('unit') == k and [t[0] for t in fs[k + 1]['part']['tensors']] == want_of(lo, hi)[2:] and fs[k + 1]['part']['template']['model'] == hashlib.sha256(src).hexdigest()
    rman = os.path.join(T, 'run-man.json'); rc1, o1 = run([SHARE, 'select', man, '0:2', rman])
    re_ = json.load(open(rman))['files'] if rc1 == 0 else []
    rg_sum = sum(n for e in re_ for _, n in e['sources'][0]['ranges']); kv_len = fs[0]['part']['kv'][1] if fs else -1
    st = os.path.join(T, 'store'); out = os.path.join(T, 'run-0-2.gguf')
    S['served'] = 0; rc2, o2 = run([FETCH, 'fetch', rman, '--store', st]); fetched = S['served']
    rc3, o3 = run([SHARE, 'assemble', rman, st, out, '--run', '0:2']); total = S['served']
    ref1 = os.path.join(T, 'ref-1-9.gguf'); ref2 = os.path.join(T, 'ref-run-0-2.gguf')
    rc4, o4 = run([PART, local, '1', '9', ref1]); rc5, o5 = run([PART, local, '--run', uj, '0:2', ref2])
    m6 = os.path.join(T, 'p6b.json'); st6 = os.path.join(T, 'store6b'); out6 = os.path.join(T, 'p6b-1-9.gguf')
    rc6, _ = run([SHARE, 'plan', local, BASE + 'src.gguf', '1:9', m6, '--chunk', '4096']); rc7, _ = run([FETCH, 'fetch', m6, '--store', st6]); rc8, _ = run([SHARE, 'assemble', m6, st6, out6])
    srct = tensors_of(local); got = tensors_of(out) if os.path.exists(out) else {}
    same_t = sorted(got) == sorted(want_of(1, 9)) and all(got[n] == srct[n] for n in got)
    b_out, b1, b2, b6 = rb(out), rb(ref1), rb(ref2), rb(out6)
    check('US1 plan-units: the common part and 3 units; select 0:2, fetch, assemble --run 0:2: every kept tensor the source\'s; the same bytes as gguf_part.py 1 9, its --run 0:2 and 6b\'s part 1:9; only the run\'s ranges and the keys asked',
          rcu == 0 and rc0 == 0 and shape and rc1 == 0 and len(re_) == 3 and rc2 == 0 and rc3 == 0 and same_t and b_out is not None and b_out == b1 == b2 == b6 and fetched == rg_sum and total == rg_sum + kv_len,
          '(cut %d, plan-units %d, select %d, fetch %d, assemble %d, gguf_part %d %d, 6b %d %d %d; shape %s; tensors %s; bytes: out=gguf_part %s, gguf_part=--run %s, out=6b %s; asked %d = ranges %d + keys %d)'
          % (rcu, rc0, rc1, rc2, rc3, rc4, rc5, rc6, rc7, rc8, shape, same_t, b_out == b1, b1 == b2, b_out == b6, total, rg_sum, kv_len))
    # US2
    m2 = os.path.join(T, 'p2.json'); rcp, _ = run([SHARE, 'plan', local, BASE + 'src.gguf', '1:3', m2, '--chunk', '4096'])
    e2 = json.load(open(m2))['files'][0] if rcp == 0 else {}
    fields = set(e2) == {'path', 'size', 'sha256', 'chunk', 'chunks', 'sources', 'part'} and set(e2.get('part', {})) == {'layers', 'extra', 'keys_sha256', 'kv', 'n_kv', 'alignment', 'source_size', 'tensors'}
    rcn, on = run([SHARE, 'assemble', man, st, os.path.join(T, 'no.gguf')])
    rct, ot = run([os.path.join(HERE, 'test_share.py')])
    check('US2 without a template: plan\'s entry has 6b\'s fields only; FT12-FT14 pass again; assemble of a units manifest without --run refused',
          rcp == 0 and fields and rcn == 2 and 'part entries' in on and not os.path.exists(os.path.join(T, 'no.gguf')) and rct == 0 and 'ALL PASS' in ot,
          '(plan %d, fields %s; assemble without --run %d; test_share.py %d: %s)' % (rcp, fields, rcn, rct, ot.strip().splitlines()[-1] if ot.strip() else ''))
    # US3
    u1 = os.path.join(T, 'units1'); rcc, _ = run([UNITS, 'cut', local, '1', '1', u1])   # 9 units of one layer
    man9 = os.path.join(T, 'man9.json'); rc9, _ = run([SHARE, 'plan-units', local, BASE + 'src.gguf', '1:1', man9, '--chunk', '4096'])
    ra, oa = run([SHARE, 'select', man9, '0:9', os.path.join(T, 'x.json')])
    rb_, ob = run([PART, local, '--run', os.path.join(u1, 'units.json'), '0:9', os.path.join(T, 'x9.gguf')])
    mm = json.load(open(man)); mm['files'] = [e for e in mm['files'] if e['part'].get('unit') != 1]; mmp = os.path.join(T, 'miss.json'); json.dump(mm, open(mmp, 'w'))
    rc_, oc = run([SHARE, 'select', mmp, '0:2', os.path.join(T, 'x2.json')])
    other = os.path.join(T, 'other.gguf'); open(other, 'wb').write(make_gguf(10))
    rd, od = run([SHARE, 'plan-units', other, BASE + 'other.gguf', uj, os.path.join(T, 'x3.json')])
    j = json.load(open(uj)); j['units'][1]['lo'] = 4; ov = os.path.join(T, 'overlap.json'); json.dump(j, open(ov, 'w'))
    j2 = dict(j); j2['model'] = hashlib.sha256(src).hexdigest(); ov2 = os.path.join(T, 'overlap2.json'); json.dump(j2, open(ov2, 'w'))
    re1, oe1 = run([SHARE, 'plan-units', local, BASE + 'src.gguf', ov2, os.path.join(T, 'x4.json')])
    re2, oe2 = run([PART, local, '--run', ov, '0:2', os.path.join(T, 'x4.gguf')])
    rf, of = run([PART, local, '--run', uj, '2:4', os.path.join(T, 'x5.gguf')])
    rg, og = run([PART, local, '--run', uj, '0:1', os.path.join(T, 'x6.gguf'), '--head'])
    rh, oh = run([SHARE, 'plan-units', local, BASE + 'src.gguf', '4:0', os.path.join(T, 'x7.json')])
    nothing = not any(os.path.exists(os.path.join(T, n)) for n in ('x.json', 'x9.gguf', 'x2.json', 'x3.json', 'x4.json', 'x4.gguf', 'x5.gguf', 'x6.gguf', 'x7.json'))
    check('US3 refused: 9 units (select, gguf_part.py), a missing unit, a template of another file, overlapping units (plan-units, gguf_part.py), a run past K, --run with --head, s0 0; nothing written',
          rcc == 0 and rc9 == 0 and ra == 2 and 'R_MAX' in oa and rb_ == 1 and 'R_MAX' in ob and rc_ == 2 and 'unit 1' in oc and rd == 2 and 'another file' in od
          and re1 == 2 and 'tile' in oe1 and re2 == 1 and 'tile' in oe2 and rf == 1 and rg == 1 and rh == 2 and nothing,
          '(exits %d %d %d %d %d %d %d %d %d %d; nothing written %s)' % (ra, rb_, rc_, rd, re1, re2, rf, rg, rh, rcc, nothing))
    # US4 (units-spec 8c, the program's AS-R1): the head's entry
    hsrc = make_gguf(21, layers=12, nextn=1); FILES['head.gguf'] = hsrc; hloc = os.path.join(T, 'head.gguf'); open(hloc, 'wb').write(hsrc)
    def layout_text(s0, units, tail, U, K, bad_hash=False):   # chain-spec 20.6's shape; its identities made up (mt-block checks them)
        lines = ['0 %d 8 %s' % (s0 - 1, 'a' * 32)] + ['%d %d 8 %s' % (lo, hi - 1, 'b' * 32) for lo, hi in units]
        lines += (['%d %d 8 %s' % (tail[0], tail[1], 'c' * 32)] if tail else []) + ['units %d %d %d' % (U, K, min(K, 8))]
        for u in range(K):
            for v in range(u + 1, min(K, u + min(K, 8))): lines.append('%d %d 8 %s' % (units[u][0], units[v][1] - 1, 'd' * 32))
        body = ''.join(l + '\n' for l in lines)
        return body + 'layout ' + ('0' * 32 if bad_hash else hashlib.sha256(body.encode()).hexdigest()[:32]) + '\n'
    lay = os.path.join(T, 'head.layout'); good = layout_text(1, [(1, 5), (5, 9)], (9, 10), 4, 2)
    open(lay, 'w', newline='\n').write(good)
    hman = os.path.join(T, 'head-man.json')
    r1, o1h = run([SHARE, 'plan-units', hloc, BASE + 'head.gguf', '4:1:9', hman, '--chunk', '4096', '--head', '--layout', lay])
    hf = json.load(open(hman))['files'] if r1 == 0 else []
    he = [e for e in hf if e['part'].get('head') == 1]
    want_head = ['output.weight'] + ['blk.%d.%s.weight' % (L, k) for L in (0, 9, 10, 11) for k in ('attn', 'ffn', 'norm')]
    hshape = len(hf) == 4 and len(he) == 1 and [t[0] for t in he[0]['part']['tensors']] == want_head and he[0]['part']['layers'] == '0:1,9:11' and he[0]['part']['layout'] == good
    hsel = os.path.join(T, 'head-sel.json'); r2, o2h = run([SHARE, 'select', hman, 'head', hsel])
    hs_ = json.load(open(hsel))['files'] if r2 == 0 else []
    hrg = sum(n for e in hs_ for _, n in e['sources'][0]['ranges']); hkv = hf[0]['part']['kv'][1] if hf else -1
    hst = os.path.join(T, 'hstore'); hout = os.path.join(T, 'head-out.gguf')
    S['served'] = 0; r3, _ = run([FETCH, 'fetch', hsel, '--store', hst]); hfetched = S['served']
    r4, o4h = run([SHARE, 'assemble', hsel, hst, hout, '--head']); htotal = S['served']
    href = os.path.join(T, 'head-ref.gguf'); r5, o5h = run([PART, hloc, '0', '1', href, '--also', '9:11', '--head'])
    hb, hr = rb(hout), rb(href)
    hsrct = tensors_of(hloc); hgot = tensors_of(hout) if os.path.exists(hout) else {}
    hsame = sorted(hgot) == sorted(want_head + ['token_embd.weight', 'output_norm.weight']) and all(hgot[n] == hsrct[n] for n in hgot)
    check('US4 the head\'s entry: plan-units --head --layout (its tensors, layers and layout); select head; fetch; assemble --head: the same bytes as gguf_part.py 0 1 --also 9:11 --head; only its ranges and the key section asked (UN-I7)',
          r1 == 0 and hshape and r2 == 0 and len(hs_) == 2 and r3 == 0 and r4 == 0 and r5 == 0 and hsame and hb is not None and hb == hr and hfetched == hrg and htotal == hrg + hkv,
          '(plan %d, select %d, fetch %d, assemble %d, gguf_part %d; shape %s; tensors %s; bytes the same %s; asked %d = ranges %d + keys %d)%s'
          % (r1, r2, r3, r4, r5, hshape, hsame, hb == hr, htotal, hrg, hkv, '' if r1 == r2 == r4 == r5 == 0 else ' ' + (o1h + o2h + o4h + o5h)[-400:]))
    # US5 (units-spec 8c): the head's refusals, nothing written
    def plan_head(name, text, spec='4:1:9', with_head=True, with_layout=True):
        lp = os.path.join(T, name + '.layout'); open(lp, 'w', newline='\n').write(text); mo = os.path.join(T, name + '.json')
        rc, o = run([SHARE, 'plan-units', hloc, BASE + 'head.gguf', spec, mo, '--chunk', '4096'] + (['--head'] if with_head else []) + (['--layout', lp] if with_layout else []))
        return rc, o, os.path.exists(mo)
    out5 = []
    for name, text, spec, word, wh, wl in (
            ('a wrong hash', layout_text(1, [(1, 5), (5, 9)], (9, 10), 4, 2, bad_hash=True), '4:1:9', 'hash', True, True),
            ('another s0', layout_text(2, [(2, 6), (6, 9)], (9, 10), 4, 2), '4:1:9', 'front', True, True),
            ('no tail line', layout_text(1, [(1, 5), (5, 9)], None, 4, 2), '4:1:9', 'no tail', True, True),
            ('a tail where none', layout_text(1, [(1, 5), (5, 9), (9, 11)], (11, 11), 4, 3), '4:1:11', 'a tail where', True, True),
            ('another U', layout_text(1, [(1, 4), (4, 7), (7, 9)], (9, 10), 3, 3), '4:1:9', 'units', True, True),
            ('--head without --layout', good, '4:1:9', 'together', True, False),
            ('--layout without --head', good, '4:1:9', 'together', False, True)):
        rc, o, made = plan_head('l%d' % len(out5), text, spec, wh, wl); out5.append((name, rc == 2 and word in o and not made, rc))
    noh = os.path.join(T, 'noh.gguf'); rca, oa5 = run([SHARE, 'assemble', man, st, noh, '--head'])
    out5.append(('assemble --head without a head entry', rca == 2 and 'head entries' in oa5 and not os.path.exists(noh), rca))
    two = json.load(open(hman)); two['files'].append(json.loads(json.dumps(he[0] if he else {}))); twop = os.path.join(T, 'two.json'); json.dump(two, open(twop, 'w'))
    rcb, ob5 = run([SHARE, 'assemble', twop, hst, os.path.join(T, 'two.gguf'), '--head'])
    out5.append(('two head entries', rcb == 2 and 'head entries' in ob5 and not os.path.exists(os.path.join(T, 'two.gguf')), rcb))
    oth = json.load(open(hman)); [e for e in oth['files'] if e['part'].get('head') == 1][0]['part']['template']['K'] = 9
    othp = os.path.join(T, 'oth.json'); json.dump(oth, open(othp, 'w'))
    rcc5, oc5 = run([SHARE, 'assemble', othp, hst, os.path.join(T, 'oth.gguf'), '--head'])
    out5.append(('a head of another template', rcc5 == 2 and 'release' in oc5 and not os.path.exists(os.path.join(T, 'oth.gguf')), rcc5))
    rcd, od5 = run([SHARE, 'assemble', hsel, hst, os.path.join(T, 'hr.gguf'), '--head', '--run', '0:1'])
    out5.append(('--head with --run', rcd == 2 and 'with --run' in od5 and not os.path.exists(os.path.join(T, 'hr.gguf')), rcd))
    check('US5 the head\'s refusals: ' + '; '.join('%s %s' % (n, 'refused' if ok else 'NOT refused (exit %d)' % rc) for n, ok, rc in out5), all(x[1] for x in out5))
    # US6 (round 573, units-spec 8c): the head entry's ask_mb
    UNITS_PY = os.path.join(ROOT, 'tools', 'release', 'dn_units.py'); u6 = os.path.join(T, 'u6')
    rc6, o6 = run([UNITS_PY, 'cut', hloc, '4', '1', u6, '--tail', '9', '--ask-mb', '3072'])
    def mf_of(name, spec, *more):
        mo = os.path.join(T, name + '.json'); rc, o = run([SHARE, 'plan-units', hloc, BASE + 'head.gguf', spec, mo, '--chunk', '4096', '--head', '--layout', lay] + list(more))
        return rc, o, (json.load(open(mo))['files'] if rc == 0 and os.path.exists(mo) else []), os.path.exists(mo)
    def heads(fs): return [e for e in fs if e['part'].get('head') == 1]
    a6 = mf_of('us6a', os.path.join(u6, 'units.json')); b6 = mf_of('us6b', '4:1:9', '--ask-mb', '3072')
    c6 = mf_of('us6c', os.path.join(u6, 'units.json'), '--ask-mb', '5')
    d6o = os.path.join(T, 'us6d.json'); rd6, od6 = run([SHARE, 'plan-units', hloc, BASE + 'head.gguf', '4:1:9', d6o, '--ask-mb', '3072'])
    def same_but_ask(fs):   # every entry as US4's manifest (hf), the head entry but its ask_mb
        if len(fs) != len(hf): return False
        for x, y in zip(fs, hf):
            x2 = json.loads(json.dumps(x)); x2['part'].pop('ask_mb', None)
            if x2 != y: return False
        return True
    ok6 = (rc6 == 0 and a6[0] == 0 and [e['part'].get('ask_mb') for e in heads(a6[2])] == [3072] and same_but_ask(a6[2])
           and b6[0] == 0 and [e['part'].get('ask_mb') for e in heads(b6[2])] == [3072] and same_but_ask(b6[2])
           and all('ask_mb' not in e['part'] for e in hf) and all('ask_mb' not in e['part'] for e in a6[2] + b6[2] if e['part'].get('head') != 1)
           and c6[0] == 2 and 'differ' in c6[1] and not c6[3] and rd6 == 2 and 'without --head' in od6 and not os.path.exists(d6o))
    check('US6 the head entry\'s ask_mb: from units.json and from --ask-mb, 3072, the rest as US4\'s; none without it; --ask-mb without --head and against the template refused',
          ok6, '(cut %d; plan %d %d; against %d; without --head %d)%s' % (rc6, a6[0], b6[0], c6[0], rd6, '' if ok6 else ' ' + (o6 + a6[1] + b6[1])[-300:]))
finally:
    srv.shutdown(); shutil.rmtree(T, ignore_errors=True)   # (this test's own temporary folder, outside the source tree)
k = sum(RES); print('== %d of %d checks pass' % (k, len(RES)))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
