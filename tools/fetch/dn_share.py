# A member's share by range requests (docs\fetch-spec.md 6b; plan 05's round 05.6): a part file of a published GGUF,
# made from only the bytes the part needs. The standard library only (as dn_fetch.py).
#   python dn_share.py plan <local copy> <url> <layers> <out manifest> [--extra NAME,NAME] [--version V] [--chunk N] [--path P]
#       the release maker's side: reads the local copy's header (the same bytes as the published file at its revision),
#       writes a manifest entry whose source is the published file's byte ranges of the kept tensors, with "part"
#   python dn_share.py assemble <manifest> <store dir> <out.gguf>
#       the device's side, after `dn_fetch.py fetch <manifest>`: reads the source's key section by one range request
#       (its hash must be the manifest's), writes the part GGUF: every key of the source, the kept tensors' infos with
#       new offsets, each tensor's data at the source's alignment (the layout tools\mt-block\gguf_part.py writes)
#   python dn_share.py show <gguf>        the header as this reader sees it (names, types, dims, sizes)
# Plan 09.1 (docs\units-spec.md 8c, docs\fetch-spec.md 6d): a release with a template of units (unit_layers)
#   python dn_share.py plan-units <local copy> <url> <units.json | U:s0[:L]> <out manifest> [--version V] [--chunk N] [--prefix P]
#       one manifest of K + 1 entries: the common part (token_embd.weight, output_norm.weight) and one entry a unit (its blk tensors)
#   python dn_share.py select <manifest> <A>:<B> <out manifest>       the common entry and the units A..B-1 (what dn_fetch.py fetches)
#   python dn_share.py assemble <manifest> <store dir> <out.gguf> --run <A>:<B>
#       the run's part file: the same bytes as tools\mt-block\gguf_part.py <whole> --run <units.json> <A>:<B> (UN-I5)
# The head's entry (units-spec 8c; the program's AS-R1): what a device needs to ask, beside its members' runs
#   python dn_share.py plan-units ... --head --layout <file>   one more entry, "head": 1: gguf_part.py's
#       `0 <s0> [--also <a>:<Lf>] --head` less the common two, and the layout's text (mt-block layout ... units:<U> ...)
#   python dn_share.py select <manifest> head <out manifest>       the common entry and the head entry
#   python dn_share.py assemble <manifest> <store dir> <out.gguf> --head
#       the head's file: the same bytes as gguf_part.py's (UN-I7)
# <layers>: "lo:hi[,lo:hi]" (blk.lo .. blk.hi-1). token_embd.weight and output_norm.weight are always kept (round 142c).
import argparse, hashlib, json, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dn_fetch   # Source (the manifest's hosts only: F4), Refused, the store's layout

ALWAYS = ('token_embd.weight', 'output_norm.weight')
GGUF_MAGIC = b'GGUF'
# GGML's types: (block size, bytes a block), from gguf-py's GGML_QUANT_SIZES (src\llama.cpp\gguf-py\gguf\constants.py)
QK_K = 256
TYPES = {0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24), 8: (32, 34), 9: (32, 36),
         10: (256, 2 + 2 + QK_K // 16 + QK_K // 4), 11: (256, 2 + QK_K // 4 + QK_K // 8 + 12), 12: (256, 2 + 2 + QK_K // 2 + 12),
         13: (256, 2 + 2 + QK_K // 2 + QK_K // 8 + 12), 14: (256, 2 + QK_K // 2 + QK_K // 4 + QK_K // 16), 15: (256, 4 + QK_K + QK_K // 8),
         16: (256, 2 + QK_K // 4), 17: (256, 2 + QK_K // 4 + QK_K // 32), 18: (256, 2 + QK_K // 4 + QK_K // 8), 19: (256, 2 + QK_K // 8 + QK_K // 16),
         20: (32, 18), 21: (256, 2 + QK_K // 4 + QK_K // 8 + QK_K // 32 + 4), 22: (256, 2 + QK_K // 4 + QK_K // 16), 23: (256, 2 + 2 + QK_K // 2 + QK_K // 64),
         24: (1, 1), 25: (1, 2), 26: (1, 4), 27: (1, 8), 28: (1, 8), 29: (256, QK_K // 8 + QK_K // 16 + QK_K // 32), 30: (1, 2),
         34: (256, 2 + 4 * 13), 35: (256, 2 + 64), 39: (32, 17), 40: (64, 36), 41: (128, 18), 42: (64, 18), 43: (1, 1)}
# a key's value types: fixed sizes (8 STRING and 9 ARRAY are walked)
VSIZE = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

class Bad(Exception): pass

class Reader:
    """Reads a GGUF header through get(off, n) -> bytes, never past the bytes it was given (each read is bounded by
    what is left of the file when the size is known)."""
    def __init__(s, get, size=None):
        s.get, s.size, s.buf, s.base = get, size, b'', 0
    def need(s, end):   # make sure the buffer holds [base, end)
        if end <= s.base + len(s.buf): return
        want = max(end - s.base, 2 * len(s.buf), 1 << 20)
        if s.size is not None: want = min(want, s.size - s.base)
        if want < end - s.base: raise Bad('the header runs past the file\'s end')
        b = s.get(s.base + len(s.buf), want - len(s.buf))
        if len(b) != want - len(s.buf): raise Bad('a short read of the header')
        s.buf += b
    def take(s, pos, n):
        s.need(pos + n); return s.buf[pos - s.base:pos - s.base + n]
    def u32(s, pos): return struct.unpack('<I', s.take(pos, 4))[0], pos + 4
    def u64(s, pos): return struct.unpack('<Q', s.take(pos, 8))[0], pos + 8
    def string(s, pos):
        n, pos = s.u64(pos)
        if n > (1 << 24): raise Bad('a string of %d bytes in the header' % n)
        return s.take(pos, n), pos + n
    def value(s, t, pos, depth=0):   # skips one value; returns the position after it
        if t in VSIZE: return pos + VSIZE[t]
        if t == 8: _, pos = s.string(pos); return pos
        if t == 9:
            if depth: raise Bad('an array of arrays')
            it, pos = s.u32(pos); n, pos = s.u64(pos)
            if it in VSIZE:
                if s.size is not None and n * VSIZE[it] > s.size: raise Bad('an array larger than the file')
                return pos + n * VSIZE[it]
            if it not in (8,): raise Bad('an array of type %d' % it)
            for _ in range(n): _, pos = s.string(pos)
            return pos
        raise Bad('a value of type %d' % t)

def read_header(get, size=None):
    r = Reader(get, size)
    if r.take(0, 4) != GGUF_MAGIC: raise Bad('not a GGUF file')
    ver, p = r.u32(4)
    if ver != 3: raise Bad('GGUF version %d (3 is read)' % ver)
    n_t, p = r.u64(p); n_kv, p = r.u64(p)
    if n_t > 1 << 20 or n_kv > 1 << 20: raise Bad('%d tensors, %d keys: not believed' % (n_t, n_kv))
    kv_start = p; align = 32; arch = None; ints = {}   # plan 09.1: ints, the integer keys (u32, i32, u64, i64) as walked
    for _ in range(n_kv):
        k, p = r.string(p); t, p = r.u32(p)
        if k == b'general.alignment' and t == 4: align = struct.unpack('<I', r.take(p, 4))[0]
        if k == b'general.architecture' and t == 8: arch = r.string(p)[0].decode('utf-8', 'replace')
        if t in (4, 5, 10, 11): ints[k.decode('utf-8', 'replace')] = struct.unpack({4: '<I', 5: '<i', 10: '<Q', 11: '<q'}[t], r.take(p, 8 if t >= 10 else 4))[0]
        p = r.value(t, p)
    kv_end = p
    tensors = []
    for _ in range(n_t):
        nm, p = r.string(p); nd, p = r.u32(p)
        if nd > 4: raise Bad('a tensor of %d dimensions' % nd)
        dims = []
        for _ in range(nd): d, p = r.u64(p); dims.append(d)
        ty, p = r.u32(p); off, p = r.u64(p)
        if ty not in TYPES: raise Bad('tensor %s: type %d unknown here' % (nm.decode('utf-8', 'replace'), ty))
        bs, tb = TYPES[ty]; ne = 1
        for d in dims: ne *= d
        if dims and dims[0] % bs: raise Bad('tensor %s: its first dimension is not a whole number of blocks' % nm.decode())
        tensors.append({'name': nm.decode('utf-8'), 'dims': dims, 'type': ty, 'offset': off, 'size': ne // bs * tb})
    if align <= 0 or align & (align - 1): raise Bad('an alignment of %d' % align)
    data_start = (p + align - 1) // align * align
    for t in tensors:
        if t['offset'] % align: raise Bad('tensor %s: not at the alignment' % t['name'])
        if size is not None and data_start + t['offset'] + t['size'] > size: raise Bad('tensor %s past the file\'s end' % t['name'])
    return {'version': ver, 'n_kv': n_kv, 'kv': [kv_start, kv_end - kv_start], 'tensors': tensors, 'alignment': align,
            'data_start': data_start, 'arch': arch, 'ints': ints}

def parse_layers(spec):
    out = []
    for part in spec.split(','):
        lo, hi = part.split(':'); lo, hi = int(lo), int(hi)
        if not 0 <= lo < hi: raise Bad('layers %s' % part)
        out.append((lo, hi))
    return out

def kept(h, layers, extra=()):   # the part's tensors, in the order gguf_part.py writes them
    def layer_of(n):
        if not n.startswith('blk.'): return None
        try: return int(n.split('.')[1])
        except ValueError: return None
    first = [t for t in h['tensors'] if t['name'] in ALWAYS or t['name'] in extra]
    rest = [t for t in h['tensors'] if t not in first and layer_of(t['name']) is not None and any(lo <= layer_of(t['name']) < hi for lo, hi in layers)]
    return first + rest

def merged_ranges(h, ts):
    out = []
    for t in ts:
        a = h['data_start'] + t['offset']
        if out and out[-1][0] + out[-1][1] == a: out[-1][1] += t['size']
        else: out.append([a, t['size']])
    return out

def local_get(path):
    f = open(path, 'rb')
    def get(off, n): f.seek(off); return f.read(n)
    return get

def chunk_hashes(path, ranges, chunk):
    h, chunks, size = hashlib.sha256(), [], 0
    cur, cur_n = hashlib.sha256(), 0
    with open(path, 'rb') as f:
        for a, n in ranges:
            f.seek(a); left = n
            while left > 0:
                b = f.read(min(left, 1 << 20))
                if not b: raise Bad('a range past the end of %s' % path)
                left -= len(b); h.update(b); size += len(b)
                while b:
                    take = min(len(b), chunk - cur_n); cur.update(b[:take]); cur_n += take; b = b[take:]
                    if cur_n == chunk: chunks.append(cur.hexdigest()); cur = hashlib.sha256(); cur_n = 0
    if cur_n: chunks.append(cur.hexdigest())
    return h.hexdigest(), chunks, size

def plan(local, url, layers, out, extra=(), version='0.1.0', chunk=16 << 20, path=None):
    size = os.path.getsize(local); get = local_get(local)
    h = read_header(get, size); ly = parse_layers(layers)
    ts = kept(h, ly, extra)
    if not ts: raise Bad('no tensor in layers %s' % layers)
    rg = merged_ranges(h, ts)
    kv = get(h['kv'][0], h['kv'][1])
    sha, chunks, total = chunk_hashes(local, rg, chunk)
    entry = {'path': path or 'parts/%s-%s.ranges' % (os.path.basename(local), layers.replace(':', '-').replace(',', '_')),
             'size': total, 'sha256': sha, 'chunk': chunk, 'chunks': chunks,
             'sources': [{'url': url, 'ranges': rg}],
             'part': {'layers': layers, 'extra': list(extra), 'keys_sha256': hashlib.sha256(kv).hexdigest(), 'kv': h['kv'],
                      'n_kv': h['n_kv'], 'alignment': h['alignment'], 'source_size': size,
                      'tensors': [[t['name'], t['type'], t['dims'], t['size']] for t in ts]}}
    json.dump({'deepnile_manifest': 1, 'version': version, 'files': [entry]}, open(out, 'w'), indent=1)
    return entry

def pad(n, a): return (n + a - 1) // a * a

def write_part(out, kv, n_kv, tensors, align, data_reader):
    """tensors: [[name, type, dims, size]] in the part's order; data_reader(i) -> the i-th tensor's bytes."""
    ti = bytearray(); off = 0
    for name, ty, dims, size in tensors:
        nb = name.encode('utf-8')
        ti += struct.pack('<Q', len(nb)) + nb + struct.pack('<I', len(dims))
        for d in dims: ti += struct.pack('<Q', d)
        ti += struct.pack('<IQ', ty, off); off += pad(size, align)
    head = GGUF_MAGIC + struct.pack('<IQQ', 3, len(tensors), n_kv)
    tmp = out + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(head); f.write(kv); f.write(ti)
        p = len(head) + len(kv) + len(ti); f.write(b'\0' * (pad(p, align) - p))
        for i, (name, ty, dims, size) in enumerate(tensors):
            b = data_reader(i)
            if len(b) != size: raise Bad('tensor %s: %d bytes where %d are owed' % (name, len(b), size))
            f.write(b); f.write(b'\0' * (pad(size, align) - size))
    os.replace(tmp, out)

def assemble(manifest, store, out):
    m = dn_fetch.load_manifest(manifest)
    es = [e for e in m['files'] if 'part' in e]
    if len(es) != 1: raise Bad('the manifest names %d part entries (one is assembled)' % len(es))
    e = es[0]; pt = e['part']
    sf = os.path.join(store, e['sha256'][:2], e['sha256'])
    if not os.path.exists(sf) or os.path.getsize(sf) != e['size']: raise Bad('the part\'s bytes are not in the store: fetch first')
    src = dn_fetch.Source(e['sources'][0], e)   # the publisher (the manifest's hosts only, F4)
    c, r = src.get(src.url, (pt['kv'][0], pt['kv'][1]))
    try:
        if r.status != 206: raise Bad('the source gives no range for the key section (status %d)' % r.status)
        kv = r.read(pt['kv'][1])
    finally: c.close()
    if hashlib.sha256(kv).hexdigest() != pt['keys_sha256']: raise Bad('the source\'s file is not this release\'s (its key section differs)')
    sizes = [t[3] for t in pt['tensors']]
    if sum(sizes) != e['size']: raise Bad('the part\'s tensors and its bytes disagree')
    starts = [sum(sizes[:i]) for i in range(len(sizes))]
    f = open(sf, 'rb')
    def rd(i): f.seek(starts[i]); return f.read(sizes[i])
    try: write_part(out, kv, pt['n_kv'], pt['tensors'], pt['alignment'], rd)
    finally: f.close()
    return out

# plan 09.1 (units-spec 8c, fetch-spec 6d): the parts by unit
R_MAX = 8   # units-spec 3: a run is at most 8 units

def file_sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()

def units_of(U, s0, L):   # tools\release\dn_units.py's plan_units: [(k, lo, hi)], unit k = [s0 + kU, min(s0 + (k+1)U, L))
    out, k, lo = [], 0, s0
    while lo < L:
        hi = min(lo + U, L); out.append((k, lo, hi)); k += 1; lo = hi
    return out

def last_of(h):   # the file's last ordinary layer + 1: <arch>.block_count less <arch>.nextn_predict_layers; None: no block_count
    a = h['arch'] or ''; bc = h['ints'].get(a + '.block_count')
    return None if bc is None else bc - h['ints'].get(a + '.nextn_predict_layers', 0)

def template(local, h, spec):   # -> ({"unit_layers", "s0", "last", "K", "model"}, [(k, lo, hi)]); Bad when it does not hold
    Lf = last_of(h); sha = file_sha256(local)
    if os.path.isfile(spec):
        try: d = json.load(open(spec))
        except ValueError as x: raise Bad('the template %s does not read (%s)' % (spec, x))
        try:
            U, s0, L, K = int(d['unit_layers']), int(d['s0']), int(d['last']), int(d['K'])
            us = sorted((int(u['k']), int(u['lo']), int(u['hi'])) for u in d['units'])
        except (KeyError, TypeError, ValueError): raise Bad('the template %s is not dn_units.py\'s units.json' % spec)
        if d.get('v') != 1: raise Bad('the template\'s v is %r (1 is read)' % d.get('v'))
        if d.get('model') != sha: raise Bad('the template is of another file (its model %s..., this copy %s...)' % (str(d.get('model'))[:16], sha[:16]))
        if d.get('arch') != h['arch']: raise Bad('the template\'s arch %s is not the file\'s %s' % (d.get('arch'), h['arch']))
        if U < 1 or us != units_of(U, s0, L) or len(us) != K: raise Bad('the template\'s units do not tile [%d, %d) by %d from k 0 (a gap, an overlap or another cut)' % (s0, L, U))
    else:
        try: v = [int(x) for x in spec.split(':')]
        except ValueError: v = []
        if len(v) not in (2, 3): raise Bad('the template %s is neither a units.json nor U:s0[:L]' % spec)
        U, s0 = v[0], v[1]; L = v[2] if len(v) == 3 else Lf
        if L is None: raise Bad('the file has no %s.block_count: give L (U:s0:L)' % h['arch'])
        us = units_of(U, s0, L) if U >= 1 else []; K = len(us)
    # s0 >= 1: a member's part begins after the head's front (llama_mt_set_part_range refuses a first layer 0)
    if U < 1 or s0 < 1 or s0 >= L or (Lf is not None and L > Lf): raise Bad('U %d, s0 %d, L %d: not a template of this file (its last ordinary layer + 1: %s)' % (U, s0, L, Lf))
    return {'unit_layers': U, 's0': s0, 'last': L, 'K': K, 'model': sha}, us

HEAD_FIRST = ('token_embd.weight', 'output_norm.weight', 'output.weight')   # gguf_part.py --head's first group

def layout_check(text, tpl, Lf):   # units-spec 8c's head entry: the layout's shape against the template, and its own hash
    if len(text.encode('utf-8')) > 64 * 1024: raise Bad('the layout is over 64 KiB')
    lines = text.split('\n')
    if lines and lines[-1] == '': lines = lines[:-1]
    lines = [l[:-1] if l.endswith('\r') else l for l in lines]
    if len(lines) > 600 or len(lines) < 3: raise Bad('the layout has %d lines' % len(lines))
    body = ''.join(l + '\n' for l in lines[:-1]); last = lines[-1].split(' ')
    if len(last) != 2 or last[0] != 'layout' or last[1] != hashlib.sha256(body.encode('utf-8')).hexdigest()[:32]: raise Bad('the layout\'s last line is not the hash of its lines (chain-spec 20.3)')
    parts, units = [], None
    for l in lines[:-1]:
        w = l.split(' ')
        try:
            if w[0] == 'units':
                if units is not None or len(w) != 4: raise Bad('the layout\'s units line')
                units = (int(w[1]), int(w[2]), int(w[3])); continue
            if units is None:
                if len(w) != 4: raise Bad('a layout line that is not a part: %s' % l[:60])
                parts.append((int(w[0]), int(w[1])))
        except ValueError: raise Bad('a layout line that is not a part: %s' % l[:60])
    s0, a = tpl['s0'], tpl['last']
    if not parts or parts[0] != (0, s0 - 1): raise Bad('the layout\'s front is not 0-%d (the template\'s s0 %d)' % (s0 - 1, s0))
    tails = [p for p in parts if p[0] == a]
    if a < Lf and tails != [(a, Lf - 1)]: raise Bad('the layout has no tail %d-%d (the template\'s last %d, the file\'s last ordinary layer %d)' % (a, Lf - 1, a, Lf - 1))
    if a >= Lf and tails: raise Bad('the layout has a tail where the template leaves none')
    if units is None or units[0] != tpl['unit_layers'] or units[1] != tpl['K']: raise Bad('the layout\'s units %s are not the template\'s %d of %d layers' % (units, tpl['K'], tpl['unit_layers']))
    return text

def plan_units(local, url, spec, out, version='0.1.0', chunk=16 << 20, prefix=None, head=False, layout=None, ask_mb=None):
    if head != (layout is not None): raise Bad('--head and --layout go together (units-spec 8c)')
    # round 573 (units-spec 8c): the head entry's ask_mb, from the template's units.json or --ask-mb; given, never made up (UN-I11)
    if ask_mb is not None and not head: raise Bad('--ask-mb without --head (the field is the head entry\'s: units-spec 8c)')
    am = ask_mb
    if os.path.isfile(spec):
        try: jm = json.load(open(spec)).get('ask_mb')
        except (ValueError, AttributeError): jm = None   # (template() below refuses a units.json that does not read)
        if jm is not None:
            if am is not None and am != jm: raise Bad('--ask-mb %d and the template\'s ask_mb %r differ (units-spec 8c)' % (am, jm))
            am = jm
    if am is not None and not (isinstance(am, int) and not isinstance(am, bool) and 1 <= am <= 4194304):
        raise Bad('ask_mb %r is not an integer from 1 to 4194304 (units-spec 8c)' % (am,))
    size = os.path.getsize(local); get = local_get(local)
    h = read_header(get, size); tpl, us = template(local, h, spec)
    kv = get(h['kv'][0], h['kv'][1]); ksha = hashlib.sha256(kv).hexdigest()
    idx = {t['name']: i for i, t in enumerate(h['tensors'])}
    base = prefix or 'parts/%s' % os.path.basename(local)
    def entry(path, ts, more):
        rg = merged_ranges(h, ts); sha, chunks, total = chunk_hashes(local, rg, chunk)
        part = {'layers': '', 'extra': [], 'keys_sha256': ksha, 'kv': h['kv'], 'n_kv': h['n_kv'], 'alignment': h['alignment'], 'source_size': size,
                'tensors': [[t['name'], t['type'], t['dims'], t['size']] for t in ts], 'order': [idx[t['name']] for t in ts], 'template': tpl}
        part.update(more)
        return {'path': path, 'size': total, 'sha256': sha, 'chunk': chunk, 'chunks': chunks, 'sources': [{'url': url, 'ranges': rg}], 'part': part}
    common = [t for t in h['tensors'] if t['name'] in ALWAYS]
    if len(common) != len(ALWAYS): raise Bad('the file lacks %s (every part holds them: round 142c)' % ', '.join(n for n in ALWAYS if n not in [t['name'] for t in common]))
    files = [entry(base + '-common.ranges', common, {'common': 1})]
    for k, lo, hi in us:
        ts = [t for t in kept(h, [(lo, hi)]) if t['name'] not in ALWAYS]
        if not ts: raise Bad('unit %d (layers %d-%d) holds no tensor' % (k, lo, hi - 1))
        files.append(entry('%s-unit-%d.ranges' % (base, k), ts, {'layers': '%d:%d' % (lo, hi), 'unit': k, 'lo': lo, 'hi': hi}))
    if head:   # units-spec 8c's head entry (AS-R1): gguf_part.py's `0 <s0> [--also <a>:<Lf>] --head` less the common two
        Lf = last_of(h)
        if Lf is None: raise Bad('--head: the file has no %s.block_count' % h['arch'])
        with open(layout, 'rb') as f: text = f.read().decode('utf-8')
        layout_check(text, tpl, Lf)
        s0, a = tpl['s0'], tpl['last']
        def il(n):
            if not n.startswith('blk.'): return None
            try: return int(n.split('.')[1])
            except ValueError: return None
        hs = [t for t in h['tensors'] if t['name'] == 'output.weight']
        hs += [t for t in h['tensors'] if il(t['name']) is not None and (il(t['name']) < s0 or a <= il(t['name']))]
        if not hs: raise Bad('--head: no tensor for the head')
        files.append(entry(base + '-head.ranges', hs, dict({'layers': '0:%d' % s0 + (',%d:%d' % (a, Lf) if a < Lf else ''), 'head': 1, 'layout': text},
                                                           **({'ask_mb': am} if am is not None else {}))))   # round 573: ask_mb only when given
    tmp = out + '.tmp'; json.dump({'deepnile_manifest': 1, 'version': version, 'files': files}, open(tmp, 'w'), indent=1); os.replace(tmp, out)
    return files

def parse_run(spec):
    try: A, B = [int(x) for x in spec.split(':')]
    except ValueError: raise Bad('the run %s is not A:B' % spec)
    if not 0 <= A < B or B - A > R_MAX: raise Bad('the run %s is not 1 to %d units (units-spec 3: R_MAX)' % (spec, R_MAX))
    return A, B

def run_entries(m, A, B):   # -> the common entry, the units A..B-1 in order, the template; Bad when the manifest does not hold them
    es = [e for e in m['files'] if 'part' in e]
    com = [e for e in es if e['part'].get('common') == 1]
    if len(com) != 1: raise Bad('the manifest holds %d common parts (one is read): not a manifest of units' % len(com))
    com = com[0]; tpl = com['part'].get('template')
    if not isinstance(tpl, dict) or B > int(tpl.get('K', 0)): raise Bad('the run %d:%d is not inside the template\'s %s units' % (A, B, tpl.get('K') if isinstance(tpl, dict) else '?'))
    same = ('keys_sha256', 'kv', 'n_kv', 'alignment', 'source_size', 'template')
    units = []
    for k in range(A, B):
        ek = [e for e in es if e['part'].get('unit') == k and e['part'].get('common') != 1]
        if len(ek) != 1: raise Bad('unit %d: %d entries in the manifest (one is read)' % (k, len(ek)))
        if any(ek[0]['part'].get(f) != com['part'].get(f) for f in same): raise Bad('unit %d is not of the common part\'s release (its template, key section or alignment)' % k)
        units.append(ek[0])
    return com, units, tpl

def head_entries(m):   # -> the common entry and the head entry (units-spec 8c); Bad when the manifest does not hold them
    es = [e for e in m['files'] if 'part' in e]
    com = [e for e in es if e['part'].get('common') == 1]
    if len(com) != 1: raise Bad('the manifest holds %d common parts (one is read): not a manifest of units' % len(com))
    hd = [e for e in es if e['part'].get('head') == 1 and e['part'].get('common') != 1]
    if len(hd) != 1: raise Bad('the manifest holds %d head entries (one is read: units-spec 8c)' % len(hd))
    same = ('keys_sha256', 'kv', 'n_kv', 'alignment', 'source_size', 'template')
    if any(hd[0]['part'].get(f) != com[0]['part'].get(f) for f in same): raise Bad('the head entry is not of the common part\'s release (its template, key section or alignment)')
    return com[0], hd[0]

def select(manifest, run, out):
    m = dn_fetch.load_manifest(manifest)
    if run == 'head': ents = list(head_entries(m))   # units-spec 8c: what a device fetches to ask
    else:
        A, B = parse_run(run)
        com, units, _ = run_entries(m, A, B); ents = [com] + units
    tmp = out + '.tmp'; json.dump({'deepnile_manifest': 1, 'version': m.get('version'), 'files': ents}, open(tmp, 'w'), indent=1); os.replace(tmp, out)
    return len(ents)

def assemble_head(manifest, store, out):   # units-spec 8c (UN-I7): byte for byte gguf_part.py's head's file
    m = dn_fetch.load_manifest(manifest)
    com, hd = head_entries(m)
    return assemble_entries([com, hd], store, out, lambda name: 0 if name in HEAD_FIRST else 1)

def assemble_run(manifest, store, out, run):
    m = dn_fetch.load_manifest(manifest); A, B = parse_run(run)
    com, units, _ = run_entries(m, A, B)
    return assemble_entries([com] + units, store, out, None)

def assemble_entries(ents, store, out, group_of):   # the common entry first; group_of(name): the order's first key (None: the entry's)
    com = ents[0]; pt = com['part']
    files = []
    for e in ents:
        sf = os.path.join(store, e['sha256'][:2], e['sha256'])
        if not os.path.exists(sf) or os.path.getsize(sf) != e['size']: raise Bad('%s: its bytes are not in the store: fetch first' % e['path'])
        sizes = [t[3] for t in e['part']['tensors']]
        if sum(sizes) != e['size'] or len(e['part'].get('order', [])) != len(sizes): raise Bad('%s: its tensors and its bytes disagree' % e['path'])
        files.append(sf)
    src = dn_fetch.Source(com['sources'][0], com)   # the publisher (the manifest's hosts only, F4)
    c, r = src.get(src.url, (pt['kv'][0], pt['kv'][1]))
    try:
        if r.status != 206: raise Bad('the source gives no range for the key section (status %d)' % r.status)
        kv = r.read(pt['kv'][1])
    finally: c.close()
    if hashlib.sha256(kv).hexdigest() != pt['keys_sha256']: raise Bad('the source\'s file is not this release\'s (its key section differs)')
    items = []   # (0 the common part, 1 a unit; its index in the source; [name, type, dims, size]; its entry; its start in the entry's bytes)
    for fi, e in enumerate(ents):
        st = 0
        for t, o in zip(e['part']['tensors'], e['part']['order']): items.append(((0 if fi == 0 else 1) if group_of is None else group_of(t[0]), int(o), t, fi, st)); st += t[3]
    items.sort(key=lambda x: (x[0], x[1]))
    if len(set(x[1] for x in items)) != len(items): raise Bad('a tensor in two entries')
    fs = [open(f, 'rb') for f in files]
    def rd(i): x = items[i]; fs[x[3]].seek(x[4]); return fs[x[3]].read(x[2][3])
    try: write_part(out, kv, pt['n_kv'], [x[2] for x in items], pt['alignment'], rd)
    finally:
        for f in fs: f.close()
    return out

def main(argv):
    ap = argparse.ArgumentParser(description='a part file from a published GGUF (fetch-spec 6b)')
    sp = ap.add_subparsers(dest='cmd', required=True)
    a = sp.add_parser('plan'); a.add_argument('local'); a.add_argument('url'); a.add_argument('layers'); a.add_argument('out')
    a.add_argument('--extra', default=''); a.add_argument('--version', default='0.1.0'); a.add_argument('--chunk', type=int, default=16 << 20); a.add_argument('--path')
    b = sp.add_parser('assemble'); b.add_argument('manifest'); b.add_argument('store'); b.add_argument('out')
    b.add_argument('--run', default='')   # plan 09.1 (units-spec 8c)
    b.add_argument('--head', action='store_true')   # units-spec 8c: the head's file (AS-R1)
    u = sp.add_parser('plan-units'); u.add_argument('local'); u.add_argument('url'); u.add_argument('template'); u.add_argument('out')
    u.add_argument('--version', default='0.1.0'); u.add_argument('--chunk', type=int, default=16 << 20); u.add_argument('--prefix')
    u.add_argument('--head', action='store_true'); u.add_argument('--layout')   # units-spec 8c: the head's entry and its layout
    u.add_argument('--ask-mb', type=int)   # round 573 (units-spec 8c): the head's memory to ask, with a U:s0[:L] template
    q = sp.add_parser('select'); q.add_argument('manifest'); q.add_argument('run'); q.add_argument('out')
    c = sp.add_parser('show'); c.add_argument('gguf')
    A = ap.parse_args(argv)
    try:
        if A.cmd == 'plan':
            e = plan(A.local, A.url, A.layers, A.out, [x for x in A.extra.split(',') if x], A.version, A.chunk, A.path)
            print('PLAN %s: %d tensors, %d bytes in %d ranges of %s; keys %d bytes' % (A.out, len(e['part']['tensors']), e['size'], len(e['sources'][0]['ranges']), A.url, e['part']['kv'][1]))
        elif A.cmd == 'assemble' and A.head:   # units-spec 8c: the head's file
            if A.run: raise Bad('--head with --run (the head\'s file is its own: units-spec 8c)')
            assemble_head(A.manifest, A.store, A.out); print('ASSEMBLED %s: the head\'s file (units-spec 8c)' % A.out)
        elif A.cmd == 'assemble' and A.run:   # plan 09.1 (units-spec 8c): a run's part file
            assemble_run(A.manifest, A.store, A.out, A.run); print('ASSEMBLED %s: the run %s (units-spec 8c)' % (A.out, A.run))
        elif A.cmd == 'assemble':
            assemble(A.manifest, A.store, A.out); print('ASSEMBLED %s' % A.out)
        elif A.cmd == 'plan-units':
            fs = plan_units(A.local, A.url, A.template, A.out, A.version, A.chunk, A.prefix, A.head, A.layout, A.ask_mb); t = fs[0]['part']['template']
            print('PLAN-UNITS %s: the common part and %d units of %d layers from %d to %d (%d bytes in all) of %s%s' % (A.out, t['K'], t['unit_layers'], t['s0'], t['last'] - 1, sum(e['size'] for e in fs), A.url,
                  ('; the head\'s entry, layers %s (units-spec 8c)' % fs[-1]['part']['layers'] + ('; to ask: %d MB' % fs[-1]['part']['ask_mb'] if 'ask_mb' in fs[-1]['part'] else '')) if A.head else ''))
        elif A.cmd == 'select':
            n = select(A.manifest, A.run, A.out); print('SELECTED %s: the common part and the units of the run %s (%d entries)' % (A.out, A.run, n))
        else:
            h = read_header(local_get(A.gguf), os.path.getsize(A.gguf))
            print('GGUF v%d, %d keys (%d bytes), %d tensors, alignment %d, data at %d, arch %s' % (h['version'], h['n_kv'], h['kv'][1], len(h['tensors']), h['alignment'], h['data_start'], h['arch']))
            for t in h['tensors']: print('  %s type %d dims %s size %d at %d' % (t['name'], t['type'], t['dims'], t['size'], t['offset']))
        return 0
    except (Bad, dn_fetch.Refused, OSError) as x:
        print('REFUSED: %s' % x); return 2

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
