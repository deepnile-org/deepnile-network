# A release's manifest (docs\fetch-spec.md section 2) from local files: each file's size, hash and chunk hashes, with its
# sources. A share of byte ranges (decision 85): --ranges OFF:LEN,OFF:LEN of the source file.
#   python make_manifest.py VERSION OUT.json PATH=LOCALFILE=URL[|URL2][;allow=host,host] [--ranges ...] ...
# A file argument: where it goes in the program's folder, the local copy to hash, and its sources ("|" between them).
# For a share, LOCALFILE is the published file; the entry's bytes are its ranges, concatenated.
import argparse, hashlib, json, os, sys

def entry(path, local, urls, ranges, chunk):
    ranges = [[int(a), int(b)] for a, b in (r.split(':') for r in ranges.split(','))] if ranges else None
    h, chunks, size = hashlib.sha256(), [], 0
    with open(local, 'rb') as f:
        def pieces():
            if not ranges:
                while True:
                    b = f.read(1 << 20)
                    if not b: return
                    yield b
            for a, n in ranges:
                f.seek(a); left = n
                while left > 0:
                    b = f.read(min(left, 1 << 20))
                    if not b: raise SystemExit('%s: a range past the end' % local)
                    left -= len(b); yield b
        cur = hashlib.sha256(); cur_n = 0
        for b in pieces():
            h.update(b); size += len(b)
            while b:
                take = min(len(b), chunk - cur_n); cur.update(b[:take]); cur_n += take; b = b[take:]
                if cur_n == chunk: chunks.append(cur.hexdigest()); cur = hashlib.sha256(); cur_n = 0
        if cur_n: chunks.append(cur.hexdigest())
    srcs = []
    for u in urls:
        allow = []
        if ';allow=' in u: u, a = u.split(';allow=', 1); allow = a.split(',')
        s = {'url': u}
        if allow: s['allow'] = allow
        if ranges: s['ranges'] = ranges
        srcs.append(s)
    return {'path': path, 'size': size, 'sha256': h.hexdigest(), 'chunk': chunk, 'chunks': chunks, 'sources': srcs}

ap = argparse.ArgumentParser(); ap.add_argument('version'); ap.add_argument('out'); ap.add_argument('files', nargs='+')
ap.add_argument('--chunk', type=int, default=16 << 20); ap.add_argument('--ranges', action='append', default=[])
A = ap.parse_args()
files = []
for i, a in enumerate(A.files):
    path, local, urls = a.split('=', 2)
    files.append(entry(path, local, urls.split('|'), A.ranges[i] if i < len(A.ranges) else '', A.chunk))
json.dump({'deepnile_manifest': 1, 'version': A.version, 'files': files}, open(A.out, 'w'), indent=1)
print('%s: release %s, %d files, %d bytes' % (A.out, A.version, len(files), sum(f['size'] for f in files)))
