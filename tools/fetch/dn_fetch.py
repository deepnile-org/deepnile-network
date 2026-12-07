# DeepNile's downloader, the reference implementation (docs\fetch-spec.md): releases with a manifest (E.1), downloads
# that resume chunk by chunk, each chunk verified before it counts (E.2), shares made of byte ranges (decision 85).
# The standard library only.
#   python dn_fetch.py fetch MANIFEST [--store DIR] [--install DIR] [--max-mbps N]
#   python dn_fetch.py check MANIFEST --install DIR [--store DIR]        (E.1: every installed file is its version's)
#   python dn_fetch.py serve --store DIR --port P                         (fetch-spec 6c: a holder serves its store by hash,
#                                                                          127.0.0.1 only; a far device comes through the link)
# A source with "peer" (a holder, fetch-spec 6c) is asked only after the publisher's sources failed, and only when the
# bytes still owed fit the owner's yes: --yes-mb N (the largest download from a peer allowed without asking again).
# Test switches (named): DN_FETCH_TEST_FREE (the free space, in bytes), DN_FETCH_TEST_FAST (retry waits x 0.01).
import argparse, hashlib, http.client, json, os, shutil, sys, time, urllib.parse

MARGIN = 2 << 30          # F3: a download never leaves less than this free
TRIES = 5                 # a chunk's tries in a row before a source is given up
WAITS = (1, 2, 4, 8, 16)

class Refused(Exception): pass
class GiveUp(Exception): pass

def say(*a): print(*a, flush=True)

def default_store():
    if os.name == 'nt': return os.path.join(os.environ.get('LOCALAPPDATA', os.path.expanduser('~')), 'DeepNile', 'store')
    if sys.platform == 'darwin': return os.path.expanduser('~/Library/Application Support/DeepNile/store')
    return os.path.expanduser('~/.local/share/deepnile/store')

def free_bytes(path):
    t = os.environ.get('DN_FETCH_TEST_FREE')
    if t: return int(t)
    p = os.path.abspath(path)
    while not os.path.exists(p): p = os.path.dirname(p)
    return shutil.disk_usage(p).free

def wait(k):
    time.sleep(WAITS[min(k, len(WAITS) - 1)] * (0.01 if os.environ.get('DN_FETCH_TEST_FAST') else 1))

def sha(b): return hashlib.sha256(b).hexdigest()

def file_sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b: break
            h.update(b)
    return h.hexdigest()

class Source:
    """One source of an entry: a URL (the whole file) or byte ranges of it (a share). Only the manifest's hosts are asked
    (F4): the source's own host and the ones it names for its redirects ("allow")."""
    def __init__(s, src, entry):
        s.url = src['url']; s.ranges = src.get('ranges'); s.allow = set(src.get('allow', [])) | {urllib.parse.urlsplit(s.url).hostname}
        s.size = entry['size']; s.validator = None; s.no_range = False
    def get(s, url, rng, hops=0):   # one GET (following a redirect only to an allowed host): (connection, response)
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ('http', 'https') or u.hostname not in s.allow: raise Refused('a source may not send us elsewhere (%s)' % u.hostname)
        C = http.client.HTTPSConnection if u.scheme == 'https' else http.client.HTTPConnection
        c = C(u.hostname, u.port, timeout=20)
        h = {'User-Agent': 'deepnile-fetch/1', 'Accept-Encoding': 'identity'}
        if rng: h['Range'] = 'bytes=%d-%d' % (rng[0], rng[0] + rng[1] - 1)
        c.request('GET', u.path + ('?' + u.query if u.query else ''), headers=h); r = c.getresponse()
        if r.status in (301, 302, 303, 307, 308):
            loc = r.getheader('Location', ''); c.close()
            if hops >= 5 or not loc: raise GiveUp('too many redirects')
            return s.get(urllib.parse.urljoin(url, loc), rng, hops + 1)
        v = r.getheader('ETag') or r.getheader('Last-Modified') or ''
        if v: s.validator = v
        return c, r
    def pieces(s, off, n):   # the source's byte ranges holding the file's bytes [off, off + n)
        if not s.ranges: return [(off, n)]
        out, pos = [], 0
        for a, ln in s.ranges:
            lo, hi = max(off, pos), min(off + n, pos + ln)
            if lo < hi: out.append((a + lo - pos, hi - lo))
            pos += ln
        return out
    def chunk(s, off, n):   # the file's bytes [off, off + n), by ranges
        data = bytearray()
        for a, ln in s.pieces(off, n):
            c, r = s.get(s.url, (a, ln))
            try:
                if r.status == 200:   # no ranges here
                    if s.ranges: raise GiveUp('the source gives no ranges: a share cannot come from it')
                    s.no_range = True; return None
                if r.status != 206: raise IOError('status %d' % r.status)
                b = r.read(ln)
                if len(b) != ln: raise IOError('a short body (%d of %d)' % (len(b), ln))
                data += b
            finally: c.close()
        return bytes(data)
    def stream(s, start_off):   # no ranges: the whole body from the start, the bytes before start_off skipped
        c, r = s.get(s.url, None)
        if r.status != 200: c.close(); raise IOError('status %d' % r.status)
        left = start_off
        while left > 0:
            b = r.read(min(left, 1 << 20))
            if not b: c.close(); raise IOError('the body ended early')
            left -= len(b)
        return c, r

def good_prefix(path, e):   # the chunks at the start of a file on disk whose hashes are the release's
    ck, good = e['chunk'], 0
    with open(path, 'rb') as f:
        for i, hx in enumerate(e['chunks']):
            f.seek(i * ck)
            if sha(f.read(min(ck, e['size'] - i * ck))) != hx: break
            good = i + 1
    return good

def serve(store, port):   # fetch-spec 6c: GET /<sha256> with Range; nothing outside the store; 127.0.0.1 only
    import http.server, re
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'
        def log_message(s, *a): pass
        def do_GET(s):
            h = s.path.lstrip('/')
            if not re.fullmatch(r'[0-9a-f]{64}', h): s.send_response(404); s.end_headers(); return   # a hash, nothing else
            fp = os.path.join(store, h[:2], h)
            if not os.path.isfile(fp): s.send_response(404); s.end_headers(); return
            size = os.path.getsize(fp); a, z, code = 0, size - 1, 200
            rng = s.headers.get('Range')
            if rng:
                try:
                    lo, hi = rng.split('=', 1)[1].split('-'); a = int(lo); z = min(int(hi), size - 1); code = 206
                except (ValueError, IndexError): s.send_response(416); s.end_headers(); return
                if a > z: s.send_response(416); s.end_headers(); return
            s.send_response(code); s.send_header('Content-Length', str(z - a + 1)); s.send_header('ETag', '"%s"' % h[:16])
            if code == 206: s.send_header('Content-Range', 'bytes %d-%d/%d' % (a, z, size))
            s.end_headers()
            with open(fp, 'rb') as f:
                f.seek(a); left = z - a + 1
                while left > 0:
                    b = f.read(min(left, 1 << 20))
                    if not b: return
                    try: s.wfile.write(b)
                    except OSError: return
                    left -= len(b)
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), H); srv.daemon_threads = True
    say('SERVE %s on 127.0.0.1:%d' % (store, srv.server_address[1]))
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    return 0

def fetch_entry(e, store, max_mbps=0, verify=False, yes_mb=0):
    h = e['sha256']; d = os.path.join(store, h[:2]); os.makedirs(d, exist_ok=True)
    final = os.path.join(d, h)
    part, stp = final + '.part', final + '.state'
    st = {'done': 0, 'validator': '', 'size': e['size']}
    if os.path.exists(final) and os.path.getsize(final) == e['size'] and (not verify or file_sha(final) == h): say('STORE %s: already in the store' % e['path']); return final, 0
    if os.path.exists(final):   # in the store but changed on disk: its good chunks kept, the rest fetched again
        os.replace(final, part); st['done'] = good_prefix(part, e); json.dump(st, open(stp, 'w'))
        say('STORE %s: changed on disk; %d chunks good' % (e['path'], st['done']))
    if os.path.exists(stp) and os.path.exists(part):
        try: st = json.load(open(stp))
        except ValueError: pass
    ck, n = e['chunk'], len(e['chunks'])
    lens = [min(ck, e['size'] - i * ck) for i in range(n)]
    done = min(int(st.get('done', 0)), n)
    if os.path.exists(part) and os.path.getsize(part) < sum(lens[:done]): done = 0   # the .part is shorter than its state says
    need = e['size'] - sum(lens[:done]); free = free_bytes(store)
    if free - need < MARGIN: raise Refused('needs %.2f GB more and 2 GB kept free; %.2f GB free' % (need / 2**30, free / 2**30))   # F3
    if done: say('RESUME %s: %d of %d chunks already verified' % (e['path'], done, n))
    asked = 0; t0 = time.time()
    with open(part, 'r+b' if os.path.exists(part) else 'w+b') as f:
        f.truncate(sum(lens[:done]))   # the bytes after the last verified chunk do not count (F1)
        def keep(i, b):
            nonlocal done
            f.seek(i * ck); f.write(b); f.flush(); os.fsync(f.fileno())
            done = i + 1; st['done'] = done
            tmp = stp + '.tmp'; json.dump(st, open(tmp, 'w')); os.replace(tmp, stp)
            if max_mbps:
                el = time.time() - t0; want = asked / (max_mbps * 1e6 / 8)
                if want > el: time.sleep(want - el)
        srcs = [x for x in e['sources'] if not x.get('peer')] + [x for x in e['sources'] if x.get('peer')]   # 6c: holders last
        for si, srcd in enumerate(srcs):
            if done >= n: break
            if srcd.get('peer'):   # 6c: only after the publisher failed, and only within the owner's yes
                owed = sum(lens[done:])
                if owed > yes_mb * (1 << 20): raise Refused('%s: the publisher failed; a holder could send the %.1f MB owed, which needs your yes (--yes-mb %d or more)' % (e['path'], owed / 2**20, (owed + (1 << 20) - 1) >> 20))
                say('PEER %s: the publisher failed; %.1f MB from a holder (your yes: %d MB)' % (e['path'], owed / 2**20, yes_mb))
            src = Source(srcd, e); fails = 0
            try:
                while done < n:
                    i = done
                    try:
                        if not src.no_range:
                            b = src.chunk(i * ck, lens[i])
                            if b is None: continue   # no ranges: the stream below
                            asked += len(b)
                            if st.get('validator') and src.validator and src.validator != st['validator']: say('NOTE %s: the source changed since the last run (its validator); verified chunks stay' % e['path'])
                            if src.validator: st['validator'] = src.validator
                            if sha(b) != e['chunks'][i]: raise IOError('chunk %d: its hash is not the release\'s' % i)
                            keep(i, b); fails = 0
                        else:
                            c, r = src.stream(i * ck)
                            try:
                                while done < n:
                                    j = done; b = r.read(lens[j]); asked += len(b)
                                    if len(b) != lens[j]: raise IOError('the body ended early')
                                    if sha(b) != e['chunks'][j]: raise IOError('chunk %d: its hash is not the release\'s' % j)
                                    keep(j, b); fails = 0
                            finally: c.close()
                    except (IOError, OSError, http.client.HTTPException) as x:
                        fails += 1; say('RETRY %s: %s (%d in a row)' % (e['path'], x, fails))
                        if fails >= TRIES: raise GiveUp('%d failures in a row' % fails)
                        wait(fails - 1)
                break
            except GiveUp as g:
                say('SOURCE %d of %s given up: %s' % (si + 1, e['path'], g))
        if done < n: raise Refused('%s: not every chunk could be fetched (%d of %d kept, every one verified)' % (e['path'], done, n))
    if file_sha(part) != h:   # every chunk verified, the whole differs: the disk changed it; the chunks checked again
        good = good_prefix(part, e)
        st['done'] = good; json.dump(st, open(stp, 'w'))
        raise Refused('%s: the whole file differs on disk; chunks from %d will be fetched again' % (e['path'], good))
    os.replace(part, final)
    try: os.remove(stp)
    except OSError: pass
    say('DONE %s: %d bytes, verified (%d asked in this run)' % (e['path'], e['size'], asked))
    return final, asked

def install(e, final, inst):
    dst = os.path.join(inst, e['path']); os.makedirs(os.path.dirname(dst) or '.', exist_ok=True)
    tmp = dst + '.tmp'
    try: os.link(final, tmp)
    except OSError: shutil.copyfile(final, tmp)
    os.replace(tmp, dst)

def load_manifest(p):
    m = json.load(open(p))
    if m.get('deepnile_manifest') != 1: raise Refused('not a DeepNile manifest')
    return m

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('cmd', choices=['fetch', 'check', 'serve']); ap.add_argument('manifest', nargs='?', default='')
    ap.add_argument('--store', default=default_store()); ap.add_argument('--install', default=''); ap.add_argument('--max-mbps', type=float, default=0)
    ap.add_argument('--yes-mb', type=int, default=0); ap.add_argument('--port', type=int, default=0)
    A = ap.parse_args()
    if A.cmd == 'serve': return serve(A.store, A.port)
    if not A.manifest: say('REFUSED: a manifest is needed'); return 2
    try:
        m = load_manifest(A.manifest); total = 0
        if A.cmd == 'fetch':
            for e in m['files']:
                final, asked = fetch_entry(e, A.store, A.max_mbps, yes_mb=A.yes_mb); total += asked
                if A.install: install(e, final, A.install)
            say('RELEASE %s: every file in the store%s; %d bytes asked' % (m['version'], ' and installed' if A.install else '', total)); return 0
        bad = []
        for e in m['files']:   # E.1: every installed file is its version's; a wrong one is named and taken again from the store
            dst = os.path.join(A.install, e['path'])
            if not os.path.exists(dst) or file_sha(dst) != e['sha256']:
                say('WRONG %s: not release %s\'s file' % (e['path'], m['version'])); bad.append(e)
        for e in bad:
            final, asked = fetch_entry(e, A.store, verify=True); install(e, final, A.install); say('FIXED %s from the store (%d bytes asked)' % (e['path'], asked))
        say('CHECKED release %s: %d files, %d taken again' % (m['version'], len(m['files']), len(bad))); return 0
    except Refused as r:
        say('REFUSED: %s' % r); return 2

if __name__ == '__main__': sys.exit(main())
