# DeepNile's updater, the reference (docs\update-trust-spec.md 3b-3d, 4, 4c; plan 05's 05.9-05.10): the TUF metadata
# refreshed and checked by python-tuf's ngclient (no metadata check of our own: 3b), the device's cohort and the stage,
# the halted versions, release-keys.txt written for mt-block and mt-node (3d). Runs with tools\release\.venv's Python.
#   tools\release\.venv\Scripts\python.exe tools\fetch\dn_update.py --metadata-dir D --mirror URL --targets-url URL
#       --store DIR [--install DIR] [--device-pub HEX] [--release-keys FILE]
#   ... --metadata-dir D --store DIR --check-install DIR [--mirror URL --targets-url URL]   the install check (4f, decision
#       131): exit 0 the release's, 4 repaired (a target's bytes put back, a foreign library moved to DIR\aside\<time>), 2 not
# --metadata-dir holds the trusted root.json the program shipped with (its first trust: 3c's root v1); ngclient keeps
# its refreshed copies there. A target is installed only when the device's cohort is inside its stage (4c) and its
# version is not halted (root's custom.deepnile.halted). Named: the download is ngclient's own (length and SHA-256
# checked); dn_fetch.py's chunked resume joins when the targets carry chunk hashes (fetch-spec 8).
import argparse, hashlib, json, os, re, shutil, sys, time, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import merkle   # RFC 9162: the public log's consistency (4d)
from tuf.api.metadata import Metadata
from tuf.ngclient import Updater

def cohort(device_pub_hex):   # 4c: u = the first 8 bytes of SHA-256("DNILE-COHORT1" | the device key) / 2^64
    h = hashlib.sha256(b'DNILE-COHORT1' + bytes.fromhex(device_pub_hex)).digest()
    return int.from_bytes(h[:8], 'big') / 2.0 ** 64

# ---- update-trust-spec 4f, the install check (decision 131: a device runs our backends, the ones that wipe) ----
LIB_RE = re.compile(r'^(ggml.*\.dll|llama.*\.dll|lib(ggml|llama).*\.(so|dylib)(\..*)?)$', re.I)   # a backend or llama library by its name
RELEASE_TARGETS = 'release-targets.json'   # the signed targets an install was made from, kept in the install folder
def vkey(v):   # MAJOR.MINOR.PATCH -> a tuple (UT-I2); a part that is not a number counts 0
    out = []
    for p in str(v).split('.')[:3]:
        try: out.append(int(p))
        except ValueError: out.append(0)
    return tuple(out + [0] * (3 - len(out)))

def sha256_of(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()
def check_install(A):   # -> 0 the release's, 4 repaired, 2 could not verify or repair
    from tuf.api.metadata import Root, Targets
    d = A.check_install; rp = os.path.join(A.metadata_dir, 'root.json'); tp = os.path.join(d, RELEASE_TARGETS)
    try:   # the install's own signed targets, against this device's root (signatures; not expiry: integrity, not freshness)
        rmd = Metadata.from_file(rp); rmd.verify_delegate(Root.type, rmd)
        tmd = Metadata.from_file(tp); rmd.verify_delegate(Targets.type, tmd)
    except Exception as x:
        print('CHECK: cannot verify the install (%s: %s): nothing changed' % (type(x).__name__, x)); return 2
    tg = tmd.signed; changed = 0; up = None
    for path, tf in sorted(tg.targets.items()):
        want = tf.hashes.get('sha256', '').lower(); dst = os.path.join(d, path)
        if os.path.isfile(dst) and sha256_of(dst) == want: continue
        src = None   # the same bytes from the store (ngclient's cached copy), else downloaded when online
        cached = os.path.join(A.store, urllib.parse.quote(path, ''))
        if os.path.isfile(cached) and sha256_of(cached) == want: src = cached
        elif A.mirror and A.targets_url:
            try:
                if up is None:
                    up = Updater(metadata_dir=A.metadata_dir, metadata_base_url=A.mirror, target_dir=A.store, target_base_url=A.targets_url, bootstrap=None); up.refresh()
                info = up.get_targetinfo(path)
                if info is not None and info.hashes.get('sha256', '').lower() == want: src = up.download_target(info)
            except Exception as x: print('CHECK: %s not fetched (%s: %s)' % (path, type(x).__name__, x))
        if not src: print('CHECK: %s is not the release\'s and no copy of its bytes is here: nothing more changed' % path); return 2
        os.makedirs(os.path.dirname(dst) or '.', exist_ok=True); tmp = dst + '.tmp'; shutil.copyfile(src, tmp); os.replace(tmp, dst)
        changed += 1; print('INSTALLED again %s (the release\'s bytes)' % path)
    targets = {p.replace('\\', '/').lower() for p in tg.targets}
    aside = os.path.join(d, 'aside', time.strftime('%Y%m%d-%H%M%S', time.gmtime()))
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        if not os.path.isfile(p) or not LIB_RE.match(n) or n.lower() in targets: continue
        try: os.makedirs(aside, exist_ok=True); shutil.move(p, os.path.join(aside, n))
        except OSError as x: print('CHECK: %s could not be moved aside (%s): nothing more changed' % (n, x)); return 2
        changed += 1; print('MOVED aside %s (a library that is no target of the release) to %s' % (n, aside))
    if changed: print('CHECK: repaired, %d change(s)' % changed); return 4
    print('CHECK: the install is the release\'s (%d targets)' % len(tg.targets)); return 0

def main(argv):
    ap = argparse.ArgumentParser(description='DeepNile\'s updater (TUF, python-tuf\'s ngclient)')
    ap.add_argument('--metadata-dir', required=True); ap.add_argument('--mirror', default=''); ap.add_argument('--targets-url', default='')
    ap.add_argument('--store', required=True); ap.add_argument('--install', default=''); ap.add_argument('--device-pub', default='')
    ap.add_argument('--release-keys', default=''); ap.add_argument('--check-install', default='')
    ap.add_argument('--require-log', action='store_true')   # 4d: the program's production setting (UT-I8)
    A = ap.parse_args(argv)
    if not os.path.exists(os.path.join(A.metadata_dir, 'root.json')):
        print('REFUSED: no trusted root.json in %s (the program ships it)' % A.metadata_dir); return 2
    if A.check_install: return check_install(A)
    if not (A.mirror and A.targets_url): print('REFUSED: --mirror and --targets-url are needed for an update'); return 2
    os.makedirs(A.store, exist_ok=True)
    # python-tuf 7 asks for the first trusted root as a keyword (round 313: without it every refresh failed, TypeError).
    # None: the root.json of this metadata folder, the one the program ships and every rotation since writes there, as
    # before. Named: a root shipped read-only beside the program, passed as these bytes, would also survive a damaged folder.
    up = Updater(metadata_dir=A.metadata_dir, metadata_base_url=A.mirror, target_dir=A.store, target_base_url=A.targets_url, bootstrap=None)
    try: up.refresh()
    except Exception as x:   # expired, a bad signature, a rollback, a threshold not met: nothing installed (U-R2)
        print('REFUSED: no fresh metadata, updates wait (%s: %s)' % (type(x).__name__, x)); return 2
    # 4d: the release log's head (in the signed timestamp) must extend the head this device kept, and no head heard in
    # the directory's gossip (heads-heard.txt, one "size root" a line) may have this size with another root (a fork)
    tsm = Metadata.from_file(os.path.join(A.metadata_dir, 'timestamp.json')).signed
    head = tsm.unrecognized_fields.get('custom', {}).get('deepnile', {}).get('log')
    if head:
        kept_p = os.path.join(A.metadata_dir, 'log-head.json')
        kept = json.load(open(kept_p)) if os.path.exists(kept_p) else None
        if kept and kept['size'] > head['size']: print('REFUSED: the release log went back (%d < %d): updates stopped' % (head['size'], kept['size'])); return 2
        if kept and kept['size'] == head['size'] and kept['root'] != head['root']: print('REFUSED: two release logs seen: updates stopped'); return 2
        if kept and kept['size'] < head['size']:
            try:
                url = A.mirror.rstrip('/') + '/log/proof-%d-%d.json' % (kept['size'], head['size'])
                pr = json.load(urllib.request.urlopen(url, timeout=30))
                ok = merkle.verify_consistency(kept['size'], head['size'], bytes.fromhex(kept['root']), bytes.fromhex(head['root']), [bytes.fromhex(x) for x in pr['proof']])
            except Exception as x: ok = False; print('LOG proof not read: %s' % x)
            if not ok: print('REFUSED: the release log does not extend the one this device kept: updates stopped'); return 2
        hp = os.path.join(A.metadata_dir, 'heads-heard.txt')
        if os.path.exists(hp):
            for line in open(hp):
                w = line.split()
                if len(w) == 2 and int(w[0]) == head['size'] and w[1] != head['root']: print('REFUSED: two release logs seen: updates stopped'); return 2
        # 4d (the audit's finding 4, UT-I8): the trusted targets.json itself is a leaf of the head's tree
        try:
            url = A.mirror.rstrip('/') + '/log/inclusion-%d.json' % head['size']
            pi = json.load(urllib.request.urlopen(url, timeout=30))
            leaf = merkle.leaf_hash(open(os.path.join(A.metadata_dir, 'targets.json'), 'rb').read())
            inc = int(pi['size']) == int(head['size']) and merkle.verify_inclusion(int(pi['index']), int(head['size']), leaf, bytes.fromhex(head['root']), [bytes.fromhex(x) for x in pi['proof']])
        except Exception as x: inc = False; print('LOG inclusion proof not read: %s' % x)
        if not inc: print('REFUSED: targets.json is not in the public log (UT-I8): updates stopped'); return 2
        tmp = kept_p + '.tmp'; json.dump({'size': head['size'], 'root': head['root']}, open(tmp, 'w')); os.replace(tmp, kept_p)
    elif os.path.exists(os.path.join(A.metadata_dir, 'log-head.json')):   # a log this device kept, and now none
        print('REFUSED: the release log disappeared: updates stopped'); return 2
    elif A.require_log: print('REFUSED: no public log in this release (UT-I8; --require-log)'); return 2
    else: print('LOG: none (UT-I8 not met: a release without a public log)')
    root = Metadata.from_file(os.path.join(A.metadata_dir, 'root.json')).signed
    if A.release_keys:   # 3d: the targets keys of the current root, for mt-block and mt-node's minimum-version statements
        keys = [root.keys[k].keyval['public'] for k in root.roles['targets'].keyids]
        tmp = A.release_keys + '.tmp'
        with open(tmp, 'w') as f: f.write(''.join(k + '\n' for k in keys))
        os.replace(tmp, A.release_keys); print('RELEASE-KEYS %d written' % len(keys))
    halted = set(root.unrecognized_fields.get('custom', {}).get('deepnile', {}).get('halted', []))
    tg = Metadata.from_file(os.path.join(A.metadata_dir, 'targets.json')).signed
    u = cohort(A.device_pub) if A.device_pub else 0.0
    done = 0
    installed = {}   # UT-I2 (the audit's finding 6): the version each path of the install folder holds now
    if A.install and os.path.isfile(os.path.join(A.install, RELEASE_TARGETS)):
        try:
            for p, v in json.load(open(os.path.join(A.install, RELEASE_TARGETS)))['signed']['targets'].items(): installed[p] = (v.get('custom') or {}).get('version', '')
        except (OSError, ValueError, KeyError): installed = {}
    for path in sorted(tg.targets):
        info = up.get_targetinfo(path)
        if info is None: print('MISSING %s' % path); continue
        cu = info.unrecognized_fields.get('custom', {})
        if cu.get('version') in halted: print('HALTED %s: version %s is halted; not installed' % (path, cu.get('version'))); continue
        if installed.get(path) and vkey(cu.get('version', '')) < vkey(installed[path]):
            print('REFUSED %s: version %s is older than the installed %s (UT-I2): not installed' % (path, cu.get('version'), installed[path])); continue
        if u >= float(cu.get('stage', 1.0)): print('WAIT %s: this device\'s cohort %.4f is outside stage %s' % (path, u, cu.get('stage'))); continue
        try: local = up.find_cached_target(info) or up.download_target(info)   # length and SHA-256 checked by ngclient
        except Exception as x: print('REFUSED %s: %s: %s' % (path, type(x).__name__, x)); return 2   # (F1: a file that is not the release's)
        if A.install:
            dst = os.path.join(A.install, path); os.makedirs(os.path.dirname(dst) or '.', exist_ok=True)
            tmp = dst + '.tmp'; shutil.copyfile(local, tmp); os.replace(tmp, dst)
        done += 1; print('TARGET %s: verified%s (version %s)' % (path, ' and installed' if A.install else '', cu.get('version')))
    if A.install and done:   # 4f: the signed targets this install was made from, kept beside it for the install check
        tmp = os.path.join(A.install, RELEASE_TARGETS + '.tmp'); shutil.copyfile(os.path.join(A.metadata_dir, 'targets.json'), tmp); os.replace(tmp, os.path.join(A.install, RELEASE_TARGETS))
    print('UPDATED: %d targets of release metadata v%d' % (done, tg.version)); return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
