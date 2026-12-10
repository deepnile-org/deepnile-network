#!/usr/bin/env python3
"""kit_check.py: a release package against its signed `bin` targets (docs/release-profile-spec.md 4.8; round 993R; open
item G.49 (b); program-spec 97.1's duty per form: "each form's package installs in {bin} exactly its form's bin targets").

    tools\\release\\.venv\\Scripts\\python.exe tools\\release\\kit_check.py --msi P --targets T --root R --version V [--form windows]
    python tools/release/kit_check.py --selftest

The Windows form only (the Mac's disk image and Linux's .run: named, not built). Nothing is installed and nothing asks for
UAC: the package's File, Component and Property tables are read with msilib, its cabinet taken out by the SDK's MsiDb and
opened by Windows' own expand, as test_install.py's IN9 and IN19 read a package, into a folder under %TEMP% removed after.
targets.json is first verified against root.json's targets role by python-tuf (signatures, not expiry: integrity, as
dn_update.py's install check); without python-tuf (the release's .venv) it stops, exit 2, and judges nothing.
Each failure is one MISS line (KK1-KK6); "KIT OK" and exit 0 with none, exit 1 with any, exit 2 when an input cannot be read.
--selftest: the judge on packages and targets made in memory (no file, no MSI, no key): the good one passes, each of the
broken ones gives its own miss.
"""
import argparse, glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile

FORMS = ('windows',)   # 4.8: the Mac's and Linux's forms are named, not built
# a network file's name (KK4): such a file in {bin} must be one of the release's bin targets
NET_RE = re.compile(r'^(profile\.json|mt-[^\\/]*\.exe|(ggml|llama)[^\\/]*\.dll|libomp\.dll|vcomp140\.dll|cu(dart|blas|blasLt)64_\d+\.dll'
                    r'|FILES\.txt|DEPENDS\.txt|exam-share\.txt|beacon\.json|decoy-seed\.txt|release-keys\.txt)$', re.I)
BIN_DIR = 'INSTALLDIR'   # msibuild.cpp: the stage's root, the engine's {bin} on Windows (program-spec 89.2 step 4)


def bin_targets(signed, form, version, misses):
    """the signed targets' `bin` entries of FORM and VERSION -> {name: (length, sha256)}; KK1 and KK2 misses"""
    out, pre = {}, 'bin/%s/%s/' % (form, version)
    for path, t in sorted((signed.get('targets') or {}).items()):
        if not path.startswith('bin/'): continue
        c = (t.get('custom') or {})
        if not path.startswith(pre): continue   # another form's or version's: not this package's
        name = path[len(pre):]
        sha = ((t.get('hashes') or {}).get('sha256') or '').lower()
        if '/' in name or not name or c.get('kind') != 'bin' or c.get('version') != version or not re.fullmatch(r'[0-9a-f]{64}', sha) or not isinstance(t.get('length'), int):
            misses.append('MISS KK2 %s: not a bin target of release %s as 97.1 makes one (kind %r, version %r)' % (path, version, c.get('kind'), c.get('version'))); continue
        out[name] = (t['length'], sha)
    if not out: misses.append('MISS KK1 targets.json names no bin target of %s' % pre)
    return out


def judge(targets, files, version, product_version):
    """targets {name: (length, sha256)}; files: the package's files in {bin} {long name: (length, sha256 or None)};
    -> the MISS lines (KK3-KK6)"""
    m = []
    if product_version != version: m.append('MISS KK6 the package is version %r, the release %s' % (product_version, version))
    low = {}
    for n in files:
        k = n.lower()
        if k in low: m.append('MISS KK5 two files of {bin} named %s and %s (one name on a Windows disk)' % (low[k], n))
        low[k] = n
    for n, (ln, sha) in sorted(targets.items()):
        f = low.get(n.lower())
        if f is None: m.append('MISS KK3 %s: a bin target the package does not install in {bin}' % n); continue
        fl, fs = files[f]
        if fs is None: m.append('MISS KK3 %s: in the File table, not in the cabinet' % n)
        elif fl != ln or fs != sha: m.append('MISS KK3 %s: the package carries %d bytes %s.., the target %d bytes %s..' % (n, fl, fs[:16], ln, sha[:16]))
    tl = {n.lower() for n in targets}
    for f in sorted(files):
        if f.lower() not in tl and NET_RE.match(f): m.append('MISS KK4 %s: a network file in {bin} that is no bin target of this release' % f)
    return m


def read_msi(p):
    """-> (ProductVersion, {long name: (length, sha256)} of {bin}'s files); the cabinet taken out as IN9 does"""
    import msilib
    sdk = sorted(glob.glob(r'C:\Program Files (x86)\Windows Kits\10\bin\10.*\x86\MsiDb.exe'))
    if not sdk: raise OSError("no MsiDb.exe of the Windows SDK")
    db = msilib.OpenDatabase(p, msilib.MSIDBOPEN_READONLY)

    def q(sql):
        v = db.OpenView(sql); v.Execute(None); rows = []
        while True:
            try: r = v.Fetch()
            except Exception: break
            if r is None: break
            rows.append([r.GetString(i) for i in range(1, r.GetFieldCount() + 1)])
        v.Close(); return rows
    props = dict((r[0], r[1]) for r in q("SELECT `Property`,`Value` FROM `Property`"))
    comps = dict((r[0], r[1]) for r in q("SELECT `Component`,`Directory_` FROM `Component`"))
    rows = q("SELECT `File`,`Component_`,`FileName` FROM `File`")
    del db
    tmp = tempfile.mkdtemp(prefix='dn-kit-')
    try:
        shutil.copy(p, os.path.join(tmp, 'p.msi'))
        subprocess.run([sdk[-1], '-d', os.path.join(tmp, 'p.msi'), '-f', tmp, '-x', 'data.cab'], capture_output=True, cwd=tmp)
        os.makedirs(os.path.join(tmp, 'x'))
        subprocess.run([os.path.join(os.environ['SystemRoot'], 'System32', 'expand.exe'), os.path.join(tmp, 'data.cab'), '-F:*', os.path.join(tmp, 'x')], capture_output=True)
        out = {}
        for k, c, fn in rows:
            if comps.get(c) != BIN_DIR: continue
            x = os.path.join(tmp, 'x', k)
            if os.path.exists(x):
                h = hashlib.sha256(); h.update(open(x, 'rb').read()); out[fn.split('|')[-1]] = (os.path.getsize(x), h.hexdigest())
            else: out[fn.split('|')[-1]] = (0, None)
        return props.get('ProductVersion', ''), out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def verified_targets(root, targets):
    """targets.json verified by root.json's targets role (python-tuf); -> its `signed` as a dict"""
    from tuf.api.metadata import Metadata, Targets
    rmd = Metadata.from_file(root); md = Metadata.from_file(targets)
    rmd.verify_delegate(Targets.type, md)
    return json.load(open(targets, 'rb'))['signed']


def selftest():
    sha = lambda b: hashlib.sha256(b).hexdigest()
    V = '0.2.0'; files = {'profile.json': b'{}', 'mt-node.exe': b'N', 'mt-block.exe': b'B', 'llama.dll': b'L', 'beacon.json': b'J'}
    sg = {'targets': {'bin/windows/%s/%s' % (V, n): {'length': len(b), 'hashes': {'sha256': sha(b)}, 'custom': {'deepnile': 1, 'kind': 'bin', 'version': V}} for n, b in files.items()}}
    sg['targets']['bin/macos-arm64/%s/mt-node' % V] = {'length': 1, 'hashes': {'sha256': sha(b'M')}, 'custom': {'kind': 'bin', 'version': V}}
    sg['targets']['DeepNile-%s.msi' % V] = {'length': 1, 'hashes': {'sha256': sha(b'I')}, 'custom': {'kind': 'program', 'version': V}}
    pkg = {n: (len(b), sha(b)) for n, b in files.items()}; pkg.update({'dn-engine.exe': (1, sha(b'E')), 'dn-shell.exe': (1, sha(b'S'))})
    res = []

    def case(name, want, signed=sg, p=pkg, pv=V):
        ms = []; t = bin_targets(signed, 'windows', V, ms); ms += judge(t, p, V, pv)
        got = sorted({x.split(' ')[1] for x in ms}); ok = got == want; res.append(ok)
        print('kit_check selftest %-46s %s (misses %s)' % (name, 'ok' if ok else 'WRONG', got or 'none'))
    import copy
    case('the good package', [])
    p = dict(pkg); del p['llama.dll']; case('a bin target left out', ['KK3'], p=p)
    p = dict(pkg); p['mt-block.exe'] = (1, sha(b'X')); case('a bin target with other bytes', ['KK3'], p=p)
    p = dict(pkg); p['mt-card.exe'] = (1, sha(b'C')); case('a network file no target names', ['KK4'], p=p)
    p = dict(pkg); p['FILES.txt'] = (1, sha(b'F')); case("the set's FILES.txt carried", ['KK4'], p=p)
    p = dict(pkg); p['Profile.JSON'] = p.pop('profile.json'); case('a name in another case (Windows: the same)', [], p=p)
    p = dict(pkg); p['MT-NODE.exe'] = (1, sha(b'N')); case('one name twice', ['KK5'], p=p)
    case('the package of another version', ['KK6'], pv='0.1.9')
    s = copy.deepcopy(sg); s['targets'] = {k: v for k, v in s['targets'].items() if not k.startswith('bin/windows/')}; case('no bin target of the form', ['KK1', 'KK4'], signed=s)
    s = copy.deepcopy(sg); s['targets']['bin/windows/%s/llama.dll' % V]['custom']['kind'] = 'program'; case('a bin path not of kind bin', ['KK2', 'KK4'], signed=s)
    s = copy.deepcopy(sg); s['targets']['bin/windows/%s/sub/x.dll' % V] = {'length': 1, 'hashes': {'sha256': sha(b'x')}, 'custom': {'kind': 'bin', 'version': V}}; case('a bin target in a subfolder', ['KK2'], signed=s)
    p = dict(pkg); p['llama.dll'] = (0, None); case('in the File table, not in the cabinet', ['KK3'], p=p)
    n = sum(res); print('kit_check selftest: %d of %d as wanted' % (n, len(res))); return 0 if n == len(res) else 1


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--msi'); ap.add_argument('--targets'); ap.add_argument('--root'); ap.add_argument('--version'); ap.add_argument('--form', default='windows')
    a = ap.parse_args()
    if a.selftest: return selftest()
    if not (a.msi and a.targets and a.root and a.version): print('INPUT: --msi, --targets, --root and --version are needed'); return 2
    if a.form not in FORMS: print('INPUT: the form %s has no kit check yet (4.8: Windows only)' % a.form); return 2
    try: signed = verified_targets(a.root, a.targets)
    except ImportError: print("INPUT: no python-tuf: run with tools\\release\\.venv's Python"); return 2
    except Exception as e: print('MISS KK0 targets.json is not verified by root.json\'s targets role: %s' % e); print('FAIL: 1 miss'); return 1
    try: pv, files = read_msi(a.msi)
    except Exception as e: print('INPUT: the package could not be read (%s)' % e); return 2
    ms = []; t = bin_targets(signed, a.form, a.version, ms); ms += judge(t, files, a.version, pv)
    for x in ms: print(x)
    if ms: print('FAIL: %d miss(es)' % len(ms)); return 1
    print('KIT OK: %s installs in {bin} exactly the %d bin targets of %s %s, byte for byte; %d other files, none a network name' % (os.path.basename(a.msi), len(t), a.form, a.version, len(files) - len(t)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
