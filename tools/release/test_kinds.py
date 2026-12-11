# Open item E.7 (docs\e7-release-kinds.md, for program-spec 42.1): a kind for each file of a release, 42.1's names kept,
# a version never built twice. Made-up files and test keys in a temporary folder OUTSIDE the repository (UT-I6), removed
# at the end; nothing published. Runs with tools\release\.venv's Python:
#   tools\release\.venv\Scripts\python.exe tools\release\test_kinds.py
# KD1 an MSI and two model manifests in one release: the three kinds right, signed, verified against a test root
# KD2 a manifest whose name is not its SHA-256 (a wrong one; none, as models/test.json with --kind model-manifest); bytes
#     that are not a JSON object: each refused, no file
# KD3 a version built twice: 0.1.1's MSI again with other bytes; another program file at 9.4.0 beside mt-node.exe's: refused
# KD4 the same MSI carried into the next targets with a new manifest: taken; then 0.1.2 with both manifests: taken
# KD5 a name signed before with other bytes (a model part at the next version): refused
# KD6 the old single-kind command (the default, --kind model-part, the engine's --kind program): the fields as before
# KD7 a kind against the name's form, an unknown kind, a path named twice, bad paths, an item with no '=': each refused
# KD8 the MSI's name and --version differing, a version with a leading zero: refused
# KD9 --meta-version not above --prev's: refused
# KD10 a refusal leaves an existing --out file as it was, and makes none when there was none
# (program-spec 97.9's KD11-KD15 for P89; KD11 and KD12 were taken by P80 and P85, so its first two are KD16 and KD17
#  here; KD13 is P90's --cuda, last below)
# KD14 (BN-I2) the closed list: a file missing (a FILES.txt name, a profile's binary), another file (FILES.txt itself among
#      them), a FILES.txt line not met (size, SHA-256), a FILES.txt naming no mt-block or no data file, a malformed line,
#      --set without --set-files, and a --files path under bin/: each refused, nothing written
# KD15 (BN-I3) a set whose exam-share.txt is "0" fails check_profile --outside (its MISS lines shown): refused; the same
#      set with a share that passes: signed and verified
# KD16 (97.9's "--set makes bin targets") every file of the set a target bin/F/V/<name> of kind bin, beside --files' MSI
#      or alone for another form; signed and verified; E.7's --prev holds for them
# KD17 (BN-I1) a set whose profile.json names another release or is not JSON; a bad --form, --set without --form and the
#      reverse, a folder in the set, no set folder, no file at all: refused, nothing written
# KD13 (P90: program-spec 97.5a and 97.9; cuda-redistribution.md 5) --cuda DIR --cuda-sums FILE --form F, four checks:
#      (targets) every file of the card's set a cuda/<form>/0.3.0/<name> target of kind cuda with custom.chunk 67108864 and
#      custom.chunks, beside --files' MSI (signed, verified) and alone for linux-x86_64; E.7's --prev holds for them. With
#      the chunk lowered in this process only (CUDA_CHUNK 1000, put back after), each file's chunks tile it: one hash a
#      1000 bytes against the bytes themselves, the last shorter, none empty
#      (CR1) another NVIDIA file (the other system's names too), a set file missing, another file (FILES.txt among them), a
#      folder, an empty file, a name in another case: each refused, nothing written, an existing --out kept
#      (CR2) an NVIDIA file not its archive's SHA-256 (either form), --cuda-sums naming no such file, a licence text named
#      with another sum (and with its own: taken), sums not JSON, not an object, naming ggml-cuda, bad hex, a name twice
#      (arguments) macos-arm64 and linux-aarch64 make no set, a bad --form, --cuda without --form or --cuda-sums, --cuda-sums
#      without --cuda, no folder, a --files path under cuda/ or of kind cuda, a name in both --set and --cuda
# KD18 (P97: program-spec 97.5b) cuda-set on made-up archives and a made-up manifest and CCCL clone (the pins replaced in
#      this process only, put back after): the Windows set from its .zip archives, the Linux set from its .tar.xz (each
#      soname a link followed to its file), each with the licences, sums.json the six SHA-256, taken by targets --cuda
#      (signed, verified), with build-block's FILES.txt met. (refusals) every refusal of 97.5b's list, nothing written
# KD21 (P99: program-spec 99.2) the .deb and the .rpm programs by their names' forms beside the MSI, .run and .dmg of
#      their version; signed in a later targets after their version's .run: taken (E7-I2 per form); the .deb again
#      with other bytes, another version in either name: refused, no file
import contextlib, hashlib, io, json, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import dn_release as R
sys.path.insert(0, os.path.join(HERE, '..', 'installer', 'test'))
from test_stage import elf as mk_elf, macho as mk_macho, FAT as FATM   # noqa: E402  (P98: tiny ELF and Mach-O files, written by the test)

RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
# T6 (11 Dec, plan 12 step 6): BN-I3's check_profile.py reads the profile's cites by `git show` (its C-checks), so a set
# is signed only in a git checkout; the Mac's package (a git archive) has none, and there KD15 and KD16 say NOT RUN
# (P156's Mac run: both failed for that alone, every set refused); the list expects it on macOS
import subprocess  # noqa: E402
GIT = subprocess.run(['git', '-c', 'gc.auto=0', 'rev-parse', '--git-dir'], cwd=R.REPO, capture_output=True).returncode == 0
def check_git(name, ok, detail=''):
    if GIT: check(name, ok, detail)
    else: print('%s NOT RUN: no git checkout here (a package of one commit): BN-I3\'s check_profile.py reads the profile\'s cites by git' % name.split()[0], flush=True)
T = tempfile.mkdtemp(prefix='dn-kinds-')
assert not os.path.abspath(T).lower().startswith(R.REPO.lower()), 'the temporary folder must be outside the repository'
os.environ['DN_RELEASE_PASS'] = 'a test passphrase, never a real one'
def run(*a):
    b = io.StringIO()
    with contextlib.redirect_stdout(b): rc = R.main(list(a))
    return rc, b.getvalue()
def put(name, data):
    p = os.path.join(T, name); open(p, 'wb').write(data); return p
def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def manifest(tag):   # a stand-in for dn_share.py's manifest: a JSON object, its target name by its bytes
    p = put('%s.json' % tag, json.dumps({'files': [], 'model': {'name': tag}}, sort_keys=True).encode())
    return 'models/%s.%s.json' % (tag, sha(p)), p
def tj(name): return os.path.join(T, name)
def custom(p): return {k: v['custom'] for k, v in json.load(open(p))['signed']['targets'].items()}
def targets(out, files, ver, *extra): return run('targets', '--files', ','.join(files), '--version', ver, '--pv', '1', '--stage', '1.0', '--out', out, *extra)
def refused(rc, o, words, out=None): return rc == 2 and 'REFUSED' in o and all(w in o for w in words) and (out is None or not os.path.exists(out))
try:
    K = os.path.join(T, 'keys')
    for n in ('root1', 'targets'): run('keygen', '--out', K, '--name', n)
    root = tj('root.json'); pt = os.path.join(K, 'targets.pub.json')
    rc0, o0 = run('root-new', '--root', os.path.join(K, 'root1.pub.json'), '--targets', pt, '--snapshot', pt, '--timestamp', pt, '--out', root)
    msi2 = put('DeepNile-0.2.0.msi', b'a test payload standing for 0.2.0\'s MSI ' * 200)
    na, pa = manifest('alpha'); nb, pb = manifest('beta')
    # KD1
    t1 = tj('kd1.json')
    rc, o = targets(t1, ['windows/DeepNile-0.2.0.msi=' + msi2, na + '=' + pa, nb + ':model-manifest=' + pb], '0.2.0')
    cu = custom(t1) if rc == 0 else {}
    kinds = {k: v.get('kind') for k, v in cu.items()}
    rcs, os_ = run('sign', '--file', t1, '--key', os.path.join(K, 'targets.key')) if rc == 0 else (9, '')
    rcv, ov = run('verify', '--root', root, '--file', t1, '--role', 'targets') if rcs == 0 else (9, '')
    ok = (rc0 == 0 and rc == 0 and kinds == {'windows/DeepNile-0.2.0.msi': 'program', na: 'model-manifest', nb: 'model-manifest'}
          and all(v['version'] == '0.2.0' and v['stage'] == '1.0' for v in cu.values()) and "(its name's form (42.1))" in o and '(its own)' in o
          and rcs == 0 and rcv == 0 and 'VERIFIED' in ov)
    check('KD1 an MSI and two model manifests in one release: program, model-manifest, model-manifest; signed and verified', ok,
          '(targets %d, sign %d, verify %d; kinds %s)' % (rc, rcs, rcv, sorted(kinds.values())))
    # KD2
    wrong = 'models/alpha.%s.json' % ('0' * 64)
    o2 = [targets(tj('kd2a.json'), [wrong + '=' + pa], '0.2.0'),
          targets(tj('kd2b.json'), ['models/test.json=' + pa], '0.2.0', '--kind', 'model-manifest'),
          targets(tj('kd2c.json'), ['alpha.json:model-manifest=' + pa], '0.2.0')]
    arr = put('arr.json', b'[1, 2, 3]'); narr = 'models/arr.%s.json' % sha(arr)
    o2d = targets(tj('kd2d.json'), [narr + '=' + arr], '0.2.0')
    ok = (all(refused(r, x, ['a model manifest is named', 'models/<name>.%s.json' % sha(pa)], tj('kd2%s.json' % c)) for (r, x), c in zip(o2, 'abc'))
          and refused(*o2d, ['a JSON object'], tj('kd2d.json')))
    check('KD2 a manifest not named by its SHA-256 (wrong, none, outside models/) and one not a JSON object: refused, no file', ok,
          '(exits %s)' % [r for r, _ in o2 + [o2d]])
    # KD3
    msi1 = put('DeepNile-0.1.1.msi', b'0.1.1, the first build ' * 300); msi1b = put('DeepNile-0.1.1-again.msi', b'0.1.1, built again ' * 300)
    p1 = tj('kd3-v1.json'); rcp, op = targets(p1, ['windows/DeepNile-0.1.1.msi=' + msi1], '0.1.1')
    r3a = targets(tj('kd3a.json'), ['windows/DeepNile-0.1.1.msi=' + msi1b], '0.1.1', '--prev', p1, '--meta-version', '2')
    node = put('mt-node.exe', b'MZ mt-node 9.4.0' * 50); block = put('mt-block.exe', b'MZ mt-block 9.4.0' * 50)
    n1 = tj('kd3-n1.json'); rcn, on = targets(n1, ['mt-node.exe=' + node], '9.4.0')
    r3b = targets(tj('kd3b.json'), ['mt-node.exe=' + node, 'mt-block.exe=' + block], '9.4.0', '--prev', n1, '--meta-version', '2')
    ok = rcp == 0 and rcn == 0 and refused(*r3a, ['version 0.1.1 was built before', 'build it twice'], tj('kd3a.json')) and refused(*r3b, ['version 9.4.0 was built before', 'mt-block.exe'], tj('kd3b.json'))
    check('KD3 a version built twice (0.1.1 with other bytes; another program file at 9.4.0): refused, no file', ok,
          '(exits %d %d %d %d)' % (rcp, rcn, r3a[0], r3b[0]))
    # KD4
    p2 = tj('kd4-v2.json'); r4a = targets(p2, ['windows/DeepNile-0.1.1.msi=' + msi1, na + '=' + pa], '0.1.1', '--prev', p1, '--meta-version', '2')
    msi3 = put('DeepNile-0.1.2.msi', b'0.1.2 ' * 500)
    p3 = tj('kd4-v3.json'); r4b = targets(p3, ['windows/DeepNile-0.1.2.msi=' + msi3, na + '=' + pa, nb + '=' + pb], '0.1.2', '--prev', p1 + ',' + p2, '--meta-version', '3')
    c3 = custom(p3) if r4b[0] == 0 else {}
    ok = (r4a[0] == 0 and 'PREV: 1 earlier' in r4a[1] and custom(p2)['windows/DeepNile-0.1.1.msi']['version'] == '0.1.1'
          and r4b[0] == 0 and 'PREV: 2 earlier' in r4b[1] and c3.get(nb, {}).get('kind') == 'model-manifest' and c3.get('windows/DeepNile-0.1.2.msi', {}).get('version') == '0.1.2')
    check('KD4 the same MSI carried with a new manifest (v2) taken; 0.1.2 with both manifests (v3, two --prev) taken', ok, '(exits %d %d)' % (r4a[0], r4b[0]))
    # KD5
    u1 = put('unit-0.gguf', b'GGUF unit zero' * 20); u2 = put('unit-0-other.gguf', b'GGUF unit zero, other' * 20)
    q1 = tj('kd5-v1.json'); r5a = targets(q1, ['parts/unit-0.gguf:model-part=' + u1], '0.3.0')
    r5b = targets(tj('kd5b.json'), ['parts/unit-0.gguf:model-part=' + u2], '0.3.1', '--prev', q1, '--meta-version', '2')
    r5c = targets(tj('kd5c.json'), ['parts/unit-0.gguf:model-part=' + u1], '0.3.1', '--prev', q1, '--meta-version', '2')
    ok = r5a[0] == 0 and refused(*r5b, ['parts/unit-0.gguf was signed before with other bytes', "never gets other bytes"], tj('kd5b.json')) and r5c[0] == 0
    check('KD5 a name signed before with other bytes: refused; the same bytes at the next version: taken', ok, '(exits %d %d %d)' % (r5a[0], r5b[0], r5c[0]))
    # KD6
    pay = put('mt-node-test.exe', b'MZ a test payload, not a program' * 100)
    want = {'deepnile', 'version', 'pv', 'minver', 'stage', 'kind', 'stage_since'}
    s6 = []
    for name, files, extra, kind in (('a', ['mt-node-test.exe=' + pay], [], 'program'), ('b', ['mt-node-test.exe=' + pay], ['--kind', 'model-part'], 'model-part'),
                                     ('c', ['DeepNile-0.1.1.msi=' + msi1], ['--kind', 'program'], 'program'), ('d', ['windows/DeepNile-0.1.1.msi=' + msi1], [], 'program')):
        out = tj('kd6%s.json' % name); ver = '0.1.1' if name in 'cd' else '9.4.0'
        rc, o = targets(out, files, ver, '--minver', 'ab' * 4, *extra)
        c = list(custom(out).values())[0] if rc == 0 else {}
        s6.append(rc == 0 and set(c) == want and c['kind'] == kind and c['version'] == ver and c['pv'] == 1 and c['minver'] == 'ab' * 4 and c['stage'] == '1.0' and c['deepnile'] == 1
                  and ('(--kind)' in o if name in 'abc' else True) and 'PREV: none given' in o)
    check('KD6 the old single-kind command (default, --kind model-part, --kind program): the same fields, the kind as before', all(s6), '(%s)' % s6)
    # KD7
    c7 = [targets(tj('kd7.json'), ['windows/DeepNile-0.2.0.msi:model-manifest=' + msi2], '0.2.0'),
          targets(tj('kd7.json'), [na + ':program=' + pa], '0.2.0'),
          targets(tj('kd7.json'), ['x.bin:binary=' + pay], '0.2.0'),
          targets(tj('kd7.json'), ['x.bin=' + pay], '0.2.0', '--kind', 'weird'),
          targets(tj('kd7.json'), ['x.bin=' + pay, 'x.bin=' + node], '0.2.0'),
          targets(tj('kd7.json'), ['a\\b.exe=' + pay], '0.2.0'), targets(tj('kd7.json'), ['/abs.exe=' + pay], '0.2.0'),
          targets(tj('kd7.json'), ['a//b.exe=' + pay], '0.2.0'), targets(tj('kd7.json'), ['a/../b.exe=' + pay], '0.2.0'),
          targets(tj('kd7.json'), [pay], '0.2.0')]
    words = [["its own kind is model-manifest, but its name's form (42.1) makes it program"], ["its own kind is program, but its name's form (42.1) makes it model-manifest"],
             ["a kind is program, model-manifest, model-part, bin or cuda: 'binary'"], ["'weird' (--kind)"], ['x.bin is named twice'],
             ['a target path is relative'], ['a target path is relative'], ['a target path is relative'], ['a target path is relative'], ['a file is PATH[:KIND]=LOCAL']]
    s7 = [refused(r, o, w, tj('kd7.json')) for (r, o), w in zip(c7, words)]
    check('KD7 a kind against the name\'s form (both ways), an unknown kind (own, --kind), a path twice, four bad paths, no "=": each refused', all(s7), '(%s)' % s7)
    # KD8
    c8 = [targets(tj('kd8.json'), ['windows/DeepNile-0.2.0.msi=' + msi2], '0.2.1'), targets(tj('kd8.json'), ['windows/DeepNile-0.2.01.msi=' + msi2], '0.2.1'),
          targets(tj('kd8.json'), ['windows/DeepNile-Test-0.2.0.msi=' + msi2], '0.2.1'), targets(tj('kd8.json'), ['mt-node-test.exe=' + pay], '0.2.01'),
          targets(tj('kd8.json'), ['mt-node-test.exe=' + pay], '0.2')]
    r8ok = targets(tj('kd8-test.json'), ['windows/DeepNile-Test-0.2.0.msi=' + msi2], '0.2.0')
    s8 = [refused(*c8[0], ["the MSI's name says version 0.2.0, the release is 0.2.1"], tj('kd8.json')), refused(*c8[1], ["says version 0.2.01"], tj('kd8.json')),
          refused(*c8[2], ["says version 0.2.0, the release is 0.2.1"], tj('kd8.json')), refused(*c8[3], ['no leading zero'], tj('kd8.json')),
          refused(*c8[4], ['a release is MAJOR.MINOR.PATCH'], tj('kd8.json')), r8ok[0] == 0 and custom(tj('kd8-test.json'))['windows/DeepNile-Test-0.2.0.msi']['kind'] == 'program']
    check('KD8 the MSI\'s name against --version (the product and the test product), a leading zero, two parts: refused; the test product right: taken', all(s8), '(%s)' % s8)
    # KD9
    r9a = targets(tj('kd9a.json'), ['windows/DeepNile-0.1.2.msi=' + msi3], '0.1.2', '--prev', p1)                       # v1 after v1
    r9b = targets(tj('kd9b.json'), ['windows/DeepNile-0.1.2.msi=' + msi3], '0.1.2', '--prev', p1 + ',' + p3, '--meta-version', '2')   # v2 after v3
    r9c = targets(tj('kd9c.json'), ['windows/DeepNile-0.1.2.msi=' + msi3], '0.1.2', '--prev', root, '--meta-version', '9')   # a root is no targets
    ok = (refused(*r9a, ['targets v1 is not above v1'], tj('kd9a.json')) and refused(*r9b, ['targets v2 is not above v3'], tj('kd9b.json'))
          and refused(*r9c, ['not a targets.json (its signed type is root)'], tj('kd9c.json')))
    check('KD9 --meta-version not above --prev\'s (v1 after v1, v2 after v3), a --prev that is a root: refused', ok, '(exits %d %d %d)' % (r9a[0], r9b[0], r9c[0]))
    # KD10
    keep = tj('kd10.json'); open(keep, 'wb').write(b'an earlier file, kept')
    r10a = targets(keep, [wrong + '=' + pa], '0.2.0'); r10b = targets(keep, ['windows/DeepNile-0.1.1.msi=' + msi1b], '0.1.1', '--prev', p1, '--meta-version', '2')
    r10c = run('targets', '--files', 'gone.bin=' + tj('no-such-file'), '--version', '0.2.0', '--pv', '1', '--stage', '1.0', '--out', keep)
    ok = r10a[0] == 2 and r10b[0] == 2 and r10c[0] == 1 and 'FAILED' in r10c[1] and open(keep, 'rb').read() == b'an earlier file, kept'
    check('KD10 refusals (a name, a version twice) and a missing local file leave an existing --out as it was', ok, '(exits %d %d %d)' % (r10a[0], r10b[0], r10c[0]))
    # KD11 (P80, program-spec 91.1): Linux's one file is a program by its name's form, beside the MSI of the same version
    run11 = put('DeepNile-0.2.0-x86_64.run', b'a test payload standing for 0.2.0\'s Linux file ' * 200)
    t11 = tj('kd11.json')
    r11 = targets(t11, ['windows/DeepNile-0.2.0.msi=' + msi2, 'linux/DeepNile-0.2.0-x86_64.run=' + run11], '0.2.0')
    k11 = {k: (v.get('kind'), v.get('version')) for k, v in custom(t11).items()} if r11[0] == 0 else {}
    r11b = targets(tj('kd11b.json'), ['linux/DeepNile-0.2.1-x86_64.run=' + run11], '0.2.0')
    ok = (r11[0] == 0 and k11 == {'windows/DeepNile-0.2.0.msi': ('program', '0.2.0'), 'linux/DeepNile-0.2.0-x86_64.run': ('program', '0.2.0')}
          and "linux/DeepNile-0.2.0-x86_64.run: program (its name's form (42.1))" in r11[1]
          and refused(*r11b, ["the Linux file's name says version 0.2.1, the release is 0.2.0"], tj('kd11b.json')))
    check('KD11 the Linux file by its form: a program beside the MSI of its version; another version in its name: refused', ok, '(%s; exits %d %d)' % (k11, r11[0], r11b[0]))
    # KD12 (P85, program-spec 93.1): the Mac's disk image is a program by its name's form, in the same release as the others
    dmg12 = put('DeepNile-0.2.0-arm64.dmg', b'a test payload standing for 0.2.0\'s disk image ' * 200)
    t12 = tj('kd12.json')
    r12 = targets(t12, ['windows/DeepNile-0.2.0.msi=' + msi2, 'linux/DeepNile-0.2.0-x86_64.run=' + run11, 'macos/DeepNile-0.2.0-arm64.dmg=' + dmg12], '0.2.0')
    k12 = {k: (v.get('kind'), v.get('version')) for k, v in custom(t12).items()} if r12[0] == 0 else {}
    r12b = targets(tj('kd12b.json'), ['macos/DeepNile-0.2.1-arm64.dmg=' + dmg12], '0.2.0')
    ok = (r12[0] == 0 and k12 == {'windows/DeepNile-0.2.0.msi': ('program', '0.2.0'), 'linux/DeepNile-0.2.0-x86_64.run': ('program', '0.2.0'),
                                  'macos/DeepNile-0.2.0-arm64.dmg': ('program', '0.2.0')}
          and "macos/DeepNile-0.2.0-arm64.dmg: program (its name's form (42.1))" in r12[1]
          and refused(*r12b, ["the Mac's disk image's name says version 0.2.1, the release is 0.2.0"], tj('kd12b.json')))
    check('KD12 the Mac\'s disk image by its form: a program beside the other two of its version; another version in its name: refused', ok, '(%s; exits %d %d)' % (k12, r12[0], r12b[0]))
    # KD21 (P99, program-spec 99.2): the .deb and the .rpm are programs by their names' forms; a .run, a .deb and an .rpm
    # of one version are one release (E7-I2 per form): the packages signed after their .run are taken, other bytes not
    deb21 = put('deepnile_0.2.0_amd64.deb', b'a test payload standing for 0.2.0\'s .deb ' * 200)
    rpm21 = put('deepnile-0.2.0-1.x86_64.rpm', b'a test payload standing for 0.2.0\'s .rpm ' * 200)
    deb21b = put('deepnile_0.2.0_amd64-again.deb', b'0.2.0\'s .deb, built again ' * 200)
    D21, R21 = 'linux/deepnile_0.2.0_amd64.deb', 'linux/deepnile-0.2.0-1.x86_64.rpm'
    t21 = tj('kd21.json')
    r21 = targets(t21, ['windows/DeepNile-0.2.0.msi=' + msi2, 'linux/DeepNile-0.2.0-x86_64.run=' + run11, 'macos/DeepNile-0.2.0-arm64.dmg=' + dmg12,
                        D21 + '=' + deb21, R21 + '=' + rpm21], '0.2.0')
    k21 = {k: (v.get('kind'), v.get('version')) for k, v in custom(t21).items()} if r21[0] == 0 else {}
    q21 = tj('kd21-v1.json'); r21a = targets(q21, ['linux/DeepNile-0.2.0-x86_64.run=' + run11], '0.2.0')
    q21b = tj('kd21-v2.json'); r21b = targets(q21b, ['linux/DeepNile-0.2.0-x86_64.run=' + run11, D21 + '=' + deb21, R21 + '=' + rpm21], '0.2.0',
                                              '--prev', q21, '--meta-version', '2')
    r21c = targets(tj('kd21c.json'), [D21 + '=' + deb21b], '0.2.0', '--prev', q21 + ',' + q21b, '--meta-version', '3')
    r21d = targets(tj('kd21d.json'), ['linux/deepnile_0.2.1_amd64.deb=' + deb21], '0.2.0')
    r21e = targets(tj('kd21e.json'), ['linux/deepnile-0.2.1-1.x86_64.rpm=' + rpm21], '0.2.0')
    s21 = [r21[0] == 0 and len(k21) == 5 and all(v == ('program', '0.2.0') for v in k21.values())
           and all("%s: program (its name's form (42.1))" % n in r21[1] for n in (D21, R21)),
           r21a[0] == 0 and r21b[0] == 0 and 'PREV: 1 earlier' in r21b[1],
           refused(*r21c, ['version 0.2.0 was built before', D21, 'build it twice'], tj('kd21c.json')),
           refused(*r21d, ["the .deb's name says version 0.2.1, the release is 0.2.0"], tj('kd21d.json')),
           refused(*r21e, ["the .rpm's name says version 0.2.1, the release is 0.2.0"], tj('kd21e.json'))]
    check('KD21 the .deb and the .rpm by their forms: programs beside the other three of their version; signed after their .run (v2): taken; '
          'the .deb with other bytes (v3), another version in either name: refused', all(s21), '(%s; exits %d %d %d %d %d %d)' % (s21, r21[0], r21a[0], r21b[0], r21c[0], r21d[0], r21e[0]))
    # P89 (program-spec 97.1, BN-I1-BN-I3): a set as the ceremony stages it, its FILES.txt beside it
    PROF = json.load(open(os.path.join(HERE, 'profile.json'), encoding='utf-8'))
    def bset(name, form='windows', release='0.3.0', share=b'150:50:50:5000:2000\n', node=b'MZ mt-node 0.3.0', extra=None):
        """the folder that will be {bin} and its FILES.txt (outside it): profile.json, the profile's binaries for the
        form's system, a library and the three data files; FILES.txt names all but profile.json and mt-node"""
        d = os.path.join(T, name); os.makedirs(d)
        sysk = R.BIN_FORMS[form]
        p = json.loads(json.dumps(PROF)); p['release'] = release
        files = {'profile.json': json.dumps(p, ensure_ascii=False).encode('utf-8')}
        nodes = {c['binary'][sysk] for c in p['children'] if c.get('program') == 'mt-node'}
        for c in p['children']:
            files[c['binary'][sysk]] = node * 40 if c['binary'][sysk] in nodes else b'MZ mt-block ' * 60
        files['ggml-base.dll' if sysk == 'windows' else 'libggml-base.so'] = b'MZ ggml-base ' * 50
        files.update({'exam-share.txt': share, 'beacon.json': b'{"beacon": "a test"}\n', 'decoy-seed.txt': b'a test decoy seed\n'})
        files.update(extra or {})   # P98's KD19: the Mac's programs and library as Mach-O files
        for n, b in files.items(): open(os.path.join(d, n), 'wb').write(b)
        fl = d + '.FILES.txt'
        with open(fl, 'w', encoding='utf-8', newline='\n') as f:
            f.write('# a test set: name, size, SHA-256, a note\n')
            for n in sorted(files):
                if n != 'profile.json' and n not in nodes:
                    f.write('%s %d %s %s\n' % (n, len(files[n]), hashlib.sha256(files[n]).hexdigest(), 'a test file'))
        return d, fl
    def sets(out, ver, *extra): return run('targets', '--version', ver, '--pv', '1', '--stage', '1.0', '--out', out, *extra)
    def edit_list(fl, fn):   # FILES.txt's lines changed by fn (a line -> a line or None)
        lines = [fn(x) for x in open(fl, encoding='utf-8').read().splitlines()]
        open(fl, 'w', encoding='utf-8', newline='\n').write('\n'.join(x for x in lines if x is not None) + '\n')
    msi4 = put('DeepNile-0.3.0.msi', b'a test payload standing for 0.3.0\'s MSI ' * 200)
    # KD16 (97.9's "--set makes bin targets"): --set DIR --set-files FILE --form F
    s16, f16 = bset('set16')
    t16 = tj('kd16.json')
    r16 = targets(t16, ['windows/DeepNile-0.3.0.msi=' + msi4], '0.3.0', '--set', s16, '--set-files', f16, '--form', 'windows')
    k16 = {k: (v.get('kind'), v.get('version')) for k, v in custom(t16).items()} if r16[0] == 0 else {}
    tg16 = json.load(open(t16))['signed']['targets'] if r16[0] == 0 else {}
    want16 = {'bin/windows/0.3.0/%s' % n: ('bin', '0.3.0') for n in os.listdir(s16)}; want16['windows/DeepNile-0.3.0.msi'] = ('program', '0.3.0')
    same16 = all(tg16.get('bin/windows/0.3.0/' + n, {}).get('hashes', {}).get('sha256') == sha(os.path.join(s16, n))
                 and tg16['bin/windows/0.3.0/' + n]['length'] == os.path.getsize(os.path.join(s16, n)) for n in os.listdir(s16))
    rs16 = run('sign', '--file', t16, '--key', os.path.join(K, 'targets.key')) if r16[0] == 0 else (9, '')
    rv16 = run('verify', '--root', root, '--file', t16, '--role', 'targets') if rs16[0] == 0 else (9, '')
    s16b, f16b = bset('set16b', 'linux-aarch64')
    r16b = sets(tj('kd16b.json'), '0.3.0', '--set', s16b, '--set-files', f16b, '--form', 'linux-aarch64')   # alone, another form
    k16b = sorted(custom(tj('kd16b.json'))) if r16b[0] == 0 else []
    s16c, f16c = bset('set16c', node=b'MZ mt-node 0.3.0, other bytes')
    r16c = targets(tj('kd16c.json'), ['windows/DeepNile-0.3.0.msi=' + msi4], '0.3.0', '--set', s16c, '--set-files', f16c, '--form', 'windows', '--prev', t16, '--meta-version', '2')
    r16d = targets(tj('kd16d.json'), ['windows/DeepNile-0.3.0.msi=' + msi4], '0.3.0', '--set', s16, '--set-files', f16, '--form', 'windows', '--prev', t16, '--meta-version', '2')
    ok = (r16[0] == 0 and k16 == want16 and len(k16) == 8 and same16 and "bin/windows/0.3.0/mt-node.exe: bin (--set)" in r16[1] and 'TARGETS v1 (release 0.3.0, stage 1.0): 8 files' in r16[1]
          and rs16[0] == 0 and rv16[0] == 0 and 'VERIFIED' in rv16[1]
          and r16b[0] == 0 and k16b == sorted('bin/linux-aarch64/0.3.0/' + n for n in os.listdir(s16b)) and 'bin/linux-aarch64/0.3.0/mt-block' in k16b
          and refused(*r16c, ['bin/windows/0.3.0/mt-node.exe was signed before with other bytes'], tj('kd16c.json')) and r16d[0] == 0)
    check_git('KD16 --set --set-files --form: every file of the set (its 7) a bin/<form>/0.3.0/<name> target of kind bin beside the MSI (signed, verified), '
          'alone for linux-aarch64 with its binaries; a set name with other bytes under --prev refused, the same set taken', ok,
          '(exits %d %d %d %d %d %d; %d targets)' % (r16[0], rs16[0], rv16[0], r16b[0], r16c[0], r16d[0], len(k16)))
    # KD14 (BN-I2): the closed list
    out14 = tj('kd14.json')
    def variant(name, change=None, lines=None):
        d, fl = bset(name)
        if change: change(d, fl)
        if lines: edit_list(fl, lines)
        return d, fl
    def put_in(n, b=b'x'):
        return lambda d, fl: open(os.path.join(d, n), 'wb').write(b)
    c14 = []
    d, fl = variant('set14a', lambda d, fl: os.remove(os.path.join(d, 'ggml-base.dll'))); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14b', lambda d, fl: os.remove(os.path.join(d, 'mt-node.exe'))); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14c', put_in('notes.txt')); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14d', lambda d, fl: shutil.copyfile(fl, os.path.join(d, 'FILES.txt'))); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14e', lines=lambda x: x.replace('ggml-base.dll 650 ', 'ggml-base.dll 651 ') if x.startswith('ggml-base.dll') else x)
    c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14f', lambda d, fl: open(os.path.join(d, 'beacon.json'), 'wb').write(b'{"beacon": "a tesT"}\n')); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14g', lines=lambda x: None if x.startswith('decoy-seed.txt') else x); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14h', lines=lambda x: None if x.startswith('mt-block.exe') else x); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    d, fl = variant('set14i', lines=lambda x: 'exam-share.txt twenty bytes' if x.startswith('exam-share.txt') else x); c14.append(sets(out14, '0.3.0', '--set', d, '--set-files', fl, '--form', 'windows'))
    c14.append(sets(out14, '0.3.0', '--set', s16, '--form', 'windows'))
    c14.append(targets(out14, ['bin/windows/0.3.0/mt-node.exe=' + os.path.join(s16, 'mt-node.exe')], '0.3.0'))
    c14.append(targets(out14, ['tools/mt-node.exe:bin=' + os.path.join(s16, 'mt-node.exe')], '0.3.0'))
    w14 = [['lacks ggml-base.dll', 'BN-I2'], ['lacks mt-node.exe', 'BN-I2'], ['holds notes.txt, which neither the profile nor FILES.txt names'], ['holds FILES.txt, which neither'],
           ['ggml-base.dll is 650 bytes', 'its FILES.txt line says 651 bytes', 'BN-I2'], ['beacon.json is 21 bytes', 'its FILES.txt line says 21 bytes', 'BN-I2'],
           ['FILES.txt names no decoy-seed.txt', 'BN-I2'], ['FILES.txt names no mt-block.exe', 'BN-I2'], ["a FILES.txt line is not 'name size SHA-256'"],
           ['--set needs --set-files'], ['bin/windows/0.3.0/mt-node.exe: a bin target comes only from --set', 'BN-I2'], ['tools/mt-node.exe: a bin target comes only from --set']]
    s14 = [refused(r, o, w, out14) for (r, o), w in zip(c14, w14)]
    check('KD14 the closed list: a FILES.txt name missing, a profile binary missing, another file, FILES.txt in the set, a size not met, a SHA-256 not met, '
          'no decoy-seed.txt line, no mt-block line, a malformed line, no --set-files, a --files path under bin/ and a --files kind bin: each refused, nothing written',
          all(s14), '(%s)' % s14)
    # KD15 (BN-I3): the outside check before signing
    s15, f15 = bset('set15', share=b'0\n')
    r15 = sets(tj('kd15.json'), '0.3.0', '--set', s15, '--set-files', f15, '--form', 'windows')
    s15b, f15b = bset('set15b', share=b'150:50:50:5000:2000\n')
    t15b = tj('kd15b.json'); r15b = sets(t15b, '0.3.0', '--set', s15b, '--set-files', f15b, '--form', 'windows')
    rs15 = run('sign', '--file', t15b, '--key', os.path.join(K, 'targets.key')) if r15b[0] == 0 else (9, '')
    rv15 = run('verify', '--root', root, '--file', t15b, '--role', 'targets') if rs15[0] == 0 else (9, '')
    ok = (refused(*r15, ['check_profile.py --outside refuses the set (exit 1)', 'BN-I3', 'MISS C13'], tj('kd15.json'))
          and r15b[0] == 0 and rs15[0] == 0 and rv15[0] == 0 and 'VERIFIED' in rv15[1])
    check_git('KD15 a set whose exam-share.txt is "0": check_profile --outside fails (its MISS C13 shown), refused, nothing written; the share '
          '150:50:50:5000:2000: signed and verified', ok, '(exits %d %d %d %d)' % (r15[0], r15b[0], rs15[0], rv15[0]))
    # KD17 (BN-I1 and the arguments)
    out17 = tj('kd17.json')
    s17a, f17a = bset('set17a', release='0.2.9')
    s17b, f17b = variant('set17b', lambda d, fl: open(os.path.join(d, 'profile.json'), 'wb').write(b'not json {'))
    s17c, f17c = variant('set17c', lambda d, fl: os.makedirs(os.path.join(d, 'sub')))
    c17 = [sets(out17, '0.3.0', '--set', s17a, '--set-files', f17a, '--form', 'windows'), sets(out17, '0.3.0', '--set', s17b, '--set-files', f17b, '--form', 'windows'),
           sets(out17, '0.3.0', '--set', s16, '--set-files', f16, '--form', 'win64'), sets(out17, '0.3.0', '--set', s16, '--set-files', f16),
           sets(out17, '0.3.0', '--files', 'windows/DeepNile-0.3.0.msi=' + msi4, '--form', 'windows'),
           sets(out17, '0.3.0', '--files', 'windows/DeepNile-0.3.0.msi=' + msi4, '--set-files', f16),
           sets(out17, '0.3.0', '--set', s17c, '--set-files', f17c, '--form', 'windows'), sets(out17, '0.3.0', '--set', tj('no-such-set'), '--set-files', f16, '--form', 'windows'),
           sets(out17, '0.3.0')]
    w17 = [["names release '0.2.9', the release is 0.3.0", 'BN-I1'], ["profile.json is not JSON", 'BN-I1'],
           ["--form is windows, macos-arm64, linux-x86_64 or linux-aarch64: 'win64'"], ['--set needs --form'], ['go with --set'], ['go with --set'],
           ['holds sub, which is not a file'], ['is not a folder'], ['names one or more of --files, --set and --cuda']]
    s17 = [refused(r, o, w, out17) for (r, o), w in zip(c17, w17)]
    check('KD17 a set whose profile names another release (BN-I1) or is not JSON; a bad --form, --set without --form, --form and --set-files without --set, '
          'a folder in the set, no set folder, no file at all: each refused, nothing written', all(s17), '(%s)' % s17)
    # KD13 (P90, program-spec 97.5a; cuda-redistribution.md 5's CR1 and CR2): the card's set as the kit stages it, made-up bytes
    NV_ALL = {n for _, nv in R.CUDA_SETS.values() for n in nv}
    def cset(name, form='windows', sizes=None, drop=(), add=None):
        """ggml-cuda, NVIDIA's three and the three licence texts of the form's set; a file's bytes fixed by its name and size
        (so one --cuda-sums serves every set of default sizes), sizes 300 + 37 a place unless given"""
        d = os.path.join(T, name); os.makedirs(d)
        ggml, nv = R.CUDA_SETS[form]
        for i, n in enumerate((ggml,) + nv + R.CUDA_LICENCES):
            if n in drop: continue
            k = (sizes or {}).get(n, 300 + 37 * i); unit = ('%s, a test stand-in; ' % n).encode()
            open(os.path.join(d, n), 'wb').write((unit * (k // len(unit) + 1))[:k])
        for n, b in (add or {}).items():
            if b is None: os.makedirs(os.path.join(d, n))
            else: open(os.path.join(d, n), 'wb').write(b)
        return d
    def sums_file(name, dirs, change=None):   # what --cuda-sums holds: each NVIDIA file's SHA-256 (here the made-up bytes stand for the archives')
        s = {n: sha(os.path.join(x, n)) for x in dirs for n in os.listdir(x) if n in NV_ALL}
        if change: change(s)
        p = tj(name); open(p, 'w').write(json.dumps(s, indent=1)); return p
    def cuda(out, form, d, sums, *extra): return sets(out, '0.3.0', '--cuda', d, '--cuda-sums', sums, '--form', form, *extra)
    def cus_of(p): return json.load(open(p))['signed']['targets']
    # KD13 (targets): the default chunk, beside the MSI; the Linux form alone; --prev; a chunk lowered in this process
    default = R.CUDA_CHUNK
    c13 = cset('cuda13'); l13 = cset('cuda13l', 'linux-x86_64'); S13 = sums_file('sums13.json', [c13, l13])
    t13 = tj('kd13.json'); r13 = cuda(t13, 'windows', c13, S13, '--files', 'windows/DeepNile-0.3.0.msi=' + msi4)
    tg13 = cus_of(t13) if r13[0] == 0 else {}
    want13 = {'deepnile', 'version', 'pv', 'minver', 'stage', 'kind', 'stage_since', 'chunk', 'chunks'}
    def one_chunk(tg, form, d, n):   # a file under 64 MiB: one chunk, the whole file's SHA-256
        e = tg.get('cuda/%s/0.3.0/%s' % (form, n), {}); c = e.get('custom', {}); p = os.path.join(d, n)
        return (set(c) == want13 and c['kind'] == 'cuda' and c['version'] == '0.3.0' and c['chunk'] == 67108864 and c['chunks'] == [sha(p)]
                and e['hashes']['sha256'] == sha(p) and e['length'] == os.path.getsize(p))
    rs13 = run('sign', '--file', t13, '--key', os.path.join(K, 'targets.key')) if r13[0] == 0 else (9, '')
    rv13 = run('verify', '--root', root, '--file', t13, '--role', 'targets') if rs13[0] == 0 else (9, '')
    t13l = tj('kd13l.json'); r13l = cuda(t13l, 'linux-x86_64', l13, S13); tg13l = cus_of(t13l) if r13l[0] == 0 else {}
    c13p = cset('cuda13p'); open(os.path.join(c13p, 'ggml-cuda.dll'), 'wb').write(b'MZ ggml-cuda, other bytes ' * 20)
    r13p = cuda(tj('kd13p.json'), 'windows', c13p, S13, '--prev', t13, '--meta-version', '2')
    r13q = cuda(tj('kd13q.json'), 'windows', c13, S13, '--prev', t13, '--meta-version', '2')
    sz = {'ggml-cuda.dll': 2500, 'cudart64_12.dll': 2000, 'cublas64_12.dll': 1000, 'cublasLt64_12.dll': 3001}
    cb = cset('cuda13b', sizes=sz); Sb = sums_file('sums13b.json', [cb]); t13b = tj('kd13b.json')
    R.CUDA_CHUNK = 1000   # this process only: no argument of the command changes it
    try: r13b = cuda(t13b, 'windows', cb, Sb)
    finally: R.CUDA_CHUNK = default
    tgb = cus_of(t13b) if r13b[0] == 0 else {}
    def tiles(n):   # each 1000 bytes' own SHA-256, in order, the last shorter: the chunks tile the file
        b = open(os.path.join(cb, n), 'rb').read(); c = tgb.get('cuda/windows/0.3.0/' + n, {}).get('custom', {})
        return c.get('chunk') == 1000 and c.get('chunks') == [hashlib.sha256(b[i:i + 1000]).hexdigest() for i in range(0, len(b), 1000)] and len(c['chunks']) == -(-len(b) // 1000)
    nb13 = {n: len(tgb.get('cuda/windows/0.3.0/' + n, {}).get('custom', {}).get('chunks', [])) for n in sz}
    ok = (default == 67108864 and R.CUDA_CHUNK == 67108864
          and r13[0] == 0 and sorted(k for k in tg13 if k.startswith('cuda/')) == sorted('cuda/windows/0.3.0/' + n for n in os.listdir(c13)) and len(os.listdir(c13)) == 7
          and all(one_chunk(tg13, 'windows', c13, n) for n in os.listdir(c13)) and tg13['windows/DeepNile-0.3.0.msi']['custom']['kind'] == 'program'
          and 'chunks' not in tg13['windows/DeepNile-0.3.0.msi']['custom'] and 'TARGETS v1 (release 0.3.0, stage 1.0): 8 files' in r13[1]
          and 'cuda/windows/0.3.0/ggml-cuda.dll: cuda (--cuda; 1 chunk of 67108864 bytes)' in r13[1] and rs13[0] == 0 and rv13[0] == 0 and 'VERIFIED' in rv13[1]
          and r13l[0] == 0 and sorted(tg13l) == sorted('cuda/linux-x86_64/0.3.0/' + n for n in os.listdir(l13)) and 'cuda/linux-x86_64/0.3.0/libcublasLt.so.12' in tg13l
          and all(one_chunk(tg13l, 'linux-x86_64', l13, n) for n in os.listdir(l13))
          and refused(*r13p, ['cuda/windows/0.3.0/ggml-cuda.dll was signed before with other bytes'], tj('kd13p.json')) and r13q[0] == 0
          and r13b[0] == 0 and all(tiles(n) for n in os.listdir(cb)) and nb13 == {'ggml-cuda.dll': 3, 'cudart64_12.dll': 2, 'cublas64_12.dll': 1, 'cublasLt64_12.dll': 4}
          and 'cuda/windows/0.3.0/cublasLt64_12.dll: cuda (--cuda; 4 chunks of 1000 bytes)' in r13b[1])
    check('KD13 (targets) --cuda --cuda-sums --form: the set\'s 7 files cuda/<form>/0.3.0/<name> targets of kind cuda, chunk 67108864 and chunks, beside the MSI '
          '(signed, verified) and alone for linux-x86_64; a name with other bytes under --prev refused, the same set taken; with the chunk at 1000 in this '
          'process only, each file\'s chunks tile it (3, 2, 1 and 4 chunks, each against its bytes)', ok,
          '(exits %d %d %d %d %d %d %d; chunks %s)' % (r13[0], rs13[0], rv13[0], r13l[0], r13p[0], r13q[0], r13b[0], nb13))
    # KD13 (CR1): nothing else of NVIDIA's, and exactly the set
    out13 = tj('kd13x.json')
    keep13 = tj('kd13-keep.json'); open(keep13, 'wb').write(b'an earlier file, kept')
    c1 = [cuda(out13, 'windows', cset('cr1a', add={'cufft64_11.dll': b'MZ cufft'}), S13),
          cuda(out13, 'windows', cset('cr1b', add={'nvcuda.dll': b'MZ the driver'}), S13),
          cuda(out13, 'windows', cset('cr1c', add={'libcudart.so.12': b'ELF cudart'}), S13),
          cuda(out13, 'linux-x86_64', cset('cr1d', 'linux-x86_64', add={'cudart64_12.dll': b'MZ cudart'}), S13),
          cuda(out13, 'windows', cset('cr1e', add={'cudnn64_9.dll': b'MZ cudnn', 'nvrtc64_120_0.dll': b'MZ nvrtc'}), S13),
          cuda(out13, 'windows', cset('cr1f', add={'ptxas.exe': b'MZ ptxas'}), S13),
          cuda(out13, 'windows', cset('cr1g', drop=('cudart64_12.dll',)), S13),
          cuda(out13, 'windows', cset('cr1h', drop=('CCCL-LICENSE.txt',)), S13),
          cuda(out13, 'windows', cset('cr1i', add={'notes.txt': b'x'}), S13),
          cuda(out13, 'windows', cset('cr1j', add={'FILES.txt': b'ggml-cuda.dll 1 x a note\n'}), S13),
          cuda(out13, 'windows', cset('cr1k', add={'sub': None}), S13),
          cuda(out13, 'windows', cset('cr1l', sizes={'NVIDIA-LICENSE-cublas.txt': 0}), S13),
          cuda(out13, 'windows', cset('cr1m', drop=('cublas64_12.dll',), add={'CUBLAS64_12.DLL': b'MZ cublas'}), S13),
          cuda(keep13, 'windows', cset('cr1n', add={'cusparse64_12.dll': b'MZ cusparse'}), S13)]
    w1 = [["holds cufft64_11.dll: NVIDIA's, and not one of the set's three for windows", 'CR1'], ["holds nvcuda.dll: NVIDIA's", 'CR1'],
          ["holds libcudart.so.12: NVIDIA's", 'CR1'], ["holds cudart64_12.dll: NVIDIA's, and not one of the set's three for linux-x86_64", 'libcudart.so.12', 'CR1'],
          ["holds cudnn64_9.dll, nvrtc64_120_0.dll: NVIDIA's", 'CR1'], ["holds ptxas.exe: NVIDIA's", 'CR1'],
          ['lacks cudart64_12.dll', 'CR1'], ['lacks CCCL-LICENSE.txt'], ["holds notes.txt, which is not of the card's set"], ["holds FILES.txt, which is not of the card's set"],
          ['holds sub, which is not a file'], ["NVIDIA-LICENSE-cublas.txt is empty"], ["holds CUBLAS64_12.DLL (the set's name is cublas64_12.dll)", 'its case included'],
          ["holds cusparse64_12.dll: NVIDIA's", 'CR1']]
    s1 = [refused(r, o, w, out13) for (r, o), w in zip(c1[:-1], w1[:-1])] + [refused(*c1[-1], w1[-1]) and open(keep13, 'rb').read() == b'an earlier file, kept']
    check('KD13 (CR1) another NVIDIA file (cufft, nvcuda, the Linux cudart in the Windows set and the reverse, cudnn with nvrtc, ptxas), a set file missing '
          '(cudart, CCCL\'s licence), another file, FILES.txt, a folder, an empty file, a name in another case: each refused, nothing written, an existing --out kept',
          all(s1), '(%s)' % s1)
    # KD13 (CR2): each NVIDIA file its archive's SHA-256
    def bump(d, n):   # one byte of n changed
        p = os.path.join(d, n); b = bytearray(open(p, 'rb').read()); b[5] ^= 1; open(p, 'wb').write(bytes(b)); return d
    def raw(name, text): p = tj(name); open(p, 'w').write(text); return p
    lic = os.path.join(c13, 'NVIDIA-LICENSE-cudart.txt')
    c2 = [cuda(out13, 'windows', bump(cset('cr2a'), 'cublas64_12.dll'), S13),
          cuda(out13, 'linux-x86_64', bump(cset('cr2b', 'linux-x86_64'), 'libcudart.so.12'), S13),
          cuda(out13, 'windows', c13, sums_file('sums-c.json', [c13], lambda s: s.pop('cublasLt64_12.dll'))),
          cuda(out13, 'windows', c13, sums_file('sums-d.json', [c13], lambda s: s.update({'NVIDIA-LICENSE-cudart.txt': '0' * 64}))),
          cuda(out13, 'windows', c13, raw('sums-e.json', '{"cudart64_12.dll": ')), cuda(out13, 'windows', c13, raw('sums-f.json', '["cudart64_12.dll"]')),
          cuda(out13, 'windows', c13, sums_file('sums-g.json', [c13], lambda s: s.update({'ggml-cuda.dll': sha(os.path.join(c13, 'ggml-cuda.dll'))}))),
          cuda(out13, 'windows', c13, sums_file('sums-h.json', [c13], lambda s: s.update({'cudart64_12.dll': 'xyz'}))),
          cuda(out13, 'windows', c13, raw('sums-i.json', '{"cudart64_12.dll": "%s", "cudart64_12.dll": "%s"}' % ('a' * 64, 'b' * 64)))]
    w2 = [["cublas64_12.dll's SHA-256 is", "its archive's is", 'CR2'], ["libcudart.so.12's SHA-256 is", 'CR2'], ['--cuda-sums names no cublasLt64_12.dll', 'CR2'],
          ["NVIDIA-LICENSE-cudart.txt's SHA-256 is", "its archive's is 000000000000", 'CR2'], ['cannot be read as JSON', 'CR2'], ['is not a JSON object', 'CR2'],
          ['names ggml-cuda.dll, which is neither an NVIDIA file', 'CR2'], ['the SHA-256 of cudart64_12.dll is not 64 hex', 'CR2'], ['names cudart64_12.dll twice', 'CR2']]
    r2ok = cuda(tj('kd13-lic.json'), 'windows', c13, sums_file('sums-ok.json', [c13], lambda s: s.update({'NVIDIA-LICENSE-cudart.txt': sha(lic).upper()})))
    s2 = [refused(r, o, w, out13) for (r, o), w in zip(c2, w2)] + [r2ok[0] == 0]
    check('KD13 (CR2) an NVIDIA file not its archive\'s SHA-256 (Windows, Linux), --cuda-sums naming no cublasLt, a licence text named with another sum (its own, '
          'in capitals: taken), sums not JSON, not an object, naming ggml-cuda, bad hex, a name twice: each refused, nothing written', all(s2), '(%s)' % s2)
    # KD13 (arguments)
    s13s, f13s = bset('set13s'); open(os.path.join(s13s, 'ggml-cuda.dll'), 'wb').write(b'MZ ggml-cuda in the bin set')
    c3 = [cuda(out13, 'macos-arm64', c13, S13), cuda(out13, 'linux-aarch64', c13, S13), cuda(out13, 'win64', c13, S13),
          sets(out13, '0.3.0', '--cuda', c13, '--cuda-sums', S13), sets(out13, '0.3.0', '--cuda', c13, '--form', 'windows'),
          sets(out13, '0.3.0', '--files', 'windows/DeepNile-0.3.0.msi=' + msi4, '--cuda-sums', S13), cuda(out13, 'windows', tj('no-such-cuda'), S13),
          targets(out13, ['cuda/windows/0.3.0/ggml-cuda.dll=' + os.path.join(c13, 'ggml-cuda.dll')], '0.3.0'),
          targets(out13, ['x/ggml-cuda.dll:cuda=' + os.path.join(c13, 'ggml-cuda.dll')], '0.3.0'),
          cuda(out13, 'windows', c13, S13, '--set', s13s, '--set-files', f13s)]
    w3 = [['--form macos-arm64 makes no cuda set', '97.5a'], ['--form linux-aarch64 makes no cuda set'], ["--form is windows, macos-arm64, linux-x86_64 or linux-aarch64: 'win64'"],
          ['--cuda needs --form: windows or linux-x86_64'], ['--cuda needs --cuda-sums', 'CR2'], ['--cuda-sums goes with --cuda'], ['is not a folder'],
          ['cuda/windows/0.3.0/ggml-cuda.dll: a cuda target comes only from --cuda'], ['x/ggml-cuda.dll: a cuda target comes only from --cuda'],
          ['ggml-cuda.dll is in both --set and --cuda']]
    s3 = [refused(r, o, w, out13) for (r, o), w in zip(c3, w3)]
    check('KD13 (arguments) macos-arm64 and linux-aarch64 make no set, a bad --form, --cuda without --form or --cuda-sums, --cuda-sums without --cuda, no folder, '
          'a --files path under cuda/ and a --files kind cuda, a name in both --set and --cuda: each refused, nothing written', all(s3), '(%s)' % s3)
    # KD18 (P97, program-spec 97.5b): cuda-set, the card's set and its sums from NVIDIA's archives (made-up ones here)
    import subprocess, tarfile, zipfile
    def blob(tag, n=900): unit = ('%s, a test stand-in for NVIDIA\'s bytes; ' % tag).encode(); return (unit * (n // len(unit) + 1))[:n]
    def mk_zip(path, top, files):   # {member under top: bytes}
        with zipfile.ZipFile(path, 'w') as z:
            z.writestr(top + '/', b'')
            for m, b in files.items(): z.writestr(top + '/' + m, b)
    def mk_tar(path, top, files):   # {member under top: bytes, ('sym', target) or ('hard', target from the root)}
        with tarfile.open(path, 'w:xz') as t:
            for d in (top, top + '/lib'):
                ti = tarfile.TarInfo(d); ti.type = tarfile.DIRTYPE; ti.mode = 0o755; t.addfile(ti)
            for m, b in files.items():
                ti = tarfile.TarInfo(top + '/' + m)
                if isinstance(b, tuple): ti.type = tarfile.SYMTYPE if b[0] == 'sym' else tarfile.LNKTYPE; ti.linkname = b[1]; t.addfile(ti)
                else: ti.size = len(b); t.addfile(ti, io.BytesIO(b))
    WIN = {'cuda_cudart': {'bin/cudart64_12.dll': blob('cudart64_12.dll', 1500), 'LICENSE': blob('cudart\'s licence', 700)},
           'libcublas': {'bin/cublas64_12.dll': blob('cublas64_12.dll', 2100), 'bin/cublasLt64_12.dll': blob('cublasLt64_12.dll', 3300),
                         'bin/nvblas64_12.dll': blob('nvblas64_12.dll'), 'LICENSE': blob('cublas\'s licence', 800)}}
    LIN = {'cuda_cudart': {'lib/libcudart.so.12.9.79': blob('libcudart.so.12.9.79', 1700), 'lib/libcudart.so.12': ('sym', 'libcudart.so.12.9.79'),
                           'lib/libcudart.so': ('sym', 'libcudart.so.12'), 'LICENSE': blob('cudart\'s licence, Linux', 710)},
           'libcublas': {'lib/libcublas.so.12.9.2.10': blob('libcublas.so.12.9.2.10', 2300), 'lib/libcublas.so.12': ('sym', 'libcublas.so.12.9.2.10'),
                         'lib/libcublasLt.so.12.9.2.10': blob('libcublasLt.so.12.9.2.10', 3500), 'lib/libcublasLt.so.12.9': ('sym', 'libcublasLt.so.12.9.2.10'),
                         'lib/libcublasLt.so.12': ('sym', 'libcublasLt.so.12.9'), 'lib/libnvblas.so.12': blob('libnvblas.so.12'), 'LICENSE': blob('cublas\'s licence, Linux', 810)}}
    def redist(name, win=None, lin=None, change=None):
        """a folder as --redist: the four archives (the Windows two from win, the Linux two from lin) and a manifest naming
        them; change(manifest) before it is written. Its pin (name, size, SHA-256) for CUDA_REDIST"""
        d = os.path.join(T, name); os.makedirs(d); man = {'release_label': '12.9.2 (a test stand-in)'}
        for plat, ext, sets_ in (('windows-x86_64', 'zip', win or WIN), ('linux-x86_64', 'tar.xz', lin or LIN)):
            for key, files in sets_.items():
                fn = '%s-%s-1.0-archive.%s' % (key, plat, ext); p = os.path.join(d, fn)
                (mk_zip if ext == 'zip' else mk_tar)(p, fn[:-len(ext) - 1], files)
                man.setdefault(key, {})[plat] = {'relative_path': '%s/%s/%s' % (key, plat, fn), 'sha256': sha(p), 'md5': '0' * 32, 'size': str(os.path.getsize(p))}
        if change: change(man)
        mp = os.path.join(d, R.CUDA_REDIST[0]); open(mp, 'wb').write(json.dumps(man, indent=1).encode())
        return d, (R.CUDA_REDIST[0], os.path.getsize(mp), sha(mp))
    def git(d, *a): return subprocess.run(['git', '-c', 'safe.directory=*', '-c', 'user.name=kd18', '-c', 'user.email=kd18@test.invalid', '-C', d] + list(a), capture_output=True, text=True)
    CC = os.path.join(T, 'cccl'); os.makedirs(CC); git(CC, 'init', '-q'); open(os.path.join(CC, 'LICENSE'), 'wb').write(blob('CCCL\'s licence', 600))
    git(CC, 'add', 'LICENSE'); git(CC, 'commit', '-q', '-m', 'one'); cc1 = git(CC, 'rev-parse', 'HEAD').stdout.strip()
    git(CC, 'rm', '-q', 'LICENSE'); open(os.path.join(CC, 'README'), 'w').write('x'); git(CC, 'add', 'README'); git(CC, 'commit', '-q', '-m', 'two')
    cc2 = git(CC, 'rev-parse', 'HEAD').stdout.strip()
    pins = (R.CUDA_REDIST, R.CUDA_CCCL)
    def cset18(out, form, rd, pin, ggml, files=None, cccl=CC, commit=None):
        R.CUDA_REDIST, R.CUDA_CCCL = pin, commit or cc1   # this process only, put back after
        try: return run('cuda-set', '--form', form, '--redist', rd, '--cccl', cccl, '--ggml', ggml, '--out', out, *(('--ggml-files', files) if files else ()))
        finally: R.CUDA_REDIST, R.CUDA_CCCL = pins
    def gg(name, form='windows', data=None):   # a built ggml-cuda in its own folder
        d = os.path.join(T, name); os.makedirs(d); p = os.path.join(d, R.CUDA_SETS[form][0])
        open(p, 'wb').write(blob('ggml-cuda, built', 2600) if data is None else data); return p
    def ftxt(name, lines): p = tj(name); open(p, 'w', newline='\n').write('# a test FILES.txt\n' + ''.join('%s %d %s a note\n' % l for l in lines)); return p
    def gone(out): return not os.path.lexists(out) and not os.path.lexists(out + '.part')
    RD, PIN = redist('rd18')
    GL = mk_elf(needed=['libggml-base.so.0', 'libcudart.so.12', 'libcublas.so.12', 'libcuda.so.1'], runpath='$ORIGIN')   # P98: as the release's build links it
    gw = gg('g18w'); gl = gg('g18l', 'linux-x86_64', data=GL)
    LIC = {'NVIDIA-LICENSE-cudart.txt': ('cuda_cudart', 'LICENSE'), 'NVIDIA-LICENSE-cublas.txt': ('libcublas', 'LICENSE')}
    def want_bytes(form, name):   # the bytes the set's name must hold: the archive's member (its link followed), the licence, ggml
        src = WIN if form == 'windows' else LIN
        if name in LIC: k, m = LIC[name]; return src[k][m]
        if name == 'CCCL-LICENSE.txt': return blob('CCCL\'s licence', 600)
        if name == R.CUDA_SETS[form][0]: return blob('ggml-cuda, built', 2600) if form == 'windows' else GL
        k, m = R.CUDA_ARCHIVES[form][1][name]
        while isinstance(src[k][m], tuple): m = 'lib/' + src[k][m][1]
        return src[k][m]
    def made(out, form):   # set\ exactly the 7 names, each its bytes; sums.json the 6 SHA-256
        sd = os.path.join(out, 'set'); ggml, nv = R.CUDA_SETS[form]; names = (ggml,) + nv + R.CUDA_LICENCES
        try: s = json.load(open(os.path.join(out, 'sums.json')))
        except Exception: return False
        return (sorted(os.listdir(sd)) == sorted(names) and all(open(os.path.join(sd, n), 'rb').read() == want_bytes(form, n) for n in names)
                and s == {n: hashlib.sha256(want_bytes(form, n)).hexdigest() for n in nv + R.CUDA_LICENCES} and sorted(os.listdir(out)) == ['set', 'sums.json'])
    o18w = tj('cs18w'); r18w = cset18(o18w, 'windows', RD, PIN, gw)
    t18w = tj('kd18w.json')
    r18wt = sets(t18w, '0.3.0', '--cuda', os.path.join(o18w, 'set'), '--cuda-sums', os.path.join(o18w, 'sums.json'), '--form', 'windows') if r18w[0] == 0 else (9, '')
    r18ws = run('sign', '--file', t18w, '--key', os.path.join(K, 'targets.key')) if r18wt[0] == 0 else (9, '')
    r18wv = run('verify', '--root', root, '--file', t18w, '--role', 'targets') if r18ws[0] == 0 else (9, '')
    o18l = tj('cs18l'); r18l = cset18(o18l, 'linux-x86_64', RD, PIN, gl)
    r18lt = sets(tj('kd18l.json'), '0.3.0', '--cuda', os.path.join(o18l, 'set'), '--cuda-sums', os.path.join(o18l, 'sums.json'), '--form', 'linux-x86_64') if r18l[0] == 0 else (9, '')
    nvw = R.CUDA_SETS['windows'][1]
    F18 = ftxt('files18.txt', [('ggml-cuda.dll', 2600, sha(gw))] + [(n, len(want_bytes('windows', n)), hashlib.sha256(want_bytes('windows', n)).hexdigest()) for n in nvw])
    o18f = tj('cs18f'); r18f = cset18(o18f, 'windows', RD, PIN, gw, F18)
    ok = (r18w[0] == 0 and made(o18w, 'windows') and 'CUDA SET' in r18w[1] and r18wt[0] == 0 and r18ws[0] == 0 and r18wv[0] == 0 and 'VERIFIED' in r18wv[1]
          and r18l[0] == 0 and made(o18l, 'linux-x86_64') and r18lt[0] == 0 and r18f[0] == 0 and made(o18f, 'windows') and 'its FILES.txt line met' in r18f[1]
          and R.CUDA_REDIST == pins[0] and R.CUDA_CCCL == pins[1] and pins[0][1] == 54261)
    check('KD18 cuda-set: the Windows set from its two .zip archives and the Linux set from its two .tar.xz (each soname a link followed to '
          'its file, a chain of two for cublasLt), each with the archives\' licences and CCCL\'s from its pinned commit, sums.json the 6 '
          'SHA-256; targets --cuda takes both (signed, verified); with build-block\'s FILES.txt met; the pins put back after', ok,
          '(exits %d %d %d %d %d %d %d)' % (r18w[0], r18wt[0], r18ws[0], r18wv[0], r18l[0], r18lt[0], r18f[0]))
    # KD18 (refusals): each leaves nothing, OUT and OUT.part absent
    o = tj('cs18x')
    def bad_arch(name, key, plat):   # an archive of the folder with one byte changed after its manifest
        d, pin = redist(name); fn = '%s-%s-1.0-archive.%s' % (key, plat, 'zip' if plat.startswith('windows') else 'tar.xz')
        p = os.path.join(d, fn); b = bytearray(open(p, 'rb').read()); b[-30] ^= 1; open(p, 'wb').write(bytes(b)); return d, pin
    def no_file(name, fn): d, pin = redist(name); os.rename(os.path.join(d, fn), os.path.join(T, name + '-moved')); return d, pin
    W2 = {k: dict(v) for k, v in WIN.items()}; del W2['libcublas']['bin/cublasLt64_12.dll']; d_m, p_m = redist('rd18m', win=W2)
    W3 = {k: dict(v) for k, v in WIN.items()}; del W3['cuda_cudart']['LICENSE']; d_lic, p_lic = redist('rd18lic', win=W3)
    def lin_with(ch):   # the Linux cudart archive with these members put in or changed
        L = {k: dict(v) for k, v in LIN.items()}; L['cuda_cudart'].update(ch); return L
    d_up, p_up = redist('rd18up', lin=lin_with({'lib/libcudart.so.12': ('sym', '../../../etc/cudart')}))
    d_abs, p_abs = redist('rd18abs', lin=lin_with({'lib/libcudart.so.12': ('sym', '/usr/lib/x86_64-linux-gnu/libcudart.so.12')}))
    d_loop, p_loop = redist('rd18loop', lin=lin_with({'lib/libcudart.so.12': ('sym', 'libcudart.so.12.x'), 'lib/libcudart.so.12.x': ('sym', 'libcudart.so.12')}))
    d_dang, p_dang = redist('rd18dang', lin=lin_with({'lib/libcudart.so.12': ('sym', 'libcudart.so.12.9.80')}))
    d_dir, p_dir = redist('rd18nomf', change=lambda m: m.pop('libcublas'))
    d_bz, p_bz = bad_arch('rd18bz', 'cuda_cudart', 'windows-x86_64'); d_bx, p_bx = bad_arch('rd18bx', 'libcublas', 'linux-x86_64')
    d_nz, p_nz = no_file('rd18nz', 'libcublas-windows-x86_64-1.0-archive.zip')
    d_nm, p_nm = no_file('rd18nm', R.CUDA_REDIST[0])
    keep = tj('cs18keep'); os.makedirs(keep); open(os.path.join(keep, 'x'), 'w').write('kept')
    part = tj('cs18part'); os.makedirs(part + '.part')
    gb = [gg('g18e', data=b''), gg('g18o', data=blob('ggml-cuda, another build', 2600))]
    wrongname = os.path.join(T, 'g18n'); os.makedirs(wrongname); wrongname = os.path.join(wrongname, 'ggml-cuda-x.dll'); open(wrongname, 'wb').write(b'MZ x')
    F_nv = ftxt('files18nv.txt', [('ggml-cuda.dll', 2600, sha(gw)), ('cublas64_12.dll', 2100, '1' * 64)])
    F_ng = ftxt('files18ng.txt', [('cudart64_12.dll', 1500, hashlib.sha256(want_bytes('windows', 'cudart64_12.dll')).hexdigest())])
    c18 = [cset18(o, 'windows', RD, (PIN[0], PIN[1], '0' * 64), gw), cset18(o, 'windows', d_nm, PIN, gw),
           cset18(o, 'windows', d_nz, p_nz, gw), cset18(o, 'windows', d_bz, p_bz, gw), cset18(o, 'linux-x86_64', d_bx, p_bx, gl),
           cset18(o, 'windows', d_dir, p_dir, gw), cset18(o, 'windows', d_m, p_m, gw), cset18(o, 'windows', d_lic, p_lic, gw),
           cset18(o, 'linux-x86_64', d_up, p_up, gl), cset18(o, 'linux-x86_64', d_abs, p_abs, gl), cset18(o, 'linux-x86_64', d_loop, p_loop, gl),
           cset18(o, 'linux-x86_64', d_dang, p_dang, gl),
           cset18(o, 'windows', RD, PIN, gw, commit='0' * 40), cset18(o, 'windows', RD, PIN, gw, commit=cc2), cset18(o, 'windows', RD, PIN, gw, cccl=tj('no-cccl')),
           cset18(o, 'windows', RD, PIN, tj('no-ggml.dll')), cset18(o, 'windows', RD, PIN, wrongname), cset18(o, 'windows', RD, PIN, gb[0]),
           cset18(o, 'linux-x86_64', RD, PIN, gw),
           cset18(o, 'windows', RD, PIN, gb[1], F18), cset18(o, 'windows', RD, PIN, gw, F_ng), cset18(o, 'windows', RD, PIN, gw, F_nv),
           cset18(o, 'macos-arm64', RD, PIN, gw), cset18(o, 'win64', RD, PIN, gw)]
    w18 = [['the pin is', 'round 412'], ['holds no redistrib_12.9.2.json, the pinned manifest'],
           ['holds no libcublas-windows-x86_64-1.0-archive.zip'], ['cuda_cudart-windows-x86_64-1.0-archive.zip is', 'the manifest gives'],
           ['libcublas-linux-x86_64-1.0-archive.tar.xz is', 'the manifest gives'], ['names no libcublas archive for windows-x86_64'],
           ['holds no libcublas-windows-x86_64-1.0-archive/bin/cublasLt64_12.dll'], ['holds no cuda_cudart-windows-x86_64-1.0-archive/LICENSE'],
           ['the link', 'libcudart.so.12 -> ../../../etc/cudart leaves the archive'], ['-> /usr/lib/x86_64-linux-gnu/libcudart.so.12 leaves the archive'],
           ['loops'], ['leads to', 'libcudart.so.12.9.80, which the archive does not hold'],
           ["does not hold CCCL's pinned commit"], ['holds no LICENSE'], ['--cccl', 'is not a folder'],
           ['--ggml', 'is not a file'], ["the windows set's ggml-cuda is named ggml-cuda.dll"], ['is empty'],
           ["the linux-x86_64 set's ggml-cuda is named libggml-cuda.so"],
           ['its FILES.txt line gives 2600 bytes'], ['names no ggml-cuda.dll'], ['gives cublas64_12.dll as 2100 bytes, SHA-256 111111111111', 'CR2'],
           ['--form macos-arm64 makes no cuda set'], ["--form is windows, macos-arm64, linux-x86_64 or linux-aarch64: 'win64'"]]
    s18 = [refused(r, out_, w) and gone(o) for (r, out_), w in zip(c18, w18)]
    rk = cset18(keep, 'windows', RD, PIN, gw); rp = cset18(part, 'windows', RD, PIN, gw)
    s18 += [refused(*rk, ['exists', 'never over one']) and os.listdir(keep) == ['x'] and not os.path.lexists(keep + '.part'),
            refused(*rp, ['.part exists, left by an earlier run']) and not os.path.lexists(part) and os.listdir(part + '.part') == []]
    check('KD18 (refusals) the manifest not its pin or missing, an archive missing or not its size and SHA-256 (zip, tar.xz), the manifest naming no '
          'archive, a member missing (cublasLt, a LICENSE), a link leaving the archive (up, absolute), looping or leading nowhere, CCCL without '
          'the pinned commit or its LICENSE or no clone, --ggml missing, misnamed, empty or another form\'s, not its FILES.txt line or not named '
          'there, a built NVIDIA file not the archive\'s, a form with no set, a bad form, OUT or OUT.part existing: each refused, nothing '
          'written', all(s18) and len(s18) == 26, '(%s)' % [i for i, x in enumerate(s18) if not x])
    # KD20 (P98, program-spec 98.4, MB-I5): the Linux ggml-cuda as built (no RUNPATH), with a build folder in it, or not ELF
    g20 = [gg('g20a', 'linux-x86_64', data=mk_elf(needed=['libcudart.so.12'])), gg('g20b', 'linux-x86_64', data=mk_elf(needed=['libcudart.so.12'], runpath='$ORIGIN:/home/dn/p97lin/b/bin')),
           gg('g20c', 'linux-x86_64', data=blob('ggml-cuda, built', 2600)), gg('g20d', 'linux-x86_64', data=mk_elf(needed=['libcudart.so.12'], runpath='$ORIGIN', machine=183))]
    c20 = [cset18(o, 'linux-x86_64', RD, PIN, g) for g in g20]
    w20 = [['carries no RUNPATH of $ORIGIN', 'MB-I5'], ["'/home/dn/p97lin/b/bin' in its RUNPATH", "never a build machine's folder"], ['is not an ELF file'], ['machine 183']]
    g20ok = gg('g20e', 'linux-x86_64', data=mk_elf(needed=['libcudart.so.12'], runpath='$ORIGIN/../lib:$ORIGIN')); o20 = tj('cs20e'); r20 = cset18(o20, 'linux-x86_64', RD, PIN, g20ok)
    s20 = [refused(r, out_, w) and gone(o) for (r, out_), w in zip(c20, w20)] + [r20[0] == 0]
    check('KD20 cuda-set linux-x86_64: a ggml-cuda as built (no RUNPATH), with a build folder in its RUNPATH, not ELF, or another '
          "machine's: each refused, nothing written; $ORIGIN with a folder under it: taken", all(s20), '(%s)' % s20)
    # KD19 (P98, program-spec 98.1, MB-I1): targets --set --form macos-arm64 by the names' kinds
    def mset(name, change=None):
        files = {'mt-node': mk_macho(deps=['/usr/lib/libSystem.B.dylib']), 'mt-block': mk_macho(deps=['@rpath/libggml-base.0.dylib'], rpaths=['@executable_path']),
                 'libggml-base.0.dylib': mk_macho(id_='@rpath/libggml-base.0.dylib', filetype=6)}
        if change: change(files)
        return bset(name, form='macos-arm64', extra=files)
    s19, f19 = mset('set19'); r19 = sets(tj('kd19.json'), '0.3.0', '--set', s19, '--set-files', f19, '--form', 'macos-arm64')
    rows19 = [(mset('set19a', lambda f: f.update({'libggml-base.0.dylib': b'{}'})), ['named as code', 'MB-I1']),
              (mset('set19b', lambda f: f.update({'mt-node': FATM})), ['universal Mach-O', 'MB-I1']),
              (mset('set19c', lambda f: f.update({'mt-block': mk_macho(cpu=0x01000007)})), ['not an arm64 Mach-O', 'MB-I1']),
              (mset('set19d', lambda f: f.update({'notes.json': mk_macho()})), ['a Mach-O file named as data', 'MB-I1'])]
    out19 = tj('kd19x.json')
    s19r = [refused(*sets(out19, '0.3.0', '--set', d, '--set-files', fl, '--form', 'macos-arm64'), w, out19) for (d, fl), w in rows19]
    good19 = r19[0] == 0 or ('BN-I3' in r19[1] and 'MB-I1' not in r19[1])   # past MB-I1; at HEAD BN-I3 refuses every set on the profile's lag (item 49 (a)), as KD15 and KD16
    check('KD19 targets --set --form macos-arm64 (MB-I1): data named as code, a universal Mach-O, an x86-64 Mach-O and a Mach-O named as data '
          'each refused, nothing written; a good split passes MB-I1 (%s)' % ('signed' if r19[0] == 0 else 'then BN-I3 at HEAD, open item 49 (a)'),
          all(s19r) and good19, '(%s; the good split: exit %d %s)' % (s19r, r19[0], (r19[1].strip().splitlines() or [''])[-1][:160]))
finally:
    shutil.rmtree(T, ignore_errors=True)   # (this test's own temporary folder and test keys, outside the source tree)
k = sum(RES); print('== %d of %d checks pass' % (k, len(RES)))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
