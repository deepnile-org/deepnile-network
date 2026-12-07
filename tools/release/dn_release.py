# DeepNile's release tool (docs\update-trust-spec.md 3b-3d and 4c; plan 05's 05.9 and 05.10): TUF 1.0 metadata made and
# signed with python-tuf's Metadata API (decision 110: tools\release\.venv holds python-tuf 7.0.1 and securesystemslib 1.6.0).
# The founder runs the key ceremony and every signing with the real keys (decision 86): Claude never holds a key.
#   tools\release\.venv\Scripts\python.exe tools\release\dn_release.py <command> ...
#     keygen   --out DIR --name NAME              an Ed25519 key: NAME.key (the private half, PEM, encrypted by the
#                                                 passphrase in DN_RELEASE_PASS or typed) and NAME.pub.json; refused when
#                                                 DIR is inside the source tree (UT-I6)
#     root-new --root P1,P2,P3 --targets P --snapshot P --timestamp P --out root.json [--version N] [--days 365]
#              [--consistent]                     root.json, unsigned: root 2 of 3, every other role 1 key; --consistent:
#                                                 N.snapshot.json, N.targets.json and hashed target names (3c2)
#     root-rotate --old root.json --drop KEYID --add P.pub.json --out root.json   the next root without a lost root key
#     halt     --old root.json --version V --out root.json                         the next root, V halted (4c, U-R7)
#     targets  --files PATH[:KIND]=LOCAL,... --version V --pv N --stage 0.01|0.10|1.0 --out targets.json [--meta-version N]
#              [--minver HEX] [--kind program|model-manifest|model-part|bin|cuda] [--days 30]   targets.json, unsigned, DeepNile's fields
#              [--set DIR --set-files FILE --form F]   program-spec 97.1 (round P89): every file of DIR, the folder
#                                     that will be {bin}, a target bin/F/V/<its name> of kind bin (F: windows, macos-arm64,
#                                     linux-x86_64 or linux-aarch64); with --files or alone. DIR holds exactly profile.json,
#                                     the binaries its children name for F's system and every name of FILE, the set's own
#                                     FILES.txt (name, size, SHA-256, a note; # lines skipped), which names the mt-block
#                                     binary and exam-share.txt, beacon.json and decoy-seed.txt, each file its line's
#                                     bytes (BN-I2); the profile's release is V (BN-I1); check_profile.py --outside passes
#                                     on DIR (BN-I3). bin targets come only from --set: a --files path under bin/ is refused.
#                                     F macos-arm64 (program-spec 98.1, MB-I1): a name with no '.' or ending in .dylib is
#                                     code and must be a thin arm64 Mach-O; any other name must not be a Mach-O file
#              [--cuda DIR --cuda-sums FILE --form F]   program-spec 97.1 and 97.5a (round P90): every file of DIR, the card's
#                                     set, a target cuda/F/V/<its name> of kind cuda, with custom.chunk 67108864 (64 MiB) and
#                                     custom.chunks (each chunk's SHA-256, lowercase hex, in order; the last may be shorter;
#                                     they tile the length). F is windows or linux-x86_64 (97.5a: macos-arm64 never makes one,
#                                     linux-aarch64 none while the release makes none); with --set (the same F), --files, or
#                                     alone. DIR holds exactly CUDA_SETS[F] (ggml-cuda, cudart, cublas, cublasLt) and the three
#                                     licence texts of cuda-redistribution.md 4, no folder, no empty file; any other NVIDIA
#                                     file is refused (CR1). FILE is a JSON object {"<name>": "<sha256>", ...}: each NVIDIA
#                                     file's SHA-256 as it lies inside NVIDIA's archive. NVIDIA's manifest
#                                     (redistrib_12.9.2.json) gives each archive's size and SHA-256 only, never its files'
#                                     (build-block.ps1 pins those, round 412), so FILE is made from the archives so checked;
#                                     it may name both forms' files, and a licence text (its archive's LICENSE, byte for
#                                     byte). Each of DIR's three NVIDIA files must be named there and equal (CR2), a licence
#                                     text named is checked too. cuda targets come only from --cuda: a --files path under
#                                     cuda/ is refused; a name in both --set and --cuda (one name in {bin}) is refused
#              [--units units.json]   plan 09.1: a template's unit files get kind model-part, unit, lo, hi, unit_layers, model
#              [--prev T1,T2,...]     E.7 (docs\e7-release-kinds.md, program-spec 42.1): the earlier targets.json files; no
#                                     name gets other bytes, no program version is built twice (per form: a .run, a .deb
#                                     and an .rpm of one version are one release, 99.2), the targets version goes up
#              A file's kind: its own (PATH:KIND), else the template's (--units), else its name's form's (42.1:
#              windows/DeepNile[-Test]-<V>.msi, linux/DeepNile-<V>-<arch>.run, linux/deepnile_<V>_amd64.deb,
#              linux/deepnile-<V>-1.x86_64.rpm, macos/DeepNile-<V>-arm64.dmg program, models/...json model-manifest),
#              else --kind (default program).
#              A model manifest is models/<name>.<sha256 of its bytes>.json; an MSI of that form carries --version.
#     cuda-set --form F --redist DIR --cccl DIR --ggml FILE [--ggml-files FILES.txt] --out OUT   program-spec 97.5b (round
#              P97): the card's set and --cuda-sums' file, made from NVIDIA's archives. DIR holds redistrib_12.9.2.json, taken
#              only when it is the pinned file (build-block.ps1's, round 412), and F's cuda_cudart and libcublas archives it
#              names (windows: the .zip; linux-x86_64: the .tar.xz), each its size and SHA-256 before it is opened. Read in
#              place: windows bin/cudart64_12.dll, bin/cublas64_12.dll, bin/cublasLt64_12.dll; linux-x86_64 lib/libcudart.so.12,
#              lib/libcublas.so.12, lib/libcublasLt.so.12, each link followed inside the archive to its file and written under
#              the soname; each archive's LICENSE as NVIDIA-LICENSE-cudart.txt and NVIDIA-LICENSE-cublas.txt; CCCL-LICENSE.txt
#              by git from the pinned commit (v3.4.3) of the clone --cccl. --ggml is the built ggml-cuda (its form's name);
#              with --ggml-files (build-block's FILES.txt) its line is met, and each NVIDIA file it names must be the archive's.
#              OUT (new) gets set\ (the 7 files, for targets --cuda) and sums.json (the 6 SHA-256, for --cuda-sums), written
#              into OUT.part and renamed at the end; a refusal leaves nothing. linux-x86_64 (program-spec 98.4, MB-I5):
#              --ggml is a 64-bit x86-64 ELF whose RUNPATH holds $ORIGIN and nothing outside it (P97: as built it found
#              no libcudart.so.12 beside it)
#     advance  --old targets.json --stage S --out targets.json --means D\means.json,... --prev N-1 [--ratio 1.1]
#              [--hold-h 24] [--override REASON]   the next targets version at stage S, proposed only when N's figures
#                                                 from 05.8's means are at most ratio x N-1's and the hold passed (4c)
#     snapshot --targets targets.json --out snapshot.json [--version N] [--days 7]
#     timestamp --snapshot snapshot.json --out timestamp.json [--version N] [--days 1]
#     sign     --file X.json --key K.key [--append]                             one signature (the passphrase as keygen)
#     verify   --root root.json [--file X.json --role ROLE]                     a role's signatures against the root's keys
#     release-keys --root root.json --out release-keys.txt                      the targets keys, one hex a line (3d)
#     fingerprints --root root.json --keys NAME=P.pub.json,... --out F            3c3 (CK-3, round 571): each key's id, raw public
#                                                 half and roles, and the release keys (MT_RELEASE_KEYS_BUILTIN's value)
#     minver   --key K.key --seq N --min PV --deadline UNIX [--issued UNIX] --out FILE   3c3 (CK-5, round 571): 5b's statement
#                                                 signed by K (the targets key on its stick), as mt-card minver make writes it
#     log-append --log log.json --targets targets.json                          the public log (4d): a leaf, the new head
#     log-proof  --log log.json --from M --out proof.json                       the consistency proof from size M to now
#     log-inclusion --log log.json --targets targets.json --out inclusion.json  the signed targets' inclusion proof (4d)
#     timestamp ... --log log.json                                              the log's head rides in timestamp.json
import argparse, getpass, hashlib, json, os, posixpath, re, shutil, subprocess, sys, tarfile, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'fetch'))
# round 941 (open item G.50 (a)): the kit's ceremony runs this file with python -I, which leaves its own folder off the
# path, so binread.py beside it is put there by name (the kit's files are checked against its SHA256SUMS.txt first)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import merkle   # RFC 9162 (tools\fetch\merkle.py)
import binread  # program-spec 98 (P98): ELF and Mach-O read (tools\release\binread.py)
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.metadata import Metadata, MetaFile, Role, Root, Snapshot, TargetFile, Targets, Timestamp

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
SPEC = '1.0.31'
class Refused(Exception): pass

def passphrase(confirm=False):
    p = os.environ.get('DN_RELEASE_PASS')
    if p is not None: return p.encode()
    p = getpass.getpass('passphrase: ')
    if confirm and getpass.getpass('again: ') != p: raise Refused('the two passphrases differ')
    return p.encode()
def expiry(days): return (datetime.now(timezone.utc) + timedelta(days=days)).replace(microsecond=0)
def inside_repo(path):
    a = os.path.normcase(os.path.abspath(path)); r = os.path.normcase(REPO)
    return a == r or a.startswith(r + os.sep)
def pub(path):
    d = json.load(open(path)); kid = d.pop('keyid')
    return SSlibKey.from_dict(kid, d)
def signer(path):
    priv = serialization.load_pem_private_key(open(path, 'rb').read(), password=passphrase())
    return CryptoSigner(priv, SSlibKey.from_crypto(priv.public_key()))

def keygen(out, name):
    if inside_repo(out): raise Refused('a private key is never written under %s (UT-I6): choose a folder outside it' % REPO)
    os.makedirs(out, exist_ok=True)
    kp, pp = os.path.join(out, name + '.key'), os.path.join(out, name + '.pub.json')
    if os.path.exists(kp) or os.path.exists(pp): raise Refused('%s exists: a key is never written over' % kp)
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(passphrase(True)))
    with open(kp, 'wb') as f: f.write(pem)
    k = SSlibKey.from_crypto(priv.public_key()); d = k.to_dict(); d['keyid'] = k.keyid
    json.dump(d, open(pp, 'w'), indent=1)
    print('KEY %s: keyid %s (the public half in %s; the private half encrypted in %s)' % (name, k.keyid, pp, kp))

def root_new(roots, t, s, ts, out, version=1, days=365, consistent=False):
    r = Root(version=version, spec_version=SPEC, expires=expiry(days), consistent_snapshot=bool(consistent))
    for p in roots: r.add_key(pub(p), Root.type)
    r.add_key(pub(t), Targets.type); r.add_key(pub(s), Snapshot.type); r.add_key(pub(ts), Timestamp.type)
    r.roles[Root.type].threshold = 2
    for role in (Targets.type, Snapshot.type, Timestamp.type): r.roles[role].threshold = 1
    Metadata(r).to_file(out); print('ROOT v%d: %d root keys (2 sign)%s, written unsigned to %s' % (version, len(roots), ', consistent snapshots' if consistent else '', out))

def root_next(old, out, change):
    md = Metadata.from_file(old); r = md.signed
    r.version += 1; r.expires = expiry(365)
    change(r)
    Metadata(r).to_file(out); print('ROOT v%d written unsigned to %s: two root keys of v%d sign it, and two of its own' % (r.version, out, r.version - 1))

# ---- E.7 (docs\e7-release-kinds.md, for program-spec 42.1): a kind for each file, 42.1's names kept, never built twice ----
KINDS = ('program', 'model-manifest', 'model-part', 'bin', 'cuda')   # bin: program-spec 97.1 (round P89), a file of {bin}; cuda: 97.1 and 97.5a (P90), a file of the card's set
MSI_FORM = re.compile(r'^windows/DeepNile(?:-Test)?-(.+)\.msi$')          # 42.1, and section 36's test product
RUN_FORM = re.compile(r'^linux/DeepNile-(.+)-(?:x86_64|aarch64)\.run$')    # program-spec 91.1: Linux's one file (90)
DMG_FORM = re.compile(r'^macos/DeepNile-(.+)-arm64\.dmg$')                  # program-spec 93.1: the Mac's disk image
DEB_FORM = re.compile(r'^linux/deepnile_(.+)_amd64\.deb$')                  # program-spec 99.2: the system package for apt
RPM_FORM = re.compile(r'^linux/deepnile-(.+)-1\.x86_64\.rpm$')             # program-spec 99.2: the system package for dnf
MANIFEST_FORM = re.compile(r'^models/.+\.json$')                          # 42.1: any such name is a model manifest
MANIFEST_NAME = re.compile(r'^models/([A-Za-z0-9][A-Za-z0-9._-]*)\.([0-9a-f]{64})\.json$')
BIN_FORMS = {'windows': 'windows', 'macos-arm64': 'macos', 'linux-x86_64': 'linux', 'linux-aarch64': 'linux'}   # 97.1: os.h's bin_form() -> the profile's system
SET_DATA = ('exam-share.txt', 'beacon.json', 'decoy-seed.txt')   # 97.1: the three data files a set's FILES.txt names
CUDA_CHUNK = 67108864   # 97.5a: every cuda target's custom.chunk, 64 MiB (fetch.h's MAX_CHUNK). No argument changes it; only a test
                        # that imports this file may lower it in its own process (test_kinds.py's KD13), never a release
CUDA_LICENCES = ('NVIDIA-LICENSE-cudart.txt', 'NVIDIA-LICENSE-cublas.txt', 'CCCL-LICENSE.txt')   # cuda-redistribution.md 4, as 97.5a's notices.get reads them
CUDA_SETS = {   # 97.1's cuda kind, per form that makes a set (97.5a): ggml-cuda, then NVIDIA's three (cuda-redistribution.md 2). CUDA 12's
                # names, build-block.ps1's $CudaRt: a new toolkit is a new licence text to read again (its 6), and new names here
    'windows': ('ggml-cuda.dll', ('cudart64_12.dll', 'cublas64_12.dll', 'cublasLt64_12.dll')),
    'linux-x86_64': ('libggml-cuda.so', ('libcudart.so.12', 'libcublas.so.12', 'libcublasLt.so.12'))}   # (the sonames libggml-cuda.so's NEEDED lines name)
NVIDIA_NAME = re.compile(r'^(?:lib)?(?:cu[a-z]*64_|cuda|cudart|cublas|cufft|curand|cusparse|cusolver|cudnn|cupti|cutensor|cufile|cudss|nvidia|nvcuda|nvrtc'
                         r'|nvjitlink|nvjpeg|nvml|nvblas|nvtoolsext|nvtx|nvvm|nvptx|nvfatbin|nvcc|nvlink|nvdisasm|nvprune|npp|nccl)'
                         r'|^(?:ptxas|fatbinary|cicc|bin2c|cuobjdump)(?:\.exe)?$', re.I)   # CR1: a name of NVIDIA's, its libraries' and its toolkit's (either system's)
def form_kind(path):   # the kind 42.1's form of this name fixes, or None
    return ('program' if MSI_FORM.match(path) or RUN_FORM.match(path) or DMG_FORM.match(path) or DEB_FORM.match(path) or RPM_FORM.match(path)
            else 'model-manifest' if MANIFEST_FORM.match(path) else None)
def built_form(path):   # E7-I2's "never built twice" holds per form (99.2): the .deb and the .rpm each their own; the others by their folder, as before
    return 'linux/.deb' if DEB_FORM.match(path) else 'linux/.rpm' if RPM_FORM.match(path) else os.path.dirname(path)
def canonical_version(v):   # MAJOR.MINOR.PATCH, one spelling a version (no leading zero), each part as 05.8's code
    try: rel_code(v)
    except Refused: ok = False
    else: ok = '.'.join(str(int(x)) for x in str(v).split('.')) == v
    if not ok: raise Refused('a release is MAJOR.MINOR.PATCH, each part 0-999 after the first, with no leading zero: %r' % (v,))
def same_version(a, b):
    try: return rel_code(a) == rel_code(b)
    except Refused: return False
def bad_path(p):   # what 42.2's step 6 refuses is never signed
    return (not p or '\\' in p or ':' in p or p.startswith('/') or any(x in ('', '.', '..') for x in p.split('/')))
def parse_files(items, kind, tmpl):
    """[(path, local, kind, where it came from, template fields or None)] from PATH[:KIND]=LOCAL items"""
    if kind not in KINDS: raise Refused('a kind is %s: %r (--kind)' % (', '.join(KINDS[:-1]) + ' or ' + KINDS[-1], kind))
    out, seen = [], set()
    for item in items:
        if '=' not in item: raise Refused('a file is PATH[:KIND]=LOCAL: %r' % (item,))
        left, local = item.split('=', 1)
        path, own = left.split(':', 1) if ':' in left else (left, None)
        if own is not None and own not in KINDS: raise Refused('a kind is %s: %r (%s)' % (', '.join(KINDS[:-1]) + ' or ' + KINDS[-1], own, path))
        if bad_path(path): raise Refused('a target path is relative, with / only (no backslash, no drive, no empty part, no . or ..): %r' % (path,))
        if path in seen: raise Refused('%s is named twice in --files' % path)
        seen.add(path)
        u = tmpl.get(os.path.normcase(os.path.abspath(local)))
        fixed = ([('the template of --units', 'model-part')] if u else []) + ([("its name's form (42.1)", form_kind(path))] if form_kind(path) else [])
        if len(fixed) == 2 and fixed[0][1] != fixed[1][1]:
            raise Refused('%s: %s makes it %s, but %s makes it %s' % (path, fixed[0][0], fixed[0][1], fixed[1][0], fixed[1][1]))
        for src, k in fixed:
            if own and own != k: raise Refused('%s: its own kind is %s, but %s makes it %s' % (path, own, src, k))
        if own: k, why = own, 'its own'
        elif fixed: k, why = fixed[0][1], fixed[0][0]
        else: k, why = kind, '--kind'
        out.append((path, local, k, why, u))
    return out
def files_txt(path, arg='--set-files'):
    """a set's FILES.txt (update-trust-spec 4e; build.ps1 step 4's grammar): {name: (size, sha256)}, every line not empty
    and not starting with # a name, its size, its SHA-256, a note"""
    try: text = open(path, 'rb').read().decode('utf-8')
    except (OSError, UnicodeDecodeError) as x: raise Refused('%s %s cannot be read: %s' % (arg, path, x))
    out, seen = {}, set()
    for line in text.splitlines():
        if not line.strip() or line.startswith('#'): continue
        w = line.split()
        if len(w) < 3 or not re.fullmatch(r'[0-9]+', w[1]) or not re.fullmatch(r'[0-9a-fA-F]{64}', w[2]):
            raise Refused("a FILES.txt line is not 'name size SHA-256': %r" % line)
        if re.search(r'[\\/:]', w[0]) or w[0] in ('.', '..'): raise Refused('FILES.txt names %s, a name with a folder in it' % w[0])
        if w[0].lower() in seen: raise Refused('FILES.txt names %s twice' % w[0])
        seen.add(w[0].lower()); out[w[0]] = (int(w[1]), w[2].lower())
    return out
def set_files(set_dir, files_path, form, version):
    """program-spec 97.1 (round P89): [(bin/<form>/<version>/<name>, local)] for every file of the folder that will be
    {bin}, refused before anything is written unless: the profile names this release (BN-I1); the folder holds exactly
    profile.json, the binaries its children name for the form's system and FILES.txt's names, each FILES.txt file its
    line's size and SHA-256, FILES.txt naming the mt-block binary and the three data files (BN-I2); and check_profile.py
    --outside passes on it (BN-I3)"""
    if form not in BIN_FORMS: raise Refused('--form is %s: %r (program-spec 97.1)' % (', '.join(list(BIN_FORMS)[:-1]) + ' or ' + list(BIN_FORMS)[-1], form))
    if not os.path.isdir(set_dir): raise Refused('--set %s is not a folder' % set_dir)
    if files_path is None: raise Refused("--set needs --set-files, the set's own FILES.txt (program-spec 97.1, BN-I2)")
    listed = files_txt(files_path)
    pj = os.path.join(set_dir, 'profile.json')
    if not os.path.isfile(pj): raise Refused('--set %s holds no profile.json: a bin set is signed with its profile (BN-I1, BN-I2)' % set_dir)
    try:
        doc = json.loads(open(pj, 'rb').read().decode('utf-8'))
        rel = doc.get('release') if isinstance(doc, dict) else None
    except (ValueError, UnicodeDecodeError) as x: raise Refused("--set's profile.json is not JSON (%s): its release cannot be read (BN-I1)" % x)
    if rel != version: raise Refused("--set's profile.json names release %r, the release is %s: a bin set is never signed for another release (BN-I1)" % (rel, version))
    system = BIN_FORMS[form]
    binaries, blocks = set(), set()   # the binaries the children name for this system; mt-block's
    children = doc.get('children')
    for c in children if isinstance(children, list) else []:
        b = c.get('binary', {}).get(system) if isinstance(c, dict) and isinstance(c.get('binary'), dict) else None
        if not isinstance(b, str) or not b:
            raise Refused("--set's profile.json: the child %r names no binary for %s (form %s)" % (c.get('name') if isinstance(c, dict) else c, system, form))
        binaries.add(b)
        if c.get('program') == 'mt-block': blocks.add(b)
    if not binaries: raise Refused("--set's profile.json names no child, so no binary for %s (BN-I2)" % system)
    for need in sorted(blocks) + list(SET_DATA):
        if need not in listed: raise Refused('FILES.txt names no %s: a set\'s list names the mt-block binary and %s (BN-I2)' % (need, ', '.join(SET_DATA)))
    want = {'profile.json'} | binaries | set(listed)
    have = set()
    for name in os.listdir(set_dir):
        if not os.path.isfile(os.path.join(set_dir, name)): raise Refused('--set %s holds %s, which is not a file: a bin target is a file of {bin}, with no folder (97.1)' % (set_dir, name))
        have.add(name)
    if want - have: raise Refused('--set %s lacks %s: a set holds exactly its list (BN-I2)' % (set_dir, ', '.join(sorted(want - have))))
    if have - want: raise Refused('--set %s holds %s, which neither the profile nor FILES.txt names: a set holds exactly its list, FILES.txt itself never in it (BN-I2)'
                                  % (set_dir, ', '.join(sorted(have - want))))
    for name, (size, h) in sorted(listed.items()):
        local = os.path.join(set_dir, name)
        hs = hashlib.sha256()
        with open(local, 'rb') as f:
            for chunk in iter(lambda: f.read(1 << 20), b''): hs.update(chunk)
        got = hs.hexdigest(); n = os.path.getsize(local)
        if n != size or got != h:
            raise Refused('%s is %d bytes, sha256 %s; its FILES.txt line says %d bytes, %s (BN-I2)' % (name, n, got[:12], size, h[:12]))
    if form == 'macos-arm64':   # program-spec 98.1 (MB-I1): code by its name is a thin arm64 Mach-O, data never a Mach-O file
        for name in sorted(have):
            p = os.path.join(set_dir, name); code = '.' not in name or name.endswith('.dylib')
            try:
                k = binread.probe(p)
                if code and k == 'fat': raise Refused('%s is a universal Mach-O: the set is arm64 alone (decision 169; MB-I1)' % name)
                if code and (k != 'macho' or binread.macho(p)['cpu'] != binread.CPU_TYPE_ARM64):
                    raise Refused('%s is named as code (no . or .dylib) but is not an arm64 Mach-O file: it would lie in Contents/MacOS (MB-I1)' % name)
                if not code and k in ('macho', 'macho-other', 'fat'):
                    raise Refused('%s is a Mach-O file named as data: it would lie in Contents/Resources, where codesign refuses code (MB-I1)' % name)
            except binread.BinErr as x: raise Refused('%s cannot be read as Mach-O: %s (MB-I1)' % (name, x))
    cp = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check_profile.py')   # BN-I3: this folder's own
    r = subprocess.run([sys.executable, cp, '--outside', '--set', set_dir, '--profile', pj], capture_output=True, text=True, encoding='utf-8', errors='replace')
    if r.returncode != 0:
        why = [x for x in (r.stdout + r.stderr).splitlines() if x.startswith(('MISS ', 'INPUT:'))] or (r.stdout + r.stderr).strip().splitlines()[-3:]
        raise Refused('check_profile.py --outside refuses the set (exit %d): a set that fails it is never signed (BN-I3)\n  %s' % (r.returncode, '\n  '.join(why)))
    return [('bin/%s/%s/%s' % (form, version, name), os.path.join(set_dir, name)) for name in sorted(have)]
def chunk_hashes(path, chunk=None):
    """97.5a: (length, the whole file's SHA-256, [each chunk's SHA-256, lowercase hex, in order]) in one pass over the bytes.
    The chunks tile the length: every one `chunk` bytes but the last, which may be shorter; none for an empty file (as
    fetch.h's load_manifest counts them)"""
    chunk = CUDA_CHUNK if chunk is None else chunk
    whole, out, n = hashlib.sha256(), [], 0
    with open(path, 'rb') as f:
        while True:
            hc, got = hashlib.sha256(), 0
            while got < chunk:
                b = f.read(min(1 << 20, chunk - got))
                if not b: break
                hc.update(b); whole.update(b); got += len(b)
            if not got: break
            out.append(hc.hexdigest()); n += got
            if got < chunk: break
    return n, whole.hexdigest(), out
def cuda_sums(path):
    """--cuda-sums (CR2): {name: sha256} from a JSON object naming NVIDIA's files of the card's sets and their licence texts,
    each name once, each SHA-256 64 hex"""
    def pairs(kv):
        d = {}
        for k, v in kv:
            if k in d: raise Refused('--cuda-sums %s names %s twice (CR2)' % (path, k))
            d[k] = v
        return d
    try: doc = json.loads(open(path, 'rb').read().decode('utf-8'), object_pairs_hook=pairs)
    except (OSError, ValueError, UnicodeDecodeError) as x: raise Refused('--cuda-sums %s cannot be read as JSON: %s (CR2)' % (path, x))
    if not isinstance(doc, dict) or not doc: raise Refused('--cuda-sums %s is not a JSON object {"<name>": "<sha256>", ...} (CR2)' % path)
    known = {n for _, nv in CUDA_SETS.values() for n in nv} | set(CUDA_LICENCES)
    out = {}
    for n, h in doc.items():
        if n not in known:
            raise Refused('--cuda-sums %s names %s, which is neither an NVIDIA file of a card\'s set nor a licence text: it holds the archives\' sums of %s (CR2)'
                          % (path, n, ', '.join(sorted(known))))
        if not isinstance(h, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', h): raise Refused('--cuda-sums %s: the SHA-256 of %s is not 64 hex: %r (CR2)' % (path, n, h))
        out[n] = h.lower()
    return out
def cuda_files(cuda_dir, sums_path, form, version):
    """program-spec 97.1 and 97.5a (round P90): [(cuda/<form>/<version>/<name>, local, (length, sha256, chunks, chunk))] for
    every file of the card's set, refused before anything is written unless: the form makes a set; the folder holds exactly
    ggml-cuda, NVIDIA's three and the three licence texts, no folder, no empty file, nothing else of NVIDIA's (CR1); and
    each NVIDIA file's SHA-256 is its archive's, as --cuda-sums gives it (CR2)"""
    if form not in BIN_FORMS: raise Refused('--form is %s: %r (program-spec 97.1)' % (', '.join(list(BIN_FORMS)[:-1]) + ' or ' + list(BIN_FORMS)[-1], form))
    if form not in CUDA_SETS:
        raise Refused('--form %s makes no cuda set (program-spec 97.5a: macos-arm64 never, linux-aarch64 while the release makes none): --cuda goes with %s'
                      % (form, ' or '.join(CUDA_SETS)))
    if not os.path.isdir(cuda_dir): raise Refused('--cuda %s is not a folder' % cuda_dir)
    if sums_path is None: raise Refused("--cuda needs --cuda-sums, the NVIDIA files' SHA-256 as NVIDIA's archives hold them (CR2, cuda-redistribution.md 5)")
    sums = cuda_sums(sums_path)
    ggml, nv = CUDA_SETS[form]
    want = (ggml,) + nv + CUDA_LICENCES
    have = set()
    for name in os.listdir(cuda_dir):
        if not os.path.isfile(os.path.join(cuda_dir, name)): raise Refused('--cuda %s holds %s, which is not a file: a cuda target is a file of {bin}, with no folder (97.1)' % (cuda_dir, name))
        have.add(name)
    other = sorted(have - set(want))
    low = {w.lower(): w for w in want}
    case = ['%s (the set\'s name is %s)' % (n, low[n.lower()]) for n in other if n.lower() in low]
    if case: raise Refused('--cuda %s holds %s: a target\'s name is exact, its case included (97.1)' % (cuda_dir, ', '.join(case)))
    nvo = [n for n in other if NVIDIA_NAME.match(n)]
    if nvo:
        raise Refused("--cuda %s holds %s: NVIDIA's, and not one of the set's three for %s (%s). The card's set carries nothing else of NVIDIA's (CR1, cuda-redistribution.md 2 and 5)"
                      % (cuda_dir, ', '.join(nvo), form, ', '.join(nv)))
    if other: raise Refused("--cuda %s holds %s, which is not of the card's set: it holds exactly %s (97.1, cuda-redistribution.md 4)" % (cuda_dir, ', '.join(other), ', '.join(want)))
    if set(want) - have: raise Refused("--cuda %s lacks %s: the card's set holds exactly %s (97.1, CR1)" % (cuda_dir, ', '.join(n for n in want if n not in have), ', '.join(want)))
    for name in nv:
        if name not in sums: raise Refused("--cuda-sums names no %s: each NVIDIA file is checked against its archive's SHA-256 (CR2)" % name)
    chunk = CUDA_CHUNK
    if not (isinstance(chunk, int) and not isinstance(chunk, bool) and 1 <= chunk <= 67108864): raise Refused('a chunk is 1 B to 64 MiB (97.5a, fetch.h): %r' % (chunk,))
    out = []
    for name in want:
        local = os.path.join(cuda_dir, name)
        n, h, chunks = chunk_hashes(local, chunk)
        if n == 0: raise Refused('%s is empty: no file of the card\'s set is (97.1)' % name)
        if name in sums and sums[name] != h:
            raise Refused("%s's SHA-256 is %s, its archive's is %s (--cuda-sums): NVIDIA's files and licence texts ship byte for byte as in its archives (CR2, cuda-redistribution.md 3 and 4)"
                          % (name, h[:12], sums[name][:12]))
        out.append(('cuda/%s/%s/%s' % (form, version, name), local, (n, h, chunks, chunk)))
    return out

# ---- program-spec 97.5b (round P97): the card's set and CR2's sums, made from NVIDIA's archives (E.14 (i) and (l)) ----
CUDA_REDIST = ('redistrib_12.9.2.json', 54261, '236b051e6c7915a31ed9da369ea74ddb5b0fbf77eb1dffc10640e7ce6ed10257')   # build-block.ps1's pin (round 412)
CUDA_CCCL = '5fb1013e3c6f72877a2ebd30f54fe5158d64eec4'   # CCCL v3.4.3, build-block.ps1's $CcclCommit
# (no argument changes either pin: only a test that imports this file may replace them in its own process, test_kinds.py's
#  KD18, never a release)
CUDA_ARCHIVES = {   # per form: NVIDIA's platform in the manifest, and each NVIDIA file of CUDA_SETS[form] as (its archive's manifest
                    # key, its member under the archive's one top folder). A Linux member is the soname, a link in the archive
    'windows': ('windows-x86_64', {'cudart64_12.dll': ('cuda_cudart', 'bin/cudart64_12.dll'), 'cublas64_12.dll': ('libcublas', 'bin/cublas64_12.dll'),
                                   'cublasLt64_12.dll': ('libcublas', 'bin/cublasLt64_12.dll')}),
    'linux-x86_64': ('linux-x86_64', {'libcudart.so.12': ('cuda_cudart', 'lib/libcudart.so.12'), 'libcublas.so.12': ('libcublas', 'lib/libcublas.so.12'),
                                      'libcublasLt.so.12': ('libcublas', 'lib/libcublasLt.so.12')})}
CUDA_ARCHIVE_LICENCE = {'cuda_cudart': 'NVIDIA-LICENSE-cudart.txt', 'libcublas': 'NVIDIA-LICENSE-cublas.txt'}   # each archive's LICENSE (cuda-redistribution.md 4)
assert set(CUDA_ARCHIVES) == set(CUDA_SETS) and all(set(CUDA_ARCHIVES[f][1]) == set(CUDA_SETS[f][1]) for f in CUDA_SETS)
assert set(CUDA_ARCHIVE_LICENCE.values()) | {'CCCL-LICENSE.txt'} == set(CUDA_LICENCES)
def file_sha(path):   # (length, SHA-256) of a file, read 1 MiB at a time
    h = hashlib.sha256(); n = 0
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b: break
            h.update(b); n += len(b)
    return n, h.hexdigest()
def copy_hashed(src, dst):   # a stream (a file, an archive's member) written to a new file dst: its (length, SHA-256)
    h = hashlib.sha256(); n = 0
    with open(dst, 'xb') as f:
        while True:
            b = src.read(1 << 20)
            if not b: break
            f.write(b); h.update(b); n += len(b)
    return n, h.hexdigest()
def archive_top(fn):   # NVIDIA's archive holds one top folder, its file name without .zip or .tar.xz
    for ext in ('.zip', '.tar.xz'):
        if fn.endswith(ext): return fn[:-len(ext)]
    raise Refused('%s is neither a .zip nor a .tar.xz (97.5b)' % fn)
def tar_follow(names, top, rel, arch):
    """an archive's member under top, followed through its links (symbolic: from its own folder; hard: from the archive's
    root) to a regular file inside top: its TarInfo. Refused when the member is missing, a link leaves top (an absolute
    target, one above top) or loops, or the end is not a file"""
    cur, seen = top + '/' + rel, []
    for _ in range(17):
        m = names.get(cur)
        if m is None:
            if not seen: raise Refused('%s holds no %s (97.5b)' % (arch, cur))
            raise Refused('%s: the link %s leads to %s, which the archive does not hold (97.5b)' % (arch, seen[0], cur))
        if m.isfile(): return m
        if not (m.issym() or m.islnk()): raise Refused('%s: %s is not a file (97.5b)' % (arch, cur))
        tgt = m.linkname
        nxt = posixpath.normpath(posixpath.join(posixpath.dirname(cur) if m.issym() else '', tgt))
        if tgt.startswith('/') or not nxt.startswith(top + '/'): raise Refused('%s: the link %s -> %s leaves the archive (97.5b)' % (arch, cur, tgt))
        seen.append(cur)
        if nxt in seen: raise Refused('%s: the link %s loops (%s) (97.5b)' % (arch, seen[0], ' -> '.join(seen + [nxt])))
        cur = nxt
    raise Refused('%s: the link %s goes through more than 16 links (97.5b)' % (arch, seen[0]))
def cuda_set(form, redist, cccl, ggml, ggml_files, out):
    """program-spec 97.5b (round P97): OUT/set/ (the card's set: ggml-cuda, NVIDIA's three files of the form and the three
    licence texts) and OUT/sums.json (each NVIDIA file's and licence text's SHA-256 as NVIDIA's archives and CCCL's pinned
    commit hold them), from the pinned manifest, the form's two archives (each the manifest's size and SHA-256 before it is
    opened) read in place, CCCL's LICENSE by git, and the built ggml-cuda (with --ggml-files, build-block's FILES.txt: its
    line met, and each NVIDIA file it names the archive's bytes). Written into OUT.part, renamed at the end; a refusal
    leaves nothing"""
    if form not in BIN_FORMS: raise Refused('--form is %s: %r (program-spec 97.1)' % (', '.join(list(BIN_FORMS)[:-1]) + ' or ' + list(BIN_FORMS)[-1], form))
    if form not in CUDA_SETS:
        raise Refused('--form %s makes no cuda set (program-spec 97.5a: macos-arm64 never, linux-aarch64 while the release makes none): cuda-set takes %s'
                      % (form, ' or '.join(CUDA_SETS)))
    part = out.rstrip('\\/') + '.part'
    if os.path.lexists(out): raise Refused('--out %s exists: cuda-set writes a new folder, never over one (97.5b)' % out)
    if os.path.lexists(part): raise Refused('%s exists, left by an earlier run: move it away first (97.5b)' % part)
    ggml_name, nv = CUDA_SETS[form]
    plat, members = CUDA_ARCHIVES[form]
    # the manifest: the pinned file only
    mname, msize, msha = CUDA_REDIST
    mp = os.path.join(redist, mname)
    if not os.path.isfile(mp): raise Refused('--redist %s holds no %s, the pinned manifest (97.5b)' % (redist, mname))
    n, h = file_sha(mp)
    if (n, h) != (msize, msha):
        raise Refused('%s is %d bytes, SHA-256 %s: the pin is %d bytes, %s (build-block.ps1, round 412; 97.5b)' % (mp, n, h[:12], msize, msha[:12]))
    try: man = json.loads(open(mp, 'rb').read().decode('utf-8'))
    except (ValueError, UnicodeDecodeError) as x: raise Refused('%s is not JSON: %s (97.5b)' % (mp, x))
    if not isinstance(man, dict): raise Refused('%s is not a JSON object (97.5b)' % mp)
    # the form's archives: each the manifest's size and SHA-256 before it is opened
    arch = {}
    for key in CUDA_ARCHIVE_LICENCE:
        e = man.get(key, {}).get(plat) if isinstance(man.get(key), dict) else None
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) for k in ('relative_path', 'size', 'sha256')):
            raise Refused('%s names no %s archive for %s (97.5b)' % (mname, key, plat))
        fn = e['relative_path'].rsplit('/', 1)[-1]; p = os.path.join(redist, fn)
        if not os.path.isfile(p): raise Refused('--redist %s holds no %s, the manifest\'s %s for %s (97.5b)' % (redist, fn, key, plat))
        n, h = file_sha(p)
        if n != int(e['size']) or h != e['sha256'].lower():
            raise Refused('%s is %d bytes, SHA-256 %s: the manifest gives %s bytes, %s (97.5b)' % (fn, n, h[:12], e['size'], e['sha256'][:12]))
        arch[key] = (p, fn, archive_top(fn))
    # ggml-cuda: the form's name, not empty, its FILES.txt line met
    if not os.path.isfile(ggml): raise Refused('--ggml %s is not a file (97.5b)' % ggml)
    if os.path.basename(ggml) != ggml_name: raise Refused('--ggml %s: the %s set\'s ggml-cuda is named %s (97.1, 97.5b)' % (ggml, form, ggml_name))
    gn, gh = file_sha(ggml)
    if gn == 0: raise Refused('--ggml %s is empty: no file of the card\'s set is (97.1)' % ggml)
    if form.startswith('linux'):   # program-spec 98.4 (MB-I5, P97's rule): it finds cudart and cuBLAS beside itself
        try:
            if binread.probe(ggml) != 'elf': raise Refused('--ggml %s is not an ELF file (98.4)' % ggml)
            e = binread.elf(ggml)
        except binread.BinErr as x: raise Refused('--ggml %s cannot be read as ELF: %s (98.4)' % (ggml, x))
        if e['bits'] != 64 or not e['little'] or e['machine'] != binread.EM_X86_64:
            raise Refused('--ggml %s is an ELF file of %d bits, machine %d: the form is 64-bit x86-64 (98.4)' % (ggml, e['bits'], e['machine']))
        rp = e['runpath'] + e['rpath']
        far = [x for x in rp if not (x in ('$ORIGIN', '${ORIGIN}') or x.startswith(('$ORIGIN/', '${ORIGIN}/')))]
        if far: raise Refused("--ggml %s carries %r in its RUNPATH: only $ORIGIN, never a build machine's folder (98.4, MB-I5)" % (ggml, far[0]))
        if not any(x in ('$ORIGIN', '${ORIGIN}') for x in rp):
            raise Refused('--ggml %s carries no RUNPATH of $ORIGIN: in its folder it would find no libcudart.so.12 (P97; 98.4, MB-I5)' % ggml)
    built = None
    if ggml_files is not None:
        built = files_txt(ggml_files, '--ggml-files')
        if ggml_name not in built: raise Refused('--ggml-files %s names no %s (97.5b)' % (ggml_files, ggml_name))
        if built[ggml_name] != (gn, gh):
            raise Refused('--ggml %s is %d bytes, SHA-256 %s: its FILES.txt line gives %d bytes, %s (97.5b)' % (ggml, gn, gh[:12], built[ggml_name][0], built[ggml_name][1][:12]))
    # CCCL's licence: the LICENSE of the pinned commit, read by git
    if not os.path.isdir(cccl): raise Refused('--cccl %s is not a folder (97.5b)' % cccl)
    git = ['git', '-c', 'safe.directory=*', '-C', cccl]
    try:
        c = subprocess.run(git + ['cat-file', '-e', CUDA_CCCL + '^{commit}'], capture_output=True)
        if c.returncode != 0: raise Refused('--cccl %s does not hold CCCL\'s pinned commit %s (v3.4.3; 97.5b)' % (cccl, CUDA_CCCL))
        c = subprocess.run(git + ['cat-file', 'blob', CUDA_CCCL + ':LICENSE'], capture_output=True)
    except FileNotFoundError: raise Refused('git is not found: CCCL\'s licence is read from its pinned commit by git (97.5b)')
    if c.returncode != 0 or not c.stdout: raise Refused('CCCL\'s commit %s holds no LICENSE (97.5b)' % CUDA_CCCL[:12])
    cccl_licence = c.stdout
    # each archive's members, found before anything is written
    plan = {}   # archive key -> [(member under top, the set's name)]
    for name in nv: key, rel = members[name]; plan.setdefault(key, []).append((rel, name))
    for key in plan: plan[key].append(('LICENSE', CUDA_ARCHIVE_LICENCE[key]))
    done = False
    try:
        os.makedirs(os.path.join(part, 'set'))
        sd = os.path.join(part, 'set'); sums = {}
        for key, (p, fn, top) in arch.items():
            if fn.endswith('.zip'):
                with zipfile.ZipFile(p) as z:
                    infos = {i.filename: i for i in z.infolist()}
                    for rel, name in plan[key]:
                        i = infos.get(top + '/' + rel)
                        if i is None or i.is_dir(): raise Refused('%s holds no %s/%s (97.5b)' % (fn, top, rel))
                        with z.open(i) as src: sums[name] = copy_hashed(src, os.path.join(sd, name))
            else:
                with tarfile.open(p, 'r:xz') as t:
                    names = {posixpath.normpath(m.name[2:] if m.name.startswith('./') else m.name): m for m in t.getmembers()}
                    got = sorted(((tar_follow(names, top, rel, fn), name) for rel, name in plan[key]), key=lambda x: x[0].offset_data)
                    for m, name in got:
                        with t.extractfile(m) as src: sums[name] = copy_hashed(src, os.path.join(sd, name))
        for name, (n, h) in sums.items():
            if n == 0: raise Refused('%s is empty in its archive: no file of the card\'s set is (97.1)' % name)
        with open(ggml, 'rb') as src: g2 = copy_hashed(src, os.path.join(sd, ggml_name))
        if g2 != (gn, gh): raise Refused('--ggml %s changed while it was read (97.5b)' % ggml)
        open(os.path.join(sd, 'CCCL-LICENSE.txt'), 'xb').write(cccl_licence)
        sums['CCCL-LICENSE.txt'] = (len(cccl_licence), hashlib.sha256(cccl_licence).hexdigest())
        if built is not None:   # CR2 on the built set: each NVIDIA file build-block's FILES.txt names is the archive's bytes
            for name in nv:
                if name in built and built[name] != sums[name]:
                    raise Refused('--ggml-files %s gives %s as %d bytes, SHA-256 %s: the archive\'s is %d bytes, %s. The built set\'s NVIDIA files are the archives\' byte for byte (CR2, 97.5b)'
                                  % (ggml_files, name, built[name][0], built[name][1][:12], sums[name][0], sums[name][1][:12]))
        doc = {name: sums[name][1] for name in nv + CUDA_LICENCES}
        with open(os.path.join(part, 'sums.json'), 'x', newline='\n') as f: f.write(json.dumps(doc, indent=1, sort_keys=True) + '\n')
        os.replace(part, out); done = True
    finally:
        if not done: shutil.rmtree(part, ignore_errors=True)   # this run's own unfinished folder
    print('CUDA SET %s (%s): set\\ holds %s (7 files); sums.json gives the SHA-256 of %s, as %s, %s and CCCL %s hold them (97.5b)'
          % (out, form, ', '.join((ggml_name,) + nv + CUDA_LICENCES), ', '.join(nv + CUDA_LICENCES), arch['cuda_cudart'][1], arch['libcublas'][1], CUDA_CCCL[:12]))
    for name in nv + CUDA_LICENCES: print('  %s %d %s' % (name, sums[name][0], sums[name][1]))
    print('  %s %d %s%s' % (ggml_name, gn, gh, ' (its FILES.txt line met)' if built is not None else ''))
def read_prev(prev):
    got = []
    for p in prev:
        try: md = Metadata.from_file(p)
        except Exception as x: raise Refused('--prev %s: not a targets.json (%s: %s)' % (p, type(x).__name__, x))
        if md.signed.type != Targets.type: raise Refused('--prev %s: not a targets.json (its signed type is %s)' % (p, md.signed.type))
        got.append((p, md.signed))
    return got

def targets(files, version, pv, stage, out, meta_version=1, minver='', kind='program', days=30, units=None, prev=None, set_dir=None, form=None, set_list=None,
            cuda_dir=None, cuda_sums_path=None):
    if stage not in ('0.01', '0.10', '1.0'): raise Refused('a stage is 0.01, 0.10 or 1.0 (4c)')
    canonical_version(version)
    if (set_list is not None and set_dir is None) or (form is not None and set_dir is None and cuda_dir is None):
        raise Refused('--form and --set-files go with --set (program-spec 97.1), and --form with --cuda (97.5a)')
    if cuda_sums_path is not None and cuda_dir is None: raise Refused('--cuda-sums goes with --cuda (program-spec 97.5, CR2)')
    if set_dir is not None and form is None: raise Refused('--set needs --form: %s (program-spec 97.1)' % ', '.join(BIN_FORMS))
    if cuda_dir is not None and form is None: raise Refused('--cuda needs --form: %s (program-spec 97.5a)' % ' or '.join(CUDA_SETS))
    if not files and set_dir is None and cuda_dir is None: raise Refused('a targets file names one or more of --files, --set and --cuda')
    t = Targets(version=meta_version, spec_version=SPEC, expires=expiry(days))
    tmpl = {}   # units-spec 8b (plan 09.1): a unit's file -> its template fields
    if units:
        doc = json.load(open(units)); d = os.path.dirname(os.path.abspath(units))
        tl = doc.get('tail')   # round 570 (units-spec 8b, UN-I10; decision 230): a release's model parts are cut for the tail
        if not (isinstance(tl, int) and not isinstance(tl, bool) and tl == doc.get('last')):
            raise Refused('the template records no tail on the asking device (decision 230): cut it with --tail default (units-spec 8b)')
        for u in doc['units']:
            tmpl[os.path.normcase(os.path.abspath(os.path.join(d, u['file'])))] = {'kind': 'model-part', 'unit': int(u['k']), 'lo': int(u['lo']), 'hi': int(u['hi']),
                                                                                 'unit_layers': int(doc['unit_layers']), 'model': doc['model']}
    plan = parse_files(files, kind, tmpl)
    for path, _, k, _, _ in plan:   # BN-I2: bin targets come only from --set; 97.5 (CR1, CR2): cuda targets only from --cuda
        if k == 'bin' or path.startswith('bin/'): raise Refused('%s: a bin target comes only from --set, never from --files (BN-I2)' % path)
        if k == 'cuda' or path.startswith('cuda/'): raise Refused('%s: a cuda target comes only from --cuda, never from --files (program-spec 97.5, CR1 and CR2)' % path)
    if set_dir is not None and cuda_dir is not None and os.path.isdir(set_dir) and os.path.isdir(cuda_dir):   # both go into one {bin} (97.5)
        both = sorted({n.lower() for n in os.listdir(set_dir)} & {n.lower() for n in os.listdir(cuda_dir)})
        if both: raise Refused('%s is in both --set and --cuda: one name in {bin} is one file, of one target (97.1, 97.5)' % ', '.join(both))
    cus = {}   # 97.5a: a cuda target's path -> (length, sha256, chunks, chunk), from its one reading
    if cuda_dir is not None:   # 97.1 and 97.5a: the card's set, each file a cuda target of this form and version (checked before --set's slower outside check)
        for path, local, ch in cuda_files(cuda_dir, cuda_sums_path, form, version):
            if bad_path(path): raise Refused('a target path is relative, with / only (no backslash, no drive, no empty part, no . or ..): %r' % (path,))
            cus[path] = (local, ch)
    if set_dir is not None:   # 97.1: the set's files, each a bin target of this form and version
        seen = {p for p, _, _, _, _ in plan}
        for path, local in set_files(set_dir, set_list, form, version):
            if bad_path(path): raise Refused('a target path is relative, with / only (no backslash, no drive, no empty part, no . or ..): %r' % (path,))
            if path in seen: raise Refused('%s is named twice (--files and --set)' % path)
            seen.add(path); plan.append((path, local, 'bin', '--set', None))
    for path, (local, (n, h, chunks, chunk)) in sorted(cus.items()):
        plan.append((path, local, 'cuda', '--cuda; %d chunk%s of %d bytes' % (len(chunks), '' if len(chunks) == 1 else 's', chunk), None))
    prevs = read_prev(prev or [])
    lines = []
    for path, local, k, why, u in plan:
        tf = TargetFile.from_file(path, local, ['sha256'])
        if k == 'model-manifest':   # 42.1: models/<name>.<sha256>.json, its bytes' SHA-256
            h = tf.hashes['sha256']; m = MANIFEST_NAME.match(path)
            if not m or m.group(2) != h:
                raise Refused('%s: a model manifest is named models/<name>.<sha256>.json, <sha256> that of its bytes (42.1): this one\'s bytes give models/<name>.%s.json' % (path, h))
            try: ok = isinstance(json.loads(open(local, 'rb').read().decode('utf-8')), dict)
            except (ValueError, UnicodeDecodeError): ok = False
            if not ok: raise Refused('%s: a model manifest is a JSON object; these bytes do not read as one' % path)
        m, what = MSI_FORM.match(path), "the MSI's name"
        if not m: m, what = RUN_FORM.match(path), "the Linux file's name"   # 91.1
        if not m: m, what = DMG_FORM.match(path), "the Mac's disk image's name"   # 93.1
        if not m: m, what = DEB_FORM.match(path), "the .deb's name"   # 99.2
        if not m: m, what = RPM_FORM.match(path), "the .rpm's name"   # 99.2
        if m and m.group(1) != version:
            raise Refused("%s: %s says version %s, the release is %s (42.1: the name carries its version)" % (path, what, m.group(1), version))
        tf.unrecognized_fields['custom'] = {'deepnile': 1, 'version': version, 'pv': int(pv), 'minver': minver, 'stage': stage, 'kind': k,   # a string: canonical JSON has no floats (3b)
                                            'stage_since': datetime.now(timezone.utc).isoformat()}   # 4c: the hold counts from here
        if u: tf.unrecognized_fields['custom'].update(u)   # (integers and strings only: canonical JSON)
        if k == 'cuda':   # 97.5a: the chunk and each chunk's SHA-256, of the same bytes the target's hash and length name
            n, h, chunks, chunk = cus[path][1]
            if tf.length != n or tf.hashes['sha256'] != h:
                raise Refused('%s changed while it was read (%d bytes, sha256 %s, then %d bytes, %s): nothing is signed from bytes that move' % (path, n, h[:12], tf.length, tf.hashes['sha256'][:12]))
            tf.unrecognized_fields['custom'].update({'chunk': chunk, 'chunks': chunks})
        t.targets[path] = tf; lines.append('  %s: %s (%s)' % (path, k, why))
    # E7-I2, against the earlier targets.json files: no name gets other bytes, no version built twice, the version goes up
    built = {}   # a form (built_form) -> [(prev, path, sha256, length)] of the program targets of this version
    for p, s in prevs:
        if meta_version <= s.version: raise Refused('targets v%d is not above v%d of %s (a targets version only goes up)' % (meta_version, s.version, p))
        for path, old in s.targets.items():
            c = old.unrecognized_fields.get('custom') or {}
            if c.get('kind', 'program') == 'program' and same_version(c.get('version'), version):
                built.setdefault(built_form(path), []).append((p, path, old.hashes.get('sha256'), old.length))
    for path, local, k, why, u in plan:   # a program target of a version built before is that same build (path and bytes)
        was = built.get(built_form(path)) if k == 'program' else None
        tf = t.targets[path]
        if was and not any(bp == path and bh == tf.hashes['sha256'] and bl == tf.length for _, bp, bh, bl in was):
            p0, bp, bh, _ = was[0]
            raise Refused('version %s was built before (%s: %s sha256 %s): %s sha256 %s would build it twice (42.1); give it the next version'
                          % (version, p0, bp, str(bh)[:12], path, tf.hashes['sha256'][:12]))
    for p, s in prevs:   # every name keeps its bytes
        for path, old in s.targets.items():
            new = t.targets.get(path)
            if new is not None and (new.length != old.length or new.hashes.get('sha256') != old.hashes.get('sha256')):
                raise Refused("%s was signed before with other bytes (%s: sha256 %s, %d bytes; now %s, %d bytes): a target's name never gets other bytes (42.1)"
                              % (path, p, str(old.hashes.get('sha256'))[:12], old.length, new.hashes['sha256'][:12], new.length))
    Metadata(t).to_file(out); print('TARGETS v%d (release %s, stage %s): %d files, unsigned in %s' % (meta_version, version, stage, len(plan), out))
    for x in lines: print(x)
    if prevs: print('PREV: %d earlier targets file(s), up to v%d: no name with other bytes, version %s not built twice' % (len(prevs), max(s.version for _, s in prevs), version))
    else: print('PREV: none given: the names and the version were not checked against earlier releases')

# ---- 4c "Advancing, exactly" (18 Nov, open item B.47 (e)): the figures from 05.8's means, N against N-1 ----
STAGES = ('0.01', '0.10', '1.0')   # strings, as signed (canonical JSON has no floats)
def stage_str(x):   # a stage as written: the string itself; a float of an older unsigned file mapped to its string
    if isinstance(x, str): return x
    return {0.01: '0.01', 0.1: '0.10', 1.0: '1.0'}.get(x, repr(x)) if isinstance(x, (int, float)) else repr(x)
JUDGED = ((1, 'crashes a device-hour'), (2, 'failed answers a 1,000'), (3, 'mismatches a 1,000'))
def rel_code(v):   # MAJOR.MINOR.PATCH -> 05.8's u32 (latency-observability-spec B4.1)
    p = str(v).split('.')
    if len(p) != 3 or not all(x.isdigit() for x in p) or int(p[1]) > 999 or int(p[2]) > 999: raise Refused('a release is MAJOR.MINOR.PATCH, each part 0-999 after the first: %r' % (v,))
    return int(p[0]) * 1000000 + int(p[1]) * 1000 + int(p[2])
def median(xs):
    xs = sorted(xs); n = len(xs)
    return None if n == 0 else xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2.0
def p99_ms(fr):   # fr: bucket index 0..15 -> fraction (counters 4..19); None when there is nothing
    tot = sum(fr.values())
    if tot <= 0: return None
    run = 0.0
    for i in range(16):
        run += fr.get(i, 0.0) / tot
        if run >= 0.99 - 1e-12: return float(2 ** (i + 1))
    return float(2 ** 16)
def read_means(files):
    """{swarm: {(release, counter): [estimate a file]}}, the epochs seen, the items skipped (spoiled or w <= 0)"""
    sw, epochs, skipped = {}, set(), 0
    for f in files:
        d = json.load(open(f, encoding='utf-8'))
        for key, s in (d.get('swarms') or {}).items():
            last = s.get('last') or {}
            if last.get('items'): epochs.add(last.get('epoch'))
            per = {}
            for it in last.get('items') or []:
                rel, c, est, w = int(it[0]), int(it[1]), float(it[2]), float(it[3]); spoiled = len(it) > 4 and int(it[4]) != 0
                if spoiled or w <= 0: skipped += 1; continue
                per[(rel, c)] = est
            for k, v in per.items(): sw.setdefault(key, {}).setdefault(k, []).append(v)
    return sw, epochs, skipped
def figures(sw, rel):   # the network's figures of one release: counters 1-3 and 20 (medians across swarms), the step p99
    out = {}
    for c in (1, 2, 3, 20):
        out[c] = median([median(m[(rel, c)]) for m in sw.values() if (rel, c) in m])
    p = []
    for m in sw.values():
        fr = {c - 4: median(m[(rel, c)]) for c in range(4, 20) if (rel, c) in m}
        if fr: x = p99_ms(fr); p += [] if x is None else [x]
    out['p99'] = median(p)
    return out
def judge(n, o, ratio):   # the failed points (empty: every one passes)
    bad = []
    for c, name in JUDGED + (('p99', 'the step p99'),):
        a, b = n.get(c), o.get(c)
        if a is None or b is None: bad.append('%s: no figure for %s' % (name, 'N' if a is None else 'N-1'))
        elif a > ratio * b + 1e-12: bad.append('%s: N %.6g above %.3g x N-1 %.6g' % (name, a, ratio, b))
    return bad
def fmt(x, ms=False):
    if x is None: return 'none'
    if ms: return 'over 32 s' if x >= 65536 else 'under %d ms' % x
    return '%.6g' % x

def advance(old, stage, out, means=None, prev=None, ratio=1.1, hold_h=24.0, override=None, now=None):
    md = Metadata.from_file(old); t = md.signed
    if stage not in ('0.01', '0.10', '1.0'): raise Refused('a stage is 0.01, 0.10 or 1.0 (4c)')
    cust = [tf.unrecognized_fields.get('custom', {}) for tf in t.targets.values()]
    if not cust: raise Refused('%s names no target' % old)
    version = cust[0].get('version'); cur = stage_str(cust[0].get('stage')); since = cust[0].get('stage_since')
    bad = []
    # the stage: the one right after T's
    if cur not in STAGES: bad.append("T's stage %r is not one of 0.01, 0.10, 1.0" % (cur,))
    elif STAGES.index(cur) + 1 >= len(STAGES) or STAGES[STAGES.index(cur) + 1] != stage: bad.append('stage %s is not the one right after T\'s %s' % (stage, cur))
    # the hold
    now = now or datetime.now(timezone.utc)
    if not since: bad.append('T has no stage_since: the hold cannot be checked')
    else:
        h = (now - datetime.fromisoformat(since)).total_seconds() / 3600.0
        if h < hold_h: bad.append('the stage began %.1f h ago, under %g h' % (h, hold_h))
        else: print('HOLD: stage %s began %.1f h ago (at least %g h)' % (cur, h, hold_h))
    # the figures
    if not means or not prev: bad.append('no means (--means) or no N-1 (--prev): nothing to compare')
    else:
        rn, ro = rel_code(version), rel_code(prev)
        sw, epochs, skipped = read_means(means)
        print('MEANS: %d file(s), %d swarm(s), epoch(s) %s, %d item(s) skipped (spoiled or no weight); only "last" read'
              % (len(means), len(sw), ','.join(str(e) for e in sorted(x for x in epochs if x is not None)) or 'none', skipped))
        fn, fo = figures(sw, rn), figures(sw, ro)
        for c, name in JUDGED: print('  %-24s N %s %-12s N-1 %s %s' % (name, version, fmt(fn[c]), prev, fmt(fo[c])))
        print('  %-24s N %s %-12s N-1 %s %s' % ('the step p99', version, fmt(fn['p99'], True), prev, fmt(fo['p99'], True)))
        print('  %-24s N %s %-12s N-1 %s %s (printed, not judged)' % ('devices (counter 20)', version, fmt(fn[20]), prev, fmt(fo[20])))
        bad += judge(fn, fo, ratio)
    if bad and not override:
        raise Refused('no stage %s proposed (4c, ratio %g, hold %g h): %s' % (stage, ratio, hold_h, '; '.join(bad)))
    if bad: print('OVERRIDE (the founder\'s, kept in the targets): %s; despite: %s' % (override, '; '.join(bad)))
    t.version += 1; t.expires = expiry(30)
    for tf in t.targets.values():
        c = tf.unrecognized_fields.setdefault('custom', {}); c['stage'] = stage; c['stage_since'] = now.isoformat()
        if bad: c['override'] = override
        else: c.pop('override', None)
    Metadata(t).to_file(out); print('TARGETS v%d: stage %s, unsigned in %s (never advanced automatically: the founder signs it)' % (t.version, stage, out))

def snapshot(tpath, out, version=1, days=7):
    t = Metadata.from_file(tpath).signed
    s = Snapshot(version=version, spec_version=SPEC, expires=expiry(days), meta={'targets.json': MetaFile(version=t.version)})
    Metadata(s).to_file(out); print('SNAPSHOT v%d (targets v%d) in %s' % (version, t.version, out))

def log_load(path):
    return json.load(open(path)) if os.path.exists(path) else {'leaves': []}
def log_head(lg):
    lv = [bytes.fromhex(x) for x in lg['leaves']]
    return {'size': len(lv), 'root': merkle.mth(lv).hex()}
def log_append(path, tpath):
    lg = log_load(path); lg['leaves'].append(merkle.leaf_hash(open(tpath, 'rb').read()).hex())
    tmp = path + '.tmp'; json.dump(lg, open(tmp, 'w'), indent=1); os.replace(tmp, path)
    h = log_head(lg); print('LOG size %d, root %s' % (h['size'], h['root']))
def log_inclusion(path, tpath, out):   # 4d (the audit's finding 4): the signed targets.json's inclusion proof at the log's size
    lg = log_load(path); lv = [bytes.fromhex(x) for x in lg['leaves']]
    leaf = merkle.leaf_hash(open(tpath, 'rb').read())
    if leaf not in lv: raise Refused('%s is not a leaf of %s (append it after signing it)' % (tpath, path))
    i = len(lv) - 1 - lv[::-1].index(leaf)
    p = [x.hex() for x in merkle.inclusion_proof(i, lv)]
    json.dump({'index': i, 'size': len(lv), 'proof': p}, open(out, 'w')); print('INCLUSION leaf %d of %d: %d hashes in %s' % (i, len(lv), len(p), out))

def log_proof(path, m, out):
    lg = log_load(path); lv = [bytes.fromhex(x) for x in lg['leaves']]
    p = [x.hex() for x in merkle.consistency_proof(m, lv)]
    json.dump({'from': m, 'to': len(lv), 'proof': p}, open(out, 'w')); print('PROOF %d -> %d: %d hashes in %s' % (m, len(lv), len(p), out))

def timestamp(spath, out, version=1, days=1, log=None):
    s = Metadata.from_file(spath).signed
    ts = Timestamp(version=version, spec_version=SPEC, expires=expiry(days), snapshot_meta=MetaFile(version=s.version))
    if log: h = log_head(log_load(log)); h['time'] = expiry(0).isoformat(); ts.unrecognized_fields['custom'] = {'deepnile': {'log': h}}
    Metadata(ts).to_file(out); print('TIMESTAMP v%d (snapshot v%d) in %s' % (version, s.version, out))

def sign(path, key, append):
    md = Metadata.from_file(path); md.sign(signer(key), append=append); md.to_file(path)
    print('SIGNED %s (%s v%d): %d signatures' % (path, md.signed.type, md.signed.version, len(md.signatures)))

def verify(root, path=None, role=None):
    rmd = Metadata.from_file(root)
    if path is None: rmd.verify_delegate(Root.type, rmd); print('VERIFIED root v%d by its own keys' % rmd.signed.version); return
    md = Metadata.from_file(path); rmd.verify_delegate(role, md); print('VERIFIED %s (%s v%d)' % (path, role, md.signed.version))

def release_keys(root, out):
    r = Metadata.from_file(root).signed
    keys = [r.keys[k].keyval['public'] for k in r.roles[Targets.type].keyids]
    with open(out, 'w') as f: f.write(''.join(k + '\n' for k in keys))
    print('RELEASE-KEYS %d written to %s' % (len(keys), out))

def fingerprints(root, items, out):   # 3c3 (CK-3, round 571): the public keys and their fingerprints, for the programs to carry
    if os.path.exists(out): raise Refused('%s exists: never written over' % out)
    r = Metadata.from_file(root).signed; got = []
    for item in items:
        n, _, p = item.partition('=')
        if not re.fullmatch(r'[a-z0-9]+', n) or not p: raise Refused('a key is NAME=P.pub.json, NAME lower-case letters and digits: %r' % (item,))
        k = pub(p)
        if any(n == x[0] or k.keyid == x[1] for x in got): raise Refused('%s: a name or a key given twice' % n)
        if k.keyid not in r.keys: raise Refused('%s (key id %s) is not a key of %s' % (n, k.keyid, root))
        rk = r.keys[k.keyid]; h = rk.keyval.get('public', '')
        if rk.keytype != 'ed25519' or rk.scheme != 'ed25519' or not re.fullmatch(r'[0-9a-f]{64}', h): raise Refused('%s is not an ed25519 key of 64 lower-case hex' % n)
        got.append((n, k.keyid, h, [rn for rn in (Root.type, Targets.type, Snapshot.type, Timestamp.type) if k.keyid in r.roles[rn].keyids]))
    left = sorted(set(r.keys) - {x[1] for x in got})
    if left: raise Refused('the root holds %d key(s) not given: %s' % (len(left), ', '.join(left)))
    tk = [r.keys[k].keyval['public'] for k in r.roles[Targets.type].keyids]
    lines = ['# DeepNile\'s network keys, public halves only (update-trust-spec 3c3, CK-3), made at the key ceremony',
             'root %s sha256 %s version %d expires %s consistent %s' % (os.path.basename(root), hashlib.sha256(open(root, 'rb').read()).hexdigest(), r.version,
                                                                       r.expires.isoformat(), bool(r.consistent_snapshot))]
    lines += ['key %s keyid %s ed25519 %s roles %s' % (n, kid, h, ','.join(rs) if rs else 'none') for n, kid, h, rs in got]
    lines.append('release-keys %s' % ','.join(tk))   # release-keys.txt's lines; the build define MT_RELEASE_KEYS_BUILTIN's value (3d)
    tmp = out + '.tmp'
    with open(tmp, 'w', newline='\n') as f: f.write('\n'.join(lines) + '\n')
    os.replace(tmp, out); print('FINGERPRINTS %d keys, %d release key(s), written to %s' % (len(got), len(tk), out))

def minver(key, seq, mn, deadline, issued, out):   # 3c3 (CK-5, round 571): 5b's statement, signed by the targets key on its stick
    for n, v, bits in (('--seq', seq, 64), ('--min', mn, 32), ('--deadline', deadline, 64), ('--issued', issued, 64)):
        if not 0 <= v < (1 << bits): raise Refused('%s %d is not an unsigned %d-bit number (update-trust-spec 5b)' % (n, v, bits))
    if os.path.exists(out): raise Refused('%s exists: a statement is never written over' % out)
    priv = serialization.load_pem_private_key(open(key, 'rb').read(), password=passphrase())
    if not isinstance(priv, Ed25519PrivateKey): raise Refused('%s is not an Ed25519 key' % key)
    body = b'DNV1' + seq.to_bytes(8, 'little') + mn.to_bytes(4, 'little') + deadline.to_bytes(8, 'little') + issued.to_bytes(8, 'little')
    raw = body + priv.sign(b'DNILE-MINVER1' + body)   # RFC 8032 Ed25519 over the context and the 32 bytes (mt-minver.h's)
    rk = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    tmp = out + '.tmp'
    with open(tmp, 'w', newline='\n') as f: f.write(raw.hex() + '\n')
    os.replace(tmp, out)
    print('MINVER %s: sequence %d, minimum %d, deadline %d, issued %d; the release key %s (update-trust-spec 5b)' % (out, seq, mn, deadline, issued, rk))

def main(argv):
    ap = argparse.ArgumentParser(description='DeepNile\'s release tool (TUF 1.0, python-tuf)'); sp = ap.add_subparsers(dest='cmd', required=True)
    a = sp.add_parser('keygen'); a.add_argument('--out', required=True); a.add_argument('--name', required=True)
    a = sp.add_parser('root-new'); a.add_argument('--root', required=True); a.add_argument('--targets', required=True); a.add_argument('--snapshot', required=True); a.add_argument('--timestamp', required=True); a.add_argument('--out', required=True); a.add_argument('--version', type=int, default=1); a.add_argument('--days', type=int, default=365); a.add_argument('--consistent', action='store_true')
    a = sp.add_parser('root-rotate'); a.add_argument('--old', required=True); a.add_argument('--drop', required=True); a.add_argument('--add', required=True); a.add_argument('--out', required=True)
    a = sp.add_parser('halt'); a.add_argument('--old', required=True); a.add_argument('--version', required=True); a.add_argument('--out', required=True)
    a = sp.add_parser('targets'); a.add_argument('--files', default=''); a.add_argument('--version', required=True); a.add_argument('--pv', required=True); a.add_argument('--stage', required=True); a.add_argument('--out', required=True)
    a.add_argument('--meta-version', type=int, default=1); a.add_argument('--minver', default=''); a.add_argument('--kind', default='program'); a.add_argument('--days', type=int, default=30)
    a.add_argument('--units', default='')   # units-spec 8b: a template's units.json (dn_units.py cut)
    a.add_argument('--prev', default='')    # E.7: the earlier targets.json files, comma-separated
    a.add_argument('--set', default=None); a.add_argument('--set-files', default=None); a.add_argument('--form', default=None)   # program-spec 97.1 (P89): the bin set, its FILES.txt, its form
    a.add_argument('--cuda', default=None); a.add_argument('--cuda-sums', default=None)   # 97.1 and 97.5a (P90): the card's set; its NVIDIA files' archive sums (CR2)
    a = sp.add_parser('cuda-set'); a.add_argument('--form', required=True); a.add_argument('--redist', required=True); a.add_argument('--cccl', required=True)   # 97.5b (P97)
    a.add_argument('--ggml', required=True); a.add_argument('--ggml-files', default=None); a.add_argument('--out', required=True)
    a = sp.add_parser('advance'); a.add_argument('--old', required=True); a.add_argument('--stage', required=True); a.add_argument('--out', required=True)
    a.add_argument('--means', default=''); a.add_argument('--prev', default=''); a.add_argument('--ratio', type=float, default=1.1); a.add_argument('--hold-h', type=float, default=24.0); a.add_argument('--override', default='')
    a = sp.add_parser('snapshot'); a.add_argument('--targets', required=True); a.add_argument('--out', required=True); a.add_argument('--version', type=int, default=1); a.add_argument('--days', type=int, default=7)
    a = sp.add_parser('timestamp'); a.add_argument('--snapshot', required=True); a.add_argument('--out', required=True); a.add_argument('--version', type=int, default=1); a.add_argument('--days', type=int, default=1); a.add_argument('--log')
    a = sp.add_parser('log-append'); a.add_argument('--log', required=True); a.add_argument('--targets', required=True)
    a = sp.add_parser('log-proof'); a.add_argument('--log', required=True); a.add_argument('--from', dest='frm', type=int, required=True); a.add_argument('--out', required=True)
    a = sp.add_parser('log-inclusion'); a.add_argument('--log', required=True); a.add_argument('--targets', required=True); a.add_argument('--out', required=True)
    a = sp.add_parser('sign'); a.add_argument('--file', required=True); a.add_argument('--key', required=True); a.add_argument('--append', action='store_true')
    a = sp.add_parser('verify'); a.add_argument('--root', required=True); a.add_argument('--file'); a.add_argument('--role')
    a = sp.add_parser('release-keys'); a.add_argument('--root', required=True); a.add_argument('--out', required=True)
    a = sp.add_parser('fingerprints'); a.add_argument('--root', required=True); a.add_argument('--keys', required=True); a.add_argument('--out', required=True)
    a = sp.add_parser('minver'); a.add_argument('--key', required=True); a.add_argument('--seq', type=int, required=True); a.add_argument('--min', dest='mn', type=int, required=True)
    a.add_argument('--deadline', type=int, required=True); a.add_argument('--issued', type=int); a.add_argument('--out', required=True)
    A = ap.parse_args(argv)
    try:
        if A.cmd == 'keygen': keygen(A.out, A.name)
        elif A.cmd == 'root-new': root_new(A.root.split(','), A.targets, A.snapshot, A.timestamp, A.out, A.version, A.days, A.consistent)
        elif A.cmd == 'root-rotate':
            def ch(r): r.revoke_key(A.drop, Root.type); r.add_key(pub(A.add), Root.type)
            root_next(A.old, A.out, ch)
        elif A.cmd == 'halt':
            def ch(r):
                d = r.unrecognized_fields.setdefault('custom', {}).setdefault('deepnile', {})
                h = d.setdefault('halted', [])
                if A.version not in h: h.append(A.version)
            root_next(A.old, A.out, ch)
        elif A.cmd == 'targets': targets(A.files.split(',') if A.files else [], A.version, A.pv, A.stage, A.out, A.meta_version, A.minver, A.kind, A.days, A.units or None,
                                          [x for x in A.prev.split(',') if x], A.set, A.form, A.set_files, A.cuda, A.cuda_sums)
        elif A.cmd == 'cuda-set': cuda_set(A.form, A.redist, A.cccl, A.ggml, A.ggml_files, A.out)
        elif A.cmd == 'advance': advance(A.old, A.stage, A.out, [x for x in A.means.split(',') if x], A.prev or None, A.ratio, A.hold_h, A.override or None)
        elif A.cmd == 'snapshot': snapshot(A.targets, A.out, A.version, A.days)
        elif A.cmd == 'timestamp': timestamp(A.snapshot, A.out, A.version, A.days, A.log)
        elif A.cmd == 'log-append': log_append(A.log, A.targets)
        elif A.cmd == 'log-proof': log_proof(A.log, A.frm, A.out)
        elif A.cmd == 'log-inclusion': log_inclusion(A.log, A.targets, A.out)
        elif A.cmd == 'sign': sign(A.file, A.key, A.append)
        elif A.cmd == 'verify': verify(A.root, A.file, A.role)
        elif A.cmd == 'release-keys': release_keys(A.root, A.out)
        elif A.cmd == 'fingerprints': fingerprints(A.root, A.keys.split(','), A.out)
        elif A.cmd == 'minver': minver(A.key, A.seq, A.mn, A.deadline, A.issued if A.issued is not None else int(datetime.now(timezone.utc).timestamp()), A.out)
        return 0
    except Refused as r:
        print('REFUSED: %s' % r); return 2
    except Exception as x:   # a signature or threshold that does not verify, a damaged file
        print('FAILED: %s: %s' % (type(x).__name__, x)); return 1

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
