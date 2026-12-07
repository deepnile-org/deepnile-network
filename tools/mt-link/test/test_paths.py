# mt-node v9.6g (round 370; open item G.35; docs\link-spec.md 10): a path holding letters outside the system's ANSI code
# page (Arabic in a Windows account's name, so in its %LOCALAPPDATA%, where the program keeps keys\device.key) is taken and
# opened as given, or the node stops at its start with a clear line: never a silent other path. Every key here is made
# here (throwaway seeds from os.urandom, a throwaway secret); nothing reads the lab's own keys (downloads\ is never read);
# no seed or secret is printed, only public keys. Two folders under each root: "plain" and one named with Arabic letters
# and a space ("مجلد تجربة"); in each:
#   PA1 --make-keys F: exit 0, F at its exact path (looked at by its real name; in the Arabic folder F's own name is
#       Arabic too), nothing else made in the folder
#   PA2 --device-key F --show-keys on a seed file made here; PA2d (Windows) the same seed in DPAPI form ("DNK1" 'D', as
#       the program's engine writes keys\device.key): exit 0, two lines, the same two public keys as the plain folder's
#   PA3 a node: --device-key F (missing: the node makes it) --dir D --dir-own O --dir-cards C --dir-evidence E --open: its
#       control port answers; F, D\pub, D\hints, D\dir.lock, C and E made at their exact paths; quit
#   PA3b (the Arabic folder) the dir folders alone there, the key at the plain folder's: as PA3
#   PA4 a node with --secret-file S (a throwaway secret): its control port answers; quit
#   PA5 nothing made outside the two folders (the root holds them and nothing else; the nodes' cwd is the root)
# Windows, v9.6g and later:
#   PA6 an argument holding a lone UTF-16 surrogate (a name Windows allows that UTF-8 cannot hold): refused at the start,
#       exit 2, its line names link-spec 10, nothing made
#   PA7 the selftest's paths line: ok, GetACP 65001 (Windows 10 1903 and later honour the binary's manifest)
# --old EXE: the same source built without its manifest (the stand-in for a Windows before 10 1903, which ignores it):
#   OL1 its selftest's paths line says WRONG (this Windows honours a manifest that build lacks)
#   OL2 the Arabic folder's PA1-PA4 each refused at the start, exit 2, the line naming link-spec 10, nothing made
#   OL3 the plain folder's PA1-PA4 pass
# Before v9.6g (G.35's proof, round 370's run B): the plain folder passes and the Arabic one fails; PA6, PA7 not asked.
#   python test_paths.py BIN [--old EXE] [--out DIR]
# Its ports: 37300-37319 (no other test uses them). About a minute. Every process at the idle priority (Windows), on
# loopback only (--bind 127.0.0.1, --stun none, --dht-boot off, MTL_NO_V6). Written 24 Nov (round 370).
import argparse, os, re, socket, subprocess, sys, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', default=''); ap.add_argument('--out', default='')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); OLD = os.path.abspath(A.old) if A.old else ''; HERE = os.path.dirname(os.path.abspath(__file__))
WIN = os.name == 'nt'; IDLE = 0x00000040 if WIN else 0   # IDLE_PRIORITY_CLASS
AR = 'مجلد تجربة'   # "folder test": Arabic letters and a space
AR_KEY = 'مفتاح'                       # "key": PA1's file name in the Arabic folder
OUT = os.path.abspath(A.out) if A.out else os.path.join(HERE, 'paths-' + time.strftime('%H%M%S'))
os.makedirs(OUT, exist_ok=True); LOGS = os.path.join(OUT, 'logs'); os.makedirs(LOGS, exist_ok=True)
RES = []; procs = []

def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def shown(s): return s.encode('ascii', 'backslashreplace').decode('ascii')   # (what a line holds, printable on any console)
def tail(lg): return ' | '.join([l.strip() for l in lg.splitlines() if l.strip()][-2:])   # (a node's last two lines: why it stopped)
def env_clean():
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_') or k.startswith('MT_BLOCK_'): e.pop(k)
    e.update({'MTL_TEST': '1', 'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1'}); return e
def run(b, args, cwd, timeout=60):
    r = subprocess.run([b] + args, capture_output=True, timeout=timeout, env=env_clean(), cwd=cwd, creationflags=IDLE)
    return r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')
def version(b):
    try: st = run(b, ['--selftest'], OUT, 300)
    except Exception as x: return (0, 0, ''), (-1, '', str(x))
    m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', st[1]); return ((int(m.group(1)), int(m.group(2)), m.group(3)) if m else (0, 0, '')), st
def ctl(port, line):
    try: s = socket.create_connection(('127.0.0.1', port), timeout=2)
    except OSError: return ''
    try:
        s.sendall((line + '\n').encode()); r = b''
        while True:
            d = s.recv(8000)
            if not d: break
            r += d
        return r.decode('utf-8', 'replace')
    except OSError: return ''
    finally: s.close()
def node(b, args, cwd, ctlp, log):   # (exit code or None while it runs, its first status answer, its log)
    p = subprocess.Popen([b, '--udp', str(ctlp + 1), '--ctl', '127.0.0.1:%d' % ctlp, '--bind', '127.0.0.1', '--stun', 'none', '--dht-boot', 'off',
                          '--relay-offer', 'off'] + args, stdout=open(log, 'wb'), stderr=subprocess.STDOUT, env=env_clean(), cwd=cwd, creationflags=IDLE)
    procs.append(p); up = ''; t0 = time.time()
    while time.time() - t0 < 20 and p.poll() is None and not up:
        up = ctl(ctlp, 'status')
        if not up: time.sleep(0.2)
    rc = p.poll()
    if rc is None:
        ctl(ctlp, 'quit')
        try: p.wait(15)
        except subprocess.TimeoutExpired: p.kill(); p.wait()
    return rc, up, open(log, 'rb').read().decode('utf-8', 'replace')
def dpapi_protect(b):   # CryptProtectData, this Windows user (CRYPTPROTECT_UI_FORBIDDEN), as test_devicekey.py's DK8
    import ctypes, ctypes.wintypes as wt
    class BLOB(ctypes.Structure): _fields_ = [('cbData', wt.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(b, len(b)); i = BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))); o = BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(i), ctypes.c_wchar_p('DeepNile test'), None, None, None, 1, ctypes.byref(o)): return None
    r = ctypes.string_at(o.pbData, o.cbData); ctypes.windll.kernel32.LocalFree(o.pbData); return r
def refused(rc, e): return rc == 2 and 'link-spec 10' in e
def keys_of(o):
    o = o.replace('\r\n', '\n')   # (Windows' text mode: CR LF)
    d = re.search(r'^device key ([0-9a-f]{64})$', o, re.M); l = re.search(r'^link key ([0-9a-f]{64})$', o, re.M)
    return (d.group(1), l.group(1)) if d and l and len(o.splitlines()) == 2 else None

SEED = os.urandom(32); SEED_HEX = SEED.hex()   # (one throwaway seed for every folder: the same two public keys expected)
DP = dpapi_protect(SEED) if WIN else None
def suite(b, root, tag, port0, want):   # want: 'pass' (every case passes), 'refuse' (the Arabic folder refused at the start)
    os.makedirs(root, exist_ok=True); got = {}
    for kind, fold, stem in (('plain', 'plain', 'made'), ('arabic', AR, AR_KEY)):
        F = os.path.join(root, fold); os.makedirs(F, exist_ok=True); L = lambda n: os.path.join(LOGS, '%s-%s-%s' % (tag, kind, n))
        ref = want == 'refuse' and kind == 'arabic'; nm = '%s %s' % (tag, kind)
        def judge(case, ok_pass, rc, e, extra=''):
            ok = refused(rc, e) if ref else ok_pass
            check('%s %s' % (case, nm), ok, ('%sexit %d; %s' % ('(refusal wanted) ' if ref else '', rc, shown(e.strip()[:150]))) + extra)
        # PA1
        f1 = os.path.join(F, stem + '.x25519'); before = set(os.listdir(F)); rc, o, e = run(b, ['--make-keys', f1], root)
        made = set(os.listdir(F)) - before
        judge('PA1', rc == 0 and os.path.isfile(f1) and made == {stem + '.x25519'}, rc, e, '; made: %s' % shown(', '.join(sorted(made)) or 'nothing'))
        if ref: check('PA1n %s' % nm, not made, 'nothing made: %s' % shown(', '.join(sorted(made)) or 'nothing'))
        # PA2, PA2d
        f2 = os.path.join(F, 'dev.key'); open(f2, 'w').write(SEED_HEX + '\n')
        rc, o, e = run(b, ['--device-key', f2, '--show-keys'], root); k = keys_of(o); got[(kind, 'PA2')] = k
        judge('PA2', rc == 0 and k is not None and SEED_HEX not in o + e, rc, e, '; keys %s' % ('%s.. %s..' % (k[0][:16], k[1][:16]) if k else '-'))
        if DP is not None:
            f2d = os.path.join(F, 'dev.dpapi'); open(f2d, 'wb').write(b'DNK1D' + DP)
            rc, o, e = run(b, ['--device-key', f2d, '--show-keys'], root); kd = keys_of(o); got[(kind, 'PA2d')] = kd
            judge('PA2d', rc == 0 and kd is not None and kd == k, rc, e, '; the same keys as the seed file: %s' % (kd == k and kd is not None))
        # PA3
        f3 = os.path.join(F, 'node.key'); D3, O3, C3, E3 = (os.path.join(F, n) for n in ('dir', 'own', 'cards', 'evidence')); os.makedirs(O3, exist_ok=True)
        before = set(os.listdir(F))
        rc, up, lg = node(b, ['--device-key', f3, '--dir', D3, '--dir-own', O3, '--dir-cards', C3, '--dir-evidence', E3, '--open', '--dir-kind', '1', '--dir-dmin', '0'], root, port0, L('pa3.out'))
        want3 = [f3, os.path.join(D3, 'pub'), os.path.join(D3, 'hints'), os.path.join(D3, 'dir.lock'), C3, E3]; there = [os.path.exists(x) for x in want3]
        made = set(os.listdir(F)) - before
        judge('PA3', rc is None and bool(up) and all(there), rc if rc is not None else 0, '' if rc is None else tail(lg),
              '; %s; made at their paths: %d of %d' % ('its control port answered' if up else 'no answer from its control port', sum(there), len(there)))
        if ref: check('PA3n %s' % nm, not made, 'nothing made: %s' % shown(', '.join(sorted(made)) or 'nothing'))
        if kind == 'arabic':   # PA3b: the dir folders alone at the Arabic path (the key at the plain folder's, made by its PA3)
            fk = os.path.join(root, 'plain', 'node.key'); D3b, C3b, E3b = (os.path.join(F, n) for n in ('dir2', 'cards2', 'evidence2')); before = set(os.listdir(F))
            rc, up, lg = node(b, ['--device-key', fk, '--dir', D3b, '--dir-own', O3, '--dir-cards', C3b, '--dir-evidence', E3b, '--open', '--dir-kind', '1', '--dir-dmin', '0'], root, port0 + 4, L('pa3b.out'))
            want3 = [os.path.join(D3b, 'pub'), os.path.join(D3b, 'hints'), os.path.join(D3b, 'dir.lock'), C3b, E3b]; there = [os.path.exists(x) for x in want3]
            made = set(os.listdir(F)) - before
            judge('PA3b', rc is None and bool(up) and all(there), rc if rc is not None else 0, '' if rc is None else tail(lg),
                  '; %s; made at their paths: %d of %d' % ('its control port answered' if up else 'no answer from its control port', sum(there), len(there)))
            if ref: check('PA3bn %s' % nm, not made, 'nothing made: %s' % shown(', '.join(sorted(made)) or 'nothing'))
        # PA4
        f4 = os.path.join(F, 'secret.txt'); open(f4, 'w').write(os.urandom(16).hex() + '\n')
        rc, up, lg = node(b, ['--secret-file', f4], root, port0 + 2, L('pa4.out'))
        judge('PA4', rc is None and bool(up), rc if rc is not None else 0, '' if rc is None else tail(lg), '; %s' % ('its control port answered' if up else 'no answer from its control port'))
    # PA2's keys the same in both folders (one seed)
    kp, ka = got.get(('plain', 'PA2')), got.get(('arabic', 'PA2'))
    if want == 'pass': check('PA2= %s' % tag, kp is not None and kp == ka, 'the Arabic folder\'s keys equal the plain folder\'s: %s' % (kp == ka and kp is not None))
    # PA5
    extra = set(os.listdir(root)) - {'plain', AR}
    check('PA5 %s' % tag, not extra, 'nothing else in the root: %s' % shown(', '.join(sorted(extra)) or 'nothing'))

try:
    V, ST = version(BIN); V_TXT = 'v%d.%d%s' % V
    new = V >= (9, 6, 'g'); print('test_paths: %s is mt-node %s%s' % (shown(BIN), V_TXT, '' if new else ' (before v9.6g: G.35\'s proof, the Arabic folder expected to fail)'), flush=True)
    suite(BIN, os.path.join(OUT, 'new'), 'new', 37300, 'pass')
    if WIN and new:
        # PA6: a lone surrogate (Windows takes it in a name; UTF-8 cannot hold it): refused at the start, nothing made
        F = os.path.join(OUT, 'new', 'plain'); before = set(os.listdir(F)); f6 = os.path.join(F, 'lone\ud800.x25519')
        try: rc, o, e = run(BIN, ['--make-keys', f6], OUT)
        except (UnicodeError, ValueError, OSError) as x: rc, o, e = -1, '', 'not started here: %s' % x
        made = set(os.listdir(F)) - before
        check('PA6', refused(rc, e) and not made, 'exit %d; %s; made: %s' % (rc, shown(e.strip()[:160]), shown(', '.join(sorted(made)) or 'nothing')))
        pl = next((l for l in ST[1].splitlines() if l.startswith('selftest: paths ')), '')
        check('PA7', ' ok ' in pl + ' ' and 'WRONG' not in pl and '65001' in pl, shown(pl[:200]) or '(no paths line)')
    if OLD:
        VO, STO = version(OLD)
        pl = next((l for l in STO[1].splitlines() if l.startswith('selftest: paths ')), '')
        check('OL1', 'WRONG' in pl, shown(pl[:220]) or '(no paths line)')
        print('OL2 and OL3: the suite on %s (built without its manifest)' % shown(OLD), flush=True)
        suite(OLD, os.path.join(OUT, 'old'), 'old', 37310, 'refuse')
finally:
    for p in procs:
        if p.poll() is None: p.kill()
n_ok = sum(1 for _, ok in RES if ok)
print('test_paths: %d of %d pass (%s); the folders: %s' % (n_ok, len(RES), V_TXT if 'V_TXT' in dir() else '?', shown(OUT)), flush=True)
if 'new' in dir() and not new:
    pa = [ok for n, ok in RES if n.endswith(' new plain')]; ar = [ok for n, ok in RES if n.endswith(' new arabic')]
    print('G.35: the plain folder %s, the Arabic folder %s' % ('passes' if pa and all(pa) else 'FAILS TOO', 'fails (proven)' if ar and not any(ar) else ('fails in part' if ar and not all(ar) else 'PASSES (not proven)')), flush=True)
if RES and n_ok == len(RES): print('ALL PASS', flush=True)   # (round 432, tests owed T123: run_list's rule)
sys.exit(0 if RES and n_ok == len(RES) else 1)
