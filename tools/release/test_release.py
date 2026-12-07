# The signed updates' tests (plan 05's 05.9; docs\update-trust-spec.md 3b-3d): test keys made in a temporary folder
# OUTSIDE the repository (UT-I6), a local HTTP mirror, nothing published. Runs with tools\release\.venv's Python.
#   tools\release\.venv\Scripts\python.exe tools\release\test_release.py
# UP1 a release made and signed with test keys: the updater refreshes, verifies, installs; release-keys.txt written
# UP2 a target changed after signing: refused; targets.json signed by another key: refused; an expired timestamp: refused
# UP3 root rotated (key 3 dropped): v1 -> v2 signed by keys 1 and 2 taken; a v3 signed by key 1 alone refused
# UP5 keygen into the source tree: refused (UT-I6)
# UP6 the install check (4f, decision 131): a changed target put back, a foreign ggml library moved aside, nothing else
# UP8 an older version over the installed one: refused (UT-I2)
# UP9 the targets in the public log (4d, UT-I8): in it installed; not in it, or the log gone, refused; none: --require-log
# (UP4, mt-block taking a statement by a key of release-keys.txt, joins the block suite's N2 with 05.9's mt-block part.)
import http.server, json, os, shutil, subprocess, sys, tempfile, threading
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
PY = sys.executable; REL = os.path.join(HERE, 'dn_release.py'); UPD = os.path.join(REPO, 'tools', 'fetch', 'dn_update.py')
RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
T = tempfile.mkdtemp(prefix='dn-release-'); K = os.path.join(T, 'keys'); M = os.path.join(T, 'mirror'); TG = os.path.join(M, 'targets')
os.makedirs(TG)
ENV = dict(os.environ); ENV['DN_RELEASE_PASS'] = 'a test passphrase, never a real one'
def rel(*a):
    r = subprocess.run([PY, REL] + list(a), capture_output=True, text=True, env=ENV); return r.returncode, r.stdout + r.stderr
def upd(meta, *a):
    r = subprocess.run([PY, UPD, '--metadata-dir', meta, '--mirror', 'http://127.0.0.1:%d/' % PORT, '--targets-url', 'http://127.0.0.1:%d/targets/' % PORT] + list(a),
                       capture_output=True, text=True, env=ENV); return r.returncode, r.stdout + r.stderr
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory=M, **k)
    def log_message(s, *a): pass
srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H); PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def kp(n): return os.path.join(K, n + '.key')
def pp(n): return os.path.join(K, n + '.pub.json')
def publish(name, src): shutil.copyfile(src, os.path.join(M, name))
def client(name):   # a device's metadata folder with the shipped root v1
    d = os.path.join(T, 'client-' + name); os.makedirs(d); shutil.copyfile(os.path.join(T, 'root-v1.json'), os.path.join(d, 'root.json')); return d
try:
    for n in ('root1', 'root2', 'root3', 'root4', 'targets', 'snapshot', 'timestamp', 'other'): rel('keygen', '--out', K, '--name', n)
    root = os.path.join(T, 'root-v1.json')
    rel('root-new', '--root', ','.join(pp(n) for n in ('root1', 'root2', 'root3')), '--targets', pp('targets'), '--snapshot', pp('snapshot'), '--timestamp', pp('timestamp'), '--out', root)
    rel('sign', '--file', root, '--key', kp('root1')); rel('sign', '--file', root, '--key', kp('root2'), '--append')
    payload = os.path.join(T, 'mt-node-test.exe'); open(payload, 'wb').write(b'MZ a test payload, not a program' * 100)
    shutil.copyfile(payload, os.path.join(TG, 'mt-node-test.exe'))
    def make_release(tver, sver, tsver, tkey='targets', ts_days='1', ver='9.4.0'):
        t = os.path.join(T, 'targets.json'); s = os.path.join(T, 'snapshot.json'); ts = os.path.join(T, 'timestamp.json')
        rel('targets', '--files', 'mt-node-test.exe=' + payload, '--version', ver, '--pv', '1', '--stage', '1.0', '--out', t, '--meta-version', str(tver))
        rel('sign', '--file', t, '--key', kp(tkey))
        rel('snapshot', '--targets', t, '--out', s, '--version', str(sver)); rel('sign', '--file', s, '--key', kp('snapshot'))
        rel('timestamp', '--snapshot', s, '--out', ts, '--version', str(tsver), '--days', ts_days); rel('sign', '--file', ts, '--key', kp('timestamp'))
        publish('targets.json', t); publish('snapshot.json', s); publish('timestamp.json', ts)
    publish('1.root.json', root); make_release(1, 1, 1)
    # UP1
    c1 = client('1'); inst = os.path.join(T, 'install1'); rk = os.path.join(T, 'release-keys.txt')
    rc, o = upd(c1, '--store', os.path.join(T, 'store1'), '--install', inst, '--release-keys', rk)
    tk = json.load(open(pp('targets')))['keyval']['public']
    ok1 = rc == 0 and open(os.path.join(inst, 'mt-node-test.exe'), 'rb').read() == open(payload, 'rb').read() and open(rk).read().strip() == tk
    check('UP1 a signed release: refreshed, verified, installed; release-keys.txt holds the targets key', ok1, '(exit %d)' % rc)
    # UP6 (update-trust-spec 4f, decision 131) the install check: a target's bytes changed and a foreign ggml library put
    # beside it: exit 4, the target's bytes back (from the store), the foreign file in aside\, another file untouched;
    # again: exit 0; offline (no mirror given): exit 0
    s1 = os.path.join(T, 'store1'); tgt = os.path.join(inst, 'mt-node-test.exe')
    open(tgt, 'ab').write(b'tampered'); open(os.path.join(inst, 'ggml-foo.dll'), 'wb').write(b'not ours'); open(os.path.join(inst, 'notes.txt'), 'w').write('keep me')
    rc6, o6 = upd(c1, '--store', s1, '--check-install', inst)
    moved = [os.path.join(dp, n) for dp, _, fs in os.walk(os.path.join(inst, 'aside')) for n in fs]
    ok6 = (rc6 == 4 and open(tgt, 'rb').read() == open(payload, 'rb').read() and not os.path.exists(os.path.join(inst, 'ggml-foo.dll'))
           and any(m.endswith('ggml-foo.dll') for m in moved) and open(os.path.join(inst, 'notes.txt')).read() == 'keep me' and os.path.exists(os.path.join(inst, 'release-targets.json')))
    rc6b, o6b = upd(c1, '--store', s1, '--check-install', inst)
    r6c = subprocess.run([PY, UPD, '--metadata-dir', c1, '--store', s1, '--check-install', inst], capture_output=True, text=True, env=ENV)
    check('UP6 the install check: a changed target put back, a foreign library moved aside, nothing else touched; again 0; offline 0',
          ok6 and rc6b == 0 and r6c.returncode == 0, '(exits %d %d %d)' % (rc6, rc6b, r6c.returncode))
    # UP2: a changed target; targets signed by another key; an expired timestamp
    open(os.path.join(TG, 'mt-node-test.exe'), 'ab').write(b'x'); rc_a, o_a = upd(client('2a'), '--store', os.path.join(T, 'store2a'))
    shutil.copyfile(payload, os.path.join(TG, 'mt-node-test.exe'))
    make_release(2, 2, 2, tkey='other'); rc_b, o_b = upd(client('2b'), '--store', os.path.join(T, 'store2b'))
    make_release(3, 3, 3, ts_days='-1'); rc_c, o_c = upd(client('2c'), '--store', os.path.join(T, 'store2c'))
    check('UP2 a changed target, targets by another key, an expired timestamp: each refused, nothing installed',
          rc_a == 2 and rc_b == 2 and rc_c == 2 and 'no fresh metadata' in o_c, '(exits %d %d %d)' % (rc_a, rc_b, rc_c))
    make_release(4, 4, 4)
    # UP8 (UT-I2, the audit's finding 6) a signed release of an OLDER version (9.3.0) over the installed 9.4.0: refused,
    # the installed file untouched
    before8 = open(os.path.join(inst, 'mt-node-test.exe'), 'rb').read()
    make_release(5, 5, 5, ver='9.3.0'); rc8, o8 = upd(c1, '--store', os.path.join(T, 'store1'), '--install', inst)
    check('UP8 an older version (9.3.0) over the installed 9.4.0: refused, the installed file untouched',
          'older than the installed' in o8 and open(os.path.join(inst, 'mt-node-test.exe'), 'rb').read() == before8, '(exit %d)' % rc8)
    # UP9 (4d, UT-I8, the audit's finding 4) the targets in the public log: (a) a signed targets.json appended to the log
    # and its inclusion proof published: installed, the head kept; (b) a newer targets.json NOT in the log (the old proof
    # served): refused; (c) a timestamp with no log head after a head was kept: refused; (d) a fresh device and a release
    # with no log: goes on ("LOG: none"), refused with --require-log
    LOG = os.path.join(T, 'log.json')
    def make_logged(tver, sver, tsver, in_log=True, with_head=True):
        t = os.path.join(T, 'targets.json'); s = os.path.join(T, 'snapshot.json'); ts = os.path.join(T, 'timestamp.json')
        rel('targets', '--files', 'mt-node-test.exe=' + payload, '--version', '9.4.0', '--pv', '1', '--stage', '1.0', '--out', t, '--meta-version', str(tver))
        rel('sign', '--file', t, '--key', kp('targets'))
        if in_log: rel('log-append', '--log', LOG, '--targets', t)
        rel('snapshot', '--targets', t, '--out', s, '--version', str(sver)); rel('sign', '--file', s, '--key', kp('snapshot'))
        rel('timestamp', '--snapshot', s, '--out', ts, '--version', str(tsver), '--days', '1', *(['--log', LOG] if with_head else [])); rel('sign', '--file', ts, '--key', kp('timestamp'))
        publish('targets.json', t); publish('snapshot.json', s); publish('timestamp.json', ts)
        if with_head and in_log:
            os.makedirs(os.path.join(M, 'log'), exist_ok=True)
            rel('log-inclusion', '--log', LOG, '--targets', t, '--out', os.path.join(M, 'log', 'inclusion-%d.json' % len(json.load(open(LOG))['leaves'])))
    make_logged(7, 7, 7); c9 = client('9'); i9 = os.path.join(T, 'install9')
    rc9a, o9a = upd(c9, '--store', os.path.join(T, 'store9'), '--install', i9)
    ok9a = rc9a == 0 and os.path.exists(os.path.join(c9, 'log-head.json')) and os.path.exists(os.path.join(i9, 'mt-node-test.exe'))
    make_logged(8, 8, 8, in_log=False); rc9b, o9b = upd(c9, '--store', os.path.join(T, 'store9'), '--install', i9)
    make_logged(9, 9, 9, with_head=False); rc9c, o9c = upd(c9, '--store', os.path.join(T, 'store9'), '--install', i9)
    c9d = client('9d'); rc9d, o9d = upd(c9d, '--store', os.path.join(T, 'store9d')); c9e = client('9e'); rc9e, o9e = upd(c9e, '--store', os.path.join(T, 'store9e'), '--require-log')
    check('UP9 the targets in the public log: in it installed; not in it refused; the log gone refused; none: on, or refused with --require-log',
          ok9a and rc9b == 2 and 'not in the public log' in o9b and rc9c == 2 and 'disappeared' in o9c and rc9d == 0 and 'LOG: none' in o9d and rc9e == 2,
          '(exits %d %d %d %d %d)' % (rc9a, rc9b, rc9c, rc9d, rc9e))
    make_release(10, 10, 10)
    # UP3: root v2 without key 3 (signed by keys 1 and 2 of v1, which are v2's too); then v3 signed by key 1 alone
    r2 = os.path.join(T, 'root-v2.json'); rel('root-rotate', '--old', root, '--drop', json.load(open(pp('root3')))['keyid'], '--add', pp('root4'), '--out', r2)
    rel('sign', '--file', r2, '--key', kp('root1')); rel('sign', '--file', r2, '--key', kp('root2'), '--append'); publish('2.root.json', r2)
    c3 = client('3'); rc_d, o_d = upd(c3, '--store', os.path.join(T, 'store3'))
    v_after = json.load(open(os.path.join(c3, 'root.json')))['signed']['version']
    r3 = os.path.join(T, 'root-v3.json'); rel('halt', '--old', r2, '--version', '0.0.1', '--out', r3); rel('sign', '--file', r3, '--key', kp('root1')); publish('3.root.json', r3)
    rc_e, o_e = upd(c3, '--store', os.path.join(T, 'store3'))
    check('UP3 root v2 (key 3 dropped, signed by keys 1 and 2) taken; v3 signed by key 1 alone refused',
          rc_d == 0 and v_after == 2 and rc_e == 2, '(v2: exit %d, the root now v%d; v3: exit %d)' % (rc_d, v_after, rc_e))
    # UP5
    rc_f, o_f = rel('keygen', '--out', os.path.join(REPO, 'x-keys-must-not-exist'), '--name', 'k')
    check('UP5 a key into the source tree refused (UT-I6)', rc_f == 2 and 'never written under' in o_f and not os.path.exists(os.path.join(REPO, 'x-keys-must-not-exist')), '(exit %d)' % rc_f)
finally:
    srv.shutdown(); shutil.rmtree(T, ignore_errors=True)   # (this test's own temporary folder and test keys, outside the source tree)
k = sum(RES); print('== %d of %d checks pass' % (k, len(RES)))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)   # (round 313: it said 1 of 4 with exit 0; a failure is an exit code too)
