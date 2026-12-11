# The device's update states (plan 05's 05.10; docs\update-trust-spec.md 4, 4c): the runner (tools\run\dn_run.py) with
# stand-in releases made here, in a temporary folder outside the repository. Test switches: DN_RUN_TEST_SCALE 0.2 (the
# 120 s drain is 24 s), DN_RUN_TEST_MINUTE_S 1 (the hour of trial is 60 s, the crash window 10 s).
#   tools\release\.venv\Scripts\python.exe tools\release\test_update.py      (~4 minutes)
# UD1 the cohort: a device with u < 0.01 is inside stage 0.01, one with u > 0.01 is not, both inside 1.0 (4c)
# UD2 the next release's selftest fails: ROLLED_BACK, the current one serving, the reason in the state
# UD3 the next release crashes 3 times within 10 minutes: ROLLED_BACK
# UD4 a release CURRENT after its hour; then a halt naming it: back to the one before
# UD8 an older version staged: refused (UT-I2); UD9 a stale yes (another version's) is no yes, a yes used once (UT-I9)
# (UD5 a forked log: tools\fetch\merkle.py's selfcheck and dn_update.py's fork check; UD6 in the block suite; UD7 two builds
#  of one commit: the end campaign, docs\end-tests.md.)
import json, os, secrets, shutil, socket, subprocess, sys, tempfile, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'tools', 'fetch'))
import dn_update
PY = sys.executable; RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
T = tempfile.mkdtemp(prefix='dn-update-')
ENV = dict(os.environ); ENV.update({'DN_RUN_TEST_SCALE': '0.2', 'DN_RUN_TEST_MINUTE_S': '1', 'DN_RUN_TEST_PAUSE_S': '4'})
DUMMY = os.path.join(REPO, 'tools', 'run', 'dummy_server.py')
def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
def release(d, v, mode='normal', arg='', selftest_ok=True):   # a stand-in release: its server and its selftest
    r = os.path.join(d, 'releases', v); os.makedirs(r, exist_ok=True)
    shutil.copyfile(DUMMY, os.path.join(r, 'srv.py'))
    open(os.path.join(r, 'mode.txt'), 'w').write(mode + ' ' + arg)
    open(os.path.join(r, 'selftest.py'), 'w').write('import sys; print("selftest of %s"); sys.exit(%d)\n' % (v, 0 if selftest_ok else 1))
def state(d): return json.load(open(os.path.join(d, 'update.state')))
def wait_state(d, want, cap):
    t0 = time.time()
    while time.time() - t0 < cap:
        try:
            if state(d)['state'] == want: return round(time.time() - t0, 1)
        except (OSError, ValueError): pass
        time.sleep(0.5)
    return None
def runner(tag, first, port, modes):
    d = os.path.join(T, tag); os.makedirs(d, exist_ok=True)
    for v, (m, a, ok) in modes.items(): release(d, v, m, a, ok)
    offer = os.path.join(d, 'offer.json'); json.dump({'v': 1, 'seq': 1, 'places': 4}, open(offer, 'w'))
    # the server reads its mode from its release folder: one command for every version
    # P157m: '/' (Windows takes it too); the backslash made a file name of 'mode.txt' on the Mac, whose stand-in server
    # then never started (UD4 failed there; UD2 and UD3 passed by their failures' accident)
    cmd = [PY, '-c', "import os,sys,subprocess; m=open(r'{release}/mode.txt').read().split(); sys.exit(subprocess.call([sys.executable, r'{release}/srv.py', '%d'] + m))" % port]
    cfg = {'servers': [{'name': 'node', 'cmd': cmd, 'check': 'tcp 127.0.0.1:%d' % port, 'start_s': 2, 'stop': 'tcp 127.0.0.1:%d stop' % port}],
           'release': {'dir': d, 'server': 'node', 'offer': offer, 'version': first, 'selftest': [PY, '{release}/selftest.py']}}
    json.dump(cfg, open(os.path.join(d, 'cfg.json'), 'w'))
    p = subprocess.Popen([PY, os.path.join(REPO, 'tools', 'run', 'dn_run.py'), os.path.join(d, 'cfg.json'), '--lock', os.path.join(d, 'lock'), '--log', os.path.join(d, 'log.txt')], env=ENV)
    time.sleep(3); return d, p, offer
def stage(d, v): json.dump({'version': v}, open(os.path.join(d, 'staged.json'), 'w'))
procs = []
try:
    # UD1
    def ground(below):
        while True:
            k = secrets.token_hex(32)
            if (dn_update.cohort(k) < 0.01) == below: return k
    a, b = ground(True), ground(False)
    check('UD1 the cohort: u < 0.01 inside stage 0.01, u > 0.01 outside it, both inside 1.0 (4c)',
          dn_update.cohort(a) < 0.01 <= dn_update.cohort(b) < 1.0, '(%.4f, %.4f)' % (dn_update.cohort(a), dn_update.cohort(b)))
    # UD2: the next release's selftest fails
    d, p, offer = runner('ud2', '1.0', free_port(), {'1.0': ('normal', '', True), '1.1': ('normal', '', False)}); procs.append(p)
    stage(d, '1.1'); t = wait_state(d, 'ROLLED_BACK', 60)
    s2 = state(d) if t is not None else {}
    check('UD2 the selftest of 1.1 fails: ROLLED_BACK to 1.0, the reason kept, the offer\'s places back',
          t is not None and s2.get('current') == '1.0' and 'selftest' in s2.get('why', '') and json.load(open(offer)).get('places') == 4, '(after %s s; %s)' % (t, s2.get('why')))
    p.terminate(); p.wait(15)
    # UD3: the next release crashes three times within 10 minutes
    d, p, offer = runner('ud3', '1.0', free_port(), {'1.0': ('normal', '', True), '1.2': ('exit', '0.3', True)}); procs.append(p)
    stage(d, '1.2'); t = wait_state(d, 'ROLLED_BACK', 90)
    s3 = state(d) if t is not None else {}
    check('UD3 1.2 crashes three times within 10 minutes: ROLLED_BACK to 1.0', t is not None and s3.get('current') == '1.0' and 'crashes' in s3.get('why', ''), '(after %s s; %s)' % (t, s3.get('why')))
    p.terminate(); p.wait(15)
    # UD4: 1.3 CURRENT after its hour (60 s here); then a halt naming it: back to 1.0
    d, p, offer = runner('ud4', '1.0', free_port(), {'1.0': ('normal', '', True), '1.3': ('normal', '', True)}); procs.append(p)
    stage(d, '1.3'); t1 = wait_state(d, 'TRYING', 60)
    t2 = None
    if t1 is not None:
        t0 = time.time()
        while time.time() - t0 < 120:
            if state(d).get('state') == 'CURRENT' and state(d).get('current') == '1.3': t2 = round(time.time() - t0, 1); break
            time.sleep(0.5)
    json.dump({'version': '1.3'}, open(os.path.join(d, 'halt.json'), 'w')); time.sleep(5)
    s4 = state(d)
    check('UD4 1.3 CURRENT after its trial; a halt naming it: back to 1.0', t2 is not None and s4.get('current') == '1.0' and s4.get('why') == 'halt', '(trying after %s s, current after %s s more; now %s)' % (t1, t2, s4.get('current')))
    p.terminate(); p.wait(15)
    # UD8 (UT-I2, the audit's finding 6) an older version staged over the current one: refused, never DRAINING
    d, p, offer = runner('ud8', '1.3', free_port(), {'1.3': ('normal', '', True), '1.0': ('normal', '', True)}); procs.append(p)
    stage(d, '1.0'); time.sleep(6); s8 = state(d); L8 = open(os.path.join(d, 'log.txt'), encoding='utf-8').read()
    check('UD8 an older version staged: refused (UT-I2), the current one serving', s8.get('state') == 'CURRENT' and s8.get('current') == '1.3' and 'older than the current' in L8, '(%s %s)' % (s8.get('state'), s8.get('current')))
    p.terminate(); p.wait(15)
    # UD9 (UT-I9, the audit's finding 7) an "ask" device: a yes for 1.1 left in the file is no yes for 1.2; 1.2's own yes
    # starts its drain and is used (rewritten false)
    d, p, offer = runner('ud9', '1.0', free_port(), {'1.0': ('normal', '', True), '1.2': ('normal', '', True)}); procs.append(p)
    o9 = json.load(open(offer)); o9['updates'] = 'ask'; json.dump(o9, open(offer, 'w'))
    wp = os.path.join(d, 'update-waiting.json'); json.dump({'version': '1.1', 'yes': True}, open(wp, 'w'))
    stage(d, '1.2'); time.sleep(4); s9 = state(d); w9 = json.load(open(wp))
    waited = s9.get('state') == 'CURRENT' and w9.get('version') == '1.2' and not w9.get('yes')
    json.dump({'version': '1.2', 'yes': True}, open(wp, 'w')); t9 = wait_state(d, 'DRAINING', 15); w9b = json.load(open(wp))
    check('UD9 a stale yes (for 1.1) is no yes for 1.2; 1.2\'s own yes starts its drain and is used once', waited and t9 is not None and w9b.get('yes') is False and w9b.get('used') is True,
          '(waited %s, drain after %s s, the file after %s)' % (waited, t9, w9b))
    p.terminate(); p.wait(15)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
    time.sleep(1); shutil.rmtree(T, ignore_errors=True)   # (this test's own temporary folder, outside the source tree)
k = sum(RES); print('== %d of %d checks pass' % (k, len(RES)))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)   # program-spec 101 (4 Dec): before, it ended 0 whatever its checks said
