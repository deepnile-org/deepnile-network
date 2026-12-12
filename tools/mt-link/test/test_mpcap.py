# test_mpcap.py: round 1004's test of the measuring contacts' test switch (docs\directory-spec.md 5c.23's DIR-I163, mt-node
# v9.8zm). Four open holders of block 0-9 (test_obscap.py's: mt-card's hand-over cards, the lab's switches), each its own
# key, on a fake DHT; each one's log is read once its directory's core is made (its "DIR: the directory's core for" line):
#   MC1 MTL_TEST and MTD_TEST_MP_CONTACTS=8: the line "DIR: a member answers busy past 8 measuring contacts in 15 s", once
#   MC2 MTD_TEST_MP_CONTACTS=8 without MTL_TEST: no such line (the gate: link-spec 14a)
#   MC3 MTL_TEST and MTD_TEST_MP_CONTACTS=25: no such line (1 to 24 only: never above the release's 24)
#   MC4 MTL_TEST without the switch: no such line (DIR-I159's 24)
# A case whose core was never made in 90 s fails and says so (it could not tell). What the switch makes a member answer is
# DT6's and DT7's to show (test_dirtwo.py --big with the switch on T). On v9.8zl (the control) MC1 fails, MC2-MC4 pass.
# Ports: the holders 44751-44754 (control 44761-44764; the cards' addresses 44771-44774), the fake DHT 44780-44787;
# everything on 127.0.0.1; the key files are the test's own throwaway ones in its folder, never printed.
#   python test_mpcap.py BIN [--out DIR] [--card ...\mt-card-r984.exe]
# Exit 0 every case passes; 1 one fails.
import argparse, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
EXE = '.exe' if os.name == 'nt' else ''
ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--out', default='')
ap.add_argument('--card', default=os.path.join(ROOT, 'tools', 'mt-dir', 'out', 'mt-card-r984' + EXE))
A = ap.parse_args()
BIN, CARD = os.path.abspath(A.bin), os.path.abspath(A.card)
OUTROOT = os.path.abspath(A.out or os.environ.get('LINKTEST_OUT') or os.getcwd())
OUT = os.path.join(OUTROOT, 'mpcap-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
MODEL = '2d' * 16; DHT0, NDHT = 44780, 8
BASE = ['--stun', 'none', '--dir-kind', '1', '--dir-dmin', '0', '--dht-boot', '127.0.0.1:%d' % DHT0]
ENV0 = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1', 'MTL_NO_V6': '1', 'MTL_TEST_LOOPBACK_CARDS': '1', 'MTD_TEST_NOT_YOUNG': '1', 'MTD_TEST_REACHABLE': '1'}   # test_dirtwo.py's (MTD_TEST_REACHABLE does nothing without MTL_TEST)
CORE = "DIR: the directory's core for"
LINE = 'DIR: a member answers busy past '
WANT1 = 'DIR: a member answers busy past 8 measuring contacts in 15 s'
CASES = [('MC1', {'MTL_TEST': '1', 'MTD_TEST_MP_CONTACTS': '8'}), ('MC2', {'MTD_TEST_MP_CONTACTS': '8'}),
         ('MC3', {'MTL_TEST': '1', 'MTD_TEST_MP_CONTACTS': '25'}), ('MC4', {'MTL_TEST': '1'})]
procs = []; RES = []
def check(name, ok, what):
    RES.append((name, bool(ok))); print('%s %s: %s' % (name, 'PASS' if ok else 'FAIL', what), flush=True)
def start(args, log, env=None):
    e = {k: v for k, v in os.environ.items() if not (k.startswith('MTL_') or k.startswith('MTD_'))}; e.update(env or {})
    p = subprocess.Popen(args, stdout=open(log, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def card(*a): return subprocess.run([CARD] + [str(x) for x in a], capture_output=True, text=True, cwd=OUT, timeout=60)
def text(f):
    try: return open(f, encoding='utf-8', errors='replace').read()
    except OSError: return ''
def holder(tag, i, env):   # test_obscap.py's holder (test_dirtwo.py's Holder): an open holder of block 0-9, its hand-over card made by mt-card
    k = os.path.join(OUT, tag + '.key'); own = os.path.join(OUT, tag + '-own'); d = os.path.join(OUT, tag + '-dir'); os.makedirs(own, exist_ok=True)
    card('proof', k, 0)
    card('make', k, os.path.join(own, '0-9.card'), 0, 'model=' + MODEL, 'split=0', 'last=9', 'width=4096', 'kind=cpu-test', 'free=2', 'jd=0',
         'addr=127.0.0.1:%d' % (44770 + i), 'version=95', 'seq=%d' % int(time.time() * 1000), 'issued=%d' % int(time.time()), 'ttl=3600')
    log = os.path.join(OUT, tag + '.out')
    start([BIN, '--udp', str(44750 + i), '--ctl', '127.0.0.1:%d' % (44760 + i), '--device-key', k, '--dir', d, '--dir-own', own, '--open'] + BASE, log, dict(ENV0, **env))
    return log

if not os.path.isfile(CARD): print('REFUSED: no mt-card at %s (--card)' % CARD, flush=True); sys.exit(2)
try:
    start([sys.executable, os.path.join(ROOT, 'tools', 'mt-dir', 'test', 'fake_dht_many.py'), '--nodes', str(NDHT), '--port0', str(DHT0), '--log', os.path.join(OUT, 'dht.log')], os.path.join(OUT, 'dht.out'))
    time.sleep(1.5)
    LOGS = [(c, holder(c.lower(), i + 1, env)) for i, (c, env) in enumerate(CASES)]
    t0 = time.time()
    while time.time() - t0 < 90 and not all(CORE in text(l) for _, l in LOGS): time.sleep(0.5)
    time.sleep(2.0)   # (its line, if any, is written before the core's: a moment for the pipe)
    for c, l in LOGS:
        s = text(l); n = s.count(LINE)
        if CORE not in s: check(c, False, 'its core was never made in 90 s: the case cannot tell (see %s)' % os.path.basename(l)); continue
        if c == 'MC1': check(c, s.count(WANT1) == 1 and n == 1, 'the line "%s" %d time(s)' % (WANT1, s.count(WANT1)))
        else: check(c, n == 0, 'no line "%s..." (%d seen)' % (LINE.strip(), n))
finally:
    for p in procs:
        try: p.kill(); p.wait(10)
        except Exception: pass
bad = [n for n, ok in RES if not ok]
print('test_mpcap: %d of %d pass%s' % (len(RES) - len(bad), len(RES), (' (FAIL: %s)' % ', '.join(bad)) if bad else ''), flush=True)
sys.exit(1 if bad else 0)
