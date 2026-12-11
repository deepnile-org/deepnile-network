# docs\directory-spec.md 5a, DIR-I157 (round 986, mt-node v9.8zf; plan 12 Q23, decision 293): the system's suspend notice;
# docs\tests-owed.md row 344. A node with --dir (and --keys) on Linux watches logind's PrepareForSleep through the system's own
# `gdbus monitor` when gdbus is on PATH, says nothing when it is not, says "cannot be had" when --suspend-notice asked for it,
# and --no-suspend-notice turns it off on every system. The rule (sus_want_rule) and the PATH search (sus_path_find) are the
# selftest's M986 already; this test runs them in a real process. On Linux the cases use a fake gdbus (a shell script this test
# writes: it notes how it was started, prints logind's line once a trigger file appears, ends when its "alive" file is moved
# away); the real gdbus, where the system has one, only in SL6 and never on the computer's own system bus.
#   SL1  gdbus on PATH, no option: "is watched"; the fake started by its full path with `monitor --system --dest
#        org.freedesktop.login1 --object-path /org/freedesktop/login1`; its PrepareForSleep (true,) line: the goodbye line and
#        `status`'s DIR line suspends=1
#   SL2  no gdbus on PATH, no option: no suspend notice line at all (the RELAY-MEMBER line, printed after, read first)
#   SL3  no gdbus on PATH, --suspend-notice: "cannot be had on this system: no gdbus on PATH", never "is watched"
#   SL4  gdbus on PATH, --no-suspend-notice: no line, the fake never started
#   SL5  PATH ":rel:OUT/it's:OUT/sl5-bin": an empty folder (the current one, holding a gdbus), a relative one (holding one) and
#        a folder with a single quote (holding one) before the right one: only OUT/sl5-bin/gdbus is started
#   SL6  (where /usr/bin/gdbus exists; else SKIP, not counted) the real gdbus with DBUS_SYSTEM_BUS_ADDRESS at a socket that is
#        not there: "is watched" is said (the rule cannot know the bus is out of reach: NOT VERIFIED by the spec as a promise),
#        the node goes on (its status answers), suspends=0, no child of the node left 3 s after
#   SW1  (Windows) --dir, no option: "is watched" (PowerRegisterSuspendResumeNotification)
#   SW2  (Windows) --dir --no-suspend-notice: no line
#   python3 test_suspend_linux.py BIN [--out DIR] [SL1 ... | SW1 SW2]   (no names: every case of this system)
# Linux: run as WSL's user dn by run_suspend_wsl.sh (it builds v9.8zj from commit b06eca16 into a folder of its own first).
# Its files go to DIR/suspend-HHMMSS (DIR: --out, else LINKTEST_OUT, else the current folder). Ports 31700-31759 (no other
# test uses them). Every node started is ended; every fake gdbus ends when its alive file is moved away (nothing deleted).
import argparse, os, re, socket, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('cases', nargs='*')
ap.add_argument('--out', default='')
A = ap.parse_intermixed_args()
BIN = os.path.abspath(A.bin)
LINUX = sys.platform.startswith('linux'); WIN = os.name == 'nt'
ROOT = os.path.abspath(A.out or os.environ.get('LINKTEST_OUT') or os.getcwd())
OUT = os.path.join(ROOT, 'suspend-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
ALL = ['SL1', 'SL2', 'SL3', 'SL4', 'SL5', 'SL6'] if LINUX else ['SW1', 'SW2'] if WIN else []
WANT = [c.upper() for c in A.cases] or ALL
for c in WANT:
    if c not in ALL: sys.exit('case %s is not one of this system\'s: %s' % (c, ' '.join(ALL) or 'none'))
if not ALL:
    print('NOT COVERED: no case for this system (%s): the notice is Linux\'s and Windows\' (directory-spec 5a)' % sys.platform); sys.exit(3)

WATCHED = 'DIR: the system\'s suspend notice is watched: every held core says its LEAVE before a sleep (directory-spec 5a)'
NO_GDBUS = 'DIR: the system\'s suspend notice cannot be had on this system: no gdbus on PATH (directory-spec 5a)'
GOODBYE = 'DIR: the system\'s suspend notice: the goodbye from '
ANY = 'suspend notice'
MARK = 'RELAY-MEMBER '   # printed after the suspend notice's block at the start (mt-node.cpp), by every keyed node
ARGS = 'monitor --system --dest org.freedesktop.login1 --object-path /org/freedesktop/login1'
LOG = os.path.join(OUT, 'gdbus.log'); ALIVE = os.path.join(OUT, 'alive'); open(ALIVE, 'w').write('the fake gdbus scripts run while this file is here\n')
NOBUS = 'unix:path=' + os.path.join(OUT, 'no-system-bus')   # (no such socket: nothing here reaches the computer's own system bus)
FAKE = '''#!/bin/sh
# test_suspend_linux.py's fake gdbus (%(tag)s): notes how it was started; prints logind's PrepareForSleep(true) once the trigger
# file is there; ends when the alive file is gone (moved away by the test)
echo "%(tag)s $0 $*" >> '%(log)s'
said=0
while [ -e '%(alive)s' ]; do
  if [ "$said" = 0 ] && [ -e '%(trig)s' ]; then echo "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (true,)"; said=1; fi
  /bin/sleep 0.2
done
'''
procs = []; RES = []
def check(name, ok, what):
    RES.append((name, bool(ok))); print('%s %s: %s' % (name, 'PASS' if ok else 'FAIL', what), flush=True)
def wait_for(fn, cap, every=0.25):   # (a wait on a line or a file, its own limit; never a time from a start)
    t0 = time.time(); v = fn()
    while not v and time.time() - t0 < cap: time.sleep(every); v = fn()
    return (round(time.time() - t0, 1) if v else None), v
def text(name):
    try: return open(os.path.join(OUT, name + '.out'), encoding='utf-8', errors='replace').read()
    except OSError: return ''
def gdbus_log():
    try: return open(LOG, encoding='utf-8', errors='replace').read().splitlines()
    except OSError: return []
def ran(tag): return [l for l in gdbus_log() if l.startswith(tag + ' ')]
def fake(path, tag):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', newline='\n') as f: f.write(FAKE % {'tag': tag, 'log': LOG, 'alive': ALIVE, 'trig': os.path.join(OUT, 'trigger-' + tag)})
    os.chmod(path, 0o755); return path
def ctl(port, line):
    for _ in range(30):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=3); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode(errors='replace')
        except OSError: time.sleep(0.1)
    return ''
def dir_num(port, k):
    for l in ctl(port, 'status').splitlines():
        if l.startswith('DIR own='):
            m = re.search(r' %s=(\d+)' % k, l); return int(m.group(1)) if m else -1
    return -1
def node(name, udp, cp, path=None, more=(), cwd=None, env_more=None):
    k = os.path.join(OUT, 'k_' + name); subprocess.run([BIN, '--make-keys', k], capture_output=True, timeout=30)   # (its own throwaway key)
    d = os.path.join(OUT, 'dir-' + name); os.makedirs(d, exist_ok=True)
    e = {k_: v for k_, v in os.environ.items() if not (k_.startswith('MTL_') or k_.startswith('MTD_'))}
    for v in ('DBUS_SESSION_BUS_ADDRESS', 'DISPLAY', 'WAYLAND_DISPLAY'): e.pop(v, None)
    e['DBUS_SYSTEM_BUS_ADDRESS'] = NOBUS
    if path is not None: e['PATH'] = path
    e.update(env_more or {})
    args = [BIN, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % cp, '--stun', 'none', '--dht-boot', 'off', '--keys', k, '--dir', d] + list(more)
    p = subprocess.Popen(args, stdout=open(os.path.join(OUT, name + '.out'), 'w'), stderr=subprocess.STDOUT, env=e, cwd=cwd or OUT); procs.append(p)
    t, _ = wait_for(lambda: MARK in text(name), 20)
    return p, t
def stop(p):
    try: p.kill(); p.wait(10)
    except Exception: pass
def children(pid):   # (Linux) the processes whose parent is pid
    out = []
    for e in os.listdir('/proc'):
        if not e.isdigit(): continue
        try: st = open('/proc/%s/stat' % e).read()
        except OSError: continue
        try:
            if int(st[st.rfind(')') + 2:].split()[1]) == pid: out.append(int(e))
        except (ValueError, IndexError): pass
    return out
def fakes_left():   # (Linux) any fake of this run still alive (its command line names this run's folder)
    out = []
    for e in os.listdir('/proc'):
        if not e.isdigit(): continue
        try: cl = open('/proc/%s/cmdline' % e, 'rb').read().replace(b'\0', b' ').decode(errors='replace')
        except OSError: continue
        if OUT in cl and 'gdbus' in cl: out.append(int(e))
    return out
SETTLE = 3.0   # a negative's look: what did not happen 3 s after the marker (the watcher's start took well under 1 s in SL1: printed)

try:
    if 'SL1' in WANT:   # 5a's default on Linux where gdbus is found (DIR-I157)
        g = fake(os.path.join(OUT, 'sl1-bin', 'gdbus'), 'SL1')
        p, t = node('sl1', 31701, 31731, path=os.path.join(OUT, 'sl1-bin'))
        s = text('sl1')
        check('SL1', t is not None and WATCHED in s and NO_GDBUS not in s, 'gdbus on PATH, no option: "is watched" %s (marker %s s)' % (WATCHED in s, t))
        tr, _ = wait_for(lambda: ran('SL1'), 10)
        r = ran('SL1'); ok = len(r) == 1 and r[0] == 'SL1 %s %s' % (g, ARGS)
        check('SL1', ok, 'the fake started once, by its full path, with logind\'s monitor words: %s (%s s)' % (r[:2], tr))
        open(os.path.join(OUT, 'trigger-SL1'), 'w').write('now\n')
        tg, _ = wait_for(lambda: GOODBYE in text('sl1'), 10)
        sus = dir_num(31731, 'suspends')
        check('SL1', tg is not None and sus == 1, 'its PrepareForSleep (true,) line: the goodbye line %s (%s s), DIR suspends=%d' % (tg is not None, tg, sus))
        stop(p)
    if 'SL2' in WANT:   # no gdbus, no option: nothing said (sus_want_rule's 0)
        empty = os.path.join(OUT, 'empty'); os.makedirs(empty, exist_ok=True)
        p, t = node('sl2', 31702, 31732, path=empty); time.sleep(SETTLE); s = text('sl2')
        check('SL2', t is not None and ANY not in s, 'no gdbus on PATH, no option: a suspend notice line %s (marker %s s)' % (ANY in s, t))
        stop(p)
    if 'SL3' in WANT:   # no gdbus, --suspend-notice: said (sus_want_rule's 2)
        empty = os.path.join(OUT, 'empty'); os.makedirs(empty, exist_ok=True)
        p, t = node('sl3', 31703, 31733, path=empty, more=['--suspend-notice']); s = text('sl3')
        check('SL3', t is not None and NO_GDBUS in s and WATCHED not in s, 'no gdbus on PATH, --suspend-notice: "cannot be had" %s, "is watched" %s' % (NO_GDBUS in s, WATCHED in s))
        stop(p)
    if 'SL4' in WANT:   # --no-suspend-notice with gdbus on PATH: off (sus_want_rule's off)
        fake(os.path.join(OUT, 'sl4-bin', 'gdbus'), 'SL4')
        p, t = node('sl4', 31704, 31734, path=os.path.join(OUT, 'sl4-bin'), more=['--no-suspend-notice']); time.sleep(SETTLE); s = text('sl4')
        check('SL4', t is not None and ANY not in s and not ran('SL4'), '--no-suspend-notice, gdbus on PATH: a line %s, the fake started %d time(s)' % (ANY in s, len(ran('SL4'))))
        stop(p)
    if 'SL5' in WANT:   # sus_path_find: empty and relative folders skipped (the current folder never searched), a quoted path skipped
        cwd = os.path.join(OUT, 'sl5-cwd'); fake(os.path.join(cwd, 'gdbus'), 'SL5-cwd'); fake(os.path.join(cwd, 'rel', 'gdbus'), 'SL5-rel')
        quote = os.path.join(OUT, "it's"); fake(os.path.join(quote, 'gdbus'), 'SL5-quote'); g = fake(os.path.join(OUT, 'sl5-bin', 'gdbus'), 'SL5-bin')
        path = ':rel:%s:%s' % (quote, os.path.join(OUT, 'sl5-bin'))
        p, t = node('sl5', 31705, 31735, path=path, cwd=cwd)
        tr, _ = wait_for(lambda: ran('SL5-bin'), 10); s = text('sl5')
        wrong = [x for x in ('SL5-cwd', 'SL5-rel', 'SL5-quote') if ran(x)]
        check('SL5', WATCHED in s and ran('SL5-bin') == ['SL5-bin %s %s' % (g, ARGS)] and not wrong,
              'PATH %r: "is watched" %s, the right one started %s, the wrong ones started %s' % (path, WATCHED in s, bool(ran('SL5-bin')), wrong or 'none'))
        stop(p)
    if 'SL6' in WANT:   # the real gdbus, its bus out of reach: the node goes on (5a: best effort, no delay lock)
        real = '/usr/bin/gdbus'
        if not (os.path.isfile(real) and os.access(real, os.X_OK)): print('SL6 SKIP: no %s on this system (not counted)' % real, flush=True)
        else:
            p, t = node('sl6', 31706, 31736, path='/usr/bin:/bin')
            time.sleep(SETTLE); s = text('sl6'); sus = dir_num(31736, 'suspends'); alive = p.poll() is None and sus >= 0
            kids = children(p.pid)
            check('SL6', WATCHED in s and alive and sus == 0 and not kids, 'the real gdbus, no bus: "is watched" %s, the node answers %s, suspends=%d, its children %s'
                  % (WATCHED in s, alive, sus, kids or 'none'))
            stop(p)
    if 'SW1' in WANT:   # Windows: watched by default with --dir (5a, v9.8v)
        p, t = node('sw1', 31711, 31741); s = text('sw1')
        check('SW1', t is not None and WATCHED in s, 'Windows, --dir, no option: "is watched" %s (marker %s s)' % (WATCHED in s, t))
        stop(p)
    if 'SW2' in WANT:   # Windows: --no-suspend-notice turns it off (DIR-I157)
        p, t = node('sw2', 31712, 31742, more=['--no-suspend-notice']); time.sleep(SETTLE); s = text('sw2')
        check('SW2', t is not None and ANY not in s, 'Windows, --no-suspend-notice: a suspend notice line %s (marker %s s)' % (ANY in s, t))
        stop(p)
finally:
    for p in procs: stop(p)
    try: os.replace(ALIVE, ALIVE + '.done')   # (moved, never deleted: every fake ends within 0.2 s)
    except OSError: pass
    if LINUX:
        t, _ = wait_for(lambda: not fakes_left(), 5)
        for pid in fakes_left():
            try: os.kill(pid, 9)
            except OSError: pass
k = sum(1 for _, ok in RES if ok)
print('== %d of %d pass (out: %s)' % (k, len(RES), OUT), flush=True)
if RES and k == len(RES): print('ALL PASS', flush=True)
sys.exit(0 if RES and k == len(RES) else 1)
