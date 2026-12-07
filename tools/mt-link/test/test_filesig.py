# mt-node v9.6r (round 430; docs\directory-spec.md 10.10's FS-I1, open item B.52 (d)): a file the directory reads again at a
# change is changed when its bytes are. One lone --dir node on 127.0.0.1 (no DHT, no STUN, its relay offer off), its own throwaway
# key, an --offer file in the run's folder whose time is set back to the same whole second at every write (two writes of one size
# within one second, or a file replaced with its time kept: what v9.5l-v9.6q missed).
#   FS1 share_mb 1111, then 2222 in a file of the same size and the same time: the status's DIRADVICE share_mb=2222 within 3 s
#   FS2 load_on_ask 0, then 1 the same way: the status's DIRDISK load_on_ask=1 within 3 s
# On v9.6q (`--old`), the measure of what was wrong: both keep the first value (FS1 and FS2 fail).
#   python test_filesig.py BIN [--old] [--out DIR] [--json out.json]
# Ports 47560-47569 (no other test uses them). About 20 s.
import argparse, json, os, re, socket, subprocess, sys, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--old', action='store_true'); ap.add_argument('--out', default=''); ap.add_argument('--json', default='')
A = ap.parse_args(); BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(A.out or HERE, 'filesig-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
RES = []; R = {}; procs = []
def F(n): return os.path.join(OUT, n)
def check(name, ok, detail): RES.append((name, ok)); R[name] = {'ok': ok, 'detail': detail}; print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def ctl(port, line, tmo=3.0):   # one control line; stops at once when the node's process ended (open item G.27 (w))
    t_end = time.time() + 10.0
    while time.time() < t_end:
        if procs and procs[-1].poll() is not None: return ''
        try: s = socket.create_connection(('127.0.0.1', port), timeout=tmo)
        except OSError: time.sleep(0.05); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(65536)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except OSError: return ''
        finally: s.close()
    return ''
def field(line, k):
    m = re.search(r'\b%s=(\S+)' % re.escape(k), line or ''); return m.group(1) if m else None
def sline(port, pre): return next((l for l in ctl(port, 'status').splitlines() if l.startswith(pre)), '')
def wait(pred, cap, step=0.1):
    t0 = time.time()
    while time.time() - t0 < cap:
        v = pred()
        if v: return round(time.time() - t0, 2), v
        time.sleep(step)
    return None, pred()
def env():
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MTD_'): e.pop(k)
    e['MTL_NO_V6'] = '1'; return e
T0 = int(time.time()) - 100   # the whole second every write of the offer is set back to
def offer(seq, share, loa):
    t = '{"v": 1, "seq": %d, "share_mb": %d, "load_on_ask": %d}\n' % (seq, share, loa)
    with open(F('offer.json'), 'w') as f: f.write(t)
    os.utime(F('offer.json'), (T0, T0)); return len(t)

if not os.path.exists(BIN): sys.exit('test_filesig: %s missing' % BIN)
subprocess.run([BIN, '--make-keys', F('node')], capture_output=True, text=True)
UDP, CTL = 47561, 47562
try:
    n1 = offer(1, 1111, 0)
    out = F('node.out')
    p = subprocess.Popen([BIN, '--udp', str(UDP), '--ctl', '127.0.0.1:%d' % CTL, '--keys', F('node'), '--stun', 'none', '--dht-boot', 'off',
                          '--relay-offer', 'off', '--dir', F('D'), '--offer', F('offer.json')], stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=env(), cwd=OUT)
    procs.append(p)
    t1, first = wait(lambda: field(sline(CTL, 'DIRADVICE '), 'share_mb') == '1111', 15)
    n2 = offer(2, 2222, 0)
    t2, _ = wait(lambda: field(sline(CTL, 'DIRADVICE '), 'share_mb') == '2222', 3)
    seen = field(sline(CTL, 'DIRADVICE '), 'share_mb')
    check('FS1', t1 is not None and n1 == n2 and t2 is not None, 'the first share read after %s s; the same size (%d, %d bytes) and time: share_mb=2222 after %s s (seen %s)' % (t1, n1, n2, t2, seen))
    n3 = offer(3, 2222, 1)
    t3, _ = wait(lambda: field(sline(CTL, 'DIRDISK '), 'load_on_ask') == '1', 3)
    seen3 = field(sline(CTL, 'DIRDISK '), 'load_on_ask')
    check('FS2', n3 == n2 and t3 is not None, 'load_on_ask 0 then 1, the same size (%d bytes) and time: load_on_ask=1 after %s s (seen %s)' % (n3, t3, seen3))
    ctl(CTL, 'quit')
    try: p.wait(10)
    except subprocess.TimeoutExpired: pass
finally:
    for q in procs:
        try: q.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d pass (out: %s)%s' % (k, len(RES), OUT, ' (--old: the measure; both are to fail)' if A.old else ''), flush=True)
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
