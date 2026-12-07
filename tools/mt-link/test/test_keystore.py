# v9.3l (docs\link-security-spec.md 9d; plan 02's 02.10 SE2): the key at rest by Windows' DPAPI. Windows only (elsewhere
# it prints SKIP). Nothing here touches the lab's own keys (downloads\ is never read): every key is made here.
#   K1 a key made (--make-keys), protected (--protect-keys): FILE.dpapi written, FILE moved to FILE.plain-<date> (not
#      deleted), the protected file holds neither the key's 64 hex characters nor its 32 bytes (SEC-I3)
#   K2 a node with --keys FILE.dpapi comes up sealed with a partner that knows its public key (the one printed at K1)
#   K3 the protected file with one byte changed: the node does not start, and says its key file cannot be unprotected
#   K4 --protect-keys on FILE again (FILE gone: moved at K1) is refused, and FILE.dpapi is never written over
#   python test_keystore.py BIN
# Its ports: 41000-41099 (below 49152, open item B.31; no other test of this folder uses them). About 1 minute.
# Written 17 Nov, NOT RUN (the founder's order: every round's code first; the tests at the end).
import argparse, glob, os, re, socket, subprocess, sys, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
if os.name != 'nt': print('SKIP: DPAPI is Windows\'; elsewhere the key file stays mode 0600'); sys.exit(0)
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 3, 'l'): print('SKIP: the key at rest needs mt-node v9.3l or later (this is %s)' % (BIN_V,)); sys.exit(0)
DHTP, STUNP, UDPA, UDPB, CTLA, CTLB, ECHO = 41001, 41010, 41020, 41021, 41030, 41031, 41040
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'keystore-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def ctl(port, line):
    t_end = time.time() + 10.0   # (round 432, open item G.27 (w)) a dead node's call ends after 10 s of refused connects, not 40 tries (about 82 s)
    for _ in range(40):
        if time.time() > t_end: break
        try: s = socket.create_connection(('127.0.0.1', port), timeout=2)
        except OSError: time.sleep(0.1); continue
        try:
            s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            return r.decode(errors='replace')
        except OSError: return ''
        finally: s.close()
    return ''
def check(name, ok, detail): RES.append((name, ok)); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def F(n): return os.path.join(OUT, n)
try:
    ka = F('a.x25519'); kb = F('b.x25519')
    oa = subprocess.run([BIN, '--make-keys', ka], capture_output=True, text=True).stdout; pa = oa.split('public key ')[1].split()[0]
    ob = subprocess.run([BIN, '--make-keys', kb], capture_output=True, text=True).stdout; pb = ob.split('public key ')[1].split()[0]
    sk_hex = open(ka).read().split()[0]
    r1 = subprocess.run([BIN, '--protect-keys', ka], capture_output=True, text=True); o1 = r1.stdout + r1.stderr
    moved = glob.glob(ka + '.plain-*'); prot = ka + '.dpapi'
    blob = open(prot, 'rb').read() if os.path.exists(prot) else b''
    clear = sk_hex.encode() in blob or bytes.fromhex(sk_hex) in blob or sk_hex.upper().encode() in blob
    check('K1', r1.returncode == 0 and blob.startswith(b'DNK1D') and not os.path.exists(ka) and len(moved) == 1 and open(moved[0]).read().split()[0] == sk_hex and not clear and pa in o1,
          'exit %d; %s; the plain file moved: %s; the key in clear in the protected file: %s' % (r1.returncode, o1.strip()[:120], [os.path.basename(m) for m in moved], clear))
    start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], F('dht.out'))
    start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], F('stun.out')); time.sleep(0.6)
    open(F('a.peers'), 'w').write('b %s\n' % pb); open(F('b.peers'), 'w').write('a %s\n' % pa)
    env = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'}
    common = ['--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--relay-offer', 'off']
    b_ = start([BIN, '--udp', str(UDPB), '--ctl', '127.0.0.1:%d' % CTLB, '--bind', '127.0.0.82', '--keys', kb, '--peers', F('b.peers'), '--seek', 'lab b a allow %d' % ECHO] + common, F('b.out'), env)
    a_ = start([BIN, '--udp', str(UDPA), '--ctl', '127.0.0.1:%d' % CTLA, '--bind', '127.0.0.81', '--keys', prot, '--peers', F('a.peers'), '--seek', 'lab a b map 127.0.0.1:41050=%d' % ECHO] + common, F('a.out'), env)
    t0 = time.time(); upl = ''
    while time.time() - t0 < 40:
        upl = next((l for l in ctl(CTLB, 'status').splitlines() if l.startswith('SESSION lab ')), '')
        if ': up |' in upl and 'sealed=yes' in upl: break
        time.sleep(0.5)
    check('K2', ': up |' in upl and 'sealed=yes' in upl, 'B sees A (whose key came from the protected file) after %.1f s: %s' % (time.time() - t0, upl[:110]))
    a_.kill(); b_.kill(); time.sleep(0.5)
    bad = bytearray(blob); bad[len(bad) // 2] ^= 0x01; open(F('bad.dpapi'), 'wb').write(bytes(bad))
    r3 = subprocess.run([BIN, '--udp', str(UDPA), '--ctl', '127.0.0.1:%d' % CTLA, '--bind', '127.0.0.81', '--keys', F('bad.dpapi'), '--peers', F('a.peers'), '--seek', 'lab a b map 127.0.0.1:41050=%d' % ECHO] + common,
                        capture_output=True, text=True, timeout=20, env=dict(os.environ, **env)); o3 = r3.stdout + r3.stderr
    check('K3', r3.returncode != 0 and 'cannot be unprotected' in o3, 'exit %d: %s' % (r3.returncode, o3.strip()[-140:]))
    size0 = os.path.getsize(prot); r4 = subprocess.run([BIN, '--protect-keys', ka], capture_output=True, text=True); o4 = r4.stdout + r4.stderr
    check('K4', r4.returncode != 0 and os.path.getsize(prot) == size0 and open(prot, 'rb').read() == blob, 'exit %d: %s; the protected file unchanged: %s' % (r4.returncode, o4.strip()[:100], open(prot, 'rb').read() == blob))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
