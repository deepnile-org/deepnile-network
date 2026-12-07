# Round 529 (28 Nov 2026; the mt-node lane's helper; update-trust-spec 3c3's CK-4, 3d): the release keys built into mt-node.
#   RK1 a binary built with build-msvc.ps1 -ReleaseKeys (two throwaway keys): a node started as a relay (no peer needed) says
#       "minver-keys: 2 from the built-in list" in its status, with no switch and no release-keys.txt beside it
#   RK2 a binary built without -ReleaseKeys: "minver-keys: 0 from none"
#   python test_buildkeys.py --with BIN_WITH_KEYS --without BIN_WITHOUT [--out DIR]
# The binaries are copied into the output folder first (so no release-keys.txt beside them, no other file read). Ports 32600-32610.
import argparse, os, shutil, socket, subprocess, sys, time
ap = argparse.ArgumentParser(); ap.add_argument('--with', dest='w', required=True); ap.add_argument('--without', dest='wo', required=True); ap.add_argument('--out', default='')
A = ap.parse_args(); HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'buildkeys-' + time.strftime('%H%M%S')); os.makedirs(OUT)
RES = []
def check(n, ok, d): RES.append(ok); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', n, d), flush=True)
def ctl(port, line):
    for _ in range(40):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=2); s.sendall((line + '\n').encode()); s.shutdown(socket.SHUT_WR); b = b''
            while True:
                d = s.recv(65536)
                if not d: break
                b += d
            s.close(); return b.decode('utf-8', 'replace')
        except OSError: time.sleep(0.25)
    return ''
def keys_line(binp, tag, udp, cport):
    d = os.path.join(OUT, tag); os.makedirs(d); exe = os.path.join(d, 'mt-node.exe'); shutil.copy(binp, exe)
    k = os.path.join(d, 'k'); subprocess.run([exe, '--make-keys', k], capture_output=True, cwd=d)
    e = dict(os.environ); [e.pop(x, None) for x in ('MTL_RELEASE_KEY', 'MT_BLOCK_RELEASE_KEY', 'MTL_RELEASE_KEYS')]; e.update({'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'})
    p = subprocess.Popen([exe, '--udp', str(udp), '--ctl', '127.0.0.1:%d' % cport, '--keys', k, '--relay-serve', '--stun', 'none', '--dht-boot', 'off'], stdout=open(os.path.join(d, 'node.out'), 'w'), stderr=subprocess.STDOUT, env=e, cwd=d)
    try:
        time.sleep(1.5); st = ctl(cport, 'status')
        return next((l.strip() for l in st.splitlines() if l.startswith('minver-keys:')), '')
    finally:
        ctl(cport, 'quit'); time.sleep(0.5); p.kill()
l1 = keys_line(A.w, 'with', 32601, 32602); check('RK1', l1.startswith('minver-keys: 2 from the built-in list'), repr(l1))
l2 = keys_line(A.wo, 'without', 32603, 32604); check('RK2', l2.startswith('minver-keys: 0 from none'), repr(l2))
n = sum(RES); print('== %d of %d checks pass (%s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
sys.exit(0 if RES and n == len(RES) else 1)
