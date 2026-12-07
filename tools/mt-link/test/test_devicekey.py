# mt-node v9.3m (plan 06.4's mt-node half, HK6; docs\link-security-spec.md 9d, "The mt-node half in detail";
# block-layer-spec I23, "One device, one key"): --device-key FILE and --show-keys. Every key here is made here (a
# throwaway seed from os.urandom); nothing reads the lab's own keys (downloads\ is never read); no seed or secret is
# printed (CLAUDE.md), only public keys.
#   DK0 this test's own maths first: RFC 7748 6.1 (X25519), RFC 8032 7.1 test 1 (Ed25519), and link_secret on the public
#       test seed 0, 1, ..., 31 (mt-id.h's selftest vector 34a96003...bfb6)
#   DK1 HK6: a seed file; `--device-key F --show-keys`: exit 0, exactly two lines, "device key" = Ed25519(seed) as RFC
#       8032 makes it (mt-block's "MEMBER key"), "link key" = X25519(BLAKE2b-256 keyed with the seed over
#       "DNILE-LINK-X25519-1"); the seed's hex nowhere in the output
#   DK2 HK6's other half, only with --mtblock EXE --model GGUF (it loads a model: the memory guard is the caller's;
#       skipped by default): mt-block's member with MT_BLOCK_KEY_FILE=F prints "MEMBER key: " the same device key
#   DK3 --device-key and --keys both: exit 2, "one key: --device-key or --keys"
#   DK4 a damaged file (63 hex): --show-keys exit 1 "damaged"; a node with it does not start (exit 1)
#   DK5 --show-keys with a missing file: exit 1, the file not made; DK7 --show-keys without --device-key: exit 2
#   DK6 a node started with --device-key on a missing file makes it (64 hex and a newline), says so in its log; its
#       --show-keys link key, written in a partner's peers file, brings the pair up sealed (the link key really is the
#       derived one)
#   DK8 (Windows) the seed protected by DPAPI ("DNK1" 'D' | the blob, this user): --show-keys gives DK1's two keys
#   python test_devicekey.py BIN [--mtblock EXE --model GGUF [--split N]]
# Its ports: 35500-35599 (below 49152, open item B.31; no other test of this folder uses them). About 1 minute.
# Written 17 Nov, NOT RUN (the founder's order: every round's code first; the tests at the end).
import argparse, hashlib, os, re, socket, subprocess, sys, time
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--mtblock', default=''); ap.add_argument('--model', default=''); ap.add_argument('--split', default='0')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); HERE = os.path.dirname(os.path.abspath(__file__))
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]?)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else (0, 0, '')
if BIN_V < (9, 3, 'm'): print('SKIP: --device-key needs mt-node v9.3m or later (this is %s)' % (BIN_V,)); sys.exit(0)
DHTP, STUNP, UDPA, UDPB, CTLA, CTLB, ECHO, MAPP = 35501, 35510, 35520, 35521, 35530, 35531, 35540, 35550
OUT = os.path.join(os.environ.get('LINKTEST_OUT') or HERE, 'devicekey-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)   # (round 716: under run_list's folder when it runs us)
procs = []; RES = []
def F(n): return os.path.join(OUT, n)
def start(args, out, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_') or k.startswith('MT_BLOCK_'): e.pop(k)
    e.update(env or {}); p = subprocess.Popen(args, stdout=open(out, 'w'), stderr=subprocess.STDOUT, env=e, cwd=OUT); procs.append(p); return p
def run(args, env=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MTL_'): e.pop(k)
    e.update(env or {}); r = subprocess.run(args, capture_output=True, text=True, timeout=30, env=e, cwd=OUT); return r.returncode, r.stdout, r.stderr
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

# ---- the maths, in this file (a second implementation of what mt-node and mt-block do)
P = 2 ** 255 - 19; L_ = 2 ** 252 + 27742317777372353535851937790883648493
def inv(x): return pow(x, P - 2, P)
D_ = -121665 * inv(121666) % P
def padd(p1, p2):
    x1, y1, z1, t1 = p1; x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P; b = (y1 + x1) * (y2 + x2) % P; c = t1 * 2 * D_ * t2 % P; d = z1 * 2 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)
def pmul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: q = padd(q, pt)
        pt = padd(pt, pt); s >>= 1
    return q
def recover_x(y, sign):
    x2 = (y * y - 1) * inv(D_ * y * y + 1) % P
    if x2 == 0: return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0: x = x * pow(2, (P - 1) // 4, P) % P
    if (x & 1) != sign: x = P - x
    return x
GY = 4 * inv(5) % P; GX = recover_x(GY, 0); G = (GX, GY, 1, GX * GY % P)
def ed25519_pk(seed):   # RFC 8032 5.1.5
    h = hashlib.sha512(seed).digest(); a = int.from_bytes(h[:32], 'little'); a &= (1 << 254) - 8; a |= 1 << 254
    X, Y, Z, _ = pmul(a, G); zi = inv(Z); x = X * zi % P; y = Y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')
def x25519(k, u=9):   # RFC 7748 5
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64; k = int.from_bytes(bytes(k), 'little')
    x1 = u; x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1; swap ^= kt
        if swap: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % P; aa = a * a % P; b = (x2 - z2) % P; bb = b * b % P; e = (aa - bb) % P
        c = (x3 + z3) % P; d = (x3 - z3) % P; da = d * a % P; cb = c * b % P
        x3 = (da + cb) ** 2 % P; z3 = x1 * (da - cb) ** 2 % P; x2 = aa * bb % P; z2 = e * (aa + 121665 * e) % P
    if swap: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * inv(z2) % P).to_bytes(32, 'little')
def link_secret(seed): return hashlib.blake2b(b'DNILE-LINK-X25519-1', key=seed, digest_size=32).digest()
def show(f):
    rc, o, e = run([BIN, '--device-key', f, '--show-keys']); lines = o.splitlines()
    dk = lines[0].split()[2] if len(lines) >= 1 and lines[0].startswith('device key ') else ''
    lk = lines[1].split()[2] if len(lines) >= 2 and lines[1].startswith('link key ') else ''
    return rc, o, e, dk, lk
def dpapi_protect(b):   # CryptProtectData, this Windows user (CRYPTPROTECT_UI_FORBIDDEN)
    import ctypes, ctypes.wintypes as wt
    class BLOB(ctypes.Structure): _fields_ = [('cbData', wt.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(b, len(b)); i = BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))); o = BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(i), ctypes.c_wchar_p('DeepNile test'), None, None, None, 1, ctypes.byref(o)): return None
    r = ctypes.string_at(o.pbData, o.cbData); ctypes.windll.kernel32.LocalFree(o.pbData); return r

try:
    ok0 = x25519(bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')).hex() == '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
    ok0 = ok0 and ed25519_pk(bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')).hex() == 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'
    ok0 = ok0 and link_secret(bytes(range(32))).hex() == '34a9600344ac5e8e93784bcfaf01a2db98be949ebccd8981f880cf693a02bfb6'
    check('DK0', ok0, "this test's own X25519, Ed25519 and link_secret against the RFCs' and mt-id.h's vectors")
    seed = os.urandom(32); f1 = F('dev1.key'); open(f1, 'w').write(seed.hex() + '\n')
    want_dk, want_lk = ed25519_pk(seed).hex(), x25519(link_secret(seed)).hex()
    rc, o, e, dk, lk = show(f1)
    check('DK1', rc == 0 and len(o.splitlines()) == 2 and dk == want_dk and lk == want_lk and seed.hex() not in o + e,
          'exit %d; %d lines; device key %s; link key %s (as computed here: %s, %s)' % (rc, len(o.splitlines()), dk[:16] + '...' if dk else '-', lk[:16] + '...' if lk else '-', dk == want_dk, lk == want_lk))
    if A.mtblock and A.model:
        print('DK2: loading %s in mt-block (the caller checked free RAM: the memory guard)' % os.path.basename(A.model), flush=True)
        mb = start([os.path.abspath(A.mtblock), 'member', os.path.abspath(A.model), A.split, str(MAPP)], F('member.out'), {'MT_BLOCK_KEY_FILE': f1})
        t0 = time.time(); mk = ''
        while time.time() - t0 < 300 and not mk:
            m = re.search(r'MEMBER key: ([0-9a-f]{64})', open(F('member.out'), errors='replace').read()); mk = m.group(1) if m else ''
            if mb.poll() is not None: break
            time.sleep(1)
        mb.kill()
        check('DK2', mk == want_dk, "mt-block's MEMBER key on the same file %s mt-node's device key" % ('equals' if mk == want_dk else 'differs from (or none: %r)' % mk[:16]))
    else: print('SKIP DK2: give --mtblock EXE --model GGUF to compare with mt-block itself (it loads a model)', flush=True)
    kx = F('x.x25519'); run([BIN, '--make-keys', kx])
    rc, o, e = run([BIN, '--udp', str(UDPA), '--device-key', f1, '--keys', kx])
    check('DK3', rc == 2 and 'one key: --device-key or --keys' in e, 'exit %d: %s' % (rc, e.strip()[:100]))
    f4 = F('bad.key'); open(f4, 'w').write(os.urandom(32).hex()[1:] + '\n')
    rc, o, e, dk, lk = show(f4)
    rc2, o2, e2 = run([BIN, '--udp', str(UDPA), '--ctl', '127.0.0.1:%d' % CTLA, '--device-key', f4, '--relay-offer', 'off', '--open', '--stun', 'none', '--dht-boot', 'off'], {'MTL_TEST_PUBLIC': '1'})
    check('DK4', rc == 1 and 'damaged' in e and rc2 == 1 and 'damaged' in e2, '--show-keys exit %d: %s; a node: exit %d: %s' % (rc, e.strip()[:80], rc2, e2.strip()[:80]))
    f5 = F('none.key'); rc, o, e, dk, lk = show(f5)
    check('DK5', rc == 1 and not os.path.exists(f5) and o == '', 'exit %d: %s; the file made: %s' % (rc, e.strip()[:80], os.path.exists(f5)))
    rc, o, e = run([BIN, '--show-keys'])
    check('DK7', rc == 2 and '--show-keys needs --device-key' in e, 'exit %d: %s' % (rc, e.strip()[:80]))
    # DK6: a node makes its device key file, and its derived link key is the one its partner must name
    start([sys.executable, os.path.join(HERE, 'fake_dht.py'), '%d,%d,%d' % (DHTP, DHTP + 1, DHTP + 2)], F('dht.out'))
    start([sys.executable, os.path.join(HERE, 'stun_fake.py'), str(STUNP), '127.0.0.1'], F('stun.out')); time.sleep(0.6)
    kb = F('b.x25519'); pb = run([BIN, '--make-keys', kb])[1].split('public key ')[1].split()[0]
    open(F('a.peers'), 'w').write('b %s\n' % pb)
    g = F('dev6.key'); env = {'MTL_TEST_PUBLIC': '1', 'MTL_FIXED_PORT': '1'}
    common = ['--stun', '127.0.0.1:%d' % STUNP, '--dht-boot', '127.0.0.1:%d' % DHTP, '--relay-offer', 'off']
    a_ = start([BIN, '--udp', str(UDPA), '--ctl', '127.0.0.1:%d' % CTLA, '--bind', '127.0.0.91', '--device-key', g, '--peers', F('a.peers'), '--seek', 'lab a b map 127.0.0.1:%d=%d' % (MAPP, ECHO)] + common, F('a.out'), env)
    t0 = time.time()
    while time.time() - t0 < 10 and not os.path.exists(g): time.sleep(0.2)
    time.sleep(0.5); body = open(g, 'rb').read() if os.path.exists(g) else b''
    made_ok = len(body) == 65 and re.fullmatch(rb'[0-9a-f]{64}\n', body) is not None
    rc, o, e, dk6, lk6 = show(g); open(F('b.peers'), 'w').write('a %s\n' % lk6)
    b_ = start([BIN, '--udp', str(UDPB), '--ctl', '127.0.0.1:%d' % CTLB, '--bind', '127.0.0.92', '--keys', kb, '--peers', F('b.peers'), '--seek', 'lab b a allow %d' % ECHO] + common, F('b.out'), env)
    t0 = time.time(); upl = ''
    while time.time() - t0 < 40:
        upl = next((l for l in ctl(CTLB, 'status').splitlines() if l.startswith('SESSION lab ')), '')
        if ': up |' in upl and 'sealed=yes' in upl: break
        time.sleep(0.5)
    said = 'the device key file was made now' in open(F('a.out'), errors='replace').read()
    check('DK6', made_ok and said and rc == 0 and ': up |' in upl and 'sealed=yes' in upl,
          'the file made (64 hex and a newline): %s; the log says so: %s; B sees A by its derived link key after %.1f s: %s' % (made_ok, said, time.time() - t0, upl[:100]))
    a_.kill(); b_.kill()
    if os.name == 'nt':
        blob = dpapi_protect(seed)
        if blob is None: print('SKIP DK8: DPAPI refused here (a service account?)', flush=True)
        else:
            f8 = F('dev8.dpapi'); open(f8, 'wb').write(b'DNK1D' + blob)
            rc, o, e, dk, lk = show(f8)
            check('DK8', rc == 0 and dk == want_dk and lk == want_lk and seed not in blob and seed.hex().encode() not in blob, 'exit %d; the keys of DK1: %s' % (rc, dk == want_dk and lk == want_lk))
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
n = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (output in %s)' % (n, len(RES), OUT))
if RES and n == len(RES): print('ALL PASS')
