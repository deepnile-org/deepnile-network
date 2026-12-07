# Ed25519 signature checking for the block suite (RFC 8032; after its appendix's reference code). The suite's own
# check of what a member signs (block-layer-spec I23): slow and plain, for tests only.
#   python ed25519.py     -> RFC 8032's test vectors 1-3 (section 7.1)
import hashlib, struct

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)

def _recover_x(y, sign):
    if y >= P: return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0: return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0: x = x * I % P
    if (x * x - x2) % P != 0: return None
    if (x & 1) != sign: x = P - x
    return x

_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)

def _add(a, b):
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % P, (a[1] + a[0]) * (b[1] + b[0]) % P
    C, Dd = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    E, F, G_, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G_ * H % P, F * G_ % P, E * H % P)

def _mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: q = _add(q, p)
        p = _add(p, p); s >>= 1
    return q

def _eq(a, b): return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0

def _decode(s):
    if len(s) != 32: return None
    y = int.from_bytes(s, 'little'); sign = y >> 255; y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)

def _encode(p):
    zi = pow(p[2], P - 2, P); x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')

def public_key(seed):
    h = hashlib.sha512(seed).digest(); a = int.from_bytes(h[:32], 'little'); a &= (1 << 254) - 8; a |= 1 << 254
    return _encode(_mul(a, G))

def sign(seed, msg):
    h = hashlib.sha512(seed).digest(); a = int.from_bytes(h[:32], 'little'); a &= (1 << 254) - 8; a |= 1 << 254
    A = _encode(_mul(a, G)); r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), 'little') % L
    R = _encode(_mul(r, G)); k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), 'little') % L
    return R + ((r + k * a) % L).to_bytes(32, 'little')

def verify(pk, msg, sig):
    if len(pk) != 32 or len(sig) != 64: return False
    A = _decode(pk); R = _decode(sig[:32])
    if A is None or R is None: return False
    s = int.from_bytes(sig[32:], 'little')
    if s >= L: return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), 'little') % L
    return _eq(_mul(s, G), _add(R, _mul(k, A)))

def greeting(head_eph, mem_eph, key, model, split, last, n_embd, kind, mem_inst, head_inst, intent, pv=0, hkey=None):
    # what a member signs in its HELLO_OK (tools\mt-block\mt-id.h, greeting()): "MTB2-ID2", each field with its length before it;
    # plan 06.4: to a head that named itself (hkey, idv 3) "MTB2-ID3", the same fields then hkey
    t = b'MTB2-ID3' if hkey else b'MTB2-ID2'
    for f in (head_eph, mem_eph, key, model, str(split), str(last), str(n_embd), kind, mem_inst, head_inst, intent, str(pv)) + ((hkey,) if hkey else ()):
        b = f if isinstance(f, bytes) else f.encode('utf-8'); t += struct.pack('<I', len(b)) + b
    return t

def head_greeting(head_eph, hkey, model, split, last, n_embd, inst, intent):
    # plan 06.4 (block-layer-spec I23, "the head's name"): what a head signs in its HELLO (idv 3), mt-id.h's head_greeting():
    # "MTB2-HD1", each field with its u32 LE length before it; split, last and width each a u32 LE
    t = b'MTB2-HD1'
    for f in (head_eph, hkey, model, struct.pack('<I', split), struct.pack('<I', last), struct.pack('<I', n_embd), inst, intent):
        b = f if isinstance(f, bytes) else f.encode('utf-8'); t += struct.pack('<I', len(b)) + b
    return t

def head_join_fields(hd1, conv, vs, notice, est_kb, open_n, pv):
    # round 416 (block-layer-spec "The join's fields signed", KEY-I5): mt-id.h's head_join_fields(): "MTB2-HD2", each field with its
    # u32 LE length before it: MTB2-HD1's whole text, conv (as sent), vs and notice (u32 LE), est_kb and open_n (decimal text), pv (u32 LE)
    t = b'MTB2-HD2'
    for f in (hd1, conv, struct.pack('<I', vs), struct.pack('<I', notice), est_kb, open_n, struct.pack('<I', pv)):
        b = f if isinstance(f, bytes) else f.encode('utf-8'); t += struct.pack('<I', len(b)) + b
    return t

VECTORS = [   # RFC 8032 section 7.1: seed, public key, message, signature
    ('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '',
     'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
    ('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72',
     '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'),
    ('c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', 'af82',
     '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'),
]
def selftest():
    ok = True
    for seed, pk, msg, sig in VECTORS:
        seed, pk, msg, sig = bytes.fromhex(seed), bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        ok = ok and public_key(seed) == pk and sign(seed, msg) == sig and verify(pk, msg, sig) and not verify(pk, msg + b'x', sig) and not verify(pk, msg, sig[:63] + bytes([sig[63] ^ 1]))
    g = head_greeting(bytes(32), bytes([1]) + bytes(31), 'abc', 25, 39, 2048, 'id', 'join')   # plan 06.4: the layout mt-id.h's selftest_keys checks (125 bytes)
    ok = ok and len(g) == 125 and g[:8] == b'MTB2-HD1' and g[87] == 4 and g[91] == 25 and g[99] == 39 and g[108] == 8 and g[121:] == b'join'
    return ok

if __name__ == '__main__':
    print('ed25519.py: RFC 8032 vectors', 'ok' if selftest() else 'WRONG')
