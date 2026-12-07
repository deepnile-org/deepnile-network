# RFC 9162's Merkle tree (docs\update-trust-spec.md 4d; plan 05's 05.10): the public log of releases. Hashing only, no
# signature (the tree head rides in timestamp.json, which TUF signs). The standard library only.
#   leaf_hash(data)                      SHA-256(0x00 | data)
#   mth(leaves)                          the tree head of a list of leaf hashes (RFC 9162 2.1.1)
#   consistency_proof(m, leaves)         the proof that the first m leaves' tree is a prefix (2.1.4.1)
#   verify_consistency(m, n, h_m, h_n, proof)   True when the tree of size n extends the one of size m (2.1.4.2)
#   inclusion_proof(i, leaves), verify_inclusion(i, n, leaf, root, proof)   (2.1.3)
#   python merkle.py --selfcheck         the RFC's algorithms against a brute-force check, every m <= n <= 33
import hashlib, sys

def _h(b): return hashlib.sha256(b).digest()
def leaf_hash(data): return _h(b'\x00' + data)
def node_hash(left, right): return _h(b'\x01' + left + right)
def _k(n):   # the largest power of two smaller than n (n > 1)
    k = 1
    while k * 2 < n: k *= 2
    return k

def mth(leaves):
    n = len(leaves)
    if n == 0: return _h(b'')
    if n == 1: return leaves[0]
    k = _k(n)
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))

def _subproof(m, leaves, b):
    n = len(leaves)
    if m == n: return [] if b else [mth(leaves)]
    k = _k(n)
    if m <= k: return _subproof(m, leaves[:k], b) + [mth(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]

def consistency_proof(m, leaves):
    if not 0 < m <= len(leaves): raise ValueError('a consistency proof needs 0 < m <= n')
    return _subproof(m, leaves, True)

def verify_consistency(m, n, h_m, h_n, proof):
    if m < 1 or m > n: return False
    if m == n: return not proof and h_m == h_n
    path = list(proof)
    if not path: return False
    if m & (m - 1) == 0: path.insert(0, h_m)   # m an exact power of two
    fn, sn = m - 1, n - 1
    while fn & 1: fn >>= 1; sn >>= 1
    fr = fs = path[0]
    for c in path[1:]:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr); fs = node_hash(c, fs)
            if not fn & 1:
                while not fn & 1 and fn != 0: fn >>= 1; sn >>= 1
        else:
            fs = node_hash(fs, c)
        fn >>= 1; sn >>= 1
    return fr == h_m and fs == h_n and sn == 0

def inclusion_proof(i, leaves):
    n = len(leaves)
    if n == 1: return []
    k = _k(n)
    if i < k: return inclusion_proof(i, leaves[:k]) + [mth(leaves[k:])]
    return inclusion_proof(i - k, leaves[k:]) + [mth(leaves[:k])]

def verify_inclusion(i, n, leaf, root, proof):
    if i >= n: return False
    fn, sn, r = i, n - 1, leaf
    for p in proof:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0: fn >>= 1; sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root

def selfcheck(top=33):
    leaves = [leaf_hash(b'release %d' % i) for i in range(top)]
    for n in range(1, top + 1):
        hn = mth(leaves[:n])
        for m in range(1, n + 1):
            p = consistency_proof(m, leaves[:n])
            if not verify_consistency(m, n, mth(leaves[:m]), hn, p): return 'consistency %d -> %d refused' % (m, n)
            if m < n and verify_consistency(m, n, mth(leaves[:m]), _h(b'another root'), p): return 'a wrong root taken (%d -> %d)' % (m, n)
        for i in range(n):
            if not verify_inclusion(i, n, leaves[i], hn, inclusion_proof(i, leaves[:n])): return 'inclusion %d of %d refused' % (i, n)
    return ''

if __name__ == '__main__':
    if '--selfcheck' in sys.argv:
        w = selfcheck(); print('merkle selfcheck: %s' % (w or 'ok (consistency and inclusion, every m <= n <= 33)')); sys.exit(1 if w else 0)
