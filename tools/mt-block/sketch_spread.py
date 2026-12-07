# SK1 (plan 04.4's TESTS, M3 (4); docs\chain-spec.md 5 "what is left" and 17.9i): how far apart two members' rows of two kinds
# are, in full and as 64-number sketches, and how far a copy with 0.25 relative noise is. A measure, registered on its own
# before anything is built on it: if it passes, a later round may put the sketch into C4 (every message, 256 bytes a row).
#
# Input: two files written by MT_BLOCK_TEST_DUMP_ROWS (a chained member's test switch, chain-spec 17.9a): records of
# u32 msg_id | u32 n | n x width float32 (little-endian), one record a message it computed (a message computed again after a
# REWIND: its last record counts). Rows are matched by (msg_id, row); the first file is the reference.
# For every row present in both:
#   full    = |a - b| / |a|                      (cross_check's distance, chain-spec 5)
#   sketch  = |S a - S b| / |S a|, S a 64 x width matrix of +-1 drawn from the msg_id (a seed a message, the head's own in C4)
#   noisy   = the sketch distance of a against a + e, e a gaussian vector scaled to 0.25 |a| (seeded by msg_id and row)
# Pass (the plan's): the honest pair's sketch under 0.15 in 99% of rows and the noisy copy's over 0.18 in 99% of rows.
#   python tools\mt-block\sketch_spread.py <dumpA> <dumpB> [--width 2048] [--k 64] [--noise 0.25] [--json out.json]
# Exit 0 pass, 1 fail, 2 the input does not read (no common row). Standard library only (numpy when present: faster).
import argparse, json, math, random, struct, sys

def read_dump(path, width):
    out = {}
    with open(path, 'rb') as f:
        b = f.read()
    q = 0
    while q + 8 <= len(b):
        mid, n = struct.unpack_from('<II', b, q); q += 8
        need = n * width * 4
        if n < 1 or q + need > len(b):
            break
        rows = struct.unpack_from('<%df' % (n * width), b, q); q += need
        for r in range(n):
            out[(mid, r)] = rows[r * width:(r + 1) * width]
    return out

def signs(seed, k, width):
    g = random.Random(seed)
    return [[1.0 if g.getrandbits(1) else -1.0 for _ in range(width)] for _ in range(k)]

def project(S, x):
    return [sum(s * v for s, v in zip(row, x)) for row in S]

def norm(x):
    return math.sqrt(sum(v * v for v in x))

def rel(a, b):
    na = norm(a)
    return norm([x - y for x, y in zip(a, b)]) / (na if na > 0 else 1.0)

def pct(v, p):
    if not v:
        return float('nan')
    s = sorted(v); i = min(len(s) - 1, max(0, int(math.ceil(p / 100.0 * len(s))) - 1))
    return s[i]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('a'); ap.add_argument('b')
    ap.add_argument('--width', type=int, default=2048); ap.add_argument('--k', type=int, default=64)
    ap.add_argument('--noise', type=float, default=0.25); ap.add_argument('--json', default='')
    ap.add_argument('--honest-max', type=float, default=0.15); ap.add_argument('--noisy-min', type=float, default=0.18)
    a = ap.parse_args()
    A, B = read_dump(a.a, a.width), read_dump(a.b, a.width)
    keys = sorted(set(A) & set(B))
    if not keys:
        print('SK1: no row in both files (%d and %d rows)' % (len(A), len(B))); return 2
    try:
        import numpy as np
    except ImportError:
        np = None
    full, sk, noisy = [], [], []
    cache = {}
    for key in keys:
        mid, r = key
        if mid not in cache:
            cache.clear()
            if np is not None:
                g = np.random.default_rng(mid); cache[mid] = np.where(g.integers(0, 2, size=(a.k, a.width)) == 1, 1.0, -1.0)
            else:
                cache[mid] = signs(mid, a.k, a.width)
        S = cache[mid]
        if np is not None:
            x = np.asarray(A[key], dtype=np.float64); y = np.asarray(B[key], dtype=np.float64)
            nx = np.linalg.norm(x) or 1.0
            gn = np.random.default_rng(mid * 1000003 + r).standard_normal(a.width); e = gn / (np.linalg.norm(gn) or 1.0) * a.noise * nx
            sx, sy, se = S @ x, S @ y, S @ (x + e); ns = np.linalg.norm(sx) or 1.0
            full.append(float(np.linalg.norm(x - y) / nx)); sk.append(float(np.linalg.norm(sx - sy) / ns)); noisy.append(float(np.linalg.norm(sx - se) / ns))
        else:
            x, y = list(A[key]), list(B[key]); nx = norm(x) or 1.0
            g = random.Random(mid * 1000003 + r); gn = [g.gauss(0.0, 1.0) for _ in range(a.width)]; ng = norm(gn) or 1.0
            z = [v + w / ng * a.noise * nx for v, w in zip(x, gn)]
            sx, sy, sz = project(S, x), project(S, y), project(S, z)
            full.append(rel(x, y)); sk.append(rel(sx, sy)); noisy.append(rel(sx, sz))
    n = len(keys)
    honest_ok = sum(1 for v in sk if v < a.honest_max) / n; noisy_ok = sum(1 for v in noisy if v > a.noisy_min) / n
    ok = honest_ok >= 0.99 and noisy_ok >= 0.99
    res = {'rows': n, 'full_p50': pct(full, 50), 'full_p99': pct(full, 99), 'sketch_p50': pct(sk, 50), 'sketch_p99': pct(sk, 99),
           'noisy_p1': pct(noisy, 1), 'noisy_p50': pct(noisy, 50), 'honest_under': honest_ok, 'noisy_over': noisy_ok, 'pass': ok}
    if a.json:
        with open(a.json, 'w') as f:
            json.dump(res, f, indent=1)
    print('SK1: %d rows; full p50 %.4f p99 %.4f; sketch p50 %.4f p99 %.4f (under %.2f in %.1f%%); noisy sketch p1 %.4f p50 %.4f (over %.2f in %.1f%%): %s'
          % (n, res['full_p50'], res['full_p99'], res['sketch_p50'], res['sketch_p99'], a.honest_max, 100 * honest_ok, res['noisy_p1'], res['noisy_p50'], a.noisy_min, 100 * noisy_ok, 'PASS' if ok else 'FAIL'))
    return 0 if ok else 1

if __name__ == '__main__':
    sys.exit(main())
