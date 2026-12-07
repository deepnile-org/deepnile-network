"""dirsim: finding a block's swarm on the DHT when some of its nodes lie (docs\\directory-spec.md: D-R5, DIR-I3).

A simulation in plain Python of Kademlia lookups over N node ids (160 bits), every number an assumption set below:
  - routing: each node knows up to K_BUCKET nodes of each of its buckets, drawn at random from the nodes really in that
    bucket (a well-kept table; churn is not modelled here). A bucket of node x is a contiguous range of the sorted ids
    (the ids sharing x's first i bits and differing at bit i), so it is drawn lazily with a bisect.
  - the swarm's meeting point: a key T (BLAKE2b of the model, the block, the region: here a random id). HOLDERS holders
    announce themselves at the K_BUCKET nodes closest to T that their own (honest, single-path) lookup finds; a node
    keeps up to STORE_MAX announcements for a key and answers a sample of up to ANSWER_MAX.
  - hostile nodes (a share H of the ids, colluding): asked for nodes, they answer the K_BUCKET hostile ids closest to
    the target (they pull lookups into their own region); asked for the swarm, they answer no honest holder (they hide
    them) and drop the announcements they get.
  - 'targeted': the attacker also ground T_NEAR ids closer to T than any honest node (each a puzzle per try; the
    spec's cost estimate is in the report, not simulated).
  - a head's lookup: S/Kademlia's d disjoint paths (alpha = 3 in parallel on each, no node used by two paths), then
    the swarm asked of the K_BUCKET closest each path ended with. Found: the distinct honest holders in the answers.
  - 'tight': T_TIGHT ids ground only within the 20th honest distance (as close as honest ones; 5,000 tries each).
  - defences: several meeting points (holders announce at each, heads look up each; an attack may hit one or all),
    and the density check (an id 2^8 times closer than its rank allows is not stored at nor asked).
  DIR-I3: with 20% hostile nodes, a head finds at least 8 honest holders of each block in its region in 99% of
  lookups. Reported for the cases in CASES (round 198).
  python dirsim.py [--nodes 100000] [--lookups 300] [--seed 1] [--json out.json]
"""
import argparse, bisect, json, random, time

ap = argparse.ArgumentParser()
ap.add_argument('--nodes', type=int, default=100000)
ap.add_argument('--lookups', type=int, default=300)
ap.add_argument('--seed', type=int, default=1)
ap.add_argument('--json', default='')
A = ap.parse_args()

BITS, K_BUCKET, ALPHA = 160, 20, 3
HOLDERS, STORE_MAX, ANSWER_MAX = 600, 100, 50   # a region's holders of one block (22k holders / about 36 swarms)
NEED = 8
T_NEAR = 20
T_TIGHT = 60       # 'tight': ids ground only as close as honest ones (within the 20th honest distance): 5,000 tries each
DENS_BITS = 8      # the density check: the i-th closest suspect when 2^8 times closer than i x 2^160 / N

def run(H, d, targeted, seed, points=1, hit=1, dens=False):   # targeted: '', 'near' or 'tight'; hit: the points attacked
    rng = random.Random(seed)
    ids = sorted(rng.getrandbits(BITS) for _ in range(A.nodes))
    Ts = [rng.getrandbits(BITS) for _ in range(points)]   # the swarm's meeting points (BLAKE2b(model, block, region, i))
    d20 = 20 * (1 << BITS) // A.nodes                     # about the 20th honest distance
    near = set()
    for T in Ts[:hit] if targeted and H > 0 else []:
        if targeted == 'near': near |= {T ^ rng.getrandbits(BITS - 24) for _ in range(T_NEAR)}
        else: near |= {T ^ rng.randrange(d20) for _ in range(T_TIGHT)}
    if near: ids = sorted(set(ids) | near)
    others = [i for i, x in enumerate(ids) if x not in near]
    hostile = set(i for i, x in enumerate(ids) if x in near) | set(rng.sample(others, int(H * len(others))))
    idx = {x: i for i, x in enumerate(ids)}
    hostile_ids = sorted(ids[i] for i in hostile)
    tables = {}

    def bucket(i, b):   # node i's known nodes of bucket b (its first b bits shared, bit b different)
        key = (i, b)
        if key in tables: return tables[key]
        x = ids[i]; shift = BITS - b - 1
        lo = ((x >> (shift + 1)) << (shift + 1)) | ((((x >> shift) & 1) ^ 1) << shift)
        hi = lo + (1 << shift)
        a, z = bisect.bisect_left(ids, lo), bisect.bisect_left(ids, hi)
        r = random.Random(hash((seed, i, b)))
        pick = list(range(a, z)) if z - a <= K_BUCKET else r.sample(range(a, z), K_BUCKET)
        tables[key] = pick; return pick

    def closest_known(i, target, n):   # an honest node's answer: the n closest it knows
        x = ids[i]; out = []
        d0 = x ^ target
        b = BITS - d0.bit_length() if d0 else BITS - 1
        for bb in range(min(b, BITS - 1), -1, -1):
            out.extend(bucket(i, bb))
            if len(out) >= 3 * n: break
        for bb in range(b + 1, min(BITS, b + 12)):
            out.extend(bucket(i, bb))
        out = list(set(out) - {i})
        out.sort(key=lambda j: ids[j] ^ target)
        return out[:n]

    def hostile_answer(target, n):   # the colluders: the n hostile ids closest to the target
        j = bisect.bisect_left(hostile_ids, target)
        cand = hostile_ids[max(0, j - 4 * n): j + 4 * n]
        cand.sort(key=lambda x: x ^ target)
        return [idx[x] for x in cand[:n]]

    def ask(i, target):
        return hostile_answer(target, K_BUCKET) if i in hostile else closest_known(i, target, K_BUCKET)

    def unsuspect(short, target):   # the density check: drop ids impossibly close for their rank, keep K_BUCKET
        if not dens: return short[:K_BUCKET]
        out = [j for r, j in enumerate(short) if (ids[j] ^ target) << DENS_BITS >= (r + 1) * (1 << BITS) // A.nodes]
        return out[:K_BUCKET]

    def lookup(start, target, paths):   # S/Kademlia disjoint paths; -> the closest each path ended with
        seeds = closest_known(start, target, K_BUCKET * paths)
        used = set(seeds); ends = []
        groups = [seeds[p::paths] for p in range(paths)]
        for g in groups:
            short = sorted(g, key=lambda j: ids[j] ^ target)[:K_BUCKET]; asked = set()
            for _ in range(40):
                todo = [j for j in short if j not in asked][:ALPHA]
                if not todo: break
                for j in todo:
                    asked.add(j)
                    for n in ask(j, target):
                        if n in used and n not in short: continue   # disjoint: a node belongs to one path
                        used.add(n)
                        if n not in short: short.append(n)
                short = sorted(short, key=lambda j: ids[j] ^ target)[:K_BUCKET * (3 if dens else 1)]
            ends.append(unsuspect(short, target))
        return ends

    # the holders announce (each from its own node, honest)
    holders = rng.sample([i for i in range(len(ids)) if i not in hostile], HOLDERS)
    store = {}
    for h in holders:
        for T in Ts:
            for j in lookup(h, T, 1)[0]:
                if j in hostile: continue
                s = store.setdefault((j, T), [])
                if len(s) < STORE_MAX: s.append(h)
    found = []
    t0 = time.time()
    for _ in range(A.lookups):
        start = rng.choice([i for i in rng.sample(range(len(ids)), 50) if i not in hostile])
        got = set()
        for T in Ts:
          for end in lookup(start, T, d):
            for j in end:
                if j in hostile: continue
                s = store.get((j, T), [])
                got.update(s if len(s) <= ANSWER_MAX else rng.sample(s, ANSWER_MAX))
        found.append(len(got))
    ok = sum(1 for f in found if f >= NEED) / len(found)
    return {'hostile': H, 'paths': d, 'targeted': targeted or 'no', 'points': points, 'hit': hit if targeted else 0, 'density_check': dens, 'ok_share': round(ok, 4),
            'found_median': sorted(found)[len(found) // 2], 'found_min': min(found),
            'stored_at': len(store), 'sim_s': round(time.time() - t0, 1)}

R = []
CASES = [(0.0, 1, '', 1, 1, False), (0.2, 1, '', 1, 1, False), (0.2, 3, '', 1, 1, False),
         (0.2, 3, 'near', 1, 1, False), (0.2, 3, 'near', 8, 1, False), (0.2, 3, 'near', 8, 8, False),
         (0.2, 3, 'near', 1, 1, True), (0.2, 3, 'near', 8, 8, True), (0.2, 3, 'tight', 1, 1, False), (0.2, 3, 'tight', 1, 1, True),
         (0.2, 3, 'tight', 8, 8, True), (0.1, 3, 'near', 8, 8, True)]
for c in CASES:
    r = run(c[0], c[1], c[2], A.seed, c[3], c[4], c[5]); R.append(r); print(json.dumps(r), flush=True)
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
