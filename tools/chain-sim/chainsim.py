"""chainsim: placement and chain choice on a swarm of home devices (plan M1/M5, tests C-02, C-03, C-04, C-06, C-07).

A simulation in plain Python, no device needed. What it models (every number is an assumption, written where it is set):
  - the model: a template of fixed units (decision 3: 4 layers a unit); the 122B: 48 layers, 12 units of ~5.8 GB.
  - members: device classes (memory for layers, ms a layer a step, upload), a place (a region and its own last mile).
    The trip between two members = the regions' distance + both last miles (+ jitter over time in C-07).
  - placement (plan 4.4): members join one by one; each takes as many units as its memory holds (the fastest-largest
    rule is about length within memory), starting where nearby coverage is weakest (target: every unit held by 3
    members within 40 ms of it, at least 2). Petals' rebalancing: at random times a member moves only if the swarm's
    bottleneck capacity rises by 20% or more, and never if it is the only holder of one of its units.
  - a chain for a user: the user's device -> m1 -> m2 -> ... -> the user's device, every unit computed once, a member
    may compute part of its share. Cost of one step = sum of each member's compute (its ms a layer x the layers, x its
    load factor) + every hop's one-way trip + the wire time of one row (4 KB in bf16) on the sender's upload.
    The best chain: a shortest path over (next unit, previous member) states (Dijkstra).
  - what a user knows: its own trip to every member measured (5% error), the trips between members only estimated
    from their cards (network coordinates: 25% error), loads as the cards last said (stale).
Tests (every rule registered in results\\manager-findings.md before the run):
  C-02  the chain chosen on what the user knows, against the best chain on the truth: within 5% in 95% of the trials.
  C-03  the members that compute the most layers in chosen chains are the fast ones (Spearman speed vs layers a use).
  C-04  the time from the press to the start: the directory question, the choice, the reservations (in parallel), the
        links between neighbours; target <= 2 s.
  C-06  50 users at once from the same stale view: refusals, retries, the most sessions on one member, each user's
        cost against its own best on the final loads.
  C-07  trips that change (a random walk and spikes): re-planning between answers with a 20% gain rule against none:
        switches per user per 10 answers, and the cost against the best at each answer.
  python chainsim.py [--seed S] [--members 200] [--trials 400] [--json out.json]
  python chainsim.py --dump-graphs DIR [--graphs 20] [--seed S] [--members 200]   (plan 04.6's CS1: chain-spec 19.2's
        graphs, model r148, each with its expected chain, for `mt-block choose`)
  python chainsim.py --dump-graphs DIR --runs [...]   (plan 09.4's UN1: chain-spec 26.2's graphs with runs: units, each member a
        node of its run, the expected chain best_chain's, its slices)
"""
import argparse, heapq, json, math, random, statistics as st, time

# ---- the model (assumption: the 122B, Q4: ~70 GB over 48 layers) ----
LAYERS, UNIT = 48, 4
UNITS = LAYERS // UNIT
UNIT_GB = 70.0 / UNITS
ROW_BYTES = 2048 * 2          # one hidden row in bf16 (the 122B's n_embd is 3072 in fact; 2048 x 2 is the 35B's: kept small)

# ---- device classes (assumption; ms a layer for one step of one row, from the lab's order of magnitude) ----
CLASSES = [  # name, share, memory for layers (GB), ms a layer, upload Mbps (low, high)
    ('laptop-igpu', 0.25,  7.0, 6.0, (5, 20)),
    ('pc-8gb-card', 0.25, 12.0, 2.5, (10, 40)),   # card + its RAM office (round 112: 8 GB card, RAM holds the rest)
    ('mac-16',      0.15, 11.0, 3.0, (10, 40)),
    ('pc-16gb-card',0.15, 18.0, 1.6, (10, 50)),
    ('pc-24gb-card',0.12, 24.0, 1.1, (20, 100)),
    ('mac-64',      0.08, 52.0, 2.0, (20, 100)),
]
# regions (assumption): a point each; the trip between regions = the distance in ms (both ways), plus the last miles
REGIONS = {'cairo': (0, 0), 'alex': (6, 4), 'delta': (4, 2), 'upper-egypt': (8, -10), 'gulf': (60, -20), 'europe': (-30, 45)}
REGION_SHARE = {'cairo': 0.35, 'alex': 0.15, 'delta': 0.15, 'upper-egypt': 0.1, 'gulf': 0.15, 'europe': 0.1}
SLOTS = 4                     # sessions a member serves at once (round 143: two on one member, each no slower)
LOAD_X = 0.12                 # a member's step costs (1 + LOAD_X x sessions it already serves) (batching is cheap)
NEAR_MS = 40.0                # coverage counts members within this trip of the unit's other holders


class Member:
    __slots__ = ('id', 'cls', 'mem', 'ms', 'up', 'region', 'mile', 'units', 'load', 'alive')
    def __init__(s, i, rng):
        r = rng.random(); acc = 0
        for c in CLASSES:
            acc += c[1]
            if r <= acc: break
        s.id, s.cls, s.mem, s.ms = i, c[0], c[2], c[3] * rng.uniform(0.85, 1.15)
        s.up = rng.uniform(*c[4])
        r = rng.random(); acc = 0
        for k, v in REGION_SHARE.items():
            acc += v
            if r <= acc: break
        s.region, s.mile = k, rng.uniform(2, 18)   # its own last mile, one way (ms)
        s.units, s.load, s.alive = (0, 0), 0, True
    def cap(s): return max(1, min(UNITS, int(s.mem // UNIT_GB)))
    def holds(s, u): return s.units[0] <= u < s.units[1]


def region_ms(a, b):
    (x1, y1), (x2, y2) = REGIONS[a], REGIONS[b]
    return math.hypot(x1 - x2, y1 - y2) * 1.0 + (3.0 if a != b else 1.0)


def trip(a, b, jit=None):
    """Round trip between two places (a member or a user: anything with region and mile), ms."""
    t = region_ms(a.region, b.region) + 2 * (a.mile + b.mile)
    if jit is not None: t *= jit
    return t


class User:
    __slots__ = ('region', 'mile', 'up')
    def __init__(s, rng):
        r = rng.random(); acc = 0
        for k, v in REGION_SHARE.items():
            acc += v
            if r <= acc: break
        s.region, s.mile, s.up = k, rng.uniform(2, 18), rng.uniform(5, 40)


# ---- placement ----
def coverage(members, u, near_of=None):
    hs = [m for m in members if m.alive and m.holds(u)]
    if near_of is None: return len(hs)
    return sum(1 for m in hs if trip(m, near_of) <= NEAR_MS)


def place(members, rng):
    for m in members:
        L = m.cap(); best, bs = 0, None
        for s0 in range(0, UNITS - L + 1):
            # the weakest nearby coverage first, then the weakest overall
            deficit = sum(max(0, 3 - coverage(members, u, m)) for u in range(s0, s0 + L))
            total = sum(coverage(members, u) for u in range(s0, s0 + L))
            key = (deficit, -total, rng.random())
            if bs is None or key > bs: bs, best = key, s0
        m.units = (best, best + L)


def bottleneck(members):
    return min(sum(1.0 / m.ms for m in members if m.alive and m.holds(u)) for u in range(UNITS))


def rebalance(members, rng, rounds=3):
    """Petals: at a random time a member checks if moving raises the swarm's bottleneck by 20%; never the only holder."""
    moves = 0
    for _ in range(rounds):
        for m in rng.sample(members, len(members)):
            if any(coverage(members, u) <= 1 for u in range(*m.units)): continue
            old, cur = bottleneck(members), m.units
            L = cur[1] - cur[0]; best, bv = cur, old
            for s0 in range(0, UNITS - L + 1):
                m.units = (s0, s0 + L); v = bottleneck(members)
                if v > bv: bv, best = v, m.units
            m.units = best if bv >= 1.2 * old else cur
            if m.units != cur: moves += 1
    return moves


# ---- chain choice ----
def step_cost(m, n_units, load=None):
    ld = m.load if load is None else load
    return m.ms * UNIT * n_units * (1 + LOAD_X * ld)


def wire_ms(sender_up_mbps):
    return ROW_BYTES * 8 / (sender_up_mbps * 1000.0)


def best_chain(user, members, rtt_um, rtt_mm, loads, exclude=(), noise=None):
    """Shortest path. rtt_um[m.id]: user<->member trip; rtt_mm(a, b): member<->member trip; loads[m.id]; returns
    (cost, [(member, u0, u1), ...]). noise: a dict member id -> factor on its compute (the small randomness of 4.7)."""
    alive = [m for m in members if m.alive and m.id not in exclude and loads[m.id] < SLOTS]
    by_unit = [[m for m in alive if m.holds(u)] for u in range(UNITS)]
    # state: (unit to compute next, previous member id or -1 for the user); a member computes a run [u, v) of its share
    dist = {(0, -1): 0.0}; prev = {}
    pq = [(0.0, 0, -1)]
    best = (math.inf, None)
    mem_by_id = {m.id: m for m in alive}
    while pq:
        d, u, p = heapq.heappop(pq)
        if d > dist.get((u, p), math.inf): continue
        if u == UNITS:
            # back to the user: the last hop
            back = rtt_um[p] / 2 + wire_ms(mem_by_id[p].up)
            if d + back < best[0]: best = (d + back, (u, p))
            continue
        for m in by_unit[u]:
            if m.id == p: continue
            hop = (rtt_um[m.id] / 2 + wire_ms(user.up)) if p == -1 else (rtt_mm(mem_by_id[p], m) / 2 + wire_ms(mem_by_id[p].up))
            f = noise.get(m.id, 1.0) if noise else 1.0
            for v in range(u + 1, m.units[1] + 1):
                nd = d + hop + step_cost(m, v - u, loads[m.id]) * f
                if nd < dist.get((v, m.id), math.inf):
                    dist[(v, m.id)] = nd; prev[(v, m.id)] = (u, p)
                    heapq.heappush(pq, (nd, v, m.id))
    if best[1] is None: return math.inf, []
    chain, s = [], best[1]
    while s in prev:
        pu, pp = prev[s]; chain.append((mem_by_id[s[1]], pu, s[0])); s = (pu, pp)
    chain.reverse()
    return best[0], chain


def chain_cost(user, chain, loads, rtt_um, rtt_mm):
    """A given chain's cost of one step on given trips (the truth, or a user's view)."""
    if not chain: return math.inf
    c, p = 0.0, None
    for m, u0, u1 in chain:
        hop = (rtt_um[m.id] / 2 + wire_ms(user.up)) if p is None else (rtt_mm(p, m) / 2 + wire_ms(p.up))
        c += hop + step_cost(m, u1 - u0, loads[m.id]); p = m
    return c + rtt_um[p.id] / 2 + wire_ms(p.up)


def true_cost(user, chain, loads):
    tu, tm = truth(user, chain and [m for m, _, _ in chain] or [])
    return chain_cost(user, chain, loads, tu, tm)


def views(user, members, rng, err_um=0.05, err_mm=0.25):
    """What the user knows: its own trips measured, the others estimated (fixed per pair for this user's view)."""
    rtt_um = {m.id: trip(user, m) * max(0.3, rng.gauss(1, err_um)) for m in members}
    cache = {}
    def rtt_mm(a, b):
        k = (min(a.id, b.id), max(a.id, b.id))
        if k not in cache: cache[k] = trip(a, b) * max(0.3, rng.gauss(1, err_mm))
        return cache[k]
    return rtt_um, rtt_mm


def truth(user, members):
    return {m.id: trip(user, m) for m in members}, (lambda a, b: trip(a, b))


# ---- the tests ----
def test_c02(members, rng, trials, err_mm=0.25, stale_p=0.2):
    ratios, hops = [], []
    for _ in range(trials):
        user = User(rng)
        loads = {m.id: rng.choice([0, 0, 0, 1, 1, 2]) for m in members}                       # the truth now
        stale = {k: (v if rng.random() >= stale_p else max(0, v + rng.choice([-1, 1]))) for k, v in loads.items()}  # cards
        um, mm = views(user, members, rng, err_mm=err_mm)
        _, ch = best_chain(user, members, um, mm, stale)
        tu, tm = truth(user, members)
        bc, _ = best_chain(user, members, tu, tm, loads)
        ratios.append(true_cost(user, ch, loads) / bc); hops.append(len(ch))
    within = sum(1 for r in ratios if r <= 1.05) / len(ratios)
    return {'trials': trials, 'within_5pct': round(within, 4), 'ratio_median': round(st.median(ratios), 4),
            'ratio_p95': round(sorted(ratios)[int(0.95 * (len(ratios) - 1))], 4), 'ratio_max': round(max(ratios), 4),
            'members_a_chain_median': st.median(hops)}


def spearman(x, y):
    def rank(v):
        o = sorted(range(len(v)), key=lambda i: v[i]); r = [0] * len(v)
        for k, i in enumerate(o): r[i] = k
        return r
    rx, ry = rank(x), rank(y); n = len(x)
    return 1 - 6 * sum((a - b) ** 2 for a, b in zip(rx, ry)) / (n * (n * n - 1))


def test_c03(members, rng, trials):
    used = {m.id: [] for m in members}
    for _ in range(trials):
        user = User(rng); loads = {m.id: 0 for m in members}
        tu, tm = truth(user, members)
        _, ch = best_chain(user, members, tu, tm, loads)
        for m, u0, u1 in ch: used[m.id].append((u1 - u0) * UNIT)
    xs = [(-m.ms, st.mean(used[m.id])) for m in members if used[m.id]]
    by_cls = {}
    for m in members:
        if used[m.id]: by_cls.setdefault(m.cls, []).append(st.mean(used[m.id]))
    return {'members_used': len(xs), 'spearman_speed_vs_layers': round(spearman([a for a, _ in xs], [b for _, b in xs]), 3),
            'layers_a_use_by_class': {k: round(st.mean(v), 1) for k, v in sorted(by_cls.items())},
            'share_of_uses_by_class': {k: len(v) for k, v in sorted(by_cls.items())}}


def test_c04(members, rng, trials):
    """Press -> start: one question to the directory (a trip to it), the choice (measured here, in Python), the
    reservations sent in parallel (the longest user<->member trip of the chain), the neighbours' links (the longest
    member<->member trip, they come up in parallel; a link between two devices that never met: 2 trips, round 133)."""
    tot, choose = [], []
    for _ in range(trials):
        user = User(rng); loads = {m.id: rng.choice([0, 0, 1]) for m in members}
        um, mm = views(user, members, rng)
        t0 = time.perf_counter(); _, ch = best_chain(user, members, um, mm, loads); dt = (time.perf_counter() - t0) * 1000
        directory = trip(user, rng.choice(members))
        reserve = max(trip(user, m) for m, _, _ in ch)
        links = max([2 * trip(a, b) for (a, _, _), (b, _, _) in zip(ch, ch[1:])] + [2 * trip(user, ch[0][0]), 2 * trip(ch[-1][0], user)])
        tot.append(directory + dt + reserve + links); choose.append(dt)
    return {'press_to_start_ms_median': round(st.median(tot), 1), 'p95': round(sorted(tot)[int(0.95 * (len(tot) - 1))], 1),
            'max': round(max(tot), 1), 'choice_ms_median_python': round(st.median(choose), 1)}


def test_c06(members, rng, n_users=50, randomness=0.05):
    users = [User(rng) for _ in range(n_users)]
    for m in members: m.load = 0
    view = {m.id: 0 for m in members}                  # every user sees the same (stale: empty) loads
    picks = []
    for u in users:
        um, mm = views(u, members, rng)
        noise = {m.id: rng.uniform(1 - randomness, 1 + randomness) for m in members} if randomness else None
        picks.append((u, um, mm, noise, best_chain(u, members, um, mm, view, noise=noise)[1]))
    refusals = retries = 0; final = []
    order = list(range(n_users)); rng.shuffle(order)          # the reservations arrive in some order
    for i in order:
        u, um, mm, noise, ch = picks[i]; excl = set(); tries = 0
        while True:
            full = [m for m, _, _ in ch if m.load >= SLOTS]
            if not full: break
            refusals += len(full); excl |= {m.id for m in full}; tries += 1
            cur = {m.id: m.load for m in members}             # a refusal carries the member's load: the user re-plans
            _, ch = best_chain(u, members, um, mm, cur, exclude=excl, noise=noise)
            if not ch: break
        retries += tries
        for m, _, _ in ch: m.load += 1
        final.append((u, ch))
    loads = {m.id: m.load for m in members}
    ratios = []
    for u, ch in final:
        if not ch: continue                               # not served (counted apart)
        tu, tm = truth(u, members)
        alone = {k: max(0, v - (1 if any(m.id == k for m, _, _ in ch) else 0)) for k, v in loads.items()}
        bc, _ = best_chain(u, members, tu, tm, alone)
        ratios.append(true_cost(u, ch, alone) / bc)      # both on the others' sessions (a user's own counts in neither)
    for m in members: m.load = 0
    return {'users': n_users, 'randomness': randomness, 'refusals': refusals, 'retries': retries,
            'served': sum(1 for _, ch in final if ch), 'most_sessions_on_one_member': max(loads.values()),
            'members_with_sessions': sum(1 for v in loads.values() if v), 'cost_vs_own_best_median': round(st.median(ratios), 3),
            'p95': round(sorted(ratios)[int(0.95 * (len(ratios) - 1))], 3)}


def test_c07(members, rng, n_users=10, answers=40, gain=0.20, seed=7, err_mm=0.25):
    """Trips drift (a random walk, x0.97-1.03 an answer, kept within x0.5-x3) with spikes (2% of answers a pair's trip
    x3 for 3 answers); a user re-plans between answers and switches if its estimate gains `gain` or more. The same
    drift (its own seed) for every rule compared."""
    drng = random.Random(seed)
    pairs = {}                       # (a, b) -> [drift, spike answers left, its own rng, answers applied]; a user is ('u', i)
    now = [0]
    def jf(k):                       # every pair drifts on its own rng: the same drift whatever the rule asks
        v = pairs.get(k)
        if v is None: v = pairs[k] = [1.0, 0, random.Random(f'{seed}-{k}'), 0]
        while v[3] < now[0]:
            v[0] = min(3.0, max(0.5, v[0] * v[2].uniform(0.97, 1.03)))
            if v[1] > 0: v[1] -= 1
            elif v[2].random() < 0.02: v[1] = 3
            v[3] += 1
        return v[0] * (3 if v[1] else 1)
    users = [User(drng) for _ in range(n_users)]
    loads = {m.id: 0 for m in members}
    chains = [None] * n_users
    ratios = []
    for a in range(answers):
        now[0] = a
        for i, u in enumerate(users):
            tu = {m.id: trip(u, m) * jf((('u', i), m.id)) for m in members}
            tm = lambda x, y: trip(x, y) * jf((min(x.id, y.id), max(x.id, y.id)))
            # the user's view: its own trips measured now (5% error), the others from cards (25% error)
            um = {k: v * max(0.3, drng.gauss(1, 0.05)) for k, v in tu.items()}
            cache = {}
            def mm(x, y):
                k = (min(x.id, y.id), max(x.id, y.id))
                if k not in cache: cache[k] = tm(x, y) * max(0.3, drng.gauss(1, err_mm))
                return cache[k]
            est_new, ch = best_chain(u, members, um, mm, loads)
            if chains[i] is None: chains[i] = [ch, 0]
            elif ch != chains[i][0] and est_new < chain_cost(u, chains[i][0], loads, um, mm) / (1 + gain):
                chains[i] = [ch, chains[i][1] + 1]
            bc, _ = best_chain(u, members, tu, tm, loads)
            ratios.append(chain_cost(u, chains[i][0], loads, tu, tm) / bc)
    sw = [c[1] * 10 / (answers - 1) for c in chains]
    return {'gain_rule': gain, 'switches_per_10_answers_mean': round(st.mean(sw), 3), 'max': round(max(sw), 3),
            'cost_vs_best_mean': round(st.mean(ratios), 4), 'p95': round(sorted(ratios)[int(0.95 * (len(ratios) - 1))], 4)}


# ---- CS1's graphs (chain-spec 19.2, model "r148"; plan 04.6's piece e): this simulator's chain choice as mt-block's
# `choose` reads it, a unit a block, a member a candidate of each unit it holds; each graph carries its expected answer ----
def cs1_graph(user, members, keep=16):
    """-> (the graph as chain-spec 19.2's JSON object, cut): a block's candidates are its `keep` best by compute + rtt/2 (the
    chooser's own cut), the expected chain an exact DP over them with this file's costs; cut: whether any block lost one."""
    tu, _ = truth(user, members)
    W, B = 1024, 1024 * 32                       # rows 1, W x 32 bits = ROW_BYTES x 8: the hop's wire time is wire_ms's
    assert B == ROW_BYTES * 8
    comp = lambda m: step_cost(m, 1, m.load)      # one unit's step, its load as now
    blocks, cut = [], False
    for u in range(UNITS):
        hs = sorted((m for m in members if m.alive and m.holds(u) and m.load < SLOTS), key=lambda m: (comp(m) + tu[m.id] / 2, 'm%d' % m.id))
        cut = cut or len(hs) > keep; blocks.append(hs[:keep])
    if any(not b for b in blocks): return None, cut
    # the exact DP over (block, its lead): r148's rules, a hop between one member's units costs 0
    best = [{m.id: (tu[m.id] / 2 + wire_ms(user.up) + comp(m), None) for m in blocks[0]}]
    for u in range(1, UNITS):
        cur = {}
        for m in blocks[u]:
            c = min(((best[u - 1][p.id][0] + (0.0 if p.id == m.id else trip(p, m) / 2 + wire_ms(p.up)), p.id) for p in blocks[u - 1]), key=lambda x: (x[0], 'm%d' % x[1]))
            cur[m.id] = (c[0] + comp(m), c[1])
        best.append(cur)
    by = {m.id: m for b in blocks for m in b}
    end = min(((best[-1][i][0] + tu[i] / 2 + wire_ms(by[i].up), i) for i in best[-1]), key=lambda x: (x[0], 'm%d' % x[1]))
    leads, i = [], end[1]
    for u in range(UNITS - 1, -1, -1): leads.append(i); i = best[u][i][1]
    leads.reverse()
    cands = [{'b': u + 1, 'key': 'm%d' % m.id, 'net': '', 'own': 0, 't1': comp(m), 't512': comp(m), 'kbit': m.up * 1000.0, 'rtt': tu[m.id]}
             for u in range(UNITS) for m in blocks[u]]
    trips = {}
    for u in range(UNITS - 1):
        for a in blocks[u]:
            for c in blocks[u + 1]:
                if a.id != c.id: trips[(min(a.id, c.id), max(a.id, c.id))] = trip(a, c)
    g = {'v': 1, 'model': 'r148', 'width': W, 'rows': 1, 'words': 1, 'want': [1] * UNITS, 'band': 0, 'budget_ms': 0,
         'head': {'kbit': user.up * 1000.0, 'front_ms': 0, 'tail_ms': 0}, 'cands': cands,
         'trips': [['m%d' % a, 'm%d' % b, t] for (a, b), t in sorted(trips.items())],
         'expect': {'leads': ['m%d' % i for i in leads], 'step': end[0], 'adjacent': []}}
    return g, cut


def cs1_graph_runs(user, members, keep=16):
    """plan 09.4 (chain-spec 26.2, UN1) -> (the graph with runs, cut): every kept member a node of its run [a, b) of units, its t1 its
    run's whole step (step_cost over its units: even, as the chooser takes it); the nodes a unit's `keep` best by one unit's step +
    rtt / 2 (the chooser's own cut), their union; the expected chain best_chain's over the kept members; cut: a unit lost one."""
    tu, tm = truth(user, members)
    W, B = 1024, 1024 * 32
    assert B == ROW_BYTES * 8
    comp1 = lambda m: step_cost(m, 1, m.load)
    kept, cut = {}, False
    for u in range(UNITS):
        hs = sorted((m for m in members if m.alive and m.holds(u) and m.load < SLOTS), key=lambda m: (comp1(m) + tu[m.id] / 2, 'm%d' % m.id))
        if not hs: return None, cut
        cut = cut or len(hs) > keep
        for m in hs[:keep]: kept[m.id] = m
    ks = [kept[i] for i in sorted(kept)]
    cost, chain = best_chain(user, ks, tu, tm, {m.id: m.load for m in members})
    if not chain: return None, cut
    cands = [{'run': [m.units[0], m.units[1]], 'key': 'm%d' % m.id, 'net': '', 'own': 0, 't1': step_cost(m, m.units[1] - m.units[0], m.load),
              't512': step_cost(m, m.units[1] - m.units[0], m.load), 'kbit': m.up * 1000.0, 'rtt': tu[m.id]} for m in ks]
    trips = []   # the pairs that can follow one another: one's slice ends at a unit u the other's run starts a slice at
    for a in ks:
        for c in ks:
            if a.id < c.id and (max(a.units[0] + 1, c.units[0]) <= min(a.units[1], c.units[1] - 1) or max(c.units[0] + 1, a.units[0]) <= min(c.units[1], a.units[1] - 1)):
                trips.append(['m%d' % a.id, 'm%d' % c.id, trip(a, c)])
    g = {'v': 1, 'model': 'r148', 'units': UNITS, 'width': W, 'rows': 1, 'words': 1, 'band': 0, 'budget_ms': 0,
         'head': {'kbit': user.up * 1000.0, 'front_ms': 0, 'tail_ms': 0}, 'cands': cands, 'trips': trips,
         'expect': {'leads': ['m%d' % m.id for m, _, _ in chain], 'slices': [[u0, u1] for _, u0, u1 in chain], 'step': cost, 'adjacent': []}}
    return g, cut


def dump_graphs(members, rng, out, n, runs=False):
    """--dump-graphs: n users' graphs into out\\cs1-sSEED-gNN.json; a graph whose blocks were not cut is checked against this
    file's own Dijkstra (best_chain on the truth): the same cost, or the dump stops (its own test). plan 09.4: runs, chain-spec
    26.2's graphs (un1-sSEED-gNN.json), each checked the same way when no unit was cut."""
    import os
    os.makedirs(out, exist_ok=True); made = checked = 0
    for k in range(n):
        user = User(rng); g, cut = cs1_graph_runs(user, members) if runs else cs1_graph(user, members)
        if g is None: print('graph %d: a unit with no holder: skipped' % k); continue
        if not cut:
            tu, tm = truth(user, members); c, _ = best_chain(user, members, tu, tm, {m.id: m.load for m in members})
            if abs(c - g['expect']['step']) > 1e-9 * max(1.0, c): raise SystemExit('DUMP WRONG: graph %d, the DP %.9f against best_chain %.9f' % (k, g['expect']['step'], c))
            checked += 1
        p = os.path.join(out, '%s-s%d-g%02d.json' % ('un1' if runs else 'cs1', SEED[0], k))
        with open(p, 'w') as f: json.dump(g, f)
        made += 1
    print('DUMPED %d graphs into %s (%d with no block cut, each equal to best_chain)' % (made, out, checked))

SEED = [1]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--seed', type=int, default=1); ap.add_argument('--members', type=int, default=200)
    ap.add_argument('--trials', type=int, default=400); ap.add_argument('--json')
    ap.add_argument('--views', action='store_true', help='round 148b: C-02 and C-07 against the quality of the view')
    ap.add_argument('--dump-graphs', default='', help='plan 04.6 CS1: write graphs (chain-spec 19.2, model r148) into this folder')
    ap.add_argument('--graphs', type=int, default=20)
    ap.add_argument('--runs', action='store_true', help='plan 09.4 UN1: the graphs with runs (chain-spec 26.2)')
    a = ap.parse_args()
    rng = random.Random(a.seed); SEED[0] = a.seed
    members = [Member(i, rng) for i in range(a.members)]
    t0 = time.time()
    place(members, rng)
    if a.dump_graphs:   # CS1 (chain-spec 19.2): the placement as joined, then the graphs; the C tests are not run
        rebalance(members, rng); dump_graphs(members, rng, a.dump_graphs, a.graphs, a.runs); return
    cov0 = [coverage(members, u) for u in range(UNITS)]
    moves = rebalance(members, rng)
    cov = [coverage(members, u) for u in range(UNITS)]
    res = {'seed': a.seed, 'members': a.members, 'classes': {c[0]: sum(1 for m in members if m.cls == c[0]) for c in CLASSES},
           'coverage_after_join': cov0, 'rebalance_moves': moves, 'coverage': cov, 'bottleneck_layers_a_ms': round(bottleneck(members), 3)}
    if a.views:   # round 148b: how good must the view be (member-to-member trips, stale loads)
        for e in (0.0, 0.05, 0.10, 0.25):
            res[f'C02_err{e}'] = test_c02(members, rng, a.trials, err_mm=e)
            res[f'C02_err{e}_fresh'] = test_c02(members, rng, a.trials // 2, err_mm=e, stale_p=0.0)
        for e in (0.05, 0.10):
            res[f'C07_err{e}'] = test_c07(members, rng, err_mm=e)
            res[f'C07_err{e}_no_rule'] = test_c07(members, rng, gain=0.0, err_mm=e)
        res['seconds'] = round(time.time() - t0, 1)
        print(json.dumps(res, indent=1))
        if a.json: json.dump(res, open(a.json, 'w'), indent=1)
        return
    res['C02'] = test_c02(members, rng, a.trials)
    res['C02_worse_view'] = test_c02(members, rng, a.trials // 2, err_mm=0.5)
    res['C03'] = test_c03(members, rng, a.trials // 2)
    res['C04'] = test_c04(members, rng, a.trials // 4)
    res['C06'] = test_c06(members, rng)
    res['C06_no_randomness'] = test_c06(members, rng, randomness=0)
    res['C07'] = test_c07(members, rng)
    res['C07_no_rule'] = test_c07(members, rng, gain=0.0)
    res['seconds'] = round(time.time() - t0, 1)
    print(json.dumps(res, indent=1))
    if a.json: json.dump(res, open(a.json, 'w'), indent=1)


if __name__ == '__main__':
    main()
