"""tiersim: who does the work of each speed tier, and whether data centers take it all (docs\\tiers-fairness-spec.md).

An event simulation in plain Python of one region; every number is an assumption, set below:
  - members (classes: share of the region's homes, places, the highest tier it meets, whether on a hosting network):
      home-weak 2 places (Slow), home-ordinary 4 (Medium), home-strong 4 (Fast), home-full 4 (Max: holds the whole
      model); data-center nodes with 16 places each (Max, hosting), grouped into DC_OPS operators. The data centers'
      share of all places is set per run (--dc 0.5: half of all places).
  - requests: Poisson per tier on an evening curve, from LOW to PEAK times what the region's HOMES can serve of that
    tier; a request needs k places at k distinct members (Max 1, Fast 2, Medium 3, Slow 4) for an exponential time
    (mean HOLD_S); a request that waits longer than its patience (exponential, mean PATIENCE_S) leaves.
  - allocation (--alloc): fastest (the strongest members first: data centers win), random (two choices weighted by
    free places), random_cap (plus R3: an operator at most CAP of the tier's places in use while it has a queue),
    homefirst (R2 + R3: residential members first below Max).
  - help from above (--uphelp): none (only members whose own tier is the request's), idle (any higher member whenever it
    has a free place: the founder's first form), pressure (R4: only while the request's tier has a queue or refused
    in the last 60 s).
  - --disguise F: a share F of the data-center nodes pose as homes (residential proxies: no hosting tag, each its own
    operator); --ageweight: new identities (the disguised ones, and NEW_HOMES of the homes) are drawn at a quarter
    weight (the directory's D-R4).
  Reported: per tier the served, the waits, those who left; the work (place-seconds) and the earnings (place-seconds
  x the tier's base price) by class; the residential members' earnings Gini; T-I1 .. T-I6.
  python tiersim.py [--homes 20000] [--hours 3] [--dc 0.5] [--alloc homefirst] [--uphelp pressure] [--seed 1]
Round 551 (28 Nov 2026): a speed-only change (the free members kept in lists sorted by id; each draw's lists built from them
in the scan's own order, the same random draws): every output the code of round 200's registration's, byte for byte, as
round 551's proof compares on the same configurations.
"""
import argparse, bisect, heapq, itertools, json, math, random, statistics as st
from collections import deque

ap = argparse.ArgumentParser()
ap.add_argument('--homes', type=int, default=20000)
ap.add_argument('--hours', type=float, default=3.0)
ap.add_argument('--dc', type=float, default=0.5)
ap.add_argument('--alloc', default='homefirst', choices=['fastest', 'random', 'random_cap', 'homefirst'])
ap.add_argument('--uphelp', dest='hlp', default='pressure', choices=['none', 'idle', 'pressure'])
ap.add_argument('--disguise', type=float, default=0.0)
ap.add_argument('--ageweight', action='store_true')
ap.add_argument('--seed', type=int, default=1)
ap.add_argument('--json', default='')
A = ap.parse_args()
rng = random.Random(A.seed)

TIERS = ['Slow', 'Medium', 'Fast', 'Max']            # index = rank
K = {'Slow': 4, 'Medium': 3, 'Fast': 2, 'Max': 1}     # places a request needs (distinct members)
PRICE = {'Slow': 0.5, 'Medium': 1.0, 'Fast': 2.0, 'Max': 4.0}   # base prices, relative (the economy sets the real ones)
HOME = [('home-weak', 0.45, 2, 0), ('home-ordinary', 0.35, 4, 1), ('home-strong', 0.15, 4, 2), ('home-full', 0.05, 4, 3)]
DC_PLACES, DC_OPS = 16, 10
HOLD_S, PATIENCE_S = 300.0, 300.0
LOW, PEAK = 0.4, 1.5
CAP = 0.15
NEW_HOMES = 0.2
T_END = A.hours * 3600

class M:
    __slots__ = ('id', 'cls', 'places', 'tier', 'hosting', 'op', 'used', 'work', 'earn', 'new', 'dc')
members = []
for name, share, places, tier in HOME:
    for _ in range(int(A.homes * share)):
        m = M(); m.id = len(members); m.cls = name; m.places = places; m.tier = tier; m.hosting = False
        m.op = 'h%d' % m.id; m.used = 0; m.work = 0.0; m.earn = 0.0; m.new = rng.random() < NEW_HOMES; m.dc = False
        members.append(m)
home_places = sum(m.places for m in members)
n_dc = int(round(A.dc / (1 - A.dc) * home_places / DC_PLACES)) if A.dc < 1 else 0
for i in range(n_dc):
    m = M(); m.id = len(members); m.cls = 'data-center'; m.places = DC_PLACES; m.tier = 3; m.dc = True
    disguised = rng.random() < A.disguise
    m.hosting = not disguised; m.op = ('dcp%d' % m.id) if disguised else ('dc%d' % (i % DC_OPS)); m.new = disguised
    m.used = 0; m.work = 0.0; m.earn = 0.0; members.append(m)
    if disguised: m.cls = 'data-center (posing as a home)'

# what the region's homes can serve of each tier (requests at once), for the demand curve
home_cap = {}
for ti, t in enumerate(TIERS):
    pl = sum(m.places for m in members if not m.dc and m.tier == ti)
    home_cap[t] = max(1.0, pl / K[t])
def rate(t_name, t):
    x = t / T_END; f = LOW + (PEAK - LOW) * math.sin(math.pi * x) ** 2
    return f * home_cap[t_name] / HOLD_S

EV = []; SEQ = [0]
def at(t, kind, *x):
    SEQ[0] += 1; heapq.heappush(EV, (t, SEQ[0], kind, x))
queue = {t: deque() for t in TIERS}
refused_at = {t: -1e9 for t in TIERS}
in_use_by_op = {t: {} for t in TIERS}   # places in use per operator per tier
in_use = {t: 0 for t in TIERS}
S = {t: {'arrived': 0, 'served': 0, 'left': 0, 'waits': [], 'from_above': 0} for t in TIERS}
cap_breach = {t: 0.0 for t in TIERS}

def pressure(tn, t):
    return bool(queue[tn]) or t - refused_at[tn] < 60

def eligible(m, ti, tn, t):
    if m.used >= m.places or m.tier < ti: return False
    if m.tier == ti: return True
    if A.hlp == 'none': return False
    if A.hlp == 'idle': return True
    return pressure(tn, t)

def split_under(part, tn, L):
    """[the members of part under R3's cap, those over it], each in part's order (round 551: as the scan's two lists)."""
    if L >= 5:   # a home's operator is the home itself and holds at most its 4 places of a tier: every home is under
        j = bisect.bisect_left(part, N_HOMES, key=_ID)
        over = {op for op, c in DC_OPS_USE[tn].items() if c + 1 > L} if j < len(part) else ()
        if not over: return [part, []]
        dcs = part[j:]
        del part[j:]
        return [part + [m for m in dcs if m.op not in over], [m for m in dcs if m.op in over]]
    cnt = in_use_by_op[tn]
    return [[m for m in part if cnt.get(m.op, 0) + 1 <= L], [m for m in part if not cnt.get(m.op, 0) + 1 <= L]]

def pick(tn, t, k):
    ti = TIERS.index(tn)
    # eligible(): a member of the request's own tier, or above it when help from above is on (idle, or pressure now)
    tiers = tuple(range(ti, 4)) if (A.hlp == 'idle' or (A.hlp == 'pressure' and pressure(tn, t))) else (ti,)
    if sum(len(FREE[x]) for x in tiers) < k: return None
    capped = A.alloc in ('random_cap', 'homefirst')
    lim = CAP * max(1, in_use[tn] + k)
    chosen = []
    if A.alloc == 'fastest':   # the scan's stable sort by (-tier, -free places): tier down, free places down, id up
        for x in sorted(tiers, reverse=True):
            for f in sorted(FREEB[x], reverse=True):
                for m in FREEB[x][f]:
                    chosen.append(m)
                    if len(chosen) == k: return chosen
        return None
    homes_first = A.alloc == 'homefirst' and tn != 'Max'
    groups = []
    for hosting in ((False, True) if homes_first else (None,)):
        if hosting is None: part = list(itertools.chain.from_iterable(FREE[x] for x in tiers))
        else: part = list(itertools.chain.from_iterable(FREEH[x][hosting] for x in tiers))
        groups += split_under(part, tn, max(1, lim)) if capped else [part, []]   # R3: a priority, not a refusal
    w = lambda m: (m.places - m.used) * (0.25 if (A.ageweight and m.new) else 1.0) * rng.random()
    for g in groups:
        tries = 0
        while len(chosen) < k and g and tries < 6 * k:
            tries += 1
            a, b = rng.choice(g), rng.choice(g)
            m = a if w(a) >= w(b) else b
            if m in chosen: continue
            chosen.append(m); del g[g.index(m)]   # g's members are distinct: the scan's [x for x in g if x is not m]
        for m in g:   # what chance left: in order, so a draw never fails while places are free (R0)
            if len(chosen) == k: break
            if m not in chosen: chosen.append(m)
        if len(chosen) == k: return chosen
    return None

pool = [[m for m in members if m.tier >= ti] for ti in range(4)]
# round 551 (a speed-only change: every output the registered code's, byte for byte): the members with a free place, kept
# sorted by id: by tier (FREE), by tier and hosting (FREEH), by tier and free places (FREEB, for 'fastest'). The tiers'
# members are made in id order weak, ordinary, strong, full, then the data centers (all Max): a concatenation over tiers
# going up is in id order, as the scan of pool[ti] was.
_ID = lambda m: m.id
N_HOMES = sum(1 for m in members if not m.dc)
assert all(m.dc == (m.id >= N_HOMES) for m in members) and all(a.tier <= b.tier for a, b in zip(members, members[1:]))
FREE = [[m for m in members if m.tier == ti] for ti in range(4)]
FREEH = [{h: [m for m in members if m.tier == ti and m.hosting == h] for h in (False, True)} for ti in range(4)]
FREEB = [{} for _ in range(4)]
for m in members: FREEB[m.tier].setdefault(m.places, []).append(m)
DC_OPS_USE = {t: {} for t in TIERS}   # in_use_by_op's entries of the data centers' operators, kept beside it
def set_used(m, new):
    fo, fn = m.places - m.used, m.places - new
    if fo > 0:
        lst = FREEB[m.tier][fo]; del lst[bisect.bisect_left(lst, m.id, key=_ID)]
    if fn > 0: bisect.insort(FREEB[m.tier].setdefault(fn, []), m, key=_ID)
    if fo > 0 and fn == 0:
        for lst in (FREE[m.tier], FREEH[m.tier][m.hosting]): del lst[bisect.bisect_left(lst, m.id, key=_ID)]
        if not m.dc: FREE_HOMES[m.tier] -= 1
    if fo == 0 and fn > 0:
        for lst in (FREE[m.tier], FREEH[m.tier][m.hosting]): bisect.insort(lst, m, key=_ID)
        if not m.dc: FREE_HOMES[m.tier] += 1
    m.used = new
FREE_HOMES = [sum(1 for m in FREE[ti] if not m.dc) for ti in range(4)]   # the true homes with a free place, by tier
T2_WORK = {t: {'residential': 0.0, 'data-center': 0.0} for t in TIERS}    # place-seconds by tier, a disguised one a data center
T2_DISPLACED = {t: 0.0 for t in TIERS}

def start(tn, t, waited, req):
    ms = pick(tn, t, K[tn])
    if ms is None: return False
    d = rng.expovariate(1 / HOLD_S); ti = TIERS.index(tn)
    if tn != 'Max':   # round 551, T-I2's measures (outputs added, none changed): a data center's place where a home had room
        nd = sum(1 for m in ms if m.dc)
        if nd:
            ok = range(ti, 4) if (A.hlp == 'idle' or (A.hlp == 'pressure' and pressure(tn, t))) else (ti,)
            room = sum(FREE_HOMES[x] for x in ok) - sum(1 for m in ms if not m.dc)
            if room > 0: T2_DISPLACED[tn] += d * min(nd, room)
    for m in ms:
        T2_WORK[tn]['data-center' if m.dc else 'residential'] += d
        set_used(m, m.used + 1); in_use[tn] += 1; in_use_by_op[tn][m.op] = in_use_by_op[tn].get(m.op, 0) + 1
        if m.dc: DC_OPS_USE[tn][m.op] = in_use_by_op[tn][m.op]
        m.work += d; m.earn += d * PRICE[tn]
    if any(m.tier > ti for m in ms): S[tn]['from_above'] += 1
    S[tn]['served'] += 1; S[tn]['waits'].append(waited)
    at(t + d, 'end', tn, ms)
    return True

def serve_queues(t):
    for tn in reversed(TIERS):
        q = queue[tn]
        while q:
            req = q[0]
            if req['gone']: q.popleft(); continue
            if start(tn, t, t - req['t'], req): q.popleft(); req['gone'] = True
            else: refused_at[tn] = t; break

TI7 = {tn: [0, 0] for tn in TIERS}   # (samples with someone waiting, of which members able to serve had room)
def tick(t):
    for ti, tn in enumerate(TIERS):
        if any(not r['gone'] for r in queue[tn]):
            TI7[tn][0] += 1
            if sum(len(FREE[x]) for x in range(ti, 4)) >= K[tn]: TI7[tn][1] += 1   # pool[ti]'s members with room
    for tn in TIERS:   # T-I3: the largest operator's share of a tier's places in use, while it has a queue
        if queue[tn] and in_use[tn] > 20 and in_use_by_op[tn]:
            cap_breach[tn] = max(cap_breach[tn], max(in_use_by_op[tn].values()) / in_use[tn])
    at(t + 30, 'tick')

for tn in TIERS: at(rng.expovariate(rate(tn, 0)), 'arrive', tn)
at(30, 'tick')
quiet_work = {}
while EV:
    t, _, kind, x = heapq.heappop(EV)
    if t > T_END: break
    if kind == 'arrive':
        tn = x[0]; S[tn]['arrived'] += 1
        req = {'t': t, 'gone': False}
        if not start(tn, t, 0.0, req):
            refused_at[tn] = t   # R0: the pressure begins with this refusal, and the help from above with it
            if not start(tn, t, 0.0, req): queue[tn].append(req); at(t + rng.expovariate(1 / PATIENCE_S), 'leave', tn, req)
        at(t + rng.expovariate(rate(tn, t)), 'arrive', tn)
    elif kind == 'end':
        tn, ms = x
        for m in ms:
            set_used(m, m.used - 1); in_use[tn] -= 1; in_use_by_op[tn][m.op] -= 1
            if m.dc: DC_OPS_USE[tn][m.op] = in_use_by_op[tn][m.op]
        serve_queues(t)
    elif kind == 'leave':
        tn, req = x
        if not req['gone']: req['gone'] = True; S[tn]['left'] += 1
    elif kind == 'tick':
        tick(t)
        if abs(t - 0.1 * T_END) < 15: quiet_work = {m.id: m.work for m in members}   # the quiet start, for T-I1

def gini(v):
    v = sorted(v); n = len(v); s = sum(v)
    return 0.0 if s == 0 else (2 * sum((i + 1) * x for i, x in enumerate(v)) / (n * s)) - (n + 1) / n
classes = sorted(set(m.cls for m in members))
work = {c: sum(m.work for m in members if m.cls == c) for c in classes}
earn = {c: sum(m.earn for m in members if m.cls == c) for c in classes}
tw, te = sum(work.values()) or 1, sum(earn.values()) or 1
res = [m for m in members if not m.dc]
# T-I1: in the quiet start, each residential class's share of the work against its share of the places
qw = {c: sum(quiet_work.get(m.id, 0) for m in members if m.cls == c) for c in classes}
rc = [c for c in classes if not c.startswith('data-center')]   # among residential members only
qtot = sum(qw[c] for c in rc) or 1; ptot = sum(m.places for m in res)
ti1 = {c: round((qw[c] / qtot) / (sum(m.places for m in members if m.cls == c) / ptot), 2) for c in rc}
R = {'alloc': A.alloc, 'help': A.hlp, 'dc_share_of_places': A.dc, 'disguise': A.disguise, 'ageweight': A.ageweight, 'seed': A.seed,
     'members': len(members), 'dc_nodes': n_dc,
     'tiers': {tn: {'arrived': S[tn]['arrived'], 'served': S[tn]['served'], 'left': S[tn]['left'],
                    'wait_p50': round(st.median(S[tn]['waits']), 1) if S[tn]['waits'] else None,
                    'wait_p95': round(sorted(S[tn]['waits'])[int(0.95 * len(S[tn]['waits']))], 1) if S[tn]['waits'] else None,
                    'from_above': S[tn]['from_above'], 'largest_operator_share_while_waiting': round(cap_breach[tn], 3)} for tn in TIERS},
     'work_share': {c: round(work[c] / tw, 3) for c in classes},
     'earn_share': {c: round(earn[c] / te, 3) for c in classes},
     'residential_earn_share': round(sum(earn[c] for c in classes if not c.startswith('data-center')) / te, 3),
     'residential_gini': round(gini([m.earn for m in res]), 3),
     'TI1_quiet_work_over_places': ti1,
     'TI7_waiting_samples_with_room': {tn: TI7[tn] for tn in TIERS}}
_low = ('Slow', 'Medium', 'Fast')   # round 551: T-I2's measures, added after every output round 200 registered
_res = sum(T2_WORK[x]['residential'] for x in _low); _all = sum(sum(T2_WORK[x].values()) for x in _low) or 1
_dis = sum(T2_DISPLACED[x] for x in _low)
R.update({'r551 T-I2 work by tier (place-s; a disguised data center counted a data center)':
              {x: {k: round(v) for k, v in T2_WORK[x].items()} for x in TIERS},
          'r551 T-I2 residential share of the Slow, Medium and Fast work': round(_res / _all, 4),
          'r551 T-I2 displaced (place-s a data center took of Slow, Medium or Fast while a home able to serve had room)':
              {x: round(T2_DISPLACED[x]) for x in _low},
          'r551 T-I2 of the Slow, Medium and Fast work homes had places for, the share they did':
              round(_res / ((_res + _dis) or 1), 4)})
print(json.dumps(R, indent=1))
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
