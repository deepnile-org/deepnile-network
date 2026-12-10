"""capsim: who gets a place when the places run out (docs\\capacity-spec.md, section 7; invariants C-I1..C-I7).

An event simulation in plain Python. Every number below is an assumption, written where it is set; the spec's figures
are its defaults. What it models:
  - members: N devices in 6 regions (chainsim's shares); each holds one of the 122B's 4 blocks (the directory places
    them so a region's swarms are even). Places: 2 on a CPU member (r161: full at about 2 users), 4 on the others.
    Owners take devices back: online and offline periods, exponential (means ON_H and OFF_H hours: half online).
  - conversations: Poisson arrivals at a rate that follows an evening curve (from LOW x to PEAK x the supply, and back);
    each has answers (geometric, mean 5), an answer lasts ANSWER_S, the person reads THINK_S between answers.
    A conversation needs a place in every block of its region (a chain); a follower beside a lead by decision D1.
  - the head's view: K cards a block, drawn at random from the swarm's members with a free place in the last snapshot
    (gossip: refreshed every SNAP_S), so heads see different members. The draft's flaw is a variant: every head the same
    K fastest ('topk').
  - the choice (A6): two of the K at random, the one with more free places (the snapshot), then the faster. Without A6
    ('fastest'): the fastest of the K with a free place in the snapshot. A refused join (the member full in truth) tries
    another pair, up to 4 times, then the conversation waits in its region's queue.
  - the queue (A3): FIFO with priority. Contributors (owners of members, CONTRIB of the users) first, but every 4th
    place goes in arrival order (A4's 25%). Each waiting request is given an estimate when it enters: its position over
    the region's measured rate of freed places; the error is measured when it is served.
  - leases and the idle limit (A1): a place between answers is kept by PINGs only within the idle limit (120 s; 30 s
    while the member is full: every place held and a join refused in the last 60 s). A conversation whose place was
    taken back joins again at its next answer (its wait is counted). Checked lazily, when the place is wanted.
  - preemption (A8): a full member, joined by a higher score, ends a session between answers (no STEP for 10 s) of the
    lowest score; never one of the 25% given in arrival order.
  - hostile identities: HOARD of the identities hold every place they can get, with a one-row STEP every HOARD_STEP_S
    (25 s: between answers 15 s of every 25, so A8 reaches them; 9 s: never between answers). Hoarders that compute
    full-rate garbage are indistinguishable from demand: only the economy (a price under load) answers them, named.
  - shares (A2): one place an identity at a member. Every hoarder identity paid the puzzle (counted, not simulated).
  - D1: a follower only with ROOM >= 2 in the head's view; with 'pressure', also none while a card of its view refused
    a join in the last 60 s. A follower is released after its swarm is full for 30 s. A member lost: its follower takes
    over at once; without one, a cold replacement (the journal replayed: REPLAY_S) or a wait.
  python capsim.py [--members 100000] [--hours 3] [--seed 1] [--variant base] [--json out.json]
  variants: base, fastest, topk, nod1 (followers always), pressure, noa8, hoard (10% hoarders, 25 s), hoard9 (9 s),
            hoard-noa8, pressure-local, pressure-local-own
Round 967 (open item G.41; written, not run): 'pressure' reads the swarm (any member of it refused a join in the last 60 s,
by the snapshot). The code's reading is local (block-layer-spec 7, mt-block r201): 'pressure-local' gives each head only
what the candidates it greeted said: it greets the cards of every view it draws and, while it holds a follower in a block,
greets again every SNAP_S the candidates it holds there (its probe: an assumption); a greeted candidate that refused a join
less than 60 s before says so, and the head is under pressure in that block for 120 s after it last heard it. A follower is
taken with ROOM >= 2 and no pressure of the head's own, and released after ROOM 0 or its own pressure lasted 30 s.
'pressure-local-own' also counts a refusal of the head's own join as heard at once. 'selfcheck-local' (with
'pressure-local', a few members) drives the local reading's pure parts by hand and exits.
Round S5b (plan 12 step 5, docs/later-phase-spec.md 1.9 and 7.6; written, not run), three options, off by default (off:
the same statements and draws as before; the new parts draw from rng2, their own generator):
  --pause         a measure only (1.3 (a), (d)): uplinks for members and heads, a conversation's positions, the pause a
                  person sees at each lost lead (TAKE 130 ms; cold: detect + Tc; none found: over 1 s). Output 'pause'.
  --follow-rank   C0-M4 (1.3 (a); implies --pause): D1's release in ascending Tc; a follower whose Tc is over
                  --follow-keep-ms (1000) is kept while its member has a free place.
  --price         G4-M1 (7.3; economy-protocol-spec 7.2): m per region from its load (places held, a stand-in for 7.2's
                  counts; no slow guard), one STEP m/1000 credits a block for anyone; an honest answer never refused; a
                  hoarder's STEP refused under its price (--price-hoard-credits at the start, --price-hoard-earn an hour).
                  --price-mmax 3000, --price-l0 700, --price-ramp 250 (a minute). Output 'price'.
  --selfcheck-s5b (a few members) drives the pure parts by hand and exits.
"""
import argparse, heapq, json, math, random, statistics as st, time
from collections import deque

ap = argparse.ArgumentParser()
ap.add_argument('--members', type=int, default=100000)
ap.add_argument('--hours', type=float, default=3.0)
ap.add_argument('--seed', type=int, default=1)
ap.add_argument('--variant', default='base')
ap.add_argument('--json', default='')
ap.add_argument('--pause', action='store_true')                # round S5b: the pause a person sees at a loss (a measure only)
ap.add_argument('--follow-rank', action='store_true')          # round S5b (C0-M4): D1's release ranked by Tc
ap.add_argument('--follow-keep-ms', type=float, default=1000.0)
ap.add_argument('--price', action='store_true')                # round S5b (G4-M1): the price under load
ap.add_argument('--price-mmax', type=int, default=3000)
ap.add_argument('--price-l0', type=int, default=700)
ap.add_argument('--price-ramp', type=int, default=250)
ap.add_argument('--price-hoard-credits', type=float, default=0.0)
ap.add_argument('--price-hoard-earn', type=float, default=0.0)
ap.add_argument('--selfcheck-s5b', action='store_true')
A = ap.parse_args()
V = A.variant
FL = set(V.split(','))
rng = random.Random(A.seed)
PAUSE = A.pause or A.follow_rank or A.selfcheck_s5b             # round S5b
RANK = A.follow_rank or A.selfcheck_s5b
PRICE = A.price or A.selfcheck_s5b
rng2 = random.Random(A.seed * 1000003 + 5)                     # round S5b: the new parts' own draws; rng's sequence untouched
if PRICE and not (0 <= A.price_l0 < 1000 and A.price_mmax >= 1000 and A.price_ramp > 0):
    raise SystemExit('capsim: --price needs 0 <= --price-l0 < 1000, --price-mmax >= 1000, --price-ramp > 0')

# ---- assumptions ----
BLOCKS = 4                                   # the 122B's chain (the review: about 3.5 members)
REGION_SHARE = {'cairo': 0.35, 'alex': 0.15, 'delta': 0.15, 'upper-egypt': 0.1, 'gulf': 0.15, 'europe': 0.1}
CPU_SHARE, CPU_PLACES, GPU_PLACES = 0.30, 2, 4
ON_H, OFF_H = 3.0, 3.0                       # an owner's device: online and offline periods (hours, mean)
K, SNAP_S = 16, 30.0                         # cards a block in a head's view; the gossip's refresh
ANSWER_S, THINK_S, ANSWERS_MEAN = 45.0, 60.0, 5.0
REPLAY_S = 3.0                               # a cold replacement: the journal replayed to a new member
IDLE_S, IDLE_FULL_S, FULL_WINDOW_S = 120.0, 30.0, 60.0
NOROOM_S = 30.0
PATIENCE_S = 300.0                           # a person's patience in the queue (exponential mean); told more, he leaves at once
CONTRIB = 0.10                               # the share of users who own a member (100k of 1M)
LOW, PEAK = 0.5, 2.0                         # demand against the supply, at the start and at the peak (A.hours / 2)
HOARD = 0.10 if ('hoard' in FL or 'hoard9' in FL) else 0.0
HOARD_STEP_S = 9.0 if 'hoard9' in FL else 25.0
A6 = 'fastest' not in FL
TOPK = 'topk' in FL
D1 = 'nod1' not in FL
PRESSURE = 'pressure' in FL
LOCAL_OWN = 'pressure-local-own' in FL       # round 967 (G.41): and the head's own refused join counts as heard
LOCAL = 'pressure-local' in FL or LOCAL_OWN  # round 967 (G.41): the code's local reading of pressure, in place of the swarm-wide one
LOCAL_HEARD_S = 120.0                        # a greeted candidate's word counts this long at the head (block-layer-spec 7)
if LOCAL and PRESSURE: raise SystemExit("capsim: 'pressure' and 'pressure-local' are two readings of one rule: give one of them")
A8 = 'noa8' not in FL
if 'idle60' in FL: IDLE_FULL_S = 60.0
if 'idle120' in FL: IDLE_FULL_S = 120.0
A9 = 'noa9' not in FL                        # under load, identities younger than 7 days: at most places // 4 of a member
NEW_SHARE = 0.20                             # honest users whose identity is younger than 7 days
AGED_HOARD = 'agedhoard' in FL                # the attacker aged its identities first (a week each)
if AGED_HOARD: HOARD = 0.10
T_END = A.hours * 3600.0
# ---- round S5b: the pause model's assumptions (later-phase-spec 1.3 (a)) and the price's (7.3) ----
G_MS = 100.0                                 # g: the greeting's round trip the head measured (1.3 (a) takes 500 when unknown; a guess)
W_BITS = 8192 * 8                            # w: 8 KiB of rows a position (chain-spec 27.2's 35B figure, taken for a 122B block: an assumption)
POS0, POS_PER_ANSWER = 300, 600              # positions at the first question; each answer and the next question add (a guess)
UP_LO, UP_HI = 2000.0, 50000.0               # a home uplink, kbit/s, log-uniform (a guess)
T512_MS = 400.0                              # 512 rows of one block on a speed-1 member, ms (a guess)
TAKE_MS, DETECT_MS = 130.0, 250.0            # a follower's TAKE (round 154, measured); a lost lead seen (chain-spec 7's deadline floor)
STEPS_PER_ANSWER = 270                       # an honest answer's STEPs a block (45 s at 6 a second: a guess)
PEAK_LO, PEAK_HI = T_END / 2 - 1800.0, T_END / 2 + 1800.0   # the peak's hour (the demand curve's top)
HOARD_EARN = A.price_hoard_earn              # credits an hour a hoarder identity earns by verified work
POOL = [0.0]                                 # what the price took (paid into the pool: G4-I1)
def loguni(r): return math.exp(r.uniform(math.log(UP_LO), math.log(UP_HI)))

# ---- members and swarms ----
class Mem:
    __slots__ = ('id', 'region', 'block', 'places', 'speed', 'online', 'sess', 'refused_at', 'up')   # round S5b: up, its uplink (kbit/s)
    def __init__(s, i, region, block):
        cpu = rng.random() < CPU_SHARE
        s.id, s.region, s.block = i, region, block
        s.places = CPU_PLACES if cpu else GPU_PLACES
        s.speed = rng.uniform(0.5, 1.0) if cpu else rng.uniform(1.0, 3.0)    # higher is faster (relative)
        s.online, s.sess, s.refused_at = False, [], -1e9                     # sess: Place objects
        s.up = 0.0                                                           # round S5b: drawn from rng2 below, only with --pause
    def free(s): return s.places - len(s.sess)
    def full(s, t): return s.free() <= 0 and t - s.refused_at < FULL_WINDOW_S

class Place:
    __slots__ = ('conv', 'mem', 'block', 'role', 'last_step', 'fifo')
    def __init__(s, conv, mem, block, role, t, fifo):
        s.conv, s.mem, s.block, s.role, s.last_step, s.fifo = conv, mem, block, role, t, fifo

regions = list(REGION_SHARE)
swarm = {(r, b): [] for r in regions for b in range(BLOCKS)}
mems = []
for i in range(A.members):
    x = rng.random(); acc = 0
    for r in regions:
        acc += REGION_SHARE[r]
        if x <= acc: break
    m = Mem(i, r, len(mems) % BLOCKS); mems.append(m); swarm[(r, m.block)].append(m)
if PAUSE:   # round S5b
    for m in mems: m.up = loguni(rng2)

# ---- events ----
EV = []; SEQ = [0]
def at(t, kind, *x):
    SEQ[0] += 1; heapq.heappush(EV, (t, SEQ[0], kind, x))

for m in mems:   # half online at the start (the stationary share), each with its next change
    if rng.random() < ON_H / (ON_H + OFF_H): m.online = True; at(rng.expovariate(1 / (ON_H * 3600)), 'leave', m)
    else: at(rng.expovariate(1 / (OFF_H * 3600)), 'come', m)

# the supply in conversations: places / (blocks x (1 + followers)) at the half online; demand follows the curve
places_online = sum(m.places for m in mems) * ON_H / (ON_H + OFF_H)
SUPPLY_CONV = places_online / BLOCKS / 1.0                        # leads only
CONV_S = ANSWERS_MEAN * ANSWER_S + (ANSWERS_MEAN - 1) * THINK_S   # a conversation's length
def demand_rate(t):   # conversations a second: Little's law on the curve
    x = t / T_END; f = LOW + (PEAK - LOW) * math.sin(math.pi * x) ** 2
    return f * SUPPLY_CONV / CONV_S

# ---- the snapshot (gossip): per swarm, the members with a free place, refreshed every SNAP_S ----
snap = {}
def refresh(t):
    for key, ms in swarm.items():
        on = [m for m in ms if m.online]
        for m in on: reclaim(m, t, IDLE_S)
        freel = [(m, m.free()) for m in on if m.free() > 0]
        refusing = any(t - m.refused_at < FULL_WINDOW_S for m in on)
        fastest = sorted(on, key=lambda m: -m.speed)[:K]
        snap[key] = {'free': freel, 'fv': {m.id: f for m, f in freel}, 'topk': fastest, 'refusing': refusing,
                     'room': sum(f for _, f in freel)}

def view(key):
    s = snap[key]
    if TOPK: return [(m, s['fv'].get(m.id, 0)) for m in s['topk']]
    fl = s['free']
    return rng.sample(fl, K) if len(fl) > K else list(fl)

# ---- conversations ----
class Conv:
    __slots__ = ('id', 'region', 'ident', 'contrib', 'hoarder', 'new', 'answers', 'places', 't_arr', 'est', 'state', 'fifo', 'waited', 'stalls',
                 'cands', 'heard', 'tight_t', 'probe_t',
                 'done_n', 'up', 'bal', 'earn_t')   # round 967 (pressure-local): by block, the candidates its head holds, when it last heard a refusal, since when it is tight, its last probe
CONVS = []
queue = {r: deque() for r in regions}
admitted_n = {r: 0 for r in regions}
freed_log = {r: deque() for r in regions}   # times places were freed
adm_log = {(r, k): deque() for r in regions for k in ('re', 'contrib', 'other')}   # admissions from the queue, by class (A3's rate)
def cls(c): return 're' if c.state == 'rewait' else ('contrib' if c.contrib else 'other')
S = {'arrived': 0, 'served': 0, 'waits': [], 'est_err': [], 'refusals': 0, 'joins': 0, 'cold': 0, 'cold_wait': 0,
     'takeover': 0, 'rejoin': 0, 'rejoin_waits': [], 'preempt': 0, 'reclaimed': 0, 'released': 0, 'followers': 0,
     'gave_up': 0, 'hoard_places': [], 'honest_places': [], 'full_at_half': [], 'stalled_answers': 0}

def reclaim(m, t, limit):   # the idle limit (A1): places between answers without a STEP for the limit
    keep = []
    for p in m.sess:
        c = p.conv
        if c.state in ('think', 'hoard') and t - p.last_step > limit:
            c.places[p.block] = [q for q in c.places[p.block] if q is not p]; S['reclaimed'] += 1; note_free(m, t)
        else: keep.append(p)
    m.sess = keep

def note_free(m, t):
    fl = freed_log[m.region]; fl.append(t)
    while fl and t - fl[0] > 120: fl.popleft()

def score(c): return 1.0 if c.contrib else 0.0

# ---- round 967 (G.41): the local reading of pressure. Pure but for the members' and the conversation's own fields; no draw.
def local_init(c):
    c.cands = [[] for _ in range(BLOCKS)]; c.heard = [-1e9] * BLOCKS; c.tight_t = [-1.0] * BLOCKS; c.probe_t = [-1.0] * BLOCKS
def hear(c, b, ms, t):   # the head greets these members for block b: one that refused a join less than FULL_WINDOW_S before says so
    for m in ms:
        if m.online and t - m.refused_at < FULL_WINDOW_S: c.heard[b] = t; return True
    return False
def greet(c, b, ms, t):   # a view drawn for a join: its cards are the candidates the head holds for b from now on, each greeted
    c.cands[b] = ms; hear(c, b, ms, t)
def local_pressure(c, b, t): return t - c.heard[b] < LOCAL_HEARD_S
def local_releases(t):   # D1's release, each head by its own reading: at its probe (every SNAP_S, with the snapshot) a head that holds a
    # follower greets again the candidates it holds for that block; ROOM 0 in the snapshot or its own pressure for NOROOM_S releases it
    for key, sn in snap.items():
        b = key[1]; due = []
        for m in swarm[key]:
            for p in list(m.sess):
                if p.role != 'follow': continue
                c = p.conv
                if c.probe_t[b] != t:
                    c.probe_t[b] = t; hear(c, b, c.cands[b], t)
                    if not (sn['room'] == 0 or local_pressure(c, b, t)): c.tight_t[b] = -1.0
                    elif c.tight_t[b] < 0: c.tight_t[b] = t
                if c.tight_t[b] >= 0 and t - c.tight_t[b] >= NOROOM_S:
                    if RANK: due.append(p)   # round S5b: the swarm's due followers ranked together below
                    else: drop_place(p, t); S['released'] += 1
        if RANK and due: rank_release(due, t)

# ---- round S5b (C0-M4): the cold path's time Tc and the pause a person sees at a loss (later-phase-spec 1.3 (a), (d)) ----
def positions(c): return POS0 + POS_PER_ANSWER * c.done_n
def r_src(c, b):   # the best uplink among the sources if b's lead were lost with no follower: the head, b-1's lead (chain-spec 7e)
    ups = [c.up]
    if b > 0: ups += [p.mem.up for p in c.places[b - 1] if p.role == 'lead']
    return max(ups)
def tc_ms(P, r_kbps, speed): return G_MS + P * W_BITS / r_kbps + P * (T512_MS / speed) / 512.0
def tc_block(c, b):   # the head's Tc for block b; t512 the lead's (1.3 (a): no candidate measured)
    lead = [p.mem for p in c.places[b] if p.role == 'lead']
    return tc_ms(positions(c), r_src(c, b), lead[0].speed if lead else 1.0)
def pause_note(c, kind, ms):   # 1.3 (d)'s TAKEOVER line, one a loss: the person's pause (None: no replacement found)
    if c.hoarder or c.state not in ('answer', 'think'): return
    S.setdefault('pz_' + c.state, []).append((kind, ms))
def rank_release(fs, t):   # C0-M4: D1's release in ascending Tc (C0-I2); over the bar, kept while its member has a free place
    fs = sorted(fs, key=lambda p: (tc_block(p.conv, p.block), p.mem.id, p.conv.id)); gone = []
    for p in fs:
        if tc_block(p.conv, p.block) > A.follow_keep_ms and p.mem.free() >= 1:
            S.setdefault('rank_kept', set()).add((p.conv.id, p.block, p.mem.id)); continue
        drop_place(p, t); S['released'] += 1; gone.append(p)
    return gone

# ---- round S5b (G4-M1): the price under load (economy-protocol-spec 7.2's m; later-phase-spec 7.3) ----
m_ceil = {r: 1000.0 for r in regions}; m_now = {r: 1000 for r in regions}
def m_of(L, mmax, l0):   # 7.2: permille, rounded down to a step of 50
    x = max(0, min(1000, (L - l0) * 1000 // (1000 - l0)))
    return (1000 + (mmax - 1000) * x // 1000) // 50 * 50
def ramp(ceil, target, dt):   # rises at most --price-ramp a minute, falls at once
    return float(target) if target <= ceil else min(float(target), ceil + A.price_ramp * dt / 60.0)
def price_update(t):   # every SNAP_S: a region's load is the highest of its blocks' share of places held (online members)
    for r in regions:
        L = 0
        for b in range(BLOCKS):
            on = [m for m in swarm[(r, b)] if m.online]; tot = sum(m.places for m in on)
            if tot: L = max(L, sum(len(m.sess) for m in on) * 1000 // tot)
        m_ceil[r] = ramp(m_ceil[r], m_of(L, A.price_mmax, A.price_l0), SNAP_S); m_now[r] = int(m_ceil[r]) // 50 * 50
        S.setdefault('m_seen', []).append((t, m_now[r]))
def price_answer(c, t):   # an honest answer: its STEPs at the answer's m (fixed for it); never refused (G4-I2)
    m = m_now[c.region]; cost = STEPS_PER_ANSWER * BLOCKS * m / 1000.0
    POOL[0] += cost; S['pr_honest'] = S.get('pr_honest', 0.0) + cost
    if PEAK_LO <= t < PEAK_HI: S.setdefault('pr_peak', []).append(m)
def hoard_pays(c, t):   # a hoarder's STEP: one a block it holds (a chain's BLOCKS when it holds none and would join again)
    c.bal += HOARD_EARN * (t - c.earn_t) / 3600.0; c.earn_t = t
    cost = (sum(len(c.places[b]) for b in range(BLOCKS)) or BLOCKS) * m_now[c.region] / 1000.0
    if c.bal < cost: S['pr_hoard_refused'] = S.get('pr_hoard_refused', 0) + 1; return False
    c.bal -= cost; POOL[0] += cost; S['pr_hoard'] = S.get('pr_hoard', 0.0) + cost; S['pr_hoard_paid'] = S.get('pr_hoard_paid', 0) + 1
    return True

def try_place(c, b, t, role, fifo):   # the head's choice for one block; True when a place is taken
    key = (c.region, b); vw = view(key)
    if LOCAL and not c.hoarder: greet(c, b, [m for m, _ in vw], t)   # round 967: the head greets the cards of the view it drew
    have = {p.mem.id for p in c.places[b]}
    vw = [(m, f) for m, f in vw if m.online and m.id not in have]
    for attempt in range(4):
        if not vw: return False
        if A6 and len(vw) >= 2:
            a1, a2 = rng.sample(vw, 2); m = max((a1, a2), key=lambda x: (x[1], x[0].speed))[0]
        else: m = max(vw, key=lambda x: (x[1] > 0, x[0].speed))[0]
        S['joins'] += 1
        if m.free() <= 0: reclaim(m, t, IDLE_FULL_S if m.full(t) else IDLE_S)
        if m.free() <= 0 and A8:
            over = A9 and not c.new and sum(1 for p in m.sess if p.conv.new) > m.places // 4   # A9: new identities over their quarter
            victims = [p for p in m.sess if p.conv.state in ('think', 'hoard') and t - p.last_step > 10 and
                       ((not p.fifo and score(p.conv) < score(c)) or (over and p.conv.new))]
            if victims:
                v = min(victims, key=lambda p: (score(p.conv), -(t - p.last_step)))
                m.sess.remove(v); v.conv.places[b] = [q for q in v.conv.places[b] if q is not v]; S['preempt'] += 1
        pool_full = A9 and c.new and t - m.refused_at < FULL_WINDOW_S and sum(1 for p in m.sess if p.conv.new) + 1 > m.places // 4
        if m.free() <= 0 or pool_full or any(p.conv.ident == c.ident for p in m.sess):   # full in truth, the new pool (A9), or over the share (A2)
            m.refused_at = t; S['refusals'] += 1; vw = [x for x in vw if x[0] is not m]
            if LOCAL_OWN and not c.hoarder: c.heard[b] = t   # round 967 (the second reading): its own refused join, heard at once
            continue
        p = Place(c, m, b, role, t, fifo); m.sess.append(p); c.places[b].append(p); return True
    return False

def want_follower(c, b, t):
    if not D1: return True
    s = snap[(c.region, b)]
    if s['room'] < 2: return False
    if PRESSURE and s['refusing']: return False
    if LOCAL:   # round 967: the head's own reading; the swarm-wide one beside it only as a figure
        lp = local_pressure(c, b, t); k = ('both' if s['refusing'] else 'local_only') if lp else ('swarm_only' if s['refusing'] else 'neither')
        S['lp_' + k] = S.get('lp_' + k, 0) + 1
        if lp: return False
    return True

def chain(c, t):   # a lead in every block (all or none), then followers where D1 allows
    fifo = c.fifo
    got = []
    for b in range(BLOCKS):
        if any(p.role == 'lead' for p in c.places[b]): continue
        if not try_place(c, b, t, 'lead', fifo):
            for (bb, p) in got: drop_place(p, t)
            return False
        got.append((b, c.places[b][-1]))
    if not c.hoarder:
        for b in range(BLOCKS):
            if len(c.places[b]) == 1 and want_follower(c, b, t):
                if try_place(c, b, t, 'follow', fifo): S['followers'] += 1
    return True

def drop_place(p, t):
    m = p.mem
    if p in m.sess: m.sess.remove(p); note_free(m, t)
    p.conv.places[p.block] = [q for q in p.conv.places[p.block] if q is not p]

def release_all(c, t):
    for b in range(BLOCKS):
        for p in list(c.places[b]): drop_place(p, t)

def estimate(c, t):   # A3: those of its class ahead of it over its class's measured admissions (the last 5 min): the share
    k = cls(c); al = adm_log[(c.region, k)]   # that others' priority takes is in that rate already
    while al and t - al[0] > 300: al.popleft()
    ahead = sum(1 for x in queue[c.region] if cls(x) == k)
    if len(al) >= 5: rate = len(al) / min(300.0, max(30.0, t - al[0]))
    else: fl = freed_log[c.region]; rate = len(fl) / 120.0 / BLOCKS if fl else 0
    return (ahead + 1) / rate if rate > 0 else 600.0

def arrive(t):
    c = Conv(); c.id = len(CONVS); CONVS.append(c)
    x = rng.random(); acc = 0
    for r in regions:
        acc += REGION_SHARE[r]
        if x <= acc: break
    c.region = r; c.hoarder = rng.random() < HOARD
    c.ident = ('h%d' % c.id) if c.hoarder else ('u%d' % rng.randrange(1000000))
    c.contrib = (not c.hoarder) and rng.random() < CONTRIB
    c.new = (c.hoarder and not AGED_HOARD) or (not c.hoarder and not c.contrib and rng.random() < NEW_SHARE)
    c.answers = max(1, int(rng.expovariate(1 / ANSWERS_MEAN)) + 1)
    c.places = [[] for _ in range(BLOCKS)]; c.t_arr = t; c.state = 'wait'; c.waited = 0; c.stalls = 0
    if LOCAL: local_init(c)
    c.done_n = 0   # round S5b: answers done (no draw)
    if PAUSE: c.up = loguni(rng2)
    if PRICE: c.bal = A.price_hoard_credits if c.hoarder else 0.0; c.earn_t = t
    admitted_n[r] += 1; c.fifo = admitted_n[r] % 4 == 0
    S['arrived'] += 1
    if chain(c, t): start(c, t, 0.0)
    else:
        c.est = estimate(c, t); pat = rng.expovariate(1 / PATIENCE_S)
        if c.est > pat and not c.hoarder: S['told_and_left'] = S.get('told_and_left', 0) + 1; c.state = 'gone'; return
        queue[r].append(c)
        if not c.hoarder: at(t + pat, 'abandon', c)

def start(c, t, waited):
    if c.state != 'rewait':
        S['served'] += 1; S['waits'].append(waited)
    if waited > 0:
        S['est_err'].append(abs(c.est - waited) / max(waited, 1.0)); S.setdefault('waits_' + cls(c), []).append(waited)
    if c.hoarder: c.state = 'hoard'; at(t + HOARD_STEP_S, 'hstep', c); return
    c.state = 'answer'; at(t + ANSWER_S, 'answer_end', c)
    if PRICE: price_answer(c, t)   # round S5b

def serve_queue(r, t):
    q = queue[r]
    if not q: return
    # contributors first; every 4th admission in arrival order (A4)
    tries = 0
    while q and tries < 8:
        tries += 1
        admitted_n[r] += 1
        if admitted_n[r] % 4 == 0: c = q[0]
        else:
            cs = [x for x in list(q)[:50] if x.contrib]; c = cs[0] if cs else q[0]
        c.fifo = admitted_n[r] % 4 == 0
        if chain(c, t): q.remove(c); adm_log[(r, cls(c))].append(t); start(c, t, t - c.t_arr)
        else: break

def member_leaves(m, t):
    m.online = False
    for p in list(m.sess):
        c = p.conv; m.sess.remove(p); c.places[p.block] = [q for q in c.places[p.block] if q is not p]
        if p.role == 'lead':
            others = c.places[p.block]
            if others:
                others[0].role = 'lead'; S['takeover'] += 1
                if PAUSE: pause_note(c, 'warm', TAKE_MS)   # round S5b
            elif c.state in ('answer', 'think', 'hoard'):
                S['cold'] += 1
                if try_place(c, p.block, t, 'lead', c.fifo):
                    if c.state == 'answer': S['cold_wait'] += REPLAY_S
                    if PAUSE: pause_note(c, 'cold', DETECT_MS + tc_ms(positions(c), r_src(c, p.block), c.places[p.block][-1].mem.speed))
                else:
                    c.stalls += 1; S['stalled_answers'] += 1
                    if PAUSE: pause_note(c, 'none', None)
    m.sess = []

def tick(t):   # every SNAP_S: the snapshot, D1's releases, the queue, the measures
    refresh(t)
    if PRICE: price_update(t)   # round S5b
    if D1 and LOCAL: local_releases(t)   # round 967: each head by its own reading
    elif D1:
        for key, s in snap.items():
            tight = s['room'] == 0 or (PRESSURE and s['refusing'])   # pressure: a join refused in the swarm in the last 60 s
            if tight and t - noroom.get(key, t) >= NOROOM_S:
                r, b = key
                if RANK: rank_release([p for m in swarm[key] for p in m.sess if p.role == 'follow'], t)   # round S5b (C0-M4)
                else:
                    for m in swarm[key]:
                        for p in list(m.sess):
                            if p.role == 'follow': drop_place(p, t); S['released'] += 1
            if not tight: noroom[key] = t
            elif key not in noroom: noroom[key] = t
    for r in regions: serve_queue(r, t)
    for key, ms in swarm.items():   # the hot spot (C-I5): in a swarm 40-60% occupied, the share of its members full
        on = [m for m in ms if m.online]
        if not on: continue
        occ = sum(len(m.sess) for m in on) / sum(m.places for m in on)
        if 0.4 <= occ <= 0.6: S['full_at_half'].append(sum(1 for m in on if m.free() <= 0) / len(on))
    hp = sum(1 for m in mems if m.online for p in m.sess if p.conv.hoarder)
    tp = sum(len(m.sess) for m in mems if m.online)
    S['hoard_places'].append(hp); S['honest_places'].append(tp - hp)
    at(t + SNAP_S, 'tick')

noroom = {}
if LOCAL and 'selfcheck-local' in FL:   # round 967: the local reading's pure parts, driven by hand; no event runs (give a few members)
    bad = []; c = Conv(); c.hoarder = False; local_init(c); a, o = mems[0], mems[1]; a.online = o.online = True; a.refused_at = o.refused_at = -1e9
    hear(c, 0, [a, o], 100.0)
    if local_pressure(c, 0, 100.0): bad.append('pressure with no refusal heard')
    o.refused_at = 70.0; greet(c, 0, [a, o], 100.0)   # o refused 30 s before the greeting
    if not (local_pressure(c, 0, 100.0) and local_pressure(c, 0, 219.9) and not local_pressure(c, 0, 220.0)): bad.append('a refusal heard holds 120 s')
    if local_pressure(c, 1, 100.0): bad.append('another block took it')
    if c.cands[0] != [a, o]: bad.append('the candidates held')
    c.heard[0] = -1e9; o.refused_at = 30.0; hear(c, 0, [a, o], 100.0)   # refused 70 s before: not "lately"
    if local_pressure(c, 0, 100.0): bad.append('an old refusal heard')
    o.refused_at = 99.0; o.online = False; hear(c, 0, [a, o], 100.0)   # an offline candidate says nothing
    if local_pressure(c, 0, 100.0): bad.append('an offline candidate heard')
    o.online = True; hear(c, 0, [a, o], 100.0)
    if not local_pressure(c, 0, 100.0): bad.append('a fresh refusal not heard')
    print('selfcheck (round 967): the local reading of pressure (nothing heard, 120 s held, by block, the candidates kept, an old refusal, an offline candidate): %s%s' % (
        'ok' if not bad else 'WRONG', ''.join('; ' + x for x in bad)))
    raise SystemExit(0 if not bad else 1)
if A.selfcheck_s5b:   # round S5b: the pure parts driven by hand; no event runs (give at least 10 members)
    if len(mems) < 10: raise SystemExit('capsim: --selfcheck-s5b needs --members 10 or more')
    bad = []
    def mk(i, places, speed, up):
        m = mems[i]; m.online = True; m.places = places; m.speed = speed; m.up = up; m.sess = []; return m
    def cv(i, up, done):
        c = Conv(); c.id = -1 - i; c.region = regions[0]; c.hoarder = False; c.state = 'answer'
        c.places = [[] for _ in range(BLOCKS)]; c.up = up; c.done_n = done; return c
    def hold(c, m, b, role):
        p = Place(c, m, b, role, 0.0, False); m.sess.append(p); c.places[b].append(p); return p
    # (1) Tc by hand: 100 + 2048 x 65536 / 10000 + 2048 x 400 / 512
    if abs(tc_ms(2048, 10000.0, 1.0) - 15121.7728) > 1e-6: bad.append('Tc by hand')
    # (2) the sources: block 0 the head alone; block 1 the better of the head and block 0's lead
    c = cv(0, 3000.0, 0); hold(c, mk(0, 4, 2.0, 20000.0), 0, 'lead'); hold(c, mk(1, 4, 1.0, 5000.0), 1, 'lead')
    if r_src(c, 0) != 3000.0 or r_src(c, 1) != 20000.0 or positions(c) != POS0: bad.append('the sources')
    # (3) the rank: f1 under the bar goes; f2 over it on a full member goes; f3 (larger) kept once f2 freed it; f4 kept (room)
    a, x, y, ld = mk(2, 4, 2.0, 50000.0), mk(3, 2, 1.0, 50000.0), mk(4, 4, 1.0, 50000.0), mk(5, 8, 2.0, 50000.0)
    c1, c2, c3, c4 = cv(1, 50000.0, 0), cv(2, 2000.0, 3), cv(3, 2000.0, 5), cv(4, 2000.0, 1)
    for cc in (c1, c2, c3, c4): hold(cc, ld, 0, 'lead')
    f1, f2, f3, f4 = hold(c1, a, 0, 'follow'), hold(c2, x, 0, 'follow'), hold(c3, x, 0, 'follow'), hold(c4, y, 0, 'follow')
    rel0 = S['released']; gone = rank_release([f4, f3, f2, f1], 0.0)
    if not (tc_block(c1, 0) < A.follow_keep_ms < tc_block(c4, 0) < tc_block(c2, 0) < tc_block(c3, 0)): bad.append('the cases as built')
    if gone != [f1, f2] or S['released'] - rel0 != 2: bad.append('the released, in order')
    if any(tc_block(g.conv, 0) > tc_block(h.conv, 0) for g, h in zip(gone, gone[1:])): bad.append('C0-I2: ascending')
    if f1 in a.sess or f2 in x.sess or f3 not in x.sess or f4 not in y.sess or c2.places[0] != [c2.places[0][0]]: bad.append('who holds')
    # (4) m's formula and its step of 50
    for L, want in ((0, 1000), (700, 1000), (712, 1050), (760, 1400), (850, 2000), (1000, 3000)):
        if m_of(L, 3000, 700) != want: bad.append('m(%d)' % L)
    # (5) the ramp: from 1x to M_MAX never above the line 250 a minute (125 a 30-s tick), 16 ticks; falls at once
    ce, prev, n = 1000.0, 1000, 0
    while prev < 3000 and n < 100:
        ce = ramp(ce, 3000, 30.0); mm = int(ce) // 50 * 50; n += 1
        if mm > 1000 + 125 * n or mm < prev or mm > 3000: bad.append('ECO-I33 at %d' % n); break
        prev = mm
    if n != 16 or ramp(ce, 1000, 30.0) != 1000.0: bad.append('the ramp (%d ticks)' % n)
    # (6) a hoarder with 4 places: 2 credits refused at 1x, 4 paid; earning 3,600 an hour pays 4 again after 4 s; at 2x refused
    h = cv(6, 1000.0, 0); h.hoarder = True; h.state = 'hoard'; h.earn_t = 0.0; h.bal = 2.0
    for i in range(4): hold(h, mk(6 + i, 4, 1.0, 1000.0), i, 'lead')
    m_now[h.region] = 1000; HOARD_EARN = 0.0; pool0 = POOL[0]
    if hoard_pays(h, 0.0) or h.bal != 2.0: bad.append('a hoarder under the price')
    h.bal = 4.0
    if not hoard_pays(h, 0.0) or h.bal != 0.0 or POOL[0] - pool0 != 4.0: bad.append('a hoarder that pays')
    HOARD_EARN = 3600.0
    if not hoard_pays(h, 4.0) or h.bal != 0.0: bad.append('a hoarder that earned')
    m_now[h.region] = 2000; h.bal = 7.0
    if hoard_pays(h, 4.0): bad.append('a hoarder at 2x')
    # (7) an honest answer at 2x in the peak hour: paid 270 x 4 x 2, never refused; G4-I1: the pool holds exactly what was paid
    price_answer(c1, PEAK_LO)
    if S.get('pr_peak') != [2000] or abs(S.get('pr_honest', 0) - STEPS_PER_ANSWER * BLOCKS * 2.0) > 1e-9: bad.append('an honest answer')
    if abs(POOL[0] - S.get('pr_honest', 0) - S.get('pr_hoard', 0)) > 1e-9: bad.append('G4-I1')
    print('selfcheck (round S5b): Tc by hand, the sources, the rank (under the bar, a full member, kept with room, C0-I2), m and its step, the ramp (ECO-I33), a hoarder refused, paying, earning, an honest answer, G4-I1: %s%s' % (
        'ok' if not bad else 'WRONG', ''.join('; ' + x for x in bad)))
    raise SystemExit(0 if not bad else 1)
refresh(0.0)
at(rng.expovariate(demand_rate(0)), 'arrive')
at(SNAP_S, 'tick')
t0w = time.time()
while EV:
    t, _, kind, x = heapq.heappop(EV)
    if t > T_END: break
    if kind == 'arrive':
        arrive(t); at(t + rng.expovariate(demand_rate(t)), 'arrive')
    elif kind == 'tick': tick(t)
    elif kind == 'leave':
        m = x[0]; member_leaves(m, t); at(t + rng.expovariate(1 / (OFF_H * 3600)), 'come', m); serve_queue(m.region, t)
    elif kind == 'come':
        m = x[0]; m.online = True; at(t + rng.expovariate(1 / (ON_H * 3600)), 'leave', m)
    elif kind == 'answer_end':
        c = x[0]
        for b in range(BLOCKS):
            for p in c.places[b]: p.last_step = t
        c.answers -= 1; c.done_n += 1
        if c.answers <= 0: c.state = 'done'; release_all(c, t); serve_queue(c.region, t)
        else: c.state = 'think'; at(t + rng.expovariate(1 / THINK_S), 'answer_start', c)
    elif kind == 'answer_start':
        c = x[0]
        if c.state != 'think': continue
        lost = [b for b in range(BLOCKS) if not any(p.role == 'lead' for p in c.places[b])]
        if lost:
            S['rejoin'] += 1
            ok = all(try_place(c, b, t, 'lead', c.fifo) for b in lost)
            if not ok:
                c.state = 'rewait'; c.t_arr = t; c.est = estimate(c, t); release_all(c, t); queue[c.region].appendleft(c); S['rejoin_waits'].append(1); continue   # a conversation under way waits first
        c.state = 'answer'; at(t + ANSWER_S, 'answer_end', c)
        if PRICE: price_answer(c, t)   # round S5b
    elif kind == 'abandon':
        c = x[0]
        if c.state == 'wait' and c in queue[c.region]: queue[c.region].remove(c); c.state = 'gone'; S['gave_up'] += 1
    elif kind == 'hstep':
        c = x[0]
        if PRICE and not hoard_pays(c, t): at(t + HOARD_STEP_S, 'hstep', c); continue   # round S5b: refused under its price
        for b in range(BLOCKS):
            for p in c.places[b]: p.last_step = t
        if not any(c.places[b] for b in range(BLOCKS)): chain(c, t)
        at(t + HOARD_STEP_S, 'hstep', c)

def pct(v, q):
    if not v: return None
    v = sorted(v); return v[min(len(v) - 1, int(q * len(v)))]
waiting_end = sum(len(q) for q in queue.values())
R = {'variant': V, 'members': A.members, 'hours': A.hours, 'seed': A.seed, 'sim_s': round(time.time() - t0w, 1),
     'arrived': S['arrived'], 'served': S['served'], 'waiting_at_end': waiting_end,
     'told_the_wait_and_left': S.get('told_and_left', 0), 'gave_up_waiting': S['gave_up'],
     'wait_p50_s': pct(S['waits'], 0.5), 'wait_p95_s': pct(S['waits'], 0.95),
     'served_without_wait': round(sum(1 for w in S['waits'] if w == 0) / max(1, len(S['waits'])), 3),
     'estimate_error_median': round(st.median(S['est_err']), 2) if S['est_err'] else None,
     'estimates_within_50pct': round(sum(1 for e in S['est_err'] if e <= 0.5) / len(S['est_err']), 3) if S['est_err'] else None,
     'refusals_per_join': round(S['refusals'] / max(1, S['joins']), 3),
     'members_full_at_half_load': round(st.mean(S['full_at_half']), 3) if S['full_at_half'] else None,
     'followers_taken': S['followers'], 'followers_released_D1': S['released'], 'takeovers': S['takeover'],
     'cold_replacements': S['cold'], 'stalled_answers': S['stalled_answers'], 'rejoins': S['rejoin'],
     'rejoins_that_waited': len(S['rejoin_waits']), 'reclaimed_idle': S['reclaimed'], 'preempted': S['preempt'],
     'hoarders_share_of_places_peak': round(max((h / max(1, h + o)) for h, o in zip(S['hoard_places'], S['honest_places'])), 3) if S['hoard_places'] else 0,
     'honest_places_peak': max(S['honest_places']) if S['honest_places'] else 0,
     'wait_p50_by_class': {k: pct(S.get('waits_' + k, []), 0.5) for k in ('re', 'contrib', 'other')},
     'wait_p95_by_class': {k: pct(S.get('waits_' + k, []), 0.95) for k in ('re', 'contrib', 'other')}}
if LOCAL:   # round 967: the local reading against the swarm-wide one, each time a follower was wanted with room
    R['pressure_local'] = {k: S.get('lp_' + k, 0) for k in ('both', 'local_only', 'swarm_only', 'neither')}
    R['followers_refused_by_local_pressure'] = S.get('lp_both', 0) + S.get('lp_local_only', 0)
if PAUSE:   # round S5b: the pause a person sees at each lost lead (1.3 (d)); C0-M4's figure is in_answer's under_1s
    def pz(v):
        ms = [x for _, x in v if x is not None]; n = len(v)
        return {'losses': n, 'under_1s': round(sum(1 for x in ms if x < 1000) / n, 3) if n else None,
                'warm': sum(1 for k, _ in v if k == 'warm'), 'cold': sum(1 for k, _ in v if k == 'cold'),
                'none_found': sum(1 for k, _ in v if k == 'none'),
                'pause_p50_ms': round(pct(ms, 0.5)) if ms else None, 'pause_p95_ms': round(pct(ms, 0.95)) if ms else None}
    R['pause'] = {'in_answer': pz(S.get('pz_answer', [])), 'in_think': pz(S.get('pz_think', [])),
                  'follow_rank': RANK, 'follow_keep_ms': A.follow_keep_ms, 'kept_by_rank': len(S.get('rank_kept', ())),
                  'assumptions': {'g_ms': G_MS, 'w_bytes': W_BITS // 8, 'pos0': POS0, 'pos_per_answer': POS_PER_ANSWER,
                                  'uplink_kbps': [UP_LO, UP_HI], 't512_ms': T512_MS, 'take_ms': TAKE_MS, 'detect_ms': DETECT_MS}}
if PRICE:   # round S5b (G4-M1): the hoarders' share is hoarders_share_of_places_peak above; G4-R1 is read over the seeds, not here
    pk = S.get('pr_peak', []); ms_all = [m for _, m in S.get('m_seen', [])]; mph = [m for t, m in S.get('m_seen', []) if PEAK_LO <= t < PEAK_HI]
    R['price'] = {'m_highest': max(ms_all) if ms_all else 1000, 'm_mean_peak_hour': round(st.mean(mph)) if mph else None,
                  'honest_answers_peak_hour': len(pk),
                  'honest_price_peak_hour_mean_x': round(st.mean(pk) / 1000.0, 3) if pk else None,
                  'honest_price_peak_hour_p95_x': round(pct(pk, 0.95) / 1000.0, 3) if pk else None,
                  'hoard_steps_paid': S.get('pr_hoard_paid', 0), 'hoard_steps_refused': S.get('pr_hoard_refused', 0),
                  'paid_by_honest': round(S.get('pr_honest', 0.0), 1), 'paid_by_hoarders': round(S.get('pr_hoard', 0.0), 1),
                  'paid_into_pool': round(POOL[0], 1), 'credits_made': round(POOL[0] - S.get('pr_honest', 0.0) - S.get('pr_hoard', 0.0), 6),
                  'settings': {'m_max': A.price_mmax, 'l0': A.price_l0, 'ramp_per_min': A.price_ramp,
                               'hoard_credits': A.price_hoard_credits, 'hoard_earn_per_h': A.price_hoard_earn,
                               'steps_per_answer': STEPS_PER_ANSWER}}
print(json.dumps(R, indent=1))
if A.json: json.dump(R, open(A.json, 'w'), indent=1)
