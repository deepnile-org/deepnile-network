"""swarmsim: the directory's swarm simulated event by event, and its two 100k checks (docs\\directory-spec.md 9a;
plan 03.1: DIR-I1, I2, I4, I5, I6, I29, D-01, D-03, the false removals).

A discrete-event simulation in plain Python (heapq; the standard library only). Every number is an assumption, set
where it is named below and listed in directory-spec 9a.2 with its source. Three modes:
  swarm    ONE block's swarm in one region: S members (600; 2,000 the stress case; `--churn d06`: a pool of 2 x S with
           S online) and H heads observing it (`--heads`, 50; or `--observers X`: X observer subscriptions a member,
           so H = X x S / 3). `--swarms-per-device k`: the same devices in k swarms (k blocks), every head observing
           all k. It runs 03.6's membership (HyParView's guarded views; SWIM with Lifeguard: round-robin probes, no
           indirect probe, the flooded SUSPECT, buddy probes, tickets, DEAD when every other ticket holder confirmed,
           the refuted accuser cut off, the self-check), 03.7's spread (step A: lazy push, GRAFT at once, a 50 ms
           batch clock, anti-entropy by hash; `--spread plumtree`: step B) and 03.8's head (entries from the DHT's
           announcers, SAMPLE, three sources from three networks with two salts each, TOP by XOR re-sent on a change
           at most once a second, heartbeats every 10 s, UPDATE pushed, 3 missed TOPs replace a source, one re-drawn
           every 10 min, the hiding check). Routers: open / cone / strict for every message and every session.
  domains  100k members over 2,000 ASNs (Zipf, exponent 1, each ASN in one region), each block's holders placed
           least-covered first in their region; every ASN taken down in turn (DIR-I5), and 03.8's view rule.
  topk     100k members on the city table, a 122B of 12 blocks; a head's view (TOP by XOR, 3 salts, the 32 best by
           its own measured trip) against the best chain over all online members on chainsim.py's one-step cost
           (DIR-I6); beside it the same view ordered by true latency (an oracle); the share of a TOP within 40 ms.
Round 363 (24 Nov 2026; directory-spec 9a's round-363 paragraph) carried the rules written after 17 Nov that its runs need:
5a.4 (a probe is two PINGs over the session's own trip; a newer card revives; an older incarnation's accusation answered),
5a.6 (each death's record; a card issued before it kept apart; SYNC carries the records), 5a.14, 5a.15 with (2a) ((2b):
--again-s), decision 114's G.5 (b) (the degree in the ticket), (c) (a DEAD no authority by itself; an accuser's forwarding
budget), (d) (KEEP every 25 s) and (e) (6 observers a swarm, 2 of one network, 24 a device), and mt-swarm.h's piggyback of
64 events a node. 5a.13 has nothing to act on here (the model has no 5a.9 silence rule).
Round 369 (24 Nov 2026; directory-spec 5a.16, 9a.11; decision 211) carried 5a.16 behind options: --others-rule flag (the
others void an accuser about X only where they took X's refuting ALIVE that flags it), --probe-tries 3 (round 363's) and
--dead-floor-s (a floor on DEAD at once); the defaults stay the rules of rounds 356-366's runs.
Round 372 (25 Nov 2026; directory-spec 5a.17, 9a.12; decision 213) carried 5a.17 behind --answer-cap-s (a late ACK teaches its
target's answer time; the probe's last PING waits for it) and open item 34 (l)'s --ping-gap; the defaults unchanged.
Round 552 (28 Nov 2026; directory-spec 9a.13; open items 33 (d), (f), G.5) brought topk to the spec: a member's NET is its home
(--net home; asn: the old reading, an ASN over a UTC strip), the chooser takes K = 16 a block (chain-spec 8; --chooser-k),
and decision 114 G.5 (g)'s TOP behind --top mixed (8 by XOR and the source's 8 best measured next-block members); the
model's check SIM-C16 (no view over 2 of one NET).
Round 554 (28 Nov 2026; open item 34 (c), (d), (j), (k)): `--trace-file F`, a read-only trace of each false removal and each
leave over its rule or timed out (the drops' call paths, the sources' states, the swarm's view at a time-out); SC17.
Round 558 (28 Nov 2026; directory-spec 5b.4, 9a.15's first piece): `--regraft`, the last announcer GRAFTed a second time; SC18.
What is not modelled is named in directory-spec 9a.5. The memory bound (the guide's rule: the drive): `mem_estimate`
runs before anything is allocated; a size over --mem-max-gb (2 GB) is refused, and nothing over 8 GB ever starts; the
process's own memory is read every 65,536 events and the run stops (exit 3) over the bound.
  python swarmsim.py --mode swarm --members 600 --minutes 60 --seed 1 --case SS1 --json out.json
  python swarmsim.py --mode domains --seed 1 --case SS6 --json out.json
  python swarmsim.py --mode topk --members 100000 --chains 1000 --seed 1 --case SS7 --json out.json
  python swarmsim.py --selfcheck          (the model's own checks SC1-SC15: seconds, a few hundred members at most)
"""
import argparse, bisect, heapq, json, math, os, random, sys, time
from array import array

M64 = (1 << 64) - 1
M63 = (1 << 63) - 1
NONE = -1e18                      # "no card" in a store; a card's sequence is its issue time (03.2: microseconds)
UNKNOWN, ALIVE, SUSPECT, DEAD, LEFT = 0, 1, 2, 3, 4   # a member's state as one node holds it
LEAVE = 4                                              # the events: ALIVE 1, SUSPECT 2, DEAD 3, LEAVE 4 (03.6)
OPEN, CONE, STRICT = 0, 1, 2
TMO = 1e9                         # a latency that never ended (a timeout) inside the percentiles

# ==================== the model's numbers (assumptions; directory-spec 9a.2 lists each with its source) ===============
# -- churn
ON_H, OFF_H = 3.0, 3.0            # online and offline periods, exponential means (capsim.py's ON_H, OFF_H)
GOODBYE = 0.70                    # a leave is a goodbye (LEAVE flooded) 70%, a crash 30% (plan 03.1)
NIGHT = (1, 7)                    # --diurnal: between 01:00 and 07:00 local ...
NIGHT_ON = 0.30                   # ... 70% off: the leave rate raised so the share online tends to 30% (come rate kept)
D06_SHARE = 0.10                  # --churn d06: 10% of the members leave and 10% arrive each minute (D-06)
YOUNG_HONEST = 0.10               # honest keys seen on fewer than 3 days (03.3's "young")
# -- the line
OWD_MS = (5.0, 40.0)              # one-way trip inside a region, drawn once a pair (latency-observability-spec A1)
JITTER = 0.10                     # each message's trip x U(0.9, 1.1), drawn on its own (03.4: no in-order delivery)
SLOW_S = 2.0                      # --slow: a slow device handles every message it receives 2 s late (Lifeguard's case)
KM_PER_MS, STRETCH = 200.0, 1.5   # --geo: one-way = great-circle km / 200 x 1.5 + both access delays
ACC_MS = (2.0, 15.0)              # --geo: a device's access delay, each side
RELAY_MS = (5.0, 40.0)            # a relayed pair's added one-way trip (the relay's detour), drawn once a pair
STRICT_OPEN_S = (1.0, 20.0)       # a session with a strict side opens in 1-20 s (02.15's DL1); open: 1 trip; cone: 3
DIAL_FAIL_S = 20.0                # a dial to a device that is gone fails after 20 s (02.15: "no address answers")
SHORT_IDLE_S = 30.0               # a short contact closes after 30 s idle (02.15's change 3)
LOOKUP_S = 2.0                    # a DHT lookup that gives an entry (03.5; its packets are counted by formula, 9a.5)
# -- bytes on the wire
UDPIP_B, SEAL_B, USER_B = 28, 33, 1   # IPv4 + UDP; the seal (17-byte header, 16-byte tag: link-security-spec); D's user
OVH = UDPIP_B + SEAL_B + USER_B
HANDSHAKE_B = 1000                # a new session, each way: the link's hello and F_CARD with a ~650-byte card
KEEP_B = 26 + SEAL_B + UDPIP_B    # the link's KEEP (link-spec: 26 bytes, every --keep-s each way on an up session)
CARD_B = 650                      # a card (03.7's figure)
HDR = 9                           # a directory frame's type (1) and swarm id (8)
EV_B = (0, 142, 213, 213, 109)    # an event's bytes: ALIVE, SUSPECT, DEAD, LEAVE (03.6)
PING_B = HDR + 5                  # PING, ACK: seq (4), m (1), then m events
EVENTS_B = HDR + 1
JOIN_B = HDR + 3 + CARD_B         # JOIN, FORWARDJOIN: ttl (1), the card's length (2), the card
NB_B, NBR_B, DISC_B = HDR + 1, HDR + 1 + 72, HDR
SHUF_B, SHUFR_B = HDR + 34, HDR + 1   # + 32 a key
TICKET_B = HDR + 72
SELFQ_B, SELFA_B = HDR + 8, HDR + 13
GOSSIP_B = HDR + 44 + CARD_B      # id (40), round, kind, length (2), the card: 703 bytes, one datagram
IHAVE_B, IHAVE_ID = HDR + 1, 41
GRAFT_B, PRUNE_B = HDR + 41, HDR
SYNC_B, SYNC_N, SYNCH_B = HDR + 3, 26, HDR + 18
OBSERVE_B, TOP_B, UPDATE_B = HDR + 2, HDR + 22, HDR + 1   # TOP: + 40 an id; UPDATE: + its events
SAMPLE_B, SAMPLER_B = HDR + 1, HDR + 1                    # + 32 a target; + 80 a target
HPING_B = HDR + 8                 # a head's measuring ping (and its echo), by a short contact
DGRAM_MAX = 1200
# -- the protocol's fixed values (03.6, 03.7, 03.8; the timers are options)
ARWL, PRWL = 6, 3
TICKET_RENEW_S, TICKET_VALID_S = 60.0, 180.0
ACCUSE_GAP_S = 10.0               # at most one accusation an accuser a subject per 10 s
REFUTE_WINDOW_S = 3600.0          # refuted twice in an hour: cut off for an hour
SEEN_KEEP_S = DEADKEEP_S = 600.0  # the flood's seen set, DEAD and LEFT kept 10 min
PRUNE_S = 60.0                    # ... pruned every minute (mt-swarm.h: every 10 s; every 600 s before round 363)
LHM_MAX, PIG_MAX = 8, 6
TICK_S = 10.0                     # a node's slow clock: shuffle every 10 s; tickets, self-check, anti-entropy every 60 s
GRAFT_RETRY_S, GRAFT_WAIT_S = 0.5, 0.1   # step A: the next announcer after 500 ms; step B: Plumtree's wait
TTL_S, REISSUE_S, CHANGE_MEAN_S, ISSUE_GAP_S = 3600.0, 1800.0, 600.0, 10.0   # 03.7: a card lives an hour, re-issued
# every 30 min and on a change (one change a member every 10 min: 03.7's figure); 1 card a key a block a 10 s (03.3)
TOP_N, VIEW_N, SALTS, TOP_GAP_S, HB_S = 16, 32, 3, 1.0, 10.0
SRC_MISS_S, REDRAW_S = 30.0, 600.0
ENTRIES, ENTRY_NETS, SAMPLE_WAIT_S = 8, 4, 2.0
HIDE_AGE_S, HIDE_MISSES, HIDE_WINDOW_S = 30.0, 3, 600.0
# (the observer caps are options since round 363: --obs-swarm 6, --obs-net 2, --obs-cap 24: G.5 (e), 5c)
PINGS_PER_CAND = 3
PIG_KEEP = 64                     # a node's piggyback queue: 64 events at most, the oldest out (mt-swarm.h's flood(); the spec
# is silent: round 363 found the model's queue unbounded, SS2's memory)
BEAT_S = 60.0                     # 5a.15 (2): one answer a (sender, key) a minute
ACC_SUSP_10S, ACC_DEAD_60S = 2, 1   # G.5 (c): from one accuser at most 2 SUSPECTs in 10 s and 1 DEAD a minute forwarded
CUT_MIN, CUT_SHARE = 8, 0.03      # 5a.8: X cuts an accuser refuted 8 times or more and over 3% of its PINGs in the hour
JOINFLOOD_S = 60.0                # hostile: five JOINs at one honest contact every minute (M2's join-flood)
# -- measurement
ARR_TIMEOUT_S, LEAVE_TIMEOUT_S, FALSE_RM_S = 120.0, 300.0, 30.0
# -- the 100k modes (chainsim.py's model of one step, copied, not imported: chainsim parses its arguments on import)
UNITS = 12                        # a 122B: 48 layers, 12 blocks of 4 layers (decision 3)
LAYERS_A_UNIT = 4
UNIT_GB = 70.0 / UNITS
ROW_BYTES = 2048 * 2
LOAD_X = 0.12
CLASSES = [  # name, share, memory for layers (GB), ms a layer, upload Mbps (low, high): chainsim.py's CLASSES
    ('laptop-igpu', 0.25, 7.0, 6.0, (5, 20)),
    ('pc-8gb-card', 0.25, 12.0, 2.5, (10, 40)),
    ('mac-16', 0.15, 11.0, 3.0, (10, 40)),
    ('pc-16gb-card', 0.15, 18.0, 1.6, (10, 50)),
    ('pc-24gb-card', 0.12, 24.0, 1.1, (20, 100)),
    ('mac-64', 0.08, 52.0, 2.0, (20, 100)),
]
FLAT_REGIONS = 36                 # without --geo: 36 equal regions (dirsim's "22k holders over about 36 region swarms")
# 40 cities: name, latitude, longitude, the standard UTC offset (h), weight (metro population in millions, rounded:
# a named assumption standing for where members live; not a measure of DeepNile's users)
CITIES = [
    ('Tokyo', 35.68, 139.69, 9, 37), ('Delhi', 28.61, 77.21, 5.5, 32), ('Shanghai', 31.23, 121.47, 8, 28),
    ('Sao Paulo', -23.55, -46.63, -3, 22), ('Mexico City', 19.43, -99.13, -6, 22), ('Cairo', 30.04, 31.24, 2, 22),
    ('Mumbai', 19.08, 72.88, 5.5, 21), ('Beijing', 39.90, 116.41, 8, 21), ('Dhaka', 23.81, 90.41, 6, 22),
    ('New York', 40.71, -74.01, -5, 19), ('Karachi', 24.86, 67.01, 5, 17), ('Buenos Aires', -34.60, -58.38, -3, 15),
    ('Istanbul', 41.01, 28.98, 3, 15), ('Lagos', 6.52, 3.38, 1, 15), ('Manila', 14.60, 120.98, 8, 14),
    ('Moscow', 55.76, 37.62, 3, 12), ('Los Angeles', 34.05, -118.24, -8, 12), ('Jakarta', -6.21, 106.85, 7, 11),
    ('Paris', 48.86, 2.35, 1, 11), ('Lima', -12.05, -77.04, -5, 11), ('London', 51.51, -0.13, 0, 9),
    ('Bangkok', 13.76, 100.50, 7, 11), ('Tehran', 35.69, 51.39, 3.5, 9), ('Seoul', 37.57, 126.98, 9, 10),
    ('Riyadh', 24.71, 46.68, 3, 8), ('Johannesburg', -26.20, 28.05, 2, 6), ('Nairobi', -1.29, 36.82, 3, 5),
    ('Dubai', 25.20, 55.27, 4, 3.5), ('Berlin', 52.52, 13.40, 1, 3.6), ('Madrid', 40.42, -3.70, 1, 6.7),
    ('Chicago', 41.88, -87.63, -6, 9), ('Sydney', -33.87, 151.21, 10, 5.3), ('Casablanca', 33.57, -7.59, 1, 4),
    ('Khartoum', 15.50, 32.56, 2, 6), ('Baghdad', 33.31, 44.36, 3, 7.5), ('Kinshasa', -4.44, 15.27, 1, 15),
    ('Alexandria', 31.20, 29.92, 2, 5.5), ('Athens', 37.98, 23.73, 2, 3.2), ('Kyiv', 50.45, 30.52, 2, 3),
    ('Addis Ababa', 9.03, 38.74, 3, 5),
]
# the frames, for the bytes by kind
KN = ['ping', 'ack', 'events', 'join', 'fjoin', 'neighbor', 'nreply', 'disconnect', 'shuffle', 'shuffle_reply',
      'ticket', 'selfq', 'selfa', 'gossip', 'ihave', 'graft', 'prune', 'sync', 'sync_hash', 'observe', 'top',
      'update', 'unobserve', 'sample', 'sample_reply', 'head_ping', 'session_open', 'keepalive', 'dht', 'refuse',
      'head_graft', 'head_gossip']
(K_PING, K_ACK, K_EVENTS, K_JOIN, K_FJOIN, K_NB, K_NBR, K_DISC, K_SHUF, K_SHUFR, K_TICKET, K_SELFQ, K_SELFA, K_GOSSIP,
 K_IHAVE, K_GRAFT, K_PRUNE, K_SYNC, K_SYNCH, K_OBSERVE, K_TOP, K_UPDATE, K_UNOBS, K_SAMPLE, K_SAMPLER, K_HPING,
 K_SESSION, K_KEEP, K_DHT, K_REFUSE, K_HGRAFT, K_HGOSSIP) = range(len(KN))


def mix64(x):   # splitmix64's finalizer: a fixed pseudo-random function of an integer (stands for BLAKE2b in the sim)
    x &= M64
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & M64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & M64
    return x ^ (x >> 31)


def gc_km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (CITIES[a][1], CITIES[a][2], CITIES[b][1], CITIES[b][2]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(h)))


def city_ms():   # one-way ms between cities, without the access delays
    n = len(CITIES)
    return [[gc_km(i, j) / KM_PER_MS * STRETCH for j in range(n)] for i in range(n)]


def strip_of(off_h):   # 03.5: region = 13 + floor(the standard UTC offset in minutes / 60)
    return 13 + int(round(off_h * 60)) // 60


def band_of(lat):      # the candidate's three latitude bands (named: by latitude here; the program uses a country table)
    return 0 if lat >= 35 else (1 if lat >= 10 else 2)


def region_of(ci, bands):
    s = strip_of(CITIES[ci][3])
    return s * 3 + band_of(CITIES[ci][1]) if bands == 3 else s


def share_on(h, diurnal):
    if diurnal and NIGHT[0] <= h < NIGHT[1]:
        return NIGHT_ON
    return ON_H / (ON_H + OFF_H)


def pct(xs, p):
    if not xs:
        return None
    ys = sorted(xs)
    return ys[min(len(ys) - 1, max(0, int(math.ceil(p * len(ys))) - 1))]


def summ(xs, tmo=0):
    """p50, p95, p99 and max of latencies (s); a timeout counts as a latency that never ended."""
    ys = list(xs) + [TMO] * tmo
    if not ys:
        return {'n': 0}
    def r(v):
        return 'timeout' if v is None or v >= TMO else round(v, 3)
    return {'n': len(xs), 'timeouts': tmo, 'p50': r(pct(ys, .5)), 'p95': r(pct(ys, .95)), 'p99': r(pct(ys, .99)),
            'max': r(max(ys))}


def num(v):
    return v if isinstance(v, (int, float)) else TMO


# ============================================== the memory bound ======================================================
def heads_of(A):
    return int(round(A.observers * A.members / 3.0)) if A.observers > 0 else A.heads


def mem_estimate(A):
    """Bytes the run will hold at most (an estimate with a factor 1.5 of margin; directory-spec 9a.8)."""
    base = 60e6                                                     # the interpreter, the code, the result lists
    if A.mode == 'swarm':
        S = A.members
        M = 2 * S if A.churn == 'd06' else S
        K = max(1, A.swarms_per_device)
        H = heads_of(A)
        node = 54 * M + 60e3                    # a node's four arrays of M (state, incarnation, sequence, degree) and
        # its dicts (seen ~300 entries, tickets, views, piggyback, wants, observers); since round 363 also the ALIVEs held
        # (5a.15), the records and their times (5a.6), a third of the keys at ~120 bytes an entry
        nodes = M * K * node
        heads = H * K * 25e3                    # a head's view: lists, counts, held cards, misses
        sess = (M * K * 6 + H * K * 8) * 250    # sessions and the pair-delay cache
        events = (M * K * 40 + H * K * 10) * 160   # pending events
        meas = M * K * 2e3                      # the pending measures and results
        return int(1.5 * (base + nodes + heads + sess + events + meas))
    n = A.members
    return int(1.5 * (base + n * 900 + (A.chains if A.mode == 'topk' else A.heads) * 2e3))


def rss_bytes():
    """The process's committed memory (Windows: private bytes; elsewhere the peak resident size); -1 if unknown."""
    try:
        if os.name == 'nt':
            import ctypes
            from ctypes import wintypes
            class PMC(ctypes.Structure):
                _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD),
                            ('PeakWorkingSetSize', ctypes.c_size_t), ('WorkingSetSize', ctypes.c_size_t),
                            ('QuotaPeakPagedPoolUsage', ctypes.c_size_t), ('QuotaPagedPoolUsage', ctypes.c_size_t),
                            ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t), ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                            ('PagefileUsage', ctypes.c_size_t), ('PeakPagefileUsage', ctypes.c_size_t)]
            c = PMC()
            c.cb = ctypes.sizeof(PMC)
            k32, ps = ctypes.windll.kernel32, ctypes.windll.psapi
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            ps.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
            if ps.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(c), c.cb):
                return int(max(c.PagefileUsage, c.WorkingSetSize))
            return -1
        import resource
        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024
    except Exception:
        return -1


def mem_limit(A):
    return int(min(A.mem_max_gb, 8.0) * 1e9)     # never over 8 GB, whatever is asked


class MemoryBound(Exception):
    pass


# ============================================== mode swarm ============================================================
class Node:   # one device's state in one swarm
    __slots__ = ('d', 'w', 'gen', 'act', 'pas', 'rr', 'ri', 'lhm', 'st', 'inc', 'seq', 'deg', 'gone_t', 'susp', 'seen',
                 'pig', 'ih', 'ihp', 'want', 'tk', 'obs', 'topidx', 'myinc', 'failed', 'eager', 'lazy', 'acc_t',
                 'nbp', 'card', 'tickn', 'empty_since', 'tkd', 'rect', 'rec', 'alv', 'beat', 'fw', 'fillp', 'nba',
                 'pin', 'vo', 'ans')

    def __init__(n, d, w, M):
        n.d, n.w, n.gen = d, w, 0
        n.act, n.pas, n.rr, n.ri, n.lhm = [], [], [], 0, 0
        n.st = bytearray(M)
        n.inc = array('I', bytes(4 * M))
        n.seq = array('d', [NONE]) * M
        n.deg = bytearray(M)
        n.gone_t, n.susp, n.seen, n.pig, n.ih, n.ihp, n.want, n.tk = {}, {}, {}, [], {}, False, {}, {}
        n.obs, n.topidx, n.myinc, n.failed, n.eager, n.lazy, n.acc_t = {}, {}, 0, {}, set(), set(), {}
        n.nbp, n.card, n.tickn, n.empty_since = None, NONE, 0, None
        # round 363: the degree in each ticket held (G.5 (b)); each record's own time and the record (5a.6); the latest
        # ALIVE each key signed (5a.15 (1)); the answers' minute a (sender, key) (5a.15 (2)); the forwarding budget (G.5 (c));
        # the 2-s fill pending, the keys asked NEIGHBOR (5a: "every 2 s a NEIGHBOR to one passive key", none asked twice in 10 s)
        n.tkd, n.rect, n.rec, n.alv, n.beat, n.fw = {}, {}, {}, {}, {}, {}
        n.fillp, n.nba, n.pin = False, {}, {}   # (n.pin: 5a.8's PINGs each key sent us, a count a minute, the hour)
        n.vo = {}   # round 369 (5a.16, --others-rule flag): (X, accuser) -> until when this node voids it, by X's flagged ALIVE
        n.ans = {}  # round 372 (5a.17, --answer-cap-s): X -> its learned answer time A(X), s


class Obs:    # a member's state for one observer (a head) in one swarm
    __slots__ = ('salts', 'lst', 'keys', 'ld', 'sent', 'due', 'hour')

    def __init__(o, salts):
        o.salts = salts
        o.lst, o.keys, o.ld, o.sent, o.due, o.hour = {}, {}, {}, {}, {}, {}
        for sl in salts:
            o.lst[sl], o.keys[sl], o.ld[sl], o.sent[sl], o.due[sl], o.hour[sl] = (), set(), -1, -1e9, False, -1


class HView:  # a head's view of one swarm
    __slots__ = ('h', 'w', 'entries', 'src', 'ok', 'tops', 'lhour', 'orph', 'cnt', 'held', 'pres', 'last', 'miss',
                 'redraw_i', 'next_redraw', 'drawing', 'cands', 'refused', 'strikes', 'dropt')

    def __init__(v, h, w):
        v.h, v.w = h, w
        v.entries, v.src, v.ok = [], [-1, -1, -1], set()
        v.tops, v.lhour, v.orph, v.cnt, v.held, v.pres, v.last, v.miss = {}, {}, {}, {}, {}, set(), {}, {}
        v.redraw_i, v.next_redraw, v.drawing, v.cands, v.refused = 0, REDRAW_S, None, {}, set()
        v.strikes = {}   # G.5 (f): a source's strikes in a row (--head today)
        v.dropt = {}     # a key's last drop from the ranked set (the false removal's measure, round 363)


class SwarmSim:
    def __init__(s, A, force=()):
        s.A = A
        R = s.rng = random.Random(A.seed)
        s.salt = mix64(A.seed * 0x632BE59BD9B4E019 + 7)
        s.S = A.members
        s.M = 2 * s.S if A.churn == 'd06' else s.S
        s.K = max(1, A.swarms_per_device)
        s.H = heads_of(A)
        s.D = s.M + s.H
        M, D, K = s.M, s.D, s.K
        s.T = A.period_ms / 1000.0
        s.ptmo = A.probe_timeout_ms / 1000.0
        s.batch = A.batch_ms / 1000.0
        s.FAN, s.PAS = A.fanout, A.passive
        s.loss, s.geo, s.plum = A.loss, A.geo, A.spread == 'plumtree'
        s.t_meas = A.warmup_s
        s.t_end = A.warmup_s + 60.0 * A.minutes
        # 03.6's suspicion timeout: Tmin = max(2 s, mult x log10(S) x T), Tmax = min(6 Tmin, max)
        s.tmin = max(2.0, A.suspicion_mult * math.log10(max(2, s.S)) * s.T)
        s.tmax = min(6.0 * s.tmin, A.suspicion_max_s)
        s.pign = 2 * int(math.ceil(math.log10(s.S + 1)))
        s.EV, s.nseq, s.now, s.nev, s.trace = [], 0, 0.0, 0, 0
        # round 554: the read-only trace (--trace-file): records, the last drop of each (swarm, head, member), open leaves
        s.TR = [] if getattr(A, 'trace_file', '') else None
        s.TRD, s.TRL, s.tr_lost = {}, {}, 0
        s.memlim = mem_limit(A)
        s.chk = {'SIM-C4 clock went back': 0, 'SIM-C6 datagram over 1,200 bytes': 0, 'SIM-I12 caps exceeded': 0,
                 'SIM-C3 handled while offline': 0, 'SIM-I17 observer caps exceeded': 0}
        s.tries = A.probe_tries if A.probe == '5a4' else 1   # 5a.4: a probe is two PINGs (--probe-tries: a trial of more)
        s.dead_first = A.dead_rule == 'first'          # 17 Nov's DEAD at once; G.5 (c) otherwise
        s.again = A.again_s                            # 5a.15 (2b): 0 off (v9.6c), 30 (v9.6d)
        s.flag = A.others_rule == 'flag'               # 5a.16 (1)-(2) (round 369): X's flag in its refuting ALIVE
        s.floor = s.tmin if A.dead_floor_s < 0 else A.dead_floor_s   # 5a.16 (4) (round 369): the floor on DEAD at once; 0 none
        s.anscap = max(0.0, A.answer_cap_s)            # 5a.17 (round 372): a late ACK teaches its target's answer time; 0 off
        s.gap = A.ping_gap                             # open item 34 (l) (round 372, measured only): PING k + 1 (k >= 2) at G of k's timeout
        # ---- devices: 0..M-1 members (a pool of 2 S under d06), M..D-1 heads
        sh = [float(x) for x in A.classes.split(',')]
        tot = sum(sh)
        c1, c2 = sh[0] / tot, (sh[0] + sh[1]) / tot
        s.key = [R.getrandbits(63) for _ in range(D)]
        s.cls = bytearray(D)
        for d in range(D):
            x = R.random()
            s.cls[d] = OPEN if x < c1 else (CONE if x < c2 else STRICT)
        zc, acc = [], 0.0
        for r in range(1, max(1, A.nets) + 1):   # honest networks (NET, the link's /16): Zipf(1) over --nets (assumed)
            acc += 1.0 / r
            zc.append(acc)
        s.net = array('i', [0]) * D
        s.young = bytearray(D)
        s.hostile = bytearray(D)
        s.slow = bytearray(D)
        for d in range(D):
            s.net[d] = bisect.bisect_left(zc, R.random() * zc[-1])
            s.young[d] = 1 if R.random() < YOUNG_HONEST else 0
        nh = int(round(A.hostile * s.S))
        s.hlist = sorted(R.sample(range(M), nh)) if nh else []
        for j, d in enumerate(s.hlist):   # the colluders: --hostile-nets networks, --hostile-age days, always on, open
            s.hostile[d] = 1
            s.net[d] = A.nets + j % max(1, A.hostile_nets)
            s.young[d] = 1 if A.hostile_age < 3 else 0
            s.cls[d] = OPEN
        honest_m = [d for d in range(M) if not s.hostile[d]]
        for d in R.sample(honest_m, min(len(honest_m), int(round(A.slow * s.S)))):
            s.slow[d] = 1
        # ---- places
        s.owdc = {}
        if s.geo:
            s.cm = city_ms()
            band = A.band
            strip = [i for i, c in enumerate(CITIES) if strip_of(c[3]) == A.region]
            if not strip:
                raise SystemExit('no city of the table is in region (strip) %d' % A.region)
            if A.bands == 3 and band < 0:
                band = band_of(CITIES[max(strip, key=lambda i: CITIES[i][4])][1])
            s.rcities = [i for i in strip if A.bands == 1 or band_of(CITIES[i][1]) == band]
            if not s.rcities:
                raise SystemExit('no city in region %d band %d' % (A.region, band))
            cw = [CITIES[i][4] for i in s.rcities]
            s.city = [R.choices(s.rcities, cw)[0] for _ in range(D)]
            s.acc = [R.uniform(*ACC_MS) for _ in range(D)]
            s.off = [CITIES[c][3] for c in s.city]
            s.utc0 = A.start_hour - (A.region - 13)
        else:
            s.city, s.acc = None, None
            s.off = [A.utc_offset] * D
            s.utc0 = A.start_hour - A.utc_offset
        # ---- churn's rates
        s.nu = 1.0 / (OFF_H * 3600.0)
        s.mu_day = 1.0 / (ON_H * 3600.0)
        s.mu_night = s.nu * (1.0 - NIGHT_ON) / NIGHT_ON
        s.lmax = max(s.mu_day, s.mu_night) if A.diurnal else s.mu_day
        # ---- who is online at the start
        s.online = bytearray(D)
        s.epoch = array('i', [0]) * D
        s.dgen = array('i', [0]) * D
        s.on_since = array('d', [0.0]) * D
        s.on_total = array('d', [0.0]) * D
        s.sent = array('d', [0.0]) * D
        s.recv = array('d', [0.0]) * D
        s.last_issue = array('d', [NONE]) * D
        s.kb = [0.0] * len(KN)
        for h in range(M, D):
            s.online[h] = 1
        if A.churn == 'd06':
            on = list(s.hlist) + R.sample(honest_m, max(0, s.S - len(s.hlist)))
            for d in on:
                s.online[d] = 1
        else:
            for d in range(M):
                if s.hostile[d] or A.churn == 'none' or R.random() < share_on(s.lh(d), A.diurnal):
                    s.online[d] = 1
        # ---- swarms: every device in every swarm (9a.2); the initial state is a formed swarm (built at t = 0, free)
        s.nodes = [[Node(d, w, M) for d in range(M)] for w in range(K)]
        s.sess = {}
        on = [d for d in range(M) if s.online[d]]
        for w in range(K):
            nodes = s.nodes[w]
            tst, tinc, tseq = bytearray(M), array('I', bytes(4 * M)), array('d', [NONE]) * M
            for d in on:
                nodes[d].myinc = 1
                nodes[d].card = -R.uniform(0.0, REISSUE_S)
                tst[d], tinc[d], tseq[d] = ALIVE, 1, nodes[d].card
            for d in on:
                n = nodes[d]
                n.st, n.inc, n.seq = bytearray(tst), array('I', tinc), array('d', tseq)
            order = on[:]
            R.shuffle(order)
            for d in order:
                n, tries = nodes[d], 0
                while len(n.act) < s.FAN and tries < 80:
                    tries += 1
                    x = R.choice(on)
                    if x == d or x in n.act:
                        continue
                    nx = nodes[x]
                    if len(nx.act) >= s.FAN or not s.guard_ok(n, x) or not s.guard_ok(nx, d):
                        continue
                    s.link(w, d, x, initial=True)
            tdeg = bytearray(M)
            for d in on:
                tdeg[d] = len(nodes[d].act)
            for d in on:   # G.5 (b): each ticket of the formed swarm says its giver's degree (built at t = 0, free)
                for y in nodes[d].act:
                    nodes[d].tkd[y] = tdeg[y]
            for d in on:
                n = nodes[d]
                n.deg = bytearray(tdeg)
                for x in R.sample(on, min(len(on), 3 * s.PAS)):
                    if len(n.pas) >= s.PAS:
                        break
                    s.add_passive(n, x)
            for d in range(M):   # an offline member's cache: dial hints of members it knew
                if not s.online[d]:
                    nodes[d].pas = R.sample(range(M), min(M, s.PAS))
        s.hv = [dict() for _ in range(K)]
        for w in range(K):
            for h in range(M, D):
                s.hv[w][h] = HView(h, w)
        s.obsdev = [dict() for _ in range(D)]    # a device's observers served: head -> subscriptions (all swarms)
        # ---- measures
        s.pa, s.pl, s.arr_pub, s.spr = {}, {}, {}, {}
        s.lat = {'leave_goodbye': [], 'leave_crash': [], 'arrival_all': [], 'arrival_first': [],
                 'arrival_from_online': []}
        s.tmo = {'leave_goodbye': 0, 'leave_crash': 0, 'arrival_all': 0}
        s.byhour = {}
        s.cnt = dict.fromkeys(['arrival_unranked', 'arrival_unranked_late', 'leave_unranked', 'leave_interrupted',
                               'false_dead', 'false_suspect', 'false_removal', 'refutes', 'self_heals', 'hiding_replaced',
                               'observe_refused', 'accusation_bad_ticket', 'probes', 'probe_fail', 'sessions_opened',
                               'spread_incomplete', 'dropped_to_offline', 'h8_ok', 'h8_n', 'empty_view_samples',
                               'node_samples', 'att_slots', 'honest_slots', 'att_src', 'srcs', 'att_pres', 'pres_n',
                               'second_pings', 'realive', 'old_life', 'revived', 'kept_apart', 'records_sent', 'beaten',
                               'beaten_seen', 'unbeaten', 'budget_held', 'flags_taken', 'cut_raise', 'floor_held',
                               'ans_taught', 'ans_late_probe', 'ans_forgot', 'regrafts'], 0)
        s.spread_lat = []
        s.fdead_seen = set()
        s.refuted, s.cut = {}, {}
        s.cutme = {}   # 5a.8 (round 363): X's own cut of an accuser (no ticket, no NEIGHBOR, no JOIN), apart from the others'
        s.view_max = s.pres_max = s.cards_max = 0
        s.sess_max_m = s.sess_max_h = s.sess_over = 0
        s.share40 = {}
        s.tgc = {}
        s.rss_max = 0
        # ---- timers
        for w in range(K):
            for d in on:
                n = s.nodes[w][d]
                s.at(R.uniform(0, s.T), s.t_probe, (d, w, n.gen))
                s.at(R.uniform(0, TICK_S), s.t_tick, (d, w, n.gen))
            for h in range(M, D):
                s.at(R.uniform(0, 60.0), s.t_head_start, (h, w))
        for d in on:   # colluders re-issue too (their cards never lapse); only honest cards change
            s.at(s.nodes[0][d].card + REISSUE_S, s.t_reissue, (d, s.dgen[d]))
            if not s.hostile[d]:
                s.at(R.expovariate(1.0 / CHANGE_MEAN_S), s.t_change, (d, s.dgen[d]))
        if A.churn == 'base':
            for d in range(M):
                if s.hostile[d]:
                    continue
                if s.online[d]:
                    s.at(R.expovariate(s.lmax), s.t_ltry, (d, s.dgen[d]))
                else:
                    s.at(R.expovariate(s.nu), s.t_ctry, (d, s.dgen[d]))
        elif A.churn == 'd06':
            s.at(60.0, s.t_d06, ())
        for t, d, gb in force:   # the self-check's forced leaves (SC2)
            s.at(t, s.t_force, (d, gb))
        if s.hlist:
            s.at(JOINFLOOD_S, s.t_joinflood, ())
        s.at(10.0, s.t_ten, ())
        s.at(s.t_meas, s.t_warm, ())
        s.at(s.t_meas + 60.0, s.t_minute, ())
        s.at(PRUNE_S, s.t_prune, ())
        hr0 = (s.utc0 * 3600.0) % 3600.0
        s.at(3600.0 - hr0 if hr0 > 0 else 3600.0, s.t_hour, ())

    # ---------------------------------------------------------------- the clock, the line, sessions
    def at(s, t, fn, args):
        if t < s.now:
            t = s.now
        s.nseq += 1
        heapq.heappush(s.EV, (t, s.nseq, fn, args))

    def lh(s, d):   # the local hour of device d now
        return (s.utc0 + s.now / 3600.0 + s.off[d]) % 24.0

    def hour(s):
        return int((s.utc0 * 3600.0 + s.now) // 3600.0)

    def relayed(s, a, b):
        ca, cb = s.cls[a], s.cls[b]
        return ca != OPEN and cb != OPEN and (ca == STRICT or cb == STRICT)

    def owd(s, a, b):   # one-way trip (s) of a pair: fixed a pair, plus a relay's detour when the pair needs one
        k = (a, b) if a < b else (b, a)
        v = s.owdc.get(k)
        if v is None:
            r = mix64(k[0] * 0x9E3779B97F4A7C15 + k[1] * 0xC2B2AE3D27D4EB4F + s.salt)
            if s.geo:
                v = s.cm[s.city[a]][s.city[b]] + s.acc[a] + s.acc[b]
            else:
                v = OWD_MS[0] + (OWD_MS[1] - OWD_MS[0]) * ((r & 0xFFFFFFFF) / 4294967296.0)
            if s.relayed(a, b):
                v += RELAY_MS[0] + (RELAY_MS[1] - RELAY_MS[0]) * ((r >> 32) / 4294967296.0)
            v /= 1000.0
            s.owdc[k] = v
        return v

    def pair_rank(s, a, b):   # 0: direct (a side open), 1: an introduction (both cone), 2: a relay (a side strict)
        ca, cb = s.cls[a], s.cls[b]
        return 0 if OPEN in (ca, cb) else (2 if STRICT in (ca, cb) else 1)

    def open_cost(s, a, b):
        ca, cb = s.cls[a], s.cls[b]
        if ca == OPEN or cb == OPEN:
            return 2 * s.owd(a, b)                       # 1 trip
        if ca == STRICT or cb == STRICT:
            return s.rng.uniform(*STRICT_OPEN_S)         # through a relay: 02.15's DL1
        return 6 * s.owd(a, b)                           # both cone: an introduction, 3 trips

    def session(s, a, b):
        """The time the pair's session is up (now or later); None when b is gone (the dial fails)."""
        k = (a, b) if a < b else (b, a)
        e = s.sess.get(k)
        t = s.now
        if e is not None and e[0] == s.epoch[k[0]] and e[1] == s.epoch[k[1]] and (e[4] > 0 or t - e[3] <= SHORT_IDLE_S):
            if t > e[3]:
                e[3] = t
            return e[2] if e[2] > t else t
        if not s.online[b]:
            return None
        c = s.open_cost(a, b)
        s.sent[a] += HANDSHAKE_B
        s.recv[b] += HANDSHAKE_B
        s.sent[b] += HANDSHAKE_B
        s.recv[a] += HANDSHAKE_B
        s.kb[K_SESSION] += 2 * HANDSHAKE_B
        s.cnt['sessions_opened'] += 1
        s.sess[k] = [s.epoch[k[0]], s.epoch[k[1]], t + c, t + c, 0]
        return t + c

    def stand(s, a, b, dlt):   # a standing use of the pair's session (an active link side, a head's subscription)
        k = (a, b) if a < b else (b, a)
        e = s.sess.get(k)
        if e is None or e[0] != s.epoch[k[0]] or e[1] != s.epoch[k[1]]:
            if dlt < 0 or s.session(a, b) is None:
                return
            e = s.sess[k]
        e[4] = max(0, e[4] + dlt)
        if e[4] == 0:
            e[3] = max(e[3], s.now)

    def send(s, a, b, size, kind, fn, args, fail=None, extra=0.0):
        """A sealed datagram a -> b over their session (opened first if needed). fail = (abs time, fn, args): run
        when the datagram is lost or b is gone."""
        if not s.online[a]:
            s.chk['SIM-C3 handled while offline'] += 1   # a timer or handler of a device that is off: a model fault
            return None
        s.sent[a] += size + OVH
        s.kb[kind] += size + OVH
        if size > DGRAM_MAX:
            s.chk['SIM-C6 datagram over 1,200 bytes'] += 1
        ready = s.session(a, b)
        if ready is None or (s.loss > 0 and s.rng.random() < s.loss):
            if fail is not None:
                s.at(fail[0], fail[1], fail[2])
            return None
        ta = ready + extra + s.owd(a, b) * (1.0 - JITTER + 2.0 * JITTER * s.rng.random())
        if s.slow[b]:
            ta += SLOW_S
        s.at(ta, s.deliver, (a, b, s.epoch[b], size, fn, args, fail))
        return ta

    def deliver(s, a, b, ep, size, fn, args, fail):
        if not s.online[b] or s.epoch[b] != ep:
            s.cnt['dropped_to_offline'] += 1
            if fail is not None:
                s.at(fail[0], fail[1], fail[2])
            return
        s.recv[b] += size + OVH
        fn(b, a, *args)

    def acct(s, a, b, size, kind, n=1):   # bytes of frames modelled without an event of their own (SYNC's digests)
        x = size + n * OVH
        s.sent[a] += x
        s.recv[b] += x
        s.kb[kind] += x

    # ---------------------------------------------------------------- the guard and the views (03.6)
    def guard_ok(s, n, x, excl=-1):
        """At most one active neighbour a network and at most 2 young keys of 5 (DIR-I30); hostile nodes take any."""
        if s.hostile[n.d]:
            return True
        nx, yx, ny = s.net[x], s.young[x], 0
        for y in n.act:
            if y == excl:
                continue
            if s.net[y] == nx:
                return False
            ny += s.young[y]
        return not (yx and ny >= 2)

    def is_cutme(s, w, x, acc):   # 5a.8: x cut acc off itself (the links); is_cut is the others' rule (the counting)
        ct = s.cutme.get((w, x, acc))
        return ct is not None and s.now - ct < REFUTE_WINDOW_S

    def ping_in(s, n, k):   # 5a.8: the PINGs a key sent us, a count a minute, the last hour (mt-swarm.h's pings_)
        mn = int(s.now // 60)
        q = n.pin.get(k)
        if q is None:
            q = n.pin[k] = []
        if q and q[-1][0] == mn:
            q[-1][1] += 1
        else:
            q.append([mn, 1])
            while q and q[0][0] <= mn - 60:
                q.pop(0)

    def pings_in(s, n, k):
        mn = int(s.now // 60)
        return sum(c for m_, c in n.pin.get(k, ()) if m_ > mn - 60)

    def is_cut(s, w, x, acc):
        ct = s.cut.get((w, x, acc))
        return ct is not None and s.now - ct < REFUTE_WINDOW_S

    def voided(s, n, x, acc):
        """The others' rule at node n: acc's accusations about x neither counted nor forwarded. `two` (5a) and `own` (round
        363's stand-in) are global (every node counts the same signed ALIVEs; X's cut known at once); `flag` (5a.16, round
        369) only where n took X's refuting ALIVE that flags acc, until its own time + 1 hour."""
        if s.flag:
            return n.vo.get((x, acc), NONE) > s.now
        return s.is_cut(n.w, x, acc)

    def take_flag(s, n, x, acc, tev):   # 5a.16 (1): X's flagged ALIVE taken at n (its signature checked: the model forges none)
        until = min(tev, s.now) + REFUTE_WINDOW_S   # (an hour from X's own time, never more than an hour from now)
        if until > s.now and until > n.vo.get((x, acc), NONE):
            n.vo[(x, acc)] = until
            s.cnt['flags_taken'] += 1

    def link(s, w, a, b, initial=False):
        na, nb = s.nodes[w][a], s.nodes[w][b]
        if b in na.act or a == b:
            return
        t = s.now
        for n, y in ((na, b), (nb, a)):
            n.act.append(y)
            if y in n.pas:
                n.pas.remove(y)
            n.rr.insert(s.rng.randint(n.ri, len(n.rr)), y)   # SWIM: a new member at a random place of the round
            n.tk[y] = t                                       # the ticket each gives the other (NEIGHBOR_REPLY, TICKET)
            n.empty_since = None
            if s.plum:
                n.eager.add(y)
                n.lazy.discard(y)
        na.tkd[b], nb.tkd[a] = len(nb.act), len(na.act)   # G.5 (b): the ticket says its giver's degree
        if initial:
            k = (a, b) if a < b else (b, a)
            s.sess[k] = [s.epoch[k[0]], s.epoch[k[1]], 0.0, 0.0, 2]
            return
        s.stand(a, b, 2)
        s.acct(b, a, TICKET_B, K_TICKET)
        s.renew(na, b)
        s.renew(nb, a)
        s.link_alive(na, b)
        s.link_alive(nb, a)
        s.sync(w, a, b)

    def link_alive(s, n, y):   # mt-swarm.h's add_active (5a.15 (2a)'s table: "a new neighbour's ALIVE comes with a renewal
        # of every ticket"): our ALIVE to the new neighbour, and what we hold against it (it refutes at once). Round 363: without
        # it a member that restarted and learned a neighbour by its card only held it at incarnation 0, and its accusation
        # of that neighbour counted nowhere (SS1 seed 1's slow crashes)
        if not s.online[n.d]:
            return
        d = n.d
        ev = (ALIVE, d, n.myinc, -1, s.now, 0.0, len(n.act))
        n.seen[ev[:4]] = s.now
        evs = [ev]
        if n.st[y] in (SUSPECT, DEAD) and y in n.rec:
            evs.append(n.rec[y])
        s.send(d, y, EVENTS_B + sum(EV_B[e[0]] for e in evs), K_EVENTS, s.on_events, (n.w, tuple(evs)))

    def renew(s, n, but):   # G.5 (b): a TICKET to each other active neighbour at every change of the view (its degree)
        if not s.online[n.d]:
            return
        for y in n.act:
            if y != but:
                s.send(n.d, y, TICKET_B, K_TICKET, s.on_ticket, (n.w, s.now, len(n.act)))

    def unlink1(s, n, x, notify, promote=True):
        if x in n.act:
            n.act.remove(x)
        if x in n.rr:
            i = n.rr.index(x)
            n.rr.pop(i)
            if i < n.ri:
                n.ri -= 1
        n.eager.discard(x)
        n.lazy.discard(x)
        n.tk.pop(x, None)
        n.tkd.pop(x, None)
        s.stand(n.d, x, -1)
        s.renew(n, -1)
        if not n.act and n.empty_since is None:
            n.empty_since = s.now
        if notify:
            s.send(n.d, x, DISC_B, K_DISC, s.on_disc, (n.w,))
        s.fill_on(n)
        if promote:
            s.promote(n)

    def on_disc(s, x, d, w):
        nx = s.nodes[w][x]
        if d in nx.act:
            s.unlink1(nx, d, False)

    def add_passive(s, n, x):
        if x == n.d or x in n.act or x in n.pas or n.st[x] in (DEAD, LEFT) or n.seq[x] <= NONE:
            return   # a passive entry is kept only with a card (03.6)
        nt = s.net[x]
        if sum(1 for y in n.pas if s.net[y] == nt) >= 4:
            return   # at most 4 a network
        n.pas.append(x)
        if len(n.pas) > s.PAS:
            n.pas.pop(s.rng.randrange(len(n.pas) - 1))

    def promote(s, n):
        """Fill the active view from the passive one: NEIGHBOR, priority high when the view is empty."""
        d = n.d
        if len(n.act) >= s.FAN or not s.online[d] or (n.nbp is not None and s.now < n.nbp):
            return
        if s.hostile[d]:   # a colluder asks a random honest member every 2 s at most; high priority only with an
            # empty view (the plan's attacker), or always with --hostile-high (a liar about priority: it evicts)
            x = s.rng.randrange(s.M)
            if s.hostile[x] or not s.online[x] or x in n.act:
                n.nbp = s.now + 2.0
                return
            n.nbp = s.now + 2.0
            s.send(d, x, NB_B, K_NB, s.on_neighbor, (n.w, 1 if (s.A.hostile_high or not n.act) else 0))
            return
        c = [x for x in n.pas if x not in n.act and n.st[x] not in (DEAD, LEFT) and not s.is_cutme(n.w, d, x)
             and s.guard_ok(n, x) and s.now - n.nba.get(x, -1e9) > 10.0]   # (mt-swarm.h: none asked twice in 10 s)
        if not c:
            return
        x = s.rng.choice(c)
        n.nba[x] = s.now
        if len(n.nba) > 256:
            n.nba = {k: v for k, v in n.nba.items() if s.now - v <= 60.0}
        if not s.online[x]:   # the dial waits out the link's 20 s (round 363: the 2-s fill asks another meanwhile)
            n.nbp = s.now + DIAL_FAIL_S
            s.at(s.now + DIAL_FAIL_S, s.t_nbfail, (d, n.w, n.gen, x))
            return
        n.nbp = s.now + 2.0
        s.send(d, x, NB_B, K_NB, s.on_neighbor, (n.w, 1 if not n.act else 0),
               fail=(s.now + 2.0, s.t_nbfail, (d, n.w, n.gen, x)))

    def fill_on(s, n):   # 5a (decided 18 Nov, delegated): an active view below 5 fills itself, every 2 s a NEIGHBOR to one
        # passive key (the model's 17 Nov fill ran at its 10-s tick and waited out a dead dial's 20 s)
        if not n.fillp and s.online[n.d] and len(n.act) < s.FAN and not s.hostile[n.d]:
            n.fillp = True
            s.at(s.now + 2.0, s.t_fill, (n.d, n.w, n.gen))

    def t_fill(s, d, w, g):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d] or len(n.act) >= s.FAN:
            n.fillp = False
            return
        n.nbp = None
        s.promote(n)
        s.at(s.now + 2.0, s.t_fill, (d, w, g))

    def t_nbfail(s, d, w, g, x):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d]:
            return
        if x in n.pas:
            n.pas.remove(x)
        n.nbp = None
        s.promote(n)

    def on_neighbor(s, b, a, w, prio):
        n = s.nodes[w][b]
        acc = 0
        if a in n.act:
            acc = 1
        elif s.hostile[b]:
            acc = 1 if (len(n.act) < s.FAN or prio) else 0
            if acc and len(n.act) >= s.FAN:
                s.unlink1(n, s.rng.choice(n.act), True, promote=False)
        elif not s.is_cutme(w, b, a) and n.st[a] not in (DEAD, LEFT):
            if len(n.act) < s.FAN:
                acc = 1 if s.guard_ok(n, a) else 0
            elif prio:
                v = [y for y in n.act if s.guard_ok(n, a, y)]
                if v:
                    s.unlink1(n, s.rng.choice(v), True, promote=False)
                    acc = 1
        s.send(b, a, NBR_B, K_NBR, s.on_nreply, (w, acc))

    def on_nreply(s, a, b, w, acc):
        n, nb = s.nodes[w][a], s.nodes[w][b]
        n.nbp = None
        if acc and b not in n.act and s.online[b] and len(n.act) < s.FAN and len(nb.act) < s.FAN \
                and s.guard_ok(n, b) and s.guard_ok(nb, a):
            s.link(w, a, b)   # the link is made when the reply arrives, both views checked again (9a.2)
        elif len(n.act) < s.FAN and not acc:
            s.at(s.now + 1.0, s.t_promote, (a, w, n.gen))

    def t_promote(s, d, w, g):
        n = s.nodes[w][d]
        if n.gen == g and s.online[d]:
            s.promote(n)

    # ---------------------------------------------------------------- joining (03.5's entries, 03.6's JOIN)
    def announcers(s):
        """The DHT's peers for the swarm's points: reachable (open) members announce (M1); colluders 10x or 100x."""
        out = []
        for d in range(s.M):
            if s.online[d] and s.cls[d] == OPEN:
                out.append((d, s.A.announce_x if s.hostile[d] else 1.0))
        return out

    def join(s, n, cache):
        d = n.d
        hints = [x for x in cache if x != d]
        s.rng.shuffle(hints)
        on = [x for x in hints[:4] if s.online[x]]   # four hints dialled at once: the quickest class answers first
        if on:
            on.sort(key=lambda x: (s.pair_rank(d, x), x))
            s.send_join(n, on[0], 0.0)
        else:
            s.at(s.now + DIAL_FAIL_S, s.t_join_dht, (d, n.w, n.gen))

    def send_join(s, n, c, extra):
        s.send(n.d, c, JOIN_B, K_JOIN, s.on_join, (n.w, n.card, n.myinc), extra=extra,
               fail=(s.now + extra + 2.0 + 2.0 * s.T, s.t_join_dht, (n.d, n.w, n.gen)))

    def t_join_dht(s, d, w, g):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d] or n.act:
            return
        a = [(x, wt) for x, wt in s.announcers() if x != d]
        if not a:
            s.at(s.now + 30.0, s.t_join_dht, (d, w, g))
            return
        x = s.rng.choices([x for x, _ in a], [wt for _, wt in a])[0]
        s.dht_bytes(d)
        s.send_join(n, x, LOOKUP_S)

    def dht_bytes(s, d):   # one lookup's packets (by formula: 9a.5): ~60 get_peers of ~110 bytes out, ~420 in
        s.sent[d] += 60 * 110
        s.recv[d] += 60 * 420
        s.kb[K_DHT] += 60 * 530

    def on_join(s, c, x, w, seq, xinc):
        n = s.nodes[w][c]
        nx = s.nodes[w][x]
        s.published(w, x, seq)   # the card's first acceptance is its publication (D-01's clock starts)
        s.on_event(n, (ALIVE, x, xinc, -1, s.now, 0.0, len(nx.act)), x)   # the joiner's ALIVE, flooded by the contact
        s.accept_card(n, x, seq, x)
        if s.hostile[c]:   # a colluding contact keeps the joiner and forwards nothing
            if len(n.act) < s.FAN and x not in n.act and s.online[x] and len(nx.act) < s.FAN and s.guard_ok(nx, c):
                s.link(w, c, x)
            return
        if x not in n.act and len(n.act) < s.FAN and s.guard_ok(n, x) and not s.is_cutme(w, c, x) and s.online[x] \
                and len(nx.act) < s.FAN and s.guard_ok(nx, c):   # (round 363: the joiner's own view checked too: with
            # 5a's 2-s fill a joiner may hold links before its JOIN is taken, and the model linked past its guard: SIM-I12)
            s.link(w, c, x)   # a JOIN never evicts (M2)
        for y in list(n.act):
            if y != x:
                s.send(c, y, JOIN_B, K_FJOIN, s.on_fjoin, (w, x, seq, ARWL))

    def on_fjoin(s, m, frm, w, x, seq, ttl):
        n = s.nodes[w][m]
        if x == m or x in n.act or s.hostile[m]:
            return
        s.accept_card(n, x, seq, frm)
        if ttl <= 0 or len(n.act) <= 1:
            if len(n.act) < s.FAN and s.guard_ok(n, x) and not s.is_cutme(w, m, x) and s.online[x]:
                s.send(m, x, NB_B, K_NB, s.on_neighbor_fj, (w,))
            else:
                s.add_passive(n, x)
            return
        if ttl == PRWL:
            s.add_passive(n, x)
        c = [y for y in n.act if y != frm and y != x]
        if not c:
            s.add_passive(n, x)
            return
        s.send(m, s.rng.choice(c), JOIN_B, K_FJOIN, s.on_fjoin, (w, x, seq, ttl - 1))

    def on_neighbor_fj(s, x, m, w):   # the walk's end asks the joiner (low priority); the joiner's guard decides
        s.on_neighbor(x, m, w, 0)

    # ---------------------------------------------------------------- SWIM with Lifeguard (03.6)
    def t_probe(s, d, w, g):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d]:
            return
        s.at(s.now + s.T * (n.lhm + 1), s.t_probe, (d, w, g))
        if s.hostile[d]:
            s.hostile_accuse(n)
            return
        x = s.next_target(n)
        if x >= 0:
            s.ping(n, x)

    def next_target(s, n):   # SWIM's round-robin over a shuffled order (the worst detection bounded: 03.1's trap)
        if not n.act:
            return -1
        for _ in range(2):
            while n.ri < len(n.rr):
                x = n.rr[n.ri]
                n.ri += 1
                if x in n.act:
                    return x
            n.rr = n.act[:]
            s.rng.shuffle(n.rr)
            n.ri = 0
        return -1

    def ping(s, n, x, tries=1, pr=None):
        d, w = n.d, n.w
        evs = s.piggy(n, x)
        size = PING_B + sum(EV_B[e[0]] for e in evs)
        if s.tries > 1:   # 5a.4: the session's own trip + 200 ms (over a relay twice its trip + 200 ms), both x (LHM + 1);
            # the trip is the pair's true one (the link's measure: a slow member's 2 s is not in it)
            tmo = ((2.0 if s.relayed(d, x) else 1.0) * 2.0 * s.owd(d, x) + s.ptmo) * (n.lhm + 1)
        else:   # 03.6 as first written (--probe first)
            tmo = s.ptmo * (n.lhm + 1)
            if s.relayed(d, x):
                tmo = 4.0 * s.owd(d, x) + s.ptmo   # over a relayed session: 2 x its trip + 200 ms
        t0 = s.now
        if s.anscap > 0:   # 5a.17 (round 372): one record a probe, so that an ACK to any of its PINGs answers it
            s.ping17(n, x, tries, pr, evs, size, tmo)
            return
        dl = t0 + tmo
        s.cnt['probes'] += 1
        flag = [False]
        fa = (d, w, n.gen, x, tries)
        ta = s.send(d, x, size, K_PING, s.on_ping, (w, evs, dl, n.gen, flag, tries), fail=(dl, s.t_ptmo, fa))
        if ta is not None and ta + (1.0 - JITTER) * s.owd(x, d) > dl:
            flag[0] = True   # its ACK cannot come in time: the timer runs from here
            s.at(dl, s.t_ptmo, fa)

    def ping17(s, n, x, tries, pr, evs, size, tmo):
        """5a.17 (round 372): a PING of a probe whose PINGs share one record pr = [state (0 open, 1 answered, 2 failed), X's own
        timeout at LHM 0]; its step (when the next PING goes, or the probe fails) is its own timeout, but the last PING's is
        max(its own timeout, A(X) + 200 ms), and (--ping-gap) PING k + 1 (k >= 2) goes G of PING k's timeout after it."""
        d, w = n.d, n.w
        t0 = s.now
        if pr is None:
            base = (2.0 if s.relayed(d, x) else 1.0) * 2.0 * s.owd(d, x) + s.ptmo   # X's own timeout at LHM 0 (5a.4)
            pr = [0, base]
        step = tmo
        if 2 <= tries < s.tries:
            step = s.gap * tmo
        elif tries >= s.tries:
            a = n.ans.get(x)
            if a is not None and a + s.ptmo > step:
                step = a + s.ptmo   # 5a.17 (3): the last PING waits for X's own answer time (not x (LHM + 1): measured here)
        dl = t0 + step
        s.cnt['probes'] += 1
        flag = [False]
        pa = (pr, t0, t0 + tmo, x in n.act)   # (the record, the PING's sending, its own timeout's end, it may teach: 5a.17 (2))
        fa = (d, w, n.gen, x, tries, pr)
        ta = s.send(d, x, size, K_PING, s.on_ping, (w, evs, dl, n.gen, flag, tries, pa), fail=(dl, s.t_ptmo, fa))
        if ta is not None and ta + (1.0 - JITTER) * s.owd(x, d) > dl:
            flag[0] = True   # its ACK cannot come before its step: the timer runs from here
            s.at(dl, s.t_ptmo, fa)

    def learn(s, n, x, a, base):
        """5a.17 (2): X's own answer of a s to our PING; base: X's own timeout at LHM 0."""
        A_ = n.ans.get(x)
        if A_ is None:
            if a > base:
                n.ans[x] = a
                s.cnt['ans_taught'] += 1
            return
        if a > A_:
            n.ans[x] = a
            s.cnt['ans_taught'] += 1
            return
        A_ = max(a, A_ / 2.0)
        if A_ <= base:
            del n.ans[x]
            s.cnt['ans_forgot'] += 1
        else:
            n.ans[x] = A_

    def on_ping(s, x, d, w, evs, dl, gd, flag, tries=1, pa=None):
        nx = s.nodes[w][x]
        s.ping_in(nx, d)   # 5a.8
        for e in evs:
            s.on_event(nx, e, d)
        ev2 = s.piggy(nx, -1)
        fa = (d, w, gd, x, tries) if pa is None else (d, w, gd, x, tries, pa[0])
        fail = None if flag[0] else (dl, s.t_ptmo, fa)
        ta = s.send(x, d, PING_B + sum(EV_B[e[0]] for e in ev2), K_ACK, s.on_ack,
                    (w, ev2, dl, gd) if pa is None else (w, ev2, dl, gd, pa), fail=fail)
        if ta is not None and ta > dl and not flag[0]:
            s.at(dl, s.t_ptmo, fa)

    def on_ack(s, d, x, w, evs, dl, gd, pa=None):
        n = s.nodes[w][d]
        for e in evs:
            s.on_event(n, e, x)
        if pa is None:
            if n.gen == gd and s.now <= dl and n.lhm > 0:
                n.lhm -= 1   # Lifeguard: -1 at each successful probe
            return
        if n.gen != gd:
            return
        pr, t0, odl, teach = pa
        if pr[0] == 0:   # 5a.17 (3): an ACK to any PING of the open probe answers it
            pr[0] = 1
            if s.now > odl:
                s.cnt['ans_late_probe'] += 1
            if n.lhm > 0:
                n.lhm -= 1   # Lifeguard: -1 at each successful probe
        a = s.now - t0
        if teach and a <= s.anscap:   # 5a.17 (1), (2): X's own answer, at most the cap after its PING
            s.learn(n, x, a, pr[1])

    def t_ptmo(s, d, w, gd, x, tries=1, pr=None):
        n = s.nodes[w][d]
        if n.gen != gd or not s.online[d]:
            return
        if pr is not None and pr[0] != 0:
            return   # 5a.17: answered already by an ACK to another of its PINGs
        if tries < s.tries and (x in n.act or x in n.tk):   # 5a.4: a lost datagram is no death: the PING again at once
            s.cnt['second_pings'] += 1
            s.ping(n, x, tries + 1, pr)
            return
        if pr is not None:
            pr[0] = 2
        s.cnt['probe_fail'] += 1
        n.failed[x] = s.now
        s.accuse(n, x)

    def accuse(s, n, x, kind=SUSPECT):
        """Sign an accusation of x: only with a valid ticket of x, at most one a subject per 10 s (03.6)."""
        tk = n.tk.get(x)
        if tk is None or s.now - tk > TICKET_VALID_S or n.st[x] in (DEAD, LEFT):
            return
        last = n.acc_t.get(x)
        if last is not None and s.now - last < ACCUSE_GAP_S:
            return
        n.acc_t[x] = s.now
        if s.online[x] and not s.hostile[x] and s.now >= s.t_meas:
            s.cnt['false_suspect'] += 1
        s.on_event(n, (kind, x, n.inc[x], n.d, s.now, tk, n.tkd.get(x, 0)), -1)   # (G.5 (b): the ticket's degree inside)

    def hostile_accuse(s, n):   # colluders accuse every honest neighbour at once, as often as the limits let them
        for x in list(n.act):
            if not s.hostile[x] and not s.voided(n, x, n.d):
                s.accuse(n, x, DEAD if s.A.hostile_dead else SUSPECT)
        if len(n.act) < s.FAN:
            s.promote(n)

    def piggy(s, n, about):
        """Events riding a PING or an ACK: at most 6 (03.6) AND at most what fits one 1,200-byte datagram (6 SUSPECTs
        of 213 bytes would make 1,292: 9a.5 names the change)."""
        out = []
        room = DGRAM_MAX - PING_B
        if about >= 0:
            sp = n.susp.get(about)
            if sp is not None:
                out.append(sp[4])   # the buddy rule: the SUSPECT about the target rides the PING
                room -= EV_B[sp[4][0]]
        if n.pig:
            for it in reversed(n.pig):   # the newest first
                if len(out) >= PIG_MAX:
                    break
                b = EV_B[it[0][0]]
                if b <= room and it[0] not in out:
                    out.append(it[0])
                    room -= b
                    it[1] -= 1
            n.pig = [it for it in n.pig if it[1] > 0]
        return tuple(out)

    def flood(s, n, ev, frm):
        d = n.d
        if s.hostile[d] and ev[1] != d and (ev[0] in (ALIVE, LEAVE) or s.hostile[ev[1]]):
            return   # colluders pass on only accusations of honest members (and their own events)
        size = EVENTS_B + EV_B[ev[0]]
        key = ev[:4]
        nw = s.nodes[n.w]
        for y in n.act:
            if y == frm:
                continue
            if key in nw[y].seen and s.online[y]:
                # a copy to a node that already holds the event can only be a duplicate when it lands: its bytes
                # are counted and no event is scheduled (exact for the model; it saves the duplicate's delivery)
                if s.session(d, y) is not None:
                    s.sent[d] += size + OVH
                    s.kb[K_EVENTS] += size + OVH
                    if not (s.loss > 0 and s.rng.random() < s.loss):
                        s.recv[y] += size + OVH
                continue
            s.send(d, y, size, K_EVENTS, s.on_events, (n.w, (ev,)))
        n.pig.append([ev, s.pign])
        if len(n.pig) > PIG_KEEP:   # mt-swarm.h: 64 at most, the oldest out (round 363: unbounded before, SS2's memory)
            del n.pig[0]

    def on_events(s, m, frm, w, evs):
        n = s.nodes[w][m]
        for e in evs:
            s.on_event(n, e, frm)

    def on_event(s, n, ev, frm):
        if not s.online[n.d]:
            s.chk['SIM-C3 handled while offline'] += 1
            return
        kind, x, inc, acc, tev, tk, dg = ev
        d = n.d
        if kind != ALIVE and x != d and 0 < n.st[x] < 3 and n.seq[x] > tev and n.seq[x] > s.now - TTL_S:
            s.cnt['old_life'] += 1   # 5a.14 (1), DIR-I63: made before the subject's card held (not kept apart): about an
            return                   # earlier life; neither applied, counted nor forwarded, and not marked seen
        k = ev[:4]
        sn = n.seen.get(k)
        if sn is not None:
            if s.again > 0 and frm >= 0 and kind != ALIVE and x != d and s.now - sn >= s.again:
                s.beaten_again(n, frm, ev)   # 5a.15 (2b) (v9.6d; --again-s): a record seen again_s or more before, sent again
            return
        n.seen[k] = s.now
        if kind == ALIVE:
            if s.flag and tk and acc >= 0 and x != d:   # 5a.16 (round 369): a refuting ALIVE that flags its accuser (slot 5:
                s.take_flag(n, x, acc, tev)              # 1.0), taken before the state's checks (X's word, whatever is held)
            if s.apply_alive(n, ev):
                s.flood(n, ev, frm)
            return
        st, ci = n.st[x], n.inc[x]
        if kind == LEAVE:
            if x == d:
                return
            if st != UNKNOWN and inc < ci:
                s.beaten(n, frm, x, inc, tev)   # 5a.15 (2), (2a): a LEAVE's mark is its own time
                return
            if s.apply_gone(n, x, inc, ev, LEFT):
                s.flood(n, ev, frm)
            return
        if tk < 0 or tev - tk > TICKET_VALID_S:   # a SUSPECT or DEAD counts only with a valid ticket (DIR-I32)
            s.cnt['accusation_bad_ticket'] += 1
            return
        if s.voided(n, x, acc):
            return
        if x == d:
            if inc >= n.myinc:
                s.refute(n, acc, frm)
            else:
                s.refute(n, acc, frm, raise_inc=False)   # 5a.4: an older incarnation's accusation: our current ALIVE
            return
        if st == LEFT or (st != UNKNOWN and inc < ci):
            if st != LEFT:
                s.beaten(n, frm, x, inc, tk)   # 5a.15 (2), (2a): an accusation's mark is its ticket's time
            return
        if kind == DEAD and s.dead_first:   # --dead-rule first (03.6's first text): a DEAD from one ticket holder is DEAD
            if s.apply_gone(n, x, inc, ev, DEAD):
                s.flood(n, ev, frm)
            return
        if not s.apply_suspect(n, ev):   # G.5 (c): a DEAD counts as its signer's accusation, DEAD by this node's own rule
            return
        if s.dead_first or (s.hostile[d] and acc == d) or s.budget(n, acc, kind):
            s.flood(n, ev, frm)   # (a colluder floods its own accusations whatever the budget: the receivers' budgets hold)
        else:
            s.cnt['budget_held'] += 1
        tkx = n.tk.get(x)
        if acc != d and tkx is not None and s.now - tkx <= TICKET_VALID_S and n.st[x] == SUSPECT:
            sp = n.susp.get(x)
            if s.hostile[d]:
                if not s.hostile[x]:
                    s.accuse(n, x)            # colluders confirm at once
            elif sp is not None and d not in sp[2] and not sp[5]:
                sp[5] = True
                s.ping(n, x)                  # the buddy probe, the SUSPECT inside

    def budget(s, n, acc, kind):   # G.5 (c): from one accuser at most 2 SUSPECTs in 10 s and 1 DEAD a minute forwarded
        dead = kind == DEAD
        q = n.fw.get((acc, dead))
        if q is None:
            q = n.fw[(acc, dead)] = []
        wdw, cap = (60.0, ACC_DEAD_60S) if dead else (10.0, ACC_SUSP_10S)
        while q and s.now - q[0] > wdw:
            q.pop(0)
        if len(q) >= cap:
            return False
        q.append(s.now)
        return True

    def beaten(s, n, frm, x, inc, mark, again=False):
        """5a.15 (2), (2a), DIR-I64: a record of a lower incarnation than the subject's ALIVE held, from another node, is
        answered to its sender with that ALIVE when it was signed after the record's mark, once a (sender, key) a minute.
        A head answers nothing (the model's heads hold no member table) and a mute answers nothing."""
        if frm < 0 or s.hostile[n.d]:
            return False
        a = n.alv.get(x)
        if a is None or a[2] <= inc:
            return False
        if a[4] <= mark:   # (2a): the ALIVE held is not newer than the record's mark: no answer
            if not again:
                s.cnt['unbeaten'] += 1
            return False
        bk = (frm, x)
        t0 = n.beat.get(bk)
        if t0 is not None and s.now - t0 < BEAT_S:
            return False
        if len(n.beat) > 4096:
            n.beat = {k: v for k, v in n.beat.items() if s.now - v < BEAT_S}
        n.beat[bk] = s.now
        s.cnt['beaten'] += 1
        if again:
            s.cnt['beaten_seen'] += 1
        s.send(n.d, frm, EVENTS_B + EV_B[ALIVE], K_EVENTS, s.on_events, (n.w, (a,)))
        return True

    def beaten_again(s, n, frm, ev):   # 5a.15 (2b): a first sighting's checks, then (2) and (2a); nothing else is done
        kind, x, inc, acc, tev, tk, dg = ev
        st, ci = n.st[x], n.inc[x]
        if st == UNKNOWN or inc >= ci or x not in n.alv:
            return
        if kind == LEAVE:
            s.beaten(n, frm, x, inc, tev, True)
            return
        if st == LEFT or s.voided(n, x, acc) or tk < 0 or tev - tk > TICKET_VALID_S:
            return
        s.beaten(n, frm, x, inc, tk, True)

    def apply_alive(s, n, ev):
        x, inc = ev[1], ev[2]
        st, ci = n.st[x], n.inc[x]
        if inc < ci:
            return False
        if not (st in (DEAD, LEFT) and inc <= ci):   # 5a.15 (1): the latest ALIVE the key signed (mt-swarm.h's alive_ev)
            a = n.alv.get(x)
            if a is None or (inc, ev[4]) > (a[2], a[4]):
                n.alv[x] = ev
        if inc == ci and st != UNKNOWN:
            if st == ALIVE:
                n.deg[x] = min(255, ev[6])
            return False   # a late ALIVE of a DEAD incarnation is refused; only a higher one beats a SUSPECT
        n.st[x], n.inc[x], n.deg[x] = ALIVE, inc, min(255, ev[6])
        n.susp.pop(x, None)
        n.rec.pop(x, None)
        n.rect.pop(x, None)
        back = n.gone_t.pop(x, None) is not None
        if ev[3] >= 0:
            ft = n.failed.pop(x, None)
            if ft is not None and s.now - ft < 60.0:
                n.lhm = min(LHM_MAX, n.lhm + 1)   # Lifeguard: my probe failed and its target was alive
        if n.obs and (back or st == UNKNOWN):
            s.top_touch(n, x, False)
        return True

    def apply_suspect(s, n, ev):
        x, inc, acc = ev[1], ev[2], ev[3]
        st, ci = n.st[x], n.inc[x]
        if inc < ci or st == LEFT or (st == DEAD and (s.dead_first or inc < ci)):
            return False
        if st == DEAD:   # G.5 (c), as mt-swarm.h: an accusation of the incarnation held DEAD is counted (the record, 5a.6)
            n.rec[x] = ev   # and forwarded by the budget; DEAD stays
            if ev[4] > n.rect.get(x, NONE):
                n.rect[x] = ev[4]
            return True
        sp = n.susp.get(x)
        if sp is None or sp[0] < inc:
            sp = [inc, s.now, {}, 0, ev, False, [NONE, 0]]   # inc, since, accusers -> last time, timer's gen, the event,
            n.susp[x] = sp                                     # buddy, the freshest accusing ticket (time, degree: G.5 (b))
            n.st[x], n.inc[x] = SUSPECT, inc
        last = sp[2].get(acc)
        if last is not None and s.now - last < ACCUSE_GAP_S:
            return False
        sp[2][acc] = s.now
        sp[4] = ev
        if ev[5] >= sp[6][0]:
            sp[6] = [ev[5], ev[6]]
        n.rec[x] = ev   # 5a.6: the last accusation counted is the record; its time the newest accusation's own
        if ev[4] > n.rect.get(x, NONE):
            n.rect[x] = ev[4]
        if last is None:
            s.check_dead(n, x)
        return True

    def check_dead(s, n, x):
        sp = n.susp[x]
        C = len(sp[2]) - 1
        if s.A.degree == 'ticket':   # G.5 (b): the freshest accusing ticket's degree
            dg = sp[6][1]
        else:
            dg = len(s.nodes[n.w][x].act) if s.A.degree == 'oracle' else n.deg[x]
        if dg >= 3 and C >= dg - 1:
            if s.floor > 0 and s.now < sp[1] + s.floor:   # 5a.16 (4) (round 369): never sooner than the floor after this node
                s.cnt['floor_held'] += 1                   # took it SUSPECT (a member 2 s slow refutes inside it); its timer
                sp[3] += 1                                 # is the floor's end
                s.at(sp[1] + s.floor, s.t_susp, (n.d, n.w, n.gen, x, sp[0], sp[3]))
                return
            s.declare_dead(n, x, sp[0])   # every other ticket holder confirmed (C3 3)
            return
        K = max(1, min(3, dg - 1))
        tmo = max(s.tmin, s.tmax - (s.tmax - s.tmin) * math.log(C + 1) / math.log(K + 1))
        sp[3] += 1
        s.at(sp[1] + tmo, s.t_susp, (n.d, n.w, n.gen, x, sp[0], sp[3]))

    def t_susp(s, d, w, g, x, inc, gg):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d]:
            return
        sp = n.susp.get(x)
        if sp is not None and sp[0] == inc and sp[3] == gg:
            s.declare_dead(n, x, inc)

    def declare_dead(s, n, x, inc):
        """DEAD by this node's own rule; a ticket holder signs and floods it."""
        if n.st[x] in (DEAD, LEFT):
            return
        sp = n.susp.pop(x, None)
        n.st[x], n.inc[x] = DEAD, inc
        ev = None
        tk = n.tk.get(x)
        if tk is not None and s.now - tk <= TICKET_VALID_S:
            ev = (DEAD, x, inc, n.d, s.now, tk, n.tkd.get(x, 0))
            n.seen[ev[:4]] = s.now
            n.rec[x] = ev   # 5a.6: our own DEAD is the record
            n.rect[x] = s.now
            s.count_false_dead(n.w, x, inc)
            s.flood(n, ev, -1)
        if ev is None:
            ev = (DEAD, x, inc, sp[4][3] if sp else -1, s.now, sp[4][5] if sp else 0.0, 0)
        s.key_gone(n, x, ev)

    def count_false_dead(s, w, x, inc):
        if s.online[x] and not s.hostile[x] and s.now >= s.t_meas and (w, x, inc) not in s.fdead_seen:
            s.fdead_seen.add((w, x, inc))
            s.cnt['false_dead'] += 1

    def apply_gone(s, n, x, inc, ev, newst):
        st, ci = n.st[x], n.inc[x]
        if inc < ci or (st in (DEAD, LEFT) and inc <= ci):
            return False
        n.susp.pop(x, None)
        n.st[x], n.inc[x] = newst, inc
        n.rec[x] = ev   # 5a.6: the LEAVE (its own word) is the record, its time the LEAVE's own
        n.rect[x] = ev[4]
        if newst == DEAD and ev[3] >= 0:
            s.count_false_dead(n.w, x, inc)
        s.key_gone(n, x, ev)
        return True

    def key_gone(s, n, x, ev):
        n.gone_t[x] = s.now
        if n.ans:
            n.ans.pop(x, None)   # 5a.17 (5): a key DEAD or LEFT here: its answer time forgotten (a new life learns afresh)
        if s.hostile[n.d]:
            return   # a colluder keeps its links and tickets whatever it says of them
        if x in n.act:
            s.unlink1(n, x, True)
        if x in n.pas:
            n.pas.remove(x)
        n.tk.pop(x, None)
        n.tkd.pop(x, None)
        n.want.pop(x, None)
        n.acc_t.pop(x, None)
        if n.obs:
            hs = n.topidx.get(x)
            if hs:
                for h in list(hs):
                    s.send(n.d, h, UPDATE_B + EV_B[ev[0]], K_UPDATE, s.on_update, (n.w, ev))
            s.top_touch(n, x, False)

    def refute(s, n, acc, frm=-1, raise_inc=True):
        d = n.d
        cut_now = flagged = False
        lst = None
        if acc >= 0:   # 5a.8's count first (nothing sent: the same sends in the same order as before round 369)
            lst = s.refuted.setdefault((n.w, d, acc), [])
            lst.append(s.now)
            lst[:] = [t for t in lst if s.now - t < REFUTE_WINDOW_S]
            cut_now = (len(lst) >= 2 if s.A.cut_rule == 'first' else
                       len(lst) >= CUT_MIN and len(lst) > CUT_SHARE * s.pings_in(n, acc))
            flagged = s.flag and (cut_now or s.is_cutme(n.w, d, acc))   # 5a.16 (1): every refuting ALIVE naming one X cut off
        if raise_inc:
            n.myinc += 1
            if s.now >= s.t_meas:
                s.cnt['refutes'] += 1
        else:   # 5a.4: an accusation of an older incarnation: the current ALIVE, no new raise
            s.cnt['realive'] += 1
            if cut_now and s.flag:   # 5a.16 (1): the ALIVE that says the cut is of a new incarnation (past every seen set)
                n.myinc += 1
                s.cnt['cut_raise'] += 1
        n.inc[d], n.st[d] = n.myinc, ALIVE
        ev = (ALIVE, d, n.myinc, acc, s.now, 1.0 if flagged else 0.0, len(n.act))
        n.seen[ev[:4]] = s.now
        n.lhm = min(LHM_MAX, n.lhm + 1)   # Lifeguard: +1 at a refuted suspicion of itself
        s.flood(n, ev, -1)
        if frm >= 0 and frm not in n.act:   # decision 115 (5): also sent back to the node that delivered the accusation
            s.send(d, frm, EVENTS_B + EV_B[ALIVE], K_EVENTS, s.on_events, (n.w, (ev,)))
        if acc >= 0:
            if len(lst) >= 2 and s.A.others_rule == 'two':   # the others' rule (5a, unchanged by 5a.8): an accuser named in
                s.cut[(n.w, d, acc)] = s.now   # two of X's refutations in an hour counts nothing about X for an hour
            if cut_now:
                s.cutme[(n.w, d, acc)] = s.now   # X's own cut: 5a.8 (refuted 8 times or more and over 3% of the PINGs it
                if acc in n.act:                 # sent X in the hour; 17 Nov's: twice in an hour, every link cut under loss)
                    s.unlink1(n, acc, True)
                n.tk.pop(acc, None)
                if s.A.others_rule == 'own':   # round 363's draft (not the spec): the others follow X's own cut, which X
                    s.cut[(n.w, d, acc)] = s.now   # would say in its refuting ALIVE (a flag: a wire change)

    # ---------------------------------------------------------------- shuffles, tickets, self-check, anti-entropy
    def t_tick(s, d, w, g):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d]:
            return
        s.at(s.now + TICK_S, s.t_tick, (d, w, g))
        n.tickn += 1
        s.shuffle(n)
        if len(n.act) < s.FAN:
            s.promote(n)
            s.fill_on(n)
        for h, ob in n.obs.items():   # TOP heartbeats: n = 0 and the hash (here: the list itself, compared)
            for sl in ob.salts:
                s.send(d, h, TOP_B, K_TOP, s.on_hb, (w, sl, ob.lst[sl]))
        if n.tickn % 6 == d % 6:
            for y in n.act:
                s.send(d, y, TICKET_B, K_TICKET, s.on_ticket, (w, s.now, len(n.act)))
            if not s.hostile[d]:
                s.selfq_tick(n)
                if n.act:
                    s.sync(w, d, s.rng.choice(n.act))

    def on_ticket(s, y, d, w, t, deg=0):
        n = s.nodes[w][y]
        if d in n.act:
            n.tk[d] = t
            n.tkd[d] = deg

    def store_pick(s, n, k):   # k keys of its own store by BLAKE2b(its key | the hour) (from 64 drawn: 9a.5)
        tg = mix64(s.key[n.d] ^ (s.hour() * 0x9E3779B97F4A7C15)) & M63
        c = [x for x in (s.rng.randrange(s.M) for _ in range(64)) if 0 < n.st[x] < 3 and x != n.d and x not in n.act]
        return heapq.nsmallest(k, set(c), key=lambda x: s.key[x] ^ tg)

    def shuffle(s, n):
        if not n.act:
            return
        d = n.d
        y = s.rng.choice(n.act)
        if s.hostile[d]:
            keys = s.rng.sample(s.hlist, min(7, len(s.hlist)))
        else:
            ka = [x for x in n.act if x != y]
            s.rng.shuffle(ka)
            hk = s.store_pick(n, 2)
            pp = [x for x in n.pas if x not in hk]
            s.rng.shuffle(pp)
            keys = ka[:3] + hk + pp[:2]
        s.send(d, y, SHUF_B + 32 * len(keys), K_SHUF, s.on_shuffle, (n.w, d, PRWL, tuple(keys)))

    def on_shuffle(s, m, frm, w, origin, ttl, keys):
        n = s.nodes[w][m]
        ttl -= 1
        if ttl > 0 and len(n.act) > 1:
            c = [y for y in n.act if y != frm and y != origin]
            if c:
                s.send(m, s.rng.choice(c), SHUF_B + 32 * len(keys), K_SHUF, s.on_shuffle, (w, origin, ttl, keys))
                return
        if origin != m:
            if s.hostile[m]:
                rk = s.rng.sample(s.hlist, min(len(keys), len(s.hlist)))
            else:
                rk = s.rng.sample(n.pas, min(len(keys), len(n.pas)))
            s.send(m, origin, SHUFR_B + 32 * len(rk), K_SHUFR, s.on_sreply, (w, tuple(rk)))
        if not s.hostile[m]:
            for k in keys:
                s.add_passive(n, k)

    def on_sreply(s, o, m, w, keys):
        n = s.nodes[w][o]
        if not s.hostile[o]:
            for k in keys:
                s.add_passive(n, k)

    def selfq_tick(s, n):   # every 60 s: "what do you hold of me", to a store member outside the active view
        d = n.d
        tg = mix64(s.key[d] ^ (int(s.now // 60) * 0xC2B2AE3D27D4EB4F)) & M63
        c = [x for x in (s.rng.randrange(s.M) for _ in range(64)) if 0 < n.st[x] < 3 and x != d and x not in n.act]
        if c:
            m = min(c, key=lambda x: s.key[x] ^ tg)
            s.send(d, m, SELFQ_B, K_SELFQ, s.on_selfq, (n.w,))

    def on_selfq(s, m, x, w):
        nm = s.nodes[w][m]
        st = ALIVE if s.hostile[m] else nm.st[x]   # a colluder says "alive" whatever it holds
        s.send(m, x, SELFA_B, K_SELFA, s.on_selfa, (w, st, nm.inc[x]))

    def on_selfa(s, x, m, w, st, inc=0):
        n = s.nodes[w][x]
        if st in (SUSPECT, DEAD, LEFT):
            if inc >= n.myinc or s.tries < 2:   # 5a.4: a raise only when told of its own incarnation or a later one
                n.myinc += 1
            else:
                s.cnt['realive'] += 1   # else its current ALIVE
            n.inc[x], n.st[x] = n.myinc, ALIVE
            ev = (ALIVE, x, n.myinc, -1, s.now, 0.0, len(n.act))
            n.seen[ev[:4]] = s.now
            if s.now >= s.t_meas:
                s.cnt['self_heals'] += 1
            s.send(x, m, EVENTS_B + EV_B[ALIVE], K_EVENTS, s.on_events, (w, (ev,)))   # that member floods it

    def fresh(s, n):
        tf = s.now - TTL_S
        st = n.st
        return {i: q for i, q in enumerate(n.seq) if q > tf and 0 < st[i] < 3}

    def sync(s, w, a, b):
        """Anti-entropy (03.7): SYNC_HASH both ways; when they differ, both digests, and each GRAFTs what it lacks."""
        if not (s.online[a] and s.online[b]):
            return
        na, nb = s.nodes[w][a], s.nodes[w][b]
        s.acct(a, b, SYNCH_B, K_SYNCH)
        s.acct(b, a, SYNCH_B, K_SYNCH)
        fa, fb = s.fresh(na), s.fresh(nb)
        if fa == fb:
            return
        for x, y, f in ((a, b, fa), (b, a, fb)):
            fr = (len(f) + SYNC_N - 1) // SYNC_N
            if fr:
                s.acct(x, y, fr * SYNC_B + 40 * len(f), K_SYNC, fr)
        rtt = 2.0 * s.owd(a, b)
        for x, nx, fy, y in ((a, na, fb, b), (b, nb, fa, a)):
            if s.hostile[y]:
                continue   # a mute neighbour answers no GRAFT
            sq = nx.seq
            lack = tuple((k, q) for k, q in fy.items() if q > sq[k])
            if lack:
                s.acct(x, y, GRAFT_B * len(lack), K_GRAFT, len(lack))
                s.acct(y, x, GOSSIP_B * len(lack), K_GOSSIP, len(lack))
                s.at(s.now + 2.0 * rtt, s.t_bulk, (w, x, y, s.epoch[x], lack))
        if s.A.sync_records > 0:
            for x, nx, fy, y in ((a, na, fb, b), (b, nb, fa, a)):
                if not s.hostile[x]:   # a mute node sends none
                    s.send_records(nx, y, fy, rtt)

    def send_records(s, nx, y, fy, rtt):
        """5a.6 (d2): with its digest a node sends the records of the keys it holds DEAD or LEFT, the newest first, 16 at
        most, and the records of the keys the other's digest lists that it holds so, 16 at most; never one of the
        receiver itself; EVENTS frames of 4, one trip after the digests."""
        lim, st = s.A.sync_records, nx.st
        held = [k for k in nx.rec if st[k] in (DEAD, LEFT) and k != y]
        if not held:
            return
        held.sort(key=lambda k: -nx.gone_t.get(k, 0.0))
        out = held[:lim]
        got = set(out)
        out += [k for k in held if k in fy and k not in got][:lim]
        evs = [nx.rec[k] for k in out]
        s.cnt['records_sent'] += len(evs)
        for i in range(0, len(evs), 4):
            part = tuple(evs[i:i + 4])
            s.send(nx.d, y, EVENTS_B + sum(EV_B[e[0]] for e in part), K_EVENTS, s.on_events, (nx.w, part), extra=rtt)

    def t_bulk(s, w, x, y, ep, lack):
        if not s.online[x] or s.epoch[x] != ep:
            return
        n = s.nodes[w][x]
        for k, q in lack:
            s.accept_card(n, k, q, y)

    # ---------------------------------------------------------------- cards spread (03.7)
    def accept_card(s, n, x, q, frm):
        if q <= n.seq[x]:
            return False
        st = n.st[x]
        wt = n.want.get(x)
        if st in (DEAD, LEFT) and q <= n.rect.get(x, s.now):   # 5a.6 (d1), DIR-I48: issued at or before the record: kept
            n.seq[x] = q   # apart, its sequence marked (never usable, announced or served: fresh() reads the state)
            s.cnt['kept_apart'] += 1
            if wt is not None and wt[0] <= q:
                del n.want[x]
            return False
        n.seq[x] = q
        t_on = s.arr_pub.get((n.w, x))
        if t_on is not None and q >= t_on - 1e-9:   # D-01's clock starts at the new card's first acceptance anywhere (round
            s.published(n.w, x, q)  # 363: only a JOIN's acceptance started it, and a card that reached the heads first by its
            # fill's link never "arrived": SS1 seed 1's six arrival timeouts, each head holding the card and ranking it)
        if st == UNKNOWN:
            n.st[x] = ALIVE
        elif st in (DEAD, LEFT, SUSPECT) and q > n.rect.get(x, NONE):   # 5a.4, 5a.6, 5a.14 (2): a newer card, issued after
            n.st[x] = ALIVE                                            # the record, revives: its incarnation as held,
            n.susp.pop(x, None)                                        # its accusations cleared
            n.gone_t.pop(x, None)
            n.rec.pop(x, None)
            n.rect.pop(x, None)
            s.cnt['revived'] += 1
        if wt is not None and wt[0] <= q:
            del n.want[x]
        if not s.hostile[n.d]:
            e = s.spr.get((n.w, x, q))
            if e is not None and e[3] is None:
                e[1] += 1
                if e[1] >= e[2]:
                    e[3] = s.now - e[0]
                    s.spread_lat.append(e[3])
        if not (s.hostile[n.d] and not s.hostile[x]):
            s.announce(n, x, q, frm)
        if n.obs:
            s.top_touch(n, x, True)
        return True

    def announce(s, n, x, q, frm):
        d = n.d
        for y in n.act:
            if y == frm:
                continue
            if s.plum and y in n.eager:
                s.send(d, y, GOSSIP_B, K_GOSSIP, s.on_gossip, (n.w, x, q))
            else:
                n.ih.setdefault(y, []).append((x, q))
        if n.ih and not n.ihp:   # the batch clock: every 50 ms a node (an id waits 25 ms on average)
            n.ihp = True
            ph = (mix64(d + 77) & 0xFFFF) / 65536.0 * s.batch
            nt = math.floor((s.now - ph) / s.batch + 1.0) * s.batch + ph
            s.at(nt, s.t_ihave, (d, n.w, n.gen))

    def t_ihave(s, d, w, g):
        n = s.nodes[w][d]
        n.ihp = False
        if n.gen != g or not s.online[d]:
            n.ih = {}
            return
        for y, lst in n.ih.items():
            for i in range(0, len(lst), 24):
                part = tuple(lst[i:i + 24])
                s.send(d, y, IHAVE_B + IHAVE_ID * len(part), K_IHAVE, s.on_ihave, (w, part))
        n.ih = {}

    def on_ihave(s, m, frm, w, ids):
        n = s.nodes[w][m]
        for x, q in ids:
            if q <= n.seq[x]:
                continue
            wt = n.want.get(x)
            if wt is not None and wt[0] >= q:
                wt[1].append(frm)
                continue
            n.want[x] = [q, [frm], 0]
            if s.plum:
                s.at(s.now + GRAFT_WAIT_S, s.t_graft, (m, w, n.gen, x, q))
            else:
                s.graft(n, frm, x, q)   # step A: GRAFT at once from the first announcer

    def graft(s, n, y, x, q):
        s.send(n.d, y, GRAFT_B, K_GRAFT, s.on_graft, (n.w, x, q))
        s.at(s.now + GRAFT_RETRY_S, s.t_graft_retry, (n.d, n.w, n.gen, x, q))

    def t_graft(s, m, w, g, x, q):
        n = s.nodes[w][m]
        if n.gen == g and s.online[m] and n.seq[x] < q:
            wt = n.want.get(x)
            if wt is not None:
                s.graft(n, wt[1][0], x, q)

    def t_graft_retry(s, m, w, g, x, q):
        n = s.nodes[w][m]
        if n.gen != g or not s.online[m] or n.seq[x] >= q:
            return
        wt = n.want.get(x)
        if wt is None or wt[0] != q:
            return
        wt[2] += 1
        if wt[2] < len(wt[1]):
            s.graft(n, wt[1][wt[2]], x, q)   # no GOSSIP in 500 ms: the next announcer; SYNC as the last resort
        elif s.A.regraft and len(wt) == 3:   # 5b.4 (round 558): none left: the last one asked a second time, once
            wt.append(1)
            wt[2] -= 1   # an announcer that comes in the next 500 ms is still the next one tried
            s.cnt['regrafts'] += 1
            s.graft(n, wt[1][-1], x, q)

    def on_graft(s, y, x, w, k, q):
        n = s.nodes[w][y]
        if s.plum:
            n.eager.add(x)
            n.lazy.discard(x)
        if s.hostile[y] and not s.hostile[k]:
            return   # mute
        if n.seq[k] >= q:
            s.send(y, x, GOSSIP_B, K_GOSSIP, s.on_gossip, (w, k, n.seq[k]))

    def on_gossip(s, m, frm, w, k, q):
        n = s.nodes[w][m]
        if not s.accept_card(n, k, q, frm) and s.plum and frm in n.eager:
            n.eager.discard(frm)
            n.lazy.add(frm)
            s.send(m, frm, PRUNE_B, K_PRUNE, s.on_prune, (w,))

    def on_prune(s, y, x, w):
        n = s.nodes[w][y]
        n.eager.discard(x)
        n.lazy.add(x)

    def issue(s, d):
        """A device's new card in every swarm: on a change and every 30 min; 1 a key a block a 10 s (03.3)."""
        t = s.now
        if t - s.last_issue[d] < ISSUE_GAP_S - 1e-9:   # t_issue_late's tolerance (24 Nov: without it a late issue could find the gap one
            # rounding short at last_issue + 10 s and schedule itself again at that instant for ever: round 356's SS5, SS8 froze)
            s.at(s.last_issue[d] + ISSUE_GAP_S, s.t_issue_late, (d, s.dgen[d]))
            return
        s.last_issue[d] = t
        for w in range(s.K):
            n = s.nodes[w][d]
            n.card = t
            n.seq[d] = t
            if t >= s.t_meas:
                s.spread_start(w, d, t)
            s.announce(n, d, t, -1)
            if n.obs:
                s.top_touch(n, d, True)

    def t_issue_late(s, d, g):
        if s.dgen[d] == g and s.online[d] and s.now - s.last_issue[d] >= ISSUE_GAP_S - 1e-9:
            s.issue(d)

    def t_reissue(s, d, g):
        if s.dgen[d] != g or not s.online[d]:
            return
        s.issue(d)
        s.at(s.now + REISSUE_S, s.t_reissue, (d, g))

    def t_change(s, d, g):
        if s.dgen[d] != g or not s.online[d]:
            return
        s.issue(d)
        s.at(s.now + s.rng.expovariate(1.0 / CHANGE_MEAN_S), s.t_change, (d, g))

    # ---------------------------------------------------------------- a member's TOP for its observers (03.8)
    def tgt(s, h, sl, hr):   # target_s = BLAKE2b("DNILE-TOP1" | the observer's key | hour | s): a fixed mix here
        k = (h, sl, hr)
        v = s.tgc.get(k)
        if v is None:
            v = s.tgc[k] = mix64(s.key[h] * 0x9E3779B97F4A7C15 + hr * 1000003 + sl * 7919 + 0x51) & M63
        return v

    def top_list(s, n, h, sl, hr):
        tg = s.tgt(h, sl, hr)
        key = s.key
        if s.hostile[n.d]:   # a colluding source lists colluders only
            best = heapq.nsmallest(TOP_N, s.hlist, key=lambda i: key[i] ^ tg)
            nw = s.nodes[n.w]
            return tuple((i, nw[i].card) for i in best)
        tf = s.now - TTL_S
        st, sq = n.st, n.seq
        c = [i for i in range(s.M) if 0 < st[i] < 3 and sq[i] > tf]
        c.sort(key=lambda i: key[i] ^ tg)
        out, pn, py = [], {}, {}
        for i in c:   # at most 2 a network and 1 young key a network (DIR-I30)
            nt = s.net[i]
            a = pn.get(nt, 0)
            if a >= 2:
                continue
            if s.young[i]:
                if py.get(nt, 0) >= 1:
                    continue
                py[nt] = 1
            pn[nt] = a + 1
            out.append((i, sq[i]))
            if len(out) == TOP_N:
                break
        return tuple(out)

    def top_set(s, n, h, ob, sl, new, force=False):
        old = ob.lst[sl]
        if new == old and not force:
            return
        ob.lst[sl] = new
        oldk, newk = ob.keys[sl], set(i for i, _ in new)
        for k in oldk - newk:
            c = n.topidx.get(k)
            if c is not None and h in c:
                c[h] -= 1
                if c[h] <= 0:
                    del c[h]
                    if not c:
                        del n.topidx[k]
        for k in newk - oldk:
            c = n.topidx.setdefault(k, {})
            c[h] = c.get(h, 0) + 1
        ob.keys[sl] = newk
        ob.ld[sl] = (s.key[new[-1][0]] ^ s.tgt(h, sl, ob.hour[sl])) if new else -1
        if s.now - ob.sent[sl] >= TOP_GAP_S:
            s.top_send(n, h, ob, sl)
        elif not ob.due[sl]:   # at most one TOP a second a head and salt (M3 d)
            ob.due[sl] = True
            s.at(ob.sent[sl] + TOP_GAP_S, s.t_top, (n.d, n.w, n.gen, h, sl))

    def t_top(s, d, w, g, h, sl):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d]:
            return
        ob = n.obs.get(h)
        if ob is not None and sl in ob.due:
            ob.due[sl] = False
            s.top_send(n, h, ob, sl)

    def top_send(s, n, h, ob, sl):
        ob.sent[sl] = s.now
        lst = ob.lst[sl]
        s.send(n.d, h, TOP_B + 40 * len(lst), K_TOP, s.on_top, (n.w, sl, lst, ob.hour[sl]))

    def top_refresh(s, n, h, ob, sl, force=False):
        hr = s.hour()
        ob.hour[sl] = hr
        s.top_set(n, h, ob, sl, s.top_list(n, h, sl, hr), force)

    def top_touch(s, n, x, push):
        """x's card or state changed at a source: its TOPs that x is in or could enter are recomputed."""
        kx = s.key[x]
        sq = n.seq[x]
        usable = 0 < n.st[x] < 3 and sq > s.now - TTL_S
        hostile = s.hostile[n.d]
        for h, ob in n.obs.items():
            pushed = False
            for sl in ob.salts:
                ks = ob.keys[sl]
                if x in ks:
                    if usable and not hostile:
                        lst = ob.lst[sl]
                        new = tuple((i, sq) if i == x else (i, q) for i, q in lst)
                        if new != lst:   # the same key, a newer card: its id changes in place
                            s.top_set(n, h, ob, sl, new)
                            if push and not pushed:   # and the newer card pushed (03.8)
                                pushed = True
                                s.send(n.d, h, GOSSIP_B, K_HGOSSIP, s.on_hgossip, (n.w, x, sq))
                    else:
                        s.top_refresh(n, h, ob, sl)
                elif usable and not hostile and (len(ob.lst[sl]) < TOP_N or
                                                 (kx ^ s.tgt(h, sl, ob.hour[sl])) < ob.ld[sl]):
                    s.top_refresh(n, h, ob, sl)

    def on_observe(s, x, h, w, salts):
        n = s.nodes[w][x]
        oh = s.obsdev[x]
        ok = True
        if h not in n.obs:   # G.5 (e), 5c: at most 6 observers a swarm and 2 of one network (mt-view.h), 24 a device
            nh = s.net[h]
            if len(n.obs) >= s.A.obs_swarm or sum(1 for y in n.obs if s.net[y] == nh) >= s.A.obs_net or \
                    sum(oh.values()) >= s.A.obs_cap:
                ok = False
        if not ok:
            if s.now >= s.t_meas:
                s.cnt['observe_refused'] += 1
            s.send(x, h, HDR, K_REFUSE, s.on_obsref, (w,))
            return
        if h in n.obs:
            ob = n.obs[h]
        else:
            oh[h] = oh.get(h, 0) + 1
            ob = n.obs[h] = Obs(salts)
            s.stand(x, h, 1)
        for sl in ob.salts:
            s.top_refresh(n, h, ob, sl, force=True)

    def on_reobs(s, x, h, w, sl):
        n = s.nodes[w][x]
        ob = n.obs.get(h)
        if ob is not None and sl in ob.lst:
            s.top_send(n, h, ob, sl)

    def on_unobs(s, x, h, w):
        n = s.nodes[w][x]
        s.obs_drop(n, h)

    def obs_drop(s, n, h):
        ob = n.obs.pop(h, None)
        if ob is None:
            return
        for sl in ob.salts:
            for k in ob.keys[sl]:
                c = n.topidx.get(k)
                if c is not None and h in c:
                    c[h] -= 1
                    if c[h] <= 0:
                        del c[h]
                        if not c:
                            del n.topidx[k]
        oh = s.obsdev[n.d]
        if h in oh:
            oh[h] -= 1
            if oh[h] <= 0:
                del oh[h]
        s.stand(n.d, h, -1)

    def on_hgraft(s, x, h, w, k, q):
        n = s.nodes[w][x]
        if s.hostile[x] and not s.hostile[k]:
            return
        if n.seq[k] >= q:
            s.send(x, h, GOSSIP_B, K_HGOSSIP, s.on_hgossip, (w, k, n.seq[k]))

    def on_sample(s, e, h, w, tgs):
        n = s.nodes[w][e]
        key = s.key
        if s.hostile[e]:   # a colluding entry names colluders only (fake-swarm)
            nw = s.nodes[w]
            ans = tuple(tuple((i, nw[i].card) for i in heapq.nsmallest(2, s.hlist, key=lambda i: key[i] ^ t))
                        for t in tgs)
        else:
            tf = s.now - TTL_S
            st, sq = n.st, n.seq
            pool = [i for i in range(s.M) if 0 < st[i] < 3 and sq[i] > tf]
            ans = tuple(tuple((i, sq[i]) for i in heapq.nsmallest(2, pool, key=lambda i: key[i] ^ t)) for t in tgs)
        s.send(e, h, SAMPLER_B + 80 * len(tgs), K_SAMPLER, s.on_sample_r, (w, ans))

    # ---------------------------------------------------------------- a head (03.8)
    def t_head_start(s, h, w):
        hv = s.hv[w][h]
        s.refill_entries(hv)
        s.start_draw(hv, [0, 1, 2])
        s.at(s.now + HB_S * s.rng.random() + HB_S, s.t_head_tick, (h, w))

    def refill_entries(s, hv):
        need = ENTRIES - len(hv.entries)
        if need <= 0:
            return
        c = [((s.rng.random() ** (1.0 / wt)), d) for d, wt in s.announcers() if d not in hv.entries]
        c.sort(reverse=True)   # a weighted draw without replacement (Efraimidis-Spirakis)
        if s.A.head == 'today':   # 5.1: at most 8 entries, at most 2 of one network
            per = {}
            for e in hv.entries:
                per[s.net[e]] = per.get(s.net[e], 0) + 1
            add = []
            for _, d in c:
                if len(add) >= need:
                    break
                if per.get(s.net[d], 0) < 2:
                    per[s.net[d]] = per.get(s.net[d], 0) + 1
                    add.append(d)
            hv.entries += add
            s.dht_bytes(hv.h)
            return
        nets = set(s.net[e] for e in hv.entries)
        first, rest = [], []
        for _, d in c:
            if len(nets) < ENTRY_NETS and s.net[d] not in nets:
                first.append(d)
                nets.add(s.net[d])
            else:
                rest.append(d)
        hv.entries += (first + rest)[:need]
        s.dht_bytes(hv.h)

    def start_draw(s, hv, slots):
        if hv.drawing is not None:
            hv.drawing['slots'] |= set(slots)
            return
        if len(hv.entries) < 4:
            s.refill_entries(hv)
        hv.refused.clear()
        tg = tuple(s.rng.getrandbits(63) for _ in range(4))   # drawn after the entries are known, never reused
        hv.drawing = {'slots': set(slots), 'tg': tg, 'ans': {}}
        ask = list(hv.entries)
        if s.A.head == 'today':   # 5c.1 (decided 18 Nov): the draw goes to the entries, the current sources and up to 4 ranked
            ask += [x for x in hv.src if x >= 0 and x not in ask]   # members (a head whose entries died still draws)
            rk = sorted(k for k in hv.pres if k not in ask)
            ask += s.rng.sample(rk, min(4, len(rk)))
        for e in ask:
            s.send(hv.h, e, SAMPLE_B + 32 * 4, K_SAMPLE, s.on_sample, (hv.w, tg))
        s.at(s.now + SAMPLE_WAIT_S, s.t_decide, (hv.h, hv.w))

    def on_sample_r(s, h, e, w, ans):
        hv = s.hv[w][h]
        dr = hv.drawing
        if dr is None:
            return
        dr['ans'][e] = ans
        for t in ans:
            for k, q in t:
                if hv.held.get(k, NONE) < q:   # GRAFTed from the entry that named it (one round trip, folded here)
                    s.acct(h, e, GRAFT_B, K_HGRAFT)
                    s.acct(e, h, GOSSIP_B, K_HGOSSIP)
                    hv.held[k] = q

    def t_decide(s, h, w):
        hv = s.hv[w][h]
        dr = hv.drawing
        hv.drawing = None
        if dr is None:
            return
        hv.entries = [e for e in hv.entries if e in dr['ans']]   # an entry that sent nothing in 2 s is dropped
        pool = set(k for a in dr['ans'].values() for t in a for k, _ in t)
        tg = dr['tg']
        for i in sorted(dr['slots']):
            if hv.src[i] >= 0:
                continue
            hv.cands[i] = (sorted(pool, key=lambda k: s.key[k] ^ tg[i]) +
                           sorted(pool, key=lambda k: s.key[k] ^ tg[3]))   # target 4 gives the spares
            s.try_observe(hv, i)

    def try_observe(s, hv, i):
        used = set(x for j, x in enumerate(hv.src) if j != i and x >= 0)
        nets = set(s.net[x] for x in used)
        c = hv.cands.get(i) or []
        while c:
            x = c.pop(0)
            if x in used or s.net[x] in nets or x in hv.refused:
                continue   # the three sources from three networks
            hv.src[i] = x
            hv.last[x] = s.now
            if not s.online[x]:
                s.at(s.now + DIAL_FAIL_S, s.t_obsfail, (hv.h, hv.w, i, x))
                return
            s.send(hv.h, x, OBSERVE_B, K_OBSERVE, s.on_observe, (hv.w, (i, (i + 1) % SALTS)),
                   fail=(s.now + 2.0, s.t_obsfail, (hv.h, hv.w, i, x)))
            return
        hv.src[i] = -1

    def t_obsfail(s, h, w, i, x):
        hv = s.hv[w][h]
        if hv.src[i] == x and x not in hv.ok:
            hv.refused.add(x)
            s.try_observe(hv, i)

    def on_obsref(s, h, x, w):
        hv = s.hv[w][h]
        for i, y in enumerate(hv.src):
            if y == x and x not in hv.ok:
                hv.refused.add(x)
                s.try_observe(hv, i)

    def set_list(s, hv, key, lst):
        old = hv.tops.get(key, ())
        if lst:
            hv.tops[key] = lst
        else:
            hv.tops.pop(key, None)
            hv.lhour.pop(key, None)
        ok_, nk = set(k for k, _ in old), set(k for k, _ in lst)
        for k in ok_ - nk:
            c = hv.cnt.get(k, 0) - 1
            if c <= 0:
                hv.cnt.pop(k, None)
            else:
                hv.cnt[k] = c
        for k in nk - ok_:
            hv.cnt[k] = hv.cnt.get(k, 0) + 1
        for k in ok_ ^ nk:
            s.pres_update(hv, k)

    def on_top(s, h, x, w, sl, lst, hr):
        hv = s.hv[w][h]
        if x not in hv.src:
            return
        i = hv.src.index(x)
        hv.last[x] = s.now
        hv.ok.add(x)
        old = hv.orph.get(i)
        if old is not None and (old, sl) in hv.tops:   # the replaced source's cards stay until this salt's new TOP
            s.set_list(hv, (old, sl), ())
            if not any((old, z) in hv.tops for z in range(SALTS)):
                del hv.orph[i]
        hv.lhour[(x, sl)] = hr
        s.set_list(hv, (x, sl), lst)
        for k, q in lst:
            if hv.held.get(k, NONE) < q:
                s.send(h, x, GRAFT_B, K_HGRAFT, s.on_hgraft, (w, k, q))
        if s.A.head == '038':
            s.hide_check(hv, x, sl)

    def on_hb(s, h, x, w, sl, lst):
        hv = s.hv[w][h]
        if x not in hv.src:
            return
        hv.last[x] = s.now
        if hv.tops.get((x, sl), ()) != lst:   # the hash differs: ask the full TOP
            s.send(h, x, OBSERVE_B, K_OBSERVE, s.on_reobs, (w, sl))

    def on_hgossip(s, h, x, w, k, q):
        hv = s.hv[w][h]
        if q > hv.held.get(k, NONE):
            hv.held[k] = q
            s.pres_update(hv, k)
            s.arr_check(hv, k)

    def on_update(s, h, x, w, ev):
        hv = s.hv[w][h]
        if x not in hv.src and x not in hv.orph.values():
            return
        k = ev[1]
        if k == x and x in hv.src:   # the source itself said goodbye: replaced at once
            i = hv.src.index(x)
            s.drop_source(hv, i, False, gone=True)
            s.start_draw(hv, [i])
        for key in [kk for kk, lst in hv.tops.items() if any(e[0] == k for e in lst)]:
            s.set_list(hv, key, tuple(e for e in hv.tops[key] if e[0] != k))

    def drop_source(s, hv, i, unobs, gone=False):
        x = hv.src[i]
        hv.src[i] = -1
        hv.ok.discard(x)
        old = hv.orph.get(i)
        if old is not None:
            for z in range(SALTS):
                if (old, z) in hv.tops:
                    s.set_list(hv, (old, z), ())
        hv.orph[i] = x   # its lists stay (D-04: the cards stay) until the new source's TOP of each salt
        if s.A.head == 'today':   # 5c.4 (1): kept only for a salt no other source answers
            for z in (i, (i + 1) % SALTS):
                if (x, z) in hv.tops and any(j != i and y >= 0 and (y, z) in hv.tops for j, y in enumerate(hv.src)):
                    s.set_list(hv, (x, z), ())
        if gone:   # a source gone (3 TOPs missed, or its goodbye): its own card leaves every list now
            for key in [kk for kk, lst in hv.tops.items() if any(e[0] == x for e in lst)]:
                s.set_list(hv, key, tuple(e for e in hv.tops[key] if e[0] != x))
        if unobs and s.online[x]:
            s.send(hv.h, x, HDR, K_UNOBS, s.on_unobs, (hv.w,))

    def t_head_tick(s, h, w):
        hv = s.hv[w][h]
        s.at(s.now + HB_S, s.t_head_tick, (h, w))
        need = []
        for i, x in enumerate(hv.src):
            if x < 0:
                need.append(i)
            elif s.now - hv.last.get(x, s.now) > SRC_MISS_S:   # 3 TOPs missed: replaced (D-04)
                s.drop_source(hv, i, True, gone=True)
                need.append(i)
        if s.now >= hv.next_redraw:   # one source re-drawn every 10 minutes, in turn (C1 c)
            i = hv.redraw_i
            hv.redraw_i = (i + 1) % 3
            hv.next_redraw = s.now + REDRAW_S
            if hv.src[i] >= 0:
                s.drop_source(hv, i, True)
                need.append(i)
        if s.A.head == 'today' and (s.utc0 * 3600.0 + s.now) % 3600.0 >= 120.0:
            for i in s.hide_g5f(hv):
                if i not in need:
                    need.append(i)
        if need:
            s.start_draw(hv, need)

    def hide_g5f(s, hv):
        """G.5 (f), 5c (D-05): every 10 s, outside an hour's first 2 minutes, for each source X and each salt s it answers:
        the cards the other two sources list (any salt), held, fresh, issued 60 s ago or more, that X's list for s should
        hold (nearer than its 16th, or any when its list is shorter, the network cap allowing); X missing more than 25% of
        4 or more such cards is a strike; 3 in a row replace it; a check that is not a strike clears them."""
        out, h, tf, t60 = [], hv.h, s.now - TTL_S, s.now - 60.0
        for i, x in enumerate(hv.src):
            if x < 0 or x not in hv.ok:
                continue
            cand = set()
            for j, y in enumerate(hv.src):
                if j != i and y >= 0:
                    for z in range(SALTS):
                        for k, q in hv.tops.get((y, z), ()):
                            if tf < hv.held.get(k, NONE) and q <= t60:
                                cand.add(k)
            strike = False
            for sl in (i, (i + 1) % SALTS):
                lx = hv.tops.get((x, sl))
                if lx is None:
                    continue
                kx = set(k for k, _ in lx)
                tg = s.tgt(h, sl, hv.lhour.get((x, sl), s.hour()))
                should = [k for k in sorted(cand) if s.would_enter(lx, k, tg)]
                miss = sum(1 for k in should if k not in kx)
                if len(should) >= 4 and miss > 0.25 * len(should):
                    strike = True
            hv.strikes[x] = hv.strikes.get(x, 0) + 1 if strike else 0
            if hv.strikes[x] >= HIDE_MISSES:
                if s.now >= s.t_meas:
                    s.cnt['hiding_replaced'] += 1
                hv.strikes.pop(x, None)
                s.drop_source(hv, i, True)
                out.append(i)
        return out

    def hide_check(s, hv, x, sl):
        other = -1
        for i, y in enumerate(hv.src):
            if y >= 0 and y != x and sl in (i, (i + 1) % SALTS):
                other = y
        if other < 0:
            return
        lx, ly = hv.tops.get((x, sl)), hv.tops.get((other, sl))
        if not lx or not ly or len(lx) < TOP_N or hv.lhour.get((x, sl)) != hv.lhour.get((other, sl)):
            return
        tg = s.tgt(hv.h, sl, hv.lhour[(x, sl)])
        kx = set(k for k, _ in lx)
        ld = s.key[lx[-1][0]] ^ tg
        mm = hv.miss.setdefault(x, {})
        for k, q in ly:
            if k in kx or k in mm or q > s.now - HIDE_AGE_S:
                continue
            if (s.key[k] ^ tg) < ld:
                mm[k] = s.now   # a card nearer than X's 16th, 30 s old, listed by the salt's other source
        if sum(1 for t in mm.values() if s.now - t < HIDE_WINDOW_S) >= HIDE_MISSES:
            if s.now >= s.t_meas:
                s.cnt['hiding_replaced'] += 1
            i = hv.src.index(x)
            hv.miss.pop(x, None)
            s.drop_source(hv, i, True)
            s.start_draw(hv, [i])

    def pres_update(s, hv, k):
        p = k in hv.cnt and k in hv.held
        if p:
            if k not in hv.pres:
                hv.pres.add(k)
                s.on_pres(hv, k, True)
        elif k in hv.pres:
            hv.pres.discard(k)
            s.on_pres(hv, k, False)

    def on_pres(s, hv, k, p):
        h, w = hv.h, hv.w
        if p:   # a new candidate: the head's measure, 3 pings by a short contact closed after them (03.8): its
            # handshake and pings are counted; it holds no session in the table (9a.5: the 16-at-once pacing is not)
            if s.online[k]:
                kk = (h, k) if h < k else (k, h)
                e = s.sess.get(kk)
                if e is None or e[0] != s.epoch[kk[0]] or e[1] != s.epoch[kk[1]]:
                    s.acct(h, k, HANDSHAKE_B - OVH, K_SESSION)
                    s.acct(k, h, HANDSHAKE_B - OVH, K_SESSION)
                s.acct(h, k, HPING_B * PINGS_PER_CAND, K_HPING, PINGS_PER_CAND)
                s.acct(k, h, HPING_B * PINGS_PER_CAND, K_HPING, PINGS_PER_CAND)
            s.arr_check(hv, k)
            return
        if s.TR is not None:   # round 554's trace (read-only)
            s.tr_drop(hv, k)
        e = s.pl.get((w, k))
        if e is not None and h in e[2]:
            e[2].discard(h)
            e[3] = max(e[3], s.now - e[0])
            if not e[2]:
                s.end_leave(w, k, e, 0)
        if s.online[k] and not s.hostile[k] and s.now >= s.t_meas:
            hv.dropt[k] = s.now
            s.at(s.now + FALSE_RM_S, s.t_frm, (h, w, k, s.epoch[k], s.now))

    # ---------------------------------------------------------------- measures
    def would_enter(s, lst, x, tg):
        c = sorted([k for k, _ in lst] + [x], key=lambda k: s.key[k] ^ tg)
        pn, py, n = {}, {}, 0
        for k in c:
            nt = s.net[k]
            a = pn.get(nt, 0)
            if a >= 2 or (s.young[k] and py.get(nt, 0) >= 1):
                continue
            if s.young[k]:
                py[nt] = 1
            pn[nt] = a + 1
            if k == x:
                return True
            n += 1
            if n >= TOP_N:
                return False
        return False

    def published(s, w, x, q):
        t_on = s.arr_pub.pop((w, x), None)
        if t_on is None or s.now < s.t_meas:
            return
        R = set()
        for h, hv in s.hv[w].items():
            for i, src in enumerate(hv.src):
                if src < 0 or h in R:
                    continue
                for sl in (i, (i + 1) % SALTS):
                    lst = hv.tops.get((src, sl))
                    if lst is not None and s.would_enter(lst, x, s.tgt(h, sl, hv.lhour.get((src, sl), s.hour()))):
                        R.add(h)
                        break
        if not R:
            s.cnt['arrival_unranked'] += 1
            return
        s.pa[(w, x)] = [s.now, q, R, 0.0, None, t_on, int(s.lh(x))]
        s.at(s.now + ARR_TIMEOUT_S, s.t_arr_tmo, (w, x, s.now))
        s.spread_start(w, x, q)

    def arr_check(s, hv, k):
        e = s.pa.get((hv.w, k))
        if e is None or hv.h not in e[2] or k not in hv.pres or hv.held.get(k, NONE) < e[1]:
            return
        e[2].discard(hv.h)
        dt = s.now - e[0]
        e[3] = max(e[3], dt)
        if e[4] is None:
            e[4] = dt
        if not e[2]:
            s.lat['arrival_all'].append(e[3])
            s.lat['arrival_first'].append(e[4])
            s.lat['arrival_from_online'].append(s.now - e[5])
            s.byhour.setdefault(e[6], {'leave': [], 'arrival': []})['arrival'].append(e[3])
            del s.pa[(hv.w, k)]

    def t_arr_tmo(s, w, x, t0):
        e = s.pa.get((w, x))
        if e is None or e[0] != t0:
            return
        del s.pa[(w, x)]
        real = 0
        for h in e[2]:   # still unseen: a miss only if a source of that head lists it now
            hv = s.hv[w][h]
            for src in hv.src:
                if src >= 0 and s.online[src]:
                    ob = s.nodes[w][src].obs.get(h)
                    if ob is not None and any(x in ob.keys[sl] for sl in ob.salts):
                        real += 1
                        break
        if real:
            s.tmo['arrival_all'] += 1
            s.byhour.setdefault(e[6], {'leave': [], 'arrival': []})['arrival'].append(TMO)
        elif e[4] is not None:
            s.lat['arrival_all'].append(e[3])
            s.lat['arrival_first'].append(e[4])
        else:
            s.cnt['arrival_unranked_late'] += 1

    # ---------------------------------------------------------------- round 554: the read-only trace
    def tr_put(s, rec):
        if len(s.TR) < 20000:
            s.TR.append(rec)
        else:
            s.tr_lost += 1

    def tr_path(s, skip):
        names = []
        try:
            f = sys._getframe(skip)
            while f is not None and len(names) < 5 and f.f_code.co_name != 'run':
                names.append(f.f_code.co_name)
                f = f.f_back
        except ValueError:
            pass
        return '<'.join(names)

    def tr_sources(s, hv, k):
        out = []
        for x in hv.src:
            if x < 0:
                out.append(None)
                continue
            ob = s.nodes[hv.w][x].obs.get(hv.h)
            out.append({'src': x, 'online': s.online[x], 'its_state': int(s.nodes[hv.w][x].st[k]),
                        'lists_it': bool(ob is not None and any(k in ob.keys[sl] for sl in ob.salts)),
                        'head_holds_its_lists': sum(1 for sl in range(SALTS) if (x, sl) in hv.tops)})
        return out

    def tr_drop(s, hv, k):   # called by on_pres at a drop: on_pres < pres_update < (the rule that moved it) ...
        path = s.tr_path(4)   # frames: tr_path, tr_drop, on_pres, pres_update, then the rule's own
        e = s.TRL.get((hv.w, k))
        if e is not None:   # a leave in measure: each head's drop, its delay and its path
            e['drops'].append([hv.h, round(s.now - e['t0'], 3), path])
        if not s.online[k] or s.hostile[k] or s.now < s.t_meas:
            return   # only an online honest member's drop can become a false removal (on_pres's own test)
        if len(s.TRD) > 50000:   # the memory bound: a drop older than 60 s is past its 30-s judgement
            for kk in [kk for kk, r in s.TRD.items() if r['t'] < s.now - 60.0]:
                del s.TRD[kk]
        s.TRD[(hv.w, hv.h, k)] = {'t': round(s.now, 3), 'h': hv.h, 'w': hv.w, 'k': k,
                                  'lists_naming_it': hv.cnt.get(k, 0), 'card_held': k in hv.held,
                                  'sources': s.tr_sources(hv, k),
                                  'orphan_sources': [x for x in hv.orph.values() if x is not None and x >= 0],
                                  'path': path}

    def tr_view(s, w, x):
        c = {}
        for d in range(s.M):
            if d != x and s.online[d] and not s.hostile[d]:
                st_ = ('UNKNOWN', 'ALIVE', 'SUSPECT', 'DEAD', 'LEFT')[s.nodes[w][d].st[x]]
                c[st_] = c.get(st_, 0) + 1
        return c

    def tr_end_leave(s, w, x, e, tmo):
        r = s.TRL.pop((w, x), None)
        if r is None:
            return
        dt = s.now - e[0]
        if not tmo and dt <= (1.0 if e[1] else 5.0):
            return
        r.update({'what': 'leave timed out' if tmo else 'leave over its rule', 'took_s': None if tmo else round(dt, 3),
                  'heads_left': sorted(e[2])})
        if tmo:
            r['swarm_view'] = s.tr_view(w, x)
            r['heads_left_sources'] = {str(h): s.tr_sources(s.hv[w][h], x) for h in sorted(e[2])[:8]}
        s.tr_put(r)

    def start_leave(s, w, x, goodbye):
        R = set(h for h, hv in s.hv[w].items() if x in hv.pres)
        if not R:
            s.cnt['leave_unranked'] += 1
            return
        s.pl[(w, x)] = [s.now, goodbye, R, 0.0, int(s.lh(x))]
        if s.TR is not None:   # round 554's trace (read-only)
            s.TRL[(w, x)] = {'w': w, 'x': x, 'kind': 'goodbye' if goodbye else 'crash', 't0': round(s.now, 3),
                             'ranked_at': len(R), 'drops': []}
        s.at(s.now + LEAVE_TIMEOUT_S, s.t_leave_tmo, (w, x, s.now))

    def end_leave(s, w, x, e, tmo):
        if s.TR is not None:   # round 554's trace (read-only)
            s.tr_end_leave(w, x, e, tmo)
        kind = 'leave_goodbye' if e[1] else 'leave_crash'
        if tmo:
            s.tmo[kind] += 1
            v = TMO
        else:
            s.lat[kind].append(e[3])
            v = e[3]
        s.byhour.setdefault(e[4], {'leave': [], 'arrival': []})['leave'].append(v)
        s.pl.pop((w, x), None)

    def t_leave_tmo(s, w, x, t0):
        e = s.pl.get((w, x))
        if e is not None and e[0] == t0:
            s.end_leave(w, x, e, 1)

    def t_frm(s, h, w, k, ep, t0=None):
        hv = s.hv[w][h]
        if t0 is not None:   # round 363: out the whole 30 s; one dropped again since is judged by that drop's own timer (the
            if hv.dropt.get(k) != t0:   # 17 Nov measure counted a member out at both ends of 30 s and back between)
                return
            del hv.dropt[k]
        if not s.online[k] or s.epoch[k] != ep or k in hv.pres:
            return
        on = [i for i in range(s.M) if s.online[i]]
        hr = s.hour()
        for sl in range(SALTS):   # still ranked by the truth (the online members), so its absence is a fault
            tg = s.tgt(h, sl, hr)
            lst = []
            pn, py = {}, {}
            for i in sorted(on, key=lambda i: s.key[i] ^ tg):
                nt = s.net[i]
                if pn.get(nt, 0) >= 2 or (s.young[i] and py.get(nt, 0) >= 1):
                    continue
                if s.young[i]:
                    py[nt] = 1
                pn[nt] = pn.get(nt, 0) + 1
                lst.append(i)
                if len(lst) == TOP_N:
                    break
            if k in lst:
                s.cnt['false_removal'] += 1
                if s.TR is not None:   # round 554's trace (read-only): the drop this removal began with
                    r = dict(s.TRD.get((w, h, k)) or {'h': h, 'w': w, 'k': k})
                    r['what'] = 'false removal'
                    r['confirmed_t'] = round(s.now, 3)
                    s.tr_put(r)
                return

    def spread_start(s, w, x, t):
        need = 0.99 * max(0, s.n_on_honest() - 1)
        s.spr[(w, x, t)] = [t, 0, need, None]
        s.at(t + 60.0, s.t_spread_end, (w, x, t))

    def t_spread_end(s, w, x, t):
        e = s.spr.pop((w, x, t), None)
        if e is not None and e[3] is None:
            s.cnt['spread_incomplete'] += 1

    def n_on_honest(s):
        return sum(1 for d in range(s.M) if s.online[d] and not s.hostile[d])

    # ---------------------------------------------------------------- churn
    def t_ltry(s, d, g):   # the leave rate follows the local hour (thinning)
        if s.dgen[d] != g or not s.online[d]:
            return
        mu = s.mu_day
        if s.A.diurnal and NIGHT[0] <= s.lh(d) < NIGHT[1]:
            mu = s.mu_night
        if s.rng.random() * s.lmax < mu:
            s.leave(d, s.rng.random() < GOODBYE)
        else:
            s.at(s.now + s.rng.expovariate(s.lmax), s.t_ltry, (d, g))

    def t_ctry(s, d, g):
        if s.dgen[d] == g and not s.online[d]:
            s.come(d)

    def t_d06(s):
        s.at(s.now + 60.0, s.t_d06, ())
        k = int(round(D06_SHARE * s.S))
        on = [d for d in range(s.M) if s.online[d] and not s.hostile[d]]
        off = [d for d in range(s.M) if not s.online[d] and not s.hostile[d]]
        for d in s.rng.sample(on, min(k, len(on))):
            s.at(s.now + s.rng.uniform(0, 60.0), s.t_d06_go, (d, s.dgen[d], s.rng.random() < GOODBYE))
        for d in s.rng.sample(off, min(k, len(off))):
            s.at(s.now + s.rng.uniform(0, 60.0), s.t_ctry, (d, s.dgen[d]))

    def t_d06_go(s, d, g, gb):
        if s.dgen[d] == g and s.online[d]:
            s.leave(d, gb)

    def t_force(s, d, gb):
        if s.online[d]:
            s.leave(d, gb)

    def leave(s, d, goodbye):
        t = s.now
        for w in range(s.K):
            n = s.nodes[w][d]
            if goodbye:   # LEAVE (X-signed) to every active neighbour and every observer: the goodbye of D-03
                ev = (LEAVE, d, n.myinc, d, t, 0.0, 0)
                n.seen[ev[:4]] = t
                for y in n.act:
                    s.send(d, y, EVENTS_B + EV_B[LEAVE], K_EVENTS, s.on_events, (w, (ev,)))
                for h in n.obs:
                    s.send(d, h, UPDATE_B + EV_B[LEAVE], K_UPDATE, s.on_update, (w, ev))
            if t >= s.t_meas:
                s.start_leave(w, d, goodbye)
            n.gen += 1
            for h in list(n.obs):
                s.obs_drop(n, h)
        s.online[d] = 0
        s.epoch[d] += 1
        s.dgen[d] += 1
        s.on_total[d] += t - s.on_since[d]
        if s.A.churn == 'base':
            s.at(t + s.rng.expovariate(s.nu), s.t_ctry, (d, s.dgen[d]))

    def come(s, d):
        t = s.now
        s.online[d] = 1
        s.epoch[d] += 1
        s.dgen[d] += 1
        s.on_since[d] = t
        M = s.M
        for w in range(s.K):
            n = s.nodes[w][d]
            if (w, d) in s.pl:
                s.cnt['leave_interrupted'] += 1
                del s.pl[(w, d)]
            for y in s.nodes[w]:   # the old sessions' end is told at the restart: no neighbour keeps a dead link
                if d in y.act and y.d != d and s.online[y.d]:
                    s.unlink1(y, d, False)
            cache = n.pas + n.act
            n.gen += 1
            # a returning node starts from nothing but its dial hints (9a.2): SYNC at its new links refills its store
            n.act, n.rr, n.ri, n.lhm = [], [], 0, 0
            n.st, n.inc, n.seq, n.deg = bytearray(M), array('I', bytes(4 * M)), array('d', [NONE]) * M, bytearray(M)
            n.gone_t, n.susp, n.seen, n.pig, n.ih, n.ihp, n.want, n.tk = {}, {}, {}, [], {}, False, {}, {}
            n.obs, n.topidx, n.failed, n.eager, n.lazy, n.acc_t, n.nbp = {}, {}, {}, set(), set(), {}, None
            n.tkd, n.rect, n.rec, n.alv, n.beat, n.fw = {}, {}, {}, {}, {}, {}
            n.fillp, n.nba, n.pin, n.vo, n.ans = False, {}, {}, {}, {}
            n.myinc += 1   # raised at every start (m2)
            n.st[d], n.inc[d] = ALIVE, n.myinc
            n.card = t
            n.seq[d] = t
            n.pas = []
            n.empty_since = t
            for x in cache[:s.PAS]:
                if x != d:
                    n.pas.append(x)
            if t >= s.t_meas:
                s.arr_pub[(w, d)] = t
            s.at(t + s.rng.uniform(0, s.T), s.t_probe, (d, w, n.gen))
            s.at(t + s.rng.uniform(0, TICK_S), s.t_tick, (d, w, n.gen))
            s.join(n, n.pas)
            s.fill_on(n)   # (5a: the 2-s fill, round 363)
        s.last_issue[d] = t
        g = s.dgen[d]
        s.at(t + REISSUE_S, s.t_reissue, (d, g))
        s.at(t + s.rng.expovariate(1.0 / CHANGE_MEAN_S), s.t_change, (d, g))
        if s.A.churn == 'base':
            s.at(t + s.rng.expovariate(s.lmax), s.t_ltry, (d, g))

    def t_joinflood(s):   # five colluders JOIN one honest contact, every minute, in every swarm (M2's join-flood)
        s.at(s.now + JOINFLOOD_S, s.t_joinflood, ())
        hon = [d for d in range(s.M) if s.online[d] and not s.hostile[d]]
        if not hon:
            return
        for w in range(s.K):
            c = s.rng.choice(hon)
            for x in s.rng.sample(s.hlist, min(5, len(s.hlist))):
                nx = s.nodes[w][x]
                s.send(x, c, JOIN_B, K_JOIN, s.on_join, (w, nx.card, nx.myinc))

    # ---------------------------------------------------------------- the samplers
    def t_warm(s):   # the measured window starts: the bytes and the online time from here
        t = s.now
        for d in range(s.D):
            s.sent[d] = s.recv[d] = 0.0
            s.on_total[d] = 0.0
            s.on_since[d] = t
        s.kb = [0.0] * len(KN)

    def view32(s, hv):   # the head's view of a block: the 32 best by its own measure, 2 a network, 1 young a network
        h = hv.h
        out, pn, py = [], {}, {}
        for k in sorted(hv.pres, key=lambda k: s.owd(h, k)):
            nt = s.net[k]
            if pn.get(nt, 0) >= 2 or (s.young[k] and py.get(nt, 0) >= 1):
                continue
            if s.young[k]:
                py[nt] = 1
            pn[nt] = pn.get(nt, 0) + 1
            out.append(k)
            if len(out) == VIEW_N:
                break
        return out

    def t_minute(s):
        s.at(s.now + 60.0, s.t_minute, ())
        c = s.cnt
        cards = {}
        for w in range(s.K):
            for h, hv in s.hv[w].items():
                V = s.view32(hv)
                hon = sum(1 for k in V if not s.hostile[k] and s.online[k])
                c['h8_n'] += 1
                if hon >= 8:
                    c['h8_ok'] += 1
                s.view_max = max(s.view_max, len(V))
                s.pres_max = max(s.pres_max, len(hv.pres))
                cards[h] = cards.get(h, 0) + len(V)
                if hv.pres:
                    c['att_pres'] += sum(1 for k in hv.pres if s.hostile[k])
                    c['pres_n'] += len(hv.pres)
                for x in hv.src:
                    if x >= 0:
                        c['srcs'] += 1
                        c['att_src'] += s.hostile[x]
                if s.geo and hv.pres:
                    b = int(s.lh(h))
                    e = s.share40.setdefault(b, [0, 0])
                    e[0] += sum(1 for k in hv.pres if s.owd(h, k) <= 0.040)
                    e[1] += len(hv.pres)
            for n in s.nodes[w]:
                d = n.d
                if not s.online[d] or s.hostile[d]:
                    continue
                c['node_samples'] += 1
                if not n.act:
                    c['empty_view_samples'] += 1
                nets, yn = set(), 0
                for y in n.act:
                    if s.net[y] in nets:
                        s.chk['SIM-I12 caps exceeded'] += 1
                    nets.add(s.net[y])
                    yn += s.young[y]
                    c['honest_slots'] += 1
                    c['att_slots'] += s.hostile[y]
                if yn > 2 or len(n.act) > s.FAN:
                    s.chk['SIM-I12 caps exceeded'] += 1
        if cards:
            s.cards_max = max(s.cards_max, max(cards.values()))
        A = s.A
        for w in range(s.K):   # SIM-I17 (round 363): G.5 (e)'s caps never exceeded (6 a swarm, 2 of one network, 24 a device)
            for n in s.nodes[w]:
                if n.obs:
                    nets = {}
                    for h in n.obs:
                        nets[s.net[h]] = nets.get(s.net[h], 0) + 1
                    if len(n.obs) > A.obs_swarm or max(nets.values()) > A.obs_net:
                        s.chk['SIM-I17 observer caps exceeded'] += 1
        for d in range(s.M):
            if s.obsdev[d] and sum(s.obsdev[d].values()) > A.obs_cap:
                s.chk['SIM-I17 observer caps exceeded'] += 1
        r = rss_bytes()
        s.rss_max = max(s.rss_max, r)

    def t_ten(s):
        s.at(s.now + 10.0, s.t_ten, ())
        t = s.now
        cnt = {}
        dead = []
        kb = KEEP_B * 10.0 / s.A.keep_s if s.A.keep_s > 0 else 0.0
        for k, e in s.sess.items():
            a, b = k
            if e[0] != s.epoch[a] or e[1] != s.epoch[b] or not s.online[a] or not s.online[b] or \
                    (e[4] <= 0 and t - e[3] > SHORT_IDLE_S):
                dead.append(k)
                continue
            cnt[a] = cnt.get(a, 0) + 1
            cnt[b] = cnt.get(b, 0) + 1
            if kb:   # the link's keep-alives on every directory session (DIR-I2 counts them)
                s.sent[a] += kb
                s.recv[b] += kb
                s.sent[b] += kb
                s.recv[a] += kb
                s.kb[K_KEEP] += 2 * kb
        for k in dead:
            del s.sess[k]
        if t >= s.t_meas:
            for d, v in cnt.items():
                if d < s.M:
                    s.sess_max_m = max(s.sess_max_m, v)
                else:
                    s.sess_max_h = max(s.sess_max_h, v)
                if v > s.A.n_dir:
                    s.sess_over += 1

    def t_prune(s):
        s.at(s.now + PRUNE_S, s.t_prune, ())
        t = s.now
        for w in range(s.K):
            for n in s.nodes[w]:
                if n.seen:
                    n.seen = {k: v for k, v in n.seen.items() if t - v < SEEN_KEEP_S}
                for x, gt in list(n.gone_t.items()):
                    if t - gt > DEADKEEP_S:   # DEAD and LEFT kept 10 min, then forgotten
                        if n.st[x] in (DEAD, LEFT):
                            n.st[x] = UNKNOWN
                            n.rec.pop(x, None)   # (the record with it; a card kept apart stays marked by its sequence)
                            n.rect.pop(x, None)
                            n.alv.pop(x, None)
                        del n.gone_t[x]
                if n.fw:
                    n.fw = {k: q for k, q in n.fw.items() if q and t - q[-1] < 60.0}
                if n.beat:
                    n.beat = {k: v for k, v in n.beat.items() if t - v < BEAT_S}
                if n.pin:
                    mn = int(t // 60)
                    n.pin = {k: q for k, q in n.pin.items() if q and q[-1][0] > mn - 60}
                n.failed = {k: v for k, v in n.failed.items() if t - v < 60.0}
                if n.vo:
                    n.vo = {k: v for k, v in n.vo.items() if v > t}
                if n.ans:   # 5a.17 (5): kept only for a key in the active view or whose ticket is held
                    n.ans = {k: v for k, v in n.ans.items() if k in n.act or k in n.tk}
            for hv in s.hv[w].values():
                for x in list(hv.miss):
                    hv.miss[x] = {k: v for k, v in hv.miss[x].items() if t - v < HIDE_WINDOW_S}
        s.refuted = {k: v for k, v in s.refuted.items() if v and t - v[-1] < REFUTE_WINDOW_S}
        s.cut = {k: v for k, v in s.cut.items() if t - v < REFUTE_WINDOW_S}

    def t_hour(s):   # the targets change for every head: each member sends its new 16 within the first minute
        s.at(s.now + 3600.0, s.t_hour, ())
        for w in range(s.K):
            for n in s.nodes[w]:
                if n.obs and s.online[n.d]:
                    s.at(s.now + s.rng.uniform(0, 60.0), s.t_hour_node, (n.d, w, n.gen))

    def t_hour_node(s, d, w, g):
        n = s.nodes[w][d]
        if n.gen != g or not s.online[d]:
            return
        for h, ob in list(n.obs.items()):
            for sl in ob.salts:
                s.top_refresh(n, h, ob, sl)

    # ---------------------------------------------------------------- the run
    def run(s, quiet=True):
        t0 = time.time()
        EV, pop = s.EV, heapq.heappop
        tend = s.t_end
        s.stopped_early = False
        wmax = s.A.max_wall_s
        while EV:
            t, _, fn, args = pop(EV)
            if t > tend:
                break
            if t < s.now:
                s.chk['SIM-C4 clock went back'] += 1
            s.now = t
            s.nev += 1
            s.trace = (s.trace * 1000003 + int(t * 1e6)) & M64
            fn(*args)
            if not (s.nev & 0xFFFF):
                r = rss_bytes()
                s.rss_max = max(s.rss_max, r)
                if r > s.memlim:
                    raise MemoryBound('the process holds %d bytes, over the bound %d' % (r, s.memlim))
                if wmax > 0 and time.time() - t0 > wmax and s.now > s.t_meas + 60.0:
                    s.stopped_early = True   # the measured window ends here: rates and counts are over what ran
                    s.t_end = tend = s.now
                    break
                if not quiet and not (s.nev & 0xFFFFF):
                    print('  t=%.0f s events=%d wall=%.0f s' % (s.now, s.nev, time.time() - t0), file=sys.stderr,
                          flush=True)
        s.now = tend
        res = s.result(time.time() - t0)
        if s.TR is not None:   # round 554: the trace written after the run (nothing written while it runs)
            with open(s.A.trace_file, 'w', encoding='utf-8', newline='\n') as f:
                for r in s.TR:
                    f.write(json.dumps(r) + '\n')
            res['trace_file'] = {'records': len(s.TR), 'not_kept': s.tr_lost}
        return res

    def result(s, wall):
        A, c = s.A, s.cnt
        t = s.now
        for d in range(s.D):
            if s.online[d]:
                s.on_total[d] += t - s.on_since[d]
                s.on_since[d] = t
        for (w, x), e in list(s.pl.items()):   # leaves still open at the end
            if e[2] and t - e[0] > 30.0:
                s.end_leave(w, x, e, 1)
        hours = (s.t_end - s.t_meas) / 3600.0
        # DIR-I2: a device's bytes a second, each way, over its online time (devices online >= 10 min)
        reach = sum(1 for d in range(s.M) if s.online[d] and s.cls[d] == OPEN and not s.hostile[d])
        p = min(1.0, 64.0 / max(1, reach))   # 03.5's announces, by formula (9a.5)
        dht_out = 16 * p * (60 * 110 + 8 * 150) / 900.0 * s.K
        dht_in = 16 * p * (60 * 420 + 8 * 60) / 900.0 * s.K
        ms, mr, hs, hr_ = [], [], [], []
        for d in range(s.D):
            if s.on_total[d] < 600.0 or (d < s.M and s.hostile[d]):
                continue
            a, b = s.sent[d] / s.on_total[d], s.recv[d] / s.on_total[d]
            if d < s.M:
                if s.cls[d] == OPEN:
                    a, b = a + dht_out, b + dht_in
                ms.append(a)
                mr.append(b)
            else:
                hs.append(a)
                hr_.append(b)
        tot_kb = sum(s.kb) or 1.0
        on_s = sum(s.on_total[d] for d in range(s.D)) or 1.0
        def mean(x):
            return round(sum(x) / len(x), 1) if x else None
        def mx(x):
            return round(max(x), 1) if x else None
        L = s.lat
        res = {
            'mode': 'swarm', 'case': A.case, 'seed': A.seed, 'members': s.S, 'pool': s.M, 'heads': s.H,
            'swarms_per_device': s.K, 'hostile': A.hostile, 'hostile_nets': A.hostile_nets,
            'hostile_age_days': A.hostile_age, 'loss': A.loss, 'slow': A.slow, 'churn': A.churn,
            'diurnal': A.diurnal, 'geo': A.geo, 'bands': A.bands, 'region': A.region if A.geo else None,
            'classes': A.classes, 'spread': A.spread, 'degree': A.degree,
            'hostile_variants': [v for v, on in (('dead', A.hostile_dead), ('high', A.hostile_high)) if on],
            'stopped_early': s.stopped_early,
            'timers': {'period_ms': A.period_ms, 'probe_timeout_ms': A.probe_timeout_ms, 'tmin_s': round(s.tmin, 2),
                       'tmax_s': round(s.tmax, 2), 'batch_ms': A.batch_ms, 'fanout': A.fanout,
                       'passive': A.passive, 'obs_cap': A.obs_cap, 'n_dir': A.n_dir, 'keep_s': A.keep_s,
                       'obs_swarm': A.obs_swarm, 'obs_net': A.obs_net, 'probe': A.probe, 'dead_rule': A.dead_rule,
                       'sync_records': A.sync_records, 'again_s': A.again_s, 'regraft': A.regraft, 'head': A.head, 'cut_rule': A.cut_rule,
                       'others_rule': A.others_rule, 'probe_tries': s.tries, 'dead_floor_s': round(s.floor, 3),
                       'answer_cap_s': s.anscap, 'ping_gap': s.gap},
            'minutes': A.minutes, 'warmup_s': A.warmup_s, 'sim_s': round(t, 1), 'wall_s': round(wall, 1),
            'events': s.nev, 'trace': '%016x' % s.trace,
            'SIM-I1 DIR-I1 leave': {'goodbye': summ(L['leave_goodbye'], s.tmo['leave_goodbye']),
                                    'crash': summ(L['leave_crash'], s.tmo['leave_crash'])},
            'SIM-I2 DIR-I1 arrival': {'every_ranked_head': summ(L['arrival_all'], s.tmo['arrival_all']),
                                      'first_ranked_head': summ(L['arrival_first']),
                                      'from_online': summ(L['arrival_from_online'])},
            'SIM-I5 false removals an hour': round(c['false_removal'] / hours / s.K, 2) if hours else None,
            'false DEAD an hour': round(c['false_dead'] / hours / s.K, 2) if hours else None,
            'false SUSPECT an hour': round(c['false_suspect'] / hours / s.K, 2) if hours else None,
            'SIM-I6 DIR-I2 bytes a second': {'member_sent_mean': mean(ms), 'member_recv_mean': mean(mr),
                                             'member_sent_max': mx(ms), 'member_recv_max': mx(mr),
                                             'head_sent_mean': mean(hs), 'head_recv_mean': mean(hr_),
                                             'head_sent_max': mx(hs), 'head_recv_max': mx(hr_),
                                             'dht_by_formula_out_in': [round(dht_out, 1), round(dht_in, 1)],
                                             'members_counted': len(ms)},
            'bytes by frame (share)': {KN[i]: round(v / tot_kb, 4) for i, v in enumerate(s.kb) if v},
            'bytes a device-second by frame': {KN[i]: round(v / on_s, 1) for i, v in enumerate(s.kb) if v},
            'SIM-I7 cards a head': {'max_all_swarms': s.cards_max, 'view_max_a_block': s.view_max,
                                    'top_union_max_a_block': s.pres_max},
            'SIM-I8 DIR-I29 sessions': {'member_max': s.sess_max_m, 'head_max': s.sess_max_h,
                                        'samples_over_n_dir': s.sess_over},
            'SIM-I9 heads with >= 8 honest cards (share of head-minutes)':
                round(c['h8_ok'] / c['h8_n'], 4) if c['h8_n'] else None,
            'SIM-I10 DIR-I16 honest members with an empty active view (share of samples)':
                round(c['empty_view_samples'] / c['node_samples'], 5) if c['node_samples'] else None,
            'SIM-I11 DIR-I17 a fresh card at 99% of the honest members': summ(s.spread_lat, c['spread_incomplete']),
            'attacker held': {'identities': len(s.hlist), 'networks': A.hostile_nets if s.hlist else 0,
                              'age_days': A.hostile_age,
                              'share_of_honest_active_slots': round(c['att_slots'] / c['honest_slots'], 4)
                              if c['honest_slots'] else None,
                              'share_of_head_sources': round(c['att_src'] / c['srcs'], 4) if c['srcs'] else None,
                              'share_of_head_top_cards': round(c['att_pres'] / c['pres_n'], 4) if c['pres_n'] else None},
            'counts': {k: v for k, v in c.items() if k not in ('h8_ok', 'h8_n', 'node_samples', 'att_slots',
                                                              'honest_slots', 'att_src', 'srcs', 'att_pres', 'pres_n')},
            'by_local_hour': {str(h): {'leave_p99': summ([x for x in v['leave'] if x < TMO],
                                                         sum(1 for x in v['leave'] if x >= TMO)).get('p99'),
                                       'arrival_p99': summ([x for x in v['arrival'] if x < TMO],
                                                           sum(1 for x in v['arrival'] if x >= TMO)).get('p99'),
                                       'n': len(v['leave']) + len(v['arrival'])}
                              for h, v in sorted(s.byhour.items())},
            'SIM-I16 share of a TOP within 40 ms by local hour': {str(b): round(e[0] / e[1], 4)
                                                                  for b, e in sorted(s.share40.items()) if e[1]},
            'checks': dict(s.chk), 'rss_max_bytes': s.rss_max, 'mem_estimate_bytes': mem_estimate(A),
        }
        return res


# ============================================== modes domains and topk ===============================================
class World:
    pass


def build_world(A, R, geo):
    """100k members: a city (geo) or one of 36 equal regions, a device class (chainsim's), a run of blocks placed
    least-covered first in the member's region, an ASN (Zipf over --asns, each ASN in one region), online or not."""
    W = World()
    n = A.members
    cw = [c[4] for c in CITIES]
    W.geo = geo
    if geo:
        W.cm = city_ms()
        creg = [region_of(i, A.bands) for i in range(len(CITIES))]
        regs = sorted(set(creg))
        rw = {g: 0.0 for g in regs}
        for i, g in enumerate(creg):
            rw[g] += cw[i]
    else:
        regs = list(range(FLAT_REGIONS))
        rw = {g: 1.0 for g in regs}
    ccum, acc_ = [], 0.0
    for x in cw:
        acc_ += x
        ccum.append(acc_)
    # ASNs: the region's biggest first (one each, by the region's weight), the rest drawn by the regions' weights
    asn_reg = {}
    order = sorted(regs, key=lambda g: -rw[g])
    for r, g in enumerate(order[:A.asns]):
        asn_reg[r + 1] = g
    rlist, rcum = [], []
    for g in regs:
        acc_ = (rcum[-1] if rcum else 0.0) + rw[g]
        rlist.append(g)
        rcum.append(acc_)
    for r in range(len(asn_reg) + 1, A.asns + 1):
        asn_reg[r] = rlist[bisect.bisect_left(rcum, R.random() * rcum[-1])]
    per = {g: [] for g in regs}
    for r in sorted(asn_reg):
        per[asn_reg[r]].append(r)
    acum = {}
    for g, rs in per.items():
        c, a = [], 0.0
        for r in rs:
            a += 1.0 / r ** A.zipf
            c.append(a)
        acum[g] = (rs, c)
    W.regs = regs
    hon = share_on(A.hour, A.diurnal) if A.diurnal else ON_H / (ON_H + OFF_H)
    W.city, W.region, W.acc, W.ms, W.up, W.first, W.last, W.asn, W.young, W.online, W.key, W.load = \
        [], [], [], [], [], [], [], [], [], [], [], []
    cov = {g: [0] * UNITS for g in regs}
    kcum, a = [], 0.0
    for cl in CLASSES:
        a += cl[1]
        kcum.append(a)
    for i in range(n):
        if geo:
            c = bisect.bisect_left(ccum, R.random() * ccum[-1])
            g = creg[c]
        else:
            c = 0
            g = R.randrange(FLAT_REGIONS)
        cl = CLASSES[min(len(CLASSES) - 1, bisect.bisect_left(kcum, R.random() * kcum[-1]))]
        L = max(1, min(UNITS, int(cl[2] // UNIT_GB)))
        cg = cov[g]
        best, bk = 0, None
        for s0 in range(0, UNITS - L + 1):
            k = (-sum(cg[s0:s0 + L]), R.random())
            if bk is None or k > bk:
                bk, best = k, s0
        for u in range(best, best + L):
            cg[u] += 1
        rs, cc = acum[g]
        W.city.append(c)
        W.region.append(g)
        W.acc.append(R.uniform(*ACC_MS))
        W.ms.append(cl[3] * R.uniform(0.85, 1.15))
        W.up.append(R.uniform(*cl[4]))
        W.first.append(best)
        W.last.append(best + L - 1)
        W.asn.append(rs[min(len(rs) - 1, bisect.bisect_left(cc, R.random() * cc[-1]))] if rs else 0)
        W.young.append(1 if R.random() < YOUNG_HONEST else 0)
        W.online.append(1 if R.random() < hon else 0)
        W.key.append(R.getrandbits(63))
        W.load.append(R.choice((0, 0, 0, 1, 1, 2)))   # chainsim's C-02 loads, fixed a member here
    # round 552 (open item 33 (d); 9a.13): a member's NET (03.2's /24 or /48) is its home, not its ASN: within each (ASN,
    # city) the devices are grouped into homes of 1 (80%), 2 (15%) or 3 (5%) devices, from a stream of their own (the world's
    # other draws unchanged). Named: a CGNAT pool shared by many homes, and two homes of one ISP in one /24, are not
    # modelled (at DeepNile's density a city ISP's /24 holds well under one member).
    NR = random.Random(A.seed * 1000003 + 552)
    homes = {}
    for i in range(n):
        homes.setdefault((W.asn[i], W.city[i] if geo else W.region[i]), []).append(i)
    W.net, nid = [0] * n, 0
    for hk_ in sorted(homes):
        g_ = homes[hk_]
        NR.shuffle(g_)
        j = 0
        while j < len(g_):
            r_ = NR.random()
            for i in g_[j:j + (1 if r_ < 0.80 else (2 if r_ < 0.95 else 3))]:
                W.net[i] = nid
                j += 1
            nid += 1
    W.swarm = {}
    for i in range(n):
        if W.online[i]:
            for b in range(W.first[i], W.last[i] + 1):
                W.swarm.setdefault((W.region[i], b), []).append(i)
    return W


def top16(W, members, tg, n=TOP_N, net=None):
    """03.8's TOP: by XOR to the target, at most 2 a network and 1 young key a network (NET = the ASN here)."""
    net = net or W.asn
    key = W.key
    out, pn, py = [], {}, {}
    k = 4 * n
    while True:
        c = heapq.nsmallest(k, members, key=lambda i: key[i] ^ tg)
        out, pn, py = [], {}, {}
        for i in c:
            nt = net[i]
            if pn.get(nt, 0) >= 2 or (W.young[i] and py.get(nt, 0) >= 1):
                continue
            if W.young[i]:
                py[nt] = 1
            pn[nt] = pn.get(nt, 0) + 1
            out.append(i)
            if len(out) == n:
                return out
        if k >= len(members):
            return out
        k *= 4


def capped(W, order, n, net=None):
    net = net or W.asn   # round 552: topk passes the member's NET (its home); domains keeps the ASN (DIR-I5's domain)
    out, pn, py = [], {}, {}
    for i in order:
        nt = net[i]
        if pn.get(nt, 0) >= 2 or (W.young[i] and py.get(nt, 0) >= 1):
            continue
        if W.young[i]:
            py[nt] = 1
        pn[nt] = pn.get(nt, 0) + 1
        out.append(i)
        if len(out) == n:
            break
    return out


def run_domains(A):
    t0 = time.time()
    R = random.Random(A.seed)
    W = build_world(A, R, A.geo)
    n = A.members
    pairs = {}
    for i in range(n):
        for b in range(W.first[i], W.last[i] + 1):
            e = pairs.setdefault((W.region[i], b), [0, {}])
            e[0] += 1
            if W.online[i]:
                e[1][W.asn[i]] = e[1].get(W.asn[i], 0) + 1
    no_online, single, breaking = 0, 0, {}
    for k, e in pairs.items():
        if not e[1]:
            no_online += 1
        elif len(e[1]) == 1:
            single += 1
            a = next(iter(e[1]))
            breaking[a] = breaking.get(a, 0) + 1
    missing = sum(1 for g in W.regs for b in range(UNITS) if (g, b) not in pairs)
    # 03.8's view rule: a head's 32 a block keep 2 networks when the union holds 2 (sampled heads)
    view_single = view_empty = views = 0
    ccum, a = [], 0.0
    for c in CITIES:
        a += c[4]
        ccum.append(a)
    for _ in range(A.heads):
        hk = R.getrandbits(63)
        if W.geo:
            hc = bisect.bisect_left(ccum, R.random() * ccum[-1])
            g = region_of(hc, A.bands)
            hacc = R.uniform(*ACC_MS)
        else:
            g = R.randrange(FLAT_REGIONS)
        for b in range(UNITS):
            sw = W.swarm.get((g, b), [])
            views += 1
            if not sw:
                view_empty += 1
                continue
            u = set()
            for sl in range(SALTS):
                u.update(top16(W, sw, mix64(hk * 31 + sl) & M63))
            if W.geo:
                order = sorted(u, key=lambda i: W.cm[hc][W.city[i]] + W.acc[i] + hacc)
            else:
                order = sorted(u, key=lambda i: W.key[i] ^ hk)
            v = capped(W, order, VIEW_N)
            if len(set(W.asn[i] for i in v)) <= 1:
                view_single += 1
    asn_count = {}
    for i in range(n):
        asn_count[W.asn[i]] = asn_count.get(W.asn[i], 0) + 1
    regsize = {}
    rtop = {}
    for i in range(n):
        g = W.region[i]
        regsize[g] = regsize.get(g, 0) + 1
        rtop.setdefault(g, {})
        rtop[g][W.asn[i]] = rtop[g].get(W.asn[i], 0) + 1
    worst = max(breaking.items(), key=lambda kv: kv[1]) if breaking else None
    fail = no_online + single + missing
    return {'mode': 'domains', 'case': A.case, 'seed': A.seed, 'members': n, 'online': sum(W.online),
            'geo': W.geo, 'bands': A.bands, 'diurnal': A.diurnal, 'hour_local': A.hour if A.diurnal else None,
            'regions': len(W.regs), 'asns': A.asns, 'zipf': A.zipf,
            'region_block_pairs': len(W.regs) * UNITS,
            'pairs_no_holder_at_all': missing, 'pairs_no_holder_online': no_online,
            'pairs_one_asn_only': single, 'asns_whose_loss_breaks_a_pair': len(breaking),
            'worst_asn': {'asn': worst[0], 'pairs': worst[1]} if worst else None,
            'largest_asn_share_of_all': round(max(asn_count.values()) / n, 4),
            'largest_asn_share_in_a_region_max': round(max(max(v.values()) / regsize[g] for g, v in rtop.items()), 4),
            'smallest_region_members': min(regsize.values()),
            'SIM-I13 DIR-I5': {'failures': fail, 'ok': fail == 0},
            'view_rule (03.8)': {'views': views, 'one_network_only': view_single, 'empty': view_empty},
            'wall_s': round(time.time() - t0, 1)}


def wire_ms(up):
    return ROW_BYTES * 8 / (up * 1000.0)


def chain_dp(W, ucity, uacc, uwire, starts, top):
    """chainsim's one step over a DAG of blocks: user -> runs of blocks on members -> user. Members sit on city
    points, so a hop = the cities' one-way + both access delays and the per-city minimum makes it exact.
    starts[v]: members that may start a run at block v; top(m, v): the last block m may compute from v."""
    INF = float('inf')
    C = len(CITIES)
    CM = W.cm
    ends = [None] * (UNITS + 1)
    out = [INF] * C
    out[ucity] = uacc + uwire
    for v in range(UNITS):
        if v > 0:
            e = ends[v]
            if not e:
                return INF
            out = [INF] * C
            for m, c in e.items():
                x = c + W.acc[m] + W.wire[m]
                ci = W.city[m]
                if x < out[ci]:
                    out[ci] = x
        live = [(ci, o) for ci, o in enumerate(out) if o < INF]
        inc = [min(o + CM[ci][c2] for ci, o in live) for c2 in range(C)]
        for m in starts[v]:
            base = inc[W.city[m]] + W.acc[m]
            cm = W.cms[m]
            for wv in range(v + 1, top(m, v) + 2):
                cost = base + cm * (wv - v)
                d_ = ends[wv]
                if d_ is None:
                    d_ = ends[wv] = {}
                if cost < d_.get(m, INF):
                    d_[m] = cost
    e = ends[UNITS]
    if not e:
        return INF
    best = INF
    for m, c in e.items():
        x = c + W.acc[m] + W.wire[m] + CM[W.city[m]][ucity] + uacc
        if x < best:
            best = x
    return best


def run_topk(A):
    t0 = time.time()
    R = random.Random(A.seed)
    W = build_world(A, R, True)   # topk always places members on the city table (9a.2)
    n = A.members
    W.wire = [wire_ms(u) for u in W.up]
    W.cms = [W.ms[i] * LAYERS_A_UNIT * (1 + LOAD_X * W.load[i]) for i in range(n)]
    holders = [[] for _ in range(UNITS)]
    for i in range(n):
        if W.online[i]:
            for b in range(W.first[i], W.last[i] + 1):
                holders[b].append(i)
    ccum, a = [], 0.0
    for c in CITIES:
        a += c[4]
        ccum.append(a)
    rx, rl, share40, sharev40, fallback, below = [], [], [], [], 0, 0
    NETS = W.net if A.net == 'home' else W.asn   # round 552: the caps' NET (33 (d))
    KCH = A.chooser_k                              # round 552: the chooser's candidates a block (chain-spec 8's K)
    MR = random.Random(A.seed * 7919 + 5520)        # round 552: --top mixed's sources and their measures, a stream apart
    over_net = 0                                    # SIM-C16: a view holding more than 2 of one NET
    def swarm_of(g_, b_):
        return W.swarm.get((g_, b_)) or holders[b_]
    def full_top(m, v):
        return W.last[m]
    for _ in range(A.chains):
        hc = bisect.bisect_left(ccum, R.random() * ccum[-1])
        hacc = R.uniform(*ACC_MS)
        hup = R.uniform(5, 40)   # chainsim's user upload
        hk = R.getrandbits(63)
        g = region_of(hc, A.bands)
        def owd(i):
            return W.cm[hc][W.city[i]] + W.acc[i] + hacc
        vx, vl = [], []
        n40 = nn = 0
        nxt = [set() for _ in range(UNITS)]   # --top mixed: the next-block halves the sources of earlier blocks sent
        for b in range(UNITS):
            sw = W.swarm.get((g, b))
            if not sw:
                sw = holders[b]   # no holder in the region: region 0 (named: all holders of the block)
                fallback += 1
            u = nxt[b]
            for sl in range(SALTS):
                tg = mix64(hk * 0x9E3779B97F4A7C15 + sl * 7919) & M63
                if A.top != 'mixed':
                    u.update(top16(W, sw, tg, net=NETS))
                    continue
                u.update(top16(W, sw, tg, n=TOP_N // 2, net=NETS))   # G.5 (g): the first 8 by salted XOR
                src = sw[MR.randrange(len(sw))]                       # the head's source for this block and salt
                nb = W.last[src] + 1                                  # its next block: after its own run
                if nb < UNITS:
                    cs, sa = W.city[src], W.acc[src]
                    tm = {m: (W.cm[cs][W.city[m]] + sa + W.acc[m]) * max(0.3, MR.gauss(1.0, 0.05))
                          for m in swarm_of(g, nb)}                    # field 12: the source's own measures, 5% error
                    nxt[nb].update(capped(W, sorted(tm, key=tm.get), TOP_N // 2, NETS))   # its best 8, 2 a network
            n40 += sum(1 for i in u if owd(i) <= 40.0)
            nn += len(u)
            meas = {i: owd(i) * max(0.3, R.gauss(1.0, 0.05)) for i in u}   # the head's pings: 5% error (chainsim)
            vx.append(capped(W, sorted(u, key=lambda i: meas[i]), KCH, NETS))
            vl.append(capped(W, heapq.nsmallest(4 * KCH, sw, key=owd), KCH, NETS))
            pn_ = {}
            for i in vx[-1]:
                pn_[NETS[i]] = pn_.get(NETS[i], 0) + 1
            over_net += any(c > 2 for c in pn_.values())
        share40.append(n40 / nn if nn else 0.0)
        sharev40.append(sum(1 for v in vx for i in v if owd(i) <= 40.0) / max(1, sum(len(v) for v in vx)))
        uw = wire_ms(hup)
        best = chain_dp(W, hc, hacc, uw, holders, full_top)
        for views, out in ((vx, rx), (vl, rl)):
            sets = [set(v) for v in views]
            def top(m, v, sets=sets):
                u = v
                while u + 1 <= W.last[m] and m in sets[u + 1]:
                    u += 1
                return u
            c = chain_dp(W, hc, hacc, uw, views, top)
            r = c / best if best < float('inf') else float('inf')
            if r < 1.0 - 1e-9:
                below += 1   # SIM-C7: a chain from a subset can never beat the best over all
            out.append(r)
    def st_(rs):
        f = [r for r in rs if r < float('inf')]
        return {'within_5pct': round(sum(1 for r in rs if r <= 1.05) / len(rs), 4) if rs else None,
                'ratio_p50': round(pct(f, .5), 4) if f else None, 'ratio_p95': round(pct(f, .95), 4) if f else None,
                'ratio_max': round(max(f), 4) if f else None, 'no_chain': len(rs) - len(f)}
    sx = st_(rx)
    return {'mode': 'topk', 'case': A.case, 'seed': A.seed, 'members': n, 'online': sum(W.online), 'bands': A.bands,
            'diurnal': A.diurnal, 'hour_local': A.hour if A.diurnal else None, 'chains': A.chains,
            'TOP by XOR (03.8)': sx, 'TOP by true latency (an oracle)': st_(rl),
            'SIM-I14 DIR-I6': {'within_5pct': sx['within_5pct'], 'ok': (sx['within_5pct'] or 0) >= 0.95},
            'SIM-I16 share of a TOP within 40 ms': round(sum(share40) / len(share40), 4) if share40 else None,
            'share of a head view (32) within 40 ms': round(sum(sharev40) / len(sharev40), 4) if sharev40 else None,
            'blocks from region 0 (no holder in the region)': fallback,
            'model (round 552)': {'net': A.net, 'chooser_k': KCH, 'top': A.top},
            'checks': {'SIM-C7 a chosen chain better than the best': below, 'SIM-C16 a view over 2 of one NET': over_net},
            'wall_s': round(time.time() - t0, 1)}


# ============================================== DIR-I4: the price list (analytic) ====================================
def price_list(rate):
    measured = rate > 0
    r = rate if measured else 15.0   # NOT VERIFIED: 03.3's prediction (10-25 Argon2id a second on one core) until
    # `mt-card rate2` runs on this PC idle
    d = int(round(math.log2(480.0 * r)))
    mean = 2 ** d / r
    dobs = max(0, int(round(math.log2(1.0 * r))))
    return {'argon2id_a_second_one_core': r, 'rate_measured': measured, 'D_MIN_NET': d,
            'one_identity_mean_min': round(mean / 60.0, 1), 'one_identity_p99_min': round(mean * math.log(100) / 60, 1),
            'core_hours_1000_identities': round(1000 * mean / 3600.0, 1), 'D_OBS_NET': dobs,
            'day_identity_mean_s': round(2 ** dobs / r, 2),
            'reads': 'a flood brake, never the Sybil rule (DIR-I30: caps by network and young keys)'}


# ============================================== the pass rules (plan 03.1's table) ===================================
def rules(case, R):
    out = {}
    def chk(name, v, ok):
        out[name] = {'value': v, 'pass': bool(ok)}
    c = (case or '').upper()
    if R.get('mode') == 'swarm':
        lv, ar = R['SIM-I1 DIR-I1 leave'], R['SIM-I2 DIR-I1 arrival']['every_ranked_head']
        g, cr = lv['goodbye'], lv['crash']
        p99 = max(num(g.get('p99', 0)), num(cr.get('p99', 0)))
        fr = R['SIM-I5 false removals an hour']
        if c in ('SS1', 'SS2', 'SS3', 'SS8'):
            chk('DIR-I1 leave p99 <= 30 s', p99, p99 <= 30)
            chk('DIR-I1 arrival p99 <= 30 s', ar.get('p99'), num(ar.get('p99', 0)) <= 30)
        if c == 'SS1':
            chk('a goodbye gone at every ranked head <= 1 s (max)', g.get('max'), num(g.get('max', 0)) <= 1.0)
            chk('a crash <= 5 s p95', cr.get('p95'), num(cr.get('p95', 0)) <= 5.0)
        if c == 'SS2':
            chk('false removals <= 1 an hour a swarm', fr, fr is not None and fr <= 1)
        if c == 'SS3' and R['hostile'] <= 0.2 + 1e-9:
            chk('false removals <= 5 an hour', fr, fr is not None and fr <= 5)
            h8 = R['SIM-I9 heads with >= 8 honest cards (share of head-minutes)']
            chk('every head >= 8 honest cards 99% of minutes', h8, h8 is not None and h8 >= 0.99)
        if c == 'SS3' and R['hostile'] > 0.2 + 1e-9:
            out['no pass rule at this share'] = {'value': R['attacker held'], 'pass': True}
        if c == 'SS4':
            chk('a crash <= 5 s p95 (D-03)', cr.get('p95'), num(cr.get('p95', 0)) <= 5.0)
            chk('a crash <= 30 s max', cr.get('max'), num(cr.get('max', 0)) <= 30.0)
            chk('an arrival at every ranked head <= 2 s p95 (D-01)', ar.get('p95'), num(ar.get('p95', 0)) <= 2.0)
        if c == 'SS5':
            b = R['SIM-I6 DIR-I2 bytes a second']
            chk('mean sent <= 12,500 B/s', b['member_sent_mean'], (b['member_sent_mean'] or 0) <= 12500)
            chk('mean received <= 12,500 B/s', b['member_recv_mean'], (b['member_recv_mean'] or 0) <= 12500)
            chk('the busiest <= 2x', [b['member_sent_max'], b['member_recv_max']],
                max(b['member_sent_max'] or 0, b['member_recv_max'] or 0) <= 25000)
            chk('a head <= 512 cards', R['SIM-I7 cards a head']['max_all_swarms'],
                R['SIM-I7 cards a head']['max_all_swarms'] <= 512)
            se = R['SIM-I8 DIR-I29 sessions']
            chk('DIR-I29 sessions <= N_DIR', se, max(se['member_max'], se['head_max']) <= R['timers']['n_dir'])
        if c == 'SS8':
            bh = R['by_local_hour'].get('3', {})
            chk('at 03:00 local: DIR-I1 p99 <= 30 s', bh, num(bh.get('leave_p99') or 0) <= 30 and
                num(bh.get('arrival_p99') or 0) <= 30 and bh.get('n', 0) > 0)
            out['the 40 ms share of TOP by hour'] = {'value': R['SIM-I16 share of a TOP within 40 ms by local hour'],
                                                     'pass': True}
    elif R.get('mode') == 'domains':
        if c in ('SS6', 'SS8'):
            chk('DIR-I5: no ASN down leaves a block of a region without a holder', R['SIM-I13 DIR-I5'],
                R['SIM-I13 DIR-I5']['ok'])
    elif R.get('mode') == 'topk':
        if c == 'SS7':
            chk('DIR-I6: within 5% of the best in >= 95% of chains', R['SIM-I14 DIR-I6']['within_5pct'],
                R['SIM-I14 DIR-I6']['ok'])
        if c == 'SS8':
            out['the share of TOP within 40 ms'] = {'value': R['SIM-I16 share of a TOP within 40 ms'], 'pass': True}
    model = [v for k, v in (R.get('checks') or {}).items()]
    out['the model\'s own checks all zero'] = {'value': R.get('checks'), 'pass': all(v == 0 for v in model)}
    return out


# ============================================== arguments, the self-check, main ======================================
def parse_args(argv=None):
    ap = argparse.ArgumentParser(description='swarmsim: the directory simulated (directory-spec 9a, plan 03.1)')
    a = ap.add_argument
    a('--mode', choices=['swarm', 'domains', 'topk'], default='swarm')
    a('--members', type=int, default=0, help='0: 600 in mode swarm, 100,000 in domains and topk')
    a('--hostile', type=float, default=0.0, help='the colluders\' share of a swarm\'s identities')
    a('--hostile-nets', type=int, default=3)
    a('--hostile-age', type=float, default=0.0, help='days; under 3 the colluders are young keys')
    a('--hostile-dead', action='store_true', help='colluders sign DEAD at once instead of SUSPECT (a variant)')
    a('--hostile-high', action='store_true', help='colluders always ask NEIGHBOR with high priority (a variant)')
    a('--announce-x', type=float, default=10.0, help='colluders announce this many times the honest announces')
    a('--loss', type=float, default=0.0)
    a('--slow', type=float, default=0.0)
    a('--churn', choices=['base', 'd06', 'none'], default='base')
    a('--diurnal', action='store_true')
    a('--geo', action='store_true')
    a('--bands', type=int, choices=[1, 3], default=1, help='3: each UTC strip split in three latitude bands')
    a('--region', type=int, default=15, help='swarm --geo: the strip (13 + UTC offset); 15 = UTC+2')
    a('--band', type=int, default=-1, help='swarm --geo --bands 3: the band (default: the strip\'s biggest city\'s)')
    a('--classes', default='15,45,40', help='open,cone,strict shares')
    a('--swarms-per-device', type=int, default=1)
    a('--observers', type=float, default=0.0, help='observer subscriptions a member; H = observers x members / 3')
    a('--heads', type=int, default=50)
    a('--minutes', type=float, default=60.0)
    a('--warmup-s', type=float, default=300.0)
    a('--seed', type=int, default=1)
    a('--spread', choices=['lazy', 'plumtree'], default='lazy')
    a('--period-ms', type=float, default=500.0)
    a('--probe-timeout-ms', type=float, default=200.0)
    a('--suspicion-mult', type=float, default=4.0)
    a('--suspicion-max-s', type=float, default=20.0)
    a('--batch-ms', type=float, default=50.0)
    a('--fanout', type=int, default=5, help='the active view\'s size (the fanout of every flood and IHAVE)')
    a('--passive', type=int, default=30)
    a('--degree', choices=['ticket', 'alive', 'oracle'], default='ticket',
      help='ticket: the freshest accusing ticket\'s degree (G.5 (b), today\'s); alive: X\'s degree as its last ALIVE said '
      '(03.6 as first written); oracle: its degree now (a bound)')
    a('--probe-tries', type=int, default=2, help='--probe 5a4: PINGs before a SUSPECT (5a.4: 2; 3 a trial, round 363)')
    a('--probe', choices=['5a4', 'first'], default='5a4',
      help='5a4: two PINGs, each the session\'s own trip + 200 ms (5a.4, today\'s); first: one PING of 200 ms (17 Nov)')
    a('--dead-rule', choices=['g5c', 'first'], default='g5c',
      help='g5c: a DEAD counts as its signer\'s accusation, an accuser\'s forwarding budget (G.5 (c), today\'s); first: a '
      'DEAD from one ticket holder is DEAD at once, no budget (17 Nov)')
    a('--sync-records', type=int, default=16, help='5a.6 (d2): records a SYNC carries each way, each kind; 0: none (17 Nov)')
    a('--cut-rule', choices=['5a8', 'first'], default='5a8', help='5a8: X cuts an accuser off when refuted 8 times or more and '
      'over 3%% of the PINGs it sent X in the hour (5a.8, today\'s); first: refuted twice in an hour (17 Nov)')
    a('--others-rule', choices=['two', 'own', 'flag'], default='two', help='two: an accuser named in two of X\'s refutations '
      'in an hour counts nothing about X anywhere for an hour (5a, v9.6e\'s); own: only once X cut it off by its own rule, '
      'known everywhere at once (round 363\'s stand-in); flag: only where a node took X\'s refuting ALIVE that flags it, '
      'until that ALIVE\'s own time + 1 hour (5a.16, round 369)')
    a('--dead-floor-s', type=float, default=0.0, help='5a.16 (4) (round 369): DEAD at once by the confirmations never sooner '
      'than this after the node took the member SUSPECT; 0: none (v9.6e\'s); negative: the suspicion timer\'s Tmin')
    a('--answer-cap-s', type=float, default=0.0, help='5a.17 (round 372): an ACK of our PING to X at most this long after it '
      'is X\'s answer; a late one teaches X\'s answer time, and the probe\'s last PING waits for it; 0: off (v9.6g\'s)')
    a('--ping-gap', type=float, default=1.0, help='open item 34 (l) (round 372, measured only; with --answer-cap-s): a '
      'probe\'s PING k + 1 (k >= 2) sent this share of PING k\'s timeout after it (1: 5a.4\'s; 0: the third with the second)')
    a('--head', choices=['038', 'today'], default='038', help='a head\'s rules: 038, the model\'s 17 Nov reading of 03.8 '
      '(SAMPLE to the entries only, 8 entries from 4 networks; hiding a card 30 s old, 3 in 10 minutes; a replaced source\'s '
      'lists kept for every salt); today, 5.1 (entries at most 2 of one network), 5c.1 (the draw also to the current sources '
      'and up to 4 ranked members), G.5 (f) (hiding per source: over 25%% of 4 or more cards the other two list, 60 s old, '
      '3 checks in a row) and 5c.4 (1) (a replaced source\'s list kept only for a salt no other source answers)')
    a('--regraft', action='store_true', help='5b.4 (round 558): when no other announcer is left, the last one is GRAFTed a '
      'second time, once, after its 500 ms (mt-node v9.5t); off: the card given up after the first (the model before 558)')
    a('--again-s', type=float, default=0.0, help='5a.15 (2b): a record first seen this long before, sent again, is answered '
      '(30: v9.6d); 0: not (v9.6c)')
    a('--obs-cap', type=int, default=24, help='observers a device serves at once, all swarms (G.5 (e): 24)')
    a('--obs-swarm', type=int, default=6, help='observers a swarm (G.5 (e): 6)')
    a('--obs-net', type=int, default=2, help='observers of one network a swarm (5c: 2)')
    a('--n-dir', type=int, default=96)
    a('--keep-s', type=float, default=25.0, help='the link\'s KEEP interval on a directory session (G.5 (d): 25 s for an '
      'idle datagram-only session, mt-node.cpp; 1: a session with a stream); 0: not counted')
    a('--nets', type=int, default=300, help='honest networks (NET) in a swarm, Zipf(1)')
    a('--start-hour', type=float, default=12.0, help='mode swarm: the local hour at t = 0')
    a('--utc-offset', type=float, default=2.0, help='mode swarm without --geo: the members\' UTC offset')
    a('--hour', type=float, default=3.0, help='domains, topk with --diurnal: the local hour of the snapshot')
    a('--asns', type=int, default=2000)
    a('--zipf', type=float, default=1.0)
    a('--chains', type=int, default=1000)
    a('--net', choices=['home', 'asn'], default='home', help='topk (round 552): the NET of the caps (2 a network, 1 young '
      'key a network): home, the member\'s home (03.2\'s /24 or /48); asn, the ASN over a UTC strip (the model before 552)')
    a('--chooser-k', type=int, default=16, help='topk (round 552): the chooser\'s candidates a block, the head\'s best by '
      'its measured trip (chain-spec 8\'s K = 16; 32: the whole view, the model before 552)')
    a('--top', choices=['xor', 'mixed'], default='xor', help='topk (round 552): a source\'s TOP: xor, 16 by salted XOR '
      '(today\'s spec); mixed, decision 114 G.5 (g): 8 by XOR and the source\'s 8 best measured next-block members')
    a('--argon-rate', type=float, default=0.0, help='measured Argon2id a second on one core (mt-card rate2)')
    a('--mem-max-gb', type=float, default=2.0)
    a('--max-wall-s', type=float, default=0.0, help='mode swarm: stop after this many seconds of wall time and '
      'report what was reached (stopped_early); 0: no bound')
    a('--trace-file', default='', help='mode swarm (round 554): a JSON line for each false removal and each leave over its '
      'rule or timed out, with the drops\' call paths and the sources\' states (read-only: the run\'s trace hash unchanged)')
    a('--case', default='')
    a('--json', default='')
    a('--quiet', action='store_true')
    a('--selfcheck', action='store_true')
    A = ap.parse_args(argv)
    if not A.members:
        A.members = 600 if A.mode == 'swarm' else 100000
    return A


def run(A, force=()):
    est = mem_estimate(A)
    lim = mem_limit(A)
    if est > lim:
        raise MemoryBound('the estimate %.2f GB is over the bound %.2f GB: refused (9a.8)' % (est / 1e9, lim / 1e9))
    if A.mode == 'swarm':
        R = SwarmSim(A, force).run(A.quiet)
    elif A.mode == 'domains':
        R = run_domains(A)
    else:
        R = run_topk(A)
    R['SIM-I15 DIR-I4 price list'] = price_list(A.argon_rate)
    if A.case:
        R['rules'] = rules(A.case, R)
    return R


def selfcheck():
    """SC1-SC18: the model's own checks (9a.6), each a few seconds at most."""
    res = []
    def rep(name, ok, what):
        res.append(ok)
        print('%s %s: %s' % ('PASS' if ok else 'FAIL', name, what), flush=True)
    base = ['--members', '40', '--heads', '5', '--minutes', '3', '--warmup-s', '60', '--quiet']
    t0 = time.time()
    a = run(parse_args(base + ['--seed', '1']))
    b = run(parse_args(base + ['--seed', '1']))
    c = run(parse_args(base + ['--seed', '2']))
    rep('SC1 determinism (one seed, one trace; DE0\'s rule)', a['trace'] == b['trace'] and a['trace'] != c['trace'],
        '%s %s %s' % (a['trace'], b['trace'], c['trace']))
    rep('SC2 the model\'s counters (SIM-C3, C4, C6, SIM-I12) zero', all(v == 0 for v in a['checks'].values()),
        str(a['checks']))
    # SC3: a forced goodbye and a forced crash of members ranked at heads, no churn, no loss
    A = parse_args(['--members', '60', '--heads', '8', '--minutes', '2', '--warmup-s', '90', '--churn', 'none',
                    '--quiet', '--seed', '3'])
    probe = SwarmSim(A)
    probe.t_end = 90.0
    probe.run()
    srcs = set(x for hv in probe.hv[0].values() for x in hv.src if x >= 0)
    ranked = sorted(set(k for hv in probe.hv[0].values() for k in hv.pres) - srcs)   # ranked, no head's source
    if len(ranked) >= 2:
        x, y = ranked[0], ranked[-1]
        r = run(A, force=[(100.0, x, True), (130.0, y, False)])
        g, cr = r['SIM-I1 DIR-I1 leave']['goodbye'], r['SIM-I1 DIR-I1 leave']['crash']
        rep('SC3 a goodbye gone at every ranked head <= 1 s; a crash gone <= 30 s',
            g.get('n') == 1 and num(g.get('max')) <= 1.0 and cr.get('n') == 1 and num(cr.get('max')) <= 30.0,
            'goodbye %s, crash %s' % (g, cr))
    else:
        rep('SC3 a goodbye and a crash', False, 'no ranked member after 90 s (%d)' % len(ranked))
    # SC4: the memory guard
    big = parse_args(['--members', '100000'])
    small = parse_args(['--members', '600'])
    try:
        run(big)
        ok = False
    except MemoryBound:
        ok = True
    rep('SC4 the memory guard refuses 100k members in mode swarm; 600 fits', ok and mem_estimate(small) < 2e9,
        'estimates %.1f GB and %.3f GB' % (mem_estimate(big) / 1e9, mem_estimate(small) / 1e9))
    # SC5: d06 churn: arrivals are measured
    d = run(parse_args(['--members', '40', '--heads', '6', '--minutes', '3', '--warmup-s', '60', '--churn', 'd06',
                        '--quiet', '--seed', '4']))
    ar = d['SIM-I2 DIR-I1 arrival']['every_ranked_head']
    rep('SC5 d06 churn: arrivals and leaves measured; the counters zero',
        (ar.get('n', 0) + ar.get('timeouts', 0)) > 0 and all(v == 0 for v in d['checks'].values()),
        'arrivals %s; leaves %s' % (ar, d['SIM-I1 DIR-I1 leave']))
    # SC6: mode domains, tiny
    m = run(parse_args(['--mode', 'domains', '--members', '3000', '--asns', '60', '--heads', '20', '--geo']))
    rep('SC6 mode domains runs; its outputs parse', 'SIM-I13 DIR-I5' in m and m['regions'] > 0,
        'DIR-I5 %s, %d regions, %.1f s' % (m['SIM-I13 DIR-I5'], m['regions'], m['wall_s']))
    # SC7: mode topk, tiny: a chain from a head's view never beats the best over all members
    k = run(parse_args(['--mode', 'topk', '--members', '3000', '--chains', '15', '--asns', '60']))
    rep('SC7 mode topk: no chosen chain below the best (SIM-C7)',
        k['checks']['SIM-C7 a chosen chain better than the best'] == 0 and k['TOP by XOR (03.8)']['within_5pct']
        is not None, 'xor %s; oracle %s' % (k['TOP by XOR (03.8)'], k['TOP by true latency (an oracle)']))
    # SC16 (round 552): topk's NET by home, the chooser's 16 and --top mixed: SIM-C7 and SIM-C16 zero; the old reading too
    k2 = run(parse_args(['--mode', 'topk', '--members', '3000', '--chains', '15', '--asns', '60', '--top', 'mixed']))
    k3 = run(parse_args(['--mode', 'topk', '--members', '3000', '--chains', '15', '--asns', '60', '--net', 'asn',
                         '--chooser-k', '32']))
    rep('SC16 topk: --top mixed and --net asn --chooser-k 32 run; no chosen chain below the best (SIM-C7); no view over 2 '
        'of one NET (SIM-C16)', all(all(v == 0 for v in x['checks'].values()) for x in (k, k2, k3)) and
        k2['model (round 552)']['top'] == 'mixed' and k3['model (round 552)']['chooser_k'] == 32,
        'mixed %s %s; asn,32 %s %s' % (k2['TOP by XOR (03.8)'], k2['checks'], k3['TOP by XOR (03.8)'], k3['checks']))
    # SC17 (round 554): the trace reads only: the same run with and without --trace-file has one event trace
    import tempfile
    tf = os.path.join(tempfile.gettempdir(), 'swarmsim-sc17-%d.jsonl' % os.getpid())
    t1 = run(parse_args(base + ['--seed', '2', '--loss', '0.05', '--trace-file', tf]))
    try:
        nrec = sum(1 for _ in open(tf, encoding='utf-8'))
        os.remove(tf)
    except OSError:
        nrec = -1
    t2 = run(parse_args(base + ['--seed', '2', '--loss', '0.05']))
    rep('SC17 --trace-file reads only (the event trace unchanged); its records written',
        t1['trace'] == t2['trace'] and nrec >= 0 and 'trace_file' not in t2,
        'traces %s %s; %d records (%s)' % (t1['trace'], t2['trace'], nrec, t1.get('trace_file')))
    # SC18 (round 558): 5b.4 on a node driven by hand (no event runs; each 500 ms's end called by hand)
    def sc18(regraft):
        zz = SwarmSim(parse_args(['--members', '12', '--heads', '1', '--minutes', '1', '--warmup-s', '0', '--churn', 'none',
                                  '--quiet', '--seed', '5'] + (['--regraft'] if regraft else [])))
        zz.EV = []
        for d in range(5):
            zz.online[d] = 1   # by hand: five members on (the node, three announcers, the card's key)
        Pn, a_, b_, c_, x_ = zz.nodes[0][0], 1, 2, 3, 4
        got = []
        def graft_(n, y, x, q):
            got.append(y)
        zz.graft = graft_   # the GRAFTs sent, by announcer (nothing is sent: the GOSSIP never comes)
        def end_():
            zz.t_graft_retry(Pn.d, 0, Pn.gen, x_, 1e9)
        zz.on_ihave(Pn.d, a_, 0, [(x_, 1e9)])
        end_(); end_(); end_()
        one = list(got)
        del got[:]
        Pn.want.pop(x_, None)
        zz.on_ihave(Pn.d, a_, 0, [(x_, 1e9)])
        zz.on_ihave(Pn.d, b_, 0, [(x_, 1e9)])
        end_()                                       # a silent: b
        end_()                                       # b silent, none left: b again (5b.4) ...
        zz.on_ihave(Pn.d, c_, 0, [(x_, 1e9)])        # ... and c comes meanwhile
        end_(); end_(); end_()
        return one, list(got), (a_, b_, c_)
    o1, o2, (a_, b_, c_) = sc18(True)
    p1, p2, _ = sc18(False)
    ok = o1 == [a_, a_] and o2 == [a_, b_, b_, c_] and p1 == [a_] and p2 == [a_, b_]
    rep('SC18 5b.4 (the last announcer GRAFTed a second time, once; a later announcer tried first; without --regraft once)',
        ok, 'regraft: %s, %s; without: %s, %s (a=%d b=%d c=%d)' % (o1, o2, p1, p2, a_, b_, c_))
    # SC9 (round 363): 5a.14 and 5a.15 (2a) on nodes driven by hand, as mt-node's selftests OL and BR read them
    z = SwarmSim(parse_args(['--members', '12', '--heads', '1', '--minutes', '1', '--warmup-s', '0', '--churn', 'none',
                             '--quiet', '--seed', '5']))
    z.EV = []   # nothing runs: every event is given here; what the nodes send waits in the queue, unrun
    Y, m_, a1 = z.nodes[0][0], 1, 2
    why = []
    def at_(t):
        z.now = t
    at_(30.0)
    z.accept_card(Y, m_, 29.5, 3)
    ol0 = z.cnt['old_life']
    z.on_event(Y, (LEAVE, m_, 1, m_, 20.0, 0.0, 0), 3)                     # a LEAVE timed before the card: an earlier life
    if not (Y.st[m_] == ALIVE and z.cnt['old_life'] == ol0 + 1 and (LEAVE, m_, 1, m_) not in Y.seen):
        why.append('OL1')
    z.on_event(Y, (SUSPECT, m_, 1, a1, 21.0, 15.0, 3), 3)                  # an accusation timed before it: not counted
    if Y.st[m_] != ALIVE:
        why.append('OL2')
    at_(41.0)
    z.on_event(Y, (SUSPECT, m_, 1, a1, 41.0, 35.0, 3), 3)                  # the same identity, timed after: counted
    if Y.st[m_] != SUSPECT:
        why.append('OL3')
    at_(42.0)
    z.accept_card(Y, m_, 41.8, 3)                                          # a newer card revives a SUSPECT key (5a.14 (2))
    if Y.st[m_] != ALIVE or m_ in Y.susp:
        why.append('OL4')
    at_(43.6)
    z.on_event(Y, (LEAVE, m_, 1, m_, 43.5, 0.0, 0), 3)                     # a LEAVE after the card: LEFT
    z.accept_card(Y, m_, 43.0, 3)                                          # a card issued before it: kept apart (5a.6 (d1))
    if Y.st[m_] != LEFT or z.cnt['kept_apart'] != 1:
        why.append('OL5')
    at_(50.0)
    z.accept_card(Y, m_, 49.0, 3)                                          # issued after the LEAVE: back (5a.4)
    if Y.st[m_] != ALIVE:
        why.append('OL6')
    X, m2 = z.nodes[0][4], 5
    at_(5.0)
    z.on_event(X, (ALIVE, m2, 2, -1, 5.0, 0.0, 3), 6)                      # m2's ALIVE of incarnation 2, timed 5.0 s
    n0 = z.nseq   # (X's flood of that ALIVE is not an answer)
    at_(9.0)
    b0 = z.cnt['beaten']
    z.on_event(X, (SUSPECT, m2, 1, 7, 9.0, 4.9, 3), 7)                     # its ticket of 4.9 s: answered
    z.on_event(X, (SUSPECT, m2, 1, 8, 9.0, 5.0, 3), 8)                     # its ticket of 5.0 s: not (2a)
    at_(60.0)
    z.on_event(X, (DEAD, m2, 1, 9, 60.0, 59.0, 3), 9)                      # its ticket of 59 s: not
    z.on_event(X, (LEAVE, m2, 1, m2, 4.0, 0.0, 0), 10)                     # a LEAVE of incarnation 1 timed 4.0 s: answered
    z.on_event(X, (LEAVE, m2, 0, m2, 6.5, 0.0, 0), 11)                     # of incarnation 0 timed 6.5 s: not
    z.on_event(X, (SUSPECT, m2, 1, 2, 60.0, 4.0, 3), 7)                    # from 7 again within its minute: not
    at_(70.0)
    z.on_event(X, (SUSPECT, m2, 1, 3, 70.0, 4.0, 3), 7)                    # from 7 after the minute: answered
    if not (z.cnt['beaten'] == b0 + 3 and z.cnt['unbeaten'] == 3 and X.st[m2] == ALIVE and X.inc[m2] == 2):
        why.append('BR beaten %d unbeaten %d state %d inc %d' % (z.cnt['beaten'] - b0, z.cnt['unbeaten'], X.st[m2],
                                                               X.inc[m2]))
    sent = sorted(e[3][1] for e in z.EV if e[1] > n0 and e[2] == z.deliver and e[3][4] == z.on_events and
                  e[3][5][1][0][0] == ALIVE and e[3][5][1][0][1] == m2)
    if sent != [7, 7, 10]:
        why.append('BR answers to %s' % sent)
    rep('SC9 5a.14 (OL: an earlier life ignored, a SUSPECT revived, a card kept apart) and 5a.15 (2a) (BR: answered '
        'only above the mark, once a sender a minute)', not why, ', '.join(why) or 'as mt-node\'s OL and BR')
    # SC10 (round 363): 5a.4's second PING, the piggyback's 64 (mt-swarm.h), G.5 (c)'s forwarding budget
    why = []
    P = z.nodes[0][6]
    q_ = P.act[0]
    at_(100.0)
    f0, s0 = z.cnt['probe_fail'], z.cnt['second_pings']
    z.t_ptmo(P.d, 0, P.gen, q_, 1)
    if not (z.cnt['second_pings'] == s0 + 1 and z.cnt['probe_fail'] == f0 and q_ not in P.susp):
        why.append('the first PING lost: a second, no SUSPECT')
    z.t_ptmo(P.d, 0, P.gen, q_, 2)
    if not (z.cnt['probe_fail'] == f0 + 1 and q_ in P.susp):
        why.append('the second lost: SUSPECT')
    for i in range(100):
        z.flood(P, (ALIVE, 7, 1000 + i, -1, 100.0, 0.0, 3), -1)
    if len(P.pig) != PIG_KEEP:
        why.append('piggyback %d' % len(P.pig))
    Q = z.nodes[0][8]
    h0 = z.cnt['budget_held']
    for j, subj in enumerate((1, 3, 4, 5, 9)):   # five SUSPECTs from one accuser (11) in one second: 2 forwarded
        if subj != Q.d:
            Q.inc[subj], Q.st[subj] = 1, ALIVE
            z.on_event(Q, (SUSPECT, subj, 1, 11, 100.0 + j * 0.1, 99.0, 3), 10)
    if z.cnt['budget_held'] - h0 != 3:
        why.append('budget held %d of 5' % (z.cnt['budget_held'] - h0))
    rep('SC10 5a.4 (a second PING before a SUSPECT), the piggyback\'s 64, G.5 (c) (2 SUSPECTs an accuser in 10 s '
        'forwarded)', not why, ', '.join(why) or 'as written')
    # SC12 (round 363): 5a.8: an accuser refuted twice is not cut off by X while it sent X many PINGs (the others' rule holds);
    # refuted 8 times against few PINGs it is
    why = []
    X2 = z.nodes[0][9]
    ac, ac2 = X2.act[0], X2.act[1]
    at_(200.0)
    for i in range(300):
        z.ping_in(X2, ac)
    for i in range(10):
        z.ping_in(X2, ac2)
    for i in range(8):
        at_(200.0 + 11 * i)
        z.refute(X2, ac)
        z.refute(X2, ac2)
        if i == 1 and (not z.is_cut(0, X2.d, ac) or z.is_cutme(0, X2.d, ac) or ac not in X2.act):
            why.append('two refutations: the others\' rule set, the link kept')
    if ac not in X2.act or z.is_cutme(0, X2.d, ac):
        why.append('8 refutations against 300 PINGs (2.7%): kept')
    if ac2 in X2.act or not z.is_cutme(0, X2.d, ac2):
        why.append('8 against 10 PINGs: cut off')
    rep('SC12 5a.8 (X\'s own cut at 8 refutations over 3% of the PINGs it received; the others\' rule at 2)', not why,
        ', '.join(why) or 'as written')
    # SC13 (round 369): 5a.16 (4), the floor on DEAD at once: three ticket holders of a degree-3 member confirm within 0.6 s;
    # with --dead-floor-s 2.5 it stays SUSPECT and is DEAD at its floor's end (2.5 s after its first counted accusation), a
    # refutation inside the floor beats it; with none it is DEAD at the third; a negative floor is Tmin
    why = []
    def hand(extra):
        h = SwarmSim(parse_args(['--members', '12', '--heads', '1', '--minutes', '1', '--warmup-s', '0', '--churn', 'none',
                                 '--quiet', '--seed', '7'] + extra))
        h.EV = []
        return h
    def susp3(h, Y, m, accs, t0):
        for i, ac in enumerate(accs):
            h.now = t0 + 0.3 * i
            h.on_event(Y, (SUSPECT, m, 1, ac, h.now, h.now - 1.0, 3), ac)
    for fl, want in ((0.0, DEAD), (2.5, SUSPECT)):
        h = hand(['--dead-floor-s', str(fl)])
        Y = h.nodes[0][0]
        susp3(h, Y, 1, (2, 3, 4), 100.0)
        if Y.st[1] != want:
            why.append('floor %s: state %d at the third confirmation' % (fl, Y.st[1]))
        if fl > 0:
            due = [e for e in h.EV if e[2] == h.t_susp and e[3][3] == 1]
            last = max(due, key=lambda e: e[1]) if due else None   # the newest timer (the others' generation is past)
            if last is None or abs(last[0] - 102.5) > 1e-9 or h.cnt['floor_held'] < 1:
                why.append('no timer at the floor\'s end (102.5 s): %s' % [round(e[0], 3) for e in due])
            else:
                h.now = 102.5
                h.t_susp(*last[3])
                if Y.st[1] != DEAD:
                    why.append('not DEAD at the floor\'s end')
            g = hand(['--dead-floor-s', '2.5'])
            Yg = g.nodes[0][0]
            susp3(g, Yg, 1, (2, 3, 4), 100.0)
            g.now = 102.0
            g.on_event(Yg, (ALIVE, 1, 2, 2, 102.0, 0.0, 3), 1)   # its refutation (incarnation 2) inside the floor
            g.now = 102.5
            for e in [e for e in g.EV if e[2] == g.t_susp and e[3][3] == 1]:
                g.t_susp(*e[3])
            if Yg.st[1] != ALIVE:
                why.append('a refutation inside the floor did not beat it (state %d)' % Yg.st[1])
    tm = hand(['--dead-floor-s', '-1'])
    if abs(tm.floor - tm.tmin) > 1e-12:
        why.append('a negative floor is not Tmin')
    rep('SC13 5a.16 (4) (DEAD at once never sooner than the floor after the first counted accusation; none: at once)',
        not why, ', '.join(why) or 'as written')
    # SC14 (round 369): 5a.16 (1)-(2), the flag: X refutes an accuser that sent it few PINGs 8 times (11 s apart): its second
    # refutation's ALIVE carries no flag and voids it nowhere (two refutations alone void nobody); the eighth (5a.8's cut)
    # carries the flag; a node that took it drops that accuser's next SUSPECT of X, a node that did not counts it; an
    # accusation of an older incarnation answered at the cut raises the incarnation; a flagged ALIVE an hour old voids nothing
    why = []
    f = hand(['--others-rule', 'flag'])
    X3 = f.nodes[0][9]
    ac3 = X3.act[0]
    others = [y for y in range(12) if y not in (X3.d, ac3)]
    Yf, Zf, Wf = f.nodes[0][others[0]], f.nodes[0][others[1]], f.nodes[0][others[2]]
    for i in range(10):
        f.ping_in(X3, ac3)
    alives = []
    for i in range(8):
        f.now = 200.0 + 11 * i
        f.EV = []
        f.refute(X3, ac3)
        sent = [e[3][5][1][0] for e in f.EV if e[2] == f.deliver and e[3][4] == f.on_events and e[3][5][1][0][0] == ALIVE
                and e[3][5][1][0][1] == X3.d]
        alives.append(sent[0] if sent else None)
    if None in alives:
        why.append('a refutation sent no ALIVE')
    else:
        if alives[1][5] or not alives[7][5] or any(a[5] for a in alives[:7]):
            why.append('flags %s (want only the eighth)' % [a[5] for a in alives])
        if not f.is_cutme(0, X3.d, ac3):
            why.append('X did not cut the accuser at the eighth')
        f.now = 290.0
        f.on_event(Zf, alives[1], X3.d)                                            # Z took only the second refutation
        f.on_event(Zf, (SUSPECT, X3.d, alives[1][2], ac3, 290.0, 289.0, 3), ac3)
        if Zf.st[X3.d] != SUSPECT:
            why.append('two refutations voided the accuser (Z did not count it)')
        f.on_event(Yf, alives[7], X3.d)                                            # Y took the eighth, flagged
        f.on_event(Yf, (SUSPECT, X3.d, alives[7][2], ac3, 290.0, 289.0, 3), ac3)
        if Yf.st[X3.d] != ALIVE or f.cnt['flags_taken'] < 1:
            why.append('the flagged ALIVE did not void the accuser at Y (state %d)' % Yf.st[X3.d])
        f.on_event(Wf, (ALIVE, X3.d, alives[7][2], ac3, 290.0 - 3700.0, 1.0, 3), X3.d)   # a flag an hour old
        f.on_event(Wf, (SUSPECT, X3.d, alives[7][2], ac3, 290.0, 289.0, 3), ac3)
        if Wf.st[X3.d] != SUSPECT:
            why.append('a flag an hour old voided the accuser')
    f2 = hand(['--others-rule', 'flag'])
    X4 = f2.nodes[0][9]
    ac4 = X4.act[0]
    for i in range(7):
        f2.now = 200.0 + 11 * i
        f2.refute(X4, ac4)
    i7 = X4.myinc
    f2.now = 280.0
    f2.refute(X4, ac4, raise_inc=False)   # the eighth answers an accusation of an older incarnation: the cut raises
    if X4.myinc != i7 + 1 or f2.cnt['cut_raise'] != 1:
        why.append('the cut on an older incarnation\'s accusation did not raise (%d -> %d)' % (i7, X4.myinc))
    rep('SC14 5a.16 (1)-(2) (the others void an accuser only where they took X\'s flagged ALIVE; two refutations void nobody)',
        not why, ', '.join(why) or 'as written')
    # SC15 (round 372): 5a.17, a target's own answer time, on two nodes driven by hand (only the frames between P and its
    # neighbour x and P's own probe timers are run, in the model's order): x 2 s slow (SLOW_S); P's first probe fails and x's
    # late ACKs teach A(x); P's next probe is answered (no accusation); with --answer-cap-s 0 it fails again; with x on time
    # again A(x) is forgotten within 5 answers; an answer over the cap teaches nothing
    why = []
    def drive(h, until, P, x):
        while h.EV and h.EV[0][0] <= until:
            t, _, fn, args = heapq.heappop(h.EV)
            h.now = max(h.now, t)
            if fn == h.deliver and {args[0], args[1]} == {P.d, x}:
                fn(*args)
            elif fn == h.t_ptmo and args[0] == P.d:
                fn(*args)
        h.now = max(h.now, until)
    for cap in (0.0, 3.0):
        h = hand(['--answer-cap-s', str(cap), '--probe-tries', '3'])
        P = h.nodes[0][0]
        x = P.act[0]
        h.slow[x] = 1
        h.now = 10.0
        h.ping(P, x)
        drive(h, 14.0, P, x)
        t_acc1 = P.acc_t.get(x)
        if t_acc1 is None or not 10.0 < t_acc1 < 12.0:
            why.append('cap %g: the first probe of a 2-s member did not fail (%s)' % (cap, t_acc1))
        A1 = P.ans.get(x)
        if cap > 0 and (A1 is None or not 2.0 < A1 < 2.25):
            why.append('its late ACKs did not teach its answer time (%s)' % A1)
        if cap == 0 and P.ans:
            why.append('the rule off, an answer time kept')
        h.now = 25.0
        h.ping(P, x)
        drive(h, 30.0, P, x)
        again = P.acc_t.get(x) != t_acc1
        if cap > 0 and (again or h.cnt['ans_late_probe'] < 1):
            why.append('the next probe of a member that taught its answer time was not answered by its late ACK')
        if cap == 0 and not again:
            why.append('the rule off, the next probe of a 2-s member did not fail')
        if cap > 0:
            h.slow[x] = 0
            k = 0
            for i in range(6):
                if x not in P.ans:
                    break
                h.now = 40.0 + 4.0 * i
                h.ping(P, x)
                drive(h, h.now + 3.5, P, x)
                k += 1
            if x in P.ans or k > 5:
                why.append('on-time answers did not forget the answer time within 5 (%s after %d)' % (P.ans.get(x), k))
            pr = [2, 0.25]
            P.ans.pop(x, None)
            h.on_ack(P.d, x, 0, (), 0.0, P.gen, (pr, h.now - 3.5, h.now - 3.2, True))   # an ACK 3.5 s after its PING
            if x in P.ans:
                why.append('an answer over the cap taught')
            P.ans.pop(x, None)
            h.on_ack(P.d, x, 0, (), 0.0, P.gen, (pr, h.now - 2.5, h.now - 2.2, False))  # a PING sent outside the view
            if x in P.ans:
                why.append('an answer to a PING sent outside the active view taught')
            h.on_ack(P.d, x, 0, (), 0.0, P.gen, (pr, h.now - 2.5, h.now - 2.2, True))   # 2.5 s: taught
            if abs(P.ans.get(x, 0.0) - 2.5) > 1e-6:
                why.append('an answer of 2.5 s did not teach')
    rep('SC15 5a.17 (a late ACK teaches its target\'s answer time; the probe\'s last PING waits for it; forgotten by on-time '
        'answers; the cap)', not why, ', '.join(why) or 'as written')
    # SC11 (round 363): G.5 (e)'s observer caps on a small run of two swarms, observers at the capacity case's 6
    o = run(parse_args(['--members', '45', '--swarms-per-device', '2', '--observers', '6', '--minutes', '2',
                        '--warmup-s', '60', '--quiet', '--seed', '6']))
    rep('SC11 the observer caps (6 a swarm, 2 of one network, 24 a device) never exceeded; the counters zero',
        all(v == 0 for v in o['checks'].values()), 'refused %d; %s' % (o['counts']['observe_refused'], o['checks']))
    # SC8: every result is JSON
    ok = True
    for r in (a, d, m, k, o):
        try:
            json.loads(json.dumps(r))
        except Exception:
            ok = False
    rep('SC8 every result is JSON', ok, 'five results')
    print('selfcheck: %d of %d pass (%.1f s)' % (sum(res), len(res), time.time() - t0), flush=True)
    return all(res)


def main():
    A = parse_args()
    if A.selfcheck:
        sys.exit(0 if selfcheck() else 1)
    try:
        R = run(A)
    except MemoryBound as e:
        out = {'mode': A.mode, 'case': A.case, 'aborted': 'memory', 'why': str(e)}
        print(json.dumps(out), flush=True)
        if A.json:
            with open(A.json, 'w') as f:
                json.dump(out, f, indent=1)
        sys.exit(3)
    print(json.dumps(R), flush=True)
    if A.json:
        with open(A.json, 'w') as f:
            json.dump(R, f, indent=1)


if __name__ == '__main__':
    main()
