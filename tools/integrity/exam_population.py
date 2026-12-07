# exam_population.py: the hidden exams' population model and the first CAL table (HS-O3's piece HS3.2; docs\block-layer-spec.md 8o,
# docs\plans\hs-o3-design.md 3.6c and SX27; round 614). A pure, seeded model on round 596's (results\r590-r599\r596-fit-model.py), widened
# to the table's 40 cells (blocks 1-8 by uplink classes 1-5) and to heads that differ: each head has its own pause law (LT or LN) and
# scale, its session-end scenario (S1, S2, S3 of 3.6c), its offer's available share of pauses, and is new (its pause records filling
# from none) or established (3,000 records); each reads its own records by the stall fit (5 s bins, the one-sided 95% Wilson upper
# bound, a support of 52) and the turn fit, as mt-figures.h does. Per cell: pass 1 at CAL 1,000 with only short and only long first
# prompts gives rS and rL; the plan's long share weighted by 1 / r so the joined long share is his; CAL_c = clamp(round(1,000 / r),
# 1,000, 4,000); pass 2 at the table measures the realized share against the target. A cell under 0.8 of it at 4,000 is unserved.
# Every number follows from the stated assumptions, none measured (named: the release's table comes from SX27 on measured figures).
#   python -I tools\integrity\exam_population.py [--heads 250] [--seed 614] [--out DIR]       the table and its report
#   python -I tools\integrity\exam_population.py --fitcheck FILE                              figures_check fit's lines read again
# Round 618: a decoy starts at the first second, at or after the earlier decoy's end and its own ready time, at which its part and turn fit
# (the rule read again each second, 3.6), not at max(those, the first fitting second): round 614's run 1 (and r596-fit-model.py) took a
# later start for a fitting one, which a lognormal pause's rising hazard does not allow: its stalls were over the design's bound.
import argparse, math, os, random, sys, time
import numpy as np

ROW = 2048 * 4; COPIES = 2; G = 3; RTT = 0.08; MEMBER_ROWS_S = 1000.0; MARGIN = 1.5; HEAD_PART_S_ROW = 0.003
JOIN_S = lambda B: 0.3 + 0.1 * B
P_SHORT, P_LONG, H_LONG = 300, 1000, 0.4
WORDS, WORDS_STEP = 150, 2.5
TURNS_MEAN, SESSIONS_DAY, DAYS = 4.0, 6, 30
LIFE_D, PENDING_MAX, READY_S = 7.0, 8, 105.0
FIT_STALL, FIT_TURN, LAST_S, BIN, SUPPORT, Z = 0.95, 0.5, 580.0, 5.0, 52, 1.645
RECORDS = 3000
UPLINKS = (2, 5, 10, 20, 50)
BLOCKS = tuple(range(1, 9))
E_TARGET = 150
SCEN = {'S1': (0.0, 0.0), 'S2': (1 / TURNS_MEAN, 0.0), 'S3': (1 / TURNS_MEAN, 0.5)}
SHARE = '150:50:50:5000:'


def e_of(N, e_max=150, e_min=50, n_small=50, n_big=5000):
    f = 0 if N >= n_big else min(1000, (n_big - N) * 1000 // (n_big - n_small))
    return e_min + (e_max - e_min) * f // 1000


def q_of(e, cal): return e / (1000 - e) * cal / 1000.0   # decoys drawn a process: T_p's share


def times(B, U, P):
    up = U * 1e6 / 8; down = min(200, 10 * U) * 1e6 / 8
    per_block = COPIES * P * ROW / up + COPIES * P * ROW / down + MARGIN * P / MEMBER_ROWS_S + RTT
    stall = JOIN_S(B) + B * per_block
    step = B * (0.05 * MARGIN + RTT) + B * COPIES * (G + 1) * ROW / up
    return stall, stall + (WORDS / WORDS_STEP) * step


def wilson_upper(k, n):
    n = np.maximum(n, 1e-12); p = k / n; z2 = Z * Z
    return (p + z2 / (2 * n) + Z * np.sqrt(np.maximum(p * (1 - p) / n, 0) + z2 / (4 * n * n))) / (1 + z2 / n)


class Head:
    """one head's figures: its pause law, scale, scenario, offer's available share, and its own pause records in 5 s bins"""
    def __init__(self, rnd, nrng, new):
        self.law = 'LT' if rnd.random() < 0.5 else 'LN'
        self.scale = math.exp(rnd.gauss(0, 0.5))
        self.scen = rnd.choice(('S1', 'S2', 'S3')); self.wf, self.phi = SCEN[self.scen]
        self.avail = rnd.choice((1.0, 1.0, 0.8, 0.8, 0.6)) * (1 - rnd.uniform(0, 0.2))   # offer classes and 0-20% of stopped hours
        self.new = new
        self.w = np.zeros((2, 121))   # [op, other] weights of the 5 s bins
        if not new:
            T, op = self.draw_many(nrng, RECORDS)
            b = np.minimum((T // BIN).astype(int), 120)
            np.add.at(self.w[0], b[op], 1.0); np.add.at(self.w[1], b[~op], 1.0)
        self.fit_cache = {}

    def draw_one(self, rnd):
        T = (5.0 / (1 - rnd.random())) if self.law == 'LT' else 30.0 * math.exp(rnd.gauss(0, 1))
        return T * self.scale

    def draw_many(self, nrng, n):
        T = (5.0 / (1 - nrng.random(n))) if self.law == 'LT' else 30.0 * np.exp(nrng.standard_normal(n))
        T = T * self.scale
        last = nrng.random(n) < self.wf; idle = last & (nrng.random(n) < self.phi)
        T = np.where(idle, 600.0, np.minimum(T, 600.0)); op = (~last) & (T < 600.0)
        return T, op

    def record(self, T, op):
        k = 2 ** (-1 / 2000.0); self.w *= k; self.w[0 if op else 1][min(120, int(T // BIN))] += 1.0   # the fit read again each day (named: the head reads it each second)

    def e1(self, dstall, dturn):
        """the first second e at which a part of dstall fits (n >= 52, the Wilson bound <= 0.05) and its turn of dturn fits (1/2)"""
        key = (round(dstall, 3), round(dturn, 3))
        if key in self.fit_cache: return self.fit_cache[key]
        alive_from = np.cumsum((self.w[0] + self.w[1])[::-1])[::-1]       # weight of records from bin b on
        opc = np.concatenate(([0.0], np.cumsum(self.w[0])))                # op weight before bin b
        es = np.arange(0, int(LAST_S - dturn) + 1, dtype=float)
        res = None
        if es.size:
            b0 = np.floor(es / BIN).astype(int); n = alive_from[np.minimum(b0, 120)]
            b1 = np.minimum(np.ceil((es + dstall) / BIN).astype(int), 121); bt = np.minimum(np.ceil((es + dturn) / BIN).astype(int), 121)
            k = opc[b1] - opc[b0]; kt = opc[bt] - opc[b0]
            ok = (n >= SUPPORT) & (wilson_upper(k, n) <= 1 - FIT_STALL) & (kt / np.maximum(n, 1e-12) <= 1 - FIT_TURN)
            idx = np.nonzero(ok)[0]; res = es[idx] if idx.size else None   # round 618: every fitting second, not the first alone
        self.fit_cache[key] = res; return res

    @staticmethod
    def first_fit(fits, lo):
        """round 618: the first second at or after lo at which the part fits (the rule read again at every second: 3.6), or None"""
        if fits is None: return None
        i = int(np.searchsorted(fits, lo, side='left'))
        return float(fits[i]) if i < fits.size else None

    def pause(self, rnd, last):
        # round 621: a session's last pause ends in no op of his whenever the scenario has session ends (wf > 0: S2, S3), as
        # r596-fit-model.py's simulate has it; wf is the share of all pauses that are a session's last (its records' rule), not a
        # chance on a last pause (round 614's and 618's runs drew it so, which made their real pauses end in his op more often
        # than the head's own records said: the stalls over the bound)
        if last and self.wf > 0:
            if rnd.random() < self.phi: return 600.0, False
            return min(600.0, self.draw_one(rnd)), False
        T = self.draw_one(rnd)
        return (600.0, False) if T >= 600 else (T, True)


def simulate(B, U, qlong, cal, e, heads, seed, new_share=0.1, claim=None):
    """30 days of `heads` heads in cell (B, U); returns the counts and, by head class, the processes and joined decoys"""
    rnd = random.Random(seed); nrng = np.random.default_rng(seed)
    tS, tL = times(B, U, P_SHORT), times(B, U, P_LONG)
    q = q_of(e, cal if claim is None else claim)
    out = {'procs': 0, 'drawn': 0, 'joined': 0, 'joined_long': 0, 'turns': 0, 'stalls': 0, 'stops': 0, 'by': {}}
    for h in range(heads):
        H = Head(rnd, nrng, rnd.random() < new_share)
        med = H.scale * (5 * 2 if H.law == 'LT' else 30)
        cls = 'short' if med < 15 else 'long' if med > 45 else 'middle'
        offer = 'full' if H.avail > 0.95 else 'limited' if H.avail > 0.7 else 'metered-like'
        keys = ('pause ' + cls, 'offer ' + offer, 'new' if H.new else 'established', 'scenario ' + H.scen)
        pend = []; procs = joined = 0
        for day in range(DAYS):
            H.fit_cache.clear()
            for sidx in range(SESSIONS_DAY):
                t = day * 86400 + sidx * 86400 / SESSIONS_DAY
                n = 1
                while rnd.random() > 1 / TURNS_MEAN: n += 1
                procs += 1
                for k in range(n):
                    if k == 0 and rnd.random() < q:
                        out['drawn'] += 1; pend.append([t + 30 + READY_S, day, rnd.random() < qlong])
                        if len(pend) > PENDING_MAX: pend.pop(0)
                    T, endop = H.pause(rnd, k == n - 1)
                    pend = [p for p in pend if day - p[1] < LIFE_D]
                    if rnd.random() < H.avail:
                        e0 = 0.0; t0 = t + 30
                        eS, eL = H.e1(tS[0], tS[1]), H.e1(tL[0], tL[1])
                        while pend:
                            best = None
                            for i, p in enumerate(pend):
                                stp = Head.first_fit(eL if p[2] else eS, max(e0, p[0] - t0))   # round 618: the fit at the start itself
                                if stp is None: continue
                                if stp + (tL if p[2] else tS)[1] > LAST_S: continue
                                if best is None or stp < best[0]: best = (stp, i)
                            if best is None: break
                            start, i = best; p = pend[i]; st, tu = tL if p[2] else tS
                            if start >= T: break
                            out['turns'] += 1
                            if endop and T <= start + st:
                                out['stalls'] += 1
                                if T <= start + JOIN_S(B): break
                                joined += 1; out['joined_long'] += p[2]; pend.pop(i); break
                            if endop and T <= start + tu: out['stops'] += 1
                            joined += 1; out['joined_long'] += p[2]; pend.pop(i)
                            e0 = start + tu + 10.0
                            if e0 >= T: break
                    H.record(T, endop)
                    t += T + 30
        out['procs'] += procs; out['joined'] += joined
        for kk in keys:
            a = out['by'].setdefault(kk, [0, 0]); a[0] += procs; a[1] += joined
    return out


def table_run(heads, seed, report):
    t0 = time.time(); cells = {}; s = seed
    for B in BLOCKS:
        for ui, U in enumerate(UPLINKS):
            s += 3
            oS = simulate(B, U, 0.0, 1000, E_TARGET, heads, s); oL = simulate(B, U, 1.0, 1000, E_TARGET, heads, s + 1)
            rS = oS['joined'] / oS['drawn'] if oS['drawn'] else 0.0; rL = oL['joined'] / oL['drawn'] if oL['drawn'] else 0.0
            if rS > 0 and rL > 0: wl, ws = H_LONG / rL, (1 - H_LONG) / rS; qL = wl / (wl + ws)
            elif rS > 0: qL = 0.0
            else: qL = 1.0 if rL > 0 else 0.0
            if rS > 0 and rL > 0 and rL < 0.05: qL = 0.0   # the 0.05 floor: a band of r under it left out (skewed)
            rmix = qL * rL + (1 - qL) * rS
            cal = 4000 if rmix <= 0 else int(min(4000, max(1000, round(1000 / rmix))))
            o2 = simulate(B, U, qL, cal, E_TARGET, heads, s + 2)
            target = o2['procs'] * q_of(E_TARGET, 1000)
            r2 = o2['joined'] / target if target else 0.0
            lsh = o2['joined_long'] / o2['joined'] if o2['joined'] else 0.0
            cells[(B, ui + 1)] = {'U': U, 'rS': rS, 'rL': rL, 'qL': qL, 'cal': cal, 'r2': r2, 'long': lsh, 'o2': o2}
            report('cell B %d U %d (%2d Mbit/s): D1 %.1f / %.1f s; rS %.2f rL %.2f; qL %.2f; CAL %d; realized/target %.2f; joined long share %.2f; stalls %.3f, stops %.3f a decoy turn (%.0f s)'
                   % (B, ui + 1, U, times(B, U, P_SHORT)[0], times(B, U, P_LONG)[0], rS, rL, qL, cal, r2, lsh, o2['stalls'] / o2['turns'] if o2['turns'] else 0,
                      o2['stops'] / o2['turns'] if o2['turns'] else 0, time.time() - t0))
    return cells


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--heads', type=int, default=250); ap.add_argument('--seed', type=int, default=614); ap.add_argument('--out')
    ap.add_argument('--fitcheck'); ap.add_argument('--quick', action='store_true', help='a few cells only (a development check, not SX27)')
    a = ap.parse_args()
    if a.fitcheck: return fitcheck(a.fitcheck)
    lines = []
    def report(x): print(x); sys.stdout.flush(); lines.append(x)
    report('# exam_population.py (round 614): %d heads a cell, 40 cells (%d heads), %d days; e %d permille; laws LT and LN, scale lognormal(0, 0.5), scenarios S1-S3 a third each, offers 0.6-1.0 of pauses less 0-20%% stopped hours, 10%% new heads; seed %d'
           % (a.heads, 40 * a.heads, DAYS, E_TARGET, a.seed))
    global BLOCKS, UPLINKS
    if a.quick: BLOCKS = (1, 4); UPLINKS = (5, 20)
    cells = table_run(a.heads, a.seed, report)
    if a.quick: return 0
    table = [cells[(B, U)]['cal'] for B in range(1, 9) for U in range(1, 6)]
    share = SHARE + ','.join(str(c) for c in table)
    f = share.split(':'); ok = len(f) == 5 and len(f[4].split(',')) == 40 and all(1000 <= int(c) <= 4000 for c in f[4].split(','))
    report('THE TABLE (MT_BLOCK_EXAM_SHARE, block-layer-spec 8n\'s grammar %s): %s' % ('holds' if ok else 'FAILS', share))
    unserved = [(B, U) for (B, U), c in sorted(cells.items()) if c['r2'] < 0.8]
    served = [(B, U) for (B, U), c in sorted(cells.items()) if c['r2'] >= 0.8]
    skewed = [(B, U) for (B, U) in served if not (0.75 * H_LONG <= cells[(B, U)]['long'] <= 1.25 * H_LONG)]
    report('served cells (realized share at least 0.8 of the target at the table): %d; unserved even at CAL 4,000: %d %s' % (len(served), len(unserved), ' '.join('(%d,%d):%.2f' % (B, U, cells[(B, U)]['r2']) for B, U in unserved)))
    report('served but skewed (joined long first prompts off his 0.40 by more than a quarter): %s' % (' '.join('(%d,%d):%.2f' % (B, U, cells[(B, U)]['long']) for B, U in skewed) or 'none'))
    tot_p = sum(c['o2']['procs'] for c in cells.values()); tot_j = sum(c['o2']['joined'] for c in cells.values())
    sp = sum(cells[x]['o2']['procs'] for x in served); sj = sum(cells[x]['o2']['joined'] for x in served)
    report('the realized exam share of members\' sessions: all cells %.4f, served cells %.4f; the target e/(1000) = %.4f (decoys a process %.4f)'
           % (tot_j / (tot_p + tot_j), sj / (sp + sj) if sp else 0, E_TARGET / 1000, q_of(E_TARGET, 1000)))
    # P(exam) by head class in the served cells, against each cell's own share (never averaged with the unserved)
    agg = {}
    for x in served:
        c = cells[x]['o2']; cs = c['joined'] / c['procs'] if c['procs'] else 0
        for k, (p, j) in c['by'].items():
            if cs <= 0 or p == 0: continue
            g = agg.setdefault(k, [0.0, 0])
            g[0] += (j / p) / cs * p; g[1] += p
    for k in sorted(agg): report('served cells, heads of %s: P(exam) %.2f of their cell\'s share (%d processes)%s' % (k, agg[k][0] / agg[k][1], agg[k][1], '' if 0.8 <= agg[k][0] / agg[k][1] <= 1.25 else ': outside 0.8-1.25, named'))
    # e(N): the same table, other N
    for N in (0, 50, 500, 5000):
        e = e_of(N); pj = pp = 0
        for x in served[:8]:
            B, U = x; o = simulate(B, UPLINKS[U - 1], cells[x]['qL'], cells[x]['cal'], e, max(20, a.heads // 5), a.seed + 7 * N + B * 10 + U)
            pj += o['joined']; pp += o['procs']
        report('N %d: e(N) %d permille; in the first served cells at their CAL the realized decoys a process %.4f against the target %.4f (%.2f)' % (N, e, pj / pp if pp else 0, q_of(e, 1000), (pj / pp) / q_of(e, 1000) if pp else 0))
    # a head that claims class 1 on a class 4 line
    for B in (1, 2):
        x = (B, 4); true = cells[x]; o = simulate(B, 20, true['qL'], true['cal'], E_TARGET, max(20, a.heads // 5), a.seed + 99 + B, claim=cells[(B, 1)]['cal'])
        mine = o['joined'] / o['procs'] if o['procs'] else 0; ref = true['o2']['joined'] / true['o2']['procs'] if true['o2']['procs'] else 0
        report('a head of %d blocks on a 20 Mbit/s line claiming class 1 (CAL %d against %d): P(exam) %.2f times its true cell\'s (the table\'s ratio bounds it at %.2f)' % (B, cells[(B, 1)]['cal'], true['cal'], mine / ref if ref else 0, cells[(B, 1)]['cal'] / true['cal']))
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        open(os.path.join(a.out, 'exam-population.txt'), 'w', encoding='utf-8', newline='\n').write('\n'.join(lines) + '\n')
        open(os.path.join(a.out, 'cal-table.txt'), 'w', encoding='utf-8', newline='\n').write(share + '\n')
    return 0


def fitcheck(path):
    """figures_check fit's output read again: n, k, the Wilson bound and the verdict by this file's own estimator (DRW of 8o: FIG-I2)"""
    recs = {}; bad = n_q = 0; END = {'op': 0, 'close': 1, 'close600': 2}
    for ln in open(path, encoding='utf-8'):
        f = ln.split()
        if not f: continue
        if f[0] == 'r': recs.setdefault(int(f[1]), np.zeros((3, 121)))[END[f[2]]] = np.array([float(x) for x in f[3:]])
        elif f[0] == 'q':
            w = recs[int(f[1])]; e, d, n_c, k_c, ub_c, ok_c = float(f[2]), float(f[3]), float(f[4]), float(f[5]), float(f[6]), int(f[7])
            b0 = int(math.floor(e / BIN)); b1 = int(math.ceil((e + d) / BIN))
            n = w[:, b0:].sum(); k = w[0, b0:min(b1, 121)].sum(); ub = float(wilson_upper(np.array(k), np.array(n))); ok = int(n >= SUPPORT and ub <= 1 - FIT_STALL)
            n_q += 1
            if abs(n - n_c) > 1e-6 * max(1, n) or abs(k - k_c) > 1e-6 * max(1, k) or abs(ub - ub_c) > 1e-9 or ok != ok_c: bad += 1; print('FIT differs: %s' % ln.strip())
    print('the fit read again: %d queries over %d record sets, %d differ' % (n_q, len(recs), bad))
    return 0 if bad == 0 and n_q > 0 else 1


if __name__ == '__main__':
    sys.exit(main())
