# The directory's emulated cases (docs\directory-spec.md 11.3; plan 03's 03.4): each case's command and pass rule, run by
# tools\mt-dir\out\dir-emu.exe (built by tools\mt-dir\build-emu.ps1). One JSON line a run is appended to --out.
#   python tools\mt-dir\test\run_dir.py [--only D-01,D-03] [--seed 1] [--no-hostile] [--out FILE] [--exe PATH]
# The emulator's time is virtual: one pass counts (not a timing test). The hostile switches run at 20%, 50% and 80%:
# the pass rule holds at 20%; 50% and 80% only report what broke and what the attacker held (directory-spec 11.2).
# With this round's frame body (dir-proto.h), DE0, D-02 and D-03's goodbye are expected to pass; D-01 only between
# open nodes; the rest fail until 03.5-03.8 (the registration says so before the run).
# 03.5 (dir-emu v2, 18 Nov): finding a swarm. Its targets: I3 (eight points, three disjoint paths, the density check),
# I3b (the same with the density check off: predicted to FAIL, as round 198: a pass rule that is expected to fail),
# D-07, D-07n (the thin swarm's helper) and NEW WH1 (WHO to a link partner, the DHT off).
# 03.6 (dir-emu v3, 18 Nov): a swarm's membership (HyParView's views, SWIM with Lifeguard, tickets). Its targets: D-01,
# D-03's crash half, D-04, D-06, P44, I2 (the flood's bytes) and NEW SW1, SW2, SW4, SW5, SW6, SW7 (SW3 waits for S-05).
# NOT VERIFIED: SW1 and SW2 (600 members, 60 min, 0.1 s ticks) may take tens of minutes each: time one first.
# 03.7 (dir-emu v4, 18 Nov): cards spread inside a swarm (mt-spread.h: lazy push, GRAFT at once, SYNC_HASH; plan 06's
# items). Its targets: D-01 (2 s), D-05, D-06, I2 (bytes) and NEW SP1-SP6; SP1 and D-01 again with --spread plumtree.
# 03.8 (dir-emu v5, 18 Nov): a head's view (mt-view.h: SAMPLE, OBSERVE, TOP by XOR, the hiding count per source, the
# head's own measure; idle sessions close). Its targets: D-02, D-04, D-05 (from the head's third minute), I2 (a head's
# view <= 512), I3f and NEW HV1-HV5; every head check is against the oracle's ranked set (directory-spec 11.3).
# 03.3 (dir-emu v6, 18 Nov): the TWICE made at step 5 and carried as kind 5 (kept for a known key); a SYNC entry carries a
# 4-byte hash of its bytes, so two versions of one id are fetched and seen. Its target: NEW TW1.
# 03.9 (dir-emu v7, 18 Nov): a model's availability (mt-avail.h) and a key DEAD twice in an hour ordered last in a TOP (the
# oracle does the same from the emulator's crashes). Its targets: NEW AV1, AV2, AV3, AV3b, AV4; D-06 and P44 again (their
# oracle now orders last a device that crashed twice in an hour).
# 03.10 (dir-emu v8, 18 Nov): the dial-back (mt-dialback.h) and `dir relays`. Its target: NEW RL1. (The real-process DB1-DB5
# are tools\mt-dir\test\test_dialback.py.)
# 09.2 (dir-emu v10, 19 Nov): the directory by unit (directory-spec 14). Its targets: NEW UN4 (the adviser's adjacency tie
# over the head's own counts) and UN5 (a run in every swarm of its units, a run over R_MAX refused, the counts per unit);
# DE0's trace with no run in it is v9's byte for byte (a span-1 stand-in card is v9's bytes).
# Round 326 (dir-emu v11, mt-node v9.5q, 19 Nov): round 325's failures, each cause fixed where it was (the case, the
# emulator or the protocol: directory-spec 5a.3, 5c.3, 5.1c and 11.3's v11 line); D-02 asks a source of the head.
# Round 328 (dir-emu v12, mt-node v9.5r, 19 Nov): decision 150 (D-01 from a cone or strict joiner's first session up; D-07n
# 95 of 100 in 30 s, all in 60 s); SP4's heads by the oracle, I5's view, RL1's relays among the open devices, SP6's EXVF
# (11.3's v12 paragraph); the protocol's in directory-spec 5a.4, 5b.3, 5c.4 and 12.10.
# Round 329's helper (dir-emu v13, mt-node v9.5s, 19 Nov): decision 152 (SW6 at 5 s p95; D-06's and P44's oracle: a key last
# only by a source's own record, a joiner from its first session up); the protocol's in directory-spec 5a.5 and 5c.5.
# Round 331's helper (dir-emu v14, mt-node v9.5t, 19 Nov): decision 154 (D-03's goodbye 0.5 s in 95 of 100 head-trials, 1 s in
# all; D-06's and P44's oracle sampled each second over 5 s and intersected; HV1's heads 8 contacts; D-07 from a cone or strict
# newcomer's first session up); a waiting message dropped with its session (11.2); the protocol's in directory-spec 5a.6, 5a.7,
# 5a.8 and 5b.4.
# Round 369's helper (dir-emu v26, 24 Nov): the protocol's directory-spec 5a.16 (decision 211); every line gains `swim`; SW1 and SW2
# count the slow members' false-DEAD episodes apart. No case's rule changed.
# Round 366's helper (dir-emu v25, 24 Nov): NEW SP3c (directory-spec 11.3): crashes under SP3's 5% loss from the 20th minute, their
# detection at every member, ticket holder and head, and the cuts of 5a's others' rule (DIR-I32) at each crash (no protocol change).
# Round 974's helper (dir-emu v50f, 9 Dec 2026; directory-spec 13.8 and 11.2; open item B.46 (b)): --quiet-share P, a share of
# quiet members. NEW, each only when named by --only, WRITTEN, NOT RUN: Q0 (the switch at 0 is the switch absent: DE0 and D-03
# run with nothing and with --quiet-share 0 give one trace, one count of events and the same measures, and neither line holds
# a "quiet" object), Q-D03 (D-03 at 10, 20 and 50 percent: the measure 13.8 owes, reported; judged only on what a quiet member
# may never show from outside: an active view above 2, an announce) and Q-RL1 (RL1 at 20 percent: the dial-back's world, where
# a quiet node's announces are counted). No regular case's rule changed, and none of the three is in the regular list.
import argparse, json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(HERE, '..', 'out', 'dir-emu.exe')); ap.add_argument('--only', default='')
ap.add_argument('--seed', type=int, default=1); ap.add_argument('--no-hostile', action='store_true')
ap.add_argument('--out', default=os.path.join(HERE, 'results.jsonl')); ap.add_argument('--cap-s', type=int, default=0)   # (round 521: 0, each case's own cap below)
ap.add_argument('--idle', action='store_true')   # round 521: dir-emu at the Idle priority class (Windows), for a run over 30 minutes
A = ap.parse_args()
ONLY = set(x for x in A.only.split(',') if x)

# (case, extra arguments, the rule as the plan words it)
CASES = [
    ('DE0',   [], '50 nodes, seed 1 twice, seed 2 once: the two seed-1 traces equal, seed 2 differs'),
    ('D-01',  [], '200 members, one joins: every head has its card <= 2 s after it was published (decision 150: a cone or strict joiner, after its first session to a member was up, that opening <= 20 s), 99 of 100 trials'),
    ('D-02',  [], 'a head asks a swarm member: the answer arrives one round trip after the ask (no third party asked)'),
    ('D-03',  [], 'goodbye: gone at every head that ranked it <= 0.5 s in 95 of 100 head-trials and <= 1 s in all (decision 154); crash: <= 5 s p95, <= 30 s max (DIR-I1)'),
    ('D-04',  [], "one of a head's three sources dies: the view kept from the other two; no card lapses early"),
    ('D-05',  [], "one source old-cards, one hide: the head's view equals the honest one within 5 s (by sequence)"),
    ('D-06',  [], "200 members, 10% leave and 10% join a minute, 30 min: 99% of the head's minutes right within 5 s (decision 152: the oracle's last by each source's own record, a joiner from its first session up; decision 154: a member demanded after 5 s in the truth's TOP, sampled each second)"),
    ('D-07',  [], 'no cache, the fake DHT only, open holders present: its swarm joined <= 10 s, 99 of 100 (decision 154: a cone or strict newcomer from its first session to a member up, that opening <= 20 s)'),
    ('D-07n', [], 'every holder cone or strict, one open observer of the previous block: joined <= 30 s in 95 of 100, all <= 60 s (decision 150)'),
    ('P44',   [], '400 members split in two 10 min: each half right while split; one view again <= 60 s after (decisions 152 and 154: the oracle as in D-06)'),
    ('I2',    [], 'DIR-I2: mean sent and received <= 12,500 B/s a device; a head <= 512 cards; DIR-I29 sessions'),
    ('I3',    [], "DIR-I3: 20% hostile DHT nodes 'near' on all 8 points, density on: >= 8 honest holders in 99% of 300 lookups"),
    ('I3b',   [], "I3 with the density check off: >= 8 honest in 99% of 300 lookups (PREDICTED TO FAIL, as round 198)"),
    ('I3f',   [], 'announce-flood x10 and x100, 300 new heads: >= 1 honest source in 99%; view >= 8 honest'),
    ('I5',    [], "DIR-I5: each ASN down in turn: every block keeps a holder; the head's ranked set drops the ASN's members <= 30 s"),
    ('WH1',   [], 'a head with no cache and the DHT off: its link partner, a holder, answers WHO: joined <= 2 s, 99 of 100'),
    # 03.6 (dir-emu v3): a swarm's membership (directory-spec 5a); D-01, D-03 (both halves), D-04, D-06, P44 and I2 above are its targets too
    ('SW1',   [], '20% liar-suspect, 600 members, 60 min: no honest member DEAD at an honest one > 30 s; false DEAD <= 5 an hour; DIR-I2 at every member'),
    ('SW2',   [], '5% of the members 2 s slow: false DEAD <= 1 an hour (their LHM rises)'),
    ('SW4',   [], '50 hostile JOINs in a minute at one contact: its view keeps >= 3 honest neighbours, never two of one network'),
    ('JG1',   [], 'v9.5o (5a.2, DIR-I38): 10 day-join nodes (observer cards) JOIN and NEIGHBOR honest contacts 10 min: none ever in an honest active view; each contact >= 3 honest neighbours'),
    ('SW5',   [], "X's five neighbours hostile, all accusing it: X ALIVE again at every honest member <= 62 s"),
    ('SW6',   [], 'a crash of a member whose neighbours are honest: DEAD at every member <= 5 s p95 (decision 152)'),
    ('SW7',   [], "a node asleep 20 s: no SUSPECT from it in its first period after; its incarnation raised by one"),
    # 03.7 (dir-emu v4): cards spread inside a swarm (directory-spec 5b); D-01 (2 s), D-05, D-06 and I2 (bytes) above are its targets too
    ('SP1',   [], '10% mute: every honest member holds a re-issued card <= 5 s after its issue, 99 of 100 cards (DIR-I17)'),
    ('SP2',   [], 'a member asleep 10 min: every card fresh at its wake in its store <= 10 s after'),
    ('SP3',   [], '5% loss: every honest member holds a re-issued card <= 5 s after its issue, 99 of 100 cards (DIR-I17)'),
    ('SP3c',  [], "round 366: SP3's 5% loss, 10 heads, 30 crashes from the 20th minute: DEAD at every online member and gone at every head that ranked it <= 5 s p95, <= 30 s max (D-03's crash figure, DIR-I1)"),
    ('SP4',   [], 'one key holding two blocks: both cards at every member of each swarm, at every head node whose oracle ranks it (20 heads); no TWICE'),
    ('BK1',   [], 'v9.5o (5b.2, DIR-I39): 5% other-block liars push newer cards of block 1 into swarm 0, 10 min: no honest store ever holds one; every honest member holds >= 95% of the honest cards'),
    ('SP5',   [], 'a hand-over card (field 11 loopback) published by a member: held by nobody else 30 s later'),
    ('SP6',   [], "a head's EXEV of 40,000 bytes and a member's EXVF, 5% loss: at every honest member and head <= 10 s; a forged EXVF held by nobody"),
    ('SP1',   ['--spread', 'plumtree'], "step B (Plumtree's eager tree): SP1's rule (a report: step A is the default)"),
    ('D-01',  ['--spread', 'plumtree'], "step B (Plumtree's eager tree): D-01's rule (a report: step A is the default)"),
    # 03.8 (dir-emu v5): a head's view (directory-spec 5c); D-01..D-06, P44, I2 and I3f above check the head's ranked set against the oracle now (11.3)
    ('HV1',   [], "20% hide, 600 members, 50 heads (8 contacts each: decision 154), 60 min: every head's best 16 hold >= 8 honest members in 99% of head-minutes"),
    ('HV2',   [], "members over 20 networks: every head's view holds >= 2 networks, every minute from 120 s"),
    ('HV3',   [], 'a card claiming 10x its speed and its honest twin on one device: every head orders by its own measure, the two within 25%'),
    ('HV4',   [], 'entries three fake-swarm nodes and one honest member: >= 1 honest source within 2 draws in every head; the disagreement said'),
    ('HV5',   [], "60 min: the cache's source kept as source 1 throughout; the other two slots re-drawn at least once each"),
    ('HV6',   [], 'v9.5o (5c.2, DIR-I41): 600 members on 30 networks, 30% filling and emptying every minute, 20 heads, honest sources, 30 min: no head counts a hiding source'),
    # 03.3 (dir-emu v6): the TWICE (directory-spec 3a.4)
    ('TW1',   [], 'a twice member in a swarm of 200 with 5 heads: 150 s after its issue its TWICE at every honest online member, its card in no honest store (members and heads), no TWICE of an honest key'),
    # 03.9 (dir-emu v7): a model's availability (directory-spec 12)
    ('AV1',   [], "block 3's three holders leave one by one: AVAILABLE -> AT RISK -> NOT AVAILABLE, each worse change 10-11 s after its candidate began (NOT AVAILABLE only after the fresh search found none); two return: AVAILABLE 60-61 s after"),
    ('AV2',   [], "one of a block's two holders flaps every 30 s: at most one change in 10 s, never back to AVAILABLE while it flaps"),
    ('AV3',   [], 'three sources claim 0 while the head reaches 3 holders: AVAILABLE throughout'),
    ('AV3b',  [], 'one source claims 65,535 for a block whose one real holder the head reaches: AT RISK throughout'),
    ('AV4',   [], "the head's line cut 30 s: UNKNOWN, never NOT AVAILABLE; AVAILABLE again after"),
    # 03.10 (dir-emu v8): relays from cards and the dial-back (directory-spec 13)
    ('RL1',   [], "600 members, 10% relays, every member asking dial-backs: at 300 s every member's dir relays gives >= 8 candidates, every one reachable, and every verdict matches its asker's router"),
    # 09.2 (dir-emu v10): the directory by unit (directory-spec 14)
    ('UN4',   [], "the adviser over units: 12 units, holders 0,4,0,1,4,(held x3),5,2,3,2, the run 5-7 held, a share of 1,000 MB: units 0,2,3,9,11,10 and 4 taken (4, adjacent to the held run, before 1, as thin); without the template 1 in its place"),
    ('UN5',   [], "a member's run of units 2-4 joins those three swarms only, its card at every member of them; a run of 9 units held by nobody (run_big); the head holds and measured it in units 2-4 only (UN-I4)"),
]
# (SW3, S-05's TWO-PLACES, waits for a link that keeps two sessions of one key: directory-spec 5a, named)
# each hostile switch with the case that shows it (the others run it too once 03.5-03.8 give them something to break)
HOSTILE = [('mute', 'D-01'), ('mute', 'D-06'), ('liar-suspect', 'D-06'), ('old-cards', 'D-04'), ('hide', 'D-04'), ('twice', 'D-01'),
           ('flap', 'D-06'), ('join-flood', 'D-06'), ('fake-swarm', 'D-07'), ('fake-swarm', 'WH1'), ('liar-suspect', 'SW1'), ('mute', 'SP1'), ('old-cards', 'SP1'), ('hide', 'HV1'), ('old-cards', 'D-05')]
# (round 720, G.27 (bx)) ('fake-swarm', 'HV1') left this list: in HV1's world a fake-swarm member answers TOP and SAMPLE as a hide
# member does and HV1's heads start from 8 given contacts, never a WHO, so its three lines gave the hide lines' very traces
# (round 702); the switch's own lie, its WHO answers, stays shown by D-07 and WH1 at each share and by HV4
SHARES = (0.2, 0.5, 0.8)

# round 521 (open item G.25 (g)): a cap a case, from what each took: SW1 7,062 s on v27 (round 372), I2 no result in 4 h on v24 (round
# 367: its time on v21 and v24 is G.27 (bv)'s measure), HV1 87-99 minutes (round 367); every other case 1 h as before; --cap-s, given,
# is every case's
CAPS = {'SW1': 14400, 'I2': 14400, 'HV1': 7200}
# round 702 (decision 262, 2 Dec): a case of hours without a result leaves the regular list: run only when named (--only I2)
ON_DEMAND = {'I2'}
# round 702: a control predicted to fail (the density check off, as round 198): its FAIL is the frame's expected result
EXPECT_FAIL = {'I3b'}
# round 702: a hostile run that is the case's own run (round 651: SW1 and SW1 at liar-suspect 0.2, one trace, 93 minutes twice)
SAME_AS_OWN = {('SW1', 'liar-suspect', 0.2)}
def cap_of(case): return A.cap_s if A.cap_s > 0 else CAPS.get(case, 3600)
def run(case, extra, hostile=''):
    args = [A.exe, '--case', case, '--seed', str(A.seed), '--json', A.out] + extra + (['--hostile', hostile] if hostile else [])
    t0 = time.time(); kw = {'creationflags': 0x00000040} if A.idle and os.name == 'nt' else {}   # (round 521: IDLE_PRIORITY_CLASS)
    try: p = subprocess.run(args, capture_output=True, text=True, timeout=cap_of(case), **kw)
    except subprocess.TimeoutExpired: print('TIMEOUT  %s %s (over its cap of %d s)' % (case, hostile, cap_of(case)), flush=True); return None
    line = (p.stdout.strip().splitlines() or [''])[-1]
    try: r = json.loads(line)
    except ValueError: print('NO RESULT  %s %s (exit %d): %s' % (case, hostile, p.returncode, (p.stderr or line)[-300:]), flush=True); return None
    return r, time.time() - t0

if not os.path.exists(A.exe): sys.exit('run_dir: %s not found: build it with tools\\mt-dir\\build-emu.ps1' % A.exe)
print('run_dir: %s, seed %d, results to %s' % (A.exe, A.seed, A.out), flush=True)
summary = []
for case, extra, rule in CASES:
    if ONLY and case not in ONLY: continue
    if case in ON_DEMAND and not ONLY: print('---- %s: SKIPPED (decision 262: run only when named, --only %s)' % (case, case), flush=True); summary.append((case, '', 'SKIPPED (on demand)')); continue
    print('---- %s: %s' % (case, rule), flush=True)
    got = run(case, extra)
    if not got: summary.append((case, '', 'NO RESULT')); continue
    r, wall = got
    word = ('PASS' if r['pass'] else 'FAIL') if case not in EXPECT_FAIL else ('FAIL (passed: the control did not fail)' if r['pass'] else 'PASS (fails as designed)')   # (round 702)
    print('%s  %s  %s  (%.0f s)' % (word, case, json.dumps(r['measures']), wall), flush=True)
    summary.append((case, '', word))
if not A.no_hostile:
    for sw, case in HOSTILE:
        if ONLY and case not in ONLY: continue
        for sh in SHARES:
            if (case, sw, sh) in SAME_AS_OWN: print('SKIP  %s with %s at %d%%: the same run as %s\'s own (round 702)' % (case, sw, int(sh * 100), case), flush=True); continue
            got = run(case, [], '%s:%g' % (sw, sh))
            if not got: summary.append((case, '%s:%g' % (sw, sh), 'NO RESULT')); continue
            r, wall = got; word = ('PASS' if r['pass'] else 'FAIL') if sh == 0.2 else 'REPORT'
            print('%s  %s with %s at %d%%  %s  (%.0f s)' % (word, case, sw, int(sh * 100), json.dumps(r['measures']), wall), flush=True)
            summary.append((case, '%s:%g' % (sw, sh), word if word != 'REPORT' else 'REPORT (%s)' % ('held' if r['pass'] else 'broke')))
# round 974 (dir-emu v50f; directory-spec 13.8 and 11.2). WRITTEN, NOT RUN. Each only when named: --only Q0,Q-D03,Q-RL1
#   Q0     --quiet-share 0 against the switch absent, DE0 and D-03: the trace, the events and every measure equal, no "quiet" object
#   Q-D03  D-03 with 10, 20 and 50 percent of its devices quiet: the line's "quiet" object printed whole (the quiet devices' bytes
#          beside the full members', quiet.case: the crash and goodbye head-trials apart by the leaving member's kind). Under a
#          rule only: some member is quiet and the quiet are no more than the members, no quiet node's active view above 2 at the end, no
#          quiet node announced (DQ-I3). D-03's own rule (DIR-I1 over all the members) is said beside it, not judged: 13.8 says a
#          quiet member that crashes is taken DEAD later, and nothing bounds the share
#   Q-RL1  RL1 with 20 percent quiet: the same rule. By reading alone (nothing was run): a quiet node whose dial-back says
#          reachable announces (dir-proto.h's meet_tick has that second way; mt-node's --dir-quiet closes only the first), so
#          quiet_announces above 0 is expected here until the header closes it: a FAIL of this line is that finding, measured
# What none of them can say before a run: how many devices the seed's draw makes quiet in a world of 200 (about the share, not
# exactly); whether a view of 2 ever stands at 3 for a moment at the end of a run; what D-03's own rule does at each share.
QUIET_CASES = (('Q-D03', 'D-03', (10, 20, 50)), ('Q-RL1', 'RL1', (20,)))
if 'Q0' in ONLY:
    for case in ('DE0', 'D-03'):
        print('---- Q0 on %s: --quiet-share 0 is the switch absent (one trace, one count of events, the same measures, no "quiet" object)' % case, flush=True)
        g0 = run(case, []); g1 = run(case, ['--quiet-share', '0'])
        if not g0 or not g1: summary.append(('Q0', case, 'NO RESULT')); continue
        r0, r1 = g0[0], g1[0]; diff = [k for k in ('trace', 'events', 'pass', 'measures', 'drops', 'records', 'swim', 'frame_bytes', 'wait_dropped') if r0.get(k) != r1.get(k)]
        word = 'PASS' if not diff and 'quiet' not in r0 and 'quiet' not in r1 else 'FAIL'
        print('%s  Q0 on %s  (trace %s and %s; differing fields %s; a "quiet" object in %s)' % (word, case, r0.get('trace'), r1.get('trace'), diff or 'none', [n for n, r in (('the plain run', r0), ('the run at 0', r1)) if 'quiet' in r] or 'neither'), flush=True)
        summary.append(('Q0', case, word))
for name, case, shares in QUIET_CASES:
    if name not in ONLY: continue
    for sh in shares:
        print('---- %s: %s with --quiet-share %d' % (name, case, sh), flush=True)
        got = run(case, ['--quiet-share', str(sh)])
        if not got: summary.append((name, '%d%% quiet' % sh, 'NO RESULT')); continue
        r, wall = got; q = r.get('quiet') or {}
        ok = bool(q) and 0 < q.get('quiet_members', 0) <= q.get('members', 0) and q.get('quiet_active_max', 99) <= 2 and q.get('quiet_announces', 1) == 0
        word = 'PASS' if ok else 'FAIL'
        print('%s  %s at %d%%  quiet %s  (%s\'s own rule over all members %s: %s; %.0f s)' % (word, name, sh, json.dumps(q), case, 'held' if r['pass'] else 'broke', json.dumps(r['measures']), wall), flush=True)
        summary.append((name, '%d%% quiet' % sh, word))
# round 977 (lane D; directory-spec 5c.19, B1 to B4; DIR-I109 to DIR-I111, DIR-I113). WRITTEN, NOT RUN. Each only when named:
# --only RB0,RB,B4
#   RB0  the switches at 0 against the switches absent (DE0, D-03, D-04): one trace, one count of events, the same measures,
#        no "recover" object
#   RB   RB1 to RB5 with --recover 1 under each case's own rule; beside each its control at --recover 0, reported only
#        (a control that passes says the case does not show its part to matter: decision 289 (3))
#   B4   D-03, D-04 and SP3c with --recover 1 --rb4 1 against --recover 1: each case's own rule on both arms
# What none of them can say before a run: whether B4's arm moves a case's trace at all (a world with no slot missed
# beside a fresh one never reaches it: b4_obs 0 says so in the line).
if 'RB0' in ONLY:
    for case in ('DE0', 'D-03', 'D-04'):
        print('---- RB0 on %s: --recover 0 --rb4 0 is the switches absent' % case, flush=True)
        g0 = run(case, []); g1 = run(case, ['--recover', '0', '--rb4', '0'])
        if not g0 or not g1: summary.append(('RB0', case, 'NO RESULT')); continue
        r0, r1 = g0[0], g1[0]; diff = [k for k in ('trace', 'events', 'pass', 'measures', 'drops', 'records', 'swim', 'frame_bytes', 'wait_dropped') if r0.get(k) != r1.get(k)]
        word = 'PASS' if not diff and 'recover' not in r0 and 'recover' not in r1 else 'FAIL'
        print('%s  RB0 on %s  (trace %s and %s; differing fields %s)' % (word, case, r0.get('trace'), r1.get('trace'), diff or 'none'), flush=True)
        summary.append(('RB0', case, word))
if 'RB' in ONLY:
    for case in ('RB1', 'RB2', 'RB3', 'RB4', 'RB5'):
        print('---- RB: %s with --recover 1, and its control at --recover 0' % case, flush=True)
        g1 = run(case, ['--recover', '1']); g0 = run(case, ['--recover', '0'])
        if not g1: summary.append((case, 'recover 1', 'NO RESULT')); continue
        r1, wall = g1; word = 'PASS' if r1['pass'] else 'FAIL'
        ctl = 'no result' if not g0 else ('fails (the part matters here)' if not g0[0]['pass'] else 'passes (the case does not show its part to matter)')
        print('%s  %s  %s  recover %s  (the control %s; %.0f s)' % (word, case, json.dumps(r1['measures']), json.dumps(r1.get('recover')), ctl, wall), flush=True)
        summary.append((case, 'recover 1', word)); summary.append((case, 'recover 0', 'REPORT (the control %s)' % ctl))
if 'B4' in ONLY:
    for case in ('D-03', 'D-04', 'SP3c'):
        print('---- B4: %s with --recover 1 --rb4 1 against --recover 1' % case, flush=True)
        g1 = run(case, ['--recover', '1', '--rb4', '1']); g0 = run(case, ['--recover', '1'])
        if not g1 or not g0: summary.append(('B4', case, 'NO RESULT')); continue
        r1, r0 = g1[0], g0[0]; q = r1.get('recover') or {}
        word = 'PASS' if r1['pass'] and 'b4' in q else 'FAIL'
        print('%s  B4 on %s  %s  recover %s  (without rb4: %s, %s, recover %s)' % (word, case, json.dumps(r1['measures']), json.dumps(q), 'held' if r0['pass'] else 'broke', json.dumps(r0['measures']), json.dumps(r0.get('recover'))), flush=True)
        summary.append(('B4', case, word)); summary.append(('B4', case + ' ctl', 'REPORT (%s)' % ('held' if r0['pass'] else 'broke')))
print('== summary')
for c, h, w in summary: print('  %-6s %-18s %s' % (c, h, w))
n_rule = [w.split(' (')[0] for c, h, w in summary if w.split(' (')[0] in ('PASS', 'FAIL', 'NO RESULT') and not w.startswith('SKIPPED')]   # (round 702: I3b's words counted by their first word)
print('== %d of %d runs under a pass rule pass' % (sum(1 for w in n_rule if w == 'PASS'), len(n_rule)))
