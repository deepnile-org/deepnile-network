# The network's means' test (plan 05's round 05.8, the plan's R3; docs\latency-observability-spec.md B4.1): mt-agg.h's
# push-sum with masks over tools\obs\out\agg-sim.exe's in-memory network. No socket, no file, no model.
#   R3a 1,000 devices: every estimate within 1 % of the weighted mean after 50 rounds (seeds 1-3; 40 until round 313:
#       at 40 the worst of 1,000 was 0.14-1.08 % over 13 seeds, the knee of the curve; at 45 0.065 %, at 50 0.005 % for seed 1)
#   R3b a release's crash value doubled at the next epoch's start: every device sees 1.8 times the old mean within 30 simulated
#       minutes (180 rounds of 10 s: O-I1), and no estimate spoiled
#   R3c O-I2 as a measure: the correlation between the devices' values and what their first halves showed is under 0.2
#   R3d the mass kept: the sums of w and of s to 10^-9 (O-I4)
#   R3e 10 % of the devices gone after mixing (round 20): every estimate still within 5 % of the first mean
#   R3f 10 % gone before mixing (round 0): how often an estimate is more than 5 % off is said (the named limit of the masks
#       without dropout recovery); the check is that the run ends and says it, not a figure
#   R3g (B4.4, O-I2b, per receiver; written 19 Nov, agg-sim --measure): small views (--deg 1: about a third of the devices
#       with one neighbour; --deg 2): no device's item has its three masks all at the neighbour its first weighted half went
#       to (exposed 0), every device's masks of an item reach two neighbours at least (min_split >= 2), and the devices
#       that held back are exactly those whose view held fewer than two (held_back = small_view > 0 at --deg 1). The mass
#       and the error are said, not checked: a device that holds back takes its own weight out (B4.4 (1)). An agg-sim
#       before 19 Nov has no --measure (exit 2): R3g FAILs there, as it must.
#   python tools\obs\test_agg.py [--sim tools\obs\out\agg-sim.exe]
import argparse, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument('--sim', default=os.path.join(HERE, 'out', 'agg-sim.exe')); A = ap.parse_args()
SIM = os.path.abspath(A.sim); RES = []
def check(name, ok, detail): RES.append(ok); print('%-4s %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def run(*args):
    r = subprocess.run([SIM] + [str(a) for a in args], capture_output=True, text=True, timeout=900)
    try: return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError): return {'error': (r.stdout + r.stderr).strip()[:200], 'exit': r.returncode}
st = subprocess.run([SIM, '--selftest'], capture_output=True, text=True, timeout=120)
check('selftest', st.returncode == 0, st.stdout.strip()[:200])
R = [run('--devices', 1000, '--rounds', 50, '--seed', s) for s in (1, 2, 3)]
check('R3a 1,000 devices within 1 % after 50 rounds', all(r.get('max_rel_err', 9) <= 0.01 for r in R), '(the largest errors %s)' % [r.get('max_rel_err', r.get('error')) for r in R])
check('R3c the first halves do not show the values (O-I2)', all(abs(r.get('corr', 9)) < 0.2 for r in R), '(correlations %s; 1.0 would be no masks)' % [round(r.get('corr', 9), 4) for r in R])
check('R3d the mass kept (O-I4)', all(r.get('mass_err_w', 1) <= 1e-9 and r.get('mass_err_s', 1) <= 1e-9 for r in R), '(%s)' % [(r.get('mass_err_w'), r.get('mass_err_s')) for r in R])
D = run('--devices', 1000, '--rounds', 40, '--seed', 4, '--double', '--double-rounds', 180)
check('R3b a doubled crash value seen within 30 minutes (O-I1)', 0 <= D.get('rounds_to_double', -1) <= 180 and D.get('spoiled', 1) == 0,
      '(every device at 1.8 times after %s rounds of 10 s; the least ratio %s; spoiled %s)' % (D.get('rounds_to_double'), D.get('min_ratio'), D.get('spoiled')))
E = run('--devices', 1000, '--rounds', 40, '--seed', 5, '--leave', 0.1, '--leave-round', 20)
check('R3e 10 % gone after mixing: within 5 %', E.get('max_rel_err', 9) <= 0.05, '(the largest error %s)' % E.get('max_rel_err', E.get('error')))
F = [run('--devices', 1000, '--rounds', 40, '--seed', s, '--leave', 0.1, '--leave-round', 0) for s in range(10, 20)]
off = sum(1 for f in F if f.get('max_rel_err', 9) > 0.05)
check('R3f 10 % gone before mixing: said', all('max_rel_err' in f for f in F), '(%d of %d runs had an estimate more than 5 %% off: the masks\' named limit; the largest errors %s)' % (off, len(F), [round(f.get('max_rel_err', 9), 3) for f in F]))
G = [run('--devices', 1000, '--rounds', 50, '--seed', s, '--deg', dg, '--measure') for s, dg in ((21, 1), (22, 1), (23, 2))]
check('R3g no one neighbour gets every mask and the first half (O-I2b)',
      all(g.get('measure') == 1 and g.get('exposed', 1) == 0 and g.get('min_split', 0) >= 2 and g.get('held_back', -1) == g.get('small_view', -2) for g in G)
      and G[0].get('held_back', 0) > 0 and G[1].get('held_back', 0) > 0,
      '(exposed %s, min_split %s, held_back %s of small_view %s; the error %s, the mass %s: said)' % ([g.get('exposed', g.get('error')) for g in G], [g.get('min_split') for g in G],
       [g.get('held_back') for g in G], [g.get('small_view') for g in G], [g.get('max_rel_err') for g in G], [g.get('mass_err_w') for g in G]))
n = sum(RES); print('== %d of %d checks pass' % (n, len(RES)))
if RES and n == len(RES): print('ALL PASS')
