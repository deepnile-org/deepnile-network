# The many-node emulation's tests (docs\link-emulation-spec.md 13; plan 02's round 02.12): SC1-SC4.
#   SC1 scenarios\l22-200.jsonl: 200 nodes in 100 homes, 50 pairs at once with a member relay known: every rule PASS
#   SC2 scenarios\m2-numbers.jsonl ten times (a timing test): each rule's passes of 10; SC2 passes when every rule passed 10 of 10
#   SC3 scenarios\l11-three.jsonl, l26-sleep.jsonl (about 12 minutes: a 10-minute sleep), l30-strict.jsonl: each ALL PASS
#   SC4 mt-node --router-kind behind netsim's eight kinds with two STUN servers: easy for the six eim kinds, hard for adm and
#       symmetric; the port kept for the five with pp; no public address printed; refused with one server and with two on
#       one IP. SKIP on a binary without --router-kind (its selftest has no RK line)
#   --long: m2-numbers held 8 h (--end 28800): R9 over it (the nightly run before M2's 24 h)
#   python test_scenarios.py BIN [--only SC1,SC2,SC3,SC4] [--runs 10] [--long] [--out DIR]
# Ends "ALL PASS" when nothing failed (a SKIP is said, never failed). Its ports: scenario.py's base 32000-35399; SC4's 36000-36300.
import argparse, json, os, re, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--only', default=''); ap.add_argument('--runs', type=int, default=10)
ap.add_argument('--long', action='store_true'); ap.add_argument('--out', default='')
A = ap.parse_args()
BIN = os.path.abspath(A.bin); ONLY = set(x for x in A.only.split(',') if x)
OUT = os.path.abspath(A.out or os.path.join(HERE, 'scenarios-' + time.strftime('%H%M%S'))); os.makedirs(OUT, exist_ok=True)
RES = []
def check(name, verdict, detail):
    RES.append((name, verdict)); print('%-4s %s %s' % (verdict, name, detail), flush=True)
def want(x): return not ONLY or x in ONLY
def scen(fname, out, extra=(), end=None):   # one run of scenario.py: (exit code, its rules from timeline.json, its last lines)
    path = os.path.join(HERE, 'scenarios', fname); tmo = (end or 900) + 600
    try: r = subprocess.run([sys.executable, '-u', os.path.join(HERE, 'scenario.py'), path, '--bin', BIN, '--out', out] + list(extra), cwd=HERE, capture_output=True, text=True, timeout=tmo)
    except subprocess.TimeoutExpired: return 'timeout', [], 'scenario.py did not end within %d s' % tmo
    open(os.path.join(out + '.stdout.txt'), 'w', encoding='utf-8').write(r.stdout + r.stderr)
    tl = os.path.join(out, 'timeline.json'); rules = json.load(open(tl, encoding='utf-8'))['rules'] if os.path.exists(tl) else []
    return r.returncode, rules, ' | '.join((r.stdout + r.stderr).strip().splitlines()[-3:])[:300]
def label(r): return '%s %s' % (r['rule'], ','.join(sorted(set(str(x.get('pair')) for x in r.get('items', []) if x.get('pair') not in (None, '-'))))[:40]) if r.get('items') else r['rule']

try:
    if want('SC1'):
        rc, rules, tail = scen('l22-200.jsonl', os.path.join(OUT, 'sc1'), end=60)
        bad = [r for r in rules if r['verdict'] != 'PASS']
        check('SC1 l22-200', 'PASS' if rc == 0 and rules and not bad else 'FAIL', 'exit %s; %d rules, %s' % (rc, len(rules), '; '.join('%s %s: %s' % (r['rule'], r['verdict'], r['words'][:120]) for r in bad[:4]) if bad else tail))
    if want('SC2'):
        tally = {}; rcs = []
        for k in range(A.runs):
            rc, rules, tail = scen('m2-numbers.jsonl', os.path.join(OUT, 'sc2-run%02d' % (k + 1)), end=60); rcs.append(rc)
            for r in rules:
                t = tally.setdefault((r['n'], label(r)), {'PASS': 0, 'FAIL': 0, 'VOID': 0, 'm': []}); t[r['verdict']] += 1
                if r.get('measured') is not None: t['m'].append(r['measured'])
            print('note SC2 run %d of %d: exit %s' % (k + 1, A.runs, rc), flush=True)
        for (n, lb), t in sorted(tally.items()):
            print('SC2 rule %3d %-30s PASS %d of %d, FAIL %d, VOID %d%s' % (n, lb, t['PASS'], A.runs, t['FAIL'], t['VOID'], ('; measured %s' % ', '.join('%.3f' % x for x in t['m'][:10])) if t['m'] else ''), flush=True)
        whole = tally and all(t['PASS'] == A.runs for t in tally.values()) and len(rcs) == A.runs
        check('SC2 m2-numbers x%d' % A.runs, 'PASS' if whole else 'FAIL', 'every rule passed %d of %d' % (A.runs, A.runs) if whole else 'rules short of %d of %d: %s' % (A.runs, A.runs, ', '.join('%s %d' % (lb, t['PASS']) for (n, lb), t in sorted(tally.items()) if t['PASS'] != A.runs)[:300]))
    if want('SC3'):
        for f, end in (('l11-three.jsonl', 70), ('l26-sleep.jsonl', 720), ('l30-strict.jsonl', 80)):
            rc, rules, tail = scen(f, os.path.join(OUT, 'sc3-' + f.split('.')[0]), end=end)
            bad = [r for r in rules if r['verdict'] != 'PASS']
            check('SC3 ' + f.split('.')[0], 'PASS' if rc == 0 and rules and not bad else 'FAIL', 'exit %s; %d rules, %s' % (rc, len(rules), '; '.join('%s %s: %s' % (r['rule'], r['verdict'], r['words'][:120]) for r in bad[:4]) if bad else tail))
    if want('SC4'):
        st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=120).stdout
        if 'router kind RK' not in st:
            m = re.search(r'\((mt-node v[^)]+)\)', st); check('SC4 router-kind', 'SKIP', '(%s has no --router-kind: its selftest has no RK line)' % (m.group(1) if m else 'this binary'))
        else:
            sys.path.insert(0, HERE); import netsim
            KIND8 = ['full-cone', 'restricted', 'port-restricted', 'port-restricted-nh', 'adm', 'symmetric', 'r133', 'r133-hairpin']
            B = 36000; STUN = B + 10; homes = [dict(h=10 + j, inside=B + 100 + 10 + j, kind=k) for j, k in enumerate(KIND8)]
            hf = os.path.join(OUT, 'sc4-homes.json'); json.dump(homes, open(hf, 'w'))
            procs = [subprocess.Popen([sys.executable, '-u', os.path.join(HERE, 'netsim.py'), '--homes', hf, '--ctl', str(B), '--log', os.path.join(OUT, 'sc4-netsim.log')], stdout=open(os.path.join(OUT, 'sc4-netsim.out'), 'w'), stderr=subprocess.STDOUT, cwd=OUT),
                     subprocess.Popen([sys.executable, '-u', os.path.join(HERE, 'stun_fake.py'), str(STUN), '127.0.0.1'], cwd=OUT),
                     subprocess.Popen([sys.executable, '-u', os.path.join(HERE, 'stun_fake.py'), str(STUN), '127.0.0.2'], cwd=OUT)]
            try:
                t0 = time.time()
                while time.time() - t0 < 20 and 'NETSIM ready' not in open(os.path.join(OUT, 'sc4-netsim.out')).read(): time.sleep(0.2)
                right = 0; lines = []
                for j, k in enumerate(KIND8):
                    H = 10 + j; e = dict(os.environ); e.pop('MTL_FIXED_PORT', None); e.update(MTL_NATBOX='127.0.0.1:%d' % (B + 100 + H), MTL_NO_V6='1')
                    r = subprocess.run([BIN, '--router-kind', '--stun', '127.0.0.1:%d' % STUN, '--stun2', '127.0.0.2:%d' % STUN, '--bind', '127.%d.0.2' % H, '--udp', str(B + 200 + H)], capture_output=True, text=True, timeout=30, env=e)
                    o = r.stdout + r.stderr; open(os.path.join(OUT, 'sc4-%s.txt' % k), 'w').write(o)
                    said = 'easy' if '(easy)' in o else 'hard' if '(hard)' in o else '?'; kept = re.search(r'outside port kept: (yes|no)', o)
                    w_kind = 'easy' if netsim.KINDS[k]['map'] == 'eim' else 'hard'; w_kept = 'yes' if netsim.KINDS[k]['pp'] else 'no'
                    good = r.returncode == 0 and said == w_kind and kept and kept.group(1) == w_kept and '127.0.0.' not in o
                    right += good; lines.append('%s %s/%s%s' % (k, said, kept.group(1) if kept else '?', '' if good else ' (want %s/%s, exit %s)' % (w_kind, w_kept, r.returncode)))
                check('SC4 router-kind in the eight kinds', 'PASS' if right == 8 else 'FAIL', '%d of 8 right: %s' % (right, ', '.join(lines)))
                r1 = subprocess.run([BIN, '--router-kind', '--stun', '127.0.0.1:%d' % STUN], capture_output=True, text=True, timeout=30)
                r2 = subprocess.run([BIN, '--router-kind', '--stun', '127.0.0.1:%d' % STUN, '--stun2', '127.0.0.1:%d' % (STUN + 1)], capture_output=True, text=True, timeout=30)
                ok1 = r1.returncode == 2 and 'two STUN servers' in (r1.stdout + r1.stderr); ok2 = r2.returncode == 2 and 'share an address' in (r2.stdout + r2.stderr)
                check('SC4 router-kind refusals', 'PASS' if ok1 and ok2 else 'FAIL', 'one server: exit %s %s; one IP: exit %s %s' % (r1.returncode, ok1, r2.returncode, ok2))
            finally:
                for p in procs:
                    try: p.kill()
                    except Exception: pass
    if A.long:
        rc, rules, tail = scen('m2-numbers.jsonl', os.path.join(OUT, 'sc2-long'), ['--end', '28800'], end=28800)
        r9 = [r for r in rules if r['rule'].startswith('R9')]
        check('SC2-long m2-numbers 8 h', 'PASS' if r9 and all(r['verdict'] == 'PASS' for r in r9) else 'FAIL', '; '.join('%s %s: %s' % (r['rule'], r['verdict'], r['words'][:150]) for r in r9) or tail)
finally:
    pass
n_fail = sum(1 for _, v in RES if v == 'FAIL'); n_pass = sum(1 for _, v in RES if v == 'PASS'); n_skip = sum(1 for _, v in RES if v == 'SKIP')
print('== %d pass, %d fail, %d skip' % (n_pass, n_fail, n_skip))
if RES and n_fail == 0: print('ALL PASS')
sys.exit(0 if RES and n_fail == 0 else 1)   # round 1001: a failed rule was exit 0
