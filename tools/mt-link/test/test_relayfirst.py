# test_relayfirst.py: round 1002's emulation test (docs\link-spec.md 19, mt-node v9.8zl; open item G.27 (ap)'s R2 and R4).
# It runs scenarios\r1002-relayfirst.jsonl with scenario.py RUNS times (ten by default: a timing check counts only after
# ten passes), the nodes marked "old" on --old (v9.8zk by default), and reads each run's timeline.json and the nodes' logs:
#   RF0 every process lived as the file says, and no reset without a cause (R0, R9)
#   RF1 five first contacts of port-restricted homes, a member relay known (f1-f4 a side 0.5 s later, f5 both at once):
#       R2's median within 0.5 s and each pair up within 1 s (R1): LK-I4's purpose
#   RF2 a side whose UP came through the relay is off it (a PATH line "off the relay") within 3 s of its UP (LK-I5)
#   RF3 each f node's first 30-s status line says to_relay=N with N at most 12 (one relay: LK-I4's bound)
#   RF4 a v9.8zl node and an older one (--old), the older first (o1) and the newer first (o2): up within 1 s (R1; LK-I8)
#   RF5 m1 and m2, born on the relay and probed, one side of each moved (m1's a, m2's b): the probe back within 1 s (R4)
#   RF6 the moved node: its first QUIET after the move comes within 1 s and says "its pair registered again" (LK-I6); when a
#       MAPPED line named its new address is reported, not judged (link-path-spec 22's voices decide it)
#   RF7 a false warm silence (w1b frozen 1.5 s): w1a's QUIET within 0.7 s (R6), warm, its line saying both asks; between it
#       and its BACK no DHT lookup, home record get or put, or announce of the pair's names (LK-I2, LK-I6) and no MAPPED
#       naming another address; its BACK within 1 s of the resume
# A check passes when it passed in every run with a verdict (a VOID run, the tool late, is said and not counted); with fewer
# than ten runs with a verdict it is NOT COUNTED. On v9.8zk as BIN (the control, the same file) RF1 and RF4 to RF7 fail.
# Everything on 127.0.0.0/8 (scenario.py's EM-I6); the key files are the runs' own (scenario.py's), never printed. Its
# memory guard (8 GB free) is scenario.py's.
#   python test_relayfirst.py BIN [--old OLD] [--runs 10] [--out DIR] [--base P]
# Exit: 0 every RF passes; 1 one fails; 2 refused (scenario.py's refusal: the file, the memory, a selftest); 3 not counted.
import argparse, json, os, re, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)
import scenario   # (its file reader: the checks' numbers, as the timeline names them)
EXE = '.exe' if os.name == 'nt' else ''
ap = argparse.ArgumentParser()
ap.add_argument('bin')
ap.add_argument('--old', default=os.path.join(ROOT, 'tools', 'mt-link', 'out', 'mt-node-v98zk' + EXE))
ap.add_argument('--runs', type=int, default=10)
ap.add_argument('--out', default='')
ap.add_argument('--base', type=int, default=None)
A = ap.parse_args()
BIN, OLD = os.path.abspath(A.bin), os.path.abspath(A.old)
FILE = os.path.join(HERE, 'scenarios', 'r1002-relayfirst.jsonl')
OUTROOT = os.path.abspath(A.out or os.environ.get('LINKTEST_OUT') or os.getcwd())
OUT = os.path.join(OUTROOT, 'relayfirst-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
if not os.path.isfile(OLD): print('REFUSED: no older binary at %s (--old)' % OLD, flush=True); sys.exit(2)
SC = scenario.load(FILE, None, A.base, None)
CHECKS = {e['_i']: e for e in SC.events if e['do'] == 'check'}
F_PAIRS, O_PAIRS = ['f1', 'f2', 'f3', 'f4', 'f5'], ['o1', 'o2']
MOVED = {'m1': 'm1a', 'm2': 'm2b'}
W_PAIR, W_FROZEN, W_SEEN = 'w1', 'w1b', 'w1a'
RFS = ['RF0', 'RF1', 'RF2', 'RF3', 'RF4', 'RF5', 'RF6', 'RF7']
LRE = re.compile(r'^(\d+\.\d+) (?:\d\d:\d\d:\d\d )?(.*)$')

def node_lines(run, n):   # (t, text) of a node's log, the runner's seconds first (scenario.py's reader writes them)
    out = []
    try:
        for l in open(os.path.join(run, 'nodes', '%s-1.log' % n), encoding='utf-8', errors='replace'):
            m = LRE.match(l.rstrip('\n'))
            if m: out.append((float(m.group(1)), m.group(2)))
    except OSError: pass
    return out
def rules_where(tl, pred): return [r for r in tl['rules'] if r['n'] in CHECKS and pred(CHECKS[r['n']])]
def verdict(rs):   # FAIL if one failed, VOID if none failed and one is void, else PASS; the words of what did not pass
    if not rs: return 'FAIL', 'the rule is not in the timeline'
    v = [r['verdict'] for r in rs]; bad = [r['words'] for r in rs if r['verdict'] != 'PASS']
    return ('FAIL' if 'FAIL' in v else 'VOID' if 'VOID' in v else 'PASS'), ('; '.join(bad) if bad else '; '.join(r['words'] for r in rs))[:300]
def both(*vw):   # several parts: FAIL first, then VOID
    v = [x[0] for x in vw]; w = '; '.join(x[1] for x in vw if x[0] != 'PASS') or '; '.join(x[1] for x in vw)
    return ('FAIL' if 'FAIL' in v else 'VOID' if 'VOID' in v else 'PASS'), w[:400]
def ev_t(tl, do, node):
    for e in tl['events']:
        if e['do'] == do and e.get('node') == node: return e['t']
    return None
def mapped_at(lines):   # (t, address) of every MAPPED line
    return [(t, x.split()[1].rstrip(';,')) for t, x in lines if x.startswith('MAPPED ') and len(x.split()) > 1]

def rf2(run):
    bad, said = [], []
    for pn in F_PAIRS:
        for n in (SC.pairs[pn]['a'], SC.pairs[pn]['b']):
            ls = node_lines(run, n); up = next(((t, x) for t, x in ls if x.startswith('UP %s ' % pn)), None)
            if up is None: bad.append('%s: no UP line for %s' % (n, pn)); continue
            if not up[1].split()[2].startswith('relay:'): said.append('%s direct' % n); continue
            off = next((t for t, x in ls if t >= up[0] and x.startswith('PATH %s:' % pn) and 'off the relay' in x), None)
            if off is None or off - up[0] > 3.0: bad.append('%s: up through the relay at %.2f s, %s' % (n, up[0], 'off it only %.2f s later' % (off - up[0]) if off is not None else 'never off it'))
            else: said.append('%s off the relay %.2f s after UP' % (n, off - up[0]))
    return ('FAIL', '; '.join(bad)) if bad else ('PASS', ', '.join(said))
def rf3(run):
    bad, said = [], []
    for pn in F_PAIRS:
        for n in (SC.pairs[pn]['a'], SC.pairs[pn]['b']):
            st = next((x for t, x in node_lines(run, n) if x.startswith('SESSION %s ' % pn)), None)
            m = re.search(r' to_relay=(\d+)', st or '')
            if not m: bad.append('%s: no 30-s status line with to_relay' % n); continue
            k = int(m.group(1)); said.append('%s %d' % (n, k))
            if k > 12: bad.append('%s: to_relay=%d (LK-I4: 12 at most with one relay)' % (n, k))
    return ('FAIL', '; '.join(bad)) if bad else ('PASS', 'to_relay ' + ', '.join(said))
def rf6(run, tl):
    bad, said = [], []
    for pn, n in sorted(MOVED.items()):
        tm = ev_t(tl, 'move', n)
        if tm is None: bad.append('%s: its move is not in the timeline' % n); continue
        ls = node_lines(run, n); mp = mapped_at(ls)
        before = [a for t, a in mp if t < tm]; a0 = before[-1] if before else None
        new = next((t for t, a in mp if t >= tm and a != a0), None)
        q = next(((t, x) for t, x in ls if t >= tm and x.startswith('QUIET %s:' % pn)), None)
        mw = 'its new address measured %s' % ('%.2f s after the move' % (new - tm) if new is not None else 'never (no MAPPED line naming another)')
        if q is None or q[0] - tm > 1.0: bad.append('%s: %s (%s)' % (n, 'no QUIET after its move' if q is None else 'its QUIET %.2f s after its move' % (q[0] - tm), mw)); continue
        if 'its pair registered again' not in q[1]: bad.append('%s: its QUIET after the move does not say its pair registered again (%s)' % (n, q[1][:90])); continue
        said.append('%s QUIET %.2f s after the move, registered again; %s' % (n, q[0] - tm, mw))
    return ('FAIL', '; '.join(bad)) if bad else ('PASS', '; '.join(said))
def rf7(run, tl):
    tf, tr = ev_t(tl, 'freeze', W_FROZEN), ev_t(tl, 'resume', W_FROZEN)
    if tf is None or tr is None: return 'FAIL', 'the freeze or the resume is not in the timeline'
    ls = node_lines(run, W_SEEN); bad = []
    q = next(((t, x) for t, x in ls if t >= tf and x.startswith('QUIET %s:' % W_PAIR)), None)
    if q is None: return 'FAIL', '%s wrote no QUIET after the freeze' % W_SEEN
    if 'a warm session' not in q[1]: bad.append('its QUIET is not the warm one: %s' % q[1][:80])
    for w in ('; its pair registered again', '; our public address asked'):
        if w not in q[1]: bad.append('its QUIET line lacks "%s"' % w.strip('; '))
    b = next((t for t, x in ls if t > q[0] and x.startswith('BACK %s ' % W_PAIR)), None)
    if b is None or b - tr > 1.0: bad.append('BACK %s' % ('%.2f s after the resume' % (b - tr) if b is not None else 'never'))
    upto = b if b is not None else q[0] + 10.0
    # (a lookup's line comes at its end, saying how long it took: its start is the line's time less that)
    look = re.compile(r'^DHT (?:(?:find6?|home get6?) %s|(?:announce6?|home put6?) %s)\b' % (W_FROZEN, W_SEEN)); took = re.compile(r'\((\d+\.\d) s\)$')
    def began(t, x): m = took.search(x); return t - (float(m.group(1)) if m else 0.0)
    hits = [x for t, x in ls if look.match(x) and q[0] - 0.05 <= began(t, x) <= upto]
    if hits: bad.append('between its QUIET and its BACK: %s' % ' | '.join(h[:60] for h in hits[:3]))
    mp = mapped_at(ls); a0 = ([a for t, a in mp if t < q[0]] or [None])[-1]
    if any(q[0] <= t <= upto and a != a0 for t, a in mp): bad.append('a MAPPED line naming another address (nothing moved)')
    return ('FAIL', '; '.join(bad)) if bad else ('PASS', 'QUIET %.2f s after the freeze, BACK %.2f s after the resume' % (q[0] - tf, b - tr))

def one(i):
    run = os.path.join(OUT, 'run%02d' % (i + 1)); os.makedirs(run, exist_ok=True)
    cmd = [sys.executable, '-u', os.path.join(HERE, 'scenario.py'), FILE, '--bin', BIN, '--old', OLD, '--out', run, '--seed', str(i + 1)] + (['--base', str(A.base)] if A.base else [])
    with open(os.path.join(run, 'scenario.out'), 'w') as f:
        try: rc = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, timeout=600).returncode
        except subprocess.TimeoutExpired: rc = 3
    if rc == 2: return None, rc
    try: tl = json.load(open(os.path.join(run, 'timeline.json'), encoding='utf-8'))
    except (OSError, ValueError): return {rf: ('VOID', 'no timeline (scenario.py exit %s)' % rc) for rf in RFS}, rc
    if tl.get('tool_fail'): return {rf: ('VOID', 'the tool failed: %s' % tl['tool_fail'][:120]) for rf in RFS}, rc
    r0 = [r for r in tl['rules'] if r['rule'].startswith('R0')]
    res = {'RF0': verdict(r0 + rules_where(tl, lambda e: e['rule'] == 'noreset')),
           'RF1': verdict(rules_where(tl, lambda e: e['rule'] in ('first', 'up') and set(e.get('_pairs') or []) == set(F_PAIRS))),
           'RF2': rf2(run), 'RF3': rf3(run),
           'RF4': verdict(rules_where(tl, lambda e: e['rule'] == 'up' and set(e.get('_pairs') or []) == set(O_PAIRS))),
           'RF5': verdict(rules_where(tl, lambda e: e['rule'] == 'probe-back')),
           'RF6': rf6(run, tl),
           'RF7': both(verdict(rules_where(tl, lambda e: e['rule'] == 'quiet')), rf7(run, tl))}
    res['_version'] = (tl.get('version', '?'), tl.get('old_version', '?'))
    return res, rc

print('test_relayfirst: %d runs of %s -> %s' % (A.runs, os.path.basename(FILE), OUT), flush=True)
ALL = {rf: [] for rf in RFS}
for i in range(A.runs):
    res, rc = one(i)
    if res is None: print('REFUSED (scenario.py exit 2): see %s' % os.path.join(OUT, 'run%02d' % (i + 1), 'scenario.out'), flush=True); sys.exit(2)
    if i == 0 and '_version' in res: print('the nodes: %s; the "old" ones: %s' % res['_version'], flush=True)
    print('run %2d: %s' % (i + 1, ' '.join('%s %s' % (rf, res[rf][0]) for rf in RFS)), flush=True)
    for rf in RFS: ALL[rf].append(res[rf])
fails = 0; uncounted = 0
for rf in RFS:
    v = ALL[rf]; p = sum(1 for x in v if x[0] == 'PASS'); f = [x[1] for x in v if x[0] == 'FAIL']; vo = sum(1 for x in v if x[0] == 'VOID')
    if f: fails += 1; print('%s FAIL in %d of %d runs (%d void): %s' % (rf, len(f), len(v), vo, f[0]), flush=True)
    elif p >= 10: print('%s PASS in %d of %d runs (%d void): %s' % (rf, p, len(v), vo, next(x[1] for x in v if x[0] == 'PASS')), flush=True)
    else: uncounted += 1; print('%s NOT COUNTED: %d passes, %d void (ten passes needed)' % (rf, p, vo), flush=True)
print('test_relayfirst: %d of %d checks pass' % (len(RFS) - fails - uncounted, len(RFS)), flush=True)
sys.exit(1 if fails else 3 if uncounted else 0)
