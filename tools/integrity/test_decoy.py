# The hidden exams' generator (docs\integrity-spec.md 9.2; 9.11's X5): made-up user turns from the public seed file and
# random numbers only.
#   X5a 1000 turns from one random seed: all different, none a line of the seed file, no slot left unfilled
#   X5b 50 random seeds: 50 different first turns
#   X5c E2: a marker planted in the head's prompt file (MT_BLOCK_PROMPT_FILE) appears in no turn
#   X5d the languages near their weights (ar 5, en 4: 55.6% and 44.4%, within 5 points)
#   X5e each language's space of turns 10^12 or more (round 281b: 281 met 10 repeats in 1000 draws)
#   (the turns' lengths are reported only: shaping them like the head's own users' comes with the head, 9.2)
#   X5f (round 616, --shaped) the shaped turn's length: for targets of 8-60 words the median relative error at most 0.25 between the
#       seed's floor and its reach (round 618: the floor, the shortest of 300 turns at a target of 1 word, exempted as the reach is)
#   X5g (round 616, --shaped) the shaped turn's language by his counts; the seed's weights when more than half are "none"
#   python test_decoy.py [--exe out\decoy_gen.exe] [--seed decoy-seed.txt] [--shaped]
import argparse, os, statistics, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument('--exe', default=os.path.join(HERE, 'out', 'decoy_gen.exe')); ap.add_argument('--seed', default=os.path.join(HERE, 'decoy-seed.txt'))
ap.add_argument('--shaped', action='store_true', help='round 616: X5f and X5g too (a decoy_gen built with decoy-shape.h)')
A = ap.parse_args()
RES = []
def check(name, ok, detail): RES.append(ok); print('%-4s %s  %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def gen(n, seed, env=None):
    e = dict(os.environ); e.update(env or {})
    out = subprocess.run([A.exe, A.seed, str(n), str(seed)], capture_output=True, env=e, timeout=60).stdout.decode('utf-8')
    return [tuple(l.split('\t', 1)) for l in out.split('\n') if l]
seed_lines = set()
for l in open(A.seed, encoding='utf-8-sig').read().splitlines():
    if l.startswith('@'):
        rest = l.split(' ', 1)[1] if ' ' in l else ''
        if not l.startswith('@template'):
            w, _, txt = rest.partition(' ')
            try: float(w); rest = txt
            except ValueError: pass
        if rest: seed_lines.add(rest)
turns = gen(1000, 20261116)
texts = [t for _, t in turns]
left = [t for t in texts if any(c in t for c in '{}[]')]
check('X5a 1000 turns', len(texts) == 1000 and len(set(texts)) == 1000 and not (set(texts) & seed_lines) and not left,
      '%d turns, %d different, %d a line of the seed, %d with a slot left' % (len(texts), len(set(texts)), len(set(texts) & seed_lines), len(left)))
firsts = [gen(1, s)[0][1] for s in range(1, 51)]
check('X5b 50 seeds', len(set(firsts)) == 50, '%d different first turns' % len(set(firsts)))
mark = 'MARKER-%s-do-not-use' % os.getpid()
with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False, encoding='utf-8') as f: f.write('A user prompt with %s inside.\n' % mark); pf = f.name
leaked = [t for _, t in gen(1000, 7, {'MT_BLOCK_PROMPT_FILE': pf}) if mark in t]
os.remove(pf)
check('X5c no user words (E2)', not leaked, '%d turns hold the marker' % len(leaked))
share = {}
for lang, _ in turns: share[lang] = share.get(lang, 0) + 1
ar, en = share.get('ar', 0) / 10.0, share.get('en', 0) / 10.0
check('X5d the languages', abs(ar - 55.6) <= 5 and abs(en - 44.4) <= 5, 'ar %.1f%%, en %.1f%%' % (ar, en))
sp = {}
for l in subprocess.run([A.exe, A.seed, 'space'], capture_output=True, timeout=60).stdout.decode('utf-8').splitlines():
    if '\t' in l: sp[l.split('\t')[0]] = float(l.split('\t')[1])
check('X5e the space', bool(sp) and all(v >= 12 for v in sp.values()), ', '.join('%s 10^%.1f' % kv for kv in sorted(sp.items())))
words = [len(t.split()) for t in texts]
print('     lengths in words: min %d, median %d, max %d (reported only)' % (min(words), statistics.median(words), max(words)))
# round 616 (block-layer-spec 8o): the shaped turn (decoy-shape.h): X5f its length near the target within the seed's reach, X5g its language
def shaped(n, seed, target, extra=()):
    out = subprocess.run([A.exe, A.seed, 'shaped', str(n), str(seed), str(target)] + list(extra), capture_output=True, timeout=120).stdout.decode('utf-8')
    return [tuple(l.split('\t', 2)) for l in out.split('\n') if l]
if A.shaped:
    reach = max(int(w) for _, w, _ in shaped(300, 5, 1000)); floor = min(int(w) for _, w, _ in shaped(300, 6, 1)); rows = []; ok_f = True   # round 618: the floor too
    for target in (8, 15, 25, 40, 60):
        got = shaped(300, 100 + target, target); errs = sorted(abs(int(w) - target) / target for _, w, _ in got); med = statistics.median(errs)
        within = floor <= target <= reach; rows.append('%d words: median error %.2f%s' % (target, med, '' if within else (' (past the reach)' if target > reach else ' (under the floor)')))
        if within and med > 0.25: ok_f = False
        st = [t for _, _, t in got]
        if (set(st) & seed_lines) or any(c in t for t in st for c in '{}[]'): ok_f = False; rows.append('a seed line or a slot left at %d' % target)
    check('X5f shaped lengths', ok_f, '; '.join(rows) + '; the seed\'s floor %d and reach %d words' % (floor, reach))
    g1 = shaped(1000, 11, 20, ['ar=9', 'en=1']); a1 = 100.0 * sum(1 for l, _, _ in g1 if l == 'ar') / len(g1)
    g2 = shaped(1000, 12, 20, ['ar=1', 'en=9', 'none=20']); a2 = 100.0 * sum(1 for l, _, _ in g2 if l == 'ar') / len(g2)
    check('X5g shaped languages', abs(a1 - 90) <= 5 and abs(a2 - 55.6) <= 5, 'his ar 9 en 1: ar %.1f%%; more than half none: ar %.1f%% (the seed\'s 55.6%%)' % (a1, a2))
n = sum(RES); print('== %d of %d checks pass' % (n, len(RES)))
if RES and n == len(RES): print('ALL PASS')
