# The environment names' check (round 965; open item E.8 (a)): mt-node.cpp holds one list of the environment names it reads,
# in two parts at the top of the file: the test switches between TEST-SWITCHES-BEGIN and TEST-SWITCHES-END (the families
# MTL_TEST_* and MTD_TEST_*, and MTL_TEST itself), the other names between OTHER-ENV-BEGIN and OTHER-ENV-END. This reads
# the list and the file and says:
#   a quoted name "MTL_..." or "MTD_..." in the code that is in neither part of the list;
#   a name of the two test families that stands in the second part, or another name in the first;
#   a name in the list that the code names nowhere;
#   a line of the list with no words after its name; a name listed twice;
#   a test switch read on a line without the gate (getenv("MTL_TEST") or tc_env) whose line of the list does not say
#   "read without MTL_TEST", or one that says it and is gated everywhere.
# A name is looked for as a quoted literal, not as getenv("..."), because the file reads many switches through its own
# helpers (tc_env, rs_env, dc_env and others), which take the name as an argument.
# Exit 0 and one line when clean; 1 with a line a finding. No binary, no run: it reads text.
#   python tools/mt-link/test/lint_switches.py [the path of mt-node.cpp]
import os, re, sys
P = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'mt-node.cpp')
src = open(P, encoding='utf-8', errors='replace').read()
NAME = r'MT[LD]_[A-Z0-9_]+'
def is_test(n): return n == 'MTL_TEST' or n.startswith('MTL_TEST_') or n.startswith('MTD_TEST_')
bad = []
parts = {}
for tag, a, b in (('test', 'TEST-SWITCHES-BEGIN', 'TEST-SWITCHES-END'), ('other', 'OTHER-ENV-BEGIN', 'OTHER-ENV-END')):
    m = re.search(r'// ' + a + r'\n(.*?)// ' + b + r'\n', src, re.S)
    if not m: print('lint_switches: mt-node.cpp has no list %s ... %s' % (a, b)); sys.exit(1)
    names = {}
    for l in m.group(1).split('\n'):
        if not l: continue
        g = re.match(r'//   (' + NAME + r'): (.*)$', l)
        if not g: bad.append('the list (%s): a line that is not "//   NAME: words": %s' % (tag, l[:70])); continue
        if g.group(1) in names: bad.append('the list (%s) names %s twice' % (tag, g.group(1)))
        if len(g.group(2).strip()) < 4: bad.append('the list (%s): %s has no words' % (tag, g.group(1)))
        names[g.group(1)] = g.group(2)
    parts[tag] = names; src = src.replace(m.group(0), '')
for n in parts['test']:
    if not is_test(n): bad.append('%s stands among the test switches and is not of their families' % n)
    if n in parts['other']: bad.append('%s stands in both parts of the list' % n)
for n in parts['other']:
    if is_test(n): bad.append('%s is a test switch and stands among the other names' % n)
listed = set(parts['test']) | set(parts['other'])
used = {}
for i, l in enumerate(src.split('\n'), 1):
    for n in re.findall(r'"(' + NAME + r')"', l): used.setdefault(n, i)
# the gate: a test switch's line says "read without MTL_TEST" exactly when a read of it is on a line that asks neither getenv("MTL_TEST") nor tc_env
gate = {}
for l in src.split('\n'):
    for n in re.findall(r'"(' + NAME + r')"', l):
        if is_test(n) and n != 'MTL_TEST': gate.setdefault(n, []).append('getenv("MTL_TEST")' in l or 'tc_env(' in l)
for n in sorted(gate):
    if n not in parts['test']: continue
    says = 'read without MTL_TEST' in parts['test'][n]; free = not all(gate[n])
    if free and not says: bad.append('%s is read on a line without the gate and its line of the list does not say "read without MTL_TEST"' % n)
    if says and not free: bad.append('%s: its line says "read without MTL_TEST" and every read of it asks the gate' % n)
for n in sorted(used):
    if n not in listed: bad.append('line %d (counted without the list): %s is named in the code and is not in the list' % (used[n], n))
for n in sorted(listed):
    if n not in used: bad.append('the list names %s, which the code names nowhere' % n)
for b in bad: print(b)
if not bad: print('lint_switches: %d test switches and %d other names in the list, %d named in the code, every one listed; %d test switches are read without the gate, each said' % (len(parts['test']), len(parts['other']), len(used), sum(1 for n in gate if not all(gate[n]))))
sys.exit(1 if bad else 0)
