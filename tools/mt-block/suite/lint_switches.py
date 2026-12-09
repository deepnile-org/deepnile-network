# The test switches' check (round 963): mt-block.cpp holds one list of its test switches, between the lines TEST-SWITCHES-BEGIN and
# TEST-SWITCHES-END. This reads the list and the lane's sources and says:
#   a getenv("MT_BLOCK_TEST_...") or getenv("MT_BLOCK_CHEAT") whose name is not in the list;
#   a name in the list that no source mentions any more;
#   a name whose reads are never on a line that calls it a test switch (or a test hook) in a comment.
# Exit 0 and one line when clean; 1 with a line a finding. No model, no binary: it reads text.
#   python tools/mt-block/suite/lint_switches.py [the folder that holds mt-block.cpp]
import os, re, sys
D = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
FILES = [f for f in sorted(os.listdir(D)) if f.endswith(('.cpp', '.h'))]
src = {f: open(os.path.join(D, f), encoding='utf-8', errors='replace').read() for f in FILES}
main = src.get('mt-block.cpp', '')
m = re.search(r'TEST-SWITCHES-BEGIN(.*?)TEST-SWITCHES-END', main, re.S)
if not m: print('lint_switches: mt-block.cpp has no list (TEST-SWITCHES-BEGIN ... TEST-SWITCHES-END)'); sys.exit(1)
body = '\n'.join(l for l in m.group(1).split('\n') if l.startswith('//   '))
listed = set(re.findall(r'MT_BLOCK_(?:TEST_[A-Z0-9_]+|CHEAT)\b', body))
rest = {f: (t.replace(m.group(0), '') if f == 'mt-block.cpp' else t) for f, t in src.items()}
bad = []
reads = {}
for f, t in rest.items():
    for i, l in enumerate(t.split('\n'), 1):
        for n in re.findall(r'getenv\("(MT_BLOCK_(?:TEST_[A-Z0-9_]+|CHEAT))"\)', l): reads.setdefault(n, []).append((f, i, bool(re.search(r'test switch|test hook', l))))
for n in sorted(reads):
    if n not in listed: bad.append('%s:%d: %s is read and is not in the list' % (reads[n][0][0], reads[n][0][1], n))
    elif not any(ok for _, _, ok in reads[n]): bad.append('%s:%d: %s is read on no line that names it a test switch' % (reads[n][0][0], reads[n][0][1], n))
for n in sorted(listed):
    if not any(re.search(re.escape(n) + r'\b', t) for t in rest.values()): bad.append('the list names %s, which no source mentions' % n)
for b in bad: print(b)
if not bad: print('lint_switches: %d test switches in the list, %d read by a literal getenv, every read named' % (len(listed), len(reads)))
sys.exit(1 if bad else 0)
