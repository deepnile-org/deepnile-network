#!/usr/bin/env python3
"""cite_lines.py: carries section 6's Read-at lines to the sources the profile names (release-profile-spec 8; round 931).

    python tools/release/cite_lines.py [--rev REV] [--from REV] [--write] [--profile FILE] [--spec FILE]

For each citation C14 refuses (check_profile.py: a cited line that does not hold its row's name, or a version right after it)
it finds the same line of code in the target sources (the work tree, or --rev). The old line: the cited line at --from
(default: the last commit that changed the spec), read with --from's profile's sources of the row's program, and it must
hold the row's name; if it does not, the commits that brought that citation into the spec are tried, oldest first (each
with the commits after it that changed the file, up to 30). The new line: among the target's lines that hold the name, the
one whose trimmed text equals the old line's, if only one does; if several do, the one at the same place among them as the
old line among its equals, when both sides hold as many. A version in brackets right after a citation is dropped. One line
per citation carried (CARRIED row old -> new, and the revision its text came from) and per citation it cannot carry (LEFT row
old: why, and the target's lines that hold the name). Only Read-at cells change; the spec is written only with --write
(its line endings kept). Exit 0 when no citation is left, 1 otherwise, 2 when an input cannot be read.
"""
import argparse, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_profile as cp

SPEC_PATH = 'docs/release-profile-spec.md'
PROFILE_PATH = 'tools/release/profile.json'


def git(*a):
    r = subprocess.run(['git', '-c', 'gc.auto=0'] + list(a), cwd=cp.ROOT, capture_output=True)
    if r.returncode != 0: raise cp.Inputs('git %s: %s' % (' '.join(a), r.stderr.decode(errors='replace').strip()))
    return r.stdout.decode('utf-8', errors='replace')


class Reader:   # a revision's files (None: the work tree), cached; a revision with no profile reads the target's source paths
    FALLBACK = {}
    def __init__(self, rev): self.rev, self.cache = rev, {}
    def raw(self, path):
        if path not in self.cache:
            try: self.cache[path] = cp.read_source_raw(path, self.rev)
            except cp.Inputs: self.cache[path] = None
        return self.cache[path]
    def text(self, path):
        t = self.raw(path)
        return None if t is None else t.replace('\r\n', '\n')
    def sources(self, program):   # this revision's profile's sources of a program
        key = ('sources', program)
        if key not in self.cache:
            t = self.raw(PROFILE_PATH); out = []
            try:
                for c in cp.strict_load(t)['children'] if t else []:
                    if c.get('program') == program:
                        out.extend(s for s in c.get('sources', []) if s not in out)
            except (ValueError, KeyError, TypeError): out = []
            self.cache[key] = out or list(Reader.FALLBACK.get(program, []))
        return self.cache[key]
    def line(self, f, n, program, sources=None):   # the cited line's text at this revision, or None
        srcs = sources if sources is not None else self.sources(program)
        t, why = cp.cite_line(f, n, srcs, lambda p: self.text(p) or '', lambda p: self.raw(p) or '')
        return t
    def lines_holding(self, f, name, program, sources=None):   # [(n, text)] of every line of f that holds the name
        srcs = sources if sources is not None else self.sources(program)
        if f.startswith(cp.LLAMA_CITE):
            patches = [s for s in srcs if s.endswith('.patch')]
            if not patches or self.raw(patches[0]) is None: return []
            added = cp.patch_numbered(self.raw(patches[0])).get(f[len(cp.LLAMA_CITE):], {})
            return [(k, added[k]) for k in sorted(added) if cp.holds(added[k], name)]
        paths = [s for s in srcs if s.rsplit('/', 1)[-1] == f and not s.endswith('.patch')]
        t = self.text(paths[0]) if paths else None
        if t is None: return []
        return [(k + 1, x) for k, x in enumerate(t.split('\n')) if cp.holds(x, name)]


def carry(name, program, f, n, old, new, tgt_sources):   # (new line, None) or (None, why)
    ot = old.line(f, n, program)
    if ot is None or not cp.holds(ot, name): return None, 'not at %s' % (old.rev or 'the work tree')[:10]
    want = ot.strip()
    cand = [k for k, x in new.lines_holding(f, name, program, tgt_sources) if x.strip() == want]
    if len(cand) == 1: return cand[0], None
    if not cand: return None, 'its text at %s is on no line of the target: %s' % ((old.rev or '')[:10], want[:70])
    olds = [k for k, x in old.lines_holding(f, name, program) if x.strip() == want]
    if len(olds) == len(cand) and n in olds: return cand[olds.index(n)], None
    return None, '%d equal lines in the target, %d at %s' % (len(cand), len(olds), (old.rev or '')[:10])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--rev', default=None); ap.add_argument('--from', dest='frm', default=None)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--profile', default=cp.PROFILE); ap.add_argument('--spec', default=cp.SPEC)
    a = ap.parse_args()
    try:
        frm = a.frm or git('log', '-1', '--format=%H', '--', SPEC_PATH).strip()
        raw = open(a.spec, 'rb').read(); crlf = b'\r\n' in raw
        spec = raw.decode('utf-8').replace('\r\n', '\n')
        prof = cp.strict_load(open(a.profile, encoding='utf-8').read())
        tgt = Reader(a.rev); old0 = Reader(frm); readers = {frm: old0}
        tsrc = {}
        for c in prof['children']:
            ps = tsrc.setdefault(c['program'], [])
            ps.extend(s for s in c['sources'] if s not in ps)
        Reader.FALLBACK = tsrc
        sec = spec.find('## 6. The audit'); end = spec.find('\n## 7.', sec)
        if sec < 0 or end < 0: raise cp.Inputs("the spec's section 6 not found")
        lines = spec.split('\n'); first = spec[:sec].count('\n'); last = spec[:end].count('\n')
        carried = left = dropped = 0
        intro = {}
        for i in range(first, last + 1):
            ln = lines[i]
            if not ln.startswith('| `'): continue
            parts = re.split(r'(?<!\\)\|', ln)
            if len(parts) != 9: raise cp.Inputs('an audit row of %d cells: %s' % (len(parts) - 2, ln[:80]))
            name = parts[1].strip().strip('`'); program = parts[2].strip(); cell = parts[6]
            srcs = tsrc.get(program, [])
            out, pos = [], 0
            for f, n, s0, e0, tag in cp.cites(cell):
                out.append(cell[pos:s0]); pos = e0 + len(tag)
                if tag: dropped += 1
                t = tgt.line(f, n, program, srcs)
                if t is not None and cp.holds(t, name):
                    out.append('%s:%d' % (f, n)); continue
                k, why = carry(name, program, f, n, old0, tgt, srcs)
                via = frm
                if k is None:
                    key = '%s:%d' % (f, n)
                    if key not in intro:
                        intro[key] = [h for h in git('log', '--format=%H', '--reverse', '-S' + key, '--', SPEC_PATH).split() if h]
                    for h in intro[key]:
                        tries = [h] + [x for x in git('log', '--format=%H', '--reverse', h + '..HEAD', '--',
                                                       *(old0.sources(program) or ['tools'])).split() if x][:30]
                        for r in tries:
                            if r not in readers: readers[r] = Reader(r)
                            k2, why2 = carry(name, program, f, n, readers[r], tgt, srcs)
                            if k2 is not None: k, via = k2, r; break
                        if k is not None: break
                if k is None:
                    cand = [x for x, _ in tgt.lines_holding(f, name, program, srcs)]
                    print('LEFT %s (%s) %s:%d: %s; the target\'s lines holding it: %s' % (
                        name, program, f, n, why, ', '.join(map(str, cand[:16])) + (' ...' if len(cand) > 16 else '') or 'none'))
                    left += 1; out.append('%s:%d' % (f, n)); continue
                print('CARRIED %s (%s) %s:%d -> %d (the text at %s)' % (name, program, f, n, k, via[:10]))
                carried += 1; out.append('%s:%d' % (f, k))
            out.append(cell[pos:])
            parts[6] = ''.join(out); lines[i] = '|'.join(parts)
        new = '\n'.join(lines)
        print('carried %d, left %d, versions dropped %d%s' % (carried, left, dropped, '' if a.write else ' (not written: no --write)'))
        if a.write and new != spec:
            open(a.spec, 'wb').write((new.replace('\n', '\r\n') if crlf else new).encode('utf-8'))
        return 1 if left else 0
    except cp.Inputs as e:
        print('INPUT: %s' % e); return 2


if __name__ == '__main__':
    sys.exit(main())
