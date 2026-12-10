#!/usr/bin/env python3
"""check_profile.py: the release profile against the source (docs/release-profile-spec.md, section 8; round 381).

    python tools/release/check_profile.py [--profile FILE] [--spec FILE] [--rev REV] [--outside [--set DIR]]
    python tools/release/check_profile.py --selftest [--rev REV]

It reads files only: no child is started, no port opened, nothing written. The sources are the work tree's files, or a
commit's (--rev, by `git -c gc.auto=0 show REV:PATH`). Each failure is one MISS line; exit 0 with none, 1 with any, 2 when
an input cannot be read. --selftest: the profile as it is gives no miss, and each of 27 changes made in memory gives at
least one miss of its own check (C1-C12, C14 and C15, as section 8 names them). Round 985 (RP-I12 to RP-I14): mt-node's
options are those main's loop compares and those the option readers it calls compare; C15: a file the sources include that
reads the environment is itself a source; UNTRIED: the names never tried, a C5 miss in a profile whatever the audit says. C14 (round 931, RP-I11): each line section 6's
Read-at column cites holds its row's name, in the child's sources (a llama.cpp/src/ line: one of the patch's added lines). Since round 394 a source ending in .patch is read as its
added lines in the files the release builds (src/ and ggml/src/ but ggml/src/ggml-rpc/: release-profile-spec 4.7).
--outside (program-spec 85, round P74; hs-o3-design 8.3, INV-13, decision 224): the profile will run on devices outside
the lab, so C13 checks head-serve's exam share is on (the set's exam-share.txt by the engine's rule and mt-block's grammar)
and its MT_BLOCK_BEACON names a file the set holds. --set DIR: the folder that will be {bin} (default tools/release, at
--rev when given). The selftest checks C13 with sets made in memory.
"""
import argparse, copy, json, os, posixpath, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROFILE = os.path.join(ROOT, 'tools', 'release', 'profile.json')
SPEC = os.path.join(ROOT, 'docs', 'release-profile-spec.md')

# section 4.2: the closed list of placeholders ({env:NAME} only in base_env.set, for a name base_env passes)
PLACEHOLDERS = {'data', 'bin', 'logs', 'udp_port', 'ctl', 'ctl_token_file', 'owner_key', 'portmap', 'month_mb',
                'relay_offer', 'open', 'open_ports', 'port', 'part_file', 'first', 'last', 'end', 'part_layers', 'ngl',
                'model', 'split', 'n_gen', 'out_file', 'ports', 'layout', 'cuts', 'tail', 'prompt_file', 'status_file',
                'log_file', 'friends_file', 'card_out', 'head_ngl', 'cpu_only',   # round 407: head_ngl; round 409: cpu_only (decision 232)
                'modelhex',   # rounds 480-481 (E.17 (a)): the member's MT_BLOCK_UNITS_MODEL
                'exam_share', 'local_cards',
                'own_keys_file',   # program-spec 146 (round P146): the member's MT_BLOCK_OWN_KEYS (block-layer-spec 8s)
                'inlog_dir',   # program-spec 162.2 (round P149): head-serve's MT_BLOCK_INLOG_DIR (chain-spec 27.10 (2)); no row uses it yet
                'key_ages_file', 'proven_file',   # program-spec 157 (round P148): the member's MT_BLOCK_KEY_AGES, head-serve's MT_BLOCK_PROVEN_FILE
                'files'}   # program-spec 98.2 (round P98): the release's data files' folder (a Mac bundle's Contents/Resources)   # program-spec 81 (P69; G.36 (c)): head-serve's exam share, the local cards' folder
ACTIONS = {'again', 'refused', 'repair', 'stop', 'end', 'end-failed', 'end-unavailable'}   # section 3.6
ROLES = {'node', 'member', 'head', 'head-serve'}
KINDS = {'server', 'once', 'conversation'}
STATES = {'ready', 'in_progress'}
OUTS = {'EV1', 'lines', 'outfile', 'json-events'}
CLASSES = set('PORWTIX')
ONE_SHOT = {'--selftest', '--make-keys', '--protect-keys', '--show-keys', '--router-kind', '--make-invite', '--advice', '--check-head',
            'block-id'}   # round 453: mt-block's one-shot subcommand block-id (block-layer-spec 8k), never a child's argv
GUARDS = {'MT_BLOCK_MEM_CHECK', 'MT_BLOCK_PAGING_PAGES', 'MT_BLOCK_HEAD_RAM_KEEP_GB'}   # RP-I9: never in a profile
# round 985 (RP-I14; release-profile-spec 8 and 10): never tried, so never in a profile, whatever class section 6 gives the
# row. A name leaves this list in the round that registers its trial's result (and, where it changes what a person's
# device does, the owner's word). Round 986: --no-suspend-notice (directory-spec 5a, DIR-I157) joins, never tried. Round 986b:
# --pay-pages-carry (directory-spec 3b.13c), MT_BLOCK_PLANNED_CARD (round 987) and round 989's five join, never tried. Round 992R:
# --dir-two-halves (round 986c, directory-spec 5c.23) and round 990's three (reach network, the class vectors, the summary).
# Round 995R: --sealed-only (round 993, link-security-spec 9g), round 992's two and round 994's six (later-phase-spec 1.10, 6.8)
UNTRIED = {'--pay-signers', '--pay-forward', '--pay-intake-direct', '--pay-work', '--pay-tickets', '--pay-answers9',
           '--pay-evidence', '--pay-fwd-large', '--pay-answers10', '--pay-kinds', '--suspend-notice', '--no-suspend-notice', '--dir-quiet',
           '--dir-look', '--dir-dialback6', '--dir-meet6', '--relay-window-mend', '--opener-ttl', '--loop-qos',
           '--dir-revoke-swarm', '--dir-layout-strict', '--dir-recover',
           'MT_BLOCK_ECONOMY', 'MT_BLOCK_ECONOMY_DIR', 'MT_BLOCK_ECONOMY_REQUIRE', 'MT_BLOCK_INLOG_DIR', 'MT_BLOCK_INLOG_MB',
           'MT_BLOCK_EXAM_PROJECTS', 'MT_BLOCK_EXAM_OUTCOME', 'MT_BLOCK_EXAM_CHOOSE', 'MT_BLOCK_NEWCOMERS',
           '--pay-pages-carry', 'MT_BLOCK_PLANNED_CARD', 'MT_BLOCK_FEED_COMPACT', 'MT_BLOCK_RESUME_KEPT', 'MT_BLOCK_ROWS_BITS',
           'MT_BLOCK_KV_TYPE', 'MT_BLOCK_OWN_SYS_ROOM',
           '--dir-two-halves', 'MT_BLOCK_REACH_NETWORK', 'MT_BLOCK_EXAM_VECTORS', 'MT_BLOCK_SUMMARY',
           '--sealed-only', 'MT_BLOCK_EXAM_RESUME', 'MT_BLOCK_EXAM_ROWS', 'MT_BLOCK_FOLLOW_RANK', 'MT_BLOCK_FOLLOW_KEEP_MS',
           'MT_BLOCK_RESERVE', 'MT_BLOCK_TAKEOVER_LOG', 'MT_BLOCK_TIER_P90', 'MT_BLOCK_RELOAD_FAULTS'}
# round 985 (C15, RP-I13): where an #include "F" is looked for after the including file's own folder; a name found in none
# is another tree's (llama.cpp's, zstd's) and is not followed
INCLUDE_DIRS = ('tools/crypto', 'tools/mt-block', 'tools/mt-dir', 'tools/mt-link', 'tools/obs', 'tools/ledger')
AUDITED = ('MT_BLOCK_', 'MTL_', 'MTD_', 'DN_', 'LLAMA_MT_')   # RP-I7: the prefixes whose every read name has an audit row (LLAMA_MT_ since round 394)
PATCH_BUILT = ('src/', 'ggml/src/')   # round 394 (4.7, section 8): a .patch source is read as its added lines in these files
PATCH_NOT_BUILT = ('ggml/src/ggml-rpc/',)   # (GGML_RPC is off in the release build: update-trust-spec 4e)
SWITCH_PREFIXES = ('MT_BLOCK_', 'MTL_', 'MTD_', 'DN_', 'LLAMA_', 'GGML_', 'CUDA_', 'MT_RUN_')
VERSION_CONST = {'mt-node': r'MT_NODE_VERSION\s*=\s*"([^"]+)"', 'mt-block': r'MT_BLOCK_VERSION\s*=\s*"([^"]+)"'}
TOP_FIELDS = {'form': str, 'form_version': int, 'release': str, 'made': str, 'spec': str, 'guard_margin_mb': int,
              'base_env': dict, 'children': list, 'not_children': list}
CHILD_FIELDS = {'name': str, 'role': str, 'program': str, 'binary': dict, 'version': str, 'sources': list, 'state': str,
                'kind': str, 'argv': list, 'args': list, 'env': dict, 'check': str, 'start_s': (int, float),
                'stop': dict, 'exits': dict, 'out': str}
OPTIONAL = {'note', 'notes', 'guard_margin_note'}


class Inputs(Exception):
    pass


def strict_load(text):
    def pairs(ps):
        d = {}
        for k, v in ps:
            if k in d: raise ValueError('the key "%s" twice in one object' % k)
            d[k] = v
        return d
    return json.loads(text, object_pairs_hook=pairs)


def patch_added(text):   # round 394: a patch file's added lines of the files the release builds (section 8)
    out, take = [], False
    for line in text.split('\n'):
        if line.startswith('diff --git '):
            f = line.rsplit(' b/', 1)[-1].strip()
            take = f.startswith(PATCH_BUILT) and not f.startswith(PATCH_NOT_BUILT)
        elif take and line.startswith('+') and not line.startswith('+++'):
            out.append(line[1:])
    return '\n'.join(out)


def read_source(path, rev):
    if path.endswith('.patch'): return patch_added(read_source_raw(path, rev))
    return read_source_raw(path, rev)


def read_source_raw(path, rev):
    if rev is None:
        full = os.path.join(ROOT, path.replace('/', os.sep))
        try:
            with open(full, encoding='utf-8', errors='replace') as f: return f.read()
        except OSError as e: raise Inputs('cannot read %s: %s' % (path, e))
    r = subprocess.run(['git', '-c', 'gc.auto=0', 'show', '%s:%s' % (rev, path)], cwd=ROOT, capture_output=True)
    if r.returncode != 0: raise Inputs('cannot read %s at %s: %s' % (path, rev, r.stderr.decode(errors='replace').strip()))
    return r.stdout.decode('utf-8', errors='replace')


def set_reader(set_dir, rev):   # program-spec 85.2: the set's files (the device's {bin}); None when one cannot be read
    def read(name):
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', name) or name in ('.', '..'): return None
        if set_dir:
            try:
                with open(os.path.join(set_dir, name), 'rb') as f: return f.read(1 << 20)
            except OSError: return None
        if rev is None:
            try:
                with open(os.path.join(ROOT, 'tools', 'release', name), 'rb') as f: return f.read(1 << 20)
            except OSError: return None
        r = subprocess.run(['git', '-c', 'gc.auto=0', 'show', '%s:tools/release/%s' % (rev, name)], cwd=ROOT, capture_output=True)
        return r.stdout if r.returncode == 0 else None
    return read


def share_text(raw):   # program-spec 81.2-81.3, the engine's rule (profile.inc exam_share_value): None where the engine gives 0
    if len(raw) > 1024: return None   # G.48 (round P88): a file larger than 1,024 bytes gives 0, never its first 1,024 read alone
    t = raw.decode('ascii', errors='replace').strip(' \t\r\n')
    return t if re.fullmatch(r'[0-9:,]{1,600}', t) else None


def share_on(v):   # mt-draw.h's parse_share (block-layer-spec 8n): (on, why not)
    if v in ('', '0'): return False, 'the share is "%s": no exams' % v
    f = v.split(':')
    if len(f) != 5: return False, 'not E_MAX:E_MIN:N_SMALL:N_BIG:CAL'
    a = []
    for i in range(4):
        if not re.fullmatch(r'[0-9]{1,10}', f[i]) or int(f[i]) > 4294967295: return False, 'field %d is not a number' % (i + 1)
        a.append(int(f[i]))
    if a[0] > 999: return False, 'E_MAX above 999'
    if a[1] > a[0]: return False, 'E_MIN above E_MAX'
    if a[2] >= a[3]: return False, 'N_SMALL not below N_BIG'
    cal = f[4].split(',')
    if len(cal) not in (1, 40): return False, 'CAL is neither one value nor 40'
    for x in cal:
        if not re.fullmatch(r'[0-9]{1,10}', x) or not (1000 <= int(x) <= 4000): return False, 'a CAL outside 1000-4000'
    if a[0] == 0: return False, 'E_MAX is 0: no exams'
    return True, ''


def check_outside(by_role, read, miss):   # C13 (program-spec 85.1)
    hs = by_role.get('head-serve')
    env = hs['env'] if hs and isinstance(hs.get('env'), dict) else {}
    es = env.get('MT_BLOCK_EXAM_SHARE')
    ev = es.get('value') if isinstance(es, dict) else None
    if not isinstance(ev, str):
        miss('C13', 'head-serve names no MT_BLOCK_EXAM_SHARE: no exams outside the lab (INV-13)')
    else:
        txt = ev
        if ev == '{exam_share}':
            raw = read('exam-share.txt')
            txt = share_text(raw) if raw is not None else None
            if raw is None: miss('C13', 'the set has no exam-share.txt: {exam_share} is 0, no exams (INV-13)')
            elif txt is None: miss('C13', "the set's exam-share.txt fails the engine's rule (1,024 bytes at most; 1-600 characters of digits, : and ,): {exam_share} is 0 (program-spec 81.2-81.3)")
        if txt is not None:
            on, why = share_on(txt)
            if not on: miss('C13', 'head-serve\'s exam share "%s": %s (INV-13)' % (txt[:40], why))
    bc = env.get('MT_BLOCK_BEACON')
    bv = bc.get('value') if isinstance(bc, dict) else None
    if not isinstance(bv, str) or not bv.strip():
        miss('C13', 'head-serve names no MT_BLOCK_BEACON (INV-13, decision 224)')
    elif bv.startswith(('{bin}/', '{files}/')):   # the set is one flat folder (97.1); {files} is the Mac's Resources (98.2)
        name = bv.split('/', 1)[1]
        raw = read(name)
        if raw is None: miss('C13', 'the set has no %s (head-serve\'s MT_BLOCK_BEACON)' % name)
        else:
            try: ok = isinstance(strict_load(raw.decode('utf-8')), dict)
            except (ValueError, UnicodeDecodeError): ok = False
            if not ok: miss('C13', "the set's %s is not one JSON object (head-serve's MT_BLOCK_BEACON)" % name)


def code_part(line):   # a line without its // or /* */ comment, strings kept
    out, q, i = [], False, 0
    while i < len(line):
        c = line[i]
        if q:
            if c == '\\': out.append(line[i:i + 2]); i += 2; continue
            if c == '"': q = False
        else:
            if c == '"': q = True
            elif line.startswith('//', i): break
            elif line.startswith('/*', i):
                j = line.find('*/', i + 2)
                if j < 0: break
                i = j + 2; continue
        out.append(c); i += 1
    return ''.join(out)


NAME = re.compile(r'"([A-Z][A-Z0-9_]*)"')
READER = re.compile(r'(?:\bgetenv|\brs_env|\bdc_env|\bon|\bmt_dv_init_s|\benv_one)\s*\(\s*[^()]*$|getenv\s*\([^)]*\?\s*$|getenv\s*\([^)]*\?[^:]*:\s*$')


def env_reads(text):   # the names a source reads by a getenv (or its two wrappers, or head-serve's `on` lambda; since round 394
    # the llama.cpp copy's mt_dv_init_s, which reads the name it is given by a getenv; since round 986b mt-block's env_one of round 989,
    # a getenv of the name it is given, "1" on)
    names = set()
    for line in text.split('\n'):
        code = code_part(line)
        if 'getenv' not in code and 'rs_env' not in code and 'dc_env' not in code and 'on(' not in code and 'mt_dv_init_s' not in code and 'env_one' not in code: continue
        for m in NAME.finditer(code):
            if READER.search(code[:m.start()]): names.add(m.group(1))
    return names


def node_options(text):   # mt-node's option loop: `a == "--x"` inside main; since round 985 (RP-I12) also what each option
    # reader compares: a function the loop hands the argument to (NAME(a ...), defined `static bool NAME(const std::string & a`
    # and read from that line to the first line that is `}` alone
    i = text.find('int main(int argc, char ** argv)')
    if i < 0: raise Inputs("mt-node's main not found")
    j = text.find('unknown: %s', i)
    loop = text[i:j if j > 0 else len(text)]
    out = set(re.findall(r'a == "(--[a-z0-9-]+)"', loop))
    for name in sorted(set(re.findall(r'\b([A-Za-z_][A-Za-z0-9_]*)\(a[,)]', loop))):
        m = re.search(r'\nstatic bool %s\(const std::string & a\b[^\n]*\{' % re.escape(name), text)
        if not m: continue
        e = text.find('\n}', m.end())
        out |= set(re.findall(r'a [!=]= "(--[a-z0-9-]+)"', text[m.start():e if e > 0 else len(text)]))
    return out


INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"\n]+)"', re.M)


def include_closure(starts, read):   # round 985 (C15): the files the starts include, directly or through another; read(path)
    # gives a file's text or None when there is no such file
    seen, todo = [], list(starts)
    while todo:
        p = todo.pop(0)
        if p in seen: continue
        t = read(p)
        if t is None: continue
        seen.append(p)
        for m in INCLUDE.finditer(t):
            name = m.group(1).replace('\\', '/')
            for q in [posixpath.join(posixpath.dirname(p), name)] + [d + '/' + name for d in INCLUDE_DIRS]:
                q = posixpath.normpath(q)
                if q.startswith('..') or q.startswith('/'): continue
                if q in seen or q in todo: break
                if read(q) is not None: todo.append(q); break
    return seen


def block_subcommands(text):
    i = text.find('int main(int argc, char ** argv)')
    if i < 0: raise Inputs("mt-block's main not found")
    return set(re.findall(r'std::string\(argv\[1\]\) == "([a-z-]+)"', text[i:]))


def parse_audit(spec_text):   # section 6's table: | `NAME` | child | class | roles | `value` | read at | why |
    sec = spec_text.find('## 6. The audit')
    end = spec_text.find('\n## 7.', sec)
    if sec < 0 or end < 0: raise Inputs("the spec's section 6 not found")
    rows = {}
    for line in spec_text[sec:end].split('\n'):
        if not line.startswith('| `'): continue
        cells = [c.strip() for c in re.split(r'(?<!\\)\|', line.strip())[1:-1]]
        if len(cells) != 7: raise Inputs('an audit row of %d cells: %s' % (len(cells), line[:80]))
        name, child, cls, roles, value, at, why = cells
        name = name.strip('`'); value = value.strip('`').replace('\\|', '|')
        if cls not in CLASSES: raise Inputs('an audit row of class %s: %s' % (cls, name))
        key = (name, child)
        if key in rows: raise Inputs('an audit row twice: %s (%s)' % key)
        rows[key] = {'class': cls, 'roles': set() if roles == '-' else {r.strip() for r in roles.split(',')},
                     'value': value, 'why': why, 'at': at}
    if not rows: raise Inputs('no audit row found')
    return rows


CITE = re.compile(r'(?<![\w./-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.(?:cpp|h|c)):(\d+)')   # round 931: F:N in a Read-at cell
CITE_TAG = re.compile(r'\s*\(v\d[0-9a-z.]*\)')   # a version in brackets right after a citation (C14 refuses it)
LLAMA_CITE = 'llama.cpp/'   # a llama.cpp/src/F:N citation: a line of the release's llama tree, numbered in the patched file


def patch_numbered(text):   # round 931: {file: {line in the patched file: text}} for a patch's added lines (hunks' new starts)
    out, f, n = {}, None, 0
    for line in text.split('\n'):
        if line.startswith('diff --git '):
            f = line.rsplit(' b/', 1)[-1].strip(); out.setdefault(f, {}); n = 0; continue
        m = re.match(r'@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@', line)
        if m: n = int(m.group(1)); continue
        if f is None or line.startswith(('--- ', '+++ ', 'index ', 'new file', 'deleted file', 'similarity', 'rename ', 'old mode', 'new mode')):
            continue
        if line.startswith('+'): out[f][n] = line[1:]; n += 1
        elif line.startswith(' ') or line == '': n += 1
    return out


def cite_line(f, n, sources, text_of, raw_of):   # the cited line's text, or (None, why): C14's reading of one citation
    if f.startswith(LLAMA_CITE):
        pf = f[len(LLAMA_CITE):]
        patches = [s for s in sources if s.endswith('.patch')]
        if not patches: return None, 'the child has no .patch source'
        added = patch_numbered(raw_of(patches[0]))
        if pf not in added: return None, 'no such file in %s' % patches[0].rsplit('/', 1)[-1]
        if n not in added[pf]: return None, 'line %d is not one of the patch\'s added lines' % n
        return added[pf][n], None
    paths = [s for s in sources if s.rsplit('/', 1)[-1] == f and not s.endswith('.patch')]
    if not paths: return None, 'no such file among the child\'s sources'
    lines = text_of(paths[0]).split('\n')
    if not (1 <= n <= len(lines)): return None, 'no such line (the file has %d)' % len(lines)
    return lines[n - 1].rstrip('\r'), None


def cites(cell):   # each citation of a Read-at cell: (file, line, start, end, the version tag right after it or '')
    for m in CITE.finditer(cell):
        t = CITE_TAG.match(cell, m.end())
        yield m.group(1), int(m.group(2)), m.start(), m.end(), t.group(0) if t else ''


def holds(line, name): return ('"%s"' % name) in code_part(line)


def placeholders_ok(value, miss, where, env_ok=frozenset()):
    for m in re.finditer(r'\{([^{}]*)\}', value):
        p = m.group(1)
        if p.startswith('env:'):
            if p[4:] not in env_ok: miss('C8', '%s: {%s} is not a name base_env passes' % (where, p))
        elif p not in PLACEHOLDERS: miss('C8', '%s: the placeholder {%s} is not in section 4.2\'s list' % (where, p))
    if re.search(r'ai-lab|^[A-Za-z]:[\\/]|[;,][A-Za-z]:[\\/]|/c/', value, re.I):
        miss('C8', '%s: a path of the lab in "%s" (RP-I4)' % (where, value))


def check(profile_text, spec_text, rev, sources_cache=None, outside=None):
    misses = []
    def miss(code, what): misses.append((code, what))
    cache = {} if sources_cache is None else sources_cache
    def src(path):
        if path not in cache: cache[path] = read_source(path, rev)
        return cache[path]
    # C1: the form
    try: p = strict_load(profile_text)
    except ValueError as e: miss('C1', 'not one JSON object: %s' % e); return misses
    if not isinstance(p, dict): miss('C1', 'not one JSON object'); return misses
    for k, t in TOP_FIELDS.items():
        if k not in p: miss('C1', 'no "%s"' % k)
        elif not isinstance(p[k], t) or isinstance(p[k], bool): miss('C1', '"%s" is not a %s' % (k, t.__name__))
    for k in p:
        if k not in TOP_FIELDS and k not in OPTIONAL: miss('C1', 'an unknown field "%s"' % k)
    if p.get('form') != 'deepnile-release-profile': miss('C1', 'form is not "deepnile-release-profile"')
    if p.get('form_version') != 1: miss('C1', 'form_version is not 1')
    if isinstance(p.get('release'), str) and not re.fullmatch(r'\d+\.\d+\.\d+', p['release']): miss('C1', 'release is not MAJOR.MINOR.PATCH')
    if isinstance(p.get('made'), str) and not re.fullmatch(r'\d{4}-\d\d-\d\d', p['made']): miss('C1', 'made is not YYYY-MM-DD')
    # C9: the margin
    gm = p.get('guard_margin_mb')
    if isinstance(gm, int) and not isinstance(gm, bool) and not (1024 <= gm <= 65536): miss('C9', 'guard_margin_mb %d is outside 1024-65536 (RP-I9)' % gm)
    try: audit = parse_audit(spec_text)
    except Inputs as e: miss('C7', str(e)); return misses
    # C10: the base environment
    env_pass = {}
    be = p.get('base_env') if isinstance(p.get('base_env'), dict) else {}
    for sysname in ('windows', 'linux', 'macos'):
        b = be.get(sysname)
        if not isinstance(b, dict) or not isinstance(b.get('pass'), list) or not isinstance(b.get('set'), dict):
            miss('C1', 'base_env.%s needs "pass" (a list) and "set" (an object)' % sysname); continue
        env_pass[sysname] = set(b['pass'])
        for n in list(b['pass']) + list(b['set']):
            if not isinstance(n, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', n): miss('C10', 'base_env.%s: a bad name %r' % (sysname, n)); continue
            if n.upper().startswith(SWITCH_PREFIXES): miss('C10', 'base_env.%s names the switch %s (RP-I1)' % (sysname, n))
        if 'PATH' in b['pass']: miss('C10', 'base_env.%s passes PATH: it is set, never passed' % sysname)
        for n, v in b['set'].items():
            if not isinstance(v, str): miss('C1', 'base_env.%s.set.%s is not a string' % (sysname, n)); continue
            placeholders_ok(v, miss, 'base_env.%s.set.%s' % (sysname, n), frozenset(b['pass']))
    for k in be:
        if k not in ('windows', 'linux', 'macos') and k not in OPTIONAL: miss('C1', 'base_env: an unknown field "%s"' % k)
    # the children
    children = p.get('children') if isinstance(p.get('children'), list) else []
    if not children: miss('C1', 'no child')
    by_role = {}
    reads, options, subcmds, prog_sources = {}, {}, {}, {}
    for i, c in enumerate(children):
        where = 'children[%d]' % i
        if not isinstance(c, dict): miss('C1', '%s is not an object' % where); continue
        for k, t in CHILD_FIELDS.items():
            if k not in c: miss('C1', '%s: no "%s"' % (where, k))
            elif not isinstance(c[k], t) or isinstance(c[k], bool): miss('C1', '%s: "%s" has a wrong type' % (where, k))
        for k in c:
            if k not in CHILD_FIELDS and k not in OPTIONAL: miss('C1', '%s: an unknown field "%s"' % (where, k))
        if any(k not in c or not isinstance(c[k], CHILD_FIELDS[k]) for k in CHILD_FIELDS): continue
        where = '%s (%s)' % (c['name'], c['role'])
        # C12: the closed words
        if c['role'] not in ROLES: miss('C12', '%s: an unknown role' % where)
        if c['role'] in by_role: miss('C1', '%s: the role twice' % where)
        by_role[c['role']] = c
        if c['kind'] not in KINDS: miss('C12', '%s: an unknown kind "%s"' % (where, c['kind']))
        if c['state'] not in STATES: miss('C12', '%s: an unknown state "%s"' % (where, c['state']))
        if c['out'] not in OUTS: miss('C12', '%s: an unknown out "%s"' % (where, c['out']))
        if c['program'] not in VERSION_CONST: miss('C12', '%s: an unknown program "%s"' % (where, c['program'])); continue
        if (c['role'] == 'node') != (c['program'] == 'mt-node'): miss('C12', '%s: the role and the program do not go together' % where)
        if not re.fullmatch(r'none|tcp \S+:\S+|ctl-status \S+', c['check']): miss('C12', '%s: an unknown check "%s"' % (where, c['check']))
        placeholders_ok(c['check'], miss, where + ' check')
        if not (c['start_s'] > 0): miss('C1', '%s: start_s is not above 0' % where)
        st = c['stop']
        if st.get('signal') not in ('break', 'none') or not isinstance(st.get('wait_s'), (int, float)) or not (0 < st['wait_s'] <= 60):
            miss('C12', '%s: the stop needs signal break|none and wait_s in (0, 60]' % where)
        for k in st:
            if k not in ('signal', 'wait_s', 'ops') and k not in OPTIONAL: miss('C1', '%s: the stop\'s unknown field "%s"' % (where, k))
        if 'other' not in c['exits']: miss('C12', '%s: the exits have no "other"' % where)
        for code, act in c['exits'].items():
            if code != 'other' and not re.fullmatch(r'\d{1,3}', code): miss('C12', '%s: the exit code "%s"' % (where, code))
            if act not in ACTIONS: miss('C12', '%s: the exit %s\'s action "%s" is not in section 3.6\'s list' % (where, code, act))
        for sysname in ('windows', 'linux', 'macos'):
            if not isinstance(c['binary'].get(sysname), str) or not c['binary'][sysname]: miss('C1', '%s: no binary for %s' % (where, sysname))
        # the sources
        try:
            texts = [src(s) for s in c['sources']]
        except Inputs:
            raise
        main = texts[0] if texts else ''
        # C2: the version
        m = re.search(VERSION_CONST[c['program']], main)
        if not m: miss('C2', '%s: no version constant in %s' % (where, c['sources'][0] if c['sources'] else '?'))
        else:
            v = m.group(1)
            if not (v == c['version'] or v.startswith(c['version'] + ' ')): miss('C2', '%s: the profile names "%s", the source is "%s"' % (where, c['version'], v))
        rd = set()
        for t in texts: rd |= env_reads(t)
        reads.setdefault(c['program'], set()).update(rd)
        ps = prog_sources.setdefault(c['program'], [])
        ps.extend(s for s in c['sources'] if s not in ps)   # C14 (round 931): the files a row of this program may cite
        prog = c['program']
        # C15 (round 985, RP-I13): a file the sources include, directly or through another, that reads the environment is a source
        def inc(path):
            k = ('include', path)
            if k not in cache:
                try: cache[k] = read_source_raw(path, rev)
                except Inputs: cache[k] = None
            return cache[k]
        for q in include_closure([x for x in c['sources'] if not x.endswith('.patch')], inc):
            if q not in c['sources'] and any('getenv' in code_part(l) for l in inc(q).split('\n')):
                miss('C15', '%s: its sources include %s, which reads the environment and is not among them (RP-I13)' % (where, q))
        # C4: argv and options
        for a in c['argv']:
            if not isinstance(a, str): miss('C1', '%s: an argv word that is not a string' % where); continue
            placeholders_ok(a, miss, where + ' argv')
        if prog == 'mt-block':
            sc = block_subcommands(main); subcmds['mt-block'] = sc
            if not c['argv'] or c['argv'][0] not in sc: miss('C4', '%s: the subcommand %r is not in mt-block\'s main' % (where, c['argv'][0] if c['argv'] else None))
            elif c['argv'][0] in ONE_SHOT: miss('C5', '%s: %s is a one-shot command (RP-I2)' % (where, c['argv'][0]))   # round 453
            if c['args']: miss('C4', '%s: mt-block takes no options' % where)
        else:
            opts = node_options(main); options['mt-node'] = opts
            if c['argv']: miss('C4', '%s: mt-node takes no positional words' % where)
            seen = set()
            for j, a in enumerate(c['args']):
                if not isinstance(a, dict) or not isinstance(a.get('opt'), str) or (('value' in a) == ('flag' in a)):
                    miss('C1', '%s: args[%d] needs "opt" and one of "value" or "flag"' % (where, j)); continue
                o = a['opt']; val = a.get('value', a.get('flag'))
                for k in a:
                    if k not in ('opt', 'value', 'flag') and k not in OPTIONAL: miss('C1', '%s: args[%d]\'s unknown field "%s"' % (where, j, k))
                if not isinstance(val, str): miss('C1', '%s %s: its value is not a string' % (where, o)); continue
                if o in seen: miss('C1', '%s: %s twice' % (where, o))
                seen.add(o)
                if o not in opts: miss('C4', '%s: %s is not an option of mt-node\'s parser' % (where, o))
                if o in ONE_SHOT: miss('C5', '%s: %s is a one-shot command (RP-I2)' % (where, o))
                if o in UNTRIED: miss('C5', '%s: %s was never tried: absent in a release (RP-I14; section 10)' % (where, o))   # round 985
                placeholders_ok(val, miss, '%s %s' % (where, o))
                row = audit.get((o, 'mt-node'))
                if not row: miss('C7', '%s: %s has no audit row' % (where, o))
                elif row['class'] not in ('P', 'O'): miss('C5', '%s: %s is class %s in the audit, never in a profile (RP-I2)' % (where, o, row['class']))
                else:
                    if c['role'] not in row['roles']: miss('C6', '%s: %s: the audit does not name the role %s' % (where, o, c['role']))
                    if row['value'] != val: miss('C6', '%s: %s is "%s", the audit says "%s"' % (where, o, val, row['value']))
        # C3, C5, C6: the environment
        for n, e in c['env'].items():
            if not isinstance(e, dict) or not isinstance(e.get('value'), str):
                miss('C1', '%s: env %s needs {"value": "..."}' % (where, n)); continue
            for k in e:
                if k not in ('value',) and k not in OPTIONAL: miss('C1', '%s: env %s\'s unknown field "%s"' % (where, n, k))
            if n not in rd: miss('C3', '%s: %s is read by no getenv of its sources (RP-I3)' % (where, n))
            if '_TEST' in n or n.startswith(('MTL_TEST', 'MTD_')): miss('C5', '%s: %s is a test switch\'s name (RP-I2)' % (where, n))
            if n.startswith('LAB_'): miss('C5', '%s: %s is a lab switch\'s name (RP-I2; program-spec 81.5)' % (where, n))
            if n in GUARDS: miss('C9', '%s: %s would turn a guard off (RP-I9)' % (where, n))
            if n in UNTRIED: miss('C5', '%s: %s was never tried: absent in a release (RP-I14; section 10)' % (where, n))   # round 985
            placeholders_ok(e['value'], miss, '%s %s' % (where, n))
            row = audit.get((n, prog))
            if not row: miss('C7', '%s: %s has no audit row for %s' % (where, n, prog)); continue
            if row['class'] not in ('P', 'O'): miss('C5', '%s: %s is class %s in the audit, never in a profile (RP-I2)' % (where, n, row['class'])); continue
            if c['role'] not in row['roles']: miss('C6', '%s: %s: the audit does not name the role %s' % (where, n, c['role']))
            if row['value'] != e['value']: miss('C6', '%s: %s is "%s", the audit says "%s"' % (where, n, e['value'], row['value']))
    # C6: every P and O row in its roles' entries (RP-I8)
    for (n, child), row in audit.items():
        if row['class'] not in ('P', 'O'): continue
        for r in row['roles']:
            c = by_role.get(r)
            if not c: miss('C6', 'the audit puts %s in the role %s, which the profile lacks' % (n, r)); continue
            have = {a.get('opt') for a in c['args'] if isinstance(a, dict)} if n.startswith('--') else set(c['env'])
            if n not in have: miss('C6', '%s (%s): the audit puts %s in it; the profile does not (RP-I8)' % (c['name'], r, n))
    # C7: coverage (RP-I7)
    for prog, rd in reads.items():
        for n in sorted(rd):
            if n.startswith(AUDITED) and (n, prog) not in audit: miss('C7', '%s reads %s, which has no audit row (RP-I7)' % (prog, n))
    for prog, opts in options.items():
        for o in sorted(opts):
            if (o, prog) not in audit: miss('C7', '%s parses %s, which has no audit row (RP-I7)' % (prog, o))
    for (n, child), row in audit.items():
        if n.startswith('--'):
            if child in options and n not in options[child]: miss('C7', 'the audit names %s, which %s does not parse' % (n, child))
        elif child in reads and n not in reads[child] and 'coming in v' not in row['why']:
            miss('C7', 'the audit names %s (%s), which its sources do not read, and no "coming in v"' % (n, child))
    # C11: what the engine does not start
    nc = p.get('not_children') if isinstance(p.get('not_children'), list) else []
    names = set()
    for i, x in enumerate(nc):
        if not isinstance(x, dict) or not isinstance(x.get('name'), str) or not isinstance(x.get('why'), str) or not isinstance(x.get('sources'), list):
            miss('C1', 'not_children[%d] needs "name", "why" and "sources"' % i); continue
        names.add(x['name'])
        for s in x['sources']:
            t = src(s)
            if any('getenv' in code_part(l) for l in t.split('\n')): miss('C11', '%s: %s reads the environment, and the engine would start it with none (RP-I10)' % (x['name'], s))
    if 'mt-card' not in names: miss('C11', 'mt-card is not named under not_children')
    # C14: the lines section 6 cites (RP-I11; round 931): each F:N of a Read-at cell holds its row's name, in the sources of
    # the profile's children of that program, read as C3 reads them; a llama.cpp/src/ line is one of the patch's added lines
    raw = {}
    def raw_of(path):
        if path not in raw: raw[path] = read_source_raw(path, rev)
        return raw[path]
    for (n, child), row in audit.items():
        srcs = prog_sources.get(child, [])
        for f, k, a, b, tag in cites(row['at']):
            if tag: miss('C14', '%s (%s): %s:%d is followed by the version %s; the column has no version but the profile\'s (RP-I11)' % (n, child, f, k, tag.strip()))
            t, why = cite_line(f, k, srcs, src, raw_of)
            if t is None: miss('C14', '%s (%s): %s:%d: %s (RP-I11)' % (n, child, f, k, why))
            elif not holds(t, n): miss('C14', '%s (%s): %s:%d does not hold "%s": %s (RP-I11)' % (n, child, f, k, n, t.strip()[:80]))
    # C13: a profile for devices outside the lab (program-spec 85; outside: the set's reader), never without --outside (OUT-I2)
    if outside is not None: check_outside(by_role, outside, miss)
    return misses


def selftest(profile_text, spec_text, rev):
    cache = {}
    base = check(profile_text, spec_text, rev, cache)
    out = []
    out.append(('the profile as it is', 'no miss', not base, base))
    P = strict_load(profile_text)
    def role(p, r): return next(c for c in p['children'] if c['role'] == r)
    def node_arg(p, o): return next(a for a in role(p, 'node')['args'] if a['opt'] == o)
    cases = [
        ('C5', 'a test switch in the member', lambda p: role(p, 'member')['env'].__setitem__('MT_BLOCK_TEST_FREE_MB', {'value': '1000'}), None),
        ('C3', 'a name no source reads', lambda p: role(p, 'member')['env'].__setitem__('MT_BLOCK_NO_SUCH', {'value': '1'}), None),
        ('C4', 'an option the parser lacks', lambda p: role(p, 'node')['args'].append({'opt': '--no-such', 'value': '1'}), None),
        ('C5', 'a one-shot option', lambda p: role(p, 'node')['args'].append({'opt': '--selftest', 'flag': '{open}'}), None),
        ('C5', 'a one-shot subcommand', lambda p: role(p, 'member')['argv'].__setitem__(0, 'block-id'), None),   # round 453
        ('C8', 'an unknown placeholder', lambda p: role(p, 'member')['env']['MT_BLOCK_OFFER'].__setitem__('value', '{nope}/x'), None),
        ('C8', "the own keys file's placeholder under another name", lambda p: role(p, 'member')['env']['MT_BLOCK_OWN_KEYS'].__setitem__('value', '{own_keys}'), None),   # P146
        ('C8', "the key ages file's placeholder under another name", lambda p: role(p, 'member')['env']['MT_BLOCK_KEY_AGES'].__setitem__('value', '{key_ages}'), None),   # P148
        ('C8', "the proven file's placeholder under another name", lambda p: role(p, 'head-serve')['env']['MT_BLOCK_PROVEN_FILE'].__setitem__('value', '{proven}'), None),   # P148
        ('C8', 'a lab path', lambda p: role(p, 'head-serve')['env']['MT_BLOCK_TRUST'].__setitem__('value', 'C:\\work\\trust.txt'), None),
        ('C2', 'a wrong version', lambda p: role(p, 'node').__setitem__('version', 'mt-node v9.6i'), None),
        ('C9', 'a margin of 512', lambda p: p.__setitem__('guard_margin_mb', 512), None),
        ('C6', 'a P switch taken out of its role', lambda p: role(p, 'member')['env'].pop('MT_BLOCK_KEY_FILE'), None),
        ('C5', 'an R switch set', lambda p: role(p, 'head-serve')['env'].__setitem__('MT_BLOCK_CTX', {'value': '4096'}), None),
        ('C12', 'an unknown exit action', lambda p: role(p, 'member')['exits'].__setitem__('3', 'retry'), None),
        ('C1', 'a required field missing', lambda p: role(p, 'head-serve').pop('version'), None),
        ('C7', 'an audit row taken out', None, lambda s: re.sub(r'\n\| `MT_BLOCK_NGL` \|[^\n]*', '', s, count=1)),
        ('C7', "a llama.cpp copy's row taken out", None, lambda s: re.sub(r'\n\| `LLAMA_MT_WAKE` \|[^\n]*', '', s, count=1)),   # round 394
        ('C10', 'a switch in base_env', lambda p: p['base_env']['windows']['pass'].append('MT_BLOCK_NGL'), None),
        ('C4', 'an unknown subcommand', lambda p: role(p, 'member')['argv'].__setitem__(0, 'serve'), None),
        ('C1', 'a key twice', 'dup', None),
        ('C5', 'a lab switch', lambda p: role(p, 'member')['env'].__setitem__('LAB_MEM_CARD', {'value': '1'}), None),   # P69
        # round 931 (C14): an mt-block row's first mt-block.cpp line moved to line 1; a llama.cpp row's line moved to line 1
        ('C14', 'a Read-at line moved to line 1', None, lambda s: re.sub(
            r'(\n\| `MT_BLOCK_NGL` \|(?:(?:[^|\n\\]|\\.)*\|){4}(?:[^|\n\\]|\\.)*?mt-block\.cpp:)\d+', r'\g<1>1', s, count=1)),
        ('C14', "a llama.cpp row's Read-at line off the patch's added lines", None, lambda s: re.sub(
            r'(\n\| `LLAMA_MT_WAKE` \|(?:(?:[^|\n\\]|\\.)*\|){4}(?:[^|\n\\]|\\.)*?llama\.cpp/src/[A-Za-z0-9_./-]+:)\d+', r'\g<1>1', s, count=1)),
        # round 985: an option an option reader parses (RP-I12); the include closure (C15); the untried list alone (RP-I14)
        ('C7', "an option reader's option, its audit row taken out", None, lambda s: re.sub(r'\n\| `--dir-meet6` \|[^\n]*', '', s, count=1)),
        ('C15', "a header that reads the environment taken out of the member's sources", lambda p: role(p, 'member')['sources'].remove('tools/mt-block/mt-wc.h'), None),
        ('C5', 'an untried option given, its audit row made O', lambda p: role(p, 'node')['args'].append({'opt': '--dir-quiet', 'flag': '{open}'}),
         lambda s: s.replace('\n| `--dir-quiet` | mt-node | W | - |  |', '\n| `--dir-quiet` | mt-node | O | node | `{open}` |', 1)),
    ]
    # program-spec 85.4: C13 with sets made in memory (code None: no C13 miss wanted)
    B = b'{"v":2,"chains":[]}\n'
    GOOD = b'150:50:50:5000:1000\r\n'
    T40 = ('150:50:50:5000:' + ','.join(str(1000 + i * 10) for i in range(40))).encode()
    outside_cases = [
        ('C13', 'outside: the share 0', {'exam-share.txt': b'0\n', 'beacon.json': B}, None),
        ('C13', 'outside: E_MAX 0', {'exam-share.txt': b'0:0:50:5000:1000', 'beacon.json': B}, None),
        ('C13', 'outside: a CAL below 1000', {'exam-share.txt': b'150:50:50:5000:999', 'beacon.json': B}, None),
        ('C13', 'outside: four fields', {'exam-share.txt': b'150:50:50:5000', 'beacon.json': B}, None),
        ('C13', 'outside: 601 characters', {'exam-share.txt': b'1' * 601, 'beacon.json': B}, None),
        ('C13', 'outside: a good share padded past 1,024 bytes', {'exam-share.txt': GOOD + b' ' * (1025 - len(GOOD)), 'beacon.json': B}, None),   # G.48 (P88): the engine gives 0
        ('C13', 'outside: no exam-share.txt', {'beacon.json': B}, None),
        ('C13', 'outside: head-serve without MT_BLOCK_BEACON', {'exam-share.txt': GOOD, 'beacon.json': B}, lambda p: role(p, 'head-serve')['env'].pop('MT_BLOCK_BEACON')),
        ('C13', 'outside: a beacon that is not JSON', {'exam-share.txt': GOOD, 'beacon.json': b'not json'}, None),
        (None, 'outside: 150:50:50:5000:1000 and a line end', {'exam-share.txt': GOOD, 'beacon.json': B}, None),
        (None, 'outside: a 40-value table', {'exam-share.txt': T40, 'beacon.json': B}, None),
        (None, 'outside: a good share padded to exactly 1,024 bytes', {'exam-share.txt': GOOD + b' ' * (1024 - len(GOOD)), 'beacon.json': B}, None),   # G.48 (P88)
        (None, 'outside: a literal value', {'beacon.json': B}, lambda p: role(p, 'head-serve')['env']['MT_BLOCK_EXAM_SHARE'].__setitem__('value', '150:50:50:5000:1000')),
    ]
    for code, what, files, mut in outside_cases:
        q = copy.deepcopy(P)
        if mut: mut(q)
        got = check(json.dumps(q, indent=2), spec_text, rev, cache, lambda n, f=files: f.get(n))
        c13 = [m for m in got if m[0] == 'C13']
        out.append((what, 'a miss of C13' if code else 'no miss of C13', bool(c13) if code else not c13, c13 or got))
    for code, what, mut, smut in cases:
        if mut == 'dup':
            t = profile_text.replace('"form_version": 1,', '"form_version": 1,\n  "form_version": 1,', 1); s = spec_text
        else:
            q = copy.deepcopy(P)
            if mut: mut(q)
            t = json.dumps(q, indent=2); s = smut(spec_text) if smut else spec_text
        got = check(t, s, rev, cache)
        ok = any(m[0] == code for m in got)
        out.append((what, 'a miss of ' + code, ok, got))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--profile', default=PROFILE); ap.add_argument('--spec', default=SPEC)
    ap.add_argument('--rev', default=None, help='read the sources at this commit (default: the work tree)')
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--outside', action='store_true', help="C13: the profile is for devices outside the lab (program-spec 85)")
    ap.add_argument('--set', default=None, help="with --outside: the folder that will be {bin} (default tools/release)")
    a = ap.parse_args()
    try:
        with open(a.profile, encoding='utf-8') as f: pt = f.read()
        with open(a.spec, encoding='utf-8') as f: st = f.read()
        if a.selftest:
            res = selftest(pt, st, a.rev)
            bad = 0
            for what, want, ok, got in res:
                print('%s  %s: %s%s' % ('PASS' if ok else 'FAIL', what, want, '' if ok else ' (got: %s)' % ('; '.join('%s %s' % m for m in got[:3]) or 'no miss')))
                bad += 0 if ok else 1
            print('selftest: %d of %d' % (len(res) - bad, len(res)))
            return 1 if bad else 0
        misses = check(pt, st, a.rev, None, set_reader(a.set, a.rev) if a.outside else None)
    except Inputs as e:
        print('INPUT: %s' % e); return 2
    p = strict_load(pt)
    n_env = sum(len(c.get('env', {})) for c in p.get('children', []))
    n_opt = sum(len(c.get('args', [])) for c in p.get('children', []))
    for code, what in misses: print('MISS %s %s' % (code, what))
    print('%s: %d children, %d variables and %d options checked against %s%s; %d miss(es)' % (
        'PASS' if not misses else 'FAIL', len(p.get('children', [])), n_env, n_opt, a.rev or 'the work tree',
        ', for devices outside the lab (the set: %s)' % (a.set or 'tools/release') if a.outside else '', len(misses)))
    return 1 if misses else 0


if __name__ == '__main__':
    sys.exit(main())
