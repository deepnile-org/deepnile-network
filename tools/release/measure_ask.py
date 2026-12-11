#!/usr/bin/env python3
"""measure_ask.py: the memory a head of the release needs to ask its model, measured from the release's own mt-block
(docs/units-spec.md 8c, "How the release measures it"; round 932, open item G.45; UN-I13).

    python tools/release/measure_ask.py --exe <the release's mt-block> --head <the head's file> --split <s0>
        --tail <a|none> [--layout <file>] --model <the whole model> --out <measure file>
        [--profile <profile.json>] [--logs <folder>] [--card-s S] [--stop-s S]

It starts the binary as the profile's head-serve entry starts it, twice, one at a time: first at NGL 0 ({head_ngl} 0,
{cpu_only} 1: the figure), then with both left out (the profile's head NGL: for the record). Each child gets the entry's
environment, filled for a lab run in a temporary folder removed at the end, and one named test switch,
MT_BLOCK_TEST_FREE_MB=1: HR-I1 then refuses right after the `card` event, so no weight is read and nothing is held on the
card. ask_mb = the first card's ram_mb + more_mb. On success it prints the figure and writes the measure file (sealed by its
sum); nothing else: the maker gives `dn_units.py cut ... --ask-mb N` by hand (UN-I11). Exit 0 measured; 1 a run failed
(nothing written); 2 refused before any start (nothing started, nothing written).
read_measure() is the measure file's one reader: dn_units.py check --measure uses it.
Round 934 (open item G.46; units-spec 8c's "Its binding"; UN-I13 (6)): the file's form v2 names the head-serve entry it ran,
its bound part and that part's sum (entry_bound, entry_sum), never the whole profile's hash; read_measure() reads v1 and v2;
load_profile() and head_entry() are the profile's one reader (the step's and the check's); binding_faults() is the check's
comparison of a measure with a profile.
Round 935 (open item G.47; units-spec 8c's "Its exam share"; UN-I13 (7)): share_value() reads exam-share.txt in {bin} exactly by
the engine's rule (a file larger than 1,024 bytes gives 0, as the engine); read_measure() refuses an exam_share that is not
{value, from} of strings with a value of the engine's grammar; share_faults() is the check's comparison of a measure's share
with the release set's (the folder that will be {bin}).
"""
import argparse, datetime, hashlib, json, os, re, secrets, shutil, signal, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.path.join(HERE, 'profile.json')
FORM, FORM_V = 'deepnile-ask-measure', 2   # round 934 (G.46): v2 adds `entry`; round 932's v1 is read, never passes the check
FORMS = (1, 2)
ASK_MB_MAX = 4194304   # units-spec 8c: 4 TiB in MB (dn_units.py's)
SWITCH = ('MT_BLOCK_TEST_FREE_MB', '1')   # a test switch, named (units-spec 8c, round 932): HR-I1 refuses right after the card
MEASURE_MAX = 1 << 20
CARD_FIELDS = ('ngl', 'card_mb', 'ram_mb', 'more_mb')
KEYS_V1 = ('form', 'v', 'made', 'exe', 'profile', 'head', 'layout', 'split', 'tail', 'model', 'exam_share', 'switch', 'cpu',
           'card', 'ask_mb', 'sum')
KEYS = KEYS_V1 + ('entry',)   # round 934: v2's
BOUND_KEYS = ('system', 'version', 'sources', 'argv', 'args', 'env', 'base_env')   # units-spec 8c's binding (round 934)
SYSTEMS = ('windows', 'linux', 'macos')
DRY_RE = re.compile(r"HEAD room: its contexts \d+ MB by llama\.cpp's dry run \(\d+ contexts?, \d+ ms\)[^\r\n]*")
NAMED_RE = re.compile(r"HEAD room: its contexts named at [^\r\n]*")
REFUSAL_RE = re.compile(r"HEAD cannot start: not enough memory: [^\r\n]*")
FILLED = {'data', 'bin', 'logs', 'ctl', 'ctl_token_file', 'status_file', 'log_file', 'friends_file', 'cpu_only', 'head_ngl',
          'exam_share', 'local_cards', 'own_keys_file', 'key_ages_file', 'proven_file', 'inlog_dir', 'files'}   # files (P157c; program-spec 98.2, the engine's RP_PLACES): the release's data files' folder, release_files() below; the profile's head-serve MT_BLOCK_BEACON is {files}/beacon.json since P146 (9 Dec), and without it every run was refused before its start (P156: MA1-MA11 exit 2)   # inlog_dir (program-spec 162.2): filled with nothing, so the step's head spills nothing   # key_ages_file (program-spec 157): nothing, the step starts no member; proven_file: the head's own file in the step's data folder   # the placeholders the step fills (release-profile-spec 4.2); any other: refused. own_keys_file (program-spec 146, 153.1): filled with nothing, the measuring computer has no owner in this step


class Refused(Exception):
    pass


def whole(x): return isinstance(x, int) and not isinstance(x, bool)
def hex64(x): return isinstance(x, str) and re.fullmatch(r'[0-9a-f]{64}', x) is not None


def strict_load(text):   # JSON with no key twice in one object
    def pairs(ps):
        d = {}
        for k, v in ps:
            if k in d: raise ValueError('the key "%s" twice in one object' % k)
            d[k] = v
        return d
    return json.loads(text, object_pairs_hook=pairs)


def canon(doc): return json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def seal(doc):   # the doc with its sum: the SHA-256 of everything else as canonical JSON
    d = {k: v for k, v in doc.items() if k != 'sum'}
    d['sum'] = hashlib.sha256(canon(d)).hexdigest()
    return d


def strs(x): return isinstance(x, list) and all(isinstance(s, str) for s in x)


def load_profile(path):   # round 934: the profile's one reader (the step's and the check's): (the profile, its bytes), or Refused
    try:
        with open(path, 'rb') as f: raw = f.read()
        prof = strict_load(raw.decode('utf-8'))
    except (OSError, UnicodeDecodeError, ValueError) as e: raise Refused('the profile cannot be read (%s)' % e)
    if not isinstance(prof, dict): raise Refused('the profile is not a JSON object')
    return prof, raw


def head_entry(prof):   # the profile's one head-serve entry, its version mt-block's, or Refused
    ch = prof.get('children')
    hs = [c for c in ch if isinstance(c, dict) and c.get('role') == 'head-serve'] if isinstance(ch, list) else []
    if len(hs) != 1: raise Refused('the profile has %d head-serve entries, not one' % len(hs))
    ver = hs[0].get('version')
    if not isinstance(ver, str) or not ver.startswith('mt-block v'): raise Refused("the head-serve entry's version %r is not mt-block's" % (ver,))
    return hs[0]


def entry_bound(prof, system):   # units-spec 8c's binding (round 934): what of the profile changes the figure, or Refused
    E = head_entry(prof)
    if system not in SYSTEMS: raise Refused('the system %r is not one of %s' % (system, ', '.join(SYSTEMS)))
    be = prof.get('base_env'); b = be.get(system) if isinstance(be, dict) else None
    if not isinstance(b, dict): raise Refused("the profile's base_env has no %s entry" % system)
    bp, bs = b.get('pass', []), b.get('set', {})
    if not strs(bp) or not isinstance(bs, dict) or not all(isinstance(v, str) for v in bs.values()):
        raise Refused("the profile's base_env.%s is not names to pass and strings to set" % system)
    ev = E.get('env', {})
    if not isinstance(ev, dict): raise Refused("the head-serve entry's env is not an object")
    env = {}
    for n, e in ev.items():
        v = e.get('value') if isinstance(e, dict) else e
        if not isinstance(v, str): raise Refused("the head-serve entry's env %s has no string value" % n)
        env[n] = v   # its value only: a note never binds (units-spec 8c)
    for k in ('sources', 'argv', 'args'):
        if not strs(E.get(k, [])): raise Refused("the head-serve entry's %s is not a list of strings" % k)
    return {'system': system, 'version': E['version'], 'sources': sorted(E.get('sources', [])), 'argv': list(E.get('argv', [])),
            'args': list(E.get('args', [])), 'env': env, 'base_env': {'pass': sorted(bp), 'set': dict(bs)}}


def entry_sum(bound): return hashlib.sha256(canon(bound)).hexdigest()


def bound_diff(mb, pb):   # the parts of a measure's bound part that differ from the profile's, each named (the version aside: its own line)
    out, J = [], (lambda d, k: json.dumps(d[k]) if k in d else 'absent')
    for k in ('system', 'sources', 'argv', 'args'):
        if mb.get(k) != pb.get(k):
            if k == 'sources':
                a, b = set(mb[k]), set(pb[k])
                out.append('sources: %s measured, %s in the profile' % (', '.join(sorted(a - b)) or 'no other', ', '.join(sorted(b - a)) or 'no other'))
            else: out.append('%s: %s measured, %s in the profile' % (k, J(mb, k), J(pb, k)))
    me, pe = mb.get('env', {}), pb.get('env', {})
    for n in sorted(set(me) | set(pe)):
        if me.get(n) != pe.get(n): out.append('env %s: %s measured, %s in the profile' % (n, J(me, n), J(pe, n)))
    mbe, pbe = mb.get('base_env', {}), pb.get('base_env', {})
    if mbe.get('pass') != pbe.get('pass'):
        a, b = set(mbe.get('pass', [])), set(pbe.get('pass', []))
        out.append('base_env pass: %s measured only, %s in the profile only' % (', '.join(sorted(a - b)) or 'none', ', '.join(sorted(b - a)) or 'none'))
    ms, ps = mbe.get('set', {}), pbe.get('set', {})
    for n in sorted(set(ms) | set(ps)):
        if ms.get(n) != ps.get(n): out.append('base_env set %s: %s measured, %s in the profile' % (n, J(ms, n), J(ps, n)))
    return out


def binding_faults(md, prof):   # units-spec 8c's check (round 934, UN-I13 (6)): a read measure against a profile: its faults, said; Refused when the profile cannot be compared
    E = head_entry(prof); pv = E['version']; out = []
    if md['exe']['version'] != pv: out.append("it was made with %s; the profile's head-serve names %s" % (md['exe']['version'], pv))
    if md['v'] == 1: out.append('it is of form v1 (round 932), which names no head-serve entry, so its settings cannot be compared')
    else:
        pb = entry_bound(prof, md['entry']['bound']['system']); diff = bound_diff(md['entry']['bound'], pb)
        if diff: out.append("it ran head-serve settings other than the profile's (%s%s)" % ('; '.join(diff[:8]), '; and %d more' % (len(diff) - 8) if len(diff) > 8 else ''))
        elif not out and entry_sum(pb) != md['entry']['sum']: out.append("its head-serve entry's sum %s.. is not the profile's %s.." % (md['entry']['sum'][:16], entry_sum(pb)[:16]))
    return out


def read_measure(path):   # (doc, '') or (None, why): the measure file's one reader (units-spec 8c's check)
    try:
        with open(path, 'rb') as f: raw = f.read(MEASURE_MAX + 1)
    except OSError as e: return None, 'cannot be read (%s)' % (e.strerror or e)
    if len(raw) > MEASURE_MAX: return None, 'over 1 MB'
    try: doc = strict_load(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as e: return None, 'not strict JSON (%s)' % e
    if not isinstance(doc, dict): return None, 'not a JSON object'
    if doc.get('form') != FORM: return None, 'not a measure file (form %r)' % (doc.get('form'),)
    if not whole(doc.get('v')) or doc['v'] not in FORMS: return None, 'of version %r, not 1 or 2' % (doc.get('v'),)
    keys = KEYS if doc['v'] == 2 else KEYS_V1   # round 934: v1 (round 932's) read too; the check never passes it
    if set(doc) != set(keys): return None, 'a field missing or unknown (%s)' % ', '.join(sorted(set(keys) ^ set(doc)))
    if not hex64(doc['sum']) or seal(doc)['sum'] != doc['sum']: return None, 'its sum is wrong (changed after it was written)'
    am = doc['ask_mb']
    if not whole(am) or not 1 <= am <= ASK_MB_MAX: return None, 'ask_mb %r is not an integer from 1 to %d' % (am, ASK_MB_MAX)
    cpu = doc['cpu']; card = cpu.get('card') if isinstance(cpu, dict) else None
    if not isinstance(card, dict) or any(not whole(card.get(k)) or card[k] < 0 for k in CARD_FIELDS):
        return None, 'its cpu run has no card event of four whole numbers (%s)' % ', '.join(CARD_FIELDS)
    if card['ngl'] != 0 or card['card_mb'] != 0: return None, 'its cpu card is not at NGL 0 with card_mb 0 (ngl %d, card_mb %d)' % (card['ngl'], card['card_mb'])
    if card['ram_mb'] + card['more_mb'] != am: return None, 'ask_mb %d is not its cpu card\'s ram_mb %d + more_mb %d' % (am, card['ram_mb'], card['more_mb'])
    if not hex64(doc['model']): return None, 'it names no model (a SHA-256)'
    ex = doc['exe']
    if not isinstance(ex, dict) or not hex64(ex.get('sha256')) or not isinstance(ex.get('version'), str) or not ex['version'].startswith('mt-block v'):
        return None, 'its exe is not named by a SHA-256 and an mt-block version'
    hd = doc['head']
    if not isinstance(hd, dict) or not hex64(hd.get('sha256')) or not isinstance(hd.get('name'), str): return None, 'its head file is not named by a SHA-256'
    if not isinstance(doc['card'], dict): return None, 'its card run is not an object'
    es = doc['exam_share']   # round 935 (units-spec 8c, its exam share): {value, from} of strings, the value by the engine's grammar
    if not isinstance(es, dict) or set(es) != {'value', 'from'} or not all(isinstance(es[k], str) for k in ('value', 'from')):
        return None, 'its exam_share is not {value, from} of strings'
    if not SHARE_RE.fullmatch(es['value']): return None, 'its exam_share value %r is not 1 to 600 digits, ":" and ","' % es['value'][:60]
    if doc['v'] == 2:   # round 934 (units-spec 8c, its binding): the entry whole, its sum its bound part's, its version the exe's
        en = doc['entry']
        if not isinstance(en, dict) or set(en) != {'sum', 'bound'}: return None, 'its entry is not {sum, bound}'
        b = en['bound']
        if not isinstance(b, dict) or set(b) != set(BOUND_KEYS):
            return None, "its entry's bound part has a field missing or unknown (%s)" % (', '.join(sorted(set(BOUND_KEYS) ^ set(b))) if isinstance(b, dict) else 'not an object')
        be = b['base_env']
        if (not isinstance(b['version'], str) or not all(strs(b[k]) for k in ('sources', 'argv', 'args')) or not isinstance(b['env'], dict)
                or not all(isinstance(v, str) for v in b['env'].values()) or not isinstance(be, dict) or set(be) != {'pass', 'set'}
                or not strs(be['pass']) or not isinstance(be['set'], dict) or not all(isinstance(v, str) for v in be['set'].values())):
            return None, "its entry's bound part has a field of another type"
        if b['system'] not in SYSTEMS: return None, "its entry's system %r is not one of %s" % (b['system'], ', '.join(SYSTEMS))
        if not hex64(en['sum']) or entry_sum(b) != en['sum']: return None, "its entry's sum is not its bound part's"
        if b['version'] != ex['version']: return None, "its entry's version %r is not its exe's %r" % (b['version'], ex['version'])
    return doc, ''


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(4 << 20), b''): h.update(b)
    return h.hexdigest()


def system_name(): return 'windows' if os.name == 'nt' else 'macos' if sys.platform == 'darwin' else 'linux'


def release_files(bin_dir):   # {files} by the engine's rule (P157c; program-spec 98.2; os_*.inc release_files): a Mac bundle's
    # Contents/Resources when {bin} is its Contents/MacOS, else {bin} itself
    tail = '/Contents/MacOS'
    if sys.platform == 'darwin' and len(bin_dir) > len(tail) and bin_dir.endswith(tail): return bin_dir[:-len('/MacOS')] + '/Resources'
    return bin_dir


def masker():   # every folder of the user's as <user> (its long and, on Windows, its short form; either slash)
    home = os.path.expanduser('~'); forms = {home}
    if os.name == 'nt':
        try:
            import ctypes
            b = ctypes.create_unicode_buffer(1024)
            if ctypes.windll.kernel32.GetShortPathNameW(home, b, 1024): forms.add(b.value)
        except Exception: pass
    pats = []
    for f in sorted((x for x in forms if x and len(x) > 3), key=len, reverse=True):
        pats.append(re.compile(r'[\\/]'.join(re.escape(x) for x in re.split(r'[\\/]', f)), re.I))
    def mask(t):
        for p in pats: t = p.sub('<user>', t)
        return t
    return mask


SHARE_RE = re.compile(r'[0-9:,]{1,600}')   # the engine's exam share (tools\engine\profile.inc exam_share_clean): 1 to 600 digits, ':' and ','
SHARE_MAX = 1024   # its file's bytes at most (exam_share_value: a larger file gives 0)


def share_value(bin_dir):   # {exam_share} by the engine's rule, exactly (program-spec 81.2; profile.inc exam_share_value): (value, where it came from)
    p = os.path.join(bin_dir, 'exam-share.txt')
    if not os.path.exists(p): return '0', 'no {bin}/exam-share.txt: 0'
    try:
        with open(p, 'rb') as f: raw = f.read(SHARE_MAX + 1)
    except OSError: return '0', '{bin}/exam-share.txt unreadable: 0'
    if len(raw) > SHARE_MAX: return '0', '{bin}/exam-share.txt larger than 1,024 bytes: 0'   # round 935: was its first 1,024 bytes
    t = raw.decode('ascii', errors='replace').strip(' \t\r\n')
    if SHARE_RE.fullmatch(t): return t, '{bin}/exam-share.txt'
    return '0', "{bin}/exam-share.txt fails the engine's rule: 0"


def share_faults(md, set_dir):   # units-spec 8c's check (round 935, UN-I13 (7)): a read measure's exam share against the release set's,
    # text for text: (faults, said); Refused when the set is not a folder (a mistyped folder would read as share 0)
    if not os.path.isdir(set_dir): raise Refused('%s is not a folder' % (os.path.basename(os.path.normpath(set_dir)) or set_dir))
    sv, sfrom = share_value(set_dir); es = md['exam_share']
    cut = lambda x: x if len(x) <= 60 else '%s..(%d characters)' % (x[:60], len(x))
    if es['value'] == sv: return [], 'at the release set\'s exam share "%s"' % cut(sv)
    return ['it ran with exam share "%s" (%s); the release set gives "%s" (%s)' % (cut(es['value']), cut(es['from']), cut(sv), sfrom)], ''


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def fill(v, P, where, env_ok=False):
    def one(m):
        k = m.group(1)
        if k.startswith('env:'):
            if not env_ok: raise Refused('%s: {%s} outside base_env.set' % (where, k))
            return os.environ.get(k[4:], '')
        if k not in P: raise Refused('%s: the placeholder {%s} is not one the step fills for head-serve' % (where, k))
        return P[k]
    return re.sub(r'\{([^{}]+)\}', one, v)


def child_env(profile, entry, P, extra):   # release-profile-spec 3.1 (RP-I1): base_env's for this system, then the entry's, filled
    b = profile.get('base_env', {}).get(system_name())
    if not isinstance(b, dict): raise Refused("the profile's base_env has no %s entry" % system_name())
    env = {}
    for n in b.get('pass', []):
        if n in os.environ: env[n] = os.environ[n]
    for n, v in b.get('set', {}).items(): env[n] = fill(v, P, 'base_env.%s.set.%s' % (system_name(), n), env_ok=True)
    for n, e in entry.get('env', {}).items():
        v = fill(e['value'] if isinstance(e, dict) else e, P, 'head-serve env %s' % n)
        if v != '': env[n] = v   # a value filled to the empty string: left out (3.1)
        else: env.pop(n, None)
    env.update(extra)
    return env


class Reader:   # the child's standard output, line by line, on a thread of its own (a child never blocks on a full pipe)
    def __init__(self, p):
        self.p, self.lines, self.cv, self.eof = p, [], threading.Condition(), False
        self.t = threading.Thread(target=self._run, daemon=True); self.t.start()
    def _run(self):
        try:
            for raw in iter(self.p.stdout.readline, b''):
                t = time.monotonic()
                try: ev = json.loads(raw.decode('utf-8'))
                except Exception: ev = None
                with self.cv: self.lines.append((t, raw, ev if isinstance(ev, dict) else None)); self.cv.notify_all()
        except Exception: pass
        with self.cv: self.eof = True; self.cv.notify_all()
    def wait(self, kinds, limit):   # the first event of these kinds: (time, event), or (None, None) at the end or the limit
        end = time.monotonic() + limit
        with self.cv:
            while True:
                for t, _, ev in self.lines:
                    if ev is not None and ev.get('ev') in kinds: return t, ev
                left = end - time.monotonic()
                if self.eof or left <= 0: return None, None
                self.cv.wait(min(left, 0.2))


def send(p, obj):
    try:
        p.stdin.write((json.dumps(obj) + '\n').encode('utf-8')); p.stdin.flush(); return True
    except (OSError, ValueError): return False


def stop_child(p, stop_s):   # the profile's stop: its end by itself, else close and the input's end, else the break, else killed
    try: p.wait(stop_s); return 'by itself'
    except subprocess.TimeoutExpired: pass
    send(p, {'op': 'close'})
    try: p.stdin.close()
    except (OSError, ValueError): pass
    try: p.wait(stop_s); return 'by its close'
    except subprocess.TimeoutExpired: pass
    try:
        if os.name == 'nt': os.kill(p.pid, signal.CTRL_BREAK_EVENT)
        else: os.killpg(p.pid, signal.SIGTERM)
    except (OSError, ValueError, AttributeError): pass
    try: p.wait(stop_s); return 'by the break'
    except subprocess.TimeoutExpired: pass
    p.kill()
    try: p.wait(30)
    except subprocess.TimeoutExpired: pass
    return 'killed'


def card_why(card):
    miss = [k for k in CARD_FIELDS if k not in card]
    if miss: return 'its card event has no %s' % ', '.join(miss)
    bad = [k for k in CARD_FIELDS if not whole(card[k]) or card[k] < 0]
    if bad: return 'its card event\'s %s not a whole number of 0 or more (%s)' % (', '.join(bad), ', '.join(repr(card[k]) for k in bad))
    return ''


def one_run(tag, cmd, log, env, passed, open_msg, card_s, stop_s, tmp, mask, logs, procs):   # (record, why): why '' when its card is good
    errp = os.path.join(tmp, tag + '.stderr')
    kw = {'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt' else {'start_new_session': True}
    t0 = time.monotonic()
    with open(errp, 'wb') as ef:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=ef, env=env, cwd=tmp, **kw)
    procs.append(p)
    rd = Reader(p); send(p, open_msg)
    tc, ev = rd.wait(('card', 'end', 'refused'), card_s)
    why, card = '', None
    if ev is None: why = 'no card event within %g s' % card_s if p.poll() is None and not rd.eof else 'the child ended before its card event'
    elif ev['ev'] == 'refused': why = 'the open was refused (%s %s)' % (ev.get('code'), ev.get('field'))
    elif ev['ev'] == 'end': why = 'the child ended before its card event (end %s %s)' % (ev.get('reason'), ev.get('code'))
    else:
        card = {k: v for k, v in ev.items() if k != 'ev'}; why = card_why(card)
    ended = stop_child(p, stop_s); rc = p.returncode; t_end = time.monotonic()
    rd.t.join(5)
    try: err = open(errp, 'rb').read().decode('utf-8', 'replace')
    except OSError: err = ''
    dry = DRY_RE.search(err); named = NAMED_RE.search(err); refusal = REFUSAL_RE.search(err)
    if not why and named: why = "the head's contexts are named, not reckoned (%s): no measure" % named.group(0)[:160]
    elif not why and not dry: why = "no dry line on its error stream (\"HEAD room: its contexts ... by llama.cpp's dry run\"): no measure"
    if why and ('ended before' in why or 'refused' in why):
        last = [mask(l.strip()) for l in err.splitlines() if l.strip()][-3:]
        if last: why += '; its last error lines: ' + ' | '.join(x[:200] for x in last)
    evs = [e for _, _, e in rd.lines if e is not None]
    ends = [e for e in evs if e.get('ev') == 'end']
    rec = {'env': {k: env[k] for k in ('MT_BLOCK_HEAD_NGL', 'MT_BLOCK_CPU_ONLY') if k in env}, 'card': card if card is not None and not card_why(card) else None,
           'dry': dry.group(0) if dry else None, 'refusal': refusal.group(0) if refusal else None, 'ended': ended, 'exit': rc,
           'end': ends[-1] if ends else None, 'card_ms': int((tc - t0) * 1000) if tc is not None and ev is not None and ev['ev'] == 'card' else None,
           'end_ms': int((t_end - (tc if tc is not None else t0)) * 1000), 'ready': sum(1 for e in evs if e.get('ev') == 'ready'),
           'loaded': 'HEAD load:' in err, 'not_events': sum(1 for _, _, e in rd.lines if e is None)}
    if logs:
        def put(name, text):
            with open(os.path.join(logs, tag + '.' + name), 'w', encoding='utf-8', newline='\n') as f: f.write(mask(text))
        put('events.jsonl', b''.join(r for _, r, _ in rd.lines).decode('utf-8', 'replace'))
        put('stderr.txt', err)
        try:
            with open(log, 'rb') as f: put('log.txt', f.read().decode('utf-8', 'replace'))
        except OSError: put('log.txt', '(no log file)\n')
        put('open.json', json.dumps(open_msg, indent=1) + '\n')
        put('env.txt', ''.join(('%s (passed from the step\'s own environment: its value not written)\n' % k) if k in passed else ('%s=%s\n' % (k, env[k])) for k in sorted(env)))
        put('record.json', json.dumps(rec, indent=1) + '\n')
    return rec, why


def main(argv, start=None):
    ap = argparse.ArgumentParser(prog='measure_ask.py', description="the head's memory to ask (units-spec 8c, round 932)")
    ap.add_argument('--exe', required=True); ap.add_argument('--head', required=True); ap.add_argument('--split', required=True)
    ap.add_argument('--tail', required=True); ap.add_argument('--layout', default=None); ap.add_argument('--model', required=True)
    ap.add_argument('--out', required=True); ap.add_argument('--profile', default=PROFILE); ap.add_argument('--logs', default=None)
    ap.add_argument('--card-s', type=float, default=None); ap.add_argument('--stop-s', type=float, default=None)
    try: A = ap.parse_args(argv)
    except SystemExit as e: return 2 if e.code else 0
    start = start or (lambda exe, log: [exe, 'head-serve', log])
    mask = masker()
    try:   # ---- the checks before any start (refused, exit 2: nothing started, nothing written)
        prof, praw = load_profile(A.profile)   # round 934: the profile's one reader (the check's too)
        E = head_entry(prof); ver = E['version']
        if E.get('argv') != ['head-serve', '{log_file}']: raise Refused("the head-serve entry's argv %r is not head-serve {log_file}" % (E.get('argv'),))
        B = entry_bound(prof, system_name())   # round 934 (units-spec 8c, its binding): what the file names, made before any start
        card_s = A.card_s if A.card_s is not None else float(E.get('start_s', 60))
        stop_s = A.stop_s if A.stop_s is not None else float(E.get('stop', {}).get('wait_s', 10))
        if not re.fullmatch(r'[0-9]{1,4}', A.split) or not 1 <= int(A.split) <= 4095: raise Refused('--split %r is not a layer from 1 to 4095' % A.split)
        s0 = int(A.split)
        if A.tail == 'none': tail = 'none'
        elif re.fullmatch(r'[0-9]{1,4}', A.tail) and s0 < int(A.tail) <= 4095: tail = int(A.tail)
        else: raise Refused('--tail %r is neither none nor a layer above the split %d' % (A.tail, s0))
        for n, p in (('--exe', A.exe), ('--head', A.head), ('--model', A.model)) + ((('--layout', A.layout),) if A.layout else ()):
            if not os.path.isfile(p): raise Refused('%s %s: no such file' % (n, os.path.basename(p)))
        out = os.path.abspath(A.out)
        if os.path.exists(out): raise Refused('the measure file %s exists already (a new file each time)' % os.path.basename(out))
        if not os.path.isdir(os.path.dirname(out)): raise Refused('the measure file\'s folder does not exist')
        exe = os.path.abspath(A.exe)
        if os.path.getsize(exe) > 512 << 20: raise Refused('%s is over 512 MB: not an mt-block' % os.path.basename(exe))
        xb = open(exe, 'rb').read()
        m = re.search(re.escape(ver.encode('ascii')) + rb' \([^\x00\r\n]{0,200}', xb)
        if not m: raise Refused("%s does not hold the profile's version \"%s (\": not the profile's mt-block" % (os.path.basename(exe), ver))
        vstr = m.group(0).decode('ascii', 'replace')
    except Refused as e:
        print('REFUSED: %s (units-spec 8c; no child started, nothing written)' % e, flush=True); return 2
    # ---- the hashes, then the two runs in a temporary folder removed whatever happens (UN-I13 (5))
    print('MEASURE: hashing the binary, the profile, the head, the layout and the model ...', flush=True)
    ex_sha = hashlib.sha256(xb).hexdigest(); del xb
    doc = {'form': FORM, 'v': FORM_V, 'made': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
           'exe': {'name': os.path.basename(exe), 'bytes': os.path.getsize(exe), 'sha256': ex_sha, 'version': ver, 'version_string': vstr},
           'profile': {'name': os.path.basename(A.profile), 'sha256': hashlib.sha256(praw).hexdigest(), 'version': ver},
           'head': {'name': os.path.basename(A.head), 'bytes': os.path.getsize(A.head), 'sha256': sha256_file(A.head)},
           'layout': {'name': os.path.basename(A.layout), 'bytes': os.path.getsize(A.layout), 'sha256': sha256_file(A.layout)} if A.layout else None,
           'split': s0, 'tail': tail, 'model': sha256_file(A.model), 'switch': '%s=%s' % SWITCH,
           'entry': {'sum': entry_sum(B), 'bound': B}}   # round 934: its binding (units-spec 8c)
    ctx = (E.get('env', {}).get('MT_BLOCK_CTX') or {})
    ctx = ctx.get('value') if isinstance(ctx, dict) else ctx
    doc['profile']['ctx'] = int(ctx) if isinstance(ctx, str) and ctx.isdigit() else 2048
    doc['profile']['ctx_from'] = "the head-serve entry's MT_BLOCK_CTX" if isinstance(ctx, str) and ctx.isdigit() else "mt-block's default (the profile names no MT_BLOCK_CTX)"
    bin_dir = os.path.dirname(exe); sv, sfrom = share_value(bin_dir); doc['exam_share'] = {'value': sv, 'from': sfrom}
    tmp = tempfile.mkdtemp(prefix='dn-ask-'); procs = []; logs = os.path.abspath(A.logs) if A.logs else None
    try:
        if logs: os.makedirs(logs, exist_ok=True)
        data, logd = os.path.join(tmp, 'data'), os.path.join(tmp, 'logs')
        for d in ('keys', 'D', os.path.join('D', 'cards'), os.path.join('D', 'local'), os.path.join('D', 'wit'), os.path.join('D', 'evidence'), 'run'):
            os.makedirs(os.path.join(data, d))
        os.makedirs(logd)
        tok = os.path.join(data, 'run', 'ctl-token')
        with open(tok, 'w', newline='\n') as f: f.write(secrets.token_hex(32) + '\n')   # made for this run, never shown
        friends = os.path.join(data, 'keys', 'friends.txt'); open(friends, 'w').close()
        day = time.strftime('%Y%m%d'); member = '127.0.0.1:%d' % free_port()
        open_msg = {'op': 'open', 'model': os.path.abspath(A.head), 'split': s0, 'layout': os.path.abspath(A.layout) if A.layout else None,
                    'cuts': None, 'tail': tail, 'reach': 'mine', 'tier': None, 'members': [member], 'choose': False, 'resume': None,
                    'system': None, 'modelhex': None, 'record': None}
        runs = {}
        for n, (tag, ngl, cpu_only) in enumerate((('cpu', '0', '1'), ('card', '', ''))):
            log = os.path.join(logd, 'head-serve-%d-%s.log' % (n + 1, day))
            P = {'data': data, 'bin': bin_dir, 'files': release_files(bin_dir), 'logs': logd, 'ctl': '127.0.0.1:%d' % free_port(), 'ctl_token_file': tok,
                 'status_file': os.path.join(data, 'run', 'head-%d.status' % (n + 1)), 'log_file': log, 'friends_file': friends,
                 'cpu_only': cpu_only, 'head_ngl': ngl, 'exam_share': sv, 'local_cards': os.path.join(data, 'D', 'local'), 'own_keys_file': '',
                 'key_ages_file': '', 'proven_file': os.path.join(data, 'D', 'proven-head.txt'), 'inlog_dir': ''}
            try:
                env = child_env(prof, E, P, dict([SWITCH]))
                fill(E['argv'][1], P, 'head-serve argv')
            except Refused as e:
                print('REFUSED: %s (units-spec 8c; no child started, nothing written)' % e, flush=True); return 2
            passed = set(n_ for n_ in prof['base_env'][system_name()].get('pass', []) if n_ in env)
            print('MEASURE: run %d (%s): %s head-serve at %s ...' % (n + 1, tag, os.path.basename(exe), 'NGL 0 (the figure)' if tag == 'cpu' else "the profile's head NGL (for the record)"), flush=True)
            rec, why = one_run(tag, start(exe, log), log, env, passed, open_msg, card_s, stop_s, tmp, mask, logs, procs)
            if tag == 'cpu':
                c = rec['card']
                if not why and (c['ngl'] != 0 or c['card_mb'] != 0): why = 'its card is not at NGL 0 with card_mb 0 (ngl %d, card_mb %d)' % (c['ngl'], c['card_mb'])
                if why:
                    print('FAILED: run 1 (NGL 0): %s; the child ended %s, exit %s (units-spec 8c; nothing written)' % (why, rec['ended'], rec['exit']), flush=True); return 1
                runs['cpu'] = rec
            else:
                runs['card'] = rec if not why else {'failed': why, 'ended': rec['ended'], 'exit': rec['exit']}
        c = runs['cpu']['card']; doc['cpu'] = runs['cpu']; doc['card'] = runs['card']; doc['ask_mb'] = c['ram_mb'] + c['more_mb']
        if not 1 <= doc['ask_mb'] <= ASK_MB_MAX:
            print('FAILED: run 1 (NGL 0): ram_mb %d + more_mb %d is not from 1 to %d MB (units-spec 8c; nothing written)' % (c['ram_mb'], c['more_mb'], ASK_MB_MAX), flush=True); return 1
        sealed = seal(doc); tmpo = out + '.tmp'
        with open(tmpo, 'w', encoding='utf-8', newline='\n') as f: json.dump(sealed, f, indent=1, sort_keys=True); f.write('\n')
        os.replace(tmpo, out)
        print('ASK: %d MB to ask (the head at NGL 0: ram_mb %d + more_mb %d; %s, %s; split %d, tail %s; context %d; exam share %s; head-serve entry %s..) -> %s; give it by hand: dn_units.py cut ... --ask-mb %d (units-spec 8c, UN-I11)' % (
            doc['ask_mb'], c['ram_mb'], c['more_mb'], ver, doc['head']['name'], s0, tail, doc['profile']['ctx'], sv, doc['entry']['sum'][:16], os.path.basename(out), doc['ask_mb']), flush=True)
        k = runs['card']
        if 'failed' in k: print('CARD RUN (for the record) failed: %s; the child ended %s, exit %s; the figure stands (units-spec 8c, decision (c))' % (k['failed'], k['ended'], k['exit']), flush=True)
        else: print('CARD RUN (for the record): ngl %d, card_mb %d, ram_mb %d, more_mb %d; the child ended %s, exit %s' % (k['card']['ngl'], k['card']['card_mb'], k['card']['ram_mb'], k['card']['more_mb'], k['ended'], k['exit']), flush=True)
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                try: p.kill(); p.wait(30)
                except Exception: pass
            for s in (p.stdin, p.stdout):
                try: s.close()
                except Exception: pass
        for _ in range(20):
            shutil.rmtree(tmp, ignore_errors=True)
            if not os.path.exists(tmp): break
            time.sleep(0.5)
        if os.path.exists(tmp): print('NOTE: the temporary folder could not be removed whole (UN-I13 (5)): %s' % mask(tmp), flush=True)
        try: os.remove(out + '.tmp')
        except OSError: pass


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
