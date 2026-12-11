# Round 932's tests (docs\units-spec.md 8c, "How the release measures it"; open item G.45; UN-I13): tools\release\measure_ask.py
# with stand-in heads: small Python scripts that hold the profile's version string, started by the step's own start with only
# the command changed (python <stand-in> head-serve <log>). No model, no mt-block, nothing on the card; every file in a
# temporary folder outside the repository, removed at the end.
#   python tools\release\test_measure_ask.py
# MA1 the figure and the file; MA2 the child's environment and open; MA3 no card within the limit; MA4 the child ending before
# its card; MA5 a card with a field missing, a string, a fraction; MA6 refused before any start; MA7 the contexts named, no dry
# line; MA8 a first card at NGL 99, a card_mb not 0; MA9 the open refused; MA10 a child that ignores its close and the break;
# MA11 the second run failing; MA12 the reader's refusals; MA13 a child that ends at its close after its card.
# Round 934 (open item G.46; units-spec 8c's binding): MA1 and MA12 amended (the file's v2 and its entry; a v1 file read; a v2's
# entry damaged refused); MA14 the step's binding (a profile whose notes and unbound fields changed gives the same entry sum;
# one whose MT_BLOCK_MTP is 2 another; an env entry without a string value refused before any start).
# Round 935 (open item G.47; units-spec 8c's exam share): MA12 amended (an exam_share not {value, from}, one whose value holds
# a letter: refused); MA15 the step's share by the engine's rule (no file, a share and spaces past 1,024 bytes, the same to
# exactly 1,024, spaces and a line end around it, a letter, a folder of that name: each value in the file and given to the child).
import io, contextlib, glob, json, os, re, shutil, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, HERE)
import measure_ask as MA
PROF = json.load(open(os.path.join(HERE, 'profile.json'), encoding='utf-8'))
ENTRY = [c for c in PROF['children'] if c['role'] == 'head-serve'][0]; VER = ENTRY['version']
BOUND = MA.entry_bound(PROF, MA.system_name())   # round 934: the profile's bound part on this system
RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
T = tempfile.mkdtemp(prefix='dn-ma-test-')
assert not os.path.abspath(T).lower().startswith(ROOT.lower())
os.environ['DN_MA_CANARY'] = 'the test\'s own variable: never in a child'

STANDIN = r'''# %(ver)s (a stand-in head for test_measure_ask.py, mode %(mode)s)
import json, os, signal, sys, time
MODE, REC = %(mode)r, %(rec)r
rec = {'argv': sys.argv[1:], 'env': dict(os.environ), 'cwd': os.getcwd(), 'stdin': []}
def save():
    with open(os.path.join(REC, 'run-%%d.json' %% os.getpid()), 'w') as f: json.dump(rec, f)
def out(o): sys.stdout.write((o if isinstance(o, str) else json.dumps(o)) + '\n'); sys.stdout.flush()
def err(t): sys.stderr.write(t + '\n'); sys.stderr.flush()
save()
line = sys.stdin.readline(); rec['stdin'].append(line); save()
cpu = os.environ.get('MT_BLOCK_HEAD_NGL') == '0'
DRY = "HEAD room: its contexts 2900 MB by llama.cpp's dry run (3 contexts, 290 ms); a decoy's parked copy 214 MB; their output buffers 494 MB of it by llama.cpp's rule at 512 rows (block-layer-spec 7, rounds 911 and 911b)"
card = {'ev': 'card', 'ngl': 0 if cpu else 99, 'card_mb': 0 if cpu else 2743, 'ram_mb': 5800 if cpu else 1950, 'more_mb': 0}
def wait_close():
    for l in sys.stdin:
        rec['stdin'].append(l); save()
        if '"close"' in l: break
    save(); sys.exit(0)
def refuse_and_end():
    if os.environ.get('MT_BLOCK_TEST_FREE_MB'): err('HEAD cannot start: not enough memory: %%.1f GB needed, 0.0 free (block-layer-spec 7, HR-I1)' %% ((card['ram_mb'] + 3072) / 1024))
    out({'ev': 'end', 'turn': 0, 'reason': 'failed', 'words': 0, 'ms': 0, 'positions': {'used': 0, 'limit': 2048}, 'code': 'start'}); sys.exit(1)
if MODE == 'ok' or (MODE == 'cardfail' and cpu):
    err(DRY); out(card); refuse_and_end()
if MODE == 'cardfail': err('a stand-in crash before its card'); sys.exit(3)
if MODE == 'share': card['more_mb'] = 1203; err(DRY); out(card); refuse_and_end()
if MODE == 'silent': wait_close()
if MODE == 'garbage': out('hello: not an event'); out('{"no ev": 1'); wait_close()
if MODE == 'exit3': err('a stand-in crash at its open'); sys.exit(3)
if MODE == 'endfirst': err('HEAD: MT_BLOCK_LAYOUT: not this file (a stand-in refusal)'); out({'ev': 'end', 'turn': 0, 'reason': 'failed', 'words': 0, 'ms': 0, 'positions': {'used': 0, 'limit': 2048}, 'code': 'start'}); sys.exit(1)
if MODE in ('nomore', 'strram', 'fracram'):
    if MODE == 'nomore': del card['more_mb']
    if MODE == 'strram': card['ram_mb'] = '5800'
    if MODE == 'fracram': card['ram_mb'] = 5800.5
    err(DRY); out(card); refuse_and_end()
if MODE == 'named': err("HEAD room: its contexts named at 1024 MB: llama.cpp's dry run failed (a stand-in) (block-layer-spec 7, round 911)"); out(card); refuse_and_end()
if MODE == 'nodry': out(card); refuse_and_end()
if MODE == 'ngl99': card.update(ngl=99, card_mb=2743); err(DRY); out(card); refuse_and_end()
if MODE == 'cardmb': card.update(card_mb=5); err(DRY); out(card); refuse_and_end()
if MODE == 'refused': out({'ev': 'refused', 'op': 'open', 'code': 'bad_field', 'field': 'model'}); wait_close()
if MODE == 'goon': err(DRY); out(card); wait_close()
if MODE == 'stubborn':
    if hasattr(signal, 'SIGBREAK'): signal.signal(signal.SIGBREAK, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN); err(DRY); out(card)
    while True: time.sleep(1)
'''
N = [0]
def standin(mode, ver=None, share=None):   # (its folder = {bin}, the script, its record folder)
    N[0] += 1; b = os.path.join(T, 'bin-%d-%s' % (N[0], mode)); r = os.path.join(T, 'rec-%d' % N[0]); os.makedirs(b); os.makedirs(r)
    s = os.path.join(b, 'mt-block-standin.py')
    with open(s, 'w', encoding='utf-8') as f: f.write(STANDIN % {'ver': (ver or VER) + ' (', 'mode': mode, 'rec': r})
    if share == '<a folder>': os.makedirs(os.path.join(b, 'exam-share.txt'))   # round 935 (MA15): a folder of that name
    elif share is not None:   # round 935: bytes as they are, text as ASCII; no line end changed
        with open(os.path.join(b, 'exam-share.txt'), 'wb') as f: f.write(share if isinstance(share, bytes) else share.encode('ascii'))
    return b, s, r
HEAD = os.path.join(T, 'head.gguf'); LAYOUT = os.path.join(T, 'head.layout'); MODEL = os.path.join(T, 'whole.gguf')
open(HEAD, 'wb').write(b'GGUF a stand-in head file'); open(LAYOUT, 'w').write('0 0 2048 00\nlayout 00\n'); open(MODEL, 'wb').write(b'GGUF a stand-in whole model')
PY_START = lambda exe, log: [sys.executable, exe, 'head-serve', log]
def run(mode, extra=(), out=None, ver=None, share=None, card_s='3', stop_s='2', layout=True, logs=None, start=PY_START):
    b, s, r = standin(mode, ver, share)
    out = out or os.path.join(T, 'm-%d.json' % N[0])
    argv = ['--exe', s, '--head', HEAD, '--split', '25', '--tail', '39', '--model', MODEL, '--out', out, '--card-s', card_s, '--stop-s', stop_s] + (['--layout', LAYOUT] if layout else []) + (['--logs', logs] if logs else []) + list(extra)
    before = set(glob.glob(os.path.join(tempfile.gettempdir(), 'dn-ask-*')))
    buf = io.StringIO(); t0 = time.time()
    with contextlib.redirect_stdout(buf): rc = MA.main(argv, start=start)
    recs = []
    for p in sorted(glob.glob(os.path.join(r, 'run-*.json')), key=os.path.getmtime):
        try: recs.append(json.load(open(p)))
        except ValueError: pass
    left = set(glob.glob(os.path.join(tempfile.gettempdir(), 'dn-ask-*'))) - before
    return {'rc': rc, 'out': buf.getvalue(), 'file': out, 'exists': os.path.exists(out), 'recs': recs, 'bin': b, 'left': left, 's': time.time() - t0, 'folder': os.listdir(os.path.dirname(out))}
def doc_of(x): return json.load(open(x['file'], encoding='utf-8')) if x['exists'] else {}
def gone(x): return all(not os.path.exists(os.path.dirname(os.path.dirname(rr['env'].get('MT_BLOCK_KEY_FILE', '')))) for rr in x['recs'] if rr['env'].get('MT_BLOCK_KEY_FILE')) and not x['left']

try:
    # MA1: the figure and the file
    od = os.path.join(T, 'out1'); os.makedirs(od); x = run('ok', out=os.path.join(od, 'measure.json'), share='0\n')
    d = doc_of(x); rd, why = MA.read_measure(x['file']) if x['exists'] else (None, 'no file')
    ok = (x['rc'] == 0 and rd is not None and d['ask_mb'] == 5800 and d['cpu']['card'] == {'ngl': 0, 'card_mb': 0, 'ram_mb': 5800, 'more_mb': 0}
          and d['card']['card'] == {'ngl': 99, 'card_mb': 2743, 'ram_mb': 1950, 'more_mb': 0} and d['cpu']['ended'] == 'by itself' and d['cpu']['exit'] == 1
          and d['cpu']['end']['code'] == 'start' and d['cpu']['dry'].startswith('HEAD room: its contexts 2900 MB') and d['cpu']['refusal'].startswith('HEAD cannot start')
          and d['exe']['version'] == VER and d['exe']['sha256'] == MA.sha256_file(os.path.join(x['bin'], 'mt-block-standin.py')) and d['model'] == MA.sha256_file(MODEL)
          and d['head']['sha256'] == MA.sha256_file(HEAD) and d['layout']['name'] == 'head.layout' and d['split'] == 25 and d['tail'] == 39
          and d['profile']['ctx'] == 2048 and d['exam_share'] == {'value': '0', 'from': '{bin}/exam-share.txt'} and d['switch'] == 'MT_BLOCK_TEST_FREE_MB=1'
          and 'ASK: 5800 MB to ask' in x['out'] and '--ask-mb 5800' in x['out'] and 'CARD RUN (for the record): ngl 99, card_mb 2743, ram_mb 1950' in x['out']
          and x['folder'] == ['measure.json'] and len(x['recs']) == 2 and gone(x) and T not in json.dumps(d) and os.path.expanduser('~') not in json.dumps(d)
          and d['v'] == 2 and d['entry'] == {'sum': MA.entry_sum(BOUND), 'bound': BOUND} and d['entry']['bound']['env'] == {n: e['value'] for n, e in ENTRY['env'].items()}
          and d['entry']['bound']['version'] == VER == d['exe']['version'] and 'head-serve entry %s..' % MA.entry_sum(BOUND)[:16] in x['out'])   # round 934
    check('MA1 the figure and the file: ask_mb the NGL-0 card\'s sum, the file sealed, the card run beside it, nothing else written, the temporary folder gone; v2, its entry the profile\'s bound part (round 934)', ok,
          '(exit %d, ask_mb %s, reader %s, folder %s, children %d, left %s)' % (x['rc'], d.get('ask_mb'), why or 'ok', x['folder'], len(x['recs']), sorted(x['left'])))
    # MA2: the child's environment and open (RP-I1)
    x = run('ok', share='7:1:10:20:2000\n'); d = doc_of(x)
    base = ENTRY_ENV = PROF['base_env'][MA.system_name()]   # P157m: the step's own choice (macOS has its own entry; this read linux's there)
    want_names = lambda cpu: set(n.upper() for n in base['pass'] if n in os.environ) | set(n.upper() for n in base['set']) | {'MT_BLOCK_TEST_FREE_MB'} | set(
        n.upper() for n, e in ENTRY['env'].items() if not (e['value'] in ('{cpu_only}', '{head_ngl}') and not cpu))
    oks, why2 = [], []   # P157m: each child's failed parts named (the Mac's run failed MA2 with only [False, False])
    for i, rr in enumerate(x['recs']):
        e = {k.upper(): v for k, v in rr['env'].items()}; cpu = i == 0
        tokf = e.get('MT_BLOCK_NODE_CTL_TOKEN', ''); tok = open(tokf).read() if os.path.exists(tokf) else None
        op = json.loads(rr['stdin'][0]) if rr['stdin'] else {}
        wn = want_names(cpu)
        # P157m's third reading: macOS's own runtime adds __CF_USER_TEXT_ENCODING inside every process that lacks it (the
        # step does not pass it; the Mac's run showed it as the one extra name), so it is not counted there
        own_os = {'__CF_USER_TEXT_ENCODING'} if sys.platform == 'darwin' else set()
        parts2 = [('the names', set(e) - own_os == wn), ('no canary', 'DN_MA_CANARY' not in e), ('no placeholder', all('{' not in v for v in e.values())),
                  ('no MT_BLOCK_CTX', 'MT_BLOCK_CTX' not in e), ('the switch', e.get('MT_BLOCK_TEST_FREE_MB') == '1'),
                  ('NGL and CPU_ONLY', (e.get('MT_BLOCK_HEAD_NGL'), e.get('MT_BLOCK_CPU_ONLY')) == (('0', '1') if cpu else (None, None))),
                  # P157m: only Windows' base_env puts {bin} first in PATH (its DLLs); Linux's and the Mac's PATH is their
                  # base_env's as written (the libraries found by RUNPATH and @rpath)
                  ('PATH as base_env\'s', e.get('PATH', '').split(os.pathsep)[0] == x['bin'] if os.name == 'nt' else e.get('PATH') == base['set']['PATH']), ('MTP auto', e.get('MT_BLOCK_MTP') == 'auto'),
                  ('the exam share', e.get('MT_BLOCK_EXAM_SHARE') == '7:1:10:20:2000'), ('the beacon', e.get('MT_BLOCK_BEACON') == x['bin'] + '/beacon.json'),
                  ('argv', rr['argv'][0] == 'head-serve' and os.path.basename(rr['argv'][1]).startswith('head-serve-%d-' % (i + 1))),
                  ('the open', op == {'op': 'open', 'model': HEAD, 'split': 25, 'layout': LAYOUT, 'cuts': None, 'tail': 39, 'reach': 'mine', 'tier': None,
                                      'members': op.get('members'), 'choose': False, 'resume': None, 'system': None, 'modelhex': None, 'record': None}),
                  ('one member', len(op.get('members') or []) == 1 and op['members'][0].startswith('127.0.0.1:')),
                  ('the control', e.get('MT_BLOCK_NODE_CTL', '').startswith('127.0.0.1:'))]
        bad = [n_ for n_, v_ in parts2 if not v_]
        oks.append(not bad)
        if bad:   # names only, never a value
            why2.append('child %d: %s%s' % (i + 1, ', '.join(bad), (' (more: %s; missing: %s)' % (sorted(set(e) - wn), sorted(wn - set(e)))) if 'the names' in bad else ''))
    check('MA2 the child\'s environment exactly the profile\'s (base_env\'s, the entry\'s filled, the switch; a variable of the test\'s own absent; no placeholder left; NGL 0 then left out), its open the engine\'s',
          x['rc'] == 0 and len(oks) == 2 and all(oks) and d['exam_share'] == {'value': '7:1:10:20:2000', 'from': '{bin}/exam-share.txt'} and gone(x), '(exit %d, the two children %s%s)' % (x['rc'], oks, '; ' + '; '.join(why2) if why2 else ''))
    # MA3: no card within the limit
    a = run('silent'); b2 = run('garbage')
    check('MA3 no card within the limit (silent; lines that are not events): exit 1, stopped by its close, nothing written',
          all(y['rc'] == 1 and not y['exists'] and 'no card event within 3 s' in y['out'] and gone(y) and len(y['recs']) == 1 for y in (a, b2)), '(exits %d %d)' % (a['rc'], b2['rc']))
    # MA4: the child ending before its card
    a = run('exit3'); b2 = run('endfirst')
    check('MA4 the child ending before its card (an exit; an end first): exit 1, its last error line said, nothing written',
          a['rc'] == 1 and 'ended before its card event' in a['out'] and 'a stand-in crash at its open' in a['out'] and b2['rc'] == 1 and 'end failed start' in b2['out']
          and 'MT_BLOCK_LAYOUT: not this file' in b2['out'] and not a['exists'] and not b2['exists'] and gone(a) and gone(b2), '(exits %d %d)' % (a['rc'], b2['rc']))
    # MA5: a card with a field missing, a string, a fraction
    ys = [run(m) for m in ('nomore', 'strram', 'fracram')]
    check('MA5 a card with more_mb missing, ram_mb a string, ram_mb a fraction: exit 1 each, nothing written',
          [y['rc'] for y in ys] == [1, 1, 1] and 'has no more_mb' in ys[0]['out'] and "'5800'" in ys[1]['out'] and '5800.5' in ys[2]['out'] and not any(y['exists'] for y in ys) and all(gone(y) for y in ys),
          '(exits %s)' % [y['rc'] for y in ys])
    # MA6: refused before any start
    oth = VER.rsplit('.', 1)[0] + '.' + str(int(VER.rsplit('.', 1)[1]) + 1)
    pre = os.path.join(T, 'there.json'); open(pre, 'w').write('{}')
    ys = [run('ok', ver='python-like binary'), run('ok', ver=oth), run('ok', out=pre)]
    b, s, r = standin('ok'); o4 = os.path.join(T, 'm-nohead.json'); buf = io.StringIO()
    with contextlib.redirect_stdout(buf): rc4 = MA.main(['--exe', s, '--head', HEAD + '.missing', '--split', '25', '--tail', '39', '--model', MODEL, '--out', o4], start=PY_START)
    with contextlib.redirect_stdout(io.StringIO()): rc5 = MA.main(['--exe', s, '--head', HEAD, '--split', '25', '--tail', '20', '--model', MODEL, '--out', o4], start=PY_START)
    ok = ([y['rc'] for y in ys] == [2, 2, 2] and all('REFUSED' in y['out'] and not y['recs'] for y in ys) and "not the profile's mt-block" in ys[0]['out'] and "not the profile's mt-block" in ys[1]['out']
          and 'exists already' in ys[2]['out'] and open(pre).read() == '{}' and not ys[0]['exists'] and not ys[1]['exists'] and rc4 == 2 and 'no such file' in buf.getvalue() and rc5 == 2
          and not os.path.exists(o4) and not glob.glob(os.path.join(r, 'run-*.json')))
    check('MA6 refused before any start (no version string, %s, the measure file there, a head file missing, a tail below the split): exit 2, no child, nothing written' % oth, ok,
          '(exits %s, %d, %d)' % ([y['rc'] for y in ys], rc4, rc5))
    # MA7: the contexts named, no dry line
    a = run('named'); b2 = run('nodry')
    check('MA7 the contexts named rather than reckoned; no dry line: exit 1 each, nothing written',
          a['rc'] == 1 and 'named, not reckoned' in a['out'] and b2['rc'] == 1 and 'no dry line' in b2['out'] and not a['exists'] and not b2['exists'], '(exits %d %d)' % (a['rc'], b2['rc']))
    # MA8: a first card not at NGL 0
    a = run('ngl99'); b2 = run('cardmb')
    check('MA8 a first card at NGL 99; one with card_mb 5: exit 1 each, nothing written',
          a['rc'] == 1 and 'ngl 99' in a['out'] and b2['rc'] == 1 and 'card_mb 5' in b2['out'] and not a['exists'] and not b2['exists'] and len(a['recs']) == 1, '(exits %d %d)' % (a['rc'], b2['rc']))
    # MA9: the open refused
    a = run('refused')
    check('MA9 the open refused: exit 1, the child closed, nothing written', a['rc'] == 1 and 'the open was refused (bad_field model)' in a['out'] and 'by its close' in a['out'] and not a['exists'] and gone(a), '(exit %d)' % a['rc'])
    # MA10: a child that ignores its close and the break
    a = run('stubborn', stop_s='1'); d = doc_of(a)
    check('MA10 a child that ignores its close and the break: killed; the figure stands, the file says so',
          a['rc'] == 0 and d.get('ask_mb') == 5800 and d['cpu']['ended'] == 'killed' and d['card']['ended'] == 'killed' and gone(a), '(exit %d, ended %s, %.1f s)' % (a['rc'], d.get('cpu', {}).get('ended'), a['s']))
    # MA11: the second run failing
    a = run('cardfail'); d = doc_of(a)
    check('MA11 the second run failing: exit 0, the figure from the first, card {failed: ...}, said',
          a['rc'] == 0 and d.get('ask_mb') == 5800 and 'failed' in d.get('card', {}) and 'ended before its card event' in d['card']['failed'] and 'the figure stands' in a['out'] and MA.read_measure(a['file'])[0] is not None,
          '(exit %d, card %s)' % (a['rc'], d.get('card')))
    # MA12: the reader
    good = json.load(open(os.path.join(od, 'measure.json'), encoding='utf-8'))
    def variant(tag, f=None, raw=None, reseal=False):
        p = os.path.join(T, 'v-%s.json' % tag)
        if raw is not None: open(p, 'wb').write(raw); return p
        g = json.loads(json.dumps(good)); f(g)
        if reseal: g = MA.seal(g)
        open(p, 'w', encoding='utf-8').write(json.dumps(g)); return p
    def setk(g, path, v):
        for k in path[:-1]: g = g[k]
        g[path[-1]] = v
    vs = [('not JSON', variant('nj', raw=b'{"form": ')), ('not an object', variant('arr', raw=b'[1, 2]')),
          ('another form', variant('form', lambda g: setk(g, ['form'], 'other'), reseal=True)), ('another version', variant('v3', lambda g: setk(g, ['v'], 3), reseal=True)),
          ('its sum wrong', variant('edit', lambda g: (setk(g, ['ask_mb'], 4000), setk(g, ['cpu', 'card', 'ram_mb'], 4000)))),
          ('a field missing', variant('miss', lambda g: g.pop('exam_share'), reseal=True)),
          ('ask_mb not the card\'s sum', variant('sum2', lambda g: setk(g, ['ask_mb'], 5000), reseal=True)),
          ('the card at NGL 99', variant('ngl', lambda g: setk(g, ['cpu', 'card', 'ngl'], 99), reseal=True)),
          ('ask_mb 0', variant('zero', lambda g: (setk(g, ['ask_mb'], 0), setk(g, ['cpu', 'card', 'ram_mb'], 0)), reseal=True)),
          ('a key twice', variant('dup', raw=open(os.path.join(od, 'measure.json'), 'rb').read().replace(b'{', b'{"form": "x", ', 1))),
          ('over 1 MB', variant('big', raw=b' ' * (MA.MEASURE_MAX + 1) + b'{}')),
          ('no model', variant('nomodel', lambda g: setk(g, ['model'], None), reseal=True))]
    resum = lambda g: setk(g, ['entry', 'sum'], MA.entry_sum(g['entry']['bound']))   # round 934: a v2's entry damaged, the rest resealed
    vs += [('a v2 without its entry', variant('noentry', lambda g: g.pop('entry'), reseal=True)), ('a v1 with an entry', variant('v1entry', lambda g: setk(g, ['v'], 1), reseal=True)),
           ('its entry\'s sum not its bound part\'s', variant('esum', lambda g: setk(g, ['entry', 'bound', 'env', 'MT_BLOCK_MTP'], '2'), reseal=True)),
           ('its entry\'s version not the exe\'s', variant('ever', lambda g: (setk(g, ['entry', 'bound', 'version'], 'mt-block v0.1'), resum(g)), reseal=True)),
           ('its entry with a field unknown', variant('ekey', lambda g: (setk(g, ['entry', 'bound', 'extra'], 1), resum(g)), reseal=True)),
           ('its entry\'s system unknown', variant('esys', lambda g: (setk(g, ['entry', 'bound', 'system'], 'plan9'), resum(g)), reseal=True)),
           ('an env value not a string', variant('etype', lambda g: (setk(g, ['entry', 'bound', 'env', 'MT_BLOCK_MTP'], 2), resum(g)), reseal=True))]
    vs += [('an exam_share not {value, from}', variant('esh', lambda g: setk(g, ['exam_share'], '0'), reseal=True)),   # round 935
           ('an exam_share value with a letter', variant('eshl', lambda g: setk(g, ['exam_share', 'value'], '150:5x'), reseal=True))]
    got = [(n_, MA.read_measure(p_)) for n_, p_ in vs]
    v1r = MA.read_measure(variant('v1', lambda g: (g.pop('entry'), setk(g, ['v'], 1)), reseal=True))
    check('MA12 the reader: the good file read, a v1 file read (round 934); refused: %s' % ', '.join(n_ for n_, _ in vs),
          MA.read_measure(os.path.join(od, 'measure.json'))[0] is not None and v1r[0] is not None and v1r[0]['v'] == 1 and all(g_[0] is None and g_[1] for _, g_ in got),
          '(v1: %s; %s)' % (v1r[1] or 'READ', '; '.join('%s: %s' % (n_, (g_[1] or 'READ')[:60]) for n_, g_ in got)))
    # MA13: a child that ends at its close after its card; and the logs (masked)
    lg = os.path.join(T, 'logs13'); a = run('goon', logs=lg); d = doc_of(a)
    files = sorted(os.listdir(lg)) if os.path.isdir(lg) else []
    alltext = ''.join(open(os.path.join(lg, f_), encoding='utf-8').read() for f_ in files)
    tokens_seen = any(len(l_) == 64 and all(c in '0123456789abcdef' for c in l_) for l_ in alltext.split())
    # P157m: each part named, so a failure says which (P157's Mac run failed it with nothing to read); a home or temporary
    # folder found is shown by 50 characters around it, the folder itself as <HOME> or <TMP> (no user name printed)
    # P157m's second reading (the Mac's run named the parts): the logs write the beacon's path, under the test's folder;
    # on Windows that folder lies under the home (masked: <user> there, no temporary folder), on the Mac and Linux under
    # /tmp, which holds no user's name: there those two parts do not apply, and the mask itself is checked directly
    home_, tmp_ = os.path.expanduser('~'), tempfile.gettempdir()
    in_home = os.path.realpath(T).lower().startswith(os.path.realpath(home_).lower().rstrip(os.sep) + os.sep)
    probe_ = os.path.join(home_, 'x', 'y.txt')
    parts13 = [('exit 0', a['rc'] == 0), ('ask_mb 5800', d.get('ask_mb') == 5800), ('by its close', d.get('cpu', {}).get('ended') == 'by its close'),
               ('its exit 0', d.get('cpu', {}).get('exit') == 0), ('12 log files', len(files) == 12),
               ('no home', home_.lower() not in alltext.lower()),
               ('no temporary folder', not in_home or tmp_.lower() not in alltext.lower()),
               ('<user> there', not in_home or '<user>' in alltext),
               ('the mask', MA.masker()(probe_) == '<user>' + probe_[len(home_):]), ('no token', not tokens_seen),
               ('USERNAME passed by name', 'USERNAME (passed' in alltext or 'USERNAME' not in os.environ)]
    def around13(needle):
        i_ = alltext.lower().find(needle.lower())
        if i_ < 0: return ''
        w_ = alltext[max(0, i_ - 50):i_ + len(needle) + 50]
        for f_, t_ in ((home_, '<HOME>'), (tmp_, '<TMP>')):
            w_ = re.sub(re.escape(f_), t_, w_, flags=re.I)
        return ' near "%s"' % w_.replace('\n', ' | ')
    miss13 = [n_ for n_, v_ in parts13 if not v_]
    check('MA13 a child that ends at its close after its card: the figure, "by its close"; its logs masked, no token, no passed value',
          not miss13, '(exit %d, ended %s, %d log files; failed: %s%s%s)' % (a['rc'], d.get('cpu', {}).get('ended'), len(files), ', '.join(miss13) or 'none',
                                                                            around13(home_) if 'no home' in miss13 else '', around13(tmp_) if 'no temporary folder' in miss13 else ''))
    # MA14 (round 934, units-spec 8c's binding): the step's entry from the profile it is given
    def prof_copy(tag, f):
        g = json.loads(json.dumps(PROF)); f(g); p = os.path.join(T, 'prof-%s.json' % tag)
        with open(p, 'w', encoding='utf-8') as f_: f_.write(json.dumps(g, indent=1))
        return p
    def hs_of(g): return [c for c in g['children'] if c['role'] == 'head-serve'][0]
    def unbound(g):   # every note and every field the binding leaves out, changed; its lists and its env reordered
        g['notes'] = list(g.get('notes', [])) + ['a test note']; g['made'] = '2099-12-31'; g['release'] = '9.9.9'; g['guard_margin_mb'] = 1; g['base_env']['note'] = 'a test'
        for c in g['children']:
            if c['role'] != 'head-serve': c['version'] = 'mt-block v0.1'; c['notes'] = ['a test']
        e = hs_of(g); e['notes'] = ['a test']; e['name'] = 'a test'; e['state'] = 'a test'; e['kind'] = 'a test'; e['check'] = 'a test'; e['out'] = 'a test'
        e['start_s'] = 61; e['stop'] = {'signal': 'break', 'wait_s': 11, 'ops': ['close']}; e['exits'] = {'0': 'end'}; e['binary'] = {'windows': 'x.exe', 'linux': 'x', 'macos': 'x'}
        e['sources'] = list(reversed(e['sources'])); bs = g['base_env'][MA.system_name()]; bs['pass'] = list(reversed(bs['pass']))
        e['env'] = dict(reversed([(n, {'value': v['value'] if isinstance(v, dict) else v, 'note': 'a test'}) for n, v in e['env'].items()]))
    def mtp2(g): hs_of(g)['env']['MT_BLOCK_MTP'] = {'value': '2'}
    def noval(g): hs_of(g)['env']['MT_BLOCK_TEST_X'] = {'note': 'a variable without a value'}
    a = run('ok', extra=['--profile', prof_copy('unbound', unbound)]); da = doc_of(a)
    b2 = run('ok', extra=['--profile', prof_copy('mtp2', mtp2)]); db = doc_of(b2)
    c3 = run('ok', extra=['--profile', prof_copy('noval', noval)])
    want = MA.entry_sum(BOUND); sa, sb = da.get('entry', {}).get('sum'), db.get('entry', {}).get('sum')
    ok = (a['rc'] == 0 and sa == want and da['profile']['sha256'] != MA.sha256_file(os.path.join(HERE, 'profile.json'))
          and b2['rc'] == 0 and sb not in (None, want) and db['entry']['bound']['env']['MT_BLOCK_MTP'] == '2' and len(b2['recs']) == 2
          and all({k.upper(): v for k, v in rr['env'].items()}.get('MT_BLOCK_MTP') == '2' for rr in b2['recs'])
          and c3['rc'] == 2 and 'REFUSED' in c3['out'] and 'MT_BLOCK_TEST_X has no string value' in c3['out'] and not c3['recs'] and not c3['exists'])
    check('MA14 the binding (round 934): a profile whose notes and unbound fields changed gives the same entry sum; MT_BLOCK_MTP 2 another, and the child runs with it; an env entry without a value refused before any start',
          ok, '(exits %d %d %d; sums %s.. %s.. against %s..)' % (a['rc'], b2['rc'], c3['rc'], str(sa)[:16], str(sb)[:16], want[:16]))
    # MA15 (round 935, units-spec 8c's "Its exam share"): the step's share by the engine's rule, said in the file and given to the child
    ON = '150:50:50:5000:1000'; NF = '{bin}/exam-share.txt'
    cases = [('no file', None, '0', 'no {bin}/exam-share.txt: 0'), ('a share and spaces past 1,024 bytes', ON.encode() + b' ' * 1100, '0', '{bin}/exam-share.txt larger than 1,024 bytes: 0'),
             ('the same to exactly 1,024 bytes', ON.encode().ljust(1024), ON, NF), ('spaces and a line end around a share', b' \t' + ON.encode() + b'\r\n', ON, NF),
             ('a letter', b'150:50:x\n', '0', "{bin}/exam-share.txt fails the engine's rule: 0"), ('a folder of that name', '<a folder>', '0', '{bin}/exam-share.txt unreadable: 0')]
    ys = [(n_, run('ok', share=sh_), v_, f_) for n_, sh_, v_, f_ in cases]
    wrong15 = [n_ for n_, y_, v_, f_ in ys if not (y_['rc'] == 0 and doc_of(y_).get('exam_share') == {'value': v_, 'from': f_} and MA.read_measure(y_['file'])[0] is not None
               and len(y_['recs']) == 2 and all({k_.upper(): w_ for k_, w_ in rr['env'].items()}.get('MT_BLOCK_EXAM_SHARE') == v_ for rr in y_['recs'])
               and ('exam share %s;' % v_) in y_['out'] and gone(y_))]
    check('MA15 the step\'s exam share by the engine\'s rule (round 935): %s' % '; '.join('%s: %s' % (n_, v_) for n_, _, v_, _ in ys), not wrong15,
          '(wrong: %s)' % (', '.join(wrong15) or 'none'))
finally:
    shutil.rmtree(T, ignore_errors=True)   # (this test's own temporary folder, outside the source tree)
k = sum(RES); print('== %d of %d checks pass' % (k, len(RES)))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
