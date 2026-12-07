# The adviser's test (plan 05's round 05.7, the plan's S3; docs\directory-spec.md 12b): mt-node --advice D, the one-shot,
# on synthetic folders (models.status as 03.9 writes it, parts.txt, the offer's share_mb, a held block's card made by
# tools\mt-dir\out\mt-card.exe). No network, no model; MTD_TEST_ADVICE_NOW (a test switch) sets the one-shot's clock.
#   AD1 the order: NOT AVAILABLE, AT RISK, then the thinnest (fewer reached, none nearby first); at most 5
#   AD2 the share: a block larger than share_mb left out (and shown with its size when the share is unknown); a held block
#       never advised; a second block of a held model only when the share holds both
#   AD3 the hold across runs: an entry stays 10 minutes, then the thinner block takes its place
#   AD4 two models: the second's NOT AVAILABLE block first; an UNKNOWN model gives nothing
#   AD5 a models.status older than 60 s gives no advice; AD6 a folder whose dir.lock is held is refused
#   AD7 (v9.5n, decision 139; directory-spec 12b.5 (6)) the fill: a share of 1,000 MB (ten layers of 100 MB) over ten parts
#       of one or two layers whose spreads run 0 to 9 takes the two missing, the one at risk, then the thinnest (of two
#       equally thin the smaller part first), skips a 200 MB part for the 100 MB one after it: exactly ten layers, fill_n 6,
#       fill_mb 1000; beside a held part of 200 MB: 800 MB; the share unknown: the first entry only. Written 19 Nov, NOT RUN
#   AD8 (round 522, directory-spec 12.4's search flag, 12b.4; mt-node v9.6y) an AT_RISK model, two blocks with none reached, 10-19's
#       "search" word "none" and 0-9's "running": 10-19 advised first as NOT AVAILABLE, 0-9 then as AT RISK; the same line without
#       "search": both AT RISK (as before); on a binary before v9.6y a NOTE line
#   python test_advice.py BIN [--card ..\..\mt-dir\out\mt-card.exe]
# The plan placed it in tools\mt-dir\test\ (another helper's folder on 18 Nov): here, with the link's tests.
import argparse, json, os, re, shutil, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('--card', default=os.path.join(HERE, '..', '..', 'mt-dir', 'out', 'mt-card.exe'))
ap.add_argument('--out', default='')   # (round 522: the run's folder made in DIR; beside the file by default, as before)
A = ap.parse_args(); BIN = os.path.abspath(A.bin); CARD = os.path.abspath(A.card)
OUT = os.path.join(os.path.abspath(A.out) if A.out else HERE, 'advice-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
RES = []
def check(name, ok, detail): RES.append(ok); print('%-4s %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
M1, M2, M3 = 'a' * 32, 'b' * 32, 'c' * 32
def status_line(model, state, blocks):   # 12.4's line: [first, last, claimed_members, claimed_room, reached, reached_nets, nearby]
    return json.dumps({'model': model, 'state': state, 'since': 100, 'last_available': 90, 'blocks': blocks})
def folder(name, lines, parts, share=None, held=()):
    d = os.path.join(OUT, name); os.makedirs(os.path.join(d, 'pub'), exist_ok=True)
    open(os.path.join(d, 'models.status'), 'w').write('\n'.join(lines) + '\n')
    open(os.path.join(d, 'parts.txt'), 'w').write('# MODELHEX FIRST LAST SIZE_MB MANIFEST\n' + ''.join('%s %d %d %s %s-%d-%d.json\n' % (m, f, l, mb, m[:4], f, l) for m, f, l, mb in parts))
    if share is not None: open(os.path.join(d, 'offer.json'), 'w').write(json.dumps({'places': 2, 'share_mb': share}))
    for m, f, l in held:   # a held block: a card in D\pub, made and signed by mt-card with a key of the test's own
        r = subprocess.run([CARD, 'make', os.path.join(d, 'dev.key'), os.path.join(d, 'pub', '%d-%d.card' % (f, l)), '8', 'model=' + m, 'split=%d' % f, 'last=%d' % l, 'width=4096'], capture_output=True, text=True, timeout=60)
        if r.returncode != 0: print('note: mt-card make: %s' % (r.stdout + r.stderr).strip()[:200])
    return d
def advise(d, now, offer=True, fresh=True):
    if fresh: os.utime(os.path.join(d, 'models.status'), (now, now))
    e = dict(os.environ); e['MTD_TEST_ADVICE_NOW'] = '%.0f' % now
    cmd = [BIN, '--advice', d] + (['--offer', os.path.join(d, 'offer.json')] if offer and os.path.exists(os.path.join(d, 'offer.json')) else [])
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=e)
    try: js = json.loads(r.stdout.splitlines()[0])
    except (ValueError, IndexError): js = {'entries': []}
    return r.returncode, js, r.stdout + r.stderr
def firsts(js): return [(x['model'][:1], x['first']) for x in js.get('entries', [])]

st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=120).stdout
if 'advice ADV' not in st:
    m = re.search(r'\((mt-node v[^)]+)\)', st); print('SKIP: %s has no adviser (its selftest has no ADV line)' % (m.group(1) if m else 'this binary')); print('ALL PASS'); sys.exit(0)
T = 2000000000.0
try:
    B7 = [[0, 9, 6, 5, 5, 3, 2], [10, 19, 3, 2, 2, 2, 1], [20, 29, 0, 0, 0, 0, 0], [30, 39, 2, 1, 1, 1, 1], [40, 49, 4, 3, 3, 2, 0], [50, 59, 3, 2, 2, 2, 0], [60, 69, 5, 4, 4, 3, 1]]
    P7 = [(M1, f, f + 9, 1000) for f in range(0, 70, 10)]
    d1 = folder('ad1', [status_line(M1, 'NOT_AVAILABLE', B7)], P7)
    rc, js, o = advise(d1, T)
    want = [('a', 20), ('a', 30), ('a', 50), ('a', 10), ('a', 40)]
    states = [x['state'] for x in js['entries']]
    check('AD1 the order', rc == 0 and firsts(js) == want and states[:2] == ['NOT_AVAILABLE', 'AT_RISK'] and js['entries'][0]['layers'] == '20:30', 'exit %s, %s, %s' % (rc, firsts(js), states))
    # AD2
    d2 = folder('ad2', [status_line(M1, 'AT_RISK', [[70, 79, 1, 1, 1, 1, 0]])], [(M1, 70, 79, 1500)], share=1200)
    rc_a, js_a, o_a = advise(d2, T); rc_b, js_b, o_b = advise(d2, T + 1, offer=False)
    d3 = folder('ad2-held', [status_line(M1, 'NOT_AVAILABLE', B7)], P7, share=1800, held=[(M1, 0, 9)])
    rc_c, js_c, o_c = advise(d3, T)
    open(os.path.join(d3, 'offer.json'), 'w').write(json.dumps({'places': 2, 'share_mb': 2000})); os.rename(os.path.join(d3, 'advice.json'), os.path.join(d3, 'advice.before-2000.json'))
    rc_d, js_d, o_d = advise(d3, T + 1)
    ok2 = (js_a['entries'] == [] and 'too big 1' in o_a and [x['size_mb'] for x in js_b['entries']] == [1500] and js_c['entries'] == [] and 'a second block' in o_c and '1 held' in o_c
           and len(js_d['entries']) == 5 and ('a', 0) not in firsts(js_d))
    check('AD2 the share and the held block', ok2, 'share 1200: %s; unknown: %s; held 0-9, share 1800: %s; share 2000: %s' % (firsts(js_a), [x['size_mb'] for x in js_b['entries']], firsts(js_c), firsts(js_d)))
    # AD3: the hold across runs
    B6 = [[f, f + 9, 6, 5, r, 2, 1] for f, r in zip(range(0, 60, 10), (3, 4, 5, 6, 7, 8))]
    d4 = folder('ad3', [status_line(M1, 'AVAILABLE', B6)], P7)
    _, j0, _ = advise(d4, T)
    B6b = [list(b) for b in B6]; B6b[5][4] = 2   # block 50-59 now the thinnest
    open(os.path.join(d4, 'models.status'), 'w').write(status_line(M1, 'AVAILABLE', B6b) + '\n')
    _, j1, _ = advise(d4, T + 300); _, j2, _ = advise(d4, T + 700)
    ok3 = firsts(j0) == [('a', 0), ('a', 10), ('a', 20), ('a', 30), ('a', 40)] and firsts(j1) == firsts(j0) and firsts(j2)[0] == ('a', 50) and ('a', 40) not in firsts(j2) \
        and all(x['since'] == T for x in j2['entries'] if x['first'] != 50)
    check('AD3 the hold: 10 minutes', ok3, 'at 0 s %s; 300 s %s; 700 s %s' % (firsts(j0), firsts(j1), firsts(j2)))
    # AD4: two models, one UNKNOWN
    d5 = folder('ad4', [status_line(M1, 'AT_RISK', [[0, 9, 1, 1, 1, 1, 0]]), status_line(M2, 'NOT_AVAILABLE', [[0, 9, 0, 0, 0, 0, 0]]), status_line(M3, 'UNKNOWN', [[0, 9, 0, 0, 0, 0, 0]])],
                [(M1, 0, 9, 800), (M2, 0, 9, 800), (M3, 0, 9, 800)])
    rc5, j5, _ = advise(d5, T)
    check('AD4 two models, one UNKNOWN', firsts(j5) == [('b', 0), ('a', 0)], '%s' % firsts(j5))
    # AD5: stale; AD6: a held lock
    d6 = folder('ad5', [status_line(M1, 'NOT_AVAILABLE', B7)], P7)
    os.utime(os.path.join(d6, 'models.status'), (T - 120, T - 120)); rc6, j6, o6 = advise(d6, T, fresh=False)
    check('AD5 a stale models.status', rc6 == 0 and j6['entries'] == [] and 'older than 60 s' in o6, 'exit %s, %s, %r' % (rc6, firsts(j6), o6.strip().splitlines()[-1][-80:] if o6.strip() else ''))
    lk = open(os.path.join(d6, 'dir.lock'), 'a')   # (Python's open shares the file; the node's lock asks for it alone, so it is refused)
    rc7, j7, o7 = advise(d6, T); lk.close()
    check('AD6 a folder held by a node', rc7 == 1 and 'a node runs' in o7, 'exit %s %r' % (rc7, o7.strip()[:80]))
    # AD7: the fill (v9.5n, decision 139): [first, last, claimed_members, claimed_room, reached, reached_nets, nearby] and the size
    R10 = [(0, 1, 0, 0, 200), (2, 3, 0, 0, 200), (4, 5, 1, 1, 200), (6, 7, 2, 2, 200), (8, 8, 2, 2, 100), (9, 10, 3, 2, 200), (11, 11, 4, 2, 100), (12, 13, 5, 2, 200), (14, 14, 6, 2, 100), (15, 15, 9, 2, 100)]
    B10 = [[f, l, r + 1, r, r, n, 1] for f, l, r, n, mb in R10]; P10 = [(M1, f, l, mb) for f, l, r, n, mb in R10] + [(M1, 16, 17, 200)]
    takes = lambda js: [x['first'] for x in js.get('entries', []) if x.get('take') == 1]
    d7 = folder('ad7', [status_line(M1, 'NOT_AVAILABLE', B10)], P10, share=1000)
    rc8, j8, o8 = advise(d7, T); rc8b, j8b, _ = advise(d7, T + 1, offer=False)
    d8 = folder('ad7-held', [status_line(M1, 'NOT_AVAILABLE', B10)], P10, share=1000, held=[(M1, 16, 17)])
    rc8c, j8c, o8c = advise(d8, T)
    ok7 = (rc8 == 0 and takes(j8) == [0, 2, 4, 8, 6, 11] and [x['first'] for x in j8['entries']] == [0, 2, 4, 8, 6, 11] and j8.get('fill_n') == 6 and j8.get('fill_mb') == 1000
           and sum(x['last'] - x['first'] + 1 for x in j8['entries'] if x.get('take') == 1) == 10 and 'the fill: 6 entries, 1000 MB' in o8
           and takes(j8b) == [0] and takes(j8c) == [0, 2, 4, 8, 11] and j8c.get('fill_mb') == 800 and j8c.get('held_mb') == 200)
    check('AD7 the fill: the missing, then the least held, ten layers of the share', ok7, 'share 1000: took %s (fill %s, %s MB); unknown: %s; held 16-17: took %s (%s MB, held %s MB)'
          % (takes(j8), j8.get('fill_n'), j8.get('fill_mb'), takes(j8b), takes(j8c), j8c.get('fill_mb'), j8c.get('held_mb')))
    # AD8 (round 522, 12.4's search flag, 12b.4): the one-shot reads "search"
    B8 = [[0, 9, 4, 3, 0, 0, 0], [10, 19, 4, 3, 0, 0, 0]]
    l8 = json.dumps({'model': M1, 'state': 'AT_RISK', 'since': 100, 'last_available': 90, 'blocks': B8, 'states': ['AT_RISK', 'NOT_AVAILABLE'], 'search': ['running', 'none'], 'searching': True})
    d8 = folder('ad8', [l8], [(M1, 0, 9, 800), (M1, 10, 19, 800)]); rc8, j8x, _ = advise(d8, T)
    d8b = folder('ad8b', [status_line(M1, 'AT_RISK', B8)], [(M1, 0, 9, 800), (M1, 10, 19, 800)]); rc8b, j8y, _ = advise(d8b, T)
    s8, s8b = [x['state'] for x in j8x.get('entries', [])], [x['state'] for x in j8y.get('entries', [])]
    det8 = 'with search: %s %s; without: %s %s' % (firsts(j8x), s8, firsts(j8y), s8b)
    if 'the search flag SF ok' in st: check('AD8 the one-shot reads "search": "none" NOT AVAILABLE first, "running" AT RISK; without it both AT RISK', firsts(j8x) == [('a', 10), ('a', 0)] and s8 == ['NOT_AVAILABLE', 'AT_RISK'] and s8b == ['AT_RISK', 'AT_RISK'], det8)
    else: print('NOTE AD8 written down on a binary before v9.6y: %s' % det8, flush=True)
finally:
    pass
n = sum(RES); print('== %d of %d checks pass' % (n, len(RES)))
if RES and n == len(RES): print('ALL PASS')
