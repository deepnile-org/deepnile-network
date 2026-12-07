# Plan 09.1's tests (docs\units-spec.md 8b): a made-up GGUF only (never a model), in a temporary folder outside the repository.
#   python tools\release\test_units.py        (UT3 uses tools\release\.venv's Python for dn_release.py)
# UT1 a 10-layer file cut at U = 4 from s0 = 1: units [1,5), [5,9), [9,10); each part's blk tensors byte for byte the
#     whole file's, the always-tensors in each, no other layer's
# UT2 check: the template holds; a changed byte, a missing file, an overlap each refused
# UT4 (19 Nov) s0 0 refused by cut (no unit written) and by check (the head keeps layer 0 at least: units-spec 8b)
# UT3 dn_release.py targets --units marks the three unit files (kind model-part, unit, lo, hi, unit_layers, model), a
#     program target untouched, and the file is signed (canonical JSON takes it); since round 570 of a template cut with
#     --tail default (then two units), and UT1's template (no tail) refused, nothing written
# UT5 (round 570, units-spec 8b's tail) --tail default / 7 / none and --last 9: the units end at the tail, "tail" and "layers"
#     recorded, check passes; --last 11, --tail 1, --tail 10, --tail x, --tail 9 --last 9: each refused, nothing written
# UT6 (round 570) check: "tail" 8 with "last" 9, "none" with "last" 9: faults; an old units.json without the fields: exit 0
# UT7 (round 573, units-spec 8c's ask_mb) --ask-mb 3072 recorded and named by check; 0, 4194305, x, -5, twice refused, nothing
#     written; check: the string "3072" a fault, no ask_mb "no ask_mb recorded" and exit 0
# UT8 (round 932, units-spec 8c's "How the release measures it"; UN-I13) check --measure: equal and above exit 0 (both named);
#     below, no ask_mb, another model a fault (exit 1); no model, damaged (not JSON, its sum wrong, a field missing, ask_mb not
#     the card's sum, the card at NGL 99), --measure twice, without a file, a missing file: exit 2 (since round 934 its measures
#     are v2, bound to today's profile's head-serve entry)
# UT9 (round 934, open item G.46; units-spec 8c's binding, UN-I13 (6)) check --measure [--profile]: faults (exit 1), each named:
#     another version (alone), MT_BLOCK_MTP changed, MT_BLOCK_CTX added, argv, args, the sources' patch, base_env's PATH and a
#     name it passes, a v1 measure (of the profile's version and of another), today's measure against a profile whose
#     MT_BLOCK_MTP changed; exit 0: a measure of another system, a profile changed outside the bound part; exit 2: a profile not
#     JSON, with two head-serve entries, not mt-block's, without the measure's system's base_env, an env value not a string, a
#     missing file; --profile twice, without a file, without --measure
# UT10 (round 935, open item G.47; units-spec 8c's "Its exam share", UN-I13 (7)) check --measure [--set]: faults (exit 1), both
#     values said: a measure at 0 against a set whose share is on, one on against a set without the file, another share, the
#     same share and spaces past 1,024 bytes; exit 0: equal shares, 0 against a set of spaces, of a letter, of the long file,
#     the default set; exit 2: a --set not there, a file as --set, a measure whose share holds a letter; --set twice, without
#     a folder, without --measure
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'src', 'llama.cpp', 'gguf-py'))
import numpy as np
from gguf import GGUFReader, GGUFWriter
PY = sys.executable; VENV = os.path.join(HERE, '.venv', 'Scripts', 'python.exe'); UNITS = os.path.join(HERE, 'dn_units.py'); REL = os.path.join(HERE, 'dn_release.py')
RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
T = tempfile.mkdtemp(prefix='dn-units-')
assert not os.path.abspath(T).lower().startswith(ROOT.lower())
def run(*a, py=PY, env=None):
    r = subprocess.run([py] + list(a), capture_output=True, text=True, env=env); return r.returncode, r.stdout + r.stderr
try:
    src = os.path.join(T, 'tiny.gguf'); w = GGUFWriter(src, 'llama'); w.add_uint32('llama.block_count', 10)
    rng = np.random.default_rng(7); tens = {'token_embd.weight': rng.random((4, 8), dtype=np.float32), 'output_norm.weight': rng.random(8, dtype=np.float32),
                                           'output.weight': rng.random((4, 8), dtype=np.float32)}
    for i in range(10): tens['blk.%d.attn_norm.weight' % i] = rng.random(8, dtype=np.float32); tens['blk.%d.ffn_up.weight' % i] = rng.random((8, 8), dtype=np.float32)
    for n, a in tens.items(): w.add_tensor(n, a)
    w.write_header_to_file(); w.write_kv_data_to_file(); w.write_tensors_to_file(); w.close()
    out = os.path.join(T, 'units'); rc, o = run(UNITS, 'cut', src, '4', '1', out)
    doc = json.load(open(os.path.join(out, 'units.json'))) if rc == 0 else {'units': []}
    spans = [(u['lo'], u['hi']) for u in doc['units']]; ok = rc == 0 and spans == [(1, 5), (5, 9), (9, 10)]
    whole = {t.name: bytes(t.data.tobytes()) for t in GGUFReader(src).tensors}
    for u in doc['units']:
        got = {t.name: bytes(t.data.tobytes()) for t in GGUFReader(os.path.join(out, u['file'])).tensors}
        want = {n for n in whole if n in ('token_embd.weight', 'output_norm.weight') or (n.startswith('blk.') and u['lo'] <= int(n.split('.')[1]) < u['hi'])}
        ok = ok and set(got) == want and all(got[n] == whole[n] for n in want)
    check('UT1 a 10-layer file cut at U 4 from s0 1: [1,5) [5,9) [9,10), each part byte for byte', ok, '(exit %d, spans %s)' % (rc, spans))
    rc0, o0 = run(UNITS, 'check', out)
    p1 = os.path.join(out, 'unit-1.gguf'); b = bytearray(open(p1, 'rb').read()); b[-1] ^= 1; open(p1, 'wb').write(bytes(b))
    rc1, o1 = run(UNITS, 'check', out); b[-1] ^= 1; open(p1, 'wb').write(bytes(b))
    os.rename(os.path.join(out, 'unit-2.gguf'), os.path.join(T, 'aside.gguf')); rc2, o2 = run(UNITS, 'check', out); os.rename(os.path.join(T, 'aside.gguf'), os.path.join(out, 'unit-2.gguf'))
    j = json.load(open(os.path.join(out, 'units.json'))); j['units'][1]['lo'] = 4; jp = os.path.join(T, 'overlap'); os.makedirs(jp)
    for u in j['units']: shutil.copyfile(os.path.join(out, u['file']), os.path.join(jp, u['file']))
    json.dump(j, open(os.path.join(jp, 'units.json'), 'w')); rc3, o3 = run(UNITS, 'check', jp)
    check('UT2 check: the template holds; a changed byte, a missing file, an overlap refused', rc0 == 0 and rc1 == 1 and rc2 == 1 and rc3 == 1 and 'overlap' in o3,
          '(exits %d %d %d %d)' % (rc0, rc1, rc2, rc3))
    rc5, o5 = run(UNITS, 'cut', src, '4', '0', os.path.join(T, 'from0'))   # UT4 (19 Nov): the head keeps layer 0 at least
    j0 = json.load(open(os.path.join(out, 'units.json'))); j0['s0'] = 0; jz = os.path.join(T, 'zero'); os.makedirs(jz)
    for u in j0['units']: shutil.copyfile(os.path.join(out, u['file']), os.path.join(jz, u['file']))
    json.dump(j0, open(os.path.join(jz, 'units.json'), 'w')); rc6, o6 = run(UNITS, 'check', jz)
    check('UT4 s0 0 refused by cut and by check (the head keeps layer 0)', rc5 == 2 and not os.path.exists(os.path.join(T, 'from0', 'unit-0.gguf')) and rc6 == 1 and 'layer 0' in o6,
          '(exits %d %d)' % (rc5, rc6))
    # UT5 (round 570): the tail (units-spec 8b)
    def cut_doc(tag, *opts):
        o = os.path.join(T, 'tail-' + tag); rc, out_ = run(UNITS, 'cut', src, '4', '1', o, *opts)
        j = json.load(open(os.path.join(o, 'units.json'))) if rc == 0 else {}
        return rc, out_, o, j
    sp = lambda j: [(u['lo'], u['hi']) for u in j.get('units', [])]
    a1 = cut_doc('default', '--tail', 'default'); a2 = cut_doc('seven', '--tail', '7'); a3 = cut_doc('none', '--tail', 'none'); a4 = cut_doc('last9', '--last', '9')
    chk = [run(UNITS, 'check', x[2])[0] for x in (a1, a2, a3, a4)]
    ok5 = (a1[0] == 0 and sp(a1[3]) == [(1, 5), (5, 9)] and a1[3].get('tail') == 9 and a1[3].get('layers') == 10 and a1[3].get('last') == 9 and 'the tail 9-9 on the asking device' in a1[1]
           and a2[0] == 0 and sp(a2[3]) == [(1, 5), (5, 7)] and a2[3].get('tail') == 7
           and a3[0] == 0 and sp(a3[3]) == [(1, 5), (5, 9), (9, 10)] and a3[3].get('tail') == 'none' and 'no tail' in a3[1]
           and a4[0] == 0 and a4[3].get('tail') == 9 and chk == [0, 0, 0, 0])
    bads = [cut_doc('b-last11', '--last', '11'), cut_doc('b-tail1', '--tail', '1'), cut_doc('b-tail10', '--tail', '10'), cut_doc('b-tailx', '--tail', 'x'),
            cut_doc('b-both', '--tail', '9', '--last', '9'), cut_doc('b-twice', '--tail', '9', '--tail', '9')]
    okb = all(b[0] == 2 and 'REFUSED' in b[1] and not os.path.exists(os.path.join(b[2], 'unit-0.gguf')) and not os.path.exists(os.path.join(b[2], 'units.json')) for b in bads)
    check('UT5 --tail default / 7 / none and --last 9 end the units at the tail and record it; six wrong forms refused, nothing written', ok5 and okb,
          '(exits %s, spans %s %s %s, tails %r %r %r %r, checks %s; refused %s)' % ([x[0] for x in (a1, a2, a3, a4)], sp(a1[3]), sp(a2[3]), sp(a3[3]),
          a1[3].get('tail'), a2[3].get('tail'), a3[3].get('tail'), a4[3].get('tail'), chk, [b[0] for b in bads]))
    # UT6 (round 570): check's tail rule
    def check_with(tag, base, **kw):
        jd = json.load(open(os.path.join(base, 'units.json'))); jd.update(kw)
        for k_ in [k_ for k_, v_ in kw.items() if v_ is None]: jd.pop(k_)
        p_ = os.path.join(T, 'chk-' + tag); os.makedirs(p_)
        for u in jd['units']: shutil.copyfile(os.path.join(base, u['file']), os.path.join(p_, u['file']))
        json.dump(jd, open(os.path.join(p_, 'units.json'), 'w')); return run(UNITS, 'check', p_)
    c1 = check_with('t8', a1[2], tail=8); c2 = check_with('none9', a1[2], tail='none'); c3 = check_with('old', a1[2], tail=None, layers=None)
    check('UT6 check: a tail that is not the units\' end, "none" short of the file, faults; an old units.json "no tail recorded", exit 0',
          c1[0] == 1 and 'UN-I9' in c1[1] and c2[0] == 1 and 'UN-I9' in c2[1] and c3[0] == 0 and 'no tail recorded' in c3[1], '(exits %d %d %d)' % (c1[0], c2[0], c3[0]))
    # UT7 (round 573): ask_mb (units-spec 8c)
    m1 = cut_doc('ask', '--tail', 'default', '--ask-mb', '3072'); m1c = run(UNITS, 'check', m1[2])
    mbad = [cut_doc('ask-' + n_, '--tail', 'default', *o_) for n_, o_ in (('0', ['--ask-mb', '0']), ('big', ['--ask-mb', '4194305']), ('x', ['--ask-mb', 'x']),
                                                                         ('neg', ['--ask-mb', '-5']), ('twice', ['--ask-mb', '1', '--ask-mb', '1']))]
    okm = (m1[0] == 0 and m1[3].get('ask_mb') == 3072 and 'to ask: 3072 MB' in m1[1] and m1c[0] == 0 and 'to ask: 3072 MB' in m1c[1]
           and all(b[0] == 2 and 'REFUSED' in b[1] and not os.path.exists(os.path.join(b[2], 'unit-0.gguf')) and not os.path.exists(os.path.join(b[2], 'units.json')) for b in mbad))
    m2 = check_with('ask-str', m1[2], ask_mb='3072'); m3 = run(UNITS, 'check', a1[2])
    check('UT7 --ask-mb 3072 recorded and named; five wrong forms refused, nothing written; a string a fault; none: "no ask_mb recorded", exit 0',
          okm and m2[0] == 1 and 'ask_mb' in m2[1] and m3[0] == 0 and 'no ask_mb recorded' in m3[1],
          '(cut %d, ask_mb %r, check %d; refused %s; the string %d, none %d)' % (m1[0], m1[3].get('ask_mb'), m1c[0], [b[0] for b in mbad], m2[0], m3[0]))
    # UT8 (round 932): check --measure (units-spec 8c, "How the release measures it"; UN-I13)
    sys.path.insert(0, HERE); import measure_ask as MA
    PRO = MA.load_profile(MA.PROFILE)[0]; PVER = MA.head_entry(PRO)['version']; PB = MA.entry_bound(PRO, MA.system_name())   # round 934: today's profile
    SH0 = MA.share_value(HERE)[0]   # round 935: the default release set's (tools\release) exam share, which UT8's and UT9's measures ran with
    def mfile(tag, ask, more=0, model=None, edit=None, post=None, raw=None, v=2, ver=None, bound=None):
        ver = ver or PVER
        g = {'form': MA.FORM, 'v': v, 'made': '2026-12-03T00:00:00Z',
             'exe': {'name': 'mt-block.exe', 'bytes': 1, 'sha256': 'ab' * 32, 'version': ver, 'version_string': ver + ' (a test)'},
             'profile': {'name': 'profile.json', 'sha256': 'cd' * 32, 'version': ver, 'ctx': 2048, 'ctx_from': 'a test'},
             'head': {'name': 'head.gguf', 'bytes': 1, 'sha256': 'ef' * 32}, 'layout': None, 'split': 1, 'tail': 9, 'model': model if model is not None else m1[3]['model'],
             'exam_share': {'value': SH0, 'from': 'a test'}, 'switch': 'MT_BLOCK_TEST_FREE_MB=1',
             'cpu': {'card': {'ngl': 0, 'card_mb': 0, 'ram_mb': ask - more, 'more_mb': more}}, 'card': {'failed': 'not run in a test'}, 'ask_mb': ask}
        if v == 2:   # round 934: its entry, today's profile's bound part unless one is given, at its version
            b_ = json.loads(json.dumps(bound if bound is not None else PB)); b_['version'] = ver; g['entry'] = {'sum': MA.entry_sum(b_), 'bound': b_}
        if edit: edit(g)
        g = MA.seal(g)
        if post: post(g)
        p_ = os.path.join(T, 'measure-%s.json' % tag)
        with open(p_, 'wb') as f_: f_.write(raw if raw is not None else json.dumps(g).encode('utf-8'))
        return p_
    e1 = run(UNITS, 'check', m1[2], '--measure', mfile('eq', 3072)); e2 = run(UNITS, 'check', m1[2], '--measure', mfile('lower', 3000, more=200))
    e3 = run(UNITS, 'check', m1[2], '--measure', mfile('higher', 3100)); e4 = run(UNITS, 'check', a1[2], '--measure', mfile('none', 3000))
    e5 = run(UNITS, 'check', m1[2], '--measure', mfile('other', 3000, model='0' * 64))
    def setc(k, v): return lambda g: g['cpu']['card'].__setitem__(k, v)
    dmg = [run(UNITS, 'check', m1[2], '--measure', p_) for p_ in (mfile('nomodel', 3000, model=''), mfile('nj', 3000, raw=b'not json'),
           mfile('sum', 3000, post=lambda g: (g.__setitem__('ask_mb', 1000), setc('ram_mb', 1000)(g))), mfile('miss', 3000, edit=lambda g: g.pop('switch')),
           mfile('notsum', 3000, edit=lambda g: g.__setitem__('ask_mb', 2000)), mfile('ngl99', 3000, edit=setc('ngl', 99)))]
    us = [run(UNITS, 'check', m1[2], '--measure', mfile('tw', 3000), '--measure', mfile('tw2', 3000)), run(UNITS, 'check', m1[2], '--measure'),
          run(UNITS, 'check', m1[2], '--measure', os.path.join(T, 'no-such-measure.json'))]
    ok8 = (e1[0] == 0 and "at least the measure's 3072 MB" in e1[1] and 'MEASURE: measure-eq.json: 3072 MB' in e1[1] and e2[0] == 0 and "at least the measure's 3000 MB" in e2[1]
           and 'more_mb 200' in e2[1] and e3[0] == 1 and "below the measure's 3100 MB" in e3[1] and 'UN-I13' in e3[1] and e4[0] == 1 and 'no ask_mb recorded, a measure of 3000 MB' in e4[1]
           and e5[0] == 1 and 'is of model 0000000000000000' in e5[1] and all(x_[0] == 2 and 'REFUSED' in x_[1] and 'nothing compared' in x_[1] for x_ in dmg)
           and all(x_[0] == 2 and 'REFUSED' in x_[1] for x_ in us))
    check('UT8 check --measure: equal and above pass (both named); below, no ask_mb, another model are faults; no model, damaged five ways, twice, no file, a missing file: exit 2',
          ok8, '(equal %d, above %d, below %d, none %d, other %d; damaged %s; usage %s)' % (e1[0], e2[0], e3[0], e4[0], e5[0], [x_[0] for x_ in dmg], [x_[0] for x_ in us]))
    # UT9 (round 934, open item G.46): the measure the profile's head-serve entry's (units-spec 8c's binding, UN-I13 (6))
    M9 = m1[2]; oth = PVER.rsplit('.', 1)[0] + '.' + str(int(PVER.rsplit('.', 1)[1]) - 1); J = json.dumps
    def bnd(f): b_ = json.loads(json.dumps(PB)); f(b_); return b_
    def pfile(tag, f=None, raw=None):
        p_ = os.path.join(T, 'profile-%s.json' % tag)
        if raw is not None: open(p_, 'wb').write(raw); return p_
        g = json.loads(json.dumps(PRO)); f(g)
        with open(p_, 'w', encoding='utf-8') as f_: f_.write(json.dumps(g, indent=1))
        return p_
    def hs_of(g): return [c for c in g['children'] if c['role'] == 'head-serve'][0]
    def unbound(g):   # every note and every field the binding leaves out, changed; its lists and its env reordered
        g['notes'] = list(g.get('notes', [])) + ['a test note']; g['made'] = '2099-12-31'; g['release'] = '9.9.9'; g['guard_margin_mb'] = 1; g['base_env']['note'] = 'a test'
        g['form_version'] = 9; g['spec'] = 'a test'; g['not_children'] = []
        for c in g['children']:
            if c['role'] != 'head-serve': c['version'] = 'mt-block v0.1'; c['notes'] = ['a test']
        e = hs_of(g); e['notes'] = ['a test']; e['name'] = 'a test'; e['program'] = 'a test'; e['state'] = 'a test'; e['kind'] = 'a test'; e['check'] = 'a test'; e['out'] = 'a test'
        e['start_s'] = 61; e['stop'] = {'signal': 'break', 'wait_s': 11, 'ops': ['close']}; e['exits'] = {'0': 'end'}; e['binary'] = {'windows': 'x.exe', 'linux': 'x', 'macos': 'x'}
        e['sources'] = list(reversed(e['sources'])); bs = g['base_env'][MA.system_name()]; bs['pass'] = list(reversed(bs['pass']))
        e['env'] = dict(reversed([(n, {'value': v['value'] if isinstance(v, dict) else v, 'note': 'a test'}) for n, v in e['env'].items()]))
    osys = 'linux' if MA.system_name() != 'linux' else 'macos'
    def c9(tag, *more, **kw): return run(UNITS, 'check', M9, '--measure', mfile(tag, 3000, **kw), *more)
    pmtp = PB['env'].get('MT_BLOCK_MTP')
    faults9 = [('another version', c9('ver', ver=oth), ["it was made with %s; the profile's head-serve names %s" % (oth, PVER)], ['settings other']),
               ('MT_BLOCK_MTP', c9('mtp', bound=bnd(lambda b_: b_['env'].__setitem__('MT_BLOCK_MTP', '2'))), ['env MT_BLOCK_MTP: "2" measured, %s in the profile' % (J(pmtp) if pmtp is not None else 'absent')], ['made with']),
               ('MT_BLOCK_CTX added', c9('ctx', bound=bnd(lambda b_: b_['env'].__setitem__('MT_BLOCK_CTX', '4096'))), ['env MT_BLOCK_CTX: "4096" measured, absent in the profile'], []),
               ('argv', c9('argv', bound=bnd(lambda b_: b_.__setitem__('argv', b_['argv'] + ['--x']))), ['argv: %s measured, %s in the profile' % (J(PB['argv'] + ['--x']), J(PB['argv']))], []),
               ('args', c9('args', bound=bnd(lambda b_: b_.__setitem__('args', ['--x']))), ['args: ["--x"] measured, %s in the profile' % J(PB['args'])], []),
               ('the sources\' patch', c9('src', bound=bnd(lambda b_: b_.__setitem__('sources', sorted([s_ for s_ in b_['sources'] if not s_.endswith('.patch')] + ['tools/release/llama/llama-test.patch'])))),
                ['sources: tools/release/llama/llama-test.patch measured'], []),
               ('base_env PATH', c9('path', bound=bnd(lambda b_: b_['base_env']['set'].__setitem__('PATH', '{bin}'))), ['base_env set PATH: "{bin}" measured'], []),
               ('base_env pass', c9('pass', bound=bnd(lambda b_: b_['base_env'].__setitem__('pass', sorted(b_['base_env']['pass'] + ['ZZ_TEST'])))), ['base_env pass: ZZ_TEST measured only, none in the profile only'], []),
               ('v1', c9('v1', v=1), ['it is of form v1 (round 932)'], ['made with']),
               ('v1 of another version', c9('v1o', v=1, ver=oth), ['it is of form v1 (round 932)', 'it was made with %s' % oth], []),
               ('a profile whose MT_BLOCK_MTP changed', c9('eq9', '--profile', pfile('mtp2', lambda g: hs_of(g)['env'].__setitem__('MT_BLOCK_MTP', {'value': '2'}))),
                ['env MT_BLOCK_MTP: %s measured, "2" in the profile' % (J(pmtp) if pmtp is not None else 'absent')], [])]
    ok9f = [n_ for n_, r_, want_, nots_ in faults9 if not (r_[0] == 1 and 'UN-I13 (6)' in r_[1] and all(w_ in r_[1] for w_ in want_) and not any(x_ in r_[1] for x_ in nots_))]
    pass9 = [('another system\'s measure', c9('osys', bound=MA.entry_bound(PRO, osys))), ('a profile changed outside the bound part', c9('unb', '--profile', pfile('unbound', unbound)))]
    ok9p = [n_ for n_, r_ in pass9 if not (r_[0] == 0 and "made with this profile's head-serve (%s, entry " % PVER in r_[1] and 'BAD' not in r_[1])]
    def two_hs(g): g['children'].append(json.loads(json.dumps(hs_of(g))))
    def no_osys(g): g['base_env'].pop(osys)
    ref9 = [('not JSON', c9('r1', '--profile', pfile('nj', raw=b'{"form": '))), ('two head-serve entries', c9('r2', '--profile', pfile('two', two_hs))),
            ('not mt-block\'s', c9('r3', '--profile', pfile('notmb', lambda g: hs_of(g).__setitem__('version', 'x v1')))),
            ('no base_env for the measure\'s system', c9('r4', '--profile', pfile('nosys', no_osys), bound=MA.entry_bound(PRO, osys))),
            ('an env value not a string', c9('r5', '--profile', pfile('noval', lambda g: hs_of(g)['env'].__setitem__('MT_BLOCK_TEST_X', {'note': 'no value'})))),
            ('a missing file', c9('r6', '--profile', os.path.join(T, 'no-such-profile.json')))]
    ok9r = [n_ for n_, r_ in ref9 if not (r_[0] == 2 and 'REFUSED: the profile' in r_[1] and 'nothing compared' in r_[1])]
    us9 = [('--profile twice', c9('u1', '--profile', MA.PROFILE, '--profile', MA.PROFILE)), ('--profile without a file', c9('u2', '--profile')),
           ('--profile without --measure', run(UNITS, 'check', M9, '--profile', MA.PROFILE))]
    ok9u = [n_ for n_, r_ in us9 if not (r_[0] == 2 and 'REFUSED' in r_[1])]
    check('UT9 check --measure binds to the profile\'s head-serve entry: %d faults each named, %d passing, %d profiles refused, %d wrong forms refused' % (len(faults9), len(pass9), len(ref9), len(us9)),
          not (ok9f or ok9p or ok9r or ok9u), '(wrong: %s)' % (', '.join(ok9f + ok9p + ok9r + ok9u) or 'none'))
    # UT10 (round 935, open item G.47): the measure's exam share the release set's (units-spec 8c's "Its exam share", UN-I13 (7))
    ON = '150:50:50:5000:1000'
    def sdir(tag, raw=None):   # a release set: a folder, its exam-share.txt these bytes (None: no file)
        d_ = os.path.join(T, 'set-' + tag); os.makedirs(d_)
        if raw is not None: open(os.path.join(d_, 'exam-share.txt'), 'wb').write(raw)
        return d_
    sNo, sOn, sWs, sBig, sLet, sOth = (sdir('none'), sdir('on', (ON + '\r\n').encode()), sdir('ws', b' \t\r\n'), sdir('big', ON.encode() + b' ' * 1100),
                                       sdir('letter', b'150:50:x'), sdir('other', b'150:50:50:5000:1001'))
    def es(v): return lambda g: g.__setitem__('exam_share', {'value': v, 'from': 'a test'})
    def c10(tag, share, sd, *more): return run(UNITS, 'check', M9, '--measure', mfile(tag, 3000, edit=es(share)), *((('--set', sd) if sd else ()) + more))
    faults10 = [('0 against a set whose share is on', c10('f1', '0', sOn), 'it ran with exam share "0" (a test); the release set gives "%s" ({bin}/exam-share.txt)' % ON),
                ('on against a set without the file', c10('f2', ON, sNo), 'it ran with exam share "%s" (a test); the release set gives "0" (no {bin}/exam-share.txt: 0)' % ON),
                ('another share', c10('f3', ON, sOth), 'the release set gives "150:50:50:5000:1001" ({bin}/exam-share.txt)'),
                ('the long file', c10('f4', ON, sBig), 'the release set gives "0" ({bin}/exam-share.txt larger than 1,024 bytes: 0)')]
    ok10f = [n_ for n_, r_, w_ in faults10 if not (r_[0] == 1 and r_[1].count('BAD: ') == 1 and w_ in r_[1] and 'UN-I13 (7)' in r_[1])]
    pass10 = [('equal shares', c10('p1', ON, sOn), ON), ('0, a set of spaces', c10('p2', '0', sWs), '0'), ('0, a set with a letter', c10('p3', '0', sLet), '0'),
              ('0, the long file', c10('p4', '0', sBig), '0'), ('the default set', c10('p5', SH0, None), SH0)]
    ok10p = [n_ for n_, r_, v_ in pass10 if not (r_[0] == 0 and 'BAD' not in r_[1] and 'at the release set\'s exam share "%s"' % v_ in r_[1])]
    ref10 = [('a --set not there', c10('r1', '0', os.path.join(T, 'no-such-set')), 'REFUSED: the release set (--set): no-such-set is not a folder'),
             ('a file as --set', c10('r2', '0', os.path.join(sOn, 'exam-share.txt')), 'REFUSED: the release set (--set): exam-share.txt is not a folder'),
             ('a measure whose share holds a letter', c10('r3', '150:5x', sOn), "its exam_share value '150:5x' is not")]
    ok10r = [n_ for n_, r_, w_ in ref10 if not (r_[0] == 2 and w_ in r_[1] and 'nothing compared' in r_[1] and 'BAD' not in r_[1])]
    us10 = [('--set twice', c10('u1', '0', sOn, '--set', sOn)), ('--set without a folder', run(UNITS, 'check', M9, '--measure', mfile('u2', 3000), '--set')),
            ('--set without --measure', run(UNITS, 'check', M9, '--set', sOn))]
    ok10u = [n_ for n_, r_ in us10 if not (r_[0] == 2 and 'REFUSED' in r_[1])]
    check('UT10 check --measure --set: the measure\'s exam share the release set\'s (round 935): %d faults with both values, %d passing, %d refused, %d wrong forms refused' % (len(faults10), len(pass10), len(ref10), len(us10)),
          not (ok10f or ok10p or ok10r or ok10u), '(wrong: %s)' % (', '.join(ok10f + ok10p + ok10r + ok10u) or 'none'))
    if not os.path.exists(VENV): check('UT3 targets --units', False, '(no tools\\release\\.venv)')
    else:
        env = dict(os.environ); env['DN_RELEASE_PASS'] = 'a test passphrase, never a real one'; K = os.path.join(T, 'keys')
        prog = os.path.join(T, 'mt-node-test.exe'); open(prog, 'wb').write(b'MZ a test payload')
        tdoc, tout = a1[3], a1[2]   # round 570: the release's form, cut with --tail default (two units)
        files = ','.join(['mt-node-test.exe=' + prog] + ['parts/%s=%s' % (u['file'], os.path.join(tout, u['file'])) for u in tdoc['units']])
        tj = os.path.join(T, 'targets.json')
        rc4, o4 = run(REL, 'targets', '--files', files, '--version', '9.9.0', '--pv', '1', '--stage', '1.0', '--out', tj, '--units', os.path.join(tout, 'units.json'), py=VENV, env=env)
        rck, ok_ = run(REL, 'keygen', '--out', K, '--name', 'targets', py=VENV, env=env)
        rcs, os_ = run(REL, 'sign', '--file', tj, '--key', os.path.join(K, 'targets.key'), py=VENV, env=env)
        cu = {p: v['custom'] for p, v in json.load(open(tj))['signed']['targets'].items()} if rc4 == 0 else {}
        ok = rc4 == 0 and rcs == 0 and cu.get('mt-node-test.exe', {}).get('kind') == 'program' and 'unit' not in cu.get('mt-node-test.exe', {}) and len(tdoc['units']) == 2
        for u in tdoc['units']:
            c = cu.get('parts/' + u['file'], {})
            ok = ok and c.get('kind') == 'model-part' and c.get('unit') == u['k'] and c.get('lo') == u['lo'] and c.get('hi') == u['hi'] and c.get('unit_layers') == 4 and c.get('model') == tdoc['model']
        files0 = ','.join(['parts/%s=%s' % (u['file'], os.path.join(out, u['file'])) for u in doc['units']]); tj0 = os.path.join(T, 'targets-notail.json')
        rc7, o7 = run(REL, 'targets', '--files', files0, '--version', '9.9.0', '--pv', '1', '--stage', '1.0', '--out', tj0, '--units', os.path.join(out, 'units.json'), py=VENV, env=env)
        ok = ok and rc7 == 2 and 'records no tail' in o7 and not os.path.exists(tj0)
        check('UT3 targets --units marks the unit files of a template with a tail, a program target untouched, signed; one without a tail refused', ok,
              '(targets exit %d, sign exit %d, no tail: exit %d)' % (rc4, rcs, rc7))
finally:
    shutil.rmtree(T, ignore_errors=True)   # (this test's own temporary folder, outside the source tree)
k = sum(RES); print('== %d of %d checks pass' % (k, len(RES)))
if RES and k == len(RES): print('ALL PASS')
sys.exit(0 if RES and k == len(RES) else 1)
