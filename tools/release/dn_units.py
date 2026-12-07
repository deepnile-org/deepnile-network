# Plan 09's round 09.1 (docs\units-spec.md 8b; decisions 139-140): a model's template of units, the release's side.
#   python tools\release\dn_units.py cut <model.gguf> <U> <s0> <outdir> [--last L | --tail default|none|<a>]   unit-<k>.gguf a unit, units.json
#     (round 570, units-spec 8b's "The release's template and its tail"; decision 230): --tail default ends the units at the
#     model's last ordinary layer, which the asking device computes (the release's form); units.json records "tail" and "layers"
#     [--ask-mb N] (round 573, units-spec 8c's ask_mb): the MB a head needs to ask the model, measured by the release, recorded
#   python tools\release\dn_units.py check <outdir>                                    the files against units.json
#     [--measure <file>] (round 932, units-spec 8c's "How the release measures it"; UN-I13): the units.json's ask_mb at least the
#     figure tools\release\measure_ask.py measured (its measure file, read by its one reader); below it, absent, or of another
#     model: a fault; the measure file unreadable or damaged: refused, exit 2
#     [--profile <file>] (round 934, open item G.46; units-spec 8c's "Its binding", UN-I13 (6)): the measure made with the
#     profile's head-serve version and settings (its entry's bound part; the profile by default tools\release\profile.json):
#     another version, other settings or a v1 measure: a fault, each said; the profile unreadable or not comparable: refused
#     [--set <dir>] (round 935, open item G.47; units-spec 8c's "Its exam share", UN-I13 (7)): the measure made at the release
#     set's exam share (<dir>\exam-share.txt by the engine's rule; the set by default tools\release, as check_profile.py's
#     --outside --set): another share a fault, both said; a --set that is not a folder: refused
# A unit k is the layers [s0 + kU, min(s0 + (k+1)U, L)); each unit's file is gguf_part.py's member part (every key, the
# unit's blk tensors, token_embd and output_norm). Uses llama.cpp's own gguf-py (src\llama.cpp\gguf-py): nothing downloaded.
import hashlib, json, os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
GGUF_PART = os.path.join(ROOT, 'tools', 'mt-block', 'gguf_part.py')
sys.path.insert(0, os.path.join(ROOT, 'src', 'llama.cpp', 'gguf-py'))

def sha256_of(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()

def last_layer(path):   # L = the model's last ordinary layer + 1 (block_count less the MTP layers, as gguf_part.py's LAST)
    from gguf import GGUFReader
    r = GGUFReader(path); arch = r.fields['general.architecture'].contents()
    bc = r.fields.get(arch + '.block_count'); nn = r.fields.get(arch + '.nextn_predict_layers')
    if bc is None: return None, arch
    return int(bc.contents()) - (int(nn.contents()) if nn is not None else 0), arch

def plan_units(U, s0, L):
    out, k, lo = [], 0, s0
    while lo < L:
        hi = min(lo + U, L); out.append((k, lo, hi)); k += 1; lo = hi
    return out

def tail_of(Lf, s0, last, tail):   # round 570 (units-spec 8b): -> (L, a or None, why); why '' when it holds
    if last is not None and tail is not None: return None, None, '--tail and --last both given (one says where the units end)'
    if tail is not None:
        if tail == 'default': a = Lf - 1   # decision 230: the asking device computes the model's last ordinary layer
        elif tail == 'none': return Lf, None, ''
        elif re.fullmatch(r'[0-9]+', tail): a = int(tail)
        else: return None, None, '--tail %r is not default, none or a layer' % tail
        if not s0 < a < Lf: return None, None, 'the tail %d is not inside (s0 %d, the file\'s %d layers): the head keeps 0-%d, the units need a layer, the tail a layer' % (a, s0, Lf, s0 - 1)
        return a, a, ''
    if last is not None:
        if last > Lf: return None, None, '--last %d is past the file\'s last ordinary layer + 1 (%d)' % (last, Lf)
        return last, (last if last < Lf else None), ''
    return Lf, None, ''

ASK_MB_MAX = 4194304   # round 573 (units-spec 8c): 4 TiB in MB

def cut(model, U, s0, outdir, last=None, tail=None, ask_mb=None):
    if ask_mb is not None and not 1 <= ask_mb <= ASK_MB_MAX: print('REFUSED: --ask-mb %d is not 1 to %d (units-spec 8c; nothing written)' % (ask_mb, ASK_MB_MAX)); return 2
    Lf, arch = last_layer(model)
    if Lf is None: print('REFUSED: %s has no block_count' % model); return 2
    L, a, why = tail_of(Lf, s0, last, tail)
    if why: print('REFUSED: %s (units-spec 8b; nothing written)' % why); return 2
    if U < 1 or s0 < 1 or s0 >= L: print('REFUSED: U %d, s0 %d against L %d (s0 at least 1: the head keeps layer 0)' % (U, s0, L)); return 2   # (19 Nov: was s0 < 0; units-spec 8b)
    os.makedirs(outdir, exist_ok=True)
    units = plan_units(U, s0, L)
    for k, lo, hi in units:
        if os.path.exists(os.path.join(outdir, 'unit-%d.gguf' % k)): print('REFUSED: %s exists (a new folder each time)' % os.path.join(outdir, 'unit-%d.gguf' % k)); return 2
    rows = []
    for k, lo, hi in units:
        f = 'unit-%d.gguf' % k; p = os.path.join(outdir, f)
        r = subprocess.run([sys.executable, GGUF_PART, model, str(lo), str(hi), p], capture_output=True, text=True)
        if r.returncode != 0 or not os.path.exists(p): print('FAILED: unit %d: %s' % (k, (r.stdout + r.stderr).strip()[-200:])); return 1
        rows.append({'k': k, 'lo': lo, 'hi': hi, 'file': f, 'bytes': os.path.getsize(p), 'sha256': sha256_of(p)})
        print('UNIT %d: layers %d-%d, %d bytes' % (k, lo, hi - 1, rows[-1]['bytes']))
    doc = {'v': 1, 'model': sha256_of(model), 'arch': arch, 'unit_layers': U, 's0': s0, 'last': L, 'K': len(rows), 'units': rows,
           'tail': a if a is not None else 'none', 'layers': Lf}   # round 570: the tail recorded (units-spec 8b)
    if ask_mb is not None: doc['ask_mb'] = ask_mb   # round 573 (units-spec 8c): only when given, never made up (UN-I11)
    tmp = os.path.join(outdir, 'units.json.tmp'); json.dump(doc, open(tmp, 'w'), indent=1); os.replace(tmp, os.path.join(outdir, 'units.json'))
    said = ('the tail %d-%d on the asking device' % (a, Lf - 1)) if a is not None else 'no tail (the members compute the model\'s last layer)'
    said += ('; to ask: %d MB' % ask_mb) if ask_mb is not None else '; no ask_mb (the head\'s memory to ask not given)'
    print('CUT: %d units of %d layers from %d to %d -> %s; %s' % (len(rows), U, s0, L - 1, os.path.join(outdir, 'units.json'), said)); return 0

def check(outdir, measure=None, profile=None, set_dir=None):
    try: doc = json.load(open(os.path.join(outdir, 'units.json')))
    except (OSError, ValueError) as x: print('REFUSED: no readable units.json (%s)' % x); return 2
    md = None
    if measure is not None:   # round 932 (units-spec 8c, "How the release measures it"; UN-I13): measure_ask.py's one reader
        sys.path.insert(0, HERE); import measure_ask as MA
        md, why = MA.read_measure(measure)
        if md is None: print('REFUSED: the measure file %s: %s (units-spec 8c; nothing compared)' % (os.path.basename(measure), why)); return 2
        pf = profile or MA.PROFILE   # round 934 (units-spec 8c's binding, UN-I13 (6)): the measure against the profile's head-serve entry
        try: faults = MA.binding_faults(md, MA.load_profile(pf)[0])
        except MA.Refused as x: print('REFUSED: the profile %s: %s (units-spec 8c; nothing compared)' % (os.path.basename(pf), x)); return 2
        try: sfaults, ssaid = MA.share_faults(md, set_dir or HERE)   # round 935 (units-spec 8c's exam share, UN-I13 (7)): the release set's, by default tools\release
        except MA.Refused as x: print('REFUSED: the release set (--set): %s, so its exam-share.txt cannot be read (units-spec 8c; nothing compared)' % x); return 2
    bad = []; at = doc['s0']
    if not isinstance(at, int) or at < 1: bad.append('s0 %r: the head keeps layer 0 at least (units-spec 8b)' % at)
    for u in sorted(doc['units'], key=lambda u: u['k']):
        if u['lo'] != at: bad.append('unit %d starts at %d, not %d (a gap or an overlap)' % (u['k'], u['lo'], at))
        at = u['hi']; p = os.path.join(outdir, u['file'])
        if not os.path.isfile(p): bad.append('unit %d: %s missing' % (u['k'], u['file'])); continue
        if os.path.getsize(p) != u['bytes'] or sha256_of(p) != u['sha256']: bad.append('unit %d: %s is not the template\'s bytes' % (u['k'], u['file']))
    if at != doc['last']: bad.append('the units end at %d, not %d' % (at, doc['last']))
    num = lambda x: isinstance(x, int) and not isinstance(x, bool)   # round 570 (units-spec 8b): the tail's rule
    if 'tail' not in doc: said = 'no tail recorded (cut before round 570)'; print('NOTE: ' + said)
    else:
        tl, lay, last = doc.get('tail'), doc.get('layers'), doc['last']
        if not num(lay) or lay < last: bad.append('"layers" %r is not the file\'s layer count (an integer at least the last %r)' % (lay, last)); said = 'a damaged tail'
        elif tl == 'none':
            said = 'no tail'
            if last != lay: bad.append('the tail is "none" but the units end at %d, not at the file\'s %d layers (UN-I9)' % (last, lay))
        elif num(tl):
            said = 'the tail %d-%d' % (tl, lay - 1)
            if tl != last or not tl < lay: bad.append('the tail %d is not where the units end (%d) inside the file\'s %d layers (UN-I9)' % (tl, last, lay))
        else: bad.append('the tail %r is neither a layer nor "none"' % (tl,)); said = 'a damaged tail'
    if 'ask_mb' in doc:   # round 573 (units-spec 8c)
        am = doc['ask_mb']
        if num(am) and 1 <= am <= ASK_MB_MAX: said += '; to ask: %d MB' % am
        else: bad.append('"ask_mb" %r is not an integer from 1 to %d (units-spec 8c)' % (am, ASK_MB_MAX))
    else: print('NOTE: no ask_mb recorded (a reader treats the model as askable)')
    if md is not None:   # round 932 (UN-I13 (3)): at least the measure's, of the same model
        mm, mc, mn = md['ask_mb'], md['cpu']['card'], os.path.basename(measure)
        en = md.get('entry')   # round 934: v2's binding; a v1 measure has none
        print('MEASURE: %s: %d MB (ram_mb %d + more_mb %d at NGL 0; %s, %s..; head %s, %s..; %s)' % (mn, mm, mc['ram_mb'], mc['more_mb'], md['exe']['version'], md['exe']['sha256'][:16], md['head']['name'], md['head']['sha256'][:16],
              'head-serve entry %s.. on %s' % (en['sum'][:16], en['bound']['system']) if en else 'form v1: no head-serve entry'))
        for f_ in faults: bad.append('the measure %s: %s: measure again with the release\'s binary and profile (units-spec 8c, UN-I13 (6))' % (mn, f_))
        for f_ in sfaults: bad.append('the measure %s: %s: measure again with the binary in the release set (units-spec 8c, UN-I13 (7))' % (mn, f_))   # round 935
        if md['model'] != doc.get('model'): bad.append('the measure %s is of model %s.., this units.json\'s is %s.. (units-spec 8c, UN-I13)' % (mn, md['model'][:16], str(doc.get('model'))[:16]))
        elif 'ask_mb' not in doc: bad.append('no ask_mb recorded, a measure of %d MB given: cut with --ask-mb %d or more (units-spec 8c, UN-I13)' % (mm, mm))
        elif num(doc['ask_mb']) and 1 <= doc['ask_mb'] <= ASK_MB_MAX:
            if doc['ask_mb'] < mm: bad.append('ask_mb %d is below the measure\'s %d MB (%s): a head of this release needs more than it says (units-spec 8c, UN-I13)' % (doc['ask_mb'], mm, mn))
            else: said += ', at least the measure\'s %d MB (%s)' % (mm, mn) + (', made with this profile\'s head-serve (%s, entry %s..)' % (md['exe']['version'], en['sum'][:16]) if en and not faults else '') + (', ' + ssaid if ssaid else '')
    for b in bad: print('BAD: ' + b)
    print('CHECK: %s' % ('the template holds (%d units; %s)' % (len(doc['units']), said) if not bad else '%d fault(s)' % len(bad))); return 0 if not bad else 1

def main(argv):
    if len(argv) >= 5 and argv[0] == 'cut':
        opts, got = argv[5:], {}   # round 570: the options after the four positions, each once
        while opts:
            if opts[0] in ('--last', '--tail', '--ask-mb') and len(opts) >= 2 and opts[0] not in got: got[opts[0]] = opts[1]; opts = opts[2:]
            else: print('REFUSED: %r is not --last L, --tail default|none|<a> or --ask-mb N (once each; units-spec 8b, 8c)' % opts[0]); return 2
        if '--last' in got and not re.fullmatch(r'[0-9]+', got['--last']): print('REFUSED: --last %r is not a layer' % got['--last']); return 2
        if '--ask-mb' in got and not re.fullmatch(r'[0-9]+', got['--ask-mb']): print('REFUSED: --ask-mb %r is not a number of MB (units-spec 8c)' % got['--ask-mb']); return 2
        return cut(argv[1], int(argv[2]), int(argv[3]), argv[4], int(got['--last']) if '--last' in got else None, got.get('--tail'),
                   int(got['--ask-mb']) if '--ask-mb' in got else None)
    if len(argv) >= 2 and argv[0] == 'check':   # round 932: [--measure <file>], once; round 934: [--profile <file>], round 935: [--set <dir>], once each, with --measure (units-spec 8c)
        opts, got = argv[2:], {}
        while opts:
            if opts[0] in ('--measure', '--profile', '--set') and len(opts) >= 2 and opts[0] not in got: got[opts[0]] = opts[1]; opts = opts[2:]
            else: print('REFUSED: %r is not --measure <file>, --profile <file> or --set <dir> (once each; units-spec 8c)' % opts[0]); return 2
        if '--profile' in got and '--measure' not in got: print('REFUSED: --profile without --measure (the profile is read only to compare a measure; units-spec 8c)'); return 2
        if '--set' in got and '--measure' not in got: print('REFUSED: --set without --measure (the release set is read only to compare a measure\'s exam share; units-spec 8c)'); return 2
        return check(argv[1], got.get('--measure'), got.get('--profile'), got.get('--set'))
    print('usage: dn_units.py cut <model.gguf> <U> <s0> <outdir> [--last L | --tail default|none|<a>] [--ask-mb N] | check <outdir> [--measure <file> [--profile <file>] [--set <dir>]]'); return 2

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
