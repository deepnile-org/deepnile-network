# Round 142 (M4b): a member's own model file: every key of a GGUF and only the tensors of the layers [lo,hi) (blk.lo ..
# blk.hi-1), byte for byte. Loaded with LLAMA_MT_PART_LAYERS=lo:hi (patch_mt_r142), it serves llama_mt_set_part 4.
#   python gguf_part.py <model.gguf> <lo> <hi> <out.gguf> [--also LO:HI ...] [--head]
#   python gguf_part.py <model.gguf> --run <units.json> <A>:<B> <out.gguf>
# Plan 09.1 (docs\units-spec.md 8c): --run, a member's part file of the units [A, B) of the release's template (dn_units.py
# cut's units.json): the layers [lo_A, hi_(B-1)), the same bytes as `<lo_A> <hi_(B-1)>`. At most 8 units (R_MAX). The whole
# file's SHA-256 is not compared (named: a wrong file shows at the member's start, its block identity, I17).
# Plan 04.7 (docs\chain-spec.md 20.3), the head's own file: --also adds the layers [LO, HI) (several allowed), --head adds
# output.weight and the layers past the model's last ordinary layer (the MTP layer). The head of a chain with its front
# [0, s1) and its tail [a, L]:  python gguf_part.py <whole.gguf> 0 <s1> <out.gguf> --also <a>:<L + 1> --head
# Uses llama.cpp's own gguf-py (src\llama.cpp\gguf-py): nothing to download.
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'src', 'llama.cpp', 'gguf-py'))
import gguf
from gguf import GGUFReader, GGUFWriter, GGUFValueType

ALSO, HEAD = [], False   # plan 04.7 (chain-spec 20.3): the options, taken out of the arguments first
RUN = None               # plan 09.1 (units-spec 8c): (units.json, "A:B")
_args = []
_i = 1
while _i < len(sys.argv):
    if sys.argv[_i] == '--also' and _i + 1 < len(sys.argv):
        _lo, _hi = sys.argv[_i + 1].split(':'); ALSO.append((int(_lo), int(_hi))); _i += 2
    elif sys.argv[_i] == '--head':
        HEAD = True; _i += 1
    elif sys.argv[_i] == '--run' and _i + 2 < len(sys.argv):
        RUN = (sys.argv[_i + 1], sys.argv[_i + 2]); _i += 3
    else:
        _args.append(sys.argv[_i]); _i += 1
RUN_DOC = None
if RUN is not None:   # plan 09.1 (units-spec 8c): the template's rules, then the run's layers in place of <lo> <hi>
    import json
    if ALSO or HEAD: sys.exit('REFUSED: --run with --also or --head (the head\'s file is plan 04.7\'s)')
    if len(_args) != 2: sys.exit('usage: python gguf_part.py <model.gguf> --run <units.json> <A>:<B> <out.gguf>')
    try: RUN_DOC = json.load(open(RUN[0]))
    except (OSError, ValueError) as x: sys.exit('REFUSED: %s does not read (%s)' % (RUN[0], x))
    try:
        _us = sorted(RUN_DOC['units'], key=lambda u: u['k']); _at = int(RUN_DOC['s0']); _L = int(RUN_DOC['last']); _K = int(RUN_DOC['K'])
        _ok = RUN_DOC.get('v') == 1 and len(_us) == _K and _K >= 1 and all(u['k'] == i for i, u in enumerate(_us))
        for u in _us:
            _ok = _ok and int(u['lo']) == _at and int(u['hi']) > _at; _at = int(u['hi'])
        _ok = _ok and _at == _L
    except (KeyError, TypeError, ValueError): _ok = False
    if not _ok: sys.exit('REFUSED: %s is not a template whose units tile [s0, L) from k 0 (units-spec 8b)' % RUN[0])
    try: _A, _B = [int(x) for x in RUN[1].split(':')]
    except ValueError: sys.exit('REFUSED: the run %s is not A:B' % RUN[1])
    if not (0 <= _A < _B <= _K) or _B - _A > 8: sys.exit('REFUSED: the run %s is not 1 to 8 units of 0..%d (units-spec 3: R_MAX 8)' % (RUN[1], _K))
    _args = [_args[0], str(_us[_A]['lo']), str(_us[_B - 1]['hi']), _args[1]]
    print('RUN units %d-%d of %d: layers %s-%d' % (_A, _B - 1, _K, _args[1], int(_args[2]) - 1))
if len(_args) != 4 or any(a >= b for a, b in ALSO):
    sys.exit('usage: python gguf_part.py <model.gguf> <lo> <hi> <out.gguf> [--also LO:HI ...] [--head]')
sys.argv = [sys.argv[0]] + _args
src, lo, hi, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
r = GGUFReader(src)
arch = r.fields['general.architecture'].contents()
if RUN_DOC is not None:   # plan 09.1: the template is this file's kind (before anything is written)
    _bcf = r.fields.get(arch + '.block_count'); _nnf = r.fields.get(arch + '.nextn_predict_layers')
    _Lf = int(_bcf.contents()) - (int(_nnf.contents()) if _nnf is not None else 0) if _bcf is not None else -1
    if RUN_DOC.get('arch') != arch: sys.exit('REFUSED: the template\'s arch %s is not the file\'s %s' % (RUN_DOC.get('arch'), arch))
    if int(RUN_DOC['last']) > _Lf: sys.exit('REFUSED: the template\'s L %d is past the file\'s last ordinary layer + 1 (%d)' % (int(RUN_DOC['last']), _Lf))
w = GGUFWriter(out, arch)
for name, f in r.fields.items():
    if name.startswith('GGUF.') or name == 'general.architecture':
        continue
    t = f.types[0]
    if t == GGUFValueType.ARRAY:
        w.add_key_value(name, f.contents(), t, sub_type=f.types[-1] if len(f.types) > 1 else None)
    else:
        w.add_key_value(name, f.contents(), t)
# round 142c: the token table and the output norm go in too: llama.cpp builds a token input while it reserves memory
# at a context's creation (a member never uses them while it serves)
ALWAYS = ('token_embd.weight', 'output_norm.weight')
LAST = None   # plan 04.7: the model's last ordinary layer (--head keeps the layers past it: the MTP layer)
if HEAD:
    _bc = r.fields.get(arch + '.block_count'); _nn = r.fields.get(arch + '.nextn_predict_layers')
    if _bc is None: sys.exit('--head: the file has no %s.block_count' % arch)
    LAST = int(_bc.contents()) - (int(_nn.contents()) if _nn is not None else 0) - 1
keep = [t for t in r.tensors if t.name in ALWAYS or (HEAD and t.name == 'output.weight')]
for t in r.tensors:
    if t.name.startswith('blk.'):
        il = int(t.name.split('.')[1])
        if lo <= il < hi or any(a <= il < b for a, b in ALSO) or (HEAD and il > LAST):
            keep.append(t)
for t in keep:
    w.add_tensor_info(t.name, t.data.shape, t.data.dtype, t.data.nbytes, raw_dtype=t.tensor_type)
w.write_header_to_file()
w.write_kv_data_to_file()
w.write_ti_data_to_file()
for t in keep:
    w.write_tensor_data(t.data)
w.close()
print('%d of %d tensors, %.2f GB -> %s' % (len(keep), len(r.tensors), sum(t.data.nbytes for t in keep) / 1e9, out))
