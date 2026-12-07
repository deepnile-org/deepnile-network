# draw_verify.py: the hidden exams' draw, its second implementation (HS-O3's piece HS3.1a; docs\block-layer-spec.md 8n; round 612), written
# from the spec apart from tools\mt-block\mt-draw.h and compared with it (DRW-I1): the grammar, e(N), T_p in Python's integers, the cell,
# the beacon file, the test chain, c, the messages, a T_WIT's status, the round rule, d, the result, the thirds, EXDRAW, WREC, draw-verify
# with the ledger's check (U1-U7) and the label; and the P frame's cases that need a second opinion:
#   python draw_verify.py verify REC [BEACON|-] [WRECS] [--share V]   the same exits as `mt-block draw-verify` (0-7)
#   python draw_verify.py --sx2 DIR                                    draw_check gen's records: every d, r, status, third and result again
#   python draw_verify.py --sx3 EXE --out DIR                          SX3's cases, by this file and by EXE (draw_check.exe verify)
#   python draw_verify.py --sx35 EXE                                   SX35: EXE's values (draw_check sx35) against Python's integers
#   python draw_verify.py --sx36 EXE --out DIR                         SX36: the ledger's check, by this file and by EXE
#   python draw_verify.py --sx40 EXE --out DIR                         SX40: the label over every WREC kind, by this file and by EXE
# Ed25519 is the suite's ed25519.py (slow and plain, for tests only). Nothing here reads a network.
import hashlib, json, os, struct, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519

ROUND_MAX = 1 << 40
WIT_WAIT = 5000
QN_SCHEME, QN_DST, TEST_SCHEME = 'bls-unchained-g1-rfc9380', 'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_', 'dnile-test-blake2b-48'
U64 = (1 << 64) - 1


def b2b(n, m, key=b''): return hashlib.blake2b(m, digest_size=n, key=key).digest()
def sha(m): return hashlib.sha256(m).digest()
def le(v, n): return int(v).to_bytes(n, 'little')
def gu(b, o, n): return int.from_bytes(b[o:o + n], 'little')
def gridceil(x, G): return (x + G - 1) // G * G
def zero(b): return not any(b)


# ---- the grammar, e(N), T_p, the cell (8n)
def parse_share(v):
    if v in ('', '0'): return True, None, ''
    f = v.split(':')
    if len(f) != 5: return False, None, 'not E_MAX:E_MIN:N_SMALL:N_BIG:CAL'
    def num(t, mx):
        if not t or len(t) > 10 or not all('0' <= c <= '9' for c in t): return None
        x = int(t); return x if x <= mx else None
    a = [num(t, 4294967295) for t in f[:4]]
    if None in a: return False, None, 'a field is not a number'
    if a[0] > 999: return False, None, 'E_MAX above 999'
    if a[1] > a[0]: return False, None, 'E_MIN above E_MAX'
    if a[2] >= a[3]: return False, None, 'N_SMALL not below N_BIG'
    c = f[4].split(',')
    if len(c) not in (1, 40): return False, None, 'CAL is neither one value nor 40'
    cal = [num(x, 4000) for x in c]
    if None in cal or min(cal) < 1000: return False, None, 'a CAL outside 1000-4000'
    sh = {'e_max': a[0], 'e_min': a[1], 'n_small': a[2], 'n_big': a[3], 'cal': cal}
    return True, (sh if a[0] > 0 else None), ''


def e_of(sh, N):
    f = 0 if N >= sh['n_big'] else min(1000, (sh['n_big'] - N) * 1000 // (sh['n_big'] - sh['n_small']))
    return sh['e_min'] + (sh['e_max'] - sh['e_min']) * f // 1000


def t_p(e, cal):
    if e == 0 or cal == 0 or e >= 1000: return 0
    return min(U64, e * cal * (1 << 64) // ((1000 - e) * 1000))


def u_class(k):
    if k < 0: return 3
    for lim, c in ((3000, 1), (7000, 2), (15000, 3), (35000, 4)):
        if k < lim: return c
    return 5


def cell_b(b): return 1 if b < 1 else 8 if b > 8 else b
def cal_of(sh, B, U): return sh['cal'][0] if len(sh['cal']) == 1 else sh['cal'][(B - 1) * 5 + (U - 1)]
def decoy_of(d, tp): return gu(d, 0, 8) < tp
def third_of(d, b): return b2b(32, b'DNILE-EXTHIRD1' + d + le(b, 4))[0] < 64


# ---- the beacon file
class BadFile(Exception): pass


def _pairs(ps):
    d = {}
    for k, v in ps:
        if k in d: raise BadFile('a duplicate key')
        d[k] = v
    return d


def _int(s):
    if s.startswith('-'): raise BadFile('a negative number')
    if len(s.lstrip('-')) > 19: raise BadFile('a number too long')
    return int(s)


def _float(s): raise BadFile('not an integer')
def _const(s): raise BadFile('not JSON')


def _depth(v, d):
    if d > 4: raise BadFile('nested deeper than 4')
    if isinstance(v, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in v): raise BadFile('a lone surrogate')
    if isinstance(v, dict):
        for k, x in v.items(): _depth(k, d); _depth(x, d + 1)
    if isinstance(v, list):
        for x in v: _depth(x, d + 1)


def parse_beacon(raw):
    if len(raw) > 65536: return None, 'over 64 KB'
    try:
        t = raw.decode('latin-1')
        j = json.loads(t, object_pairs_hook=_pairs, parse_int=_int, parse_float=_float, parse_constant=_const)
        _depth(j, 1)
    except (BadFile, ValueError) as e:
        return None, str(e)
    if not isinstance(j, dict): return None, 'not an object'
    def gi(o, k, lo, hi):
        x = o.get(k)
        if type(x) is not int or x < lo or x > hi: raise BadFile('"%s" missing or out of range' % k)
        return x
    def gs(o, k):
        x = o.get(k)
        if not isinstance(x, str): raise BadFile('"%s" missing' % k)
        return x
    def hx(h, n):
        if len(h) != 2 * n or any(c not in '0123456789abcdef' for c in h): return None
        return bytes.fromhex(h)
    try:
        if j.get('v') != 2 or type(j.get('v')) is not int: raise BadFile('"v" is not 2')
        ch = j.get('chains')
        if not isinstance(ch, list) or not 1 <= len(ch) <= 4: raise BadFile('"chains" not 1-4 objects')
        rl = j.get('relays')
        if not isinstance(rl, list): raise BadFile('"relays" missing')
        if any(not isinstance(x, str) for x in rl): raise BadFile('a relay that is not a string')
        P = {'K': gi(j, 'k', 1, 1000), 'G': gi(j, 'grid', 1, 100), 'V': gi(j, 'v_wide', 1, 1000), 'stall_s': gi(j, 'stall_s', 60, 86400), 'window_s': gi(j, 'window_s', 600, 86400)}
        chains = []
        for c in ch:
            if not isinstance(c, dict): raise BadFile('"name" missing')
            C = {'name': gs(c, 'name'), 'hash': gs(c, 'hash'), 'key': gs(c, 'key'), 'scheme': gs(c, 'scheme'), 'dst': gs(c, 'dst'),
                 'period': gi(c, 'period', 1, 60), 'genesis': gi(c, 'genesis', 1, 1 << 40), 'from_t': gi(c, 'from_t', 0, 1 << 40), 'until_t': gi(c, 'until_t', 0, 1 << 40)}
            C['hash'] = hx(C['hash'], 32); C['key'] = hx(C['key'], 96)
            if C['hash'] is None: raise BadFile("a chain's hash is not 64 lower-case hex")
            if C['key'] is None: raise BadFile("a chain's key is not 192 lower-case hex")
            if C['until_t'] and C['until_t'] <= C['from_t']: raise BadFile("a chain's until_t not above its from_t")
            if C['scheme'] == TEST_SCHEME:
                if zero(C['key'][:32]) or not zero(C['key'][32:]): raise BadFile("a test chain's key is not 32 bytes then 64 zeros")
                C['test'] = True
            elif C['scheme'] == QN_SCHEME:
                if C['dst'] != QN_DST: raise BadFile('a quicknet chain with another DST')
                C['test'] = False
            else: raise BadFile('a scheme other than the two named')
            chains.append(C)
    except BadFile as e:
        return None, str(e)
    P['live'] = P['stall_s'] // chains[0]['period'] // 2
    return {'chains': chains, 'P': P}, ''


DEF_P = {'K': 30, 'G': 10, 'V': 100, 'live': 100, 'stall_s': 600, 'window_s': 7200}
def round_time(n, g, p): return g if n == 0 else g + (n - 1) * p


def chain_for(bc, n):
    if not bc: return None
    for c in bc['chains']:
        t = round_time(n, c['genesis'], c['period'])
        if c['from_t'] <= t and (c['until_t'] == 0 or t < c['until_t']): return c
    return None


def test_round(key32, n): return b2b(48, b'DNILE-TESTBCN1' + sha(struct.pack('>Q', n)), key=key32)


def verify_round(bc, n, sig):
    c = chain_for(bc, n)
    if not c: return 'nochain'
    if not c['test']: return 'nobls'
    if len(sig) != 48 or n == 0 or n > ROUND_MAX: return 'bad'
    return 'ok' if test_round(c['key'][:32], n) == sig else 'bad'


def svm_check(bc, n_vm, svm):
    if n_vm == 0: return 'ok' if len(svm) == 48 and zero(svm) else 'bad'
    if n_vm > ROUND_MAX: return 'bad'
    return verify_round(bc, n_vm, svm)


# ---- the commitment and the messages (2.6)
def c_of(s): return b2b(32, b'DNILE-EXC2' + s)
def m_e(hk, mk, conv, j, c, form, n_h, n_vh): return b'DNILE-EXEC3' + hk + mk + conv + le(j, 4) + c + bytes([form]) + le(n_h, 8) + le(n_vh, 8)
def m_w(hk, mk, conv, j, c, form, n_h, n_vh, n_m, n_vm, svm): return b'DNILE-EXW5' + hk + mk + conv + le(j, 4) + c + bytes([form]) + le(n_h, 8) + le(n_vh, 8) + le(n_m, 8) + le(n_vm, 8) + svm
def wit_bytes(j, n_m, n_vm, svm, sig): return b'DNEW5' + le(j, 4) + le(n_m, 8) + le(n_vm, 8) + svm + sig
def wack_text(hk, mk, conv, j, h, st, arr): return b'DNILE-EXWA3' + hk + mk + conv + le(j, 4) + h + bytes([st]) + le(arr, 4)
def wack_bytes(j, h, st, arr, sig): return b'DNEA3' + le(j, 4) + h + bytes([st]) + le(arr, 4) + sig
def wit_hash(w): return b2b(32, w)
def sig_ok(sig, key, text): return len(sig) == 64 and len(key) == 32 and ed25519.verify(key, text, sig)
def wit_lock_name(hk, conv, j): return b2b(8, hk + conv + le(j, 4)).hex()


def mw_parse(b):
    if len(b) != 199 or b[:10] != b'DNILE-EXW5': return None
    return {'hk': b[10:42], 'mk': b[42:74], 'conv': b[74:82], 'j': gu(b, 82, 4), 'c': b[86:118], 'form': b[118], 'n_h': gu(b, 119, 8), 'n_vh': gu(b, 127, 8),
            'n_m': gu(b, 135, 8), 'n_vm': gu(b, 143, 8), 'svm': b[151:199]}


def classify(S, W, wit, bc, P):
    """(status 0-5, m, why): S the head's sent fields (hk, conv, c, j, form, n_h, n_vh); W what the head saw (mk, first, parked, stranger, arrival)"""
    if not W['first']: return 0, 0, 'a second T_WIT'
    if W['arrival'] > WIT_WAIT and W['parked']: return 0, 0, 'after the park'
    if len(wit) != 137 or wit[:5] != b'DNEW5': return 4, 0, 'not a T_WIT'
    j, n_m, n_vm, svm, sig = gu(wit, 5, 4), gu(wit, 9, 8), gu(wit, 17, 8), wit[25:73], wit[73:137]
    if j != S['j']: return 4, 0, 'another j'
    if n_m > ROUND_MAX or n_vm > ROUND_MAX: return 4, 0, 'a round past ROUND_MAX'
    if not sig_ok(sig, W['mk'], m_w(S['hk'], W['mk'], S['conv'], S['j'], S['c'], S['form'], S['n_h'], S['n_vh'], n_m, n_vm, svm)): return 4, 0, 'its signature'
    if svm_check(bc, n_vm, svm) != 'ok': return 4, 0, 'its sigma_vm'
    if not W['stranger']: return 5, 0, 'own or friend'
    if W['arrival'] > WIT_WAIT: return 3, 0, 'late'
    base = max(S['n_h'], n_vm)
    if n_m <= base + P['V']: return 1, max(n_m, n_vm), ''
    return 2, base + P['V'], 'clamped'


# ---- EXDRAW (2.8)
def entry_bytes(f): return f['key'] + le(f['n_m'], 8) + le(f['n_vm'], 8) + f['svm'] + f['sig_w'] + bytes([f['status']]) + le(f['arrival'], 4) + f['vote']
def entry_wit(f, j): return wit_bytes(j, f['n_m'], f['n_vm'], f['svm'], f['sig_w'])


def exd_fields(x, with_sigma=True):
    b = x['hk'] + le(x['t'], 8) + x['conv'] + x['model'] + x['chain'] + bytes([x['form']]) + x['s'] + x['c'] + le(x['j'], 4) + le(x['p1'], 4) + le(x['n_h'], 8) + le(x['n_vh'], 8) + le(x['r'], 8)
    if with_sigma: b += x['sigma_r']
    b += le(x['e'], 2) + bytes([x['B'], x['U']]) + le(x['cal'], 2) + le(x['N'], 4) + le(x['epoch'], 4)
    b += bytes([len(x['full'])]) + b''.join(entry_bytes(f) for f in x['full'])
    b += bytes([len(x['shorts'])]) + b''.join(q['h'] + bytes([q['status']]) + le(q['arrival'], 4) for q in x['shorts'])
    return b


def exd_body(x): return b'DNXD6' + exd_fields(x) + bytes([x['result']])


def out_body(o):
    b = b'DNXO3' + o['c16'] + o['decoy_id'] + le(o['first_join'], 8) + le(o['turns'], 2) + bytes([o['procs'], o['outcome'], len(o['blocks'])])
    for a, c in o['blocks']: b += bytes([a, c])
    return b + bytes([o['pass'], o['fail'], o['void']])


def exd_parse(b):
    o = [0]
    def take(n):
        if len(b) - o[0] < n: raise BadFile('cut short')
        r = b[o[0]:o[0] + n]; o[0] += n; return r
    def u(n): return int.from_bytes(take(n), 'little')
    try:
        if take(5) != b'DNXD6': return None, 'not DNXD6'
        x = {'hk': take(32), 't': u(8), 'conv': take(8), 'model': take(16), 'chain': take(32), 'form': u(1), 's': take(32), 'c': take(32), 'j': u(4), 'p1': u(4),
             'n_h': u(8), 'n_vh': u(8), 'r': u(8), 'sigma_r': take(48), 'e': u(2), 'B': u(1), 'U': u(1), 'cal': u(2), 'N': u(4), 'epoch': u(4)}
        x['full'] = []
        for _ in range(u(1)):
            x['full'].append({'key': take(32), 'n_m': u(8), 'n_vm': u(8), 'svm': take(48), 'sig_w': take(64), 'status': u(1), 'arrival': u(4), 'vote': take(196)})
        x['shorts'] = []
        for _ in range(u(1)):
            x['shorts'].append({'h': take(32), 'status': u(1), 'arrival': u(4)})
        x['result'] = u(1); x['sig'] = take(64)
    except BadFile as e:
        return None, str(e)
    if x['form'] not in (1, 2): return None, 'a form neither D nor W'
    for f in x['full']:
        if not 1 <= f['status'] <= 3: return None, 'a full entry of status %d' % f['status']
    for q in x['shorts']:
        if q['status'] not in (4, 5): return None, 'a short entry of status %d' % q['status']
    x['out'] = None
    if o[0] == len(b): return x, ''
    try:
        if take(5) != b'DNXO3': return None, 'bytes after the draw part that are not DNXO3'
        out = {'c16': take(16), 'decoy_id': take(8), 'first_join': u(8), 'turns': u(2), 'procs': u(1), 'outcome': u(1)}
        out['blocks'] = [(u(1), u(1)) for _ in range(u(1))]
        out['pass'], out['fail'], out['void'] = u(1), u(1), u(1); out['sig'] = take(64)
    except BadFile:
        return None, 'the outcome part cut short'
    if o[0] != len(b): return None, 'bytes after the outcome part'
    if out['c16'] != x['c'][:16]: return None, 'an outcome part of another c'
    x['out'] = out
    return x, ''


def vote_text(hk, conv, v): return b'DNILE-VOTE1' + v[0:32] + v[32:44] + hk + conv + v[44:76] + v[76:108] + v[108:112] + v[112:116] + v[116:132]
def m_of(f, n_h, V): return max(f['n_m'], f['n_vm']) if f['status'] == 1 else max(n_h, f['n_vm']) + V


def round_rule(n_h, full, P):
    c = [f for f in full if f['status'] in (1, 2)]
    if not c: return None
    return gridceil(max([n_h] + [m_of(f, n_h, P['V']) for f in c]) + P['K'], P['G'])


def d_D(s, c, chain, r, sigma_r): return b2b(32, b'DNILE-EXDRAW2D' + s + c + chain + le(r, 8) + sha(sigma_r))


def d_W(s, c, full):
    st = sorted([f for f in full if f['status'] in (1, 2)], key=lambda f: f['key'])[:255]
    return b2b(32, b'DNILE-EXDRAW4W' + s + c + bytes([len(st)]) + b''.join(f['key'] + le(f['n_m'], 8) + le(f['n_vm'], 8) + f['svm'] + f['sig_w'] for f in st))


def d_of(x): return d_D(x['s'], x['c'], x['chain'], x['r'], x['sigma_r']) if x['form'] == 1 else d_W(x['s'], x['c'], x['full'])


def wrecs_parse(b):
    out, o = [], 0
    while o < len(b):
        if b[o:o + 5] != b'DNWR3' or o + 6 > len(b): return None, 'not a WREC at byte %d' % o
        k = b[o + 5]
        if k == 1:
            if len(b) - o < 448: return None, 'a WREC cut short'
            w = {'kind': 1, 'mw': b[o + 6:o + 205], 'sig_w': b[o + 205:o + 269], 'sig_e': b[o + 269:o + 333], 'wack': b[o + 333:o + 443], 'reply_ms': gu(b, o + 443, 4), 'bit': b[o + 447]}
            m = mw_parse(w['mw'])
            if m is None: return None, 'a kind-1 WREC whose M_W does not parse'
            w['hk'], w['mk'], w['conv'] = m['hk'], m['mk'], m['conv']; o += 448
        elif k == 2:
            if len(b) - o < 87: return None, 'a WREC cut short'
            w = {'kind': 2, 'hk': b[o + 6:o + 38], 'mk': b[o + 38:o + 70], 'conv': b[o + 70:o + 78], 'why': b[o + 78], 'steps': gu(b, o + 79, 4), 'first_pos': gu(b, o + 83, 4)}; o += 87
        else: return None, 'a WREC of kind %d' % k
        out.append(w)
    return out, ''


def draw_verify(rec, bc, wrecs, table):
    V = {'exit': 1, 'label': 0, 'head_sig': False, 'decoy': False, 'test_chain': False, 'why': '', 'notes': []}
    x, why = exd_parse(rec)
    if x is None: V['why'] = why; return V
    P = bc['P'] if bc else DEF_P
    V['head_sig'] = sig_ok(x['sig'], x['hk'], b'DNILE-EXDRAW6' + exd_body(x))
    def out(e, w): V['exit'] = e; V['why'] = w; return V
    if x['form'] == 1:
        c = chain_for(bc, x['r'])
        if not c: return out(5, "no chain of the file holds r's time" if bc else "form D without the chain's file")
        if not c['test']: return out(5, 'form D without blst (HS3.7)')
        V['test_chain'] = True
        if c['hash'] != x['chain']: return out(6, "the record's chain is not the file's chain of r")
        if verify_round(bc, x['r'], x['sigma_r']) != 'ok': return out(6, 'sigma_r does not verify')
    for f in x['full']:
        v = svm_check(bc, f['n_vm'], f['svm'])
        if v in ('nobls', 'nochain'): return out(5, 'a sigma_vm without blst (HS3.7)' if v == 'nobls' else "a sigma_vm without its chain's file")
        if v != 'ok': return out(6, 'a sigma_vm does not verify (%s)' % f['key'].hex()[:16])
        if f['n_vm'] > 0 and chain_for(bc, f['n_vm'])['test']: V['test_chain'] = True
    if c_of(x['s']) != x['c']: return out(2, 'c is not BLAKE2b-256("DNILE-EXC2" | s)')
    if not V['head_sig']: return out(2, "the head's signature of the draw part")
    if x['out'] and not sig_ok(x['out']['sig'], x['hk'], b'DNILE-EXDRAW5O' + out_body(x['out'])): return out(2, "the head's signature of the outcome part")
    for f in x['full']:
        if not sig_ok(f['sig_w'], f['key'], m_w(x['hk'], f['key'], x['conv'], x['j'], x['c'], x['form'], x['n_h'], x['n_vh'], f['n_m'], f['n_vm'], f['svm'])):
            return out(2, "a witness's sig_W (%s)" % f['key'].hex()[:16])
        if f['status'] in (1, 2) and not zero(f['vote']) and not sig_ok(f['vote'][132:196], f['key'], vote_text(x['hk'], x['conv'], f['vote'])):
            return out(2, "a witness's vote (%s)" % f['key'].hex()[:16])
    if x['j'] != 1: return out(3, 'j is not 1')
    if max(x['n_h'], x['n_vh'], x['r']) > ROUND_MAX: return out(3, 'a round past ROUND_MAX')
    if x['e'] > 999: return out(3, 'e of 1000 or more')
    for i, f in enumerate(x['full']):
        if f['n_m'] > ROUND_MAX or f['n_vm'] > ROUND_MAX: return out(3, 'a round past ROUND_MAX')
        if i > 0 and not x['full'][i - 1]['key'] < f['key']: return out(3, 'one key listed twice' if x['full'][i - 1]['key'] == f['key'] else 'the full entries not in key order')
        base = max(x['n_h'], f['n_vm'])
        if f['status'] == 1 and f['n_m'] > base + P['V']: return out(3, 'status 1 past the clamp')
        if f['status'] == 2 and f['n_m'] <= base + P['V']: return out(3, 'status 2 within the clamp')
        if f['status'] == 3 and f['arrival'] <= WIT_WAIT: return out(3, 'late with its arrival within WIT_WAIT')
        if f['status'] in (1, 2) and f['arrival'] > WIT_WAIT: return out(3, 'counted with its arrival past WIT_WAIT')
        if f['status'] == 3 and not zero(f['vote']): return out(3, 'a late entry carrying a vote')
        if f['status'] in (1, 2):
            if zero(f['vote']): return out(3, 'a counted entry with no vote')
            if gu(f['vote'], 108, 4) >= x['p1']: return out(3, "a counted entry's vote not begun before p1")
    for i in range(1, len(x['shorts'])):
        if not x['shorts'][i - 1]['h'] < x['shorts'][i]['h']: return out(3, 'the short entries not in h order')
    if not any(f['status'] in (1, 2) for f in x['full']): return out(3, 'no counted witness')
    if x['form'] == 1:
        if round_rule(x['n_h'], x['full'], P) != x['r']: return out(3, 'r is not gridceil(max(n_h, every counted m) + K)')
    else:
        if x['r'] != 0 or not zero(x['chain']) or not zero(x['sigma_r']): return out(3, 'form W with a round')
        if any(f['status'] in (1, 2) and f['n_vm'] > x['n_vh'] + P['live'] for f in x['full']): return out(3, 'form W against a live beacon')
    if not (1 <= x['B'] <= 8 and 1 <= x['U'] <= 5): return out(3, 'a cell outside 1-8 x 1-5')
    if table:
        if x['e'] != e_of(table, x['N']): return out(3, 'e is not e(N) of the table')
        if x['cal'] != cal_of(table, x['B'], x['U']): return out(3, "a CAL the table does not give for the record's cell")
    else: V['notes'].append('e and CAL not checked: no table given')
    d = d_of(x)
    V['decoy'] = decoy_of(d, t_p(x['e'], x['cal']))
    if int(V['decoy']) != x['result']: return out(4, 'the result differs')
    lower = []
    if x['form'] == 2: lower.append('form W')
    if any(f['status'] == 2 for f in x['full']): lower.append('a clamped witness in the record')
    witnessed, used, acks = False, 0, []
    for w in (wrecs or []):
        if w['hk'] != x['hk'] or w['conv'] != x['conv']: V['notes'].append("a WREC not this record's (another head or conv)"); continue
        if w['kind'] == 2:
            if w['steps'] >= 1: used += 1; lower.append('a kind-2 WREC (why %d)' % w['why'])
            else: V['notes'].append('a kind-2 WREC of no step: not applied')
            continue
        m = mw_parse(w['mw'])
        if m is None or m['j'] != 1 or not sig_ok(w['sig_w'], m['mk'], w['mw']) or not sig_ok(w['sig_e'], m['hk'], m_e(m['hk'], m['mk'], m['conv'], m['j'], m['c'], m['form'], m['n_h'], m['n_vh'])):
            V['notes'].append('a WREC that does not verify: nothing'); continue
        used += 1
        if m['c'] != x['c'] or m['form'] != x['form'] or m['n_h'] != x['n_h'] or m['n_vh'] != x['n_vh']: return out(7, 'U1: a T_ENDC the head signed over another commitment')
        h = wit_hash(wit_bytes(1, m['n_m'], m['n_vm'], m['svm'], w['sig_w']))
        a = w['wack']; heads = False
        if not zero(a) and len(a) == 110 and a[:5] == b'DNEA3' and gu(a, 5, 4) == 1 and a[9:41] == h:
            heads = sig_ok(a[46:110], x['hk'], wack_text(x['hk'], m['mk'], x['conv'], 1, h, a[41], gu(a, 42, 4)))
        if not heads: lower.append('a kind-1 WREC with no T_WACK of the head'); continue
        if any(k == m['mk'] and b != a for k, b in acks): return out(7, 'U7: two T_WACKs of one key for j 1')
        acks.append((m['mk'], a))
        st, arr = 0, 0
        for f in x['full']:
            if wit_hash(entry_wit(f, 1)) == h: st, arr = f['status'], f['arrival']
        for q in x['shorts']:
            if q['h'] == h: st, arr = q['status'], q['arrival']
        if st == 0: return out(7, 'U2: an acknowledged T_WIT missing from the record')
        if st != a[41] or arr != gu(a, 42, 4): return out(7, 'U2: an acknowledged T_WIT listed with another status or arrival')
        sv = svm_check(bc, m['n_vm'], m['svm'])
        if sv in ('nobls', 'nochain'): V['notes'].append('U3 not checked for one WREC: its sigma_vm has no chain here')
        else:
            good = sv == 'ok' and m['n_m'] <= ROUND_MAX and m['n_vm'] <= ROUND_MAX
            if (a[41] == 4) == good: return out(7, 'U3: a good T_WIT acknowledged bad' if a[41] == 4 else 'U3: a bad T_WIT acknowledged good')
        if a[41] == 3: lower.append("a late witness's WREC")
        if a[41] == 5 and w['bit'] == 1: lower.append('not a stranger to the head, a stranger by its own word')
        if a[41] in (1, 2) and w['bit'] == 0: lower.append('a counted witness that holds the head among its own or friends')
        if a[41] == 1 and w['bit'] == 1: witnessed = True
    if used == 0: lower.append('no WREC given')
    V['exit'] = 0; V['label'] = 2 if (x['form'] == 1 and not lower and witnessed) else 1
    if V['label'] == 1 and not lower: lower.append("no counted witness's WREC")
    V['notes'] += ['label 1: ' + l for l in lower]
    return V


# ---- builders (tests only): keys from seeds, every message as a head and a member make it
class Key:
    def __init__(self, seed): self.seed = seed; self.pk = ed25519.public_key(seed)
    def sign(self, m): return ed25519.sign(self.seed, m)


def key_of(tag): return Key(b2b(32, b'DNILE-DV-KEY' + tag))


def endc_sig(head, mk, conv, j, c, form, n_h, n_vh): return head.sign(m_e(head.pk, mk, conv, j, c, form, n_h, n_vh))


def wit_make(mem, head_pk, conv, j, c, form, n_h, n_vh, n_m, n_vm, svm):
    sig = mem.sign(m_w(head_pk, mem.pk, conv, j, c, form, n_h, n_vh, n_m, n_vm, svm)); return wit_bytes(j, n_m, n_vm, svm, sig), sig


def vote_make(mem, hk, conv, pos0, rows, block32=b'0123456789abcdef0123456789abcdef'):
    v = block32 + le(0, 4) + le(19, 4) + le(2048, 4) + sha(b'kind') + b2b(32, b'chain' + mem.pk) + le(pos0, 4) + le(rows, 4) + b2b(16, b'rows' + mem.pk)
    return v + mem.sign(vote_text(hk, conv, v))


def wack_make(head, mk, conv, j, h, st, arr): return wack_bytes(j, h, st, arr, head.sign(wack_text(head.pk, mk, conv, j, h, st, arr)))


def wrec1(mem, head_pk, conv, mw, sig_w, sig_e, wack, bit, reply_ms=12): return b'DNWR3\x01' + mw + sig_w + sig_e + (wack or bytes(110)) + le(reply_ms, 4) + bytes([bit])
def wrec2(hk, mk, conv, why, steps, first_pos): return b'DNWR3\x02' + hk + mk + conv + bytes([why]) + le(steps, 4) + le(first_pos, 4)


def seal(x, head):
    x['full'].sort(key=lambda f: f['key']); x['shorts'].sort(key=lambda q: q['h']); x['hk'] = head.pk
    x['sig'] = head.sign(b'DNILE-EXDRAW6' + exd_body(x)); return exd_body(x) + x['sig']


def resign(x, head):
    x['hk'] = head.pk; x['sig'] = head.sign(b'DNILE-EXDRAW6' + exd_body(x)); return exd_body(x) + x['sig']


TKEY = b2b(32, b'DNILE-DV-TESTCHAIN')
CHASH = b2b(32, b'DNILE-DV-CHAINHASH')


def beacon_json(tkey=TKEY, chash=CHASH):
    return ('{"v":2,"chains":[{"name":"test","hash":"%s","key":"%s","period":3,"genesis":1692803367,"scheme":"%s","dst":"-","from_t":0,"until_t":0}],'
            '"relays":["http://127.0.0.1:1"],"k":30,"grid":10,"v_wide":100,"stall_s":600,"window_s":7200}' % (chash.hex(), tkey.hex() + '0' * 128, TEST_SCHEME)).encode()


class Case:
    """one draw with its witnesses, built as a head and its members would; .wrecs the members' records"""
    def __init__(self, tag, form=1, k=3, n_h=39000000, n_vh=None, p1=300, e=150, cal=1000, B=2, U=3, N=0, j=1):
        self.head = key_of(b'head-' + tag); self.tag = tag; self.j = j
        s = b2b(32, b's-' + tag)
        self.x = {'hk': self.head.pk, 't': 1764300000000, 'conv': b2b(8, b'conv-' + tag), 'model': bytes(16), 'chain': bytes(32), 'form': form, 's': s, 'c': c_of(s), 'j': j, 'p1': p1,
                  'n_h': n_h, 'n_vh': n_h if n_vh is None else n_vh, 'r': 0, 'sigma_r': bytes(48), 'e': e, 'B': B, 'U': U, 'cal': cal, 'N': N, 'epoch': 0, 'full': [], 'shorts': [], 'result': 0, 'out': None}
        self.wrecs = []; self.mem = []
        for i in range(k): self.witness(b'w%d' % i)

    def endc_sig(self, mk): x = self.x; return endc_sig(self.head, mk, x['conv'], self.j, x['c'], x['form'], x['n_h'], x['n_vh'])

    def witness(self, name, n_m=None, n_vm=None, status=None, arrival=400, bit=1, vote_pos0=None, vote_rows=8, wack=True, listed=True, stranger=True, svm=None, bad_svm=False):
        x = self.x; mem = key_of(b'mem-' + self.tag + b'-' + name); self.mem.append(mem)
        n_m = x['n_h'] + 2 if n_m is None else n_m
        n_vm = x['n_h'] - 5 if n_vm is None else n_vm
        svm = (test_round(TKEY, n_vm) if n_vm else bytes(48)) if svm is None else svm
        if bad_svm: svm = test_round(TKEY, n_vm + 1)
        wb, sig = wit_make(mem, self.head.pk, x['conv'], self.j, x['c'], x['form'], x['n_h'], x['n_vh'], n_m, n_vm, svm)
        if status is None:
            S = {'hk': self.head.pk, 'conv': x['conv'], 'c': x['c'], 'j': self.j, 'form': x['form'], 'n_h': x['n_h'], 'n_vh': x['n_vh']}
            bc, _ = parse_beacon(beacon_json())
            status, _, _ = classify(S, {'mk': mem.pk, 'first': True, 'parked': False, 'stranger': stranger, 'arrival': arrival}, wb, bc, bc['P'])
        h = wit_hash(wb)
        if listed:
            if status in (1, 2, 3):
                vote = bytes(196) if status == 3 else vote_make(mem, self.head.pk, x['conv'], x['p1'] - 10 if vote_pos0 is None else vote_pos0, vote_rows)
                x['full'].append({'key': mem.pk, 'n_m': n_m, 'n_vm': n_vm, 'svm': svm, 'sig_w': sig, 'status': status, 'arrival': arrival, 'vote': vote})
            else: x['shorts'].append({'h': h, 'status': status, 'arrival': arrival})
        mw = m_w(self.head.pk, mem.pk, x['conv'], self.j, x['c'], x['form'], x['n_h'], x['n_vh'], n_m, n_vm, svm)
        wk = wack_make(self.head, mem.pk, x['conv'], self.j, h, status, arrival) if wack else None
        self.wrecs.append(wrec1(mem, self.head.pk, x['conv'], mw, sig, self.endc_sig(mem.pk), wk, bit))
        return mem, wb, sig, h, status

    def finish(self, r=None, result=None):
        x = self.x; bc, _ = parse_beacon(beacon_json())
        if x['form'] == 1:
            x['r'] = round_rule(x['n_h'], x['full'], bc['P']) if r is None else r
            x['chain'] = CHASH; x['sigma_r'] = test_round(TKEY, x['r']) if x['r'] else bytes(48)
        d = d_of(x); x['result'] = int(decoy_of(d, t_p(x['e'], x['cal']))) if result is None else result
        return seal(x, self.head)


def cross(exe, outdir, name, rec, wrecs=None, share=None):
    """this file's verdict and EXE's on the same files: (py, cpp exit, cpp label, cpp text)"""
    os.makedirs(outdir, exist_ok=True)
    rp = os.path.join(outdir, name + '.exd'); open(rp, 'wb').write(rec)
    bp = os.path.join(outdir, 'beacon.json'); open(bp, 'wb').write(beacon_json())
    args = [exe, 'draw-verify' if 'mt-block' in os.path.basename(exe or '') else 'verify', rp, bp]   # round 618: mt-block's own command too
    wl = None
    if wrecs is not None:
        wp = os.path.join(outdir, name + '.wrecs'); open(wp, 'wb').write(b''.join(wrecs)); args.append(wp); wl, why = wrecs_parse(b''.join(wrecs)); assert wl is not None, why
    bc, _ = parse_beacon(beacon_json()); tb = None
    if share: ok, tb, why = parse_share(share); assert ok, why
    py = draw_verify(rec, bc, wl, tb)
    env = dict(os.environ); env.pop('MT_BLOCK_EXAM_SHARE', None)
    if share: env['MT_BLOCK_EXAM_SHARE'] = share
    if not exe: return py, None, None, ''
    r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env); t = r.stdout.decode('utf-8', 'replace')
    lab = 2 if 'label 2' in t else 1 if 'label 1' in t else 0
    return py, r.returncode, lab, t.strip().splitlines()[-1] if t.strip() else ''


def report(tag, name, want_exit, want_label, py, ce, cl, ct, res):
    ok_py = py['exit'] == want_exit and (want_label is None or py['label'] == want_label)
    ok_c = ce is None or (ce == want_exit and (want_label is None or cl == want_label))
    ok = ok_py and ok_c
    print('%s %s: python exit %d label %d (%s), draw_check exit %s label %s; want exit %d%s: %s' % (tag, name, py['exit'], py['label'], py['why'] or '; '.join(py['notes'][-1:]), ce, cl, want_exit,
          '' if want_label is None else ' label %d' % want_label, 'ok' if ok else 'WRONG'))
    if not ok and ct: print('   draw_check said: ' + ct)
    res.append(ok)


def sx3(exe, outdir):
    res = []
    for form in (1, 2):
        F = 'DW'[form - 1]
        C = Case(b'sx3-good-' + F.encode(), form=form); rec = C.finish()
        report('SX3', 'a good %s record, no WREC' % F, 0, 1, *cross(exe, outdir, 'good' + F, rec), res)
        x = C.x
        def flip(off, name, want):
            b = bytearray(rec); b[off] ^= 1; report('SX3', '%s, form %s' % (name, F), want, None, *cross(exe, outdir, name.replace(' ', '_') + F, bytes(b)), res)
        flip(5 + 32 + 8 + 8 + 16 + 32 + 1 + 3, 'one byte changed in s', 2)
        flip(5 + 32 + 8 + 8 + 16 + 32 + 1 + 32 + 3, 'one byte changed in c', 2)
        flip(len(rec) - 5, "one byte changed in the head's signature", 2)
        first = 261   # k at 5+32+8+8+16+32+1+32+32+4+4+8+8+8+48+2+1+1+2+4+4 = 260: the first full entry after it
        flip(first + 32 + 8 + 8 + 48 + 5, "one byte changed in a witness's sig_W", 2)
        flip(first + 32 + 8 + 8 + 5, "one byte changed in its sigma_vm", 6)
        flip(first + 32 + 8 + 8 + 48 + 64 + 1 + 4 + 140, 'one byte changed in its vote', 2)
    # records a lying head signs itself with (form D unless said)
    def lie(name, mk, want=3, share=None, form=1):
        C = Case(b'sx3-lie-' + name.encode(), form=form); rec = mk(C)
        report('SX3', name, want, None, *cross(exe, outdir, 'lie-' + name.replace(' ', '_'), rec, share=share), res)
    def st2_within(C): C.x['full'][0]['status'] = 2; return C.finish()
    lie('status 2 with n_m within the clamp', st2_within)
    def late_within(C): C.witness(b'late', status=3, arrival=4000); return C.finish()
    lie('late with its arrival within WIT_WAIT', late_within)
    def past_as_1(C): C.witness(b'far', n_m=C.x['n_h'] + 500, status=1); return C.finish()
    lie('n_m past the clamp marked 1', past_as_1)
    def j2(C):
        C2 = Case(C.tag + b'-j2', j=2); return C2.finish()
    lie('j = 2', j2)
    def r_not_max(C):
        C.witness(b'high', n_m=C.x['n_h'] + 90); bc, _ = parse_beacon(beacon_json())
        r = gridceil(max([C.x['n_h']] + [m_of(f, C.x['n_h'], 100) for f in C.x['full'] if f['n_m'] < C.x['n_h'] + 50]) + 30, 10); return C.finish(r=r)
    lie('r not the max', r_not_max)
    def r_off(C): bc, _ = parse_beacon(beacon_json()); return C.finish(r=round_rule(C.x['n_h'], C.x['full'], bc['P']) + 3)
    lie('r off the grid', r_off)
    def no_vote(C): C.x['full'][0]['vote'] = bytes(196); return C.finish()
    lie('a counted entry with no vote', no_vote)
    def pos0_p1(C): C.witness(b'p1', vote_pos0=C.x['p1']); return C.finish()
    lie("a counted entry whose vote's pos0 is p1", pos0_p1)
    def twice(C):
        mem = C.mem[0]; x = C.x; wb, sig = wit_make(mem, C.head.pk, x['conv'], 1, x['c'], x['form'], x['n_h'], x['n_vh'], x['n_h'] + 1, x['n_h'] - 5, test_round(TKEY, x['n_h'] - 5))
        x['full'].append({'key': mem.pk, 'n_m': x['n_h'] + 1, 'n_vm': x['n_h'] - 5, 'svm': test_round(TKEY, x['n_h'] - 5), 'sig_w': sig, 'status': 1, 'arrival': 300, 'vote': vote_make(mem, C.head.pk, x['conv'], 100, 8)})
        return C.finish()
    lie('one key listed twice', twice)
    def flipped(C): rec = C.finish(); C.x['result'] ^= 1; return resign(C.x, C.head)
    lie('the result flipped', flipped, want=4)
    def live(C): C.witness(b'live', n_vm=C.x['n_vh'] + 150, n_m=C.x['n_h'] + 151); return C.finish()
    lie('a W set holding a live proof', live, form=2)
    def bad_cal(C): C.x['cal'] = 1300; return C.finish()
    lie("a CAL the release's table does not give for the record's cell", bad_cal, share='150:50:50:5000:1000')
    C = Case(b'sx3-wrecs-D'); rec = C.finish(); report('SX3', 'a good D record with matching WRECs', 0, 2, *cross(exe, outdir, 'wrecsD', rec, C.wrecs), res)
    C = Case(b'sx3-wrecs-D2'); rec = C.finish(); x = C.x
    mw = m_w(C.head.pk, C.mem[0].pk, x['conv'], 1, b2b(32, b'another c'), x['form'], x['n_h'], x['n_vh'], x['n_h'] + 2, x['n_h'] - 5, test_round(TKEY, x['n_h'] - 5))
    sig = C.mem[0].sign(mw); se = endc_sig(C.head, C.mem[0].pk, x['conv'], 1, b2b(32, b'another c'), x['form'], x['n_h'], x['n_vh'])
    report('SX3', 'with one contradicting WREC (a T_ENDC signed over another c)', 7, None, *cross(exe, outdir, 'wrecsD2', rec, C.wrecs + [wrec1(C.mem[0], C.head.pk, x['conv'], mw, sig, se, None, 1)]), res)
    C = Case(b'sx3-wrecs-W', form=2); rec = C.finish(); report('SX3', 'a good W record with matching WRECs', 0, 1, *cross(exe, outdir, 'wrecsW', rec, C.wrecs), res)
    print('SX3: %d of %d as the design says' % (sum(res), len(res))); return all(res)


def sx40(exe, outdir):
    res = []
    def go(n, name, build, want_exit, want_label):
        C = Case(b'sx40-%d' % n); wrecs = build(C)
        rec = C.finish() if not isinstance(wrecs, tuple) else wrecs[0]
        wl = C.wrecs if wrecs is None else (wrecs[1] if isinstance(wrecs, tuple) else wrecs)
        report('SX40', '(%d) %s' % (n, name), want_exit, want_label, *cross(exe, outdir, 'sx40-%d' % n, rec, wl), res)
    go(1, 'a good D record, 3 counted witnesses, their kind-1 WRECs', lambda C: None, 0, 2)
    def no_wack(C): C.witness(b'nw', wack=False); return None
    go(2, 'a WREC with no T_WACK', no_wack, 0, 1)
    def bad_wack(C):
        C.witness(b'bw'); w = bytearray(C.wrecs[-1]); w[6 + 199 + 64 + 64 + 100] ^= 1; C.wrecs[-1] = bytes(w); return None
    go(3, 'one whose T_WACK does not verify', bad_wack, 0, 1)
    def st3(C): C.witness(b'late', arrival=7000); return None
    go(4, 'status 3', st3, 0, 1)
    def st5b1(C): C.witness(b'own1', stranger=False, bit=1); return None
    go(5, 'status 5 with bit 1', st5b1, 0, 1)
    def st5b0(C): C.witness(b'own0', stranger=False, bit=0); return None
    go(6, 'status 5 with bit 0', st5b0, 0, 2)
    for n, why in ((7, 1), (8, 2), (9, 3)):
        def k2(C, why=why): C.wrecs.append(wrec2(C.head.pk, key_of(b'k2-%d' % why).pk, C.x['conv'], why, 3, 40)); return None
        go(n, 'kind 2 why %d' % why, k2, 0, 1)
    def st2(C): C.witness(b'clamp', n_m=C.x['n_h'] + 400); return None
    go(10, 'a record holding a counted witness of status 2', st2, 0, 1)
    def bit0(C): C.witness(b'b0', bit=0); return None
    go(11, "a counted witness whose WREC's bit is 0", bit0, 0, 1)
    def st4good(C):
        mem, wb, sig, h, st = C.witness(b's4g', listed=False); x = C.x
        x['shorts'].append({'h': h, 'status': 4, 'arrival': 400}); C.wrecs[-1] = C.wrecs[-1][:6 + 199 + 64 + 64] + wack_make(C.head, mem.pk, x['conv'], 1, h, 4, 400) + C.wrecs[-1][6 + 199 + 64 + 64 + 110:]; return None
    go(12, 'a status 4 whose T_WIT verifies', st4good, 7, None)
    def st4bad(C): C.witness(b's4b', bad_svm=True); return None
    go(13, "a status 4 whose sigma_vm fails", st4bad, 0, 2)
    def other_c(C):
        x = C.x; m = C.mem[0]; oc = b2b(32, b'other c'); mw = m_w(C.head.pk, m.pk, x['conv'], 1, oc, x['form'], x['n_h'], x['n_vh'], x['n_h'] + 2, x['n_h'] - 5, test_round(TKEY, x['n_h'] - 5))
        C.wrecs.append(wrec1(m, C.head.pk, x['conv'], mw, m.sign(mw), endc_sig(C.head, m.pk, x['conv'], 1, oc, x['form'], x['n_h'], x['n_vh']), None, 1)); return None
    go(14, 'a T_ENDC signed over another c', other_c, 7, None)
    def wform(C):
        C2 = Case(b'sx40-15w', form=2); return (C2.finish(), C2.wrecs)
    go(15, 'a W record with matching WRECs', wform, 0, 1)
    go(16, 'no WREC', lambda C: [], 0, 1)
    def second(C):
        x = C.x; m = C.mem[0]; wb, sig = wit_make(m, C.head.pk, x['conv'], 1, x['c'], x['form'], x['n_h'], x['n_vh'], x['n_h'] + 3, x['n_h'] - 5, test_round(TKEY, x['n_h'] - 5))
        mw = m_w(C.head.pk, m.pk, x['conv'], 1, x['c'], x['form'], x['n_h'], x['n_vh'], x['n_h'] + 3, x['n_h'] - 5, test_round(TKEY, x['n_h'] - 5))
        C.wrecs.append(wrec1(m, C.head.pk, x['conv'], mw, sig, C.endc_sig(m.pk), None, 1)); return None
    go(17, "a WREC holding a member's second T_WIT (no T_WACK)", second, 0, 1)
    def refused(C): C.witness(b'rg', vote_pos0=C.x['p1'] - 2, vote_rows=8); return None
    go(18, "a counted witness's vote of answer 1's last step with refused guesses", refused, 0, 2)
    go(19, 'a device of two sessions with its one kind-1 WREC', lambda C: None, 0, 2)
    print('SX40: %d of %d as the design says' % (sum(res), len(res))); return all(res)


def sx36(exe, outdir):
    res = []
    def go(name, build, want_exit, want_label, verdict):
        C = Case(b'sx36-' + name.encode()); r = build(C)
        rec, wl = (r if isinstance(r, tuple) else (C.finish(), C.wrecs if r is None else r))
        py, ce, cl, ct = cross(exe, outdir, 'sx36-' + str(len(res)), rec, wl)
        report('SX36', '%s (%s)' % (name, verdict), want_exit, want_label, py, ce, cl, ct, res)
        if want_exit in (3, 4, 7) and not py['head_sig']: print('   WRONG: an unverified record must hold the head\'s signature'); res[-1] = False
    def left_out(C): C.witness(b'lo', listed=False, status=1); return None
    go('an acknowledged T_WIT left out', left_out, 7, None, 'unverified')
    def misclass(C):
        mem, wb, sig, h, st = C.witness(b'mc'); C.wrecs[-1] = C.wrecs[-1][:6 + 199 + 64 + 64] + wack_make(C.head, mem.pk, C.x['conv'], 1, h, 5, 400) + C.wrecs[-1][6 + 199 + 64 + 64 + 110:]; return None
    go('misclassed', misclass, 7, None, 'unverified')
    def r_ignores(C):
        C.witness(b'hi', n_m=C.x['n_h'] + 95); bc, _ = parse_beacon(beacon_json())
        r = gridceil(max([C.x['n_h']] + [m_of(f, C.x['n_h'], 100) for f in C.x['full'] if f['n_m'] < C.x['n_h'] + 50]) + 30, 10); return (C.finish(r=r), C.wrecs)
    go('acknowledged counted while r ignores it', r_ignores, 3, None, 'unverified')
    def late(C): C.witness(b'lt', arrival=6500); return None
    go('a late one acknowledged late and listed late', late, 0, 1, 'consistent, the label 1')
    def no_wack(C): C.witness(b'nw', wack=False); return None
    go('WRECs without a T_WACK', no_wack, 0, 1, 'the label 1')
    def unver(C): w = bytearray(C.wrecs[0]); w[6 + 199 + 3] ^= 1; return [bytes(w)] + C.wrecs[1:] + [C.wrecs[0]]
    go('WRECs that do not verify', unver, 0, 2, 'nothing')
    def s4good(C):
        mem, wb, sig, h, st = C.witness(b'g4', listed=False); C.x['shorts'].append({'h': h, 'status': 4, 'arrival': 400})
        C.wrecs[-1] = C.wrecs[-1][:6 + 199 + 64 + 64] + wack_make(C.head, mem.pk, C.x['conv'], 1, h, 4, 400) + C.wrecs[-1][6 + 199 + 64 + 64 + 110:]; return None
    go('a status 4 the ledger finds good', s4good, 7, None, 'unverified')
    def s4bad(C): C.witness(b'b4', bad_svm=True); return None
    go('one it finds bad', s4bad, 0, 2, 'nothing')
    def no_vote(C): C.x['full'][0]['vote'] = bytes(196); return None
    go('a listed witness with no counts and no vote', no_vote, 3, None, 'unverified')
    def refused(C): C.witness(b'rf', vote_pos0=C.x['p1'] - 3, vote_rows=8); return None
    go("one with no counts and its vote of answer 1's last step with 3 refused guesses", refused, 0, 2, 'nothing')
    def other_c(C):
        x = C.x; m = C.mem[1]; oc = b2b(32, b'oc'); mw = m_w(C.head.pk, m.pk, x['conv'], 1, oc, x['form'], x['n_h'], x['n_vh'], x['n_h'] + 2, x['n_h'] - 5, test_round(TKEY, x['n_h'] - 5))
        return C.wrecs + [wrec1(m, C.head.pk, x['conv'], mw, m.sign(mw), endc_sig(C.head, m.pk, x['conv'], 1, oc, x['form'], x['n_h'], x['n_vh']), None, 1)]
    go('a T_ENDC signed with another c', other_c, 7, None, 'unverified')
    def two_wack(C):
        x = C.x; m = C.mem[0]; f = [e for e in x['full'] if e['key'] == m.pk][0]; h = wit_hash(entry_wit(f, 1))
        mw = m_w(C.head.pk, m.pk, x['conv'], 1, x['c'], x['form'], x['n_h'], x['n_vh'], f['n_m'], f['n_vm'], f['svm'])
        return C.wrecs + [wrec1(m, C.head.pk, x['conv'], mw, f['sig_w'], C.endc_sig(m.pk), wack_make(C.head, m.pk, x['conv'], 1, h, 1, 401), 1)]
    go('two T_WACKs of one key for one j', two_wack, 7, None, 'unverified (U7)')
    def k2a(C): return C.wrecs + [wrec2(C.head.pk, key_of(b'k2a').pk, C.x['conv'], 1, 5, 10)]
    go('a kind-2 WREC of a member that answered steps of answer 1', k2a, 0, 1, 'the label 1')
    def k2b(C): return C.wrecs + [wrec2(C.head.pk, key_of(b'k2b').pk, C.x['conv'], 2, 2, C.x['p1'] + 30)]
    go('one of a member that joined in answer 2 and answered a step there', k2b, 0, 1, 'the label 1 (named)')
    def k2c(C): return C.wrecs + [wrec2(C.head.pk, key_of(b'k2c').pk, C.x['conv'], 1, 0, 0)]
    go('one of a member that answered no step', k2c, 0, 2, 'not applied')
    def socks(C):
        C2 = Case(b'sx36-socks', k=2, n_h=38999000, n_vh=38999000)
        rec = C2.finish(); return (rec, C2.wrecs + [wrec2(C2.head.pk, key_of(b'honest%d' % i).pk, C2.x['conv'], 1, 4, 20) for i in range(2)])
    go('a head that gave every honest stranger no T_ENDC, its two socks counted, n_h backdated', socks, 0, 1, 'the label 1 (every honest kind 2 applies)')
    def other_conv(C):
        C2 = Case(b'sx36-earlier', k=0); C2.head = C.head; C2.x['hk'] = C.head.pk
        for i in range(2): C2.witness(b'e%d' % i)
        C2.finish(); return C.wrecs + C2.wrecs
    go('a WREC of another conv beside this record', other_conv, 0, 2, 'not applied to this record')
    def reused(C):
        C2 = Case(b'sx36-reuse', k=0); C2.head = C.head; C2.x['hk'] = C.head.pk; C2.x['conv'] = C.x['conv']
        for i in range(2): C2.witness(b'r%d' % i)
        C2.finish(); return C.wrecs + C2.wrecs
    go('a head that reused one conv in two processes, each record with its own c', reused, 7, None, 'unverified (U1)')
    go('a replacement given no T_ENDC (no vote), absent from the record', lambda C: None, 0, 2, 'nothing')
    def noexd(C): rec = bytearray(C.finish()); rec[-3] ^= 1; return (bytes(rec), C.wrecs)
    go('an EXCLAIM with no verifying EXDRAW (draw-verify refuses: the economy\'s EXCLAIM stands on it)', noexd, 2, None, 'refused')
    def cls1(C): C.x['U'] = 1; return None
    go("a head's records claiming class 1 while its node's measure says class 4", cls1, 0, 2, "verified: the claim is the head's word")
    print('SX36 not built here, named: "a drawn decoy never claimed" and "a witness under another payee" are the economy\'s (G.30)')
    print('SX36: %d of %d as the design says' % (sum(res), len(res))); return all(res)


def sx35(exe):
    r = subprocess.run([exe, 'sx35'], stdout=subprocess.PIPE); lines = r.stdout.decode().split('\n'); bad = 0; n = 0
    ok, sh, _ = parse_share('150:50:50:5000:1000'); ok, tb, _ = parse_share('150:50:50:5000:' + ','.join(str(1000 + 75 * i) for i in range(40)))
    for ln in lines:
        f = ln.split()
        if not f: continue
        n += 1
        if f[0] == 'tp': want = t_p(int(f[1]), int(f[2])); got = int(f[3]); exact = min(U64, int(f[1]) * int(f[2]) * 2 ** 64 // ((1000 - int(f[1])) * 1000)) if int(f[1]) and int(f[2]) else 0
        elif f[0] == 'e': want = e_of(sh, int(f[1])); got = int(f[2]); exact = want
        elif f[0] == 'u': want = u_class(int(f[1])); got = int(f[2]); exact = want
        elif f[0] == 'g': want = gridceil(int(f[1]), 10); got = int(f[2]); exact = want
        elif f[0] == 'cell': want = cal_of(tb, int(f[1]), int(f[2])); got = int(f[3]); exact = want
        elif f[0] == 'b': want = cell_b(int(f[1])); got = int(f[2]); exact = want
        else: print('SX35 an unknown line: ' + ln); bad += 1; continue
        if got != want or got != exact or got > U64: bad += 1; print('SX35 WRONG: %s (python %d)' % (ln, want))
    print('SX35: %d values compared, %d differ (T_p never above 2^64 - 1; e at N none = 0 is 150)' % (n, bad)); return bad == 0 and n > 0


def sx2(d):
    gl = [ln.split() for ln in open(os.path.join(d, 'gen.txt'), encoding='utf-8') if ln.strip()]
    bc, why = parse_beacon(open(os.path.join(d, 'beacon.json'), 'rb').read()); assert bc, why
    ok, tb, _ = parse_share('150:50:50:5000:' + ','.join(str(1000 + 75 * i) for i in range(40)))
    bad = 0; stats = {'D': 0, 'W': 0, 'statuses': 0, 'thirds': 0}
    for g in gl:
        idx, form, dhex, r, result, th = g[0], int(g[1]), g[2], int(g[3]), int(g[4]), g[5]
        rec = open(os.path.join(d, 'rec-%s.exd' % idx), 'rb').read(); x, why = exd_parse(rec)
        if x is None: print('SX2 %s: does not parse (%s)' % (idx, why)); bad += 1; continue
        S = {'hk': x['hk'], 'conv': x['conv'], 'c': x['c'], 'j': 1, 'form': x['form'], 'n_h': x['n_h'], 'n_vh': x['n_vh']}
        want_full, want_short = [], []
        for ln in open(os.path.join(d, 'rec-%s.wits' % idx), encoding='utf-8'):
            f = ln.split()
            if not f: continue
            mk, wb = bytes.fromhex(f[0]), bytes.fromhex(f[1]); first, parked, stranger, arr, st_c, m_c = int(f[2]), int(f[3]), int(f[4]), int(f[5]), int(f[6]), int(f[7])
            st, m, _ = classify(S, {'mk': mk, 'first': bool(first), 'parked': bool(parked), 'stranger': bool(stranger), 'arrival': arr}, wb, bc, bc['P'])
            stats['statuses'] += 1
            if st != st_c or m != m_c: print('SX2 %s: status %d m %d, draw_check %d %d' % (idx, st, m, st_c, m_c)); bad += 1
            if 1 <= st <= 3: want_full.append((mk, st, arr))
            elif st >= 4: want_short.append((wit_hash(wb), st, arr))
        if sorted(want_full) != [(f['key'], f['status'], f['arrival']) for f in x['full']] or sorted(want_short) != [(q['h'], q['status'], q['arrival']) for q in x['shorts']]:
            print('SX2 %s: the entries differ from the statuses' % idx); bad += 1
        if form != x['form'] or (form == 1 and round_rule(x['n_h'], x['full'], bc['P']) != r) or x['r'] != r: print('SX2 %s: r' % idx); bad += 1
        if form == 1 and r % 10: print('SX2 %s: r off the grid' % idx); bad += 1
        dd = d_of(x)
        if dd.hex() != dhex: print('SX2 %s: d differs' % idx); bad += 1
        if int(decoy_of(dd, t_p(x['e'], x['cal']))) != result or x['result'] != result: print('SX2 %s: the result' % idx); bad += 1
        if ''.join('1' if third_of(dd, b) else '0' for b in range(len(th))) != th: print('SX2 %s: the thirds' % idx); bad += 1
        stats['thirds'] += len(th)
        V = draw_verify(rec, bc, None, tb)
        if V['exit'] != 0: print('SX2 %s: draw-verify exit %d (%s)' % (idx, V['exit'], V['why'])); bad += 1
        stats['DW'[form - 1]] += 1
    print('SX2: %d records (D %d, W %d), %d statuses, %d thirds recomputed; %d differ' % (len(gl), stats['D'], stats['W'], stats['statuses'], stats['thirds'], bad))
    return bad == 0 and len(gl) > 0


def main(a):
    if not a: print(__doc__ or 'see the head of draw_verify.py'); return 2
    if a[0] == 'verify':
        rec = open(a[1], 'rb').read(); bc = None; wl = None; tb = None
        if len(a) > 2 and a[2] != '-':
            bc, why = parse_beacon(open(a[2], 'rb').read())
            if bc is None: print('draw-verify: note: the beacon file does not check (%s)' % why)
        if len(a) > 3 and not a[3].startswith('--'):
            wl, why = wrecs_parse(open(a[3], 'rb').read())
            if wl is None: print('draw-verify: exit 1: not a wrecs file (%s)' % why); return 1
        if '--share' in a: ok, tb, why = parse_share(a[a.index('--share') + 1])
        V = draw_verify(rec, bc, wl, tb)
        for n in V['notes']: print('draw-verify: note: ' + n)
        print(('draw-verify: holds: label %d; decoy %s' % (V['label'], 'yes' if V['decoy'] else 'no')) if V['exit'] == 0 else 'draw-verify: exit %d: %s' % (V['exit'], V['why']))
        return V['exit']
    out = a[a.index('--out') + 1] if '--out' in a else os.path.join(os.environ.get('TEMP', '.'), 'draw_verify_out')
    if a[0] == '--sx2': return 0 if sx2(a[1]) else 1
    if a[0] == '--sx3': return 0 if sx3(a[1], out) else 1
    if a[0] == '--sx35': return 0 if sx35(a[1]) else 1
    if a[0] == '--sx36': return 0 if sx36(a[1], out) else 1
    if a[0] == '--sx40': return 0 if sx40(a[1], out) else 1
    print('draw_verify.py: unknown command'); return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
