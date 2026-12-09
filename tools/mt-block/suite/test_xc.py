# Round 972 (docs/block-layer-spec.md 8l.9, 8l.2): the exams' items handed to the node, mt-block v2.239. WRITTEN IN ROUND 972 AND
# NOT RUN YET (every trial is gathered at the end): the first run of each case is its own trial, and a case that fails then may be
# the case's fault. No model, no socket, no card: every case is the binary's own test one-shot `mt-block xc ...` on files this
# file writes (CUDA_VISIBLE_DEVICES=-1 on every process all the same), except XC5w, which reads a folder an earlier run left.
# The records are built here byte by byte with signatures of filler bytes: the claim's maker judges a record's form and its
# counts, never a signature (the ledger's draw verifier does, and is not this file's subject).
#   XC1   `xc claim` on a record with an outcome part (one full witness, one channel, two members PASS and FAIL): the file's
#         frame, hash, name, epoch's folder, tag 1, form 0, and the item byte for byte this file's own EXCLAIM
#   XC2   the maker's refusals: no outcome part (XC2a), verdicts that are not the outcome's counts (XC2b), a member twice (XC2c),
#         a draw that gave no exam (XC2d): exit 1, its reason, no file
#   XC3   the switch unset: exit 2, no file, the one-shot says so
#   XC4   a record of four full witnesses: written whole (1,925 bytes), the line of the 1,756 bytes; three: no such line (1,564)
#   XC5   `xc wrec` on a kind-2 WREC with an `xkey` line: a form 1 file of 87 + 48 bytes that holds no run of the head's key,
#         opened by `xc open` with the secret to the same WREC, not opened by another secret; without the line (XC5n): exit 1,
#         no file, the line said
#   XC5w  --after FOLDER SECRETHEX: the same check on the files a real witnessing member left (a member of test_exams.py's SX6
#         run started with MT_BLOCK_ECONOMY=1 and MT_BLOCK_ECONOMY_DIR=FOLDER, its rules.txt holding the xkey of SECRETHEX)
#   WC10  a count's time against its own epoch (8l.2): a suite cannot steer a member's clock to a midnight, so this case reads
#         the binary's selftest line of round 972, whose fixed clocks are the check, and says so
#   python tools/mt-block/suite/test_xc.py [--exe .../mt-block-r972.exe] [--only XC1,XC5] [--after FOLDER SECRETHEX]
import argparse, hashlib, os, struct, subprocess, sys, time

TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, 'llama.cpp-mt-r952', 'mt-block-r972.exe'))
ap.add_argument('--only', default='')
ap.add_argument('--out', default=os.path.join(TREE, 'results', 'r972', 'xc-' + time.strftime('%H%M%S')))
ap.add_argument('--after', nargs=2, metavar=('FOLDER', 'SECRETHEX'))
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.out = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.out)
os.makedirs(ARGS.out, exist_ok=True)
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []
def log(*x):
    s = ' '.join(str(y) for y in x); print(s, flush=True)
    with open(os.path.join(ARGS.out, 'suite.log'), 'a', encoding='utf-8', newline='\n') as f: f.write(s + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-6s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(n): return os.path.join(ARGS.out, n)
def clean_env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MT_BLOCK_') or k.startswith('MTL_'): e.pop(k)
    e['CUDA_VISIBLE_DEVICES'] = '-1'; e.update(extra or {}); return e
def xc(args, env=None):
    r = subprocess.run([ARGS.exe, 'xc'] + args, capture_output=True, text=True, timeout=120, env=clean_env(env))
    return r.returncode, r.stdout, r.stderr
def b2b(n, m): return hashlib.blake2b(m, digest_size=n).digest()
def le(v, n): return int(v).to_bytes(n, 'little')
CLUSTER, POOL = '11' * 32, '22' * 32

# ---- a record as mt-draw.h writes it: the draw part DNXD6 (327 + 361 a full witness) and the outcome part DNXO3 (109 + 2 a block)
HEAD = bytes(range(0x80, 0xa0))                     # the record's head key (32 filler bytes: no signature is judged here)
def record(full, result_byte=1, counts=(1, 1, 0), with_out=True, t_ms=None):
    s = b'\x05' * 32; c = b2b(32, b'DNILE-EXC2' + s); t_ms = int(time.time() * 1000) if t_ms is None else t_ms
    b = b'DNXD6' + HEAD + le(t_ms, 8) + b'\x21' * 8 + b'\x0c' * 16 + bytes(32) + b'\x02' + s + c + le(1, 4) + le(300, 4) + le(39000002, 8) + le(39000000, 8) + le(0, 8) + bytes(48)
    b += le(150, 2) + b'\x01' + b'\x03' + le(1000, 2) + le(0, 4) + le(0, 4) + bytes([full])
    for i in range(full): b += bytes([0x40 + i]) * 32 + le(39000003, 8) + le(0, 8) + bytes(48) + b'\x07' * 64 + b'\x01' + le(400, 4) + b'\x08' * 196
    b += b'\x00' + bytes([result_byte]) + b'\x09' * 64
    assert len(b) == 327 + 361 * full
    if with_out:
        o = b'DNXO3' + c[:16] + b'\x31' * 8 + le(39000040, 8) + le(3, 2) + b'\x01' + b'\x01' + b'\x01' + b'\x01\x01' + bytes(counts) + b'\x0a' * 64
        assert len(o) == 111; b += o
    return b, t_ms // 86400000
def exclaim(rec, channels, verdicts):   # economy-protocol-spec 18.1: "DNXC1" | type 1 | len | the record | j | channels | x | (key hash 16 | verdict)
    b = b'DNXC1' + b'\x01' + le(len(rec), 2) + rec + bytes([len(channels)]) + b''.join(channels) + bytes([len(verdicts)])
    for k, v in verdicts: b += b2b(16, k) + bytes([v])
    return b
def frame(path):   # a claims' file -> its fields, or {'bad': why}
    b = open(path, 'rb').read()
    if len(b) < 13 + 1 + 32 or b[:5] != b'DNXI1': return {'bad': 'its magic or its size'}
    ep, = struct.unpack('<I', b[5:9]); ln, = struct.unpack('<H', b[11:13])
    if len(b) != 13 + ln + 32: return {'bad': 'its length'}
    if b2b(32, b[:-32]) != b[-32:]: return {'bad': 'its hash'}
    return {'epoch': ep, 'tag': b[9], 'form': b[10], 'body': b[13:13 + ln], 'raw': b}
def files(d):
    out = []
    for root, _, fs in os.walk(os.path.join(d, 'claims')):
        for f in fs: out.append(os.path.join(root, f))
    return sorted(out)
def name_of(tag, plain): return b2b(32, bytes([tag]) + plain)[:16].hex() + '.xc'
def folder(tag, xkey=None):
    d = F(tag + '-econ'); os.makedirs(d, exist_ok=True)
    lines = ['# written by test_xc.py', 'net %s %s' % (CLUSTER, POOL)] + (['xkey %s' % xkey] if xkey else [])
    open(os.path.join(d, 'rules.txt'), 'w', newline='\n').write('\n'.join(lines) + '\n'); return d
def econ(d): return {'MT_BLOCK_ECONOMY': '1', 'MT_BLOCK_ECONOMY_DIR': d}
def put(n, b): open(F(n), 'wb').write(b); return F(n)
M1, M2, CH1 = b'\x61' * 32, b'\x62' * 32, b'\x51' * 16
V2 = '%s:1,%s:2' % (M1.hex(), M2.hex())

if want('XC1'):
    d = folder('XC1'); rec, ep = record(1); rc, so, se = xc(['claim', put('XC1.rec', rec), V2, CH1.hex()], econ(d)); fs = files(d)
    mine = exclaim(rec, [CH1], [(M1, 1), (M2, 2)]); x = frame(fs[0]) if len(fs) == 1 else {'bad': '%d files' % len(fs)}
    ok = rc == 0 and 'bad' not in x and x['tag'] == 1 and x['form'] == 0 and x['epoch'] == ep and x['body'] == mine and os.path.basename(fs[0]) == name_of(1, mine) \
        and os.path.basename(os.path.dirname(fs[0])) == str(ep) and 'XC claim: written' in so and 'over the 1,756' not in so and not [f for f in fs if f.endswith('.tmp')]
    rc2, so2, se2 = xc(['open', fs[0]]) if len(fs) == 1 else (9, '', '')
    ok = ok and rc2 == 0 and so2.split()[:8] == ['epoch', str(ep), 'tag', '1', 'form', '0', 'len', str(len(mine))] and so2.split()[-1] == mine.hex()
    result('XC1', ok, 'exit %s; %s; its item %s this file\'s EXCLAIM (%d bytes); xc open exit %s' % (rc, x.get('bad', 'frame, hash, tag 1, form 0, epoch %s' % x.get('epoch')), 'is' if x.get('body') == mine else 'IS NOT', len(mine), rc2))

def refuse(case, rec, verdicts, word):
    d = folder(case); rc, so, se = xc(['claim', put(case + '.rec', rec), verdicts, CH1.hex()], econ(d))
    result(case, rc == 1 and word in se and not files(d), 'exit %s; said: %s; files %d' % (rc, se.strip()[:160], len(files(d))))
if want('XC2a'): refuse('XC2a', record(1, with_out=False)[0], V2, 'no outcome part')
if want('XC2b'): refuse('XC2b', record(1)[0], '%s:1,%s:1' % (M1.hex(), M2.hex()), "not its outcome part's counts")
if want('XC2c'): refuse('XC2c', record(1)[0], '%s:1,%s:2' % (M1.hex(), M1.hex()), 'named twice')
if want('XC2d'): refuse('XC2d', record(1, result_byte=0)[0], V2, 'gave no exam')

if want('XC3'):
    d = folder('XC3'); rc, so, se = xc(['claim', put('XC3.rec', record(1)[0]), V2, CH1.hex()], {'MT_BLOCK_ECONOMY_DIR': d})   # the folder named, the switch unset
    rc2, so2, se2 = xc(['wrec', put('XC3.wrec', b'DNWR3\x02' + HEAD + M1 + b'\x21' * 8 + b'\x01' + le(7, 4) + le(0, 4))], {'MT_BLOCK_ECONOMY_DIR': d})
    result('XC3', rc == 2 and rc2 == 2 and 'nothing written' in se and 'nothing written' in se2 and not files(d), 'exits %s %s; said: %s; files %d' % (rc, rc2, se.strip()[:160], len(files(d))))

if want('XC4'):
    d = folder('XC4'); r4, ep = record(4, counts=(1, 0, 0)); r3, _ = record(3, counts=(1, 0, 0)); v1 = '%s:1' % M1.hex()
    rc4, so4, se4 = xc(['claim', put('XC4-4.rec', r4), v1, CH1.hex()], econ(d)); rc3, so3, se3 = xc(['claim', put('XC4-3.rec', r3), v1, CH1.hex()], econ(d))
    c4, c3 = exclaim(r4, [CH1], [(M1, 1)]), exclaim(r3, [CH1], [(M1, 1)]); got = {os.path.basename(f): frame(f) for f in files(d)}
    ok = rc4 == 0 and rc3 == 0 and len(c4) == 1925 and len(c3) == 1564 and got.get(name_of(1, c4), {}).get('body') == c4 and got.get(name_of(1, c3), {}).get('body') == c3 and len(got) == 2 \
        and 'XC claim: 1925 bytes: over the 1,756 a bundle carries today' in so4 and 'over the 1,756' not in so3
    result('XC4', ok, 'exits %s %s; %d files; four witnesses: %d bytes written whole %s, its line %s; three: %d bytes, no line %s' % (rc4, rc3, len(got), len(c4), got.get(name_of(1, c4), {}).get('body') == c4, 'over the 1,756' in so4, len(c3), 'over the 1,756' not in so3))

def wrec_checks(path, secret_hex, other_hex):   # one witness's file -> (ok, what)
    x = frame(path)
    if 'bad' in x: return False, x['bad']
    rc, so, se = xc(['open', path, secret_hex]); w = so.split()
    if rc != 0 or len(w) != 10 or w[8] != 'item': return False, 'xc open exit %s: %s %s' % (rc, so[:120], se[:120])
    plain = bytes.fromhex(w[9]); kind = plain[5] if len(plain) > 5 else 0
    form_ok = plain[:5] == b'DNWR3' and ((kind == 1 and len(plain) == 448) or (kind == 2 and len(plain) == 87))
    hk = plain[6:38] if kind == 2 else None   # a kind-2 WREC's head key; a kind-1 holds its head's signed message, whose every 32-byte run is searched below
    runs = [plain[i:i + 32] for i in range(6, len(plain) - 31)] if kind == 1 else [hk]
    hidden = not any(r in x['raw'] for r in runs)
    rc2, so2, se2 = xc(['open', path, other_hex])
    ok = form_ok and x['tag'] == 2 and x['form'] == 1 and len(x['body']) == len(plain) + 48 and hidden and os.path.basename(path) == name_of(2, plain) and rc2 == 1 and 'item' not in so2.split()
    return ok, 'tag %d form %d, %d sealed bytes for a kind-%d WREC of %d; no 32-byte run of the WREC readable in the file: %s; its name the item\'s: %s; another secret: exit %s' % (x['tag'], x['form'], len(x['body']), kind, len(plain), hidden, os.path.basename(path) == name_of(2, plain), rc2)

if want('XC5') or want('XC5n'):
    sec, other = os.urandom(32).hex(), os.urandom(32).hex(); rcp, pub, _ = xc(['pub', sec]); pub = pub.strip()
    wrec = b'DNWR3\x02' + HEAD + M1 + b'\x21' * 8 + b'\x01' + le(7, 4) + le(0, 4); assert len(wrec) == 87
    if want('XC5'):
        d = folder('XC5', pub); rc, so, se = xc(['wrec', put('XC5.wrec', wrec)], econ(d)); fs = files(d)
        ok, what = wrec_checks(fs[0], sec, other) if len(fs) == 1 else (False, '%d files' % len(fs))
        ok = ok and rcp == 0 and len(pub) == 64 and rc == 0 and 'XC wrec: written' in so and os.path.basename(os.path.dirname(fs[0])) == str(int(time.time()) // 86400)
        result('XC5', ok, 'exit %s; %s' % (rc, what))
    if want('XC5n'):
        d = folder('XC5n'); rc, so, se = xc(['wrec', put('XC5n.wrec', wrec)], econ(d))
        result('XC5n', rc == 1 and 'XC wrec: not handed to the node (' in so and 'kept in memory alone' in so and not files(d), 'exit %s; said: %s; files %d' % (rc, so.strip()[:200], len(files(d))))

if ARGS.after and want('XC5w'):
    fs = [f for f in files(ARGS.after[0]) if f.endswith('.xc')]; other = os.urandom(32).hex(); bad = []; n2 = 0
    for f in fs:
        x = frame(f)
        if x.get('tag') != 2: continue
        n2 += 1; ok, what = wrec_checks(f, ARGS.after[1], other)
        if not ok: bad.append('%s: %s' % (os.path.basename(f), what))
    result('XC5w', n2 > 0 and not bad, '%d files, %d of tag 2; %s' % (len(fs), n2, '; '.join(bad)[:600] if bad else 'each sealed, opened to a WREC, no run of it readable'))

if want('WC10'):
    r = subprocess.run([ARGS.exe, 'selftest'], capture_output=True, text=True, timeout=600, env=clean_env()); line = next((l for l in r.stdout.splitlines() if 'selftest (round 972)' in l), '')
    if 'THE PAY PATH IS' in line: log('WC10   VOID  this binary is the public form: no count is read in it (%s)' % line[-120:])
    else: result('WC10', line.rstrip().endswith(' ok') and 'timed more than ten minutes outside it dropped at a member and one inside kept' in line and "a count's time against its own epoch (8 cases)" in line,
                 'the selftest\'s fixed clocks are this case\'s check (no suite steers a clock to a midnight): its line %s' % ('ends ok' if line.rstrip().endswith(' ok') else 'MISSING or WRONG'))

bad = [n for n, ok in RESULTS if not ok]
log('%d cases, %d passed%s' % (len(RESULTS), len(RESULTS) - len(bad), (', failed: ' + ' '.join(bad)) if bad else ''))
sys.exit(1 if bad else 0)
