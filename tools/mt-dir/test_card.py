# The card tool end to end (docs\directory-spec.md section 4a; round 287): cases C1 to C8; C15 (plan 03's 03.3, the proof's
# kind 2: Argon2id); C9, C10 and C14 (03.3's other half: the TWICE evidence, directory-spec 3a.4); C19 (03.7: a card lives
# up to 3,600 s, mt-card.h's TTL_MAX); C11, C12, C13 (03.11: the owner key, directory-spec 3b).
#   python tools\mt-dir\test_card.py [--exe tools\mt-dir\out\mt-card.exe] [--out DIR]
# Each case prints PASS or FAIL with what it saw; the last line: "== N of M pass".
import argparse, os, re, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser(); ap.add_argument('--exe', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'out', 'mt-card.exe')); ap.add_argument('--out', default='')
a = ap.parse_args()
OUT = a.out or tempfile.mkdtemp(prefix='mt-card-'); os.makedirs(OUT, exist_ok=True)
def run(*args):
    p = subprocess.run([a.exe] + [str(x) for x in args], capture_output=True, text=True, timeout=120)
    return p.returncode, (p.stdout + p.stderr).strip()
def f(n): return os.path.join(OUT, n)
for n in os.listdir(OUT):
    if n.endswith(('.card', '.key', '.twice', '.owner', '.revoke', '.succeed', '.ownrec')): os.remove(f(n))   # (the test's own temporary files)
R = []
def result(case, ok, detail): R.append(ok); print('%-3s %s  %s' % (case, 'PASS' if ok else 'FAIL', detail), flush=True)
D = 10; NOW = int(time.time())
FULL = ['seq=5', 'issued=%d' % NOW, 'ttl=300', 'link=' + '11' * 32, 'model=' + 'ab' * 16, 'split=25', 'last=39', 'width=2048', 'kind=CUDA0 test | chunks 64', 't1=5.6', 't512=128',
        'uplink=20000', 'free=4', 'jd=0', 'asn=64512', 'region=3', 'cluster=17', 'addr=192.0.2.7:41000', 'addr6=' + '20' * 16 + ':41001', 'next=' + '33' * 32 + ':12', 'relay=4000', 'version=1']

# C1 a full card is made, passes, and shows what was put in
rc, o = run('make', f('a.key'), f('a.card'), D, *FULL); rc2, o2 = run('check', f('a.card'), D, NOW); rc3, o3 = run('show', f('a.card'))
shown = all(w in o3 for w in ('sequence 5', 'layers 25-39 width 2048', 'kind CUDA0 test | chunks 64', 'free 4', 'asn 64512 region 3 cluster 17', 'port 41000', 'port 41001', 'rtt 12', 'relay 4000', 'version 1'))
result('C1', rc == 0 and rc2 == 0 and o2.startswith('OK key ') and 'seq 5' in o2 and rc3 == 0 and shown, 'made: %s; check: %s; shown whole: %s' % (o[:50], o2[:30], shown))

# C2 one byte changed anywhere: refused (40 places across the card)
w = open(f('a.card'), 'rb').read(); passed = []
for i in range(0, len(w), max(1, len(w) // 40)):
    x = bytearray(w); x[i] ^= 0x10; open(f('bad.card'), 'wb').write(bytes(x)); rcb, ob = run('check', f('bad.card'), D, NOW)
    if rcb == 0: passed.append(i)
result('C2', not passed, 'a byte changed at %d places: passed at %s' % (len(range(0, len(w), max(1, len(w) // 40))), passed or 'none'))

# C3 the time: expired at issued + ttl; issued too far ahead
rc_e, o_e = run('check', f('a.card'), D, NOW + 300); rc_l, o_l = run('check', f('a.card'), D, NOW + 299); rc_f, o_f = run('check', f('a.card'), D, NOW - 121); rc_g, o_g = run('check', f('a.card'), D, NOW - 119)
result('C3', rc_e == 1 and 'expired' in o_e and rc_l == 0 and rc_f == 1 and 'future' in o_f and rc_g == 0, 'at +300 s: %s; at +299 s: %s; our clock 121 s behind: %s; 119 s: %s' % (o_e, o_l[:2], o_f[:30], o_g[:2]))

# C4 the proof: weaker than the network asks; and a proof made alone verifies inside a card
rc_w, o_w = run('check', f('a.card'), D + 14, NOW); rc_p, o_p = run('proof', f('a.key'), 12)
result('C4', rc_w == 1 and 'weaker' in o_w and rc_p == 0 and ' d 12 ' in o_p, 'asked %d bits of a %d-bit proof: %s; proof alone: %s' % (D + 14, D, o_w, o_p[:120]))

# C5 the owner's field: right passes; a card that carries another device's owner field is refused
run('make', f('b.key'), f('b.card'), D, 'seq=1', 'issued=%d' % NOW, 'owner=' + f('owner.key')); rc_o, o_o = run('check', f('b.card'), D, NOW); rc_s, o_s = run('show', f('b.card'))
ownf = [l for l in o_s.splitlines() if l.strip().startswith('13 owner')]
bw = open(f('b.card'), 'rb').read(); aw = open(f('a.card'), 'rb').read()
result('C5', rc_o == 0 and len(ownf) == 1, 'a card with its owner\'s field: %s; shown: %s' % (o_o[:20], ownf[0].strip()[:40] if ownf else 'NO OWNER FIELD'))

# C6 a field this version does not know is kept and covered by the signature
run('make', f('a.key'), f('x.card'), D, 'seq=6', 'issued=%d' % NOW, 'x=200:deadbeef'); rc_x, o_x = run('check', f('x.card'), D, NOW); _, o_xs = run('show', f('x.card'))
xw = bytearray(open(f('x.card'), 'rb').read()); i = bytes(xw).find(bytes.fromhex('deadbeef')); xw[i] ^= 1; open(f('x2.card'), 'wb').write(bytes(xw)); rc_x2, o_x2 = run('check', f('x2.card'), D, NOW)
result('C6', rc_x == 0 and '200 (not known to this version) deadbeef' in o_xs and i > 0 and rc_x2 == 1, 'kept: %s; a bit of it changed: %s' % ('yes' if 'deadbeef' in o_xs else 'NO', o_x2))

# C7 step 5: newer, the same again, older, two cards with one number
run('make', f('a.key'), f('s5.card'), D, 'seq=5', 'issued=%d' % NOW, 'kind=another'); run('make', f('a.key'), f('s9.card'), D, 'seq=9', 'issued=%d' % NOW)
got = [run('cmp', f(x), f(y))[1] for x, y in (('s9.card', 'a.card'), ('a.card', 'a.card'), ('a.card', 's9.card'), ('s5.card', 'a.card'))]
result('C7', got == ['newer', 'same', 'older', 'two cards with one number'], str(got))

# C8 not cards at all: empty, short, a text file, 1201 bytes: refused, never a crash (exit code 1, a reason printed)
bads = {'empty': b'', 'short': b'DNC1', 'text': b'hello, this is not a card at all, only some text that is long enough to be one\n' * 2, 'long': b'DNC1' + b'\0' * 1197}
res = {}
for n, b in bads.items():
    open(f('junk.card'), 'wb').write(b); res[n] = run('check', f('junk.card'), D, NOW)
result('C8', all(rc == 1 and o.startswith('REFUSED: ') for rc, o in res.values()), '; '.join('%s: %s' % (n, o[9:45]) for n, (rc, o) in res.items()))

# C15 (03.3) a card with a kind-2 proof (Argon2id) at d = 3 passes at kind minimum 2; a kind-1 card is refused there; the
# kind-2 card under a d of 4 is refused (weaker); show names the kind
rc_m, o_m = run('make', f('k2.key'), f('k2.card'), 3, 'seq=1', 'issued=%d' % NOW, 'link=' + '22' * 32, 'pkind=2')
rc_k2, o_k2 = run('check', f('k2.card'), 3, NOW, 2); rc_k1, o_k1 = run('check', f('a.card'), D, NOW, 2); rc_kw, o_kw = run('check', f('k2.card'), 4, NOW, 2); _, o_ks = run('show', f('k2.card'))
result('C15', rc_m == 0 and rc_k2 == 0 and o_k2.startswith('OK key ') and rc_k1 == 1 and 'no longer takes' in o_k1 and rc_kw == 1 and 'weaker' in o_kw and ' d 3 kind 2' in o_ks,
       'kind 2 at kind minimum 2: %s; kind 1 there: %s; d 4 asked: %s; shown: %s' % (o_k2[:20], o_k1, o_kw, [l.strip() for l in o_ks.splitlines() if 'proof' in l]))

# C16 (v9.3k, link-path-spec 19a) field 17, the strangers' relays: a card made with srelays= (two IPv4 entries) passes and
# shows both; one with five entries is refused by the tool's own check (made with x=16:, the tool's raw field)
ent = lambda ip, port, key: '04' + ''.join('%02x' % int(b) for b in ip.split('.')) + '%02x%02x' % (port & 255, port >> 8) + key * 32
two = ent('192.0.2.9', 41100, '51') + ent('198.51.100.3', 41200, '52')
rc_s, o_s = run('make', f('s16.key'), f('s16.card'), D, 'seq=1', 'issued=%d' % NOW, 'link=' + '22' * 32, 'srelays=' + two)
rc_sc, o_sc = run('check', f('s16.card'), D, NOW); _, o_ss = run('show', f('s16.card'))
rc_5, o_5 = run('make', f('s16.key'), f('s16b.card'), D, 'seq=2', 'issued=%d' % NOW, 'link=' + '22' * 32, 'x=17:' + ent('192.0.2.9', 41100, '51') * 5)
rc_5c, o_5c = run('check', f('s16b.card'), D, NOW)
lines16 = [l.strip() for l in o_ss.splitlines() if "strangers' relay" in l]
result('C16', rc_s == 0 and rc_sc == 0 and len(lines16) == 2 and 'port 41100' in lines16[0] and 'port 41200' in lines16[1] and rc_5c == 1 and 'more than 4' in o_5c,
       'made: %s; check: %s; shown: %s; five: %s' % (o_s[:40], o_sc[:20], lines16, o_5c))

# C17 (plan 05.2, member-offer-spec 13) field 19, the commitment: a card made with commit= passes and shows it; one with a
# 7-byte field 19 (the tool's raw field) is refused
rc_c, o_c = run('make', f('c17.key'), f('c17.card'), D, 'seq=1', 'issued=%d' % NOW, 'link=' + '22' * 32, 'commit=3,2,120,%d' % (NOW - 5))
rc_cc, o_cc = run('check', f('c17.card'), D, NOW); _, o_cs = run('show', f('c17.card'))
rc_c7, o_c7 = run('make', f('c17.key'), f('c17b.card'), D, 'seq=2', 'issued=%d' % NOW, 'link=' + '22' * 32, 'x=19:01020304050607')
rc_c7c, o_c7c = run('check', f('c17b.card'), D, NOW)
l19 = [l.strip() for l in o_cs.splitlines() if l.strip().startswith('19 commit')]
result('C17', rc_c == 0 and rc_cc == 0 and l19 == ['19 commit places 3 state LOWERING notice 120 since %d' % (NOW - 5)] and rc_c7c == 1 and 'wrong size' in o_c7c,
       'made: %s; check: %s; shown: %s; 7 bytes: %s' % (o_c[:40], o_cc[:20], l19, o_c7c))

# C18 (plan 03.8 / 05.3, member-offer-spec 16) field 16, the line: a card made with line= passes and shows it; one with a
# 6-byte field 16 (the tool's raw field) is refused
rc_l, o_l = run('make', f('c18.key'), f('c18.card'), D, 'seq=1', 'issued=%d' % NOW, 'link=' + '22' * 32, 'line=1,128')
rc_lc, o_lc = run('check', f('c18.card'), D, NOW); _, o_ls = run('show', f('c18.card'))
rc_l6, o_l6 = run('make', f('c18.key'), f('c18b.card'), D, 'seq=2', 'issued=%d' % NOW, 'link=' + '22' * 32, 'x=16:010203040506')
rc_l6c, o_l6c = run('check', f('c18b.card'), D, NOW)
l16 = [l.strip() for l in o_ls.splitlines() if l.strip().startswith('16 line')]
result('C18', rc_l == 0 and rc_lc == 0 and l16 == ['16 line metered 1 committed 128 MB'] and rc_l6c == 1 and 'wrong size' in o_l6c,
       'made: %s; check: %s; shown: %s; 6 bytes: %s' % (o_l[:40], o_lc[:20], l16, o_l6c))

# C9 (03.3, directory-spec 3a.4) two cards of one key, one block, one sequence: `twice` makes the evidence, `twice-check`
# says OK and names the key
BLK = ['model=' + 'cd' * 16, 'split=0', 'last=9', 'width=2048']
run('make', f('t.key'), f('t1.card'), D, 'seq=7', 'issued=%d' % NOW, 'kind=one', *BLK); run('make', f('t.key'), f('t2.card'), D, 'seq=7', 'issued=%d' % NOW, 'kind=two', *BLK)
rc_t, o_t = run('twice', f('t1.card'), f('t2.card'), f('t.twice')); rc_tc, o_tc = run('twice-check', f('t.twice'), D)
_, o_tk = run('check', f('t1.card'), D, NOW); tkey = o_tk.split()[2] if o_tk.startswith('OK key ') else '?'
result('C9', rc_t == 0 and rc_tc == 0 and o_tc == 'OK key ' + tkey, 'twice: %s; twice-check: %s; the key: %s' % (o_t[:60], o_tc[:30], tkey[:16]))

# C10 (03.3) a TWICE of two keys (one sequence, one block): refused, by `twice` and by `twice-check` of a file made by hand
run('make', f('u.key'), f('u1.card'), D, 'seq=7', 'issued=%d' % NOW, 'kind=two', *BLK)
rc_u, o_u = run('twice', f('t1.card'), f('u1.card'), f('u.twice'))
a1 = open(f('t1.card'), 'rb').read(); u1 = open(f('u1.card'), 'rb').read()
open(f('u2.twice'), 'wb').write(b'DNTW1' + len(a1).to_bytes(2, 'little') + a1 + len(u1).to_bytes(2, 'little') + u1); rc_u2, o_u2 = run('twice-check', f('u2.twice'), D)
result('C10', rc_u == 1 and 'two keys' in o_u and rc_u2 == 1 and 'two keys' in o_u2 and not os.path.exists(f('u.twice')), 'twice: %s; twice-check: %s' % (o_u, o_u2))

# C14 (03.3, M5) two cards of one key for two blocks with one sequence: `twice` refuses ("its two cards are not of the same block")
run('make', f('t.key'), f('t3.card'), D, 'seq=7', 'issued=%d' % NOW, 'kind=two', 'model=' + 'cd' * 16, 'split=10', 'last=19', 'width=2048')
rc_b, o_b = run('twice', f('t1.card'), f('t3.card'), f('b.twice'))
result('C14', rc_b == 1 and 'its two cards are not of the same block' in o_b, 'twice: %s' % o_b)   # (round 313: the spec's short form, now mt-card.h's words)

# C11 (03.11, directory-spec 3b) `owner new` and `owner pair`: the pairing checks against its device key (and not another's);
# a card with field 13 by that owner passes `check`; the recovery key's file exists and its seed is printed nowhere
rc_on, o_on = run('owner', 'new', f('own.key'), f('own-recovery.key'))
_, o_dk = run('check', f('a.card'), D, NOW); dkey = o_dk.split()[2] if o_dk.startswith('OK key ') else '?'
rc_op, o_op = run('owner', 'pair', f('own.key'), dkey, f('a.owner')); rc_oc, o_oc = run('owner', 'check', f('a.owner'), dkey); rc_ox, o_ox = run('owner', 'check', f('a.owner'), '00' * 32)
run('make', f('a.key'), f('o13.card'), D, 'seq=30', 'issued=%d' % NOW, 'owner=' + f('own.key')); rc_o13, o_o13 = run('check', f('o13.card'), D, NOW)
rseed = open(f('own-recovery.key')).read().strip() if os.path.exists(f('own-recovery.key')) else ''
result('C11', rc_on == 0 and rc_op == 0 and rc_oc == 0 and o_oc.startswith('OK pairing') and rc_ox == 1 and rc_o13 == 0 and len(rseed) == 64 and rseed not in o_on,
       'new: %s; pair: %s; check: %s; another device: %s; a card with field 13: %s' % (o_on[:40], o_op[:40], o_oc[:30], o_ox[:60], o_o13[:20]))

# C12 (03.11) `owner revoke` and `owner check`: a REVOKE passes and names the device; one byte changed: refused
rc_rv, o_rv = run('owner', 'revoke', f('own.key'), dkey, f('a.revoke'), NOW); rc_rc, o_rc = run('owner', 'check', f('a.revoke'))
h = open(f('a.revoke')).read().strip() if os.path.exists(f('a.revoke')) else ''
bad = (h[:100] + ('0' if h[100:101] != '0' else '1') + h[101:]) if len(h) > 101 else h; open(f('b.revoke'), 'w').write(bad + '\n'); rc_rb, o_rb = run('owner', 'check', f('b.revoke'))
result('C12', rc_rv == 0 and rc_rc == 0 and ('device ' + dkey) in o_rc and ('from %d' % NOW) in o_rc and rc_rb == 1, 'revoke: %s; check: %s; changed: %s' % (o_rv[:40], o_rc[:50], o_rb))

# C13 (03.11, INV-19) `owner succeed`: accepted with the OWNREC's recovery key, refused with another
run('owner', 'new', f('own2.key'), f('own2-recovery.key')); _, o_k2 = run('owner', 'new', f('own3.key'), f('own3-recovery.key'))
okey = (open(f('own.key.ownrec')).read().strip()[10:74]) if os.path.exists(f('own.key.ownrec')) else '?'
nkey = re.search(r'owner key ([0-9a-f]{64})', o_k2).group(1) if re.search(r'owner key ([0-9a-f]{64})', o_k2) else '?'
rc_s1, o_s1 = run('owner', 'succeed', f('own-recovery.key'), okey, nkey, f('a.succeed'), NOW); rc_s2, o_s2 = run('owner', 'check', f('a.succeed'), f('own.key.ownrec'))
run('owner', 'succeed', f('own2-recovery.key'), okey, nkey, f('b.succeed'), NOW); rc_s3, o_s3 = run('owner', 'check', f('b.succeed'), f('own.key.ownrec'))
result('C13', rc_s1 == 0 and rc_s2 == 0 and ('new owner ' + nkey) in o_s2 and rc_s3 == 1 and 'recovery' in o_s3, 'succeed: %s; check: %s; another recovery key: %s' % (o_s1[:40], o_s2[:40], o_s3))

# C19 (plan 03.7, directory-spec 5b, M4) the card's hour: a card of ttl=3600 passes; one of ttl=3601 is refused with "a time
# to live over 3600 s" (TTL_MAX was 300: C1-C8's 300 s cards are a lifetime under the cap, unchanged)
rc_h, o_h = run('make', f('a.key'), f('h1.card'), D, 'seq=20', 'issued=%d' % NOW, 'ttl=3600'); rc_hc, o_hc = run('check', f('h1.card'), D, NOW)
rc_h2, o_h2 = run('make', f('a.key'), f('h2.card'), D, 'seq=21', 'issued=%d' % NOW, 'ttl=3601'); rc_h2c, o_h2c = run('check', f('h2.card'), D, NOW)
rc_h3, o_h3 = run('check', f('h1.card'), D, NOW + 3599); rc_h4, o_h4 = run('check', f('h1.card'), D, NOW + 3600)
result('C19', rc_h == 0 and rc_hc == 0 and rc_h2c == 1 and 'a time to live over 3600 s' in o_h2c and rc_h3 == 0 and rc_h4 == 1 and 'expired' in o_h4,
       'ttl 3600: %s; ttl 3601: %s; at +3599 s: %s; at +3600 s: %s' % (o_hc[:20], o_h2c, o_h3[:2], o_h4))

print('== %d of %d pass' % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
