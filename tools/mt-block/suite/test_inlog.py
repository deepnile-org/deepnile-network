# Round 973 (docs/chain-spec.md 27.10, docs/block-layer-spec.md 8l.12): the head's kept input, its bound and its sealed spill; the
# denied tickets' list; a member that shows no key. mt-block v2.240. WRITTEN IN ROUND 973 AND NOT RUN YET (every trial is gathered
# at the end): the first run of each case is its own trial, and a case that fails then may be the case's fault.
# The harness is test_wc.py's own (its members, its plain head, its tickets and its raw join), taken from that file's first part
# as it stands: fake members (chain-spec 15) of the mini's layers 25 on, a plain `mt-block head` on the CPU, one block.
#   LN10   a slow member A; a fast member B joins at step 40 (MT_BLOCK_JOIN), is fed the block's kept input alone and takes the
#          lead: it catches up, no REPLAY line (no whole replay), no INLOG line, the text is the one-member run's. (What 27.10 (1)
#          says the code already did. Named: one block here; the three-block form with a member killed between two answers,
#          27.10's own LN10, wants run_suite.py's chain harness and is owed beside this.)
#   LN11   the same with MT_BLOCK_INLOG_MB=0.001 and a folder: the INLOG line "rest in the sealed spill file", a spill file seen
#          in the folder during the run and none after it, B fed from the spill catches up and leads, the text the same.
#          (That no row is readable in the file is the selftest's line; this case does not read the file's bytes.)
#   LN11n  MT_BLOCK_INLOG_MB=0.001 and no folder: the line "it stays in RAM", LN10's result.
#   LN12   LN11 with the spill file's first bytes changed as soon as it holds a record (before the join): the line "does not
#          read from the spill", B released without fault and never caught up, A serves to the end, the text the same.
#          Void (said, not failed) when the file could not be changed before step 40.
#   WC11   a member whose folder's denied.txt names a head's ticket: a raw join with that ticket is counted before the file is
#          there, served uncounted with its line while it is, counted again once the file is moved away.
#   WC12   a member under MT_BLOCK_TEST_ID=nokey with the economy on: a raw join with a ticket gets a HELLO_OK with no key and
#          no "wc", its line; under MT_BLOCK_ECONOMY_REQUIRE=1 (WC12r) ERROR COUNT and no place taken.
#   LN14   (round 975; chain-spec 27.10, LN-I14; WRITTEN, NOT RUN YET) the spill's store on a real file through the test one-shot
#          `mt-block inlog-check` with a folder: "INLOG check: ok" (six records, two places used again, the end drawn back, a changed
#          record refused), no file left in the folder; with no folder: exit 1 and its reason. No member, no head, no model.
#   python tools/mt-block/suite/test_inlog.py [--exe .../mt-block-r975.exe] [--only LN11,WC11] [--guard-ok]
# A WC case that runs across midnight UTC is void (a ticket's epoch): run it again.
import os, sys, time, threading
_HERE = os.path.dirname(os.path.abspath(__file__)); _TREE = os.path.abspath(os.path.join(_HERE, '..', '..', '..'))
if '--exe' not in sys.argv: sys.argv += ['--exe', os.path.join(_TREE, 'llama.cpp-mt-r952', 'mt-block-r975.exe')]   # round 975: LN14 needs v2.241's one-shot
if '--out' not in sys.argv: sys.argv += ['--out', os.path.join(_TREE, 'results', 'r975', 'inlog-' + time.strftime('%H%M%S'))]
_src = open(os.path.join(_HERE, 'test_wc.py'), encoding='utf-8').read()
exec(compile(_src[:_src.index('# ================================================================ the cases')], os.path.join(_HERE, 'test_wc.py'), 'exec'))   # the harness alone: none of its cases

def joined(case, env, watch=None):   # A slow, B joins at step 40 and is fed the kept input -> (exit, every line of the head, the text is the reference's)
    a = Member(case + '-A', env={'MT_BLOCK_DELAY_MS': '70'}); b = Member(case + '-B')
    e = {'MT_BLOCK_JOIN': '%d@40' % b.port, 'MT_BLOCK_PROMOTE': '1'}; e.update(env)
    th = None
    if watch: th = threading.Thread(target=watch, daemon=True); th.start()
    rc, o = head(case, [a.port], 128, env=e); t = all_of(o); sm = same(o, 128); stop(a, b)
    return rc, t, sm, a.ready and b.ready
def spills(d):
    try: return [f for f in os.listdir(d) if f.startswith('inlog-') and f.endswith('.sp')]
    except OSError: return []

if want('LN10'):
    rc, t, sm, rdy = joined('LN10', {})
    ok = rdy and rc == 0 and 'has caught up' in t and 'PROMOTE' in t and 'REPLAY' not in t and 'INLOG' not in t and sm
    result('LN10', ok, 'ready %s; head exit %s; caught up %s; promoted %s; a REPLAY line %s; an INLOG line %s; text %s' % (rdy, rc, 'has caught up' in t, 'PROMOTE' in t, 'REPLAY' in t, 'INLOG' in t, 'the same' if sm else 'DIFFERS'))

if want('LN11'):
    d = F('LN11-spill'); os.makedirs(d, exist_ok=True); seen = {'n': 0, 'max': 0, 'go': True}
    def w11():
        while seen['go']:
            for f in spills(d):
                seen['n'] += 1
                try: seen['max'] = max(seen['max'], os.path.getsize(os.path.join(d, f)))
                except OSError: pass
            time.sleep(0.05)
    rc, t, sm, rdy = joined('LN11', {'MT_BLOCK_INLOG_MB': '0.001', 'MT_BLOCK_INLOG_DIR': d}, w11); seen['go'] = False; time.sleep(0.5); left = spills(d)
    ok = rdy and rc == 0 and 'rest in the sealed spill file' in t and seen['n'] > 0 and seen['max'] > 0 and not left and 'has caught up' in t and 'PROMOTE' in t and 'does not read' not in t and 'is not spilled' not in t and 'REPLAY' not in t and sm
    result('LN11', ok, 'ready %s; head exit %s; the spill said %s; its file seen %d times, %d bytes at most, left after the run: %s; caught up %s; promoted %s; a failed read %s; text %s'
           % (rdy, rc, 'rest in the sealed spill file' in t, seen['n'], seen['max'], left, 'has caught up' in t, 'PROMOTE' in t, 'does not read' in t, 'the same' if sm else 'DIFFERS'))

if want('LN11n'):
    rc, t, sm, rdy = joined('LN11n', {'MT_BLOCK_INLOG_MB': '0.001'})
    ok = rdy and rc == 0 and 'it stays in RAM' in t and 'sealed spill file' not in t and 'has caught up' in t and 'PROMOTE' in t and sm
    result('LN11n', ok, 'ready %s; head exit %s; "stays in RAM" said %s; caught up %s; text %s' % (rdy, rc, 'it stays in RAM' in t, 'has caught up' in t, 'the same' if sm else 'DIFFERS'))

if want('LN12'):
    d = F('LN12-spill'); os.makedirs(d, exist_ok=True); st = {'done': False, 'at': 0.0, 'go': True}
    def w12():   # the file's first 32 bytes changed once it holds 64 (its first record's rows: the tag must then fail)
        while st['go'] and not st['done']:
            for f in spills(d):
                p = os.path.join(d, f)
                try:
                    if os.path.getsize(p) < 64: continue
                    with open(p, 'r+b') as fh:
                        b = fh.read(32); fh.seek(0); fh.write(bytes(x ^ 0x55 for x in b))
                    st['done'] = True; st['at'] = time.time(); break
                except OSError: pass
            time.sleep(0.02)
    t0 = time.time(); rc, t, sm, rdy = joined('LN12', {'MT_BLOCK_INLOG_MB': '0.001', 'MT_BLOCK_INLOG_DIR': d}, w12); st['go'] = False
    if not st['done'] or ('does not read' not in t and 'has caught up' in t):
        log('LN12   VOID  the spill file was not changed before the joiner was fed (changed %s, %.1f s into the run): run it again' % (st['done'], st['at'] - t0 if st['done'] else -1))
    else:
        ok = rdy and rc == 0 and 'does not read from the spill' in t and 'released: its block\'s kept input does not read' in t and 'has caught up' not in t and 'PENALTY' not in t and sm
        result('LN12', ok, 'ready %s; head exit %s; "does not read" said %s; the joiner released %s; caught up %s; a PENALTY %s; text %s'
               % (rdy, rc, 'does not read from the spill' in t, 'released: its block\'s kept input does not read' in t, 'has caught up' in t, 'PENALTY' in t, 'the same' if sm else 'DIFFERS'))

def ticket_id(head_hex, limit):   # -> (the ticket's 230 hex, its id's 32 hex): test_wc.py's ticket() with the id chosen here
    tid = os.urandom(16).hex()
    r = subprocess.run([ARGS.exe, 'wc-ticket', TSEED, CLUSTER, POOL, str(epoch()), tid, head_hex, str(limit)], capture_output=True, text=True, timeout=60, env=clean_env())
    w = r.stdout.split()
    if r.returncode != 0 or len(w) != 2 or len(w[0]) != 230: raise RuntimeError('wc-ticket: exit %s: %s %s' % (r.returncode, r.stdout[:200], r.stderr[:200]))
    return w[0], tid

if want('WC11'):
    hk = Key('WC11-head'); dm = folder('WC11-m'); tk, tid = ticket_id(hk.hex, 1 << 40); a = Member('WC11-A', env=econ(dm)); dn = os.path.join(dm, 'denied.txt')
    t1, n1, j1, s1 = join(a, hk, tk, os.urandom(16).hex()); s1.close(); time.sleep(1.0)
    open(dn, 'w', newline='\n').write('# written by test_inlog.py\n%s\n%s\n' % ('00' * 16, tid)); time.sleep(0.3)
    t2, n2, j2, s2 = join(a, hk, tk, os.urandom(16).hex()); s2.close(); time.sleep(1.0)
    os.replace(dn, dn + '.away'); time.sleep(0.3)
    t3, n3, j3, s3 = join(a, hk, tk, os.urandom(16).hex()); s3.close(); time.sleep(0.5)
    wc = lambda t_, j_: t_ == 2 and isinstance(j_, dict) and j_.get('wc') == 1
    dl = a.lines('a denied ticket (denied.txt')
    ok = a.ready and wc(t1, j1) and t2 == 2 and isinstance(j2, dict) and 'wc' not in j2 and len(dl) == 1 and wc(t3, j3)
    result('WC11', ok, 'ready %s; counted before the list %s; with the list: type %s, "wc" %s, its line %d times; counted after the list is away %s' % (a.ready, wc(t1, j1), t2, isinstance(j2, dict) and j2.get('wc'), len(dl), wc(t3, j3))); stop(a)

def wc12(case, req):
    hk = Key(case + '-head'); dm = folder(case + '-m'); tk, tid = ticket_id(hk.hex, 1 << 40); e = econ(dm, MT_BLOCK_TEST_ID='nokey')
    if req: e['MT_BLOCK_ECONOMY_REQUIRE'] = '1'
    a = Member(case + '-A', env=e); f0 = free(a); t1, n1, j1, s1 = join(a, hk, tk, os.urandom(16).hex()); time.sleep(0.5); nl = a.lines('shows this head no key')
    if req: ok = a.ready and t1 != 2 and n1 == E_COUNT and len(nl) == 1 and free(a) == f0
    else: ok = a.ready and t1 == 2 and isinstance(j1, dict) and 'wc' not in j1 and 'key' not in j1 and len(nl) == 1 and not a.lines('COUNT join: its head\'s ticket and channel check')
    result(case, ok, 'ready %s; the answer\'s type %s, code %s; "wc" %s, a key %s; its line %d times' % (a.ready, t1, n1, isinstance(j1, dict) and j1.get('wc'), isinstance(j1, dict) and ('key' in j1), len(nl))); s1.close(); stop(a)
def wc13(case, deny):   # round 978 (block-layer-spec 8l.13, WC-I11; WRITTEN, NOT RUN): a counted session; its ticket's id written into the member's denied.txt once the channel is open: the member ends the channel at its next kept count
    hk = Key(case + '-head'); tk, tid = ticket_id(hk.hex, 1 << 40); dh = folder(case + '-h', [tk]); dm = folder(case + '-m'); a = Member(case + '-A', env=econ(dm)); st = {'go': True, 'at': None}
    def wr():
        while st['go'] and not a.lines('COUNT join: its head\'s ticket and channel check'): time.sleep(0.05)
        if st['go'] and deny: open(os.path.join(dm, 'denied.txt'), 'w', newline='\n').write('# written by test_inlog.py\n%s\n' % tid); st['at'] = time.time()
    th = threading.Thread(target=wr, daemon=True); th.start(); rc, o = head(case, [a.port], 96, env=econ(dh), key=hk); st['go'] = False; time.sleep(1.0); tx = all_of(o)
    dl = a.lines('its ticket is in denied.txt now'); er = 'the ticket is denied' in tx + a.text()
    if deny: ok = a.ready and st['at'] is not None and len(dl) == 1 and er and len(a.lines('COUNT join: its head\'s ticket and channel check')) == 1
    else: ok = a.ready and rc == 0 and not dl and not er and same(o, 96)
    result(case, ok, 'ready %s; head exit %s; the list written %s; the member\'s line %d times; "the ticket is denied" said %s' % (a.ready, rc, st['at'] is not None, len(dl), er)); stop(a)
if want('WC13'): wc13('WC13', True)
if want('WC13n'): wc13('WC13n', False)
if want('WC12'): wc12('WC12', False)
if want('WC12r'): wc12('WC12r', True)

if want('LN14'):   # round 975 (chain-spec 27.10, LN-I14)
    d14 = F('LN14-spill'); os.makedirs(d14, exist_ok=True)
    r1 = subprocess.run([ARGS.exe, 'inlog-check'], capture_output=True, text=True, timeout=60, env=clean_env({'MT_BLOCK_INLOG_DIR': d14})); left = spills(d14)
    r0 = subprocess.run([ARGS.exe, 'inlog-check'], capture_output=True, text=True, timeout=60, env=clean_env())
    ok = r1.returncode == 0 and 'INLOG check: ok' in r1.stdout and not left and r0.returncode == 1 and 'no folder' in r0.stdout
    result('LN14', ok, 'with a folder: exit %s, "%s", files left %s; with none: exit %s, "%s"' % (r1.returncode, r1.stdout.strip()[:120], left, r0.returncode, r0.stdout.strip()[:80]))

bad = [n for n, ok in RESULTS if not ok]
log('%d cases, %d passed%s' % (len(RESULTS), len(RESULTS) - len(bad), (', failed: ' + ' '.join(bad)) if bad else ''))
sys.exit(1 if bad else 0)
