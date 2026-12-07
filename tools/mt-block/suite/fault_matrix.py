# Plan 04's round 04.5, its suite (docs\chain-spec.md 18.8): FM, the fault matrix (INV-10, F-01) on fake members, the ring on.
# Every cell of fault (killed, frozen, cut by the suite's Relay "pause", slow:N:2000, bye:N) x place (block 1, 2, 3) x moment
# (the prompt: 50 ms after step 0 began; mid-answer: step 30; the chain's opening: step 0's start, before its CHAIN_OK) x
# replacement (a follower in the block, a cold candidate, none): 135 cells, each with its rule:
#   follower: exit 0, the text REF_FAKE_C3, no step over the median + 1 s;
#   cold:     exit 0, the text REF_FAKE_C3, no step over the median + 2 s + the joiner's catch-up (its "after joining" ms);
#   none:     a PAUSED line, then the END line after the pause (04.10's piece b, chain-spec 23.3, built in mt-block v2.104: the
#             suite's default MT_BLOCK_PAUSE_MAX_S=10 ends it 10 s later; "within 5 s" is not timed here).
# Named shortcuts: "never a step of an old epoch" is not read (no line says an epoch per step); slow and bye at the prompt and at
# the opening are the same cell's switch (message 1). The "idle" moment (plan 04.6, chain-spec 19.6; 45 cells): the fault between
# two turns (a turns file of one turn, a 2 s gap), against the two-turn reference without a fault; killed and cut by the suite at
# the TURN line, frozen at the turn's step (the gap's end: named), slow from the turn's first message, bye after turn 1's last.
# Driven from run_suite.py (`-Only FM`, or one cell by its name, FM-killed-b2-mid-follower); writes fault-matrix.json beside
# the suite's log. Standard library only.
import json, os, re, time

FAULTS = ('killed', 'frozen', 'cut', 'slow', 'bye')
PLACES = (1, 2, 3)
MOMENTS = ('prompt', 'mid', 'opening', 'idle')
REPLS = ('follower', 'cold', 'none')

def cells(): return [(f, p, m, r) for f in FAULTS for p in PLACES for m in MOMENTS for r in REPLS]
def name(c): return 'FM-%s-b%d-%s-%s' % c

def _median(v):
    v = sorted(v); return v[len(v) // 2] if v else 0.0

def _catchup_ms(r, all_lines):   # the replacement's catch-up: a fed joiner's "goes live (... N ms after joining)" or the star's "has caught up (N ms after joining)"
    ms = 0.0
    for e in all_lines(r, 'after joining'):
        m = re.search(r'(\d+) ms after joining', e)
        if m: ms = max(ms, float(m.group(1)))
    return ms

def _idle_env(g, env):   # plan 04.6 (19.6): the idle moment's turns file (one turn) and its 2 s gap
    tf = os.path.join(g['OUT'], 'FM-idle-turns.txt')
    if not os.path.exists(tf): open(tf, 'w', encoding='utf-8', newline='\n').write('"Now say it again in one short sentence."\n')
    env = dict(env); env.update({'MT_BLOCK_TURNS_FILE': tf, 'MT_BLOCK_TURN_GAP_MS': '2000'}); return env

def _idle_ref(g):   # the two-turn run without a fault (once a suite run): its text and the turn's step K (-1: not found)
    if '_FM_IDLE' not in g:
        Member, port, blocks = g['Member'], g['port'], g['CH_BLOCKS']
        ms = [[Member(port(), 'FM-idle-ref-b%d' % (b + 1), split=lo, end=hi, fake=True)] for b, (lo, hi) in enumerate(blocks)]
        rc, o = g['chain_head']('FM-idle-ref', [[m.port for m in grp] for grp in ms], env=_idle_env(g, g['ring_env'](MT_BLOCK_WANT='1', MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never')))
        r = g['cparse'](o); ks = [k for k, v in sorted(r['steps'].items()) if k > 0 and v[0][2] > 1]
        g['_FM_IDLE'] = (r['text'] if rc == 0 else None, ks[0] if ks else -1)
        g['stop'](*[m for grp in ms for m in grp])
    return g['_FM_IDLE']

def one(g, c, ref):
    f, place, moment, repl = c; tag = name(c)
    Member, port, blocks = g['Member'], g['port'], g['CH_BLOCKS']
    idle = moment == 'idle'; kt = -1
    if idle: ref, kt = _idle_ref(g)
    step = 30 if moment == 'mid' else kt if idle else 0; msg = 30 if moment == 'mid' else 1
    lo, hi = blocks[place - 1]
    def mk(t, env=None): return Member(port(), '%s-%s' % (tag, t), dict(env or {}), split=lo, end=hi, fake=True)
    lead_env = {'MT_BLOCK_CHEAT': 'slow:%d:2000' % (kt + 1 if idle else msg)} if f == 'slow' else {'MT_BLOCK_CHEAT': 'bye:%d' % (kt if idle else msg)} if f == 'bye' else {}
    group = [mk('lead', lead_env)]; lead = group[0]; extra = []
    if repl == 'follower': group.append(mk('follower'))
    cf = os.path.join(g['OUT'], tag + '-cand.txt'); lines = ''
    if repl == 'cold': free = mk('free'); extra.append(free); lines = '127.0.0.1:%d@nf b=%d\n' % (free.port, lo)
    open(cf, 'w').write(lines)
    ms = [group if b == place - 1 else [Member(port(), '%s-b%d' % (tag, b + 1), split=l2, end=h2, fake=True)] for b, (l2, h2) in enumerate(blocks)]
    ports = [[m.port for m in grp] for grp in ms]; relay = None
    if f == 'cut': relay = g['Relay'](lead.port, tag); ports[place - 1][0] = relay.port   # the head and the row links reach the lead through the relay
    env = g['ring_env'](MT_BLOCK_CANDIDATES=cf, MT_BLOCK_WANT='2' if repl == 'follower' else '1', MT_BLOCK_PROMOTE='0', MT_BLOCK_CHECK='never')
    if idle: env = _idle_env(g, env)
    if idle and f in ('cut', 'killed'):   # plan 04.6 (19.6): the suite's fault when the head says TURN 2 (in the gap)
        p_, o = g['chain_head_bg'](tag, ports, env=env); t0 = time.time()
        while time.time() - t0 < 600 and p_.poll() is None and 'TURN 2' not in (open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''): time.sleep(0.02)
        if f == 'cut': relay.cmd('pause')
        else: lead.kill()
        rc = g['bg_wait'](p_)
    elif f == 'cut':
        p_, o = g['chain_head_bg'](tag, ports, env=env); t0 = time.time(); said = ''
        if moment == 'mid': g['wait_step'](o, step - 1, 300)
        else:
            while time.time() - t0 < 120 and 'RING: chained' not in (open(o, encoding='utf-8', errors='replace').read() if os.path.exists(o) else ''): time.sleep(0.01)
            if moment == 'prompt': time.sleep(0.05)
        said = relay.cmd('pause'); rc = g['bg_wait'](p_)
    else:
        faults = None
        if f in ('killed', 'frozen'): faults = '%d@%d%s%s' % (lead.p.pid, step, '+50' if moment == 'prompt' else '', ':freeze' if f == 'frozen' else '')
        rc, o = g['chain_head'](tag, ports, faults=faults, env=env)
    r = g['cparse'](o); times = [v[0][0] for k, v in sorted(r['steps'].items()) if k >= 1]
    med, worst = _median(times), (max(times) if times else 0.0); text_ok = ref is not None and r['text'] == ref
    ends = g['all_lines'](r, 'END'); cu = _catchup_ms(r, g['all_lines'])
    silent = f in ('frozen', 'cut'); floor = (5000.0 if repl != 'follower' else 2000.0 if idle else 0.0) if silent else 0.0   # round 340 (decision 180 (25)): a silent fault is found by I4's deadline: its floors 2 s at a turn's step, 5 s for a block's only member
    paused = g['all_lines'](r, 'PAUSED: no member for layers')
    if repl == 'follower': ok = rc == 0 and text_ok and worst <= med + 1000 + floor
    elif repl == 'cold': ok = rc == 0 and text_ok and worst <= med + 2000 + cu + floor
    elif f == 'slow': ok = rc == 0 and text_ok and not ends   # round 340: a slow lead within the lone member's deadline stays (I4): the answer ends whole
    else: ok = bool(ends) and bool(paused)   # 04.10's piece b (chain-spec 23.3): PAUSED, then the END after the pause
    detail = 'exit %s; text %s; worst step %.0f ms, median %.0f ms, catch-up %.0f ms; END lines %d%s' % (rc, 'same' if text_ok else 'DIFFERS', worst, med, cu, len(ends), (': ' + ends[0][:70]) if ends else '')
    if repl == 'none': detail += '; PAUSED %s' % ('said' if paused else 'NOT said')
    if floor: detail += '; I4\'s floor %.0f ms added (a silent fault)' % floor
    g['result'](tag, ok, detail)
    g['stop'](*([m for grp in ms for m in grp] + extra))
    if relay is not None: relay.kill()
    return {'cell': tag, 'fault': f, 'block': place, 'moment': moment, 'replacement': repl, 'ok': bool(ok), 'exit': rc, 'text_same': text_ok, 'worst_ms': worst, 'median_ms': med, 'catchup_ms': cu, 'ends': len(ends)}

def run(g, only=None):   # g: run_suite.py's globals; only: the -Only names (FM: every cell)
    ref = g['ch_ref'](); table = []
    for c in cells():
        if only and 'FM' not in only and name(c) not in only: continue
        try: table.append(one(g, c, ref))
        except Exception as ex:
            g['result'](name(c), False, 'the cell could not run: %s' % ex); table.append({'cell': name(c), 'ok': False, 'error': str(ex)})
    json.dump(table, open(os.path.join(g['OUT'], 'fault-matrix.json'), 'w'), indent=1)
    return table
